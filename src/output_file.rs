//! Port of the C++ streaming output sink (file_utils.cpp OutputFile) and the
//! no-replace staged-commit.

use crate::common::{
    cleanup_path_no_throw, create_new_owner_only, finish_file, is_procfs_unavailable_errno,
    sync_parent_directory_no_throw, StagingFile,
};
use crate::paths::{random_candidate_path, random_candidate_path_with_token_len};
use crate::signal::check_cancellation;
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const SENDFILE_MAX: usize = 0x7fff_f000; // Linux per-call cap (~2 GiB)

/// Buffered, fd-backed output sink. Mirrors C++ file_utils OutputFile:
/// O_EXCL | 0600 create, an internal buffer that batches small consecutive
/// appends, and `send_from` that copies a region of another fd via sendfile(2)
/// with a pread/write fallback.
///
/// The buffer pays off on runs of small consecutive writes: the default-mode
/// image, whose ICC writer interleaves each 18-byte segment header with that
/// segment's slice of the ciphertext as encryption produces it, and the Bluesky
/// and Reddit whole-image writes. `send_from` drains the buffer first, so
/// output byte order is preserved. Unlike the C++ reference, this port's
/// staging-copy fallback copies with pread/write, so `send_from` currently has
/// no caller outside its unit test.
///
/// It is also the writer for every staged plaintext or plaintext-equivalent
/// stream (decrypted and inflated output, deflated input). Unlike a
/// `BufWriter`, whose buffer is freed without being cleared, it zeroes its
/// buffer on drop, so short tails that pass through it do not linger in the heap.
pub struct OutputFile {
    /// `None` only after `close` has taken the handle. `close` consumes `self`,
    /// so every other method still sees `Some`; the `Option` exists because the
    /// `Drop` impl below forbids moving the field out directly.
    file: Option<File>,
    buffer: Vec<u8>,
    fill: usize,
    /// `Some(offset)` when `/proc/self/fd` was unavailable and `open_staging`
    /// duplicated the descriptor instead: writes then go through `write_at` so
    /// the `StagingFile`'s shared file offset is never disturbed.
    pwrite_offset: Option<u64>,
}

impl OutputFile {
    pub fn create(path: &Path, buffer_capacity: usize) -> Result<OutputFile, String> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true) // O_CREAT | O_EXCL
            .mode(0o600)
            .open(path)
            .map_err(|_| {
                "Write Error: Unable to create output file. Make sure you have WRITE permissions for this location.".to_string()
            })?;
        Ok(OutputFile {
            file: Some(file),
            buffer: vec![0u8; buffer_capacity.max(1)],
            fill: 0,
            pwrite_offset: None,
        })
    }

    /// Open a `StagingFile`'s own inode for writing, truncating it (reached
    /// through `/proc/self/fd`, or via a duplicated descriptor using `pwrite`
    /// when `/proc` is unavailable). Taking the `StagingFile` rather than a
    /// path means only a staging inode can ever be opened this way. Mirrors C++
    /// `OutputFile(const StagingFile&, ...)`.
    pub fn open_staging(
        staged: &crate::common::StagingFile,
        buffer_capacity: usize,
    ) -> Result<OutputFile, String> {
        const CREATE_ERR: &str =
            "Write Error: Unable to create output file. Make sure you have WRITE permissions for this location.";
        let path = staged.path();
        let (file, pwrite_offset) = match OpenOptions::new()
            .write(true)
            .truncate(true)
            .custom_flags(libc::O_NOCTTY)
            .open(path)
        {
            Ok(file) => (file, None),
            Err(err) if is_procfs_unavailable_errno(err.raw_os_error()) => {
                use std::os::fd::FromRawFd;
                // SAFETY: staged.fd() is an open descriptor owned by `staged`.
                let dup_fd = unsafe { libc::fcntl(staged.fd(), libc::F_DUPFD_CLOEXEC, 0) };
                if dup_fd < 0 {
                    return Err(CREATE_ERR.to_string());
                }
                // SAFETY: dup_fd was just created by F_DUPFD_CLOEXEC.
                let dup_file = unsafe { File::from_raw_fd(dup_fd) };
                dup_file.set_len(0).map_err(|_| CREATE_ERR.to_string())?;
                (dup_file, Some(0))
            }
            Err(_) => return Err(CREATE_ERR.to_string()),
        };
        Ok(OutputFile {
            file: Some(file),
            buffer: vec![0u8; buffer_capacity.max(1)],
            fill: 0,
            pwrite_offset,
        })
    }

    /// The open handle. Returns an error rather than panicking if it is already
    /// gone, so the invariant documented on the field cannot become a panic if a
    /// future refactor breaks it.
    fn file_mut(&mut self) -> Result<&mut File, String> {
        self.file
            .as_mut()
            .ok_or_else(|| "Internal Error: Output file handle is already closed.".to_string())
    }

    fn write_raw(&mut self, mut data: &[u8], err: &str) -> Result<(), String> {
        if let Some(mut offset) = self.pwrite_offset {
            use std::os::unix::fs::FileExt;
            let _ = checked_off_t_range(offset, data.len(), err)?;
            while !data.is_empty() {
                check_cancellation()?;
                let res = self
                    .file
                    .as_ref()
                    .ok_or_else(|| "Internal Error: Output file handle is already closed.".to_string())?
                    .write_at(data, offset);
                match res {
                    Ok(0) => return Err(err.to_string()),
                    Ok(n) => {
                        data = &data[n..];
                        offset += n as u64;
                        self.pwrite_offset = Some(offset);
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => return Err(err.to_string()),
                }
            }
            return Ok(());
        }
        while !data.is_empty() {
            check_cancellation()?;
            match self.file_mut()?.write(data) {
                Ok(0) => return Err(err.to_string()),
                Ok(n) => data = &data[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(err.to_string()),
            }
        }
        Ok(())
    }

    fn drain(&mut self, err: &str) -> Result<(), String> {
        if self.fill == 0 {
            return Ok(());
        }
        let buf = std::mem::take(&mut self.buffer);
        let res = self.write_raw(&buf[..self.fill], err);
        self.buffer = buf;
        self.fill = 0;
        res
    }

    /// The internal buffer, for the allocator-inspecting wipe test.
    #[cfg(test)]
    pub(crate) fn buffer_ptr(&mut self) -> *mut u8 {
        self.buffer.as_mut_ptr()
    }

    pub fn write(&mut self, bytes: &[u8], err: &str) -> Result<(), String> {
        if bytes.is_empty() {
            return Ok(());
        }
        check_cancellation()?;
        if bytes.len() >= self.buffer.len() {
            self.drain(err)?;
            return self.write_raw(bytes, err);
        }
        if self.fill + bytes.len() > self.buffer.len() {
            self.drain(err)?;
        }
        self.buffer[self.fill..self.fill + bytes.len()].copy_from_slice(bytes);
        self.fill += bytes.len();
        Ok(())
    }

    /// Zero-copy append of `length` bytes from `in_fd` at `in_offset`.
    pub fn send_from(
        &mut self,
        in_fd: i32,
        in_offset: usize,
        length: usize,
        err: &str,
    ) -> Result<(), String> {
        self.drain(err)?; // buffered bytes must land before the streamed region
        let out_fd = self.file_mut()?.as_raw_fd();
        let in_offset_u64 = u64::try_from(in_offset).map_err(|_| err.to_string())?;
        let mut offset = checked_off_t_range(in_offset_u64, length, err)?;
        let mut left = length;
        while left > 0 {
            check_cancellation()?;
            let want = left.min(SENDFILE_MAX);
            // SAFETY: valid fds; offset updated by the kernel.
            let n = unsafe { libc::sendfile(out_fd, in_fd, &mut offset, want) };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                let raw = e.raw_os_error().unwrap_or(0);
                if (raw == libc::EINVAL || raw == libc::ENOSYS) && left == length {
                    return self.send_from_fallback(in_fd, in_offset, length, err);
                }
                return Err(err.to_string());
            }
            if n == 0 {
                return Err(err.to_string()); // unexpected EOF
            }
            left -= n as usize;
        }
        Ok(())
    }

    fn send_from_fallback(
        &mut self,
        in_fd: i32,
        in_offset: usize,
        length: usize,
        err: &str,
    ) -> Result<(), String> {
        let mut off = in_offset as u64;
        let mut left = length;
        let mut buf = std::mem::take(&mut self.buffer);
        let cap = buf.len();
        let res = (|| {
            while left > 0 {
                check_cancellation()?;
                let want = left.min(cap);
                pread_exact_at(in_fd, &mut buf[..want], off, err)?;
                // can't call self.write_raw while buffer is taken; write directly
                let mut data = &buf[..want];
                while !data.is_empty() {
                    check_cancellation()?;
                    match self.file_mut()?.write(data) {
                        Ok(0) => return Err(err.to_string()),
                        Ok(n) => data = &data[n..],
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => return Err(err.to_string()),
                    }
                }
                off += want as u64;
                left -= want;
            }
            Ok(())
        })();
        self.buffer = buf;
        res
    }

    /// Flush remaining buffered bytes and close, surfacing any write error --
    /// including one the kernel only reports at `close(2)`. With `durable`,
    /// fsync first. Mirrors C++ `OutputFile::close`.
    pub fn close(mut self, err: &str, durable: bool) -> Result<(), String> {
        check_cancellation()?;
        self.drain(err)?;
        let file = self.file.take().ok_or_else(|| err.to_string())?;
        finish_file(file, err, durable)?;
        check_cancellation()
    }
}

impl Drop for OutputFile {
    /// Every success path calls `close`, the only one that can report a write
    /// failure. Reaching `drop` with the file still open is therefore an error
    /// path -- a failed authentication or inflate, a cancellation -- whose file
    /// is discarded straight after, so whatever is still buffered is dropped,
    /// not written: flushing it would only put more recovered plaintext on
    /// disk for nothing. Mirrors C++ `OutputFile::~OutputFile`.
    fn drop(&mut self) {
        // The buffer may have held plaintext; clear it whatever the file's state.
        crate::crypto::memzero(&mut self.buffer);
    }
}

/// `io::Write` view of an [`OutputFile`], for writers that need one (flate2's
/// encoder, the recovery inflater). Every write is a buffered `OutputFile::write`;
/// close the inner file with `into_inner().close(..)` to surface write errors.
pub struct OutputFileWriter(OutputFile);

impl OutputFileWriter {
    pub fn new(output: OutputFile) -> Self {
        Self(output)
    }

    pub fn into_inner(self) -> OutputFile {
        self.0
    }
}

impl Write for OutputFileWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .write(buf, crate::constants::WRITE_COMPLETE_ERROR)
            .map_err(io::Error::other)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Give a link-free staging inode its first name, never replacing an existing
/// entry and never exposing a partial file under `dest`. Normally the
/// O_TMPFILE inode is linked in directly; where that is impossible the
/// contents are copied to a hidden temporary beside the output and renamed
/// into place (see `copy_staging_file_no_replace` for that path's tradeoff).
/// Returns `Ok(false)` when `dest` is already taken, so the caller can try the
/// next candidate. Mirrors C++ `tryCommitStagingFileNoReplace`.
pub fn commit_staging_file_no_replace(
    staged: &StagingFile,
    dest: &Path,
    err: &str,
) -> Result<bool, String> {
    check_cancellation()?;

    if staged.can_link() {
        // AT_SYMLINK_FOLLOW resolves the /proc/self/fd magic link, which is the
        // supported way to give an O_TMPFILE inode its first name. link(2) --
        // and therefore std::fs::hard_link -- cannot do this, which is why the
        // decrypted payload used to need a named temporary instead.
        let staged_c =
            CString::new(staged.path().as_os_str().as_bytes()).map_err(|_| err.to_string())?;
        let dest_c = CString::new(dest.as_os_str().as_bytes()).map_err(|_| err.to_string())?;
        // SAFETY: both paths are valid NUL-terminated strings for the call.
        let rc = unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                staged_c.as_ptr(),
                libc::AT_FDCWD,
                dest_c.as_ptr(),
                libc::AT_SYMLINK_FOLLOW,
            )
        };
        if rc == 0 {
            // Contents are already fsynced; persist the entry naming them.
            sync_parent_directory_no_throw(dest);
            return Ok(true);
        }
        let errno = io::Error::last_os_error().raw_os_error();
        if errno == Some(libc::EEXIST) {
            return Ok(false);
        }
        if matches!(errno, Some(libc::EACCES) | Some(libc::EPERM))
            && dest.symlink_metadata().is_ok()
        {
            return Ok(false);
        }
        // Anything else says nothing about the name: fall through and copy.
    }

    if !copy_staging_file_no_replace(staged, dest, err)? {
        return Ok(false);
    }
    sync_parent_directory_no_throw(dest);
    Ok(true)
}

/// Copy the whole staging inode into `path`, a brand new 0600 file, and fsync
/// it. Returns `Ok(false)`, creating nothing, when `path` is already taken. On
/// any later failure the partial file is removed before the error returns.
fn copy_staging_file_to_new_path(
    staged: &StagingFile,
    path: &Path,
    err: &str,
) -> Result<bool, String> {
    let mut output = match create_new_owner_only(path) {
        Ok(f) => f,
        Err(e) if e.raw_os_error().is_some_and(|errno| indicates_name_taken(errno, path)) => {
            return Ok(false)
        }
        Err(_) => return Err(err.to_string()),
    };

    let copy = (|| -> Result<(), String> {
        let mut offset: u64 = 0;
        let mut buf = vec![0u8; 1024 * 1024];
        loop {
            check_cancellation()?;
            let got = pread_at(staged.fd(), &mut buf, offset, err)?;
            if got == 0 {
                break;
            }
            output.write_all(&buf[..got]).map_err(|_| err.to_string())?;
            offset += got as u64;
        }
        // The staged original was already fsynced; keep the committed copy just
        // as durable, and catch a close-time write error, before reporting success.
        finish_file(output, err, true)
    })();

    if copy.is_err() {
        let _ = std::fs::remove_file(path);
        return Err(err.to_string());
    }
    Ok(true)
}

/// Copy the staged contents into a hidden private file in the destination's
/// directory -- the same filesystem, so it can be renamed into place.
fn copy_staging_file_to_publish_temp(
    staged: &StagingFile,
    dest: &Path,
    err: &str,
) -> Result<PathBuf, String> {
    const MAX_ATTEMPTS: usize = 1024;
    let create_err = format!("{err}: unable to create temporary output file");
    let parent = dest.parent().unwrap_or_else(|| Path::new(""));
    for _ in 0..MAX_ATTEMPTS {
        let temp_path = random_candidate_path(parent, ".jdvrif_publish_", ".tmp")?;
        // false: the candidate name was already taken at open(O_CREAT | O_EXCL).
        if copy_staging_file_to_new_path(staged, &temp_path, err)? {
            return Ok(temp_path);
        }
    }
    Err(create_err)
}

/// A publish primitive: `Ok(())`, or the errno it failed with.
type PublishPrimitive = fn(&Path, &Path) -> Result<(), i32>;

fn call_path_pair(
    from: &Path,
    to: &Path,
    f: impl FnOnce(&CString, &CString) -> i32,
) -> Result<(), i32> {
    let from_c = CString::new(from.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
    let to_c = CString::new(to.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
    if f(&from_c, &to_c) == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO))
    }
}

fn rename_no_replace(from: &Path, to: &Path) -> Result<(), i32> {
    call_path_pair(from, to, |from_c, to_c| {
        // SAFETY: both paths are valid NUL-terminated strings for the call.
        unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                from_c.as_ptr(),
                libc::AT_FDCWD,
                to_c.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        }
    })
}

fn hard_link(from: &Path, to: &Path) -> Result<(), i32> {
    // SAFETY: both paths are valid NUL-terminated strings for the call.
    call_path_pair(from, to, |from_c, to_c| unsafe {
        libc::link(from_c.as_ptr(), to_c.as_ptr())
    })
}

#[derive(Debug, PartialEq, Eq)]
enum PublishOutcome {
    Published,
    NameTaken,
    Unsupported,
}

/// EEXIST says the name is taken outright. EACCES/EPERM can also come from a
/// filesystem refusing the operation for unrelated reasons, so they count only
/// once the name is confirmed to exist.
fn indicates_name_taken(errno: i32, dest: &Path) -> bool {
    errno == libc::EEXIST
        || (matches!(errno, libc::EACCES | libc::EPERM) && dest.symlink_metadata().is_ok())
}

/// Give the finished temporary file the final name without ever replacing an
/// existing entry: renameat2(RENAME_NOREPLACE), or link(2) + unlink(2) where
/// the filesystem lacks that flag. `Unsupported` means neither works here.
fn publish_temp_no_replace(
    temp_path: &Path,
    dest: &Path,
    err: &str,
    rename: PublishPrimitive,
    link: PublishPrimitive,
) -> Result<PublishOutcome, String> {
    match rename(temp_path, dest) {
        Ok(()) => return Ok(PublishOutcome::Published),
        Err(errno) if indicates_name_taken(errno, dest) => return Ok(PublishOutcome::NameTaken),
        Err(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP) => {}
        Err(_) => return Err(err.to_string()),
    }
    match link(temp_path, dest) {
        Ok(()) => {
            // Published; the temporary name is now just a second link to drop.
            cleanup_path_no_throw(temp_path);
            Ok(PublishOutcome::Published)
        }
        Err(errno) if indicates_name_taken(errno, dest) => Ok(PublishOutcome::NameTaken),
        Err(libc::EPERM | libc::EOPNOTSUPP | libc::ENOSYS | libc::EMLINK) => {
            Ok(PublishOutcome::Unsupported)
        }
        Err(_) => Err(err.to_string()),
    }
}

/// Publish a staging inode that linkat(2) cannot name: it came from the
/// create-and-unlink fallback, or linkat was refused for a reason that says
/// nothing about the destination name (a filesystem without hard links).
///
/// The copy goes to a hidden ".jdvrif_publish_*.tmp" file beside the output,
/// is fsynced, and only then renamed into place without replacement, so no
/// process ever sees a partial file under the final name. The tradeoff,
/// whenever this path runs (no O_TMPFILE support, or an O_TMPFILE inode that
/// linkat refused): a SIGKILL, crash or power loss mid-copy can leave that
/// hidden 0600 temporary behind (ordinary errors and Ctrl+C remove it). It
/// holds the same bytes the output would have held.
///
/// Where the filesystem has neither RENAME_NOREPLACE nor hard links, there is
/// no atomic no-replace primitive at all; the copy then goes straight to the
/// final name with O_EXCL, as the only remaining way to publish.
fn copy_staging_file_no_replace(
    staged: &StagingFile,
    dest: &Path,
    err: &str,
) -> Result<bool, String> {
    copy_staging_file_no_replace_with(staged, dest, err, rename_no_replace, hard_link)
}

fn copy_staging_file_no_replace_with(
    staged: &StagingFile,
    dest: &Path,
    err: &str,
    rename: PublishPrimitive,
    link: PublishPrimitive,
) -> Result<bool, String> {
    // Cheap early out: no point copying for a name that is already taken.
    if dest.symlink_metadata().is_ok() {
        return Ok(false);
    }

    let temp_path = copy_staging_file_to_publish_temp(staged, dest, err)?;
    let outcome = check_cancellation()
        .and_then(|()| publish_temp_no_replace(&temp_path, dest, err, rename, link));
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(e) => {
            cleanup_path_no_throw(&temp_path);
            return Err(e);
        }
    };
    if outcome == PublishOutcome::Published {
        return Ok(true);
    }

    cleanup_path_no_throw(&temp_path);
    if outcome == PublishOutcome::NameTaken {
        return Ok(false);
    }
    copy_staging_file_to_new_path(staged, dest, err)
}

/// Validate that `[offset, offset + length]` fits in signed `off_t`.
fn checked_off_t_range(offset: u64, length: usize, err: &str) -> Result<libc::off_t, String> {
    let start = libc::off_t::try_from(offset).map_err(|_| err.to_string())?;
    let len = libc::off_t::try_from(length).map_err(|_| err.to_string())?;
    start.checked_add(len).ok_or_else(|| err.to_string())?;
    Ok(start)
}

/// `pread(2)` at an absolute offset; the staging descriptor's own file offset is
/// left untouched (the writer that produced it used a separate description).
fn pread_at(fd: i32, buf: &mut [u8], offset: u64, err: &str) -> Result<usize, String> {
    let off = checked_off_t_range(offset, buf.len(), err)?;
    loop {
        // SAFETY: buf is valid for buf.len() writable bytes and fd is owned by
        // the StagingFile that outlives this call.
        let got = unsafe {
            libc::pread(
                fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                off,
            )
        };
        if got < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                check_cancellation()?;
                continue;
            }
            return Err(err.to_string());
        }
        return Ok(got as usize);
    }
}

/// Fill `buf` from `fd` at `offset`, retrying short reads; a short read that
/// hits EOF is an error, not a partial result.
fn pread_exact_at(fd: i32, buf: &mut [u8], offset: u64, err: &str) -> Result<(), String> {
    let _ = checked_off_t_range(offset, buf.len(), err)?;
    let mut filled = 0usize;
    while filled < buf.len() {
        check_cancellation()?;
        let pos = offset
            .checked_add(filled as u64)
            .ok_or_else(|| err.to_string())?;
        let got = pread_at(fd, &mut buf[filled..], pos, err)?;
        if got == 0 {
            return Err(err.to_string()); // unexpected EOF
        }
        filled += got;
    }
    Ok(())
}

/// A fully written, fsynced image on a link-free `StagingFile` inode. It has no
/// directory entry until `commit_then` gives it one.
pub struct StagedOutput {
    parent_dir: PathBuf,
    out_prefix: String,
    out_suffix: String,
    out_token_hex: usize,
    staging: StagingFile,
}

impl StagedOutput {
    /// Name the image first, then run `deliver` (which hands out its KEY).
    /// Interrupted in between, the result is at worst an image nobody can open;
    /// the reverse order could deliver a KEY for an image that never got a
    /// name. If `deliver` fails, the just-named image is removed again: without
    /// its KEY it is useless. Each candidate is linked/published atomically
    /// without replacement; if a name is already taken, another is picked.
    /// Mirrors C++ `finalizeConcealOutput` / `commitStagedImage`.
    pub fn commit_then<F>(self, deliver: F) -> Result<PathBuf, String>
    where
        F: FnOnce() -> Result<(), String>,
    {
        const MAX_PATH_ATTEMPTS: usize = 1024;
        let mut committed = None;
        for _ in 0..MAX_PATH_ATTEMPTS {
            let candidate = random_candidate_path_with_token_len(
                &self.parent_dir,
                &self.out_prefix,
                &self.out_suffix,
                self.out_token_hex,
            )?;
            if commit_staging_file_no_replace(
                &self.staging,
                &candidate,
                "Write File Error: Failed to commit output image",
            )? {
                committed = Some(candidate);
                break;
            }
        }
        let candidate = committed.ok_or_else(|| {
            "Write File Error: Could not create a unique output filename.".to_string()
        })?;

        if let Err(e) = deliver() {
            let _ = std::fs::remove_file(&candidate);
            return Err(e);
        }
        Ok(candidate)
    }
}

/// Write the image to a link-free staging inode on `parent_dir`'s filesystem,
/// durably. Nothing is visible under any name until `StagedOutput::commit_then`.
/// Mirrors C++ `writeToStagedOutput`.
pub fn write_to_uncommitted_staged_output<F>(
    parent_dir: &Path,
    out_prefix: &str,
    out_suffix: &str,
    out_token_hex: usize,
    buffer_capacity: usize,
    write_fn: F,
) -> Result<StagedOutput, String>
where
    F: FnOnce(&mut OutputFile) -> Result<(), String>,
{
    let staging = StagingFile::new(parent_dir, "img")?;

    let mut out = OutputFile::open_staging(&staging, buffer_capacity)?;
    write_fn(&mut out)?;
    // Durable close: the recovery KEY is printed and then discarded, so the
    // image it unlocks must already be on stable storage before it is named and
    // the KEY shown -- a KEY for an image lost to a crash is unrecoverable.
    out.close(
        "Write File Error: Failed to write complete output file.",
        true,
    )?;

    Ok(StagedOutput {
        parent_dir: parent_dir.to_path_buf(),
        out_prefix: out_prefix.to_string(),
        out_suffix: out_suffix.to_string(),
        out_token_hex,
        staging,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::randombytes;
    use std::path::PathBuf;

    fn tmp(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("jrif_of_{}_{}", name, hex8()));
        p
    }
    fn hex8() -> String {
        randombytes(4)
            .expect("random")
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect()
    }

    #[test]
    fn drop_without_close_discards_the_buffered_tail() {
        let path = std::env::temp_dir().join(format!(
            "jdvrif_output_discard_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        {
            let mut out = OutputFile::create(&path, 64).unwrap();
            out.write(&[b'A'; 100], "write").unwrap(); // at least the buffer: written through
            out.write(&[b'B'; 20], "write").unwrap(); // buffered
        }
        let size = std::fs::metadata(&path).unwrap().len();
        let _ = std::fs::remove_file(&path);
        assert_eq!(
            size, 100,
            "drop must discard the buffered tail, not flush it"
        );
    }

    #[test]
    fn buffered_writes_and_sendfrom_preserve_byte_order() {
        let src_path = tmp("src");
        std::fs::write(&src_path, b"PAYLOAD-BYTES-1234567890").unwrap();
        let src = File::open(&src_path).unwrap();

        let out_path = tmp("out");
        let mut out = OutputFile::create(&out_path, 8).unwrap(); // tiny buffer forces drains
        out.write(b"HEADER:", "w").unwrap();
        // stream bytes [8, 8+8) of the source via sendfile, between buffered writes
        out.send_from(src.as_raw_fd(), 8, 8, "s").unwrap();
        out.write(b":TAIL", "w").unwrap();
        out.close("c", false).unwrap();

        let got = std::fs::read(&out_path).unwrap();
        assert_eq!(got, b"HEADER:BYTES-12:TAIL");
        std::fs::remove_file(&src_path).ok();
        std::fs::remove_file(&out_path).ok();
    }

    #[test]
    fn create_fails_if_path_exists() {
        let p = tmp("excl");
        std::fs::write(&p, b"x").unwrap();
        assert!(OutputFile::create(&p, 1024).is_err());
        std::fs::remove_file(&p).ok();
    }

    fn staged(dir: &Path, contents: &'static [u8]) -> StagedOutput {
        write_to_uncommitted_staged_output(dir, "jrif_", ".jpg", 9, 1024, |f| {
            f.write(contents, "w")
        })
        .unwrap()
    }

    #[test]
    fn staged_output_is_named_before_delivery() {
        let dir = fallback_dir();
        let staged_output = staged(&dir, b"KEY-IMAGE");
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            0,
            "image was visible before commit"
        );

        let mut seen_during_delivery = Vec::new();
        let committed = staged_output
            .commit_then(|| {
                // Delivery runs only once the image is complete under its name.
                for entry in std::fs::read_dir(&dir).unwrap() {
                    let path = entry.unwrap().path();
                    seen_during_delivery.push((path.clone(), std::fs::read(&path).unwrap()));
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(
            seen_during_delivery,
            vec![(committed.clone(), b"KEY-IMAGE".to_vec())]
        );
        let name = committed.file_name().unwrap().to_string_lossy();
        assert!(name.starts_with("jrif_") && name.ends_with(".jpg"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn staged_output_picks_another_name_when_taken() {
        let dir = fallback_dir();
        for hex in "0123456789abcde".chars() {
            std::fs::write(dir.join(format!("jrif_{hex}.jpg")), b"collision").unwrap();
        }
        let staged_output =
            write_to_uncommitted_staged_output(&dir, "jrif_", ".jpg", 1, 1024, |f| {
                f.write(b"KEY-IMAGE", "w")
            })
            .unwrap();

        let committed = staged_output.commit_then(|| Ok(())).unwrap();
        assert_eq!(committed, dir.join("jrif_f.jpg"));
        for hex in "0123456789abcde".chars() {
            assert_eq!(
                std::fs::read(dir.join(format!("jrif_{hex}.jpg"))).unwrap(),
                b"collision"
            );
        }
        assert_eq!(std::fs::read(&committed).unwrap(), b"KEY-IMAGE");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn failed_delivery_removes_the_committed_image() {
        let dir = fallback_dir();
        let staged_output = staged(&dir, b"KEY-IMAGE");

        let err = staged_output
            .commit_then(|| Err("Output Error: Failed to deliver recovery KEY.".to_string()))
            .unwrap_err();
        assert!(err.contains("deliver recovery KEY"));
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            0,
            "image survived a failed KEY delivery"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    // ── Copy-fallback publish (staging inode that linkat cannot name) ──

    const PUBLISHED_SIZE: usize = 70_000;

    fn fallback_dir() -> PathBuf {
        let dir = tmp("publish_fallback");
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    fn staged_with(dir: &Path, content: &[u8]) -> StagingFile {
        let staged = StagingFile::new(dir, "test").unwrap();
        let mut file =
            crate::common::open_binary_output_for_staging_or_throw(staged.path()).unwrap();
        file.write_all(content).unwrap();
        file.sync_all().unwrap();
        staged
    }

    fn has_publish_temp(dir: &Path) -> bool {
        std::fs::read_dir(dir).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".jdvrif_publish_")
        })
    }

    // The temporary must be complete, and the final name still free, at the
    // moment of publication.
    fn checked_rename(from: &Path, to: &Path) -> Result<(), i32> {
        assert!(
            to.symlink_metadata().is_err(),
            "final name existed before publish"
        );
        assert_eq!(
            std::fs::metadata(from).unwrap().len(),
            PUBLISHED_SIZE as u64,
            "temporary was incomplete at publish"
        );
        rename_no_replace(from, to)
    }

    fn unsupported_rename(_: &Path, _: &Path) -> Result<(), i32> {
        Err(libc::EINVAL)
    }

    fn unsupported_link(_: &Path, _: &Path) -> Result<(), i32> {
        Err(libc::EPERM)
    }

    fn racing_rename(from: &Path, to: &Path) -> Result<(), i32> {
        // Another process takes the name between the existence check and publish.
        std::fs::write(to, b"intruder").unwrap();
        rename_no_replace(from, to)
    }

    fn assert_published(rename: PublishPrimitive, link: PublishPrimitive) {
        let dir = fallback_dir();
        let content = vec![b'P'; PUBLISHED_SIZE];
        let staged = staged_with(&dir, &content);
        let dest = dir.join("out.jpg");
        assert!(copy_staging_file_no_replace_with(&staged, &dest, "commit", rename, link).unwrap());
        assert_eq!(std::fs::read(&dest).unwrap(), content);
        assert!(!has_publish_temp(&dir), "hidden temporary left behind");
        drop(staged);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn copy_fallback_publishes_with_rename_noreplace() {
        assert_published(checked_rename, hard_link);
    }

    #[test]
    fn copy_fallback_publishes_with_link_when_rename_flag_unsupported() {
        assert_published(unsupported_rename, hard_link);
    }

    #[test]
    fn copy_fallback_copies_directly_without_any_no_replace_primitive() {
        assert_published(unsupported_rename, unsupported_link);
    }

    #[test]
    fn copy_fallback_never_touches_an_existing_name() {
        let dir = fallback_dir();
        let dest = dir.join("taken.jpg");
        std::fs::write(&dest, b"keep").unwrap();
        let staged = staged_with(&dir, &[b'x'; 5000]);
        assert!(!copy_staging_file_no_replace_with(
            &staged,
            &dest,
            "commit",
            rename_no_replace,
            hard_link
        )
        .unwrap());
        assert_eq!(std::fs::read(&dest).unwrap(), b"keep");
        assert!(!has_publish_temp(&dir));
        drop(staged);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn copy_fallback_does_not_replace_a_name_taken_mid_publish() {
        let dir = fallback_dir();
        let dest = dir.join("raced.jpg");
        let staged = staged_with(&dir, &[b'y'; 5000]);
        assert!(!copy_staging_file_no_replace_with(
            &staged,
            &dest,
            "commit",
            racing_rename,
            hard_link
        )
        .unwrap());
        assert_eq!(std::fs::read(&dest).unwrap(), b"intruder");
        assert!(!has_publish_temp(&dir));
        drop(staged);
        std::fs::remove_dir_all(&dir).ok();
    }
}
