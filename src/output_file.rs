//! Port of the C++ streaming output sink (file_utils.cpp OutputFile) and the
//! no-replace staged-commit.

use crate::common::{
    create_new_owner_only, finish_file, fstat_regular, fstatat_nofollow_bounded,
    is_procfs_unavailable_errno, open_dir_opath, sync_parent_directory_no_throw,
    try_pin_created_file, try_pin_staging_inode, unlink_if_same_regular_inode_no_throw,
    PinnedInode, StagingFile,
};
use crate::paths::{random_candidate_path, random_candidate_path_with_token_len};
use crate::signal::check_cancellation;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// NUL-terminated path bytes in a `Zeroizing` buffer so syscall arguments
/// holding an unpublished recovered filename are wiped on drop even when the
/// global wiping allocator is inactive (e.g. under `#[cfg(test)]`).
fn cstring_zeroizing(bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, ()> {
    if bytes.contains(&0) {
        return Err(());
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(bytes.len() + 1));
    buf.extend_from_slice(bytes);
    buf.push(0);
    Ok(buf)
}

#[cfg(test)]
const SENDFILE_MAX: usize = 0x7fff_f000; // Linux per-call cap (~2 GiB)

/// Buffered, fd-backed output sink. Mirrors C++ file_utils OutputFile:
/// O_EXCL | 0600 create, an internal buffer that batches small consecutive
/// appends, and `send_from` that copies a region of another fd via sendfile(2)
/// with a pread/write fallback.
///
/// The buffer pays off on runs of small consecutive writes: the default-mode
/// image, whose ICC writer interleaves each 18-byte segment header with that
/// segment's slice of the ciphertext as encryption produces it, and the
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
    #[cfg(test)]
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
    #[cfg(test)]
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

    #[cfg(test)]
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

/// Controls how commit publishes a `StagingFile`. `Automatic` uses `linkat(2)`
/// on an `O_TMPFILE` inode when available and falls back to copy-based
/// publication; the test-only `Force*` modes exercise the copy fallbacks directly.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StagingCommitMode {
    Automatic,
    #[cfg(test)]
    ForceTempCopy,
    #[cfg(test)]
    ForceDirectCopy,
}

struct CommittedIdentity {
    dir_fd: OwnedFd,
    entry_name: Zeroizing<Vec<u8>>,
    pinned: PinnedInode,
}

/// A staged file published without replacement, paired with pinned descriptors
/// for its parent directory (`O_PATH | O_DIRECTORY`) and its committed
/// regular-file inode (preventing kernel `(st_dev, st_ino)` reuse).
///
/// Plain `Drop` keeps the published file (closing only the pinned descriptors).
/// `rollback_no_throw` removes the published directory entry only when both
/// descriptors were retained and `(dir_fd, entry_name)` still resolves (without
/// following symlinks) to that exact regular-file inode; otherwise it preserves
/// whatever is on disk.
pub struct CommittedOutputFile {
    path: PathBuf,
    identity: Option<CommittedIdentity>,
}

impl CommittedOutputFile {
    #[cfg(test)]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(test)]
    pub fn has_pinned_identity(&self) -> bool {
        self.identity.is_some()
    }

    /// Drops the pinned descriptors while leaving the published file and path intact.
    pub fn release_identity(&mut self) {
        self.identity = None;
    }

    /// Unlinks the published directory entry only if its pinned directory and
    /// pinned regular-file inode still match, then releases the pinned descriptors.
    pub fn rollback_no_throw(&mut self) {
        if let Some(id) = self.identity.as_ref() {
            if fstat_regular(id.pinned.fd.as_raw_fd()) == Some((id.pinned.dev, id.pinned.ino)) {
                // Keep `id.pinned.fd` open across fstatat + unlinkat so the kernel
                // cannot recycle `(dev, ino)` before the entry is verified and unlinked.
                unlink_if_same_regular_inode_no_throw(
                    id.dir_fd.as_raw_fd(),
                    &id.entry_name,
                    id.pinned.dev,
                    id.pinned.ino,
                );
            }
        }
        self.identity = None;
    }
}

struct PinnedCommitResult {
    identity: Option<CommittedIdentity>,
}

fn split_commit_target<'a>(dest: &'a Path, err: &str) -> Result<Option<(&'a Path, &'a [u8])>, String> {
    let parent = dest.parent().unwrap_or_else(|| Path::new(""));
    let entry_bytes = dest.file_name().map(|n| n.as_bytes()).unwrap_or_default();
    if entry_bytes.is_empty()
        || entry_bytes == b"."
        || entry_bytes == b".."
        || entry_bytes.contains(&0)
        || entry_bytes.contains(&b'/')
    {
        if !dest.as_os_str().is_empty() && dest.symlink_metadata().is_ok() {
            return Ok(None);
        }
        return Err(err.to_string());
    }
    Ok(Some((parent, entry_bytes)))
}

fn commit_staging_file_in_dir_impl(
    staged: &StagingFile,
    dest: &Path,
    err: &str,
    mode: StagingCommitMode,
    retain_identity: bool,
) -> Result<Option<PinnedCommitResult>, String> {
    check_cancellation()?;

    let Some((parent_dir, entry_bytes)) = split_commit_target(dest, err)? else {
        return Ok(None);
    };
    let dir_fd = open_dir_opath(parent_dir).map_err(|()| {
        if let Err(cancelled) = check_cancellation() {
            cancelled
        } else {
            format!("{err}: unable to open output directory")
        }
    })?;

    // Allocate the rollback name before making any output visible.
    let entry_name = retain_identity.then(|| Zeroizing::new(entry_bytes.to_vec()));
    let finish = |dir_fd, pinned: Option<PinnedInode>| PinnedCommitResult {
        identity: entry_name.zip(pinned).map(|(entry_name, pinned)| CommittedIdentity {
            dir_fd,
            entry_name,
            pinned,
        }),
    };

    if mode == StagingCommitMode::Automatic && staged.can_link() {
        // AT_SYMLINK_FOLLOW resolves the /proc/self/fd magic link, which is the
        // supported way to give an O_TMPFILE inode its first name. link(2) --
        // and therefore std::fs::hard_link -- cannot do this, which is why the
        // decrypted payload used to need a named temporary instead.
        let staged_c =
            cstring_zeroizing(staged.path().as_os_str().as_bytes()).map_err(|()| err.to_string())?;
        let entry_c = cstring_zeroizing(entry_bytes).map_err(|()| err.to_string())?;
        let pinned = if retain_identity {
            match try_pin_staging_inode(staged) {
                Some(pin) => Some(pin),
                None if fstatat_nofollow_bounded(dir_fd.as_raw_fd(), entry_c.as_ptr().cast()).is_some() => {
                    return Ok(None);
                }
                None => return Err(err.to_string()),
            }
        } else {
            None
        };
        let errno = loop {
            check_cancellation()?;
            // SAFETY: both paths are valid NUL-terminated strings and `dir_fd` is live.
            let rc = unsafe {
                libc::linkat(
                    libc::AT_FDCWD,
                    staged_c.as_ptr() as *const libc::c_char,
                    dir_fd.as_raw_fd(),
                    entry_c.as_ptr() as *const libc::c_char,
                    libc::AT_SYMLINK_FOLLOW,
                )
            };
            if rc == 0 {
                // Contents are already fsynced; persist the entry naming them.
                sync_parent_directory_no_throw(dest);
                return Ok(Some(finish(dir_fd, pinned)));
            }
            let errno = io::Error::last_os_error().raw_os_error();
            if errno == Some(libc::EINTR) {
                continue;
            }
            break errno;
        };
        if errno == Some(libc::EEXIST) {
            return Ok(None);
        }
        if matches!(errno, Some(libc::EACCES) | Some(libc::EPERM))
            && fstatat_nofollow_bounded(dir_fd.as_raw_fd(), entry_c.as_ptr() as *const libc::c_char)
                .is_some()
        {
            return Ok(None);
        }
        // Anything else says nothing about the name: fall through and copy.
    }

    let Some(pinned) = copy_staging_file_in_dir_no_replace_with(
        staged,
        dest,
        parent_dir,
        dir_fd.as_raw_fd(),
        entry_bytes,
        err,
        mode,
        retain_identity,
        rename_no_replace,
        hard_link,
    )?
    else {
        return Ok(None);
    };
    sync_parent_directory_no_throw(dest);
    Ok(Some(finish(dir_fd, pinned)))
}

/// Give a link-free staging inode its first name without replacement, retaining
/// pinned directory and inode identity before publication so post-commit rollback
/// can verify ownership before unlinking. Mirrors C++
/// `tryCommitStagingFileWithRollbackNoReplace`.
pub fn try_commit_staging_file_with_rollback_no_replace(
    staged: &StagingFile,
    dest: &Path,
    err: &str,
    mode: StagingCommitMode,
) -> Result<Option<CommittedOutputFile>, String> {
    let path = dest.to_path_buf();
    let Some(result) = commit_staging_file_in_dir_impl(staged, dest, err, mode, true)? else {
        return Ok(None);
    };
    Ok(Some(CommittedOutputFile {
        path,
        identity: result.identity,
    }))
}

/// Give a link-free staging inode its first name, never replacing an existing
/// entry and never exposing a partial file under `dest`. Returns `Ok(false)`
/// when `dest` is already taken, so the caller can try the next candidate.
/// Mirrors C++ `tryCommitStagingFileNoReplace`.
pub fn commit_staging_file_no_replace(
    staged: &StagingFile,
    dest: &Path,
    err: &str,
) -> Result<bool, String> {
    Ok(commit_staging_file_in_dir_impl(
        staged,
        dest,
        err,
        StagingCommitMode::Automatic,
        false,
    )?
    .is_some())
}

struct CreatedEntry {
    created: bool,
    pinned: Option<PinnedInode>,
}

fn sync_file_durable(file: &File, err: &str) -> Result<(), String> {
    loop {
        check_cancellation()?;
        match file.sync_all() {
            Ok(()) => return Ok(()),
            Err(io_err) if io_err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(err.to_string()),
        }
    }
}

/// Copy the whole staging inode into `create_path` (`(dir_fd, entry_bytes)`),
/// a brand new 0600 file, and fsync it. Returns `created = false`, creating
/// nothing, when `create_path` is already taken. On any later failure the
/// partial file is removed only if its inode identity still matches before the
/// error returns.
fn copy_staging_file_to_new_entry(
    staged: &StagingFile,
    create_path: &Path,
    dir_fd: i32,
    entry_bytes: &[u8],
    retain_identity: bool,
    err: &str,
) -> Result<CreatedEntry, String> {
    copy_staging_file_to_new_entry_with_finalize(
        staged,
        create_path,
        dir_fd,
        entry_bytes,
        retain_identity,
        err,
        sync_file_durable,
        |output, msg| finish_file(output, msg, false),
    )
}

#[allow(clippy::too_many_arguments)]
fn copy_staging_file_to_new_entry_with_finalize<SyncFn, CloseFn>(
    staged: &StagingFile,
    create_path: &Path,
    dir_fd: i32,
    entry_bytes: &[u8],
    retain_identity: bool,
    err: &str,
    sync_fn: SyncFn,
    close_fn: CloseFn,
) -> Result<CreatedEntry, String>
where
    SyncFn: FnOnce(&File, &str) -> Result<(), String>,
    CloseFn: FnOnce(File, &str) -> Result<(), String>,
{
    let mut output = match create_new_owner_only(create_path) {
        Ok(f) => f,
        Err(e)
            if e.raw_os_error()
                .is_some_and(|errno| indicates_name_taken(errno, dir_fd, entry_bytes)) =>
        {
            return Ok(CreatedEntry {
                created: false,
                pinned: None,
            });
        }
        Err(_) => return Err(err.to_string()),
    };

    // Never write payload bytes if cleanup cannot verify the created inode.
    let (dev, ino) = fstat_regular(output.as_raw_fd()).ok_or_else(|| err.to_string())?;
    let copy_res = (|| -> Result<(), String> {
        let mut offset: u64 = 0;
        let mut buf = Zeroizing::new(vec![0u8; 1024 * 1024]);
        loop {
            check_cancellation()?;
            let got = pread_at(staged.fd(), &mut buf, offset, err)?;
            if got == 0 {
                break;
            }
            output.write_all(&buf[..got]).map_err(|_| err.to_string())?;
            offset += got as u64;
        }
        Ok(())
    })();

    if let Err(e) = copy_res {
        // `output` is still open here so `(dev, ino)` cannot be recycled.
        unlink_if_same_regular_inode_no_throw(dir_fd, entry_bytes, dev, ino);
        drop(output);
        return Err(e);
    }

    // Pin the inode before durable sync/close even when the caller does not
    // need post-commit rollback identity: `close_fn` closes `output` before
    // returning an error, so the temporary O_PATH descriptor keeps `(dev, ino)`
    // pinned for verified unlink on close failure.
    let pinned = try_pin_created_file(output.as_raw_fd(), dir_fd, entry_bytes, dev, ino);

    // When the caller needs the pinned inode (e.g. to unlink a temporary
    // publish entry after link(2) or on error/name-taken, or for post-commit
    // rollback), fail while `output` is still open so `(dev, ino)` cannot be
    // recycled before verified unlink.
    if retain_identity && pinned.is_none() {
        unlink_if_same_regular_inode_no_throw(dir_fd, entry_bytes, dev, ino);
        drop(output);
        return Err(err.to_string());
    }

    // The staged original was already fsynced; sync the committed copy while
    // `output` is still open so an fsync failure (or cancellation) can safely
    // unlink via `output` even if EMFILE prevented pinning.
    if let Err(e) = sync_fn(&output, err) {
        unlink_if_same_regular_inode_no_throw(dir_fd, entry_bytes, dev, ino);
        drop(output);
        return Err(e);
    }

    // Catch a close-time write error before reporting success.
    if let Err(e) = close_fn(output, err) {
        if let Some(ref p) = pinned {
            // `p.fd` is still open here so `(p.dev, p.ino)` cannot be recycled.
            unlink_if_same_regular_inode_no_throw(dir_fd, entry_bytes, p.dev, p.ino);
        }
        return Err(e);
    }

    Ok(CreatedEntry {
        created: true,
        pinned: if retain_identity { pinned } else { None },
    })
}

struct TempCopy {
    full_path: PathBuf,
    entry_name: Zeroizing<Vec<u8>>,
    pinned: Option<PinnedInode>,
}

fn cleanup_temp_entry_only_no_throw(dir_fd: i32, temp: &TempCopy) {
    if let Some(ref p) = temp.pinned {
        unlink_if_same_regular_inode_no_throw(dir_fd, &temp.entry_name, p.dev, p.ino);
    }
}

/// Copy the staged contents into a hidden private file in the destination's
/// directory -- the same filesystem, so it can be renamed into place.
fn copy_staging_file_to_publish_temp(
    staged: &StagingFile,
    parent_dir: &Path,
    dir_fd: i32,
    err: &str,
) -> Result<TempCopy, String> {
    const MAX_ATTEMPTS: usize = 1024;
    let create_err = format!("{err}: unable to create temporary output file");
    for _ in 0..MAX_ATTEMPTS {
        let temp_path = random_candidate_path(parent_dir, ".jdvrif_publish_", ".tmp")?;
        let Some(entry_name) = temp_path.file_name() else {
            return Err(create_err);
        };
        let entry_bytes = Zeroizing::new(entry_name.as_bytes().to_vec());
        // created = false: the candidate name was already taken at open(O_CREAT | O_EXCL).
        let entry =
            copy_staging_file_to_new_entry(staged, &temp_path, dir_fd, &entry_bytes, true, err)?;
        if entry.created {
            return Ok(TempCopy {
                full_path: temp_path,
                entry_name: entry_bytes,
                pinned: entry.pinned,
            });
        }
    }
    Err(create_err)
}

/// A publish primitive anchored to `dir_fd`: `Ok(())`, or the errno it failed with.
type PublishPrimitive = fn(i32, &[u8], &[u8], &Path, &Path) -> Result<(), i32>;

fn call_entry_pair(
    from_entry: &[u8],
    to_entry: &[u8],
    mut f: impl FnMut(*const libc::c_char, *const libc::c_char) -> i32,
) -> Result<(), i32> {
    let from_c = cstring_zeroizing(from_entry).map_err(|()| libc::EINVAL)?;
    let to_c = cstring_zeroizing(to_entry).map_err(|()| libc::EINVAL)?;
    loop {
        if crate::signal::pending_signal().is_some() {
            return Err(libc::EINTR);
        }
        if f(
            from_c.as_ptr() as *const libc::c_char,
            to_c.as_ptr() as *const libc::c_char,
        ) == 0
        {
            return Ok(());
        }
        let errno = io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        if errno == libc::EINTR && crate::signal::pending_signal().is_none() {
            continue;
        }
        return Err(errno);
    }
}

fn rename_no_replace(
    dir_fd: i32,
    from_entry: &[u8],
    to_entry: &[u8],
    _from: &Path,
    _to: &Path,
) -> Result<(), i32> {
    call_entry_pair(from_entry, to_entry, |from_c, to_c| {
        // SAFETY: both entry names are valid NUL-terminated strings and `dir_fd` is live.
        unsafe { libc::renameat2(dir_fd, from_c, dir_fd, to_c, libc::RENAME_NOREPLACE) }
    })
}

fn hard_link(
    dir_fd: i32,
    from_entry: &[u8],
    to_entry: &[u8],
    _from: &Path,
    _to: &Path,
) -> Result<(), i32> {
    // SAFETY: both entry names are valid NUL-terminated strings and `dir_fd` is live.
    call_entry_pair(from_entry, to_entry, |from_c, to_c| unsafe {
        libc::linkat(dir_fd, from_c, dir_fd, to_c, 0)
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
/// once the name is confirmed to exist in the pinned parent directory.
fn indicates_name_taken(errno: i32, dir_fd: i32, entry_bytes: &[u8]) -> bool {
    if errno == libc::EEXIST {
        return true;
    }
    if !matches!(errno, libc::EACCES | libc::EPERM) {
        return false;
    }
    let Ok(entry_c) = cstring_zeroizing(entry_bytes) else {
        return false;
    };
    fstatat_nofollow_bounded(dir_fd, entry_c.as_ptr() as *const libc::c_char).is_some()
}

/// Give the finished temporary file the final name without ever replacing an
/// existing entry: `renameat2(dir_fd, ..., RENAME_NOREPLACE)`, or
/// `linkat(dir_fd, ...)` with verified `unlinkat(2)` where the filesystem lacks
/// that flag. `Unsupported` means neither works here.
fn publish_temp_no_replace(
    dir_fd: i32,
    temp: &TempCopy,
    dest: &Path,
    entry_bytes: &[u8],
    err: &str,
    rename: PublishPrimitive,
    link: PublishPrimitive,
) -> Result<PublishOutcome, String> {
    match rename(dir_fd, &temp.entry_name, entry_bytes, &temp.full_path, dest) {
        Ok(()) => return Ok(PublishOutcome::Published),
        Err(errno) if indicates_name_taken(errno, dir_fd, entry_bytes) => {
            return Ok(PublishOutcome::NameTaken);
        }
        Err(libc::EINVAL | libc::ENOSYS | libc::EOPNOTSUPP) => {}
        Err(libc::EINTR) => {
            check_cancellation()?;
            return Err(err.to_string());
        }
        Err(_) => return Err(err.to_string()),
    }
    match link(dir_fd, &temp.entry_name, entry_bytes, &temp.full_path, dest) {
        Ok(()) => {
            // Published; drop only the temporary link while keeping temp.pinned
            // open to retain identity for the published entry.
            cleanup_temp_entry_only_no_throw(dir_fd, temp);
            Ok(PublishOutcome::Published)
        }
        Err(errno) if indicates_name_taken(errno, dir_fd, entry_bytes) => {
            Ok(PublishOutcome::NameTaken)
        }
        Err(libc::EPERM | libc::EOPNOTSUPP | libc::ENOSYS | libc::EMLINK) => {
            Ok(PublishOutcome::Unsupported)
        }
        Err(libc::EINTR) => {
            check_cancellation()?;
            Err(err.to_string())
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
#[allow(clippy::too_many_arguments)]
fn copy_staging_file_in_dir_no_replace_with(
    staged: &StagingFile,
    dest: &Path,
    parent_dir: &Path,
    dir_fd: i32,
    entry_bytes: &[u8],
    err: &str,
    mode: StagingCommitMode,
    retain_identity: bool,
    rename: PublishPrimitive,
    link: PublishPrimitive,
) -> Result<Option<Option<PinnedInode>>, String> {
    // Cheap early out: no point copying for a name that is already taken.
    if dest.symlink_metadata().is_ok() {
        return Ok(None);
    }

    #[cfg(test)]
    let skip_temp = mode == StagingCommitMode::ForceDirectCopy;
    #[cfg(not(test))]
    let skip_temp = {
        let _ = mode;
        false
    };

    if !skip_temp {
        let temp = copy_staging_file_to_publish_temp(staged, parent_dir, dir_fd, err)?;
        let outcome = check_cancellation().and_then(|()| {
            if let Some(ref p) = temp.pinned {
                let temp_c = cstring_zeroizing(&temp.entry_name).map_err(|()| err.to_string())?;
                let matches = fstatat_nofollow_bounded(dir_fd, temp_c.as_ptr() as *const libc::c_char)
                    .is_some_and(|cur| {
                        (cur.st_mode & libc::S_IFMT) == libc::S_IFREG
                            && cur.st_dev == p.dev
                            && cur.st_ino == p.ino
                    });
                if !matches {
                    // Keep the pin for an independent identity check during cleanup.
                    return Err(err.to_string());
                }
            }
            publish_temp_no_replace(dir_fd, &temp, dest, entry_bytes, err, rename, link)
        });
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(e) => {
                cleanup_temp_entry_only_no_throw(dir_fd, &temp);
                return Err(e);
            }
        };
        if outcome == PublishOutcome::Published {
            return Ok(Some(if retain_identity { temp.pinned } else { None }));
        }

        cleanup_temp_entry_only_no_throw(dir_fd, &temp);
        if outcome == PublishOutcome::NameTaken {
            return Ok(None);
        }
    }

    let direct =
        copy_staging_file_to_new_entry(staged, dest, dir_fd, entry_bytes, retain_identity, err)?;
    if !direct.created {
        return Ok(None);
    }
    Ok(Some(direct.pinned))
}

#[cfg(test)]
fn copy_staging_file_no_replace_with(
    staged: &StagingFile,
    dest: &Path,
    err: &str,
    rename: PublishPrimitive,
    link: PublishPrimitive,
) -> Result<bool, String> {
    let Some((parent_dir, entry_bytes)) = split_commit_target(dest, err)? else {
        return Ok(false);
    };
    let dir_fd = open_dir_opath(parent_dir).map_err(|()| err.to_string())?;
    Ok(copy_staging_file_in_dir_no_replace_with(
        staged,
        dest,
        parent_dir,
        dir_fd.as_raw_fd(),
        entry_bytes,
        err,
        StagingCommitMode::ForceTempCopy,
        false,
        rename,
        link,
    )?
    .is_some())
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
#[cfg(test)]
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
    /// name. If `deliver` fails, the just-named image is rolled back only if
    /// its pinned directory entry and regular-file inode still match what was
    /// published: without its KEY it is useless, but an unrelated file placed
    /// at that pathname must never be deleted. Each candidate is linked/published
    /// atomically without replacement; if a name is already taken, another is
    /// picked. Mirrors C++ `finalizeConcealOutput` / `commitStagedImage`.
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
            if let Some(handle) = try_commit_staging_file_with_rollback_no_replace(
                &self.staging,
                &candidate,
                "Write File Error: Failed to commit output image",
                StagingCommitMode::Automatic,
            )? {
                committed = Some(handle);
                break;
            }
        }
        let mut committed = committed.ok_or_else(|| {
            "Write File Error: Could not create a unique output filename.".to_string()
        })?;

        if let Err(e) = deliver() {
            committed.rollback_no_throw();
            return Err(e);
        }
        committed.release_identity();
        Ok(committed.path)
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
    use crate::crypto::randombytes_into;
    use std::path::PathBuf;

    fn tmp(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("jrif_of_{}_{}", name, hex8()));
        p
    }
    fn hex8() -> String {
        let mut bytes = [0u8; 4];
        randombytes_into(&mut bytes).expect("random");
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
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
    fn checked_rename(
        dir_fd: i32,
        from_entry: &[u8],
        to_entry: &[u8],
        from: &Path,
        to: &Path,
    ) -> Result<(), i32> {
        assert!(
            to.symlink_metadata().is_err(),
            "final name existed before publish"
        );
        assert_eq!(
            std::fs::metadata(from).unwrap().len(),
            PUBLISHED_SIZE as u64,
            "temporary was incomplete at publish"
        );
        rename_no_replace(dir_fd, from_entry, to_entry, from, to)
    }

    fn unsupported_rename(_: i32, _: &[u8], _: &[u8], _: &Path, _: &Path) -> Result<(), i32> {
        Err(libc::EINVAL)
    }

    fn unsupported_link(_: i32, _: &[u8], _: &[u8], _: &Path, _: &Path) -> Result<(), i32> {
        Err(libc::EPERM)
    }

    fn racing_rename(
        dir_fd: i32,
        from_entry: &[u8],
        to_entry: &[u8],
        from: &Path,
        to: &Path,
    ) -> Result<(), i32> {
        // Another process takes the name between the existence check and publish.
        std::fs::write(to, b"intruder").unwrap();
        rename_no_replace(dir_fd, from_entry, to_entry, from, to)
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

    #[test]
    fn failed_delivery_preserves_replaced_file_at_published_path() {
        let dir = fallback_dir();
        let staged_output = staged(&dir, b"KEY-IMAGE");
        let moved = dir.join("moved_copy.jpg");
        let mut published_path = None;

        let err = staged_output
            .commit_then(|| {
                let entry = std::fs::read_dir(&dir)
                    .unwrap()
                    .map(|e| e.unwrap().path())
                    .find(|p| {
                        p.file_name()
                            .unwrap()
                            .to_string_lossy()
                            .starts_with("jrif_")
                    })
                    .expect("published jrif_*.jpg");
                std::fs::rename(&entry, &moved).unwrap();
                std::fs::write(&entry, b"UNRELATED_USER_FILE").unwrap();
                published_path = Some(entry);
                Err("Output Error: Failed to deliver recovery KEY.".to_string())
            })
            .unwrap_err();
        assert!(err.contains("deliver recovery KEY"));
        let published = published_path.unwrap();
        assert_eq!(std::fs::read(&published).unwrap(), b"UNRELATED_USER_FILE");
        assert_eq!(std::fs::read(&moved).unwrap(), b"KEY-IMAGE");
        std::fs::remove_dir_all(&dir).ok();
    }

    fn assert_verified_rollback_for_mode(mode: StagingCommitMode) {
        use std::os::unix::fs::{symlink, MetadataExt};

        let dir = fallback_dir();

        // 1. Unmodified committed file is removed on rollback.
        {
            let staged = staged_with(&dir, b"committed-image-bytes");
            let target = dir.join("unmodified.jpg");
            let mut committed = try_commit_staging_file_with_rollback_no_replace(
                &staged, &target, "commit", mode,
            )
            .unwrap()
            .expect("commit succeeded");
            assert!(committed.has_pinned_identity());
            assert_eq!(committed.path(), target);
            assert_eq!(std::fs::read(&target).unwrap(), b"committed-image-bytes");
            committed.rollback_no_throw();
            assert!(!target.exists());
            assert!(!committed.has_pinned_identity());
        }

        // 2. Moved committed file + replacement regular file at original path.
        {
            let staged = staged_with(&dir, b"committed-image-bytes");
            let target = dir.join("replaced.jpg");
            let moved = dir.join("moved.jpg");
            let mut committed = try_commit_staging_file_with_rollback_no_replace(
                &staged, &target, "commit", mode,
            )
            .unwrap()
            .expect("commit succeeded");
            assert!(committed.has_pinned_identity());
            std::fs::rename(&target, &moved).unwrap();
            std::fs::write(&target, b"unrelated-replacement").unwrap();
            committed.rollback_no_throw();
            assert_eq!(std::fs::read(&target).unwrap(), b"unrelated-replacement");
            assert_eq!(std::fs::read(&moved).unwrap(), b"committed-image-bytes");
        }

        // 3. Deleted committed file + newly created file at original path (inode-reuse check).
        {
            let staged = staged_with(&dir, b"committed-image-bytes");
            let target = dir.join("reused.jpg");
            let mut committed = try_commit_staging_file_with_rollback_no_replace(
                &staged, &target, "commit", mode,
            )
            .unwrap()
            .expect("commit succeeded");
            let orig_meta = std::fs::symlink_metadata(&target).unwrap();
            std::fs::remove_file(&target).unwrap();
            std::fs::write(&target, b"fresh-inode-file").unwrap();
            let new_meta = std::fs::symlink_metadata(&target).unwrap();
            assert!(
                (new_meta.dev(), new_meta.ino()) != (orig_meta.dev(), orig_meta.ino()),
                "pinned inode fd must prevent inode number recycling"
            );
            committed.rollback_no_throw();
            assert_eq!(std::fs::read(&target).unwrap(), b"fresh-inode-file");
        }

        // 4. Deleted committed file + symlink to victim at original path.
        {
            let staged = staged_with(&dir, b"committed-image-bytes");
            let target = dir.join("symlinked.jpg");
            let victim = dir.join("victim.txt");
            std::fs::write(&victim, b"victim-bytes").unwrap();
            let mut committed = try_commit_staging_file_with_rollback_no_replace(
                &staged, &target, "commit", mode,
            )
            .unwrap()
            .expect("commit succeeded");
            std::fs::remove_file(&target).unwrap();
            symlink(&victim, &target).unwrap();
            committed.rollback_no_throw();
            assert!(std::fs::symlink_metadata(&target)
                .unwrap()
                .file_type()
                .is_symlink());
            assert_eq!(std::fs::read(&victim).unwrap(), b"victim-bytes");
        }

        // 5. Parent directory renamed and replaced by another directory with same filename.
        {
            let sub_a = dir.join("sub_a");
            let sub_moved = dir.join("sub_moved");
            std::fs::create_dir(&sub_a).unwrap();
            let staged = staged_with(&sub_a, b"committed-in-sub-a");
            let target = sub_a.join("out.jpg");
            let mut committed = try_commit_staging_file_with_rollback_no_replace(
                &staged, &target, "commit", mode,
            )
            .unwrap()
            .expect("commit succeeded");
            std::fs::rename(&sub_a, &sub_moved).unwrap();
            std::fs::create_dir(&sub_a).unwrap();
            std::fs::write(&target, b"other-dir-file").unwrap();
            committed.rollback_no_throw();
            assert!(!sub_moved.join("out.jpg").exists());
            assert_eq!(std::fs::read(&target).unwrap(), b"other-dir-file");
        }

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn verified_rollback_works_for_direct_link_and_copy_modes() {
        assert_verified_rollback_for_mode(StagingCommitMode::Automatic);
        assert_verified_rollback_for_mode(StagingCommitMode::ForceTempCopy);
        assert_verified_rollback_for_mode(StagingCommitMode::ForceDirectCopy);
    }

    #[test]
    fn rollback_preserves_file_after_release_identity() {
        let dir = fallback_dir();
        let staged = staged_with(&dir, b"released-identity-bytes");
        let target = dir.join("released.jpg");
        let mut committed = try_commit_staging_file_with_rollback_no_replace(
            &staged,
            &target,
            "commit",
            StagingCommitMode::Automatic,
        )
        .unwrap()
        .expect("commit succeeded");
        committed.release_identity();
        assert!(!committed.has_pinned_identity());
        assert_eq!(committed.path(), target);
        committed.rollback_no_throw();
        assert_eq!(std::fs::read(&target).unwrap(), b"released-identity-bytes");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn publication_fails_when_emfile_prevents_pinning_identity() {
        if std::env::var_os("JDVRIF_EMFILE_COMMIT_PROBE").is_none() {
            let exe = std::env::current_exe().expect("current_exe");
            let out = std::process::Command::new(exe)
                .args([
                    "--exact",
                    "output_file::tests::publication_fails_when_emfile_prevents_pinning_identity",
                    "--test-threads=1",
                ])
                .env("JDVRIF_EMFILE_COMMIT_PROBE", "1")
                .output()
                .expect("spawn child test");
            assert!(
                out.status.success(),
                "EMFILE child probe failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }

        let dir = fallback_dir();
        let staged = staged_with(&dir, b"emfile-payload");
        let target = dir.join("emfile.jpg");

        let mut orig_limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `orig_limit` is valid writable storage for getrlimit(2).
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut orig_limit) }, 0);

        let dev_null = c"/dev/null";
        // SAFETY: `dev_null` is a valid NUL-terminated path literal.
        let probe_fd = unsafe { libc::open(dev_null.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        assert!(probe_fd >= 0);
        // SAFETY: `probe_fd` was just opened above.
        unsafe { libc::close(probe_fd) };

        let tight_limit = libc::rlimit {
            rlim_cur: (probe_fd + 1) as libc::rlim_t,
            rlim_max: orig_limit.rlim_max,
        };
        // SAFETY: lowering soft RLIMIT_NOFILE inside a single-threaded child process.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &tight_limit) }, 0);

        let result = try_commit_staging_file_with_rollback_no_replace(
            &staged,
            &target,
            "commit",
            StagingCommitMode::Automatic,
        );

        // SAFETY: restoring saved soft RLIMIT_NOFILE before assertions.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &orig_limit) }, 0);

        assert!(result.is_err(), "commit requires a rollback pin");
        assert!(!target.exists(), "unpinned output must not be published");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn direct_copy_sync_failure_removes_plaintext_without_retain_identity() {
        let dir = fallback_dir();
        let staged = staged_with(&dir, b"RECOVERED_PLAINTEXT_SYNC_FAIL");
        let dest = dir.join("secret_sync_fail.txt");
        let dir_fd = open_dir_opath(&dir).expect("open dir");
        let entry_bytes = b"secret_sync_fail.txt";

        let res = copy_staging_file_to_new_entry_with_finalize(
            &staged,
            &dest,
            dir_fd.as_raw_fd(),
            entry_bytes,
            false,
            "Write Error: Failed to commit recovered file",
            |_file, err| {
                // Plaintext bytes have already been written to the destination path.
                assert_eq!(std::fs::read(&dest).unwrap(), b"RECOVERED_PLAINTEXT_SYNC_FAIL");
                Err(err.to_string())
            },
            |output, err| finish_file(output, err, false),
        );
        assert!(res.is_err());
        assert!(
            !dest.exists(),
            "failed direct-copy sync must not leave recovered plaintext behind"
        );
        assert!(!has_publish_temp(&dir));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn direct_copy_close_failure_removes_plaintext_without_retain_identity() {
        let dir = fallback_dir();
        let staged = staged_with(&dir, b"RECOVERED_PLAINTEXT_CLOSE_FAIL");
        let dest = dir.join("secret_close_fail.txt");
        let dir_fd = open_dir_opath(&dir).expect("open dir");
        let entry_bytes = b"secret_close_fail.txt";

        let res = copy_staging_file_to_new_entry_with_finalize(
            &staged,
            &dest,
            dir_fd.as_raw_fd(),
            entry_bytes,
            false,
            "Write Error: Failed to commit recovered file",
            sync_file_durable,
            |output, err| {
                // Mirror finish_file() closing the writable descriptor before returning Err.
                drop(output);
                Err(err.to_string())
            },
        );
        assert!(res.is_err());
        assert!(
            !dest.exists(),
            "failed direct-copy close must unlink plaintext via temporary pinned inode"
        );
        assert!(!has_publish_temp(&dir));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn direct_copy_finalize_failure_preserves_replaced_bystander_file() {
        let dir = fallback_dir();
        let dir_fd = open_dir_opath(&dir).expect("open dir");

        // 1. Replacement before sync failure.
        {
            let staged = staged_with(&dir, b"MOVED_PLAINTEXT_SYNC");
            let dest = dir.join("replaced_sync.txt");
            let moved = dir.join("replaced_sync.moved");
            let res = copy_staging_file_to_new_entry_with_finalize(
                &staged,
                &dest,
                dir_fd.as_raw_fd(),
                b"replaced_sync.txt",
                false,
                "commit",
                |_file, err| {
                    std::fs::rename(&dest, &moved).unwrap();
                    std::fs::write(&dest, b"UNRELATED_BYSTANDER").unwrap();
                    Err(err.to_string())
                },
                |output, err| finish_file(output, err, false),
            );
            assert!(res.is_err());
            assert_eq!(std::fs::read(&dest).unwrap(), b"UNRELATED_BYSTANDER");
            assert_eq!(std::fs::read(&moved).unwrap(), b"MOVED_PLAINTEXT_SYNC");
        }

        // 2. Replacement before close failure.
        {
            let staged = staged_with(&dir, b"MOVED_PLAINTEXT_CLOSE");
            let dest = dir.join("replaced_close.txt");
            let moved = dir.join("replaced_close.moved");
            let res = copy_staging_file_to_new_entry_with_finalize(
                &staged,
                &dest,
                dir_fd.as_raw_fd(),
                b"replaced_close.txt",
                false,
                "commit",
                sync_file_durable,
                |output, err| {
                    drop(output);
                    std::fs::rename(&dest, &moved).unwrap();
                    std::fs::write(&dest, b"UNRELATED_BYSTANDER_CLOSE").unwrap();
                    Err(err.to_string())
                },
            );
            assert!(res.is_err());
            assert_eq!(std::fs::read(&dest).unwrap(), b"UNRELATED_BYSTANDER_CLOSE");
            assert_eq!(std::fs::read(&moved).unwrap(), b"MOVED_PLAINTEXT_CLOSE");
        }

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn direct_copy_success_drops_temporary_pin_when_retain_identity_is_false() {
        let dir = fallback_dir();
        let staged = staged_with(&dir, b"RECOVERED_OK");
        let dest = dir.join("recovered_ok.txt");
        let dir_fd = open_dir_opath(&dir).expect("open dir");

        let entry = copy_staging_file_to_new_entry(
            &staged,
            &dest,
            dir_fd.as_raw_fd(),
            b"recovered_ok.txt",
            false,
            "commit",
        )
        .unwrap();
        assert!(entry.created);
        assert!(entry.pinned.is_none());
        assert_eq!(std::fs::read(&dest).unwrap(), b"RECOVERED_OK");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn temp_copy_pin_emfile_removes_hidden_temp_under_link_fallback() {
        if std::env::var_os("JDVRIF_EMFILE_TEMP_PIN_PROBE").is_none() {
            let exe = std::env::current_exe().expect("current_exe");
            let out = std::process::Command::new(exe)
                .args([
                    "--exact",
                    "output_file::tests::temp_copy_pin_emfile_removes_hidden_temp_under_link_fallback",
                    "--test-threads=1",
                ])
                .env("JDVRIF_EMFILE_TEMP_PIN_PROBE", "1")
                .output()
                .expect("spawn child test");
            assert!(
                out.status.success(),
                "EMFILE temp-pin child probe failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }

        let dir = fallback_dir();
        let staged = staged_with(&dir, b"SENSITIVE_TEMP_PIN_EMFILE_PLAINTEXT");
        let dest = dir.join("temp_pin_emfile_out.txt");

        let mut orig_limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `orig_limit` is valid writable storage for getrlimit(2).
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut orig_limit) }, 0);

        let dev_null = c"/dev/null";
        // SAFETY: `dev_null` is a valid NUL-terminated path literal.
        let probe_fd = unsafe { libc::open(dev_null.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        assert!(probe_fd >= 0);
        // SAFETY: `probe_fd` was just opened above.
        unsafe { libc::close(probe_fd) };

        // Leave exactly 2 free fd slots: one for `dir_fd` (O_PATH) and one for
        // the newly created `.jdvrif_publish_*.tmp` file (`output`), so pinning
        // the created temp file hits EMFILE.
        let tight_limit = libc::rlimit {
            rlim_cur: (probe_fd + 2) as libc::rlim_t,
            rlim_max: orig_limit.rlim_max,
        };
        // SAFETY: lowering soft RLIMIT_NOFILE inside a single-threaded child process.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &tight_limit) }, 0);

        let res = copy_staging_file_no_replace_with(
            &staged,
            &dest,
            "commit",
            unsupported_rename,
            hard_link,
        );

        // SAFETY: restoring saved soft RLIMIT_NOFILE before assertions.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &orig_limit) }, 0);

        assert!(res.is_err(), "expected commit error when temp pin hits EMFILE");
        assert!(!dest.exists(), "destination must not be published");
        assert!(
            !has_publish_temp(&dir),
            "hidden .jdvrif_publish_*.tmp plaintext copy must not be left behind"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
