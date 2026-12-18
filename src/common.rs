use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use zeroize::Zeroizing;

use crate::constants::{
    CORRUPT_FILE_ERROR, MAX_FILE_SIZE, MAX_IMAGE_SIZE, MINIMUM_IMAGE_SIZE,
    REDDIT_UPLOAD_SIZE_LIMIT, TWITTER_UPLOAD_SIZE_LIMIT,
};

/// Close `file`, surfacing an error the kernel only reports at `close(2)`.
///
/// `File`'s `Drop` closes the descriptor and discards the result, so a write
/// error the filesystem defers to close (NFS, delayed-allocation ENOSPC/EDQUOT)
/// would otherwise vanish and let the caller announce success over a truncated
/// file. `Write::flush` on a `File` is a no-op and does not help. With
/// `durable`, fsync first so the bytes are on stable storage before the caller
/// reports success. Matches the C++ `OutputFile::close`, which checks
/// `::close`'s return.
pub(crate) fn finish_file(file: File, error_message: &str, durable: bool) -> Result<(), String> {
    if durable {
        loop {
            crate::signal::check_cancellation()?;
            match file.sync_all() {
                Ok(()) => break,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err(error_message.to_string()),
            }
        }
    }
    let fd = file.into_raw_fd();
    // SAFETY: `fd` was just taken from an owned File, so it is open, valid and
    // not closed anywhere else. On Linux close(2) releases the descriptor even
    // when it reports an error, so this must not be retried on EINTR.
    let rc = unsafe { libc::close(fd) };
    if rc != 0 {
        if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            crate::signal::check_cancellation()?;
            return Ok(());
        }
        return Err(error_message.to_string());
    }
    Ok(())
}

/// Best-effort fsync of the directory holding `path`, so a freshly created link
/// survives a crash. Failure is not fatal: some filesystems refuse directory
/// fsync, and the file contents are already durable by this point.
pub(crate) fn sync_parent_directory_no_throw(path: &Path) {
    let parent = path.parent().unwrap_or_else(|| Path::new(""));
    let dir = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    if let Ok(handle) = File::open(dir) {
        while let Err(err) = handle.sync_all() {
            if err.kind() != std::io::ErrorKind::Interrupted
                || crate::signal::pending_signal().is_some()
            {
                break;
            }
        }
    }
}

// Rejects path separators, the Windows-reserved punctuation, C0 controls and DEL.
fn is_valid_filename_char(c: u8) -> bool {
    const REJECTED: &[u8] = br#"/\:*?"<>|"#;
    c >= 0x20 && c != 0x7F && !REJECTED.contains(&c)
}

pub(crate) fn is_reserved_embedded_filename(filename: &[u8]) -> bool {
    if filename == b"." || filename == b".." {
        return true;
    }
    if filename.is_empty() {
        return false;
    }
    let first = filename[0];
    let last = *filename.last().unwrap();
    first == b'.' || first == b'-' || last == b' ' || last == b'.'
}

/// Reject C1 controls, Unicode 17.0.0 Default_Ignorable_Code_Point and non-ASCII
/// White_Space. Mirrors isUnsafeCodePoint() in C++ file_utils.cpp, including
/// joiners, variation selectors and tags; do not strip or normalize names.
/// Sources: https://www.unicode.org/Public/17.0.0/ucd/DerivedCoreProperties.txt
/// and https://www.unicode.org/Public/17.0.0/ucd/PropList.txt.
fn is_unsafe_code_point(c: char) -> bool {
    matches!(
        u32::from(c),
        0x80..=0x9F | 0x00A0 | 0x00AD | 0x034F | 0x061C |
        0x115F..=0x1160 | 0x1680 | 0x17B4..=0x17B5 | 0x180B..=0x180F |
        0x2000..=0x200F | 0x2028..=0x202F | 0x205F..=0x206F |
        0x3000 | 0x3164 | 0xFE00..=0xFE0F | 0xFEFF | 0xFFA0 |
        0xFFF0..=0xFFF8 | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A |
        0xE0000..=0xE0FFF
    )
}

pub(crate) fn has_safe_embedded_filename(path: &Path) -> bool {
    let Some(name) = path.file_name() else {
        return false;
    };
    let bytes = name.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    // Embedded names must be well-formed UTF-8 (from_utf8 rejects overlongs,
    // surrogates and code points past U+10FFFF, as the C++ decoder does).
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    bytes.iter().copied().all(is_valid_filename_char)
        && !is_reserved_embedded_filename(bytes)
        && !text.chars().any(is_unsafe_code_point)
}

/// Text for a terminal: unchanged when it is well-formed UTF-8 free of
/// controls, default-ignorables and non-ASCII whitespace; otherwise every byte
/// outside printable ASCII is shown as \xNN, exposing hidden differences and
/// preventing terminal rewriting. Mirrors escapeForDisplay().
fn escape_for_display(bytes: &[u8]) -> String {
    if let Ok(text) = std::str::from_utf8(bytes) {
        if bytes.iter().all(|&c| c >= 0x20 && c != 0x7F) && !text.chars().any(is_unsafe_code_point)
        {
            return text.to_string();
        }
    }
    let mut out = String::with_capacity(bytes.len() * 4);
    for &c in bytes {
        if (0x20..0x7F).contains(&c) {
            out.push(char::from(c));
        } else {
            out.push_str(&format!("\\x{c:02X}"));
        }
    }
    out
}

/// A message for the terminal, made safe line by line as
/// `display_safe_filename` makes a name safe: its newlines are kept, and any
/// line holding a control character or hidden/BiDi code point is shown with
/// \xNN escapes. Messages already build their paths from the display_safe
/// helpers, so this changes nothing today; it keeps the top-level error sink
/// safe if a future message forgets to. Mirrors terminalSafeMessage().
pub(crate) fn terminal_safe_message(message: &str) -> String {
    message
        .split('\n')
        .map(|line| escape_for_display(line.as_bytes()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The path's filename, safe to print to a terminal. Mirrors displaySafeFilename().
pub(crate) fn display_safe_filename(path: &Path) -> String {
    escape_for_display(path.file_name().map(|n| n.as_bytes()).unwrap_or_default())
}

/// The whole path, escaped the same way: for every diagnostic that names a
/// user-supplied path, since validation only checks the basename. Mirrors
/// displaySafePath().
pub(crate) fn display_safe_path(path: &Path) -> String {
    escape_for_display(path.as_os_str().as_bytes())
}

pub(crate) fn has_valid_filename(path: &Path) -> bool {
    let Some(name) = path.file_name() else {
        return false;
    };
    let bytes = name.as_bytes();
    !bytes.is_empty() && bytes.iter().copied().all(is_valid_filename_char)
}

pub(crate) fn has_file_extension(path: &Path, exts: &[&str]) -> bool {
    let ext = path
        .extension()
        .map(|v| v.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    exts.iter().any(|e| ext == *e)
}

pub(crate) struct OpenedInputFile {
    pub(crate) file: File,
    pub(crate) size: usize,
}

fn validate_file_size_and_extension(
    path: &Path,
    file_size: u64,
    is_image: bool,
    is_cover_image: bool,
) -> Result<usize, String> {
    if file_size == 0 {
        return Err("Error: File is empty.".to_string());
    }

    if is_image {
        if is_cover_image {
            // Conceal cover image: JPEG variants only (matches C++).
            if !has_file_extension(path, &["jpg", "jpeg", "jfif"]) {
                return Err("File Type Error: Invalid image extension. Only expecting \".jpg\", \".jpeg\", \".jfif\".".to_string());
            }
            if file_size < MINIMUM_IMAGE_SIZE {
                return Err("File Error: Invalid image file size.".to_string());
            }
            if file_size > MAX_IMAGE_SIZE {
                return Err(
                    "Image File Error: Cover image file exceeds maximum size limit.".to_string(),
                );
            }
        } else if path.extension().is_some()
            && !has_file_extension(path, &["jpg", "jpeg", "jfif", "png"])
        {
            // Recovery identifies the embedded format from the bytes, so
            // extensionless blob downloads are accepted too.
            return Err("File Type Error: Invalid image extension. Only expecting \".jpg\", \".jpeg\", \".jfif\", \".png\" or no extension.".to_string());
        }
    }

    if file_size > MAX_FILE_SIZE {
        return Err("Error: File exceeds program size limit.".to_string());
    }

    usize::try_from(file_size).map_err(|_| "Error: File is too large for this build.".to_string())
}

fn is_missing_or_non_regular_open_errno(err: Option<i32>) -> bool {
    matches!(
        err,
        Some(
            libc::ENOENT
                | libc::ENOTDIR
                | libc::ELOOP
                | libc::EISDIR
                | libc::ENXIO
                | libc::EOPNOTSUPP
        )
    )
}

pub(crate) fn is_procfs_unavailable_errno(err: Option<i32>) -> bool {
    matches!(err, Some(libc::ENOENT | libc::ENOTDIR | libc::EACCES))
}

/// Validate the path and open one pinned regular-file descriptor without a
/// pre-open `stat` TOCTOU window, checking its `fstat` metadata and size
/// against the type rules. Mirrors C++ `openValidatedFileForRead`.
pub(crate) fn open_validated_file_for_read(
    path: &Path,
    is_image: bool,
    is_cover_image: bool,
) -> Result<OpenedInputFile, String> {
    if !has_valid_filename(path) {
        return Err(
            "Invalid Input Error: Unsupported control or path-separator characters in filename arguments.".to_string(),
        );
    }

    let (file, opened_meta) = open_regular_file_impl(
        path,
        || {
            format!(
                "Error: File \"{}\" not found or not a regular file.",
                display_safe_path(path)
            )
        },
        || format!("Failed to open file: {}", display_safe_path(path)),
    )?;
    let size = validate_file_size_and_extension(path, opened_meta.len(), is_image, is_cover_image)?;
    Ok(OpenedInputFile { file, size })
}

pub(crate) fn open_validated_reddit_cover_for_read(path: &Path) -> Result<OpenedInputFile, String> {
    // Reuse the common regular-file, filename, empty-file, and 3 GiB checks on
    // one pinned descriptor, replacing default conceal's 8 MiB ceiling with
    // Reddit's 20 MiB limit.
    let opened = open_validated_file_for_read(path, false, false)?;
    if !has_file_extension(path, &["jpg", "jpeg", "jfif"]) {
        return Err("File Type Error: Invalid image extension. Only expecting \".jpg\", \".jpeg\", \".jfif\".".to_string());
    }
    if opened.size < MINIMUM_IMAGE_SIZE as usize {
        return Err("File Error: Invalid image file size.".to_string());
    }
    if opened.size > REDDIT_UPLOAD_SIZE_LIMIT {
        return Err(
            "Image File Size Error: Cover image exceeds Reddit's 20 MiB upload size limit."
                .to_string(),
        );
    }
    Ok(opened)
}

pub(crate) fn open_validated_twitter_cover_for_read(
    path: &Path,
) -> Result<OpenedInputFile, String> {
    // Reuse common regular-file, filename, empty-file, and 3 GiB checks on one
    // pinned descriptor, then apply X-Twitter's independent 5 MiB input budget.
    let opened = open_validated_file_for_read(path, false, false)?;
    if !has_file_extension(path, &["jpg", "jpeg", "jfif"]) {
        return Err("File Type Error: Invalid image extension. Only expecting \".jpg\", \".jpeg\", \".jfif\".".to_string());
    }
    if opened.size < MINIMUM_IMAGE_SIZE as usize {
        return Err("File Error: Invalid image file size.".to_string());
    }
    if opened.size > TWITTER_UPLOAD_SIZE_LIMIT {
        return Err(
            "Image File Size Error: Cover image exceeds X-Twitter's 5 MiB upload size limit."
                .to_string(),
        );
    }
    Ok(opened)
}

pub(crate) fn checked_file_size(
    path: &Path,
    error_message: &str,
    require_non_empty: bool,
) -> Result<usize, String> {
    let size = fs::metadata(path)
        .map_err(|_| error_message.to_string())?
        .len();
    let size_usize = usize::try_from(size).map_err(|_| error_message.to_string())?;
    if require_non_empty && size_usize == 0 {
        return Err(error_message.to_string());
    }
    Ok(size_usize)
}

fn open_regular_file_impl(
    path: &Path,
    not_regular_err: impl FnOnce() -> String,
    open_failed_err: impl FnOnce() -> String,
) -> Result<(File, fs::Metadata), String> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
    {
        Ok(file) => file,
        Err(err) => {
            if is_missing_or_non_regular_open_errno(err.raw_os_error()) {
                return Err(not_regular_err());
            }
            return Err(open_failed_err());
        }
    };
    let metadata = match file.metadata() {
        Ok(m) => m,
        Err(_) => return Err(open_failed_err()),
    };
    if !metadata.is_file() {
        return Err(not_regular_err());
    }
    let fd = file.as_raw_fd();
    // SAFETY: fd is a live descriptor owned by `file` for the duration.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    // SAFETY: as above; only the O_NONBLOCK status flag is changed.
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } != 0 {
        return Err(open_failed_err());
    }
    Ok((file, metadata))
}

/// Read-only open that refuses anything but a regular file, checked on the
/// descriptor actually opened. `O_NONBLOCK` keeps a FIFO from parking us
/// inside open(2); the flag is cleared again before the file is returned.
/// `O_NOCTTY` prevents acquiring a controlling terminal. Mirrors
/// `openRegularFileFdOrThrow()` in C++.
#[cfg(test)]
pub(crate) fn open_binary_input_or_throw(path: &Path, error_message: &str) -> Result<File, String> {
    open_regular_file_impl(
        path,
        || error_message.to_string(),
        || error_message.to_string(),
    )
    .map(|(file, _)| file)
}

/// Enforce a caller's allocation limit on an already-opened regular file, then
/// read a complete snapshot from byte 0.
pub(crate) fn read_opened_file_bounded(input: &mut File, max_bytes: usize) -> Result<Vec<u8>, String> {
    crate::signal::check_cancellation()?;
    let metadata = input
        .metadata()
        .map_err(|_| "Read Error: Failed to measure opened input file.".to_string())?;
    if !metadata.is_file() || metadata.len() == 0 {
        return Err("Read Error: Input must be a nonempty regular file.".to_string());
    }
    let size = usize::try_from(metadata.len())
        .map_err(|_| "Read Error: Input file exceeds the permitted size limit.".to_string())?;
    if size > max_bytes {
        return Err("Read Error: Input file exceeds the permitted size limit.".to_string());
    }
    input
        .seek(SeekFrom::Start(0))
        .map_err(|_| "Read Error: Failed to seek read position.".to_string())?;
    let mut bytes = vec![0; size];
    input
        .read_exact(&mut bytes)
        .map_err(|_| "Read Error: Failed to read complete image file.".to_string())?;
    let mut trailing = [0; 1];
    if input
        .read(&mut trailing)
        .map_err(|_| "Read Error: Failed to read complete image file.".to_string())?
        != 0
    {
        return Err("Read Error: Image file changed while being read.".to_string());
    }
    Ok(bytes)
}

/// Enforce a caller's allocation limit on the opened file, then read a complete
/// snapshot. A prior path-size check may be stale if the input was replaced.
#[cfg(test)]
pub(crate) fn read_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    crate::signal::check_cancellation()?;
    let mut input = open_binary_input_or_throw(path, "Read Error: Failed to open image file.")?;
    read_opened_file_bounded(&mut input, max_bytes)
}

/// Create a new exclusive output file with mode `0600` (O_CREAT|O_EXCL).
/// Create a brand new regular file with `O_EXCL` at mode 0600. The mode is
/// applied at `open(2)` time, so the file is never group/world-readable -- the
/// single exclusive-create used by the no-replace commit paths. The raw
/// `io::Error` is returned so callers can tell "the name is taken" (which is a
/// normal outcome they retry past) from a real failure.
pub(crate) fn create_new_owner_only(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Truncating write-open of a file that already exists -- specifically a
/// [`StagingFile`] addressed through `/proc/self/fd`, where the inode is created
/// up front and the exclusive-create helper above would fail with `EEXIST`.
#[cfg(test)]
pub(crate) fn open_binary_output_for_staging_or_throw(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
        .map_err(|_| {
            "Write Error: Unable to write to file. Make sure you have WRITE permissions for this location.".to_string()
        })
}

/// Link-free scratch inode (`O_TMPFILE`, or create-and-unlink). Invisible in
/// directory listings and gone on last close. Writers must use the staging
/// open path because the inode already exists. Mirrors the C++ `StagingFile`.
pub(crate) struct StagingFile {
    // Keeps the descriptor (and therefore the inode) alive; the path below
    // refers to it. Dropping this releases the blocks. Opened O_RDWR on both
    // creation paths, so the commit copy path can read the contents back.
    file: File,
    path: std::path::PathBuf,
    can_link: bool,
}

impl StagingFile {
    /// `parent_dir` selects the filesystem; empty means the current directory.
    pub(crate) fn new(parent_dir: &Path, tag: &str) -> Result<StagingFile, String> {
        const STAGING_CREATE_ERROR: &str =
            "Write Error: Unable to create a private staging file. Make sure you have WRITE permissions for this location.";

        let dir = if parent_dir.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent_dir
        };

        // Only an O_TMPFILE inode still has a link to spend (see `can_link`).
        let (file, can_link) = match open_tmpfile(dir) {
            Some(f) => (f, true),
            None => (
                open_unlinked_named_staging(dir, tag, STAGING_CREATE_ERROR)?,
                false,
            ),
        };

        let fd = std::os::fd::AsRawFd::as_raw_fd(&file);
        Ok(StagingFile {
            file,
            path: std::path::PathBuf::from(format!("/proc/self/fd/{fd}")),
            can_link,
        })
    }

    /// `/proc/self/fd/N` -- valid for as long as this value lives.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn fd(&self) -> i32 {
        std::os::fd::AsRawFd::as_raw_fd(&self.file)
    }

    pub(crate) fn size(
        &self,
        error_message: &str,
        require_non_empty: bool,
    ) -> Result<usize, String> {
        let size = self
            .file
            .metadata()
            .map_err(|_| error_message.to_string())?
            .len();
        let size_usize = usize::try_from(size).map_err(|_| error_message.to_string())?;
        if require_non_empty && size_usize == 0 {
            return Err(error_message.to_string());
        }
        Ok(size_usize)
    }

    pub(crate) fn open_reader(&self, error_message: &str) -> Result<File, String> {
        match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(self.path())
        {
            Ok(file) => {
                if !file.metadata().map(|m| m.is_file()).unwrap_or(false) {
                    return Err(error_message.to_string());
                }
                let fd = file.as_raw_fd();
                // SAFETY: fd is owned by `file`.
                let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
                if flags < 0
                    || unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } != 0
                {
                    return Err(error_message.to_string());
                }
                Ok(file)
            }
            Err(err) if is_procfs_unavailable_errno(err.raw_os_error()) => {
                let mut cloned = self
                    .file
                    .try_clone()
                    .map_err(|_| error_message.to_string())?;
                if !cloned.metadata().map(|m| m.is_file()).unwrap_or(false) {
                    return Err(error_message.to_string());
                }
                cloned
                    .seek(SeekFrom::Start(0))
                    .map_err(|_| error_message.to_string())?;
                Ok(cloned)
            }
            Err(_) => Err(error_message.to_string()),
        }
    }

    /// True when the inode can still be given a name with `linkat(2)` -- i.e.
    /// it came from `O_TMPFILE`. The create-and-unlink fallback already spent
    /// its only link, so such an inode can never be re-linked and its contents
    /// have to be copied out instead.
    pub(crate) fn can_link(&self) -> bool {
        self.can_link
    }
}

/// `O_TMPFILE`: a nameless inode on `dir`'s filesystem. `None` when the kernel
/// or filesystem does not support it, so the caller can fall back.
fn open_tmpfile(dir: &Path) -> Option<File> {
    let c_dir = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // O_RDWR so a /proc/self/fd reopen is permitted in either direction.
    // SAFETY: c_dir is a valid NUL-terminated path for the duration of the call.
    let fd = unsafe {
        libc::open(
            c_dir.as_ptr(),
            libc::O_RDWR | libc::O_TMPFILE | libc::O_CLOEXEC,
            0o600 as libc::c_int,
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: fd was just returned by a successful open(2) and is owned here.
    Some(unsafe { File::from_raw_fd(fd) })
}

/// Open descriptor pinned to a committed or temporary regular-file inode so
/// the kernel cannot free or recycle `(dev, ino)` while it lives.
pub(crate) struct PinnedInode {
    pub(crate) fd: OwnedFd,
    pub(crate) dev: libc::dev_t,
    pub(crate) ino: libc::ino_t,
}

/// Open `dir` (or `"."` when empty) with `O_PATH | O_DIRECTORY | O_CLOEXEC` so
/// subsequent `*at` operations stay pinned to that directory inode even if the
/// parent path is later renamed or replaced.
pub(crate) fn open_dir_opath(dir: &Path) -> Result<OwnedFd, ()> {
    let dir_bytes = if dir.as_os_str().is_empty() {
        b".".as_slice()
    } else {
        dir.as_os_str().as_bytes()
    };
    if dir_bytes.contains(&0) {
        return Err(());
    }
    let mut c_dir = Zeroizing::new(Vec::with_capacity(dir_bytes.len() + 1));
    c_dir.extend_from_slice(dir_bytes);
    c_dir.push(0);
    loop {
        if crate::signal::pending_signal().is_some() {
            return Err(());
        }
        // SAFETY: `c_dir` is a valid NUL-terminated path string.
        let fd = unsafe {
            libc::open(
                c_dir.as_ptr() as *const libc::c_char,
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            // SAFETY: `fd` was just returned by a successful open(2).
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(());
    }
}

/// Returns `(st_dev, st_ino)` if `fd` refers to a regular file.
pub(crate) fn fstat_regular(fd: i32) -> Option<(libc::dev_t, libc::ino_t)> {
    if fd < 0 {
        return None;
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `st` is valid writable storage for fstat(2).
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return None;
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return None;
    }
    Some((st.st_dev, st.st_ino))
}

/// `fstatat(dir_fd, entry_cstr, ..., AT_SYMLINK_NOFOLLOW)` with bounded `EINTR`
/// retries (never blocking indefinitely during cleanup).
pub(crate) fn fstatat_nofollow_bounded(
    dir_fd: i32,
    entry_cstr: *const libc::c_char,
) -> Option<libc::stat> {
    if dir_fd < 0 || entry_cstr.is_null() {
        return None;
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    for _ in 0..4 {
        // SAFETY: caller supplies a valid NUL-terminated `entry_cstr` and live `dir_fd`.
        if unsafe { libc::fstatat(dir_fd, entry_cstr, &mut st, libc::AT_SYMLINK_NOFOLLOW) } == 0 {
            return Some(st);
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return None;
        }
    }
    None
}

fn bare_entry_cstring_zeroizing(entry_bytes: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if entry_bytes.is_empty()
        || entry_bytes == b"."
        || entry_bytes == b".."
        || entry_bytes.contains(&0)
        || entry_bytes.contains(&b'/')
    {
        return None;
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(entry_bytes.len() + 1));
    buf.extend_from_slice(entry_bytes);
    buf.push(0);
    Some(buf)
}

/// Unlinks `(dir_fd, entry_bytes)` only if it currently resolves (without
/// following symlinks) to a regular file with `(st_dev, st_ino) == (expected_dev, expected_ino)`.
/// Callers MUST keep an open descriptor to that inode across this call so the
/// kernel cannot recycle the inode number for a newly created unrelated file.
pub(crate) fn unlink_if_same_regular_inode_no_throw(
    dir_fd: i32,
    entry_bytes: &[u8],
    expected_dev: libc::dev_t,
    expected_ino: libc::ino_t,
) {
    if dir_fd < 0 {
        return;
    }
    let Some(entry_c) = bare_entry_cstring_zeroizing(entry_bytes) else {
        return;
    };
    let entry_ptr = entry_c.as_ptr() as *const libc::c_char;
    let Some(current_st) = fstatat_nofollow_bounded(dir_fd, entry_ptr) else {
        return;
    };
    if (current_st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || current_st.st_dev != expected_dev
        || current_st.st_ino != expected_ino
    {
        return;
    }
    for _ in 0..4 {
        // SAFETY: `entry_ptr` is NUL-terminated and `dir_fd` is live.
        if unsafe { libc::unlinkat(dir_fd, entry_ptr, 0) } == 0
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR)
        {
            return;
        }
    }
}

/// Opens an independent `O_PATH | O_CLOEXEC` open file description to the same
/// inode as `source_fd` through `/proc/self/fd` without heap allocation.
pub(crate) fn try_pin_fd_via_proc(source_fd: i32) -> Option<OwnedFd> {
    use std::io::Write;
    if source_fd < 0 {
        return None;
    }
    let mut buf = [0u8; 64];
    let written = {
        let mut cursor = std::io::Cursor::new(&mut buf[..63]);
        write!(cursor, "/proc/self/fd/{source_fd}").ok()?;
        cursor.position() as usize
    };
    buf[written] = 0;
    for _ in 0..4 {
        // SAFETY: `buf` is NUL-terminated at `written < 64`.
        let fd = unsafe {
            libc::open(
                buf.as_ptr() as *const libc::c_char,
                libc::O_PATH | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            // SAFETY: `fd` was returned by a successful open(2).
            return Some(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break;
        }
    }
    None
}

pub(crate) fn try_pin_staging_inode(staged: &StagingFile) -> Option<PinnedInode> {
    let fd = try_pin_fd_via_proc(staged.fd()).or_else(|| {
        // SAFETY: `staged.fd()` is live for the duration of this call.
        let dup_fd = unsafe { libc::fcntl(staged.fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd >= 0 {
            // SAFETY: `dup_fd` was just created by F_DUPFD_CLOEXEC.
            Some(unsafe { OwnedFd::from_raw_fd(dup_fd) })
        } else {
            None
        }
    })?;
    let (dev, ino) = fstat_regular(fd.as_raw_fd())?;
    Some(PinnedInode { fd, dev, ino })
}

/// Pins a newly created file while `open_fd` is still open. Tries `/proc/self/fd`
/// first; in `/proc`-less environments falls back to `openat(O_PATH | O_NOFOLLOW)`
/// verified against `(expected_dev, expected_ino)` (safe because `open_fd` keeps
/// the inode alive).
pub(crate) fn try_pin_created_file(
    open_fd: i32,
    dir_fd: i32,
    entry_bytes: &[u8],
    expected_dev: libc::dev_t,
    expected_ino: libc::ino_t,
) -> Option<PinnedInode> {
    if let Some(fd) = try_pin_fd_via_proc(open_fd) {
        let (dev, ino) = fstat_regular(fd.as_raw_fd())?;
        if dev == expected_dev && ino == expected_ino {
            return Some(PinnedInode { fd, dev, ino });
        }
        return None;
    }
    if dir_fd < 0 {
        return None;
    }
    let entry_c = bare_entry_cstring_zeroizing(entry_bytes)?;
    let entry_ptr = entry_c.as_ptr() as *const libc::c_char;
    for _ in 0..4 {
        // SAFETY: `dir_fd` is live and `entry_ptr` is NUL-terminated.
        let fd = unsafe {
            libc::openat(
                dir_fd,
                entry_ptr,
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            // SAFETY: `fd` was just returned by a successful openat(2).
            let candidate = unsafe { OwnedFd::from_raw_fd(fd) };
            let (dev, ino) = fstat_regular(candidate.as_raw_fd())?;
            if dev == expected_dev && ino == expected_ino {
                return Some(PinnedInode {
                    fd: candidate,
                    dev,
                    ino,
                });
            }
            return None;
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break;
        }
    }
    None
}

/// Named-and-immediately-unlinked fallback for filesystems that reject
/// `O_TMPFILE`. The name exists only between `open(2)` and `unlinkat(2)`; after
/// that the inode is link-free, exactly as in the `O_TMPFILE` case.
fn open_unlinked_named_staging(dir: &Path, tag: &str, err: &str) -> Result<File, String> {
    const MAX_ATTEMPTS: usize = 1024;
    let prefix = format!(".jdvrif_{tag}_");
    let dir_fd = open_dir_opath(dir).map_err(|()| err.to_string())?;

    for _ in 0..MAX_ATTEMPTS {
        let staging_path = crate::paths::random_candidate_path(dir, &prefix, ".tmp")?;
        let Some(entry_name) = staging_path.file_name() else {
            return Err(err.to_string());
        };
        let Some(entry_c) = bare_entry_cstring_zeroizing(entry_name.as_bytes()) else {
            return Err(err.to_string());
        };

        let file = match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&staging_path)
        {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return Err(err.to_string()),
        };

        let entry_ptr = entry_c.as_ptr() as *const libc::c_char;
        let detached = fstat_regular(file.as_raw_fd())
            .zip(fstatat_nofollow_bounded(dir_fd.as_raw_fd(), entry_ptr))
            .is_some_and(|((dev, ino), cur)| {
                (cur.st_mode & libc::S_IFMT) == libc::S_IFREG
                    && cur.st_dev == dev
                    && cur.st_ino == ino
                    // SAFETY: `dir_fd` is live and `entry_ptr` is NUL-terminated.
                    && unsafe { libc::unlinkat(dir_fd.as_raw_fd(), entry_ptr, 0) } == 0
            });
        if !detached {
            // Refuse to proceed with a file we cannot safely detach: leaving a
            // named plaintext temporary behind is the exact exposure this type
            // exists to remove. Never unlink an unverified pathname.
            drop(file);
            return Err(err.to_string());
        }
        return Ok(file);
    }
    Err(err.to_string())
}

pub(crate) fn span_has_range(data_len: usize, index: usize, length: usize) -> bool {
    index <= data_len && length <= data_len.saturating_sub(index)
}

pub(crate) fn get_value(data: &[u8], index: usize, length: usize) -> Result<usize, String> {
    if !span_has_range(data.len(), index, length) {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }

    let val = match length {
        2 => u16::from_be_bytes([data[index], data[index + 1]]) as usize,
        4 => u32::from_be_bytes([
            data[index],
            data[index + 1],
            data[index + 2],
            data[index + 3],
        ]) as usize,
        _ => return Err(CORRUPT_FILE_ERROR.to_string()),
    };

    Ok(val)
}

pub(crate) fn update_value(
    data: &mut [u8],
    index: usize,
    value: usize,
    length: usize,
) -> Result<(), String> {
    if !span_has_range(data.len(), index, length) {
        return Err("Internal Error: Segment metadata index out of range.".to_string());
    }

    match length {
        2 => {
            let v = u16::try_from(value)
                .map_err(|_| "Internal Error: Segment value overflow.".to_string())?;
            data[index..index + 2].copy_from_slice(&v.to_be_bytes());
        }
        4 => {
            let v = u32::try_from(value)
                .map_err(|_| "Internal Error: Segment value overflow.".to_string())?;
            data[index..index + 4].copy_from_slice(&v.to_be_bytes());
        }
        _ => return Err("Internal Error: Unsupported metadata field length.".to_string()),
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// A session leader with no controlling terminal opens a terminal swapped
    /// in for an input path: refused as not a regular file, and the open must
    /// not have made it the session's controlling terminal (O_NOCTTY).
    #[test]
    fn terminal_safe_message_keeps_lines_and_escapes_controls() {
        let safe = "Error: Line one.\n          Line \"two\" \\xE2.";
        assert_eq!(terminal_safe_message(safe), safe);
        assert_eq!(
            terminal_safe_message("Bad: \u{1b}[31mred\nfine \u{2713}"),
            "Bad: \\x1B[31mred\nfine \u{2713}"
        );
        assert_eq!(
            terminal_safe_message("abc\u{202e}def"),
            "abc\\xE2\\x80\\xAEdef"
        );
    }

    #[test]
    fn input_open_never_acquires_a_controlling_terminal() {
        // SAFETY: openpty fills the two descriptors; the child below only makes
        // syscalls and the input open before _exit, and the parent reaps it.
        unsafe {
            let (mut master, mut slave) = (-1, -1);
            assert_eq!(
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null()
                ),
                0
            );
            let name = std::ffi::CStr::from_ptr(libc::ttyname(slave))
                .to_string_lossy()
                .into_owned();
            let path = std::path::PathBuf::from(name);
            let dev_tty = c"/dev/tty";
            let child = libc::fork();
            if child == 0 {
                if libc::setsid() < 0 {
                    libc::_exit(3);
                }
                if open_binary_input_or_throw(&path, "refused").is_ok() {
                    libc::_exit(4);
                }
                let tty = libc::open(dev_tty.as_ptr(), libc::O_RDWR | libc::O_NOCTTY);
                libc::_exit(if tty >= 0 { 5 } else { 0 });
            }
            let mut status = 0;
            assert_eq!(libc::waitpid(child, &mut status, 0), child);
            libc::close(master);
            libc::close(slave);
            assert!(libc::WIFEXITED(status));
            assert_eq!(
                libc::WEXITSTATUS(status),
                0,
                "4: terminal accepted as input; 5: controlling terminal acquired"
            );
        }
    }

    #[test]
    fn display_safe_path_escapes_every_component() {
        use std::ffi::OsStr;
        let cases: [(&[u8], &str); 4] = [
            (
                b"d\x1b[2J\x1b[Hx/missing.jpg",
                "d\\x1B[2J\\x1B[Hx/missing.jpg",
            ),
            (
                "d\u{202E}evil/m.jpg".as_bytes(),
                "d\\xE2\\x80\\xAEevil/m.jpg",
            ),
            (b"d\xff\xfe/m.jpg", "d\\xFF\\xFE/m.jpg"),
            // Well-formed, harmless UTF-8 is left alone.
            ("caf\u{e9}/photo.jpg".as_bytes(), "caf\u{e9}/photo.jpg"),
        ];
        for (raw, shown) in cases {
            let path = Path::new(OsStr::from_bytes(raw));
            assert_eq!(display_safe_path(path), shown);
        }
        // The filename variant still looks only at the last component.
        let path = Path::new(OsStr::from_bytes(b"d\x1b[2J/ok.jpg"));
        assert_eq!(display_safe_filename(path), "ok.jpg");
    }

    #[test]
    fn bounded_read_process_probe() {
        let Ok(path) = std::env::var("JDVRIF_READ_PROBE") else {
            return;
        };
        let limit: usize = std::env::var("JDVRIF_READ_LIMIT").unwrap().parse().unwrap();
        match read_file_bounded(Path::new(&path), limit) {
            Ok(bytes) => println!("read {} bytes", bytes.len()),
            Err(error) => {
                assert!(error.contains("permitted size limit"), "{error}");
                println!("bounded read rejected");
            }
        }
    }

    #[test]
    fn filename_safety_rules() {
        assert!(has_safe_embedded_filename(Path::new("ok.txt")));
        assert!(!has_safe_embedded_filename(Path::new(".hidden")));
        assert!(!has_safe_embedded_filename(Path::new("-dash")));
        assert!(!has_safe_embedded_filename(Path::new("trail.")));
        assert!(!has_safe_embedded_filename(Path::new("trail ")));
        // has_safe_embedded_filename only inspects file_name(); path components
        // are rejected separately in safe_recovery_path / validate_data_filename.
        assert!(has_safe_embedded_filename(Path::new("a/b"))); // file_name == "b"
        assert!(!is_reserved_embedded_filename(b"ok"));
        assert!(is_reserved_embedded_filename(b"."));
        assert!(is_reserved_embedded_filename(b".."));
    }

    #[test]
    fn filename_character_rejection() {
        for c in br#"/\:*?"<>|"# {
            assert!(!is_valid_filename_char(*c), "accepted {}", *c as char);
        }
        assert!(!is_valid_filename_char(0x1F)); // C0 control
        assert!(!is_valid_filename_char(0x7F)); // DEL
        assert!(is_valid_filename_char(b' '));
        assert!(is_valid_filename_char(b'a'));
        assert!(is_valid_filename_char(0x80)); // high bytes are name bytes, not controls
    }

    #[test]
    fn embedded_filename_rejects_terminal_rewriting_unicode() {
        use std::ffi::OsStr;
        let safe = |bytes: &[u8]| has_safe_embedded_filename(Path::new(OsStr::from_bytes(bytes)));
        for name in [
            "a.txt",
            "caf\u{e9}.txt",
            "\u{65e5}\u{672c}.txt",
            "emoji\u{1F600}.txt",
        ] {
            assert!(safe(name.as_bytes()), "rejected {name:?}");
        }
        for name in [
            "photo\u{202e}gpj.exe".as_bytes(),
            "x\u{9b}.txt".as_bytes(),
            "x\u{200e}.txt".as_bytes(),
            "x\u{2066}.txt".as_bytes(),
            "x\u{61c}.txt".as_bytes(),
            b"x\xff.txt",
            b"\xc0\xae.txt",
            b"\xed\xa0\x80.txt",
            b"x\xe2\x80.txt",
        ] {
            assert!(!safe(name), "accepted {name:?}");
        }
    }

    #[test]
    fn invisible_filenames_are_rejected_and_escaped() {
        for cp in [
            0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x2028, 0x2029, 0x3000, 0xE0001, 0xE0020,
            0xE007F, 0x00AD, 0x034F, 0x061C, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x180B, 0x180E,
            0x180F, 0x200E, 0x200F, 0x202A, 0x202E, 0x2061, 0x206F, 0x3164, 0xFE00, 0xFE0F, 0xFFA0,
            0xFFF0, 0xFFF8, 0x1BCA0, 0x1BCA3, 0x1D173, 0x1D17A, 0xE0100, 0xE01EF, 0xE0FFF, 0x00A0,
            0x1680, 0x2000, 0x200A, 0x202F, 0x205F, 0x009B,
        ] {
            let hidden = char::from_u32(cp).unwrap();
            for name in [
                format!("{hidden}invoice.pdf"),
                format!("invoice{hidden}.pdf"),
                format!("doc.pdf{hidden}"),
            ] {
                assert!(!has_safe_embedded_filename(Path::new(&name)), "{name:?}");
                let shown = display_safe_filename(Path::new(&name));
                assert!(shown.is_ascii() && shown.contains("\\x"), "{shown:?}");
                assert_eq!(
                    display_safe_path(&Path::new("parent").join(&name)),
                    format!("parent/{shown}")
                );
                assert_eq!(
                    display_safe_path(&Path::new(&name).join("ok.txt")),
                    format!("{shown}/ok.txt")
                );
            }
        }
        assert_eq!(
            display_safe_filename(Path::new("invoice\u{200B}.pdf")),
            "invoice\\xE2\\x80\\x8B.pdf"
        );
        assert_eq!(
            display_safe_filename(Path::new("doc.pdf\u{3000}")),
            "doc.pdf\\xE3\\x80\\x80"
        );
        for name in [
            "my invoice.pdf",
            "caf\u{E9}.txt",
            "cafe\u{0301}.txt",
            "日本.txt",
            "ملف.txt",
            "emoji\u{1F600}.txt",
        ] {
            assert!(has_safe_embedded_filename(Path::new(name)), "{name:?}");
            assert_eq!(display_safe_filename(Path::new(name)), name);
        }
    }

    #[test]
    fn input_open_refuses_fifo_without_blocking() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("jdvrif_fifo_{}_{}", std::process::id(), nanos));
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: c_path is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        // No writer ever opens the FIFO: a blocking open would hang this test.
        let result = open_binary_input_or_throw(&path, "refused");
        let _ = std::fs::remove_file(&path);
        assert_eq!(result.err().as_deref(), Some("refused"));
    }

    #[test]
    fn staging_output_is_exclusive_and_mode_0600() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("jdvrif_mode_{}_{}", std::process::id(), nanos));
        let _f = create_new_owner_only(&path).expect("create");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(create_new_owner_only(&path).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn get_value_and_update_value_roundtrip() {
        let mut buf = [0u8; 8];
        update_value(&mut buf, 0, 0x1234, 2).unwrap();
        assert_eq!(get_value(&buf, 0, 2).unwrap(), 0x1234);
        update_value(&mut buf, 2, 0xAABBCCDD, 4).unwrap();
        assert_eq!(get_value(&buf, 2, 4).unwrap(), 0xAABBCCDD);
        assert!(get_value(&buf, 7, 2).is_err());
    }
}
