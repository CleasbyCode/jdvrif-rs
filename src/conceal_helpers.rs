use crate::common::{has_safe_embedded_filename, StagingFile};
#[cfg(test)]
use crate::common::open_binary_input_or_throw;
use crate::conceal_segments::embedded_jpg_size;
use crate::constants::{
    DATA_FILENAME_MAX_LENGTH, FORMAT_BYPASS_MIN_SIZE, LARGE_FILE_SIZE, MAX_SIZE_CONCEAL,
    SAMPLE_BYPASS_MIN_SIZE, TWITTER_UPLOAD_SIZE_LIMIT, WRITE_COMPLETE_ERROR,
};
use crate::crypto::randombytes_into;
use crate::key_codec::{encode_recovery_key_display, RecoveryKey};
use crate::output_file::{OutputFile, OutputFileWriter};
use crate::signal::check_cancellation;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use zeroize::Zeroizing;

struct PlatformLimit {
    name: &'static str,
    max_image_size: usize,
    max_first_segment: usize,
    max_segments: u16,
    requires_progressive: bool,
}

const PLATFORM_LIMITS: [PlatformLimit; 8] = [
    PlatformLimit {
        name: "X-Twitter",
        max_image_size: TWITTER_UPLOAD_SIZE_LIMIT,
        max_first_segment: crate::conceal_segments::TWITTER_FIRST_SEGMENT_LIMIT,
        max_segments: u16::MAX,
        requires_progressive: true,
    },
    PlatformLimit {
        name: "Tumblr",
        max_image_size: usize::MAX,
        max_first_segment: 65534,
        max_segments: u16::MAX,
        requires_progressive: false,
    },
    PlatformLimit {
        name: "Mastodon",
        max_image_size: 16 * 1024 * 1024,
        max_first_segment: usize::MAX,
        max_segments: 100,
        requires_progressive: false,
    },
    PlatformLimit {
        name: "Pixelfed",
        max_image_size: 15 * 1024 * 1024,
        max_first_segment: usize::MAX,
        max_segments: u16::MAX,
        requires_progressive: false,
    },
    PlatformLimit {
        name: "PostImage",
        max_image_size: 32 * 1024 * 1024,
        max_first_segment: usize::MAX,
        max_segments: u16::MAX,
        requires_progressive: false,
    },
    PlatformLimit {
        name: "ImgBB",
        max_image_size: 32 * 1024 * 1024,
        max_first_segment: usize::MAX,
        max_segments: u16::MAX,
        requires_progressive: false,
    },
    PlatformLimit {
        name: "ImgPile",
        max_image_size: 100 * 1024 * 1024,
        max_first_segment: usize::MAX,
        max_segments: u16::MAX,
        requires_progressive: false,
    },
    PlatformLimit {
        name: "Flickr",
        max_image_size: 200 * 1024 * 1024,
        max_first_segment: usize::MAX,
        max_segments: u16::MAX,
        requires_progressive: false,
    },
];

pub(crate) const BLUESKY_PLATFORM_REPORT: &str = "Bluesky. (Only share this \"file-embedded\" JPG image on Bluesky).\n\n You must use the \"create_bsky_post.py\" script (found in the repo src/bsky folder)\n to post the image to Bluesky.";

/// The platforms known to accept a default-mode image of this layout, in
/// report order.
pub(crate) fn compatible_platforms(
    summary: crate::conceal_segments::SegmentedEmbedSummary,
) -> Vec<String> {
    PLATFORM_LIMITS
        .iter()
        .filter(|limit| {
            summary.embedded_image_size <= limit.max_image_size
                && usize::from(summary.first_segment_size) <= limit.max_first_segment
                && summary.total_segments <= limit.max_segments
                && (!limit.requires_progressive || summary.progressive)
        })
        .map(|limit| limit.name.to_string())
        .collect()
}

pub(crate) const DEFAULT_SIZE_LIMIT_ERROR: &str =
    "File Size Error: Combined size of image and data file exceeds maximum default size limit for jdvrif.";

pub(crate) fn validate_combined_size_limits(
    encrypted_payload_size: usize,
    template_size: usize,
    jpg_size: usize,
    has_bluesky_option: bool,
) -> Result<(), String> {
    validate_combined_size_limits_figure(
        encrypted_payload_size,
        template_size,
        jpg_size,
        has_bluesky_option,
        false,
    )
}

/// `validate_combined_size_limits` for a size that is, with `at_least`, a lower
/// bound from compression that stopped early; the errors then say so.
pub(crate) fn validate_combined_size_limits_figure(
    encrypted_payload_size: usize,
    template_size: usize,
    jpg_size: usize,
    has_bluesky_option: bool,
    at_least: bool,
) -> Result<(), String> {
    // Check the packer's real ceiling, not just the program cap: the Bluesky
    // segments hold ~171 KiB, well under MAX_DATA_SIZE_BLUESKY, and anything
    // between the two would otherwise be compressed, encrypted and half-packed
    // before failing inside the XMP overflow builder. This runs on the
    // *encrypted* size, which is derived from the compressed payload, so a large
    // but well-compressing file is still accepted on its merits.
    if has_bluesky_option {
        let max_bluesky_payload = crate::extract::max_bluesky_embedded_cipher_capacity()?;
        if encrypted_payload_size > max_bluesky_payload {
            let at_least = if at_least { "at least " } else { "" };
            return Err(format!(
                "Data File Size Error: Encrypted payload is {at_least}{encrypted_payload_size} bytes, above the {max_bluesky_payload}-byte limit for the Bluesky platform.\n                      Use a smaller data file, or compress it yourself first."
            ));
        }
        let total_bluesky_size = crate::conceal_segments::bluesky_embedded_segments_size(
            template_size,
            encrypted_payload_size,
        )?
        .checked_add(jpg_size)
        .ok_or_else(|| "File Size Error: Bluesky image size overflow.".to_string())?;
        if total_bluesky_size > crate::jpeg_preprocess::MAX_BLUESKY_IMAGE_SIZE {
            return Err(
                "File Size Error: Final output image exceeds the 2,000,000-byte limit for the Bluesky platform.\n                 Use a smaller cover image or reduce the size of the payload (hidden data file)."
                    .to_string(),
            );
        }
    }
    // The cap is on the finished image, so count every byte it will hold --
    // the segment template and the per-segment ICC headers as well as the
    // payload and cover -- before anything is compressed into it.
    if !has_bluesky_option
        && embedded_jpg_size(template_size, encrypted_payload_size, jpg_size)? > MAX_SIZE_CONCEAL
    {
        return Err(DEFAULT_SIZE_LIMIT_ERROR.to_string());
    }
    Ok(())
}

// Intermediate stages (deflated payload, encrypted payload) go to link-free
// StagingFile inodes rather than named temporaries: deflate is not encryption,
// so the compressed payload is plaintext-equivalent and must never be visible
// in a directory listing, to a backup/sync client, or survive a SIGKILL.
// See StagingFile in common.rs.

const KEY_DELIVERY_ERROR: &str = "Output Error: Failed to deliver recovery KEY.";

/// Unbuffered write of all of `bytes` to fd 1, retrying on EINTR unless the
/// signal behind it asked for cancellation.
fn write_all_to_stdout_fd(mut bytes: &[u8]) -> std::io::Result<()> {
    while !bytes.is_empty() {
        // SAFETY: `bytes` is a live slice for the duration of the call.
        let written =
            unsafe { libc::write(libc::STDOUT_FILENO, bytes.as_ptr().cast(), bytes.len()) };
        if written < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                // A cancelling signal ends delivery; any other one retries.
                if crate::signal::pending_signal().is_some() {
                    return Err(error);
                }
                continue;
            }
            return Err(error);
        }
        if written == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        bytes = &bytes[written as usize..];
    }
    Ok(())
}

pub(crate) fn deliver_conceal_key(
    platforms_vec: &[String],
    recovery_key: &RecoveryKey,
) -> Result<(), String> {
    let RecoveryKey(secret) = recovery_key;
    let stdout = std::io::stdout();
    let mut output = stdout.lock();
    writeln!(output, "\nPlatform compatibility for output image:-\n")
        .map_err(|_| "Output Error: Failed to deliver recovery KEY.".to_string())?;
    if platforms_vec.is_empty() {
        writeln!(
            output,
            "Unknown!\n\n Due to the large file size of the output JPG image, I'm unaware of any\n compatible platforms that this image can be posted on. Local use only?"
        )
        .map_err(|_| "Output Error: Failed to deliver recovery KEY.".to_string())?;
    } else {
        for s in platforms_vec {
            writeln!(output, " ✓ {s}")
                .map_err(|_| "Output Error: Failed to deliver recovery KEY.".to_string())?;
        }
    }
    if platforms_vec.iter().any(|platform| platform == "Bluesky") {
        writeln!(output, "\n You must use the \"create_bsky_post.py\" script (found in the repo src/bsky folder)\n to post the image to Bluesky.")
            .map_err(|_| "Output Error: Failed to deliver recovery KEY.".to_string())?;
    }
    check_cancellation()?;

    // `write!("{}", recovery_key)` would stage the KEY's text form in a heap buffer
    // that is freed without being zeroed, undoing the wiping the rest of the
    // KEY path is careful about. Render the display form into a 29-byte stack
    // array that is zeroed on every exit path (Zeroizing), and emit it between
    // two constant fragments instead -- straight to fd 1 after a flush, as the
    // C++ tree does, so it never sits in stdout's heap buffer either.
    let display = encode_recovery_key_display(secret);
    output
        .write_all(b"\nRecovery KEY: [***")
        .map_err(|_| key_delivery_error())?;
    output.flush().map_err(|_| key_delivery_error())?;
    write_all_to_stdout_fd(&display[..]).map_err(|_| key_delivery_error())?;
    // Returning means the whole KEY reached fd 1: the caller keeps the image
    // from here on, and its closing fragment is print_conceal_complete's.
    Ok(())
}

/// A pending cancellation explains a failed write better than the generic
/// delivery error, and makes the run end as that signal.
fn key_delivery_error() -> String {
    match check_cancellation() {
        Err(cancelled) => cancelled,
        Ok(()) => KEY_DELIVERY_ERROR.to_string(),
    }
}

pub(crate) fn print_conceal_complete(
    output_path: &Path,
    embedded_jpg_size: usize,
) -> Result<(), String> {
    let stdout = std::io::stdout();
    let mut output = stdout.lock();
    write!(
        output,
        "***]\n\nImportant: Keep your KEY safe, so that you can extract the hidden file.\n\n"
    )
    .map_err(|_| "Output Error: Failed to report committed output image.".to_string())?;
    writeln!(
        output,
        "Saved \"file-embedded\" JPG image: {} ({} bytes).\n\nComplete!\n",
        output_path.display(),
        embedded_jpg_size
    )
    .map_err(|_| "Output Error: Failed to report committed output image.".to_string())?;
    output
        .flush()
        .map_err(|_| "Output Error: Failed to report committed output image.".to_string())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DetectedFormat {
    pub(crate) name: &'static str,
    /// True for container/tag formats that can store uncompressed payloads
    /// (e.g. ZIP STORE, 7-Zip Copy, RAR -m0, uncompressed deb/RPM, PCM/raw in
    /// MP4/MKV/Ogg, or an ID3v2 tag ahead of uncompressed data), which must be
    /// verified by sampling before skipping compression.
    pub(crate) verify_with_samples: bool,
}

/// Names the format when the data file's leading bytes show one that is
/// already entropy-coded (or a container commonly holding compressed streams),
/// so a zlib pass usually gains ~0%; `None` otherwise. The header, not the
/// extension, decides: a renamed archive is still recognized, and a text file
/// named ".zip" is still compressed. Only consulted for large default-mode
/// inputs (`compression_bypass_reason`), to save the time of a pointless
/// multi-megabyte deflate; everywhere else the payload is compressed and the
/// smaller of the two forms is kept. Executables are deliberately absent: they
/// typically deflate by 30-50%. Keep in step with the C++ table.
const FORMAT_HEADER_SIZE: usize = 16;

pub(crate) fn detect_compressed_format(header: &[u8]) -> Option<DetectedFormat> {
    let has =
        |signature: &[u8], at: usize| header.get(at..).is_some_and(|h| h.starts_with(signature));
    let fmt = |name: &'static str, verify_with_samples: bool| DetectedFormat {
        name,
        verify_with_samples,
    };

    // Archives and compressed streams (ZIP also covers jar, apk, docx, odt, epub).
    if has(b"PK\x03\x04", 0) || has(b"PK\x05\x06", 0) || has(b"PK\x07\x08", 0) {
        return Some(fmt("ZIP", true));
    }
    let table: &[(&[u8], &str, bool)] = &[
        (b"Rar!\x1a\x07", "RAR", true),
        (b"7z\xbc\xaf\x27\x1c", "7-Zip", true),
        (b"\x1f\x8b", "gzip", false),
    ];
    for &(signature, name, verify) in table {
        if has(signature, 0) {
            return Some(fmt(name, verify));
        }
    }
    if has(b"BZh", 0) && header.get(3).is_some_and(|b| (b'1'..=b'9').contains(b)) {
        return Some(fmt("bzip2", false));
    }
    let table: &[(&[u8], &str, bool)] = &[
        (b"\xfd7zXZ\x00", "xz", false),
        (b"LZIP", "lzip", false),
        (b"\x04\x22\x4d\x18", "LZ4", false),
        (b"\x28\xb5\x2f\xfd", "Zstandard", false),
        (b"MSCF\x00\x00\x00\x00", "CAB", true),
        (b"\xed\xab\xee\xdb", "RPM", true),
        (b"!<arch>\ndebian", "Debian package", true),
        // Images.
        (b"\xff\xd8\xff", "JPEG", false),
        (b"\x89PNG\r\n\x1a\n", "PNG", false),
        (b"GIF87a", "GIF", false),
        (b"GIF89a", "GIF", false),
    ];
    for &(signature, name, verify) in table {
        if has(signature, 0) {
            return Some(fmt(name, verify));
        }
    }
    if has(b"RIFF", 0) && has(b"WEBP", 8) {
        return Some(fmt("WebP", false));
    }
    if has(b"\xff\x0a", 0) || has(b"\x00\x00\x00\x0cJXL \r\n\x87\n", 0) {
        return Some(fmt("JPEG XL", false));
    }
    // Audio and video. "ftyp" at offset 4 is ISO media: MP4, MOV, M4A, HEIC, AVIF.
    if has(b"ftyp", 4) {
        return Some(fmt("MP4/ISO media", true));
    }
    let table: &[(&[u8], &str, bool)] = &[
        (b"\x1a\x45\xdf\xa3", "Matroska/WebM", true),
        (b"OggS", "Ogg", true),
        (b"fLaC", "FLAC", false),
        (b"ID3", "MP3", true),
    ];
    for &(signature, name, verify) in table {
        if has(signature, 0) {
            return Some(fmt(name, verify));
        }
    }
    if is_mpeg_audio_frame_header(header) {
        return Some(fmt("MPEG audio", false));
    }
    None
}

/// MPEG audio frame header (MP3, MP2, ADTS AAC). The 11-bit sync alone is not
/// enough: a UTF-16LE byte-order mark (FF FE) and 0xFF padding both carry it,
/// and both head highly compressible files. Those two decode as Layer I, which
/// is not accepted here (it is all but extinct, and merely gets compressed);
/// the reserved version, bitrate and sample-rate values are refused as well.
fn is_mpeg_audio_frame_header(header: &[u8]) -> bool {
    let &[first, second, third, ..] = header else {
        return false;
    };
    if first != 0xFF || second & 0xE0 != 0xE0 {
        return false;
    }
    match (second >> 1) & 0x03 {
        // ADTS AAC: 12-bit sync and a defined sampling-frequency index.
        0x00 => second & 0xF0 == 0xF0 && (third >> 2) & 0x0F <= 12,
        // Layer I.
        0x03 => false,
        _ => {
            (second >> 3) & 0x03 != 0x01 // reserved MPEG version
                && third >> 4 != 0x0F // invalid bitrate index
                && (third >> 2) & 0x03 != 0x03 // reserved sample rate
        }
    }
}

/// The format the data file's header names as already compressed; `None`
/// when it names none.
pub(crate) fn already_compressed_format_from_file(
    input: &mut File,
) -> Result<Option<DetectedFormat>, String> {
    const READ_ERROR: &str = "Read Error: Failed while reading input file.";
    input
        .seek(SeekFrom::Start(0))
        .map_err(|_| READ_ERROR.to_string())?;
    let mut header = Zeroizing::new([0u8; FORMAT_HEADER_SIZE]);
    let mut filled = 0;
    while filled < FORMAT_HEADER_SIZE {
        match input.read(&mut header[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(READ_ERROR.to_string()),
        }
    }
    Ok(detect_compressed_format(&header[..filled]))
}

#[cfg(test)]
pub(crate) fn already_compressed_format(
    data_file_path: &Path,
) -> Result<Option<DetectedFormat>, String> {
    let open_error = format!(
        "Failed to open file for compression: {}",
        crate::common::display_safe_path(data_file_path)
    );
    let mut input = open_binary_input_or_throw(data_file_path, &open_error)?;
    already_compressed_format_from_file(&mut input)
}

/// True when two-stage stratified interior sampling (8 initial 32 KiB windows
/// plus 8 staggered offset windows on prime denominator 67, for inputs >= 2 MiB)
/// saves under 1% overall with no window shrinking by >= 5%, i.e. the file is
/// already compressed or encrypted whatever its header says. Lets a large
/// payload skip a full deflate pass that would be thrown away. A guess:
/// compressible data lying wholly between all 16 sampled windows is missed.
pub(crate) fn sampled_data_looks_incompressible_from_file(
    input: &File,
    input_size: usize,
) -> Result<bool, String> {
    use std::os::unix::fs::FileExt;

    // Two-stage stratified interior sampling at the level the full pass would
    // use. A 32 KiB window is deflate's full sliding window, so each sample
    // compresses about as well as it would in place.
    // - Stage 1 deflates 8 interior windows (256 KiB total) using prime
    //   denominator 67 so strides never lock onto power-of-two block grids or
    //   pin disproportionate weight to a leading header or trailing directory.
    // - Any single window shrinking by >= 5%, or cumulative savings already
    //   guaranteeing >= 1% overall reduction, returns false immediately.
    // - Before declaring a file incompressible, Stage 2 deflates 8 staggered
    //   offset windows in the gaps between Stage 1 (512 KiB across 16 disjoint
    //   windows), catching uneven or heterogeneous layouts whose random
    //   regions happened to cover Stage 1.
    const WINDOW_SIZE: usize = 32 * 1024;
    const STRIDE_DENOM: usize = 67;
    const STAGE1_NUMERATORS: [usize; 8] = [3, 11, 19, 28, 36, 45, 53, 62];
    const STAGE2_NUMERATORS: [usize; 8] = [7, 15, 24, 32, 41, 49, 58, 65];
    const TOTAL_WINDOWS: usize = STAGE1_NUMERATORS.len() + STAGE2_NUMERATORS.len();
    const TOTAL_SAMPLED_SIZE: usize = WINDOW_SIZE * TOTAL_WINDOWS;
    const STAGE1_SAMPLED_SIZE: usize = WINDOW_SIZE * STAGE1_NUMERATORS.len();
    // Sampling a file not much bigger than the combined sample saves nothing:
    // 16 * 32 KiB * 4 = 2 MiB, strictly above Bluesky's 2,000,000-byte
    // default-mode compatibility ceiling, with all 16 windows disjoint.
    const _: () = assert!(TOTAL_SAMPLED_SIZE * 4 == SAMPLE_BYPASS_MIN_SIZE);
    if input_size < SAMPLE_BYPASS_MIN_SIZE {
        return Ok(false);
    }

    // Plaintext, zeroed on every path out. (The deflated side is zeroed on
    // release by the binary's wipe_alloc allocator.)
    let sample_level = select_compression_level(input_size);
    let mut window = Zeroizing::new(vec![0u8; WINDOW_SIZE]);
    const SINGLE_WINDOW_COMPRESSIBLE_MAX: usize = WINDOW_SIZE - WINDOW_SIZE / 20;
    const INCOMPRESSIBLE_TOTAL_FLOOR: usize = TOTAL_SAMPLED_SIZE - TOTAL_SAMPLED_SIZE / 100;
    // Upper bound on raw-deflate output for a single 32 KiB window (an RFC 1951
    // stored block adds 5 bytes).
    const MAX_WINDOW_PRODUCED: usize = WINDOW_SIZE + 64;
    let span = input_size - WINDOW_SIZE;
    let mut deflated_size = 0usize;
    let mut windows_completed = 0usize;

    let mut sample_stage = |numerators: &[usize],
                            deflated_size: &mut usize,
                            windows_completed: &mut usize|
     -> Result<bool, String> {
        for &k in numerators {
            check_cancellation()?;
            let offset = (span / STRIDE_DENOM) * k + ((span % STRIDE_DENOM) * k) / STRIDE_DENOM;
            input
                .read_exact_at(&mut window, offset as u64)
                .map_err(|_| "Read Error: Failed while reading input file.".to_string())?;
            let mut encoder = flate2::write::DeflateEncoder::new(
                Vec::with_capacity(WINDOW_SIZE + 1024),
                sample_level,
            );
            encoder
                .write_all(&window)
                .map_err(|_| "zlib: deflate failed".to_string())?;
            let produced = encoder
                .finish()
                .map_err(|_| "zlib: deflate finalize failed".to_string())?
                .len();
            if produced <= SINGLE_WINDOW_COMPRESSIBLE_MAX {
                return Ok(false);
            }
            *deflated_size += produced;
            *windows_completed += 1;
            let remaining_windows = TOTAL_WINDOWS - *windows_completed;
            if *deflated_size + remaining_windows * MAX_WINDOW_PRODUCED < INCOMPRESSIBLE_TOTAL_FLOOR
            {
                return Ok(false);
            }
        }
        Ok(true)
    };

    if !sample_stage(&STAGE1_NUMERATORS, &mut deflated_size, &mut windows_completed)? {
        return Ok(false);
    }
    if deflated_size < STAGE1_SAMPLED_SIZE - STAGE1_SAMPLED_SIZE / 100 {
        return Ok(false);
    }
    if !sample_stage(&STAGE2_NUMERATORS, &mut deflated_size, &mut windows_completed)? {
        return Ok(false);
    }
    Ok(deflated_size >= INCOMPRESSIBLE_TOTAL_FLOOR)
}

#[cfg(test)]
pub(crate) fn sampled_data_looks_incompressible(
    input_path: &Path,
    input_size: usize,
) -> Result<bool, String> {
    if input_size < SAMPLE_BYPASS_MIN_SIZE {
        return Ok(false);
    }
    let input = open_binary_input_or_throw(
        input_path,
        &format!(
            "Failed to open file for compression: {}",
            crate::common::display_safe_path(input_path)
        ),
    )?;
    sampled_data_looks_incompressible_from_file(&input, input_size)
}

/// Why a large default-mode payload skips compression, as the result text of
/// the "Compressing data file" step; `None` when it should be compressed.
/// - Disabled when storing the raw file would exceed the output cap.
/// - Below `SAMPLE_BYPASS_MIN_SIZE` (2 MiB), always compress in full.
/// - Above `FORMAT_BYPASS_MIN_SIZE` (10 MiB), unambiguous compressed-stream
///   headers skip directly; container/tag headers that may enclose uncompressed
///   payloads are verified by sampling first.
/// - Between the two thresholds, or when the header is unrecognized, staggered
///   sampling decides.
pub(crate) fn compression_bypass_reason_from_file(
    input: &mut File,
    source_data_size: usize,
    max_raw_stored_size: usize,
) -> Result<Option<String>, String> {
    if source_data_size > max_raw_stored_size {
        return Ok(None);
    }
    if source_data_size < SAMPLE_BYPASS_MIN_SIZE {
        return Ok(None);
    }
    if source_data_size > FORMAT_BYPASS_MIN_SIZE {
        if let Some(detected) = already_compressed_format_from_file(input)? {
            if !detected.verify_with_samples
                || sampled_data_looks_incompressible_from_file(input, source_data_size)?
            {
                return Ok(Some(format!(
                    "skipped (file header shows {} data, already compressed).",
                    detected.name
                )));
            }
            return Ok(None);
        }
    }
    if sampled_data_looks_incompressible_from_file(input, source_data_size)? {
        return Ok(Some(
            "skipped (samples of the file do not compress).".to_string(),
        ));
    }
    Ok(None)
}

#[cfg(test)]
pub(crate) fn compression_bypass_reason(
    data_file_path: &Path,
    source_data_size: usize,
    max_raw_stored_size: usize,
) -> Result<Option<String>, String> {
    if source_data_size > max_raw_stored_size || source_data_size < SAMPLE_BYPASS_MIN_SIZE {
        return Ok(None);
    }
    let mut input = open_binary_input_or_throw(
        data_file_path,
        &format!(
            "Failed to open file for compression: {}",
            crate::common::display_safe_path(data_file_path)
        ),
    )?;
    compression_bypass_reason_from_file(&mut input, source_data_size, max_raw_stored_size)
}

/// Passes the deflate stream through to the staging file while it fits
/// `max_stream_size` bytes. The write that would take it past the limit is
/// swallowed, with everything after it, and `reached_limit` is set; `written`
/// keeps counting, so it stays a lower bound on the whole stream's size.
struct LimitedStreamWriter {
    inner: OutputFileWriter,
    written: usize,
    max_stream_size: usize,
    reached_limit: bool,
}

impl Write for LimitedStreamWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.written = self.written.saturating_add(buf.len());
        if self.written > self.max_stream_size {
            self.reached_limit = true;
        }
        if self.reached_limit {
            return Ok(buf.len());
        }
        // All of it, so `written` counts each byte exactly once.
        self.inner.write_all(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A stream-size limit that never binds. Production callers always pass a
/// real limit (input size - 1, or the platform budget); tests use this.
#[cfg(test)]
pub(crate) const NO_STREAM_LIMIT: usize = usize::MAX;
/// RFC 1950's Adler-32 trailer, which follows every slice of the parallel path.
const ZLIB_TRAILER_SIZE: usize = 4;
/// The smallest zlib stream there is: header, one final empty fixed-Huffman
/// block (2 bytes), trailer. A limit below it is exceeded before any input is
/// read.
const ZLIB_MIN_STREAM_SIZE: usize = 2 + 2 + ZLIB_TRAILER_SIZE;

/// Every compression function here emits a standard zlib stream held to
/// `max_stream_size` bytes, framing included, and abandons one that would
/// exceed it as soon as that is certain (mirrors the C++ `CompressResult`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CompressOutcome {
    /// The whole stream fits the limit.
    Compressed,
    /// The stream would be larger than the limit; nothing usable was kept.
    /// `stream_size_at_least` is a proven lower bound on its full size, always
    /// above the limit, and only as tight as the point where compression
    /// stopped.
    OverLimit { stream_size_at_least: usize },
}

/// A stream that would not fit `max_stream_size`; `observed` is how much of it
/// was already known to exist when compression stopped.
fn over_limit(max_stream_size: usize, observed: usize) -> CompressOutcome {
    CompressOutcome::OverLimit {
        stream_size_at_least: max_stream_size
            .saturating_add(1)
            .max(ZLIB_MIN_STREAM_SIZE)
            .max(observed),
    }
}

/// Result of `try_zlib_compress_file_to_memory`.
pub(crate) enum MemoryCompress {
    Compressed(Zeroizing<Vec<u8>>),
    OverLimit { stream_size_at_least: usize },
    /// The input takes the staged path.
    NeedsStaging,
}

/// Two tiers. The "maximum compression" tier that used to sit here is not worth
/// paying for: measured on a 150 MB mixed-binary corpus, zlib level 9 took
/// 19.4 s for 58,100,237 bytes against 6.3 s for 58,360,140 at level 6 -- 3.1x
/// the time for 0.45% smaller output. Very large inputs drop to fastest so a
/// conceal stays bounded in time.
///
/// The C++ reference additionally caps a whole-buffer libdeflate fast path at
/// 128 MiB (peak RSS and an uninterruptible window). This port has no such path:
/// `zlib_compress_file_to_path_native` always streams in 2 MiB chunks and checks
/// for cancellation every chunk, so neither bound has an analogue here.
fn select_compression_level(input_size: usize) -> Compression {
    if input_size > 500 * 1024 * 1024 {
        Compression::fast()
    } else {
        Compression::default()
    }
}

// ------------------------- sliced parallel deflate --------------------------
//
// One deflate stream runs on one core, and compression is 95% of a
// default-mode conceal. So an input large enough to be worth the threads is
// cut into fixed 1 MiB slices that are deflated in parallel, pigz-style: each
// slice ends in a sync flush (an empty stored block), so the slices
// concatenate into one valid deflate stream, and their Adler-32s are combined.
// Recovery inflates it like any other zlib stream.
//
// Same level as the streaming path; the output is a fraction of a percent
// larger, because miniz_oxide takes no preset dictionary and each slice starts
// its own window (the C++ reference primes each slice with the 32 KiB before
// it). The bytes depend only on the slice size, never on the thread count.
// Memory is bounded by the slice ring (`deflate_ring_slots`: a slot per thread
// plus spares, each 1 MiB of input plus its output). Slot inputs come from
// `alloc_zeroed` (calloc: fresh mappings are not memset again) and every block
// is wiped in full on release by the binary's wipe_alloc allocator.
const PARALLEL_SLICE_SIZE: usize = 1024 * 1024;
/// Below this one stream takes a fraction of a second at most, and the
/// capacity-bound modes (Bluesky, Reddit, X-Twitter) carry payloads that
/// nearly always sit below it, so their output is unchanged. Matches the C++
/// reference.
const PARALLEL_DEFLATE_MIN_SIZE: usize = 16 * PARALLEL_SLICE_SIZE;
const MAX_DEFLATE_THREADS: usize = 32;
/// Caps the sliced deflate's team, independently of the carrier stages'
/// OMP_NUM_THREADS / OMP_THREAD_LIMIT (read by the C++ carrier_parallel.h).
/// Mirrors the C++ reference's `deflateThreadCount`.
const DEFLATE_THREADS_SETTING: &str = "JDVRIF_DEFLATE_THREADS";

pub(crate) fn available_parallelism_cached() -> usize {
    static CACHED: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CACHED.get_or_init(|| {
        std::thread::available_parallelism().map_or(1, std::num::NonZero::get)
    })
}

/// A positive decimal integer setting, read the way the C++ reference's
/// `carrier_parallel::detail::positiveSetting` reads one (and libgomp reads
/// OMP_THREAD_LIMIT): surrounding C-locale whitespace and a leading '+'
/// allowed, values past `u32::MAX` clamped to it. Empty, zero, signed or
/// trailing text reads as no setting.
fn parse_positive_setting(text: &str) -> Option<usize> {
    let is_space = |byte: u8| matches!(byte, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r');
    let bytes = text.as_bytes();
    let mut at = 0;
    while at < bytes.len() && is_space(bytes[at]) {
        at += 1;
    }
    if at < bytes.len() && bytes[at] == b'+' {
        at += 1;
    }
    let digits_start = at;
    let mut value: u64 = 0;
    while at < bytes.len() && bytes[at].is_ascii_digit() {
        value = value.saturating_mul(10).saturating_add(u64::from(bytes[at] - b'0'));
        at += 1;
    }
    if at == digits_start || value == 0 {
        return None;
    }
    while at < bytes.len() && is_space(bytes[at]) {
        at += 1;
    }
    if at != bytes.len() {
        return None;
    }
    usize::try_from(value.min(u64::from(u32::MAX))).ok()
}

/// The deflate team: the smallest of the setting (when valid), the CPUs this
/// process may run on and MAX_DEFLATE_THREADS. A setting of 1 takes the input
/// off the sliced path altogether.
fn deflate_thread_count_from(setting: Option<&std::ffi::OsStr>, cpus: usize) -> usize {
    let cpus = cpus.clamp(1, MAX_DEFLATE_THREADS);
    setting
        .and_then(std::ffi::OsStr::to_str)
        .and_then(parse_positive_setting)
        .unwrap_or(cpus)
        .clamp(1, cpus)
}

fn deflate_thread_count() -> usize {
    deflate_thread_count_from(
        std::env::var_os(DEFLATE_THREADS_SETTING).as_deref(),
        available_parallelism_cached(),
    )
}

/// Slots in the slice ring for a team of `threads`: one per worker plus a
/// spare half-team (at least two). Matches the C++ reference's
/// `deflateRingSlots`, measured there to keep the former two-per-thread
/// ring's elapsed time (uneven inputs included) for about a fifth less peak
/// RSS; one or two spares in all cost 15-25% on inputs whose slices finish
/// out of order.
fn deflate_ring_slots(threads: usize) -> usize {
    threads + (threads / 2).max(2)
}

const ADLER_BASE: u32 = 65_521;

/// Adler-32 of `data`, as zlib computes it (initial value 1).
fn adler32(data: &[u8]) -> u32 {
    // 5552 is the most bytes whose sums cannot overflow a u32 before reducing.
    let (mut a, mut b) = (1u32, 0u32);
    for chunk in data.chunks(5552) {
        for &byte in chunk {
            a += u32::from(byte);
            b += a;
        }
        a %= ADLER_BASE;
        b %= ADLER_BASE;
    }
    (b << 16) | a
}

/// The Adler-32 of two pieces joined, from each piece's checksum and the
/// second piece's length (zlib's `adler32_combine`).
fn adler32_combine(first: u32, second: u32, second_len: usize) -> u32 {
    const BASE: u64 = ADLER_BASE as u64;
    let remainder = second_len as u64 % BASE;
    let mut sum1 = u64::from(first & 0xffff);
    let mut sum2 = (remainder * sum1) % BASE;
    sum1 += u64::from(second & 0xffff) + BASE - 1;
    sum2 += u64::from(first >> 16) + u64::from(second >> 16) + BASE - remainder;
    if sum1 >= BASE {
        sum1 -= BASE;
    }
    if sum1 >= BASE {
        sum1 -= BASE;
    }
    if sum2 >= BASE << 1 {
        sum2 -= BASE << 1;
    }
    if sum2 >= BASE {
        sum2 -= BASE;
    }
    ((sum2 << 16) | sum1) as u32
}

/// Raw-deflate one slice of a larger stream: ended with a sync flush -- an
/// empty stored block, so the next slice can follow it -- unless it is the
/// `last`, which finishes the stream. `compressor` is reset first, so one can
/// serve every slice a worker takes.
fn deflate_raw_slice(
    compressor: &mut flate2::Compress,
    input: &[u8],
    last: bool,
) -> Result<Vec<u8>, String> {
    use flate2::{FlushCompress, Status};
    compressor.reset();
    let mut out = Vec::with_capacity(input.len() + input.len() / 8 + 1024);
    let flush = if last {
        FlushCompress::Finish
    } else {
        FlushCompress::Sync
    };
    loop {
        let consumed = compressor.total_in() as usize;
        if out.len() == out.capacity() {
            out.reserve(input.len() / 8 + 1024);
        }
        let status = compressor
            .compress_vec(&input[consumed..], &mut out, flush)
            .map_err(|_| "zlib: deflate failed".to_string())?;
        let done = compressor.total_in() as usize == input.len() && out.len() < out.capacity();
        if (last && status == Status::StreamEnd) || (!last && done) {
            return Ok(out);
        }
    }
}

/// The sliced parallel form of `zlib_compress_file_to_path_from_file`, with the
/// same result contract.
pub(crate) fn parallel_deflate_file_to_path_from_file(
    input: &mut File,
    output_stage: &StagingFile,
    expected_input_size: usize,
    max_stream_size: usize,
    threads: usize,
) -> Result<CompressOutcome, String> {
    use std::os::unix::fs::FileExt;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Condvar, Mutex, MutexGuard};
    use std::time::Duration;

    fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
        mutex
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    let level = select_compression_level(expected_input_size);
    if expected_input_size == 0 {
        return Err("Internal Error: Empty parallel deflate input.".to_string());
    }
    if max_stream_size < ZLIB_MIN_STREAM_SIZE {
        return Err("Internal Error: Parallel deflate limit below a zlib stream.".to_string());
    }
    input
        .seek(SeekFrom::Start(0))
        .map_err(|_| "Read Error: Failed while reading input file.".to_string())?;
    let mut output = OutputFile::open_staging(output_stage, 64 * 1024)?;

    // RFC 1950 header: CMF 0x78 (deflate, 32 KiB window), then FLG carrying
    // the level hint and no preset dictionary.
    let header = [
        0x78u8,
        if level == Compression::fast() {
            0x01
        } else {
            0x9C
        },
    ];
    output.write(&header, WRITE_COMPLETE_ERROR)?;

    // One team for the whole file, pipelined through a ring of slice slots.
    // A worker claims the next slice and concurrently reads it in via pread(2)
    // (with no cross-slice preset dictionary, so each slice is self-contained
    // and cannot mismatch a preceding slice on concurrent in-place edits),
    // deflates it with the compressor it set up once, then writes out every
    // finished slice at the head of the ring (in stream order, under the writer
    // lock). Reads and writes overlap other workers' deflating, and a slow slice
    // only holds up the slots behind it, not a whole window. With spare slots
    // past one per thread (deflate_ring_slots), a worker waits for a free slot
    // only when the slice at the head is still being deflated. A slot's
    // buffers are moved out while its slice is deflated, so the slot lock is
    // never held across a deflate.
    #[derive(Default)]
    struct Slot {
        // Plaintext, zeroed on every path out. (The deflated slices are zeroed
        // on release by the binary's wipe_alloc allocator, like flate2's own
        // state.)
        input: Zeroizing<Vec<u8>>,
        length: usize,
        deflated: Option<(Vec<u8>, u32)>,
    }
    struct Writer {
        output: OutputFile,
        written: usize,
        adler: u32,
        // Set by the drain that finds the limit exceeded: the stream reached
        // at least this size.
        observed: usize,
    }

    let threads = threads.max(1);
    let total_slices = expected_input_size.div_ceil(PARALLEL_SLICE_SIZE);
    let slot_count = total_slices.min(deflate_ring_slots(threads)).max(1);
    // While a tight limit can still be overrun, only a small batch of slices
    // may run ahead of the write head. One incompressible 1 MiB slice can
    // settle the result, and the rest of a full ring would be deflated for
    // nothing. Once that batch has been written within the limit, the ring
    // opens fully, so a large but compressible input still gets every thread.
    // Limits larger than the whole ring, including every default-mode limit,
    // never see the batch.
    let initial_window = slot_count.min(max_stream_size / PARALLEL_SLICE_SIZE + 2);
    // How far past the write head a slice may be claimed.
    let claim_window = |next_written: usize| {
        if next_written >= initial_window {
            slot_count
        } else {
            initial_window
        }
    };
    // The Adler-32 trailer still follows every slice, so slices may fill the
    // stream only up to this: a whole stream that fits the limit never fails
    // the check, and one that does not fails at the first slice that proves it.
    let slice_limit = max_stream_size - ZLIB_TRAILER_SIZE;
    let slots: Vec<Mutex<Slot>> = (0..slot_count)
        .map(|_| Mutex::new(Slot::default()))
        .collect();
    let input_ref: &File = input;
    let next_read = AtomicUsize::new(0);
    let writer = Mutex::new(Writer {
        output,
        written: header.len(),
        adler: 1,
        observed: 0,
    });
    struct DrainState {
        next_written: usize,
        draining: bool,
    }
    let drain_state = Mutex::new(DrainState {
        next_written: 0,
        draining: false,
    });
    let slot_freed = Condvar::new();
    let failed = AtomicBool::new(false);
    let exceeded = AtomicBool::new(false);
    let first_error: Mutex<Option<String>> = Mutex::new(None);
    let stopping = || {
        failed.load(Ordering::Relaxed)
            || exceeded.load(Ordering::Relaxed)
            || check_cancellation().is_err()
    };

    // Raises a stop flag under the drain_state lock and wakes every worker
    // waiting for a slot. claim_slice checks the flags under the same lock
    // before each wait, so none can miss the wakeup and sleep out its timeout.
    let stop_and_wake = |flag: &AtomicBool| {
        {
            let _state = lock(&drain_state);
            flag.store(true, Ordering::Relaxed);
        }
        slot_freed.notify_all();
    };

    // A claimed slice: its index, its buffer (moved out of the slot) and the
    // length read into it.
    type Claimed = (usize, Zeroizing<Vec<u8>>, usize);
    // Claims and reads the next slice concurrently via pread(2); None once
    // there is none or the run is stopping.
    let claim_slice = || -> Result<Option<Claimed>, String> {
        if stopping() {
            return Ok(None);
        }
        let index = next_read.fetch_add(1, Ordering::Relaxed);
        if index >= total_slices {
            return Ok(None);
        }
        {
            // The slot is free once the slice slot_count before has been
            // written. Within a tight limit's initial batch the window is
            // narrower still; the drain wakes waiters after every slice, so
            // they see it widen.
            let mut state = lock(&drain_state);
            while index >= state.next_written + claim_window(state.next_written) {
                if stopping() {
                    return Ok(None);
                }
                // Woken by the drain, the limit being exceeded or a failure;
                // the timeout notices Ctrl+C, which a signal handler cannot
                // notify.
                state = slot_freed
                    .wait_timeout(state, Duration::from_millis(20))
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .0;
                if stopping() {
                    return Ok(None);
                }
            }
        }
        let mut buffer = std::mem::take(&mut lock(&slots[index % slot_count]).input);
        let start = index * PARALLEL_SLICE_SIZE;
        let length = PARALLEL_SLICE_SIZE.min(expected_input_size - start);
        if buffer.len() < length {
            *buffer = vec![0u8; PARALLEL_SLICE_SIZE];
        }
        input_ref
            .read_exact_at(&mut buffer[..length], start as u64)
            .map_err(|_| "Read Error: Input file changed while compressing.".to_string())?;
        Ok(Some((index, buffer, length)))
    };

    // Writes every finished slice at the head of the ring, in order. Only one
    // worker runs this at a time (owning `draining` under drain_state), so
    // peers finishing other slices never block behind disk I/O and go straight
    // back to claim_slice(). Not after a failure or once the limit is exceeded:
    // the output is abandoned, so `draining` stays set and no later slice is
    // written.
    let drain = || -> Result<(), String> {
        let mut writer = lock(&writer);
        while !failed.load(Ordering::Relaxed) && !exceeded.load(Ordering::Relaxed) {
            let (length, (deflated, slice_adler)) = {
                let mut state = lock(&drain_state);
                if state.next_written == total_slices {
                    state.draining = false;
                    return Ok(());
                }
                let index = state.next_written;
                let mut slot = lock(&slots[index % slot_count]);
                match slot.deflated.take() {
                    Some(result) => (slot.length, result),
                    None => {
                        state.draining = false;
                        return Ok(());
                    }
                }
            };
            // The stream only grows, so once the slices so far plus the
            // trailer pass the limit, the result is decided. Nothing past the
            // limit is written, and stop_and_wake ends the queued work and
            // wakes every worker waiting for a slot.
            if deflated.len() > slice_limit - writer.written {
                writer.observed = writer.written + deflated.len() + ZLIB_TRAILER_SIZE;
                stop_and_wake(&exceeded);
                return Ok(());
            }
            writer.adler = adler32_combine(writer.adler, slice_adler, length);
            writer.written += deflated.len();
            writer.output.write(&deflated, WRITE_COMPLETE_ERROR)?;
            lock(&drain_state).next_written += 1;
            slot_freed.notify_all();
        }
        Ok(())
    };

    let deflate_slices = || -> Result<(), String> {
        // Set up on the first slice this worker claims: workers that never get
        // one (the run stopped, or a tight limit's initial batch kept them
        // waiting) never build a compressor.
        let mut compressor: Option<flate2::Compress> = None;
        while let Some((index, buffer, length)) = claim_slice()? {
            // The run may have been settled while this slice was being read.
            if stopping() {
                return Ok(());
            }
            let compressor = compressor.get_or_insert_with(|| flate2::Compress::new(level, false));
            let data = &buffer[..length];
            let deflated = deflate_raw_slice(compressor, data, index + 1 == total_slices)?;
            let slice_adler = adler32(data);
            {
                let mut slot = lock(&slots[index % slot_count]);
                slot.input = buffer;
                slot.length = length;
                slot.deflated = Some((deflated, slice_adler));
            }
            let should_drain = {
                let mut state = lock(&drain_state);
                if !state.draining
                    && !failed.load(Ordering::Relaxed)
                    && !exceeded.load(Ordering::Relaxed)
                    && state.next_written < total_slices
                    && lock(&slots[state.next_written % slot_count])
                        .deflated
                        .is_some()
                {
                    state.draining = true;
                    true
                } else {
                    false
                }
            };
            if should_drain {
                drain()?;
            }
        }
        Ok(())
    };
    // A failure stops the others at once -- including any waiting for a slot
    // behind a slice that will now never be written. The first error wins.
    let work = || {
        if let Err(error) = deflate_slices() {
            lock(&first_error).get_or_insert(error);
            stop_and_wake(&failed);
        }
    };
    let workers = threads.min(total_slices);
    if workers <= 1 {
        work();
    } else {
        std::thread::scope(|scope| {
            // Creation failure only reduces parallelism. The caller and any
            // started workers drain the same queue; scope joins them before
            // results are read or plaintext buffers are released.
            for _ in 1..workers {
                if std::thread::Builder::new()
                    .spawn_scoped(scope, work)
                    .is_err()
                {
                    break;
                }
            }
            work();
        });
    }
    check_cancellation()?;
    if let Some(error) = first_error
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
    {
        return Err(error);
    }
    if exceeded.into_inner() {
        // `observed` was set by the draining worker; the scope's join orders
        // it before this read.
        let observed = writer
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .observed;
        return Ok(over_limit(max_stream_size, observed));
    }
    if drain_state
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .next_written
        != total_slices
    {
        return Err("zlib: deflate failed".to_string());
    }

    let mut trailing = Zeroizing::new([0u8; 1]);
    if input_ref
        .read_at(&mut trailing[..], expected_input_size as u64)
        .map_err(|_| "Read Error: Failed while compressing input file.".to_string())?
        != 0
    {
        return Err("Read Error: Input file changed while compressing.".to_string());
    }

    let Writer {
        mut output,
        written,
        adler,
        ..
    } = writer
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // Every slice reserved room for the trailer.
    if ZLIB_TRAILER_SIZE > max_stream_size - written {
        return Err("Internal Error: Parallel deflate overran its limit.".to_string());
    }
    output.write(&adler.to_be_bytes(), WRITE_COMPLETE_ERROR)?;
    // Intermediate stage file, so no fsync -- but the close is checked so a
    // deferred write error cannot pass for a complete compressed payload.
    output.close(WRITE_COMPLETE_ERROR, false)?;
    check_cancellation()?;
    Ok(CompressOutcome::Compressed)
}

#[cfg(test)]
pub(crate) fn parallel_deflate_file_to_path(
    input_path: &Path,
    output_stage: &StagingFile,
    expected_input_size: usize,
    max_stream_size: usize,
    threads: usize,
) -> Result<CompressOutcome, String> {
    let mut input = open_binary_input_or_throw(
        input_path,
        &format!(
            "Failed to open file for compression: {}",
            crate::common::display_safe_path(input_path)
        ),
    )?;
    parallel_deflate_file_to_path_from_file(
        &mut input,
        output_stage,
        expected_input_size,
        max_stream_size,
        threads,
    )
}

/// Writes the zlib stream of `input` to `output_stage`, held to
/// `max_stream_size` bytes. On `OverLimit` the stage holds no usable stream,
/// nothing past the limit was written to it, and the rest of the file was not
/// deflated. Callers that would store the input uncompressed when compression
/// does not shrink it pass `expected_input_size - 1`.
pub(crate) fn zlib_compress_file_to_path_from_file(
    input: &mut File,
    output_stage: &StagingFile,
    expected_input_size: usize,
    max_stream_size: usize,
) -> Result<CompressOutcome, String> {
    // No zlib stream is that small: settled without reading anything.
    if max_stream_size < ZLIB_MIN_STREAM_SIZE {
        return Ok(over_limit(max_stream_size, 0));
    }
    // Anything big enough to be worth the threads is deflated in parallel
    // slices; small inputs, and everything on a single core, take one stream.
    let threads = deflate_thread_count();
    if threads >= 2 && expected_input_size >= PARALLEL_DEFLATE_MIN_SIZE {
        return parallel_deflate_file_to_path_from_file(
            input,
            output_stage,
            expected_input_size,
            max_stream_size,
            threads,
        );
    }
    zlib_single_stream_compress_from_file(input, output_stage, expected_input_size, max_stream_size)
}

struct LimitedMemoryWriter {
    buf: Zeroizing<Vec<u8>>,
    written: usize,
    max_stream_size: usize,
    reached_limit: bool,
}

impl Write for LimitedMemoryWriter {
    fn write(&mut self, chunk: &[u8]) -> std::io::Result<usize> {
        self.written = self.written.saturating_add(chunk.len());
        if self.written > self.max_stream_size {
            self.reached_limit = true;
        }
        if self.reached_limit {
            return Ok(chunk.len());
        }
        if self.buf.len() + chunk.len() > self.buf.capacity() {
            let new_cap = (self.buf.capacity() * 2).max(self.buf.len() + chunk.len());
            let mut grown = Zeroizing::new(Vec::with_capacity(new_cap));
            grown.extend_from_slice(&self.buf);
            self.buf = grown;
        }
        self.buf.extend_from_slice(chunk);
        Ok(chunk.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// For inputs below `PARALLEL_DEFLATE_MIN_SIZE` (16 MiB), deflates directly into
/// a wiped in-memory buffer without creating, writing, and re-reading a
/// `StagingFile` inode, held to `max_stream_size` bytes. The input streams
/// through in 2 MiB chunks, so a stream that passes the limit stops reading
/// at the next chunk. Returns `NeedsStaging` (output untouched) for larger
/// inputs.
pub(crate) fn try_zlib_compress_file_to_memory(
    input: &mut File,
    expected_input_size: usize,
    max_stream_size: usize,
) -> Result<MemoryCompress, String> {
    let over = |observed: usize| MemoryCompress::OverLimit {
        stream_size_at_least: max_stream_size
            .saturating_add(1)
            .max(ZLIB_MIN_STREAM_SIZE)
            .max(observed),
    };
    // No zlib stream is that small: settled without reading anything.
    if max_stream_size < ZLIB_MIN_STREAM_SIZE {
        return Ok(over(0));
    }
    if expected_input_size >= PARALLEL_DEFLATE_MIN_SIZE {
        return Ok(MemoryCompress::NeedsStaging);
    }

    input
        .seek(SeekFrom::Start(0))
        .map_err(|_| "Read Error: Failed while reading input file.".to_string())?;

    let initial_cap = max_stream_size
        .min(expected_input_size + (expected_input_size >> 3) + 64);
    let writer = LimitedMemoryWriter {
        buf: Zeroizing::new(Vec::with_capacity(initial_cap)),
        written: 0,
        max_stream_size,
        reached_limit: false,
    };
    let mut encoder = ZlibEncoder::new(writer, select_compression_level(expected_input_size));

    let chunk_size = (2 * 1024 * 1024).min(expected_input_size.max(1));
    let mut in_chunk = Zeroizing::new(vec![0u8; chunk_size]);
    let mut input_left = expected_input_size;
    while input_left > 0 {
        check_cancellation()?;
        let got = input_left.min(in_chunk.len());
        input
            .read_exact(&mut in_chunk[..got])
            .map_err(|_| "Read Error: Input file changed while compressing.".to_string())?;
        encoder
            .write_all(&in_chunk[..got])
            .map_err(|_| "zlib: deflate failed".to_string())?;
        input_left -= got;
        check_cancellation()?;
        if encoder.get_ref().reached_limit {
            return Ok(over(encoder.get_ref().written));
        }
    }

    let mut trailing = [0u8; 1];
    if input
        .read(&mut trailing)
        .map_err(|_| "Read Error: Failed while compressing input file.".to_string())?
        != 0
    {
        return Err("Read Error: Input file changed while compressing.".to_string());
    }

    let writer = encoder
        .finish()
        .map_err(|_| "zlib: deflate finalize failed".to_string())?;
    check_cancellation()?;
    if writer.reached_limit {
        return Ok(over(writer.written));
    }
    Ok(MemoryCompress::Compressed(writer.buf))
}

fn zlib_single_stream_compress_from_file(
    input: &mut File,
    output_stage: &StagingFile,
    expected_input_size: usize,
    max_stream_size: usize,
) -> Result<CompressOutcome, String> {
    input
        .seek(SeekFrom::Start(0))
        .map_err(|_| "Read Error: Failed while reading input file.".to_string())?;
    // output_stage is a StagingFile: link-free already, so a failure part way
    // through leaves nothing behind for a cleanup guard to remove.
    // The OutputFile buffer is zeroed on drop: whole deflate blocks bypass it,
    // short tails pass through it.
    let output_file = OutputFile::open_staging(output_stage, 64 * 1024)?;

    // Read straight from the file: the 2 MiB chunks below would bypass a
    // BufReader's buffer anyway, and short reads would leave plaintext in it.
    let reader = input;
    // The stream only grows, and flate2's output already carries the zlib
    // framing. Once it would pass the limit the result is decided; nothing
    // past the limit is written.
    let writer = LimitedStreamWriter {
        inner: OutputFileWriter::new(output_file),
        written: 0,
        max_stream_size,
        reached_limit: false,
    };
    let mut encoder = ZlibEncoder::new(writer, select_compression_level(expected_input_size));

    // Deflate is not encryption, and this window holds the payload as raw
    // plaintext, so it is zeroed on every path out rather than merely dropped --
    // matching the WipeBytesGuard the C++ reference puts on its in_chunk. (The
    // compressed side: the OutputFile buffer is zeroed, and flate2's internal
    // buffers are zeroed on release by the binary's wipe_alloc allocator.)
    let chunk_size = (2 * 1024 * 1024).min(expected_input_size.max(1));
    let mut in_chunk = Zeroizing::new(vec![0u8; chunk_size]);
    let mut input_left = expected_input_size;
    while input_left > 0 {
        check_cancellation()?;
        let got = input_left.min(in_chunk.len());
        reader
            .read_exact(&mut in_chunk[..got])
            .map_err(|_| "Read Error: Input file changed while compressing.".to_string())?;
        encoder
            .write_all(&in_chunk[..got])
            .map_err(|_| WRITE_COMPLETE_ERROR.to_string())?;
        input_left -= got;
        check_cancellation()?;
        if encoder.get_ref().reached_limit {
            return Ok(over_limit(max_stream_size, encoder.get_ref().written));
        }
    }

    let mut trailing = [0u8; 1];
    if reader
        .read(&mut trailing)
        .map_err(|_| "Read Error: Failed while compressing input file.".to_string())?
        != 0
    {
        return Err("Read Error: Input file changed while compressing.".to_string());
    }

    let writer = encoder
        .finish()
        .map_err(|_| "zlib: deflate finalize failed".to_string())?;
    // Intermediate stage file, so no fsync -- but the close is checked so a
    // deferred write error cannot pass for a complete compressed payload.
    if writer.reached_limit {
        return Ok(over_limit(max_stream_size, writer.written));
    }
    writer
        .inner
        .into_inner()
        .close(WRITE_COMPLETE_ERROR, false)?;
    check_cancellation()?;
    Ok(CompressOutcome::Compressed)
}

#[cfg(test)]
pub(crate) fn zlib_compress_file_to_path_native(
    input_path: &Path,
    output_stage: &StagingFile,
    expected_input_size: usize,
    max_stream_size: usize,
) -> Result<CompressOutcome, String> {
    let mut input = open_binary_input_or_throw(
        input_path,
        &format!(
            "Failed to open file for compression: {}",
            crate::common::display_safe_path(input_path)
        ),
    )?;
    zlib_compress_file_to_path_from_file(
        &mut input,
        output_stage,
        expected_input_size,
        max_stream_size,
    )
}

/// A fresh 128-bit recovery KEY: 16 random bytes, never all zero (D1).
pub(crate) fn generate_recovery_key() -> Result<RecoveryKey, String> {
    let mut secret = Zeroizing::new([0u8; 16]);
    crate::crypto::lock_secret_slice(&secret[..]);
    while secret.iter().all(|&b| b == 0) {
        randombytes_into(&mut secret[..])
            .map_err(|_| "CSPRNG Error: Failed to generate recovery KEY.".to_string())?;
    }
    let key = RecoveryKey(*secret);
    crate::crypto::lock_secret_slice(&key.0);
    Ok(key)
}

// ---------------------------------------------------------------------------
// Conceal progress report (mirrors the C++ conceal.cpp helpers string for
// string). Each step prints its label on its own line
// before the work starts (flushed, so a slow step shows what it is waiting
// on), then its result on the next line, indented under a tick, when it ends.
// ---------------------------------------------------------------------------

const STEP_DONE: &str = " \u{2713}";
const STEP_FAILED: &str = " \u{2717}";
pub(crate) const ENCRYPTION_RESULT: &str =
    "XChaCha20-Poly1305, 256-bit key derived by Argon2id from the 128-bit recovery KEY.";
const KIB: usize = 1024;
const MIB: usize = KIB * KIB;

/// Writes `text` to stdout without retrying `EINTR` once a cancellation signal
/// is pending (unlike `println!`, whose `LineWriter::write_all` retries `EINTR`
/// unconditionally and would stop a background `stty tostop` job a second time
/// on `SIGTTOU` after `kill %1`).
pub(crate) fn write_stdout_cancellable(text: &str) {
    let _ = std::io::stdout().lock().flush();
    let _ = write_all_to_stdout_fd(text.as_bytes());
}

pub(crate) fn begin_step(label: &str) {
    write_stdout_cancellable(&format!("{label}...\n"));
}

pub(crate) fn end_step(result: &str) {
    write_stdout_cancellable(&format!("{STEP_DONE} {result}\n"));
}

pub(crate) fn fail_step(result: &str) {
    write_stdout_cancellable(&format!("{STEP_FAILED} {result}\n"));
}

// The compress step for a large data file shows a wait note on its result
// line, on a terminal only (a log gets just the result). When the step ends,
// the cursor goes back to the start of the note, rows included when it
// wrapped, and the note is cleared and replaced by the result.
const LARGE_FILE_WAIT: &str =
    " Please wait. Larger data files will take longer to complete this process.";

/// No note when compression is skipped: the step then ends at once.
#[must_use]
pub(crate) fn begin_compress_step(data_size: usize, bypass_compression: bool) -> bool {
    use std::io::IsTerminal;
    begin_step("Compressing data file");
    if bypass_compression || data_size <= LARGE_FILE_SIZE || !std::io::stdout().is_terminal() {
        return false;
    }
    let mut out = std::io::stdout().lock();
    let _ = write!(out, "{LARGE_FILE_WAIT}");
    let _ = out.flush();
    true
}

pub(crate) fn clear_compress_wait(wait_shown: bool) {
    if !wait_shown {
        return;
    }
    let mut columns = 80usize;
    // SAFETY: TIOCGWINSZ fills a winsize owned by this frame.
    let mut window: libc::winsize = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut window) } == 0
        && window.ws_col > 0
    {
        columns = usize::from(window.ws_col);
    }
    let rows_up = (LARGE_FILE_WAIT.len() - 1) / columns;
    let mut out = std::io::stdout().lock();
    if rows_up > 0 {
        let _ = write!(out, "\x1b[{rows_up}A");
    }
    let _ = write!(out, "\r\x1b[J");
    let _ = out.flush();
}

pub(crate) fn end_compress_step(wait_shown: bool, result: &str) {
    clear_compress_wait(wait_shown);
    end_step(result);
}

/// Tenths rounded half-up in integers without multiplying `bytes` directly by
/// 10, so large sizes cannot overflow `usize`.
fn rounded_tenths(bytes: usize, unit: usize) -> usize {
    (bytes / unit) * 10 + ((bytes % unit) * 10 + unit / 2) / unit
}

/// "843 bytes", "512KiB", "14.2MiB".
/// "784.4" from 7844 tenths; a zero tenth is dropped, so 6170 is "617".
fn tenths_text(tenths: usize, unit: &str) -> String {
    if tenths.is_multiple_of(10) {
        format!("{}{unit}", tenths / 10)
    } else {
        format!("{}.{}{unit}", tenths / 10, tenths % 10)
    }
}

pub(crate) fn format_size(bytes: usize) -> String {
    if bytes < KIB {
        return format!("{bytes} byte{}", if bytes == 1 { "" } else { "s" });
    }
    if bytes < MIB {
        return format!("{}KiB", bytes / KIB);
    }
    // Tenths rounded half-up in integers, matching the C++ digits exactly.
    tenths_text(rounded_tenths(bytes, MIB), "MiB")
}

/// `format_size` with one decimal for KiB too, e.g. "784.4KiB" (but "617KiB"),
/// for the output image size. A value that rounds up to 1024KiB is shown as "1MiB".
pub(crate) fn format_size_precise(bytes: usize) -> String {
    if bytes < KIB {
        return format_size(bytes);
    }
    if bytes < MIB {
        let kib_tenths = rounded_tenths(bytes, KIB);
        if kib_tenths < KIB * 10 {
            return tenths_text(kib_tenths, "KiB");
        }
    }
    tenths_text(rounded_tenths(bytes, MIB), "MiB")
}

/// Whole percent, rounded down, as "37%"; a nonzero share under 1% is "<1%".
pub(crate) fn percent_text(part: usize, whole: usize) -> String {
    let percent = (part * 100).checked_div(whole).unwrap_or(0);
    if percent == 0 && part > 0 {
        "<1%".to_string()
    } else {
        format!("{percent}%")
    }
}

pub(crate) fn print_conceal_header(
    image_file_path: &Path,
    cover_size: usize,
    data_filename: &[u8],
    data_size: usize,
) {
    println!(
        "\nCover image: {} ({}).",
        crate::common::display_safe_filename(image_file_path),
        format_size(cover_size)
    );
    // validate_data_filename has already required safe UTF-8.
    println!(
        "Data file:   {} ({}).",
        String::from_utf8_lossy(data_filename),
        format_size(data_size)
    );
    println!();
}

fn describe_cover_metadata(icc_handling: crate::jpeg_preprocess::CoverIccHandling) -> &'static str {
    use crate::jpeg_preprocess::CoverIccHandling;
    match icc_handling {
        CoverIccHandling::SourceRetained => {
            "source ICC colour profile retained, other metadata removed."
        }
        CoverIccHandling::SourceCompacted => {
            "source ICC colour data retained in a rebuilt profile, other metadata removed."
        }
        CoverIccHandling::ConvertedToSrgb => {
            "colours converted to sRGB (source ICC profile dropped), metadata removed."
        }
        CoverIccHandling::ConvertedToSgray => {
            "tones converted to sGray (source ICC profile dropped), metadata removed."
        }
        CoverIccHandling::None => "metadata removed.",
    }
}

/// "3024x4032, Progressive YCbCr 4:2:0, Source-derived Q92 quantization, EXIF orientation applied, metadata removed."
pub(crate) fn describe_optimized_cover(info: &crate::jpeg_preprocess::CoverImageInfo) -> String {
    // The default and Bluesky transforms are lossless, so the quantization
    // tables (and the quality estimated from them) are the source image's own.
    format!(
        "{}x{}, {} {}, Source-derived Q{} quantization, {}{}",
        info.width,
        info.height,
        if info.progressive {
            "Progressive"
        } else {
            "Baseline"
        },
        info.color_layout,
        info.quality,
        if info.orientation_applied {
            "EXIF orientation applied, "
        } else {
            ""
        },
        describe_cover_metadata(info.icc_handling)
    )
}

/// Result text for the "Compressing data file" step.
pub(crate) fn describe_compression(
    source_data_size: usize,
    stored_size: usize,
    is_compressed: bool,
    bypass_reason: Option<&str>,
) -> String {
    if let Some(reason) = bypass_reason {
        return reason.to_string();
    }
    if !is_compressed {
        return "no size reduction, stored uncompressed.".to_string();
    }
    if stored_size >= source_data_size {
        // Only Bluesky keeps a compressed form that did not shrink.
        return format!(
            "{} -> {} (no reduction; Bluesky stores compressed data only).",
            format_size(source_data_size),
            format_size(stored_size)
        );
    }
    format!(
        "{} -> {} ({} smaller).",
        format_size(source_data_size),
        format_size(stored_size),
        percent_text(source_data_size - stored_size, source_data_size)
    )
}

pub(crate) fn validate_data_filename(data_file_path: &Path) -> Result<Vec<u8>, String> {
    // Return the raw OsStr bytes of the filename rather than a lossy String, so
    // the embedded name (and its length check) is byte-identical to the input —
    // matching the C++ tool, which stores/reads the filename as raw bytes.
    let Some(name) = data_file_path.file_name() else {
        return Err(
            "Data File Error: Embedded filename is unsafe. Filenames may not begin with '.' or '-', and must be valid UTF-8 without control or bidirectional-formatting characters.".to_string(),
        );
    };
    if !has_safe_embedded_filename(Path::new(name)) {
        return Err(
            "Data File Error: Embedded filename is unsafe. Filenames may not begin with '.' or '-', and must be valid UTF-8 without control or bidirectional-formatting characters.".to_string(),
        );
    }
    let name_bytes = name.as_bytes().to_vec();
    if name_bytes.len() > DATA_FILENAME_MAX_LENGTH {
        return Err(
            "Data File Error: For compatibility requirements, data filename must not exceed 20 bytes (UTF-8). Non-ASCII characters use 2-4 bytes each."
                .to_string(),
        );
    }
    Ok(name_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn xorshift_bytes(size: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        (0..size)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect()
    }

    /// About half compressible: text runs broken up by random stretches, so
    /// every slice and chunk produces output and the stream grows steadily.
    fn mixed_bytes(size: usize, seed: u64) -> Vec<u8> {
        const TEXT: &[u8] = b"jdvrif stream limit test: the quick brown fox jumps over the lazy dog 0123456789. ";
        let noise = xorshift_bytes(size, seed);
        (0..size)
            .map(|i| {
                if (i / 64) % 2 == 0 {
                    TEXT[(i * 7 + i / 4096) % TEXT.len()]
                } else {
                    noise[i]
                }
            })
            .collect()
    }

    fn temp_input(tag: &str, bytes: &[u8]) -> std::path::PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!("jdvrif_{tag}_{nonce}_{}", std::process::id()));
        std::fs::write(&path, bytes).expect("write input");
        path
    }

    fn stage_len(stage: &crate::common::StagingFile) -> usize {
        std::fs::metadata(stage.path()).expect("stage").len() as usize
    }

    /// Exact fit, one byte over and a mid-stream limit for one staged
    /// compressor.
    fn check_staged_limits(
        label: &str,
        data: &[u8],
        compress: &dyn Fn(&crate::common::StagingFile, usize) -> Result<CompressOutcome, String>,
    ) {
        let new_stage =
            || crate::common::StagingFile::new(Path::new(""), "test_limit").expect("staging file");
        let reference_stage = new_stage();
        assert_eq!(compress(&reference_stage, NO_STREAM_LIMIT), Ok(CompressOutcome::Compressed), "{label}");
        let reference = std::fs::read(reference_stage.path()).expect("read stream");
        let full = reference.len();
        let mut inflated = Vec::new();
        flate2::read::ZlibDecoder::new(&reference[..])
            .read_to_end(&mut inflated)
            .expect("inflate");
        assert!(inflated == data, "{label}: stream must inflate back to its input");

        // Exact fit: the same stream, byte for byte.
        let exact_stage = new_stage();
        assert_eq!(compress(&exact_stage, full), Ok(CompressOutcome::Compressed), "{label}");
        assert!(std::fs::read(exact_stage.path()).expect("read") == reference, "{label}: exact fit changed the stream");

        // One byte over: found only at the end, and nothing past the limit
        // is written.
        let over_stage = new_stage();
        match compress(&over_stage, full - 1) {
            Ok(CompressOutcome::OverLimit { stream_size_at_least }) => {
                assert!(stream_size_at_least > full - 1 && stream_size_at_least <= full, "{label}");
            }
            other => panic!("{label}: one-byte-over limit gave {other:?}"),
        }
        assert!(stage_len(&over_stage) <= full - 1, "{label}: wrote past the limit");

        // Mid-stream: stops at the first write that crosses the limit.
        let half = full / 2;
        let half_stage = new_stage();
        match compress(&half_stage, half) {
            Ok(CompressOutcome::OverLimit { stream_size_at_least }) => {
                assert!(stream_size_at_least > half && stream_size_at_least <= full, "{label}");
            }
            other => panic!("{label}: half limit gave {other:?}"),
        }
        assert!(stage_len(&half_stage) <= half, "{label}: wrote past the half limit");
    }

    #[test]
    fn stream_limits_hold_on_every_compression_path() {
        // Parallel: 21 slices, the last one short, on an explicit team.
        let parallel_data = mixed_bytes(20 * PARALLEL_SLICE_SIZE + 777, 0xC0FFEE);
        let parallel_path = temp_input("limit_par", &parallel_data);
        check_staged_limits("parallel", &parallel_data, &|stage, limit| {
            parallel_deflate_file_to_path(&parallel_path, stage, parallel_data.len(), limit, 3)
        });
        let _ = std::fs::remove_file(&parallel_path);

        // Single stream: several 2 MiB input chunks.
        let stream_data = mixed_bytes(6 * 1024 * 1024 + 123, 0x5EED);
        let stream_path = temp_input("limit_stream", &stream_data);
        check_staged_limits("single stream", &stream_data, &|stage, limit| {
            let mut input = File::open(&stream_path).map_err(|e| e.to_string())?;
            zlib_single_stream_compress_from_file(&mut input, stage, stream_data.len(), limit)
        });

        // Below the smallest zlib stream: the public entry point settles it
        // before anything is read or written.
        let tiny_stage =
            crate::common::StagingFile::new(Path::new(""), "test_limit").expect("staging file");
        assert_eq!(
            zlib_compress_file_to_path_native(&stream_path, &tiny_stage, stream_data.len(), 7),
            Ok(CompressOutcome::OverLimit { stream_size_at_least: 8 })
        );
        assert_eq!(stage_len(&tiny_stage), 0, "sub-minimum limit wrote output");

        // In memory: the same stream, held to the same limits.
        let mut input = File::open(&stream_path).expect("open");
        let MemoryCompress::Compressed(reference) =
            try_zlib_compress_file_to_memory(&mut input, stream_data.len(), NO_STREAM_LIMIT).expect("compress")
        else {
            panic!("in-memory: unlimited stream not compressed");
        };
        let full = reference.len();
        assert!(matches!(
            try_zlib_compress_file_to_memory(&mut input, stream_data.len(), full).expect("compress"),
            MemoryCompress::Compressed(exact) if *exact == *reference
        ));
        assert!(matches!(
            try_zlib_compress_file_to_memory(&mut input, stream_data.len(), full - 1).expect("compress"),
            MemoryCompress::OverLimit { stream_size_at_least } if stream_size_at_least == full
        ));
        assert!(matches!(
            try_zlib_compress_file_to_memory(&mut input, stream_data.len(), 7).expect("compress"),
            MemoryCompress::OverLimit { stream_size_at_least: 8 }
        ));
        let _ = std::fs::remove_file(&stream_path);
    }

    #[test]
    fn tight_limit_stops_queued_work_and_keeps_compressible_input() {
        const TIGHT_LIMIT: usize = 175_245;
        // 32 slices of noise: the first slice settles it, so the lower bound
        // stays near one slice rather than the whole input.
        let noise = xorshift_bytes(32 * PARALLEL_SLICE_SIZE, 0xD1CE);
        let noise_path = temp_input("limit_tight_noise", &noise);
        let stage = crate::common::StagingFile::new(Path::new(""), "test_tight").expect("staging file");
        match parallel_deflate_file_to_path(&noise_path, &stage, noise.len(), TIGHT_LIMIT, 8) {
            Ok(CompressOutcome::OverLimit { stream_size_at_least }) => {
                assert!(stream_size_at_least > TIGHT_LIMIT);
                assert!(stream_size_at_least <= 2 * PARALLEL_SLICE_SIZE, "did not stop at the first slice");
            }
            other => panic!("tight limit on noise gave {other:?}"),
        }
        assert!(stage_len(&stage) <= TIGHT_LIMIT);
        let _ = std::fs::remove_file(&noise_path);

        // 32 MiB of zeros fits the same limit: large compressible input is
        // still accepted, through the initial batch and then the full ring.
        let zeros = vec![0u8; 32 * PARALLEL_SLICE_SIZE];
        let zeros_path = temp_input("limit_tight_zeros", &zeros);
        let stage = crate::common::StagingFile::new(Path::new(""), "test_tight").expect("staging file");
        assert_eq!(
            parallel_deflate_file_to_path(&zeros_path, &stage, zeros.len(), TIGHT_LIMIT, 8),
            Ok(CompressOutcome::Compressed)
        );
        let stream = std::fs::read(stage.path()).expect("read stream");
        assert!(stream.len() <= TIGHT_LIMIT);
        let mut inflated = Vec::new();
        flate2::read::ZlibDecoder::new(&stream[..])
            .read_to_end(&mut inflated)
            .expect("inflate zeros");
        assert!(inflated == zeros);
        let _ = std::fs::remove_file(&zeros_path);
    }

    #[test]
    fn compatible_platforms_follow_the_limits_in_report_order() {
        use crate::conceal_segments::SegmentedEmbedSummary;
        let summary = |image: usize, first: u16, segments: u16| SegmentedEmbedSummary {
            embedded_image_size: image,
            first_segment_size: first,
            total_segments: segments,
            progressive: true,
        };
        let all = [
            "X-Twitter", "Tumblr", "Mastodon", "Pixelfed", "PostImage", "ImgBB", "ImgPile", "Flickr",
        ];
        assert_eq!(compatible_platforms(summary(1024, 1024, 1)), all);
        assert_eq!(
            compatible_platforms(SegmentedEmbedSummary {
                progressive: false,
                ..summary(1024, 1024, 1)
            }),
            all[1..]
        );
        assert_eq!(compatible_platforms(summary(1024, 10 * 1024 + 1, 1)), all[1..]);
        let limit = 5 * 1024 * 1024;
        assert_eq!(compatible_platforms(summary(limit, 10 * 1024, 1)), all);
        assert_eq!(compatible_platforms(summary(limit + 1, 10 * 1024, 1)), all[1..]);
        let no_mastodon = compatible_platforms(summary(1024, 1024, 101));
        assert!(!no_mastodon.iter().any(|p| p == "Mastodon"));
        assert_eq!(no_mastodon.len(), all.len() - 1);
        assert_eq!(compatible_platforms(summary(200 * 1024 * 1024 + 1, 60000, 2)), ["Tumblr"]);
        assert!(compatible_platforms(summary(200 * 1024 * 1024 + 1, 65535, 2)).is_empty());
    }

    #[test]
    fn precise_size_shows_tenths_of_kib_and_mib() {
        assert_eq!(format_size_precise(843), "843 bytes");
        assert_eq!(format_size_precise(1024), "1KiB");
        assert_eq!(format_size_precise(617 * 1024), "617KiB");
        assert_eq!(format_size_precise(3 * 1024 * 1024), "3MiB");
        assert_eq!(format_size_precise(803_226), "784.4KiB");
        assert_eq!(format_size_precise(1024 * 1024 - 1), "1MiB");
        assert_eq!(format_size_precise(14_890_000), "14.2MiB");
        assert!(format_size(usize::MAX).ends_with("MiB"));
        assert!(format_size_precise(usize::MAX).ends_with("MiB"));
    }

    #[test]
    fn compressed_formats_are_recognized_by_header_not_name() {
        let cases: &[(&[u8], &str, bool)] = &[
            (b"PK\x03\x04\x14\x00", "ZIP", true),
            (b"Rar!\x1a\x07\x01\x00", "RAR", true),
            (b"7z\xbc\xaf\x27\x1c\x00\x04", "7-Zip", true),
            (b"\x1f\x8b\x08\x00", "gzip", false),
            (b"BZh91AY&SY", "bzip2", false),
            (b"\x28\xb5\x2f\xfd\x04", "Zstandard", false),
            (b"MSCF\x00\x00\x00\x00", "CAB", true),
            (b"\xed\xab\xee\xdb", "RPM", true),
            (b"!<arch>\ndebian-binary", "Debian package", true),
            (b"\xff\xd8\xff\xe0\x00\x10JFIF", "JPEG", false),
            (b"\x89PNG\r\n\x1a\n\x00\x00", "PNG", false),
            (b"RIFF\x00\x00\x00\x00WEBPVP8 ", "WebP", false),
            (b"\x00\x00\x00\x20ftypisom", "MP4/ISO media", true),
            (b"\x1a\x45\xdf\xa3\x9f", "Matroska/WebM", true),
            (b"OggS\x00\x02", "Ogg", true),
            (b"fLaC\x00\x00", "FLAC", false),
            (b"ID3\x04\x00", "MP3", true),
            (b"\xff\xfb\x90\x00", "MPEG audio", false),
            (b"\xff\xf3\x48\xc4", "MPEG audio", false),
            (b"\xff\xfd\x80\x04", "MPEG audio", false),
            (b"\xff\xf1\x50\x80", "MPEG audio", false),
        ];
        for &(header, name, verify_with_samples) in cases {
            assert_eq!(
                detect_compressed_format(header),
                Some(DetectedFormat {
                    name,
                    verify_with_samples,
                }),
                "{name}"
            );
        }
        // Executables, text, short and empty headers are compressed.
        for header in [
            &b"MZ\x90\x00"[..],
            b"\x7fELF\x02\x01",
            b"Hello, world",
            b"BZh",
            b"P",
            b"",
            // Carry the MPEG audio sync bits but are not audio: a UTF-16LE
            // byte-order mark, 0xFF padding, and reserved header values.
            b"\xff\xfeH\x00e\x00",
            b"\xff\xff\xff\xff",
            b"\xff\xfb",
            b"\xff\xfb\xf0\x00",
            b"\xff\xfb\x9c\x00",
            b"\xff\xeb\x90\x00",
            b"\xff\xf1\xfc\x80",
        ] {
            assert_eq!(detect_compressed_format(header), None, "{header:?}");
        }
    }

    #[test]
    fn validate_data_filename_length_and_safety() {
        assert!(validate_data_filename(Path::new("short.txt")).is_ok());
        assert!(validate_data_filename(Path::new(".bad")).is_err());
        assert!(validate_data_filename(Path::new("-bad")).is_err());
        // 21-char name exceeds DATA_FILENAME_MAX_LENGTH (20)
        assert!(validate_data_filename(Path::new("abcdefghij1234567890x")).is_err());
    }

    #[test]
    fn large_payloads_skip_compression_by_header_not_extension() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir();
        let renamed_jpg = dir.join(format!("jdvrif_hdr_{nonce}_{}.txt", std::process::id()));
        let fake_zip = dir.join(format!("jdvrif_hdr_{nonce}_{}.zip", std::process::id()));
        std::fs::write(&renamed_jpg, b"\xff\xd8\xff\xe0\x00\x10JFIF").expect("write");
        std::fs::write(&fake_zip, b"plain text, not an archive").expect("write");

        // Below 2 MiB, bypass is always off (file is never even sampled).
        assert_eq!(
            compression_bypass_reason(
                &renamed_jpg,
                SAMPLE_BYPASS_MIN_SIZE - 1,
                usize::MAX,
            ),
            Ok(None)
        );
        // Above 10 MiB, unambiguous stream headers skip directly without sampling.
        assert_eq!(
            compression_bypass_reason(
                &renamed_jpg,
                FORMAT_BYPASS_MIN_SIZE + 1,
                usize::MAX,
            ),
            Ok(Some(
                "skipped (file header shows JPEG data, already compressed).".to_string()
            ))
        );
        // Raw storage over the size limit disables bypass.
        assert_eq!(
            compression_bypass_reason(
                &renamed_jpg,
                FORMAT_BYPASS_MIN_SIZE + 1,
                FORMAT_BYPASS_MIN_SIZE,
            ),
            Ok(None)
        );
        assert_eq!(already_compressed_format(&fake_zip), Ok(None));

        // Container headers (ZIP) above 10 MiB are verified by sampling:
        // stored-zeros ZIP must compress; incompressible ZIP skips with ZIP reason.
        let stored_zip = dir.join(format!("jdvrif_stored_zip_{nonce}_{}.zip", std::process::id()));
        let random_zip = dir.join(format!("jdvrif_rand_zip_{nonce}_{}.dat", std::process::id()));
        let over_10m = FORMAT_BYPASS_MIN_SIZE + 1024;
        let mut stored_buf = vec![0u8; over_10m];
        stored_buf[..6].copy_from_slice(b"PK\x03\x04\x14\x00");
        std::fs::write(&stored_zip, &stored_buf).expect("write stored zip");

        let mut rand_buf = xorshift_bytes(over_10m, 0x9e37_79b9_7f4a_7c15);
        rand_buf[..6].copy_from_slice(b"PK\x03\x04\x14\x00");
        // Append a compressible central-directory-like tail (e.g. a multi-file ZIP
        // with plain-text filenames at EOF); interior sampling must still skip it.
        let tail_len = 8 * 1024;
        for b in &mut rand_buf[over_10m - tail_len..] {
            *b = 0;
        }
        std::fs::write(&random_zip, &rand_buf).expect("write random zip");

        assert_eq!(
            compression_bypass_reason(
                &stored_zip,
                over_10m,
                usize::MAX,
            ),
            Ok(None)
        );
        assert_eq!(
            compression_bypass_reason(
                &random_zip,
                over_10m,
                usize::MAX,
            ),
            Ok(Some(
                "skipped (file header shows ZIP data, already compressed).".to_string()
            ))
        );
        assert_eq!(
            compression_bypass_reason(
                &random_zip,
                over_10m,
                over_10m - 1,
            ),
            Ok(None)
        );

        let _ = std::fs::remove_file(&renamed_jpg);
        let _ = std::fs::remove_file(&fake_zip);
        let _ = std::fs::remove_file(&stored_zip);
        let _ = std::fs::remove_file(&random_zip);
    }

    #[test]
    fn sampler_thresholds_and_uneven_inputs() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir();
        let pid = std::process::id();

        // 2 MiB exact threshold: random bypasses via sampling, 2 MiB - 1 does not.
        let exact_2m_path = dir.join(format!("jdvrif_2m_{nonce}_{pid}"));
        let rand_2m = xorshift_bytes(SAMPLE_BYPASS_MIN_SIZE, 0x1234_5678_9abc_def0);
        std::fs::write(&exact_2m_path, &rand_2m).expect("write 2m");
        assert_eq!(
            compression_bypass_reason(
                &exact_2m_path,
                SAMPLE_BYPASS_MIN_SIZE - 1,
                usize::MAX,
            ),
            Ok(None)
        );
        assert_eq!(
            compression_bypass_reason(
                &exact_2m_path,
                SAMPLE_BYPASS_MIN_SIZE,
                usize::MAX,
            ),
            Ok(Some(
                "skipped (samples of the file do not compress).".to_string()
            ))
        );
        // Between 2 MiB and 10 MiB, even an unambiguous JPEG header is checked by
        // sampling (not bypassed blindly on header alone).
        let small_jpg_zeros = dir.join(format!("jdvrif_jpg_4m_{nonce}_{pid}"));
        let mut jpg_4m = vec![0u8; 4 * 1024 * 1024];
        jpg_4m[..4].copy_from_slice(b"\xff\xd8\xff\xe0");
        std::fs::write(&small_jpg_zeros, &jpg_4m).expect("write jpg 4m");
        assert_eq!(
            compression_bypass_reason(
                &small_jpg_zeros,
                jpg_4m.len(),
                usize::MAX,
            ),
            Ok(None)
        );

        // 8 MiB uneven inputs:
        // (a) Random placed only at the old 32-window evenly-spaced offsets: must compress.
        let size_8m = 8 * 1024 * 1024;
        const WIN: usize = 32 * 1024;
        let old_uneven_path = dir.join(format!("jdvrif_uneven32_{nonce}_{pid}"));
        let mut old_uneven = vec![0u8; size_8m];
        let old_stride = (size_8m - WIN) / 31;
        let noise_blk = xorshift_bytes(WIN, 0xdead_beef_cafe_babe);
        for i in 0..32 {
            let off = i * old_stride;
            old_uneven[off..off + WIN].copy_from_slice(&noise_blk);
        }
        std::fs::write(&old_uneven_path, &old_uneven).expect("write old uneven");
        assert_eq!(
            sampled_data_looks_incompressible(&old_uneven_path, size_8m),
            Ok(false)
        );

        // (b) Random placed only at Stage 1 offsets (prime denominator 67): Stage 2 must catch it.
        let stage1_uneven_path = dir.join(format!("jdvrif_uneven_s1_{nonce}_{pid}"));
        let mut s1_uneven = vec![0u8; size_8m];
        let span = size_8m - WIN;
        for k in [3usize, 11, 19, 28, 36, 45, 53, 62] {
            let off = (span / 67) * k + ((span % 67) * k) / 67;
            s1_uneven[off..off + WIN].copy_from_slice(&noise_blk);
        }
        std::fs::write(&stage1_uneven_path, &s1_uneven).expect("write stage1 uneven");
        assert_eq!(
            sampled_data_looks_incompressible(&stage1_uneven_path, size_8m),
            Ok(false)
        );

        let _ = std::fs::remove_file(&exact_2m_path);
        let _ = std::fs::remove_file(&small_jpg_zeros);
        let _ = std::fs::remove_file(&old_uneven_path);
        let _ = std::fs::remove_file(&stage1_uneven_path);
    }

    #[test]
    fn adler32_matches_zlib_vectors_and_combines() {
        assert_eq!(adler32(b""), 1);
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
        let data: Vec<u8> = (0..300_000u32).map(|i| (i * 31 + 7) as u8).collect();
        for split in [0, 1, 5552, 65_521, 150_000, data.len()] {
            let (head, tail) = data.split_at(split);
            assert_eq!(
                adler32_combine(adler32(head), adler32(tail), tail.len()),
                adler32(&data),
                "split at {split}"
            );
        }
    }

    #[test]
    fn deflate_worker_limit_parses_like_the_cpp_reference() {
        use std::ffi::OsStr;
        for (text, expected) in [
            ("3", Some(3)),
            (" 3 ", Some(3)),
            ("+3", Some(3)),
            ("\t16\n", Some(16)),
            ("007", Some(7)),
            ("99999999999999999999999", Some(u32::MAX as usize)),
            ("0", None),
            ("-4", None),
            ("abc", None),
            ("", None),
            ("3x", None),
            ("2,3", None),
            ("+ 3", None),
        ] {
            assert_eq!(parse_positive_setting(text), expected, "setting {text:?}");
        }
        // The team is the smallest of the setting, the CPUs and 32.
        assert_eq!(deflate_thread_count_from(None, 16), 16);
        assert_eq!(deflate_thread_count_from(None, 64), MAX_DEFLATE_THREADS);
        assert_eq!(deflate_thread_count_from(Some(OsStr::new("1")), 16), 1);
        assert_eq!(deflate_thread_count_from(Some(OsStr::new("3")), 16), 3);
        assert_eq!(deflate_thread_count_from(Some(OsStr::new("1000")), 16), 16);
        assert_eq!(deflate_thread_count_from(Some(OsStr::new("8")), 4), 4);
        assert_eq!(deflate_thread_count_from(Some(OsStr::new("0")), 16), 16);
        assert_eq!(deflate_thread_count_from(Some(OsStr::new("bad")), 0), 1);
        // One slot per worker plus a spare half-team, at least two spares.
        for (threads, slots) in [(1, 3), (2, 4), (3, 5), (4, 6), (5, 7), (8, 12), (16, 24), (32, 48)] {
            assert_eq!(deflate_ring_slots(threads), slots, "{threads} threads");
        }
    }

    #[test]
    fn parallel_deflate_inflates_and_is_thread_count_independent() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir();
        let text_path = dir.join(format!("jdvrif_par_text_{nonce}_{}", std::process::id()));
        let noise_path = dir.join(format!("jdvrif_par_noise_{nonce}_{}", std::process::id()));
        // Three and a bit slices, so the last one is short.
        let mut text = Vec::new();
        let mut line = 0u64;
        while text.len() < 3 * PARALLEL_SLICE_SIZE + 1000 {
            text.extend_from_slice(
                format!(
                    "record {line} of the parallel deflate test input, value {}\n",
                    line.wrapping_mul(2_654_435_761)
                )
                .as_bytes(),
            );
            line += 1;
        }
        std::fs::write(&text_path, &text).expect("write text");

        let mut reference = Vec::new();
        // 3 and 16 threads get the smallest and a full-size ring (5 and 24
        // slots); the bytes never depend on either.
        for threads in [1usize, 2, 3, 5, 16] {
            let stage =
                crate::common::StagingFile::new(Path::new(""), "test_par").expect("staging file");
            assert_eq!(
                parallel_deflate_file_to_path(&text_path, &stage, text.len(), text.len() - 1, threads),
                Ok(CompressOutcome::Compressed)
            );
            let stream = std::fs::read(stage.path()).expect("read stream");
            if threads == 1 {
                let mut inflated = Vec::new();
                flate2::read::ZlibDecoder::new(&stream[..])
                    .read_to_end(&mut inflated)
                    .expect("inflate");
                assert!(inflated == text, "stream must inflate back to its input");
                assert!(stream.len() < text.len() / 2);
                reference = stream;
            } else {
                assert!(
                    stream == reference,
                    "output must not depend on thread count"
                );
            }
        }

        // A stream that cannot shrink is abandoned unless it is asked for.
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let noise: Vec<u8> = (0..PARALLEL_SLICE_SIZE + 4096)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect();
        std::fs::write(&noise_path, &noise).expect("write noise");
        let stage =
            crate::common::StagingFile::new(Path::new(""), "test_par").expect("staging file");
        assert!(matches!(
            parallel_deflate_file_to_path(&noise_path, &stage, noise.len(), noise.len() - 1, 2),
            Ok(CompressOutcome::OverLimit { .. })
        ));
        assert_eq!(
            parallel_deflate_file_to_path(&noise_path, &stage, noise.len(), NO_STREAM_LIMIT, 2),
            Ok(CompressOutcome::Compressed)
        );
        let stream = std::fs::read(stage.path()).expect("read stream");
        assert!(stream.len() >= noise.len());
        let mut inflated = Vec::new();
        flate2::read::ZlibDecoder::new(&stream[..])
            .read_to_end(&mut inflated)
            .expect("inflate noise");
        assert!(inflated == noise);
        // A file that grew past its validated size is rejected.
        assert!(
            parallel_deflate_file_to_path(&noise_path, &stage, 4096, NO_STREAM_LIMIT, 2)
                .expect_err("growth must be rejected")
                .contains("changed while compressing")
        );
        // So is one that shrank: the read that runs out fails mid-run, while
        // other workers are deflating or waiting, and every worker stops.
        assert!(parallel_deflate_file_to_path(
            &text_path,
            &stage,
            20 * PARALLEL_SLICE_SIZE,
            NO_STREAM_LIMIT,
            4
        )
        .expect_err("shrinking must be rejected")
        .contains("changed while compressing"));

        let _ = std::fs::remove_file(text_path);
        let _ = std::fs::remove_file(noise_path);
    }

    #[test]
    fn parallel_deflate_concurrent_in_place_modification_remains_inflatable() {
        use std::os::unix::fs::FileExt;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "jdvrif_par_concurrent_{nonce}_{}",
            std::process::id()
        ));
        const NUM_SLICES: usize = 16;
        const DICT_WINDOW: usize = 32 * 1024;
        let total_size = NUM_SLICES * PARALLEL_SLICE_SIZE;
        let block_a = b"ABCD_COMPRESSIBLE_PATTERN_123456".repeat(DICT_WINDOW / 32);
        let block_b = b"WXYZ_DIFFERENT_PATTERN_987654321".repeat(DICT_WINDOW / 32);
        {
            let mut file = File::create(&path).expect("create input");
            for _ in 0..(total_size / DICT_WINDOW) {
                file.write_all(&block_a).expect("write input");
            }
        }

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let mod_path = path.clone();
        let writer_thread = std::thread::spawn(move || {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&mod_path)
                .expect("open modifier");
            let mut toggle = false;
            while !stop_bg.load(Ordering::Relaxed) {
                let blk = if toggle { &block_b } else { &block_a };
                toggle = !toggle;
                for k in 1..NUM_SLICES {
                    if stop_bg.load(Ordering::Relaxed) {
                        break;
                    }
                    let off = (k * PARALLEL_SLICE_SIZE - DICT_WINDOW) as u64;
                    let _ = file.write_all_at(blk, off);
                }
            }
        });

        for _ in 0..5 {
            let stage =
                crate::common::StagingFile::new(Path::new(""), "test_par_race").expect("stage");
            let ok = parallel_deflate_file_to_path(&path, &stage, total_size, total_size - 1, 4)
                .expect("same-size concurrent edit must not error unexpectedly")
                == CompressOutcome::Compressed;
            if ok {
                let stream = std::fs::read(stage.path()).expect("read stream");
                let mut inflated = Vec::with_capacity(total_size);
                flate2::read::ZlibDecoder::new(&stream[..])
                    .read_to_end(&mut inflated)
                    .expect("parallel deflate stream must inflate cleanly without checksum error");
                assert_eq!(inflated.len(), total_size);
            }
        }

        stop.store(true, Ordering::Relaxed);
        writer_thread.join().expect("join modifier");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn incompressible_payloads_are_detected_by_sampling_and_not_written() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir();
        let noise_path = dir.join(format!("jdvrif_noise_{nonce}_{}", std::process::id()));
        let text_path = dir.join(format!("jdvrif_text_{nonce}_{}", std::process::id()));
        // A fixed xorshift stream stands in for encrypted or compressed data.
        let size = 5 * 1024 * 1024;
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let noise: Vec<u8> = (0..size)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect();
        std::fs::write(&noise_path, &noise).expect("write noise");
        let text = b"the quick brown fox jumps over the lazy dog\n".repeat(size / 44);
        std::fs::write(&text_path, &text).expect("write text");

        assert_eq!(
            sampled_data_looks_incompressible(&noise_path, noise.len()),
            Ok(true)
        );
        assert_eq!(
            sampled_data_looks_incompressible(&text_path, text.len()),
            Ok(false)
        );
        // Too small to be worth sampling.
        assert_eq!(
            sampled_data_looks_incompressible(&noise_path, 1024 * 1024),
            Ok(false)
        );

        let stage =
            crate::common::StagingFile::new(Path::new(""), "test_comp").expect("staging file");
        assert!(matches!(
            zlib_compress_file_to_path_native(&noise_path, &stage, noise.len(), noise.len() - 1),
            Ok(CompressOutcome::OverLimit { .. })
        ));
        assert_eq!(
            zlib_compress_file_to_path_native(&noise_path, &stage, noise.len(), NO_STREAM_LIMIT),
            Ok(CompressOutcome::Compressed)
        );
        assert!(std::fs::metadata(stage.path()).expect("stage").len() >= noise.len() as u64);
        assert_eq!(
            zlib_compress_file_to_path_native(&text_path, &stage, text.len(), text.len() - 1),
            Ok(CompressOutcome::Compressed)
        );
        assert!(std::fs::metadata(stage.path()).expect("stage").len() < text.len() as u64 / 10);

        let _ = std::fs::remove_file(noise_path);
        let _ = std::fs::remove_file(text_path);
    }

    #[test]
    fn compression_rejects_growth_beyond_validated_size() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let input = std::env::temp_dir().join(format!(
            "jdvrif_compress_growth_{}_{}",
            std::process::id(),
            nonce
        ));
        std::fs::write(&input, b"validated-plus-growth").expect("write input");

        // Production compresses into a link-free StagingFile, so the test uses
        // one too -- the staging opener requires the inode to already exist.
        let stage =
            crate::common::StagingFile::new(Path::new(""), "test_comp").expect("staging file");

        let err = zlib_compress_file_to_path_native(&input, &stage, 9, 8)
            .expect_err("growth must be rejected");
        assert!(err.contains("changed while compressing"));

        // The partially written stage has no directory entry to leave behind:
        // the fd still resolves, but only to an unlinked inode.
        let target = std::fs::read_link(stage.path()).expect("staging fd link");
        assert!(target.to_string_lossy().ends_with("(deleted)"));

        let _ = std::fs::remove_file(input);
    }

    #[test]
    fn describe_optimized_cover_reports_all_icc_handlings() {
        use crate::jpeg_preprocess::{CoverIccHandling, CoverImageInfo};

        let cases = [
            (CoverIccHandling::None, "metadata removed."),
            (
                CoverIccHandling::SourceRetained,
                "source ICC colour profile retained, other metadata removed.",
            ),
            (
                CoverIccHandling::SourceCompacted,
                "source ICC colour data retained in a rebuilt profile, other metadata removed.",
            ),
            (
                CoverIccHandling::ConvertedToSrgb,
                "colours converted to sRGB (source ICC profile dropped), metadata removed.",
            ),
            (
                CoverIccHandling::ConvertedToSgray,
                "tones converted to sGray (source ICC profile dropped), metadata removed.",
            ),
        ];
        for (icc_handling, expected_tail) in cases {
            for orientation_applied in [false, true] {
                let info = CoverImageInfo {
                    width: 800,
                    height: 600,
                    quality: 90,
                    orientation_applied,
                    progressive: true,
                    color_layout: "YCbCr 4:2:0",
                    icc_handling,
                };
                let orient = if orientation_applied {
                    "EXIF orientation applied, "
                } else {
                    ""
                };
                assert_eq!(
                    describe_optimized_cover(&info),
                    format!("800x600, Progressive YCbCr 4:2:0, Source-derived Q90 quantization, {orient}{expected_tail}")
                );
            }
        }
    }
}
