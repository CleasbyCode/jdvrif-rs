use crate::common::{has_safe_embedded_filename, StagingFile};
#[cfg(test)]
use crate::common::open_binary_input_or_throw;
use crate::conceal_segments::embedded_jpg_size;
use crate::constants::{
    COMPRESS_BYPASS_SIZE, DATA_FILENAME_MAX_LENGTH, LARGE_FILE_SIZE,
    MAX_SIZE_CONCEAL, WRITE_COMPLETE_ERROR,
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
        max_image_size: 5 * 1024 * 1024,
        max_first_segment: 10 * 1024,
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
    // Check the packer's real ceiling, not just the program cap: the Bluesky
    // segments hold ~171 KiB, well under MAX_DATA_SIZE_BLUESKY, and anything
    // between the two would otherwise be compressed, encrypted and half-packed
    // before failing inside the XMP overflow builder. This runs on the
    // *encrypted* size, which is derived from the compressed payload, so a large
    // but well-compressing file is still accepted on its merits.
    if has_bluesky_option {
        let max_bluesky_payload = crate::extract::max_bluesky_embedded_cipher_capacity()?;
        if encrypted_payload_size > max_bluesky_payload {
            return Err(format!(
                "Data File Size Error: Encrypted payload is {encrypted_payload_size} bytes, above the {max_bluesky_payload}-byte limit for the Bluesky platform.\n                      Use a smaller data file, or compress it yourself first."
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

/// Names the format when the data file's leading bytes show one that is
/// already entropy-coded, so a zlib pass gains ~0%; `None` otherwise. The
/// header, not the extension, decides: a renamed archive is still recognized,
/// and a text file named ".zip" is still compressed. Only consulted for large
/// default-mode inputs (`compression_bypass_reason`), to save the time
/// of a pointless multi-megabyte deflate; everywhere else the payload is
/// compressed and the smaller of the two forms is kept. Executables are
/// deliberately absent: they typically deflate by 30-50%. Keep in step with
/// the C++ table.
const FORMAT_HEADER_SIZE: usize = 16;

pub(crate) fn detect_compressed_format(header: &[u8]) -> Option<&'static str> {
    let has =
        |signature: &[u8], at: usize| header.get(at..).is_some_and(|h| h.starts_with(signature));

    // Archives and compressed streams (ZIP also covers jar, apk, docx, odt, epub).
    if has(b"PK\x03\x04", 0) || has(b"PK\x05\x06", 0) || has(b"PK\x07\x08", 0) {
        return Some("ZIP");
    }
    let table: &[(&[u8], &str)] = &[
        (b"Rar!\x1a\x07", "RAR"),
        (b"7z\xbc\xaf\x27\x1c", "7-Zip"),
        (b"\x1f\x8b", "gzip"),
    ];
    for (signature, name) in table {
        if has(signature, 0) {
            return Some(name);
        }
    }
    if has(b"BZh", 0) && header.get(3).is_some_and(|b| (b'1'..=b'9').contains(b)) {
        return Some("bzip2");
    }
    let table: &[(&[u8], &str)] = &[
        (b"\xfd7zXZ\x00", "xz"),
        (b"LZIP", "lzip"),
        (b"\x04\x22\x4d\x18", "LZ4"),
        (b"\x28\xb5\x2f\xfd", "Zstandard"),
        (b"MSCF\x00\x00\x00\x00", "CAB"),
        (b"\xed\xab\xee\xdb", "RPM"),
        (b"!<arch>\ndebian", "Debian package"),
        // Images.
        (b"\xff\xd8\xff", "JPEG"),
        (b"\x89PNG\r\n\x1a\n", "PNG"),
        (b"GIF87a", "GIF"),
        (b"GIF89a", "GIF"),
    ];
    for (signature, name) in table {
        if has(signature, 0) {
            return Some(name);
        }
    }
    if has(b"RIFF", 0) && has(b"WEBP", 8) {
        return Some("WebP");
    }
    if has(b"\xff\x0a", 0) || has(b"\x00\x00\x00\x0cJXL \r\n\x87\n", 0) {
        return Some("JPEG XL");
    }
    // Audio and video. "ftyp" at offset 4 is ISO media: MP4, MOV, M4A, HEIC, AVIF.
    if has(b"ftyp", 4) {
        return Some("MP4/ISO media");
    }
    let table: &[(&[u8], &str)] = &[
        (b"\x1a\x45\xdf\xa3", "Matroska/WebM"),
        (b"OggS", "Ogg"),
        (b"fLaC", "FLAC"),
        (b"ID3", "MP3"),
    ];
    for (signature, name) in table {
        if has(signature, 0) {
            return Some(name);
        }
    }
    if is_mpeg_audio_frame_header(header) {
        return Some("MPEG audio");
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
) -> Result<Option<&'static str>, String> {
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
) -> Result<Option<&'static str>, String> {
    let open_error = format!(
        "Failed to open file for compression: {}",
        crate::common::display_safe_path(data_file_path)
    );
    let mut input = open_binary_input_or_throw(data_file_path, &open_error)?;
    already_compressed_format_from_file(&mut input)
}

/// True when deflating windows sampled evenly across the file saves under 1%,
/// i.e. the file is already compressed or encrypted whatever its header says.
/// Lets a large payload skip a full deflate pass that would be thrown away.
/// A guess: compressible data lying wholly between the samples is missed.
pub(crate) fn sampled_data_looks_incompressible_from_file(
    input: &File,
    input_size: usize,
) -> Result<bool, String> {
    use std::os::unix::fs::FileExt;

    // 32 windows of 32 KiB: 1 MiB deflated however large the file. A window is
    // deflate's whole history size, so each sample compresses about as well as
    // it would in place.
    const WINDOW_SIZE: usize = 32 * 1024;
    const WINDOW_COUNT: usize = 32;
    const SAMPLED_SIZE: usize = WINDOW_SIZE * WINDOW_COUNT;
    // Sampling a file not much bigger than the samples saves nothing.
    if input_size < SAMPLED_SIZE * 4 {
        return Ok(false);
    }

    // Plaintext, zeroed on every path out. (The deflated side is zeroed on
    // release by the binary's wipe_alloc allocator.)
    let sample_level = select_compression_level(input_size);
    let mut window = Zeroizing::new(vec![0u8; WINDOW_SIZE]);
    let stride = (input_size - WINDOW_SIZE) / (WINDOW_COUNT - 1);
    let mut deflated_size = 0usize;
    for index in 0..WINDOW_COUNT {
        check_cancellation()?;
        input
            .read_exact_at(&mut window, (index * stride) as u64)
            .map_err(|_| "Read Error: Failed while reading input file.".to_string())?;
        let mut encoder = flate2::write::DeflateEncoder::new(
            Vec::with_capacity(WINDOW_SIZE + 1024),
            sample_level,
        );
        encoder
            .write_all(&window)
            .map_err(|_| "zlib: deflate failed".to_string())?;
        deflated_size += encoder
            .finish()
            .map_err(|_| "zlib: deflate finalize failed".to_string())?
            .len();
    }
    Ok(deflated_size >= SAMPLED_SIZE - SAMPLED_SIZE / 100)
}

#[cfg(test)]
pub(crate) fn sampled_data_looks_incompressible(
    input_path: &Path,
    input_size: usize,
) -> Result<bool, String> {
    const SAMPLED_SIZE: usize = 32 * 1024 * 32;
    if input_size < SAMPLED_SIZE * 4 {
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
/// the "Compressing data file" step; `None` when it should be compressed. The
/// header is asked first. Failing that, a sample of the file is deflated, which
/// catches what the header table cannot name: encrypted containers, formats it
/// does not list, random data.
pub(crate) fn compression_bypass_reason_from_file(
    input: &mut File,
    source_data_size: usize,
) -> Result<Option<String>, String> {
    if source_data_size <= COMPRESS_BYPASS_SIZE {
        return Ok(None);
    }
    if let Some(format) = already_compressed_format_from_file(input)? {
        return Ok(Some(format!(
            "skipped (file header shows {format} data, already compressed)."
        )));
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
) -> Result<Option<String>, String> {
    if source_data_size <= COMPRESS_BYPASS_SIZE {
        return Ok(None);
    }
    let mut input = open_binary_input_or_throw(
        data_file_path,
        &format!(
            "Failed to open file for compression: {}",
            crate::common::display_safe_path(data_file_path)
        ),
    )?;
    compression_bypass_reason_from_file(&mut input, source_data_size)
}

/// Passes the deflate stream through to the staging file until it reaches
/// `limit` bytes, then swallows the rest and reports `reached_limit`.
struct LimitedStreamWriter {
    inner: OutputFileWriter,
    written: usize,
    limit: Option<usize>,
    reached_limit: bool,
}

impl Write for LimitedStreamWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.written = self.written.saturating_add(buf.len());
        if self.limit.is_some_and(|limit| self.written >= limit) {
            self.reached_limit = true;
        }
        if self.reached_limit {
            return Ok(buf.len());
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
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
// Memory is bounded by the slice ring (two slots per thread, each 1 MiB of
// input plus its output).
const PARALLEL_SLICE_SIZE: usize = 1024 * 1024;
/// Below this one stream takes a fraction of a second at most, and the
/// capacity-bound modes (Bluesky, Reddit, X-Twitter) carry payloads that
/// nearly always sit below it, so their output is unchanged. Matches the C++
/// reference.
const PARALLEL_DEFLATE_MIN_SIZE: usize = 16 * PARALLEL_SLICE_SIZE;
const MAX_DEFLATE_THREADS: usize = 32;

fn deflate_thread_count() -> usize {
    std::thread::available_parallelism()
        .map_or(1, std::num::NonZero::get)
        .clamp(1, MAX_DEFLATE_THREADS)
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
    discard_unshrunk: bool,
    threads: usize,
) -> Result<bool, String> {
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
        return zlib_single_stream_compress_from_file(
            input,
            output_stage,
            expected_input_size,
            discard_unshrunk,
        );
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
    // A worker claims the next slice and reads it in (in file order, under the
    // reader lock), deflates it with the compressor it set up once, then
    // writes out every finished slice at the head of the ring (in stream
    // order, under the writer lock). Reads and writes overlap other workers'
    // deflating, and a slow slice only holds up the slots behind it, not a
    // whole window. Two slots per thread: a worker waits for a free slot only
    // when the slice at the head is still being deflated. A slot's buffers
    // are moved out while its slice is deflated, so the slot lock is never
    // held across a deflate.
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
    }

    let threads = threads.max(1);
    let total_slices = expected_input_size.div_ceil(PARALLEL_SLICE_SIZE);
    let slot_count = total_slices.min(threads * 2).max(1);
    let slots: Vec<Mutex<Slot>> = (0..slot_count)
        .map(|_| Mutex::new(Slot::default()))
        .collect();
    let input_ref: &File = input;
    let next_read = AtomicUsize::new(0);
    let writer = Mutex::new(Writer {
        output,
        written: header.len(),
        adler: 1,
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
    let discarded = AtomicBool::new(false);
    let first_error: Mutex<Option<String>> = Mutex::new(None);
    let stopping = || {
        failed.load(Ordering::Relaxed)
            || discarded.load(Ordering::Relaxed)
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
            // The slot is free once the slice slot_count before has been written.
            let mut state = lock(&drain_state);
            while index >= state.next_written + slot_count {
                if stopping() {
                    return Ok(None);
                }
                // Woken by the drain, a discard or a failure; the timeout
                // notices Ctrl+C, which a signal handler cannot notify.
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
    // back to claim_slice(). Not after a failure or a discard: the output is
    // abandoned, so `draining` stays set and no later slice is written.
    let drain = || -> Result<(), String> {
        let mut writer = lock(&writer);
        while !failed.load(Ordering::Relaxed) && !discarded.load(Ordering::Relaxed) {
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
            writer.adler = adler32_combine(writer.adler, slice_adler, length);
            writer.written += deflated.len();
            // The stream only grows, so once it has reached the input's size
            // the result is already decided.
            if discard_unshrunk && writer.written >= expected_input_size {
                stop_and_wake(&discarded);
                return Ok(());
            }
            writer.output.write(&deflated, WRITE_COMPLETE_ERROR)?;
            lock(&drain_state).next_written += 1;
            slot_freed.notify_all();
        }
        Ok(())
    };

    let deflate_slices = || -> Result<(), String> {
        let mut compressor = flate2::Compress::new(level, false);
        while let Some((index, buffer, length)) = claim_slice()? {
            let data = &buffer[..length];
            let deflated = deflate_raw_slice(&mut compressor, data, index + 1 == total_slices)?;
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
                    && !discarded.load(Ordering::Relaxed)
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
    if discarded.into_inner() {
        return Ok(false);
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
        mut written,
        adler,
    } = writer
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    written += 4;
    if discard_unshrunk && written >= expected_input_size {
        return Ok(false);
    }
    output.write(&adler.to_be_bytes(), WRITE_COMPLETE_ERROR)?;
    // Intermediate stage file, so no fsync -- but the close is checked so a
    // deferred write error cannot pass for a complete compressed payload.
    output.close(WRITE_COMPLETE_ERROR, false)?;
    check_cancellation()?;
    Ok(true)
}

#[cfg(test)]
pub(crate) fn parallel_deflate_file_to_path(
    input_path: &Path,
    output_stage: &StagingFile,
    expected_input_size: usize,
    discard_unshrunk: bool,
    threads: usize,
) -> Result<bool, String> {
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
        discard_unshrunk,
        threads,
    )
}

/// Writes the zlib stream of `input` to `output_stage` and returns `true`.
/// With `discard_unshrunk` it returns `false` instead, leaving `output_stage`
/// without a usable stream, as soon as the stream is known to be no smaller
/// than the input: the caller then stores the input as it is, so deflating the
/// rest of the file would be wasted work.
pub(crate) fn zlib_compress_file_to_path_from_file(
    input: &mut File,
    output_stage: &StagingFile,
    expected_input_size: usize,
    discard_unshrunk: bool,
) -> Result<bool, String> {
    // Anything big enough to be worth the threads is deflated in parallel
    // slices; small inputs, and everything on a single core, take one stream.
    let threads = deflate_thread_count();
    if threads >= 2 && expected_input_size >= PARALLEL_DEFLATE_MIN_SIZE {
        return parallel_deflate_file_to_path_from_file(
            input,
            output_stage,
            expected_input_size,
            discard_unshrunk,
            threads,
        );
    }
    zlib_single_stream_compress_from_file(input, output_stage, expected_input_size, discard_unshrunk)
}

fn zlib_single_stream_compress_from_file(
    input: &mut File,
    output_stage: &StagingFile,
    expected_input_size: usize,
    discard_unshrunk: bool,
) -> Result<bool, String> {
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
    // The stream only grows, so once it has reached the input's size the
    // result is already decided.
    let writer = LimitedStreamWriter {
        inner: OutputFileWriter::new(output_file),
        written: 0,
        limit: discard_unshrunk.then_some(expected_input_size),
        reached_limit: false,
    };
    let mut encoder = ZlibEncoder::new(writer, select_compression_level(expected_input_size));

    // Deflate is not encryption, and this window holds the payload as raw
    // plaintext, so it is zeroed on every path out rather than merely dropped --
    // matching the WipeBytesGuard the C++ reference puts on its in_chunk. (The
    // compressed side: the OutputFile buffer is zeroed, and flate2's internal
    // buffers are zeroed on release by the binary's wipe_alloc allocator.)
    let mut in_chunk = Zeroizing::new(vec![0u8; 2 * 1024 * 1024]);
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
            return Ok(false);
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
        return Ok(false);
    }
    writer
        .inner
        .into_inner()
        .close(WRITE_COMPLETE_ERROR, false)?;
    check_cancellation()?;
    Ok(true)
}

#[cfg(test)]
pub(crate) fn zlib_compress_file_to_path_native(
    input_path: &Path,
    output_stage: &StagingFile,
    expected_input_size: usize,
    discard_unshrunk: bool,
) -> Result<bool, String> {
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
        discard_unshrunk,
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

pub(crate) fn begin_step(label: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{label}...");
    let _ = out.flush();
}

pub(crate) fn end_step(result: &str) {
    println!("{STEP_DONE} {result}");
}

pub(crate) fn fail_step(result: &str) {
    println!("{STEP_FAILED} {result}");
    let _ = std::io::stdout().lock().flush();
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

/// "3024x4032, Progressive YCbCr 4:2:0, Source-derived Q92 quantization, EXIF orientation applied, metadata removed."
pub(crate) fn describe_optimized_cover(info: &crate::jpeg_preprocess::CoverImageInfo) -> String {
    // The default and Bluesky transforms are lossless, so the quantization
    // tables (and the quality estimated from them) are the source image's own.
    format!(
        "{}x{}, {} {}, Source-derived Q{} quantization, {}metadata removed.",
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
        }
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
        let cases: &[(&[u8], &str)] = &[
            (b"PK\x03\x04\x14\x00", "ZIP"),
            (b"7z\xbc\xaf\x27\x1c\x00\x04", "7-Zip"),
            (b"\x1f\x8b\x08\x00", "gzip"),
            (b"BZh91AY&SY", "bzip2"),
            (b"\x28\xb5\x2f\xfd\x04", "Zstandard"),
            (b"\xff\xd8\xff\xe0\x00\x10JFIF", "JPEG"),
            (b"\x89PNG\r\n\x1a\n\x00\x00", "PNG"),
            (b"RIFF\x00\x00\x00\x00WEBPVP8 ", "WebP"),
            (b"\x00\x00\x00\x20ftypisom", "MP4/ISO media"),
            (b"\x1a\x45\xdf\xa3\x9f", "Matroska/WebM"),
            (b"ID3\x04\x00", "MP3"),
            (b"\xff\xfb\x90\x00", "MPEG audio"),
            (b"\xff\xf3\x48\xc4", "MPEG audio"),
            (b"\xff\xfd\x80\x04", "MPEG audio"),
            (b"\xff\xf1\x50\x80", "MPEG audio"),
        ];
        for (header, name) in cases {
            assert_eq!(detect_compressed_format(header), Some(*name), "{name}");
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
        let renamed_zip = dir.join(format!("jdvrif_hdr_{nonce}_{}.txt", std::process::id()));
        let fake_zip = dir.join(format!("jdvrif_hdr_{nonce}_{}.zip", std::process::id()));
        std::fs::write(&renamed_zip, b"PK\x03\x04\x14\x00\x00\x00").expect("write");
        std::fs::write(&fake_zip, b"plain text, not an archive").expect("write");

        // Small payloads never read the header.
        assert_eq!(
            compression_bypass_reason(&renamed_zip, COMPRESS_BYPASS_SIZE),
            Ok(None)
        );
        assert_eq!(
            compression_bypass_reason(&renamed_zip, COMPRESS_BYPASS_SIZE + 1),
            Ok(Some(
                "skipped (file header shows ZIP data, already compressed).".to_string()
            ))
        );
        assert_eq!(already_compressed_format(&fake_zip), Ok(None));
        let _ = std::fs::remove_file(&renamed_zip);
        let _ = std::fs::remove_file(&fake_zip);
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
        for threads in [1usize, 2, 5] {
            let stage =
                crate::common::StagingFile::new(Path::new(""), "test_par").expect("staging file");
            assert_eq!(
                parallel_deflate_file_to_path(&text_path, &stage, text.len(), true, threads),
                Ok(true)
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
        assert_eq!(
            parallel_deflate_file_to_path(&noise_path, &stage, noise.len(), true, 2),
            Ok(false)
        );
        assert_eq!(
            parallel_deflate_file_to_path(&noise_path, &stage, noise.len(), false, 2),
            Ok(true)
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
            parallel_deflate_file_to_path(&noise_path, &stage, 4096, false, 2)
                .expect_err("growth must be rejected")
                .contains("changed while compressing")
        );
        // So is one that shrank: the read that runs out fails mid-run, while
        // other workers are deflating or waiting, and every worker stops.
        assert!(parallel_deflate_file_to_path(
            &text_path,
            &stage,
            20 * PARALLEL_SLICE_SIZE,
            false,
            4
        )
        .expect_err("shrinking must be rejected")
        .contains("changed while compressing"));

        let _ = std::fs::remove_file(text_path);
        let _ = std::fs::remove_file(noise_path);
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
        assert_eq!(
            zlib_compress_file_to_path_native(&noise_path, &stage, noise.len(), true),
            Ok(false)
        );
        assert_eq!(
            zlib_compress_file_to_path_native(&noise_path, &stage, noise.len(), false),
            Ok(true)
        );
        assert!(std::fs::metadata(stage.path()).expect("stage").len() >= noise.len() as u64);
        assert_eq!(
            zlib_compress_file_to_path_native(&text_path, &stage, text.len(), true),
            Ok(true)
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

        let err = zlib_compress_file_to_path_native(&input, &stage, 9, true)
            .expect_err("growth must be rejected");
        assert!(err.contains("changed while compressing"));

        // The partially written stage has no directory entry to leave behind:
        // the fd still resolves, but only to an unlinked inode.
        let target = std::fs::read_link(stage.path()).expect("staging fd link");
        assert!(target.to_string_lossy().ends_with("(deleted)"));

        let _ = std::fs::remove_file(input);
    }
}
