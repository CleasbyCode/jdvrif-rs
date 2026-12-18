use crate::cli::ConcealOption;
use crate::common::{
    open_validated_file_for_read, open_validated_reddit_cover_for_read,
    open_validated_twitter_cover_for_read, span_has_range, StagingFile,
};
use crate::conceal_helpers::{
    available_parallelism_cached, begin_compress_step, begin_step, clear_compress_wait,
    compatible_platforms, compression_bypass_reason_from_file, deliver_conceal_key,
    describe_compression, describe_optimized_cover, end_compress_step, end_step, fail_step,
    format_size_precise, generate_recovery_key, percent_text, print_conceal_complete,
    print_conceal_header, try_zlib_compress_file_to_memory, validate_combined_size_limits,
    validate_combined_size_limits_figure, validate_data_filename,
    zlib_compress_file_to_path_from_file, CompressOutcome, MemoryCompress,
    BLUESKY_PLATFORM_REPORT,
    DEFAULT_SIZE_LIMIT_ERROR, ENCRYPTION_RESULT,
};
use crate::conceal_segments::{
    bluesky_components_configuration, bluesky_segment_use, default_mode_first_segment_fits_twitter,
    make_bluesky_segment_template, make_default_segment_template_for_cover, BlueskyCoverExifInfo,
    BlueskySegmentStreamBuilder, EmbeddedJpgWriter, SegmentedEmbedSummary,
};
use crate::constants::{
    stream_mode_byte, BLUESKY_KDF_METADATA_INDEX, DEFAULT_KDF_METADATA_INDEX, KDF_ALG_ARGON2ID13,
    KDF_ALG_OFFSET, KDF_COST_FIELD_BYTES, KDF_MAGIC_OFFSET, KDF_MEMLIMIT_OFFSET,
    KDF_METADATA_MAGIC_V5, KDF_METADATA_REGION_BYTES, KDF_NONCE_OFFSET, KDF_OPSLIMIT_OFFSET,
    KDF_SALT_OFFSET, KDF_SENTINEL, KDF_SENTINEL_OFFSET, LARGE_FILE_SIZE, MAX_SIZE_CONCEAL,
    NO_ZLIB_COMPRESSION_ID, NO_ZLIB_COMPRESSION_ID_INDEX, REDDIT_UPLOAD_SIZE_LIMIT,
    STREAM_CHUNK_SIZE, STREAM_FRAME_LEN_BYTES, TWITTER_UPLOAD_SIZE_LIMIT,
};
use crate::crypto::{argon2id13, randombytes_into, secretstream};
use crate::decrypt::{derive_key_from_recovery_key, KDF_PARAMS_CURRENT};
use crate::jpeg_preprocess::{MAX_BLUESKY_IMAGE_SIZE, MAX_OPTIMIZED_IMAGE_SIZE};
use crate::reddit;
use crate::runtime::JdvrifError;
use crate::signal::check_cancellation;
use crate::twitter;
use std::cmp;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use zeroize::Zeroizing;

const REDDIT_UPLOAD_MIB: usize = REDDIT_UPLOAD_SIZE_LIMIT / (1024 * 1024);
const TWITTER_UPLOAD_MIB: usize = TWITTER_UPLOAD_SIZE_LIMIT / (1024 * 1024);

const BYTES_PER_KIBIBYTE: usize = 1024;

fn estimate_prefixed_stream_encrypted_size(
    input_size: usize,
    prefix_plain_len: usize,
) -> Result<usize, String> {
    if prefix_plain_len > usize::MAX - input_size {
        return Err("File Size Error: Encrypted output overflow.".to_string());
    }
    let total_plain_size = input_size + prefix_plain_len;
    if total_plain_size == 0 {
        return Ok(0);
    }

    let chunk_count = total_plain_size.div_ceil(STREAM_CHUNK_SIZE);

    let per_chunk_overhead = secretstream::ABYTES + STREAM_FRAME_LEN_BYTES;
    if chunk_count > (usize::MAX - total_plain_size) / per_chunk_overhead {
        return Err("File Size Error: Encrypted output overflow.".to_string());
    }

    Ok(total_plain_size + chunk_count * per_chunk_overhead)
}

enum PayloadReader<'a> {
    Source(&'a mut File),
    Staged(File),
    Memory(Zeroizing<Vec<u8>>),
}

struct PreparedPayloadInput<'a> {
    reader: PayloadReader<'a>,
    size: usize,
    is_compressed: bool,
    // Keeps a link-free compressed staging inode alive alongside its reader;
    // dropping this struct closes both fds and frees the inode's disk blocks.
    _compressed_stage: Option<StagingFile>,
}

/// Whether the payload may be stored uncompressed when compression does not
/// shrink it. Bluesky cannot: its layout has no compression marker, and its
/// recovery always inflates.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RawStorage {
    Allowed,
    Forbidden,
}

/// No stored form of the payload fits the budget. Compression stopped as soon
/// as that was certain, and nothing was kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OverBudget {
    /// The smallest stored form is at least this many bytes, always more than
    /// the budget: exact (the input stored uncompressed) when `exact` is set,
    /// and otherwise only as tight as the point where compression stopped.
    stored_size_at_least: usize,
    exact: bool,
}

fn raw_payload_input(source_input: &mut File, source_data_size: usize) -> PreparedPayloadInput<'_> {
    PreparedPayloadInput {
        reader: PayloadReader::Source(source_input),
        size: source_data_size,
        is_compressed: false,
        _compressed_stage: None,
    }
}

/// Compress the payload (unless bypassed) and keep whichever form is smaller.
/// A ratio near 1:1 is common for random or already-compressed data, where the
/// zlib framing would otherwise make the stored payload larger than the file.
///
/// The stream is held to a limit, so compression stops as soon as the outcome
/// is certain (mirrors the C++ `preparePayloadInput`):
/// - The original form is allowed and fits `max_stored_size`: the stream must
///   be smaller than the input (the smaller-of-the-two rule); one that is not
///   falls back to storing the input as it is.
/// - Otherwise the stream must fit the budget itself. One that does not means
///   no stored form fits, and the payload is refused (`Err(OverBudget)`), not
///   stored raw.
fn prepare_payload_input<'a>(
    source_input: &'a mut File,
    source_data_size: usize,
    bypass_compression: bool,
    raw_storage: RawStorage,
    max_stored_size: usize,
    staging_tag: &str,
    compression_error: &str,
) -> Result<Result<PreparedPayloadInput<'a>, OverBudget>, JdvrifError> {
    let raw_fits = source_data_size <= max_stored_size;
    if bypass_compression {
        if raw_fits {
            return Ok(Ok(raw_payload_input(source_input, source_data_size)));
        }
        return Ok(Err(OverBudget {
            stored_size_at_least: source_data_size,
            exact: true,
        }));
    }

    let raw_allowed = raw_storage == RawStorage::Allowed;
    let raw_usable = raw_allowed && raw_fits;
    // Open files are never empty, and an empty input could not be beaten anyway.
    if raw_usable && source_data_size == 0 {
        return Ok(Ok(raw_payload_input(source_input, source_data_size)));
    }
    let stream_limit = if raw_usable {
        source_data_size - 1
    } else {
        max_stored_size
    };
    // Neither form fits. A permitted original form is also too large, so the
    // stored size is the smaller of the two, and when the stream is known to be
    // no smaller than the input, that is exactly the input.
    let over_budget = |stream_size_at_least: usize| {
        if raw_allowed && source_data_size <= stream_size_at_least {
            OverBudget {
                stored_size_at_least: source_data_size,
                exact: true,
            }
        } else {
            OverBudget {
                stored_size_at_least: stream_size_at_least,
                exact: false,
            }
        }
    };

    match try_zlib_compress_file_to_memory(source_input, source_data_size, stream_limit)
        .map_err(JdvrifError::from)?
    {
        MemoryCompress::Compressed(compressed_bytes) => {
            let compressed_size = compressed_bytes.len();
            if compressed_size == 0 || compressed_size > stream_limit {
                return Err(JdvrifError::new(compression_error));
            }
            return Ok(Ok(PreparedPayloadInput {
                reader: PayloadReader::Memory(compressed_bytes),
                size: compressed_size,
                is_compressed: true,
                _compressed_stage: None,
            }));
        }
        MemoryCompress::OverLimit {
            stream_size_at_least,
        } => {
            if raw_usable {
                return Ok(Ok(raw_payload_input(source_input, source_data_size)));
            }
            return Ok(Err(over_budget(stream_size_at_least)));
        }
        MemoryCompress::NeedsStaging => {}
    }

    let stage = StagingFile::new(Path::new(""), staging_tag).map_err(JdvrifError::from)?;
    // A stream over the limit is never written past it, nor finished.
    let outcome = zlib_compress_file_to_path_from_file(
        source_input,
        &stage,
        source_data_size,
        stream_limit,
    )
    .map_err(JdvrifError::from)?;
    if let CompressOutcome::OverLimit {
        stream_size_at_least,
    } = outcome
    {
        drop(stage);
        if raw_usable {
            return Ok(Ok(raw_payload_input(source_input, source_data_size)));
        }
        return Ok(Err(over_budget(stream_size_at_least)));
    }
    let compressed_size = stage
        .size(compression_error, true)
        .map_err(JdvrifError::from)?;
    if compressed_size == 0 || compressed_size > stream_limit {
        return Err(JdvrifError::new(compression_error));
    }
    let staged_reader = stage
        .open_reader(compression_error)
        .map_err(JdvrifError::from)?;
    Ok(Ok(PreparedPayloadInput {
        reader: PayloadReader::Staged(staged_reader),
        size: compressed_size,
        is_compressed: true,
        _compressed_stage: Some(stage),
    }))
}

#[derive(Clone, Copy)]
struct CarrierCapacityLimits {
    conservative_compressed: usize,
    recommended_compressed: usize,
}

type CarrierEnvelopeSizeFunction = fn(usize) -> Result<usize, String>;

/// The largest stored payload size in `[0, upper]` whose encrypted form, behind
/// this filename's prefix, satisfies `encrypted_fits`; 0 when not even an empty
/// payload's does. `encrypted_fits` must be monotone: once false for a size,
/// false for every larger one.
fn max_stored_payload_size(
    filename_length: usize,
    mut upper: usize,
    encrypted_fits: impl Fn(usize) -> Result<bool, String>,
) -> Result<usize, String> {
    let filename_prefix_size = 1usize
        .checked_add(filename_length)
        .ok_or_else(|| "File Size Error: Encrypted output overflow.".to_string())?;
    let fits = |stored_payload_size: usize| -> Result<bool, String> {
        encrypted_fits(estimate_prefixed_stream_encrypted_size(
            stored_payload_size,
            filename_prefix_size,
        )?)
    };

    if !fits(0)? {
        return Ok(0);
    }
    let mut lower = 0usize;
    while lower < upper {
        let middle = lower + (upper - lower).div_ceil(2);
        if fits(middle)? {
            lower = middle;
        } else {
            upper = middle - 1;
        }
    }
    Ok(lower)
}

fn max_carrier_stored_payload(
    carrier_capacity: usize,
    filename_length: usize,
    envelope_size: CarrierEnvelopeSizeFunction,
) -> Result<usize, String> {
    max_stored_payload_size(filename_length, carrier_capacity, |encrypted_size| {
        Ok(envelope_size(encrypted_size)? <= carrier_capacity)
    })
}

/// The largest stored (compressed) payload a Bluesky image can carry with this
/// filename, segment template and cover. The absolute ciphertext ceiling bounds
/// it first; within that, the encrypted framing must fit the segment packer's
/// capacity, and the segments plus the cover the 2,000,000-byte image limit.
/// `validate_combined_size_limits` applies the same two tests to the actual
/// size.
fn max_bluesky_stored_payload(
    template_size: usize,
    jpg_size: usize,
    filename_length: usize,
) -> Result<usize, String> {
    let cipher_limit = crate::extract::max_bluesky_embedded_cipher_capacity()?;
    let Some(segment_room) = MAX_BLUESKY_IMAGE_SIZE.checked_sub(jpg_size) else {
        return Ok(0);
    };
    max_stored_payload_size(filename_length, cipher_limit, |encrypted_size| {
        Ok(encrypted_size <= cipher_limit
            && crate::conceal_segments::bluesky_embedded_segments_size(template_size, encrypted_size)?
                <= segment_room)
    })
}

/// The largest stored payload a default-mode image can carry within the 2 GiB
/// combined output cap for this filename, segment template and cover.
fn max_default_stored_payload(
    template_size: usize,
    jpg_size: usize,
    filename_length: usize,
) -> Result<usize, String> {
    if jpg_size > MAX_SIZE_CONCEAL {
        return Ok(0);
    }
    max_stored_payload_size(filename_length, MAX_SIZE_CONCEAL, |encrypted_size| {
        Ok(
            crate::conceal_segments::embedded_jpg_size(template_size, encrypted_size, jpg_size)?
                <= MAX_SIZE_CONCEAL,
        )
    })
}

fn carrier_capacity_limits(
    carrier_capacity: usize,
    envelope_size: CarrierEnvelopeSizeFunction,
) -> Result<CarrierCapacityLimits, String> {
    let conservative_compressed = max_carrier_stored_payload(
        carrier_capacity,
        crate::constants::DATA_FILENAME_MAX_LENGTH,
        envelope_size,
    )?;
    Ok(CarrierCapacityLimits {
        conservative_compressed,
        recommended_compressed: conservative_compressed.saturating_sub(BYTES_PER_KIBIBYTE),
    })
}

fn write_carrier_capacity_limits(
    out: &mut impl std::io::Write,
    theoretical_label: &str,
    theoretical_capacity: usize,
    limits: CarrierCapacityLimits,
) -> std::io::Result<()> {
    writeln!(
        out,
        "{theoretical_label:<71}{theoretical_capacity} bytes (~{}KiB).",
        theoretical_capacity / BYTES_PER_KIBIBYTE
    )?;
    writeln!(
        out,
        "{:<71}{} bytes (~{}KiB).",
        "Conservative maximum stored payload capacity with a 20-byte filename:",
        limits.conservative_compressed,
        limits.conservative_compressed / BYTES_PER_KIBIBYTE
    )?;
    writeln!(
        out,
        "{:<71}{} bytes (~{}KiB).",
        "Recommended  maximum stored payload capacity with a 20-byte filename:",
        limits.recommended_compressed,
        limits.recommended_compressed / BYTES_PER_KIBIBYTE
    )
}

/// What is known about the stored payload that did not fit.
#[derive(Clone, Copy)]
struct StoredPayloadFigure {
    /// Exact, or a lower bound when compression stopped early.
    size: usize,
    exact: bool,
    /// Exact figures only: whether the stored form is the zlib stream.
    compressed: bool,
}

/// The payload does not fit this cover with this filename: a hard limit, so
/// report the real figures for the supplied filename rather than the generic
/// 20-byte-filename guidance that capsize prints. When compression stopped
/// early, the stored size, the envelope and the overage are lower bounds, and
/// are reported as such.
fn fail_carrier_payload_capacity(
    capacity_kind: &str,
    payload_capacity: usize,
    carrier_envelope_size: CarrierEnvelopeSizeFunction,
    source_data_size: usize,
    stored: StoredPayloadFigure,
    filename_size: usize,
) -> Result<(), JdvrifError> {
    const LABEL_WIDTH: usize = 57;
    let stored_payload_size = stored.size;
    let envelope_size = carrier_envelope_size(
        estimate_prefixed_stream_encrypted_size(stored_payload_size, 1 + filename_size)
            .map_err(JdvrifError::from)?,
    )
    .map_err(JdvrifError::from)?;
    let overhead_size = envelope_size - stored_payload_size;
    let at_least = if stored.exact { "" } else { "at least " };
    let max_stored_payload =
        max_carrier_stored_payload(payload_capacity, filename_size, carrier_envelope_size)
            .map_err(JdvrifError::from)?;
    let bytes_over = if stored_payload_size > max_stored_payload {
        stored_payload_size - max_stored_payload
    } else {
        1
    };
    let recommended_payload = max_stored_payload.saturating_sub(BYTES_PER_KIBIBYTE);
    let storage_note = if !stored.exact {
        format!(
            "compression stopped once its output passed the maximum below; the file is {source_data_size} bytes uncompressed"
        )
    } else if stored.compressed {
        format!("compressed by jdvrif from {source_data_size} bytes")
    } else {
        "stored uncompressed; compression did not reduce it".to_string()
    };

    // The prepare step has already printed the cover summary.
    println!();
    println!(
        "{:<LABEL_WIDTH$}{at_least}{stored_payload_size} bytes ({storage_note}).",
        "Stored payload size:"
    );
    println!(
        "{:<LABEL_WIDTH$}{overhead_size} bytes ({filename_size}-byte filename).",
        "Encryption and carrier overhead:"
    );
    println!(
        "{:<LABEL_WIDTH$}{at_least}{envelope_size} bytes.",
        "Total carrier envelope size:"
    );
    println!(
        "{:<LABEL_WIDTH$}{payload_capacity} bytes.",
        format!("Theoretical {capacity_kind} capacity of this cover image:")
    );
    println!(
        "{:<LABEL_WIDTH$}{max_stored_payload} bytes (~{}KiB).",
        "Maximum stored payload size for this filename:",
        max_stored_payload / BYTES_PER_KIBIBYTE
    );
    if recommended_payload > 0 {
        println!(
            "{:<LABEL_WIDTH$}{recommended_payload} bytes (~{}KiB, keeps 1KiB headroom).",
            "Recommended stored payload size:",
            recommended_payload / BYTES_PER_KIBIBYTE
        );
    }
    let _ = std::io::stdout().lock().flush();

    let message = if max_stored_payload == 0 {
        let max_stored_with_min_filename =
            max_carrier_stored_payload(payload_capacity, 1, carrier_envelope_size)
                .map_err(JdvrifError::from)?;
        if max_stored_with_min_filename == 0 {
            let min_any_file_envelope = carrier_envelope_size(
                estimate_prefixed_stream_encrypted_size(1, 2).map_err(JdvrifError::from)?,
            )
            .map_err(JdvrifError::from)?;
            format!(
                "Data File Size Error: This cover image does not have enough usable capacity to conceal any file (theoretical {capacity_kind} capacity is {payload_capacity} byte{}; at least {min_any_file_envelope} bytes are required for a 1-byte file with a 1-byte filename).\n                      Use a larger or more detailed cover image.",
                if payload_capacity == 1 { "" } else { "s" },
            )
        } else {
            let envelope_over = envelope_size.saturating_sub(payload_capacity).max(1);
            format!(
                "Data File Size Error: This cover image cannot conceal any file with a {filename_size}-byte filename (theoretical {capacity_kind} capacity is {payload_capacity} bytes; encryption and carrier overhead with this filename require {overhead_size} bytes, exceeding capacity by {at_least}{envelope_over} byte{} for this payload; up to {max_stored_with_min_filename} byte{} can be stored with a 1-byte filename).\n                      Use a shorter filename, a smaller data file, or a larger cover image.",
                if envelope_over == 1 { "" } else { "s" },
                if max_stored_with_min_filename == 1 { "" } else { "s" },
            )
        }
    } else if !stored.exact {
        format!(
            "Data File Size Error: Stored payload exceeds this cover image's capacity (at least {stored_payload_size} bytes, against a maximum of {max_stored_payload} byte{} for this filename).\n                      Use a smaller data file or a larger cover image.",
            if max_stored_payload == 1 { "" } else { "s" },
        )
    } else {
        format!(
            "Data File Size Error: Stored payload of {stored_payload_size} byte{} exceeds this cover image's capacity by {bytes_over} byte{}.\n                      Use a smaller data file or a larger cover image.",
            if stored_payload_size == 1 { "" } else { "s" },
            if bytes_over == 1 { "" } else { "s" },
        )
    };
    Err(JdvrifError::new(message))
}

/// No stored form of the payload fits this cover with this filename: end the
/// compress step, fail the capacity step and report (mirrors the C++ carrier
/// path).
fn fail_carrier_over_budget(
    capacity_kind: &str,
    payload_capacity: usize,
    carrier_envelope_size: CarrierEnvelopeSizeFunction,
    source_data_size: usize,
    over: OverBudget,
    max_stored_payload: usize,
    filename_size: usize,
) -> Result<(), JdvrifError> {
    if over.exact {
        end_step("no size reduction, stored uncompressed.");
    } else {
        end_step(&format!(
            "stopped: the stored payload cannot fit the {max_stored_payload}-byte maximum for this cover and filename."
        ));
    }
    begin_step("Checking cover capacity");
    fail_step("does not fit.");
    fail_carrier_payload_capacity(
        capacity_kind,
        payload_capacity,
        carrier_envelope_size,
        source_data_size,
        StoredPayloadFigure {
            size: over.stored_size_at_least,
            exact: over.exact,
            compressed: false,
        },
        filename_size,
    )
}

/// What the stream encryptor hands its sink, in order: the stream header
/// once, before anything else, then the framed ciphertext piece by piece.
enum StreamPiece<'a> {
    Header(&'a secretstream::Header),
    Bytes(&'a [u8]),
}

#[cfg(test)]
fn encrypt_file_with_secretstream_to_sink<F>(
    input: &mut File,
    input_size: usize,
    prefix_plaintext: &[u8],
    authenticated_mode: u8,
    key: &secretstream::Key,
    sink: F,
) -> Result<secretstream::Header, String>
where
    F: FnMut(&[u8]) -> Result<(), String>,
{
    let mut reader = PayloadReader::Source(input);
    encrypt_payload_with_secretstream_to_sink(
        &mut reader,
        input_size,
        prefix_plaintext,
        authenticated_mode,
        key,
        sink,
    )
}

fn encrypt_payload_with_secretstream_to_sink<F>(
    input: &mut PayloadReader<'_>,
    input_size: usize,
    prefix_plaintext: &[u8],
    authenticated_mode: u8,
    key: &secretstream::Key,
    mut sink: F,
) -> Result<secretstream::Header, String>
where
    F: FnMut(&[u8]) -> Result<(), String>,
{
    encrypt_payload_with_secretstream_pieces(
        input,
        input_size,
        prefix_plaintext,
        authenticated_mode,
        key,
        |piece| match piece {
            StreamPiece::Header(_) => Ok(()),
            StreamPiece::Bytes(bytes) => sink(bytes),
        },
    )
}

/// The encryptor itself. A sink that writes the ciphertext out as it arrives
/// needs the stream header first (it belongs in the KDF metadata that goes out
/// ahead of the payload), so the header is delivered as the first piece.
fn encrypt_payload_with_secretstream_pieces<F>(
    input: &mut PayloadReader<'_>,
    input_size: usize,
    prefix_plaintext: &[u8],
    authenticated_mode: u8,
    key: &secretstream::Key,
    mut sink: F,
) -> Result<secretstream::Header, String>
where
    F: FnMut(StreamPiece<'_>) -> Result<(), String>,
{
    if input_size == 0 {
        return Err("Data File Error: File is empty.".to_string());
    }
    if prefix_plaintext.len() > usize::MAX - input_size {
        return Err("File Size Error: Encrypted output overflow.".to_string());
    }
    match input {
        PayloadReader::Source(file) => {
            file.seek(SeekFrom::Start(0))
                .map_err(|_| "Read Error: Failed while reading input file.".to_string())?;
        }
        PayloadReader::Staged(file) => {
            file.seek(SeekFrom::Start(0))
                .map_err(|_| "Read Error: Failed while reading input file.".to_string())?;
        }
        PayloadReader::Memory(bytes) => {
            if bytes.len() != input_size {
                return Err("Internal Error: Plaintext size accounting mismatch.".to_string());
            }
        }
    }

    let (mut stream, header) = secretstream::Stream::init_push(key)
        .map_err(|_| "crypto_secretstream init_push failed".to_string())?;
    sink(StreamPiece::Header(&header))?;
    let associated_data = [authenticated_mode];

    let mut push_plain_chunk = |plain_chunk: &[u8], is_final: bool| -> Result<(), String> {
        check_cancellation()?;
        let tag = if is_final {
            secretstream::Tag::Final
        } else {
            secretstream::Tag::Message
        };
        let cipher = stream
            .push(plain_chunk, Some(&associated_data), tag)
            .map_err(|_| "crypto_secretstream push failed".to_string())?;

        let frame_len = u32::try_from(cipher.len())
            .map_err(|_| "File Size Error: Stream chunk exceeds size limit.".to_string())?;
        sink(StreamPiece::Bytes(&frame_len.to_be_bytes()))?;
        sink(StreamPiece::Bytes(&cipher))?;
        check_cancellation()
    };

    let total_plain_size = input_size + prefix_plaintext.len();
    let chunk_cap = cmp::min(STREAM_CHUNK_SIZE, total_plain_size);

    match input {
        PayloadReader::Memory(bytes) => {
            let mut prefix_off = 0usize;
            let mut input_off = 0usize;
            let mut in_chunk = Zeroizing::new(Vec::new());
            while prefix_off < prefix_plaintext.len() || input_off < bytes.len() {
                check_cancellation()?;
                if prefix_off == prefix_plaintext.len() {
                    let take = cmp::min(chunk_cap, bytes.len() - input_off);
                    let slice = &bytes[input_off..input_off + take];
                    input_off += take;
                    let is_final = input_off == bytes.len();
                    push_plain_chunk(slice, is_final)?;
                } else {
                    if in_chunk.len() < chunk_cap {
                        *in_chunk = vec![0u8; chunk_cap];
                    }
                    let prefix_bytes = cmp::min(chunk_cap, prefix_plaintext.len() - prefix_off);
                    in_chunk[..prefix_bytes]
                        .copy_from_slice(&prefix_plaintext[prefix_off..prefix_off + prefix_bytes]);
                    prefix_off += prefix_bytes;
                    let mut filled = prefix_bytes;
                    if filled < chunk_cap && input_off < bytes.len() {
                        let mem_bytes = cmp::min(chunk_cap - filled, bytes.len() - input_off);
                        in_chunk[filled..filled + mem_bytes]
                            .copy_from_slice(&bytes[input_off..input_off + mem_bytes]);
                        filled += mem_bytes;
                        input_off += mem_bytes;
                    }
                    let is_final =
                        prefix_off == prefix_plaintext.len() && input_off == bytes.len();
                    push_plain_chunk(&in_chunk[..filled], is_final)?;
                }
            }
        }
        PayloadReader::Source(file) => {
            encrypt_file_chunks(file, input_size, prefix_plaintext, chunk_cap, &mut push_plain_chunk)?;
        }
        PayloadReader::Staged(file) => {
            encrypt_file_chunks(file, input_size, prefix_plaintext, chunk_cap, &mut push_plain_chunk)?;
        }
    }

    Ok(header)
}

fn encrypt_file_chunks<F>(
    input: &mut File,
    input_size: usize,
    prefix_plaintext: &[u8],
    chunk_cap: usize,
    push_plain_chunk: &mut F,
) -> Result<(), String>
where
    F: FnMut(&[u8], bool) -> Result<(), String>,
{
    let mut prefix_off = 0usize;
    let mut input_left = input_size;
    let mut in_chunk = Zeroizing::new(vec![0u8; chunk_cap]);

    while prefix_off < prefix_plaintext.len() || input_left > 0 {
        check_cancellation()?;
        let mut filled = 0usize;

        if prefix_off < prefix_plaintext.len() {
            let prefix_bytes = cmp::min(chunk_cap, prefix_plaintext.len() - prefix_off);
            in_chunk[..prefix_bytes]
                .copy_from_slice(&prefix_plaintext[prefix_off..prefix_off + prefix_bytes]);
            prefix_off += prefix_bytes;
            filled = prefix_bytes;
        }

        if filled < chunk_cap && input_left > 0 {
            let file_bytes = cmp::min(chunk_cap - filled, input_left);
            input
                .read_exact(&mut in_chunk[filled..filled + file_bytes])
                .map_err(|_| {
                    "Read Error: Failed to read full input while encrypting.".to_string()
                })?;
            filled += file_bytes;
            input_left -= file_bytes;
        }

        if filled == 0 {
            return Err("Internal Error: Plaintext size accounting mismatch.".to_string());
        }

        let is_final = prefix_off == prefix_plaintext.len() && input_left == 0;
        push_plain_chunk(&in_chunk[..filled], is_final)?;
    }

    let mut trailing = [0u8; 1];
    if input
        .read(&mut trailing)
        .map_err(|_| "Read Error: Failed while reading input file.".to_string())?
        != 0
    {
        return Err("Read Error: Input file changed while encrypting.".to_string());
    }
    Ok(())
}

/// Encrypt directly into an in-memory buffer for the bounded DCT carrier modes.
fn encrypt_payload_with_secretstream_to_vec(
    input: &mut PayloadReader<'_>,
    input_size: usize,
    prefix_plaintext: &[u8],
    authenticated_mode: u8,
    key: &secretstream::Key,
    expected_encrypted_size: usize,
) -> Result<(secretstream::Header, Zeroizing<Vec<u8>>), String> {
    let mut out = Zeroizing::new(Vec::with_capacity(expected_encrypted_size));
    let header = encrypt_payload_with_secretstream_to_sink(
        input,
        input_size,
        prefix_plaintext,
        authenticated_mode,
        key,
        |chunk| {
            out.extend_from_slice(chunk);
            Ok(())
        },
    )?;
    Ok((header, out))
}

fn generate_kdf_salt() -> Result<[u8; argon2id13::SALTBYTES], JdvrifError> {
    let mut salt = [0u8; argon2id13::SALTBYTES];
    loop {
        randombytes_into(&mut salt)
            .map_err(|_| JdvrifError::new("CSPRNG Error: Failed to generate salt."))?;
        if salt != crate::crypto::CARRIER_V3_KDF_SALT {
            return Ok(salt);
        }
    }
}

/// Derives the carrier mode's stream key and 128-bit carrier key concurrently
/// when two or more hardware threads are available.
fn derive_carrier_mode_keys(
    recovery_key: &crate::key_codec::RecoveryKey,
    salt: &[u8; argon2id13::SALTBYTES],
) -> Result<(secretstream::Key, Box<Zeroizing<[u8; 16]>>), JdvrifError> {
    let par = available_parallelism_cached();
    let (stream_res, carrier_res) = if par >= 2 {
        std::thread::scope(|scope| {
            let carrier_handle = std::thread::Builder::new().spawn_scoped(scope, || {
                crate::crypto::derive_carrier_key128_from_recovery_key(recovery_key)
                    .map_err(|_| JdvrifError::new("KDF Error: Unable to derive carrier key."))
            });
            let stream_res = derive_key_from_recovery_key(recovery_key, salt, KDF_PARAMS_CURRENT)
                .map_err(JdvrifError::from);
            let carrier_res = match carrier_handle {
                Ok(handle) => handle
                    .join()
                    .unwrap_or_else(|_| Err(JdvrifError::new("KDF Error: Unable to derive carrier key."))),
                Err(_) => crate::crypto::derive_carrier_key128_from_recovery_key(recovery_key)
                    .map_err(|_| JdvrifError::new("KDF Error: Unable to derive carrier key.")),
            };
            (stream_res, carrier_res)
        })
    } else {
        let stream_res = derive_key_from_recovery_key(recovery_key, salt, KDF_PARAMS_CURRENT)
            .map_err(JdvrifError::from);
        let carrier_res = crate::crypto::derive_carrier_key128_from_recovery_key(recovery_key)
            .map_err(|_| JdvrifError::new("KDF Error: Unable to derive carrier key."));
        (stream_res, carrier_res)
    };
    let key_bytes = stream_res?;
    let carrier_key = carrier_res?;
    let key = secretstream::Key::from_slice(&key_bytes[..])
        .ok_or_else(|| JdvrifError::new("KDF Error: Unable to derive encryption key."))?;
    Ok((key, carrier_key))
}

/// Write the KDF metadata block into `segment_vec` at the given index.
fn write_kdf_metadata(
    segment_vec: &mut [u8],
    kdf_metadata_index: usize,
    salt: &[u8],
    stream_header: &secretstream::Header,
) -> Result<(), String> {
    let mut kdf_region = Zeroizing::new(vec![0u8; KDF_METADATA_REGION_BYTES]);
    randombytes_into(&mut kdf_region)
        .map_err(|_| "CSPRNG Error: Failed to fill KDF metadata region.".to_string())?;
    segment_vec[kdf_metadata_index..kdf_metadata_index + KDF_METADATA_REGION_BYTES]
        .copy_from_slice(&kdf_region);
    segment_vec[kdf_metadata_index + KDF_MAGIC_OFFSET
        ..kdf_metadata_index + KDF_MAGIC_OFFSET + KDF_METADATA_MAGIC_V5.len()]
        .copy_from_slice(&KDF_METADATA_MAGIC_V5);
    segment_vec[kdf_metadata_index + KDF_ALG_OFFSET] = KDF_ALG_ARGON2ID13;
    segment_vec[kdf_metadata_index + KDF_SENTINEL_OFFSET] = KDF_SENTINEL;
    segment_vec
        [kdf_metadata_index + KDF_SALT_OFFSET..kdf_metadata_index + KDF_SALT_OFFSET + salt.len()]
        .copy_from_slice(salt);
    segment_vec[kdf_metadata_index + KDF_NONCE_OFFSET
        ..kdf_metadata_index + KDF_NONCE_OFFSET + stream_header.0.len()]
        .copy_from_slice(&stream_header.0);
    // Record what the key was actually derived with, so these costs can be
    // retuned later without stranding images written today.
    let opslimit = u32::try_from(KDF_PARAMS_CURRENT.opslimit)
        .map_err(|_| "Internal Error: KDF opslimit does not fit its metadata field.".to_string())?;
    let memlimit = u32::try_from(KDF_PARAMS_CURRENT.memlimit)
        .map_err(|_| "Internal Error: KDF memlimit does not fit its metadata field.".to_string())?;
    segment_vec[kdf_metadata_index + KDF_OPSLIMIT_OFFSET
        ..kdf_metadata_index + KDF_OPSLIMIT_OFFSET + KDF_COST_FIELD_BYTES]
        .copy_from_slice(&opslimit.to_be_bytes());
    segment_vec[kdf_metadata_index + KDF_MEMLIMIT_OFFSET
        ..kdf_metadata_index + KDF_MEMLIMIT_OFFSET + KDF_COST_FIELD_BYTES]
        .copy_from_slice(&memlimit.to_be_bytes());
    Ok(())
}

/// The cover's own size was already held to this limit when it was validated
/// for reading, so only the payload is left to check.
fn validate_reddit_payload_limit(payload_size: usize) -> Result<(), String> {
    if payload_size > REDDIT_UPLOAD_SIZE_LIMIT {
        return Err(format!(
            "Data File Size Error: Payload file exceeds Reddit's {REDDIT_UPLOAD_MIB} MiB upload size limit."
        ));
    }
    Ok(())
}

fn prepare_reddit_carrier(
    cover_input: &mut File,
    cover_size: usize,
) -> Result<(reddit::PreparedRedditCover, bool), JdvrifError> {
    let normalized =
        crate::jpeg_preprocess::prepare_cover_image_for_reddit(cover_input, cover_size)
            .map_err(JdvrifError::from)?;
    let prepared_cover = reddit::prepare_cover(normalized.bytes()).map_err(JdvrifError::from)?;
    let orientation_applied = normalized.orientation_applied();
    drop(normalized);

    if prepared_cover.prepared_jpeg_size > REDDIT_UPLOAD_SIZE_LIMIT {
        return Err(JdvrifError::new(format!(
            "Image File Size Error: Transcoded cover image exceeds Reddit's {REDDIT_UPLOAD_MIB} MiB upload size limit."
        )));
    }
    Ok((prepared_cover, orientation_applied))
}

/// Conceal's "Preparing cover image" result.
fn describe_reddit_cover(cover: &reddit::PreparedRedditCover, orientation_applied: bool) -> String {
    format!(
        "{}x{}, Baseline YCbCr 4:2:0, Standard Q75 quantization, {}metadata removed.",
        cover.width,
        cover.height,
        if orientation_applied {
            "EXIF orientation applied, "
        } else {
            ""
        }
    )
}

fn write_reddit_cover_image_summary(
    out: &mut impl std::io::Write,
    cover: &reddit::RedditCoverMeasure,
    source_cover_size: usize,
) -> std::io::Result<()> {
    writeln!(
        out,
        "Cover Image: {}KiB, {}x{}, Baseline YCbCr 4:2:0, Standard Q75 quantization (C3).\n",
        source_cover_size / BYTES_PER_KIBIBYTE,
        cover.width,
        cover.height
    )
}

fn reddit_capacity_limits(
    cover: &reddit::RedditCoverMeasure,
) -> Result<CarrierCapacityLimits, String> {
    carrier_capacity_limits(cover.recompression_capacity, reddit::envelope_size)
}

fn write_reddit_capacity_limits(
    out: &mut impl std::io::Write,
    cover: &reddit::RedditCoverMeasure,
    limits: CarrierCapacityLimits,
) -> std::io::Result<()> {
    writeln!(
        out,
        "{:<71}{} bytes (~{}KiB).",
        "Theoretical C3 capacity limit for this cover image:",
        cover.payload_capacity,
        cover.payload_capacity / BYTES_PER_KIBIBYTE
    )?;
    write_carrier_capacity_limits(
        out,
        "Tested Q75/4:2:0 recompression tolerance for this cover image:",
        cover.recompression_capacity,
        limits,
    )
}

fn run_reddit_conceal(
    cover_input: &mut File,
    cover_size: usize,
    source_input: &mut File,
    source_data_size: usize,
    data_filename: &[u8],
) -> Result<(), JdvrifError> {
    begin_step("Preparing cover image");
    let (prepared_cover, orientation_applied) = prepare_reddit_carrier(cover_input, cover_size)?;
    end_step(&describe_reddit_cover(&prepared_cover, orientation_applied));

    // The carrier budget is small and every byte matters, so always try
    // compression and keep whichever form is smaller (the envelope flag records
    // which). Inputs are capped at the upload limit, so the trial deflate is
    // cheap. Too quick for the large-file wait note. The most this cover can
    // store with this filename bounds it: compression of a payload that cannot
    // fit stops as soon as that is certain.
    const _: () = assert!(REDDIT_UPLOAD_SIZE_LIMIT <= LARGE_FILE_SIZE);
    let max_stored_payload = max_carrier_stored_payload(
        prepared_cover.payload_capacity,
        data_filename.len(),
        reddit::envelope_size,
    )
    .map_err(JdvrifError::from)?;
    begin_step("Compressing data file");
    let prepared = prepare_payload_input(
        source_input,
        source_data_size,
        false,
        RawStorage::Allowed,
        max_stored_payload,
        "reddit_comp",
        "Zlib Compression Error: Failed to build Reddit compressed payload.",
    )?;
    let mut payload_input = match prepared {
        Ok(payload_input) => payload_input,
        Err(over) => {
            return fail_carrier_over_budget(
                "C3",
                prepared_cover.payload_capacity,
                reddit::envelope_size,
                source_data_size,
                over,
                max_stored_payload,
                data_filename.len(),
            )
        }
    };
    end_step(&describe_compression(
        source_data_size,
        payload_input.size,
        payload_input.is_compressed,
        None,
    ));
    let stored_payload_size = payload_input.size;

    let filename_prefix_len = 1usize
        .checked_add(data_filename.len())
        .ok_or_else(|| JdvrifError::new("File Size Error: Encrypted Reddit output overflow."))?;
    begin_step("Checking cover capacity");
    let encrypted_size =
        estimate_prefixed_stream_encrypted_size(stored_payload_size, filename_prefix_len)
            .map_err(JdvrifError::from)?;
    let envelope_size = reddit::envelope_size(encrypted_size).map_err(JdvrifError::from)?;
    if envelope_size > prepared_cover.payload_capacity {
        fail_step("does not fit.");
        return fail_carrier_payload_capacity(
            "C3",
            prepared_cover.payload_capacity,
            reddit::envelope_size,
            source_data_size,
            StoredPayloadFigure {
                size: stored_payload_size,
                exact: true,
                compressed: payload_input.is_compressed,
            },
            data_filename.len(),
        );
    }
    end_step(&format!(
        "{envelope_size} of {} bytes ({}).",
        prepared_cover.payload_capacity,
        percent_text(envelope_size, prepared_cover.payload_capacity)
    ));

    if data_filename.is_empty() || data_filename.len() >= u8::MAX as usize {
        return Err(JdvrifError::new(
            "Data File Error: Invalid data filename length.",
        ));
    }
    let mut filename_prefix = Zeroizing::new(Vec::with_capacity(filename_prefix_len));
    filename_prefix.push(data_filename.len() as u8);
    filename_prefix.extend_from_slice(data_filename);

    begin_step("Encrypting");
    let recovery_key = generate_recovery_key().map_err(JdvrifError::from)?;
    let salt = generate_kdf_salt()?;
    let (key, carrier_key) = derive_carrier_mode_keys(&recovery_key, &salt)?;

    let is_compressed = payload_input.is_compressed;
    let (stream_header, encrypted_data) = encrypt_payload_with_secretstream_to_vec(
        &mut payload_input.reader,
        stored_payload_size,
        &filename_prefix,
        stream_mode_byte(is_compressed),
        &key,
        encrypted_size,
    )
    .map_err(JdvrifError::from)?;
    drop(key);
    drop(payload_input);
    drop(filename_prefix);

    let mut kdf_metadata = Zeroizing::new(vec![0u8; KDF_METADATA_REGION_BYTES]);
    write_kdf_metadata(&mut kdf_metadata, 0, &salt, &stream_header).map_err(JdvrifError::from)?;

    if encrypted_data.len() != encrypted_size {
        return Err(JdvrifError::new(
            "Encryption Error: Reddit encrypted payload has an unexpected size.",
        ));
    }

    let envelope = Zeroizing::new(
        reddit::make_envelope(&kdf_metadata, &encrypted_data, is_compressed)
            .map_err(JdvrifError::from)?,
    );
    drop(kdf_metadata);
    drop(encrypted_data);
    end_step(ENCRYPTION_RESULT);

    begin_step("Embedding");
    let (output_width, output_height) = (prepared_cover.width, prepared_cover.height);
    let embedded_jpeg = match prepared_cover.embed(&carrier_key, &envelope) {
        Ok(jpeg) => jpeg,
        Err(err) => {
            if err.starts_with("Data File Size Error:") {
                fail_step("exceeds cover recompression tolerance.");
            }
            return Err(JdvrifError::from(err));
        }
    };
    // Needed only for the embed, not across the write, fsync and commit.
    drop(carrier_key);
    drop(envelope);
    drop(prepared_cover);
    end_step(
        "Quantization Index Modulation (QIM) --> luminance Discrete Cosine Transform coefficients, three copies per bit (DCT/C3).",
    );

    begin_step("Writing output image");
    let embedded_jpg_size = embedded_jpeg.len();
    if embedded_jpg_size > REDDIT_UPLOAD_SIZE_LIMIT {
        return Err(JdvrifError::new(format!(
            "File Size Error: Final output image exceeds Reddit's {REDDIT_UPLOAD_MIB} MiB upload size limit.\n                 Use a smaller cover image or reduce the size of the payload."
        )));
    }
    let staged_output = crate::output_file::write_to_uncommitted_staged_output(
        Path::new(""),
        "jrif_",
        ".jpg",
        9,
        1 << 20,
        |out| {
            out.write(
                &embedded_jpeg,
                "Write File Error: Output data too large to write.",
            )
        },
    )
    .map_err(JdvrifError::from)?;
    end_step(&format!(
        "{} ({} of Reddit's {REDDIT_UPLOAD_MIB} MiB upload size limit).",
        format_size_precise(embedded_jpg_size),
        percent_text(embedded_jpg_size, REDDIT_UPLOAD_SIZE_LIMIT)
    ));

    let platforms = reddit_platform_report(
        output_width,
        output_height,
        embedded_jpg_size,
    );
    let output_path = staged_output
        .commit_then(|| deliver_conceal_key(&platforms, &recovery_key))
        .map_err(JdvrifError::from)?;
    drop(recovery_key);
    print_conceal_complete(&output_path, embedded_jpg_size).map_err(JdvrifError::from)
}

// A Reddit image also posts to Mastodon when it is within Mastodon's 16 MiB
// upload size limit and 8.3 megapixels (3840x2160 worth of pixels).
const MASTODON_UPLOAD_LIMIT: usize = 16 * 1024 * 1024;
const MASTODON_MAX_PIXELS: u64 = 3840 * 2160;

fn reddit_platform_report(width: u32, height: u32, output_size: usize) -> Vec<String> {
    let mut platforms = vec!["Reddit".to_string()];
    if output_size <= MASTODON_UPLOAD_LIMIT
        && u64::from(width) * u64::from(height) <= MASTODON_MAX_PIXELS
    {
        platforms.push("Mastodon".to_string());
    }
    if output_size <= MAX_BLUESKY_IMAGE_SIZE {
        platforms.push("Bluesky".to_string());
    }
    if platforms.len() == 1 {
        platforms[0] = "Reddit. (Only share this \"file-embedded\" JPG image on Reddit).".to_string();
    }
    platforms
}

fn twitter_platform_report(output_size: usize) -> Vec<String> {
    if output_size <= MAX_BLUESKY_IMAGE_SIZE {
        vec!["X-Twitter".to_string(), "Bluesky".to_string()]
    } else {
        vec!["X-Twitter. (Only share this \"file-embedded\" JPG image on X-Twitter).".to_string()]
    }
}

/// The cover's own size was already held to this limit when it was validated
/// for reading, so only the payload is left to check.
fn validate_twitter_payload_limit(payload_size: usize) -> Result<(), String> {
    if payload_size > TWITTER_UPLOAD_SIZE_LIMIT {
        return Err(format!(
            "Data File Size Error: Payload file exceeds X-Twitter's {TWITTER_UPLOAD_MIB} MiB upload size limit."
        ));
    }
    Ok(())
}

fn prepare_twitter_carrier(
    cover_input: &mut File,
    cover_size: usize,
) -> Result<(twitter::PreparedTwitterCover, bool), JdvrifError> {
    let normalized =
        crate::jpeg_preprocess::prepare_cover_image_for_twitter(cover_input, cover_size)
            .map_err(JdvrifError::from)?;
    let prepared_cover = twitter::prepare_cover(normalized.bytes()).map_err(JdvrifError::from)?;
    let orientation_applied = normalized.orientation_applied();
    drop(normalized);

    if prepared_cover.prepared_jpeg_size > TWITTER_UPLOAD_SIZE_LIMIT {
        return Err(JdvrifError::new(format!(
            "Image File Size Error: Transcoded cover image exceeds X-Twitter's {TWITTER_UPLOAD_MIB} MiB upload size limit."
        )));
    }
    Ok((prepared_cover, orientation_applied))
}

/// Conceal's "Preparing cover image" result.
fn describe_twitter_cover(
    cover: &twitter::PreparedTwitterCover,
    orientation_applied: bool,
) -> String {
    let quality = if cover.source_quality > cover.carrier_quality {
        format!(
            "Source Q{} capped to Q{}",
            cover.source_quality, cover.carrier_quality
        )
    } else {
        format!("Source-derived Q{} quantization", cover.carrier_quality)
    };
    format!(
        "{}x{}, Progressive YCbCr 4:2:0, {quality}, {}metadata removed.",
        cover.width,
        cover.height,
        if orientation_applied {
            "EXIF orientation applied, "
        } else {
            ""
        }
    )
}

fn write_twitter_cover_image_summary(
    out: &mut impl std::io::Write,
    cover: &twitter::TwitterCoverMeasure,
    source_cover_size: usize,
) -> std::io::Result<()> {
    if cover.source_quality > cover.carrier_quality {
        writeln!(
            out,
            "Cover Image: {}KiB, {}x{}, Progressive YCbCr 4:2:0, Source Q{} capped to Q{} (J-UNIWARD/STC).\n",
            source_cover_size / BYTES_PER_KIBIBYTE,
            cover.width,
            cover.height,
            cover.source_quality,
            cover.carrier_quality
        )
    } else {
        writeln!(
            out,
            "Cover Image: {}KiB, {}x{}, Progressive YCbCr 4:2:0, Source-derived Q{} quantization (J-UNIWARD/STC).\n",
            source_cover_size / BYTES_PER_KIBIBYTE,
            cover.width,
            cover.height,
            cover.carrier_quality
        )
    }
}

fn twitter_capacity_limits(
    cover: &twitter::TwitterCoverMeasure,
) -> Result<CarrierCapacityLimits, String> {
    carrier_capacity_limits(cover.payload_capacity, twitter::envelope_size)
}

fn write_twitter_capacity_limits(
    out: &mut impl std::io::Write,
    cover: &twitter::TwitterCoverMeasure,
    limits: CarrierCapacityLimits,
) -> std::io::Result<()> {
    write_carrier_capacity_limits(
        out,
        "Theoretical J-UNIWARD/STC capacity limit for this cover image:",
        cover.payload_capacity,
        limits,
    )
}

fn run_twitter_conceal(
    cover_input: &mut File,
    cover_size: usize,
    source_input: &mut File,
    source_data_size: usize,
    data_filename: &[u8],
) -> Result<(), JdvrifError> {
    begin_step("Preparing cover image");
    let (prepared_cover, orientation_applied) = prepare_twitter_carrier(cover_input, cover_size)?;
    end_step(&describe_twitter_cover(
        &prepared_cover,
        orientation_applied,
    ));

    // Same rule as the Reddit carrier: always try compression, keep the
    // smaller form, within what this cover can store with this filename. Too
    // quick for the large-file wait note.
    const _: () = assert!(TWITTER_UPLOAD_SIZE_LIMIT <= LARGE_FILE_SIZE);
    let max_stored_payload = max_carrier_stored_payload(
        prepared_cover.payload_capacity,
        data_filename.len(),
        twitter::envelope_size,
    )
    .map_err(JdvrifError::from)?;
    begin_step("Compressing data file");
    let prepared = prepare_payload_input(
        source_input,
        source_data_size,
        false,
        RawStorage::Allowed,
        max_stored_payload,
        "twitter_comp",
        "Zlib Compression Error: Failed to build X-Twitter compressed payload.",
    )?;
    let mut payload_input = match prepared {
        Ok(payload_input) => payload_input,
        Err(over) => {
            return fail_carrier_over_budget(
                "J-UNIWARD/STC",
                prepared_cover.payload_capacity,
                twitter::envelope_size,
                source_data_size,
                over,
                max_stored_payload,
                data_filename.len(),
            )
        }
    };
    end_step(&describe_compression(
        source_data_size,
        payload_input.size,
        payload_input.is_compressed,
        None,
    ));
    let stored_payload_size = payload_input.size;

    let filename_prefix_len = 1usize
        .checked_add(data_filename.len())
        .ok_or_else(|| JdvrifError::new("File Size Error: Encrypted X-Twitter output overflow."))?;
    begin_step("Checking cover capacity");
    let encrypted_size =
        estimate_prefixed_stream_encrypted_size(stored_payload_size, filename_prefix_len)
            .map_err(JdvrifError::from)?;
    let envelope_size = twitter::envelope_size(encrypted_size).map_err(JdvrifError::from)?;
    if envelope_size > prepared_cover.payload_capacity {
        fail_step("does not fit.");
        return fail_carrier_payload_capacity(
            "J-UNIWARD/STC",
            prepared_cover.payload_capacity,
            twitter::envelope_size,
            source_data_size,
            StoredPayloadFigure {
                size: stored_payload_size,
                exact: true,
                compressed: payload_input.is_compressed,
            },
            data_filename.len(),
        );
    }
    end_step(&format!(
        "{envelope_size} of {} bytes ({}).",
        prepared_cover.payload_capacity,
        percent_text(envelope_size, prepared_cover.payload_capacity)
    ));

    if data_filename.is_empty() || data_filename.len() >= u8::MAX as usize {
        return Err(JdvrifError::new(
            "Data File Error: Invalid data filename length.",
        ));
    }
    let mut filename_prefix = Zeroizing::new(Vec::with_capacity(filename_prefix_len));
    filename_prefix.push(data_filename.len() as u8);
    filename_prefix.extend_from_slice(data_filename);

    begin_step("Encrypting");
    let recovery_key = generate_recovery_key().map_err(JdvrifError::from)?;
    let salt = generate_kdf_salt()?;
    let (key, carrier_key) = derive_carrier_mode_keys(&recovery_key, &salt)?;

    let is_compressed = payload_input.is_compressed;
    let (stream_header, encrypted_data) = encrypt_payload_with_secretstream_to_vec(
        &mut payload_input.reader,
        stored_payload_size,
        &filename_prefix,
        stream_mode_byte(is_compressed),
        &key,
        encrypted_size,
    )
    .map_err(JdvrifError::from)?;
    drop(key);
    drop(payload_input);
    drop(filename_prefix);

    let mut kdf_metadata = Zeroizing::new(vec![0u8; KDF_METADATA_REGION_BYTES]);
    write_kdf_metadata(&mut kdf_metadata, 0, &salt, &stream_header).map_err(JdvrifError::from)?;

    if encrypted_data.len() != encrypted_size {
        return Err(JdvrifError::new(
            "Encryption Error: X-Twitter encrypted payload has an unexpected size.",
        ));
    }

    let envelope = Zeroizing::new(
        twitter::make_envelope(&kdf_metadata, &encrypted_data, is_compressed)
            .map_err(JdvrifError::from)?,
    );
    drop(kdf_metadata);
    drop(encrypted_data);
    end_step(ENCRYPTION_RESULT);

    begin_step("Embedding");
    let embedded_jpeg = prepared_cover
        .embed(&carrier_key, &envelope)
        .map_err(JdvrifError::from)?;
    // Needed only for the embed, not across the write, fsync and commit.
    drop(carrier_key);
    drop(envelope);
    end_step(
        "Syndrome-Trellis Codes (STC) and J-UNIWARD --> Discrete Cosine Transform coefficients (DCT).",
    );

    begin_step("Writing output image");
    let embedded_jpg_size = embedded_jpeg.len();
    if embedded_jpg_size > TWITTER_UPLOAD_SIZE_LIMIT {
        return Err(JdvrifError::new(format!(
            "File Size Error: Final output image exceeds X-Twitter's {TWITTER_UPLOAD_MIB} MiB upload size limit.\n                 Use a smaller cover image or reduce the size of the payload."
        )));
    }
    let staged_output = crate::output_file::write_to_uncommitted_staged_output(
        Path::new(""),
        "jrif_",
        ".jpg",
        9,
        1 << 20,
        |out| {
            out.write(
                &embedded_jpeg,
                "Write File Error: Output data too large to write.",
            )
        },
    )
    .map_err(JdvrifError::from)?;
    end_step(&format!(
        "{} ({} of X-Twitter's {TWITTER_UPLOAD_MIB} MiB upload size limit).",
        format_size_precise(embedded_jpg_size),
        percent_text(embedded_jpg_size, TWITTER_UPLOAD_SIZE_LIMIT)
    ));

    let platforms = twitter_platform_report(embedded_jpg_size);
    let output_path = staged_output
        .commit_then(|| deliver_conceal_key(&platforms, &recovery_key))
        .map_err(JdvrifError::from)?;
    drop(recovery_key);
    print_conceal_complete(&output_path, embedded_jpg_size).map_err(JdvrifError::from)
}

fn display_reddit_capacity(
    cover_input: &mut File,
    source_cover_size: usize,
) -> Result<(), JdvrifError> {
    let normalized =
        crate::jpeg_preprocess::prepare_cover_image_for_reddit(cover_input, source_cover_size)
            .map_err(JdvrifError::from)?;
    let cover = reddit::measure_cover(normalized.bytes()).map_err(JdvrifError::from)?;
    drop(normalized);
    let limits = reddit_capacity_limits(&cover).map_err(JdvrifError::from)?;
    let minimum_single_frame_overhead = reddit::envelope_size(
        estimate_prefixed_stream_encrypted_size(0, 2).map_err(JdvrifError::from)?,
    )
    .map_err(JdvrifError::from)?;
    let maximum_single_frame_overhead = reddit::envelope_size(
        estimate_prefixed_stream_encrypted_size(0, 1 + crate::constants::DATA_FILENAME_MAX_LENGTH)
            .map_err(JdvrifError::from)?,
    )
    .map_err(JdvrifError::from)?;

    let write_report = || -> std::io::Result<()> {
        use std::io::Write;
        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "\nReddit capacity check for conceal -r mode only.\n")?;
        write_reddit_cover_image_summary(&mut stdout, &cover, source_cover_size)?;
        write_reddit_capacity_limits(&mut stdout, &cover, limits)?;
        writeln!(
            stdout,
            "\nImportant:\n\n\
This is total encrypted carrier-envelope capacity, not a raw secret-file limit.\n\n\
Theoretical C3 capacity comes from luminance 8x8 block count alone; the conservative and recommended\n\
stored-payload figures above follow this cover's tested local baseline Q75/4:2:0 pixel-recompression\n\
tolerance. Live Reddit upload processing remains unverified and can change.\n\n\
JDVRIF compresses the input and stores whichever of the compressed or original form is smaller.\n\n\
For a payload contained in one encryption frame, filename, encryption and recovery metadata\n\
consume {minimum_single_frame_overhead} to {maximum_single_frame_overhead} bytes; larger payloads add framing overhead.\n\n\
Do not target the theoretical exact limit. When capacity permits, keep the stored payload at least\n\
1KiB below the conservative maximum shown above. The final conceal -r size check is authoritative.\n\
The final embedded JPEG size can differ from the cover image and must remain within {REDDIT_UPLOAD_MIB}MiB.\n"
        )?;
        stdout.flush()
    };
    write_report().map_err(|_| {
        crate::signal::check_cancellation()
            .err()
            .map_or_else(
                || JdvrifError::new("Output Error: Failed to write standard output."),
                JdvrifError::from,
            )
    })
}

fn display_twitter_capacity(
    cover_input: &mut File,
    source_cover_size: usize,
) -> Result<(), JdvrifError> {
    let normalized =
        crate::jpeg_preprocess::prepare_cover_image_for_twitter(cover_input, source_cover_size)
            .map_err(JdvrifError::from)?;
    let cover = twitter::measure_cover(normalized.bytes()).map_err(JdvrifError::from)?;
    drop(normalized);
    let limits = twitter_capacity_limits(&cover).map_err(JdvrifError::from)?;
    let minimum_single_frame_overhead = twitter::envelope_size(
        estimate_prefixed_stream_encrypted_size(0, 2).map_err(JdvrifError::from)?,
    )
    .map_err(JdvrifError::from)?;
    let maximum_single_frame_overhead = twitter::envelope_size(
        estimate_prefixed_stream_encrypted_size(0, 1 + crate::constants::DATA_FILENAME_MAX_LENGTH)
            .map_err(JdvrifError::from)?,
    )
    .map_err(JdvrifError::from)?;

    let write_report = || -> std::io::Result<()> {
        use std::io::Write;
        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "\nX-Twitter capacity check for conceal -x mode only.\n")?;
        write_twitter_cover_image_summary(&mut stdout, &cover, source_cover_size)?;
        write_twitter_capacity_limits(&mut stdout, &cover, limits)?;
        writeln!(
            stdout,
            "\nImportant:\n\n\
This is total encrypted carrier-envelope capacity, not a raw secret-file limit.\n\n\
JDVRIF compresses the input and stores whichever of the compressed or original form is smaller.\n\n\
For a payload contained in one encryption frame, filename, encryption and recovery metadata\n\
consume {minimum_single_frame_overhead} to {maximum_single_frame_overhead} bytes; larger payloads add framing overhead.\n\n\
Do not target the theoretical exact limit. When capacity permits, keep the stored payload at least\n\
1KiB below the conservative maximum shown above. The final conceal -x size check is authoritative.\n\
The final embedded JPEG size can differ from the cover image and must remain within {TWITTER_UPLOAD_MIB}MiB.\n"
        )?;
        stdout.flush()
    };
    write_report().map_err(|_| {
        crate::signal::check_cancellation()
            .err()
            .map_or_else(
                || JdvrifError::new("Output Error: Failed to write standard output."),
                JdvrifError::from,
            )
    })
}

pub(crate) fn run_capacity_check(
    option: &ConcealOption,
    image_file_path: &Path,
) -> Result<(), JdvrifError> {
    match option {
        ConcealOption::Reddit => {
            let mut cover = open_validated_reddit_cover_for_read(image_file_path)
                .map_err(JdvrifError::from)?;
            display_reddit_capacity(&mut cover.file, cover.size)
        }
        ConcealOption::Twitter => {
            let mut cover = open_validated_twitter_cover_for_read(image_file_path)
                .map_err(JdvrifError::from)?;
            display_twitter_capacity(&mut cover.file, cover.size)
        }
        ConcealOption::None | ConcealOption::Bluesky => Err(JdvrifError::new(
            "Internal Error: Unsupported capsize carrier mode.",
        )),
    }
}

pub(crate) fn run_native_conceal(
    option: &ConcealOption,
    image_file_path: &Path,
    data_file_path: &Path,
) -> Result<(), JdvrifError> {
    let has_bluesky_option = matches!(option, ConcealOption::Bluesky);
    let has_reddit_option = matches!(option, ConcealOption::Reddit);
    let has_twitter_option = matches!(option, ConcealOption::Twitter);

    crate::crypto::init().map_err(|_| JdvrifError::new("Libsodium initialization failed!"))?;
    crate::resource_limits::require_conceal_kdf_within_local_limit(
        has_reddit_option || has_twitter_option,
    )
    .map_err(JdvrifError::from)?;

    // Pin the data file and cover image to opened descriptors up front so every
    // subsequent pass reads the exact validated inodes.
    let mut opened_data =
        open_validated_file_for_read(data_file_path, false, false).map_err(JdvrifError::from)?;
    let source_data_size = opened_data.size;
    if has_reddit_option {
        let mut opened_cover =
            open_validated_reddit_cover_for_read(image_file_path).map_err(JdvrifError::from)?;
        validate_reddit_payload_limit(source_data_size).map_err(JdvrifError::from)?;
        let data_filename = validate_data_filename(data_file_path).map_err(JdvrifError::from)?;
        print_conceal_header(
            image_file_path,
            opened_cover.size,
            &data_filename,
            source_data_size,
        );
        return run_reddit_conceal(
            &mut opened_cover.file,
            opened_cover.size,
            &mut opened_data.file,
            source_data_size,
            &data_filename,
        );
    }
    if has_twitter_option {
        let mut opened_cover =
            open_validated_twitter_cover_for_read(image_file_path).map_err(JdvrifError::from)?;
        validate_twitter_payload_limit(source_data_size).map_err(JdvrifError::from)?;
        let data_filename = validate_data_filename(data_file_path).map_err(JdvrifError::from)?;
        print_conceal_header(
            image_file_path,
            opened_cover.size,
            &data_filename,
            source_data_size,
        );
        return run_twitter_conceal(
            &mut opened_cover.file,
            opened_cover.size,
            &mut opened_data.file,
            source_data_size,
            &data_filename,
        );
    }
    let mut opened_cover =
        open_validated_file_for_read(image_file_path, true, true).map_err(JdvrifError::from)?;
    let data_filename = validate_data_filename(data_file_path).map_err(JdvrifError::from)?;
    print_conceal_header(
        image_file_path,
        opened_cover.size,
        &data_filename,
        source_data_size,
    );

    // A valid default-mode cover (<= 4 MiB) paired with a <= 10 KiB first ICC
    // segment always fits X-Twitter's 5 MiB upload limit, so first-segment fit
    // alone decides whether progressive encoding can make the output
    // X-Twitter-compatible.
    const _: () = assert!(
        MAX_OPTIMIZED_IMAGE_SIZE + crate::conceal_segments::TWITTER_FIRST_SEGMENT_LIMIT + 4
            <= TWITTER_UPLOAD_SIZE_LIMIT
    );

    let (cover_opt, mut jpg_size, prevalidated_cover, mut segment_vec) = if has_bluesky_option {
        begin_step("Preparing cover image");
        let cover = crate::jpeg_preprocess::prepare_bluesky_cover_image(
            &mut opened_cover.file,
            opened_cover.size,
        )
        .map_err(JdvrifError::from)?;
        drop(opened_cover);
        let size = cover.trimmed_size();
        end_step(&describe_optimized_cover(&cover.info()));
        let tmpl = Zeroizing::new(make_bluesky_segment_template().map_err(JdvrifError::from)?);
        (Some(cover), size, None, tmpl)
    } else {
        // Pre-validate the cover and resolve its ICC profile before compressing
        // so cover errors still precede payload work, while deferring the
        // lossless JPEG transform until the stored size decides baseline vs
        // progressive coding.
        let pre = crate::jpeg_preprocess::prevalidate_default_cover(
            &mut opened_cover.file,
            opened_cover.size,
        )
        .map_err(JdvrifError::from)?;
        drop(opened_cover);
        let tmpl = Zeroizing::new(
            make_default_segment_template_for_cover(pre.embedded_icc_profile())
                .map_err(JdvrifError::from)?,
        );
        (None, 0usize, Some(pre), tmpl)
    };

    // For default mode, jpg_size is not known until after compression. Use a
    // conservative 4 MiB cover bound for bypass eligibility (so bypass never
    // causes a 2 GiB rejection for any valid cover) and a sound 0-byte cover
    // bound for compression early-stop (so a payload that could fit with the
    // real cover is never stopped early); validate_combined_size_limits
    // enforces the exact combined limit once the cover is transformed.
    let max_stored_size = if has_bluesky_option {
        max_bluesky_stored_payload(segment_vec.len(), jpg_size, data_filename.len())
            .map_err(JdvrifError::from)?
    } else {
        max_default_stored_payload(segment_vec.len(), 0, data_filename.len())
            .map_err(JdvrifError::from)?
    };
    let bypass_raw_limit = if has_bluesky_option {
        0
    } else {
        max_default_stored_payload(
            segment_vec.len(),
            MAX_OPTIMIZED_IMAGE_SIZE,
            data_filename.len(),
        )
        .map_err(JdvrifError::from)?
    };

    // Bluesky always deflates and never bypasses: its layout carries no
    // compression marker (recover_from_bluesky_path hardcodes is_data_compressed),
    // so a stored-uncompressed payload could never be read back. In default
    // mode, bypass is disabled when raw storage would exceed the 2 GiB cap
    // (bypass_raw_limit), so a file is never rejected solely on a header
    // or sampling guess. The deflated stream is capped at max_stored_size
    // so an impossible payload stops early.
    // validate_combined_size_limits below judges the size actually produced.
    let bypass_reason = if has_bluesky_option {
        None
    } else {
        compression_bypass_reason_from_file(
            &mut opened_data.file,
            source_data_size,
            bypass_raw_limit,
        )?
    };
    let bypass_compression = bypass_reason.is_some();

    // Held for as long as the compressed payload is needed; dropping it releases
    // the link-free inode. Nothing to orphan in the working directory on failure.
    let compress_wait = begin_compress_step(source_data_size, bypass_compression);
    struct CompressWaitGuard {
        active: bool,
    }
    impl Drop for CompressWaitGuard {
        fn drop(&mut self) {
            if self.active && crate::signal::pending_signal().is_none() {
                clear_compress_wait(true);
            }
        }
    }
    let mut compress_wait_guard = CompressWaitGuard {
        active: compress_wait,
    };
    let prepared = prepare_payload_input(
        &mut opened_data.file,
        source_data_size,
        bypass_compression,
        if has_bluesky_option {
            RawStorage::Forbidden
        } else {
            RawStorage::Allowed
        },
        max_stored_size,
        "comp",
        "Zlib Compression Error: Failed to build compressed payload.",
    )?;
    compress_wait_guard.active = false;
    let mut payload_input = match prepared {
        Ok(payload_input) => payload_input,
        Err(over) => {
            // The stream passed max_stored_size, so the smallest stored form
            // breaks the platform's output limit.
            clear_compress_wait(compress_wait);
            fail_step(&format!(
                "stopped: the {} payload cannot fit the {max_stored_size}-byte maximum for this cover and filename.",
                if has_bluesky_option {
                    "compressed"
                } else {
                    "stored"
                }
            ));
            if !has_bluesky_option {
                return Err(JdvrifError::new(DEFAULT_SIZE_LIMIT_ERROR));
            }
            let filename_prefix_len = 1usize
                .checked_add(data_filename.len())
                .ok_or_else(|| JdvrifError::new("File Size Error: Encrypted output overflow."))?;
            let encrypted_at_least = estimate_prefixed_stream_encrypted_size(
                over.stored_size_at_least,
                filename_prefix_len,
            )
            .map_err(JdvrifError::from)?;
            validate_combined_size_limits_figure(
                encrypted_at_least,
                segment_vec.len(),
                jpg_size,
                has_bluesky_option,
                !over.exact,
            )
            .map_err(JdvrifError::from)?;
            return Err(JdvrifError::new(
                "Internal Error: Over-budget payload passed the size limits.",
            ));
        }
    };
    end_compress_step(
        compress_wait,
        &describe_compression(
            source_data_size,
            payload_input.size,
            payload_input.is_compressed,
            bypass_reason.as_deref(),
        ),
    );
    if !payload_input.is_compressed {
        // NO_ZLIB_COMPRESSION_ID_INDEX is an offset into the *ICC* template. The
        // code above never bypasses for Bluesky and Bluesky never falls back to
        // raw storage, so this only ever runs against that layout; keep the
        // two in step if either changes.
        if has_bluesky_option || NO_ZLIB_COMPRESSION_ID_INDEX >= segment_vec.len() {
            return Err(JdvrifError::new(
                "Internal Error: Compression marker index out of range.",
            ));
        }
        segment_vec[NO_ZLIB_COMPRESSION_ID_INDEX] = NO_ZLIB_COMPRESSION_ID;
    }
    let encrypt_input_size = payload_input.size;

    let filename_prefix_len = 1usize
        .checked_add(data_filename.len())
        .ok_or_else(|| JdvrifError::new("File Size Error: Encrypted output overflow."))?;
    let encrypted_payload_size =
        estimate_prefixed_stream_encrypted_size(encrypt_input_size, filename_prefix_len)
            .map_err(JdvrifError::from)?;
    let cover = match (cover_opt, prevalidated_cover) {
        (Some(cover), _) => cover,
        (None, Some(pre)) => {
            let want_progressive = default_mode_first_segment_fits_twitter(
                segment_vec.len(),
                encrypted_payload_size,
            )
            .map_err(JdvrifError::from)?;
            begin_step("Preparing cover image");
            let prepared_cover =
                crate::jpeg_preprocess::prepare_prevalidated_default_cover(pre, want_progressive)
                    .map_err(JdvrifError::from)?;
            jpg_size = prepared_cover.trimmed_size();
            end_step(&describe_optimized_cover(&prepared_cover.info()));
            prepared_cover
        }
        (None, None) => {
            return Err(JdvrifError::new(
                "Internal Error: Cover image was not prevalidated.",
            ));
        }
    };
    validate_combined_size_limits(
        encrypted_payload_size,
        segment_vec.len(),
        jpg_size,
        has_bluesky_option,
    )
    .map_err(JdvrifError::from)?;

    // Build filename prefix plaintext
    if data_filename.is_empty() || data_filename.len() >= u8::MAX as usize {
        return Err(JdvrifError::new(
            "Data File Error: Invalid data filename length.",
        ));
    }
    let filename_len = u8::try_from(data_filename.len())
        .map_err(|_| JdvrifError::new("Data File Error: Invalid data filename length."))?;
    let mut filename_prefix = Zeroizing::new(Vec::with_capacity(1 + data_filename.len()));
    filename_prefix.push(filename_len);
    filename_prefix.extend_from_slice(&data_filename);

    let kdf_metadata_index = if has_bluesky_option {
        BLUESKY_KDF_METADATA_INDEX
    } else {
        DEFAULT_KDF_METADATA_INDEX
    };
    if !span_has_range(
        segment_vec.len(),
        kdf_metadata_index,
        KDF_METADATA_REGION_BYTES,
    ) {
        return Err(JdvrifError::new(
            "Internal Error: Corrupt segment metadata template.",
        ));
    }

    // Generate key material
    begin_step("Encrypting");
    let recovery_key = generate_recovery_key().map_err(JdvrifError::from)?;
    let salt = generate_kdf_salt()?;
    let key_bytes = derive_key_from_recovery_key(&recovery_key, &salt, KDF_PARAMS_CURRENT)
        .map_err(JdvrifError::from)?;
    let key = secretstream::Key::from_slice(&key_bytes[..])
        .ok_or_else(|| JdvrifError::new("KDF Error: Unable to derive encryption key."))?;

    // ── Bluesky path (in-memory, unchanged) ──
    if has_bluesky_option {
        let cover_info = cover.info();
        let (Ok(cover_width), Ok(cover_height)) = (
            u32::try_from(cover_info.width),
            u32::try_from(cover_info.height),
        ) else {
            return Err(JdvrifError::new(
                "Internal Error: Invalid prepared cover image dimensions.",
            ));
        };
        if cover_width == 0 || cover_height == 0 {
            return Err(JdvrifError::new(
                "Internal Error: Invalid prepared cover image dimensions.",
            ));
        }
        let cover_exif = BlueskyCoverExifInfo {
            width: cover_width,
            height: cover_height,
            components_configuration: bluesky_components_configuration(cover_info.color_layout),
        };
        let encrypted_size =
            estimate_prefixed_stream_encrypted_size(encrypt_input_size, filename_prefix.len())
                .map_err(JdvrifError::from)?;
        let mut bluesky_builder =
            BlueskySegmentStreamBuilder::new(&mut segment_vec, encrypted_size, cover_exif)
                .map_err(JdvrifError::from)?;
        let stream_header = encrypt_payload_with_secretstream_to_sink(
            &mut payload_input.reader,
            encrypt_input_size,
            &filename_prefix,
            crate::constants::STREAM_MODE_ZLIB,
            &key,
            |chunk| bluesky_builder.push(chunk),
        )
        .map_err(JdvrifError::from)?;
        bluesky_builder.finish().map_err(JdvrifError::from)?;
        write_kdf_metadata(&mut segment_vec, kdf_metadata_index, &salt, &stream_header)
            .map_err(JdvrifError::from)?;
        end_step(ENCRYPTION_RESULT);
        // The segments are built during encryption; this step only reports them.
        begin_step("Embedding");
        let segment_use = bluesky_segment_use(encrypted_size);
        let max_payload =
            crate::extract::max_bluesky_embedded_cipher_capacity().map_err(JdvrifError::from)?;
        end_step(&format!(
            "EXIF (APP1){}{}, {encrypted_size} of {max_payload} bytes used ({} of the Bluesky payload limit).",
            if segment_use.photoshop {
                " + Photoshop (APP13)"
            } else {
                ""
            },
            if segment_use.xmp { " + XMP (APP1)" } else { "" },
            percent_text(encrypted_size, max_payload)
        ));

        drop(payload_input);

        let platforms_vec = vec![BLUESKY_PLATFORM_REPORT.to_string()];

        drop(key);
        drop(key_bytes);

        begin_step("Writing output image");
        // The image is the segments then the cover: refuse an oversize one
        // before writing any of it.
        let embedded_jpg_size = segment_vec.len() + cover.view().len();
        if embedded_jpg_size > MAX_BLUESKY_IMAGE_SIZE {
            return Err(JdvrifError::new(
                "File Size Error: Final output image exceeds the 2,000,000-byte limit for the Bluesky platform.\n\
                 \x20                Use a smaller cover image or reduce the size of the payload (hidden data file).",
            ));
        }
        let staged_output = crate::output_file::write_to_uncommitted_staged_output(
            std::path::Path::new(""),
            "jrif_",
            ".jpg",
            9,
            1 << 20,
            |out| {
                if !segment_vec.is_empty() {
                    out.write(
                        &segment_vec,
                        "Write File Error: Output data too large to write.",
                    )?;
                }
                out.write(
                    cover.view(),
                    "Write File Error: Output data too large to write.",
                )?;
                Ok(())
            },
        )
        .map_err(JdvrifError::from)?;
        end_step(&format!(
            "{embedded_jpg_size} of {MAX_BLUESKY_IMAGE_SIZE} bytes ({} of the Bluesky image upload limit).",
            percent_text(embedded_jpg_size, MAX_BLUESKY_IMAGE_SIZE)
        ));

        let output_path = staged_output
            .commit_then(|| deliver_conceal_key(&platforms_vec, &recovery_key))
            .map_err(JdvrifError::from)?;
        drop(recovery_key);
        print_conceal_complete(&output_path, embedded_jpg_size).map_err(JdvrifError::from)?;
        return Ok(());
    }

    // ── Default path ──
    // The ciphertext goes straight into the staged image's ICC segments as it
    // is produced. It used to be written to a staging file of its own and
    // copied across afterwards: one more full write of the payload to the
    // output filesystem, which at the size cap is 2 GiB of extra dirty data.
    let encrypted_size =
        estimate_prefixed_stream_encrypted_size(encrypt_input_size, filename_prefix.len())
            .map_err(JdvrifError::from)?;
    let mut summary = SegmentedEmbedSummary::default();
    let staged_output = crate::output_file::write_to_uncommitted_staged_output(
        std::path::Path::new(""),
        "jrif_",
        ".jpg",
        9,
        1 << 20,
        |out| {
            let mut writer = EmbeddedJpgWriter::new(encrypted_size, cover.info().progressive);
            encrypt_payload_with_secretstream_pieces(
                &mut payload_input.reader,
                encrypt_input_size,
                &filename_prefix,
                stream_mode_byte(payload_input.is_compressed),
                &key,
                |piece| match piece {
                    // The header completes the KDF metadata, so the template
                    // can now go out ahead of the first ciphertext byte.
                    StreamPiece::Header(stream_header) => {
                        write_kdf_metadata(
                            &mut segment_vec,
                            kdf_metadata_index,
                            &salt,
                            stream_header,
                        )?;
                        writer.begin(out, &mut segment_vec, cover.leading_segments())
                    }
                    StreamPiece::Bytes(bytes) => writer.append_encrypted(out, bytes),
                },
            )?;
            summary = writer.finish(out, cover.leading_segments(), cover.body_view())?;
            Ok(())
        },
    )
    .map_err(JdvrifError::from)?;
    drop(key);
    drop(key_bytes);
    end_step(ENCRYPTION_RESULT);

    drop(payload_input);

    // The segments are written during encryption; this step only reports them.
    begin_step("Embedding");
    // A payload that fits the template's own ICC segment reports 0 extra ones.
    let icc_segments = usize::from(summary.total_segments).max(1);
    end_step(&format!(
        "{icc_segments} ICC_PROFILE (APP2) segment{}.",
        if icc_segments == 1 { "" } else { "s" }
    ));

    begin_step("Writing output image");
    // Still staged and unnamed, and the KEY not yet shown: refuse rather than
    // publish an image over the cap, however the up-front estimate was missed.
    if summary.embedded_image_size > MAX_SIZE_CONCEAL {
        return Err(JdvrifError::new(DEFAULT_SIZE_LIMIT_ERROR));
    }
    end_step(&format!(
        "{}.",
        format_size_precise(summary.embedded_image_size)
    ));

    let mut platforms_vec = compatible_platforms(summary);
    if summary.embedded_image_size <= MAX_BLUESKY_IMAGE_SIZE {
        platforms_vec.push("Bluesky".to_string());
    }

    let output_path = staged_output
        .commit_then(|| deliver_conceal_key(&platforms_vec, &recovery_key))
        .map_err(JdvrifError::from)?;
    drop(recovery_key);
    print_conceal_complete(&output_path, summary.embedded_image_size).map_err(JdvrifError::from)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn reddit_output_also_posts_to_mastodon_within_its_limits() {
        assert_eq!(reddit_platform_report(3840, 2160, MASTODON_UPLOAD_LIMIT), ["Reddit", "Mastodon"]);
        assert_eq!(reddit_platform_report(2160, 3840, 2_000_000), ["Reddit", "Mastodon", "Bluesky"]);
        assert_eq!(reddit_platform_report(3840, 2160, 2_000_001), ["Reddit", "Mastodon"]);
        assert_eq!(reddit_platform_report(3841, 2160, 2_000_000), ["Reddit", "Bluesky"]);
        assert_eq!(reddit_platform_report(8192, 8192, 2_000_001), ["Reddit. (Only share this \"file-embedded\" JPG image on Reddit)."]);
        assert_eq!(reddit_platform_report(3840, 2160, MASTODON_UPLOAD_LIMIT + 1), ["Reddit. (Only share this \"file-embedded\" JPG image on Reddit)."]);
    }

    #[test]
    fn twitter_bluesky_report_uses_inclusive_byte_limit() {
        assert_eq!(twitter_platform_report(2_000_000), ["X-Twitter", "Bluesky"]);
        assert_eq!(twitter_platform_report(2_000_001), ["X-Twitter. (Only share this \"file-embedded\" JPG image on X-Twitter)."]);
    }

    #[test]
    fn prefixed_stream_size_coalesces_exact_chunk_boundary() {
        crate::crypto::init().expect("sodium init");

        let prefix_len = 21usize;
        let input_size = STREAM_CHUNK_SIZE - prefix_len;
        let frame_overhead = secretstream::ABYTES + STREAM_FRAME_LEN_BYTES;

        assert_eq!(
            estimate_prefixed_stream_encrypted_size(input_size, prefix_len).unwrap(),
            STREAM_CHUNK_SIZE + frame_overhead,
        );
        assert_eq!(
            estimate_prefixed_stream_encrypted_size(input_size + 1, prefix_len).unwrap(),
            STREAM_CHUNK_SIZE + 1 + 2 * frame_overhead,
        );

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock drift")
            .as_nanos();
        let input_path = std::env::temp_dir().join(format!(
            "jdvrif_rs_boundary_{}_{}",
            std::process::id(),
            nonce,
        ));
        std::fs::write(&input_path, vec![0x5A; input_size]).expect("write boundary input");

        let key_bytes = [0x37; secretstream::KEYBYTES];
        let key = secretstream::Key::from_slice(&key_bytes).expect("test key");
        let prefix = vec![0xA6; prefix_len];
        let mut framed_ciphertext = Vec::new();
        let mut input_file = File::open(&input_path).expect("open boundary input");
        encrypt_file_with_secretstream_to_sink(
            &mut input_file,
            input_size,
            &prefix,
            stream_mode_byte(false),
            &key,
            |bytes| {
                framed_ciphertext.extend_from_slice(bytes);
                Ok(())
            },
        )
        .expect("encrypt boundary input");
        drop(input_file);
        let _ = std::fs::remove_file(&input_path);

        let only_frame_len = u32::from_be_bytes(
            framed_ciphertext[..STREAM_FRAME_LEN_BYTES]
                .try_into()
                .expect("frame length"),
        ) as usize;
        assert_eq!(only_frame_len, STREAM_CHUNK_SIZE + secretstream::ABYTES);
        assert_eq!(
            framed_ciphertext.len(),
            STREAM_FRAME_LEN_BYTES + only_frame_len,
            "the filename prefix and payload must share one exact-boundary frame",
        );
    }

    #[test]
    fn encryption_rejects_source_growth_after_expected_size() {
        crate::crypto::init().expect("sodium init");

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock drift")
            .as_nanos();
        let input_path =
            std::env::temp_dir()
                .join(format!("jdvrif_rs_growth_{}_{}", std::process::id(), nonce,));
        std::fs::write(&input_path, b"expected+grown").expect("write growing input");

        let key_bytes = [0x51; secretstream::KEYBYTES];
        let key = secretstream::Key::from_slice(&key_bytes).expect("test key");
        let mut input_file = File::open(&input_path).expect("open growing input");
        let err = match encrypt_file_with_secretstream_to_sink(
            &mut input_file,
            b"expected".len(),
            b"\x01n",
            stream_mode_byte(false),
            &key,
            |_| Ok(()),
        ) {
            Err(err) => err,
            Ok(_) => panic!("source growth must be rejected"),
        };
        drop(input_file);
        let _ = std::fs::remove_file(&input_path);

        assert!(err.contains("changed while encrypting"));
    }

    #[test]
    fn carrier_capacity_diagnostic_distinguishes_filename_vs_cover_limit() {
        let exact = |size: usize| StoredPayloadFigure {
            size,
            exact: true,
            compressed: false,
        };

        // 101-byte carrier + 1-byte payload + 20-byte filename (envelope = 115):
        // fits shorter filenames (up to 6 bytes with a 1-byte filename), so must not
        // claim the cover cannot conceal any file.
        let err_20 = fail_carrier_payload_capacity(
            "J-UNIWARD/STC",
            101,
            twitter::envelope_size,
            1,
            exact(1),
            20,
        )
        .unwrap_err()
        .to_string();
        assert!(
            !err_20.contains("does not have enough usable capacity to conceal any file"),
            "{err_20}"
        );
        assert!(
            err_20.contains("cannot conceal any file with a 20-byte filename"),
            "{err_20}"
        );
        assert!(
            err_20.contains("exceeding capacity by 14 bytes for this payload"),
            "{err_20}"
        );
        assert!(
            err_20.contains("up to 6 bytes can be stored with a 1-byte filename"),
            "{err_20}"
        );

        // 95-byte carrier + 1-byte payload + 1-byte filename (envelope = 96):
        // truly cannot conceal any non-empty file.
        let err_95 = fail_carrier_payload_capacity(
            "J-UNIWARD/STC",
            95,
            twitter::envelope_size,
            1,
            exact(1),
            1,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err_95.contains("does not have enough usable capacity to conceal any file"),
            "{err_95}"
        );
        assert!(
            err_95.contains("at least 96 bytes are required for a 1-byte file with a 1-byte filename"),
            "{err_95}"
        );

        // 101-byte carrier + 5-byte payload + 5-byte filename ("p.txt"): max stored is 2 bytes,
        // so 5 bytes exceeds capacity by 3 bytes.
        let err_5 = fail_carrier_payload_capacity(
            "J-UNIWARD/STC",
            101,
            twitter::envelope_size,
            5,
            exact(5),
            5,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err_5.contains("Stored payload of 5 bytes exceeds this cover image's capacity by 3 bytes."),
            "{err_5}"
        );

        // Compression stopped early (62,000-byte file, 2-byte maximum): the
        // figures are lower bounds and say so.
        let err_bound = fail_carrier_payload_capacity(
            "J-UNIWARD/STC",
            101,
            twitter::envelope_size,
            62_000,
            StoredPayloadFigure {
                size: 3,
                exact: false,
                compressed: false,
            },
            5,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err_bound.contains(
                "Stored payload exceeds this cover image's capacity (at least 3 bytes, against a maximum of 2 bytes for this filename)."
            ),
            "{err_bound}"
        );
    }

    #[test]
    fn stored_payload_budgets_match_the_size_checks() {
        // Carrier: the largest size that fits, and one more does not.
        let max = max_carrier_stored_payload(1581, 5, twitter::envelope_size).expect("max");
        let envelope = |stored: usize| {
            twitter::envelope_size(estimate_prefixed_stream_encrypted_size(stored, 6).expect("enc"))
                .expect("envelope")
        };
        assert!(envelope(max) <= 1581 && envelope(max + 1) > 1581, "max {max}");

        // Bluesky: a small cover leaves the ciphertext ceiling binding; a cover
        // near 2,000,000 bytes tightens the budget below it. Either way the
        // budget passes the combined check and one byte more fails it.
        let template = make_bluesky_segment_template().expect("template").len();
        for jpg_size in [50_000usize, 1_900_000] {
            let max = max_bluesky_stored_payload(template, jpg_size, 5).expect("bluesky max");
            let enc = |stored: usize| estimate_prefixed_stream_encrypted_size(stored, 6).expect("enc");
            assert!(validate_combined_size_limits(enc(max), template, jpg_size, true).is_ok(), "{jpg_size}");
            assert!(validate_combined_size_limits(enc(max + 1), template, jpg_size, true).is_err(), "{jpg_size}");
            if jpg_size == 1_900_000 {
                assert!(max < 100_000, "cover space did not tighten the budget: {max}");
                let err = validate_combined_size_limits_figure(enc(max + 1), template, jpg_size, true, true)
                    .unwrap_err();
                assert!(err.contains("Final output image exceeds the 2,000,000-byte limit"), "{err}");
            } else {
                let err = validate_combined_size_limits_figure(enc(max + 1), template, jpg_size, true, true)
                    .unwrap_err();
                assert!(err.contains("Encrypted payload is at least "), "{err}");
            }
        }

        // Default mode: the largest stored payload within the 2 GiB output cap
        // passes the combined check and one byte more fails it.
        let default_template = make_default_segment_template_for_cover(&[])
            .expect("default template")
            .len();
        for jpg_size in [50_000usize, 3_500_000] {
            let max = max_default_stored_payload(default_template, jpg_size, 5)
                .expect("default max");
            let enc = |stored: usize| {
                estimate_prefixed_stream_encrypted_size(stored, 6).expect("enc")
            };
            assert!(
                validate_combined_size_limits(enc(max), default_template, jpg_size, false).is_ok(),
                "{jpg_size}"
            );
            assert!(
                validate_combined_size_limits(enc(max + 1), default_template, jpg_size, false)
                    .is_err(),
                "{jpg_size}"
            );
        }
    }
}
