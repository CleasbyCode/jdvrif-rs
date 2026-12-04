use crate::cli::ConcealOption;
use crate::common::{
    open_validated_file_for_read, open_validated_reddit_cover_for_read,
    open_validated_twitter_cover_for_read, span_has_range, StagingFile,
};
use crate::conceal_helpers::{
    begin_compress_step, begin_step, clear_compress_wait, compatible_platforms,
    compression_bypass_reason_from_file, deliver_conceal_key, describe_compression,
    describe_optimized_cover, end_compress_step, end_step, fail_step, format_size_precise,
    generate_recovery_key, percent_text, print_conceal_complete, print_conceal_header,
    validate_combined_size_limits, validate_data_filename, zlib_compress_file_to_path_from_file,
    BLUESKY_PLATFORM_REPORT, DEFAULT_SIZE_LIMIT_ERROR, ENCRYPTION_RESULT,
};
use crate::conceal_segments::{
    bluesky_segment_use, default_mode_fits_twitter, make_bluesky_segment_template,
    make_default_segment_template, BlueskySegmentStreamBuilder, EmbeddedJpgWriter,
    SegmentedEmbedSummary,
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
use crate::jpeg_preprocess::MAX_BLUESKY_IMAGE_SIZE;
use crate::reddit;
use crate::runtime::JdvrifError;
use crate::signal::check_cancellation;
use crate::twitter;
use std::cmp;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use zeroize::Zeroizing;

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
}

impl PayloadReader<'_> {
    fn file_mut(&mut self) -> &mut File {
        match self {
            Self::Source(file) => file,
            Self::Staged(file) => file,
        }
    }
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

/// Compress the payload (unless bypassed) and keep whichever form is smaller.
/// A ratio near 1:1 is common for random or already-compressed data, where the
/// zlib framing would otherwise make the stored payload larger than the file.
fn prepare_payload_input<'a>(
    source_input: &'a mut File,
    source_data_size: usize,
    bypass_compression: bool,
    raw_storage: RawStorage,
    staging_tag: &str,
    compression_error: &str,
) -> Result<PreparedPayloadInput<'a>, JdvrifError> {
    if bypass_compression {
        return Ok(PreparedPayloadInput {
            reader: PayloadReader::Source(source_input),
            size: source_data_size,
            is_compressed: false,
            _compressed_stage: None,
        });
    }

    let stage = StagingFile::new(Path::new(""), staging_tag).map_err(JdvrifError::from)?;
    // With raw storage allowed, a stream that would not be smaller is never
    // finished or kept.
    let compressed = zlib_compress_file_to_path_from_file(
        source_input,
        &stage,
        source_data_size,
        raw_storage == RawStorage::Allowed,
    )
    .map_err(JdvrifError::from)?;
    if !compressed {
        drop(stage);
        return Ok(PreparedPayloadInput {
            reader: PayloadReader::Source(source_input),
            size: source_data_size,
            is_compressed: false,
            _compressed_stage: None,
        });
    }
    let compressed_size = stage
        .size(compression_error, true)
        .map_err(JdvrifError::from)?;
    if raw_storage == RawStorage::Allowed && compressed_size >= source_data_size {
        drop(stage);
        return Ok(PreparedPayloadInput {
            reader: PayloadReader::Source(source_input),
            size: source_data_size,
            is_compressed: false,
            _compressed_stage: None,
        });
    }
    let staged_reader = stage
        .open_reader(compression_error)
        .map_err(JdvrifError::from)?;
    Ok(PreparedPayloadInput {
        reader: PayloadReader::Staged(staged_reader),
        size: compressed_size,
        is_compressed: true,
        _compressed_stage: Some(stage),
    })
}

#[derive(Clone, Copy)]
struct CarrierCapacityLimits {
    conservative_compressed: usize,
    recommended_compressed: usize,
}

type CarrierEnvelopeSizeFunction = fn(usize) -> Result<usize, String>;

fn max_carrier_stored_payload(
    carrier_capacity: usize,
    filename_length: usize,
    envelope_size: CarrierEnvelopeSizeFunction,
) -> Result<usize, String> {
    let filename_prefix_size = 1usize
        .checked_add(filename_length)
        .ok_or_else(|| "File Size Error: Encrypted carrier output overflow.".to_string())?;
    let fits = |stored_payload_size: usize| -> Result<bool, String> {
        let encrypted_size =
            estimate_prefixed_stream_encrypted_size(stored_payload_size, filename_prefix_size)?;
        Ok(envelope_size(encrypted_size)? <= carrier_capacity)
    };

    if !fits(0)? {
        return Ok(0);
    }
    let mut lower = 0usize;
    let mut upper = carrier_capacity;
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

fn print_carrier_capacity_limits(
    theoretical_label: &str,
    theoretical_capacity: usize,
    limits: CarrierCapacityLimits,
) {
    println!(
        "{theoretical_label:<71}{theoretical_capacity} bytes (~{}KiB).",
        theoretical_capacity / BYTES_PER_KIBIBYTE
    );
    println!(
        "{:<71}{} bytes (~{}KiB).",
        "Conservative maximum stored payload capacity with a 20-byte filename:",
        limits.conservative_compressed,
        limits.conservative_compressed / BYTES_PER_KIBIBYTE
    );
    println!(
        "{:<71}{} bytes (~{}KiB).",
        "Recommended  maximum stored payload capacity with a 20-byte filename:",
        limits.recommended_compressed,
        limits.recommended_compressed / BYTES_PER_KIBIBYTE
    );
}

/// The payload does not fit this cover with this filename: a hard limit, so
/// report the real figures for the supplied filename rather than the generic
/// 20-byte-filename guidance that capsize prints.
#[allow(clippy::too_many_arguments)]
fn fail_carrier_payload_capacity(
    capacity_kind: &str,
    payload_capacity: usize,
    carrier_envelope_size: CarrierEnvelopeSizeFunction,
    source_data_size: usize,
    payload_input: &PreparedPayloadInput,
    filename_size: usize,
    envelope_size: usize,
) -> Result<(), JdvrifError> {
    const LABEL_WIDTH: usize = 57;
    let stored_payload_size = payload_input.size;
    let overhead_size = envelope_size - stored_payload_size;
    let max_stored_payload =
        max_carrier_stored_payload(payload_capacity, filename_size, carrier_envelope_size)
            .map_err(JdvrifError::from)?;
    let bytes_over = if stored_payload_size > max_stored_payload {
        stored_payload_size - max_stored_payload
    } else {
        1
    };
    let recommended_payload = max_stored_payload.saturating_sub(BYTES_PER_KIBIBYTE);
    let storage_note = if payload_input.is_compressed {
        format!("compressed by jdvrif from {source_data_size} bytes")
    } else {
        "stored uncompressed; compression did not reduce it".to_string()
    };

    // The prepare step has already printed the cover summary.
    println!();
    println!(
        "{:<LABEL_WIDTH$}{stored_payload_size} bytes ({storage_note}).",
        "Stored payload size:"
    );
    println!(
        "{:<LABEL_WIDTH$}{overhead_size} bytes ({filename_size}-byte filename).",
        "Encryption and carrier overhead:"
    );
    println!(
        "{:<LABEL_WIDTH$}{envelope_size} bytes.",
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
        format!(
            "Data File Size Error: This cover image does not have enough usable capacity to conceal any file (theoretical {capacity_kind} capacity is {payload_capacity} bytes; encryption and carrier overhead require {overhead_size} bytes).\n                      Use a larger or more detailed cover image."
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

/// What the stream encryptor hands its sink, in order: the stream header
/// once, before anything else, then the framed ciphertext piece by piece.
enum StreamPiece<'a> {
    Header(&'a secretstream::Header),
    Bytes(&'a [u8]),
}

fn encrypt_file_with_secretstream_to_sink<F>(
    input: &mut File,
    input_size: usize,
    prefix_plaintext: &[u8],
    authenticated_mode: u8,
    key: &secretstream::Key,
    mut sink: F,
) -> Result<secretstream::Header, String>
where
    F: FnMut(&[u8]) -> Result<(), String>,
{
    encrypt_file_with_secretstream_pieces(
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
fn encrypt_file_with_secretstream_pieces<F>(
    input: &mut File,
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
    input
        .seek(SeekFrom::Start(0))
        .map_err(|_| "Read Error: Failed while reading input file.".to_string())?;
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

    Ok(header)
}

/// Encrypt directly into an in-memory buffer for the bounded DCT carrier modes.
fn encrypt_file_with_secretstream_to_vec(
    input: &mut File,
    input_size: usize,
    prefix_plaintext: &[u8],
    authenticated_mode: u8,
    key: &secretstream::Key,
    expected_encrypted_size: usize,
) -> Result<(secretstream::Header, Zeroizing<Vec<u8>>), String> {
    let mut out = Zeroizing::new(Vec::with_capacity(expected_encrypted_size));
    let header = encrypt_file_with_secretstream_to_sink(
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
    let par = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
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
        return Err(
            "Data File Size Error: Payload file exceeds Reddit's 20 MiB upload size limit."
                .to_string(),
        );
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
        return Err(JdvrifError::new(
            "Image File Size Error: Transcoded cover image exceeds Reddit's 20 MiB upload size limit.",
        ));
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

fn print_reddit_cover_image_summary(cover: &reddit::RedditCoverMeasure, source_cover_size: usize) {
    println!(
        "Cover Image: {}KiB, {}x{}, Baseline YCbCr 4:2:0, Standard Q75 quantization (C3).\n",
        source_cover_size / BYTES_PER_KIBIBYTE,
        cover.width,
        cover.height
    );
}

fn reddit_capacity_limits(
    cover: &reddit::RedditCoverMeasure,
) -> Result<CarrierCapacityLimits, String> {
    carrier_capacity_limits(cover.payload_capacity, reddit::envelope_size)
}

fn print_reddit_capacity_limits(cover: &reddit::RedditCoverMeasure, limits: CarrierCapacityLimits) {
    print_carrier_capacity_limits(
        "Theoretical C3 capacity limit for this cover image:",
        cover.payload_capacity,
        limits,
    );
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
    // cheap. Too quick for the large-file wait note.
    const _: () = assert!(REDDIT_UPLOAD_SIZE_LIMIT <= LARGE_FILE_SIZE);
    begin_step("Compressing data file");
    let mut payload_input = prepare_payload_input(
        source_input,
        source_data_size,
        false,
        RawStorage::Allowed,
        "reddit_comp",
        "Zlib Compression Error: Failed to build Reddit compressed payload.",
    )?;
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
            &payload_input,
            data_filename.len(),
            envelope_size,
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
    let (stream_header, encrypted_data) = encrypt_file_with_secretstream_to_vec(
        payload_input.reader.file_mut(),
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
    let embedded_jpeg = prepared_cover
        .embed(&carrier_key, &envelope)
        .map_err(JdvrifError::from)?;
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
        return Err(JdvrifError::new(
            "File Size Error: Final output image exceeds Reddit's 20 MiB upload size limit.\n                 Use a smaller cover image or reduce the size of the payload.",
        ));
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
        "{} ({} of Reddit's 20 MiB upload size limit).",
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
        return Err(
            "Data File Size Error: Payload file exceeds X-Twitter's 5 MiB upload size limit."
                .to_string(),
        );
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
        return Err(JdvrifError::new(
            "Image File Size Error: Transcoded cover image exceeds X-Twitter's 5 MiB upload size limit.",
        ));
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

fn print_twitter_cover_image_summary(
    cover: &twitter::PreparedTwitterCover,
    source_cover_size: usize,
) {
    if cover.source_quality > cover.carrier_quality {
        println!(
            "Cover Image: {}KiB, {}x{}, Progressive YCbCr 4:2:0, Source Q{} capped to Q{} (J-UNIWARD/STC).\n",
            source_cover_size / BYTES_PER_KIBIBYTE,
            cover.width,
            cover.height,
            cover.source_quality,
            cover.carrier_quality
        );
    } else {
        println!(
            "Cover Image: {}KiB, {}x{}, Progressive YCbCr 4:2:0, Source-derived Q{} quantization (J-UNIWARD/STC).\n",
            source_cover_size / BYTES_PER_KIBIBYTE,
            cover.width,
            cover.height,
            cover.carrier_quality
        );
    }
}

fn twitter_capacity_limits(
    cover: &twitter::PreparedTwitterCover,
) -> Result<CarrierCapacityLimits, String> {
    carrier_capacity_limits(cover.payload_capacity, twitter::envelope_size)
}

fn print_twitter_capacity_limits(
    cover: &twitter::PreparedTwitterCover,
    limits: CarrierCapacityLimits,
) {
    print_carrier_capacity_limits(
        "Theoretical J-UNIWARD/STC capacity limit for this cover image:",
        cover.payload_capacity,
        limits,
    );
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
    // smaller form. Too quick for the large-file wait note.
    const _: () = assert!(TWITTER_UPLOAD_SIZE_LIMIT <= LARGE_FILE_SIZE);
    begin_step("Compressing data file");
    let mut payload_input = prepare_payload_input(
        source_input,
        source_data_size,
        false,
        RawStorage::Allowed,
        "twitter_comp",
        "Zlib Compression Error: Failed to build X-Twitter compressed payload.",
    )?;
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
            &payload_input,
            data_filename.len(),
            envelope_size,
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
    let (stream_header, encrypted_data) = encrypt_file_with_secretstream_to_vec(
        payload_input.reader.file_mut(),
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
        return Err(JdvrifError::new(
            "File Size Error: Final output image exceeds X-Twitter's 5 MiB upload size limit.\n                 Use a smaller cover image or reduce the size of the payload.",
        ));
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
        "{} ({} of X-Twitter's 5 MiB upload size limit).",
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
    // The capacity follows from the dimensions alone, so the carrier is not
    // built; conceal's own size check is the authoritative one.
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

    println!("\nReddit capacity check for conceal -r mode only.\n");
    print_reddit_cover_image_summary(&cover, source_cover_size);
    print_reddit_capacity_limits(&cover, limits);
    println!(
        "\nImportant:\n\n\
This is total encrypted carrier-envelope capacity, not a raw secret-file limit.\n\n\
JDVRIF compresses the input and stores whichever of the compressed or original form is smaller.\n\n\
For a payload contained in one encryption frame, filename, encryption and recovery metadata\n\
consume {minimum_single_frame_overhead} to {maximum_single_frame_overhead} bytes; larger payloads add framing overhead.\n\n\
Do not target the theoretical exact limit. When capacity permits, keep the stored payload at least\n\
1KiB below the conservative maximum shown above. The final conceal -r size check is authoritative.\n\
The final embedded JPEG size can differ from the cover image and must remain within 20MiB.\n"
    );
    Ok(())
}

fn display_twitter_capacity(
    cover_input: &mut File,
    source_cover_size: usize,
) -> Result<(), JdvrifError> {
    let (cover, _) = prepare_twitter_carrier(cover_input, source_cover_size)?;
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

    println!("\nX-Twitter capacity check for conceal -x mode only.\n");
    print_twitter_cover_image_summary(&cover, source_cover_size);
    print_twitter_capacity_limits(&cover, limits);
    println!(
        "\nImportant:\n\n\
This is total encrypted carrier-envelope capacity, not a raw secret-file limit.\n\n\
JDVRIF compresses the input and stores whichever of the compressed or original form is smaller.\n\n\
For a payload contained in one encryption frame, filename, encryption and recovery metadata\n\
consume {minimum_single_frame_overhead} to {maximum_single_frame_overhead} bytes; larger payloads add framing overhead.\n\n\
Do not target the theoretical exact limit. When capacity permits, keep the stored payload at least\n\
1KiB below the conservative maximum shown above. The final conceal -x size check is authoritative.\n\
The final embedded JPEG size can differ from the cover image and must remain within 5MiB.\n"
    );
    Ok(())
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
    let has_no_option = matches!(option, ConcealOption::None);
    let has_bluesky_option = matches!(option, ConcealOption::Bluesky);
    let has_reddit_option = matches!(option, ConcealOption::Reddit);
    let has_twitter_option = matches!(option, ConcealOption::Twitter);

    crate::crypto::init().map_err(|_| JdvrifError::new("Libsodium initialization failed!"))?;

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

    begin_step("Preparing cover image");
    let mut cover = crate::jpeg_preprocess::prepare_cover_image_for_conceal(
        &mut opened_cover.file,
        opened_cover.size,
        source_data_size,
        has_no_option,
        has_bluesky_option,
    )
    .map_err(JdvrifError::from)?;
    drop(opened_cover);
    let mut jpg_size = cover.trimmed_size();
    end_step(&describe_optimized_cover(&cover.info()));

    // Bluesky always deflates and never bypasses: its layout carries no
    // compression marker (recover_from_bluesky_path hardcodes is_data_compressed),
    // so a stored-uncompressed payload could never be read back. The header
    // test is a guess, so it must not turn a file away either; whether the
    // deflated payload fits is judged by the combined size check below.
    let bypass_reason = if has_bluesky_option {
        None
    } else {
        compression_bypass_reason_from_file(&mut opened_data.file, source_data_size)?
    };
    let bypass_compression = bypass_reason.is_some();

    let mut segment_vec = Zeroizing::new(if has_bluesky_option {
        make_bluesky_segment_template().map_err(JdvrifError::from)?
    } else {
        make_default_segment_template().map_err(JdvrifError::from)?
    });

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
    let mut payload_input = prepare_payload_input(
        &mut opened_data.file,
        source_data_size,
        bypass_compression,
        if has_bluesky_option {
            RawStorage::Forbidden
        } else {
            RawStorage::Allowed
        },
        "comp",
        "Zlib Compression Error: Failed to build compressed payload.",
    )?;
    compress_wait_guard.active = false;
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
    if has_no_option
        && !cover.info().progressive
        && default_mode_fits_twitter(segment_vec.len(), encrypted_payload_size, jpg_size)
            .map_err(JdvrifError::from)?
    {
        begin_step("Upgrading cover image");
        let upgraded = crate::jpeg_preprocess::upgrade_cover_to_progressive(&cover)
            .map_err(JdvrifError::from)?;
        let mut upgraded_fits = false;
        if let Some(progressive_cover) = upgraded {
            if default_mode_fits_twitter(
                segment_vec.len(),
                encrypted_payload_size,
                progressive_cover.trimmed_size(),
            )
            .map_err(JdvrifError::from)?
            {
                jpg_size = progressive_cover.trimmed_size();
                cover = progressive_cover;
                upgraded_fits = true;
            }
        }
        if upgraded_fits {
            end_step("Progressive JPEG (compressed payload fits X-Twitter's 10KiB segment limit).");
        } else {
            end_step("kept Baseline JPEG (Progressive re-encode exceeds size limit).");
        }
    }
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

    let authenticated_mode = stream_mode_byte(payload_input.is_compressed);

    // ── Bluesky path (in-memory, unchanged) ──
    if has_bluesky_option {
        let encrypted_size =
            estimate_prefixed_stream_encrypted_size(encrypt_input_size, filename_prefix.len())
                .map_err(JdvrifError::from)?;
        let mut bluesky_builder =
            BlueskySegmentStreamBuilder::new(&mut segment_vec, encrypted_size)
                .map_err(JdvrifError::from)?;
        let stream_header = encrypt_file_with_secretstream_to_sink(
            payload_input.reader.file_mut(),
            encrypt_input_size,
            &filename_prefix,
            authenticated_mode,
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
            encrypt_file_with_secretstream_pieces(
                payload_input.reader.file_mut(),
                encrypt_input_size,
                &filename_prefix,
                authenticated_mode,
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
}
