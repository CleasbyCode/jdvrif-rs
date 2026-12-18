use crate::cipher_source::{FileRun, FileRunsCipherSource};
use crate::constants::{CORRUPT_FILE_ERROR, MAX_DATA_SIZE_BLUESKY, XMP_SEGMENT_TEMPLATE};
use crate::jpeg_markers::{
    framed_jpeg_segment_end, has_jpeg_soi, jpeg_segment_length_at, JPEG_MARKER_APP1,
    JPEG_MARKER_APP13, JPEG_MARKER_PREFIX,
};
use crate::signal::check_cancellation;
use std::cmp;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use zeroize::Zeroizing;

const BLUESKY_ENCRYPTED_FILE_START_INDEX: usize = 0x1D1;
const BLUESKY_EXIF_SEGMENT_DATA_SIZE: usize = 65027;
const BLUESKY_FIRST_DATASET_SIZE_LIMIT: usize = 32767;
const BLUESKY_LAST_DATASET_SIZE_LIMIT: usize = 32730;
const BLUESKY_XMP_SEGMENT_SIZE_LIMIT: usize = 60033;
const BLUESKY_XMP_FOOTER_SIZE: usize = 92;
const BLUESKY_PHOTOSHOP_SEARCH_WINDOW: usize = BLUESKY_XMP_SEGMENT_SIZE_LIMIT + 128 * 1024;
const BLUESKY_EXIF_MARKER_INDEX: usize = 2;
const BLUESKY_PHOTOSHOP_SIG_TO_APP13: usize = 9;

const BLUESKY_PHOTOSHOP_SIGNATURE: [u8; 7] = [0x73, 0x68, 0x6F, 0x70, 0x20, 0x33, 0x2E];
const BLUESKY_XMP_CREATOR_SIGNATURE: [u8; 7] = [0x3C, 0x72, 0x64, 0x66, 0x3A, 0x6C, 0x69];

fn search_sig(data: &[u8], sig: &[u8]) -> Option<usize> {
    if sig.is_empty() || data.len() < sig.len() {
        return None;
    }
    data.windows(sig.len()).position(|w| w == sig)
}

fn scan_file_windows<F>(
    input: &mut File,
    overlap: usize,
    search_limit: usize,
    start_offset: usize,
    mut visitor: F,
) -> Result<(), String>
where
    F: FnMut(&[u8], usize) -> Result<bool, String>,
{
    input
        .seek(SeekFrom::Start(start_offset as u64))
        .map_err(|_| "Read Error: Failed to seek read position.".to_string())?;

    const CHUNK_SIZE: usize = 1024 * 1024;
    let mut buffer = Zeroizing::new(vec![0u8; CHUNK_SIZE + overlap]);
    let mut carry = 0usize;
    let mut consumed = start_offset;

    loop {
        check_cancellation()?;
        if search_limit != 0 && consumed >= search_limit {
            break;
        }

        let mut to_read = CHUNK_SIZE;
        if search_limit != 0 {
            to_read = to_read.min(search_limit - consumed);
        }

        let got = input
            .read(&mut buffer[carry..carry + to_read])
            .map_err(|_| "Read Error: Failed while scanning image file.".to_string())?;
        if got == 0 {
            break;
        }

        let window_size = carry + got;
        let base = consumed - carry;
        if visitor(&buffer[..window_size], base)? {
            break;
        }

        if overlap > 0 {
            carry = overlap.min(window_size);
            let src_start = window_size - carry;
            buffer.copy_within(src_start..window_size, 0);
        } else {
            carry = 0;
        }

        consumed = consumed
            .checked_add(got)
            .ok_or_else(|| "File Extraction Error: Signature scan offset overflow.".to_string())?;
    }

    Ok(())
}

pub(crate) fn find_signature_in_file(
    input: &mut File,
    sig: &[u8],
    search_limit: usize,
    start_offset: usize,
) -> Result<Option<usize>, String> {
    if sig.is_empty() {
        return Ok(None);
    }
    if search_limit != 0 && search_limit <= start_offset {
        return Ok(None);
    }

    let mut found = None;
    let overlap = if sig.len() > 1 { sig.len() - 1 } else { 0 };

    scan_file_windows(input, overlap, search_limit, start_offset, |window, base| {
        if let Some(pos) = search_sig(window, sig) {
            found = Some(base + pos);
            return Ok(true);
        }
        Ok(false)
    })?;

    Ok(found)
}

// Single forward scan for the first occurrence of `first_sig` that also has
// `second_sig` at `first_sig_index + second_sig_offset`. Returns first_sig's
// index. Every candidate is verified inside the buffered window; a candidate
// whose verification range crosses the window edge is re-presented at the start
// of the next window by the overlap carry, so a file full of decoy
// first-signature hits costs one scan, not one stream restart per hit.
fn checked_add_corrupt(a: usize, b: usize) -> Result<usize, String> {
    a.checked_add(b)
        .ok_or_else(|| CORRUPT_FILE_ERROR.to_string())
}

fn require_file_range(file_size: usize, offset: usize, length: usize) -> Result<(), String> {
    if offset > file_size || length > file_size.saturating_sub(offset) {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }
    Ok(())
}

/// Largest ciphertext the Bluesky packer can actually hold (EXIF + two Photoshop
/// datasets + the base64 XMP overflow), intersected with the program's Bluesky
/// cap. Conceal checks the encrypted payload
/// against this so an over-large one is refused up front instead of failing deep
/// inside the packer; recovery enforces the same bound below.
pub(crate) fn max_bluesky_embedded_cipher_capacity() -> Result<usize, String> {
    let xmp_overhead = XMP_SEGMENT_TEMPLATE
        .len()
        .checked_add(BLUESKY_XMP_FOOTER_SIZE)
        .ok_or_else(|| CORRUPT_FILE_ERROR.to_string())?;
    if xmp_overhead >= BLUESKY_XMP_SEGMENT_SIZE_LIMIT {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }

    let max_xmp_base64 = BLUESKY_XMP_SEGMENT_SIZE_LIMIT - xmp_overhead;
    let max_xmp_binary = (max_xmp_base64 / 4)
        .checked_mul(3)
        .ok_or_else(|| CORRUPT_FILE_ERROR.to_string())?;

    let packer_capacity = BLUESKY_EXIF_SEGMENT_DATA_SIZE
        .checked_add(BLUESKY_FIRST_DATASET_SIZE_LIMIT)
        .and_then(|value| value.checked_add(BLUESKY_LAST_DATASET_SIZE_LIMIT))
        .and_then(|value| value.checked_add(max_xmp_binary))
        .ok_or_else(|| CORRUPT_FILE_ERROR.to_string())?;
    Ok(cmp::min(packer_capacity, MAX_DATA_SIZE_BLUESKY))
}

pub(crate) fn validate_bluesky_exif_metadata_capacity(
    metadata: &[u8],
    embedded_file_size: usize,
) -> Result<(), String> {
    // The Bluesky template sits at file offset 0: SOI (FF D8), APP1 (FF E1),
    // then the 2-byte big-endian EXIF segment length at offset 4.
    if metadata.len() < BLUESKY_EXIF_MARKER_INDEX + 4
        || !has_jpeg_soi(metadata)
        || metadata[BLUESKY_EXIF_MARKER_INDEX] != JPEG_MARKER_PREFIX
        || metadata[BLUESKY_EXIF_MARKER_INDEX + 1] != JPEG_MARKER_APP1
    {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }

    let exif_segment_size = jpeg_segment_length_at(metadata, BLUESKY_EXIF_MARKER_INDEX + 2)
        .ok_or_else(|| CORRUPT_FILE_ERROR.to_string())?;

    let exif_end = checked_add_corrupt(
        BLUESKY_EXIF_MARKER_INDEX,
        checked_add_corrupt(2, exif_segment_size)?,
    )?;
    if BLUESKY_ENCRYPTED_FILE_START_INDEX >= exif_end {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }
    let available_exif_payload = exif_end - BLUESKY_ENCRYPTED_FILE_START_INDEX;

    let max_capacity = max_bluesky_embedded_cipher_capacity()?;
    if embedded_file_size > max_capacity {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }

    if embedded_file_size <= BLUESKY_EXIF_SEGMENT_DATA_SIZE {
        if embedded_file_size > available_exif_payload {
            return Err(CORRUPT_FILE_ERROR.to_string());
        }
    } else if available_exif_payload < BLUESKY_EXIF_SEGMENT_DATA_SIZE {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }

    Ok(())
}

fn validate_bluesky_exif_capacity(
    input: &mut File,
    image_size: usize,
    embedded_file_size: usize,
) -> Result<(), String> {
    require_file_range(image_size, 0, BLUESKY_EXIF_MARKER_INDEX + 4)?;
    let mut header = [0u8; BLUESKY_EXIF_MARKER_INDEX + 4];
    read_exact_at(input, 0, &mut header).map_err(|_| CORRUPT_FILE_ERROR.to_string())?;
    validate_bluesky_exif_metadata_capacity(&header, embedded_file_size)?;

    let exif_segment_size = jpeg_segment_length_at(&header, BLUESKY_EXIF_MARKER_INDEX + 2)
        .ok_or_else(|| CORRUPT_FILE_ERROR.to_string())?;
    let exif_end = checked_add_corrupt(
        BLUESKY_EXIF_MARKER_INDEX,
        checked_add_corrupt(2, exif_segment_size)?,
    )?;
    require_file_range(
        image_size,
        BLUESKY_EXIF_MARKER_INDEX,
        exif_end - BLUESKY_EXIF_MARKER_INDEX,
    )?;

    Ok(())
}

fn find_bluesky_photoshop_signature(
    input: &mut File,
    image_size: usize,
    exif_chunk_size: usize,
) -> Result<usize, String> {
    // Do not scan EXIF ciphertext for a coincidental or injected signature.
    let search_start = checked_add_corrupt(BLUESKY_ENCRYPTED_FILE_START_INDEX, exif_chunk_size)?;
    if search_start >= image_size {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }

    let search_end = cmp::min(
        image_size,
        checked_add_corrupt(search_start, BLUESKY_PHOTOSHOP_SEARCH_WINDOW)?,
    );
    let sig_index =
        find_signature_in_file(input, &BLUESKY_PHOTOSHOP_SIGNATURE, search_end, search_start)?
            .ok_or_else(|| CORRUPT_FILE_ERROR.to_string())?;

    // APP13's marker and header precede "shop 3." by BLUESKY_PHOTOSHOP_SIG_TO_APP13
    // bytes and must stay at or after search_start (never overlapping EXIF).
    if sig_index < checked_add_corrupt(search_start, BLUESKY_PHOTOSHOP_SIG_TO_APP13)? {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }
    let app13_index = sig_index - BLUESKY_PHOTOSHOP_SIG_TO_APP13;
    require_file_range(image_size, app13_index, 2)?;

    let mut marker = [0u8; 2];
    read_exact_at(input, app13_index, &mut marker).map_err(|_| CORRUPT_FILE_ERROR.to_string())?;
    if marker != [JPEG_MARKER_PREFIX, JPEG_MARKER_APP13] {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }

    Ok(sig_index)
}

/// Locates the framed JPEG APP1 XMP segment (`FF E1 LL LL "http://ns.adobe.com/xap/1.0/\0"`)
/// inside `[search_start, search_end)` and returns `(base64_begin_index, xmp_segment_end)`.
fn find_framed_bluesky_xmp_payload_bounds(
    input: &mut File,
    search_start: usize,
    search_end: usize,
) -> Result<(usize, usize), String> {
    const XMP_NAMESPACE_ID: &[u8; 29] = b"http://ns.adobe.com/xap/1.0/\0";

    if search_start >= search_end {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }
    let mut window = Zeroizing::new(vec![0u8; search_end - search_start]);
    read_exact_at(input, search_start, &mut window)
        .map_err(|_| "Read Error: Failed while scanning image file.".to_string())?;

    let mut xmp_body_bounds: Option<(usize, usize)> = None;
    let mut scan = 0usize;
    while scan < window.len() {
        let Some(ns_pos) = search_sig(&window[scan..], XMP_NAMESPACE_ID) else {
            break;
        };
        let ns_rel = scan + ns_pos;
        if ns_rel >= 4 {
            if let Some(seg_end) = framed_jpeg_segment_end(&window, ns_rel - 4, JPEG_MARKER_APP1) {
                if seg_end >= ns_rel + XMP_NAMESPACE_ID.len() {
                    xmp_body_bounds = Some((ns_rel + XMP_NAMESPACE_ID.len(), seg_end));
                    break;
                }
            }
        }
        scan = ns_rel + 1;
    }

    let (xmp_body_rel, xmp_seg_end_rel) =
        xmp_body_bounds.ok_or_else(|| CORRUPT_FILE_ERROR.to_string())?;
    let creator_rel = search_sig(
        &window[xmp_body_rel..xmp_seg_end_rel],
        &BLUESKY_XMP_CREATOR_SIGNATURE,
    )
    .ok_or_else(|| CORRUPT_FILE_ERROR.to_string())?;

    let creator_end_rel = xmp_body_rel + creator_rel + BLUESKY_XMP_CREATOR_SIGNATURE.len();
    if creator_end_rel >= xmp_seg_end_rel || window[creator_end_rel] != b'>' {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }

    let base64_begin_rel = creator_end_rel + 1;
    let base64_begin_index = checked_add_corrupt(search_start, base64_begin_rel)?;
    let xmp_segment_end = checked_add_corrupt(search_start, xmp_seg_end_rel)?;
    Ok((base64_begin_index, xmp_segment_end))
}

pub(crate) fn read_exact_at(input: &mut File, offset: usize, out: &mut [u8]) -> Result<(), String> {
    input
        .seek(SeekFrom::Start(offset as u64))
        .map_err(|_| "Read Error: Failed to seek read position.".to_string())?;
    input
        .read_exact(out)
        .map_err(|_| "Read Error: Failed to read expected bytes.".to_string())
}

fn read_u16_at(input: &mut File, offset: usize) -> Result<u16, String> {
    let mut bytes = [0u8; 2];
    read_exact_at(input, offset, &mut bytes)?;
    Ok(u16::from_be_bytes(bytes))
}

// Appends [offset, offset + length) of the image to `output`.
fn append_range(
    input: &mut File,
    output: &mut Vec<u8>,
    offset: usize,
    length: usize,
) -> Result<(), String> {
    check_cancellation()?;
    let start = output.len();
    output.resize(start + length, 0);
    read_exact_at(input, offset, &mut output[start..])
        .map_err(|_| "Read Error: Failed while extracting encrypted payload.".to_string())
}

fn decode_base64_char(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64_until_delimiter_appending(
    input: &mut File,
    offset: usize,
    delimiter: u8,
    max_bytes: usize,
    expected_decoded_size: usize,
    output: &mut Vec<u8>,
    corrupt_error: &str,
) -> Result<usize, String> {
    const READ_CHUNK_SIZE: usize = 4096;
    const WRITE_CHUNK_SIZE: usize = 4096;

    if max_bytes == 0 {
        return Err(corrupt_error.to_string());
    }

    input
        .seek(SeekFrom::Start(offset as u64))
        .map_err(|_| "Read Error: Failed to seek read position.".to_string())?;

    let mut in_chunk = Zeroizing::new([0u8; READ_CHUNK_SIZE]);
    let mut out_chunk = Zeroizing::new([0u8; WRITE_CHUNK_SIZE]);
    let mut quartet = Zeroizing::new([0u8; 4]);

    let mut quartet_len = 0usize;
    let mut out_len = 0usize;
    let mut decoded_total = 0usize;
    let mut scanned = 0usize;
    let mut found_delimiter = false;
    let mut saw_padding = false;

    let mut emit_decoded =
        |value: u8, out_len_ref: &mut usize, decoded_total_ref: &mut usize| -> Result<(), String> {
            if *decoded_total_ref >= expected_decoded_size {
                return Err(corrupt_error.to_string());
            }

            out_chunk[*out_len_ref] = value;
            *out_len_ref += 1;
            *decoded_total_ref += 1;

            if *out_len_ref == out_chunk.len() {
                output.extend_from_slice(&out_chunk[..*out_len_ref]);
                *out_len_ref = 0;
            }

            Ok(())
        };

    while scanned < max_bytes && !found_delimiter {
        check_cancellation()?;
        let chunk = cmp::min(READ_CHUNK_SIZE, max_bytes - scanned);
        let got = input
            .read(&mut in_chunk[..chunk])
            .map_err(|_| "Read Error: Failed while scanning XMP payload.".to_string())?;
        if got == 0 {
            break;
        }
        scanned += got;

        for &c in &in_chunk[..got] {
            if c == delimiter {
                found_delimiter = true;
                break;
            }

            if saw_padding {
                return Err(corrupt_error.to_string());
            }

            quartet[quartet_len] = c;
            quartet_len += 1;
            if quartet_len != 4 {
                continue;
            }

            let p2 = quartet[2] == b'=';
            let p3 = quartet[3] == b'=';
            if p2 && !p3 {
                return Err(corrupt_error.to_string());
            }

            let v0 = decode_base64_char(quartet[0]).ok_or_else(|| corrupt_error.to_string())?;
            let v1 = decode_base64_char(quartet[1]).ok_or_else(|| corrupt_error.to_string())?;
            let v2 = if p2 {
                0
            } else {
                decode_base64_char(quartet[2]).ok_or_else(|| corrupt_error.to_string())?
            };
            let v3 = if p3 {
                0
            } else {
                decode_base64_char(quartet[3]).ok_or_else(|| corrupt_error.to_string())?
            };
            if (p2 && (v1 & 0x0F) != 0) || (!p2 && p3 && (v2 & 0x03) != 0) {
                return Err(corrupt_error.to_string());
            }

            let triple =
                ((v0 as u32) << 18) | ((v1 as u32) << 12) | ((v2 as u32) << 6) | (v3 as u32);

            emit_decoded(
                ((triple >> 16) & 0xFF) as u8,
                &mut out_len,
                &mut decoded_total,
            )?;
            if !p2 {
                emit_decoded(
                    ((triple >> 8) & 0xFF) as u8,
                    &mut out_len,
                    &mut decoded_total,
                )?;
            }
            if !p3 {
                emit_decoded((triple & 0xFF) as u8, &mut out_len, &mut decoded_total)?;
            }

            saw_padding = p2 || p3;
            quartet_len = 0;
        }
    }

    if !found_delimiter || quartet_len != 0 || decoded_total != expected_decoded_size {
        return Err(corrupt_error.to_string());
    }

    if out_len > 0 {
        output.extend_from_slice(&out_chunk[..out_len]);
    }

    Ok(decoded_total)
}

/// Opens the default-layout ciphertext where it sits in the image: validates
/// its range and the trailing ICC marker, then reads it run by run between the
/// ICC profile headers. Called after the KEY is taken. Mirrors C++
/// `openDefaultCiphertext`.
const HEADER_INDEX: usize = 0xFCB0;
pub(crate) const PROFILE_HEADER_LENGTH: usize = 18;
const COMMON_DIFF_VAL: usize = 65537;

/// Each ICC_PROFILE segment after the first starts with an 18-byte header that
/// sits inside the embedded span. Recover does not remove these: the
/// ciphertext is read from the image in runs that step over them.
fn skipped_profile_header_count(
    embedded_file_size: usize,
    total_profile_header_segments: u16,
) -> usize {
    if total_profile_header_segments == 0 || embedded_file_size <= HEADER_INDEX {
        return 0;
    }
    1 + (embedded_file_size - 1 - HEADER_INDEX) / COMMON_DIFF_VAL
}

fn opened_file_size(input: &File) -> Result<usize, String> {
    let meta = input
        .metadata()
        .map_err(|_| "Read Error: Failed while extracting encrypted payload.".to_string())?;
    if !meta.is_file() {
        return Err("Read Error: Failed while extracting encrypted payload.".to_string());
    }
    usize::try_from(meta.len())
        .map_err(|_| "Read Error: Failed while extracting encrypted payload.".to_string())
}

pub(crate) fn open_default_ciphertext(
    mut input: File,
    base_offset: usize,
    embedded_file_size: usize,
    total_profile_header_segments: u16,
) -> Result<FileRunsCipherSource, String> {
    const ENCRYPTED_FILE_START_INDEX: usize = 0x33B;

    let image_size = opened_file_size(&input)?;
    if base_offset > image_size
        || ENCRYPTED_FILE_START_INDEX > image_size.saturating_sub(base_offset)
    {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }

    let payload_start = base_offset + ENCRYPTED_FILE_START_INDEX;
    if embedded_file_size > image_size.saturating_sub(payload_start) {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }
    if total_profile_header_segments == 0 {
        if embedded_file_size > HEADER_INDEX {
            return Err(CORRUPT_FILE_ERROR.to_string());
        }
    } else if embedded_file_size <= HEADER_INDEX
        || skipped_profile_header_count(embedded_file_size, total_profile_header_segments) + 1
            != usize::from(total_profile_header_segments)
        || (embedded_file_size - 1 - HEADER_INDEX) % COMMON_DIFF_VAL < PROFILE_HEADER_LENGTH
    {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }

    if total_profile_header_segments != 0 {
        let segment_count = (total_profile_header_segments as usize).saturating_sub(1);
        let marker_offset = segment_count
            .checked_mul(COMMON_DIFF_VAL)
            .ok_or_else(|| CORRUPT_FILE_ERROR.to_string())?;
        if marker_offset < 0x16 {
            return Err(CORRUPT_FILE_ERROR.to_string());
        }

        let marker_index = marker_offset - 0x16;
        if marker_index > image_size.saturating_sub(base_offset)
            || image_size
                .saturating_sub(base_offset)
                .saturating_sub(marker_index)
                < 2
        {
            return Err(CORRUPT_FILE_ERROR.to_string());
        }

        let mut marker = [0u8; 2];
        read_exact_at(&mut input, base_offset + marker_index, &mut marker)?;
        if marker != [0xFF, 0xE2] {
            return Err(
                "File Extraction Error: Missing segments detected. Embedded data file is corrupt!"
                    .to_string(),
            );
        }
    }

    let has_profile_headers = total_profile_header_segments != 0;
    let mut runs = Vec::new();
    let mut cursor = 0usize;
    let mut next_header = HEADER_INDEX;

    while cursor < embedded_file_size {
        if has_profile_headers && cursor == next_header {
            cursor += cmp::min(PROFILE_HEADER_LENGTH, embedded_file_size - cursor);
            // Overflow here would leave next_header behind the cursor and make
            // the run length below underflow, so treat it as corruption rather
            // than silently keeping the stale value (C++ uses checkedAdd).
            next_header = next_header
                .checked_add(COMMON_DIFF_VAL)
                .ok_or_else(|| CORRUPT_FILE_ERROR.to_string())?;
            continue;
        }

        let next_cut = if has_profile_headers {
            cmp::min(embedded_file_size, next_header)
        } else {
            embedded_file_size
        };
        // Unreachable while PROFILE_HEADER_LENGTH > 0: cursor == next_header is
        // claimed by the skip branch above, so this run is always non-empty.
        // Erroring rather than looping means a future layout change cannot turn
        // this into a non-terminating loop driven by attacker-supplied segment
        // counts, and it rules out the underflow if next_cut ever trails cursor.
        let run = next_cut
            .checked_sub(cursor)
            .filter(|r| *r != 0)
            .ok_or_else(|| CORRUPT_FILE_ERROR.to_string())?;

        runs.push(FileRun {
            offset: payload_start + cursor,
            length: run,
        });
        cursor += run;
    }

    Ok(FileRunsCipherSource::new(input, runs))
}

/// Reassembles the Bluesky ciphertext (EXIF, Photoshop datasets, XMP base64
/// tail) into memory; it is capped at MAX_DATA_SIZE_BLUESKY (2 MiB) before this
/// runs. Called after the KEY is taken. Mirrors C++ `openBlueskyCiphertext`.
pub(crate) fn read_bluesky_ciphertext(
    mut input: File,
    embedded_file_size: usize,
) -> Result<Vec<u8>, String> {
    const DATASET_MAX_SIZE: usize = 32800;
    const PSHOP_SEGMENT_SIZE_DIFF: usize = 7;
    const FIRST_DATASET_SIZE_DIFF: usize = 24;
    const DATASET_FILE_INDEX_DIFF: usize = 2;
    const SECOND_DATASET_SIZE_DIFF: usize = 3;
    const BASE64_END_SIG: u8 = 0x3C;

    let image_size = opened_file_size(&input)?;
    if embedded_file_size == 0 || BLUESKY_ENCRYPTED_FILE_START_INDEX > image_size {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }

    let exif_chunk_size = cmp::min(embedded_file_size, BLUESKY_EXIF_SEGMENT_DATA_SIZE);
    if exif_chunk_size > image_size.saturating_sub(BLUESKY_ENCRYPTED_FILE_START_INDEX) {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }

    validate_bluesky_exif_capacity(&mut input, image_size, embedded_file_size)?;

    let mut output = Zeroizing::new(Vec::with_capacity(embedded_file_size));

    let mut written = 0usize;
    append_range(
        &mut input,
        &mut output,
        BLUESKY_ENCRYPTED_FILE_START_INDEX,
        exif_chunk_size,
    )?;
    written += exif_chunk_size;

    let mut remaining = embedded_file_size - exif_chunk_size;
    if remaining == 0 {
        return Ok(std::mem::take(&mut output));
    }

    let pshop_sig_index =
        find_bluesky_photoshop_signature(&mut input, image_size, exif_chunk_size)?;

    if pshop_sig_index < PSHOP_SEGMENT_SIZE_DIFF {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }

    let pshop_segment_size_index = pshop_sig_index - PSHOP_SEGMENT_SIZE_DIFF;
    let first_dataset_size_index = checked_add_corrupt(pshop_sig_index, FIRST_DATASET_SIZE_DIFF)?;
    let first_dataset_file_index =
        checked_add_corrupt(first_dataset_size_index, DATASET_FILE_INDEX_DIFF)?;

    require_file_range(image_size, pshop_segment_size_index, 2)?;

    let pshop_segment_size = read_u16_at(&mut input, pshop_segment_size_index)? as usize;
    if pshop_segment_size < 2 {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }
    require_file_range(image_size, pshop_segment_size_index, pshop_segment_size)?;
    let pshop_segment_end = checked_add_corrupt(pshop_segment_size_index, pshop_segment_size)?;

    require_file_range(pshop_segment_end, first_dataset_size_index, 2)?;
    let expected_split = crate::conceal_segments::BlueskyLayout::from_encrypted_size(embedded_file_size);
    let first_dataset_size = read_u16_at(&mut input, first_dataset_size_index)? as usize;

    if first_dataset_size == 0
        || first_dataset_size != expected_split.first_dataset_size
        || first_dataset_size > remaining
    {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }
    require_file_range(pshop_segment_end, first_dataset_file_index, first_dataset_size)?;

    append_range(
        &mut input,
        &mut output,
        first_dataset_file_index,
        first_dataset_size,
    )?;
    written += first_dataset_size;
    remaining -= first_dataset_size;

    if remaining == 0 {
        return Ok(std::mem::take(&mut output));
    }

    if pshop_segment_size <= DATASET_MAX_SIZE {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }

    let second_dataset_marker_index =
        checked_add_corrupt(first_dataset_file_index, first_dataset_size)?;
    const _: () =
        assert!(crate::conceal_segments::BSKY_DATASET_MARKER_BASE.len() == SECOND_DATASET_SIZE_DIFF);
    require_file_range(
        pshop_segment_end,
        second_dataset_marker_index,
        crate::conceal_segments::BSKY_DATASET_MARKER_BASE.len(),
    )?;
    let mut dataset_marker = [0u8; 3];
    read_exact_at(&mut input, second_dataset_marker_index, &mut dataset_marker)
        .map_err(|_| CORRUPT_FILE_ERROR.to_string())?;
    if dataset_marker != crate::conceal_segments::BSKY_DATASET_MARKER_BASE {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }

    let second_dataset_size_index =
        checked_add_corrupt(second_dataset_marker_index, SECOND_DATASET_SIZE_DIFF)?;
    let second_dataset_file_index =
        checked_add_corrupt(second_dataset_size_index, DATASET_FILE_INDEX_DIFF)?;

    require_file_range(pshop_segment_end, second_dataset_size_index, 2)?;

    let second_dataset_size = read_u16_at(&mut input, second_dataset_size_index)? as usize;
    if second_dataset_size == 0
        || second_dataset_size != expected_split.second_dataset_size
        || second_dataset_size > remaining
    {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }
    require_file_range(pshop_segment_end, second_dataset_file_index, second_dataset_size)?;

    append_range(
        &mut input,
        &mut output,
        second_dataset_file_index,
        second_dataset_size,
    )?;
    written += second_dataset_size;
    remaining -= second_dataset_size;

    if remaining == 0 {
        return Ok(std::mem::take(&mut output));
    }

    // APP13's FF ED marker sits two bytes before its length field. The XMP
    // segment and its base64 payload + delimiter must stay strictly before it.
    if pshop_segment_size_index < 2 {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }
    let pshop_app13_index = pshop_segment_size_index - 2;
    let xmp_search_start =
        checked_add_corrupt(BLUESKY_ENCRYPTED_FILE_START_INDEX, exif_chunk_size)?;
    let (base64_begin_index, xmp_segment_end) =
        find_framed_bluesky_xmp_payload_bounds(&mut input, xmp_search_start, pshop_app13_index)?;
    if base64_begin_index >= xmp_segment_end {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }
    // The entire XMP segment cannot exceed BLUESKY_XMP_SEGMENT_SIZE_LIMIT, and
    // the base64 payload + delimiter must stay inside the declared XMP APP1 segment.
    let max_xmp_bytes = cmp::min(
        BLUESKY_XMP_SEGMENT_SIZE_LIMIT,
        xmp_segment_end - base64_begin_index,
    );

    written += decode_base64_until_delimiter_appending(
        &mut input,
        base64_begin_index,
        BASE64_END_SIG,
        max_xmp_bytes,
        remaining,
        &mut output,
        CORRUPT_FILE_ERROR,
    )?;

    if written != embedded_file_size {
        return Err(CORRUPT_FILE_ERROR.to_string());
    }

    Ok(std::mem::take(&mut output))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jpeg_markers::JPEG_MARKER_SOI;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(name: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "jdvrif_extract_{}_{}_{}",
            name,
            std::process::id(),
            nanos
        ))
    }

    fn write_fixture(name: &str, data: &[u8]) -> std::path::PathBuf {
        let path = temp_path(name);
        std::fs::write(&path, data).unwrap();
        path
    }

    fn set_exif_end(data: &mut [u8], exif_end: usize) {
        const EXIF_MARKER_INDEX: usize = 2;
        let segment_size = exif_end
            .checked_sub(EXIF_MARKER_INDEX + 2)
            .and_then(|value| u16::try_from(value).ok())
            .expect("synthetic APP1 length");
        data[0..2].copy_from_slice(&[JPEG_MARKER_PREFIX, JPEG_MARKER_SOI]);
        data[EXIF_MARKER_INDEX..EXIF_MARKER_INDEX + 2]
            .copy_from_slice(&[JPEG_MARKER_PREFIX, JPEG_MARKER_APP1]);
        data[EXIF_MARKER_INDEX + 2..EXIF_MARKER_INDEX + 4]
            .copy_from_slice(&segment_size.to_be_bytes());
    }

    fn place_framed_photoshop_signature(data: &mut [u8], sig_index: usize) {
        let app13_index = sig_index - BLUESKY_PHOTOSHOP_SIG_TO_APP13;
        data[app13_index..app13_index + 2]
            .copy_from_slice(&[JPEG_MARKER_PREFIX, JPEG_MARKER_APP13]);
        data[sig_index..sig_index + BLUESKY_PHOTOSHOP_SIGNATURE.len()]
            .copy_from_slice(&BLUESKY_PHOTOSHOP_SIGNATURE);
    }

    #[test]
    fn find_signature_in_file_across_chunk_boundary() {
        let path = temp_path("sig");
        // Place signature so it straddles a potential small-window edge; scan still finds it.
        let mut data = vec![0u8; 100];
        let sig = b"JDVRSIG";
        data[40..40 + sig.len()].copy_from_slice(sig);
        std::fs::write(&path, &data).unwrap();
        let mut file = File::open(&path).unwrap();
        let found = find_signature_in_file(&mut file, sig, 0, 0).unwrap();
        assert_eq!(found, Some(40));
        assert!(find_signature_in_file(&mut file, b"NOPE", 0, 0)
            .unwrap()
            .is_none());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn base64_stream_decode_roundtrip_size() {
        // "Man" -> "TWFu"
        let path = temp_path("b64");
        std::fs::write(&path, b"TWFu<").unwrap();
        let mut input = std::fs::File::open(&path).unwrap();
        let mut output = Vec::new();
        let n = decode_base64_until_delimiter_appending(
            &mut input,
            0,
            b'<',
            64,
            3,
            &mut output,
            "corrupt",
        )
        .unwrap();
        assert_eq!(n, 3);
        assert_eq!(output, b"Man");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn base64_stream_decode_rejects_noncanonical_padding_bits() {
        for (index, encoded, expected_size) in [
            (0, b"TR==<".as_slice(), 1usize),
            (1, b"TWF=<".as_slice(), 2usize),
        ] {
            let path = temp_path(&format!("b64_bad_pad_{index}"));
            std::fs::write(&path, encoded).unwrap();
            let mut input = File::open(&path).unwrap();
            let mut output = Vec::new();
            assert!(decode_base64_until_delimiter_appending(
                &mut input,
                0,
                b'<',
                64,
                expected_size,
                &mut output,
                "corrupt",
            )
            .is_err());
            let _ = std::fs::remove_file(path);
        }
    }

    #[test]
    fn bluesky_exif_capacity_checks_app1_bounds_and_transport_ceiling() {
        let valid_end = BLUESKY_ENCRYPTED_FILE_START_INDEX + BLUESKY_EXIF_SEGMENT_DATA_SIZE;
        let mut valid = vec![0u8; valid_end + 1];
        set_exif_end(&mut valid, valid_end);
        let valid_path = write_fixture("bsky_exif_valid", &valid);
        let mut valid_file = File::open(&valid_path).unwrap();
        assert!(validate_bluesky_exif_capacity(
            &mut valid_file,
            valid.len(),
            BLUESKY_EXIF_SEGMENT_DATA_SIZE + 1,
        )
        .is_ok());

        let short_end = valid_end - 1;
        let mut short = vec![0u8; valid_end + 1];
        set_exif_end(&mut short, short_end);
        let short_path = write_fixture("bsky_exif_short", &short);
        let mut short_file = File::open(&short_path).unwrap();
        assert!(validate_bluesky_exif_capacity(
            &mut short_file,
            short.len(),
            BLUESKY_EXIF_SEGMENT_DATA_SIZE + 1,
        )
        .is_err());

        let max_capacity = max_bluesky_embedded_cipher_capacity().unwrap();
        let mut oversized_file = File::open(&valid_path).unwrap();
        assert!(
            validate_bluesky_exif_capacity(&mut oversized_file, valid.len(), max_capacity + 1,)
                .is_err()
        );

        // Missing SOI at byte 0 or APP1 shifted past byte 2 must be rejected.
        let mut no_soi = valid.clone();
        no_soi[0..2].copy_from_slice(&[0x00, 0x00]);
        assert!(validate_bluesky_exif_metadata_capacity(&no_soi, 100).is_err());

        let mut shifted_app1 = vec![0u8; valid_end + 1];
        shifted_app1[0..2].copy_from_slice(&[JPEG_MARKER_PREFIX, JPEG_MARKER_SOI]);
        shifted_app1[2..6].copy_from_slice(&[0xFF, 0xE0, 0x00, 0x04]);
        shifted_app1[8..10].copy_from_slice(&[JPEG_MARKER_PREFIX, JPEG_MARKER_APP1]);
        shifted_app1[10..12].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(validate_bluesky_exif_metadata_capacity(&shifted_app1, 100).is_err());

        let _ = std::fs::remove_file(valid_path);
        let _ = std::fs::remove_file(short_path);
    }

    #[test]
    fn bluesky_photoshop_search_rejects_app13_overlapping_exif() {
        let search_start = BLUESKY_ENCRYPTED_FILE_START_INDEX + BLUESKY_EXIF_SEGMENT_DATA_SIZE;
        let mut overlapping = vec![0u8; search_start + 128];
        // "shop 3." starts at search_start + 4, placing FF ED 5 bytes inside EXIF.
        place_framed_photoshop_signature(&mut overlapping, search_start + 4);
        let path = write_fixture("bsky_pshop_overlap", &overlapping);
        let mut file = File::open(&path).unwrap();
        assert!(find_bluesky_photoshop_signature(
            &mut file,
            overlapping.len(),
            BLUESKY_EXIF_SEGMENT_DATA_SIZE,
        )
        .is_err());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn bluesky_photoshop_search_is_post_exif_bounded_and_framed() {
        let search_start = BLUESKY_ENCRYPTED_FILE_START_INDEX + BLUESKY_EXIF_SEGMENT_DATA_SIZE;
        let mut valid = vec![0u8; search_start + BLUESKY_PHOTOSHOP_SEARCH_WINDOW + 64];

        // This bare hit is inside EXIF-held ciphertext and must never be considered.
        let exif_decoy = search_start - 32;
        valid[exif_decoy..exif_decoy + BLUESKY_PHOTOSHOP_SIGNATURE.len()]
            .copy_from_slice(&BLUESKY_PHOTOSHOP_SIGNATURE);
        let real_sig = search_start + 32;
        place_framed_photoshop_signature(&mut valid, real_sig);

        let valid_path = write_fixture("bsky_pshop_valid", &valid);
        let mut valid_file = File::open(&valid_path).unwrap();
        assert_eq!(
            find_bluesky_photoshop_signature(
                &mut valid_file,
                valid.len(),
                BLUESKY_EXIF_SEGMENT_DATA_SIZE,
            )
            .unwrap(),
            real_sig,
        );

        // The first post-EXIF hit is deliberately unframed; it must be rejected
        // rather than letting a later, framed APP13 hide the malformed layout.
        let mut unframed = valid.clone();
        let bare_sig = search_start + 8;
        unframed[bare_sig..bare_sig + BLUESKY_PHOTOSHOP_SIGNATURE.len()]
            .copy_from_slice(&BLUESKY_PHOTOSHOP_SIGNATURE);
        let unframed_path = write_fixture("bsky_pshop_unframed", &unframed);
        let mut unframed_file = File::open(&unframed_path).unwrap();
        assert!(find_bluesky_photoshop_signature(
            &mut unframed_file,
            unframed.len(),
            BLUESKY_EXIF_SEGMENT_DATA_SIZE,
        )
        .is_err());

        let mut outside = vec![0u8; search_start + BLUESKY_PHOTOSHOP_SEARCH_WINDOW + 64];
        let outside_sig = search_start + BLUESKY_PHOTOSHOP_SEARCH_WINDOW + 8;
        place_framed_photoshop_signature(&mut outside, outside_sig);
        let outside_path = write_fixture("bsky_pshop_outside", &outside);
        let mut outside_file = File::open(&outside_path).unwrap();
        assert!(find_bluesky_photoshop_signature(
            &mut outside_file,
            outside.len(),
            BLUESKY_EXIF_SEGMENT_DATA_SIZE,
        )
        .is_err());

        let _ = std::fs::remove_file(valid_path);
        let _ = std::fs::remove_file(unframed_path);
        let _ = std::fs::remove_file(outside_path);
    }

    #[test]
    fn bluesky_xmp_search_requires_framed_app1_before_app13() {
        let search_start = 200usize;
        let mut xmp = XMP_SEGMENT_TEMPLATE.to_vec();
        xmp.extend_from_slice(b"WFla<");
        let seg_len = u16::try_from(xmp.len() - 2).unwrap();
        xmp[2..4].copy_from_slice(&seg_len.to_be_bytes());
        let photoshop_app13_index = search_start + xmp.len();

        let mut valid = vec![0u8; 1200];
        valid[search_start..photoshop_app13_index].copy_from_slice(&xmp);
        valid[700..700 + xmp.len()].copy_from_slice(&xmp);
        let valid_path = write_fixture("bsky_xmp_order", &valid);
        let mut valid_file = File::open(&valid_path).unwrap();
        assert_eq!(
            find_framed_bluesky_xmp_payload_bounds(
                &mut valid_file,
                search_start,
                photoshop_app13_index
            )
            .unwrap(),
            (search_start + XMP_SEGMENT_TEMPLATE.len(), photoshop_app13_index),
        );

        // Bare `<rdf:li>` without APP1 XMP framing must be rejected.
        let mut unframed = vec![0u8; 1200];
        unframed[300..308].copy_from_slice(b"<rdf:li>");
        let unframed_path = write_fixture("bsky_xmp_unframed", &unframed);
        let mut unframed_file = File::open(&unframed_path).unwrap();
        assert!(find_framed_bluesky_xmp_payload_bounds(
            &mut unframed_file,
            search_start,
            photoshop_app13_index,
        )
        .is_err());

        // Framed XMP segment placed only after APP13 must not be found.
        let mut after_only = vec![0u8; 1200];
        after_only[700..700 + xmp.len()].copy_from_slice(&xmp);
        let after_path = write_fixture("bsky_xmp_after", &after_only);
        let mut after_file = File::open(&after_path).unwrap();
        assert!(find_framed_bluesky_xmp_payload_bounds(
            &mut after_file,
            search_start,
            photoshop_app13_index,
        )
        .is_err());

        for path in [valid_path, unframed_path, after_path] {
            let _ = std::fs::remove_file(path);
        }
    }

    #[test]
    fn bluesky_extraction_preserves_valid_single_and_split_layouts() {
        let single_payload = b"single bluesky ciphertext";
        let single_end = BLUESKY_ENCRYPTED_FILE_START_INDEX + single_payload.len();
        let mut single = vec![0u8; single_end];
        set_exif_end(&mut single, single_end);
        single[BLUESKY_ENCRYPTED_FILE_START_INDEX..single_end].copy_from_slice(single_payload);
        let single_path = write_fixture("bsky_single", &single);
        assert_eq!(
            read_bluesky_ciphertext(File::open(&single_path).unwrap(), single_payload.len()).unwrap(),
            single_payload,
        );

        let tail_payload = b"APP13-tail";
        let app13_index = BLUESKY_ENCRYPTED_FILE_START_INDEX + BLUESKY_EXIF_SEGMENT_DATA_SIZE;
        let photoshop_sig_index = app13_index + BLUESKY_PHOTOSHOP_SIG_TO_APP13;
        let first_dataset_size_index = photoshop_sig_index + 24;
        let first_dataset_file_index = first_dataset_size_index + 2;
        let photoshop_segment_size = 33 + tail_payload.len();
        let split_len = first_dataset_file_index + tail_payload.len();
        let mut split = vec![0u8; split_len];
        set_exif_end(&mut split, app13_index);
        split[BLUESKY_ENCRYPTED_FILE_START_INDEX..app13_index].fill(0xA5);
        place_framed_photoshop_signature(&mut split, photoshop_sig_index);
        split[app13_index + 2..app13_index + 4]
            .copy_from_slice(&(photoshop_segment_size as u16).to_be_bytes());
        split[first_dataset_size_index..first_dataset_size_index + 2]
            .copy_from_slice(&(tail_payload.len() as u16).to_be_bytes());
        split[first_dataset_file_index..first_dataset_file_index + tail_payload.len()]
            .copy_from_slice(tail_payload);

        let split_path = write_fixture("bsky_split", &split);
        let split_payload_size = BLUESKY_EXIF_SEGMENT_DATA_SIZE + tail_payload.len();
        let extracted =
            read_bluesky_ciphertext(File::open(&split_path).unwrap(), split_payload_size).unwrap();
        assert_eq!(extracted.len(), split_payload_size);
        assert_eq!(
            &extracted[..BLUESKY_EXIF_SEGMENT_DATA_SIZE],
            vec![0xA5; BLUESKY_EXIF_SEGMENT_DATA_SIZE],
        );
        assert_eq!(&extracted[BLUESKY_EXIF_SEGMENT_DATA_SIZE..], tail_payload,);

        // A dataset that overruns APP13's declared segment length must fail even
        // when the file has extra trailing bytes past APP13.
        let mut overrun = split.clone();
        overrun.extend_from_slice(&[0u8; 64]);
        overrun[app13_index + 2..app13_index + 4]
            .copy_from_slice(&((photoshop_segment_size - 1) as u16).to_be_bytes());
        let overrun_path = write_fixture("bsky_split_overrun", &overrun);
        assert!(
            read_bluesky_ciphertext(File::open(&overrun_path).unwrap(), split_payload_size).is_err()
        );

        for path in [single_path, split_path, overrun_path] {
            let _ = std::fs::remove_file(path);
        }
    }

    #[test]
    fn bluesky_extraction_preserves_valid_xmp_overflow_layout() {
        const XMP_FOOTER: &[u8] =
            b"</rdf:li></rdf:Seq></dc:creator></rdf:Description></rdf:RDF></x:xmpmeta>\n<?xpacket end=\"w\"?>";
        const XMP_TAIL: &[u8] = b"XYZ";

        assert_eq!(XMP_FOOTER.len(), BLUESKY_XMP_FOOTER_SIZE);

        let xmp_start = BLUESKY_ENCRYPTED_FILE_START_INDEX + BLUESKY_EXIF_SEGMENT_DATA_SIZE;
        let mut image = vec![0u8; xmp_start];
        set_exif_end(&mut image, xmp_start);
        image[BLUESKY_ENCRYPTED_FILE_START_INDEX..xmp_start].fill(0xA5);

        let mut xmp = XMP_SEGMENT_TEMPLATE.to_vec();
        xmp.extend_from_slice(b"WFla");
        xmp.extend_from_slice(XMP_FOOTER);
        let xmp_segment_size = u16::try_from(xmp.len() - 2).unwrap();
        xmp[2..4].copy_from_slice(&xmp_segment_size.to_be_bytes());
        image.extend_from_slice(&xmp);

        let mut photoshop = crate::constants::PHOTOSHOP_SEGMENT_TEMPLATE.to_vec();
        photoshop.extend(std::iter::repeat_n(0xB6, BLUESKY_FIRST_DATASET_SIZE_LIMIT));
        photoshop.extend_from_slice(&[0x1C, 0x08, 0x0A]);
        photoshop.extend_from_slice(&(BLUESKY_LAST_DATASET_SIZE_LIMIT as u16).to_be_bytes());
        photoshop.extend(std::iter::repeat_n(0xC7, BLUESKY_LAST_DATASET_SIZE_LIMIT));
        image.extend_from_slice(&photoshop);

        let embedded_size = BLUESKY_EXIF_SEGMENT_DATA_SIZE
            + BLUESKY_FIRST_DATASET_SIZE_LIMIT
            + BLUESKY_LAST_DATASET_SIZE_LIMIT
            + XMP_TAIL.len();
        let image_path = write_fixture("bsky_xmp_extract", &image);
        let extracted =
            read_bluesky_ciphertext(File::open(&image_path).unwrap(), embedded_size).unwrap();
        assert_eq!(extracted.len(), embedded_size);
        let first_dataset_start = BLUESKY_EXIF_SEGMENT_DATA_SIZE;
        let second_dataset_start = first_dataset_start + BLUESKY_FIRST_DATASET_SIZE_LIMIT;
        let xmp_tail_start = second_dataset_start + BLUESKY_LAST_DATASET_SIZE_LIMIT;
        assert!(extracted[..first_dataset_start]
            .iter()
            .all(|value| *value == 0xA5));
        assert!(extracted[first_dataset_start..second_dataset_start]
            .iter()
            .all(|value| *value == 0xB6));
        assert!(extracted[second_dataset_start..xmp_tail_start]
            .iter()
            .all(|value| *value == 0xC7));
        assert_eq!(&extracted[xmp_tail_start..], XMP_TAIL);

        // XMP base64 without a delimiter before APP13 must fail rather than
        // scanning across the FF ED marker into Photoshop bytes.
        let mut xmp_overrun = vec![0u8; xmp_start];
        set_exif_end(&mut xmp_overrun, xmp_start);
        xmp_overrun[BLUESKY_ENCRYPTED_FILE_START_INDEX..xmp_start].fill(0xA5);
        xmp_overrun.extend_from_slice(&XMP_SEGMENT_TEMPLATE);
        xmp_overrun.extend_from_slice(b"WFla");
        xmp_overrun.extend_from_slice(&photoshop);
        let overrun_path = write_fixture("bsky_xmp_overrun", &xmp_overrun);
        assert!(
            read_bluesky_ciphertext(File::open(&overrun_path).unwrap(), embedded_size).is_err()
        );

        for path in [image_path, overrun_path] {
            let _ = std::fs::remove_file(path);
        }
    }

    #[test]
    fn default_multi_segment_icc_rejects_header_only_trailing_segment() {
        const ENCRYPTED_START: usize = 0x33B;
        let base_offset = 24usize;
        let marker_index = COMMON_DIFF_VAL - 0x16;
        let header_only_size = HEADER_INDEX + PROFILE_HEADER_LENGTH;
        let one_byte_tail_size = header_only_size + 1;
        let mut image = vec![0u8; base_offset + ENCRYPTED_START + one_byte_tail_size + 64];
        image[base_offset + marker_index..base_offset + marker_index + 2]
            .copy_from_slice(&[0xFF, 0xE2]);
        let path = write_fixture("icc_multi_tail", &image);

        assert!(
            open_default_ciphertext(
                File::open(&path).unwrap(),
                base_offset,
                header_only_size,
                2,
            )
            .is_err()
        );
        let source = open_default_ciphertext(
            File::open(&path).unwrap(),
            base_offset,
            one_byte_tail_size,
            2,
        )
        .unwrap();
        assert_eq!(
            crate::cipher_source::CipherSource::remaining(&source),
            HEADER_INDEX + 1,
        );
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn bluesky_extraction_rejects_noncanonical_dataset_split_or_marker() {
        let embedded_size = BLUESKY_EXIF_SEGMENT_DATA_SIZE + BLUESKY_FIRST_DATASET_SIZE_LIMIT + 10;
        let exif_end = BLUESKY_ENCRYPTED_FILE_START_INDEX + BLUESKY_EXIF_SEGMENT_DATA_SIZE;
        let mut valid = vec![0u8; exif_end];
        set_exif_end(&mut valid, exif_end);
        valid[BLUESKY_ENCRYPTED_FILE_START_INDEX..exif_end].fill(0xAA);

        let mut photoshop = crate::constants::PHOTOSHOP_SEGMENT_TEMPLATE.to_vec();
        photoshop[0x21..0x23]
            .copy_from_slice(&(BLUESKY_FIRST_DATASET_SIZE_LIMIT as u16).to_be_bytes());
        photoshop.extend(std::iter::repeat_n(0xBB, BLUESKY_FIRST_DATASET_SIZE_LIMIT));
        let marker_pos = exif_end + photoshop.len();
        photoshop.extend_from_slice(&crate::conceal_segments::BSKY_DATASET_MARKER_BASE);
        let second_len_pos = exif_end + photoshop.len();
        photoshop.extend_from_slice(&10u16.to_be_bytes());
        photoshop.extend_from_slice(&[0xCC; 10]);
        let pshop_len = u16::try_from(photoshop.len() - 2).unwrap();
        photoshop[2..4].copy_from_slice(&pshop_len.to_be_bytes());
        valid.extend_from_slice(&photoshop);

        let valid_path = write_fixture("bsky_two_ds_valid", &valid);
        assert!(read_bluesky_ciphertext(File::open(&valid_path).unwrap(), embedded_size).is_ok());

        let mut bad_marker = valid.clone();
        bad_marker[marker_pos] ^= 0xFF;
        let bad_marker_path = write_fixture("bsky_two_ds_bad_marker", &bad_marker);
        assert!(
            read_bluesky_ciphertext(File::open(&bad_marker_path).unwrap(), embedded_size).is_err()
        );

        let mut bad_second = valid.clone();
        bad_second[second_len_pos..second_len_pos + 2].copy_from_slice(&9u16.to_be_bytes());
        let bad_second_path = write_fixture("bsky_two_ds_bad_second", &bad_second);
        assert!(
            read_bluesky_ciphertext(File::open(&bad_second_path).unwrap(), embedded_size).is_err()
        );

        let mut short_first = valid;
        short_first[exif_end + 0x21..exif_end + 0x23]
            .copy_from_slice(&((BLUESKY_FIRST_DATASET_SIZE_LIMIT - 1) as u16).to_be_bytes());
        let short_first_path = write_fixture("bsky_two_ds_short_first", &short_first);
        assert!(
            read_bluesky_ciphertext(File::open(&short_first_path).unwrap(), embedded_size).is_err()
        );

        for path in [valid_path, bad_marker_path, bad_second_path, short_first_path] {
            let _ = std::fs::remove_file(path);
        }
    }
}
