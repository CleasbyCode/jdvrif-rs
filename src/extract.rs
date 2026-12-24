use crate::cipher_source::{FileRun, FileRunsCipherSource};
use crate::constants::CORRUPT_FILE_ERROR;
use std::cmp;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
pub(crate) fn read_exact_at(input: &mut File, offset: usize, out: &mut [u8]) -> Result<(), String> {
    input
        .seek(SeekFrom::Start(offset as u64))
        .map_err(|_| "Read Error: Failed to seek read position.".to_string())?;
    input
        .read_exact(out)
        .map_err(|_| "Read Error: Failed to read expected bytes.".to_string())
}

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

#[cfg(test)]
mod tests {
    use super::*;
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

}
