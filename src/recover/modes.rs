use crate::cipher_source::{CipherSource, MemoryCipherSource};
use crate::common::{get_value, StagingFile};
use crate::constants::{
    CORRUPT_FILE_ERROR, DEFAULT_DECRYPT_KDF_METADATA_INDEX, KDF_METADATA_REGION_BYTES,
    MAX_SIZE_CONCEAL,
    NO_ZLIB_COMPRESSION_ID, NO_ZLIB_COMPRESSION_ID_INDEX, REDDIT_UPLOAD_SIZE_LIMIT,
    STREAM_FRAME_LEN_BYTES, TWITTER_UPLOAD_SIZE_LIMIT,
};
use crate::crypto::secretstream;
use crate::decrypt::{
    decrypt_prepared_cipher, prepare_decrypt_with_prompt, prepare_decrypt_with_recovery_key,
    PreparedDecrypt,
};
use crate::extract::{
    open_default_ciphertext, read_exact_at,
    PROFILE_HEADER_LENGTH,
};
use crate::key_codec::RecoveryKey;
use crate::reddit::RedditEncryptedEnvelope;
use crate::runtime::{DecryptStatus, JdvrifError};
use crate::twitter::TwitterEncryptedEnvelope;
use std::fs::File;
use std::path::Path;
use zeroize::Zeroizing;

use super::output::{commit_recovered_output, report_recovery_complete, validate_recovery_filename};
use crate::conceal_helpers::{
    begin_step, end_step, fail_step, format_size_precise, try_write_stdout_cancellable,
};

const KEY_DERIVATION_RESULT: &str = "Argon2id from the 128-bit recovery KEY.";

/// Opens the "Deriving key" step once the KEY has been typed.
fn begin_key_derivation_after_prompt() {
    println!();
    begin_step("Deriving key");
}

#[derive(Clone, Copy)]
enum RecoveryFormat {
    Default,
    Reddit,
    Twitter,
}

// The embedded metadata block always sits at a fixed prefix of the image, so
// read exactly that many bytes from the already-opened descriptor.
fn read_embedded_metadata(
    input: &mut File,
    offset: usize,
    size: usize,
) -> Result<Zeroizing<Vec<u8>>, JdvrifError> {
    let mut metadata = Zeroizing::new(vec![0u8; size]);
    read_exact_at(input, offset, &mut metadata).map_err(JdvrifError::from)?;
    Ok(metadata)
}

fn validate_declared_cipher_size(
    embedded_file_size: usize,
    format: RecoveryFormat,
) -> Result<(), JdvrifError> {
    let minimum = STREAM_FRAME_LEN_BYTES + secretstream::ABYTES;
    if embedded_file_size == 0 {
        return Err(JdvrifError::new(
            "File Extraction Error: Embedded data file is empty.",
        ));
    }
    if embedded_file_size < minimum {
        return Err(JdvrifError::new(CORRUPT_FILE_ERROR));
    }

    let maximum = match format {
        RecoveryFormat::Default => MAX_SIZE_CONCEAL + 50 * 1024 * 1024,
        RecoveryFormat::Reddit => REDDIT_UPLOAD_SIZE_LIMIT,
        RecoveryFormat::Twitter => TWITTER_UPLOAD_SIZE_LIMIT,
    };
    if embedded_file_size > maximum {
        return Err(JdvrifError::new(
            "File Extraction Error: Embedded data size exceeds the maximum allowed for this format.",
        ));
    }
    Ok(())
}

fn failed_key_error() -> JdvrifError {
    fail_step("authentication failed.");
    JdvrifError::new("File Decryption Error: Invalid recovery KEY or file is corrupt.")
}

/// Decryption and inflation run as one streamed pass, so the Decompressing
/// step only reports what that pass did.
fn report_decryption(stored_size: usize, output_size: usize, is_data_compressed: bool) {
    end_step("XChaCha20-Poly1305, authenticated.");
    if !is_data_compressed {
        return;
    }
    begin_step("Decompressing");
    end_step(&format!(
        "{} -> {}.",
        format_size_precise(stored_size),
        format_size_precise(output_size)
    ));
}

/// Shared tail of every recovery path, run once the KEY has produced `prepared`.
///
/// The ciphertext is read where it sits (cover image or decoded carrier) and
/// never staged: a wrong KEY fails on the first frame instead of after copying
/// up to 2 GiB. `open_cipher` runs the cheap structural checks first, so a
/// crafted image still cannot make this process do that work before a KEY.
///
/// The decrypted payload goes to a link-free StagingFile inode, so it never
/// exists on disk under a real directory entry -- visible to a backup or sync
/// client, or surviving a SIGKILL or power loss -- until it has authenticated.
/// It reaches its final name via linkat(2) on /proc/self/fd, the one name the
/// user is told about.
fn decrypt_and_publish<C, F>(
    prepared: &PreparedDecrypt,
    is_data_compressed: bool,
    open_cipher: F,
) -> Result<(), JdvrifError>
where
    C: CipherSource,
    F: FnOnce() -> Result<C, String>,
{
    let stream_stage = StagingFile::new(Path::new(""), "plain").map_err(JdvrifError::from)?;
    let mut cipher = open_cipher().map_err(JdvrifError::from)?;
    if cipher.remaining() == 0 {
        return Err(JdvrifError::new(
            "File Extraction Error: Embedded data file is empty.",
        ));
    }

    begin_step("Decrypting");
    let decrypt_result =
        decrypt_prepared_cipher(prepared, is_data_compressed, &mut cipher, &stream_stage)?;

    let (decrypted_filename, output_size) = match decrypt_result {
        DecryptStatus::Success {
            decrypted_filename,
            output_size,
            stored_size,
        } => {
            report_decryption(stored_size, output_size, is_data_compressed);
            (decrypted_filename, output_size)
        }
        DecryptStatus::FailedKey => return Err(failed_key_error()),
    };

    let write_step_ok = try_write_stdout_cancellable("Writing output file...\n").is_ok();
    let validated_name =
        validate_recovery_filename(&decrypted_filename).map_err(JdvrifError::from)?;
    if !write_step_ok {
        crate::signal::check_cancellation().map_err(JdvrifError::from)?;
        return Err(JdvrifError::new(
            "Output Error: Failed to write standard output.",
        ));
    }
    let output_path =
        commit_recovered_output(&stream_stage, validated_name).map_err(JdvrifError::from)?;
    // Link-free inode: dropping it releases the blocks, nothing to unlink.
    drop(stream_stage);

    report_recovery_complete(&output_path, output_size).map_err(JdvrifError::from)?;
    Ok(())
}

pub(super) fn recover_from_icc_path(
    mut image_file: File,
    image_file_size: usize,
    icc_profile_sig_index: usize,
) -> Result<(), JdvrifError> {
    const INDEX_DIFF: usize = 8;
    const NO_ZLIB_COMPRESSION_ID_INDEX_DIFF: usize = 24;
    const TOTAL_PROFILE_HEADER_SEGMENTS_INDEX: usize = 0x2C8;
    const FILE_SIZE_INDEX: usize = 0x2CA;
    const ENCRYPTED_FILE_START_INDEX: usize = 0x33B;

    // find_default_icc_sig_index returned this index, so the profile starts at
    // conceal's fixed offset plus a bounded run of leading segments.
    let base_offset = icc_profile_sig_index - INDEX_DIFF;
    if base_offset > image_file_size
        || ENCRYPTED_FILE_START_INDEX > image_file_size.saturating_sub(base_offset)
    {
        return Err(JdvrifError::new(CORRUPT_FILE_ERROR.to_string()));
    }

    let metadata =
        read_embedded_metadata(&mut image_file, base_offset, ENCRYPTED_FILE_START_INDEX)?;

    const COMPRESSION_MARKER_INDEX: usize =
        NO_ZLIB_COMPRESSION_ID_INDEX - NO_ZLIB_COMPRESSION_ID_INDEX_DIFF;
    // metadata is exactly ENCRYPTED_FILE_START_INDEX bytes.
    const _: () = assert!(
        COMPRESSION_MARKER_INDEX < ENCRYPTED_FILE_START_INDEX
            && TOTAL_PROFILE_HEADER_SEGMENTS_INDEX + 2 <= ENCRYPTED_FILE_START_INDEX
            && FILE_SIZE_INDEX + 4 <= ENCRYPTED_FILE_START_INDEX
            && DEFAULT_DECRYPT_KDF_METADATA_INDEX + KDF_METADATA_REGION_BYTES
                <= ENCRYPTED_FILE_START_INDEX
    );

    let is_data_compressed = metadata[COMPRESSION_MARKER_INDEX] != NO_ZLIB_COMPRESSION_ID;
    let total_profile_header_segments = get_value(&metadata, TOTAL_PROFILE_HEADER_SEGMENTS_INDEX, 2)
        .map_err(JdvrifError::from)? as u16;
    if total_profile_header_segments == 1 {
        return Err(JdvrifError::new(CORRUPT_FILE_ERROR.to_string()));
    }
    let embedded_file_size = get_value(&metadata, FILE_SIZE_INDEX, 4).map_err(JdvrifError::from)?;

    // A payload that fits the template's own ICC segment records 0 extra ones.
    let icc_segments = usize::from(total_profile_header_segments).max(1);
    end_step(&format!(
        "Default mode, {icc_segments} ICC_PROFILE (APP2) segment{}.",
        if icc_segments == 1 { "" } else { "s" }
    ));

    validate_declared_cipher_size(embedded_file_size, RecoveryFormat::Default)?;
    let kdf_metadata = &metadata[DEFAULT_DECRYPT_KDF_METADATA_INDEX
        ..DEFAULT_DECRYPT_KDF_METADATA_INDEX + KDF_METADATA_REGION_BYTES];
    let prepared =
        prepare_decrypt_with_prompt(kdf_metadata, begin_key_derivation_after_prompt)?;
    end_step(KEY_DERIVATION_RESULT);

    decrypt_and_publish(&prepared, is_data_compressed, || {
        let cipher = open_default_ciphertext(
            image_file,
            base_offset,
            embedded_file_size,
            total_profile_header_segments,
        )?;
        let headers = usize::from(total_profile_header_segments).saturating_sub(1);
        if headers != 0 {
            begin_step("Skipping ICC_PROFILE headers");
            end_step(&format!(
                "{headers} header{} ({} bytes) left out of the ciphertext read; image unchanged.",
                if headers == 1 { "" } else { "s" },
                headers * PROFILE_HEADER_LENGTH
            ));
        }
        Ok(cipher)
    })
}

fn recover_from_coefficient_carrier_path(
    kdf_metadata: Vec<u8>,
    encrypted_data: Vec<u8>,
    is_compressed: bool,
    recovery_key: &RecoveryKey,
    format: RecoveryFormat,
) -> Result<(), JdvrifError> {
    let kdf_metadata = Zeroizing::new(kdf_metadata);
    let mut encrypted_data = Zeroizing::new(encrypted_data);
    let embedded_file_size = encrypted_data.len();
    validate_declared_cipher_size(embedded_file_size, format)?;

    // Match the metadata paths' ordering: reject malformed KDF metadata and
    // derive the key from the KEY before any decryption work.
    // The KEY was entered before the carrier could be located.
    begin_step("Deriving key");
    let prepared = prepare_decrypt_with_recovery_key(&kdf_metadata, recovery_key)?;
    end_step(KEY_DERIVATION_RESULT);

    // Already in memory: the carrier decoder produced it.
    decrypt_and_publish(&prepared, is_compressed, || {
        Ok(MemoryCipherSource::new(std::mem::take(&mut encrypted_data)))
    })
}

pub(super) fn recover_from_reddit_path(
    envelope: RedditEncryptedEnvelope,
    recovery_key: &RecoveryKey,
) -> Result<(), JdvrifError> {
    recover_from_coefficient_carrier_path(
        envelope.kdf_metadata,
        envelope.encrypted_data,
        envelope.is_compressed,
        recovery_key,
        RecoveryFormat::Reddit,
    )
}

pub(super) fn recover_from_twitter_path(
    envelope: TwitterEncryptedEnvelope,
    recovery_key: &RecoveryKey,
) -> Result<(), JdvrifError> {
    recover_from_coefficient_carrier_path(
        envelope.kdf_metadata,
        envelope.encrypted_data,
        envelope.is_compressed,
        recovery_key,
        RecoveryFormat::Twitter,
    )
}
