use crate::cipher_source::CipherSource;
use crate::common::StagingFile;
use crate::crypto::{argon2id13, secretstream};
use crate::key_codec::RecoveryKey;
use crate::runtime::{DecryptStatus, JdvrifError, KdfParams};
use crate::signal::check_cancellation;
use zeroize::Zeroizing;

mod kdf;
mod key_input;
mod sliced_inflate;
mod stream;

use kdf::{derive_prepared_decrypt, require_supported_carrier, require_supported_default};
pub(crate) use key_input::get_recovery_key;
use stream::decrypt_ciphertext_to_stage_file;

pub(crate) use kdf::KDF_PARAMS_CURRENT;

pub(crate) struct PreparedDecrypt {
    // Boxed: this struct is moved, the key is not.
    key: Box<secretstream::Key>,
    header: secretstream::Header,
}

/// Validates a default-mode image's KDF metadata region, then asks for the KEY.
/// `on_key_entered` runs between the KEY prompt and the key derivation
/// (recover starts its progress step there).
pub(crate) fn prepare_decrypt_with_prompt(
    kdf_metadata: &[u8],
    on_key_entered: impl FnOnce(),
) -> Result<PreparedDecrypt, JdvrifError> {
    let params = require_supported_default(kdf_metadata)?;
    let recovery_key = get_recovery_key().map_err(JdvrifError::from)?;
    on_key_entered();
    derive_prepared_decrypt(kdf_metadata, params, &recovery_key)
}

/// Takes the KEY the caller has already collected: coefficient-carrier
/// positions derive from it, so recover must obtain it before it can locate
/// anything, and must not prompt a second time here.
pub(crate) fn prepare_decrypt_with_recovery_key(
    kdf_metadata: &[u8],
    recovery_key: &RecoveryKey,
) -> Result<PreparedDecrypt, JdvrifError> {
    let params = require_supported_carrier(kdf_metadata)?;
    derive_prepared_decrypt(kdf_metadata, params, recovery_key)
}

/// Decrypts `cipher` (read where it sits -- never staged) into the plaintext
/// StagingFile `stream_stage`.
pub(crate) fn decrypt_prepared_cipher(
    prepared: &PreparedDecrypt,
    is_data_compressed: bool,
    cipher: &mut dyn CipherSource,
    stream_stage: &StagingFile,
) -> Result<DecryptStatus, JdvrifError> {
    let output = decrypt_ciphertext_to_stage_file(
        cipher,
        stream_stage,
        &prepared.key,
        &prepared.header,
        is_data_compressed,
    )
    .map_err(JdvrifError::from)?;

    match output {
        Some(v) => Ok(DecryptStatus::Success {
            decrypted_filename: v.decrypted_filename,
            output_size: v.output_size,
            stored_size: v.stored_size,
        }),
        None => Ok(DecryptStatus::FailedKey),
    }
}

/// The Argon2id password (D4) is the KEY's 16 secret bytes, read in place.
/// The result is boxed for the reason given at
/// `derive_carrier_key128_from_recovery_key`.
pub(crate) fn derive_key_from_recovery_key(
    recovery_key: &RecoveryKey,
    salt_bytes: &[u8],
    params: KdfParams,
) -> Result<Box<Zeroizing<[u8; secretstream::KEYBYTES]>>, String> {
    check_cancellation()?;
    // Every derivation honours the local memory ceiling. Callers check it
    // earlier, before a KEY prompt, with a more specific message; this is the
    // backstop that keeps an unchecked path from allocating past it.
    crate::resource_limits::require_kdf_memory_within_local_limit(
        params.memlimit as u64,
        "Key derivation",
    )?;
    let RecoveryKey(secret) = recovery_key;
    let salt = argon2id13::Salt::from_slice(salt_bytes)
        .ok_or_else(|| "KDF Error: Unable to derive encryption key.".to_string())?;

    let mut key_buf = Box::new(Zeroizing::new([0u8; secretstream::KEYBYTES]));
    crate::crypto::lock_secret_slice(&key_buf[..]);
    argon2id13::derive_key(
        &mut key_buf[..],
        secret,
        &salt,
        params.opslimit,
        params.memlimit,
    )
    .map_err(|_| "KDF Error: Unable to derive encryption key.".to_string())?;

    check_cancellation()?;
    Ok(key_buf)
}

#[cfg(test)]
pub(crate) fn decrypt_from_cipher_with_key(
    kdf_metadata: &[u8],
    is_data_compressed: bool,
    cipher: &mut dyn CipherSource,
    stream_stage: &StagingFile,
    recovery_key: RecoveryKey,
) -> Result<DecryptStatus, JdvrifError> {
    let params = require_supported_default(kdf_metadata)?;
    let prepared = derive_prepared_decrypt(kdf_metadata, params, &recovery_key)?;
    decrypt_prepared_cipher(&prepared, is_data_compressed, cipher, stream_stage)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::{
        KDF_ALG_ARGON2ID13, KDF_ALG_OFFSET, KDF_MAGIC_OFFSET, KDF_MEMLIMIT_OFFSET,
        KDF_METADATA_REGION_BYTES, KDF_OPSLIMIT_OFFSET, KDF_SENTINEL, KDF_SENTINEL_OFFSET,
    };

    /// Returning a key by value can leave a copy wherever it moved from.
    #[test]
    fn recover_key_leaves_no_stack_copy() {
        fn prepare(out: &mut Vec<u8>) {
            let mut metadata = [0u8; KDF_METADATA_REGION_BYTES];
            metadata[KDF_MAGIC_OFFSET..KDF_MAGIC_OFFSET + 4].copy_from_slice(b"KDF5");
            metadata[KDF_ALG_OFFSET] = KDF_ALG_ARGON2ID13;
            metadata[KDF_SENTINEL_OFFSET] = KDF_SENTINEL;
            metadata[KDF_OPSLIMIT_OFFSET..KDF_OPSLIMIT_OFFSET + 4]
                .copy_from_slice(&2u32.to_be_bytes());
            metadata[KDF_MEMLIMIT_OFFSET..KDF_MEMLIMIT_OFFSET + 4]
                .copy_from_slice(&(64u32 * 1024 * 1024).to_be_bytes());
            let prepared =
                prepare_decrypt_with_recovery_key(&metadata, &RecoveryKey([7u8; 16])).unwrap();
            out.extend_from_slice(&prepared.key.0);
        }
        crate::crypto::init().unwrap();
        assert_eq!(crate::crypto::tests::stack_copies_left(prepare), 0);
    }
}
