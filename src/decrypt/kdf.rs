use crate::constants::{
    CORRUPT_FILE_ERROR,
    KDF_ALG_ARGON2ID13, KDF_ALG_OFFSET, KDF_COST_FIELD_BYTES, KDF_MAGIC_OFFSET,
    KDF_MEMLIMIT_MAX_ACCEPTED, KDF_MEMLIMIT_OFFSET, KDF_METADATA_MAGIC_V5,
    KDF_METADATA_REGION_BYTES, KDF_NONCE_OFFSET, KDF_OPSLIMIT_MAX_ACCEPTED, KDF_OPSLIMIT_OFFSET,
    KDF_SALT_OFFSET, KDF_SENTINEL, KDF_SENTINEL_OFFSET,
};
use crate::crypto::{argon2id13, secretstream, CARRIER_V3_KDF_SALT};
use crate::key_codec::RecoveryKey;
use crate::runtime::{JdvrifError, KdfParams};

use super::{derive_key_from_recovery_key, PreparedDecrypt};

const UNSUPPORTED_DECRYPT_ERROR: &str =
    "File Decryption Error: Unsupported encrypted file format. Images made before jdvrif v10 need the legacy jdvrif release.";

const UNSUPPORTED_CARRIER_ERROR: &str =
    "File Extraction Error: Carrier encryption metadata is corrupt or unsupported.";

/// `region` is the KDF metadata block alone, KDF_METADATA_REGION_BYTES long;
/// so it is for every function here.
fn has_kdf_metadata_v5(region: &[u8]) -> bool {
    region.len() == KDF_METADATA_REGION_BYTES
        && region[KDF_ALG_OFFSET] == KDF_ALG_ARGON2ID13
        && region[KDF_SENTINEL_OFFSET] == KDF_SENTINEL
        && region[KDF_MAGIC_OFFSET..KDF_MAGIC_OFFSET + 4] == KDF_METADATA_MAGIC_V5
}

/// Costs jdvrif mints today. Every image records them, so they can be retuned.
pub(crate) const KDF_PARAMS_CURRENT: KdfParams = KdfParams {
    opslimit: argon2id13::OPSLIMIT_INTERACTIVE,
    memlimit: argon2id13::MEMLIMIT_INTERACTIVE,
};

fn read_cost_field(data: &[u8], offset: usize) -> u64 {
    let mut bytes = [0u8; KDF_COST_FIELD_BYTES];
    bytes.copy_from_slice(&data[offset..offset + KDF_COST_FIELD_BYTES]);
    u64::from(u32::from_be_bytes(bytes))
}

/// Cost parameters this image says its key was derived with; rejects anything
/// outside the accepted range, and a recorded salt equal to the carrier key's.
fn read_kdf_params(region: &[u8]) -> Result<KdfParams, JdvrifError> {
    if region.len() != KDF_METADATA_REGION_BYTES {
        return Err(JdvrifError::new(CORRUPT_FILE_ERROR.to_string()));
    }

    let opslimit = read_cost_field(region, KDF_OPSLIMIT_OFFSET);
    let memlimit = read_cost_field(region, KDF_MEMLIMIT_OFFSET);

    // Tampering with these fields needs no separate integrity check: they feed
    // key derivation, so any change produces a different key and the very first
    // secretstream frame fails to authenticate. The range check exists for a
    // different reason -- these drive an allocation and a work loop that run
    // before the KEY can be shown to be wrong, so a hostile image does not get
    // to name them freely.
    if opslimit < argon2id13::OPSLIMIT_MIN as u64
        || opslimit > KDF_OPSLIMIT_MAX_ACCEPTED
        || memlimit < argon2id13::MEMLIMIT_MIN as u64
        || memlimit > KDF_MEMLIMIT_MAX_ACCEPTED
    {
        return Err(JdvrifError::new(
            "File Extraction Error: Encrypted file declares unsupported key-derivation parameters."
                .to_string(),
        ));
    }

    // A local ceiling (JDVRIF_MAX_KDF_MEMORY_MIB) can refuse costs the format
    // accepts. Checked here, before the KEY prompt; accepted files are then
    // derived with exactly the recorded costs.
    crate::resource_limits::require_kdf_memory_within_local_limit(
        memlimit,
        "This image's key derivation",
    )
    .map_err(JdvrifError::from)?;

    // The carrier key is Argon2id over the same KEY with the fixed salt
    // CARRIER_V3_KDF_SALT. A recorded salt equal to it (with the default
    // costs) would make this file's stream key begin with the carrier key.
    // Conceal draws its salt at random, so only a crafted image names it.
    if region[KDF_SALT_OFFSET..KDF_SALT_OFFSET + CARRIER_V3_KDF_SALT.len()] == CARRIER_V3_KDF_SALT {
        return Err(JdvrifError::new(
            "File Extraction Error: Encrypted file declares a reserved key-derivation salt."
                .to_string(),
        ));
    }

    Ok(KdfParams {
        opslimit: opslimit as usize,
        memlimit: memlimit as usize,
    })
}

/// The recorded costs of a region this version can decrypt. Resolved before any
/// KEY prompt or Argon2id run: an image we cannot or will not open is refused
/// outright.
fn require_supported_kdf_metadata(
    region: &[u8],
    unsupported_error: &str,
) -> Result<KdfParams, JdvrifError> {
    if region.len() != KDF_METADATA_REGION_BYTES {
        return Err(JdvrifError::new(CORRUPT_FILE_ERROR));
    }
    if !has_kdf_metadata_v5(region) {
        return Err(JdvrifError::new(unsupported_error));
    }
    read_kdf_params(region)
}

pub(super) fn require_supported_default(region: &[u8]) -> Result<KdfParams, JdvrifError> {
    require_supported_kdf_metadata(region, UNSUPPORTED_DECRYPT_ERROR)
}

pub(super) fn require_supported_carrier(region: &[u8]) -> Result<KdfParams, JdvrifError> {
    require_supported_kdf_metadata(region, UNSUPPORTED_CARRIER_ERROR)
}

/// `region` has passed one of the checks above, which returned `params`.
pub(super) fn derive_prepared_decrypt(
    region: &[u8],
    params: KdfParams,
    recovery_key: &RecoveryKey,
) -> Result<PreparedDecrypt, JdvrifError> {
    let salt = &region[KDF_SALT_OFFSET..KDF_SALT_OFFSET + argon2id13::SALTBYTES];
    let key_bytes =
        derive_key_from_recovery_key(recovery_key, salt, params).map_err(JdvrifError::from)?;
    let key = secretstream::Key::from_slice(&key_bytes[..]).ok_or_else(|| {
        JdvrifError::new("KDF Error: Unable to derive encryption key.".to_string())
    })?;
    let header = secretstream::Header::from_slice(
        &region[KDF_NONCE_OFFSET..KDF_NONCE_OFFSET + secretstream::HEADERBYTES],
    )
    .ok_or_else(|| JdvrifError::new(CORRUPT_FILE_ERROR.to_string()))?;
    Ok(PreparedDecrypt { key, header })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata_with_magic(magic: &[u8; 4]) -> Vec<u8> {
        let mut metadata = vec![0u8; KDF_METADATA_REGION_BYTES];
        metadata[KDF_MAGIC_OFFSET..KDF_MAGIC_OFFSET + 4].copy_from_slice(magic);
        metadata[KDF_ALG_OFFSET] = KDF_ALG_ARGON2ID13;
        metadata[KDF_SENTINEL_OFFSET] = KDF_SENTINEL;
        metadata[KDF_OPSLIMIT_OFFSET..KDF_OPSLIMIT_OFFSET + 4].copy_from_slice(&2u32.to_be_bytes());
        metadata[KDF_MEMLIMIT_OFFSET..KDF_MEMLIMIT_OFFSET + 4]
            .copy_from_slice(&(64u32 * 1024 * 1024).to_be_bytes());
        metadata
    }

    #[test]
    fn kdf5_is_recognised_and_records_costs() {
        let metadata = metadata_with_magic(b"KDF5");
        assert!(has_kdf_metadata_v5(&metadata));
        let params = read_kdf_params(&metadata).unwrap();
        assert!(params.opslimit == 2 && params.memlimit == 64 * 1024 * 1024);
    }

    #[test]
    fn carrier_key_salt_is_refused() {
        let mut metadata = metadata_with_magic(b"KDF5");
        metadata[KDF_SALT_OFFSET..KDF_SALT_OFFSET + 16].copy_from_slice(&CARRIER_V3_KDF_SALT);
        match read_kdf_params(&metadata) {
            Err(err) => assert!(
                format!("{err:?}").contains("reserved key-derivation salt"),
                "{err:?}"
            ),
            Ok(_) => panic!("the carrier key's salt was accepted"),
        }
        // One byte away from it is an ordinary salt.
        metadata[KDF_SALT_OFFSET + 15] ^= 1;
        assert!(read_kdf_params(&metadata).is_ok());
    }

    #[test]
    fn pre_v10_magics_are_unsupported() {
        for magic in [b"KDF2", b"KDF3", b"KDF4"] {
            assert!(!has_kdf_metadata_v5(&metadata_with_magic(magic)));
        }
    }
}
