//! Optional local resource ceilings for unattended / batch use.
//!
//! Mirrors `resource_limits.h` in the C++ tree, including exact diagnostic text.
//! Two environment variables lower the built-in format limits for this process:
//!
//! - `JDVRIF_MAX_KDF_MEMORY_MIB`: Argon2id memory ceiling, in MiB, for every
//!   key derivation this run performs (recorded stream key costs on recovery,
//!   the pinned 64 MiB carrier key, and the costs conceal records).
//! - `JDVRIF_MAX_RECOVERED_BYTES`: recovered-output ceiling, in bytes, applied
//!   to the running output total of raw and compressed payloads alike.

use crate::constants::STREAM_INFLATE_MAX_OUTPUT;
use std::env;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

pub(crate) const KDF_MEMORY_SETTING: &str = "JDVRIF_MAX_KDF_MEMORY_MIB";
pub(crate) const RECOVERED_BYTES_SETTING: &str = "JDVRIF_MAX_RECOVERED_BYTES";

pub(crate) const MIB: u64 = 1024 * 1024;

/// A positive decimal integer and nothing else; `None` otherwise (including
/// zero and values that do not fit in `u64`).
pub(crate) fn parse_positive_decimal(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let value = text.parse::<u64>().ok()?;
    (value != 0).then_some(value)
}

/// Unset or empty: `Ok(None)`. Malformed: `Err(...)`, naming the setting.
pub(crate) fn read_positive_setting_from(
    name: &str,
    raw: Option<&OsStr>,
    unit: &str,
) -> Result<Option<u64>, String> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let bytes = raw.as_bytes();
    if bytes.is_empty() {
        return Ok(None);
    }
    match parse_positive_decimal(bytes) {
        Some(value) => Ok(Some(value)),
        None => {
            let prefix = &bytes[..bytes.len().min(64)];
            let shown = String::from_utf8_lossy(prefix);
            let ellipsis = if bytes.len() > 64 { "..." } else { "" };
            Err(format!(
                "Setting Error: {name} must be a positive whole number of {unit} (got \"{shown}{ellipsis}\")."
            ))
        }
    }
}

/// Local Argon2id memory ceiling in bytes, if one is set.
pub(crate) fn kdf_memory_ceiling_bytes_from(raw: Option<&OsStr>) -> Result<Option<u64>, String> {
    let Some(mib) = read_positive_setting_from(KDF_MEMORY_SETTING, raw, "MiB")? else {
        return Ok(None);
    };
    Ok(Some(if mib > u64::MAX / MIB {
        u64::MAX
    } else {
        mib * MIB
    }))
}

pub(crate) fn kdf_memory_ceiling_bytes() -> Result<Option<u64>, String> {
    let raw = env::var_os(KDF_MEMORY_SETTING);
    kdf_memory_ceiling_bytes_from(raw.as_deref())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RecoveredByteLimit {
    pub(crate) bytes: usize,
    /// True when `JDVRIF_MAX_RECOVERED_BYTES` lowered the format limit.
    pub(crate) local: bool,
}

impl Default for RecoveredByteLimit {
    fn default() -> Self {
        Self {
            bytes: STREAM_INFLATE_MAX_OUTPUT,
            local: false,
        }
    }
}

pub(crate) fn recovered_byte_limit_from(
    raw: Option<&OsStr>,
) -> Result<RecoveredByteLimit, String> {
    let Some(setting) = read_positive_setting_from(RECOVERED_BYTES_SETTING, raw, "bytes")? else {
        return Ok(RecoveredByteLimit::default());
    };
    if setting >= STREAM_INFLATE_MAX_OUTPUT as u64 {
        return Ok(RecoveredByteLimit::default());
    }
    Ok(RecoveredByteLimit {
        bytes: setting as usize,
        local: true,
    })
}

pub(crate) fn recovered_byte_limit() -> Result<RecoveredByteLimit, String> {
    let raw = env::var_os(RECOVERED_BYTES_SETTING);
    recovered_byte_limit_from(raw.as_deref())
}

pub(crate) fn recovered_byte_limit_error(limit: RecoveredByteLimit) -> String {
    if limit.local {
        format!(
            "Resource Limit Error: Recovered data exceeds the local limit of {} bytes set by {RECOVERED_BYTES_SETTING}. No output file was created.",
            limit.bytes
        )
    } else {
        "File Size Error: Recovered data exceeds the 3 GiB safety limit. No output file was created."
            .to_string()
    }
}

/// `"64 MiB"`, or the exact byte count when it is not a whole number of MiB.
pub(crate) fn describe_memory(bytes: u64) -> String {
    if bytes % MIB == 0 {
        format!("{} MiB", bytes / MIB)
    } else {
        format!("{bytes} bytes")
    }
}

pub(crate) fn require_kdf_memory_within_ceiling(
    memlimit: u64,
    ceiling: Option<u64>,
    what: &str,
) -> Result<(), String> {
    let Some(limit) = ceiling else {
        return Ok(());
    };
    if memlimit <= limit {
        return Ok(());
    }
    Err(format!(
        "Resource Limit Error: {what} needs {} of memory, above the local limit of {} set by {KDF_MEMORY_SETTING}.",
        describe_memory(memlimit),
        describe_memory(limit)
    ))
}

/// Returns an error when `memlimit` exceeds the local ceiling. `what` names the
/// derivation (e.g. `"This image's key derivation"`).
pub(crate) fn require_kdf_memory_within_local_limit(
    memlimit: u64,
    what: &str,
) -> Result<(), String> {
    let ceiling = kdf_memory_ceiling_bytes()?;
    require_kdf_memory_within_ceiling(memlimit, ceiling, what)
}

pub(crate) fn require_carrier_kdf_within_local_limit() -> Result<(), String> {
    require_kdf_memory_within_local_limit(
        crate::crypto::CARRIER_KDF_MEMLIMIT as u64,
        "The Reddit / X-Twitter carrier key derivation",
    )
}

pub(crate) fn require_conceal_kdf_within_local_limit(carrier_mode: bool) -> Result<(), String> {
    require_kdf_memory_within_local_limit(
        crate::decrypt::KDF_PARAMS_CURRENT.memlimit as u64,
        "Key derivation",
    )?;
    if carrier_mode {
        require_carrier_kdf_within_local_limit()?;
    }
    Ok(())
}

/// Reads every setting once so a malformed value stops the run before any work.
pub(crate) fn validate_environment() -> Result<(), String> {
    let _ = kdf_memory_ceiling_bytes()?;
    let _ = recovered_byte_limit()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn parse_positive_decimal_accepts_positive_digits_only() {
        assert_eq!(parse_positive_decimal(b"1"), Some(1));
        assert_eq!(parse_positive_decimal(b"64"), Some(64));
        assert_eq!(parse_positive_decimal(b"05"), Some(5));
        assert_eq!(
            parse_positive_decimal(u64::MAX.to_string().as_bytes()),
            Some(u64::MAX)
        );
        for bad in [
            b"".as_slice(),
            b"0",
            b"000",
            b"-1",
            b"+1",
            b" 1",
            b"1 ",
            b"64M",
            b"1.0",
            b"18446744073709551616",
            b"\xff",
        ] {
            assert_eq!(parse_positive_decimal(bad), None, "input {bad:?}");
        }
    }

    #[test]
    fn read_positive_setting_handles_unset_empty_and_truncation() {
        assert_eq!(read_positive_setting_from("X", None, "MiB"), Ok(None));
        assert_eq!(
            read_positive_setting_from("X", Some(OsStr::new("")), "MiB"),
            Ok(None)
        );
        assert_eq!(
            read_positive_setting_from("X", Some(OsStr::new("128")), "MiB"),
            Ok(Some(128))
        );
        let long = "a".repeat(70);
        let err = read_positive_setting_from("X", Some(OsStr::new(&long)), "bytes").unwrap_err();
        assert_eq!(
            err,
            format!(
                "Setting Error: X must be a positive whole number of bytes (got \"{}...\").",
                "a".repeat(64)
            )
        );
        let exact64 = "b".repeat(64);
        let err = read_positive_setting_from("X", Some(OsStr::new(&exact64)), "bytes").unwrap_err();
        assert_eq!(
            err,
            format!(
                "Setting Error: X must be a positive whole number of bytes (got \"{exact64}\")."
            )
        );
    }

    #[test]
    fn kdf_ceiling_saturates_and_formats_messages() {
        assert_eq!(
            kdf_memory_ceiling_bytes_from(Some(OsStr::new("64"))),
            Ok(Some(64 * MIB))
        );
        assert_eq!(
            kdf_memory_ceiling_bytes_from(Some(OsStr::new(&u64::MAX.to_string()))),
            Ok(Some(u64::MAX))
        );
        assert_eq!(describe_memory(64 * MIB), "64 MiB");
        assert_eq!(describe_memory(64 * MIB + 1), format!("{} bytes", 64 * MIB + 1));

        assert_eq!(
            require_kdf_memory_within_ceiling(64 * MIB, None, "Key derivation"),
            Ok(())
        );
        assert_eq!(
            require_kdf_memory_within_ceiling(64 * MIB, Some(64 * MIB), "Key derivation"),
            Ok(())
        );
        let err = require_kdf_memory_within_ceiling(
            64 * MIB,
            Some(32 * MIB),
            "This image's key derivation",
        )
        .unwrap_err();
        assert_eq!(
            err,
            "Resource Limit Error: This image's key derivation needs 64 MiB of memory, above the local limit of 32 MiB set by JDVRIF_MAX_KDF_MEMORY_MIB."
        );
    }

    #[test]
    fn recovered_byte_limit_clamps_to_format_cap() {
        assert_eq!(
            recovered_byte_limit_from(None),
            Ok(RecoveredByteLimit {
                bytes: STREAM_INFLATE_MAX_OUTPUT,
                local: false,
            })
        );
        let below = (STREAM_INFLATE_MAX_OUTPUT - 1).to_string();
        assert_eq!(
            recovered_byte_limit_from(Some(OsStr::new(&below))),
            Ok(RecoveredByteLimit {
                bytes: STREAM_INFLATE_MAX_OUTPUT - 1,
                local: true,
            })
        );
        let equal = STREAM_INFLATE_MAX_OUTPUT.to_string();
        assert_eq!(
            recovered_byte_limit_from(Some(OsStr::new(&equal))),
            Ok(RecoveredByteLimit {
                bytes: STREAM_INFLATE_MAX_OUTPUT,
                local: false,
            })
        );
        let above = (STREAM_INFLATE_MAX_OUTPUT as u64 + 1).to_string();
        assert_eq!(
            recovered_byte_limit_from(Some(OsStr::new(&above))),
            Ok(RecoveredByteLimit {
                bytes: STREAM_INFLATE_MAX_OUTPUT,
                local: false,
            })
        );
        assert_eq!(
            recovered_byte_limit_error(RecoveredByteLimit {
                bytes: 10,
                local: true,
            }),
            "Resource Limit Error: Recovered data exceeds the local limit of 10 bytes set by JDVRIF_MAX_RECOVERED_BYTES. No output file was created."
        );
        assert_eq!(
            recovered_byte_limit_error(RecoveredByteLimit::default()),
            "File Size Error: Recovered data exceeds the 3 GiB safety limit. No output file was created."
        );
    }
}
