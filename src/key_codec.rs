//! Recovery KEY text codec (mirror of the C++ key_codec.{h,cpp}).
//!
//! A jdvrif v10 KEY is 16 random bytes, shown as 22 Base58 body digits and a
//! 2-digit check pair in six dash-separated groups of four (D2). Nothing here
//! allocates: every temporary lives on the stack and is wiped before return.

use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

pub const RECOVERY_KEY_BYTES: usize = 16;
pub const RECOVERY_KEY_TEXT_CHARS: usize = 24;
pub const RECOVERY_KEY_DISPLAY_CHARS: usize = 29;

const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BODY_CHARS: usize = 22;
const CHECK_MODULUS: u32 = 58 * 58;
// Part of the KEY format: every KEY's check pair is hashed under this label,
// so it keeps its original wording ("pin") byte-for-byte.
const CHECK_DOMAIN: &[u8; 19] = b"jdvrif pin check v1";

/// A recovery KEY (mirror of the C++ `RecoveryKey`). Not `Clone`
/// or `Copy`, and wiped on drop, so no stray copy outlives its holder.
/// The 128-bit KEY: KDF5 envelopes, RQSTEG3 and JXSTEG4.
pub struct RecoveryKey(pub [u8; RECOVERY_KEY_BYTES]);

impl RecoveryKey {
    /// A copy to share with a key derivation running on another thread. Filled
    /// in place on the heap, and wiped with its last holder.
    pub fn to_shared(&self) -> Arc<RecoveryKey> {
        let mut shared = Arc::new(RecoveryKey([0u8; RECOVERY_KEY_BYTES]));
        if let Some(key) = Arc::get_mut(&mut shared) {
            crate::crypto::lock_secret_slice(&key.0);
            key.0.copy_from_slice(&self.0);
        }
        shared
    }
}

impl Zeroize for RecoveryKey {
    fn zeroize(&mut self) {
        let RecoveryKey(secret) = self;
        secret.zeroize();
    }
}

impl Drop for RecoveryKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeyParseError {
    Malformed,
    Checksum,
}

pub fn is_key_separator(c: u8) -> bool {
    c == b' ' || c == b'\t' || c == b'-'
}

// The KEY's characters and digits are the secret, so the two alphabet
// mappings below compare against every entry and select with masks: no
// branch, early exit or table index depends on them. black_box keeps the
// compiler from turning a mask back into a branch or a lookup. (Dividing by
// the constant 58 compiles to a multiply and shift, also constant time.)
// Mirrors key_codec.cpp.

/// All ones when `a == b`, zero otherwise; both below 2^31.
fn equal_mask(a: u32, b: u32) -> u32 {
    std::hint::black_box(0u32.wrapping_sub(((a ^ b).wrapping_sub(1)) >> 31))
}

/// The digit of `c`, or `u32::MAX` when it is not a Base58 character.
fn base58_digit_or_invalid(c: u8) -> u32 {
    let mut digit = 0u32;
    let mut found = 0u32;
    for (index, &a) in (0u32..).zip(ALPHABET.iter()) {
        let mask = equal_mask(u32::from(a), u32::from(c));
        digit |= index & mask;
        found |= mask;
    }
    digit | !found
}

/// The character for `digit` (0..57).
fn base58_char(digit: u32) -> u8 {
    let mut out = 0u32;
    for (index, &a) in (0u32..).zip(ALPHABET.iter()) {
        out |= u32::from(a) & equal_mask(index, digit);
    }
    out as u8
}

fn check_value(secret: &[u8; RECOVERY_KEY_BYTES]) -> u32 {
    let mut hash = Zeroizing::new([0u8; 32]);
    let mut msg = Zeroizing::new([0u8; CHECK_DOMAIN.len() + RECOVERY_KEY_BYTES]);
    msg[..CHECK_DOMAIN.len()].copy_from_slice(CHECK_DOMAIN);
    msg[CHECK_DOMAIN.len()..].copy_from_slice(secret);
    // Unkeyed BLAKE2b-256 (crypto_generichash, 32-byte output). Only fails on
    // an invalid output length, which this fixed length is not.
    alkali::hash::generic::hash_custom(&msg[..], None, &mut hash[..])
        .expect("BLAKE2b-256 with a fixed output length");
    u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]) % CHECK_MODULUS
}

/// D2 display form (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`), in a stack buffer that
/// is wiped when dropped. Never put it in a `String`.
pub fn encode_recovery_key_display(
    secret: &[u8; RECOVERY_KEY_BYTES],
) -> Zeroizing<[u8; RECOVERY_KEY_DISPLAY_CHARS]> {
    let mut out = Zeroizing::new([0u8; RECOVERY_KEY_DISPLAY_CHARS]);
    let mut chars = Zeroizing::new([0u8; RECOVERY_KEY_TEXT_CHARS]);
    let mut work = Zeroizing::new(*secret);
    crate::crypto::lock_secret_slice(&out[..]);
    crate::crypto::lock_secret_slice(&chars[..]);
    crate::crypto::lock_secret_slice(&work[..]);

    for i in (0..BODY_CHARS).rev() {
        let mut rem: u32 = 0;
        for b in work.iter_mut() {
            let cur = (rem << 8) | u32::from(*b);
            *b = (cur / 58) as u8;
            rem = cur % 58;
        }
        chars[i] = base58_char(rem);
    }
    let c = check_value(secret);
    chars[BODY_CHARS] = base58_char(c / 58);
    chars[BODY_CHARS + 1] = base58_char(c % 58);

    let mut o = 0;
    for i in 0..RECOVERY_KEY_TEXT_CHARS {
        if i != 0 && i % 4 == 0 {
            out[o] = b'-';
            o += 1;
        }
        out[o] = chars[i];
        o += 1;
    }
    out
}

/// Skips separators anywhere in `text`, then accepts a 24-character Base58 KEY
/// with a valid check pair. Never allocates; temporaries are wiped.
pub fn parse_recovery_key_text(text: &[u8]) -> Result<RecoveryKey, KeyParseError> {
    let mut sig = Zeroizing::new([0u8; RECOVERY_KEY_TEXT_CHARS]);
    crate::crypto::lock_secret_slice(&sig[..]);
    let mut n = 0usize;
    for &c in text {
        if is_key_separator(c) {
            continue;
        }
        if n == sig.len() {
            return Err(KeyParseError::Malformed);
        }
        sig[n] = c;
        n += 1;
    }

    if n != RECOVERY_KEY_TEXT_CHARS {
        return Err(KeyParseError::Malformed);
    }

    let mut digits = Zeroizing::new([0u32; RECOVERY_KEY_TEXT_CHARS]);
    // Every character is decoded before the verdict, so where a stray
    // character sits does not show in the timing either.
    let mut invalid = 0u32;
    for i in 0..n {
        digits[i] = base58_digit_or_invalid(sig[i]);
        invalid |= digits[i] >> 31;
    }
    if invalid != 0 {
        return Err(KeyParseError::Malformed);
    }

    let mut secret = Zeroizing::new([0u8; RECOVERY_KEY_BYTES]);
    crate::crypto::lock_secret_slice(&secret[..]);
    for &digit in &digits[..BODY_CHARS] {
        let mut carry = digit;
        for b in secret.iter_mut().rev() {
            let cur = u32::from(*b) * 58 + carry;
            *b = (cur & 0xff) as u8;
            carry = cur >> 8;
        }
        if carry != 0 {
            return Err(KeyParseError::Malformed);
        }
    }

    if secret.iter().all(|&b| b == 0) {
        return Err(KeyParseError::Malformed);
    }

    let expected_check = digits[BODY_CHARS] * 58 + digits[BODY_CHARS + 1];
    if check_value(&secret) != expected_check {
        return Err(KeyParseError::Checksum);
    }

    let key = RecoveryKey(*secret);
    crate::crypto::lock_secret_slice(&key.0);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex16(s: &str) -> [u8; 16] {
        let mut out = [0u8; 16];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    const VECTORS: [(&str, &str); 6] = [
        (
            "00000000000000000000000000000001",
            "1111-1111-1111-1111-1111-126X",
        ),
        (
            "000102030405060708090a0b0c0d0e0f",
            "112d-rXXU-ifSr-RnXL-GbXg-8Egs",
        ),
        (
            "ffffffffffffffffffffffffffffffff",
            "YcVf-xkQb-6JRz-qk5k-F2tN-LvUM",
        ),
        (
            "8f3a1c5e9b2d4f60718293a4b5c6d7e8",
            "Jgoe-TsV4-hWLD-SMP9-PJt7-nPTd",
        ),
        // Check-value boundaries: 0 ("11") and 3363 ("zz").
        (
            "000000000000000000000000000003d3",
            "1111-1111-1111-1111-1111-Ht11",
        ),
        (
            "00000000000000000000000000000abf",
            "1111-1111-1111-1111-1111-pSzz",
        ),
    ];

    #[test]
    fn alphabet_mappings_match_the_alphabet() {
        for c in 0..=255u8 {
            let expected = ALPHABET
                .iter()
                .position(|&a| a == c)
                .map_or(u32::MAX, |p| p as u32);
            assert_eq!(base58_digit_or_invalid(c), expected, "byte {c}");
        }
        for (digit, &a) in (0u32..).zip(ALPHABET.iter()) {
            assert_eq!(base58_char(digit), a);
        }
    }

    #[test]
    fn encodes_vectors() {
        for (hex, text) in VECTORS {
            let display = encode_recovery_key_display(&hex16(hex));
            assert_eq!(&display[..], text.as_bytes(), "secret {hex}");
        }
    }

    #[test]
    fn parses_vectors_with_and_without_separators() {
        for (hex, text) in VECTORS {
            let expected = hex16(hex);
            let undashed = text.replace('-', "");
            let spaced = text.replace('-', " ");
            for form in [text.to_string(), undashed, spaced, format!("\t{text} ")] {
                match parse_recovery_key_text(form.as_bytes()) {
                    Ok(RecoveryKey(secret)) => assert_eq!(secret, expected, "{form}"),
                    _ => panic!("{form} did not parse as a 128-bit KEY"),
                }
            }
        }
    }

    #[test]
    fn rejects_vectors() {
        use KeyParseError::{Checksum, Malformed};
        for (text, expected) in [
            ("112d-rXXU-ifSr-RnXL-GbXg-8Egt", Checksum),
            ("112D-rXXU-ifSr-RnXL-GbXg-8Egs", Checksum),
            ("112d-rXXU-ifSr-RnXL-GbXh-8Egs", Checksum),
            ("YcVf-xkQb-6JRz-qk5k-F2tN-LwUM", Malformed),
            ("1111-1111-1111-1111-1111-11xx", Malformed),
            ("1111-1111-1111-1111-1111-1111", Malformed),
            ("112d-rXXU-ifSr-RnXL-GbXg-8Eg0", Malformed),
            ("112d-rXXU-ifSr-RnXL-GbXg-8Eg", Malformed),
            ("zzzz-zzzz-zzzz-zzzz-zzzz-zzzz", Malformed),
            ("112d-rXXU-ifSr-RnXL-GbXg-8Egs1", Malformed),
            ("", Malformed),
            ("---", Malformed),
            ("0", Malformed),
            ("0123", Malformed),
            ("1234", Malformed),
            ("15753985819510608748", Malformed),
            ("18446744073709551615", Malformed),
            ("18446744073709551616", Malformed),
            ("12O4", Malformed),
            ("***1234***", Malformed),
        ] {
            match parse_recovery_key_text(text.as_bytes()) {
                Err(e) => assert!(e == expected, "{text}: wrong error kind"),
                Ok(_) => panic!("{text} was accepted"),
            }
        }
    }

    #[test]
    fn recovery_key_zeroize_wipes_secret() {
        let mut key = RecoveryKey([0xAB; 16]);
        key.zeroize();
        assert!(matches!(key, RecoveryKey(s) if s == [0u8; 16]));
    }
}
