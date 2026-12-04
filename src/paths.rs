use std::path::{Path, PathBuf};

use crate::crypto::randombytes_into;

fn random_path_token(token_hex_chars: usize) -> Result<String, String> {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

    let byte_count = token_hex_chars.div_ceil(2);
    let mut random_bytes = vec![0u8; byte_count];
    randombytes_into(&mut random_bytes)
        .map_err(|_| "CSPRNG Error: Failed to generate random path token.".to_string())?;

    let mut token = String::with_capacity(token_hex_chars);
    for value in random_bytes {
        token.push(HEX_DIGITS[(value >> 4) as usize] as char);
        if token.len() == token_hex_chars {
            break;
        }
        token.push(HEX_DIGITS[(value & 0x0F) as usize] as char);
        if token.len() == token_hex_chars {
            break;
        }
    }

    Ok(token)
}

pub(crate) fn random_candidate_path_with_token_len(
    parent_dir: &Path,
    prefix: &str,
    suffix: &str,
    token_hex_chars: usize,
) -> Result<PathBuf, String> {
    let token = random_path_token(token_hex_chars)?;
    let filename = format!("{prefix}{token}{suffix}");
    Ok(if parent_dir.as_os_str().is_empty() {
        PathBuf::from(filename)
    } else {
        parent_dir.join(filename)
    })
}

pub(crate) fn random_candidate_path(
    parent_dir: &Path,
    prefix: &str,
    suffix: &str,
) -> Result<PathBuf, String> {
    random_candidate_path_with_token_len(parent_dir, prefix, suffix, 16)
}
