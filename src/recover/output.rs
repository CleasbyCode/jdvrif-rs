use crate::common::{has_safe_embedded_filename, StagingFile};
use crate::output_file::commit_staging_file_no_replace;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub(super) fn validate_recovery_filename(decrypted_filename: &[u8]) -> Result<&[u8], String> {
    // Checked in place without copying out of the caller's Zeroizing buffer,
    // so an unsafe name is never copied. has_safe_embedded_filename rejects
    // path separators, control characters, malformed UTF-8, and reserved names.
    if decrypted_filename.is_empty() {
        return Err("File Extraction Error: Recovered filename is unsafe.".to_string());
    }

    let parsed = Path::new(OsStr::from_bytes(decrypted_filename));
    let Some(filename) = parsed.file_name() else {
        return Err("File Extraction Error: Recovered filename is unsafe.".to_string());
    };

    if parsed.has_root()
        || parsed
            .parent()
            .is_some_and(|parent| !parent.as_os_str().is_empty())
        || parsed.as_os_str() != filename
        || !has_safe_embedded_filename(parsed)
    {
        return Err("File Extraction Error: Recovered filename is unsafe.".to_string());
    }

    Ok(decrypted_filename)
}

fn recovery_candidate_bytes(base_name: &[u8], attempt: usize) -> Zeroizing<Vec<u8>> {
    if attempt == 0 {
        return Zeroizing::new(base_name.to_vec());
    }

    let dot = base_name.iter().rposition(|&b| b == b'.');
    let has_ext = matches!(dot, Some(pos) if pos != 0);
    let mut stem: &[u8] = if let Some(pos) = dot.filter(|_| has_ext) {
        &base_name[..pos]
    } else {
        base_name
    };
    if stem.is_empty() {
        stem = b"recovered";
    }
    let mut tail: &[u8] = if let Some(pos) = dot.filter(|_| has_ext) {
        &base_name[pos..]
    } else {
        &[]
    };

    let number = attempt.to_string();

    // A recovered name may be up to 255 bytes (its length field is one byte),
    // which is also Linux's NAME_MAX, so "_N" can push it past what the
    // filesystem accepts. Cut the stem back to fit, never inside a UTF-8
    // character. An extension too long to leave the stem its first character
    // is treated as part of the stem. Mirrors fillRecoveryCandidate() in C++.
    const NAME_MAX_BYTES: usize = 255;
    let utf8_lead_bytes = |bytes: &[u8]| -> usize {
        let Some(&lead) = bytes.first() else {
            return 1;
        };
        let len = if lead & 0x80 == 0 {
            1
        } else if lead & 0xE0 == 0xC0 {
            2
        } else if lead & 0xF0 == 0xE0 {
            3
        } else if lead & 0xF8 == 0xF0 {
            4
        } else {
            1
        };
        len.min(bytes.len())
    };
    let suffix_bytes = 1 + number.len();
    if suffix_bytes + tail.len() + utf8_lead_bytes(stem) > NAME_MAX_BYTES {
        if !base_name.is_empty() {
            stem = base_name;
        }
        tail = &[];
    }
    let stem_budget = NAME_MAX_BYTES - suffix_bytes - tail.len();
    if stem.len() > stem_budget {
        let mut cut = stem_budget;
        while cut > 0 && stem[cut] & 0xC0 == 0x80 {
            cut -= 1;
        }
        stem = &stem[..cut];
    }

    let mut next_name = Zeroizing::new(Vec::with_capacity(stem.len() + suffix_bytes + tail.len()));
    next_name.extend_from_slice(stem);
    next_name.push(b'_');
    next_name.extend_from_slice(number.as_bytes());
    next_name.extend_from_slice(tail);
    next_name
}

pub(super) fn commit_recovered_output(
    staged: &StagingFile,
    base_name: &[u8],
) -> Result<PathBuf, String> {
    const ERR: &str = "Write Error: Failed to commit recovered file";
    let validated = validate_recovery_filename(base_name)?;
    for attempt in 0..=10000usize {
        let candidate_bytes = recovery_candidate_bytes(validated, attempt);
        let candidate_path = Path::new(OsStr::from_bytes(&candidate_bytes));
        if commit_staging_file_no_replace(staged, candidate_path, ERR)? {
            return Ok(PathBuf::from(candidate_path));
        }
    }
    Err("Write Error: Unable to create a unique output filename.".to_string())
}

pub(super) fn report_recovery_complete(output_path: &Path, output_size: usize) -> Result<(), String> {
    let safe_path = crate::common::display_safe_path(output_path);
    let completion = format!(
        " \u{2713} {safe_path} ({}).\n\nComplete! Please check your file.\n\n",
        crate::conceal_helpers::format_size_precise(output_size)
    );
    if crate::conceal_helpers::try_write_stdout_cancellable(&completion).is_err() {
        crate::signal::check_cancellation()?;
        return Err(format!(
            "Output Error: Recovered file was saved as \"{safe_path}\", but failed to write standard output."
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    // commit_recovered_output writes relative to CWD; serialize tests that chdir.
    static CWD_LOCK: Mutex<()> = Mutex::new(());

    fn with_temp_cwd<F: FnOnce()>(f: F) {
        let _guard = CWD_LOCK.lock().expect("cwd lock");
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "jdvrif_recover_out_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).expect("mkdir");
        let prev = std::env::current_dir().expect("cwd");
        std::env::set_current_dir(&dir).expect("chdir");
        f();
        let _ = std::env::set_current_dir(prev);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn numbered_candidates_fit_name_max() {
        let mut accented = String::new();
        while accented.len() + 2 + 4 <= 255 {
            accented.push('\u{e9}');
        }
        let cases = [
            ("a".repeat(251) + ".txt", Some(".txt")),
            (accented + ".txt", Some(".txt")),
            ("b".repeat(255), None),
            ("c.".to_string() + &"e".repeat(253), None),
            ("\u{e9}.".to_string() + &"e".repeat(251), None),
            ("\u{1f512}.".to_string() + &"e".repeat(249), None),
        ];
        for (base, ext) in cases {
            assert!(base.len() <= 255);
            for attempt in [1usize, 2, 10000] {
                let candidate = recovery_candidate_bytes(base.as_bytes(), attempt);
                let name = candidate.as_slice();
                assert!(
                    name.len() <= 255,
                    "{} bytes for attempt {attempt}",
                    name.len()
                );
                assert!(!name.is_empty() && name[0] != b'_', "stem erased for {base}");
                let text = std::str::from_utf8(name).expect("cut inside a UTF-8 character");
                let expected_end = format!("_{attempt}{}", ext.unwrap_or(""));
                assert!(text.ends_with(&expected_end), "{text}");
            }
        }
    }

    #[test]
    fn validate_recovery_filename_rejects_reserved_and_separators() {
        assert!(validate_recovery_filename(b".").is_err());
        assert!(validate_recovery_filename(b"..").is_err());
        assert!(validate_recovery_filename(b"-evil").is_err());
        assert!(validate_recovery_filename(b".hidden").is_err());
        assert!(validate_recovery_filename(b"a/b").is_err());
        assert!(validate_recovery_filename(b"a\\b").is_err());
        assert!(validate_recovery_filename(b"").is_err());
    }

    #[test]
    fn validate_recovery_filename_accepts_existing_name_for_commit_disambiguation() {
        with_temp_cwd(|| {
            fs::write("payload.bin", b"one").expect("write");
            let name = validate_recovery_filename(b"payload.bin").expect("valid");
            assert_eq!(name, b"payload.bin");
        });
    }

    fn staged_with(bytes: &[u8]) -> StagingFile {
        use std::io::Write;
        let staged = StagingFile::new(Path::new(""), "test").expect("staging file");
        let mut writer =
            crate::common::open_binary_output_for_staging_or_throw(staged.path()).expect("open");
        writer.write_all(bytes).expect("write");
        writer.sync_all().expect("sync");
        staged
    }

    #[test]
    fn commit_recovered_output_refuses_existing_dest() {
        with_temp_cwd(|| {
            let staged = staged_with(b"data");
            fs::write("out.bin", b"old").expect("dest");
            let output = commit_recovered_output(&staged, b"out.bin")
                .expect("collision should be disambiguated");
            assert_eq!(output, Path::new("out_1.bin"));
            assert_eq!(fs::read("out.bin").unwrap(), b"old");
            assert_eq!(fs::read("out_1.bin").unwrap(), b"data");
        });
    }

    #[test]
    fn commit_recovered_output_treats_dangling_symlink_as_collision() {
        use std::os::unix::fs::symlink;

        with_temp_cwd(|| {
            let staged = staged_with(b"data");
            symlink("missing-target", "out.bin").expect("symlink");
            let output = commit_recovered_output(&staged, b"out.bin")
                .expect("dangling symlink should be skipped");
            assert_eq!(output, Path::new("out_1.bin"));
            assert_eq!(
                fs::read_link("out.bin").unwrap(),
                Path::new("missing-target")
            );
            assert_eq!(fs::read("out_1.bin").unwrap(), b"data");
        });
    }
}
