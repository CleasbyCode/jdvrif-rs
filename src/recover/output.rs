use crate::common::{has_safe_embedded_filename, StagingFile};
use crate::output_file::commit_staging_file_no_replace;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

pub(super) fn safe_recovery_path(decrypted_filename: Vec<u8>) -> Result<PathBuf, String> {
    // The recovered filename is handled as raw bytes so non-UTF-8 names round-trip
    // byte-for-byte (matching the C++ tool). has_safe_embedded_filename still
    // rejects path separators, control characters and reserved names.
    if decrypted_filename.is_empty() {
        return Err("File Extraction Error: Recovered filename is unsafe.".to_string());
    }

    let parsed = PathBuf::from(OsString::from_vec(decrypted_filename));
    let Some(filename) = parsed.file_name() else {
        return Err("File Extraction Error: Recovered filename is unsafe.".to_string());
    };

    if parsed.has_root()
        || parsed
            .parent()
            .is_some_and(|parent| !parent.as_os_str().is_empty())
        || parsed != *filename
        || !has_safe_embedded_filename(&parsed)
    {
        return Err("File Extraction Error: Recovered filename is unsafe.".to_string());
    }

    Ok(PathBuf::from(filename))
}

fn recovery_candidate(base_path: &Path, attempt: usize) -> PathBuf {
    if attempt == 0 {
        return base_path.to_path_buf();
    }

    let mut stem = base_path
        .file_stem()
        .map(|part| part.as_bytes().to_vec())
        .unwrap_or_default();
    if stem.is_empty() {
        stem = b"recovered".to_vec();
    }
    let ext = base_path.extension().map(|part| {
        let mut e = Vec::with_capacity(1 + part.len());
        e.push(b'.');
        e.extend_from_slice(part.as_bytes());
        e
    });

    let number = attempt.to_string();
    let mut tail = ext.unwrap_or_default();

    // A recovered name may be up to 255 bytes (its length field is one byte),
    // which is also Linux's NAME_MAX, so "_N" can push it past what the
    // filesystem accepts. Cut the stem back to fit, never inside a UTF-8
    // character. An extension too long to leave the stem a byte is treated as
    // part of the stem. Mirrors makeRecoveryCandidate() in C++.
    const NAME_MAX_BYTES: usize = 255;
    let suffix_bytes = 1 + number.len();
    if suffix_bytes + tail.len() >= NAME_MAX_BYTES {
        stem.append(&mut tail);
    }
    let stem_budget = NAME_MAX_BYTES - suffix_bytes - tail.len();
    if stem.len() > stem_budget {
        let mut cut = stem_budget;
        while cut > 0 && stem[cut] & 0xC0 == 0x80 {
            cut -= 1;
        }
        stem.truncate(cut);
    }

    let mut next_name = Vec::with_capacity(stem.len() + suffix_bytes + tail.len());
    next_name.extend_from_slice(&stem);
    next_name.push(b'_');
    next_name.extend_from_slice(number.as_bytes());
    next_name.extend_from_slice(&tail);
    PathBuf::from(OsStr::from_bytes(&next_name))
}

pub(super) fn commit_recovered_output(
    staged: &StagingFile,
    base_output_path: &Path,
) -> Result<PathBuf, String> {
    const ERR: &str = "Write Error: Failed to commit recovered file";
    for attempt in 0..=10000usize {
        let candidate = recovery_candidate(base_output_path, attempt);
        if commit_staging_file_no_replace(staged, &candidate, ERR)? {
            return Ok(candidate);
        }
    }
    Err("Write Error: Unable to create a unique output filename.".to_string())
}

pub(super) fn print_recovery_complete() {
    println!("\nComplete! Please check your file.\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    // safe_recovery_path writes relative to CWD; serialize tests that chdir.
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
        ];
        for (base, ext) in cases {
            assert!(base.len() <= 255);
            for attempt in [1usize, 2, 10000] {
                let candidate = recovery_candidate(Path::new(&base), attempt);
                let name = candidate.as_os_str().as_bytes();
                assert!(
                    name.len() <= 255,
                    "{} bytes for attempt {attempt}",
                    name.len()
                );
                let text = std::str::from_utf8(name).expect("cut inside a UTF-8 character");
                let expected_end = format!("_{attempt}{}", ext.unwrap_or(""));
                assert!(text.ends_with(&expected_end), "{text}");
            }
        }
    }

    #[test]
    fn safe_recovery_path_rejects_reserved_and_separators() {
        assert!(safe_recovery_path(b".".to_vec()).is_err());
        assert!(safe_recovery_path(b"..".to_vec()).is_err());
        assert!(safe_recovery_path(b"-evil".to_vec()).is_err());
        assert!(safe_recovery_path(b".hidden".to_vec()).is_err());
        assert!(safe_recovery_path(b"a/b".to_vec()).is_err());
        assert!(safe_recovery_path(b"a\\b".to_vec()).is_err());
        assert!(safe_recovery_path(Vec::new()).is_err());
    }

    #[test]
    fn safe_recovery_path_disambiguates_collisions() {
        with_temp_cwd(|| {
            fs::write("payload.bin", b"one").expect("write");
            let path = safe_recovery_path(b"payload.bin".to_vec()).expect("unique");
            assert_eq!(path.file_name().unwrap().to_string_lossy(), "payload.bin");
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
            let output = commit_recovered_output(&staged, Path::new("out.bin"))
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
            let output = commit_recovered_output(&staged, Path::new("out.bin"))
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
