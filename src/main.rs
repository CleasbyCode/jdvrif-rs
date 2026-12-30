// Fail fast on non-Linux or non-64-bit toolchains.
#[cfg(not(target_os = "linux"))]
compile_error!("jdvrif-rs is Linux-only: requires sendfile(2), termios, TurboJPEG, and Unix paths");
#[cfg(not(target_pointer_width = "64"))]
compile_error!("jdvrif-rs supports 64-bit targets only.");

use std::env;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

mod background_keys;
mod background_task;
mod cipher_source;
mod cli;
mod common;
mod conceal;
mod conceal_helpers;
mod conceal_segments;
mod constants;
mod crypto;
mod decrypt;
mod extract;
mod icc_profile;
mod jpeg_markers;
mod jpeg_preprocess;
mod key_codec;
mod output_file;
mod paths;
mod recover;
mod reddit;
mod resource_limits;
mod runtime;
mod signal;
mod twitter;
mod wipe_alloc;

// Zero every heap block on release: flate2/miniz keep plaintext in state they
// allocate and free themselves. Test builds install their own inspecting
// allocator instead (decrypt/stream.rs), so this is binary-only.
#[cfg(not(test))]
#[global_allocator]
static GLOBAL_ALLOCATOR: wipe_alloc::WipeOnFree<std::alloc::System> =
    wipe_alloc::WipeOnFree(std::alloc::System);

use crate::cli::{parse_args, ParsedCommand};
use crate::conceal::{run_capacity_check, run_native_conceal};
use crate::constants::INFO_TEXT;
use crate::recover::run_native_recover;
fn write_stderr_message(message: &str) {
    use std::io::Write;
    let safe = crate::common::terminal_safe_message(message);
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "\n{safe}\n");
}

fn flush_stdout_before_exit() -> ExitCode {
    use std::io::Write;
    match std::io::stdout().lock().flush() {
        Ok(()) => ExitCode::from(0),
        Err(_) => report_failure("Output Error: Failed to write standard output."),
    }
}

fn run() -> ExitCode {
    let raw_args: Vec<OsString> = env::args_os().skip(1).collect();
    let parsed = match parse_args(&raw_args) {
        Ok(cmd) => cmd,
        Err(usage) => {
            write_stderr_message(&usage.to_string());
            return ExitCode::from(1);
        }
    };

    match parsed {
        ParsedCommand::Info => {
            use std::io::Write;
            let text = INFO_TEXT;
            let write_ok = {
                let mut stdout = std::io::stdout().lock();
                stdout
                    .write_all(text.as_bytes())
                    .and_then(|()| stdout.flush())
            };
            match write_ok {
                Ok(()) => ExitCode::from(0),
                Err(_) => report_failure("Output Error: Failed to write standard output."),
            }
        }
        ParsedCommand::Conceal {
            option,
            image,
            secret,
        } => {
            let image_path = PathBuf::from(image);
            let secret_path = PathBuf::from(secret);
            match run_native_conceal(&option, &image_path, &secret_path) {
                Ok(()) => flush_stdout_before_exit(),
                Err(err) => report_failure(&err.to_string()),
            }
        }
        ParsedCommand::Recover { image } => {
            let image_path = PathBuf::from(image);
            match run_native_recover(&image_path) {
                Ok(()) => flush_stdout_before_exit(),
                Err(err) => report_failure(&err.to_string()),
            }
        }
        ParsedCommand::Capsize { option, image } => {
            let image_path = PathBuf::from(image);
            match run_capacity_check(&option, &image_path) {
                Ok(()) => flush_stdout_before_exit(),
                Err(err) => report_failure(&err.to_string()),
            }
        }
    }
}

/// Reports a failed command. A cancelled one ends by its signal instead,
/// writing nothing more, as the C++ build does: with `stty tostop`, a message
/// from a background job would stop it on SIGTTOU with the signal spent.
fn report_failure(message: &str) -> ExitCode {
    if let Some(signal_number) = crate::signal::pending_signal() {
        crate::signal::reraise_after_cleanup(signal_number);
    }
    write_stderr_message(message);
    ExitCode::from(1)
}

fn main() -> ExitCode {
    let strict_hardening = match crate::signal::strict_hardening_requested() {
        Ok(strict) => strict,
        Err(err) => {
            let _ = crate::signal::disable_core_dumps(false);
            write_stderr_message(&err);
            return ExitCode::from(1);
        }
    };
    if !crate::signal::disable_core_dumps(strict_hardening) && strict_hardening {
        return ExitCode::from(1);
    }
    crate::crypto::install_secret_memory_lock_reporting(strict_hardening);
    if let Err(err) = crate::signal::install_process_signal_handlers() {
        write_stderr_message(&err);
        return ExitCode::from(1);
    }
    if let Err(err) = crate::resource_limits::validate_environment() {
        return report_failure(&err);
    }

    let exit_code = run();
    if let Some(signal_number) = crate::signal::pending_signal() {
        crate::signal::reraise_after_cleanup(signal_number);
    }
    exit_code
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A failure while a cancellation is pending ends by the signal and
    /// writes no message: under `stty tostop` that write would stop a
    /// background job with the signal already spent.
    #[test]
    fn cancelled_failure_reraises_without_a_message() {
        // SAFETY: the child installs handlers, raises, and reports through a
        // pipe; the parent reaps it.
        unsafe {
            let mut fds = [0; 2];
            assert_eq!(libc::pipe(fds.as_mut_ptr()), 0);
            let child = libc::fork();
            if child == 0 {
                libc::dup2(fds[1], libc::STDERR_FILENO);
                if crate::signal::install_process_signal_handlers().is_err() {
                    libc::_exit(2);
                }
                libc::raise(libc::SIGTERM);
                let _ = report_failure("Read Error: interrupted.");
                libc::_exit(0);
            }
            libc::close(fds[1]);
            let mut status = 0;
            assert_eq!(libc::waitpid(child, &mut status, 0), child);
            let mut byte = 0u8;
            let read = libc::read(fds[0], (&mut byte as *mut u8).cast(), 1);
            libc::close(fds[0]);
            assert!(
                libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGTERM,
                "status {status:#x}"
            );
            assert_eq!(read, 0, "a message was written");
        }
    }
    use crate::cipher_source::MemoryCipherSource;
    use crate::common::StagingFile;
    use crate::constants::{
        stream_mode_byte, KDF_ALG_ARGON2ID13, KDF_ALG_OFFSET, KDF_COST_FIELD_BYTES,
        KDF_MAGIC_OFFSET, KDF_MEMLIMIT_OFFSET, KDF_METADATA_MAGIC_V5,
        KDF_METADATA_REGION_BYTES, KDF_NONCE_OFFSET,
        KDF_OPSLIMIT_OFFSET, KDF_SALT_OFFSET, KDF_SENTINEL, KDF_SENTINEL_OFFSET, STREAM_CHUNK_SIZE,
    };
    use crate::crypto::{argon2id13, randombytes_into, secretstream};
    use crate::decrypt::{
        decrypt_from_cipher_with_key, derive_key_from_recovery_key,
        KDF_PARAMS_CURRENT,
    };
    use crate::runtime::{DecryptStatus, JdvrifError};
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::cmp;
    use std::fs;
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    // These tests write their ciphertext to a file; recovery now reads it
    // where it sits, so load it into the in-memory source the carriers use.
    fn decrypt_from_cipher_stage_with_key(
        metadata: &[u8],
        is_data_compressed: bool,
        cipher_path: &std::path::Path,
        stage: &crate::common::StagingFile,
        recovery_key: [u8; 16],
    ) -> Result<DecryptStatus, JdvrifError> {
        let mut cipher = MemoryCipherSource::new(fs::read(cipher_path).expect("read cipher"));
        decrypt_from_cipher_with_key(
            metadata,
            is_data_compressed,
            &mut cipher,
            stage,
            crate::key_codec::RecoveryKey(recovery_key),
        )
    }

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock drift")
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "jdvrif_rs_{}_{}_{}",
                prefix,
                std::process::id(),
                nanos
            ));
            fs::create_dir_all(&dir).expect("create temp dir");
            Self { path: dir }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn compress_bytes(input: &[u8]) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(input).expect("compress");
        encoder.finish().expect("finish compress")
    }

    fn build_metadata_and_ciphertext(
        recovery_key: [u8; 16],
        filename: &str,
        payload: &[u8],
        compress_payload: bool,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut metadata = vec![0u8; KDF_METADATA_REGION_BYTES];
        randombytes_into(&mut metadata).expect("random metadata");

        let mut salt = [0u8; argon2id13::SALTBYTES];
        for (i, b) in salt.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(5).wrapping_add(11);
        }

        let plain_payload = if compress_payload {
            compress_bytes(payload)
        } else {
            payload.to_vec()
        };

        let mut prefixed_plain = Vec::with_capacity(1 + filename.len() + plain_payload.len());
        prefixed_plain.push(u8::try_from(filename.len()).expect("filename len"));
        prefixed_plain.extend_from_slice(filename.as_bytes());
        prefixed_plain.extend_from_slice(&plain_payload);

        let key_bytes = derive_key_from_recovery_key(
            &crate::key_codec::RecoveryKey(recovery_key),
            &salt,
            KDF_PARAMS_CURRENT,
        )
        .expect("derive key");
        let key = secretstream::Key::from_slice(&key_bytes[..]).expect("key from slice");
        let (mut stream, header) = secretstream::Stream::init_push(&key).expect("init push");
        let mode_data = [stream_mode_byte(compress_payload)];
        let associated_data = Some(mode_data.as_slice());

        let mut ciphertext = Vec::new();
        let mut off = 0usize;
        while off < prefixed_plain.len() {
            let mlen = cmp::min(STREAM_CHUNK_SIZE, prefixed_plain.len() - off);
            let tag = if off + mlen == prefixed_plain.len() {
                secretstream::Tag::Final
            } else {
                secretstream::Tag::Message
            };
            let cipher = stream
                .push(&prefixed_plain[off..off + mlen], associated_data, tag)
                .expect("secretstream push");
            let frame_len = u32::try_from(cipher.len()).expect("frame len");
            ciphertext.extend_from_slice(&frame_len.to_be_bytes());
            ciphertext.extend_from_slice(&cipher);
            off += mlen;
        }
        metadata[KDF_MAGIC_OFFSET
            ..KDF_MAGIC_OFFSET + KDF_METADATA_MAGIC_V5.len()]
            .copy_from_slice(&KDF_METADATA_MAGIC_V5);
        metadata[KDF_ALG_OFFSET] = KDF_ALG_ARGON2ID13;
        metadata[KDF_SENTINEL_OFFSET] = KDF_SENTINEL;
        metadata[KDF_SALT_OFFSET
            ..KDF_SALT_OFFSET + salt.len()]
            .copy_from_slice(&salt);
        metadata[KDF_NONCE_OFFSET
            ..KDF_NONCE_OFFSET + header.0.len()]
            .copy_from_slice(&header.0);
        let ops = u32::try_from(KDF_PARAMS_CURRENT.opslimit).expect("opslimit fits");
        let mem = u32::try_from(KDF_PARAMS_CURRENT.memlimit).expect("memlimit fits");
        metadata[KDF_OPSLIMIT_OFFSET
            ..KDF_OPSLIMIT_OFFSET + KDF_COST_FIELD_BYTES]
            .copy_from_slice(&ops.to_be_bytes());
        metadata[KDF_MEMLIMIT_OFFSET
            ..KDF_MEMLIMIT_OFFSET + KDF_COST_FIELD_BYTES]
            .copy_from_slice(&mem.to_be_bytes());

        (metadata, ciphertext, payload.to_vec())
    }

    /// The decrypt writer targets an existing link-free staging inode (a
    /// `StagingFile` in the real recover path), so tests stage into one too
    /// rather than handing it a name that does not exist yet.
    fn stage_in(dir: &std::path::Path) -> StagingFile {
        StagingFile::new(dir, "test").expect("staging file")
    }

    fn assert_failed_key(status: DecryptStatus) {
        match status {
            DecryptStatus::FailedKey => {}
            DecryptStatus::Success { .. } => panic!("expected authentication failure"),
        }
    }

    fn test_key(first: u8) -> [u8; 16] {
        let mut key = [0u8; 16];
        for (i, b) in key.iter_mut().enumerate() {
            *b = first.wrapping_add(i as u8);
        }
        key
    }

    #[test]
    fn decrypt_compressed_roundtrip_extracts_filename() {
        crate::crypto::init().expect("sodium init");

        let recovery_key = test_key(0x11);
        let filename = "v5_payload.bin";
        let expected_payload = b"v5 compressed payload ".repeat(4096);
        let (metadata, ciphertext, expected_plain) =
            build_metadata_and_ciphertext(recovery_key, filename, &expected_payload, true);

        let temp = TempDirGuard::new("v5_compressed");
        let cipher_path = temp.path.join("cipher.bin");
        let stage = stage_in(&temp.path);
        let stage_path = stage.path().to_path_buf();
        fs::write(&cipher_path, &ciphertext).expect("write cipher");

        let status = decrypt_from_cipher_stage_with_key(
            &metadata,
            true,
            &cipher_path,
            &stage,
            recovery_key,
        )
        .expect("decrypt status");

        match status {
            DecryptStatus::Success {
                decrypted_filename,
                output_size,
                ..
            } => {
                assert_eq!(decrypted_filename.as_slice(), filename.as_bytes());
                assert_eq!(output_size, expected_plain.len());
            }
            DecryptStatus::FailedKey => panic!("unexpected KEY failure"),
        }

        let out = fs::read(&stage_path).expect("read output");
        assert_eq!(out, expected_plain);
    }

    #[test]
    fn decrypt_wrong_key_returns_failed_key() {
        crate::crypto::init().expect("sodium init");

        let recovery_key = test_key(0x22);
        let (metadata, ciphertext, _) = build_metadata_and_ciphertext(
            recovery_key,
            "wrong_key.bin",
            b"wrong key payload",
            false,
        );

        let temp = TempDirGuard::new("v5_wrong_key");
        let cipher_path = temp.path.join("cipher.bin");
        let stage = stage_in(&temp.path);
        fs::write(&cipher_path, &ciphertext).expect("write cipher");

        let mut wrong = recovery_key;
        wrong[15] ^= 1;
        let status = decrypt_from_cipher_stage_with_key(
            &metadata,
            false,
            &cipher_path,
            &stage,
            wrong,
        )
        .expect("decrypt status");

        assert_failed_key(status);
    }

    /// Images record their Argon2id costs. Out-of-range values drive an
    /// allocation and a work loop that both run before a wrong KEY can be
    /// detected, so they must be refused outright rather than handed to the KDF.
    #[test]
    fn out_of_range_kdf_costs_are_rejected() {
        crate::crypto::init().expect("sodium init");

        let recovery_key = test_key(0x33);
        let (metadata, ciphertext, _) = build_metadata_and_ciphertext(
            recovery_key,
            "costs.bin",
            b"cost bounds payload",
            true,
        );

        let cases: [(usize, u32); 4] = [
            (KDF_OPSLIMIT_OFFSET, 0),
            (KDF_OPSLIMIT_OFFSET, u32::MAX),
            (KDF_MEMLIMIT_OFFSET, 0),
            (KDF_MEMLIMIT_OFFSET, u32::MAX),
        ];

        for (field_offset, value) in cases {
            let mut patched = metadata.clone();
            patched[field_offset..field_offset + KDF_COST_FIELD_BYTES].copy_from_slice(&value.to_be_bytes());

            let temp = TempDirGuard::new("v5_costs");
            let cipher_path = temp.path.join("cipher.bin");
            let stage = stage_in(&temp.path);
            fs::write(&cipher_path, &ciphertext).expect("write cipher");

            // Matched rather than `expect_err`: that would need `Debug` on
            // DecryptStatus, which carries the decrypted filename.
            match decrypt_from_cipher_stage_with_key(
                &patched,
                true,
                &cipher_path,
                &stage,
                recovery_key,
            ) {
                Err(err) => assert!(
                    format!("{err:?}").contains("unsupported key-derivation parameters"),
                    "unexpected error for {field_offset:#x}={value}: {err:?}"
                ),
                Ok(_) => {
                    panic!("out-of-range KDF costs were accepted for {field_offset:#x}={value}")
                }
            }
        }
    }

    #[test]
    fn mode_tamper_fails_authentication_and_downgrade_is_unsupported() {
        crate::crypto::init().expect("sodium init");

        let recovery_key = test_key(0x44);
        let (metadata, ciphertext, _) = build_metadata_and_ciphertext(
            recovery_key,
            "mode_bound.bin",
            b"authenticated compression semantics",
            true,
        );

        let temp = TempDirGuard::new("v5_tamper");
        let cipher_path = temp.path.join("cipher.bin");
        fs::write(&cipher_path, &ciphertext).expect("write cipher");

        let mode_tamper_status = decrypt_from_cipher_stage_with_key(
            &metadata,
            false,
            &cipher_path,
            &stage_in(&temp.path),
            recovery_key,
        )
        .expect("mode tamper status");
        assert_failed_key(mode_tamper_status);

        // Relabelling the image as any pre-v10 format is refused outright.
        for magic in [b"KDF1", b"KDF2", b"KDF3", b"KDF4"] {
            let mut downgraded = metadata.clone();
            downgraded[KDF_MAGIC_OFFSET
                ..KDF_MAGIC_OFFSET + 4]
                .copy_from_slice(magic);
            let err = match decrypt_from_cipher_stage_with_key(
                &downgraded,
                true,
                &cipher_path,
                &stage_in(&temp.path),
                recovery_key,
            ) {
                Ok(_) => panic!("pre-v10 metadata should be rejected"),
                Err(e) => e,
            };
            assert_eq!(
                err.to_string(),
                "File Decryption Error: Unsupported encrypted file format. Images made before jdvrif v10 need the legacy jdvrif release."
            );
        }
    }

    #[test]
    fn trailing_bytes_after_final_frame_fail_authentication() {
        crate::crypto::init().expect("sodium init");

        let recovery_key = test_key(0x55);
        let extra_frame = [
            0u8, 0, 0, 17, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
            0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
        ];
        for compress in [false, true] {
            let (metadata, ciphertext, _) = build_metadata_and_ciphertext(
                recovery_key,
                "trailing.bin",
                b"payload before trailing garbage",
                compress,
            );
            let temp = TempDirGuard::new("v5_trailing");
            for (tag, extra) in [("one_byte", &[0u8][..]), ("extra_frame", &extra_frame[..])] {
                let mut mutated = ciphertext.clone();
                mutated.extend_from_slice(extra);
                let cipher_path = temp.path.join(format!("cipher_{compress}_{tag}.bin"));
                fs::write(&cipher_path, &mutated).expect("write mutated cipher");

                let status = decrypt_from_cipher_stage_with_key(
                    &metadata,
                    compress,
                    &cipher_path,
                    &stage_in(&temp.path),
                    recovery_key,
                )
                .expect("decrypt status");
                assert_failed_key(status);
            }
        }
    }
}
