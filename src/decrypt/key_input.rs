use crate::key_codec::{parse_recovery_key_text, KeyParseError, RecoveryKey};
use crate::runtime::TermiosGuard;
use crate::signal::check_cancellation;
use std::io::Write;
use zeroize::Zeroizing;

// Deliberately says nothing about which rule the input broke: the shape of a
// recovery KEY is public, but how far a given attempt got is not worth echoing.
const FORMAT_ERROR: &str = "KEY Entry Error: That is not a well-formed recovery KEY.\n\n\
A jdvrif KEY is 24 letters and digits, printed in groups of four \
(XXXX-XXXX-XXXX-XXXX-XXXX-XXXX).\n\n\
Enter it exactly as it was printed when the file was concealed.";

// A KEY whose check pair does not match its body: a typo the user can find,
// reported before any key derivation.
const CHECK_ERROR: &str = "KEY Entry Error: That KEY has a typo: its last two characters do not \
match the rest. Check each character, including upper and lower case.";


struct KeyEntrySignalBlock {
    previous_mask: libc::sigset_t,
}

impl KeyEntrySignalBlock {
    /// Cancellation and job-control signals, for the read loop: pselect
    /// unblocks them atomically while it waits. SIGTTIN is blocked so that a
    /// read which loses the foreground after the check fails with EIO
    /// instead of stopping the job mid-read.
    fn new() -> Result<Self, String> {
        Self::blocking(&[
            libc::SIGHUP,
            libc::SIGINT,
            libc::SIGQUIT,
            libc::SIGTERM,
            libc::SIGCONT,
            libc::SIGTSTP,
            libc::SIGTTIN,
        ])
    }

    /// Job-control signals only, while raw mode is first entered: a Ctrl+Z
    /// waits until the resume hook and raw mode are in place. Cancellation
    /// stays deliverable, because that first tcsetattr can stop on SIGTTOU
    /// (started in the background) or wait on output held back by XOFF, and
    /// one SIGINT or SIGTERM must still end it.
    fn job_control_only() -> Result<Self, String> {
        Self::blocking(&[libc::SIGCONT, libc::SIGTSTP])
    }

    fn blocking(signals: &[libc::c_int]) -> Result<Self, String> {
        // SAFETY: both masks are initialized before the checked POSIX calls.
        unsafe {
            let mut blocked: libc::sigset_t = std::mem::zeroed();
            let mut previous_mask: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut blocked);
            for &signal in signals {
                libc::sigaddset(&mut blocked, signal);
            }
            if libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, &mut previous_mask) != 0 {
                return Err("Signal Error: Failed to protect KEY input wait.".to_string());
            }
            Ok(Self { previous_mask })
        }
    }
}

impl Drop for KeyEntrySignalBlock {
    fn drop(&mut self) {
        // SAFETY: previous_mask was captured for this thread at construction.
        unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, &self.previous_mask, std::ptr::null_mut());
        }
    }
}

struct NonblockingStdinGuard {
    previous_flags: libc::c_int,
    changed: bool,
}

impl NonblockingStdinGuard {
    fn new() -> Result<Self, String> {
        // SAFETY: F_GETFL/F_SETFL operate on stdin's open-file status flags.
        unsafe {
            let previous_flags = libc::fcntl(libc::STDIN_FILENO, libc::F_GETFL);
            if previous_flags < 0 {
                return Err("Read Error: Failed to inspect KEY input mode.".to_string());
            }
            let changed = previous_flags & libc::O_NONBLOCK == 0;
            if changed
                && libc::fcntl(
                    libc::STDIN_FILENO,
                    libc::F_SETFL,
                    previous_flags | libc::O_NONBLOCK,
                ) != 0
            {
                return Err("Read Error: Failed to prepare KEY input mode.".to_string());
            }
            Ok(Self {
                previous_flags,
                changed,
            })
        }
    }
}

impl Drop for NonblockingStdinGuard {
    fn drop(&mut self) {
        if self.changed {
            // SAFETY: restoring exactly the flags captured for stdin.
            unsafe {
                libc::fcntl(libc::STDIN_FILENO, libc::F_SETFL, self.previous_flags);
            }
        }
    }
}

fn read_single_byte(ch: &mut u8, termios_guard: &TermiosGuard) -> Result<bool, String> {
    // pselect atomically unmasks signals during the wait. SIGTSTP is deferred
    // until then, allowing SIGCONT to restore raw mode before another read.
    let signal_block = KeyEntrySignalBlock::new()?;
    let mut eio_retried = false;
    loop {
        check_cancellation()?;
        let _ = termios_guard.reapply_after_continue(&signal_block.previous_mask)?;
        // In the background, only wait: for `fg`, or for cancellation.
        let background = termios_guard.awaiting_foreground();
        // SAFETY: the initialized fd set contains only the valid stdin index.
        let mut readable: libc::fd_set = unsafe { std::mem::zeroed() };
        unsafe {
            libc::FD_ZERO(&mut readable);
            if !background {
                libc::FD_SET(libc::STDIN_FILENO, &mut readable);
            }
        }
        // Also bound latency when a process-directed signal is delivered to
        // another thread, where it cannot interrupt this thread's wait.
        let timeout = libc::timespec {
            tv_sec: 0,
            tv_nsec: 100_000_000,
        };
        #[cfg(test)]
        tests::before_wait();
        // SAFETY: all pointers refer to initialized objects spanning the call.
        let ready = unsafe {
            libc::pselect(
                if background { 0 } else { libc::STDIN_FILENO + 1 },
                if background { std::ptr::null_mut() } else { &mut readable },
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &timeout,
                &signal_block.previous_mask,
            )
        };
        let wait_errno = std::io::Error::last_os_error().raw_os_error();
        #[cfg(test)]
        tests::after_wait(ready);
        check_cancellation()?;
        // A resume flushed the input, so any readiness just reported is stale.
        if termios_guard.reapply_after_continue(&signal_block.previous_mask)? {
            continue;
        }
        if background || termios_guard.awaiting_foreground() {
            continue;
        }
        if ready < 0 {
            if wait_errno == Some(libc::EINTR) {
                continue;
            }
            return Err("Read Error: Failed to wait for KEY input.".to_string());
        }
        if ready == 0 {
            continue;
        }

        // Readiness can become stale, including when resume flushes input.
        // Never block in read while cancellation signals are masked. Restore
        // fd flags before waiting or unmasking so stopped jobs leave stdin
        // usable by the shell sharing its open-file description.
        let _nonblocking_guard = NonblockingStdinGuard::new()?;
        *ch = 0;
        #[cfg(test)]
        let injected = tests::before_read();
        // SAFETY: reading one byte from STDIN into valid writable memory.
        let bytes_read = unsafe {
            libc::read(
                libc::STDIN_FILENO,
                ch as *mut u8 as *mut libc::c_void,
                1usize,
            )
        };
        #[cfg(test)]
        let bytes_read = tests::after_read(injected, bytes_read);

        if bytes_read == 0 {
            return Ok(false);
        }
        if bytes_read < 0 {
            let errno = std::io::Error::last_os_error().raw_os_error();
            if errno == Some(libc::EINTR)
                || errno == Some(libc::EAGAIN)
                || errno == Some(libc::EWOULDBLOCK)
            {
                continue;
            }
            // The foreground was lost after the check (SIGTTIN is blocked, so
            // the read refuses rather than stops): wait for it in pselect.
            // It may already be back -- `fg`, whose SIGCONT is still blocked
            // here, or another process's tcsetpgrp, which sends none -- so
            // one EIO in the foreground is handled as a resume too: raw mode
            // is re-applied and the wait starts again. Another one is a real
            // fault (a hung-up terminal fails every read).
            if errno == Some(libc::EIO) {
                if termios_guard.awaiting_foreground() {
                    continue;
                }
                if !eio_retried {
                    eio_retried = true;
                    termios_guard.note_resume();
                    continue;
                }
            }
            return Err("Read Error: Failed to read KEY input.".to_string());
        }
        return Ok(true);
    }
}

/// Routes the KEY prompt and interactive mask/backspace echo to a terminal fd
/// when stdin is interactive, even if stdout is redirected to a file or pipe
/// (falling back to `/dev/tty` or a terminal stderr, and suppressing raw echo
/// control bytes if no terminal output exists). Writes go straight to `write(2)`
/// without EINTR retries so `stty tostop` or XOFF-held echo never traps a
/// pending cancellation. Other failures are ignored (`print!` would panic on
/// them): a lost echo must not abort entry.
struct PromptOutput {
    fd: libc::c_int,
    owned: bool,
}

impl PromptOutput {
    fn new(stdin_is_tty: bool) -> Self {
        let _ = std::io::stdout().flush();
        // SAFETY: isatty/open operate on standard file descriptors and static "/dev/tty\0".
        unsafe {
            if !stdin_is_tty || libc::isatty(libc::STDOUT_FILENO) != 0 {
                return Self {
                    fd: libc::STDOUT_FILENO,
                    owned: false,
                };
            }
            let tty_fd = libc::open(
                c"/dev/tty".as_ptr(),
                libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOCTTY,
            );
            if tty_fd >= 0 {
                return Self {
                    fd: tty_fd,
                    owned: true,
                };
            }
            if libc::isatty(libc::STDERR_FILENO) != 0 {
                return Self {
                    fd: libc::STDERR_FILENO,
                    owned: false,
                };
            }
        }
        Self {
            fd: -1,
            owned: false,
        }
    }

    fn write(&self, mut rest: &[u8]) {
        if self.fd < 0 {
            return;
        }
        while !rest.is_empty() {
            // SAFETY: rest is a live byte slice; write reads at most its length.
            let written = unsafe { libc::write(self.fd, rest.as_ptr().cast(), rest.len()) };
            let Ok(written) = usize::try_from(written) else {
                return;
            };
            if written == 0 {
                return;
            }
            rest = &rest[written..];
        }
    }
}

impl Drop for PromptOutput {
    fn drop(&mut self) {
        if self.owned && self.fd >= 0 {
            // SAFETY: fd was opened by PromptOutput::new and is owned exclusively here.
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

pub(crate) fn get_recovery_key() -> Result<RecoveryKey, String> {
    // 24 characters plus 5 group dashes, with room to spare (D3).
    const MAX_KEY_KEYSTROKES: usize = 32;
    // Cap non-TTY input so a piped stream without newlines (e.g. /dev/zero or
    // megabytes of spaces/backspaces) cannot spin indefinitely.
    const MAX_NON_TTY_KEY_BYTES: usize = 4096;

    check_cancellation()?;

    // Install the resume hook and disable terminal echo before printing the
    // prompt so keystrokes typed immediately cannot echo in cooked mode;
    // declared before the KEY's Zeroizing buffers so they drop (and wipe) first.
    let setup_signal_block = KeyEntrySignalBlock::job_control_only()?;
    let termios_guard = TermiosGuard::new()?;
    drop(setup_signal_block);

    let prompt_output = PromptOutput::new(termios_guard.is_terminal());
    prompt_output.write(b"\nKEY: ");
    check_cancellation()?;

    // A fixed stack buffer, never a heap Vec/String: nothing here can leave a
    // copy of the KEY behind in a freed allocation. Wiped on every exit path.
    let mut input = Zeroizing::new([0u8; MAX_KEY_KEYSTROKES]);
    crate::crypto::lock_secret_slice(&input[..]);
    let mut input_len = Zeroizing::new(0usize);
    let mut ch = Zeroizing::new(0u8);
    // Keystrokes typed past MAX_KEY_KEYSTROKES are not stored, but they are
    // counted, so that a backspace undoes the keystroke the user actually made
    // last. Without this the buffer silently stops matching what was typed:
    // backspacing back under the limit would hand out a KEY built from the
    // first characters entered.
    let mut dropped_keys = 0usize;
    let mut non_tty_bytes = 0usize;
    loop {
        let has_byte = read_single_byte(&mut ch, &termios_guard)?;
        // Dropping the read helper's mask delivers signals queued after its
        // readiness check. Observe them before accepting even the final byte.
        check_cancellation()?;
        if !has_byte {
            break;
        }
        if *ch == b'\n' || *ch == b'\r' {
            break;
        }
        if !termios_guard.is_terminal() {
            non_tty_bytes += 1;
            if non_tty_bytes > MAX_NON_TTY_KEY_BYTES {
                dropped_keys = 1;
                break;
            }
        }
        // Spaces and tabs are ignored, so a KEY pasted with stray whitespace
        // still works (the web variant's KEY file is trimmed the same way).
        if *ch == b' ' || *ch == b'\t' {
            continue;
        }
        if *ch == b'\x08' || *ch == 127 {
            if dropped_keys > 0 {
                // Undo an over-limit keystroke. Nothing was echoed for it, so
                // nothing is erased from the display either.
                dropped_keys -= 1;
            } else if *input_len > 0 {
                // One display cell per stored keystroke, dash or not.
                if termios_guard.is_terminal() {
                    prompt_output.write(b"\x08 \x08");
                }
                *input_len -= 1;
                input[*input_len] = 0;
            }
            continue;
        }
        // Every other keystroke is kept -- including the group dash, so that
        // "XXXX-" then one backspace removes the dash the user typed, not the
        // character before it -- and so that a stray character rejects the KEY
        // below instead of being silently dropped: "12O4" is a mistyped KEY.
        if *input_len >= MAX_KEY_KEYSTROKES {
            dropped_keys += 1; // counted, not stored, and not echoed
            continue;
        }
        input[*input_len] = *ch;
        *input_len += 1;
        if termios_guard.is_terminal() {
            // Dashes are layout, not secret, and echoing them lets the user
            // keep their place in the groups.
            prompt_output.write(if *ch == b'-' { b"-" } else { b"*" });
        }
    }

    prompt_output.write(b"\n");
    // A cancellation that interrupted the echo (held back by XOFF, say) ends
    // entry now, before anything else waits on the same held output.
    check_cancellation()?;

    // Reject malformed input here instead of silently truncating or
    // normalizing it: such input is a transcription error and must not derive
    // a key the user believes is valid. dropped_keys is non-zero only if
    // keystrokes past the limit are still outstanding -- corrected ones have
    // already been backspaced away above.
    //
    // Knowable mistakes are reported now rather than after an Argon2id run
    // and, on the ICC path, staging up to two gigabytes of ciphertext, only to
    // end in the ambiguous "invalid KEY or file is corrupt". The codec owns the
    // grammar (24-character Base58 with a check pair).
    // The termios guard and the Zeroizing buffers above all run on the way out.
    if dropped_keys > 0 {
        return Err(FORMAT_ERROR.to_string());
    }
    parse_recovery_key_text(&input[..*input_len]).map_err(|error| {
        match error {
            KeyParseError::Checksum => CHECK_ERROR,
            KeyParseError::Malformed => FORMAT_ERROR,
        }
        .to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU8, Ordering};

    static WAIT_INJECTION: AtomicU8 = AtomicU8::new(0);

    pub(super) fn before_wait() {
        if WAIT_INJECTION
            .compare_exchange(4, 0, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            // Blocked by the read loop, so delivered when pselect unmasks it:
            // the loop sees a resume and re-applies raw mode.
            // SAFETY: raising a signal on the calling thread.
            unsafe {
                libc::raise(libc::SIGCONT);
            }
            return;
        }
        if WAIT_INJECTION
            .compare_exchange(1, 0, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            // SAFETY: deterministic delivery to this test thread; KEY input
            // has already blocked SIGINT until its atomic pselect wait.
            unsafe {
                libc::raise(libc::SIGINT);
            }
        }
    }

    static LOSE_FOREGROUND_BEFORE_READ: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    /// 1: lose the foreground for one read, then take it back; 2: the same
    /// with the SIGCONT `fg` would send; 3: every read fails with EIO, as on a
    /// hung-up terminal.
    static READ_INJECTION: AtomicU8 = AtomicU8::new(0);

    /// Another process's tcsetpgrp, landing after every foreground check,
    /// just before the read itself.
    pub(super) fn before_read() -> u8 {
        if LOSE_FOREGROUND_BEFORE_READ.swap(false, Ordering::Relaxed) {
            // SAFETY: hands stdin's terminal to this session's leader.
            assert_eq!(unsafe { libc::tcsetpgrp(libc::STDIN_FILENO, libc::getsid(0)) }, 0);
        }
        let injection = READ_INJECTION.load(Ordering::Relaxed);
        if injection == 1 || injection == 2 {
            READ_INJECTION.store(0, Ordering::Relaxed);
            // SAFETY: as above; the read then fails with EIO (SIGTTIN blocked).
            assert_eq!(unsafe { libc::tcsetpgrp(libc::STDIN_FILENO, libc::getsid(0)) }, 0);
        }
        injection
    }

    /// The foreground is back before the caller looks at the read's errno.
    pub(super) fn after_read(injection: u8, bytes_read: isize) -> isize {
        // SAFETY: signal-mask and tcsetpgrp calls on locals and stdin; errno
        // is this thread's.
        unsafe {
            if injection == 3 {
                *libc::__errno_location() = libc::EIO;
                return -1;
            }
            if injection == 1 || injection == 2 {
                let read_errno = *libc::__errno_location();
                let mut ttou: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut ttou);
                libc::sigaddset(&mut ttou, libc::SIGTTOU);
                let mut previous: libc::sigset_t = std::mem::zeroed();
                libc::pthread_sigmask(libc::SIG_BLOCK, &ttou, &mut previous);
                assert_eq!(libc::tcsetpgrp(libc::STDIN_FILENO, libc::getpgrp()), 0);
                libc::pthread_sigmask(libc::SIG_SETMASK, &previous, std::ptr::null_mut());
                if injection == 2 {
                    libc::raise(libc::SIGCONT); // blocked by the read loop: pending
                }
                *libc::__errno_location() = read_errno;
            }
        }
        bytes_read
    }

    pub(super) fn after_wait(ready: libc::c_int) {
        if ready <= 0 {
            return;
        }
        let injection = WAIT_INJECTION.swap(0, Ordering::Relaxed);
        if injection == 5 {
            // Queued, and delivered as the read loop next unmasks: the typed
            // bytes stay unread.
            // SAFETY: raising a signal on the calling thread.
            unsafe {
                libc::raise(libc::SIGTERM);
            }
            return;
        }
        if injection == 2 || injection == 3 {
            if injection == 3 {
                let mut byte = 0u8;
                // SAFETY: the test supplies exactly one readable pipe byte.
                assert_eq!(
                    unsafe {
                        libc::read(
                            libc::STDIN_FILENO,
                            &mut byte as *mut u8 as *mut libc::c_void,
                            1,
                        )
                    },
                    1
                );
            }
            // Queue SIGINT after readiness; the drained case must not enter a
            // blocking read while that signal remains masked.
            unsafe {
                libc::raise(libc::SIGINT);
            }
        }
    }

    // Invoked in an isolated child process by run_key_io_tests.py: signal
    // handlers, stdin flags and terminal modes must not affect parallel tests.
    #[test]
    fn key_process_probe() {
        let Ok(mode) = std::env::var("JDVRIF_KEY_PROBE") else {
            return;
        };
        crate::signal::install_process_signal_handlers().unwrap();
        if mode == "key-tostop" {
            // The harness pointed stdout away from the terminal so that
            // libtest's own lines cannot stop it under `stty tostop`: point
            // it back for the prompt.
            assert_eq!(unsafe { libc::dup2(libc::STDERR_FILENO, libc::STDOUT_FILENO) }, libc::STDOUT_FILENO);
        }
        if std::env::var_os("JDVRIF_KEY_PROBE_OWN_SIGNALS").is_some() {
            // The harness blocked these in every libtest thread: take them on
            // this one, so a process-directed signal interrupts this thread's
            // syscalls as it would the CLI's only thread.
            unsafe {
                let mut own: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut own);
                for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM] {
                    libc::sigaddset(&mut own, signal);
                }
                assert_eq!(libc::pthread_sigmask(libc::SIG_UNBLOCK, &own, std::ptr::null_mut()), 0);
            }
        }
        let injection = match mode.as_str() {
            "wait-race" => 1,
            "ready-race" => 2,
            "drained-race" => 3,
            "reapply-cancel" => 4,
            "typeahead-cancel" => 5,
            _ => 0,
        };
        WAIT_INJECTION.store(injection, Ordering::Relaxed);
        let raw_stop = match mode.as_str() {
            "stop-after-raw" => 1,
            "stop-after-verify" => 2,
            _ => 0,
        };
        crate::runtime::RAW_STOP_INJECTION.store(raw_stop, Ordering::Relaxed);
        if mode == "xoff-restore" || mode == "xoff-cancel" {
            crate::runtime::XOFF_FLUSH_RESTORE.store(true, Ordering::Relaxed);
        }
        if mode == "xoff-cancel" {
            crate::runtime::RAW_EINTR_CANCEL_FROM.store(1, Ordering::Relaxed);
        }
        if mode == "key-lose-fg" {
            LOSE_FOREGROUND_BEFORE_READ.store(true, Ordering::Relaxed);
        }
        let read_injection = match mode.as_str() {
            "key-blip-fg" => 1,
            "key-blip-cont" => 2,
            "key-eio" => 3,
            _ => 0,
        };
        READ_INJECTION.store(read_injection, Ordering::Relaxed);
        if mode == "snapshot-cancel" {
            crate::runtime::SNAPSHOT_CANCEL.store(true, Ordering::Relaxed);
        }
        if mode == "reapply-cancel" {
            // The re-apply after a resume is the second raw-mode set.
            crate::runtime::RAW_EINTR_CANCEL_FROM.store(2, Ordering::Relaxed);
        }
        if mode == "pending" {
            unsafe {
                libc::raise(libc::SIGINT);
            }
        }
        let original_flags = unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_GETFL) };
        let mut original_mask: libc::sigset_t = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe {
                libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &mut original_mask)
            },
            0
        );
        let result = get_recovery_key();
        assert_eq!(
            unsafe { libc::fcntl(libc::STDIN_FILENO, libc::F_GETFL) },
            original_flags
        );
        let mut restored_mask: libc::sigset_t = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe {
                libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), &mut restored_mask)
            },
            0
        );
        for signal in 1..=64 {
            assert_eq!(
                unsafe { libc::sigismember(&original_mask, signal) },
                unsafe { libc::sigismember(&restored_mask, signal) }
            );
        }
        match result {
            Ok(recovery_key) => {
                assert!(
                    mode == "key"
                        || mode == "key-lose-fg"
                        || mode == "key-blip-fg"
                        || mode == "key-blip-cont"
                        || mode == "xoff-restore"
                        || mode.starts_with("stop-after-"),
                    "{mode}"
                );
                // Test-only probe output: the secret's hex, never its KEY text.
                let RecoveryKey(secret) = &recovery_key;
                let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
                println!("parsed v128 {hex}");
            }
            Err(error) => {
                if mode.starts_with("key") && crate::signal::pending_signal() == Some(libc::SIGTERM) {
                    // As main does: end by the signal, writing nothing more.
                    crate::signal::reraise_after_cleanup(libc::SIGTERM);
                }
                if matches!(
                    mode.as_str(),
                    "reapply-cancel" | "snapshot-cancel" | "xoff-cancel" | "typeahead-cancel"
                ) {
                    assert_eq!(crate::signal::pending_signal(), Some(libc::SIGTERM), "{error}");
                    let sets = crate::runtime::RAW_SETS.load(Ordering::Relaxed);
                    println!("cancelled SIGTERM after {sets} raw-mode sets");
                    return;
                }
                if crate::signal::pending_signal() == Some(libc::SIGINT) {
                    assert!(error.contains("signal"));
                    println!("cancelled SIGINT; input flags and signal mask restored");
                } else if mode == "key-eio" {
                    assert_eq!(error, "Read Error: Failed to read KEY input.");
                    println!("Read Error after repeated EIO");
                } else if mode == "key-typo" {
                    assert_eq!(error, CHECK_ERROR);
                    println!("typo KEY rejected");
                } else {
                    assert_eq!(mode, "key-invalid");
                    assert_eq!(error, FORMAT_ERROR);
                    println!("invalid KEY rejected");
                }
            }
        }
    }

    #[test]
    fn key_io_process_regressions() {
        let output = std::process::Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/src/scripts/run_key_io_tests.py"
            ))
            .arg(std::env::current_exe().unwrap())
            .output()
            .expect("run isolated KEY regression tests");
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
