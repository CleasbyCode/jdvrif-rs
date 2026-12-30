use std::ffi::OsStr;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::{AtomicI32, Ordering};

pub(crate) const STRICT_HARDENING_SETTING: &str = "JDVRIF_STRICT_HARDENING";

static PENDING_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn request_cancellation(signal_number: libc::c_int) {
    let _ = PENDING_SIGNAL.compare_exchange(0, signal_number, Ordering::Relaxed, Ordering::Relaxed);
}

unsafe fn install_handler(
    signal_number: libc::c_int,
    handler: libc::sighandler_t,
) -> Result<(), String> {
    // A signal the parent left ignored stays ignored: `nohup` relies on it
    // for SIGHUP, and a non-interactive shell's `cmd &` for SIGINT and SIGQUIT.
    // SAFETY: sigaction with a null new action only fills the zeroed struct.
    unsafe {
        let mut inherited: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(signal_number, std::ptr::null(), &mut inherited) == 0
            && inherited.sa_sigaction == libc::SIG_IGN
        {
            return Ok(());
        }
    }
    // SAFETY: sigaction is initialized before use and the handler has C ABI.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = handler;
    // Deliberately interrupt blocking syscalls.
    action.sa_flags = 0;
    // SAFETY: action owns a valid signal mask and sigaction pointer.
    if unsafe { libc::sigemptyset(&mut action.sa_mask) } != 0
        || unsafe { libc::sigaction(signal_number, &action, std::ptr::null_mut()) } != 0
    {
        return Err("Signal Error: Failed to install process signal handler.".to_string());
    }
    Ok(())
}

/// Keeps the process's memory -- the KEY, derived keys and decrypted data --
/// out of core dumps, and stops other processes running as the same user from
/// attaching with ptrace or reading /proc/<pid>/mem. Both settings are
/// per-process and end when it exits. RLIMIT_CORE alone is not enough, because
/// a core_pattern pipe handler (systemd-coredump, apport) ignores it;
/// PR_SET_DUMPABLE 0 suppresses those as well. The process can still reach its
/// own /proc/self/fd entries, which the staging files rely on.
///
/// Best effort by default: if either call is refused (a seccomp filter, say),
/// a warning goes to stderr and the program carries on rather than refusing to
/// run. With `JDVRIF_STRICT_HARDENING=1` the run stops instead (see `main.rs`).
/// This does not keep memory out of swap, nor out of reach of root. Mirrors
/// `disableCoreDumps()`, including the warning and error text.
///
/// Returns `false` when either call was refused; `strict` only changes the
/// wording (the caller decides whether to stop).
pub(crate) fn disable_core_dumps(strict: bool) -> bool {
    let no_core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: setrlimit reads a valid, initialized rlimit; prctl with
    // PR_SET_DUMPABLE takes plain integer arguments. Neither touches memory
    // we own afterwards.
    let (core_ok, dumpable_ok) = unsafe {
        (
            libc::setrlimit(libc::RLIMIT_CORE, &no_core) == 0,
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0,
        )
    };
    let refused = match (core_ok, dumpable_ok) {
        (true, true) => return true,
        (false, false) => "RLIMIT_CORE 0 and PR_SET_DUMPABLE 0",
        (false, true) => "RLIMIT_CORE 0",
        (true, false) => "PR_SET_DUMPABLE 0",
    };
    let mut stderr = std::io::stderr().lock();
    if strict {
        let _ = write!(
            stderr,
            "\nHardening Error: The system refused {refused}, so core dumps or other processes may \
             expose this run's memory, and {STRICT_HARDENING_SETTING}=1 requires both. Stopping.\n\n"
        );
    } else {
        let _ = writeln!(
            stderr,
            "Warning: The system refused {refused}, so core dumps or other processes may \
             expose this run's memory. Continuing anyway."
        );
    }
    let _ = stderr.flush();
    false
}

/// `JDVRIF_STRICT_HARDENING`: unset, empty or `"0"` = best effort (warn once
/// and continue); `"1"` = stop when core dumps cannot be disabled or a key page
/// cannot be locked. Anything else is refused rather than read as either.
pub(crate) fn strict_hardening_requested_from(raw: Option<&OsStr>) -> Result<bool, String> {
    let Some(raw) = raw else {
        return Ok(false);
    };
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes == b"0" {
        return Ok(false);
    }
    if bytes == b"1" {
        return Ok(true);
    }
    let shown = String::from_utf8_lossy(&bytes[..bytes.len().min(64)]);
    Err(format!(
        "Setting Error: {STRICT_HARDENING_SETTING} must be 0 or 1 (got \"{shown}\")."
    ))
}

pub(crate) fn strict_hardening_requested() -> Result<bool, String> {
    let raw = std::env::var_os(STRICT_HARDENING_SETTING);
    strict_hardening_requested_from(raw.as_deref())
}

pub(crate) fn install_process_signal_handlers() -> Result<(), String> {
    // SAFETY: SIG_IGN and request_cancellation are valid sigaction handlers.
    unsafe {
        install_handler(libc::SIGPIPE, libc::SIG_IGN)?;
        // SIGTSTP is deliberately absent: it keeps its default disposition so
        // Ctrl+Z performs a genuine stop. Job-control shells save/restore termios
        // around stopped jobs, and blocked reads resume on SIGCONT.
        for signal_number in [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM] {
            install_handler(
                signal_number,
                request_cancellation as *const () as libc::sighandler_t,
            )?;
        }
    }
    Ok(())
}

pub(crate) fn pending_signal() -> Option<libc::c_int> {
    match PENDING_SIGNAL.load(Ordering::Relaxed) {
        0 => None,
        signal_number => Some(signal_number),
    }
}

/// C callbacks query cancellation without unwinding across the FFI boundary.
#[no_mangle]
extern "C" fn jdvrif_rs_pending_signal() -> libc::c_int {
    pending_signal().unwrap_or(0)
}

pub(crate) fn check_cancellation() -> Result<(), String> {
    if pending_signal().is_some() {
        Err("Operation interrupted by signal".to_string())
    } else {
        Ok(())
    }
}

pub(crate) fn reraise_after_cleanup(signal_number: libc::c_int) -> ! {
    // SAFETY: restore the default disposition before re-raising so callers see
    // the conventional signal exit status after Rust guards have been dropped.
    unsafe {
        let _ = install_handler(signal_number, libc::SIG_DFL);
        // A blocked signal would only be left pending by raise, and the
        // process would leave through _exit with an ordinary exit status
        // rather than be ended by the signal its parent should see.
        let mut unblock: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut unblock);
        libc::sigaddset(&mut unblock, signal_number);
        let _ = libc::pthread_sigmask(libc::SIG_UNBLOCK, &unblock, std::ptr::null_mut());
        let _ = libc::raise(signal_number);
        libc::_exit(128 + signal_number);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A cancellation signal the parent left ignored (nohup; a script's
    /// `cmd &`) stays ignored; the others get the cancellation handler.
    #[test]
    fn inherited_ignored_signals_stay_ignored() {
        // SAFETY: the child only changes its own dispositions, reads them
        // back and exits with _exit; the parent reaps it.
        unsafe {
            let child = libc::fork();
            if child == 0 {
                libc::signal(libc::SIGHUP, libc::SIG_IGN);
                libc::signal(libc::SIGINT, libc::SIG_IGN);
                libc::signal(libc::SIGQUIT, libc::SIG_DFL);
                libc::signal(libc::SIGTERM, libc::SIG_DFL);
                if install_process_signal_handlers().is_err() {
                    libc::_exit(2);
                }
                let handler = request_cancellation as *const () as libc::sighandler_t;
                for (signal_number, expected) in [
                    (libc::SIGHUP, libc::SIG_IGN),
                    (libc::SIGINT, libc::SIG_IGN),
                    (libc::SIGQUIT, handler),
                    (libc::SIGTERM, handler),
                ] {
                    let mut current: libc::sigaction = std::mem::zeroed();
                    if libc::sigaction(signal_number, std::ptr::null(), &mut current) != 0
                        || current.sa_sigaction != expected
                    {
                        libc::_exit(10 + signal_number);
                    }
                }
                libc::_exit(0);
            }
            let mut status = 0;
            assert_eq!(libc::waitpid(child, &mut status, 0), child);
            assert!(
                libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
                "status {status:#x}"
            );
        }
    }

    /// The signal being re-raised is blocked (as during KEY entry): the
    /// process must still be ended by it, not exit with 128 + signal.
    #[test]
    fn reraise_ends_the_process_even_while_the_signal_is_blocked() {
        // SAFETY: the child only blocks a signal and re-raises it; the parent
        // reaps it.
        unsafe {
            let child = libc::fork();
            if child == 0 {
                let mut blocked: libc::sigset_t = std::mem::zeroed();
                libc::sigemptyset(&mut blocked);
                libc::sigaddset(&mut blocked, libc::SIGTERM);
                libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, std::ptr::null_mut());
                reraise_after_cleanup(libc::SIGTERM);
            }
            let mut status = 0;
            assert_eq!(libc::waitpid(child, &mut status, 0), child);
            assert!(
                libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGTERM,
                "status {status:#x}"
            );
        }
    }

    #[test]
    fn strict_hardening_setting_validates_strictly() {
        assert_eq!(strict_hardening_requested_from(None), Ok(false));
        assert_eq!(strict_hardening_requested_from(Some(OsStr::new(""))), Ok(false));
        assert_eq!(strict_hardening_requested_from(Some(OsStr::new("0"))), Ok(false));
        assert_eq!(strict_hardening_requested_from(Some(OsStr::new("1"))), Ok(true));
        for bad in ["true", "false", "yes", "2", "01", " 1", "1 "] {
            assert_eq!(
                strict_hardening_requested_from(Some(OsStr::new(bad))),
                Err(format!(
                    "Setting Error: JDVRIF_STRICT_HARDENING must be 0 or 1 (got \"{bad}\")."
                ))
            );
        }
        let long = "x".repeat(70);
        assert_eq!(
            strict_hardening_requested_from(Some(OsStr::new(&long))),
            Err(format!(
                "Setting Error: JDVRIF_STRICT_HARDENING must be 0 or 1 (got \"{}\").",
                "x".repeat(64)
            ))
        );
    }
}
