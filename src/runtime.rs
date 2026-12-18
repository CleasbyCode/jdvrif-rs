use std::fmt;

/// Argon2id cost parameters used to derive a key from the recovery KEY.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct KdfParams {
    pub(crate) opslimit: usize,
    pub(crate) memlimit: usize,
}

/// Unified application error used by conceal and recover paths.
#[derive(Debug)]
pub(crate) struct JdvrifError(String);

impl JdvrifError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl From<String> for JdvrifError {
    fn from(message: String) -> Self {
        Self(message)
    }
}

impl From<&str> for JdvrifError {
    fn from(message: &str) -> Self {
        Self(message.to_string())
    }
}

impl fmt::Display for JdvrifError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct DecryptOffsets {
    pub(crate) sodium_key_index: usize,
}

pub(crate) enum DecryptStatus {
    Success {
        decrypted_filename: zeroize::Zeroizing<Vec<u8>>,
        output_size: usize,
        /// Payload bytes as stored in the image: the zlib stream when
        /// compressed, otherwise `output_size`.
        stored_size: usize,
    },
    FailedKey,
}

pub(crate) struct TermiosGuard {
    old: libc::termios,
    raw: libc::termios,
    old_continue_action: libc::sigaction,
    /// Raw mode and the SIGCONT hook: both are installed together, so one
    /// flag says Drop has both to undo.
    active: bool,
}

static TERMINAL_CONTINUED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Test-only: stop this process inside `apply_raw` -- 1 after the raw-mode
/// set, 2 after the read-back -- so job-control windows can be hit on demand.
#[cfg(test)]
pub(crate) static RAW_STOP_INJECTION: std::sync::atomic::AtomicU8 =
    std::sync::atomic::AtomicU8::new(0);

/// Raw-mode sets from this one on (1-based) raise SIGTERM and fail with
/// EINTR, as one interrupted while held by XOFF would; 0 is off.
#[cfg(test)]
pub(crate) static RAW_EINTR_CANCEL_FROM: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);
/// Test-only: a flushing restore blocks until a signal, as on XOFF.
#[cfg(test)]
pub(crate) static XOFF_FLUSH_RESTORE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
/// Test-only: raise SIGTERM once the settings to restore have been read.
#[cfg(test)]
pub(crate) static SNAPSHOT_CANCEL: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
/// Raw-mode sets attempted.
#[cfg(test)]
pub(crate) static RAW_SETS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
fn inject_raw_eintr_cancel(settings: &libc::termios) -> bool {
    use std::sync::atomic::Ordering::Relaxed;
    if settings.c_lflag & libc::ECHO != 0 {
        return false;
    }
    let set = RAW_SETS.fetch_add(1, Relaxed) + 1;
    let from = RAW_EINTR_CANCEL_FROM.load(Relaxed);
    if from == 0 || set < from {
        return false;
    }
    // SAFETY: raising a signal on the calling thread, then setting its errno.
    unsafe {
        libc::raise(libc::SIGTERM);
        *libc::__errno_location() = libc::EINTR;
    }
    true
}

#[cfg(test)]
fn inject_raw_stop(point: u8) {
    if RAW_STOP_INJECTION
        .compare_exchange(
            point,
            0,
            std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,
        )
        .is_ok()
    {
        // SAFETY: raising a signal on the calling process has no preconditions.
        unsafe {
            libc::raise(libc::SIGSTOP);
        }
    }
}

extern "C" fn note_terminal_continue(_: libc::c_int) {
    TERMINAL_CONTINUED.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Whether a set interrupted by a pending cancellation is retried.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OnCancellation {
    Stop,
    Retry,
}

/// tcsetattr waits for pending output with TCSAFLUSH, and the cancellation
/// handlers are installed without SA_RESTART, so a signal can interrupt it.
/// Retried a few times; returns the last result with errno intact. Entering
/// raw mode stops retrying once a cancellation is pending, so that one SIGINT
/// or SIGTERM ends a set that is stopped on SIGTTOU or waiting on output held
/// back by XOFF. Restoring keeps retrying: it runs while a cancellation unwinds.
fn set_terminal(settings: &libc::termios, when: libc::c_int, on_cancellation: OnCancellation) -> libc::c_int {
    const ATTEMPTS: usize = 8;
    let mut rc = -1;
    for _ in 0..ATTEMPTS {
        #[cfg(test)]
        if settings.c_lflag & libc::ECHO != 0
            && when == libc::TCSAFLUSH
            && XOFF_FLUSH_RESTORE.load(std::sync::atomic::Ordering::Relaxed)
        {
            // A flushing restore waits, as on output held back by XOFF, until
            // a signal interrupts it.
            // SAFETY: pause has no preconditions; errno is this thread's.
            unsafe {
                libc::pause();
                *libc::__errno_location() = libc::EINTR;
            }
            rc = -1;
            continue;
        }
        #[cfg(test)]
        if inject_raw_eintr_cancel(settings) {
            rc = -1;
            if on_cancellation == OnCancellation::Stop && crate::signal::pending_signal().is_some() {
                break;
            }
            continue;
        }
        // SAFETY: settings is a valid termios captured from or derived from tcgetattr.
        rc = unsafe { libc::tcsetattr(libc::STDIN_FILENO, when, settings) };
        if rc == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break;
        }
        if on_cancellation == OnCancellation::Stop && crate::signal::pending_signal().is_some() {
            // pending_signal is an atomic load: errno still holds EINTR.
            break;
        }
    }
    rc
}

/// Whether this process may change the terminal's settings without being
/// stopped by SIGTTOU: it is in the foreground process group, or stdin is not
/// this session's controlling terminal (no foreground group, no job control).
fn in_terminal_foreground() -> bool {
    // SAFETY: tcgetpgrp and getpgrp have no memory-safety preconditions.
    unsafe {
        let foreground = libc::tcgetpgrp(libc::STDIN_FILENO);
        foreground < 0 || foreground == libc::getpgrp()
    }
}

/// Puts the terminal back as it was found, if this process still owns it.
/// Only the foreground process group may change a terminal's settings: a
/// background one gets SIGTTOU, whose default action stops it. After Ctrl+Z
/// and `kill %1` that would leave the cancelled job stopped instead of
/// exiting -- and the shell has already restored its own settings when it
/// took the terminal back, so a job that lost the foreground has nothing to
/// undo. SIGTTOU is blocked across the check and the set, so losing the
/// foreground in between cannot stop the process either. A terminal that is
/// not this session's controlling terminal has no foreground group
/// (tcgetpgrp fails) and no job control, so it is always restored.
fn restore_terminal(old: &libc::termios) {
    // SAFETY: sigset and pthread_sigmask calls on locals; tcgetpgrp/getpgrp
    // have no preconditions; old was captured by tcgetattr.
    unsafe {
        let mut ttou: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut ttou);
        libc::sigaddset(&mut ttou, libc::SIGTTOU);
        let mut previous: libc::sigset_t = std::mem::zeroed();
        let blocked = libc::pthread_sigmask(libc::SIG_BLOCK, &ttou, &mut previous) == 0;
        if in_terminal_foreground() {
            // Not TCSAFLUSH: it waits for output to drain, and output held
            // back by XOFF (Ctrl+S) would hang the restore -- the very wait a
            // cancellation may just have broken out of. Set at once, then drop
            // typed-ahead KEY characters (which never waits), so the shell
            // cannot read them.
            let _ = set_terminal(old, libc::TCSANOW, OnCancellation::Retry);
            libc::tcflush(libc::STDIN_FILENO, libc::TCIFLUSH);
        }
        if blocked {
            libc::pthread_sigmask(libc::SIG_SETMASK, &previous, std::ptr::null_mut());
        }
    }
}

/// Returns once this process is in the terminal's foreground. In the
/// background, tcflush stops it on SIGTTOU -- the usual job-control wait --
/// until `fg` resumes it; the input it discards is flushed again on entering
/// raw mode anyway. A cancellation during the wait ends it. If SIGTTOU is
/// ignored or blocked, or the process group is orphaned, there is no stop to
/// wait in: return, and leave the settings to what tcgetattr reports.
/// A cancellation already pending ends it first: with `stty tostop`, a job
/// started in the background stops on SIGTTOU writing the prompt, and
/// `kill %1` resumes it there with SIGTERM pending -- tcflush would only stop
/// it again, now with nothing left to deliver.
fn wait_for_terminal_foreground() -> Result<(), String> {
    crate::signal::check_cancellation()?;
    while !in_terminal_foreground() {
        // SAFETY: tcflush on stdin, a terminal, has no memory-safety preconditions.
        if unsafe { libc::tcflush(libc::STDIN_FILENO, libc::TCIFLUSH) } == 0
            || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR)
        {
            return Ok(());
        }
        crate::signal::check_cancellation()?;
    }
    Ok(())
}

fn terminal_mode_error() -> String {
    "Terminal Error: Unable to disable terminal echo for KEY entry. \
     Refusing to read the recovery KEY in the clear."
        .to_string()
}

impl TermiosGuard {
    pub(crate) fn new() -> Result<Self, String> {
        let mut guard = Self {
            // SAFETY: termios is a plain C struct; tcgetattr fills it before use.
            old: unsafe { std::mem::zeroed() },
            // SAFETY: assigned from the captured terminal settings before use.
            raw: unsafe { std::mem::zeroed() },
            // SAFETY: sigaction fills this plain C struct before restoration.
            old_continue_action: unsafe { std::mem::zeroed() },
            active: false,
        };

        // SAFETY: libc termios calls are checked for errors and only applied to STDIN when it is a TTY.
        unsafe {
            // Piped/redirected stdin has no echo to suppress and no terminal
            // state to restore, so there is nothing to do -- and nothing to
            // fail closed on.
            if libc::isatty(libc::STDIN_FILENO) == 0 {
                return Ok(guard);
            }
            // Shells can restore cooked mode while a job is suspended. Flag
            // its continuation so the KEY loop disables echo again before
            // reading. Hook SIGCONT *before* entering raw mode: a stop landing
            // between the two would otherwise resume in cooked mode with
            // nothing flagged. From here stdin *is* a terminal, so a failure
            // to establish raw mode would leave ECHO on and print the KEY into
            // the scrollback: refuse rather than read the KEY in the clear.
            TERMINAL_CONTINUED.store(false, std::sync::atomic::Ordering::Relaxed);
            let mut action: libc::sigaction = std::mem::zeroed();
            action.sa_sigaction = note_terminal_continue as *const () as libc::sighandler_t;
            action.sa_flags = 0;
            libc::sigemptyset(&mut action.sa_mask);
            if libc::sigaction(libc::SIGCONT, &action, &mut guard.old_continue_action) != 0 {
                return Err(terminal_mode_error());
            }

            // Started in the background (`jdvrif recover img.jpg &`), the
            // terminal holds the shell's line-editor modes (no ICANON, no
            // ECHO), which tcgetattr would happily report: restoring those
            // after `fg` would leave the terminal raw and silent. Wait for
            // the foreground first, then take the settings to restore.
            let captured = wait_for_terminal_foreground().and_then(|()| {
                if libc::tcgetattr(libc::STDIN_FILENO, &mut guard.old) != 0 {
                    return Err(terminal_mode_error());
                }
                // A cancellation landing after the wait, before raw mode.
                #[cfg(test)]
                if SNAPSHOT_CANCEL.swap(false, std::sync::atomic::Ordering::Relaxed) {
                    libc::raise(libc::SIGTERM);
                }
                Ok(())
            });
            if let Err(error) = captured {
                libc::sigaction(libc::SIGCONT, &guard.old_continue_action, std::ptr::null_mut());
                return Err(error);
            }
            // The wait's own resume is not one the read loop has to answer.
            TERMINAL_CONTINUED.store(false, std::sync::atomic::Ordering::Relaxed);
            guard.raw = guard.old;
            guard.raw.c_lflag &= !(libc::ICANON | libc::ECHO);
            // In canonical mode the kernel ignores VMIN/VTIME, so whatever an
            // earlier program left there only bites once ICANON is cleared:
            // VMIN > 1 keeps pselect from reporting a single keystroke, and
            // VMIN = VTIME = 0 makes a stale-readiness read return 0 (EOF)
            // instead of EAGAIN. One byte, no timer, is what the loop expects.
            guard.raw.c_cc[libc::VMIN] = 1;
            guard.raw.c_cc[libc::VTIME] = 0;

            // Restore on every exit from here, even if verification fails: a
            // tcsetattr that "succeeded" may still have changed something.
            // Drop restores both the terminal and the SIGCONT action.
            guard.active = true;
            guard.apply_raw()?;
        }

        Ok(guard)
    }

    /// Stdin is a terminal, now in raw mode.
    pub(crate) fn is_terminal(&self) -> bool {
        self.active
    }

    /// POSIX tcsetattr reports success if *any* requested change took
    /// effect, so read the settings back and refuse unless all of them did.
    /// A stop between the set and the read-back lets the shell restore cooked
    /// mode, so try again a few times rather than abort an entry the user
    /// merely suspended; a terminal that truly refuses keeps refusing. (The
    /// SIGCONT flag is not consulted here: its handler may run on another
    /// thread after this one has already resumed.)
    fn apply_raw(&self) -> Result<(), String> {
        // A cancellation that arrived since the last check ends entry here,
        // before the terminal is switched: the set itself may block.
        crate::signal::check_cancellation()?;
        const ATTEMPTS: usize = 4;
        for _ in 0..ATTEMPTS {
            if set_terminal(&self.raw, libc::TCSAFLUSH, OnCancellation::Stop) != 0 {
                // Interrupted by a cancellation signal: cancel, as the read
                // loop would. Interrupted throughout otherwise: a fault.
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    crate::signal::check_cancellation()?;
                }
                return Err(terminal_mode_error());
            }
            // SAFETY: applied is a plain C struct that tcgetattr fills before use.
            let applied = unsafe {
                #[cfg(test)]
                inject_raw_stop(1);
                let mut applied: libc::termios = std::mem::zeroed();
                if libc::tcgetattr(libc::STDIN_FILENO, &mut applied) != 0 {
                    return Err(terminal_mode_error());
                }
                #[cfg(test)]
                inject_raw_stop(2);
                applied
            };
            if applied.c_lflag & (libc::ICANON | libc::ECHO) == 0
                && applied.c_cc[libc::VMIN] == 1
                && applied.c_cc[libc::VTIME] == 0
            {
                return Ok(());
            }
        }
        Err(terminal_mode_error())
    }

    /// Returns true if raw mode was re-applied. The TCSAFLUSH discards any
    /// input pselect may have just reported, so the caller must wait again.
    /// A job resumed in the background (Ctrl+Z, then `bg`) leaves the resume
    /// pending instead: tcsetattr would stop it on SIGTTOU while the read
    /// loop has SIGTERM blocked, and `kill %1` could not end it. The caller
    /// waits, with cancellation unblocked, until `fg` sends another SIGCONT.
    /// (SIGTSTP is blocked here too, so a Ctrl+Z cannot move the job to the
    /// background between the check and the set.)
    ///
    /// The read loop keeps cancellation masked outside pselect, but the set
    /// runs with it deliverable again (`caller_mask`, the mask from before the
    /// loop blocked it): TCSAFLUSH can wait indefinitely on output held back
    /// by XOFF (Ctrl+S), and the foreground can still be lost between the
    /// check and the set (SIGSTOP, or another process's tcsetpgrp), stopping
    /// it on SIGTTOU. Either way one Ctrl+C or `kill %1` must end it. SIGTSTP
    /// and SIGCONT stay blocked, so a Ctrl+Z still waits for pselect.
    pub(crate) fn reapply_after_continue(&self, caller_mask: &libc::sigset_t) -> Result<bool, String> {
        if !self.awaiting_foreground() || !in_terminal_foreground() {
            return Ok(false);
        }
        TERMINAL_CONTINUED.store(false, std::sync::atomic::Ordering::Relaxed);
        let _window = CancellationWindow::open(caller_mask);
        crate::signal::check_cancellation()?;
        self.apply_raw()?;
        Ok(true)
    }

    /// Handles the next wait as a resume: raw mode is re-applied first.
    pub(crate) fn note_resume(&self) {
        if self.active {
            TERMINAL_CONTINUED.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// A resume has not yet been followed by raw mode, or the terminal now
    /// belongs to another process group: never read until raw mode is back.
    /// The foreground can be lost without a stop (another process's
    /// tcsetpgrp; a start in the background with SIGTTOU ignored; SIGSTOP and
    /// `bg` while SIGCONT is blocked), and a read from the background stops on
    /// SIGTTIN -- with stdin's O_NONBLOCK on the open file description the
    /// shell shares, and cancellation masked, so `kill %1` could not end it.
    /// Whoever had the terminal meanwhile may have changed its settings, so
    /// the return to the foreground is handled as a resume.
    pub(crate) fn awaiting_foreground(&self) -> bool {
        if !self.active {
            return false;
        }
        if !in_terminal_foreground() {
            TERMINAL_CONTINUED.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        TERMINAL_CONTINUED.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// Unblocks, for its lifetime, the cancellation signals the caller's mask
/// left deliverable; one already pending is handled as it is unblocked.
struct CancellationWindow {
    saved: libc::sigset_t,
    opened: bool,
}

impl CancellationWindow {
    fn open(caller_mask: &libc::sigset_t) -> Self {
        // SAFETY: sigset operations on initialized locals; pthread_sigmask
        // changes only this thread's mask and saves the previous one.
        unsafe {
            let mut cancellation: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut cancellation);
            for signal_number in [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM] {
                if libc::sigismember(caller_mask, signal_number) == 0 {
                    libc::sigaddset(&mut cancellation, signal_number);
                }
            }
            let mut saved: libc::sigset_t = std::mem::zeroed();
            let opened = libc::pthread_sigmask(libc::SIG_UNBLOCK, &cancellation, &mut saved) == 0;
            Self { saved, opened }
        }
    }
}

impl Drop for CancellationWindow {
    fn drop(&mut self) {
        if self.opened {
            // SAFETY: restores exactly the mask saved by open on this thread.
            unsafe {
                libc::pthread_sigmask(libc::SIG_SETMASK, &self.saved, std::ptr::null_mut());
            }
        }
    }
}

impl Drop for TermiosGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        // SAFETY: the previous SIGCONT action was captured on installation.
        unsafe {
            libc::sigaction(
                libc::SIGCONT,
                &self.old_continue_action,
                std::ptr::null_mut(),
            );
        }
        restore_terminal(&self.old);
    }
}
