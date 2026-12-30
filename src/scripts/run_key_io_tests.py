#!/usr/bin/env python3
"""Isolated probes for the Rust test executable's input and terminal guards."""
import fcntl
import os
import pathlib
import pty
import resource
import select
import signal
import subprocess
import sys
import tempfile
import termios
import time

test_binary = str(pathlib.Path(sys.argv[1]).resolve())
key_command = [test_binary, "--exact", "decrypt::key_input::tests::key_process_probe", "--nocapture"]
read_command = [test_binary, "--exact", "common::tests::bounded_read_process_probe", "--nocapture"]


def key_env(mode):
    return dict(os.environ, JDVRIF_KEY_PROBE=mode)


def finish(proc):
    if proc.poll() is None:
        proc.kill()
    proc.communicate(timeout=5)


def wait_for(proc, fd, condition):
    output = bytearray()
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if condition(output):
            return bytes(output)
        readable, _, _ = select.select([fd], [], [], 0.02)
        if readable:
            output.extend(os.read(fd, 4096))
        if proc.poll() is not None:
            break
    if condition(output):  # the last read may have raced the child's exit
        return bytes(output)
    raise AssertionError(f"timed out waiting for child: {output!r}")


with tempfile.TemporaryDirectory(prefix="jdvrif-rust-read-") as work:
    image = pathlib.Path(work) / "input.jpg"
    for size, limit, expected in (
        (32, 32, b"read 32 bytes"),
        (32, 31, b"bounded read rejected"),
        (32, 0, b"bounded read rejected"),
        (512 * 1024 * 1024, 20 * 1024 * 1024, b"bounded read rejected"),
    ):
        with image.open("wb") as stream:
            stream.truncate(size)
        result = subprocess.run(
            read_command, env=dict(os.environ, JDVRIF_READ_PROBE=str(image), JDVRIF_READ_LIMIT=str(limit)),
            capture_output=True, timeout=10,
            preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_AS, (128 * 1024 * 1024,) * 2),
        )
        assert result.returncode == 0 and expected in result.stdout, result
print("[PASS] opened-file read accepts exact limit and rejects before allocation")

for mode, data in (("pending", b""), ("wait-race", b""),
                   ("ready-race", b"1"), ("drained-race", b"1")):
    proc = subprocess.Popen(key_command, env=key_env(mode), stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        if data:
            proc.stdin.write(data)
            proc.stdin.flush()
        # Hold the pipe open: EOF would hide a blocking read in the race cases.
        proc.wait(timeout=5)
        stdout, stderr = proc.communicate(timeout=5)
        assert proc.returncode == 0 and b"cancelled SIGINT" in stdout, (stdout, stderr)
    finally:
        finish(proc)
print("[PASS] pending and race-window cancellation restores flags and signal masks")

# Pre-v10 decimal PINs are no longer accepted.
for entered in (b"1234\n", b"18446744073709551615\n", b"15753985819510608748\n",
                b"0\n", b"0123\n", b"12O4\n", b"***1234***\n"):
    result = subprocess.run(key_command, env=key_env("key-invalid"), input=entered,
                            capture_output=True, timeout=5)
    assert result.returncode == 0 and b"invalid KEY rejected" in result.stdout, result
print("[PASS] decimal pre-v10 PINs are rejected as malformed KEYs")

# 128-bit KEYs (D2/D3). Test vector: secret 00..0f.
KEY128 = "112d-rXXU-ifSr-RnXL-GbXg-8Egs"
KEY128_HEX = b"v128 000102030405060708090a0b0c0d0e0f"
for entered in (KEY128, KEY128.replace("-", ""), KEY128.replace("-", " "),
                " " + KEY128 + "\t",
                KEY128 + "---",                        # 32 keystrokes: at the cap
                KEY128[:5] + "x\b" + KEY128[5:],       # corrected stray key
                "-" + KEY128.replace("-", "")[:7] + "-" + KEY128.replace("-", "")[7:]):
    result = subprocess.run(key_command, env=key_env("key"), input=(entered + "\n").encode(),
                            capture_output=True, timeout=5)
    assert result.returncode == 0 and b"parsed " + KEY128_HEX + b"\n" in result.stdout, (entered, result)
for entered in (KEY128[:-1],                            # 23 characters
                KEY128[:-1] + "0",                      # '0' is not Base58
                KEY128.replace("r", "l", 1),            # 'l' is not Base58
                KEY128 + "----",                        # 33 keystrokes: over the cap
                "YcVf-xkQb-6JRz-qk5k-F2tN-LwUM",        # body is 2^128
                "1111-1111-1111-1111-1111-11xx",        # all-zero secret
                " " * 5000):                            # non-TTY byte cap
    result = subprocess.run(key_command, env=key_env("key-invalid"), input=(entered + "\n").encode(),
                            capture_output=True, timeout=5)
    assert result.returncode == 0 and b"invalid KEY rejected" in result.stdout, (entered, result)
print("[PASS] 128-bit KEY parsing, separators, cap and malformed input")

# key_io_typo: a check-pair mismatch is a typo, reported before any KDF work.
for entered in (KEY128[:-1] + "t", "112D" + KEY128[4:], KEY128.replace("GbXg", "GbXh")):
    result = subprocess.run(key_command, env=key_env("key-typo"), input=(entered + "\n").encode(),
                            capture_output=True, timeout=5)
    assert result.returncode == 0 and b"typo KEY rejected" in result.stdout, (entered, result)
print("[PASS] key_io_typo: check-pair mismatch gives KEY_CHECK_ERROR")

# key_io_backspace: on a terminal the dash is a stored, echoed keystroke, so
# "XXXX-" then one backspace removes the dash, not the fourth character.
master, slave = pty.openpty()
proc = subprocess.Popen(key_command, env=key_env("key"), stdin=slave, stdout=slave,
                        stderr=slave, close_fds=True, start_new_session=True)
try:
    output = bytearray(wait_for(proc, master, lambda data: (b"KEY: " in data or b"KEY: " in data) and not
                                (termios.tcgetattr(slave)[3] & (termios.ECHO | termios.ICANON))))
    for key in KEY128[:4] + "-" + "\x7f" + "-" + KEY128[5:] + "\r":
        os.write(master, key.encode())
        time.sleep(0.005)
    output.extend(wait_for(proc, master, lambda data: b"parsed " in data and b"\n" in
                           data[data.find(b"parsed "):]))
    proc.wait(timeout=5)
    assert proc.returncode == 0, proc.returncode
finally:
    if proc.poll() is None:
        proc.kill()
        proc.wait(timeout=5)
    os.close(master)
    os.close(slave)
text = bytes(output)
echo = text[text.find(b"KEY: ") + 5:]
assert echo.startswith(b"****-\b \b-****-****-****-****-****"), echo[:60]
assert KEY128.encode() not in text and KEY128.replace("-", "").encode() not in text, text
assert b"parsed " + KEY128_HEX in text, text
print("[PASS] key_io_backspace: dash echoed as '-', backspace erases the dash")

# Interactive stdin with redirected stdout: prompt and masked echo go to the
# terminal (stderr / /dev/tty), never polluting redirected stdout.
master, slave = pty.openpty()
before = termios.tcgetattr(slave)
proc = subprocess.Popen(key_command, env=key_env("key"), stdin=slave, stdout=subprocess.PIPE,
                        stderr=slave, close_fds=True, start_new_session=True)
try:
    wait_for(proc, master, lambda data: b"KEY: " in data and not
             (termios.tcgetattr(slave)[3] & (termios.ECHO | termios.ICANON)))
    os.write(master, (KEY128[:-1] + "x\b" + KEY128[-1] + "\n").encode())
    tty_out = wait_for(proc, master, lambda data: b"****-****-****-****-****-****\x08 \x08*" in data)
    stdout_bytes, _ = proc.communicate(timeout=5)
    assert proc.returncode == 0, (proc.returncode, stdout_bytes, tty_out)
    assert b"parsed " + KEY128_HEX + b"\n" in stdout_bytes, stdout_bytes
    assert b"KEY: " not in stdout_bytes and b"****" not in stdout_bytes and b"\x08" not in stdout_bytes, stdout_bytes
    assert termios.tcgetattr(slave) == before
finally:
    finish(proc)
    os.close(master)
    os.close(slave)
print("[PASS] interactive KEY entry keeps redirected stdout free of prompt and echo bytes")

for action in ("interrupt", "suspend"):
    master, slave = pty.openpty()
    before = termios.tcgetattr(slave)
    before_flags = fcntl.fcntl(slave, fcntl.F_GETFL)
    proc = subprocess.Popen(key_command, env=key_env("key"), stdin=slave, stdout=slave,
                            stderr=slave, process_group=0, close_fds=True)
    try:
        wait_for(proc, master, lambda data: (b"KEY: " in data or b"KEY: " in data) and not
                 (termios.tcgetattr(slave)[3] & (termios.ECHO | termios.ICANON)))
        if action == "interrupt":
            os.kill(proc.pid, signal.SIGINT)
        else:
            os.kill(proc.pid, signal.SIGTSTP)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                pid, status = os.waitpid(proc.pid, os.WUNTRACED | os.WNOHANG)
                if pid:
                    assert os.WIFSTOPPED(status), status
                    break
                time.sleep(0.01)
            else:
                raise AssertionError("KEY reader did not suspend")
            assert fcntl.fcntl(slave, fcntl.F_GETFL) == before_flags
            # Emulate shell restoration of cooked terminal mode while stopped.
            termios.tcsetattr(slave, termios.TCSANOW, before)
            os.kill(proc.pid, signal.SIGCONT)
            wait_for(proc, master, lambda _: not
                     (termios.tcgetattr(slave)[3] & (termios.ECHO | termios.ICANON)))
            os.write(master, (KEY128 + "\n").encode())
        proc.wait(timeout=5)
        assert proc.returncode == 0, proc.returncode
        assert termios.tcgetattr(slave) == before
        assert fcntl.fcntl(slave, fcntl.F_GETFL) == before_flags
    finally:
        if proc.poll() is None:
            os.kill(proc.pid, signal.SIGCONT)
            proc.kill()
            proc.wait(timeout=5)
        os.close(master)
        os.close(slave)
print("[PASS] KEY interruption and suspend/resume restore terminal state")

# Canonical mode ignores VMIN/VTIME, so values left by an earlier program
# survive until KEY entry clears ICANON. VMIN > 1 would withhold readiness for
# the last keystrokes; VMIN = VTIME = 0 lets a stale read report EOF.
for vmin in (4, 0):
    master, slave = pty.openpty()
    stale = termios.tcgetattr(slave)
    stale[6][termios.VMIN] = vmin
    stale[6][termios.VTIME] = 0
    termios.tcsetattr(slave, termios.TCSANOW, stale)
    before = termios.tcgetattr(slave)
    proc = subprocess.Popen(key_command, env=key_env("key"), stdin=slave, stdout=slave,
                            stderr=slave, process_group=0, close_fds=True)
    try:
        wait_for(proc, master, lambda data: b"KEY: " in data and not
                 (termios.tcgetattr(slave)[3] & (termios.ECHO | termios.ICANON)))
        os.write(master, (KEY128 + "\n").encode())
        output = wait_for(proc, master, lambda data: b"parsed " in data and b"\n" in
                          data[data.find(b"parsed "):])
        assert b"parsed " + KEY128_HEX in output, output
        proc.wait(timeout=5)
        assert proc.returncode == 0, proc.returncode
        assert termios.tcgetattr(slave) == before
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        os.close(master)
        os.close(slave)
print("[PASS] KEY entry ignores stale VMIN/VTIME left by earlier programs")

# A stop landing as raw mode is entered -- before the settings are read back,
# or after but before the first read -- must still have its continue noticed:
# the shell restores cooked mode meanwhile.
# The re-apply after a resume runs inside the read loop, where cancellation is
# otherwise masked outside pselect. A set there interrupted by SIGTERM (as when
# held by XOFF) must cancel at once, not retry with the signal still blocked.
# One landing just before raw mode is entered cancels without entering it.
# The restore while unwinding must not wait on output held by XOFF again.
for mode, sets in (("reapply-cancel", 2), ("snapshot-cancel", 0), ("xoff-cancel", 1)):
    master, slave = pty.openpty()
    proc = subprocess.Popen(key_command, stdin=slave, stdout=slave, stderr=slave,
                            env=key_env(mode), process_group=0, close_fds=True)
    try:
        output = wait_for(proc, master, lambda data: b"test result" in data)
        proc.wait(timeout=10)
        assert proc.returncode == 0, (mode, proc.returncode, output)
        assert f"cancelled SIGTERM after {sets} raw-mode sets".encode() in output, (mode, output)
    finally:
        finish(proc)
        os.close(master)
        os.close(slave)
print("[PASS] a cancellation interrupting the re-applied raw-mode set, or landing just "
      "before raw mode, cancels without retrying")

# The restore never waits for output to drain, so output held back by XOFF
# cannot hang it after a KEY is read either.
master, slave = pty.openpty()
before = termios.tcgetattr(slave)
proc = subprocess.Popen(key_command, env=key_env("xoff-restore"), stdin=slave, stdout=slave,
                        stderr=slave, process_group=0, close_fds=True)
try:
    wait_for(proc, master, lambda data: b"KEY: " in data and not
             (termios.tcgetattr(slave)[3] & (termios.ECHO | termios.ICANON)))
    os.write(master, (KEY128 + "\n").encode())
    output = wait_for(proc, master, lambda data: b"test result" in data)
    assert b"parsed " + KEY128_HEX in output, output
    proc.wait(timeout=5)
    assert proc.returncode == 0, proc.returncode
    assert termios.tcgetattr(slave) == before
finally:
    finish(proc)
    os.close(master)
    os.close(slave)
print("[PASS] restoring the terminal never waits on output held back by XOFF")

# KEY characters typed but not yet read when entry is cancelled are discarded,
# not left for the shell to read (and echo) as a command.
master, slave = pty.openpty()
before = termios.tcgetattr(slave)
proc = subprocess.Popen(key_command, env=key_env("typeahead-cancel"), stdin=slave, stdout=slave,
                        stderr=slave, process_group=0, close_fds=True)
try:
    wait_for(proc, master, lambda data: b"KEY: " in data and not
             (termios.tcgetattr(slave)[3] & (termios.ECHO | termios.ICANON)))
    os.write(master, b"112d-rXXU\n")
    output = wait_for(proc, master, lambda data: b"test result" in data)
    assert b"cancelled SIGTERM" in output, output
    proc.wait(timeout=5)
    assert proc.returncode == 0, proc.returncode
    assert termios.tcgetattr(slave) == before
    os.set_blocking(slave, False)
    try:
        left = os.read(slave, 4096)
    except BlockingIOError:
        left = b""
    assert left == b"", f"typed-ahead KEY left for the shell: {left!r}"
finally:
    finish(proc)
    os.close(master)
    os.close(slave)
print("[PASS] a cancelled KEY entry discards typed-ahead KEY characters")

# A terminal that fails every read (hung up) is a read error, not a resume to
# retry for ever.
master, slave = pty.openpty()
proc = subprocess.Popen(key_command, env=key_env("key-eio"), stdin=slave, stdout=slave,
                        stderr=slave, process_group=0, close_fds=True)
try:
    wait_for(proc, master, lambda data: b"KEY: " in data and not
             (termios.tcgetattr(slave)[3] & (termios.ECHO | termios.ICANON)))
    os.write(master, b"1")  # one EIO is retried as a resume, which flushes it
    time.sleep(0.5)
    os.write(master, b"2")
    output = wait_for(proc, master, lambda data: b"test result" in data)
    assert b"Read Error after repeated EIO" in output, output
    proc.wait(timeout=5)
    assert proc.returncode == 0, proc.returncode
finally:
    finish(proc)
    os.close(master)
    os.close(slave)
print("[PASS] a terminal failing every read ends KEY entry with a read error")

# Echo output held back by XOFF (Ctrl+S): a stop and resume while the echo
# waits interrupts its write (SIGCONT is hooked without SA_RESTART). Entry must
# carry on and read the KEY once output resumes (Ctrl+Q), and one SIGTERM must
# end it while output is still held, not wait for Ctrl+Q.
def held_echo(cancel):
    master, slave = pty.openpty()
    before = termios.tcgetattr(slave)
    # The SIGTERM must interrupt the probe thread's write, as it would the
    # CLI's only thread: exec with it blocked, and let the probe unblock it.
    proc = subprocess.Popen(key_command, env=dict(key_env("key"), JDVRIF_KEY_PROBE_OWN_SIGNALS="1"),
                            stdin=slave, stdout=slave, stderr=slave, process_group=0,
                            close_fds=True,
                            preexec_fn=lambda: signal.pthread_sigmask(
                                signal.SIG_BLOCK, {signal.SIGHUP, signal.SIGINT,
                                                   signal.SIGQUIT, signal.SIGTERM}))
    try:
        wait_for(proc, master, lambda data: b"KEY: " in data and not
                 (termios.tcgetattr(slave)[3] & (termios.ECHO | termios.ICANON)))
        os.write(master, KEY128.encode())
        wait_for(proc, master, lambda data: b"****-****-****-****-****-****" in data)
        os.write(master, b"\x13")  # Ctrl+S
        time.sleep(0.2)
        os.write(master, b"\n")
        time.sleep(0.5)  # the final newline's echo is now waiting
        if cancel:
            os.kill(proc.pid, signal.SIGTERM)
            proc.wait(timeout=5)
            assert proc.returncode == -signal.SIGTERM, proc.returncode
        else:
            os.kill(proc.pid, signal.SIGSTOP)
            _, status = os.waitpid(proc.pid, os.WUNTRACED)
            assert os.WIFSTOPPED(status), status
            os.kill(proc.pid, signal.SIGCONT)
            time.sleep(0.2)
            os.write(master, b"\x11")  # Ctrl+Q
            output = wait_for(proc, master, lambda data: b"test result" in data)
            assert b"parsed " + KEY128_HEX in output, output
            proc.wait(timeout=5)
            assert proc.returncode == 0, proc.returncode
        assert termios.tcgetattr(slave)[3] == before[3]
    finally:
        if proc.poll() is None:
            os.write(master, b"\x11")
        finish(proc)
        os.close(master)
        os.close(slave)


held_echo(cancel=False)
held_echo(cancel=True)
print("[PASS] KEY echo held by XOFF survives a stop and resume, and one SIGTERM ends it")

for stop_mode in ("stop-after-raw", "stop-after-verify"):
    master, slave = pty.openpty()
    before = termios.tcgetattr(slave)
    proc = subprocess.Popen(key_command, env=key_env(stop_mode), stdin=slave, stdout=slave,
                            stderr=slave, process_group=0, close_fds=True)
    try:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            pid, status = os.waitpid(proc.pid, os.WUNTRACED | os.WNOHANG)
            if pid:
                assert os.WIFSTOPPED(status), status
                break
            time.sleep(0.01)
        else:
            raise AssertionError(f"{stop_mode}: KEY reader did not stop")
        # Emulate shell restoration of cooked terminal mode while stopped.
        termios.tcsetattr(slave, termios.TCSANOW, before)
        os.kill(proc.pid, signal.SIGCONT)
        wait_for(proc, master, lambda data: b"KEY: " in data and not
                 (termios.tcgetattr(slave)[3] & (termios.ECHO | termios.ICANON)))
        os.write(master, (KEY128 + "\n").encode())
        output = wait_for(proc, master, lambda data: b"parsed " in data and b"\n" in
                          data[data.find(b"parsed "):])
        assert KEY128.encode() not in output, (stop_mode, output)
        assert b"parsed " + KEY128_HEX in output, (stop_mode, output)
        proc.wait(timeout=5)
        assert proc.returncode == 0, (stop_mode, proc.returncode)
        assert termios.tcgetattr(slave) == before, stop_mode
    finally:
        if proc.poll() is None:
            os.kill(proc.pid, signal.SIGCONT)
            proc.kill()
            proc.wait(timeout=5)
        os.close(master)
        os.close(slave)
print("[PASS] stop while entering raw mode still re-applies raw mode")

# Job control at the KEY prompt, from a real controlling terminal: a forked
# session leader plays the shell.
#   ctrl-z-kill: Ctrl+Z, then `kill %1`. The shell takes the terminal back and
#     sends SIGTERM and SIGCONT. The job must end, not stop again on SIGTTOU by
#     restoring terminal settings from the background.
#   bg-kill: Ctrl+Z, `bg`, then `kill %1`. Resumed in the background, the job
#     must not try to re-enter raw mode (SIGTTOU would stop it with SIGTERM
#     blocked), so one SIGTERM ends it.
#   bg-fg: Ctrl+Z, `bg`, then `fg`. It waits in the background without
#     stopping, and on `fg` re-enters raw mode and reads the KEY unechoed.
#   start-bg-kill: started in the background, the job stops on SIGTTOU
#     before touching the terminal; one `kill %1` must end it.
#   start-bg-tostop-kill: started in the background with `stty tostop`, the
#     job stops on SIGTTOU writing the prompt; one `kill %1` must end it, not
#     leave it stopped again by a retried write or the wait for the foreground.
#   start-bg-fg: started in the background while the shell's line editor
#     has the terminal raw; after `fg` (the shell restores cooked mode) the
#     job reads the KEY unechoed and restores cooked mode, not the editor's.
# None may leave the shell's terminal settings changed.
CANCELLATION_SIGNALS = {signal.SIGHUP, signal.SIGINT, signal.SIGQUIT, signal.SIGTERM}


#   lost-fg-kill / lost-fg-fg: while the job reads, the shell takes the
#     terminal back without stopping it (tcsetpgrp) and the user types into
#     the shell. The job must wait instead of reading -- the read would stop
#     it on SIGTTIN with O_NONBLOCK left on the shared terminal and SIGTERM
#     masked -- then end on one kill, or re-enter raw mode on fg.
#   read-lost-fg-fg: the foreground is lost between readiness and the read
#     itself: the read must not stop on SIGTTIN either.
#   blip-fg / blip-cont-fg: the foreground is lost for that read only (EIO)
#     and is back -- with the pending SIGCONT of `fg`, or without one, as
#     after another process's tcsetpgrp -- before the read's error is looked
#     at. That is a resume, not a read error: the KEY is still read.
def job_control(scenario):
    status_read, status_write = os.pipe()
    shell = os.fork()
    if shell == 0:
        os.close(status_read)
        try:
            os.setsid()
            master, slave = pty.openpty()
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
            signal.signal(signal.SIGTTOU, signal.SIG_IGN)
            if scenario == "start-bg-tostop-kill":
                modes = termios.tcgetattr(slave)
                modes[3] |= termios.TOSTOP
                termios.tcsetattr(slave, termios.TCSANOW, modes)
            shell_modes = termios.tcgetattr(slave)
            if scenario == "start-bg-fg":
                # The line editor's modes, as readline sets them at a prompt.
                editor_modes = termios.tcgetattr(slave)
                editor_modes[3] &= ~(termios.ECHO | termios.ICANON)
                termios.tcsetattr(slave, termios.TCSANOW, editor_modes)
            job = os.fork()
            if job == 0:
                os.setpgid(0, 0)
                for fd in (0, 1, 2):
                    os.dup2(slave, fd)
                probe_mode = {"read-lost-fg-fg": "key-lose-fg", "blip-fg": "key-blip-fg",
                              "blip-cont-fg": "key-blip-cont"}.get(scenario, "key")
                if scenario == "start-bg-tostop-kill":
                    # libtest's own lines would stop it before the prompt: the
                    # probe points stdout back at the terminal itself.
                    probe_mode = "key-tostop"
                    os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
                signal.signal(signal.SIGTTOU, signal.SIG_DFL)
                # libtest runs the probe on a worker thread. Exec with the
                # cancellation signals blocked, which every libtest thread
                # inherits, and let the probe unblock them on its own thread:
                # it alone then takes a SIGTERM, as the single-threaded CLI
                # does at the KEY prompt.
                signal.pthread_sigmask(signal.SIG_BLOCK, CANCELLATION_SIGNALS)
                os.execve(key_command[0], key_command,
                          dict(key_env(probe_mode), JDVRIF_KEY_PROBE_OWN_SIGNALS="1"))
            os.setpgid(job, job)

            def wait_stopped():
                _, status = os.waitpid(job, os.WUNTRACED)
                assert os.WIFSTOPPED(status), status
                return os.WSTOPSIG(status)

            def raw_mode():
                return not termios.tcgetattr(slave)[3] & (termios.ECHO | termios.ICANON)

            def wait_raw():
                deadline = time.monotonic() + 10
                while not raw_mode():
                    if time.monotonic() > deadline:
                        raise AssertionError("KEY reader never entered raw mode")
                    time.sleep(0.01)

            def take_terminal_back():
                os.tcsetpgrp(slave, os.getpgrp())
                modes = termios.tcgetattr(slave)
                modes[3] |= termios.ECHO | termios.ICANON
                termios.tcsetattr(slave, termios.TCSANOW, modes)
                # Read back: tcgetattr reports VMIN/VTIME as ints or bytes
                # depending on ICANON, so compare like with like.
                return termios.tcgetattr(slave)

            if scenario.startswith("start-bg"):
                assert wait_stopped() == signal.SIGTTOU, "expected a SIGTTOU stop"
                if scenario == "start-bg-fg":
                    shell_modes = take_terminal_back()
                else:
                    assert termios.tcgetattr(slave) == shell_modes, "raw mode set from the background"
            elif scenario.startswith("blip"):
                os.tcsetpgrp(slave, job)
                wait_raw()
                os.write(master, b"x")  # the read it wakes fails with EIO
                time.sleep(0.5)
                pid, status = os.waitpid(job, os.WUNTRACED | os.WNOHANG)
                if pid:
                    raise AssertionError(
                        f"after the foreground blip: stopped by signal {os.WSTOPSIG(status)}"
                        if os.WIFSTOPPED(status) else f"after the foreground blip: ended {status}")
                shell_modes = take_terminal_back()
            elif "lost-fg" in scenario:
                os.tcsetpgrp(slave, job)
                wait_raw()
                if scenario.startswith("lost-fg"):
                    shell_modes = take_terminal_back()
                    os.write(master, b"ls\n")  # typed at the shell's prompt
                else:
                    os.write(master, b"x")  # the job gives the terminal away on seeing it
                    deadline = time.monotonic() + 5
                    while os.tcgetpgrp(slave) != os.getpgrp():
                        if time.monotonic() > deadline:
                            raise AssertionError("the job never lost the foreground")
                        time.sleep(0.01)
                    shell_modes = take_terminal_back()
                time.sleep(0.5)
                pid, status = os.waitpid(job, os.WUNTRACED | os.WNOHANG)
                if pid:
                    raise AssertionError(
                        f"after losing the foreground: stopped by signal {os.WSTOPSIG(status)}"
                        if os.WIFSTOPPED(status) else f"after losing the foreground: ended {status}")
                assert not fcntl.fcntl(slave, fcntl.F_GETFL) & os.O_NONBLOCK, \
                    "O_NONBLOCK left on the shell's terminal"
                assert termios.tcgetattr(slave) == shell_modes, "changed the terminal in the background"
            else:
                os.tcsetpgrp(slave, job)
                wait_raw()
                os.kill(job, signal.SIGTSTP)
                wait_stopped()
                shell_modes = take_terminal_back()
                if scenario != "ctrl-z-kill":
                    os.kill(job, signal.SIGCONT)  # bg
                    time.sleep(0.5)
                    pid, status = os.waitpid(job, os.WUNTRACED | os.WNOHANG)
                    if pid:
                        raise AssertionError(
                            f"after bg: stopped by signal {os.WSTOPSIG(status)}"
                            if os.WIFSTOPPED(status) else f"after bg: ended {status}")
                    assert termios.tcgetattr(slave) == shell_modes, "bg changed the terminal"

            if scenario.endswith("-fg"):
                os.tcsetpgrp(slave, job)
                os.kill(job, signal.SIGCONT)  # fg
                wait_raw()
                os.write(master, b"112d-rXXU-ifSr-RnXL-GbXg-8Egs\n")
                _, status = os.waitpid(job, 0)
                os.tcsetpgrp(slave, os.getpgrp())
                output = b""
                while select.select([master], [], [], 0.1)[0]:
                    try:
                        chunk = os.read(master, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    output += chunk
                if not (os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0):
                    outcome = f"KEY read after fg failed: {status} {output!r}"
                elif b"parsed v128 000102" not in output or b"112d-rXXU" in output:
                    outcome = f"KEY after fg not read unechoed: {output!r}"
                elif termios.tcgetattr(slave) != shell_modes:
                    outcome = "changed the shell's terminal settings"
                else:
                    outcome = "ok"
            else:
                os.kill(job, signal.SIGTERM)
                os.kill(job, signal.SIGCONT)
                outcome = "did not finish"
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    pid, status = os.waitpid(job, os.WUNTRACED | os.WNOHANG)
                    if pid:
                        if os.WIFSTOPPED(status):
                            outcome = f"stopped again by signal {os.WSTOPSIG(status)}"
                        elif termios.tcgetattr(slave) != shell_modes:
                            outcome = "changed the shell's terminal settings"
                        else:
                            outcome = "ok"
                        break
                    time.sleep(0.01)
            os.write(status_write, outcome.encode())
        except BaseException as error:
            os.write(status_write, f"harness error: {error!r}".encode())
        try:
            os.kill(job, signal.SIGKILL)
            os.waitpid(job, 0)
        except Exception:
            pass
        os._exit(0)
    os.close(status_write)
    os.waitpid(shell, 0)
    outcome = os.read(status_read, 4096).decode()
    assert outcome == "ok", f"KEY reader, {scenario}: {outcome}"


for scenario in ("ctrl-z-kill", "bg-kill", "bg-fg", "start-bg-kill", "start-bg-tostop-kill",
                 "start-bg-fg", "lost-fg-kill", "lost-fg-fg", "read-lost-fg-fg", "blip-fg",
                 "blip-cont-fg"):
    job_control(scenario)
print("[PASS] a KEY reader suspended, backgrounded or started in the background "
      "ends on one kill %1, waits in the background, and resumes on fg")

