//! sodiumoxide-shaped API implemented over `alkali`.
//!
//! The rest of the crate calls these names exactly as it called sodiumoxide's,
//! so migrating a file is just repointing its `use` path here. All primitives
//! bottom out in libsodium, so ciphertext is byte-identical to the C++ tool.

use crate::key_codec::RecoveryKey;
use alkali::hash::pbkdf::argon2id as ak_pbkdf;
use alkali::symmetric::cipher_stream::xchacha20poly1305 as ak_stream;
use std::ffi::CStr;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use zeroize::{Zeroize, Zeroizing};

/// Initialise libsodium (idempotent). Call once before crypto operations.
pub fn init() -> Result<(), ()> {
    alkali::require_init().map(|_| ()).map_err(|_| ())
}

pub fn memzero(buf: &mut [u8]) {
    buf.zeroize();
}

static LOCK_REPORTING_ENABLED: AtomicBool = AtomicBool::new(false);
static STRICT_LOCK_FAILURES: AtomicBool = AtomicBool::new(false);
static LOCK_FAILURE_REPORTED: AtomicBool = AtomicBool::new(false);

unsafe extern "C" {
    fn jdvrif_rs_enable_secret_memory_lock_reporting();
}

fn errno_message(error_number: libc::c_int) -> String {
    let mut buf = [0 as libc::c_char; 128];
    // SAFETY: `buf` is valid writable storage of `buf.len()` bytes; on Linux
    // `libc::strerror_r` is the XSI-compliant variant returning 0 on success.
    let rc = unsafe { libc::strerror_r(error_number, buf.as_mut_ptr(), buf.len()) };
    if rc == 0 {
        buf[buf.len() - 1] = 0;
        // SAFETY: `buf` is NUL-terminated above.
        let text = unsafe { CStr::from_ptr(buf.as_ptr()) }.to_string_lossy();
        if !text.is_empty() {
            return text.into_owned();
        }
    }
    format!("errno {error_number}")
}

/// Reports a refused `mlock`: a one-time warning, or (under strict mode) an
/// error followed by immediate `_exit(1)`. Mirrors `secret_memory_detail::noteLockFailure`
/// in C++ `common.h`. Gated on `LOCK_REPORTING_ENABLED` so unit tests that do
/// not call `install_secret_memory_lock_reporting` remain quiet.
pub(crate) fn note_lock_failure(error_number: libc::c_int) {
    if !LOCK_REPORTING_ENABLED.load(Ordering::Acquire) {
        return;
    }
    if LOCK_FAILURE_REPORTED.swap(true, Ordering::AcqRel) {
        return;
    }
    let reason = errno_message(error_number);
    let mut stderr = std::io::stderr().lock();
    if STRICT_LOCK_FAILURES.load(Ordering::Acquire) {
        let _ = write!(
            stderr,
            "\nHardening Error: The system refused to lock key memory against swapping \
             (mlock: {reason}), and JDVRIF_STRICT_HARDENING=1 requires it. Stopping; nothing was written.\n\
             Raise RLIMIT_MEMLOCK (ulimit -l) or unset JDVRIF_STRICT_HARDENING.\n\n"
        );
        let _ = stderr.flush();
        drop(stderr);
        // SAFETY: immediate termination on strict mlock refusal; nothing has been published.
        unsafe { libc::_exit(libc::EXIT_FAILURE) };
    }
    let _ = writeln!(
        stderr,
        "Warning: The system refused to lock key memory against swapping (mlock: {reason}). \
         Keys are still wiped after use. Set JDVRIF_STRICT_HARDENING=1 to stop instead."
    );
    let _ = stderr.flush();
}

#[no_mangle]
pub extern "C" fn jdvrif_rs_note_lock_failure(error_number: libc::c_int) {
    let _ = std::panic::catch_unwind(|| note_lock_failure(error_number));
}

/// Routes refused key-page locks (Rust `lock_secret_slice` and C++
/// `carrier_common::lockSecretMemory`) to the shared one-time warning, or to
/// an immediate stop under strict mode. Under strict mode, also probes one
/// page up front so a host that refuses `mlock` outright stops before reading
/// any input or prompting for a KEY.
pub(crate) fn install_secret_memory_lock_reporting(strict: bool) {
    STRICT_LOCK_FAILURES.store(strict, Ordering::Release);
    LOCK_REPORTING_ENABLED.store(true, Ordering::Release);
    // SAFETY: registers the C++ carrier lock-failure forwarding hook.
    unsafe { jdvrif_rs_enable_secret_memory_lock_reporting() };
    if strict {
        static PROBE: [u8; 1] = [0u8; 1];
        lock_secret_slice(&PROBE);
    }
}

/// Best-effort swap protection (`mlock`) for live secret slices. Mirrors C++
/// `secret_memory_detail::lockSecretRange` in `common.h`: locks whole pages
/// without calling `munlock` (since Linux `mlock`/`munlock` are page-granular
/// and not reference-counted per stack variable), caching recently locked pages
/// per thread to avoid redundant syscalls.
pub(crate) fn lock_secret_slice(bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    static PAGE_SIZE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let page_size = *PAGE_SIZE.get_or_init(|| {
        // SAFETY: querying process-constant _SC_PAGESIZE.
        let queried = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(queried).ok().filter(|&p| p > 0).unwrap_or(4096)
    });

    let start = bytes.as_ptr() as usize;
    let page_base = start - (start % page_size);
    let offset_in_page = start - page_base;
    let Some(span) = offset_in_page.checked_add(bytes.len()) else {
        note_lock_failure(libc::EOVERFLOW);
        return;
    };
    let rem = span % page_size;
    let Some(lock_bytes) = (if rem == 0 {
        Some(span)
    } else {
        span.checked_add(page_size - rem)
    }) else {
        note_lock_failure(libc::EOVERFLOW);
        return;
    };

    std::thread_local! {
        static LOCKED_PAGES: std::cell::Cell<([usize; 4], usize)> = const {
            std::cell::Cell::new(([0; 4], 0))
        };
    }

    if lock_bytes == page_size {
        let already_locked = LOCKED_PAGES.with(|cache| {
            let (pages, _) = cache.get();
            pages.contains(&page_base)
        });
        if already_locked {
            return;
        }
    }

    // SAFETY: `[page_base, page_base + lock_bytes)` covers the page(s) backing
    // the live slice `bytes`; refusal under tight RLIMIT_MEMLOCK is forwarded
    // to `note_lock_failure`.
    let rc = unsafe { libc::mlock(page_base as *const libc::c_void, lock_bytes) };
    if rc == 0 {
        if lock_bytes == page_size {
            LOCKED_PAGES.with(|cache| {
                let (mut pages, slot) = cache.get();
                pages[slot] = page_base;
                cache.set((pages, (slot + 1) % pages.len()));
            });
        }
    } else {
        let error_number = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::ENOMEM);
        note_lock_failure(error_number);
    }
}

/// `randombytes_into` — fill `buf` with CSPRNG bytes from libsodium.
pub fn randombytes_into(buf: &mut [u8]) -> Result<(), ()> {
    alkali::random::fill_random(buf).map_err(|_| ())
}

/// Fixed Argon2id salt for the 128-bit (RQSTEG3 / JXSTEG4) carrier key; must
/// equal `CARRIER_V3_KDF_SALT` in the C++ encryption_internal.h.
pub(crate) const CARRIER_V3_KDF_SALT: [u8; 16] = *b"jdvrif-carrierv3";
/// Argon2id costs for the carrier key. Part of the RQSTEG3 / JXSTEG4
/// formats (nothing in the image records them), so pinned rather than tracking
/// the envelope's current costs. Must equal `CARRIER_KDF_PARAMS` in the C++ tree.
const CARRIER_KDF_OPSLIMIT: usize = 2;
pub(crate) const CARRIER_KDF_MEMLIMIT: usize = 64 * 1024 * 1024;

/// The 128-bit carrier key of RQSTEG3 / JXSTEG4 (D5): the first 16 bytes of
/// Argon2id(password = the 16 KEY bytes, salt "jdvrif-carrierv3", ops 2,
/// mem 64 MiB, 32-byte output). Must match
/// deriveCarrierKey128FromRecoveryKey() in the C++ encryption_kdf.cpp.
///
/// Boxed: moving the result moves a pointer, so no copy of the key is left in
/// a stack slot the move vacated (Zeroizing wipes only where it is dropped).
pub fn derive_carrier_key128_from_recovery_key(
    recovery_key: &RecoveryKey,
) -> Result<Box<Zeroizing<[u8; 16]>>, ()> {
    crate::resource_limits::require_carrier_kdf_within_local_limit().map_err(|_| ())?;
    let RecoveryKey(secret) = recovery_key;
    let mut derived = Zeroizing::new([0u8; 32]);
    lock_secret_slice(&derived[..]);
    argon2id13::derive_key(
        &mut derived[..],
        &secret[..],
        &argon2id13::Salt(CARRIER_V3_KDF_SALT),
        CARRIER_KDF_OPSLIMIT,
        CARRIER_KDF_MEMLIMIT,
    )?;

    // Built in place on the heap; only zeros pass through the stack.
    let mut key = Box::new(Zeroizing::new([0u8; 16]));
    lock_secret_slice(&key[..]);
    key.copy_from_slice(&derived[..16]);
    Ok(key)
}

pub mod argon2id13 {
    use super::ak_pbkdf;

    pub const SALTBYTES: usize = ak_pbkdf::SALT_LENGTH;
    pub const OPSLIMIT_INTERACTIVE: usize = ak_pbkdf::OPS_LIMIT_INTERACTIVE;
    pub const MEMLIMIT_INTERACTIVE: usize = ak_pbkdf::MEM_LIMIT_INTERACTIVE;
    /// libsodium's own floors, used to bound the costs read out of an image.
    pub const OPSLIMIT_MIN: usize = ak_pbkdf::OPS_LIMIT_MIN;
    pub const MEMLIMIT_MIN: usize = ak_pbkdf::MEM_LIMIT_MIN;

    /// Stack cleared below the caller after Argon2id: several times what it uses.
    const STACK_WIPE_BYTES: usize = 16 * 1024;

    /// Mirror of `sodiumoxide`'s `argon2id13::Salt`.
    #[derive(Clone)]
    pub struct Salt(pub [u8; SALTBYTES]);

    impl Salt {
        pub fn from_slice(bytes: &[u8]) -> Option<Salt> {
            if bytes.len() != SALTBYTES {
                return None;
            }
            let mut s = [0u8; SALTBYTES];
            s.copy_from_slice(bytes);
            Some(Salt(s))
        }
    }

    /// Mirror of `sodiumoxide`'s argument order: `(key_out, password, salt, ops, mem)`.
    /// Internally calls alkali's KDF with a caller-provided salt + explicit limits.
    pub fn derive_key(
        key_out: &mut [u8],
        password: &[u8],
        salt: &Salt,
        ops: usize,
        mem: usize,
    ) -> Result<(), ()> {
        // alkali's Salt for argon2id is a type alias: type Salt = [u8; SALT_LENGTH]
        // derive_key signature: (password, &Salt, ops_limit, mem_limit, key_out)
        let result = ak_pbkdf::derive_key(password, &salt.0, ops, mem, key_out).map_err(|_| ());
        // libsodium leaves a copy of the derived key in its own dead stack
        // frames, about 3 KiB down. Nothing need run over them again, least of
        // all on a finished worker's stack, so clear them here.
        // SAFETY: only clears stack space below this frame, which is unused.
        unsafe { alkali::libsodium_sys::sodium_stackzero(STACK_WIPE_BYTES) };
        result
    }
}

pub mod secretstream {
    use super::ak_stream;
    use zeroize::Zeroize;

    pub const KEYBYTES: usize = ak_stream::KEY_LENGTH;
    pub const HEADERBYTES: usize = ak_stream::HEADER_LENGTH;
    pub const ABYTES: usize = ak_stream::OVERHEAD_LENGTH;

    #[derive(Clone)]
    pub struct Key(pub [u8; KEYBYTES]);

    impl Key {
        /// Boxed and built in place, so no copy of the key is left in a stack
        /// slot a move vacated.
        pub fn from_slice(bytes: &[u8]) -> Option<Box<Key>> {
            if bytes.len() != KEYBYTES {
                return None;
            }
            let mut k = Box::new(Key([0u8; KEYBYTES]));
            super::lock_secret_slice(&k.0);
            k.0.copy_from_slice(bytes);
            Some(k)
        }
    }

    // Wipe the key copy held in this wrapper when it drops. libsodium's own key
    // buffer is already hardened/zeroized; this clears the plaintext copy we keep
    // on the Rust side, matching the C++ sodium_memzero discipline.
    impl Drop for Key {
        fn drop(&mut self) {
            self.0.zeroize();
        }
    }

    /// Tuple struct so existing call sites that read `header.0` keep working.
    #[derive(Clone)]
    pub struct Header(pub [u8; HEADERBYTES]);

    impl Header {
        pub fn from_slice(bytes: &[u8]) -> Option<Header> {
            if bytes.len() != HEADERBYTES {
                return None;
            }
            let mut h = [0u8; HEADERBYTES];
            h.copy_from_slice(bytes);
            Some(Header(h))
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Tag {
        Message,
        Final,
    }

    // Marker types so call sites can name `Stream<Push>` / `Stream<Pull>`.
    pub enum Push {}
    pub enum Pull {}

    pub struct Stream<Dir> {
        inner: StreamInner,
        _dir: core::marker::PhantomData<Dir>,
    }

    enum StreamInner {
        Enc(ak_stream::EncryptionStream),
        Dec(ak_stream::DecryptionStream),
        // Tombstone state used only transiently when consuming EncryptionStream::finalise
        Empty,
    }

    impl Stream<Push> {
        /// Returns `(stream, header)` like sodiumoxide's `init_push`.
        pub fn init_push(key: &Key) -> Result<(Stream<Push>, Header), ()> {
            // alkali Key is a hardened buffer; construct via TryFrom<&[u8]>
            let ak_key = ak_stream::Key::try_from(&key.0[..]).map_err(|_| ())?;
            let enc = ak_stream::EncryptionStream::new(&ak_key).map_err(|_| ())?;
            // get_header() returns Header which is [u8; HEADER_LENGTH] (a type alias, not a struct)
            let hdr_bytes: [u8; HEADERBYTES] = enc.get_header();
            Ok((
                Stream {
                    inner: StreamInner::Enc(enc),
                    _dir: core::marker::PhantomData,
                },
                Header(hdr_bytes),
            ))
        }

        /// Encrypt one chunk, returning ciphertext (len = msg.len() + ABYTES).
        pub fn push(&mut self, msg: &[u8], aad: Option<&[u8]>, tag: Tag) -> Result<Vec<u8>, ()> {
            let mut ct = vec![0u8; msg.len() + ABYTES];
            match tag {
                Tag::Message => {
                    let StreamInner::Enc(enc) = &mut self.inner else {
                        return Err(());
                    };
                    let written = enc.encrypt(msg, aad, &mut ct).map_err(|_| ())?;
                    ct.truncate(written);
                }
                Tag::Final => {
                    // finalise() consumes self; extract the EncryptionStream from the enum
                    let inner = core::mem::replace(&mut self.inner, StreamInner::Empty);
                    let StreamInner::Enc(enc) = inner else {
                        return Err(());
                    };
                    let written = enc.finalise(msg, aad, &mut ct).map_err(|_| ())?;
                    ct.truncate(written);
                }
            };
            Ok(ct)
        }
    }

    impl Stream<Pull> {
        pub fn init_pull(header: &Header, key: &Key) -> Result<Stream<Pull>, ()> {
            // alkali Key is a hardened buffer; construct via TryFrom<&[u8]>
            let ak_key = ak_stream::Key::try_from(&key.0[..]).map_err(|_| ())?;
            // alkali Header is type Header = [u8; HEADER_LENGTH]; pass the inner array
            let dec = ak_stream::DecryptionStream::new(&ak_key, &header.0).map_err(|_| ())?;
            Ok(Stream {
                inner: StreamInner::Dec(dec),
                _dir: core::marker::PhantomData,
            })
        }

        /// Decrypt one chunk, returning `(plaintext, tag)`.
        pub fn pull(&mut self, ct: &[u8], aad: Option<&[u8]>) -> Result<(Vec<u8>, Tag), ()> {
            let StreamInner::Dec(dec) = &mut self.inner else {
                return Err(());
            };
            if ct.len() < ABYTES {
                return Err(());
            }
            let mut pt = vec![0u8; ct.len() - ABYTES];
            // alkali decrypt returns Result<(MessageType, usize), AlkaliError>
            let (msg_type, written) = dec.decrypt(ct, aad, &mut pt).map_err(|_| ())?;
            pt.truncate(written);
            let tag = match msg_type {
                ak_stream::MessageType::Message => Tag::Message,
                ak_stream::MessageType::Final => Tag::Final,
                _ => return Err(()),
            };
            Ok((pt, tag))
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::key_codec::RecoveryKey;

    /// Printed once from a throwaway C++ harness calling
    /// deriveCarrierKey128FromRecoveryKey(RecoveryKey::modern({00..0f})) in
    /// encryption_kdf.cpp; the two trees must agree byte for byte.
    const CPP_CARRIER_KEY128_00_0F: [u8; 16] = [
        0xf3, 0x55, 0x9f, 0x3f, 0x62, 0x1b, 0xca, 0x57, 0xb9, 0x55, 0xa0, 0xc2, 0xa7, 0x72, 0xc7,
        0xe1,
    ];

    fn key_00_0f() -> RecoveryKey {
        let mut secret = [0u8; 16];
        for (i, b) in secret.iter_mut().enumerate() {
            *b = i as u8;
        }
        RecoveryKey(secret)
    }

    #[test]
    fn carrier_key128_matches_cpp() {
        init().unwrap();
        let key = derive_carrier_key128_from_recovery_key(&key_00_0f()).unwrap();
        assert_eq!(**key, CPP_CARRIER_KEY128_00_0F);
    }

    /// Runs `job` on a stack the test owns, then counts the places in that
    /// stack holding any 16-byte part of the key `job` stored in its argument.
    /// Mirrors the C++ tests/test_kdf_stack_wipe.cpp.
    pub(crate) fn stack_copies_left(job: fn(&mut Vec<u8>)) -> usize {
        const STACK_BYTES: usize = 1024 * 1024;
        struct Job {
            run: fn(&mut Vec<u8>),
            key: Vec<u8>,
        }
        extern "C" fn thread_main(arg: *mut libc::c_void) -> *mut libc::c_void {
            // SAFETY: `arg` is the `Job` below, which outlives the joined thread.
            let job = unsafe { &mut *arg.cast::<Job>() };
            (job.run)(&mut job.key);
            std::ptr::null_mut()
        }
        let mut job = Box::new(Job { run: job, key: Vec::with_capacity(32) });
        // SAFETY: the mapping is the thread's stack until it is joined, and is
        // only read after that; every pthread object is initialised before use.
        unsafe {
            let stack = libc::mmap(
                std::ptr::null_mut(),
                STACK_BYTES,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_STACK,
                -1,
                0,
            );
            assert_ne!(stack, libc::MAP_FAILED);
            let mut attributes: libc::pthread_attr_t = std::mem::zeroed();
            let mut thread: libc::pthread_t = std::mem::zeroed();
            assert_eq!(libc::pthread_attr_init(&mut attributes), 0);
            assert_eq!(libc::pthread_attr_setstack(&mut attributes, stack, STACK_BYTES), 0);
            let arg = std::ptr::from_mut(&mut *job).cast();
            assert_eq!(libc::pthread_create(&mut thread, &attributes, thread_main, arg), 0);
            assert_eq!(libc::pthread_join(thread, std::ptr::null_mut()), 0);
            libc::pthread_attr_destroy(&mut attributes);

            assert!(job.key.iter().any(|&b| b != 0), "nothing was derived");
            let bytes = std::slice::from_raw_parts(stack.cast::<u8>(), STACK_BYTES);
            let copies = job
                .key
                .chunks_exact(16)
                .map(|part| bytes.windows(16).filter(|window| *window == part).count())
                .sum();
            libc::munmap(stack, STACK_BYTES);
            copies
        }
    }

    #[test]
    fn derived_keys_leave_no_stack_copy() {
        /// Leaves a copy a few KiB down, as an unwiped callee would.
        #[inline(never)]
        fn plant(key: &mut Vec<u8>) {
            key.resize(32, 0);
            randombytes_into(key).unwrap();
            let mut frame = [0u8; 8192];
            frame[..32].copy_from_slice(key);
            std::hint::black_box(&frame);
        }
        fn carrier_key(out: &mut Vec<u8>) {
            let key = derive_carrier_key128_from_recovery_key(&key_00_0f()).unwrap();
            out.extend_from_slice(&key[..]);
        }
        fn stream_key(out: &mut Vec<u8>) {
            let key = crate::decrypt::derive_key_from_recovery_key(
                &key_00_0f(),
                &[0x5a; argon2id13::SALTBYTES],
                crate::decrypt::KDF_PARAMS_CURRENT,
            )
            .unwrap();
            out.extend_from_slice(&key[..]);
        }
        init().unwrap();
        assert_ne!(stack_copies_left(plant), 0, "the search missed a planted key");
        let left = [stack_copies_left(carrier_key), stack_copies_left(stream_key)];
        assert_eq!(left, [0, 0], "[carrier, stream] key copies left on the stack");
    }

    #[test]
    fn lock_failure_warns_once_or_exits_under_zero_memlock() {
        // SAFETY: querying euid; fork-based child processes lower only their own
        // RLIMIT_MEMLOCK, write stderr to a pipe, and exit via `_exit`.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let run_child = |strict: bool| -> (i32, String) {
            unsafe {
                let mut fds = [0; 2];
                assert_eq!(libc::pipe(fds.as_mut_ptr()), 0);
                let child = libc::fork();
                if child == 0 {
                    libc::close(fds[0]);
                    libc::dup2(fds[1], libc::STDERR_FILENO);
                    libc::close(fds[1]);
                    let zero = libc::rlimit {
                        rlim_cur: 0,
                        rlim_max: 0,
                    };
                    if libc::setrlimit(libc::RLIMIT_MEMLOCK, &zero) != 0 {
                        libc::_exit(2);
                    }
                    install_secret_memory_lock_reporting(strict);
                    let buf1 = vec![0x11u8; 8192];
                    let buf2 = vec![0x22u8; 8192];
                    lock_secret_slice(&buf1);
                    lock_secret_slice(&buf2);
                    libc::_exit(0);
                }
                assert!(child > 0);
                libc::close(fds[1]);
                let mut out = Vec::new();
                let mut chunk = [0u8; 512];
                loop {
                    let n = libc::read(fds[0], chunk.as_mut_ptr().cast(), chunk.len());
                    if n <= 0 {
                        break;
                    }
                    out.extend_from_slice(&chunk[..n as usize]);
                }
                libc::close(fds[0]);
                let mut status = 0;
                assert_eq!(libc::waitpid(child, &mut status, 0), child);
                assert!(libc::WIFEXITED(status), "status {status:#x}");
                (libc::WEXITSTATUS(status), String::from_utf8_lossy(&out).into_owned())
            }
        };

        let (rc_warn, stderr_warn) = run_child(false);
        assert_eq!(rc_warn, 0, "stderr={stderr_warn:?}");
        assert_eq!(
            stderr_warn.matches("Warning: The system refused to lock key memory against swapping").count(),
            1,
            "stderr={stderr_warn:?}"
        );
        assert!(stderr_warn.contains("Keys are still wiped after use."));
        assert!(!stderr_warn.contains("os error"));

        let (rc_strict, stderr_strict) = run_child(true);
        assert_eq!(rc_strict, 1, "stderr={stderr_strict:?}");
        assert!(stderr_strict.contains(
            "Hardening Error: The system refused to lock key memory against swapping"
        ));
        assert!(stderr_strict.contains("JDVRIF_STRICT_HARDENING=1 requires it. Stopping; nothing was written."));
        assert!(!stderr_strict.contains("os error"));
    }
}
