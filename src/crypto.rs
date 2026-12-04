//! sodiumoxide-shaped API implemented over `alkali`.
//!
//! The rest of the crate calls these names exactly as it called sodiumoxide's,
//! so migrating a file is just repointing its `use` path here. All primitives
//! bottom out in libsodium, so ciphertext is byte-identical to the C++ tool.

use crate::key_codec::RecoveryKey;
use alkali::hash::pbkdf::argon2id as ak_pbkdf;
use alkali::symmetric::cipher_stream::xchacha20poly1305 as ak_stream;
use zeroize::{Zeroize, Zeroizing};

/// Initialise libsodium (idempotent). Call once before crypto operations.
pub fn init() -> Result<(), ()> {
    alkali::require_init().map(|_| ()).map_err(|_| ())
}

pub fn memzero(buf: &mut [u8]) {
    buf.zeroize();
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
        return;
    };
    let rem = span % page_size;
    let Some(lock_bytes) = (if rem == 0 {
        Some(span)
    } else {
        span.checked_add(page_size - rem)
    }) else {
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
    // the live slice `bytes`; failure under tight RLIMIT_MEMLOCK is ignored.
    let rc = unsafe { libc::mlock(page_base as *const libc::c_void, lock_bytes) };
    if rc == 0 && lock_bytes == page_size {
        LOCKED_PAGES.with(|cache| {
            let (mut pages, slot) = cache.get();
            pages[slot] = page_base;
            cache.set((pages, (slot + 1) % pages.len()));
        });
    }
}

/// `randombytes_into` — fill `buf` with CSPRNG bytes from libsodium.
pub fn randombytes_into(buf: &mut [u8]) -> Result<(), ()> {
    alkali::random::fill_random(buf).map_err(|_| ())
}

/// `randombytes(n)` — allocate `n` random bytes.
pub fn randombytes(n: usize) -> Result<Vec<u8>, ()> {
    let mut v = vec![0u8; n];
    randombytes_into(&mut v)?;
    Ok(v)
}

pub mod secretbox {
    pub const KEYBYTES: usize = 32; // crypto_secretbox_KEYBYTES
}

/// Fixed Argon2id salt for the 128-bit (RQSTEG3 / JXSTEG4) carrier key; must
/// equal `CARRIER_V3_KDF_SALT` in the C++ encryption_internal.h.
pub(crate) const CARRIER_V3_KDF_SALT: [u8; 16] = *b"jdvrif-carrierv3";
/// Argon2id costs for the carrier key. Part of the RQSTEG3 / JXSTEG4
/// formats (nothing in the image records them), so pinned rather than tracking
/// the envelope's current costs. Must equal `CARRIER_KDF_PARAMS` in the C++ tree.
const CARRIER_KDF_OPSLIMIT: usize = 2;
const CARRIER_KDF_MEMLIMIT: usize = 64 * 1024 * 1024;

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
    let RecoveryKey(secret) = recovery_key;
    let mut derived = Zeroizing::new([0u8; 32]);
    lock_secret_slice(&derived[..]);
    ak_pbkdf::derive_key(
        &secret[..],
        &CARRIER_V3_KDF_SALT,
        CARRIER_KDF_OPSLIMIT,
        CARRIER_KDF_MEMLIMIT,
        &mut derived[..],
    )
    .map_err(|_| ())?;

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
        ak_pbkdf::derive_key(password, &salt.0, ops, mem, key_out).map_err(|_| ())?;
        Ok(())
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
        pub fn from_slice(bytes: &[u8]) -> Option<Key> {
            if bytes.len() != KEYBYTES {
                return None;
            }
            let mut k = Key([0u8; KEYBYTES]);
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
mod tests {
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
}
