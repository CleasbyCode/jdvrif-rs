//! Keys derived in the background: Argon2id costs about as much time as a small
//! conceal's other work together, and depends on neither cover nor payload.
//! Mirrors the C++ `ConcealKeys` (encryption.h) and `AwaitCarrierKey`.

use crate::background_task::BackgroundTask;
use crate::conceal::generate_kdf_salt;
use crate::conceal_helpers::generate_recovery_key;
use crate::crypto::{argon2id13, derive_carrier_key128_from_recovery_key, lock_secret_slice, secretstream};
use crate::decrypt::{derive_key_from_recovery_key, KDF_PARAMS_CURRENT};
use crate::key_codec::RecoveryKey;
use crate::runtime::JdvrifError;
use std::ffi::c_void;
use std::sync::Arc;
use zeroize::Zeroizing;

/// Boxed so that handing it on moves a pointer, not the key.
pub(crate) type CarrierKey = Box<Zeroizing<[u8; 16]>>;

const CARRIER_KDF_ERROR: &str = "KDF Error: Unable to derive carrier key.";

/// The callback through which the C++ extractors ask for the carrier key, once
/// they have read the JPEG's coefficients. `context` is a `CarrierKeyTask`.
/// Null when the derivation failed.
pub(crate) type AwaitCarrierKey = extern "C" fn(context: *mut c_void) -> *const u8;

/// The 128-bit carrier key, while it is being derived and after.
pub(crate) struct CarrierKeyTask(State);

enum State {
    Deriving(BackgroundTask<Result<CarrierKey, ()>>),
    Settled(Result<CarrierKey, ()>),
}

impl CarrierKeyTask {
    pub(crate) fn start(recovery_key: Arc<RecoveryKey>) -> Self {
        Self(State::Deriving(BackgroundTask::start(move || {
            derive_carrier_key128_from_recovery_key(&recovery_key)
        })))
    }

    #[cfg(test)]
    pub(crate) fn ready(key: &[u8; 16]) -> Self {
        Self(State::Settled(Ok(Box::new(Zeroizing::new(*key)))))
    }

    fn settle(&mut self) -> &Result<CarrierKey, ()> {
        if matches!(self.0, State::Deriving(_)) {
            if let State::Deriving(task) = std::mem::replace(&mut self.0, State::Settled(Err(()))) {
                self.0 = State::Settled(task.finish());
            }
        }
        match &self.0 {
            State::Settled(result) => result,
            State::Deriving(_) => &Err(()),
        }
    }

    /// Waits for the derivation. May be called again; it then only repeats the
    /// outcome.
    pub(crate) fn wait(&mut self) -> Result<&[u8; 16], JdvrifError> {
        match self.settle() {
            Ok(key) => Ok(key),
            Err(()) => Err(JdvrifError::new(CARRIER_KDF_ERROR)),
        }
    }

    /// Surfaces a derivation error if the work already ran or is running on a
    /// background thread, without launching deferred single-CPU work when no
    /// caller ever requested the key.
    pub(crate) fn wait_if_started(&mut self) -> Result<(), JdvrifError> {
        let should_wait = match &self.0 {
            State::Settled(_) => true,
            State::Deriving(task) => task.is_running_on_thread(),
        };
        if should_wait {
            self.wait()?;
        }
        Ok(())
    }

    fn into_key(mut self) -> Result<CarrierKey, JdvrifError> {
        self.settle();
        match self.0 {
            State::Settled(Ok(key)) => Ok(key),
            _ => Err(JdvrifError::new(CARRIER_KDF_ERROR)),
        }
    }

    /// The callback and its context for an extractor. The context, and the key
    /// the callback returns, are valid while this borrow of the task lasts.
    pub(crate) fn ffi_callback(&mut self) -> (AwaitCarrierKey, *mut c_void) {
        (await_carrier_key, std::ptr::from_mut(self).cast())
    }
}

extern "C" fn await_carrier_key(context: *mut c_void) -> *const u8 {
    // SAFETY: only ffi_callback hands this function out, with a CarrierKeyTask
    // its caller keeps exclusively borrowed for the length of the C++ call.
    let task = unsafe { &mut *context.cast::<CarrierKeyTask>() };
    // No panic may unwind into C++.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        task.wait().map_or(std::ptr::null(), |key| key.as_ptr())
    }))
    .unwrap_or(std::ptr::null())
}

/// The secrets of one conceal: a fresh recovery KEY and salt, the stream key
/// and, for -r / -x, the carrier key. Started as soon as the inputs have been
/// accepted, so the derivations overlap preparing the cover and compressing.
///
/// A conceal that fails first waits for a derivation already running, and
/// everything is wiped as it is dropped.
pub(crate) struct ConcealKeys {
    recovery_key: Arc<RecoveryKey>,
    salt: [u8; argon2id13::SALTBYTES],
    stream_key: BackgroundTask<Result<Box<secretstream::Key>, String>>,
    carrier_key: Option<CarrierKeyTask>,
}

/// What encryption needs, once derived.
pub(crate) struct ReadyKeys {
    pub(crate) recovery_key: Arc<RecoveryKey>,
    pub(crate) salt: [u8; argon2id13::SALTBYTES],
    pub(crate) stream_key: Box<secretstream::Key>,
}

impl ConcealKeys {
    pub(crate) fn start(carrier_mode: bool) -> Result<Self, JdvrifError> {
        let recovery_key = generate_recovery_key().map_err(JdvrifError::from)?;
        let salt = generate_kdf_salt()?;
        let shared = Arc::clone(&recovery_key);
        let stream_key = BackgroundTask::start(move || {
            let derived = derive_key_from_recovery_key(&shared, &salt, KDF_PARAMS_CURRENT)?;
            // Built in place on the heap; only zeros pass through the stack.
            let mut key = Box::new(secretstream::Key([0u8; secretstream::KEYBYTES]));
            lock_secret_slice(&key.0);
            key.0.copy_from_slice(&derived[..]);
            Ok(key)
        });
        let carrier_key = carrier_mode.then(|| CarrierKeyTask::start(Arc::clone(&recovery_key)));
        Ok(Self {
            recovery_key,
            salt,
            stream_key,
            carrier_key,
        })
    }

    /// Waits for the stream key. Consumes the keys: one KEY and salt encrypt
    /// one payload.
    pub(crate) fn finish(self) -> Result<ReadyKeys, JdvrifError> {
        Ok(ReadyKeys {
            recovery_key: self.recovery_key,
            salt: self.salt,
            stream_key: self.stream_key.finish().map_err(JdvrifError::from)?,
        })
    }

    /// The same for a carrier mode, with its carrier key.
    pub(crate) fn finish_with_carrier(mut self) -> Result<(ReadyKeys, CarrierKey), JdvrifError> {
        let carrier_key = self
            .carrier_key
            .take()
            .ok_or_else(|| JdvrifError::new("Internal Error: No carrier key was derived."))?;
        let ready = self.finish()?;
        Ok((ready, carrier_key.into_key()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn background_keys_match_direct_derivation() {
        crate::crypto::init().unwrap();
        let (ready, carrier_key) = ConcealKeys::start(true).unwrap().finish_with_carrier().unwrap();
        let stream =
            derive_key_from_recovery_key(&ready.recovery_key, &ready.salt, KDF_PARAMS_CURRENT).unwrap();
        assert_eq!(ready.stream_key.0[..], stream[..]);
        let carrier = derive_carrier_key128_from_recovery_key(&ready.recovery_key).unwrap();
        assert_eq!(carrier_key[..], carrier[..]);
        // Nothing else still holds the KEY, so dropping it wipes it.
        assert_eq!(Arc::strong_count(&ready.recovery_key), 1);

        let other = ConcealKeys::start(false).unwrap();
        assert!(other.finish_with_carrier().is_err());
    }

    #[test]
    fn carrier_key_callback_returns_the_key_or_null() {
        crate::crypto::init().unwrap();
        let secret = [7u8; 16];
        let mut task = CarrierKeyTask::start(RecoveryKey(secret).to_shared());
        let expected = derive_carrier_key128_from_recovery_key(&RecoveryKey(secret)).unwrap();
        let (callback, context) = task.ffi_callback();
        for _ in 0..2 {
            let key = callback(context);
            // SAFETY: the task outlives the returned key.
            assert_eq!(unsafe { std::slice::from_raw_parts(key, 16) }, &expected[..]);
        }

        let mut failed = CarrierKeyTask(State::Deriving(BackgroundTask::start(|| Err(()))));
        let (callback, context) = failed.ffi_callback();
        assert!(callback(context).is_null());
        assert!(failed.wait().is_err());
    }

    #[test]
    fn wait_if_started_skips_deferred_single_cpu_work_and_surfaces_started_errors() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let runs = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&runs);
        let mut deferred = CarrierKeyTask(State::Deriving(BackgroundTask::start_with(1, move || {
            counted.fetch_add(1, Ordering::SeqCst);
            Err(())
        })));
        assert!(deferred.wait_if_started().is_ok());
        assert_eq!(runs.load(Ordering::SeqCst), 0);

        let mut background = CarrierKeyTask(State::Deriving(BackgroundTask::start_with(2, || Err(()))));
        assert!(background.wait_if_started().is_err());

        let mut settled_err = CarrierKeyTask(State::Settled(Err(())));
        assert!(settled_err.wait_if_started().is_err());
    }
}
