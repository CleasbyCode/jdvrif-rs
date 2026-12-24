use crate::background_keys::{AwaitCarrierKey, CarrierKeyTask};
use crate::constants::KDF_METADATA_REGION_BYTES;
use libc::{c_char, c_int, c_void};
use std::ptr;

const REDDIT_ENVELOPE_MAGIC: &[u8; 8] = b"JDVRIFR1";
const ENVELOPE_FLAG_COMPRESSED: u8 = 1;
const ENVELOPE_PREFIX_BYTES: usize = 16;
const REDDIT_ENVELOPE_HEADER_BYTES: usize = ENVELOPE_PREFIX_BYTES + KDF_METADATA_REGION_BYTES;

unsafe extern "C" {
    fn jdvrif_reddit_prepare(
        input_data: *const u8,
        input_size: usize,
        prepared_handle: *mut *mut c_void,
        width: *mut u32,
        height: *mut u32,
        payload_capacity: *mut usize,
        prepared_jpeg_size: *mut usize,
        error_data: *mut *mut c_char,
        error_size: *mut usize,
    ) -> c_int;

    fn jdvrif_reddit_measure(
        input_data: *const u8,
        input_size: usize,
        width: *mut u32,
        height: *mut u32,
        payload_capacity: *mut usize,
        recompression_capacity: *mut usize,
        error_data: *mut *mut c_char,
        error_size: *mut usize,
    ) -> c_int;

    fn jdvrif_reddit_prepared_free(prepared_handle: *mut c_void);

    fn jdvrif_reddit_embed(
        prepared_handle: *const c_void,
        carrier_key128: *const u8,
        payload_data: *const u8,
        payload_size: usize,
        output_data: *mut *mut u8,
        output_size: *mut usize,
        error_data: *mut *mut c_char,
        error_size: *mut usize,
    ) -> c_int;

    fn jdvrif_reddit_extract(
        input_data: *const u8,
        input_size: usize,
        await_carrier_key: AwaitCarrierKey,
        await_context: *mut c_void,
        kdf_data: *mut *mut u8,
        kdf_size: *mut usize,
        encrypted_data: *mut *mut u8,
        encrypted_size: *mut usize,
        is_compressed: *mut c_int,
        error_data: *mut *mut c_char,
        error_size: *mut usize,
    ) -> c_int;

    fn jdvrif_reddit_buffer_free(buffer: *mut c_void);
}

#[no_mangle]
extern "C" fn jdvrif_rs_reddit_cancellation_requested() -> c_int {
    if crate::signal::pending_signal().is_some() {
        1
    } else {
        0
    }
}

fn ffi_input_ptr(bytes: &[u8]) -> *const u8 {
    if bytes.is_empty() {
        ptr::null()
    } else {
        bytes.as_ptr()
    }
}

unsafe fn take_foreign_bytes(data: *mut u8, size: usize) -> Result<Vec<u8>, String> {
    if data.is_null() {
        if size == 0 {
            return Ok(Vec::new());
        }
        return Err("Internal Error: Reddit bridge returned an invalid buffer.".to_string());
    }

    // SAFETY: the bridge returned an allocation containing at least `size`
    // bytes, and ownership remains with it until jdvrif_reddit_buffer_free.
    let output = unsafe { std::slice::from_raw_parts(data, size) }.to_vec();
    // SAFETY: `data` was allocated by the bridge and has not been freed yet.
    unsafe { jdvrif_reddit_buffer_free(data.cast()) };
    Ok(output)
}

unsafe fn take_ffi_error(error_data: *mut c_char, error_size: usize) -> String {
    if error_data.is_null() {
        return "Reddit carrier operation failed.".to_string();
    }
    // SAFETY: error_data/error_size are produced together by the bridge.
    let bytes = unsafe { std::slice::from_raw_parts(error_data.cast::<u8>(), error_size) };
    let message = String::from_utf8_lossy(bytes).into_owned();
    // SAFETY: the error allocation uses the same bridge allocator.
    unsafe { jdvrif_reddit_buffer_free(error_data.cast()) };
    if message.is_empty() {
        "Reddit carrier operation failed.".to_string()
    } else {
        message
    }
}

pub(crate) struct PreparedRedditCover {
    handle: *mut c_void,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) payload_capacity: usize,
    pub(crate) prepared_jpeg_size: usize,
}

impl Drop for PreparedRedditCover {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: handle came from jdvrif_reddit_prepare and is owned here.
            unsafe { jdvrif_reddit_prepared_free(self.handle) };
            self.handle = ptr::null_mut();
        }
    }
}

impl PreparedRedditCover {
    /// Writes the current format (RQSTEG3 / JXSTEG4) under the 128-bit
    /// carrier key.
    pub(crate) fn embed(&self, carrier_key: &[u8; 16], payload: &[u8]) -> Result<Vec<u8>, String> {
        let mut output_data = ptr::null_mut();
        let mut output_size = 0usize;
        let mut error_data = ptr::null_mut();
        let mut error_size = 0usize;

        // SAFETY: handle is live for self's lifetime and all slices/pointers
        // remain valid for the duration of the call.
        let status = unsafe {
            jdvrif_reddit_embed(
                self.handle,
                carrier_key.as_ptr(),
                ffi_input_ptr(payload),
                payload.len(),
                &mut output_data,
                &mut output_size,
                &mut error_data,
                &mut error_size,
            )
        };
        if status != 1 {
            // SAFETY: error pointers were initialized by the bridge.
            return Err(unsafe { take_ffi_error(error_data, error_size) });
        }
        // SAFETY: successful bridge output owns output_size readable bytes.
        unsafe { take_foreign_bytes(output_data, output_size) }
    }
}

pub(crate) fn prepare_cover(input_jpeg: &[u8]) -> Result<PreparedRedditCover, String> {
    let mut handle = ptr::null_mut();
    let mut width = 0u32;
    let mut height = 0u32;
    let mut payload_capacity = 0usize;
    let mut prepared_jpeg_size = 0usize;
    let mut error_data = ptr::null_mut();
    let mut error_size = 0usize;

    // SAFETY: all pointers target initialized locals and input_jpeg remains
    // valid for the duration of the call.
    let status = unsafe {
        jdvrif_reddit_prepare(
            ffi_input_ptr(input_jpeg),
            input_jpeg.len(),
            &mut handle,
            &mut width,
            &mut height,
            &mut payload_capacity,
            &mut prepared_jpeg_size,
            &mut error_data,
            &mut error_size,
        )
    };
    if status != 1 {
        // SAFETY: error pointers were initialized by the bridge.
        return Err(unsafe { take_ffi_error(error_data, error_size) });
    }
    if handle.is_null() {
        return Err("Internal Error: Reddit bridge returned no prepared cover.".to_string());
    }

    Ok(PreparedRedditCover {
        handle,
        width,
        height,
        payload_capacity,
        prepared_jpeg_size,
    })
}

/// What `prepare_cover` would report for a cover plus its tested local
/// baseline Q75/4:2:0 pixel-recompression tolerance, for capsize -r.
pub(crate) struct RedditCoverMeasure {
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) payload_capacity: usize,
    pub(crate) recompression_capacity: usize,
}

/// Dimensions, theoretical C3 capacity, and tested local Q75/4:2:0
/// pixel-recompression tolerance of the carrier this cover makes.
pub(crate) fn measure_cover(input_jpeg: &[u8]) -> Result<RedditCoverMeasure, String> {
    let mut width = 0u32;
    let mut height = 0u32;
    let mut payload_capacity = 0usize;
    let mut recompression_capacity = 0usize;
    let mut error_data = ptr::null_mut();
    let mut error_size = 0usize;

    // SAFETY: all pointers target initialized locals and input_jpeg remains
    // valid for the duration of the call.
    let status = unsafe {
        jdvrif_reddit_measure(
            ffi_input_ptr(input_jpeg),
            input_jpeg.len(),
            &mut width,
            &mut height,
            &mut payload_capacity,
            &mut recompression_capacity,
            &mut error_data,
            &mut error_size,
        )
    };
    if status != 1 {
        // SAFETY: error pointers were initialized by the bridge.
        return Err(unsafe { take_ffi_error(error_data, error_size) });
    }
    Ok(RedditCoverMeasure {
        width,
        height,
        payload_capacity,
        recompression_capacity,
    })
}

pub(crate) struct RedditEncryptedEnvelope {
    pub(crate) kdf_metadata: Vec<u8>,
    pub(crate) encrypted_data: Vec<u8>,
    pub(crate) is_compressed: bool,
}

/// Decodes the RQSTEG3 / JXSTEG4 carrier under the 128-bit `carrier_key`
/// (native side).
pub(crate) fn extract_envelope(
    input_jpeg: &[u8],
    carrier_key: &mut CarrierKeyTask,
) -> Result<Option<RedditEncryptedEnvelope>, String> {
    let mut kdf_data = ptr::null_mut();
    let mut kdf_size = 0usize;
    let mut encrypted_data = ptr::null_mut();
    let mut encrypted_size = 0usize;
    let mut is_compressed = 0;
    let mut error_data = ptr::null_mut();
    let mut error_size = 0usize;

    let (await_carrier_key, await_context) = carrier_key.ffi_callback();
    // SAFETY: outputs target initialized locals, input_jpeg remains valid, and
    // carrier_key stays borrowed, so the callback may use its context.
    let status = unsafe {
        jdvrif_reddit_extract(
            ffi_input_ptr(input_jpeg),
            input_jpeg.len(),
            await_carrier_key,
            await_context,
            &mut kdf_data,
            &mut kdf_size,
            &mut encrypted_data,
            &mut encrypted_size,
            &mut is_compressed,
            &mut error_data,
            &mut error_size,
        )
    };
    if status == 0 {
        return Ok(None);
    }
    if status != 1 {
        // SAFETY: error pointers were initialized by the bridge.
        return Err(unsafe { take_ffi_error(error_data, error_size) });
    }

    // SAFETY: successful bridge outputs own their indicated bytes.
    let kdf_metadata = unsafe { take_foreign_bytes(kdf_data, kdf_size) }?;
    // SAFETY: same ownership contract as kdf_data.
    let encrypted = unsafe { take_foreign_bytes(encrypted_data, encrypted_size) }?;
    Ok(Some(RedditEncryptedEnvelope {
        kdf_metadata,
        encrypted_data: encrypted,
        is_compressed: is_compressed != 0,
    }))
}

pub(crate) fn envelope_size(encrypted_size: usize) -> Result<usize, String> {
    REDDIT_ENVELOPE_HEADER_BYTES
        .checked_add(encrypted_size)
        .ok_or_else(|| "File Size Error: Reddit encrypted-envelope size overflow.".to_string())
}

pub(crate) fn make_envelope(
    kdf_metadata: &[u8],
    encrypted_data: &[u8],
    is_compressed: bool,
) -> Result<Vec<u8>, String> {
    if kdf_metadata.len() != KDF_METADATA_REGION_BYTES {
        return Err("Internal Error: Reddit KDF metadata has an invalid size.".to_string());
    }
    let encrypted_size = u32::try_from(encrypted_data.len()).map_err(|_| {
        "File Size Error: Reddit encrypted payload exceeds its format limit.".to_string()
    })?;

    let mut envelope = Vec::with_capacity(envelope_size(encrypted_data.len())?);
    envelope.extend_from_slice(REDDIT_ENVELOPE_MAGIC);
    envelope.push(if is_compressed {
        ENVELOPE_FLAG_COMPRESSED
    } else {
        0
    });
    envelope.extend_from_slice(&[0, 0, 0]);
    envelope.extend_from_slice(&encrypted_size.to_le_bytes());
    envelope.extend_from_slice(kdf_metadata);
    envelope.extend_from_slice(encrypted_data);
    Ok(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn envelope_layout_matches_native_format() {
        let kdf = vec![0xA5; KDF_METADATA_REGION_BYTES];
        let encrypted = vec![1, 2, 3, 4, 5];
        let envelope = make_envelope(&kdf, &encrypted, true).unwrap();
        assert_eq!(&envelope[..8], REDDIT_ENVELOPE_MAGIC);
        assert_eq!(envelope[8], ENVELOPE_FLAG_COMPRESSED);
        assert_eq!(&envelope[9..12], &[0, 0, 0]);
        assert_eq!(&envelope[12..16], &(5u32).to_le_bytes());
        assert_eq!(&envelope[16..16 + KDF_METADATA_REGION_BYTES], &kdf);
        assert_eq!(&envelope[REDDIT_ENVELOPE_HEADER_BYTES..], &encrypted);
        assert_eq!(envelope.len(), REDDIT_ENVELOPE_HEADER_BYTES + 5);
    }

    #[test]
    fn embed_rejects_empty_payload() {
        let cover = include_bytes!("../../tests/testdata/covers/cover_default.jpg");
        let prepared = prepare_cover(cover).expect("prepare cover");
        let err = prepared
            .embed(&[0x42; 16], &[])
            .expect_err("empty Reddit payload must be rejected");
        assert_eq!(err, "Internal Error: Reddit payload is empty.");
    }

    #[test]
    fn measure_cover_reports_tested_recompression_tolerance() {
        let cover = include_bytes!("../../tests/testdata/covers/cover_default.jpg");
        let measured = measure_cover(cover).expect("measure cover");
        assert_eq!(measured.width, 1280);
        assert_eq!(measured.height, 960);
        assert_eq!(measured.payload_capacity, 8000);
        assert_eq!(measured.recompression_capacity, 8000);
    }

    #[test]
    fn embed_incompressible_payload_round_trips() {
        let cover = include_bytes!("../../tests/testdata/covers/cover_default.jpg");
        let prepared = prepare_cover(cover).expect("prepare cover");
        let kdf = vec![0x5A; KDF_METADATA_REGION_BYTES];
        let mut encrypted = vec![0u8; 3200];
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        for byte in &mut encrypted {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            *byte = (state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8;
        }
        let envelope = make_envelope(&kdf, &encrypted, false).expect("make envelope");
        let key = [0x33; 16];
        let embedded = prepared.embed(&key, &envelope).expect("embed payload");
        let extracted = extract_envelope(&embedded, &mut CarrierKeyTask::ready(&key))
            .expect("extract envelope")
            .expect("carrier should decode");
        assert_eq!(extracted.kdf_metadata, kdf);
        assert_eq!(extracted.encrypted_data, encrypted);
        assert!(!extracted.is_compressed);
    }

    #[test]
    fn matching_baseline_q75_cover_strips_markers_and_round_trips() {
        // Produce a baseline Q75 YCbCr 4:2:0 JPEG, then inject JFIF + COM
        // markers and trailing padding past EOI to exercise the coefficient
        // fast path and final writer marker stripping through the FFI bridge.
        let src_cover = include_bytes!("../../tests/testdata/covers/cover_default.jpg");
        let kdf = vec![0x4B; KDF_METADATA_REGION_BYTES];
        let seed_payload = make_envelope(&kdf, b"seed", true).expect("seed envelope");
        let base_q75 = prepare_cover(src_cover)
            .expect("prepare base cover")
            .embed(&[0x11; 16], &seed_payload)
            .expect("produce baseline Q75 cover");

        let mut decorated = Vec::with_capacity(base_q75.len() + 2048);
        decorated.extend_from_slice(&base_q75[..2]);
        let jfif: &[u8] = b"JFIF\0\x01\x01\x00\x00\x01\x00\x01\x00\x00";
        decorated.extend_from_slice(&[0xFF, 0xE0]);
        decorated.extend_from_slice(&u16::try_from(jfif.len() + 2).unwrap().to_be_bytes());
        decorated.extend_from_slice(jfif);
        let com: &[u8] = b"reddit-rust-fast-path";
        decorated.extend_from_slice(&[0xFF, 0xFE]);
        decorated.extend_from_slice(&u16::try_from(com.len() + 2).unwrap().to_be_bytes());
        decorated.extend_from_slice(com);
        decorated.extend_from_slice(&base_q75[2..]);
        decorated.extend(std::iter::repeat(0u8).take(1024));

        let measured = measure_cover(&decorated).expect("measure matching Q75 cover");
        assert_eq!(measured.width, 1280);
        assert_eq!(measured.height, 960);
        assert_eq!(measured.recompression_capacity, measured.payload_capacity);

        let prepared = prepare_cover(&decorated).expect("prepare matching Q75 cover");
        assert!(
            prepared.prepared_jpeg_size < decorated.len(),
            "trailing padding past EOI should be trimmed"
        );
        let encrypted = b"matching baseline q75 payload".to_vec();
        let envelope = make_envelope(&kdf, &encrypted, true).expect("make envelope");
        let key = [0x77; 16];
        let embedded = prepared.embed(&key, &envelope).expect("embed matching Q75");

        // Verify APPn/COM markers were stripped and output ends cleanly at EOI.
        assert!(embedded.ends_with(&[0xFF, 0xD9]));
        let mut pos = 2usize;
        while pos + 4 <= embedded.len() {
            assert_eq!(embedded[pos], 0xFF);
            let marker = embedded[pos + 1];
            if marker == 0xDA {
                break;
            }
            assert!(
                !((0xE0..=0xEF).contains(&marker) || marker == 0xFE),
                "output retained APP/COM marker 0x{marker:02x}"
            );
            let len = usize::from(u16::from_be_bytes([embedded[pos + 2], embedded[pos + 3]]));
            pos += 2 + len;
        }

        let extracted = extract_envelope(&embedded, &mut CarrierKeyTask::ready(&key))
            .expect("extract matching Q75")
            .expect("matching Q75 carrier not recognized");
        assert_eq!(extracted.kdf_metadata, kdf);
        assert_eq!(extracted.encrypted_data, encrypted);
        assert!(extracted.is_compressed);
    }
}
