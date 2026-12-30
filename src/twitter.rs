use crate::background_keys::{AwaitCarrierKey, CarrierKeyTask};
use crate::constants::KDF_METADATA_REGION_BYTES;
use libc::{c_char, c_int, c_void};
use std::ptr;

const TWITTER_ENVELOPE_MAGIC: &[u8; 8] = b"JDVRIFX2";
const ENVELOPE_FLAG_COMPRESSED: u8 = 1;
const ENVELOPE_PREFIX_BYTES: usize = 16;
const TWITTER_ENVELOPE_HEADER_BYTES: usize = ENVELOPE_PREFIX_BYTES + KDF_METADATA_REGION_BYTES;

unsafe extern "C" {
    fn jdvrif_twitter_inspect(
        input_data: *const u8,
        input_size: usize,
        error_data: *mut *mut c_char,
        error_size: *mut usize,
    ) -> c_int;

    fn jdvrif_twitter_prepare(
        input_data: *const u8,
        input_size: usize,
        prepared_handle: *mut *mut c_void,
        width: *mut u32,
        height: *mut u32,
        source_quality: *mut c_int,
        carrier_quality: *mut c_int,
        payload_capacity: *mut usize,
        prepared_jpeg_size: *mut usize,
        error_data: *mut *mut c_char,
        error_size: *mut usize,
    ) -> c_int;

    fn jdvrif_twitter_measure(
        input_data: *const u8,
        input_size: usize,
        width: *mut u32,
        height: *mut u32,
        source_quality: *mut c_int,
        carrier_quality: *mut c_int,
        payload_capacity: *mut usize,
        error_data: *mut *mut c_char,
        error_size: *mut usize,
    ) -> c_int;

    fn jdvrif_twitter_prepared_free(prepared_handle: *mut c_void);

    fn jdvrif_twitter_embed(
        prepared_handle: *mut c_void,
        carrier_key128: *const u8,
        payload_data: *const u8,
        payload_size: usize,
        output_data: *mut *mut u8,
        output_size: *mut usize,
        error_data: *mut *mut c_char,
        error_size: *mut usize,
    ) -> c_int;

    fn jdvrif_twitter_extract(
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

    fn jdvrif_twitter_buffer_free(buffer: *mut c_void);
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
        return Err("Internal Error: X-Twitter bridge returned an invalid buffer.".to_string());
    }

    // SAFETY: the bridge returned an allocation containing at least `size`
    // bytes, owned by it until jdvrif_twitter_buffer_free is called.
    let output = unsafe { std::slice::from_raw_parts(data, size) }.to_vec();
    // SAFETY: `data` came from the matching bridge allocator.
    unsafe { jdvrif_twitter_buffer_free(data.cast()) };
    Ok(output)
}

unsafe fn take_ffi_error(error_data: *mut c_char, error_size: usize) -> String {
    if error_data.is_null() {
        return "X-Twitter carrier operation failed.".to_string();
    }
    // SAFETY: error_data/error_size are produced together by the bridge.
    let bytes = unsafe { std::slice::from_raw_parts(error_data.cast::<u8>(), error_size) };
    let message = String::from_utf8_lossy(bytes).into_owned();
    // SAFETY: the error allocation uses the matching bridge allocator.
    unsafe { jdvrif_twitter_buffer_free(error_data.cast()) };
    if message.is_empty() {
        "X-Twitter carrier operation failed.".to_string()
    } else {
        message
    }
}

pub(crate) fn inspect_cover(input_jpeg: &[u8]) -> Result<(), String> {
    let mut error_data = ptr::null_mut();
    let mut error_size = 0usize;

    // SAFETY: all pointers target initialized locals and the input slice stays live.
    let status = unsafe {
        jdvrif_twitter_inspect(
            ffi_input_ptr(input_jpeg),
            input_jpeg.len(),
            &mut error_data,
            &mut error_size,
        )
    };
    if status != 1 {
        // SAFETY: error outputs were initialized by the bridge.
        return Err(unsafe { take_ffi_error(error_data, error_size) });
    }
    Ok(())
}

pub(crate) struct PreparedTwitterCover {
    handle: *mut c_void,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) source_quality: i32,
    pub(crate) carrier_quality: i32,
    pub(crate) payload_capacity: usize,
    pub(crate) prepared_jpeg_size: usize,
}

impl Drop for PreparedTwitterCover {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: handle came from jdvrif_twitter_prepare and is owned here.
            unsafe { jdvrif_twitter_prepared_free(self.handle) };
            self.handle = ptr::null_mut();
        }
    }
}

impl PreparedTwitterCover {
    /// Writes the current format (RQSTEG3 / JXSTEG4) under the 128-bit
    /// carrier key. Consumes the cover: the bridge embeds into its
    /// coefficients in place rather than copying them.
    pub(crate) fn embed(self, carrier_key: &[u8; 16], payload: &[u8]) -> Result<Vec<u8>, String> {
        let mut output_data = ptr::null_mut();
        let mut output_size = 0usize;
        let mut error_data = ptr::null_mut();
        let mut error_size = 0usize;

        // SAFETY: handle is live and the payload slice remains valid for the call.
        let status = unsafe {
            jdvrif_twitter_embed(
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
            // SAFETY: error outputs were initialized by the bridge.
            return Err(unsafe { take_ffi_error(error_data, error_size) });
        }
        // SAFETY: successful output owns output_size readable bytes.
        unsafe { take_foreign_bytes(output_data, output_size) }
    }
}

pub(crate) fn prepare_cover(input_jpeg: &[u8]) -> Result<PreparedTwitterCover, String> {
    let mut handle = ptr::null_mut();
    let mut width = 0u32;
    let mut height = 0u32;
    let mut source_quality = 0;
    let mut carrier_quality = 0;
    let mut payload_capacity = 0usize;
    let mut prepared_jpeg_size = 0usize;
    let mut error_data = ptr::null_mut();
    let mut error_size = 0usize;

    // SAFETY: outputs target initialized locals and the input slice remains valid.
    let status = unsafe {
        jdvrif_twitter_prepare(
            ffi_input_ptr(input_jpeg),
            input_jpeg.len(),
            &mut handle,
            &mut width,
            &mut height,
            &mut source_quality,
            &mut carrier_quality,
            &mut payload_capacity,
            &mut prepared_jpeg_size,
            &mut error_data,
            &mut error_size,
        )
    };
    if status != 1 {
        // SAFETY: error outputs were initialized by the bridge.
        return Err(unsafe { take_ffi_error(error_data, error_size) });
    }
    if handle.is_null() {
        return Err("Internal Error: X-Twitter bridge returned no prepared cover.".to_string());
    }

    Ok(PreparedTwitterCover {
        handle,
        width,
        height,
        source_quality,
        carrier_quality,
        payload_capacity,
        prepared_jpeg_size,
    })
}

/// What `prepare_cover` would report for a cover, for capsize.
pub(crate) struct TwitterCoverMeasure {
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) source_quality: i32,
    pub(crate) carrier_quality: i32,
    pub(crate) payload_capacity: usize,
}

/// Dimensions, qualities, and capacity of the carrier this cover would make,
/// without building the progressive output JPEG or retaining coefficient planes.
pub(crate) fn measure_cover(input_jpeg: &[u8]) -> Result<TwitterCoverMeasure, String> {
    let mut width = 0u32;
    let mut height = 0u32;
    let mut source_quality = 0;
    let mut carrier_quality = 0;
    let mut payload_capacity = 0usize;
    let mut error_data = ptr::null_mut();
    let mut error_size = 0usize;

    // SAFETY: outputs target initialized locals and input_jpeg remains valid.
    let status = unsafe {
        jdvrif_twitter_measure(
            ffi_input_ptr(input_jpeg),
            input_jpeg.len(),
            &mut width,
            &mut height,
            &mut source_quality,
            &mut carrier_quality,
            &mut payload_capacity,
            &mut error_data,
            &mut error_size,
        )
    };
    if status != 1 {
        // SAFETY: error outputs were initialized by the bridge.
        return Err(unsafe { take_ffi_error(error_data, error_size) });
    }

    Ok(TwitterCoverMeasure {
        width,
        height,
        source_quality,
        carrier_quality,
        payload_capacity,
    })
}

pub(crate) struct TwitterEncryptedEnvelope {
    pub(crate) kdf_metadata: Vec<u8>,
    pub(crate) encrypted_data: Vec<u8>,
    pub(crate) is_compressed: bool,
}

/// Decodes the RQSTEG3 / JXSTEG4 carrier under the 128-bit `carrier_key`
/// (native side).
pub(crate) fn extract_envelope(
    input_jpeg: &[u8],
    carrier_key: &mut CarrierKeyTask,
) -> Result<Option<TwitterEncryptedEnvelope>, String> {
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
        jdvrif_twitter_extract(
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
        // SAFETY: error outputs were initialized by the bridge.
        return Err(unsafe { take_ffi_error(error_data, error_size) });
    }

    // SAFETY: successful bridge outputs own their indicated bytes.
    let kdf_metadata = unsafe { take_foreign_bytes(kdf_data, kdf_size) }?;
    // SAFETY: same ownership contract as kdf_data.
    let encrypted = unsafe { take_foreign_bytes(encrypted_data, encrypted_size) }?;
    Ok(Some(TwitterEncryptedEnvelope {
        kdf_metadata,
        encrypted_data: encrypted,
        is_compressed: is_compressed != 0,
    }))
}

pub(crate) fn envelope_size(encrypted_size: usize) -> Result<usize, String> {
    TWITTER_ENVELOPE_HEADER_BYTES
        .checked_add(encrypted_size)
        .ok_or_else(|| "File Size Error: X-Twitter encrypted-envelope size overflow.".to_string())
}

pub(crate) fn make_envelope(
    kdf_metadata: &[u8],
    encrypted_data: &[u8],
    is_compressed: bool,
) -> Result<Vec<u8>, String> {
    if kdf_metadata.len() != KDF_METADATA_REGION_BYTES {
        return Err("Internal Error: X-Twitter KDF metadata has an invalid size.".to_string());
    }
    let encrypted_size = u32::try_from(encrypted_data.len()).map_err(|_| {
        "File Size Error: X-Twitter encrypted payload exceeds its format limit.".to_string()
    })?;

    let mut envelope = Vec::with_capacity(envelope_size(encrypted_data.len())?);
    envelope.extend_from_slice(TWITTER_ENVELOPE_MAGIC);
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

    // Reproducible native generator and fixture descriptions live beside these
    // JPEGs in testdata/generate_twitter_capacity_fixtures.cpp and README.md.
    const LOW_AMPLITUDE_COVER: &[u8] = include_bytes!("testdata/twitter_low_amplitude.jpg");
    // The 128-bit key JXSTEG4 is written under (also the fixtures' key).
    const CARRIER_KEY: [u8; 16] = [42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    #[test]
    fn full_capacity_survives_nonzero_coefficient_loss() {
        let cover = prepare_cover(LOW_AMPLITUDE_COVER).unwrap();
        assert_eq!((cover.width, cover.height), (400, 400));
        assert_eq!(cover.payload_capacity, 7851);

        let kdf = vec![0x5a; KDF_METADATA_REGION_BYTES];
        let encrypted = vec![0x42; cover.payload_capacity - TWITTER_ENVELOPE_HEADER_BYTES];
        let payload = make_envelope(&kdf, &encrypted, true).unwrap();
        assert_eq!(payload.len(), cover.payload_capacity);
        let embedded = cover.embed(&CARRIER_KEY, &payload).unwrap();

        // Embedding changes some +1 AC coefficients to zero. Re-budgeting the
        // output as a new cover must demonstrate the previously fatal decrease.
        let after = prepare_cover(&embedded).unwrap();
        assert!(after.payload_capacity < payload.len());
        let recovered = extract_envelope(&embedded, &mut CarrierKeyTask::ready(&CARRIER_KEY))
            .unwrap()
            .expect("full-capacity carrier was not recognized");
        assert_eq!(recovered.kdf_metadata, kdf);
        assert_eq!(recovered.encrypted_data, encrypted);
        assert!(recovered.is_compressed);
        let mut wrong_key = CARRIER_KEY;
        wrong_key[15] ^= 1;
        assert!(extract_envelope(&embedded, &mut CarrierKeyTask::ready(&wrong_key)).unwrap().is_none());
    }

    #[test]
    fn oversized_keyed_headers_fail_before_payload_allocation() {
        // Both JPEGs contain a valid header CRC and key. Their lengths are one
        // byte beyond the invariant symbol capacity and u32::MAX, respectively.
        for malformed in [
            include_bytes!("testdata/twitter_oversized_header.jpg").as_slice(),
            include_bytes!("testdata/twitter_maximum_header.jpg").as_slice(),
        ] {
            let error = extract_envelope(malformed, &mut CarrierKeyTask::ready(&CARRIER_KEY))
                .err()
                .expect("oversized carrier header was accepted");
            assert!(
                error.contains("larger than its coefficient capacity"),
                "unexpected oversized-header error: {error}"
            );
        }
    }

    #[test]
    fn envelope_layout_matches_native_format() {
        let kdf = vec![0x5A; KDF_METADATA_REGION_BYTES];
        let encrypted = vec![9, 8, 7, 6, 5];
        let envelope = make_envelope(&kdf, &encrypted, true).unwrap();
        assert_eq!(&envelope[..8], TWITTER_ENVELOPE_MAGIC);
        assert_eq!(envelope[8], ENVELOPE_FLAG_COMPRESSED);
        assert_eq!(&envelope[9..12], &[0, 0, 0]);
        assert_eq!(&envelope[12..16], &(5u32).to_le_bytes());
        assert_eq!(&envelope[16..16 + KDF_METADATA_REGION_BYTES], &kdf);
        assert_eq!(&envelope[TWITTER_ENVELOPE_HEADER_BYTES..], &encrypted);
        assert_eq!(envelope.len(), TWITTER_ENVELOPE_HEADER_BYTES + 5);
    }

    /// Builds a valid 512x512 non-interleaved 3-scan 4:2:0 JPEG (Scan 0: Y,
    /// Scan 1: Cb, Scan 2: Cr). When `chroma_dqt_before_cb` is true, the
    /// chrominance DQT (slot 1) is placed immediately before Scan 1 instead of
    /// in the main header; when `redefine_before_cr` is true, slot 1 is
    /// redefined to different values before Scan 2.
    fn make_multiscan_512_jpeg(chroma_dqt_before_cb: bool, redefine_before_cr: bool) -> Vec<u8> {
        fn push_seg(out: &mut Vec<u8>, marker: u8, payload: &[u8]) {
            out.extend_from_slice(&[0xFF, marker]);
            out.extend_from_slice(&u16::try_from(payload.len() + 2).unwrap().to_be_bytes());
            out.extend_from_slice(payload);
        }

        // Standard Q75 zigzag-ordered luma and chroma quantization tables.
        let mut luma_dqt = vec![0x00u8];
        luma_dqt.extend_from_slice(&[
             8,  6,  6,  7,  6,  5,  8,  7,  7,  7,  9,  9,  8, 10, 12, 20,
            13, 12, 11, 11, 12, 25, 18, 19, 15, 20, 29, 26, 31, 30, 29, 26,
            28, 28, 32, 36, 46, 39, 32, 34, 44, 35, 28, 28, 40, 55, 41, 44,
            48, 49, 52, 52, 52, 31, 39, 57, 61, 56, 50, 60, 46, 51, 52, 50,
        ]);
        let mut chroma_dqt = vec![0x01u8];
        chroma_dqt.extend_from_slice(&[
             9,  9,  9, 12, 11, 12, 24, 13, 13, 24, 50, 33, 28, 33, 50, 50,
            50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50,
            50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50,
            50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50, 50,
        ]);

        let mut jpg = vec![0xFF, 0xD8];
        push_seg(
            &mut jpg,
            0xE0,
            b"JFIF\0\x01\x01\x00\x00\x01\x00\x01\x00\x00",
        );
        push_seg(&mut jpg, 0xDB, &luma_dqt);
        if !chroma_dqt_before_cb {
            push_seg(&mut jpg, 0xDB, &chroma_dqt);
        }
        // SOF0 512x512, YCbCr 4:2:0 (Y=1 -> qt 0, Cb=2 -> qt 1, Cr=3 -> qt 1).
        push_seg(
            &mut jpg,
            0xC0,
            &[8, 0x02, 0x00, 0x02, 0x00, 3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1],
        );
        // Minimal DC table 0: code `0` -> cat 0 (DC diff = 0).
        let mut dht_dc = vec![0x00, 1];
        dht_dc.extend_from_slice(&[0; 15]);
        dht_dc.push(0x00);
        push_seg(&mut jpg, 0xC4, &dht_dc);
        // Minimal AC table 0: `0` -> EOB (0x00), `10` -> run 0 / cat 1 (0x01).
        let mut dht_ac = vec![0x10, 1, 1];
        dht_ac.extend_from_slice(&[0; 14]);
        dht_ac.extend_from_slice(&[0x00, 0x01]);
        push_seg(&mut jpg, 0xC4, &dht_ac);

        // Scan 0 (Y): 64x64 = 4096 blocks. Each 0x5A byte encodes DC=0 (`0`),
        // AC1=+1 (`101`), AC2=+1 (`101`), EOB (`0`) = 8192 nonzero AC coeffs.
        push_seg(&mut jpg, 0xDA, &[1, 1, 0x00, 0, 63, 0]);
        jpg.extend(std::iter::repeat(0x5Au8).take(4096));

        // Scan 1 (Cb): 32x32 = 1024 blocks of (DC=0, EOB) = 256 zero bytes.
        if chroma_dqt_before_cb {
            push_seg(&mut jpg, 0xDB, &chroma_dqt);
        }
        push_seg(&mut jpg, 0xDA, &[1, 2, 0x00, 0, 63, 0]);
        jpg.extend(std::iter::repeat(0x00u8).take(256));

        // Scan 2 (Cr): optionally redefine slot 1 before Cr's scan.
        if redefine_before_cr {
            let mut alt_chroma_dqt = vec![0x01u8];
            alt_chroma_dqt.extend_from_slice(&[2u8; 64]);
            push_seg(&mut jpg, 0xDB, &alt_chroma_dqt);
        }
        push_seg(&mut jpg, 0xDA, &[1, 3, 0x00, 0, 63, 0]);
        jpg.extend(std::iter::repeat(0x00u8).take(256));

        jpg.extend_from_slice(&[0xFF, 0xD9]);
        jpg
    }

    #[test]
    fn late_chroma_dqt_before_first_chroma_scan_is_accepted_and_redefinition_rejected() {
        let orig = make_multiscan_512_jpeg(false, false);
        let moved = make_multiscan_512_jpeg(true, false);
        let redefined = make_multiscan_512_jpeg(true, true);

        let orig_measure = measure_cover(&orig).expect("original multi-scan cover");
        let moved_measure = measure_cover(&moved).expect("late chroma DQT cover");
        assert_eq!(moved_measure.width, orig_measure.width);
        assert_eq!(moved_measure.height, orig_measure.height);
        assert_eq!(moved_measure.source_quality, orig_measure.source_quality);
        assert_eq!(moved_measure.carrier_quality, orig_measure.carrier_quality);
        assert_eq!(moved_measure.payload_capacity, orig_measure.payload_capacity);
        assert!(moved_measure.payload_capacity > TWITTER_ENVELOPE_HEADER_BYTES + 64);

        let cover = prepare_cover(&moved).expect("prepare late chroma DQT cover");
        let kdf = vec![0x3Cu8; KDF_METADATA_REGION_BYTES];
        let encrypted = vec![0x99u8; 64];
        let payload = make_envelope(&kdf, &encrypted, false).unwrap();
        let embedded = cover.embed(&CARRIER_KEY, &payload).expect("embed late DQT");
        let recovered = extract_envelope(&embedded, &mut CarrierKeyTask::ready(&CARRIER_KEY))
            .expect("extract late DQT")
            .expect("late DQT carrier not recognized");
        assert_eq!(recovered.kdf_metadata, kdf);
        assert_eq!(recovered.encrypted_data, encrypted);
        assert!(!recovered.is_compressed);

        let err = measure_cover(&redefined)
            .err()
            .expect("post-use redefined chroma DQT was accepted");
        assert!(
            err.contains("redefines a quantization table"),
            "unexpected error for redefined chroma DQT: {err}"
        );
    }

    #[test]
    fn extract_propagates_fatal_coefficient_decode_error_instead_of_none() {
        let mut corrupt = LOW_AMPLITUDE_COVER.to_vec();
        let mut pos = 2usize;
        let mut sos_seen = 0usize;
        let mut second_sos = None;
        while pos + 1 < corrupt.len() {
            if corrupt[pos] != 0xFF {
                pos += 1;
                continue;
            }
            while pos + 1 < corrupt.len() && corrupt[pos + 1] == 0xFF {
                pos += 1;
            }
            let marker = corrupt[pos + 1];
            if marker == 0x00 || marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
                pos += 2;
                continue;
            }
            if marker == 0xD9 {
                break;
            }
            let len = usize::from(u16::from_be_bytes([corrupt[pos + 2], corrupt[pos + 3]]));
            if marker == 0xDA {
                sos_seen += 1;
                if sos_seen == 2 {
                    second_sos = Some(pos);
                    break;
                }
            }
            pos += 2 + len;
        }
        let second_sos = second_sos.expect("progressive fixture has a second SOS");
        let ns = usize::from(corrupt[second_sos + 4]);
        corrupt[second_sos + 5 + 2 * ns] = 50;
        corrupt[second_sos + 6 + 2 * ns] = 10;

        let err = extract_envelope(&corrupt, &mut CarrierKeyTask::ready(&CARRIER_KEY))
            .err()
            .expect("fatal coefficient decode error must not return Ok(None)");
        assert!(
            err.contains("JPEG coefficient error:"),
            "unexpected error for corrupt progressive scan: {err}"
        );

        // Truncated header failing inside jpeg_read_header still returns Ok(None).
        assert!(extract_envelope(&LOW_AMPLITUDE_COVER[..12], &mut CarrierKeyTask::ready(&CARRIER_KEY))
            .expect("truncated header should not error")
            .is_none());
    }

    #[test]
    fn pixel_transcode_fallback_preserves_large_16bit_quant_entries() {
        fn push_seg(out: &mut Vec<u8>, marker: u8, payload: &[u8]) {
            out.extend_from_slice(&[0xFF, marker]);
            out.extend_from_slice(&u16::try_from(payload.len() + 2).unwrap().to_be_bytes());
            out.extend_from_slice(payload);
        }

        // Build a valid 512x512 4:4:4 SOF1 JPEG (exercising the pixel-transcode
        // fallback) with 16-bit chroma DQT entries 32,768, 40,000, and 65,535.
        let mut luma_dqt = vec![0x00u8];
        luma_dqt.extend_from_slice(&[
             8,  6,  6,  7,  6,  5,  8,  7,  7,  7,  9,  9,  8, 10, 12, 20,
            13, 12, 11, 11, 12, 25, 18, 19, 15, 20, 29, 26, 31, 30, 29, 26,
            28, 28, 32, 36, 46, 39, 32, 34, 44, 35, 28, 28, 40, 55, 41, 44,
            48, 49, 52, 52, 52, 31, 39, 57, 61, 56, 50, 60, 46, 51, 52, 50,
        ]);
        let mut chroma_vals = [16u16; 64];
        chroma_vals[61] = 32_768;
        chroma_vals[62] = 40_000;
        chroma_vals[63] = 65_535;
        let mut chroma_dqt = vec![0x11u8]; // Pq=1 (16-bit), Tq=1
        for v in chroma_vals {
            chroma_dqt.extend_from_slice(&v.to_be_bytes());
        }

        let mut jpg = vec![0xFF, 0xD8];
        push_seg(&mut jpg, 0xE0, b"JFIF\0\x01\x01\x00\x00\x01\x00\x01\x00\x00");
        push_seg(&mut jpg, 0xDB, &luma_dqt);
        push_seg(&mut jpg, 0xDB, &chroma_dqt);
        // SOF1 (extended sequential for 16-bit DQT), 512x512, 4:4:4 (1x1 all components).
        push_seg(
            &mut jpg,
            0xC1,
            &[8, 0x02, 0x00, 0x02, 0x00, 3, 1, 0x11, 0, 2, 0x11, 1, 3, 0x11, 1],
        );
        let mut dht_dc = vec![0x00, 1];
        dht_dc.extend_from_slice(&[0; 15]);
        dht_dc.push(0x00);
        push_seg(&mut jpg, 0xC4, &dht_dc);
        let mut dht_ac = vec![0x10, 1, 1];
        dht_ac.extend_from_slice(&[0; 14]);
        dht_ac.extend_from_slice(&[0x00, 0x01]);
        push_seg(&mut jpg, 0xC4, &dht_ac);

        // Scan 0 (Y): 64x64 = 4096 blocks, 0x5A = DC 0, AC1 +1, AC2 +1, EOB.
        push_seg(&mut jpg, 0xDA, &[1, 1, 0x00, 0, 63, 0]);
        jpg.extend(std::iter::repeat(0x5Au8).take(4096));
        // Scan 1 (Cb) and Scan 2 (Cr): 4096 blocks of (DC=0, EOB) = 1024 zero bytes each.
        push_seg(&mut jpg, 0xDA, &[1, 2, 0x00, 0, 63, 0]);
        jpg.extend(std::iter::repeat(0x00u8).take(1024));
        push_seg(&mut jpg, 0xDA, &[1, 3, 0x00, 0, 63, 0]);
        jpg.extend(std::iter::repeat(0x00u8).take(1024));
        jpg.extend_from_slice(&[0xFF, 0xD9]);

        let cover = prepare_cover(&jpg).expect("prepare 4:4:4 16-bit DQT cover");
        let kdf = vec![0x3Cu8; KDF_METADATA_REGION_BYTES];
        let encrypted = vec![0x77u8; 64];
        let payload = make_envelope(&kdf, &encrypted, false).unwrap();
        let embedded = cover.embed(&CARRIER_KEY, &payload).expect("embed 16-bit DQT");
        let recovered = extract_envelope(&embedded, &mut CarrierKeyTask::ready(&CARRIER_KEY))
            .expect("extract 16-bit DQT")
            .expect("16-bit DQT carrier not recognized");
        assert_eq!(recovered.kdf_metadata, kdf);
        assert_eq!(recovered.encrypted_data, encrypted);

        // Parse DQT slot 1 from the embedded carrier header and verify 16-bit entries.
        let mut pos = 2usize;
        let mut found_chroma_16 = None;
        while pos + 1 < embedded.len() {
            assert_eq!(embedded[pos], 0xFF);
            while pos + 1 < embedded.len() && embedded[pos + 1] == 0xFF {
                pos += 1;
            }
            let marker = embedded[pos + 1];
            pos += 2;
            if marker == 0xDA || marker == 0xD9 {
                break;
            }
            if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
                continue;
            }
            let len = usize::from(u16::from_be_bytes([embedded[pos], embedded[pos + 1]]));
            let seg = &embedded[pos + 2..pos + len];
            pos += len;
            if marker == 0xDB {
                let mut cur = 0usize;
                while cur < seg.len() {
                    let spec = seg[cur];
                    cur += 1;
                    let prec = spec >> 4;
                    let slot = spec & 0x0F;
                    if prec == 0 {
                        cur += 64;
                    } else {
                        let vals: Vec<u16> = (0..64)
                            .map(|i| u16::from_be_bytes([seg[cur + 2 * i], seg[cur + 2 * i + 1]]))
                            .collect();
                        cur += 128;
                        if slot == 1 {
                            found_chroma_16 = Some(vals);
                        }
                    }
                }
            }
        }
        let chroma_out = found_chroma_16.expect("embedded carrier missing 16-bit chroma DQT slot 1");
        assert!(chroma_out.contains(&32_768), "32768 was not preserved: {chroma_out:?}");
        assert!(chroma_out.contains(&40_000), "40000 was not preserved: {chroma_out:?}");
        assert!(chroma_out.contains(&65_535), "65535 was not preserved: {chroma_out:?}");
    }

    #[test]
    fn coefficient_preserving_oversize_intermediate_measures_progressive_size() {
        const TWITTER_UPLOAD_SIZE_LIMIT: usize = 5 * 1024 * 1024;
        let base = make_multiscan_512_jpeg(false, false);

        // Pad the already-4:2:0 Q75 JPEG past 5 MiB with COM segments so
        // prepare_cover enters the coefficient-preserving branch with
        // input_jpeg.len() > TWITTER_UPLOAD_SIZE_LIMIT and measures the actual
        // progressive JFIF byte length instead of rejecting the intermediate size.
        let mut padded = Vec::with_capacity(TWITTER_UPLOAD_SIZE_LIMIT + 128 * 1024);
        padded.extend_from_slice(&base[..2]);
        let com_payload = vec![b'P'; 65_000];
        let com_len = u16::try_from(com_payload.len() + 2).unwrap().to_be_bytes();
        while padded.len() + base.len() <= TWITTER_UPLOAD_SIZE_LIMIT + 65_536 {
            padded.extend_from_slice(&[0xFF, 0xFE]);
            padded.extend_from_slice(&com_len);
            padded.extend_from_slice(&com_payload);
        }
        padded.extend_from_slice(&base[2..]);
        assert!(padded.len() > TWITTER_UPLOAD_SIZE_LIMIT);

        let cover = prepare_cover(&padded).expect("prepare padded 4:2:0 cover");
        assert!(
            cover.prepared_jpeg_size > 0 && cover.prepared_jpeg_size < TWITTER_UPLOAD_SIZE_LIMIT,
            "expected measured progressive size < 5 MiB, got {}",
            cover.prepared_jpeg_size
        );

        let kdf = vec![0x5Au8; KDF_METADATA_REGION_BYTES];
        let encrypted = vec![0xA5u8; 64];
        let payload = make_envelope(&kdf, &encrypted, false).unwrap();
        let embedded = cover
            .embed(&CARRIER_KEY, &payload)
            .expect("embed into padded 4:2:0 cover");
        assert!(embedded.len() < TWITTER_UPLOAD_SIZE_LIMIT);
        let recovered = extract_envelope(&embedded, &mut CarrierKeyTask::ready(&CARRIER_KEY))
            .expect("extract padded 4:2:0 cover")
            .expect("carrier not recognized");
        assert_eq!(recovered.kdf_metadata, kdf);
        assert_eq!(recovered.encrypted_data, encrypted);
    }
}
