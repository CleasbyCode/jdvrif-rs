mod modes;
mod output;

use crate::common::{
    open_validated_file_for_read, read_opened_file_bounded, OpenedInputFile,
};
use crate::conceal_helpers::{
    begin_step, end_step, fail_step, format_size_precise, write_stdout_cancellable,
};
use crate::constants::{
    BLUESKY_JDVRIF_SIG_INDEX_ABS, DEFAULT_ICC_SIG_INDEX_ABS, DEFAULT_JDVRIF_SIG_INDEX_ABS,
    JDVRIF_SIG, REDDIT_UPLOAD_SIZE_LIMIT, TWITTER_UPLOAD_SIZE_LIMIT,
};
use crate::extract::read_exact_at;
use crate::jpeg_markers::{
    has_jpeg_soi, is_app_or_com, jpeg_segment_length_at, next_jpeg_marker, JPEG_MARKER_APP2,
};
use crate::runtime::JdvrifError;
use std::cmp;
use std::fs::File;
use std::path::Path;
use zeroize::Zeroizing;

/// jdvrif writes both metadata templates at file offset 0. Bluesky keeps that
/// layout, so its signature is checked in place. The default ICC template may
/// sit behind segments an upload pipeline prepended (X-Twitter adds a JFIF
/// APP0 and keeps the rest byte-for-byte), so recover walks leading APPn/COM
/// segments, within these bounds, to the first APP2, which must be jdvrif's
/// ICC profile. Every later read is relative to where it was found.
pub(crate) const MAX_LEADING_SEGMENT_BYTES: usize = 64 * 1024;
const MAX_LEADING_SEGMENTS: usize = 16;
const SIGNATURE_PREFIX_BYTES: usize =
    MAX_LEADING_SEGMENT_BYTES + DEFAULT_JDVRIF_SIG_INDEX_ABS + JDVRIF_SIG.len();
const _: () = assert!(BLUESKY_JDVRIF_SIG_INDEX_ABS + JDVRIF_SIG.len() <= SIGNATURE_PREFIX_BYTES);

/// Checks for a valid ICC device/profile class ("mntr", "scnr", "spac", "prtr")
/// paired with an RGB or GRAY data colour space at `icc_index` (ICC header +12).
pub(crate) fn has_supported_default_icc_header_at(prefix: &[u8], icc_index: usize) -> bool {
    const SUPPORTED_CLASSES: [[u8; 4]; 4] = [*b"mntr", *b"scnr", *b"spac", *b"prtr"];
    if icc_index > prefix.len() || prefix.len() - icc_index < 7 {
        return false;
    }
    let cls = &prefix[icc_index..icc_index + 4];
    if !SUPPORTED_CLASSES.iter().any(|supported| supported == cls) {
        return false;
    }
    if &prefix[icc_index + 4..icc_index + 7] == b"RGB" {
        return true;
    }
    prefix.len() - icc_index >= 8 && &prefix[icc_index + 4..icc_index + 8] == b"GRAY"
}

/// Absolute index of the ICC profile signature of a default-mode image.
pub(crate) fn find_default_icc_sig_index(prefix: &[u8]) -> Option<usize> {
    if !has_jpeg_soi(prefix) {
        return None;
    }
    let mut pos = 2usize;
    for _ in 0..=MAX_LEADING_SEGMENTS {
        let m = next_jpeg_marker(prefix, pos, 2 + MAX_LEADING_SEGMENT_BYTES)?;
        if !is_app_or_com(m.marker) {
            return None;
        }
        let length = jpeg_segment_length_at(prefix, m.after_marker)?;
        if m.marker == JPEG_MARKER_APP2 {
            let icc_index = m.marker_offset - 2 + DEFAULT_ICC_SIG_INDEX_ABS;
            let jdvrif_index =
                icc_index + (DEFAULT_JDVRIF_SIG_INDEX_ABS - DEFAULT_ICC_SIG_INDEX_ABS);
            let min_template_end = jdvrif_index + JDVRIF_SIG.len();
            if 2 + length >= min_template_end - m.marker_offset
                && has_supported_default_icc_header_at(prefix, icc_index)
                && has_signature_at(prefix, jdvrif_index, &JDVRIF_SIG)
            {
                return Some(icc_index);
            }
        }
        pos = m.after_marker + length;
    }
    None
}

fn has_signature_at(prefix: &[u8], offset: usize, sig: &[u8]) -> bool {
    prefix.get(offset..offset + sig.len()) == Some(sig)
}

#[derive(Debug, PartialEq, Eq)]
enum MetadataLayout {
    Icc(usize),
    Bluesky,
}

const BLUESKY_JPEG_EXIF_PREFIX: [u8; 4] = [0xFF, 0xD8, 0xFF, 0xE1];

fn detect_metadata_layout(
    input: &mut File,
    image_file_size: usize,
) -> Result<Option<MetadataLayout>, String> {
    let mut prefix = Zeroizing::new(vec![0u8; cmp::min(image_file_size, SIGNATURE_PREFIX_BYTES)]);
    read_exact_at(input, 0, &mut prefix)?;

    // Default: the first APP2 after any leading segments carries both
    // signatures. Bluesky: the jdvrif signature at its fixed offset in the
    // EXIF template, headed by SOI + APP1 (FF D8 FF E1).
    Ok(
        if let Some(icc_index) = find_default_icc_sig_index(&prefix) {
            Some(MetadataLayout::Icc(icc_index))
        } else if has_signature_at(&prefix, 0, &BLUESKY_JPEG_EXIF_PREFIX)
            && has_signature_at(&prefix, BLUESKY_JDVRIF_SIG_INDEX_ABS, &JDVRIF_SIG)
        {
            Some(MetadataLayout::Bluesky)
        } else {
            None
        },
    )
}

use self::modes::{
    recover_from_bluesky_path, recover_from_icc_path, recover_from_reddit_path,
    recover_from_twitter_path,
};

pub(crate) fn run_native_recover(image_file_path: &Path) -> Result<(), JdvrifError> {
    crate::crypto::init()
        .map_err(|_| JdvrifError::new("Libsodium initialization failed!".to_string()))?;

    let OpenedInputFile {
        file: mut image_file,
        size: image_file_size,
    } = open_validated_file_for_read(image_file_path, true, false).map_err(JdvrifError::from)?;
    write_stdout_cancellable(&format!(
        "\nImage file: {} ({}).\n",
        crate::common::display_safe_filename(image_file_path),
        format_size_precise(image_file_size)
    ));
    crate::signal::check_cancellation().map_err(JdvrifError::from)?;

    match detect_metadata_layout(&mut image_file, image_file_size).map_err(JdvrifError::from)? {
        Some(MetadataLayout::Icc(icc_index)) => {
            write_stdout_cancellable("\n");
            begin_step("Locating hidden data");
            crate::signal::check_cancellation().map_err(JdvrifError::from)?;
            recover_from_icc_path(image_file, image_file_size, icc_index)?;
            return Ok(());
        }
        Some(MetadataLayout::Bluesky) => {
            write_stdout_cancellable("\n");
            begin_step("Locating hidden data");
            crate::signal::check_cancellation().map_err(JdvrifError::from)?;
            return recover_from_bluesky_path(image_file, image_file_size);
        }
        None => {}
    }

    // Reddit and X-Twitter strip APP metadata, so identify these formats from
    // keyed DCT headers and their inner encrypted-envelope markers. Keep them
    // last so ICC and Bluesky retain priority, and bound the full image read by
    // Reddit's larger upload limit.
    //
    // The carrier's coefficient positions derive from the recovery KEY, so
    // the KEY has to come first: without it there is nothing to locate. A
    // wrong KEY and an image with no carrier therefore share one message.
    // Asking first also avoids reading up to 20 MiB before a KEY is entered
    // and enforces the 20 MiB cap against any prompt-time growth on the pinned
    // descriptor.
    if image_file_size <= REDDIT_UPLOAD_SIZE_LIMIT {
        // A local Argon2id memory ceiling below the pinned carrier key cost
        // can never be met: refuse before asking for the KEY.
        crate::resource_limits::require_carrier_kdf_within_local_limit()
            .map_err(JdvrifError::from)?;
        let recovery_key = crate::decrypt::get_recovery_key().map_err(JdvrifError::from)?;
        write_stdout_cancellable("\n");
        begin_step("Locating hidden data");
        crate::signal::check_cancellation().map_err(JdvrifError::from)?;
        let image = read_opened_file_bounded(&mut image_file, REDDIT_UPLOAD_SIZE_LIMIT)
            .map_err(JdvrifError::from)?;
        drop(image_file);
        // The carrier key is needed only to find and read the carrier: it is
        // dropped (and wiped) before decryption, staging and commit.
        let (twitter_envelope, reddit_envelope) = {
            let carrier_key = crate::crypto::derive_carrier_key128_from_recovery_key(&recovery_key)
                .map_err(|_| JdvrifError::new("KDF Error: Unable to derive carrier key."))?;
            let twitter_envelope = if image.len() <= TWITTER_UPLOAD_SIZE_LIMIT {
                crate::twitter::extract_envelope(&image, &carrier_key).map_err(JdvrifError::from)?
            } else {
                None
            };
            let reddit_envelope = if twitter_envelope.is_none() {
                crate::reddit::extract_envelope(&image, &carrier_key).map_err(JdvrifError::from)?
            } else {
                None
            };
            (twitter_envelope, reddit_envelope)
        };

        if let Some(envelope) = twitter_envelope {
            end_step("X-Twitter mode, STC/J-UNIWARD carrier in DCT coefficients.");
            return recover_from_twitter_path(envelope, &recovery_key);
        }
        if let Some(envelope) = reddit_envelope {
            end_step("Reddit mode, QIM carrier in DCT/C3 coefficients.");
            return recover_from_reddit_path(envelope, &recovery_key);
        }
        fail_step("no hidden data found for this KEY.");
        return Err(JdvrifError::new(
            "File Extraction Error: Invalid KEY, or this is not a valid jdvrif \"file-embedded\" image."
                .to_string(),
        ));
    }

    Err(JdvrifError::new(
        "Image File Error: Signature check failure. This is not a valid jdvrif \"file-embedded\" image."
            .to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "jdvrif_icc_{}_{}_{}",
            tag,
            std::process::id(),
            nanos
        ))
    }

    fn image_with_signatures_at(icc_at: usize, jdvrif_at: usize) -> Vec<u8> {
        let mut data = vec![0u8; DEFAULT_JDVRIF_SIG_INDEX_ABS + JDVRIF_SIG.len() + 64];
        data[..6].copy_from_slice(&[0xFF, 0xD8, 0xFF, 0xE2, 0x03, 0x60]);
        data[icc_at..icc_at + crate::constants::ICC_PROFILE_SIG.len()]
            .copy_from_slice(&crate::constants::ICC_PROFILE_SIG);
        data[jdvrif_at..jdvrif_at + JDVRIF_SIG.len()].copy_from_slice(&JDVRIF_SIG);
        data
    }

    fn with_leading_segments(image: &[u8], segments: &[u8]) -> Vec<u8> {
        let mut out = image[..2].to_vec();
        out.extend_from_slice(segments);
        out.extend_from_slice(&image[2..]);
        out
    }

    fn detect(tag: &str, data: &[u8]) -> Option<MetadataLayout> {
        let path = temp_path(tag);
        std::fs::write(&path, data).unwrap();
        let mut file = File::open(&path).unwrap();
        let layout = detect_metadata_layout(&mut file, data.len()).unwrap();
        let _ = std::fs::remove_file(&path);
        layout
    }

    const JFIF_APP0: [u8; 18] = [
        0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00,
        0x01, 0x00, 0x00,
    ];

    #[test]
    fn icc_profile_accepted_at_the_fixed_offsets() {
        let data =
            image_with_signatures_at(DEFAULT_ICC_SIG_INDEX_ABS, DEFAULT_JDVRIF_SIG_INDEX_ABS);
        assert_eq!(
            detect("exact", &data),
            Some(MetadataLayout::Icc(DEFAULT_ICC_SIG_INDEX_ABS))
        );
    }

    #[test]
    fn icc_profile_found_behind_prepended_jfif_and_comment() {
        // X-Twitter prepends a JFIF APP0 and keeps the rest byte-for-byte.
        let image =
            image_with_signatures_at(DEFAULT_ICC_SIG_INDEX_ABS, DEFAULT_JDVRIF_SIG_INDEX_ABS);
        let data = with_leading_segments(&image, &JFIF_APP0);
        assert_eq!(
            detect("jfif", &data),
            Some(MetadataLayout::Icc(
                DEFAULT_ICC_SIG_INDEX_ABS + JFIF_APP0.len()
            ))
        );
        let mut segments = JFIF_APP0.to_vec();
        segments.extend_from_slice(&[0xFF, 0xFE, 0x00, 0x04, b'h', b'i']);
        let data = with_leading_segments(&image, &segments);
        assert_eq!(
            detect("jfif_com", &data),
            Some(MetadataLayout::Icc(
                DEFAULT_ICC_SIG_INDEX_ABS + segments.len()
            ))
        );
    }

    #[test]
    fn shifted_icc_profile_without_a_leading_segment_is_not_recognised() {
        // Both signatures present and correctly spaced, but six bytes later
        // with no segment in front to account for the shift.
        let data = image_with_signatures_at(
            DEFAULT_ICC_SIG_INDEX_ABS + 6,
            DEFAULT_JDVRIF_SIG_INDEX_ABS + 6,
        );
        assert_eq!(detect("shifted", &data), None);
    }

    #[test]
    fn non_app_segment_or_oversized_lead_is_not_walked() {
        let image =
            image_with_signatures_at(DEFAULT_ICC_SIG_INDEX_ABS, DEFAULT_JDVRIF_SIG_INDEX_ABS);
        let dqt = [0xFF, 0xDB, 0x00, 0x04, 0x00, 0x00];
        assert_eq!(detect("dqt", &with_leading_segments(&image, &dqt)), None);

        let mut app1 = vec![0xFF, 0xE1, 0xFF, 0xFF];
        app1.resize(2 + 0xFFFF, 0);
        let segments = [app1.clone(), app1].concat();
        assert_eq!(
            detect("too_far", &with_leading_segments(&image, &segments)),
            None
        );
    }

    #[test]
    fn icc_profile_found_past_fill_bytes_and_non_jdvrif_app2() {
        let image =
            image_with_signatures_at(DEFAULT_ICC_SIG_INDEX_ABS, DEFAULT_JDVRIF_SIG_INDEX_ABS);
        // Set a realistic APP2 length covering the template header on `image`.
        let mut valid_image = image;
        valid_image[4..6].copy_from_slice(&0x0360u16.to_be_bytes());
        let mut lead = vec![0xFF, 0xFF]; // fill bytes before camera MPF APP2
        lead.extend_from_slice(&[0xFF, 0xE2, 0x00, 0x08, b'M', b'P', b'F', 0, 0, 0]);
        lead.extend_from_slice(&[0xFF, 0xFF]); // fill bytes before jdvrif APP2
        let shifted = with_leading_segments(&valid_image, &lead);
        assert_eq!(
            detect("fill_and_mpf", &shifted),
            Some(MetadataLayout::Icc(DEFAULT_ICC_SIG_INDEX_ABS + lead.len()))
        );

        // Short APP2 length stopping ahead of JDVRIF_SIG must not match.
        let mut short_app2 = valid_image;
        short_app2[4..6].copy_from_slice(&0x0020u16.to_be_bytes());
        assert_eq!(detect("short_app2", &short_app2), None);
    }

    #[test]
    fn short_file_is_not_recognised() {
        let path = temp_path("short");
        std::fs::write(&path, b"tiny").unwrap();
        let mut file = File::open(&path).unwrap();
        assert_eq!(detect_metadata_layout(&mut file, 4).unwrap(), None);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn bluesky_signature_accepted_only_at_its_fixed_offset() {
        for (offset, expected) in [
            (BLUESKY_JDVRIF_SIG_INDEX_ABS, Some(MetadataLayout::Bluesky)),
            (BLUESKY_JDVRIF_SIG_INDEX_ABS - 1, None),
            (BLUESKY_JDVRIF_SIG_INDEX_ABS + 1, None),
        ] {
            let path = temp_path("bluesky");
            let mut data = vec![0u8; 0x1D1];
            data[..4].copy_from_slice(&BLUESKY_JPEG_EXIF_PREFIX);
            data[offset..offset + JDVRIF_SIG.len()].copy_from_slice(&JDVRIF_SIG);
            std::fs::write(&path, &data).unwrap();
            let mut file = File::open(&path).unwrap();
            assert_eq!(
                detect_metadata_layout(&mut file, data.len()).unwrap(),
                expected
            );
            let _ = std::fs::remove_file(&path);
        }

        // Without the JPEG SOI + APP1 prefix (FF D8 FF E1), a bare signature at
        // offset 453 is not routed to the Bluesky path.
        let path = temp_path("bluesky_non_jpeg");
        let mut non_jpeg = vec![0u8; 0x1D1];
        non_jpeg[BLUESKY_JDVRIF_SIG_INDEX_ABS..BLUESKY_JDVRIF_SIG_INDEX_ABS + JDVRIF_SIG.len()]
            .copy_from_slice(&JDVRIF_SIG);
        std::fs::write(&path, &non_jpeg).unwrap();
        let mut file = File::open(&path).unwrap();
        assert_eq!(
            detect_metadata_layout(&mut file, non_jpeg.len()).unwrap(),
            None
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn default_icc_header_accepts_gray_and_supported_classes() {
        for sig in [
            &crate::constants::ICC_GRAY_PROFILE_SIG[..],
            b"scnrRGB ",
            b"spacRGB ",
            b"prtrGRAY",
        ] {
            let mut data =
                image_with_signatures_at(DEFAULT_ICC_SIG_INDEX_ABS, DEFAULT_JDVRIF_SIG_INDEX_ABS);
            data[DEFAULT_ICC_SIG_INDEX_ABS..DEFAULT_ICC_SIG_INDEX_ABS + sig.len()]
                .copy_from_slice(sig);
            assert_eq!(
                find_default_icc_sig_index(&data),
                Some(DEFAULT_ICC_SIG_INDEX_ABS),
                "expected signature {:?} to be accepted",
                std::str::from_utf8(sig)
            );
        }

        for bad in [b"linkRGB " as &[u8], b"mntrCMYK", b"abstRGB ", b"mntrGRA "] {
            let mut data =
                image_with_signatures_at(DEFAULT_ICC_SIG_INDEX_ABS, DEFAULT_JDVRIF_SIG_INDEX_ABS);
            data[DEFAULT_ICC_SIG_INDEX_ABS..DEFAULT_ICC_SIG_INDEX_ABS + bad.len()]
                .copy_from_slice(bad);
            assert_eq!(
                find_default_icc_sig_index(&data),
                None,
                "expected signature {:?} to be rejected",
                std::str::from_utf8(bad)
            );
        }
    }
}
