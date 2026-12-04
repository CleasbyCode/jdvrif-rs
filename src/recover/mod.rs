mod modes;
mod output;

use crate::common::{
    open_validated_file_for_read, read_opened_file_bounded, OpenedInputFile,
};
use crate::conceal_helpers::{begin_step, end_step, fail_step, format_size_precise};
use crate::constants::{
    BLUESKY_JDVRIF_SIG_INDEX_ABS, DEFAULT_ICC_SIG_INDEX_ABS, DEFAULT_JDVRIF_SIG_INDEX_ABS,
    ICC_PROFILE_SIG, JDVRIF_SIG, REDDIT_UPLOAD_SIZE_LIMIT, TWITTER_UPLOAD_SIZE_LIMIT,
};
use crate::extract::read_exact_at;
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

/// Absolute index of the ICC profile signature of a default-mode image.
fn find_default_icc_sig_index(prefix: &[u8]) -> Option<usize> {
    if prefix.get(..2) != Some(&[0xFF, 0xD8][..]) {
        return None;
    }
    let mut pos = 2usize;
    for _ in 0..=MAX_LEADING_SEGMENTS {
        if *prefix.get(pos)? != 0xFF {
            return None;
        }
        // JPEG permits arbitrary 0xFF fill bytes ahead of any marker code; the
        // segment header starts at the last 0xFF before the code byte.
        while prefix.get(pos + 1) == Some(&0xFF) {
            pos += 1;
            if pos - 2 > MAX_LEADING_SEGMENT_BYTES {
                return None;
            }
        }
        let header = prefix.get(pos..pos + 4)?;
        if pos - 2 > MAX_LEADING_SEGMENT_BYTES {
            return None;
        }
        let marker = header[1];
        if !((0xE0..=0xEF).contains(&marker) || marker == 0xFE) {
            return None;
        }
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        if length < 2 {
            return None;
        }
        if marker == 0xE2 {
            let icc_index = pos - 2 + DEFAULT_ICC_SIG_INDEX_ABS;
            let jdvrif_index =
                icc_index + (DEFAULT_JDVRIF_SIG_INDEX_ABS - DEFAULT_ICC_SIG_INDEX_ABS);
            let min_template_end = jdvrif_index + JDVRIF_SIG.len();
            if 2 + length >= min_template_end - pos
                && has_signature_at(prefix, icc_index, &ICC_PROFILE_SIG)
                && has_signature_at(prefix, jdvrif_index, &JDVRIF_SIG)
            {
                return Some(icc_index);
            }
        }
        pos += 2 + length;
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
    println!(
        "\nImage file: {} ({}).",
        crate::common::display_safe_filename(image_file_path),
        format_size_precise(image_file_size)
    );

    match detect_metadata_layout(&mut image_file, image_file_size).map_err(JdvrifError::from)? {
        Some(MetadataLayout::Icc(icc_index)) => {
            println!();
            begin_step("Locating hidden data");
            recover_from_icc_path(image_file, image_file_size, icc_index)?;
            return Ok(());
        }
        Some(MetadataLayout::Bluesky) => {
            println!();
            begin_step("Locating hidden data");
            return recover_from_bluesky_path(image_file, image_file_size);
        }
        None => {}
    }

    // Reddit and X-Twitter strip APP metadata, so identify these formats from
    // keyed DCT headers and their inner encrypted-envelope markers. Keep them
    // last so ICC and Bluesky retain priority, and bound the full image read by
    // Reddit's larger upload limit.
    //
    // These formats cannot follow the "validate declared size, then KEY, then
    // extract" ordering the ICC and Bluesky paths use. Their declared payload
    // sizes live in keyed DCT coefficients. Each native carrier caps dimensions,
    // coefficient counts, and declared payload capacity; the platform upload
    // limits cap the read below. Keep those caps in mind before raising them.
    if image_file_size <= REDDIT_UPLOAD_SIZE_LIMIT {
        let image = read_opened_file_bounded(&mut image_file, REDDIT_UPLOAD_SIZE_LIMIT)
            .map_err(JdvrifError::from)?;
        drop(image_file);

        // The carrier's coefficient positions derive from the recovery KEY, so
        // the KEY has to come first: without it there is nothing to locate. A
        // wrong KEY and an image with no carrier therefore share one message.
        // That hides where a payload is, not whether one exists -- see
        // reddit_steg.cpp on what statistical steganalysis can still see.
        //
        // The carrier key costs one Argon2id run, so testing a KEY guess against
        // the carrier costs as much as testing it against the envelope.
        let recovery_key = crate::decrypt::get_recovery_key().map_err(JdvrifError::from)?;
        println!();
        begin_step("Locating hidden data");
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
        data[icc_at..icc_at + ICC_PROFILE_SIG.len()].copy_from_slice(&ICC_PROFILE_SIG);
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
}
