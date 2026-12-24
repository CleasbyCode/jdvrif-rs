use crate::common::update_value;
use crate::constants::{
    DEFAULT_ICC_SIG_INDEX_ABS,
    DEFAULT_ICC_TEMPLATE, DEFAULT_JDVRIF_SIG_INDEX_ABS, DEFAULT_METADATA_PREFIX_BYTES,
    DEFLATED_DATA_FILE_SIZE_INDEX, ICC_GRAY_PROFILE_SIG, ICC_PROFILE_SIG, JDVRIF_SIG,
    MAX_DEFAULT_EMBEDDABLE_ICC_BYTES, PROFILE_DATA_SIZE,
    PROFILE_SIZE_DIFF, PROFILE_SIZE_INDEX, SEGMENTS_TOTAL_VAL_INDEX, SEGMENT_DATA_SIZE,
    SEGMENT_HEADER_LENGTH, SEGMENT_HEADER_SIZE_INDEX, SEGMENT_SIG_LENGTH, SOI_SIG_LENGTH,
};
use crate::output_file::OutputFile;
use std::cmp;

/// Summary returned by the streaming segmenter — mirrors C++ SegmentedEmbedSummary.
#[derive(Clone, Copy)]
pub(crate) struct SegmentedEmbedSummary {
    pub embedded_image_size: usize,
    pub first_segment_size: u16,
    pub total_segments: u16,
    pub progressive: bool,
}

impl Default for SegmentedEmbedSummary {
    fn default() -> Self {
        Self {
            embedded_image_size: 0,
            first_segment_size: 0,
            total_segments: 0,
            progressive: true,
        }
    }
}

#[cfg(test)]
pub(crate) fn make_default_segment_template() -> Result<Vec<u8>, String> {
    make_default_segment_template_for_cover(&[])
}

fn decoy_scan_byte(template_bytes: &[u8], index: usize) -> u8 {
    const POST_META_OFFSET: usize = 0x2E6;
    const POST_META_LEN: usize = 45;
    let seed = usize::from(template_bytes[POST_META_OFFSET + (index % POST_META_LEN)]);
    let mixed = seed.wrapping_add(index.wrapping_mul(0x5D).wrapping_add(0x17)) % 0xFE;
    (mixed + 1) as u8
}

fn fill_default_template_decoy_tail(tail: &mut [u8], template_bytes: &[u8]) {
    const DECOY_OFFSET: usize = 0x1F4;
    const DECOY_LEN: usize = 236;
    const DQT0_LEN: usize = 69;
    const DQT1_LEN: usize = 69;
    const SOF2_LEN: usize = 19;
    const DHT0_LEN: usize = 30;
    const DHT1_LEN: usize = 29;
    const SOS_LEN: usize = 14;
    const SCAN6_LEN: usize = 6;
    const _: () = assert!(
        DQT0_LEN + DQT1_LEN + SOF2_LEN + DHT0_LEN + DHT1_LEN + SOS_LEN + SCAN6_LEN == DECOY_LEN
            && DECOY_OFFSET + DECOY_LEN == SEGMENTS_TOTAL_VAL_INDEX
    );

    if tail.is_empty() {
        return;
    }

    let decoy = &template_bytes[DECOY_OFFSET..DECOY_OFFSET + DECOY_LEN];
    if tail.len() >= DECOY_LEN {
        tail[..DECOY_LEN].copy_from_slice(decoy);
        for (i, byte) in tail[DECOY_LEN..].iter_mut().enumerate() {
            *byte = decoy_scan_byte(template_bytes, i);
        }
        return;
    }

    if tail.len() < SOF2_LEN + SOS_LEN + 2 {
        for (i, byte) in tail.iter_mut().enumerate() {
            *byte = decoy_scan_byte(template_bytes, i);
        }
        return;
    }

    let mut extra_budget = tail.len() - 2 - (SOF2_LEN + SOS_LEN);
    let use_dqt0 = extra_budget >= DQT0_LEN;
    if use_dqt0 {
        extra_budget -= DQT0_LEN;
    }
    let use_dht0 = extra_budget >= DHT0_LEN;
    if use_dht0 {
        extra_budget -= DHT0_LEN;
    }
    let use_dqt1 = extra_budget >= DQT1_LEN;
    if use_dqt1 {
        extra_budget -= DQT1_LEN;
    }
    let use_dht1 = extra_budget >= DHT1_LEN;

    let mut pos = 0usize;
    let mut emit = |off: usize, len: usize| {
        tail[pos..pos + len].copy_from_slice(&decoy[off..off + len]);
        pos += len;
    };

    if use_dqt0 {
        emit(0, DQT0_LEN);
    }
    if use_dqt1 {
        emit(DQT0_LEN, DQT1_LEN);
    }
    emit(DQT0_LEN + DQT1_LEN, SOF2_LEN);
    if use_dht0 {
        emit(DQT0_LEN + DQT1_LEN + SOF2_LEN, DHT0_LEN);
    }
    if use_dht1 {
        emit(DQT0_LEN + DQT1_LEN + SOF2_LEN + DHT0_LEN, DHT1_LEN);
    }
    emit(
        DQT0_LEN + DQT1_LEN + SOF2_LEN + DHT0_LEN + DHT1_LEN,
        SOS_LEN,
    );

    drop(emit);

    let scan6_take = cmp::min(tail.len() - pos, SCAN6_LEN);
    tail[pos..pos + scan6_take]
        .copy_from_slice(&decoy[DECOY_LEN - SCAN6_LEN..DECOY_LEN - SCAN6_LEN + scan6_take]);
    pos += scan6_take;
    for (i, byte) in tail[pos..].iter_mut().enumerate() {
        *byte = decoy_scan_byte(template_bytes, i);
    }
}

pub(crate) fn make_default_segment_template_for_cover(
    custom_icc: &[u8],
) -> Result<Vec<u8>, String> {
    if DEFAULT_ICC_TEMPLATE.len() != DEFAULT_METADATA_PREFIX_BYTES {
        return Err("Internal Error: Corrupt default ICC segment template.".to_string());
    }

    // The template is exactly DEFAULT_METADATA_PREFIX_BYTES (checked above).
    const _: () = assert!(
        DEFAULT_ICC_SIG_INDEX_ABS + ICC_PROFILE_SIG.len() <= DEFAULT_METADATA_PREFIX_BYTES
            && DEFAULT_ICC_SIG_INDEX_ABS + ICC_GRAY_PROFILE_SIG.len()
                <= DEFAULT_METADATA_PREFIX_BYTES
            && DEFAULT_JDVRIF_SIG_INDEX_ABS + JDVRIF_SIG.len() <= DEFAULT_METADATA_PREFIX_BYTES
            && INITIAL_HEADER_BYTES + 128 <= SEGMENTS_TOTAL_VAL_INDEX
    );
    let mut out = DEFAULT_ICC_TEMPLATE.to_vec();

    if !custom_icc.is_empty() {
        if custom_icc.len() < 132 || custom_icc.len() > MAX_DEFAULT_EMBEDDABLE_ICC_BYTES {
            return Err(
                "Internal Error: Resolved cover ICC profile exceeds default container budget."
                    .to_string(),
            );
        }
        out[INITIAL_HEADER_BYTES..INITIAL_HEADER_BYTES + custom_icc.len()]
            .copy_from_slice(custom_icc);
        let tail_start = INITIAL_HEADER_BYTES + custom_icc.len();
        fill_default_template_decoy_tail(
            &mut out[tail_start..SEGMENTS_TOTAL_VAL_INDEX],
            DEFAULT_ICC_TEMPLATE,
        );
        // Restore the initial 32-bit ICC profile size placeholder (65519 = 0x0000FFEF)
        // expected by EmbeddedJpgWriter::begin() in both single- and multi-segment modes.
        out[INITIAL_HEADER_BYTES..INITIAL_HEADER_BYTES + 4]
            .copy_from_slice(&[0x00, 0x00, 0xFF, 0xEF]);
        // Clear ProfileID (MD5) and 28 reserved header bytes so NO_ZLIB_COMPRESSION_ID_INDEX
        // (template offset 0x80 = icc[108]) starts at 0 and CMS engines never flag a stale MD5.
        out[INITIAL_HEADER_BYTES + 84..INITIAL_HEADER_BYTES + 128].fill(0);
    }

    out[DEFAULT_JDVRIF_SIG_INDEX_ABS..DEFAULT_JDVRIF_SIG_INDEX_ABS + JDVRIF_SIG.len()]
        .copy_from_slice(&JDVRIF_SIG);
    if crate::recover::find_default_icc_sig_index(&out).is_none() {
        return Err("Internal Error: Corrupt default ICC segment template.".to_string());
    }
    Ok(out)
}

fn make_icc_header(segment_length: u16, segment_index: usize) -> [u8; 18] {
    let mut header = [
        0xFF, 0xE2, 0x00, 0x00, b'I', b'C', b'C', b'_', b'P', b'R', b'O', b'F', b'I', b'L', b'E',
        0x00, 0x00, 0x01,
    ];
    header[2] = (segment_length >> 8) as u8;
    header[3] = (segment_length & 0xFF) as u8;
    header[15] = ((segment_index >> 8) & 0xFF) as u8;
    header[16] = (segment_index & 0xFF) as u8;
    header
}

const INITIAL_HEADER_BYTES: usize = SOI_SIG_LENGTH + SEGMENT_SIG_LENGTH + SEGMENT_HEADER_LENGTH;
pub(crate) const TWITTER_FIRST_SEGMENT_LIMIT: usize = 10 * 1024;
const SIZE_OVERFLOW_ERROR: &str = "File Size Error: Segment output size overflow.";

/// How the template and payload are laid out ahead of the cover. The one
/// place that sizes it, shared by the up-front size check and the writer.
/// Mirrors C++ `IccLayout`.
struct IccLayout {
    single_segment: bool,
    /// Multi-segment: template tail + payload.
    payload_size: usize,
    /// Multi-segment only.
    segments_required: usize,
    /// Bytes written before the cover.
    icc_data_size: usize,
}

fn icc_layout(template_size: usize, encrypted_size: usize) -> Result<IccLayout, String> {
    if template_size < INITIAL_HEADER_BYTES {
        return Err("Internal Error: Corrupt segment header.".to_string());
    }
    let single_segment_size = template_size
        .checked_add(encrypted_size)
        .ok_or_else(|| SIZE_OVERFLOW_ERROR.to_string())?;
    if single_segment_size <= SEGMENT_DATA_SIZE + INITIAL_HEADER_BYTES {
        return Ok(IccLayout {
            single_segment: true,
            payload_size: 0,
            segments_required: 0,
            icc_data_size: single_segment_size,
        });
    }

    let payload_size = (template_size - INITIAL_HEADER_BYTES)
        .checked_add(encrypted_size)
        .ok_or_else(|| SIZE_OVERFLOW_ERROR.to_string())?;
    // payload_size > 0 here: the data overflows a single segment.
    let segments_required = payload_size.div_ceil(SEGMENT_DATA_SIZE);
    if segments_required > usize::from(u16::MAX) {
        return Err("File Size Error: Segment count exceeds supported limit.".to_string());
    }
    let icc_data_size = segments_required
        .checked_mul(SEGMENT_SIG_LENGTH + SEGMENT_HEADER_LENGTH)
        .and_then(|header_bytes| header_bytes.checked_add(payload_size))
        .and_then(|size| size.checked_add(SOI_SIG_LENGTH))
        .ok_or_else(|| SIZE_OVERFLOW_ERROR.to_string())?;
    Ok(IccLayout {
        single_segment: false,
        payload_size,
        segments_required,
        icc_data_size,
    })
}

/// Exact size of the image `EmbeddedJpgWriter` produces
/// from a segment template, an encrypted payload and a cover of these sizes:
/// the template, the payload spread over as many ICC segments as it needs
/// (each with its own header), then the cover. Mirrors C++ `embeddedJpgSize`.
pub(crate) fn embedded_jpg_size(
    template_size: usize,
    encrypted_size: usize,
    jpg_size: usize,
) -> Result<usize, String> {
    icc_layout(template_size, encrypted_size)?
        .icc_data_size
        .checked_add(jpg_size)
        .ok_or_else(|| "File Size Error: Embedded image size overflow.".to_string())
}

fn first_icc_segment_size(layout: &IccLayout) -> usize {
    if layout.single_segment {
        layout.icc_data_size - (SOI_SIG_LENGTH + SEGMENT_SIG_LENGTH)
    } else {
        layout.payload_size.min(SEGMENT_DATA_SIZE) + SEGMENT_HEADER_LENGTH
    }
}

/// Whether a default-mode image of these sizes fits X-Twitter's 10 KiB
/// first-segment limit (independent of the cover size).
pub(crate) fn default_mode_first_segment_fits_twitter(
    template_size: usize,
    encrypted_size: usize,
) -> Result<bool, String> {
    Ok(first_icc_segment_size(&icc_layout(template_size, encrypted_size)?)
        <= TWITTER_FIRST_SEGMENT_LIMIT)
}

const WRITE_OUTPUT_ERROR: &str = "Write File Error: Failed to write complete output file.";

/// Writes the default-mode image as the encrypted payload is produced, so the
/// ciphertext goes straight into its ICC segments and is never staged in a
/// file of its own: SOI, the cover's kept leading segments (its Adobe APP14,
/// if any), the ICC segments carrying the template and the payload, then the
/// rest of the cover. Mirrors C++ `EmbeddedJpgWriter` (segmentation.cpp).
///
/// The layout is fixed up front from `encrypted_size`, which the caller knows
/// exactly before encrypting; `finish` refuses a payload of any other size.
pub(crate) struct EmbeddedJpgWriter {
    encrypted_size: usize,
    encrypted_left: usize,
    cover_progressive: bool,
    single_segment: bool,
    begun: bool,
    // Multi-segment state: payload bytes (template tail + ciphertext) still to
    // place, the room left in the segment being filled, and its index.
    payload_left: usize,
    segment_room: usize,
    segment_index: usize,
    segments_required: usize,
    summary: SegmentedEmbedSummary,
}

impl EmbeddedJpgWriter {
    pub(crate) fn new(encrypted_size: usize, cover_progressive: bool) -> Self {
        Self {
            encrypted_size,
            encrypted_left: encrypted_size,
            cover_progressive,
            single_segment: false,
            begun: false,
            payload_left: 0,
            segment_room: 0,
            segment_index: 0,
            segments_required: 0,
            summary: SegmentedEmbedSummary::default(),
        }
    }

    /// Writes everything ahead of the payload. Call once, after `segment_vec`
    /// holds its final KDF metadata and before the first `append_encrypted`.
    pub(crate) fn begin(
        &mut self,
        out: &mut OutputFile,
        segment_vec: &mut [u8],
        leading_segments: &[u8],
    ) -> Result<(), String> {
        if self.begun {
            return Err("Internal Error: Embedded image output started twice.".to_string());
        }
        self.begun = true;

        let layout = icc_layout(segment_vec.len(), self.encrypted_size)?;
        self.single_segment = layout.single_segment;

        if layout.single_segment {
            let single_segment_size = layout.icc_data_size;
            let segment_size = single_segment_size - (SOI_SIG_LENGTH + SEGMENT_SIG_LENGTH);
            let profile_size = segment_size - PROFILE_SIZE_DIFF;
            update_value(segment_vec, SEGMENT_HEADER_SIZE_INDEX, segment_size, 2)?;
            update_value(segment_vec, PROFILE_SIZE_INDEX, profile_size, 2)?;
            update_value(
                segment_vec,
                DEFLATED_DATA_FILE_SIZE_INDEX,
                single_segment_size - PROFILE_DATA_SIZE,
                4,
            )?;

            // The template's own segment takes the whole payload, which
            // follows it without any further header.
            for part in [
                &segment_vec[..SOI_SIG_LENGTH],
                leading_segments,
                &segment_vec[SOI_SIG_LENGTH..],
            ] {
                out.write(part, WRITE_OUTPUT_ERROR)?;
            }
            self.summary = SegmentedEmbedSummary {
                embedded_image_size: single_segment_size,
                first_segment_size: segment_size as u16,
                total_segments: 0,
                progressive: self.cover_progressive,
            };
            return Ok(());
        }

        self.payload_left = layout.payload_size;
        self.segments_required = layout.segments_required;
        update_value(
            segment_vec,
            SEGMENTS_TOTAL_VAL_INDEX,
            layout.segments_required,
            2,
        )?;
        update_value(
            segment_vec,
            DEFLATED_DATA_FILE_SIZE_INDEX,
            layout.icc_data_size - PROFILE_DATA_SIZE,
            4,
        )?;
        self.summary = SegmentedEmbedSummary {
            embedded_image_size: layout.icc_data_size,
            first_segment_size: (layout.payload_size.min(SEGMENT_DATA_SIZE) + SEGMENT_HEADER_LENGTH)
                as u16,
            total_segments: layout.segments_required as u16,
            progressive: self.cover_progressive,
        };

        for part in [&segment_vec[..SOI_SIG_LENGTH], leading_segments] {
            out.write(part, WRITE_OUTPUT_ERROR)?;
        }
        // The payload stream opens with the template's bytes beyond its
        // header; the ciphertext follows as it arrives.
        self.append_payload(out, &segment_vec[INITIAL_HEADER_BYTES..])
    }

    /// Multi-segment only: each segment is an 18-byte ICC header followed by
    /// its data portion. Small pieces coalesce in `OutputFile`'s buffer.
    fn append_payload(&mut self, out: &mut OutputFile, mut bytes: &[u8]) -> Result<(), String> {
        while !bytes.is_empty() {
            if self.segment_room == 0 {
                if self.payload_left == 0 || self.segment_index >= self.segments_required {
                    return Err(
                        "Read Error: Encrypted payload is longer than expected.".to_string()
                    );
                }
                self.segment_index += 1;
                self.segment_room = self.payload_left.min(SEGMENT_DATA_SIZE);
                let segment_length = u16::try_from(self.segment_room + SEGMENT_HEADER_LENGTH)
                    .map_err(|_| "File Size Error: Segment size overflow.".to_string())?;
                out.write(
                    &make_icc_header(segment_length, self.segment_index),
                    WRITE_OUTPUT_ERROR,
                )?;
            }
            let take = bytes.len().min(self.segment_room);
            out.write(&bytes[..take], WRITE_OUTPUT_ERROR)?;
            bytes = &bytes[take..];
            self.segment_room -= take;
            self.payload_left -= take;
        }
        Ok(())
    }

    /// The next bytes of the encrypted payload, in order.
    pub(crate) fn append_encrypted(
        &mut self,
        out: &mut OutputFile,
        bytes: &[u8],
    ) -> Result<(), String> {
        if !self.begun {
            return Err("Internal Error: Embedded image output not started.".to_string());
        }
        if bytes.len() > self.encrypted_left {
            return Err("Read Error: Encrypted payload is longer than expected.".to_string());
        }
        self.encrypted_left -= bytes.len();
        if self.single_segment {
            out.write(bytes, WRITE_OUTPUT_ERROR)
        } else {
            self.append_payload(out, bytes)
        }
    }

    /// Checks the payload is complete, writes the cover and reports the
    /// finished image.
    pub(crate) fn finish(
        self,
        out: &mut OutputFile,
        leading_segments: &[u8],
        cover: &[u8],
    ) -> Result<SegmentedEmbedSummary, String> {
        if !self.begun {
            return Err("Internal Error: Embedded image output not started.".to_string());
        }
        if self.encrypted_left != 0 || self.payload_left != 0 || self.segment_room != 0 {
            return Err("Read Error: Encrypted payload size mismatch.".to_string());
        }
        out.write(cover, "Write File Error: Output data too large to write.")?;
        let mut summary = self.summary;
        summary.embedded_image_size = leading_segments
            .len()
            .checked_add(cover.len())
            .and_then(|tail| summary.embedded_image_size.checked_add(tail))
            .ok_or_else(|| "File Size Error: Embedded image size overflow.".to_string())?;
        Ok(summary)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_size_counts_template_and_segment_headers() {
        let template = DEFAULT_ICC_TEMPLATE.len();
        let cover = 1 << 20;
        // Payload plus cover exactly at the 2 GiB cap: the finished image is
        // larger by the template tail and one 18-byte ICC header per segment.
        let encrypted = crate::constants::MAX_SIZE_CONCEAL - cover;
        let total = embedded_jpg_size(template, encrypted, cover).unwrap();
        assert_eq!(total - crate::constants::MAX_SIZE_CONCEAL, 590_531);
        assert!(crate::conceal_helpers::validate_combined_size_limits(
            encrypted, template, cover
        )
        .is_err());

        // Single segment: template + payload, then the cover.
        assert_eq!(
            embedded_jpg_size(template, 10, 100).unwrap(),
            template + 110
        );
    }

    #[test]
    fn default_template_uses_canonical_icc_bytes() {
        let template = make_default_segment_template().expect("default template should build");
        assert_eq!(template.len(), DEFAULT_ICC_TEMPLATE.len());
        assert_eq!(template, DEFAULT_ICC_TEMPLATE);

        // Guard against zero-filled placeholder regressions in ICC profile payload.
        assert_eq!(&template[56..60], b"acsp");
        // Decoy JPEG segments immediately follow the 480-byte sRGB profile at 0x1F4.
        assert_eq!(&template[0x1F4..0x1F9], &[0xFF, 0xDB, 0x00, 0x43, 0x00]);
        assert_eq!(&template[0x27E..0x282], &[0xFF, 0xC2, 0x00, 0x11]);
        assert_eq!(&template[0x2CC..0x2D0], &[0xFF, 0xDA, 0x00, 0x0C]);
        assert_eq!(template[0x352], 0x90);

        // Custom grayscale ICC profile embeds cleanly with mntrGRAY header and decoy JPEG tail.
        let gray_icc = crate::icc_profile::make_default_gray_icc_profile();
        let gray_template =
            make_default_segment_template_for_cover(&gray_icc).expect("gray template should build");
        assert_eq!(gray_template.len(), DEFAULT_METADATA_PREFIX_BYTES);
        assert_eq!(&gray_template[20..24], &[0x00, 0x00, 0xFF, 0xEF]);
        assert_eq!(
            &gray_template[DEFAULT_ICC_SIG_INDEX_ABS..DEFAULT_ICC_SIG_INDEX_ABS + 8],
            &ICC_GRAY_PROFILE_SIG
        );
        assert_eq!(&gray_template[56..60], b"acsp");
        assert!(gray_template[INITIAL_HEADER_BYTES + 84..INITIAL_HEADER_BYTES + 128]
            .iter()
            .all(|&b| b == 0));
        let gray_tail_start = INITIAL_HEADER_BYTES + gray_icc.len();
        assert_eq!(
            &gray_template[gray_tail_start..gray_tail_start + 5],
            &[0xFF, 0xDB, 0x00, 0x43, 0x00]
        );
        assert!(gray_template[gray_tail_start + 236..SEGMENTS_TOTAL_VAL_INDEX]
            .iter()
            .all(|&b| b != 0x00 && b != 0xFF));

        // 588-byte custom RGB ICC leaves 128 bytes: emits DQT0 + SOF2 + SOS + non-zero scan bytes.
        let mut srgb_588 = crate::icc_profile::make_default_srgb_icc_profile();
        srgb_588.resize(588, 0);
        let t588 =
            make_default_segment_template_for_cover(&srgb_588).expect("588B template should build");
        let t588_tail = INITIAL_HEADER_BYTES + 588;
        assert_eq!(&t588[t588_tail..t588_tail + 5], &[0xFF, 0xDB, 0x00, 0x43, 0x00]);
        assert_eq!(&t588[t588_tail + 69..t588_tail + 73], &[0xFF, 0xC2, 0x00, 0x11]);
        assert_eq!(&t588[t588_tail + 88..t588_tail + 92], &[0xFF, 0xDA, 0x00, 0x0C]);
    }

    #[test]
    fn embedded_writer_matches_the_sized_layout_and_refuses_a_wrong_size() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let cover = b"\xff\xdbCOVER-BODY\xff\xd9";
        let leading = b"\xff\xee\x00\x04AB";
        // One payload that fits the template's own segment, one on the
        // boundary of a second segment, one spread over several.
        for encrypted_size in [1usize, 40_000, SEGMENT_DATA_SIZE, 200_000] {
            let path = std::env::temp_dir().join(format!(
                "jdvrif_writer_{nonce}_{}_{encrypted_size}",
                std::process::id()
            ));
            let mut template = make_default_segment_template().expect("template");
            let encrypted: Vec<u8> = (0..encrypted_size).map(|i| (i * 7 + 3) as u8).collect();
            let mut out = OutputFile::create(&path, 4096).expect("create");
            let mut writer = EmbeddedJpgWriter::new(encrypted_size, true);
            assert!(writer.append_encrypted(&mut out, b"x").is_err());
            writer
                .begin(&mut out, &mut template, leading)
                .expect("begin");
            // Uneven pieces, as the encryptor hands them over.
            for piece in encrypted.chunks(4099) {
                writer.append_encrypted(&mut out, piece).expect("append");
            }
            let summary = writer.finish(&mut out, leading, cover).expect("finish");
            out.close("close", false).expect("close");

            let image = std::fs::read(&path).expect("read");
            let _ = std::fs::remove_file(&path);
            let expected = embedded_jpg_size(template.len(), encrypted_size, cover.len())
                .expect("size")
                + leading.len();
            assert_eq!(image.len(), expected, "size for {encrypted_size}");
            assert_eq!(summary.embedded_image_size, expected);
            assert!(image.ends_with(cover));
            assert_eq!(
                &image[SOI_SIG_LENGTH..SOI_SIG_LENGTH + leading.len()],
                leading
            );
            // Every ciphertext byte is present, in order, between the headers.
            let payload: Vec<u8> = if summary.total_segments == 0 {
                image[SOI_SIG_LENGTH + leading.len()..image.len() - cover.len()].to_vec()
            } else {
                let mut payload = Vec::new();
                let mut at = SOI_SIG_LENGTH + leading.len();
                for _ in 0..summary.total_segments {
                    let length = usize::from(u16::from_be_bytes([image[at + 2], image[at + 3]]));
                    payload.extend_from_slice(
                        &image[at + SEGMENT_SIG_LENGTH + SEGMENT_HEADER_LENGTH
                            ..at + SEGMENT_SIG_LENGTH + length],
                    );
                    at += SEGMENT_SIG_LENGTH + length;
                }
                assert_eq!(at, image.len() - cover.len());
                payload
            };
            assert!(
                payload.ends_with(&encrypted),
                "payload for {encrypted_size}"
            );
        }

        // A payload shorter or longer than the size the layout was built for.
        let path =
            std::env::temp_dir().join(format!("jdvrif_writer_bad_{nonce}_{}", std::process::id()));
        let mut template = make_default_segment_template().expect("template");
        let mut out = OutputFile::create(&path, 4096).expect("create");
        let mut writer = EmbeddedJpgWriter::new(100_000, true);
        writer.begin(&mut out, &mut template, &[]).expect("begin");
        assert!(writer.begin(&mut out, &mut template, &[]).is_err());
        writer
            .append_encrypted(&mut out, &[0u8; 99_999])
            .expect("append");
        assert!(writer.append_encrypted(&mut out, &[0u8; 2]).is_err());
        assert!(writer.finish(&mut out, &[], cover).is_err());
        drop(out);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn default_mode_first_segment_fits_twitter_exact_boundaries() {
        let tmpl = DEFAULT_METADATA_PREFIX_BYTES;
        assert!(default_mode_first_segment_fits_twitter(tmpl, 9393).unwrap());
        assert!(!default_mode_first_segment_fits_twitter(tmpl, 9394).unwrap());
        assert!(!default_mode_first_segment_fits_twitter(tmpl, 70_000).unwrap());

        // Single encryption frame overhead: 1 + filename_len + 4 + 17.
        let enc_for = |stored: usize, fname_len: usize| stored + 1 + fname_len + 4 + 17;
        assert!(default_mode_first_segment_fits_twitter(tmpl, enc_for(9366, 5)).unwrap());
        assert!(!default_mode_first_segment_fits_twitter(tmpl, enc_for(9367, 5)).unwrap());
        assert!(default_mode_first_segment_fits_twitter(tmpl, enc_for(9351, 20)).unwrap());
        assert!(!default_mode_first_segment_fits_twitter(tmpl, enc_for(9352, 20)).unwrap());
        assert!(!default_mode_first_segment_fits_twitter(tmpl, enc_for(9366, 20)).unwrap());

        assert!(default_mode_first_segment_fits_twitter(10, 100).is_err());
    }

}
