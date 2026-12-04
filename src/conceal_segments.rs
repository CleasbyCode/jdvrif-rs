use crate::common::{span_has_range, update_value};
use crate::constants::{
    BLUESKY_ARTIST_FIELD_SIZE_DIFF, BLUESKY_ARTIST_FIELD_SIZE_INDEX,
    BLUESKY_COMPRESSED_FILE_SIZE_INDEX, BLUESKY_EXIF_SEGMENT_DATA_INSERT_INDEX,
    BLUESKY_EXIF_SEGMENT_SIZE_INDEX, BLUESKY_EXIF_TEMPLATE, DEFAULT_ICC_SIG_INDEX_ABS,
    DEFAULT_ICC_TEMPLATE, DEFAULT_JDVRIF_SIG_INDEX_ABS, DEFAULT_METADATA_PREFIX_BYTES,
    DEFLATED_DATA_FILE_SIZE_INDEX, ICC_PROFILE_SIG, JDVRIF_SIG, PHOTOSHOP_SEGMENT_TEMPLATE,
    PROFILE_DATA_SIZE, PROFILE_SIZE_DIFF, PROFILE_SIZE_INDEX, SEGMENTS_TOTAL_VAL_INDEX,
    SEGMENT_DATA_SIZE, SEGMENT_HEADER_LENGTH, SEGMENT_HEADER_SIZE_INDEX, SEGMENT_SIG_LENGTH,
    SOI_SIG_LENGTH, TWITTER_UPLOAD_SIZE_LIMIT, XMP_SEGMENT_TEMPLATE,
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

pub(crate) fn make_default_segment_template() -> Result<Vec<u8>, String> {
    if DEFAULT_ICC_TEMPLATE.len() != DEFAULT_METADATA_PREFIX_BYTES {
        return Err("Internal Error: Corrupt default ICC segment template.".to_string());
    }

    // The template is exactly DEFAULT_METADATA_PREFIX_BYTES (checked above).
    const _: () = assert!(
        DEFAULT_ICC_SIG_INDEX_ABS + ICC_PROFILE_SIG.len() <= DEFAULT_METADATA_PREFIX_BYTES
            && DEFAULT_JDVRIF_SIG_INDEX_ABS + JDVRIF_SIG.len() <= DEFAULT_METADATA_PREFIX_BYTES
    );
    let mut out = DEFAULT_ICC_TEMPLATE.to_vec();

    out[DEFAULT_ICC_SIG_INDEX_ABS..DEFAULT_ICC_SIG_INDEX_ABS + ICC_PROFILE_SIG.len()]
        .copy_from_slice(&ICC_PROFILE_SIG);
    out[DEFAULT_JDVRIF_SIG_INDEX_ABS..DEFAULT_JDVRIF_SIG_INDEX_ABS + JDVRIF_SIG.len()]
        .copy_from_slice(&JDVRIF_SIG);
    Ok(out)
}

pub(crate) fn make_bluesky_segment_template() -> Result<Vec<u8>, String> {
    if BLUESKY_EXIF_TEMPLATE.len() < BLUESKY_EXIF_SEGMENT_DATA_INSERT_INDEX {
        return Err("Internal Error: Corrupt Bluesky segment template.".to_string());
    }
    Ok(BLUESKY_EXIF_TEMPLATE.to_vec())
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
        return Err("File Extraction Error: Corrupt segment header.".to_string());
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

/// Whether a default-mode image of these sizes would fit X-Twitter's size and
/// first-segment limits if its cover is progressive.
pub(crate) fn default_mode_fits_twitter(
    template_size: usize,
    encrypted_size: usize,
    jpg_size: usize,
) -> Result<bool, String> {
    let layout = icc_layout(template_size, encrypted_size)?;
    let total_size = layout
        .icc_data_size
        .checked_add(jpg_size)
        .ok_or_else(|| "File Size Error: Embedded image size overflow.".to_string())?;
    let first_segment_size = if layout.single_segment {
        layout.icc_data_size - (SOI_SIG_LENGTH + SEGMENT_SIG_LENGTH)
    } else {
        layout.payload_size.min(SEGMENT_DATA_SIZE) + SEGMENT_HEADER_LENGTH
    };
    Ok(total_size <= TWITTER_UPLOAD_SIZE_LIMIT && first_segment_size <= 10 * 1024)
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

const BSKY_FIRST_MARKER_BYTES_SIZE: usize = 4;
const BSKY_VALUE_BYTE_LENGTH: usize = 4;
const BSKY_EXIF_SEGMENT_DATA_SIZE_LIMIT: usize = 65027;
const BSKY_FIRST_DATASET_SIZE_LIMIT: usize = 32767;
const BSKY_LAST_DATASET_SIZE_LIMIT: usize = 32730;
const BSKY_FIRST_DATASET_SIZE_INDEX: usize = 0x21;
const BSKY_XMP_SEGMENT_SIZE_LIMIT: usize = 60033;
const BSKY_XMP_FOOTER: &[u8] =
    b"</rdf:li></rdf:Seq></dc:creator></rdf:Description></rdf:RDF></x:xmpmeta>\n<?xpacket end=\"w\"?>";
const BSKY_DATASET_MARKER_BASE: [u8; 3] = [0x1C, 0x08, 0x0A];
const BSKY_SEGMENT_MARKER_BYTES_SIZE: usize = 2;
const BSKY_SEGMENT_SIZE_INDEX: usize = 0x2;
const BSKY_BIM_SECTION_SIZE_INDEX: usize = 0x1C;
const BSKY_BIM_SECTION_SIZE_DIFF: usize = 28;
/// Which segments the Bluesky packer fills for a ciphertext of this size: the
/// EXIF segment always, then the Photoshop segment, then the XMP overflow.
/// Mirrors blueskySegmentUse() in the C++ encryption.cpp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BlueskySegmentUse {
    pub photoshop: bool,
    pub xmp: bool,
}

pub(crate) fn bluesky_segment_use(encrypted_size: usize) -> BlueskySegmentUse {
    let exif_limit = BSKY_EXIF_SEGMENT_DATA_SIZE_LIMIT;
    let photoshop_limit = BSKY_FIRST_DATASET_SIZE_LIMIT + BSKY_LAST_DATASET_SIZE_LIMIT;
    BlueskySegmentUse {
        photoshop: encrypted_size > exif_limit,
        xmp: encrypted_size > exif_limit && encrypted_size - exif_limit > photoshop_limit,
    }
}

pub(crate) fn bluesky_embedded_segments_size(
    template_size: usize,
    encrypted_size: usize,
) -> Result<usize, String> {
    let layout = BlueskyLayout::from_encrypted_size(encrypted_size);
    let mut size = template_size
        .checked_add(layout.first_exif_size)
        .ok_or_else(|| SIZE_OVERFLOW_ERROR.to_string())?;
    if layout.has_pshop_segment() {
        let mut pshop_size = PHOTOSHOP_SEGMENT_TEMPLATE
            .len()
            .checked_add(layout.first_dataset_size)
            .ok_or_else(|| SIZE_OVERFLOW_ERROR.to_string())?;
        if layout.second_dataset_size > 0 {
            pshop_size = pshop_size
                .checked_add(BSKY_DATASET_MARKER_BASE.len() + 2)
                .and_then(|s| s.checked_add(layout.second_dataset_size))
                .ok_or_else(|| SIZE_OVERFLOW_ERROR.to_string())?;
        }
        size = size
            .checked_add(pshop_size)
            .ok_or_else(|| SIZE_OVERFLOW_ERROR.to_string())?;
    }
    if layout.has_xmp_segment() {
        let xmp_base64_size = layout
            .xmp_raw_size
            .checked_add(2)
            .ok_or_else(|| SIZE_OVERFLOW_ERROR.to_string())?
            / 3
            * 4;
        let xmp_size = XMP_SEGMENT_TEMPLATE
            .len()
            .checked_add(xmp_base64_size)
            .and_then(|s| s.checked_add(BSKY_XMP_FOOTER.len()))
            .ok_or_else(|| SIZE_OVERFLOW_ERROR.to_string())?;
        size = size
            .checked_add(xmp_size)
            .ok_or_else(|| SIZE_OVERFLOW_ERROR.to_string())?;
    }
    Ok(size)
}

const BASE64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

struct BlueskyLayout {
    first_exif_size: usize,
    first_dataset_size: usize,
    second_dataset_size: usize,
    xmp_raw_size: usize,
}

impl BlueskyLayout {
    fn from_encrypted_size(encrypted_size: usize) -> Self {
        let first_exif_size = cmp::min(encrypted_size, BSKY_EXIF_SEGMENT_DATA_SIZE_LIMIT);
        let remaining_after_exif = encrypted_size - first_exif_size;
        let first_dataset_size = cmp::min(BSKY_FIRST_DATASET_SIZE_LIMIT, remaining_after_exif);
        let remaining_after_first = remaining_after_exif - first_dataset_size;
        let second_dataset_size = cmp::min(BSKY_LAST_DATASET_SIZE_LIMIT, remaining_after_first);
        let xmp_raw_size = remaining_after_first - second_dataset_size;
        Self {
            first_exif_size,
            first_dataset_size,
            second_dataset_size,
            xmp_raw_size,
        }
    }

    fn has_xmp_segment(&self) -> bool {
        self.xmp_raw_size > 0
    }

    fn has_pshop_segment(&self) -> bool {
        self.first_dataset_size > 0 || self.second_dataset_size > 0
    }
}

fn encode_base64_triplet(a: u8, b: u8, c: u8, out: &mut Vec<u8>) {
    out.push(BASE64_TABLE[(a >> 2) as usize]);
    out.push(BASE64_TABLE[(((a & 0x03) << 4) | (b >> 4)) as usize]);
    out.push(BASE64_TABLE[(((b & 0x0F) << 2) | (c >> 6)) as usize]);
    out.push(BASE64_TABLE[(c & 0x3F) as usize]);
}

fn binary_to_base64_append_streaming(
    input: &[u8],
    out: &mut Vec<u8>,
    carry: &mut [u8; 3],
    carry_len: &mut usize,
) {
    let mut idx = 0usize;

    if *carry_len > 0 {
        while *carry_len < 3 && idx < input.len() {
            carry[*carry_len] = input[idx];
            *carry_len += 1;
            idx += 1;
        }
        if *carry_len == 3 {
            encode_base64_triplet(carry[0], carry[1], carry[2], out);
            *carry_len = 0;
        }
    }

    while idx + 3 <= input.len() {
        encode_base64_triplet(input[idx], input[idx + 1], input[idx + 2], out);
        idx += 3;
    }

    let rem = input.len() - idx;
    if rem > 0 {
        carry[..rem].copy_from_slice(&input[idx..]);
        *carry_len = rem;
    }
}

fn binary_to_base64_finalize(out: &mut Vec<u8>, carry: &[u8; 3], carry_len: usize) {
    // Tail of 1 or 2 bytes: the missing input byte(s) contribute zero bits and
    // are represented by '=' in the output quartet.
    if carry_len == 0 {
        return;
    }
    let a = carry[0];
    let b = if carry_len == 2 { carry[1] } else { 0 };
    out.push(BASE64_TABLE[(a >> 2) as usize]);
    out.push(BASE64_TABLE[(((a & 0x03) << 4) | (b >> 4)) as usize]);
    out.push(if carry_len == 2 {
        BASE64_TABLE[((b & 0x0F) << 2) as usize]
    } else {
        b'='
    });
    out.push(b'=');
}

pub(crate) struct BlueskySegmentStreamBuilder<'a> {
    segment_vec: &'a mut Vec<u8>,
    layout: BlueskyLayout,
    encrypted_size: usize,
    encrypted_written: usize,
    first_dataset_written: usize,
    second_dataset_written: usize,
    xmp_raw_written: usize,
    exif_insert: Vec<u8>,
    pshop_vec: Vec<u8>,
    xmp_vec: Vec<u8>,
    xmp_carry: [u8; 3],
    xmp_carry_len: usize,
    second_marker_added: bool,
}

impl<'a> BlueskySegmentStreamBuilder<'a> {
    pub(crate) fn new(segment_vec: &'a mut Vec<u8>, encrypted_size: usize) -> Result<Self, String> {
        if segment_vec.len() < BSKY_FIRST_MARKER_BYTES_SIZE
            || BLUESKY_EXIF_SEGMENT_DATA_INSERT_INDEX > segment_vec.len()
        {
            return Err("Internal Error: Corrupt Bluesky segment template.".to_string());
        }
        if !span_has_range(
            segment_vec.len(),
            BLUESKY_COMPRESSED_FILE_SIZE_INDEX,
            BSKY_VALUE_BYTE_LENGTH,
        ) || !span_has_range(segment_vec.len(), BLUESKY_EXIF_SEGMENT_SIZE_INDEX, 2)
            || !span_has_range(
                segment_vec.len(),
                BLUESKY_ARTIST_FIELD_SIZE_INDEX,
                BSKY_VALUE_BYTE_LENGTH,
            )
        {
            return Err("Internal Error: Corrupt Bluesky metadata index.".to_string());
        }

        // Refuse before touching segment_vec: the XMP segment's final size is
        // known exactly from the layout. (conceal checks the cap first; this
        // keeps the packer safe on its own.)
        let layout = BlueskyLayout::from_encrypted_size(encrypted_size);
        let xmp_base64_size = layout.xmp_raw_size.div_ceil(3) * 4;
        if layout.has_xmp_segment() {
            let projected_xmp_len = XMP_SEGMENT_TEMPLATE
                .len()
                .checked_add(xmp_base64_size)
                .and_then(|v| v.checked_add(BSKY_XMP_FOOTER.len()));
            if projected_xmp_len.is_none_or(|len| len > BSKY_XMP_SEGMENT_SIZE_LIMIT) {
                return Err(
                    "File Size Error: Data file exceeds segment size limit for Bluesky."
                        .to_string(),
                );
            }
        }

        let segment_vec_data_size = segment_vec.len() - BSKY_FIRST_MARKER_BYTES_SIZE;
        let first_exif_size = cmp::min(encrypted_size, BSKY_EXIF_SEGMENT_DATA_SIZE_LIMIT);
        let exif_segment_data_size = first_exif_size + segment_vec_data_size;
        let artist_field_size = exif_segment_data_size - BLUESKY_ARTIST_FIELD_SIZE_DIFF;

        update_value(
            segment_vec,
            BLUESKY_COMPRESSED_FILE_SIZE_INDEX,
            encrypted_size,
            BSKY_VALUE_BYTE_LENGTH,
        )?;

        update_value(
            segment_vec,
            BLUESKY_ARTIST_FIELD_SIZE_INDEX,
            artist_field_size,
            BSKY_VALUE_BYTE_LENGTH,
        )?;
        update_value(
            segment_vec,
            BLUESKY_EXIF_SEGMENT_SIZE_INDEX,
            exif_segment_data_size,
            2,
        )?;

        let mut pshop_vec = PHOTOSHOP_SEGMENT_TEMPLATE.to_vec();
        update_value(
            &mut pshop_vec,
            BSKY_FIRST_DATASET_SIZE_INDEX,
            layout.first_dataset_size,
            2,
        )?;
        let pshop_dynamic_capacity = layout.first_dataset_size
            + if layout.second_dataset_size > 0 {
                BSKY_DATASET_MARKER_BASE.len() + 2 + layout.second_dataset_size
            } else {
                0
            };
        pshop_vec.reserve(pshop_dynamic_capacity);

        let mut xmp_vec = XMP_SEGMENT_TEMPLATE.to_vec();
        if layout.has_xmp_segment() {
            xmp_vec.reserve(xmp_base64_size + BSKY_XMP_FOOTER.len());
        }

        Ok(Self {
            segment_vec,
            layout,
            encrypted_size,
            encrypted_written: 0,
            first_dataset_written: 0,
            second_dataset_written: 0,
            xmp_raw_written: 0,
            exif_insert: Vec::with_capacity(first_exif_size),
            pshop_vec,
            xmp_vec,
            xmp_carry: [0u8; 3],
            xmp_carry_len: 0,
            second_marker_added: false,
        })
    }

    fn add_second_dataset_marker_if_needed(&mut self) -> Result<(), String> {
        if self.layout.second_dataset_size > 0 && !self.second_marker_added {
            let marker_size = u16::try_from(self.layout.second_dataset_size)
                .map_err(|_| SIZE_OVERFLOW_ERROR.to_string())?;
            self.pshop_vec.extend_from_slice(&BSKY_DATASET_MARKER_BASE);
            self.pshop_vec.extend_from_slice(&marker_size.to_be_bytes());
            self.second_marker_added = true;
        }
        Ok(())
    }

    pub(crate) fn push(&mut self, mut input: &[u8]) -> Result<(), String> {
        while !input.is_empty() {
            if self.encrypted_written >= self.encrypted_size {
                return Err("Internal Error: Corrupt Bluesky payload stream.".to_string());
            }

            let consumed = if self.exif_insert.len() < self.layout.first_exif_size {
                let take = cmp::min(
                    input.len(),
                    self.layout.first_exif_size - self.exif_insert.len(),
                );
                self.exif_insert.extend_from_slice(&input[..take]);
                take
            } else if self.first_dataset_written < self.layout.first_dataset_size {
                let take = cmp::min(
                    input.len(),
                    self.layout.first_dataset_size - self.first_dataset_written,
                );
                self.pshop_vec.extend_from_slice(&input[..take]);
                self.first_dataset_written += take;
                if self.first_dataset_written == self.layout.first_dataset_size {
                    self.add_second_dataset_marker_if_needed()?;
                }
                take
            } else if self.second_dataset_written < self.layout.second_dataset_size {
                self.add_second_dataset_marker_if_needed()?;
                let take = cmp::min(
                    input.len(),
                    self.layout.second_dataset_size - self.second_dataset_written,
                );
                self.pshop_vec.extend_from_slice(&input[..take]);
                self.second_dataset_written += take;
                take
            } else {
                let remaining_xmp = self
                    .layout
                    .xmp_raw_size
                    .saturating_sub(self.xmp_raw_written);
                if remaining_xmp == 0 {
                    return Err("Internal Error: Corrupt Bluesky payload stream.".to_string());
                }
                let take = cmp::min(input.len(), remaining_xmp);
                binary_to_base64_append_streaming(
                    &input[..take],
                    &mut self.xmp_vec,
                    &mut self.xmp_carry,
                    &mut self.xmp_carry_len,
                );
                self.xmp_raw_written += take;
                take
            };

            self.encrypted_written += consumed;
            input = &input[consumed..];
        }
        Ok(())
    }

    pub(crate) fn finish(mut self) -> Result<(), String> {
        if self.encrypted_written != self.encrypted_size {
            return Err("Internal Error: Corrupt Bluesky payload stream.".to_string());
        }
        if self.first_dataset_written != self.layout.first_dataset_size
            || self.second_dataset_written != self.layout.second_dataset_size
            || self.xmp_raw_written != self.layout.xmp_raw_size
            || self.exif_insert.len() != self.layout.first_exif_size
        {
            return Err("Internal Error: Corrupt Bluesky payload stream.".to_string());
        }

        if self.layout.has_xmp_segment() {
            binary_to_base64_finalize(&mut self.xmp_vec, &self.xmp_carry, self.xmp_carry_len);
            self.xmp_vec.extend_from_slice(BSKY_XMP_FOOTER);

            if self.xmp_vec.len() > BSKY_XMP_SEGMENT_SIZE_LIMIT {
                return Err(
                    "File Size Error: Data file exceeds segment size limit for Bluesky."
                        .to_string(),
                );
            }

            let xmp_segment_data_size = self.xmp_vec.len() - BSKY_SEGMENT_MARKER_BYTES_SIZE;
            update_value(
                &mut self.xmp_vec,
                BSKY_SEGMENT_SIZE_INDEX,
                xmp_segment_data_size,
                2,
            )?;
            self.segment_vec.extend_from_slice(&self.xmp_vec);
        }

        // finish() checked every dataset byte arrived, so a Photoshop segment
        // here always carries data past its template.
        if self.layout.has_pshop_segment() {
            let pshop_segment_data_size = self.pshop_vec.len() - BSKY_SEGMENT_MARKER_BYTES_SIZE;
            update_value(
                &mut self.pshop_vec,
                BSKY_SEGMENT_SIZE_INDEX,
                pshop_segment_data_size,
                2,
            )?;
            update_value(
                &mut self.pshop_vec,
                BSKY_BIM_SECTION_SIZE_INDEX,
                pshop_segment_data_size - BSKY_BIM_SECTION_SIZE_DIFF,
                2,
            )?;
            self.segment_vec.extend_from_slice(&self.pshop_vec);
        }

        let exif_insert = std::mem::take(&mut self.exif_insert);
        self.segment_vec.splice(
            BLUESKY_EXIF_SEGMENT_DATA_INSERT_INDEX..BLUESKY_EXIF_SEGMENT_DATA_INSERT_INDEX,
            exif_insert,
        );
        Ok(())
    }
}

impl Drop for BlueskySegmentStreamBuilder<'_> {
    fn drop(&mut self) {
        crate::crypto::memzero(&mut self.exif_insert);
        crate::crypto::memzero(&mut self.pshop_vec);
        crate::crypto::memzero(&mut self.xmp_vec);
        crate::crypto::memzero(&mut self.xmp_carry);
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
            encrypted, template, cover, false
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
    fn bluesky_layout_splits_payload_across_segments() {
        let layout = BlueskyLayout::from_encrypted_size(100);
        assert_eq!(layout.first_exif_size, 100);
        assert_eq!(layout.first_dataset_size, 0);
        assert_eq!(layout.second_dataset_size, 0);
        assert_eq!(layout.xmp_raw_size, 0);
        assert!(!layout.has_xmp_segment());
        assert!(!layout.has_pshop_segment());

        // Over EXIF limit: remainder spills into Photoshop datasets.
        let large = BSKY_EXIF_SEGMENT_DATA_SIZE_LIMIT + 100;
        let layout = BlueskyLayout::from_encrypted_size(large);
        assert_eq!(layout.first_exif_size, BSKY_EXIF_SEGMENT_DATA_SIZE_LIMIT);
        assert_eq!(layout.first_dataset_size, 100);
        assert!(!layout.has_xmp_segment());
        assert!(layout.has_pshop_segment());
    }

    /// A ciphertext whose XMP overflow segment would exceed its limit is
    /// refused before segment_vec changes at all; one that fits is accepted.
    #[test]
    fn bluesky_builder_refuses_oversized_xmp_before_changing_its_input() {
        let pristine = make_bluesky_segment_template().unwrap();
        let fits = crate::extract::max_bluesky_embedded_cipher_capacity().unwrap();
        let mut segment_vec = pristine.clone();
        assert!(BlueskySegmentStreamBuilder::new(&mut segment_vec, fits).is_ok());

        let oversized = BSKY_EXIF_SEGMENT_DATA_SIZE_LIMIT
            + BSKY_FIRST_DATASET_SIZE_LIMIT
            + BSKY_LAST_DATASET_SIZE_LIMIT
            + BSKY_XMP_SEGMENT_SIZE_LIMIT;
        let mut segment_vec = pristine.clone();
        let result = BlueskySegmentStreamBuilder::new(&mut segment_vec, oversized);
        assert!(result.is_err());
        drop(result);
        assert_eq!(segment_vec, pristine);
    }

    #[test]
    fn base64_streaming_encode_matches_known_vector() {
        let mut out = Vec::new();
        let mut carry = [0u8; 3];
        let mut carry_len = 0usize;
        binary_to_base64_append_streaming(b"Man", &mut out, &mut carry, &mut carry_len);
        binary_to_base64_finalize(&mut out, &carry, carry_len);
        assert_eq!(out, b"TWFu");
    }

    #[test]
    fn base64_streaming_encode_pads_partial_tails() {
        // The 1- and 2-byte tails are the padded quartets; both share one code
        // path with the full triplet, so pin the canonical vectors for each.
        for (input, expected) in [(&b"M"[..], &b"TQ=="[..]), (&b"Ma"[..], &b"TWE="[..])] {
            let mut out = Vec::new();
            let mut carry = [0u8; 3];
            let mut carry_len = 0usize;
            binary_to_base64_append_streaming(input, &mut out, &mut carry, &mut carry_len);
            binary_to_base64_finalize(&mut out, &carry, carry_len);
            assert_eq!(out, expected);
        }
    }
}
