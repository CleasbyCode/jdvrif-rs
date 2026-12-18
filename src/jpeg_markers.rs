//! Raw JPEG marker classification and segment-header parsing shared by
//! `jpeg_preprocess`, `recover`, and `extract`. Mirrors C++ `jpeg_markers.h`.

use crate::common::span_has_range;

pub(crate) const JPEG_MARKER_PREFIX: u8 = 0xFF;
pub(crate) const JPEG_MARKER_STUFFED: u8 = 0x00;
pub(crate) const JPEG_MARKER_TEM: u8 = 0x01;
pub(crate) const JPEG_MARKER_RST0: u8 = 0xD0;
pub(crate) const JPEG_MARKER_RST7: u8 = 0xD7;
pub(crate) const JPEG_MARKER_SOI: u8 = 0xD8;
pub(crate) const JPEG_MARKER_EOI: u8 = 0xD9;
pub(crate) const JPEG_MARKER_SOS: u8 = 0xDA;
pub(crate) const JPEG_MARKER_DQT: u8 = 0xDB;
pub(crate) const JPEG_MARKER_APP0: u8 = 0xE0;
pub(crate) const JPEG_MARKER_APP1: u8 = 0xE1;
pub(crate) const JPEG_MARKER_APP2: u8 = 0xE2;
pub(crate) const JPEG_MARKER_APP13: u8 = 0xED;
pub(crate) const JPEG_MARKER_APP14: u8 = 0xEE;
pub(crate) const JPEG_MARKER_APP15: u8 = 0xEF;
pub(crate) const JPEG_MARKER_COM: u8 = 0xFE;

pub(crate) const fn has_jpeg_soi(data: &[u8]) -> bool {
    data.len() >= 2 && data[0] == JPEG_MARKER_PREFIX && data[1] == JPEG_MARKER_SOI
}

pub(crate) const fn is_soi_or_eoi(marker: u8) -> bool {
    marker == JPEG_MARKER_SOI || marker == JPEG_MARKER_EOI
}

/// TEM and RST0..7: no length field, and libjpeg skips them between header
/// segments. SOI and EOI are excluded because a stray SOI or an EOI before any
/// scan makes libjpeg refuse the header.
pub(crate) const fn marker_has_no_length(marker: u8) -> bool {
    marker == JPEG_MARKER_TEM || (marker >= JPEG_MARKER_RST0 && marker <= JPEG_MARKER_RST7)
}

pub(crate) const fn is_app_or_com(marker: u8) -> bool {
    (marker >= JPEG_MARKER_APP0 && marker <= JPEG_MARKER_APP15) || marker == JPEG_MARKER_COM
}

pub(crate) const fn is_sof_marker(marker: u8) -> bool {
    // SOF0..SOF15 minus DHT(0xC4), JPG(0xC8), DAC(0xCC)
    marker >= 0xC0 && marker <= 0xCF && marker != 0xC4 && marker != 0xC8 && marker != 0xCC
}

pub(crate) const fn is_progressive_sof_marker(marker: u8) -> bool {
    matches!(marker, 0xC2 | 0xC6 | 0xCA | 0xCE)
}

#[derive(Clone, Copy)]
pub(crate) struct JpegMarkerAt {
    pub(crate) marker: u8,
    pub(crate) marker_offset: usize,
    pub(crate) after_marker: usize,
}

/// Reads the marker beginning at `pos`, requiring a `0xFF` prefix and skipping
/// arbitrary `0xFF` fill bytes while keeping `marker_offset <= max_marker_offset`.
pub(crate) fn next_jpeg_marker(
    data: &[u8],
    mut pos: usize,
    max_marker_offset: usize,
) -> Option<JpegMarkerAt> {
    if pos >= data.len() || data[pos] != JPEG_MARKER_PREFIX || pos > max_marker_offset {
        return None;
    }
    while data.get(pos + 1) == Some(&JPEG_MARKER_PREFIX) {
        pos += 1;
        if pos > max_marker_offset {
            return None;
        }
    }
    let marker = *data.get(pos + 1)?;
    Some(JpegMarkerAt {
        marker,
        marker_offset: pos,
        after_marker: pos + 2,
    })
}

/// Reads a 16-bit big-endian JPEG segment length at `length_offset` and checks
/// the JPEG minimum (`>= 2`), without requiring the whole payload in `data`.
pub(crate) fn jpeg_segment_length_at(data: &[u8], length_offset: usize) -> Option<usize> {
    if !span_has_range(data.len(), length_offset, 2) {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([
        data[length_offset],
        data[length_offset + 1],
    ]));
    if length < 2 {
        return None;
    }
    Some(length)
}

/// Exclusive end offset of a JPEG segment whose 2-byte big-endian length sits
/// at `length_offset`, requiring the full segment to fit inside `data`.
pub(crate) fn jpeg_segment_end_at(data: &[u8], length_offset: usize) -> Option<usize> {
    let length = jpeg_segment_length_at(data, length_offset)?;
    if !span_has_range(data.len(), length_offset, length) {
        return None;
    }
    Some(length_offset + length)
}

/// Exclusive end offset of a framed `FF <expected_marker> LL LL ...` segment
/// starting at `marker_offset` and lying wholly inside `data`.
pub(crate) fn framed_jpeg_segment_end(
    data: &[u8],
    marker_offset: usize,
    expected_marker: u8,
) -> Option<usize> {
    if !span_has_range(data.len(), marker_offset, 4)
        || data[marker_offset] != JPEG_MARKER_PREFIX
        || data[marker_offset + 1] != expected_marker
    {
        return None;
    }
    jpeg_segment_end_at(data, marker_offset + 2)
}
