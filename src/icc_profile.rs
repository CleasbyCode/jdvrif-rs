//! ICC profile extraction, compaction/selection, and fallback LUT colour
//! conversion for default-mode JPEG cover preservation.
//! Mirrors C++ `icc_profile.h`.

use crate::constants::MAX_DEFAULT_EMBEDDABLE_ICC_BYTES;
use crate::jpeg_markers::{
    has_jpeg_soi, is_soi_or_eoi, jpeg_segment_end_at, marker_has_no_length, next_jpeg_marker,
    JPEG_MARKER_APP2, JPEG_MARKER_SOS, JPEG_MARKER_STUFFED,
};

const ICC_HEADER_BYTES: usize = 128;
const MAX_SOURCE_ICC_PROFILE_BYTES: usize = 1024 * 1024;
const MAX_ICC_TAGS: usize = 256;

pub(crate) const LUT_GRID: usize = 33;

type Tag4 = [u8; 4];

const TAG_ACSP: Tag4 = *b"acsp";
const TAG_RGB: Tag4 = *b"RGB ";
const TAG_GRAY: Tag4 = *b"GRAY";
const TAG_XYZ: Tag4 = *b"XYZ ";
const TAG_LAB: Tag4 = *b"Lab ";
const TAG_MNTR: Tag4 = *b"mntr";
const TAG_SCNR: Tag4 = *b"scnr";
const TAG_SPAC: Tag4 = *b"spac";
const TAG_PRTR: Tag4 = *b"prtr";
const TAG_DESC: Tag4 = *b"desc";
const TAG_CPRT: Tag4 = *b"cprt";
const TAG_WTPT: Tag4 = *b"wtpt";
const TAG_CHAD: Tag4 = *b"chad";
const TAG_RXYZ: Tag4 = *b"rXYZ";
const TAG_GXYZ: Tag4 = *b"gXYZ";
const TAG_BXYZ: Tag4 = *b"bXYZ";
const TAG_RTRC: Tag4 = *b"rTRC";
const TAG_GTRC: Tag4 = *b"gTRC";
const TAG_BTRC: Tag4 = *b"bTRC";
const TAG_KTRC: Tag4 = *b"kTRC";
const TAG_A2B0: Tag4 = *b"A2B0";
const TAG_A2B1: Tag4 = *b"A2B1";
const TAG_A2B2: Tag4 = *b"A2B2";
const TAG_CURV: Tag4 = *b"curv";
const TAG_PARA: Tag4 = *b"para";
const TAG_SF32: Tag4 = *b"sf32";
const TAG_MFT1: Tag4 = *b"mft1";
const TAG_MFT2: Tag4 = *b"mft2";
const TAG_MAB: Tag4 = *b"mAB ";
const TAG_MLUC: Tag4 = *b"mluc";

const WTPT_D50_BYTES: [u8; 20] = [
    0x58, 0x59, 0x5A, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF6, 0xD6, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0xD3, 0x2D,
];

#[cfg(test)]
const CHAD_D65_D50_BYTES: [u8; 44] = [
    0x73, 0x66, 0x33, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x0C, 0x42, 0x00, 0x00, 0x05, 0xDE,
    0xFF, 0xFF, 0xF3, 0x25, 0x00, 0x00, 0x07, 0x93, 0x00, 0x00, 0xFD, 0x90, 0xFF, 0xFF, 0xFB, 0xA1,
    0xFF, 0xFF, 0xFD, 0xA2, 0x00, 0x00, 0x03, 0xDC, 0x00, 0x00, 0xC0, 0x6E,
];

#[cfg(test)]
const SRGB_RXYZ_BYTES: [u8; 20] = [
    0x58, 0x59, 0x5A, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x6F, 0xA0, 0x00, 0x00, 0x38, 0xF5,
    0x00, 0x00, 0x03, 0x90,
];

#[cfg(test)]
const SRGB_GXYZ_BYTES: [u8; 20] = [
    0x58, 0x59, 0x5A, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x62, 0x97, 0x00, 0x00, 0xB7, 0x87,
    0x00, 0x00, 0x18, 0xD9,
];

#[cfg(test)]
const SRGB_BXYZ_BYTES: [u8; 20] = [
    0x58, 0x59, 0x5A, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x24, 0x9F, 0x00, 0x00, 0x0F, 0x84,
    0x00, 0x00, 0xB6, 0xC3,
];

const SRGB_PARA_BYTES: [u8; 32] = [
    0x70, 0x61, 0x72, 0x61, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x02, 0x66, 0x66,
    0x00, 0x00, 0xF2, 0xA7, 0x00, 0x00, 0x0D, 0x59, 0x00, 0x00, 0x13, 0xD0, 0x00, 0x00, 0x0A, 0x5B,
];

const UNSUPPORTED_ICC_ERROR: &str =
    "Image Error: Cover image uses an unsupported ICC color profile; convert it to sRGB before concealing.";

fn has_range(data: &[u8], offset: usize, count: usize) -> bool {
    offset <= data.len() && count <= data.len() - offset
}

fn load_be16_at(data: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([data[offset], data[offset + 1]])
}

fn load_be32_at(data: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

fn load_be_s32_at(data: &[u8], offset: usize) -> i32 {
    i32::from_be_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

fn load_s15_fixed16_at(data: &[u8], offset: usize) -> f64 {
    f64::from(load_be_s32_at(data, offset)) / 65536.0
}

fn load_tag4_at(data: &[u8], offset: usize) -> Tag4 {
    [
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ]
}

fn is_supported_class(cls: Tag4) -> bool {
    matches!(cls, TAG_MNTR | TAG_SCNR | TAG_SPAC | TAG_PRTR)
}

fn make_mluc_ascii_tag(ascii: &str) -> Vec<u8> {
    let mut tag = Vec::with_capacity(28 + ascii.len() * 2);
    tag.extend_from_slice(&TAG_MLUC);
    tag.extend_from_slice(&0u32.to_be_bytes());
    tag.extend_from_slice(&1u32.to_be_bytes());
    tag.extend_from_slice(&12u32.to_be_bytes());
    tag.extend_from_slice(b"enUS");
    tag.extend_from_slice(&((ascii.len() * 2) as u32).to_be_bytes());
    tag.extend_from_slice(&28u32.to_be_bytes());
    for b in ascii.bytes() {
        tag.push(0);
        tag.push(b);
    }
    tag
}

struct ParsedTag {
    sig: Tag4,
    offset: usize,
    size: usize,
}

struct ParsedIcc<'a> {
    raw: &'a [u8],
    pcs: Tag4,
    rendering_intent: u32,
    tags: Vec<ParsedTag>,
}

impl<'a> ParsedIcc<'a> {
    fn find_tag(&self, sig: Tag4) -> Option<&'a [u8]> {
        for entry in &self.tags {
            if entry.sig == sig {
                return Some(&self.raw[entry.offset..entry.offset + entry.size]);
            }
        }
        None
    }
}

fn parse_validated_icc<'a>(raw: &'a [u8], components: i32) -> Option<ParsedIcc<'a>> {
    if components != 1 && components != 3 {
        return None;
    }
    if raw.len() < ICC_HEADER_BYTES + 4 {
        return None;
    }

    let declared_size = usize::try_from(load_be32_at(raw, 0)).ok()?;
    if declared_size < ICC_HEADER_BYTES + 4 || declared_size > raw.len() {
        return None;
    }
    let raw = &raw[..declared_size];

    if load_tag4_at(raw, 36) != TAG_ACSP {
        return None;
    }
    let cls = load_tag4_at(raw, 12);
    if !is_supported_class(cls) {
        return None;
    }

    let cs = load_tag4_at(raw, 16);
    let expected_cs = if components == 1 { TAG_GRAY } else { TAG_RGB };
    if cs != expected_cs {
        return None;
    }

    let pcs = load_tag4_at(raw, 20);
    if pcs != TAG_XYZ && pcs != TAG_LAB {
        return None;
    }

    let tag_count = usize::try_from(load_be32_at(raw, ICC_HEADER_BYTES)).ok()?;
    if tag_count == 0 || tag_count > MAX_ICC_TAGS {
        return None;
    }
    let table_end = ICC_HEADER_BYTES + 4 + tag_count * 12;
    if table_end > declared_size {
        return None;
    }

    let mut tags = Vec::with_capacity(tag_count);
    for i in 0..tag_count {
        let entry_off = ICC_HEADER_BYTES + 4 + i * 12;
        let sig = load_tag4_at(raw, entry_off);
        let tag_off = usize::try_from(load_be32_at(raw, entry_off + 4)).ok()?;
        let tag_sz = usize::try_from(load_be32_at(raw, entry_off + 8)).ok()?;
        if tag_off < table_end || tag_sz < 8 || !has_range(raw, tag_off, tag_sz) {
            return None;
        }
        if tags.iter().any(|prev: &ParsedTag| prev.sig == sig) {
            return None;
        }
        tags.push(ParsedTag {
            sig,
            offset: tag_off,
            size: tag_sz,
        });
    }

    Some(ParsedIcc {
        raw,
        pcs,
        rendering_intent: load_be32_at(raw, 64) & 0xFFFF,
        tags,
    })
}

fn clamp_unit(v: f64) -> f64 {
    if v <= 0.0 {
        0.0
    } else if v >= 1.0 {
        1.0
    } else {
        v
    }
}

fn srgb_eotf(v: f64) -> f64 {
    let v = clamp_unit(v);
    if v <= 0.04045 {
        v / 12.92
    } else {
        ((v + 0.055) / 1.055).powf(2.4)
    }
}

fn srgb_oetf(linear: f64) -> f64 {
    let linear = clamp_unit(linear);
    if linear <= 0.0031308 {
        12.92 * linear
    } else {
        1.055 * linear.powf(1.0 / 2.4) - 0.055
    }
}

fn unit_to_byte(v: f64) -> u8 {
    let scaled = (clamp_unit(v) * 255.0).round() as i32;
    scaled.clamp(0, 255) as u8
}

fn is_valid_xyz_tag(tag: &[u8]) -> bool {
    tag.len() >= 20 && load_tag4_at(tag, 0) == TAG_XYZ
}

fn is_valid_chad_tag(tag: &[u8]) -> bool {
    tag.len() >= 44 && load_tag4_at(tag, 0) == TAG_SF32
}

fn trc_tag_exact_size(tag: &[u8]) -> Option<usize> {
    if tag.len() < 12 {
        return None;
    }
    let kind = load_tag4_at(tag, 0);
    if kind == TAG_CURV {
        let count = usize::try_from(load_be32_at(tag, 8)).ok()?;
        if count > (tag.len() - 12) / 2 {
            return None;
        }
        return Some(12 + count * 2);
    }
    if kind == TAG_PARA {
        let func_type = load_be16_at(tag, 8);
        let param_count = match func_type {
            0 => 1usize,
            1 => 3,
            2 => 4,
            3 => 5,
            4 => 7,
            _ => return None,
        };
        let needed = 12 + param_count * 4;
        if tag.len() < needed {
            return None;
        }
        return Some(needed);
    }
    None
}

fn eval_trc_tag(tag: &[u8], x: f64) -> f64 {
    let x = clamp_unit(x);
    let kind = load_tag4_at(tag, 0);
    if kind == TAG_CURV {
        let count = load_be32_at(tag, 8) as usize;
        if count == 0 {
            return x;
        }
        if count == 1 {
            let gamma = f64::from(load_be16_at(tag, 12)) / 256.0;
            return x.powf(gamma);
        }
        let pos = x * ((count - 1) as f64);
        let lo = pos as usize;
        let hi = (lo + 1).min(count - 1);
        let frac = pos - (lo as f64);
        let v0 = f64::from(load_be16_at(tag, 12 + lo * 2)) / 65535.0;
        let v1 = f64::from(load_be16_at(tag, 12 + hi * 2)) / 65535.0;
        return clamp_unit(v0 + (v1 - v0) * frac);
    }
    if kind == TAG_PARA {
        let func_type = load_be16_at(tag, 8);
        let g = load_s15_fixed16_at(tag, 12);
        if func_type == 0 {
            return clamp_unit(x.powf(g));
        }
        let a = load_s15_fixed16_at(tag, 16);
        let b = load_s15_fixed16_at(tag, 20);
        if func_type == 1 {
            let base = a * x + b;
            return if base <= 0.0 {
                0.0
            } else {
                clamp_unit(base.powf(g))
            };
        }
        let c = load_s15_fixed16_at(tag, 24);
        if func_type == 2 {
            let base = a * x + b;
            return if base <= 0.0 {
                clamp_unit(c)
            } else {
                clamp_unit(base.powf(g) + c)
            };
        }
        let d = load_s15_fixed16_at(tag, 28);
        if func_type == 3 {
            if x < d {
                return clamp_unit(c * x);
            }
            let base = a * x + b;
            return if base <= 0.0 {
                0.0
            } else {
                clamp_unit(base.powf(g))
            };
        }
        let e = load_s15_fixed16_at(tag, 32);
        let f = load_s15_fixed16_at(tag, 36);
        if x < d {
            return clamp_unit(c * x + f);
        }
        let base = a * x + b;
        return if base <= 0.0 {
            clamp_unit(e)
        } else {
            clamp_unit(base.powf(g) + e)
        };
    }
    x
}

fn curv_matches_srgb(tag: &[u8]) -> bool {
    if tag.len() < 12 || load_tag4_at(tag, 0) != TAG_CURV {
        return false;
    }
    let count = load_be32_at(tag, 8) as usize;
    if count < 16 || count > (tag.len() - 12) / 2 {
        return false;
    }
    for i in 0..count {
        let x = (i as f64) / ((count - 1) as f64);
        let expected = (srgb_eotf(x) * 65535.0).round() as i32;
        let actual = i32::from(load_be16_at(tag, 12 + i * 2));
        if (actual - expected).abs() > 4 {
            return false;
        }
    }
    true
}

fn resample_curv_tag(tag: &[u8], target_points: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + target_points * 2);
    out.extend_from_slice(&TAG_CURV);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&(target_points as u32).to_be_bytes());
    for i in 0..target_points {
        let x = (i as f64) / ((target_points - 1) as f64);
        let y = eval_trc_tag(tag, x);
        let q = ((y * 65535.0).round() as i32).clamp(0, 65535) as u16;
        out.extend_from_slice(&q.to_be_bytes());
    }
    out
}

fn align4(n: usize) -> usize {
    (n + 3) & !3usize
}

fn build_icc_v4_profile(
    color_space: Tag4,
    rendering_intent: u32,
    pcs_illuminant: &[u8; 12],
    tags_ordered: &[(Tag4, Vec<u8>)],
) -> Vec<u8> {
    let tag_count = tags_ordered.len();
    let body_start = ICC_HEADER_BYTES + 4 + tag_count * 12;

    let mut entries = Vec::with_capacity(tag_count * 12);
    let mut bodies: Vec<u8> = Vec::new();
    let mut written_spans: Vec<(usize, usize)> = Vec::with_capacity(tag_count);

    for (sig, payload) in tags_ordered {
        let reused = written_spans.iter().find_map(|&(prev_off, prev_sz)| {
            let rel = prev_off - body_start;
            (prev_sz == payload.len() && &bodies[rel..rel + prev_sz] == payload.as_slice())
                .then_some(prev_off)
        });
        let off = if let Some(prev_off) = reused {
            prev_off
        } else {
            while bodies.len() % 4 != 0 {
                bodies.push(0);
            }
            let off = body_start + bodies.len();
            bodies.extend_from_slice(payload);
            written_spans.push((off, payload.len()));
            off
        };
        entries.extend_from_slice(sig);
        entries.extend_from_slice(&(off as u32).to_be_bytes());
        entries.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    }
    while bodies.len() % 4 != 0 {
        bodies.push(0);
    }

    let total_size = body_start + bodies.len();
    let mut out = vec![0u8; ICC_HEADER_BYTES];
    out[0..4].copy_from_slice(&(total_size as u32).to_be_bytes());
    out[4..8].copy_from_slice(b"lcms");
    out[8..12].copy_from_slice(&[0x04, 0x20, 0x00, 0x00]);
    out[12..16].copy_from_slice(&TAG_MNTR);
    out[16..20].copy_from_slice(&color_space);
    out[20..24].copy_from_slice(&TAG_XYZ);
    // Date/time: 2024-01-01 00:00:00
    out[24..30].copy_from_slice(&[0x07, 0xE8, 0x00, 0x01, 0x00, 0x01]);
    out[36..40].copy_from_slice(&TAG_ACSP);
    out[40..44].copy_from_slice(b"APPL");
    out[64..68].copy_from_slice(&(rendering_intent & 0x3).to_be_bytes());
    out[68..80].copy_from_slice(pcs_illuminant);
    out[80..84].copy_from_slice(b"lcms");
    // Bytes 84..128 stay 0 (ProfileID = 0, Reserved = 0 including icc[108]).

    out.extend_from_slice(&(tag_count as u32).to_be_bytes());
    out.extend_from_slice(&entries);
    out.extend_from_slice(&bodies);
    out
}

fn prepare_trc_compact(trc_raw: &[u8], budget_bytes: usize) -> Option<Vec<u8>> {
    let exact = trc_tag_exact_size(trc_raw)?;
    let trimmed = &trc_raw[..exact];
    if align4(trimmed.len()) <= budget_bytes {
        return Some(trimmed.to_vec());
    }
    if load_tag4_at(trimmed, 0) == TAG_CURV {
        if curv_matches_srgb(trimmed) && align4(SRGB_PARA_BYTES.len()) <= budget_bytes {
            return Some(SRGB_PARA_BYTES.to_vec());
        }
        if budget_bytes < 16 {
            return None;
        }
        let max_points = (budget_bytes - 12) / 2;
        let target_points = max_points.min(129);
        if target_points < 2 {
            return None;
        }
        return Some(resample_curv_tag(trimmed, target_points));
    }
    None
}

fn try_compact_matrix_or_gray_icc(components: i32, parsed: &ParsedIcc<'_>) -> Option<Vec<u8>> {
    if parsed.pcs != TAG_XYZ {
        return None;
    }
    if parsed.find_tag(TAG_A2B0).is_some()
        || parsed.find_tag(TAG_A2B1).is_some()
        || parsed.find_tag(TAG_A2B2).is_some()
    {
        return None;
    }

    let pcs_illum: [u8; 12] = parsed.raw[68..80].try_into().ok()?;
    let wtpt = match parsed.find_tag(TAG_WTPT) {
        Some(tag) => {
            if !is_valid_xyz_tag(tag) {
                return None;
            }
            tag[..20].to_vec()
        }
        None => WTPT_D50_BYTES.to_vec(),
    };
    let chad = parsed
        .find_tag(TAG_CHAD)
        .filter(|tag| is_valid_chad_tag(tag))
        .map(|tag| tag[..44].to_vec());

    let desc = make_mluc_ascii_tag("ICC");
    let cprt = make_mluc_ascii_tag("CC0");

    if components == 1 {
        let ktrc_raw = parsed.find_tag(TAG_KTRC)?;
        let tag_count = if chad.is_some() { 5usize } else { 4usize };
        let fixed_bytes = ICC_HEADER_BYTES
            + 4
            + tag_count * 12
            + align4(desc.len())
            + align4(cprt.len())
            + align4(wtpt.len())
            + chad.as_ref().map_or(0, |c| align4(c.len()));
        if fixed_bytes >= MAX_DEFAULT_EMBEDDABLE_ICC_BYTES {
            return None;
        }
        let remaining = MAX_DEFAULT_EMBEDDABLE_ICC_BYTES - fixed_bytes;
        let ktrc = prepare_trc_compact(ktrc_raw, remaining)?;

        let mut tags = Vec::with_capacity(tag_count);
        tags.push((TAG_DESC, desc));
        tags.push((TAG_CPRT, cprt));
        tags.push((TAG_WTPT, wtpt));
        if let Some(c) = chad {
            tags.push((TAG_CHAD, c));
        }
        tags.push((TAG_KTRC, ktrc));

        let built = build_icc_v4_profile(TAG_GRAY, parsed.rendering_intent, &pcs_illum, &tags);
        if built.len() > MAX_DEFAULT_EMBEDDABLE_ICC_BYTES {
            return None;
        }
        return Some(built);
    }

    // 3-component Matrix+TRC RGB profile
    let rxyz = parsed.find_tag(TAG_RXYZ)?;
    let gxyz = parsed.find_tag(TAG_GXYZ)?;
    let bxyz = parsed.find_tag(TAG_BXYZ)?;
    let rtrc = parsed.find_tag(TAG_RTRC)?;
    let gtrc = parsed.find_tag(TAG_GTRC)?;
    let btrc = parsed.find_tag(TAG_BTRC)?;
    if !is_valid_xyz_tag(rxyz) || !is_valid_xyz_tag(gxyz) || !is_valid_xyz_tag(bxyz) {
        return None;
    }

    let r_exact = trc_tag_exact_size(rtrc)?;
    let g_exact = trc_tag_exact_size(gtrc)?;
    let b_exact = trc_tag_exact_size(btrc)?;
    let trc_spans = [&rtrc[..r_exact], &gtrc[..g_exact], &btrc[..b_exact]];

    // Deduplicate identical source TRC channels to maximize per-channel budget.
    let mut unique_index = [0usize; 3];
    let mut unique_trcs: Vec<&[u8]> = Vec::new();
    for (c, &span) in trc_spans.iter().enumerate() {
        let found = unique_trcs
            .iter()
            .position(|&u| u == span)
            .unwrap_or_else(|| {
                unique_trcs.push(span);
                unique_trcs.len() - 1
            });
        unique_index[c] = found;
    }

    let tag_count = if chad.is_some() { 10usize } else { 9usize };
    let fixed_bytes = ICC_HEADER_BYTES
        + 4
        + tag_count * 12
        + align4(desc.len())
        + align4(cprt.len())
        + align4(wtpt.len())
        + chad.as_ref().map_or(0, |c| align4(c.len()))
        + 60; // rXYZ + gXYZ + bXYZ (3 * 20 bytes)
    if fixed_bytes >= MAX_DEFAULT_EMBEDDABLE_ICC_BYTES {
        return None;
    }
    let total_trc_budget = MAX_DEFAULT_EMBEDDABLE_ICC_BYTES - fixed_bytes;

    let verbatim_total: usize = unique_trcs.iter().map(|u| align4(u.len())).sum();
    let mut compacted_trcs = Vec::with_capacity(unique_trcs.len());
    if verbatim_total <= total_trc_budget {
        for &u in &unique_trcs {
            compacted_trcs.push(u.to_vec());
        }
    } else {
        let per_unique_budget = (total_trc_budget / unique_trcs.len()) & !3usize;
        for &u in &unique_trcs {
            compacted_trcs.push(prepare_trc_compact(u, per_unique_budget)?);
        }
    }

    let mut tags = Vec::with_capacity(tag_count);
    tags.push((TAG_DESC, desc));
    tags.push((TAG_CPRT, cprt));
    tags.push((TAG_WTPT, wtpt));
    if let Some(c) = chad {
        tags.push((TAG_CHAD, c));
    }
    tags.push((TAG_RXYZ, rxyz[..20].to_vec()));
    tags.push((TAG_GXYZ, gxyz[..20].to_vec()));
    tags.push((TAG_BXYZ, bxyz[..20].to_vec()));
    tags.push((TAG_RTRC, compacted_trcs[unique_index[0]].clone()));
    tags.push((TAG_GTRC, compacted_trcs[unique_index[1]].clone()));
    tags.push((TAG_BTRC, compacted_trcs[unique_index[2]].clone()));

    let built = build_icc_v4_profile(TAG_RGB, parsed.rendering_intent, &pcs_illum, &tags);
    if built.len() > MAX_DEFAULT_EMBEDDABLE_ICC_BYTES {
        return None;
    }
    Some(built)
}

fn lab_d50_to_xyz_d50(l_star: f64, a_star: f64, b_star: f64) -> [f64; 3] {
    const XN: f64 = 0.964202880859375;
    const YN: f64 = 1.0;
    const ZN: f64 = 0.8249053955078125;
    const DELTA: f64 = 6.0 / 29.0;
    const FACTOR: f64 = 3.0 * DELTA * DELTA;
    let finv = |t: f64| {
        if t > DELTA {
            t * t * t
        } else {
            FACTOR * (t - 4.0 / 29.0)
        }
    };
    let fy = (l_star + 16.0) / 116.0;
    let fx = fy + a_star / 500.0;
    let fz = fy - b_star / 200.0;
    [XN * finv(fx), YN * finv(fy), ZN * finv(fz)]
}

fn xyz_d50_to_linear_srgb(xyz: [f64; 3]) -> [f64; 3] {
    [
        3.1342743065 * xyz[0] - 1.6172740170 * xyz[1] - 0.4907348030 * xyz[2],
        -0.9787955743 * xyz[0] + 1.9161615965 * xyz[1] + 0.0334540502 * xyz[2],
        0.0719785513 * xyz[0] - 0.2289898906 * xyz[1] + 1.4057483687 * xyz[2],
    ]
}

fn sample_clut(
    clut_data: &[u8],
    in_channels: usize,
    grid: [usize; 3],
    is_16bit: bool,
    input: [f64; 3],
) -> [f64; 3] {
    let read_node = |idx: usize| -> [f64; 3] {
        let mut out = [0.0; 3];
        if is_16bit {
            let byte_off = idx * 6;
            for c in 0..3 {
                out[c] = f64::from(load_be16_at(clut_data, byte_off + c * 2)) / 65535.0;
            }
        } else {
            let byte_off = idx * 3;
            for c in 0..3 {
                out[c] = f64::from(clut_data[byte_off + c]) / 255.0;
            }
        }
        out
    };

    if in_channels == 1 {
        let pos = clamp_unit(input[0]) * ((grid[0] - 1) as f64);
        let i0 = pos as usize;
        let i1 = (i0 + 1).min(grid[0] - 1);
        let t = pos - (i0 as f64);
        let v0 = read_node(i0);
        let v1 = read_node(i1);
        return [
            v0[0] + (v1[0] - v0[0]) * t,
            v0[1] + (v1[1] - v0[1]) * t,
            v0[2] + (v1[2] - v0[2]) * t,
        ];
    }

    let pr = clamp_unit(input[0]) * ((grid[0] - 1) as f64);
    let pg = clamp_unit(input[1]) * ((grid[1] - 1) as f64);
    let pb = clamp_unit(input[2]) * ((grid[2] - 1) as f64);
    let r0 = pr as usize;
    let g0 = pg as usize;
    let b0 = pb as usize;
    let r1 = (r0 + 1).min(grid[0] - 1);
    let g1 = (g0 + 1).min(grid[1] - 1);
    let b1 = (b0 + 1).min(grid[2] - 1);
    let fr = pr - (r0 as f64);
    let fg = pg - (g0 as f64);
    let fb = pb - (b0 as f64);

    let stride_g = grid[2];
    let stride_r = grid[1] * grid[2];
    let at = |ri: usize, gi: usize, bi: usize| read_node(ri * stride_r + gi * stride_g + bi);
    let lerp3 = |a: [f64; 3], b: [f64; 3], t: f64| {
        [
            a[0] + (b[0] - a[0]) * t,
            a[1] + (b[1] - a[1]) * t,
            a[2] + (b[2] - a[2]) * t,
        ]
    };

    let c00 = lerp3(at(r0, g0, b0), at(r0, g0, b1), fb);
    let c01 = lerp3(at(r0, g1, b0), at(r0, g1, b1), fb);
    let c10 = lerp3(at(r1, g0, b0), at(r1, g0, b1), fb);
    let c11 = lerp3(at(r1, g1, b0), at(r1, g1, b1), fb);
    lerp3(lerp3(c00, c01, fg), lerp3(c10, c11, fg), fr)
}

fn sample_table_1d(table: &[u8], entries: usize, is_16bit: bool, x: f64) -> f64 {
    let x = clamp_unit(x);
    let pos = x * ((entries - 1) as f64);
    let i0 = pos as usize;
    let i1 = (i0 + 1).min(entries - 1);
    let t = pos - (i0 as f64);
    let v0 = if is_16bit {
        f64::from(load_be16_at(table, i0 * 2)) / 65535.0
    } else {
        f64::from(table[i0]) / 255.0
    };
    let v1 = if is_16bit {
        f64::from(load_be16_at(table, i1 * 2)) / 65535.0
    } else {
        f64::from(table[i1]) / 255.0
    };
    clamp_unit(v0 + (v1 - v0) * t)
}

fn eval_mft(
    tag: &[u8],
    expected_in: usize,
    pcs: Tag4,
    in_unit: [f64; 3],
    validate_only: bool,
) -> Option<[f64; 3]> {
    if tag.len() < 48 {
        return None;
    }
    let kind = load_tag4_at(tag, 0);
    let is_16bit = kind == TAG_MFT2;
    if !is_16bit && kind != TAG_MFT1 {
        return None;
    }

    let in_ch = usize::from(tag[8]);
    let out_ch = usize::from(tag[9]);
    let grid_n = usize::from(tag[10]);
    if in_ch != expected_in || out_ch != 3 || !(2..=65).contains(&grid_n) {
        return None;
    }

    let (in_entries, out_entries, cursor) = if is_16bit {
        if tag.len() < 52 {
            return None;
        }
        let in_e = usize::from(load_be16_at(tag, 48));
        let out_e = usize::from(load_be16_at(tag, 50));
        if !(2..=4096).contains(&in_e) || !(2..=4096).contains(&out_e) {
            return None;
        }
        (in_e, out_e, 52usize)
    } else {
        (256usize, 256usize, 48usize)
    };

    let elem_bytes = if is_16bit { 2usize } else { 1usize };
    let in_table_bytes = in_ch.checked_mul(in_entries)?.checked_mul(elem_bytes)?;
    let clut_nodes = if in_ch == 1 {
        grid_n
    } else {
        grid_n.checked_mul(grid_n)?.checked_mul(grid_n)?
    };
    let clut_bytes = clut_nodes.checked_mul(out_ch)?.checked_mul(elem_bytes)?;
    let out_table_bytes = out_ch.checked_mul(out_entries)?.checked_mul(elem_bytes)?;
    if !has_range(tag, cursor, in_table_bytes)
        || !has_range(tag, cursor + in_table_bytes, clut_bytes)
        || !has_range(tag, cursor + in_table_bytes + clut_bytes, out_table_bytes)
    {
        return None;
    }
    if validate_only {
        return Some([0.0; 3]);
    }

    let in_tables = &tag[cursor..cursor + in_table_bytes];
    let clut_data = &tag[cursor + in_table_bytes..cursor + in_table_bytes + clut_bytes];
    let out_tables = &tag[cursor + in_table_bytes + clut_bytes
        ..cursor + in_table_bytes + clut_bytes + out_table_bytes];

    let mut mapped = [0.0; 3];
    for c in 0..in_ch {
        let off = c * in_entries * elem_bytes;
        mapped[c] = sample_table_1d(
            &in_tables[off..off + in_entries * elem_bytes],
            in_entries,
            is_16bit,
            in_unit[c],
        );
    }
    let mut vals = sample_clut(clut_data, in_ch, [grid_n; 3], is_16bit, mapped);
    for (c, val) in vals.iter_mut().enumerate() {
        let off = c * out_entries * elem_bytes;
        *val = sample_table_1d(
            &out_tables[off..off + out_entries * elem_bytes],
            out_entries,
            is_16bit,
            *val,
        );
    }

    let xyz = if pcs == TAG_XYZ {
        const XYZ_SCALE: f64 = 65535.0 / 32768.0;
        [
            vals[0] * XYZ_SCALE,
            vals[1] * XYZ_SCALE,
            vals[2] * XYZ_SCALE,
        ]
    } else if is_16bit {
        // ICC v2 lut16Type Lab encoding: 0xFF00 (65280) maps to L*=100, a*/b*=+127.
        const LAB_V2_SCALE: f64 = 65535.0 / 65280.0;
        let l = vals[0] * LAB_V2_SCALE * 100.0;
        let a = vals[1] * LAB_V2_SCALE * 255.0 - 128.0;
        let b = vals[2] * LAB_V2_SCALE * 255.0 - 128.0;
        lab_d50_to_xyz_d50(l, a, b)
    } else {
        let l = vals[0] * 100.0;
        let a = vals[1] * 255.0 - 128.0;
        let b = vals[2] * 255.0 - 128.0;
        lab_d50_to_xyz_d50(l, a, b)
    };
    Some(xyz)
}

struct ParsedMab<'a> {
    in_ch: usize,
    pcs: Tag4,
    a_curves: [&'a [u8]; 3],
    has_a_clut: bool,
    clut_data: &'a [u8],
    clut_grid: [usize; 3],
    clut_16bit: bool,
    m_curves: [&'a [u8]; 3],
    has_m_matrix: bool,
    matrix: [f64; 12],
    b_curves: [&'a [u8]; 3],
}

impl ParsedMab<'_> {
    fn eval(&self, in_unit: [f64; 3]) -> [f64; 3] {
        let mut v = in_unit;
        if self.has_a_clut {
            for c in 0..self.in_ch {
                v[c] = eval_trc_tag(self.a_curves[c], v[c]);
            }
            v = sample_clut(
                self.clut_data,
                self.in_ch,
                self.clut_grid,
                self.clut_16bit,
                v,
            );
        } else if self.in_ch == 1 {
            v = [v[0], v[0], v[0]];
        }
        if self.has_m_matrix {
            for c in 0..3 {
                v[c] = eval_trc_tag(self.m_curves[c], v[c]);
            }
            let prev = v;
            v[0] = clamp_unit(
                self.matrix[0] * prev[0]
                    + self.matrix[1] * prev[1]
                    + self.matrix[2] * prev[2]
                    + self.matrix[9],
            );
            v[1] = clamp_unit(
                self.matrix[3] * prev[0]
                    + self.matrix[4] * prev[1]
                    + self.matrix[5] * prev[2]
                    + self.matrix[10],
            );
            v[2] = clamp_unit(
                self.matrix[6] * prev[0]
                    + self.matrix[7] * prev[1]
                    + self.matrix[8] * prev[2]
                    + self.matrix[11],
            );
        }
        for c in 0..3 {
            v[c] = eval_trc_tag(self.b_curves[c], v[c]);
        }
        if self.pcs == TAG_XYZ {
            const XYZ_SCALE: f64 = 65535.0 / 32768.0;
            return [v[0] * XYZ_SCALE, v[1] * XYZ_SCALE, v[2] * XYZ_SCALE];
        }
        lab_d50_to_xyz_d50(v[0] * 100.0, v[1] * 255.0 - 128.0, v[2] * 255.0 - 128.0)
    }
}

fn parse_mab_curves<'a>(
    tag: &'a [u8],
    offset: usize,
    count: usize,
) -> Option<[&'a [u8]; 3]> {
    let mut dst: [&'a [u8]; 3] = [&[], &[], &[]];
    let mut cur = offset;
    for (c, slot) in dst.iter_mut().take(count).enumerate() {
        if cur >= tag.len() {
            return None;
        }
        let sz = trc_tag_exact_size(&tag[cur..])?;
        *slot = &tag[cur..cur + sz];
        let step = align4(sz);
        if step > tag.len() - cur && c + 1 < count {
            return None;
        }
        cur = cur.saturating_add(step);
    }
    Some(dst)
}

fn try_parse_mab<'a>(tag: &'a [u8], expected_in: usize, pcs: Tag4) -> Option<ParsedMab<'a>> {
    if tag.len() < 32 || load_tag4_at(tag, 0) != TAG_MAB {
        return None;
    }
    let in_ch = usize::from(tag[8]);
    let out_ch = usize::from(tag[9]);
    if in_ch != expected_in || out_ch != 3 {
        return None;
    }

    let b_off = usize::try_from(load_be32_at(tag, 12)).ok()?;
    let mat_off = usize::try_from(load_be32_at(tag, 16)).ok()?;
    let m_off = usize::try_from(load_be32_at(tag, 20)).ok()?;
    let clut_off = usize::try_from(load_be32_at(tag, 24)).ok()?;
    let a_off = usize::try_from(load_be32_at(tag, 28)).ok()?;

    if b_off == 0 {
        return None;
    }
    if (a_off != 0) != (clut_off != 0) {
        return None;
    }
    if (m_off != 0) != (mat_off != 0) {
        return None;
    }

    let b_curves = parse_mab_curves(tag, b_off, 3)?;
    let mut a_curves: [&'a [u8]; 3] = [&[], &[], &[]];
    let mut has_a_clut = false;
    let mut clut_data: &'a [u8] = &[];
    let mut clut_grid = [0usize; 3];
    let mut clut_16bit = false;

    if a_off != 0 {
        a_curves = parse_mab_curves(tag, a_off, in_ch)?;
        if !has_range(tag, clut_off, 20) {
            return None;
        }
        let mut total_nodes = 1usize;
        for (c, slot) in clut_grid.iter_mut().take(in_ch).enumerate() {
            let g = usize::from(tag[clut_off + c]);
            if !(2..=65).contains(&g) {
                return None;
            }
            *slot = g;
            total_nodes = total_nodes.checked_mul(g)?;
        }
        let prec = tag[clut_off + 16];
        if prec != 1 && prec != 2 {
            return None;
        }
        clut_16bit = prec == 2;
        let clut_bytes = total_nodes.checked_mul(3)?.checked_mul(usize::from(prec))?;
        if !has_range(tag, clut_off + 20, clut_bytes) {
            return None;
        }
        clut_data = &tag[clut_off + 20..clut_off + 20 + clut_bytes];
        has_a_clut = true;
    }

    let mut m_curves: [&'a [u8]; 3] = [&[], &[], &[]];
    let mut has_m_matrix = false;
    let mut matrix = [0.0; 12];
    if m_off != 0 {
        m_curves = parse_mab_curves(tag, m_off, 3)?;
        if !has_range(tag, mat_off, 48) {
            return None;
        }
        for (i, slot) in matrix.iter_mut().enumerate() {
            *slot = load_s15_fixed16_at(tag, mat_off + i * 4);
        }
        has_m_matrix = true;
    }

    Some(ParsedMab {
        in_ch,
        pcs,
        a_curves,
        has_a_clut,
        clut_data,
        clut_grid,
        clut_16bit,
        m_curves,
        has_m_matrix,
        matrix,
        b_curves,
    })
}

/// What the output's ICC profile is made of, for the conceal status line. The
/// output image is public, so anything kept from the source profile is too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResolvedIccSource {
    Builtin,
    SourceVerbatim,
    SourceCompacted,
    Converted,
}

pub(crate) struct ResolvedCoverIcc {
    /// Empty on a 3-component cover means use `templates/default_icc_template.bin` (sRGB).
    /// Otherwise holds a valid 132..=716-byte ICC profile to copy into `template[0x14..]`.
    pub(crate) embeddable_icc: Vec<u8>,
    /// True when a valid >716-byte LUT / Lab source ICC profile requires pixel conversion
    /// to sRGB (3-component) or sGray (1-component).
    pub(crate) needs_pixel_conversion: bool,
    pub(crate) source: ResolvedIccSource,
}

#[cfg(test)]
pub(crate) fn make_default_srgb_icc_profile() -> Vec<u8> {
    let d50: [u8; 12] = WTPT_D50_BYTES[8..20].try_into().expect("D50 slice");
    let tags = vec![
        (TAG_DESC, make_mluc_ascii_tag("sRGB")),
        (TAG_CPRT, make_mluc_ascii_tag("CC0")),
        (TAG_WTPT, WTPT_D50_BYTES.to_vec()),
        (TAG_CHAD, CHAD_D65_D50_BYTES.to_vec()),
        (TAG_RXYZ, SRGB_RXYZ_BYTES.to_vec()),
        (TAG_GXYZ, SRGB_GXYZ_BYTES.to_vec()),
        (TAG_BXYZ, SRGB_BXYZ_BYTES.to_vec()),
        (TAG_RTRC, SRGB_PARA_BYTES.to_vec()),
        (TAG_GTRC, SRGB_PARA_BYTES.to_vec()),
        (TAG_BTRC, SRGB_PARA_BYTES.to_vec()),
    ];
    build_icc_v4_profile(TAG_RGB, 0, &d50, &tags)
}

pub(crate) fn make_default_gray_icc_profile() -> Vec<u8> {
    let d50: [u8; 12] = WTPT_D50_BYTES[8..20].try_into().expect("D50 slice");
    let tags = vec![
        (TAG_DESC, make_mluc_ascii_tag("sGray")),
        (TAG_CPRT, make_mluc_ascii_tag("CC0")),
        (TAG_WTPT, WTPT_D50_BYTES.to_vec()),
        (TAG_KTRC, SRGB_PARA_BYTES.to_vec()),
    ];
    build_icc_v4_profile(TAG_GRAY, 0, &d50, &tags)
}

/// Reassembles and validates a JPEG cover's embedded APP2 `ICC_PROFILE\0` segments.
/// Returns `None` if absent, incomplete, malformed, oversized (> 1 MiB), or
/// mismatched against the JPEG's component count.
pub(crate) fn extract_source_icc_profile(jpg: &[u8], components: i32) -> Option<Vec<u8>> {
    const ICC_APP2_ID: &[u8; 12] = b"ICC_PROFILE\0";

    if (components != 1 && components != 3) || jpg.len() < 4 || !has_jpeg_soi(jpg) {
        return None;
    }

    let mut expected_total = 0usize;
    let mut total_bytes = 0usize;
    let mut chunks: Vec<&[u8]> = Vec::new();
    let mut seen: Vec<bool> = Vec::new();
    let mut chunk_error = false;

    let mut pos = 2usize;
    while pos + 2 <= jpg.len() {
        let m = next_jpeg_marker(jpg, pos, usize::MAX)?;
        if is_soi_or_eoi(m.marker) {
            return None;
        }
        if m.marker == JPEG_MARKER_STUFFED || marker_has_no_length(m.marker) {
            pos = m.after_marker;
            continue;
        }
        if m.marker == JPEG_MARKER_SOS {
            break;
        }

        let end = jpeg_segment_end_at(jpg, m.after_marker)?;
        let payload = &jpg[m.after_marker + 2..end];
        pos = end;

        if m.marker == JPEG_MARKER_APP2
            && payload.len() >= 14
            && &payload[..12] == ICC_APP2_ID
        {
            let seq = usize::from(payload[12]);
            let total = usize::from(payload[13]);
            if seq == 0 || total == 0 || seq > total {
                chunk_error = true;
                continue;
            }
            if expected_total == 0 {
                expected_total = total;
                chunks.resize(expected_total, &[]);
                seen.resize(expected_total, false);
            } else if total != expected_total {
                chunk_error = true;
                continue;
            }
            if seen[seq - 1] {
                chunk_error = true;
                continue;
            }
            let chunk = &payload[14..];
            if chunk.len() > MAX_SOURCE_ICC_PROFILE_BYTES - total_bytes {
                chunk_error = true;
                continue;
            }
            seen[seq - 1] = true;
            chunks[seq - 1] = chunk;
            total_bytes += chunk.len();
        }
    }

    if chunk_error || expected_total == 0 || total_bytes < ICC_HEADER_BYTES + 4 {
        return None;
    }
    if seen.iter().any(|&present| !present) {
        return None;
    }

    let mut reassembled = Vec::with_capacity(total_bytes);
    for chunk in chunks {
        reassembled.extend_from_slice(chunk);
    }

    let declared_len = parse_validated_icc(&reassembled, components)?.raw.len();
    reassembled.truncate(declared_len);
    Some(reassembled)
}

pub(crate) fn resolve_cover_icc_for_default_mode(
    components: i32,
    source_icc: &[u8],
) -> ResolvedCoverIcc {
    if source_icc.is_empty() {
        return ResolvedCoverIcc {
            embeddable_icc: if components == 1 {
                make_default_gray_icc_profile()
            } else {
                Vec::new()
            },
            needs_pixel_conversion: false,
            source: ResolvedIccSource::Builtin,
        };
    }

    let Some(parsed) = parse_validated_icc(source_icc, components) else {
        return ResolvedCoverIcc {
            embeddable_icc: if components == 1 {
                make_default_gray_icc_profile()
            } else {
                Vec::new()
            },
            needs_pixel_conversion: false,
            source: ResolvedIccSource::Builtin,
        };
    };

    // Tier 1: Direct verbatim fit within the 716-byte default container budget.
    if parsed.raw.len() <= MAX_DEFAULT_EMBEDDABLE_ICC_BYTES {
        return ResolvedCoverIcc {
            embeddable_icc: parsed.raw.to_vec(),
            needs_pixel_conversion: false,
            source: ResolvedIccSource::SourceVerbatim,
        };
    }

    // Tier 2: Compact pure Matrix+TRC or Monochrome Gray+TRC profiles losslessly.
    if let Some(compacted) = try_compact_matrix_or_gray_icc(components, &parsed) {
        return ResolvedCoverIcc {
            embeddable_icc: compacted,
            needs_pixel_conversion: false,
            source: ResolvedIccSource::SourceCompacted,
        };
    }

    // Tier 3: Oversized LUT / Lab profile requires converting cover pixels to
    // sRGB (or sGray) and attaching the default sRGB / sGray ICC profile.
    ResolvedCoverIcc {
        embeddable_icc: if components == 1 {
            make_default_gray_icc_profile()
        } else {
            Vec::new()
        },
        needs_pixel_conversion: true,
        source: ResolvedIccSource::Converted,
    }
}

/// Evaluates a validated >716-byte ICC profile (A2B0/A2B1/A2B2 mft1/mft2/mAB or
/// Matrix/Gray TRC) into sRGB (3-component) or sGray (1-component) via a fast
/// precomputed LUT.
pub(crate) struct IccToDefaultSrgbConverter {
    gray_lut: [u8; 256],
    rgb_lut_flat: Vec<f32>,
}

impl IccToDefaultSrgbConverter {
    pub(crate) fn new(components: i32, source_icc: &[u8]) -> Result<Self, String> {
        let parsed = parse_validated_icc(source_icc, components)
            .ok_or_else(|| UNSUPPORTED_ICC_ERROR.to_string())?;

        // Select A2B tag matching header rendering intent, falling back to A2B0.
        let mut a2b_tag = match parsed.rendering_intent {
            1 => parsed.find_tag(TAG_A2B1),
            2 => parsed.find_tag(TAG_A2B2),
            _ => None,
        };
        if a2b_tag.is_none() {
            a2b_tag = parsed.find_tag(TAG_A2B0);
        }
        if a2b_tag.is_none() {
            a2b_tag = parsed.find_tag(TAG_A2B1);
        }
        if a2b_tag.is_none() {
            a2b_tag = parsed.find_tag(TAG_A2B2);
        }

        enum Mode<'a> {
            Mft(&'a [u8]),
            Mab(ParsedMab<'a>),
            GrayTrc(&'a [u8]),
            MatrixRgb {
                trcs: [&'a [u8]; 3],
                mat: [[f64; 3]; 3],
            },
        }

        let in_ch = usize::try_from(components).map_err(|_| UNSUPPORTED_ICC_ERROR.to_string())?;
        let mode = if let Some(tag) = a2b_tag {
            let kind = load_tag4_at(tag, 0);
            if kind == TAG_MFT1 || kind == TAG_MFT2 {
                eval_mft(tag, in_ch, parsed.pcs, [0.0; 3], true)
                    .ok_or_else(|| UNSUPPORTED_ICC_ERROR.to_string())?;
                Mode::Mft(tag)
            } else if kind == TAG_MAB {
                let mab = try_parse_mab(tag, in_ch, parsed.pcs)
                    .ok_or_else(|| UNSUPPORTED_ICC_ERROR.to_string())?;
                Mode::Mab(mab)
            } else {
                return Err(UNSUPPORTED_ICC_ERROR.to_string());
            }
        } else if components == 1 {
            let ktrc = parsed
                .find_tag(TAG_KTRC)
                .ok_or_else(|| UNSUPPORTED_ICC_ERROR.to_string())?;
            let exact =
                trc_tag_exact_size(ktrc).ok_or_else(|| UNSUPPORTED_ICC_ERROR.to_string())?;
            Mode::GrayTrc(&ktrc[..exact])
        } else if parsed.pcs == TAG_XYZ && components == 3 {
            let rxyz = parsed
                .find_tag(TAG_RXYZ)
                .filter(|t| is_valid_xyz_tag(t))
                .ok_or_else(|| UNSUPPORTED_ICC_ERROR.to_string())?;
            let gxyz = parsed
                .find_tag(TAG_GXYZ)
                .filter(|t| is_valid_xyz_tag(t))
                .ok_or_else(|| UNSUPPORTED_ICC_ERROR.to_string())?;
            let bxyz = parsed
                .find_tag(TAG_BXYZ)
                .filter(|t| is_valid_xyz_tag(t))
                .ok_or_else(|| UNSUPPORTED_ICC_ERROR.to_string())?;
            let rtrc = parsed
                .find_tag(TAG_RTRC)
                .ok_or_else(|| UNSUPPORTED_ICC_ERROR.to_string())?;
            let gtrc = parsed
                .find_tag(TAG_GTRC)
                .ok_or_else(|| UNSUPPORTED_ICC_ERROR.to_string())?;
            let btrc = parsed
                .find_tag(TAG_BTRC)
                .ok_or_else(|| UNSUPPORTED_ICC_ERROR.to_string())?;
            let r_sz = trc_tag_exact_size(rtrc).ok_or_else(|| UNSUPPORTED_ICC_ERROR.to_string())?;
            let g_sz = trc_tag_exact_size(gtrc).ok_or_else(|| UNSUPPORTED_ICC_ERROR.to_string())?;
            let b_sz = trc_tag_exact_size(btrc).ok_or_else(|| UNSUPPORTED_ICC_ERROR.to_string())?;
            let cols = [rxyz, gxyz, bxyz];
            let mut mat = [[0.0; 3]; 3];
            for col in 0..3 {
                mat[0][col] = load_s15_fixed16_at(cols[col], 8);
                mat[1][col] = load_s15_fixed16_at(cols[col], 12);
                mat[2][col] = load_s15_fixed16_at(cols[col], 16);
            }
            Mode::MatrixRgb {
                trcs: [&rtrc[..r_sz], &gtrc[..g_sz], &btrc[..b_sz]],
                mat,
            }
        } else {
            return Err(UNSUPPORTED_ICC_ERROR.to_string());
        };

        let eval_to_xyz = |in_unit: [f64; 3]| -> [f64; 3] {
            match &mode {
                Mode::Mft(tag) => eval_mft(tag, in_ch, parsed.pcs, in_unit, false).unwrap_or([0.0; 3]),
                Mode::Mab(mab) => mab.eval(in_unit),
                Mode::GrayTrc(trc) => {
                    let v = eval_trc_tag(trc, in_unit[0]);
                    if parsed.pcs == TAG_LAB {
                        lab_d50_to_xyz_d50(v * 100.0, 0.0, 0.0)
                    } else {
                        [0.964202880859375 * v, v, 0.8249053955078125 * v]
                    }
                }
                Mode::MatrixRgb { trcs, mat } => {
                    let lr = eval_trc_tag(trcs[0], in_unit[0]);
                    let lg = eval_trc_tag(trcs[1], in_unit[1]);
                    let lb = eval_trc_tag(trcs[2], in_unit[2]);
                    [
                        mat[0][0] * lr + mat[0][1] * lg + mat[0][2] * lb,
                        mat[1][0] * lr + mat[1][1] * lg + mat[1][2] * lb,
                        mat[2][0] * lr + mat[2][1] * lg + mat[2][2] * lb,
                    ]
                }
            }
        };

        let mut gray_lut = [0u8; 256];
        let mut rgb_lut_flat = Vec::new();
        if components == 1 {
            for (i, slot) in gray_lut.iter_mut().enumerate() {
                let xyz = eval_to_xyz([(i as f64) / 255.0, 0.0, 0.0]);
                *slot = unit_to_byte(srgb_oetf(xyz[1]));
            }
        } else {
            rgb_lut_flat.resize(LUT_GRID * LUT_GRID * LUT_GRID * 3, 0.0);
            for ir in 0..LUT_GRID {
                let r = (ir as f64) / ((LUT_GRID - 1) as f64);
                for ig in 0..LUT_GRID {
                    let g = (ig as f64) / ((LUT_GRID - 1) as f64);
                    for ib in 0..LUT_GRID {
                        let b = (ib as f64) / ((LUT_GRID - 1) as f64);
                        let xyz = eval_to_xyz([r, g, b]);
                        let lin = xyz_d50_to_linear_srgb(xyz);
                        let base = ((ir * LUT_GRID + ig) * LUT_GRID + ib) * 3;
                        rgb_lut_flat[base] = (srgb_oetf(lin[0]) * 255.0) as f32;
                        rgb_lut_flat[base + 1] = (srgb_oetf(lin[1]) * 255.0) as f32;
                        rgb_lut_flat[base + 2] = (srgb_oetf(lin[2]) * 255.0) as f32;
                    }
                }
            }
        }

        Ok(Self {
            gray_lut,
            rgb_lut_flat,
        })
    }

    pub(crate) fn gray_lut(&self) -> &[u8; 256] {
        &self.gray_lut
    }

    pub(crate) fn rgb_lut_flat(&self) -> &[f32] {
        &self.rgb_lut_flat
    }

    #[cfg(test)]
    pub(crate) fn map_gray(&self, gray: u8) -> u8 {
        self.gray_lut[usize::from(gray)]
    }

    #[cfg(test)]
    pub(crate) fn map_rgb(&self, r: u8, g: u8, b: u8) -> [u8; 3] {
        const SCALE: f32 = ((LUT_GRID - 1) as f32) / 255.0;
        let pr = f32::from(r) * SCALE;
        let pg = f32::from(g) * SCALE;
        let pb = f32::from(b) * SCALE;
        let r0 = pr as usize;
        let g0 = pg as usize;
        let b0 = pb as usize;
        let r1 = (r0 + 1).min(LUT_GRID - 1);
        let g1 = (g0 + 1).min(LUT_GRID - 1);
        let b1 = (b0 + 1).min(LUT_GRID - 1);
        let fr = pr - (r0 as f32);
        let fg = pg - (g0 as f32);
        let fb = pb - (b0 as f32);

        let at = |ri: usize, gi: usize, bi: usize| -> [f32; 3] {
            let idx = ((ri * LUT_GRID + gi) * LUT_GRID + bi) * 3;
            [
                self.rgb_lut_flat[idx],
                self.rgb_lut_flat[idx + 1],
                self.rgb_lut_flat[idx + 2],
            ]
        };
        let lerp = |a: [f32; 3], b: [f32; 3], t: f32| {
            [
                a[0] + (b[0] - a[0]) * t,
                a[1] + (b[1] - a[1]) * t,
                a[2] + (b[2] - a[2]) * t,
            ]
        };

        let c00 = lerp(at(r0, g0, b0), at(r0, g0, b1), fb);
        let c01 = lerp(at(r0, g1, b0), at(r0, g1, b1), fb);
        let c10 = lerp(at(r1, g0, b0), at(r1, g0, b1), fb);
        let c11 = lerp(at(r1, g1, b0), at(r1, g1, b1), fb);
        let res = lerp(lerp(c00, c01, fg), lerp(c10, c11, fg), fr);
        [
            (res[0].round() as i32).clamp(0, 255) as u8,
            (res[1].round() as i32).clamp(0, 255) as u8,
            (res[2].round() as i32).clamp(0, 255) as u8,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::constants::DEFAULT_ICC_TEMPLATE;

    fn make_segment(marker: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0xFF, marker];
        out.extend_from_slice(&u16::try_from(payload.len() + 2).unwrap().to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn make_srgb_curv_tag(points: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + points * 2);
        out.extend_from_slice(&TAG_CURV);
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&(points as u32).to_be_bytes());
        for i in 0..points {
            let x = (i as f64) / ((points - 1) as f64);
            let q = ((srgb_eotf(x) * 65535.0).round() as i32).clamp(0, 65535) as u16;
            out.extend_from_slice(&q.to_be_bytes());
        }
        out
    }

    fn make_gamma_curv_tag(points: usize, gamma: f64) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + points * 2);
        out.extend_from_slice(&TAG_CURV);
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&(points as u32).to_be_bytes());
        for i in 0..points {
            let x = (i as f64) / ((points - 1) as f64);
            let q = ((x.powf(gamma) * 65535.0).round() as i32).clamp(0, 65535) as u16;
            out.extend_from_slice(&q.to_be_bytes());
        }
        out
    }

    fn make_synthetic_mft2_profile(pcs: Tag4, grid_n: usize) -> Vec<u8> {
        let d50: [u8; 12] = WTPT_D50_BYTES[8..20].try_into().unwrap();
        let mut a2b0 = Vec::new();
        a2b0.extend_from_slice(&TAG_MFT2);
        a2b0.extend_from_slice(&[0, 0, 0, 0]);
        a2b0.extend_from_slice(&[3, 3, grid_n as u8, 0]);
        // Identity 3x3 matrix (s15Fixed16)
        for &(r, c) in &[
            (0, 0), (0, 1), (0, 2),
            (1, 0), (1, 1), (1, 2),
            (2, 0), (2, 1), (2, 2),
        ] {
            let val: i32 = if r == c { 65536 } else { 0 };
            a2b0.extend_from_slice(&val.to_be_bytes());
        }
        a2b0.extend_from_slice(&2u16.to_be_bytes()); // in entries
        a2b0.extend_from_slice(&2u16.to_be_bytes()); // out entries
        // 3 identity input tables
        for _ in 0..3 {
            a2b0.extend_from_slice(&0u16.to_be_bytes());
            a2b0.extend_from_slice(&65535u16.to_be_bytes());
        }
        // CLUT: maps RGB through sRGB->D50 XYZ (or Lab) with R and B swapped so
        // conversion visibly transforms colour.
        let r_col = [
            load_s15_fixed16_at(&SRGB_RXYZ_BYTES, 8),
            load_s15_fixed16_at(&SRGB_RXYZ_BYTES, 12),
            load_s15_fixed16_at(&SRGB_RXYZ_BYTES, 16),
        ];
        let g_col = [
            load_s15_fixed16_at(&SRGB_GXYZ_BYTES, 8),
            load_s15_fixed16_at(&SRGB_GXYZ_BYTES, 12),
            load_s15_fixed16_at(&SRGB_GXYZ_BYTES, 16),
        ];
        let b_col = [
            load_s15_fixed16_at(&SRGB_BXYZ_BYTES, 8),
            load_s15_fixed16_at(&SRGB_BXYZ_BYTES, 12),
            load_s15_fixed16_at(&SRGB_BXYZ_BYTES, 16),
        ];
        let xyz_to_lab = |xyz: [f64; 3]| -> (f64, f64, f64) {
            const XN: f64 = 0.964202880859375;
            const YN: f64 = 1.0;
            const ZN: f64 = 0.8249053955078125;
            let f = |t: f64| {
                if t > (6.0 / 29.0_f64).powi(3) {
                    t.cbrt()
                } else {
                    t / (3.0 * (6.0 / 29.0) * (6.0 / 29.0)) + 4.0 / 29.0
                }
            };
            let fx = f(xyz[0] / XN);
            let fy = f(xyz[1] / YN);
            let fz = f(xyz[2] / ZN);
            (116.0 * fy - 16.0, 500.0 * (fx - fy), 200.0 * (fy - fz))
        };
        for ir in 0..grid_n {
            let r = (ir as f64) / ((grid_n - 1) as f64);
            for ig in 0..grid_n {
                let g = (ig as f64) / ((grid_n - 1) as f64);
                for ib in 0..grid_n {
                    let b = (ib as f64) / ((grid_n - 1) as f64);
                    // Swap R and B in linear sRGB
                    let lr = srgb_eotf(b);
                    let lg = srgb_eotf(g);
                    let lb = srgb_eotf(r);
                    let xyz = [
                        r_col[0] * lr + g_col[0] * lg + b_col[0] * lb,
                        r_col[1] * lr + g_col[1] * lg + b_col[1] * lb,
                        r_col[2] * lr + g_col[2] * lg + b_col[2] * lb,
                    ];
                    let encoded = if pcs == TAG_XYZ {
                        [
                            ((xyz[0] * 32768.0).round() as i32).clamp(0, 65535) as u16,
                            ((xyz[1] * 32768.0).round() as i32).clamp(0, 65535) as u16,
                            ((xyz[2] * 32768.0).round() as i32).clamp(0, 65535) as u16,
                        ]
                    } else {
                        let (l, a, b_l) = xyz_to_lab(xyz);
                        [
                            ((l / 100.0 * 65280.0).round() as i32).clamp(0, 65535) as u16,
                            (((a + 128.0) / 255.0 * 65280.0).round() as i32).clamp(0, 65535) as u16,
                            (((b_l + 128.0) / 255.0 * 65280.0).round() as i32).clamp(0, 65535)
                                as u16,
                        ]
                    };
                    for v in encoded {
                        a2b0.extend_from_slice(&v.to_be_bytes());
                    }
                }
            }
        }
        // 3 identity output tables
        for _ in 0..3 {
            a2b0.extend_from_slice(&0u16.to_be_bytes());
            a2b0.extend_from_slice(&65535u16.to_be_bytes());
        }

        let tags = vec![
            (TAG_DESC, make_mluc_ascii_tag("SyntheticMft2")),
            (TAG_CPRT, make_mluc_ascii_tag("CC0")),
            (TAG_WTPT, WTPT_D50_BYTES.to_vec()),
            (TAG_A2B0, a2b0),
        ];
        let mut profile = build_icc_v4_profile(TAG_RGB, 0, &d50, &tags);
        profile[20..24].copy_from_slice(&pcs);
        profile
    }

    #[test]
    fn default_srgb_and_gray_profiles_match_template_and_layout() {
        let srgb = make_default_srgb_icc_profile();
        assert_eq!(srgb.len(), 480);
        assert!(srgb.len() <= MAX_DEFAULT_EMBEDDABLE_ICC_BYTES);
        // Template starts with 20-byte SOI+APP2 header, then the 480-byte sRGB profile
        // with bytes 0..4 replaced by the initial 0x0000FFEF placeholder.
        assert_eq!(&DEFAULT_ICC_TEMPLATE[20..24], &[0x00, 0x00, 0xFF, 0xEF]);
        assert_eq!(&DEFAULT_ICC_TEMPLATE[24..20 + srgb.len()], &srgb[4..]);
        assert_eq!(&DEFAULT_ICC_TEMPLATE[0x1F4..0x1F8], &[0xFF, 0xDB, 0x00, 0x43]);

        let gray = make_default_gray_icc_profile();
        assert_eq!(gray.len(), 308);
        assert_eq!(&gray[12..20], b"mntrGRAY");
        assert_eq!(&gray[36..40], b"acsp");
    }

    #[test]
    fn extract_reassembles_multi_chunk_icc_and_rejects_channel_mismatch() {
        let srgb = make_default_srgb_icc_profile();
        let split = srgb.len() / 2;
        let mut p1 = b"ICC_PROFILE\0\x01\x02".to_vec();
        p1.extend_from_slice(&srgb[..split]);
        let mut p2 = b"ICC_PROFILE\0\x02\x02".to_vec();
        p2.extend_from_slice(&srgb[split..]);

        let mut jpg = vec![0xFF, 0xD8];
        jpg.extend(make_segment(0xE2, &p2)); // deliberately out of order
        jpg.extend(make_segment(0xE2, &p1));
        jpg.extend(make_segment(0xDA, &[3, 1, 0, 2, 0x11, 3, 0x11, 0, 63, 0]));

        assert_eq!(extract_source_icc_profile(&jpg, 3), Some(srgb));
        // RGB profile must be rejected on a 1-component grayscale cover.
        assert_eq!(extract_source_icc_profile(&jpg, 1), None);
    }

    #[test]
    fn resolve_tiers_verbatim_compaction_and_lut_fallback() {
        // Untagged grayscale gets built-in sGray profile.
        let untagged_gray = resolve_cover_icc_for_default_mode(1, &[]);
        assert!(!untagged_gray.needs_pixel_conversion);
        assert_eq!(&untagged_gray.embeddable_icc[12..20], b"mntrGRAY");

        // Tier 1: <= 716-byte profile preserved verbatim.
        let small = make_default_srgb_icc_profile();
        let tier1 = resolve_cover_icc_for_default_mode(3, &small);
        assert!(!tier1.needs_pixel_conversion);
        assert_eq!(tier1.embeddable_icc, small);

        // Tier 2a: Large (> 716B) Matrix+TRC with 1024-point sRGB curv compacts via SRGB_PARA_BYTES
        // and preserves the chromatic adaptation ('chad') tag byte-for-byte.
        let d50: [u8; 12] = WTPT_D50_BYTES[8..20].try_into().unwrap();
        let big_srgb_curv = make_srgb_curv_tag(1024);
        let big_srgb = build_icc_v4_profile(
            TAG_RGB,
            0,
            &d50,
            &[
                (TAG_DESC, make_mluc_ascii_tag("Large sRGB 1024-point curv")),
                (TAG_CPRT, make_mluc_ascii_tag("CC0")),
                (TAG_WTPT, WTPT_D50_BYTES.to_vec()),
                (TAG_CHAD, CHAD_D65_D50_BYTES.to_vec()),
                (TAG_RXYZ, SRGB_RXYZ_BYTES.to_vec()),
                (TAG_GXYZ, SRGB_GXYZ_BYTES.to_vec()),
                (TAG_BXYZ, SRGB_BXYZ_BYTES.to_vec()),
                (TAG_RTRC, big_srgb_curv.clone()),
                (TAG_GTRC, big_srgb_curv.clone()),
                (TAG_BTRC, big_srgb_curv),
            ],
        );
        assert!(big_srgb.len() > MAX_DEFAULT_EMBEDDABLE_ICC_BYTES);
        let tier2_srgb = resolve_cover_icc_for_default_mode(3, &big_srgb);
        assert!(!tier2_srgb.needs_pixel_conversion);
        assert!(tier2_srgb.embeddable_icc.len() <= MAX_DEFAULT_EMBEDDABLE_ICC_BYTES);
        let parsed_t2_srgb =
            parse_validated_icc(&tier2_srgb.embeddable_icc, 3).expect("valid Tier 2 sRGB");
        assert_eq!(
            parsed_t2_srgb.find_tag(TAG_CHAD),
            Some(CHAD_D65_D50_BYTES.as_slice()),
            "Tier 2 rebuilt profile dropped or altered the chad tag"
        );

        // Tier 2a-distinct: > 716B RGB profile with 3 distinct channel TRCs keeps each curve distinct.
        let distinct_rgb = build_icc_v4_profile(
            TAG_RGB,
            0,
            &d50,
            &[
                (TAG_DESC, make_mluc_ascii_tag("DistinctTRCs")),
                (TAG_CPRT, make_mluc_ascii_tag("CC0")),
                (TAG_WTPT, WTPT_D50_BYTES.to_vec()),
                (TAG_RXYZ, SRGB_RXYZ_BYTES.to_vec()),
                (TAG_GXYZ, SRGB_GXYZ_BYTES.to_vec()),
                (TAG_BXYZ, SRGB_BXYZ_BYTES.to_vec()),
                (TAG_RTRC, make_gamma_curv_tag(512, 1.8)),
                (TAG_GTRC, make_gamma_curv_tag(512, 2.0)),
                (TAG_BTRC, make_gamma_curv_tag(512, 2.4)),
            ],
        );
        assert!(distinct_rgb.len() > MAX_DEFAULT_EMBEDDABLE_ICC_BYTES);
        let tier2_distinct = resolve_cover_icc_for_default_mode(3, &distinct_rgb);
        assert!(!tier2_distinct.needs_pixel_conversion);
        assert!(tier2_distinct.embeddable_icc.len() <= MAX_DEFAULT_EMBEDDABLE_ICC_BYTES);
        let parsed_distinct =
            parse_validated_icc(&tier2_distinct.embeddable_icc, 3).expect("valid Tier 2 distinct");
        let rtrc = parsed_distinct.find_tag(TAG_RTRC).expect("rTRC");
        let gtrc = parsed_distinct.find_tag(TAG_GTRC).expect("gTRC");
        let btrc = parsed_distinct.find_tag(TAG_BTRC).expect("bTRC");
        assert!((eval_trc_tag(rtrc, 0.5) - 0.5_f64.powf(1.8)).abs() < 0.01);
        assert!((eval_trc_tag(gtrc, 0.5) - 0.5_f64.powf(2.0)).abs() < 0.01);
        assert!((eval_trc_tag(btrc, 0.5) - 0.5_f64.powf(2.4)).abs() < 0.01);
        let src_conv = IccToDefaultSrgbConverter::new(3, &distinct_rgb).expect("src distinct conv");
        let rebuilt_conv = IccToDefaultSrgbConverter::new(3, &tier2_distinct.embeddable_icc)
            .expect("rebuilt distinct conv");
        let expected_mid = src_conv.map_rgb(128, 128, 128);
        let actual_mid = rebuilt_conv.map_rgb(128, 128, 128);
        for ch in 0..3 {
            assert!(
                (i32::from(actual_mid[ch]) - i32::from(expected_mid[ch])).abs() <= 2,
                "channel {ch}: got {actual_mid:?}, expected {expected_mid:?}"
            );
        }

        // Tier 2b: Large custom non-sRGB curv resamples to fit <= 716 bytes.
        let big_gamma = make_gamma_curv_tag(512, 1.8);
        let big_gray = build_icc_v4_profile(
            TAG_GRAY,
            0,
            &d50,
            &[
                (TAG_DESC, make_mluc_ascii_tag("Large Gray Gamma 1.8")),
                (TAG_CPRT, make_mluc_ascii_tag("CC0")),
                (TAG_WTPT, WTPT_D50_BYTES.to_vec()),
                (TAG_KTRC, big_gamma),
            ],
        );
        assert!(big_gray.len() > MAX_DEFAULT_EMBEDDABLE_ICC_BYTES);
        let tier2_gray = resolve_cover_icc_for_default_mode(1, &big_gray);
        assert!(!tier2_gray.needs_pixel_conversion);
        assert!(tier2_gray.embeddable_icc.len() <= MAX_DEFAULT_EMBEDDABLE_ICC_BYTES);
        let gray_conv = IccToDefaultSrgbConverter::new(1, &big_gray).expect("gray converter");
        assert_eq!(gray_conv.map_gray(0), 0);
        assert_eq!(gray_conv.map_gray(255), 255);
        // Gamma 1.8 midtone (128/255)^1.8 -> sRGB OETF maps to ~147 (brighter than raw 128).
        let expected_mid = unit_to_byte(srgb_oetf((128.0_f64 / 255.0).powf(1.8)));
        assert!((i32::from(gray_conv.map_gray(128)) - i32::from(expected_mid)).abs() <= 1);

        // Tier 3: > 716-byte A2B0 CLUT profile triggers pixel conversion.
        for pcs in [TAG_XYZ, TAG_LAB] {
            let lut_icc = make_synthetic_mft2_profile(pcs, 9);
            assert!(lut_icc.len() > MAX_DEFAULT_EMBEDDABLE_ICC_BYTES);
            let tier3 = resolve_cover_icc_for_default_mode(3, &lut_icc);
            assert!(tier3.needs_pixel_conversion);
            assert!(tier3.embeddable_icc.is_empty());

            let conv = IccToDefaultSrgbConverter::new(3, &lut_icc).expect("mft2 converter");
            let mapped = conv.map_rgb(200, 120, 40);
            // Expect R and B swapped (40, 120, 200) within small interpolation tolerance.
            assert!((i32::from(mapped[0]) - 40).abs() <= 4, "mapped={mapped:?}");
            assert!((i32::from(mapped[1]) - 120).abs() <= 4, "mapped={mapped:?}");
            assert!((i32::from(mapped[2]) - 200).abs() <= 4, "mapped={mapped:?}");
        }

        // Tier 3b: > 716-byte grayscale kTRC profile with Lab PCS is accepted and maps kTRC as L*.
        let mut big_gray_lab = build_icc_v4_profile(
            TAG_GRAY,
            0,
            &d50,
            &[
                (TAG_DESC, make_mluc_ascii_tag("Large Gray Lab kTRC Gamma 2.2")),
                (TAG_CPRT, make_mluc_ascii_tag("CC0")),
                (TAG_WTPT, WTPT_D50_BYTES.to_vec()),
                (TAG_KTRC, make_gamma_curv_tag(512, 2.2)),
            ],
        );
        big_gray_lab[20..24].copy_from_slice(&TAG_LAB);
        assert!(big_gray_lab.len() > MAX_DEFAULT_EMBEDDABLE_ICC_BYTES);
        let tier3_gray_lab = resolve_cover_icc_for_default_mode(1, &big_gray_lab);
        assert!(tier3_gray_lab.needs_pixel_conversion);
        assert_eq!(tier3_gray_lab.source, ResolvedIccSource::Converted);
        assert_eq!(
            &tier3_gray_lab.embeddable_icc[12..20],
            &crate::constants::ICC_GRAY_PROFILE_SIG
        );
        let gray_lab_conv =
            IccToDefaultSrgbConverter::new(1, &big_gray_lab).expect("gray Lab kTRC converter");
        assert_eq!(gray_lab_conv.map_gray(0), 0);
        assert_eq!(gray_lab_conv.map_gray(255), 255);
        let expected_lab_xyz = lab_d50_to_xyz_d50((128.0_f64 / 255.0).powf(2.2) * 100.0, 0.0, 0.0);
        let expected_lab_mid = unit_to_byte(srgb_oetf(expected_lab_xyz[1]));
        assert!((i32::from(gray_lab_conv.map_gray(128)) - i32::from(expected_lab_mid)).abs() <= 1);
        assert!((i32::from(gray_lab_conv.map_gray(128)) - 53).abs() <= 1);

        // Unsupported mpet A2B0 tag returns actionable error.
        let mut bad_a2b0 = b"mpet".to_vec();
        bad_a2b0.resize(600, 0);
        let mpet_icc = build_icc_v4_profile(
            TAG_RGB,
            0,
            &d50,
            &[
                (TAG_DESC, make_mluc_ascii_tag("Unsupported mpet")),
                (TAG_CPRT, make_mluc_ascii_tag("CC0")),
                (TAG_WTPT, WTPT_D50_BYTES.to_vec()),
                (TAG_A2B0, bad_a2b0),
            ],
        );
        let err = match IccToDefaultSrgbConverter::new(3, &mpet_icc) {
            Ok(_) => panic!("mpet A2B0 must be rejected"),
            Err(e) => e,
        };
        assert_eq!(err, UNSUPPORTED_ICC_ERROR);
    }

    #[test]
    fn resolve_reports_icc_source_and_compaction_drops_desc() {
        fn contains_utf16be(haystack: &[u8], ascii: &str) -> bool {
            let needle: Vec<u8> = ascii.bytes().flat_map(|b| [0u8, b]).collect();
            haystack.windows(needle.len()).any(|w| w == needle.as_slice())
        }

        assert_eq!(
            resolve_cover_icc_for_default_mode(3, &[]).source,
            ResolvedIccSource::Builtin
        );
        assert_eq!(
            resolve_cover_icc_for_default_mode(1, &[]).source,
            ResolvedIccSource::Builtin
        );
        assert_eq!(
            resolve_cover_icc_for_default_mode(3, b"not-an-icc").source,
            ResolvedIccSource::Builtin
        );

        let small = make_default_srgb_icc_profile();
        assert_eq!(
            resolve_cover_icc_for_default_mode(3, &small).source,
            ResolvedIccSource::SourceVerbatim
        );

        let d50: [u8; 12] = WTPT_D50_BYTES[8..20].try_into().unwrap();
        let secret_desc = "Private Studio Monitor";
        let big_srgb_curv = make_srgb_curv_tag(1024);
        let big_srgb = build_icc_v4_profile(
            TAG_RGB,
            0,
            &d50,
            &[
                (TAG_DESC, make_mluc_ascii_tag(secret_desc)),
                (TAG_CPRT, make_mluc_ascii_tag("CC0")),
                (TAG_WTPT, WTPT_D50_BYTES.to_vec()),
                (TAG_RXYZ, SRGB_RXYZ_BYTES.to_vec()),
                (TAG_GXYZ, SRGB_GXYZ_BYTES.to_vec()),
                (TAG_BXYZ, SRGB_BXYZ_BYTES.to_vec()),
                (TAG_RTRC, big_srgb_curv.clone()),
                (TAG_GTRC, big_srgb_curv.clone()),
                (TAG_BTRC, big_srgb_curv),
            ],
        );
        let compacted = resolve_cover_icc_for_default_mode(3, &big_srgb);
        assert_eq!(compacted.source, ResolvedIccSource::SourceCompacted);
        assert!(!contains_utf16be(&compacted.embeddable_icc, secret_desc));

        let lut_icc = make_synthetic_mft2_profile(TAG_XYZ, 9);
        assert_eq!(
            resolve_cover_icc_for_default_mode(3, &lut_icc).source,
            ResolvedIccSource::Converted
        );
    }

    #[test]
    fn parametric_curve_type4_offsets_apply_in_conversion() {
        let make_para = |ft: u16, params: &[f64]| -> Vec<u8> {
            let mut tag = Vec::with_capacity(12 + params.len() * 4);
            tag.extend_from_slice(&TAG_PARA);
            tag.extend_from_slice(&0u32.to_be_bytes());
            tag.extend_from_slice(&ft.to_be_bytes());
            tag.extend_from_slice(&0u16.to_be_bytes());
            for &v in params {
                let fixed = (v * 65536.0).round() as i32;
                tag.extend_from_slice(&fixed.to_be_bytes());
            }
            tag
        };

        let para2 = make_para(2, &[2.0, 0.8, 0.0, 0.2]);
        assert!((eval_trc_tag(&para2, 0.5) - 0.36).abs() < 1e-3);

        // Type 4: y = c*x + f for x < d, else (a*x + b)^g + e.
        let para4 = make_para(4, &[2.0, 0.8, 0.0, 0.2, 0.4, 0.25, 0.15]);
        assert!((eval_trc_tag(&para4, 0.2) - 0.19).abs() < 1e-3);
        assert!((eval_trc_tag(&para4, 0.7) - 0.5636).abs() < 1e-3);

        let d50: [u8; 12] = WTPT_D50_BYTES[8..20].try_into().unwrap();
        let gray_para4 = build_icc_v4_profile(
            TAG_GRAY,
            0,
            &d50,
            &[
                (TAG_DESC, make_mluc_ascii_tag("Para4Gray")),
                (TAG_CPRT, make_mluc_ascii_tag("CC0")),
                (TAG_WTPT, WTPT_D50_BYTES.to_vec()),
                (TAG_KTRC, para4.clone()),
            ],
        );
        let gray_conv = IccToDefaultSrgbConverter::new(1, &gray_para4).expect("para4 gray");
        let exp_low = unit_to_byte(srgb_oetf(0.2 * (51.0 / 255.0) + 0.15));
        let exp_high = unit_to_byte(srgb_oetf((0.8_f64 * (178.0 / 255.0)).powf(2.0) + 0.25));
        assert!((i32::from(gray_conv.map_gray(51)) - i32::from(exp_low)).abs() <= 1);
        assert!((i32::from(gray_conv.map_gray(178)) - i32::from(exp_high)).abs() <= 1);

        let rgb_para4 = build_icc_v4_profile(
            TAG_RGB,
            0,
            &d50,
            &[
                (TAG_DESC, make_mluc_ascii_tag("Para4RGB")),
                (TAG_CPRT, make_mluc_ascii_tag("CC0")),
                (TAG_WTPT, WTPT_D50_BYTES.to_vec()),
                (TAG_RXYZ, SRGB_RXYZ_BYTES.to_vec()),
                (TAG_GXYZ, SRGB_GXYZ_BYTES.to_vec()),
                (TAG_BXYZ, SRGB_BXYZ_BYTES.to_vec()),
                (TAG_RTRC, para4.clone()),
                (TAG_GTRC, para4.clone()),
                (TAG_BTRC, para4),
            ],
        );
        let rgb_conv = IccToDefaultSrgbConverter::new(3, &rgb_para4).expect("para4 rgb");
        let mapped = rgb_conv.map_rgb(51, 178, 51);
        assert!((i32::from(mapped[0]) - i32::from(exp_low)).abs() <= 2);
        assert!((i32::from(mapped[1]) - i32::from(exp_high)).abs() <= 2);
        assert!((i32::from(mapped[2]) - i32::from(exp_low)).abs() <= 2);
    }
}
