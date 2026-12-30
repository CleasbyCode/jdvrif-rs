use crate::common::span_has_range;
use crate::icc_profile::{
    extract_source_icc_profile, resolve_cover_icc_for_default_mode, IccToDefaultSrgbConverter,
    ResolvedIccSource, LUT_GRID,
};
use crate::jpeg_markers::{
    has_jpeg_soi, is_progressive_sof_marker, is_sof_marker, is_soi_or_eoi, jpeg_segment_end_at,
    jpeg_segment_length_at, marker_has_no_length, next_jpeg_marker, JPEG_MARKER_APP1,
    JPEG_MARKER_APP14, JPEG_MARKER_DQT, JPEG_MARKER_EOI, JPEG_MARKER_PREFIX, JPEG_MARKER_RST0,
    JPEG_MARKER_RST7, JPEG_MARKER_SOI, JPEG_MARKER_SOS, JPEG_MARKER_STUFFED,
};
use crate::signal::check_cancellation;
use libc::{self, c_char, c_int, c_void};
use std::ffi::CStr;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::ptr;

pub(crate) const MAX_OPTIMIZED_IMAGE_SIZE: usize = 4 * 1024 * 1024;
pub(crate) const MAX_BLUESKY_IMAGE_SIZE: usize = 2_000_000;
const EXIF_HEADER_SIZE: usize = 6;
const TIFF_HEADER_SIZE: usize = 8;
const IFD_ENTRY_SIZE: usize = 12;
const DQT_SEARCH_LIMIT: usize = 32768;
const DQT_8BIT_TABLE_SIZE: usize = 64;
const DQT_16BIT_TABLE_SIZE: usize = 128;
const MIN_COVER_DIMENSION: i32 = 400;
const MAX_ALLOWED_QUALITY: i32 = 97;
const TAG_ORIENTATION: u16 = 0x0112;
const TIFF_TYPE_SHORT: u16 = 3;
const EXIF_SIG: [u8; 6] = [b'E', b'x', b'i', b'f', 0x00, 0x00];

#[derive(Clone, Copy)]
struct CoverImageLimits {
    max_dimension: i32,
    max_pixels: u64,
}

const DEFAULT_COVER_IMAGE_LIMITS: CoverImageLimits = CoverImageLimits {
    max_dimension: 4_096,
    max_pixels: 4_096 * 4_096,
};
const REDDIT_COVER_IMAGE_LIMITS: CoverImageLimits = CoverImageLimits {
    max_dimension: 8_192,
    max_pixels: 8_192 * 8_192,
};

const STD_LUMINANCE_SUMS: [i32; 101] = [
    0, 16320, 16315, 15946, 15277, 14655, 14073, 13623, 13230, 12859, 12560, 12240, 11861, 11456,
    11081, 10714, 10360, 10027, 9679, 9368, 9056, 8680, 8331, 7995, 7668, 7376, 7084, 6823, 6562,
    6345, 6125, 5939, 5756, 5571, 5421, 5240, 5086, 4976, 4829, 4719, 4616, 4463, 4393, 4280, 4166,
    4092, 3980, 3909, 3835, 3755, 3688, 3621, 3541, 3467, 3396, 3323, 3247, 3170, 3096, 3021, 2952,
    2874, 2804, 2727, 2657, 2583, 2509, 2437, 2362, 2290, 2211, 2136, 2068, 1996, 1915, 1858, 1773,
    1692, 1620, 1552, 1477, 1398, 1326, 1251, 1179, 1109, 1031, 961, 884, 814, 736, 667, 592, 518,
    441, 369, 292, 221, 151, 86, 64,
];

const TJXOP_NONE: i32 = 0;
const TJXOP_HFLIP: i32 = 1;
const TJXOP_VFLIP: i32 = 2;
const TJXOP_TRANSPOSE: i32 = 3;
const TJXOP_TRANSVERSE: i32 = 4;
const TJXOP_ROT90: i32 = 5;
const TJXOP_ROT180: i32 = 6;
const TJXOP_ROT270: i32 = 7;
const TJXOPT_TRIM: i32 = 2;
const TJXOPT_PROGRESSIVE: i32 = 32;
const TJXOPT_COPYNONE: i32 = 64;
// turbojpeg.h: limit excessive progressive scans during opaque transforms.
const TJFLAG_LIMITSCANS: i32 = 32768;
// turbojpeg.h: stop at the first libjpeg warning (corrupt data).
const TJFLAG_STOPONWARNING: i32 = 8192;
const TJSAMP_444: i32 = 0;
const TJSAMP_422: i32 = 1;
const TJSAMP_420: i32 = 2;
const TJSAMP_GRAY: i32 = 3;
const TJSAMP_440: i32 = 4;
const TJSAMP_411: i32 = 5;
const TJCS_RGB: i32 = 0;
const TJCS_YCBCR: i32 = 1;
const TJCS_GRAY: i32 = 2;

/// Colour space plus chroma subsampling, from TurboJPEG's header values.
/// validate_cover_input has already refused everything but greyscale, RGB and YCbCr.
fn color_layout_name(subsamp: i32, colorspace: i32) -> &'static str {
    match (colorspace, subsamp) {
        (TJCS_GRAY, _) | (_, TJSAMP_GRAY) => "Grayscale",
        (TJCS_RGB, _) => "RGB",
        (_, TJSAMP_444) => "YCbCr 4:4:4",
        (_, TJSAMP_422) => "YCbCr 4:2:2",
        (_, TJSAMP_420) => "YCbCr 4:2:0",
        (_, TJSAMP_440) => "YCbCr 4:4:0",
        (_, TJSAMP_411) => "YCbCr 4:1:1",
        _ => "YCbCr (non-standard subsampling)",
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TjRegion {
    x: i32,
    y: i32,
    w: i32,
    h: i32,
}

type TjCustomFilter = Option<
    unsafe extern "C" fn(
        coeffs: *mut i16,
        array_region: TjRegion,
        plane_region: TjRegion,
        component_index: i32,
        transform_index: i32,
        transform: *mut TjTransform,
    ) -> i32,
>;

#[repr(C)]
#[derive(Clone, Copy)]
struct TjTransform {
    r: TjRegion,
    op: i32,
    options: i32,
    data: *mut c_void,
    custom_filter: TjCustomFilter,
}

#[link(name = "turbojpeg")]
unsafe extern "C" {
    fn tjInitDecompress() -> *mut c_void;
    fn tjInitTransform() -> *mut c_void;
    fn tjTransform(
        handle: *mut c_void,
        jpeg_buf: *const u8,
        jpeg_size: libc::c_ulong,
        n: i32,
        dst_bufs: *mut *mut u8,
        dst_sizes: *mut libc::c_ulong,
        transforms: *mut TjTransform,
        flags: i32,
    ) -> i32;
    fn tjDecompressHeader3(
        handle: *mut c_void,
        jpeg_buf: *const u8,
        jpeg_size: libc::c_ulong,
        width: *mut i32,
        height: *mut i32,
        jpeg_subsamp: *mut i32,
        jpeg_colorspace: *mut i32,
    ) -> i32;
    fn tjDestroy(handle: *mut c_void) -> i32;
    fn tjFree(buffer: *mut u8);
    fn tjGetErrorStr2(handle: *mut c_void) -> *mut libc::c_char;
}

unsafe extern "C" {
    fn jdvrif_reencode_cover_lut(
        input_data: *const u8,
        input_size: usize,
        is_grayscale: c_int,
        is_progressive: c_int,
        fallback_quality: c_int,
        gray_lut256: *const u8,
        rgb_lut33_flat: *const f32,
        output_data: *mut *mut u8,
        output_size: *mut usize,
        error_data: *mut *mut c_char,
        error_size: *mut usize,
    ) -> c_int;

    fn jdvrif_cover_reencode_buffer_free(buffer: *mut c_void);
}

struct TurboJpegHandle {
    raw: *mut c_void,
}

impl TurboJpegHandle {
    fn new_decompressor() -> Result<Self, String> {
        // SAFETY: tjInitDecompress has no preconditions.
        let raw = unsafe { tjInitDecompress() };
        if raw.is_null() {
            return Err("tjInitDecompress() failed".to_string());
        }
        Ok(Self { raw })
    }

    fn new_transformer() -> Result<Self, String> {
        // SAFETY: tjInitTransform has no preconditions.
        let raw = unsafe { tjInitTransform() };
        if raw.is_null() {
            return Err("tjInitTransform() failed".to_string());
        }
        Ok(Self { raw })
    }

    fn as_ptr(&self) -> *mut c_void {
        self.raw
    }
}

impl Drop for TurboJpegHandle {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: handle was returned by tjInitTransform and is dropped once.
            let _ = unsafe { tjDestroy(self.raw) };
            self.raw = std::ptr::null_mut();
        }
    }
}

enum CoverBuffer {
    TurboJpeg { raw: *mut u8, len: usize },
    Owned(Vec<u8>),
}

impl CoverBuffer {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::TurboJpeg { raw, len } => {
                if raw.is_null() || *len == 0 {
                    &[]
                } else {
                    // SAFETY: `raw` points to a valid TurboJPEG allocation of `len` bytes.
                    unsafe { std::slice::from_raw_parts(*raw, *len) }
                }
            }
            Self::Owned(bytes) => bytes.as_slice(),
        }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            Self::TurboJpeg { raw, len } => {
                if raw.is_null() || *len == 0 {
                    &mut []
                } else {
                    // SAFETY: `self` holds exclusive ownership of the TurboJPEG allocation.
                    unsafe { std::slice::from_raw_parts_mut(*raw, *len) }
                }
            }
            Self::Owned(bytes) => bytes.as_mut_slice(),
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::TurboJpeg { len, .. } => *len,
            Self::Owned(bytes) => bytes.len(),
        }
    }
}

impl Drop for CoverBuffer {
    fn drop(&mut self) {
        if let Self::TurboJpeg { raw, len } = self {
            if !raw.is_null() {
                // SAFETY: buffer was allocated by TurboJPEG and must be released with tjFree.
                unsafe { tjFree(*raw) };
                *raw = std::ptr::null_mut();
                *len = 0;
            }
        }
    }
}

fn convert_cover_pixels_to_default_srgb(
    input_jpeg: &[u8],
    converter: &IccToDefaultSrgbConverter,
    is_grayscale: bool,
    is_progressive: bool,
    fallback_quality: i32,
) -> Result<Vec<u8>, String> {
    check_cancellation()?;
    let (gray_ptr, rgb_ptr) = if is_grayscale {
        (converter.gray_lut().as_ptr(), ptr::null())
    } else {
        let flat = converter.rgb_lut_flat();
        if flat.len() != LUT_GRID * LUT_GRID * LUT_GRID * 3 {
            return Err("Internal Error: Invalid RGB conversion LUT size.".to_string());
        }
        (ptr::null(), flat.as_ptr())
    };

    let mut out_data: *mut u8 = ptr::null_mut();
    let mut out_size: usize = 0;
    let mut err_data: *mut c_char = ptr::null_mut();
    let mut err_size: usize = 0;

    // SAFETY: input slice and LUT pointers stay valid for the duration of the FFI call.
    let status = unsafe {
        jdvrif_reencode_cover_lut(
            input_jpeg.as_ptr(),
            input_jpeg.len(),
            c_int::from(is_grayscale),
            c_int::from(is_progressive),
            fallback_quality,
            gray_ptr,
            rgb_ptr,
            &mut out_data,
            &mut out_size,
            &mut err_data,
            &mut err_size,
        )
    };
    if status != 1 {
        let message = if err_data.is_null() {
            "Image Error: Failed converting cover ICC profile.".to_string()
        } else {
            // SAFETY: err_data/err_size came from the matching bridge allocator.
            let bytes = unsafe { std::slice::from_raw_parts(err_data.cast::<u8>(), err_size) };
            let text = String::from_utf8_lossy(bytes).into_owned();
            // SAFETY: free via matching bridge deallocator.
            unsafe { jdvrif_cover_reencode_buffer_free(err_data.cast()) };
            if text.is_empty() {
                "Image Error: Failed converting cover ICC profile.".to_string()
            } else {
                text
            }
        };
        if !out_data.is_null() {
            // SAFETY: free any partial allocation via matching bridge deallocator.
            unsafe { jdvrif_cover_reencode_buffer_free(out_data.cast()) };
        }
        return Err(message);
    }
    if !err_data.is_null() {
        // SAFETY: free via matching bridge deallocator.
        unsafe { jdvrif_cover_reencode_buffer_free(err_data.cast()) };
    }
    if out_data.is_null() || out_size == 0 {
        return Err("Image Error: Converted cover image size is invalid.".to_string());
    }
    // SAFETY: out_data owns out_size valid bytes allocated by the bridge.
    let output = unsafe { std::slice::from_raw_parts(out_data, out_size) }.to_vec();
    // SAFETY: free via matching bridge deallocator.
    unsafe { jdvrif_cover_reencode_buffer_free(out_data.cast()) };
    Ok(output)
}

fn turbojpeg_error_string(handle: *mut c_void) -> String {
    // SAFETY: returned pointer is managed by TurboJPEG and valid for immediate conversion.
    let ptr = unsafe { tjGetErrorStr2(handle) };
    if ptr.is_null() {
        return "Unknown TurboJPEG error.".to_string();
    }
    // SAFETY: TurboJPEG returns a NUL-terminated error string.
    unsafe { CStr::from_ptr(ptr.cast::<libc::c_char>()) }
        .to_string_lossy()
        .into_owned()
}

/// The N field bytes at `offset`, bounds-checked. TIFF fields are stored in the
/// byte order the header declares, so the callers below pick the decoding.
fn tiff_field_bytes<const N: usize>(tiff: &[u8], offset: usize) -> Option<[u8; N]> {
    if !span_has_range(tiff.len(), offset, N) {
        return None;
    }
    tiff[offset..offset + N].try_into().ok()
}

fn read_tiff_u16(tiff: &[u8], offset: usize, little_endian: bool) -> Option<u16> {
    let raw = tiff_field_bytes::<2>(tiff, offset)?;
    Some(if little_endian {
        u16::from_le_bytes(raw)
    } else {
        u16::from_be_bytes(raw)
    })
}

fn read_tiff_u32(tiff: &[u8], offset: usize, little_endian: bool) -> Option<u32> {
    let raw = tiff_field_bytes::<4>(tiff, offset)?;
    Some(if little_endian {
        u32::from_le_bytes(raw)
    } else {
        u32::from_be_bytes(raw)
    })
}

fn exif_orientation_from_tiff(tiff: &[u8]) -> Option<u16> {
    if tiff.len() < TIFF_HEADER_SIZE {
        return None;
    }

    let little_endian = match (tiff[0], tiff[1]) {
        (b'I', b'I') => true,
        (b'M', b'M') => false,
        _ => return None,
    };

    let magic = read_tiff_u16(tiff, 2, little_endian)?;
    if magic != 0x002A {
        return None;
    }

    let ifd_offset = usize::try_from(read_tiff_u32(tiff, 4, little_endian)?).ok()?;
    if !span_has_range(tiff.len(), ifd_offset, 2) {
        return None;
    }

    let entry_count = read_tiff_u16(tiff, ifd_offset, little_endian)?;
    let mut entry_pos = ifd_offset + 2;
    for _ in 0..entry_count {
        if !span_has_range(tiff.len(), entry_pos, IFD_ENTRY_SIZE) {
            return None;
        }
        let tag_id = read_tiff_u16(tiff, entry_pos, little_endian)?;
        if tag_id == TAG_ORIENTATION {
            // EXIF defines Orientation as one SHORT, and browsers ignore the tag
            // stored any other way, so a cover must not be rotated for one.
            let field_type = read_tiff_u16(tiff, entry_pos + 2, little_endian)?;
            let count = read_tiff_u32(tiff, entry_pos + 4, little_endian)?;
            if field_type != TIFF_TYPE_SHORT || count != 1 {
                return None;
            }
            return read_tiff_u16(tiff, entry_pos + 8, little_endian);
        }
        entry_pos += IFD_ENTRY_SIZE;
    }
    None
}

#[derive(Default)]
struct JpegPrescan {
    width: i32,
    height: i32,
    components: i32,
    orientation: Option<u16>,
}

/// The marker-segment walk both header readers share, from just past SOI up
/// to SOS. Each segment must start with 0xFF (fill bytes allowed): a bare byte
/// is not a marker to libjpeg, which skips it as junk, so trusting it here
/// would let a fake SOF supply the dimensions checked against the size limits
/// while the decoder uses the real one. FF00 (junk libjpeg discards) and the
/// standalone markers are skipped; SOI or EOI before SOS refuses the image.
/// `visit(marker, marker_offset, payload)` sees every other segment and
/// returns false to refuse it. True only once SOS is reached. Mirrors
/// `walkHeaderSegments()` in jpeg_utils.cpp.
fn walk_header_segments(jpg: &[u8], mut visit: impl FnMut(u8, usize, &[u8]) -> bool) -> bool {
    if jpg.len() < 4 || !has_jpeg_soi(jpg) {
        return false;
    }
    let mut pos = 2usize;
    while span_has_range(jpg.len(), pos, 2) {
        let Some(m) = next_jpeg_marker(jpg, pos, usize::MAX) else {
            return false;
        };
        if is_soi_or_eoi(m.marker) {
            return false;
        }
        if m.marker == JPEG_MARKER_STUFFED || marker_has_no_length(m.marker) {
            pos = m.after_marker;
            continue;
        }
        if m.marker == JPEG_MARKER_SOS {
            return true; // SOS: scan data follows.
        }

        let Some(end) = jpeg_segment_end_at(jpg, m.after_marker) else {
            return false;
        };
        if !visit(m.marker, m.marker_offset, &jpg[m.after_marker + 2..end]) {
            return false;
        }
        pos = end;
    }
    false
}

/// SOF dimensions and the EXIF orientation of the *input* JPEG, read from the
/// first EXIF APP1 wherever it sits (large COM/APPn segments may come first).
fn jpeg_prescan(jpg: &[u8]) -> Option<JpegPrescan> {
    let mut out = JpegPrescan::default();
    let mut saw_sof = false;
    let complete = walk_header_segments(jpg, |marker, _, payload| {
        if is_sof_marker(marker) {
            // A second frame header is either hierarchical JPEG (unsupported)
            // or an attempt to make this scan and the decoder disagree.
            if saw_sof || payload.len() < 6 {
                return false;
            }
            saw_sof = true;
            let components = usize::from(payload[5]);
            if components == 0 || components > (payload.len() - 6) / 3 {
                return false;
            }
            out.height = i32::from(u16::from_be_bytes([payload[1], payload[2]]));
            out.width = i32::from(u16::from_be_bytes([payload[3], payload[4]]));
            out.components = components as i32;
        } else if marker == JPEG_MARKER_APP1
            && out.orientation.is_none()
            && payload.len() >= EXIF_HEADER_SIZE
            && payload[..EXIF_HEADER_SIZE] == EXIF_SIG
        {
            out.orientation = exif_orientation_from_tiff(&payload[EXIF_HEADER_SIZE..]);
        }
        true
    });
    complete.then_some(out)
}

fn get_transform_op(orientation: u16) -> i32 {
    match orientation {
        2 => TJXOP_HFLIP,
        3 => TJXOP_ROT180,
        4 => TJXOP_VFLIP,
        5 => TJXOP_TRANSPOSE,
        6 => TJXOP_ROT90,
        7 => TJXOP_TRANSVERSE,
        8 => TJXOP_ROT270,
        _ => TJXOP_NONE,
    }
}

/// Estimated IJG quality: the quality whose standard scaled table has the
/// nearest sum. An exact tie resolves to the LOWER quality -- the rule shared
/// with the C++ `carrier_common::estimateQualityFromLumaSum`, which also decides
/// which X-Twitter images count as carriers. Keep the two identical.
fn quality_from_luminance_sum(sum: i32) -> i32 {
    let mut best_quality = 1;
    let mut best_distance = i64::MAX;
    for (quality, &expected) in STD_LUMINANCE_SUMS.iter().enumerate().skip(1) {
        let distance = (i64::from(sum) - i64::from(expected)).abs();
        if distance < best_distance {
            best_distance = distance;
            best_quality = quality as i32;
        }
    }
    best_quality
}

#[derive(Default)]
struct TransformedJpegInfo {
    offset: usize,
    width: i32,
    height: i32,
    progressive: bool,
    quality: Option<i32>,
    adobe_segment: Option<(usize, usize)>,
}

// libjpeg writes an Adobe APP14 segment for RGB output, and its transform flag
// is what tells a decoder the coefficients are RGB: without it, component IDs
// 1,2,3 are read as YCbCr and the colours come out wrong. The trim to the first
// DQT would drop it, so it is moved to sit just before the DQT (whole segments
// are reordered, so the full JPEG stays valid) and the trim keeps it. Returns
// the new trim offset; anything unexpected leaves the layout untouched.
fn keep_adobe_segment(jpg: &mut [u8], info: &TransformedJpegInfo) -> usize {
    let Some((pos, segment_size)) = info.adobe_segment else {
        return info.offset;
    };
    if info.offset > jpg.len() || pos > info.offset || segment_size > info.offset - pos {
        return info.offset;
    }
    jpg[pos..info.offset].rotate_left(segment_size);
    info.offset - segment_size
}

fn inspect_transformed_jpeg(jpg: &[u8]) -> TransformedJpegInfo {
    const ADOBE_SIG: &[u8; 5] = b"Adobe";
    let mut out = TransformedJpegInfo::default();
    let mut table_qualities = [None; 4];
    let mut primary_table_id = None;

    let complete = walk_header_segments(jpg, |marker, marker_offset, payload| {
        if marker == JPEG_MARKER_APP14
            && out.offset == 0
            && out.adobe_segment.is_none()
            && payload.starts_with(ADOBE_SIG)
        {
            out.adobe_segment = Some((marker_offset, 4 + payload.len()));
        } else if marker == JPEG_MARKER_DQT {
            if out.offset == 0 && marker_offset <= DQT_SEARCH_LIMIT - 2 {
                out.offset = marker_offset;
            }
            let mut table_pos = 0usize;
            while table_pos < payload.len() {
                let header = payload[table_pos];
                table_pos += 1;
                let precision = (header >> 4) & 0x0F;
                let table_id = usize::from(header & 0x0F);
                if precision > 1 || table_id >= table_qualities.len() {
                    return false;
                }
                let table_size = if precision == 0 {
                    DQT_8BIT_TABLE_SIZE
                } else {
                    DQT_16BIT_TABLE_SIZE
                };
                if table_size > payload.len() - table_pos {
                    return false;
                }
                let table = &payload[table_pos..table_pos + table_size];
                let sum = if precision == 0 {
                    table.iter().map(|&b| i32::from(b)).sum()
                } else {
                    table
                        .chunks_exact(2)
                        .map(|pair| i32::from(u16::from_be_bytes([pair[0], pair[1]])))
                        .sum()
                };
                table_qualities[table_id] = Some(quality_from_luminance_sum(sum));
                table_pos += table_size;
            }
        } else if is_sof_marker(marker) {
            if payload.len() < 9 {
                return false;
            }
            let components = usize::from(payload[5]);
            if components == 0 || components > (payload.len() - 6) / 3 {
                return false;
            }
            out.height = i32::from(u16::from_be_bytes([payload[1], payload[2]]));
            out.width = i32::from(u16::from_be_bytes([payload[3], payload[4]]));
            primary_table_id = Some(usize::from(payload[8]));
            out.progressive = is_progressive_sof_marker(marker);
        }
        true
    });
    if !complete {
        return TransformedJpegInfo::default();
    }

    if let Some(table_id) = primary_table_id {
        if table_id < table_qualities.len() {
            out.quality = table_qualities[table_id];
        }
    }
    out
}

/// Owns the transformed JPEG (either as TurboJPEG produced it or re-encoded
/// during Tier 3 ICC conversion). `offset` drops the leading markers that
/// conceal replaces with its own segment template, so the trim is a view
/// rather than a second full-image copy.
pub struct OptimizedCover {
    buffer: CoverBuffer,
    offset: usize,
    size: usize,
    /// Length of the kept Adobe APP14 segment at the start of `view()`.
    leading_size: usize,
    info: CoverImageInfo,
}

/// What happened to the source image's ICC colour profile (default mode only;
/// the other modes never carry a source profile into the output).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CoverIccHandling {
    #[default]
    None,
    SourceRetained,
    SourceCompacted,
    ConvertedToSrgb,
    ConvertedToSgray,
}

/// What the cover optimization did, for the conceal progress report.
#[derive(Clone, Copy, Debug, Default)]
pub struct CoverImageInfo {
    pub width: u32,
    pub height: u32,
    pub quality: i32,
    pub orientation_applied: bool,
    /// Read from the output image's own frame header.
    pub progressive: bool,
    /// "YCbCr 4:2:0", "Grayscale", ... (after any rotation, which can swap
    /// 4:2:2 and 4:4:0).
    pub color_layout: &'static str,
    pub icc_handling: CoverIccHandling,
}

impl std::fmt::Debug for OptimizedCover {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Sizes only -- never the image bytes.
        f.debug_struct("OptimizedCover")
            .field("offset", &self.offset)
            .field("size", &self.size)
            .finish()
    }
}

impl OptimizedCover {
    pub fn view(&self) -> &[u8] {
        if self.size == 0 {
            return &[];
        }
        &self.buffer.as_slice()[self.offset..self.offset + self.size]
    }

    /// `view()` split in two: the kept Adobe APP14 segment (empty when there
    /// is none), then everything from the first DQT on. Default mode writes
    /// the Adobe segment straight after SOI, ahead of its ICC segments, which
    /// is where X-Twitter puts it when it re-serializes the header.
    pub fn leading_segments(&self) -> &[u8] {
        &self.view()[..self.leading_size]
    }

    pub fn body_view(&self) -> &[u8] {
        &self.view()[self.leading_size..]
    }

    pub fn trimmed_size(&self) -> usize {
        self.size
    }

    pub fn info(&self) -> CoverImageInfo {
        self.info
    }

    pub fn full_view(&self) -> &[u8] {
        if self.size == 0 {
            return &[];
        }
        &self.buffer.as_slice()[..self.offset + self.size]
    }
}

/// Holds the pinned cover bytes together with the result of cheap up-front
/// validation and ICC resolution so payload compression can run before
/// choosing baseline vs progressive JPEG encoding.
pub(crate) struct PrevalidatedDefaultCover {
    jpg_vec: Vec<u8>,
    validated: ValidatedCover,
    embeddable_icc: Vec<u8>,
    converter: Option<IccToDefaultSrgbConverter>,
    icc_handling: CoverIccHandling,
}

impl PrevalidatedDefaultCover {
    pub(crate) fn embedded_icc_profile(&self) -> &[u8] {
        &self.embeddable_icc
    }
}

/// The carriers' decoders stop at this many progressive scans
/// (`jpeg_safety.h`'s `MAX_INPUT_SCANS`).
const MAX_CARRIER_INPUT_SCANS: usize = 100;

/// The scans libjpeg would decode: SOS markers up to EOI. Marker segments are
/// skipped by their length, so FF DA bytes inside an APPn or COM payload (an
/// EXIF thumbnail, say) are not counted. Entropy-coded data is walked a byte
/// at a time: an FF there is followed by 00 or a restart code, and any other
/// marker byte ends the scan for libjpeg too. The twin of the count the
/// carriers' progress monitor makes, available before a decode starts.
/// Mirrors `countScans()` in jpeg_utils.cpp.
fn find_ff(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() {
        return None;
    }
    // SAFETY: `bytes` is a live readable slice of `bytes.len()` bytes.
    let found = unsafe { libc::memchr(bytes.as_ptr().cast::<c_void>(), 0xFF, bytes.len()) };
    if found.is_null() {
        None
    } else {
        Some(found as usize - bytes.as_ptr() as usize)
    }
}

fn count_scans(jpg: &[u8]) -> usize {
    let mut count = 0usize;
    let mut pos = 2usize; // past SOI
    while pos + 1 < jpg.len() {
        if jpg[pos] != JPEG_MARKER_PREFIX {
            // Jump straight to the next 0xFF in entropy-coded scan data.
            let Some(offset) = find_ff(&jpg[pos..jpg.len() - 1]) else {
                break;
            };
            pos += offset;
        }
        let marker = jpg[pos + 1];
        if marker == JPEG_MARKER_PREFIX {
            // fill byte
            pos += 1;
            continue;
        }
        if marker == JPEG_MARKER_STUFFED
            || marker_has_no_length(marker)
            || marker == JPEG_MARKER_SOI
        {
            // stuffed FF, TEM, RSTn, SOI: no length field
            pos += 2;
            continue;
        }
        if marker == JPEG_MARKER_EOI {
            break; // EOI
        }
        let Some(length) = jpeg_segment_length_at(jpg, pos + 2) else {
            break; // truncated header or length < 2 (libjpeg refuses the image here)
        };
        if marker == JPEG_MARKER_SOS {
            count += 1;
        }
        pos += 2 + length; // a scan's entropy-coded data follows its header
    }
    count
}

/// The scan limit the carriers' own decoders enforce, applied before the one
/// decode jdvrif cannot monitor. TurboJPEG's own limit (TJFLAG_LIMITSCANS) is
/// 500 scans, and its progress monitor ignores Ctrl+C.
fn require_scan_limit(jpg: &[u8]) -> Result<(), String> {
    if count_scans(jpg) > MAX_CARRIER_INPUT_SCANS {
        return Err(format!(
            "JPEG error: Progressive scan limit exceeded (maximum {MAX_CARRIER_INPUT_SCANS} scans)."
        ));
    }
    Ok(())
}

/// The bytes a coefficient carrier prepares from: the cover as read when it
/// needs no normalization, otherwise its normalized form.
pub(crate) enum CarrierCoverSource {
    AsRead(Vec<u8>),
    Normalized(OptimizedCover),
}

impl CarrierCoverSource {
    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            Self::AsRead(bytes) => bytes,
            Self::Normalized(cover) => cover.full_view(),
        }
    }

    pub(crate) fn orientation_applied(&self) -> bool {
        match self {
            Self::AsRead(_) => false,
            Self::Normalized(cover) => cover.info().orientation_applied,
        }
    }
}

/// The carrier decodes the cover itself and writes none of its markers, so a
/// cover with no EXIF orientation to apply goes to it as it is: the lossless
/// rewrite would change nothing the carrier reads. Otherwise apply the
/// lossless EXIF-orientation transform (which also strips the metadata).
#[cfg(test)]
fn carrier_cover_source(
    mut jpg_vec: Vec<u8>,
    limits: CoverImageLimits,
) -> Result<CarrierCoverSource, String> {
    carrier_cover_source_mut(&mut jpg_vec, limits)
}

fn carrier_cover_source_mut(
    jpg_vec: &mut Vec<u8>,
    limits: CoverImageLimits,
) -> Result<CarrierCoverSource, String> {
    let validated = validate_cover_input(jpg_vec, limits)?;
    // No orientation to apply means no flip, rotation or MCU trim; then the
    // checks normalization makes on its output can be made on the input's own
    // frame and tables, and the cover goes to the carrier as it is.
    if transform_op(&validated.prescan) == TJXOP_NONE {
        let info = inspect_transformed_jpeg(jpg_vec);
        if info.width == validated.prescan.width
            && info.height == validated.prescan.height
            && info.quality.is_some()
        {
            return Ok(CarrierCoverSource::AsRead(std::mem::take(jpg_vec)));
        }
    }
    let cover = transform_cover(
        jpg_vec,
        &validated,
        false,
        false,
        None,
        CoverIccHandling::None,
    )?;
    jpg_vec.clear();
    jpg_vec.shrink_to_fit();
    Ok(CarrierCoverSource::Normalized(cover))
}

fn quality_exceeds_max_error(estimated_quality: i32) -> String {
    format!(
        "Image Error: Estimated quality {} exceeds maximum ({}).\nFor platform compatibility, cover image quality must be {} or lower.",
        estimated_quality, MAX_ALLOWED_QUALITY, MAX_ALLOWED_QUALITY
    )
}

fn prevalidate_cover_with_color(
    jpg_bytes: &[u8],
    limits: CoverImageLimits,
) -> Result<
    (
        ValidatedCover,
        Vec<u8>,
        Option<IccToDefaultSrgbConverter>,
        CoverIccHandling,
    ),
    String,
> {
    let validated = validate_cover_input(jpg_bytes, limits)?;
    if let Some(quality) = inspect_transformed_jpeg(jpg_bytes).quality {
        if quality > MAX_ALLOWED_QUALITY {
            return Err(quality_exceeds_max_error(quality));
        }
    }

    let source_icc = extract_source_icc_profile(jpg_bytes, validated.prescan.components);
    let resolved_icc = resolve_cover_icc_for_default_mode(
        validated.prescan.components,
        source_icc.as_deref().unwrap_or(&[]),
    );
    let converter = if resolved_icc.needs_pixel_conversion {
        let icc_bytes = source_icc.as_deref().ok_or_else(|| {
            "Internal Error: Missing source ICC profile for conversion.".to_string()
        })?;
        Some(IccToDefaultSrgbConverter::new(
            validated.prescan.components,
            icc_bytes,
        )?)
    } else {
        None
    };

    let icc_handling = match resolved_icc.source {
        ResolvedIccSource::Builtin => CoverIccHandling::None,
        ResolvedIccSource::SourceVerbatim => CoverIccHandling::SourceRetained,
        ResolvedIccSource::SourceCompacted => CoverIccHandling::SourceCompacted,
        ResolvedIccSource::Converted => {
            if validated.prescan.components == 1 {
                CoverIccHandling::ConvertedToSgray
            } else {
                CoverIccHandling::ConvertedToSrgb
            }
        }
    };

    Ok((validated, resolved_icc.embeddable_icc, converter, icc_handling))
}

#[cfg(test)]
fn optimize_image_with_turbojpeg(
    jpg_vec: &mut Vec<u8>,
    is_progressive: bool,
    limits: CoverImageLimits,
) -> Result<OptimizedCover, String> {
    let validated = validate_cover_input(jpg_vec, limits)?;
    let cover = transform_cover(
        jpg_vec,
        &validated,
        is_progressive,
        false,
        None,
        CoverIccHandling::None,
    )?;
    jpg_vec.clear();
    jpg_vec.shrink_to_fit();
    Ok(cover)
}

/// A cover that passed every check made before its transform.
struct ValidatedCover {
    prescan: JpegPrescan,
    colorspace: i32,
}

/// Rewrites frame (SOF) and scan (SOS) component identifiers in place to match
/// the cover's actual JPEG colour space. After optimizeImage strips JFIF APP0
/// (and tjTransform drops Adobe APP14 transform=1), non-canonical IDs such as
/// 'R','G','B' on a YCbCr frame would otherwise cause decoders to reinterpret
/// YCbCr coefficients as raw RGB (or warn on unknown IDs like 0,1,2).
/// Mirrors `canonicalizeJpegComponentIds()` in jpeg_utils.cpp.
fn canonicalize_jpeg_component_ids(jpg: &mut [u8], colorspace: i32) -> Result<(), String> {
    let (target_storage, expected_components) = match colorspace {
        TJCS_GRAY => ([1u8, 0, 0], 1usize),
        TJCS_YCBCR => ([1u8, 2, 3], 3usize),
        TJCS_RGB => (*b"RGB", 3usize),
        _ => return Err("Image Error: Unsupported JPEG color space.".to_string()),
    };
    let target_ids = &target_storage[..expected_components];

    if jpg.len() < 4 || !has_jpeg_soi(jpg) {
        return Err("Image Error: Failed to parse transformed JPEG header.".to_string());
    }

    let mut saw_sof = false;
    let mut saw_sos = false;
    let mut old_ids = [0u8; 3];
    let mut pos = 2usize;

    while pos < jpg.len() {
        let Some(m) = next_jpeg_marker(jpg, pos, usize::MAX) else {
            return Err("Image Error: Failed to parse transformed JPEG markers.".to_string());
        };
        if m.marker == JPEG_MARKER_EOI {
            break;
        }
        if m.marker == JPEG_MARKER_SOI || m.marker == JPEG_MARKER_STUFFED {
            return Err("Image Error: Malformed marker in transformed JPEG.".to_string());
        }
        if marker_has_no_length(m.marker) {
            pos = m.after_marker;
            continue;
        }

        let Some(end) = jpeg_segment_end_at(jpg, m.after_marker) else {
            return Err("Image Error: Truncated marker segment in transformed JPEG.".to_string());
        };
        let payload_off = m.after_marker + 2;
        pos = end;

        if is_sof_marker(m.marker) {
            let payload = &mut jpg[payload_off..end];
            if saw_sof
                || saw_sos
                || payload.len() != 6 + 3 * expected_components
                || usize::from(payload[5]) != expected_components
            {
                return Err("Image Error: Malformed JPEG frame header.".to_string());
            }
            let mut already_canonical = true;
            for c in 0..expected_components {
                let cid = payload[6 + 3 * c];
                if old_ids[..c].contains(&cid) {
                    return Err("Image Error: Duplicate JPEG component identifier.".to_string());
                }
                old_ids[c] = cid;
                if cid != target_ids[c] {
                    already_canonical = false;
                }
            }
            if already_canonical {
                return Ok(());
            }
            for (c, &target) in target_ids.iter().enumerate() {
                payload[6 + 3 * c] = target;
            }
            saw_sof = true;
        } else if m.marker == JPEG_MARKER_SOS {
            {
                let payload = &mut jpg[payload_off..end];
                if !saw_sof || payload.len() < 4 {
                    return Err("Image Error: Malformed JPEG scan header.".to_string());
                }
                let ns = usize::from(payload[0]);
                if ns == 0 || ns > expected_components || payload.len() != 1 + 2 * ns + 3 {
                    return Err("Image Error: Malformed JPEG scan header.".to_string());
                }
                for j in 0..ns {
                    let cs = payload[1 + 2 * j];
                    let Some(matched) = old_ids[..expected_components]
                        .iter()
                        .position(|&old| old == cs)
                    else {
                        return Err(
                            "Image Error: Malformed JPEG scan component selector.".to_string()
                        );
                    };
                    payload[1 + 2 * j] = target_ids[matched];
                }
            }
            saw_sos = true;

            // Fast-skip entropy-coded scan data up to the terminating marker.
            let size = jpg.len();
            while pos < size {
                if jpg[pos] != JPEG_MARKER_PREFIX {
                    let Some(offset) = find_ff(&jpg[pos..]) else {
                        pos = size;
                        break;
                    };
                    pos += offset;
                }
                let mut ff = pos;
                while ff + 1 < size && jpg[ff + 1] == JPEG_MARKER_PREFIX {
                    ff += 1;
                }
                if ff + 1 >= size {
                    pos = size;
                    break;
                }
                let next = jpg[ff + 1];
                if next == JPEG_MARKER_STUFFED
                    || (next >= JPEG_MARKER_RST0 && next <= JPEG_MARKER_RST7)
                {
                    pos = ff + 2;
                    continue;
                }
                pos = ff;
                break;
            }
        }
    }

    if !saw_sof || !saw_sos {
        return Err("Image Error: Incomplete JPEG frame or scan headers.".to_string());
    }
    Ok(())
}

fn transform_op(prescan: &JpegPrescan) -> i32 {
    prescan.orientation.map(get_transform_op).unwrap_or(TJXOP_NONE)
}

/// The checks normalization makes before its transform, in its order, with
/// its errors: a parseable header, dimensions and components within the
/// limits, at most MAX_CARRIER_INPUT_SCANS scans, and the frame libjpeg will
/// actually decode. Mirrors `validateCoverInput()` in jpeg_utils.cpp.
fn validate_cover_input(jpg_vec: &[u8], limits: CoverImageLimits) -> Result<ValidatedCover, String> {
    check_cancellation()?;
    if jpg_vec.is_empty() {
        return Err("JPG image is empty!".to_string());
    }

    let prescan = jpeg_prescan(jpg_vec)
        .filter(|scan| scan.width != 0 && scan.height != 0)
        .ok_or_else(|| "Image Error: Failed to parse JPEG header.".to_string())?;

    if prescan.width < MIN_COVER_DIMENSION || prescan.height < MIN_COVER_DIMENSION {
        return Err(format!(
            "Image Error: Dimensions {}x{} are too small.\nFor platform compatibility, cover image must be at least {}px for both width and height.",
            prescan.width, prescan.height, MIN_COVER_DIMENSION
        ));
    }

    let pixel_count = u64::try_from(prescan.width)
        .unwrap_or(u64::MAX)
        .saturating_mul(u64::try_from(prescan.height).unwrap_or(u64::MAX));
    if prescan.width > limits.max_dimension
        || prescan.height > limits.max_dimension
        || pixel_count > limits.max_pixels
    {
        return Err(format!(
            "Image Error: Dimensions {}x{} exceed the safe cover-image limit ({}px per dimension and {} total pixels).",
            prescan.width,
            prescan.height,
            limits.max_dimension,
            limits.max_pixels
        ));
    }

    if prescan.components != 1 && prescan.components != 3 {
        return Err(format!(
            "Image Error: Unsupported JPEG color space ({} components). CMYK/YCCK cover images must be converted to RGB before use.",
            prescan.components
        ));
    }

    require_scan_limit(jpg_vec)?;

    let decompressor = TurboJpegHandle::new_decompressor()?;
    let decompressor_raw = decompressor.as_ptr();
    let jpeg_size = libc::c_ulong::try_from(jpg_vec.len())
        .map_err(|_| "Image Error: Input JPEG too large.".to_string())?;

    // Confirm the limits above were checked against the frame libjpeg will
    // actually decode. Header parsing allocates nothing image-sized, so this
    // runs before tjTransform commits to the full decode.
    let (mut header_width, mut header_height, mut subsamp, mut colorspace) = (0, 0, 0, -1);
    // SAFETY: the input slice and the four out-pointers are valid for the call.
    let header_rc = unsafe {
        tjDecompressHeader3(
            decompressor_raw,
            jpg_vec.as_ptr(),
            jpeg_size,
            &mut header_width,
            &mut header_height,
            &mut subsamp,
            &mut colorspace,
        )
    };
    let unsupported_subsampling =
        header_width == prescan.width && header_height == prescan.height && subsamp < 0;
    if (header_rc != 0 && !unsupported_subsampling)
        || header_width != prescan.width
        || header_height != prescan.height
    {
        return Err("Image Error: Failed to parse JPEG header.".to_string());
    }
    if colorspace != TJCS_GRAY && colorspace != TJCS_YCBCR && colorspace != TJCS_RGB {
        return Err("Image Error: Unsupported JPEG color space.".to_string());
    }
    if unsupported_subsampling {
        return Err("Image Error: Unsupported JPEG chroma subsampling.".to_string());
    }
    Ok(ValidatedCover {
        prescan,
        colorspace,
    })
}

/// The lossless transform and the checks on its output.
fn transform_cover(
    jpg_bytes: &[u8],
    validated: &ValidatedCover,
    is_progressive: bool,
    default_mode: bool,
    converter: Option<&IccToDefaultSrgbConverter>,
    icc_handling: CoverIccHandling,
) -> Result<OptimizedCover, String> {
    let transformer = TurboJpegHandle::new_transformer()?;
    let transformer_raw = transformer.as_ptr();
    let jpeg_size = libc::c_ulong::try_from(jpg_bytes.len())
        .map_err(|_| "Image Error: Input JPEG too large.".to_string())?;
    let xop = transform_op(&validated.prescan);

    let mut xform = TjTransform {
        r: TjRegion {
            x: 0,
            y: 0,
            w: 0,
            h: 0,
        },
        op: xop,
        options: TJXOPT_COPYNONE
            | TJXOPT_TRIM
            | if is_progressive {
                TJXOPT_PROGRESSIVE
            } else {
                0
            },
        data: std::ptr::null_mut(),
        custom_filter: None,
    };

    let mut dst_buf: *mut u8 = std::ptr::null_mut();
    let mut dst_size: libc::c_ulong = 0;

    // TurboJPEG owns its libjpeg progress monitor internally, so Ctrl+C is
    // noticed only once this call returns. require_scan_limit has already held
    // the input to MAX_CARRIER_INPUT_SCANS, which bounds that wait: the worst
    // cover within the limits (Reddit's 8192x8192, 4:4:4, 100 scans, rotated)
    // runs about 2 s here. TJFLAG_STOPONWARNING stops at the first
    // corrupt-data warning instead of decoding on to a failure reported at
    // the end.
    // SAFETY: dst buffer pointers and transform struct are valid for the call lifetime.
    let transform_rc = unsafe {
        tjTransform(
            transformer_raw,
            jpg_bytes.as_ptr(),
            jpeg_size,
            1,
            &mut dst_buf,
            &mut dst_size,
            &mut xform,
            TJFLAG_LIMITSCANS | TJFLAG_STOPONWARNING,
        )
    };
    let dst_len = usize::try_from(dst_size)
        .map_err(|_| "Image Error: Transformed JPEG size overflow.".to_string())?;
    let mut buffer = CoverBuffer::TurboJpeg {
        raw: dst_buf,
        len: dst_len,
    };
    if transform_rc != 0 {
        return Err(format!(
            "tjTransform: {}",
            turbojpeg_error_string(transformer_raw)
        ));
    }
    check_cancellation()?;
    if dst_buf.is_null() || dst_size == 0 {
        return Err("tjTransform: produced an empty output buffer.".to_string());
    }

    let mut transformed = inspect_transformed_jpeg(buffer.as_slice());
    if transformed.width == 0 || transformed.height == 0 {
        return Err("Image Error: Failed to parse transformed JPEG header.".to_string());
    }
    if transformed.width < MIN_COVER_DIMENSION || transformed.height < MIN_COVER_DIMENSION {
        return Err(format!(
            "Image Error: Lossless orientation/MCU trimming reduced dimensions to {}x{}. Cover image must remain at least {}px for both width and height.",
            transformed.width, transformed.height, MIN_COVER_DIMENSION
        ));
    }

    let mut estimated_quality = transformed.quality.ok_or_else(|| {
        "Image File Error: Quantization table referenced by JPEG components was not found (corrupt or unsupported JPG).".to_string()
    })?;
    if default_mode && estimated_quality > MAX_ALLOWED_QUALITY {
        return Err(quality_exceeds_max_error(estimated_quality));
    }
    if transformed.offset == 0 || transformed.offset >= buffer.len() {
        return Err(
            "Image File Error: No DQT segment found (corrupt or unsupported JPG).".to_string(),
        );
    }

    let mut fallback_colorspace = validated.colorspace;
    if let Some(converter) = converter {
        let converted = convert_cover_pixels_to_default_srgb(
            buffer.as_slice(),
            converter,
            validated.prescan.components == 1,
            is_progressive,
            estimated_quality,
        )?;
        if converted.is_empty() || converted.len() > i32::MAX as usize {
            return Err("Image Error: Converted cover image size is invalid.".to_string());
        }
        buffer = CoverBuffer::Owned(converted);
        transformed = inspect_transformed_jpeg(buffer.as_slice());
        estimated_quality = transformed.quality.ok_or_else(|| {
            "Image Error: Failed to parse color-converted JPEG header.".to_string()
        })?;
        if transformed.width == 0
            || transformed.height == 0
            || transformed.offset == 0
            || transformed.offset >= buffer.len()
        {
            return Err("Image Error: Failed to parse color-converted JPEG header.".to_string());
        }
        fallback_colorspace = if validated.prescan.components == 1 {
            TJCS_GRAY
        } else {
            TJCS_YCBCR
        };
    }

    let (mut out_width, mut out_height, mut out_subsamp, mut out_colorspace) = (0, 0, -1, -1);
    // SAFETY: `buffer` owns valid bytes of length `buffer.len()`; out-pointers are locals.
    let out_header_rc = unsafe {
        tjDecompressHeader3(
            transformer_raw,
            buffer.as_slice().as_ptr(),
            buffer.len() as libc::c_ulong,
            &mut out_width,
            &mut out_height,
            &mut out_subsamp,
            &mut out_colorspace,
        )
    };
    if out_header_rc != 0 {
        out_subsamp = -1;
        out_colorspace = fallback_colorspace;
    }

    canonicalize_jpeg_component_ids(buffer.as_mut_slice(), out_colorspace)?;

    // Report-only: a layout TurboJPEG cannot name (a rotated 4:1:1 cover, say)
    // is described as non-standard rather than refused. Carrier modes ignore
    // this field.
    let color_layout = if default_mode {
        color_layout_name(out_subsamp, out_colorspace)
    } else {
        ""
    };

    let cover_offset = keep_adobe_segment(buffer.as_mut_slice(), &transformed);
    let total_len = buffer.len();

    // Hand over the buffer itself; the leading markers before the first DQT
    // (bar a kept Adobe segment) are skipped by the offset rather than copied
    // away.
    Ok(OptimizedCover {
        buffer,
        offset: cover_offset,
        size: total_len - cover_offset,
        leading_size: transformed.offset - cover_offset,
        info: CoverImageInfo {
            width: u32::try_from(transformed.width)
                .map_err(|_| "Image Error: Invalid transformed JPEG dimensions.".to_string())?,
            height: u32::try_from(transformed.height)
                .map_err(|_| "Image Error: Invalid transformed JPEG dimensions.".to_string())?,
            quality: estimated_quality,
            orientation_applied: xop != TJXOP_NONE,
            progressive: transformed.progressive,
            color_layout,
            icc_handling,
        },
    })
}

fn read_pinned_cover(input: &mut File, expected_image_size: usize) -> Result<Vec<u8>, String> {
    input
        .seek(SeekFrom::Start(0))
        .map_err(|_| "Read Error: Cover image changed while reading.".to_string())?;
    let mut jpg_vec = vec![0u8; expected_image_size];
    input
        .read_exact(&mut jpg_vec)
        .map_err(|_| "Read Error: Cover image changed while reading.".to_string())?;
    let mut trailing = [0u8; 1];
    if input
        .read(&mut trailing)
        .map_err(|_| "Read Error: Cover image changed while reading.".to_string())?
        != 0
    {
        return Err("Read Error: Cover image changed while reading.".to_string());
    }
    Ok(jpg_vec)
}

pub(crate) fn prevalidate_default_cover(
    input: &mut File,
    expected_image_size: usize,
) -> Result<PrevalidatedDefaultCover, String> {
    let jpg_vec = read_pinned_cover(input, expected_image_size)?;
    let (validated, embeddable_icc, converter, icc_handling) =
        prevalidate_cover_with_color(&jpg_vec, DEFAULT_COVER_IMAGE_LIMITS)?;
    Ok(PrevalidatedDefaultCover {
        jpg_vec,
        validated,
        embeddable_icc,
        converter,
        icc_handling,
    })
}

pub(crate) fn prepare_prevalidated_default_cover(
    prevalidated: PrevalidatedDefaultCover,
    want_progressive: bool,
) -> Result<OptimizedCover, String> {
    let mut cover = transform_cover(
        &prevalidated.jpg_vec,
        &prevalidated.validated,
        want_progressive,
        true,
        prevalidated.converter.as_ref(),
        prevalidated.icc_handling,
    )?;
    // If the preferred encoding pushes a near-limit cover past
    // MAX_OPTIMIZED_IMAGE_SIZE (e.g. baseline Huffman bloating a near-4-MiB
    // progressive cover, or vice versa), retry the alternate encoding from
    // the pinned cover bytes before rejecting on size.
    if cover.trimmed_size() > MAX_OPTIMIZED_IMAGE_SIZE {
        let alternate_cover = transform_cover(
            &prevalidated.jpg_vec,
            &prevalidated.validated,
            !want_progressive,
            true,
            prevalidated.converter.as_ref(),
            prevalidated.icc_handling,
        )?;
        if alternate_cover.trimmed_size() < cover.trimmed_size() {
            cover = alternate_cover;
        }
    }
    drop(prevalidated);

    if cover.trimmed_size() > MAX_OPTIMIZED_IMAGE_SIZE {
        return Err(
            "Image File Error: Cover image exceeds default maximum size limit."
                .to_string(),
        );
    }
    Ok(cover)
}

pub(crate) fn prepare_cover_image_for_reddit(
    input: &mut File,
    expected_image_size: usize,
) -> Result<CarrierCoverSource, String> {
    let mut jpg_vec = read_pinned_cover(input, expected_image_size)?;

    // Preserve the reference path's lossless EXIF-orientation transform before
    // the Reddit pixel transcode (which strips the metadata either way).
    // Reddit replaces default conceal's 4 MiB optimized-cover cap with its own
    // final 20 MiB cap.
    carrier_cover_source_mut(&mut jpg_vec, REDDIT_COVER_IMAGE_LIMITS)
}

pub(crate) fn prepare_cover_image_for_twitter(
    input: &mut File,
    expected_image_size: usize,
) -> Result<CarrierCoverSource, String> {
    let mut jpg_vec = read_pinned_cover(input, expected_image_size)?;

    // Only run X-Twitter's libjpeg header inspection on rejection so valid
    // covers avoid a redundant FFI header parse while invalid covers keep
    // X-Twitter's exact dimension/color-space diagnostics.
    match carrier_cover_source_mut(&mut jpg_vec, DEFAULT_COVER_IMAGE_LIMITS) {
        Ok(source) => Ok(source),
        Err(err) => {
            crate::twitter::inspect_cover(&jpg_vec)?;
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    fn segment(marker: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0xFF, marker];
        out.extend_from_slice(&u16::try_from(payload.len() + 2).unwrap().to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn exif_orientation_is_read_after_a_large_leading_segment() {
        // Big-endian TIFF with one IFD entry: Orientation (0x0112) = 6.
        let mut exif = b"Exif\0\0MM\0\x2A\0\0\0\x08\0\x01".to_vec();
        exif.extend_from_slice(&[0x01, 0x12, 0x00, 0x03, 0, 0, 0, 1, 0x00, 0x06, 0, 0]);
        exif.extend_from_slice(&[0, 0, 0, 0]);
        let mut jpg = vec![0xFF, 0xD8];
        jpg.extend(segment(0xFE, &[b'C'; 5000]));
        jpg.extend(segment(0xE1, &exif));
        jpg.extend(segment(0xC0, &[8, 0, 16, 0, 16, 1, 1, 0x11, 0]));
        jpg.extend(segment(0xDA, &[1, 1, 0, 0, 63, 0]));
        let scan = super::jpeg_prescan(&jpg).expect("prescan");
        assert_eq!(scan.orientation, Some(6));
    }

    #[test]
    fn adobe_segment_is_kept_just_before_the_first_dqt() {
        let jfif = segment(0xE0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
        let adobe = segment(0xEE, b"Adobe\0\x64\0\0\0\0\0");
        let mut before_dqt = Vec::new();
        before_dqt.extend(&adobe);
        before_dqt.extend(&jfif);
        let mut jpg = header_with(&before_dqt);
        let info = super::inspect_transformed_jpeg(&jpg);
        let dqt_offset = info.offset;
        let tail = jpg[dqt_offset..].to_vec();

        let offset = super::keep_adobe_segment(&mut jpg, &info);
        assert_eq!(&jpg[offset..offset + adobe.len()], adobe.as_slice());
        assert_eq!(&jpg[offset + adobe.len()..], tail.as_slice());
        // The full JPEG keeps every segment, only reordered.
        assert_eq!(&jpg[2..2 + jfif.len()], jfif.as_slice());

        // No Adobe segment: the trim offset is unchanged.
        let mut plain = header_with(&jfif);
        let plain_info = super::inspect_transformed_jpeg(&plain);
        assert_eq!(
            super::keep_adobe_segment(&mut plain, &plain_info),
            plain_info.offset
        );
    }

    fn header_with(before_dqt: &[u8]) -> Vec<u8> {
        let mut jpg = vec![0xFF, 0xD8];
        jpg.extend_from_slice(before_dqt);
        let mut dqt = vec![0];
        dqt.extend_from_slice(&[8; 64]);
        jpg.extend(segment(0xDB, &dqt));
        jpg.extend(segment(
            0xC0,
            &[8, 2, 0x58, 3, 0x20, 3, 1, 0x11, 0, 2, 0x11, 1, 3, 0x11, 1],
        ));
        jpg.extend(segment(0xDA, &[3, 1, 0, 2, 0x11, 3, 0x11, 0, 63, 0]));
        jpg
    }

    #[test]
    fn exif_orientation_must_be_one_short() {
        let orientation_of = |field_type: u16, count: u32| {
            let mut exif = b"Exif\0\0II\x2A\0\x08\0\0\0\x01\0\x12\x01".to_vec();
            exif.extend_from_slice(&field_type.to_le_bytes());
            exif.extend_from_slice(&count.to_le_bytes());
            exif.extend_from_slice(&[6, 0, 0, 0, 0, 0, 0, 0]);
            super::jpeg_prescan(&header_with(&segment(0xE1, &exif))).and_then(|s| s.orientation)
        };
        assert_eq!(orientation_of(3, 1), Some(6));
        assert_eq!(
            orientation_of(4, 1),
            None,
            "LONG orientation must be ignored"
        );
        assert_eq!(orientation_of(3, 2), None, "count 2 must be ignored");
    }

    #[test]
    fn soi_or_eoi_before_sos_ends_the_header_walk() {
        for marker in [0xD8, 0xD9] {
            let jpg = header_with(&[0xFF, marker]);
            assert!(super::jpeg_prescan(&jpg).is_none());
            let info = super::inspect_transformed_jpeg(&jpg);
            assert!(info.width == 0 && info.quality.is_none());
        }
        // Standalone markers libjpeg skips are still skipped.
        assert!(super::jpeg_prescan(&header_with(&[0xFF, 0xD3, 0xFF, 0x01])).is_some());
    }

    #[test]
    fn scan_count_skips_payloads_and_entropy_data() {
        let sos = [1, 1, 0, 0, 63, 0];
        let mut jpg = vec![0xFF, 0xD8];
        jpg.extend(segment(0xFE, &[0xFF, 0xDA].repeat(150)));
        for _ in 0..3 {
            jpg.extend(segment(0xDA, &sos));
            // Entropy data with a stuffed FF, a restart marker and fill bytes.
            jpg.extend_from_slice(&[0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD3, 0x56, 0xFF, 0xFF]);
            jpg.extend(segment(0xC4, &[0x10]));
        }
        jpg.extend_from_slice(&[0xFF, 0xD9]);
        jpg.extend(segment(0xDA, &sos)); // after EOI: libjpeg never reads it
        assert_eq!(super::count_scans(&jpg), 3);

        let mut many = vec![0xFF, 0xD8];
        for _ in 0..super::MAX_CARRIER_INPUT_SCANS {
            many.extend(segment(0xDA, &sos));
            many.push(0);
        }
        assert!(super::require_scan_limit(&many).is_ok());
        many.extend(segment(0xDA, &sos));
        assert_eq!(
            super::require_scan_limit(&many).unwrap_err(),
            "JPEG error: Progressive scan limit exceeded (maximum 100 scans)."
        );

        // Truncated or zero-length segments end the count, as they end libjpeg.
        assert_eq!(super::count_scans(&[0xFF, 0xD8, 0xFF, 0xDA, 0x00]), 0);
        assert_eq!(
            super::count_scans(&[0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x00, 0xFF, 0xDA, 0x00, 0x08]),
            0
        );
    }

    #[test]
    fn transformed_inspection_needs_marker_prefix() {
        // A bare 0xDB with no 0xFF before it is not a DQT marker.
        let mut jpg = vec![0xFF, 0xD8, 0xDB, 0x00, 0x43, 0];
        jpg.extend_from_slice(&[8; 64]);
        jpg.extend(segment(
            0xC0,
            &[8, 2, 0x58, 3, 0x20, 3, 1, 0x11, 0, 2, 0x11, 1, 3, 0x11, 1],
        ));
        jpg.extend(segment(0xDA, &[3, 1, 0, 2, 0x11, 3, 0x11, 0, 63, 0]));
        let info = super::inspect_transformed_jpeg(&jpg);
        assert!(info.offset == 0 && info.quality.is_none());
        assert!(super::jpeg_prescan(&jpg).is_none());
    }

    #[test]
    fn adobe_segment_is_found_past_fill_bytes_and_standalone_markers() {
        let adobe = segment(0xEE, b"Adobe\0\x64\0\0\0\0\0");
        let jfif = segment(0xE0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
        let mut before_dqt = vec![0xFF, 0xFF, 0xFF, 0xD0];
        before_dqt.extend(&adobe);
        before_dqt.extend(&jfif);
        let mut jpg = header_with(&before_dqt);
        let info = super::inspect_transformed_jpeg(&jpg);
        let dqt_offset = info.offset;

        let offset = super::keep_adobe_segment(&mut jpg, &info);
        assert_eq!(offset, dqt_offset - adobe.len());
        assert_eq!(&jpg[offset..dqt_offset], adobe.as_slice());
    }

    #[test]
    fn quality_estimate_ties_resolve_to_lower_quality() {
        // 186 is equidistant from the Q97 (221) and Q98 (151) table sums.
        assert_eq!(super::quality_from_luminance_sum(186), 97);
        assert_eq!(super::quality_from_luminance_sum(221), 97);
        assert_eq!(super::quality_from_luminance_sum(64), 100);
        assert_eq!(super::quality_from_luminance_sum(10), 100);
        assert_eq!(super::quality_from_luminance_sum(16_320), 1);
        assert_eq!(super::quality_from_luminance_sum(40_000), 1);
    }

    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn append_segment(jpg: &mut Vec<u8>, marker: u8, payload: &[u8]) {
        let length = u16::try_from(payload.len() + 2).expect("test segment fits");
        jpg.extend_from_slice(&[0xFF, marker]);
        jpg.extend_from_slice(&length.to_be_bytes());
        jpg.extend_from_slice(payload);
    }

    fn append_sos(jpg: &mut Vec<u8>) {
        append_segment(jpg, 0xDA, &[1, 1, 0, 0, 63, 0]);
    }

    fn sof_payload(width: u16, height: u16, first_table_id: u8) -> Vec<u8> {
        let mut payload = vec![
            8,
            (height >> 8) as u8,
            height as u8,
            (width >> 8) as u8,
            width as u8,
            3,
        ];
        payload.extend_from_slice(&[1, 0x22, first_table_id]);
        payload.extend_from_slice(&[2, 0x11, 1]);
        payload.extend_from_slice(&[3, 0x11, 1]);
        payload
    }

    /// `jpg` with a minimal big-endian EXIF APP1 holding only an Orientation
    /// tag inserted after SOI.
    fn with_exif_orientation(jpg: &[u8], orientation: u8) -> Vec<u8> {
        let mut exif = b"Exif\0\0MM\0\x2A\0\0\0\x08\0\x01".to_vec();
        exif.extend_from_slice(&[0x01, 0x12, 0x00, 0x03, 0, 0, 0, 1, 0x00, orientation, 0, 0]);
        exif.extend_from_slice(&[0, 0, 0, 0]);
        let mut out = jpg[..2].to_vec();
        out.extend(segment(0xE1, &exif));
        out.extend_from_slice(&jpg[2..]);
        out
    }

    #[test]
    fn carrier_fast_path_only_for_covers_needing_no_transform() {
        let source = include_bytes!("testdata/twitter_low_amplitude.jpg");
        let as_read = |jpg: &[u8]| {
            matches!(
                carrier_cover_source(jpg.to_vec(), DEFAULT_COVER_IMAGE_LIMITS),
                Ok(CarrierCoverSource::AsRead(_))
            )
        };
        assert!(as_read(source));
        assert!(as_read(&with_exif_orientation(source, 1)));
        for orientation in [2, 3, 6, 7] {
            let normalized = carrier_cover_source(
                with_exif_orientation(source, orientation),
                DEFAULT_COVER_IMAGE_LIMITS,
            );
            assert!(
                matches!(normalized, Ok(CarrierCoverSource::Normalized(ref cover)) if cover.info().orientation_applied),
                "orientation {orientation} took the fast path"
            );
        }

        // Every cover passes normalization's input checks first, with its errors.
        let last_scan = source
            .windows(2)
            .rposition(|marker| marker == [0xff, 0xda])
            .expect("progressive fixture contains a scan");
        let mut many_scans = source[..source.len() - 2].to_vec();
        for _ in 0..120 {
            many_scans.extend_from_slice(&source[last_scan..source.len() - 2]);
        }
        many_scans.extend_from_slice(&[0xff, 0xd9]);
        let error = carrier_cover_source(many_scans, DEFAULT_COVER_IMAGE_LIMITS)
            .err()
            .expect("a cover over the scan limit was accepted");
        assert!(error.contains("scan"), "{error}");
        let error = carrier_cover_source(source[..40].to_vec(), DEFAULT_COVER_IMAGE_LIMITS)
            .err()
            .expect("an unparseable cover was accepted");
        assert!(error.contains("header"), "{error}");
    }

    #[test]
    fn progressive_scan_exhaustion_is_rejected() {
        let source = include_bytes!("testdata/twitter_low_amplitude.jpg");
        let last_scan = source
            .windows(2)
            .rposition(|marker| marker == [0xff, 0xda])
            .expect("progressive fixture contains a scan");
        assert_eq!(&source[source.len() - 2..], &[0xff, 0xd9]);
        let mut normal = source.to_vec();
        optimize_image_with_turbojpeg(&mut normal, true, DEFAULT_COVER_IMAGE_LIMITS)
            .expect("ordinary progressive fixture transforms");

        // Repeating a complete late scan adds very little input while forcing
        // the decoder to revisit the coefficients on every pass.
        let mut excessive = source[..source.len() - 2].to_vec();
        for _ in 0..600 {
            excessive.extend_from_slice(&source[last_scan..source.len() - 2]);
        }
        excessive.extend_from_slice(&[0xff, 0xd9]);
        let error =
            optimize_image_with_turbojpeg(&mut excessive, true, DEFAULT_COVER_IMAGE_LIMITS)
                .expect_err("excessive progressive scans must fail");
        assert!(error.to_ascii_lowercase().contains("scan"), "{error}");
    }

    #[test]
    fn prescan_walks_markers_and_finds_later_exif_segment() {
        let mut jpg = vec![0xFF, 0xD8];
        append_segment(&mut jpg, 0xE1, b"not Exif metadata");

        let mut exif = EXIF_SIG.to_vec();
        exif.extend_from_slice(&[
            b'I', b'I', 0x2A, 0x00, 0x08, 0x00, 0x00, 0x00, // TIFF header
            0x01, 0x00, // one IFD entry
            0x12, 0x01, // orientation tag
            0x03, 0x00, // SHORT
            0x01, 0x00, 0x00, 0x00, // count = 1
            0x06, 0x00, 0x00, 0x00, // orientation = 6
        ]);
        append_segment(&mut jpg, 0xE1, &exif);
        append_segment(&mut jpg, 0xC0, &sof_payload(600, 500, 0));
        append_sos(&mut jpg);

        let scan = jpeg_prescan(&jpg).expect("valid header walk");
        assert_eq!(scan.width, 600);
        assert_eq!(scan.height, 500);
        assert_eq!(scan.components, 3);
        assert_eq!(scan.orientation, Some(6));
    }

    #[test]
    fn transformed_inspection_uses_sof_selected_quantization_table() {
        let mut jpg = vec![0xFF, 0xD8];
        let mut app_payload = vec![0u8; 200];
        // A raw signature search would mistake this decoy for the DQT marker.
        app_payload[40..44].copy_from_slice(&[0xFF, 0xDB, 0x00, 0x43]);
        append_segment(&mut jpg, 0xE0, &app_payload);

        let expected_dqt_offset = jpg.len();
        let mut dqt_payload = vec![0];
        dqt_payload.extend_from_slice(&[1; DQT_8BIT_TABLE_SIZE]);
        dqt_payload.push(1);
        dqt_payload.extend_from_slice(&[255; DQT_8BIT_TABLE_SIZE]);
        append_segment(&mut jpg, 0xDB, &dqt_payload);
        append_segment(&mut jpg, 0xC0, &sof_payload(800, 600, 1));
        append_sos(&mut jpg);

        let info = inspect_transformed_jpeg(&jpg);
        assert_eq!(info.offset, expected_dqt_offset);
        assert_eq!(info.width, 800);
        assert_eq!(info.height, 600);
        assert_eq!(info.quality, Some(1));
    }

    #[test]
    fn transformed_inspection_rejects_missing_selected_table() {
        let mut jpg = vec![0xFF, 0xD8];
        let mut dqt_payload = vec![0];
        dqt_payload.extend_from_slice(&[32; DQT_8BIT_TABLE_SIZE]);
        append_segment(&mut jpg, 0xDB, &dqt_payload);
        append_segment(&mut jpg, 0xC0, &sof_payload(800, 600, 1));
        append_sos(&mut jpg);

        let info = inspect_transformed_jpeg(&jpg);
        assert!(info.quality.is_none());
    }

    #[test]
    fn cover_read_rejects_growth_beyond_validated_size() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "jdvrif_cover_growth_{}_{}.jpg",
            std::process::id(),
            nonce
        ));
        std::fs::write(&path, b"validated-plus-growth").expect("write cover");

        let mut input = File::open(&path).expect("open cover");
        let err = prevalidate_default_cover(&mut input, 9)
            .err()
            .expect("default growth must be rejected before JPEG parsing");
        assert!(err.contains("changed while reading"), "{err}");

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn default_cover_dimensions_stop_at_4096() {
        assert_eq!(DEFAULT_COVER_IMAGE_LIMITS.max_dimension, 4_096);
        assert_eq!(DEFAULT_COVER_IMAGE_LIMITS.max_pixels, 4_096 * 4_096);
        assert_eq!(REDDIT_COVER_IMAGE_LIMITS.max_dimension, 8_192);
        assert_eq!(REDDIT_COVER_IMAGE_LIMITS.max_pixels, 8_192 * 8_192);

        let mut jpg = vec![0xFF, 0xD8];
        append_segment(&mut jpg, 0xC0, &sof_payload(4_097, 960, 0));
        append_sos(&mut jpg);
        let error =
            optimize_image_with_turbojpeg(&mut jpg, false, DEFAULT_COVER_IMAGE_LIMITS)
                .expect_err("a 4097-pixel side must be rejected before decoding");
        assert_eq!(
            error,
            "Image Error: Dimensions 4097x960 exceed the safe cover-image limit (4096px per dimension and 16777216 total pixels)."
        );
    }

    #[test]
    fn prescan_rejects_unframed_or_duplicate_frame_headers() {
        let mut valid = vec![0xFF, 0xD8];
        append_segment(&mut valid, 0xC0, &sof_payload(600, 500, 0));
        append_sos(&mut valid);
        assert!(jpeg_prescan(&valid).is_some());

        // A bare C0 byte is junk to libjpeg, not a frame header.
        let mut bare = vec![0xFF, 0xD8];
        let mut fake = Vec::new();
        append_segment(&mut fake, 0xC0, &sof_payload(400, 400, 0));
        bare.extend_from_slice(&fake[1..]);
        bare.extend_from_slice(&valid[2..]);
        assert!(jpeg_prescan(&bare).is_none());

        // A properly framed second SOF is rejected too.
        let mut duplicate = vec![0xFF, 0xD8];
        append_segment(&mut duplicate, 0xC0, &sof_payload(400, 400, 0));
        duplicate.extend_from_slice(&valid[2..]);
        assert!(jpeg_prescan(&duplicate).is_none());

        // No SOS: the decoder's frame was never confirmed.
        assert!(jpeg_prescan(&valid[..valid.len() - 10]).is_none());
    }

    #[test]
    fn fake_frame_header_cannot_bypass_dimension_limit() {
        // The reviewer's case: a real frame wider than the cap, preceded by a
        // bare fake 400x400 SOF that libjpeg skips as junk.
        let source = include_bytes!("testdata/twitter_low_amplitude.jpg");
        let mut wide = source.to_vec();
        let sof = wide
            .windows(2)
            .position(|marker| marker == [0xff, 0xc2])
            .expect("progressive fixture has a frame header");
        wide[sof + 7..sof + 9].copy_from_slice(&5_000u16.to_be_bytes());
        let error = optimize_image_with_turbojpeg(
            &mut wide.clone(),
            true,
            DEFAULT_COVER_IMAGE_LIMITS,
        )
        .expect_err("a 5000-pixel side must be rejected");
        assert!(error.contains("exceed"), "{error}");

        let mut fake = Vec::new();
        append_segment(&mut fake, 0xC0, &sof_payload(400, 400, 0));
        let mut bare = wide[..2].to_vec();
        bare.extend_from_slice(&fake[1..]);
        bare.extend_from_slice(&wide[2..]);
        let error =
            optimize_image_with_turbojpeg(&mut bare, true, DEFAULT_COVER_IMAGE_LIMITS)
                .expect_err("the fake frame header must not be trusted");
        assert_eq!(error, "Image Error: Failed to parse JPEG header.");
    }

    #[test]
    fn canonicalize_component_ids_rewrites_sof_and_all_progressive_scans() {
        // Baseline YCbCr with 'R', 'G', 'B' component IDs -> 1, 2, 3.
        let mut ycbcr = vec![0xFF, 0xD8];
        append_segment(
            &mut ycbcr,
            0xC0,
            &[
                8, 0, 16, 0, 16, 3, b'R', 0x22, 0, b'G', 0x11, 1, b'B', 0x11, 1,
            ],
        );
        append_segment(
            &mut ycbcr,
            0xDA,
            &[3, b'R', 0, b'G', 0x11, b'B', 0x11, 0, 63, 0],
        );
        ycbcr.extend_from_slice(&[0x12, 0xFF, 0x00, 0xFF, 0xD0, 0x34, 0xFF, 0xD9]);
        canonicalize_jpeg_component_ids(&mut ycbcr, TJCS_YCBCR).expect("canonicalize ycbcr");
        // SOF starts at offset 2, payload at 6; component IDs are at payload+6, +9, +12.
        assert_eq!([ycbcr[12], ycbcr[15], ycbcr[18]], [1, 2, 3]);
        // SOS payload starts at 2 + 19 + 4 = 25; selectors at +1, +3, +5.
        assert_eq!([ycbcr[26], ycbcr[28], ycbcr[30]], [1, 2, 3]);

        // Progressive multi-scan YCbCr with 0, 1, 2 -> 1, 2, 3 across all scans.
        let mut prog = vec![0xFF, 0xD8];
        append_segment(
            &mut prog,
            0xC2,
            &[8, 0, 16, 0, 16, 3, 0, 0x22, 0, 1, 0x11, 1, 2, 0x11, 1],
        );
        append_segment(&mut prog, 0xDA, &[3, 0, 0, 1, 0x11, 2, 0x11, 0, 0, 0]);
        prog.extend_from_slice(&[0xAA, 0xFF, 0x00, 0xBB]);
        let scan2_off = prog.len();
        append_segment(&mut prog, 0xDA, &[1, 2, 0x11, 1, 63, 0]);
        prog.extend_from_slice(&[0xCC, 0xFF, 0xD9]);
        canonicalize_jpeg_component_ids(&mut prog, TJCS_YCBCR).expect("canonicalize progressive");
        assert_eq!([prog[12], prog[15], prog[18]], [1, 2, 3]);
        assert_eq!([prog[26], prog[28], prog[30]], [1, 2, 3]);
        assert_eq!(prog[scan2_off + 5], 3);

        // True RGB with 1, 2, 3 -> 'R', 'G', 'B'.
        let mut rgb = vec![0xFF, 0xD8];
        append_segment(
            &mut rgb,
            0xC0,
            &[8, 0, 16, 0, 16, 3, 1, 0x11, 0, 2, 0x11, 1, 3, 0x11, 1],
        );
        append_segment(&mut rgb, 0xDA, &[3, 1, 0, 2, 0x11, 3, 0x11, 0, 63, 0]);
        rgb.extend_from_slice(&[0x00, 0xFF, 0xD9]);
        canonicalize_jpeg_component_ids(&mut rgb, TJCS_RGB).expect("canonicalize rgb");
        assert_eq!([rgb[12], rgb[15], rgb[18]], *b"RGB");
        assert_eq!([rgb[26], rgb[28], rgb[30]], *b"RGB");

        // Grayscale with ID 0 -> 1.
        let mut gray = vec![0xFF, 0xD8];
        append_segment(&mut gray, 0xC0, &[8, 0, 16, 0, 16, 1, 0, 0x11, 0]);
        append_segment(&mut gray, 0xDA, &[1, 0, 0, 0, 63, 0]);
        gray.extend_from_slice(&[0x00, 0xFF, 0xD9]);
        canonicalize_jpeg_component_ids(&mut gray, TJCS_GRAY).expect("canonicalize gray");
        assert_eq!(gray[12], 1);
        assert_eq!(gray[20], 1);

        // Duplicate component IDs are rejected.
        let mut dup = vec![0xFF, 0xD8];
        append_segment(
            &mut dup,
            0xC0,
            &[8, 0, 16, 0, 16, 3, 1, 0x11, 0, 1, 0x11, 1, 3, 0x11, 1],
        );
        append_segment(&mut dup, 0xDA, &[3, 1, 0, 1, 0x11, 3, 0x11, 0, 63, 0]);
        dup.extend_from_slice(&[0x00, 0xFF, 0xD9]);
        let err = canonicalize_jpeg_component_ids(&mut dup, TJCS_YCBCR)
            .expect_err("duplicate IDs must fail");
        assert!(err.contains("Duplicate"), "{err}");
    }

    #[test]
    fn default_mode_retries_progressive_when_baseline_intermediate_exceeds_4mib() {
        const TJPF_RGB: c_int = 0;
        const TJFLAG_PROGRESSIVE: c_int = 16384;
        unsafe extern "C" {
            fn tjInitCompress() -> *mut c_void;
            fn tjCompress2(
                handle: *mut c_void,
                src_buf: *const u8,
                width: c_int,
                pitch: c_int,
                height: c_int,
                pixel_format: c_int,
                jpeg_buf: *mut *mut u8,
                jpeg_size: *mut libc::c_ulong,
                jpeg_subsamp: c_int,
                jpeg_qual: c_int,
                flags: c_int,
            ) -> c_int;
        }

        const SIDE: usize = 2528;
        let mut pixels = vec![0u8; SIDE * SIDE * 3];
        let mut state: u64 = 0x2424_2424_9E37_79B9;
        for chunk in pixels.chunks_exact_mut(8) {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let val = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
            chunk.copy_from_slice(&val.to_le_bytes());
        }

        // SAFETY: TurboJPEG compressor is initialized, invoked on a valid RGB buffer,
        // and both the output allocation and compressor handle are freed unconditionally.
        let cover_bytes = unsafe {
            let handle = tjInitCompress();
            assert!(!handle.is_null(), "tjInitCompress failed");
            let mut jpeg_buf: *mut u8 = ptr::null_mut();
            let mut jpeg_size: libc::c_ulong = 0;
            let rc = tjCompress2(
                handle,
                pixels.as_ptr(),
                SIDE as c_int,
                0,
                SIDE as c_int,
                TJPF_RGB,
                &mut jpeg_buf,
                &mut jpeg_size,
                TJSAMP_420,
                80,
                TJFLAG_PROGRESSIVE,
            );
            let _ = tjDestroy(handle);
            assert_eq!(rc, 0, "tjCompress2 failed");
            assert!(!jpeg_buf.is_null() && jpeg_size > 0);
            let bytes = std::slice::from_raw_parts(jpeg_buf, jpeg_size as usize).to_vec();
            tjFree(jpeg_buf);
            bytes
        };
        assert!(
            cover_bytes.len() <= MAX_OPTIMIZED_IMAGE_SIZE,
            "test fixture progressive JPEG should be <= 4 MiB, got {}",
            cover_bytes.len()
        );

        // Confirm the unretried baseline intermediate actually exceeds 4 MiB.
        let (validated, _, converter, icc_handling) =
            prevalidate_cover_with_color(&cover_bytes, DEFAULT_COVER_IMAGE_LIMITS).unwrap();
        let baseline = transform_cover(
            &cover_bytes,
            &validated,
            false,
            true,
            converter.as_ref(),
            icc_handling,
        )
        .expect("baseline transform");
        assert!(
            baseline.trimmed_size() > MAX_OPTIMIZED_IMAGE_SIZE,
            "expected baseline intermediate > 4 MiB, got {}",
            baseline.trimmed_size()
        );
        drop(baseline);

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "jdvrif_prog_retry_{}_{}.jpg",
            std::process::id(),
            nonce
        ));
        std::fs::write(&path, &cover_bytes).expect("write cover fixture");
        let mut input = File::open(&path).expect("open cover fixture");

        let pre_prog = prevalidate_default_cover(&mut input, cover_bytes.len())
            .expect("prevalidate for progressive");
        let cover_prog = prepare_prevalidated_default_cover(pre_prog, true)
            .expect("progressive default cover should succeed");
        assert!(cover_prog.info().progressive);
        assert!(cover_prog.trimmed_size() <= MAX_OPTIMIZED_IMAGE_SIZE);

        let pre_base = prevalidate_default_cover(&mut input, cover_bytes.len())
            .expect("prevalidate for baseline retry");
        let cover_retry = prepare_prevalidated_default_cover(pre_base, false)
            .expect("baseline >4 MiB cover should retry progressive and succeed");
        assert!(cover_retry.info().progressive);
        assert!(cover_retry.trimmed_size() <= MAX_OPTIMIZED_IMAGE_SIZE);

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn prevalidate_default_cover_rejects_up_front_and_transforms_both_modes() {
        const TJPF_RGB: c_int = 0;
        const TJPF_GRAY: c_int = 6;
        unsafe extern "C" {
            fn tjInitCompress() -> *mut c_void;
            fn tjCompress2(
                handle: *mut c_void,
                src_buf: *const u8,
                width: c_int,
                pitch: c_int,
                height: c_int,
                pixel_format: c_int,
                jpeg_buf: *mut *mut u8,
                jpeg_size: *mut libc::c_ulong,
                jpeg_subsamp: c_int,
                jpeg_qual: c_int,
                flags: c_int,
            ) -> c_int;
        }

        let make_solid_jpeg = |width: usize, height: usize, grayscale: bool, quality: i32| -> Vec<u8> {
            let comps = if grayscale { 1 } else { 3 };
            let mut pixels = vec![0u8; width * height * comps];
            if grayscale {
                pixels.fill(128);
            } else {
                for px in pixels.chunks_exact_mut(3) {
                    px.copy_from_slice(&[128, 189, 119]);
                }
            }
            // SAFETY: TurboJPEG compressor initialized, called on valid pixel buffer, and freed.
            unsafe {
                let handle = tjInitCompress();
                assert!(!handle.is_null(), "tjInitCompress failed");
                let mut jpeg_buf: *mut u8 = ptr::null_mut();
                let mut jpeg_size: libc::c_ulong = 0;
                let rc = tjCompress2(
                    handle,
                    pixels.as_ptr(),
                    width as c_int,
                    0,
                    height as c_int,
                    if grayscale { TJPF_GRAY } else { TJPF_RGB },
                    &mut jpeg_buf,
                    &mut jpeg_size,
                    if grayscale { TJSAMP_GRAY } else { TJSAMP_444 },
                    quality,
                    0,
                );
                let _ = tjDestroy(handle);
                assert_eq!(rc, 0, "tjCompress2 failed");
                assert!(!jpeg_buf.is_null() && jpeg_size > 0);
                let bytes = std::slice::from_raw_parts(jpeg_buf, jpeg_size as usize).to_vec();
                tjFree(jpeg_buf);
                bytes
            }
        };

        let insert_after_soi = |jpg: &[u8], seg: &[u8]| -> Vec<u8> {
            let mut out = Vec::with_capacity(jpg.len() + seg.len());
            out.extend_from_slice(&jpg[..2]);
            out.extend_from_slice(seg);
            out.extend_from_slice(&jpg[2..]);
            out
        };

        let wrap_icc_app2 = |icc: &[u8]| -> Vec<u8> {
            let mut payload = Vec::with_capacity(14 + icc.len());
            payload.extend_from_slice(b"ICC_PROFILE\0");
            payload.push(1);
            payload.push(1);
            payload.extend_from_slice(icc);
            segment(0xE2, &payload)
        };

        // 1. Up-front rejections in prevalidate_cover_with_color (without running tjTransform):
        let too_small = make_solid_jpeg(320, 512, false, 85);
        let err = prevalidate_cover_with_color(&too_small, DEFAULT_COVER_IMAGE_LIMITS)
            .err()
            .expect("320x512 must fail");
        assert!(err.contains("too small"), "{err}");

        let too_wide = make_solid_jpeg(4097, 512, false, 85);
        let err = prevalidate_cover_with_color(&too_wide, DEFAULT_COVER_IMAGE_LIMITS)
            .err()
            .expect("4097x512 must fail");
        assert!(err.contains("exceed the safe cover-image limit"), "{err}");

        let mut many_scans = make_solid_jpeg(512, 512, false, 85);
        assert_eq!(&many_scans[many_scans.len() - 2..], &[0xFF, 0xD9]);
        many_scans.truncate(many_scans.len() - 2);
        for _ in 0..101 {
            many_scans.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x02]);
        }
        many_scans.extend_from_slice(&[0xFF, 0xD9]);
        let err = prevalidate_cover_with_color(&many_scans, DEFAULT_COVER_IMAGE_LIMITS)
            .err()
            .expect(">100 scans must fail");
        assert!(err.contains("Progressive scan limit exceeded"), "{err}");

        let q100_slot0 = make_solid_jpeg(512, 512, true, 100);
        let err = prevalidate_cover_with_color(&q100_slot0, DEFAULT_COVER_IMAGE_LIMITS)
            .err()
            .expect("Q100 slot 0 must fail");
        assert!(err.contains("exceeds maximum (97)"), "{err}");

        // Move grayscale Q100 DQT from slot 0 to slot 1 and update SOF selector to slot 1.
        let mut q100_slot1 = q100_slot0;
        let mut pos = 2usize;
        while pos + 2 <= q100_slot1.len() {
            let m = next_jpeg_marker(&q100_slot1, pos, usize::MAX).expect("marker");
            if m.marker == JPEG_MARKER_SOS {
                break;
            }
            if marker_has_no_length(m.marker) || m.marker == JPEG_MARKER_STUFFED {
                pos = m.after_marker;
                continue;
            }
            let end = jpeg_segment_end_at(&q100_slot1, m.after_marker).expect("end");
            let pay = m.after_marker + 2;
            if m.marker == JPEG_MARKER_DQT && (q100_slot1[pay] & 0x0F) == 0 {
                q100_slot1[pay] = (q100_slot1[pay] & 0xF0) | 1;
            } else if is_sof_marker(m.marker) {
                q100_slot1[pay + 8] = 1;
            }
            pos = end;
        }
        let err = prevalidate_cover_with_color(&q100_slot1, DEFAULT_COVER_IMAGE_LIMITS)
            .err()
            .expect("Q100 slot 1 must fail");
        assert!(err.contains("exceeds maximum (97)"), "{err}");

        // 2. Reusable prevalidation + deferred transform across baseline & progressive:
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let test_with_file = |tag: &str, bytes: &[u8], want_prog: bool| {
            let path = std::env::temp_dir().join(format!(
                "jdvrif_preval_{tag}_{}_{}.jpg",
                std::process::id(),
                nonce
            ));
            std::fs::write(&path, bytes).expect("write test cover");
            let mut file = File::open(&path).expect("open test cover");
            let pre = prevalidate_default_cover(&mut file, bytes.len()).expect("prevalidate");
            let profile = pre.embedded_icc_profile().to_vec();
            let cover = prepare_prevalidated_default_cover(pre, want_prog).expect("transform");
            let _ = std::fs::remove_file(&path);
            (cover, profile)
        };

        // Grayscale cover -> mntrGRAY ICC preserved on both baseline and progressive.
        let gray_jpg = make_solid_jpeg(512, 512, true, 90);
        for want_prog in [false, true] {
            let (cover, profile) = test_with_file("gray", &gray_jpg, want_prog);
            assert_eq!(cover.info().progressive, want_prog);
            assert_eq!(cover.info().color_layout, "Grayscale");
            assert_eq!(
                &profile[12..20],
                &crate::constants::ICC_GRAY_PROFILE_SIG
            );
        }

        // Custom Tier-1 sRGB ICC (<= 716B) preserved on both baseline and progressive.
        let srgb_t1 = crate::icc_profile::make_default_srgb_icc_profile();
        let tagged_rgb = insert_after_soi(&make_solid_jpeg(512, 512, false, 90), &wrap_icc_app2(&srgb_t1));
        for want_prog in [false, true] {
            let (cover, profile) = test_with_file("t1", &tagged_rgb, want_prog);
            assert_eq!(cover.info().progressive, want_prog);
            assert_eq!(profile, srgb_t1);
        }

        // EXIF Orientation pixel verification across all non-identity orientations (2..8),
        // catching swapped 90/270 rotations as well as flips and transposes.
        unsafe extern "C" {
            fn tjDecompress2(
                handle: *mut c_void,
                jpeg_buf: *const u8,
                jpeg_size: libc::c_ulong,
                dst_buf: *mut u8,
                width: c_int,
                pitch: c_int,
                height: c_int,
                pixel_format: c_int,
                flags: c_int,
            ) -> c_int;
        }
        const RED: [u8; 3] = [235, 30, 30];
        const GREEN: [u8; 3] = [30, 220, 40];
        const BLUE: [u8; 3] = [30, 60, 235];
        const YELLOW: [u8; 3] = [235, 225, 30];
        let make_quadrant_jpeg = |width: usize, height: usize| -> Vec<u8> {
            let mut pixels = vec![0u8; width * height * 3];
            for y in 0..height {
                let top = y < height / 2;
                for x in 0..width {
                    let c = match (top, x < width / 2) {
                        (true, true) => RED,
                        (true, false) => GREEN,
                        (false, true) => BLUE,
                        (false, false) => YELLOW,
                    };
                    let off = (y * width + x) * 3;
                    pixels[off..off + 3].copy_from_slice(&c);
                }
            }
            // SAFETY: TurboJPEG compressor initialized, invoked on valid RGB buffer, and freed.
            unsafe {
                let handle = tjInitCompress();
                assert!(!handle.is_null(), "tjInitCompress failed");
                let mut jpeg_buf: *mut u8 = ptr::null_mut();
                let mut jpeg_size: libc::c_ulong = 0;
                let rc = tjCompress2(
                    handle,
                    pixels.as_ptr(),
                    width as c_int,
                    0,
                    height as c_int,
                    TJPF_RGB,
                    &mut jpeg_buf,
                    &mut jpeg_size,
                    TJSAMP_444,
                    95,
                    0,
                );
                let _ = tjDestroy(handle);
                assert_eq!(rc, 0, "tjCompress2 failed");
                let bytes = std::slice::from_raw_parts(jpeg_buf, jpeg_size as usize).to_vec();
                tjFree(jpeg_buf);
                bytes
            }
        };
        let decode_quadrants = |jpeg: &[u8], expected_w: usize, expected_h: usize| -> [[u8; 3]; 4] {
            let mut rgb = vec![0u8; expected_w * expected_h * 3];
            // SAFETY: TurboJPEG decompressor initialized, invoked on valid buffers, and freed.
            unsafe {
                let handle = tjInitDecompress();
                assert!(!handle.is_null(), "tjInitDecompress failed");
                let mut w = 0i32;
                let mut h = 0i32;
                let mut subsamp = 0i32;
                let mut cs = 0i32;
                let hrc = tjDecompressHeader3(
                    handle,
                    jpeg.as_ptr(),
                    jpeg.len() as libc::c_ulong,
                    &mut w,
                    &mut h,
                    &mut subsamp,
                    &mut cs,
                );
                assert_eq!(hrc, 0, "tjDecompressHeader3 failed");
                assert_eq!((w as usize, h as usize), (expected_w, expected_h));
                let drc = tjDecompress2(
                    handle,
                    jpeg.as_ptr(),
                    jpeg.len() as libc::c_ulong,
                    rgb.as_mut_ptr(),
                    w,
                    0,
                    h,
                    TJPF_RGB,
                    0,
                );
                let _ = tjDestroy(handle);
                assert_eq!(drc, 0, "tjDecompress2 failed");
            }
            let at = |x: usize, y: usize| -> [u8; 3] {
                let off = (y * expected_w + x) * 3;
                [rgb[off], rgb[off + 1], rgb[off + 2]]
            };
            let (xl, xr) = (expected_w / 4, (3 * expected_w) / 4);
            let (yt, yb) = (expected_h / 4, (3 * expected_h) / 4);
            [at(xl, yt), at(xr, yt), at(xl, yb), at(xr, yb)]
        };
        let near_color = |a: [u8; 3], b: [u8; 3]| -> bool {
            (i32::from(a[0]) - i32::from(b[0])).abs() <= 20
                && (i32::from(a[1]) - i32::from(b[1])).abs() <= 20
                && (i32::from(a[2]) - i32::from(b[2])).abs() <= 20
        };
        let quads_src = make_quadrant_jpeg(640, 480);
        let cases: [(u8, u32, u32, [[u8; 3]; 4]); 7] = [
            (2, 640, 480, [GREEN, RED, YELLOW, BLUE]),   // HFLIP
            (3, 640, 480, [YELLOW, BLUE, GREEN, RED]),   // ROT180
            (4, 640, 480, [BLUE, YELLOW, RED, GREEN]),   // VFLIP
            (5, 480, 640, [RED, BLUE, GREEN, YELLOW]),   // TRANSPOSE
            (6, 480, 640, [BLUE, RED, YELLOW, GREEN]),   // ROT90 (CW)
            (7, 480, 640, [YELLOW, GREEN, BLUE, RED]),   // TRANSVERSE
            (8, 480, 640, [GREEN, YELLOW, RED, BLUE]),   // ROT270 (CCW)
        ];
        for (tag, exp_w, exp_h, exp_quads) in cases {
            let oriented = with_exif_orientation(&quads_src, tag);
            for want_prog in [false, true] {
                let (cover, _) = test_with_file("rot", &oriented, want_prog);
                assert_eq!(cover.info().progressive, want_prog);
                assert!(cover.info().orientation_applied);
                assert_eq!((cover.info().width, cover.info().height), (exp_w, exp_h));
                let got = decode_quadrants(cover.full_view(), exp_w as usize, exp_h as usize);
                for (q, (&actual, &expected)) in got.iter().zip(exp_quads.iter()).enumerate() {
                    assert!(
                        near_color(actual, expected),
                        "orientation {tag} prog={want_prog} quadrant {q}: got {actual:?}, expected {expected:?}"
                    );
                }
            }
            let carrier = carrier_cover_source(oriented, DEFAULT_COVER_IMAGE_LIMITS)
                .expect("carrier orientation transform");
            assert!(carrier.orientation_applied());
            let got = decode_quadrants(carrier.bytes(), exp_w as usize, exp_h as usize);
            for (q, (&actual, &expected)) in got.iter().zip(exp_quads.iter()).enumerate() {
                assert!(
                    near_color(actual, expected),
                    "carrier orientation {tag} quadrant {q}: got {actual:?}, expected {expected:?}"
                );
            }
        }

        // Non-standard chroma subsampling (4x2, 1x4, 3x1, mixed) reports unsupported
        // subsampling rather than "Failed to parse JPEG header".
        let with_sampling_factors = |base: &[u8], factors: [u8; 3]| -> Vec<u8> {
            let mut jpg = base.to_vec();
            let mut pos = 2usize;
            while pos + 2 <= jpg.len() {
                let m = next_jpeg_marker(&jpg, pos, usize::MAX).expect("marker");
                if m.marker == JPEG_MARKER_SOS {
                    break;
                }
                if marker_has_no_length(m.marker) || m.marker == JPEG_MARKER_STUFFED {
                    pos = m.after_marker;
                    continue;
                }
                let end = jpeg_segment_end_at(&jpg, m.after_marker).expect("end");
                let pay = m.after_marker + 2;
                if is_sof_marker(m.marker) {
                    for (c, &hv) in factors.iter().enumerate() {
                        jpg[pay + 6 + 3 * c + 1] = hv;
                    }
                    break;
                }
                pos = end;
            }
            jpg
        };
        let base_rgb = make_solid_jpeg(512, 512, false, 90);
        for (name, factors) in [
            ("4x2", [0x42, 0x11, 0x11]),
            ("1x4", [0x14, 0x11, 0x11]),
            ("3x1", [0x31, 0x11, 0x11]),
            ("mixed", [0x22, 0x21, 0x12]),
        ] {
            let jpg = with_sampling_factors(&base_rgb, factors);
            let err = validate_cover_input(&jpg, DEFAULT_COVER_IMAGE_LIMITS)
                .err()
                .unwrap_or_else(|| panic!("{name} subsampling must be rejected"));
            assert_eq!(
                err, "Image Error: Unsupported JPEG chroma subsampling.",
                "{name}: {err}"
            );
        }
    }
}
