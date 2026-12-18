fn format_grouped_usize(value: usize) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len().saturating_sub(1) / 3);
    for (i, ch) in digits.bytes().enumerate() {
        if i != 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch as char);
    }
    out
}

pub(crate) fn info_text() -> Result<String, String> {
    let bluesky_capacity = crate::extract::max_bluesky_embedded_cipher_capacity()?;
    let bluesky_limit = format_grouped_usize(bluesky_capacity);
    let bluesky_kib = bluesky_capacity / 1024;
    Ok(format!(
        r#"

JPG Data Vehicle (jdvrif v10.0)
Created by Nicholas Cleasby (@CleasbyCode) 10/04/2023

jdvrif is a metadata "steganography-like" command-line tool used for concealing and extracting
any file type within and from a JPG image.

──────────────────────────
Build & run (Linux only)
──────────────────────────

  Note: Linux only. Rust toolchain required (install via https://rustup.rs).

  $ sudo apt install g++ curl pkg-config libsodium-dev libturbojpeg0-dev libjpeg-dev
  $ curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
  $ cargo build --release --locked

  $ sudo cp target/release/jdvrif-rs /usr/local/bin
  $ jdvrif-rs

──────────────────────────
Usage
──────────────────────────

  jdvrif-rs conceal [-b|-r|-x] <cover_image> <secret_file>
  jdvrif-rs recover <cover_image>
  jdvrif-rs capsize [-r|-x] <cover_image>
  jdvrif-rs --info

──────────────────────────
Platform compatibility & size limits
──────────────────────────

Share your "file-embedded" JPG image on the following compatible sites.

Platforms where size limit is measured by the combined embedded output size
(optimised cover image + ICC framing + encrypted stored payload):

	• Flickr    (200 MiB)
	• ImgPile   (100 MiB)
	• ImgBB     (32 MiB)
	• PostImage (32 MiB)
	• Pixelfed  (15 MiB)

Limit governed primarily by the embedded ICC segment budget (including ICC header & encryption framing):

	• Mastodon  (~6 MiB across up to 100 ICC segments; 16 MiB total cap)
	• Tumblr    (~64 KiB first ICC segment)
	• X-Twitter (~10 KiB first ICC segment; 5 MiB total cap)

For example, on Mastodon, even if your optimised cover image is 1 MiB, you can still embed a payload
up to the ~6 MiB Mastodon segment limit.

Other:

Bluesky - (use -b option). The finished "file-embedded" JPG must not exceed 2,000,000 bytes,
so the optimised cover image, segment headers, XMP Base64 overhead and encrypted payload share one budget:

	• Finished embedded JPG:      2,000,000 bytes combined
	• Encrypted payload alone:    {bluesky_limit} bytes (~{bluesky_kib} KiB)

A cover image already at 2,000,000 bytes leaves no room for a payload, so keep the cover
smaller than 2,000,000 bytes by the size of the compressed data file plus segment/Base64 overhead.

Reddit - (use -r option). Cover and payload input files must each be no larger than 20 MiB.
The cover is transcoded to baseline Q75/4:2:0. Theoretical C3 coefficient capacity comes from its
luminance DCT blocks, while usable capacity also depends on the cover's baseline Q75/4:2:0 pixel-
recompression tolerance (probed by capsize -r and verified during conceal -r).

X-Twitter adaptive carrier - (use -x option). Cover and payload input files must each be no
larger than 5 MiB and the cover must not exceed 4096x4096 pixels. The cover is prepared as
progressive 4:2:0 using its source-derived JPEG quality (capped at Q97; existing 4:2:0 covers
at Q97 or below stay in the DCT domain, others are transcoded), then embeds an encrypted payload
using J-UNIWARD/STC. Without -x, the existing X-Twitter-compatible ICC path and its ~10 KiB
first-segment limit remain in use.

The -r and -x carriers encrypt your data and key its location to your recovery KEY, but embedding
still alters the image's DCT statistics, so dedicated steganalysis may reveal that an image carries
hidden data.
Images made before jdvrif v10 need the legacy jdvrif release to recover.

In -r and -x modes, jdvrif compresses the data file and stores whichever of the compressed or
original form is smaller. You may want to compress the data yourself first (zip, rar, 7z, etc.)
so that you know its exact stored size.

Platforms with small size limits, like X-Twitter (~10 KiB), are best suited for data that
compress especially well, such as text files.

──────────────────────────
Modes
──────────────────────────

conceal - *Compresses when appropriate, encrypts and embeds your secret data file within a JPG cover image.
recover - Decrypts, uncompresses when required and extracts the concealed data file from an embedded image
          (recovery KEY required; accepts .jpg, .jpeg, .jfif, .png or no extension).
capsize - Test-prepares a cover image and reports its C3 or J-UNIWARD/STC capacity.
          This information applies only to conceal -r (Reddit) and conceal -x (X-Twitter);
          no image is saved. Omitting the capsize option retains -x as the default.

(*Compression: jdvrif keeps the compressed form only when it is smaller than the original.
 In the default mode, data files from 2 MiB up skip compression when staggered samples do
 not compress; above 10 MiB, compressed-stream headers (e.g. JPEG, PNG, gzip, xz, Zstandard)
 skip directly, while container headers (e.g. ZIP, 7-Zip, RAR, MP4) are verified by sampling.
 Skipping is disabled when raw storage would exceed the 2 GiB output cap.
 The -b (Bluesky) mode always compresses
 and stores the compressed form.)

──────────────────────────
Platform options for conceal mode
──────────────────────────

-b (Bluesky) : Creates compatible "file-embedded" JPG images for posting on Bluesky.

$ jdvrif-rs conceal -b my_image.jpg hidden.doc

These images are only compatible for posting on Bluesky.

You must use the Python script "bsky/create_bsky_post.py" (in the repo's src folder; requires Python 3.11+) to post to Bluesky.
Posting via the Bluesky website or mobile app will NOT work.

You also need to create an app password for your Bluesky account: https://bsky.app/settings/app-passwords

Set your credentials as environment variables. This keeps the app password out of the command line,
where it would be visible to other local users via tools such as ps:

  $ export ATP_AUTH_HANDLE='you.bsky.social'
  $ read -rsp 'Bluesky app password: ' ATP_AUTH_PASSWORD && export ATP_AUTH_PASSWORD
  $ printf '\n'

Here are some basic usage examples for the create_bsky_post.py Python script:

Standard image post to your profile/account.

$ python3 bsky/create_bsky_post.py \
    --image your_image.jpg \
    --alt-text "alt-text here [optional]" \
    "standard post text here [optional]"

If you want to post multiple images (Max. 4):

$ python3 bsky/create_bsky_post.py \
    --image img1.jpg \
    --alt-text "alt text for image 1" \
    --image img2.jpg \
    --alt-text "alt text for image 2" \
    "standard post text..."

If you want to post an image as a reply to another thread:

$ python3 bsky/create_bsky_post.py \
    --image your_image.jpg \
    --alt-text "alt_here" \
    --reply-to https://bsky.app/profile/someone.bsky.social/post/8m2tgw6cgi23i \
    "standard post text..."

After posting, remove the app password from the current shell with:

  $ unset ATP_AUTH_PASSWORD

Bluesky size limits: the finished embedded JPG must total no more than 2,000,000
bytes, and the encrypted payload alone must not exceed {bluesky_limit} bytes (~{bluesky_kib} KiB).

-r (Reddit) : Creates a baseline Q75/4:2:0 JPG with an encrypted C3 DCT payload for Reddit.

$ jdvrif-rs conceal -r my_image.jpg hidden.doc

These images are compatible for posting on Reddit. "capsize -r" reports both the theoretical C3
coefficient limit and the cover's tested local baseline Q75/4:2:0 recompression tolerance.

The finished image also posts to Mastodon when it is no larger than 16 MiB and has no
more than 8.3 megapixels (3840x2160). The compatibility report says which applies.

Use "jdvrif-rs capsize -r my_image.jpg" to inspect a Reddit cover before choosing a payload.

-x (X-Twitter) : Creates a progressive 4:2:0 JPG using source-derived JPEG quality
(capped at Q97), with an encrypted adaptive J-UNIWARD/STC payload for X-Twitter.

$ jdvrif-rs conceal -x my_image.jpg hidden.doc

These images are only compatible for posting on X-Twitter. Cover and payload inputs must
each be no larger than 5 MiB, and cover dimensions must not exceed 4096x4096 pixels.

Use "jdvrif-rs capsize -x my_image.jpg" to inspect an X-Twitter cover before choosing a payload.
Its theoretical limit is total encrypted-envelope capacity, not a raw secret-file limit.
Compression, encryption/recovery metadata and filename storage consume part of that capacity.
Do not target the exact theoretical limit; when capacity permits, leave at least 1 KiB of margin.

To correctly download images from X-Twitter, click image within the post to fully expand it before saving.

"#
    ))
}

pub(crate) const NO_ZLIB_COMPRESSION_ID: u8 = 0x58;
pub(crate) const NO_ZLIB_COMPRESSION_ID_INDEX: usize = 0x80;

pub(crate) const MAX_FILE_SIZE: u64 = 3 * 1024 * 1024 * 1024;
pub(crate) const MINIMUM_IMAGE_SIZE: u64 = 134;
pub(crate) const MAX_IMAGE_SIZE: u64 = 8 * 1024 * 1024;
pub(crate) const REDDIT_UPLOAD_SIZE_LIMIT: usize = 20 * 1024 * 1024;
pub(crate) const TWITTER_UPLOAD_SIZE_LIMIT: usize = 5 * 1024 * 1024;

pub(crate) const WRITE_COMPLETE_ERROR: &str = "Write Error: Failed to write complete output file.";
pub(crate) const CORRUPT_FILE_ERROR: &str = "File Extraction Error: Embedded data file is corrupt!";

pub(crate) const JDVRIF_SIG: [u8; 7] = [0xB4, 0x6A, 0x3E, 0xEA, 0x5E, 0x9D, 0xF9];
pub(crate) const ICC_PROFILE_SIG: [u8; 7] = [0x6D, 0x6E, 0x74, 0x72, 0x52, 0x47, 0x42];
pub(crate) const ICC_GRAY_PROFILE_SIG: [u8; 8] = *b"mntrGRAY";
pub(crate) const MAX_DEFAULT_EMBEDDABLE_ICC_BYTES: usize =
    SEGMENTS_TOTAL_VAL_INDEX - (SOI_SIG_LENGTH + SEGMENT_SIG_LENGTH + SEGMENT_HEADER_LENGTH);

// Layout of the 56-byte KDF metadata region:
//   0..3   magic ("KDF5")
//   4      KDF algorithm id
//   5      sentinel
//   6..7   random filler
//   8..23  Argon2id salt
//   24..47 secretstream header
//   48..51 Argon2id opslimit, big-endian
//   52..55 Argon2id memlimit, big-endian
pub(crate) const KDF_METADATA_MAGIC_V5: [u8; 4] = *b"KDF5";
pub(crate) const KDF_METADATA_REGION_BYTES: usize = 56;
pub(crate) const KDF_MAGIC_OFFSET: usize = 0;
pub(crate) const KDF_ALG_OFFSET: usize = 4;
pub(crate) const KDF_SENTINEL_OFFSET: usize = 5;
pub(crate) const KDF_SALT_OFFSET: usize = 8;
pub(crate) const KDF_NONCE_OFFSET: usize = 24;
pub(crate) const KDF_OPSLIMIT_OFFSET: usize = 48;
pub(crate) const KDF_MEMLIMIT_OFFSET: usize = 52;
pub(crate) const KDF_COST_FIELD_BYTES: usize = 4;
pub(crate) const KDF_ALG_ARGON2ID13: u8 = 1;
pub(crate) const KDF_SENTINEL: u8 = 0xA5;

/// Accepted range when reading Argon2id costs back out of an image. The floors
/// are libsodium's own minimums; the ceilings bound the work a hostile image
/// can demand, since Argon2id allocates memlimit bytes and runs opslimit passes
/// over them before the KEY is known to be wrong.
pub(crate) const KDF_OPSLIMIT_MAX_ACCEPTED: u64 = 16;
pub(crate) const KDF_MEMLIMIT_MAX_ACCEPTED: u64 = 512 * 1024 * 1024;

pub(crate) const STREAM_FRAME_LEN_BYTES: usize = 4;
pub(crate) const STREAM_MODE_ZLIB: u8 = 1;
pub(crate) const STREAM_MODE_RAW: u8 = 2;

pub(crate) const fn stream_mode_byte(is_compressed_payload: bool) -> u8 {
    if is_compressed_payload {
        STREAM_MODE_ZLIB
    } else {
        STREAM_MODE_RAW
    }
}
pub(crate) const STREAM_INFLATE_MAX_OUTPUT: usize = MAX_FILE_SIZE as usize;
pub(crate) const DATA_FILENAME_MAX_LENGTH: usize = 20;
pub(crate) const LARGE_FILE_SIZE: usize = 300 * 1024 * 1024;
pub(crate) const SAMPLE_BYPASS_MIN_SIZE: usize = 2 * 1024 * 1024;
pub(crate) const FORMAT_BYPASS_MIN_SIZE: usize = 10 * 1024 * 1024;
pub(crate) const MAX_SIZE_CONCEAL: usize = 2 * 1024 * 1024 * 1024;
pub(crate) const SEGMENT_DATA_SIZE: usize = 65519;
pub(crate) const SEGMENT_HEADER_LENGTH: usize = 16;
pub(crate) const SOI_SIG_LENGTH: usize = 2;
pub(crate) const SEGMENT_SIG_LENGTH: usize = 2;
pub(crate) const PROFILE_DATA_SIZE: usize = 851;
pub(crate) const PROFILE_SIZE_DIFF: usize = 16;
pub(crate) const SEGMENT_HEADER_SIZE_INDEX: usize = 0x04;
pub(crate) const PROFILE_SIZE_INDEX: usize = 0x16;
pub(crate) const SEGMENTS_TOTAL_VAL_INDEX: usize = 0x2E0;
pub(crate) const DEFLATED_DATA_FILE_SIZE_INDEX: usize = 0x2E2;
pub(crate) const DEFAULT_DECRYPT_KDF_METADATA_INDEX: usize = 0x2FB;
pub(crate) const DEFAULT_KDF_METADATA_INDEX: usize = 0x313;
pub(crate) const DEFAULT_METADATA_PREFIX_BYTES: usize = 0x353;
pub(crate) const BASE_OFFSET_DEFAULT: usize = 24;
pub(crate) const DEFAULT_ICC_SIG_INDEX_ABS: usize = BASE_OFFSET_DEFAULT + 8;
pub(crate) const DEFAULT_JDVRIF_SIG_INDEX_ABS: usize = BASE_OFFSET_DEFAULT + 0x333;
pub(crate) const STREAM_CHUNK_SIZE: usize = 1024 * 1024;
pub(crate) const MAX_DATA_SIZE_BLUESKY: usize = 2 * 1024 * 1024;

pub(crate) const BLUESKY_EXIF_TEMPLATE_BYTES: usize = 511;
pub(crate) const BLUESKY_EXIF_SEGMENT_DATA_INSERT_INDEX: usize = 0x1D1;
pub(crate) const BLUESKY_COMPRESSED_FILE_SIZE_INDEX: usize = 0x1CD;
pub(crate) const BLUESKY_EXIF_SEGMENT_SIZE_INDEX: usize = 0x04;
pub(crate) const BLUESKY_TIFF_HEADER_OFFSET: usize = 0x0C;
pub(crate) const BLUESKY_XRESOLUTION_OFFSET_INDEX: usize = 0x2A;
pub(crate) const BLUESKY_XRESOLUTION_TIFF_OFFSET: usize = 0x62;
pub(crate) const BLUESKY_YRESOLUTION_OFFSET_INDEX: usize = 0x36;
pub(crate) const BLUESKY_YRESOLUTION_TIFF_OFFSET: usize = 0x6A;
pub(crate) const BLUESKY_ARTIST_FIELD_SIZE_INDEX: usize = 0x4A;
pub(crate) const BLUESKY_ARTIST_FIELD_SIZE_DIFF: usize = 188;
pub(crate) const BLUESKY_EXIF_IFD_OFFSET_INDEX: usize = 0x66;
pub(crate) const BLUESKY_EXIF_IFD_TIFF_OFFSET: usize = 0x72;
pub(crate) const BLUESKY_EXIF_COMPONENTS_CONFIG_INDEX: usize = 0x94;
pub(crate) const BLUESKY_EXIF_IMAGE_WIDTH_INDEX: usize = 0xAC;
pub(crate) const BLUESKY_EXIF_IMAGE_HEIGHT_INDEX: usize = 0xB8;
pub(crate) const BLUESKY_EXIF_TRAILING_ARTIST_BYTES: usize = 46;
pub(crate) const BLUESKY_KDF_METADATA_INDEX: usize = 0x18D;

pub(crate) const DEFAULT_ICC_TEMPLATE: &[u8] = include_bytes!("templates/default_icc_template.bin");
pub(crate) const BLUESKY_EXIF_TEMPLATE: &[u8] =
    include_bytes!("templates/bluesky_exif_template.bin");
pub(crate) const PHOTOSHOP_SEGMENT_TEMPLATE: &[u8] =
    include_bytes!("templates/photoshop_segment_template.bin");
pub(crate) const XMP_SEGMENT_TEMPLATE: &[u8] = include_bytes!("templates/xmp_segment_template.bin");

// Where the Bluesky EXIF template (written at file offset 0) carries the jdvrif
// signature; recovery identifies a Bluesky image by it. Checked against the
// embedded template at compile time.
pub(crate) const BLUESKY_JDVRIF_SIG_INDEX_ABS: usize = 453;
const _: () = {
    assert!(
        BLUESKY_JDVRIF_SIG_INDEX_ABS + JDVRIF_SIG.len() <= BLUESKY_EXIF_SEGMENT_DATA_INSERT_INDEX
    );
    assert!(
        BLUESKY_EXIF_SEGMENT_DATA_INSERT_INDEX + BLUESKY_EXIF_TRAILING_ARTIST_BYTES
            == BLUESKY_EXIF_TEMPLATE_BYTES
    );
    assert!(BLUESKY_EXIF_TEMPLATE.len() == BLUESKY_EXIF_TEMPLATE_BYTES);
    assert!(BLUESKY_EXIF_TEMPLATE[BLUESKY_EXIF_TEMPLATE_BYTES - 1] == 0);
    let mut i = 0;
    while i < JDVRIF_SIG.len() {
        assert!(BLUESKY_EXIF_TEMPLATE[BLUESKY_JDVRIF_SIG_INDEX_ABS + i] == JDVRIF_SIG[i]);
        i += 1;
    }
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn info_text_reports_calculated_bluesky_capacity() {
        let cap = crate::extract::max_bluesky_embedded_cipher_capacity().unwrap();
        assert_eq!(cap, 175_245);
        let text = info_text().unwrap();
        let expected = format!("{} bytes (~{} KiB)", format_grouped_usize(cap), cap / 1024);
        assert_eq!(expected, "175,245 bytes (~171 KiB)");
        assert_eq!(text.matches(&expected).count(), 2);
        assert!(!text.contains("175,104"));
    }
}
