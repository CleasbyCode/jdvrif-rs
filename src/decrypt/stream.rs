use crate::cipher_source::CipherSource;
use crate::common::checked_file_size;
use crate::common::StagingFile;
use crate::constants::{
    stream_mode_byte, CORRUPT_FILE_ERROR, STREAM_CHUNK_SIZE, STREAM_FRAME_LEN_BYTES,
    WRITE_COMPLETE_ERROR,
};
use crate::crypto::secretstream;
use crate::decrypt::sliced_inflate::{sliced_inflate_workers, SlicedInflateError, SlicedInflater};
use crate::output_file::{OutputFile, OutputFileWriter};
use crate::resource_limits::{
    recovered_byte_limit, recovered_byte_limit_error, RecoveredByteLimit,
};
use crate::signal::check_cancellation;
use flate2::{Decompress, FlushDecompress, Status};
use std::cmp;
use std::io::Write;
use zeroize::Zeroizing;

struct FilenamePrefixExtractor {
    has_length: bool,
    expected_len: usize,
    filename: Zeroizing<Vec<u8>>,
}

impl FilenamePrefixExtractor {
    fn new() -> Self {
        Self {
            has_length: false,
            expected_len: 0,
            filename: Zeroizing::new(Vec::new()),
        }
    }

    fn consume<E, F>(&mut self, chunk: &[u8], mut payload_consume: F) -> Result<(), E>
    where
        E: From<String>,
        F: FnMut(&[u8]) -> Result<(), E>,
    {
        let mut pos = 0usize;

        if !self.has_length {
            if chunk.is_empty() {
                return Ok(());
            }
            self.expected_len = chunk[pos] as usize;
            pos += 1;
            self.has_length = true;

            if self.expected_len == 0 {
                return Err(CORRUPT_FILE_ERROR.to_string().into());
            }
            self.filename.reserve(self.expected_len);
        }

        if self.filename.len() < self.expected_len {
            let need = self.expected_len - self.filename.len();
            let take = cmp::min(need, chunk.len().saturating_sub(pos));
            if take > 0 {
                self.filename.extend_from_slice(&chunk[pos..pos + take]);
                pos += take;
            }
        }

        if pos < chunk.len() {
            payload_consume(&chunk[pos..])?;
        }

        Ok(())
    }

    fn is_complete(&self) -> bool {
        self.has_length && self.filename.len() == self.expected_len
    }

    fn into_filename(self) -> Result<Zeroizing<Vec<u8>>, String> {
        if !self.is_complete() {
            return Err(CORRUPT_FILE_ERROR.to_string());
        }
        // Keep the raw filename bytes; character-level safety is enforced later by
        // validate_recovery_filename (has_safe_embedded_filename), and non-UTF-8 names must
        // round-trip byte-for-byte to match the C++ tool.
        Ok(self.filename)
    }
}

fn decrypt_secretstream_chunks<E, F>(
    input: &mut dyn CipherSource,
    key: &secretstream::Key,
    header: &secretstream::Header,
    associated_data: Option<&[u8]>,
    mut consume: F,
) -> Result<bool, E>
where
    E: From<String>,
    F: FnMut(&[u8]) -> Result<(), E>,
{
    const MAX_SECRETSTREAM_FRAME_BYTES: usize = STREAM_CHUNK_SIZE + secretstream::ABYTES;

    let mut stream = match secretstream::Stream::init_pull(header, key) {
        Ok(s) => s,
        Err(_) => return Ok(false),
    };

    let mut left = input.remaining();
    let mut has_final_tag = false;
    let cipher_cap = cmp::min(
        MAX_SECRETSTREAM_FRAME_BYTES,
        cmp::max(left.saturating_sub(STREAM_FRAME_LEN_BYTES), secretstream::ABYTES),
    );
    let mut cipher_chunk = Zeroizing::new(vec![0u8; cipher_cap]);

    while left > 0 {
        check_cancellation()?;
        if left < STREAM_FRAME_LEN_BYTES {
            return Ok(false);
        }

        let mut len_buf = [0u8; STREAM_FRAME_LEN_BYTES];
        if !input.try_read(&mut len_buf)? {
            return Ok(false);
        }
        left -= STREAM_FRAME_LEN_BYTES;

        let frame_len = u32::from_be_bytes(len_buf) as usize;
        if frame_len < secretstream::ABYTES
            || frame_len > left
            || frame_len > MAX_SECRETSTREAM_FRAME_BYTES
        {
            return Ok(false);
        }

        if !input.try_read(&mut cipher_chunk[..frame_len])? {
            return Ok(false);
        }
        left -= frame_len;

        let (plain_chunk, tag) = match stream.pull(&cipher_chunk[..frame_len], associated_data) {
            Ok(v) => v,
            Err(_) => return Ok(false),
        };
        let plain_chunk = Zeroizing::new(plain_chunk);

        if !plain_chunk.is_empty() {
            consume(&plain_chunk[..])?;
        }
        check_cancellation()?;

        if tag == secretstream::Tag::Final {
            has_final_tag = true;
            break;
        }
    }

    if !has_final_tag {
        return Ok(false);
    }

    // The final frame must end the ciphertext exactly.
    Ok(input.remaining() == 0)
}

// OutputFile buffer for recovered plaintext. Full decrypt frames and inflate
// chunks are larger and bypass it; only short tails pass through, and
// OutputFile zeroes the buffer when it is dropped.
const PLAINTEXT_OUTPUT_BUFFER_SIZE: usize = 64 * 1024;

pub(super) struct StageDecryptOutput {
    pub(super) decrypted_filename: Zeroizing<Vec<u8>>,
    pub(super) output_size: usize,
    pub(super) stored_size: usize,
}

/// Incremental zlib inflater which requires an authenticated stream to contain
/// exactly one complete RFC 1950 stream.  `flate2::write::ZlibDecoder::finish`
/// can return successfully for a truncated checksum, so recovery must inspect
/// the low-level `StreamEnd` status and reject both truncation and trailing data.
struct StreamingInflater<W> {
    decompressor: Decompress,
    output: W,
    output_buf: Zeroizing<Vec<u8>>,
    output_size: usize,
    limit: RecoveredByteLimit,
    stream_ended: bool,
}

const STREAM_INFLATE_OUT_CHUNK_SIZE: usize = 256 * 1024;

impl<W: Write> StreamingInflater<W> {
    #[cfg(test)]
    fn new(output: W, max_output: usize) -> Self {
        Self::with_limit(
            output,
            RecoveredByteLimit {
                bytes: max_output,
                local: false,
            },
        )
    }

    fn with_limit(output: W, limit: RecoveredByteLimit) -> Self {
        Self {
            decompressor: Decompress::new(true),
            output,
            output_buf: Zeroizing::new(vec![0u8; STREAM_INFLATE_OUT_CHUNK_SIZE]),
            output_size: 0,
            limit,
            stream_ended: false,
        }
    }

    fn consume(&mut self, mut input: &[u8]) -> Result<(), String> {
        if input.is_empty() {
            return Ok(());
        }
        if self.stream_ended {
            return Err("zlib inflate error: trailing compressed data".to_string());
        }

        loop {
            check_cancellation()?;
            let before_in = self.decompressor.total_in();
            let before_out = self.decompressor.total_out();
            let status = self
                .decompressor
                .decompress(input, &mut self.output_buf, FlushDecompress::None)
                .map_err(|_| "zlib inflate error: inflate failed".to_string())?;

            let consumed = usize::try_from(self.decompressor.total_in() - before_in)
                .map_err(|_| "zlib inflate error: input size overflow".to_string())?;
            let produced = usize::try_from(self.decompressor.total_out() - before_out)
                .map_err(|_| "zlib inflate error: output size overflow".to_string())?;

            // The running total is checked before each write, so output past
            // the ceiling never reaches the staging file.
            if produced > self.limit.bytes || self.output_size > self.limit.bytes - produced {
                if self.limit.local {
                    return Err(recovered_byte_limit_error(self.limit));
                }
                return Err("zlib inflate error: output exceeds safe size limit".to_string());
            }
            if produced > 0 {
                self.output
                    .write_all(&self.output_buf[..produced])
                    .map_err(|_| WRITE_COMPLETE_ERROR.to_string())?;
                self.output_size += produced;
            }

            input = &input[consumed..];
            if status == Status::StreamEnd {
                self.stream_ended = true;
                if !input.is_empty() {
                    return Err("zlib inflate error: trailing compressed data".to_string());
                }
                return Ok(());
            }

            if consumed == 0 && produced == 0 {
                if input.is_empty() {
                    return Ok(());
                }
                return Err("zlib inflate error: inflate made no progress".to_string());
            }

            // A full output buffer can mean more output is pending even after all
            // caller input was consumed. Drain that pending output with an empty
            // input slice; otherwise wait for the next authenticated frame.
            if input.is_empty() && produced < self.output_buf.len() {
                return Ok(());
            }
        }
    }

    fn finish(self) -> Result<(W, usize), String> {
        if !self.stream_ended {
            return Err("zlib inflate error: compressed stream is truncated".to_string());
        }
        // The writer is returned unflushed on purpose: the caller owns closing
        // it, and only a checked close can surface a deferred write error.
        Ok((self.output, self.output_size))
    }
}

/// Decrypts the whole stream, splitting the filename prefix off the plaintext
/// and passing the rest to `consume_payload`. None when authentication fails or
/// the stream ends inside the filename.
fn decrypt_splitting_filename<E: From<String>>(
    cipher: &mut dyn CipherSource,
    key: &secretstream::Key,
    header: &secretstream::Header,
    is_data_compressed: bool,
    mut consume_payload: impl FnMut(&[u8]) -> Result<(), E>,
) -> Result<Option<Zeroizing<Vec<u8>>>, E> {
    let mut prefix_extractor = FilenamePrefixExtractor::new();
    let mode_data = [stream_mode_byte(is_data_compressed)];
    let authenticated =
        decrypt_secretstream_chunks(cipher, key, header, Some(mode_data.as_slice()), |chunk| {
            prefix_extractor.consume(chunk, &mut consume_payload)
        })?;
    if !authenticated || !prefix_extractor.is_complete() {
        return Ok(None);
    }
    Ok(Some(prefix_extractor.into_filename()?))
}

/// An inflated payload whose output is still to be closed.
struct Inflated {
    filename: Zeroizing<Vec<u8>>,
    output: OutputFile,
    output_size: usize,
    stored_size: usize,
}

/// Choose once, after authentication and filename removal. A failed slice
/// probe drops its writer before the serial retry truncates the stage.
fn inflate_payload(
    cipher: &mut dyn CipherSource,
    stream_stage: &StagingFile,
    key: &secretstream::Key,
    header: &secretstream::Header,
    limit: RecoveredByteLimit,
    allow_slices: bool,
) -> Result<Option<Inflated>, SlicedInflateError> {
    let stream_size = cipher.remaining();
    let mut serial = None;
    let mut sliced = None;
    let mut stored_size = 0usize;
    let Some(filename) = decrypt_splitting_filename(cipher, key, header, true, |payload| {
        if serial.is_none() && sliced.is_none() {
            let workers = if allow_slices { sliced_inflate_workers(stream_size, payload) } else { 0 };
            if workers > 0 {
                sliced = Some(SlicedInflater::new(stream_stage, limit, workers)?);
            } else {
                let file = OutputFile::open_staging(stream_stage, PLAINTEXT_OUTPUT_BUFFER_SIZE)?;
                serial = Some(StreamingInflater::with_limit(OutputFileWriter::new(file), limit));
            }
        }
        stored_size = stored_size.saturating_add(payload.len());
        if let Some(inflater) = &mut sliced {
            inflater.consume(payload)
        } else {
            serial.as_mut().expect("serial inflater selected").consume(payload).map_err(Into::into)
        }
    })?
    else {
        return Ok(None);
    };
    let (output, output_size) = if let Some(inflater) = sliced {
        inflater.finish()?
    } else {
        let (writer, size) = serial
            .ok_or_else(|| "zlib inflate error: truncated or corrupt input".to_string())?
            .finish()?;
        (writer.into_inner(), size)
    };
    Ok(Some(Inflated { filename, output, output_size, stored_size }))
}

pub(super) fn decrypt_ciphertext_to_stage_file(
    cipher: &mut dyn CipherSource,
    stream_stage: &StagingFile,
    key: &secretstream::Key,
    header: &secretstream::Header,
    is_data_compressed: bool,
) -> Result<Option<StageDecryptOutput>, String> {
    // One ceiling for raw and compressed payloads alike: the format's 3 GiB,
    // or JDVRIF_MAX_RECOVERED_BYTES when that is lower.
    let limit = recovered_byte_limit()?;

    if is_data_compressed {
        // A large payload was most likely deflated in independent slices,
        // which inflate in parallel. When it turns out not to be (an image
        // from another version, or a damaged stream), start over with the
        // serial inflater: it reads any zlib stream, and its verdict stands.
        let result = match inflate_payload(cipher, stream_stage, key, header, limit, true) {
            Err(SlicedInflateError::NotSliced) => {
                cipher.rewind();
                inflate_payload(cipher, stream_stage, key, header, limit, false)
            }
            result => result,
        };
        let inflated = result.map_err(|error| match error {
            SlicedInflateError::Failed(message) => message,
            SlicedInflateError::NotSliced => "Internal Error: Unexpected serial inflate retry.".to_string(),
        })?;
        let Some(Inflated {
            filename,
            output,
            output_size,
            stored_size,
        }) = inflated
        else {
            return Ok(None);
        };

        // Durable, checked close before the size cross-check and before the file
        // is committed under its recovered name and reported as extracted.
        output.close(WRITE_COMPLETE_ERROR, true)?;

        // Re-check the staged file after flushing so its physical length agrees
        // with the inflater's bounded output accounting.
        let staged_size = checked_file_size(
            stream_stage.path(),
            "Zlib Compression Error: Output file is empty. Inflating file failed.",
            true,
        )?;
        if staged_size != output_size {
            return Err("zlib inflate error: output size mismatch".to_string());
        }

        return Ok(Some(StageDecryptOutput {
            decrypted_filename: filename,
            output_size,
            stored_size,
        }));
    }

    // Same StagingFile inode as the compressed path above.
    let mut output = OutputFile::open_staging(stream_stage, PLAINTEXT_OUTPUT_BUFFER_SIZE)?;
    let mut output_size = 0usize;

    let Some(filename) = decrypt_splitting_filename(cipher, key, header, false, |payload| {
        if payload.len() > limit.bytes || output_size > limit.bytes - payload.len() {
            return Err(recovered_byte_limit_error(limit));
        }
        output.write(payload, WRITE_COMPLETE_ERROR)?;
        output_size += payload.len();
        Ok(())
    })?
    else {
        return Ok(None);
    };

    // Durable, checked close before the file is committed under its recovered
    // name and reported as extracted.
    output.close(WRITE_COMPLETE_ERROR, true)?;

    if output_size == 0 {
        return Err("File Extraction Error: Output file is empty.".to_string());
    }

    Ok(Some(StageDecryptOutput {
        decrypted_filename: filename,
        output_size,
        stored_size: output_size,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::io::Cursor;
    use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicUsize, Ordering};

    struct InspectingAllocator;

    static WATCHED_BUFFER: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());
    static WATCHED_SIZE: AtomicUsize = AtomicUsize::new(0);
    static BUFFER_WAS_WIPED: AtomicBool = AtomicBool::new(false);

    // Inspect only the explicitly registered, fully initialized buffer of
    // WATCHED_SIZE bytes, immediately before releasing it. The allocator must
    // not allocate or panic.
    unsafe impl GlobalAlloc for InspectingAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            if WATCHED_BUFFER
                .compare_exchange(
                    ptr,
                    std::ptr::null_mut(),
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                )
                .is_ok()
            {
                let wiped = layout.size() == WATCHED_SIZE.load(Ordering::SeqCst)
                    && unsafe { std::slice::from_raw_parts(ptr, layout.size()) }
                        .iter()
                        .all(|&byte| byte == 0);
                BUFFER_WAS_WIPED.store(wiped, Ordering::SeqCst);
            }
            unsafe { System.dealloc(ptr, layout) };
        }
    }

    #[global_allocator]
    static TEST_ALLOCATOR: InspectingAllocator = InspectingAllocator;

    #[test]
    fn inflater_wipes_plaintext_buffer_on_success_and_errors() {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;

        let plaintext = b"secret plaintext that must not survive buffer release";
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(plaintext).unwrap();
        let compressed = encoder.finish().unwrap();

        WATCHED_SIZE.store(STREAM_INFLATE_OUT_CHUNK_SIZE, Ordering::SeqCst);
        for scenario in 0..3 {
            let mut bytes = compressed.clone();
            if scenario == 1 {
                *bytes.last_mut().unwrap() ^= 1; // Bad zlib checksum.
            } else if scenario == 2 {
                bytes.pop(); // Missing checksum byte, detected by finish().
            }
            let mut inflater = StreamingInflater::new(std::io::sink(), 1024);
            let result = inflater.consume(&bytes);
            assert_eq!(result.is_err(), scenario == 1);
            assert!(inflater.output_buf.iter().any(|&byte| byte != 0));

            BUFFER_WAS_WIPED.store(false, Ordering::SeqCst);
            assert!(WATCHED_BUFFER
                .swap(inflater.output_buf.as_mut_ptr(), Ordering::SeqCst)
                .is_null());
            if scenario == 1 {
                drop(inflater);
            } else {
                assert_eq!(inflater.finish().is_ok(), scenario == 0);
            }
            assert!(WATCHED_BUFFER.load(Ordering::SeqCst).is_null());
            assert!(BUFFER_WAS_WIPED.load(Ordering::SeqCst));
        }

        // A short plaintext tail sits in the OutputFile buffer between writes.
        // The buffer must be zeroed when released, after a checked close and
        // when an error path drops the file with the tail still pending -- a
        // drop discards that tail rather than writing it. (Kept in this test:
        // the allocator watches one buffer at a time.)
        WATCHED_SIZE.store(PLAINTEXT_OUTPUT_BUFFER_SIZE, Ordering::SeqCst);
        for close_first in [true, false] {
            let path = std::env::temp_dir().join(format!(
                "jdvrif_output_wipe_{}_{}",
                std::process::id(),
                close_first
            ));
            let _ = std::fs::remove_file(&path);
            let mut output = OutputFile::create(&path, PLAINTEXT_OUTPUT_BUFFER_SIZE).unwrap();
            output.write(plaintext, WRITE_COMPLETE_ERROR).unwrap();

            BUFFER_WAS_WIPED.store(false, Ordering::SeqCst);
            assert!(WATCHED_BUFFER
                .swap(output.buffer_ptr(), Ordering::SeqCst)
                .is_null());
            if close_first {
                output.close(WRITE_COMPLETE_ERROR, false).unwrap();
            } else {
                drop(output);
            }
            assert!(WATCHED_BUFFER.load(Ordering::SeqCst).is_null());
            assert!(BUFFER_WAS_WIPED.load(Ordering::SeqCst));
            let written = std::fs::read(&path).unwrap();
            if close_first {
                assert_eq!(written, plaintext);
            } else {
                assert!(written.is_empty(), "a dropped OutputFile wrote its tail");
            }
            let _ = std::fs::remove_file(&path);
        }
    }

    #[test]
    fn bounded_inflate_writer_rejects_oversize() {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;

        let mut compressed = ZlibEncoder::new(Vec::new(), Compression::default());
        compressed.write_all(b"123456789").unwrap();
        let compressed = compressed.finish().unwrap();

        let mut inflater = StreamingInflater::new(Cursor::new(Vec::new()), 8);
        let err = inflater.consume(&compressed).expect_err("over limit");
        assert!(err.contains("exceeds safe size limit"));

        let mut exact = StreamingInflater::with_limit(
            Cursor::new(Vec::new()),
            RecoveredByteLimit {
                bytes: 9,
                local: true,
            },
        );
        exact.consume(&compressed).expect("exact fit");
        let (sink, written) = exact.finish().expect("finish exact");
        assert_eq!(written, 9);
        assert_eq!(sink.into_inner(), b"123456789");

        let mut local_over = StreamingInflater::with_limit(
            Cursor::new(Vec::new()),
            RecoveredByteLimit {
                bytes: 8,
                local: true,
            },
        );
        let err = local_over.consume(&compressed).expect_err("local over limit");
        assert_eq!(
            err,
            "Resource Limit Error: Recovered data exceeds the local limit of 8 bytes set by JDVRIF_MAX_RECOVERED_BYTES. No output file was created."
        );
    }

    #[test]
    fn streaming_inflater_rejects_missing_checksum_and_trailing_data() {
        use flate2::write::ZlibEncoder;
        use flate2::Compression;

        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(b"authenticated compressed payload")
            .unwrap();
        let compressed = encoder.finish().unwrap();

        let mut truncated = StreamingInflater::new(Cursor::new(Vec::new()), 1024);
        truncated
            .consume(&compressed[..compressed.len() - 1])
            .unwrap();
        assert!(truncated.finish().unwrap_err().contains("truncated"));

        let mut with_trailing = StreamingInflater::new(Cursor::new(Vec::new()), 1024);
        let mut bytes = compressed;
        bytes.push(0);
        assert!(with_trailing
            .consume(&bytes)
            .unwrap_err()
            .contains("trailing"));
    }

    #[test]
    fn filename_prefix_extractor_splits_name_and_payload() {
        let mut ext = FilenamePrefixExtractor::new();
        let mut payload = Vec::new();
        ext.consume(b"\x04namePAYLOAD", |p| {
            payload.extend_from_slice(p);
            Ok::<(), String>(())
        })
        .expect("consume");
        assert!(ext.is_complete());
        assert_eq!(ext.into_filename().unwrap().as_slice(), b"name");
        assert_eq!(payload, b"PAYLOAD");
    }
}
