//! Parallel inflate for the zlib streams jdvrif's sliced deflate writes
//! (conceal_helpers.rs). Mirrors C++ `sliced_inflate.{h,cpp}`.
//!
//! Those streams are made of slices that share no history, each but the last
//! ending in a sync flush. The flush's empty stored block leaves the bytes
//! 00 00 FF FF on a byte boundary, so the slices can be found and inflated on
//! their own. Nothing in the image says so, and the same four bytes can also
//! turn up inside compressed data, so a boundary is only ever a guess. It is
//! checked by inflating what precedes it: that must be whole deflate blocks
//! that end exactly there, refer back to nothing before their own start, and
//! hold at most one slice of data. The stream's Adler-32 then covers the lot.
//!
//! A stream that fails any of this is not reported as corrupt. It may simply
//! come from another version of jdvrif, whose slices do share history. The
//! caller starts again with the serial inflater, which reads every zlib stream
//! and gives the authoritative answer about damaged ones.

use crate::common::StagingFile;
use crate::conceal_helpers::{
    adler32, adler32_combine, deflate_thread_count, PARALLEL_SLICE_SIZE,
};
use crate::constants::WRITE_COMPLETE_ERROR;
use crate::output_file::OutputFile;
use crate::resource_limits::{recovered_byte_limit_error, RecoveredByteLimit};
use crate::signal::check_cancellation;
use flate2::{Decompress, FlushDecompress, Status};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, sync_channel, Receiver, Sender, SyncSender, TryRecvError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use zeroize::Zeroizing;

/// Below this much ciphertext the serial inflater is fast enough.
const SLICED_INFLATE_MIN_SIZE: usize = 32 * 1024;
/// Decrypting and writing stay on the calling thread, which more workers than
/// this would only outrun.
const MAX_INFLATE_WORKERS: usize = 8;
/// Bound consecutive retries and grant one additional retry per decoded MiB.
const MAX_JOIN_ATTEMPTS: usize = 8;

const SYNC_MARKER: [u8; 4] = [0x00, 0x00, 0xFF, 0xFF];
/// A final, empty fixed-Huffman block. It closes a slice that ends in a sync
/// flush, so that every slice inflates as a whole deflate stream.
const CLOSING_BLOCK: [u8; 2] = [0x03, 0x00];
const ZLIB_HEADER_SIZE: usize = 2;
const ZLIB_TRAILER_SIZE: usize = 4;
/// Deflate stores what it cannot shrink, for a few bytes per block at most: a
/// slice, with the trailer, stays well inside this.
const MAX_COMPRESSED_SLICE_SIZE: usize = PARALLEL_SLICE_SIZE + 64 * 1024;
const SLICE_BUFFER_SIZE: usize = MAX_COMPRESSED_SLICE_SIZE + CLOSING_BLOCK.len();
/// Bytes copied ahead of each marker search. Whatever follows a marker is
/// copied again for the next slice, so this stays small.
const SCAN_STEP: usize = 16 * 1024;
/// Every slice is a whole write, so the output needs next to no buffer.
const OUTPUT_BUFFER_SIZE: usize = 4 * 1024;

#[derive(Debug)]
pub(super) enum SlicedInflateError {
    /// Not a stream this can inflate. The output written so far is to be
    /// discarded, and the serial inflater decides.
    NotSliced,
    Failed(String),
}

impl From<String> for SlicedInflateError {
    fn from(message: String) -> Self {
        Self::Failed(message)
    }
}

/// Workers to inflate `stream_size` bytes with, besides the calling thread.
/// 0: use the serial inflater.
pub(super) fn sliced_inflate_workers(stream_size: usize, mut first_payload: &[u8]) -> usize {
    if stream_size < SLICED_INFLATE_MIN_SIZE {
        return 0;
    }
    let workers = (deflate_thread_count() - 1).min(MAX_INFLATE_WORKERS);
    if workers == 0 || stream_size >= PARALLEL_SLICE_SIZE {
        return workers;
    }
    // Two possible boundaries in the first authenticated payload suggest three slices.
    for _ in 0..2 {
        let Some(at) = find_marker(first_payload) else { return 0 };
        first_payload = &first_payload[at + SYNC_MARKER.len()..];
    }
    workers
}

/// Compressed payload or plaintext: wiped on release. Allocated at full size
/// on first use, then reused.
type Buffer = Zeroizing<Vec<u8>>;

#[derive(Default)]
struct Slice {
    input: Buffer,
    input_size: usize,
    last: bool,
    output: Buffer,
    output_size: usize,
    adler: u32,
    inflated: bool,
}

fn ensure_size(buffer: &mut Buffer, size: usize) {
    if buffer.is_empty() {
        **buffer = vec![0u8; size];
    }
}

fn inflate_slice(decompressor: &mut Decompress, slice: &mut Slice) {
    ensure_size(&mut slice.output, PARALLEL_SLICE_SIZE);
    let mut input_size = slice.input_size;
    if !slice.last {
        // Every input buffer has room for this.
        slice.input[input_size..input_size + CLOSING_BLOCK.len()].copy_from_slice(&CLOSING_BLOCK);
        input_size += CLOSING_BLOCK.len();
    }
    decompressor.reset(false);
    // Finish on a fresh stream inflates straight into `output`, and refuses
    // distances that reach back before its start.
    let status = decompressor.decompress(
        &slice.input[..input_size],
        &mut slice.output[..],
        FlushDecompress::Finish,
    );
    slice.inflated = matches!(status, Ok(Status::StreamEnd))
        && decompressor.total_in() == input_size as u64;
    slice.output_size = if slice.inflated {
        decompressor.total_out() as usize
    } else {
        0
    };
    slice.adler = adler32(&slice.output[..slice.output_size]);
}

struct Job {
    slice: Slice,
    reply: SyncSender<Slice>,
}

/// The worker threads. Dropping it skips the queued slices and joins them.
struct Team {
    jobs: Option<Sender<Job>>,
    stop: Arc<AtomicBool>,
    workers: Vec<JoinHandle<()>>,
}

impl Team {
    fn start(threads: usize) -> Self {
        let (jobs, queue) = channel::<Job>();
        let queue = Arc::new(Mutex::new(queue));
        let stop = Arc::new(AtomicBool::new(false));
        let mut workers = Vec::with_capacity(threads);
        for _ in 0..threads {
            let (queue, stop) = (Arc::clone(&queue), Arc::clone(&stop));
            match std::thread::Builder::new().spawn(move || run_worker(&queue, &stop)) {
                Ok(worker) => workers.push(worker),
                // Refused: carry on with those already started.
                Err(_) => break,
            }
        }
        Self {
            jobs: Some(jobs),
            stop,
            workers,
        }
    }

    /// Queues a slice and returns where it will come back.
    fn inflate(&self, slice: Slice) -> Result<Receiver<Slice>, SlicedInflateError> {
        // Room for the one reply, so a worker never waits to deliver it.
        let (reply, done) = sync_channel(1);
        self.jobs
            .as_ref()
            .and_then(|jobs| jobs.send(Job { slice, reply }).ok())
            .ok_or_else(worker_lost)?;
        Ok(done)
    }
}

impl Drop for Team {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.jobs = None;
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

fn worker_lost() -> SlicedInflateError {
    SlicedInflateError::Failed("Internal Error: An inflate worker stopped early.".to_string())
}

fn run_worker(queue: &Mutex<Receiver<Job>>, stop: &AtomicBool) {
    let mut decompressor = Decompress::new(false);
    loop {
        // One idle worker waits in recv, the others for the lock.
        let job = queue.lock().unwrap_or_else(PoisonError::into_inner).recv();
        let Ok(Job { mut slice, reply }) = job else {
            return;
        };
        if stop.load(Ordering::Relaxed) {
            return;
        }
        inflate_slice(&mut decompressor, &mut slice);
        // Fails only when the caller has given up on the stream.
        let _ = reply.send(slice);
    }
}

fn find_marker(bytes: &[u8]) -> Option<usize> {
    // SAFETY: both pointers cover their stated lengths; memmem only reads.
    let found = unsafe {
        libc::memmem(
            bytes.as_ptr().cast(),
            bytes.len(),
            SYNC_MARKER.as_ptr().cast(),
            SYNC_MARKER.len(),
        )
    };
    (!found.is_null()).then(|| found as usize - bytes.as_ptr() as usize)
}

pub(super) struct SlicedInflater {
    output: OutputFile,
    limit: RecoveredByteLimit,
    output_size: usize,
    adler: u32,

    header: [u8; ZLIB_HEADER_SIZE],
    header_size: usize,
    /// The slice being collected.
    pending: Buffer,
    pending_size: usize,
    /// Slices whose end turned out not to be one, joined until they inflate.
    joined: Slice,
    consecutive_joins: usize,
    total_joins: usize,

    /// Slices with the workers, in stream order, and ones free for reuse.
    in_flight: VecDeque<Receiver<Slice>>,
    spare: Vec<Slice>,
    capacity: usize,
    team: Team,
}

impl SlicedInflater {
    /// Truncates the staging inode. When no worker thread can be started,
    /// `consume` answers `NotSliced`.
    pub(super) fn new(
        output_stage: &StagingFile,
        limit: RecoveredByteLimit,
        workers: usize,
    ) -> Result<Self, String> {
        Ok(Self {
            output: OutputFile::open_staging(output_stage, OUTPUT_BUFFER_SIZE)?,
            limit,
            output_size: 0,
            adler: 1,
            header: [0; ZLIB_HEADER_SIZE],
            header_size: 0,
            pending: Zeroizing::new(vec![0u8; SLICE_BUFFER_SIZE]),
            pending_size: 0,
            joined: Slice::default(),
            consecutive_joins: 0,
            total_joins: 0,
            in_flight: VecDeque::new(),
            spare: Vec::new(),
            // One slice per worker plus a spare half-team, as in the sliced
            // deflate.
            capacity: workers + (workers / 2).max(2),
            team: Team::start(workers),
        })
    }

    fn consume_header<'a>(&mut self, mut bytes: &'a [u8]) -> Result<&'a [u8], SlicedInflateError> {
        while self.header_size < ZLIB_HEADER_SIZE {
            let Some((&first, rest)) = bytes.split_first() else {
                break;
            };
            bytes = rest;
            self.header[self.header_size] = first;
            self.header_size += 1;
            if self.header_size == ZLIB_HEADER_SIZE {
                // RFC 1950: deflate with a 32 KiB window, a valid check value,
                // and no preset dictionary.
                const PRESET_DICTIONARY_FLAG: u8 = 0x20;
                if self.header[0] != 0x78
                    || self.header[1] & PRESET_DICTIONARY_FLAG != 0
                    || u16::from_be_bytes(self.header) % 31 != 0
                {
                    return Err(SlicedInflateError::NotSliced);
                }
            }
        }
        Ok(bytes)
    }

    /// The next piece of the zlib stream, of any size. Splits it into slices
    /// for the workers, and writes out finished ones in order.
    pub(super) fn consume(&mut self, stream_bytes: &[u8]) -> Result<(), SlicedInflateError> {
        if self.team.workers.is_empty() {
            return Err(SlicedInflateError::NotSliced);
        }
        let mut bytes = self.consume_header(stream_bytes)?;
        while !bytes.is_empty() {
            let step = bytes
                .len()
                .min(SCAN_STEP)
                .min(MAX_COMPRESSED_SLICE_SIZE - self.pending_size);
            if step == 0 {
                // No slice of ours is this long without a boundary.
                return Err(SlicedInflateError::NotSliced);
            }
            let filled = self.pending_size + step;
            self.pending[self.pending_size..filled].copy_from_slice(&bytes[..step]);
            // The marker may have begun in bytes already searched.
            let search_from = self.pending_size.saturating_sub(SYNC_MARKER.len() - 1);
            let Some(found) = find_marker(&self.pending[search_from..filled]) else {
                self.pending_size = filled;
                bytes = &bytes[step..];
                continue;
            };
            let slice_size = search_from + found + SYNC_MARKER.len();
            bytes = &bytes[slice_size - self.pending_size..];
            self.submit(slice_size, false)?;
        }
        Ok(())
    }

    fn submit(&mut self, slice_size: usize, last: bool) -> Result<(), SlicedInflateError> {
        check_cancellation()?;
        self.settle(1)?;
        let mut slice = self.spare.pop().unwrap_or_default();
        ensure_size(&mut slice.input, SLICE_BUFFER_SIZE);
        std::mem::swap(&mut slice.input, &mut self.pending);
        slice.input_size = slice_size;
        slice.last = last;
        self.pending_size = 0;
        self.in_flight.push_back(self.team.inflate(slice)?);
        Ok(())
    }

    /// Writes finished slices, oldest first: those ready now, or (waiting)
    /// until `free_target` more can be queued.
    fn settle(&mut self, free_target: usize) -> Result<(), SlicedInflateError> {
        while let Some(next) = self.in_flight.front() {
            let slice = match next.try_recv() {
                Ok(slice) => slice,
                Err(TryRecvError::Disconnected) => return Err(worker_lost()),
                Err(TryRecvError::Empty) => {
                    if self.capacity - self.in_flight.len() >= free_target {
                        return Ok(());
                    }
                    next.recv().map_err(|_| worker_lost())?
                }
            };
            self.in_flight.pop_front();
            self.settle_head(&slice)?;
            self.spare.push(slice);
        }
        Ok(())
    }

    fn settle_head(&mut self, slice: &Slice) -> Result<(), SlicedInflateError> {
        let first_part = self.joined.input_size == 0;
        if first_part {
            if slice.inflated {
                return self.write_slice(slice);
            }
            // Its end may have been a marker inside the compressed data. The
            // rest of the slice is then what follows, so hold on to this part.
            ensure_size(&mut self.joined.input, SLICE_BUFFER_SIZE);
        } else {
            self.consecutive_joins += 1;
            self.total_joins += 1;
            if self.consecutive_joins > MAX_JOIN_ATTEMPTS
                || self.total_joins > MAX_JOIN_ATTEMPTS + self.output_size / PARALLEL_SLICE_SIZE
            {
                return Err(SlicedInflateError::NotSliced);
            }
        }
        let start = self.joined.input_size;
        if slice.input_size > MAX_COMPRESSED_SLICE_SIZE - start {
            return Err(SlicedInflateError::NotSliced);
        }
        self.joined.input[start..start + slice.input_size]
            .copy_from_slice(&slice.input[..slice.input_size]);
        self.joined.input_size += slice.input_size;
        self.joined.last = slice.last;
        if first_part {
            return Ok(());
        }
        inflate_slice(&mut Decompress::new(false), &mut self.joined);
        if self.joined.inflated {
            let whole = std::mem::take(&mut self.joined);
            self.write_slice(&whole)?;
        }
        Ok(())
    }

    fn write_slice(&mut self, slice: &Slice) -> Result<(), SlicedInflateError> {
        // Everything before this slice inflated cleanly, so the serial
        // inflater would have reached the limit here too: same errors as there.
        if slice.output_size > self.limit.bytes - self.output_size {
            return Err(SlicedInflateError::Failed(if self.limit.local {
                recovered_byte_limit_error(self.limit)
            } else {
                "zlib inflate error: output exceeds safe size limit".to_string()
            }));
        }
        self.output
            .write(&slice.output[..slice.output_size], WRITE_COMPLETE_ERROR)?;
        self.consecutive_joins = 0;
        self.output_size += slice.output_size;
        self.adler = adler32_combine(self.adler, slice.adler, slice.output_size);
        Ok(())
    }

    /// Call once the whole stream has been consumed. Returns the output, still
    /// to be closed, and its size.
    pub(super) fn finish(mut self) -> Result<(OutputFile, usize), SlicedInflateError> {
        // What is left is the last slice, then the big-endian Adler-32.
        if self.pending_size <= ZLIB_TRAILER_SIZE {
            return Err(SlicedInflateError::NotSliced);
        }
        let slice_size = self.pending_size - ZLIB_TRAILER_SIZE;
        let mut trailer = [0u8; ZLIB_TRAILER_SIZE];
        trailer.copy_from_slice(&self.pending[slice_size..self.pending_size]);
        self.submit(slice_size, true)?;
        self.settle(self.capacity)?;
        if self.joined.input_size != 0
            || self.adler != u32::from_be_bytes(trailer)
            || self.output_size == 0
        {
            return Err(SlicedInflateError::NotSliced);
        }
        Ok((self.output, self.output_size))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conceal_helpers::{parallel_deflate_file_to_path, CompressOutcome};
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::{Read, Write};
    use std::path::PathBuf;

    const MIB: usize = 1024 * 1024;

    struct Random(u64);

    impl Random {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, bound: usize) -> usize {
            (self.next() % bound as u64) as usize
        }

        fn noise(&mut self, size: usize) -> Vec<u8> {
            (0..size).map(|_| (self.next() >> 32) as u8).collect()
        }

        fn text(&mut self, size: usize) -> Vec<u8> {
            let mut out = Vec::with_capacity(size + 32);
            while out.len() < size {
                let word = self.below(5000);
                out.extend_from_slice(format!("word{word} ").as_bytes());
            }
            out.truncate(size);
            out
        }
    }

    fn unlimited() -> RecoveredByteLimit {
        RecoveredByteLimit {
            bytes: 1 << 31,
            local: false,
        }
    }

    fn sliced_stream(data: &[u8]) -> Vec<u8> {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let path: PathBuf = std::env::temp_dir().join(format!(
            "jdvrif_sliced_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, data).unwrap();
        let stage = StagingFile::new(&std::env::temp_dir(), "sliced_test").unwrap();
        let outcome =
            parallel_deflate_file_to_path(&path, &stage, data.len(), usize::MAX / 2, 4);
        let _ = std::fs::remove_file(&path);
        assert!(matches!(outcome.unwrap(), CompressOutcome::Compressed));
        std::fs::read(stage.path()).unwrap()
    }

    /// Inflates `stream` fed in pieces of up to `piece` bytes.
    fn inflate(
        stream: &[u8],
        limit: RecoveredByteLimit,
        workers: usize,
        piece: usize,
    ) -> Result<Vec<u8>, SlicedInflateError> {
        let stage = StagingFile::new(&std::env::temp_dir(), "sliced_test").unwrap();
        let mut inflater = SlicedInflater::new(&stage, limit, workers)?;
        for bytes in stream.chunks(piece) {
            inflater.consume(bytes)?;
        }
        let (output, size) = inflater.finish()?;
        output.close(WRITE_COMPLETE_ERROR, false)?;
        let written = std::fs::read(stage.path()).unwrap();
        assert_eq!(written.len(), size);
        Ok(written)
    }

    fn serial(stream: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let mut decoder = flate2::read::ZlibDecoder::new(stream);
        decoder.read_to_end(&mut out).ok()?;
        (decoder.total_in() == stream.len() as u64).then_some(out)
    }

    #[test]
    fn sliced_streams_inflate_exactly() {
        let mut random = Random(0x5EED);
        let mut mixed = random.text(MIB + 77);
        mixed.extend(random.noise(2 * MIB));
        mixed.extend(vec![0u8; 3 * MIB]);
        for data in [
            random.text(1),
            random.text(MIB),
            random.text(3 * MIB),
            random.noise(2 * MIB + 5),
            mixed,
        ] {
            let stream = sliced_stream(&data);
            for (workers, piece) in [(1, MIB), (3, 1021), (8, 70_001)] {
                assert!(inflate(&stream, unlimited(), workers, piece).unwrap() == data);
            }
        }
    }

    #[test]
    fn small_streams_need_two_boundaries() {
        let size = SLICED_INFLATE_MIN_SIZE;
        let two = SYNC_MARKER.repeat(2);
        assert_eq!(sliced_inflate_workers(size - 1, &two), 0);
        assert_eq!(sliced_inflate_workers(size, &[]), 0);
        assert_eq!(sliced_inflate_workers(size, &SYNC_MARKER), 0);
        assert_eq!(sliced_inflate_workers(size, &two), sliced_inflate_workers(MIB, &[]));
    }

    #[test]
    fn markers_inside_compressed_data_are_joined() {
        // Noise is stored as it is, so a marker in it ends up in the stream.
        let mut random = Random(0xFA15E);
        let mut data = random.noise(3 * MIB);
        for at in [500, 700_000, 2 * MIB + 9] {
            data[at..at + SYNC_MARKER.len()].copy_from_slice(&SYNC_MARKER);
        }
        let stream = sliced_stream(&data);
        assert!(inflate(&stream, unlimited(), 4, 65_536).unwrap() == data);

        // Far more of them than any real slice has: declined.
        for at in (0..data.len() - 4).step_by(1000) {
            data[at..at + SYNC_MARKER.len()].copy_from_slice(&SYNC_MARKER);
        }
        let result = inflate(&sliced_stream(&data), unlimited(), 4, 65_536);
        assert!(matches!(result, Err(SlicedInflateError::NotSliced)));
    }

    #[test]
    fn other_streams_are_declined() {
        let mut random = Random(0xDEC1);
        // One stream without boundaries, longer than any slice.
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&random.noise(3 * MIB)).unwrap();
        let whole = encoder.finish().unwrap();
        // Boundaries, but history shared across them.
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        let text = random.text(3 * MIB);
        for part in text.chunks(MIB) {
            encoder.write_all(part).unwrap();
            encoder.flush().unwrap();
        }
        let shared = encoder.finish().unwrap();
        assert!(serial(&shared).unwrap() == text);

        let good = sliced_stream(&text);
        let mut bad_header = good.clone();
        bad_header[1] ^= 1;
        let mut bad_checksum = good.clone();
        *bad_checksum.last_mut().unwrap() ^= 1;
        for stream in [
            &whole[..],
            &shared,
            &bad_header,
            &bad_checksum,
            &good[..good.len() - 5],
            &good[..1],
            &[],
        ] {
            let result = inflate(stream, unlimited(), 3, 65_536);
            assert!(matches!(result, Err(SlicedInflateError::NotSliced)));
        }
        // No threads: also left to the serial inflater.
        let result = inflate(&good, unlimited(), 0, 65_536);
        assert!(matches!(result, Err(SlicedInflateError::NotSliced)));
    }

    #[test]
    fn output_limit_is_exact() {
        let data = Random(0x11117).text(2 * MIB + 100);
        let stream = sliced_stream(&data);
        for local in [false, true] {
            let limit = |bytes| RecoveredByteLimit { bytes, local };
            assert!(inflate(&stream, limit(data.len()), 3, MIB).unwrap() == data);
            let Err(SlicedInflateError::Failed(error)) =
                inflate(&stream, limit(data.len() - 1), 3, MIB)
            else {
                panic!("over limit");
            };
            assert_eq!(error.contains("JDVRIF_MAX_RECOVERED_BYTES"), local);
        }
    }

    #[test]
    fn damaged_streams_never_inflate_differently_from_the_serial_inflater() {
        let mut random = Random(0xF022);
        let mut data = random.text(MIB + 4000);
        data.extend(random.noise(MIB));
        let good = sliced_stream(&data);
        for _ in 0..60 {
            let mut stream = good.clone();
            for _ in 0..=random.below(3) {
                let at = random.below(stream.len());
                match random.below(3) {
                    0 => stream[at] ^= 1 << random.below(8),
                    1 => stream.truncate(at),
                    _ => {
                        stream.splice(at..at, SYNC_MARKER);
                    }
                }
                if stream.is_empty() {
                    break;
                }
            }
            if let Ok(inflated) = inflate(&stream, unlimited(), 4, 65_536) {
                assert!(serial(&stream).is_some_and(|expected| expected == inflated));
            }
        }
    }
}
