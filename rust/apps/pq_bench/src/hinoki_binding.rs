//! The hardware-wallet key binding statement (orchard's `circuit::recovery::binding`), proved on
//! the device with the low-memory Hinoki prover in [`crate::hinoki_prover`].
//!
//! The device does not synthesize the circuit. The host records the advice values the prover
//! reads, in order (the advice tape), and the row proves from that tape, so its time leaves out
//! synthesis (about 2.5 ms on a Mac). The key and tape in `data/` come from orchard's
//! `hinoki_device_export` example (branch `adam/hinoki-lowmem-bench`), which also proves the
//! statement with the stock prover under the same fixed randomness. The row checks that the
//! device's proof is that proof byte for byte, so it is one the unmodified verifier accepts.
//!
//! The key is 457 KB of incompressible data in two files. At 1 MB it was too much for the signed
//! image, so the device reads it from the SD card: copy `data/hinoki_binding_key_split.zst` and
//! `data/hinoki_binding_frames.bin` to the card's root. The second holds the key's binary schedule
//! (see [`Schedule`]).

use alloc::{boxed::Box, format, string::String, vec, vec::Vec};
use core::{
    cell::{Cell, RefCell},
    ffi::CStr,
    fmt::Write,
};

use pasta_curves::pallas::Base as Fp;
use sha2::{Digest, Sha256};

use crate::{
    hinoki_prover::{self as prover, DeviceKey},
    hinoki_shim::std::sync::atomic::{AtomicU64, Ordering},
    us, Bench, Step,
};

/// The device key without its schedule frames, postcard then zstd, as
/// `data/hinoki_binding_key_split.zst` on the SD card.
const KEY_FILE: &CStr = c"0:/hinoki_binding_key_split.zst";
/// The key file's size and SHA-256, so a missing or different file fails before decoding.
const KEY_BYTES: usize = 268_486;
const KEY_SHA256: [u8; 32] = [
    0xa4, 0x35, 0x97, 0xb7, 0x13, 0x0d, 0x17, 0x94, 0x4b, 0x0a, 0xdf, 0x99, 0xa8, 0x21, 0x13, 0x7e,
    0x2b, 0xec, 0xf4, 0x0a, 0x8b, 0xf1, 0x39, 0x35, 0x9f, 0xe0, 0x33, 0xf5, 0x2c, 0x80, 0x15, 0x2b,
];
/// The key's schedule frames, as `data/hinoki_binding_frames.bin` on the SD card.
const FRAMES_FILE: &CStr = c"0:/hinoki_binding_frames.bin";
/// The frames file's size and SHA-256.
const FRAMES_BYTES: usize = 188_677;
const FRAMES_SHA256: [u8; 32] = [
    0xf4, 0x15, 0x2d, 0x25, 0x4a, 0x45, 0x53, 0x3f, 0xda, 0x17, 0x90, 0x4c, 0x3a, 0x7d, 0x7e, 0x53,
    0xb2, 0x2c, 0xa0, 0xa9, 0x64, 0xf8, 0x96, 0x7e, 0x1d, 0x3f, 0xc7, 0x70, 0x1f, 0xfc, 0xb7, 0x96,
];
/// The statement, the advice tape, the seed, and the expected proof's length and BLAKE3.
static WITNESS: &[u8] = include_bytes!("../data/hinoki_binding_witness.bin");

/// [`WITNESS`] as the export example writes it.
type WitnessFile = (
    Vec<u8>,
    Vec<Vec<Fp>>,
    Vec<bool>,
    Vec<Fp>,
    [u8; 32],
    u32,
    [u8; 32],
);

/// The prover's stage names and the short keys the trace logs their time under. A stage's time
/// runs from the previous mark to its own; marks not listed here go to `other`.
const STAGES: [(&str, &str); 13] = [
    ("fp64 witness", "witness"),
    ("fp64 commit", "commit"),
    ("fp64 Pallas reductions", "pallas"),
    ("  bits: digit table", "bits_digits"),
    ("  bits: column sums", "bits_sums"),
    ("  bits: projection weights", "bits_weights"),
    ("  bits: chunked sumcheck", "bits_sumcheck"),
    ("fp64 bit sumcheck", "bits_rest"),
    (
        "  opening: BitZ reduction (folds, fingerprints, GKR)",
        "bitz",
    ),
    ("  opening: masked binary claim", "masked"),
    ("  opening: ring switch", "ring"),
    ("  opening: BEEP proof", "beep"),
    ("fp64 opening", "opening_rest"),
];

/// The prover's operation counters and the keys the trace logs them under.
const COUNTERS: [(&AtomicU64, &str); 8] = [
    (&prover::F128_PRODUCTS, "f128_products"),
    (&prover::F128_REDUCTIONS, "f128_reductions"),
    (&prover::INTEGER_MULS, "int_muls"),
    (&prover::BLAKE3_LEAVES, "leaves"),
    (&prover::BLAKE3_NODES, "nodes"),
    (&prover::BLAKE3_BYTES, "blake3_bytes"),
    (&prover::GRIND_TRIES, "grind_tries"),
    (&prover::KEY_BYTES_DECODED, "unzstd_bytes"),
];

/// The run's clock and the stage marks while [`Binding::sign`] proves. The prover reports
/// stages through [`prover::STAGE_HOOK`], a plain `fn`, so the clock waits here.
struct Marks {
    clock: Cell<Option<*mut (dyn FnMut() -> u64 + 'static)>>,
    seen: RefCell<Vec<(&'static str, u64)>>,
}

// SAFETY: the bench runs on one task, and `clock` is set only while `sign` holds the clock it
// points to.
unsafe impl Sync for Marks {}

static MARKS: Marks = Marks {
    clock: Cell::new(None),
    seen: RefCell::new(Vec::new()),
};

/// The run's clock, while [`Binding::sign`] proves.
fn now() -> Option<u64> {
    // SAFETY: see `Marks`.
    MARKS.clock.get().map(|clock| unsafe { (*clock)() })
}

/// Records the time a prover stage ended, while [`Binding::sign`] proves, and moves the schedule
/// frames out of memory and back at the stages that stop and start walking the schedule.
fn mark(name: &str) {
    crate::observe_stage(name);
    if name == STAGES[0].0 {
        SCHEDULE.lend_frames();
    }
    if let Some(now) = now() {
        let key = STAGES
            .iter()
            .find(|(stage, _)| *stage == name)
            .map_or("other", |(_, key)| key);
        MARKS.seen.borrow_mut().push((key, now));
    }
    if name == RING_START {
        let start = now();
        SCHEDULE.reload_frames();
        if let (Some(start), Some(end)) = (start, now()) {
            SCHEDULE_RELOAD_NS.swap(end - start, Ordering::Relaxed);
        }
    }
}

/// The stage mark after which the ring switch walks the schedule again.
const RING_START: &str = "  opening: masked binary claim";

/// Time the last proof spent reading the schedule frames back, part of the ring switch's time.
static SCHEDULE_RELOAD_NS: AtomicU64 = AtomicU64::new(0);

/// The device key's binary schedule frames, which it keeps apart from the key. Only the witness
/// and the ring switch walk the schedule, so after the witness the frames' memory goes to BitZ's
/// row-image cache, and the frames come back from the SD card for the ring switch.
struct Schedule {
    state: RefCell<Option<Frames>>,
    /// Memory the frames held, lent to the image cache until BitZ takes it.
    lent: RefCell<Option<Vec<u128>>>,
}

/// The frames, and where each one ends.
struct Frames {
    ends: Vec<usize>,
    bytes: FrameBytes,
}

enum FrameBytes {
    /// Read at keygen into words, so their memory can hold image-cache entries later.
    Words(Vec<u128>, usize),
    /// Read back from the card: the whole file, frames from the offset.
    File(Vec<u8>, usize),
    /// Lent to the image cache.
    Lent,
}

// SAFETY: the bench runs on one task.
unsafe impl Sync for Schedule {}

static SCHEDULE: Schedule = Schedule {
    state: RefCell::new(None),
    lent: RefCell::new(None),
};

/// The frame count, each frame's length and the frames, lengths as little-endian `u32`, as
/// [`FRAMES_FILE`] holds them: each frame's end and where the frames start.
fn frame_ends(file: &[u8]) -> Option<(Vec<usize>, usize)> {
    let word = |at: usize| -> Option<usize> {
        let bytes = file.get(at..at + 4)?;
        // Widening a u32.
        Some(u32::from_le_bytes(bytes.try_into().ok()?) as usize)
    };
    let count = word(0)?;
    let start = 4 + 4 * count;
    let mut ends = Vec::with_capacity(count);
    let mut end = 0;
    for i in 0..count {
        end += word(4 + 4 * i)?;
        ends.push(end);
    }
    (start + end == file.len()).then_some((ends, start))
}

impl Schedule {
    /// Holds the frames in `file`, as [`FRAMES_FILE`] holds them, copied into words.
    fn load(&self, file: &[u8]) -> Option<()> {
        let (ends, start) = frame_ends(file)?;
        let frames = &file[start..];
        let words = frames
            .chunks(16)
            .map(|chunk| {
                let mut word = [0; 16];
                word[..chunk.len()].copy_from_slice(chunk);
                u128::from_le_bytes(word)
            })
            .collect();
        *self.state.borrow_mut() = Some(Frames {
            ends,
            bytes: FrameBytes::Words(words, frames.len()),
        });
        Some(())
    }

    /// Moves the frames' memory to [`Schedule::lent`].
    fn lend_frames(&self) {
        let mut state = self.state.borrow_mut();
        let Some(frames) = state.as_mut() else {
            return;
        };
        if let FrameBytes::Words(words, _) = core::mem::replace(&mut frames.bytes, FrameBytes::Lent)
        {
            *self.lent.borrow_mut() = Some(words);
        }
    }

    /// Reads the frames back from the card, dropping their memory if BitZ didn't take it.
    fn reload_frames(&self) {
        drop(self.lent.borrow_mut().take());
        let mut state = self.state.borrow_mut();
        let Some(frames) = state.as_mut() else {
            return;
        };
        if !matches!(frames.bytes, FrameBytes::Lent) {
            return;
        }
        let file = crate::read_file(FRAMES_FILE, FRAMES_BYTES)
            .expect("the schedule frames file read at keygen reads again");
        let (ends, start) = frame_ends(&file).expect("the frames file is still well formed");
        assert!(
            ends == frames.ends,
            "the frames file is the one read at keygen"
        );
        frames.bytes = FrameBytes::File(file, start);
    }

    /// Drops the frames.
    fn clear(&self) {
        *self.state.borrow_mut() = None;
        *self.lent.borrow_mut() = None;
    }
}

/// Memory the binding row's schedule frames held, emptied, for the prover's row-image cache.
pub(crate) fn lend_schedule_memory() -> Option<Vec<u128>> {
    let mut words = SCHEDULE.lent.borrow_mut().take()?;
    words.clear();
    Some(words)
}

/// Calls `visit` with frame `index` of the binding key's schedule, read by the prover's device
/// build in place of the frames a host key holds.
pub(crate) fn with_schedule_frame<R>(index: usize, visit: impl FnOnce(&[u8]) -> R) -> R {
    let state = SCHEDULE.state.borrow();
    let frames = state
        .as_ref()
        .expect("the binding key's schedule frames are loaded");
    let bytes: &[u8] = match &frames.bytes {
        // SAFETY: `words` holds at least `len` initialized bytes, and any byte is a valid u8.
        FrameBytes::Words(words, len) => unsafe {
            core::slice::from_raw_parts(words.as_ptr().cast::<u8>(), *len)
        },
        FrameBytes::File(file, start) => &file[*start..],
        FrameBytes::Lent => {
            panic!("the prover walks the schedule only while its frames are in memory")
        }
    };
    let begin = index
        .checked_sub(1)
        .map_or(0, |previous| frames.ends[previous]);
    visit(&bytes[begin..frames.ends[index]])
}

/// Times memory for the keygen trace, outside keygen's own timings, in picoseconds per 32-bit
/// access: random reads, sequential reads and sequential writes over a 1 MB heap buffer (PSRAM on
/// the device), the same random reads over a 16 KB stack buffer (on-chip SRAM with the default
/// stack), and one 64 KB allocation and free (the device zeroes every allocation). Random reads
/// include a xorshift step to pick the index, so the stack figure is their baseline.
#[inline(never)]
fn memory_probe(now_ns: &mut dyn FnMut() -> u64) -> String {
    const READS: u64 = 1 << 16;
    fn random(words: &[u32], now_ns: &mut dyn FnMut() -> u64) -> u64 {
        let mask = words.len() - 1;
        let (mut x, mut sum) = (0x9e37_79b9u32, 0u32);
        let start = now_ns();
        for _ in 0..READS {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            // Widening a u32.
            sum = sum.wrapping_add(words[x as usize & mask]);
        }
        core::hint::black_box(sum);
        (now_ns() - start) * 1000 / READS
    }
    let mut heap = vec![1u32; 1 << 18];
    let mut stack = [1u32; 1 << 12];
    core::hint::black_box(&mut stack);
    let heap_random = random(&heap, now_ns);
    let stack_random = random(&stack, now_ns);
    let start = now_ns();
    let sum = heap.iter().fold(0u32, |sum, &word| sum.wrapping_add(word));
    core::hint::black_box(sum);
    let read = now_ns();
    for (i, word) in heap.iter_mut().enumerate() {
        // Truncating is fine: only the write matters.
        *word = i as u32;
    }
    core::hint::black_box(&mut heap);
    let written = now_ns();
    let words = heap.len() as u64;
    drop(heap);
    let start_alloc = now_ns();
    let block: Vec<u8> = Vec::with_capacity(1 << 16);
    core::hint::black_box(&block);
    drop(block);
    let freed = now_ns();
    format!(
        "heap_random_ps={heap_random} stack_random_ps={stack_random} heap_read_ps={} heap_write_ps={} alloc_64k_ns={}",
        (read - start) * 1000 / words,
        (written - read) * 1000 / words,
        freed - start_alloc,
    )
}

/// Proves the binding statement from the stored key and advice tape. Its keygen step loads the
/// key, sign proves, and verify compares the proof with the host's.
pub(crate) struct Binding {
    proof_bytes: Cell<usize>,
    keygen_trace: RefCell<String>,
    sign_trace: RefCell<String>,
}

impl Binding {
    pub(crate) fn new() -> Self {
        Self {
            proof_bytes: Cell::new(0),
            keygen_trace: RefCell::new(String::new()),
            sign_trace: RefCell::new(String::new()),
        }
    }
}

/// What the sign step proves from.
pub(crate) struct Statement {
    key: DeviceKey,
    instances: Vec<Vec<Fp>>,
    inputs: Vec<bool>,
    tape: Vec<Fp>,
    seed: [u8; 32],
}

/// The host proof's length and BLAKE3.
pub(crate) struct Expected {
    len: usize,
    digest: [u8; 32],
}

impl Bench for Binding {
    /// `None` when the key file is missing or not the expected one.
    type SigningKey = Option<Statement>;
    type VerifyingKey = Expected;
    type Signature = Vec<u8>;

    fn signature_bytes(&self) -> usize {
        self.proof_bytes.get()
    }

    fn public_key_bytes(&self) -> usize {
        0
    }

    fn keygen(
        &self,
        _iteration: u32,
        now_ns: &mut dyn FnMut() -> u64,
    ) -> (Self::SigningKey, Self::VerifyingKey) {
        let start = now_ns();
        let (domain, instances, inputs, tape, seed, len, digest): WitnessFile =
            postcard::from_bytes(WITNESS).expect("the witness file decodes");
        let expected = Expected {
            // Widening a u32.
            len: len as usize,
            digest,
        };
        SCHEDULE.clear();
        let Some(frames) = crate::read_file(FRAMES_FILE, FRAMES_BYTES) else {
            *self.keygen_trace.borrow_mut() = "frames_file=missing".into();
            return (None, expected);
        };
        if frames.len() != FRAMES_BYTES
            || Sha256::digest(&frames)[..] != FRAMES_SHA256
            || SCHEDULE.load(&frames).is_none()
        {
            *self.keygen_trace.borrow_mut() =
                format!("frames_file=wrong frames_file_bytes={}", frames.len());
            return (None, expected);
        }
        drop(frames);
        let framed = now_ns();
        let Some(key) = crate::read_file(KEY_FILE, KEY_BYTES) else {
            *self.keygen_trace.borrow_mut() = "key_file=missing".into();
            return (None, expected);
        };
        if key.len() != KEY_BYTES || Sha256::digest(&key)[..] != KEY_SHA256 {
            *self.keygen_trace.borrow_mut() =
                format!("key_file=wrong key_file_bytes={}", key.len());
            return (None, expected);
        }
        let read = now_ns();
        let mut decoder = ruzstd::decoding::FrameDecoder::new();
        decoder.init(&key[..]).expect("the key is one zstd frame");
        // The frame header carries the key's size, and the key is about 1.4 MB.
        let mut raw = vec![0; decoder.content_size() as usize];
        let written = decoder
            .decode_all(&key, &mut raw)
            .expect("the key's zstd frame decodes");
        assert_eq!(written, raw.len());
        drop(decoder);
        drop(key);
        let unzstd = now_ns();
        // The key keeps its transcript domain as `&'static`; this leaks a few bytes per run.
        let domain: &'static [u8] = Box::leak(domain.into_boxed_slice());
        let key = DeviceKey::from_bytes(&raw, domain).expect("the key decodes");
        let raw_len = raw.len();
        drop(raw);
        let decoded = now_ns();
        *self.keygen_trace.borrow_mut() = format!(
            "key_zstd_bytes={KEY_BYTES} key_bytes={raw_len} frames_bytes={FRAMES_BYTES} tape_values={} frames_us={} read_us={} unzstd_us={} decode_us={} {}",
            tape.len(),
            us(framed - start),
            us(read - framed),
            us(unzstd - read),
            us(decoded - unzstd),
            memory_probe(now_ns),
        );
        (
            Some(Statement {
                key,
                instances,
                inputs,
                tape,
                seed,
            }),
            expected,
        )
    }

    fn sign(
        &self,
        statement: Option<Statement>,
        now_ns: &mut dyn FnMut() -> u64,
    ) -> Self::Signature {
        let Some(statement) = statement else {
            *self.sign_trace.borrow_mut() = "no_key".into();
            return Vec::new();
        };
        *prover::FIXED_RANDOMNESS
            .lock()
            .expect("one prover at a time") = Some((statement.seed, 0));
        for (counter, _) in COUNTERS {
            counter.swap(0, Ordering::Relaxed);
        }
        let _ = prover::STAGE_HOOK.set(mark);
        MARKS.seen.borrow_mut().clear();
        let instance: Vec<&[Fp]> = statement.instances.iter().map(Vec::as_slice).collect();

        let start = now_ns();
        let clock: *mut (dyn FnMut() -> u64 + '_) = now_ns;
        // SAFETY: only `mark` calls the clock, during `prove_with_tape`, and `clock` is cleared
        // before `now_ns` is used again.
        MARKS.clock.set(Some(unsafe {
            core::mem::transmute::<
                *mut (dyn FnMut() -> u64 + '_),
                *mut (dyn FnMut() -> u64 + 'static),
            >(clock)
        }));
        let proof = statement
            .key
            .prove_with_tape(&instance, &statement.inputs, statement.tape)
            .expect("the tape satisfies the statement");
        MARKS.clock.set(None);
        let proof = proof.to_bytes();
        let end = now_ns();
        *prover::FIXED_RANDOMNESS
            .lock()
            .expect("one prover at a time") = None;

        let mut stages: Vec<(&str, u64)> = Vec::new();
        let mut last = start;
        let seen = MARKS.seen.borrow();
        for (key, at) in seen.iter().copied().chain([("encode", end)]) {
            match stages.iter_mut().find(|(seen, _)| *seen == key) {
                Some((_, ns)) => *ns += at - last,
                None => stages.push((key, at - last)),
            }
            last = at;
        }
        let mut line = format!("proof_bytes={}", proof.len());
        for (key, ns) in stages {
            let _ = write!(line, " {key}_us={}", us(ns));
        }
        for (counter, key) in COUNTERS {
            let _ = write!(line, " {key}={}", counter.swap(0, Ordering::Relaxed));
        }
        let _ = write!(
            line,
            " image_cache_free={} image_cache_bytes={} schedule_reload_us={}",
            crate::hinoki::IMAGE_CACHE_FREE.swap(0, Ordering::Relaxed),
            crate::hinoki::IMAGE_CACHE_BYTES.swap(0, Ordering::Relaxed),
            us(SCHEDULE_RELOAD_NS.swap(0, Ordering::Relaxed)),
        );
        SCHEDULE.clear();
        *self.sign_trace.borrow_mut() = line;
        self.proof_bytes.set(proof.len());
        proof
    }

    fn verify(&self, expected: &Self::VerifyingKey, proof: &Self::Signature) -> bool {
        proof.len() == expected.len && *blake3::hash(proof).as_bytes() == expected.digest
    }

    fn trace(&self, step: Step) -> String {
        match step {
            Step::Keygen => self.keygen_trace.borrow().clone(),
            Step::Sign => self.sign_trace.borrow().clone(),
            Step::Verify => String::new(),
        }
    }

    /// Logs the device proof's BLAKE3, so a mismatch shows how far off it is.
    fn check(
        &self,
        _iteration: u32,
        expected: &Self::VerifyingKey,
        proof: &Self::Signature,
    ) -> Option<String> {
        let hash = blake3::hash(proof);
        let mut line = format!(
            "HINOKI binding proof_bytes={} expected_bytes={} matches={} blake3=",
            proof.len(),
            expected.len,
            self.verify(expected, proof)
        );
        for byte in &hash.as_bytes()[..8] {
            let _ = write!(line, "{byte:02x}");
        }
        Some(line)
    }
}
