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
//! The key is 1 MB of incompressible data, too much for the signed image, so the device reads it
//! from the SD card: copy `data/hinoki_binding_key.zst` to the card's root.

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

/// The device key, postcard then zstd, as `data/hinoki_binding_key.zst` on the SD card.
const KEY_FILE: &CStr = c"0:/hinoki_binding_key.zst";
/// The key file's size and SHA-256, so a missing or different file fails before decoding.
const KEY_BYTES: usize = 1_058_953;
const KEY_SHA256: [u8; 32] = [
    0xb7, 0xd7, 0x0e, 0x25, 0xed, 0x8b, 0xa4, 0x7f, 0x80, 0x98, 0x36, 0xcf, 0xfc, 0xfc, 0x41, 0x69,
    0xec, 0x68, 0x8d, 0x55, 0x35, 0xa8, 0x91, 0x33, 0xd4, 0xc5, 0xb0, 0x5d, 0x6f, 0x64, 0xe4, 0x5e,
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

/// Records the time a prover stage ended, while [`Binding::sign`] proves.
fn mark(name: &str) {
    crate::observe_stage(name);
    let Some(clock) = MARKS.clock.get() else {
        return;
    };
    // SAFETY: see `Marks`.
    let now = unsafe { (*clock)() };
    let key = STAGES
        .iter()
        .find(|(stage, _)| *stage == name)
        .map_or("other", |(_, key)| key);
    MARKS.seen.borrow_mut().push((key, now));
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
            "key_zstd_bytes={KEY_BYTES} key_bytes={raw_len} tape_values={} read_us={} unzstd_us={} decode_us={} {}",
            tape.len(),
            us(read - start),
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
            " image_cache_free={} image_cache_bytes={}",
            crate::hinoki::IMAGE_CACHE_FREE.swap(0, Ordering::Relaxed),
            crate::hinoki::IMAGE_CACHE_BYTES.swap(0, Ordering::Relaxed),
        );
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
