//! Timing of hash-based signature schemes on the device.
//!
//! Each run derives a key from fixed seeds, signs a fixed message and verifies the
//! signature, timing each of the three steps. Inputs are fixed so runs repeat exactly
//! and match the laptop benchmark in zakura-core/common (`pq_schemes`). Every
//! signature is verified, so a broken build fails instead of reporting fast numbers.
//!
//! The caller supplies the clock, so the same code times the device and the simulator.
//!
//! Bonsai rows also report where the time of each step went, as one `PQTRACE` line per step
//! through the caller's log callback.

#![no_std]

extern crate alloc;

use alloc::{format, string::String, vec::Vec};
use core::cell::RefCell;
use core::ffi::CStr;
use sha2::Digest;
use zpq_sha2_160 as bonsai;

mod hinoki;
mod sok;
mod spend_keys;
pub use sok::SokProver;

/// The schemes in the order the C side lists them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// Not a signature: [`HASH_BLOCKS`] SHA-256 compressions, the operation that dominates every
    /// scheme here, so the time per block shows how fast the device hashes on its own.
    Sha256,
    /// [`HASH_BLOCKS`] SHA-512 compressions, which 192-bit leanSphincs uses for its multi-node
    /// hashes and encodings.
    Sha512,
    /// The experimental 192-bit leanSphincs family over SHA2 with the WOTS forest as the few-time
    /// signature, as one tree of height `h` (lifetime 2^(h + 4) signatures) pruned to a kept
    /// subtree of height `kept`. With `recompute == 0` the key keeps every node of the kept
    /// subtree; otherwise it drops the bottom `recompute` levels and each signature regenerates
    /// them, trading signing time for memory.
    Lean192 { h: u8, kept: u8, recompute: u8 },
    /// [`BONSAI_HASH_CALLS`] calls to Bonsai's F, its one-block SHA-256 hash, through the
    /// signer's own code. Against the SHA-256 row, this shows what the hash wrapper costs.
    BonsaiF,
    /// [`BONSAI_HASH_CALLS`] calls to Bonsai's T over two nodes, a tree parent, which is one
    /// SHA-512 compression.
    BonsaiT2,
    /// [`BONSAI_T53_CALLS`] calls to Bonsai's T over 53 nodes, compressing a one-time public key,
    /// which is nine SHA-512 compressions.
    BonsaiT53,
    /// [`BONSAI_HASH_CALLS`] bare SHA-512 compressions through the core Bonsai's signer uses,
    /// lib25519's Cortex-M4 assembly with Bonsai's `sha512-m4-asm` feature. Against the SHA-512
    /// row this shows the core's speed, and against the T rows what the T wrapper costs.
    BonsaiCore,
    /// Bonsai (ZPQ-SHA2-160). Regular keys build a 512-leaf top tree, as hardware wallets and
    /// phones do; custody keys build all 65,536 leaves, as busy servers do.
    Bonsai { custody: bool },
    /// A stand-in for proving ZIP 2005's `SoK^sk` (see the `sok` module): a zero-knowledge
    /// Plonky3 proof over a trace of `2^log_cells` cells, with `hash` for its commitments. Its
    /// keygen builds the witness, sign proves and verify checks the proof.
    Sok { log_cells: u8, prover: SokProver },
    /// The real first part of `SoK^sk`: a zero-knowledge Plonky3 proof of the three BLAKE2b
    /// `PRF^expand` hashes of `sk`, with `hash` for its commitments.
    SokExpand { prover: SokProver },
    /// All of `SoK^sk`: a zero-knowledge proof of `sk`'s three hashes, the reductions and
    /// `[ask] G`, against public `ak`, `nk`, `rivk_ext` and a sighash.
    SokFull { prover: SokProver },
    /// Not a signature: [`hinoki::F128_MULS`] multiplies in Hinoki's binary field GF(2^128), in
    /// constant time, the operation that dominates a Hinoki proof on a chip without a carry-less
    /// multiply. Its keygen step times the multiply's parts.
    HinokiF128,
    /// Not a signature: [`hinoki::BLAKE3_HASHES`] BLAKE3 hashes of 1 KB, Hinoki's hash. Its keygen
    /// step times the input shapes a Hinoki proof hashes most.
    HinokiBlake3,
    /// Bonsai as Zakura builds it (ZPQ-BLAKE2-160), with a regular key.
    BonsaiBlake2,
    /// ML-DSA-44 (FIPS 204).
    MlDsa44,
    /// SLH-DSA-SHA2-128f (FIPS 205).
    SlhDsa128f,
}

impl Scheme {
    pub const ALL: [Scheme; 24] = [
        Scheme::Sha256,
        Scheme::Sha512,
        Scheme::BonsaiF,
        Scheme::BonsaiT2,
        Scheme::BonsaiT53,
        Scheme::BonsaiCore,
        Scheme::Bonsai { custody: false },
        Scheme::Lean192 {
            h: 20,
            kept: 8,
            recompute: 0,
        },
        Scheme::Lean192 {
            h: 20,
            kept: 8,
            recompute: 2,
        },
        Scheme::Lean192 {
            h: 20,
            kept: 8,
            recompute: 4,
        },
        // Last of the signatures, since its key setup takes minutes.
        Scheme::Bonsai { custody: true },
        // After the signatures, so earlier rows keep their indexes in the saved results.
        // Fractions of our SoK^sk size estimate (2^19 cells) that fit in the device's PSRAM, so
        // the times show how proving scales; see HOST_ONLY for the rest.
        Scheme::Sok {
            log_cells: 14,
            prover: SokProver::Poseidon2,
        },
        Scheme::Sok {
            log_cells: 15,
            prover: SokProver::Poseidon2,
        },
        Scheme::Sok {
            log_cells: 16,
            prover: SokProver::Poseidon2,
        },
        Scheme::Sok {
            log_cells: 16,
            prover: SokProver::Blake3,
        },
        Scheme::SokExpand {
            prover: SokProver::LowMem,
        },
        Scheme::SokExpand {
            prover: SokProver::LowMemBlake3,
        },
        Scheme::SokFull {
            prover: SokProver::LowMem,
        },
        Scheme::SokFull {
            prover: SokProver::LowMemBlake3,
        },
        // The operations behind an estimate of a Hinoki prover on the device.
        Scheme::HinokiF128,
        Scheme::HinokiBlake3,
        // Keys a hardware wallet could sign shielded spends with (see the spend_keys module).
        Scheme::BonsaiBlake2,
        Scheme::MlDsa44,
        Scheme::SlhDsa128f,
    ];

    /// Stand-in proofs too large for the device's 8 MB of PSRAM, up to the full SoK^sk estimate,
    /// for measuring on the host with the `heap_need` example.
    pub const HOST_ONLY: [Scheme; 7] = [
        Scheme::Sok {
            log_cells: 17,
            prover: SokProver::Poseidon2,
        },
        Scheme::Sok {
            log_cells: 18,
            prover: SokProver::Poseidon2,
        },
        Scheme::Sok {
            log_cells: 19,
            prover: SokProver::Poseidon2,
        },
        Scheme::SokExpand {
            prover: SokProver::Poseidon2,
        },
        Scheme::Sok {
            log_cells: 18,
            prover: SokProver::LowMem,
        },
        Scheme::Sok {
            log_cells: 19,
            prover: SokProver::LowMem,
        },
        Scheme::SokFull {
            prover: SokProver::Poseidon2,
        },
    ];

    /// A short name that fits a table row on the device screen, NUL-terminated for C.
    pub fn name(self) -> &'static CStr {
        match self {
            Scheme::Sha256 => c"SHA-256 block",
            Scheme::Sha512 => c"SHA-512 block",
            Scheme::Lean192 {
                h: 20,
                kept: 8,
                recompute: 0,
            } => c"lean192 wots h20 b8",
            Scheme::Lean192 {
                h: 20,
                kept: 8,
                recompute: 2,
            } => c"lean192 wots h20 b8 cache-2",
            Scheme::Lean192 {
                h: 20,
                kept: 8,
                recompute: 4,
            } => c"lean192 wots h20 b8 cache-4",
            Scheme::Lean192 { .. } => c"lean192 (unlisted)",
            Scheme::BonsaiF => c"bonsai F",
            Scheme::BonsaiT2 => c"bonsai T 2 nodes",
            Scheme::BonsaiT53 => c"bonsai T 53 nodes",
            Scheme::BonsaiCore => c"bonsai SHA-512 core",
            Scheme::Bonsai { custody: false } => c"bonsai regular",
            Scheme::Bonsai { custody: true } => c"bonsai custody",
            Scheme::Sok { log_cells, prover } => match (log_cells, prover) {
                (14, SokProver::Poseidon2) => c"sok-sk 1/32x",
                (15, SokProver::Poseidon2) => c"sok-sk 1/16x",
                (16, SokProver::Poseidon2) => c"sok-sk 1/8x",
                (16, SokProver::Blake3) => c"sok-sk 1/8x blake3",
                (17, SokProver::Poseidon2) => c"sok-sk 1/4x",
                (18, SokProver::Poseidon2) => c"sok-sk 1/2x",
                (19, SokProver::Poseidon2) => c"sok-sk 1x",
                (18, SokProver::LowMem) => c"sok-sk 1/2x lowmem",
                (19, SokProver::LowMem) => c"sok-sk 1x lowmem",
                _ => c"sok-sk (unlisted)",
            },
            Scheme::SokExpand {
                prover: SokProver::Poseidon2,
            } => c"sok-sk prf_expand x3",
            Scheme::SokExpand {
                prover: SokProver::Blake3,
            } => c"sok-sk prf_expand x3 b3",
            Scheme::SokExpand {
                prover: SokProver::LowMem,
            } => c"sok-sk prf x3 lowmem",
            Scheme::SokExpand {
                prover: SokProver::LowMemBlake3,
            } => c"sok-sk prf x3 lowmem b3",
            Scheme::SokFull {
                prover: SokProver::LowMem,
            } => c"sok-sk full lowmem",
            Scheme::SokFull {
                prover: SokProver::LowMemBlake3,
            } => c"sok-sk full lowmem b3",
            Scheme::SokFull { .. } => c"sok-sk full",
            Scheme::HinokiF128 => c"hinoki F128 mul",
            Scheme::HinokiBlake3 => c"hinoki blake3 1KB",
            Scheme::BonsaiBlake2 => c"bonsai blake2 regular",
            Scheme::MlDsa44 => c"ml-dsa-44",
            Scheme::SlhDsa128f => c"slh-dsa sha2-128f",
        }
    }

    /// For a hashing row, how many compression blocks its sign step runs, so the screen can
    /// show the time per block; `None` for a signature scheme.
    pub fn blocks(self) -> Option<u32> {
        match self {
            Scheme::Sha256 | Scheme::Sha512 => Some(HASH_BLOCKS),
            Scheme::BonsaiF | Scheme::BonsaiT2 | Scheme::BonsaiCore => Some(BONSAI_HASH_CALLS),
            Scheme::BonsaiT53 => Some(BONSAI_T53_CALLS * 9),
            Scheme::HinokiF128 => Some(hinoki::F128_MULS),
            Scheme::HinokiBlake3 => Some(hinoki::BLAKE3_HASHES),
            Scheme::Lean192 { .. }
            | Scheme::Bonsai { .. }
            | Scheme::Sok { .. }
            | Scheme::SokExpand { .. }
            | Scheme::SokFull { .. }
            | Scheme::BonsaiBlake2
            | Scheme::MlDsa44
            | Scheme::SlhDsa128f => None,
        }
    }

    /// For a hashing row, the size of one of its blocks in bytes.
    pub fn block_bytes(self) -> Option<u32> {
        match self {
            Scheme::Sha256 | Scheme::BonsaiF => Some(64),
            Scheme::Sha512 | Scheme::BonsaiT2 | Scheme::BonsaiT53 | Scheme::BonsaiCore => Some(128),
            Scheme::HinokiF128 => Some(16),
            Scheme::HinokiBlake3 => Some(1024),
            Scheme::Lean192 { .. }
            | Scheme::Bonsai { .. }
            | Scheme::Sok { .. }
            | Scheme::SokExpand { .. }
            | Scheme::SokFull { .. }
            | Scheme::BonsaiBlake2
            | Scheme::MlDsa44
            | Scheme::SlhDsa128f => None,
        }
    }

    /// Whether the row needs more than the 64 KB on-chip stack. ML-DSA and SLH-DSA keep their
    /// working arrays on the stack, about 100 KB and 60 KB more than Bonsai on a Mac.
    pub fn needs_psram_stack(self) -> bool {
        matches!(self, Scheme::MlDsa44 | Scheme::SlhDsa128f)
    }

    /// Whether the row times a proof rather than a signature, so the screen names its steps
    /// witness, prove and verify.
    pub fn is_proof(self) -> bool {
        matches!(
            self,
            Scheme::Sok { .. } | Scheme::SokExpand { .. } | Scheme::SokFull { .. }
        )
    }

    /// Runs `iterations` key generations, signatures and verifications. `progress` is called
    /// before each step and `log` after it, both outside the timed part. `log` gets one
    /// `PQTRACE` line per step for schemes that break their time down.
    pub fn run(
        self,
        iterations: u32,
        now_ns: &mut dyn FnMut() -> u64,
        progress: &mut dyn FnMut(Step, u32),
        log: &mut dyn FnMut(&str),
    ) -> Result<Report, Error> {
        let name = self.name().to_str().unwrap_or("?");
        let mut run = Run {
            name,
            iterations,
            now_ns,
            progress,
            log,
        };
        match self {
            Scheme::Sha256 => run.measure(&Sha256Blocks),
            Scheme::Sha512 => run.measure(&Sha512Blocks),
            Scheme::Lean192 { h, kept, recompute } => {
                run.measure(&Lean192::new(h, kept, recompute))
            }
            Scheme::BonsaiF => run.measure(&BonsaiHash::F),
            Scheme::BonsaiT2 => run.measure(&BonsaiHash::T { nodes: 2 }),
            Scheme::BonsaiT53 => run.measure(&BonsaiHash::T { nodes: 53 }),
            Scheme::BonsaiCore => run.measure(&BonsaiHash::Core),
            Scheme::Bonsai { custody } => run.measure(&Bonsai::new(custody)),
            Scheme::Sok { log_cells, prover } => run.measure(&sok::Sok::new(log_cells, prover)),
            Scheme::SokExpand { prover } => run.measure(&sok::Sok::expand(prover)),
            Scheme::SokFull { prover } => {
                let sok = sok::Sok::full(prover, run.now_ns);
                run.measure(&sok)
            }
            Scheme::HinokiF128 => run.measure(&hinoki::F128Mul::new()),
            Scheme::HinokiBlake3 => run.measure(&hinoki::Blake3Hash::new()),
            Scheme::BonsaiBlake2 => run.measure(&spend_keys::BonsaiBlake2),
            Scheme::MlDsa44 => run.measure(&spend_keys::MlDsa44),
            Scheme::SlhDsa128f => run.measure(&spend_keys::SlhDsa128f),
        }
    }
}

/// Compressions the hashing rows time in their sign step.
pub const HASH_BLOCKS: u32 = 10_000;
/// Calls the Bonsai F and two-node T rows time in their sign step.
pub const BONSAI_HASH_CALLS: u32 = 10_000;
/// Calls the Bonsai 53-node T row times in its sign step, nine compressions each.
pub const BONSAI_T53_CALLS: u32 = 1_000;

/// The step a run is about to start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Step {
    Keygen = 0,
    Sign = 1,
    Verify = 2,
}

/// Times for one operation across the iterations, in nanoseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub median_ns: u64,
    pub min_ns: u64,
    pub max_ns: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub iterations: u32,
    pub keygen: Stats,
    pub sign: Stats,
    pub verify: Stats,
    pub signature_bytes: usize,
    pub public_key_bytes: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    NoIterations,
    /// A signature the scheme just produced did not verify.
    VerifyFailed,
}

/// Fixed message the signatures cover.
const MESSAGE: [u8; 32] = *b"keystone pq signature benchmark ";

trait Bench {
    type SigningKey;
    type VerifyingKey;
    type Signature;

    fn signature_bytes(&self) -> usize;
    fn public_key_bytes(&self) -> usize;
    /// Derives a signing key from fixed seeds and computes its public key. `now_ns` is the
    /// run's clock, for schemes that time their own phases.
    fn keygen(
        &self,
        iteration: u32,
        now_ns: &mut dyn FnMut() -> u64,
    ) -> (Self::SigningKey, Self::VerifyingKey);
    fn sign(&self, key: Self::SigningKey, now_ns: &mut dyn FnMut() -> u64) -> Self::Signature;
    fn verify(&self, key: &Self::VerifyingKey, signature: &Self::Signature) -> bool;
    /// Where the last `step` spent its time, as `key=value` fields, or empty for a scheme that
    /// does not break its time down.
    fn trace(&self, _step: Step) -> String {
        String::new()
    }
    /// An untimed comparison of this iteration's key and signature with known-good output, as
    /// a log line, or `None` when the scheme has no reference for it.
    fn check(
        &self,
        _iteration: u32,
        _key: &Self::VerifyingKey,
        _signature: &Self::Signature,
    ) -> Option<String> {
        None
    }
}

/// 32 seed bytes that differ per iteration and per seed role.
fn seed(role: u8, iteration: u32) -> [u8; 32] {
    let counter = iteration.to_le_bytes();
    core::array::from_fn(|i| role ^ counter[i % 4] ^ (i as u8).wrapping_mul(29))
}

/// [`HASH_BLOCKS`] SHA-256 compressions, with the implementation 192-bit leanSphincs uses.
struct Sha256Blocks;

impl Bench for Sha256Blocks {
    type SigningKey = [u32; 8];
    type VerifyingKey = [u32; 8];
    type Signature = [u32; 8];

    fn signature_bytes(&self) -> usize {
        0
    }

    fn public_key_bytes(&self) -> usize {
        0
    }

    fn keygen(
        &self,
        _iteration: u32,
        _now_ns: &mut dyn FnMut() -> u64,
    ) -> (Self::SigningKey, Self::VerifyingKey) {
        (SHA256_IV, SHA256_IV)
    }

    fn sign(
        &self,
        mut state: Self::SigningKey,
        _now_ns: &mut dyn FnMut() -> u64,
    ) -> Self::Signature {
        let block = sha2::digest::generic_array::GenericArray::from([0x5a; 64]);
        for _ in 0..HASH_BLOCKS {
            sha2::compress256(&mut state, core::slice::from_ref(&block));
        }
        state
    }

    /// Checks the hashing actually ran, so a compiler that skipped it could not report 0.
    fn verify(&self, initial: &Self::VerifyingKey, state: &Self::Signature) -> bool {
        state != initial
    }
}

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// [`HASH_BLOCKS`] SHA-512 compressions of 128-byte blocks, with the implementation 192-bit
/// leanSphincs uses.
struct Sha512Blocks;

impl Bench for Sha512Blocks {
    type SigningKey = [u64; 8];
    type VerifyingKey = [u64; 8];
    type Signature = [u64; 8];

    fn signature_bytes(&self) -> usize {
        0
    }

    fn public_key_bytes(&self) -> usize {
        0
    }

    fn keygen(
        &self,
        _iteration: u32,
        _now_ns: &mut dyn FnMut() -> u64,
    ) -> (Self::SigningKey, Self::VerifyingKey) {
        (SHA512_IV, SHA512_IV)
    }

    fn sign(
        &self,
        mut state: Self::SigningKey,
        _now_ns: &mut dyn FnMut() -> u64,
    ) -> Self::Signature {
        let block = sha2::digest::generic_array::GenericArray::from([0x5a; 128]);
        for _ in 0..HASH_BLOCKS {
            sha2::compress512(&mut state, core::slice::from_ref(&block));
        }
        state
    }

    /// Checks the hashing actually ran, so a compiler that skipped it could not report 0.
    fn verify(&self, initial: &Self::VerifyingKey, state: &Self::Signature) -> bool {
        state != initial
    }
}

const SHA512_IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

struct Lean192 {
    config: sphincs::level192::Config,
    cache: sphincs::level192::TreeCache,
}

impl Lean192 {
    fn new(h: u8, kept: u8, recompute: u8) -> Self {
        use sphincs::level192::{Config, HashFn, Shape, TreeCache, Variant};
        let shape = Shape::Pruned { b: kept as usize };
        Self {
            config: Config::new(HashFn::Sha2, h as usize, shape, Variant::Forest),
            cache: match recompute {
                0 => TreeCache::Full,
                levels => TreeCache::Recompute {
                    levels: levels as usize,
                },
            },
        }
    }
}

impl Bench for Lean192 {
    type SigningKey = sphincs::level192::SecretKey;
    type VerifyingKey = sphincs::level192::PublicKey;
    type Signature = sphincs::level192::Signature;

    fn signature_bytes(&self) -> usize {
        self.config.sig_size()
    }

    fn public_key_bytes(&self) -> usize {
        sphincs::level192::PUB_KEY_SIZE
    }

    fn keygen(
        &self,
        iteration: u32,
        _now_ns: &mut dyn FnMut() -> u64,
    ) -> (Self::SigningKey, Self::VerifyingKey) {
        sphincs::level192::key_gen_with_cache(&self.config, &seed(8, iteration), self.cache)
    }

    fn sign(&self, key: Self::SigningKey, _now_ns: &mut dyn FnMut() -> u64) -> Self::Signature {
        sphincs::level192::sign(&key, &MESSAGE).expect("a fresh key has signatures left")
    }

    fn verify(&self, key: &Self::VerifyingKey, signature: &Self::Signature) -> bool {
        sphincs::level192::verify(&self.config, key, &MESSAGE, signature).is_ok()
    }
}

/// One scheme's run: its name for the log, and the caller's clock and callbacks.
struct Run<'a> {
    name: &'a str,
    iterations: u32,
    now_ns: &'a mut dyn FnMut() -> u64,
    progress: &'a mut dyn FnMut(Step, u32),
    log: &'a mut dyn FnMut(&str),
}

impl Run<'_> {
    fn measure<B: Bench>(&mut self, bench: &B) -> Result<Report, Error> {
        if self.iterations == 0 {
            return Err(Error::NoIterations);
        }
        let count = self.iterations as usize;
        let (mut keygen, mut sign, mut verify) = (
            Vec::with_capacity(count),
            Vec::with_capacity(count),
            Vec::with_capacity(count),
        );
        for iteration in 0..self.iterations {
            (self.progress)(Step::Keygen, iteration);
            let start = (self.now_ns)();
            let (key, public) = bench.keygen(iteration, self.now_ns);
            let elapsed = (self.now_ns)() - start;
            keygen.push(elapsed);
            self.trace(bench, Step::Keygen, iteration, elapsed);

            (self.progress)(Step::Sign, iteration);
            let start = (self.now_ns)();
            let signature = bench.sign(key, self.now_ns);
            let elapsed = (self.now_ns)() - start;
            sign.push(elapsed);
            self.trace(bench, Step::Sign, iteration, elapsed);

            (self.progress)(Step::Verify, iteration);
            let start = (self.now_ns)();
            let valid = bench.verify(&public, &signature);
            let elapsed = (self.now_ns)() - start;
            verify.push(elapsed);
            self.trace(bench, Step::Verify, iteration, elapsed);
            if let Some(line) = bench.check(iteration, &public, &signature) {
                (self.log)(&line);
            }
            if !valid {
                return Err(Error::VerifyFailed);
            }
        }
        Ok(Report {
            iterations: self.iterations,
            keygen: stats(&mut keygen),
            sign: stats(&mut sign),
            verify: stats(&mut verify),
            signature_bytes: bench.signature_bytes(),
            public_key_bytes: bench.public_key_bytes(),
        })
    }

    /// Logs one `PQTRACE` line for a step that broke its time down.
    fn trace<B: Bench>(&mut self, bench: &B, step: Step, iteration: u32, total_ns: u64) {
        let fields = bench.trace(step);
        if fields.is_empty() {
            return;
        }
        let step = match step {
            Step::Keygen => "keygen",
            Step::Sign => "sign",
            Step::Verify => "verify",
        };
        (self.log)(&format!(
            "PQTRACE {} {step} it={} total_us={} {fields}",
            self.name.replace(' ', "-"),
            iteration + 1,
            us(total_ns),
        ));
    }
}

fn us(ns: u64) -> u64 {
    ns / 1_000
}

/// Bonsai's F or T on their own, timed through the signer's code, or its bare SHA-512 core.
enum BonsaiHash {
    F,
    T { nodes: usize },
    Core,
}

impl Bench for BonsaiHash {
    type SigningKey = ();
    type VerifyingKey = ();
    type Signature = [u8; 20];

    fn signature_bytes(&self) -> usize {
        0
    }

    fn public_key_bytes(&self) -> usize {
        0
    }

    fn keygen(&self, _iteration: u32, _now_ns: &mut dyn FnMut() -> u64) -> ((), ()) {
        ((), ())
    }

    fn sign(&self, _key: (), now_ns: &mut dyn FnMut() -> u64) -> [u8; 20] {
        match self {
            BonsaiHash::F => bonsai::trace::time_f(BONSAI_HASH_CALLS, now_ns).1,
            BonsaiHash::T { nodes: 53 } => bonsai::trace::time_t(BONSAI_T53_CALLS, 53, now_ns).1,
            BonsaiHash::T { nodes } => bonsai::trace::time_t(BONSAI_HASH_CALLS, *nodes, now_ns).1,
            BonsaiHash::Core => bonsai::trace::time_sha512_core(BONSAI_HASH_CALLS, now_ns).1,
        }
    }

    /// Checks the hashing ran, as the SHA rows do: the inputs are 0x3c bytes.
    fn verify(&self, _key: &(), output: &[u8; 20]) -> bool {
        output != &[0x3c; 20]
    }
}

/// Bonsai key setup, signing and verification, traced phase by phase.
struct Bonsai {
    mode: bonsai::KeyMode,
    /// The fields of the last keygen, sign and verify, for [`Bench::trace`].
    traces: RefCell<[String; 3]>,
}

impl Bonsai {
    fn new(custody: bool) -> Self {
        Self {
            mode: if custody {
                bonsai::KeyMode::Custody
            } else {
                bonsai::KeyMode::Regular
            },
            traces: RefCell::new([String::new(), String::new(), String::new()]),
        }
    }

    fn keep(&self, step: Step, fields: String) {
        self.traces.borrow_mut()[step as usize] = fields;
    }
}

/// Bonsai's hash counters since the last reset, as `key=value` fields.
fn bonsai_counts() -> String {
    let c = bonsai::trace::counts();
    format!(
        "F={} T={} Tblk={} dig={} msg={}",
        c.f, c.t, c.t_blocks, c.digits, c.message_digests
    )
}

/// Bonsai's 20-byte seeds, from the same fixed seeds as the other schemes.
fn bonsai_seed(role: u8, iteration: u32) -> [u8; 20] {
    seed(role, iteration)[..20]
        .try_into()
        .expect("32 seed bytes hold 20")
}

impl Bench for Bonsai {
    type SigningKey = bonsai::SigningKey;
    type VerifyingKey = [u8; bonsai::PUBLIC_KEY_BYTES];
    type Signature = [u8; bonsai::SIGNATURE_BYTES];

    fn signature_bytes(&self) -> usize {
        bonsai::SIGNATURE_BYTES
    }

    fn public_key_bytes(&self) -> usize {
        bonsai::PUBLIC_KEY_BYTES
    }

    fn keygen(
        &self,
        iteration: u32,
        now_ns: &mut dyn FnMut() -> u64,
    ) -> (Self::SigningKey, Self::VerifyingKey) {
        bonsai::trace::reset();
        let (key, trace) = bonsai::SigningKey::from_seeds_traced(
            self.mode,
            bonsai_seed(9, iteration),
            bonsai_seed(10, iteration),
            bonsai_seed(11, iteration),
            now_ns,
        );
        let top = trace.top;
        let phases = trace.secrets_ns + top.leaves_ns + top.merkle_ns + top.pruned_ns;
        self.keep(
            Step::Keygen,
            format!(
                "secrets_us={} leaves_us={} merkle_us={} pruned_us={} phases_us={} {}",
                us(trace.secrets_ns),
                us(top.leaves_ns),
                us(top.merkle_ns),
                us(top.pruned_ns),
                us(phases),
                bonsai_counts(),
            ),
        );
        let public = key.public_key();
        (key, public)
    }

    fn sign(&self, key: Self::SigningKey, now_ns: &mut dyn FnMut() -> u64) -> Self::Signature {
        bonsai::trace::reset();
        let (signature, t) = key.sign_traced(&MESSAGE, now_ns);
        let mut fields = format!(
            "rand_us={} rand_tries={} fors_us={}",
            us(t.randomizer_ns),
            t.randomizer_tries,
            us(t.fors_ns)
        );
        let mut phases = t.randomizer_ns + t.fors_ns + t.paths_ns;
        for layer in 0..3 {
            fields += &format!(
                " w{layer}_search_us={} w{layer}_tries={} w{layer}_chain_us={}",
                us(t.wots_search_ns[layer]),
                t.wots_tries[layer],
                us(t.wots_chains_ns[layer]),
            );
            phases += t.wots_search_ns[layer] + t.wots_chains_ns[layer];
            if let Some(tree) = t.lower_trees.get(layer) {
                fields += &format!(
                    " t{layer}_leaves_us={} t{layer}_merkle_us={} t{layer}_pruned_us={}",
                    us(tree.leaves_ns),
                    us(tree.merkle_ns),
                    us(tree.pruned_ns),
                );
                phases += tree.leaves_ns + tree.merkle_ns + tree.pruned_ns;
            }
        }
        fields += &format!(
            " paths_us={} phases_us={} {}",
            us(t.paths_ns),
            us(phases),
            bonsai_counts()
        );
        self.keep(Step::Sign, fields);
        signature
    }

    fn verify(&self, key: &Self::VerifyingKey, signature: &Self::Signature) -> bool {
        bonsai::trace::reset();
        let valid = bonsai::verify(key, &MESSAGE, signature);
        self.keep(Step::Verify, bonsai_counts());
        valid
    }

    /// The fields kept by the last `step`. The run's total is in the line already, so the time
    /// outside the timed phases is `total_us - phases_us`.
    fn trace(&self, step: Step) -> String {
        core::mem::take(&mut self.traces.borrow_mut()[step as usize])
    }

    /// Compares a regular key's first iteration with the reference signer's output for the
    /// bench seeds and message (computed on the host from Bonsai `d5fe969`), so every run also
    /// shows the device produced the same bytes.
    fn check(
        &self,
        iteration: u32,
        key: &Self::VerifyingKey,
        signature: &Self::Signature,
    ) -> Option<String> {
        if iteration != 0 || self.mode != bonsai::KeyMode::Regular {
            return None;
        }
        let pk = hex(key);
        let sig = hex(&sha2::Sha256::digest(signature));
        let verdict = |same: bool| if same { "ok" } else { "MISMATCH" };
        Some(format!(
            "PQCHECK bonsai-regular it=1 pk={} sig={} sig_sha256={sig}",
            verdict(pk == REGULAR_FIXTURE_PK),
            verdict(sig == REGULAR_FIXTURE_SIG_SHA256),
        ))
    }
}

/// The public key of iteration 0 of a regular key from the bench seeds.
const REGULAR_FIXTURE_PK: &str =
    "0b16315c7f9aa5c0e30e293457729db8dbe6012c7503e69212ef7735ef42d112fa20f9926e454bff";
/// SHA-256 of iteration 0's signature of [`MESSAGE`] under that key.
const REGULAR_FIXTURE_SIG_SHA256: &str =
    "e1063f5d6ddf94197931f53cbaf7e92c2a96c1cc640737994d2db55829835de3";

/// Lowercase hex of `bytes`.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn stats(samples: &mut [u64]) -> Stats {
    samples.sort_unstable();
    let middle = samples.len() / 2;
    let median_ns = if samples.len() % 2 == 0 {
        (samples[middle - 1] + samples[middle]) / 2
    } else {
        samples[middle]
    };
    Stats {
        median_ns,
        min_ns: samples[0],
        max_ns: samples[samples.len() - 1],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A clock that advances 1 µs per reading, so every step takes 1 µs.
    fn fake_clock() -> impl FnMut() -> u64 {
        let mut ticks = 0;
        move || {
            ticks += 1_000;
            ticks
        }
    }

    #[test]
    fn every_scheme_signs_and_verifies() {
        for scheme in Scheme::ALL {
            // A custody key builds 65,536 one-time keys and the proofs are slow without
            // optimizations, so one round of those is enough.
            let iterations = if scheme == (Scheme::Bonsai { custody: true }) || scheme.is_proof() {
                1
            } else {
                2
            };
            let mut steps = Vec::new();
            let mut lines = Vec::new();
            let report = scheme
                .run(
                    iterations,
                    &mut fake_clock(),
                    &mut |step, iteration| steps.push((step, iteration)),
                    &mut |line| lines.push(String::from(line)),
                )
                .unwrap();
            assert_eq!(report.iterations, iterations, "{:?}", scheme.name());
            // Schemes that time their own phases read the clock inside the step as well.
            assert!(report.sign.median_ns >= 1_000, "{:?}", scheme.name());
            assert_eq!(steps.len(), 3 * iterations as usize, "{:?}", scheme.name());
            assert_eq!(
                steps[3 * iterations as usize - 2],
                (Step::Sign, iterations - 1),
                "{:?}",
                scheme.name()
            );
            if matches!(scheme, Scheme::Bonsai { .. }) {
                let traces = lines
                    .iter()
                    .filter(|line| line.starts_with("PQTRACE bonsai-"));
                assert_eq!(
                    traces.count(),
                    3 * iterations as usize,
                    "{:?}",
                    scheme.name()
                );
                // A regular key's first iteration is also checked against the reference output.
                let checks: Vec<_> = lines
                    .iter()
                    .filter(|line| line.starts_with("PQCHECK"))
                    .collect();
                if scheme == (Scheme::Bonsai { custody: false }) {
                    assert_eq!(checks.len(), 1);
                    assert!(checks[0].contains(" pk=ok sig=ok "), "{}", checks[0]);
                } else {
                    assert!(checks.is_empty());
                }
            } else if scheme.is_proof() {
                // One line for the prove step, with the proof's size and, from the low-memory
                // prover, its phases. The full statement also logs its table build at keygen.
                let tables = matches!(scheme, Scheme::SokFull { .. });
                assert_eq!(lines.len(), 1 + usize::from(tables), "{:?}", scheme.name());
                let sign = lines.last().expect("the prove step logs a line");
                assert!(sign.contains(" sign ") && sign.contains("proof_bytes="));
                let lowmem = scheme.name().to_str().is_ok_and(|n| n.contains("lowmem"));
                assert_eq!(sign.contains(" phases_us="), lowmem, "{sign}");
                assert_eq!(lines[0].contains(" tables_us="), tables, "{}", lines[0]);
                assert!(report.signature_bytes > 0, "{:?}", scheme.name());
            } else {
                assert!(lines.is_empty(), "{:?}", scheme.name());
            }
        }
    }

    #[test]
    fn bonsai_sign_trace_names_every_phase() {
        let mut lines = Vec::new();
        Scheme::Bonsai { custody: false }
            .run(1, &mut fake_clock(), &mut |_, _| {}, &mut |line| {
                lines.push(String::from(line))
            })
            .unwrap();
        let sign = lines.iter().find(|line| line.contains(" sign ")).unwrap();
        for field in [
            "rand_tries=",
            "fors_us=",
            "w0_tries=",
            "t0_leaves_us=",
            "t1_merkle_us=",
            "w2_chain_us=",
            "paths_us=",
            "phases_us=",
            "F=",
            "Tblk=",
        ] {
            assert!(sign.contains(field), "{field} missing from {sign}");
        }
        // The top layer's tree is prepared at key setup, so it has no rebuild fields.
        assert!(!sign.contains("t2_"));
    }

    #[test]
    fn lean192_sizes_match_the_encodings() {
        for scheme in Scheme::ALL {
            let Scheme::Lean192 { h, kept, recompute } = scheme else {
                continue;
            };
            let bench = Lean192::new(h, kept, recompute);
            let (key, public) = bench.keygen(0, &mut fake_clock());
            assert_eq!(public.to_bytes().len(), 48, "{:?}", scheme.name());
            let signature = bench.sign(key, &mut fake_clock()).to_bytes();
            assert_eq!(
                signature.len(),
                bench.signature_bytes(),
                "{:?}",
                scheme.name()
            );
        }
    }

    #[test]
    fn every_scheme_has_its_own_name() {
        for (i, a) in Scheme::ALL.iter().enumerate() {
            assert_ne!(a.name(), c"lean192 (unlisted)");
            for b in &Scheme::ALL[i + 1..] {
                assert_ne!(a.name(), b.name());
            }
        }
    }

    #[test]
    fn median_of_even_count_averages_the_middle_pair() {
        assert_eq!(stats(&mut [4, 1, 3, 2]).median_ns, 2);
        assert_eq!(stats(&mut [5, 1, 3]).median_ns, 3);
    }
}
