//! The two operations that dominate a Hinoki proof, timed on the device: multiplying in
//! Hinoki's binary field GF(2^128), and hashing with BLAKE3.
//!
//! Hinoki is the proof system of the Ironwood JoinSplit (zcash/halo2's `plonk/hinoki`). On a Mac,
//! one Hinoki proof of a hardware wallet's key binding does 12.6M field products, 10.1M
//! reductions, about 13 MB of hashing and about 350k grinding tries. The Cortex-M4 has no
//! carry-less multiply instruction, so the field rows use the constant-time software multiply a
//! device prover would need. The witness is secret, so a faster variable-time one is not an
//! option.

use alloc::{format, string::String, vec::Vec};
use core::cell::RefCell;
use core::hint::black_box;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::{Bench, Step};

/// Field multiplies the F128 row's sign step chains.
pub const F128_MULS: u32 = 10_000;
/// Calls each part the F128 row's keygen step times.
const PART_CALLS: u32 = 10_000;
/// Field elements in each heap table the F128 row's keygen step streams: 256 KB, far more than
/// any cache, as Hinoki's sumcheck and GKR tables are.
const TABLE_LEN: usize = 16_384;
/// 1 KB hashes the BLAKE3 row's sign step chains.
pub const BLAKE3_HASHES: u32 = 1_000;
/// Calls each hash shape the BLAKE3 row's keygen step times.
const SHAPE_CALLS: u32 = 1_000;

const START: u128 = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210;
const FACTOR: u128 = 0x0f1e_2d3c_4b5a_6978_8796_a5b4_c3d2_e1f0;
const STEP: u128 = 0x5a5a;
/// `START * FACTOR`, from Hinoki's own `F128` at halo2 0534936622.
const KAT_MUL: u128 = 0x7f29_84f7_8496_7f5a_7b88_1bf2_b700_d768;
/// `x = x * FACTOR + STEP`, [`F128_MULS`] times from `START`, from Hinoki's own `F128`.
const KAT_CHAIN: u128 = 0x6593_a401_6203_2f85_9d78_04e3_818b_a9e2;
/// The low 64-bit halves of `START` and `FACTOR`, multiplied by Hinoki's `carryless_portable`.
const KAT_CLMUL: u128 = 0x7de4_ace8_0e2c_df20_5dc4_8cc8_2e0c_ff00;

/// A 32-by-32-bit carry-less multiply in constant time, as in BearSSL's `ghash_ctmul`. Each
/// operand splits into four lanes of every fourth bit. The integer product of two lanes sums at
/// most eight terms per bit, so its carries never reach the lane's next bit.
#[inline(always)]
fn bmul32(x: u32, y: u32) -> u64 {
    let lanes = |v: u32| -> [u32; 4] { core::array::from_fn(|i| v & (0x1111_1111 << i)) };
    let [x0, x1, x2, x3] = lanes(x);
    let [y0, y1, y2, y3] = lanes(y);
    let mul = |a: u32, b: u32| u64::from(a) * u64::from(b);
    const LANE: u64 = 0x1111_1111_1111_1111;
    ((mul(x0, y0) ^ mul(x1, y3) ^ mul(x2, y2) ^ mul(x3, y1)) & LANE)
        | ((mul(x0, y1) ^ mul(x1, y0) ^ mul(x2, y3) ^ mul(x3, y2)) & (LANE << 1))
        | ((mul(x0, y2) ^ mul(x1, y1) ^ mul(x2, y0) ^ mul(x3, y3)) & (LANE << 2))
        | ((mul(x0, y3) ^ mul(x1, y2) ^ mul(x2, y1) ^ mul(x3, y0)) & (LANE << 3))
}

/// A 64-by-64-bit carry-less multiply from three [`bmul32`] calls (Karatsuba). It stays out of
/// line: inlined into every field product, it made the prover's hot loops far bigger than the
/// device's 32 KB flash cache, and they ran about three times slower than their instructions.
#[inline(never)]
fn clmul64_rust(a: u64, b: u64) -> u128 {
    let (a0, a1) = (a as u32, (a >> 32) as u32);
    let (b0, b1) = (b as u32, (b >> 32) as u32);
    let low = bmul32(a0, b0);
    let high = bmul32(a1, b1);
    let middle = bmul32(a0 ^ a1, b0 ^ b1) ^ low ^ high;
    u128::from(low) ^ (u128::from(middle) << 32) ^ (u128::from(high) << 64)
}

#[cfg(target_arch = "arm")]
core::arch::global_asm!(include_str!("clmul64_thumb.s"), options(raw));

#[cfg(target_arch = "arm")]
extern "C" {
    /// [`clmul64_rust`] in Thumb assembly, about twice as fast on the Cortex-M4: see
    /// `clmul64_thumb.s`.
    fn pq_bench_clmul64(a: u64, b: u64) -> u128;
    /// [`mul_rust`] in Thumb assembly, with no Rust between its three carry-less multiplies.
    fn pq_bench_f128_mul(a_lo: u64, a_hi: u64, b_lo: u64, b_hi: u64) -> u128;
}

/// The constant-time 64-bit carry-less multiply the device build of the Hinoki prover
/// (`hinoki_prover`) uses: the assembly one on the device, [`clmul64_rust`] elsewhere.
#[inline(always)]
pub(crate) fn clmul64(a: u64, b: u64) -> u128 {
    // SAFETY: `pq_bench_clmul64` follows the AAPCS and touches no memory but its own stack frame.
    #[cfg(target_arch = "arm")]
    let product = unsafe { pq_bench_clmul64(a, b) };
    #[cfg(not(target_arch = "arm"))]
    let product = clmul64_rust(a, b);
    product
}

/// Room the binding prover's BitZ GKR still needs once its row-image cache is built: it grew
/// 1.71 MB past that point on the host, and heap headers and fragmentation take more here.
const IMAGE_CACHE_RESERVE: usize = 2304 << 10;

/// The largest free heap block when the row-image cache was last sized, and the bytes it got, for
/// the binding row's sign trace.
pub(crate) static IMAGE_CACHE_FREE: AtomicUsize = AtomicUsize::new(0);
pub(crate) static IMAGE_CACHE_BYTES: AtomicUsize = AtomicUsize::new(0);

#[cfg(target_arch = "arm")]
extern "C" {
    /// The largest block the Rust heap can allocate now, or 0 when the bench heap is on-chip.
    fn pq_bench_heap_largest_free() -> usize;
}

pub(crate) use crate::hinoki_binding::with_schedule_frame;

/// Empty buffers for the Hinoki prover's BitZ row-image cache, for up to `bytes` of images, read
/// by its device build. The first is the memory the binding row's schedule frames held, which it
/// lends while the prover isn't walking the schedule. On a device the second is the largest free
/// heap block less [`IMAGE_CACHE_RESERVE`], so a block that size cannot starve the GKR. Host
/// builds take no new memory, so their heap peaks stay the device prover's.
pub(crate) fn image_cache_buffers(bytes: usize) -> Vec<Vec<u128>> {
    let mut buffers: Vec<Vec<u128>> = crate::hinoki_binding::lend_schedule_memory()
        .into_iter()
        .collect();
    let lent = buffers
        .iter()
        .map(|buffer| buffer.capacity() * 16)
        .sum::<usize>();
    // SAFETY: the C function only walks the heap's free list with the scheduler suspended.
    #[cfg(target_arch = "arm")]
    let free = unsafe { pq_bench_heap_largest_free() };
    #[cfg(not(target_arch = "arm"))]
    let free: usize = 0;
    let words = free
        .saturating_sub(IMAGE_CACHE_RESERVE)
        .min(bytes.saturating_sub(lent))
        / 16;
    if words > 0 {
        buffers.push(Vec::with_capacity(words));
    }
    IMAGE_CACHE_FREE.store(free, Ordering::Relaxed);
    IMAGE_CACHE_BYTES.store(lent + words * 16, Ordering::Relaxed);
    buffers
}

/// Hinoki's own portable carry-less multiply, `carryless_portable` from halo2's
/// `plonk/hinoki/binary_field.rs` at 0534936622, unchanged. Hinoki compiles it for targets
/// without PMULL or PCLMULQDQ, such as this one.
#[inline(never)]
#[allow(clippy::precedence)] // Kept as Hinoki writes it.
fn clmul64_hinoki(a: u64, b: u64) -> u128 {
    let [a0, a1, a2, a3] = core::array::from_fn(|i| u128::from(a & (0x1111_1111_1111_1110 << i)));
    let [b0, b1, b2, b3] = core::array::from_fn(|i| u128::from(b & (0x1111_1111_1111_1111 << i)));
    const LANE: u128 = 0x1111_1111_1111_1111_1111_1111_1111_1111;
    let low = (0..4).fold(0, |product, i| {
        product ^ ((u128::from(b) << i) & 0u128.wrapping_sub(u128::from((a >> i) & 1)))
    });
    low ^ ((a0 * b0 ^ a1 * b3 ^ a2 * b2 ^ a3 * b1) & LANE)
        ^ ((a0 * b1 ^ a1 * b0 ^ a2 * b3 ^ a3 * b2) & (LANE << 1))
        ^ ((a0 * b2 ^ a1 * b1 ^ a2 * b0 ^ a3 * b3) & (LANE << 2))
        ^ ((a0 * b3 ^ a1 * b2 ^ a2 * b1 ^ a3 * b0) & (LANE << 3))
}

/// The three Karatsuba parts of a 128-by-128-bit carry-less product, as Hinoki's
/// `product_parts`. Hinoki's dot products add these up and reduce once per sum.
#[inline(always)]
fn product(left: u128, right: u128) -> [u128; 3] {
    let (a, b) = (left as u64, (left >> 64) as u64);
    let (c, d) = (right as u64, (right >> 64) as u64);
    [clmul64(a, c), clmul64(a ^ b, c ^ d), clmul64(b, d)]
}

/// Combines a product's parts and reduces it modulo X^128 + X^7 + X^2 + X + 1, as Hinoki's
/// portable `reduce_product` and `reduce`.
#[inline(always)]
fn reduce([low, middle, high]: [u128; 3]) -> u128 {
    let cross = middle ^ low ^ high;
    let (low, high) = (low ^ (cross << 64), high ^ (cross >> 64));
    let spill = (high >> 127) ^ (high >> 126) ^ (high >> 121);
    low ^ high
        ^ (high << 1)
        ^ (high << 2)
        ^ (high << 7)
        ^ spill
        ^ (spill << 1)
        ^ (spill << 2)
        ^ (spill << 7)
}

/// A field multiply in constant time, in Rust around [`clmul64`].
#[inline(always)]
fn mul_rust(a: u128, b: u128) -> u128 {
    reduce(product(a, b))
}

/// Hinoki's GF(2^128) multiply in constant time, for the F128 row and the device build of the
/// Hinoki prover (`binary_field::F128`'s `Mul`): the assembly one on the device, [`mul_rust`]
/// elsewhere.
#[inline(always)]
pub(crate) fn f128_mul(a: u128, b: u128) -> u128 {
    // SAFETY: `pq_bench_f128_mul` follows the AAPCS and touches no memory but its own stack frame
    // and its stack arguments.
    #[cfg(target_arch = "arm")]
    let product =
        unsafe { pq_bench_f128_mul(a as u64, (a >> 64) as u64, b as u64, (b >> 64) as u64) };
    #[cfg(not(target_arch = "arm"))]
    let product = mul_rust(a, b);
    product
}

/// A field multiply by shift and add, one bit of `b` at a time, for checking [`f128_mul`].
fn mul_reference(mut a: u128, b: u128) -> u128 {
    let mut product = 0;
    for i in 0..128 {
        if (b >> i) & 1 == 1 {
            product ^= a;
        }
        a = (a << 1) ^ if a >> 127 == 1 { 0x87 } else { 0 };
    }
    product
}

/// Hinoki's GF(2^128) multiply. The sign step chains [`F128_MULS`] multiplies, so the screen
/// shows the time of one. The keygen step times the parts and logs them as one `PQTRACE` line,
/// in nanoseconds per call: the whole multiply, the same in Rust around [`clmul64`], the product
/// alone, the reduction alone, one 64-bit carry-less multiply, and for comparison the Rust one it
/// replaces on the device and Hinoki's own portable one. It then streams two heap tables, which are in PSRAM on the device, the way Hinoki's
/// sumcheck and GKR do: a dot product that sums products and reduces once (per pair), and a fold
/// that halves a table in place (per output).
pub(crate) struct F128Mul {
    parts: RefCell<String>,
}

impl F128Mul {
    pub(crate) fn new() -> Self {
        Self {
            parts: RefCell::new(String::new()),
        }
    }
}

impl Bench for F128Mul {
    type SigningKey = ();
    type VerifyingKey = ();
    type Signature = u128;

    fn signature_bytes(&self) -> usize {
        0
    }

    fn public_key_bytes(&self) -> usize {
        0
    }

    fn keygen(&self, _iteration: u32, now_ns: &mut dyn FnMut() -> u64) -> ((), ()) {
        let factor = black_box(FACTOR);
        let mut x = black_box(START);
        let mut per_call = |part: &mut dyn FnMut(u128) -> u128| {
            let start = now_ns();
            for _ in 0..PART_CALLS {
                x = part(x);
            }
            (now_ns() - start) / u64::from(PART_CALLS)
        };
        let mul_ns = per_call(&mut |x| f128_mul(x, factor));
        let mul_rust_ns = per_call(&mut |x| mul_rust(x, factor));
        let product_ns = per_call(&mut |x| {
            let [low, middle, high] = product(x, factor);
            x ^ low ^ middle ^ high
        });
        let reduce_ns = per_call(&mut |x| reduce([x, factor, x ^ STEP]));
        let clmul64_ns = per_call(&mut |x| x ^ clmul64(x as u64, factor as u64));
        let clmul64_rust_ns = per_call(&mut |x| x ^ clmul64_rust(x as u64, factor as u64));
        let clmul64_hinoki_ns = per_call(&mut |x| x ^ clmul64_hinoki(x as u64, factor as u64));

        let table = |seed: u128| -> Vec<u128> {
            let mut value = seed;
            (0..TABLE_LEN)
                .map(|_| {
                    value = value.rotate_left(17) ^ value.wrapping_mul(0x9e37_79b9_7f4a_7c15);
                    value
                })
                .collect()
        };
        let (mut left, right) = (table(x), table(factor));
        let start = now_ns();
        let mut sum = [0u128; 3];
        for (&a, &b) in left.iter().zip(&right) {
            for (part, value) in sum.iter_mut().zip(product(a, b)) {
                *part ^= value;
            }
        }
        x ^= reduce(sum);
        let dot_psram_ns = (now_ns() - start) / TABLE_LEN as u64;
        let start = now_ns();
        for i in 0..TABLE_LEN / 2 {
            let (even, odd) = (left[2 * i], left[2 * i + 1]);
            left[i] = even ^ f128_mul(factor, even ^ odd);
        }
        let fold_psram_ns = (now_ns() - start) / (TABLE_LEN / 2) as u64;
        black_box((x, &left));
        *self.parts.borrow_mut() = format!(
            "mul_ns={mul_ns} mul_rust_ns={mul_rust_ns} \
             product_ns={product_ns} reduce_ns={reduce_ns} clmul64_ns={clmul64_ns} \
             clmul64_rust_ns={clmul64_rust_ns} clmul64_hinoki_ns={clmul64_hinoki_ns} \
             dot_psram_ns={dot_psram_ns} \
             fold_psram_ns={fold_psram_ns}"
        );
        ((), ())
    }

    fn sign(&self, _key: (), _now_ns: &mut dyn FnMut() -> u64) -> u128 {
        let factor = black_box(FACTOR);
        let mut x = black_box(START);
        for _ in 0..F128_MULS {
            x = f128_mul(x, factor) ^ STEP;
        }
        x
    }

    /// Checks the chain and both multiplies against Hinoki's own output, the multiply against the
    /// field's definition, and the carry-less multiplies against Hinoki's.
    fn verify(&self, _key: &(), chain: &u128) -> bool {
        let (a, b) = (START as u64, FACTOR as u64);
        *chain == KAT_CHAIN
            && f128_mul(START, FACTOR) == KAT_MUL
            && mul_rust(START, FACTOR) == KAT_MUL
            && mul_reference(START, FACTOR) == KAT_MUL
            && clmul64(a, b) == KAT_CLMUL
            && clmul64_rust(a, b) == KAT_CLMUL
            && clmul64_hinoki(a, b) == KAT_CLMUL
    }

    fn trace(&self, step: Step) -> String {
        match step {
            Step::Keygen => self.parts.borrow().clone(),
            Step::Sign | Step::Verify => String::new(),
        }
    }
}

/// The derive-key context of Hinoki's grinding hash.
const WORK_CONTEXT: &str = "zcash/halo2-blake3-bitz/work/v1";
/// The digest of the BLAKE3 row's chain of [`BLAKE3_HASHES`] 1 KB hashes.
const KAT_BLAKE3_CHAIN: [u8; 32] =
    hex32(b"fd3cc972673ce8f03eb6728f830513d6d5be0539b800321984789212090fd425");

/// Parses 64 hex digits, for known answers.
const fn hex32(hex: &[u8; 64]) -> [u8; 32] {
    const fn digit(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => panic!("not a lowercase hex digit"),
        }
    }
    let mut out = [0; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = digit(hex[2 * i]) << 4 | digit(hex[2 * i + 1]);
        i += 1;
    }
    out
}

/// BLAKE3 as Hinoki uses it. The sign step chains [`BLAKE3_HASHES`] hashes of 1 KB, so the
/// screen shows the throughput. The keygen step times the shapes a Hinoki proof hashes most and
/// logs them as one `PQTRACE` line, in nanoseconds per call: a Merkle node (a keyed hash of two
/// 32-byte children), a commitment leaf (a cloned keyed hasher over a 32-byte salt and a 256-byte
/// row of 16 field elements) and a grinding try (a cloned derive-key hasher over an 8-byte nonce).
pub(crate) struct Blake3Hash {
    shapes: RefCell<String>,
}

impl Blake3Hash {
    pub(crate) fn new() -> Self {
        Self {
            shapes: RefCell::new(String::new()),
        }
    }
}

/// Hashes `buf` [`BLAKE3_HASHES`] times, each time over the previous digest in its first 32
/// bytes.
fn blake3_chain(buf: &mut [u8; 1024]) -> [u8; 32] {
    let mut digest = [0; 32];
    for _ in 0..BLAKE3_HASHES {
        digest = *blake3::hash(buf).as_bytes();
        buf[..32].copy_from_slice(&digest);
    }
    digest
}

impl Bench for Blake3Hash {
    type SigningKey = ();
    type VerifyingKey = ();
    type Signature = [u8; 32];

    fn signature_bytes(&self) -> usize {
        0
    }

    fn public_key_bytes(&self) -> usize {
        0
    }

    fn keygen(&self, _iteration: u32, now_ns: &mut dyn FnMut() -> u64) -> ((), ()) {
        let key = black_box([0x42; 32]);
        let mut digest = [0u8; 32];
        let mut per_call = |shape: &mut dyn FnMut(&[u8; 32]) -> [u8; 32]| {
            let start = now_ns();
            for _ in 0..SHAPE_CALLS {
                digest = shape(&digest);
            }
            (now_ns() - start) / u64::from(SHAPE_CALLS)
        };
        let node_ns = per_call(&mut |child| {
            let mut children = [0x17; 64];
            children[..32].copy_from_slice(child);
            *blake3::keyed_hash(&key, &children).as_bytes()
        });
        let leaf_hasher = blake3::Hasher::new_keyed(&key);
        let row = black_box([0x3c; 256]);
        let leaf_ns = per_call(&mut |salt| {
            *leaf_hasher
                .clone()
                .update(salt)
                .update(&row)
                .finalize()
                .as_bytes()
        });
        let mut work = blake3::Hasher::new_derive_key(WORK_CONTEXT);
        work.update(&[0x24; 32]);
        let mut nonce = 0u64;
        let grind_ns = per_call(&mut |previous| {
            nonce += 1;
            let try_digest = *work
                .clone()
                .update(&nonce.to_le_bytes())
                .finalize()
                .as_bytes();
            core::array::from_fn(|i| previous[i] ^ try_digest[i])
        });
        black_box(digest);
        *self.shapes.borrow_mut() =
            format!("node_ns={node_ns} leaf_ns={leaf_ns} grind_try_ns={grind_ns}");
        ((), ())
    }

    fn sign(&self, _key: (), _now_ns: &mut dyn FnMut() -> u64) -> [u8; 32] {
        blake3_chain(&mut black_box([0x5a; 1024]))
    }

    /// Checks the chain against the host's BLAKE3.
    fn verify(&self, _key: &(), digest: &[u8; 32]) -> bool {
        *digest == KAT_BLAKE3_CHAIN
    }

    fn trace(&self, step: Step) -> String {
        match step {
            Step::Keygen => self.shapes.borrow().clone(),
            Step::Sign | Step::Verify => String::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The constant-time multiply matches the field's definition and Hinoki's output.
    #[test]
    fn f128_multiply_matches_hinoki() {
        let bench = F128Mul::new();
        let chain = bench.sign((), &mut || 0);
        assert!(bench.verify(&(), &chain));
        let mut x = START;
        for i in 0..1_000u128 {
            let y = x.rotate_left(37) ^ i.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            assert_eq!(f128_mul(x, y), mul_reference(x, y));
            assert_eq!(
                clmul64(x as u64, y as u64),
                clmul64_hinoki(x as u64, y as u64)
            );
            x = f128_mul(x, y) ^ i;
        }
    }

    /// The BLAKE3 row's known answer matches the host's BLAKE3.
    #[test]
    fn blake3_chain_matches_known_answer() {
        assert_eq!(blake3_chain(&mut [0x5a; 1024]), KAT_BLAKE3_CHAIN);
    }
}
