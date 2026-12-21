//! The device hooks the ported Hinoki prover (`hinoki_prover`) calls: its constant-time
//! multiplies, the memory its BitZ row-image cache may take, and its schedule frames. They are
//! the Keystone bench's (`pq_bench`'s `hinoki` module), without its timing rows.

use alloc::vec::Vec;

/// A 32-by-32-bit carry-less multiply in constant time, as in BearSSL's `ghash_ctmul`. Each
/// operand splits into four lanes of every fourth bit. The integer product of two lanes sums at
/// most eight terms per bit, so its carries never reach the lane's next bit.
#[cfg(not(target_arch = "arm"))]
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

/// A 64-by-64-bit carry-less multiply from three [`bmul32`] calls (Karatsuba).
#[cfg(not(target_arch = "arm"))]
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
    /// [`clmul64`] in Thumb assembly, about twice as fast on the Cortex-M4: see
    /// `clmul64_thumb.s`.
    fn pq_bench_clmul64(a: u64, b: u64) -> u128;
    /// [`f128_mul`] in Thumb assembly, with no Rust between its three carry-less multiplies.
    fn pq_bench_f128_mul(a_lo: u64, a_hi: u64, b_lo: u64, b_hi: u64) -> u128;
}

/// The constant-time 64-bit carry-less multiply the prover's binary field uses: the assembly
/// one on the device, [`clmul64_rust`] elsewhere.
#[inline(always)]
pub(crate) fn clmul64(a: u64, b: u64) -> u128 {
    // SAFETY: `pq_bench_clmul64` follows the AAPCS and touches no memory but its own stack frame.
    #[cfg(target_arch = "arm")]
    let product = unsafe { pq_bench_clmul64(a, b) };
    #[cfg(not(target_arch = "arm"))]
    let product = clmul64_rust(a, b);
    product
}

/// Multiplies in GF(2^128) modulo X^128 + X^7 + X^2 + X + 1 in constant time, as Hinoki's
/// `binary_field::F128` does: the assembly one on the device, Karatsuba around [`clmul64`]
/// elsewhere.
#[inline(always)]
pub(crate) fn f128_mul(a: u128, b: u128) -> u128 {
    // SAFETY: `pq_bench_f128_mul` follows the AAPCS and touches no memory but its own stack frame
    // and its stack arguments.
    #[cfg(target_arch = "arm")]
    let product =
        unsafe { pq_bench_f128_mul(a as u64, (a >> 64) as u64, b as u64, (b >> 64) as u64) };
    #[cfg(not(target_arch = "arm"))]
    let product = {
        let (a0, a1) = (a as u64, (a >> 64) as u64);
        let (b0, b1) = (b as u64, (b >> 64) as u64);
        let (low, high) = (clmul64(a0, b0), clmul64(a1, b1));
        let cross = clmul64(a0 ^ a1, b0 ^ b1) ^ low ^ high;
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
    };
    product
}

/// Room BitZ's GKR still needs once its row-image cache is built: it grew 1.71 MB past that
/// point on the host, and heap headers and fragmentation take more on the device.
const IMAGE_CACHE_RESERVE: usize = 2304 << 10;

/// Empty buffers for BitZ's row-image cache, for up to `bytes` of images. The first is the
/// memory the schedule frames held, which they lend while the prover isn't walking the
/// schedule. The second is the largest free heap block less [`IMAGE_CACHE_RESERVE`], so a
/// block that size cannot starve the GKR. A host takes no new memory, so its peak stays the
/// device's.
pub(crate) fn image_cache_buffers(bytes: usize) -> Vec<Vec<u128>> {
    let mut buffers: Vec<Vec<u128>> = crate::schedule::lend_memory().into_iter().collect();
    let lent = buffers
        .iter()
        .map(|buffer| buffer.capacity() * 16)
        .sum::<usize>();
    let free = crate::platform().largest_free_block();
    let words = free
        .saturating_sub(IMAGE_CACHE_RESERVE)
        .min(bytes.saturating_sub(lent))
        / 16;
    if words > 0 {
        buffers.push(Vec::with_capacity(words));
    }
    buffers
}

pub(crate) use crate::schedule::with_schedule_frame;
