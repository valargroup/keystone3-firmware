//! What the device lends Hinoki's low-memory prover beyond its random number generator: its
//! constant-time field multiplies and the memory its BitZ row-image cache may take.

use alloc::vec::Vec;

// halo2 links `halo2_hinoki_clmul64` and `halo2_hinoki_f128_mul` from the firmware on a 32-bit
// Arm build without std. These are the Keystone bench's, about twice as fast on the Cortex-M4
// as halo2's portable multiply.
#[cfg(target_arch = "arm")]
core::arch::global_asm!(include_str!("clmul64_thumb.s"), options(raw));

/// Room BitZ's GKR still needs once its row-image cache is built: it grew 1.71 MB past that
/// point on the host, and heap headers and fragmentation take more on the device.
const IMAGE_CACHE_RESERVE: usize = 2304 << 10;

/// An empty buffer for BitZ's row-image cache, for up to `bytes` of images: the largest free
/// heap block less [`IMAGE_CACHE_RESERVE`], so a block that size cannot starve the GKR. A
/// host takes none, so its peak stays the device's.
pub(crate) fn image_cache_buffers(bytes: usize) -> Vec<Vec<u128>> {
    let free = crate::platform().largest_free_block();
    let words = free.saturating_sub(IMAGE_CACHE_RESERVE).min(bytes) / 16;
    if words == 0 {
        return Vec::new();
    }
    alloc::vec![Vec::with_capacity(words)]
}
