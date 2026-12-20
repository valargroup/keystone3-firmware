//! A bench-only copy of Bonsai (zpq-blake2-160 0.4.0) with the parameters of the 128-bit
//! "W312" profile from the #pq thread on 2026-12-20: 16-byte nodes, two layers of heights 9 and
//! 11 with no pruning, 12 FORS trees of height 12, and one-time signatures with one-bit digits
//! (128 chains) that sum to 81. The profile's code isn't published. These values reproduce its
//! stated 6,936-byte signature and 312 verifier compressions exactly, which the signing time
//! depends on. Byte layouts may differ from the original, which changes no hash counts.
//!
//! Changes from 0.4.0: those constants in `params`, the published parameter block check
//! removed, the digit search reading any digit width, and the tests left out.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "sign")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

#[cfg(feature = "sign")]
mod backend;
mod canonical;
mod fors;
mod hash;
pub mod params;
#[cfg(feature = "sign")]
mod sign;
#[cfg(feature = "trace")]
pub mod trace;
#[cfg(not(feature = "trace"))]
mod trace;
mod verify;
mod wots;

pub use canonical::is_canonical;
pub use params::{MAX_CONTEXT_BYTES, PUBLIC_KEY_BYTES, SIGNATURE_BYTES};
#[cfg(feature = "sign")]
pub use sign::{Error, KeyMode, SigningKey};
pub use verify::verify;
