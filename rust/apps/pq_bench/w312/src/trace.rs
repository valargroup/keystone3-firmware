//! Phase timing and hash-call counts for profiling the signer on constrained devices, behind
//! the `trace` feature.
//!
//! [`SigningKey::sign_traced`](crate::SigningKey::sign_traced) and
//! [`SigningKey::from_seed_traced`](crate::SigningKey::from_seed_traced) produce the same keys
//! and signatures as the untraced calls, and also report how long each phase took by a clock
//! the caller supplies. The counters below count every hash call made since [`reset`], in
//! signing and verification alike. Builds without the feature have none of this.
#![cfg_attr(not(feature = "trace"), allow(dead_code))]

#[cfg(feature = "trace")]
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

/// Hash calls since the last [`reset`].
#[cfg(feature = "trace")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Calls to F, one BLAKE2s-256 compression each: chain steps, FORS leaves and secret values.
    pub f: u32,
    /// Calls to H, one BLAKE2s-256 compression per binary parent.
    pub h: u32,
    /// Calls to T for one-time and FORS public keys.
    pub t: u32,
    /// BLAKE2b-512 compressions those T calls ran. A FORS public key takes three and a compressed
    /// one-time public key nine.
    pub t_blocks: u32,
    /// One-time digit hashes, one per counter the signer tries and one per layer verified.
    /// Each is two BLAKE2s-256 compressions, but the signer compresses the first block once per
    /// signed node, so each of its tries is one.
    pub digits: u32,
    /// Message digests, two BLAKE2b-512 compressions each for a 32-byte message. The signer runs
    /// one per randomizer it tries.
    pub message_digests: u32,
}

#[cfg(feature = "trace")]
static F: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "trace")]
static H: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "trace")]
static T: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "trace")]
static T_BLOCKS: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "trace")]
static DIGITS: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "trace")]
static MESSAGE_DIGESTS: AtomicU32 = AtomicU32::new(0);

#[cfg(feature = "trace")]
/// Sets every counter to zero.
pub fn reset() {
    for counter in [&F, &H, &T, &T_BLOCKS, &DIGITS, &MESSAGE_DIGESTS] {
        counter.store(0, Relaxed);
    }
}

#[cfg(feature = "trace")]
/// The counters since the last [`reset`].
pub fn counts() -> Counts {
    Counts {
        f: F.load(Relaxed),
        h: H.load(Relaxed),
        t: T.load(Relaxed),
        t_blocks: T_BLOCKS.load(Relaxed),
        digits: DIGITS.load(Relaxed),
        message_digests: MESSAGE_DIGESTS.load(Relaxed),
    }
}

#[cfg(feature = "trace")]
pub(crate) fn count_f() {
    F.fetch_add(1, Relaxed);
}

#[cfg(feature = "trace")]
pub(crate) fn count_h() {
    H.fetch_add(1, Relaxed);
}

#[cfg(feature = "trace")]
/// Counts a T call that hashed `input_bytes` after the public seed's prepared block.
pub(crate) fn count_t(input_bytes: usize) {
    T.fetch_add(1, Relaxed);
    T_BLOCKS.fetch_add(input_bytes.div_ceil(128) as u32, Relaxed);
}

#[cfg(feature = "trace")]
pub(crate) fn count_digits() {
    DIGITS.fetch_add(1, Relaxed);
}

#[cfg(feature = "trace")]
pub(crate) fn count_message_digest() {
    MESSAGE_DIGESTS.fetch_add(1, Relaxed);
}

/// Time spent building one tree, split by what the time went to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TreeTrace {
    /// Computing the live leaves: one one-time public key each, 424 F calls and one T call.
    pub leaves_ns: u64,
    /// Hashing the live leaves up to the root of the live subtree.
    pub merkle_ns: u64,
    /// Deriving each omitted right sibling and folding it in, regular keys only.
    pub pruned_ns: u64,
}

/// Where the time of one key setup went.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeygenTrace {
    /// Deriving SK.seed and SK.prf from the 40-byte secret.
    pub secrets_ns: u64,
    /// Building the top tree, whose root is the public key.
    pub top: TreeTrace,
}

/// Where the time of one signature went.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SignTrace {
    /// Searching for a randomizer whose position lies in the prepared trees.
    pub randomizer_ns: u64,
    /// Randomizers tried, the last one accepted.
    pub randomizer_tries: u32,
    /// Building the eighteen FORS trees and their proofs.
    pub fors_ns: u64,
    /// Searching for each layer's one-time counter, bottom layer first.
    pub wots_search_ns: [u64; 3],
    /// Counters tried in each layer, the last one accepted.
    pub wots_tries: [u32; 3],
    /// Walking each layer's chains to the signed digits.
    pub wots_chains_ns: [u64; 3],
    /// Rebuilding each of the two lower layers' trees. The top tree is prepared at key setup.
    pub lower_trees: [TreeTrace; 2],
    /// Reading each layer's authentication path out of its tree.
    pub paths_ns: u64,
}

/// Times `calls` calls to F on a fixed public seed, chaining each output into the next input.
/// Returns the time taken and the last output, which the caller should use so the calls
/// cannot be skipped.
#[cfg(all(feature = "trace", feature = "sign"))]
pub fn time_f(calls: u32, clock: &mut dyn FnMut() -> u64) -> (u64, [u8; crate::params::N]) {
    use crate::hash::{Hashes, Kind, Position};
    let hashes = Hashes::new(&[0x5a; crate::params::N]);
    let position = Position::new(0, 0);
    let mut value = [0x3c; crate::params::N];
    let start = clock();
    for step in 0..calls {
        value = hashes.f(position.address(Kind::WotsChain, [0, 0, step]), &value);
    }
    (clock().saturating_sub(start), value)
}

/// Times `calls` calls to H or T over `nodes` nodes on a fixed public seed, chaining each output
/// into the next input. Two nodes is a tree parent (one compression); 53 is a compressed
/// one-time public key (nine).
#[cfg(all(feature = "trace", feature = "sign"))]
pub fn time_t(
    calls: u32,
    nodes: usize,
    clock: &mut dyn FnMut() -> u64,
) -> (u64, [u8; crate::params::N]) {
    use crate::hash::{Hashes, Position};
    let hashes = Hashes::new(&[0x5a; crate::params::N]);
    let position = Position::new(0, 0);
    let mut input = alloc::vec![[0x3c; crate::params::N]; nodes];
    let start = clock();
    for index in 0..calls {
        let address = position.tree_node(1, index);
        input[0] = if nodes == 2 {
            hashes.h(address, &input[0], &input[1])
        } else {
            hashes.t(address, &input)
        };
    }
    (clock().saturating_sub(start), input[0])
}

/// Splits a traced call's time into phases by reading the caller's clock between them. An
/// untraced call holds no clock, and every lap reads zero. Only the signer uses it.
#[cfg(feature = "sign")]
pub(crate) struct Stopwatch<'a> {
    clock: Option<&'a mut dyn FnMut() -> u64>,
    last: u64,
}

#[cfg(feature = "sign")]
impl<'a> Stopwatch<'a> {
    pub(crate) fn off() -> Self {
        Self {
            clock: None,
            last: 0,
        }
    }

    #[cfg(feature = "trace")]
    pub(crate) fn new(clock: &'a mut dyn FnMut() -> u64) -> Self {
        let last = clock();
        Self {
            clock: Some(clock),
            last,
        }
    }

    /// Time since the last lap, or since the stopwatch started.
    pub(crate) fn lap(&mut self) -> u64 {
        match self.clock.as_mut() {
            Some(clock) => {
                let now = clock();
                let elapsed = now.saturating_sub(self.last);
                self.last = now;
                elapsed
            }
            None => 0,
        }
    }
}
