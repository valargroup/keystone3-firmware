//! Reference key generation and signing.
//!
//! Signing is deterministic: the same key, message and context always give the same signature.
//! The signer retains its prepared top tree and rebuilds the selected lower trees. It wipes its
//! seeds on drop but is not hardened against side channels or fault injection.
use crate::backend::KeyedBlake2b;
use crate::hash::{
    message_digest, Address, Hashes, Kind, MessageDigest, MessageWithContext, Node, Position,
};
use crate::params::{
    FORS_HEIGHT, FORS_TREES, HEIGHTS, LIVE_HEIGHTS, N, PARAMETER_BLOCK,
    PRUNED_NODE_PERSONALIZATION, PRUNED_POSITION_BITS, PUBLIC_KEY_BYTES,
    RANDOMIZER_PERSONALIZATION, SIGNATURE_BYTES, WOTS_CHAINS, WOTS_DIGIT_SUM, WOTS_MAX_DIGIT,
};
use crate::trace::{KeygenTrace, SignTrace, Stopwatch, TreeTrace};
use crate::{fors, wots};
use alloc::{boxed::Box, vec, vec::Vec};
use blake2::{Blake2b512, Digest};
use zeroize::{Zeroize, Zeroizing};

/// Every level of a Merkle tree, leaves first, root last.
type Levels = Vec<Vec<Node>>;

const TOP_LAYER: usize = HEIGHTS.len() - 1;

/// Why signing failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The signing context is longer than [`MAX_CONTEXT_BYTES`](crate::MAX_CONTEXT_BYTES).
    ContextTooLong,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ContextTooLong => f.write_str("signing context longer than 255 bytes"),
        }
    }
}

impl core::error::Error for Error {}

/// Selects the top tree built during key generation. Both modes share a verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyMode {
    Regular = 0,
    Custody = 1,
}

/// Derives SK.seed (role 0) and SK.prf (role 1) from the entire 40-byte secret. Mode, role and
/// the parameter hash separate their outputs.
///
/// The keyed BLAKE2b states and tags and both returned secrets are wiped when they go out of
/// scope.
pub(crate) fn derive_secrets(
    key: &[u8; 2 * N],
    mode: KeyMode,
) -> (Zeroizing<Node>, Zeroizing<Node>) {
    let parameters = Blake2b512::digest(PARAMETER_BLOCK);
    let derive = |role: u8| {
        let mut mac = KeyedBlake2b::new(&key[..], &[mode as u8, role]);
        mac.update(&parameters);
        let mut tag = Zeroizing::new([0; 64]);
        mac.finalize_into(&mut tag);
        let mut secret = Zeroizing::new([0; N]);
        secret.copy_from_slice(&tag[..N]);
        secret
    };
    (derive(0), derive(1))
}

// Never grow the allocation. Reallocating could free a partial signature before it is wiped.
fn append(out: &mut &mut [u8], field: &[u8]) {
    out.split_off_mut(..field.len())
        .expect("signature field exceeds the remaining space")
        .copy_from_slice(field);
}

/// A signing key: two secret seeds, the public seed and the prepared top tree.
pub struct SigningKey {
    mode: KeyMode,
    sk_seed: Box<Node>,
    sk_prf: Box<Node>,
    public_key: [u8; PUBLIC_KEY_BYTES],
    hashes: Hashes,
    top: Levels,
}

/// Borrow the original argument so unwinding wipes it in place, even if the
/// first clock read panics before key generation starts.
struct SecretInput<'a>(&'a mut [u8; 2 * N]);

impl Drop for SecretInput<'_> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl SigningKey {
    /// Derives both `SK.seed` and `SK.prf` from the full 40-byte `secret` and the selected mode.
    /// Use this secret exclusively for Bonsai seed derivation. Generate it uniformly at random
    /// or derive it with a keyed pseudorandom function on a Bonsai-specific path.
    /// Retain the mode for recovery. Choose a fresh uniform public seed `pk_seed` for each
    /// key, or derive it with a keyed pseudorandom function on a path unique to that key.
    /// Use separate paths across modes and scheme revisions. Key derivation uses
    /// `pk_seed` unchanged, even when the signing secrets change.
    ///
    /// Regular setup builds 512 leaves. Custody setup distributes the full top
    /// tree across available CPUs when built with the default standard-library support.
    ///
    /// The constructor wipes `secret` in place on return or unwind. The key wipes both derived
    /// seeds on drop.
    #[must_use]
    pub fn from_seed(mode: KeyMode, secret: &mut [u8; 2 * N], pk_seed: Node) -> Self {
        Self::build(mode, secret, pk_seed, default_workers, Stopwatch::off).0
    }

    /// [`Self::from_seed`], also timing each phase of the key setup with `clock`, which
    /// returns nanoseconds. Gives the same key.
    #[cfg(feature = "trace")]
    #[must_use]
    pub fn from_seed_traced(
        mode: KeyMode,
        secret: &mut [u8; 2 * N],
        pk_seed: Node,
        clock: &mut dyn FnMut() -> u64,
    ) -> (Self, KeygenTrace) {
        Self::build(mode, secret, pk_seed, default_workers, || {
            Stopwatch::new(clock)
        })
    }

    pub(crate) fn build<'a>(
        mode: KeyMode,
        secret: &mut [u8; 2 * N],
        pk_seed: Node,
        workers: impl FnOnce() -> usize,
        start: impl FnOnce() -> Stopwatch<'a>,
    ) -> (Self, KeygenTrace) {
        let input = SecretInput(secret);
        let workers = workers();
        let stopwatch = &mut start();
        let secrets_ns;
        let mut key = {
            let (seed, prf) = derive_secrets(input.0, mode);
            drop(input);
            secrets_ns = stopwatch.lap();
            Self {
                mode,
                hashes: Hashes::new(&pk_seed),
                sk_seed: boxed(&seed),
                sk_prf: boxed(&prf),
                public_key: [0; PUBLIC_KEY_BYTES],
                top: Vec::new(),
            }
        };
        let top = Position::new(TOP_LAYER, 0);
        key.public_key[..N].copy_from_slice(&pk_seed);
        let workers = if mode == KeyMode::Custody { workers } else { 1 };
        let (levels, top) = key.tree(top, workers, stopwatch);
        key.top = levels;
        key.public_key[N..].copy_from_slice(root(&key.top));
        (key, KeygenTrace { secrets_ns, top })
    }

    /// The public seed followed by the hypertree root.
    #[must_use]
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.public_key
    }

    /// The mode the key was generated in.
    #[must_use]
    pub fn mode(&self) -> KeyMode {
        self.mode
    }

    /// Signs the exact `message` bytes under the signing `context`, as FIPS 205 pure SLH-DSA
    /// does: the signature binds both, and verification needs the same context. The context
    /// separates uses of one key, such as protocols or message types. Pass an empty one when
    /// there is no need. A context longer than 255 bytes is an error.
    ///
    /// The caller enforces the lifetime budget across all copies and restores of this key: 2^21
    /// signatures in regular mode or 2^28 in custody mode.
    pub fn sign(&self, message: &[u8], context: &[u8]) -> Result<[u8; SIGNATURE_BYTES], Error> {
        let message_with_context =
            MessageWithContext::new(context, message).ok_or(Error::ContextTooLong)?;
        let mut trace = SignTrace::default();
        Ok(self.sign_choosing(
            message_with_context,
            honest_counter,
            &mut Stopwatch::off(),
            &mut trace,
        ))
    }

    /// [`Self::sign`], also timing each phase of the signature with `clock`, which returns
    /// nanoseconds. Gives the same signature.
    #[cfg(feature = "trace")]
    pub fn sign_traced(
        &self,
        message: &[u8],
        context: &[u8],
        clock: &mut dyn FnMut() -> u64,
    ) -> Result<([u8; SIGNATURE_BYTES], SignTrace), Error> {
        let message_with_context =
            MessageWithContext::new(context, message).ok_or(Error::ContextTooLong)?;
        let mut trace = SignTrace::default();
        let signature = self.sign_choosing(
            message_with_context,
            honest_counter,
            &mut Stopwatch::new(clock),
            &mut trace,
        );
        Ok((signature, trace))
    }

    /// Every level of the prepared top tree, leaves first.
    #[cfg(test)]
    pub(crate) fn top_levels(&self) -> &[Vec<Node>] {
        &self.top
    }

    /// Signs with another rule for accepting a one-time counter, so tests can build signatures
    /// that break or bend that rule in one layer. Only test builds have it: an honest signer
    /// always takes the smallest qualifying counter.
    #[cfg(test)]
    pub(crate) fn sign_with(
        &self,
        message: &[u8],
        context: &[u8],
        sum_ok: impl Fn(usize, bool, u32) -> bool,
    ) -> [u8; SIGNATURE_BYTES] {
        let message_with_context = MessageWithContext::new(context, message).unwrap();
        let mut trace = SignTrace::default();
        self.sign_choosing(
            message_with_context,
            sum_ok,
            &mut Stopwatch::off(),
            &mut trace,
        )
    }

    /// Signs as if the key's public key were `public_key`, which must keep this key's public
    /// seed: the randomizer and the message digest take `public_key`, but the top tree, and so
    /// the root the signature leads to, stay this key's. Only test builds have it, to build a
    /// signature that is consistent for `public_key` everywhere except its final root.
    #[cfg(test)]
    pub(crate) fn sign_as(
        &mut self,
        public_key: [u8; PUBLIC_KEY_BYTES],
        message: &[u8],
        context: &[u8],
    ) -> [u8; SIGNATURE_BYTES] {
        assert_eq!(public_key[..N], self.public_key[..N], "same public seed");
        let own = core::mem::replace(&mut self.public_key, public_key);
        let signature = self.sign(message, context);
        self.public_key = own;
        signature.unwrap()
    }

    /// Signs, giving each layer the first counter from zero upward that `sum_ok` accepts,
    /// and times each phase with `stopwatch` into `trace`. Returning only the signature keeps
    /// one copy of it on the stack, which small devices need.
    fn sign_choosing(
        &self,
        message_with_context: MessageWithContext,
        sum_ok: impl Fn(usize, bool, u32) -> bool,
        stopwatch: &mut Stopwatch,
        trace: &mut SignTrace,
    ) -> [u8; SIGNATURE_BYTES] {
        let (randomizer, digest, tries) = self.randomizer(message_with_context);
        trace.randomizer_ns = stopwatch.lap();
        trace.randomizer_tries = tries;
        let mut candidate = Zeroizing::new(vec![0; SIGNATURE_BYTES]);
        let mut out = candidate.as_mut_slice();
        append(&mut out, &randomizer);

        let mut signed = self.fors_sign(&digest, &mut out);
        trace.fors_ns = stopwatch.lap();
        let mut index = digest.index;
        for layer in 0..HEIGHTS.len() {
            let key = Position::new(layer, index);
            let (search_ns, tries) = self.wots_sign(
                key,
                &signed,
                |clear, sum| sum_ok(layer, clear, sum),
                &mut out,
                stopwatch,
            );
            trace.wots_search_ns[layer] = search_ns;
            trace.wots_tries[layer] = tries;
            trace.wots_chains_ns[layer] = stopwatch.lap();
            let rebuilt;
            let levels = if layer == TOP_LAYER {
                &self.top
            } else {
                let (levels, tree) = self.tree(key, 1, stopwatch);
                trace.lower_trees[layer] = tree;
                rebuilt = levels;
                &rebuilt
            };
            for node in sibling_path(levels, key.leaf) {
                append(&mut out, node);
            }
            signed = *root(levels);
            index = key.tree;
            trace.paths_ns += stopwatch.lap();
        }
        assert!(out.is_empty(), "incomplete signature");
        candidate.as_slice().try_into().unwrap()
    }

    /// Tries counters from zero until the position belongs to the prepared top tree. The BLAKE2b
    /// takes the message with its context, so the randomizer depends on it through the secret key. The
    /// counter comes last, so the BLAKE2b state after the message is computed once and each trial
    /// appends four bytes.
    /// Returns the randomizer, its message digest and how many randomizers it tried.
    fn randomizer(&self, message_with_context: MessageWithContext) -> (Node, MessageDigest, u32) {
        let mut mac = KeyedBlake2b::personalized(
            &self.sk_prf[..],
            RANDOMIZER_PERSONALIZATION,
            &self.public_key[..N],
        );
        for part in message_with_context.parts_in_order() {
            mac.update(part);
        }
        for counter in 0..=u32::MAX {
            let mut attempt = mac.clone();
            attempt.update(&counter.to_be_bytes());
            let mut tag = [0; 64];
            attempt.finalize_into(&mut tag);
            let mut randomizer = [0; N];
            randomizer.copy_from_slice(&tag[..N]);
            let digest = message_digest(&randomizer, &self.public_key, message_with_context);
            if digest.grind == 0
                && (self.mode == KeyMode::Custody || digest.index & PRUNED_POSITION_BITS == 0)
            {
                return (randomizer, digest, counter.saturating_add(1));
            }
        }
        unreachable!("randomizer counter exhausted")
    }

    /// Appends eighteen FORS proofs and returns the FORS public key.
    fn fors_sign(&self, digest: &MessageDigest, out: &mut &mut [u8]) -> Node {
        let key = Position::new(0, digest.index);
        let mut roots = [[0; N]; FORS_TREES];
        for (tree, root_slot) in roots.iter_mut().enumerate() {
            let first = fors::first_leaf(tree);
            let chosen = digest.fors_leaves[tree];
            let (tree_root, path) = self.fors_tree(key, first, chosen);
            append(out, &self.fors_secret(key, first, chosen)[..]);
            append(out, path.as_flattened());
            *root_slot = tree_root;
        }
        fors::compress_roots(&self.hashes, key, &roots)
    }

    /// Wipe the selected leaf secret after its last use.
    fn fors_secret(&self, key: Position, first: u32, leaf: u32) -> Zeroizing<Node> {
        let address = key.address(Kind::ForsSecret, [key.leaf, 0, first + leaf]);
        Zeroizing::new(self.hashes.f(address, &self.sk_seed))
    }

    /// Builds the FORS tree whose first leaf is `first` one leaf at a time, holding one waiting
    /// left node per height instead of every level, and returns its root and the sibling path
    /// of leaf `chosen`, lowest sibling first. It hashes the same nodes at the same addresses as
    /// building every level, only in a different order, so the output is the same.
    fn fors_tree(&self, key: Position, first: u32, chosen: u32) -> (Node, [Node; FORS_HEIGHT]) {
        let mut path = [[0; N]; FORS_HEIGHT];
        let mut waiting = [[0; N]; FORS_HEIGHT];
        let mut tree_root = [0; N];
        for leaf in 0..1u32 << FORS_HEIGHT {
            let secret = self.fors_secret(key, first, leaf);
            let mut node = self.hashes.f(key.fors_node(0, first + leaf), &secret);
            let (mut height, mut index) = (0, leaf);
            loop {
                if height == FORS_HEIGHT {
                    tree_root = node;
                    break;
                }
                if index == (chosen >> height) ^ 1 {
                    path[height] = node;
                }
                if index & 1 == 0 {
                    waiting[height] = node;
                    break;
                }
                index >>= 1;
                height += 1;
                node = self.hashes.h(
                    key.fors_node(height as u32, (first >> height) + index),
                    &waiting[height - 1],
                    &node,
                );
            }
        }
        (tree_root, path)
    }

    fn wots_secret(&self, key: Position, chain: usize) -> Zeroizing<Node> {
        let address = key.address(Kind::WotsSecret, [key.leaf, chain as u32, 0]);
        Zeroizing::new(self.hashes.f(address, &self.sk_seed))
    }

    /// Chain `chain` of the one-time key at `key` from its secret start to step `to`, by the
    /// steps of [`wots::chain`]. Every value below the step a signature reveals is secret, so the
    /// value stays in one place that is wiped when it goes out of scope.
    fn secret_chain(&self, key: Position, chain: usize, to: u32) -> Zeroizing<Node> {
        let mut value = self.wots_secret(key, chain);
        for step in 0..to {
            let address = key.address(Kind::WotsChain, [key.leaf, chain as u32, step]);
            *value = self.hashes.f(address, &value);
        }
        value
    }

    fn wots_public_key(&self, key: Position) -> Node {
        let endpoints: [Node; WOTS_CHAINS] =
            core::array::from_fn(|chain| *self.secret_chain(key, chain, WOTS_MAX_DIGIT));
        wots::compress_endpoints(&self.hashes, key, &endpoints)
    }

    /// Appends the one-time signature of `message` under the key at `key`, trying counters
    /// from zero until the digit sum satisfies `sum_ok`. The search runs in order on one
    /// thread, so the honest signer always emits the smallest qualifying counter. A one-time
    /// key that released a second set of digits would be close to forgeable.
    ///
    /// Returns the time the search took by `stopwatch`, and how many counters it tried.
    fn wots_sign(
        &self,
        key: Position,
        message: &Node,
        sum_ok: impl Fn(bool, u32) -> bool,
        out: &mut &mut [u8],
        stopwatch: &mut Stopwatch,
    ) -> (u64, u32) {
        let (counter, words) = (0..=u16::MAX)
            .find_map(|high| {
                let high = high.to_be_bytes();
                let search = wots::DigitSearch::new(&self.hashes.pk_seed, key, message, &high);
                (0..=u16::MAX).find_map(|low| {
                    let low = low.to_be_bytes();
                    let (clear, sum, words) = search.try_counter(&low);
                    sum_ok(clear, sum).then_some(([high[0], high[1], low[0], low[1]], words))
                })
            })
            .expect("one-time counter exhausted");
        let search_ns = stopwatch.lap();
        append(out, &counter);
        for (chain, digit) in wots::digits_from_words(&words).into_iter().enumerate() {
            append(out, &self.secret_chain(key, chain, digit)[..]);
        }
        (search_ns, u32::from_be_bytes(counter).saturating_add(1))
    }

    /// Build the live part of this tree, then fold in each omitted right sibling, timing each
    /// of the three with `stopwatch`.
    fn tree(
        &self,
        key: Position,
        workers: usize,
        stopwatch: &mut Stopwatch,
    ) -> (Levels, TreeTrace) {
        let full = HEIGHTS[key.layer];
        let live = match self.mode {
            KeyMode::Regular => LIVE_HEIGHTS[key.layer],
            KeyMode::Custody => full,
        };
        let leaves = self.leaves(key, live, workers);
        let leaves_ns = stopwatch.lap();
        let mut levels = merkle_levels(&self.hashes, leaves, |h, i| key.tree_node(h, i));
        let merkle_ns = stopwatch.lap();
        for h in live..full {
            let mut mac = KeyedBlake2b::personalized(
                &self.sk_prf[..],
                PRUNED_NODE_PERSONALIZATION,
                &self.public_key[..N],
            );
            mac.update(&key.tree_node(h as u32, 1));
            let pair = levels.last_mut().unwrap();
            let mut tag = [0; 64];
            mac.finalize_into(&mut tag);
            pair.push(tag[..N].try_into().unwrap());
            let parent = self
                .hashes
                .h(key.tree_node(h as u32 + 1, 0), &pair[0], &pair[1]);
            levels.push(vec![parent]);
        }
        let trace = TreeTrace {
            leaves_ns,
            merkle_ns,
            pruned_ns: stopwatch.lap(),
        };
        (levels, trace)
    }
    fn leaves(&self, key: Position, height: usize, workers: usize) -> Vec<Node> {
        let mut leaves = vec![[0; N]; 1 << height];
        let fill = |start: usize, chunk: &mut [Node]| {
            for (offset, node) in chunk.iter_mut().enumerate() {
                *node = self.wots_public_key(Position {
                    leaf: (start + offset) as u32,
                    ..key
                });
            }
        };
        #[cfg(feature = "std")]
        if workers > 1 {
            let chunk_size = leaves.len().div_ceil(workers);
            std::thread::scope(|scope| {
                for (i, chunk) in leaves.chunks_mut(chunk_size).enumerate() {
                    scope.spawn(move || fill(i * chunk_size, chunk));
                }
            });
            return leaves;
        }
        #[cfg(not(feature = "std"))]
        let _ = workers;
        fill(0, &mut leaves);
        leaves
    }
}

/// The rule an honest signer applies in every layer: the leading bit clear and the digits at
/// the required sum.
fn honest_counter(_layer: usize, clear: bool, sum: u32) -> bool {
    clear && sum == WOTS_DIGIT_SUM
}

/// The threads a custody build uses: every available CPU.
#[cfg(feature = "std")]
fn default_workers() -> usize {
    std::thread::available_parallelism().map_or(1, usize::from)
}

/// The threads a custody build uses: one, without the standard library.
#[cfg(not(feature = "std"))]
fn default_workers() -> usize {
    1
}

/// A heap copy of a secret seed, written in place so that no stack temporary holds it.
fn boxed(secret: &Node) -> Box<Node> {
    let mut boxed = Box::new([0; N]);
    boxed.copy_from_slice(secret);
    boxed
}

impl Drop for SigningKey {
    fn drop(&mut self) {
        self.sk_seed.zeroize();
        self.sk_prf.zeroize();
    }
}

fn merkle_levels(
    hashes: &Hashes,
    leaves: Vec<Node>,
    address_at: impl Fn(u32, u32) -> Address,
) -> Levels {
    let mut levels = vec![leaves];
    for height in 1.. {
        let below = &levels[levels.len() - 1];
        if below.len() == 1 {
            break;
        }
        let parents = below
            .chunks_exact(2)
            .zip(0..)
            .map(|(pair, index)| hashes.h(address_at(height, index), &pair[0], &pair[1]))
            .collect();
        levels.push(parents);
    }
    levels
}

/// The sibling of `leaf` and of each of its ancestors below the root, lowest first.
fn sibling_path(levels: &Levels, leaf: u32) -> impl Iterator<Item = &Node> {
    levels[..levels.len() - 1]
        .iter()
        .enumerate()
        .map(move |(height, nodes)| &nodes[((leaf >> height) ^ 1) as usize])
}

fn root(levels: &Levels) -> &Node {
    &levels[levels.len() - 1][0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_fields_must_fit_in_the_remaining_space() {
        let mut candidate = [0; 4];
        let mut remaining = candidate.as_mut_slice();
        append(&mut remaining, &[1, 2]);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            append(&mut remaining, &[3, 4, 5]);
        }));
        assert!(result.is_err());
        assert_eq!(remaining, &[0, 0]);
        append(&mut remaining, &[3, 4]);
        assert!(remaining.is_empty());
        assert_eq!(candidate, [1, 2, 3, 4]);
    }

    #[test]
    fn key_generation_wipes_the_secret_if_the_first_clock_read_panics() {
        let mut secret = [0x55; 2 * N];
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            SigningKey::build(
                KeyMode::Regular,
                &mut secret,
                [0; N],
                default_workers,
                || panic!("clock failed"),
            )
        }));
        assert!(result.is_err());
        assert_eq!(secret, [0; 2 * N]);
    }

    /// Streaming a FORS tree gives the root and sibling path that building every level gives,
    /// for every leaf a signature can choose.
    #[test]
    fn streamed_fors_tree_matches_every_level_built() {
        let key = SigningKey::from_seed(KeyMode::Regular, &mut [1; 2 * N], [3; N]);
        for (tree, index) in [(0, 0x1234_5678), (FORS_TREES - 1, 0xffff_ff00)] {
            let position = Position::new(0, index);
            let first = fors::first_leaf(tree);
            let leaves = (0..1 << FORS_HEIGHT)
                .map(|leaf| {
                    let secret = key.fors_secret(position, first, leaf);
                    key.hashes.f(position.fors_node(0, first + leaf), &secret)
                })
                .collect();
            let levels = merkle_levels(&key.hashes, leaves, |height, index| {
                position.fors_node(height, (first >> height) + index)
            });
            for chosen in 0..1 << FORS_HEIGHT {
                let (tree_root, path) = key.fors_tree(position, first, chosen);
                assert_eq!(tree_root, *root(&levels), "leaf {chosen}");
                assert!(
                    path.iter().eq(sibling_path(&levels, chosen)),
                    "leaf {chosen}"
                );
            }
        }
    }
}
