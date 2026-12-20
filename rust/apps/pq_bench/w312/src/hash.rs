//! Hash functions, hash addresses and the Merkle path fold shared by signing and verification.
use crate::params::{
    DIGEST_PERSONALIZATION, FORS_HEIGHT, FORS_TREES, GRIND_BITS, HEIGHTS, MESSAGE_PERSONALIZATION,
    N, PERSONALIZATION_BYTES, PUBLIC_KEY_BYTES, TOTAL_HEIGHT,
};
use blake2::{
    digest::{
        consts::{U32, U64},
        core_api::{Buffer, UpdateCore, VariableOutputCore},
    },
    Blake2b512, Blake2bCore, Blake2bVarCore, Blake2s256, Blake2sCore, Digest,
};

pub(crate) type Node = [u8; N];
pub(crate) type Address = [u8; 22];

/// What a hash call computes, stored in the address. Every tree hash and chain step has its own
/// address. The one exception is the digit hash, which also uses kind 0 with chain and step zero:
/// its BLAKE2s personalization and input length separate it from chain steps.
#[derive(Clone, Copy)]
pub(crate) enum Kind {
    WotsChain = 0,
    WotsPublicKey = 1,
    Tree = 2,
    Fors = 3,
    ForsRoots = 4,
    #[cfg_attr(not(feature = "sign"), allow(dead_code))]
    WotsSecret = 5,
    #[cfg_attr(not(feature = "sign"), allow(dead_code))]
    ForsSecret = 6,
}

/// One leaf of one hypertree tree: a one-time key, or at the bottom layer also a FORS key.
#[derive(Clone, Copy)]
pub(crate) struct Position {
    pub layer: usize,
    pub tree: u32,
    pub leaf: u32,
}

impl Position {
    /// Splits the index of a node within `layer` into its tree and its leaf in that tree.
    pub(crate) fn new(layer: usize, index: u32) -> Self {
        let height = HEIGHTS[layer];
        Self {
            layer,
            tree: index >> height,
            leaf: index & ((1 << height) - 1),
        }
    }

    /// The 22-byte address: layer, tree as eight bytes, kind, then three big-endian words.
    pub(crate) fn address(self, kind: Kind, words: [u32; 3]) -> Address {
        let mut out = [0; 22];
        out[0] = self.layer as u8;
        out[1..9].copy_from_slice(&u64::from(self.tree).to_be_bytes());
        out[9] = kind as u8;
        for (slot, word) in out[10..].chunks_exact_mut(4).zip(words) {
            slot.copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// Address of a parent node in this position's tree.
    pub(crate) fn tree_node(self, height: u32, index: u32) -> Address {
        self.address(Kind::Tree, [0, height, index])
    }

    /// Address of a FORS node. `index` counts across all FORS trees at that height.
    pub(crate) fn fors_node(self, height: u32, index: u32) -> Address {
        self.address(Kind::Fors, [self.leaf, height, index])
    }
}

/// The two tree hashes, each started from the public seed padded to one hash block.
pub(crate) struct Hashes {
    pub pk_seed: Node,
    short: Blake2sCore<U32>,
    long: Blake2bCore<U64>,
}

impl Hashes {
    pub(crate) fn new(pk_seed: &Node) -> Self {
        // Every tree input continues with a 22-byte address. Only that guarantee
        // lets us compress the full seed block now with BLAKE2's final flag clear.
        let mut padded = [0; 128];
        padded[..N].copy_from_slice(pk_seed);
        let mut short = Blake2sCore::<U32>::default();
        let mut long = Blake2bCore::<U64>::default();
        short.update_blocks(core::slice::from_ref((&padded[..64]).into()));
        long.update_blocks(&[padded.into()]);
        Self {
            pk_seed: *pk_seed,
            short,
            long,
        }
    }

    /// F: one node to one node, with BLAKE2s-256. Used for chain steps, FORS leaves and secrets.
    pub(crate) fn f(&self, address: Address, value: &Node) -> Node {
        #[cfg(feature = "trace")]
        crate::trace::count_f();
        truncate(
            &Blake2s256::from_core(self.short.clone())
                .chain_update(address)
                .chain_update(value)
                .finalize(),
        )
    }

    /// H hashes the address and both children in one final BLAKE2s block.
    pub(crate) fn h(&self, address: Address, left: &Node, right: &Node) -> Node {
        #[cfg(feature = "trace")]
        crate::trace::count_h();
        truncate(
            &Blake2s256::from_core(self.short.clone())
                .chain_update(address)
                .chain_update(left)
                .chain_update(right)
                .finalize(),
        )
    }

    /// T compresses the FORS roots or WOTS chain ends with BLAKE2b-512.
    pub(crate) fn t(&self, address: Address, nodes: &[Node]) -> Node {
        #[cfg(feature = "trace")]
        crate::trace::count_t(address.len() + nodes.len() * N);
        truncate(
            &Blake2b512::from_core(self.long.clone())
                .chain_update(address)
                .chain_update(nodes.as_flattened())
                .finalize(),
        )
    }
}

fn truncate(digest: &[u8]) -> Node {
    let mut node = [0; N];
    node.copy_from_slice(&digest[..N]);
    node
}

/// Reads `count` bits starting at bit `start`, most significant bit of each byte first.
pub(crate) fn bits(data: &[u8], start: usize, count: usize) -> u32 {
    (start..start + count).fold(0, |value, bit| {
        (value << 1) | u32::from(data[bit / 8] >> (7 - bit % 8) & 1)
    })
}

/// What the message hash selects: a leaf in each FORS tree and a FORS key in the hypertree.
pub(crate) struct MessageDigest {
    pub fors_leaves: [u32; FORS_TREES],
    /// A signature is valid only if these bits are zero.
    pub grind: u32,
    /// Index of the FORS key among the `2^32` bottom leaves.
    pub index: u32,
}

/// Unkeyed BLAKE2b-512 with a 16-byte personalization. The personalization enters the parameter
/// block, so it changes the initial state and adds no input bytes.
pub(crate) struct PersonalizedBlake2b512 {
    core: Blake2bVarCore,
    buffer: Buffer<Blake2bVarCore>,
}

impl PersonalizedBlake2b512 {
    pub(crate) fn new(personalization: &[u8; PERSONALIZATION_BYTES]) -> Self {
        Self {
            core: Blake2bVarCore::new_with_params(&[], personalization, 0, 64),
            buffer: Buffer::<Blake2bVarCore>::default(),
        }
    }

    pub(crate) fn chain_update(mut self, input: &[u8]) -> Self {
        self.buffer
            .digest_blocks(input, |blocks| self.core.update_blocks(blocks));
        self
    }

    pub(crate) fn finalize(mut self) -> [u8; 64] {
        let mut out = [0; 64];
        self.core
            .finalize_variable_core(&mut self.buffer, (&mut out).into());
        out
    }
}

/// A message bound to its signing context: the bytes the message digest and the randomizer
/// actually hash, called M' in the specification. As in FIPS 205 pure SLH-DSA, they are a zero
/// byte, the context length as one byte, the context, then the message. The three parts are kept
/// separate and hashed one after another, so nothing is copied or allocated.
#[derive(Clone, Copy)]
pub(crate) struct MessageWithContext<'a> {
    /// The zero byte, then the context length.
    header: [u8; 2],
    context: &'a [u8],
    message: &'a [u8],
}

impl<'a> MessageWithContext<'a> {
    /// `None` if the context is longer than [`MAX_CONTEXT_BYTES`](crate::params::MAX_CONTEXT_BYTES).
    pub(crate) fn new(context: &'a [u8], message: &'a [u8]) -> Option<Self> {
        Some(Self {
            header: [0, u8::try_from(context.len()).ok()?],
            context,
            message,
        })
    }

    /// The header, the context and the message, in the order they are hashed.
    pub(crate) fn parts_in_order(&self) -> [&[u8]; 3] {
        [&self.header, self.context, self.message]
    }
}

/// The first stage of the message digest: BLAKE2b-512, personalized for this stage, over the
/// randomizer, the public key and the message with its context.
pub(crate) fn inner_hash(
    randomizer: &Node,
    public_key: &[u8; PUBLIC_KEY_BYTES],
    message_with_context: MessageWithContext,
) -> [u8; 64] {
    let [header, context, message] = message_with_context.parts_in_order();
    PersonalizedBlake2b512::new(MESSAGE_PERSONALIZATION)
        .chain_update(randomizer)
        .chain_update(public_key)
        .chain_update(header)
        .chain_update(context)
        .chain_update(message)
        .finalize()
}

/// The message digest D: BLAKE2b-512, personalized for the second stage, over the randomizer, the
/// public seed and the first stage. Its input is always 104 bytes, one block.
pub(crate) fn message_hash(
    randomizer: &Node,
    public_key: &[u8; PUBLIC_KEY_BYTES],
    message_with_context: MessageWithContext,
) -> [u8; 64] {
    PersonalizedBlake2b512::new(DIGEST_PERSONALIZATION)
        .chain_update(randomizer)
        .chain_update(&public_key[..N])
        .chain_update(&inner_hash(randomizer, public_key, message_with_context))
        .finalize()
}

/// Reads the FORS leaves and the hypertree position from the message digest.
pub(crate) fn message_digest(
    randomizer: &Node,
    public_key: &[u8; PUBLIC_KEY_BYTES],
    message_with_context: MessageWithContext,
) -> MessageDigest {
    #[cfg(feature = "trace")]
    crate::trace::count_message_digest();
    let digest = message_hash(randomizer, public_key, message_with_context);
    let fors_bits = FORS_TREES * FORS_HEIGHT;
    MessageDigest {
        fors_leaves: core::array::from_fn(|tree| bits(&digest, tree * FORS_HEIGHT, FORS_HEIGHT)),
        grind: bits(&digest, fors_bits + TOTAL_HEIGHT, GRIND_BITS),
        index: bits(&digest, fors_bits, TOTAL_HEIGHT),
    }
}

/// Recomputes a Merkle root from a node, its index and its sibling path, lowest sibling first.
/// `address_at(height, index)` addresses the parent at that height.
pub(crate) fn fold_path(
    hashes: &Hashes,
    mut node: Node,
    mut index: u32,
    path: &[u8],
    address_at: impl Fn(u32, u32) -> Address,
) -> Node {
    for (height, sibling) in (1..).zip(path.chunks_exact(N)) {
        let sibling = truncate(sibling);
        let pair = if index & 1 == 0 {
            [node, sibling]
        } else {
            [sibling, node]
        };
        index >>= 1;
        node = hashes.h(address_at(height, index), &pair[0], &pair[1]);
    }
    node
}

/// Reads fixed-size fields off the front of a signature.
pub(crate) struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn take(&mut self, len: usize) -> &'a [u8] {
        let (head, rest) = self.0.split_at(len);
        self.0 = rest;
        head
    }

    pub(crate) fn node(&mut self) -> Node {
        truncate(self.take(N))
    }
}
