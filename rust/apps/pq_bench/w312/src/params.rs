//! Parameters of ZPQ-B2SB-160. Every size below follows from these.

/// Bytes in a tree node, a secret value and each half of the public key.
pub const N: usize = 16;

/// Number of FORS trees opened by one signature.
pub const FORS_TREES: usize = 12;
/// Height of each FORS tree.
pub const FORS_HEIGHT: usize = 12;
/// Message-digest bits that must be zero. The signer searches for a randomizer that meets this.
pub const GRIND_BITS: usize = 0;

/// Height of each hypertree layer, bottom layer first.
pub const HEIGHTS: [usize; 2] = [9, 11];
/// Height of the whole hypertree: a signature selects one of `2^32` FORS keys.
pub const TOTAL_HEIGHT: usize = 20;
/// Height of the live subtree of each layer in a regular key, bottom layer first. A regular key
/// builds only these leaves and derives the omitted right sibling at every height above them.
pub const LIVE_HEIGHTS: [usize; 2] = [9, 11];
/// Height of the live subtree of the top layer in a regular key.
pub const LIVE_HEIGHT: usize = LIVE_HEIGHTS[HEIGHTS.len() - 1];
/// Position bits a regular key's randomizer must leave zero: in each layer, the bits that would
/// select a leaf outside the live subtree.
#[cfg_attr(not(feature = "sign"), allow(dead_code))]
pub(crate) const PRUNED_POSITION_BITS: u32 = {
    let mut mask = 0u32;
    let (mut layer, mut shift) = (0, 0);
    while layer < HEIGHTS.len() {
        let mut bit = LIVE_HEIGHTS[layer];
        while bit < HEIGHTS[layer] {
            mask |= 1 << (shift + bit);
            bit += 1;
        }
        shift += HEIGHTS[layer];
        layer += 1;
    }
    mask
};
/// Bits per one-time-signature digit. Chains have `2^3 - 1 = 7` steps.
pub const WOTS_DIGIT_BITS: usize = 1;
/// Largest digit, and the number of hash steps in a full chain.
pub const WOTS_MAX_DIGIT: u32 = (1 << WOTS_DIGIT_BITS) - 1;
/// Leading bits of the digit hash that must be zero. The digits follow them.
pub const WOTS_LEADING_ZERO_BITS: usize = 0;
/// Chains in a one-time signature: `159 / 3`. There are no checksum chains.
pub const WOTS_CHAINS: usize = (8 * N - WOTS_LEADING_ZERO_BITS) / WOTS_DIGIT_BITS;
/// Required sum of the digits, which replaces a checksum.
pub const WOTS_DIGIT_SUM: u32 = 81;
/// Bytes of the counter the signer searches to reach [`WOTS_DIGIT_SUM`].
pub const WOTS_COUNTER_BYTES: usize = 4;
/// Bytes of one one-time signature: the counter, then one value per chain.
pub const WOTS_BYTES: usize = WOTS_COUNTER_BYTES + WOTS_CHAINS * N;

/// Bytes of one FORS proof: a secret and its sibling path.
pub const FORS_PROOF_BYTES: usize = (1 + FORS_HEIGHT) * N;

/// Bytes of a public key: the public seed followed by the hypertree root.
pub const PUBLIC_KEY_BYTES: usize = 2 * N;
/// Bytes of a signature.
pub const SIGNATURE_BYTES: usize =
    N + FORS_TREES * FORS_PROOF_BYTES + HEIGHTS.len() * WOTS_BYTES + TOTAL_HEIGHT * N;

/// Bytes in the BLAKE2b personalization field.
pub(crate) const PERSONALIZATION_BYTES: usize = 16;
/// BLAKE2b personalization of the first stage of the message digest. Personalization changes the
/// initial state, separating this stage from other BLAKE2b roles even for identical input bytes.
pub(crate) const MESSAGE_PERSONALIZATION: &[u8; PERSONALIZATION_BYTES] =
    b"ZPQMSGv1\0\0\0\0\0\0\0\0";
/// BLAKE2b personalization of the second stage of the message digest.
pub(crate) const DIGEST_PERSONALIZATION: &[u8; PERSONALIZATION_BYTES] = b"ZPQDGSv1\0\0\0\0\0\0\0\0";
/// BLAKE2b personalization of the keyed randomizer derivation.
#[cfg_attr(not(feature = "sign"), allow(dead_code))]
pub(crate) const RANDOMIZER_PERSONALIZATION: &[u8; PERSONALIZATION_BYTES] =
    b"ZPQRNDv1\0\0\0\0\0\0\0\0";
/// Longest signing context, in bytes. Its length is encoded as one byte before it, as in FIPS 205.
pub const MAX_CONTEXT_BYTES: usize = 255;
/// BLAKE2s personalization for deriving one-time-signature digits.
pub(crate) const WOTS_PERSONALIZATION: &[u8; 8] = b"ZPQWOTv1";
/// Personalization for the derived right siblings that stand in for a regular key's omitted subtrees.
pub(crate) const PRUNED_NODE_PERSONALIZATION: &[u8; PERSONALIZATION_BYTES] =
    b"ZPQPRNv1\0\0\0\0\0\0\0\0";

/// The hash personalizations and the parent hash name in
/// [`PARAMETER_BLOCK`], in order.
const PARAMETER_LABELS: [&[u8]; 6] = [
    MESSAGE_PERSONALIZATION,
    DIGEST_PERSONALIZATION,
    RANDOMIZER_PERSONALIZATION,
    WOTS_PERSONALIZATION,
    PRUNED_NODE_PERSONALIZATION,
    b"BLAKE2s-256",
];
/// Integers in [`PARAMETER_BLOCK`]: five, then two per layer, then five.
const PARAMETER_INTEGERS: usize = 5 + 2 * HEIGHTS.len() + 5;
/// Bytes of [`PARAMETER_BLOCK`].
pub(crate) const PARAMETER_BLOCK_BYTES: usize = {
    let mut bytes = 4 * PARAMETER_INTEGERS;
    let mut label = 0;
    while label < PARAMETER_LABELS.len() {
        bytes += 4 + PARAMETER_LABELS[label].len();
        label += 1;
    }
    bytes
};

/// Every parameter and label that decides what a one-time key signs, in one encoding. The
/// derivation of both secret seeds hashes it, so a change to any of them gives unrelated
/// secrets instead of letting the same one-time keys sign other nodes or other digits.
///
/// Each integer is four bytes big-endian. Each label is its length as four bytes big-endian,
/// then its bytes. This is the only place the block is built, and it must equal
/// [`PUBLISHED_PARAMETER_BLOCK`].
#[cfg_attr(not(feature = "sign"), allow(dead_code))]
pub(crate) const PARAMETER_BLOCK: [u8; PARAMETER_BLOCK_BYTES] = {
    let mut block = BlockWriter {
        bytes: [0; PARAMETER_BLOCK_BYTES],
        len: 0,
    };
    block.integer(N);
    block.integer(FORS_TREES);
    block.integer(FORS_HEIGHT);
    block.integer(GRIND_BITS);
    block.integer(HEIGHTS.len());
    let mut layer = 0;
    while layer < HEIGHTS.len() {
        block.integer(HEIGHTS[layer]);
        block.integer(LIVE_HEIGHTS[layer]);
        layer += 1;
    }
    block.integer(WOTS_DIGIT_BITS);
    block.integer(WOTS_CHAINS);
    block.integer(WOTS_DIGIT_SUM as usize);
    block.integer(WOTS_LEADING_ZERO_BITS);
    block.integer(WOTS_COUNTER_BYTES);
    let mut label = 0;
    while label < PARAMETER_LABELS.len() {
        block.label(PARAMETER_LABELS[label]);
        label += 1;
    }
    assert!(block.len == PARAMETER_BLOCK_BYTES);
    block.bytes
};


struct BlockWriter {
    bytes: [u8; PARAMETER_BLOCK_BYTES],
    len: usize,
}

impl BlockWriter {
    const fn integer(&mut self, value: usize) {
        assert!(value <= u32::MAX as usize);
        let bytes = (value as u32).to_be_bytes();
        let mut i = 0;
        while i < bytes.len() {
            self.bytes[self.len] = bytes[i];
            self.len += 1;
            i += 1;
        }
    }

    const fn label(&mut self, label: &[u8]) {
        self.integer(label.len());
        let mut i = 0;
        while i < label.len() {
            self.bytes[self.len] = label[i];
            self.len += 1;
            i += 1;
        }
    }
}

const _: () = {
    let mut total = 0;
    let mut layer = 0;
    while layer < HEIGHTS.len() {
        total += HEIGHTS[layer];
        layer += 1;
    }
    assert!(total == TOTAL_HEIGHT);
    assert!(WOTS_CHAINS == 128);
    assert!(PRUNED_POSITION_BITS == 0);
    assert!(WOTS_DIGIT_SUM <= WOTS_CHAINS as u32 * WOTS_MAX_DIGIT);
    assert!(SIGNATURE_BYTES == 6936);
    // The message digest is one BLAKE2b-512 output.
    assert!(FORS_TREES * FORS_HEIGHT + GRIND_BITS + TOTAL_HEIGHT <= 512);
};
