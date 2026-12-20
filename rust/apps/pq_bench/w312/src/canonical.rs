//! A check that each one-time signature in a signature uses the smallest qualifying counter.
use crate::hash::{fold_path, message_digest, Hashes, MessageWithContext, Node, Position, Reader};
use crate::params::{
    HEIGHTS, N, PUBLIC_KEY_BYTES, SIGNATURE_BYTES, WOTS_COUNTER_BYTES, WOTS_DIGIT_SUM,
};
use crate::{fors, verify, wots};

/// Returns whether [`verify`] accepts `signature` and each of its one-time signatures uses the
/// smallest counter that qualifies for the node it signs.
///
/// The `context` is the same signing context passed to [`verify`]: up to
/// [`MAX_CONTEXT_BYTES`](crate::MAX_CONTEXT_BYTES) bytes, often empty. A longer context, or a
/// public key or signature of any length other than [`PUBLIC_KEY_BYTES`](crate::PUBLIC_KEY_BYTES)
/// and [`SIGNATURE_BYTES`](crate::SIGNATURE_BYTES), is rejected.
///
/// This is not a consensus rule. [`verify`] accepts any qualifying counter, and a node must not
/// reject a signature that fails this check. Signers must still take the smallest counter. A
/// one-time key always signs the same node, so two signatures through it with different counters
/// release two digit sets and bring a forgery within reach. A wallet calls this before it
/// broadcasts a signature, to catch a signer that skipped a counter.
///
/// It hashes every counter below each one the signature uses, from the public key, message,
/// context and signature alone: about 12,400 digit hashes for an average signature. It never
/// panics and allocates nothing.
#[must_use]
pub fn is_canonical(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    if !verify(public_key, message, context, signature) {
        return false;
    }
    match (
        public_key.try_into(),
        MessageWithContext::new(context, message),
        signature.try_into(),
    ) {
        (Ok(public_key), Some(message_with_context), Ok(signature)) => {
            smallest_counters(public_key, message_with_context, signature)
        }
        _ => false,
    }
}

/// Walks a valid signature as [`verify`] does and checks that no counter below each layer's
/// counter qualifies for the node that layer signs.
fn smallest_counters(
    public_key: &[u8; PUBLIC_KEY_BYTES],
    message_with_context: MessageWithContext,
    signature: &[u8; SIGNATURE_BYTES],
) -> bool {
    let pk_seed = public_key[..N]
        .try_into()
        .expect("public key holds two nodes");
    let hashes = Hashes::new(pk_seed);
    let mut signature = Reader(signature);
    let digest = message_digest(&signature.node(), public_key, message_with_context);
    let mut signed: Node = fors::public_key_from_signature(&hashes, &digest, &mut signature);
    let mut index = digest.index;
    for (layer, height) in HEIGHTS.into_iter().enumerate() {
        let key = Position::new(layer, index);
        let counter = signature.take(WOTS_COUNTER_BYTES);
        let qualifies = |smaller: u32| {
            let (clear, digits) = wots::digits(&hashes, key, &signed, &smaller.to_be_bytes());
            clear && wots::digit_sum(&digits) == WOTS_DIGIT_SUM
        };
        let used = u32::from_be_bytes(counter.try_into().expect("four counter bytes"));
        if (0..used).any(qualifies) {
            return false;
        }
        let (_, digits) = wots::digits(&hashes, key, &signed, counter);
        let leaf = wots::public_key_from_digits(&hashes, key, &digits, &mut signature);
        signed = fold_path(
            &hashes,
            leaf,
            key.leaf,
            signature.take(height * N),
            |h, i| key.tree_node(h, i),
        );
        index = key.tree;
    }
    debug_assert!(signature.0.is_empty());
    true
}
