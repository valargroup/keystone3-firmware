//! Signature verification.
use crate::hash::{fold_path, message_digest, Hashes, MessageWithContext, Node, Position, Reader};
use crate::params::{HEIGHTS, N, PUBLIC_KEY_BYTES, SIGNATURE_BYTES};
use crate::{fors, wots};

/// Returns whether `signature` is a valid signature of the exact `message` bytes under
/// `public_key` and the signing `context`.
///
/// The context is the one the signer passed to `SigningKey::sign`, as in FIPS 205: up to 255
/// bytes, often empty. A longer context is rejected. A public key is 40 bytes and a signature
/// 7,812 bytes. Any other length is rejected. Verification never panics, allocates nothing, and
/// its cost does not depend on the message and context lengths beyond hashing them once in the
/// message digest.
#[must_use]
pub fn verify(public_key: &[u8], message: &[u8], context: &[u8], signature: &[u8]) -> bool {
    match (
        public_key.try_into(),
        MessageWithContext::new(context, message),
        signature.try_into(),
    ) {
        (Ok(public_key), Some(message_with_context), Ok(signature)) => {
            verify_sized(public_key, message_with_context, signature)
        }
        _ => false,
    }
}

fn verify_sized(
    public_key: &[u8; PUBLIC_KEY_BYTES],
    message_with_context: MessageWithContext,
    signature: &[u8; SIGNATURE_BYTES],
) -> bool {
    let (pk_seed, root) = public_key.split_at(N);
    let hashes = Hashes::new(pk_seed.try_into().expect("public key holds two nodes"));
    let mut signature = Reader(signature);

    let digest = message_digest(&signature.node(), public_key, message_with_context);
    if digest.grind != 0 {
        return false;
    }

    // The FORS public key is signed by the bottom layer. Each layer's root is signed by the
    // layer above, and the top root is the public key.
    let mut signed: Node = fors::public_key_from_signature(&hashes, &digest, &mut signature);
    let mut index = digest.index;
    for (layer, height) in HEIGHTS.into_iter().enumerate() {
        let key = Position::new(layer, index);
        let Some(leaf) = wots::public_key_from_signature(&hashes, key, &signed, &mut signature)
        else {
            return false;
        };
        let path = signature.take(height * N);
        signed = fold_path(&hashes, leaf, key.leaf, path, |height, index| {
            key.tree_node(height, index)
        });
        index = key.tree;
    }
    debug_assert!(signature.0.is_empty());
    signed == root
}
