//! FORS: the few-time signature over the message digest.
use crate::hash::{fold_path, Hashes, Kind, MessageDigest, Node, Position, Reader};
use crate::params::{FORS_HEIGHT, FORS_TREES, N};

/// Recovers the FORS public key from the eighteen proofs in a signature.
pub(crate) fn public_key_from_signature(
    hashes: &Hashes,
    digest: &MessageDigest,
    signature: &mut Reader,
) -> Node {
    let key = Position::new(0, digest.index);
    let mut roots = [[0; N]; FORS_TREES];
    for (tree, root) in roots.iter_mut().enumerate() {
        let index = first_leaf(tree) + digest.fors_leaves[tree];
        let leaf = hashes.f(key.fors_node(0, index), &signature.node());
        let path = signature.take(FORS_HEIGHT * N);
        *root = fold_path(hashes, leaf, index, path, |height, index| {
            key.fors_node(height, index)
        });
    }
    compress_roots(hashes, key, &roots)
}

/// Index of a tree's first leaf, counting leaves across all trees.
pub(crate) fn first_leaf(tree: usize) -> u32 {
    (tree as u32) << FORS_HEIGHT
}

pub(crate) fn compress_roots(hashes: &Hashes, key: Position, roots: &[Node; FORS_TREES]) -> Node {
    hashes.t(key.address(Kind::ForsRoots, [key.leaf, 0, 0]), roots)
}
