//! Native keyed BLAKE2b-512 for the nonempty Bonsai transcripts.
use blake2::{
    digest::core_api::{Buffer, UpdateCore, VariableOutputCore},
    Blake2bVarCore,
};
use zeroize::Zeroizing;

/// A keyed BLAKE2b-512 state. Its chaining state is as good as the key: it computes the tag of
/// any message that starts with the prefix. The signer keys it with the key input or
/// with SK.prf, so every instance and every clone wipes its chaining state when it drops.
#[derive(Clone)]
pub(crate) struct KeyedBlake2b {
    core: Blake2bVarCore,
    buffer: Buffer<Blake2bVarCore>,
}

impl KeyedBlake2b {
    /// A nonempty prefix makes the key block nonfinal. Compress it directly so
    /// the lazy message buffer and its clones never contain reversible key bytes.
    /// The resulting chaining state is still secret.
    pub(crate) fn new(key: &[u8], prefix: &[u8]) -> Self {
        Self::personalized(key, &[], prefix)
    }

    /// [`Self::new`] with a BLAKE2b personalization of at most 16 bytes, which changes the
    /// initial state. Empty means none.
    pub(crate) fn personalized(key: &[u8], personalization: &[u8], prefix: &[u8]) -> Self {
        assert!(matches!(key.len(), 16 | 32 | 20 | 40));
        assert!(!prefix.is_empty());
        let mut core = Blake2bVarCore::new_with_params(&[], personalization, key.len(), 64);
        {
            let mut block = Zeroizing::new([0u8; 128]);
            block[..key.len()].copy_from_slice(key);
            core.update_blocks(core::slice::from_ref((&*block).into()));
        }
        let mut mac = Self {
            core,
            buffer: Buffer::<Blake2bVarCore>::default(),
        };
        mac.update(prefix);
        mac
    }

    pub(crate) fn update(&mut self, input: &[u8]) {
        self.buffer
            .digest_blocks(input, |blocks| self.core.update_blocks(blocks));
    }

    /// Writes the final tag into the caller’s buffer. A caller that derives a secret wipes it.
    pub(crate) fn finalize_into(&mut self, tag: &mut [u8; 64]) {
        self.core
            .finalize_variable_core(&mut self.buffer, tag.into());
    }

    /// Replaces the keyed chaining state with an unkeyed one. `Blake2bVarCore` has no wipe of its
    /// own, so the assignment overwrites it in place, and `black_box` keeps the compiler from
    /// dropping the write. The buffer holds only message bytes, never key bytes.
    fn wipe(&mut self) {
        self.core = Blake2bVarCore::new_with_params(&[], &[], 0, 64);
        core::hint::black_box(&self.core);
    }
}

impl Drop for KeyedBlake2b {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[cfg(test)]
mod tests {
    use super::{Blake2bVarCore, Buffer, KeyedBlake2b};
    use blake2::{Blake2b512, Digest};
    use std::format;

    /// After the wipe that `drop` runs, the state no longer depends on the key: the tag is the
    /// unkeyed BLAKE2b-512 hash of the buffered message bytes.
    #[test]
    fn a_wiped_state_forgets_the_key() {
        for (len, message) in [(20, &[0x42; 20][..]), (40, &[0x42; 127][..])] {
            let mut mac = KeyedBlake2b::new(&[0xa7; 40][..len], message);
            let mut keyed = [0; 64];
            mac.clone().finalize_into(&mut keyed);
            mac.wipe();
            let mut wiped = [0; 64];
            mac.finalize_into(&mut wiped);
            assert_ne!(wiped, keyed);
            assert_eq!(wiped[..], Blake2b512::digest(message)[..]);
        }
    }

    #[test]
    fn short_prefix_does_not_retain_key_bytes_past_the_cursor() {
        // get_data() hides unused bytes, but Clone copies the entire block.
        // The pinned buffer's Debug exposes that block. Use synthetic keys only
        // and check that the comparison actually detects a stale key tail.
        let mut padded = [0u8; 128];
        padded[..40].fill(0xa7);
        let prefix = [0x42; 19];
        let clean = Buffer::<Blake2bVarCore>::new(&prefix);
        let mut stale = Buffer::<Blake2bVarCore>::new(&padded);
        stale.digest_blocks(&prefix, |_| {});
        assert_eq!(stale.get_data(), clean.get_data());
        assert_ne!(format!("{stale:?}"), format!("{clean:?}"));

        for len in [20, 40] {
            let mac = KeyedBlake2b::new(&padded[..len], &prefix);
            assert_eq!(format!("{:?}", mac.clone().buffer), format!("{clean:?}"));
        }
    }

    #[test]
    fn cloned_buffers_contain_only_the_message_suffix() {
        for len in [20, 40] {
            let mac = KeyedBlake2b::new(&[0xa7; 40][..len], &[0x42; 20]);
            for (length, buffered) in [(20, 20), (128, 128), (129, 1)] {
                let mut attempt = mac.clone();
                attempt.update(&[0x42; 129][20..length]);
                for state in [attempt.clone(), attempt] {
                    assert_eq!(state.buffer.get_data(), &[0x42; 128][..buffered]);
                }
            }
        }
    }
}
