//! The stored public part of the device's W375 key, and the MAC that ties it to the seed.

use alloc::vec::Vec;

use bonsai::v2::{
    params::{LIVE_HEIGHT, N},
    KeyMode, SigningKey, PUBLIC_KEY_BYTES,
};
use orchard::hardware_wallet::{KeyCommitmentExtra, BONSAI_V2};
use subtle::ConstantTimeEq;

use crate::Secrets;

/// Marks a stored record. The last byte is the format version.
const HEADER: &[u8; 5] = b"ZHWK\x01";
/// The top tree's leaves a regular W375 key builds.
const LEAVES: usize = 1 << LIVE_HEIGHT;
const KEY_DIGEST_BYTES: usize = 32;
const MAC_BYTES: usize = 32;
/// The bytes of the values the phone needs at pairing: `k` then `r`.
pub const PAIRING_BYTES: usize = KEY_DIGEST_BYTES + 32;
/// The bytes of a stored record: the header, the public key, its digest `k`, the top tree's
/// leaves, then the MAC of all of those.
pub const RECORD_BYTES: usize =
    HEADER.len() + PUBLIC_KEY_BYTES + KEY_DIGEST_BYTES + LEAVES * N + MAC_BYTES;

/// Why the device didn't use a stored record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// Nothing is stored, as before the first setup.
    Missing,
    /// A record is stored, but its MAC isn't this seed's: it was changed, or it belongs to
    /// another seed.
    Mac,
    /// The record passed its MAC but doesn't parse, or its leaves don't hash to its public key.
    Malformed,
}

/// The public part of the device's W375 key: its public key and the leaves of its top tree.
/// The device stores it, MAC'd, so it never rebuilds the key to read its public key or sign.
pub struct Record {
    public_key: [u8; PUBLIC_KEY_BYTES],
    leaves: Vec<[u8; N]>,
}

/// A record the device rebuilt because the stored one failed, and the bytes to store in its
/// place.
pub struct Rebuilt {
    /// Why the stored record wasn't used.
    pub why: RecordError,
    /// The new record, MAC'd.
    pub bytes: Vec<u8>,
}

impl Record {
    /// Builds the W375 key from `secrets`, about 6 s on a Keystone, and keeps its public part.
    fn build(secrets: &Secrets) -> (SigningKey, Self) {
        let mut device = secrets.device();
        let key = SigningKey::from_seed(
            KeyMode::Regular,
            &mut device.bonsai_secret,
            device.bonsai_public_seed,
        );
        let record = Self {
            public_key: key.public_key(),
            leaves: key.top_leaves().to_vec(),
        };
        (key, record)
    }

    /// The bytes to store: the record and its MAC under `secrets`.
    pub fn encode(&self, secrets: &Secrets) -> Vec<u8> {
        let mut out = Vec::with_capacity(RECORD_BYTES);
        out.extend_from_slice(HEADER);
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&self.key_digest().to_bytes());
        for leaf in &self.leaves {
            out.extend_from_slice(leaf);
        }
        let tag = mac(secrets, &out);
        out.extend_from_slice(&tag);
        out
    }

    /// Reads a record from `stored`, the start of the device's record storage. Checks its MAC
    /// under `secrets` before it reads anything else in it.
    pub fn open(secrets: &Secrets, stored: &[u8]) -> Result<Self, RecordError> {
        let stored = stored.get(..RECORD_BYTES).ok_or(RecordError::Missing)?;
        let (body, tag) = stored.split_at(RECORD_BYTES - MAC_BYTES);
        if !bool::from(mac(secrets, body).ct_eq(tag)) {
            // Only to say why: nothing in a record that failed is used.
            return Err(if body.starts_with(HEADER) {
                RecordError::Mac
            } else {
                RecordError::Missing
            });
        }
        let body = body.strip_prefix(HEADER).ok_or(RecordError::Malformed)?;
        let (public_key, body) = body.split_at(PUBLIC_KEY_BYTES);
        let (key_digest, leaves) = body.split_at(KEY_DIGEST_BYTES);
        let record = Self {
            public_key: public_key.try_into().expect("PUBLIC_KEY_BYTES bytes"),
            leaves: leaves
                .chunks_exact(N)
                .map(|leaf| leaf.try_into().expect("N bytes"))
                .collect(),
        };
        if record.key_digest().to_bytes() != key_digest {
            return Err(RecordError::Malformed);
        }
        Ok(record)
    }

    /// Builds the record for `secrets` from scratch, with the bytes to store.
    pub fn create(secrets: &Secrets) -> (Self, Vec<u8>) {
        let (_, record) = Self::build(secrets);
        let bytes = record.encode(secrets);
        (record, bytes)
    }

    /// What the phone needs to compute this device's key commitment: `k`, then the
    /// commitment trapdoor `r`.
    pub fn pairing(&self, secrets: &Secrets) -> [u8; PAIRING_BYTES] {
        let mut out = [0; PAIRING_BYTES];
        out[..KEY_DIGEST_BYTES].copy_from_slice(&self.key_digest().to_bytes());
        out[KEY_DIGEST_BYTES..].copy_from_slice(&secrets.device().trapdoor.to_bytes());
        out
    }

    /// The Bonsai public key.
    pub fn public_key(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        &self.public_key
    }

    /// The digest `k` of the public key, which a key commitment binds.
    pub fn key_digest(&self) -> KeyCommitmentExtra {
        BONSAI_V2.key_digest(&self.public_key)
    }

    /// Restores the signing key from `secrets` and the stored leaves, without rebuilding the
    /// leaves. Fails if they don't hash to the public key.
    fn signing_key(&self, secrets: &Secrets) -> Result<SigningKey, RecordError> {
        let mut device = secrets.device();
        SigningKey::from_seed_and_top_leaves(
            KeyMode::Regular,
            &mut device.bonsai_secret,
            &self.public_key,
            &self.leaves,
        )
        .map_err(|_| RecordError::Malformed)
    }
}

/// The signing key for a payment: restored from the record in `stored`, or rebuilt from
/// `secrets` when that fails, with the bytes to store in place of the old ones.
pub fn signing_key(secrets: &Secrets, stored: &[u8]) -> (SigningKey, Option<Rebuilt>) {
    let restored = Record::open(secrets, stored).and_then(|record| record.signing_key(secrets));
    match restored {
        Ok(key) => (key, None),
        Err(why) => {
            let (key, record) = Record::build(secrets);
            let bytes = record.encode(secrets);
            (key, Some(Rebuilt { why, bytes }))
        }
    }
}

/// The MAC of `body` under the key `secrets` derives for it: keyed BLAKE2b-256.
fn mac(secrets: &Secrets, body: &[u8]) -> [u8; MAC_BYTES] {
    let tag = blake2b_simd::Params::new()
        .hash_length(MAC_BYTES)
        .key(&secrets.mac_key()[..])
        .hash(body);
    tag.as_bytes().try_into().expect("MAC_BYTES bytes")
}

#[cfg(test)]
mod tests {
    use super::*;
    use bonsai::v2::verify;
    use orchard::hardware_wallet::KeyCommitmentTrapdoor;

    fn secrets(byte: u8) -> Secrets {
        Secrets::from_seed(&[byte; 64]).unwrap()
    }

    /// A stored record opens to the key the seed builds, and its restored key signs what that
    /// key's public key verifies.
    #[test]
    fn a_stored_record_restores_the_seeds_key() {
        let ours = secrets(1);
        let (built, record) = Record::build(&ours);
        let stored = record.encode(&ours);
        assert_eq!(stored.len(), RECORD_BYTES);

        assert_eq!(Record::create(&ours).1, stored);

        let opened = Record::open(&ours, &stored).unwrap();
        assert_eq!(opened.public_key(), &built.public_key());
        let pairing = opened.pairing(&ours);
        assert_eq!(
            pairing[..32],
            BONSAI_V2.key_digest(&built.public_key()).to_bytes()
        );
        assert_eq!(
            pairing[32..],
            KeyCommitmentTrapdoor::from_spending_key(ours.spending_key()).to_bytes()
        );

        let (key, rebuilt) = signing_key(&ours, &stored);
        assert!(rebuilt.is_none());
        let signature = key.sign(b"sighash", BONSAI_V2.context).unwrap();
        assert_eq!(
            signature,
            built.sign(b"sighash", BONSAI_V2.context).unwrap()
        );
        assert!(verify(
            &built.public_key(),
            b"sighash",
            BONSAI_V2.context,
            &signature
        ));
    }

    /// Erased flash, a changed byte anywhere, another seed's record, and a record that holds
    /// another seed's valid public key and leaves all fail. Each is rebuilt from the seed, so
    /// the device signs only with its own key.
    #[test]
    fn a_record_that_fails_its_mac_is_rebuilt_and_never_used() {
        let ours = secrets(1);
        let theirs = secrets(2);
        let (own_key, record) = Record::build(&ours);
        let stored = record.encode(&ours);
        let (_, their_record) = Record::build(&theirs);
        let their_stored = their_record.encode(&theirs);

        // Their public key and leaves under our header, with their MAC or with ours over
        // our own body.
        let mut swapped = their_stored.clone();
        swapped[RECORD_BYTES - MAC_BYTES..].copy_from_slice(&stored[RECORD_BYTES - MAC_BYTES..]);
        let mut changed_leaf = stored.clone();
        changed_leaf[HEADER.len() + PUBLIC_KEY_BYTES + KEY_DIGEST_BYTES] ^= 1;
        let mut changed_mac = stored.clone();
        changed_mac[RECORD_BYTES - 1] ^= 1;

        for (bad, why) in [
            (alloc::vec![0xff; 0x5000], RecordError::Missing),
            (stored[..RECORD_BYTES - 1].to_vec(), RecordError::Missing),
            (their_stored, RecordError::Mac),
            (swapped, RecordError::Mac),
            (changed_leaf, RecordError::Mac),
            (changed_mac, RecordError::Mac),
        ] {
            assert_eq!(Record::open(&ours, &bad).err(), Some(why));

            let (key, rebuilt) = signing_key(&ours, &bad);
            assert_eq!(key.public_key(), own_key.public_key());
            let rebuilt = rebuilt.expect("a rebuild");
            assert_eq!(rebuilt.why, why);
            assert_eq!(rebuilt.bytes, stored);
        }
    }
}
