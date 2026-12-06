//! Bonsai receiver provisioning for a device paired to a disposable Regtest wallet.
#![no_std]

extern crate alloc;
use alloc::string::String;
use bonsai::{KeyMode, SigningKey};
use sha2::{Digest, Sha256};
use zcash_address::unified::{pq_lookup, PqReceiver, PqScheme};
use zcash_protocol::consensus::NetworkType;
use zeroize::Zeroizing;
use zip32::{
    registered::{self, PathElement},
    ChildIndex,
};

/// A Regtest Bonsai receiver owned by the device account at the requested child index.
pub struct Receiver {
    pub public_key: [u8; 40],
    pub commitment: [u8; 32],
    pub address: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum DerivationError {
    Origin,
    Seed,
}

/// Derives the wallet's regular Bonsai key for a single index. Returns public data only.
/// Version one uses wallet #423's provisional registered ZIP 32 path and context, and the
/// Bonsai 0.2.0 key generation that wallet-libraries and Common use.
pub fn provision(seed: &[u8], account: u32, index: u32) -> Result<Receiver, DerivationError> {
    Ok(Receiver::from_public_key(
        derive_regular_key(seed, account, index)?.public_key(),
    ))
}

/// Derives the private key used by the device's reviewed Regtest signing operation.
pub fn derive_regular_key(
    seed: &[u8],
    account: u32,
    index: u32,
) -> Result<SigningKey, DerivationError> {
    if account >= (1 << 31) || index >= (1 << 31) - 1 {
        return Err(DerivationError::Origin);
    }
    let path = [
        PathElement::new(ChildIndex::hardened(1), &[]),
        PathElement::new(ChildIndex::hardened(account), &[]),
        PathElement::new(ChildIndex::hardened(index), &[1, 1, 0, 2]),
    ];
    let material = Zeroizing::new(
        registered::cryptovalue_from_subpath(
            b"Zakura PQ transparent keys PROVISIONAL",
            seed,
            0xffff,
            &path,
        )
        .map_err(|_| DerivationError::Seed)?,
    );
    let part = |i: usize| {
        material[i * 20..(i + 1) * 20]
            .try_into()
            .expect("fixed-size ZIP 32 material")
    };
    Ok(SigningKey::from_seeds(
        KeyMode::Regular,
        part(0),
        part(1),
        part(2),
    ))
}

impl Receiver {
    fn from_public_key(public_key: [u8; 40]) -> Self {
        let mut body = [0u8; 42];
        body[0] = 40;
        body[1..41].copy_from_slice(&public_key);
        body[41] = 0xba; // OP_CHECKBONSAISIG
        let commitment = Sha256::digest(body).into();
        Self {
            public_key,
            commitment,
            address: pq_lookup::encode(NetworkType::Regtest, PqReceiver::new(PqScheme::Bonsai, commitment)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matches_the_software_wallet_recovery_vectors() {
        let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
        for row in include_str!("recovery_vectors.txt")
            .lines()
            .filter(|row| !row.starts_with('#'))
        {
            let fields: alloc::vec::Vec<_> = row.split_whitespace().collect();
            let key = provision(
                &seed,
                fields[0].parse().unwrap(),
                fields[1].parse().unwrap(),
            )
            .unwrap();
            assert_eq!(hex::encode(key.public_key), fields[2]);
            assert_eq!(hex::encode(key.commitment), fields[3]);
            assert_eq!(key.address, fields[4]);
        }
    }

    #[test]
    fn device_signature_matches_the_wallet_and_the_release_verifier() {
        // The host signer frames a PQ digest as the context length, Common's Regtest
        // Bonsai signing context, then the digest.
        let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
        let context = b"ZCASH/PQ/OUT/regtest\x00\x01";
        let mut message = alloc::vec![context.len() as u8];
        message.extend_from_slice(context);
        message.extend_from_slice(&[7; 32]);
        let signature = derive_regular_key(&seed, 0, 0).unwrap().sign(&message);
        // wallet-libraries 390da058 (SeedPqSigner::sign) produced the same signature bytes.
        assert_eq!(
            hex::encode(Sha256::digest(signature)),
            "0aa56e5ea37192f471ede208a87d40b5909ff95028641ef03eba83db22ff53b2"
        );
        let public_key = provision(&seed, 0, 0).unwrap().public_key;
        assert!(bonsai::verify(&public_key, &message, &signature));
        let last = message.len() - 1;
        message[last] ^= 1;
        assert!(!bonsai::verify(&public_key, &message, &signature));
    }

    #[test]
    fn draft_single_key_and_typed_output() {
        let public_key = hex::decode(
            "c7dafd90b356690c2fc2e5f89bbe5174172acde077a719deace0852d8a65eec1bbb72d4c40759d07",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let receiver = Receiver::from_public_key(public_key);
        assert_eq!(
            hex::encode(receiver.commitment),
            "28e3c0184c4c19c99ba71f135629cc9be25f4ecd0dc8429265e1c6e6cb70012e"
        );
        assert_eq!(
            pq_lookup::parse(&receiver.address, NetworkType::Regtest)
                .unwrap()
                .commitment(),
            &receiver.commitment
        );
        assert!(receiver.address.starts_with("turegtest1"));
        let mut out = [0u8; 42];
        out[..8].copy_from_slice(&10_000_000_000u64.to_le_bytes());
        out[9] = 1;
        out[10..].copy_from_slice(&receiver.commitment);
        assert_eq!(
            hex::encode(out),
            "00e40b5402000000000128e3c0184c4c19c99ba71f135629cc9be25f4ecd0dc8429265e1c6e6cb70012e"
        );
        assert_eq!(bonsai::SIGNATURE_BYTES, 7812);
    }
}
