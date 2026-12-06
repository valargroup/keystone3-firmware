//! Bonsai receiver provisioning for a device paired to a test wallet. The keys follow the
//! software wallet's provisional derivation, so they are not for live funds.
#![no_std]

extern crate alloc;
use alloc::string::String;
use bonsai::{KeyMode, SigningKey};
use sha2::{Digest, Sha256};
use zcash_address::unified::{pq_lookup, PqReceiver, PqScheme};
use zcash_protocol::consensus::{NetworkConstants, NetworkType};
use zeroize::Zeroizing;
use zip32::{
    registered::{self, PathElement},
    ChildIndex,
};

/// A Bonsai receiver owned by the device account at the requested child index.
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

/// Derives the wallet's regular Bonsai key on `network` for a single index. Returns public
/// data only.
pub fn provision(
    seed: &[u8],
    network: NetworkType,
    account: u32,
    index: u32,
) -> Result<Receiver, DerivationError> {
    Ok(Receiver::from_public_key(
        network,
        derive_regular_key(seed, network, account, index)?.public_key(),
    ))
}

/// Derives the private key the device signs with, at the software wallet's provisional
/// registered ZIP 32 path `coin_type' / account' / index'`. The tag on the index binds
/// derivation version 1, the Bonsai scheme, the regular profile and the network, which
/// separates Testnet from Regtest.
pub fn derive_regular_key(
    seed: &[u8],
    network: NetworkType,
    account: u32,
    index: u32,
) -> Result<SigningKey, DerivationError> {
    if account >= (1 << 31) || index >= (1 << 31) - 1 {
        return Err(DerivationError::Origin);
    }
    let tag = [
        1,
        1,
        0,
        match network {
            NetworkType::Main => 0,
            NetworkType::Test => 1,
            NetworkType::Regtest => 2,
        },
    ];
    let path = [
        PathElement::new(ChildIndex::hardened(network.coin_type()), &[]),
        PathElement::new(ChildIndex::hardened(account), &[]),
        PathElement::new(ChildIndex::hardened(index), &tag),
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
    fn from_public_key(network: NetworkType, public_key: [u8; 40]) -> Self {
        let mut body = [0u8; 42];
        body[0] = 40;
        body[1..41].copy_from_slice(&public_key);
        body[41] = 0xba; // OP_CHECKBONSAISIG
        let commitment = Sha256::digest(body).into();
        Self {
            public_key,
            commitment,
            address: pq_lookup::encode(network, PqReceiver::new(PqScheme::Bonsai, commitment)),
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
            let network = match fields[0] {
                "main" => NetworkType::Main,
                "test" => NetworkType::Test,
                "regtest" => NetworkType::Regtest,
                other => panic!("unknown network {other}"),
            };
            let key = provision(
                &seed,
                network,
                fields[1].parse().unwrap(),
                fields[2].parse().unwrap(),
            )
            .unwrap();
            assert_eq!(hex::encode(key.public_key), fields[3]);
            assert_eq!(hex::encode(key.commitment), fields[4]);
            assert_eq!(key.address, fields[5]);
        }
    }
}
