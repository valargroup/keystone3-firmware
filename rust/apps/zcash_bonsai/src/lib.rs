//! Bonsai receiver provisioning for a device paired to a test wallet. The keys follow the
//! software wallet's provisional derivation, so they are not for live funds.
#![no_std]

extern crate alloc;
use alloc::string::String;
use bonsai::{params::N, KeyMode, SigningKey};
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

/// Derives the private key the device signs with, as the software wallet's provisional
/// derivation does: ZIP 32 registered key derivation at `zip' / coin_type' / account' /
/// index'[scheme, profile]`. The network enters only through the coin type, so Testnet and
/// Regtest share keys. The first 60 bytes of the result are the Bonsai secret, then its
/// public seed.
pub fn derive_regular_key(
    seed: &[u8],
    network: NetworkType,
    account: u32,
    index: u32,
) -> Result<SigningKey, DerivationError> {
    if account >= (1 << 31) || index >= (1 << 31) - 1 {
        return Err(DerivationError::Origin);
    }
    let path = [
        PathElement::new(ChildIndex::hardened(network.coin_type()), &[]),
        PathElement::new(ChildIndex::hardened(account), &[]),
        // The Bonsai scheme and the regular profile.
        PathElement::new(ChildIndex::hardened(index), &[1, 0]),
    ];
    let material = Zeroizing::new(
        registered::cryptovalue_from_subpath(b"Zcash PQ transparent keys", seed, 0xfffe, &path)
            .map_err(|_| DerivationError::Seed)?,
    );
    let (secret, public_seed) = material[..3 * N].split_at(2 * N);
    Ok(SigningKey::from_seed(
        KeyMode::Regular,
        secret.try_into().expect("the first 2 * N bytes"),
        public_seed.try_into().expect("the next N bytes"),
    ))
}

impl Receiver {
    /// The receiver whose single-key Bonsai body holds `public_key`, with its commitment
    /// and its address on `network`.
    pub fn from_public_key(network: NetworkType, public_key: [u8; 40]) -> Self {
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
