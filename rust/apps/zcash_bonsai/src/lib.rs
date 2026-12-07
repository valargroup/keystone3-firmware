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
/// Version one uses wallet #423's provisional registered ZIP 32 path and context.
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
            address: pq_lookup::encode(
                NetworkType::Regtest,
                PqReceiver::new(PqScheme::Bonsai, commitment),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{format, vec::Vec};

    /// device-testing-38: the device restores the receivers that the software wallet derives
    /// from the same seed. `wallet_recovery_vectors.txt` is the wallet's own file, copied byte
    /// for byte from zakura-core/wallet-libraries
    /// `librustzcash/zcash_client_backend/src/pq_transparent/bonsai_recovery_vectors.txt` at
    /// `2bb3ab2c524b261bf1b066f81cfbf9175b383724`; CI checks the copy against that revision.
    #[test]
    fn matches_the_software_wallet_recovery_vectors() {
        let seed: [u8; 32] = core::array::from_fn(|i| i as u8);
        let mut failures = Vec::new();
        for row in include_str!("wallet_recovery_vectors.txt")
            .lines()
            .filter(|row| !row.starts_with('#'))
        {
            let fields: Vec<_> = row.split_whitespace().collect();
            let (account, index) = (fields[0].parse().unwrap(), fields[1].parse().unwrap());
            let key = provision(&seed, account, index).unwrap();
            for (column, device, wallet) in [
                ("public key", hex::encode(key.public_key), fields[2]),
                ("commitment", hex::encode(key.commitment), fields[3]),
                ("address", key.address.clone(), fields[4]),
            ] {
                if device != wallet {
                    failures.push(format!(
                        "account {account} index {index} {column}: device {device}, wallet {wallet}"
                    ));
                }
            }
        }
        assert!(failures.is_empty(), "device-testing-38: {failures:#?}");
    }
}
