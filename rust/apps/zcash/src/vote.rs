//! QR-only voting authorizations for the first hardware account.
use crate::{errors::ZcashError, DeviceRng};
use alloc::string::ToString;
use zcash_vendor::{
    orchard::keys::{SpendAuthorizingKey, SpendingKey},
    pasta_curves::{group::ff::PrimeField, Fq},
    zcash_protocol::consensus::{Network, NetworkConstants},
    zip32::AccountId,
};

pub fn handles(data: &[u8]) -> bool {
    data.starts_with(b"ZV01")
}

fn invalid() -> ZcashError {
    ZcashError::InvalidPczt("Invalid voting delegation".to_string())
}

pub struct Vote {
    round: [u8; 32],
    authority: [u8; 32],
    fingerprint: [u8; 32],
    digest: [u8; 32],
    alpha: Fq,
    coin: u32,
}

pub fn check(data: &[u8], network: Network, account: u32, usb: bool) -> Result<Vote, ZcashError> {
    let coin = network.coin_type();
    if usb
        || account != 0
        || data.len() != 140
        || !handles(data)
        || data[4..8] != coin.to_le_bytes()
        || data[8..12] != [0; 4]
        || data[12..44] == [0; 32]
    {
        return Err(invalid());
    }
    let field = |i| data[i..i + 32].try_into().map_err(|_| invalid());
    let alpha = Option::from(Fq::from_repr(field(12)?)).ok_or_else(invalid)?;
    let hash = blake2b_simd::Params::new().hash_length(32).hash(data);
    Ok(Vote {
        round: field(44)?,
        authority: field(76)?,
        digest: field(108)?,
        alpha,
        coin,
        fingerprint: hash.as_bytes().try_into().map_err(|_| invalid())?,
    })
}

impl Vote {
    /// Identifiers to show from the exact request that was checked.
    pub fn round(&self) -> &[u8; 32] {
        &self.round
    }
    pub fn authority(&self) -> &[u8; 32] {
        &self.authority
    }
    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    /// Recheck the complete request against the one approved by the user.
    pub fn sign(self, reviewed: &[u8; 32], seed: &[u8]) -> Result<[u8; 64], ZcashError> {
        if reviewed != &self.fingerprint {
            return Err(invalid());
        }
        let sk = SpendingKey::from_zip32_seed(seed, self.coin, AccountId::ZERO)
            .map_err(|_| invalid())?;
        let ask = SpendAuthorizingKey::from(&sk);
        // A spend authorizes a 32-byte digest. Never sign that digest alone.
        let mut message = [0; 112];
        message[..16].copy_from_slice(b"ZcashVoteAuthV1!");
        message[16..48].copy_from_slice(&self.round);
        message[48..80].copy_from_slice(&self.authority);
        message[80..].copy_from_slice(&self.digest);
        Ok((&ask.randomize(&self.alpha).sign(DeviceRng, &message)).into())
    }
}
