//! What the device derives from its seed for the key switch.

use alloc::{format, string::String};

use orchard::{hardware_wallet::DeviceSecrets, keys::SpendingKey};
use zcash_protocol::consensus::{NetworkConstants, NetworkType};
use zeroize::Zeroizing;

/// The `PRF^expand_sk` domain of the key that MACs the stored [`Record`](crate::Record).
/// Device-local, so no spec needs to assign it, but it must not collide with any other
/// `PRF^expand_sk` input. orchard's key switch takes 0xF0 and 0xF1 for the Bonsai key's
/// inputs and 0xFC, 0xFD and 0xFE for the key commitment.
const RECORD_MAC_DOMAIN: u8 = 0xf2;

/// The account's spending key, from which the device derives everything else for the key
/// switch: the Bonsai key's inputs and `s` with orchard's [`DeviceSecrets`], and the record's
/// MAC key.
pub struct Secrets {
    sk: SpendingKey,
    network: NetworkType,
}

impl Drop for Secrets {
    /// Wipes the spending key, which orchard's type doesn't do itself.
    fn drop(&mut self) {
        // SAFETY: the key is 32 plain bytes, which nothing reads after this.
        unsafe { zeroize::zeroize_flat_type(&mut self.sk) }
    }
}

impl Secrets {
    /// Reconstruct the switched receiver from the device seed for voting.
    pub fn switched_viewing_key(&self) -> Option<[u8; 96]> {
        let (record, _) = crate::Record::create(self);
        let fvk = orchard::keys::FullViewingKey::from(self.spending_key());
        orchard::hardware_wallet::bonsai_viewing_key(&fvk, record.public_key())
            .map(|v| v.to_bytes())
    }

    /// Derives the spending key of account 0 on `network`, the one the device exports, from
    /// `seed`, a ZIP 32 seed of 32 to 252 bytes.
    pub fn from_seed(seed: &[u8], network: NetworkType) -> Result<Self, String> {
        let sk = SpendingKey::from_zip32_seed(seed, network.coin_type(), zip32::AccountId::ZERO)
            .map_err(|error| format!("ZIP 32: {error:?}"))?;
        Ok(Self { sk, network })
    }

    /// The network of the account.
    pub(crate) fn network(&self) -> NetworkType {
        self.network
    }

    /// The account's spending key, which only the key switch authorization proof takes.
    pub fn spending_key(&self) -> &SpendingKey {
        &self.sk
    }

    /// The Bonsai key's secret input, its public seed, and the trapdoor secret `s`.
    pub(crate) fn device(&self) -> DeviceSecrets {
        DeviceSecrets::derive(&self.sk)
    }

    /// The key that MACs the stored record: the first 32 bytes of
    /// `PRF^expand_sk([RECORD_MAC_DOMAIN])`.
    pub(crate) fn mac_key(&self) -> Zeroizing<[u8; 32]> {
        let digest = Zeroizing::new(
            *blake2b_simd::Params::new()
                .personal(b"Zcash_ExpandSeed")
                .to_state()
                .update(self.sk.to_bytes())
                .update(&[RECORD_MAC_DOMAIN])
                .finalize()
                .as_array(),
        );
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&digest[..32]);
        key
    }
}
