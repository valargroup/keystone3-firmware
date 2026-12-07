//! Review and authorize a wallet PCZT using the disposable Regtest device account.
#![no_std]
extern crate alloc;

#[cfg(feature = "review-count")]
extern crate std;
#[cfg(feature = "review-count")]
std::thread_local! {
    /// Bonsai sign calls on this thread, for tests that count them (device-testing-32).
    pub static REVIEW_SIGN_CALLS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

use address::{
    ToAddress, ZcashAddress,
    unified::{PqReceiver, PqScheme, pq_lookup},
};
use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use app_zcash_bonsai::derive_regular_key;
use primitives::transaction::Transaction;
use protocol::{
    consensus::{BlockHeight, BranchId, NetworkType},
    local_consensus::LocalNetwork,
};
use transparent::{
    address::TransparentAddress,
    keys::{AccountPrivKey, NonHardenedChildIndex},
};
use wallet_pczt::v3::Pczt;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Capacity,
    Envelope,
    Funding,
    Key,
    Change,
    Output,
    Declined,
    Signing,
}

/// Public child locators in transparent input order. The firmware verifies each derived script.
pub struct LegacyKey {
    pub internal: bool,
    pub index: u32,
}

/// At most one wallet-owned PQ change output is hidden from the recipient list.
/// Both indices are checked against the actual transaction and the device's seed.
pub struct Change {
    pub pq_output: usize,
    pub key_index: u32,
}

pub struct Request<'a> {
    pub envelope: &'a [u8],
    pub funding_transactions: &'a [&'a [u8]],
    pub account: u32,
    pub legacy_keys: &'a [LegacyKey],
    pub pq_keys: &'a [u32],
    pub change: Option<Change>,
}

pub struct ReviewedOutput {
    pub address: String,
    pub amount_zat: u64,
    pub change: bool,
}

/// Intended for the trusted device screen. Amounts and destinations come from the parsed coins.
pub struct Review {
    pub network: NetworkType,
    pub outputs: Vec<ReviewedOutput>,
    pub fee_zat: u64,
}

impl Request<'_> {
    /// Verifies the full funding transactions, derives the requested keys and computes the
    /// review before calling the approval UI. A refusal returns without making a signature.
    pub fn authorize(
        &self,
        seed: &[u8],
        network: &LocalNetwork,
        target: BlockHeight,
        transport_capacity: usize,
        approve: impl FnOnce(&Review) -> bool,
    ) -> Result<Vec<u8>, Error> {
        let received = self
            .funding_transactions
            .iter()
            .try_fold(self.envelope.len(), |len, f| len.checked_add(f.len()))
            .ok_or(Error::Capacity)?;
        if received > transport_capacity {
            return Err(Error::Capacity);
        }
        let mut pczt = Pczt::parse(self.envelope, network, target).map_err(|_| Error::Envelope)?;
        let pq = pczt.pq_transparent();
        let legacy = pczt.transparent();
        if self.legacy_keys.len() != legacy.inputs().len()
            || self.pq_keys.len() != pq.inputs().len()
        {
            return Err(Error::Key);
        }
        // Common's PQ signer skips an input that already has a bare signature or a final
        // script, so only the others need reply space. A bare Bonsai signature is 7,812
        // bytes plus its postcard length. Legacy inputs are signed again, and each entry
        // holds a compressed public key, a DER signature and their length prefixes.
        let unsigned_pq_inputs = pq
            .inputs()
            .iter()
            .filter(|input| input.signature().is_none() && input.script_sig().is_none())
            .count();
        let reply_bound = unsigned_pq_inputs
            .checked_mul(7816)
            .and_then(|n| {
                self.legacy_keys
                    .len()
                    .checked_mul(112)
                    .and_then(|m| n.checked_add(m))
            })
            .and_then(|n| n.checked_add(self.envelope.len()))
            .ok_or(Error::Capacity)?;
        if reply_bound > transport_capacity {
            return Err(Error::Capacity);
        }
        let funding = self
            .funding_transactions
            .iter()
            .map(|bytes| {
                let mut reader = *bytes;
                let tx =
                    Transaction::read(&mut reader, BranchId::Nu8).map_err(|_| Error::Funding)?;
                if !reader.is_empty() {
                    return Err(Error::Funding);
                }
                Ok(tx)
            })
            .collect::<Result<Vec<_>, _>>()?;
        pczt.verify_spent_coins(&funding)
            .map_err(|_| Error::Funding)?;
        let account = zip32::AccountId::try_from(self.account).map_err(|_| Error::Key)?;
        let legacy_key = |hint: &LegacyKey| {
            let index = NonHardenedChildIndex::from_index(hint.index).ok_or(Error::Key)?;
            let account_key =
                AccountPrivKey::from_seed(network, seed, account).map_err(|_| Error::Key)?;
            if hint.internal {
                account_key.derive_internal_secret_key(index)
            } else {
                account_key.derive_external_secret_key(index)
            }
            .map_err(|_| Error::Key)
        };
        for (input, hint) in legacy.inputs().iter().zip(self.legacy_keys) {
            let secret = legacy_key(hint)?;
            let public = secp256k1::PublicKey::from_secret_key(&secret);
            if TransparentAddress::from_script_from_chain(input.script_pubkey())
                != Some(TransparentAddress::from_pubkey(&public))
            {
                return Err(Error::Key);
            }
        }
        for (input, index) in pq.inputs().iter().zip(self.pq_keys) {
            let receiver =
                app_zcash_bonsai::provision(seed, self.account, *index).map_err(|_| Error::Key)?;
            if input.coin().commitment() != &receiver.commitment {
                return Err(Error::Key);
            }
        }
        // The review lists only transparent outputs, so a payment that moves Ironwood value
        // is refused.
        if pczt.spends_ironwood_notes().map_err(|_| Error::Envelope)?
            || !pczt
                .ironwood_outputs()
                .map_err(|_| Error::Envelope)?
                .is_empty()
        {
            return Err(Error::Output);
        }
        let regtest = NetworkType::Regtest;
        let mut outputs = Vec::new();
        for out in legacy.outputs() {
            let address = match TransparentAddress::from_script_pubkey(out.script_pubkey())
                .ok_or(Error::Output)?
            {
                TransparentAddress::PublicKeyHash(hash) => {
                    ZcashAddress::from_transparent_p2pkh(regtest, hash)
                }
                TransparentAddress::ScriptHash(hash) => {
                    ZcashAddress::from_transparent_p2sh(regtest, hash)
                }
            };
            outputs.push(ReviewedOutput {
                address: address.to_string(),
                amount_zat: out.value().into_u64(),
                change: false,
            });
        }
        if self
            .change
            .as_ref()
            .is_some_and(|change| change.pq_output >= pq.outputs().len())
        {
            return Err(Error::Change);
        }
        for (i, output) in pq.outputs().iter().enumerate() {
            let coin = output.txout();
            if coin.format() != 0 || coin.scheme() != 1 {
                return Err(Error::Output);
            }
            let change = self.change.as_ref().filter(|change| change.pq_output == i);
            if let Some(hint) = change {
                let own = app_zcash_bonsai::provision(seed, self.account, hint.key_index)
                    .map_err(|_| Error::Key)?;
                if own.commitment != *coin.commitment() {
                    return Err(Error::Change);
                }
            }
            outputs.push(ReviewedOutput {
                address: pq_lookup::encode(
                    regtest,
                    PqReceiver::new(PqScheme::Bonsai, *coin.commitment()),
                ),
                amount_zat: coin.value().into_u64(),
                change: change.is_some(),
            });
        }
        let review = Review {
            network: regtest,
            outputs,
            fee_zat: pczt.fee().map_err(|_| Error::Envelope)?.into_u64(),
        };
        if !approve(&review) {
            return Err(Error::Declined);
        }
        for (i, hint) in self.legacy_keys.iter().enumerate() {
            pczt.sign_legacy(i, &legacy_key(hint)?, &funding)
                .map_err(|_| Error::Signing)?;
        }
        pczt.sign_bonsai(&funding, |request| {
            let index = *self.pq_keys.get(request.pq_input()).ok_or(Error::Key)?;
            let key = derive_regular_key(seed, self.account, index).map_err(|_| Error::Key)?;
            if request.public_key() != key.public_key() {
                return Err(Error::Key);
            }
            let context = request.signing_context();
            let mut message = Vec::with_capacity(1 + context.len() + request.digest().len());
            message.push(u8::try_from(context.len()).map_err(|_| Error::Signing)?);
            message.extend_from_slice(context);
            message.extend_from_slice(request.digest());
            #[cfg(feature = "review-count")]
            REVIEW_SIGN_CALLS.set(REVIEW_SIGN_CALLS.get() + 1);
            Ok(Some(key.sign(&message).to_vec()))
        })
        .map_err(|_| Error::Signing)?;
        let reply = pczt.serialize();
        if reply.len() > transport_capacity {
            return Err(Error::Capacity);
        }
        Ok(reply)
    }
}
