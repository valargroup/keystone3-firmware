//! Review and sign a wallet PCZT using the disposable Regtest device account.
#![no_std]
extern crate alloc;

use address::{
    ToAddress, ZcashAddress,
    unified::{PqReceiver, PqScheme, pq_lookup},
};
use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};
use app_zcash_bonsai::derive_regular_key;
use primitives::transaction::{Transaction, pq::pczt::SignerError};
use protocol::{
    consensus::{BlockHeight, BranchId, NetworkConstants, NetworkType},
    local_consensus::LocalNetwork,
};
use transparent::address::TransparentAddress;
use wallet_pczt::v3::{BonsaiSigningError, LegacySigningError, Pczt};
use zip32::fingerprint::SeedFingerprint;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Capacity,
    Envelope,
    Funding,
    /// The request was made for another seed.
    Wallet,
    Key,
    Change,
    Output,
    Signing,
}

/// Public child locators in transparent input order. Signing checks each key against its
/// input's script.
#[derive(Clone, Copy)]
pub struct LegacyKey {
    pub internal: bool,
    pub index: u32,
}

/// The legacy transparent keys of the device's seed, which the firmware derives and
/// signs with itself.
pub trait LegacyKeys {
    /// The compressed public key at a BIP 44 path such as `m/44'/1'/0'/0/3`.
    fn public_key(&mut self, path: &str) -> Option<[u8; 33]>;
    /// A DER ECDSA signature over `digest` by the key at `path`.
    fn sign(&mut self, path: &str, digest: [u8; 32]) -> Option<Vec<u8>>;
}

/// At most one PQ output that the wallet says pays its own change. Signing checks it
/// against the device's seed.
#[derive(Clone, Copy)]
pub struct Change {
    pub pq_output: usize,
    pub key_index: u32,
}

pub struct Request<'a> {
    pub envelope: &'a [u8],
    pub funding_transactions: &'a [&'a [u8]],
    /// The ZIP 32 fingerprint of the seed the wallet built this payment for.
    pub seed_fingerprint: [u8; 32],
    pub account: u32,
    pub legacy_keys: &'a [LegacyKey],
    pub pq_keys: &'a [u32],
    pub change: Option<Change>,
}

pub struct ReviewedOutput {
    pub address: String,
    pub amount_zat: u64,
    /// The wallet marked this output as its change. [`Reviewed::sign`] refuses unless
    /// the device's seed owns it, so the screen says it is checked after unlocking.
    pub change: bool,
}

/// Intended for the trusted device screen. Amounts and destinations come from the parsed coins.
pub struct Review {
    pub network: NetworkType,
    pub account: u32,
    pub outputs: Vec<ReviewedOutput>,
    pub fee_zat: u64,
}

/// A checked request waiting for the user's approval. It holds everything signing needs
/// except the seed.
pub struct Reviewed {
    pczt: Pczt,
    funding: Vec<Transaction>,
    seed_fingerprint: [u8; 32],
    account: u32,
    legacy_keys: Vec<LegacyKey>,
    pq_keys: Vec<u32>,
    change: Option<Change>,
    transport_capacity: usize,
    review: Review,
}

impl Request<'_> {
    /// Checks the request against its funding transactions and the device's wallet, and
    /// computes what the screen shows, without the seed. `wallet` is the fingerprint of
    /// the device's seed. Ownership of the inputs and the change is checked when signing.
    pub fn review(
        &self,
        wallet: &[u8; 32],
        network: &LocalNetwork,
        target: BlockHeight,
        transport_capacity: usize,
    ) -> Result<Reviewed, Error> {
        if self.seed_fingerprint != *wallet {
            return Err(Error::Wallet);
        }
        let received = self
            .funding_transactions
            .iter()
            .try_fold(self.envelope.len(), |len, f| len.checked_add(f.len()))
            .ok_or(Error::Capacity)?;
        if received > transport_capacity {
            return Err(Error::Capacity);
        }
        let pczt = Pczt::parse(self.envelope, network, target).map_err(|_| Error::Envelope)?;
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
            .is_some_and(|change| change.pq_output >= pq.outputs().len())
        {
            return Err(Error::Change);
        }
        for (i, output) in pq.outputs().iter().enumerate() {
            let coin = output.txout();
            if coin.format() != 0 || coin.scheme() != 1 {
                return Err(Error::Output);
            }
            outputs.push(ReviewedOutput {
                address: pq_lookup::encode(
                    regtest,
                    PqReceiver::new(PqScheme::Bonsai, *coin.commitment()),
                ),
                amount_zat: coin.value().into_u64(),
                change: self.change.is_some_and(|change| change.pq_output == i),
            });
        }
        let review = Review {
            network: regtest,
            account: self.account,
            outputs,
            fee_zat: pczt.fee().map_err(|_| Error::Envelope)?.into_u64(),
        };
        Ok(Reviewed {
            pczt,
            funding,
            seed_fingerprint: self.seed_fingerprint,
            account: self.account,
            legacy_keys: self.legacy_keys.to_vec(),
            pq_keys: self.pq_keys.to_vec(),
            change: self.change,
            transport_capacity,
            review,
        })
    }
}

impl Reviewed {
    /// What the screen shows before the user approves.
    pub fn review(&self) -> &Review {
        &self.review
    }

    /// Signs the approved payment once the seed is unlocked, and returns the signed
    /// request. Refuses, without signing anything, unless the seed is the one the wallet
    /// named and owns the change. Each input is checked against its key as it is signed.
    pub fn sign(mut self, seed: &[u8], legacy: &mut impl LegacyKeys) -> Result<Vec<u8>, Error> {
        if SeedFingerprint::from_seed(seed).map(|f| f.to_bytes()) != Some(self.seed_fingerprint) {
            return Err(Error::Wallet);
        }
        if let Some(change) = self.change {
            let own = app_zcash_bonsai::provision(seed, self.account, change.key_index)
                .map_err(|_| Error::Key)?;
            if own.commitment
                != *self.pczt.pq_transparent().outputs()[change.pq_output]
                    .txout()
                    .commitment()
            {
                return Err(Error::Change);
            }
        }
        let coin_type = NetworkType::Regtest.coin_type();
        let paths: Vec<String> = self
            .legacy_keys
            .iter()
            .map(|key| {
                format!(
                    "m/44'/{coin_type}'/{}'/{}/{}",
                    self.account,
                    u32::from(key.internal),
                    key.index
                )
            })
            .collect();
        let public_keys = paths
            .iter()
            .map(|path| legacy.public_key(path).ok_or(Error::Key))
            .collect::<Result<Vec<_>, _>>()?;
        self.pczt
            .sign_legacy_external(
                public_keys.into_iter().enumerate(),
                &self.funding,
                |index, digest| legacy.sign(&paths[index], digest).ok_or(Error::Signing),
            )
            .map_err(|e| match e {
                LegacySigningError::Signer(e) => e,
                LegacySigningError::Proposal(_) => Error::Key,
            })?;
        let (account, pq_keys) = (self.account, &self.pq_keys);
        self.pczt
            .sign_bonsai(&self.funding, |request| {
                let index = *pq_keys.get(request.pq_input()).ok_or(Error::Key)?;
                let key = derive_regular_key(seed, account, index).map_err(|_| Error::Key)?;
                // Parsing checked that this public key commits to the coin being spent.
                if request.public_key() != key.public_key() {
                    return Err(Error::Key);
                }
                let context = request.signing_context();
                let mut message = Vec::with_capacity(1 + context.len() + request.digest().len());
                message.push(u8::try_from(context.len()).map_err(|_| Error::Signing)?);
                message.extend_from_slice(context);
                message.extend_from_slice(request.digest());
                Ok(Some(key.sign(&message).to_vec()))
            })
            .map_err(|e| match e {
                BonsaiSigningError::Signing(SignerError::Signer(e)) => e,
                _ => Error::Signing,
            })?;
        let reply = self.pczt.serialize();
        if reply.len() > self.transport_capacity {
            return Err(Error::Capacity);
        }
        Ok(reply)
    }
}
