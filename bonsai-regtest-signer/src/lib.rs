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
use serde::{Deserialize, Serialize};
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
#[derive(Clone, Copy, Serialize, Deserialize)]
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
#[derive(Clone, Copy, Serialize, Deserialize)]
pub struct Change {
    pub pq_output: u32,
    pub key_index: u32,
}

/// A wallet's request to sign one payment. On the wire it is [`Request::MAGIC`] followed
/// by the postcard encoding of these fields, carried in a `zcash-pczt` UR.
#[derive(Clone, Serialize, Deserialize)]
pub struct Request {
    /// The PCZT version 3 to sign.
    pub envelope: Vec<u8>,
    /// Every transaction whose outputs the payment spends.
    pub funding_transactions: Vec<Vec<u8>>,
    /// The ZIP 32 fingerprint of the seed the wallet built this payment for.
    pub seed_fingerprint: [u8; 32],
    pub account: u32,
    /// The height the wallet expects the payment to be mined at, since the device has no
    /// view of the chain.
    pub target_height: u32,
    pub legacy_keys: Vec<LegacyKey>,
    pub pq_keys: Vec<u32>,
    pub change: Option<Change>,
}

/// The device's Regtest schedule: NU6 through NU8 activate at height 103, as on the
/// wallet's Bonsai demo chain.
pub fn regtest() -> LocalNetwork {
    let early = Some(1.into());
    let later = Some(103.into());
    LocalNetwork {
        overwinter: early,
        sapling: early,
        blossom: early,
        heartwood: early,
        canopy: early,
        nu5: early,
        nu6: later,
        nu6_1: later,
        nu6_2: later,
        nu6_3: later,
        nu7: later,
        nu8: later,
    }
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

impl Request {
    /// Marks a signing request, so the device can tell it apart from a PCZT in the same
    /// UR type. The last byte is the format version.
    pub const MAGIC: &[u8] = b"ZBRQ\x01";

    /// Reads a request written by [`Request::encode`], refusing trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        decode(bytes, Self::MAGIC)
    }

    /// Writes the request in its wire format.
    pub fn encode(&self) -> Vec<u8> {
        encode(self, Self::MAGIC)
    }

    /// Checks the request against its funding transactions and the device's wallet, and
    /// computes what the screen shows, without the seed. `wallet` is the fingerprint of
    /// the device's seed. Ownership of the inputs and the change is checked when signing.
    pub fn review(self, wallet: &[u8; 32], transport_capacity: usize) -> Result<Reviewed, Error> {
        let target = BlockHeight::from(self.target_height);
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
        let pczt = Pczt::parse(&self.envelope, &regtest(), target).map_err(|_| Error::Envelope)?;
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
                let mut reader = bytes.as_slice();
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
            .is_some_and(|change| change.pq_output as usize >= pq.outputs().len())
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
                change: self
                    .change
                    .is_some_and(|change| change.pq_output as usize == i),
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
            legacy_keys: self.legacy_keys,
            pq_keys: self.pq_keys,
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
                != *self.pczt.pq_transparent().outputs()[change.pq_output as usize]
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

/// A wallet's request for the public keys of a run of the device's Bonsai receivers. On
/// the wire it is [`KeyRequest::MAGIC`] followed by the postcard encoding of these
/// fields, carried in a `zcash-pczt` UR.
#[derive(Clone, Serialize, Deserialize)]
pub struct KeyRequest {
    /// The ZIP 32 fingerprint of the seed the wallet expects.
    pub seed_fingerprint: [u8; 32],
    pub account: u32,
    /// The first receiver index.
    pub start: u32,
    pub count: u32,
}

/// The device's reply to a [`KeyRequest`]: the request's seed, account and start, with
/// the 40-byte public key of each receiver in order. On the wire it is
/// [`KeyReply::MAGIC`] followed by the postcard encoding, carried in a `zcash-pczt` UR.
#[derive(Clone, Serialize, Deserialize)]
pub struct KeyReply {
    pub seed_fingerprint: [u8; 32],
    pub account: u32,
    pub start: u32,
    pub public_keys: Vec<Vec<u8>>,
}

impl KeyRequest {
    /// Marks a key request. The last byte is the format version.
    pub const MAGIC: &[u8] = b"ZBKQ\x01";
    /// A request covers at most one recoverable key window of the wallet.
    pub const MAX_KEYS: u32 = 10;

    /// Reads a request written by [`KeyRequest::encode`], refusing trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        decode(bytes, Self::MAGIC)
    }

    /// Writes the request in its wire format.
    pub fn encode(&self) -> Vec<u8> {
        encode(self, Self::MAGIC)
    }

    /// Checks the request against the fingerprint of the device's seed, without the seed.
    pub fn check(&self, wallet: &[u8; 32]) -> Result<(), Error> {
        if self.seed_fingerprint != *wallet {
            return Err(Error::Wallet);
        }
        if self.count == 0
            || self.count > Self::MAX_KEYS
            || self.start.checked_add(self.count).is_none()
        {
            return Err(Error::Key);
        }
        Ok(())
    }

    /// Derives the requested public keys once the seed is unlocked, and returns the
    /// encoded reply.
    pub fn derive(&self, seed: &[u8]) -> Result<Vec<u8>, Error> {
        let wallet = SeedFingerprint::from_seed(seed)
            .ok_or(Error::Wallet)?
            .to_bytes();
        self.check(&wallet)?;
        let public_keys = (self.start..self.start + self.count)
            .map(|index| {
                app_zcash_bonsai::provision(seed, self.account, index)
                    .map(|receiver| receiver.public_key.to_vec())
                    .map_err(|_| Error::Key)
            })
            .collect::<Result<_, _>>()?;
        let reply = KeyReply {
            seed_fingerprint: wallet,
            account: self.account,
            start: self.start,
            public_keys,
        };
        Ok(reply.encode())
    }
}

impl KeyReply {
    /// Marks a key reply. The last byte is the format version.
    pub const MAGIC: &[u8] = b"ZBKR\x01";

    /// Reads a reply written by [`KeyReply::encode`], refusing trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        decode(bytes, Self::MAGIC)
    }

    /// Writes the reply in its wire format.
    pub fn encode(&self) -> Vec<u8> {
        encode(self, Self::MAGIC)
    }
}

/// Reads `magic` followed by the postcard encoding of a message, refusing trailing bytes.
fn decode<T: for<'a> Deserialize<'a>>(bytes: &[u8], magic: &[u8]) -> Result<T, Error> {
    let body = bytes.strip_prefix(magic).ok_or(Error::Envelope)?;
    match postcard::take_from_bytes(body) {
        Ok((message, [])) => Ok(message),
        _ => Err(Error::Envelope),
    }
}

/// Writes `magic` followed by the postcard encoding of a message.
fn encode(message: &impl Serialize, magic: &[u8]) -> Vec<u8> {
    let mut bytes = magic.to_vec();
    bytes.extend(postcard::to_allocvec(message).expect("a message always encodes"));
    bytes
}
