//! Review and sign a wallet's Bonsai payment, and answer its key requests, with the
//! device's seed on the network each request names.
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
use app_zcash_bonsai::{Receiver, derive_regular_key};
use core::convert::Infallible;
use primitives::transaction::pq::pczt::{self as section, SignerError};
use protocol::{
    consensus::{NetworkConstants, NetworkType},
    value::ZatBalance,
};
use serde::{Deserialize, Serialize};
use transparent::{address::TransparentAddress, pq::ParameterSet};
use wallet_pczt::v3::{BonsaiSigningError, LegacySigningError, Pczt};
use zip32::fingerprint::SeedFingerprint;

/// The reply capacity the firmware passes to [`Request::review`]. A signed reply leaves
/// the device as an animated QR, so only its scan time bounds it, unlike a request, which
/// arrives under the device's 32 KiB scan budget for a `zcash-pczt` UR. 64 KiB fits a
/// payment of 8 PQ coins.
pub const REPLY_CAPACITY: usize = 64 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Capacity,
    Envelope,
    /// The request was made for another seed.
    Wallet,
    Key,
    Change,
    Output,
    Signing,
    /// The PQ input at this index already carries a signature or a final script that
    /// does not verify.
    InvalidSignature(usize),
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
    /// The ZIP 374 PCZT v3 to sign.
    pub envelope: Vec<u8>,
    /// The network the payment is on. The PCZT names only its coin type, which Testnet and
    /// Regtest share.
    pub network: Network,
    /// The ZIP 32 fingerprint of the seed the wallet built this payment for.
    pub seed_fingerprint: [u8; 32],
    pub account: u32,
    pub legacy_keys: Vec<LegacyKey>,
    pub pq_keys: Vec<u32>,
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

    /// Checks the request against the device's wallet and computes what the screen shows,
    /// without the seed. `wallet` is the fingerprint of the device's seed. It verifies
    /// each PQ signature and final script that the request already carries, and refuses a
    /// PQ input without a final script unless its coin commits to a single key.
    /// Ownership of the inputs and the change is checked when signing. The device doesn't
    /// check the spent coins: every v7 digest commits to them, so a signature over a
    /// misstated coin doesn't verify.
    pub fn review(self, wallet: &[u8; 32], transport_capacity: usize) -> Result<Reviewed, Error> {
        if self.seed_fingerprint != *wallet {
            return Err(Error::Wallet);
        }
        let network = self.network.into();
        let pczt = Pczt::parse_on_device(&self.envelope, network).map_err(|_| Error::Envelope)?;
        let pq = pczt.pq_transparent();
        let legacy = pczt.transparent();
        if self.legacy_keys.len() != legacy.inputs().len()
            || self.pq_keys.len() != pq.inputs().len()
        {
            return Err(Error::Key);
        }
        // Common's PQ signer skips an input that already has a signature or a final
        // script, so only the others need reply space: exactly what their signatures add
        // to the reply's encoding. Legacy inputs are signed again, and each entry holds a
        // compressed public key, a DER signature and their length prefixes.
        let pq_signatures = pq
            .inputs()
            .iter()
            .filter(|input| waits(input))
            .try_fold(0usize, |n, input| {
                n.checked_add(signature_reply_bytes(input.coin().parameters()))
            })
            .ok_or(Error::Capacity)?;
        let reply_bound = self
            .legacy_keys
            .len()
            .checked_mul(112)
            .and_then(|n| n.checked_add(pq_signatures))
            .and_then(|n| n.checked_add(self.envelope.len()))
            .ok_or(Error::Capacity)?;
        if reply_bound > transport_capacity {
            return Err(Error::Capacity);
        }
        // The review shows the transparent outputs and the fee, which must balance every
        // pool's value. A request that moves value into or out of a shielded pool, or
        // removes it from circulation (ZIP 233), would spend more than the screen shows.
        // `parse_on_device` checks the balance only once `tx_modifiable` is zero, so it is
        // checked here before the screen shows the fee. No request from the wallet carries a
        // Sapling or an Orchard bundle, so one is refused even when its value nets to zero.
        pczt.check_value_balance().map_err(|_| Error::Envelope)?;
        if pczt.has_sapling_or_orchard()
            || moves_ironwood(&pczt)
            || pczt.global().zip233_amount() != 0
        {
            return Err(Error::Output);
        }
        // The device holds single keys only, so it refuses before review a coin that needs
        // another kind of spend. A threshold coin that already carries a cosigner's
        // signature still waits for more, so only a final script exempts an input.
        if pq
            .inputs()
            .iter()
            .any(|input| input.input_script().is_none() && input.single_key_public_key().is_none())
        {
            return Err(Error::Key);
        }
        // Common's PQ signer verifies every signature and final script that the request
        // carries before it signs. A dry run that holds no key does that before review. Only
        // a retry carries any.
        if pq.inputs().iter().any(|input| !waits(input)) {
            Pczt::parse_on_device(&self.envelope, network)
                .map_err(|_| Error::Envelope)?
                .sign_bonsai(|_| Ok::<_, Infallible>(None))
                .map_err(|e| match e {
                    BonsaiSigningError::Signing(SignerError::InvalidExistingSignature(index)) => {
                        Error::InvalidSignature(index)
                    }
                    _ => Error::Envelope,
                })?;
        }
        let mut outputs = Vec::new();
        for out in legacy.outputs() {
            let address = match TransparentAddress::from_script_pubkey(out.script_pubkey())
                .ok_or(Error::Output)?
            {
                TransparentAddress::PublicKeyHash(hash) => {
                    ZcashAddress::from_transparent_p2pkh(network, hash)
                }
                TransparentAddress::ScriptHash(hash) => {
                    ZcashAddress::from_transparent_p2sh(network, hash)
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
                    network,
                    PqReceiver::new(PqScheme::Bonsai, *coin.commitment()),
                ),
                amount_zat: coin.value().into_u64(),
                change: self
                    .change
                    .is_some_and(|change| change.pq_output as usize == i),
            });
        }
        let review = Review {
            network,
            account: self.account,
            outputs,
            fee_zat: pczt.fee().map_err(|_| Error::Envelope)?.into_u64(),
        };
        Ok(Reviewed {
            pczt,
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
    /// named, owns the change, and holds the key of each PQ input that waits for a
    /// signature. Each legacy input is checked against its key as it is signed.
    pub fn sign(mut self, seed: &[u8], legacy: &mut impl LegacyKeys) -> Result<Vec<u8>, Error> {
        if SeedFingerprint::from_seed(seed).map(|f| f.to_bytes()) != Some(self.seed_fingerprint) {
            return Err(Error::Wallet);
        }
        let network = self.review.network;
        // Common's PQ signer asks for one input's signature at a time, so a key that did not
        // match a later input would show only after the inputs before it were signed. The
        // device derives each key once and checks every input that waits for a signature
        // first.
        let mut keys = Vec::new();
        let pq = self.pczt.pq_transparent();
        for (input, &index) in pq.inputs().iter().zip(&self.pq_keys) {
            if !waits(input) {
                continue;
            }
            let at = match keys.iter().position(|(derived, _)| *derived == index) {
                Some(at) => at,
                None => {
                    let key = derive_regular_key(seed, network, self.account, index)
                        .map_err(|_| Error::Key)?;
                    keys.push((index, key));
                    keys.len() - 1
                }
            };
            if input.single_key_public_key() != Some(&keys[at].1.public_key()[..]) {
                return Err(Error::Key);
            }
        }
        // Change usually returns to the key a spent coin came from, so reuse that key
        // instead of building its top tree again.
        if let Some(change) = self.change {
            let public_key = match keys.iter().find(|(index, _)| *index == change.key_index) {
                Some((_, key)) => key.public_key(),
                None => derive_regular_key(seed, network, self.account, change.key_index)
                    .map_err(|_| Error::Key)?
                    .public_key(),
            };
            if Receiver::from_public_key(network, public_key).commitment
                != *self.pczt.pq_transparent().outputs()[change.pq_output as usize]
                    .txout()
                    .commitment()
            {
                return Err(Error::Change);
            }
        }
        let coin_type = network.coin_type();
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
            .sign_legacy_external(public_keys.into_iter().enumerate(), |index, digest| {
                legacy.sign(&paths[index], digest).ok_or(Error::Signing)
            })
            .map_err(|e| match e {
                LegacySigningError::Signer(e) => e,
                LegacySigningError::Proposal(_) => Error::Key,
            })?;
        let pq_keys = &self.pq_keys;
        self.pczt
            .sign_bonsai(|request| {
                let index = *pq_keys.get(request.pq_input()).ok_or(Error::Key)?;
                let (_, key) = keys
                    .iter()
                    .find(|(derived, _)| *derived == index)
                    .ok_or(Error::Key)?;
                // Parsing checked that this public key commits to the coin being spent.
                if request.public_key() != key.public_key() {
                    return Err(Error::Key);
                }
                // Borrow to keep just one copy of the 7.8 KB signature on the 44 KiB signing stack.
                match &key.sign(request.digest(), request.signing_context()) {
                    Ok(signature) => Ok(Some(signature.to_vec())),
                    Err(_) => Err(Error::Signing),
                }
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

/// Whether `pczt` moves value through Ironwood. The review shows no Ironwood action, so the
/// device refuses a funded one even when the spends and outputs net to zero. Zero-value
/// padding moves nothing and passes.
fn moves_ironwood(pczt: &Pczt) -> bool {
    pczt.ironwood_value_balance()
        .map_or(true, |balance| balance != ZatBalance::zero())
        || pczt
            .ironwood_outputs()
            .map_or(true, |outputs| !outputs.is_empty())
}

/// Whether `input` waits for a signature: it carries neither a signature nor a final
/// script. The device signs single keys only, so one signature completes an input.
fn waits(input: &section::Input) -> bool {
    input.input_script().is_none() && input.partial_signatures().is_empty()
}

/// What a signature under `parameters` adds to its PQ input in the reply. The wire input
/// maps each public key to its signature as fixed-size arrays, and the map's one-byte
/// length stays one byte, so a signature adds a public key and a signature.
fn signature_reply_bytes(parameters: ParameterSet) -> usize {
    parameters.public_key_bytes() + parameters.signature_bytes()
}

/// The network a key request derives receivers for. Each network has its own keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Network {
    Main,
    Test,
    Regtest,
}

impl From<Network> for NetworkType {
    fn from(network: Network) -> Self {
        match network {
            Network::Main => NetworkType::Main,
            Network::Test => NetworkType::Test,
            Network::Regtest => NetworkType::Regtest,
        }
    }
}

/// A wallet's request for the public keys of a run of the device's Bonsai receivers. On
/// the wire it is [`KeyRequest::MAGIC`] followed by the postcard encoding of these
/// fields, carried in a `zcash-pczt` UR.
#[derive(Clone, Serialize, Deserialize)]
pub struct KeyRequest {
    /// The ZIP 32 fingerprint of the seed the wallet expects.
    pub seed_fingerprint: [u8; 32],
    pub network: Network,
    pub account: u32,
    /// The first receiver index.
    pub start: u32,
    pub count: u32,
}

/// The device's reply to a [`KeyRequest`]: the request's seed, network, account and
/// start, with the 40-byte public key of each receiver in order. On the wire it is
/// [`KeyReply::MAGIC`] followed by the postcard encoding, carried in a `zcash-pczt` UR.
#[derive(Clone, Serialize, Deserialize)]
pub struct KeyReply {
    pub seed_fingerprint: [u8; 32],
    pub network: Network,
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

    /// Checks the wallet fingerprint and the requested receiver range without the seed.
    pub fn check(&self, wallet: &[u8; 32]) -> Result<(), Error> {
        if self.seed_fingerprint != *wallet {
            return Err(Error::Wallet);
        }
        if !(1..=Self::MAX_KEYS).contains(&self.count) {
            return Err(Error::Key);
        }
        let last = self.start.checked_add(self.count - 1).ok_or(Error::Key)?;
        app_zcash_bonsai::check_key_origin(self.network.into(), self.account, last)
            .map_err(|_| Error::Key)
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
                app_zcash_bonsai::provision(seed, self.network.into(), self.account, index)
                    .map(|receiver| receiver.public_key.to_vec())
                    .map_err(|_| Error::Key)
            })
            .collect::<Result<_, _>>()?;
        let reply = KeyReply {
            seed_fingerprint: wallet,
            network: self.network,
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
