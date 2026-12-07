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
use primitives::transaction::{
    Authorization, Authorized, TransactionData,
    pq::pczt::{self as section, SignerError},
    sighash::V7SignatureHashes,
    v7::V7Fields,
};
use protocol::{
    consensus::{BranchId, NetworkConstants, NetworkType},
    value::ZatBalance,
};
use serde::{Deserialize, Serialize};
use transparent::{address::TransparentAddress, bundle::EffectsOnly, pq::ParameterSet};
use wallet_pczt::v3::{BonsaiSigningError, LegacySigningError, Pczt};
use zcash_script::{
    interpreter::CallbackTransactionSignatureChecker, script::Code, signature::HashType,
};
use zip32::fingerprint::SeedFingerprint;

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
    /// The PCZT version 3 to sign, which names the network it pays on.
    pub envelope: Vec<u8>,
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
    /// PQ input that waits for a signature unless its coin commits to a single key.
    /// Ownership of the inputs and the change is checked when signing. The device doesn't check the
    /// spent coins: a signature over a misstated coin doesn't verify (see
    /// [`Pczt::sign_bonsai_without_funding`]).
    pub fn review(self, wallet: &[u8; 32], transport_capacity: usize) -> Result<Reviewed, Error> {
        if self.seed_fingerprint != *wallet {
            return Err(Error::Wallet);
        }
        let pczt = Pczt::parse_on_device(&self.envelope).map_err(|_| Error::Envelope)?;
        let network = pczt.network();
        let pq = pczt.pq_transparent();
        let legacy = pczt.transparent();
        if self.legacy_keys.len() != legacy.inputs().len()
            || self.pq_keys.len() != pq.inputs().len()
        {
            return Err(Error::Key);
        }
        // Common's PQ signer skips an input that already has a bare signature or a final
        // script, so only the others need reply space: exactly what their signatures add
        // to the reply's encoding. Legacy inputs are signed again, and each entry holds a
        // compressed public key, a DER signature and their length prefixes.
        let pq_signatures = pq
            .inputs()
            .iter()
            .filter(|input| input.signature().is_none() && input.script_sig().is_none())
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
        // The review lists only transparent outputs. The fee counts the value balance that
        // an Ironwood bundle declares, and nothing here checks that balance against the
        // bundle's actions, so a request with any Ironwood bundle is refused. A parsed
        // bundle has at least one action, so only a request without one has no action 0.
        if !matches!(
            pczt.ironwood_sighash(0),
            Err(wallet_pczt::v3::Error::InvalidIndex)
        ) {
            return Err(Error::Output);
        }
        // Common's PQ signer skips an input that already carries a signature or a final
        // script, so they are verified before any input is signed.
        verify_existing_pq_spends(&pczt)?;
        // Common's PQ signer checks that a coin is single-key only on reaching its input,
        // after it signed the inputs before it, so each input that waits for a signature
        // is checked first.
        if pq.inputs().iter().any(|input| {
            input.signature().is_none()
                && input.script_sig().is_none()
                && single_key(input).is_none()
        }) {
            return Err(Error::Key);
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
            if input.signature().is_some() || input.script_sig().is_some() {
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
            if single_key(input) != Some(&keys[at].1.public_key()[..]) {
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
            .sign_bonsai_without_funding(|request| {
                let index = *pq_keys.get(request.pq_input()).ok_or(Error::Key)?;
                let (_, key) = keys
                    .iter()
                    .find(|(derived, _)| *derived == index)
                    .ok_or(Error::Key)?;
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

/// The public key of the single-key body that `input` spends, if it spends one. Common's PQ
/// signer signs only such an input.
fn single_key(input: &section::Input) -> Option<&[u8]> {
    let body = input.body();
    let key = body.get(1..body.len().checked_sub(1)?)?;
    let single = transparent::pq::single_key::body(input.coin().parameters(), key).ok()?;
    (single.0 == body).then_some(key)
}

/// What a bare signature under `parameters` adds to its PQ input in the reply. The PCZT's
/// wire input holds the signature as an optional byte string, so this is the postcard
/// size of `Some(signature)` less that of `None`.
fn signature_reply_bytes(parameters: ParameterSet) -> usize {
    let size = |signature: &Option<Vec<u8>>| {
        postcard::serialize_with_flavor::<_, postcard::ser_flavors::Size, _>(
            signature,
            Default::default(),
        )
        .expect("a byte string always encodes")
    };
    size(&Some(alloc::vec![0; parameters.signature_bytes()])) - size(&None)
}

/// The effects of a transaction: what its signature digests commit to.
struct Effects;
impl Authorization for Effects {
    type TransparentAuth = EffectsOnly;
    // The device refuses shielded bundles before it computes any digest.
    type SaplingAuth = <Authorized as Authorization>::SaplingAuth;
    type OrchardAuth = <Authorized as Authorization>::OrchardAuth;
}

/// Verifies the signature or final script that each PQ input already carries, as the
/// network does: the final script must reveal the coin's committed script, and that
/// script must accept the signature under the input's digest and the network's signing
/// context. A bare signature is checked in the final script that the Spend Finalizer
/// writes for it. The request must carry no Ironwood bundle, so its digests commit to its
/// transparent parts alone, and its transparent value pool delta is its fee.
fn verify_existing_pq_spends(pczt: &Pczt) -> Result<(), Error> {
    let pq = pczt.pq_transparent();
    let carries =
        |input: &section::Input| input.signature().is_some() || input.script_sig().is_some();
    if !pq.inputs().iter().any(carries) {
        return Ok(());
    }
    let fee = ZatBalance::from(pczt.fee().map_err(|_| Error::Envelope)?);
    let mut fields = V7Fields::default();
    fields.value_deltas.transparent = fee;
    fields.value_deltas.fee = -fee;
    let effects = TransactionData::<Effects>::from_parts_v7_with_pq(
        BranchId::Nu8,
        // Parsing refuses a nonzero lock time.
        0,
        pczt.expiry_height(),
        pczt.transparent()
            .extract_effects()
            .map_err(|_| Error::Envelope)?,
        None,
        None,
        None,
        fields,
        pq.extract_effects(),
    )
    .map_err(|_| Error::Envelope)?;
    let digests = V7SignatureHashes::new(&effects).map_err(|_| Error::Envelope)?;
    let coins = pq.coins();
    for (index, input) in pq.inputs().iter().enumerate() {
        if !carries(input) {
            continue;
        }
        let digest = *digests
            .pq_signature_hash(index, &coins)
            .map_err(|_| Error::Envelope)?
            .as_ref();
        let mut finalized = section::Bundle::parse(alloc::vec![input.clone()], Vec::new())
            .map_err(|_| Error::Envelope)?;
        finalized
            .finalize_spends()
            .map_err(|_| Error::InvalidSignature(index))?;
        let script_sig = finalized.inputs()[0]
            .script_sig()
            .ok_or(Error::InvalidSignature(index))?;
        let sighash = |_: &Code, _: &HashType| Some(digest);
        let checker = CallbackTransactionSignatureChecker {
            sighash: &sighash,
            lock_time: 0,
            is_final: input.sequence().is_none_or(|sequence| sequence == u32::MAX),
        };
        if !matches!(
            input
                .coin()
                .pq_output()
                .verify_spend(pczt.network(), &script_sig.0.0, &checker),
            Ok(true)
        ) {
            return Err(Error::InvalidSignature(index));
        }
    }
    Ok(())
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
