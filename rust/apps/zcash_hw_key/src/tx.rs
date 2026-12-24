//! The unsigned transaction a request carries, as the device parses it and computes its
//! txid and SigHash: a v7 transaction (ZIP 248) with one JoinSplit bundle and a fee, as the
//! Vizor key switch demo's wallet and node encode it.
//!
//! No spec defines a JoinSplit bundle yet. This one follows the Ironwood bundle's shape, and
//! the bundle type, flags and branch id below are the demo's working values.

use alloc::{format, string::String, vec, vec::Vec};

use orchard::{
    bundle::commitments::hash_opaque_payload_hashes,
    hardware_wallet::JoinSplitNotes,
    keys::{FullViewingKey, Scope},
    note_encryption::JoinSplitOutput,
    value::NoteValue,
    Note,
};

use crate::wire::{joinsplit_size, Notes, Reader};

/// The consensus branch id the demo chain runs. No network upgrade carries the JoinSplit
/// yet, so none has a branch id for it.
const CONSENSUS_BRANCH_ID: u32 = 0x4a53_0001;
/// The JoinSplit bundle's v7 type and variant: an Ironwood (type 4) variant after the opaque
/// payload draft's variant 2.
const JOINSPLIT_BUNDLE: (u64, u64) = (4, 3);
/// ZIP 248's fee bundle.
const FEE_BUNDLE: (u64, u64) = (5, 0);
/// The bundle's flags byte for a payment: bit 0 marks the hardware wallet statements.
const PAYMENT_FLAGS: u8 = 1;
/// The flags byte for a key switch: bit 1 marks the key commitment it registers.
const KEY_SWITCH_FLAGS: u8 = 3;
/// The v7 header word: the version with the overwintered bit.
const HEADER: u32 = 7 | 1 << 31;
/// The v7 version group id.
const VERSION_GROUP_ID: u32 = 0x8787_a320;

/// The memo every output carries: ZIP 302's empty memo. A request has no memos, and the
/// device encrypts each output itself, so no memo reaches the chain that it didn't show.
const EMPTY_MEMO: [u8; 512] = {
    let mut memo = [0; 512];
    memo[0] = 0xf6;
    memo
};

/// An output note as it goes on chain: its commitment, and the note encrypted to its
/// recipient as an Ironwood (V3) note plaintext and to its sender. It also has an opaque
/// payload, of which the device gets only the hash.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Output {
    cmx: [u8; 32],
    epk: [u8; 32],
    /// The encrypted note plaintext and memo, 580 bytes.
    enc: Vec<u8>,
    /// What the sender needs to recover the note, encrypted to the sender, 80 bytes.
    out: Vec<u8>,
    /// The hash of the opaque payload, which the SigHash covers.
    payload_hash: [u8; 32],
}

impl Output {
    /// Encrypts `note`, an output of the wallet `fvk`, with an empty memo. Change is
    /// recovered with the wallet's internal outgoing key, and other outputs with its
    /// external one. The ephemeral key comes from the note's `rseed` (ZIP 212), so the
    /// device and the wallet get the same bytes from the same full note.
    fn encrypt(fvk: &FullViewingKey, note: &Note, payload_hash: [u8; 32]) -> Self {
        let ovk = fvk.to_ovk(match fvk.scope_for_address(&note.recipient()) {
            Some(Scope::Internal) => Scope::Internal,
            _ => Scope::External,
        });
        let output = JoinSplitOutput::rebuild(&ovk, *note, EMPTY_MEMO);
        Self {
            cmx: output.cmx().to_bytes(),
            epk: output.ephemeral_key().0,
            enc: output.enc_ciphertext().to_vec(),
            out: output.out_ciphertext().to_vec(),
            payload_hash,
        }
    }
}

/// One JoinSplit's effects: what it spends and what it makes.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct JoinSplit {
    /// The nullifier of each input. Output `i` takes nullifier `i` as its `rho`.
    pub(crate) nullifiers: Vec<[u8; 32]>,
    /// Inputs minus outputs, in zatoshis.
    pub(crate) value_balance: i64,
    outputs: Vec<Output>,
}

impl JoinSplit {
    /// The effects of the JoinSplit that `notes` make under `fvk`, and the notes it makes.
    ///
    /// Its outputs have `payload_hashes`, which the device can't check: the payloads aren't
    /// made from the notes. They can't change who is paid or how much.
    pub(crate) fn rebuild(
        fvk: &FullViewingKey,
        notes: &Notes,
        payload_hashes: &[[u8; 32]],
    ) -> Result<(Self, Vec<Note>), String> {
        match notes.inputs.len() {
            2 => Self::rebuild_sized::<2>(fvk, notes, payload_hashes),
            5 => Self::rebuild_sized::<5>(fvk, notes, payload_hashes),
            size => Err(format!("no JoinSplit takes {size} notes")),
        }
    }

    /// [`Self::rebuild`] for `N` notes.
    fn rebuild_sized<const N: usize>(
        fvk: &FullViewingKey,
        notes: &Notes,
        payload_hashes: &[[u8; 32]],
    ) -> Result<(Self, Vec<Note>), String> {
        let inputs = <[Note; N]>::try_from(notes.inputs.as_slice())
            .map_err(|_| "a JoinSplit has the wrong number of inputs")?;
        let outputs: Vec<_> = notes
            .outputs
            .iter()
            .map(|&(address, value, rseed)| (address, NoteValue::from_raw(value), rseed))
            .collect();
        let outputs = outputs
            .try_into()
            .map_err(|_| "a JoinSplit has the wrong number of outputs")?;
        let rebuilt = JoinSplitNotes::<N>::new(fvk, inputs, outputs)?;
        let effects = Self {
            nullifiers: rebuilt
                .nullifiers()
                .map(|nullifier| nullifier.to_bytes())
                .to_vec(),
            value_balance: i64::try_from(rebuilt.value_balance())
                .map_err(|_| "a JoinSplit's value balance is out of range")?,
            outputs: rebuilt
                .outputs()
                .iter()
                .zip(payload_hashes)
                .map(|(note, payload_hash)| Output::encrypt(fvk, note, *payload_hash))
                .collect(),
        };
        Ok((effects, rebuilt.outputs().to_vec()))
    }
}

impl JoinSplit {
    /// The hash of each output's opaque payload.
    pub(crate) fn payload_hashes(&self) -> Vec<[u8; 32]> {
        let hashes = self.outputs.iter().map(|output| output.payload_hash);
        hashes.collect()
    }
}

/// A v7 transaction with one JoinSplit bundle and a fee, before its proofs are in.
#[derive(Debug)]
pub(crate) struct Transaction {
    /// The last height it may be mined at.
    pub(crate) expiry_height: u32,
    /// The key commitment C a key switch registers, or `None` for a payment.
    pub(crate) commitment: Option<[u8; 64]>,
    /// The fee, which the JoinSplits' value balances pay.
    pub(crate) fee: u64,
    /// The JoinSplits' effects.
    pub(crate) joinsplits: Vec<JoinSplit>,
    /// The tree root every JoinSplit proves against. Authorizing data, so the SigHash
    /// doesn't cover it.
    pub(crate) anchor: [u8; 32],
}

impl Transaction {
    /// Parses an unsigned transaction, as [`Self::encode`] gives it. Refuses any other
    /// version, branch, bundle or flags, value balances that overflow, and any encoding of
    /// it but that one.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, String> {
        let mut reader = Reader::over(bytes);
        let header = [HEADER, VERSION_GROUP_ID, CONSENSUS_BRANCH_ID];
        for expected in header {
            if u32::from_le_bytes(reader.array()?) != expected {
                return Err("not a v7 transaction on the demo chain's branch".into());
            }
        }
        let expiry_height = u32::from_le_bytes(reader.array()?);
        let mut fee = 0;
        for _ in 0..reader.compact_size()? {
            let bundle = (reader.compact_size()?, reader.compact_size()?);
            let value = i64::from_le_bytes(reader.array()?);
            if bundle == FEE_BUNDLE {
                fee = value
                    .checked_neg()
                    .and_then(|fee| u64::try_from(fee).ok())
                    .ok_or("the fee is negative")?;
            }
        }
        // The effecting and the authorizing data each hold one bundle: a count, the bundle's
        // type and variant, and its length-prefixed data.
        let mut bundle = || -> Result<_, String> {
            for _ in 0..3 {
                reader.compact_size()?;
            }
            let len = reader.compact_size()?;
            reader.take(usize::try_from(len).map_err(|_| "a bundle is too long")?)
        };
        let mut effecting = Reader::over(bundle()?);
        let anchor = Reader::over(bundle()?).array()?;
        let mut joinsplits = (0..effecting.compact_size()?)
            .map(|_| {
                let size = joinsplit_size(effecting.compact_size()?)?;
                Ok(JoinSplit {
                    nullifiers: (0..size)
                        .map(|_| effecting.array())
                        .collect::<Result<_, _>>()?,
                    value_balance: i64::from_le_bytes(effecting.array()?),
                    outputs: (0..size)
                        .map(|_| effecting.transaction_output())
                        .collect::<Result<_, _>>()?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let commitment = match effecting.byte()? {
            PAYMENT_FLAGS => None,
            KEY_SWITCH_FLAGS => Some(effecting.array()?),
            _ => return Err("not a hardware wallet transaction".into()),
        };
        for output in joinsplits
            .iter_mut()
            .flat_map(|joinsplit| &mut joinsplit.outputs)
        {
            output.payload_hash = effecting.array()?;
        }
        joinsplits
            .iter()
            .try_fold(0i64, |sum, joinsplit| {
                sum.checked_add(joinsplit.value_balance)
            })
            .ok_or("the value balances overflow")?;
        let transaction = Self {
            expiry_height,
            commitment,
            fee,
            joinsplits,
            anchor,
        };
        // Everything the parse skipped or didn't check, such as a bundle's type, the value
        // pool deltas and trailing bytes, must be as `encode` writes it.
        if transaction.encode() != bytes {
            return Err("the transaction isn't in its one encoding".into());
        }
        Ok(transaction)
    }

    /// The transaction's bytes before its JoinSplit proofs, and a key switch's authorization
    /// proof, are in, as a v7 transaction with the hash of each opaque payload in place of
    /// the payload.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(HEADER.to_le_bytes());
        out.extend(VERSION_GROUP_ID.to_le_bytes());
        out.extend(CONSENSUS_BRANCH_ID.to_le_bytes());
        out.extend(self.expiry_height.to_le_bytes());
        let deltas = self.value_pool_deltas();
        out.extend(compact_size(deltas.len() as u64));
        for (bundle, value) in deltas {
            out.extend(bundle_id(bundle));
            out.extend(value.to_le_bytes());
        }
        let mut authorizing = self.anchor.to_vec();
        if self.commitment.is_some() {
            // The authorization proof's length, while it's empty.
            authorizing.push(0);
        }
        for data in [self.effecting_data(), authorizing] {
            out.extend(compact_size(1));
            out.extend(bundle_id(JOINSPLIT_BUNDLE));
            out.extend(compact_size(data.len() as u64));
            out.extend(data);
        }
        out
    }

    /// The bundle's effecting data: the JoinSplits, the flags and C, then the outputs'
    /// payload hashes.
    fn effecting_data(&self) -> Vec<u8> {
        let mut out = compact_size(self.joinsplits.len() as u64);
        for joinsplit in &self.joinsplits {
            out.extend(compact_size(joinsplit.nullifiers.len() as u64));
            out.extend(joinsplit.nullifiers.as_flattened());
            out.extend(joinsplit.value_balance.to_le_bytes());
            for output in &joinsplit.outputs {
                out.extend(output.cmx);
                out.extend(output.epk);
                out.extend(&output.enc);
                out.extend(&output.out);
            }
        }
        out.extend(self.flags_and_commitment());
        out.extend(self.payload_hashes().as_flattened());
        out
    }

    /// The hash of every output's opaque payload, in order.
    fn payload_hashes(&self) -> Vec<[u8; 32]> {
        let joinsplits = self.joinsplits.iter();
        joinsplits.flat_map(JoinSplit::payload_hashes).collect()
    }

    /// The flags byte, then C for a key switch.
    fn flags_and_commitment(&self) -> Vec<u8> {
        match &self.commitment {
            Some(commitment) => [&[KEY_SWITCH_FLAGS][..], commitment].concat(),
            None => vec![PAYMENT_FLAGS],
        }
    }

    /// The transaction id: ZIP 248's `txid_digest`.
    pub(crate) fn txid(&self) -> [u8; 32] {
        let header = hash(
            b"ZTxIdHeadersH_v7",
            &[
                &HEADER.to_le_bytes(),
                &VERSION_GROUP_ID.to_le_bytes(),
                &CONSENSUS_BRANCH_ID.to_le_bytes(),
                &self.expiry_height.to_le_bytes(),
            ],
        );
        let mut deltas = Vec::new();
        for ((kind, variant), value) in self.value_pool_deltas() {
            deltas.extend(compact_size(kind));
            deltas.extend(compact_size(variant));
            deltas.extend(value.to_le_bytes());
        }
        let mut bundle = bundle_id(JOINSPLIT_BUNDLE);
        bundle.extend(self.effects_digest());
        let mut personal = *b"ZcashTxHash_\0\0\0\0";
        personal[12..].copy_from_slice(&CONSENSUS_BRANCH_ID.to_le_bytes());
        hash(
            &personal,
            &[
                &header,
                &hash(b"ZTxIdVPDeltaHash", &[&deltas]),
                &hash(b"ZTxIdEffBnd_Hash", &[&bundle]),
            ],
        )
    }

    /// The SigHash that the JoinSplit proofs and the device's signature bind: ZIP 248's
    /// variant 0 signature digest for the JoinSplit bundle, with an empty signature context.
    pub(crate) fn sighash(&self) -> [u8; 32] {
        hash(
            b"ZcashSigHash_v7_",
            &[
                &[0],
                &self.txid(),
                // No transparent or PQ transparent inputs.
                &hash(b"ZTxTrAmountsHash", &[]),
                &hash(b"ZTxTrScriptsHash", &[]),
                &hash(b"ZTxPqSpentOutHsh", &[]),
                &bundle_id(JOINSPLIT_BUNDLE),
            ],
        )
    }

    /// The nonzero value pool deltas, in bundle type order.
    fn value_pool_deltas(&self) -> Vec<((u64, u64), i64)> {
        let released = self
            .joinsplits
            .iter()
            .map(|joinsplit| joinsplit.value_balance)
            .sum();
        [
            (JOINSPLIT_BUNDLE, released),
            (FEE_BUNDLE, -(self.fee as i64)),
        ]
        .into_iter()
        .filter(|(_, value)| *value != 0)
        .collect()
    }

    /// The bundle's effects digest, shaped like the Ironwood bundle's (ZIP 248 T.3.4): the
    /// compact parts, the memos, the rest, the flags and C, then the payloads.
    fn effects_digest(&self) -> [u8; 32] {
        let (mut compact, mut memos, mut rest) = (Vec::new(), Vec::new(), Vec::new());
        for joinsplit in &self.joinsplits {
            for nullifier in &joinsplit.nullifiers {
                compact.extend(nullifier);
            }
            rest.extend(compact_size(joinsplit.nullifiers.len() as u64));
            rest.extend(joinsplit.value_balance.to_le_bytes());
            for output in &joinsplit.outputs {
                compact.extend(output.cmx);
                compact.extend(output.epk);
                compact.extend(&output.enc[..52]);
                memos.extend(&output.enc[52..564]);
                rest.extend(&output.enc[564..]);
                rest.extend(&output.out);
            }
        }
        hash(
            b"ZTxIdIrnJSpl_Hsh",
            &[
                &hash(b"ZTxIdIrnJSplCHsh", &[&compact]),
                &hash(b"ZTxIdIrnJSplMHsh", &[&memos]),
                &hash(b"ZTxIdIrnJSplNHsh", &[&rest]),
                &self.flags_and_commitment(),
                hash_opaque_payload_hashes(self.payload_hashes()).as_bytes(),
            ],
        )
    }
}

impl Reader<'_> {
    /// The next output: its commitment, ephemeral key and two ciphertexts. Its payload hash
    /// comes later, after the flags.
    fn transaction_output(&mut self) -> Result<Output, String> {
        Ok(Output {
            cmx: self.array()?,
            epk: self.array()?,
            enc: self.take(580)?.to_vec(),
            out: self.take(80)?.to_vec(),
            payload_hash: [0; 32],
        })
    }
}

/// BLAKE2b-256 under `personal` over `parts`.
fn hash(personal: &[u8; 16], parts: &[&[u8]]) -> [u8; 32] {
    let mut state = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(personal)
        .to_state();
    for part in parts {
        state.update(part);
    }
    state.finalize().as_bytes().try_into().expect("32 bytes")
}

/// A bundle's type and variant, each as a compactSize.
fn bundle_id((kind, variant): (u64, u64)) -> Vec<u8> {
    [compact_size(kind), compact_size(variant)].concat()
}

/// Bitcoin's compactSize encoding of `n`.
fn compact_size(n: u64) -> Vec<u8> {
    match n {
        0..=0xfc => vec![n as u8],
        0xfd..=0xffff => [&[0xfd][..], &(n as u16).to_le_bytes()].concat(),
        0x1_0000..=0xffff_ffff => [&[0xfe][..], &(n as u32).to_le_bytes()].concat(),
        _ => [&[0xff][..], &n.to_le_bytes()].concat(),
    }
}
