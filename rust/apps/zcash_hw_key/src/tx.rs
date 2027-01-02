//! The transaction that the device builds from a request, and its txid and SigHash: a v7
//! transaction (ZIP 248) with one JoinSplit bundle and a fee, as Common encodes it. A key
//! switch that spends old Orchard notes has an OrchardRecovery bundle too, and a payment that
//! spends or makes transparent coins a transparent bundle.
//!
//! No spec defines these bundles yet. The JoinSplit's follows the Ironwood bundle's shape. Their
//! variants, flags and digests are Common's `ironwood_joinsplit` ones.

use alloc::{format, string::String, vec, vec::Vec};

use orchard::{
    bundle::commitments::{hash_opaque_payload_hashes, OpaquePayloadHash},
    hardware_wallet::{
        JoinSplitNotes, OrchardRecoveryNotes, KEY_SWITCH_INPUTS, KEY_SWITCH_ORCHARD_INPUTS,
        KEY_SWITCH_OUTPUTS,
    },
    keys::{FullViewingKey, Scope},
    note_encryption::JoinSplitOutput,
    value::NoteValue,
    Address, Note,
};

use crate::{
    coins::Lock,
    hybrid,
    wire::{self, Notes, OrchardNotes, To},
};

/// NU9's consensus branch id, a placeholder that only test networks run.
pub(crate) const CONSENSUS_BRANCH_ID: u32 = 0x3d9f_4c21;
/// ZIP 248's transparent bundle, which holds the PQ transparent coins too.
const TRANSPARENT_BUNDLE: (u64, u64) = (0, 0);
/// The JoinSplit bundle's v7 type and variant: an Ironwood (type 4) variant.
const JOINSPLIT_BUNDLE: (u64, u64) = (4, 1);
/// The OrchardRecovery bundle's v7 type and variant: an Orchard (type 3) variant.
const ORCHARD_BUNDLE: (u64, u64) = (3, 1);
/// ZIP 248's fee bundle.
const FEE_BUNDLE: (u64, u64) = (5, 0);
/// The bundle's flags byte for a payment: bit 0 marks the hardware wallet statements.
const PAYMENT_FLAGS: u8 = 1;
/// The flags byte for a key switch: bit 1 marks the key commitment it carries.
const KEY_SWITCH_FLAGS: u8 = 3;
/// The v7 header word: the version with the overwintered bit.
const HEADER: u32 = 7 | 1 << 31;
/// The v7 version group id.
const VERSION_GROUP_ID: u32 = 0x8787_a320;

/// ZIP 302's empty memo.
pub(crate) const EMPTY_MEMO: [u8; 512] = {
    let mut memo = [0; 512];
    memo[0] = 0xf6;
    memo
};

/// An output note as it goes on chain: its commitment, and the note encrypted to its
/// recipient as an Ironwood (V3) note plaintext and to its sender.
pub(crate) struct Output {
    pub(crate) cmx: [u8; 32],
    pub(crate) epk: [u8; 32],
    /// The encrypted note plaintext and memo, 580 bytes.
    pub(crate) enc: Vec<u8>,
    /// What the sender needs to recover the note, encrypted to the sender, 80 bytes.
    pub(crate) out: Vec<u8>,
    pub(crate) payload: OpaquePayloadHash,
}

impl Output {
    /// Encrypts `note` with the memo of what was `requested`, so that an outgoing key of `new`
    /// recovers it. The ephemeral key comes from the note's `rseed` (ZIP 212), so the device and
    /// the wallet get the same bytes from the same full note and memo.
    fn encrypt(
        new: &FullViewingKey,
        note: &Note,
        requested: &wire::Output,
    ) -> Result<Self, String> {
        if let Some(key) = &requested.note_key {
            let ovk = new.to_ovk(Scope::External);
            let payload = requested.payload;
            return Ok(hybrid::encrypt(&ovk, note, &requested.memo, key, payload));
        }
        let ovk = &new.to_ovk(match requested.to {
            To::Change => Scope::Internal,
            To::Address(_) | To::Padding(_) => Scope::External,
        });
        let output = JoinSplitOutput::rebuild(ovk, *note, *requested.memo)
            .map_err(|_| "an output isn't an Ironwood note")?;
        Ok(Self {
            cmx: output.cmx().to_bytes(),
            epk: output.ephemeral_key().0,
            enc: output.enc_ciphertext().to_vec(),
            out: output.out_ciphertext().to_vec(),
            payload: requested.payload,
        })
    }
}

/// One JoinSplit's effects: what it spends and what it makes.
pub(crate) struct JoinSplit {
    /// The nullifier of each input. Output `i` takes nullifier `i` as its `rho`.
    pub(crate) nullifiers: Vec<[u8; 32]>,
    /// Inputs minus outputs, in zatoshis.
    value_balance: i64,
    outputs: Vec<Output>,
}

impl JoinSplit {
    /// The JoinSplit that `notes` make, with each output going to the address at its place in
    /// `recipients`. Every note it spends must be under `fvk`. The internal outgoing key of
    /// `new`, which views the wallet's new addresses, recovers change and the external one the
    /// other outputs, and all that have a hybrid address. So the transaction is tied to the
    /// wallet's Bonsai key even without change.
    pub(crate) fn build(
        fvk: &FullViewingKey,
        new: &FullViewingKey,
        notes: &Notes,
        recipients: &[Address],
    ) -> Result<Self, String> {
        match notes.inputs.len() {
            2 => Self::build_sized::<2, 2>(fvk, new, notes, recipients),
            5 => Self::build_sized::<5, 5>(fvk, new, notes, recipients),
            KEY_SWITCH_INPUTS => Self::build_sized::<KEY_SWITCH_INPUTS, KEY_SWITCH_OUTPUTS>(
                fvk, new, notes, recipients,
            ),
            size => Err(format!("no JoinSplit takes {size} notes")),
        }
    }

    /// [`Self::build`] for `N` notes in and `M` out.
    fn build_sized<const N: usize, const M: usize>(
        fvk: &FullViewingKey,
        new: &FullViewingKey,
        notes: &Notes,
        recipients: &[Address],
    ) -> Result<Self, String> {
        let inputs = <[Note; N]>::try_from(notes.inputs.as_slice())
            .map_err(|_| "a JoinSplit has the wrong number of inputs")?;
        let outputs = recipients.iter().zip(&notes.outputs);
        let outputs: Vec<_> = outputs
            .map(|(to, output)| (*to, NoteValue::from_raw(output.value), output.rseed))
            .collect();
        let outputs = outputs
            .try_into()
            .map_err(|_| "a JoinSplit has the wrong number of outputs")?;
        let built = JoinSplitNotes::<N, M>::new(fvk, inputs, outputs)?;
        let made = built.outputs().iter().zip(&notes.outputs);
        Ok(Self {
            nullifiers: built
                .nullifiers()
                .map(|nullifier| nullifier.to_bytes())
                .to_vec(),
            value_balance: built.value_balance(),
            outputs: made
                .map(|(note, output)| Output::encrypt(new, note, output))
                .collect::<Result<_, _>>()?,
        })
    }

    /// How many notes it takes and makes, as two compactSizes.
    fn size(&self) -> Vec<u8> {
        [
            compact_size(self.nullifiers.len() as u64),
            compact_size(self.outputs.len() as u64),
        ]
        .concat()
    }
}

/// One OrchardRecovery proof's effects: the old Orchard notes it spends. It makes none, so
/// its value goes to the JoinSplits.
pub(crate) struct OrchardSpend {
    /// What each input reveals.
    nullifiers: [[u8; 32]; KEY_SWITCH_ORCHARD_INPUTS],
    /// The value of the inputs, in zatoshis.
    value_balance: i64,
}

impl OrchardSpend {
    /// The effects of the proof that spends `notes`, which must be under `fvk`.
    pub(crate) fn build(fvk: &FullViewingKey, notes: &OrchardNotes) -> Result<Self, String> {
        let built = OrchardRecoveryNotes::new(fvk, *notes)?;
        Ok(Self {
            nullifiers: built.nullifiers().map(|nullifier| nullifier.to_bytes()),
            value_balance: built.value_balance(),
        })
    }

    /// Its effecting data: what each input reveals, then its value balance.
    fn encode(&self) -> Vec<u8> {
        let mut out = self.nullifiers.as_flattened().to_vec();
        out.extend(self.value_balance.to_le_bytes());
        out
    }
}

/// A transparent coin that a transaction makes.
#[derive(Clone, Copy)]
pub(crate) struct MadeCoin {
    /// Its value in zatoshis.
    pub(crate) value: u64,
    /// Who can spend it.
    pub(crate) lock: Lock,
}

impl MadeCoin {
    /// Its value, and then how the transaction has its lock.
    fn encode(&self) -> Vec<u8> {
        [&self.value.to_le_bytes()[..], &self.lock.encode()].concat()
    }
}

/// A transparent coin that a transaction spends.
#[derive(Clone, Copy)]
pub(crate) struct SpentCoin {
    /// The transaction that made it, and which of its outputs it is.
    outpoint: [u8; 36],
    /// The coin.
    coin: MadeCoin,
}

/// The sequence number of every coin that a transaction spends: the final one.
const SEQUENCE: [u8; 4] = [0xff; 4];

impl SpentCoin {
    /// The coin that a request asks to spend, which is locked with `lock`.
    pub(crate) fn new(coin: &wire::Coin, lock: Lock) -> Self {
        let mut outpoint = [0; 36];
        outpoint[..32].copy_from_slice(&coin.txid);
        outpoint[32..].copy_from_slice(&coin.index.to_le_bytes());
        let value = coin.value;
        Self {
            outpoint,
            coin: MadeCoin { value, lock },
        }
    }

    /// What its own signature adds to the transaction's: the coin again, as the input at place `at`
    /// of its kind.
    fn context(&self, at: usize) -> Vec<u8> {
        let tag = match self.coin.lock.is_pq() {
            true => &b"ZTxPqSigContext_"[..],
            false => &[],
        };
        let at = u16::try_from(at).expect("a request has at most 255 coins");
        let coin = self.coin.encode();
        [tag, &self.outpoint, &coin, &SEQUENCE, &at.to_le_bytes()].concat()
    }
}

/// The transparent coins of a transaction.
#[derive(Default)]
pub(crate) struct Coins {
    /// Those that it spends, with the PQ transparent ones last.
    pub(crate) spent: Vec<SpentCoin>,
    /// The one that it makes, if any.
    pub(crate) made: Option<MadeCoin>,
}

impl Coins {
    /// The spent coins that are PQ transparent, or those that aren't.
    fn spent(&self, pq: bool) -> impl Iterator<Item = &SpentCoin> {
        let coins = self.spent.iter();
        coins.filter(move |spent| spent.coin.lock.is_pq() == pq)
    }

    /// Whether one signature is for all of them: nodes take that for several PQ transparent coins
    /// at one address, when the transaction spends no others.
    fn share_signature(&self) -> bool {
        let first = self.spent.first().map(|spent| spent.coin.lock);
        let same = |spent: &SpentCoin| Some(spent.coin.lock) == first;
        self.spent.len() > 1
            && first.is_some_and(|lock| lock.is_pq())
            && self.spent.iter().all(same)
    }

    /// What they add to the shielded pools, in zatoshis.
    fn value_balance(&self) -> Result<i64, String> {
        let value = |coin: &MadeCoin| i64::try_from(coin.value).map_err(|_| "a coin is too large");
        let made = self.made.as_ref().map_or(Ok(0), value)?;
        let sum = self.spent.iter().try_fold(-made, |sum, spent| {
            let sum = sum.checked_add(value(&spent.coin)?);
            sum.ok_or("the value balances overflow")
        });
        Ok(sum?)
    }

    /// The transparent bundle's effects digest: the ordinary coins as in v5 transactions, then the
    /// PQ transparent ones and, unless it only makes coins, the lock time 0.
    fn effects_digest(&self) -> [u8; 32] {
        let outpoints = |pq| self.spent(pq).map(|spent| spent.outpoint);
        let made = |pq| self.made.iter().filter(move |coin| coin.lock.is_pq() == pq);
        let sequences: Vec<_> = self.spent(false).flat_map(|_| SEQUENCE).collect();
        let mut pq = compact_size(self.spent(true).count() as u64);
        for outpoint in outpoints(true) {
            pq.extend(outpoint);
            pq.extend(SEQUENCE);
        }
        pq.extend(compact_size(made(true).count() as u64));
        pq.extend(made(true).flat_map(MadeCoin::encode));
        let made: Vec<_> = made(false).flat_map(MadeCoin::encode).collect();
        let lock_time = match self.spent.is_empty() {
            true => &[][..],
            false => &[0; 4],
        };
        let spent = outpoints(false).collect::<Vec<_>>().concat();
        hash(
            b"ZTxIdTranspaH_v7",
            &[
                &hash(b"ZTxIdPrevoutHash", &[&spent]),
                &hash(b"ZTxIdSequencHash", &[&sequences]),
                &hash(b"ZTxIdOutputsHash", &[&made]),
                &hash(b"ZTxIdPqTrnspHash", &[&pq]),
                lock_time,
            ],
        )
    }

    /// The hash of the PQ transparent coins that the transaction spends.
    fn spent_pq_digest(&self) -> [u8; 32] {
        let coins: Vec<_> = self
            .spent(true)
            .flat_map(|spent| spent.coin.encode())
            .collect();
        hash(b"ZTxPqSpentOutHsh", &[&coins])
    }
}

/// A v7 transaction before its proofs are in: one JoinSplit bundle, a fee and, in a key
/// switch, the old Orchard notes it spends, or a payment's transparent coins.
pub(crate) struct Transaction {
    /// The last height it may be mined at.
    expiry_height: u32,
    /// The key commitment C of a key switch, or `None` for a payment.
    commitment: Option<[u8; 64]>,
    /// The fee, which the value balances pay.
    fee: u64,
    /// The spends of old Orchard notes, which have a bundle of their own unless there are none.
    orchard: Vec<OrchardSpend>,
    /// The JoinSplits' effects.
    joinsplits: Vec<JoinSplit>,
    /// The transparent coins, which have a bundle of their own unless there are none.
    coins: Coins,
    /// What leaves the transparent side, the Orchard pool and the Ironwood pool.
    balances: [i64; 3],
}

impl Transaction {
    /// The transaction with these effects. Refuses one that spends a note or a coin twice, and one
    /// that adds value to the pools or releases another amount than its fee.
    pub(crate) fn new(
        expiry_height: u32,
        fee: u64,
        commitment: Option<[u8; 64]>,
        orchard: Vec<OrchardSpend>,
        joinsplits: Vec<JoinSplit>,
        coins: Coins,
    ) -> Result<Self, String> {
        // Each pool has its own nullifiers.
        let old: Vec<_> = orchard.iter().flat_map(|spend| spend.nullifiers).collect();
        let new: Vec<_> = (joinsplits.iter())
            .flat_map(|joinsplit| joinsplit.nullifiers.iter().copied())
            .collect();
        for nullifiers in [old, new] {
            let twice = |(at, nullifier)| nullifiers[..at].contains(nullifier);
            if nullifiers.iter().enumerate().any(twice) {
                return Err("the transaction spends a note twice".into());
            }
        }
        let outpoints: Vec<_> = coins.spent.iter().map(|spent| spent.outpoint).collect();
        if (outpoints.iter().enumerate()).any(|(at, coin)| outpoints[..at].contains(coin)) {
            return Err("the transaction spends a coin twice".into());
        }
        // The JoinSplits put what the others release into Ironwood notes, or take out what a coin
        // gets, so only the sum over all of them can't be negative.
        let balances = [
            coins.value_balance()?,
            sum(orchard.iter().map(|spend| spend.value_balance))?,
            sum((joinsplits.iter()).map(|joinsplit| joinsplit.value_balance))?,
        ];
        let released = u64::try_from(sum(balances.into_iter())?)
            .map_err(|_| "the transaction adds value to the pools")?;
        if released != fee {
            return Err("the fee isn't what the pools release".into());
        }
        Ok(Self {
            expiry_height,
            commitment,
            fee,
            orchard,
            joinsplits,
            coins,
            balances,
        })
    }

    /// The flags byte, then C for a key switch.
    fn flags_and_commitment(&self) -> Vec<u8> {
        match &self.commitment {
            Some(commitment) => [&[KEY_SWITCH_FLAGS][..], commitment].concat(),
            None => vec![PAYMENT_FLAGS],
        }
    }

    /// The transaction id: ZIP 248's `txid_digest`.
    fn txid(&self) -> [u8; 32] {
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
        let mut bundles = Vec::new();
        if !self.coins.spent.is_empty() || self.coins.made.is_some() {
            bundles.extend(bundle_id(TRANSPARENT_BUNDLE));
            bundles.extend(self.coins.effects_digest());
        }
        if !self.orchard.is_empty() {
            let spends: Vec<_> = self.orchard.iter().flat_map(OrchardSpend::encode).collect();
            bundles.extend(bundle_id(ORCHARD_BUNDLE));
            bundles.extend(hash(b"ZTxIdOrchRecHash", &[&spends]));
        }
        bundles.extend(bundle_id(JOINSPLIT_BUNDLE));
        bundles.extend(self.effects_digest());
        let mut personal = *b"ZcashTxHash_\0\0\0\0";
        personal[12..].copy_from_slice(&CONSENSUS_BRANCH_ID.to_le_bytes());
        hash(
            &personal,
            &[
                &header,
                &hash(b"ZTxIdVPDeltaHash", &[&deltas]),
                &hash(b"ZTxIdEffBnd_Hash", &[&bundles]),
            ],
        )
    }

    /// The SigHash that every proof and the device's signature bind: that of the JoinSplit bundle,
    /// with an empty signature context. The txid in it covers the effects of the other bundles too.
    pub(crate) fn sighash(&self) -> [u8; 32] {
        self.signature_digest(JOINSPLIT_BUNDLE, &[])
    }

    /// What to sign for each transparent coin that it spends, or `None` for one that the
    /// signature of the first is for too, see [`Coins::share_signature`].
    pub(crate) fn coin_sighashes(&self) -> Vec<Option<[u8; 32]>> {
        if self.coins.share_signature() {
            // Variant 1 names no coin beside the hash of them all.
            let coins = self.coins.spent_pq_digest();
            let parts: [&[u8]; 4] = [&[1], &self.txid(), &coins, &bundle_id(TRANSPARENT_BUNDLE)];
            let mut digests = vec![None; self.coins.spent.len()];
            digests[0] = Some(hash(b"ZcashSigHash_v7_", &parts));
            return digests;
        }
        let of_kind = |pq| self.coins.spent(pq).enumerate();
        (of_kind(false).chain(of_kind(true)))
            .map(|(at, spent)| Some(self.signature_digest(TRANSPARENT_BUNDLE, &spent.context(at))))
            .collect()
    }

    /// ZIP 248's variant 0 signature digest for `bundle` with this signature context. It covers the
    /// value and the lock of every transparent coin that the transaction spends.
    fn signature_digest(&self, bundle: (u64, u64), context: &[u8]) -> [u8; 32] {
        let (mut amounts, mut scripts) = (Vec::new(), Vec::new());
        for spent in self.coins.spent(false) {
            amounts.extend(spent.coin.value.to_le_bytes());
            scripts.extend(spent.coin.lock.encode());
        }
        hash(
            b"ZcashSigHash_v7_",
            &[
                &[0],
                &self.txid(),
                &hash(b"ZTxTrAmountsHash", &[&amounts]),
                &hash(b"ZTxTrScriptsHash", &[&scripts]),
                &self.coins.spent_pq_digest(),
                &bundle_id(bundle),
                context,
            ],
        )
    }

    /// The nonzero value pool deltas, in bundle type order.
    fn value_pool_deltas(&self) -> Vec<((u64, u64), i64)> {
        let [coins, orchard, joinsplits] = self.balances;
        [
            (TRANSPARENT_BUNDLE, coins),
            (ORCHARD_BUNDLE, orchard),
            (JOINSPLIT_BUNDLE, joinsplits),
            (FEE_BUNDLE, -(self.fee as i64)),
        ]
        .into_iter()
        .filter(|(_, value)| *value != 0)
        .collect()
    }

    /// The JoinSplit bundle's effects digest, shaped like the Ironwood bundle's (ZIP 248
    /// T.3.4): the compact parts, the memos, the rest, the flags and C, then the payloads.
    fn effects_digest(&self) -> [u8; 32] {
        let (mut compact, mut memos, mut rest) = (Vec::new(), Vec::new(), Vec::new());
        let mut payloads = Vec::new();
        for joinsplit in &self.joinsplits {
            for nullifier in &joinsplit.nullifiers {
                compact.extend(nullifier);
            }
            rest.extend(joinsplit.size());
            rest.extend(joinsplit.value_balance.to_le_bytes());
            for output in &joinsplit.outputs {
                compact.extend(output.cmx);
                compact.extend(output.epk);
                compact.extend(&output.enc[..52]);
                memos.extend(&output.enc[52..564]);
                rest.extend(&output.enc[564..]);
                rest.extend(&output.out);
                payloads.push(output.payload);
            }
        }
        let payloads = hash_opaque_payload_hashes(&payloads, payloads.len())
            .expect("a transaction has outputs");
        hash(
            b"ZTxIdIrnJSpl_Hsh",
            &[
                &hash(b"ZTxIdIrnJSplCHsh", &[&compact]),
                &hash(b"ZTxIdIrnJSplMHsh", &[&memos]),
                &hash(b"ZTxIdIrnJSplNHsh", &[&rest]),
                &self.flags_and_commitment(),
                payloads.as_bytes(),
            ],
        )
    }
}

/// The sum of these value balances.
fn sum(mut balances: impl Iterator<Item = i64>) -> Result<i64, &'static str> {
    let sum = balances.try_fold(0i64, i64::checked_add);
    sum.ok_or("the value balances overflow")
}

/// BLAKE2b-256 under `personal` over `parts`.
pub(crate) fn hash(personal: &[u8; 16], parts: &[&[u8]]) -> [u8; 32] {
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
