//! What the device checks before it answers a request, and its answer. It trusts nothing
//! the wallet computed: it parses the transaction, rebuilds each JoinSplit and each spend of
//! old Orchard notes from the full notes and refuses one that differs, so the nullifiers, values, commitments and
//! ciphertexts it signs are the ones it shows, and it computes the txid and SigHash itself.

use alloc::{format, string::String, vec, vec::Vec};

use bonsai::{SigningKey, PUBLIC_KEY_BYTES};
use orchard::{
    hardware_wallet::{
        bonsai_viewing_key, payment_message, KeyCommitment, KeyCommitmentExtra,
        KeyCommitmentTrapdoor, TrapdoorSecret, BONSAI_V2,
    },
    keys::{FullViewingKey, Scope, SpendingKey},
    note::Nullifier,
    Address, Note,
};
use zcash_address::unified::{self, Container, Encoding};
use zcash_protocol::consensus::NetworkType;

use crate::{
    signing_key,
    tx::{JoinSplit, OrchardSpend, Transaction, EMPTY_MEMO},
    wire::{Notes, OrchardNotes, Request, Response},
    Rebuilt, Secrets, PAIRING_BYTES,
};

/// What the device checks a request against.
pub struct Keys {
    /// The viewing key of the old addresses, whose notes key switches spend.
    old: FullViewingKey,
    /// The viewing key of the new addresses, whose notes payments spend. Those addresses
    /// commit to a Bonsai key, so the device derives this from its own key and never takes
    /// it, or an address, from the wallet.
    new: FullViewingKey,
    /// The secret `s` that each key switch's trapdoor `r` comes from.
    secret: TrapdoorSecret,
    /// The account's network, which the addresses that the user entered must be on.
    network: NetworkType,
}

impl Keys {
    /// From what the device keeps from unlock: the account's Orchard viewing key, as its
    /// UFVK on `network` holds it, and the pairing values, the public key then `s`.
    pub fn new(
        fvk: &[u8; 96],
        pairing: &[u8; PAIRING_BYTES],
        network: NetworkType,
    ) -> Option<Self> {
        let (public_key, secret) = pairing.split_at(PUBLIC_KEY_BYTES);
        Self::derive(
            FullViewingKey::from_bytes(fvk)?,
            public_key.try_into().ok()?,
            TrapdoorSecret::from_bytes(secret.try_into().ok()?),
            network,
        )
    }

    /// From the account's Orchard viewing key, the device's Bonsai public key, `s` and the
    /// account's network.
    fn derive(
        old: FullViewingKey,
        public_key: &[u8; PUBLIC_KEY_BYTES],
        secret: TrapdoorSecret,
        network: NetworkType,
    ) -> Option<Self> {
        Some(Self {
            new: bonsai_viewing_key(&old, public_key)?,
            old,
            secret,
            network,
        })
    }

    /// The raw viewing key of the new addresses.
    pub fn new_viewing_key(&self) -> [u8; 96] {
        self.new.to_bytes()
    }

    /// The `extra` and the key commitment C of this device's key switch whose first nullifier
    /// is `first`.
    fn commitment(&self, first: &Nullifier) -> (KeyCommitmentExtra, [u8; 64]) {
        let extra = KeyCommitmentExtra::for_key_switch(first);
        let commitment = KeyCommitment::derive(&self.old, &extra, &self.secret.trapdoor(&extra));
        (extra, commitment.to_bytes())
    }
}

/// A request the device checked.
pub enum Checked {
    /// Pairing: share the viewing key, the trapdoor secret `s` and the Bonsai public key.
    Export,
    /// A key switch to prove.
    KeySwitch {
        /// What the device shows.
        review: Review,
        /// What its key commitment binds beside the keys.
        extra: KeyCommitmentExtra,
    },
    /// A payment to sign.
    Payment(Review),
}

/// A transaction as the device shows it before it answers.
pub struct Review {
    /// The value of each Ironwood note it spends, all the wallet's, but the zero-value ones.
    pub inputs: Vec<u64>,
    /// The same for the old Orchard notes that a key switch spends.
    pub orchard_inputs: Vec<u64>,
    /// Each output with a value, a memo or an address that the user entered.
    pub outputs: Vec<ReviewedOutput>,
    /// What it spends that no output takes.
    pub fee: u64,
    sighash: [u8; 32],
    /// How many inputs its JoinSplits have, the zero-value ones included.
    input_count: u16,
}

/// An output of a payment.
pub struct ReviewedOutput {
    /// Its recipient, see [`shown_address`].
    pub address: String,
    /// Its value in zatoshis.
    pub value: u64,
    /// Whether it pays an internal new address of the wallet.
    pub change: bool,
    /// Whether it pays an external new address of the wallet.
    pub mine: bool,
    /// The text of its memo, or `None` for the empty memo.
    pub memo: Option<String>,
}

/// Checks `request` against `keys`, and reviews its transaction. Refuses a key switch with
/// any key commitment but the one this device makes for its first nullifier.
pub fn check(keys: &Keys, request: &[u8]) -> Result<Checked, String> {
    match Request::decode(request)? {
        Request::Export => Ok(Checked::Export),
        Request::KeySwitch {
            transaction,
            notes,
            orchard,
        } => {
            let (transaction, review) = review(keys, &transaction, &notes, Some(&orchard))?;
            // `review` computed this nullifier from the notes.
            let first = transaction.joinsplits[0].nullifiers[0];
            let first = Option::from(Nullifier::from_bytes(&first)).ok_or("invalid nullifier")?;
            let (extra, commitment) = keys.commitment(&first);
            if transaction.commitment != Some(commitment) {
                return Err("the key commitment isn't this device's for this key switch".into());
            }
            Ok(Checked::KeySwitch { review, extra })
        }
        Request::Payment { transaction, notes } => {
            let (_, review) = review(keys, &transaction, &notes, None)?;
            Ok(Checked::Payment(review))
        }
    }
}

/// What answering a request made.
pub struct Answer {
    /// The response payload, or why the device refused the request.
    pub response: Result<Vec<u8>, String>,
    /// The record to store in place of the stored one, when that failed and was rebuilt.
    pub rebuilt: Option<Rebuilt>,
}

/// Checks `request` again with the keys from `secrets` and the record in `stored`, and
/// answers it: the keys for pairing, the authorization proof from `prove` for a key switch,
/// or a payment's signature. The Bonsai key is restored from the record, or rebuilt when the
/// record fails, for this answer only.
///
/// `prove` makes orchard's key switch authorization proof for `sk`, `extra` and `r`, signing
/// the SigHash, as `KeySwitchAuthKey::prove` does.
pub fn answer(
    secrets: &Secrets,
    stored: &[u8],
    request: &[u8],
    prove: impl FnOnce(
        &SpendingKey,
        &KeyCommitmentExtra,
        &KeyCommitmentTrapdoor,
        &[u8; 32],
    ) -> Result<Vec<u8>, String>,
) -> Answer {
    let (key, rebuilt) = signing_key(secrets, stored);
    let public_key = key.public_key();
    let old = FullViewingKey::from(secrets.spending_key());
    let secret = secrets.device().trapdoor_secret.clone();
    let checked = Keys::derive(old.clone(), &public_key, secret.clone(), secrets.network())
        .ok_or_else(|| "the wallet has no viewing key for its Bonsai key".into())
        .and_then(|keys| check(&keys, request));
    let response = checked.and_then(|checked| match checked {
        Checked::Export => Ok(Response::Export {
            fvk: old.to_bytes(),
            secret: secret.to_bytes(),
            public_key,
        }),
        Checked::KeySwitch { review, extra } => Ok(Response::KeySwitch {
            auth_proof: prove(
                secrets.spending_key(),
                &extra,
                &secret.trapdoor(&extra),
                &review.sighash,
            )?,
        }),
        Checked::Payment(review) => Ok(Response::Payment {
            public_key,
            // It may spend the notes of every input, since `check` rebuilt every JoinSplit.
            signature: sign(
                &key,
                &payment_message(&review.sighash, &(0..review.input_count)),
            )?,
        }),
    });
    Answer {
        response: response.map(|response| response.encode()),
        rebuilt,
    }
}

/// Signs a payment's message. Never inlined: in [`answer`]'s frame, the copies of the
/// signature would take 27 KB of stack during [`check`] too, and the two together overflow
/// the 44 KB stack the device signs on.
#[inline(never)]
fn sign(key: &SigningKey, message: &[u8]) -> Result<Vec<u8>, String> {
    match &key.sign(message, BONSAI_V2.context) {
        Ok(signature) => Ok(signature.to_vec()),
        Err(error) => Err(format!("Bonsai signing: {error}")),
    }
}

/// Parses a key switch that spends the `orchard` notes, or a payment if that's `None`, checks
/// each JoinSplit and each spend of Orchard notes against its notes and computes the SigHash.
/// Refuses an input that isn't at the wallet's old addresses for a key switch or its new ones
/// for a payment, a JoinSplit or spend that isn't the one its notes make, a note spent twice,
/// a memo that [`shown_memo`] refuses, an entered address that [`shown_address`] refuses, either
/// of them in a key switch or on change, a transaction that adds value to the pools and a fee
/// that isn't what they release.
fn review(
    keys: &Keys,
    transaction: &[u8],
    notes: &[Notes],
    orchard: Option<&[OrchardNotes]>,
) -> Result<(Transaction, Review), String> {
    let transaction = Transaction::parse(transaction, orchard.is_some())?;
    let key_switch = orchard.is_some();
    let from = if key_switch { &keys.old } else { &keys.new };
    let orchard = orchard.unwrap_or_default();
    let spends = (transaction.orchard.as_ref()).map_or(&[][..], |bundle| &bundle.spends);
    if notes.len() != transaction.joinsplits.len() || orchard.len() != spends.len() {
        return Err("the notes are not for the transaction's proofs".into());
    }
    let (mut nullifiers, mut orchard_inputs) = (Vec::new(), Vec::new());
    for (spend, notes) in spends.iter().zip(orchard) {
        if OrchardSpend::rebuild(from, notes)? != *spend {
            return Err("a spend of Orchard notes isn't the one its notes make".into());
        }
        for nullifier in spend.nullifiers {
            if nullifiers.contains(&nullifier) {
                return Err("the transaction spends a note twice".into());
            }
            nullifiers.push(nullifier);
        }
        orchard_inputs.extend(values(notes));
    }
    // Each pool has its own nullifiers.
    let (mut nullifiers, mut inputs, mut outputs) = (Vec::new(), Vec::new(), Vec::new());
    for (joinsplit, notes) in transaction.joinsplits.iter().zip(notes) {
        let (rebuilt, made) = JoinSplit::rebuild(from, &keys.new, notes)?;
        if rebuilt != *joinsplit {
            return Err("a JoinSplit isn't the one its notes make".into());
        }
        for nullifier in rebuilt.nullifiers {
            if nullifiers.contains(&nullifier) {
                return Err("the transaction spends a note twice".into());
            }
            nullifiers.push(nullifier);
        }
        inputs.extend(values(&notes.inputs));
        for ((note, scope), (.., memo, entered)) in made.iter().zip(&notes.outputs) {
            let change = *scope == Some(Scope::Internal);
            if (key_switch || change) && (**memo != EMPTY_MEMO || !entered.is_empty()) {
                return Err("a key switch and change can't carry a memo or an address".into());
            }
            let memo = shown_memo(memo)?;
            if note.value().inner() == 0 && memo.is_none() && entered.is_empty() {
                continue;
            }
            outputs.push(ReviewedOutput {
                address: shown_address(&note.recipient(), entered, keys.network)?,
                value: note.value().inner(),
                change,
                mine: *scope == Some(Scope::External),
                memo,
            });
        }
    }
    // The JoinSplits put what leaves the Orchard pool into Ironwood notes, so only the sum
    // over both pools can't be negative.
    let balances = transaction.balances();
    let released: i128 = balances.iter().flatten().copied().map(i128::from).sum();
    let released =
        u64::try_from(released).map_err(|_| "the transaction adds value to the pools")?;
    if released != transaction.fee {
        return Err("the fee isn't what the pools release".into());
    }
    let review = Review {
        inputs,
        orchard_inputs,
        outputs,
        fee: transaction.fee,
        sighash: transaction.sighash(),
        input_count: u16::try_from(nullifiers.len())
            .expect("a request has at most 255 JoinSplits of 10 inputs"),
    };
    Ok((transaction, review))
}

/// What the screen shows for a memo: its text, or `None` for the empty memo. Refuses one that
/// the screen can't show for what it is: bytes that aren't text, text without a character,
/// and text with anything but printable ASCII and line feeds. The screen draws other
/// controls as nothing and almost every other character as the same placeholder box.
fn shown_memo(memo: &[u8; 512]) -> Result<Option<String>, String> {
    if *memo == EMPTY_MEMO {
        return Ok(None);
    }
    let text = core::str::from_utf8(memo).unwrap_or_default();
    let text = text.trim_end_matches('\0');
    if text.is_empty() || !text.bytes().all(|byte| matches!(byte, b'\n' | b' '..=b'~')) {
        return Err("an output has a memo that the screen can't show".into());
    }
    Ok(Some(text.into()))
}

/// The values of `notes` but the zero-value ones, which only fill the slots that a proof's size
/// leaves over.
fn values(notes: &[Note]) -> impl Iterator<Item = u64> + '_ {
    let values = notes.iter().map(|note| note.value().inner());
    values.filter(|value| *value != 0)
}

/// What the screen shows for `recipient`: the address that the user `entered`, so that they can
/// compare the two, or a unified address with only this receiver if that's empty. Refuses one
/// that expires, or that isn't a unified address on `network` with this receiver.
fn shown_address(
    recipient: &Address,
    entered: &str,
    network: NetworkType,
) -> Result<String, String> {
    let receiver = unified::Receiver::Orchard(recipient.to_raw_address_bytes());
    let receiver = vec![unified::Uitem::Data(receiver)];
    if entered.is_empty() {
        let address = unified::Address::try_from_items(unified::Revision::R0, receiver);
        return Ok(address.expect("one shielded receiver").encode(&network));
    }
    match unified::Address::decode(entered) {
        Ok((entered_on, ..)) if entered_on != network => {
            Err("the address that the user entered is on another network".into())
        }
        // ZIP 316: such an item changes when the address may be paid, and this can't check it.
        Ok((.., address))
            if (address.metadata_items().iter())
                .any(|item| item.typecode().is_must_understand()) =>
        {
            Err("addresses that expire aren't supported".into())
        }
        Ok((.., address)) if address.items_as_parsed().contains(&receiver[0]) => Ok(entered.into()),
        _ => Err("an output doesn't pay the address that the user entered".into()),
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::{
        tx::OrchardBundle,
        wire::{tests::encode, Memo},
        Record,
    };
    use orchard::{
        bundle::commitments::OpaquePayloadHash,
        hardware_wallet::KEY_SWITCH_INPUTS,
        note::{RandomSeed, Rho},
        value::NoteValue,
        Note, NoteVersion,
    };
    use std::sync::OnceLock;

    /// The viewing key of account 0 of the seed `[byte; 32]`.
    fn fvk(byte: u8) -> FullViewingKey {
        FullViewingKey::from(
            Secrets::from_seed(&[byte; 32], NetworkType::Main)
                .unwrap()
                .spending_key(),
        )
    }

    /// Wallet 7's secrets, its key's record and the stored bytes, built once.
    fn device() -> &'static (Secrets, Record, Vec<u8>) {
        static DEVICE: OnceLock<(Secrets, Record, Vec<u8>)> = OnceLock::new();
        DEVICE.get_or_init(|| {
            let secrets = Secrets::from_seed(&[7; 32], NetworkType::Main).unwrap();
            let (record, stored) = Record::create(&secrets);
            (secrets, record, stored)
        })
    }

    /// The viewing key of wallet 7's new addresses.
    fn new_fvk() -> FullViewingKey {
        bonsai_viewing_key(&fvk(7), device().1.public_key()).unwrap()
    }

    /// A note of `value` to `fvk`'s first address, with `rho` and `rseed` from `salt`.
    fn note(fvk: &FullViewingKey, value: u64, salt: u8) -> Note {
        let mut rho = [salt; 32];
        rho[31] &= 0x3f;
        let rho = Rho::from_bytes(&rho).unwrap();
        let rseed = RandomSeed::from_bytes([salt.wrapping_add(100); 32], &rho).unwrap();
        let address = fvk.address_at(0u32, Scope::External);
        Note::from_parts(
            address,
            NoteValue::from_raw(value),
            rho,
            rseed,
            NoteVersion::V3,
        )
        .unwrap()
    }

    /// Wallet 7's old Orchard notes for one proof: two with value, and zero-value ones.
    fn orchard_draft() -> OrchardNotes {
        let mut salts = 21..;
        [60_000, 30_000, 0, 0, 0, 0, 0, 0, 0, 0].map(|value| {
            let note = note(&fvk(7), value, salts.next().unwrap());
            let (recipient, value) = (note.recipient(), note.value());
            Note::from_parts(recipient, value, note.rho(), *note.rseed(), NoteVersion::V2).unwrap()
        })
    }

    /// The viewing key wallet 7 spends a JoinSplit's `size` notes under.
    fn spent_under(size: usize) -> FullViewingKey {
        if size == KEY_SWITCH_INPUTS {
            fvk(7)
        } else {
            new_fvk()
        }
    }

    /// The memo of `bytes`, padded with zeros.
    fn memo(bytes: &[u8]) -> Memo {
        let mut memo = Memo::new([0; 512]);
        memo[..bytes.len()].copy_from_slice(bytes);
        memo
    }

    /// The unified address on `network` with `recipient` and a transparent receiver.
    fn entered(network: NetworkType, recipient: &Address) -> String {
        let shielded = unified::Receiver::Orchard(recipient.to_raw_address_bytes());
        let receivers = [shielded, unified::Receiver::P2pkh([5; 20])];
        let receivers = receivers.map(unified::Uitem::Data).to_vec();
        unified::Address::try_from_items(unified::Revision::R0, receivers)
            .unwrap()
            .encode(&network)
    }

    /// The Mainnet unified address of `recipient` that nobody may pay after block 500.
    fn expiring(recipient: &Address) -> String {
        let items = vec![
            unified::Uitem::Data(unified::Receiver::Orchard(recipient.to_raw_address_bytes())),
            unified::Uitem::Metadata(unified::MetadataItem::ExpiryHeight(500)),
        ];
        unified::Address::try_from_items(unified::Revision::R2, items)
            .unwrap()
            .encode(&NetworkType::Main)
    }

    /// The notes of a JoinSplit from wallet 7 that takes `size` notes, for a fee of 0.0001
    /// ZEC. Of two it pays wallet 9 and keeps the rest as change, and of five it has
    /// zero-value notes in the slots it doesn't use. Of ten it's a key switch to change.
    fn draft(size: usize) -> Notes {
        let ours = new_fvk();
        let theirs = fvk(9).address_at(0u32, Scope::External);
        let mine = ours.address_at(0u32, Scope::External);
        let change = ours.address_at(0u32, Scope::Internal);
        let (inputs, outputs) = match size {
            2 => (
                vec![70_000, 40_000],
                vec![(theirs, 50_000), (change, 50_000)],
            ),
            KEY_SWITCH_INPUTS => (
                [vec![70_000, 40_000], vec![0; 8]].concat(),
                vec![(change, 100_000), (change, 0)],
            ),
            _ => (
                vec![70_000, 40_000, 0, 0, 0],
                vec![
                    (theirs, 50_000),
                    (theirs, 10_000),
                    (mine, 20_000),
                    (change, 20_000),
                    (theirs, 0),
                ],
            ),
        };
        Notes {
            inputs: (1..)
                .zip(inputs)
                .map(|(salt, value)| note(&spent_under(size), value, salt))
                .collect(),
            outputs: (3..)
                .zip(outputs)
                .map(|(salt, (address, value))| {
                    (address, value, [salt; 32], memo(b"\xf6"), String::new())
                })
                .collect(),
        }
    }

    /// The unsigned payment wallet 7 builds from these JoinSplits' notes, as the demo's
    /// wallet does: under anchor `[1; 32]`, expiring after height 1,000, with the fee they
    /// release and the payload hashes `[11; 32]`, `[12; 32]` and so on.
    fn unsigned(drafts: &[Notes]) -> Transaction {
        let joinsplits: Vec<_> = drafts
            .iter()
            .map(|notes| {
                let from = spent_under(notes.inputs.len());
                JoinSplit::rebuild(&from, &new_fvk(), notes).unwrap().0
            })
            .collect();
        let released: i64 = joinsplits
            .iter()
            .map(|joinsplit| joinsplit.value_balance)
            .sum();
        let outputs = drafts.iter().map(|notes| notes.outputs.len()).sum();
        Transaction {
            expiry_height: 1_000,
            commitment: None,
            fee: released.max(0) as u64,
            orchard: None,
            joinsplits,
            payload_hashes: (11u8..)
                .take(outputs)
                .map(|byte| OpaquePayloadHash::from_bytes(&[byte; 32]).unwrap())
                .collect(),
            anchor: [1; 32],
        }
    }

    /// A payment request for `transaction` with these notes.
    fn payment_request(transaction: Vec<u8>, notes: Vec<Notes>) -> Vec<u8> {
        encode(&Request::Payment { transaction, notes })
    }

    /// The keys the device keeps from unlock for wallet 7.
    fn unlocked() -> Keys {
        let (secrets, record, _) = device();
        Keys::new(
            &fvk(7).to_bytes(),
            &record.pairing(secrets),
            NetworkType::Main,
        )
        .unwrap()
    }

    /// A prover for answers that make no proof.
    fn no_prover(
        _: &SpendingKey,
        _: &KeyCommitmentExtra,
        _: &KeyCommitmentTrapdoor,
        _: &[u8; 32],
    ) -> Result<Vec<u8>, String> {
        unreachable!("only a key switch proves")
    }

    /// BLAKE2b-256 of `bytes`, as hex.
    fn digest(bytes: &[u8]) -> String {
        let digest = blake2b_simd::Params::new().hash_length(32).hash(bytes);
        hex::encode(digest.as_bytes())
    }

    /// The device reads each size of JoinSplit as the Vizor key switch demo's wallet encodes
    /// it, computes the demo's SigHash, and shows what it spends, sends and keeps and the fee,
    /// without the zero-value notes.
    #[test]
    fn a_payment_of_each_size_is_shown() {
        for (size, inputs, outputs, encoded, sighash) in [
            (
                2,
                &[70_000, 40_000][..],
                &[(50_000, false, false), (50_000, true, false)][..],
                "21580fd4e10cee8bbc1c4e488bd43a9a54fe4a9db2da3099110bd2a9f99d7b33",
                "c9a13292c202b287e7ec4ee973c8b3d09605d956497644a9949f7a650d24fdbf",
            ),
            (
                5,
                &[70_000, 40_000],
                &[
                    (50_000, false, false),
                    (10_000, false, false),
                    (20_000, false, true),
                    (20_000, true, false),
                ],
                "6360e8b2582ee94c05b866e60a325455f9595b830767ed1e4ef132294fb1c696",
                "c61f84bf295dc422432c2e238edf4eed1591ebc1797e47350b764140019e6229",
            ),
        ] {
            let request = payment_request(unsigned(&[draft(size)]).encode(), vec![draft(size)]);
            // The demo's wallet encodes the same request to these bytes.
            assert_eq!(digest(&request), encoded);
            let Ok(Checked::Payment(review)) = check(&unlocked(), &request) else {
                panic!("not a payment");
            };
            assert_eq!(review.inputs, inputs);
            let shown: Vec<_> = review
                .outputs
                .iter()
                .map(|output| (output.value, output.change, output.mine))
                .collect();
            assert_eq!(shown, outputs);
            assert!(review.outputs[0].address.starts_with("u1"));
            assert_eq!(review.fee, 10_000);
            assert_eq!(hex::encode(review.sighash), sighash);
        }
    }

    /// A payment's memos are encrypted into its outputs and shown next to them, one on an
    /// output without value too. The transaction can't carry another memo than the request. An
    /// address that the user entered is shown as it is.
    #[test]
    fn a_payment_shows_its_memos_and_entered_address() {
        let mut notes = draft(5);
        let to = entered(NetworkType::Main, &notes.outputs[0].0);
        notes.outputs[0].4 = to.clone();
        notes.outputs[0].3 = memo(b"Invoice 42\nThanks, Bob!");
        notes.outputs[2].3 = memo(&[b'~'; 512]);
        notes.outputs[4].3 = memo(b"No value, only a memo");
        let transaction = unsigned(&[notes.clone()]).encode();
        let request = payment_request(transaction.clone(), vec![notes]);
        let Ok(Checked::Payment(review)) = check(&unlocked(), &request) else {
            panic!("not a payment");
        };
        let longest = "~".repeat(512);
        let shown: Vec<_> = review
            .outputs
            .iter()
            .map(|output| (output.value, output.memo.as_deref()))
            .collect();
        assert_eq!(
            shown,
            [
                (50_000, Some("Invoice 42\nThanks, Bob!")),
                (10_000, None),
                (20_000, Some(&longest)),
                (20_000, None),
                (0, Some("No value, only a memo")),
            ]
        );
        let (first, second) = (&review.outputs[0].address, &review.outputs[1].address);
        assert_eq!(*first, to);
        // The same recipient without an entered address.
        assert!(second.starts_with("u1") && second != first);
        // The Vizor key switch demo's wallet encodes the same payment to these bytes and
        // computes this SigHash.
        assert_eq!(
            digest(&request),
            "1c353ca7788baaa342a0234bc4f324dd70ecdb6e0760abfb852b5371779b7d99"
        );
        assert_eq!(
            hex::encode(review.sighash),
            "a63e8c9668887784ceca7204bcbb502fa7015ba234ba0eeb791d8ef8fd136670"
        );

        let hidden = payment_request(transaction, vec![draft(5)]);
        assert_eq!(
            check(&unlocked(), &hidden).err().as_deref(),
            Some("a JoinSplit isn't the one its notes make")
        );
    }

    /// The device signs no memo that it can't show, and none in a key switch or on change,
    /// zero-value outputs included.
    #[test]
    fn refuses_memos_it_does_not_show() {
        let (secrets, _, stored) = device();
        let with_memo = |size, output: usize, bytes: &[u8]| {
            let mut notes = draft(size);
            notes.outputs[output].3 = memo(bytes);
            if size == KEY_SWITCH_INPUTS {
                key_switch_request(&notes, 0)
            } else {
                payment_request(unsigned(&[notes.clone()]).encode(), vec![notes])
            }
        };
        let unshown = "an output has a memo that the screen can't show";
        let misplaced = "a key switch and change can't carry a memo or an address";
        let mut cases = vec![
            (with_memo(2, 1, b"change"), misplaced),
            (with_memo(5, 3, b""), misplaced),
            (with_memo(KEY_SWITCH_INPUTS, 0, b"change"), misplaced),
            (with_memo(KEY_SWITCH_INPUTS, 1, b"no value"), misplaced),
        ];
        for bytes in [
            &b""[..],
            b"\xf6\x01",
            b"\xff\x01\x02",
            b"pay\0Bob",
            b"pay\tBob",
            b"pay\r\nBob",
            b"pay\x7f",
            "caf\u{e9}".as_bytes(),
            "\u{1f600}".as_bytes(),
            b"\x80",
        ] {
            cases.push((with_memo(2, 0, bytes), unshown));
        }
        // A zero-value output, which doesn't show without a memo.
        cases.push((with_memo(5, 4, b"\xff"), unshown));
        for (request, why) in cases {
            let answered = answer(secrets, stored, &request, no_prover);
            assert_eq!(answered.response.err().as_deref(), Some(why));
        }
    }

    /// The device signs nothing for an entered address that isn't a Mainnet unified address with
    /// the receiver that the output pays, or for one in a key switch or on change.
    #[test]
    fn refuses_addresses_it_does_not_pay() {
        let (secrets, _, stored) = device();
        let main =
            |notes: &Notes, output: usize| entered(NetworkType::Main, &notes.outputs[output].0);
        let (payment, key_switch) = (draft(2), draft(KEY_SWITCH_INPUTS));
        let other = "an output doesn't pay the address that the user entered";
        let network = "the address that the user entered is on another network";
        let expires = "addresses that expire aren't supported";
        let misplaced = "a key switch and change can't carry a memo or an address";
        let to = main(&payment, 0);
        // Its last output has no value and no memo.
        let padded = draft(5);
        for (notes, output, text, why) in [
            (&payment, 0, main(&payment, 1), other),
            (
                &payment,
                0,
                entered(NetworkType::Test, &payment.outputs[0].0),
                network,
            ),
            (&payment, 0, expiring(&payment.outputs[0].0), expires),
            (&payment, 0, to[..to.len() - 1].into(), other),
            (&payment, 0, format!("{to} "), other),
            (&padded, 4, main(&padded, 2), other),
            (&payment, 1, main(&payment, 1), misplaced),
            (&key_switch, 0, main(&key_switch, 0), misplaced),
        ] {
            let mut notes = notes.clone();
            notes.outputs[output].4 = text;
            let request = if notes.inputs.len() == KEY_SWITCH_INPUTS {
                key_switch_request(&notes, 0)
            } else {
                payment_request(unsigned(&[notes.clone()]).encode(), vec![notes])
            };
            let answered = answer(secrets, stored, &request, no_prover);
            assert_eq!(answered.response.err().as_deref(), Some(why));
        }
    }

    /// A Testnet account takes and shows only Testnet addresses.
    #[test]
    fn a_testnet_account_takes_testnet_addresses() {
        let to = fvk(9).address_at(0u32, Scope::External);
        let test = entered(NetworkType::Test, &to);
        let shown = |text: &str| shown_address(&to, text, NetworkType::Test);
        assert_eq!(shown(&test).as_ref(), Ok(&test));
        assert!(shown("").unwrap().starts_with("utest1"));
        assert_eq!(
            shown(&entered(NetworkType::Main, &to)).unwrap_err(),
            "the address that the user entered is on another network"
        );
    }

    /// The device signs the SigHash it computed and the range of every JoinSplit's inputs, the
    /// zero-value ones included, with its stored key.
    #[test]
    fn a_payment_is_signed() {
        let mut second = draft(5);
        for (salt, input) in (31..).zip(&mut second.inputs) {
            *input = note(&new_fvk(), input.value().inner(), salt);
        }
        let notes = vec![draft(2), second];
        let transaction = unsigned(&notes);
        let message = [&transaction.sighash()[..], &[0, 0, 7, 0]].concat();
        let request = payment_request(transaction.encode(), notes);
        let (secrets, record, stored) = device();
        let answer = answer(secrets, stored, &request, no_prover);
        assert!(answer.rebuilt.is_none());
        let response = answer.response.unwrap();
        assert_eq!(response[..6], *b"HWKS\x0e\x06");
        let (public_key, rest) = response[6..].split_at(PUBLIC_KEY_BYTES);
        assert_eq!(public_key, record.public_key());
        let (len, signature) = rest.split_at(4);
        assert_eq!(len, 8_954u32.to_le_bytes());
        assert!(bonsai::verify(
            record.public_key(),
            &message,
            BONSAI_V2.context,
            signature
        ));
    }

    /// Pairing hands over the viewing key, `s` and the public key that the commitment binds.
    #[test]
    fn pairing_shares_the_keys_for_the_commitment() {
        let (secrets, record, stored) = device();
        let request = encode(&Request::Export);
        let pairing = record.pairing(secrets);
        assert!(matches!(check(&unlocked(), &request), Ok(Checked::Export)));

        let response = answer(secrets, stored, &request, no_prover)
            .response
            .unwrap();
        assert_eq!(response[..6], *b"HWKS\x0e\x02");
        assert_eq!(response[6..102], fvk(7).to_bytes());
        let (public_key, secret) = pairing.split_at(PUBLIC_KEY_BYTES);
        assert_eq!(response[102..], [secret, public_key].concat());
        assert_eq!(public_key, record.public_key());
    }

    /// A key switch request for `notes`, with C as this device makes it for the nullifier of
    /// input `first`.
    fn key_switch_request(notes: &Notes, first: usize) -> Vec<u8> {
        let mut transaction = unsigned(&[notes.clone()]);
        let nullifier = notes.inputs[first].nullifier(&spent_under(notes.inputs.len()));
        transaction.commitment = Some(unlocked().commitment(&nullifier).1);
        encode(&Request::KeySwitch {
            transaction: transaction.encode(),
            notes: vec![notes.clone()],
            orchard: Vec::new(),
        })
    }

    /// A key switch of [`draft`]'s Ironwood notes and the `orchard` ones, whose change takes
    /// both less the fee, under the Orchard anchor `[2; 32]`, and the notes of its JoinSplit.
    fn with_orchard(orchard: &[OrchardNotes]) -> (Transaction, Notes) {
        let mut notes = draft(KEY_SWITCH_INPUTS);
        let old: u64 = orchard.iter().flat_map(|notes| values(notes)).sum();
        notes.outputs[0].1 += old;
        let mut transaction = unsigned(&[notes.clone()]);
        let nullifier = notes.inputs[0].nullifier(&fvk(7));
        transaction.commitment = Some(unlocked().commitment(&nullifier).1);
        transaction.fee = 10_000;
        let spends = orchard.iter();
        transaction.orchard = Some(OrchardBundle {
            spends: spends
                .map(|notes| OrchardSpend::rebuild(&fvk(7), notes).unwrap())
                .collect(),
            anchor: [2; 32],
        });
        (transaction, notes)
    }

    /// A key switch request for `transaction` with one JoinSplit's `notes`.
    fn orchard_request(
        transaction: &Transaction,
        notes: Notes,
        orchard: Vec<OrchardNotes>,
    ) -> Vec<u8> {
        encode(&Request::KeySwitch {
            transaction: transaction.encode(),
            notes: vec![notes],
            orchard,
        })
    }

    /// A key switch that spends old Orchard notes shows them apart from the Ironwood ones. Its
    /// JoinSplit adds value to the Ironwood pool, and the fee is what leaves both pools.
    #[test]
    fn a_key_switch_of_orchard_notes_is_shown() {
        let (transaction, notes) = with_orchard(&[orchard_draft()]);
        assert_eq!(transaction.balances(), [vec![90_000], vec![-80_000]]);
        let request = orchard_request(&transaction, notes, vec![orchard_draft()]);
        let Ok(Checked::KeySwitch { review, .. }) = check(&unlocked(), &request) else {
            panic!("not a key switch");
        };
        assert_eq!(review.orchard_inputs, [60_000, 30_000]);
        assert_eq!(review.inputs, [70_000, 40_000]);
        assert_eq!(review.outputs.len(), 1);
        assert!(review.outputs[0].change);
        assert_eq!((review.outputs[0].value, review.fee), (190_000, 10_000));
        // The Vizor key switch demo's wallet encodes the same key switch to these bytes and
        // computes this SigHash.
        assert_eq!(
            digest(&request),
            "9dc91dd3021df8bfed979bffaa5a85132b36c7df507da53b6fe531e5fcb5bd67"
        );
        assert_eq!(
            hex::encode(review.sighash),
            "57554bc303befa39c0ce95f4767fd2addd983bc557d261711486b260fc9380e5"
        );
    }

    /// The device refuses Orchard notes it can't account for, and any in a payment.
    #[test]
    fn refuses_orchard_notes_it_cannot_account_for() {
        let ours = orchard_draft();
        let (honest, notes) = with_orchard(&[ours]);
        let mut theirs = ours;
        let paid = theirs[1];
        theirs[1] = Note::from_parts(
            fvk(9).address_at(0u32, Scope::External),
            paid.value(),
            paid.rho(),
            *paid.rseed(),
            NoteVersion::V2,
        )
        .unwrap();
        let mut other_value = with_orchard(&[ours]).0;
        other_value.orchard.as_mut().unwrap().spends[0].value_balance += 1;
        let mut without = with_orchard(&[ours]).0;
        without.orchard = None;
        let (twice, twice_notes) = with_orchard(&[ours, ours]);
        let mut adds_value = with_orchard(&[ours]).0;
        let mut more = notes.clone();
        more.outputs[0].1 += 20_000;
        adds_value.joinsplits = unsigned(&[more.clone()]).joinsplits;
        let mut payment = unsigned(&[draft(2)]);
        payment.orchard = with_orchard(&[ours]).0.orchard;

        for (request, why) in [
            (
                orchard_request(&honest, notes.clone(), vec![theirs]),
                "an input note is not for this viewing key",
            ),
            (
                orchard_request(&other_value, notes.clone(), vec![ours]),
                "a spend of Orchard notes isn't the one its notes make",
            ),
            (
                orchard_request(&without, notes.clone(), vec![ours]),
                "the notes are not for the transaction's proofs",
            ),
            (
                orchard_request(&honest, notes.clone(), Vec::new()),
                "the notes are not for the transaction's proofs",
            ),
            (
                orchard_request(&twice, twice_notes, vec![ours, ours]),
                "the transaction spends a note twice",
            ),
            (
                orchard_request(&adds_value, more, vec![ours]),
                "the transaction adds value to the pools",
            ),
            (
                payment_request(payment.encode(), vec![draft(2)]),
                "the transaction has a bundle that it can't have",
            ),
        ] {
            assert_eq!(check(&unlocked(), &request).err().as_deref(), Some(why));
        }
    }

    /// A key switch is shown like a payment, all change, and proved over its SigHash with this
    /// device's `sk` and the `extra` and `r` of its first nullifier.
    #[test]
    fn a_key_switch_is_shown_and_proved() {
        let (secrets, _, stored) = device();
        let notes = draft(KEY_SWITCH_INPUTS);
        let request = key_switch_request(&notes, 0);
        // The Vizor key switch demo's wallet encodes the same key switch to these bytes and
        // computes this SigHash.
        assert_eq!(
            digest(&request),
            "112f10b605bd39eb7f43e06e4a43bd38bf0d838e269e68d98377dff01902c1f2"
        );
        let Ok(Checked::KeySwitch { review, extra }) = check(&unlocked(), &request) else {
            panic!("not a key switch");
        };
        assert_eq!(
            hex::encode(review.sighash),
            "0d427007b8b5e919996d5b4d154437e1e0cd84a618b38545696c32bb50c1fc86"
        );
        assert_eq!(review.inputs, [70_000, 40_000]);
        assert_eq!(review.outputs.len(), 1);
        assert!(review.outputs[0].change);
        assert_eq!((review.outputs[0].value, review.fee), (100_000, 10_000));
        let first = notes.inputs[0].nullifier(&fvk(7));
        assert_eq!(extra, KeyCommitmentExtra::for_key_switch(&first));

        let mut proved = None;
        let answered = answer(secrets, stored, &request, |sk, extra, r, sighash| {
            proved = Some((*sk.to_bytes(), *extra, r.to_bytes(), *sighash));
            Ok(vec![0xaa; 3])
        });
        let r = secrets.device().trapdoor_secret.trapdoor(&extra).to_bytes();
        let sk = *secrets.spending_key().to_bytes();
        assert_eq!(proved, Some((sk, extra, r, review.sighash)));
        let response = answered.response.unwrap();
        assert_eq!(response, b"HWKS\x0e\x04\x03\0\0\0\xaa\xaa\xaa");
    }

    /// The device proves nothing for a key switch with another C, such as an earlier one's, or
    /// for notes at its new addresses. A request for one kind can't carry the other.
    #[test]
    fn refuses_key_switches_it_cannot_account_for() {
        let (secrets, _, stored) = device();
        let notes = draft(KEY_SWITCH_INPUTS);
        let mut after_the_switch = notes.clone();
        after_the_switch.inputs[1] = note(&new_fvk(), 40_000, 2);
        let own = unsigned(&[notes.clone()]);
        let key_switch = |transaction: &Transaction, notes: &Notes| {
            orchard_request(transaction, notes.clone(), Vec::new())
        };
        let mut transaction = unsigned(&[notes.clone()]);
        transaction.commitment = Some([1; 64]);
        for (request, why) in [
            (
                key_switch_request(&notes, 1),
                "the key commitment isn't this device's for this key switch",
            ),
            (
                key_switch(&transaction, &after_the_switch),
                "an input note is not for this viewing key",
            ),
            (
                key_switch(&own, &notes),
                "the transaction isn't what the request says",
            ),
            (
                key_switch(&transaction, &draft(2)),
                "a key switch has no 2x2 JoinSplit",
            ),
            (
                payment_request(transaction.encode(), vec![notes.clone()]),
                "a payment has no 10x2 JoinSplit",
            ),
        ] {
            let answered = answer(secrets, stored, &request, no_prover);
            assert_eq!(answered.response.err().as_deref(), Some(why));
        }
    }

    /// Only an address that commits to this device's Bonsai key is the wallet's own. One of
    /// the same wallet under another key, or from before the switch, shows as a recipient.
    #[test]
    fn a_key_switch_to_another_key_is_shown_as_sent() {
        let mut other_key = *device().1.public_key();
        other_key[0] ^= 1;
        for theirs in [bonsai_viewing_key(&fvk(7), &other_key).unwrap(), fvk(7)] {
            let mut notes = draft(KEY_SWITCH_INPUTS);
            notes.outputs[0].0 = theirs.address_at(0u32, Scope::Internal);
            let request = key_switch_request(&notes, 0);
            let Ok(Checked::KeySwitch { review, .. }) = check(&unlocked(), &request) else {
                panic!("not a key switch");
            };
            assert!(!review.outputs[0].change && !review.outputs[0].mine);
        }
    }

    /// The device refuses a payment it can't account for, so it signs nothing for it.
    #[test]
    fn refuses_payments_it_cannot_account_for() {
        let honest = unsigned(&[draft(2)]).encode();
        let mut theirs = draft(2);
        theirs.inputs[1] = note(&fvk(9), 40_000, 2);
        let mut before_the_switch = draft(2);
        before_the_switch.inputs[1] = note(&fvk(7), 40_000, 2);
        let mut other_value = draft(2);
        other_value.outputs[0].1 = 40_000;
        let mut adds_value = draft(2);
        adds_value.outputs[0].1 = 70_000;
        let mut other_fee = unsigned(&[draft(2)]);
        other_fee.fee = 5_000;
        let mut odd_transaction = unsigned(&[draft(2)]);
        odd_transaction.joinsplits[0].nullifiers.push([2; 32]);
        let mut odd_notes = draft(2);
        odd_notes.inputs.push(note(&new_fvk(), 0, 3));
        let mut trailing = honest.clone();
        trailing.push(0);
        // The flags byte comes before two payload hashes, which end the effecting data, and
        // the authorizing data's 36 bytes.
        let mut software = honest.clone();
        let flags = software.len() - 37 - 64;
        software[flags] = 0;

        for (transaction, notes, why) in [
            (
                honest.clone(),
                vec![theirs],
                "an input note is not for this viewing key",
            ),
            (
                honest.clone(),
                vec![before_the_switch],
                "an input note is not for this viewing key",
            ),
            (
                honest.clone(),
                vec![other_value],
                "a JoinSplit isn't the one its notes make",
            ),
            (
                honest.clone(),
                vec![draft(2), draft(5)],
                "the notes are not for the transaction's proofs",
            ),
            (
                unsigned(&[draft(2), draft(2)]).encode(),
                vec![draft(2), draft(2)],
                "the transaction spends a note twice",
            ),
            (
                unsigned(&[adds_value.clone()]).encode(),
                vec![adds_value],
                "the transaction adds value to the pools",
            ),
            (
                other_fee.encode(),
                vec![draft(2)],
                "the fee isn't what the pools release",
            ),
            (
                odd_transaction.encode(),
                vec![draft(2)],
                "a payment has no 3x2 JoinSplit",
            ),
            (
                honest.clone(),
                vec![odd_notes],
                "a payment has no 3x2 JoinSplit",
            ),
            (
                trailing,
                vec![draft(2)],
                "the transaction isn't in its one encoding",
            ),
            (
                software,
                vec![draft(2)],
                "the transaction isn't what the request says",
            ),
        ] {
            let refused = check(&unlocked(), &payment_request(transaction, notes));
            assert_eq!(refused.err().as_deref(), Some(why));
        }
    }
}
