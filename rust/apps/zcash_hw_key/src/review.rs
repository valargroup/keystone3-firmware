//! What the device checks before it answers a request, and its answer. It takes the notes from
//! the wallet and nothing that it can derive: it builds the transaction itself, sends change to
//! its own new address, and computes the txid and SigHash. So what it signs is what it shows.

use alloc::{format, string::String, vec::Vec};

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
    wire::{Output, Request, Response, To},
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
    /// From the account's Orchard viewing key, as its UFVK on `network` holds it, and the
    /// pairing values, the public key then `s`. The device keeps both from unlock.
    pub fn new(
        fvk: &[u8; 96],
        pairing: &[u8; PAIRING_BYTES],
        network: NetworkType,
    ) -> Option<Self> {
        let (public_key, secret) = pairing.split_at(PUBLIC_KEY_BYTES);
        let old = FullViewingKey::from_bytes(fvk)?;
        Some(Self {
            new: bonsai_viewing_key(&old, public_key.try_into().ok()?)?,
            old,
            secret: TrapdoorSecret::from_bytes(secret.try_into().ok()?),
            network,
        })
    }

    /// The raw viewing key of the new addresses.
    pub fn new_viewing_key(&self) -> [u8; 96] {
        self.new.to_bytes()
    }
}

/// A transaction as the device shows it before it answers.
pub struct Review {
    /// The value of each Ironwood note it spends, all the wallet's, but the zero-value ones.
    pub inputs: Vec<u64>,
    /// The same for the old Orchard notes that a key switch spends.
    pub orchard_inputs: Vec<u64>,
    /// Each output, but the padding and change without a value.
    pub outputs: Vec<ReviewedOutput>,
    /// What it spends that no output takes.
    pub fee: u64,
    /// The hash that approves this transaction and no other. See [`answer`].
    pub sighash: [u8; 32],
    approval: Approval,
}

/// How the device approves a transaction.
enum Approval {
    /// With a proof for a key switch, whose key commitment binds this beside the keys.
    KeySwitch(KeyCommitmentExtra),
    /// With a signature for a payment, whose JoinSplits have this many inputs, the zero-value
    /// ones included.
    Payment(u16),
}

impl Review {
    /// Whether it moves the wallet's old notes to its new address.
    pub fn is_key_switch(&self) -> bool {
        matches!(self.approval, Approval::KeySwitch(_))
    }
}

/// An output of a transaction.
pub struct ReviewedOutput {
    /// The unified address that it pays, or `None` for change to the wallet's new address.
    pub address: Option<String>,
    /// Its value in zatoshis.
    pub value: u64,
    /// Whether `address` is a new address of the wallet itself.
    pub mine: bool,
    /// The text of its memo, or `None` for the empty memo.
    pub memo: Option<String>,
}

/// Builds the transaction that `request` asks for with `keys`, for the device to show. Refuses
/// one that spends a note that isn't at the wallet's old addresses for a key switch, or its new
/// ones for a payment, and one that isn't what the wallet expects.
pub fn check(keys: &Keys, request: &[u8]) -> Result<Review, String> {
    let request = Request::decode(request)?;
    let key_switch = request.orchard.is_some();
    let from = if key_switch { &keys.old } else { &keys.new };
    let (mut inputs, mut outputs, mut joinsplits) = (Vec::new(), Vec::new(), Vec::new());
    for notes in &request.joinsplits {
        let to = notes.outputs.iter().map(|output| recipient(keys, output));
        let to = to.collect::<Result<Vec<_>, _>>()?;
        joinsplits.push(JoinSplit::build(from, &keys.new, notes, &to)?);
        inputs.extend(values(&notes.inputs));
        for (output, to) in notes.outputs.iter().zip(&to) {
            let address = match &output.to {
                To::Padding(_) => continue,
                To::Change if output.value == 0 => continue,
                To::Change => None,
                To::Address(text) => Some(text.clone()),
            };
            outputs.push(ReviewedOutput {
                mine: address.is_some() && keys.new.scope_for_address(to).is_some(),
                address,
                value: output.value,
                memo: shown_memo(&output.memo)?,
            });
        }
    }
    let (mut orchard_inputs, mut orchard) = (Vec::new(), Vec::new());
    for notes in request.orchard.iter().flatten() {
        orchard.push(OrchardSpend::build(&keys.old, notes)?);
        orchard_inputs.extend(values(notes));
    }
    let (approval, commitment) = if key_switch {
        let first = Nullifier::from_bytes(&joinsplits[0].nullifiers[0]);
        let first = Option::from(first).ok_or("invalid nullifier")?;
        let extra = KeyCommitmentExtra::for_key_switch(&first);
        let commitment = KeyCommitment::derive(&keys.old, &extra, &keys.secret.trapdoor(&extra));
        (Approval::KeySwitch(extra), Some(commitment.to_bytes()))
    } else {
        let count: usize = (joinsplits.iter())
            .map(|joinsplit| joinsplit.nullifiers.len())
            .sum();
        let count = u16::try_from(count).expect("at most 255 JoinSplits of 5 inputs");
        (Approval::Payment(count), None)
    };
    let (expiry_height, fee) = (request.expiry_height, request.fee);
    let transaction = Transaction::new(expiry_height, fee, commitment, orchard, joinsplits)?;
    let sighash = transaction.sighash();
    if request.sighash.is_some_and(|expected| expected != sighash) {
        return Err("the wallet and this device built different transactions".into());
    }
    Ok(Review {
        inputs,
        orchard_inputs,
        outputs,
        fee,
        sighash,
        approval,
    })
}

/// What answering a request made.
pub struct Answer {
    /// The response payload, or why the device refused the request.
    pub response: Result<Vec<u8>, String>,
    /// The record to store in place of the stored one, when that failed and was rebuilt.
    pub rebuilt: Option<Rebuilt>,
}

/// Checks `request` again with the keys from `secrets` and the record in `stored`, and
/// approves its transaction: with the authorization proof from `prove` for a key switch, or a
/// signature for a payment. Refuses any transaction but the one with the SigHash `reviewed`,
/// which the user saw. The Bonsai key is restored from the record, or rebuilt when the record
/// fails, for this answer only.
///
/// `prove` makes orchard's key switch authorization proof for `sk`, `extra` and `r`, signing
/// the SigHash, as `KeySwitchAuthKey::prove` does.
pub fn answer(
    secrets: &Secrets,
    stored: &[u8],
    request: &[u8],
    reviewed: &[u8; 32],
    prove: impl FnOnce(
        &SpendingKey,
        &KeyCommitmentExtra,
        &KeyCommitmentTrapdoor,
        &[u8; 32],
    ) -> Result<Vec<u8>, String>,
) -> Answer {
    let (key, rebuilt) = signing_key(secrets, stored);
    let (public_key, secret) = (key.public_key(), secrets.device().trapdoor_secret.clone());
    let mut pairing = [0; PAIRING_BYTES];
    pairing[..PUBLIC_KEY_BYTES].copy_from_slice(&public_key);
    pairing[PUBLIC_KEY_BYTES..].copy_from_slice(&secret.to_bytes());
    let old = FullViewingKey::from(secrets.spending_key());
    let checked = Keys::new(&old.to_bytes(), &pairing, secrets.network())
        .ok_or_else(|| "the wallet has no viewing key for its Bonsai key".into())
        .and_then(|keys| check(&keys, request));
    let response = checked.and_then(|review| {
        if review.sighash != *reviewed {
            return Err("the transaction isn't the one that was reviewed".into());
        }
        Ok(match review.approval {
            Approval::KeySwitch(extra) => Response::KeySwitch {
                pairing,
                sighash: review.sighash,
                auth_proof: prove(
                    secrets.spending_key(),
                    &extra,
                    &secret.trapdoor(&extra),
                    &review.sighash,
                )?,
            },
            // It may spend the notes of every input, since `check` built every JoinSplit.
            Approval::Payment(inputs) => Response::Payment {
                public_key,
                signature: sign(&key, &payment_message(&review.sighash, &(0..inputs)))?,
            },
        })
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

/// The address that `output` pays. Refuses change and padding that would need to be shown.
fn recipient(keys: &Keys, output: &Output) -> Result<Address, String> {
    if !matches!(output.to, To::Address(_)) && *output.memo != EMPTY_MEMO {
        return Err("only an output that pays an address can carry a memo".into());
    }
    match &output.to {
        To::Change => Ok(keys.new.address_at(0u32, Scope::Internal)),
        To::Address(text) => entered(text, keys.network),
        To::Padding(_) if output.value != 0 => Err("padding can't have a value".into()),
        To::Padding(address) => Ok(*address),
    }
}

/// The receiver that a payment to `text` goes to. The screen shows `text` as it is, so that the
/// user can compare it with the address that they entered. Refuses one that expires, or that
/// isn't a unified address on `on` with an Orchard receiver.
fn entered(text: &str, on: NetworkType) -> Result<Address, String> {
    let (network, _, address) =
        unified::Address::decode(text).map_err(|_| "an output pays an invalid unified address")?;
    if network != on {
        return Err("an output pays an address on another network".into());
    }
    // ZIP 316: such an item changes when the address may be paid, and this can't check it.
    if (address.metadata_items().iter()).any(|item| item.typecode().is_must_understand()) {
        return Err("addresses that expire aren't supported".into());
    }
    let receiver = address
        .items_as_parsed()
        .iter()
        .find_map(|item| match item {
            unified::Uitem::Data(unified::Receiver::Orchard(raw)) => {
                Option::from(Address::from_raw_address_bytes(raw))
            }
            _ => None,
        });
    receiver.ok_or_else(|| "an output pays an address without an Ironwood receiver".into())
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

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::{
        wire::{tests::encode, Memo, Notes, OrchardNotes},
        Record,
    };
    use alloc::vec;
    use orchard::{
        bundle::{
            commitments::hash_ironwood_opaque_payload,
            opaque_payloads::{OpaquePayload, OPAQUE_PAYLOAD_LEN},
        },
        hardware_wallet::KEY_SWITCH_INPUTS,
        note::{RandomSeed, Rho},
        value::NoteValue,
        NoteVersion,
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

    /// A note of `value` to `fvk`'s first address, with `rho` and `rseed` from `salt`.
    fn note(fvk: &FullViewingKey, value: u64, salt: u8, version: NoteVersion) -> Note {
        let rho = Rho::from_bytes(&[salt; 32]).unwrap();
        let rseed = RandomSeed::from_bytes([salt + 100; 32], &rho).unwrap();
        let address = fvk.address_at(0u32, Scope::External);
        Note::from_parts(address, NoteValue::from_raw(value), rho, rseed, version).unwrap()
    }

    /// `size` Ironwood notes of `fvk`, two with value and zero-value ones.
    fn spent(fvk: &FullViewingKey, size: usize) -> Vec<Note> {
        let values = [70_000, 40_000].into_iter().chain(std::iter::repeat(0));
        (1..)
            .zip(values.take(size))
            .map(|(salt, value)| note(fvk, value, salt, NoteVersion::V3))
            .collect()
    }

    /// Wallet 7's old Orchard notes for one proof: two with value, and zero-value ones.
    fn orchard_notes() -> OrchardNotes {
        let mut salts = 21..;
        [60_000, 30_000, 0, 0, 0, 0, 0, 0, 0, 0]
            .map(|value| note(&fvk(7), value, salts.next().unwrap(), NoteVersion::V2))
    }

    /// Wallet 9's first address.
    fn theirs() -> Address {
        fvk(9).address_at(0u32, Scope::External)
    }

    /// The unified address on `network` that pays `recipient`, with a transparent receiver too
    /// if it's `mixed`.
    fn unified(network: NetworkType, recipient: &Address, mixed: bool) -> String {
        let shielded = unified::Receiver::Orchard(recipient.to_raw_address_bytes());
        let transparent = mixed.then_some(unified::Receiver::P2pkh([5; 20]));
        let receivers = [shielded].into_iter().chain(transparent);
        let receivers = receivers.map(unified::Uitem::Data).collect();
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

    /// The Mainnet address that the user entered for wallet 9.
    fn entered() -> To {
        To::Address(unified(NetworkType::Main, &theirs(), true))
    }

    /// The memo of `bytes`, padded with zeros.
    fn memo(bytes: &[u8]) -> Memo {
        let mut memo = Memo::new([0; 512]);
        memo[..bytes.len()].copy_from_slice(bytes);
        memo
    }

    /// These `inputs`, and outputs of these recipients, values and memos, with `rseed` from 3 on
    /// and the hash of a payload from 11 on.
    fn notes(inputs: Vec<Note>, outputs: Vec<(To, u64, &[u8])>) -> Notes {
        let outputs = (0u8..).zip(outputs).map(|(i, (to, value, text))| {
            let payload = OpaquePayload::from_bytes(vec![11 + i; OPAQUE_PAYLOAD_LEN]).unwrap();
            Output {
                value,
                rseed: [3 + i; 32],
                payload: hash_ironwood_opaque_payload(&payload),
                memo: memo(text),
                to,
            }
        });
        Notes {
            inputs,
            outputs: outputs.collect(),
        }
    }

    /// The request for these JoinSplits with a fee of 0.0001 ZEC.
    fn request(joinsplits: Vec<Notes>, orchard: Option<Vec<OrchardNotes>>) -> Request {
        Request {
            expiry_height: 1_000,
            fee: 10_000,
            sighash: None,
            joinsplits,
            orchard,
        }
    }

    /// A payment of two notes to wallet 9, which gets 0.0005 ZEC. The rest is change.
    fn payment() -> Request {
        let outputs = vec![
            (entered(), 50_000, &b"\xf6"[..]),
            (To::Change, 50_000, b"\xf6"),
        ];
        request(vec![notes(spent(&new_fvk(), 2), outputs)], None)
    }

    /// A key switch that pays wallet 9 0.0006 ZEC. The rest is change.
    fn paying_key_switch() -> Request {
        let outputs = vec![
            (entered(), 60_000, &b"Lunch"[..]),
            (To::Change, 40_000, b"\xf6"),
        ];
        let notes = notes(spent(&fvk(7), KEY_SWITCH_INPUTS), outputs);
        request(vec![notes], Some(vec![]))
    }

    /// Reviews `request` for wallet 7.
    fn reviewed(request: &Request) -> Result<Review, String> {
        check(&unlocked(), &encode(request))
    }

    /// Why the device doesn't show `request`.
    fn refusal(request: &Request) -> Option<String> {
        reviewed(request).err()
    }

    /// Wallet 7's answer to `request` once the user approved what it shows.
    fn approved(
        request: &Request,
        prove: impl FnOnce(
            &SpendingKey,
            &KeyCommitmentExtra,
            &KeyCommitmentTrapdoor,
            &[u8; 32],
        ) -> Result<Vec<u8>, String>,
    ) -> Result<Vec<u8>, String> {
        let sighash = reviewed(request)?.sighash;
        let (secrets, _, stored) = device();
        let answer = answer(secrets, stored, &encode(request), &sighash, prove);
        assert!(answer.rebuilt.is_none());
        answer.response
    }

    /// A prover for answers that make no proof.
    fn no_prover(
        _: &SpendingKey,
        _: &KeyCommitmentExtra,
        _: &KeyCommitmentTrapdoor,
        _: &[u8; 32],
    ) -> Result<Vec<u8>, String> {
        unreachable!("it was refused, or is no key switch")
    }

    /// BLAKE2b-256 of `bytes`, as hex.
    fn digest(bytes: &[u8]) -> String {
        let digest = blake2b_simd::Params::new().hash_length(32).hash(bytes);
        hex::encode(digest.as_bytes())
    }

    /// The wallet library's own tests have the same samples. The wallet encodes these requests
    /// to the same bytes and builds transactions with the same SigHash, and it reads the same
    /// shared keys. The device shows what each transaction spends, sends and keeps.
    #[test]
    fn requests_match_the_wallet() {
        let (secrets, record, _) = device();
        assert_eq!(
            digest(&record.pairing(secrets)),
            "4c7d9629b48fc2ad7a3b032af67972aa40aafd74b94ee41aeb4ed8a0049d6d5f"
        );
        let mine = new_fvk().address_at(0u32, Scope::External);
        let only_shielded = |to| unified(NetworkType::Main, to, false);
        let (theirs_only, mine) = (only_shielded(&theirs()), only_shielded(&mine));
        let both = unified(NetworkType::Main, &theirs(), true);
        let longest = [b'~'; 512];
        let outputs = vec![
            (entered(), 50_000, &b"Invoice 42\nThanks, Bob!"[..]),
            (To::Address(theirs_only.clone()), 10_000, b"\xf6"),
            (To::Address(mine.clone()), 20_000, &longest),
            (To::Change, 20_000, b"\xf6"),
            (To::Padding(theirs()), 0, b"\xf6"),
        ];
        let mut payment = request(vec![notes(spent(&new_fvk(), 5), outputs)], None);
        payment.sighash = Some(reviewed(&payment).unwrap().sighash);
        let keeps = vec![
            (To::Change, 190_000, &b"\xf6"[..]),
            (To::Padding(theirs()), 0, b"\xf6"),
        ];
        let keeps = notes(spent(&fvk(7), KEY_SWITCH_INPUTS), keeps);
        let key_switch = request(vec![keeps], Some(vec![orchard_notes()]));

        let longest = core::str::from_utf8(&longest).unwrap();
        for (request, encoded, sighash, orchard, outputs) in [
            (
                payment,
                "b38f6a827f50fe9de3a15e15f061a877a16e8cda2f1895ef478e22bbe85c09ce",
                "42a63d1971cc599169b5964a2913e282d80f0b9a5738d389645be540a3b86cbe",
                &[][..],
                &[
                    (Some(&both), 50_000, false, Some("Invoice 42\nThanks, Bob!")),
                    (Some(&theirs_only), 10_000, false, None),
                    (Some(&mine), 20_000, true, Some(longest)),
                    (None, 20_000, false, None),
                ][..],
            ),
            (
                paying_key_switch(),
                "4550389a78ab111c04d5aee7998df1b8b25520be7b67a88364b7dd91642cb90e",
                "df1324f02c5c2e16aa7a3ccfdd9a218afdb32d0a355b3d02fdbcd1f8a52dfb9c",
                &[],
                &[
                    (Some(&both), 60_000, false, Some("Lunch")),
                    (None, 40_000, false, None),
                ],
            ),
            (
                key_switch,
                "8482ccc99cab080add40e080c90a80af5b461aa5f04a9ebb9dc179c6f69c862c",
                "1fb2f55bb2fe118ea3d990cd5f2f78f1d117786236db214f52469a9dfc6e3361",
                &[60_000, 30_000],
                &[(None, 190_000, false, None)],
            ),
        ] {
            let review = reviewed(&request).unwrap();
            let built = [digest(&encode(&request)), hex::encode(review.sighash)];
            assert_eq!(built, [encoded, sighash]);
            assert_eq!(review.is_key_switch(), request.orchard.is_some());
            assert_eq!(review.inputs, [70_000, 40_000]);
            assert_eq!(review.orchard_inputs, orchard);
            assert_eq!(review.fee, 10_000);
            let shown = review.outputs.iter().map(|output| {
                let (address, memo) = (output.address.as_ref(), output.memo.as_deref());
                (address, output.value, output.mine, memo)
            });
            assert_eq!(shown.collect::<Vec<_>>(), outputs);
        }
    }

    /// The device signs the SigHash it computed and the range of every JoinSplit's inputs, the
    /// zero-value ones included, with its stored key.
    #[test]
    fn a_payment_is_signed() {
        let mut two = payment();
        let mut second = notes(spent(&new_fvk(), 5), vec![]);
        for (salt, input) in (31..).zip(&mut second.inputs) {
            *input = note(&new_fvk(), input.value().inner(), salt, NoteVersion::V3);
        }
        let outputs = [100_000, 0, 0, 0, 0].map(|value| (To::Change, value, &b"\xf6"[..]));
        second.outputs = notes(vec![], outputs.to_vec()).outputs;
        two.joinsplits.push(second);
        two.fee = 20_000;

        let message = [&reviewed(&two).unwrap().sighash[..], &[0, 0, 7, 0]].concat();
        let response = approved(&two, no_prover).unwrap();
        let public_key = device().1.public_key();
        let signature = response
            .strip_prefix(&[&b"HWKS\x0f\x04"[..], public_key, &8_954u32.to_le_bytes()].concat()[..])
            .unwrap();
        assert!(bonsai::verify(
            public_key,
            &message,
            BONSAI_V2.context,
            signature
        ));
    }

    /// A key switch is proved over its SigHash with this device's `sk` and the `extra` and `r` of
    /// its first nullifier. The answer has what the wallet needs to build it too.
    #[test]
    fn a_key_switch_is_proved() {
        let (secrets, record, _) = device();
        let request = paying_key_switch();
        let sighash = reviewed(&request).unwrap().sighash;
        let mut proved = None;
        let response = approved(&request, |sk, extra, r, sighash| {
            proved = Some((*sk.to_bytes(), *extra, r.to_bytes(), *sighash));
            Ok(vec![0xaa; 3])
        });
        let first = request.joinsplits[0].inputs[0].nullifier(&fvk(7));
        let extra = KeyCommitmentExtra::for_key_switch(&first);
        let r = secrets.device().trapdoor_secret.trapdoor(&extra).to_bytes();
        let sk = *secrets.spending_key().to_bytes();
        assert_eq!(proved, Some((sk, extra, r, sighash)));
        let expected = [
            b"HWKS\x0f\x02",
            &record.pairing(secrets)[..],
            &sighash,
            b"\x03\0\0\0\xaa\xaa\xaa",
        ];
        assert_eq!(response.unwrap(), expected.concat());
    }

    /// The device approves nothing but the transaction that it showed, such as when the keys it
    /// keeps from unlock went wrong, and nothing that the wallet built differently.
    #[test]
    fn approves_only_what_was_reviewed_and_expected() {
        let (secrets, record, stored) = device();
        let mut pairing = record.pairing(secrets);
        pairing[PAIRING_BYTES - 1] ^= 1;
        let other = Keys::new(&fvk(7).to_bytes(), &pairing, NetworkType::Main).unwrap();
        let mut key_switch = paying_key_switch();
        let shown = check(&other, &encode(&key_switch)).unwrap().sighash;
        let answered = answer(secrets, stored, &encode(&key_switch), &shown, no_prover);
        let why = "the transaction isn't the one that was reviewed";
        assert_eq!(answered.response.err().as_deref(), Some(why));

        let expected = reviewed(&key_switch).unwrap().sighash;
        key_switch.sighash = Some(expected);
        assert_eq!(refusal(&key_switch), None);
        key_switch.sighash = Some(shown);
        let why = "the wallet and this device built different transactions";
        assert_eq!(refusal(&key_switch).as_deref(), Some(why));
    }

    /// The device signs no memo that it can't show, and none on change or padding.
    #[test]
    fn refuses_memos_it_does_not_show() {
        let with_memo = |mut request: Request, output: usize, bytes: &[u8]| {
            request.joinsplits[0].outputs[output].memo = memo(bytes);
            refusal(&request)
        };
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
            let why = "an output has a memo that the screen can't show";
            for request in [payment(), paying_key_switch()] {
                assert_eq!(with_memo(request, 0, bytes).as_deref(), Some(why));
            }
        }
        let mut padded = payment();
        padded.joinsplits[0].outputs[0] = Output {
            value: 0,
            to: To::Padding(theirs()),
            ..padded.joinsplits[0].outputs[0].clone()
        };
        padded.joinsplits[0].outputs[1].value = 100_000;
        assert_eq!(refusal(&padded), None);
        for (request, output) in [(payment(), 1), (paying_key_switch(), 1), (padded, 0)] {
            let why = "only an output that pays an address can carry a memo";
            assert_eq!(with_memo(request, output, b"hi").as_deref(), Some(why));
        }
    }

    /// The device pays only a Mainnet unified address that it can read, with an Orchard receiver.
    #[test]
    fn refuses_addresses_it_cannot_check() {
        let to = unified(NetworkType::Main, &theirs(), true);
        let transparent = unified::Uitem::Data(unified::Receiver::P2pkh([5; 20]));
        let sapling = unified::Uitem::Data(unified::Receiver::Sapling([7; 43]));
        let no_ironwood =
            unified::Address::try_from_items(unified::Revision::R0, vec![sapling, transparent]);
        let invalid = "an output pays an invalid unified address";
        for (text, why) in [
            (to[..to.len() - 1].into(), invalid),
            (format!("{to} "), invalid),
            (String::new(), invalid),
            (
                unified(NetworkType::Test, &theirs(), true),
                "an output pays an address on another network",
            ),
            (
                expiring(&theirs()),
                "addresses that expire aren't supported",
            ),
            (
                no_ironwood.unwrap().encode(&NetworkType::Main),
                "an output pays an address without an Ironwood receiver",
            ),
        ] {
            for mut request in [payment(), paying_key_switch()] {
                request.joinsplits[0].outputs[0].to = To::Address(text.clone());
                assert_eq!(refusal(&request).as_deref(), Some(why));
            }
        }
    }

    /// The device refuses a transaction it can't account for, so it approves nothing for it.
    #[test]
    fn refuses_transactions_it_cannot_account_for() {
        let changed = |mut request: Request, change: &dyn Fn(&mut Request)| {
            change(&mut request);
            request
        };
        let (v2, v3) = (NoteVersion::V2, NoteVersion::V3);
        let not_ours = "an input note is not for this viewing key";
        let twice = "the transaction spends a note twice";
        let adds = "the transaction adds value to the pools";
        for (request, why) in [
            (
                changed(payment(), &|r| {
                    r.joinsplits[0].inputs[1] = note(&fvk(9), 40_000, 2, v3)
                }),
                not_ours,
            ),
            (
                // From before the key switch.
                changed(payment(), &|r| {
                    r.joinsplits[0].inputs[1] = note(&fvk(7), 40_000, 2, v3)
                }),
                not_ours,
            ),
            (
                // From after it.
                changed(paying_key_switch(), &|r| {
                    r.joinsplits[0].inputs[1] = note(&new_fvk(), 40_000, 2, v3)
                }),
                not_ours,
            ),
            (
                changed(paying_key_switch(), &|r| {
                    let mut notes = orchard_notes();
                    notes[1] = note(&fvk(9), 30_000, 22, v2);
                    r.orchard = Some(vec![notes]);
                }),
                not_ours,
            ),
            (
                changed(payment(), &|r| r.joinsplits.push(r.joinsplits[0].clone())),
                twice,
            ),
            (
                changed(paying_key_switch(), &|r| {
                    r.orchard = Some(vec![orchard_notes(), orchard_notes()])
                }),
                twice,
            ),
            (
                changed(payment(), &|r| r.joinsplits[0].outputs[1].value = 70_000),
                adds,
            ),
            (
                changed(paying_key_switch(), &|r| {
                    r.orchard = Some(vec![orchard_notes()]);
                    r.joinsplits[0].outputs[1].value = 190_000;
                }),
                adds,
            ),
            (
                changed(payment(), &|r| r.fee = 5_000),
                "the fee isn't what the pools release",
            ),
            (
                changed(payment(), &|r| {
                    r.joinsplits[0].outputs[0].to = To::Padding(theirs())
                }),
                "padding can't have a value",
            ),
            (
                changed(payment(), &|r| r.orchard = Some(vec![])),
                "a key switch has no 2x2 JoinSplit",
            ),
            (
                changed(paying_key_switch(), &|r| r.orchard = None),
                "a payment has no 10x2 JoinSplit",
            ),
            (
                changed(payment(), &|r| {
                    r.joinsplits[0].inputs.push(note(&new_fvk(), 0, 3, v3))
                }),
                "a payment has no 3x2 JoinSplit",
            ),
        ] {
            assert_eq!(refusal(&request).as_deref(), Some(why));
        }
        let trailing = [encode(&payment()), vec![0]].concat();
        let why = "payload has trailing bytes";
        assert_eq!(check(&unlocked(), &trailing).err().as_deref(), Some(why));
    }
}
