//! What the device checks before it answers a request, and its answer. It trusts nothing
//! the wallet computed: it parses the transaction, rebuilds each JoinSplit from its full
//! notes and refuses one that differs, so the nullifiers, values, commitments and
//! ciphertexts it signs are the ones it shows, and it computes the txid and SigHash itself.

use alloc::{format, string::String, vec, vec::Vec};

use orchard::{
    hardware_wallet::{JoinSplitWitness, TreePath, BONSAI_V2},
    keys::{FullViewingKey, Scope},
    Address, Note,
};
use zcash_address::unified::{self, Encoding};
use zcash_protocol::consensus::NetworkType;

use crate::{
    signing_key,
    tx::{JoinSplit, Transaction},
    wire::{Notes, Request, Response},
    Rebuilt, Secrets,
};

/// What the device checks a request against: the account's viewing key, as the UFVK it
/// keeps from unlock holds it.
pub struct Keys {
    fvk: FullViewingKey,
}

impl Keys {
    /// From the 96 bytes of the account's Orchard viewing key.
    pub fn new(fvk: &[u8; 96]) -> Option<Self> {
        Some(Self {
            fvk: FullViewingKey::from_bytes(fvk)?,
        })
    }
}

/// A request the device checked.
pub enum Checked {
    /// Pairing: share the viewing key, `r` and the Bonsai public key.
    Export,
    /// A payment to sign.
    Payment(Review),
}

/// A payment as the device shows it before it signs.
pub struct Review {
    /// The value of each note it spends, all the wallet's, but the zero-value ones.
    pub inputs: Vec<u64>,
    /// Each output with value.
    pub outputs: Vec<ReviewedOutput>,
    /// What the JoinSplits release that no output takes.
    pub fee: u64,
    sighash: [u8; 32],
}

/// An output of a payment.
pub struct ReviewedOutput {
    /// Its recipient, as a Mainnet unified address.
    pub address: String,
    /// Its value in zatoshis.
    pub value: u64,
    /// Whether it pays an internal address of the wallet.
    pub change: bool,
    /// Whether it pays an external address of the wallet.
    pub mine: bool,
}

/// Checks `request` against `keys`, and reviews a payment.
pub fn check(keys: &Keys, request: &[u8]) -> Result<Checked, String> {
    match Request::decode(request)? {
        Request::Export => Ok(Checked::Export),
        Request::Payment { transaction, notes } => {
            payment(keys, &transaction, &notes).map(Checked::Payment)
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
/// answers it: the keys for pairing, or a signature over the payment's SigHash. The W375
/// key is restored from the record, or rebuilt when the record fails, for this answer only.
pub fn answer(secrets: &Secrets, stored: &[u8], request: &[u8]) -> Answer {
    let (key, rebuilt) = signing_key(secrets, stored);
    let public_key = key.public_key();
    let keys = Keys {
        fvk: FullViewingKey::from(secrets.spending_key()),
    };
    let response = check(&keys, request).and_then(|checked| match checked {
        Checked::Export => Ok(Response::Export {
            fvk: keys.fvk.to_bytes(),
            trapdoor: secrets.device().trapdoor.to_bytes(),
            public_key: public_key.to_vec(),
        }),
        Checked::Payment(review) => Ok(Response::Payment {
            public_key: public_key.to_vec(),
            signature: key
                .sign(&review.sighash, BONSAI_V2.context)
                .map_err(|error| format!("Bonsai signing: {error}"))?
                .to_vec(),
        }),
    });
    Answer {
        response: response.map(|response| response.encode()),
        rebuilt,
    }
}

/// Parses the payment, checks each JoinSplit against its notes and computes the SigHash.
/// Refuses an input that isn't the wallet's, a JoinSplit that isn't the one its notes make,
/// a note spent twice, JoinSplits that add value to the pool and a fee they don't release.
fn payment(keys: &Keys, transaction: &[u8], notes: &[Notes]) -> Result<Review, String> {
    let transaction = Transaction::parse(transaction)?;
    if notes.len() != transaction.joinsplits.len() {
        return Err("the notes are not for the transaction's JoinSplits".into());
    }
    let (mut nullifiers, mut inputs, mut outputs) = (Vec::new(), Vec::new(), Vec::new());
    for (joinsplit, notes) in transaction.joinsplits.iter().zip(notes) {
        let witness = JoinSplitWitness::new(
            keys.fvk.clone(),
            transaction.anchor,
            spent(&notes.inputs),
            notes.outputs.clone(),
        )?;
        let public = witness.public()?;
        let made = witness.output_notes();
        if JoinSplit::new(&public, &made) != *joinsplit {
            return Err("a JoinSplit isn't the one its notes make".into());
        }
        for nullifier in public.nullifiers {
            if nullifiers.contains(&nullifier) {
                return Err("the transaction spends a note twice".into());
            }
            nullifiers.push(nullifier);
        }
        // Zero-value notes only fill the slots that a JoinSplit's size leaves over.
        let values = notes.inputs.iter().map(|note| note.value().inner());
        inputs.extend(values.filter(|value| *value != 0));
        for note in made.iter().filter(|note| note.value().inner() != 0) {
            let scope = keys.fvk.scope_for_address(&note.recipient());
            outputs.push(ReviewedOutput {
                address: address(&note.recipient()),
                value: note.value().inner(),
                change: scope == Some(Scope::Internal),
                mine: scope == Some(Scope::External),
            });
        }
    }
    let released: i128 = transaction
        .joinsplits
        .iter()
        .map(|joinsplit| i128::from(joinsplit.value_balance))
        .sum();
    let released = u64::try_from(released).map_err(|_| "the JoinSplits add value to the pool")?;
    if released != transaction.fee {
        return Err("the fee isn't what the JoinSplits release".into());
    }
    Ok(Review {
        inputs,
        outputs,
        fee: transaction.fee,
        sighash: transaction.sighash(),
    })
}

/// `notes` as a JoinSplit's inputs, without their tree paths, which only its proof checks.
fn spent(notes: &[Note]) -> Vec<(Note, TreePath)> {
    notes
        .iter()
        .map(|note| (*note, TreePath::dummy()))
        .collect()
}

/// A recipient as a Mainnet unified address with its one shielded receiver.
fn address(address: &Address) -> String {
    unified::Address::try_from_items(
        unified::Revision::R0,
        vec![unified::Uitem::Data(unified::Receiver::Orchard(
            address.to_raw_address_bytes(),
        ))],
    )
    .expect("one shielded receiver")
    .encode(&NetworkType::Main)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{wire::tests::encode, Record};
    use orchard::{
        note::{RandomSeed, Rho},
        value::NoteValue,
        NoteVersion,
    };

    /// The viewing key of account 0 of the seed `[byte; 32]`.
    fn fvk(byte: u8) -> FullViewingKey {
        FullViewingKey::from(Secrets::from_seed(&[byte; 32]).unwrap().spending_key())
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

    /// The notes of a JoinSplit from wallet 7 that takes `size` notes, for a fee of 0.0001
    /// ZEC. Of one it keeps the rest as change, of two it also pays wallet 9, and of five it
    /// has zero-value notes in the slots it doesn't use.
    fn draft(size: usize) -> Notes {
        let ours = fvk(7);
        let theirs = fvk(9).address_at(0u32, Scope::External);
        let mine = ours.address_at(0u32, Scope::External);
        let change = ours.address_at(0u32, Scope::Internal);
        let (inputs, outputs) = match size {
            1 => (vec![70_000], vec![(change, 60_000)]),
            2 => (
                vec![70_000, 40_000],
                vec![(theirs, 50_000), (change, 50_000)],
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
                .map(|(salt, value)| note(&ours, value, salt))
                .collect(),
            outputs: (3..)
                .zip(outputs)
                .map(|(salt, (address, value))| (address, value, [salt; 32]))
                .collect(),
        }
    }

    /// The unsigned payment wallet 7 builds from these JoinSplits' notes, as the demo's
    /// wallet does: under anchor `[1; 32]`, expiring after height 1,000, with the fee they
    /// release.
    fn unsigned(drafts: &[Notes]) -> Transaction {
        let joinsplits: Vec<_> = drafts
            .iter()
            .map(|notes| {
                let witness = JoinSplitWitness::new(
                    fvk(7),
                    [1; 32],
                    spent(&notes.inputs),
                    notes.outputs.clone(),
                )
                .unwrap();
                JoinSplit::new(&witness.public().unwrap(), &witness.output_notes())
            })
            .collect();
        let released: i64 = joinsplits
            .iter()
            .map(|joinsplit| joinsplit.value_balance)
            .sum();
        Transaction {
            expiry_height: 1_000,
            fee: released.max(0) as u64,
            joinsplits,
            anchor: [1; 32],
        }
    }

    /// A payment request for `transaction` with these notes.
    fn payment_request(transaction: Vec<u8>, notes: Vec<Notes>) -> Vec<u8> {
        encode(&Request::Payment { transaction, notes })
    }

    /// The keys the device keeps from unlock for wallet 7.
    fn unlocked() -> Keys {
        Keys::new(&fvk(7).to_bytes()).unwrap()
    }

    /// BLAKE2b-256 of `bytes`, as hex.
    fn digest(bytes: &[u8]) -> String {
        let digest = blake2b_simd::Params::new().hash_length(32).hash(bytes);
        hex::encode(digest.as_bytes())
    }

    /// Splits a response into its type and its length-prefixed fields.
    fn fields(response: &[u8]) -> (u8, Vec<&[u8]>) {
        assert_eq!(&response[..5], b"HWKS\x04");
        let (mut rest, mut fields) = (&response[6..], Vec::new());
        while !rest.is_empty() {
            let len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
            fields.push(&rest[4..4 + len]);
            rest = &rest[4 + len..];
        }
        (response[5], fields)
    }

    /// The device reads each size of JoinSplit as the Vizor key switch demo's wallet encodes
    /// it, computes the demo's SigHash, and shows what it spends, sends and keeps and the fee,
    /// without the zero-value notes.
    #[test]
    fn a_payment_of_each_size_is_shown() {
        for (size, inputs, outputs, encoded, sighash) in [
            (
                1,
                &[70_000][..],
                &[(60_000, true, false)][..],
                "714f26c42843fc3a3d96880cb1c213753dc680dafafa0e5ae3c991174063b896",
                "b56b3ab150e5ba2ec80d4b936c9c63a3cf590d58685e17be9b5c0c315cf8ca01",
            ),
            (
                2,
                &[70_000, 40_000],
                &[(50_000, false, false), (50_000, true, false)],
                "6b49931b84133b7e8ebc6dbed9e7100264ef6b8565845cfd4ec5dec263d5550e",
                "d1a5c516c2eed46f8a82ca73dda8d7e2cadfb6094fc9168a834f1e19622fe4df",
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
                "2ac9484c4cd6b5a92d329ad7f593951796c58f1d8b8c8a12f39b4fd1ce62a13f",
                "3b153db86f7ce4d3eff2229633039e34fe07748f48e1bbfff353c1267691bdb2",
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

    /// The device signs the SigHash it computed with its stored key.
    #[test]
    fn a_payment_is_signed() {
        let transaction = unsigned(&[draft(2)]);
        let sighash = transaction.sighash();
        let request = payment_request(transaction.encode(), vec![draft(2)]);
        let secrets = Secrets::from_seed(&[7; 32]).unwrap();
        let (record, stored) = Record::create(&secrets);
        let answer = answer(&secrets, &stored, &request);
        assert!(answer.rebuilt.is_none());
        let response = answer.response.unwrap();
        let (kind, fields) = fields(&response);
        assert_eq!(kind, 6);
        assert_eq!(fields[0], record.public_key());
        assert_eq!(fields[1].len(), 9_134);
        assert!(bonsai::v2::verify(
            record.public_key(),
            &sighash,
            BONSAI_V2.context,
            fields[1].try_into().unwrap()
        ));
    }

    /// Pairing hands over the viewing key, `r` and the public key whose digest is `k`.
    #[test]
    fn pairing_shares_the_keys_for_the_commitment() {
        let secrets = Secrets::from_seed(&[7; 32]).unwrap();
        let (record, stored) = Record::create(&secrets);
        let request = encode(&Request::Export);
        let pairing = record.pairing(&secrets);
        assert!(matches!(check(&unlocked(), &request), Ok(Checked::Export)));

        let response = answer(&secrets, &stored, &request).response.unwrap();
        assert_eq!(response[5], 2);
        assert_eq!(response[6..102], fvk(7).to_bytes());
        assert_eq!(response[102..134], pairing[32..]);
        let rest = [&response[..6], &response[134..]].concat();
        let (_, public_key) = fields(&rest);
        assert_eq!(public_key[0], record.public_key());
    }

    /// The device refuses a payment it can't account for, so it signs nothing for it.
    #[test]
    fn refuses_payments_it_cannot_account_for() {
        let honest = unsigned(&[draft(2)]).encode();
        let mut theirs = draft(2);
        theirs.inputs[1] = note(&fvk(9), 40_000, 2);
        let mut other_value = draft(2);
        other_value.outputs[0].1 = 40_000;
        let mut adds_value = draft(2);
        adds_value.outputs[0].1 = 70_000;
        let mut other_fee = unsigned(&[draft(2)]);
        other_fee.fee = 5_000;
        let mut odd_transaction = unsigned(&[draft(2)]);
        odd_transaction.joinsplits[0].nullifiers.push([2; 32]);
        let mut odd_notes = draft(2);
        odd_notes.inputs.push(note(&fvk(7), 0, 3));
        let mut trailing = honest.clone();
        trailing.push(0);
        // The flags byte ends the effecting data, before the authorizing data's 36 bytes.
        let mut software = honest.clone();
        let flags = software.len() - 37;
        software[flags] = 0;

        for (transaction, notes, why) in [
            (
                honest.clone(),
                vec![theirs],
                "an input note is not for this viewing key",
            ),
            (
                honest.clone(),
                vec![other_value],
                "a JoinSplit isn't the one its notes make",
            ),
            (
                honest.clone(),
                vec![draft(2), draft(1)],
                "the notes are not for the transaction's JoinSplits",
            ),
            (
                unsigned(&[draft(2), draft(2)]).encode(),
                vec![draft(2), draft(2)],
                "the transaction spends a note twice",
            ),
            (
                unsigned(&[adds_value.clone()]).encode(),
                vec![adds_value],
                "the JoinSplits add value to the pool",
            ),
            (
                other_fee.encode(),
                vec![draft(2)],
                "the fee isn't what the JoinSplits release",
            ),
            (
                odd_transaction.encode(),
                vec![draft(2)],
                "no JoinSplit takes 3 notes",
            ),
            (
                honest.clone(),
                vec![odd_notes],
                "no JoinSplit takes 3 notes",
            ),
            (
                trailing,
                vec![draft(2)],
                "the transaction isn't in its one encoding",
            ),
            (software, vec![draft(2)], "not a hardware wallet payment"),
        ] {
            let refused = check(&unlocked(), &payment_request(transaction, notes));
            assert_eq!(refused.err().as_deref(), Some(why));
        }
    }
}
