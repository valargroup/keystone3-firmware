//! What the device checks before it answers a request, and its answer. It trusts nothing
//! the wallet computed: it parses the transaction, rebuilds each JoinSplit from its full
//! notes and refuses one that differs, so the nullifiers, values, commitments and
//! ciphertexts it signs are the ones it shows, and it computes the txid and SigHash itself.

use alloc::{format, string::String, vec, vec::Vec};

use orchard::{
    hardware_wallet::{
        JoinSplitWitness, KeyCommitment, KeyCommitmentExtra, KeyCommitmentTrapdoor, TreePath,
        BONSAI_V2,
    },
    keys::{FullViewingKey, Scope, SpendingKey},
    Address, Note,
};
use zcash_address::unified::{self, Encoding};
use zcash_protocol::consensus::NetworkType;

use crate::{
    signing_key,
    tx::{JoinSplit, Transaction},
    wire::{Notes, Request, Response},
    Rebuilt, Secrets, PAIRING_BYTES,
};

/// What the device checks a request against: the account's viewing key, and `k` and `r`
/// of its hardware wallet key.
pub struct Keys {
    fvk: FullViewingKey,
    key_digest: KeyCommitmentExtra,
    trapdoor: KeyCommitmentTrapdoor,
}

impl Keys {
    /// From what the device keeps from unlock: the account's Orchard viewing key, as its
    /// UFVK holds it, and the pairing values `k` then `r`.
    pub fn new(fvk: &[u8; 96], pairing: &[u8; PAIRING_BYTES]) -> Option<Self> {
        let (key_digest, trapdoor) = pairing.split_at(32);
        Some(Self {
            fvk: FullViewingKey::from_bytes(fvk)?,
            key_digest: KeyCommitmentExtra::from_bytes(key_digest.try_into().ok()?),
            trapdoor: KeyCommitmentTrapdoor::from_bytes(trapdoor.try_into().ok()?),
        })
    }

    /// The key commitment C that this device's key switch registers.
    fn commitment(&self) -> [u8; 64] {
        KeyCommitment::derive(&self.fvk, &self.key_digest, &self.trapdoor).to_bytes()
    }
}

/// A request the device checked.
pub enum Checked {
    /// Pairing: share the viewing key, `r` and the Bonsai public key.
    Export,
    /// A key switch that registers this device's key commitment, to prove.
    KeySwitch(Review),
    /// A payment to sign.
    Payment(Review),
}

/// A transaction as the device shows it before it answers.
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

/// Checks `request` against `keys`, and reviews its transaction. Refuses a key switch that
/// registers any key commitment but this device's.
pub fn check(keys: &Keys, request: &[u8]) -> Result<Checked, String> {
    match Request::decode(request)? {
        Request::Export => Ok(Checked::Export),
        Request::KeySwitch { transaction, notes } => {
            review(keys, &transaction, &notes, Some(keys.commitment())).map(Checked::KeySwitch)
        }
        Request::Payment { transaction, notes } => {
            review(keys, &transaction, &notes, None).map(Checked::Payment)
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
/// or a signature over a payment's SigHash. The W375 key is restored from the record, or
/// rebuilt when the record fails, for this answer only.
///
/// `prove` makes orchard's key switch authorization proof for `sk`, `k` and `r`, signing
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
    let keys = Keys {
        fvk: FullViewingKey::from(secrets.spending_key()),
        key_digest: BONSAI_V2.key_digest(&public_key),
        trapdoor: secrets.device().trapdoor,
    };
    let response = check(&keys, request).and_then(|checked| match checked {
        Checked::Export => Ok(Response::Export {
            fvk: keys.fvk.to_bytes(),
            trapdoor: keys.trapdoor.to_bytes(),
            public_key: public_key.to_vec(),
        }),
        Checked::KeySwitch(review) => Ok(Response::KeySwitch {
            auth_proof: prove(
                secrets.spending_key(),
                &keys.key_digest,
                &keys.trapdoor,
                &review.sighash,
            )?,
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

/// Parses the transaction, checks each JoinSplit against its notes and computes the
/// SigHash. Refuses a key commitment other than `commitment`, the one a key switch must
/// register (none for a payment), an input that isn't the wallet's, a JoinSplit that isn't
/// the one its notes make, a note spent twice, JoinSplits that add value to the pool and a
/// fee they don't release.
fn review(
    keys: &Keys,
    transaction: &[u8],
    notes: &[Notes],
    commitment: Option<[u8; 64]>,
) -> Result<Review, String> {
    let transaction = Transaction::parse(transaction)?;
    if transaction.commitment != commitment {
        return Err(match commitment {
            Some(_) => "the key switch doesn't register this device's key commitment",
            None => "a payment can't register a key commitment",
        }
        .into());
    }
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
    extern crate std;

    use super::*;
    use crate::{wire::tests::encode, Record};
    use orchard::{
        note::{RandomSeed, Rho},
        value::NoteValue,
        NoteVersion,
    };
    use std::sync::OnceLock;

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
            commitment: None,
            fee: released.max(0) as u64,
            joinsplits,
            anchor: [1; 32],
        }
    }

    /// A payment request for `transaction` with these notes.
    fn payment_request(transaction: Vec<u8>, notes: Vec<Notes>) -> Vec<u8> {
        encode(&Request::Payment { transaction, notes })
    }

    /// Wallet 7's secrets, its key's record and the stored bytes, built once.
    fn device() -> &'static (Secrets, Record, Vec<u8>) {
        static DEVICE: OnceLock<(Secrets, Record, Vec<u8>)> = OnceLock::new();
        DEVICE.get_or_init(|| {
            let secrets = Secrets::from_seed(&[7; 32]).unwrap();
            let (record, stored) = Record::create(&secrets);
            (secrets, record, stored)
        })
    }

    /// The keys the device keeps from unlock for wallet 7.
    fn unlocked() -> Keys {
        let (secrets, record, _) = device();
        Keys::new(&fvk(7).to_bytes(), &record.pairing(secrets)).unwrap()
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
        let (secrets, record, stored) = device();
        let answer = answer(secrets, stored, &request, no_prover);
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
        let (secrets, record, stored) = device();
        let request = encode(&Request::Export);
        let pairing = record.pairing(secrets);
        assert!(matches!(check(&unlocked(), &request), Ok(Checked::Export)));

        let response = answer(secrets, stored, &request, no_prover)
            .response
            .unwrap();
        assert_eq!(response[5], 2);
        assert_eq!(response[6..102], fvk(7).to_bytes());
        assert_eq!(response[102..134], pairing[32..]);
        let rest = [&response[..6], &response[134..]].concat();
        let (_, public_key) = fields(&rest);
        assert_eq!(public_key[0], record.public_key());
    }

    /// A key switch that registers this device's C is shown like a payment and proved over
    /// its SigHash with this device's `sk`, `k` and `r`. One that registers any other C, or
    /// none, is refused before the device proves anything, as is a payment that registers C.
    #[test]
    fn a_key_switch_registers_only_this_devices_commitment() {
        let (secrets, record, stored) = device();
        let keys = unlocked();
        let key_switch = |size, commitment| {
            let mut transaction = unsigned(&[draft(size)]);
            transaction.commitment = commitment;
            transaction.encode()
        };
        let request = |size, transaction| {
            encode(&Request::KeySwitch {
                transaction,
                notes: vec![draft(size)],
            })
        };
        // The Vizor key switch demo's wallet encodes the same key switches to these bytes and
        // computes these SigHashes.
        for (size, encoded, sighash) in [
            (
                1,
                "3d733712eaf84cb9e684434367938238c2d4cc3eab2948a106d42f39d04ded94",
                "65e54fe18b9d56c960853d0ca9082d50f275a89e2d4d4c1ac2730879ba7f714c",
            ),
            (
                2,
                "5c492a7118cd75f849c5b20baf387835779e2efdc01ed7aea8a67273a5279b92",
                "e844aa8e86bf146d225d4d11028120a01eb5c69b2e3dfa1ad81dce25610d6d71",
            ),
            (
                5,
                "584b37ce1abab382848a92d93d44d49d78d6960842039075e0f8e3dc606e54cc",
                "3580065d040810323c1bf16c645aadb3d6a30a82e412f97a4e0dd4c635cdc156",
            ),
        ] {
            let request = request(size, key_switch(size, Some(keys.commitment())));
            assert_eq!(digest(&request), encoded);
            let Ok(Checked::KeySwitch(review)) = check(&keys, &request) else {
                panic!("not a key switch");
            };
            assert_eq!(review.fee, 10_000);
            assert_eq!(hex::encode(review.sighash), sighash);
        }

        let own = key_switch(1, Some(keys.commitment()));
        let sighash = Transaction::parse(&own).unwrap().sighash();
        let mut proved = None;
        let answered = answer(
            secrets,
            stored,
            &request(1, own.clone()),
            |sk, k, r, sighash| {
                proved = Some((*sk.to_bytes(), k.to_bytes(), r.to_bytes(), *sighash));
                Ok(vec![0xaa; 3])
            },
        );
        assert_eq!(
            proved,
            Some((
                *secrets.spending_key().to_bytes(),
                record.key_digest().to_bytes(),
                record.pairing(secrets)[32..].try_into().unwrap(),
                sighash,
            ))
        );
        let response = answered.response.unwrap();
        assert_eq!(fields(&response), (4, vec![&[0xaa; 3][..]]));

        // The C of another `k`: a key switch to a key this device doesn't hold.
        let mut theirs = record.pairing(secrets);
        theirs[0] ^= 1;
        let other = Keys::new(&fvk(7).to_bytes(), &theirs).unwrap().commitment();
        let refused = "the key switch doesn't register this device's key commitment";
        for transaction in [key_switch(1, Some(other)), key_switch(1, None)] {
            assert_eq!(
                check(&keys, &request(1, transaction.clone()))
                    .err()
                    .as_deref(),
                Some(refused)
            );
            let answered = answer(secrets, stored, &request(1, transaction), no_prover);
            assert_eq!(answered.response.err().as_deref(), Some(refused));
        }
        assert_eq!(
            check(&keys, &payment_request(own, vec![draft(1)]))
                .err()
                .as_deref(),
            Some("a payment can't register a key commitment")
        );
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
            (
                software,
                vec![draft(2)],
                "not a hardware wallet transaction",
            ),
        ] {
            let refused = check(&unlocked(), &payment_request(transaction, notes));
            assert_eq!(refused.err().as_deref(), Some(why));
        }
    }
}
