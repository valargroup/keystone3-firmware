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
    Address,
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
    /// The value of each note it spends, all the wallet's.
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
    let mut nullifiers = Vec::with_capacity(2 * notes.len());
    let (mut inputs, mut outputs) = (Vec::new(), Vec::new());
    for (joinsplit, notes) in transaction.joinsplits.iter().zip(notes) {
        // The anchor proves the inputs are in the tree, which the JoinSplit proof checks.
        let witness = JoinSplitWitness::new(
            keys.fvk.clone(),
            transaction.anchor,
            notes.inputs.map(|note| (note, TreePath::dummy())),
            notes.outputs,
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
        inputs.extend(notes.inputs.iter().map(|note| note.value().inner()));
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
        keys::Scope,
        note::{RandomSeed, Rho},
        value::NoteValue,
        Note, NoteVersion,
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

    /// The notes of one JoinSplit from wallet 7 that spends 0.0007 and 0.0004 ZEC, sends
    /// 0.0005 ZEC to wallet 9, and keeps 0.0005 ZEC as change, for a fee of 0.0001 ZEC.
    fn draft(salt: u8) -> Notes {
        let ours = fvk(7);
        Notes {
            inputs: [note(&ours, 70_000, salt), note(&ours, 40_000, salt + 1)],
            outputs: [
                (fvk(9).address_at(0u32, Scope::External), 50_000, [3; 32]),
                (ours.address_at(0u32, Scope::Internal), 50_000, [4; 32]),
            ],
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
                    notes.inputs.map(|note| (note, TreePath::dummy())),
                    notes.outputs,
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

    /// Splits a response into its type and its length-prefixed fields.
    fn fields(response: &[u8]) -> (u8, Vec<&[u8]>) {
        assert_eq!(&response[..5], b"HWKS\x03");
        let (mut rest, mut fields) = (&response[6..], Vec::new());
        while !rest.is_empty() {
            let len = u32::from_le_bytes(rest[..4].try_into().unwrap()) as usize;
            fields.push(&rest[4..4 + len]);
            rest = &rest[4 + len..];
        }
        (response[5], fields)
    }

    /// The device shows what the payment spends, sends and keeps and its fee, and signs the
    /// SigHash it computed with its stored key.
    #[test]
    fn a_payment_is_shown_and_signed() {
        let transaction = unsigned(&[draft(1)]).encode();
        // The Vizor key switch demo's wallet encodes the same payment to these bytes.
        let digest = blake2b_simd::Params::new()
            .hash_length(32)
            .hash(&transaction);
        assert_eq!(
            hex::encode(digest.as_bytes()),
            "0335598f57d02f90b32b85f28888ab88e0400abcb4472cdd5734c8b0155c55bf"
        );
        let request = payment_request(transaction, vec![draft(1)]);
        let Ok(Checked::Payment(review)) = check(&unlocked(), &request) else {
            panic!("not a payment");
        };
        assert_eq!(review.inputs, [70_000, 40_000]);
        let outputs: Vec<_> = review
            .outputs
            .iter()
            .map(|output| (output.value, output.change, output.mine))
            .collect();
        assert_eq!(outputs, [(50_000, false, false), (50_000, true, false)]);
        assert!(review.outputs[0].address.starts_with("u1"));
        assert_eq!(review.fee, 10_000);
        // The Vizor key switch demo's wallet and node compute this for the same payment.
        assert_eq!(
            hex::encode(review.sighash),
            "a989c6ac5038cd3735697311994c34cc8bf81fa3f14f60b4e4d4c6823526a473"
        );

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
            &review.sighash,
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
        let key_switch = |commitment| {
            let mut transaction = unsigned(&[draft(1)]);
            transaction.commitment = commitment;
            transaction.encode()
        };
        let own = key_switch(Some(keys.commitment()));
        // The Vizor key switch demo's wallet encodes the same key switch to these bytes.
        let digest = blake2b_simd::Params::new().hash_length(32).hash(&own);
        assert_eq!(
            hex::encode(digest.as_bytes()),
            "8d5bdd0be1047d5275dcbbdc70be2de71f234b24340112fcd3fd56b3f8bda497"
        );
        let request = |transaction| {
            encode(&Request::KeySwitch {
                transaction,
                notes: vec![draft(1)],
            })
        };
        let Ok(Checked::KeySwitch(review)) = check(&keys, &request(own.clone())) else {
            panic!("not a key switch");
        };
        assert_eq!(review.fee, 10_000);
        // The demo computes this for the same transaction and C.
        assert_eq!(
            hex::encode(review.sighash),
            "db1669f125f32e8afad366c07ae2dc3fd1b7aec413aa797bfc9dcfc4d13375e7"
        );

        let mut proved = None;
        let answered = answer(
            secrets,
            stored,
            &request(own.clone()),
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
                review.sighash,
            ))
        );
        let response = answered.response.unwrap();
        assert_eq!(fields(&response), (4, vec![&[0xaa; 3][..]]));

        // The C of another `k`: a key switch to a key this device doesn't hold.
        let mut theirs = record.pairing(secrets);
        theirs[0] ^= 1;
        let other = Keys::new(&fvk(7).to_bytes(), &theirs).unwrap().commitment();
        let refused = "the key switch doesn't register this device's key commitment";
        for transaction in [key_switch(Some(other)), key_switch(None)] {
            assert_eq!(
                check(&keys, &request(transaction.clone())).err().as_deref(),
                Some(refused)
            );
            let answered = answer(secrets, stored, &request(transaction), no_prover);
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
        let honest = unsigned(&[draft(1)]).encode();
        let mut theirs = draft(1);
        theirs.inputs[1] = note(&fvk(9), 40_000, 2);
        let mut other_value = draft(1);
        other_value.outputs[0].1 = 40_000;
        let mut adds_value = draft(1);
        adds_value.outputs[0].1 = 70_000;
        let mut other_fee = unsigned(&[draft(1)]);
        other_fee.fee = 5_000;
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
                vec![draft(1), draft(3)],
                "the notes are not for the transaction's JoinSplits",
            ),
            (
                unsigned(&[draft(1), draft(1)]).encode(),
                vec![draft(1), draft(1)],
                "the transaction spends a note twice",
            ),
            (
                unsigned(&[adds_value.clone()]).encode(),
                vec![adds_value],
                "the JoinSplits add value to the pool",
            ),
            (
                other_fee.encode(),
                vec![draft(1)],
                "the fee isn't what the JoinSplits release",
            ),
            (
                trailing,
                vec![draft(1)],
                "the transaction isn't in its one encoding",
            ),
            (
                software,
                vec![draft(1)],
                "not a hardware wallet transaction",
            ),
        ] {
            let refused = check(&unlocked(), &payment_request(transaction, notes));
            assert_eq!(refused.err().as_deref(), Some(why));
        }
    }
}
