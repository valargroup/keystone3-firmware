//! What the device checks before it answers a request, and its answer. It trusts nothing
//! the wallet computed: it parses the transaction, rebuilds each JoinSplit from its full
//! notes and refuses one that differs, so the nullifiers, values, commitments and
//! ciphertexts it signs are the ones it shows, and it computes the txid and SigHash itself.

use alloc::{format, string::String, vec, vec::Vec};

use bonsai::v2::PUBLIC_KEY_BYTES;
use orchard::{
    hardware_wallet::{
        KeyCommitment, KeyCommitmentExtra, KeyCommitmentTrapdoor, TrapdoorSecret, BONSAI_V2,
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

/// What the device checks a request against: the account's viewing key, and the Bonsai public
/// key of its hardware wallet key and the trapdoor `r` that key gets.
pub struct Keys {
    fvk: FullViewingKey,
    public_key: KeyCommitmentExtra,
    trapdoor: KeyCommitmentTrapdoor,
}

impl Keys {
    /// From what the device keeps from unlock: the account's Orchard viewing key, as its
    /// UFVK holds it, and the pairing values, the public key then `s`.
    pub fn new(fvk: &[u8; 96], pairing: &[u8; PAIRING_BYTES]) -> Option<Self> {
        let (public_key, secret) = pairing.split_at(PUBLIC_KEY_BYTES);
        let public_key = KeyCommitmentExtra::from_bytes(public_key.try_into().ok()?);
        let trapdoor = TrapdoorSecret::from_bytes(secret.try_into().ok()?).trapdoor(&public_key);
        Some(Self {
            fvk: FullViewingKey::from_bytes(fvk)?,
            public_key,
            trapdoor,
        })
    }

    /// The key commitment C that this device's key switch registers.
    fn commitment(&self) -> [u8; 64] {
        KeyCommitment::derive(&self.fvk, &self.public_key, &self.trapdoor).to_bytes()
    }
}

/// A request the device checked.
pub enum Checked {
    /// Pairing: share the viewing key, the trapdoor secret `s` and the Bonsai public key.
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
    /// Whether it pays an internal new address of the wallet.
    pub change: bool,
    /// Whether it pays an external new address of the wallet.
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
/// `prove` makes orchard's key switch authorization proof for `sk`, the public key and `r`,
/// signing the SigHash, as `KeySwitchAuthKey::prove` does.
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
    let extra = KeyCommitmentExtra::from_bytes(public_key);
    let keys = Keys {
        fvk: FullViewingKey::from(secrets.spending_key()),
        trapdoor: secrets.device().trapdoor_secret.trapdoor(&extra),
        public_key: extra,
    };
    let response = check(&keys, request).and_then(|checked| match checked {
        Checked::Export => Ok(Response::Export {
            fvk: old.to_bytes(),
            secret: secrets.device().trapdoor_secret.to_bytes(),
            public_key,
        }),
        Checked::KeySwitch(review) => Ok(Response::KeySwitch {
            auth_proof: prove(
                secrets.spending_key(),
                &keys.public_key,
                &keys.trapdoor,
                &review.sighash,
            )?,
        }),
        Checked::Payment(review) => Ok(Response::Payment {
            public_key,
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
        let (rebuilt, made) = JoinSplit::rebuild(&keys.new, notes)?;
        if rebuilt != *joinsplit {
            return Err("a JoinSplit isn't the one its notes make".into());
        }
        for nullifier in rebuilt.nullifiers {
            if nullifiers.contains(&nullifier) {
                return Err("the transaction spends a note twice".into());
            }
            nullifiers.push(nullifier);
        }
        // Zero-value notes only fill the slots that a JoinSplit's size leaves over.
        let values = notes.inputs.iter().map(|note| note.value().inner());
        inputs.extend(values.filter(|value| *value != 0));
        for note in made.iter().filter(|note| note.value().inner() != 0) {
            let scope = keys.new.scope_for_address(&note.recipient());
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
        note::{RandomSeed, Rho},
        value::NoteValue,
        Note, NoteVersion,
    };
    use std::sync::OnceLock;

    /// The viewing key of account 0 of the seed `[byte; 32]`.
    fn fvk(byte: u8) -> FullViewingKey {
        FullViewingKey::from(Secrets::from_seed(&[byte; 32]).unwrap().spending_key())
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

    /// The notes of a JoinSplit from wallet 7 that takes `size` notes, for a fee of 0.0001
    /// ZEC. Of two it pays wallet 9 and keeps the rest as change, and of five it has
    /// zero-value notes in the slots it doesn't use.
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
            .map(|notes| JoinSplit::rebuild(&new_fvk(), notes).unwrap().0)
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
                "4f6786aee2309bc1d0498c56dda4a16f1a61e84f7712f1f92b8d218abddb7f7c",
                "7160b7c422a73752635563924fae40ee530b4897b737e62360fe702f987961be",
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
                "f2fb10d5ec260b48774312cb900bb0c18a75b450f94fa010de894e006bdeff37",
                "abb0d849607a59e3557715cf4074ab649d0ae80bcef9ac60afe43f946acd4127",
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
        assert_eq!(response[..6], *b"HWKS\x07\x06");
        let (public_key, rest) = response[6..].split_at(PUBLIC_KEY_BYTES);
        assert_eq!(public_key, record.public_key());
        let (len, signature) = rest.split_at(4);
        assert_eq!(len, 9_134u32.to_le_bytes());
        assert!(bonsai::v2::verify(
            record.public_key(),
            &sighash,
            BONSAI_V2.context,
            signature.try_into().unwrap()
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
        assert_eq!(response[..6], *b"HWKS\x06\x02");
        assert_eq!(response[6..102], fvk(7).to_bytes());
        let (public_key, secret) = pairing.split_at(PUBLIC_KEY_BYTES);
        assert_eq!(response[102..], [secret, public_key].concat());
        assert_eq!(public_key, record.public_key());
    }

    /// A key switch that registers this device's C is shown like a payment and proved over
    /// its SigHash with this device's `sk`, public key and `r`. One that registers any other C, or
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
                2,
                "d6eee8dbeb3169bb2f9aec10a87647c2cd7afd88c67853283b2f4f7d8eb62061",
                "94a0815b502927839530b6bd6180808bffd1c37823baac025e33d6810f46ccd4",
            ),
            (
                5,
                "9639f42d791322ef4a06c1e71f37e0651717c599b1f029a4b0f035801bdca0fc",
                "3336ba331ed92b2ff4651d02636217199c33e298aef69d15ec575946e0d56d25",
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

        let own = key_switch(2, Some(keys.commitment()));
        let sighash = Transaction::parse(&own).unwrap().sighash();
        let mut proved = None;
        let answered = answer(
            secrets,
            stored,
            &request(2, own.clone()),
            |sk, public_key, r, sighash| {
                proved = Some((
                    *sk.to_bytes(),
                    public_key.to_bytes(),
                    r.to_bytes(),
                    *sighash,
                ));
                Ok(vec![0xaa; 3])
            },
        );
        assert_eq!(
            proved,
            Some((
                *secrets.spending_key().to_bytes(),
                *record.public_key(),
                keys.trapdoor.to_bytes(),
                sighash,
            ))
        );
        let response = answered.response.unwrap();
        assert_eq!(response, b"HWKS\x06\x04\x03\0\0\0\xaa\xaa\xaa");

        // The C of another Bonsai key: a key switch to a key this device doesn't hold.
        let mut theirs = record.pairing(secrets);
        theirs[0] ^= 1;
        let other = Keys::new(&fvk(7).to_bytes(), &theirs).unwrap().commitment();
        let refused = "the key switch doesn't register this device's key commitment";
        for transaction in [key_switch(2, Some(other)), key_switch(2, None)] {
            assert_eq!(
                check(&keys, &request(2, transaction.clone()))
                    .err()
                    .as_deref(),
                Some(refused)
            );
            let answered = answer(secrets, stored, &request(2, transaction), no_prover);
            assert_eq!(answered.response.err().as_deref(), Some(refused));
        }
        assert_eq!(
            check(&keys, &payment_request(own, vec![draft(2)]))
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
                "not a hardware wallet transaction",
            ),
        ] {
            let refused = check(&unlocked(), &payment_request(transaction, notes));
            assert_eq!(refused.err().as_deref(), Some(why));
        }
    }
}
