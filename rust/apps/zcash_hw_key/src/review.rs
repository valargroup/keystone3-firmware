//! What the device checks before it answers a request, and its answer. It takes the notes from
//! the wallet and nothing that it can derive: it builds the transaction itself, sends change to
//! its own new address, and computes the txid and SigHash. So what it signs is what it shows.

use alloc::{format, string::String, vec::Vec};

use bonsai::{SigningKey, PUBLIC_KEY_BYTES, SIGNATURE_BYTES};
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
    coins::{self, CoinKeys, CoinSigner, Lock},
    hybrid, signing_key,
    tx::{Coins, JoinSplit, MadeCoin, OrchardSpend, SpentCoin, Transaction, EMPTY_MEMO},
    wire::{self, CoinKey, CoinTo, Output, Request, Response, To},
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

/// The longest answer. It leaves the device as an animated QR, so only its scan time bounds it. The
/// signature of a vault's coin takes 7.9 KB, unless one is for them all.
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// A transaction as the device shows it before it answers.
pub struct Review {
    /// The transparent coins it spends, all the wallet's: the total at each address.
    pub coins: Vec<ReviewedCoins>,
    /// The value of each Ironwood note it spends, all the wallet's, but the zero-value ones.
    pub inputs: Vec<u64>,
    /// The same for the old Orchard notes that a key switch spends.
    pub orchard_inputs: Vec<u64>,
    /// What each address gets, and the change. Leaves out padding and change without a value.
    pub outputs: Vec<ReviewedOutput>,
    /// The transparent coin that it makes, if any.
    pub made: Option<ReviewedOutput>,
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
    /// With signatures for a payment.
    Payment {
        /// How many inputs its JoinSplits have, the zero-value ones included.
        inputs: u16,
        /// The key of each transparent coin and what it signs, or `None` if the first coin's
        /// signature is for it too.
        coins: Vec<(CoinKey, Option<[u8; 32]>)>,
    },
}

impl Review {
    /// Whether it moves the wallet's old notes to its new address.
    pub fn is_key_switch(&self) -> bool {
        matches!(self.approval, Approval::KeySwitch(_))
    }
}

/// The coins at one of the wallet's transparent addresses that a transaction spends.
#[derive(Debug, PartialEq, Eq)]
pub struct ReviewedCoins {
    /// The address.
    pub address: String,
    /// Their total value in zatoshis.
    pub value: u64,
}

/// What a transaction pays to one address, or its change. A payment that takes several JoinSplits
/// has an output in each, which the user entered as one amount.
pub struct ReviewedOutput {
    /// The address that it pays, or `None` for change to the wallet's new address.
    pub address: Option<String>,
    /// The value in zatoshis.
    pub value: u64,
    /// Whether it's change. A transparent coin's goes back to an address that the transaction
    /// spends from.
    pub change: bool,
    /// Whether the user entered an address of the wallet itself: a new one, or its vault.
    pub mine: bool,
    /// The text of its memo, or `None` for the empty memo.
    pub memo: Option<String>,
}

/// Builds the transaction that `request` asks for with `keys`, for the device to show. Refuses
/// one that spends a note that isn't at the wallet's old addresses for a key switch, or its new
/// ones for a payment, one with a coin at a key that `coin_keys` don't have, one that spends Orchard
/// notes along with Ironwood notes or to pay someone, one with hybrid change that pays no hybrid
/// address, and one that isn't what the wallet expects.
pub fn check(keys: &Keys, coin_keys: &dyn CoinKeys, request: &[u8]) -> Result<Review, String> {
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
            let memo = shown_memo(&output.memo)?;
            // Only the first note of a payment has its memo. Another memo needs a row of its own.
            let listed = outputs.iter_mut().find(|listed: &&mut ReviewedOutput| {
                listed.address == address && (memo.is_none() || listed.memo == memo)
            });
            if let Some(listed) = listed {
                let value = listed.value.checked_add(output.value);
                listed.value = value.ok_or("the transaction's outputs overflow")?;
                continue;
            }
            outputs.push(ReviewedOutput {
                change: address.is_none(),
                mine: address.is_some() && keys.new.scope_for_address(to).is_some(),
                address,
                value: output.value,
                memo,
            });
        }
    }
    // The wallet picks the key of such change, so it's only for the payments that need it.
    let hybrid = |to: fn(&To) -> bool| {
        let mut outputs = request.joinsplits.iter().flat_map(|notes| &notes.outputs);
        outputs.any(|output| output.note_key.is_some() && to(&output.to))
    };
    if hybrid(|to| matches!(to, To::Change)) && !hybrid(|to| matches!(to, To::Address(_))) {
        return Err("hybrid change is only for a payment to a hybrid address".into());
    }
    let (mut orchard_inputs, mut orchard) = (Vec::new(), Vec::new());
    for notes in request.orchard.iter().flatten() {
        orchard.push(OrchardSpend::build(&keys.old, notes)?);
        orchard_inputs.extend(values(notes));
    }
    // The amount that leaves the Orchard pool is public, so nothing else may go with it.
    if !orchard.is_empty() {
        if !inputs.is_empty() {
            return Err("the transaction spends Orchard and Ironwood notes".into());
        }
        if outputs.iter().any(|output| output.address.is_some()) {
            return Err("the transaction pays an address from Orchard notes".into());
        }
    }
    let (coins, spent, made) = coins(coin_keys, &request.coins, keys.network)?;
    let (approval, commitment) = if key_switch {
        let first = Nullifier::from_bytes(&joinsplits[0].nullifiers[0]);
        let first = Option::from(first).ok_or("invalid nullifier")?;
        let extra = KeyCommitmentExtra::for_key_switch(&first);
        let commitment = KeyCommitment::derive(&keys.old, &extra, &keys.secret.trapdoor(&extra));
        (Some(extra), Some(commitment.to_bytes()))
    } else {
        (None, None)
    };
    let count: usize = (joinsplits.iter())
        .map(|joinsplit| joinsplit.nullifiers.len())
        .sum();
    let (expiry_height, fee) = (request.expiry_height, request.fee);
    let transaction = Transaction::new(expiry_height, fee, commitment, orchard, joinsplits, coins)?;
    let approval = match approval {
        Some(extra) => Approval::KeySwitch(extra),
        None => Approval::Payment {
            inputs: u16::try_from(count).expect("at most 255 JoinSplits of 5 inputs"),
            coins: (request.coins.spent.iter().map(|coin| coin.key))
                .zip(transaction.coin_sighashes())
                .collect(),
        },
    };
    if let Approval::Payment { coins, .. } = &approval {
        let signed = coins.iter().filter(|(_, digest)| digest.is_some());
        let scripts = signed.map(|(key, _)| 4 + coins::script_bytes(*key));
        if SIGNATURE_BYTES + scripts.sum::<usize>() > MAX_RESPONSE_BYTES {
            return Err("the transaction spends too many coins to sign at once".into());
        }
    }
    let sighash = transaction.sighash();
    if request.sighash.is_some_and(|expected| expected != sighash) {
        return Err("the wallet and this device built different transactions".into());
    }
    Ok(Review {
        coins: spent,
        inputs,
        orchard_inputs,
        outputs,
        made,
        fee,
        sighash,
        approval,
    })
}

/// The transparent coins of a transaction, and what the device shows of those that it spends and
/// makes. Refuses a coin that isn't at one of `keys`, and change to a key that no spent coin was at,
/// since the wallet wouldn't look for it there.
fn coins(
    keys: &dyn CoinKeys,
    asked: &wire::Coins,
    network: NetworkType,
) -> Result<(Coins, Vec<ReviewedCoins>, Option<ReviewedOutput>), String> {
    let mut locks: Vec<(CoinKey, Lock)> = Vec::new();
    let (mut spent, mut shown) = (Vec::new(), Vec::<ReviewedCoins>::new());
    for coin in &asked.spent {
        let at = match locks.iter().position(|(key, _)| *key == coin.key) {
            Some(at) => at,
            None => {
                let lock = Lock::of(keys, coin.key);
                let lock = lock.ok_or("a transparent coin is at a key this device doesn't have")?;
                locks.push((coin.key, lock));
                let address = lock.address(network);
                shown.push(ReviewedCoins { address, value: 0 });
                locks.len() - 1
            }
        };
        let value = shown[at].value.checked_add(coin.value);
        shown[at].value = value.ok_or("the transparent coins overflow")?;
        spent.push(SpentCoin::new(coin, locks[at].1));
    }
    let Some(output) = &asked.made else {
        return Ok((Coins { spent, made: None }, shown, None));
    };
    let (lock, address) = match &output.to {
        CoinTo::Change(key) => {
            let lock = locks.iter().find(|(spent, _)| spent == key);
            let (_, lock) = lock.ok_or("transparent change goes to another key than it's from")?;
            (*lock, lock.address(network))
        }
        CoinTo::Address(text) => Lock::entered(text, network)?,
    };
    let (value, change) = (output.value, matches!(output.to, CoinTo::Change(_)));
    let reviewed = ReviewedOutput {
        address: Some(address),
        value,
        change,
        mine: !change && lock.is_pq() && Lock::of(keys, CoinKey::Vault(0)) == Some(lock),
        memo: None,
    };
    let made = Some(MadeCoin { value, lock });
    Ok((Coins { spent, made }, shown, Some(reviewed)))
}

/// What answering a request made.
pub struct Answer {
    /// The response payload, or why the device refused the request.
    pub response: Result<Vec<u8>, String>,
    /// The record to store in place of the stored one, when that failed and was rebuilt.
    pub rebuilt: Option<Rebuilt>,
}

/// Checks `request` again with the keys from `secrets`, `coin_signer` and the record in `stored`,
/// and approves its transaction: with the authorization proof from `prove` for a key switch, or a
/// signature for a payment and for each transparent coin that it spends. Refuses any transaction
/// but the one with the SigHash `reviewed`, which the user saw. The Bonsai key is restored from the
/// record, or rebuilt when the record fails, for this answer only.
///
/// `prove` makes orchard's key switch authorization proof for `sk`, `extra` and `r`, signing
/// the SigHash, as `KeySwitchAuthKey::prove` does.
pub fn answer(
    secrets: &Secrets,
    coin_signer: &dyn CoinSigner,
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
        .and_then(|keys| check(&keys, coin_signer, request));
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
            Approval::Payment { inputs, coins } => Response::Payment {
                public_key,
                signature: sign(&key, &payment_message(&review.sighash, &(0..inputs)))?,
                scripts: (coins.iter())
                    .map(|(key, digest)| match digest {
                        Some(digest) => coins::sign(coin_signer, *key, digest),
                        None => Ok(Vec::new()),
                    })
                    .collect::<Result<_, _>>()?,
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
        To::Address(text) => entered(text, output.note_key.is_some(), keys.network),
        To::Padding(_) if output.value != 0 => Err("padding can't have a value".into()),
        To::Padding(address) => Ok(*address),
    }
}

/// The receiver that a payment to `text` goes to. The screen shows `text` as it is, so that the
/// user can compare it with the address that they entered. Refuses one that expires, or that
/// isn't a unified address on `on` with an Orchard receiver, or a `hybrid` one.
fn entered(text: &str, hybrid: bool, on: NetworkType) -> Result<Address, String> {
    let (network, _, address) =
        unified::Address::decode(text).map_err(|_| "an output pays an invalid unified address")?;
    if network != on {
        return Err("an output pays an address on another network".into());
    }
    // ZIP 316: such an item changes when the address may be paid, and this can't check it.
    if (address.metadata_items().iter()).any(|item| item.typecode().is_must_understand()) {
        return Err("addresses that expire aren't supported".into());
    }
    if hybrid {
        let receiver = hybrid::receiver(address.items_as_parsed());
        return receiver.ok_or_else(|| "an output isn't encrypted as its address asks".into());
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
        coins::{SIGNING_CONTEXT, VAULT_KEY_BYTES},
        wire::{tests::encode, Coin, CoinOutput, Memo, Notes, OrchardNotes},
        Record,
    };
    use alloc::vec;
    use app_zcash_bonsai::{derive_regular_key, Network};
    use bitcoin::secp256k1::{ecdsa::Signature, Message, PublicKey, Secp256k1, SecretKey};
    use orchard::{
        bundle::{
            commitments::{hash_ironwood_opaque_payload, OpaquePayloadHash},
            opaque_payloads::{OpaquePayload, OPAQUE_PAYLOAD_LEN},
        },
        hardware_wallet::KEY_SWITCH_INPUTS,
        note::{RandomSeed, Rho},
        value::NoteValue,
        NoteVersion,
    };
    use std::sync::OnceLock;
    use transparent::pq::ParameterSet;
    use zcash_address::{ToAddress, ZcashAddress};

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

    /// The keys of a wallet's transparent coins: those of its PQ transparent ones from a seed of
    /// this byte, and the others made up.
    struct CoinSecrets(u8);

    impl CoinSecrets {
        /// The secret key of an ordinary coin.
        fn legacy(&self, internal: bool, index: u32) -> SecretKey {
            let mut secret = [u8::from(internal) + 1; 32];
            secret[31] = index as u8;
            SecretKey::from_slice(&secret).unwrap()
        }
    }

    impl CoinKeys for CoinSecrets {
        fn transparent(&self, internal: bool, index: u32) -> Option<[u8; 33]> {
            let key = self.legacy(internal, index);
            Some(PublicKey::from_secret_key(&Secp256k1::new(), &key).serialize())
        }

        fn vault(&self, index: u32) -> Option<[u8; VAULT_KEY_BYTES]> {
            let key = derive_regular_key(&[self.0; 32], Network::Main, 0, index).ok()?;
            Some(key.public_key())
        }
    }

    impl CoinSigner for CoinSecrets {
        fn sign_transparent(
            &self,
            internal: bool,
            index: u32,
            digest: [u8; 32],
        ) -> Option<Vec<u8>> {
            let (secp, key) = (Secp256k1::new(), self.legacy(internal, index));
            let signatures = (0u8..).map(|counter| {
                let noncedata = [counter; 32];
                secp.sign_ecdsa_with_noncedata(&Message::from_digest(digest), &key, &noncedata)
            });
            let mut signatures = signatures.map(|signature| signature.serialize_der().to_vec());
            signatures.find(|signature| signature.len() == 71)
        }

        fn sign_vault(&self, index: u32, digest: &[u8; 32]) -> Option<Vec<u8>> {
            let key = derive_regular_key(&[self.0; 32], Network::Main, 0, index).ok()?;
            Some(key.sign(digest, SIGNING_CONTEXT).ok()?.to_vec())
        }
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
                note_key: None,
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
            coins: wire::Coins::default(),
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

    /// A key switch of wallet 7's Orchard notes, all to its new address.
    fn orchard_key_switch() -> Request {
        let inputs = (1..=10).map(|salt| note(&fvk(7), 0, salt, NoteVersion::V3));
        let outputs = vec![
            (To::Change, 80_000, &b"\xf6"[..]),
            (To::Padding(theirs()), 0, b"\xf6"),
        ];
        let notes = notes(inputs.collect(), outputs);
        request(vec![notes], Some(vec![orchard_notes()]))
    }

    /// Reviews `request` for wallet 7.
    fn reviewed(request: &Request) -> Result<Review, String> {
        check(&unlocked(), &CoinSecrets(7), &encode(request))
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
        let coins = CoinSecrets(7);
        let answer = answer(secrets, &coins, stored, &encode(request), &sighash, prove);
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

        let longest = core::str::from_utf8(&longest).unwrap();
        for (request, encoded, sighash, ironwood, orchard, outputs) in [
            (
                payment,
                "69137d0ab8925531f251742e5dd41544a9f0913422e4d86fb229cfd6ecc2f15f",
                "42a63d1971cc599169b5964a2913e282d80f0b9a5738d389645be540a3b86cbe",
                &[70_000, 40_000][..],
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
                "fade9528340ca8258252e5ab960691ec145c6cc34574d4e1b695f001a6b6b6f8",
                "df1324f02c5c2e16aa7a3ccfdd9a218afdb32d0a355b3d02fdbcd1f8a52dfb9c",
                &[70_000, 40_000],
                &[],
                &[
                    (Some(&both), 60_000, false, Some("Lunch")),
                    (None, 40_000, false, None),
                ],
            ),
            (
                orchard_key_switch(),
                "abb95f6ecfb531baf852d2e19badc87edc1a6d35812f82b7afc4f0969f9c62c1",
                "d08f79967715ca358722cb2fe89b6501f72eccacdc22b9d4c60abaa73fc40f11",
                &[],
                &[60_000, 30_000],
                &[(None, 80_000, false, None)],
            ),
        ] {
            let review = reviewed(&request).unwrap();
            let built = [digest(&encode(&request)), hex::encode(review.sighash)];
            assert_eq!(built, [encoded, sighash]);
            assert_eq!(review.is_key_switch(), request.orchard.is_some());
            assert_eq!(review.inputs, ironwood);
            assert_eq!(review.orchard_inputs, orchard);
            assert_eq!(review.fee, 10_000);
            let shown = review.outputs.iter().map(|output| {
                let (address, memo) = (output.address.as_ref(), output.memo.as_deref());
                (address, output.value, output.mine, memo)
            });
            assert_eq!(shown.collect::<Vec<_>>(), outputs);
        }
    }

    /// The Mainnet hybrid address of `recipient` with this scheme, and an ML-KEM key of zeros.
    fn hybrid_address(recipient: &Address, scheme: u8) -> String {
        let mut data = recipient.to_raw_address_bytes().to_vec();
        data.push(scheme);
        data.resize(1_613, 0);
        let typecode = hybrid::TYPECODE;
        let receiver = unified::Uitem::Data(unified::Receiver::Unknown { typecode, data });
        // This version of the crate doesn't know that such a receiver is shielded.
        let prefix = unified::R2AddressPrefix::ShieldedOnly;
        unified::Address::from_decoded_r2_items(prefix, vec![receiver])
            .unwrap()
            .encode(&NetworkType::Main)
    }

    /// Pays wallet 9 at its hybrid address, with the note keys and the payload hashes that the
    /// wallet library's sample has.
    fn hybrid_payment() -> Request {
        let to = To::Address(hybrid_address(&theirs(), 0));
        let outputs = vec![(to, 50_000, &b"Lunch"[..]), (To::Change, 50_000, b"\xf6")];
        let mut notes = notes(spent(&new_fvk(), 2), outputs);
        let hosts = [
            [
                "813e0cded3feffd82b5e7ad6927d8de2238f10c860618141fb7ae66982b16938",
                "473bb3f199ec2026070a4d58edf40d1c78c27479eee80ef8b97f73248632e468",
            ],
            [
                "7ff74090f78fab8e9e7fdbc014f6e3cb5e13ebde1d7e57c1621c805be8745753",
                "b93e0d29fe5bd8eb02cb8f1abdcd8d3022eebfb9a95a9f022fe295585333e634",
            ],
        ];
        for (output, host) in notes.outputs.iter_mut().zip(hosts) {
            let [key, payload] = host.map(|bytes| hex::decode(bytes).unwrap());
            output.note_key = Some(key.try_into().unwrap());
            output.payload = OpaquePayloadHash::from_bytes(&payload).unwrap();
        }
        request(vec![notes], None)
    }

    /// Like [`requests_match_the_wallet`], for a payment to a hybrid address, whose
    /// `hybrid_addresses_match_the_firmware` in the wallet library has the same sample. The device
    /// shows the address as it is, and pays it only as it asks.
    #[test]
    fn hybrid_addresses_match_the_wallet() {
        let mut request = hybrid_payment();
        let review = reviewed(&request).unwrap();
        request.sighash = Some(review.sighash);
        let built = [digest(&encode(&request)), hex::encode(review.sighash)];
        assert_eq!(
            built,
            [
                "85c631769ccd572cdd1b597c6f60d68c6d43af3bfafeb13a8a261a01341f865e",
                "f3c79f7adc2f887739aa78f574c75c10fe523ce5ec19e08513e4c02ba5d2f39e"
            ]
        );
        let address = hybrid_address(&theirs(), 0);
        let shown = review.outputs.iter();
        let shown = shown.map(|output| (output.address.as_ref(), output.value, output.change));
        let expected = [(Some(&address), 50_000, false), (None, 50_000, true)];
        assert_eq!(shown.collect::<Vec<_>>(), expected);

        let differently = "an output isn't encrypted as its address asks";
        let without = "an output pays an address without an Ironwood receiver";
        let mut plain = hybrid_payment();
        plain.joinsplits[0].outputs[0].note_key = None;
        assert_eq!(refusal(&plain).as_deref(), Some(without));
        for to in [entered(), To::Address(hybrid_address(&theirs(), 1))] {
            let mut other = hybrid_payment();
            other.joinsplits[0].outputs[0].to = to;
            assert_eq!(refusal(&other).as_deref(), Some(differently));
        }
        let mut elsewhere = hybrid_payment();
        elsewhere.joinsplits[0].outputs[0].to = entered();
        elsewhere.joinsplits[0].outputs[0].note_key = None;
        let only = "hybrid change is only for a payment to a hybrid address";
        assert_eq!(refusal(&elsewhere).as_deref(), Some(only));
    }

    /// A payment that takes three JoinSplits shows what its address gets once, and so its change.
    #[test]
    fn a_split_payment_is_listed_once() {
        let mut split = payment();
        split.joinsplits.clear();
        for (salt, memo) in (1..).step_by(10).zip([&b"Lunch"[..], b"\xf6", b"\xf6"]) {
            let outputs = vec![(entered(), 60_000, memo), (To::Change, 40_000, b"\xf6")];
            let mut part = notes(spent(&new_fvk(), 2), outputs);
            for (salt, input) in (salt..).zip(&mut part.inputs) {
                *input = note(&new_fvk(), input.value().inner(), salt, NoteVersion::V3);
            }
            split.joinsplits.push(part);
        }
        split.fee = 30_000;
        let shown = |request: &Request| {
            let outputs = reviewed(request).unwrap().outputs.into_iter();
            let outputs = outputs.map(|output| (output.value, output.change, output.memo));
            outputs.collect::<Vec<_>>()
        };
        let lunch = Some("Lunch".into());
        assert_eq!(
            shown(&split),
            [(180_000, false, lunch.clone()), (120_000, true, None)]
        );

        // No memo is left out.
        split.joinsplits[2].outputs[0].memo = memo(b"Dinner");
        let dinner = Some("Dinner".into());
        let apart = [
            (120_000, false, lunch),
            (120_000, true, None),
            (60_000, false, dinner),
        ];
        assert_eq!(shown(&split), apart);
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
            .strip_prefix(&[&b"HWKS\x10\x04"[..], public_key, &8_954u32.to_le_bytes()].concat()[..])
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
            b"HWKS\x10\x02",
            &record.pairing(secrets)[..],
            &sighash,
            b"\x03\0\0\0\xaa\xaa\xaa",
        ];
        assert_eq!(response.unwrap(), expected.concat());
    }

    /// The wallet's coins at `keys` with these values, each from another transaction.
    fn coins<const N: usize>(coins: [(CoinKey, u64); N]) -> Vec<Coin> {
        let coins = (31..).zip(coins).map(|(txid, (key, value))| Coin {
            txid: [txid; 32],
            index: match key {
                CoinKey::Transparent { index, .. } | CoinKey::Vault(index) => index,
            },
            value,
            key,
        });
        coins.collect()
    }

    /// A payment that spends these coins and makes that one, from two new notes with these values,
    /// and `outputs`. The fee is what's left.
    fn coin_payment(
        held: [u64; 2],
        spent: Vec<Coin>,
        made: Option<CoinOutput>,
        outputs: Vec<(To, u64, &[u8])>,
    ) -> Request {
        let input = |(salt, value)| note(&new_fvk(), value, salt, NoteVersion::V3);
        let taken = held.iter().chain(spent.iter().map(|coin| &coin.value));
        let left = outputs.iter().map(|output| &output.1);
        let left = left.chain(made.iter().map(|coin| &coin.value));
        let fee = taken.sum::<u64>() - left.sum::<u64>();
        let notes = notes((1..).zip(held).map(input).collect(), outputs);
        let mut request = request(vec![notes], None);
        request.fee = fee;
        request.coins = wire::Coins { spent, made };
        request
    }

    /// Wallet 7's transparent key at `index`.
    fn legacy(internal: bool, index: u32) -> CoinKey {
        CoinKey::Transparent { internal, index }
    }

    /// Coins of every kind that pay wallet 9. The rest of the last one goes back to its address.
    fn shields_to_someone() -> Request {
        let spent = coins([
            (legacy(false, 3), 300_000),
            (legacy(true, 1), 200_000),
            (CoinKey::Vault(2), 500_000),
        ]);
        let made = CoinOutput {
            value: 31_200,
            to: CoinTo::Change(CoinKey::Vault(2)),
        };
        let theirs = To::Address(unified(NetworkType::Main, &theirs(), false));
        let outputs = vec![
            (theirs, 890_000, &b"Lunch"[..]),
            (To::Change, 10_000, b"\xf6"),
        ];
        coin_payment([0; 2], spent, Some(made), outputs)
    }

    /// Two coins of the vault, all to wallet 7's shielded balance.
    fn shields_to_itself() -> Request {
        let vault = CoinKey::Vault(0);
        let outputs = vec![
            (To::Change, 433_600, &b"\xf6"[..]),
            (To::Padding(theirs()), 0, b"\xf6"),
        ];
        coin_payment(
            [0; 2],
            coins([(vault, 300_000), (vault, 200_000)]),
            None,
            outputs,
        )
    }

    /// Notes that pay the transparent address `to`, where that costs this `fee`.
    fn pays_transparent(to: String, fee: u64) -> Request {
        let outputs = vec![
            (To::Change, 90_000 - fee, &b"\xf6"[..]),
            (To::Padding(theirs()), 0, b"\xf6"),
        ];
        let made = CoinOutput {
            value: 60_000,
            to: CoinTo::Address(to),
        };
        coin_payment([100_000, 50_000], vec![], Some(made), outputs)
    }

    /// Like [`requests_match_the_wallet`], for transparent coins: `coins_match_the_firmware` in the
    /// wallet library has the same samples. The device shows the address that each is at.
    #[test]
    fn coins_match_the_wallet() {
        let own = |key| {
            Lock::of(&CoinSecrets(7), key)
                .unwrap()
                .address(NetworkType::Main)
        };
        let hash = [5; 20];
        let other = [Lock::P2pkh(hash), Lock::P2sh(hash), Lock::Pq([6; 32])]
            .map(|to| to.address(NetworkType::Main));
        let own_coins = [
            (own(legacy(false, 3)), 300_000),
            (own(legacy(true, 1)), 200_000),
            (own(CoinKey::Vault(2)), 500_000),
        ];
        for (request, encoded, sighash, spent, made) in [
            (
                shields_to_someone(),
                "5ed1c1fe88f019520c8cd165033d240c009445c5b10e6b57fe8059d3ca8baa74",
                "110d14abfd9f5eae4d211168e17a8158625d909e8828f32bb031c1c4f21dbbda",
                &own_coins[..],
                Some((&own_coins[2].0, 31_200, true)),
            ),
            (
                shields_to_itself(),
                "598c681b3ba2e59f4bf722876f6beb27694d79410c594305772336e0827c01a6",
                "280dbb2d8b8ac0c54e779d6c903ae6a5dc983334650ca24f83ee56e6625c0acf",
                &[(own(CoinKey::Vault(0)), 500_000)],
                None,
            ),
            (
                pays_transparent(other[0].clone(), 64_400),
                "b947a914b9efeb5ab6e116142008148f746428aa42a6460c04e3e23c2095f17d",
                "fdee629857f4ceb94c3b5513c28097d76c68279d6c2a002646ba21f08d4be23a",
                &[],
                Some((&other[0], 60_000, false)),
            ),
            (
                pays_transparent(other[1].clone(), 64_400),
                "5bb470571c6562b42547332bc7c13ef9639f11aff14de600375d52972edab89f",
                "b0bb0471f52122a7f5751e5148a2644c5a3fb6259ab2640f97fe19b4dc4ec375",
                &[],
                Some((&other[1], 60_000, false)),
            ),
            (
                pays_transparent(other[2].clone(), 64_800),
                "d7366eb717a5bdbd520d3f0d2dabb3604991f6930e0366ff8667606d1a648779",
                "cc29652f72184a2b359e34bb8b2d181d11f9c7367f040e4c2393dc895e2012de",
                &[],
                Some((&other[2], 60_000, false)),
            ),
        ] {
            let mut request = request;
            let review = reviewed(&request).unwrap();
            request.sighash = Some(review.sighash);
            let built = [digest(&encode(&request)), hex::encode(review.sighash)];
            assert_eq!(built, [encoded, sighash]);
            let shown: Vec<_> = (review.coins.iter())
                .map(|coins| (coins.address.clone(), coins.value))
                .collect();
            assert_eq!(shown, spent);
            let shown = review.made.as_ref();
            let shown = shown.map(|made| (made.address.as_ref().unwrap(), made.value, made.change));
            assert_eq!(shown, made);
        }
    }

    /// The device signs for every coin what the wallet library's samples have, and once for several
    /// coins of the vault. The answer has a script for each after the signature for the notes.
    #[test]
    fn coins_are_signed() {
        let shared = "365a28e86082acdf9fc2fa88978856456ed8b808947f02c547f38e72a685c2e2";
        let apart = [
            "2809225ecc8b809beacfe46edd183582653ebf1c24470e7a05876c7efc975e11",
            "a71d614cdbb48361e7e1140cd5684a58a0552a382b7684b752504bae47d19f2e",
            "20af10a0d73ed4ab43136cbf9c958759449d3c970b23ee441897053183c4139b",
        ];
        for (request, digests) in [
            (shields_to_someone(), &apart.map(Some)[..]),
            (shields_to_itself(), &[Some(shared), None]),
        ] {
            let response = approved(&request, no_prover).unwrap();
            let mut rest = &response[6 + PUBLIC_KEY_BYTES + 4 + SIGNATURE_BYTES..];
            for (coin, digest) in request.coins.spent.iter().zip(digests) {
                let (length, after) = rest.split_first_chunk().unwrap();
                let (script, after) = after.split_at(u32::from_le_bytes(*length) as usize);
                rest = after;
                let Some(digest) = digest else {
                    assert!(script.is_empty());
                    continue;
                };
                assert_eq!(script.len(), coins::script_bytes(coin.key));
                let digest: [u8; 32] = hex::decode(digest).unwrap().try_into().unwrap();
                let between = |start: &[u8], end: &[u8]| {
                    let script = script.strip_prefix(start).unwrap();
                    script.strip_suffix(end).unwrap().to_vec()
                };
                let valid = match coin.key {
                    CoinKey::Transparent { internal, index } => {
                        let key = CoinSecrets(7).transparent(internal, index).unwrap();
                        let signature = between(&[72], &[&[1, 33][..], &key].concat());
                        let signature = Signature::from_der(&signature).unwrap();
                        let key = PublicKey::from_slice(&key).unwrap();
                        let digest = Message::from_digest(digest);
                        Secp256k1::new()
                            .verify_ecdsa(&digest, &signature, &key)
                            .is_ok()
                    }
                    CoinKey::Vault(index) => {
                        let key = CoinSecrets(7).vault(index).unwrap();
                        // OP_PUSHDATA2 of 7,812 bytes, and 42 bytes that end in OP_CHECKPQSIG.
                        let body = [&[42, 40][..], &key, &[0xba]].concat();
                        let signature = between(&[0x4d, 0x84, 0x1e], &body);
                        let checked = transparent::pq::verify(
                            ParameterSet::Bonsai,
                            &key,
                            &digest,
                            SIGNING_CONTEXT,
                            &signature,
                        );
                        checked.is_ok()
                    }
                };
                assert!(valid);
            }
            assert!(rest.is_empty());
        }
    }

    /// The device refuses coins that it can't account for, and addresses that a transparent output
    /// can't pay or that would make a shielded payment public.
    #[test]
    fn refuses_coins_it_cannot_account_for() {
        let vault = |value| (CoinKey::Vault(0), value);
        let shielded = To::Address(unified(NetworkType::Main, &theirs(), true));
        let with = |spent: Vec<Coin>, made| {
            let outputs = vec![
                (shielded.clone(), 50_000, &b"\xf6"[..]),
                (To::Change, 0, b"\xf6"),
            ];
            coin_payment([0; 2], spent, made, outputs)
        };
        let twice = [coins([vault(100_000)]), coins([vault(100_000)])].concat();
        let many = core::array::from_fn::<_, 9, _>(|i| match i {
            0 => (legacy(false, 0), 1_000),
            _ => vault(20_000),
        });
        let elsewhere = CoinOutput {
            value: 1_000,
            to: CoinTo::Change(CoinKey::Vault(1)),
        };
        let mut unbalanced = with(coins([vault(100_000)]), None);
        unbalanced.coins.spent[0].value += 1;
        let on_mainnet = |receivers: Vec<unified::Receiver>| {
            let items = receivers.into_iter().map(unified::Uitem::Data).collect();
            let address = unified::Address::try_from_items(unified::Revision::R0, items);
            address.unwrap().encode(&NetworkType::Main)
        };
        let pays = |to: String| pays_transparent(to, 64_400);
        let sapling = on_mainnet(vec![unified::Receiver::Sapling([7; 43])]);
        let p2pkh = |network| ZcashAddress::from_transparent_p2pkh(network, [5; 20]).encode();
        for (request, why) in [
            (with(twice, None), "the transaction spends a coin twice"),
            (
                with(coins([vault(100_000)]), Some(elsewhere)),
                "transparent change goes to another key than it's from",
            ),
            (
                with(coins([(CoinKey::Vault(1 << 31), 100_000)]), None),
                "a transparent coin is at a key this device doesn't have",
            ),
            (
                with(coins(many), None),
                "the transaction spends too many coins to sign at once",
            ),
            (unbalanced, "the fee isn't what the pools release"),
            (
                pays(unified(NetworkType::Main, &theirs(), true)),
                "a transparent output pays a shielded address",
            ),
            (
                pays(expiring(&theirs())),
                "a transparent output pays a shielded address",
            ),
            (
                pays(sapling),
                "an output pays an address without a transparent receiver",
            ),
            (
                pays(p2pkh(NetworkType::Test)),
                "an output pays an address on another network",
            ),
            (
                pays("t1".into()),
                "a transparent output pays an invalid address",
            ),
            (
                pays(ZcashAddress::from_tex(NetworkType::Main, [5; 20]).encode()),
                "an output pays an address that isn't transparent",
            ),
        ] {
            assert_eq!(refusal(&request).as_deref(), Some(why));
        }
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
        let shown = check(&other, &CoinSecrets(7), &encode(&key_switch))
            .unwrap()
            .sighash;
        let answered = answer(
            secrets,
            &CoinSecrets(7),
            stored,
            &encode(&key_switch),
            &shown,
            no_prover,
        );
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
                changed(orchard_key_switch(), &|r| {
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
                changed(orchard_key_switch(), &|r| {
                    r.orchard = Some(vec![orchard_notes(), orchard_notes()])
                }),
                twice,
            ),
            (
                changed(payment(), &|r| r.joinsplits[0].outputs[1].value = 70_000),
                adds,
            ),
            (
                changed(orchard_key_switch(), &|r| {
                    r.joinsplits[0].outputs[0].value = 100_000
                }),
                adds,
            ),
            (
                changed(orchard_key_switch(), &|r| {
                    r.joinsplits[0].inputs[1] = note(&fvk(7), 1, 2, v3)
                }),
                "the transaction spends Orchard and Ironwood notes",
            ),
            (
                changed(orchard_key_switch(), &|r| {
                    r.joinsplits[0].outputs[0].to = entered()
                }),
                "the transaction pays an address from Orchard notes",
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
        assert_eq!(
            check(&unlocked(), &CoinSecrets(7), &trailing)
                .err()
                .as_deref(),
            Some(why)
        );
    }
}
