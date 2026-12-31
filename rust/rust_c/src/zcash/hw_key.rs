//! The hardware wallet key switch's Bonsai key. The device stores the key's record and an
//! encrypted copy of the values it hands the phone at pairing. Unlock reads that copy, and
//! signing checks the record against the seed. When the record is missing or fails its MAC the
//! device builds a new one and stores it.
//!
//! Its requests travel in a `zcash-pczt` UR, so they use the cypherpunk Zcash review and
//! signing screens. The check, parse and sign calls hand a payload that starts with
//! [`wire::MAGIC`] to these helpers, which check it again at each step.

use super::{
    bonsai::{items, output_lines, section, zec, MAX_HEIGHT},
    structs::DisplayPczt,
    ZcashAddressVerification,
};
use crate::common::{types::PtrBytes, utils::convert_c_char};
use crate::{extract_array, extract_array_mut};
use alloc::{borrow::ToOwned, format, string::String, vec, vec::Vec};
use app_zcash::{
    address_verification::{self, VerificationResult},
    errors::ZcashError,
    pczt::structs::{ParsedFrom, ParsedOrchard, ParsedPczt, ParsedTo, ParsedTransparent},
};
use app_zcash_bonsai::{derive_regular_key, Network as VaultNetwork, SigningKey};
use app_zcash_hw_key::{
    coins::{CoinKeys, CoinSigner, SIGNING_CONTEXT, VAULT_KEY_BYTES},
    review::{self, Keys, Review, ReviewedOutput},
    wire, NetworkType, Record, RecordError, Secrets, PAIRING_BYTES, RECORD_BYTES,
};
use bitcoin::secp256k1::{Message, Secp256k1};
use core::cell::OnceCell;
use keystore::algorithms::secp256k1::{get_private_key_by_seed, get_public_key_by_seed};
use zcash_vendor::{
    transparent::keys::{NonHardenedChildIndex, TransparentKeyScope},
    zcash_address::unified::{Container, Encoding, Fvk, Ufvk, Uitem},
    zcash_keys::keys::UnifiedFullViewingKey,
    zcash_protocol::consensus::{MainNetwork, Network, NetworkConstants},
};

mod prover;

#[cfg(not(test))]
unsafe extern "C" {
    /// The public key then `s` of the current account's key, or null when unlock didn't load
    /// them.
    fn GetCurrentAccountZcashHwKeyPairing() -> *const u8;
    /// The same for the current account's Testnet key, or null while Testnet is off.
    fn GetCurrentZcashTestnetHwKeyPairing() -> *const u8;
    /// Reads the current account's stored record. Returns 0, or nonzero when it can't.
    fn ReadCurrentZcashHwKeyRecord(record: *mut u8, len: u32) -> i32;
    /// Replaces the current account's stored record. Returns 0, or nonzero when it can't.
    fn WriteCurrentZcashHwKeyRecord(record: *const u8, len: u32) -> i32;
}

/// The length of the signature of an ordinary transparent coin that [`CoinSigner`] asks for.
const TRANSPARENT_SIGNATURE_BYTES: usize = 71;

/// The record passed and `pairing` holds the public key then the trapdoor secret `s`.
const OPENED: i32 = 0;
/// A null pointer, a buffer of the wrong size, or a seed the device can't derive from.
const UNUSABLE: i32 = -1;

/// Checks the record in `record` against the account whose seed is `seed`. When it passes,
/// writes the public key then the trapdoor secret `s` to `pairing` and returns 0.
/// Otherwise returns 1 when no record is stored, 2 when the record fails its MAC, or 3 when
/// it passes its MAC but doesn't parse, and the caller builds a new one with
/// `zcash_hw_key_build`. Returns -1 when the seed or a buffer is unusable.
#[no_mangle]
pub unsafe extern "C" fn zcash_hw_key_open(
    seed: PtrBytes,
    seed_len: u32,
    record: PtrBytes,
    record_len: u32,
    pairing: PtrBytes,
    pairing_len: u32,
) -> i32 {
    if seed.is_null()
        || record.is_null()
        || pairing.is_null()
        || record_len as usize != RECORD_BYTES
        || pairing_len as usize != PAIRING_BYTES
    {
        return UNUSABLE;
    }
    let Ok(secrets) = secrets(extract_array!(seed, u8, seed_len), Network::MainNetwork) else {
        return UNUSABLE;
    };
    match Record::open(&secrets, extract_array!(record, u8, record_len)) {
        Ok(opened) => {
            extract_array_mut!(pairing, u8, pairing_len).copy_from_slice(&opened.pairing(&secrets));
            OPENED
        }
        Err(RecordError::Missing) => 1,
        Err(RecordError::Mac) => 2,
        Err(RecordError::Malformed) => 3,
    }
}

/// Builds the Bonsai key of the account whose seed is `seed`, on Testnet when `testnet` is set
/// and on Mainnet otherwise, which takes seconds. Writes the record to store to `record` and the
/// public key then `s` to `pairing`. Returns 0, or -1 when the seed or a buffer is unusable.
#[no_mangle]
pub unsafe extern "C" fn zcash_hw_key_build(
    seed: PtrBytes,
    seed_len: u32,
    testnet: bool,
    record: PtrBytes,
    record_len: u32,
    pairing: PtrBytes,
    pairing_len: u32,
) -> i32 {
    if seed.is_null()
        || record.is_null()
        || pairing.is_null()
        || record_len as usize != RECORD_BYTES
        || pairing_len as usize != PAIRING_BYTES
    {
        return UNUSABLE;
    }
    let network = if testnet {
        Network::TestNetwork
    } else {
        Network::MainNetwork
    };
    let Ok(secrets) = secrets(extract_array!(seed, u8, seed_len), network) else {
        return UNUSABLE;
    };
    let (built, bytes) = Record::create(&secrets);
    extract_array_mut!(record, u8, record_len).copy_from_slice(&bytes);
    extract_array_mut!(pairing, u8, pairing_len).copy_from_slice(&built.pairing(&secrets));
    OPENED
}

/// `network` as the hardware wallet key's crate has it, which takes another release of Common.
fn network_type(network: Network) -> NetworkType {
    match network {
        Network::MainNetwork => NetworkType::Main,
        Network::TestNetwork => NetworkType::Test,
    }
}

/// The secrets of account 0 on `network` of the wallet whose seed is `seed`.
fn secrets(seed: &[u8], network: Network) -> Result<Secrets, String> {
    Secrets::from_seed(seed, network_type(network))
}

/// Whether a `zcash-pczt` payload is a hardware wallet key request rather than a PCZT.
pub(super) fn handles(data: &[u8]) -> bool {
    data.starts_with(wire::MAGIC)
}

/// Checks a request against `account`'s viewing key in `ufvk`, the hex key of its vault, if it has
/// one, and the keys kept from unlock or from turning on Testnet, all on `network`, without the
/// seed. Only account 0 has the hardware wallet key, and only once unlock loaded it. Requests come
/// by QR only: over USB the device signs on a task with a smaller stack than the signer needs.
/// Refuses a review that the screen can't lay out in full, such as one with a memo of 300 line
/// feeds. The device signs only what passed this, which its caller keeps the SigHash of.
pub(super) fn check(
    data: &[u8],
    ufvk: &str,
    vault_key: Option<&str>,
    account: u32,
    over_usb: bool,
    network: Network,
) -> Result<Review, ZcashError> {
    if over_usb {
        return Err(refused(
            "hardware wallet key requests are only supported over QR",
        ));
    }
    let pairing = pairing(network).filter(|_| account == 0).ok_or_else(|| {
        refused("only Zcash account 0 has a hardware wallet key, and passphrase wallets have none")
    })?;
    let keys = keys(ufvk, &pairing, network)
        .ok_or_else(|| refused("the account has no Orchard viewing key"))?;
    let coin_keys = StoredKeys {
        ufvk: UnifiedFullViewingKey::decode(&network, ufvk).ok(),
        vault: vault_key
            .and_then(|key| hex::decode(key).ok())
            .and_then(|key| key.try_into().ok()),
    };
    let review = review::check(&keys, &coin_keys, data).map_err(refused)?;
    let coins = review.coins.iter().map(|coins| coins.address.as_str());
    let coins = coins.chain(review.made.iter().map(recipient));
    let (orchard, inputs) = (review.orchard_inputs.len(), review.inputs.len());
    let network_row = match network {
        Network::MainNetwork => 0,
        Network::TestNetwork => items(&["Testnet"]),
    };
    if network_row + height(coins, orchard, inputs, &review.outputs) > MAX_HEIGHT {
        return Err(refused("the review is too long for the screen"));
    }
    Ok(review)
}

/// The keys of the account on `network` whose viewing key is `ufvk` and whose key's `pairing`
/// the device keeps, if it has an Orchard viewing key.
fn keys(ufvk: &str, pairing: &[u8; PAIRING_BYTES], network: Network) -> Option<Keys> {
    let ufvk = UnifiedFullViewingKey::decode(&network, ufvk).ok()?;
    Keys::new(&ufvk.orchard()?.to_bytes(), pairing, network_type(network))
}

/// The keys of the wallet's transparent coins that the device has without the seed.
struct StoredKeys {
    /// The account's viewing key.
    ufvk: Option<UnifiedFullViewingKey>,
    /// The key of its vault, the PQ transparent receiver 0.
    vault: Option<[u8; VAULT_KEY_BYTES]>,
}

impl CoinKeys for StoredKeys {
    fn transparent(&self, internal: bool, index: u32) -> Option<[u8; 33]> {
        let scope = match internal {
            true => TransparentKeyScope::INTERNAL,
            false => TransparentKeyScope::EXTERNAL,
        };
        let index = NonHardenedChildIndex::from_index(index)?;
        let account = self.ufvk.as_ref()?.transparent()?;
        let key = account.derive_address_pubkey(scope, index).ok()?;
        Some(key.serialize())
    }

    fn vault(&self, index: u32) -> Option<[u8; VAULT_KEY_BYTES]> {
        self.vault.filter(|_| index == 0)
    }
}

/// The keys of account 0's transparent coins on `network`, from the seed.
struct SeedKeys<'a> {
    seed: &'a [u8],
    network: Network,
    /// The key of the vault, once it's needed.
    vault: OnceCell<Option<SigningKey>>,
}

impl SeedKeys<'_> {
    /// The BIP 44 path of a transparent key.
    fn path(&self, internal: bool, index: u32) -> String {
        let coin_type = self.network.coin_type();
        format!("m/44'/{coin_type}'/0'/{}/{index}", u8::from(internal))
    }

    /// The key of the vault.
    fn vault_key(&self) -> Option<&SigningKey> {
        let network = match self.network {
            Network::MainNetwork => VaultNetwork::Main,
            Network::TestNetwork => VaultNetwork::Test,
        };
        let derive = || derive_regular_key(self.seed, network, 0, 0).ok();
        self.vault.get_or_init(derive).as_ref()
    }
}

impl CoinKeys for SeedKeys<'_> {
    fn transparent(&self, internal: bool, index: u32) -> Option<[u8; 33]> {
        let key = get_public_key_by_seed(self.seed, &self.path(internal, index)).ok()?;
        Some(key.serialize())
    }

    fn vault(&self, index: u32) -> Option<[u8; VAULT_KEY_BYTES]> {
        let key = self.vault_key().filter(|_| index == 0)?;
        Some(key.public_key())
    }
}

impl CoinSigner for SeedKeys<'_> {
    fn sign_transparent(&self, internal: bool, index: u32, digest: [u8; 32]) -> Option<Vec<u8>> {
        let mut key = get_private_key_by_seed(self.seed, &self.path(internal, index)).ok()?;
        let (secp, digest) = (Secp256k1::signing_only(), Message::from_digest(digest));
        // Each try fits with a chance of about a half.
        let signature = (0u8..=u8::MAX)
            .map(|attempt| secp.sign_ecdsa_with_noncedata(&digest, &key, &[attempt; 32]))
            .map(|signature| signature.serialize_der())
            .find(|signature| signature.len() == TRANSPARENT_SIGNATURE_BYTES);
        // secp256k1's `SecretKey` has no `Zeroize`, so wipe this copy by hand.
        key.non_secure_erase();
        signature.map(|signature| signature.to_vec())
    }

    // The signer needs much of the stack, so nothing else of the answer shares its frame.
    #[inline(never)]
    fn sign_vault(&self, index: u32, digest: &[u8; 32]) -> Option<Vec<u8>> {
        let key = self.vault_key().filter(|_| index == 0)?;
        Some(key.sign(digest, SIGNING_CONTEXT).ok()?.to_vec())
    }
}

/// What the hardware wallet key adds to `old`, the check of the scanned address `text` against
/// the account's viewing key `ufvk`, which only knows the old addresses. An address that isn't
/// one of those may be a new one, which the device checks with the viewing key it derives from
/// its own public key. `None` when `old` stands, as it does for a wallet without the key.
pub(super) fn verify_address(
    ufvk: &str,
    text: &str,
    old: &VerificationResult,
) -> Option<ZcashAddressVerification> {
    let pairing = pairing(Network::MainNetwork)?;
    match old {
        VerificationResult::Owned => Some(ZcashAddressVerification::ZcashOldAddressOwned),
        VerificationResult::NotOwned => {
            let new = new_ufvk(ufvk, &keys(ufvk, &pairing, Network::MainNetwork)?)?;
            (address_verification::verify(&MainNetwork, &new, text) == VerificationResult::Owned)
                .then_some(ZcashAddressVerification::ZcashAddressOwned)
        }
        _ => None,
    }
}

/// `ufvk` with the viewing key of the new addresses in place of the one of the old ones.
fn new_ufvk(ufvk: &str, keys: &Keys) -> Option<String> {
    let (network, revision, ufvk) = Ufvk::decode(ufvk).ok()?;
    let items = ufvk.items_as_parsed().iter().map(|item| match item {
        Uitem::Data(Fvk::Orchard(_)) => Uitem::Data(Fvk::Orchard(keys.new_viewing_key())),
        other => other.clone(),
    });
    let new = Ufvk::try_from_items(revision, items.collect()).ok()?;
    Some(new.encode(&network))
}

/// An upper bound on the height in pixels of a review that lists transparent coins at the
/// addresses in `coins`, `orchard` old Orchard notes, `inputs` Ironwood ones and `outputs`, as
/// `bonsai::height` is of a transparent Bonsai payment's. It has up to three amounts above them,
/// none longer than the largest one.
fn height<'a>(
    coins: impl Iterator<Item = &'a str>,
    orchard: usize,
    inputs: usize,
    outputs: &[ReviewedOutput],
) -> usize {
    let amount = zec(u64::MAX);
    let spent = |notes| core::iter::repeat(1).take(notes);
    let made = outputs
        .iter()
        .map(|output| output_lines(recipient(output), output.memo.as_deref()));
    items(&[amount.as_str(); 3])
        + section(coins.map(|address| output_lines(address, None)))
        + section(spent(orchard))
        + section(spent(inputs).chain(made))
}

/// The value of those of `outputs` that are change, or of those that aren't. `None` if it
/// overflows.
fn total<'a>(outputs: impl Iterator<Item = &'a ReviewedOutput>, change: bool) -> Option<u64> {
    let values = outputs.filter(|output| output.change == change);
    values
        .map(|output| output.value)
        .try_fold(0u64, u64::checked_add)
}

/// What the screen shows for the recipient of `output`. An internal address means nothing to
/// the user.
fn recipient(output: &ReviewedOutput) -> &str {
    output.address.as_deref().unwrap_or("<internal-address>")
}

/// `output` as the screen lists it.
fn listed(output: &ReviewedOutput) -> ParsedTo {
    ParsedTo::new(
        recipient(output).to_owned(),
        zec(output.value),
        output.value,
        output.change,
        false,
        output.memo.clone(),
        output.mine,
    )
}

/// The request in the form of the Zcash transaction screen, once [`check`] passed it with the
/// SigHash `checked`. A transaction lists the notes it spends and every shielded output under
/// Ironwood, and the transparent coins that it spends and makes under Transparent. Its amount is
/// what addresses get or, if none does, what its coins add to the wallet's shielded balance. A key
/// switch also says how much stays in the wallet, and lists the old Orchard notes it spends under
/// Orchard.
pub(super) fn display(
    data: &[u8],
    ufvk: &str,
    vault_key: Option<&str>,
    checked: &[u8; 32],
    network: Network,
) -> Result<DisplayPczt, ZcashError> {
    if app_zcash::vote::handles(data) {
        let vote = app_zcash::vote::check(data, network, 0, false)?;
        if &vote.fingerprint() != checked {
            return Err(refused("Voting delegation changed after review"));
        }
        let mut display = DisplayPczt::from(&ParsedPczt::new(
            None,
            None,
            None,
            String::new(),
            String::new(),
            false,
        ));
        display.vote_round = convert_c_char(hex::encode(vote.round()));
        display.vote_authority = convert_c_char(hex::encode(vote.authority()));
        return Ok(display);
    }
    let review = check(data, ufvk, vault_key, 0, false, network)?;
    if review.sighash != *checked {
        return Err(refused("the transaction isn't the one that was checked"));
    }
    let spent = |inputs: &[u64]| {
        let notes = inputs.iter();
        notes
            .map(|&value| ParsedFrom::new(None, zec(value), value, true))
            .collect()
    };
    let orchard = (!review.orchard_inputs.is_empty())
        .then(|| ParsedOrchard::new(spent(&review.orchard_inputs), Vec::new()));
    let coins = (!review.coins.is_empty() || review.made.is_some()).then(|| {
        let from = review.coins.iter().map(|coins| {
            let address = Some(coins.address.clone());
            ParsedFrom::new(address, zec(coins.value), coins.value, true)
        });
        ParsedTransparent::new(from.collect(), review.made.iter().map(listed).collect())
    });
    let to = review.outputs.iter().map(listed).collect();
    let overflow = || refused("the transaction's outputs overflow");
    let paid = || review.outputs.iter().chain(&review.made);
    let sent = total(paid(), false).ok_or_else(overflow)?;
    let kept = total(review.outputs.iter(), true).ok_or_else(overflow)?;
    let amount = if paid().any(|output| !output.change) {
        zec(sent)
    } else if !review.coins.is_empty() {
        zec(kept)
    } else {
        String::new()
    };
    let mut display = DisplayPczt::from(&ParsedPczt::new(
        coins,
        orchard,
        Some(ParsedOrchard::new(spent(&review.inputs), to)),
        amount,
        zec(review.fee),
        false,
    ));
    if review.is_key_switch() {
        display.kept_value = convert_c_char(zec(kept));
    }
    Ok(display)
}

/// Checks the request again with `seed` and approves its transaction, if that's still the one
/// with the SigHash `checked`, which the screen showed. Restores the Bonsai key from the stored
/// record, or rebuilds it and stores the new record when the stored one fails. Only Mainnet's key
/// has a stored record, so each Testnet answer rebuilds the key, which takes about 6 s. A key
/// switch's proof takes about two minutes.
pub(super) fn sign(
    data: &[u8],
    checked: &[u8; 32],
    account: u32,
    seed: &[u8],
    over_usb: bool,
    network: Network,
) -> Result<Vec<u8>, ZcashError> {
    if app_zcash::vote::handles(data) {
        return app_zcash::vote::check(data, network, account, over_usb)?
            .sign(
                checked,
                seed,
                &secrets(seed, network)
                    .map_err(|_| refused("Invalid vote account"))?
                    .switched_viewing_key()
                    .ok_or_else(|| refused("Invalid switched key"))?,
            )
            .map(|sig| sig.to_vec());
    }
    if over_usb || account != 0 {
        return Err(refused(
            "only Zcash account 0 answers hardware wallet key requests",
        ));
    }
    let secrets = secrets(seed, network).map_err(|_| refused("the seed can't derive the key"))?;
    let mainnet = network == Network::MainNetwork;
    let mut stored = vec![0; RECORD_BYTES];
    // A record that can't be read stays zero, which fails its check and is rebuilt.
    if mainnet {
        read_record(&mut stored);
    }
    let coins = SeedKeys {
        seed,
        network,
        vault: OnceCell::new(),
    };
    let answer = review::answer(&secrets, &coins, &stored, data, checked, prover::prove);
    if let Some(rebuilt) = answer.rebuilt.filter(|_| mainnet) {
        // A failed write only costs the next signature a rebuild.
        write_record(&rebuilt.bytes);
    }
    answer.response.map_err(refused)
}

/// The public key then `s` of the current account's key on `network`, once unlock loaded them or
/// the user turned on Testnet. `None` for a passphrase wallet.
fn pairing(network: Network) -> Option<[u8; PAIRING_BYTES]> {
    #[cfg(not(test))]
    // SAFETY: a non-null pairing points at the `PAIRING_BYTES` the C side keeps.
    return unsafe {
        let pairing = match network {
            Network::MainNetwork => GetCurrentAccountZcashHwKeyPairing(),
            Network::TestNetwork => GetCurrentZcashTestnetHwKeyPairing(),
        };
        (!pairing.is_null()).then(|| *pairing.cast::<[u8; PAIRING_BYTES]>())
    };
    #[cfg(test)]
    tests::PAIRING
        .get()
        .filter(|_| network == Network::MainNetwork)
}

/// Reads the current account's stored record into `record`.
fn read_record(record: &mut [u8]) {
    #[cfg(not(test))]
    unsafe {
        ReadCurrentZcashHwKeyRecord(record.as_mut_ptr(), record.len() as u32);
    }
    #[cfg(test)]
    let _ = record;
}

/// Replaces the current account's stored record with `record`.
fn write_record(record: &[u8]) {
    #[cfg(not(test))]
    unsafe {
        WriteCurrentZcashHwKeyRecord(record.as_ptr(), record.len() as u32);
    }
    #[cfg(test)]
    let _ = record;
}

/// A refused request.
fn refused(why: impl Into<String>) -> ZcashError {
    ZcashError::InvalidDataError(format!("hardware wallet key: {}", why.into()))
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::zcash::verify_zcash_address;
    use app_zcash::get_address;
    use core::cell::Cell;
    use keystore::algorithms::zcash::derive_ufvk;
    use zcash_vendor::{
        zcash_address::unified::{self, Receiver},
        zcash_protocol::consensus::NetworkType,
    };

    std::thread_local! {
        /// The current account's pairing in this test.
        pub(super) static PAIRING: Cell<Option<[u8; PAIRING_BYTES]>> = const { Cell::new(None) };
    }

    /// Wallet 7's new external addresses 0 and 5, its new internal address 0 and its old
    /// external address 0, as the wallet library derives them.
    const NEW_0: &str =
        "1e19c14bc18f74497c1ec489375aed04b7ac59f7d9d51be1137c70ba27df8988f157dadbad67dc82992bb7";
    const NEW_5: &str =
        "226b8f213cb7723c1c7d92414b7682c65bb34302a958971fdd1122e8dae6a05770c70869b51d29dc4d8c8d";
    const NEW_CHANGE: &str =
        "223281c0f3e54abec0b28903d336e3f8dd32a6e68416593a08bca5bed17c3ed264e50d40b503ee4eff2b29";
    const OLD_0: &str =
        "f5520a1777474e15757f4a8cbb6b84bf926e24e8c12eda940a9cc69b99fc06cc84e87d0949cb12e2221019";
    /// Wallet 9's new external address 0.
    const THEIRS_0: &str =
        "4b3051e165f23453b07631e9c9a6b659da031c945e1e0eb2ec78733500bbf6a51e3a789e25cac92ce78f1d";

    /// The unified address with these receivers.
    fn address(receivers: Vec<Receiver>) -> String {
        let items = receivers.into_iter().map(Uitem::Data).collect();
        unified::Address::try_from_items(unified::Revision::R0, items)
            .unwrap()
            .encode(&NetworkType::Main)
    }

    /// The shielded receiver whose raw address is `raw` in hex.
    fn shielded(raw: &str) -> Receiver {
        Receiver::Orchard(hex::decode(raw).unwrap().try_into().unwrap())
    }

    /// The transparent receiver of `key`'s default address, which has index 0 here.
    fn transparent(key: &str) -> Receiver {
        let (_, _, address) =
            unified::Address::decode(&get_address(&MainNetwork, key).unwrap()).unwrap();
        let mut receivers = address.items().into_iter();
        receivers
            .find(|receiver| matches!(receiver, Receiver::P2pkh(_)))
            .unwrap()
    }

    /// A wallet with a hardware wallet key recognises the addresses of its new viewing key,
    /// which it derives from its own public key, and says when an address is an old one. Its
    /// change address, someone else's address and a new one with another index's transparent
    /// receiver aren't its own. A wallet without the key knows only the old addresses.
    #[test]
    fn checks_new_and_old_addresses() {
        let key = |seed: u8| derive_ufvk(&MainNetwork, &[seed; 32], "m/32'/133'/0'").unwrap();
        let (ours, theirs) = (key(7), key(9));
        let secrets = secrets(&[7; 32], Network::MainNetwork).unwrap();
        let pairing = Record::create(&secrets).0.pairing(&secrets);
        let check = |text: String| unsafe {
            let (key, text) = (convert_c_char(ours.clone()), convert_c_char(text));
            verify_zcash_address(key, core::ptr::null_mut(), text)
        };
        use ZcashAddressVerification::*;

        for (receivers, with_key, without_key) in [
            (
                vec![shielded(NEW_0)],
                ZcashAddressOwned,
                ZcashAddressNotOwned,
            ),
            (
                vec![shielded(NEW_5)],
                ZcashAddressOwned,
                ZcashAddressNotOwned,
            ),
            (
                vec![shielded(NEW_0), transparent(&ours)],
                ZcashAddressOwned,
                ZcashAddressNotOwned,
            ),
            (
                vec![shielded(NEW_5), transparent(&ours)],
                ZcashAddressNotOwned,
                ZcashAddressNotOwned,
            ),
            (
                vec![shielded(NEW_0), transparent(&theirs)],
                ZcashAddressNotOwned,
                ZcashAddressNotOwned,
            ),
            (
                vec![shielded(NEW_CHANGE)],
                ZcashAddressNotOwned,
                ZcashAddressNotOwned,
            ),
            (
                vec![shielded(OLD_0)],
                ZcashOldAddressOwned,
                ZcashAddressOwned,
            ),
            (
                vec![shielded(OLD_0), transparent(&ours)],
                ZcashOldAddressOwned,
                ZcashAddressOwned,
            ),
            (
                vec![shielded(THEIRS_0)],
                ZcashAddressNotOwned,
                ZcashAddressNotOwned,
            ),
        ] {
            let text = address(receivers);
            for (pairing, expected) in [(Some(pairing), with_key), (None, without_key)] {
                PAIRING.set(pairing);
                assert_eq!(check(text.clone()) as u32, expected as u32, "{text}");
            }
        }
    }

    /// The keys of the coins that the device knows without the seed are those it signs with.
    #[test]
    fn knows_its_coins_without_the_seed() {
        let seed = [7; 32];
        for (network, path) in [
            (Network::MainNetwork, "m/32'/133'/0'"),
            (Network::TestNetwork, "m/32'/1'/0'"),
        ] {
            let coins = SeedKeys {
                seed: &seed,
                network,
                vault: OnceCell::new(),
            };
            let ufvk = derive_ufvk(&network, &seed, path).unwrap();
            let stored = StoredKeys {
                ufvk: UnifiedFullViewingKey::decode(&network, &ufvk).ok(),
                vault: None,
            };
            for (internal, index) in [(false, 0), (false, 7), (true, 0), (true, 7)] {
                let key = coins.transparent(internal, index);
                assert!(key.is_some());
                assert_eq!(key, stored.transparent(internal, index));
            }
        }
    }

    /// An output of `value` to an address with this `memo`.
    fn output(value: u64, memo: Option<&str>) -> ReviewedOutput {
        ReviewedOutput {
            address: Some("u".repeat(141)),
            value,
            change: false,
            mine: false,
            memo: memo.map(Into::into),
        }
    }

    /// The screen lays out a transaction with a full memo to each of two recipients or to a hybrid
    /// address, a key switch of 40 notes and coins from 40 transparent addresses. A memo of 300
    /// line feeds is refused, and so are 38 recipients.
    #[test]
    fn bounds_the_review() {
        let height = |notes: (usize, usize), outputs: &[ReviewedOutput]| {
            height(core::iter::empty(), notes.0, notes.1, outputs)
        };
        let words = "a ".repeat(256);
        let feeds = "\n".repeat(300);
        assert!(height((0, 2), &[output(1, Some(&words)), output(1, Some(&words))]) <= MAX_HEIGHT);
        assert!(height((20, 20), &[output(1, None), output(1, None)]) <= MAX_HEIGHT);
        assert!(height((0, 2), &[output(1, Some(&feeds))]) > MAX_HEIGHT);
        let many: Vec<_> = (0..38).map(|_| output(1, None)).collect();
        assert!(height((0, 2), &many) > MAX_HEIGHT);
        let mut hybrid = output(1, Some(&words));
        let bech32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l".repeat(82);
        hybrid.address = Some(bech32[..2_622].into());
        assert!(height((0, 5), &[hybrid, output(1, None)]) <= MAX_HEIGHT);
        let address = "t".repeat(35);
        let coins = core::iter::repeat(address.as_str()).take(40);
        assert!(super::height(coins, 0, 2, &[output(1, None)]) <= MAX_HEIGHT);
    }

    /// What goes to an address, even one of the wallet's own, is sent, and only change is kept.
    #[test]
    fn tells_what_is_sent_from_what_is_kept() {
        let mut mine = output(20, None);
        mine.mine = true;
        let mut change = output(300, None);
        change.change = true;
        let outputs = [output(1, None), mine, change];
        assert_eq!(total(outputs.iter(), false), Some(21));
        assert_eq!(total(outputs.iter(), true), Some(300));
        let overflows = [output(u64::MAX, None), output(1, None)];
        assert_eq!(total(overflows.iter(), false), None);
    }
}

#[cfg(test)]
#[test]
fn voting_review_and_signature_bind_the_same_qr() {
    let network = Network::TestNetwork;
    let data = *include_bytes!("vote-test.bin");
    let checked = app_zcash::vote::check(&data, network, 0, false)
        .unwrap()
        .fingerprint();
    let request = app_zcash::vote::check(&data, network, 0, false).unwrap();
    assert_eq!(request.round(), &data[264..296]);
    assert_eq!(request.authority(), &data[232..264]);
    let shown = display(&data, "", None, &checked, network).unwrap();
    assert!(shown.ironwood.is_null());
    assert!(!shown.vote_round.is_null());
    assert!(!shown.vote_authority.is_null());
    let seed = [7; 64];
    assert_eq!(
        sign(&data, &checked, 0, &seed, false, network)
            .unwrap()
            .len(),
        64
    );
    assert!(sign(&data, &checked, 1, &seed, false, network).is_err());
    assert!(sign(&data, &checked, 0, &seed, true, network).is_err());
    assert!(sign(&data, &checked, 0, &seed, false, Network::MainNetwork).is_err());
    for offset in [8, 40, 72, 232, 264, 329, 361, 393, 1116] {
        let mut changed = data;
        changed[offset] ^= 1;
        assert!(display(&changed, "", None, &checked, network).is_err());
        assert!(sign(&changed, &checked, 0, &seed, false, network).is_err());
    }

    // The substituted nullifier comes from a funded switched receipt in the
    // same test account. Even a fresh review cannot authorize it.
    let mut payment = data;
    payment[329..361].copy_from_slice(&[
        225, 182, 74, 84, 175, 23, 213, 181, 4, 20, 121, 144, 60, 133, 3, 121, 244, 86, 57, 66,
        246, 165, 55, 163, 60, 79, 158, 38, 52, 119, 234, 6,
    ]);
    let reviewed = app_zcash::vote::check(&payment, network, 0, false)
        .unwrap()
        .fingerprint();
    assert!(sign(&payment, &reviewed, 0, &seed, false, network).is_err());
    for offset in [8, 40, 72, 232, 264, 329, 361] {
        let mut changed = data;
        changed[offset] ^= 1;
        if let Ok(v) = app_zcash::vote::check(&changed, network, 0, false) {
            assert!(sign(&changed, &v.fingerprint(), 0, &seed, false, network).is_err());
        }
    }
}

#[cfg(test)]
#[test]
#[ignore = "requires a simulator voting request"]
fn simulator_vote_request() {
    let path = std::env::var("TX1_REQUEST").unwrap();
    let data = std::fs::read(&path).unwrap();
    let network = Network::TestNetwork;
    let checked = app_zcash::vote::check(&data, network, 0, false)
        .unwrap()
        .fingerprint();
    let shown = display(&data, "", None, &checked, network).unwrap();
    assert!(!shown.vote_round.is_null() && !shown.vote_authority.is_null());
    let reply = sign(&data, &checked, 0, &[7; 64], false, network).unwrap();
    std::fs::write(alloc::format!("{path}.reply"), reply).unwrap();
}
