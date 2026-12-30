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
    pczt::structs::{ParsedFrom, ParsedOrchard, ParsedPczt, ParsedTo},
};
use app_zcash_hw_key::{
    review::{self, Keys, Review, ReviewedOutput},
    wire, Record, RecordError, Secrets, PAIRING_BYTES, RECORD_BYTES,
};
use zcash_vendor::{
    zcash_address::unified::{Container, Encoding, Fvk, Ufvk, Uitem},
    zcash_keys::keys::UnifiedFullViewingKey,
    zcash_protocol::consensus::{MainNetwork, Network, Parameters},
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

/// The secrets of account 0 on `network` of the wallet whose seed is `seed`.
fn secrets(seed: &[u8], network: Network) -> Result<Secrets, String> {
    Secrets::from_seed(seed, network.network_type())
}

/// Whether a `zcash-pczt` payload is a hardware wallet key request rather than a PCZT.
pub(super) fn handles(data: &[u8]) -> bool {
    data.starts_with(wire::MAGIC)
}

/// Checks a request against `account`'s viewing key in `ufvk` and the keys kept from unlock, or
/// from turning on Testnet, both on `network`, without the seed. Only account 0 has the key, and
/// only once unlock loaded it.
/// Requests come by QR only: over USB the device signs on a task with a smaller stack than
/// the signer needs. Refuses a review that the screen can't lay out in full, such as one
/// with a memo of 300 line feeds. The device signs only what passed this, which its caller keeps
/// the SigHash of.
pub(super) fn check(
    data: &[u8],
    ufvk: &str,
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
    let review = review::check(&keys, data).map_err(refused)?;
    let (orchard, inputs) = (review.orchard_inputs.len(), review.inputs.len());
    let network_row = match network {
        Network::MainNetwork => 0,
        Network::TestNetwork => items(&["Testnet"]),
    };
    if network_row + height(orchard, inputs, &review.outputs) > MAX_HEIGHT {
        return Err(refused("the review is too long for the screen"));
    }
    Ok(review)
}

/// The keys of the account on `network` whose viewing key is `ufvk` and whose key's `pairing`
/// the device keeps, if it has an Orchard viewing key.
fn keys(ufvk: &str, pairing: &[u8; PAIRING_BYTES], network: Network) -> Option<Keys> {
    let ufvk = UnifiedFullViewingKey::decode(&network, ufvk).ok()?;
    Keys::new(&ufvk.orchard()?.to_bytes(), pairing, network.network_type())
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

/// An upper bound on the height in pixels of a review that lists `orchard` old Orchard notes,
/// `inputs` Ironwood ones and `outputs`, as `bonsai::height` is of a transparent Bonsai
/// payment's. It has up to three amounts above them, none longer than the largest one.
fn height(orchard: usize, inputs: usize, outputs: &[ReviewedOutput]) -> usize {
    let amount = zec(u64::MAX);
    let spent = |notes| core::iter::repeat(1).take(notes);
    let made = outputs
        .iter()
        .map(|output| output_lines(recipient(output), output.memo.as_deref()));
    items(&[amount.as_str(); 3]) + section(spent(orchard)) + section(spent(inputs).chain(made))
}

/// What `outputs` send to addresses, and what they keep in the wallet as change. `None` if the
/// values overflow.
fn totals(outputs: &[ReviewedOutput]) -> Option<(u64, u64)> {
    let total = |change: bool| {
        let outputs = outputs.iter();
        let values = outputs.filter(|output| output.address.is_none() == change);
        values
            .map(|output| output.value)
            .try_fold(0u64, u64::checked_add)
    };
    Some((total(false)?, total(true)?))
}

/// What the screen shows for the recipient of `output`. An internal address means nothing to
/// the user.
fn recipient(output: &ReviewedOutput) -> &str {
    output.address.as_deref().unwrap_or("<internal-address>")
}

/// The request in the form of the Zcash transaction screen, once [`check`] passed it with the
/// SigHash `checked`. A transaction lists the notes it spends and every output under Ironwood.
/// A key switch also says how much stays in the wallet, and lists the old Orchard notes it
/// spends under Orchard.
pub(super) fn display(
    data: &[u8],
    ufvk: &str,
    checked: &[u8; 32],
    network: Network,
) -> Result<DisplayPczt, ZcashError> {
    let review = check(data, ufvk, 0, false, network)?;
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
    let to = review
        .outputs
        .iter()
        .map(|output| {
            ParsedTo::new(
                recipient(output).to_owned(),
                zec(output.value),
                output.value,
                output.address.is_none(),
                false,
                output.memo.clone(),
                output.mine,
            )
        })
        .collect();
    let (sent, kept) =
        totals(&review.outputs).ok_or_else(|| refused("the transaction's outputs overflow"))?;
    let pays = review.outputs.iter().any(|output| output.address.is_some());
    let mut display = DisplayPczt::from(&ParsedPczt::new(
        None,
        orchard,
        Some(ParsedOrchard::new(spent(&review.inputs), to)),
        if pays { zec(sent) } else { String::new() },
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
    let answer = review::answer(&secrets, &stored, data, checked, prover::prove);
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

    /// An output of `value` to an address with this `memo`.
    fn output(value: u64, memo: Option<&str>) -> ReviewedOutput {
        ReviewedOutput {
            address: Some("u".repeat(141)),
            value,
            mine: false,
            memo: memo.map(Into::into),
        }
    }

    /// The screen lays out a transaction with a full memo to each of two recipients, and a key
    /// switch of 40 notes. A memo of 300 line feeds is refused, and so are 24 recipients.
    #[test]
    fn bounds_the_review() {
        let words = "a ".repeat(256);
        let feeds = "\n".repeat(300);
        assert!(height(0, 2, &[output(1, Some(&words)), output(1, Some(&words))]) <= MAX_HEIGHT);
        assert!(height(20, 20, &[output(1, None), output(1, None)]) <= MAX_HEIGHT);
        assert!(height(0, 2, &[output(1, Some(&feeds))]) > MAX_HEIGHT);
        let many: Vec<_> = (0..24).map(|_| output(1, None)).collect();
        assert!(height(0, 2, &many) > MAX_HEIGHT);
    }

    /// What goes to an address, even one of the wallet's own, is sent, and only change is kept.
    #[test]
    fn tells_what_is_sent_from_what_is_kept() {
        let mut mine = output(20, None);
        mine.mine = true;
        let mut change = output(300, None);
        change.address = None;
        assert_eq!(totals(&[output(1, None), mine, change]), Some((21, 300)));
        assert_eq!(totals(&[output(u64::MAX, None), output(1, None)]), None);
    }
}
