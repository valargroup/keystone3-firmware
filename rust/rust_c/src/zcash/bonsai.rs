//! Bonsai Regtest signing and key requests travel in a `zcash-pczt` UR, so they use
//! the cypherpunk Zcash review and signing screens. The check, parse and sign calls hand
//! a payload that starts with [`Request::MAGIC`] or [`KeyRequest::MAGIC`] to these
//! helpers, which decode it again at each step.

use super::structs::DisplayPczt;
use crate::common::utils::convert_c_char;
use alloc::{format, string::String, string::ToString, vec, vec::Vec};
use app_zcash::{
    errors::ZcashError,
    pczt::structs::{ParsedPczt, ParsedTo, ParsedTransparent},
};
use bitcoin::secp256k1::{Message, Secp256k1};
use keystone_bonsai_regtest_signer::{Error, KeyRequest, LegacyKeys, Request, Reviewed};
use keystore::algorithms::secp256k1::{get_private_key_by_seed, get_public_key_by_seed};

/// The CBOR budget of a `zcash-pczt` UR, which bounds both the request and the reply.
const TRANSPORT_CAPACITY: usize = 32 * 1024;

/// Whether a `zcash-pczt` payload is a Bonsai request rather than a PCZT.
pub(super) fn handles(data: &[u8]) -> bool {
    data.starts_with(Request::MAGIC) || data.starts_with(KeyRequest::MAGIC)
}

/// Checks the request against the device's current Zcash account, whose seed
/// fingerprint is `wallet`, without the seed.
pub(super) fn check(data: &[u8], wallet: &[u8; 32], account: u32) -> Result<(), ZcashError> {
    if data.starts_with(KeyRequest::MAGIC) {
        key_request(data, wallet, account).map(|_| ())
    } else {
        review(data, wallet, account).map(|_| ())
    }
}

/// The request in the form of the Zcash transaction screen. A payment lists every
/// output under "To", with the wallet's change tagged; signing refuses if the seed
/// doesn't own it. A key request fills only [`DisplayPczt::bonsai_keys`].
pub(super) fn display(
    data: &[u8],
    wallet: &[u8; 32],
    account: u32,
) -> Result<DisplayPczt, ZcashError> {
    if data.starts_with(KeyRequest::MAGIC) {
        let request = key_request(data, wallet, account)?;
        let last = request.start + request.count - 1;
        let mut display = DisplayPczt::from(&ParsedPczt::new(
            None,
            None,
            None,
            String::new(),
            String::new(),
            false,
        ));
        display.bonsai_keys = convert_c_char(format!(
            "Share the public keys of receivers {} to {last} of account {} with the wallet.",
            request.start, request.account
        ));
        return Ok(display);
    }
    let reviewed = review(data, wallet, account)?;
    let review = reviewed.review();
    let to = review
        .outputs
        .iter()
        .map(|output| {
            ParsedTo::new(
                output.address.clone(),
                zec(output.amount_zat),
                output.amount_zat,
                output.change,
                false,
                None,
                false,
            )
        })
        .collect();
    let sent = review
        .outputs
        .iter()
        .filter(|output| !output.change)
        .map(|output| output.amount_zat)
        .sum();
    Ok(DisplayPczt::from(&ParsedPczt::new(
        Some(ParsedTransparent::new(vec![], to)),
        None,
        None,
        zec(sent),
        zec(review.fee_zat),
        false,
    )))
}

/// Checks the request again and answers it with `seed`: a signed PCZT for a payment, or
/// the public keys for a key request.
pub(super) fn sign(
    data: &[u8],
    wallet: &[u8; 32],
    account: u32,
    seed: &[u8],
) -> Result<Vec<u8>, ZcashError> {
    if data.starts_with(KeyRequest::MAGIC) {
        return key_request(data, wallet, account)?
            .derive(seed)
            .map_err(refused);
    }
    review(data, wallet, account)?
        .sign(seed, &mut SeedKeys(seed))
        .map_err(refused)
}

/// Decodes a payment and reviews it for `account`.
fn review(data: &[u8], wallet: &[u8; 32], account: u32) -> Result<Reviewed, ZcashError> {
    let request = Request::decode(data).map_err(refused)?;
    if request.account != account {
        return Err(refused(Error::Key));
    }
    request.review(wallet, TRANSPORT_CAPACITY).map_err(refused)
}

/// Decodes a key request and checks it for `account`.
fn key_request(data: &[u8], wallet: &[u8; 32], account: u32) -> Result<KeyRequest, ZcashError> {
    let request = KeyRequest::decode(data).map_err(refused)?;
    if request.account != account {
        return Err(refused(Error::Key));
    }
    request.check(wallet).map_err(refused)?;
    Ok(request)
}

/// Legacy keys derived by the keystore, which owns the firmware's secp256k1.
struct SeedKeys<'a>(&'a [u8]);

impl LegacyKeys for SeedKeys<'_> {
    fn public_key(&mut self, path: &str) -> Option<[u8; 33]> {
        get_public_key_by_seed(self.0, &path.to_string())
            .ok()
            .map(|key| key.serialize())
    }

    fn sign(&mut self, path: &str, digest: [u8; 32]) -> Option<Vec<u8>> {
        let key = get_private_key_by_seed(self.0, &path.to_string()).ok()?;
        let signature = Secp256k1::signing_only().sign_ecdsa(&Message::from_digest(digest), &key);
        Some(signature.serialize_der().to_vec())
    }
}

/// Formats zatoshis as ZEC without rounding, dropping trailing zeros.
fn zec(zat: u64) -> String {
    let fraction = format!("{:08}", zat % 100_000_000);
    let fraction = fraction.trim_end_matches('0');
    if fraction.is_empty() {
        format!("{} ZEC", zat / 100_000_000)
    } else {
        format!("{}.{fraction} ZEC", zat / 100_000_000)
    }
}

/// Reports a refused request through the screens' error path.
fn refused(error: Error) -> ZcashError {
    ZcashError::InvalidPczt(format!("Bonsai request refused: {error:?}"))
}

#[cfg(test)]
mod tests {
    use super::zec;

    #[test]
    fn formats_zatoshis_exactly() {
        assert_eq!(zec(0), "0 ZEC");
        assert_eq!(zec(53_000), "0.00053 ZEC");
        assert_eq!(zec(3_847_000), "0.03847 ZEC");
        assert_eq!(zec(2_100_000_000_000_001), "21000000.00000001 ZEC");
    }
}
