//! A Regtest Bonsai signing request travels in a `zcash-pczt` UR, so it uses the
//! cypherpunk Zcash review and signing screens. The check, parse and sign calls hand
//! a payload that starts with [`Request::MAGIC`] to these helpers.

use super::structs::DisplayPczt;
use alloc::{format, string::String, string::ToString, vec, vec::Vec};
use app_zcash::{
    errors::ZcashError,
    pczt::structs::{ParsedPczt, ParsedTo, ParsedTransparent},
};
use bitcoin::secp256k1::{Message, Secp256k1};
use keystone_bonsai_regtest_signer::{Error, LegacyKeys, Request, Reviewed};
use keystore::algorithms::secp256k1::{get_private_key_by_seed, get_public_key_by_seed};

/// The CBOR budget of a `zcash-pczt` UR, which bounds both the request and the reply.
const TRANSPORT_CAPACITY: usize = 32 * 1024;

/// Whether a `zcash-pczt` payload is a Bonsai signing request rather than a PCZT.
pub(super) fn is_request(data: &[u8]) -> bool {
    data.starts_with(Request::MAGIC)
}

/// Decodes and reviews the request for the device's current Zcash account, whose seed
/// fingerprint is `wallet`.
pub(super) fn review(data: &[u8], wallet: &[u8; 32], account: u32) -> Result<Reviewed, ZcashError> {
    let request = Request::decode(data).map_err(refused)?;
    if request.account != account {
        return Err(refused(Error::Key));
    }
    request.review(wallet, TRANSPORT_CAPACITY).map_err(refused)
}

/// The review in the form of the Zcash transaction screen. Every output is listed under
/// "To", with the wallet's change tagged; signing refuses if the seed doesn't own it.
pub(super) fn display(reviewed: &Reviewed) -> DisplayPczt {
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
    DisplayPczt::from(&ParsedPczt::new(
        Some(ParsedTransparent::new(vec![], to)),
        None,
        None,
        zec(sent),
        zec(review.fee_zat),
        false,
    ))
}

/// Reviews the request again and signs it with `seed`, returning the signed PCZT.
pub(super) fn sign(
    data: &[u8],
    wallet: &[u8; 32],
    account: u32,
    seed: &[u8],
) -> Result<Vec<u8>, ZcashError> {
    review(data, wallet, account)?
        .sign(seed, &mut SeedKeys(seed))
        .map_err(refused)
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
