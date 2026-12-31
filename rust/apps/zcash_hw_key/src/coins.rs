//! The transparent coins that a payment spends or makes: ordinary ones, and PQ transparent ones
//! at the wallet's vault.

use alloc::{string::String, vec::Vec};

use transparent::{
    pq::{single_key, ParameterSet},
    util::hash160,
};
use zcash_address::{
    unified::{self, pq_lookup, Container, PqReceiver, PqScheme},
    ConversionError, ToAddress, TryFromAddress, ZcashAddress,
};
use zcash_protocol::consensus::NetworkType;

use crate::{secrets::NETWORK, wire::CoinKey};

pub use transparent::pq::output::SIGNING_CONTEXT;

/// The bytes of the public key of a PQ transparent address.
pub const VAULT_KEY_BYTES: usize = ParameterSet::Bonsai.public_key_bytes();

/// The hash type byte that ends the signature of an ordinary coin. It covers the whole
/// transaction.
const SIGHASH_ALL: u8 = 1;

/// The length of the script that spends an ordinary coin, which the fee counts.
const P2PKH_SCRIPT_BYTES: usize = 107;

/// The typecode of a unified address's hybrid shielded receiver.
const HYBRID_RECEIVER: u32 = 5;

/// The public keys of the wallet's transparent coins, or `None` for one that the device can't
/// tell.
pub trait CoinKeys {
    /// The compressed key at `change/index` below the account's BIP 44 key, where change is 1 for
    /// `internal`.
    fn transparent(&self, internal: bool, index: u32) -> Option<[u8; 33]>;
    /// The Bonsai key of the PQ transparent receiver `index`.
    fn vault(&self, index: u32) -> Option<[u8; VAULT_KEY_BYTES]>;
}

/// Signs for the wallet's transparent coins.
pub trait CoinSigner: CoinKeys {
    /// A DER signature over `digest` by the key of [`CoinKeys::transparent`]. It has to be 71
    /// bytes long, as about half of all are, since the fee counts that length.
    fn sign_transparent(&self, internal: bool, index: u32, digest: [u8; 32]) -> Option<Vec<u8>>;
    /// A Bonsai signature over `digest` with [`SIGNING_CONTEXT`] by the key of
    /// [`CoinKeys::vault`].
    fn sign_vault(&self, index: u32, digest: &[u8; 32]) -> Option<Vec<u8>>;
}

/// What an output on the transparent side pays, and what spending it takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lock {
    /// The hash of a public key.
    P2pkh([u8; 20]),
    /// The hash of a script.
    P2sh([u8; 20]),
    /// What a PQ transparent receiver for Bonsai commits to.
    Pq([u8; 32]),
}

impl Lock {
    /// The lock of the wallet's own coins at `key`.
    pub(crate) fn of(keys: &dyn CoinKeys, key: CoinKey) -> Option<Self> {
        Some(match key {
            CoinKey::Transparent { internal, index } => {
                Self::P2pkh(hash160::hash(&keys.transparent(internal, index)?))
            }
            CoinKey::Vault(index) => {
                let key = keys.vault(index)?;
                Self::Pq(single_key::commitment(ParameterSet::Bonsai, &key).ok()?)
            }
        })
    }

    /// The lock that a payment to the address `text` makes, and the address as the screen shows
    /// it. Refuses one on another network, and what [`TryFromAddress`] does.
    pub(crate) fn entered(text: &str) -> Result<(Self, String), &'static str> {
        let address = ZcashAddress::try_from_encoded(text);
        let address = address.map_err(|_| "a transparent output pays an invalid address")?;
        let shown = address.encode();
        let lock = address.convert_if_network(NETWORK).map_err(|e| match e {
            ConversionError::IncorrectNetwork { .. } => {
                "an output pays an address on another network"
            }
            ConversionError::User(why) => why,
            ConversionError::Unsupported(_) => "an output pays an address that isn't transparent",
        })?;
        Ok((lock, shown))
    }

    /// The address that the screen shows for it.
    pub(crate) fn address(&self) -> String {
        match *self {
            Self::P2pkh(hash) => ZcashAddress::from_transparent_p2pkh(NETWORK, hash).encode(),
            Self::P2sh(hash) => ZcashAddress::from_transparent_p2sh(NETWORK, hash).encode(),
            Self::Pq(commitment) => {
                pq_lookup::encode(NETWORK, PqReceiver::new(PqScheme::Bonsai, commitment))
            }
        }
    }

    /// Whether it's a PQ transparent one.
    pub(crate) fn is_pq(&self) -> bool {
        matches!(self, Self::Pq(_))
    }

    /// How a transaction has it: the format, scheme and commitment of a PQ transparent output, or
    /// the length and the bytes of the script of an ordinary one.
    pub(crate) fn encode(&self) -> Vec<u8> {
        match self {
            // DUP HASH160 <hash> EQUALVERIFY CHECKSIG
            Self::P2pkh(hash) => [&[25, 0x76, 0xa9, 20][..], hash, &[0x88, 0xac]].concat(),
            // HASH160 <hash> EQUAL
            Self::P2sh(hash) => [&[23, 0xa9, 20][..], hash, &[0x87]].concat(),
            Self::Pq(commitment) => [&[0, PqScheme::Bonsai.byte()][..], commitment].concat(),
        }
    }
}

impl TryFromAddress for Lock {
    type Error = &'static str;

    fn try_from_transparent_p2pkh(
        _: NetworkType,
        hash: [u8; 20],
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Self::P2pkh(hash))
    }

    fn try_from_transparent_p2sh(
        _: NetworkType,
        hash: [u8; 20],
    ) -> Result<Self, ConversionError<Self::Error>> {
        Ok(Self::P2sh(hash))
    }

    /// Takes the PQ transparent receiver, or else the ordinary one. Refuses an address with an
    /// Ironwood receiver, since paying another one would make the payment public, and one that
    /// expires.
    fn try_from_unified(
        _: NetworkType,
        address: unified::Address,
    ) -> Result<Self, ConversionError<Self::Error>> {
        let refused = |why| Err(ConversionError::User(why));
        let mut lock = None;
        for item in address.items_as_parsed() {
            match item {
                unified::Uitem::Metadata(item) if item.typecode().is_must_understand() => {
                    return refused("addresses that expire aren't supported")
                }
                unified::Uitem::Data(
                    unified::Receiver::Orchard(_)
                    | unified::Receiver::Unknown {
                        typecode: HYBRID_RECEIVER,
                        ..
                    },
                ) => return refused("a transparent output pays a shielded address"),
                unified::Uitem::Data(unified::Receiver::PqTransparent(to)) => {
                    if to.scheme() != PqScheme::Bonsai {
                        return refused("an output pays an address of an unknown kind");
                    }
                    lock = Some(Self::Pq(*to.commitment()))
                }
                unified::Uitem::Data(unified::Receiver::P2pkh(hash)) => {
                    lock = lock.or(Some(Self::P2pkh(*hash)))
                }
                unified::Uitem::Data(unified::Receiver::P2sh(hash)) => {
                    lock = lock.or(Some(Self::P2sh(*hash)))
                }
                _ => (),
            }
        }
        lock.map_or_else(
            || refused("an output pays an address without a transparent receiver"),
            Ok,
        )
    }
}

/// The script that spends a coin at `key`, whose signature hash is `digest`.
pub(crate) fn sign(
    signer: &dyn CoinSigner,
    key: CoinKey,
    digest: &[u8; 32],
) -> Result<Vec<u8>, &'static str> {
    let failed = "a transparent coin wasn't signed";
    match key {
        CoinKey::Transparent { internal, index } => {
            let mut signature =
                (signer.sign_transparent(internal, index, *digest)).ok_or(failed)?;
            signature.push(SIGHASH_ALL);
            let key = signer.transparent(internal, index).ok_or(failed)?;
            let script = [push(&signature), push(&key)].concat();
            (script.len() == P2PKH_SCRIPT_BYTES)
                .then_some(script)
                .ok_or(failed)
        }
        CoinKey::Vault(index) => {
            let signature = signer.sign_vault(index, digest).ok_or(failed)?;
            let key = signer.vault(index).ok_or(failed)?;
            let body = single_key::body(ParameterSet::Bonsai, &key).map_err(|_| failed)?;
            Ok([push(&signature), push(&body.0)].concat())
        }
    }
}

/// The length of the script that [`sign`] makes for a coin at `key`.
pub(crate) fn script_bytes(key: CoinKey) -> usize {
    match key {
        CoinKey::Transparent { .. } => P2PKH_SCRIPT_BYTES,
        // Two pushes, with a three-byte prefix and a one-byte one.
        CoinKey::Vault(_) => 3 + ParameterSet::Bonsai.signature_bytes() + 1 + VAULT_KEY_BYTES + 2,
    }
}

/// The shortest script that pushes `bytes`, of which there are between 2 and 65,535.
fn push(bytes: &[u8]) -> Vec<u8> {
    let length = bytes.len();
    let prefix = match length {
        ..=0x4b => &[length as u8][..],
        0x4c..=0xff => &[0x4c, length as u8],
        _ => &[0x4d, length as u8, (length >> 8) as u8],
    };
    [prefix, bytes].concat()
}
