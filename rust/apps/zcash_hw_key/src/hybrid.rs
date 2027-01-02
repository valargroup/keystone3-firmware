//! Outputs to hybrid addresses. Such an address has an ML-KEM key too, and the key that encrypts
//! a note to it comes from both ECDH and ML-KEM. So nobody reads the note later with a quantum
//! computer that breaks ECDH.
//!
//! The device has no ML-KEM. The wallet sends the note's key, and the payload that carries the
//! ML-KEM ciphertext by its hash. The device makes everything else from the note, so who is paid
//! and how much is still what it shows. It can't tell whether the recipient can derive that key.
//! But it encrypts the key to the sender, so the wallet's viewing key recovers the note in any
//! case.

use alloc::vec::Vec;

use chacha20poly1305::{aead::AeadInOut, ChaCha20Poly1305, KeyInit};
use orchard::{
    bundle::commitments::OpaquePayloadHash,
    keys::OutgoingViewingKey,
    note_encryption::{IronwoodDomain, IronwoodNoteEncryption},
    Address, Note,
};
use zcash_address::unified;
use zcash_note_encryption::Domain;

use crate::tx::{hash, Output};

/// The typecode of a hybrid receiver.
pub(crate) const TYPECODE: u32 = 5;

/// The only scheme that is defined: the receiver has the ML-KEM-1024 key itself.
const INLINE_ML_KEM_1024: u8 = 0;

/// What the keys of these outputs are for.
const CONTEXT: &[u8] = b"ironwood-joinsplit-hybrid-mlkem1024-kemeleon-poc1";

/// The Ironwood address in a hybrid one with these `items`. A hybrid address has no others.
pub(crate) fn receiver(items: &[unified::Uitem<unified::Receiver>]) -> Option<Address> {
    let [unified::Uitem::Data(unified::Receiver::Unknown { typecode, data })] = items else {
        return None;
    };
    let (ironwood, rest) = data.split_first_chunk()?;
    (*typecode == TYPECODE && rest.first() == Some(&INLINE_ML_KEM_1024))
        .then(|| Address::from_raw_address_bytes(ironwood).into())
        .flatten()
}

/// Encrypts `note` and `memo` with `note_key`, and that key with one that `ovk` gives, as Common's
/// `hybrid::delivery` does.
pub(crate) fn encrypt(
    ovk: &OutgoingViewingKey,
    note: &Note,
    memo: &[u8; 512],
    note_key: &[u8; 32],
    payload: OpaquePayloadHash,
) -> Output {
    let cmx = IronwoodDomain::cmstar(note).to_bytes();
    let epk = IronwoodDomain::epk_bytes(IronwoodNoteEncryption::new(None, *note, *memo).epk()).0;
    let rho = note.rho().to_bytes();
    let ock = hash(b"Zcash_IrnJSplOck", &[ovk.as_ref(), &rho, &cmx, &epk]);
    let context = hash(b"ZcashIwDlvHybCtx", &[CONTEXT]);
    let ock = hash(b"ZcashIwDlvHybOck", &[&ock, payload.as_bytes(), &context]);
    let recipient = note.recipient().to_raw_address_bytes();
    Output {
        cmx,
        epk,
        enc: seal(
            note_key,
            &IronwoodDomain::note_plaintext_bytes(note, memo).0,
        ),
        out: seal(&ock, &[&recipient[11..], note_key].concat()),
        payload,
    }
}

/// `plaintext` under ChaCha20-Poly1305 with a `key` that encrypts nothing else, and its tag.
fn seal(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let mut sealed = plaintext.to_vec();
    ChaCha20Poly1305::new(key.into())
        .encrypt_in_place(&[0; 12].into(), &[], &mut sealed)
        .expect("a note is short");
    sealed
}
