//! The stored record of the hardware wallet key switch's W375 key. At unlock the device
//! checks the record against its seed and keeps the values it hands the phone at pairing.
//! When the record is missing or fails its MAC the device builds a new one and stores it.

use crate::common::types::PtrBytes;
use crate::{extract_array, extract_array_mut};
use app_zcash_hw_key::{Record, RecordError, Secrets, PAIRING_BYTES, RECORD_BYTES};

/// The record passed and `pairing` holds the public key then `r`.
const OPENED: i32 = 0;
/// A null pointer, a buffer of the wrong size, or a seed the device can't derive from.
const UNUSABLE: i32 = -1;

/// Checks the record in `record` against the account whose seed is `seed`. When it passes,
/// writes the public key then the commitment trapdoor `r` to `pairing` and returns 0.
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
    let Ok(secrets) = Secrets::from_seed(extract_array!(seed, u8, seed_len)) else {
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

/// Builds the W375 key of the account whose seed is `seed`, which takes seconds, and writes
/// the record to store to `record` and the public key then `r` to `pairing`. Returns 0, or -1
/// when the seed or a buffer is unusable.
#[no_mangle]
pub unsafe extern "C" fn zcash_hw_key_build(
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
    let Ok(secrets) = Secrets::from_seed(extract_array!(seed, u8, seed_len)) else {
        return UNUSABLE;
    };
    let (built, bytes) = Record::create(&secrets);
    extract_array_mut!(record, u8, record_len).copy_from_slice(&bytes);
    extract_array_mut!(pairing, u8, pairing_len).copy_from_slice(&built.pairing(&secrets));
    OPENED
}
