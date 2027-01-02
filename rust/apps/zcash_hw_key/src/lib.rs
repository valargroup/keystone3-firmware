//! The Keystone side of the hardware wallet key switch.
//!
//! A hardware wallet can't make the Ironwood JoinSplit ZKP, which needs `sk`. So its new
//! addresses commit to a Bonsai Lite key, whose signature spends their notes. A key switch
//! moves the notes at its old addresses to a new one, and then it signs each payment with
//! that key. The device derives the key from its seed, and with it `s`, the secret that the
//! trapdoor `r` of each key switch's key commitment comes from ([`Secrets`]).
//!
//! Building that key takes about 6 s on a Keystone, nearly all of it the top tree's
//! leaves. So the device builds it once and stores its public part, MAC'd under a key from
//! the seed ([`Record`]). Unlock and each payment read that record back and check its MAC
//! before using it. A record that fails is rebuilt from the seed and never used.
//!
//! A request carries each JoinSplit's full notes and who the new ones are for ([`wire`]), and the
//! transparent coins that a payment spends or makes ([`coins`]). The device builds the transaction
//! from them, shows what it spends and where its value goes, and approves the SigHash it computed
//! itself ([`review`]). A wallet that doesn't have the device's keys yet gets them with the answer
//! to a key switch, and builds the same transaction.

#![no_std]

extern crate alloc;

pub mod coins;
mod hybrid;
mod record;
pub mod review;
mod secrets;
mod tx;
pub mod wire;

pub use record::{signing_key, Rebuilt, Record, RecordError, PAIRING_BYTES, RECORD_BYTES};
pub use secrets::Secrets;
pub use zcash_protocol::consensus::NetworkType;
