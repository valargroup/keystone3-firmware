//! The Keystone side of the hardware wallet key switch.
//!
//! A hardware wallet can't make the Ironwood JoinSplit ZKP, which needs `sk`. So once per
//! wallet it moves spending authority from `sk` to a W375 Bonsai key in a key switch, and
//! then signs each payment with that key. The device derives the key from its seed, and with
//! it `s`, the secret that the trapdoor `r` of the key commitment the switch registers comes
//! from ([`Secrets`]).
//!
//! Building the W375 key takes about 6 s on a Keystone, nearly all of it the top tree's
//! leaves. So the device builds it once and stores its public part, MAC'd under a key from
//! the seed ([`Record`]). Unlock and each payment read that record back and check its MAC
//! before using it. A record that fails is rebuilt from the seed and never used.
//!
//! A payment request carries each JoinSplit's full notes ([`wire`]). The device rebuilds the
//! transaction from them, shows what it spends and where its value goes, and signs the
//! SigHash it computed itself ([`review`]).

#![no_std]

extern crate alloc;

mod record;
pub mod review;
mod secrets;
mod tx;
pub mod wire;

pub use record::{signing_key, Rebuilt, Record, RecordError, PAIRING_BYTES, RECORD_BYTES};
pub use secrets::{Secrets, COIN_TYPE};
