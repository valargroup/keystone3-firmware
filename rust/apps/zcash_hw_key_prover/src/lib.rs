//! The Keystone's prover for the hardware wallet key switch.
//!
//! A key switch needs a key switch authorization proof: that the device knows the `sk` behind
//! the wallet's key commitment. The device makes it itself, with orchard's
//! `hardware_wallet::device`: it synthesizes the statement's witness from `sk` with the circuit
//! a phone runs, then proves it with Hinoki's low-memory prover from the statement's key, which
//! orchard ships and the firmware carries in flash. This crate lends the prover the device's
//! random number generator, heap and assembly multiplies. The proof is the one orchard's
//! `KeySwitchAuthKey::prove` makes with the same randomness, and a phone verifies it with
//! orchard.

#![no_std]

extern crate alloc;

mod hinoki;
mod schedule;

use alloc::{format, string::String, vec::Vec};
use core::cell::Cell;

use orchard::hardware_wallet::device::{Device, KeySwitchDeviceKey, FRAMES, KEY};
/// The orchard types [`prove`] takes.
pub use orchard::{
    hardware_wallet::{KeyCommitmentExtra, KeyCommitmentTrapdoor},
    keys::SpendingKey,
};

/// The byte length of the message a key switch authorization proof signs.
pub const MESSAGE_BYTES: usize = 32;

/// What the prover takes from the device around it.
#[derive(Clone, Copy)]
pub struct Platform {
    /// Fills a buffer from the device's random number generator, or returns `false` when it
    /// can't, which fails the proof: it never falls back to a fixed or weaker seed.
    pub fill_random: fn(&mut [u8]) -> bool,
    /// The largest block the heap can allocate now, for BitZ's row-image cache. Return 0 to
    /// take no more than the prover needs.
    pub largest_free_block: fn() -> usize,
    /// A millisecond clock, for the step times.
    pub now_ms: fn() -> u64,
    /// Runs `job` to completion on a stack for witness synthesis, and returns the bytes of
    /// that stack it used. Synthesis took 49 KB of stack on a Mac and proving 17 KB, and the
    /// Keystone bench measured the prover at 43 KB on the device, so synthesis needs a deeper
    /// stack than the prover's 64 KB.
    pub run_deep: fn(job: &mut dyn FnMut()) -> usize,
}

impl Platform {
    fn largest_free_block(&self) -> usize {
        (self.largest_free_block)()
    }
}

/// The platform of the proof that is running.
struct Running(Cell<Option<Platform>>);

// SAFETY: one prover runs at a time, on one task (see `prove`).
unsafe impl Sync for Running {}

static RUNNING: Running = Running(Cell::new(None));

/// The platform of the proof that is running.
fn platform() -> Platform {
    RUNNING.0.get().expect("a key switch proof is running")
}

/// A key switch authorization proof, and what the device spent on it.
pub struct Proved {
    /// The proof, as orchard's `KeySwitchAuthProof::as_bytes`.
    pub proof: Vec<u8>,
    /// Each step's time in milliseconds and synthesis's stack, as `name=value` pairs for the
    /// device log.
    pub trace: String,
}

/// Proves that this device knows `sk`, whose keys and `extra` open the wallet's key
/// commitment under `trapdoor`, signing `message`: orchard's `KeySwitchAuthKey::prove`. The
/// proof's seeds come from `platform`'s random number generator.
///
/// One proof runs at a time, on one task: the prover's hooks keep their state in statics.
pub fn prove(
    platform: Platform,
    sk: &SpendingKey,
    extra: &KeyCommitmentExtra,
    trapdoor: &KeyCommitmentTrapdoor,
    message: &[u8; MESSAGE_BYTES],
) -> Result<Proved, String> {
    if RUNNING.0.replace(Some(platform)).is_some() {
        return Err("a key switch proof is already running".into());
    }
    let result = prove_running(sk, extra, trapdoor, message);
    schedule::clear();
    RUNNING.0.set(None);
    result
}

fn prove_running(
    sk: &SpendingKey,
    extra: &KeyCommitmentExtra,
    trapdoor: &KeyCommitmentTrapdoor,
    message: &[u8; MESSAGE_BYTES],
) -> Result<Proved, String> {
    let platform = platform();
    let start = (platform.now_ms)();
    schedule::load(FRAMES).ok_or("the schedule frames file is malformed")?;
    let key = KeySwitchDeviceKey::decode(KEY)?;
    let loaded = (platform.now_ms)();

    let mut witness = None;
    let synthesis_stack = (platform.run_deep)(&mut || {
        witness = Some(key.synthesize(sk, extra, trapdoor, message));
    });
    let witness = witness.ok_or("witness synthesis did not run")??;
    let synthesized = (platform.now_ms)();

    let device = Device {
        fill_random: platform.fill_random,
        image_cache_buffers: hinoki::image_cache_buffers,
        schedule_frame: schedule::with_schedule_frame,
    };
    let proof = witness.prove(&key, device)?;
    let end = (platform.now_ms)();

    let trace = format!(
        "proof_bytes={} total_ms={} load_ms={} synthesis_ms={} prove_ms={} \
         synthesis_stack_bytes={synthesis_stack}",
        proof.len(),
        end - start,
        loaded - start,
        synthesized - loaded,
        end - synthesized,
    );
    Ok(Proved { proof, trace })
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::{sync::OnceLock, time::Instant};

    use super::*;

    /// Milliseconds since the first call.
    fn now_ms() -> u64 {
        static START: OnceLock<Instant> = OnceLock::new();
        START.get_or_init(Instant::now).elapsed().as_millis() as u64
    }

    /// The host's random number generator, as a device's would be.
    fn fill_random(seed: &mut [u8]) -> bool {
        getrandom::fill(seed).is_ok()
    }

    /// The phone's verifier accepts the device's proof, and without randomness there is no
    /// proof, not one from a fixed seed.
    #[test]
    fn proves_what_orchard_verifies() {
        let sk = SpendingKey::from_bytes([7; 32]).expect("a valid spending key");
        let extra = KeyCommitmentExtra::from_bytes([9; 32]);
        let trapdoor = KeyCommitmentTrapdoor::from_spending_key(&sk);
        let message = [3; MESSAGE_BYTES];
        let platform = Platform {
            fill_random,
            largest_free_block: || 0,
            now_ms,
            run_deep: |job| {
                job();
                0
            },
        };

        let proved = prove(platform, &sk, &extra, &trapdoor, &message).expect("a proof");
        std::eprintln!("{}", proved.trace);
        let commitment = orchard::hardware_wallet::KeyCommitment::derive(
            &orchard::keys::FullViewingKey::from(&sk),
            &extra,
            &trapdoor,
        );
        let verifier = orchard::circuit::KeySwitchAuthKey::new().expect("the phone's key");
        let proof = orchard::circuit::KeySwitchAuthProof::from_bytes(proved.proof);
        assert!(verifier.verify(&commitment, &message, &proof));

        let platform = Platform {
            fill_random: |_| false,
            ..platform
        };
        assert!(prove(platform, &sk, &extra, &trapdoor, &message).is_err());
    }
}
