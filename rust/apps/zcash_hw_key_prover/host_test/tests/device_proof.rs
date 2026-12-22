//! The device's key switch prover against the phone's verifier.

use std::{sync::OnceLock, time::Instant};

use app_zcash_hw_key_prover::{
    prove, KeyCommitmentExtra, KeyCommitmentTrapdoor, Platform, SpendingKey, MESSAGE_BYTES,
};
use orchard::{
    circuit::{KeySwitchAuthKey, KeySwitchAuthProof},
    hardware_wallet::KeyCommitment,
    keys::FullViewingKey,
};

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
    let extra = KeyCommitmentExtra::from_bytes([9; 36]);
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
    eprintln!("{}", proved.trace);
    let commitment = KeyCommitment::derive(&FullViewingKey::from(&sk), &extra, &trapdoor);
    let verifier = KeySwitchAuthKey::new().expect("the phone's key");
    let proof = KeySwitchAuthProof::from_bytes(proved.proof);
    assert!(verifier.verify(&commitment, &message, &proof));

    let platform = Platform {
        fill_random: |_| false,
        ..platform
    };
    assert!(prove(platform, &sk, &extra, &trapdoor, &message).is_err());
}
