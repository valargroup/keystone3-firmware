//! The key switch authorization statement as a Keystone proves it: orchard's circuit, which
//! `tools/port.py` copies into `ksa/`, synthesized from `sk` on the device and proved with
//! the key on the SD card.

use alloc::{format, string::String, vec::Vec};

use ff::PrimeField;
use halo2_proofs::{
    circuit::AssignedCell,
    plonk::{evaluate_columns_vartime, synthesize_selected_advice, AdviceSelection, Circuit, ConstraintSystem},
};
use orchard::{
    hardware_wallet::{KeyCommitment, KeyCommitmentExtra, KeyCommitmentTrapdoor},
    keys::{FullViewingKey, SpendingKey},
};
use pasta_curves::pallas;

use crate::hinoki_prover::DeviceKey;

#[allow(dead_code, clippy::all)]
mod circuit;
#[allow(dead_code, clippy::all)]
mod keys;
#[allow(dead_code, clippy::all)]
mod pinned;
#[allow(dead_code, clippy::all)]
mod prf_expand;

use self::pinned::{spend_auth_generator, KEY_DIGEST, TRANSCRIPT_DOMAIN};
pub(crate) use self::pinned::{FRAMES_FILE_DIGEST, KEY_FILE_DIGEST};

type Fp = pallas::Base;
type Scalar = pallas::Scalar;
type Cell = AssignedCell<Fp, Fp>;

// orchard's `hardware_wallet` and `note` constants, which it keeps to the crate.
const KEY_BYTES: usize = 32;
const KEY_COMMITMENT_EXTRA_BYTES: usize = 32;
const COMMITMENT_DOMAIN: u8 = 0xfe;
const PRF_EXPAND_PERSONALIZATION: &[u8; 16] = b"Zcash_ExpandSeed";

/// The byte length of the message a key switch authorization proof signs.
pub const MESSAGE_BYTES: usize = 32;

/// The statement's key as the device loaded it from the card.
pub struct Key(DeviceKey);

impl Key {
    /// Decodes the key from `zstd`, the card's key file, and checks that it is the statement's.
    pub fn decode(zstd: &[u8]) -> Result<Self, String> {
        let mut decoder = ruzstd::decoding::FrameDecoder::new();
        decoder
            .init(zstd)
            .map_err(|err| format!("the key file is not one zstd frame: {err:?}"))?;
        // The frame header carries the key's size, about 0.6 MB.
        let mut raw = alloc::vec![0; decoder.content_size() as usize];
        let written = decoder
            .decode_all(zstd, &mut raw)
            .map_err(|err| format!("the key file's zstd frame does not decode: {err:?}"))?;
        if written != raw.len() {
            return Err("the key file's zstd frame is short".into());
        }
        drop(decoder);
        let key = DeviceKey::from_bytes(&raw, TRANSCRIPT_DOMAIN).ok_or("the key does not decode")?;
        if key.key_digest() != KEY_DIGEST {
            return Err("the key on the card is not the key switch authorization key".into());
        }
        Ok(Self(key))
    }
}

/// What the prover reads: the statement's public inputs, its BLAKE2b inputs and its advice.
pub(crate) struct Witness {
    pub(crate) instance: Vec<Vec<Fp>>,
    pub(crate) bits: Vec<bool>,
    selection: AdviceSelection,
    advice: Vec<Fp>,
}

impl Witness {
    /// Synthesizes the witness for `sk`'s keys and `extra` under `trapdoor`, signing
    /// `message`, as orchard's `KeySwitchAuthKey::prove` does, keeping only the advice
    /// cells `key` reads.
    pub(crate) fn synthesize(
        key: &Key,
        sk: &SpendingKey,
        extra: &KeyCommitmentExtra,
        trapdoor: &KeyCommitmentTrapdoor,
        message: &[u8; MESSAGE_BYTES],
    ) -> Result<Self, String> {
        let fvk = FullViewingKey::from(sk);
        let commitment = KeyCommitment::derive(&fvk, extra, trapdoor);
        let instance = instance(&commitment, message);
        let rows = key.0.rows();
        let (cells, reads) = key.0.advice_cells();
        let selection = AdviceSelection::new(rows, cells, reads);
        let mut cs = ConstraintSystem::default();
        let config = circuit::KeySwitchAuth::configure(&mut cs);
        let assigned = synthesize_selected_advice(
            rows.trailing_zeros(),
            &circuit::KeySwitchAuth::new(sk, extra, trapdoor),
            &instance_refs(&instance),
            config,
            cs.constants,
            cs.num_advice_columns,
            key.0.usable_rows_end(),
            &selection,
        )
        .map_err(|err| format!("witness synthesis failed: {err}"))?;
        let [advice] = evaluate_columns_vartime(alloc::vec![assigned])
            .try_into()
            .expect("one column of selected advice");
        // halo2_gadgets' `message_bits` of each BLAKE2b input: least significant bit first.
        let bits = preimages(sk, &fvk, extra, trapdoor)
            .iter()
            .flatten()
            .flat_map(|byte| (0..u8::BITS).map(move |bit| byte >> bit & 1 != 0))
            .collect();
        Ok(Self {
            instance,
            bits,
            selection,
            advice,
        })
    }

    /// Proves the statement from this witness with `key`. The advice goes once the prover
    /// has built its own witness from it.
    pub(crate) fn prove(self, key: &Key) -> Result<Vec<u8>, String> {
        let Self {
            instance,
            bits,
            selection,
            advice,
        } = self;
        let proof = key.0.prove_with_advice(&instance_refs(&instance), &bits, move |cell| {
            advice[selection.rank(cell).expect("the key reads only the cells it selects")]
        })?;
        Ok(proof.to_bytes())
    }
}

#[cfg(test)]
impl Witness {
    /// The advice in the order the prover reads it: the host's advice tape.
    pub(crate) fn tape(&self, key: &Key) -> Vec<Fp> {
        // Without its randomness the prover stops once it has read the advice.
        let tape = core::cell::RefCell::new(Vec::new());
        let _ = key.0.prove_with_advice(&instance_refs(&self.instance), &self.bits, |cell| {
            let value = self.advice[self.selection.rank(cell).expect("a selected cell")];
            tape.borrow_mut().push(value);
            value
        });
        tape.into_inner()
    }
}

/// The inputs of the statement's BLAKE2b calls, in synthesis order: orchard's
/// `key_switch_authorization::preimages`.
fn preimages(
    sk: &SpendingKey,
    fvk: &FullViewingKey,
    extra: &KeyCommitmentExtra,
    trapdoor: &KeyCommitmentTrapdoor,
) -> [Vec<u8>; 4] {
    let key_derivation = |domain| [sk.to_bytes().as_slice(), &[domain]].concat();
    [
        key_derivation(prf_expand::ASK_DOMAIN),
        key_derivation(prf_expand::NK_DOMAIN),
        key_derivation(prf_expand::LEGACY_RIVK_DOMAIN),
        [
            trapdoor.to_bytes().as_slice(),
            &[COMMITMENT_DOMAIN],
            &fvk.to_bytes(),
            &extra.to_bytes(),
        ]
        .concat(),
    ]
}

/// The public columns, the commitment's words then the message's: orchard's
/// `key_switch_authorization::instance`.
fn instance(commitment: &KeyCommitment, message: &[u8; MESSAGE_BYTES]) -> Vec<Vec<Fp>> {
    let commitment = commitment
        .to_bytes()
        .as_chunks::<8>()
        .0
        .iter()
        .map(|word| Fp::from(u64::from_le_bytes(*word)))
        .collect();
    let message = message
        .as_chunks::<16>()
        .0
        .iter()
        .map(|word| Fp::from_u128(u128::from_le_bytes(*word)))
        .collect();
    alloc::vec![commitment, message]
}

/// Borrows each public column as Hinoki takes it.
fn instance_refs(instance: &[Vec<Fp>]) -> Vec<&[Fp]> {
    instance.iter().map(Vec::as_slice).collect()
}
