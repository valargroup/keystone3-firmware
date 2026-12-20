//! Signature schemes a hardware wallet could sign shielded spends with, timed for a design that
//! registers a batch of one-use keys once and signs each spend with the next one: Bonsai as Zakura
//! builds it (ZPQ-BLAKE2-160), ML-DSA-44 and SLH-DSA-SHA2-128f. Keygen is the time per key in a
//! batch, sign the time per spend.

#[cfg(feature = "extra-rows")]
use fips204::ml_dsa_44;
#[cfg(feature = "extra-rows")]
use fips205::slh_dsa_sha2_128f as slh;
#[cfg(feature = "extra-rows")]
use rand_core::{CryptoRng, RngCore};

use super::{seed, Bench, MESSAGE};

/// The context string Zcash signs transparent spends under, so the times match real signing.
const CONTEXT: &[u8] = b"ZcashT";

/// Bonsai (ZPQ-BLAKE2-160) with a regular key, as Zakura verifies it.
pub(crate) struct BonsaiBlake2;

impl Bench for BonsaiBlake2 {
    type SigningKey = zpq_blake2_160::SigningKey;
    type VerifyingKey = [u8; zpq_blake2_160::PUBLIC_KEY_BYTES];
    type Signature = [u8; zpq_blake2_160::SIGNATURE_BYTES];

    fn signature_bytes(&self) -> usize {
        zpq_blake2_160::SIGNATURE_BYTES
    }

    fn public_key_bytes(&self) -> usize {
        zpq_blake2_160::PUBLIC_KEY_BYTES
    }

    fn keygen(
        &self,
        iteration: u32,
        _now_ns: &mut dyn FnMut() -> u64,
    ) -> (Self::SigningKey, Self::VerifyingKey) {
        let mut secret = [0u8; 40];
        secret[..32].copy_from_slice(&seed(12, iteration));
        secret[32..].copy_from_slice(&seed(13, iteration)[..8]);
        let pk_seed = seed(14, iteration)[..20]
            .try_into()
            .expect("32 seed bytes hold 20");
        let key = zpq_blake2_160::SigningKey::from_seed(
            zpq_blake2_160::KeyMode::Regular,
            &mut secret,
            pk_seed,
        );
        let public = key.public_key();
        (key, public)
    }

    fn sign(&self, key: Self::SigningKey, _now_ns: &mut dyn FnMut() -> u64) -> Self::Signature {
        key.sign(&MESSAGE, CONTEXT)
            .expect("the context is shorter than Bonsai's limit")
    }

    fn verify(&self, key: &Self::VerifyingKey, signature: &Self::Signature) -> bool {
        zpq_blake2_160::verify(key, &MESSAGE, CONTEXT, signature)
    }
}

/// Bonsai's 128-bit W312 profile (see the `zpq_w312` crate), the one proposed for checking
/// inside the JoinSplit, with the same message and context as [`BonsaiBlake2`].
pub(crate) struct BonsaiW312;

impl Bench for BonsaiW312 {
    type SigningKey = zpq_w312::SigningKey;
    type VerifyingKey = [u8; zpq_w312::PUBLIC_KEY_BYTES];
    type Signature = [u8; zpq_w312::SIGNATURE_BYTES];

    fn signature_bytes(&self) -> usize {
        zpq_w312::SIGNATURE_BYTES
    }

    fn public_key_bytes(&self) -> usize {
        zpq_w312::PUBLIC_KEY_BYTES
    }

    fn keygen(
        &self,
        iteration: u32,
        _now_ns: &mut dyn FnMut() -> u64,
    ) -> (Self::SigningKey, Self::VerifyingKey) {
        let mut secret = seed(20, iteration);
        let pk_seed = seed(21, iteration)[..16]
            .try_into()
            .expect("32 seed bytes hold 16");
        let key = zpq_w312::SigningKey::from_seed(zpq_w312::KeyMode::Regular, &mut secret, pk_seed);
        let public = key.public_key();
        (key, public)
    }

    fn sign(&self, key: Self::SigningKey, _now_ns: &mut dyn FnMut() -> u64) -> Self::Signature {
        key.sign(&MESSAGE, CONTEXT)
            .expect("the context is shorter than Bonsai's limit")
    }

    fn verify(&self, key: &Self::VerifyingKey, signature: &Self::Signature) -> bool {
        zpq_w312::verify(key, &MESSAGE, CONTEXT, signature)
    }
}

#[cfg(feature = "extra-rows")]
/// ML-DSA-44 (FIPS 204) from a 32-byte seed, signing deterministically.
pub(crate) struct MlDsa44;

#[cfg(feature = "extra-rows")]
impl Bench for MlDsa44 {
    type SigningKey = ml_dsa_44::PrivateKey;
    type VerifyingKey = ml_dsa_44::PublicKey;
    type Signature = [u8; ml_dsa_44::SIG_LEN];

    fn signature_bytes(&self) -> usize {
        ml_dsa_44::SIG_LEN
    }

    fn public_key_bytes(&self) -> usize {
        ml_dsa_44::PK_LEN
    }

    fn keygen(
        &self,
        iteration: u32,
        _now_ns: &mut dyn FnMut() -> u64,
    ) -> (Self::SigningKey, Self::VerifyingKey) {
        use fips204::traits::KeyGen;
        let (public, key) = ml_dsa_44::KG::keygen_from_seed(&seed(15, iteration));
        (key, public)
    }

    fn sign(&self, key: Self::SigningKey, _now_ns: &mut dyn FnMut() -> u64) -> Self::Signature {
        use fips204::traits::Signer;
        // An all-zero seed is FIPS 204's deterministic signing.
        key.try_sign_with_seed(&[0; 32], &MESSAGE, CONTEXT)
            .expect("the context is shorter than 256 bytes")
    }

    fn verify(&self, key: &Self::VerifyingKey, signature: &Self::Signature) -> bool {
        use fips204::traits::Verifier;
        key.verify(&MESSAGE, signature, CONTEXT)
    }
}

#[cfg(feature = "extra-rows")]
/// SLH-DSA-SHA2-128f (FIPS 205) from fixed seeds, signing deterministically.
pub(crate) struct SlhDsa128f;

#[cfg(feature = "extra-rows")]
impl Bench for SlhDsa128f {
    type SigningKey = slh::PrivateKey;
    type VerifyingKey = slh::PublicKey;
    type Signature = [u8; slh::SIG_LEN];

    fn signature_bytes(&self) -> usize {
        slh::SIG_LEN
    }

    fn public_key_bytes(&self) -> usize {
        slh::PK_LEN
    }

    fn keygen(
        &self,
        iteration: u32,
        _now_ns: &mut dyn FnMut() -> u64,
    ) -> (Self::SigningKey, Self::VerifyingKey) {
        use fips205::traits::KeyGen;
        let part = |role| -> [u8; 16] {
            seed(role, iteration)[..16]
                .try_into()
                .expect("32 seed bytes hold 16")
        };
        let (public, key) = slh::KG::keygen_with_seeds(&part(17), &part(18), &part(19));
        (key, public)
    }

    fn sign(&self, key: Self::SigningKey, _now_ns: &mut dyn FnMut() -> u64) -> Self::Signature {
        use fips205::traits::Signer;
        // Unhedged signing uses no randomness; the generator only satisfies the signature.
        key.try_sign_with_rng(&mut Unused, &MESSAGE, CONTEXT, false)
            .expect("the context is shorter than 256 bytes")
    }

    fn verify(&self, key: &Self::VerifyingKey, signature: &Self::Signature) -> bool {
        use fips205::traits::Verifier;
        key.verify(&MESSAGE, signature, CONTEXT)
    }
}

#[cfg(feature = "extra-rows")]
/// A generator for SLH-DSA's unhedged signing, which never draws from it.
struct Unused;

#[cfg(feature = "extra-rows")]
impl RngCore for Unused {
    fn next_u32(&mut self) -> u32 {
        unreachable!("unhedged SLH-DSA signing draws no randomness")
    }

    fn next_u64(&mut self) -> u64 {
        unreachable!("unhedged SLH-DSA signing draws no randomness")
    }

    fn fill_bytes(&mut self, _dest: &mut [u8]) {
        unreachable!("unhedged SLH-DSA signing draws no randomness")
    }

    fn try_fill_bytes(&mut self, _dest: &mut [u8]) -> Result<(), rand_core::Error> {
        unreachable!("unhedged SLH-DSA signing draws no randomness")
    }
}

#[cfg(feature = "extra-rows")]
impl CryptoRng for Unused {}
