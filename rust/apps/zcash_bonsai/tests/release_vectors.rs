//! release-testing-3: the Bonsai crate that this app resolves verifies the release's vector 130
//! and regenerates it from the fixture key.
//!
//! `release_vectors/` holds `pk.bin`, `130.msg` and `130.sig` copied byte for byte from
//! valargroup/bonsai `vectors/` at `54bf46204dba57f6b770d19ab0916c6980230eb1`
//! (`zpq-blake2-160` 0.4.0), the revision the release manifest names. CI checks the copies
//! against that revision.

const PUBLIC_KEY: &[u8] = include_bytes!("release_vectors/pk.bin");
const MESSAGE: &[u8] = include_bytes!("release_vectors/130.msg");
const SIGNATURE: &[u8] = include_bytes!("release_vectors/130.sig");

/// Fixture key 0 of the Bonsai repository's `ledger/src/fixture.rs`: the 40-byte secret, as
/// the two 20-byte secret inputs that `from_seeds` takes, and the public seed.
fn fixture_key() -> ([u8; 20], [u8; 20], [u8; 20]) {
    const ROLES: [u8; 3] = [5 ^ 0xc0, 6 ^ 0xc0, 7 ^ 0xc0];
    let iteration = 0u32.to_le_bytes();
    let block = |b: usize| {
        core::array::from_fn(|i| ROLES[b] ^ iteration[i % 4] ^ (i as u8).wrapping_mul(29))
    };
    (block(0), block(1), block(2))
}

#[test]
fn verifies_the_release_vector_130() {
    // Paired control: the crate accepts its own signature with its own key.
    let (first, second, public_seed) = fixture_key();
    let key = bonsai::SigningKey::from_seeds(bonsai::KeyMode::Regular, first, second, public_seed);
    assert!(bonsai::verify(
        &key.public_key(),
        MESSAGE,
        &key.sign(MESSAGE)
    ));
    assert!(
        bonsai::verify(PUBLIC_KEY, MESSAGE, SIGNATURE),
        "release-testing-3: the resolved crate rejects the release's vector 130"
    );
}

#[test]
fn regenerates_the_release_vector_130_from_the_fixture_key() {
    let (first, second, public_seed) = fixture_key();
    // Paired control: a public key starts with its public seed, whatever the hash.
    assert_eq!(public_seed[..], PUBLIC_KEY[..20], "the fixture key port");
    let key = bonsai::SigningKey::from_seeds(bonsai::KeyMode::Regular, first, second, public_seed);
    let public_key_matches = key.public_key()[..] == *PUBLIC_KEY;
    let signature_matches = key.sign(MESSAGE)[..] == *SIGNATURE;
    assert!(
        public_key_matches && signature_matches,
        "release-testing-3: the resolved crate's fixture key gives the release's public key: \
         {public_key_matches}, and its signature of message 130: {signature_matches}"
    );
}
