//! The device's answer to a wallet's request for Bonsai receiver keys.

use keystone_bonsai_regtest_signer::{Error, KeyReply, KeyRequest, Network};
use zip32::fingerprint::SeedFingerprint;

const SEED: [u8; 32] = [42; 32];

fn request(start: u32, count: u32) -> KeyRequest {
    KeyRequest {
        seed_fingerprint: SeedFingerprint::from_seed(&SEED).unwrap().to_bytes(),
        network: Network::Test,
        account: 0,
        start,
        count,
    }
}

#[test]
fn derives_the_requested_receivers() {
    let request = KeyRequest::decode(&request(3, 2).encode()).unwrap();
    let reply = KeyReply::decode(&request.derive(&SEED).unwrap()).unwrap();
    assert_eq!(reply.seed_fingerprint, request.seed_fingerprint);
    assert_eq!(reply.network, Network::Test);
    assert_eq!((reply.account, reply.start), (0, 3));
    let expected: Vec<Vec<u8>> = (3..5)
        .map(|index| {
            app_zcash_bonsai::provision(&SEED, Network::Test.into(), 0, index)
                .unwrap()
                .public_key
                .to_vec()
        })
        .collect();
    assert_eq!(reply.public_keys, expected);
}

#[test]
fn refuses_another_seed_and_bad_ranges() {
    assert_eq!(request(0, 1).derive(&[7; 32]).err(), Some(Error::Wallet));
    assert_eq!(request(0, 1).check(&[7; 32]), Err(Error::Wallet));
    let wallet = request(0, 1).seed_fingerprint;
    assert_eq!(request(0, 0).check(&wallet), Err(Error::Key));
    assert_eq!(
        request(0, KeyRequest::MAX_KEYS + 1).check(&wallet),
        Err(Error::Key)
    );
    assert_eq!(request(u32::MAX, 1).check(&wallet), Err(Error::Key));
    let mainnet = KeyRequest {
        network: Network::Main,
        ..request(0, 1)
    };
    assert_eq!(mainnet.check(&wallet), Err(Error::Key));
    let last = (1 << 31) - 2;
    assert_eq!(request(last, 1).check(&wallet), Ok(()));
    assert_eq!(request(last, 2).check(&wallet), Err(Error::Key));
    let mut bytes = request(0, 1).encode();
    bytes.push(0);
    assert!(KeyRequest::decode(&bytes).is_err());
}
