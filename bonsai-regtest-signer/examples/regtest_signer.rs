//! Host acceptance adapter for the wallet's disposable live-chain fixture.
//! The only seed this program can use is the public test vector keyed by starting height.
use keystone_bonsai_regtest_signer::{Change, LegacyKeys, Request};
use protocol::{consensus::BlockHeight, local_consensus::LocalNetwork};
use std::{fs, path::PathBuf};
use zip32::fingerprint::SeedFingerprint;

/// The fixture spends no legacy coins.
struct NoLegacyKeys;
impl LegacyKeys for NoLegacyKeys {
    fn public_key(&mut self, _: &str) -> Option<[u8; 33]> {
        None
    }
    fn sign(&mut self, _: &str, _: [u8; 32]) -> Option<Vec<u8>> {
        None
    }
}

fn main() {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .expect("wallet fixture directory"),
    );
    let start: u32 = fs::read_to_string(dir.join("start-height.txt"))
        .unwrap()
        .parse()
        .unwrap();
    let mut seed = [42; 32];
    seed[..4].copy_from_slice(&start.to_le_bytes());
    let wallet = SeedFingerprint::from_seed(&seed).unwrap().to_bytes();
    let request = fs::read(dir.join("request.pczt")).unwrap();
    let funding = fs::read(dir.join("funding.bin")).unwrap();
    let payment = Request {
        envelope: &request,
        funding_transactions: &[&funding],
        seed_fingerprint: wallet,
        account: 0,
        legacy_keys: &[],
        pq_keys: &[1],
        change: Some(Change {
            pq_output: 0,
            key_index: 2,
        }),
    };
    let early = Some(1.into());
    let later = Some(103.into());
    let net = LocalNetwork {
        overwinter: early,
        sapling: early,
        blossom: early,
        heartwood: early,
        canopy: early,
        nu5: early,
        nu6: later,
        nu6_1: later,
        nu6_2: later,
        nu6_3: later,
        nu7: later,
        nu8: later,
    };
    let reviewed = payment
        .review(&wallet, &net, BlockHeight::from_u32(start + 2), 16384)
        .expect("the device policy must accept the declared Regtest payment");
    let review = reviewed.review();
    assert!(
        review.fee_zat == 53_000
            && review.outputs.len() == 2
            && review.outputs[0].address == "tmLPctKo9j49rtCSKpwEBpLBeykiTGomGQs"
            && review.outputs[0].amount_zat == 100_000
            && !review.outputs[0].change
            && review.outputs[1].change
            && review.outputs[1].amount_zat == 3_847_000
    );
    let response = reviewed
        .sign(&seed, &mut NoLegacyKeys)
        .expect("the device must sign the reviewed payment");
    fs::write(dir.join("signed.pczt"), response).unwrap();
}
