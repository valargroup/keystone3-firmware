//! Host acceptance adapter for the wallet's disposable live-chain fixture.
//! The only seed this program can use is the public test vector keyed by starting height.
use keystone_bonsai_regtest_signer::{Change, Request};
use protocol::{consensus::BlockHeight, local_consensus::LocalNetwork};
use std::{fs, path::PathBuf};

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
    let request = fs::read(dir.join("request.pczt")).unwrap();
    let funding = fs::read(dir.join("funding.bin")).unwrap();
    let payment = Request {
        envelope: &request,
        funding_transactions: &[&funding],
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
        nu7_1: later,
    };
    let response = payment
        .authorize(
            &seed,
            &net,
            Some(104.into()),
            BlockHeight::from_u32(start + 2),
            16384,
            |review| {
                review.fee_zat == 53_000
                    && review.outputs.len() == 2
                    && review.outputs[0].address == "tmLPctKo9j49rtCSKpwEBpLBeykiTGomGQs"
                    && review.outputs[0].amount_zat == 100_000
                    && !review.outputs[0].change
                    && review.outputs[1].change
                    && review.outputs[1].amount_zat == 3_847_000
            },
        )
        .expect("the device policy must authorize the declared Regtest payment");
    fs::write(dir.join("signed.pczt"), response).unwrap();
}
