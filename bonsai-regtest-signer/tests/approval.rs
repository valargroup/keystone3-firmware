//! The wallet mined the funding transaction at Regtest height 111. Its disposable seed
//! starts with 110 as a little-endian u32, followed by 28 bytes of decimal 42.
use core::convert::Infallible;
use keystone_bonsai_regtest_signer::{Change, Error, Request};
use orchard::{
    Anchor,
    keys::{Diversifier, FullViewingKey, Scope, SpendingKey},
};
use primitives::transaction::{
    Transaction,
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317,
};
use protocol::{
    consensus::{BlockHeight, BranchId},
    local_consensus::LocalNetwork,
    memo::MemoBytes,
    value::Zatoshis,
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use transparent::bundle::OutPoint;
use wallet_pczt::v3::Pczt;

const REQUEST: &[u8] = include_bytes!("fixtures/request.pczt");
const FUNDING: &[u8] = include_bytes!("fixtures/funding.bin");
const TARGET: BlockHeight = BlockHeight::from_u32(112);

fn seed() -> [u8; 32] {
    let mut seed = [42; 32];
    seed[..4].copy_from_slice(&110u32.to_le_bytes());
    seed
}

fn network() -> LocalNetwork {
    let early = Some(1.into());
    let later = Some(103.into());
    LocalNetwork {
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
    }
}

fn payment() -> Request<'static> {
    Request {
        envelope: REQUEST,
        funding_transactions: &[FUNDING],
        account: 0,
        legacy_keys: &[],
        pq_keys: &[1],
        change: Some(Change {
            pq_output: 0,
            key_index: 2,
        }),
    }
}

#[test]
fn signs_the_displayed_payment_and_wallet_verifies_the_mined_transaction() {
    let seed = seed();
    let signed = payment()
        .authorize(&seed, &network(), TARGET, 16384, |review| {
            assert_eq!(review.fee_zat, 53_000);
            assert_eq!(review.outputs.len(), 2);
            assert_eq!(
                review.outputs[0].address,
                "tmLPctKo9j49rtCSKpwEBpLBeykiTGomGQs"
            );
            assert_eq!(review.outputs[0].amount_zat, 100_000);
            assert!(!review.outputs[0].change);
            assert_eq!(
                review.outputs[1].address,
                app_zcash_bonsai::provision(&seed, 0, 2).unwrap().address
            );
            assert!(review.outputs[1].change);
            assert_eq!(review.outputs[1].amount_zat, 3_847_000);
            true
        })
        .unwrap();
    let original = Pczt::parse(REQUEST, &network(), TARGET).unwrap();
    let reply = Pczt::parse(&signed, &network(), TARGET).unwrap();
    let funding = Transaction::read(FUNDING, BranchId::Nu8).unwrap();
    let tx = original
        .combine(reply)
        .unwrap()
        .finalize()
        .unwrap()
        .extract(&[funding])
        .unwrap();
    assert_eq!(
        tx.txid().to_string(),
        "7e870377ab0d25d09ba369ad42e9a45688ebb9b20498871621cdfe51bb9a55de"
    );
}

#[test]
fn refuses_invalid_requests_before_approval_and_accepts_a_device_refusal() {
    assert_eq!(
        payment().authorize(&seed(), &network(), TARGET, 16384, |_| false),
        Err(Error::Declined)
    );
    assert_eq!(
        payment().authorize(&seed(), &network(), TARGET, 4096, |_| panic!()),
        Err(Error::Capacity)
    );
    assert_eq!(
        payment().authorize(
            &seed(),
            &network(),
            BlockHeight::from_u32(102),
            16384,
            |_| panic!()
        ),
        Err(Error::Envelope)
    );
    let mut changed = payment();
    changed.change.as_mut().unwrap().key_index = 3;
    assert_eq!(
        changed.authorize(&seed(), &network(), TARGET, 16384, |_| panic!()),
        Err(Error::Change)
    );
    changed = payment();
    changed.funding_transactions = &[];
    assert_eq!(
        changed.authorize(&seed(), &network(), TARGET, 16384, |_| panic!()),
        Err(Error::Funding)
    );
    changed = payment();
    changed.pq_keys = &[3];
    assert_eq!(
        changed.authorize(&seed(), &network(), TARGET, 16384, |_| panic!()),
        Err(Error::Key)
    );
}

/// A retry that already carries the signature, or its final script, fits in the capacity
/// that holds the request and its funding, and comes back unchanged.
#[test]
fn retries_reserve_no_reply_space_for_signed_inputs() {
    let signed = payment()
        .authorize(&seed(), &network(), TARGET, 16384, |_| true)
        .unwrap();
    let finalized = Pczt::parse(REQUEST, &network(), TARGET)
        .unwrap()
        .combine(Pczt::parse(&signed, &network(), TARGET).unwrap())
        .unwrap()
        .finalize()
        .unwrap()
        .serialize();
    for retry in [signed, finalized] {
        let request = Request {
            envelope: &retry,
            ..payment()
        };
        let reply = request.authorize(
            &seed(),
            &network(),
            TARGET,
            retry.len() + FUNDING.len(),
            |_| true,
        );
        assert_eq!(reply.map(|reply| reply == retry), Ok(true));
    }
}

/// The review lists only transparent outputs, so a payment of the device's coin into
/// Ironwood is refused before review.
#[test]
fn refuses_a_payment_into_ironwood() {
    let request = Pczt::parse(REQUEST, &network(), TARGET).unwrap();
    let coin = &request.pq_transparent().inputs()[0];
    let recipient = FullViewingKey::from(&SpendingKey::from_bytes([0; 32]).unwrap())
        .address(Diversifier::from_bytes([0; 11]), Scope::External);
    let build = |value| {
        let mut builder = Builder::<_, ()>::new(
            network(),
            TARGET,
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: Some(Anchor::empty_tree()),
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        builder
            .add_transparent_pq_input_external::<Infallible>(
                &app_zcash_bonsai::provision(&seed(), 0, 1)
                    .unwrap()
                    .public_key,
                OutPoint::new(*coin.prevout_txid().as_ref(), coin.prevout_index()),
                *coin.coin(),
            )
            .unwrap();
        builder
            .add_ironwood_output::<Infallible>(None, recipient, value, MemoBytes::empty())
            .unwrap();
        builder
    };
    let rule = zip317::FeeRule::standard();
    let fee = build(Zatoshis::const_from_u64(1)).get_fee(&rule).unwrap();
    let parts = build((coin.coin().value() - fee).unwrap())
        .build_for_pczt(UnwrapErr(SysRng), &rule)
        .unwrap()
        .pczt_parts;
    let envelope = Pczt::from_parts(parts, TARGET).unwrap().serialize();
    let payment = Request {
        envelope: &envelope,
        change: None,
        ..payment()
    };
    assert_eq!(
        payment.authorize(&seed(), &network(), TARGET, 1 << 20, |_| panic!()),
        Err(Error::Output)
    );
}

/// Bonsai sign calls on this thread so far.
#[cfg(feature = "review-count")]
fn sign_calls() -> usize {
    keystone_bonsai_regtest_signer::REVIEW_SIGN_CALLS.get()
}

/// Bytes that one Bonsai signature adds to a PCZT input: postcard writes `Some` over `None`
/// with the same tag byte, then the length as a LEB128 varint and the 7,812 signature bytes.
fn signature_entry_bytes() -> usize {
    const SIGNATURE_BYTES: usize = 7812;
    let mut length = SIGNATURE_BYTES;
    let mut prefix = 1;
    while length >= 0x80 {
        length >>= 7;
        prefix += 1;
    }
    prefix + SIGNATURE_BYTES
}

/// device-testing-32 (zips#45 device-5): a refused review makes no Bonsai sign call, each
/// approval makes one per unsigned input, two approvals return identical bytes, and a capacity
/// one byte short of what the request needs fails before the review starts.
#[cfg(feature = "review-count")]
#[test]
fn approval_counts_sign_calls_and_capacity_comes_first() {
    let seed = seed();
    // The request needs room for what it receives and for the reply, one signature longer.
    let needed = (REQUEST.len() + FUNDING.len()).max(REQUEST.len() + signature_entry_bytes());
    let before = sign_calls();
    assert_eq!(
        payment().authorize(&seed, &network(), TARGET, needed - 1, |_| panic!(
            "the review started without room for the reply"
        )),
        Err(Error::Capacity)
    );
    let mut replies = Vec::new();
    let mut approvals = 0;
    for approve in [false, true, false, true] {
        let result = payment().authorize(&seed, &network(), TARGET, 1 << 20, |_| {
            assert_eq!(
                sign_calls() - before,
                approvals,
                "a sign call came before approval"
            );
            approve
        });
        if approve {
            approvals += 1;
            replies.push(result.unwrap());
        } else {
            assert_eq!(result, Err(Error::Declined));
        }
        assert_eq!(sign_calls() - before, approvals);
    }
    assert_eq!(replies[0], replies[1]);
}
