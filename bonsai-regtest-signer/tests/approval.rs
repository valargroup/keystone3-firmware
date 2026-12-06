//! `build_payment` produces the fixtures: a synthetic legacy coin funds the device's key 1
//! at Regtest height 109, and the request spends it at height 110. The disposable seed
//! starts with 108 as a little-endian u32, followed by 28 bytes of decimal 42.
use core::convert::Infallible;
use keystone_bonsai_regtest_signer::{Change, Error, Request, Review};
use primitives::transaction::{
    Authorized, Transaction, TransactionData, TxVersion,
    builder::{BuildConfig, Builder, BundlePadding},
    fees::{FeeRule, fixed, zip317},
};
use protocol::{
    consensus::{BlockHeight, BranchId},
    local_consensus::LocalNetwork,
    value::Zatoshis,
};
use rand_chacha::{ChaCha20Rng, rand_core::SeedableRng};
use transparent::{
    address::TransparentAddress,
    bundle::{self, OutPoint, TxOut},
    pq::ParameterSet,
};
use wallet_pczt::v3::Pczt;

const REQUEST: &[u8] = include_bytes!("fixtures/request.pczt");
const FUNDING: &[u8] = include_bytes!("fixtures/funding.bin");
const ACTIVE: Option<BlockHeight> = Some(BlockHeight::from_u32(104));
const TARGET: BlockHeight = BlockHeight::from_u32(110);

fn seed() -> [u8; 32] {
    let mut seed = [42; 32];
    seed[..4].copy_from_slice(&108u32.to_le_bytes());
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
        nu7_1: later,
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

/// Builds a request and its funding transaction. A synthetic legacy coin funds one PQ output
/// of `value` zatoshis for each device key in `pq_keys`. The request spends them: 100,000
/// zatoshis to the legacy recipient, `fee` zatoshis as fee and the rest as change to device
/// key 2. Secret key 1 owns the legacy coin and the recipient address.
fn build_payment(pq_keys: &[u32], value: u64, fee: u64) -> (Vec<u8>, Vec<u8>) {
    let amount = Zatoshis::const_from_u64;
    let sk = secp256k1::SecretKey::from_secret_bytes(core::array::from_fn(|i| u8::from(i == 31)))
        .unwrap();
    let pk = secp256k1::PublicKey::from_secret_key(&sk);
    let legacy = TransparentAddress::from_pubkey(&pk);
    let builder = |target| {
        Builder::<_, ()>::new(
            network(),
            target,
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        )
    };
    let coin = TransactionData::<Authorized>::from_parts(
        TxVersion::V5,
        BranchId::Nu5,
        0,
        0.into(),
        Some(bundle::Bundle {
            vin: vec![],
            vout: vec![TxOut::new(amount(10_000_000), legacy.script().into())],
            authorization: bundle::Authorized,
        }),
        None,
        None,
        None,
    )
    .freeze()
    .unwrap();
    let keys: Vec<_> = pq_keys
        .iter()
        .map(|&i| app_zcash_bonsai::provision(&seed(), 0, i).unwrap())
        .collect();
    let total = value * keys.len() as u64;
    let funded_at = BlockHeight::from_u32(109);
    let funding = |legacy_change| {
        let mut b = builder(funded_at);
        b.add_transparent_p2pkh_input(
            pk,
            OutPoint::new(*coin.txid().as_ref(), 0),
            coin.transparent_bundle().unwrap().vout[0].clone(),
        )
        .unwrap();
        b.add_transparent_output(&legacy, legacy_change).unwrap();
        for key in &keys {
            b.add_transparent_pq_output::<Infallible>(
                ParameterSet::Bonsai,
                &key.commitment,
                amount(value),
            )
            .unwrap();
        }
        b
    };
    let standard = zip317::FeeRule::standard();
    let funding_fee = funding(amount(1)).get_fee(&standard).unwrap().into_u64();
    let mut fund = build(
        funding(amount(10_000_000 - total - funding_fee)),
        &standard,
        funded_at,
    );
    fund.sign_legacy(0, &sk, core::slice::from_ref(&coin))
        .unwrap();
    let fund = fund.finalize().unwrap().extract(&[coin]).unwrap();
    let change = app_zcash_bonsai::provision(&seed(), 0, 2).unwrap();
    let mut spend = builder(TARGET);
    for (j, key) in keys.iter().enumerate() {
        // A PQ output's outpoint index follows the funding transaction's one legacy output.
        spend
            .add_transparent_pq_input_external::<Infallible>(
                &key.public_key,
                OutPoint::new(*fund.txid().as_ref(), 1 + j as u32),
                fund.pq_parts().unwrap().outputs()[j],
            )
            .unwrap();
    }
    spend
        .add_transparent_output(&legacy, amount(100_000))
        .unwrap();
    spend
        .add_transparent_pq_output::<Infallible>(
            ParameterSet::Bonsai,
            &change.commitment,
            amount(total - 100_000 - fee),
        )
        .unwrap();
    let request = build(spend, &fixed::FeeRule::non_standard(amount(fee)), TARGET);
    let mut funding_bytes = Vec::new();
    fund.write(&mut funding_bytes).unwrap();
    (request.serialize(), funding_bytes)
}

fn build<R: FeeRule<Error: core::fmt::Debug>>(
    b: Builder<LocalNetwork, ()>,
    rule: &R,
    target: BlockHeight,
) -> Pczt {
    let parts = b
        .build_for_pczt(ChaCha20Rng::seed_from_u64(3), rule)
        .unwrap()
        .pczt_parts;
    Pczt::from_parts(parts, ACTIVE, target).unwrap()
}

/// The fixture files hold `build_payment`'s output. Run this test with
/// `REGENERATE_FIXTURES=1` to rewrite them, then run it again to compare.
#[test]
fn fixtures_match_the_generator() {
    // The live-chain wallet paid a 53,000-zatoshi fee; the fixtures keep its amounts.
    let (request, funding) = build_payment(&[1], 4_000_000, 53_000);
    if std::env::var_os("REGENERATE_FIXTURES").is_some() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
        std::fs::write(format!("{dir}/request.pczt"), &request).unwrap();
        std::fs::write(format!("{dir}/funding.bin"), &funding).unwrap();
    }
    assert_eq!(request, REQUEST);
    assert_eq!(funding, FUNDING);
}

#[test]
fn signs_the_displayed_payment_and_wallet_verifies_the_transaction() {
    let seed = seed();
    let signed = payment()
        .authorize(&seed, &network(), ACTIVE, TARGET, 16384, |review| {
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
    let original = Pczt::parse(REQUEST, &network(), ACTIVE, TARGET).unwrap();
    let reply = Pczt::parse(&signed, &network(), ACTIVE, TARGET).unwrap();
    let funding = Transaction::read(FUNDING, BranchId::Nu7_1).unwrap();
    let tx = original
        .combine(reply)
        .unwrap()
        .finalize()
        .unwrap()
        .extract(&[funding])
        .unwrap();
    assert_eq!(
        tx.txid().to_string(),
        "be27ee63bc8f076729ece4088777d2a7f97b4563c9f908d682e75fe398f3aa11"
    );
}

#[test]
fn refuses_invalid_requests_before_approval_and_accepts_a_device_refusal() {
    assert_eq!(
        payment().authorize(&seed(), &network(), ACTIVE, TARGET, 16384, |_| false),
        Err(Error::Declined)
    );
    assert_eq!(
        payment().authorize(&seed(), &network(), ACTIVE, TARGET, 4096, |_| panic!()),
        Err(Error::Capacity)
    );
    assert_eq!(
        payment().authorize(&seed(), &network(), None, TARGET, 16384, |_| panic!()),
        Err(Error::Envelope)
    );
    let mut changed = payment();
    changed.change.as_mut().unwrap().key_index = 3;
    assert_eq!(
        changed.authorize(&seed(), &network(), ACTIVE, TARGET, 16384, |_| panic!()),
        Err(Error::Change)
    );
    changed = payment();
    changed.funding_transactions = &[];
    assert_eq!(
        changed.authorize(&seed(), &network(), ACTIVE, TARGET, 16384, |_| panic!()),
        Err(Error::Funding)
    );
    changed = payment();
    changed.pq_keys = &[3];
    assert_eq!(
        changed.authorize(&seed(), &network(), ACTIVE, TARGET, 16384, |_| panic!()),
        Err(Error::Key)
    );
}

/// Authorizes `envelope`, which spends two receipts for device key 1.
fn authorize_two_receipts(
    envelope: &[u8],
    funding: &[u8],
    capacity: usize,
    approve: impl FnOnce(&Review) -> bool,
) -> Result<Vec<u8>, Error> {
    Request {
        envelope,
        funding_transactions: &[funding],
        pq_keys: &[1, 1],
        ..payment()
    }
    .authorize(&seed(), &network(), ACTIVE, TARGET, capacity, approve)
}

/// The smallest capacity that admits `envelope` with its funding transaction and the reply
/// with one bare signature for each of `unsigned` inputs.
fn smallest_capacity(envelope: &[u8], funding: &[u8], unsigned: usize) -> usize {
    (envelope.len() + funding.len()).max(envelope.len() + 7816 * unsigned)
}

fn refuse_before_review(
    envelope: &[u8],
    funding: &[u8],
    capacity: usize,
) -> Result<Vec<u8>, Error> {
    authorize_two_receipts(envelope, funding, capacity, |_| {
        panic!("an undersized capacity reached review")
    })
}

/// Returns a request for two receipts of device key 1, its funding transaction and the
/// device's signed reply.
fn two_receipts() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (envelope, funding) = build_payment(&[1, 1], 2_000_000, 53_000);
    let capacity = smallest_capacity(&envelope, &funding, 2);
    let reply = authorize_two_receipts(&envelope, &funding, capacity, |_| true).unwrap();
    (envelope, funding, reply)
}

fn parse(bytes: &[u8]) -> Pczt {
    Pczt::parse(bytes, &network(), ACTIVE, TARGET).unwrap()
}

/// A retry that already carries some signatures needs reply space only for the others.
#[test]
fn reserves_reply_space_only_for_unsigned_inputs() {
    let (envelope, funding, reply) = two_receipts();
    let fund = Transaction::read(&funding[..], BranchId::Nu7_1).unwrap();
    let signed = parse(&reply);
    let receipts = signed.pq_transparent().inputs();
    assert_ne!(receipts[0].signature(), receipts[1].signature());
    for mask in 0u8..4 {
        let mut partial = parse(&envelope);
        partial
            .sign_bonsai(core::slice::from_ref(&fund), |r| {
                let &[i] = r.pq_inputs() else {
                    panic!("one input per signing request")
                };
                Ok::<_, Infallible>(
                    (mask & (1 << i) != 0).then(|| receipts[i].signature().unwrap().to_vec()),
                )
            })
            .unwrap();
        let bytes = partial.serialize();
        let unsigned = 2 - mask.count_ones() as usize;
        let capacity = smallest_capacity(&bytes, &funding, unsigned);
        assert_eq!(
            refuse_before_review(&bytes, &funding, capacity - 1),
            Err(Error::Capacity)
        );
        let retried = authorize_two_receipts(&bytes, &funding, capacity, |_| true);
        assert_eq!(
            retried.map(|r| r == reply),
            Ok(true),
            "signature mask {mask:02b}"
        );
    }
}

/// A finalized request fits at its own size, and approval returns it unchanged.
#[test]
fn returns_a_finalized_request_unchanged() {
    let (envelope, funding, reply) = two_receipts();
    let fund = Transaction::read(&funding[..], BranchId::Nu7_1).unwrap();
    let finalized = parse(&envelope)
        .combine(parse(&reply))
        .unwrap()
        .finalize()
        .unwrap();
    for input in finalized.pq_transparent().inputs() {
        assert!(input.signature().is_none() && input.script_sig().is_some());
    }
    let extracted = |pczt: &Pczt| {
        let mut bytes = Vec::new();
        let tx = pczt.extract(core::slice::from_ref(&fund)).unwrap();
        tx.write(&mut bytes).unwrap();
        bytes
    };
    let bytes = finalized.serialize();
    let capacity = smallest_capacity(&bytes, &funding, 0);
    // The finalized request and its funding fill the 16,384-byte transport capacity that
    // the live-chain adapter passes.
    assert_eq!(capacity, 16_384);
    assert_eq!(
        refuse_before_review(&bytes, &funding, capacity - 1),
        Err(Error::Capacity)
    );
    assert_eq!(
        authorize_two_receipts(&bytes, &funding, capacity, |_| false),
        Err(Error::Declined)
    );
    let returned = authorize_two_receipts(&bytes, &funding, capacity, |_| true).unwrap();
    assert!(returned == bytes, "the device changed a finalized request");
    assert!(extracted(&parse(&returned)) == extracted(&finalized));
}
