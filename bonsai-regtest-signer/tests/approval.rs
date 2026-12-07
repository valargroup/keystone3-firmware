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

/// A Regtest payment that spends one device coin for each index in `indices`, all paid by one
/// new funding transaction, to the fixture recipient with change to key 2.
struct Funded {
    envelope: Vec<u8>,
    #[cfg(feature = "review-count")]
    funding: Transaction,
    raw: Vec<u8>,
    indices: Vec<u32>,
}

impl Funded {
    fn new(indices: &[u32]) -> Self {
        use primitives::transaction::{Authorized, TransactionData, TxVersion};
        use protocol::value::Zatoshis;
        use transparent::{
            address::TransparentAddress,
            bundle::{self, TxOut},
            pq::ParameterSet,
        };

        let rule = zip317::FeeRule::standard();
        let builder = || {
            Builder::<_, ()>::new(
                network(),
                TARGET,
                BuildConfig::Standard {
                    sapling_anchor: None,
                    orchard_anchor: None,
                    ironwood_anchor: None,
                    orchard_padding: BundlePadding::DEFAULT,
                    ironwood_padding: BundlePadding::DEFAULT,
                },
            )
        };
        let envelope = |builder: Builder<LocalNetwork, ()>| {
            let parts = builder
                .build_for_pczt(UnwrapErr(SysRng), &rule)
                .unwrap()
                .pczt_parts;
            Pczt::from_parts(parts, TARGET).unwrap()
        };
        let key = secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap();
        let public = secp256k1::PublicKey::from_secret_key(&key);
        let wallet = TransparentAddress::from_pubkey(&public);
        let amount = Zatoshis::const_from_u64;
        // A coin of the wallet's legacy key, in a transaction with no inputs.
        let coin = TransactionData::<Authorized>::from_parts(
            TxVersion::V5,
            BranchId::Nu5,
            0,
            0.into(),
            Some(bundle::Bundle {
                vin: vec![],
                vout: vec![TxOut::new(amount(5_000_000), wallet.script().into())],
                authorization: bundle::Authorized,
            }),
            None,
            None,
            None,
        )
        .freeze()
        .unwrap();
        let owned: Vec<_> = indices
            .iter()
            .map(|&i| app_zcash_bonsai::provision(&seed(), 0, i).unwrap())
            .collect();
        let paying = |each: u64| {
            let mut b = builder();
            b.add_transparent_p2pkh_input(
                public,
                OutPoint::new(*coin.txid().as_ref(), 0),
                coin.transparent_bundle().unwrap().vout[0].clone(),
            )
            .unwrap();
            b.add_transparent_output(&wallet, amount(1_000_000))
                .unwrap();
            for receiver in &owned {
                b.add_transparent_pq_output::<Infallible>(
                    ParameterSet::Bonsai,
                    &receiver.commitment,
                    amount(each),
                )
                .unwrap();
            }
            b
        };
        let fee = paying(1).get_fee(&rule).unwrap().into_u64();
        let each = (4_000_000 - fee) / indices.len() as u64;
        let mut funding = envelope(paying(each));
        funding
            .sign_legacy(0, &key, core::slice::from_ref(&coin))
            .unwrap();
        let funding = funding.finalize().unwrap().extract(&[coin]).unwrap();
        let change = app_zcash_bonsai::provision(&seed(), 0, 2).unwrap();
        let spending = |change_value| {
            let mut b = builder();
            for (j, receiver) in owned.iter().enumerate() {
                b.add_transparent_pq_input_external::<Infallible>(
                    &receiver.public_key,
                    OutPoint::new(*funding.txid().as_ref(), 1 + j as u32),
                    funding.pq_parts().unwrap().outputs()[j],
                )
                .unwrap();
            }
            b.add_transparent_output(&wallet, amount(100_000)).unwrap();
            b.add_transparent_pq_output::<Infallible>(
                ParameterSet::Bonsai,
                &change.commitment,
                amount(change_value),
            )
            .unwrap();
            b
        };
        let fee = spending(1).get_fee(&rule).unwrap().into_u64();
        let total = each * indices.len() as u64;
        let envelope = envelope(spending(total - 100_000 - fee)).serialize();
        let mut raw = Vec::new();
        funding.write(&mut raw).unwrap();
        Self {
            envelope,
            #[cfg(feature = "review-count")]
            funding,
            raw,
            indices: indices.to_vec(),
        }
    }

    fn authorize(
        &self,
        envelope: &[u8],
        capacity: usize,
        approve: impl FnOnce(&keystone_bonsai_regtest_signer::Review) -> bool,
    ) -> Result<Vec<u8>, Error> {
        let funds = [self.raw.as_slice()];
        Request {
            envelope,
            funding_transactions: &funds,
            pq_keys: &self.indices,
            ..payment()
        }
        .authorize(&seed(), &network(), TARGET, capacity, approve)
    }

    /// `envelope` with the signatures of `signed` copied into the inputs that `mask` selects.
    #[cfg(feature = "review-count")]
    fn partly_signed(&self, signed: &[u8], mask: u32) -> Vec<u8> {
        let signed = Pczt::parse(signed, &network(), TARGET).unwrap();
        let mut partial = Pczt::parse(&self.envelope, &network(), TARGET).unwrap();
        partial
            .sign_bonsai(core::slice::from_ref(&self.funding), |request| {
                let input = request.pq_input();
                let signature = signed.pq_transparent().inputs()[input].signature().unwrap();
                Ok::<_, Infallible>((mask & (1 << input) != 0).then(|| signature.to_vec()))
            })
            .unwrap();
        partial.serialize()
    }
}

/// device-testing-33 (zips#45 device-5): for a two-input request with neither, the first, the
/// second or both inputs already signed, the signer makes 2, 1, 1 and 0 sign calls and returns
/// the same reply bytes. Both a request with two keys and one with two coins of one key.
#[cfg(feature = "review-count")]
#[test]
fn partly_signed_requests_sign_only_the_rest_and_return_the_same_reply() {
    for indices in [[1, 3], [1, 1]] {
        let funded = Funded::new(&indices);
        let full = funded
            .authorize(&funded.envelope, 1 << 20, |_| true)
            .unwrap();
        for mask in 0..4u32 {
            let request = funded.partly_signed(&full, mask);
            let before = sign_calls();
            let reply = funded.authorize(&request, 1 << 20, |_| true).unwrap();
            assert_eq!(
                sign_calls() - before,
                2 - mask.count_ones() as usize,
                "keys {indices:?}, signed inputs {mask:02b}"
            );
            assert!(reply == full, "keys {indices:?}, signed inputs {mask:02b}");
        }
    }
}

/// device-testing-34 (zips#45 device-5): for 1, 2 and 3 unsigned inputs, the signer accepts a
/// request when the capacity equals the exact reply size and refuses it at one byte less. The
/// reply size comes from the postcard encoding, not from the signer's bound.
#[test]
fn the_capacity_check_accepts_the_exact_reply_size() {
    let mut failures = Vec::new();
    for indices in [&[1][..], &[1, 3], &[1, 3, 5]] {
        let funded = Funded::new(indices);
        let reply = funded.envelope.len() + indices.len() * signature_entry_bytes();
        let exact = reply.max(funded.envelope.len() + funded.raw.len());
        assert_eq!(
            funded.authorize(&funded.envelope, exact - 1, |_| panic!(
                "the review started without room for the reply"
            )),
            Err(Error::Capacity)
        );
        // Paired control: with room to spare, the reply has the computed size.
        let signed = funded
            .authorize(&funded.envelope, 1 << 20, |_| true)
            .unwrap();
        assert_eq!(signed.len(), reply, "{} inputs", indices.len());
        match funded.authorize(&funded.envelope, exact, |_| true) {
            Ok(at_exact) => assert!(at_exact == signed, "{} inputs", indices.len()),
            Err(error) => failures.push(format!(
                "{} unsigned inputs: refused at the exact size {exact} with {error:?}",
                indices.len()
            )),
        }
    }
    assert!(failures.is_empty(), "device-testing-34: {failures:#?}");
}

/// device-testing-35 (zips#45 device-5): a request whose inputs are all signed, or all
/// finalized, needs only the room it takes to receive. The signer accepts it at the request
/// plus funding bytes with no sign call and returns it unchanged, and refuses it at one byte
/// less.
#[cfg(feature = "review-count")]
#[test]
fn signed_and_finalized_requests_need_only_their_own_size() {
    let signed = payment()
        .authorize(&seed(), &network(), TARGET, 1 << 20, |_| true)
        .unwrap();
    let finalized = Pczt::parse(REQUEST, &network(), TARGET)
        .unwrap()
        .combine(Pczt::parse(&signed, &network(), TARGET).unwrap())
        .unwrap()
        .finalize()
        .unwrap()
        .serialize();
    for (name, retry) in [("signed", signed), ("finalized", finalized)] {
        let request = Request {
            envelope: &retry,
            ..payment()
        };
        let received = retry.len() + FUNDING.len();
        assert_eq!(
            request.authorize(&seed(), &network(), TARGET, received - 1, |_| panic!(
                "the review started without room for the request"
            )),
            Err(Error::Capacity),
            "{name}"
        );
        let before = sign_calls();
        let reply = request.authorize(&seed(), &network(), TARGET, received, |_| true);
        assert_eq!(reply.map(|reply| reply == retry), Ok(true), "{name}");
        assert_eq!(sign_calls(), before, "{name}");
    }
}

/// Flips one bit of the first copy of `part` inside `bytes`.
fn flip_inside(bytes: &[u8], part: &[u8]) -> Vec<u8> {
    let at = bytes
        .windows(part.len())
        .position(|window| window == part)
        .expect("the part lies in the bytes");
    let mut changed = bytes.to_vec();
    changed[at + part.len() / 2] ^= 1;
    changed
}

/// device-testing-36 (zips#45 transaction-7): before it signs, the signer verifies every Bonsai
/// signature already in the PCZT and every finalized `script_sig`, and refuses the request when
/// one fails. Each altered request still parses, and the reference extraction rejects it.
#[test]
fn existing_signatures_and_final_scripts_are_verified() {
    let funding = Transaction::read(FUNDING, BranchId::Nu8).unwrap();
    let signed = payment()
        .authorize(&seed(), &network(), TARGET, 1 << 20, |_| true)
        .unwrap();
    let signature = Pczt::parse(&signed, &network(), TARGET)
        .unwrap()
        .pq_transparent()
        .inputs()[0]
        .signature()
        .unwrap()
        .to_vec();
    let finalized = Pczt::parse(REQUEST, &network(), TARGET)
        .unwrap()
        .combine(Pczt::parse(&signed, &network(), TARGET).unwrap())
        .unwrap()
        .finalize()
        .unwrap()
        .serialize();
    let mut failures = Vec::new();
    for (name, altered) in [
        ("a bad signature", flip_inside(&signed, &signature)),
        ("a bad final script", flip_inside(&finalized, &signature)),
    ] {
        let parsed = Pczt::parse(&altered, &network(), TARGET).expect("the altered request parses");
        let rejected = Pczt::parse(REQUEST, &network(), TARGET)
            .unwrap()
            .combine(parsed)
            .and_then(Pczt::finalize)
            .and_then(|pczt| pczt.extract(core::slice::from_ref(&funding)));
        assert!(
            rejected.is_err(),
            "{name}: the reference extraction accepts it"
        );
        let request = Request {
            envelope: &altered,
            ..payment()
        };
        if let Ok(reply) = request.authorize(&seed(), &network(), TARGET, 1 << 20, |_| true) {
            failures.push(format!(
                "{name}: the signer returned a {}-byte reply",
                reply.len()
            ));
        }
    }
    assert!(failures.is_empty(), "device-testing-36: {failures:#?}");
}
