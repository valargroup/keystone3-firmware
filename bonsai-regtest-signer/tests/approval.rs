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
        // The wallet keeps 1,000,000 zatoshis and the remainder of the even split.
        let paying = |each: u64, kept: u64| {
            let mut b = builder();
            b.add_transparent_p2pkh_input(
                public,
                OutPoint::new(*coin.txid().as_ref(), 0),
                coin.transparent_bundle().unwrap().vout[0].clone(),
            )
            .unwrap();
            b.add_transparent_output(&wallet, amount(kept)).unwrap();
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
        let fee = paying(1, 1_000_000).get_fee(&rule).unwrap().into_u64();
        let each = (4_000_000 - fee) / indices.len() as u64;
        let kept = 5_000_000 - fee - each * indices.len() as u64;
        let mut funding = envelope(paying(each, kept));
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

/// device-testing-40 and 41: the signed reply on its way back to the wallet as QR codes. These
/// tests build with the `review-qr` feature, and device-testing-40 runs `qrencode` and
/// `ZXingReader`.
#[cfg(feature = "review-qr")]
mod qr_transport {
    use super::*;
    use std::{path::Path, process::Command};
    use ur_parse_lib::keystone_ur_encoder::probe_encode;
    use ur_registry::{traits::RegistryItem, zcash::zcash_pczt::ZcashPczt};

    /// Receiver indices of the payments with 1, 2, 3, 8 and 9 inputs, one key per input. Index
    /// 2 receives the change.
    const INPUT_KEYS: [&[u32]; 5] = [
        &[1],
        &[1, 3],
        &[1, 3, 5],
        &[1, 3, 4, 5, 6, 7, 8, 9],
        &[1, 3, 4, 5, 6, 7, 8, 9, 10],
    ];

    /// Largest UR fragments: the 180 bytes of device-testing-40, and the 200 bytes that
    /// `sign_zcash_tx` passes (`FRAGMENT_MAX_LENGTH_DEFAULT` in `rust/rust_c/src/common/ur.rs`).
    const FRAGMENT_LENGTHS: [usize; 2] = [180, 200];

    /// Keystone's limit on a received `zcash-pczt` message in cypherpunk builds
    /// (`rust/rust_c/src/common/ur_budget.rs`). Other builds allow 14 KiB.
    const INBOUND_QR_LIMIT: usize = 32 * 1024;

    /// Bytes of the `zcash-pczt` message that carries a PCZT of `len` bytes: the SDK's
    /// one-entry map head, the key 1, and the PCZT as a CBOR byte string. The byte string's head
    /// takes 1, 2, 3, 5 or 9 bytes as the length grows (RFC 8949, section 3).
    fn zcash_pczt_message_bytes(len: usize) -> usize {
        let head = match len {
            0..24 => 1,
            24..0x100 => 2,
            0x100..0x1_0000 => 3,
            0x1_0000..0x1_0000_0000 => 5,
            _ => 9,
        };
        2 + head + len
    }

    /// The frames Keystone shows for `reply`, with the fragment count. `sign_zcash_tx` wraps the
    /// PCZT in a `zcash-pczt` message; `UREncodeResult::encode` takes the first frame from
    /// `probe_encode` and `get_next_part` the rest, and both upper-case the text.
    fn reply_frames(reply: &[u8], fragment: usize) -> (usize, impl FnMut() -> String) {
        let message: Vec<u8> = ZcashPczt::new(reply.to_vec()).try_into().unwrap();
        let encoded = probe_encode(
            &message,
            fragment,
            ZcashPczt::get_registry_type().get_type(),
        )
        .unwrap();
        let mut encoder = encoded
            .encoder
            .expect("the reply takes more than one frame");
        let count = encoder.fragment_count();
        let mut first = Some(encoded.data);
        let next = move || {
            first
                .take()
                .unwrap_or_else(|| encoder.next_part().unwrap())
                .to_uppercase()
        };
        (count, next)
    }

    /// Renders `frame` as a level-M QR code with qrencode and returns the text that ZXingReader
    /// reads from the image.
    fn through_qr(frame: &str, image: &Path) -> Result<String, String> {
        let render = Command::new("qrencode")
            .args(["-l", "M", "-s", "4", "-o"])
            .arg(image)
            .arg(frame)
            .status()
            .map_err(|error| format!("qrencode: {error}"))?;
        if !render.success() {
            return Err(format!("qrencode: {render}"));
        }
        let scan = Command::new("ZXingReader")
            .args(["-formats", "QRCode", "-bytes"])
            .arg(image)
            .output()
            .map_err(|error| format!("ZXingReader: {error}"))?;
        if !scan.status.success() {
            return Err(format!("ZXingReader: {}", scan.status));
        }
        String::from_utf8(scan.stdout).map_err(|_| "ZXingReader: the text is not UTF-8".into())
    }

    /// Sends `reply` through QR codes on the schedule of device-testing-40 and returns the
    /// fragment count, the frames lost and the repair frames used.
    fn round_trip(
        reply: &[u8],
        fragment: usize,
        image: &Path,
    ) -> Result<(usize, usize, usize), String> {
        let (count, mut next) = reply_frames(reply, fragment);
        let mut shown = || {
            let frame = next();
            let read = through_qr(&frame, image)?;
            if read != frame {
                return Err(format!("the reader returned {read:?} for {frame:?}"));
            }
            // A UR receiver reads the text in lower case (BC-UR, "Case Sensitivity").
            Ok(read.to_lowercase())
        };
        let first = (0..count).map(|_| shown()).collect::<Result<Vec<_>, _>>()?;
        let mut decoder = ur::Decoder::default();
        let mut lost = 0;
        for (i, frame) in first.iter().enumerate().rev() {
            if i % 3 == 0 {
                lost += 1;
                continue;
            }
            for _ in 0..2 {
                decoder.receive(frame).map_err(|error| error.to_string())?;
            }
        }
        if decoder.complete() {
            return Err(format!("complete without {lost} of {count} fragments"));
        }
        // The bound only ends a decoder that never completes.
        let mut repairs = 0;
        while !decoder.complete() && repairs < 10 * count {
            decoder
                .receive(&shown()?)
                .map_err(|error| error.to_string())?;
            repairs += 1;
        }
        let message = decoder
            .message()
            .map_err(|error| error.to_string())?
            .ok_or(format!("incomplete after {repairs} repair frames"))?;
        let recovered = ZcashPczt::try_from(message)
            .map_err(|error| error.to_string())?
            .get_data();
        if recovered != reply {
            return Err(format!(
                "recovered {} bytes that differ from the reply",
                recovered.len()
            ));
        }
        Ok((count, lost, repairs))
    }

    /// device-testing-40 (HE-T11): Keystone's UR encoder splits each signed reply of 1, 2, 3, 8
    /// and 9 inputs into fragments of at most 180 and of at most 200 bytes. Each frame goes
    /// through a level-M QR code. The receiver loses every third of the first frames and gets
    /// the others in reverse order, each twice, which leaves the reply incomplete. Later frames
    /// of the same encoder then complete it, and the recovered PCZT equals the reply byte for
    /// byte.
    #[test]
    fn signed_replies_survive_lost_reordered_and_repeated_frames() {
        let image = std::env::temp_dir().join(format!("bonsai-qr-{}.png", std::process::id()));
        let mut failures = Vec::new();
        for keys in INPUT_KEYS {
            let funded = Funded::new(keys);
            let reply = funded
                .authorize(&funded.envelope, 1 << 20, |_| true)
                .unwrap();
            for fragment in FRAGMENT_LENGTHS {
                let case = format!("{} inputs, {fragment}-byte fragments", keys.len());
                match round_trip(&reply, fragment, &image) {
                    Ok((count, lost, repairs)) => println!(
                        "{case}: reply {} bytes, {count} frames, {lost} lost, {repairs} repair frames",
                        reply.len()
                    ),
                    Err(error) => failures.push(format!("{case}: {error}")),
                }
            }
        }
        let _ = std::fs::remove_file(&image);
        assert!(failures.is_empty(), "device-testing-40: {failures:#?}");
    }

    /// device-testing-41 (HE-T11, FOOT-019): for 1, 2, 3, 8 and 9 inputs the reply size, the
    /// smallest capacity the signer accepts and the frame counts equal the values computed from
    /// the encodings. The reply is the request plus one postcard signature entry per input. The
    /// capacity is the larger of the reply and the request with its funding. A frame count is
    /// the `zcash-pczt` message length over the fragment length, rounded up (the BC-UR fountain
    /// encoder). The 8- and 9-input replies lie on either side of 65,535 bytes, where the CBOR
    /// head of the PCZT grows from 3 to 5 bytes. The 8-input reply sent back as a request is
    /// above Keystone's 32 KiB inbound limit, and the signer refuses it at that capacity with
    /// `Error::Capacity` before the review.
    #[test]
    fn reply_sizes_capacities_and_frame_counts_follow_the_encodings() {
        let mut failures = Vec::new();
        let mut large = None;
        for keys in INPUT_KEYS {
            let inputs = keys.len();
            let funded = Funded::new(keys);
            let reply_bytes = funded.envelope.len() + inputs * signature_entry_bytes();
            let capacity = reply_bytes.max(funded.envelope.len() + funded.raw.len());
            let reply = funded
                .authorize(&funded.envelope, 1 << 20, |_| true)
                .unwrap();
            if reply.len() != reply_bytes {
                failures.push(format!(
                    "{inputs} inputs: the reply has {} bytes, not {reply_bytes}",
                    reply.len()
                ));
            }
            let message: Vec<u8> = ZcashPczt::new(reply.clone()).try_into().unwrap();
            if message.len() != zcash_pczt_message_bytes(reply.len()) {
                failures.push(format!(
                    "{inputs} inputs: the zcash-pczt message has {} bytes, not {}",
                    message.len(),
                    zcash_pczt_message_bytes(reply.len())
                ));
            }
            let mut counts = Vec::new();
            for fragment in FRAGMENT_LENGTHS {
                let frames = zcash_pczt_message_bytes(reply_bytes).div_ceil(fragment);
                let (count, _) = reply_frames(&reply, fragment);
                if count != frames {
                    failures.push(format!(
                        "{inputs} inputs, {fragment}-byte fragments: {count} frames, not {frames}"
                    ));
                }
                counts.push(count);
            }
            let mut reviewed = false;
            let short = funded.authorize(&funded.envelope, capacity - 1, |_| {
                reviewed = true;
                false
            });
            if short != Err(Error::Capacity) || reviewed {
                failures.push(format!(
                    "{inputs} inputs: at {} bytes the signer returned {:?}, reviewed {reviewed}",
                    capacity - 1,
                    short.map(|reply| reply.len())
                ));
            }
            match funded.authorize(&funded.envelope, capacity, |_| true) {
                Ok(at_capacity) if at_capacity == reply => {}
                Ok(other) => failures.push(format!(
                    "{inputs} inputs: at {capacity} bytes a {}-byte reply that differs",
                    other.len()
                )),
                Err(error) => failures.push(format!(
                    "{inputs} inputs: refused at the computed capacity {capacity} with {error:?}"
                )),
            }
            println!(
                "{inputs} inputs: capacity {capacity}, reply {}, frames {counts:?} for {FRAGMENT_LENGTHS:?}-byte fragments",
                reply.len()
            );
            if inputs == 8 {
                large = Some((funded, reply));
            }
        }
        let (funded, request) = large.unwrap();
        assert!(zcash_pczt_message_bytes(request.len()) > INBOUND_QR_LIMIT);
        let mut reviewed = false;
        let refused = funded.authorize(&request, INBOUND_QR_LIMIT, |_| {
            reviewed = true;
            true
        });
        if refused != Err(Error::Capacity) || reviewed {
            failures.push(format!(
                "a {}-byte request at the {INBOUND_QR_LIMIT}-byte limit: {:?}, reviewed {reviewed}",
                request.len(),
                refused.map(|reply| reply.len())
            ));
        }
        // Paired control: with room for itself and its funding, the request comes back unchanged.
        let received = request.len() + funded.raw.len();
        let control = funded.authorize(&request, received, |_| true);
        if control.as_ref() != Ok(&request) {
            failures.push(format!(
                "the {}-byte request at {received} bytes: {:?}",
                request.len(),
                control.map(|reply| reply.len())
            ));
        }
        assert!(failures.is_empty(), "device-testing-41: {failures:#?}");
    }
}
