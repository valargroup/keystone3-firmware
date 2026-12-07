//! The wallet mined the funding transaction at Regtest height 111, on a BLAKE2 Bonsai node
//! with the final v7 version group ID. Its disposable seed starts with 110 as a
//! little-endian u32, followed by 28 bytes of decimal 42.
use core::convert::Infallible;
use keystone_bonsai_regtest_signer::{Change, Error, LegacyKey, LegacyKeys, Request};
use orchard::{
    Anchor,
    keys::{Diversifier, FullViewingKey, Scope, SpendingKey},
};
use primitives::transaction::{
    Authorized, Transaction, TransactionData, TxVersion,
    builder::{BuildConfig, Builder, BundlePadding},
    fees::{fixed, zip317},
};
use protocol::{
    consensus::{BlockHeight, BranchId, NetworkType},
    local_consensus::LocalNetwork,
    memo::MemoBytes,
    value::Zatoshis,
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use std::sync::OnceLock;
use transparent::{
    address::TransparentAddress,
    bundle::{self, OutPoint, TxOut},
    keys::{AccountPrivKey, NonHardenedChildIndex},
    pq::{ParameterSet, output::PqOutput},
};
use wallet_pczt::v3::Pczt;
use zcash_script::script::Code;
use zip32::fingerprint::SeedFingerprint;

const REQUEST: &[u8] = include_bytes!("fixtures/request.pczt");
const FUNDING: &[u8] = include_bytes!("fixtures/funding.bin");
const TARGET: BlockHeight = BlockHeight::from_u32(112);

fn seed() -> [u8; 32] {
    let mut seed = [42; 32];
    seed[..4].copy_from_slice(&110u32.to_le_bytes());
    seed
}

fn wallet() -> [u8; 32] {
    SeedFingerprint::from_seed(&seed()).unwrap().to_bytes()
}

/// The wallet's Bonsai demo chain, where NU6 through NU8 activate at height 103.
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

/// The device's Bonsai receiver at `index` of account 0.
fn receiver(index: u32) -> app_zcash_bonsai::Receiver {
    app_zcash_bonsai::provision(&seed(), NetworkType::Regtest, 0, index).unwrap()
}

fn payment() -> Request {
    Request {
        envelope: REQUEST.to_vec(),
        seed_fingerprint: wallet(),
        account: 0,
        legacy_keys: vec![],
        pq_keys: vec![1],
        change: Some(Change {
            pq_output: 0,
            key_index: 1,
        }),
    }
}

/// Stands in for the firmware's keystore, deriving the wallet's own BIP 44 keys.
struct HostKeys;
impl HostKeys {
    fn secret(path: &str) -> Option<secp256k1::SecretKey> {
        let (scope, index) = path.strip_prefix("m/44'/1'/0'/")?.split_once('/')?;
        let account =
            AccountPrivKey::from_seed(&network(), &seed(), zip32_transparent::AccountId::ZERO)
                .ok()?;
        let index = NonHardenedChildIndex::from_index(index.parse().ok()?)?;
        match scope {
            "0" => account.derive_external_secret_key(index).ok(),
            "1" => account.derive_internal_secret_key(index).ok(),
            _ => None,
        }
    }
}
impl LegacyKeys for HostKeys {
    fn public_key(&mut self, path: &str) -> Option<[u8; 33]> {
        Some(secp256k1::PublicKey::from_secret_key(&Self::secret(path)?).serialize())
    }
    fn sign(&mut self, path: &str, digest: [u8; 32]) -> Option<Vec<u8>> {
        let message = secp256k1::Message::from_digest(digest);
        Some(
            secp256k1::ecdsa::sign(message, &Self::secret(path)?)
                .serialize_der()
                .to_vec(),
        )
    }
}

/// Sends the request over its wire format, as the wallet does, then reviews and signs it.
fn sign(request: &Request, capacity: usize) -> Result<Vec<u8>, Error> {
    Request::decode(&request.encode())?
        .review(&wallet(), capacity)?
        .sign(&seed(), &mut HostKeys)
}

fn extract(envelope: &[u8], signed: &[u8], funding: &[Transaction]) -> Transaction {
    Pczt::parse(envelope, &network(), TARGET)
        .unwrap()
        .combine(Pczt::parse(signed, &network(), TARGET).unwrap())
        .unwrap()
        .finalize()
        .unwrap()
        .extract(funding)
        .unwrap()
}

fn builder(ironwood_anchor: Option<Anchor>) -> Builder<LocalNetwork, ()> {
    Builder::new(
        network(),
        TARGET,
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    )
}

/// Adds the fixture's PQ coin, owned by the device's PQ key at index 1.
fn spend_fixture_coin(builder: &mut Builder<LocalNetwork, ()>) -> Zatoshis {
    let request = Pczt::parse(REQUEST, &network(), TARGET).unwrap();
    let coin = &request.pq_transparent().inputs()[0];
    builder
        .add_transparent_pq_input_external::<Infallible>(
            &receiver(1).public_key,
            OutPoint::new(*coin.prevout_txid().as_ref(), coin.prevout_index()),
            *coin.coin(),
        )
        .unwrap();
    coin.coin().value()
}

/// The firmware's legacy key at `m/44'/1'/0'/1/4`, and a transaction that pays it 500,000
/// zatoshis in its output 0.
fn legacy_coin() -> (secp256k1::PublicKey, Transaction) {
    let public =
        secp256k1::PublicKey::from_secret_key(&HostKeys::secret("m/44'/1'/0'/1/4").unwrap());
    let funding = TransactionData::<Authorized>::from_parts(
        TxVersion::V5,
        BranchId::Nu5,
        0,
        0.into(),
        Some(bundle::Bundle {
            vin: vec![],
            vout: vec![TxOut::new(
                Zatoshis::const_from_u64(500_000),
                TransparentAddress::from_pubkey(&public).script().into(),
            )],
            authorization: bundle::Authorized,
        }),
        None,
        None,
        None,
    )
    .freeze()
    .unwrap();
    (public, funding)
}

/// A payment into change at index 1 that spends `coins` PQ coins of the device's key at
/// index 1, the fixture's coin and twins at the next outpoints. With `legacy`, it also
/// spends the legacy coin.
fn payment_spending(coins: u32, legacy: bool) -> Request {
    let fixture = Pczt::parse(REQUEST, &network(), TARGET).unwrap();
    let coin = &fixture.pq_transparent().inputs()[0];
    let (public, funding) = legacy_coin();
    let legacy_coin = funding.transparent_bundle().unwrap().vout[0].clone();
    // A receiver takes a key derivation, which is slow in a debug build.
    let key = receiver(1);
    let (spent, change_to) = (key.public_key, key.commitment);
    let build = |change| {
        let mut builder = builder(None);
        for next in 0..coins {
            builder
                .add_transparent_pq_input_external::<Infallible>(
                    &spent,
                    OutPoint::new(*coin.prevout_txid().as_ref(), coin.prevout_index() + next),
                    *coin.coin(),
                )
                .unwrap();
        }
        if legacy {
            builder
                .add_transparent_p2pkh_input(
                    public,
                    OutPoint::new(*funding.txid().as_ref(), 0),
                    legacy_coin.clone(),
                )
                .unwrap();
        }
        builder
            .add_transparent_pq_output::<Infallible>(ParameterSet::Bonsai, &change_to, change)
            .unwrap();
        builder
    };
    let rule = zip317::FeeRule::standard();
    let fee = build(Zatoshis::const_from_u64(1)).get_fee(&rule).unwrap();
    let total = (0..coins)
        .map(|_| coin.coin().value())
        .chain(legacy.then(|| legacy_coin.value()))
        .sum::<Option<Zatoshis>>()
        .unwrap();
    let parts = build((total - fee).unwrap())
        .build_for_pczt(UnwrapErr(SysRng), &rule)
        .unwrap()
        .pczt_parts;
    Request {
        envelope: Pczt::from_parts(parts, TARGET).unwrap().serialize(),
        legacy_keys: legacy
            .then_some(LegacyKey {
                internal: true,
                index: 4,
            })
            .into_iter()
            .collect(),
        pq_keys: vec![1; coins as usize],
        ..payment()
    }
}

/// The two-coin payment and the device's reply, which signs both inputs. A signature
/// takes seconds in a debug build, so the tests share one reply.
fn two_coins_signed() -> &'static (Request, Vec<u8>) {
    static SIGNED: OnceLock<(Request, Vec<u8>)> = OnceLock::new();
    SIGNED.get_or_init(|| {
        let request = payment_spending(2, false);
        let reply = sign(&request, 1 << 20).unwrap();
        (request, reply)
    })
}

/// The payment of the fixture's PQ coin and the legacy coin, and the device's reply.
fn legacy_and_pq_signed() -> &'static (Request, Vec<u8>) {
    static SIGNED: OnceLock<(Request, Vec<u8>)> = OnceLock::new();
    SIGNED.get_or_init(|| {
        let request = payment_spending(1, true);
        let reply = sign(&request, 1 << 20).unwrap();
        (request, reply)
    })
}

/// The request `envelope` with the signatures of its `reply`, finalized as the wallet does.
fn finalize(envelope: &[u8], reply: &[u8]) -> Pczt {
    Pczt::parse(envelope, &network(), TARGET)
        .unwrap()
        .combine(Pczt::parse(reply, &network(), TARGET).unwrap())
        .unwrap()
        .finalize()
        .unwrap()
}

/// `envelope` with the signatures that `reply` holds for the PQ inputs `keep` selects.
fn with_signatures(envelope: &[u8], reply: &[u8], keep: impl Fn(usize) -> bool) -> Vec<u8> {
    let reply = Pczt::parse(reply, &network(), TARGET).unwrap();
    let mut pczt = Pczt::parse(envelope, &network(), TARGET).unwrap();
    pczt.sign_bonsai_without_funding(|request| {
        let index = request.pq_input();
        let signature = reply.pq_transparent().inputs()[index].signature();
        Ok::<_, Infallible>(keep(index).then(|| signature.unwrap().to_vec()))
    })
    .unwrap();
    pczt.serialize()
}

/// `envelope` with one bit flipped in the middle of `field`, which occurs in it once.
fn corrupt(envelope: &[u8], field: &[u8]) -> Vec<u8> {
    let at = envelope
        .windows(field.len())
        .position(|bytes| bytes == field)
        .unwrap();
    let mut corrupted = envelope.to_vec();
    corrupted[at + field.len() / 2] ^= 1;
    corrupted
}

/// Where `field`, which occurs in `envelope` once, starts.
fn find(envelope: &[u8], field: &[u8]) -> usize {
    let mut found = envelope
        .windows(field.len())
        .enumerate()
        .filter(|(_, bytes)| *bytes == field)
        .map(|(at, _)| at);
    let at = found.next().unwrap();
    assert_eq!(found.next(), None);
    at
}

/// `envelope` with `old`, which occurs in it once, replaced by `new`.
fn replace(envelope: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    let at = find(envelope, old);
    [&envelope[..at], new, &envelope[at + old.len()..]].concat()
}

/// `envelope` with the final script `old` replaced by `new`, in their wire encoding.
fn replace_script(envelope: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    let encode = |script: &[u8]| postcard::to_allocvec(&Some(script)).unwrap();
    replace(envelope, &encode(old), &encode(new))
}

/// `envelope` with the fields `a` and `b`, of one length and each occurring once, swapped.
fn swap(envelope: &[u8], a: &[u8], b: &[u8]) -> Vec<u8> {
    let (at_a, at_b) = (find(envelope, a), find(envelope, b));
    let mut swapped = envelope.to_vec();
    swapped[at_a..at_a + a.len()].copy_from_slice(b);
    swapped[at_b..at_b + b.len()].copy_from_slice(a);
    swapped
}

/// `envelope`, a Regtest request, moved to Testnet. The two share a coin type, so only
/// the envelope's network byte changes.
fn on_testnet(envelope: &[u8]) -> Vec<u8> {
    let mut moved: Vec<_> = (0..64)
        .filter(|&at| envelope[at] == 2)
        .map(|at| {
            let mut moved = envelope.to_vec();
            moved[at] = 1;
            moved
        })
        .filter(|moved| {
            Pczt::parse_on_device(moved).is_ok_and(|pczt| pczt.network() == NetworkType::Test)
        })
        .collect();
    assert_eq!(moved.len(), 1);
    moved.remove(0)
}

/// `envelope`, the unsigned two-coin payment, with the coin of PQ input `index` replaced by
/// one of the same value that commits to the script `OP_1`, which no key signs. The input
/// carries the final script `script_sig`, if any.
fn spend_op_true(envelope: &[u8], index: usize, script_sig: Option<&[u8]>) -> Vec<u8> {
    let pczt = Pczt::parse(envelope, &network(), TARGET).unwrap();
    let input = &pczt.pq_transparent().inputs()[index];
    // The body is followed by an empty key origin, signature, final script and
    // proprietary map.
    let field = |commitment: &[u8], body: &[u8], script_sig: Option<&[u8]>| {
        [
            commitment,
            &postcard::to_allocvec(body).unwrap(),
            &[0, 0],
            &postcard::to_allocvec(&script_sig).unwrap(),
            &[0],
        ]
        .concat()
    };
    let old = field(input.coin().commitment(), input.body(), None);
    let body = Code(vec![0x51]);
    let op_true = PqOutput::committing_to(ParameterSet::Bonsai, &body).unwrap();
    let new = field(op_true.commitment(), &body.0, script_sig);
    let at = envelope
        .windows(old.len())
        .enumerate()
        .filter(|(_, bytes)| *bytes == old)
        .nth(index)
        .unwrap()
        .0;
    [&envelope[..at], &new, &envelope[at + old.len()..]].concat()
}

/// `envelope` with the value that PQ input 1 claims for its coin raised by one zatoshi. The
/// two-coin payment spends two coins with one value and one commitment.
fn raise_second_coin_value(envelope: &[u8]) -> Vec<u8> {
    let pczt = Pczt::parse(envelope, &network(), TARGET).unwrap();
    let coin = pczt.pq_transparent().inputs()[1].coin();
    let field = |value: u64| {
        [
            postcard::to_allocvec(&value).unwrap(),
            vec![coin.format(), coin.scheme()],
            coin.commitment().to_vec(),
        ]
        .concat()
    };
    let (old, new) = (
        field(coin.value().into_u64()),
        field(coin.value().into_u64() + 1),
    );
    let found: Vec<_> = envelope
        .windows(old.len())
        .enumerate()
        .filter(|(_, bytes)| *bytes == old)
        .map(|(at, _)| at)
        .collect();
    assert_eq!(found.len(), 2);
    [
        &envelope[..found[1]],
        &new,
        &envelope[found[1] + old.len()..],
    ]
    .concat()
}

#[test]
fn signs_the_displayed_payment_and_wallet_verifies_the_mined_transaction() {
    let reviewed = payment().review(&wallet(), 16384).unwrap();
    let review = reviewed.review();
    assert_eq!(review.network, NetworkType::Regtest);
    assert_eq!(review.account, 0);
    assert_eq!(review.fee_zat, 53_000);
    assert_eq!(review.outputs.len(), 2);
    assert_eq!(
        review.outputs[0].address,
        "tmLPctKo9j49rtCSKpwEBpLBeykiTGomGQs"
    );
    assert_eq!(review.outputs[0].amount_zat, 100_000);
    assert!(!review.outputs[0].change);
    assert_eq!(review.outputs[1].address, receiver(1).address);
    assert!(review.outputs[1].change);
    assert_eq!(review.outputs[1].amount_zat, 3_847_000);
    let signed = reviewed.sign(&seed(), &mut HostKeys).unwrap();
    let funding = Transaction::read(FUNDING, BranchId::Nu8).unwrap();
    assert_eq!(
        extract(REQUEST, &signed, &[funding]).txid().to_string(),
        "7d80ec24ed339b472cdc0bbda9444fe56139a0f42c41f15036e9fbf58906cb39"
    );
}

/// The device signs a legacy coin through the firmware's keys beside a PQ coin.
#[test]
fn signs_a_legacy_input_with_the_firmware_keys() {
    let (request, signed) = legacy_and_pq_signed();
    let funding = [
        Transaction::read(FUNDING, BranchId::Nu8).unwrap(),
        legacy_coin().1,
    ];
    extract(&request.envelope, signed, &funding);

    let wrong_key = Request {
        legacy_keys: vec![LegacyKey {
            internal: false,
            index: 4,
        }],
        ..request.clone()
    };
    assert_eq!(sign(&wrong_key, 1 << 20), Err(Error::Key));
}

#[test]
fn refuses_invalid_requests_and_another_seed() {
    let other_seed = [7; 32];
    let other_wallet = SeedFingerprint::from_seed(&other_seed).unwrap().to_bytes();
    assert!(matches!(
        payment().review(&other_wallet, 16384),
        Err(Error::Wallet)
    ));
    let reviewed = Request {
        seed_fingerprint: other_wallet,
        ..payment()
    }
    .review(&other_wallet, 16384)
    .unwrap();
    assert_eq!(reviewed.sign(&seed(), &mut HostKeys), Err(Error::Wallet));
    assert_eq!(sign(&payment(), 4096), Err(Error::Capacity));
    let mut trailing = payment().encode();
    trailing.push(0);
    assert!(matches!(Request::decode(&trailing), Err(Error::Envelope)));
    let mut changed = payment();
    changed.change.as_mut().unwrap().key_index = 3;
    assert_eq!(sign(&changed, 16384), Err(Error::Change));
    changed = payment();
    changed.pq_keys = vec![3];
    assert_eq!(sign(&changed, 16384), Err(Error::Key));
}

/// A retry that already carries the signature, or its final script, fits in the capacity
/// that holds the request, and comes back unchanged.
#[test]
fn retries_reserve_no_reply_space_for_signed_inputs() {
    let signed = sign(&payment(), 16384).unwrap();
    let finalized = Pczt::parse(REQUEST, &network(), TARGET)
        .unwrap()
        .combine(Pczt::parse(&signed, &network(), TARGET).unwrap())
        .unwrap()
        .finalize()
        .unwrap()
        .serialize();
    for retry in [signed, finalized] {
        let request = Request {
            envelope: retry.clone(),
            ..payment()
        };
        let reply = sign(&request, retry.len());
        assert_eq!(reply.map(|reply| reply == retry), Ok(true));
    }
}

/// The review lists only transparent outputs, so a payment of the device's coin into
/// Ironwood is refused before review.
#[test]
fn refuses_a_payment_into_ironwood() {
    let recipient = FullViewingKey::from(&SpendingKey::from_bytes([0; 32]).unwrap())
        .address(Diversifier::from_bytes([0; 11]), Scope::External);
    let build = |value| {
        let mut builder = builder(Some(Anchor::empty_tree()));
        spend_fixture_coin(&mut builder);
        builder
            .add_ironwood_output::<Infallible>(None, recipient, value, MemoBytes::empty())
            .unwrap();
        builder
    };
    let rule = zip317::FeeRule::standard();
    let fee = build(Zatoshis::const_from_u64(1)).get_fee(&rule).unwrap();
    let value = spend_fixture_coin(&mut builder(None));
    let parts = build((value - fee).unwrap())
        .build_for_pczt(UnwrapErr(SysRng), &rule)
        .unwrap()
        .pczt_parts;
    let envelope = Pczt::from_parts(parts, TARGET).unwrap().serialize();
    let payment = Request {
        envelope,
        change: None,
        ..payment()
    };
    assert_eq!(sign(&payment, 1 << 20), Err(Error::Output));
}

/// The fee counts the value balance that an Ironwood bundle declares, and nothing checks
/// that balance against the bundle's actions before the transaction is mined. A request
/// whose Ironwood actions hold no value but whose bundle declares 1,000,000 zatoshis paid
/// into Ironwood shows a fee 1,000,000 zatoshis below what the transparent coins leave, so
/// the device refuses every Ironwood bundle.
#[test]
fn refuses_any_ironwood_bundle() {
    let shielded = 1_000_000;
    let recipient = FullViewingKey::from(&SpendingKey::from_bytes([0; 32]).unwrap())
        .address(Diversifier::from_bytes([0; 11]), Scope::External);
    let mut builder = builder(Some(Anchor::empty_tree()));
    let value = spend_fixture_coin(&mut builder);
    let fee = Zatoshis::const_from_u64(53_000 + shielded);
    builder
        .add_transparent_pq_output::<Infallible>(
            ParameterSet::Bonsai,
            &receiver(1).commitment,
            (value - fee).unwrap(),
        )
        .unwrap();
    builder
        .add_ironwood_output::<Infallible>(None, recipient, Zatoshis::ZERO, MemoBytes::empty())
        .unwrap();
    let parts = builder
        .build_for_pczt(UnwrapErr(SysRng), &fixed::FeeRule::non_standard(fee))
        .unwrap()
        .pczt_parts;
    let honest = Pczt::from_parts(parts, TARGET).unwrap().serialize();
    // The bundle is the envelope's last field. Its value sum precedes its anchor, its note
    // version, and the proof and binding key that a request doesn't carry yet.
    let anchor = honest.len() - 36;
    assert_eq!(honest[anchor - 2..anchor], [0, 0]);
    assert_eq!(honest[anchor], 1);
    assert_eq!(
        honest[anchor + 1..anchor + 33],
        Anchor::empty_tree().to_bytes()
    );
    assert_eq!(honest[anchor + 34..], [0, 0]);
    let forged = [
        &honest[..anchor - 2],
        &postcard::to_allocvec(&(shielded, true)).unwrap(),
        &honest[anchor..],
    ]
    .concat();
    let shown = Pczt::parse(&forged, &network(), TARGET).unwrap();
    assert_eq!(shown.fee().unwrap().into_u64(), 53_000);
    assert!(shown.ironwood_outputs().unwrap().is_empty());
    // The device takes a missing action 0 for a missing bundle, because parsing refuses a
    // bundle without actions. The bundle starts with the one byte at which the envelope,
    // cut and closed without a bundle, still parses.
    let start = (0..anchor)
        .filter(|&at| {
            honest[at] == 1
                && Pczt::parse(&[&honest[..at], &[0]].concat(), &network(), TARGET).is_ok()
        })
        .collect::<Vec<_>>();
    assert_eq!(start.len(), 1);
    let empty = [&honest[..start[0]], &[1, 0], &honest[anchor - 3..]].concat();
    assert!(matches!(
        Pczt::parse(&empty, &network(), TARGET),
        Err(wallet_pczt::v3::Error::InvalidIronwood)
    ));
    for (envelope, refusal) in [
        (forged, Error::Output),
        (honest, Error::Output),
        (empty, Error::Envelope),
    ] {
        let payment = Request {
            envelope,
            ..payment()
        };
        assert_eq!(
            sign(&payment, 1 << 20).map(|reply| reply.len()),
            Err(refusal)
        );
    }
}

/// Common's PQ signer skips an input that already carries a signature or a final script.
/// The device verifies each one first, and refuses a request with one that doesn't
/// verify before review, naming the input. It then signs no other input of a transaction
/// that the network rejects.
#[test]
fn refuses_existing_signatures_and_final_scripts_that_do_not_verify() {
    let (request, reply) = two_coins_signed();
    let signature = |index: usize| {
        let reply = Pczt::parse(reply, &network(), TARGET).unwrap();
        reply.pq_transparent().inputs()[index]
            .signature()
            .unwrap()
            .to_vec()
    };
    let finalized = finalize(&request.envelope, reply);
    let script = |index: usize| {
        finalized.pq_transparent().inputs()[index]
            .script_sig()
            .unwrap()
            .0
            .0
            .clone()
    };
    let finalized_bytes = finalized.serialize();
    let request_with = |envelope| Request {
        envelope,
        ..request.clone()
    };

    // Valid signatures and final scripts need no new signature. A final script is valid
    // for a coin that commits to `OP_1` when it pushes that script.
    for envelope in [
        with_signatures(&request.envelope, reply, |index| index == 1),
        reply.clone(),
        finalized_bytes.clone(),
        spend_op_true(&request.envelope, 0, Some(&[0x01, 0x51])),
        spend_op_true(&request.envelope, 1, Some(&[0x01, 0x51])),
    ] {
        assert!(request_with(envelope).review(&wallet(), 1 << 20).is_ok());
    }

    let first_only = with_signatures(&request.envelope, reply, |index| index == 0);
    let second_only = with_signatures(&request.envelope, reply, |index| index == 1);
    // The final script pushes the signature with its hash type, then the 42-byte body with
    // a one-byte push.
    let body_push = |index: usize| script(index).len() - 43;
    let with_hash_type = |index: usize, hash_type: u8| {
        let mut script = script(index);
        let at = body_push(index) - 1;
        assert_eq!(script[at], 1);
        script[at] = hash_type;
        script
    };
    let around =
        |index: usize, before: &[u8], after: &[u8]| [before, &script(index), after].concat();
    let cases = [
        // Input 0 carries a corrupt signature, and input 1 waits for one.
        (corrupt(&first_only, &signature(0)), 0),
        // Input 1 carries a corrupt signature, and input 0 waits for one.
        (corrupt(&second_only, &signature(1)), 1),
        // Both carry signatures, and that of input 1 is corrupt.
        (corrupt(reply, &signature(1)), 1),
        // Each input carries the other's signature, made by the same key.
        (swap(reply, &signature(0), &signature(1)), 0),
        // Input 1 carries the signature of input 0, and input 0 waits for one.
        (replace(&second_only, &signature(1), &signature(0)), 1),
        // The request moves to Testnet, which shares Regtest's coin type, so the signatures
        // were made under another network's signing context.
        (on_testnet(reply), 0),
        // Input 0 carries its signature, and input 1 claims one zatoshi more for its coin,
        // to which the signature of input 0 also commits.
        (raise_second_coin_value(&first_only), 0),
        // Both are final, and the script of input 0 holds a corrupt signature.
        (corrupt(&finalized_bytes, &script(0)), 0),
        // Both are final, and the script of input 1 is `OP_1`.
        (replace_script(&finalized_bytes, &script(1), &[0x51]), 1),
        // The script of input 0 names `SIGHASH_ALL | SIGHASH_ANYONECANPAY`.
        (
            replace_script(&finalized_bytes, &script(0), &with_hash_type(0, 0x81)),
            0,
        ),
        // The script of input 1 starts with `OP_NOP`, so it is not push-only.
        (
            replace_script(&finalized_bytes, &script(1), &around(1, &[0x61], &[])),
            1,
        ),
        // The script of input 0 ends with an empty push, so its last push is not the body.
        (
            replace_script(&finalized_bytes, &script(0), &around(0, &[], &[0])),
            0,
        ),
        // The script of input 1 pushes `1` before the signature, which leaves two items.
        (
            replace_script(&finalized_bytes, &script(1), &around(1, &[0x51], &[])),
            1,
        ),
        // The script of input 0 pushes the body with `OP_PUSHDATA1`, which is not minimal.
        (
            replace_script(
                &finalized_bytes,
                &script(0),
                &[
                    &script(0)[..body_push(0)],
                    &[0x4c],
                    &script(0)[body_push(0)..],
                ]
                .concat(),
            ),
            0,
        ),
    ];
    let (requests, refusals): (Vec<_>, Vec<_>) = cases
        .into_iter()
        .map(|(envelope, input)| (request_with(envelope), Err(Error::InvalidSignature(input))))
        .unzip();
    assert_eq!(
        requests
            .iter()
            .map(|request| sign(request, 1 << 20).map(|reply| reply.len()))
            .collect::<Vec<_>>(),
        refusals
    );
}

/// The digest of a PQ input also commits to the legacy coins. A retry that carries the
/// device's PQ signature beside a legacy input passes the check, and the device signs the
/// legacy input again to the same reply. The retry with a corrupt PQ signature is refused.
#[test]
fn verifies_existing_signatures_beside_a_legacy_input() {
    let (request, reply) = legacy_and_pq_signed();
    let retry = |envelope| Request {
        envelope,
        ..request.clone()
    };
    assert_eq!(sign(&retry(reply.clone()), 1 << 20).as_ref(), Ok(reply));
    let signed = Pczt::parse(reply, &network(), TARGET).unwrap();
    let signature = signed.pq_transparent().inputs()[0].signature().unwrap();
    assert_eq!(
        sign(&retry(corrupt(reply, signature)), 1 << 20),
        Err(Error::InvalidSignature(0))
    );
}

/// The device reserves reply space for exactly the signatures it adds. A two-coin request
/// fits at the size of the device's reply, and is refused before review one byte below it:
/// with no input signed, with either or both signed, with both final, and with input 0
/// final beside an unsigned input 1. Signed at that size, a request comes back as that
/// reply, byte for byte.
#[test]
fn reserves_the_exact_reply_size_for_unsigned_inputs() {
    let (request, reply) = two_coins_signed();
    let request_with = |envelope| Request {
        envelope,
        ..request.clone()
    };
    let partial = |signed| with_signatures(&request.envelope, reply, |index| index == signed);
    let finalized = finalize(&request.envelope, reply);
    let script = finalized.pq_transparent().inputs()[1].script_sig().unwrap();
    let finalized = finalized.serialize();
    // Input 0 is final, and input 1 waits for a signature. Signing is deterministic, so
    // the wallet's signer adds the device's signature from the shared reply.
    let final_first = replace(
        &finalized,
        &postcard::to_allocvec(&Some(&script.0.0)).unwrap(),
        &[0],
    );
    let final_first_reply = with_signatures(&final_first, reply, |index| index == 1);
    let cases = [
        (request.envelope.clone(), reply),
        (partial(0), reply),
        (partial(1), reply),
        (reply.clone(), reply),
        (finalized.clone(), &finalized),
        (final_first, &final_first_reply),
    ];
    for (envelope, reply) in &cases {
        let review = |capacity| {
            request_with(envelope.clone())
                .review(&wallet(), capacity)
                .map(|_| ())
        };
        assert_eq!(review(reply.len()), Ok(()));
        assert_eq!(review(reply.len() - 1), Err(Error::Capacity));
    }
    // Signing the first case made the shared reply. The last case would repeat the
    // signature of input 1 that the second case makes.
    for (envelope, reply) in &cases[1..5] {
        assert_eq!(
            sign(&request_with(envelope.clone()), reply.len()).as_ref(),
            Ok(*reply)
        );
    }
}

/// A legacy input is signed again on each request. Its reservation, 112 bytes, bounds what
/// a compressed public key and a DER signature add, so a payment of a PQ coin and a legacy
/// coin fits within the bound, and the device never signs a reply it then refuses.
#[test]
fn reserves_an_upper_bound_for_legacy_signatures() {
    let (request, reply) = legacy_and_pq_signed();
    let bound = request.envelope.len() + 7814 + 112;
    assert!(reply.len() <= bound, "{} > {bound}", reply.len());
    let review = |capacity| request.clone().review(&wallet(), capacity).map(|_| ());
    assert_eq!(review(bound), Ok(()));
    assert_eq!(review(bound - 1), Err(Error::Capacity));
}

/// The firmware's keys, counting the signatures they make.
#[derive(Default)]
struct CountingKeys {
    signatures: usize,
}
impl LegacyKeys for CountingKeys {
    fn public_key(&mut self, path: &str) -> Option<[u8; 33]> {
        HostKeys.public_key(path)
    }
    fn sign(&mut self, path: &str, digest: [u8; 32]) -> Option<Vec<u8>> {
        self.signatures += 1;
        HostKeys.sign(path, digest)
    }
}

/// Common's PQ signer checks that an input's coin is single-key, and the device checks the
/// input's key, only on reaching that input, after the inputs before it were signed. The
/// device checks every input that waits for a signature first. A coin that no key signs
/// is refused at review, at either position. A key that does not match its input, at
/// either position, or that the device cannot derive, is refused before the device signs
/// any input, legacy or PQ.
#[test]
fn checks_every_input_before_the_first_signature() {
    let request = payment_spending(2, false);
    for index in 0..2 {
        let request = Request {
            envelope: spend_op_true(&request.envelope, index, None),
            ..request.clone()
        };
        assert_eq!(
            request.review(&wallet(), 1 << 20).map(|_| ()),
            Err(Error::Key)
        );
    }
    let with_legacy = payment_spending(2, true);
    for pq_keys in [vec![1, 3], vec![3, 1], vec![1, u32::MAX]] {
        let request = Request {
            pq_keys,
            ..with_legacy.clone()
        };
        let mut keys = CountingKeys::default();
        let signed = Request::decode(&request.encode())
            .unwrap()
            .review(&wallet(), 1 << 20)
            .unwrap()
            .sign(&seed(), &mut keys);
        assert_eq!((signed, keys.signatures), (Err(Error::Key), 0));
    }
}
