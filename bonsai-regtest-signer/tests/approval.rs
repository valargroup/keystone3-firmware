//! The wallet mined the funding transaction at Regtest height 111. Its disposable seed
//! starts with 110 as a little-endian u32, followed by 28 bytes of decimal 42.
use core::convert::Infallible;
use keystone_bonsai_regtest_signer::{Change, Error, LegacyKey, LegacyKeys, Request};
use orchard::{
    Anchor,
    keys::{Diversifier, FullViewingKey, Scope, SpendingKey},
};
use primitives::transaction::{
    Authorized, Transaction, TransactionData, TxVersion,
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
use transparent::{
    address::TransparentAddress,
    bundle::{self, OutPoint, TxOut},
    keys::{AccountPrivKey, NonHardenedChildIndex},
    pq::ParameterSet,
};
use wallet_pczt::v3::Pczt;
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
        seed_fingerprint: wallet(),
        account: 0,
        legacy_keys: &[],
        pq_keys: &[1],
        change: Some(Change {
            pq_output: 0,
            key_index: 2,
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

fn sign(request: &Request, capacity: usize) -> Result<Vec<u8>, Error> {
    request
        .review(&wallet(), &network(), TARGET, capacity)?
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
            &app_zcash_bonsai::provision(&seed(), 0, 1)
                .unwrap()
                .public_key,
            OutPoint::new(*coin.prevout_txid().as_ref(), coin.prevout_index()),
            *coin.coin(),
        )
        .unwrap();
    coin.coin().value()
}

#[test]
fn signs_the_displayed_payment_and_wallet_verifies_the_mined_transaction() {
    let reviewed = payment()
        .review(&wallet(), &network(), TARGET, 16384)
        .unwrap();
    let review = reviewed.review();
    assert_eq!(review.account, 0);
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
        app_zcash_bonsai::provision(&seed(), 0, 2).unwrap().address
    );
    assert!(review.outputs[1].change);
    assert_eq!(review.outputs[1].amount_zat, 3_847_000);
    let signed = reviewed.sign(&seed(), &mut HostKeys).unwrap();
    let funding = Transaction::read(FUNDING, BranchId::Nu8).unwrap();
    assert_eq!(
        extract(REQUEST, &signed, &[funding]).txid().to_string(),
        "7e870377ab0d25d09ba369ad42e9a45688ebb9b20498871621cdfe51bb9a55de"
    );
}

/// The device signs a legacy coin through the firmware's keys beside a PQ coin.
#[test]
fn signs_a_legacy_input_with_the_firmware_keys() {
    let path = "m/44'/1'/0'/1/4";
    let public = secp256k1::PublicKey::from_secret_key(&HostKeys::secret(path).unwrap());
    let legacy_funding = TransactionData::<Authorized>::from_parts(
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
    let build = |output| {
        let mut builder = builder(None);
        spend_fixture_coin(&mut builder);
        builder
            .add_transparent_p2pkh_input(
                public,
                OutPoint::new(*legacy_funding.txid().as_ref(), 0),
                legacy_funding.transparent_bundle().unwrap().vout[0].clone(),
            )
            .unwrap();
        let change = app_zcash_bonsai::provision(&seed(), 0, 2).unwrap();
        builder
            .add_transparent_pq_output::<Infallible>(
                ParameterSet::Bonsai,
                &change.commitment,
                output,
            )
            .unwrap();
        builder
    };
    let rule = zip317::FeeRule::standard();
    let fee = build(Zatoshis::const_from_u64(1)).get_fee(&rule).unwrap();
    let total =
        (spend_fixture_coin(&mut builder(None)) + Zatoshis::const_from_u64(500_000)).unwrap();
    let parts = build((total - fee).unwrap())
        .build_for_pczt(UnwrapErr(SysRng), &rule)
        .unwrap()
        .pczt_parts;
    let envelope = Pczt::from_parts(parts, TARGET).unwrap().serialize();
    let mut legacy_bytes = vec![];
    legacy_funding.write(&mut legacy_bytes).unwrap();
    let request = Request {
        envelope: &envelope,
        funding_transactions: &[FUNDING, &legacy_bytes],
        legacy_keys: &[LegacyKey {
            internal: true,
            index: 4,
        }],
        ..payment()
    };
    let signed = sign(&request, 1 << 20).unwrap();
    let funding = [
        Transaction::read(FUNDING, BranchId::Nu8).unwrap(),
        legacy_funding,
    ];
    extract(&envelope, &signed, &funding);

    let wrong_key = Request {
        legacy_keys: &[LegacyKey {
            internal: false,
            index: 4,
        }],
        ..request
    };
    assert_eq!(sign(&wrong_key, 1 << 20), Err(Error::Key));
}

#[test]
fn refuses_invalid_requests_and_another_seed() {
    let other_seed = [7; 32];
    let other_wallet = SeedFingerprint::from_seed(&other_seed).unwrap().to_bytes();
    assert!(matches!(
        payment().review(&other_wallet, &network(), TARGET, 16384),
        Err(Error::Wallet)
    ));
    let reviewed = Request {
        seed_fingerprint: other_wallet,
        ..payment()
    }
    .review(&other_wallet, &network(), TARGET, 16384)
    .unwrap();
    assert_eq!(reviewed.sign(&seed(), &mut HostKeys), Err(Error::Wallet));
    assert_eq!(sign(&payment(), 4096), Err(Error::Capacity));
    assert!(matches!(
        payment().review(&wallet(), &network(), BlockHeight::from_u32(102), 16384),
        Err(Error::Envelope)
    ));
    let mut changed = payment();
    changed.change.as_mut().unwrap().key_index = 3;
    assert_eq!(sign(&changed, 16384), Err(Error::Change));
    changed = payment();
    changed.funding_transactions = &[];
    assert_eq!(sign(&changed, 16384), Err(Error::Funding));
    changed = payment();
    changed.pq_keys = &[3];
    assert_eq!(sign(&changed, 16384), Err(Error::Key));
}

/// A retry that already carries the signature, or its final script, fits in the capacity
/// that holds the request and its funding, and comes back unchanged.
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
            envelope: &retry,
            ..payment()
        };
        let reply = sign(&request, retry.len() + FUNDING.len());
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
        envelope: &envelope,
        change: None,
        ..payment()
    };
    assert!(matches!(
        payment.review(&wallet(), &network(), TARGET, 1 << 20),
        Err(Error::Output)
    ));
}
