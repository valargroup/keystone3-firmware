//! The wallet mined the funding transaction at Regtest height 111, on Zakura 1.9.3, the NU8
//! release that Testnet runs: Bonsai 0.4.0-rc.2 under the fixed signing context, BLAKE2b
//! output commitments and ZIP 333 keys. Its disposable seed starts with 110 as a little-endian u32, followed
//! by 28 bytes of decimal 42.
use core::convert::Infallible;
use keystone_bonsai_regtest_signer::{
    Change, Error, LegacyKey, LegacyKeys, Network, REPLY_CAPACITY, Request,
};
use orchard::{
    Anchor, NOTE_COMMITMENT_TREE_DEPTH, Note, NoteVersion,
    keys::{Diversifier, FullViewingKey, Scope, SpendingKey},
    note::{ExtractedNoteCommitment, RandomSeed, Rho},
    tree::{MerkleHashOrchard, MerklePath},
    value::NoteValue,
};
use primitives::transaction::{
    Authorized, Transaction, TransactionData, TxVersion,
    builder::{BuildConfig, Builder, BundlePadding},
    fees::zip317,
    v7::PqTxOut,
};
use protocol::{
    consensus::{BlockHeight, BranchId, NetworkType},
    local_consensus::LocalNetwork,
    memo::MemoBytes,
    value::{ZatBalance, Zatoshis},
};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use std::sync::OnceLock;
use transparent::{
    address::TransparentAddress,
    bundle::{self, OutPoint, TxOut},
    keys::{AccountPrivKey, NonHardenedChildIndex},
    pq::{ParameterSet, output::PqOutput, threshold::Threshold},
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
        network: Network::Regtest,
        seed_fingerprint: wallet(),
        account: 0,
        legacy_keys: vec![],
        pq_keys: vec![0],
        change: Some(Change {
            pq_output: 0,
            key_index: 0,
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
    let finalized = finalize(envelope, signed);
    finalized.verify_spent_coins(funding).unwrap();
    finalized.extract().unwrap()
}

fn builder(
    orchard_anchor: Option<Anchor>,
    ironwood_anchor: Option<Anchor>,
) -> Builder<LocalNetwork, ()> {
    Builder::new(
        network(),
        TARGET,
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor,
            ironwood_anchor,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    )
}

/// Adds the fixture's PQ coin, owned by the device's PQ key at index 0.
fn spend_fixture_coin(builder: &mut Builder<LocalNetwork, ()>) -> Zatoshis {
    let request = Pczt::parse(REQUEST, &network(), TARGET).unwrap();
    let coin = &request.pq_transparent().inputs()[0];
    builder
        .add_transparent_pq_input_external::<Infallible>(
            &receiver(0).public_key,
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

/// A payment into change at index 0 that spends `coins` PQ coins of the device's key at
/// index 0, the fixture's coin and twins at the next outpoints. With `legacy`, it also
/// spends the legacy coin.
fn payment_spending(coins: u32, legacy: bool) -> Request {
    let fixture = Pczt::parse(REQUEST, &network(), TARGET).unwrap();
    let coin = &fixture.pq_transparent().inputs()[0];
    let (public, funding) = legacy_coin();
    let legacy_coin = funding.transparent_bundle().unwrap().vout[0].clone();
    // A receiver takes a key derivation, which is slow in a debug build.
    let key = receiver(0);
    let (spent, change_to) = (key.public_key, key.commitment);
    let build = |change| {
        let mut builder = builder(None, None);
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
        pq_keys: vec![0; coins as usize],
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

/// The one signature that PQ input `index` of `pczt` carries.
fn signature(pczt: &Pczt, index: usize) -> Vec<u8> {
    let input = &pczt.pq_transparent().inputs()[index];
    input.partial_signatures().values().next().unwrap().clone()
}

/// `envelope` with the signatures that `reply` holds for the PQ inputs `keep` selects.
fn with_signatures(envelope: &[u8], reply: &[u8], keep: impl Fn(usize) -> bool) -> Vec<u8> {
    let reply = Pczt::parse(reply, &network(), TARGET).unwrap();
    let mut pczt = Pczt::parse(envelope, &network(), TARGET).unwrap();
    pczt.sign_bonsai(|request| {
        let index = request.pq_input();
        Ok::<_, Infallible>(keep(index).then(|| signature(&reply, index)))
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

/// `envelope`, the unsigned two-coin payment, with the coin of PQ input `index` replaced by
/// one of the same value that commits to the script `OP_1`, which no key signs.
fn spend_op_true(envelope: &[u8], index: usize) -> Vec<u8> {
    let pczt = Pczt::parse(envelope, &network(), TARGET).unwrap();
    let input = &pczt.pq_transparent().inputs()[index];
    // The commitment is followed by the body.
    let field = |commitment: &[u8], body: &[u8]| {
        [commitment, &postcard::to_allocvec(&Some(body)).unwrap()].concat()
    };
    let old = field(input.coin().commitment(), input.body().unwrap());
    let body = Code(vec![0x51]);
    let op_true = PqOutput::committing_to(ParameterSet::Bonsai, &body).unwrap();
    let new = field(op_true.commitment(), &body.0);
    let at = envelope
        .windows(old.len())
        .enumerate()
        .filter(|(_, bytes)| *bytes == old)
        .nth(index)
        .unwrap()
        .0;
    [&envelope[..at], &new, &envelope[at + old.len()..]].concat()
}

#[test]
fn signs_the_displayed_payment_and_wallet_verifies_the_mined_transaction() {
    let reviewed = payment().review(&wallet(), 16384).unwrap();
    let review = reviewed.review();
    assert_eq!(review.network, NetworkType::Regtest);
    assert_eq!(review.account, 0);
    assert_eq!(review.fee_zat, 50_000);
    assert_eq!(review.outputs.len(), 2);
    assert_eq!(
        review.outputs[0].address,
        "tmLPctKo9j49rtCSKpwEBpLBeykiTGomGQs"
    );
    assert_eq!(review.outputs[0].amount_zat, 100_000);
    assert!(!review.outputs[0].change);
    assert_eq!(review.outputs[1].address, receiver(0).address);
    assert!(review.outputs[1].change);
    assert_eq!(review.outputs[1].amount_zat, 3_850_000);
    let signed = reviewed.sign(&seed(), &mut HostKeys).unwrap();
    let funding = Transaction::read(FUNDING, BranchId::Nu8).unwrap();
    assert_eq!(
        extract(REQUEST, &signed, &[funding]).txid().to_string(),
        "dc7f7a701ee4c922169d9478329c2239b7d0a3c481c624540b7f4727a3d5d4f9"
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
    // The PCZT's coin type is Testnet's, so a request that names Mainnet doesn't parse.
    let mainnet = Request {
        network: Network::Main,
        ..payment()
    };
    assert_eq!(sign(&mainnet, 16384), Err(Error::Envelope));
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
        let mut builder = builder(None, Some(Anchor::empty_tree()));
        spend_fixture_coin(&mut builder);
        builder
            .add_ironwood_output::<Infallible>(None, recipient, value, MemoBytes::empty())
            .unwrap();
        builder
    };
    let rule = zip317::FeeRule::standard();
    let fee = build(Zatoshis::const_from_u64(1)).get_fee(&rule).unwrap();
    let value = spend_fixture_coin(&mut builder(None, None));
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

/// No request from the wallet carries a Sapling or an Orchard bundle, so the device refuses
/// one before review, even when it moves no value into or out of its pool.
#[test]
fn refuses_an_orchard_bundle_that_moves_no_value() {
    let fvk = FullViewingKey::from(&SpendingKey::from_bytes([0; 32]).unwrap());
    let recipient = fvk.address(Diversifier::from_bytes([0; 11]), Scope::Internal);
    let build = |value| {
        let mut builder = builder(Some(Anchor::empty_tree()), None);
        spend_fixture_coin(&mut builder);
        // Orchard takes only change under NU8.
        builder
            .add_orchard_change_output::<Infallible>(
                fvk.clone(),
                None,
                recipient,
                Zatoshis::ZERO,
                MemoBytes::empty(),
            )
            .unwrap();
        builder
            .add_transparent_output(&TransparentAddress::PublicKeyHash([0; 20]), value)
            .unwrap();
        builder
    };
    let rule = zip317::FeeRule::standard();
    let fee = build(Zatoshis::const_from_u64(1)).get_fee(&rule).unwrap();
    let value = spend_fixture_coin(&mut builder(None, None));
    let parts = build((value - fee).unwrap())
        .build_for_pczt(UnwrapErr(SysRng), &rule)
        .unwrap()
        .pczt_parts;
    let pczt = Pczt::from_parts(parts, TARGET).unwrap();
    assert_eq!(pczt.orchard_value_balance().unwrap(), ZatBalance::zero());
    let request = Request {
        envelope: pczt.serialize(),
        change: None,
        ..payment()
    };
    assert_eq!(sign(&request, 1 << 20), Err(Error::Output));
}

/// The review shows no Ironwood action, so the device refuses an Ironwood spend and payment
/// that net to zero beside its own coin.
#[test]
fn refuses_a_funded_ironwood_transfer_that_nets_to_zero() {
    let fvk = FullViewingKey::from(&SpendingKey::from_bytes([0; 32]).unwrap());
    let recipient = fvk.address(Diversifier::from_bytes([0; 11]), Scope::External);
    let rho = Rho::from_bytes(&[0; 32]).unwrap();
    let note = (0..=u8::MAX)
        .find_map(|byte| {
            let rseed = RandomSeed::from_bytes([byte; 32], &rho).into_option()?;
            Note::from_parts(
                recipient,
                NoteValue::from_raw(100_000),
                rho,
                rseed,
                NoteVersion::V3,
            )
            .into_option()
        })
        .unwrap();
    let path = MerklePath::from_parts(
        0,
        [MerkleHashOrchard::from_bytes(&[0; 32]).unwrap(); NOTE_COMMITMENT_TREE_DEPTH],
    );
    let anchor = path.root(ExtractedNoteCommitment::from(note.commitment()));
    let build = |value| {
        let mut builder = builder(None, Some(anchor));
        spend_fixture_coin(&mut builder);
        builder
            .add_ironwood_spend::<Infallible>(fvk.clone(), note, path.clone())
            .unwrap();
        builder
            .add_ironwood_output::<Infallible>(
                None,
                recipient,
                Zatoshis::const_from_u64(100_000),
                MemoBytes::empty(),
            )
            .unwrap();
        builder
            .add_transparent_output(&TransparentAddress::PublicKeyHash([0; 20]), value)
            .unwrap();
        builder
    };
    let rule = zip317::FeeRule::standard();
    let fee = build(Zatoshis::const_from_u64(1)).get_fee(&rule).unwrap();
    let value = spend_fixture_coin(&mut builder(None, None));
    let parts = build((value - fee).unwrap())
        .build_for_pczt(UnwrapErr(SysRng), &rule)
        .unwrap()
        .pczt_parts;
    let pczt = Pczt::from_parts(parts, TARGET).unwrap();
    assert_eq!(pczt.ironwood_value_balance().unwrap(), ZatBalance::zero());
    let request = Request {
        envelope: pczt.serialize(),
        change: None,
        ..payment()
    };
    assert_eq!(sign(&request, 1 << 20), Err(Error::Output));
}

/// A threshold coin that names the device's key and already carries a cosigner's signature
/// still waits for the device's. The device signs single keys only, so it refuses the
/// request even when an ordinary coin of the same key has it derive that key.
#[test]
fn refuses_a_partly_signed_threshold_coin() {
    let fixture = Pczt::parse(REQUEST, &network(), TARGET).unwrap();
    let coin = &fixture.pq_transparent().inputs()[0];
    let device = receiver(0).public_key;
    let cosigner =
        app_zcash_bonsai::derive_regular_key(&seed(), NetworkType::Regtest, 0, 1).unwrap();
    let threshold = Threshold::sorted(
        ParameterSet::Bonsai,
        2,
        [&device[..], &cosigner.public_key()[..]],
    )
    .unwrap();
    let build = |value| {
        let mut builder = builder(None, None);
        spend_fixture_coin(&mut builder);
        builder
            .add_transparent_pq_threshold_input::<Infallible>(
                &threshold,
                OutPoint::new(*coin.prevout_txid().as_ref(), coin.prevout_index() + 1),
                PqTxOut::new(
                    coin.coin().value(),
                    ParameterSet::Bonsai,
                    threshold.commitment(),
                ),
            )
            .unwrap();
        builder
            .add_transparent_output(&TransparentAddress::PublicKeyHash([0; 20]), value)
            .unwrap();
        builder
    };
    let rule = zip317::FeeRule::standard();
    let fee = build(Zatoshis::const_from_u64(1)).get_fee(&rule).unwrap();
    let total = (coin.coin().value() + coin.coin().value()).unwrap();
    let parts = build((total - fee).unwrap())
        .build_for_pczt(UnwrapErr(SysRng), &rule)
        .unwrap()
        .pczt_parts;
    let mut pczt = Pczt::from_parts(parts, TARGET).unwrap();
    pczt.sign_bonsai(|request| {
        Ok::<_, Infallible>((request.public_key() == cosigner.public_key()).then(|| {
            cosigner
                .sign(request.digest(), request.signing_context())
                .unwrap()
                .to_vec()
        }))
    })
    .unwrap();
    let request = Request {
        envelope: pczt.serialize(),
        pq_keys: vec![0, 0],
        change: None,
        ..payment()
    };
    assert_eq!(sign(&request, 1 << 20), Err(Error::Key));
}

/// The device verifies each signature and final script that a request already carries
/// before review, and refuses a request with one that doesn't verify, naming the input. It
/// then signs no other input of a transaction that the network rejects.
#[test]
fn refuses_existing_signatures_and_final_scripts_that_do_not_verify() {
    let (request, reply) = two_coins_signed();
    let signed = Pczt::parse(reply, &network(), TARGET).unwrap();
    let finalized = finalize(&request.envelope, reply);
    let script = finalized.pq_transparent().inputs()[0]
        .input_script()
        .unwrap()
        .0
        .0
        .clone();
    let finalized = finalized.serialize();
    let request_with = |envelope| Request {
        envelope,
        ..request.clone()
    };

    // Valid signatures and final scripts need no new signature.
    for envelope in [
        with_signatures(&request.envelope, reply, |index| index == 1),
        reply.clone(),
        finalized.clone(),
    ] {
        assert!(request_with(envelope).review(&wallet(), 1 << 20).is_ok());
    }

    let first_only = with_signatures(&request.envelope, reply, |index| index == 0);
    for (envelope, refusal) in [
        // Input 0 carries a corrupt signature, and input 1 waits for one.
        (
            corrupt(&first_only, &signature(&signed, 0)),
            Error::InvalidSignature(0),
        ),
        // Both carry signatures, and that of input 1 is corrupt.
        (
            corrupt(reply, &signature(&signed, 1)),
            Error::InvalidSignature(1),
        ),
        // Both are final, and the script of input 0 holds a corrupt signature.
        (corrupt(&finalized, &script), Error::InvalidSignature(0)),
    ] {
        assert_eq!(
            request_with(envelope)
                .review(&wallet(), 1 << 20)
                .map(|_| ()),
            Err(refusal)
        );
    }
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
    assert_eq!(
        sign(&retry(corrupt(reply, &signature(&signed, 0))), 1 << 20),
        Err(Error::InvalidSignature(0))
    );
}

/// The device reserves reply space for exactly the signatures it adds. A two-coin request
/// fits at the size of the device's reply, and is refused before review one byte below it:
/// with no input signed, with either or both signed, and with both final. Signed at that
/// size, a request comes back as that reply, byte for byte.
#[test]
fn reserves_the_exact_reply_size_for_unsigned_inputs() {
    let (request, reply) = two_coins_signed();
    let request_with = |envelope| Request {
        envelope,
        ..request.clone()
    };
    let partial = |signed| with_signatures(&request.envelope, reply, |index| index == signed);
    let finalized = finalize(&request.envelope, reply).serialize();
    let cases = [
        (request.envelope.clone(), reply),
        (partial(0), reply),
        (partial(1), reply),
        (reply.clone(), reply),
        (finalized.clone(), &finalized),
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
    // Signing the first case made the shared reply.
    for (envelope, reply) in &cases[1..] {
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
    let bonsai = ParameterSet::Bonsai.public_key_bytes() + ParameterSet::Bonsai.signature_bytes();
    let bound = request.envelope.len() + bonsai + 112;
    assert!(reply.len() <= bound, "{} > {bound}", reply.len());
    let review = |capacity| request.clone().review(&wallet(), capacity).map(|_| ());
    assert_eq!(review(bound), Ok(()));
    assert_eq!(review(bound - 1), Err(Error::Capacity));
}

/// The firmware's reply capacity holds a payment of 8 PQ coins and refuses one of 9.
#[test]
fn reply_capacity_fits_eight_pq_coins() {
    let review = |coins| {
        payment_spending(coins, false)
            .review(&wallet(), REPLY_CAPACITY)
            .map(|_| ())
    };
    assert_eq!(review(8), Ok(()));
    assert_eq!(review(9), Err(Error::Capacity));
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

/// The device checks every input that waits for a signature before it signs any. A coin
/// that no key signs is refused at review, at either position. A key that does not match
/// its input, at either position, or that the device cannot derive, is refused before the
/// device signs any input, legacy or PQ.
#[test]
fn checks_every_input_before_the_first_signature() {
    let request = payment_spending(2, false);
    for index in 0..2 {
        let request = Request {
            envelope: spend_op_true(&request.envelope, index),
            ..request.clone()
        };
        assert_eq!(
            request.review(&wallet(), 1 << 20).map(|_| ()),
            Err(Error::Key)
        );
    }
    let with_legacy = payment_spending(2, true);
    for pq_keys in [vec![0, 3], vec![3, 0], vec![0, u32::MAX]] {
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
