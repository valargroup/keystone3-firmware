//! QR-only voting authorizations for the first hardware account.
use crate::{errors::ZcashError, DeviceRng};
use alloc::string::ToString;
use zcash_vendor::{
    orchard::keys::{SpendAuthorizingKey, SpendingKey},
    pasta_curves::{group::ff::PrimeField, Fp, Fq},
    zcash_protocol::consensus::{Network, NetworkConstants},
};

pub fn handles(data: &[u8]) -> bool {
    data.starts_with(b"ZVT1")
}

fn invalid() -> ZcashError {
    ZcashError::InvalidPczt("Invalid voting delegation".to_string())
}

pub struct Vote {
    round: [u8; 32],
    authority: [u8; 32],
    fingerprint: [u8; 32],
    digest: [u8; 32],
    rho: [u8; 32],
    rseed: [u8; 32],
    nf: [u8; 32],
    rk: [u8; 32],
    alpha: Fq,
    network: Network,
}

pub fn check(data: &[u8], network: Network, account: u32, usb: bool) -> Result<Vote, ZcashError> {
    let coin = network.coin_type();
    if usb
        || account != 0
        || data.len() != 1117
        || !handles(data)
        || data[4..8] != coin.to_le_bytes()
        || data[296] != 2
        || data[8..40] == [0; 32]
    {
        return Err(invalid());
    }
    let field = |i| data[i..i + 32].try_into().map_err(|_| invalid());
    let alpha = Option::from(Fq::from_repr(field(8)?)).ok_or_else(invalid)?;
    let hash = blake2b_simd::Params::new().hash_length(32).hash(data);
    Ok(Vote {
        round: field(264)?,
        authority: field(232)?,
        digest: digest(&data[297..])?,
        rho: vote_rho(data)?,
        rseed: field(40)?,
        nf: field(329)?,
        rk: field(361)?,
        alpha,
        network,
        fingerprint: hash.as_bytes().try_into().map_err(|_| invalid())?,
    })
}

impl Vote {
    /// Identifiers to show from the exact request that was checked.
    pub fn round(&self) -> &[u8; 32] {
        &self.round
    }
    pub fn authority(&self) -> &[u8; 32] {
        &self.authority
    }
    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    /// Recheck the complete request against the one approved by the user.
    pub fn sign(self, reviewed: &[u8; 32], seed: &[u8]) -> Result<[u8; 64], ZcashError> {
        if reviewed != &self.fingerprint {
            return Err(invalid());
        }
        // Keep both keys inside this boundary. A caller supplies neither a
        // viewing key nor a digest. Reject changed reviews before deriving keys.
        use app_zcash_hw_key::{NetworkType, Secrets};
        let network = match self.network {
            Network::MainNetwork => NetworkType::Main,
            Network::TestNetwork => NetworkType::Test,
        };
        let keys = Secrets::from_seed(seed, network).map_err(|_| invalid())?;
        // The key-switch and signing libraries use distinct Orchard types.
        let sk = SpendingKey::from_bytes(*keys.spending_key().to_bytes())
            .into_option()
            .ok_or_else(invalid)?;
        let ask = SpendAuthorizingKey::from(&sk);

        use zcash_vendor::{
            orchard::{
                keys::{FullViewingKey, SpendValidatingKey},
                note::{Note, NoteVersion, RandomSeed, Rho},
                value::NoteValue,
            },
            zip32::Scope,
        };

        let rk = SpendValidatingKey::from(&ask).randomize(&self.alpha);
        if <[u8; 32]>::from(&rk) != self.rk {
            return Err(invalid());
        }
        let rho = Rho::from_bytes(&self.rho)
            .into_option()
            .ok_or_else(invalid)?;
        let seed = RandomSeed::from_bytes(self.rseed, &rho)
            .into_option()
            .ok_or_else(invalid)?;
        let switched = keys.switched_viewing_key().ok_or_else(invalid)?;
        let fvk = FullViewingKey::from_bytes(&switched).ok_or_else(invalid)?;
        let note = Note::from_parts(
            fvk.address_at(0u32, Scope::External),
            NoteValue::from_raw(1),
            rho,
            seed,
            NoteVersion::V3,
        )
        .into_option()
        .ok_or_else(invalid)?;
        if note.nullifier(&fvk).to_bytes() != self.nf {
            return Err(invalid());
        }
        Ok((&ask.randomize(&self.alpha).sign(DeviceRng, &self.digest)).into())
    }
}

fn hash(personal: &[u8; 16], parts: &[&[u8]]) -> Result<[u8; 32], ZcashError> {
    let mut state = blake2b_simd::Params::new()
        .hash_length(32)
        .personal(personal)
        .to_state();
    for part in parts {
        state.update(part);
    }
    state
        .finalize()
        .as_bytes()
        .try_into()
        .map_err(|_| invalid())
}

// TX1 is exactly one Ironwood v3 action on NU6.3. No optional bundles,
// lock time, expiry or value balance. Never accept a host-supplied sighash.
fn digest(a: &[u8]) -> Result<[u8; 32], ZcashError> {
    let compact = hash(b"ZTxIdIrnActCH_v6", &[&a[32..64], &a[96..212]])?;
    let memo = hash(b"ZTxIdIrnActMH_v6", &[&a[212..724]])?;
    let other = hash(b"ZTxIdIrnActNH_v6", &[&a[..32], &a[64..96], &a[724..]])?;
    let iron = hash(
        b"ZTxIdIronwd_H_v6",
        &[&compact, &memo, &other, &[7], &[0; 8]],
    )?;
    let header = hash(
        b"ZTxIdHeadersHash",
        &[
            &[6, 0, 0, 128, 0x98, 0xb6, 0x84, 0xd8, 0x5b, 0x16, 0xa5, 0x37],
            &[0; 8],
        ],
    )?;
    hash(
        b"ZcashTxHash_\x5b\x16\xa5\x37",
        &[
            &header,
            &hash(b"ZTxIdTranspaHash", &[])?,
            &hash(b"ZTxIdSaplingHash", &[])?,
            &hash(b"ZTxIdOrchardH_v6", &[])?,
            &iron,
        ],
    )
}

// Match the delegation circuit's rho_binding_hash. The note's rho must be
// derived here. A host-selected rho could identify an actual payment note.
fn vote_rho(data: &[u8]) -> Result<[u8; 32], ZcashError> {
    use halo2_poseidon::{ConstantLength, Hash, P128Pow5T3};
    let mut fields = [Fp::from(0); 7];
    for (field, bytes) in fields.iter_mut().zip(data[72..296].chunks_exact(32)) {
        *field = Fp::from_repr(bytes.try_into().map_err(|_| invalid())?)
            .into_option()
            .ok_or(invalid())?;
    }
    Ok(Hash::<_, P128Pow5T3, ConstantLength<7>, 3, 2>::init()
        .hash(fields)
        .to_repr())
}
