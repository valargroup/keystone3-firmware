//! A zero-knowledge STARK whose prover keeps about two trace-sized buffers in memory.
//!
//! Plonky3's prover holds the whole low-degree extension of the trace, 16 to 32 times its size,
//! which caps what fits in a hardware wallet's 8 MB. This prover proves the same kind of
//! statement, any `p3_air::Air` over KoalaBear, but never materializes the extension:
//!
//! - The trace is kept as column coefficients. The extension domain `L`, 8 times the trace
//!   height, splits into 8 cosets of the trace domain `H`. The prover evaluates every column on
//!   one coset at a time, a buffer the size of the trace, hashes those rows into the commitment
//!   and, in a second pass, evaluates the constraints on them. A coset of `H` is closed under
//!   the next-row shift, so each row's successor is in the same buffer.
//! - The FRI input is a random linear combination of the columns, so it is accumulated in
//!   coefficient form one column at a time.
//! - Merkle trees keep only their upper levels. Once the queries are known, a last pass over
//!   the cosets recomputes the opened rows and rebuilds the leaf blocks under them.
//!
//! Zero knowledge follows the usual recipe, and like Plonky3's `HidingFriPcs` it is unaudited:
//! each trace column `t` is committed as `t + Z_H r` with `r` random of degree below the trace
//! height, the quotient chunks carry telescoping random masks, a random polynomial is batched
//! into the FRI input, and every Merkle leaf is salted. Masks come from a seeded ChaCha stream
//! per column, regenerated on each pass rather than stored.
//!
//! The FRI settings match Plonky3's `new_benchmark_zk`: blowup 4 over the masked degree, 100
//! queries and 16 bits of grinding. The hash is Poseidon2 or BLAKE3; see [`Hasher`].

use alloc::{vec, vec::Vec};
use core::ops::{Add, Mul, Sub};

use p3_air::{Air, AirBuilder, BaseAir, RowWindow};
use p3_blake3::Blake3;
use p3_challenger::{
    CanObserve, CanSampleBits, DuplexChallenger, FieldChallenger, GrindingChallenger,
    HashChallenger, SerializingChallenger32,
};
use p3_field::extension::BinomialExtensionField;
use p3_field::{
    batch_multiplicative_inverse, BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32,
    TwoAdicField,
};
use p3_koala_bear::{default_koalabear_poseidon2_16, KoalaBear, Poseidon2KoalaBear};
use p3_symmetric::{CryptographicHasher, Hash, Permutation};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub(crate) type Val = KoalaBear;
pub(crate) type Ext = BinomialExtensionField<Val, 4>;
type Perm = Poseidon2KoalaBear<16>;
type Salt = [Val; SALT];

const SALT: usize = 4;
/// The extension domain is `2^LOG_BLOWUP` times the masked trace degree, twice the height.
const LOG_BLOWUP: usize = 2;
const QUERIES: usize = 100;
const POW_BITS: usize = 16;
/// FRI stops folding at polynomials of degree below `2^LOG_FINAL`.
const LOG_FINAL: usize = 3;
/// Constraint degree the quotient is sized for, as Plonky3 counts it.
const MAX_DEGREE: usize = 3;
/// A degree-3 constraint over columns of degree below `2n`, divided by `Z_H`, has degree below
/// `5n`, so the quotient splits into 5 chunks of `n` coefficients.
const CHUNKS: usize = 2 * MAX_DEGREE - 1;
/// Base columns in the quotient commitment: each chunk and the FRI mask are degree-4 extension
/// polynomials.
const QUOTIENT_WIDTH: usize = 4 * (CHUNKS + 1);
/// Merkle trees drop their bottom levels while the leaves queries rehash to rebuild them stay
/// below `1 / 2^REHASH_SHARE` of the leaves committed, so rehashing adds at most that share.
const REHASH_SHARE: usize = 3;

const TAG_TRACE_MASK: u64 = 1;
const TAG_SALTS: u64 = 2;
const TAG_QUOTIENT_MASK: u64 = 3;

/// The hash behind the Merkle trees, the leaf salts and Fiat-Shamir.
pub(crate) trait Hasher: Sized {
    type Digest: Copy + Default + PartialEq + Serialize + DeserializeOwned;
    type Challenger: FieldChallenger<Val> + GrindingChallenger<Witness = Val>;

    fn new() -> Self;
    /// The digest of a leaf's field elements.
    fn leaf(&self, values: impl IntoIterator<Item = Val>) -> Self::Digest;
    fn compress(&self, left: &Self::Digest, right: &Self::Digest) -> Self::Digest;
    /// A leaf's salt, from a secret `key` and the leaf's tree and index.
    fn salt(&self, key: &[Val; 8], tree: usize, leaf: usize) -> Salt;
    fn challenger(&self) -> Self::Challenger;
    fn observe(challenger: &mut Self::Challenger, digest: &Self::Digest);
}

/// Poseidon2 over KoalaBear, which a proof checked inside another circuit would need. Leaves
/// absorb 8 elements per permutation by overwriting, as Plonky3's `PaddingFreeSponge` does.
pub(crate) struct Poseidon2(Perm);

impl Hasher for Poseidon2 {
    type Digest = [Val; 8];
    type Challenger = DuplexChallenger<Val, Perm, 16, 8>;

    fn new() -> Self {
        Self(default_koalabear_poseidon2_16())
    }

    fn leaf(&self, values: impl IntoIterator<Item = Val>) -> [Val; 8] {
        let mut state = [Val::ZERO; 16];
        let mut position = 0;
        for value in values {
            state[position] = value;
            position += 1;
            if position == 8 {
                self.0.permute_mut(&mut state);
                position = 0;
            }
        }
        if position > 0 {
            self.0.permute_mut(&mut state);
        }
        state[..8].try_into().expect("8 of 16")
    }

    fn compress(&self, left: &[Val; 8], right: &[Val; 8]) -> [Val; 8] {
        let mut state = [Val::ZERO; 16];
        state[..8].copy_from_slice(left);
        state[8..].copy_from_slice(right);
        self.0.permute_mut(&mut state);
        state[..8].try_into().expect("8 of 16")
    }

    fn salt(&self, key: &[Val; 8], tree: usize, leaf: usize) -> Salt {
        let mut state = [Val::ZERO; 16];
        state[..8].copy_from_slice(key);
        state[8] = Val::from_usize(tree);
        state[9] = Val::from_usize(leaf);
        self.0.permute_mut(&mut state);
        state[..SALT].try_into().expect("SALT of 16")
    }

    fn challenger(&self) -> Self::Challenger {
        DuplexChallenger::new(self.0.clone())
    }

    fn observe(challenger: &mut Self::Challenger, digest: &[Val; 8]) {
        challenger.observe_slice(digest);
    }
}

/// BLAKE3 over the elements' little-endian bytes, much cheaper on a microcontroller without
/// vector units but costly to verify inside a circuit.
pub(crate) struct Blake3Hash;

impl Hasher for Blake3Hash {
    type Digest = [u8; 32];
    type Challenger = SerializingChallenger32<Val, HashChallenger<u8, Blake3, 32>>;

    fn new() -> Self {
        Self
    }

    fn leaf(&self, values: impl IntoIterator<Item = Val>) -> [u8; 32] {
        Blake3.hash_iter(
            values
                .into_iter()
                .flat_map(|value| value.as_canonical_u32().to_le_bytes()),
        )
    }

    fn compress(&self, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        Blake3.hash_iter(left.iter().chain(right).copied())
    }

    fn salt(&self, key: &[Val; 8], tree: usize, leaf: usize) -> Salt {
        let words = [Val::from_usize(tree), Val::from_usize(leaf)];
        let digest = self.leaf(key.iter().chain(&words).copied());
        core::array::from_fn(|i| {
            Val::from_u32(u32::from_le_bytes(
                digest[4 * i..4 * i + 4].try_into().expect("4 bytes"),
            ))
        })
    }

    fn challenger(&self) -> Self::Challenger {
        SerializingChallenger32::from_hasher(Vec::new(), Blake3)
    }

    fn observe(challenger: &mut Self::Challenger, digest: &[u8; 32]) {
        challenger.observe(Hash::<Val, u8, 32>::from(*digest));
    }
}

/// A proof, with every opened row and Merkle path.
#[derive(Serialize, Deserialize)]
#[serde(bound = "")]
pub(crate) struct Proof<H: Hasher> {
    trace_root: H::Digest,
    quotient_root: H::Digest,
    trace_at_zeta: Vec<Ext>,
    trace_at_zeta_next: Vec<Ext>,
    quotient_at_zeta: Vec<Ext>,
    fri_roots: Vec<H::Digest>,
    final_poly: Vec<Ext>,
    pow_witness: Val,
    queries: Vec<Query<H>>,
}

impl<H: Hasher> Proof<H> {
    /// The proof-of-work witness. The search tries candidates `0, 1, 2, ...` in turn when it
    /// runs on one thread, as on the device, so this plus one counts the tries.
    pub(crate) fn pow_witness(&self) -> u32 {
        self.pow_witness.as_canonical_u32()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(bound = "")]
struct Query<H: Hasher> {
    trace_row: Vec<Val>,
    trace_salt: Salt,
    trace_path: Vec<H::Digest>,
    quotient_row: Vec<Val>,
    quotient_salt: Salt,
    quotient_path: Vec<H::Digest>,
    fri: Vec<FriStep<H>>,
}

/// One FRI layer's opening: the folding partner of the value the verifier already has.
#[derive(Serialize, Deserialize)]
#[serde(bound = "")]
struct FriStep<H: Hasher> {
    sibling: Ext,
    salt: Salt,
    path: Vec<H::Digest>,
}

/// Why a trace could not be proved.
#[derive(Debug)]
pub(crate) struct Unsatisfied;

/// `x`'s low `bits` bits reversed.
fn reverse_bits(x: usize, bits: usize) -> usize {
    if bits == 0 {
        0
    } else {
        x.reverse_bits() >> (usize::BITS as usize - bits)
    }
}

fn log2(n: usize) -> usize {
    debug_assert!(n.is_power_of_two());
    n.trailing_zeros() as usize
}

/// Radix-2 transforms over subgroups of size up to `2^log_max`, with shared twiddles.
struct Ntt {
    log_max: usize,
    roots: Vec<Val>,
    inverse_roots: Vec<Val>,
}

impl Ntt {
    fn new(log_max: usize) -> Self {
        let half = (1 << log_max) / 2;
        let root = Val::two_adic_generator(log_max);
        Self {
            log_max,
            roots: root.powers().take(half).collect(),
            inverse_roots: root.inverse().powers().take(half).collect(),
        }
    }

    /// Evaluations at `ω^k` of the polynomial with coefficients `a`, in place.
    fn dft<T>(&self, a: &mut [T])
    where
        T: Copy + Add<Output = T> + Sub<Output = T> + Mul<Val, Output = T>,
    {
        self.transform(a, &self.roots);
    }

    /// Coefficients from evaluations at `ω^k`, in place.
    fn idft<T>(&self, a: &mut [T])
    where
        T: Copy + Add<Output = T> + Sub<Output = T> + Mul<Val, Output = T>,
    {
        self.transform(a, &self.inverse_roots);
        let scale = Val::from_usize(a.len()).inverse();
        for x in a.iter_mut() {
            *x = *x * scale;
        }
    }

    /// Evaluations at `shift ω^k`, in place.
    fn coset_dft<T>(&self, a: &mut [T], shift: Val)
    where
        T: Copy + Add<Output = T> + Sub<Output = T> + Mul<Val, Output = T>,
    {
        for (x, power) in a.iter_mut().zip(shift.powers()) {
            *x = *x * power;
        }
        self.dft(a);
    }

    /// Coefficients from evaluations at `shift ω^k`, in place.
    fn coset_idft<T>(&self, a: &mut [T], shift: Val)
    where
        T: Copy + Add<Output = T> + Sub<Output = T> + Mul<Val, Output = T>,
    {
        self.idft(a);
        for (x, power) in a.iter_mut().zip(shift.inverse().powers()) {
            *x = *x * power;
        }
    }

    fn transform<T>(&self, a: &mut [T], roots: &[Val])
    where
        T: Copy + Add<Output = T> + Sub<Output = T> + Mul<Val, Output = T>,
    {
        let n = a.len();
        let log_n = log2(n);
        assert!(
            log_n <= self.log_max,
            "transform larger than the twiddle table"
        );
        for i in 0..n {
            let j = reverse_bits(i, log_n);
            if i < j {
                a.swap(i, j);
            }
        }
        let mut half = 1;
        while half < n {
            let stride = (1 << self.log_max) / (2 * half);
            for start in (0..n).step_by(2 * half) {
                for j in 0..half {
                    let t = a[start + j + half] * roots[j * stride];
                    let u = a[start + j];
                    a[start + j] = u + t;
                    a[start + j + half] = u - t;
                }
            }
            half *= 2;
        }
    }
}

/// A Merkle tree without its bottom `drop` levels, built from the roots of its leaf blocks.
struct CappedTree<D> {
    drop: usize,
    levels: Vec<Vec<D>>,
}

impl<D: Copy> CappedTree<D> {
    fn new<H: Hasher<Digest = D>>(hasher: &H, blocks: Vec<D>, drop: usize) -> Self {
        let mut levels = vec![blocks];
        while levels.last().expect("at least the blocks").len() > 1 {
            let level = levels.last().expect("at least the blocks");
            let next = level
                .chunks(2)
                .map(|pair| hasher.compress(&pair[0], &pair[1]))
                .collect();
            levels.push(next);
        }
        Self { drop, levels }
    }

    fn root(&self) -> D {
        self.levels.last().expect("at least the blocks")[0]
    }

    /// The authentication path of leaf `index`, given every leaf of its block.
    fn path<H: Hasher<Digest = D>>(&self, hasher: &H, index: usize, block: &[D]) -> Vec<D> {
        debug_assert_eq!(block.len(), 1 << self.drop);
        let mut path = Vec::with_capacity(self.drop + self.levels.len() - 1);
        let mut level = block.to_vec();
        let mut i = index & ((1 << self.drop) - 1);
        while level.len() > 1 {
            path.push(level[i ^ 1]);
            level = level
                .chunks(2)
                .map(|pair| hasher.compress(&pair[0], &pair[1]))
                .collect();
            i >>= 1;
        }
        let mut index = index >> self.drop;
        for level in &self.levels[..self.levels.len() - 1] {
            path.push(level[index ^ 1]);
            index >>= 1;
        }
        path
    }
}

/// The root of a block of leaves.
fn block_root<H: Hasher>(hasher: &H, leaves: &[H::Digest]) -> H::Digest {
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| hasher.compress(&pair[0], &pair[1]))
            .collect();
    }
    level[0]
}

fn verify_path<H: Hasher>(
    hasher: &H,
    root: &H::Digest,
    mut index: usize,
    leaf: H::Digest,
    path: &[H::Digest],
) -> bool {
    let mut digest = leaf;
    for sibling in path {
        digest = if index & 1 == 0 {
            hasher.compress(&digest, sibling)
        } else {
            hasher.compress(sibling, &digest)
        };
        index >>= 1;
    }
    digest == *root
}

/// The prover's randomness: each mask is a ChaCha stream keyed by the seed, a tag and an index,
/// so a pass can regenerate a column's mask instead of storing it. Leaf salts come from the hash
/// keyed by a secret, so any leaf's salt can be recomputed on its own.
struct Randomness {
    seed: [u8; 32],
    salt_key: [Val; 8],
}

impl Randomness {
    fn new(seed: [u8; 32]) -> Self {
        let mut randomness = Self {
            seed,
            salt_key: [Val::ZERO; 8],
        };
        let mut rng = randomness.rng(TAG_SALTS, 0);
        randomness.salt_key = core::array::from_fn(|_| rng.random());
        randomness
    }

    fn rng(&self, tag: u64, index: u64) -> StdRng {
        let mut key = self.seed;
        for (byte, tag_byte) in key[..8].iter_mut().zip(tag.to_le_bytes()) {
            *byte ^= tag_byte;
        }
        for (byte, index_byte) in key[8..16].iter_mut().zip(index.to_le_bytes()) {
            *byte ^= index_byte;
        }
        StdRng::from_seed(key)
    }

    /// Trace column `column`'s mask `r`, of degree below the trace height.
    fn trace_mask(&self, column: usize, out: &mut [Val]) {
        let mut rng = self.rng(TAG_TRACE_MASK, column as u64);
        for value in out.iter_mut() {
            *value = rng.random();
        }
    }

    fn salt<H: Hasher>(&self, hasher: &H, tree: usize, leaf: usize) -> Salt {
        hasher.salt(&self.salt_key, tree, leaf)
    }
}

/// The extension domain `L = g <ω_N>` and its cosets of the trace domain `H`. Leaf `position`
/// of a commitment holds the point with natural index `reverse_bits(position)`, and natural
/// index `k` is row `k / cosets` of coset `k % cosets`.
struct Domain {
    log_n: usize,
    n: usize,
    log_lde: usize,
    cosets: usize,
    generator: Val,
    lde_root: Val,
}

impl Domain {
    fn new(log_n: usize) -> Self {
        let log_lde = log_n + 1 + LOG_BLOWUP;
        Self {
            log_n,
            n: 1 << log_n,
            log_lde,
            cosets: 1 << (log_lde - log_n),
            generator: Val::GENERATOR,
            lde_root: Val::two_adic_generator(log_lde),
        }
    }

    fn shift(&self, coset: usize) -> Val {
        self.generator * self.lde_root.exp_u64(coset as u64)
    }

    fn position(&self, coset: usize, row: usize) -> usize {
        reverse_bits(coset + self.cosets * row, self.log_lde)
    }

    fn coset_row(&self, position: usize) -> (usize, usize) {
        let k = reverse_bits(position, self.log_lde);
        (k % self.cosets, k / self.cosets)
    }

    /// How many bottom levels the trees drop: the most that keeps rehashing within
    /// [`REHASH_SHARE`], and at most `log n`, so that a leaf block lies in one coset of `H`.
    fn drop(&self) -> usize {
        let queries = QUERIES.next_power_of_two().trailing_zeros() as usize;
        self.log_lde
            .saturating_sub(queries + REHASH_SHARE)
            .min(self.log_n)
    }

    /// For each leaf block in `coset`: its index and the coset rows of its leaves, in order.
    fn blocks(
        &self,
        coset: usize,
    ) -> impl Iterator<Item = (usize, impl Iterator<Item = usize>)> + '_ {
        let drop = self.drop();
        let per_coset = self.n >> drop;
        (0..per_coset).map(move |t| {
            let block = reverse_bits(coset + self.cosets * t, self.log_lde - drop);
            let rows = (0..1 << drop).map(move |j| t + reverse_bits(j, drop) * per_coset);
            (block, rows)
        })
    }

    /// The coset rows of the leaves in `position`'s block, in order.
    fn block_rows(&self, position: usize) -> impl Iterator<Item = usize> {
        let drop = self.drop();
        let per_coset = self.n >> drop;
        let t = self.coset_row(position).1 % per_coset;
        (0..1 << drop).map(move |j| t + reverse_bits(j, drop) * per_coset)
    }
}

/// Evaluates every masked trace column on the coset `shift H`, one at a time, and hands each
/// column's index and values to `emit`. `mask` is scratch for one column's mask and `column` for
/// its evaluations.
#[allow(clippy::too_many_arguments)]
fn coset_columns(
    coefficients: &[Val],
    width: usize,
    randomness: &Randomness,
    ntt: &Ntt,
    shift: Val,
    mask: &mut [Val],
    column: &mut [Val],
    timer: &mut Timer,
    mut emit: impl FnMut(usize, &[Val]),
) {
    let n = mask.len();
    // On the coset x^n is constant, so t + Z_H r reduces to t + (x^n - 1) r.
    let vanishing = shift.exp_u64(n as u64) - Val::ONE;
    for j in 0..width {
        randomness.trace_mask(j, mask);
        timer.lap(Phase::Masks);
        for (i, power) in shift.powers().take(n).enumerate() {
            column[i] = (coefficients[i * width + j] + vanishing * mask[i]) * power;
        }
        ntt.dft(column);
        emit(j, column);
        timer.lap(Phase::Ntt);
    }
}

/// [`coset_columns`] into `out`, row-major.
#[allow(clippy::too_many_arguments)]
fn coset_rows(
    coefficients: &[Val],
    width: usize,
    randomness: &Randomness,
    ntt: &Ntt,
    shift: Val,
    out: &mut [Val],
    mask: &mut [Val],
    column: &mut [Val],
    timer: &mut Timer,
) {
    coset_columns(
        coefficients,
        width,
        randomness,
        ntt,
        shift,
        mask,
        column,
        timer,
        |j, values| {
            for (i, value) in values.iter().enumerate() {
                out[i * width + j] = *value;
            }
        },
    );
}

/// Evaluates the committed quotient polynomials, each of degree below `2n`, on the coset
/// `shift H` into `out`, row-major with [`QUOTIENT_WIDTH`] base columns.
fn quotient_rows(
    polynomials: &[Vec<Ext>],
    ntt: &Ntt,
    shift: Val,
    out: &mut [Val],
    scratch: &mut [Ext],
) {
    let n = scratch.len();
    let power = shift.exp_u64(n as u64);
    for (c, polynomial) in polynomials.iter().enumerate() {
        for i in 0..n {
            scratch[i] = polynomial[i] + polynomial[n + i] * power;
        }
        ntt.coset_dft(scratch, shift);
        for (i, value) in scratch.iter().enumerate() {
            out[i * QUOTIENT_WIDTH + 4 * c..i * QUOTIENT_WIDTH + 4 * c + 4]
                .copy_from_slice(components(value));
        }
    }
}

/// Evaluates an AIR's constraints at one point in the base field and folds them with powers of
/// `alpha`, which it extends as the first evaluation meets each constraint.
pub(crate) struct ProverFolder<'a, 'b> {
    main: RowWindow<'a, Val>,
    preprocessed: RowWindow<'a, Val>,
    public: &'a [Val],
    periodic: &'a [Val],
    is_first_row: Val,
    is_last_row: Val,
    is_transition: Val,
    alpha: Ext,
    alpha_powers: &'b mut Vec<Ext>,
    accumulator: Ext,
    constraint: usize,
}

impl<'a> AirBuilder for ProverFolder<'a, '_> {
    type F = Val;
    type Expr = Val;
    type Var = Val;
    type PreprocessedWindow = RowWindow<'a, Val>;
    type MainWindow = RowWindow<'a, Val>;
    type PublicVar = Val;
    type PeriodicVar = Val;

    fn main(&self) -> Self::MainWindow {
        self.main
    }

    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        &self.preprocessed
    }

    fn is_first_row(&self) -> Val {
        self.is_first_row
    }

    fn is_last_row(&self) -> Val {
        self.is_last_row
    }

    fn is_transition(&self) -> Val {
        self.is_transition
    }

    fn assert_zero<I: Into<Val>>(&mut self, x: I) {
        if self.constraint == self.alpha_powers.len() {
            let next = self
                .alpha_powers
                .last()
                .map_or(Ext::ONE, |&power| power * self.alpha);
            self.alpha_powers.push(next);
        }
        self.accumulator += self.alpha_powers[self.constraint] * x.into();
        self.constraint += 1;
    }

    fn public_values(&self) -> &[Val] {
        self.public
    }

    fn periodic_values(&self) -> &[Val] {
        self.periodic
    }
}

/// Evaluates an AIR's constraints at the out-of-domain point from the opened values, folding
/// them with powers of `alpha` in the prover's order.
pub(crate) struct VerifierFolder<'a> {
    main: RowWindow<'a, Ext>,
    preprocessed: RowWindow<'a, Ext>,
    public: &'a [Val],
    periodic: &'a [Ext],
    is_first_row: Ext,
    is_last_row: Ext,
    is_transition: Ext,
    alpha: Ext,
    power: Ext,
    accumulator: Ext,
}

impl<'a> AirBuilder for VerifierFolder<'a> {
    type F = Val;
    type Expr = Ext;
    type Var = Ext;
    type PreprocessedWindow = RowWindow<'a, Ext>;
    type MainWindow = RowWindow<'a, Ext>;
    type PublicVar = Val;
    type PeriodicVar = Ext;

    fn main(&self) -> Self::MainWindow {
        self.main
    }

    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        &self.preprocessed
    }

    fn is_first_row(&self) -> Ext {
        self.is_first_row
    }

    fn is_last_row(&self) -> Ext {
        self.is_last_row
    }

    fn is_transition(&self) -> Ext {
        self.is_transition
    }

    fn assert_zero<I: Into<Ext>>(&mut self, x: I) {
        self.accumulator += self.power * x.into();
        self.power *= self.alpha;
    }

    fn public_values(&self) -> &[Val] {
        self.public
    }

    fn periodic_values(&self) -> &[Ext] {
        self.periodic
    }
}

/// `x`'s four base-field coordinates.
fn components(x: &Ext) -> &[Val] {
    <Ext as BasedVectorSpace<Val>>::as_basis_coefficients_slice(x)
}

/// The extension element whose basis coefficient `e` is one.
fn basis(e: usize) -> Ext {
    Ext::from_basis_coefficients_fn(|i| if i == e { Val::ONE } else { Val::ZERO })
}

/// The commitment a leaf of a FRI layer opens: a folding pair and its salt.
fn fri_leaf<H: Hasher>(hasher: &H, low: Ext, high: Ext, salt: &Salt) -> H::Digest {
    hasher.leaf(
        components(&low)
            .iter()
            .chain(components(&high))
            .chain(salt)
            .copied(),
    )
}

/// One FRI fold: from `f(x)` and `f(-x)` to the folded polynomial at `x^2`.
fn fold(low: Ext, high: Ext, beta: Ext, x_inverse: Val) -> Ext {
    let half = Val::TWO.inverse();
    (low + high) * half + beta * (low - high) * (half * x_inverse)
}

/// The parts of [`prove`] a [`Timer`] splits its time into.
#[derive(Clone, Copy)]
pub(crate) enum Phase {
    /// Trace column coefficients, periodic columns and the transcript start.
    Setup,
    /// Mask values, regenerated from the seed each time a pass needs them.
    Masks,
    /// NTTs, with the coset scaling and copies around them.
    Ntt,
    /// Merkle leaves, salts and trees.
    Hash,
    /// Evaluating the AIR on the extension domain for the quotient.
    Constraints,
    /// The out-of-domain openings and the DEEP combination that feeds FRI.
    Openings,
    /// FRI folding, without its Merkle trees.
    Fri,
    /// The proof-of-work search.
    Grind,
}

/// [`Phase`] names, in order, for trace lines.
pub(crate) const PHASE_NAMES: [&str; 8] = [
    "setup",
    "masks",
    "ntt",
    "hash",
    "constraints",
    "openings",
    "fri",
    "grind",
];

/// Splits [`prove`]'s time into [`Phase`]s with the caller's clock. Each lap charges the time
/// since the previous one to a phase, so the phases add up to the whole proof.
pub(crate) struct Timer<'a> {
    now_ns: &'a mut dyn FnMut() -> u64,
    last: u64,
    /// Nanoseconds per phase, indexed like [`PHASE_NAMES`].
    pub(crate) phases: [u64; 8],
}

impl<'a> Timer<'a> {
    /// A timer that starts counting now.
    pub(crate) fn new(now_ns: &'a mut dyn FnMut() -> u64) -> Self {
        let last = now_ns();
        Self {
            now_ns,
            last,
            phases: [0; 8],
        }
    }

    /// Charges the time since the previous lap to `phase`.
    fn lap(&mut self, phase: Phase) {
        let now = (self.now_ns)();
        self.phases[phase as usize] += now - self.last;
        self.last = now;
    }
}

/// Proves that `trace` satisfies `air` with `public`, the masks drawn from `seed`, splitting the
/// time into phases on `timer`. Fails if the constraints do not vanish on the trace, which shows
/// as a quotient of too high a degree.
pub(crate) fn prove<H, A>(
    air: &A,
    trace: Vec<Val>,
    public: &[Val],
    seed: [u8; 32],
    timer: &mut Timer,
) -> Result<Proof<H>, Unsatisfied>
where
    H: Hasher,
    A: BaseAir<Val> + for<'a, 'b> Air<ProverFolder<'a, 'b>>,
{
    let hasher = H::new();
    let randomness = Randomness::new(seed);
    let width = air.width();
    let domain = Domain::new(log2(trace.len() / width));
    let (n, log_lde, cosets) = (domain.n, domain.log_lde, domain.cosets);
    let lde = 1 << log_lde;
    let drop = domain.drop();
    let ntt = Ntt::new(log_lde);
    let trace_root = Val::two_adic_generator(domain.log_n);

    // The trace becomes column coefficients, in place.
    let mut coefficients = trace;
    let mut column = vec![Val::ZERO; n];
    let mut mask = vec![Val::ZERO; n];
    for j in 0..width {
        for i in 0..n {
            column[i] = coefficients[i * width + j];
        }
        ntt.idft(&mut column);
        for i in 0..n {
            coefficients[i * width + j] = column[i];
        }
    }

    let mut challenger = hasher.challenger();
    challenger.observe(Val::from_usize(n));
    challenger.observe(Val::from_usize(width));
    challenger.observe_slice(public);

    // Periodic columns are polynomials of degree below n, extended like unmasked trace columns.
    // Built before pass 1's buffers so the AIR's copy of the values is gone by then.
    let mut periodic: Vec<Vec<Val>> = air
        .periodic_columns()
        .iter()
        .map(|values| {
            let mut extended: Vec<Val> = (0..n).map(|i| values[i % values.len()]).collect();
            ntt.idft(&mut extended);
            extended
        })
        .collect();

    timer.lap(Phase::Setup);

    // Pass 1: commit to the masked trace on L, one coset at a time, keeping only the roots of
    // the leaf blocks.
    let mut rows = vec![Val::ZERO; n * width];
    let mut leaves = vec![H::Digest::default(); n];
    let mut blocks = vec![H::Digest::default(); lde >> drop];
    let mut block = Vec::with_capacity(1 << drop);
    for s in 0..cosets {
        let shift = domain.shift(s);
        coset_rows(
            &coefficients,
            width,
            &randomness,
            &ntt,
            shift,
            &mut rows,
            &mut mask,
            &mut column,
            timer,
        );
        for (i, leaf) in leaves.iter_mut().enumerate() {
            let salt = randomness.salt(&hasher, 0, domain.position(s, i));
            *leaf = hasher.leaf(
                rows[i * width..(i + 1) * width]
                    .iter()
                    .chain(&salt)
                    .copied(),
            );
        }
        for (b, members) in domain.blocks(s) {
            block.clear();
            block.extend(members.map(|i| leaves[i]));
            blocks[b] = block_root(&hasher, &block);
        }
        timer.lap(Phase::Hash);
    }
    let trace_tree = CappedTree::new(&hasher, core::mem::take(&mut blocks), drop);
    H::observe(&mut challenger, &trace_tree.root());
    let alpha: Ext = challenger.sample_algebra_element();
    timer.lap(Phase::Hash);

    // Pass 2: the quotient C / Z_H on L.
    let mut periodic_row = vec![Val::ZERO; periodic.len()];
    let mut quotient = vec![Ext::ZERO; lde];
    let mut alpha_powers = Vec::new();
    let last_row = trace_root.inverse();
    let empty: [Val; 0] = [];
    for s in 0..cosets {
        let shift = domain.shift(s);
        coset_rows(
            &coefficients,
            width,
            &randomness,
            &ntt,
            shift,
            &mut rows,
            &mut mask,
            &mut column,
            timer,
        );
        // Each periodic column turns into its values on this coset, and back after it.
        for values in periodic.iter_mut() {
            ntt.coset_dft(values, shift);
        }
        timer.lap(Phase::Ntt);
        let vanishing = shift.exp_u64(n as u64) - Val::ONE;
        let vanishing_inverse = vanishing.inverse();
        let points: Vec<Val> = trace_root.shifted_powers(shift).take(n).collect();
        let first =
            batch_multiplicative_inverse(&points.iter().map(|&x| x - Val::ONE).collect::<Vec<_>>());
        let last =
            batch_multiplicative_inverse(&points.iter().map(|&x| x - last_row).collect::<Vec<_>>());
        for i in 0..n {
            let next = (i + 1) % n;
            for (value, column) in periodic_row.iter_mut().zip(&periodic) {
                *value = column[i];
            }
            let mut folder = ProverFolder {
                main: RowWindow::from_two_rows(
                    &rows[i * width..(i + 1) * width],
                    &rows[next * width..(next + 1) * width],
                ),
                preprocessed: RowWindow::from_two_rows(&empty, &empty),
                public,
                periodic: &periodic_row,
                is_first_row: vanishing * first[i],
                is_last_row: vanishing * last[i],
                is_transition: points[i] - last_row,
                alpha,
                alpha_powers: &mut alpha_powers,
                accumulator: Ext::ZERO,
                constraint: 0,
            };
            air.eval(&mut folder);
            quotient[s + cosets * i] = folder.accumulator * vanishing_inverse;
        }
        timer.lap(Phase::Constraints);
        for values in periodic.iter_mut() {
            ntt.coset_idft(values, shift);
        }
        timer.lap(Phase::Ntt);
    }
    core::mem::drop((periodic, rows));

    // The quotient's coefficients, split into chunks of n with telescoping masks:
    // Q_c' = Q_c + X^n b_c - b_{c-1}, so that Σ X^{cn} Q_c' = Q and each Q_c' has degree below 2n.
    ntt.coset_idft(&mut quotient, domain.generator);
    if quotient[CHUNKS * n..].iter().any(|c| !c.is_zero()) {
        return Err(Unsatisfied);
    }
    timer.lap(Phase::Ntt);
    let mut rng = randomness.rng(TAG_QUOTIENT_MASK, 0);
    let mut previous_mask = vec![Ext::ZERO; n];
    let mut polynomials: Vec<Vec<Ext>> = Vec::with_capacity(CHUNKS + 1);
    for c in 0..CHUNKS {
        let mut polynomial = vec![Ext::ZERO; 2 * n];
        for i in 0..n {
            polynomial[i] = quotient[c * n + i] - previous_mask[i];
        }
        previous_mask.fill(Ext::ZERO);
        if c + 1 < CHUNKS {
            for (i, value) in previous_mask.iter_mut().enumerate() {
                *value = rng.random();
                polynomial[n + i] = *value;
            }
        }
        polynomials.push(polynomial);
    }
    // The FRI mask, a random polynomial of the FRI degree.
    polynomials.push((0..2 * n).map(|_| rng.random()).collect());
    core::mem::drop((quotient, previous_mask));
    timer.lap(Phase::Masks);

    let mut quotient_coset = vec![Val::ZERO; n * QUOTIENT_WIDTH];
    let mut scratch = vec![Ext::ZERO; n];
    let mut blocks = vec![H::Digest::default(); lde >> drop];
    for s in 0..cosets {
        quotient_rows(
            &polynomials,
            &ntt,
            domain.shift(s),
            &mut quotient_coset,
            &mut scratch,
        );
        timer.lap(Phase::Ntt);
        for (i, leaf) in leaves.iter_mut().enumerate() {
            let salt = randomness.salt(&hasher, 1, domain.position(s, i));
            let row = &quotient_coset[i * QUOTIENT_WIDTH..(i + 1) * QUOTIENT_WIDTH];
            *leaf = hasher.leaf(row.iter().chain(&salt).copied());
        }
        for (b, members) in domain.blocks(s) {
            block.clear();
            block.extend(members.map(|i| leaves[i]));
            blocks[b] = block_root(&hasher, &block);
        }
        timer.lap(Phase::Hash);
    }
    let quotient_tree = CappedTree::new(&hasher, blocks, drop);
    H::observe(&mut challenger, &quotient_tree.root());
    let zeta: Ext = challenger.sample_algebra_element();
    let zeta_next = zeta * trace_root;
    timer.lap(Phase::Hash);

    // Openings at zeta and zeta ω. A column is t(x) = Σ c_i x^i + (x^n - 1) Σ r_i x^i, and
    // (zeta ω)^n = zeta^n, so both points share the vanishing value.
    let zeta_powers: Vec<Ext> = zeta.powers().take(2 * n).collect();
    let zeta_next_powers: Vec<Ext> = zeta_next.powers().take(n).collect();
    let vanishing_at_zeta = zeta_powers[n] - Ext::ONE;
    timer.lap(Phase::Openings);
    let mut trace_at_zeta = Vec::with_capacity(width);
    let mut trace_at_zeta_next = Vec::with_capacity(width);
    for j in 0..width {
        randomness.trace_mask(j, &mut mask);
        timer.lap(Phase::Masks);
        let (mut c, mut r, mut c_next, mut r_next) = (Ext::ZERO, Ext::ZERO, Ext::ZERO, Ext::ZERO);
        for i in 0..n {
            let coefficient = coefficients[i * width + j];
            c += zeta_powers[i] * coefficient;
            r += zeta_powers[i] * mask[i];
            c_next += zeta_next_powers[i] * coefficient;
            r_next += zeta_next_powers[i] * mask[i];
        }
        trace_at_zeta.push(c + vanishing_at_zeta * r);
        trace_at_zeta_next.push(c_next + vanishing_at_zeta * r_next);
        timer.lap(Phase::Openings);
    }
    let quotient_at_zeta: Vec<Ext> = polynomials
        .iter()
        .flat_map(|polynomial| {
            (0..4).map(|e| {
                polynomial
                    .iter()
                    .zip(&zeta_powers)
                    .map(|(c, &power)| power * components(c)[e])
                    .sum()
            })
        })
        .collect();
    core::mem::drop((zeta_powers, zeta_next_powers));
    challenger.observe_algebra_slice(&trace_at_zeta);
    challenger.observe_algebra_slice(&trace_at_zeta_next);
    challenger.observe_algebra_slice(&quotient_at_zeta);
    let gamma: Ext = challenger.sample_algebra_element();
    timer.lap(Phase::Openings);

    // The FRI input P(x) = (F1(x) - a) / (x - zeta) + γ^w (F2(x) - b) / (x - zeta ω), where F2 is
    // Σ γ^j t_j and F1 adds γ^{2w} Σ γ^k q_k over the quotient columns. Both are linear in the
    // columns, so they accumulate in coefficient form one column at a time.
    let mut f2 = vec![Ext::ZERO; 2 * n];
    let mut power = Ext::ONE;
    for j in 0..width {
        randomness.trace_mask(j, &mut mask);
        timer.lap(Phase::Masks);
        for i in 0..n {
            f2[i] += power * (coefficients[i * width + j] - mask[i]);
            f2[n + i] += power * mask[i];
        }
        power *= gamma;
        timer.lap(Phase::Openings);
    }
    let gamma_width = power;
    let gamma_twice_width = power * power;
    let mut f1 = vec![Ext::ZERO; 2 * n];
    let mut power = Ext::ONE;
    for polynomial in &polynomials {
        for e in 0..4 {
            for i in 0..2 * n {
                f1[i] += power * components(&polynomial[i])[e];
            }
            power *= gamma;
        }
    }
    for i in 0..2 * n {
        f1[i] = f2[i] + gamma_twice_width * f1[i];
    }
    let weighted = |values: &[Ext]| -> Ext {
        values
            .iter()
            .zip(gamma.powers())
            .map(|(&value, power)| power * value)
            .sum()
    };
    let a = weighted(&trace_at_zeta) + gamma_twice_width * weighted(&quotient_at_zeta);
    let b = weighted(&trace_at_zeta_next);
    let mut codeword = vec![Ext::ZERO; lde];
    {
        let mut e1 = vec![Ext::ZERO; n];
        let mut e2 = vec![Ext::ZERO; n];
        for s in 0..cosets {
            let shift = domain.shift(s);
            let power = shift.exp_u64(n as u64);
            for i in 0..n {
                e1[i] = f1[i] + f1[n + i] * power;
                e2[i] = f2[i] + f2[n + i] * power;
            }
            timer.lap(Phase::Openings);
            ntt.coset_dft(&mut e1, shift);
            ntt.coset_dft(&mut e2, shift);
            timer.lap(Phase::Ntt);
            let points: Vec<Val> = trace_root.shifted_powers(shift).take(n).collect();
            let to_zeta = batch_multiplicative_inverse(
                &points.iter().map(|&x| -zeta + x).collect::<Vec<_>>(),
            );
            let to_zeta_next = batch_multiplicative_inverse(
                &points.iter().map(|&x| -zeta_next + x).collect::<Vec<_>>(),
            );
            for i in 0..n {
                codeword[domain.position(s, i)] =
                    (e1[i] - a) * to_zeta[i] + gamma_width * (e2[i] - b) * to_zeta_next[i];
            }
            timer.lap(Phase::Openings);
        }
    }
    core::mem::drop((f1, f2));

    // FRI: commit each layer as salted pairs, keeping the codewords and the tops of the trees,
    // then fold.
    let rounds = domain.log_n + 1 - LOG_FINAL;
    let mut layers: Vec<(Vec<Ext>, CappedTree<H::Digest>)> = Vec::with_capacity(rounds);
    let mut fri_roots = Vec::with_capacity(rounds);
    let mut shift = domain.generator;
    let mut log_size = log_lde;
    let fri_leaf_at = |codeword: &[Ext], round: usize, m: usize| {
        fri_leaf(
            &hasher,
            codeword[2 * m],
            codeword[2 * m + 1],
            &randomness.salt(&hasher, 2 + round, m),
        )
    };
    for round in 0..rounds {
        let half = codeword.len() / 2;
        let layer_drop = drop.min(log_size - 1);
        let blocks = (0..half >> layer_drop)
            .map(|b| {
                block.clear();
                block.extend(
                    (b << layer_drop..(b + 1) << layer_drop)
                        .map(|m| fri_leaf_at(&codeword, round, m)),
                );
                block_root(&hasher, &block)
            })
            .collect();
        let tree = CappedTree::new(&hasher, blocks, layer_drop);
        H::observe(&mut challenger, &tree.root());
        fri_roots.push(tree.root());
        let beta: Ext = challenger.sample_algebra_element();
        timer.lap(Phase::Hash);
        let stride = 1 << (log_lde - log_size);
        let shift_inverse = shift.inverse();
        let folded: Vec<Ext> = (0..half)
            .map(|m| {
                let x_inverse =
                    shift_inverse * ntt.inverse_roots[reverse_bits(m, log_size - 1) * stride];
                fold(codeword[2 * m], codeword[2 * m + 1], beta, x_inverse)
            })
            .collect();
        layers.push((core::mem::replace(&mut codeword, folded), tree));
        shift = shift.square();
        log_size -= 1;
        timer.lap(Phase::Fri);
    }
    // The final codeword, back in natural order, is a polynomial of degree below 2^LOG_FINAL.
    let mut natural: Vec<Ext> = (0..codeword.len())
        .map(|k| codeword[reverse_bits(k, log_size)])
        .collect();
    Ntt::new(log_size).coset_idft(&mut natural, shift);
    if natural[1 << LOG_FINAL..].iter().any(|c| !c.is_zero()) {
        return Err(Unsatisfied);
    }
    natural.truncate(1 << LOG_FINAL);
    let final_poly = natural;
    challenger.observe_algebra_slice(&final_poly);
    timer.lap(Phase::Fri);
    let pow_witness = challenger.grind(POW_BITS);
    timer.lap(Phase::Grind);

    // Pass 3: recompute the opened rows and their leaf blocks, coset by coset, keeping only the
    // rows the queries' leaf blocks hold.
    let positions: Vec<usize> = (0..QUERIES)
        .map(|_| challenger.sample_bits(log_lde))
        .collect();
    let mut queries: Vec<Option<Query<H>>> = (0..QUERIES).map(|_| None).collect();
    for s in 0..cosets {
        let wanted: Vec<usize> = (0..QUERIES)
            .filter(|&q| domain.coset_row(positions[q]).0 == s)
            .collect();
        if wanted.is_empty() {
            continue;
        }
        let shift = domain.shift(s);
        let mut needed: Vec<usize> = wanted
            .iter()
            .flat_map(|&q| domain.block_rows(positions[q]))
            .collect();
        needed.sort_unstable();
        needed.dedup();
        let mut opened = vec![Val::ZERO; needed.len() * width];
        coset_columns(
            &coefficients,
            width,
            &randomness,
            &ntt,
            shift,
            &mut mask,
            &mut column,
            timer,
            |j, values| {
                for (k, &r) in needed.iter().enumerate() {
                    opened[k * width + j] = values[r];
                }
            },
        );
        let row = |r: usize| {
            let k = needed
                .binary_search(&r)
                .expect("needed holds every row of the wanted leaf blocks");
            &opened[k * width..(k + 1) * width]
        };
        quotient_rows(&polynomials, &ntt, shift, &mut quotient_coset, &mut scratch);
        timer.lap(Phase::Ntt);
        for q in wanted {
            let p = positions[q];
            let i = domain.coset_row(p).1;
            let trace_block: Vec<H::Digest> = domain
                .block_rows(p)
                .map(|r| {
                    let salt = randomness.salt(&hasher, 0, domain.position(s, r));
                    hasher.leaf(row(r).iter().chain(&salt).copied())
                })
                .collect();
            let quotient_block: Vec<H::Digest> = domain
                .block_rows(p)
                .map(|r| {
                    let salt = randomness.salt(&hasher, 1, domain.position(s, r));
                    let row = &quotient_coset[r * QUOTIENT_WIDTH..(r + 1) * QUOTIENT_WIDTH];
                    hasher.leaf(row.iter().chain(&salt).copied())
                })
                .collect();
            let mut index = p;
            let fri = layers
                .iter()
                .enumerate()
                .map(|(round, (codeword, tree))| {
                    let m = index >> 1;
                    let block_start = (m >> tree.drop) << tree.drop;
                    let fri_block: Vec<H::Digest> = (block_start..block_start + (1 << tree.drop))
                        .map(|leaf| fri_leaf_at(codeword, round, leaf))
                        .collect();
                    let step = FriStep {
                        sibling: codeword[index ^ 1],
                        salt: randomness.salt(&hasher, 2 + round, m),
                        path: tree.path(&hasher, m, &fri_block),
                    };
                    index = m;
                    step
                })
                .collect();
            queries[q] = Some(Query {
                trace_row: row(i).to_vec(),
                trace_salt: randomness.salt(&hasher, 0, p),
                trace_path: trace_tree.path(&hasher, p, &trace_block),
                quotient_row: quotient_coset[i * QUOTIENT_WIDTH..(i + 1) * QUOTIENT_WIDTH].to_vec(),
                quotient_salt: randomness.salt(&hasher, 1, p),
                quotient_path: quotient_tree.path(&hasher, p, &quotient_block),
                fri,
            });
        }
        timer.lap(Phase::Hash);
    }
    Ok(Proof {
        trace_root: trace_tree.root(),
        quotient_root: quotient_tree.root(),
        trace_at_zeta,
        trace_at_zeta_next,
        quotient_at_zeta,
        fri_roots,
        final_poly,
        pow_witness,
        queries: queries
            .into_iter()
            .map(|query| query.expect("every query position is in some coset"))
            .collect(),
    })
}

/// Each periodic column, with its values over a subgroup of its period, evaluated at
/// `zeta^(n / period)` by the barycentric formula. Columns of one period share its weights.
fn periodic_at(columns: &[Vec<Val>], zeta: Ext, n: usize) -> Vec<Ext> {
    let mut weights: Vec<(usize, Vec<Ext>)> = Vec::new();
    columns
        .iter()
        .map(|values| {
            let period = values.len();
            let index = match weights.iter().position(|(p, _)| *p == period) {
                Some(index) => index,
                None => {
                    let y = zeta.exp_u64((n / period) as u64);
                    let points: Vec<Val> = Val::two_adic_generator(log2(period))
                        .powers()
                        .take(period)
                        .collect();
                    let inverses = batch_multiplicative_inverse(
                        &points.iter().map(|&x| y - x).collect::<Vec<_>>(),
                    );
                    let scale =
                        (y.exp_u64(period as u64) - Ext::ONE) * Val::from_usize(period).inverse();
                    let column = points
                        .iter()
                        .zip(inverses)
                        .map(|(&x, inverse)| inverse * x * scale)
                        .collect();
                    weights.push((period, column));
                    weights.len() - 1
                }
            };
            values
                .iter()
                .zip(&weights[index].1)
                .map(|(&value, &weight)| weight * value)
                .sum()
        })
        .collect()
}

/// Checks `proof` that a trace of height `2^log_n` satisfies `air` with `public`.
pub(crate) fn verify<H, A>(air: &A, proof: &Proof<H>, public: &[Val], log_n: usize) -> bool
where
    H: Hasher,
    A: BaseAir<Val> + for<'a> Air<VerifierFolder<'a>>,
{
    let hasher = H::new();
    let width = air.width();
    let n = 1 << log_n;
    let log_lde = log_n + 1 + LOG_BLOWUP;
    let rounds = log_n + 1 - LOG_FINAL;
    if proof.trace_at_zeta.len() != width
        || proof.trace_at_zeta_next.len() != width
        || proof.quotient_at_zeta.len() != QUOTIENT_WIDTH
        || proof.fri_roots.len() != rounds
        || proof.final_poly.len() != 1 << LOG_FINAL
        || proof.queries.len() != QUERIES
        || public.len() != air.num_public_values()
    {
        return false;
    }
    let generator = Val::GENERATOR;
    let trace_root = Val::two_adic_generator(log_n);
    let lde_root = Val::two_adic_generator(log_lde);

    let mut challenger = hasher.challenger();
    challenger.observe(Val::from_usize(n));
    challenger.observe(Val::from_usize(width));
    challenger.observe_slice(public);
    H::observe(&mut challenger, &proof.trace_root);
    let alpha: Ext = challenger.sample_algebra_element();
    H::observe(&mut challenger, &proof.quotient_root);
    let zeta: Ext = challenger.sample_algebra_element();
    let zeta_next = zeta * trace_root;
    challenger.observe_algebra_slice(&proof.trace_at_zeta);
    challenger.observe_algebra_slice(&proof.trace_at_zeta_next);
    challenger.observe_algebra_slice(&proof.quotient_at_zeta);
    let gamma: Ext = challenger.sample_algebra_element();

    // The constraints at zeta against the quotient the chunks recombine to.
    let vanishing = zeta.exp_u64(n as u64) - Ext::ONE;
    if vanishing.is_zero() {
        return false;
    }
    let last_row = trace_root.inverse();
    let periodic = periodic_at(&air.periodic_columns(), zeta, n);
    let empty: [Ext; 0] = [];
    let mut folder = VerifierFolder {
        main: RowWindow::from_two_rows(&proof.trace_at_zeta, &proof.trace_at_zeta_next),
        preprocessed: RowWindow::from_two_rows(&empty, &empty),
        public,
        periodic: &periodic,
        is_first_row: vanishing * (zeta - Ext::ONE).inverse(),
        is_last_row: vanishing * (zeta - last_row).inverse(),
        is_transition: zeta - last_row,
        alpha,
        power: Ext::ONE,
        accumulator: Ext::ZERO,
    };
    air.eval(&mut folder);
    let zeta_n = zeta.exp_u64(n as u64);
    let quotient: Ext = (0..CHUNKS)
        .map(|c| {
            zeta_n.exp_u64(c as u64)
                * (0..4)
                    .map(|e| basis(e) * proof.quotient_at_zeta[4 * c + e])
                    .sum::<Ext>()
        })
        .sum();
    if folder.accumulator != vanishing * quotient {
        return false;
    }

    let mut betas = Vec::with_capacity(rounds);
    for root in &proof.fri_roots {
        H::observe(&mut challenger, root);
        betas.push(challenger.sample_algebra_element::<Ext>());
    }
    challenger.observe_algebra_slice(&proof.final_poly);
    if !challenger.check_witness(POW_BITS, proof.pow_witness) {
        return false;
    }

    let gamma_width = gamma.exp_u64(width as u64);
    let gamma_twice_width = gamma_width * gamma_width;
    let a = proof
        .trace_at_zeta
        .iter()
        .zip(gamma.powers())
        .map(|(&value, power)| power * value)
        .sum::<Ext>()
        + gamma_twice_width
            * proof
                .quotient_at_zeta
                .iter()
                .zip(gamma.powers())
                .map(|(&value, power)| power * value)
                .sum::<Ext>();
    let b = proof
        .trace_at_zeta_next
        .iter()
        .zip(gamma.powers())
        .map(|(&value, power)| power * value)
        .sum::<Ext>();
    let half = Val::TWO.inverse();
    for query in &proof.queries {
        let position = challenger.sample_bits(log_lde);
        if query.trace_row.len() != width
            || query.quotient_row.len() != QUOTIENT_WIDTH
            || query.trace_path.len() != log_lde
            || query.quotient_path.len() != log_lde
            || query.fri.len() != rounds
        {
            return false;
        }
        let trace_leaf = hasher.leaf(query.trace_row.iter().chain(&query.trace_salt).copied());
        let quotient_leaf = hasher.leaf(
            query
                .quotient_row
                .iter()
                .chain(&query.quotient_salt)
                .copied(),
        );
        if !verify_path(
            &hasher,
            &proof.trace_root,
            position,
            trace_leaf,
            &query.trace_path,
        ) || !verify_path(
            &hasher,
            &proof.quotient_root,
            position,
            quotient_leaf,
            &query.quotient_path,
        ) {
            return false;
        }
        let x = generator * lde_root.exp_u64(reverse_bits(position, log_lde) as u64);
        let f2: Ext = query
            .trace_row
            .iter()
            .zip(gamma.powers())
            .map(|(&value, power)| power * value)
            .sum();
        let f1 = f2
            + gamma_twice_width
                * query
                    .quotient_row
                    .iter()
                    .zip(gamma.powers())
                    .map(|(&value, power)| power * value)
                    .sum::<Ext>();
        let mut value =
            (f1 - a) * (-zeta + x).inverse() + gamma_width * (f2 - b) * (-zeta_next + x).inverse();

        let mut index = position;
        let mut shift = generator;
        let mut log_size = log_lde;
        for ((step, root), &beta) in query.fri.iter().zip(&proof.fri_roots).zip(&betas) {
            let m = index >> 1;
            let (low, high) = if index & 1 == 0 {
                (value, step.sibling)
            } else {
                (step.sibling, value)
            };
            if step.path.len() != log_size - 1
                || !verify_path(
                    &hasher,
                    root,
                    m,
                    fri_leaf(&hasher, low, high, &step.salt),
                    &step.path,
                )
            {
                return false;
            }
            let x = shift
                * Val::two_adic_generator(log_size).exp_u64(reverse_bits(m, log_size - 1) as u64);
            value = (low + high) * half + beta * (low - high) * (half * x.inverse());
            index = m;
            shift = shift.square();
            log_size -= 1;
        }
        let x =
            shift * Val::two_adic_generator(log_size).exp_u64(reverse_bits(index, log_size) as u64);
        let expected: Ext = proof
            .final_poly
            .iter()
            .zip(x.powers())
            .map(|(&coefficient, power)| coefficient * power)
            .sum();
        if value != expected {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sok::blake2b;

    fn expand_proof<H: Hasher>(sk: [u8; 32]) -> (blake2b::ExpandAir, Proof<H>, Vec<Val>) {
        let air = blake2b::ExpandAir::new();
        let (trace, public) = blake2b::trace::<Val>(&sk);
        let proof = prove(
            &air,
            trace.values,
            &public,
            [9; 32],
            &mut Timer::new(&mut || 0),
        )
        .expect("valid trace");
        (air, proof, public)
    }

    fn proves_and_verifies<H: Hasher>() {
        let (air, proof, public) = expand_proof::<H>([3; 32]);
        assert!(verify(&air, &proof, &public, 8));
        let bytes = postcard::to_allocvec(&proof).expect("serializes");
        let decoded: Proof<H> = postcard::from_bytes(&bytes).expect("deserializes");
        assert!(verify(&air, &decoded, &public, 8));
    }

    #[test]
    fn proves_and_verifies_expand() {
        proves_and_verifies::<Poseidon2>();
        proves_and_verifies::<Blake3Hash>();
    }

    #[test]
    fn rejects_wrong_public_values() {
        let (air, proof, mut public) = expand_proof::<Poseidon2>([3; 32]);
        public[10] += Val::ONE;
        assert!(!verify(&air, &proof, &public, 8));
    }

    fn rejects_tampered<H: Hasher>() {
        let (air, mut proof, public) = expand_proof::<H>([3; 32]);
        proof.trace_at_zeta[5] += Ext::ONE;
        assert!(!verify(&air, &proof, &public, 8));
        let (_, mut proof, _) = expand_proof::<H>([3; 32]);
        proof.queries[7].trace_row[100] += Val::ONE;
        assert!(!verify(&air, &proof, &public, 8));
        let (_, mut proof, _) = expand_proof::<H>([3; 32]);
        proof.queries[3].fri[2].sibling += Ext::ONE;
        assert!(!verify(&air, &proof, &public, 8));
    }

    #[test]
    fn rejects_tampered_openings() {
        rejects_tampered::<Poseidon2>();
        rejects_tampered::<Blake3Hash>();
    }

    #[test]
    fn refuses_unsatisfying_trace() {
        let air = blake2b::ExpandAir::new();
        let (mut trace, public) = blake2b::trace::<Val>(&[3; 32]);
        trace.values[70 * blake2b::WIDTH + 30] += Val::ONE;
        let mut clock = || 0;
        let mut timer = Timer::new(&mut clock);
        assert!(prove::<Poseidon2, _>(&air, trace.values, &public, [9; 32], &mut timer).is_err());
    }
}
