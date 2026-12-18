//! A stand-in for proving ZIP 2005's `SoK^sk` on the device.
//!
//! After the Recovery Protocol switch, spending a legacy Ironwood note needs `SoK^sk`: a
//! zero-knowledge proof of knowing the `sk` that `ak = [H^ask(sk)] G`, `nk = H^nk(sk)` and
//! `rivk_ext = H^rivk_legacy(sk)` come from, bound to the transaction's sighash. That is three
//! BLAKE2b-512 compressions and one fixed-base Pallas scalar multiplication. The stand-in rows
//! prove a placeholder AIR sized like our first estimate of a circuit, with the prover a real one
//! would plausibly use: a Plonky3 STARK over KoalaBear with hiding FRI, since the proof goes to the
//! host wallet and must not leak `sk`. Prover time and memory depend on the trace's size and
//! constraint mix, not on what the constraints mean. The `SokExpand` rows prove the real hashes,
//! and the `SokFull` rows the whole statement (see [`statement`]).
//!
//! See `docs/PQ_BENCH.md` for the size estimate behind each row.

use alloc::{borrow::Cow, boxed::Box, format, string::String, vec::Vec};
use core::cell::Cell;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_blake3::Blake3;
use p3_challenger::{DuplexChallenger, HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::BinomialExtensionField;
use p3_field::{Field, PrimeCharacteristicRing};
use p3_fri::{FriParameters, HidingFriPcs};
use p3_koala_bear::{default_koalabear_poseidon2_16, KoalaBear, Poseidon2KoalaBear};
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{
    CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher, TruncatedPermutation,
};
use p3_uni_stark::{prove, verify, Proof, StarkConfig};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use crate::{us, Bench, Step};

mod blake2b;
mod lowmem;
mod pallas;
mod statement;

/// Most trace columns. Narrow enough that a proof, which opens about 100 rows, stays a few
/// hundred KB; larger traces grow taller instead.
pub const MAX_LOG_COLS: u8 = 8;
/// Fewest trace rows. Hiding FRI masks each opened row, and its budget needs at least
/// `2 * (4 * 2 + 100)` = 216 rows for 100 queries and two opening points.
pub const MIN_LOG_ROWS: u8 = 8;
/// Columns per constraint group: 5 bits, their value `u`, `w = u^3` and a running sum of `w`.
const GROUP: usize = 8;
/// Public inputs, as field elements: `ak`, `nk`, `rivk_ext` and the sighash, 32 bytes each,
/// in 31-bit limbs.
const PUBLIC_VALUES: usize = 36;
/// Random codewords hiding FRI adds; at least the extension degree.
const RANDOM_CODEWORDS: usize = 4;

/// Which prover makes the proof, and with which hash for its commitments and Fiat-Shamir.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SokProver {
    /// Plonky3 with Poseidon2 over KoalaBear, which a proof checked inside the Recovery
    /// Statement would need.
    Poseidon2,
    /// Plonky3 with BLAKE3 over bytes, faster on a microcontroller but costly to verify inside
    /// a circuit.
    Blake3,
    /// The streaming prover in [`lowmem`], with Poseidon2, which needs about two trace-sized
    /// buffers where Plonky3 holds the whole extended trace.
    LowMem,
    /// The streaming prover with BLAKE3.
    LowMemBlake3,
}

/// Constraints shaped like a hash or limb-arithmetic AIR: mostly booleanity checks, plus a bit
/// recomposition, a degree-3 product and a transition per group of [`GROUP`] columns.
struct StandInAir {
    width: usize,
}

impl<F> BaseAir<F> for StandInAir {
    fn width(&self) -> usize {
        self.width
    }

    /// The public inputs are bound through the transcript only; no constraint reads them.
    fn num_public_values(&self) -> usize {
        PUBLIC_VALUES
    }
}

impl<AB: AirBuilder> Air<AB> for StandInAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();
        for group in 0..self.width / GROUP {
            let cols = &local[group * GROUP..(group + 1) * GROUP];
            builder.assert_bools([cols[0], cols[1], cols[2], cols[3], cols[4]]);
            let packed = (0..5).fold(AB::Expr::ZERO, |sum, bit| {
                sum + cols[bit].into() * AB::Expr::from_u32(1 << bit)
            });
            let (u, w, sum) = (cols[5], cols[6], cols[7]);
            builder.assert_eq(u, packed);
            builder.assert_eq(w, u.into() * u.into() * u.into());
            builder.when_first_row().assert_zero(sum);
            builder
                .when_transition()
                .assert_eq(next[group * GROUP + 7], sum.into() + w.into());
        }
    }
}

/// The circuits a row can prove.
enum SokAir {
    StandIn(StandInAir),
    /// The three `PRF^expand` hashes `SoK^sk` starts with; see [`blake2b`].
    Expand(blake2b::ExpandAir),
    /// All of `SoK^sk`; see [`statement`].
    Full(Box<statement::SokSkAir>),
}

impl<F: PrimeCharacteristicRing> BaseAir<F> for SokAir {
    fn width(&self) -> usize {
        match self {
            SokAir::StandIn(air) => <StandInAir as BaseAir<F>>::width(air),
            SokAir::Expand(air) => <blake2b::ExpandAir as BaseAir<F>>::width(air),
            SokAir::Full(air) => <statement::SokSkAir as BaseAir<F>>::width(air),
        }
    }

    fn num_public_values(&self) -> usize {
        match self {
            SokAir::StandIn(air) => <StandInAir as BaseAir<F>>::num_public_values(air),
            SokAir::Expand(air) => <blake2b::ExpandAir as BaseAir<F>>::num_public_values(air),
            SokAir::Full(air) => <statement::SokSkAir as BaseAir<F>>::num_public_values(air),
        }
    }

    fn num_periodic_columns(&self) -> usize {
        match self {
            SokAir::StandIn(_) => 0,
            SokAir::Expand(air) => <blake2b::ExpandAir as BaseAir<F>>::num_periodic_columns(air),
            SokAir::Full(air) => <statement::SokSkAir as BaseAir<F>>::num_periodic_columns(air),
        }
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        match self {
            SokAir::StandIn(_) => Cow::Borrowed(&[]),
            SokAir::Expand(air) => <blake2b::ExpandAir as BaseAir<F>>::periodic_columns(air),
            SokAir::Full(air) => <statement::SokSkAir as BaseAir<F>>::periodic_columns(air),
        }
    }
}

impl<AB: AirBuilder> Air<AB> for SokAir {
    fn eval(&self, builder: &mut AB) {
        match self {
            SokAir::StandIn(air) => air.eval(builder),
            SokAir::Expand(air) => air.eval(builder),
            SokAir::Full(air) => air.eval(builder),
        }
    }
}

type Val = KoalaBear;
type Challenge = BinomialExtensionField<Val, 4>;
type Dft = Radix2DitParallel<Val>;

type P2Perm = Poseidon2KoalaBear<16>;
type P2Hash = PaddingFreeSponge<P2Perm, 16, 8, 8>;
type P2Compress = TruncatedPermutation<P2Perm, 2, 8, 16>;
type P2Mmcs = MerkleTreeHidingMmcs<
    <Val as Field>::Packing,
    <Val as Field>::Packing,
    P2Hash,
    P2Compress,
    StdRng,
    2,
    8,
    4,
>;
type P2ChallengeMmcs = ExtensionMmcs<Val, Challenge, P2Mmcs>;
type P2Pcs = HidingFriPcs<Val, Dft, P2Mmcs, P2ChallengeMmcs, StdRng>;
type P2Config = StarkConfig<P2Pcs, Challenge, DuplexChallenger<Val, P2Perm, 16, 8>>;

type B3Hash = SerializingHasher<Blake3>;
type B3Compress = CompressionFunctionFromHasher<Blake3, 2, 32>;
type B3Mmcs = MerkleTreeHidingMmcs<Val, u8, B3Hash, B3Compress, StdRng, 2, 32, 4>;
type B3ChallengeMmcs = ExtensionMmcs<Val, Challenge, B3Mmcs>;
type B3Pcs = HidingFriPcs<Val, Dft, B3Mmcs, B3ChallengeMmcs, StdRng>;
type B3Config =
    StarkConfig<B3Pcs, Challenge, SerializingChallenger32<Val, HashChallenger<u8, Blake3, 32>>>;

/// Plonky3's production-like zk FRI settings: blowup 4, 100 queries, 16-bit query grinding and
/// 10-bit batch grinding. The blinding randomness is seeded so runs repeat; a real prover would
/// seed it from the device's TRNG.
fn poseidon2_config() -> P2Config {
    let perm = default_koalabear_poseidon2_16();
    let mmcs = P2Mmcs::new(
        P2Hash::new(perm.clone()),
        P2Compress::new(perm.clone()),
        0,
        StdRng::seed_from_u64(1),
    );
    let fri = FriParameters::new_benchmark_zk(P2ChallengeMmcs::new(mmcs.clone()));
    let pcs = P2Pcs::new(
        Dft::default(),
        mmcs,
        fri,
        RANDOM_CODEWORDS,
        StdRng::seed_from_u64(2),
    );
    StarkConfig::new(pcs, DuplexChallenger::new(perm))
}

/// [`poseidon2_config`] with BLAKE3 in place of Poseidon2.
fn blake3_config() -> B3Config {
    let mmcs = B3Mmcs::new(
        B3Hash::new(Blake3),
        B3Compress::new(Blake3),
        0,
        StdRng::seed_from_u64(1),
    );
    let fri = FriParameters::new_benchmark_zk(B3ChallengeMmcs::new(mmcs.clone()));
    let pcs = B3Pcs::new(
        Dft::default(),
        mmcs,
        fri,
        RANDOM_CODEWORDS,
        StdRng::seed_from_u64(2),
    );
    StarkConfig::new(
        pcs,
        SerializingChallenger32::from_hasher(Vec::new(), Blake3),
    )
}

/// The witness trace, the public inputs it is proved against and the prover's randomness.
pub(crate) struct Witness {
    trace: RowMajorMatrix<Val>,
    public: Vec<Val>,
    seed: [u8; 32],
}

/// One proof: keygen builds the trace, sign proves and serializes it, verify deserializes and
/// checks it.
pub(crate) struct Sok {
    rows: usize,
    air: SokAir,
    prover: SokProver,
    /// Size of the last proof, which is only known once it is made.
    proof_bytes: Cell<usize>,
    /// The last [`lowmem`] proof's time per [`lowmem::Phase`] and its proof-of-work witness.
    phases: Cell<Option<([u64; 8], u32)>>,
    /// Time to build the AIR's tables, before the first keygen.
    tables_ns: u64,
}

impl Sok {
    /// A stand-in over `2^log_cells` cells, at least [`MIN_LOG_ROWS`] rows tall and at most
    /// [`MAX_LOG_COLS`] wide. `log_cells` must be at least `MIN_LOG_ROWS + 3`, so each row holds
    /// a constraint group.
    pub(crate) fn new(log_cells: u8, prover: SokProver) -> Self {
        let log_rows = MIN_LOG_ROWS.max(log_cells - MAX_LOG_COLS);
        Self {
            rows: 1 << log_rows,
            air: SokAir::StandIn(StandInAir {
                width: 1 << (log_cells - log_rows),
            }),
            prover,
            proof_bytes: Cell::new(0),
            phases: Cell::new(None),
            tables_ns: 0,
        }
    }

    /// The real `PRF^expand` part of `SoK^sk`: its three BLAKE2b hashes of a random `sk`.
    pub(crate) fn expand(prover: SokProver) -> Self {
        Self {
            rows: blake2b::HEIGHT,
            air: SokAir::Expand(blake2b::ExpandAir::new()),
            prover,
            proof_bytes: Cell::new(0),
            phases: Cell::new(None),
            tables_ns: 0,
        }
    }

    /// All of `SoK^sk`, for a random `sk` and sighash; see [`statement`]. Times building the
    /// AIR's fixed-base tables with `now_ns`.
    pub(crate) fn full(prover: SokProver, now_ns: &mut dyn FnMut() -> u64) -> Self {
        let start = now_ns();
        let air = SokAir::Full(Box::new(statement::SokSkAir::new()));
        Self {
            rows: blake2b::HEIGHT,
            air,
            prover,
            proof_bytes: Cell::new(0),
            phases: Cell::new(None),
            tables_ns: now_ns() - start,
        }
    }

    fn width(&self) -> usize {
        <SokAir as BaseAir<Val>>::width(&self.air)
    }

    /// Makes a [`lowmem`] proof with hash `H`, keeping its phase times for the trace line.
    fn prove_lowmem<H: lowmem::Hasher>(
        &self,
        witness: Witness,
        now_ns: &mut dyn FnMut() -> u64,
    ) -> Vec<u8> {
        let mut timer = lowmem::Timer::new(now_ns);
        let proof = lowmem::prove::<H, _>(
            &self.air,
            witness.trace.values,
            &witness.public,
            witness.seed,
            &mut timer,
        )
        .expect("keygen builds traces that satisfy their constraints");
        self.phases.set(Some((timer.phases, proof.pow_witness())));
        serialize(&proof)
    }

    /// Checks a [`lowmem`] proof made with hash `H`.
    fn verify_lowmem<H: lowmem::Hasher>(&self, public: &[Val], proof: &[u8]) -> bool {
        postcard::from_bytes::<lowmem::Proof<H>>(proof).is_ok_and(|proof| {
            lowmem::verify(
                &self.air,
                &proof,
                public,
                self.rows.trailing_zeros() as usize,
            )
        })
    }
}

/// A trace that satisfies [`StandInAir`], from a fixed xorshift stream per iteration.
fn trace(rows: usize, width: usize, iteration: u32) -> RowMajorMatrix<Val> {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64 ^ u64::from(iteration);
    let mut sums = alloc::vec![0u32; width / GROUP];
    let mut values = Vec::with_capacity(rows * width);
    for _ in 0..rows {
        for sum in sums.iter_mut() {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            // Keeps the low 5 bits, so the cast cannot truncate.
            let u = (state & 31) as u32;
            values.extend((0..5).map(|bit| Val::from_u32((u >> bit) & 1)));
            let w = u * u * u;
            values.extend([Val::from_u32(u), Val::from_u32(w), Val::from_u32(*sum)]);
            // At most 2^11 rows (2^19 cells) of 31^3, far below the field size.
            *sum += w;
        }
    }
    RowMajorMatrix::new(values, width)
}

impl Bench for Sok {
    type SigningKey = Witness;
    type VerifyingKey = Vec<Val>;
    type Signature = Vec<u8>;

    fn signature_bytes(&self) -> usize {
        self.proof_bytes.get()
    }

    fn public_key_bytes(&self) -> usize {
        <SokAir as BaseAir<Val>>::num_public_values(&self.air) * 4
    }

    fn keygen(&self, iteration: u32, _now_ns: &mut dyn FnMut() -> u64) -> (Witness, Vec<Val>) {
        let (trace, public) = match &self.air {
            SokAir::StandIn(air) => (
                trace(self.rows, air.width, iteration),
                (0..PUBLIC_VALUES as u32)
                    .map(|i| Val::from_u32(i.wrapping_mul(0x2545_f491) ^ iteration))
                    .collect(),
            ),
            SokAir::Expand(_) => {
                let mut sk = [0u8; 32];
                StdRng::seed_from_u64(u64::from(iteration)).fill_bytes(&mut sk);
                blake2b::trace(&sk)
            }
            SokAir::Full(air) => {
                let mut rng = StdRng::seed_from_u64(u64::from(iteration));
                let (mut sk, mut sighash) = ([0u8; 32], [0u8; 32]);
                rng.fill_bytes(&mut sk);
                rng.fill_bytes(&mut sighash);
                let (values, public) = statement::trace(air, &sk, &sighash);
                (RowMajorMatrix::new(values, statement::WIDTH), public)
            }
        };
        (
            Witness {
                trace,
                public: public.clone(),
                seed: seed(iteration),
            },
            public,
        )
    }

    fn sign(&self, witness: Witness, now_ns: &mut dyn FnMut() -> u64) -> Vec<u8> {
        let proof = match self.prover {
            SokProver::Poseidon2 => serialize(
                &prove(
                    &poseidon2_config(),
                    &self.air,
                    witness.trace,
                    &witness.public,
                )
                .expect("keygen builds traces that satisfy their constraints"),
            ),
            SokProver::Blake3 => serialize(
                &prove(&blake3_config(), &self.air, witness.trace, &witness.public)
                    .expect("keygen builds traces that satisfy their constraints"),
            ),
            SokProver::LowMem => self.prove_lowmem::<lowmem::Poseidon2>(witness, now_ns),
            SokProver::LowMemBlake3 => self.prove_lowmem::<lowmem::Blake3Hash>(witness, now_ns),
        };
        self.proof_bytes.set(proof.len());
        proof
    }

    fn verify(&self, public: &Vec<Val>, proof: &Vec<u8>) -> bool {
        match self.prover {
            SokProver::Poseidon2 => postcard::from_bytes::<Proof<P2Config>>(proof)
                .is_ok_and(|proof| verify(&poseidon2_config(), &self.air, &proof, public).is_ok()),
            SokProver::Blake3 => postcard::from_bytes::<Proof<B3Config>>(proof)
                .is_ok_and(|proof| verify(&blake3_config(), &self.air, &proof, public).is_ok()),
            SokProver::LowMem => self.verify_lowmem::<lowmem::Poseidon2>(public, proof),
            SokProver::LowMemBlake3 => self.verify_lowmem::<lowmem::Blake3Hash>(public, proof),
        }
    }

    fn trace(&self, step: Step) -> String {
        match step {
            Step::Keygen if self.tables_ns > 0 => format!("tables_us={}", us(self.tables_ns)),
            Step::Sign => {
                let mut line = format!(
                    "rows={} cols={} proof_bytes={}",
                    self.rows,
                    self.width(),
                    self.proof_bytes.get()
                );
                if let Some((phases, pow_witness)) = self.phases.get() {
                    for (name, ns) in lowmem::PHASE_NAMES.iter().zip(phases) {
                        line += &format!(" {name}_us={}", us(ns));
                    }
                    line += &format!(
                        " phases_us={} grind_tries={}",
                        us(phases.iter().sum()),
                        u64::from(pow_witness) + 1
                    );
                }
                line
            }
            Step::Keygen | Step::Verify => String::new(),
        }
    }
}

/// The low-memory prover's randomness for `iteration`. Seeded so runs repeat; a real prover
/// would draw it from the device's TRNG.
fn seed(iteration: u32) -> [u8; 32] {
    let mut seed = [0x5a; 32];
    seed[..4].copy_from_slice(&iteration.to_le_bytes());
    seed
}

/// The proof as the bytes a device would send to the host wallet.
fn serialize<T: serde::Serialize>(proof: &T) -> Vec<u8> {
    postcard::to_allocvec(proof).expect("serializing to memory only fails on allocation")
}
