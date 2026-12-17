//! ZIP 2005's three `PRF^expand` hashes of `sk` as an AIR.
//!
//! `PRF^expand_sk(t)` is BLAKE2b-512 with personalization `Zcash_ExpandSeed` over the 33 bytes
//! `sk || t`, a single compression. `SoK^sk` needs it for `t` = 6 (`ask`), 7 (`nk`) and 8
//! (`rivk_ext`). The trace holds one 64-row block per hash and a fourth idle block, so it is 256
//! rows tall.
//!
//! # Layout
//!
//! Each block starts with a load row holding the constant initial state, then 48 rows of half
//! `G` steps: per round, the first and second halves of the column step, then of the diagonal
//! step. A row runs its step's four `G` functions side by side in four lanes. A half `G` does two
//! additions and two XOR-rotations:
//!
//! ```text
//! a' = a + b + m      u_d = d ^ a'    d' = rotr(u_d, r1)
//! c' = c + d'         u_b = b ^ c'    b' = rotr(u_b, r2)
//! ```
//!
//! A lane stores the addition outputs `a'` and `c'` as 16-bit limbs and the XOR outputs `u_d` and
//! `u_b` as bits, before rotation. The bits of `a'` are then `u_d ^ d`, degree 2 in stored bits,
//! so no word is decomposed twice. The row after the last step holds the bits of the final `a`
//! and `c` words, which give the output `h ^ v[0..8] ^ v[8..16]`. Row 50 of the first block holds
//! the bits of `sk`, as its range check.
//!
//! Which step a row runs, how it wires to the previous row and which message word each lane
//! adds are all fixed by the row index, so they come from periodic columns. Constraints have
//! degree at most 3.

use alloc::{borrow::Cow, vec, vec::Vec};

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_matrix::dense::RowMajorMatrix;

/// The BLAKE2b initialization vector.
const IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

/// The BLAKE2b message schedule; round `r` uses `SIGMA[r % 10]`.
const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

const PERSONAL: &[u8; 16] = b"Zcash_ExpandSeed";
/// The `PRF^expand` domain separators `SoK^sk` hashes: `ask`, `nk` and `rivk_ext`.
pub(crate) const DOMAINS: [u8; 3] = [0x06, 0x07, 0x08];

const ROUNDS: usize = 12;
const LANES: usize = 4;
/// Columns per lane: `a'` and `c'` limbs, `u_d` and `u_b` bits, then the carries of both sums.
const LANE_WIDTH: usize = 144;
const A: usize = 0;
const C: usize = 4;
const UD: usize = 8;
const UB: usize = 72;
const CA: usize = 136;
const CC: usize = 140;
/// The 16 limbs of `sk`, repeated on every row.
const SK: usize = LANES * LANE_WIDTH;
pub(crate) const WIDTH: usize = SK + 16;

pub(crate) const BLOCK: usize = 64;
pub(crate) const HEIGHT: usize = 4 * BLOCK;
/// Offset in a block of the row holding the final `a` and `c` bits.
pub(crate) const FINAL_ROW: usize = 1 + 4 * ROUNDS;
/// The row holding the bits of `sk`.
const SK_BITS_ROW: usize = FINAL_ROW + 1;
/// Public values: each hash output as 32 limbs of 16 bits.
pub(crate) const PUBLIC_VALUES: usize = DOMAINS.len() * 32;

/// Periodic columns. All but the load and `sk` row selectors describe the next row, since a
/// step's constraints read the previous row as `local` and its own row as `next`.
const P_COLUMN_STEP_FIRST: usize = 0;
const P_DIAGONAL_STEP_FIRST: usize = 1;
const P_SECOND_HALF: usize = 2;
const P_LOAD: usize = 3;
const P_SK_BITS: usize = 4;
/// One per hash: the next row is that block's final row.
pub(crate) const P_OUTPUT: usize = 5;
/// Per lane, whether it adds `sk` word 0 to 3.
const P_MESSAGE: usize = P_OUTPUT + DOMAINS.len();
/// Per lane, the domain separator if it adds message word 4, else 0.
const P_DOMAIN: usize = P_MESSAGE + LANES * 4;
pub(crate) const PERIODIC: usize = P_DOMAIN + LANES;

/// The `PRF^expand` AIR over the bits of a 32-byte `sk`, with the three hash outputs as public
/// values. See the module docs for the layout.
pub(crate) struct ExpandAir {
    pub(crate) periodic: Vec<Vec<u32>>,
}

impl ExpandAir {
    pub(crate) fn new() -> Self {
        let mut periodic = vec![vec![0u32; HEIGHT]; PERIODIC];
        for (block, &domain) in DOMAINS.iter().enumerate() {
            let start = block * BLOCK;
            periodic[P_LOAD][start] = 1;
            periodic[P_OUTPUT + block][start + FINAL_ROW - 1] = 1;
            for offset in 1..FINAL_ROW {
                let (round, step) = ((offset - 1) / 4, (offset - 1) % 4);
                let selector = match step {
                    0 => P_COLUMN_STEP_FIRST,
                    2 => P_DIAGONAL_STEP_FIRST,
                    _ => P_SECOND_HALF,
                };
                let row = start + offset - 1;
                periodic[selector][row] = 1;
                for lane in 0..LANES {
                    let word = message_word(round, step, lane);
                    if word < 4 {
                        periodic[P_MESSAGE + lane * 4 + word][row] = 1;
                    } else if word == 4 {
                        periodic[P_DOMAIN + lane][row] = u32::from(domain);
                    }
                }
            }
        }
        periodic[P_SK_BITS][SK_BITS_ROW] = 1;
        Self { periodic }
    }
}

/// The message word lane `lane` adds in `step` (0 to 3: column first half, column second half,
/// diagonal first half, diagonal second half) of round `round`.
fn message_word(round: usize, step: usize, lane: usize) -> usize {
    let g = if step < 2 { lane } else { 4 + lane };
    SIGMA[round % 10][2 * g + step % 2]
}

impl<F: PrimeCharacteristicRing> BaseAir<F> for ExpandAir {
    fn width(&self) -> usize {
        WIDTH
    }

    fn num_public_values(&self) -> usize {
        PUBLIC_VALUES
    }

    fn num_periodic_columns(&self) -> usize {
        PERIODIC
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Owned(
            self.periodic
                .iter()
                .map(|column| column.iter().map(|&value| F::from_u32(value)).collect())
                .collect(),
        )
    }
}

/// `Σ 2^i x_i`, the value of up to 16 little-endian bits.
fn pack<AB: AirBuilder>(bits: impl IntoIterator<Item = AB::Expr>) -> AB::Expr {
    bits.into_iter()
        .enumerate()
        .fold(AB::Expr::ZERO, |sum, (i, bit)| {
            sum + bit * AB::Expr::from_u32(1 << i)
        })
}

impl<AB: AirBuilder> Air<AB> for ExpandAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();
        let periodic: Vec<AB::Expr> = builder
            .periodic_values()
            .iter()
            .map(|&value| value.into())
            .collect();
        let public: Vec<AB::Expr> = builder
            .public_values()
            .iter()
            .map(|&value| value.into())
            .collect();
        eval_rounds::<AB>(builder, local, next, &periodic);
        for word in 0..8 {
            for l in 0..4 {
                let limb = pack::<AB>(
                    (0..16).map(|k| output_bit::<AB>(local, next, 64 * word + 16 * l + k)),
                );
                for b in 0..DOMAINS.len() {
                    builder.assert_zero(
                        periodic[P_OUTPUT + b].clone()
                            * (limb.clone() - public[b * 32 + word * 4 + l].clone()),
                    );
                }
            }
        }
    }
}

/// Every constraint of the hashes but the outputs, over this AIR's columns of `local` and `next`
/// and its periodic values. A wider AIR that uses the outputs reads them with [`output_bit`].
pub(crate) fn eval_rounds<AB: AirBuilder>(
    builder: &mut AB,
    local: &[AB::Var],
    next: &[AB::Var],
    periodic: &[AB::Expr],
) {
    let lane = |row: &[AB::Var], lane: usize| -> Vec<AB::Expr> {
        row[lane * LANE_WIDTH..(lane + 1) * LANE_WIDTH]
            .iter()
            .map(|&cell| cell.into())
            .collect()
    };
    let prev: Vec<Vec<AB::Expr>> = (0..LANES).map(|j| lane(local, j)).collect();
    let cur: Vec<Vec<AB::Expr>> = (0..LANES).map(|j| lane(next, j)).collect();
    let sk: Vec<AB::Expr> = local[SK..SK + 16].iter().map(|&c| c.into()).collect();

    let column_first = periodic[P_COLUMN_STEP_FIRST].clone();
    let diagonal_first = periodic[P_DIAGONAL_STEP_FIRST].clone();
    let second_half = periodic[P_SECOND_HALF].clone();
    let first_half = column_first.clone() + diagonal_first.clone();
    let step = first_half.clone() + second_half.clone();
    let two16 = AB::Expr::from_u32(1 << 16);

    for j in 0..LANES {
        let (p, c) = (&prev[j], &cur[j]);
        // The previous row's `b` and `d` words, rotated as the step that wrote them, and
        // wired from the lane that holds them. First halves follow a second half (or the
        // load row, laid out like one) and switch between column and diagonal layout;
        // second halves continue their own lane.
        let b_in: Vec<AB::Expr> = (0..64)
            .map(|k| {
                column_first.clone() * prev[(j + 3) % 4][UB + (k + 63) % 64].clone()
                    + diagonal_first.clone() * prev[(j + 1) % 4][UB + (k + 63) % 64].clone()
                    + second_half.clone() * p[UB + (k + 24) % 64].clone()
            })
            .collect();
        let d_in: Vec<AB::Expr> = (0..64)
            .map(|k| {
                column_first.clone() * prev[(j + 1) % 4][UD + (k + 16) % 64].clone()
                    + diagonal_first.clone() * prev[(j + 3) % 4][UD + (k + 16) % 64].clone()
                    + second_half.clone() * p[UD + (k + 32) % 64].clone()
            })
            .collect();
        let message: Vec<AB::Expr> = (0..4)
            .map(|l| {
                let words = (0..4).fold(AB::Expr::ZERO, |sum, w| {
                    sum + periodic[P_MESSAGE + j * 4 + w].clone() * sk[4 * w + l].clone()
                });
                if l == 0 {
                    words + periodic[P_DOMAIN + j].clone()
                } else {
                    words
                }
            })
            .collect();

        for l in 0..4 {
            let bits = 16 * l..16 * l + 16;
            let carry_in = |carries: usize| {
                if l == 0 {
                    AB::Expr::ZERO
                } else {
                    c[carries + l - 1].clone()
                }
            };
            // a' = a + b + m, limb by limb; `a` sits in the same lane in every layout.
            let b_limb = pack::<AB>(bits.clone().map(|k| b_in[k].clone()));
            builder.assert_zero(
                step.clone()
                    * (c[A + l].clone() + two16.clone() * c[CA + l].clone()
                        - carry_in(CA)
                        - p[A + l].clone())
                    - b_limb
                    - message[l].clone(),
            );
            // a' = u_d ^ d, so each bit of a' is u + d (1 - 2u).
            builder.assert_zero(
                step.clone()
                    * (c[A + l].clone() - pack::<AB>(bits.clone().map(|k| c[UD + k].clone())))
                    - pack::<AB>(
                        bits.clone().map(|k| {
                            d_in[k].clone() * (AB::Expr::ONE - c[UD + k].clone().double())
                        }),
                    ),
            );
            // c' = c + rotr(u_d, r1), with r1 = 32 in first halves and 16 in second ones.
            let c_in = first_half.clone() * prev[(j + 2) % 4][C + l].clone()
                + second_half.clone() * p[C + l].clone();
            let d_limb = first_half.clone()
                * pack::<AB>(bits.clone().map(|k| c[UD + (k + 32) % 64].clone()))
                + second_half.clone()
                    * pack::<AB>(bits.clone().map(|k| c[UD + (k + 16) % 64].clone()));
            builder.assert_zero(
                step.clone()
                    * (c[C + l].clone() + two16.clone() * c[CC + l].clone() - carry_in(CC))
                    - c_in
                    - d_limb,
            );
            // c' = u_b ^ b.
            builder.assert_zero(
                step.clone()
                    * (c[C + l].clone() - pack::<AB>(bits.clone().map(|k| c[UB + k].clone())))
                    - pack::<AB>(
                        bits.clone().map(|k| {
                            b_in[k].clone() * (AB::Expr::ONE - c[UB + k].clone().double())
                        }),
                    ),
            );
        }

        // Ranges, on every row: carries of the three-term sum are 0 to 2, the others bits.
        for l in 0..4 {
            let carry = p[CA + l].clone();
            builder.assert_zero(
                carry.clone() * (carry.clone() - AB::Expr::ONE) * (carry - AB::Expr::TWO),
            );
            builder.assert_bool(p[CC + l].clone());
        }
        for k in 0..128 {
            builder.assert_bool(p[UD + k].clone());
        }

        // The load row holds the initial state as a second half would leave it in diagonal
        // layout, so the first step needs no special wiring.
        let load = load_lane(&initial_state(), j);
        for l in 0..4 {
            let bits = 16 * l..16 * l + 16;
            let checks = [
                (p[A + l].clone(), load.a),
                (p[C + l].clone(), load.c),
                (
                    pack::<AB>(bits.clone().map(|k| p[UD + k].clone())),
                    load.u_d,
                ),
                (pack::<AB>(bits.map(|k| p[UB + k].clone())), load.u_b),
            ];
            for (value, word) in checks {
                let limb = ((word >> (16 * l)) & 0xffff) as u32;
                builder.assert_zero(periodic[P_LOAD].clone() * (value - AB::Expr::from_u32(limb)));
            }
        }

        // The final row holds the bits of the last step's a' and c'.
        let output = (0..DOMAINS.len()).fold(AB::Expr::ZERO, |sum, b| {
            sum + periodic[P_OUTPUT + b].clone()
        });
        for l in 0..4 {
            let bits = 16 * l..16 * l + 16;
            for (limb, slot) in [(A, UD), (C, UB)] {
                builder.assert_zero(
                    output.clone()
                        * (p[limb + l].clone()
                            - pack::<AB>(bits.clone().map(|k| c[slot + k].clone()))),
                );
            }
        }

        // sk's bits, one word per lane.
        for l in 0..4 {
            let bits = 16 * l..16 * l + 16;
            builder.assert_zero(
                periodic[P_SK_BITS].clone()
                    * (sk[4 * j + l].clone() - pack::<AB>(bits.map(|k| p[UD + k].clone()))),
            );
        }
    }

    // sk is the same on every row.
    for i in 0..16 {
        builder.assert_eq(next[SK + i], local[SK + i]);
    }
}

/// Bit `index` of the 512-bit output `h ^ v[0..8] ^ v[8..16]`, on the transition into a block's
/// final row. After the last diagonal step, lane `j` holds `v[j]`, `v[4 + (j + 1) % 4]`,
/// `v[8 + (j + 2) % 4]` and `v[12 + (j + 3) % 4]`.
pub(crate) fn output_bit<AB: AirBuilder>(
    local: &[AB::Var],
    next: &[AB::Var],
    index: usize,
) -> AB::Expr {
    let (word, k) = (index / 64, index % 64);
    let i = word % 4;
    let cell = |row: &[AB::Var], lane: usize, column: usize| -> AB::Expr {
        row[lane * LANE_WIDTH + column].into()
    };
    let (x, y) = if word < 4 {
        (cell(next, i, UD + k), cell(next, (i + 2) % 4, UB + k))
    } else {
        (
            cell(local, (i + 3) % 4, UB + (k + 63) % 64),
            cell(local, (i + 1) % 4, UD + (k + 16) % 64),
        )
    };
    let xor = x.clone() + y.clone() - (x * y).double();
    if (initial_chaining_value()[word] >> k) & 1 == 1 {
        AB::Expr::ONE - xor
    } else {
        xor
    }
}

/// BLAKE2b's chaining value after the parameter block: 64-byte output, no key, and the
/// `Zcash_ExpandSeed` personalization.
fn initial_chaining_value() -> [u64; 8] {
    let mut h = IV;
    h[0] ^= 0x0101_0040;
    let personal = |i: usize| {
        u64::from_le_bytes(
            PERSONAL[8 * i..8 * i + 8]
                .try_into()
                .expect("PERSONAL is 16 bytes"),
        )
    };
    h[6] ^= personal(0);
    h[7] ^= personal(1);
    h
}

/// The working vector of the one compression: a 33-byte final block.
fn initial_state() -> [u64; 16] {
    let mut v = [0; 16];
    v[..8].copy_from_slice(&initial_chaining_value());
    v[8..].copy_from_slice(&IV);
    v[12] ^= 33;
    v[14] = !v[14];
    v
}

/// A lane's four stored words.
struct Lane {
    a: u64,
    c: u64,
    u_d: u64,
    u_b: u64,
}

/// Lane `j` of the load row: state `v` in diagonal layout, with `b` and `d` stored as a second
/// half stores them.
fn load_lane(v: &[u64; 16], j: usize) -> Lane {
    Lane {
        a: v[j],
        c: v[8 + (j + 2) % 4],
        u_d: v[12 + (j + 3) % 4].rotate_left(16),
        u_b: v[4 + (j + 1) % 4].rotate_left(63),
    }
}

/// The trace proving `PRF^expand_sk(t)` for each `t` in [`DOMAINS`], and the outputs as public
/// values.
pub(crate) fn trace<F: Field>(sk: &[u8; 32]) -> (RowMajorMatrix<F>, Vec<F>) {
    let mut values = vec![F::ZERO; HEIGHT * WIDTH];
    let outputs = fill(sk, &mut values, WIDTH);
    let public = outputs
        .iter()
        .flat_map(|out| {
            out.chunks(2)
                .map(|pair| F::from_u16(u16::from_le_bytes([pair[0], pair[1]])))
        })
        .collect();
    (RowMajorMatrix::new(values, WIDTH), public)
}

/// Writes this AIR's columns, the first [`WIDTH`], of a row-major trace `width` wide, and returns
/// the three hash outputs.
pub(crate) fn fill<F: Field>(sk: &[u8; 32], values: &mut [F], width: usize) -> [[u8; 64]; 3] {
    let mut outputs = [[0u8; 64]; 3];
    let words: [u64; 4] = core::array::from_fn(|w| {
        u64::from_le_bytes(sk[8 * w..8 * w + 8].try_into().expect("8 bytes"))
    });
    for row in 0..HEIGHT {
        for (w, word) in words.iter().enumerate() {
            for l in 0..4 {
                values[row * width + SK + 4 * w + l] = F::from_u64((word >> (16 * l)) & 0xffff);
            }
        }
    }
    let set_bits = |values: &mut [F], row: usize, column: usize, word: u64| {
        for k in 0..64 {
            values[row * width + column + k] = F::from_u64((word >> k) & 1);
        }
    };
    let set_limbs = |values: &mut [F], row: usize, column: usize, word: u64| {
        for l in 0..4 {
            values[row * width + column + l] = F::from_u64((word >> (16 * l)) & 0xffff);
        }
    };

    for (block, &domain) in DOMAINS.iter().enumerate() {
        let start = block * BLOCK;
        let mut message = [0u64; 16];
        message[..4].copy_from_slice(&words);
        message[4] = u64::from(domain);
        let mut v = initial_state();
        for j in 0..LANES {
            let lane = load_lane(&v, j);
            let base = j * LANE_WIDTH;
            set_limbs(values, start, base + A, lane.a);
            set_limbs(values, start, base + C, lane.c);
            set_bits(values, start, base + UD, lane.u_d);
            set_bits(values, start, base + UB, lane.u_b);
        }
        for round in 0..ROUNDS {
            for step in 0..4 {
                let row = start + 1 + 4 * round + step;
                let (r1, r2) = if step % 2 == 0 { (32, 24) } else { (16, 63) };
                for j in 0..LANES {
                    let index = if step < 2 {
                        [j, 4 + j, 8 + j, 12 + j]
                    } else {
                        [j, 4 + (j + 1) % 4, 8 + (j + 2) % 4, 12 + (j + 3) % 4]
                    };
                    let [a, b, c, d] = index.map(|i| v[i]);
                    let m = message[message_word(round, step, j)];
                    let (a2, carries_a) = add(&[a, b, m]);
                    let u_d = d ^ a2;
                    let d2 = u_d.rotate_right(r1);
                    let (c2, carries_c) = add(&[c, d2]);
                    let u_b = b ^ c2;
                    let b2 = u_b.rotate_right(r2);
                    let base = j * LANE_WIDTH;
                    set_limbs(values, row, base + A, a2);
                    set_limbs(values, row, base + C, c2);
                    set_bits(values, row, base + UD, u_d);
                    set_bits(values, row, base + UB, u_b);
                    for l in 0..4 {
                        values[row * width + base + CA + l] = F::from_u64(carries_a[l]);
                        values[row * width + base + CC + l] = F::from_u64(carries_c[l]);
                    }
                    [v[index[0]], v[index[1]], v[index[2]], v[index[3]]] = [a2, b2, c2, d2];
                }
            }
        }
        let row = start + FINAL_ROW;
        for j in 0..LANES {
            set_bits(values, row, j * LANE_WIDTH + UD, v[j]);
            set_bits(values, row, j * LANE_WIDTH + UB, v[8 + (j + 2) % 4]);
        }
        let h = initial_chaining_value();
        for i in 0..8 {
            outputs[block][8 * i..8 * i + 8]
                .copy_from_slice(&(h[i] ^ v[i] ^ v[i + 8]).to_le_bytes());
        }
    }
    for (w, word) in words.iter().enumerate() {
        set_bits(values, SK_BITS_ROW, w * LANE_WIDTH + UD, *word);
    }
    outputs
}

/// The wrapping sum of `terms` and the carry out of each 16-bit limb.
fn add(terms: &[u64]) -> (u64, [u64; 4]) {
    let mut sum = 0u64;
    let mut carries = [0u64; 4];
    let mut carry = 0u64;
    for (l, out) in carries.iter_mut().enumerate() {
        let limb_sum = terms.iter().map(|t| (t >> (16 * l)) & 0xffff).sum::<u64>() + carry;
        sum |= (limb_sum & 0xffff) << (16 * l);
        carry = limb_sum >> 16;
        *out = carry;
    }
    (sum, carries)
}

/// The 64-byte outputs the public values encode.
#[cfg(test)]
pub(crate) fn outputs<F: p3_field::PrimeField32>(public: &[F]) -> Vec<[u8; 64]> {
    public
        .chunks(32)
        .map(|limbs| {
            let mut out = [0u8; 64];
            for (i, limb) in limbs.iter().enumerate() {
                // Limbs are 16-bit by construction, so the cast keeps every bit.
                out[2 * i..2 * i + 2]
                    .copy_from_slice(&(limb.as_canonical_u32() as u16).to_le_bytes());
            }
            out
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_koala_bear::KoalaBear;

    fn reference(sk: &[u8; 32], t: u8) -> [u8; 64] {
        let hash = blake2b_simd::Params::new()
            .hash_length(64)
            .personal(PERSONAL)
            .to_state()
            .update(sk)
            .update(&[t])
            .finalize();
        hash.as_bytes().try_into().expect("64-byte hash")
    }

    #[test]
    fn trace_matches_blake2b_and_satisfies_air() {
        let sk: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(37) ^ 0xa5);
        let (trace, public) = trace::<KoalaBear>(&sk);
        let expected: Vec<[u8; 64]> = DOMAINS.iter().map(|&t| reference(&sk, t)).collect();
        assert_eq!(outputs(&public), expected);
        p3_air::check_constraints(&ExpandAir::new(), &trace, &public);
    }

    /// Flips one cell, keeping it in range where it is a bit, and expects a violation.
    fn tampered(row: usize, column: usize) {
        let sk = [7u8; 32];
        let (mut trace, public) = trace::<KoalaBear>(&sk);
        let cell = &mut trace.values[row * WIDTH + column];
        *cell = KoalaBear::ONE - *cell;
        p3_air::check_constraints(&ExpandAir::new(), &trace, &public);
    }

    #[test]
    #[should_panic]
    fn rejects_flipped_xor_bit() {
        // A u_d bit of lane 2 in the second block's 30th step.
        tampered(BLOCK + 30, 2 * LANE_WIDTH + UD + 17);
    }

    #[test]
    #[should_panic]
    fn rejects_flipped_final_bit() {
        tampered(2 * BLOCK + FINAL_ROW, LANE_WIDTH + UB + 40);
    }

    #[test]
    #[should_panic]
    fn rejects_wrong_output() {
        let sk = [7u8; 32];
        let (trace, mut public) = trace::<KoalaBear>(&sk);
        public[45] += KoalaBear::ONE;
        p3_air::check_constraints(&ExpandAir::new(), &trace, &public);
    }

    #[test]
    #[should_panic]
    fn rejects_other_sk_with_same_outputs() {
        let (_, public) = trace::<KoalaBear>(&[7u8; 32]);
        let (trace, _) = trace::<KoalaBear>(&[8u8; 32]);
        p3_air::check_constraints(&ExpandAir::new(), &trace, &public);
    }

    #[test]
    #[should_panic]
    fn rejects_sk_limb_out_of_range() {
        // Moves 1 from limb 1 of sk word 0 into limb 0 as 2^16: the same integer, but limb 0
        // no longer fits 16 bits.
        let sk = [0x11u8; 32];
        let (mut trace, public) = trace::<KoalaBear>(&sk);
        for row in 0..HEIGHT {
            trace.values[row * WIDTH + SK] += KoalaBear::from_u32(1 << 16);
            trace.values[row * WIDTH + SK + 1] -= KoalaBear::ONE;
        }
        p3_air::check_constraints(&ExpandAir::new(), &trace, &public);
    }
}
