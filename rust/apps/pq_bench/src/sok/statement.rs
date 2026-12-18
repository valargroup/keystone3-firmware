//! ZIP 2005's `SoK^sk` as one AIR: knowledge of the `sk` behind an Orchard key's `ak`, `nk` and
//! `rivk_ext`, as a signature of knowledge on `SigHash`.
//!
//! With `x_t = LEOS2IP_512(PRF^expand_sk([t]))`, the AIR proves
//!
//! ```text
//! ak ≡ Extract_P([x_6] G^Orchard)   nk ≡ x_7 (mod q_P)   rivk_ext ≡ x_8 (mod r_P)
//! ```
//!
//! with `ak`, `nk`, `rivk_ext` and `SigHash` public and `sk` private. `SigHash` has no constraint:
//! the prover's transcript absorbs the public values, which binds the proof to it. ZIP 2005 writes
//! the first condition as `ak^P = [H^ask(sk)] G^Orchard`, but key generation negates `ask` when
//! that point's `y` is odd, so this compares x-coordinates, which match either way.
//!
//! # Layout
//!
//! The first [`blake2b::WIDTH`] columns are the three `PRF^expand` hashes. The rest work in 256
//! rows on values mod the Pallas primes, as [`pallas`] limbs:
//!
//! - Row 48, where the `ask` hash ends, reduces its output mod `r_P` to `s`, held as 64 base-16
//!   digits in a register that shifts one digit out at each window. Rows 112 and 176 check the
//!   `nk` and `rivk_ext` outputs against the public values.
//! - `[s] G` adds one point per window from fixed tables (see [`pallas::tables`]): row 48 selects
//!   window 0's point, then each of the other 63 windows takes three rows, one per check of the
//!   incomplete affine addition `λ (x2 - x1) = y2 - y1`, `λ² = x3 + x1 + x2` and
//!   `λ (x1 - x3) = y3 + y1`. Row 240 checks the final `x` against `ak`.
//!
//! The offsets in the tables keep every partial sum `[S_i] G` off its next addend: for windows
//! below 63, `0 < S_i < 2·16^(i+1) ≤ (w + 2) 16^(i+1)` and the two add to less than `r_P`, so
//! the points differ and are not opposite. Only the last addition can meet a doubling, when
//! `s ≡ 2 S_62`, which a random-oracle `s` hits with negligible probability.
//!
//! # Limb checks
//!
//! Every reduction and addition is one check `a·b - c = k·m` over limbs of 12 bits, with `k`
//! and the carry out of each limb position as witnesses. The AIR checks each position
//! `Σ a_i b_j - c_m - Σ k_i m_j + carry_(m-1) - 4096 carry_m = 0` mod KoalaBear's prime `p_K`.
//! Limbs are at most 3280 in absolute value (8 balanced trits), table and modulus limbs at most
//! 2048, carries at most 265,720 (12 trits), so a position's terms total at most
//! `22·3280·6560 + 22·3280·2048 + 8608 + 4097·265,720 ≈ 1.71·10^9 < p_K ≈ 2.13·10^9`, and each
//! position holds over the integers. With no carry out of the top, `a·b - c = k·m` exactly.

use alloc::{borrow::Cow, vec, vec::Vec};

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use pasta_curves::group::ff::{Field as _, FromUniformBytes, PrimeField};
use pasta_curves::pallas;

use super::blake2b;
use super::pallas::{
    self as pl, Check, Modulus, CARRIES, CARRY_TRITS, HASH_LIMBS, K_LIMBS, LIMBS, LIMB_TRITS,
    POSITIONS, TABLE, WINDOWS,
};

const HEIGHT: usize = blake2b::HEIGHT;
/// Window digits of `s`, a register shifting one out per window.
const D: usize = blake2b::WIDTH;
/// One-hot selector of the current window's digit.
const SEL: usize = D + WINDOWS;
/// The addend, the accumulator, the slope and the sum, each [`LIMBS`] limbs.
const X2: usize = SEL + TABLE;
const Y2: usize = X2 + LIMBS;
const X1: usize = Y2 + LIMBS;
const Y1: usize = X1 + LIMBS;
const L: usize = Y1 + LIMBS;
const X3: usize = L + LIMBS;
const Y3: usize = X3 + LIMBS;
/// Trits of the value the row creates: `λ`, `x3` or `y3`.
const FRESH: usize = Y3 + LIMBS;
/// Trits of the check's `k` and carries.
const K: usize = FRESH + LIMBS * LIMB_TRITS;
const CARRY: usize = K + K_LIMBS * LIMB_TRITS;
pub(crate) const WIDTH: usize = CARRY + CARRIES * CARRY_TRITS;

/// Periodic columns after the hashes': row roles, then each table entry's limbs.
const P_START: usize = blake2b::PERIODIC;
const P_ADD: usize = P_START + 1;
const P_FINAL: usize = P_ADD + 3;
/// Rows whose register the next row continues.
const P_REGISTER: usize = P_FINAL + 1;
const P_TABLE: usize = P_REGISTER + 1;
const PERIODIC: usize = P_TABLE + TABLE * 2 * LIMBS;

/// Public values: `ak`, `nk` and `rivk_ext` as limbs in `[0, 4095]`, then `SigHash` as 16-bit
/// limbs.
const AK: usize = 0;
const NK: usize = LIMBS;
const RIVK: usize = 2 * LIMBS;
const SIGHASH: usize = 3 * LIMBS;
pub(crate) const PUBLIC_VALUES: usize = SIGHASH + 16;

/// The row reducing hash `block`'s output: the transition into the hash's final row.
const fn reduction_row(block: usize) -> usize {
    block * blake2b::BLOCK + blake2b::FINAL_ROW - 1
}

const START: usize = reduction_row(0);

/// What a row does on the Pallas side.
#[derive(Clone, Copy, PartialEq)]
enum Role {
    Idle,
    /// Selects window 0's point, on the `ask` reduction's row.
    Start,
    /// One of the three checks adding window `.0`'s point.
    Add(usize, usize),
    /// Carries the accumulator past a reduction row.
    Pass,
    Final,
}

/// Each row's role: additions fill the rows after [`START`] and step around the `nk` and
/// `rivk_ext` reduction rows, which fall between additions.
fn schedule() -> Vec<Role> {
    let mut roles = vec![Role::Idle; HEIGHT];
    roles[START] = Role::Start;
    let mut row = START + 1;
    for window in 1..WINDOWS {
        while row == reduction_row(1) || row == reduction_row(2) {
            roles[row] = Role::Pass;
            row += 1;
        }
        for step in 0..3 {
            assert!(
                row != reduction_row(1) && row != reduction_row(2),
                "additions stay clear of reduction rows"
            );
            roles[row] = Role::Add(window, step);
            row += 1;
        }
    }
    roles[row] = Role::Final;
    roles
}

/// The `SoK^sk` AIR: see the module docs.
pub(crate) struct SokSkAir {
    hash: blake2b::ExpandAir,
    roles: Vec<Role>,
    tables: Vec<[pallas::Affine; TABLE]>,
    base: Modulus,
    scalar: Modulus,
}

impl SokSkAir {
    pub(crate) fn new() -> Self {
        Self {
            hash: blake2b::ExpandAir::new(),
            roles: schedule(),
            tables: pl::tables(),
            base: Modulus::base(),
            scalar: Modulus::scalar(),
        }
    }

    /// The window whose point row `row` selects, if any.
    fn window(&self, row: usize) -> Option<usize> {
        match self.roles[row] {
            Role::Start => Some(0),
            Role::Add(window, 0) => Some(window),
            _ => None,
        }
    }
}

impl<F: PrimeCharacteristicRing> BaseAir<F> for SokSkAir {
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
        let mut columns: Vec<Vec<F>> = self
            .hash
            .periodic
            .iter()
            .map(|column| column.iter().map(|&value| F::from_u32(value)).collect())
            .collect();
        columns.resize_with(PERIODIC, || vec![F::ZERO; HEIGHT]);
        for (row, role) in self.roles.iter().enumerate() {
            let selector = match role {
                Role::Start => Some(P_START),
                Role::Add(_, step) => Some(P_ADD + step),
                Role::Final => Some(P_FINAL),
                Role::Idle | Role::Pass => None,
            };
            if let Some(selector) = selector {
                columns[selector][row] = F::ONE;
            }
            if (START..HEIGHT - 1).contains(&row) {
                columns[P_REGISTER][row] = F::ONE;
            }
            if let Some(window) = self.window(row) {
                for (k, point) in self.tables[window].iter().enumerate() {
                    let (x, y) = pl::xy(point);
                    let limbs = pl::limbs(&x).into_iter().chain(pl::limbs(&y));
                    for (i, limb) in limbs.enumerate() {
                        columns[P_TABLE + k * 2 * LIMBS + i][row] = F::from_i64(limb);
                    }
                }
            }
        }
        Cow::Owned(columns)
    }
}

impl<AB: AirBuilder> Air<AB> for SokSkAir {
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
        let (hash_local, hash_next) = (&local[..blake2b::WIDTH], &next[..blake2b::WIDTH]);
        blake2b::eval_rounds::<AB>(
            builder,
            hash_local,
            hash_next,
            &periodic[..blake2b::PERIODIC],
        );

        let p = |i: usize| periodic[i].clone();
        let start = p(P_START);
        let [add0, add1, add2] = [0, 1, 2].map(|step| p(P_ADD + step));
        let last = p(P_FINAL);
        let register = p(P_REGISTER);
        let reduce: [AB::Expr; 3] = core::array::from_fn(|b| p(blake2b::P_OUTPUT + b));
        let add = add0.clone() + add1.clone() + add2.clone();
        let consume = start.clone() + add0.clone();
        let pass = reduce[1].clone() + reduce[2].clone();
        let cells = |row: &[AB::Var], column: usize, count: usize| -> Vec<AB::Expr> {
            row[column..column + count]
                .iter()
                .map(|&cell| cell.into())
                .collect()
        };
        let trits = |row: &[AB::Var], column: usize, count: usize| -> AB::Expr {
            row[column..column + count]
                .iter()
                .rev()
                .fold(AB::Expr::ZERO, |sum, &trit| {
                    sum * AB::Expr::from_u8(3) + trit.into()
                })
        };
        let [x1, y1, x2, y2, l, x3, y3] =
            [X1, Y1, X2, Y2, L, X3, Y3].map(|column| cells(local, column, LIMBS));
        let [next_x1, next_y1, next_x2, next_l, next_x3] =
            [X1, Y1, X2, L, X3].map(|column| cells(next, column, LIMBS));

        // Every trit is -1, 0 or 1.
        for &trit in &local[FRESH..WIDTH] {
            let trit: AB::Expr = trit.into();
            builder.assert_zero(trit.clone() * (trit.clone() * trit - AB::Expr::ONE));
        }

        for i in 0..LIMBS {
            // The value a check row creates is range-checked there; the rest are copies of
            // checked values or table constants.
            builder.assert_zero(
                add0.clone() * l[i].clone()
                    + add1.clone() * x3[i].clone()
                    + add2.clone() * y3[i].clone()
                    - add.clone() * trits(local, FRESH + LIMB_TRITS * i, LIMB_TRITS),
            );
            // The accumulator moves on: window 0's point after the start, the sum after an
            // addition, unchanged within one and past reduction rows.
            let carried = start.clone() + add.clone() + pass.clone();
            let kept = add0.clone() + add1.clone() + pass.clone();
            builder.assert_zero(
                carried.clone() * next_x1[i].clone()
                    - start.clone() * x2[i].clone()
                    - kept.clone() * x1[i].clone()
                    - add2.clone() * x3[i].clone(),
            );
            builder.assert_zero(
                carried * next_y1[i].clone()
                    - start.clone() * y2[i].clone()
                    - kept * y1[i].clone()
                    - add2.clone() * y3[i].clone(),
            );
            builder.assert_zero((add0.clone() + add1.clone()) * (next_l[i].clone() - l[i].clone()));
            builder.assert_zero(add0.clone() * (next_x2[i].clone() - x2[i].clone()));
            builder.assert_zero(add1.clone() * (next_x3[i].clone() - x3[i].clone()));
        }

        // The register shifts a digit out after each window that consumes one.
        let d = cells(local, D, WINDOWS);
        let next_d = cells(next, D, WINDOWS);
        for t in 0..WINDOWS {
            let shifted = d.get(t + 1).cloned().unwrap_or(AB::Expr::ZERO);
            builder.assert_zero(
                register.clone() * next_d[t].clone()
                    - consume.clone() * shifted
                    - (register.clone() - consume.clone()) * d[t].clone(),
            );
        }

        // The window's point: a one-hot selector picks the digit's entry of the table.
        let sel = cells(local, SEL, TABLE);
        let mut count = AB::Expr::ZERO;
        let mut digit = AB::Expr::ZERO;
        for (k, s) in sel.iter().enumerate() {
            builder.assert_zero(consume.clone() * s.clone() * (s.clone() - AB::Expr::ONE));
            count += s.clone();
            digit += s.clone() * AB::Expr::from_usize(k);
        }
        builder.assert_zero(consume.clone() * (count - AB::Expr::ONE));
        builder.assert_zero(consume.clone() * (digit - d[0].clone()));
        for (coordinate, target) in [&x2, &y2].into_iter().enumerate() {
            for (i, limb) in target.iter().enumerate() {
                let selected = sel.iter().enumerate().fold(AB::Expr::ZERO, |sum, (k, s)| {
                    sum + s.clone() * p(P_TABLE + k * 2 * LIMBS + coordinate * LIMBS + i)
                });
                builder.assert_zero(consume.clone() * limb.clone() - selected);
            }
        }

        // The row's check a·b - c = k·m; see the module docs.
        let hash: Vec<AB::Expr> = (0..HASH_LIMBS)
            .map(|m| {
                (0..12)
                    .filter(|k| 12 * m + k < 512)
                    .fold(AB::Expr::ZERO, |sum, k| {
                        sum + blake2b::output_bit::<AB>(hash_local, hash_next, 12 * m + k)
                            * AB::Expr::from_u16(1 << k)
                    })
            })
            .collect();
        let reduced: Vec<AB::Expr> = (0..LIMBS)
            .map(|m| {
                (0..3)
                    .filter(|j| 3 * m + j < WINDOWS)
                    .fold(AB::Expr::ZERO, |sum, j| {
                        sum + d[3 * m + j].clone() * AB::Expr::from_u16(1 << (4 * j))
                    })
            })
            .collect();
        let b: Vec<AB::Expr> = (0..LIMBS)
            .map(|j| {
                add0.clone() * (x2[j].clone() - x1[j].clone())
                    + add1.clone() * l[j].clone()
                    + add2.clone() * (x1[j].clone() - x3[j].clone())
            })
            .collect();
        let reducing = reduce[0].clone() + reduce[1].clone() + reduce[2].clone();
        let c: Vec<AB::Expr> = (0..HASH_LIMBS)
            .map(|m| {
                let hashed = reducing.clone() * hash[m].clone();
                if m >= LIMBS {
                    return hashed;
                }
                hashed
                    + add0.clone() * (y2[m].clone() - y1[m].clone())
                    + add1.clone() * (x3[m].clone() + x1[m].clone() + x2[m].clone())
                    + add2.clone() * (y3[m].clone() + y1[m].clone())
                    + last.clone() * (x1[m].clone() - public[AK + m].clone())
                    - reduce[0].clone() * reduced[m].clone()
                    - reduce[1].clone() * public[NK + m].clone()
                    - reduce[2].clone() * public[RIVK + m].clone()
            })
            .collect();
        let k: Vec<AB::Expr> = (0..K_LIMBS)
            .map(|i| trits(local, K + LIMB_TRITS * i, LIMB_TRITS))
            .collect();
        let mod_base = add.clone() + last.clone() + reduce[1].clone();
        let mod_scalar = reduce[0].clone() + reduce[2].clone();
        let modulus: Vec<AB::Expr> = (0..LIMBS)
            .map(|j| {
                mod_base.clone() * AB::Expr::from_i64(self.base.limbs[j])
                    + mod_scalar.clone() * AB::Expr::from_i64(self.scalar.limbs[j])
            })
            .collect();
        let carry: Vec<AB::Expr> = (0..CARRIES)
            .map(|m| trits(local, CARRY + CARRY_TRITS * m, CARRY_TRITS))
            .collect();
        for m in 0..POSITIONS {
            let mut sum = AB::Expr::ZERO;
            for i in m.saturating_sub(LIMBS - 1)..=m.min(LIMBS - 1) {
                sum += l[i].clone() * b[m - i].clone();
            }
            if m < HASH_LIMBS {
                sum -= c[m].clone();
            }
            for i in m.saturating_sub(LIMBS - 1)..=m.min(K_LIMBS - 1) {
                sum -= k[i].clone() * modulus[m - i].clone();
            }
            if m > 0 {
                sum += carry[m - 1].clone();
            }
            if m < CARRIES {
                sum -= carry[m].clone() * AB::Expr::from_u16(1 << 12);
            }
            builder.assert_zero(sum);
        }
    }
}

/// The trace proving `SoK^sk` for `sk`, signing `sighash`, and its public values. Panics if an
/// addition meets its own addend, which needs `s ≡ 2 S_62` (see the module docs).
pub(crate) fn trace<F: Field>(
    air: &SokSkAir,
    sk: &[u8; 32],
    sighash: &[u8; 32],
) -> (Vec<F>, Vec<F>) {
    let mut values = vec![F::ZERO; HEIGHT * WIDTH];
    let outputs = blake2b::fill(sk, &mut values, WIDTH);
    let ask = pallas::Scalar::from_uniform_bytes(&outputs[0]);
    let nk = pallas::Base::from_uniform_bytes(&outputs[1]);
    let rivk = pallas::Scalar::from_uniform_bytes(&outputs[2]);
    let digits = pl::windows(&ask);
    let set = |values: &mut [F], row: usize, column: usize, items: &[i64]| {
        for (i, &item) in items.iter().enumerate() {
            values[row * WIDTH + column + i] = F::from_i64(item);
        }
    };
    let set_trits = |values: &mut [F], row: usize, column: usize, items: &[i64], count: usize| {
        let trits: Vec<i64> = items.iter().flat_map(|&v| pl::trits(v, count)).collect();
        set(values, row, column, &trits);
    };
    let set_check = |values: &mut [F], row: usize, check: Check| {
        set_trits(values, row, K, &check.k, LIMB_TRITS);
        set_trits(values, row, CARRY, &check.carries, CARRY_TRITS);
    };
    let minus =
        |a: &[i64], b: &[i64]| -> Vec<i64> { a.iter().zip(b).map(|(x, y)| x - y).collect() };
    let plus = |a: &[i64], b: &[i64]| -> Vec<i64> { a.iter().zip(b).map(|(x, y)| x + y).collect() };

    let mut register: Vec<i64> = digits.iter().map(|&w| w as i64).collect();
    for row in START..HEIGHT {
        set(&mut values, row, D, &register);
        if air.window(row).is_some() {
            register.remove(0);
            register.push(0);
        }
    }

    let point = |window: usize| pl::xy(&air.tables[window][digits[window]]);
    let select = |values: &mut [F], row: usize, window: usize| {
        values[row * WIDTH + SEL + digits[window]] = F::ONE;
        let (x, y) = point(window);
        set(values, row, X2, &pl::limbs(&x));
        set(values, row, Y2, &pl::limbs(&y));
    };
    select(&mut values, START, 0);
    let mut acc = point(0);
    let mut sum = (pallas::Base::ZERO, pallas::Base::ZERO, pallas::Base::ZERO);
    for row in START + 1..HEIGHT {
        let (x1, y1) = (pl::limbs(&acc.0), pl::limbs(&acc.1));
        match air.roles[row] {
            Role::Add(window, step) => {
                if step == 0 {
                    sum = pl::add(acc, point(window));
                }
                let (lambda, x3, y3) = (pl::limbs(&sum.0), pl::limbs(&sum.1), pl::limbs(&sum.2));
                let (x2, y2) = point(window);
                let (x2, y2) = (pl::limbs(&x2), pl::limbs(&y2));
                set(&mut values, row, X1, &x1);
                set(&mut values, row, Y1, &y1);
                set(&mut values, row, L, &lambda);
                let (fresh, check) = match step {
                    0 => {
                        select(&mut values, row, window);
                        (
                            lambda,
                            pl::check(&lambda, &minus(&x2, &x1), &minus(&y2, &y1), &air.base),
                        )
                    }
                    1 => {
                        set(&mut values, row, X2, &x2);
                        set(&mut values, row, X3, &x3);
                        let c = plus(&plus(&x3, &x1), &x2);
                        (x3, pl::check(&lambda, &lambda, &c, &air.base))
                    }
                    _ => {
                        set(&mut values, row, X3, &x3);
                        set(&mut values, row, Y3, &y3);
                        acc = (sum.1, sum.2);
                        (
                            y3,
                            pl::check(&lambda, &minus(&x1, &x3), &plus(&y3, &y1), &air.base),
                        )
                    }
                };
                set_trits(&mut values, row, FRESH, &fresh, LIMB_TRITS);
                set_check(&mut values, row, check);
            }
            Role::Pass => {
                set(&mut values, row, X1, &x1);
                set(&mut values, row, Y1, &y1);
            }
            Role::Final => {
                set(&mut values, row, X1, &x1);
                set(&mut values, row, Y1, &y1);
                let ak = pl::unsigned_limbs(&acc.0.to_repr(), LIMBS);
                set_check(
                    &mut values,
                    row,
                    pl::check(&[], &[], &minus(&x1, &ak), &air.base),
                );
            }
            Role::Idle | Role::Start => {}
        }
    }

    let reduced = [
        (ask.to_repr(), &air.scalar),
        (nk.to_repr(), &air.base),
        (rivk.to_repr(), &air.scalar),
    ];
    for (block, (value, modulus)) in reduced.iter().enumerate() {
        let mut c = pl::unsigned_limbs(&outputs[block], HASH_LIMBS);
        for (limb, r) in c.iter_mut().zip(pl::unsigned_limbs(value, LIMBS)) {
            *limb -= r;
        }
        set_check(
            &mut values,
            reduction_row(block),
            pl::check(&[], &[], &c, modulus),
        );
    }

    let public = [acc.0.to_repr(), nk.to_repr(), rivk.to_repr()]
        .iter()
        .flat_map(|bytes| pl::unsigned_limbs(bytes, LIMBS))
        .chain(
            sighash
                .chunks(2)
                .map(|pair| i64::from(u16::from_le_bytes([pair[0], pair[1]]))),
        )
        .map(F::from_i64)
        .collect();
    (values, public)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sok::lowmem;
    use p3_matrix::dense::RowMajorMatrix;

    type Val = lowmem::Val;

    /// An `sk` that Orchard accepts, and its full viewing key's `ak`, `nk` and `rivk` limbs.
    fn key(seed: u8) -> ([u8; 32], Vec<Val>) {
        let sk = (seed..)
            .map(|s| [s; 32])
            .find(|sk| bool::from(orchard::keys::SpendingKey::from_bytes(*sk).is_some()))
            .expect("most keys are valid");
        let spending = orchard::keys::SpendingKey::from_bytes(sk).expect("checked above");
        let fvk = orchard::keys::FullViewingKey::from(&spending).to_bytes();
        let limbs = fvk
            .chunks(32)
            .flat_map(|bytes| pl::unsigned_limbs(bytes, LIMBS))
            .map(Val::from_i64)
            .collect();
        (sk, limbs)
    }

    #[test]
    fn trace_matches_orchard_and_satisfies_air() {
        let air = SokSkAir::new();
        for seed in [1, 77] {
            let (sk, fvk) = key(seed);
            let (values, public) = trace::<Val>(&air, &sk, &[5; 32]);
            assert_eq!(public[..SIGHASH], fvk[..]);
            p3_air::check_constraints(&air, &RowMajorMatrix::new(values, WIDTH), &public);
        }
    }

    fn tampered(change: impl FnOnce(&mut Vec<Val>, &mut Vec<Val>)) {
        let air = SokSkAir::new();
        let (sk, _) = key(1);
        let (mut values, mut public) = trace::<Val>(&air, &sk, &[5; 32]);
        change(&mut values, &mut public);
        p3_air::check_constraints(&air, &RowMajorMatrix::new(values, WIDTH), &public);
    }

    #[test]
    #[should_panic]
    fn rejects_wrong_ak() {
        tampered(|_, public| public[AK + 3] += Val::ONE);
    }

    #[test]
    #[should_panic]
    fn rejects_wrong_nk() {
        tampered(|_, public| public[NK] += Val::ONE);
    }

    #[test]
    #[should_panic]
    fn rejects_wrong_rivk() {
        tampered(|_, public| public[RIVK + 21] += Val::ONE);
    }

    #[test]
    #[should_panic]
    fn rejects_changed_window_digit() {
        tampered(|values, _| {
            for row in START..HEIGHT {
                values[row * WIDTH + D + 63] += Val::ONE;
            }
        });
    }

    #[test]
    #[should_panic]
    fn rejects_slope_out_of_range() {
        tampered(|values, _| {
            let row = START + 1;
            values[row * WIDTH + FRESH] = Val::TWO;
        });
    }

    #[test]
    fn proves_and_verifies_with_lowmem() {
        let air = SokSkAir::new();
        let (sk, _) = key(1);
        let (values, mut public) = trace::<Val>(&air, &sk, &[5; 32]);
        let mut clock = || 0;
        let proof = lowmem::prove::<lowmem::Blake3Hash, _>(
            &air,
            values,
            &public,
            [9; 32],
            &mut lowmem::Timer::new(&mut clock),
        )
        .expect("valid");
        assert!(lowmem::verify(&air, &proof, &public, 8));
        public[SIGHASH] += Val::ONE;
        assert!(!lowmem::verify(&air, &proof, &public, 8));
    }
}
