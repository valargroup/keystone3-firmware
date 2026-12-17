//! Pallas arithmetic for the `SoK^sk` AIR: values mod the Pallas primes as limbs of the 31-bit
//! KoalaBear field, the fixed-base window tables, and the witness of one limb-wise check.
//!
//! A value is 22 limbs, `Σ d_i 4096^i`. The AIR range-checks a limb as 8 balanced trits, so a limb
//! is any integer in `[-3280, 3280]`: enough for every residue mod 4096, and small enough that
//! products of limbs stay far below KoalaBear's modulus. Honest limbs are balanced digits in
//! `[-2048, 2047]`. See [`super::statement`] for the check these feed and its bounds.

use alloc::{vec, vec::Vec};

use pasta_curves::arithmetic::{CurveAffine, CurveExt};
use pasta_curves::group::ff::{Field, PrimeField};
use pasta_curves::group::{Curve, Group};
use pasta_curves::pallas;

pub(crate) const LIMB: i64 = 1 << 12;
/// Limbs of a value mod a Pallas prime: 264 bits.
pub(crate) const LIMBS: usize = 22;
pub(crate) const LIMB_TRITS: usize = 8;
/// Limbs of the quotient `k` in `a·b - c = k·m`, which can reach about 2^275 for a cheating
/// prover's limbs and must still fit.
pub(crate) const K_LIMBS: usize = 23;
/// Limb positions of `a·b - c - k·m`, and the carries between them.
pub(crate) const POSITIONS: usize = K_LIMBS + LIMBS - 1;
pub(crate) const CARRIES: usize = POSITIONS - 1;
pub(crate) const CARRY_TRITS: usize = 12;
/// Limbs of a 512-bit hash output.
pub(crate) const HASH_LIMBS: usize = 43;
/// Fixed-base windows of 4 bits over a 256-bit scalar.
pub(crate) const WINDOWS: usize = 64;
pub(crate) const TABLE: usize = 16;

/// An integer mod 2^320 in two's complement, enough to hold every quotient the AIR needs exactly.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Wide([u64; 5]);

impl Wide {
    const ZERO: Self = Self([0; 5]);

    fn from_i64(value: i64) -> Self {
        // Sign extension: the cast reinterprets the two's complement bits.
        let fill = if value < 0 { u64::MAX } else { 0 };
        Self([value as u64, fill, fill, fill, fill])
    }

    /// `Σ digits[i] 4096^i`, mod 2^320.
    fn from_digits(digits: &[i64]) -> Self {
        digits.iter().rev().fold(Self::ZERO, |sum, &digit| {
            sum.mul(&Self::from_i64(LIMB)).add(&Self::from_i64(digit))
        })
    }

    /// The little-endian unsigned integer `bytes`, at most 40 of them.
    fn from_le_bytes(bytes: &[u8]) -> Self {
        let mut limbs = [0u64; 5];
        for (i, &byte) in bytes.iter().enumerate() {
            limbs[i / 8] |= u64::from(byte) << (8 * (i % 8));
        }
        Self(limbs)
    }

    fn add(&self, other: &Self) -> Self {
        let mut out = [0u64; 5];
        let mut carry = false;
        for (out, (a, b)) in out.iter_mut().zip(self.0.iter().zip(&other.0)) {
            let (sum, c1) = a.overflowing_add(*b);
            let (sum, c2) = sum.overflowing_add(u64::from(carry));
            *out = sum;
            carry = c1 || c2;
        }
        Self(out)
    }

    fn neg(&self) -> Self {
        Self(self.0.map(|limb| !limb)).add(&Self::from_i64(1))
    }

    fn sub(&self, other: &Self) -> Self {
        self.add(&other.neg())
    }

    fn mul(&self, other: &Self) -> Self {
        let mut out = [0u64; 5];
        for i in 0..5 {
            let mut carry = 0u128;
            for j in 0..5 - i {
                let sum =
                    u128::from(out[i + j]) + u128::from(self.0[i]) * u128::from(other.0[j]) + carry;
                // Keeps the low 64 bits; the high ones carry on.
                out[i + j] = sum as u64;
                carry = sum >> 64;
            }
        }
        Self(out)
    }

    /// The inverse mod 2^320 of an odd number, by Newton's iteration, which doubles the correct
    /// low bits each step from the 3 that `x = self` starts with.
    fn inverse(&self) -> Self {
        debug_assert_eq!(self.0[0] & 1, 1);
        let two = Self::from_i64(2);
        (0..7).fold(*self, |x, _| x.mul(&two.sub(&self.mul(&x))))
    }

    /// Arithmetic shift right by 12 bits.
    fn shr12(&self) -> Self {
        Self(core::array::from_fn(|i| {
            let high = if i < 4 {
                self.0[i + 1]
            } else {
                // Sign extension: the cast reinterprets the bits for an arithmetic shift.
                ((self.0[4] as i64) >> 63) as u64
            };
            (self.0[i] >> 12) | (high << 52)
        }))
    }

    /// This signed value as `count` balanced base-4096 digits, all in `[-2048, 2047]` but the
    /// last, which takes the rest and must fit an `i64`.
    fn to_digits(self, count: usize) -> Vec<i64> {
        let mut value = self;
        let mut digits = Vec::with_capacity(count);
        for _ in 0..count - 1 {
            // The low 12 bits, which fit an i64.
            let low = (value.0[0] & 0xfff) as i64;
            let digit = if low >= LIMB / 2 { low - LIMB } else { low };
            digits.push(digit);
            value = value.sub(&Self::from_i64(digit)).shr12();
        }
        // The top digit: the remaining value, which the caller sized to fit.
        let top = value.0[0] as i64;
        assert_eq!(
            value,
            Self::from_i64(top),
            "quotient too large for its limbs"
        );
        digits.push(top);
        digits
    }
}

/// A Pallas prime as balanced limbs, with its inverse mod 2^320 for exact division.
pub(crate) struct Modulus {
    pub(crate) limbs: [i64; LIMBS],
    inverse: Wide,
}

impl Modulus {
    fn of<F: PrimeField<Repr = [u8; 32]>>() -> Self {
        let modulus = Wide::from_le_bytes(&(-F::ONE).to_repr()).add(&Wide::from_i64(1));
        Self {
            limbs: digits_array(modulus.to_digits(LIMBS)),
            inverse: modulus.inverse(),
        }
    }

    /// `q_P`, the order of Pallas's base field, which holds coordinates and `nk`.
    pub(crate) fn base() -> Self {
        Self::of::<pallas::Base>()
    }

    /// `r_P`, the order of Pallas's scalar field, which holds `ask` and `rivk_ext`.
    pub(crate) fn scalar() -> Self {
        Self::of::<pallas::Scalar>()
    }
}

fn digits_array(digits: Vec<i64>) -> [i64; LIMBS] {
    digits.try_into().expect("LIMBS digits")
}

/// A field element's canonical value as balanced limbs.
pub(crate) fn limbs<F: PrimeField<Repr = [u8; 32]>>(x: &F) -> [i64; LIMBS] {
    digits_array(Wide::from_le_bytes(&x.to_repr()).to_digits(LIMBS))
}

/// The unsigned little-endian integer `bytes` as `count` limbs in `[0, 4095]`.
pub(crate) fn unsigned_limbs(bytes: &[u8], count: usize) -> Vec<i64> {
    (0..count)
        .map(|l| {
            (0..12)
                .filter(|k| {
                    let bit = 12 * l + k;
                    bit < 8 * bytes.len() && (bytes[bit / 8] >> (bit % 8)) & 1 == 1
                })
                .map(|k| 1i64 << k)
                .sum()
        })
        .collect()
}

/// `value` as `count` balanced trits, least significant first.
pub(crate) fn trits(mut value: i64, count: usize) -> impl Iterator<Item = i64> {
    (0..count).map(move |_| {
        let trit = match value.rem_euclid(3) {
            2 => -1,
            r => r,
        };
        value = (value - trit) / 3;
        trit
    })
}

/// The witness of `a·b - c = k·m` limb by limb: `k`, and the carry out of each limb position.
pub(crate) struct Check {
    pub(crate) k: [i64; K_LIMBS],
    pub(crate) carries: [i64; CARRIES],
}

/// The quotient and carries that prove `a·b - c ≡ 0 (mod m)` over limbs. Panics if `a·b - c` is
/// not a multiple of `m`, which means the caller built a wrong witness.
pub(crate) fn check(a: &[i64], b: &[i64], c: &[i64], m: &Modulus) -> Check {
    let mut sums = [0i64; POSITIONS];
    for (i, &x) in a.iter().enumerate() {
        for (j, &y) in b.iter().enumerate() {
            sums[i + j] += x * y;
        }
    }
    for (sum, &value) in sums.iter_mut().zip(c) {
        *sum -= value;
    }
    let k = Wide::from_digits(&sums).mul(&m.inverse).to_digits(K_LIMBS);
    for (i, &x) in k.iter().enumerate() {
        for (j, &y) in m.limbs.iter().enumerate() {
            sums[i + j] -= x * y;
        }
    }
    let mut carries = [0i64; CARRIES];
    let mut carry = 0;
    for (position, &sum) in sums.iter().enumerate() {
        let total = sum + carry;
        assert_eq!(total.rem_euclid(LIMB), 0, "a·b - c is not k·m");
        carry = total / LIMB;
        if position < CARRIES {
            carries[position] = carry;
        }
    }
    assert_eq!(carry, 0, "a·b - c is not k·m");
    Check {
        k: k.try_into().expect("K_LIMBS digits"),
        carries,
    }
}

/// `G^Orchard`, the spend authorization base: `GroupHash^P("z.cash:Orchard", "G")`.
pub(crate) fn spend_auth_base() -> pallas::Point {
    pallas::Point::hash_to_curve("z.cash:Orchard")(b"G")
}

/// The window tables for `[s] G^Orchard` with `s = Σ w_i 16^i`: window `i < 63` holds
/// `[(w + 2) 16^i] G` and window 63 holds `[w 16^63 - 2 Σ_{j<63} 16^j] G`, so the selected points
/// sum to `[s] G`. The offsets keep every partial sum but the last away from its next addend; see
/// [`super::statement`].
pub(crate) fn tables() -> Vec<[pallas::Affine; TABLE]> {
    let mut base = spend_auth_base();
    let mut offset = pallas::Point::identity();
    let mut points = Vec::with_capacity(WINDOWS * TABLE);
    for window in 0..WINDOWS {
        let mut point = if window + 1 < WINDOWS {
            base.double()
        } else {
            -offset
        };
        offset += base.double();
        for _ in 0..TABLE {
            points.push(point);
            point += base;
        }
        for _ in 0..4 {
            base = base.double();
        }
    }
    let mut affine = vec![pallas::Affine::default(); points.len()];
    pallas::Point::batch_normalize(&points, &mut affine);
    affine
        .chunks(TABLE)
        .map(|chunk| chunk.try_into().expect("TABLE points"))
        .collect()
}

/// The 64 base-16 digits of a scalar's canonical value, least significant first.
pub(crate) fn windows(s: &pallas::Scalar) -> [usize; WINDOWS] {
    let bytes = s.to_repr();
    core::array::from_fn(|i| usize::from((bytes[i / 2] >> (4 * (i % 2))) & 0xf))
}

/// An affine point's coordinates.
pub(crate) fn xy(point: &pallas::Affine) -> (pallas::Base, pallas::Base) {
    let coordinates = point
        .coordinates()
        .expect("window points are never the identity");
    (*coordinates.x(), *coordinates.y())
}

/// The slope and sum of the incomplete affine addition `p + q`, which needs `x_p ≠ x_q`.
pub(crate) fn add(
    p: (pallas::Base, pallas::Base),
    q: (pallas::Base, pallas::Base),
) -> (pallas::Base, pallas::Base, pallas::Base) {
    let ((x1, y1), (x2, y2)) = (p, q);
    let lambda = (y2 - y1)
        * (x2 - x1)
            .invert()
            .expect("the window offsets keep the two x-coordinates apart");
    let x3 = lambda.square() - x1 - x2;
    let y3 = lambda * (x1 - x3) - y1;
    (lambda, x3, y3)
}

/// `[s] G^Orchard` as affine coordinates, for tests.
#[cfg(test)]
pub(crate) fn mul_base(s: &pallas::Scalar) -> (pallas::Base, pallas::Base) {
    xy(&(spend_auth_base() * s).to_affine())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pasta_curves::group::ff::FromUniformBytes;

    #[test]
    fn wide_digits_round_trip_and_divide() {
        let value = Wide::from_digits(&[-5, 2047, -2048, 7]);
        assert_eq!(value.to_digits(4), vec![-5, 2047, -2048, 7]);
        let m = Modulus::base();
        let three_m: Vec<i64> = m.limbs.iter().map(|&d| 3 * d).collect();
        let quotient = Wide::from_digits(&three_m)
            .mul(&m.inverse)
            .to_digits(K_LIMBS);
        assert_eq!(quotient[0], 3);
        assert!(quotient[1..].iter().all(|&d| d == 0));
    }

    #[test]
    fn check_proves_a_field_product() {
        let x = pallas::Base::from_uniform_bytes(&[7; 64]);
        let y = pallas::Base::from_uniform_bytes(&[9; 64]);
        let z = x * y;
        check(&limbs(&x), &limbs(&y), &limbs(&z), &Modulus::base());
    }

    #[test]
    #[should_panic]
    fn check_rejects_a_wrong_product() {
        let x = pallas::Base::from_uniform_bytes(&[7; 64]);
        let z = x * x + pallas::Base::ONE;
        check(&limbs(&x), &limbs(&x), &limbs(&z), &Modulus::base());
    }

    #[test]
    fn tables_sum_to_the_scalar_multiple() {
        let s = pallas::Scalar::from_uniform_bytes(&[3; 64]);
        let tables = tables();
        let sum = windows(&s)
            .iter()
            .enumerate()
            .fold(pallas::Point::identity(), |sum, (i, &w)| {
                sum + pallas::Point::from(tables[i][w])
            });
        assert_eq!(xy(&sum.to_affine()), mul_base(&s));
    }

    #[test]
    fn trits_recompose() {
        for value in [-265_720, -3280, -1, 0, 1, 2047, 3280, 265_720] {
            let sum: i64 = trits(value, CARRY_TRITS)
                .enumerate()
                .map(|(t, trit)| trit * 3i64.pow(t as u32))
                .sum();
            assert_eq!(sum, value);
        }
    }
}
