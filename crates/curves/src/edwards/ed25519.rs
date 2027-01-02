use std::str::FromStr;

use curve25519_dalek::edwards::CompressedEdwardsY;
use generic_array::GenericArray;
use num::{BigUint, Num, One};
use serde::{Deserialize, Serialize};
use typenum::{U32, U62};

use crate::{
    edwards::{EdwardsCurve, EdwardsParameters},
    params::{FieldParameters, NumLimbs},
    AffinePoint, CurveError, CurveType, EllipticCurveParameters,
};

pub type Ed25519 = EdwardsCurve<Ed25519Parameters>;

#[derive(Default, Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Ed25519Parameters;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Ed25519BaseField;

impl FieldParameters for Ed25519BaseField {
    const MODULUS: &'static [u8] = &[
        237, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
        255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 127,
    ];

    const WITNESS_OFFSET: usize = 1usize << 14;

    fn modulus() -> BigUint {
        (BigUint::one() << 255) - BigUint::from(19u32)
    }
}

impl NumLimbs for Ed25519BaseField {
    type Limbs = U32;
    type Witness = U62;
}

impl EllipticCurveParameters for Ed25519Parameters {
    type BaseField = Ed25519BaseField;
    const CURVE_TYPE: CurveType = CurveType::Ed25519;
}

impl EdwardsParameters for Ed25519Parameters {
    const D: GenericArray<u8, U32> = GenericArray::from_array([
        163, 120, 89, 19, 202, 77, 235, 117, 171, 216, 65, 65, 77, 10, 112, 0, 152, 232, 121, 119,
        121, 64, 199, 140, 115, 254, 111, 43, 238, 108, 3, 82,
    ]);

    fn prime_group_order() -> BigUint {
        BigUint::from(2u32).pow(252) + BigUint::from(27742317777372353535851937790883648493u128)
    }

    fn generator() -> (BigUint, BigUint) {
        let x = BigUint::from_str_radix(
            "15112221349535400772501151409588531511454012693041857206046113283949847762202",
            10,
        )
        .unwrap();
        let y = BigUint::from_str_radix(
            "46316835694926478169428394003475163141307993866256225615783033603165251855960",
            10,
        )
        .unwrap();
        (x, y)
    }
}

/// Computes the square root of a number in the base field of Ed25519.
///
/// This function always returns the nonnegative square root, in the sense that the least
/// significant bit of the result is always 0.
pub fn ed25519_sqrt(a: &BigUint) -> Result<BigUint, CurveError> {
    let modulus = Ed25519BaseField::modulus();
    let mut beta = a.modpow(
        &BigUint::from_str(
            "7237005577332262213973186563042994240829374041602535252466099000494570602494",
        )
        .unwrap(),
        &modulus,
    );

    let sqrt_m1 = BigUint::from_str(
        "19681161376707505956807079304988542015446066515923890162744021073123829784752",
    )
    .unwrap();

    let beta_squared = &beta * &beta % &modulus;
    let neg_a = &modulus - a;

    if beta_squared == neg_a {
        beta = (&beta * &sqrt_m1) % &modulus;
    }

    let correct_sign_sqrt = &beta_squared == a;
    let flipped_sign_sqrt = beta_squared == neg_a;

    if !correct_sign_sqrt && !flipped_sign_sqrt {
        tracing::error!("a is not a square");
        return Err(CurveError::NoSquareRootExists(a.to_bytes_be()));
    }

    let beta_bytes = beta.to_bytes_le();
    if (beta_bytes[0] & 1) == 1 {
        beta = (&modulus - &beta) % &modulus;
    }

    Ok(beta)
}

pub fn decompress(
    compressed_point: &CompressedEdwardsY,
) -> Result<AffinePoint<Ed25519>, CurveError> {
    let mut point_bytes = *compressed_point.as_bytes();
    let sign = point_bytes[31] >> 7 == 1;
    point_bytes[31] &= 0b0111_1111;
    let modulus = &Ed25519BaseField::modulus();

    let y = &BigUint::from_bytes_le(&point_bytes);
    let yy = &((y * y) % modulus);
    let u = (yy + modulus - BigUint::one()) % modulus;
    let v = &((yy * &Ed25519Parameters::d_biguint()) + &BigUint::one()) % modulus;

    let v_inv = v.modpow(&(modulus - BigUint::from(2u64)), modulus);
    let u_div_v = (u * &v_inv) % modulus;

    let mut x = ed25519_sqrt(&u_div_v)?;

    if sign {
        // The negative of zero is zero, not the modulus.
        x = (modulus - &x) % modulus;
    }

    Ok(AffinePoint::new(x, y.clone()))
}

#[cfg(test)]
mod tests {

    use super::*;
    use num::traits::ToBytes;

    const NUM_TEST_CASES: usize = 100;

    /// The points with x = 0, `(0, 1)` and `(0, -1)`, and those of order 4, with y = 0, for both
    /// signs: the coordinates are below the modulus, and `x` is the negative of itself under the
    /// other sign.
    #[test]
    fn decompress_points_of_small_order() {
        let p = Ed25519BaseField::modulus();
        for (y, order_4) in
            [(BigUint::one(), false), (&p - BigUint::one(), false), (BigUint::ZERO, true)]
        {
            let [even, odd] = [0u8, 1].map(|sign| {
                let mut bytes = [0u8; 32];
                let y = y.to_bytes_le();
                bytes[..y.len()].copy_from_slice(&y);
                bytes[31] |= sign << 7;
                decompress(&CompressedEdwardsY(bytes)).unwrap()
            });
            assert_eq!((&even.y, &odd.y), (&y, &y));
            assert!(even.x < p && odd.x < p);
            assert_eq!((&even.x + &odd.x) % &p, BigUint::ZERO);
            if order_4 {
                assert_eq!((&even.x * &even.x + BigUint::one()) % &p, BigUint::ZERO);
            } else {
                assert_eq!(even.x, BigUint::ZERO);
            }
        }
    }

    #[test]
    fn test_ed25519_decompress() {
        let mut point = {
            let (x, y) = Ed25519Parameters::generator();
            AffinePoint::<EdwardsCurve<Ed25519Parameters>>::new(x, y)
        };
        for _ in 0..NUM_TEST_CASES {
            let compressed_point = {
                let x = point.x.to_le_bytes();
                let y = point.y.to_le_bytes();
                let mut compressed = [0u8; 32];

                compressed[..y.len()].copy_from_slice(&y);

                compressed[31] |= (x[0] & 1) << 7;

                CompressedEdwardsY(compressed)
            };
            assert_eq!(point, decompress(&compressed_point).unwrap());

            point = point.clone() + point.clone();
        }
    }
}
