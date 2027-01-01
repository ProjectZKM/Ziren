#![recursion_limit = "256"]

pub mod edwards;
pub mod params;
// pub mod polynomial;
pub mod scalar_mul;
pub mod uint256;
pub mod utils;
pub mod weierstrass;

pub mod curve25519_dalek {
    pub use curve25519_dalek::edwards::CompressedEdwardsY;
}

pub use k256;
pub use p256;

pub use num::{BigUint, Integer, One, Zero};
use params::{FieldParameters, NumWords};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    fmt::{Debug, Display, Formatter, Result},
    ops::{Add, Neg},
};
use thiserror::Error;
use typenum::Unsigned;
use zkm_primitives::consts::WORD_SIZE;

pub const NUM_WORDS_FIELD_ELEMENT: usize = 8;
pub const NUM_BYTES_FIELD_ELEMENT: usize = NUM_WORDS_FIELD_ELEMENT * WORD_SIZE;
pub const COMPRESSED_POINT_BYTES: usize = 32;

/// Number of words needed to represent a point on an elliptic curve. This is twice the number of
/// words needed to represent a field element as a point consists of the x and y coordinates.
pub const NUM_WORDS_EC_POINT: usize = 2 * NUM_WORDS_FIELD_ELEMENT;

/// Errors that the [``Curves``] can throw.
#[derive(Error, Debug, Serialize, Deserialize)]
pub enum CurveError {
    /// The execution failed while attempting to decompress a point on an elliptic curve from
    /// its compact byte representation, indicating the provided data does not represent a valid point.
    #[error("decompress point err, big-endian bytes: {:?}, sign: {1}", 0)]
    InvalidAffinePoint(Vec<u8>, u32),

    /// The execution failed while converting a slice to an array.
    #[error("failed to convert slice {0} to array")]
    IntoArrayError(String),

    /// The execution failed while attempting to parse a G1 point from its byte representation.
    #[error("g1 {:?} is invalid", 0)]
    InvalidG1(Vec<u8>),

    /// The execution failed while attempting to parse a big integer from a string representation.
    #[error("parse bit int {0} err: {1}")]
    ParseBigIntError(String, String),

    /// The execution failed because the point is the identity point (point at infinity),
    /// which is invalid for the current operation.
    #[error("this point is the identity point")]
    IdentityPoint(String),

    /// The execution failed while creating a field element from its byte representation,
    /// indicating the provided data does not represent a valid field element.
    #[error("create filed element from bytes {:?} error", 0)]
    FieldElementFromBytesError(Vec<u8>),

    /// The execution failed because the field element has no square root in the current field,
    /// which is required for the current operation.
    #[error("element {:?} has no square root", 0)]
    NoSquareRootExists(Vec<u8>),

    /// The execution failed because the two points to add have the same x-coordinate: they are
    /// equal or opposite, and the addition formula divides by the difference.
    #[error("the points to add have the same x-coordinate")]
    EqualXCoordinates,

    /// The execution failed because the point to double has y-coordinate zero: its double is the
    /// point at infinity, and the doubling formula divides by the coordinate.
    #[error("the point to double has y-coordinate zero")]
    ZeroYCoordinate,

    /// The execution failed because a denominator of the Edwards addition is zero, which no two
    /// points of the curve give.
    #[error("the Edwards addition divides by zero")]
    ZeroDenominator,

    /// The execution failed because the specified elliptic curve is not supported
    /// by the current implementation.
    #[error("unsupported curve: {0}")]
    UnsupportedCurve(String),
}

#[derive(Debug, PartialEq, Eq)]
pub enum CurveType {
    Secp256k1,
    Secp256r1,
    Bn254,
    Ed25519,
    Bls12381,
}

impl Display for CurveType {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        match self {
            CurveType::Secp256k1 => write!(f, "Secp256k1"),
            CurveType::Secp256r1 => write!(f, "Secp256r1"),
            CurveType::Bn254 => write!(f, "Bn254"),
            CurveType::Ed25519 => write!(f, "Ed25519"),
            CurveType::Bls12381 => write!(f, "Bls12381"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AffinePoint<E> {
    pub x: BigUint,
    pub y: BigUint,
    _marker: std::marker::PhantomData<E>,
}

impl<E: EllipticCurveParameters> AffinePoint<E> {
    pub const fn new(x: BigUint, y: BigUint) -> Self {
        Self { x, y, _marker: std::marker::PhantomData }
    }

    pub fn from_words_le(words: &[u32]) -> Self {
        let x_bytes =
            words[0..words.len() / 2].iter().flat_map(|n| n.to_le_bytes()).collect::<Vec<_>>();
        let y_bytes =
            &words[words.len() / 2..].iter().flat_map(|n| n.to_le_bytes()).collect::<Vec<_>>();
        let x = BigUint::from_bytes_le(x_bytes.as_slice());
        let y = BigUint::from_bytes_le(y_bytes.as_slice());
        Self { x, y, _marker: std::marker::PhantomData }
    }

    pub fn to_words_le(&self) -> Vec<u32> {
        let num_words = <E::BaseField as NumWords>::WordsCurvePoint::USIZE;
        let num_bytes = num_words * 4;
        let half_words = num_words / 2;

        let mut x_bytes = self.x.to_bytes_le();
        x_bytes.resize(num_bytes / 2, 0u8);
        let mut y_bytes = self.y.to_bytes_le();
        y_bytes.resize(num_bytes / 2, 0u8);

        let mut words = vec![0u32; num_words];

        for i in 0..half_words {
            let x = u32::from_le_bytes([
                x_bytes[4 * i],
                x_bytes[4 * i + 1],
                x_bytes[4 * i + 2],
                x_bytes[4 * i + 3],
            ]);
            let y = u32::from_le_bytes([
                y_bytes[4 * i],
                y_bytes[4 * i + 1],
                y_bytes[4 * i + 2],
                y_bytes[4 * i + 3],
            ]);

            words[i] = x;
            words[half_words + i] = y;
        }

        words
    }
}

pub trait EllipticCurveParameters:
    Debug + Send + Sync + Copy + Serialize + DeserializeOwned + 'static
{
    type BaseField: FieldParameters + NumWords;

    const CURVE_TYPE: CurveType;
}

/// An interface for elliptic curve groups.
pub trait EllipticCurve: EllipticCurveParameters {
    const NB_LIMBS: usize = Self::BaseField::NB_LIMBS;

    const NB_WITNESS_LIMBS: usize = Self::BaseField::NB_WITNESS_LIMBS;
    /// Adds two different points on the curve.
    ///
    /// Warning: This method assumes that the two points are different.
    fn ec_add(p: &AffinePoint<Self>, q: &AffinePoint<Self>) -> AffinePoint<Self>;

    /// Doubles a point on the curve.
    fn ec_double(p: &AffinePoint<Self>) -> AffinePoint<Self>;

    /// Returns the generator of the curve group for a curve/subgroup of prime order.
    fn ec_generator() -> AffinePoint<Self>;

    /// Returns the neutral element of the curve group, if this element is affine (such as in the
    /// case of the Edwards curve group). Otherwise, returns `None`.
    fn ec_neutral() -> Option<AffinePoint<Self>>;

    /// Returns the negative of a point on the curve.
    fn ec_neg(p: &AffinePoint<Self>) -> AffinePoint<Self>;

    /// Returns the number of bits needed to represent a scalar in the group.
    fn nb_scalar_bits() -> usize {
        Self::BaseField::NB_LIMBS * Self::BaseField::NB_BITS_PER_LIMB
    }
}

impl<E: EllipticCurve> Add<&AffinePoint<E>> for &AffinePoint<E> {
    type Output = AffinePoint<E>;

    fn add(self, other: &AffinePoint<E>) -> AffinePoint<E> {
        E::ec_add(self, other)
    }
}

impl<E: EllipticCurve> Add<AffinePoint<E>> for AffinePoint<E> {
    type Output = AffinePoint<E>;

    fn add(self, other: AffinePoint<E>) -> AffinePoint<E> {
        &self + &other
    }
}

impl<E: EllipticCurve> Add<&AffinePoint<E>> for AffinePoint<E> {
    type Output = AffinePoint<E>;

    fn add(self, other: &AffinePoint<E>) -> AffinePoint<E> {
        &self + other
    }
}

impl<E: EllipticCurve> Neg for &AffinePoint<E> {
    type Output = AffinePoint<E>;

    fn neg(self) -> AffinePoint<E> {
        E::ec_neg(self)
    }
}

impl<E: EllipticCurve> Neg for AffinePoint<E> {
    type Output = AffinePoint<E>;

    fn neg(self) -> AffinePoint<E> {
        -&self
    }
}
