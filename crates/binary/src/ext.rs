//! KoalaBear's quintic extension over bits.
//!
//! An element is five words, `c_0 + c_1 X + c_2 X^2 + c_3 X^3 + c_4 X^4` with
//! `X^5 + X^2 - 1 = 0` (`X^5 = 1 - X^2`).  A product is computed by Karatsuba
//! on `A_0 + A_1 X^3` (`A_0` of degree two, `A_1` of degree one), fourteen
//! products of words from the multiply table, and each coefficient is a
//! signed sum of them reduced once, kept non-negative by an offset in `p`.

use core::array;

use p3_air::AirBuilder;

use crate::machine::bits::request_mul;
use crate::machine_builder::MachineBuilder;
use crate::word::{
    bits_le, eval_add, eval_reduce_sum, exprs, fill_add, fill_reduce_sum, AddCols, ReduceSumCols,
    Word, ZeroTerm, KB_BITS, KB_PRIME, NUM_ADD_COLS,
};
use crate::BinaryBase;

/// Words of an extension element.
pub const EXT_DEGREE: usize = 5;

/// An extension element as words.
pub type ExtWord<T> = [Word<T>; EXT_DEGREE];

/// The bits of an extension element as expressions.
pub type ExtExprs<AB> = [[<AB as AirBuilder>::Expr; KB_BITS]; EXT_DEGREE];

/// The witness of an extension addition: one word addition per coefficient.
pub type ExtAddCols<T> = [AddCols<T>; EXT_DEGREE];

/// Columns of [`ExtAddCols`].
pub const NUM_EXT_ADD_COLS: usize = EXT_DEGREE * NUM_ADD_COLS;

/// The bits of `w` as expressions.
#[must_use]
pub fn ext_exprs<AB: AirBuilder>(w: &ExtWord<AB::Var>) -> ExtExprs<AB> {
    array::from_fn(|k| exprs::<AB, KB_BITS>(&w[k]))
}

/// Constrain `cols[k].out = a_k + b_k mod p` for every coefficient.
pub fn eval_ext_add<AB: AirBuilder>(
    builder: &mut AB,
    a: &ExtExprs<AB>,
    b: &ExtExprs<AB>,
    cols: &ExtAddCols<AB::Var>,
) {
    for k in 0..EXT_DEGREE {
        eval_add(builder, &a[k], &b[k], &cols[k]);
    }
}

/// The witness of [`eval_ext_add`], written as bits.
pub fn fill_ext_add(a: [u32; EXT_DEGREE], b: [u32; EXT_DEGREE], cols: &mut ExtAddCols<u8>) {
    for k in 0..EXT_DEGREE {
        fill_add(a[k], b[k], &mut cols[k]);
    }
}

/// Bits of a coefficient's zero sum: the coefficient's terms, its residue
/// and its quotient's multiple of `p` stay within `2^36` of zero either
/// way, so vanishing modulo `2^37` is vanishing.
pub const COEFFICIENT_BITS: usize = 37;
/// Bits of a coefficient's quotient by `p`, the coefficient being below
/// `14 p`.
pub const QUOTIENT_BITS: usize = 4;
/// Full adders of `c_0`'s zero sum, fixed by its terms.
pub const C0_ADDERS: usize = 261;
/// Full adders of `c_1`'s zero sum, fixed by its terms.
pub const C1_ADDERS: usize = 229;
/// Full adders of `c_2`'s zero sum, fixed by its terms.
pub const C2_ADDERS: usize = 355;
/// Full adders of `c_3`'s zero sum, fixed by its terms.
pub const C3_ADDERS: usize = 298;
/// Full adders of `c_4`'s zero sum, fixed by its terms.
pub const C4_ADDERS: usize = 332;

/// The witness of a coefficient of the product: its terms reduced once.
pub type CoefficientCols<T, const ADDERS: usize> =
    ReduceSumCols<T, COEFFICIENT_BITS, ADDERS, QUOTIENT_BITS>;

/// The witness of an extension multiplication by Karatsuba: the element is
/// `A_0 + A_1 X^3` with `A_0` of degree two and `A_1` of degree one.
/// `A_0 B_0` takes six products, `A_1 B_1` takes three, and
/// `(A_0 + A_1)(B_0 + B_1)` takes five more (reusing `a_2 * b_2`), fourteen
/// products in all, folded modulo `X^5 + X^2 - 1 = 0`.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct ExtMulCols<T> {
    /// Pairwise and outer sums of coefficients mod `p`:
    /// `a01, b01, a02, b02, a12, b12, a34, b34, u0, u1, v0, v1, u01, v01, u02, v02, u12, v12`.
    pub sums: [AddCols<T>; 18],
    /// The fourteen products from the multiply table:
    /// `0..6` for `A_0 B_0`, `6..9` for `A_1 B_1`, `9..14` for `(A_0 + A_1)(B_0 + B_1)`.
    pub products: [Word<T>; 14],
    /// `c_0` reduced.
    pub c0: CoefficientCols<T, C0_ADDERS>,
    /// `c_1` reduced.
    pub c1: CoefficientCols<T, C1_ADDERS>,
    /// `c_2` reduced.
    pub c2: CoefficientCols<T, C2_ADDERS>,
    /// `c_3` reduced.
    pub c3: CoefficientCols<T, C3_ADDERS>,
    /// `c_4` reduced.
    pub c4: CoefficientCols<T, C4_ADDERS>,
}

impl<T> ExtMulCols<T> {
    /// The `k`th coefficient of the product.
    #[must_use]
    pub fn out(&self, k: usize) -> &Word<T> {
        match k {
            0 => &self.c0.out,
            1 => &self.c1.out,
            2 => &self.c2.out,
            3 => &self.c3.out,
            _ => &self.c4.out,
        }
    }
}

/// Columns of [`ExtMulCols`].
pub const NUM_EXT_MUL_COLS: usize = core::mem::size_of::<ExtMulCols<u8>>();

/// Products an extension multiplication asks the multiply table for.
pub const EXT_MUL_REQUESTS: usize = 14;

/// The pairs of words an extension multiplication multiplies.
type Factors<'a, AB> =
    [(&'a [<AB as AirBuilder>::Expr; KB_BITS], &'a [<AB as AirBuilder>::Expr; KB_BITS]);
        EXT_MUL_REQUESTS];

/// The terms of one coefficient as `(product, shift, subtracted)` over the
/// fourteen Karatsuba products, and its offset in multiples of `p`.
type CoefficientTerms = (&'static [(usize, usize, bool)], i128);

/// The terms of each coefficient modulo `X^5 + X^2 - 1 = 0`, a doubled
/// product being the product shifted up once.
const COEFFICIENT_TERMS: [CoefficientTerms; EXT_DEGREE] = [
    (
        &[
            (0, 1, false),
            (10, 0, false),
            (12, 0, false),
            (1, 0, true),
            (4, 0, true),
            (7, 1, true),
            (9, 0, true),
        ],
        5,
    ),
    (&[(3, 0, false), (6, 0, false), (13, 0, false), (0, 0, true), (5, 0, true), (10, 0, true)], 3),
    (
        &[
            (1, 1, false),
            (4, 1, false),
            (7, 0, false),
            (8, 0, false),
            (9, 0, false),
            (0, 1, true),
            (2, 0, true),
            (6, 0, true),
            (10, 0, true),
            (12, 0, true),
        ],
        6,
    ),
    (
        &[
            (5, 1, false),
            (7, 0, false),
            (9, 0, false),
            (10, 0, false),
            (0, 0, true),
            (1, 1, true),
            (2, 0, true),
            (6, 1, true),
            (13, 0, true),
        ],
        7,
    ),
    (
        &[
            (0, 0, false),
            (1, 0, false),
            (2, 0, false),
            (6, 1, false),
            (7, 1, false),
            (11, 0, false),
            (3, 0, true),
            (8, 1, true),
            (9, 0, true),
            (10, 0, true),
        ],
        5,
    ),
];

/// The zero-sum terms of coefficient `k` over `products`, and its offset.
fn coefficient_terms<B: Clone>(
    products: &[[B; KB_BITS]; EXT_MUL_REQUESTS],
    k: usize,
) -> (Vec<ZeroTerm<B>>, i128) {
    let (terms, offset) = COEFFICIENT_TERMS[k];
    (
        terms
            .iter()
            .map(|&(product, shift, negated)| ZeroTerm::word(&products[product], shift, negated))
            .collect(),
        offset * i128::from(KB_PRIME),
    )
}

/// Constrain `cols.out(k)` to be the `k`th coefficient of `a * b`,
/// asking the multiply table for every product on rows where `active`.
pub fn eval_ext_mul<AB: MachineBuilder<F: BinaryBase>>(
    builder: &mut AB,
    a: &ExtExprs<AB>,
    b: &ExtExprs<AB>,
    cols: &ExtMulCols<AB::Var>,
    active: AB::Expr,
) {
    let sum = |builder: &mut AB,
               x: &[AB::Expr; KB_BITS],
               y: &[AB::Expr; KB_BITS],
               cols: &AddCols<AB::Var>| {
        eval_add(builder, x, y, cols);
        exprs::<AB, KB_BITS>(&cols.out)
    };
    let a01 = sum(builder, &a[0], &a[1], &cols.sums[0]);
    let b01 = sum(builder, &b[0], &b[1], &cols.sums[1]);
    let a02 = sum(builder, &a[0], &a[2], &cols.sums[2]);
    let b02 = sum(builder, &b[0], &b[2], &cols.sums[3]);
    let a12 = sum(builder, &a[1], &a[2], &cols.sums[4]);
    let b12 = sum(builder, &b[1], &b[2], &cols.sums[5]);
    let a34 = sum(builder, &a[3], &a[4], &cols.sums[6]);
    let b34 = sum(builder, &b[3], &b[4], &cols.sums[7]);
    let u0 = sum(builder, &a[0], &a[3], &cols.sums[8]);
    let u1 = sum(builder, &a[1], &a[4], &cols.sums[9]);
    let v0 = sum(builder, &b[0], &b[3], &cols.sums[10]);
    let v1 = sum(builder, &b[1], &b[4], &cols.sums[11]);
    let u01 = sum(builder, &u0, &u1, &cols.sums[12]);
    let v01 = sum(builder, &v0, &v1, &cols.sums[13]);
    let u02 = sum(builder, &u0, &a[2], &cols.sums[14]);
    let v02 = sum(builder, &v0, &b[2], &cols.sums[15]);
    let u12 = sum(builder, &u1, &a[2], &cols.sums[16]);
    let v12 = sum(builder, &v1, &b[2], &cols.sums[17]);
    let factors: Factors<'_, AB> = [
        (&a[0], &b[0]),
        (&a[1], &b[1]),
        (&a[2], &b[2]),
        (&a01, &b01),
        (&a02, &b02),
        (&a12, &b12),
        (&a[3], &b[3]),
        (&a[4], &b[4]),
        (&a34, &b34),
        (&u0, &v0),
        (&u1, &v1),
        (&u01, &v01),
        (&u02, &v02),
        (&u12, &v12),
    ];
    let products: [[AB::Expr; KB_BITS]; EXT_MUL_REQUESTS] = array::from_fn(|i| {
        for bit in cols.products[i].iter() {
            builder.assert_bool(*bit);
        }
        let product = exprs::<AB, KB_BITS>(&cols.products[i]);
        request_mul(builder, factors[i].0, factors[i].1, &product, active.clone());
        product
    });
    let (terms, offset) = coefficient_terms(&products, 0);
    eval_reduce_sum(builder, &terms, offset, &cols.c0);
    let (terms, offset) = coefficient_terms(&products, 1);
    eval_reduce_sum(builder, &terms, offset, &cols.c1);
    let (terms, offset) = coefficient_terms(&products, 2);
    eval_reduce_sum(builder, &terms, offset, &cols.c2);
    let (terms, offset) = coefficient_terms(&products, 3);
    eval_reduce_sum(builder, &terms, offset, &cols.c3);
    let (terms, offset) = coefficient_terms(&products, 4);
    eval_reduce_sum(builder, &terms, offset, &cols.c4);
}

/// The witness of [`eval_ext_mul`] for `a * b`, the products it asks the
/// multiply table for, and the product.
pub fn fill_ext_mul(
    a: [u32; EXT_DEGREE],
    b: [u32; EXT_DEGREE],
    cols: &mut ExtMulCols<u8>,
    requests: &mut Vec<(u32, u32)>,
) -> [u32; EXT_DEGREE] {
    let p = u64::from(KB_PRIME);
    let add = |x: u32, y: u32, cols: &mut AddCols<u8>| fill_add(x, y, cols);
    let a01 = add(a[0], a[1], &mut cols.sums[0]);
    let b01 = add(b[0], b[1], &mut cols.sums[1]);
    let a02 = add(a[0], a[2], &mut cols.sums[2]);
    let b02 = add(b[0], b[2], &mut cols.sums[3]);
    let a12 = add(a[1], a[2], &mut cols.sums[4]);
    let b12 = add(b[1], b[2], &mut cols.sums[5]);
    let a34 = add(a[3], a[4], &mut cols.sums[6]);
    let b34 = add(b[3], b[4], &mut cols.sums[7]);
    let u0 = add(a[0], a[3], &mut cols.sums[8]);
    let u1 = add(a[1], a[4], &mut cols.sums[9]);
    let v0 = add(b[0], b[3], &mut cols.sums[10]);
    let v1 = add(b[1], b[4], &mut cols.sums[11]);
    let u01 = add(u0, u1, &mut cols.sums[12]);
    let v01 = add(v0, v1, &mut cols.sums[13]);
    let u02 = add(u0, a[2], &mut cols.sums[14]);
    let v02 = add(v0, b[2], &mut cols.sums[15]);
    let u12 = add(u1, a[2], &mut cols.sums[16]);
    let v12 = add(v1, b[2], &mut cols.sums[17]);
    let factors: [(u32, u32); EXT_MUL_REQUESTS] = [
        (a[0], b[0]),
        (a[1], b[1]),
        (a[2], b[2]),
        (a01, b01),
        (a02, b02),
        (a12, b12),
        (a[3], b[3]),
        (a[4], b[4]),
        (a34, b34),
        (u0, v0),
        (u1, v1),
        (u01, v01),
        (u02, v02),
        (u12, v12),
    ];
    for (i, &(x, y)) in factors.iter().enumerate() {
        let product = (u64::from(x) * u64::from(y) % p) as u32;
        cols.products[i] = bits_le::<KB_BITS>(u64::from(product));
        requests.push((x, y));
    }
    let products = cols.products;
    let (terms, offset) = coefficient_terms(&products, 0);
    let c0 = fill_reduce_sum(&terms, offset, &mut cols.c0);
    let (terms, offset) = coefficient_terms(&products, 1);
    let c1 = fill_reduce_sum(&terms, offset, &mut cols.c1);
    let (terms, offset) = coefficient_terms(&products, 2);
    let c2 = fill_reduce_sum(&terms, offset, &mut cols.c2);
    let (terms, offset) = coefficient_terms(&products, 3);
    let c3 = fill_reduce_sum(&terms, offset, &mut cols.c3);
    let (terms, offset) = coefficient_terms(&products, 4);
    let c4 = fill_reduce_sum(&terms, offset, &mut cols.c4);
    [c0, c1, c2, c3, c4]
}

/// `a * b` in the extension (`X^5 + X^2 - 1 = 0`), as integers, by the schoolbook.
#[must_use]
pub fn ext_mul(a: [u32; EXT_DEGREE], b: [u32; EXT_DEGREE]) -> [u32; EXT_DEGREE] {
    let p = i128::from(crate::word::KB_PRIME);
    let mut c = [0i128; 2 * EXT_DEGREE - 1];
    for (i, &ai) in a.iter().enumerate() {
        for (j, &bj) in b.iter().enumerate() {
            c[i + j] += i128::from(ai) * i128::from(bj);
        }
    }
    let folded = [
        c[0] + c[5] - c[8],
        c[1] + c[6],
        c[2] - c[5] + c[7] + c[8],
        c[3] - c[6] + c[8],
        c[4] - c[7],
    ];
    folded.map(|v| v.rem_euclid(p) as u32)
}

#[cfg(test)]
mod tests {
    use p3_field::extension::QuinticTrinomialExtensionField;
    use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32};
    use p3_koala_bear::KoalaBear;

    use super::*;

    type EF = QuinticTrinomialExtensionField<KoalaBear>;

    fn element(words: [u32; EXT_DEGREE]) -> EF {
        EF::from_basis_coefficients_fn(|k| KoalaBear::from_u32(words[k]))
    }

    fn words(e: EF) -> [u32; EXT_DEGREE] {
        let coefficients: &[KoalaBear] = e.as_basis_coefficients_slice();
        array::from_fn(|k| coefficients[k].as_canonical_u32())
    }

    /// The bit witness of a product agrees with the field's own multiply.
    #[test]
    fn ext_mul_matches_the_field() {
        let mut cols: Box<ExtMulCols<u8>> = Box::new(unsafe { core::mem::zeroed() });
        let samples = [
            ([1, 2, 3, 4, 5], [6, 7, 8, 9, 10]),
            ([0x7eff_ffff; 5], [0x7f00_0000; 5]),
            (
                [0x1234_5678, 0, 0x0fed_cba9, 1, 0x7abc_def0],
                [0x7000_0001, 0x0ff0_0ff0, 7, 0x7eff_fffe, 0x0102_0304],
            ),
        ];
        for (a, b) in samples {
            let expected = words(element(a) * element(b));
            assert_eq!(ext_mul(a, b), expected);
            let mut requests = Vec::new();
            assert_eq!(fill_ext_mul(a, b, &mut cols, &mut requests), expected);
            assert_eq!(requests.len(), EXT_MUL_REQUESTS);
        }
    }
}
