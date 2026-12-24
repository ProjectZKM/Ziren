//! The zerocheck slot that ties the layers' claims to the committed columns.

use p3_challenger::FieldChallenger;
use p3_field::{ExtensionField, Field, TwoAdicField};
use p3_maybe_rayon::prelude::*;

use super::*;
use crate::shard_level::univariate_skip::{
    coeffs_from_domain_values, eq_low_bits, eq_sharp, SKIP_BITS, SKIP_POLY_LEN, SKIP_SIZE,
};

/// The slot `Σ_x eq(r_K, x)·Σ_j γ_B^j col_j(x)` over the bound columns, which the
/// zerocheck adds after the chips: every message is `chips·λ + slot`.
pub struct ZerocheckBinding<EF> {
    /// `r_K` (LSB first, [`NUM_VARS`] long).
    pub point: Vec<EF>,
    /// `γ_B`.
    pub gamma: EF,
    /// `Σ_j γ_B^j v_j`.
    pub claim: EF,
}

impl<EF: Field> ZerocheckBinding<EF> {
    /// Draw `γ_B` and form the claim.
    pub fn new<F: Field, Ch: FieldChallenger<F>>(
        claims: &KeccakClaims<EF>,
        challenger: &mut Ch,
    ) -> Self
    where
        EF: ExtensionField<F>,
    {
        let gamma: EF = challenger.sample_algebra_element();
        let claim = powers(gamma, BOUND_COLUMNS)
            .iter()
            .zip(&claims.values)
            .fold(EF::ZERO, |a, (&g, &v)| a + g * v);
        Self { point: claims.point.clone(), gamma, claim }
    }

    /// The row-block eq point (MSB first, `n_hi` long) the zerocheck anchor uses.
    #[must_use]
    pub fn anchor_hi(&self, n_hi: usize) -> Vec<EF> {
        let mut lsb: Vec<EF> = self.point[SKIP_BITS..].to_vec();
        lsb.resize(n_hi, EF::ZERO);
        lsb.reverse();
        lsb
    }

    /// `eq(r_K[SKIP_BITS..], x)` for the row blocks `x` of a chip of `height` rows.
    #[must_use]
    pub fn block_eq(&self, height: usize) -> Vec<EF> {
        eq_prefix(&self.point[SKIP_BITS..], height.div_ceil(SKIP_SIZE))
    }

    /// The slot's univariate-skip message (coefficients) from the sums
    /// `s_b = Σ_x block_eq(x)·rows[16x + b]` over the combined rows.
    #[must_use]
    pub fn skip_message<F: TwoAdicField>(&self, sums: &[EF; SKIP_SIZE]) -> Vec<EF>
    where
        EF: ExtensionField<F>,
    {
        let eq = coeffs_from_domain_values::<F, EF>(&eq_low_bits(&self.point[..SKIP_BITS]));
        let rows = coeffs_from_domain_values::<F, EF>(sums);
        let mut out = vec![EF::ZERO; SKIP_POLY_LEN];
        for (i, &x) in eq.iter().enumerate() {
            for (j, &y) in rows.iter().enumerate() {
                out[i + j] += x * y;
            }
        }
        out
    }

    /// The verifier's value of the slot at the zerocheck point from the openings.
    pub fn final_value<F: TwoAdicField>(&self, z_star: &[EF], opened_main: &[EF]) -> EF
    where
        EF: ExtensionField<F>,
    {
        let n = z_star.len();
        let r0 = z_star[n - 1];
        let z_hi = &z_star[..n - SKIP_BITS];
        let e = eq_sharp::<F, EF>(&self.point[..SKIP_BITS], r0)
            * eq_eval(&self.anchor_hi(z_hi.len()), z_hi);
        let g = powers(self.gamma, BOUND_COLUMNS);
        e * opened_main[..BOUND_COLUMNS].iter().zip(&g).fold(EF::ZERO, |a, (&o, &g)| a + o * g)
    }
}

/// `B(row) = Σ_j γ^j cell[row][j]` over the bound columns.
pub fn combined_rows<F: Field, EF: ExtensionField<F>>(cells: &[F], gamma: EF) -> Vec<EF> {
    let g = powers(gamma, BOUND_COLUMNS);
    cells
        .par_chunks(WIDTH)
        .map(|row| row.iter().zip(&g).fold(EF::ZERO, |a, (&c, &g)| a + g * c))
        .collect()
}

/// The sums [`ZerocheckBinding::skip_message`] takes.
pub fn skip_sums<EF: Field>(block_eq: &[EF], rows: &[EF]) -> [EF; SKIP_SIZE] {
    let mut sums = [EF::ZERO; SKIP_SIZE];
    for (block, &e) in rows.chunks(SKIP_SIZE).zip(block_eq) {
        for (sum, &v) in sums.iter_mut().zip(block) {
            *sum += e * v;
        }
    }
    sums
}

/// The combined rows folded at the skip challenge, one entry per 16-row block, through
/// the rounds that bind the block variables: on the host or a device.
pub trait BindingTable<EF> {
    /// `Σ_i eq(i)·b[2i]` and `Σ_i eq(i)·b[2i + 1]`, with `eq` over the coordinates of
    /// `r_K` that later rounds bind.
    fn sums(&mut self) -> [EF; 2];
    /// Bind the low block variable to `alpha`.
    fn fold(&mut self, alpha: EF);
    /// The one entry left when every variable is bound.
    fn last(&mut self) -> EF;
}

/// The host [`BindingTable`].
pub struct HostBindingTable<EF> {
    b: Vec<EF>,
    /// `r_K` from the variable the next round binds.
    point: Vec<EF>,
}

impl<EF: Field> HostBindingTable<EF> {
    /// Fold the combined `rows` with the Lagrange weights of the skip challenge.
    pub fn new(binding: &ZerocheckBinding<EF>, rows: &[EF], weights: &[EF; SKIP_SIZE]) -> Self {
        let b = rows
            .chunks(SKIP_SIZE)
            .map(|block| block.iter().zip(weights).fold(EF::ZERO, |a, (&v, &w)| a + v * w))
            .collect();
        Self { b, point: binding.point[SKIP_BITS..].to_vec() }
    }
}

impl<EF: Field> BindingTable<EF> for HostBindingTable<EF> {
    fn sums(&mut self) -> [EF; 2] {
        let eq = eq_prefix(&self.point[1..], self.b.len().div_ceil(2));
        self.b.chunks(2).zip(eq).fold([EF::ZERO; 2], |[a0, a1], (pair, e)| {
            [a0 + e * pair[0], a1 + e * pair.get(1).copied().unwrap_or(EF::ZERO)]
        })
    }

    fn fold(&mut self, alpha: EF) {
        self.b = self
            .b
            .chunks(2)
            .map(|pair| pair[0] + alpha * (pair.get(1).copied().unwrap_or(EF::ZERO) - pair[0]))
            .collect();
        self.point.remove(0);
    }

    fn last(&mut self) -> EF {
        self.b.first().copied().unwrap_or(EF::ZERO)
    }
}

/// The slot through the zerocheck's rounds after the univariate skip.
///
/// The block variables of `r_K` come first, on the [`BindingTable`].  The cube has more
/// variables than [`NUM_VARS`]; the chip has no row above, so there only a factor
/// `1 − X` per variable is left.
pub struct BindingRounds<EF, T> {
    table: T,
    /// The coordinates of `r_K` that bind block variables.
    point: Vec<EF>,
    round: usize,
    /// The eq factors of the variables bound so far.
    scale: EF,
    /// The table's last entry, once all of `point` is bound.
    last: Option<EF>,
}

impl<EF: Field, T: BindingTable<EF>> BindingRounds<EF, T> {
    /// The rounds that follow a skip challenge with the Lagrange weights `weights`.
    pub fn new(binding: &ZerocheckBinding<EF>, weights: &[EF; SKIP_SIZE], table: T) -> Self {
        let scale = eq_low_bits(&binding.point[..SKIP_BITS])
            .iter()
            .zip(weights)
            .fold(EF::ZERO, |a, (&e, &w)| a + e * w);
        Self { table, point: binding.point[SKIP_BITS..].to_vec(), round: 0, scale, last: None }
    }

    /// Coefficients of the next round message.
    pub fn message(&mut self) -> [EF; 3] {
        let (r, [a0, a1]) = match self.last {
            Some(value) => (EF::ZERO, [value, EF::ZERO]),
            None => (self.point[self.round], self.table.sums()),
        };
        let (e0, e1) = ((EF::ONE - r) * self.scale, (r.double() - EF::ONE) * self.scale);
        [e0 * a0, e0 * (a1 - a0) + e1 * a0, e1 * (a1 - a0)]
    }

    /// Bind the next variable to `alpha`.
    pub fn fold(&mut self, alpha: EF) {
        if let Some(value) = self.last.as_mut() {
            *value *= EF::ONE - alpha;
            self.scale *= EF::ONE - alpha;
            return;
        }
        let r = self.point[self.round];
        self.scale *= (EF::ONE - r) * (EF::ONE - alpha) + r * alpha;
        self.table.fold(alpha);
        self.round += 1;
        if self.round == self.point.len() {
            self.last = Some(self.table.last());
        }
    }

    /// The slot at the point of the rounds.
    ///
    /// # Panics
    /// Panics before the block variables of `r_K` are bound.
    #[must_use]
    pub fn final_value(&self) -> EF {
        self.scale * self.last.expect("every block variable is bound")
    }
}
