//! Prover of the Keccak layers: the transcript driver and the host tables.

use p3_challenger::FieldChallenger;
use p3_field::{ExtensionField, Field};
use p3_maybe_rayon::prelude::*;

use super::*;

/// Where the round sums of the layer sumchecks are computed: the host tables below
/// or a device.  The transcript is driven by [`prove_with`] in both cases, so both
/// produce the same proof.
pub trait LayerBackend<EF> {
    /// Start `layer` with output weights `w` and claim point `point` (LSB first).
    fn begin(&mut self, layer: Layer, w: &[EF], point: &[EF]);
    /// `q(t) = Σ_i eq(point[k+1..], i)·Σ_j w_j out_j(u_i(t))`, `t = 0..=degree`, at
    /// round `k` (`u_i(t)` = the inputs of row pair `i` with the bound prefix folded).
    /// `claim = (1 − point_k)·q(0) + point_k·q(1)` lets a backend leave out one sum.
    fn round(&mut self, k: usize, claim: EF) -> Vec<EF>;
    /// Bind the current low variable to `alpha`.
    fn fold(&mut self, alpha: EF);
    /// The input values once every variable is bound, in input order.
    fn values(&mut self) -> Vec<EF>;
}

/// Drive the twelve layer sumchecks over a [`LayerBackend`].
pub fn prove_with<F, EF, Ch, B>(
    backend: &mut B,
    zeta: &[EF],
    out_at_zeta: &[EF],
    challenger: &mut Ch,
) -> (KeccakLayersProof<EF>, KeccakClaims<EF>)
where
    F: Field,
    EF: ExtensionField<F>,
    Ch: FieldChallenger<F>,
    B: LayerBackend<EF>,
{
    assert!(zeta.len() >= NUM_VARS);
    let gamma: EF = challenger.sample_algebra_element();
    let (mut w, first_claim) = first_layer_weights(gamma, out_at_zeta);
    let mut point: Vec<EF> = zeta[..NUM_VARS].to_vec();
    let mut scale = high_scale(zeta);
    let mut claim = first_claim * scale.inverse();
    let mut proof = KeccakLayersProof::default();
    let mut last_values = Vec::new();
    for layer in layers() {
        backend.begin(layer, &w, &point);
        let mut alphas = Vec::with_capacity(NUM_VARS);
        for (k, &r) in point.iter().enumerate() {
            let q = backend.round(k, claim);
            assert_eq!(q.len(), layer.degree() + 1);
            let qc = interpolate_from_integers(&q);
            let (e0, e1) = ((EF::ONE - r) * scale, (r.double() - EF::ONE) * scale);
            let mut p = vec![EF::ZERO; layer.message_len()];
            for (j, &c) in qc.iter().enumerate() {
                p[j] += c * e0;
                p[j + 1] += c * e1;
            }
            for c in &p {
                observe_ext::<F, EF, Ch>(challenger, c);
            }
            proof.messages.extend_from_slice(&p);
            let alpha: EF = challenger.sample_algebra_element();
            alphas.push(alpha);
            scale *= (EF::ONE - r) * (EF::ONE - alpha) + r * alpha;
            claim = horner(&qc, alpha);
            backend.fold(alpha);
        }
        let values = backend.values();
        assert_eq!(values.len(), layer.num_inputs());
        for v in &values {
            observe_ext::<F, EF, Ch>(challenger, v);
        }
        proof.values.extend_from_slice(&values);
        point = alphas;
        scale = EF::ONE;
        let gamma: EF = challenger.sample_algebra_element();
        w = powers(gamma, values.len());
        claim = w.iter().zip(&values).fold(EF::ZERO, |a, (&w, &v)| a + w * v);
        last_values = values;
    }
    (proof, KeccakClaims { point, values: last_values })
}

/// Coefficients of the degree-`d` polynomial with `evals[t] = q(t)`, `t = 0..=d`.
fn interpolate_from_integers<EF: Field>(evals: &[EF]) -> Vec<EF> {
    let n = evals.len();
    let mut coeffs = vec![EF::ZERO; n];
    for (i, &yi) in evals.iter().enumerate() {
        let mut basis = vec![EF::ONE];
        let mut denom = EF::ONE;
        for j in 0..n {
            if j == i {
                continue;
            }
            let xj = EF::from_u64(j as u64);
            let mut next = vec![EF::ZERO; basis.len() + 1];
            for (k, &c) in basis.iter().enumerate() {
                next[k] -= c * xj;
                next[k + 1] += c;
            }
            basis = next;
            denom *= EF::from_u64(i as u64) - xj;
        }
        let scale = yi * denom.inverse();
        for (c, b) in coeffs.iter_mut().zip(basis) {
            *c += scale * b;
        }
    }
    coeffs
}

/// The lanes of every layer's input at one row.
struct RowLanes {
    /// `S_t`, the state before round `t` of the row.
    state: [[u64; 25]; ROUNDS_PER_ROW],
    /// `P_t`, its column parities.
    parity: [[u64; 5]; ROUNDS_PER_ROW],
    /// `T_t`, the state after theta.
    theta: [[u64; 25]; ROUNDS_PER_ROW],
    /// The flags, one bit each.
    flags: u8,
}

impl RowLanes {
    /// Run the row's rounds with the constants `rc` from its committed bits.
    fn new<F: Field>(row: &[F], rc: &[u64; 24]) -> Self {
        let is_set = |c: usize| row[c] == F::ONE;
        let mut state: [u64; 25] = core::array::from_fn(|lane| {
            (0..64).fold(0, |v, z| v | u64::from(is_set(COL_STATE + 64 * lane + z)) << z)
        });
        let flags = (0..NUM_FLAGS).fold(0, |v, i| v | u8::from(is_set(COL_FLAGS + i)) << i);
        let mut lanes = Self {
            state: [[0; 25]; ROUNDS_PER_ROW],
            parity: [[0; 5]; ROUNDS_PER_ROW],
            theta: [[0; 25]; ROUNDS_PER_ROW],
            flags,
        };
        for t in 0..ROUNDS_PER_ROW {
            lanes.state[t] = state;
            lanes.parity[t] = column_parities(&state);
            theta(&mut state);
            lanes.theta[t] = state;
            rho_pi_chi(&mut state);
            state[0] ^= (0..NUM_FLAGS)
                .filter(|i| (flags >> i) & 1 == 1)
                .fold(0, |c, i| c ^ rc[ROUNDS_PER_ROW * i + t]);
        }
        lanes
    }

    /// Append the bits of `layer`'s inputs, in input order.
    fn extend_inputs<F: Field>(&self, layer: Layer, out: &mut Vec<F>) {
        let mut push = |lanes: &[u64]| {
            for lane in lanes {
                out.extend((0..64).map(|z| F::from_bool((lane >> z) & 1 == 1)));
            }
        };
        match layer {
            Layer::Chi(t) => push(&self.theta[t]),
            Layer::Theta(t) => {
                push(&self.state[t]);
                push(&self.parity[t]);
            }
            Layer::Parity(t) => push(&self.state[t]),
        }
        out.extend((0..NUM_FLAGS).map(|i| F::from_bool((self.flags >> i) & 1 == 1)));
    }
}

/// Row pairs one task of the host prover sums over.
const PAIRS_PER_TASK: usize = 64;

/// The host backend: the inputs of the current layer, row after row.  Rows past the
/// chip's are zero and give zero in every layer, so none are stored.
pub struct HostLayers<F, EF> {
    rows: Vec<RowLanes>,
    rc: [u64; 24],
    layer: Layer,
    w: Vec<EF>,
    point: Vec<EF>,
    /// The inputs before the first challenge.
    bits: Vec<F>,
    /// The inputs folded at the challenges so far.
    folded: Vec<EF>,
}

/// `a + b`, entry by entry.
fn add_sums<EF: Field>(mut a: Vec<EF>, b: Vec<EF>) -> Vec<EF> {
    a.iter_mut().zip(b).for_each(|(x, y)| *x += y);
    a
}

impl<F: Field, EF: ExtensionField<F>> HostLayers<F, EF> {
    /// From the chip's row-major main trace.
    pub fn new(cells: &[F]) -> Self {
        Self::with_constants(cells, RC)
    }

    /// The layers of the permutation with the round constants `rc`.
    pub(super) fn with_constants(cells: &[F], rc: [u64; 24]) -> Self {
        assert_eq!(cells.len() % WIDTH, 0);
        assert!(cells.len() / WIDTH < 1 << NUM_VARS, "a Keccak shard of 2^{NUM_VARS} rows or more");
        Self {
            rows: cells.par_chunks(WIDTH).map(|row| RowLanes::new(row, &rc)).collect(),
            rc,
            layer: Layer::Chi(0),
            w: Vec::new(),
            point: Vec::new(),
            bits: Vec::new(),
            folded: Vec::new(),
        }
    }

    /// The round sums over the row pairs of `cells`.
    fn round_sums<K>(&self, k: usize, cells: &[K]) -> Vec<EF>
    where
        K: Field,
        EF: ExtensionField<K>,
    {
        let (layer, n) = (self.layer, self.layer.num_inputs());
        let eq = eq_prefix(&self.point[k + 1..], cells.len().div_ceil(2 * n));
        cells
            .par_chunks(2 * n * PAIRS_PER_TASK)
            .zip(eq.par_chunks(PAIRS_PER_TASK))
            .map(|(cells, eq)| {
                let mut sums = vec![EF::ZERO; layer.degree() + 1];
                for (pair, &e) in cells.chunks(2 * n).zip(eq) {
                    let (lo, hi) = pair.split_at(n);
                    let mut u = lo.to_vec();
                    let step: Vec<K> =
                        (0..n).map(|j| hi.get(j).copied().unwrap_or(K::ZERO) - lo[j]).collect();
                    for (t, sum) in sums.iter_mut().enumerate() {
                        if t > 0 {
                            u.iter_mut().zip(&step).for_each(|(u, &d)| *u += d);
                        }
                        *sum += e * weighted_output(layer, &u, &self.w, &self.rc);
                    }
                }
                sums
            })
            .par_fold_reduce(|| vec![EF::ZERO; layer.degree() + 1], add_sums, add_sums)
    }

    /// Bind the low row variable of `cells` to `alpha`.
    fn fold_rows<K>(&self, cells: &[K], alpha: EF) -> Vec<EF>
    where
        K: Field,
        EF: ExtensionField<K>,
    {
        let n = self.layer.num_inputs();
        cells
            .par_chunks(2 * n)
            .flat_map_iter(|pair| {
                let (lo, hi) = pair.split_at(n);
                (0..n).map(move |j| alpha * (hi.get(j).copied().unwrap_or(K::ZERO) - lo[j]) + lo[j])
            })
            .collect()
    }
}

impl<F: Field, EF: ExtensionField<F>> LayerBackend<EF> for HostLayers<F, EF> {
    fn begin(&mut self, layer: Layer, w: &[EF], point: &[EF]) {
        self.layer = layer;
        self.w = w.to_vec();
        self.point = point.to_vec();
        self.folded = Vec::new();
        self.bits = self
            .rows
            .par_iter()
            .flat_map_iter(|row| {
                let mut inputs = Vec::with_capacity(layer.num_inputs());
                row.extend_inputs(layer, &mut inputs);
                inputs
            })
            .collect();
    }

    fn round(&mut self, k: usize, _claim: EF) -> Vec<EF> {
        if k == 0 {
            self.round_sums::<F>(k, &self.bits)
        } else {
            self.round_sums::<EF>(k, &self.folded)
        }
    }

    fn fold(&mut self, alpha: EF) {
        let bits = core::mem::take(&mut self.bits);
        self.folded = if bits.is_empty() {
            self.fold_rows::<EF>(&self.folded, alpha)
        } else {
            self.fold_rows::<F>(&bits, alpha)
        };
    }

    fn values(&mut self) -> Vec<EF> {
        core::mem::take(&mut self.folded)
    }
}

/// Prove the layers on the host.
///
/// `cells` is the chip's row-major main trace, `zeta` the LogUp point (LSB first, the
/// full cube) and `out_at_zeta` the LogUp openings of the output limbs.
pub fn prove<F, EF, Ch>(
    cells: &[F],
    zeta: &[EF],
    out_at_zeta: &[EF],
    challenger: &mut Ch,
) -> (KeccakLayersProof<EF>, KeccakClaims<EF>)
where
    F: Field,
    EF: ExtensionField<F>,
    Ch: FieldChallenger<F>,
{
    prove_with::<F, EF, Ch, _>(&mut HostLayers::new(cells), zeta, out_at_zeta, challenger)
}
