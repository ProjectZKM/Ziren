//! Stacked WHIR — the multi-stripe, multi-round batched form the shard-level
//! PCS needs.
//!
//! The stacked layer interleaves a heterogeneous MLE batch into equal-height
//! stripes (`2^log_stacking_height` each) and commits a round's stripes in ONE
//! Merkle tree; opening batches EVERY stripe of EVERY round into a single
//! virtual polynomial `F = Σ_i λ^{i} · stripe_i` (λ drawn after the claims are
//! known) whose evaluation at the stack point is the matching combination of
//! the per-stripe claims.  WHIR then runs on `F`:
//!
//!   * the START "commitment" of the WHIR instance is the set of round trees —
//!     a STIR query at index `j` opens every stripe's interleaved row and the
//!     verifier combines them with the SAME λ powers before folding, so the
//!     virtual polynomial's codeword row is derived from authenticated data;
//!   * every later round commits the (single) folded polynomial exactly as
//!     [`super::interleaved`] does.
//!
//! The stripes share one height, so their interleaved codewords share one
//! domain and the trees stack cleanly.

use alloc::sync::Arc;
use alloc::vec::Vec;

use p3_challenger::{CanObserve, FieldChallenger, GrindingChallenger};
use p3_commit::Mmcs;
use p3_dft::TwoAdicSubgroupDft;
use p3_field::{ExtensionField, PrimeField64, TwoAdicField};
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;

use crate::whir::config::WhirConfig;
use crate::whir::error::WhirVerifierError;
use crate::whir::export::note_query_indices;
use crate::whir::merkle::{LeafOpening, MerkleOpening};
use crate::whir::mle::Mle;
use crate::whir::monomial::{map_to_pow_lsb, mono_eval_lsb};
use crate::whir::proof::{ProofOfWork, SumcheckPoly, WhirProof};
use crate::whir::sumcheck::{eq_table, WhirFolder};

/// Rows per parallel tile of the stripe-sized passes below: `2^14` values
/// keeps every worker's slice in cache while the tile count stays far above
/// the thread count at the production `2^21` stacking height.
const STRIPE_TILE: usize = 1 << 14;

/// `Σ_x eq[x] · stripe[x]` — the stripe's multilinear evaluation at the point
/// `eq` tabulates (`eq_table`, LSB-first, the same variable order
/// `Mle::eval_at` folds).  Field arithmetic is exact, so the tiled partial
/// sums add up to the value the fold computes.  One `eq` table serves every
/// stripe of every round; nothing stripe-sized is allocated per stripe.
pub(crate) fn eq_weighted_sum<F, EF>(eq: &[EF], stripe: &[F]) -> EF
where
    F: p3_field::Field,
    EF: ExtensionField<F>,
{
    use p3_maybe_rayon::prelude::*;
    debug_assert_eq!(eq.len(), stripe.len());
    stripe
        .par_chunks(STRIPE_TILE)
        .zip(eq.par_chunks(STRIPE_TILE))
        .map(|(vals, weights)| {
            let mut acc = EF::ZERO;
            for (&v, &w) in vals.iter().zip(weights) {
                acc += w * v;
            }
            acc
        })
        .sum()
}

/// `Σ_i λ_i · stripe_i`, row-tiled: every output row is the same
/// stripe-ordered sum the serial accumulation forms, and each tile works on
/// a bounded slice of every stripe, so the only stripe-sized buffer is the
/// result.
pub(crate) fn lambda_combination<F, EF>(weighted: &[(&[F], EF)], len: usize) -> Vec<EF>
where
    F: p3_field::Field,
    EF: ExtensionField<F>,
{
    use p3_maybe_rayon::prelude::*;
    let mut virt: Vec<EF> = alloc::vec![EF::ZERO; len];
    virt.par_chunks_mut(STRIPE_TILE).enumerate().for_each(|(tile, out)| {
        let base = tile * STRIPE_TILE;
        let end = base + out.len();
        for (stripe, lam) in weighted {
            for (v, &st) in out.iter_mut().zip(&stripe[base..end]) {
                *v += *lam * st;
            }
        }
    });
    virt
}

/// Prover-side data for one committed round of stacked WHIR.
pub struct StackedWhirProverData<F: p3_field::Field, MT: Mmcs<F>> {
    /// The stripes as committed (each `2^log_stacking_height` values).
    pub stripes: Vec<Arc<Mle<F>>>,
    /// The Merkle tree over the stripes' interleaved codewords.
    pub prover_data: MT::ProverData<RowMajorMatrix<F>>,
    pub commitment: MT::Commitment,
}

/// The stacked WHIR proof: the inner WHIR proof plus the echoed per-round
/// per-stripe evaluations at the stack point (the verifier interpolates these
/// against the batch coordinates).
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(bound = "")]
pub struct StackedWhirProof<F: p3_field::Field, EF: ExtensionField<F>, MT: Mmcs<F>> {
    pub whir_proof: WhirProof<F, EF, MT>,
    pub batch_evaluations: Vec<Vec<EF>>,
    /// Ground after `batch_evaluations` are absorbed, before λ is drawn
    /// (`WhirConfig::batch_pow_bits`).
    pub batch_grinding_witness: F,
}

/// Device backend for the folding rounds of the stacked-WHIR open.
///
/// The stacked open touches stacking-height-sized (`2^lsh`) data in exactly
/// four places: the per-stripe evaluations at the stack point, the λ-combined
/// virtual polynomial + eq weight, the first `folding_factor` degree-2 fold
/// variables, and the round-0 query openings of the stripe trees.  This trait
/// carries those four pieces so a GPU prover can keep the big vectors
/// device-resident while the TRANSCRIPT logic stays in the one host
/// implementation below (an engine of `None` is byte-identical to the
/// pure-host path).
///
/// The rounds AFTER the first fold batch are not host-trivial either: at the
/// production stack (`lsh = 21`, folds `[3, 6, 6, …]` from
/// [`crate::whir::jagged::core_whir_config`]) the post-round-0 vectors hold
/// `2^18` EF values, and the host round-1 fold, the host encode + Merkle
/// commit of its codeword, the OOD `eval_at` on the folded vector and the
/// host↔device copies of the weight for the constraint absorption measured
/// ~25 ms per open on a multi-GPU worker lane (the `whir opening` timing
/// event: folds 6.5 + ood 9.4 + commits/absorb ~10 ms of a 73 ms open).  An engine
/// may therefore keep the vectors resident past round 0
/// ([`Self::keep_resident`]): it then folds the following rounds through the
/// same `c0_c2`/`apply_rc` calls, answers the OOD samples
/// ([`Self::eval_resident`]), absorbs the round constraints into its resident
/// weight, and commits every round's codeword ([`Self::commit_folded`]) until
/// the host extracts the (by then small) vectors.
///
/// Pair convention throughout: lo = index `2i`, hi = `2i+1`, matching
/// [`crate::whir::mle::Mle::fix_last_variable`] and [`WhirFolder`].
pub trait WhirRound0Engine<F: p3_field::Field, EF, MT: Mmcs<F>> {
    /// Per-round per-stripe evaluations at the stack point — the same shape
    /// (round-major, stripe-minor) the host computes from `d.stripes`.
    fn stripe_evals(&mut self, stack_point: &[EF]) -> Vec<Vec<EF>>;
    /// Build the λ-combined virtual polynomial and the eq(stack_point)
    /// weight, both of length `2^lsh`, on the backend.
    fn init(&mut self, lambda: EF, stack_point: &[EF]);
    /// `(c0, c2)` of the CURRENT variable: `c0 = Σ w_lo·f_lo`,
    /// `c2 = Σ (f_hi−f_lo)(w_hi−w_lo)`.
    fn c0_c2(&mut self) -> (EF, EF);
    /// Fold both vectors by the sampled challenge (halving their length).
    fn apply_rc(&mut self, rc: EF);
    /// Materialize `(f, weight)` after the `folding_factor` folds.  Called
    /// once, after the fold batch of the round in which the engine stops
    /// keeping the vectors resident (see [`Self::keep_resident`]).
    fn extract(&mut self) -> (Vec<EF>, Vec<EF>);
    /// Whether the engine would rather keep folding `len`-entry vectors
    /// device-side than hand them to the host after this round's fold
    /// batch.  `false` (the default) extracts after round 0.  An engine
    /// answering `true` keeps serving `c0_c2`/`apply_rc` for the next round,
    /// [`Self::eval_resident`] for its OOD samples, the two `absorb_*`
    /// methods against its resident weight (they MUST accept then), and
    /// [`Self::commit_folded`] from the resident polynomial.
    fn keep_resident(&self, _len: usize) -> bool {
        false
    }
    /// `f(point)` for the resident folded polynomial — the value
    /// `Mle::eval_at(point)` returns on the vector [`Self::extract`] would
    /// hand out (LSB-first: coordinate `k` pairs with bit `k`).  Only called
    /// while the engine keeps the vectors resident.
    fn eval_resident(&mut self, _point_lsb: &[EF]) -> EF {
        unreachable!("eval_resident on an engine that never keeps vectors resident")
    }
    /// Round-0 query opening of the stripe trees at `index`: one
    /// [`LeafOpening`] per committed round, in round order, each carrying
    /// every stripe's row (the exact shape `mmcs.open_batch` returns on the
    /// host path).
    fn open_query(&mut self, index: usize) -> Vec<LeafOpening<F, MT>>;
    /// All round-0 query openings at once — `indices.len()` entries, each the
    /// [`Self::open_query`] result for that index.  A device backend overrides
    /// this to batch the leaf-row gather + path walk over every query.
    fn open_queries(&mut self, indices: &[usize]) -> Vec<Vec<LeafOpening<F, MT>>> {
        indices.iter().map(|&i| self.open_query(i)).collect()
    }
    /// Encode + merkle-commit the folded polynomial after this round's fold
    /// batch (the NEXT round's codeword) on the backend: pad by
    /// `1 << log_inv_rate`, interleaved DFT with `1 << next_ff` EF values per
    /// leaf row, flatten each row to `(1 << next_ff) * EF::DIMENSION` base
    /// values, commit.  MUST produce the same commitment bytes as the host
    /// `mmcs.commit` on the same input (the verifier cannot tell them
    /// apart).  Called at EVERY committing round: the source is the resident
    /// polynomial while the engine keeps one, else the vector the last
    /// `extract` handed out.  `None` declines to the host path (the host
    /// extracts first if the vectors are still resident); a backend that
    /// returns `Some` must also serve [`Self::open_folded_queries`] for that
    /// tree.  Trees are opened in commit order — the round-`r+1` queries open
    /// the round-`r` tree while the round-`r+1` tree already exists, so a
    /// backend keeps a queue.
    fn commit_folded(&mut self, _next_ff: usize, _log_inv_rate: usize) -> Option<MT::Commitment> {
        None
    }
    /// Query openings against the OLDEST unopened tree built by
    /// [`Self::commit_folded`] — one single-matrix [`LeafOpening`] per index,
    /// shape-identical to the host `mmcs.open_batch` on the equivalent tree.
    /// Called once per tree (the round's STIR queries, or the final queries).
    fn open_folded_queries(&mut self, _indices: &[usize]) -> Vec<LeafOpening<F, MT>> {
        unreachable!("open_folded_queries without a commit_folded tree")
    }
    /// Absorb batched MONOMIAL constraints into `weight` on the backend:
    /// `weight[i] += Σ_c coeffs[c] · Π_{k: bit k of i} points_lsb[c][n-1-k]`
    /// (the [`crate::whir::monomial::mono_table_lsb`] convention).  Field
    /// ops are exact, so any evaluation order is value-identical to the host
    /// tables.  `false` declines to the host absorption.  While the engine
    /// keeps the vectors resident `weight` is the host's EMPTY placeholder:
    /// the absorption targets the resident weight and MUST be accepted.
    fn absorb_monomials(
        &mut self,
        _weight: &mut [EF],
        _points_lsb: &[Vec<EF>],
        _coeffs: &[EF],
    ) -> bool {
        false
    }
    /// Absorb batched EQ (OOD) constraints into `weight` on the backend:
    /// `weight[i] += Σ_c coeffs[c] · eq(points[c], i)` with the host
    /// [`crate::whir::sumcheck`] `eq_table` convention (LSB-first, bit k
    /// pairs with coordinate k).  `false` declines to the host absorption;
    /// resident-weight rule as for [`Self::absorb_monomials`].
    fn absorb_ood(&mut self, _weight: &mut [EF], _points_lsb: &[Vec<EF>], _coeffs: &[EF]) -> bool {
        false
    }
}

/// The phase times of one stacked opening, sent as one event to
/// [`crate::diagnostics::TIMING_TARGET`] when the opening ends. With the
/// timing events off nothing is timed.
///
/// `queries` holds `query_grind` and either `round0_queries` or
/// `later_queries`; `constraints` holds `engine_constraints` and
/// `host_constraints`; `final_round` holds `final_grind` and `final_queries`.
mod open_timing {
    use core::cell::Cell;
    use std::time::Instant;

    #[derive(Clone, Copy)]
    pub enum Phase {
        StripeEvals,
        Init,
        Round0Fold,
        LaterFolds,
        Commits,
        Ood,
        Queries,
        QueryGrind,
        Round0Queries,
        LaterQueries,
        Constraints,
        EngineConstraints,
        HostConstraints,
        FinalRound,
        FinalGrind,
        FinalQueries,
    }

    const PHASES: usize = 16;

    pub struct OpenTimes {
        start: Option<Instant>,
        nanos: [Cell<u64>; PHASES],
    }

    pub struct Timer<'a>(Instant, &'a Cell<u64>);

    impl Drop for Timer<'_> {
        fn drop(&mut self) {
            self.1.set(self.1.get() + self.0.elapsed().as_nanos() as u64);
        }
    }

    impl OpenTimes {
        pub fn new() -> Self {
            Self {
                start: crate::diagnostics::timing_start(),
                nanos: core::array::from_fn(|_| Cell::new(0)),
            }
        }

        pub fn time(&self, phase: Phase) -> Option<Timer<'_>> {
            self.start.map(|_| Timer(Instant::now(), &self.nanos[phase as usize]))
        }

        pub fn emit(self) {
            let Some(start) = self.start else {
                return;
            };
            let us = |phase: Phase| self.nanos[phase as usize].get() / 1_000;
            tracing::debug!(
                target: crate::diagnostics::TIMING_TARGET,
                stripe_evals_us = us(Phase::StripeEvals),
                init_us = us(Phase::Init),
                round0_fold_us = us(Phase::Round0Fold),
                later_folds_us = us(Phase::LaterFolds),
                commits_us = us(Phase::Commits),
                ood_us = us(Phase::Ood),
                queries_us = us(Phase::Queries),
                query_grind_us = us(Phase::QueryGrind),
                round0_queries_us = us(Phase::Round0Queries),
                later_queries_us = us(Phase::LaterQueries),
                constraints_us = us(Phase::Constraints),
                engine_constraints_us = us(Phase::EngineConstraints),
                host_constraints_us = us(Phase::HostConstraints),
                final_round_us = us(Phase::FinalRound),
                final_grind_us = us(Phase::FinalGrind),
                final_queries_us = us(Phase::FinalQueries),
                total_us = start.elapsed().as_micros() as u64,
                "whir opening"
            );
        }
    }
}

pub struct StackedWhirProver<F: p3_field::Field, EF, MT: Mmcs<F>, D> {
    pub mmcs: MT,
    pub dft: Arc<D>,
    pub config: WhirConfig,
    pub log_stacking_height: u32,
    _ef: core::marker::PhantomData<(F, EF)>,
}

impl<F, EF, MT, D> StackedWhirProver<F, EF, MT, D>
where
    F: TwoAdicField + PrimeField64,
    EF: ExtensionField<F> + TwoAdicField,
    MT: Mmcs<F, Commitment: Clone, ProverData<RowMajorMatrix<F>>: 'static>,
    D: TwoAdicSubgroupDft<F>,
{
    pub fn new(mmcs: MT, dft: Arc<D>, config: WhirConfig, log_stacking_height: u32) -> Self {
        Self { mmcs, dft, config, log_stacking_height, _ef: core::marker::PhantomData }
    }

    fn ff(&self) -> usize {
        self.config.round_parameters[0].folding_factor
    }

    /// Interleaved-encode one stripe (base field) to its codeword matrix.
    pub(crate) fn encode_stripe(&self, stripe: &Mle<F>) -> RowMajorMatrix<F> {
        let ff = self.ff();
        let width = 1usize << ff;
        let vals = stripe.guts().as_slice();
        let mut padded = Vec::with_capacity(vals.len() << self.config.starting_log_inv_rate);
        padded.extend_from_slice(vals);
        padded.resize(vals.len() << self.config.starting_log_inv_rate, F::ZERO);
        self.dft.dft_batch(RowMajorMatrix::new(padded, width)).to_row_major_matrix()
    }

    /// Commit one round: every stripe's interleaved codeword goes into one
    /// Merkle tree (equal heights — one matrix per stripe, so an opened index
    /// yields every stripe's row).
    pub fn commit_stripes(&self, stripes: Vec<Arc<Mle<F>>>) -> StackedWhirProverData<F, MT> {
        let mats: Vec<RowMajorMatrix<F>> = stripes.iter().map(|s| self.encode_stripe(s)).collect();
        let (commitment, prover_data) = self.mmcs.commit(mats);
        StackedWhirProverData { stripes, prover_data, commitment }
    }

    /// Batched open: prove that, for each round `r` and stripe `i`, the stripe
    /// evaluates at `stack_point` to `batch_evaluations[r][i]` — by running
    /// WHIR on the λ-combined virtual polynomial.
    ///
    /// Transcript: observe nothing for the commitments here (the caller
    /// observed them at commit time); draw λ; run WHIR with the batched claim.
    pub fn prove_trusted_evaluation<EFDft, Challenger>(
        &self,
        ef_dft: Arc<EFDft>,
        stack_point: Vec<EF>,
        prover_data: &[&StackedWhirProverData<F, MT>],
        challenger: &mut Challenger,
    ) -> StackedWhirProof<F, EF, MT>
    where
        EFDft: TwoAdicSubgroupDft<EF>,
        Challenger: FieldChallenger<F>
            + GrindingChallenger<Witness = F>
            + Clone
            + Sync
            + CanObserve<MT::Commitment>
            + 'static,
    {
        self.prove_trusted_evaluation_with_engine(
            ef_dft,
            stack_point,
            prover_data,
            challenger,
            None,
        )
    }

    /// [`Self::prove_trusted_evaluation`] with an optional
    /// [`WhirRound0Engine`] carrying the stacking-height-sized work.  With
    /// `None` this IS the plain host path, byte-for-byte; with an engine the
    /// TRANSCRIPT stays identical (the engine only computes what the host
    /// vectors would have).
    pub fn prove_trusted_evaluation_with_engine<EFDft, Challenger>(
        &self,
        ef_dft: Arc<EFDft>,
        stack_point: Vec<EF>,
        prover_data: &[&StackedWhirProverData<F, MT>],
        challenger: &mut Challenger,
        mut engine: Option<&mut dyn WhirRound0Engine<F, EF, MT>>,
    ) -> StackedWhirProof<F, EF, MT>
    where
        EFDft: TwoAdicSubgroupDft<EF>,
        Challenger: FieldChallenger<F>
            + GrindingChallenger<Witness = F>
            + Clone
            + Sync
            + CanObserve<MT::Commitment>
            + 'static,
    {
        let lsh = self.log_stacking_height as usize;
        let ff = self.ff();
        let num_rounds = self.config.round_parameters.len();
        debug_assert_eq!(stack_point.len(), lsh);

        let open_times = open_timing::OpenTimes::new();
        let _t_pevals = open_times.time(open_timing::Phase::StripeEvals);
        let batch_evaluations: Vec<Vec<EF>> = if let Some(e) = engine.as_deref_mut() {
            e.stripe_evals(&stack_point)
        } else {
            let eq = eq_table(lsh, &stack_point);
            prover_data
                .iter()
                .map(|d| {
                    d.stripes.iter().map(|s| eq_weighted_sum(&eq, s.guts().as_slice())).collect()
                })
                .collect()
        };
        for round in &batch_evaluations {
            for &e in round {
                challenger.observe_algebra_element(e);
            }
        }

        drop(_t_pevals);
        let _t_pinit = open_times.time(open_timing::Phase::Init);
        let batch_grinding_witness =
            crate::whir::grind::accelerated_grind(challenger, self.config.batch_pow_bits);
        let lambda: EF = challenger.sample_algebra_element();
        let mut claim = EF::ZERO;
        let mut lam = EF::ONE;
        for evals in &batch_evaluations {
            for &e in evals {
                claim += lam * e;
                lam *= lambda;
            }
        }
        let virt: Vec<EF> = if engine.is_none() {
            let mut lam = EF::ONE;
            let mut weighted: Vec<(&[F], EF)> = Vec::new();
            for d in prover_data.iter() {
                for stripe in d.stripes.iter() {
                    weighted.push((stripe.guts().as_slice(), lam));
                    lam *= lambda;
                }
            }
            lambda_combination(&weighted, 1usize << lsh)
        } else {
            Vec::new()
        };

        let n = lsh;
        assert!(
            engine.is_none() || self.config.starting_ood_samples == 0,
            "WhirRound0Engine requires starting_ood_samples == 0 (stacked config)"
        );
        let mut start_ood_points = Vec::with_capacity(self.config.starting_ood_samples);
        let mut start_ood_answers = Vec::with_capacity(self.config.starting_ood_samples);
        // All the points are drawn before any answer is absorbed.
        for _ in 0..self.config.starting_ood_samples {
            let pt: Vec<EF> = (0..n).map(|_| challenger.sample_algebra_element()).collect();
            start_ood_points.push(pt);
        }
        for pt in &start_ood_points {
            let virt_mle = Mle::<EF>::from_row_major(RowMajorMatrix::new(virt.clone(), 1));
            let ans = virt_mle.eval_at::<EF>(pt)[0];
            challenger.observe_algebra_element(ans);
            start_ood_answers.push(ans);
        }
        let batch: EF = challenger.sample_algebra_element();
        let mut claimed_sum = claim;
        let mut coeff = batch;
        for &a in &start_ood_answers {
            claimed_sum += coeff * a;
            coeff *= batch;
        }
        let mut folder = if let Some(e) = engine.as_deref_mut() {
            e.init(lambda, &stack_point);
            WhirFolder { f_vec: Vec::new(), weight: Vec::new(), claimed_sum }
        } else {
            let mut weight = eq_table(n, &stack_point);
            {
                let mut c = batch;
                for pt in &start_ood_points {
                    let eqt = eq_table(n, pt);
                    for (w, ei) in weight.iter_mut().zip(&eqt) {
                        *w += c * *ei;
                    }
                    c *= batch;
                }
            }
            WhirFolder { f_vec: virt, weight, claimed_sum }
        };

        let mut prev_domain_log = (lsh - ff) + self.config.starting_log_inv_rate;
        enum PrevTree<D> {
            Stripes,
            Engine,
            Host(D),
        }
        let mut prev_single: PrevTree<MT::ProverData<RowMajorMatrix<F>>> = PrevTree::Stripes;

        let mut round_sumcheck_polys: Vec<Vec<SumcheckPoly<EF>>> = Vec::new();
        let mut round_ood_answers: Vec<Vec<EF>> = Vec::new();
        let mut round_commitments: Vec<MT::Commitment> = Vec::new();
        let mut round_query_openings: Vec<MerkleOpening<F, MT>> = Vec::new();
        let mut folding_pow: Vec<ProofOfWork<F>> = Vec::new();

        let mut resident = engine.is_some();
        let mut cur_log = lsh;

        drop(_t_pinit);
        for (r, round_cfg) in self.config.round_parameters.iter().enumerate() {
            let _t_fold = open_times.time(if r == 0 {
                open_timing::Phase::Round0Fold
            } else {
                open_timing::Phase::LaterFolds
            });
            let mut this_round_randomness = Vec::new();
            let polys = if resident {
                let e = engine.as_deref_mut().unwrap();
                let mut out = Vec::with_capacity(round_cfg.folding_factor);
                for var in 0..round_cfg.folding_factor {
                    let (c0, c2) = e.c0_c2();
                    let c1 = folder.claimed_sum - c0.double() - c2;
                    challenger.observe_algebra_element(c0);
                    challenger.observe_algebra_element(c1);
                    challenger.observe_algebra_element(c2);
                    let pow = crate::whir::grind::accelerated_grind(
                        challenger,
                        round_cfg.pow_bits.get(var).copied().unwrap_or(0),
                    );
                    let rc: EF = challenger.sample_algebra_element();
                    folder.claimed_sum = c0 + c1 * rc + c2 * rc * rc;
                    e.apply_rc(rc);
                    this_round_randomness.push(rc);
                    out.push((SumcheckPoly(alloc::vec![c0, c1, c2]), ProofOfWork(pow)));
                }
                out
            } else {
                folder.fold_variables::<F, _>(
                    round_cfg.folding_factor,
                    &round_cfg.pow_bits,
                    challenger,
                    &mut this_round_randomness,
                )
            };
            round_sumcheck_polys.push(polys.iter().map(|(p, _)| p.clone()).collect());
            for (_, pow) in &polys {
                folding_pow.push(pow.clone());
            }
            cur_log -= round_cfg.folding_factor;
            if resident {
                let e = engine.as_deref_mut().unwrap();
                if r + 1 == num_rounds || !e.keep_resident(1usize << cur_log) {
                    let (f, w) = e.extract();
                    folder.f_vec = f;
                    folder.weight = w;
                    resident = false;
                }
            }

            if r + 1 == num_rounds {
                break;
            }

            drop(_t_fold);
            let _t_commit = open_times.time(open_timing::Phase::Commits);
            let next_ff = self.config.round_parameters[r + 1].folding_factor;
            let rem = cur_log;
            let this_domain_log = (rem - next_ff) + round_cfg.log_inv_rate;
            let engine_commit = engine
                .as_deref_mut()
                .and_then(|e| e.commit_folded(next_ff, round_cfg.log_inv_rate));
            let this_tree = match engine_commit {
                Some(commitment) => {
                    challenger.observe(commitment.clone());
                    round_commitments.push(commitment);
                    PrevTree::Engine
                }
                None => {
                    if resident {
                        let e = engine.as_deref_mut().unwrap();
                        let (f, w) = e.extract();
                        folder.f_vec = f;
                        folder.weight = w;
                        resident = false;
                    }
                    let width = 1usize << next_ff;
                    let mut padded = folder.f_vec.clone();
                    padded.resize(padded.len() << round_cfg.log_inv_rate, EF::ZERO);
                    let ef_mat =
                        ef_dft.dft_batch(RowMajorMatrix::new(padded, width)).to_row_major_matrix();
                    let base_vals: Vec<F> = ef_mat
                        .values
                        .iter()
                        .flat_map(|e| e.as_basis_coefficients_slice().iter().copied())
                        .collect();
                    let leaves = RowMajorMatrix::new(base_vals, width * EF::DIMENSION);
                    let (commitment, this_data) = self.mmcs.commit(alloc::vec![leaves]);
                    challenger.observe(commitment.clone());
                    round_commitments.push(commitment);
                    PrevTree::Host(this_data)
                }
            };

            drop(_t_commit);
            let _t_ood = open_times.time(open_timing::Phase::Ood);
            let folded = (!resident)
                .then(|| Mle::<EF>::from_row_major(RowMajorMatrix::new(folder.f_vec.clone(), 1)));
            let mut ood_points = Vec::with_capacity(round_cfg.ood_samples);
            let mut ood_answers = Vec::with_capacity(round_cfg.ood_samples);
            // All the points are drawn before any answer is absorbed.
            for _ in 0..round_cfg.ood_samples {
                let pt: Vec<EF> = (0..rem).map(|_| challenger.sample_algebra_element()).collect();
                ood_points.push(pt);
            }
            for pt in &ood_points {
                let ans = match folded.as_ref() {
                    Some(m) => m.eval_at::<EF>(pt)[0],
                    None => engine.as_deref_mut().unwrap().eval_resident(pt),
                };
                challenger.observe_algebra_element(ans);
                ood_answers.push(ans);
            }
            round_ood_answers.push(ood_answers.clone());

            drop(_t_ood);
            let _t_q = open_times.time(open_timing::Phase::Queries);
            {
                let _t_g = open_times.time(open_timing::Phase::QueryGrind);
                folding_pow.push(ProofOfWork(crate::whir::grind::accelerated_grind(
                    challenger,
                    round_cfg.queries_pow_bits,
                )));
            }
            let mask = (1usize << prev_domain_log) - 1;
            let indices: Vec<usize> = (0..round_cfg.num_queries)
                .map(|_| challenger.sample_bits(prev_domain_log) & mask)
                .collect();

            let g_prev = EF::two_adic_generator(prev_domain_log);
            let mut leaves_open = Vec::with_capacity(indices.len());
            let mut stir_points: Vec<Vec<EF>> = Vec::with_capacity(indices.len());
            let mut stir_values = Vec::with_capacity(indices.len());
            let mut engine_batch: Option<alloc::collections::VecDeque<Vec<LeafOpening<F, MT>>>> =
                match (&prev_single, engine.as_deref_mut()) {
                    (PrevTree::Stripes, Some(e)) => Some(e.open_queries(&indices).into()),
                    _ => None,
                };
            let mut engine_folded_batch: Option<alloc::collections::VecDeque<LeafOpening<F, MT>>> =
                match (&prev_single, engine.as_deref_mut()) {
                    (PrevTree::Engine, Some(e)) => Some(e.open_folded_queries(&indices).into()),
                    _ => None,
                };
            let _t_qkind = open_times.time(if matches!(prev_single, PrevTree::Stripes) {
                open_timing::Phase::Round0Queries
            } else {
                open_timing::Phase::LaterQueries
            });
            let stripes_mode = matches!(prev_single, PrevTree::Stripes);
            let mut per_query: Vec<Vec<LeafOpening<F, MT>>> = Vec::with_capacity(indices.len());
            for &idx in &indices {
                let opened: Vec<LeafOpening<F, MT>> = match &prev_single {
                    PrevTree::Stripes => {
                        if let Some(batch) = engine_batch.as_mut() {
                            batch.pop_front().expect("one batch entry per query index")
                        } else {
                            let mut all = Vec::with_capacity(prover_data.len());
                            for d in prover_data.iter() {
                                let opening = self.mmcs.open_batch(idx, &d.prover_data);
                                all.push(LeafOpening {
                                    values: opening.opened_values,
                                    proof: opening.opening_proof,
                                });
                            }
                            all
                        }
                    }
                    PrevTree::Host(data) => {
                        let opening = self.mmcs.open_batch(idx, data);
                        alloc::vec![LeafOpening {
                            values: opening.opened_values,
                            proof: opening.opening_proof,
                        }]
                    }
                    PrevTree::Engine => {
                        let opening = engine_folded_batch
                            .as_mut()
                            .expect("PrevTree::Engine requires the batched openings")
                            .pop_front()
                            .expect("one batch entry per query index");
                        alloc::vec![opening]
                    }
                };
                per_query.push(opened);
            }

            let stir_values_new: Vec<EF> = {
                use p3_maybe_rayon::prelude::*;
                let value_views: Vec<Vec<&Vec<Vec<F>>>> = per_query
                    .iter()
                    .map(|leaves| leaves.iter().map(|l| &l.values).collect())
                    .collect();
                let ff_len = 1usize << round_cfg.folding_factor;
                value_views
                    .par_iter()
                    .map(|leaves| {
                        let virt_leaf: Vec<EF> = if stripes_mode {
                            let mut acc = alloc::vec![EF::ZERO; ff_len];
                            let mut lam = EF::ONE;
                            for values in leaves.iter() {
                                for stripe_row in values.iter() {
                                    for (v, &st) in acc.iter_mut().zip(stripe_row.iter()) {
                                        *v += lam * st;
                                    }
                                    lam *= lambda;
                                }
                            }
                            acc
                        } else {
                            leaves[0][0]
                                .chunks_exact(EF::DIMENSION)
                                .map(|c| {
                                    EF::from_basis_coefficients_iter(c.iter().copied()).unwrap()
                                })
                                .collect()
                        };
                        Mle::from_row_major(RowMajorMatrix::new(virt_leaf, 1))
                            .eval_at::<EF>(&this_round_randomness)[0]
                    })
                    .collect()
            };

            for (&idx, stir) in indices.iter().zip(stir_values_new) {
                stir_values.push(stir);
                stir_points.push(map_to_pow_lsb(g_prev.exp_u64(idx as u64), rem));
            }
            for leaves in per_query {
                for o in leaves {
                    leaves_open.push(o);
                }
            }
            round_query_openings.push(MerkleOpening { leaves: leaves_open });

            drop(_t_qkind);
            drop(_t_q);
            let _t_c = open_times.time(open_timing::Phase::Constraints);
            let round_batch: EF = challenger.sample_algebra_element();
            let ood_coeffs = folder.ood_coeffs(&ood_answers, round_batch);
            let ood_absorbed = {
                let _t_e = open_times.time(open_timing::Phase::EngineConstraints);
                engine
                    .as_deref_mut()
                    .is_some_and(|e| e.absorb_ood(&mut folder.weight, &ood_points, &ood_coeffs))
            };
            if !ood_absorbed {
                assert!(!resident, "WhirRound0Engine declined absorb_ood while resident");
                let _t_h = open_times.time(open_timing::Phase::HostConstraints);
                folder.absorb_eq_tables(&ood_points, &ood_coeffs);
            }
            let start_coeff = round_batch.exp_u64((ood_points.len() + 1) as u64);
            let (mono_coeffs, _) = folder.monomial_coeffs(&stir_values, round_batch, start_coeff);
            let absorbed = {
                let _t_e = open_times.time(open_timing::Phase::EngineConstraints);
                engine.as_deref_mut().is_some_and(|e| {
                    e.absorb_monomials(&mut folder.weight, &stir_points, &mono_coeffs)
                })
            };
            if !absorbed {
                assert!(!resident, "WhirRound0Engine declined absorb_monomials while resident");
                let _t_h = open_times.time(open_timing::Phase::HostConstraints);
                folder.absorb_monomial_tables(&stir_points, &mono_coeffs);
            }

            prev_domain_log = this_domain_log;
            prev_single = this_tree;
        }

        let _t_final = open_times.time(open_timing::Phase::FinalRound);
        let final_poly = folder.f_vec.clone();
        for c in final_poly.iter() {
            challenger.observe_algebra_element(*c);
        }
        let final_pow = {
            let _t_g = open_times.time(open_timing::Phase::FinalGrind);
            ProofOfWork(crate::whir::grind::accelerated_grind(
                challenger,
                self.config.final_pow_bits,
            ))
        };
        let final_mask = (1usize << prev_domain_log) - 1;
        let _t_fopen = open_times.time(open_timing::Phase::FinalQueries);
        let mut final_leaves = Vec::with_capacity(self.config.final_queries);
        let final_indices: Vec<usize> = (0..self.config.final_queries)
            .map(|_| challenger.sample_bits(prev_domain_log) & final_mask)
            .collect();
        if let PrevTree::Engine = &prev_single {
            final_leaves = engine
                .as_deref_mut()
                .expect("PrevTree::Engine requires the engine")
                .open_folded_queries(&final_indices);
        }
        for &idx in &final_indices {
            match &prev_single {
                PrevTree::Host(data) => {
                    let opening = self.mmcs.open_batch(idx, data);
                    final_leaves.push(LeafOpening {
                        values: opening.opened_values,
                        proof: opening.opening_proof,
                    });
                }
                PrevTree::Engine => {}
                PrevTree::Stripes => {
                    assert!(
                        engine.is_none(),
                        "WhirRound0Engine requires >= 2 rounds (final queries open a folded codeword)"
                    );
                    for d in prover_data.iter() {
                        let opening = self.mmcs.open_batch(idx, &d.prover_data);
                        final_leaves.push(LeafOpening {
                            values: opening.opened_values,
                            proof: opening.opening_proof,
                        });
                    }
                }
            }
        }
        round_query_openings.push(MerkleOpening { leaves: final_leaves });

        let final_sumcheck_polys: Vec<SumcheckPoly<EF>> =
            round_sumcheck_polys.pop().unwrap_or_default();

        {
            drop(_t_fopen);
            drop(_t_final);
            open_times.emit();
        }
        StackedWhirProof {
            whir_proof: WhirProof {
                round_sumcheck_polys,
                round_ood_answers,
                round_commitments,
                round_query_openings,
                final_poly,
                final_sumcheck_polys,
                folding_pow,
                final_pow,
            },
            batch_evaluations,
            batch_grinding_witness,
        }
    }
}

/// The stacked WHIR verifier.
pub struct StackedWhirVerifier<F: p3_field::Field, EF, MT: Mmcs<F>> {
    pub mmcs: MT,
    pub config: WhirConfig,
    pub log_stacking_height: u32,
    _ef: core::marker::PhantomData<(F, EF)>,
}

impl<F, EF, MT> StackedWhirVerifier<F, EF, MT>
where
    F: TwoAdicField + PrimeField64,
    EF: ExtensionField<F> + TwoAdicField,
    MT: Mmcs<F, Commitment: Clone>,
{
    pub fn new(mmcs: MT, config: WhirConfig, log_stacking_height: u32) -> Self {
        Self { mmcs, config, log_stacking_height, _ef: core::marker::PhantomData }
    }

    fn lagrange_eq(a: &[EF], b: &[EF]) -> EF {
        a.iter().zip(b).map(|(&x, &y)| x * y + (EF::ONE - x) * (EF::ONE - y)).product()
    }

    fn monomial_fold(a: &[EF], b: &[EF]) -> EF {
        a.iter().zip(b).map(|(&x, &y)| EF::ONE - y + y * x).product()
    }

    /// Verify a batched stacked opening.  `round_stripe_counts[r]` is the
    /// number of stripes committed in round `r` (bound by the caller from the
    /// round's area);
    /// `expected_claim`, when supplied, must equal the λ-combination of the
    /// echoed batch evaluations that the caller has SEPARATELY bound to its
    /// own claim structure (the jagged layer interpolates them itself).
    #[allow(clippy::too_many_arguments)]
    pub fn verify_trusted_evaluation<Challenger>(
        &self,
        commitments: &[MT::Commitment],
        round_stripe_counts: &[usize],
        stack_point: &[EF],
        proof: &StackedWhirProof<F, EF, MT>,
        challenger: &mut Challenger,
    ) -> Result<(), WhirVerifierError>
    where
        Challenger: FieldChallenger<F>
            + GrindingChallenger<Witness = F>
            + Clone
            + Sync
            + CanObserve<MT::Commitment>
            + 'static,
    {
        let lsh = self.log_stacking_height as usize;
        let ff = self.config.round_parameters[0].folding_factor;
        let num_rounds = self.config.round_parameters.len();
        let folds: alloc::vec::Vec<usize> =
            self.config.round_parameters.iter().map(|rp| rp.folding_factor).collect();
        let n = lsh;
        let final_log = n - folds.iter().sum::<usize>();
        let whir = &proof.whir_proof;
        if whir.final_poly.len() != 1usize << final_log {
            return Err(WhirVerifierError::IncorrectShape("final_poly".into()));
        }

        {
            let expect = |what: &'static str, got: usize, want: usize| {
                if got == want {
                    Ok(())
                } else {
                    Err(WhirVerifierError::IncorrectShape(alloc::format!(
                        "{what}: {got} entries, the configuration fixes {want}"
                    )))
                }
            };
            let non_final = num_rounds - 1;
            expect("round_commitments", whir.round_commitments.len(), non_final)?;
            expect("round_ood_answers", whir.round_ood_answers.len(), non_final)?;
            expect("round_sumcheck_polys", whir.round_sumcheck_polys.len(), non_final)?;
            expect("round_query_openings", whir.round_query_openings.len(), num_rounds)?;
            expect("final_sumcheck_polys", whir.final_sumcheck_polys.len(), folds[num_rounds - 1])?;
            expect("folding_pow", whir.folding_pow.len(), folds.iter().sum::<usize>() + non_final)?;
        }
        if proof.batch_evaluations.len() != round_stripe_counts.len()
            || commitments.len() != round_stripe_counts.len()
        {
            return Err(WhirVerifierError::IncorrectShape("round count".into()));
        }
        for (evals, &cnt) in proof.batch_evaluations.iter().zip(round_stripe_counts) {
            if evals.len() != cnt {
                return Err(WhirVerifierError::IncorrectShape("stripe count".into()));
            }
        }

        for round in &proof.batch_evaluations {
            for &e in round {
                challenger.observe_algebra_element(e);
            }
        }
        if !challenger.check_witness(self.config.batch_pow_bits, proof.batch_grinding_witness) {
            return Err(WhirVerifierError::BatchPowMismatch);
        }
        let lambda: EF = challenger.sample_algebra_element();
        let mut claim = EF::ZERO;
        let mut lam = EF::ONE;
        let mut lambda_powers_per_round: Vec<Vec<EF>> = Vec::new();
        for round in &proof.batch_evaluations {
            let mut powers = Vec::with_capacity(round.len());
            for &e in round {
                claim += lam * e;
                powers.push(lam);
                lam *= lambda;
            }
            lambda_powers_per_round.push(powers);
        }

        if self.config.starting_ood_samples != 0 {
            return Err(WhirVerifierError::IncorrectShape(
                "stacked WHIR carries its OOD in round constraints; set starting_ood_samples=0"
                    .into(),
            ));
        }
        let _batch: EF = challenger.sample_algebra_element();

        enum C<EF> {
            Lagrange { point: Vec<EF>, coeff: EF, vars: usize },
            Monomial { point: Vec<EF>, coeff: EF, vars: usize },
        }
        let mut constraints: Vec<C<EF>> =
            alloc::vec![C::Lagrange { point: stack_point.to_vec(), coeff: EF::ONE, vars: n }];

        let mut prev_domain_log = (lsh - ff) + self.config.starting_log_inv_rate;
        let mut prev_round0 = true;
        let mut all_fr: Vec<EF> = Vec::with_capacity(n - final_log);
        let mut pow_flat = 0usize;
        let mut folded_vars = 0usize;
        let shape = |what: &'static str| WhirVerifierError::IncorrectShape(what.into());
        for (r, round_cfg) in self.config.round_parameters.iter().enumerate() {
            let msgs: &[SumcheckPoly<EF>] = if r + 1 == num_rounds {
                &whir.final_sumcheck_polys
            } else {
                whir.round_sumcheck_polys.get(r).ok_or_else(|| shape("round messages"))?
            };
            if msgs.len() != round_cfg.folding_factor {
                return Err(WhirVerifierError::IncorrectShape("round messages".into()));
            }
            let mut this_round_randomness: Vec<EF> = Vec::with_capacity(ff);
            for (var, poly) in msgs.iter().enumerate() {
                let c = &poly.0;
                if c.len() != 3 {
                    return Err(WhirVerifierError::IncorrectShape("degree-2".into()));
                }
                let (c0, c1, c2) = (c[0], c[1], c[2]);
                if c0 + (c0 + c1 + c2) != claim {
                    return Err(WhirVerifierError::SumcheckMismatch { round: r, var });
                }
                challenger.observe_algebra_element(c0);
                challenger.observe_algebra_element(c1);
                challenger.observe_algebra_element(c2);
                let pow = whir.folding_pow.get(pow_flat).ok_or_else(|| shape("folding pow"))?;
                pow_flat += 1;
                if !challenger
                    .check_witness(round_cfg.pow_bits.get(var).copied().unwrap_or(0), pow.0)
                {
                    return Err(WhirVerifierError::PowMismatch { round: r, var });
                }
                let rc: EF = challenger.sample_algebra_element();
                claim = c0 + c1 * rc + c2 * rc * rc;
                all_fr.push(rc);
                this_round_randomness.push(rc);
            }
            folded_vars += round_cfg.folding_factor;

            if r + 1 == num_rounds {
                break;
            }

            challenger.observe(
                whir.round_commitments.get(r).ok_or_else(|| shape("round commitment"))?.clone(),
            );
            let rem = n - folded_vars;
            let ood_answers = whir.round_ood_answers.get(r).ok_or_else(|| shape("round ood"))?;
            if ood_answers.len() != round_cfg.ood_samples {
                return Err(shape("round ood count"));
            }
            let mut ood_points: Vec<Vec<EF>> = Vec::with_capacity(ood_answers.len());
            // All the points are drawn before any answer is absorbed.
            for _ in 0..ood_answers.len() {
                let pt: Vec<EF> = (0..rem).map(|_| challenger.sample_algebra_element()).collect();
                ood_points.push(pt);
            }
            for ans in ood_answers.iter() {
                challenger.observe_algebra_element(*ans);
            }

            let query_pow = whir.folding_pow.get(pow_flat).ok_or_else(|| shape("query pow"))?;
            pow_flat += 1;
            if !challenger.check_witness(round_cfg.queries_pow_bits, query_pow.0) {
                return Err(WhirVerifierError::PowMismatch { round: r, var: usize::MAX });
            }
            let mask = (1usize << prev_domain_log) - 1;
            let indices: Vec<usize> = (0..round_cfg.num_queries)
                .map(|_| challenger.sample_bits(prev_domain_log) & mask)
                .collect();
            note_query_indices(&indices);

            let openings =
                whir.round_query_openings.get(r).ok_or_else(|| shape("round query openings"))?;
            let leaves_per_query = if prev_round0 { commitments.len() } else { 1 };
            if openings.leaves.len() != indices.len() * leaves_per_query {
                return Err(WhirVerifierError::IncorrectShape("query openings".into()));
            }
            let g_prev = EF::two_adic_generator(prev_domain_log);
            let mut stir_points: Vec<Vec<EF>> = Vec::with_capacity(indices.len());
            let mut stir_values: Vec<EF> = Vec::with_capacity(indices.len());
            for (qi, &idx) in indices.iter().enumerate() {
                let virt_leaf: Vec<EF> = if prev_round0 {
                    let mut virt_leaf = alloc::vec![EF::ZERO; 1usize << round_cfg.folding_factor];
                    for (ri, commitment) in commitments.iter().enumerate() {
                        let leaf = &openings.leaves[qi * leaves_per_query + ri];
                        let stripe_count = round_stripe_counts[ri];
                        if leaf.values.len() != stripe_count {
                            return Err(WhirVerifierError::IncorrectShape("stripe rows".into()));
                        }
                        let dims: Vec<p3_matrix::Dimensions> = (0..stripe_count)
                            .map(|_| p3_matrix::Dimensions {
                                width: 1usize << round_cfg.folding_factor,
                                height: 1usize << prev_domain_log,
                            })
                            .collect();
                        let opened = p3_commit::BatchOpeningRef {
                            opened_values: &leaf.values,
                            opening_proof: &leaf.proof,
                        };
                        self.mmcs
                            .verify_batch(commitment, &dims, idx, opened)
                            .map_err(|_| WhirVerifierError::IncorrectShape("merkle".into()))?;
                        for (row, &lp) in leaf.values.iter().zip(&lambda_powers_per_round[ri]) {
                            for (v, &s) in virt_leaf.iter_mut().zip(row.iter()) {
                                *v += lp * s;
                            }
                        }
                    }
                    virt_leaf
                } else {
                    let leaf = &openings.leaves[qi];
                    let dims = alloc::vec![p3_matrix::Dimensions {
                        width: (1usize << round_cfg.folding_factor) * EF::DIMENSION,
                        height: 1usize << prev_domain_log,
                    }];
                    let opened = p3_commit::BatchOpeningRef {
                        opened_values: &leaf.values,
                        opening_proof: &leaf.proof,
                    };
                    self.mmcs
                        .verify_batch(
                            whir.round_commitments
                                .get(r - 1)
                                .ok_or_else(|| shape("prev round commitment"))?,
                            &dims,
                            idx,
                            opened,
                        )
                        .map_err(|_| WhirVerifierError::IncorrectShape("merkle".into()))?;
                    leaf.values[0]
                        .chunks_exact(EF::DIMENSION)
                        .map(|c| EF::from_basis_coefficients_iter(c.iter().copied()).unwrap())
                        .collect()
                };
                let stir = Mle::from_row_major(RowMajorMatrix::new(virt_leaf, 1))
                    .eval_at::<EF>(&this_round_randomness)[0];
                stir_values.push(stir);
                stir_points.push(map_to_pow_lsb(g_prev.exp_u64(idx as u64), rem));
            }

            let round_batch: EF = challenger.sample_algebra_element();
            let mut cc = round_batch;
            for (a, p) in ood_answers.iter().zip(&ood_points) {
                claim += cc * *a;
                constraints.push(C::Lagrange { point: p.clone(), coeff: cc, vars: rem });
                cc *= round_batch;
            }
            for (v, p) in stir_values.iter().zip(&stir_points) {
                claim += cc * *v;
                constraints.push(C::Monomial { point: p.clone(), coeff: cc, vars: rem });
                cc *= round_batch;
            }

            prev_domain_log =
                (rem - self.config.round_parameters[r + 1].folding_factor) + round_cfg.log_inv_rate;
            prev_round0 = false;
        }

        for c in whir.final_poly.iter() {
            challenger.observe_algebra_element(*c);
        }
        if !challenger.check_witness(self.config.final_pow_bits, whir.final_pow.0) {
            return Err(WhirVerifierError::PowMismatch { round: num_rounds, var: usize::MAX });
        }
        let final_mask = (1usize << prev_domain_log) - 1;
        let final_openings = whir
            .round_query_openings
            .get(num_rounds - 1)
            .ok_or_else(|| shape("final query openings"))?;
        let leaves_per_query = if prev_round0 { commitments.len() } else { 1 };
        if final_openings.leaves.len() != self.config.final_queries * leaves_per_query {
            return Err(WhirVerifierError::IncorrectShape("final query count".into()));
        }
        let g_final = EF::two_adic_generator(prev_domain_log);
        let last_ff = *folds.last().unwrap();
        let last_randomness = &all_fr[all_fr.len() - last_ff..];
        let mut final_indices = Vec::with_capacity(self.config.final_queries);
        for q in 0..self.config.final_queries {
            let idx = challenger.sample_bits(prev_domain_log) & final_mask;
            final_indices.push(idx);
            let virt_leaf: Vec<EF> = if prev_round0 {
                let mut virt_leaf = alloc::vec![EF::ZERO; 1usize << last_ff];
                for (ri, commitment) in commitments.iter().enumerate() {
                    let leaf = &final_openings.leaves[q * leaves_per_query + ri];
                    let stripe_count = round_stripe_counts[ri];
                    let dims: Vec<p3_matrix::Dimensions> = (0..stripe_count)
                        .map(|_| p3_matrix::Dimensions {
                            width: 1usize << last_ff,
                            height: 1usize << prev_domain_log,
                        })
                        .collect();
                    let opened = p3_commit::BatchOpeningRef {
                        opened_values: &leaf.values,
                        opening_proof: &leaf.proof,
                    };
                    self.mmcs
                        .verify_batch(commitment, &dims, idx, opened)
                        .map_err(|_| WhirVerifierError::IncorrectShape("final merkle".into()))?;
                    for (row, &lp) in leaf.values.iter().zip(&lambda_powers_per_round[ri]) {
                        for (v, &s) in virt_leaf.iter_mut().zip(row.iter()) {
                            *v += lp * s;
                        }
                    }
                }
                virt_leaf
            } else {
                let leaf = &final_openings.leaves[q];
                let dims = alloc::vec![p3_matrix::Dimensions {
                    width: (1usize << last_ff) * EF::DIMENSION,
                    height: 1usize << prev_domain_log,
                }];
                let opened = p3_commit::BatchOpeningRef {
                    opened_values: &leaf.values,
                    opening_proof: &leaf.proof,
                };
                self.mmcs
                    .verify_batch(
                        whir.round_commitments
                            .get(num_rounds - 2)
                            .ok_or_else(|| shape("final commitment"))?,
                        &dims,
                        idx,
                        opened,
                    )
                    .map_err(|_| WhirVerifierError::IncorrectShape("final merkle".into()))?;
                leaf.values[0]
                    .chunks_exact(EF::DIMENSION)
                    .map(|c| EF::from_basis_coefficients_iter(c.iter().copied()).unwrap())
                    .collect()
            };
            let folded = Mle::from_row_major(RowMajorMatrix::new(virt_leaf, 1))
                .eval_at::<EF>(last_randomness)[0];
            let expected = mono_eval_lsb(
                &whir.final_poly,
                &map_to_pow_lsb(g_final.exp_u64(idx as u64), final_log),
            );
            if folded != expected {
                return Err(WhirVerifierError::TerminalMismatch);
            }
        }
        note_query_indices(&final_indices);

        let final_mle = Mle::from_row_major(RowMajorMatrix::new(whir.final_poly.clone(), 1));
        let mut total = EF::ZERO;
        for c in &constraints {
            match c {
                C::Lagrange { point: p, coeff, vars } => {
                    let k = vars - final_log;
                    let eq_part = Self::lagrange_eq(&p[..k], &all_fr[(n - vars)..(n - vars) + k]);
                    let f_part = final_mle.eval_at::<EF>(&p[k..])[0];
                    total += *coeff * eq_part * f_part;
                }
                C::Monomial { point: p, coeff, vars } => {
                    let k = vars - final_log;
                    let fold_part =
                        Self::monomial_fold(&p[..k], &all_fr[(n - vars)..(n - vars) + k]);
                    let f_part = mono_eval_lsb(&whir.final_poly, &p[k..]);
                    total += *coeff * fold_part * f_part;
                }
            }
        }
        if total != claim {
            return Err(WhirVerifierError::TerminalMismatch);
        }
        Ok(())
    }
}
