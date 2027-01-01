//! WHIR full prover: the query phase + proof assembly.
//!
//! `prove` runs the complete WHIR prover and assembles a [`WhirProof`]: it does
//! everything the folding tower does, plus, per round, the STIR query phase —
//! commit each folded codeword with `2^folding_factor` interleaved rows per
//! Merkle leaf, sample `num_queries` indices into the previous codeword's
//! domain, open those leaves, and fold each opened coset at the round's folding
//! randomness to a `stir_value` — and grinds the real per-round / query PoW.
//! The stir constraints join the sumcheck the same way the OOD constraints do
//! (`stir_value = f(stir_point)`), preserving the tower's `claim = Σ weight·f`.
//!
//! This prover does the whole WHIR work profile:
//! encode + commit + re-encode + re-commit + OOD + query opens + PoW, at the
//! real query counts and grinding bits.  No verifier consumes this flat
//! commitment; the STIR-authenticated scheme with a verifier is the
//! interleaved one ([`crate::whir::interleaved`]).  The stir-point sumcheck
//! arithmetic a verifier adds does not change prover cost.

use alloc::sync::Arc;
use alloc::vec::Vec;

use p3_challenger::{CanObserve, FieldChallenger, GrindingChallenger};
use p3_commit::Mmcs;
use p3_dft::TwoAdicSubgroupDft;
use p3_field::{ExtensionField, PrimeField64, TwoAdicField};
use p3_matrix::dense::RowMajorMatrix;

use crate::whir::code::codeword_from_ef;
use crate::whir::encoder::DftEncoder;
use crate::whir::merkle::{LeafOpening, MerkleOpening};
use crate::whir::mle::Mle;
use crate::whir::proof::{ProofOfWork, SumcheckPoly, WhirProof};
use crate::whir::prover::WhirProver;
use crate::whir::sumcheck::{batched_eq_weight, WhirFolder};

/// Reinterpret one opened Merkle leaf (`2^ff` interleaved rows) as `2^ff` EF
/// values, then fold that sub-hypercube at `folding_randomness` — the
/// `stir_value`.  `base` selects the round-0 layout (rows are single base-field
/// elements) versus later rounds (rows are `EF::DIMENSION` base elements each).
fn coset_stir_value<F, EF>(leaf: &[F], ff: usize, base: bool, folding_randomness: &[EF]) -> EF
where
    F: TwoAdicField,
    EF: ExtensionField<F> + TwoAdicField,
{
    let coset: Vec<EF> = if base {
        leaf.iter().map(|&v| EF::from(v)).collect()
    } else {
        leaf.chunks_exact(EF::DIMENSION)
            .map(|c| EF::from_basis_coefficients_iter(c.iter().copied()).unwrap())
            .collect()
    };
    debug_assert_eq!(coset.len(), 1usize << ff);
    Mle::from_row_major(RowMajorMatrix::new(coset, 1)).eval_at::<EF>(folding_randomness)[0]
}

impl<F, EF, MT, D> WhirProver<F, EF, MT, D>
where
    F: TwoAdicField + PrimeField64,
    EF: ExtensionField<F> + TwoAdicField,
    MT: Mmcs<F, Commitment: Clone, ProverData<RowMajorMatrix<F>>: 'static>,
    D: TwoAdicSubgroupDft<F>,
{
    /// Run the full WHIR prover and assemble a [`WhirProof`].
    pub fn prove<EFDft, Challenger>(
        &self,
        ef_dft: Arc<EFDft>,
        challenger: &mut Challenger,
        mle: Arc<Mle<F>>,
        point: Vec<EF>,
        eval: EF,
    ) -> WhirProof<F, EF, MT>
    where
        EFDft: TwoAdicSubgroupDft<EF>,
        Challenger: FieldChallenger<F>
            + GrindingChallenger<Witness = F>
            + Clone
            + Sync
            + CanObserve<MT::Commitment>
            + 'static,
    {
        let n = mle.num_variables() as usize;
        let ff = self.config.round_parameters[0].folding_factor;
        let num_rounds = self.config.round_parameters.len();

        let start_cw = self.encoder.encode_batch(alloc::vec![Arc::clone(&mle)]);
        let start_values = crate::whir::code::take_codeword_values(start_cw);
        let start_rows = start_values.len();
        let start_leaves = RowMajorMatrix::new(start_values, 1usize << ff);
        let (start_commit, start_data) = self.mmcs.commit(alloc::vec![start_leaves]);
        challenger.observe(start_commit.clone());
        let mut start_ood_points = Vec::with_capacity(self.config.starting_ood_samples);
        let mut start_ood_answers = Vec::with_capacity(self.config.starting_ood_samples);
        // All the points are drawn before any answer is absorbed.
        for _ in 0..self.config.starting_ood_samples {
            let pt: Vec<EF> = (0..n).map(|_| challenger.sample_algebra_element()).collect();
            start_ood_points.push(pt);
        }
        for pt in &start_ood_points {
            let ans = mle.eval_at::<EF>(pt)[0];
            challenger.observe_algebra_element(ans);
            start_ood_answers.push(ans);
        }

        let batch: EF = challenger.sample_algebra_element();
        let mut claimed_sum = eval;
        let mut coeff = batch;
        for &a in &start_ood_answers {
            claimed_sum += coeff * a;
            coeff *= batch;
        }
        let mut folder = WhirFolder {
            f_vec: mle.guts().as_slice().iter().map(|&v| EF::from(v)).collect(),
            weight: batched_eq_weight(n, &point, &start_ood_points, batch),
            claimed_sum,
        };

        let mut prev_domain_log = start_rows.trailing_zeros() as usize;
        let mut prev_base = true;
        let mut prev_data = start_data;

        let mut round_sumcheck_polys: Vec<Vec<SumcheckPoly<EF>>> = Vec::new();
        let mut round_ood_answers: Vec<Vec<EF>> = Vec::new();
        let mut round_commitments: Vec<MT::Commitment> = Vec::new();
        let mut round_query_openings: Vec<MerkleOpening<F, MT>> = Vec::new();
        let mut folding_pow: Vec<ProofOfWork<F>> = Vec::new();

        for (r, round_cfg) in self.config.round_parameters.iter().enumerate() {
            let mut this_round_randomness = Vec::new();
            let polys = folder.fold_variables::<F, _>(
                round_cfg.folding_factor,
                &round_cfg.pow_bits,
                challenger,
                &mut this_round_randomness,
            );
            round_sumcheck_polys.push(polys.iter().map(|(p, _)| p.clone()).collect());
            for (_, pow) in &polys {
                folding_pow.push(pow.clone());
            }

            if r + 1 == num_rounds {
                break;
            }

            let folded_mle =
                Arc::new(Mle::<EF>::from_row_major(RowMajorMatrix::new(folder.f_vec.clone(), 1)));
            let ef_encoder = DftEncoder::<EF, _>::new(round_cfg.log_inv_rate, Arc::clone(&ef_dft));
            let ef_cw = ef_encoder.encode_batch(alloc::vec![folded_mle]);
            let base_cw = codeword_from_ef::<F, EF>(crate::whir::code::take_codeword_values(ef_cw));
            let leaf_w = (1usize << ff) * EF::DIMENSION;
            let leaves = RowMajorMatrix::new(base_cw.data.values, leaf_w);
            let (commitment, prover_data) = self.mmcs.commit(alloc::vec![leaves]);
            challenger.observe(commitment.clone());
            round_commitments.push(commitment);

            let rem = folder.f_vec.len().trailing_zeros() as usize;
            let folded = Mle::<EF>::from_row_major(RowMajorMatrix::new(folder.f_vec.clone(), 1));
            let mut ood_points = Vec::with_capacity(round_cfg.ood_samples);
            let mut ood_answers = Vec::with_capacity(round_cfg.ood_samples);
            // All the points are drawn before any answer is absorbed.
            for _ in 0..round_cfg.ood_samples {
                let pt: Vec<EF> = (0..rem).map(|_| challenger.sample_algebra_element()).collect();
                ood_points.push(pt);
            }
            for pt in &ood_points {
                let ans = folded.eval_at::<EF>(pt)[0];
                challenger.observe_algebra_element(ans);
                ood_answers.push(ans);
            }
            round_ood_answers.push(ood_answers.clone());

            folding_pow.push(ProofOfWork(crate::whir::grind::accelerated_grind(
                challenger,
                round_cfg.queries_pow_bits,
            )));
            let mask = (1usize << prev_domain_log) - 1;
            let indices: Vec<usize> = (0..round_cfg.num_queries)
                .map(|_| challenger.sample_bits(prev_domain_log) & mask)
                .collect();

            let mut leaves_open = Vec::with_capacity(indices.len());
            let mut stir_values = Vec::with_capacity(indices.len());
            for &idx in &indices {
                let leaf_idx = idx >> ff;
                let opening = self.mmcs.open_batch(leaf_idx, &prev_data);
                let leaf = &opening.opened_values[0];
                stir_values.push(coset_stir_value::<F, EF>(
                    leaf,
                    ff,
                    prev_base,
                    &this_round_randomness,
                ));
                leaves_open.push(LeafOpening {
                    values: opening.opened_values,
                    proof: opening.opening_proof,
                });
            }
            round_query_openings.push(MerkleOpening { leaves: leaves_open });

            let round_batch: EF = challenger.sample_algebra_element();
            folder.add_ood_constraints(&ood_points, &ood_answers, round_batch);
            let mut c = round_batch;
            for &sv in &stir_values {
                folder.claimed_sum += c * sv;
                c *= round_batch;
            }

            prev_domain_log = rem + round_cfg.log_inv_rate;
            prev_base = false;
            prev_data = prover_data;
        }

        let final_poly = folder.f_vec.clone();
        let final_pow = ProofOfWork(crate::whir::grind::accelerated_grind(
            challenger,
            self.config.final_pow_bits,
        ));
        let final_mask = (1usize << prev_domain_log) - 1;
        let mut final_leaves = Vec::with_capacity(self.config.final_queries);
        for _ in 0..self.config.final_queries {
            let idx = (challenger.sample_bits(prev_domain_log) & final_mask) >> ff;
            let opening = self.mmcs.open_batch(idx, &prev_data);
            final_leaves
                .push(LeafOpening { values: opening.opened_values, proof: opening.opening_proof });
        }
        round_query_openings.push(MerkleOpening { leaves: final_leaves });

        let final_sumcheck_polys: Vec<SumcheckPoly<EF>> =
            round_sumcheck_polys.pop().unwrap_or_default();

        WhirProof {
            round_sumcheck_polys,
            round_ood_answers,
            round_commitments,
            round_query_openings,
            final_poly,
            final_sumcheck_polys,
            folding_pow,
            final_pow,
        }
    }
}
