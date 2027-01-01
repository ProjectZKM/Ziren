//! The hiding WHIR opening of the zk compress ring in the circuit: the
//! steps, transcript and checks of
//! [`zkm_pcs::whir::zk::verify_zk_whir_rounds`].
//!
//! Only the weights on the oracles' auxiliary blocks are kept differently.
//! The native verifier holds them as dense tables, and each query of a
//! round adds `c·x^e` along a whole block of the next stage.  The circuit
//! keeps such an addition as a geometric run and folds it in closed form,
//! `Σ_b x^b·eq(γ, b) = Π_j (1 − γ_j + γ_j·x^{2^j})`, a few products per
//! folded row instead of one per entry.  An out-of-domain sample's
//! `eq(p, ·)` folds the same way, to `eq(p_low, γ)·eq(p_high, ·)`, and the
//! stage's own mask weights fold to `1` and `Σ_j γ_j`.

use p3_field::{PrimeCharacteristicRing, TwoAdicField};
use zkm_pcs::whir::config::WhirConfig;
use zkm_pcs::whir::zk::{region_cells, zk_stages, ZkStage, INPUT_MASK_ROWS, ZK_MASK_COORDS};
use zkm_pcs::zk_mask::{ZkCellLayout, JAGGED_MASK_DEGREE, ZK_MASK_MAX_VARS};
use zkm_pcs::{InnerChallenge, InnerVal};
use zkm_recursion_compiler::ir::{Builder, Config, Ext, Felt, SymbolicExt};

use super::cells::{basis, mask_claim_weights, JaggedMaskClaimVariable, ZkCellClaimVariable, DIM};
use crate::challenger::{CanObserveVariable, FieldChallengerVariable};
use crate::hash::FieldHasherVariable;
use crate::logup_gkr::{evaluate_mle_ext, observe_ext_element};
use crate::whir_circuit::{exp_bits_lsb, merkle_bind_leaf, RecursiveStackedWhirProof};
use crate::CircuitConfig;

type ExtVar<C> = Ext<<C as Config>::F, <C as Config>::EF>;

/// The host-value mirror of a zk opening: the final queries' leaves carry
/// the mask row's value after the folded row's.
pub fn host_zk_whir_to_recursive(
    proof: &zkm_pcs::whir::stacked::StackedWhirProof<
        InnerVal,
        InnerChallenge,
        zkm_pcs::jagged_pcs::JaggedMmcs,
    >,
) -> RecursiveStackedWhirProof<InnerVal, InnerChallenge, [InnerVal; 8]> {
    crate::whir_circuit::lift_stacked_whir(proof, 2)
}

/// `eq(point, ·)` over `2^{point.len()}` entries, bit `j` of the index the
/// variable `j`.
fn eq_table<C: CircuitConfig>(builder: &mut Builder<C>, point: &[ExtVar<C>]) -> Vec<ExtVar<C>> {
    let mut table: Vec<ExtVar<C>> = vec![builder.constant(C::EF::ONE)];
    for &z in point {
        let hi: Vec<ExtVar<C>> = table.iter().map(|&lo| builder.eval(lo * z)).collect();
        let mut lo: Vec<ExtVar<C>> =
            table.iter().zip(&hi).map(|(&l, &h)| builder.eval(l - h)).collect();
        lo.extend(hi);
        table = lo;
    }
    table
}

/// `x^e` for a constant `e`.
fn pow_const<C: CircuitConfig>(builder: &mut Builder<C>, x: ExtVar<C>, e: u64) -> ExtVar<C> {
    let mut result: ExtVar<C> = builder.constant(C::EF::ONE);
    for bit in (0..u64::BITS - e.leading_zeros()).rev() {
        result = builder.eval(result * result);
        if (e >> bit) & 1 == 1 {
            result = builder.eval(result * x);
        }
    }
    result
}

/// The polynomial with `coefficients` at `x`.
fn horner<C: CircuitConfig>(
    builder: &mut Builder<C>,
    coefficients: &[ExtVar<C>],
    x: ExtVar<C>,
) -> ExtVar<C> {
    let mut acc: ExtVar<C> = builder.constant(C::EF::ZERO);
    for &c in coefficients.iter().rev() {
        acc = builder.eval(acc * x + c);
    }
    acc
}

/// `coefficient·x^{exponent + t}` on entry `start + t` for `t < len`.
struct Run<C: CircuitConfig> {
    start: usize,
    len: usize,
    coefficient: ExtVar<C>,
    x: ExtVar<C>,
    exponent: u64,
}

/// The weights one stage puts on its auxiliary block before it scales them
/// by its challenge `ε` and adds its own mask weights.
struct AuxWeights<C: CircuitConfig> {
    /// One weight on one entry.
    entries: Vec<(usize, ExtVar<C>)>,
    /// `(o, w)`: the weights `w·e_ℓ` on the `DIM` entries from `o`, which
    /// may run into the next row.
    cells: Vec<(usize, ExtVar<C>)>,
    /// `(c, p)`: `c·eq(p, i)` on every entry `i`.
    eqs: Vec<(ExtVar<C>, Vec<ExtVar<C>>)>,
    runs: Vec<Run<C>>,
}

impl<C: CircuitConfig<F = InnerVal, EF = InnerChallenge>> AuxWeights<C> {
    fn new() -> Self {
        Self { entries: Vec::new(), cells: Vec::new(), eqs: Vec::new(), runs: Vec::new() }
    }

    /// The weights folded over the low `gamma.len()` bits of the entry
    /// index, `rows` rows, as `fold_low_bits` folds the dense table.
    fn fold(
        &self,
        builder: &mut Builder<C>,
        gamma: &[ExtVar<C>],
        rows: usize,
    ) -> Vec<Option<ExtVar<C>>> {
        let k = gamma.len();
        let w = 1usize << k;
        let eq = eq_table(builder, gamma);
        let mut out: Vec<Option<ExtVar<C>>> = vec![None; rows];
        fn add<C: CircuitConfig>(
            builder: &mut Builder<C>,
            out: &mut [Option<ExtVar<C>>],
            row: usize,
            term: SymbolicExt<C::F, C::EF>,
        ) {
            assert!(row < out.len(), "a weight beyond the auxiliary block");
            out[row] = Some(match out[row] {
                Some(acc) => builder.eval(SymbolicExt::from(acc) + term),
                None => builder.eval(term),
            });
        }

        for &(i, v) in &self.entries {
            add(builder, &mut out, i / w, SymbolicExt::from(v) * eq[i % w]);
        }

        if !self.cells.is_empty() {
            assert!(DIM <= w, "an extension cell wider than a row");
            let basis = basis();
            let mut factors: Vec<Option<[Option<ExtVar<C>>; 2]>> = vec![None; w];
            for &(o, v) in &self.cells {
                let phase = o % w;
                let pair = match factors[phase] {
                    Some(pair) => pair,
                    None => {
                        let mut sums = [SymbolicExt::<C::F, C::EF>::ZERO; 2];
                        let mut used = [false; 2];
                        for (l, &e) in basis.iter().enumerate() {
                            let at = phase + l;
                            sums[at / w] += SymbolicExt::from(eq[at % w]) * e;
                            used[at / w] = true;
                        }
                        let pair = [0, 1].map(|h| used[h].then(|| builder.eval(sums[h])));
                        factors[phase] = Some(pair);
                        pair
                    }
                };
                for (h, factor) in pair.into_iter().enumerate() {
                    if let Some(factor) = factor {
                        add(builder, &mut out, o / w + h, SymbolicExt::from(v) * factor);
                    }
                }
            }
        }

        for (c, p) in &self.eqs {
            assert!(p.len() >= k, "an out-of-domain point shorter than the fold");
            let mut low = SymbolicExt::<C::F, C::EF>::from(*c);
            for (&pj, &gj) in p[..k].iter().zip(gamma) {
                let (pj, gj) = (SymbolicExt::from(pj), SymbolicExt::from(gj));
                low *= pj * gj
                    + (SymbolicExt::<C::F, C::EF>::ONE - pj)
                        * (SymbolicExt::<C::F, C::EF>::ONE - gj);
            }
            let low: ExtVar<C> = builder.eval(low);
            let high = eq_table(builder, &p[k..]);
            assert!(high.len() >= rows, "an out-of-domain point shorter than the block");
            for (r, &h) in high.iter().take(rows).enumerate() {
                add(builder, &mut out, r, SymbolicExt::from(low) * h);
            }
        }

        for run in &self.runs {
            let mut x_pow = run.x;
            let mut sum_factor: ExtVar<C> = builder.constant(C::EF::ONE);
            for &g in gamma {
                sum_factor = builder.eval(
                    SymbolicExt::from(sum_factor)
                        * (SymbolicExt::<C::F, C::EF>::ONE - g + SymbolicExt::from(g) * x_pow),
                );
                x_pow = builder.eval(x_pow * x_pow);
            }
            let x_w = x_pow;
            let start_power = pow_const(builder, run.x, run.exponent);
            let mut p: ExtVar<C> = builder.eval(run.coefficient * start_power);
            let end = run.start + run.len;
            let mut i = run.start;
            while i < end && !i.is_multiple_of(w) {
                add(builder, &mut out, i / w, SymbolicExt::from(p) * eq[i % w]);
                p = builder.eval(p * run.x);
                i += 1;
            }
            while i + w <= end {
                add(builder, &mut out, i / w, SymbolicExt::from(p) * sum_factor);
                p = builder.eval(p * x_w);
                i += w;
            }
            while i < end {
                add(builder, &mut out, i / w, SymbolicExt::from(p) * eq[i % w]);
                p = builder.eval(p * run.x);
                i += 1;
            }
        }
        out
    }
}

/// A stage's own mask weights folded with `gamma`: on mask coordinate `e`
/// the weight `1` (`e = 0`) or `popcount(b)` (`e = 1`) on row `b` folds to
/// `Σ_b eq(γ, b) = 1` or `Σ_b popcount(b)·eq(γ, b) = Σ_j γ_j`; on the input
/// oracle coordinate `e` spans `DIM` rows, weighed by the basis.
fn folded_mask_weights<C: CircuitConfig<F = InnerVal, EF = InnerChallenge>>(
    builder: &mut Builder<C>,
    gamma: &[ExtVar<C>],
    input: bool,
) -> Vec<(usize, SymbolicExt<C::F, C::EF>)> {
    let mut gamma_sum = SymbolicExt::<C::F, C::EF>::ZERO;
    for &g in gamma {
        gamma_sum += g;
    }
    let gamma_sum: ExtVar<C> = builder.eval(gamma_sum);
    let coordinate = |e: usize| -> SymbolicExt<C::F, C::EF> {
        if e == 0 {
            SymbolicExt::ONE
        } else {
            SymbolicExt::from(gamma_sum)
        }
    };
    let mut weights = Vec::new();
    for e in 0..ZK_MASK_COORDS {
        if input {
            for (u, &b) in basis().iter().enumerate() {
                weights.push((e * DIM + u, coordinate(e) * b));
            }
        } else {
            weights.push((e, coordinate(e)));
        }
    }
    weights
}

/// A deferred constraint on the last oracle's main block.
enum MainConstraint<C: CircuitConfig> {
    /// `eq(point, ·)` over `vars` variables.
    Lagrange { point: Vec<ExtVar<C>>, coefficient: ExtVar<C>, vars: usize },
    /// The monomials of `(x, x^2, x^4, …)` over `vars` variables.
    Monomial { x: ExtVar<C>, coefficient: ExtVar<C>, vars: usize },
}

/// The in-circuit verifier of a zk opening under `config` at log stacking
/// height `log_stacking_height`.
pub struct RecursiveZkWhirVerifier<HV> {
    pub config: WhirConfig,
    pub log_stacking_height: usize,
    pub _hasher: core::marker::PhantomData<HV>,
}

impl<HV> RecursiveZkWhirVerifier<HV> {
    pub fn new(config: WhirConfig, log_stacking_height: usize) -> Self {
        Self { config, log_stacking_height, _hasher: core::marker::PhantomData }
    }

    /// Verify a zk opening of `commitments` (one per round, `round_areas`
    /// cells each) at `point` against `evaluation_claim`, with the shard's
    /// claims on the mask region and the jagged reduction's mask claim when
    /// `masks` is set: [`zkm_pcs::whir::zk::verify_zk_whir_rounds`] in the
    /// circuit.  The shapes are compile-time constants; a proof of another
    /// shape fails to compile, not to verify.
    #[allow(clippy::too_many_arguments)]
    pub fn verify<C, FC>(
        &self,
        builder: &mut Builder<C>,
        commitments: &[HV::DigestVariable],
        round_areas: &[usize],
        point: &[ExtVar<C>],
        proof: &RecursiveStackedWhirProof<Felt<C::F>, ExtVar<C>, HV::DigestVariable>,
        evaluation_claim: ExtVar<C>,
        masks: Option<(&[ZkCellClaimVariable<C>], JaggedMaskClaimVariable<C>)>,
        challenger: &mut FC,
    ) where
        C: CircuitConfig<F = InnerVal, EF = InnerChallenge>,
        FC: FieldChallengerVariable<C, C::Bit> + CanObserveVariable<C, HV::DigestVariable>,
        HV: FieldHasherVariable<C>,
    {
        let config = &self.config;
        let lsh = self.log_stacking_height;
        assert!(point.len() >= lsh, "zk opening: point shorter than a stripe");
        let (sp, bp) = point.split_at(lsh);
        assert_eq!(commitments.len(), round_areas.len(), "zk opening: one commitment per round");
        assert!(!round_areas.is_empty(), "zk opening: no rounds");
        let covered: Vec<usize> = round_areas
            .iter()
            .map(|&area| {
                assert!(
                    area > 0 && area.is_multiple_of(1usize << lsh),
                    "zk opening: area alignment"
                );
                area >> lsh
            })
            .collect();
        assert!(
            covered.iter().sum::<usize>() <= 1usize << bp.len(),
            "zk opening: more stripes than batch points"
        );
        let n = config.round_parameters.len();
        let folds: Vec<usize> =
            config.round_parameters.iter().map(|rp| rp.folding_factor).collect();
        assert!(
            n >= 2 && folds.iter().sum::<usize>() <= lsh && config.starting_ood_samples == 0,
            "zk opening: schedule"
        );
        let stages: Vec<ZkStage> = zk_stages(config, lsh);
        assert_eq!(proof.round_commitments.len(), n - 1, "zk opening: round commitments");
        assert_eq!(proof.round_ood_answers.len(), n - 1, "zk opening: round ood answers");
        assert_eq!(proof.round_sumcheck_polys.len(), n - 1, "zk opening: round messages");
        assert_eq!(proof.round_query_openings.len(), n, "zk opening: query openings");
        assert_eq!(proof.final_sumcheck_polys.len(), folds[n - 1], "zk opening: final messages");
        assert_eq!(
            proof.folding_pow.len(),
            folds.iter().sum::<usize>() + n - 1,
            "zk opening: grinding witnesses"
        );
        assert_eq!(
            proof.final_poly.len(),
            stages[n - 1].coefficients(),
            "zk opening: disclosed polynomial"
        );
        assert!(
            proof.batch_evaluations.len() == 1 && proof.batch_evaluations[0].len() == n + 1,
            "zk opening: mask sums"
        );
        let sent = &proof.batch_evaluations[0];
        builder.assert_felt_eq(proof.batch_grinding_witness, C::F::ZERO);

        let eq_bp = eq_table(builder, bp);
        let mut coefficients: Vec<&[ExtVar<C>]> = Vec::with_capacity(covered.len());
        let mut j = 0usize;
        for &c in &covered {
            coefficients.push(&eq_bp[j..j + c]);
            j += c;
        }
        let main_round = covered.len() - 1;
        let last_coefficient = coefficients[main_round][covered[main_round] - 1];
        builder.assert_ext_ne(last_coefficient, C::F::ZERO);
        let input = stages[0];
        let one: ExtVar<C> = builder.constant(C::EF::ONE);

        let mu = challenger.sample_ext(builder);
        let mut target: ExtVar<C> = evaluation_claim;
        let mut aux = AuxWeights::<C>::new();
        let mut main_coefficient = one;
        if let Some((claims, jagged)) = masks {
            assert!(point.len() <= ZK_MASK_MAX_VARS, "zk opening: mask point");
            main_coefficient = jagged.weight;
            let region = region_cells(lsh);
            let cells_at = INPUT_MASK_ROWS * input.width;
            let mut power = mu;
            for c in claims {
                target = builder.eval(target + power * last_coefficient * c.value);
                for &(o, w) in &c.weights {
                    assert!(o + DIM <= region, "a claim on a cell outside the mask region");
                    let weight: ExtVar<C> = builder.eval(power * w);
                    aux.cells.push((cells_at + o, weight));
                }
                power = builder.eval(power * mu);
            }
            let jagged_scale: ExtVar<C> =
                builder.eval(jagged.rho * jagged.scale / last_coefficient);
            let jagged_offset = ZkCellLayout::new(DIM, &[]).jagged;
            for (o, w) in
                mask_claim_weights(builder, jagged_offset, JAGGED_MASK_DEGREE, point, jagged_scale)
            {
                aux.cells.push((cells_at + o, w));
            }
        }
        let mut constraints: Vec<MainConstraint<C>> = vec![MainConstraint::Lagrange {
            point: sp.to_vec(),
            coefficient: main_coefficient,
            vars: lsh,
        }];

        let mut all_fr: Vec<ExtVar<C>> = Vec::with_capacity(lsh);
        let mut pow_flat = 0usize;
        let mut claim: ExtVar<C> = builder.constant(C::EF::ZERO);
        let mut gamma: Vec<ExtVar<C>> = Vec::new();
        let mut folded_aux: Vec<ExtVar<C>> = Vec::new();
        for s in 0..n {
            let stage = stages[s];
            let round_cfg = &config.round_parameters[s];
            let mu_tilde = sent[s];
            observe_ext_element::<C, FC>(builder, challenger, mu_tilde);
            let eps = challenger.sample_ext(builder);
            for c in constraints.iter_mut() {
                match c {
                    MainConstraint::Lagrange { coefficient, .. }
                    | MainConstraint::Monomial { coefficient, .. } => {
                        *coefficient = builder.eval(*coefficient * eps);
                    }
                }
            }
            claim = builder.eval(mu_tilde + eps * target);

            let msgs: &[[ExtVar<C>; 3]] = if s + 1 == n {
                &proof.final_sumcheck_polys
            } else {
                &proof.round_sumcheck_polys[s]
            };
            assert_eq!(msgs.len(), round_cfg.folding_factor, "zk opening: round messages");
            gamma = Vec::with_capacity(round_cfg.folding_factor);
            for (var, poly) in msgs.iter().enumerate() {
                let [c0, c1, c2] = *poly;
                builder.assert_ext_eq(SymbolicExt::from(c0) + c0 + c1 + c2, claim);
                observe_ext_element::<C, FC>(builder, challenger, c0);
                observe_ext_element::<C, FC>(builder, challenger, c1);
                observe_ext_element::<C, FC>(builder, challenger, c2);
                let pow = proof.folding_pow[pow_flat];
                pow_flat += 1;
                challenger.check_witness(
                    builder,
                    round_cfg.pow_bits.get(var).copied().unwrap_or(0),
                    pow,
                );
                let r = challenger.sample_ext(builder);
                claim = builder.eval(SymbolicExt::from(c0) + c1 * r + c2 * r * r);
                all_fr.push(r);
                gamma.push(r);
            }

            let contributions = aux.fold(builder, &gamma, stage.aux);
            let mut folded: Vec<SymbolicExt<C::F, C::EF>> = contributions
                .into_iter()
                .map(|v| v.map_or(SymbolicExt::ZERO, |v| SymbolicExt::from(v) * eps))
                .collect();
            for (row, weight) in folded_mask_weights(builder, &gamma, s == 0) {
                folded[row] += weight;
            }
            folded_aux = folded.into_iter().map(|v| builder.eval(v)).collect();
            if s + 1 == n {
                break;
            }

            let next = stages[s + 1];
            challenger.observe(builder, proof.round_commitments[s]);
            let ood_answers = &proof.round_ood_answers[s];
            assert_eq!(ood_answers.len(), round_cfg.ood_samples, "zk opening: ood count");
            let mut ood_points: Vec<(Vec<ExtVar<C>>, Vec<ExtVar<C>>)> =
                Vec::with_capacity(ood_answers.len());
            // All the points are drawn before any answer is absorbed.
            for _ in 0..ood_answers.len() {
                let pt: Vec<ExtVar<C>> =
                    (0..next.main_vars()).map(|_| challenger.sample_ext(builder)).collect();
                let pt_aux: Vec<ExtVar<C>> =
                    (0..next.aux_vars()).map(|_| challenger.sample_ext(builder)).collect();
                ood_points.push((pt, pt_aux));
            }
            for &answer in ood_answers {
                observe_ext_element::<C, FC>(builder, challenger, answer);
            }

            let query_pow = proof.folding_pow[pow_flat];
            pow_flat += 1;
            challenger.check_witness(builder, round_cfg.queries_pow_bits, query_pow);
            let index_bits: Vec<Vec<C::Bit>> = (0..round_cfg.num_queries)
                .map(|_| challenger.sample_bits(builder, stage.domain_log))
                .collect();
            let openings = &proof.round_query_openings[s];
            let leaves_per_query = if s == 0 { commitments.len() } else { 1 };
            assert_eq!(
                openings.leaves.len(),
                index_bits.len() * leaves_per_query,
                "zk opening: query openings"
            );
            let generator = C::F::two_adic_generator(stage.domain_log);
            let mut stir: Vec<(ExtVar<C>, ExtVar<C>)> = Vec::with_capacity(index_bits.len());
            for (qi, bits) in index_bits.iter().enumerate() {
                let row: Vec<ExtVar<C>> = if s == 0 {
                    let mut row = vec![SymbolicExt::<C::F, C::EF>::ZERO; input.width];
                    for (ri, commitment) in commitments.iter().enumerate() {
                        let leaf = &openings.leaves[qi * leaves_per_query + ri];
                        assert_eq!(leaf.values.len(), covered[ri], "zk opening: stripe rows");
                        let felts: Vec<Felt<C::F>> =
                            leaf.values.iter().flatten().copied().collect();
                        merkle_bind_leaf::<C, HV>(builder, &felts, &leaf.path, bits, commitment);
                        for (values, &g) in leaf.values.iter().zip(coefficients[ri]) {
                            assert_eq!(values.len(), input.width, "zk opening: stripe row width");
                            for (acc, &x) in row.iter_mut().zip(values) {
                                *acc += SymbolicExt::from(g) * x;
                            }
                        }
                    }
                    row.into_iter().map(|v| builder.eval(v)).collect()
                } else {
                    self.folded_leaf::<C>(
                        builder,
                        &openings.leaves[qi],
                        &proof.round_commitments[s - 1],
                        bits,
                        &stage,
                        false,
                    )
                    .0
                };
                let x_felt = exp_bits_lsb::<C>(builder, generator, bits);
                let x: ExtVar<C> = builder.eval(SymbolicExt::from(x_felt));
                stir.push((x, evaluate_mle_ext::<C>(builder, &row, &gamma)));
            }

            let rho = challenger.sample_ext(builder);
            target = claim;
            let mut next_aux = AuxWeights::<C>::new();
            let carried = next.carried_offset();
            for (i, &v) in folded_aux.iter().enumerate() {
                next_aux.entries.push((carried + i, v));
            }
            let mut c = rho;
            for ((pt, pt_aux), &answer) in ood_points.into_iter().zip(ood_answers) {
                target = builder.eval(target + c * answer);
                next_aux.eqs.push((c, pt_aux));
                constraints.push(MainConstraint::Lagrange {
                    point: pt,
                    coefficient: c,
                    vars: next.main_vars(),
                });
                c = builder.eval(c * rho);
            }
            for (x, value) in stir {
                target = builder.eval(target + c * value);
                next_aux.runs.push(Run {
                    start: carried,
                    len: stage.aux,
                    coefficient: c,
                    x,
                    exponent: (stage.seeds + stage.main) as u64,
                });
                next_aux.runs.push(Run {
                    start: carried + stage.aux,
                    len: next.carried - stage.aux,
                    coefficient: c,
                    x,
                    exponent: 0,
                });
                let x_seeds = pow_const(builder, x, stage.seeds as u64);
                let coefficient: ExtVar<C> = builder.eval(c * x_seeds);
                constraints.push(MainConstraint::Monomial {
                    x,
                    coefficient,
                    vars: next.main_vars(),
                });
                c = builder.eval(c * rho);
            }
            aux = next_aux;
        }

        let last = stages[n - 1];
        let mu_star = sent[n];
        observe_ext_element::<C, FC>(builder, challenger, mu_star);
        let gamma_star = challenger.sample_ext(builder);
        let disclosed = &proof.final_poly;
        for &d in disclosed {
            observe_ext_element::<C, FC>(builder, challenger, d);
        }
        challenger.check_witness(builder, config.final_pow_bits, proof.final_pow);
        let final_openings = &proof.round_query_openings[n - 1];
        assert_eq!(final_openings.leaves.len(), config.final_queries, "zk opening: final queries");
        let generator = C::F::two_adic_generator(last.domain_log);
        for leaf in &final_openings.leaves {
            let bits = challenger.sample_bits(builder, last.domain_log);
            let (row, g) = self.folded_leaf::<C>(
                builder,
                leaf,
                &proof.round_commitments[n - 2],
                &bits,
                &last,
                true,
            );
            let x_felt = exp_bits_lsb::<C>(builder, generator, &bits);
            let x: ExtVar<C> = builder.eval(SymbolicExt::from(x_felt));
            let value = horner(builder, disclosed, x);
            let folded = evaluate_mle_ext::<C>(builder, &row, &gamma);
            builder.assert_ext_eq(value, SymbolicExt::from(g) + gamma_star * folded);
        }

        let final_log = last.main_vars() - folds[n - 1];
        let main_block = &disclosed[last.seeds..last.seeds + last.main];
        assert_eq!(main_block.len(), 1usize << final_log, "zk opening: main block");
        let mut total = SymbolicExt::<C::F, C::EF>::ZERO;
        for constraint in &constraints {
            match constraint {
                MainConstraint::Lagrange { point, coefficient, vars } => {
                    let k = vars - final_log;
                    let offset = lsh - vars;
                    let mut factor = SymbolicExt::<C::F, C::EF>::from(*coefficient);
                    for (&p, &r) in point[..k].iter().zip(&all_fr[offset..offset + k]) {
                        let (p, r) = (SymbolicExt::from(p), SymbolicExt::from(r));
                        factor *= p * r
                            + (SymbolicExt::<C::F, C::EF>::ONE - p)
                                * (SymbolicExt::<C::F, C::EF>::ONE - r);
                    }
                    let factor: ExtVar<C> = builder.eval(factor);
                    let value = evaluate_mle_ext::<C>(builder, main_block, &point[k..]);
                    total += SymbolicExt::from(factor) * value;
                }
                MainConstraint::Monomial { x, coefficient, vars } => {
                    let k = vars - final_log;
                    let offset = lsh - vars;
                    let mut factor = SymbolicExt::<C::F, C::EF>::from(*coefficient);
                    let mut p = *x;
                    for &r in &all_fr[offset..offset + k] {
                        factor *= SymbolicExt::<C::F, C::EF>::ONE - r + SymbolicExt::from(r) * p;
                        p = builder.eval(p * p);
                    }
                    let factor: ExtVar<C> = builder.eval(factor);
                    let value = horner(builder, main_block, p);
                    total += SymbolicExt::from(factor) * value;
                }
            }
            let partial: ExtVar<C> = builder.eval(total);
            total = SymbolicExt::from(partial);
        }
        let aux_block = &disclosed[last.seeds + last.main..];
        assert_eq!(aux_block.len(), folded_aux.len(), "zk opening: auxiliary block");
        for (&a, &d) in folded_aux.iter().zip(aux_block) {
            total += SymbolicExt::from(a) * d;
        }
        builder.assert_ext_eq(total, SymbolicExt::from(mu_star) + gamma_star * claim);
    }

    /// Bind a later oracle's leaf at `bits` to `commitment`: the folded
    /// row's `stage.width` values, then on the final queries the mask row's
    /// value.
    fn folded_leaf<C>(
        &self,
        builder: &mut Builder<C>,
        leaf: &crate::whir_circuit::RecursiveWhirLeafOpening<
            Felt<C::F>,
            ExtVar<C>,
            HV::DigestVariable,
        >,
        commitment: &HV::DigestVariable,
        bits: &[C::Bit],
        stage: &ZkStage,
        with_mask: bool,
    ) -> (Vec<ExtVar<C>>, ExtVar<C>)
    where
        C: CircuitConfig<F = InnerVal, EF = InnerChallenge>,
        HV: FieldHasherVariable<C>,
    {
        assert!(leaf.values.is_empty(), "zk opening: a folded leaf of base rows");
        assert_eq!(
            leaf.ef_values.len(),
            stage.width + usize::from(with_mask),
            "zk opening: folded row"
        );
        let felts: Vec<Felt<C::F>> =
            leaf.ef_values.iter().flat_map(|&v| C::ext2felt(builder, v)).collect();
        merkle_bind_leaf::<C, HV>(builder, &felts, &leaf.path, bits, commitment);
        let row = leaf.ef_values[..stage.width].to_vec();
        let g = if with_mask { leaf.ef_values[stage.width] } else { builder.constant(C::EF::ZERO) };
        (row, g)
    }
}

#[cfg(test)]
mod tests {
    use p3_challenger::FieldChallenger;
    use zkm_pcs::jagged_pcs::jagged_mmcs;
    use zkm_pcs::whir::zk::{fixture, verify_zk_whir_rounds};
    use zkm_recursion_compiler::config::InnerConfig;

    use super::*;
    use crate::challenger::DuplexChallengerVariable;
    use crate::utils::tests::run_test_recursion;
    use crate::whir_circuit::{read_stacked_whir_from_stream, write_stacked_whir_to_stream};
    use crate::witness::{WitnessBlock, Witnessable};

    type F = InnerVal;
    type EF = InnerChallenge;
    type Hasher = zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2;
    type HostProof = RecursiveStackedWhirProof<F, EF, [F; 8]>;

    /// A native claim's weights, one per extension cell: the weight on the
    /// cell's first base cell, `e_0` being one.
    fn cell_weights(weights: &[(usize, EF)]) -> Vec<(usize, EF)> {
        let basis = basis();
        let cells: Vec<(usize, EF)> =
            weights.iter().filter(|(o, _)| o.is_multiple_of(DIM)).copied().collect();
        for &(o, w) in &cells {
            for (l, &e) in basis.iter().enumerate() {
                assert!(weights.contains(&(o + l, w * e)), "a claim weight off the cell grid");
            }
        }
        assert_eq!(cells.len() * DIM, weights.len(), "a claim weight off the cell grid");
        cells
    }

    /// Verify the fixture's opening in the circuit, after `tamper` changes
    /// the proof or the evaluation claim, and check that the transcript
    /// ends where the native verifier's does.
    fn run(tamper: impl FnOnce(&mut HostProof, &mut EF)) {
        let inst = fixture::instance(7);
        let proof = fixture::open(&inst);
        let (claims, jagged) = fixture::mask_claims(&inst);
        let mut claim = fixture::masked_claim(&inst, inst.claim);
        let commitments =
            [inst.prep.stacked_data.commitment.clone(), inst.main.stacked_data.commitment.clone()];
        let areas = [3 << fixture::LSH, 2 << fixture::LSH];
        let mut native = fixture::challenger();
        verify_zk_whir_rounds(
            jagged_mmcs(),
            fixture::config(),
            fixture::LSH as u32,
            &commitments,
            &areas,
            &inst.point,
            &proof,
            claim,
            Some((claims.as_slice(), jagged)),
            &mut native,
        )
        .expect("the native verifier accepts the fixture");
        let expected: EF = native.sample_algebra_element();

        let mut host = host_zk_whir_to_recursive(&proof);
        tamper(&mut host, &mut claim);
        let roots: Vec<[F; 8]> = commitments.iter().map(|c| c.roots()[0]).collect();
        let claim_weights: Vec<Vec<(usize, EF)>> =
            claims.iter().map(|c| cell_weights(&c.weights)).collect();

        let mut builder = Builder::<InnerConfig>::default();
        let roots_var: Vec<[Felt<F>; 8]> =
            roots.iter().map(|d| core::array::from_fn(|i| d[i].read(&mut builder))).collect();
        let point_var: Vec<ExtVar<InnerConfig>> =
            inst.point.iter().map(|x| x.read(&mut builder)).collect();
        let claim_var = claim.read(&mut builder);
        let claims_var: Vec<ZkCellClaimVariable<InnerConfig>> = claims
            .iter()
            .zip(&claim_weights)
            .map(|(c, weights)| ZkCellClaimVariable {
                value: c.value.read(&mut builder),
                weights: weights.iter().map(|&(o, w)| (o, w.read(&mut builder))).collect(),
            })
            .collect();
        let jagged_var = JaggedMaskClaimVariable {
            rho: jagged.rho.read(&mut builder),
            weight: jagged.weight.read(&mut builder),
            scale: jagged.scale.read(&mut builder),
        };
        let proof_var = read_stacked_whir_from_stream(&host, &mut builder);
        let mut challenger = DuplexChallengerVariable::new(&mut builder);
        RecursiveZkWhirVerifier::<Hasher>::new(fixture::config(), fixture::LSH).verify(
            &mut builder,
            &roots_var,
            &areas,
            &point_var,
            &proof_var,
            claim_var,
            Some((claims_var.as_slice(), jagged_var)),
            &mut challenger,
        );
        let sampled = challenger.sample_ext(&mut builder);
        builder.assert_ext_eq(sampled, expected);

        let mut stream: Vec<WitnessBlock<InnerConfig>> = Vec::new();
        for d in &roots {
            for f in d {
                Witnessable::<InnerConfig>::write(f, &mut stream);
            }
        }
        for x in &inst.point {
            Witnessable::<InnerConfig>::write(x, &mut stream);
        }
        Witnessable::<InnerConfig>::write(&claim, &mut stream);
        for (c, weights) in claims.iter().zip(&claim_weights) {
            Witnessable::<InnerConfig>::write(&c.value, &mut stream);
            for (_, w) in weights {
                Witnessable::<InnerConfig>::write(w, &mut stream);
            }
        }
        for x in [jagged.rho, jagged.weight, jagged.scale] {
            Witnessable::<InnerConfig>::write(&x, &mut stream);
        }
        write_stacked_whir_to_stream::<InnerConfig, _>(&host, &mut stream);
        run_test_recursion(builder.into_operations(), stream);
    }

    #[test]
    fn zk_opening_verifies_in_the_circuit() {
        run(|_, _| {});
    }

    #[test]
    #[should_panic]
    fn rejects_a_changed_evaluation_claim() {
        run(|_, claim| *claim += EF::ONE);
    }

    #[test]
    #[should_panic]
    fn rejects_a_changed_mask_sum() {
        run(|host, _| {
            let last = host.batch_evaluations[0].len() - 1;
            host.batch_evaluations[0][last] += EF::ONE;
        });
    }

    #[test]
    #[should_panic]
    fn rejects_a_changed_disclosed_coefficient() {
        run(|host, _| host.final_poly[0] += EF::ONE);
    }

    #[test]
    #[should_panic]
    fn rejects_a_changed_input_row() {
        run(|host, _| host.round_query_openings[0].leaves[0].values[0][0] += F::ONE);
    }

    #[test]
    #[should_panic]
    fn rejects_a_changed_mask_row() {
        run(|host, _| {
            let last = host.round_query_openings.len() - 1;
            let leaf = &mut host.round_query_openings[last].leaves[0];
            let mask = leaf.ef_values.len() - 1;
            leaf.ef_values[mask] += EF::ONE;
        });
    }
}
