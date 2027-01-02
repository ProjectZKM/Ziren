//! Adapter: tuple from [`crate::shard_level_witness`]'s
//! `JaggedShardProof::read` → assembled
//! [`crate::shard::JaggedShardProofVariable`].
//!
//! Bridges the stark-side proof types
//! (`zkm_pcs::shard_level::types::*`) into the recursion-circuit's
//! own copies (`crate::logup_proof::*`, `crate::partial_sumcheck::*`)
//! that [`crate::shard::JaggedShardProofVariable`] consumes.
//!
//! Both sets are structurally identical.  The "conversion" is
//! field-by-field copy.
//!

use std::collections::BTreeMap;

use zkm_pcs::shard_level::types as st;
use zkm_recursion_compiler::ir::{Builder, Ext, Felt, IrIter};

use crate::jagged_circuit::JaggedPcsProofVariable;
use crate::logup_proof as rc;
use crate::partial_sumcheck::PartialSumcheckProof as RcPartialSumcheckProof;
use crate::shard::JaggedShardProofVariable;
use crate::univariate::UnivariatePolynomial as RcUnivariatePolynomial;
use crate::CircuitConfig;
use zkm_pcs::{InnerChallenge, InnerVal};

/// Convert a stark-side [`st::UnivariatePolynomial`] into the
/// recursion-circuit's own [`RcUnivariatePolynomial`].
///
/// Field-by-field copy; both types share the same shape
/// (`{coefficients: Vec<K>}`).
pub fn lift_univariate_polynomial<K: Clone>(
    src: &st::UnivariatePolynomial<K>,
) -> RcUnivariatePolynomial<K> {
    RcUnivariatePolynomial { coefficients: src.coefficients.clone() }
}

/// Convert a stark-side [`st::PartialSumcheckProof`] into the
/// recursion-circuit's own [`RcPartialSumcheckProof`].
pub fn lift_partial_sumcheck_proof<K: Clone>(
    src: &st::PartialSumcheckProof<K>,
) -> RcPartialSumcheckProof<K> {
    RcPartialSumcheckProof {
        univariate_polys: src.univariate_polys.iter().map(lift_univariate_polynomial).collect(),
        claimed_sum: src.claimed_sum.clone(),
        point_and_eval: src.point_and_eval.clone(),
    }
}

/// Convert a stark-side [`st::LogUpGkrOutput`] into the
/// recursion-circuit's own [`rc::LogUpGkrOutput`].
pub fn lift_logup_gkr_output<K: Clone>(src: &st::LogUpGkrOutput<K>) -> rc::LogUpGkrOutput<K> {
    rc::LogUpGkrOutput { numerator: src.numerator.clone(), denominator: src.denominator.clone() }
}

/// Convert a stark-side [`st::LogupGkrRoundProof`] into the
/// recursion-circuit's own [`rc::LogupGkrRoundProof`].
pub fn lift_logup_gkr_round_proof<K: Clone>(
    src: &st::LogupGkrRoundProof<K>,
) -> rc::LogupGkrRoundProof<K> {
    rc::LogupGkrRoundProof {
        numerator_0: src.numerator_0.clone(),
        numerator_1: src.numerator_1.clone(),
        denominator_0: src.denominator_0.clone(),
        denominator_1: src.denominator_1.clone(),
        sumcheck_proof: lift_partial_sumcheck_proof(&src.sumcheck_proof),
    }
}

/// Convert a stark-side [`st::ChipEvaluation`] into the
/// recursion-circuit's own [`rc::ChipEvaluation`].
pub fn lift_chip_evaluation<K: Clone>(src: &st::ChipEvaluation<K>) -> rc::ChipEvaluation<K> {
    rc::ChipEvaluation {
        main_trace_evaluations_full: src.main_trace_evaluations_full.clone(),
        preprocessed_trace_evaluations_full: src.preprocessed_trace_evaluations_full.clone(),
    }
}

/// Convert a stark-side [`st::LogUpEvaluations`] into the
/// recursion-circuit's own [`rc::LogUpEvaluations`].
pub fn lift_logup_evaluations<K: Clone>(src: &st::LogUpEvaluations<K>) -> rc::LogUpEvaluations<K> {
    rc::LogUpEvaluations {
        point: src.point.clone(),
        chip_openings: src
            .chip_openings
            .iter()
            .map(|(name, eval)| (name.clone(), lift_chip_evaluation(eval)))
            .collect::<BTreeMap<_, _>>(),
    }
}

/// Convert a stark-side [`st::LogupGkrProof`] into the
/// recursion-circuit's own [`rc::LogupGkrProof`].
pub fn lift_logup_gkr_proof<F: Clone, K: Clone>(
    src: &st::LogupGkrProof<F, K>,
) -> rc::LogupGkrProof<F, K> {
    rc::LogupGkrProof {
        circuit_output: lift_logup_gkr_output(&src.circuit_output),
        round_proofs: src.round_proofs.iter().map(lift_logup_gkr_round_proof).collect(),
        logup_evaluations: lift_logup_evaluations(&src.logup_evaluations),
        witness: src.witness.clone(),
    }
}

/// Assemble a full [`JaggedShardProofVariable`] from the pieces
/// that flow out of [`crate::shard_level_witness`]'s
/// `JaggedShardProof::read`.
///
/// # Inputs
///
/// - `main_commitment`: 8 felts — the main-trace commitment digest
/// - `preceding_commitments`: the commitment digest of each trace round
///   committed before the main round, in order
/// - `public_values`: per-shard public values
/// - `logup_gkr_proof`: stark-side proof, converted internally
/// - `zerocheck_proof`: stark-side proof, converted internally
/// - `evaluation_proof`: the lifted jagged-WHIR opening
/// - `chip_height_bits`: per-chip name + bit-decomposed height
///   coordinates, supplied by the caller.
pub fn assemble_jagged_shard_proof_variable<C, HV, PP>(
    main_commitment: [Felt<C::F>; 8],
    preceding_commitments: Vec<[Felt<C::F>; 8]>,
    public_values: Vec<Felt<C::F>>,
    logup_gkr_proof: &st::LogupGkrProof<Felt<C::F>, Ext<C::F, C::EF>>,
    zerocheck_proof: &st::PartialSumcheckProof<Ext<C::F, C::EF>>,
    evaluation_proof: JaggedPcsProofVariable<PP, HV::DigestVariable, C::F, C::EF>,
    chip_height_bits: Vec<(String, Vec<Felt<C::F>>)>,
) -> JaggedShardProofVariable<C, HV, PP>
where
    C: CircuitConfig<F = InnerVal, EF = InnerChallenge>,
    HV: crate::hash::FieldHasherVariable<C>,
{
    JaggedShardProofVariable {
        main_commitment,
        preceding_commitments,
        chip_height_bits,
        public_values,
        logup_gkr_proof: lift_logup_gkr_proof(logup_gkr_proof),
        zerocheck_proof: lift_partial_sumcheck_proof(zerocheck_proof),
        evaluation_proof,
    }
}

/// Build a [`crate::shard::ShardVerifyingKeyVariable`]
/// from a [`crate::VerifyingKeyVariable`].
///
/// - `pc_start`: `[vk.pc_start, 0, 0]`; the pc fits one KoalaBear
///   felt, so the mid/high limbs are zero.
/// - `preprocessed_commit`: extracted directly from `vk.commitment`
///   via the `DigestVariable = [Felt<KoalaBear>; 8]` trait bound.
/// - `enable_untrusted_programs`: `0`; the source vk carries no such
///   flag and describes a trusted program.
pub fn build_verifying_key_variable<C, SC>(
    builder: &mut Builder<C>,
    vk: &crate::VerifyingKeyVariable<C, SC>,
) -> crate::shard::ShardVerifyingKeyVariable<C>
where
    C: CircuitConfig<F = InnerVal, EF = InnerChallenge>,
    SC: crate::KoalaBearFriParametersVariable<C, Val = InnerVal>,
{
    use p3_field::PrimeCharacteristicRing;
    let zero_felt: Felt<C::F> = builder.constant(C::F::ZERO);
    let pc_start: [Felt<C::F>; 3] = [vk.pc_start, zero_felt, zero_felt];
    let preprocessed_commit: [Felt<C::F>; 8] =
        SC::vk_preprocessed_commit_felts(builder, vk.commitment);
    let enable_untrusted = builder.constant(C::F::ZERO);
    crate::shard::ShardVerifyingKeyVariable::<C>::new(
        pc_start,
        preprocessed_commit,
        enable_untrusted,
    )
}

/// Build empty `chip_height_bits` placeholder of the given size.
/// Used where the opened_values-based derivation is not applied.
pub fn empty_chip_height_bits<C>(
    builder: &mut Builder<C>,
    chip_names: &[String],
    max_log_row_count: usize,
) -> Vec<(String, Vec<Felt<C::F>>)>
where
    C: CircuitConfig,
{
    use p3_field::PrimeCharacteristicRing;
    chip_names
        .iter()
        .map(|name| {
            let bits = (0..max_log_row_count + 1).map(|_| builder.constant(C::F::ZERO)).collect();
            (name.clone(), bits)
        })
        .collect()
}

/// Real `chip_height_bits` derivation from a per-chip RAW-height map.
///
/// For each chip in `chip_names`, looks up its RAW height in
/// `chip_heights` (`0` when missing).
///
/// Returns a `Vec<(name, bits)>` where `bits` is the big-endian
/// bit-decomposition of the RAW height into `max_log_row_count + 1`
/// slots — the shape the recursion verifier's Horner accumulation
/// `acc = bit + 2·acc` expects, recomposing to the SAME raw-height felt the
/// host prologue observes.
///
/// # Soundness
///
/// `bits` are emitted as field constants `0` or `1`.  Each slot
/// must satisfy the same bit-discipline the verifier already
/// enforces via Horner re-composition; no explicit boolean
/// assertion is needed because the resulting Horner felt is then
/// observed into the challenger transcript and the prover-side
/// raw-height observe binds the same value.
pub fn chip_height_bits_from_heights<C>(
    builder: &mut Builder<C>,
    chip_names: &[String],
    chip_heights: &BTreeMap<String, usize>,
    max_log_row_count: usize,
) -> Vec<(String, Vec<Felt<C::F>>)>
where
    C: CircuitConfig,
{
    use p3_field::PrimeCharacteristicRing;

    let mut entries: Vec<(String, usize)> = chip_names
        .iter()
        .map(|name| {
            let height = chip_heights.get(name).copied().unwrap_or(0);
            (name.clone(), height)
        })
        .collect();
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let bit_len = max_log_row_count + 1;
    entries
        .into_iter()
        .map(|(name, height)| {
            let bits: Vec<Felt<C::F>> = (0..bit_len)
                .map(|i| {
                    let shift = bit_len - 1 - i;
                    let bit_val =
                        if shift < usize::BITS as usize { (height >> shift) & 1 } else { 0 };
                    if bit_val == 1 {
                        builder.constant(C::F::ONE)
                    } else {
                        builder.constant(C::F::ZERO)
                    }
                })
                .collect();
            (name, bits)
        })
        .collect()
}

/// VALUE-INDEPENDENT `chip_height_bits` derivation.
///
/// [`chip_height_bits_from_heights`] BAKES each height bit as a
/// `builder.constant()` from the COMPILE-TIME `chip_heights`, so the
/// recursion program's bytes depend on the per-chip heights of the proof
/// being verified; the normalize/wrap program's vk then varies per
/// workload and is not in the enumerated `vk_map`.
///
/// This variant instead derives the SAME big-endian RAW-height bits the
/// prologue observes (Horner-recomposed by the shard verifier)
/// from the WITNESSED per-chip `degree` (= host `quotient[0]`, the
/// big-endian boolean coordinates of the chip's RAW HEIGHT, lifted
/// in [`crate::shard_level_witness::opened_values_from_host`]).
/// Because the emitted ops are fixed (independent of the witnessed
/// values), the program becomes chip-set-determined ⇒ one program per
/// cluster ⇒ the enumerated `vk_map` covers every real workload.
///
/// Encoding (the prologue felt is the RAW
/// `num_real_entries`, NOT its ceil-log2): `degree` is already the
/// big-endian (index 0 = MSB) boolean decomposition of the chip's RAW
/// height, so the bits are Horner-recomposed to the height in the
/// extension field, projected to the base field via `ext2felt` (which
/// also asserts the higher components are zero ⇒ binds `degree[i]` to
/// the base field), then `num2bits` + reverse reproduces the exact
/// big-endian height decomposition the consumer's Horner observe
/// expects.  The recomposed felt therefore EQUALS the host prologue's
/// raw-height felt (`raw_chip_height` = the proof's `chip_heights`
/// value the degree bits encode).
pub fn chip_height_bits_from_opened_degrees<C>(
    builder: &mut Builder<C>,
    chip_names: &[String],
    opened_values: &crate::chip_opened_values::JaggedShardOpenedValuesVariable<C>,
    max_log_row_count: usize,
) -> Vec<(String, Vec<Felt<C::F>>)>
where
    C: CircuitConfig<F = InnerVal, EF = InnerChallenge>,
{
    use p3_field::PrimeCharacteristicRing;

    let bit_len = max_log_row_count + 1;
    let mut sorted_names: Vec<String> = chip_names.to_vec();
    sorted_names.sort();

    sorted_names.into_iter().enumerate().ir_par_map_collect::<Vec<_>, _, _>(
        builder,
        |builder, (idx, name)| {
            let degree: &[Ext<C::F, C::EF>] =
                opened_values.chips.get(idx).map(|c| c.degree.as_slice()).unwrap_or(&[]);
            let dlen = degree.len();

            let two: Ext<C::F, C::EF> = builder.constant(C::EF::TWO);
            let mut acc_ext: Ext<C::F, C::EF> = builder.constant(C::EF::ZERO);
            for d in degree.iter() {
                acc_ext = builder.eval(acc_ext * two + *d);
            }
            let height_felt: Felt<C::F> = if dlen == 0 {
                builder.constant(C::F::ZERO)
            } else {
                C::ext2felt(builder, acc_ext)[0]
            };

            use zkm_recursion_compiler::circuit::CircuitV2Builder;
            let mut bits: Vec<Felt<C::F>> = builder.num2bits_v2_f(height_felt, bit_len);
            bits.reverse();
            (name, bits)
        },
    )
}

/// Holds every chip that has a preprocessed table to that table's height: a
/// chip's main trace and its preprocessed trace are committed in different
/// rounds, and each round binds only its own row counts.
/// `preprocessed_names` are the machine's preprocessed chips in name order,
/// one per entry of `preprocessed_row_counts`; `main_heights` are index-aligned
/// with the sorted `chip_names`: the heights the degrees open, or on a zk shard,
/// whose committed heights also hold zero and random rows, its real heights.
/// The chips of a shard are fixed by the program, so the native verifier's
/// rule that they include every preprocessed chip is asserted here, when the
/// program is built.
/// Skipped on a configuration whose heights are constants of the circuit
/// (`bind == false`).
pub fn bind_main_heights_to_preprocessed<C: CircuitConfig>(
    builder: &mut Builder<C>,
    preprocessed_names: &[String],
    preprocessed_row_counts: &[Felt<C::F>],
    chip_names: &[String],
    main_heights: &[Felt<C::F>],
    bind: bool,
) {
    if !bind {
        return;
    }
    assert_eq!(
        preprocessed_names.len(),
        preprocessed_row_counts.len(),
        "one row count for each preprocessed chip of the machine"
    );
    let mut sorted: Vec<String> = chip_names.to_vec();
    sorted.sort();
    assert_eq!(sorted.len(), main_heights.len(), "one main height for each chip of the shard");
    for (name, prep_rows) in preprocessed_names.iter().zip(preprocessed_row_counts) {
        let i = sorted.binary_search(name).unwrap_or_else(|_| {
            panic!("a shard names every preprocessed chip of its machine, not {name}")
        });
        builder.assert_felt_eq(main_heights[i], *prep_rows);
    }
}

/// Holds a shard's chips to their preprocessed tables
/// ([`bind_main_heights_to_preprocessed`]) by the heights that count their
/// rows: the heights their degrees open, or for a zk shard its real heights
/// (`zk_real_heights`, in the order of the sorted `chip_names`), since the
/// committed height of a zk chip also counts its zero and random rows.
pub fn bind_shard_heights_to_preprocessed<C: CircuitConfig>(
    builder: &mut Builder<C>,
    preprocessed_names: &[String],
    preprocessed_row_counts: &[Felt<C::F>],
    chip_names: &[String],
    main_heights: &[Felt<C::F>],
    zk_real_heights: Option<&[usize]>,
    bind: bool,
) {
    use p3_field::PrimeCharacteristicRing;

    let real_heights: Option<Vec<Felt<C::F>>> = zk_real_heights.map(|heights| {
        assert_eq!(heights.len(), chip_names.len(), "one real height a chip");
        heights.iter().map(|&rows| builder.constant(C::F::from_usize(rows))).collect()
    });
    bind_main_heights_to_preprocessed::<C>(
        builder,
        preprocessed_names,
        preprocessed_row_counts,
        chip_names,
        real_heights.as_deref().unwrap_or(main_heights),
        bind,
    );
}

/// Per-chip HEIGHT felts (`2^log_h`) derived from the WITNESSED per-chip
/// `degree` (= host `quotient[0]`, the big-endian bit-decomposition of the
/// chip height `2^log_h`).  Used by the jagged-bundle lift to reconstruct
/// `col_prefix_sums` (the cumulative column offsets) and `row_counts`
/// value-independently instead of baking them from the compile-time
/// `bundle.packing.offsets` / `bundle.commit.chip_dims` (so the lifted
/// proof stays value-independent under VK enforcement).  Name-sorted to
/// align with `column_counts_by_round` / `opened_values.chips`.
///
/// `height = Horner(degree) = Σ_i degree[i] * 2^(d-1-i)` (degree IS the
/// big-endian bit-decomposition of the height), then projected to the base
/// field via `ext2felt` (which binds `degree[i]` to the base field).
pub fn chip_height_felts_from_opened_degrees<C>(
    builder: &mut Builder<C>,
    chip_names: &[String],
    opened_values: &crate::chip_opened_values::JaggedShardOpenedValuesVariable<C>,
) -> Vec<Felt<C::F>>
where
    C: CircuitConfig<F = InnerVal, EF = InnerChallenge>,
{
    use p3_field::PrimeCharacteristicRing;

    let mut sorted_names: Vec<String> = chip_names.to_vec();
    sorted_names.sort();
    sorted_names.into_iter().enumerate().ir_par_map_collect::<Vec<_>, _, _>(
        builder,
        |builder, (idx, _name)| {
            let degree: &[Ext<C::F, C::EF>] =
                opened_values.chips.get(idx).map(|c| c.degree.as_slice()).unwrap_or(&[]);
            if degree.is_empty() {
                return builder.constant(C::F::ZERO);
            }
            let two: Ext<C::F, C::EF> = builder.constant(C::EF::TWO);
            let mut acc: Ext<C::F, C::EF> = builder.constant(C::EF::ZERO);
            for d in degree.iter() {
                acc = builder.eval(acc * two + *d);
            }
            C::ext2felt(builder, acc)[0]
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use zkm_recursion_compiler::circuit::AsmBuilder;
    use zkm_recursion_compiler::config::InnerConfig;

    type C = InnerConfig;

    /// A chip's main height is held to the height of its preprocessed table:
    /// equal heights run and a taller main trace does not. The committed
    /// height of a zk shard also counts its zero and random rows: held as a
    /// plain shard it does not run, and held by its real height it does.
    #[test]
    fn a_main_height_is_held_to_the_preprocessed_height() {
        use crate::chip_opened_values::{JaggedAirOpenedValues, JaggedChipOpenedValues};
        use p3_field::PrimeCharacteristicRing;

        let runs = |opened: usize, preprocessed: usize, real: Option<usize>| -> bool {
            let mut builder = Builder::<C>::default();
            let names = vec!["Select".to_owned()];
            let degree = (0..21)
                .rev()
                .map(|i| builder.constant(InnerChallenge::from_bool((opened >> i) & 1 == 1)))
                .collect();
            let opened_values = crate::chip_opened_values::JaggedShardOpenedValuesVariable::<C> {
                chips: vec![JaggedChipOpenedValues {
                    preprocessed: JaggedAirOpenedValues { local: vec![] },
                    main: JaggedAirOpenedValues { local: vec![] },
                    local_cumulative_sum: builder.constant(InnerChallenge::ZERO),
                    degree,
                    keccak_layers: Default::default(),
                }],
            };
            let main =
                chip_height_felts_from_opened_degrees::<C>(&mut builder, &names, &opened_values);
            let preprocessed = builder.constant(InnerVal::from_usize(preprocessed));
            bind_shard_heights_to_preprocessed::<C>(
                &mut builder,
                &names,
                &[preprocessed],
                &names,
                &main,
                real.as_ref().map(core::slice::from_ref),
                true,
            );
            let mut compiler = zkm_recursion_compiler::circuit::AsmCompiler::<C>::default();
            let program = std::sync::Arc::new(compiler.compile(builder.into_operations()));
            zkm_recursion_core::Runtime::<InnerVal, InnerChallenge, _>::new(
                program,
                zkm_pcs::koala_bear_poseidon2::KoalaBearPoseidon2::default().perm.clone(),
            )
            .run()
            .is_ok()
        };

        for rows in [32, 96, 1 << 18] {
            assert!(runs(rows, rows, None));
            assert!(!runs(rows + 32, rows, None));
            let committed = zkm_pcs::shard_level::zk::committed_height(rows, 1);
            assert!(!runs(committed, rows, None));
            assert!(runs(committed, rows, Some(rows)));
            assert!(!runs(committed, rows, Some(rows + 16)));
        }
    }

    /// A shard without one of the machine's preprocessed chips is refused when the program is
    /// built, also if it has as many chips and the same heights.
    #[test]
    #[should_panic(expected = "a shard names every preprocessed chip of its machine, not Select")]
    fn a_missing_preprocessed_chip_is_refused() {
        use p3_field::PrimeCharacteristicRing;
        let mut builder = Builder::<C>::default();
        let height = builder.constant(InnerVal::from_usize(32));
        bind_main_heights_to_preprocessed::<C>(
            &mut builder,
            &["Select".to_owned()],
            &[height],
            &["Other".to_owned()],
            &[height],
            true,
        );
    }

    /// Smoke test: stark-side LogUp-GKR proof lifts to recursion-
    /// circuit type with matching shape.
    #[test]
    fn logup_gkr_proof_lifts() {
        use p3_field::PrimeCharacteristicRing;
        let src: st::LogupGkrProof<InnerVal, InnerChallenge> = st::LogupGkrProof::dummy();
        let lifted = lift_logup_gkr_proof(&src);
        assert_eq!(lifted.round_proofs.len(), src.round_proofs.len());
        assert_eq!(lifted.witness, src.witness);
        let _ = InnerVal::ZERO;
    }

    /// Numerical test: LogupGkrProof lifter preserves all
    /// nested fields (circuit_output, round_proofs, evaluations,
    /// witness) across the type boundary.
    #[test]
    fn logup_gkr_proof_lift_preserves_nested_values() {
        use p3_field::PrimeCharacteristicRing;
        use std::collections::BTreeMap;
        let v = |n: u64| InnerChallenge::from(InnerVal::from_u64(n));
        let f = |n: u64| InnerVal::from_u64(n);

        let src = zkm_pcs::shard_level::types::LogupGkrProof::<InnerVal, InnerChallenge> {
            circuit_output: zkm_pcs::shard_level::types::LogUpGkrOutput {
                numerator: vec![v(10), v(20)],
                denominator: vec![v(30), v(40)],
            },
            round_proofs: vec![zkm_pcs::shard_level::types::LogupGkrRoundProof {
                numerator_0: v(1),
                numerator_1: v(2),
                denominator_0: v(3),
                denominator_1: v(4),
                sumcheck_proof: zkm_pcs::shard_level::types::PartialSumcheckProof {
                    univariate_polys: vec![zkm_pcs::shard_level::types::UnivariatePolynomial {
                        coefficients: vec![v(5), v(6)],
                    }],
                    claimed_sum: v(7),
                    point_and_eval: (vec![v(8)], v(9)),
                },
            }],
            logup_evaluations: zkm_pcs::shard_level::types::LogUpEvaluations {
                point: vec![v(100), v(101)],
                chip_openings: BTreeMap::from([(
                    "Alpha".to_string(),
                    zkm_pcs::shard_level::types::ChipEvaluation {
                        main_trace_evaluations_full: Some(vec![v(200), v(201)]),
                        preprocessed_trace_evaluations_full: Some(vec![v(202)]),
                        log_degree: 0,
                    },
                )]),
            },
            witness: f(50),
        };

        let lifted = lift_logup_gkr_proof(&src);
        assert_eq!(lifted.circuit_output.numerator, vec![v(10), v(20)]);
        assert_eq!(lifted.circuit_output.denominator, vec![v(30), v(40)]);
        assert_eq!(lifted.round_proofs.len(), 1);
        assert_eq!(lifted.round_proofs[0].numerator_0, v(1));
        assert_eq!(lifted.round_proofs[0].numerator_1, v(2));
        assert_eq!(lifted.round_proofs[0].denominator_0, v(3));
        assert_eq!(lifted.round_proofs[0].denominator_1, v(4));
        assert_eq!(lifted.round_proofs[0].sumcheck_proof.claimed_sum, v(7));
        assert_eq!(lifted.logup_evaluations.point, vec![v(100), v(101)]);
        let opening = lifted.logup_evaluations.chip_openings.get("Alpha").unwrap();
        assert_eq!(opening.main_trace_evaluations_full.as_ref().unwrap(), &vec![v(200), v(201)]);
        assert_eq!(opening.preprocessed_trace_evaluations_full.as_ref().unwrap(), &vec![v(202)]);
        assert_eq!(lifted.witness, f(50));
    }

    /// Numerical test: PartialSumcheckProof lifter preserves
    /// field values exactly (univariate_polys, claimed_sum,
    /// point_and_eval).
    #[test]
    fn partial_sumcheck_proof_lift_preserves_values() {
        use p3_field::PrimeCharacteristicRing;
        let v = |n: u64| InnerChallenge::from(InnerVal::from_u64(n));
        let src = zkm_pcs::shard_level::types::PartialSumcheckProof {
            univariate_polys: vec![
                zkm_pcs::shard_level::types::UnivariatePolynomial {
                    coefficients: vec![v(1), v(2), v(3)],
                },
                zkm_pcs::shard_level::types::UnivariatePolynomial {
                    coefficients: vec![v(4), v(5)],
                },
            ],
            claimed_sum: v(42),
            point_and_eval: (vec![v(7), v(11)], v(99)),
        };
        let lifted = lift_partial_sumcheck_proof(&src);
        assert_eq!(lifted.univariate_polys.len(), 2);
        assert_eq!(lifted.univariate_polys[0].coefficients, vec![v(1), v(2), v(3)]);
        assert_eq!(lifted.univariate_polys[1].coefficients, vec![v(4), v(5)]);
        assert_eq!(lifted.claimed_sum, v(42));
        assert_eq!(lifted.point_and_eval.0, vec![v(7), v(11)]);
        assert_eq!(lifted.point_and_eval.1, v(99));
    }

    /// Edge case: empty chip names list yields empty bits vec.
    #[test]
    fn empty_chip_height_bits_no_chips() {
        use zkm_recursion_compiler::circuit::AsmBuilder;
        use zkm_recursion_compiler::config::InnerConfig;
        let mut builder = AsmBuilder::<InnerVal, InnerChallenge>::default();
        let bits = empty_chip_height_bits::<InnerConfig>(&mut builder, &[], 21);
        assert_eq!(bits.len(), 0);
    }

    /// Smoke test: empty chip_height_bits produces correct shape.
    #[test]
    fn empty_chip_height_bits_shape() {
        let mut builder = AsmBuilder::<InnerVal, InnerChallenge>::default();
        let names = vec!["Cpu".to_string(), "Memory".to_string()];
        let bits = empty_chip_height_bits::<C>(&mut builder, &names, 21);
        assert_eq!(bits.len(), 2);
        assert_eq!(bits[0].0, "Cpu");
        assert_eq!(bits[0].1.len(), 22);
    }

    /// Verify chip name ordering is preserved.
    #[test]
    fn empty_chip_height_bits_preserves_order() {
        let mut builder = AsmBuilder::<InnerVal, InnerChallenge>::default();
        let names = vec!["Z".to_string(), "A".to_string(), "M".to_string()];
        let bits = empty_chip_height_bits::<C>(&mut builder, &names, 5);
        assert_eq!(bits[0].0, "Z");
        assert_eq!(bits[1].0, "A");
        assert_eq!(bits[2].0, "M");
    }

    /// chip_height_bits_from_heights: sort by NAME (ascending) and
    /// emit big-endian bit decomposition of the RAW height.
    /// Name-ascending (not height-descending) ordering is a
    /// transcript-ordering soundness requirement — see the doc on
    /// `chip_height_bits_from_heights`.
    #[test]
    fn chip_height_bits_from_heights_sort_and_decompose() {
        use std::collections::BTreeMap;
        let mut builder = AsmBuilder::<InnerVal, InnerChallenge>::default();
        let names = vec!["A".to_string(), "B".to_string(), "C".to_string()];
        let mut map: BTreeMap<String, usize> = BTreeMap::new();
        map.insert("A".to_string(), 8);
        map.insert("B".to_string(), 32);
        map.insert("C".to_string(), 32);
        let max_log_row_count = 5;
        let result =
            chip_height_bits_from_heights::<C>(&mut builder, &names, &map, max_log_row_count);
        assert_eq!(result.len(), 3);
        assert_eq!(result[0].0, "A");
        assert_eq!(result[1].0, "B");
        assert_eq!(result[2].0, "C");
        assert_eq!(result[0].1.len(), 6);
        assert_eq!(result[1].1.len(), 6);
        assert_eq!(result[2].1.len(), 6);
    }

    /// chip_height_bits_from_heights: missing chip defaults to height=0.
    #[test]
    fn chip_height_bits_from_heights_missing_chip_defaults_zero() {
        use std::collections::BTreeMap;
        let mut builder = AsmBuilder::<InnerVal, InnerChallenge>::default();
        let names = vec!["X".to_string()];
        let map: BTreeMap<String, usize> = BTreeMap::new();
        let result = chip_height_bits_from_heights::<C>(&mut builder, &names, &map, 4);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].0, "X");
        assert_eq!(result[0].1.len(), 5);
    }
}
