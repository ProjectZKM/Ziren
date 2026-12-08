//! First-layer generator for the row-only GKR backend.
//!
//! Per chip: walk interactions to build `(numerator, denominator)`
//! per row, pack into a row-major `(height × num_interactions)`
//! table, pad rows to the shared `num_row_variables` (zero-fill for
//! numerator, one-fill for denominator to preserve the
//! sum-of-fractions identity), then split by row PARITY (quadrant 0 =
//! even rows, quadrant 1 = odd rows) — the row LSB is the bit each layer
//! transition peels off.
//!
//! Row-major flat storage: `cells[row * num_interactions + col]`.
//! Viewed as an MLE, the row LSB is variable `num_interaction_variables`;
//! quadrant `b` holds the rows whose LSB is `b`, i.e. `row = 2k + b`.

use alloc::vec::Vec;

use p3_field::{ExtensionField, Field, PrimeField};
use p3_matrix::dense::RowMajorMatrix;

use super::layer::{LogUpGkrCpuLayer, RowMajorTable};
use crate::air::MachineAir;
use crate::lookup::Lookup;
use crate::multilinear::PaddedMle;
use crate::Chip;

/// `denominator = α + Σ β_k · v_k` with `v_0 = argument_index` and
/// `v_k = lookup.values[k-1].apply(prep_row, main_row)`. Numerator
/// is the signed multiplicity (`+mult` send / `-mult` receive).
pub fn generate_interaction_vals<F: Field, EF: ExtensionField<F>>(
    interaction: &Lookup<F>,
    preprocessed_row: &[F],
    main_row: &[F],
    is_send: bool,
    alpha: EF,
    betas: &[EF],
) -> (F, EF) {
    let mut denominator = alpha;
    let mut betas_iter = betas.iter();

    let beta_0 = *betas_iter.next().expect("at least one beta required (argument_index slot)");
    denominator += beta_0 * EF::from_usize(interaction.argument_index());

    for (column, beta) in interaction.values.iter().zip(&mut betas_iter) {
        let v: F = column.apply::<F, F>(preprocessed_row, main_row);
        denominator += *beta * v;
    }

    let mut mult: F = interaction.multiplicity.apply::<F, F>(preprocessed_row, main_row);
    if !is_send {
        mult = -mult;
    }

    (mult, denominator)
}

/// Build a chip's per-row interaction tables: `(numer, denom)` row-major
/// matrices of shape `height × num_interactions`.  `height` is derived from
/// `main_values.len() / main_width` (the chip's main-trace rows sourced
/// from the shared trace-MLE inner).  When `preprocessed_trace` is
/// `None`, the per-row preprocessed slice is treated as empty.
///
/// A global-scope lookup fingerprints under `global`, every other one
/// under `(alpha, betas)`.
///
/// # Panics
/// When a global-scope lookup has no `global` pair, or a lookup is
/// wider than the β table its pair carries.
pub fn build_chip_interaction_tables<
    F: PrimeField + Send + Sync,
    EF: ExtensionField<F> + Send + Sync,
>(
    interactions: &[(&Lookup<F>, bool)],
    main_values: &[F],
    main_width: usize,
    preprocessed_trace: Option<crate::whir::mle::TraceRef<'_, F>>,
    alpha: EF,
    betas: &[EF],
    global: Option<(EF, &[EF])>,
) -> (RowMajorMatrix<F>, RowMajorMatrix<EF>) {
    build_chip_interaction_tables_masked(
        interactions,
        main_values,
        main_width,
        preprocessed_trace,
        alpha,
        betas,
        global,
        None,
    )
}

/// [`build_chip_interaction_tables`] over a zk shard's trace:
/// `zk_real = Some(real)` counts every interaction, on every row at or past
/// `real`, with its numerator less that of an all-zero row (see
/// [`crate::shard_level::zk`]).  `None` is the plain table.
#[allow(clippy::too_many_arguments)]
pub fn build_chip_interaction_tables_masked<
    F: PrimeField + Send + Sync,
    EF: ExtensionField<F> + Send + Sync,
>(
    interactions: &[(&Lookup<F>, bool)],
    main_values: &[F],
    main_width: usize,
    preprocessed_trace: Option<crate::whir::mle::TraceRef<'_, F>>,
    alpha: EF,
    betas: &[EF],
    global: Option<(EF, &[EF])>,
    zk_real: Option<usize>,
) -> (RowMajorMatrix<F>, RowMajorMatrix<EF>) {
    let height = main_values.len().checked_div(main_width).unwrap_or(0);
    let num_interactions = interactions.len();
    let challenges: Vec<(EF, &[EF])> = interactions
        .iter()
        .map(|(lookup, _)| {
            let (a, b) = if lookup.is_global() {
                global.expect("a global-scope lookup needs the global challenge")
            } else {
                (alpha, betas)
            };
            assert!(
                b.len() > lookup.values.len(),
                "a lookup of {} values does not fit a β table of {}",
                lookup.values.len(),
                b.len(),
            );
            (a, b)
        })
        .collect();

    let total = height * num_interactions;
    let mut numer_evals: Vec<F> = vec![F::ZERO; total];
    let mut denom_evals: Vec<EF> = vec![EF::ZERO; total];

    if height > 0 && num_interactions > 0 {
        use p3_maybe_rayon::prelude::*;
        let main_w = main_width;
        let prep_w = preprocessed_trace.map(|pt| pt.width).unwrap_or(0);
        let prep_values: Option<&[F]> = preprocessed_trace.map(|pt| pt.values);
        let zero_prep_row: Vec<F> = vec![F::ZERO; prep_w];
        let zero_main_row: Vec<F> = vec![F::ZERO; main_w];
        let zero_numer: Vec<F> = match zk_real {
            Some(_) => interactions
                .iter()
                .zip(challenges.iter())
                .map(|((lookup, is_send), (a, b))| {
                    generate_interaction_vals::<F, EF>(
                        lookup,
                        &zero_prep_row,
                        &zero_main_row,
                        *is_send,
                        *a,
                        b,
                    )
                    .0
                })
                .collect(),
            None => Vec::new(),
        };
        numer_evals
            .par_chunks_exact_mut(num_interactions)
            .zip(denom_evals.par_chunks_exact_mut(num_interactions))
            .enumerate()
            .for_each(|(row_idx, (numer_row, denom_row))| {
                let main_row = &main_values[row_idx * main_w..(row_idx + 1) * main_w];
                let prep_row: &[F] = match prep_values {
                    Some(pv) if prep_w > 0 && (row_idx + 1) * prep_w <= pv.len() => {
                        &pv[row_idx * prep_w..(row_idx + 1) * prep_w]
                    }
                    Some(_) if prep_w > 0 => zero_prep_row.as_slice(),
                    _ => &[],
                };
                for (col_idx, ((lookup, is_send), (a, b))) in
                    interactions.iter().zip(challenges.iter()).enumerate()
                {
                    let (numer, denom) = generate_interaction_vals::<F, EF>(
                        lookup, prep_row, main_row, *is_send, *a, b,
                    );
                    numer_row[col_idx] = match zk_real {
                        Some(real) if row_idx >= real => numer - zero_numer[col_idx],
                        _ => numer,
                    };
                    denom_row[col_idx] = denom;
                }
            });
    }

    (
        RowMajorMatrix::new(numer_evals, num_interactions),
        RowMajorMatrix::new(denom_evals, num_interactions),
    )
}

/// PaddedMle-aware PARITY split.  Split a row-major `(real_rows ×
/// num_cols)` buffer into its even rows (quadrant 0) and odd rows
/// (quadrant 1), returning the **real-only** prefix of each:
///   * quadrant 0 = rows `0, 2, 4, …` → `ceil(real_rows / 2)` rows,
///   * quadrant 1 = rows `1, 3, 5, …` → `floor(real_rows / 2)` rows.
///
/// The layer transition pairs ADJACENT rows `(2k, 2k+1)` (the row LSB is the
/// bit each GKR layer peels off, and the verifier binds the line challenge
/// there), so every chip halves at every layer regardless of how short it is
/// relative to the logical layer height.  The previous MSB split paired rows
/// `(k, k + 2^(R-1))`, which left every chip shorter than half the layer as a
/// pass-through copy in each layer above its own height.
///
/// Virtual rows beyond the real prefix are NOT materialized; consumers
/// (`ChipLayerState`) resolve them via the per-quadrant pad constant.
fn split_real_parity<F: Clone>(
    values: &[F],
    num_cols: usize,
    real_rows: usize,
) -> (Vec<F>, Vec<F>) {
    if num_cols == 0 || real_rows == 0 {
        return (Vec::new(), Vec::new());
    }
    debug_assert!(real_rows * num_cols <= values.len());
    let even_rows = real_rows.div_ceil(2);
    let odd_rows = real_rows / 2;
    let mut even: Vec<F> = Vec::with_capacity(even_rows * num_cols);
    let mut odd: Vec<F> = Vec::with_capacity(odd_rows * num_cols);
    for (r, row) in values.chunks_exact(num_cols).take(real_rows).enumerate() {
        if r & 1 == 0 {
            even.extend_from_slice(row);
        } else {
            odd.extend_from_slice(row);
        }
    }
    (even, odd)
}

/// Generate the GKR circuit's first layer from raw chip data.
///
/// Port of
/// `LogupGkrCpuTraceGenerator::generate_first_layer`.
///
/// Inputs:
/// - `chips`: per-chip (sends + receives) lookup specs (in BTreeSet
///   iteration order on the host side).
/// - `preprocessed_traces`: per-chip raw preprocessed traces.
///   `preprocessed_traces[i]` may be empty (`width == 0`).
/// - `shared_trace_mles`: the shared per-chip analytic main-trace MLE
///   (chip-index order).  A host chip's `PaddedMle` carries a real inner
///   (`guts == the raw trace`); a device-resident / unexercised chip is a
///   `dummy` (inner `None`, width 0) whose real cells come from the
///   per-shard device provider via the GPU hook.
/// - `alpha`, `betas`: post-commit challenges.  `betas` length must be
///   `1 + max_interaction_arity` (slot 0 is for `argument_index`,
///   slots 1..=arity are for the per-column values).
/// - `global`: the cross-shard `(α_g, β_g)` the global-scope lookups
///   use instead; `None` when the chips have none.
/// - `num_row_variables`: `log₂` of the per-shard padded row count
///   (max chip height, rounded up).  Must satisfy `>= 1`.
///
/// Output: a [`LogUpGkrCpuLayer<F, EF>`] with one
/// `(numerator_0, numerator_1, denominator_0, denominator_1)` table
/// per chip, each of shape `2^(num_row_variables - 1) × num_interactions`.
/// `num_row_variables` on the layer is set to `original - 1`
/// (the row MSB has been fixed).  `num_interaction_variables` is
/// `log₂` of the sum of the per-chip raw interaction counts, rounded up
/// to a power of two.
pub fn generate_first_layer<F, EF, A>(
    chips: &[&Chip<F, A>],
    preprocessed_traces: &[crate::multilinear::PaddedMle<F>],
    shared_trace_mles: &[PaddedMle<F>],
    alpha: EF,
    betas: &[EF],
    global: Option<(EF, &[EF])>,
    num_row_variables: usize,
) -> LogUpGkrCpuLayer<F, EF>
where
    F: PrimeField,
    EF: ExtensionField<F>,
    A: MachineAir<F>,
{
    generate_first_layer_with_rows::<F, EF, A>(
        chips,
        preprocessed_traces,
        shared_trace_mles,
        alpha,
        betas,
        global,
        num_row_variables,
        false,
    )
}

/// [`generate_first_layer`] over a shard that carries the zk random rows
/// when `zk_rows` is set: past a chip's real height
/// ([`crate::multilinear::PaddedMle::zk_real_height`]) every lookup counts
/// its numerator less that of an all-zero row.
#[allow(clippy::too_many_arguments)]
pub fn generate_first_layer_with_rows<F, EF, A>(
    chips: &[&Chip<F, A>],
    preprocessed_traces: &[crate::multilinear::PaddedMle<F>],
    shared_trace_mles: &[PaddedMle<F>],
    alpha: EF,
    betas: &[EF],
    global: Option<(EF, &[EF])>,
    num_row_variables: usize,
    zk_rows: bool,
) -> LogUpGkrCpuLayer<F, EF>
where
    F: PrimeField,
    EF: ExtensionField<F>,
    A: MachineAir<F>,
{
    assert!(num_row_variables >= 1, "num_row_variables must be >= 1");
    assert_eq!(chips.len(), shared_trace_mles.len(), "chip count vs main trace count");
    assert_eq!(chips.len(), preprocessed_traces.len(), "chip count vs preprocessed trace count");

    let mut numerator_0: Vec<RowMajorTable<F>> = Vec::with_capacity(chips.len());
    let mut denominator_0: Vec<RowMajorTable<EF>> = Vec::with_capacity(chips.len());
    let mut numerator_1: Vec<RowMajorTable<F>> = Vec::with_capacity(chips.len());
    let mut denominator_1: Vec<RowMajorTable<EF>> = Vec::with_capacity(chips.len());
    let mut total_chip_interactions: usize = 0;

    for ((chip, pm), prep_trace) in
        chips.iter().zip(shared_trace_mles.iter()).zip(preprocessed_traces.iter())
    {
        let (mt_values, mt_width): (&[F], usize) = match pm.inner().as_ref() {
            Some(mle) => (mle.guts().as_slice(), pm.num_polynomials()),
            None => (&[], 0),
        };
        let interactions: Vec<(&Lookup<F>, bool)> = chip
            .sends()
            .iter()
            .map(|s| (s, true))
            .chain(chip.receives().iter().map(|r| (r, false)))
            .collect();
        let num_interactions = interactions.len();

        let zk_real: Option<usize> = (zk_rows && mt_width > 0).then(|| {
            pm.zk_real_height().unwrap_or_else(|| {
                panic!("zk random rows: chip {} carries no real height", chip.name())
            })
        });
        let (numer_mat, denom_mat) = build_chip_interaction_tables_masked::<F, EF>(
            &interactions,
            mt_values,
            mt_width,
            prep_trace.real_trace_ref(),
            alpha,
            betas,
            global,
            zk_real,
        );

        let chip_height: usize = numer_mat.values.len().checked_div(num_interactions).unwrap_or(0);
        debug_assert!(chip_height <= 1usize << num_row_variables);
        let real_upper = chip_height.div_ceil(2);
        let real_lower = chip_height / 2;
        let (n_upper, n_lower) =
            split_real_parity(&numer_mat.values, num_interactions, chip_height);
        let (d_upper, d_lower) =
            split_real_parity(&denom_mat.values, num_interactions, chip_height);

        total_chip_interactions += num_interactions;
        let make_table = |cells: Vec<F>, real_rows: usize| -> RowMajorTable<F> {
            RowMajorTable::from_padded_cells(
                cells,
                num_row_variables - 1,
                num_interactions,
                real_rows,
            )
        };
        let make_table_ef = |cells: Vec<EF>, real_rows: usize| -> RowMajorTable<EF> {
            RowMajorTable::from_padded_cells(
                cells,
                num_row_variables - 1,
                num_interactions,
                real_rows,
            )
        };

        numerator_0.push(make_table(n_upper, real_upper));
        numerator_1.push(make_table(n_lower, real_lower));
        denominator_0.push(make_table_ef(d_upper, real_upper));
        denominator_1.push(make_table_ef(d_lower, real_lower));
    }

    let num_interaction_variables =
        total_chip_interactions.max(1).next_power_of_two().trailing_zeros() as usize;

    LogUpGkrCpuLayer {
        numerator_0,
        denominator_0,
        numerator_1,
        denominator_1,
        num_row_variables: num_row_variables - 1,
        num_interaction_variables,
    }
}

#[cfg(test)]
mod tests {
    use p3_field::PrimeCharacteristicRing;
    use p3_koala_bear::KoalaBear;

    use super::*;
    use crate::Challenge;

    type SC = crate::koala_bear_poseidon2::KoalaBearPoseidon2;
    type EF = Challenge<SC>;

    #[test]
    fn split_real_parity_deinterleaves_rows() {
        let values: Vec<u32> = vec![10, 11, 20, 21, 30, 31];
        let (even, odd) = split_real_parity(&values, 2, 3);
        assert_eq!(even, vec![10, 11, 30, 31]);
        assert_eq!(odd, vec![20, 21]);
        let values: Vec<u32> = vec![1, 2];
        let (even, odd) = split_real_parity(&values, 2, 1);
        assert_eq!(even, vec![1, 2]);
        assert!(odd.is_empty());
        let (even, odd) = split_real_parity::<u32>(&[], 2, 0);
        assert!(even.is_empty() && odd.is_empty());
    }

    #[test]
    fn generate_interaction_vals_signs_multiplicity_for_receives() {
        use p3_air::{PairCol, VirtualPairCol};

        let interaction = Lookup {
            values: vec![],
            multiplicity: VirtualPairCol::new(
                vec![(PairCol::Main(0), KoalaBear::ONE)],
                KoalaBear::ZERO,
            ),
            kind: crate::lookup::LookupKind::Byte,
            scope: crate::air::LookupScope::Local,
            instance: 0,
        };
        let main_row = vec![KoalaBear::from_u32(7)];

        let alpha = EF::from_u32(11);
        let beta_0 = EF::from_u32(13);
        let betas = vec![beta_0];

        let (n_send, _) = generate_interaction_vals::<KoalaBear, EF>(
            &interaction,
            &[],
            &main_row,
            true,
            alpha,
            &betas,
        );
        let (n_recv, _) = generate_interaction_vals::<KoalaBear, EF>(
            &interaction,
            &[],
            &main_row,
            false,
            alpha,
            &betas,
        );
        assert_eq!(n_send, KoalaBear::from_u32(7));
        assert_eq!(n_recv, -KoalaBear::from_u32(7));
    }

    #[test]
    fn generate_interaction_vals_denominator_includes_argument_index() {
        use p3_air::{PairCol, VirtualPairCol};

        let interaction_byte = Lookup {
            values: vec![],
            multiplicity: VirtualPairCol::new(
                vec![(PairCol::Main(0), KoalaBear::ONE)],
                KoalaBear::ZERO,
            ),
            kind: crate::lookup::LookupKind::Byte,
            scope: crate::air::LookupScope::Local,
            instance: 0,
        };
        let interaction_range = Lookup {
            values: vec![],
            multiplicity: VirtualPairCol::new(
                vec![(PairCol::Main(0), KoalaBear::ONE)],
                KoalaBear::ZERO,
            ),
            kind: crate::lookup::LookupKind::Range,
            scope: crate::air::LookupScope::Local,
            instance: 0,
        };
        let main_row = vec![KoalaBear::ONE];
        let alpha = EF::ZERO;
        let beta_0 = EF::from_u32(2);
        let betas = vec![beta_0];

        let (_, d_byte) = generate_interaction_vals::<KoalaBear, EF>(
            &interaction_byte,
            &[],
            &main_row,
            true,
            alpha,
            &betas,
        );
        let (_, d_range) = generate_interaction_vals::<KoalaBear, EF>(
            &interaction_range,
            &[],
            &main_row,
            true,
            alpha,
            &betas,
        );
        assert_eq!(d_byte, EF::from_u32(2 * 4));
        assert_eq!(d_range, EF::from_u32(2 * 5));
    }
}
