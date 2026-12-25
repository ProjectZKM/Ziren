use p3_air::{Air, BaseAir, WindowAccess};
use p3_matrix::dense::RowMajorMatrix;
use rand::{rngs::StdRng, Rng, SeedableRng};

use super::*;
use crate::air::{AirLookup, LookupScope, MachineAir, ZKMAirBuilder};
use crate::koala_bear_poseidon2::KoalaBearPoseidon2;
use crate::multilinear::{PaddedMle, Padding};
use crate::shard_level::prover::{attach_keccak_layers, build_opened_values, keccak_out_at_zeta};
use crate::shard_level::row_gkr::top_level::prove_shard_logup_gkr_rows_with_rows;
use crate::shard_level::test_machine::{MockProgram, MockRecord};
use crate::shard_level::univariate_skip::{lagrange_weights, sum_over_domain};
use crate::shard_level::verifier::{
    verify_keccak_layers, verify_zerocheck_host, JaggedShardVerifier,
};
use crate::shard_level::zerocheck_prover::{
    prove_shard_zerocheck_with_rows, sample_zerocheck_batching_challenges, KeccakSlot,
};
use crate::{Chip, LookupKind, StarkGenericConfig};

type SC = KoalaBearPoseidon2;
type F = crate::InnerVal;
type EF = crate::InnerChallenge;
type Ch = crate::InnerChallenger;

/// No iota: the constants a padding row's zero flags select.
const NO_IOTA: [u64; 24] = [0; 24];

fn rand_ef(rng: &mut StdRng) -> EF {
    EF::from_basis_coefficients_fn(|_| F::from_u32(rng.gen::<u32>() >> 1))
}

fn rand_state(rng: &mut StdRng) -> [u64; 25] {
    core::array::from_fn(|_| rng.gen())
}

fn challenger() -> Ch {
    Ch::new(crate::inner_perm())
}

/// Rounds `first..first + n` with the constants `rc`.
fn rounds_with(state: &mut [u64; 25], first: usize, n: usize, rc: &[u64; 24]) {
    for r in first..first + n {
        keccak_rounds(state, r, 1);
        state[0] ^= RC[r] ^ rc[r];
    }
}

/// A row of the layer columns: a state, at most one flag, and an output state.
fn row(state: &[u64; 25], flag: Option<usize>, out: &[u64; 25]) -> Vec<F> {
    let mut row = vec![F::ZERO; WIDTH];
    for k in 0..STATE_BITS {
        row[COL_STATE + k] = F::from_u64((state[k / 64] >> (k % 64)) & 1);
    }
    if let Some(i) = flag {
        row[COL_FLAGS + i] = F::ONE;
    }
    for j in 0..OUT_LIMBS {
        row[COL_OUT + j] = F::from_u64((out[j / 4] >> (16 * (j % 4))) & 0xffff);
    }
    row
}

/// A padding row: no flag, and the rounds without iota.
fn padding_row(state: &[u64; 25]) -> Vec<F> {
    let mut out = *state;
    rounds_with(&mut out, 0, ROUNDS_PER_ROW, &NO_IOTA);
    row(state, None, &out)
}

/// `n` random permutations with the round constants `rc`, then zero rows.
fn trace_with(n: usize, height: usize, rc: &[u64; 24]) -> Vec<F> {
    let mut rng = StdRng::seed_from_u64(1);
    let mut cells = Vec::with_capacity(height * WIDTH);
    for _ in 0..n {
        let mut state = rand_state(&mut rng);
        for i in 0..ROWS_PER_PERM {
            let start = state;
            rounds_with(&mut state, ROUNDS_PER_ROW * i, ROUNDS_PER_ROW, rc);
            cells.extend(row(&start, Some(i), &state));
        }
    }
    cells.resize(height * WIDTH, F::ZERO);
    cells
}

fn column_at(cells: &[F], column: usize, point: &[EF]) -> EF {
    cells.chunks(WIDTH).enumerate().fold(EF::ZERO, |acc, (r, row)| {
        let eq = point
            .iter()
            .enumerate()
            .fold(EF::ONE, |a, (k, &p)| a * if (r >> k) & 1 == 1 { p } else { EF::ONE - p });
        acc + eq * row[column]
    })
}

/// A random LogUp point and the output limbs there.
fn openings(cells: &[F]) -> (Vec<EF>, Vec<EF>) {
    let mut rng = StdRng::seed_from_u64(3);
    let zeta: Vec<EF> = (0..22).map(|_| rand_ef(&mut rng)).collect();
    let out = (0..OUT_LIMBS).map(|j| column_at(cells, COL_OUT + j, &zeta)).collect();
    (zeta, out)
}

/// The layer map of one row's rounds is Keccak-f's for every flag, and Keccak-f
/// without iota when no flag is set.
#[test]
fn the_layer_map_is_keccak_f() {
    let mut rng = StdRng::seed_from_u64(11);
    let bits = |state: &[u64; 25], flag| row(state, flag, state)[..BOUND_COLUMNS].to_vec();
    let four_rounds = |state: &[u64; 25], flag| {
        (0..ROUNDS_PER_ROW).fold(bits(state, flag), |u, t| {
            let u = layer_outputs(Layer::Parity(t), &u);
            let u = layer_outputs(Layer::Theta(t), &u);
            layer_outputs(Layer::Chi(t), &u)
        })
    };
    let start = rand_state(&mut rng);
    let mut state = start;
    for i in 0..ROWS_PER_PERM {
        let before = state;
        rounds_with(&mut state, ROUNDS_PER_ROW * i, ROUNDS_PER_ROW, &RC);
        assert_eq!(four_rounds(&before, Some(i)), bits(&state, Some(i)), "row {i}");
    }
    let mut reference = start;
    p3_symmetric::Permutation::permute_mut(&p3_keccak::KeccakF, &mut reference);
    assert_eq!(state, reference);
    let mut padding = start;
    rounds_with(&mut padding, 0, ROUNDS_PER_ROW, &NO_IOTA);
    assert_eq!(four_rounds(&start, None), bits(&padding, None));
}

/// Honest layers verify, and leave the committed columns' values.  Padding rows may
/// hold any bits whose rounds they show.
#[test]
fn honest_layers_leave_claims_on_the_committed_columns() {
    let mut cells = trace_with(3, 21, &RC);
    cells.truncate(20 * WIDTH);
    cells.extend(padding_row(&rand_state(&mut StdRng::seed_from_u64(31))));
    let (zeta, out) = openings(&cells);
    let (proof, claims) = prove::<F, EF, _>(&cells, &zeta, &out, &mut challenger());
    assert_eq!(verify::<F, EF, _>(&proof, &zeta, &out, &mut challenger()).as_ref(), Ok(&claims));
    for (j, &v) in claims.values.iter().enumerate() {
        assert_eq!(column_at(&cells, j, &claims.point), v, "column {j}");
    }
}

#[test]
fn a_changed_sub_proof_is_rejected() {
    let cells = trace_with(2, 12, &RC);
    let (zeta, out) = openings(&cells);
    let (proof, _) = prove::<F, EF, _>(&cells, &zeta, &out, &mut challenger());
    let check = |proof: &_, zeta: &[EF], out: &[EF]| {
        verify::<F, EF, _>(proof, zeta, out, &mut challenger()).map(drop)
    };
    assert_eq!(check(&proof, &zeta, &out), Ok(()));

    let mut first_message = 0;
    let mut first_value = 0;
    for (k, layer) in layers().into_iter().enumerate() {
        let mut bad = proof.clone();
        bad.messages[first_message + layer.message_len() + 3] += EF::ONE;
        let error = KeccakLayersError::RoundSum { layer: k, round: 1 };
        assert_eq!(check(&bad, &zeta, &out), Err(error));
        let mut bad = proof.clone();
        bad.values[first_value + 100] += EF::ONE;
        assert_eq!(check(&bad, &zeta, &out), Err(KeccakLayersError::FinalClaim { layer: k }));
        first_message += layer.messages_len();
        first_value += layer.num_inputs();
    }

    let mut bad_out = out.clone();
    bad_out[7] += EF::ONE;
    let error = KeccakLayersError::RoundSum { layer: 0, round: 0 };
    assert_eq!(check(&proof, &zeta, &bad_out), Err(error));

    let mut short = proof.clone();
    short.values.pop();
    assert_eq!(check(&short, &zeta, &out), Err(KeccakLayersError::Shape));
    let mut long = proof.clone();
    long.messages.push(EF::ZERO);
    assert_eq!(check(&long, &zeta, &out), Err(KeccakLayersError::Shape));

    let mut degenerate = zeta.clone();
    degenerate[NUM_VARS + 1] = EF::ONE;
    assert_eq!(check(&proof, &degenerate, &out), Err(KeccakLayersError::ZeroScale));
}

/// A trace that is a consistent chain of another permutation (a changed round constant,
/// another row's constants, no iota).  The honest algorithm fails in the first round.  A
/// prover that runs the other permutation throughout fails at the chi layer of the first
/// wrong round it reaches, and only there: a verifier of that permutation accepts it.
#[test]
fn another_permutation_is_rejected_at_its_chi_layer() {
    let changed = |round: usize, bit: u32| {
        let mut rc = RC;
        rc[round] ^= 1 << bit;
        (rc, 3 * (ROUNDS_PER_ROW - 1 - round % ROUNDS_PER_ROW))
    };
    let shifted = core::array::from_fn(|r| RC[(r + ROUNDS_PER_ROW) % 24]);
    let cases = [
        changed(13, 3),
        changed(23, 63),
        changed(0, 0),
        changed(6, 31),
        (shifted, 0),
        (NO_IOTA, 0),
    ];
    for (rc, layer) in cases {
        let cells = trace_with(3, 18, &rc);
        let (zeta, out) = openings(&cells);
        let (proof, _) = prove::<F, EF, _>(&cells, &zeta, &out, &mut challenger());
        let error = verify::<F, EF, _>(&proof, &zeta, &out, &mut challenger()).unwrap_err();
        assert_eq!(error, KeccakLayersError::RoundSum { layer: 0, round: 0 });

        let mut backend = HostLayers::<F, EF>::with_constants(&cells, rc);
        let (proof, _) = prove_with::<F, EF, _, _>(&mut backend, &zeta, &out, &mut challenger());
        let error = verify::<F, EF, _>(&proof, &zeta, &out, &mut challenger()).unwrap_err();
        assert_eq!(error, KeccakLayersError::FinalClaim { layer });
        verify_with::<F, EF, _>(&proof, &zeta, &out, &mut challenger(), &rc).unwrap();
    }
}

/// The slot's messages sum to its claim, round after round, and end in the value the
/// verifier takes from the openings.
#[test]
fn the_binding_slot_sums_to_its_claim() {
    let height = 37;
    let cells = trace_with(6, height, &RC);
    let mut rng = StdRng::seed_from_u64(9);
    let claims = {
        let point: Vec<EF> = (0..NUM_VARS).map(|_| rand_ef(&mut rng)).collect();
        let values = (0..BOUND_COLUMNS).map(|j| column_at(&cells, j, &point)).collect();
        KeccakClaims { point, values }
    };
    let binding = ZerocheckBinding::new::<F, _>(&claims, &mut challenger());
    let rows = combined_rows::<F, EF>(&cells, binding.gamma);
    let skip = binding.skip_message::<F>(&skip_sums(&binding.block_eq(height), &rows));
    assert_eq!(sum_over_domain(&skip), binding.claim);

    let r0 = rand_ef(&mut rng);
    let weights = lagrange_weights::<F, EF>(r0);
    let table = HostBindingTable::new(&binding, &rows, &weights);
    let mut rounds = BindingRounds::new(&binding, &weights, table);
    let mut claim = horner(&skip, r0);
    let mut z = Vec::new();
    for _ in 0..18 {
        let message = rounds.message();
        assert_eq!(message[0] + horner(&message, EF::ONE), claim);
        let alpha = rand_ef(&mut rng);
        claim = horner(&message, alpha);
        rounds.fold(alpha);
        z.insert(0, alpha);
    }
    assert_eq!(rounds.final_value(), claim);

    let opened: Vec<EF> = (0..BOUND_COLUMNS)
        .map(|j| {
            cells.chunks(WIDTH).enumerate().fold(EF::ZERO, |acc, (r, row)| {
                let eq = z.iter().rev().enumerate().fold(EF::ONE, |a, (k, &p)| {
                    a * if (r >> (4 + k)) & 1 == 1 { p } else { EF::ONE - p }
                });
                acc + eq * weights[r % 16] * row[j]
            })
        })
        .collect();
    z.extend([r0; 4]);
    assert_eq!(binding.final_value::<F>(&z, &opened), claim);
}

/// The worker's columns without its buses: boolean bits and flags, and a lookup that
/// balances on its own.
struct Worker;

impl BaseAir<F> for Worker {
    fn width(&self) -> usize {
        WIDTH
    }
}

impl<AB: ZKMAirBuilder<F = F>> Air<AB> for Worker {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        for &c in &local[..BOUND_COLUMNS] {
            builder.assert_bool(c);
        }
        let lookup = || {
            AirLookup::new(vec![local[COL_OUT].into()], local[COL_FLAGS].into(), LookupKind::Byte)
        };
        builder.send(lookup(), LookupScope::Local);
        builder.receive(lookup(), LookupScope::Local);
    }
}

impl MachineAir<F> for Worker {
    type Record = MockRecord;
    type Program = MockProgram;
    type Error = std::convert::Infallible;

    fn name(&self) -> String {
        CHIP_NAME.to_string()
    }

    fn generate_trace(
        &self,
        _: &MockRecord,
        _: &mut MockRecord,
    ) -> Result<RowMajorMatrix<F>, Self::Error> {
        unreachable!("the tests build the traces")
    }

    fn included(&self, _: &MockRecord) -> bool {
        true
    }
}

/// Prove a shard of [`Worker`] up to the openings and check it with the shard verifier's
/// own steps.  A prover may run its layers on other rows (`layered`) than the committed
/// ones, and its zerocheck slot on yet others (`slot`).
fn check_shard(committed: &[F], layered: &[F], slot: &[F]) -> Result<(), String> {
    let cube = JaggedShardVerifier::production_default().max_log_row_count;
    let padded = |cells: &[F]| {
        crate::into_padded(RowMajorMatrix::new(cells.to_vec(), WIDTH), cube as u32, None)
    };
    let chip = Chip::new(Worker);
    let chips = [&chip];
    let traces = [padded(committed)];
    let preprocessed = [PaddedMle::dummy(cube as u32, Padding::Constant(F::ZERO, 0))];

    let mut prover = SC::default().challenger();
    let logup = prove_shard_logup_gkr_rows_with_rows::<F, EF, Worker, _>(
        &chips,
        &preprocessed,
        cube,
        &mut prover,
        &traces,
        None,
        false,
    );
    let mut verifier = prover.clone();
    let evaluations = &logup.logup_evaluations;
    let out = keccak_out_at_zeta(evaluations).unwrap();
    let (layers, claims) = prove::<F, EF, _>(layered, &evaluations.point, out, &mut prover);
    let (alpha, batch) = sample_zerocheck_batching_challenges::<SC>(&mut prover);
    let (zerocheck, at_z, _) = prove_shard_zerocheck_with_rows::<SC, Worker>(
        &chips,
        &preprocessed,
        &[],
        alpha,
        batch,
        evaluations,
        cube,
        &mut prover,
        &traces,
        false,
        None,
        Some(KeccakSlot { claims: &claims, trace: &padded(slot) }),
    );
    let heights = [(CHIP_NAME.to_string(), committed.len() / WIDTH)].into();
    let mut opened = build_opened_values::<SC, Worker>(&chips, at_z, &heights, cube);
    attach_keccak_layers::<SC, Worker>(&chips, &mut opened, layers);

    let keccak = verify_keccak_layers::<SC, Worker>(&chips, &opened, evaluations, &mut verifier)
        .map_err(|e| e.to_string())?;
    verify_zerocheck_host::<SC, Worker>(
        &chips,
        &zerocheck,
        evaluations,
        &[],
        cube,
        &mut verifier,
        &opened,
        None,
        keccak.as_ref(),
    )
    .map(drop)
    .map_err(|e| e.to_string())
}

/// Layers run on other state bits than the committed ones, with the same output limbs:
/// the layers verify, so only the binding slot can tell.  It does, whether the slot is
/// taken from the committed rows or from the others.  The row is a padding row, which is
/// on no bus.
#[test]
fn layers_on_other_rows_than_the_committed_are_rejected_by_the_binding() {
    let height = 32;
    let mut rng = StdRng::seed_from_u64(21);
    let honest = trace_with(5, height, &RC);
    let with_last_row = |last: Vec<F>| [&honest[..(height - 1) * WIDTH], &last].concat();
    let layered = with_last_row(padding_row(&rand_state(&mut rng)));
    assert_eq!(check_shard(&layered, &layered, &layered), Ok(()));

    let other_bits = row(&rand_state(&mut rng), None, &[0; 25]);
    let mut committed = layered.clone();
    committed[(height - 1) * WIDTH..][..STATE_BITS].copy_from_slice(&other_bits[..STATE_BITS]);
    for slot in [&committed, &layered] {
        let error = check_shard(&committed, &layered, slot).unwrap_err();
        assert!(error.starts_with("zerocheck"), "{error}");
    }

    let state = rand_state(&mut rng);
    let mut flagged_out = state;
    rounds_with(&mut flagged_out, 2 * ROUNDS_PER_ROW, ROUNDS_PER_ROW, &RC);
    let committed = with_last_row(row(&state, None, &flagged_out));
    let layered = with_last_row(row(&state, Some(2), &flagged_out));
    let error = check_shard(&committed, &layered, &layered).unwrap_err();
    assert!(error.starts_with("zerocheck"), "{error}");
}
