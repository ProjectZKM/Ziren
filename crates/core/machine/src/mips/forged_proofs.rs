//! Core proofs a prover forged, each rejected by the honest verifier: shard
//! proofs whose heights, sizes or openings are edited after proving, a proof
//! checked under another program's key, a first shard that leaves the program
//! image out, and global rounds opened under another challenge or committed in
//! the main round.

use std::sync::{Arc, OnceLock};

use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::KoalaBear;
use p3_matrix::dense::RowMajorMatrix;
use zkm_core_executor::{
    commit_instructions, syscalls::SyscallCode, ExecutionRecord, Instruction, Opcode, Program,
    ZKMContext, COMMIT_CHAIN_LEN,
};
use zkm_pcs::{
    koala_bear_poseidon2::KoalaBearPoseidon2, shard_level::shard_proof::EvaluationProof, CpuProver,
    MachineProof, MachineProver, MachineVerificationError, ShardProof, StarkGenericConfig,
    ZKMCoreOpts,
};

use crate::{
    bytes::columns::NUM_BYTE_MULT_COLS,
    io::ZKMStdin,
    mips::MipsAir,
    programs::tests::{fibonacci_program, sha3_chain_program, simple_program},
    u256_word::NUM_U256_ADD_SUB_COLS,
    utils::{
        fibonacci_stdin, multi_shard_opts, prove_edited, prove_raw, prove_with_context, raw_traces,
        rejection, shard_records, verify_core_proof, CoreGlobalChallenge, RawTraces,
    },
};

type SC = KoalaBearPoseidon2;
type EF = <SC as StarkGenericConfig>::Challenge;

fn prover() -> CpuProver<SC, MipsAir<KoalaBear>> {
    CpuProver::new(MipsAir::machine(KoalaBearPoseidon2::new()))
}

fn prove(program: &Program, stdin: &ZKMStdin) -> MachineProof<SC> {
    let prover = prover();
    let (pk, _) = prover.setup(program);
    prove_with_context::<SC, _>(
        &prover,
        &pk,
        program.clone(),
        stdin,
        ZKMCoreOpts::default(),
        ZKMContext::default(),
    )
    .unwrap()
    .0
}

/// The fibonacci program, or with `sha3` the sha3 chain, whose shards are
/// uniform precompile shards.
fn program(sha3: bool) -> Program {
    if sha3 {
        sha3_chain_program()
    } else {
        fibonacci_program()
    }
}

/// An honest proof of [`program`], proven once and checked to verify, for the
/// tests that forge copies of it.
fn honest_proof(sha3: bool) -> &'static MachineProof<SC> {
    static FIBONACCI: OnceLock<MachineProof<SC>> = OnceLock::new();
    static SHA3: OnceLock<MachineProof<SC>> = OnceLock::new();
    let (proof, stdin) =
        if sha3 { (&SHA3, ZKMStdin::new()) } else { (&FIBONACCI, fibonacci_stdin()) };
    proof.get_or_init(|| {
        let proof = prove(&program(sha3), &stdin);
        verify_core_proof(&program(sha3), &proof).unwrap();
        proof
    })
}

/// The honest verifier's reason for rejecting a copy of the honest proof of
/// [`program`] that `forge` edited.
fn rejection_of(sha3: bool, case: &str, forge: impl FnOnce(&mut MachineProof<SC>)) -> String {
    let mut proof = honest_proof(sha3).clone();
    forge(&mut proof);
    let error = verify_core_proof(&program(sha3), &proof)
        .err()
        .unwrap_or_else(|| panic!("{case}: the forged proof verified"));
    rejection(&error)
}

/// The shard, the position among the shard's openings and the name of the
/// first chip of at least four rows. The openings are in the order of the
/// chip names.
fn tall_chip(proof: &MachineProof<SC>) -> (usize, usize, String) {
    for (shard, proof) in proof.shard_proofs.iter().enumerate() {
        let jagged = proof.jagged_shard_proof.as_ref();
        for (chip, (name, opening)) in
            jagged.chip_heights.keys().zip(&jagged.opened_values.chips).enumerate()
        {
            if opening.log_degree >= 2 && opening.quotient.first().is_some_and(|d| !d.is_empty()) {
                return (shard, chip, name.clone());
            }
        }
    }
    panic!("no chip of four rows or more")
}

/// Makes chip `chip`, named `name`, claim `height` rows: in its opened degree
/// bits, which are the bits of the height, big-endian, when `bits`; and in
/// its log degree and the heights the transcript observes when `heights`.
fn claim_height(
    proof: &mut ShardProof<SC>,
    chip: usize,
    name: &str,
    height: usize,
    bits: bool,
    heights: bool,
) {
    let jagged = proof.jagged_shard_proof.as_mut();
    let opening = &mut jagged.opened_values.chips[chip];
    if bits {
        let len = opening.quotient[0].len();
        for (i, bit) in opening.quotient[0].iter_mut().enumerate() {
            *bit = EF::from_bool((height >> (len - 1 - i)) & 1 == 1);
        }
    }
    if heights {
        opening.log_degree = height.next_power_of_two().trailing_zeros() as usize;
        jagged.chip_heights.insert(name.to_string(), height);
    }
}

/// A chip that claims another height than its rows is rejected, whether the
/// height is changed everywhere the proof carries it, only in the heights the
/// transcript observes, or only in the opened degree bits.
#[test]
fn a_forged_chip_height_is_rejected() {
    for sha3 in [false, true] {
        let (shard, chip, name) = tall_chip(honest_proof(sha3));
        let height = honest_proof(sha3).shard_proofs[shard].jagged_shard_proof.chip_heights[&name];
        for (case, claimed, bits, heights) in [
            ("taller", 2 * height, true, true),
            ("shorter", height / 2, true, true),
            ("taller in the transcript", height + 1, false, true),
            ("taller in the degree bits", 2 * height, true, false),
            ("shorter in the degree bits", height / 2, true, false),
            ("empty in the degree bits", 0, true, false),
        ] {
            rejection_of(sha3, &format!("{name} {case}, sha3 {sha3}"), |proof| {
                claim_height(&mut proof.shard_proofs[shard], chip, &name, claimed, bits, heights)
            });
        }
    }
}

/// A chip a shard lacks is committed with no rows, and all its degree bits
/// are zero; one whose degree bits claim two rows is rejected.
#[test]
fn a_missing_chip_that_claims_rows_is_rejected() {
    let (shard, chip, name) = honest_proof(false)
        .shard_proofs
        .iter()
        .enumerate()
        .find_map(|(shard, proof)| {
            let jagged = proof.jagged_shard_proof.as_ref();
            jagged.chip_heights.keys().zip(&jagged.opened_values.chips).enumerate().find_map(
                |(chip, (name, opening))| {
                    let bits = opening.quotient.first()?;
                    (!bits.is_empty() && bits.iter().all(|bit| *bit == EF::ZERO))
                        .then(|| (shard, chip, name.clone()))
                },
            )
        })
        .expect("a shard lacks a chip");
    rejection_of(false, &name, |proof| {
        claim_height(&mut proof.shard_proofs[shard], chip, &name, 2, true, false)
    });
}

/// A chip that claims one row more than the row cube holds is rejected by
/// the bound on its height, before any other check reads the height.
#[test]
fn a_height_past_the_row_cube_is_rejected() {
    let (shard, chip, name) = tall_chip(honest_proof(false));
    let reason = rejection_of(false, "past the cube", |proof| {
        let len = proof.shard_proofs[shard].jagged_shard_proof.opened_values.chips[chip].quotient
            [0]
        .len();
        claim_height(&mut proof.shard_proofs[shard], chip, &name, (1 << (len - 1)) + 1, true, true)
    });
    assert!(reason.contains("is above the row cube"), "{reason}");
}

/// The main commitment binds the row and column count of every chip: a proof
/// whose opening claims one more column for a chip, or moves the boundary
/// between two chips' rows, is rejected.
#[test]
fn table_sizes_are_bound_to_the_main_commitment() {
    rejection_of(false, "one more column", |proof| {
        let packing = &mut first_bundle(proof).packing;
        let chip = packing.column_counts.iter().position(|&c| c > 0).unwrap();
        packing.column_counts[chip] += 1;
    });
    rejection_of(false, "a moved row boundary", |proof| {
        let packing = &mut first_bundle(proof).packing;
        assert!(packing.offsets.len() >= 3);
        packing.offsets[1] += 1;
    });
}

/// The opening of the first shard's main round.
fn first_bundle(proof: &mut MachineProof<SC>) -> &mut zkm_pcs::jagged_pcs::jagged::JaggedPcsProof {
    match &mut proof.shard_proofs[0].jagged_shard_proof.as_mut().evaluation_proof {
        EvaluationProof::Bundle(bundle) => bundle,
        _ => panic!("a core shard proof carries its opening as a bundle"),
    }
}

/// A zerocheck point shorter than the four skip slots, or empty, is rejected
/// with an error rather than read past its end.
#[test]
fn a_short_zerocheck_point_is_rejected() {
    for len in [2, 0] {
        let reason = rejection_of(false, &format!("a point of {len}"), |proof| {
            let point = &mut proof.shard_proofs[0].jagged_shard_proof.as_mut().zerocheck_proof;
            point.point_and_eval.0.truncate(len);
        });
        assert!(reason.contains("zerocheck point dim"), "{reason}");
    }
}

/// The LogUp-GKR openings of a chip are as wide as its columns. A
/// preprocessed opening appended to the main one, so the two still
/// concatenate to the committed columns but split elsewhere, and a dropped
/// preprocessed opening are both rejected by the width check.
#[test]
fn logup_openings_are_as_wide_as_the_chip() {
    for (missing, expected) in [
        (false, "LogUp-GKR main opening is"),
        (true, "LogUp-GKR preprocessed opening is 0 columns"),
    ] {
        let reason = rejection_of(false, expected, |proof| {
            let openings = &mut proof.shard_proofs[0]
                .jagged_shard_proof
                .as_mut()
                .logup_gkr_proof
                .logup_evaluations;
            let opening = openings
                .chip_openings
                .values_mut()
                .find(|o| {
                    o.preprocessed_trace_evaluations_full.as_ref().is_some_and(|p| !p.is_empty())
                })
                .expect("a chip with preprocessed columns");
            if missing {
                opening.preprocessed_trace_evaluations_full = None;
            } else {
                let preprocessed = opening.preprocessed_trace_evaluations_full.clone().unwrap();
                opening.main_trace_evaluations_full.as_mut().unwrap().extend(preprocessed);
            }
        });
        assert!(reason.contains(expected), "{reason}");
    }
}

/// The padding columns of a round are split one way, fixed by the round's
/// cells: one row moved between two padding columns, or a padding column a
/// row shorter, is rejected by that check.
#[test]
fn the_padding_columns_are_split_as_the_cells_fix() {
    let reason = rejection_of(false, "padding split", |proof| {
        let packing = &mut first_bundle(proof).packing;
        let columns = packing.offsets.len() - 1;
        let pads = packing.padding_heights.last_mut().expect("the main round has padding columns");
        let first = pads.iter().position(|h| *h > 0).expect("the main round has a padding row");
        pads[first] -= 1;
        if first + 1 < pads.len() {
            pads[first + 1] += 1;
            packing.offsets[columns - pads.len() + first + 1] -= 1;
        } else {
            packing.offsets[columns] -= 1;
            packing.total_values -= 1;
        }
    });
    assert!(reason.contains("padding columns are not the split"), "{reason}");
}

/// The main round's committed area is the one its cells fix: a proof that
/// claims one more stacking block is rejected before its opening is checked.
#[test]
fn the_committed_area_is_the_one_the_cells_fix() {
    let reason = rejection_of(false, "committed area", |proof| {
        let bundle = first_bundle(proof);
        bundle.commit.area += 1 << bundle.commit.log_stacking_height;
    });
    assert!(reason.contains("the round's area is"), "{reason}");
}

/// A shard has exactly the machine's public value slots: one more, in both
/// places the proof carries them, is rejected.
#[test]
fn a_shard_has_exactly_the_public_value_slots() {
    let reason = rejection_of(false, "extra public value", |proof| {
        let shard = &mut proof.shard_proofs[0];
        shard.public_values.push(KoalaBear::ZERO);
        shard.jagged_shard_proof.as_mut().public_values.push(KoalaBear::ZERO);
    });
    assert!(reason.contains("public_values length mismatch"), "{reason}");
}

/// A first shard whose proof drops the program image table to no rows is
/// rejected.
#[test]
fn the_first_shard_holds_the_image_table() {
    rejection_of(false, "image table of no rows", |proof| {
        proof.shard_proofs[0].jagged_shard_proof.chip_heights.insert("MemoryProgram".into(), 0);
    });
}

/// A program that commits the word its image holds at `IMAGE_WORD.0` as the
/// first word of its public digest, and zero for the others.
fn image_word_program() -> Program {
    let set = |register, value| Instruction::new(Opcode::ADD, register, 0, value, false, true);
    let mut instructions = commit_instructions([0; COMMIT_CHAIN_LEN]);
    assert_eq!(instructions[2], set(5, 0), "the word of the first commit");
    instructions[2] = Instruction::new(Opcode::LW, 5, 0, IMAGE_WORD.0, false, true);
    instructions.extend([
        set(4, 0),
        set(2, SyscallCode::HALT as u32),
        Instruction::new(Opcode::SYSCALL, 2, 4, 5, false, false),
    ]);
    let mut program = Program::new(instructions, 0x1000, 0x1000);
    program.image.insert(IMAGE_WORD.0, IMAGE_WORD.1);
    program
}

const IMAGE_WORD: (u32, u32) = (0x2_0000, 0xC0FF_EE11);

/// The records of [`image_word_program`] run from a memory without its image,
/// as shards `first_shard` onwards of a proof under the program's own key.
fn records_without_image(
    prover: &CpuProver<SC, MipsAir<KoalaBear>>,
    program: &Program,
    first_shard: u32,
) -> Vec<ExecutionRecord> {
    let mut without_image = program.clone();
    without_image.image.clear();
    let mut records =
        shard_records::<SC, _>(prover, &without_image, &ZKMStdin::new(), ZKMCoreOpts::default())
            .unwrap();
    for record in &mut records {
        assert_eq!(record.public_values.committed_value_digest[0], 0);
        record.program = Arc::new(program.clone());
        record.public_values.shard += first_shard - 1;
    }
    records
}

/// Only the first shard sends the program image, through its MemoryProgram
/// table. A prover that puts a shard without any preprocessed table first, and
/// the execution from the second shard on, would load no image: the program
/// would read zero for all its static data. The verifier rejects the first
/// shard for the tables it lacks.
#[test]
fn a_first_shard_without_the_preprocessed_tables_is_rejected() {
    let (prover, program) = (prover(), image_word_program());
    let honest = prove(&program, &ZKMStdin::new());
    verify_core_proof(&program, &honest).unwrap();

    let mut empty = ExecutionRecord::new(Arc::new(program.clone()));
    empty.public_values.shard = 1;
    empty.public_values.start_pc = program.pc_start;
    empty.public_values.next_pc = program.pc_start;
    empty.public_values.start_next_pc = program.pc_start + 4;
    empty.public_values.next_next_pc = program.pc_start + 4;
    let zero_rows = RowMajorMatrix::new(
        vec![KoalaBear::ZERO; 32 * NUM_U256_ADD_SUB_COLS],
        NUM_U256_ADD_SUB_COLS,
    );

    let mut records = records_without_image(&prover, &program, 2);
    let mut raw = vec![RawTraces::from([("U256AddSub".to_string(), zero_rows)])];
    raw.extend(records.iter().map(|record| raw_traces(&prover, record)));
    records.insert(0, empty);
    let forged = prove_raw(&prover, &program, raw, &records, |_, global| global.clone(), 1);

    let error = verify_core_proof(&program, &forged).expect_err("the program image was left out");
    let reason = rejection(&error);
    assert!(reason.contains("shard chip names or widths do not match the machine"), "{reason}");
}

/// The execution without the image is rejected when it holds the first shard,
/// whose MemoryProgram table sends the image.
#[test]
fn an_execution_without_the_image_is_rejected() {
    let (prover, program) = (prover(), image_word_program());
    let records = records_without_image(&prover, &program, 1);
    let raw = records.iter().map(|record| raw_traces(&prover, record)).collect();
    let proof = prove_raw(&prover, &program, raw, &records, |_, global| global.clone(), 1);
    assert!(matches!(
        verify_core_proof(&program, &proof),
        Err(MachineVerificationError::NonZeroCumulativeSum(..))
    ));
}

/// A proof of one program does not verify under the key of another, whose
/// preprocessed commitment differs.
#[test]
fn a_proof_does_not_verify_under_another_programs_key() {
    let machine = MipsAir::machine(KoalaBearPoseidon2::new());
    let (_, simple) = machine.setup(&simple_program());
    let (_, fibonacci) = machine.setup(&fibonacci_program());
    assert_ne!(format!("{:?}", simple.commit), format!("{:?}", fibonacci.commit));

    let proof = prove(&simple_program(), &ZKMStdin::new());
    verify_core_proof(&simple_program(), &proof).unwrap();
    assert!(verify_core_proof(&fibonacci_program(), &proof).is_err());
}

/// Fibonacci cut into several shards, each global proof opening up to
/// `rounds` consecutive global rounds under the challenge `challenge` picks
/// for the shard of its first round, from the one the chain fixes.
fn prove_in_global_proofs(
    prover: &CpuProver<SC, MipsAir<KoalaBear>>,
    rounds: usize,
    challenge: impl Fn(usize, &CoreGlobalChallenge) -> CoreGlobalChallenge,
) -> MachineProof<SC> {
    let proof = prove_edited(
        prover,
        &fibonacci_program(),
        &fibonacci_stdin(),
        multi_shard_opts(),
        |_, _| {},
        challenge,
        rounds,
    );
    assert!(proof.shard_proofs.len() >= 2, "{} shards", proof.shard_proofs.len());
    proof
}

/// The challenge of a global proof made from a digest other than the chain's
/// `h_star`, carrying the honest proof of work.
fn under_another_h_star(global: &CoreGlobalChallenge) -> CoreGlobalChallenge {
    let machine = MipsAir::<KoalaBear>::machine(KoalaBearPoseidon2::new());
    let mut h_star = global.h_star;
    h_star[0] += KoalaBear::ONE;
    let mut forged = zkm_pcs::logup_gkr::GlobalChallenge::grind(
        machine.config().challenger(),
        h_star,
        machine.global_beta_seed_dim(),
    );
    forged.pow_witness = global.pow_witness;
    forged
}

/// Global proofs that open one global round each, or several, close the
/// global bus of an honest execution in several shards.
#[test]
fn global_proofs_of_one_or_several_rounds_verify() {
    for rounds in [1, 3, zkm_pcs::logup_gkr::MAX_GLOBAL_ROUNDS_PER_PROOF] {
        let proof = prove_in_global_proofs(&prover(), rounds, |_, global| global.clone());
        let committed = proof
            .shard_proofs
            .iter()
            .filter(|p| p.jagged_shard_proof.global_round().is_some())
            .count();
        let most = proof
            .global_proofs
            .iter()
            .map(|p| p.jagged_shard_proof.preceding_rounds.len() + 1)
            .max()
            .unwrap_or(0);
        assert!(committed >= 3 && most == rounds.min(committed), "{committed} rounds, {most}");
        verify_core_proof(&fibonacci_program(), &proof).unwrap();
    }
}

/// Every global proof but the first opens its rounds under a challenge from
/// another `h_star`.
#[test]
fn a_global_proof_under_another_h_star_is_rejected() {
    let proof = prove_in_global_proofs(&prover(), 3, |shard, global| {
        if shard == 0 {
            global.clone()
        } else {
            under_another_h_star(global)
        }
    });
    assert!(matches!(
        verify_core_proof(&fibonacci_program(), &proof),
        Err(MachineVerificationError::InvalidGlobalProof(_))
    ));
}

/// The last shard's global round is opened under a challenge from another
/// `h_star`.
#[test]
fn a_shard_proven_under_another_h_star_is_rejected() {
    let shards = shard_records::<SC, _>(
        &prover(),
        &fibonacci_program(),
        &fibonacci_stdin(),
        multi_shard_opts(),
    )
    .unwrap()
    .len();
    let proof = prove_in_global_proofs(&prover(), 1, |shard, global| {
        if shard + 1 < shards {
            global.clone()
        } else {
            under_another_h_star(global)
        }
    });
    assert!(verify_core_proof(&fibonacci_program(), &proof).is_err());
}

/// A prover that commits MemoryLocal, whose messages are on the global bus,
/// in the main round, after the global challenge is fixed, is rejected.
#[test]
fn a_global_chip_committed_in_the_main_round_is_rejected() {
    let machine = MipsAir::machine(KoalaBearPoseidon2::new());
    let mut round = machine.global_round().cloned().unwrap();
    assert!(round.remove("MemoryLocal"));
    let prover = CpuProver::new(machine.with_global_round(Some(round)));
    let proof = prove_in_global_proofs(&prover, 1, |_, global| global.clone());
    assert!(verify_core_proof(&fibonacci_program(), &proof).is_err());
}

/// A chip's main trace and its preprocessed table are committed in different
/// rounds, each bound to its own row counts. A Byte table of 32 rows more
/// than its preprocessed table, which reads as zero on those rows, is
/// rejected: such rows would receive lookups the table does not hold.
#[test]
fn a_table_taller_than_its_preprocessed_table_is_rejected() {
    let prover = prover();
    let forged = prove_edited(
        &prover,
        &fibonacci_program(),
        &fibonacci_stdin(),
        ZKMCoreOpts::default(),
        |raw, _| {
            let byte = raw[0].get_mut("Byte").expect("every shard holds the Byte table");
            byte.values.extend(vec![KoalaBear::ZERO; 32 * NUM_BYTE_MULT_COLS]);
        },
        |_, global| global.clone(),
        1,
    );
    let error = verify_core_proof(&fibonacci_program(), &forged)
        .expect_err("a Byte table taller than its preprocessed table verified");
    let reason = rejection(&error);
    assert!(reason.contains("its preprocessed table"), "{reason}");
}
