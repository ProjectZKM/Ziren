use super::*;

/// The programs of the global proofs unwind the global hash chain from
/// its end to its origin, lane by lane, and the shards' programs wind it
/// forward again through the host's chain values. A program rejects a
/// proof under a challenge derived from another chain end and a round on
/// a lane that does not exist, and a round moved to another lane leaves
/// the chain elsewhere.
#[test]
#[serial]
#[ignore = "proves a core execution; run with --ignored"]
fn global_round_program_opens_the_committed_round() -> Result<()> {
    use std::panic::{catch_unwind, AssertUnwindSafe};
    setup_logger();
    let elf = test_artifacts::FIBONACCI_ELF;
    let prover = ZKMProver::<DefaultProverComponents>::new_with_vk_verification(Some(false));
    let (_, pk_d, program, vk) = prover.setup(elf);
    let mut opts = ZKMProverOpts::default();
    opts.core_opts.shard_size = 1 << 10;
    let core = prover.prove_core(&pk_d, program, &fib_stdin(10), opts, ZKMContext::default())?;
    let machine = prover.core_prover.machine();
    let chain = prover.global_chain(&vk.vk, &core.proof.0);
    let h_star = *chain.last().unwrap();
    let inputs = prover.get_recursion_global_round_inputs(
        &vk.vk,
        &core.proof.0,
        &core.proof.1,
        &prover.global_chain_context(&vk.vk, &core.proof.0),
    )?;
    let lanes_in_use = core
        .proof
        .0
        .iter()
        .filter(|shard| machine.global_round_binding(shard).is_some())
        .map(|shard| shard.global_chain_lane)
        .collect::<std::collections::BTreeSet<_>>();
    assert!(lanes_in_use.len() > 1, "the proof's global rounds are on one lane");

    let execute = |program: Arc<RecursionProgram<KoalaBear>>, ws: Vec<_>| {
        let mut runtime = RecursionRuntime::<Val<InnerSC>, Challenge<InnerSC>, _>::new(
            program,
            prover.compress_prover.machine().config().perm.clone(),
        );
        runtime.witness_stream = ws.into();
        match catch_unwind(AssertUnwindSafe(|| runtime.run())) {
            Ok(Ok(())) => Some(runtime.record.public_values),
            _ => None,
        }
    };
    let run = |input: &zkm_recursion_circuit::machine::ZKMGlobalRoundWitnessValues<CoreSC>| {
        let mut ws = Vec::new();
        Witnessable::<InnerConfig>::write(input, &mut ws);
        execute(prover.global_round_program(input).0, ws)
    };
    let run_shard = |input: &ZKMCoreWitnessValues<CoreSC>| {
        let mut ws = Vec::new();
        Witnessable::<InnerConfig>::write(input, &mut ws);
        execute(prover.recursion_program(input).0, ws)
    };

    let mut after = h_star;
    let mut units = 0u64;
    for input in inputs.iter() {
        let public_values = run(input).expect("the honest global proof is rejected");
        assert_eq!(public_values.global_chain_start, after, "the extended chain head differs");
        assert_eq!(
            public_values.global_chain_end,
            machine.global_chain_value(&input.global_chain_heads)
        );
        assert_eq!(public_values.global_h_star, h_star);
        after = public_values.global_chain_end;
        units += u64::from(public_values.global_lookup_units.as_canonical_u32());
    }
    assert_eq!(after, chain[0], "the global proofs do not unwind the chain to its origin");
    let host_units: u64 = core
        .proof
        .0
        .iter()
        .filter_map(|shard| machine.global_round_binding(shard))
        .map(|round| zkm_pcs::logup_gkr::global_lookup_units(machine.global_lookup_count(&round)))
        .sum();
    assert_eq!(units, host_units, "the leaves count other global lookups than the host");

    let shard_inputs = prover.get_recursion_core_inputs(
        &vk.vk,
        &core.proof.0,
        &prover.global_chain_context(&vk.vk, &core.proof.0),
        false,
    );
    for (shard, input) in shard_inputs.iter().enumerate() {
        let public_values = run_shard(input).expect("the honest shard is rejected");
        assert_eq!(public_values.global_chain_start, chain[shard], "shard {shard} starts");
        assert_eq!(public_values.global_chain_end, chain[shard + 1], "shard {shard} ends");
    }

    let mut forged = inputs[0].clone();
    forged.global_h_star[0] += KoalaBear::ONE;
    assert!(run(&forged).is_none(), "a global proof passed under another chain end");

    let mut no_lane = inputs[0].clone();
    no_lane.global_chain_lane = zkm_pcs::logup_gkr::GLOBAL_CHAIN_LANE_COUNT as u8;
    assert!(run(&no_lane).is_none(), "a global proof passed on a lane that does not exist");

    let mut other_lane = inputs[0].clone();
    other_lane.global_chain_lane = (other_lane.global_chain_lane + 1) % 8;
    assert_ne!(
        run(&other_lane).map(|public_values| public_values.global_chain_start),
        Some(h_star),
        "a global proof on another lane still starts at the chain end"
    );

    let committing = core
        .proof
        .0
        .iter()
        .position(|shard| machine.global_round_binding(shard).is_some())
        .expect("a shard commits a global round");
    let mut no_lane = shard_inputs[committing].clone();
    no_lane.global_round_lanes[0] = zkm_pcs::logup_gkr::GLOBAL_CHAIN_LANE_COUNT as u8;
    assert!(run_shard(&no_lane).is_none(), "a shard passed on a lane that does not exist");

    let mut other_lane = shard_inputs[committing].clone();
    other_lane.global_round_lanes[0] = (other_lane.global_round_lanes[0] + 1) % 8;
    assert_ne!(
        run_shard(&other_lane).map(|public_values| public_values.global_chain_end),
        Some(chain[committing + 1]),
        "a shard on another lane still ends at the host's chain value"
    );
    Ok(())
}

/// The largest global proof the grouping makes of each family of
/// global-round chips at each class of stacking blocks has a program that
/// fits a recursion pin class, and the bound on a proof's rounds counts
/// the cells of that program's main round from above: by the estimate
/// alone while the rounds commit at most 256 stacking blocks together,
/// and with what a round adds past that otherwise. The programs are
/// built from the shapes' placeholders. Four families at six classes,
/// less the class of 256 blocks for the two memory tables, which the row
/// cube keeps below it. The tallest table of each program fits the row
/// cube of the recursion machines and is counted from above by the rows
/// estimate that bounds the rounds of a proof.
#[test]
#[ignore = "builds two dozen global-round programs; run with --ignored"]
fn global_round_shapes_fit_a_pin_class() {
    use rayon::prelude::*;
    use zkm_pcs::logup_gkr::{
        global_round_leaf_cells, global_round_leaf_rows, GLOBAL_LEAF_CELLS,
        GLOBAL_LEAF_FIXED_CELLS, GLOBAL_LEAF_FIXED_ROWS, GLOBAL_LEAF_WIDE_ROUND_CELLS,
    };
    let prover = ZKMProver::<DefaultProverComponents>::new_with_vk_verification(Some(false));
    let machine = prover.core_prover.machine();
    let widths = prover
        .compress_prover
        .machine()
        .chips()
        .iter()
        .map(|chip| {
            (
                <_ as zkm_pcs::air::MachineAir<KoalaBear>>::name(chip),
                <_ as p3_air::BaseAir<KoalaBear>>::width(chip),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let mut largest = BTreeMap::new();
    for shape in crate::shapes::ZKMProofShape::generate_global_rounds(machine) {
        let crate::shapes::ZKMProofShape::GlobalRound(shape) = shape else {
            panic!("not a global-round shape")
        };
        let rounds = largest.entry((shape.chips, shape.blocks)).or_insert(0);
        *rounds = shape.rounds.max(*rounds);
    }
    let shapes = largest
        .into_iter()
        .map(|((chips, blocks), rounds)| zkm_recursion_circuit::machine::ZKMGlobalRoundShape {
            chips,
            blocks,
            rounds,
        })
        .collect::<Vec<_>>();
    assert!(shapes.iter().any(|shape| shape.rounds > 24) && shapes.len() >= 23);
    shapes.par_iter().for_each(|shape| {
        let input =
            zkm_recursion_circuit::machine::ZKMGlobalRoundWitnessValues::dummy(machine, shape);
        let program = zkm_recursion_circuit::machine::programs::build_global_round_program(
            machine,
            &input,
            machine.max_log_row_count(),
        );
        let rows = RecursionShapeConfig::<KoalaBear, CompressAir<KoalaBear>>::organic_shape(
            &RecursionShapeConfig::<KoalaBear, CompressAir<KoalaBear>>::program_heights(&program),
        );
        assert!(
            RecursionShapeConfig::<KoalaBear, CompressAir<KoalaBear>>::class_for_rows(&rows)
                .is_some(),
            "the program of {shape:?} fits no pin class"
        );
        let tallest = rows.values().copied().max().unwrap_or(0);
        let rows_estimate =
            GLOBAL_LEAF_FIXED_ROWS + shape.rounds * global_round_leaf_rows(shape.blocks);
        assert!(
            tallest <= 1 << prover.compress_prover.machine().max_log_row_count()
                && tallest <= rows_estimate,
            "the program of {shape:?} has a table of {tallest} rows, counted as \
             {rows_estimate}"
        );
        let cells: usize = rows.iter().map(|(chip, rows)| rows * widths[chip]).sum();
        let columns: usize = shape
            .chips
            .iter()
            .map(|name| {
                let chip = machine
                    .chips()
                    .iter()
                    .find(|chip| <_ as zkm_pcs::air::MachineAir<KoalaBear>>::name(*chip) == *name)
                    .expect("a chip of the machine");
                <_ as p3_air::BaseAir<KoalaBear>>::width(chip)
            })
            .sum();
        let estimate = GLOBAL_LEAF_FIXED_CELLS
            + shape.rounds * global_round_leaf_cells(shape.blocks, shape.chips.len(), columns);
        assert!(
            shape.rounds == 1 || estimate <= GLOBAL_LEAF_CELLS,
            "the grouping makes a proof of {shape:?}, counted as {estimate} cells"
        );
        let wide = if shape.rounds * shape.blocks > 256 {
            shape.rounds * GLOBAL_LEAF_WIDE_ROUND_CELLS
        } else {
            0
        };
        assert!(
            cells <= estimate + wide,
            "the program of {shape:?} commits {cells} cells, counted as {}",
            estimate + wide
        );
    });
}

/// Shards that ran different things commit one family of tables in their
/// global rounds, the tables a shard lacks without rows, so their rounds
/// share a global proof. The keccak guest's execution shards hold local
/// memory and syscalls and its precompile shard local memory and
/// precompile syscalls: one global proof opens rounds of both, the host
/// verifies the execution, every program unwinds the chain and sums the
/// lookups as the host does, and the program of that proof is proven. A
/// table without rows adds nothing to a round's lookups, and a proof in
/// which it claims rows is rejected. The placeholder of the proof's
/// shape builds the same program.
#[test]
#[serial]
#[ignore = "proves a core execution; run with --ignored"]
fn global_round_program_opens_rounds_of_one_family() -> Result<()> {
    use p3_field::BasedVectorSpace;
    setup_logger();
    let prover = ZKMProver::<DefaultProverComponents>::new_with_vk_verification(Some(false));
    let (_, pk_d, program, vk) = prover.setup(test_artifacts::KECCAK_SPONGE_ELF);
    let machine = prover.core_prover.machine();
    let opts = ZKMCoreOpts { shard_size: 1 << 10, ..ZKMCoreOpts::default() };
    let (shard_proofs, committed, global, challenger) = prove_records_on_chain_lanes(
        &prover,
        &pk_d,
        &program,
        &ZKMStdin::default(),
        opts,
        |_| true,
        |_| 3,
    )?;
    let with_rows = |round: usize| {
        committed[round]
            .1
            .chips
            .iter()
            .filter(|(_, height)| *height > 0)
            .map(|(name, _)| name.as_str())
            .collect::<BTreeSet<_>>()
    };
    for (round, (_, binding, _)) in committed.iter().enumerate() {
        let family = machine.global_family(with_rows(round)).expect("the round's family");
        assert!(
            binding.chips.iter().map(|(name, _)| name).eq(family.iter()),
            "round {round} commits {:?}, its family is {family:?}",
            binding.chips
        );
    }
    let groups = machine
        .global_proof_groups_by_lane(
            committed.iter().enumerate().map(|(round, (lane, binding, _))| (*lane, binding, round)),
            zkm_pcs::global_rounds_per_proof(),
        )
        .into_iter()
        .map(|group| group.into_iter().map(|(_, round)| round).collect::<Vec<_>>())
        .collect::<Vec<_>>();
    let mixed = groups
        .iter()
        .position(|group| {
            group.iter().map(|&round| with_rows(round)).collect::<BTreeSet<_>>().len() > 1
        })
        .unwrap_or_else(|| {
            panic!(
                "no global proof opens rounds with different tables: {:?}",
                groups
                    .iter()
                    .map(|group| group.iter().map(|&round| with_rows(round)).collect())
                    .collect::<Vec<Vec<_>>>()
            )
        });
    let prove = |group: &[usize]| {
        let rounds = group
            .iter()
            .map(|&round| (&committed[round].1, committed[round].2.clone()))
            .collect::<Vec<_>>();
        prover
            .core_prover
            .prove_global_rounds(&pk_d, &rounds, &global, &challenger)
            .expect("the global proof")
    };
    let global_proofs = groups.iter().map(|group| prove(group)).collect::<Vec<_>>();
    let core_proof = zkm_pcs::MachineProof {
        shard_proofs: shard_proofs.clone(),
        global_proofs: global_proofs.clone(),
    };
    machine
        .verify(&vk.vk, &core_proof, &mut machine.config().challenger())
        .expect("the host rejects the execution");

    let chain = prover.global_chain(&vk.vk, &shard_proofs);
    let h_star = *chain.last().unwrap();
    let inputs = prover.get_recursion_global_round_inputs(
        &vk.vk,
        &shard_proofs,
        &global_proofs,
        &prover.global_chain_context(&vk.vk, &shard_proofs),
    )?;
    let group_of = |input: &zkm_recursion_circuit::machine::ZKMGlobalRoundWitnessValues<CoreSC>| {
        global_proofs
            .iter()
            .position(|proof| {
                proof.jagged_shard_proof.main_commitment == input.proofs[0].main_commitment
            })
            .expect("the input holds one of the global proofs")
    };
    let mut after = h_star;
    let mut units = 0u64;
    for input in inputs.iter() {
        let group = group_of(input);
        let rounds = groups[group].iter().map(|&round| &committed[round].1).collect::<Vec<_>>();
        let host_sum = machine
            .verify_global_proof(&vk.vk, &challenger, &rounds, &global_proofs[group], &global)
            .expect("the host rejects the global proof");
        let public_values =
            run_global_leaf(&prover, input).expect("the honest global proof is rejected");
        assert_eq!(public_values.global_chain_start, after, "the extended chain head differs");
        assert_eq!(
            public_values.global_sum.as_slice(),
            host_sum.as_basis_coefficients_slice(),
            "the leaf sums other lookups than the host"
        );
        after = public_values.global_chain_end;
        units += u64::from(public_values.global_lookup_units.as_canonical_u32());
    }
    assert_eq!(after, chain[0], "the global proofs do not unwind the chain to its origin");
    let host_units: u64 = committed
        .iter()
        .map(|(_, round, _)| {
            zkm_pcs::logup_gkr::global_lookup_units(machine.global_lookup_count(round))
        })
        .sum();
    assert_eq!(units, host_units, "the leaves count other global lookups than the host");

    let leaf = inputs
        .iter()
        .find(|input| group_of(input) == mixed)
        .expect("the proof of rounds with different tables has a leaf");
    prove_global_leaf(&prover, leaf);
    let rounds = groups[mixed].iter().map(|&round| &committed[round].1).collect::<Vec<_>>();
    placeholder_builds_the_program_of(&prover, &global_round_shape(&prover, &rounds), leaf);

    let empty = leaf.proofs[0]
        .chip_heights
        .values()
        .position(|height| *height == 0)
        .expect("a round of the proof holds a table without rows");
    let mut claimed = leaf.clone();
    let degree = &mut claimed.proofs[0].opened_values.chips[empty].quotient[0];
    *degree.last_mut().unwrap() = zkm_pcs::InnerChallenge::ONE;
    assert!(
        run_global_leaf(&prover, &claimed).is_none(),
        "a table without rows passed with a row claimed"
    );
    Ok(())
}

/// A global round past the smallest class commits the stacking blocks of
/// its class, the next power of two, and its global proof commits the
/// same: the memory shard of a guest that hashes 1.5 MiB commits a global
/// round whose cells fill 24 blocks at 32, the shard verifies, its global
/// proof opens the commitment the shard made and the host and the program
/// accept it. The placeholder of that shape builds the same program.
#[test]
#[serial]
#[ignore = "proves a memory shard; run with --ignored"]
fn global_round_commits_the_blocks_of_its_class() -> Result<()> {
    use p3_field::BasedVectorSpace;
    setup_logger();
    let prover = ZKMProver::<DefaultProverComponents>::new_with_vk_verification(Some(false));
    let (_, pk_d, program, vk) = prover.setup(test_artifacts::SHA2_RUST_ELF);
    let machine = prover.core_prover.machine();
    let input = vec![7u8; 3 << 19];
    let mut stdin = ZKMStdin::new();
    stdin.write(&ZKMPublicValues::from(input.as_slice()).hash().to_vec());
    stdin.write(&input);
    let (shard_proofs, committed, global, challenger) = prove_records_on_chain_lanes(
        &prover,
        &pk_d,
        &program,
        &stdin,
        ZKMCoreOpts::default(),
        |record| {
            !record.global_memory_initialize_events.is_empty()
                || !record.global_memory_finalize_events.is_empty()
        },
        |_| 0,
    )?;
    machine
        .verify_shard_proofs(
            &vk.vk,
            &zkm_pcs::MachineProof { shard_proofs: shard_proofs.clone(), global_proofs: vec![] },
            &mut machine.config().challenger(),
        )
        .expect("the host rejects the memory shards");

    let log_stack = zkm_pcs::jagged_pcs::DEFAULT_LOG_STACKING_HEIGHT as usize;
    let blocks_of = |proof: &ShardProof<CoreSC>, before_main: usize| {
        let zkm_pcs::shard_level::shard_proof::EvaluationProof::Bundle(bundle) =
            &proof.jagged_shard_proof.evaluation_proof
        else {
            panic!("the proof carries no opening")
        };
        let rounds = &bundle.whir_proof.batch_evaluations;
        rounds[rounds.len() - 1 - before_main].len()
    };
    let natural = |round: &zkm_pcs::logup_gkr::GlobalRoundBinding<KoalaBear>| {
        let cells: usize = round
            .chips
            .iter()
            .map(|(name, height)| {
                let chip = machine
                    .chips()
                    .iter()
                    .find(|chip| <_ as zkm_pcs::air::MachineAir<KoalaBear>>::name(*chip) == *name)
                    .unwrap();
                height * <_ as p3_air::BaseAir<KoalaBear>>::width(chip)
            })
            .sum();
        zkm_pcs::jagged::committed_dense_len(cells, log_stack) >> log_stack
    };
    let (shard, (_, round, tables)) = shard_proofs
        .iter()
        .zip(committed.iter())
        .find(|(_, (_, round, _))| !natural(round).is_power_of_two())
        .expect("a memory shard whose global round fills no power of two of blocks");
    let class = natural(round).next_power_of_two();
    assert!(
        class > zkm_pcs::jagged::GLOBAL_ROUND_PIN_BLOCKS,
        "the round fills {} blocks, within the smallest class",
        natural(round)
    );
    assert_eq!(blocks_of(shard, 1), class, "the shard commits its global round at its class");

    let global_proof = prover
        .core_prover
        .prove_global_rounds(&pk_d, &[(round, tables.clone())], &global, &challenger)
        .expect("the global proof");
    assert_eq!(blocks_of(&global_proof, 0), class, "the global proof commits the class");
    assert_eq!(
        global_proof.jagged_shard_proof.main_commitment,
        shard.jagged_shard_proof.global_round().expect("the shard's global round").commitment,
        "the global proof commits another round than its shard"
    );
    let host_sum = machine
        .verify_global_proof(&vk.vk, &challenger, &[round], &global_proof, &global)
        .expect("the host rejects the global proof");

    let mut global_proofs = vec![global_proof];
    for (_, other, tables) in committed.iter().filter(|(_, other, _)| other != round) {
        global_proofs.push(
            prover
                .core_prover
                .prove_global_rounds(&pk_d, &[(other, tables.clone())], &global, &challenger)
                .expect("the global proof"),
        );
    }
    let inputs = prover.get_recursion_global_round_inputs(
        &vk.vk,
        &shard_proofs,
        &global_proofs,
        &prover.global_chain_context(&vk.vk, &shard_proofs),
    )?;
    let leaf = inputs
        .iter()
        .find(|input| {
            input.proofs[0].main_commitment == global_proofs[0].jagged_shard_proof.main_commitment
        })
        .expect("the global proof has a leaf");
    let public_values =
        run_global_leaf(&prover, leaf).expect("the honest global proof is rejected");
    assert_eq!(
        public_values.global_chain_end,
        machine.global_chain_value(&leaf.global_chain_heads),
        "the leaf ends the chain elsewhere than the host"
    );
    assert_eq!(
        public_values.global_sum.as_slice(),
        host_sum.as_basis_coefficients_slice(),
        "the leaf sums other lookups than the host"
    );
    placeholder_builds_the_program_of(&prover, &global_round_shape(&prover, &[round]), leaf);
    Ok(())
}

/// A global proof opens several rounds of one lane, one in each table
/// slot, and its program steps the lane over them in slot order: the
/// programs of a proof of three rounds and of one of as many rounds as a
/// proof opens unwind the chain as the host does and carry the host's
/// sums and lookup counts. Every program commits no more cells than the
/// bound on a proof's rounds counts for it, and the program of the
/// largest proof is proven. A proof whose slots hold the rounds in
/// another order verifies but leaves the chain elsewhere, and has no
/// place among the leaves; a slot whose commitment is replaced by another
/// round's is rejected.
#[test]
#[serial]
#[ignore = "proves a core execution; run with --ignored"]
fn global_round_program_opens_the_rounds_of_a_grouped_proof() -> Result<()> {
    use p3_field::BasedVectorSpace;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    setup_logger();
    let prover = ZKMProver::<DefaultProverComponents>::new_with_vk_verification(Some(false));
    let (_, pk_d, program, vk) = prover.setup(test_artifacts::FIBONACCI_ELF);
    let machine = prover.core_prover.machine();
    let (shard_proofs, committed, global, challenger) =
        prove_shards_on_chain_lanes(&prover, &pk_d, &program, 4200, |round| {
            if round % 8 == 7 {
                2
            } else {
                5
            }
        })?;
    let lane = (0..committed.len()).filter(|&round| committed[round].0 == 5).collect::<Vec<_>>();
    let most = zkm_pcs::logup_gkr::MAX_GLOBAL_ROUNDS_PER_PROOF.min(
        zkm_pcs::logup_gkr::global_rounds_within_the_row_cube(
            machine.global_round_blocks(&committed[lane[0]].1),
        ),
    );
    assert!(lane.len() >= 3 + most, "lane 5 holds {} of {} rounds", lane.len(), committed.len());

    let prove = |rounds: &[usize]| {
        let rounds = rounds
            .iter()
            .map(|&round| (&committed[round].1, committed[round].2.clone()))
            .collect::<Vec<_>>();
        prover
            .core_prover
            .prove_global_rounds(&pk_d, &rounds, &global, &challenger)
            .expect("the global proof")
    };
    let mut global_proofs = vec![prove(&lane[..3]), prove(&lane[3..3 + most])];
    let rest = machine.global_proof_groups_by_lane(
        committed
            .iter()
            .enumerate()
            .filter(|(round, _)| !lane[..3 + most].contains(round))
            .map(|(round, (lane, binding, _))| (*lane, binding, round)),
        zkm_pcs::global_rounds_per_proof(),
    );
    for group in rest {
        global_proofs.push(prove(&group.iter().map(|(_, round)| *round).collect::<Vec<_>>()));
    }
    let core_proof = zkm_pcs::MachineProof {
        shard_proofs: shard_proofs.clone(),
        global_proofs: global_proofs.clone(),
    };
    machine
        .verify(&vk.vk, &core_proof, &mut machine.config().challenger())
        .expect("the host rejects the grouped global proofs");

    let chain = prover.global_chain(&vk.vk, &shard_proofs);
    let h_star = *chain.last().unwrap();
    let inputs = prover.get_recursion_global_round_inputs(
        &vk.vk,
        &shard_proofs,
        &global_proofs,
        &prover.global_chain_context(&vk.vk, &shard_proofs),
    )?;
    let run = |input: &zkm_recursion_circuit::machine::ZKMGlobalRoundWitnessValues<CoreSC>| {
        let mut ws = Vec::new();
        Witnessable::<InnerConfig>::write(input, &mut ws);
        let mut runtime = RecursionRuntime::<Val<InnerSC>, Challenge<InnerSC>, _>::new(
            prover.global_round_program(input).0,
            prover.compress_prover.machine().config().perm.clone(),
        );
        runtime.witness_stream = ws.into();
        match catch_unwind(AssertUnwindSafe(|| runtime.run())) {
            Ok(Ok(())) => Some(runtime.record.public_values),
            _ => None,
        }
    };
    let opens = |input: &zkm_recursion_circuit::machine::ZKMGlobalRoundWitnessValues<CoreSC>,
                 proof: &ShardProof<CoreSC>| {
        proof.jagged_shard_proof.main_commitment == input.proofs[0].main_commitment
    };
    let rounds_of =
        |input: &zkm_recursion_circuit::machine::ZKMGlobalRoundWitnessValues<CoreSC>| {
            let proof = global_proofs
                .iter()
                .find(|proof| opens(input, proof))
                .expect("the input holds one of the global proofs");
            (proof, machine.global_proof_rounds(proof).expect("the proof's rounds"))
        };
    let host_sum = |input: &zkm_recursion_circuit::machine::ZKMGlobalRoundWitnessValues<CoreSC>| {
        let (proof, rounds) = rounds_of(input);
        machine
            .verify_global_proof(
                &vk.vk,
                &challenger,
                &rounds.iter().collect::<Vec<_>>(),
                proof,
                &global,
            )
            .expect("the host rejects the global proof")
    };
    let compress_machine = prover.compress_prover.machine();
    let widths = compress_machine
        .chips()
        .iter()
        .map(|chip| {
            (
                <_ as zkm_pcs::air::MachineAir<KoalaBear>>::name(chip),
                <_ as p3_air::BaseAir<KoalaBear>>::width(chip),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let main_cells = |program: &RecursionProgram<KoalaBear>| -> usize {
        let heights =
            RecursionShapeConfig::<KoalaBear, CompressAir<KoalaBear>>::program_heights(program);
        RecursionShapeConfig::<KoalaBear, CompressAir<KoalaBear>>::organic_shape(&heights)
            .iter()
            .map(|(chip, rows)| rows * widths[chip])
            .sum()
    };

    let mut after = h_star;
    let mut units = 0u64;
    let mut three = None;
    let mut rounds_opened = Vec::new();
    for input in inputs.iter() {
        let public_values = run(input).expect("the honest global proof is rejected");
        assert_eq!(public_values.global_chain_start, after, "the extended chain head differs");
        assert_eq!(
            public_values.global_chain_end,
            machine.global_chain_value(&input.global_chain_heads)
        );
        assert_eq!(
            public_values.global_sum.as_slice(),
            host_sum(input).as_basis_coefficients_slice(),
            "the leaf sums other lookups than the host"
        );
        after = public_values.global_chain_end;
        units += u64::from(public_values.global_lookup_units.as_canonical_u32());
        rounds_opened.push(input.rounds());
        let counted = zkm_pcs::logup_gkr::GLOBAL_LEAF_FIXED_CELLS
            + rounds_of(input)
                .1
                .iter()
                .map(|round| machine.global_round_leaf_cells(round))
                .sum::<usize>();
        let cells = main_cells(&prover.global_round_program(input).0);
        assert!(
            cells <= counted,
            "the program of a proof of {} rounds commits {cells} cells, counted as {counted}",
            input.rounds()
        );
        if opens(input, &global_proofs[0]) {
            three = Some((input, public_values));
        }
    }
    assert_eq!(after, chain[0], "the global proofs do not unwind the chain to its origin");
    assert!(rounds_opened.contains(&most), "the proofs open {rounds_opened:?} rounds");
    let host_units: u64 = committed
        .iter()
        .map(|(_, round, _)| {
            zkm_pcs::logup_gkr::global_lookup_units(machine.global_lookup_count(round))
        })
        .sum();
    assert_eq!(units, host_units, "the leaves count other global lookups than the host");

    let widest = inputs
        .iter()
        .find(|input| opens(input, &global_proofs[1]))
        .expect("the proof of the most rounds has a leaf");
    prove_global_leaf(&prover, widest);

    let (honest, honest_values) = three.expect("a proof of three rounds of lane 5");
    let swapped = prove(&[lane[1], lane[0], lane[2]]);
    let mut swapped_proofs = global_proofs.clone();
    swapped_proofs[0] = swapped.clone();
    let swapped_core = zkm_pcs::MachineProof {
        shard_proofs: shard_proofs.clone(),
        global_proofs: swapped_proofs.clone(),
    };
    machine
        .verify(&vk.vk, &swapped_core, &mut machine.config().challenger())
        .expect("the host verifier takes the rounds of a global proof in any order");
    assert!(
        prover
            .get_recursion_global_round_inputs(
                &vk.vk,
                &shard_proofs,
                &swapped_proofs,
                &prover.global_chain_context(&vk.vk, &shard_proofs),
            )
            .is_err(),
        "a global proof that opens its rounds out of the lane's order was given a leaf"
    );
    let swapped_values = run(&prover.get_recursion_global_round_input(
        &vk.vk,
        &swapped,
        honest.global_chain_heads,
        honest.global_chain_lane,
        h_star,
    ))
    .expect("a valid global proof is rejected");
    assert_eq!(swapped_values.global_chain_end, honest_values.global_chain_end);
    assert_ne!(
        swapped_values.global_chain_start, honest_values.global_chain_start,
        "rounds opened out of the lane's order still link the chain"
    );

    let mut observed = honest.clone();
    let slots = &mut observed.proofs[0].preceding_rounds;
    slots[0].commitment = slots[1].commitment;
    assert!(run(&observed).is_none(), "a slot passed under another round's commitment");

    let mut replaced = honest.clone();
    let slots = &mut replaced.proofs[0].preceding_rounds;
    slots[0] = slots[1];
    assert!(run(&replaced).is_none(), "a slot passed as another round");

    let mut exchanged = honest.clone();
    exchanged.proofs[0].preceding_rounds.swap(0, 1);
    assert!(run(&exchanged).is_none(), "two slots passed with their commitments exchanged");

    let mut last = honest.clone();
    let proof = &mut last.proofs[0];
    core::mem::swap(&mut proof.preceding_rounds[1].commitment, &mut proof.main_commitment);
    assert!(run(&last).is_none(), "the last slot passed under another round's commitment");
    Ok(())
}
