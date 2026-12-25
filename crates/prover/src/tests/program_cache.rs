use super::*;

/// A cached key is the key `setup` would rebuild for the program: the same
/// verifying-key hash, one build, then hits on the same `Arc`.
#[test]
fn recursion_pk_cache_matches_a_fresh_setup() {
    use crate::components::DefaultProverComponents;
    use crate::shapes::{ZKMCompressProgramShape, ZKMProofShape};
    let prover = ZKMProver::<DefaultProverComponents>::new();
    let rec = prover.compress_shape_config.as_ref().expect("recursion shape config");
    let shape = ZKMProofShape::generate(rec, REDUCE_BATCH_SIZE).next().expect("a shape");
    let program = prover.program_from_shape(ZKMCompressProgramShape::from_proof_shape(
        shape,
        VK_MERKLE_TREE_HEIGHT,
    ));
    let fresh = prover.compress_prover.setup(&program).1.hash_koalabear();
    let first = prover.recursion_pk_cached(&program, || {
        let (pk, vk) = prover.compress_prover.setup(&program);
        (prover.compress_prover.pk_to_host(&pk), vk)
    });
    let second = prover.recursion_pk_cached(&program, || panic!("the second lookup must hit"));
    assert_eq!(first.1.hash_koalabear(), fresh);
    assert!(Arc::ptr_eq(&first, &second));
    let g = prover.recursion_pks_cache.lock().unwrap();
    assert_eq!((g.hits, g.misses, g.builds, g.waits), (1, 1, 1, 0));
}

/// The wrap program cache key is stable for one shrink shape and changes
/// with the chip heights. Independently built programs for the same dummy
/// input shape are byte-identical.
#[test]
fn wrap_program_shape_key_follows_the_shrink_shape() {
    use crate::components::DefaultProverComponents;
    let prover = ZKMProver::<DefaultProverComponents>::uninitialized();
    let input = |rows: &[(String, usize)]| ZKMWrapWitnessValues::<ShrinkSC> {
        vks_and_proofs: vec![zkm_recursion_circuit::stark::dummy_vk_and_shard_proof_rows(
            prover.shrink_prover.machine(),
            rows,
        )],
        vk_merkle_data: ZKMMerkleProofWitnessValues::dummy(1, VK_MERKLE_TREE_HEIGHT),
    };
    let mut rows: Vec<(String, usize)> = ZKMProver::<DefaultProverComponents>::shrink_shape()
        .clone_into_hash_map()
        .into_iter()
        .collect();
    rows.sort();
    let (a, b) = (input(&rows), input(&rows));
    assert_eq!(a.shape_key(), b.shape_key());
    let mut taller = rows.clone();
    taller[0].1 *= 2;
    assert_ne!(a.shape_key(), input(&taller).shape_key());
    assert_eq!(
        bincode::serialize(&*prover.wrap_program(&a)).unwrap(),
        bincode::serialize(&*prover.wrap_program(&b)).unwrap(),
    );
}

/// After prewarming, another dummy input at the frozen shrink shape
/// hits the program cache.
#[test]
fn wrap_program_prewarm_populates_cache() {
    use crate::components::DefaultProverComponents;
    let prover = ZKMProver::<DefaultProverComponents>::uninitialized();
    prover.prewarm_wrap_program();
    let (program, digest) = prover.wrap_program_cached(&prover.dummy_wrap_input());
    assert_eq!(digest, zkm_recursion_core::setup_digest(&program));
    let cache = prover.wrap_programs_cache.lock().unwrap();
    assert_eq!((cache.hits, cache.misses), (1, 1));
}

/// The wrap keys are the one source of the wrap verifying key, and a second
/// wrap program is rejected instead of replacing them.
///
/// `cargo test -r -p zkm-prover tests::program_cache::wrap_keys_reject_a_second_program -- --ignored`
#[test]
#[ignore]
fn wrap_keys_reject_a_second_program() {
    use crate::components::DefaultProverComponents;
    let prover = ZKMProver::<DefaultProverComponents>::uninitialized();
    assert!(prover.wrap_vk().is_none());
    prover.prewarm_wrap_keys();
    let (program, digest) = prover.wrap_program_cached(&prover.dummy_wrap_input());
    let keys = prover.wrap_keys_cached(&program, digest).expect("the same program hits");
    let vk_bytes = bincode::serialize(&keys.1).unwrap();
    assert_eq!(
        bincode::serialize(&prover.wrap_vk().expect("the keys hold the vk")).unwrap(),
        vk_bytes
    );

    let mut other = digest;
    other[0] ^= 1;
    assert!(matches!(
        prover.wrap_keys_cached(&program, other),
        Err(ZKMRecursionProverError::WrapProgramMismatch { .. })
    ));
    assert_eq!(bincode::serialize(&prover.wrap_vk().expect("the keys stay")).unwrap(), vk_bytes);
}

/// The COMPOSE program-cache key
/// (`ZKMCompressWitnessValues::shape_key`) must satisfy exactly one
/// invariant — **equal `shape_key` implies a byte-identical compose
/// program** — because `compose_program` hands back the cached
/// program on a key hit.  This test pins both directions of that
/// invariant.
///
///   * Height bands do NOT split the key: the compose program is
///     height-agnostic — (1) the recursion-layer AREA PIN
///     (`RECURSION_LOG_TRACE_AREA` = 27) fixes every child bundle's
///     `log_dense_size` for any child whose natural area is under the
///     floor, so all bands commit at L=27 with identical stripe/round
///     counts; and (2) `chip_height_bits_from_opened_degrees`
///     DERIVES per-chip heights
///     from witnessed values instead of baking `builder.constant()`s.
///     MEASURED at bands 3/8/12/16: one shape_key, one 173,774,597-byte
///     program, byte-identical.
///
///   * `log_dense_size` MUST split the key: the area
///     pin is a FLOOR (`max(natural, 27)`), not a clamp, so a recursion
///     child
///     whose NATURAL jagged area exceeds 2^27 carries L > 27 (the
///     soundness compose band used by tendermint and goat lands at natural
///     L = 29; unpadded core shapes reach L = 31), and
///     L=27/28/29 build DIFFERENT programs
///     (measured 173.8 MB / 178.0 MB /
///     185.3 MB), so a key that collided across L would serve the wrong
///     cached program.
#[test]
#[serial]
fn compose_program_cache_key_implies_identical_program() {
    use zkm_pcs::air::MachineAir;
    use zkm_pcs::shape::OrderedShape;
    use zkm_recursion_circuit::machine::{
        ZKMCompressShape, ZKMCompressWithVkeyShape, ZKMCompressWitnessValues,
        ZKMMerkleProofWitnessValues,
    };

    let prover = ZKMProver::<DefaultProverComponents>::new();
    let compress_machine = prover.compress_prover.machine();

    let chip_names: Vec<String> =
        compress_machine.chips().iter().map(<_ as MachineAir<KoalaBear>>::name).collect();

    let arity = 4usize;
    let prog_bytes = |w: &ZKMCompressWitnessValues<InnerSC>| -> Vec<u8> {
        bincode::serialize(&*prover.build_compose_program_uncached(w))
            .expect("serialize compose program")
    };

    let shape_at_band = |log_h: usize| -> ZKMCompressWithVkeyShape {
        let proof_shape = || {
            OrderedShape::from_rows(
                &chip_names.iter().map(|n: &String| (n.clone(), 1usize << log_h)).collect::<Vec<(
                    String,
                    usize,
                )>>(
                ),
            )
        };
        let compress_shape =
            ZKMCompressShape::from((0..arity).map(|_| proof_shape()).collect::<Vec<_>>());
        ZKMCompressWithVkeyShape { compress_shape, merkle_tree_height: VK_MERKLE_TREE_HEIGHT }
    };

    let witness_low = ZKMCompressWitnessValues::<InnerSC>::dummy::<CompressAir<KoalaBear>>(
        compress_machine,
        &shape_at_band(3),
    );
    let witness_high = ZKMCompressWitnessValues::<InnerSC>::dummy::<CompressAir<KoalaBear>>(
        compress_machine,
        &shape_at_band(8),
    );

    let sk_low = witness_low.shape_key();
    let sk_high = witness_high.shape_key();
    assert_eq!(sk_low, sk_high, "expected shape_key to be height-INDEPENDENT within a pin class",);
    let bytes_low = prog_bytes(&witness_low);
    let bytes_high = prog_bytes(&witness_high);
    assert_eq!(
        bytes_low.len(),
        bytes_high.len(),
        "CACHE-KEY UNSOUND: equal shape_key ({sk_low:#018x}) but \
         different compose program LENGTH across bands — the compose \
         program stopped being height-agnostic; extend shape_key to cover \
         whichever field diverged",
    );
    assert!(
        bytes_low == bytes_high,
        "CACHE-KEY UNSOUND: equal shape_key ({sk_low:#018x}) and \
         equal length but different compose program BYTES across bands",
    );

    let at_rows = |rows: usize| -> ZKMCompressWitnessValues<InnerSC> {
        let proof_shape = OrderedShape::from_rows(
            &chip_names
                .iter()
                .map(|n: &String| (n.clone(), rows))
                .collect::<Vec<(String, usize)>>(),
        );
        let vks_and_proofs: Vec<_> = (0..arity)
            .map(|_| {
                zkm_recursion_circuit::stark::dummy_vk_and_shard_proof_rows::<
                    _,
                    CompressAir<KoalaBear>,
                >(compress_machine, &proof_shape.inner)
            })
            .collect();
        let vk_merkle_data =
            ZKMMerkleProofWitnessValues::dummy(vks_and_proofs.len(), VK_MERKLE_TREE_HEIGHT);
        ZKMCompressWitnessValues { vks_and_proofs, vk_merkle_data, is_complete: false }
    };

    let mut seen: std::collections::BTreeMap<u64, (usize, Vec<u8>)> =
        std::collections::BTreeMap::new();
    for rows in [32usize, 4_096, 65_536] {
        let w = at_rows(rows);
        let sk = w.shape_key();
        let bytes = prog_bytes(&w);
        if let Some((prev_rows, prev_bytes)) = seen.get(&sk) {
            assert!(
                *prev_bytes == bytes,
                "CACHE-KEY UNSOUND: children at {prev_rows} and {rows} rows \
                 share shape_key {sk:#018x} but build DIFFERENT compose programs \
                 ({} vs {} bytes).",
                prev_bytes.len(),
                bytes.len(),
            );
        }
        seen.insert(sk, (rows, bytes));
    }
    assert_eq!(
        seen.len(),
        1,
        "expected ONE shape_key for children at 32 / 4,096 / 65,536 rows \
         (the area pins make the compose program row-independent); got {} — a \
         field of the proof structure still follows the child's rows",
        seen.len(),
    );
    let w1 = at_rows(131_072);
    let sk1 = w1.shape_key();
    assert!(
        !seen.contains_key(&sk1),
        "a class-1 child shares the class-0 compose program key {sk1:#018x}",
    );
    let bytes1 = prog_bytes(&w1);
    assert!(
        seen.values().all(|(_, b)| *b != bytes1),
        "a class-1 child builds the class-0 compose program bytes",
    );
}

/// The NORMALIZE program-cache key
/// (`ZKMCoreWitnessValues::shape_key`) carries the same single
/// invariant as the compose one — **equal `shape_key` implies a
/// byte-identical normalize program** — since
/// `recursion_program` hands back the cached program on a hit.
///
/// The leaf layer is where this matters most: one node per core shard, and
/// core shards differ from one another only in their per-chip heights,
/// which the normalize circuit is deliberately agnostic to (heights are
/// Horner-recomposed from the WITNESSED per-chip `degree`, a fixed
/// `max_log_row_count + 1` felts wide).  So heights must NOT split the key
/// while the chip SET must.
#[test]
#[serial]
fn normalize_program_cache_key_implies_identical_program() {
    use zkm_recursion_circuit::machine::ZKMCoreWitnessValues;

    let prover = ZKMProver::<DefaultProverComponents>::new();
    let machine = prover.core_prover.machine();

    let prog_bytes = |w: &ZKMCoreWitnessValues<CoreSC>| -> Vec<u8> {
        bincode::serialize(&*prover.build_normalize_program_uncached(w))
            .expect("serialize normalize program")
    };

    let base: Vec<(String, usize)> = crate::shapes::ZKMProofShape::generate_normalize(machine)
        .into_iter()
        .find_map(|shape| match shape {
            crate::shapes::ZKMProofShape::Normalize(os) => Some(os.inner),
            _ => None,
        })
        .expect("the core machine admits at least one normalize shape");

    let witness_of = |rows: &[(String, usize)]| -> ZKMCoreWitnessValues<CoreSC> {
        ZKMCoreWitnessValues::dummy_rows(machine, rows, false)
    };

    let shrink_one = |idx: usize| -> Vec<(String, usize)> {
        let mut v = base.clone();
        v[idx].1 = (v[idx].1 / 2).max(1);
        v
    };
    let candidates: Vec<Vec<(String, usize)>> =
        std::iter::once(base.clone()).chain((0..base.len().min(4)).map(shrink_one)).collect();

    let mut by_key: std::collections::BTreeMap<u64, Vec<(usize, Vec<u8>)>> =
        std::collections::BTreeMap::new();
    for (n, hs) in candidates.iter().enumerate() {
        let w = witness_of(hs);
        by_key.entry(w.shape_key()).or_default().push((n, prog_bytes(&w)));
    }
    let collided: Vec<_> = by_key.iter().filter(|(_, v)| v.len() > 1).collect();
    assert!(
        !collided.is_empty(),
        "expected at least one shape_key collision across single-chip \
         height variants — without one the normalize cache can never hit",
    );
    for (k, members) in collided {
        let (first_idx, first) = &members[0];
        for (idx, bytes) in members.iter().skip(1) {
            assert_eq!(
                first.len(),
                bytes.len(),
                "NORMALIZE CACHE-KEY UNSOUND: variants {first_idx} and {idx} \
                 share shape_key {k:#018x} but build normalize programs of \
                 different LENGTH; extend shape_key to cover whichever \
                 field diverged",
            );
            assert!(
                first == bytes,
                "NORMALIZE CACHE-KEY UNSOUND: variants {first_idx} and {idx} \
                 share shape_key {k:#018x} and length but different BYTES",
            );
        }
    }

    let mut fewer = base.clone();
    fewer.pop();
    assert_ne!(
        witness_of(&fewer).shape_key(),
        witness_of(&base).shape_key(),
        "NORMALIZE CACHE-KEY UNSOUND: dropping a chip left the key \
         unchanged, so a shard missing that chip would be served the \
         wrong cached program",
    );
}

/// The normalize dummy core VK is faithful in its `chip_information`.
///
/// `StarkMachine::setup` records one entry per chip with a preprocessed
/// trace, in name order; the dummy (`dummy_vk_and_shard_proof`)
/// records the chips OF THE SHAPE that have one.  The two agree on every
/// reachable shape because every preprocessed chip of the core machine is
/// included in every shard, so its name is in every shard's chip set.
/// Both halves are asserted: unconditional inclusion, and equality on a
/// representative shape.
#[test]
#[serial]
fn normalize_dummy_core_vk_chip_information_is_faithful() {
    use zkm_core_executor::ExecutionRecord;
    use zkm_core_machine::mips::MipsAir;
    use zkm_pcs::air::MachineAir;
    use zkm_pcs::shape::OrderedShape;

    let prover = ZKMProver::<DefaultProverComponents>::new();
    let core_machine = prover.core_prover.machine();

    let empty = ExecutionRecord::default();
    let prep_chips: Vec<_> = core_machine
        .chips()
        .iter()
        .filter(|c| <_ as p3_air::BaseAir<KoalaBear>>::preprocessed_width(*c) > 0)
        .collect();
    assert!(!prep_chips.is_empty(), "the core machine has no preprocessed chip");
    for chip in &prep_chips {
        assert!(
            <_ as MachineAir<KoalaBear>>::included(*chip, &empty),
            "preprocessed chip {} is not in every shard, so a shape without it gives \
             the dummy VK fewer chip_information entries than the real one",
            <_ as MachineAir<KoalaBear>>::name(*chip)
        );
    }
    let expected: BTreeSet<String> =
        prep_chips.iter().map(|c| <_ as MachineAir<KoalaBear>>::name(*c)).collect();

    let mut inner: Vec<(String, usize)> =
        expected.iter().map(|name| (name.clone(), 16usize)).collect();
    inner.push(("AddSub".to_string(), 18));
    inner.push(("Branch".to_string(), 18));
    let shape = OrderedShape::from_log2_heights(&inner);
    let (dummy_vk, _proof) = zkm_recursion_circuit::stark::dummy_vk_and_shard_proof::<
        _,
        MipsAir<KoalaBear>,
    >(core_machine, &shape);
    let dummy_prep: BTreeSet<String> =
        dummy_vk.chip_information.iter().map(|(n, _, _)| n.clone()).collect();
    assert_eq!(
        dummy_prep, expected,
        "dummy core VK chip_information diverges from the machine's preprocessed set"
    );
}

#[test]
#[serial]
fn compose_program_emits_seqblock_parallel() {
    use zkm_pcs::air::MachineAir;
    use zkm_pcs::shape::OrderedShape;
    use zkm_recursion_circuit::machine::programs::build_compose_program;
    use zkm_recursion_circuit::machine::{
        PublicValuesOutputDigest, ZKMCompressShape, ZKMCompressWithVkeyShape,
        ZKMCompressWitnessValues,
    };

    let compress_machine = CompressAir::compress_machine(InnerSC::default());

    let chip_names: Vec<String> =
        compress_machine.chips().iter().map(<_ as MachineAir<KoalaBear>>::name).collect();
    let proof_shape = || {
        OrderedShape::from_rows(
            &chip_names
                .iter()
                .map(|n: &String| (n.clone(), 1usize << 3))
                .collect::<Vec<(String, usize)>>(),
        )
    };
    let n_inputs = 4;
    let compress_shape =
        ZKMCompressShape::from((0..n_inputs).map(|_| proof_shape()).collect::<Vec<_>>());
    let merkle_tree_height = 4;
    let shape = ZKMCompressWithVkeyShape { compress_shape, merkle_tree_height };

    let witness = ZKMCompressWitnessValues::<InnerSC>::dummy::<CompressAir<KoalaBear>>(
        &compress_machine,
        &shape,
    );
    assert_eq!(
        witness.vks_and_proofs.len(),
        n_inputs,
        "dummy witness should have {n_inputs} input proofs",
    );

    let max_log_row_count = compress_machine.max_log_row_count();
    let program = build_compose_program::<CompressAir<KoalaBear>>(
        &compress_machine,
        &witness,
        max_log_row_count,
        false,
        PublicValuesOutputDigest::Reduce,
    );

    let (n_par, n_subs, n_par_instrs) = program.seq_blocks.parallelism_summary();
    assert!(
        n_par >= 1,
        "compose program with {n_inputs} inputs should have ≥1 SeqBlock::Parallel block, got {n_par}",
    );
    let top_level_fanouts: Vec<usize> = program
        .seq_blocks
        .seq_blocks
        .iter()
        .filter_map(|b| match b {
            zkm_recursion_core::runtime::SeqBlock::Parallel(subs) => Some(subs.len()),
            zkm_recursion_core::runtime::SeqBlock::Basic(_) => None,
        })
        .collect();
    assert!(
        top_level_fanouts.contains(&n_inputs),
        "a top-level Parallel block should hold one sub-program per input \
         ({n_inputs}); top-level fan-outs were {top_level_fanouts:?}",
    );
    assert!(
        n_subs >= n_inputs,
        "the recursive sub-program total ({n_subs}) cannot be below the \
         top-level fan-out ({n_inputs})",
    );
    assert!(n_par_instrs > 0, "Parallel sub-programs should hold non-zero instructions",);

    let total_instrs = program.instruction_count();
    let pct = 100.0 * n_par_instrs as f64 / total_instrs as f64;
    tracing::info!(
        "[compose_emits_parallel] N={} parallel_blocks={} subs={} parallel_instrs={}/{} ({:.1}%)",
        n_inputs,
        n_par,
        n_subs,
        n_par_instrs,
        total_instrs,
        pct,
    );

    use zkm_recursion_core::runtime::{Instruction, SeqBlock};
    let mut hint_in_par: usize = 0;
    use zkm_recursion_core::runtime::AnalyzedInstruction;
    fn walk<F>(block: &SeqBlock<AnalyzedInstruction<F>>, hint: &mut usize, inside: bool) {
        match block {
            SeqBlock::Basic(b) => {
                if inside {
                    for instr in &b.instrs {
                        if let Instruction::Hint(h) = instr.inner() {
                            *hint += h.output_addrs_mults.len();
                        }
                    }
                }
            }
            SeqBlock::Parallel(subs) => {
                for sub in subs {
                    for sb in &sub.seq_blocks {
                        walk(sb, hint, true);
                    }
                }
            }
        }
    }
    for b in &program.seq_blocks.seq_blocks {
        walk(b, &mut hint_in_par, false);
    }
    tracing::info!("[compose_emits_parallel] hint_in_par={}", hint_in_par,);
}
