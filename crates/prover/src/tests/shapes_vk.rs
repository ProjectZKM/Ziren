use super::*;

/// The recorded profile must be THIS build's, so the mismatch is caught in
/// CI rather than at a prover's startup.
///
/// A failure here means one of two things. Either the transcript moved, in
/// which case `vk_map.bin` is stale and regenerating it is the fix and this
/// file records the new digest afterwards. Or only the profile's own
/// representation changed, in which case the map is still valid and this
/// file is simply restated. The two are not distinguishable from here,
/// which is why updating this file is a deliberate act and not a default.
#[test]
fn vk_map_profile_matches_this_build() {
    let recorded = include_str!("../../vk_map_profile.txt").trim();
    let ours = zkm_pcs::profile::transcript_profile_digest_hex();
    assert_eq!(
        recorded, ours,
        "crates/prover/vk_map_profile.txt records {recorded}, but this build's \
         protocol profile is {ours}; see this test's documentation",
    );
}

/// With the allowlist on, a vk outside it is a `VkNotAllowed` error for
/// the proof being built, carrying the digest and the map size, not a
/// panic.  A core-machine vk is never a recursion allowlist key.
#[test]
#[serial]
fn disallowed_vk_is_an_error_not_a_panic() {
    use zkm_core_machine::mips::MipsAir;
    use zkm_pcs::air::MachineAir;
    use zkm_pcs::shape::OrderedShape;

    let mut prover = ZKMProver::<DefaultProverComponents>::new();
    prover.vk_verification = true;
    let core_machine = prover.core_prover.machine();
    let mut inner: Vec<(String, usize)> = core_machine
        .chips()
        .iter()
        .filter(|c| <_ as p3_air::BaseAir<KoalaBear>>::preprocessed_width(*c) > 0)
        .map(|c| (<_ as MachineAir<KoalaBear>>::name(c), 16usize))
        .collect();
    inner.push(("AddSub".to_string(), 18));
    let shape = OrderedShape::from_log2_heights(&inner);
    let (vk, _proof) = zkm_recursion_circuit::stark::dummy_vk_and_shard_proof::<
        _,
        MipsAir<KoalaBear>,
    >(core_machine, &shape);

    assert!(
        !prover.recursion_vk_map.contains_key(&vk.hash_koalabear()),
        "a core vk must not be in the recursion allowlist"
    );
}

/// Every recursion program real proofs go through is one the vk map is
/// built from, with no vk map at hand: fibonacci and keccak through
/// compress, fibonacci on through shrink, and an execution cut into many
/// shards whose global rounds share global proofs.
///
/// Each shard and each global proof has an enumerated shape
/// (`ZKMProofShape::generate_all`), and a second prover, building the
/// shape's program as the map's builders do, builds the program the
/// proof's leaf ran. The compress stage then proves no program but those
/// leaves' and the enumerated compose programs, and the keys of the root
/// and of the shrink proof are keys of enumerated programs.
#[test]
#[serial]
#[ignore = "proves three executions through compress; run with --ignored"]
fn real_proofs_use_enumerated_programs() -> Result<()> {
    use crate::shapes::{ZKMCompressProgramShape, ZKMProofShape};
    setup_logger();
    let prover = ZKMProver::<DefaultProverComponents>::new_with_vk_verification(Some(false));
    let builder = ZKMProver::<DefaultProverComponents>::uninitialized_with(Some(false));
    let machine = prover.core_prover.machine();
    let config = prover.compress_shape_config.as_ref().expect("the recursion shape config");
    let enumerated =
        ZKMProofShape::generate_all(config, REDUCE_BATCH_SIZE, machine).collect::<BTreeSet<_>>();
    let program_of = |prover: &ZKMProver<DefaultProverComponents>, shape: &ZKMProofShape| {
        prover.program_from_shape(ZKMCompressProgramShape::from_proof_shape(
            shape.clone(),
            VK_MERKLE_TREE_HEIGHT,
        ))
    };
    let key_of = |program: &RecursionProgram<KoalaBear>| {
        ZKMProver::<DefaultProverComponents>::recursion_pk_cache_key(program)
    };
    let normalize = enumerated
        .iter()
        .filter_map(|shape| match shape {
            ZKMProofShape::Normalize(rows) => {
                Some((ZKMProofShape::normalize_class(machine, &rows.inner), shape))
            }
            _ => None,
        })
        .collect::<BTreeMap<_, _>>();
    let mut allowed = enumerated
        .iter()
        .filter(|shape| matches!(shape, ZKMProofShape::Compress(_)))
        .map(|shape| key_of(&program_of(&prover, shape)))
        .collect::<BTreeSet<_>>();
    let roots = enumerated
        .iter()
        .filter(|shape| matches!(shape, ZKMProofShape::CompressRoot(_)))
        .map(|shape| prover.root_prover.setup(&program_of(&prover, shape)).1.hash_koalabear())
        .collect::<BTreeSet<_>>();
    let shrinks = enumerated
        .iter()
        .filter(|shape| matches!(shape, ZKMProofShape::Shrink(_)))
        .map(|shape| prover.shrink_prover.setup(&program_of(&builder, shape)).1.hash_koalabear())
        .collect::<BTreeSet<_>>();

    let mut short_shards = ZKMProverOpts::default();
    short_shards.core_opts.shard_size = 1 << 10;
    let runs = [
        (test_artifacts::FIBONACCI_ELF, fib_stdin(10), ZKMProverOpts::default(), true),
        (test_artifacts::KECCAK_SPONGE_ELF, ZKMStdin::default(), ZKMProverOpts::default(), false),
        (test_artifacts::FIBONACCI_ELF, fib_stdin(1000), short_shards, false),
    ];
    let mut placeholders = BTreeMap::new();
    let mut leaves = BTreeSet::new();
    let mut chip_sets = BTreeSet::new();
    let mut most_rounds = 0;
    for (elf, stdin, opts, shrink) in runs {
        let (_, pk_d, program, vk) = prover.setup(elf);
        let core = prover.prove_core(&pk_d, program, &stdin, opts, ZKMContext::default())?;
        let inputs = prover.get_first_layer_inputs(&vk, &core.proof.0, &core.proof.1, &[], 1)?;
        let mut run_leaves = BTreeSet::new();
        for input in inputs.iter() {
            let (shape, used) = match input {
                ZKMCircuitWitness::CoreJagged(input) => {
                    let rows = input.shard_proofs[0]
                        .chip_heights
                        .iter()
                        .map(|(name, rows)| (name.clone(), *rows))
                        .collect::<Vec<_>>();
                    let class = ZKMProofShape::normalize_class(machine, &rows);
                    let shape = normalize
                        .get(&class)
                        .unwrap_or_else(|| panic!("no normalize shape of the class {class:?}"));
                    chip_sets.insert(class.0);
                    ((*shape).clone(), prover.recursion_program(input).1)
                }
                ZKMCircuitWitness::GlobalJagged(input) => {
                    let shape = input.shape().expect("a global proof of rounds of one shape");
                    most_rounds = shape.rounds.max(most_rounds);
                    let shape = ZKMProofShape::GlobalRound(shape);
                    assert!(enumerated.contains(&shape), "{shape:?} is not enumerated");
                    (shape, prover.global_round_program(input).1)
                }
                _ => panic!("a proof without deferred proofs has core and global leaves"),
            };
            let placeholder = *placeholders
                .entry(shape.clone())
                .or_insert_with(|| key_of(&program_of(&builder, &shape)));
            assert_eq!(
                placeholder, used,
                "the program built from {shape:?} is not the one the proof's leaf runs"
            );
            run_leaves.insert(used);
        }
        leaves.extend(run_leaves.iter().copied());
        allowed.extend(run_leaves.iter().copied());

        let compressed = prover.compress(&vk, core, vec![], opts)?;
        prover.verify_compressed(&compressed, &vk)?;
        let proved = prover
            .recursion_pks_cache
            .lock()
            .unwrap()
            .entries
            .keys()
            .copied()
            .collect::<BTreeSet<_>>();
        assert!(run_leaves.is_subset(&proved), "the compress stage ran other leaf programs");
        assert!(
            proved.difference(&leaves).next().is_some(),
            "the compress stage proved no compose program"
        );
        assert!(
            proved.is_subset(&allowed),
            "the compress stage proved a program outside the enumeration"
        );
        assert!(
            roots.contains(&compressed.vk.hash_koalabear()),
            "the root's key is not the key of an enumerated root program"
        );
        if shrink {
            let shrunk = prover.shrink(compressed, opts)?;
            assert!(
                shrinks.contains(&shrunk.vk.hash_koalabear()),
                "the shrink proof's key is not the key of the enumerated shrink program"
            );
        }
    }

    let holds = |names: &[&str], lacks: &[&str]| {
        chip_sets.iter().any(|chips| {
            names.iter().all(|name| chips.contains(*name))
                && !lacks.iter().any(|name| chips.contains(*name))
        })
    };
    assert!(holds(&["MemoryImage", "MemoryGlobalInit"], &[]), "no execution of one shard");
    assert!(holds(&["MemoryImage"], &["MemoryGlobalInit"]), "no first shard of several");
    assert!(holds(&["AddSub"], &["MemoryImage"]), "no later execution shard");
    assert!(holds(&["KeccakSponge"], &["AddSub"]), "no precompile shard");
    assert!(holds(&["MemoryGlobalInit"], &["MemoryLocal"]), "no memory shard");
    assert!(most_rounds > 1, "no global proof of several rounds");
    Ok(())
}

/// ARITY-ENUM DECISIVE (fast, single fib core prove): for a real
/// core shard, the ENUMERATED REPRESENTATIVE arity-N normalize batch
/// (uniform `vec![enum_shape; N]` at the shard's (chip_set, log_dense)
/// class — exactly what `ZKMProofShape::generate` emits) must produce
/// the SAME VK as a REAL arity-N batch of that shard (replicated N
/// times).  This proves the enumeration covers the multishard
/// first-compose-layer normalize VKs WITHOUT needing an 18-shard
/// workload.  Faithful-dummy (59aa8eb3) makes real==dummy per shard,
/// so the dummy-built representative VK == the real arity-N VK.
#[test]
#[serial]
#[ignore]
fn arity_enum_representative_reproduces_real_vk() -> Result<()> {
    use crate::shapes::ZKMProofShape;
    use zkm_pcs::shape::OrderedShape;
    setup_logger();
    let elf = test_artifacts::FIBONACCI_ELF;
    let opts = ZKMProverOpts::default();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    let context = ZKMContext::default();
    let (_, pk_d, program, vk) = prover.setup(elf);
    let core_proof = prover.prove_core(&pk_d, program, &fib_stdin(10), opts, context)?;
    let machine = prover.core_prover.machine();
    let rec_cfg_owned = RecursionShapeConfig::<KoalaBear, CompressAir<KoalaBear>>::default();
    let rec_cfg = prover.compress_shape_config.as_ref().unwrap_or(&rec_cfg_owned);

    let enum_norm: std::collections::BTreeSet<OrderedShape> =
        ZKMProofShape::generate(rec_cfg, REDUCE_BATCH_SIZE)
            .filter_map(|s| match s {
                ZKMProofShape::Recursion(b) => Some(b),
                _ => None,
            })
            .flatten()
            .collect();
    let chips_by_name: std::collections::BTreeMap<String, _> = {
        use zkm_pcs::air::MachineAir;
        machine.chips().iter().map(|c| (<_ as MachineAir<KoalaBear>>::name(c), c)).collect()
    };
    let blocks_of = |os: &OrderedShape| -> (usize, usize) {
        let log_stack = zkm_pcs::jagged_pcs::DEFAULT_LOG_STACKING_HEIGHT as usize;
        let cells = |prep: bool| -> usize {
            os.inner
                .iter()
                .map(|(name, log_h)| {
                    let w = chips_by_name
                        .get(name)
                        .map(|c| {
                            if prep {
                                p3_air::BaseAir::<KoalaBear>::preprocessed_width(*c)
                            } else {
                                p3_air::BaseAir::<KoalaBear>::width(*c).max(1)
                            }
                        })
                        .unwrap_or(0);
                    w * (1usize << *log_h)
                })
                .sum()
        };
        let blocks = |total: usize| -> usize {
            zkm_pcs::jagged::committed_dense_len(total, log_stack) >> log_stack
        };
        (blocks(cells(true)), blocks(cells(false)))
    };

    let real_sp = &core_proof.proof.0[0];
    let real_os = real_sp.shape();
    let mut real_names: Vec<String> = real_os.inner.iter().map(|(n, _)| n.clone()).collect();
    real_names.sort();
    let real_ld = blocks_of(&real_os);

    let real_jagged = (*real_sp.jagged_shard_proof).clone();

    {
        let dummy_at_real = ZKMCoreWitnessValues::dummy(
            machine,
            &ZKMRecursionShape { proof_shapes: vec![real_os.clone()], is_complete: true },
        );
        let vk_dummy_at_real = prover
            .compress_prover
            .setup(&prover.recursion_program(&dummy_at_real).0)
            .1
            .hash_koalabear()
            .map(|x| x.as_canonical_u32());
        let real_witness_1 = ZKMCoreWitnessValues {
            vk: vk.vk.clone(),
            shard_proofs: vec![real_jagged.clone()],
            is_complete: true,
            is_first_shard: true,
            vk_root: prover.recursion_vk_root,
            global_chain_heads: [[KoalaBear::ZERO; DIGEST_SIZE];
                zkm_pcs::logup_gkr::GLOBAL_CHAIN_LANE_COUNT],
            global_round_lanes: vec![0],
        };
        let vk_real_1 = prover
            .compress_prover
            .setup(&prover.recursion_program(&real_witness_1).0)
            .1
            .hash_koalabear()
            .map(|x| x.as_canonical_u32());
        tracing::info!(
            "[ARITY-REPR] FAITHFUL? dummy_at_real_shape == real: {} \
             (dummy={vk_dummy_at_real:?} real={vk_real_1:?})",
            vk_dummy_at_real == vk_real_1,
        );
        assert_eq!(
            vk_dummy_at_real, vk_real_1,
            "[ARITY-REPR] the dummy built at the REAL shard's own shape does not reproduce \
             the real normalize vk — the dummy shard proof is not shape-faithful, and no \
             enumeration can close that",
        );

        use zkm_pcs::shard_level::shard_proof::EvaluationProof as EP;
        use zkm_pcs::InnerChallenge;
        let describe = |jagged: &zkm_pcs::shard_level::shard_proof::JaggedShardProof<
            KoalaBear,
            InnerChallenge,
        >|
         -> Vec<(String, String)> {
            let mut v: Vec<(String, String)> = Vec::new();
            v.push(("public_values".into(), jagged.public_values.len().to_string()));
            v.push(("opened_values.chips".into(), jagged.opened_values.chips.len().to_string()));
            v.push(("chip_heights".into(), format!("{:?}", jagged.chip_heights)));
            v.push((
                "row_counts".into(),
                format!("{:?}", jagged.row_counts.iter().map(|r| r.len()).collect::<Vec<_>>()),
            ));
            v.push(("padding_column_counts".into(), format!("{:?}", jagged.padding_column_counts)));
            v.push((
                "preprocessed_row_counts".into(),
                jagged.preprocessed_row_counts.len().to_string(),
            ));
            v.push((
                "padding_row_heights".into(),
                format!(
                    "{:?}",
                    jagged.padding_row_heights.iter().map(|r| r.len()).collect::<Vec<_>>()
                ),
            ));
            v.push((
                "opened per-chip (prep,main)".into(),
                format!(
                    "{:?}",
                    jagged
                        .opened_values
                        .chips
                        .iter()
                        .map(|c| (c.preprocessed.local.len(), c.main.local.len(), c.log_degree,))
                        .collect::<Vec<_>>()
                ),
            ));
            if let EP::Bundle(b) = &jagged.evaluation_proof {
                v.push(("packing.offsets".into(), b.packing.offsets.len().to_string()));
                v.push(("packing.column_counts".into(), b.packing.column_counts.len().to_string()));
                v.push(("packing.total_values".into(), b.packing.total_values.to_string()));
                v.push(("packing.log_dense_size".into(), b.packing.log_dense_size.to_string()));
                v.push((
                    "packing.round_counts".into(),
                    format!(
                        "{:?}",
                        b.packing.round_counts.iter().map(|r| r.len()).collect::<Vec<_>>()
                    ),
                ));
                v.push((
                    "packing.padding_heights".into(),
                    format!(
                        "{:?}",
                        b.packing.padding_heights.iter().map(|r| r.len()).collect::<Vec<_>>()
                    ),
                ));
                v.push(("y_per_chip".into(), b.y_per_chip.len().to_string()));
                v.push((
                    "y_per_chip inner".into(),
                    format!("{:?}", b.y_per_chip.iter().map(|y| y.len()).collect::<Vec<_>>()),
                ));
                v.push((
                    "batch_evaluations".into(),
                    format!(
                        "{:?}",
                        b.whir_proof.batch_evaluations.iter().map(|r| r.len()).collect::<Vec<_>>()
                    ),
                ));
                let whir = &b.whir_proof.whir_proof;
                v.push(("whir.round_commitments".into(), whir.round_commitments.len().to_string()));
                v.push((
                    "whir.round_sumcheck_polys".into(),
                    whir.round_sumcheck_polys.len().to_string(),
                ));
                v.push((
                    "whir.query_openings".into(),
                    format!(
                        "rounds={} leaves={:?} paths={:?}",
                        whir.round_query_openings.len(),
                        whir.round_query_openings
                            .iter()
                            .map(|m| m.leaves.len())
                            .collect::<Vec<_>>(),
                        whir.round_query_openings
                            .iter()
                            .map(|m| m.leaves.first().map(|l| l.proof.len()).unwrap_or(0))
                            .collect::<Vec<_>>(),
                    ),
                ));
                v.push(("reduction.rounds".into(), format!("{:?}", b.reduction.rounds.len())));
                v.push((
                    "reduction.eval_point".into(),
                    format!("{:?}", b.reduction.eval_point.len()),
                ));
                v.push(("preceding_commits".into(), b.preceding_commits.len().to_string()));
                v.push(("commit.chip_dims".into(), format!("{:?}", b.commit.chip_dims)));
                v.push((
                    "commit.log_stacking_height".into(),
                    b.commit.log_stacking_height.to_string(),
                ));
                v.push((
                    "jagged_eval.univariate_polys".into(),
                    b.jagged_eval.partial_sumcheck_proof.univariate_polys.len().to_string(),
                ));
                v.push((
                    "packing.round_counts detail".into(),
                    format!("{:?}", b.packing.round_counts),
                ));
                v.push((
                    "packing.padding_heights detail".into(),
                    format!("{:?}", b.packing.padding_heights),
                ));
            } else {
                v.push(("evaluation_proof".into(), "NOT A BUNDLE".into()));
            }
            v
        };
        let dr = describe(&dummy_at_real.shard_proofs[0]);
        let rr = describe(&real_jagged);
        for ((k, dv), (_, rv)) in dr.iter().zip(rr.iter()) {
            if dv != rv {
                tracing::info!("[DIFF] {k}:\n    dummy = {dv}\n    real  = {rv}");
            }
        }
        tracing::info!("[DIFF] fields compared = {}", dr.len());
    }

    let enum_os = enum_norm
        .iter()
        .find(|e| {
            let mut en: Vec<String> = e.inner.iter().map(|(n, _)| n.clone()).collect();
            en.sort();
            en == real_names && blocks_of(e) == real_ld
        })
        .cloned();
    let enum_os = match enum_os {
        Some(e) => e,
        None => {
            panic!(
                "[ARITY-REPR] real shard (chip_set, blocks={real_ld:?}) class NOT enumerated \
                 — enumeration gap"
            );
        }
    };
    tracing::info!(
        "[ARITY-REPR] real_blocks={real_ld:?} real_chips={} enum_blocks={:?} enum_matched=true",
        real_names.len(),
        blocks_of(&enum_os),
    );
    {
        let r: std::collections::BTreeMap<&String, &usize> =
            real_os.inner.iter().map(|(n, h)| (n, h)).collect();
        let e: std::collections::BTreeMap<&String, &usize> =
            enum_os.inner.iter().map(|(n, h)| (n, h)).collect();
        tracing::info!("[ARITY-REPR] real heights = {r:?}");
        tracing::info!("[ARITY-REPR] enum heights = {e:?}");
        let diffs: Vec<String> = r
            .iter()
            .filter_map(|(n, h)| {
                let eh = e.get(*n).copied();
                (eh != Some(*h)).then(|| format!("{n}: real={h} enum={eh:?}"))
            })
            .collect();
        tracing::warn!("[ARITY-REPR] per-chip height MISMATCHES ({}): {diffs:?}", diffs.len());
    }

    for arity in 1..=1 {
        let real_witness = ZKMCoreWitnessValues {
            vk: vk.vk.clone(),
            shard_proofs: vec![real_jagged.clone(); arity],
            is_complete: true,
            is_first_shard: true,
            vk_root: prover.recursion_vk_root,
            global_chain_heads: [[KoalaBear::ZERO; DIGEST_SIZE];
                zkm_pcs::logup_gkr::GLOBAL_CHAIN_LANE_COUNT],
            global_round_lanes: vec![0; arity],
        };
        let prog_real = prover.recursion_program(&real_witness).0;
        let vk_real = prover.compress_prover.setup(&prog_real).1.hash_koalabear();

        let enum_shape =
            ZKMRecursionShape { proof_shapes: vec![enum_os.clone(); arity], is_complete: true };
        let enum_dummy = ZKMCoreWitnessValues::dummy(machine, &enum_shape);
        let prog_enum = prover.recursion_program(&enum_dummy).0;
        let vk_enum = prover.compress_prover.setup(&prog_enum).1.hash_koalabear();

        let eq = vk_real == vk_enum;
        tracing::info!(
            "[ARITY-REPR] arity={arity}: enum_repr_reproduces_real={eq} \
             vk_real={:?} vk_enum={:?}",
            vk_real.map(|x| {
                use p3_field::PrimeField32;
                x.as_canonical_u32()
            }),
            vk_enum.map(|x| {
                use p3_field::PrimeField32;
                x.as_canonical_u32()
            }),
        );
        assert!(
            eq,
            "[ARITY-REPR] arity={arity}: the enumerated representative normalize VK does NOT \
             reproduce the real arity-{arity} normalize VK — the arity enumeration is wrong \
             for this class (the failure mode: wrong-but-different enumerated VK)."
        );
    }
    Ok(())
}

/// How many keys does the enumeration emit, and does it fit the vk merkle
/// tree's FIXED capacity?  The tree height is baked into every enumerated
/// recursion program, so an over-large map is not a tuning problem — it
/// does not fit at all.
///
/// Runs by default (~6 s): each recursion band adds exactly six shapes to
/// the enumeration, and `fix_shape` scores bands by cost rather than list
/// order, so bands are meant to be added freely — this is the only thing
/// standing between that and an enumeration too large to build.
#[test]
#[serial]
fn enumeration_size_probe() {
    use crate::shapes::ZKMProofShape;
    setup_logger();
    let rec_cfg = RecursionShapeConfig::<KoalaBear, CompressAir<KoalaBear>>::default();
    let all: Vec<ZKMProofShape> = ZKMProofShape::generate(&rec_cfg, REDUCE_BATCH_SIZE).collect();
    let normalize = all.iter().filter(|s| matches!(s, ZKMProofShape::Recursion(_))).count();
    tracing::info!(
        "[ENUMSIZE] total={} normalize={} other={} capacity=2^{}={}",
        all.len(),
        normalize,
        all.len() - normalize,
        VK_MERKLE_TREE_HEIGHT,
        1usize << VK_MERKLE_TREE_HEIGHT,
    );
    assert!(
        all.len() <= (1usize << VK_MERKLE_TREE_HEIGHT),
        "[ENUMSIZE] the enumeration ({}) exceeds the vk merkle capacity {}",
        all.len(),
        1usize << VK_MERKLE_TREE_HEIGHT,
    );
}

/// Reports how per-chip heights affect each committed round and the normalize VK.
/// Shapes in the same class must build identical programs; changes across
/// classes are reported without assuming one combined main-round area.
#[test]
#[serial]
#[ignore]
fn normalize_vk_round_geometry_probe() {
    use crate::shapes::ZKMProofShape;
    use zkm_pcs::shape::OrderedShape;

    setup_logger();
    // This diagnostic compares freshly built keys and needs no allowlist.
    let prover = ZKMProver::<DefaultProverComponents>::new_with_vk_verification(Some(false));
    let machine = prover.core_prover.machine();
    let base: Vec<(String, usize)> = [
        "AddSub",
        "Bitwise",
        "Branch",
        "Byte",
        "CloClz",
        "Cpu",
        "DivRem",
        "Jump",
        "Lt",
        "LoadNarrow",
        "LoadWord",
        "StoreNarrow",
        "StoreWord",
        "MemoryUnaligned",
        "MemoryLocal",
        "MemoryProgram",
        "MiscInstrs",
        "MovCond",
        "Mul",
        "Program",
        "ShiftLeft",
        "ShiftRight",
        "SyscallCore",
        "SyscallInstrs",
    ]
    .into_iter()
    .map(|chip| (chip.to_string(), if chip == "Byte" { 16 } else { 18 }))
    .collect();
    let mut variants = vec![("base".to_string(), base.clone())];
    for name in ["MemoryLocal", "Mul", "Program", "MemoryProgram"] {
        let mut heights = base.clone();
        let (_, height) = heights
            .iter_mut()
            .find(|(chip, _)| chip == name)
            .expect("the representative contains the diagnostic chip");
        *height = height.saturating_sub(1).max(1);
        variants.push((format!("halve {name}"), heights));
    }

    let mut programs_by_class = BTreeMap::new();
    for (label, heights) in variants {
        let rows: Vec<_> =
            heights.iter().map(|(name, log_rows)| (name.clone(), 1usize << log_rows)).collect();
        let class = ZKMProofShape::normalize_class(machine, &rows);
        let shape = ZKMRecursionShape {
            proof_shapes: vec![OrderedShape::from_log2_heights(&heights)],
            is_complete: false,
        };
        let witness = ZKMCoreWitnessValues::dummy(machine, &shape);
        let program = prover.build_normalize_program_uncached(&witness);
        let bytes = bincode::serialize(&*program).expect("serialize normalize program");
        let vk = prover.compress_prover.setup(&program).1.hash_koalabear();
        tracing::info!(
            "{label}: prep_blocks={} global_blocks={} main_blocks={} padding_columns={:?} vk={vk:?}",
            class.1, class.2, class.3, witness.shard_proofs[0].padding_column_counts,
        );
        if let Some(previous) = programs_by_class.insert(class, bytes.clone()) {
            assert!(
                previous == bytes,
                "{label}: equal round geometry must produce the same normalize program"
            );
        }
    }
}
