use super::*;

use anyhow::Result;
use p3_field::PrimeCharacteristicRing;
use zkm_pcs::{air::PublicValues, Word};

#[cfg(test)]
use serial_test::serial;
#[cfg(test)]
use zkm_core_machine::utils::setup_logger;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Test {
    Core,
    Compress,
}

pub fn test_e2e_prover<C: ZKMProverComponents>(
    prover: &ZKMProver<C>,
    elf: &[u8],
    stdin: ZKMStdin,
    opts: ZKMProverOpts,
    test_kind: Test,
) -> Result<()> {
    run_e2e_prover_with_options(prover, elf, stdin, opts, test_kind, true)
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
    let prover = ZKMProver::<DefaultProverComponents>::new();
    let machine = prover.core_prover.machine();

    let prog_bytes = |w: &ZKMCoreWitnessValues<CoreSC>| -> Vec<u8> {
        bincode::serialize(&*prover.build_normalize_program_uncached(w))
            .expect("serialize normalize program")
    };

    let crate::binary::shapes::ZKMProofShape::Normalize(shape) =
        crate::binary::shapes::ZKMProofShape::generate_normalize(machine)
            .into_iter()
            .next()
            .expect("the core machine admits at least one normalize shape");
    let base = shape.inner;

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

pub fn bench_e2e_prover<C: ZKMProverComponents>(
    prover: &ZKMProver<C>,
    elf: &[u8],
    stdin: ZKMStdin,
    opts: ZKMProverOpts,
    test_kind: Test,
) -> Result<()> {
    run_e2e_prover_with_options(prover, elf, stdin, opts, test_kind, false)
}

pub fn run_e2e_prover_with_options<C: ZKMProverComponents>(
    prover: &ZKMProver<C>,
    elf: &[u8],
    stdin: ZKMStdin,
    opts: ZKMProverOpts,
    test_kind: Test,
    verify: bool,
) -> Result<()> {
    tracing::info!("initializing prover");
    let context = ZKMContext::default();

    tracing::info!("setup elf");
    let (_, pk_d, program, vk) = prover.setup(elf);

    tracing::info!("prove core");
    let core_proof = prover.prove_core(&pk_d, program, &stdin, opts, context)?;

    if verify {
        tracing::info!("verify core");
        prover.verify(&core_proof.proof, &vk)?;
    }

    if test_kind == Test::Core {
        return Ok(());
    }

    tracing::info!("compress over bits");
    let store = crate::binary::binary_tree::BinaryKeyStore::from_env();
    let compressed = prover.compress_binary(&vk, &core_proof, &store)?;
    tracing::info!(
        "compressed proof size: {} bytes",
        bincode::serialize(&compressed).unwrap().len()
    );
    let root = compressed.root.machine_proof().map_err(|e| anyhow::anyhow!(e))?;
    for (label, bytes) in zkm_binary_stark::config::proof_breakdown(&root) {
        tracing::info!("compressed root part {label}: {bytes} bytes");
    }
    if verify {
        tracing::info!("verify compressed");
        prover.verify_binary_compressed(&compressed, &vk, None)?;
    }
    Ok(())
}

/// The fibonacci test guest reads its `n` from standard input (as
/// `examples/fibonacci` does), so every caller has to supply one. Ten keeps
/// the cycle count the tests were tuned against.
fn fib_stdin(n: u32) -> ZKMStdin {
    let mut stdin = ZKMStdin::new();
    stdin.write(&n);
    stdin
}

/// Core + recursion + compress only.
#[test]
#[serial]
#[ignore]
fn test_e2e_compress_fibonacci() -> Result<()> {
    let elf = test_artifacts::FIBONACCI_ELF;
    setup_logger();
    let opts = ZKMProverOpts::default();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    test_e2e_prover::<DefaultProverComponents>(&prover, elf, fib_stdin(10), opts, Test::Compress)
}

/// Add the binary key digests in `hex`, one per line, to the prover's key
/// tree, which every leaf then carries the root of, and write each one's
/// index and path to `ZIREN_BINARY_VK_PROOFS`, a line each: the digest,
/// the index and the siblings, in hex.
fn add_binary_keys(prover: &mut ZKMProver<DefaultProverComponents>, hex: &str) {
    use zkm_recursion_circuit::blake3_circuit::{digest_limbs, limbs_digest};
    let parse = |line: &str| -> [u8; 32] {
        core::array::from_fn(|i| u8::from_str_radix(&line[2 * i..2 * i + 2], 16).unwrap())
    };
    let encode = |bytes: [u8; 32]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let extra: Vec<VkDigest> = hex
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| digest_limbs(&parse(l.trim())))
        .collect();
    let mut keys: Vec<VkDigest> = prover.recursion_vk_map.keys().copied().collect();
    keys.extend(extra.iter().copied());
    keys.sort();
    keys.dedup();
    assert!(keys.len() <= 1 << VK_MERKLE_TREE_HEIGHT, "the key tree holds every key");
    prover.recursion_vk_map = keys.iter().enumerate().map(|(i, &k)| (k, i)).collect();
    let mut leaves = keys.clone();
    leaves.resize(1 << VK_MERKLE_TREE_HEIGHT, VkDigest::default());
    let (root, tree) = MerkleTree::commit(leaves);
    prover.recursion_vk_root = root;
    prover.recursion_vk_tree = tree;
    let mut lines = String::new();
    for digest in &extra {
        let index = prover.recursion_vk_map[digest];
        let (value, proof) = MerkleTree::open(&prover.recursion_vk_tree, index);
        assert_eq!(&value, digest, "the tree opens the digest at its index");
        let path: Vec<String> =
            proof.path.iter().map(|sibling| encode(limbs_digest(sibling))).collect();
        lines.push_str(&format!(
            "{} {} {}\n",
            encode(limbs_digest(digest)),
            proof.index,
            path.join(",")
        ));
    }
    if let Some(out) = std::env::var_os("ZIREN_BINARY_VK_PROOFS") {
        std::fs::write(out, lines).expect("the proofs write");
    }
    tracing::info!("binary keys: {} added, tree of {} keys", extra.len(), keys.len());
}

/// The least log height of each binary table over every normalize program
/// of the recursion shape set: the leaf floor, printed as the constant
/// `zkm_binary_stark::machine::LEAF_CLASSES` holds.
#[test]
#[ignore]
fn binary_leaf_floor() {
    use crate::binary::shapes::{ZKMCompressProgramShape, ZKMProofShape};
    setup_logger();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    let mut floor: Vec<(&'static str, usize)> = Vec::new();
    let mut programs = 0usize;
    for shape in ZKMProofShape::generate_normalize(prover.core_prover.machine()) {
        let shape = ZKMCompressProgramShape::from_proof_shape(shape);
        let program = prover.program_from_shape(shape);
        let heights = RecursionMachine::table_heights(&program).expect("a binary machine");
        for (name, log_height) in heights {
            match floor.iter_mut().find(|(known, _)| *known == name) {
                Some((_, most)) => *most = (*most).max(log_height),
                None => floor.push((name, log_height)),
            }
        }
        programs += 1;
    }
    let entries: Vec<String> =
        floor.iter().map(|(name, log_height)| format!("(\"{name}\", {log_height})")).collect();
    tracing::info!(
        "binary leaf floor over {programs} normalize programs: &[{}]",
        entries.join(", ")
    );
}

/// The binary table heights of every core shard's normalize program of a
/// cached block: the guest at `ZIREN_BLOCK_ELF` on the input at
/// `ZIREN_BLOCK_INPUT`, its core proved on the host, each shard's program
/// built and measured, and no leaf proved.
#[test]
#[serial]
#[ignore]
fn binary_block_heights() -> Result<()> {
    setup_logger();
    let elf = std::fs::read(std::env::var("ZIREN_BLOCK_ELF")?)?;
    let input = std::fs::read(std::env::var("ZIREN_BLOCK_INPUT")?)?;
    let mut stdin = ZKMStdin::new();
    stdin.write_vec(input);
    let prover = ZKMProver::<DefaultProverComponents>::new();
    let (_, pk_d, program, vk) = prover.setup(&elf);
    let started = std::time::Instant::now();
    let core_proof = prover.prove_core(
        &pk_d,
        program,
        &stdin,
        ZKMProverOpts::default(),
        ZKMContext::default(),
    )?;
    tracing::info!(
        "block core: {} shards proved on the host in {:.1} s",
        core_proof.proof.0.len(),
        started.elapsed().as_secs_f64()
    );
    let inputs = prover.get_recursion_core_inputs(&vk.vk, &core_proof.proof.0, 1, false);
    let mut floor: Vec<(&'static str, usize)> = Vec::new();
    let mut shapes: BTreeMap<Vec<usize>, usize> = BTreeMap::new();
    for (i, input) in inputs.iter().enumerate() {
        let program = prover.recursion_program(input).0;
        let heights = RecursionMachine::table_heights(&program).expect("a binary machine");
        tracing::info!(
            "shard {i}: {} instructions, heights {:?}",
            program.iter_instructions().count(),
            heights.iter().map(|(name, h)| format!("{name}:{h}")).collect::<Vec<_>>()
        );
        *shapes.entry(heights.iter().map(|&(_, h)| h).collect()).or_default() += 1;
        for (name, log_height) in heights {
            match floor.iter_mut().find(|(known, _)| *known == name) {
                Some((_, most)) => *most = (*most).max(log_height),
                None => floor.push((name, log_height)),
            }
        }
    }
    let entries: Vec<String> =
        floor.iter().map(|(name, log_height)| format!("(\"{name}\", {log_height})")).collect();
    tracing::info!(
        "binary block floor over {} shards, {} shapes: &[{}]",
        inputs.len(),
        shapes.len(),
        entries.join(", ")
    );
    Ok(())
}

/// Execute a cached block and write every core shard's chip heights to
/// `ZIREN_CORE_SHAPE_DUMP`, proving none: run with
/// `ZIREN_CORE_SHARD_LIMIT=0`.
#[test]
#[serial]
#[ignore]
fn dump_block_shapes() -> Result<()> {
    setup_logger();
    let elf = std::fs::read(std::env::var("ZIREN_BLOCK_ELF")?)?;
    let input = std::fs::read(std::env::var("ZIREN_BLOCK_INPUT")?)?;
    let mut stdin = ZKMStdin::new();
    stdin.write_vec(input);
    let prover = ZKMProver::<DefaultProverComponents>::new();
    let (_, pk_d, program, _) = prover.setup(&elf);
    let started = std::time::Instant::now();
    let core_proof = prover.prove_core(
        &pk_d,
        program,
        &stdin,
        ZKMProverOpts::default(),
        ZKMContext::default(),
    )?;
    tracing::info!(
        "block shapes written in {:.1} s, {} shards proved",
        started.elapsed().as_secs_f64(),
        core_proof.proof.0.len()
    );
    Ok(())
}

/// The binary leaf classes of the shard shapes in `ZIREN_CORE_SHAPES`,
/// lines as `dump_block_shapes` writes them: each distinct shape's
/// normalize program is built from a dummy proof of that shape, and its
/// binary tables' heights, widths and total bits are reported.
#[test]
#[ignore]
fn binary_shape_census() -> Result<()> {
    setup_logger();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    let text = std::fs::read_to_string(std::env::var("ZIREN_CORE_SHAPES")?)?;
    let mut counts: BTreeMap<(bool, String), usize> = BTreeMap::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let (shard, shape) = line.split_once(' ').unwrap_or(("0", ""));
        *counts.entry((shard == "1", shape.to_string())).or_default() += 1;
    }
    let shapes: Vec<(&(bool, String), &usize)> = counts.iter().collect();
    let classes = std::sync::Mutex::new(BTreeMap::<u32, usize>::new());
    let failed = std::sync::atomic::AtomicUsize::new(0);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let workers: usize =
        std::env::var("ZIREN_CENSUS_THREADS").map_or(6, |n| n.parse().expect("a count"));
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some(&((first, shape), &count)) = shapes.get(index) else { break };
                let rows: Vec<(String, usize)> = shape
                    .split(',')
                    .filter_map(|entry| entry.split_once(':'))
                    .map(|(name, rows)| (name.to_string(), rows.parse().expect("a row count")))
                    .collect();
                let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let mut input = ZKMCoreWitnessValues::dummy_rows(
                        prover.core_prover.machine(),
                        &rows,
                        false,
                    );
                    input.is_first_shard = *first;
                    prover.recursion_program(&input).0
                }));
                let Ok(program) = built else {
                    failed.fetch_add(count, std::sync::atomic::Ordering::Relaxed);
                    tracing::warn!("shape x{count} failed to build: {shape}");
                    continue;
                };
                let tables = RecursionMachine::table_shapes(&program).expect("a binary machine");
                let bits: u64 = tables.iter().map(|&(_, h, w)| (w as u64) << h).sum();
                let class = 64 - (bits - 1).leading_zeros();
                *classes.lock().unwrap().entry(class).or_default() += count;
                tracing::info!(
                    "shape x{count}: {} instructions, {:.3} Gbit, 2^{class}, heights {:?}",
                    program.iter_instructions().count(),
                    bits as f64 / f64::from(1u32 << 30),
                    tables.iter().map(|(name, h, _)| format!("{name}:{h}")).collect::<Vec<_>>()
                );
            });
        }
    });
    let classes = classes.into_inner().unwrap();
    let failed = failed.into_inner();
    tracing::info!(
        "binary leaf classes over {} shards, {failed} failed to build: {classes:?}",
        counts.values().sum::<usize>()
    );
    Ok(())
}

/// The leaves of a cached block's first core shards proved over bits: the
/// guest at `ZIREN_BLOCK_ELF` on the input at `ZIREN_BLOCK_INPUT`, its
/// core proved on the host up to `ZIREN_CORE_SHARD_LIMIT` shards, and a
/// leaf for each of `ZIREN_BINARY_LEAVES` shards from
/// `ZIREN_BINARY_LEAF_FROM`, dumped as the fibonacci test dumps them.
#[test]
#[serial]
#[ignore]
fn test_e2e_leaf_binary_block() -> Result<()> {
    setup_logger();
    let elf = std::fs::read(std::env::var("ZIREN_BLOCK_ELF")?)?;
    let input = std::fs::read(std::env::var("ZIREN_BLOCK_INPUT")?)?;
    let mut stdin = ZKMStdin::new();
    stdin.write_vec(input);
    let mut prover = ZKMProver::<DefaultProverComponents>::new();
    if let Some(path) = std::env::var_os("ZIREN_BINARY_VK_EXTRA") {
        add_binary_keys(&mut prover, &std::fs::read_to_string(path)?);
    }
    let (_, pk_d, program, vk) = prover.setup(&elf);
    let started = std::time::Instant::now();
    let core_proof = prover.prove_core(
        &pk_d,
        program,
        &stdin,
        ZKMProverOpts::default(),
        ZKMContext::default(),
    )?;
    tracing::info!(
        "block core: {} shards proved on the host in {:.1} s",
        core_proof.proof.0.len(),
        started.elapsed().as_secs_f64()
    );
    let inputs = prover.get_recursion_core_inputs(&vk.vk, &core_proof.proof.0, 1, false);
    let count: usize = std::env::var("ZIREN_BINARY_LEAVES")
        .map_or(1, |n| n.parse().expect("ZIREN_BINARY_LEAVES is a count"));
    let from: usize = std::env::var("ZIREN_BINARY_LEAF_FROM")
        .map_or(0, |n| n.parse().expect("ZIREN_BINARY_LEAF_FROM is an index"));
    for (i, input) in inputs.iter().enumerate().skip(from).take(count) {
        let started = std::time::Instant::now();
        let leaf_proof = prover.leaf_binary(input)?;
        tracing::info!(
            "binary block leaf {i}: {} bytes, {:.1} s, {} instructions",
            bincode::serialize(&leaf_proof.proof).unwrap().len(),
            started.elapsed().as_secs_f64(),
            leaf_proof.program.iter_instructions().count()
        );
        for (label, bytes) in zkm_binary_stark::config::proof_breakdown(&leaf_proof.proof) {
            tracing::info!("binary block leaf {i} part {label}: {bytes} bytes");
        }
        let started = std::time::Instant::now();
        prover.verify_leaf_binary(&leaf_proof)?;
        tracing::info!(
            "binary block leaf {i} verified in {:.3} s",
            started.elapsed().as_secs_f64()
        );
        if let Some(path) = std::env::var_os("ZIREN_BINARY_LEAF_DUMP") {
            let path = format!("{}.{i}", path.to_string_lossy());
            let dump = zkm_binary_stark::machine::ProvedProgram {
                program: (*leaf_proof.program).clone(),
                digest: leaf_proof.digest,
                public_values: leaf_proof.public_values,
                proof: leaf_proof.proof,
            };
            std::fs::write(&path, dump.to_bytes().expect("the leaf serializes"))?;
            tracing::info!("binary block leaf written to {path}");
        }
    }
    Ok(())
}

/// The leaf of a fibonacci proof's first core shard compiled to word
/// relations, the relations checked on the host and their cost reported
/// per instruction kind.
#[test]
#[serial]
#[ignore]
fn test_e2e_leaf_word_fibonacci() -> Result<()> {
    let elf = test_artifacts::FIBONACCI_ELF;
    setup_logger();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    let (_, pk_d, program, vk) = prover.setup(elf);
    let core_proof = prover.prove_core(
        &pk_d,
        program,
        &fib_stdin(10),
        ZKMProverOpts::default(),
        ZKMContext::default(),
    )?;
    let inputs = prover.get_recursion_core_inputs(&vk.vk, &core_proof.proof.0, 1, false);
    let started = std::time::Instant::now();
    let lowered = prover.leaf_word(&inputs[0])?;
    tracing::info!("word leaf lowered in {:.1} s", started.elapsed().as_secs_f64());
    let mut total = zkm_recursion_r1cs::Cost::default();
    for (kind, (count, cost)) in &lowered.census {
        tracing::info!("word leaf {kind}: {count} instructions, {cost:?}");
        total += *cost;
    }
    tracing::info!(
        "word leaf total: {total:?}, {} public words, digest {:?}",
        lowered.built.public.len(),
        lowered.digest
    );
    let started = std::time::Instant::now();
    let built = &lowered.built;
    built.system.verify(&built.public, &built.witness).map_err(|e| anyhow::anyhow!("{e:?}"))?;
    tracing::info!("word leaf relations hold, checked in {:.1} s", started.elapsed().as_secs_f64());
    if let Some(path) = std::env::var_os("ZIREN_WORD_DUMP") {
        let mut out = std::io::BufWriter::new(std::fs::File::create(path)?);
        built.write(&mut out)?;
        std::io::Write::flush(&mut out)?;
    }
    if std::env::var_os("ZIREN_WORD_PROVE").is_some() {
        let started = std::time::Instant::now();
        let key =
            zkm_recursion_r1cs::prove::WordKey::new(built, &zkm_recursion_r1cs::prove::schedule())
                .map_err(|e| anyhow::anyhow!(e))?;
        tracing::info!(
            "word leaf key: {} trace variables, {:.1} s",
            key.key.trace_variables(),
            started.elapsed().as_secs_f64()
        );
        let started = std::time::Instant::now();
        let (commitment, proof, _) = key
            .prove(built, None, &mut zkm_binary_stark::challenger())
            .map_err(|e| anyhow::anyhow!(e))?;
        tracing::info!(
            "word leaf proved in {:.1} s, {} bytes",
            started.elapsed().as_secs_f64(),
            zkm_recursion_r1cs::prove::proof_size(&proof)
        );
        let started = std::time::Instant::now();
        key.verify(&commitment, &built.public, &proof).map_err(|e| anyhow::anyhow!(e))?;
        tracing::info!("word leaf verified in {:.2} s", started.elapsed().as_secs_f64());
    }
    Ok(())
}

/// A fibonacci proof compressed over word proofs: its leaves proved by
/// the word backend, a tree of compose nodes over them, and the root
/// verified with the claims its leaves deferred.  `ZIREN_WORD_FIB_N`
/// sets the guest's `n` (with a small `SHARD_SIZE`, a tree of several
/// levels).
#[test]
#[serial]
#[ignore]
fn test_e2e_word_compress_fibonacci() -> Result<()> {
    let elf = test_artifacts::FIBONACCI_ELF;
    setup_logger();
    let n: u32 = std::env::var("ZIREN_WORD_FIB_N").map_or(10, |n| n.parse().unwrap());
    let prover = ZKMProver::<DefaultProverComponents>::new();
    let (_, pk_d, program, vk) = prover.setup(elf);
    let core_proof = prover.prove_core(
        &pk_d,
        program,
        &fib_stdin(n),
        ZKMProverOpts::default(),
        ZKMContext::default(),
    )?;
    if std::env::var_os("ZIREN_VERIFY_CORE").is_some() {
        prover.verify(&core_proof.proof, &vk)?;
        tracing::info!("core proof verified on the host");
    }
    let mut keys = zkm_recursion_r1cs::prove::WordKeys::new(None);
    assert!(!core_proof.proof.1.is_empty(), "the proof contains global rounds");
    let compressed =
        prover.compress_word(&vk, &core_proof, &mut keys, &p3_multi_stark::HostProver)?;
    ZKMProver::<DefaultProverComponents>::verify_word_compressed(&compressed, keys.as_slice())?;
    let claims: usize = compressed.claims.iter().map(|(_, claims)| claims.len()).sum();
    tracing::info!(
        "word compressed: root {} bytes, {} leaves, {claims} claims, {} keys",
        compressed.root.proof.len(),
        compressed.claims.len(),
        keys.as_slice().len()
    );
    let mut forged = compressed.clone();
    let claim = &mut forged.claims[0].1[0];
    claim.value += zkm_binary_recursion::F::ONE;
    assert!(
        ZKMProver::<DefaultProverComponents>::verify_word_compressed(&forged, keys.as_slice())
            .is_err(),
        "a changed claim is refused"
    );
    Ok(())
}

/// The leaf of a fibonacci proof's first core shard proved over bits,
/// then verified on the host.
#[test]
#[serial]
#[ignore]
fn test_e2e_leaf_binary_fibonacci() -> Result<()> {
    let elf = test_artifacts::FIBONACCI_ELF;
    setup_logger();
    let opts = ZKMProverOpts::default();
    let mut prover = ZKMProver::<DefaultProverComponents>::new();
    if let Some(path) = std::env::var_os("ZIREN_BINARY_VK_EXTRA") {
        add_binary_keys(&mut prover, &std::fs::read_to_string(path)?);
    }
    let (_, pk_d, program, vk) = prover.setup(elf);
    let core_proof =
        prover.prove_core(&pk_d, program, &fib_stdin(10), opts, ZKMContext::default())?;
    let inputs = prover.get_recursion_core_inputs(&vk.vk, &core_proof.proof.0, 1, false);
    let count: usize = std::env::var("ZIREN_BINARY_LEAVES")
        .map_or(1, |n| n.parse().expect("ZIREN_BINARY_LEAVES is a count"));
    let all = count > 1;
    tracing::info!("binary leaves: {} core shards, proving {count}", inputs.len());
    for (i, input) in inputs.iter().enumerate().take(count) {
        let started = std::time::Instant::now();
        let leaf_proof = prover.leaf_binary(input)?;
        tracing::info!(
            "binary leaf proof: {} bytes, {:.1} s",
            bincode::serialize(&leaf_proof.proof).unwrap().len(),
            started.elapsed().as_secs_f64()
        );
        for (label, bytes) in zkm_binary_stark::config::proof_breakdown(&leaf_proof.proof) {
            tracing::info!("binary leaf proof part {label}: {bytes} bytes");
        }
        tracing::info!(
            "binary leaf program: {} instructions",
            leaf_proof.program.iter_instructions().count()
        );
        let started = std::time::Instant::now();
        prover.verify_leaf_binary(&leaf_proof)?;
        tracing::info!("binary leaf verified in {:.3} s", started.elapsed().as_secs_f64());
        if let Some(path) = std::env::var_os("ZIREN_BINARY_LEAF_DUMP") {
            let path = if all {
                format!("{}.{i}", path.to_string_lossy())
            } else {
                path.to_string_lossy().into_owned()
            };
            let dump = zkm_binary_stark::machine::ProvedProgram {
                program: (*leaf_proof.program).clone(),
                digest: leaf_proof.digest,
                public_values: leaf_proof.public_values,
                proof: leaf_proof.proof,
            };
            std::fs::write(&path, dump.to_bytes().expect("the leaf serializes"))?;
            tracing::info!("binary leaf written to {path}");
        }
    }
    Ok(())
}

/// The verifying key binds the initial memory through the preprocessed commitment.
#[test]
#[serial]
#[ignore]
fn core_verify_rejects_a_proof_over_a_different_initial_memory() -> Result<()> {
    setup_logger();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    let (_, _, mut altered, vk) = prover.setup(test_artifacts::FIBONACCI_ELF);
    let text = altered.pc_base..altered.pc_base + 4 * altered.instructions.len() as u32;
    let (_, word) = altered
        .image
        .iter_mut()
        .rev()
        .find(|(addr, _)| !text.contains(addr))
        .expect("an image word outside the text segment");
    *word ^= 1;

    let (pk, altered_vk) = prover.core_prover.setup(&altered);
    assert_ne!(vk.vk.commit, altered_vk.commit);
    let core = prover.prove_core(
        &pk,
        altered,
        &fib_stdin(10),
        ZKMProverOpts::default(),
        ZKMContext::default(),
    )?;
    assert!(!core.proof.1.is_empty(), "the proof contains global rounds");
    prover.verify(&core.proof, &ZKMVerifyingKey { vk: altered_vk })?;
    assert!(prover.verify(&core.proof, &vk).is_err());
    Ok(())
}

/// Compress a keccak (precompile + multi-shard) workload with unpadded
/// core shapes: exercises non-core chips (KeccakPermute/precompile/memory)
/// and the multi-shard global cumulative-sum chain through the recursion
/// `assert_complete`, beyond single-shard pure-core fibonacci.
#[test]
#[serial]
#[ignore]
fn test_e2e_compress_keccak() -> Result<()> {
    let elf = test_artifacts::KECCAK_SPONGE_ELF;
    setup_logger();
    let opts = ZKMProverOpts::default();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    test_e2e_prover::<DefaultProverComponents>(
        &prover,
        elf,
        ZKMStdin::default(),
        opts,
        Test::Compress,
    )
}

/// The MIPS 2-pc state `(pc, next_pc)` rides the State bus, and the bus's
/// entry endpoint is the public-value pair `(start_pc, start_next_pc)`.
/// `start_pc` is chained across shards; `start_next_pc` must be pinned too,
/// or row 0 continues wherever the prover says.  No shard boundary falls
/// inside a delay slot, so an execution shard enters and exits with the
/// sequential lookahead `pc + 4`, the halting row included -- which the
/// honest proof here exercises as the positive control.
#[test]
#[serial]
fn two_pc_lookahead_is_pinned_per_shard() -> Result<()> {
    use std::borrow::BorrowMut;
    use std::panic::{catch_unwind, AssertUnwindSafe};
    setup_logger();
    let elf = test_artifacts::FIBONACCI_ELF;
    let opts = ZKMProverOpts::default();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    let (_, pk_d, program, vk) = prover.setup(elf);
    let core = prover.prove_core(&pk_d, program, &fib_stdin(10), opts, ZKMContext::default())?;
    let n = core.proof.0.len();

    prover.verify(&core.proof, &vk)?;

    let forge = |idx: usize, f: &dyn Fn(&mut PublicValues<Word<KoalaBear>, KoalaBear>)| {
        let mut p = core.proof.clone();
        let outer: &mut PublicValues<Word<KoalaBear>, KoalaBear> =
            p.0[idx].public_values.as_mut_slice().borrow_mut();
        f(outer);
        let inner: &mut PublicValues<Word<KoalaBear>, KoalaBear> =
            p.0[idx].jagged_shard_proof.public_values.as_mut_slice().borrow_mut();
        f(inner);
        p
    };
    let eight = KoalaBear::from_u32(8);

    let entry = forge(0, &|pv| pv.start_next_pc = pv.start_pc + eight);
    assert!(prover.verify(&entry, &vk).is_err(), "host verifier accepted a forged start_next_pc");
    let exit = forge(n - 1, &|pv| pv.next_next_pc = pv.next_pc + eight);
    assert!(prover.verify(&exit, &vk).is_err(), "host verifier accepted a forged next_next_pc");

    let outer_only = {
        let mut p = core.proof.clone();
        let pv: &mut PublicValues<Word<KoalaBear>, KoalaBear> =
            p.0[0].public_values.as_mut_slice().borrow_mut();
        pv.initial_timestamp += KoalaBear::ONE;
        p
    };
    let err = prover.verify(&outer_only, &vk).expect_err("divergent public-value copies accepted");
    assert!(
        format!("{err:?}").contains("public values mismatch"),
        "rejected for another reason: {err:?}"
    );

    let accepts = |proof: &ZKMCoreProofData| -> bool {
        let input = prover
            .get_recursion_core_inputs(&vk.vk, &proof.0[..1], 1, n == 1)
            .into_iter()
            .next()
            .unwrap();
        let (program, _) = prover.recursion_program(&input);
        let mut runtime = RecursionRuntime::<Val<InnerSC>, Challenge<InnerSC>, _>::new(
            program,
            zkm_pcs::inner_perm(),
        );
        let mut ws = Vec::new();
        Witnessable::<InnerConfig>::write(&input, &mut ws);
        runtime.witness_stream = ws.into();
        matches!(catch_unwind(AssertUnwindSafe(|| runtime.run())), Ok(Ok(())))
    };
    assert!(accepts(&core.proof), "the normalize program rejected the honest first shard");
    assert!(!accepts(&entry), "the normalize program accepted a forged start_next_pc");
    Ok(())
}

/// Perf-comparison fixture: prove_core only (Test::Core) on
/// keccak-sponge ELF.  Multi-shard sha-cluster workload — exercises
/// the jagged shard prover in `prove_shard_with_data` without invoking
/// the compose tree.
/// Use to capture per-shard whir prove perf for keccak vs fib-1k.
#[test]
#[serial]
#[ignore]
fn test_e2e_core_keccak() -> Result<()> {
    let elf = test_artifacts::KECCAK_SPONGE_ELF;
    setup_logger();
    let opts = ZKMProverOpts::default();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    test_e2e_prover::<DefaultProverComponents>(&prover, elf, ZKMStdin::default(), opts, Test::Core)
}

/// Fast Test::Core fib (prove_core + host verify) — runs the host
/// verify (verify_jagged_inner) on the fib core shape without
/// the 40-min compress.
#[test]
#[serial]
#[ignore]
fn test_e2e_core_fib() -> Result<()> {
    let elf = test_artifacts::FIBONACCI_ELF;
    setup_logger();
    let opts = ZKMProverOpts::default();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    test_e2e_prover::<DefaultProverComponents>(&prover, elf, fib_stdin(10), opts, Test::Core)
}

// SHA2_RUST_ELF requires stdin input (ZKMStdin::default() → "insufficient
// input data" syscall error).  Removed; fib + keccak already
// characterize the per-cycle vs per-MLE-size cost.

/// Perf-comparison fixture: prove_core only on
/// sha2-test ELF (hashes "hello world" literal — needs no stdin).
/// Third workload to triangulate per-MLE-size cost.
#[test]
#[serial]
#[ignore]
fn test_e2e_core_sha2_lit() -> Result<()> {
    let elf = test_artifacts::SHA2_ELF;
    setup_logger();
    let opts = ZKMProverOpts::default();
    let prover = ZKMProver::<DefaultProverComponents>::new();
    test_e2e_prover::<DefaultProverComponents>(&prover, elf, ZKMStdin::default(), opts, Test::Core)
}
