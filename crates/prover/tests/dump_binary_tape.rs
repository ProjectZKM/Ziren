//! Dump the recorded verifier tapes the garbled verifier (`whir-gc`) reads.
//!
//! One ignored test, `dump`, in one of three modes picked by the environment:
//!
//! - **Root** (no `ZIREN_RECURSE_FROM`): prove Fibonacci through core and
//!   binary compress, then record the verifier of the compressed root.
//!   `ZIREN_BINARY_WITNESS_DUMP` names a serialized binary root proof: read
//!   when it exists, written after proving when it does not. Writes `binary_tape.bin`.
//! - **Recurse** (`ZIREN_RECURSE_FROM=<tape>`, `ZIREN_RECURSE_TO=<name>`):
//!   prove the run of a saved tape on the tape machine under
//!   `ZIREN_B_SCHEDULE` and record the tape machine's verifier on that proof.
//!   Writes the proof as `<name>` with `_tape` replaced by `_proof`, then the
//!   tape as `<name>`.
//! - **Re-record** (also `ZIREN_RERECORD_PROOF=<proof>`): record the verifier
//!   again on a saved proof, with known preprocessed openings embedded as
//!   constants. `ZIREN_DEEP_PREP_CAP=18` embeds the preprocessed Merkle nodes
//!   18 layers below their root, if the tree reaches that depth. Use the same
//!   schedule and public-input count as when producing the saved proof.
//!
//! Every file goes to `ZIREN_TAPE_OUT` (default `target/ziren-tapes`); a
//! relative `ZIREN_RECURSE_FROM` or `ZIREN_RERECORD_PROOF` is read from there.
//! `ZIREN_B_SCHEDULE=regime,rate,folding` (as `johnson,10,5`) and
//! `ZIREN_B_MAX_GRIND` set the recursion schedule.
//! `ZIREN_B_NARROW` accepts `merge,forms,short,joint,gruen,closing,half-rounds`.
//! `ZIREN_B_FOLDS=f0,f1,..;kept` sets the per-round folds and optional kept-domain mask.
//! `ZIREN_NUM_PUBLIC` (default 0) is how many of a tape's first inputs the
//! tape machine binds as public values.
//! Alternatively, `ZIREN_PAPER_ROUND=1..4` selects the post-root presets used by
//! `crates/prover/scripts/reproduce_binary_tape.sh`, including all eight public digest elements.
//! Only round 4 honors `ZIREN_B_FOLDS` in this mode: `4,5,4,4;0` (default) or `4,5,4,4;1`.
//! Re-recording reuses the proof's adjacent `.folds` file and rejects conflicting overrides.
//!
//! The tape uses the `ZTAP` format: operations by kind index, then inputs and
//! values as little-endian 128-bit representations. Version 2 remains the
//! default. Version 3 adds the KoalaBear arithmetic operation at tag 14.
//!
//! ```sh
//! VERIFY_VK=false cargo test --release -p zkm-prover --test dump_binary_tape -- --ignored --nocapture
//! ```

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use p3_air::BaseAir;
use p3_binary_field::TowerLevel;
use p3_field::PrimeCharacteristicRing;
use p3_multi_stark::config::MultiStarkConfig;
use zkm_binary_recursion::compose::public_values_digest;
use zkm_binary_recursion::config::{lift_key, TracedConfig};
use zkm_binary_recursion::forms::known_preprocessed;
use zkm_binary_recursion::machine::ledger::MAX_PUBLIC;
use zkm_binary_recursion::machine::program::Program;
use zkm_binary_recursion::machine::TapeMachine;
use zkm_binary_recursion::mmcs::set_deep_cap;
use zkm_binary_recursion::node::BinaryRootProof;
use zkm_binary_recursion::tape::{kb_value, kind_index};
use zkm_binary_recursion::{KbOp, Op, Operand, Tape, Traced};
use zkm_binary_stark::config::MachineProof;
use zkm_binary_stark::{
    use_protocol_of, BinarySchedule, NarrowOptions, WhirRegime, TRANSCRIPT_DOMAIN,
};
use zkm_prover::binary::binary_tree::{root_schedule, BinaryKeyStore};

type Fb = zkm_binary_stark::F;

const MAGIC: &[u8; 4] = b"ZTAP";
const VERSION: u32 = 2;
const VERSION_WITH_KOALABEAR: u32 = 3;

fn out_dir() -> PathBuf {
    let dir = std::env::var_os("ZIREN_TAPE_OUT").map_or_else(
        || PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/../../target/ziren-tapes")),
        PathBuf::from,
    );
    std::fs::create_dir_all(&dir).expect("the output directory");
    dir
}

/// `name` as given if it exists, else under the output directory.
fn resolve(name: &str, out: &Path) -> PathBuf {
    let path = PathBuf::from(name);
    if path.exists() {
        path
    } else {
        out.join(name)
    }
}

fn level_four_mask(requested: Option<&str>, saved: Option<&str>) -> u32 {
    if let (Some(requested), Some(saved)) = (requested, saved) {
        assert_eq!(requested, saved, "ZIREN_B_FOLDS conflicts with the saved Level 4 proof");
    }
    match requested.or(saved) {
        None | Some("4,5,4,4;0") => 0,
        Some("4,5,4,4;1") => 1,
        Some(spec) => panic!("invalid Level 4 ZIREN_B_FOLDS={spec:?}: use 4,5,4,4;0 or 4,5,4,4;1"),
    }
}

/// Post-root rounds in Table 4 of ePrint 2026/2877. The final wrap alone closes columns.
fn paper_schedule(round: u8, requested: Option<&str>, saved: Option<&str>) -> BinarySchedule {
    let (log_inv_rate, folding) = match round {
        1 => (5, 3),
        2 => (5, 4),
        3 => (8, 4),
        4 => (10, 5),
        _ => panic!("ZIREN_PAPER_ROUND must be in 1..=4"),
    };
    let mut schedule = BinarySchedule {
        regime: WhirRegime::Johnson,
        log_inv_rate,
        folding,
        ..BinarySchedule::default()
    };
    // The actual grind is derived from the packed arity and logged at setup.
    schedule.budget.max_grinding_bits = 50;
    if round >= 3 {
        schedule.narrow = NarrowOptions {
            merge_claims: true,
            forms: true,
            digest_bytes: 25,
            joint_switch: true,
            factored_bus: true,
            half_rounds: true,
            closing: round == 4,
            ..NarrowOptions::default()
        };
    }
    if round == 4 {
        schedule.narrow.round_folds[..4].copy_from_slice(&[4, 5, 4, 4]);
        schedule.narrow.kept_domains = level_four_mask(requested, saved);
    }
    schedule
}

#[test]
fn paper_recursion_parameters() {
    for (round, rate, fold) in [(1, 5, 3), (2, 5, 4), (3, 8, 4), (4, 10, 5)] {
        let schedule = paper_schedule(round, None, None);
        assert_eq!((schedule.log_inv_rate, schedule.folding), (rate, fold));
        assert_eq!(schedule.narrow == NarrowOptions::default(), round <= 2);
        assert_eq!(schedule.narrow.closing, round == 4);
        assert_eq!(schedule.narrow.kept_domains, 0);
        if round < 4 {
            assert_eq!(paper_schedule(round, Some("4,5,4,4;1"), None), schedule);
        }
    }
    // 128 bits per packed field element, v = 23 in the paper's final verifier.
    for (spec, rates, queries, grind) in [
        ("4,5,4,4;0", [13, 17, 20], [13, 10, 8, 7], 44),
        ("4,5,4,4;1", [14, 18, 21], [13, 9, 7, 6], 46),
    ] {
        let schedule = paper_schedule(4, Some(spec), None);
        assert_eq!(paper_schedule(4, None, Some(spec)), schedule);
        assert_eq!(paper_schedule(4, Some(spec), Some(spec)), schedule);
        let pcs = zkm_binary_stark::config::bit_commitment(23 + 7, &schedule).unwrap();
        let whir = pcs.inner();
        assert_eq!(whir.folding_schedule(), [4, 5, 4, 4]);
        let rounds = whir.round_parameters();
        assert_eq!(rounds.iter().map(|r| r.log_inv_rate).collect::<Vec<_>>(), rates);
        assert_eq!(rounds.iter().map(|r| r.num_queries).collect::<Vec<_>>(), queries[..3]);
        assert_eq!(whir.terminal().num_queries, queries[3]);
        assert_eq!(whir.max_pow_bits(), grind);
    }
}

#[test]
#[should_panic(expected = "conflicts with the saved Level 4 proof")]
fn reject_mismatched_level_four_folds() {
    paper_schedule(4, Some("4,5,4,4;0"), Some("4,5,4,4;1"));
}

#[test]
#[should_panic(expected = "invalid Level 4 ZIREN_B_FOLDS")]
fn reject_invalid_level_four_folds() {
    paper_schedule(4, Some("4,5,4,4;2"), None);
}

fn recursion_schedule(saved: Option<&Path>) -> BinarySchedule {
    if let Ok(round) = std::env::var("ZIREN_PAPER_ROUND") {
        let round = round.parse().expect("a post-root round number");
        let requested = std::env::var("ZIREN_B_FOLDS").ok();
        // Proofs from before the override was introduced have no sidecar.
        let saved_folds = saved.filter(|_| round == 4).and_then(|proof| {
            let path = proof.with_added_extension("folds");
            match std::fs::read_to_string(&path) {
                Ok(spec) => Some(spec),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => panic!("{}: {e}", path.display()),
            }
        });
        return paper_schedule(round, requested.as_deref(), saved_folds.as_deref().map(str::trim));
    }
    let spec = std::env::var("ZIREN_B_SCHEDULE").unwrap_or_else(|_| "unique,5,4".into());
    let parts: Vec<&str> = spec.split(',').map(str::trim).collect();
    assert_eq!(parts.len(), 3, "ZIREN_B_SCHEDULE=regime,rate,folding, as johnson,10,5");
    let regime = match parts[0] {
        "johnson" => WhirRegime::Johnson,
        "unique" => WhirRegime::UniqueDecoding,
        other => panic!("regime {other}: johnson or unique"),
    };
    let mut schedule = BinarySchedule {
        regime,
        log_inv_rate: parts[1].parse().expect("a rate"),
        folding: parts[2].parse().expect("a folding factor"),
        ..BinarySchedule::default()
    };
    schedule.budget.max_grinding_bits = std::env::var("ZIREN_B_MAX_GRIND")
        .ok()
        .map_or(40, |v| v.parse().expect("ZIREN_B_MAX_GRIND in bits"));
    let options = std::env::var("ZIREN_B_NARROW").unwrap_or_default();
    for option in options.split(',').map(str::trim).filter(|option| !option.is_empty()) {
        match option {
            "merge" => schedule.narrow.merge_claims = true,
            "forms" => schedule.narrow.forms = true,
            "short" => schedule.narrow.digest_bytes = 25,
            "joint" => schedule.narrow.joint_switch = true,
            "gruen" => schedule.narrow.factored_bus = true,
            "closing" => schedule.narrow.closing = true,
            "half-rounds" => schedule.narrow.half_rounds = true,
            _ => panic!("unknown ZIREN_B_NARROW option: {option}"),
        }
    }
    if let Ok(spec) = std::env::var("ZIREN_B_FOLDS") {
        let (folds, kept) = spec.split_once(';').unwrap_or((&spec, "0"));
        let mut terminated = false;
        for (i, fold) in folds.split(',').map(str::trim).enumerate() {
            let fold = fold.parse().expect("ZIREN_B_FOLDS=f0,f1,..;kept");
            assert!(!terminated || fold == 0, "ZIREN_B_FOLDS must be zero-terminated");
            *schedule.narrow.round_folds.get_mut(i).expect("at most eight per-round folds") = fold;
            terminated = fold == 0;
        }
        schedule.narrow.kept_domains = kept.trim().parse().expect("a kept-domain mask");
    }
    schedule
}

fn census(label: &str, tape: &Tape) {
    let counts: Vec<String> = Tape::KINDS
        .iter()
        .zip(tape.census())
        .filter(|(_, n)| *n > 0)
        .map(|(kind, n)| format!("{kind} {n}"))
        .collect();
    eprintln!(
        "{label}: {} ops, {} variables, {} inputs, {} hashed bytes; {}\n  garbled: {}",
        tape.ops.len(),
        tape.values.len(),
        tape.inputs.len(),
        tape.hashed_bytes(),
        counts.join(", "),
        tape.and_gates()
    );
}

#[test]
#[ignore]
fn dump() {
    zkm_core_machine::utils::setup_logger();
    let out = out_dir();
    match std::env::var("ZIREN_RECURSE_FROM") {
        Err(_) => level_one(&out),
        Ok(from) => {
            let to =
                std::env::var("ZIREN_RECURSE_TO").expect("ZIREN_RECURSE_TO, the tape to write");
            let started = Instant::now();
            let tape = read_tape(&resolve(&from, &out));
            eprintln!("read {from} in {:.1} s", started.elapsed().as_secs_f64());
            census("source tape", &tape);
            match std::env::var("ZIREN_RERECORD_PROOF") {
                Ok(saved) => rerecord(&tape, &resolve(&saved, &out), &out, &to),
                Err(_) => recurse(&tape, &out, &to),
            }
        }
    }
}

/// Record the verifier of Fibonacci's binary compressed root.
fn level_one(out: &Path) {
    use zkm_core_executor::ZKMContext;
    use zkm_core_machine::io::ZKMStdin;
    use zkm_pcs::ZKMProverOpts;
    use zkm_prover::binary::components::DefaultProverComponents;
    use zkm_prover::binary::ZKMProver;

    let dump = std::env::var_os("ZIREN_BINARY_WITNESS_DUMP").map(PathBuf::from);
    let root: BinaryRootProof = match &dump {
        Some(path) if path.exists() => {
            let bytes = std::fs::read(path).expect("the saved binary root proof");
            let root = bincode::deserialize(&bytes).expect("a saved binary compressed root proof");
            eprintln!("binary root proof read from {}", path.display());
            root
        }
        _ => {
            let prover = ZKMProver::<DefaultProverComponents>::new();
            let opts = ZKMProverOpts::default();
            let (_, pk_d, program, vk) = prover.setup(test_artifacts::FIBONACCI_ELF);
            let mut stdin = ZKMStdin::new();
            stdin.write(&10u32);
            let core = prover
                .prove_core(&pk_d, program, &stdin, opts, ZKMContext::default())
                .expect("the core proof");
            let root = prover
                .compress_binary(&vk, &core, &BinaryKeyStore::from_env())
                .expect("the binary compressed proof")
                .root;
            if let Some(path) = &dump {
                std::fs::write(path, bincode::serialize(&root).expect("the root proof serializes"))
                    .expect("the binary root proof is written");
                eprintln!("binary root proof written to {}", path.display());
            }
            root
        }
    };
    eprintln!("binary root proof: {} bytes", root.proof.len());
    let schedule = root_schedule();
    let machine = TapeMachine::from_key(&root.key, &schedule).expect("the binary root machine");
    let proof = root.machine_proof().expect("the binary root machine proof");
    let digest = public_values_digest(&root.public_values).map(kb_value);
    let mut public = [Fb::ZERO; MAX_PUBLIC];
    public[..digest.len()].copy_from_slice(&digest);
    machine.verify(&proof, &public).expect("the binary root proof verifies");
    let tape = record(&machine, &schedule, &public, proof, &[]);
    check_and_write(&tape, &out.join("binary_tape.bin"), "binary root verifier");
}

/// The tape machine of `tape`'s program under the selected schedule.
fn tape_machine(tape: &Tape, schedule: &BinarySchedule) -> TapeMachine {
    let paper = std::env::var_os("ZIREN_PAPER_ROUND").is_some();
    let num_public = if paper {
        MAX_PUBLIC
    } else {
        std::env::var("ZIREN_NUM_PUBLIC")
            .ok()
            .map_or(0, |v| v.parse().expect("ZIREN_NUM_PUBLIC, a count"))
    };
    let mode = if schedule.narrow == NarrowOptions::default() { "plain" } else { "narrow" };
    eprintln!("{mode} schedule: {schedule:?}, public inputs: {num_public}");
    let started = Instant::now();
    let program = Program::new(tape, num_public);
    eprintln!("  {}", program.census());
    use_protocol_of(schedule);
    // Merged ring-switch claims must share all seven absorbed row coordinates.
    let floor: &[(&str, usize)] =
        if schedule.narrow.merge_claims { &[("Public", 7), ("Gather", 7)] } else { &[] };
    let machine = TapeMachine::new_with_floor(program, schedule, floor).expect("the tape machine");
    let whir = machine.config().pcs().inner().inner();
    let mut queries: Vec<_> = whir.round_parameters().iter().map(|r| r.num_queries).collect();
    queries.push(whir.terminal().num_queries);
    eprintln!(
        "WHIR: v={}, folds={:?}, queries={queries:?}, max grind={}",
        whir.num_variables(),
        whir.folding_schedule(),
        whir.max_pow_bits()
    );
    if paper && schedule.narrow.closing {
        assert_eq!(whir.folding_schedule(), [4, 5, 4, 4], "unexpected WHIR fallback");
        assert_eq!(whir.rs_reduction_factor(0), 1 - schedule.narrow.kept_domains as usize);
    }
    for air in machine.airs() {
        eprintln!(
            "  {:>7}: 2^{} rows x {} + {} prep",
            air.name(),
            air.log_height(),
            BaseAir::<Fb>::width(air),
            BaseAir::<Fb>::preprocessed_width(air)
        );
    }
    eprintln!("tape machine set up in {:.1} s", started.elapsed().as_secs_f64());
    machine
}

/// The proof file of a tape name: `_tape` replaced by `_proof`.
fn proof_name(to: &str) -> String {
    if to.contains("_tape") {
        to.replacen("_tape", "_proof", 1)
    } else {
        format!("{to}.proof")
    }
}

/// Prove `tape`'s run on the tape machine and record the machine's verifier.
fn recurse(tape: &Tape, out: &Path, to: &str) {
    let schedule = recursion_schedule(None);
    let machine = tape_machine(tape, &schedule);
    let public = machine.public_values(&tape.inputs);
    let started = Instant::now();
    let proof = machine.prove(tape, &tape.inputs).expect("the tape machine proves the run");
    let bytes = postcard::to_allocvec(&proof).expect("the proof serializes");
    eprintln!("recursive proof: {} bytes in {:.1} s", bytes.len(), started.elapsed().as_secs_f64());
    for (part, size) in zkm_binary_stark::config::proof_breakdown(&proof) {
        eprintln!("    {part:<55} {size:>9} B");
    }
    machine.verify(&proof, &public).expect("the recursive proof verifies");
    let own = record(&machine, &schedule, &public, proof, &[]);
    check_and_write(&own, &out.join(to), "recursive proof verifier");
    let path = out.join(proof_name(to));
    std::fs::write(&path, &bytes).expect("the recursive proof is written");
    if std::env::var_os("ZIREN_PAPER_ROUND").is_some() && schedule.narrow.closing {
        let spec = format!("4,5,4,4;{}\n", schedule.narrow.kept_domains);
        std::fs::write(path.with_added_extension("folds"), spec).expect("the Level 4 folds");
    }
    eprintln!("recursive proof written to {}", path.display());
}

/// Record the tape machine's verifier on a saved proof of `tape`'s run, the
/// opened values it knows read as constants, and write the tape to `out/to`.
fn rerecord(tape: &Tape, saved: &Path, out: &Path, to: &str) {
    let schedule = recursion_schedule(Some(saved));
    let machine = tape_machine(tape, &schedule);
    let proof: MachineProof =
        postcard::from_bytes(&std::fs::read(saved).unwrap()).expect("a saved recursive proof");
    let public = machine.public_values(&tape.inputs);
    machine.verify(&proof, &public).expect("the saved recursive proof verifies");
    // Closed openings carry column folds in place of evaluations.
    let prep_known = if schedule.narrow.closing || proof.indexed.is_some() {
        Vec::new()
    } else {
        known_preprocessed(machine.airs())
    };
    let own = {
        let _deep_cap = DeepPrepCap::from_env(&machine);
        record(&machine, &schedule, &public, proof, &prep_known)
    };
    check_and_write(&own, &out.join(to), "re-recorded (known values as constants)");
}

struct DeepPrepCap;

impl DeepPrepCap {
    fn from_env(machine: &TapeMachine) -> Option<Self> {
        let depth = std::env::var("ZIREN_DEEP_PREP_CAP").ok()?;
        let level: usize = depth.parse().expect("ZIREN_DEEP_PREP_CAP is a Merkle tree depth");
        assert!(level < usize::BITS as usize, "ZIREN_DEEP_PREP_CAP is too large");
        let nodes = machine
            .preprocessed_tree_layer(level)
            .unwrap_or_else(|| panic!("the preprocessed Merkle tree does not reach depth {level}"));
        eprintln!("deep preprocessed cap: {} constant nodes at depth {level}", nodes.len());
        set_deep_cap(Some((level, nodes)));
        Some(Self)
    }
}

impl Drop for DeepPrepCap {
    fn drop(&mut self) {
        set_deep_cap(None);
    }
}

/// Record the verifier under `schedule`, fixing the provided preprocessed evaluations.
fn record(
    machine: &TapeMachine,
    schedule: &BinarySchedule,
    public: &[Fb; MAX_PUBLIC],
    mut proof: MachineProof,
    prep_known: &[(usize, Fb)],
) -> Tape {
    // Leave known values out of the deserialization that allocates tape inputs.
    if !prep_known.is_empty() {
        let values =
            &mut proof.preprocessed_opening.as_mut().expect("a preprocessed opening").values;
        eprintln!("known opened values: {} of {} preprocessed", prep_known.len(), values.len());
        let mut known = prep_known.iter().peekable();
        let mut index = 0;
        values.retain(|value| {
            let constant = known.next_if(|entry| entry.0 == index);
            if let Some(&(_, expected)) = constant {
                assert_eq!(
                    *value, expected,
                    "preprocessed value {index} is not its known constant"
                );
            }
            index += 1;
            constant.is_none()
        });
        assert!(known.next().is_none(), "known preprocessed indices must be in bounds and ordered");
    }
    use_protocol_of(schedule);
    let (main, preprocessed) = machine.shapes();
    let config =
        TracedConfig::new(&main, &preprocessed, schedule).expect("the traced configuration");
    let vk = lift_key(machine.verifying_key());
    let started = Instant::now();
    let (verdict, tape) = zkm_binary_recursion::record(|| {
        let public = public.map(Traced::input);
        let mut proof = config.read_proof(&proof);
        if !prep_known.is_empty() {
            let opening = proof.preprocessed_opening.as_mut().expect("a preprocessed opening");
            let mut inputs = std::mem::take(&mut opening.values).into_iter();
            let mut values = Vec::with_capacity(inputs.len() + prep_known.len());
            for &(i, v) in prep_known {
                values.extend(inputs.by_ref().take(i - values.len()));
                values.push(Traced::constant(v));
            }
            values.extend(inputs);
            opening.values = values;
        }
        let instances = machine.verifier_instances(&vk, &public);
        let mut challenger =
            zkm_binary_recursion::challenger::TracedChallenger::new(TRANSCRIPT_DOMAIN);
        let verdict = p3_multi_stark::verify(&config, instances, &proof, 0, &mut challenger)
            .map_err(|e| format!("{e:?}"));
        zkm_binary_recursion::queries::take();
        verdict
    });
    verdict.expect("the recorded verifier accepts the proof");
    assert_eq!(&tape.inputs[..MAX_PUBLIC], public);
    eprintln!("public digest: {:?}", public.map(|x| x.to_repr()));
    eprintln!("recorded in {:.1} s", started.elapsed().as_secs_f64());
    tape
}

/// Check the tape accepts its own inputs, reproducing its values, then
/// write it.
fn check_and_write(tape: &Tape, path: &Path, label: &str) {
    census(label, tape);
    let started = Instant::now();
    let values = tape.run(&tape.inputs).expect("the tape accepts its own inputs");
    assert!(values == tape.values, "the run reproduces the recorded values");
    eprintln!("tape re-run in {:.1} s", started.elapsed().as_secs_f64());
    write_tape(tape, path);
}

fn put_operand(w: &mut Vec<u8>, operand: &Operand) {
    match operand {
        Operand::Var(v) => {
            w.push(0);
            w.extend_from_slice(&v.to_le_bytes());
        }
        Operand::Const(c) => {
            w.push(1);
            w.extend_from_slice(&c.to_repr().to_le_bytes());
        }
    }
}

fn put_operands(w: &mut Vec<u8>, operands: &[Operand]) {
    w.extend_from_slice(&u32::try_from(operands.len()).unwrap().to_le_bytes());
    for operand in operands {
        put_operand(w, operand);
    }
}

fn write_tape(tape: &Tape, path: &Path) {
    let mut w: Vec<u8> =
        Vec::with_capacity(16 * (tape.values.len() + tape.inputs.len()) + 32 * tape.ops.len());
    w.extend_from_slice(MAGIC);
    let version = if tape.ops.iter().any(|op| matches!(op, Op::Kb(..))) {
        VERSION_WITH_KOALABEAR
    } else {
        VERSION
    };
    w.extend_from_slice(&version.to_le_bytes());
    w.extend_from_slice(&(tape.ops.len() as u64).to_le_bytes());
    for op in &tape.ops {
        w.push(u8::try_from(kind_index(op)).unwrap());
        match op {
            Op::Input(n) => w.extend_from_slice(&(*n as u64).to_le_bytes()),
            Op::Add(a, b) | Op::Mul(a, b) | Op::AssertEq(a, b) => {
                put_operand(&mut w, a);
                put_operand(&mut w, b);
            }
            Op::Square(a)
            | Op::Inv(a)
            | Op::AssertNonZero(a)
            | Op::ToBytes(a)
            | Op::ByteBits(a) => {
                put_operand(&mut w, a);
            }
            Op::FromBytes(v) | Op::Transpose(v) => put_operands(&mut w, v),
            Op::Blake3 { slots, len } => {
                put_operands(&mut w, slots);
                w.extend_from_slice(&(*len as u64).to_le_bytes());
            }
            Op::Select(s, a, b) => {
                put_operand(&mut w, s);
                put_operand(&mut w, a);
                put_operand(&mut w, b);
            }
            Op::MerkleNode { bit, cur, sib } => {
                for operand in [bit, &cur[0], &cur[1], &sib[0], &sib[1]] {
                    put_operand(&mut w, operand);
                }
            }
            Op::Kb(kind, a, b) => {
                w.push(match kind {
                    KbOp::Add => 0,
                    KbOp::Sub => 1,
                    KbOp::Mul => 2,
                });
                put_operand(&mut w, a);
                put_operand(&mut w, b);
            }
        }
    }
    for list in [&tape.inputs, &tape.values] {
        w.extend_from_slice(&(list.len() as u64).to_le_bytes());
        for x in list.iter() {
            w.extend_from_slice(&x.to_repr().to_le_bytes());
        }
    }
    let mut f = std::fs::File::create(path).expect("the tape file");
    f.write_all(&w).unwrap();
    eprintln!("tape written to {}: {} bytes", path.display(), w.len());
}

struct Reader<'a> {
    d: &'a [u8],
    o: usize,
}

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let bytes = self.d[self.o..self.o + N].try_into().unwrap();
        self.o += N;
        bytes
    }
    fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.take())
    }
    fn u64(&mut self) -> usize {
        usize::try_from(u64::from_le_bytes(self.take())).unwrap()
    }
    fn element(&mut self) -> Fb {
        Fb::from_repr(u128::from_le_bytes(self.take()))
    }
    fn operand(&mut self) -> Operand {
        match self.take::<1>()[0] {
            0 => Operand::Var(self.u32()),
            1 => Operand::Const(self.element()),
            t => panic!("operand tag {t}"),
        }
    }
    fn operands(&mut self) -> Vec<Operand> {
        let n = self.u32() as usize;
        (0..n).map(|_| self.operand()).collect()
    }
}

/// A tape [`write_tape`] wrote.
fn read_tape(path: &Path) -> Tape {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut r = Reader { d: &bytes, o: 0 };
    assert_eq!(&r.take::<4>(), MAGIC, "not a tape");
    let version = r.u32();
    assert!(
        matches!(version, VERSION | VERSION_WITH_KOALABEAR),
        "unsupported tape version {version}"
    );
    let n = r.u64();
    let mut tape =
        Tape { ops: Vec::with_capacity(n), defined: Vec::with_capacity(n), ..Tape::default() };
    let mut next = 0u32;
    for _ in 0..n {
        let tag = r.take::<1>()[0];
        let op = match tag {
            0 => Op::Input(r.u64()),
            1 => Op::Add(r.operand(), r.operand()),
            2 => Op::Mul(r.operand(), r.operand()),
            3 => Op::Inv(r.operand()),
            4 => Op::AssertEq(r.operand(), r.operand()),
            5 => Op::AssertNonZero(r.operand()),
            6 => Op::ToBytes(r.operand()),
            7 => Op::FromBytes(r.operands()),
            8 => Op::ByteBits(r.operand()),
            9 => {
                let slots = r.operands();
                Op::Blake3 { slots, len: r.u64() }
            }
            10 => Op::Transpose(r.operands()),
            11 => Op::Select(r.operand(), r.operand(), r.operand()),
            12 => {
                let bit = r.operand();
                let cur = [r.operand(), r.operand()];
                let sib = [r.operand(), r.operand()];
                Op::MerkleNode { bit, cur, sib }
            }
            13 => Op::Square(r.operand()),
            14 if version == VERSION_WITH_KOALABEAR => {
                let kind = match r.take::<1>()[0] {
                    0 => KbOp::Add,
                    1 => KbOp::Sub,
                    2 => KbOp::Mul,
                    t => panic!("KoalaBear operation {t}"),
                };
                Op::Kb(kind, r.operand(), r.operand())
            }
            t => panic!("op tag {t}"),
        };
        assert_eq!(kind_index(&op), usize::from(tag), "tags are kind indices");
        let defines = op.defines() as u32;
        tape.defined.push((defines > 0).then_some(next));
        next += defines;
        tape.ops.push(op);
    }
    let ni = r.u64();
    tape.inputs = (0..ni).map(|_| r.element()).collect();
    let nv = r.u64();
    tape.values = (0..nv).map(|_| r.element()).collect();
    assert_eq!(r.o, bytes.len(), "trailing bytes in the tape");
    assert_eq!(next as usize, tape.values.len(), "one value per variable");
    tape
}
