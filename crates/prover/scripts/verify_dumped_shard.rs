//! Verify a shard proof that production dumped, with the HOST verifier.
//!
//! When the fused leaf refuses to execute a core shard proof twice, the worker
//! writes that proof to `ZIREN_LEAF_FAIL_DIR` (`prover/src/worker/core.rs`).
//! The retry already establishes that the failure is a deterministic property
//! of the proof rather than of the walk; this decides WHICH side is wrong:
//!
//!   host REJECTS  -> the core prover emitted an invalid shard proof and the
//!                    in-circuit verifier was right to refuse it;
//!   host ACCEPTS  -> the proof is sound and the IN-CIRCUIT verifier diverges
//!                    from the host, i.e. production is losing honest blocks.
//!
//! The shard is verified alone, so the cross-shard bookkeeping of the full
//! `ZKMProver::verify` (shard numbering, global cumulative sum) is neither run
//! nor expected to hold -- only this shard's own PCS/AIR verification.
//!
//! Run:
//!   cargo run --release -p zkm-prover --bin verify_dumped_shard -- <proof.bin> <vk.bin>

use core::borrow::Borrow;

use p3_challenger::CanObserve;
use zkm_pcs::{MachineProver, ShardProof, StarkGenericConfig, Verifier};
use zkm_prover::{components::DefaultProverComponents, CoreSC, ZKMProver, ZKMVerifyingKey};

fn main() {
    let mut args = std::env::args().skip(1);
    let proof_path = args.next().expect("usage: verify_dumped_shard <proof.bin> <vk.bin>");
    let vk_path = args.next().expect("usage: verify_dumped_shard <proof.bin> <vk.bin>");

    let proof: ShardProof<CoreSC> = bincode::deserialize(
        &std::fs::read(&proof_path).unwrap_or_else(|e| panic!("read {proof_path}: {e}")),
    )
    .unwrap_or_else(|e| panic!("decode {proof_path}: {e}"));
    let vk: ZKMVerifyingKey = bincode::deserialize(
        &std::fs::read(&vk_path).unwrap_or_else(|e| panic!("read {vk_path}: {e}")),
    )
    .unwrap_or_else(|e| panic!("decode {vk_path}: {e}"));

    let prover = ZKMProver::<DefaultProverComponents>::new();
    let machine = prover.core_prover.machine();
    let chips = machine.shard_chips_named(&proof.jagged_shard_proof.chip_heights);
    let chips: Vec<&_> = chips.iter().collect();
    let prep_chip_dims = machine.preprocessed_chip_dims();

    println!("proof   : {proof_path}");
    println!("chips   : {}", chips.len());

    let verify_under = |label: &str, key: &ZKMVerifyingKey| {
        let mut challenger = machine.config().challenger();
        key.vk.observe_into(&mut challenger);
        challenger.observe_slice(&proof.public_values[0..machine.num_pv_elts()]);
        let result = Verifier::verify_shard(
            machine.config(),
            &key.vk,
            &chips,
            &prep_chip_dims,
            &mut challenger,
            &proof,
            machine.recursion_pins(),
            machine.has_public_value_buses(),
            machine.global_round().as_slice(),
            None,
            machine.max_log_row_count(),
        );
        println!("vk[{label}] hash: {:?}", zkm_prover::types::RingVkDigest::ring_digest(key));
        match result {
            Ok(_) => println!("  RESULT: ACCEPT -- sound under this key; the circuit diverges"),
            Err(e) => println!("  RESULT: REJECT -- {e:?}"),
        }
    };

    {
        use zkm_pcs::air::PublicValues;
        use zkm_pcs::Word;
        let pv: &PublicValues<Word<_>, _> = proof.public_values.as_slice().borrow();
        println!("-- public values --");
        println!("  shard              : {}", pv.shard);
        println!("  execution_shard    : {}", pv.execution_shard);
        println!("  start_pc / next_pc : {} / {}", pv.start_pc, pv.next_pc);
        println!("  exit_code          : {}", pv.exit_code);
        println!("  committed_digest   : {:?}", pv.committed_value_digest);
        println!("  deferred_digest    : {:?}", pv.deferred_proofs_digest);
        println!(
            "  prev_init/fin bits : {:?} / {:?}",
            pv.previous_init_addr_bits, pv.previous_finalize_addr_bits
        );
        println!(
            "  last_init/fin bits : {:?} / {:?}",
            pv.last_init_addr_bits, pv.last_finalize_addr_bits
        );
    }

    verify_under("file", &vk);

    if let Some(elf_path) = args.next() {
        let elf = std::fs::read(&elf_path).unwrap_or_else(|e| panic!("read {elf_path}: {e}"));
        let (_, _, _, derived) = prover.setup(&elf);
        verify_under("elf", &derived);
    }
}
