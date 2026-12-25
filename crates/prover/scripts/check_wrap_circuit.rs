//! Solve the Groth16 outer circuit with the test engine on one wrap proof.
//!
//! Groth16's test engine needs no SRS, so this reaches the satisfiability
//! check on hosts where the PLONK one in `test_e2e_circuit_fibonacci` runs
//! out of memory. The wrap proof is either proved here from a guest ELF and
//! one `u32` of input, or read from a `(vk, wrap proof)` dump as the GPU
//! harness writes it under `ZIREN_WRAP_VK_OUT`. The circuit is built from the
//! wrap schedule this process reads, so the `ZIREN_WRAP_*` variables must be
//! the ones the proof was made with.
//!
//! Usage:
//!   cargo run --release --bin check_wrap_circuit -- --elf <fibonacci ELF> --input 10
//!   cargo run --release --bin check_wrap_circuit -- --dump <wrap dump>

use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use zkm_core_executor::{ZKMContext, ZKMReduceProof};
use zkm_core_machine::{io::ZKMStdin, utils::setup_logger};
use zkm_pcs::ZKMProverOpts;
use zkm_prover::{
    build::build_constraints_and_witness, components::DefaultProverComponents, OuterSC, ZKMProver,
    ZKMVerifyingKey,
};
use zkm_recursion_gnark_ffi::Groth16Bn254Prover;

#[derive(Parser, Debug)]
#[clap(about = "Solve the Groth16 outer circuit on one wrap proof")]
struct Args {
    /// Guest ELF to prove through wrap.
    #[clap(long, conflicts_with = "dump", required_unless_present = "dump")]
    elf: Option<PathBuf>,
    /// The one `u32` the guest reads from its input.
    #[clap(long, default_value_t = 10)]
    input: u32,
    /// A bincode `(ZKMVerifyingKey, ZKMReduceProof<OuterSC>)` dump.
    #[clap(long)]
    dump: Option<PathBuf>,
}

fn main() -> Result<()> {
    setup_logger();
    let args = Args::parse();
    let wrapped: ZKMReduceProof<OuterSC> = match (args.dump, args.elf) {
        (Some(path), _) => {
            let (_, wrapped): (ZKMVerifyingKey, ZKMReduceProof<OuterSC>) =
                bincode::deserialize(&std::fs::read(path)?)?;
            wrapped
        }
        (None, Some(elf)) => {
            let elf = std::fs::read(elf)?;
            let opts = ZKMProverOpts::default();
            let prover = ZKMProver::<DefaultProverComponents>::new();
            let (_, pk_d, program, vk) = prover.setup(&elf);
            let mut stdin = ZKMStdin::new();
            stdin.write(&args.input);
            let core = prover.prove_core(&pk_d, program, &stdin, opts, ZKMContext::default())?;
            let compressed = prover.compress(&vk, core, vec![], opts)?;
            let shrunk = prover.shrink(compressed, opts)?;
            prover.wrap_bn254(shrunk, opts)?
        }
        (None, None) => unreachable!("clap requires --elf or --dump"),
    };
    let (constraints, witness) = build_constraints_and_witness(&wrapped.vk, &wrapped.proof);
    Groth16Bn254Prover::test(constraints, witness);
    tracing::info!("Circuit GROTH16 test succeeded");
    Ok(())
}
