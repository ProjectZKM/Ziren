//! A compact shrink of a zk compressed proof whose core and compressed proofs
//! come from a running GPU server. The zk compress and the compact shrink
//! prove on the host. Run against a server with recursion-key admission on:
//!
//! `CUDA_ENDPOINT=http://HOST:PORT/twirp/ cargo test -r -p zkm-cuda --features zk
//! --test compact_shrink_of_zk_compress -- --ignored`
//!
//! With `ZK_COMPACT_OUT` set, the proof, the application key and the public
//! values are written there.
#![cfg(feature = "zk")]

use std::time::Instant;
use zkm_core_machine::io::ZKMStdin;
use zkm_cuda::{ZKMCudaProver, ZKMGpuServer};
use zkm_pcs::shrink::ShrinkVerifierData;
use zkm_pcs::ZKMProverOpts;
use zkm_prover::poseidon2::{
    components::DefaultProverComponents, CompactShrink, Keccak256Suite, ZKMProver, ZkCompress,
    ZkCompressSC,
};

type Compact = CompactShrink<Keccak256Suite>;

#[test]
#[ignore = "needs a GPU server at CUDA_ENDPOINT"]
fn compact_shrink_of_zk_compress_after_the_gpu_server() {
    let endpoint = std::env::var("CUDA_ENDPOINT").expect("CUDA_ENDPOINT");
    let gpu = ZKMCudaProver::new(ZKMGpuServer::External { endpoint }).expect("client");
    let (_, vk) = gpu.setup_poseidon2(test_artifacts::FIBONACCI_ELF).expect("setup");
    let mut stdin = ZKMStdin::new();
    stdin.write(&10u32);
    let start = Instant::now();
    let core = gpu.prove_core_poseidon2(&stdin).expect("prove_core");
    let public_values = core.public_values.clone();
    let compressed = gpu.compress(&vk, core, vec![]).expect("compress");
    let gpu_secs = start.elapsed().as_secs_f64();
    let host = ZKMProver::<DefaultProverComponents>::new();
    host.verify_compressed(&compressed, &vk).expect("verify compressed");

    let opts = ZKMProverOpts::default();
    let start = Instant::now();
    let zk = ZkCompress::prove_root(&host, compressed, opts).expect("zk compress");
    let zk_secs = start.elapsed().as_secs_f64();
    let start = Instant::now();
    let compact =
        host.shrink_compressed_with::<Compact, ZkCompressSC>(zk, opts).expect("compact shrink");
    let compact_secs = start.elapsed().as_secs_f64();

    let trusted = ShrinkVerifierData::from_trusted_key(compact.vk.clone());
    host.verify_shrink_with::<Compact>(&compact, &vk, &trusted, &public_values).expect("verify");
    let mut wrong = public_values.clone();
    wrong.write(&7u32);
    assert!(
        host.verify_shrink_with::<Compact>(&compact, &vk, &trusted, &wrong).is_err(),
        "wrong public values accepted"
    );
    println!(
        "core + compress on the server {gpu_secs:.1} s, zk compress {zk_secs:.1} s, compact \
         shrink {compact_secs:.1} s, {} bytes, heights {:?}",
        bincode::serialize(&compact.proof).unwrap().len(),
        compact.proof.jagged_shard_proof.chip_heights,
    );
    if let Ok(out) = std::env::var("ZK_COMPACT_OUT") {
        let out = std::path::Path::new(&out);
        std::fs::create_dir_all(out).unwrap();
        std::fs::write(out.join("shrink.bin"), bincode::serialize(&compact).unwrap()).unwrap();
        std::fs::write(out.join("application_vk.bin"), bincode::serialize(&vk).unwrap()).unwrap();
        std::fs::write(out.join("public_values.bin"), bincode::serialize(&public_values).unwrap())
            .unwrap();
    }
}
