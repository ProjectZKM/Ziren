//! Shrinks through a running GPU server: the native shrink and every compact
//! suite, each verified on the host. Run against a server with recursion-key
//! admission on:
//!
//! `CUDA_ENDPOINT=http://HOST:PORT/twirp/ cargo test -r -p zkm-cuda --features compact-shrink
//! --test shrink_through_gpu_server -- --ignored`
#![cfg(feature = "compact-shrink")]

use zkm_core_machine::io::ZKMStdin;
use zkm_core_machine::reduce::ZKMReduceProof;
use zkm_cuda::{ZKMCudaProver, ZKMGpuServer};
use zkm_pcs::shrink::ShrinkVerifierData;
use zkm_primitives::io::ZKMPublicValues;
use zkm_prover::{
    components::DefaultProverComponents, Blake3Suite, CompactShrink, CompressedSC, HashSuite,
    Keccak256Suite, NativeShrink, Sha256Suite, ZKMProver, ZKMVerifyingKey,
};

fn compact_suite<S: HashSuite>(
    gpu: &ZKMCudaProver,
    host: &ZKMProver<DefaultProverComponents>,
    compressed: &ZKMReduceProof<CompressedSC>,
    vk: &ZKMVerifyingKey,
    public_values: &ZKMPublicValues,
) {
    let shrunk = gpu
        .shrink_with::<CompactShrink<S>>(compressed.clone())
        .unwrap_or_else(|e| panic!("{}: compact shrink: {e:?}", S::ID));
    let trusted = ShrinkVerifierData::from_trusted_key(shrunk.vk.clone());
    host.verify_shrink_with::<CompactShrink<S>>(&shrunk, vk, &trusted, public_values)
        .unwrap_or_else(|e| panic!("{}: verify: {e:?}", S::ID));
    let mut wrong = public_values.clone();
    wrong.write(&7u32);
    assert!(
        host.verify_shrink_with::<CompactShrink<S>>(&shrunk, vk, &trusted, &wrong).is_err(),
        "{}: wrong public values accepted",
        S::ID
    );
}

#[test]
#[ignore = "needs a GPU server at CUDA_ENDPOINT"]
fn native_and_compact_shrink_through_the_gpu_server() {
    let endpoint = std::env::var("CUDA_ENDPOINT").expect("CUDA_ENDPOINT");
    let gpu = ZKMCudaProver::new(ZKMGpuServer::External { endpoint }).expect("client");
    let (_, vk) = gpu.setup(test_artifacts::FIBONACCI_ELF).expect("setup");
    let mut stdin = ZKMStdin::new();
    stdin.write(&10u32);
    let core = gpu.prove_core(&stdin).expect("prove_core");
    let public_values = core.public_values.clone();
    let compressed = gpu.compress(&vk, core, vec![]).expect("compress");
    let host = ZKMProver::<DefaultProverComponents>::new();
    host.verify_compressed(&compressed, &vk).expect("verify compressed");

    let native = gpu.shrink_with::<NativeShrink>(compressed.clone()).expect("native shrink");
    host.verify_shrink(&native, &vk).expect("verify native shrink");

    compact_suite::<Keccak256Suite>(&gpu, &host, &compressed, &vk, &public_values);
    compact_suite::<Sha256Suite>(&gpu, &host, &compressed, &vk, &public_values);
    compact_suite::<Blake3Suite>(&gpu, &host, &compressed, &vk, &public_values);
}
