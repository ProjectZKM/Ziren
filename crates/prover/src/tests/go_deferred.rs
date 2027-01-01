//! Inner proofs verified by a Go guest: `zkvm_runtime.VerifyZKMProof` accumulates the digest the
//! recursion recomputes from the proofs.

use std::{path::Path, process::Command};

use sha2::{Digest, Sha256};
use zkm_core_executor::{DeferredProofVerification, Executor};
use zkm_pcs::ZKMCoreOpts;
use zkm_primitives::hash_deferred_proof;

use super::*;

/// Builds `crates/go-runtime/zkvm_runtime/testdata/verify-proofs` with the `go` on `PATH`.
fn verify_proofs_elf() -> Vec<u8> {
    let guest = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../go-runtime/zkvm_runtime/testdata/verify-proofs");
    let out = std::env::temp_dir().join(format!("ziren-go-verify-proofs-{}", std::process::id()));
    std::fs::create_dir_all(&out).unwrap();
    let envs = [
        ("GOOS", "linux"),
        ("GOARCH", "mipsle"),
        ("GOMIPS", "softfloat"),
        ("CGO_ENABLED", "0"),
        ("GOTOOLCHAIN", "local"),
        ("GOPROXY", "off"),
    ];
    let overlay = zkm_build::generate_go_overlay_for(&out, &guest, &envs).unwrap();
    let status = Command::new("go")
        .current_dir(&guest)
        .envs(envs)
        .args(["build", "-tags", "ziren", "-overlay"])
        .arg(overlay)
        .arg("-o")
        .arg(out.join("guest"))
        .arg(".")
        .status()
        .unwrap();
    assert!(status.success());
    let elf = std::fs::read(out.join("guest")).unwrap();
    std::fs::remove_dir_all(out).unwrap();
    elf
}

/// The input of the guest: the verifying key digest and the public values digest of each proof.
fn verify_proofs_stdin(proofs: &[([u32; 8], [u8; 32])]) -> ZKMStdin {
    let mut stdin = ZKMStdin::new();
    stdin.write(&(proofs.len() as u32));
    for (vk_digest, pv_digest) in proofs {
        stdin.write(vk_digest);
        stdin.write(pv_digest);
    }
    stdin
}

/// The guest commits the digest `hash_deferred_proof` gives for no proof, one and several.
#[test]
#[ignore = "requires a local Go toolchain"]
fn go_guest_commits_the_deferred_proofs_digest() {
    setup_logger();
    let program = Program::from(&verify_proofs_elf()).unwrap();
    let proofs: Vec<([u32; 8], [u8; 32])> = (0..3u32)
        .map(|i| {
            let word = |j: u32| (i * 8 + j + 1).wrapping_mul(0x9e37_79b9) % KoalaBear::ORDER_U32;
            (std::array::from_fn(|j| word(j as u32)), Sha256::digest(i.to_le_bytes()).into())
        })
        .collect();
    for n in [0, 1, 3] {
        let digest = proofs[..n].iter().fold([KoalaBear::ZERO; 8], |digest, (vk, pv)| {
            hash_deferred_proof(&digest, &vk.map(KoalaBear::from_u32), &pv.map(KoalaBear::from_u8))
        });
        let mut runtime = Executor::new(program.clone(), ZKMCoreOpts::default());
        runtime.deferred_proof_verification = DeferredProofVerification::Disabled;
        runtime.write_vecs(&verify_proofs_stdin(&proofs[..n]).buffer);
        runtime.run().unwrap();
        let record = runtime.records.iter().rfind(|record| !record.cpu_events.is_empty()).unwrap();
        assert_eq!(
            record.public_values.deferred_proofs_digest,
            digest.map(|word| word.as_canonical_u32()),
            "{n} proofs"
        );
    }
}

/// A Go guest verifies one proof twice. The compression of its proof verifies the inner proofs
/// and compares their digest with the committed one.
#[test]
#[serial]
#[ignore = "requires a local Go toolchain"]
fn go_guest_verifies_inner_proofs() -> Result<()> {
    setup_logger();
    let prover = ZKMProver::<DefaultProverComponents>::new_with_vk_verification(Some(false));
    let opts = ZKMProverOpts::default();

    let (_, inner_pk, inner_program, inner_vk) = prover.setup(test_artifacts::FIBONACCI_ELF);
    let inner =
        prover.prove_core(&inner_pk, inner_program, &fib_stdin(10), opts, ZKMContext::default())?;
    let pv_digest: [u8; 32] = Sha256::digest(inner.public_values.as_slice()).into();
    let inner = prover.compress(&inner_vk, inner, vec![], opts)?;

    let (_, pk, program, vk) = prover.setup(&verify_proofs_elf());
    let mut stdin = verify_proofs_stdin(&[(inner_vk.hash_u32(), pv_digest); 2]);
    for _ in 0..2 {
        stdin.write_proof(inner.clone(), inner_vk.vk.clone());
    }
    let core = prover.prove_core(&pk, program, &stdin, opts, ZKMContext::default())?;
    prover.verify(&core.proof, &vk)?;
    let compressed = prover.compress(&vk, core, vec![inner.clone(), inner], opts)?;
    prover.verify_compressed(&compressed, &vk)?;
    Ok(())
}
