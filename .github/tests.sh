#!/usr/bin/env bash
# The tests of the CI, in parts that can run at the same time:
#
#   .github/tests.sh PART...
#
# With ZIREN_CI_LAUNCHER in the environment (the runner's own setting) the parts are
# handed to that program, which runs this script on other machines, `build` first and
# then the parts side by side. Without it they run here, one after the other.
#
# No part stops at its first failure, so one failure cannot hide the rest: the script
# fails at the end and names every command that failed.
set -uo pipefail

# A CPU proof at the production fence peaks near 77 GB, so tests prove at a quarter of
# the fence, two at a time; production-size shards are left to the GPU gates.
export RUST_TEST_THREADS=2 ELEMENT_THRESHOLD=115000000
# One value for every part: a second one would invalidate the first's artifacts.
export RUSTFLAGS="-C target-cpu=native"
# The gnark provers let the Go heap grow well past its live data. Measured on a
# 124-core host, a Plonk case alone peaks at ~130 GB, and at ~97 GB with this soft
# limit, in the same wall time.
export GOMEMLIMIT=60GiB GOGC=50

UNIT_BASE="zkm-core-executor zkm-cuda zkm-curves zkm-derive zkm-primitives zkm-pcs zkm-zkvm zkm-lib"
UNIT_PROVER="zkm-prover zkm-recursion-circuit zkm-recursion-compiler zkm-recursion-core zkm-recursion-gnark-ffi"

failed=()
run() {
    echo "::group::$*"
    local start=$SECONDS
    "$@" || failed+=("$*")
    echo "::endgroup::"
    echo "$((SECONDS - start)) s: $*"
}
packages() { for p in $1; do run cargo test -r -p "$p"; done; }

# Compiles what the other parts run.
build() {
    local p
    for p in $UNIT_BASE $UNIT_PROVER zkm-core-machine zkm-sdk zkm-verifier; do
        run cargo test -r -p "$p" --no-run
    done
}

unit-base() {
    packages "$UNIT_BASE"
    run cargo test -r -p zkm-pcs query_counts --lib
    # `zkm-verifier` is tested in `gates`: its other tests need prover artifacts. The
    # `ark` loaders sit behind an optional feature, so a default run builds 9 of the 12
    # malformed-input tests and none of the three `ark_converter` ones.
    run cargo test -r -p zkm-verifier malformed_input
    run cargo test -r -p zkm-verifier --features ark malformed_input
}

unit-prover() { packages "$UNIT_PROVER"; }

# Three threads: these cases prove at ~26 GB each.
core-machine() { RUST_TEST_THREADS=3 run cargo test -r -p zkm-core-machine; }

# The gnark cases keep their R1CS and proving key for the life of the process, so they
# run in `snark-*`, one process each.
sdk() {
    run cargo test -r -p zkm-sdk -- \
        --skip tests::test_compress_to_groth16 \
        --skip tests::test_e2e_prove_groth16 \
        --skip tests::test_e2e_prove_plonk \
        --skip tests::test_generate_dvsnark_r1cs_witness \
        --skip tests::test_groth16_public_values
}

# The recursion gates, all `#[ignore]`d for slowness and all load-bearing: compress and
# wrap cover core->compress->shrink->wrap, and the circuit gate is the only thing
# driving the gnark outer circuit and its jagged-eval closing identity. It needs Go. The
# Keccak case is the only one that changes a leaf's layer sub-proof. The two
# initial-memory cases forge a core proof over another memory image and check that the
# core verifier and compress reject it.
gates() {
    run cargo test -r -p zkm-verifier -- --test-threads=1 \
        --skip tests::test_verify_groth16 --skip tests::test_verify_plonk
    VERIFY_VK=false run cargo test -r -p zkm-prover -- --ignored --test-threads=1 \
        tests::e2e::test_e2e_compress_fibonacci \
        tests::e2e::test_e2e_wrap_fibonacci \
        tests::e2e::test_e2e_circuit_fibonacci \
        tests::soundness::the_leaf_rejects_changed_keccak_shards \
        tests::soundness::compress_rejects_a_proof_over_a_different_initial_memory \
        tests::soundness::core_verify_rejects_a_proof_over_a_different_initial_memory
    # A zk compressed proof through the wrap verifier, which no other part builds, and
    # through compact shrink, which admits its keys.
    VERIFY_VK=false run cargo test -r -p zkm-prover --features zk -- --ignored --test-threads=1 \
        compress::zk::tests::test_e2e_zk_compress_verifies_in_the_circuit
    run cargo test -r -p zkm-prover --features zk -- --ignored --test-threads=1 \
        compress::zk::tests::test_e2e_compact_shrink_of_zk_compress
}

# The gnark verifier cases, each in a process of its own.
verifier-snark() {
    run cargo test -r -p zkm-verifier -- --exact tests::test_verify_groth16
    run cargo test -r -p zkm-verifier -- --exact tests::test_verify_plonk
}

snark-groth16() {
    local t
    for t in test_compress_to_groth16 test_e2e_prove_groth16 test_groth16_public_values; do
        run cargo test -r -p zkm-sdk -- --exact "tests::$t"
    done
}

# The imm-wrap-vk path, in both verifier implementations: the only check that the
# committed IMM_GROTH16_VK_BYTES and PART_STARK_VK_BYTES match the published imm
# archive, since this mode hashes the vk with part_stark_vk and the standard suite stays
# green when they drift. ZKM_IMM_WRAP_VK is set by the test, never exported: exporting
# it makes zkm-build pass --features imm-wrap-vk to the plain `guests` workspace, which
# has no such feature, and the guest build fails.
snark-plonk() {
    local t
    for t in test_e2e_prove_plonk test_generate_dvsnark_r1cs_witness; do
        run cargo test -r -p zkm-sdk -- --exact "tests::$t"
    done
    run cargo test -r -p zkm-verifier -- --ignored --exact tests::test_verify_groth16_imm_wrap_vk
    run cargo test -r -p zkm-verifier --features ark -- --ignored --exact tests::test_verify_groth16_imm_wrap_vk
}

for part in "$@"; do
    case "$part" in
        build | unit-base | unit-prover | core-machine | sdk | gates | verifier-snark | snark-groth16 | snark-plonk) ;;
        *) echo "no such part: $part"; exit 2 ;;
    esac
done
[ $# -gt 0 ] || { echo "usage: $0 PART..."; exit 2; }

if [ -n "${ZIREN_CI_LAUNCHER:-}" ]; then
    exec "$ZIREN_CI_LAUNCHER" "$@"
fi
for part in "$@"; do "$part"; done
if [ ${#failed[@]} -gt 0 ]; then
    printf '::error title=Failed::%s\n' "${failed[@]}"
    exit 1
fi
