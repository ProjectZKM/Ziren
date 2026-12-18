# Build a Groth16 verification key (vk) is not affected by the Ziren upgrade.
#---------------Usage---------------
# cd Ziren/crates/prover
# sh trusted_setup_imm_wrap_vk.sh
#-----------------------------------

echo "--------Pinned Keys--------"
# The root of vk_map.bin and the compact shrink keys, written to
# ../verifier/bn254-vk. Before the circuits: the verifier contracts they
# render embed the root.
make write-pinned-keys || exit 1

echo "--------Prerequisites--------"
make build-circuits-imm-wrap-vk

echo "--------Powers of Tau--------"
# Bumped 23->25: the post-soundness wrap verifier R1CS is ~21.75M constraints
# (>2^24=16.78M), so the ceremony needs ptau >= 2^25 (33.5M). If the 2^25 ptau
# (38.7GB) is already on disk, symlink it to $FILE (see RUNBOOK) so the
# `[ -s "$FILE" ]` check skips the wget.
export NB_CONSTRAINTS_LOG2=25
URL="https://circom.info/powersOfTau28_hez_final_${NB_CONSTRAINTS_LOG2}.ptau"
# BLAKE2b-512 of the 2^25 file, from the table of prepared files in the snarkjs
# README. The file is checked whether it was downloaded now or was already here.
PTAU_B2SUM="0377d860cdb09a8a31ea1b0b8c04335614c8206357181573bf294c25d5ca7dff72387224fbd868897e6769f7805b3dab02854aec6d69d7492883b5e4e5f35eeb"
FILE="powersOfTau28_hez_final.ptau"
if [ -s "$FILE" ]; then
    echo "$FILE already exists, skip downloading."
else
    echo "Downloading $FILE ..."
    wget "$URL" -O "$FILE"
fi
echo "Checking $FILE ..."
echo "$PTAU_B2SUM  $FILE" | b2sum -c - || exit 1

echo "--------Semaphore Install--------"
# The setup tool is built from one reviewed commit of the `zkm2-par` branch, not
# from wherever the branch points on the day of the setup.
SEMAPHORE_COMMIT="e0182f7a43733d0fedd43c7fab9355127a0fb8b0"
git clone https://github.com/ProjectZKM/semaphore-gnark-11.git -b zkm2-par semaphore-mtb-setup
git -C semaphore-mtb-setup checkout --detach "$SEMAPHORE_COMMIT" || exit 1
cd semaphore-mtb-setup
go build
cd ..
cp semaphore-mtb-setup/semaphore-mtb-setup semaphore-gnark-11

echo "--------Phase 1 Setup--------"
mkdir -p trusted-setup-imm-wrap-vk
./semaphore-gnark-11 p1i powersOfTau28_hez_final.ptau trusted-setup-imm-wrap-vk/phase1

echo "--------Phase 2 Setup--------"
./semaphore-gnark-11 p2n trusted-setup-imm-wrap-vk/phase1 build-imm-wrap-vk/groth16/groth16_circuit.bin trusted-setup-imm-wrap-vk/phase2 trusted-setup-imm-wrap-vk/evals

echo "--------Phase 2 Contributions--------"
./semaphore-gnark-11 p2c trusted-setup-imm-wrap-vk/phase2 trusted-setup-imm-wrap-vk/phase2-1-zkm
./semaphore-gnark-11 p2c trusted-setup-imm-wrap-vk/phase2-1-zkm trusted-setup-imm-wrap-vk/phase2-2-goat
./semaphore-gnark-11 p2c trusted-setup-imm-wrap-vk/phase2-2-goat trusted-setup-imm-wrap-vk/phase2-3-metis
cp trusted-setup-imm-wrap-vk/phase2-3-metis trusted-setup-imm-wrap-vk/phase2-final

echo "--------Export Keys--------"
./semaphore-gnark-11 key trusted-setup-imm-wrap-vk/phase1 trusted-setup-imm-wrap-vk/phase2-final trusted-setup-imm-wrap-vk/evals build-imm-wrap-vk/groth16/groth16_circuit.bin
cp pk trusted-setup-imm-wrap-vk/groth16_pk.bin
cp vk trusted-setup-imm-wrap-vk/groth16_vk.bin

echo "--------Export Verifier--------"
./semaphore-gnark-11 sol vk
cp Groth16Verifier.sol trusted-setup-imm-wrap-vk/Groth16Verifier.sol

echo "--------Override Existing Build--------"
cp trusted-setup-imm-wrap-vk/groth16_pk.bin build-imm-wrap-vk/groth16/groth16_pk.bin
cp trusted-setup-imm-wrap-vk/groth16_vk.bin build-imm-wrap-vk/groth16/groth16_vk.bin
cp trusted-setup-imm-wrap-vk/Groth16Verifier.sol build-imm-wrap-vk/groth16/Groth16Verifier.sol

echo "--------Override Existing VKs--------"
cp build-imm-wrap-vk/groth16/groth16_vk.bin ../verifier/bn254-vk/imm_groth16_vk.bin
cp build-imm-wrap-vk/groth16/part_stark_vk.bin ../verifier/bn254-vk/part_stark_vk.bin

echo "--------Post Trusted Setup--------"
cargo run --bin post_trusted_setup --release -- --build-dir build-imm-wrap-vk/groth16

# Manual steps after this script: the artifacts are released with
# `make release-circuits-imm-wrap-vk`, and the working set (build-imm-wrap-vk,
# the ptau, the semaphore-gnark-11 and semaphore-mtb-setup checkouts,
# trusted-setup-imm-wrap-vk, pk, vk, Groth16Verifier.sol) is removed only once
# the release is verified, so a failed release can be retried from the
# generated files.
