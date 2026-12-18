set -e
#---------------Usage---------------
# cd Ziren/crates/prover
# sh trusted_setup.sh
#-----------------------------------

echo "--------Pinned Keys--------"
# The root of vk_map.bin and the compact shrink keys, written to
# ../verifier/bn254-vk. Before the circuits: the verifier contracts they
# render embed the root.
make write-pinned-keys

echo "--------Prerequisites--------"
make build-circuits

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
rm -rf semaphore-mtb-setup
git clone https://github.com/ProjectZKM/semaphore-gnark-11.git -b zkm2-par semaphore-mtb-setup
git -C semaphore-mtb-setup checkout --detach "$SEMAPHORE_COMMIT" || exit 1
cd semaphore-mtb-setup
go build
cd ..
cp semaphore-mtb-setup/semaphore-mtb-setup semaphore-gnark-11

echo "--------Phase 1 Setup--------"
mkdir -p trusted-setup
rm -rf trusted-setup/*
./semaphore-gnark-11 p1i powersOfTau28_hez_final.ptau trusted-setup/phase1

echo "--------Phase 2 Setup--------"
./semaphore-gnark-11 p2n trusted-setup/phase1 build/groth16/groth16_circuit.bin trusted-setup/phase2 trusted-setup/evals

echo "--------Phase 2 Contributions--------"
./semaphore-gnark-11 p2c trusted-setup/phase2 trusted-setup/phase2-1-zkm
./semaphore-gnark-11 p2c trusted-setup/phase2-1-zkm trusted-setup/phase2-2-goat
./semaphore-gnark-11 p2c trusted-setup/phase2-2-goat trusted-setup/phase2-3-metis
cp trusted-setup/phase2-3-metis trusted-setup/phase2-final

echo "--------Export Keys--------"
./semaphore-gnark-11 key trusted-setup/phase1 trusted-setup/phase2-final trusted-setup/evals build/groth16/groth16_circuit.bin
cp pk trusted-setup/groth16_pk.bin
cp vk trusted-setup/groth16_vk.bin

echo "--------Export Verifier--------"
./semaphore-gnark-11 sol vk
cp Groth16Verifier.sol trusted-setup/Groth16Verifier.sol

echo "--------Override Existing Build--------"
cp trusted-setup/groth16_pk.bin build/groth16/groth16_pk.bin
cp trusted-setup/groth16_vk.bin build/groth16/groth16_vk.bin
cp trusted-setup/Groth16Verifier.sol build/groth16/Groth16Verifier.sol

echo "--------Override Existing VKs--------"
cp build/groth16/groth16_vk.bin ../verifier/bn254-vk/
cp build/plonk/plonk_vk.bin ../verifier/bn254-vk/
cp build/groth16/part_stark_vk.bin ../verifier/bn254-vk/

# Store historical partial Stark VK.
# ```
# cp "../verifier/bn254-vk/part_stark_vk.bin" "../verifier/bn254-vk/history/${VERSION}_part_stark_vk.bin"
# ```
# This was executed in the script `release.sh` when the command `make release-circuits` was run

echo "--------Post Trusted Setup--------"
cargo run --bin post_trusted_setup --release -- --build-dir build/groth16

# Manual steps after this script: the artifacts are released with
# `make release-circuits`, and the working set (build, the ptau, the
# semaphore-gnark-11 and semaphore-mtb-setup checkouts, trusted-setup, pk, vk,
# Groth16Verifier.sol) is removed only once the release is verified, so a
# failed release can be retried from the generated files.
