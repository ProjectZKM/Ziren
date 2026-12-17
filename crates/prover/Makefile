all:
	make build-circuits
	make release-circuits

build-circuits:
	rm -rf build && \
	mkdir -p build && \
	mkdir -p build/groth16 && \
	mkdir -p build/plonk && \
	RUST_LOG=debug RUSTFLAGS='' \
		cargo run -p zkm-prover --release --bin build_groth16_bn254 --features native-gnark -- \
		--build-dir=./build/groth16 && \
	RUST_LOG=debug RUSTFLAGS='' \
		cargo run -p zkm-prover --release --bin build_plonk_bn254 --features native-gnark -- \
		--build-dir=./build/plonk

build-circuits-imm-wrap-vk:
	rm -rf build-imm-wrap-vk && \
	mkdir -p build-imm-wrap-vk && \
	mkdir -p build-imm-wrap-vk/groth16 && \
	RUST_LOG=info RUSTFLAGS='' ZKM_IMM_WRAP_VK=1 \
		cargo run -p zkm-prover --release --bin build_groth16_bn254 --features native-gnark -- \
		--build-dir=./build-imm-wrap-vk/groth16

release-circuits:
	@read -p "Release version (ex. v1.0.0-testnet)? " version; \
	bash release.sh $$version

release-circuits-imm-wrap-vk:
	@read -p "Release version (ex. v1.0.0-testnet)? " version; \
	bash release_imm_wrap_vk.sh $$version

release-shapes:
	bash shapes.sh

# The keys checked in under crates/verifier/bn254-vk that follow the recursion
# programs: the root of vk_map.bin, then the compact shrink key of each hash.
# Rerun whenever vk_map.bin or the recursion programs change.
write-pinned-keys:
	cargo run -p zkm-prover --release --bin write_vk_root && \
	cargo run -p zkm-prover --release --bin write_compact_shrink_vks

test-e2e:
	RUSTFLAGS='' \
	cargo test --package zkm-prover --lib --release -- tests::test_e2e --exact --show-output
