# Prover Architecture

The Ziren prover turns one execution of a guest ELF into a proof in four stages. Each stage is a method of `ZKMProver` (`crates/prover/src/lib.rs`, `compress.rs`, `shrink.rs` and `wrap.rs`), and the SDK calls them in this order:

1. **Execute and prove shards** (`prove_core`). The executor runs the program and cuts the execution into shards. Each shard's events become chip traces, and each shard gets its own shard proof (see [STARK Protocol](../stark.md)). The result is a `ZKMCoreProof`, a list of shard proofs.
2. **Compress** (`compress`, or `compress_with::<T: CompressVariant>`). A recursion tree verifies all shard proofs, and any deferred proofs, and reduces them to one recursion proof over the whole execution, the root (see [STARK Aggregation](./stark-aggregation.md) and [Recursive STARK](./recursive-stark.md)). `compress` is the `NativeCompress` variant. With the `zk` build feature, `ZkCompress` runs the same tree and proves the root once more under a hiding configuration (`ZkCompressSC`); `verify_zk_compressed` checks it, and the [paper](https://eprint.iacr.org/2026/2330) describes it in the section on zero knowledge.
3. **Shrink and wrap** (`shrink`, or `shrink_with::<T: ShrinkStrategy>`, then `wrap_bn254`). A shrink program verifies one compressed proof and proves it, in a fixed shape, in the configuration of the proof's one reader:
   - `NativeShrink` (`shrink`) for the wrap program, which is proved with a BN254-friendly hash so that a SNARK can verify it;
   - `CompactShrink<S>`, over a byte hash `S` (`Keccak256Suite`, `Sha256Suite` or `Blake3Suite`), for a verifier outside Ziren such as a Solidity contract. `verify_shrink_with` checks it against the trusted shrink key, which is the key pinned for the build (`ShrinkVerifierData::pinned`), and `compact_shrink_prover` builds the prover of a compact key.

   A shrink takes the root by default. `CompactShrink<S>` also takes a zk compressed proof (`ShrinkStrategy<ZkCompressSC>`). A strategy is two steps, so that a prover of another backend takes the second: `run` builds the shrink program and runs it, and `prove_run` proves the run with the machine prover it is given.
4. **SNARK** (`wrap_groth16_bn254`, `wrap_plonk_bn254`, `wrap_dvsnark_bn254`). A gnark circuit verifies the wrap proof and produces a Groth16, PLONK or designated-verifier SNARK over BN254 (see [STARK to SNARK](./stark-to-snark.md)).

The SDK proof kinds stop at different stages: `core` after stage 1, `compressed` after stage 2, and `groth16`, `plonk` or `dvsnark` after stage 4. The shrink under a strategy is the SDK mode `shrink_with::<T>()`, for `CompactShrink<S>`. The zk compress has no SDK mode yet. Both are called on `ZKMProver` as follows:

```rust
let prover = ZKMProver::<DefaultProverComponents>::new();
let (pk, pk_d, program, vk) = prover.setup(elf);
let core = prover.prove_core(&pk_d, program, &stdin, opts, context)?;
let public_values = core.public_values.clone();

// compress, then Groth16
let root = prover.compress(&vk, core.clone(), Vec::new(), opts)?;
let outer = prover.wrap_bn254(prover.shrink(root.clone(), opts)?, opts)?;
let groth16 = prover.wrap_groth16_bn254(outer, &groth16_dir);

// compact shrink, read by a Solidity verifier
let compact = prover.shrink_with::<CompactShrink<Keccak256Suite>>(root, opts)?;
prover.verify_shrink_with::<CompactShrink<Keccak256Suite>>(&compact, &vk, &trusted_compact, &public_values)?;

// zk compress (feature `zk`), and its compact shrink
let zk = prover.compress_with::<ZkCompress>(&vk, core, Vec::new(), opts)?;
prover.verify_zk_compressed(&zk, &vk, &trusted_zk, &public_values)?;
let compact_zk =
    <CompactShrink<Keccak256Suite> as ShrinkStrategy<ZkCompressSC>>::shrink(&prover, zk, opts)?;
```

`trusted_compact` and `trusted_zk` are the keys of the fixed programs, which the verifier takes from its own setup, never from the proof.

## Execution and sharding

The executor (`crates/core/executor`) interprets the MIPS32r2 program and records events: one per executed instruction, memory access, syscall and precompile call. It closes the current shard and starts a new one when any of these limits is reached:

- the cycle budget (`shard_size`), whose default lies above what the clock limit admits; the CPU prover lowers it on hosts with less memory;
- the per-shard clock, so that every timestamp stays below the \\( 2^{26} \\) range the memory argument checks;
- the estimated trace area of the shard, against a budget of \\( 4.6 \cdot 10^8 \\) cells (`ELEMENT_THRESHOLD`) that the first eight shards of an execution lower to \\( 1/16 \\), \\( 1/8 \\), \\( 1/4 \\) and then \\( 1/2 \\) so that proving starts sooner;
- the height of the tallest chip, which must stay below \\( 2^{22} \\) rows, the core machine's row cube.

A shard is never closed in front of a delay slot. Precompile events are moved into separate precompile shards (a Keccak shard takes 28,600 permutations on a host with at least 65 GB of memory and a half or a quarter of that on smaller ones, unless `KECCAK_SPLIT_THRESHOLD` says otherwise), and the memory initialization and finalization events of the whole execution are placed in the last shards. Each shard records its public values: start and end `pc`, shard and execution-shard numbers, the memory address ranges it initialized and finalized, the committed-value and deferred-proof digests and the exit code.

## Shard proofs

Shard proofs are independent of each other, so they are generated in parallel. Every constraint between shards is a public value or a global lookup, and the recursion checks them. Trace generation and proving can run on the CPU prover or on GPUs.

## Recursion and SNARK

The recursion machine is a separate STARK machine (`RecursionAir`) over KoalaBear. It runs recursion programs, which are verifiers of shard proofs compiled to the recursion machine's instruction set, and proves their execution with the same shard argument. Each proof it produces is again a shard proof, so recursion proofs can be verified recursively. The final wrap proof uses the same machine with a Poseidon2 hash over BN254, which the gnark circuit can check.
