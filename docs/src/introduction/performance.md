# Performance

Ziren 2.1 proves with at least 128 bits of soundness for every component of every proof stage (see [STARK Protocol](../design/stark.md)). It proved live Ethereum mainnet blocks with the Reth guest on 3 December 2026 in a mean of **5.35 s per block on four RTX 5090 GPUs** and **8.76 s on two**, and Geth blocks of 1.32 G cycles in 35.9 s on four. Its compressed proof is **270,477 bytes (264 KiB)** for every program. The workloads and measurement conditions are detailed below.

## Metrics

Three quantities describe a zkVM's performance:

- **Instruction efficiency**: the committed trace area (cells) and bus interactions one executed instruction costs. It is a property of the arithmetization, independent of the hardware.
- **Proving throughput**: guest cycles divided by proving time on named hardware, reported in MHz (10⁶ guest instructions/s). The GPU benchmarks below measure from the prove request at the prover to the compressed proof, excluding client execution and verification. One cycle is one executed MIPS instruction; a precompile call counts as one cycle but contributes many rows to its chip.
- **Proof size**: the bytes of the compressed proof a verifier reads.

Proving cost follows from throughput and the price of the hardware: the cost of a proof is its proving time multiplied by the cost per second of the machine. [ethproofs.org](https://ethproofs.org/) reports proving time, proof size and cost per Mgas for Ethereum mainnet blocks proved by each zkVM.

To reproduce measurements on your own hardware, use the [zkvm-benchmarks](https://github.com/ProjectZKM/zkvm-benchmarks) suite.

## Measurements

The throughput workload is Ethereum mainnet blocks executed by MIPS32 builds of two execution clients, Reth (Rust) and the block keeper of Geth (Go). The hardware is NVIDIA RTX 5090 GPUs (32 GB) in a host with an AMD EPYC 9355 processor, 124 vCPUs and 925 GiB of memory. Every timing below is of the current configuration: challenges in the degree-5 extension of KoalaBear, every WHIR schedule solved for at least 128 bits per component, and cross-shard lookups under the global challenge.

### Instruction efficiency

Committed cells and bus interactions for one row of the most frequent chips. The frame (fetch, operand reads, register write and the `(pc, next_pc)` pair) is shared by every instruction chip. The frame column here counts `pc` and `next_pc`, which the chip pages count among the chip's own columns:

| Chip | cells: frame | cells: own | cells: row | interactions: row |
|------|-------------:|-----------:|-----------:|------------------:|
| `AddSubImm` | 26 | 4 | 30 | 13 |
| `AddSub` | 28 | 4 | 32 | 16 |
| `Bitwise` | 28 | 5 | 33 | 20 |
| `Lt` | 28 | 18 | 46 | 19 |
| `ShiftLeftImm` | 23 | 19 | 42 | 17 |
| `ShiftRight` | 28 | 57 | 85 | 41 |
| `Branch` | 26 | 23 | 49 | ≤ 18 |
| `LoadWord` | 26 | 19 | 45 | 20 |
| `StoreWord` | 26 | 19 | 45 | 20 |
| `LoadNarrow` | 26 | 30 | 56 | 21 |
| `Mul` | 28 | 42 | 70 | 38 |
| `DivRem` | 28 | 131 | 159 | 60 |

Against the chips of version 2.0, every register access has one column and one lookup fewer, the shard column is no longer range-checked, a branch has fewer lookups of its own, and the frame no longer holds the opcode, which the program fetch takes from the chip's selectors: a register row with three accesses is four cells and four interactions lighter, and a branch row at most seven interactions lighter. The row widths are those of `crates/core/executor/src/artifacts/mips_costs.json`, which a test checks against the chips.

Over a whole block the cost per instruction is higher, mainly because of the per-shard memory-argument rows. Block 25,955,640 (495.6 million cycles), measured on the chips of version 2.0, commits 29.2 G cells and 12.8 G (row, interaction) pairs: 58.9 cells and 25.8 pairs per executed instruction. The cross-shard digest chip of that version holds 15% of the area (8.8 cells per instruction), because every word a shard touches costs two of its rows; the global challenge has since removed it. Memory instructions, which carry 25 to 26 interactions per row, account for 47% of all pairs. The figure depends on the workload: a block that uses more precompiles has more cells per cycle.

### Proving throughput

#### Live blocks on two and four GPUs

On 3 December 2026 the 128-bit configuration proved Ethereum mainnet blocks as they were produced, one block at a time, with a Reth guest built to call the 256-bit word syscalls. Every compressed proof was verified with its recursion keys checked against the allowlist, and no GPU memory allocation was retried. After three warm-up blocks, the table gives the 1,574 blocks the four-GPU run proved over five hours and the first 100 the two-GPU run proved earlier that day, while another prover used other GPUs of the same host. Blocks the source skipped are not counted.

| | 4 GPUs, 36 CPUs | 2 GPUs, 32 CPUs |
|---|---:|---:|
| Blocks | 26,546,536–26,548,109 | 26,546,214–26,546,315 |
| Mean guest cycles | 195 M | 173 M |
| Mean / median (s) | 5.35 / 5.16 | 8.76 / 8.71 |
| 90th / 99th percentile / slowest (s) | 7.44 / 9.21 / 11.55 | 11.26 / 16.08 / 17.97 |
| Proved within 12 s | 1,574 | 91 |

The time follows the block size: on four GPUs 3.87 s on average under 150 M cycles (487 blocks), 5.34 s from 150 M to 250 M (750), 7.29 s from 250 M to 400 M (291) and 8.99 s above 400 M (46); on two GPUs 6.57 s (38), 9.49 s (53), 13.22 s (8) and 17.97 s (1).

#### Two execution clients

Ziren also proves blocks with the block keeper of Geth, written in Go, next to Reth, written in Rust. The Geth guest is built from the client's current upstream source, with the field and curve arithmetic of the BN254 and secp256k1 precompiles, the EVM's `MULMOD` and the modular exponentiation precompile running on the 256-bit word syscalls. The table gives 12 consecutive mainnet blocks, each the mean of two passes, proved one block at a time (26,541,025 fails its own state check, and 26,541,031 and 26,541,032 are left out because one of their four-GPU runs failed or followed a server restart).

| Block | Guest cycles | 4 GPUs (s) | 2 GPUs (s) |
|---|---:|---:|---:|
| 26,541,023 | 1.25 G | 72.2 | 83.2 |
| 26,541,024 | 1.55 G | 37.2 | 53.4 |
| 26,541,026 | 1.20 G | 30.5 | 41.0 |
| 26,541,027 | 1.96 G | 44.2 | 63.5 |
| 26,541,028 | 1.87 G | 39.9 | 63.5 |
| 26,541,029 | 1.31 G | 30.5 | 45.1 |
| 26,541,030 | 1.30 G | 33.2 | 46.6 |
| 26,541,033 | 0.37 G | 16.5 | 17.4 |
| 26,541,034 | 1.70 G | 39.4 | 56.9 |
| 26,541,035 | 0.96 G | 26.9 | 36.2 |
| 26,541,036 | 0.92 G | 25.3 | 34.5 |
| 26,541,037 | 1.50 G | 35.3 | 51.1 |
| 12 blocks | 15.87 G | 431.1 | 592.4 |

On four GPUs that is a mean of 35.9 s per block at 36.8 M cycles per second; on two GPUs 49.4 s at 26.8 M. Against the earlier build of the same guest, which left more of this arithmetic in software, the 14 blocks take 17.95 G cycles instead of 48.67 G, and proving takes 0.52 of the time on four GPUs and 0.45 on two.

### Execution

On one core of an AMD EPYC 9355:

| Executor | Rate |
|----------|-----:|
| JIT compiler, once compiled (496 M-cycle block) | 198 MHz |
| JIT compiler, including its compilation pass | 166 MHz |
| Interpreter, without the event record | 40.6 MHz |
| Interpreter, with the event record | 14.6 MHz |

With one GPU, execution does not limit proving. With several GPUs fed by one host, each GPU worker re-executes the shard it proves.

### Proof size

The compressed proof is 270,477 bytes (264 KiB) for every guest program and execution length: the root that produces it has the same shape for every proof tree. The root proves under its own compress schedule: first rate \\( 2^{-5} \\), folds \\( [2, 4, 4, 4] \\) and Johnson-bound queries (45, 28, 20, then 16 final). The query openings of the first WHIR oracle are a large part of the proof, since each query opens one row of every stripe. Groth16 and PLONK wrapping produce separate constant-size SNARKs for on-chain verification; the measurements above are for the native compressed proof.
