# Performance

Ziren 2.1 proves with at least 128 bits of soundness for every component of every proof stage (see [STARK Protocol](../design/stark.md)). It proved live Ethereum mainnet blocks with the Reth guest on 3 December 2026 in a mean of **5.38 s per block on four RTX 5090 GPUs** and **8.76 s on two**, and Geth blocks of 1.32 G cycles in 35.9 s on four. Its compressed proof is **270,477 bytes (264 KiB)** for every program. The workloads and measurement conditions are detailed below.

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

On 3 December 2026 the 128-bit configuration proved Ethereum mainnet blocks as they were produced, one block at a time, with a Reth guest built to call the 256-bit word syscalls. Every compressed proof was verified with its recursion keys checked against the allowlist, and no GPU memory allocation was retried. The table gives the first 100 proved blocks per GPU count, after three warm-up blocks; the two runs proved at the same time on one host, each on GPUs of its own, sharing the host's CPUs and memory.

| | 4 GPUs, 36 CPUs | 2 GPUs, 32 CPUs |
|---|---:|---:|
| Blocks | 26,546,229–26,546,328 | 26,546,214–26,546,315 |
| Mean guest cycles | 173 M | 173 M |
| Mean / median (s) | 5.38 / 5.31 | 8.76 / 8.71 |
| 90th / 99th percentile / slowest (s) | 6.60 / 8.63 / 9.32 | 11.26 / 16.08 / 17.97 |
| Proved within 12 s | 100 % | 91 % |

On two GPUs the time follows the block size: 6.57 s on average under 150 M cycles (38 blocks), 9.49 s from 150 M to 250 M (53), 13.22 s from 250 M to 400 M (8) and 17.97 s above 400 M (1); on four GPUs 4.32 s (39), 5.77 s (53) and 7.94 s (8) in the first three ranges.

#### Two execution clients

Ziren also proves blocks with the block keeper of Geth, written in Go, next to Reth, written in Rust. The Geth guest is built from the client's current upstream source, with the field and curve arithmetic of the BN254 and secp256k1 precompiles, the EVM's `MULMOD` and the modular exponentiation precompile running on the 256-bit word syscalls. The table gives 18 consecutive mainnet blocks on eight, four and two GPUs, each the mean of two trials, proved one block at a time; every block passes the guest's own state check and every proof verifies. The first block of each pass also carries the server's warm-up.

| Block | Guest cycles | 8 GPUs (s) | 4 GPUs (s) | 2 GPUs (s) |
|---|---:|---:|---:|---:|
| 26,568,561 | 0.79 G | 29.3 | 30.7 | 32.8 |
| 26,568,562 | 2.24 G | 18.6 | 30.4 | 58.1 |
| 26,568,563 | 1.84 G | 14.9 | 24.3 | 47.5 |
| 26,568,564 | 1.14 G | 9.8 | 15.3 | 28.7 |
| 26,568,565 | 1.36 G | 13.1 | 19.6 | 36.1 |
| 26,568,566 | 0.20 G | 3.8 | 4.4 | 7.5 |
| 26,568,567 | 2.11 G | 16.3 | 27.2 | 52.0 |
| 26,568,568 | 1.11 G | 9.5 | 15.0 | 28.1 |
| 26,568,569 | 1.41 G | 11.9 | 19.2 | 35.8 |
| 26,568,570 | 1.12 G | 9.8 | 15.3 | 29.1 |
| 26,568,571 | 1.10 G | 9.4 | 15.0 | 28.8 |
| 26,568,572 | 1.08 G | 9.1 | 14.7 | 27.4 |
| 26,568,573 | 0.77 G | 6.7 | 10.8 | 20.3 |
| 26,568,574 | 2.23 G | 16.6 | 28.4 | 54.8 |
| 26,568,575 | 2.04 G | 15.8 | 27.0 | 51.7 |
| 26,568,576 | 1.23 G | 9.9 | 16.6 | 31.1 |
| 26,568,577 | 1.59 G | 11.7 | 20.2 | 38.3 |
| 26,568,578 | 1.16 G | 9.5 | 15.5 | 29.9 |
| 18 blocks | 24.55 G | 225.5 | 349.3 | 638.0 |

On four GPUs that is a mean of 19.4 s per block at 70.3 M cycles per second; on two GPUs 35.4 s at 38.5 M. Eight GPUs take 12.5 s per block on average at 108.9 M cycles per second and prove 61 % of the blocks within 12 s; every block above 1.8 G cycles takes 14.9 to 18.6 s, so the Geth guest is not yet proved in real time. Against the earlier build of the same guest, which left more of this arithmetic in software, the 18 blocks take 24.55 G cycles instead of 48.38 G, and proving takes 0.57 of the time on four GPUs and 0.55 on two.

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
