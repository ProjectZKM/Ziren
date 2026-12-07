# Performance

Ziren 2.1 proves with at least 128 bits of soundness for every component of every proof stage (see [STARK Protocol](../design/stark.md)). It proved live Ethereum mainnet blocks with the Reth guest in a mean of **5.38 s per block on four RTX 5090 GPUs** and **8.76 s on two**, and Geth blocks of 1.20 G cycles in 18.6 s on four. Its compressed proof is **270,477 bytes (264 KiB)** for every program. The workloads and measurement conditions are detailed below.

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

#### Mainnet blocks with the two guests

Ziren 2.1 proved Ethereum mainnet blocks as they were produced, one block at a time, with a Reth guest built to call the 256-bit word syscalls. Every compressed proof was verified with its recursion keys checked against the allowlist, and no GPU memory allocation was retried. The Reth columns of the table give the first 100 proved blocks per GPU count, after three warm-up blocks; the two runs proved at the same time on one host, each on GPUs of its own, sharing the host's CPUs and memory.

| | Reth, 2 GPUs | Reth, 4 GPUs | Geth, 2 GPUs | Geth, 4 GPUs | Geth, 8 GPUs |
|---|---:|---:|---:|---:|---:|
| Blocks | 100 | 100 | 18 | 18 | 18 |
| Host CPUs | 32 | 36 | 18 | 36 | 72 |
| Mean guest cycles | 173 M | 173 M | 1.20 G | 1.20 G | 1.20 G |
| Mean (s) | 8.76 | 5.38 | 32.8 | 18.6 | 11.7 |
| Median (s) | 8.71 | 5.31 | 31.5 | 17.1 | 10.3 |
| 90th / 99th percentile (s) | 11.26 / 16.08 | 6.60 / 8.63 | | | |
| Slowest (s) | 17.97 | 9.32 | 53.2 | 29.5 | 27.8 |
| Cycles per second | 19.7 M | 32.2 M | 36.6 M | 64.6 M | 103.0 M |
| Proved within 12 s | 91 % | 100 % | 5.6 % | 11.1 % | 66.7 % |

The Reth columns are live blocks 26,546,214–26,546,315 (two GPUs) and 26,546,229–26,546,328 (four); the Geth columns are blocks 26,568,561–26,568,578, described under [Two execution clients](#two-execution-clients).

On two GPUs the time follows the block size: 6.57 s on average under 150 M cycles (38 blocks), 9.49 s from 150 M to 250 M (53), 13.22 s from 250 M to 400 M (8) and 17.97 s above 400 M (1); on four GPUs 4.32 s (39), 5.77 s (53) and 7.94 s (8) in the first three ranges.

#### Two execution clients

Ziren also proves blocks with the block keeper of Geth, written in Go, next to Reth, written in Rust. The Geth guest is built from [ProjectZKM's fork](https://github.com/ProjectZKM/go-ethereum) of the client's current source, with the field and curve arithmetic of the BN254 and secp256k1 precompiles, the EVM's `MULMOD` and the modular exponentiation precompile running on the 256-bit word syscalls, and a keeper that decodes the witness in place and each trie node in one pass, and recovers transaction senders with the curve syscalls. The keeper example builds the upstream client unless `GETH_DIR` points at a checkout of the fork. The summary is in the table above; the table below lists the 18 consecutive mainnet blocks on eight, four and two GPUs, each the mean of two trials, proved one block at a time; every block passes the guest's own state check and every proof verifies. The first block of each pass also carries the server's warm-up.

| Block | Guest cycles | 8 GPUs (s) | 4 GPUs (s) | 2 GPUs (s) |
|---|---:|---:|---:|---:|
| 26,568,561 | 0.70 G | 27.8 | 29.5 | 34.9 |
| 26,568,562 | 1.97 G | 16.2 | 27.6 | 53.2 |
| 26,568,563 | 1.63 G | 14.5 | 24.1 | 43.9 |
| 26,568,564 | 1.00 G | 9.5 | 15.3 | 26.2 |
| 26,568,565 | 1.15 G | 11.6 | 17.8 | 32.8 |
| 26,568,566 | 0.16 G | 3.9 | 4.7 | 7.2 |
| 26,568,567 | 1.86 G | 14.6 | 25.7 | 46.9 |
| 26,568,568 | 0.96 G | 9.2 | 14.3 | 26.0 |
| 26,568,569 | 1.25 G | 10.8 | 18.9 | 33.1 |
| 26,568,570 | 0.95 G | 8.8 | 14.9 | 26.9 |
| 26,568,571 | 0.96 G | 8.8 | 14.4 | 26.2 |
| 26,568,572 | 0.96 G | 8.5 | 14.2 | 25.4 |
| 26,568,573 | 0.70 G | 6.6 | 10.7 | 18.8 |
| 26,568,574 | 1.99 G | 16.0 | 27.2 | 49.7 |
| 26,568,575 | 1.81 G | 13.9 | 24.8 | 46.2 |
| 26,568,576 | 1.11 G | 9.8 | 16.4 | 30.1 |
| 26,568,577 | 1.45 G | 11.1 | 19.8 | 36.2 |
| 26,568,578 | 1.04 G | 8.8 | 14.9 | 27.2 |
| 18 blocks | 21.65 G | 210.2 | 335.0 | 591.1 |

On four GPUs that is a mean of 18.6 s per block at 64.6 M cycles per second; on two GPUs 32.8 s at 36.6 M. Eight GPUs take 11.7 s per block on average at 103.0 M cycles per second and prove 67 % of the blocks within 12 s; every block above 1.6 G cycles takes 13.9 to 16.2 s, so the Geth guest is not yet proved in real time. Against the earlier build of the same guest, which left this arithmetic in software and decoded with the client's own routines, the 18 blocks take 21.65 G cycles instead of 48.38 G, and proving takes 0.53 of the time on four GPUs and 0.49 on two; the syscalls account for the cut to 24.55 G and the keeper's decoding and sender recovery for the remaining 11.8 %.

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
