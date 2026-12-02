# Performance

Ziren 2.1 proves with at least 128 bits of soundness for every component of every proof stage (see [STARK Protocol](../design/stark.md)). It proved live Ethereum mainnet blocks with the Reth guest on 1 December 2026 in a mean of **5.61 s per block on four RTX 5090 GPUs** and **10.17 s on two**. Its compressed proof measures **270,477 bytes (264 KiB)**. The workloads and measurement conditions are detailed below.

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

On 1 December 2026 the 128-bit configuration proved Ethereum mainnet blocks as they were produced, one block at a time, with a Reth guest built to call the 256-bit word syscalls. Every compressed proof was verified with its recursion keys checked against the key map. The table gives the first 100 proved blocks per GPU count, after three warm-up blocks; the two runs cover different blocks.

| | 4 GPUs, 36 CPUs | 2 GPUs, 32 CPUs |
|---|---:|---:|
| Blocks | 26,531,751–26,531,850 | 26,532,174–26,532,278 |
| Mean guest cycles | 196 M | 226 M |
| Mean / median (s) | 5.61 / 5.47 | 10.17 / 10.11 |
| 90th / 99th percentile / slowest (s) | 7.57 / 8.65 / 10.37 | 15.01 / 16.72 / 21.27 |
| Proved within 12 s | 100 | 71 |

On two GPUs the time follows the block size: 5.87 s on average under 150 M cycles (22 blocks), 9.04 s from 150 M to 250 M (39), 13.41 s from 250 M to 400 M (36) and 17.57 s above 400 M (3).

A recursion proof takes about 160 ms for a shard leaf and 142 ms for a compose node on two GPUs.

#### Two execution clients

Ziren also proves blocks with the block keeper of Geth, written in Go, next to Reth, written in Rust. The Reth guest runs the EVM's 256-bit arithmetic through syscalls, so it closes its shards after fewer cycles than the Geth guest.

<!-- Table to be measured at 128 bits: 15 consecutive mainnet blocks, Reth and Geth, on two and four GPUs. Columns: client, summary (per-block range, total of 15), guest cycles, shards, proving time (s) and throughput (MHz) on 2 and 4 GPUs. -->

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

The compressed proof of a Fibonacci guest is 270,477 bytes (264 KiB); for a fixed root program and commitment shape it does not depend on the guest's execution length. The root proves under its own compress schedule: first rate \\( 2^{-5} \\), folds \\( [2, 4, 4, 4] \\) and Johnson-bound queries (45, 28, 20, then 16 final). At the first commits of this configuration, before its later changes, the compressed proofs of 35 Reth blocks were 284,396 bytes and verified natively in a median of 31 ms, both without the child-key allowlist checks. The query openings of the first WHIR oracle are a large part of the proof, since each query opens one row of every stripe. Groth16 and PLONK wrapping produce separate constant-size SNARKs for on-chain verification; the measurements above are for the native compressed proof.
