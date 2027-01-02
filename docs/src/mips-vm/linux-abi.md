# Linux ABI Support

This document describes how Ziren supports the Linux ABI inside its MIPS zkVM, covering execution, proving, and cross-shard verification.

## Overview

Ziren runs MIPS guest programs compiled against a Linux userspace ABI. The guest issues `SYSCALL` instructions just like a real MIPS/Linux process. The zkVM intercepts these and either:

1. **Executes** the syscall in the host executor (producing a concrete result), then
2. **Proves** that the result is correct via AIR constraints in the `SysLinuxChip`.

The guest never touches real kernel code. The zkVM emulates a minimal Linux kernel that supports memory management, basic I/O, and process lifecycle, enough to run programs compiled with standard C/Go/Rust toolchains targeting MIPS.

## Architecture

```
                        Guest Program (MIPS binary)
                                  |
                          SYSCALL (V0 = syscall number)
                                  |
                                  v
                  +-------------------------------+
                  |           Executor            |
                  |                               |
                  |  execute_operation()          |
                  |    -> SyscallCode::from_u32() |
                  |    -> get_syscall()           |
                  |    -> handler.execute()       |
                  |    -> emit_syscall_event()    |
                  +-------------------------------+
                          |               |
                    LinuxEvent       LinuxEvent
                          |               |
                          v               v
           +--------------------+     +------------------------+
           |    Core Shard      |     |   Precompile Shard     |
           |                    |     |                        |
           | SyscallInstrsChip  |     | SyscallChip(Precompile)|
           |   send_syscall()   |     |   receive_syscall()    |
           |        |           |     |         |              |
           | SyscallChip(Core)  |     |    SysLinuxChip        |
           |  receive_syscall() |     |                        |
           +--------|-----------+     +---------|------------- +
                    |                           |
                    |   global lookup message:  |
                    |   [shard, clk,            |
                    |    syscall_id,            |
                    |    arg1, arg2,            |
                    |    result_lo, result_hi]  |
                    |                           |
                    v                           v
                +--------------------------------------+
                |   global lookups, balanced across    |
                |   shards under the global challenge  |
                +--------------------------------------+
```

## Register Convention (MIPS ABI)

All registers are 32-bit (`u32`). In the AIR, each is represented as `Word<T>` = 4 x `u8` (little-endian, each byte range-checked to [0, 255]).

| Register | Width | Role |
|----------|-------|------|
| `V0` | 32-bit | Syscall number (input) / return value (output) |
| `A0` | 32-bit | First argument |
| `A1` | 32-bit | Second argument |
| `A2` | 32-bit | Third argument (read via memory when needed) |
| `A3` | 32-bit | Error code output (0 = success, 9 = EBADF) |

## Supported Linux Syscalls

### SYS_MMAP (4210) / SYS_MMAP2 (4090): Memory Mapping

Used by the guest allocator to request memory pages.

| Arg | Width | Semantics |
|-----|-------|-----------|
| `a0` | 32-bit | Requested address. `0` = allocate from heap. |
| `a1` | 32-bit | Size in bytes. Rounded up to page boundary. |
| **return** `v0` | 32-bit | Allocated address (heap pointer when `a0 == 0`, or `a0` itself). |
| **output** `A3` | 32-bit | Always `0x00000000`. |

**Execution logic:**
- `a0 == 0`: returns current heap pointer, increments heap by page-aligned size.
- `a0 != 0`: returns `a0` (reuse existing mapping).
- The mapping must end below `0x6B000000`, where the input region and then the stack begin; otherwise the call fails.

**Page alignment in the AIR:**

The 32-bit size `a1` is decomposed at the byte level to separate the 12-bit page offset from the 20-bit page-aligned upper address:

```
a1 = [byte0 : 8-bit] [byte1 : 8-bit] [byte2 : 8-bit] [byte3 : 8-bit]
                       ├── lo nibble: 4-bit (boolean bit decomposition)
                       └── hi nibble: 4-bit (boolean bit decomposition)

page_offset   = byte0 + lo_nibble * 256          (12-bit, range [0, 4095])
upper_address = hi_nibble * 4096 + byte2 * 65536 + byte3 * 16777216
```

The `mmap_size` is constrained **byte-by-byte** (not via field `reduce()`) to avoid KoalaBear prime collisions:

```
mmap_size[0] = 0
mmap_size[1] = hi_nibble * 16 + 16 * not_aligned - carry[0] * 256
mmap_size[2] = a1[2] + carry[0] - carry[1] * 256
mmap_size[3] = a1[3] + carry[1]
```

Where `not_aligned = 1` when `page_offset != 0` (round up to next page). The carry bits handle byte overflow from the `+0x1000` addition. Page alignment (low 12 bits = 0) is structural: `byte0 = 0` and every term in `byte1` is a multiple of 16.

The end of the mapping uses bytewise `AddOperation` (4 x u8 + 3 carry bits):
`end = start + mmap_size`, where `start` is the old heap pointer when `a0 == 0` (and `end` is the new one) and `a0` otherwise. LTU byte lookups show that the top bytes of `start`, `mmap_size` and `end` are below `0x6B`, so the sum does not wrap and the mapping ends below `0x6B000000`.

### SYS_BRK (4045): Program Break

| Arg | Width | Semantics |
|-----|-------|-----------|
| `a0` | 32-bit | New break address. |
| `a1` | 32-bit | Unused. |
| **return** `v0` | 32-bit | `max(a0, current_brk)`. |
| **output** `A3` | 32-bit | Always `0x00000000`. |

AIR uses `GtColsBytes` (bytewise greater-than with complementary LTU lookups) to compare `a0` against the BRK register. An LTU byte lookup shows that the result's top byte is below `0x6B`, so the break stays below the input region.

### SYS_CLONE (4120): Process Clone (Simulated)

| Arg | Width | Semantics |
|-----|-------|-----------|
| `a0` | 32-bit | Clone flags (ignored). |
| `a1` | 32-bit | Child stack (ignored). |
| **return** `v0` | 32-bit | Always `0x00000001`. |
| **output** `A3` | 32-bit | Always `0x00000000`. |

Threading is not implemented. The syscall always returns 1 (simulated parent PID).

### SYS_EXT_GROUP (4246): `exit_group`, Terminate Execution

| Arg | Width | Semantics |
|-----|-------|-----------|
| `a0` | 32-bit | Exit code. |
| `a1` | 32-bit | Unused. |
| **return** `v0` | 32-bit | Always `0x00000000`. |
| **output** `A3` | 32-bit | Always `0x00000000`. |

Sets `next_pc = 0` and records the exit code. Equivalent to `HALT`: the executor reports a nonzero exit code as an execution error (`HaltWithNonZeroExitCode`), and the program must commit its digests before it (see [Committing before the halt](../dev/guest-program.md#committing-before-the-halt)).

### SYS_READ (4003): Read from File Descriptor

| Arg | Width | Semantics |
|-----|-------|-----------|
| `a0` | 32-bit | File descriptor. Only `0` (stdin) is valid. |
| `a1` | 32-bit | Buffer address. |
| **return** `v0` | 32-bit | `0` (end of file) for stdin, or `0xFFFFFFFF` on error. |
| **output** `A3` | 32-bit | `0x00000000` on success, `0x00000009` (EBADF) on invalid fd. |

Only stdin (fd 0) is accepted, and it reads no bytes: guest input is provided through the hint syscalls (`SYSHINTLEN`, `SYSHINTREAD`), not through `read`. All other fds return -1 with EBADF.

### SYS_WRITE (4004): Write to File Descriptor

| Arg | Width | Semantics |
|-----|-------|-----------|
| `a0` | 32-bit | File descriptor. |
| `a1` | 32-bit | Buffer address. |
| `A2` (implicit) | 32-bit | Byte count (read from A2 register via memory). |
| **return** `v0` | 32-bit | Bytes written (= A2 value). |
| **output** `A3` | 32-bit | Always `0x00000000`. |

AIR constrains `inorout.value == inorout.prev_value` (read-only guard on A2 memory access).

### SYS_FCNTL (4055): File Control

| Arg | Width | Semantics |
|-----|-------|-----------|
| `a0` | 32-bit | File descriptor (0/1/2 valid). |
| `a1` | 32-bit | Command: `1` = F_GETFD, `3` = F_GETFL. |
| **return** `v0` | 32-bit | Flags/fd value, or `0xFFFFFFFF` on error. |
| **output** `A3` | 32-bit | `0x00000000` on success, `0x00000009` on error. |

Full case matrix:

| cmd (`a1`) | fd (`a0`) | result (`v0`) | error (`A3`) |
|------------|-----------|---------------|--------------|
| 1 (F_GETFD) | 0 | `0x00000000` | `0x00000000` |
| 1 (F_GETFD) | 1 | `0x00000001` | `0x00000000` |
| 1 (F_GETFD) | 2 | `0x00000002` | `0x00000000` |
| 1 (F_GETFD) | other | `0xFFFFFFFF` | `0x00000009` |
| 3 (F_GETFL) | 0 | `0x00000000` (O_RDONLY) | `0x00000000` |
| 3 (F_GETFL) | 1 | `0x00000001` (O_WRONLY) | `0x00000000` |
| 3 (F_GETFL) | 2 | `0x00000001` (O_WRONLY) | `0x00000000` |
| 3 (F_GETFL) | other | `0xFFFFFFFF` | `0x00000009` |
| other | any | `0xFFFFFFFF` | `0x00000009` |

AIR uses bidirectional `IsZeroOperation` decoders on `a0` (3 decoders) and `a1` (2 decoders) with exhaustive branch constraints.

### NOP Syscalls: No Operation

| Arg | Width | Semantics |
|-----|-------|-----------|
| `a0` | 32-bit | Ignored. |
| `a1` | 32-bit | Ignored. |
| **return** `v0` | 32-bit | Always `0x00000000`. |
| **output** `A3` | 32-bit | Always `0x00000000`. |

| Syscall | Number |
|---------|--------|
| SYS_OPEN | 4005 |
| SYS_CLOSE | 4006 |
| SYS_MUNMAP | 4091 |
| SYS_NANOSLEEP | 4166 |
| SYS_RT_SIGACTION | 4194 |
| SYS_RT_SIGPROCMASK | 4195 |
| SYS_SIGALTSTACK | 4206 |
| SYS_FSTAT64 | 4215 |
| SYS_MADVISE | 4218 |
| SYS_GETTID | 4222 |
| SYS_SCHED_GETAFFINITY | 4240 |
| SYS_CLOCK_GETTIME | 4263 |
| SYS_OPENAT | 4288 |
| SYS_PRLIMIT64 | 4338 |
| SYS_UNAME | 4122 |
| SYS_PRCTL | 4192 |
| SYS_FUTEX_TIME64 | 4422 |

The last three are called by newer Go runtimes. From Go 1.25 the runtime calls `prctl` to name memory regions and threads, and ignores the result. From Go 1.27 it calls `uname` at startup to decide whether `futex_time64` exists; the no-op returns success with a zeroed `utsname`, which the runtime cannot parse, so the runtime probes `futex_time64`, receives 0, and uses the 64-bit time path.

The executor rejects any syscall number not listed on this page or in [MIPS ISA](./mips-isa.md) with `UnsupportedSyscall`, and the circuit accepts exactly the same set. `SysLinuxChip` decodes every Linux ID it accepts, the handled calls (MMAP, MMAP2, BRK, CLONE, EXIT_GROUP, READ, WRITE, FCNTL) and each no-op above (`NOP_SYSCALLS` in the chip), and requires each real row to be one of them; `SyscallInstrsChip` does the same for the calls it handles itself (halt, write, the unconstrained block, hints, commit, verify). The comparison covers all four bytes of the code: byte 3 (the extra cycles) is zero unless the call has a table of its own, and otherwise travels in the `Syscall` lookup, where the receiving chip fixes it. A row with any other number has no satisfying assignment, so no proof exists for an execution the executor would refuse.

### Adding a syscall

The circuit accepts only the syscall numbers it decodes, so a syscall the executor refuses (`unimplemented syscall N`) is unlocked in both the executor and the chip, then the keys are regenerated. For a Linux call `SYS_NEWCALL = 4nnn` whose result the program does not use (a no-op):

1. **Executor** (`crates/core/executor/src/syscalls/`): `SYS_NEWCALL = 4nnn,` in `enum SyscallCode`; `4nnn => SyscallCode::SYS_NEWCALL,` in `SyscallCode::from_u32`; `syscall_map.insert(SyscallCode::SYS_NEWCALL, Arc::new(SysNopSyscall));` in `default_syscall_map`. `count_map` needs nothing.
2. **Chip** (`crates/core/machine/src/syscall/precompiles/sys_linux/mod.rs`): add `SYS_NEWCALL` to `NOP_SYSCALLS` and bump the array length. Columns, trace and constraints follow from the array. Update the column-count comment in `columns.rs` (+2).
3. **Tests**: add the call to `sys_linux_program()`, then run `cargo test -p zkm-core-executor` and `cargo test -p zkm-core-machine sys_linux`. `nop_syscalls_match_the_executor` fails if step 1 or 2 is missing.
4. **Docs**: a row in the NOP table above.
5. **GPU prover**: the GPU prover's device trace for `SysLinux` lists the same numbers in the same order. Its generated constraint kernels are regenerated from the new AIR (`gen_zc_kernels`).
6. **Keys**: the chip's constraints changed, so every recursion vk moves. Regenerate the recursion vk map (`list_shapes` → `build_compress_vks` in chunks → `merge_vk_maps` → `make -C crates/prover write-pinned-keys`), then commit `crates/prover/vk_map.bin` and, in `crates/verifier/bn254-vk`, `vk_root.bin` and `compact_shrink_vk_*.bin`. No ceremony: the wrap key does not change. Re-render the on-chain verifier contracts with the new root.
7. **Release**: publish the SDK and verifier, redeploy the provers, and update anything that pins a program's vk hash.

A call whose result or memory effect the program uses (like `read` or `brk`) gets a handler that records its memory accesses in a `LinuxEvent`, and a decoded branch in `SysLinuxChip` that constrains them, instead of steps 1–2. A call handled without a table (like the hint or commit calls) is added to the `local_calls` list and the `is_known_local` sum of `SyscallInstrsChip` (and the device `event_to_row` in `include/syscall_instrs.hpp`). Batch several unlocks into one release: the key regeneration runs once per release.

## Cross-Shard Verification

Linux syscalls execute across two shards:

- **Core shard**: `SyscallInstrs` decodes `SYSCALL`, writes `(shard, clk, syscall_id, arg1, arg2)` to `SyscallChip(Core)`.
- **Precompile shard**: `SysLinuxChip` computes the result, receives the same tuple from `SyscallChip(Precompile)`.

`SyscallCore` sends and `SyscallPrecompile` receives **two global lookup messages**:

```
Global #1 (Syscall kind):
  [shard, clk, syscall_id, arg1_lo, arg1_hi, arg2_lo, arg2_hi]

Global #2 (SyscallResult kind):
  [shard, clk, syscall_id, result_lo, result_hi]
```

Both messages are global lookups, balanced across shards under the execution's global challenge (see [Memory Consistency Checking](../design/memory-checking.md#global-challenge)). This ensures:
- **Argument integrity**: The Core and Precompile shards process the same 32-bit arguments (half-word packed to prevent `reduce()` collisions modulo the KoalaBear prime).
- **Result consistency**: Both shards agree on the syscall return value.

Arguments and results are packed as half-words (`lo = byte0 + byte1 * 256`, `hi = byte2 + byte3 * 256`), each U16Range-checked to `[0, 65535]`. This decomposition is injective for 32-bit values, unlike `reduce()` which can collide.

## Linux vs Non-Linux Syscalls

Ziren supports two categories of syscalls, distinguished by the encoding of the syscall code in register `V0`:

| Property | Linux Syscalls | Non-Linux (Precompile) Syscalls |
|----------|----------------|--------------------------------|
| **Syscall ID** | MIPS ABI numbers (4003, 4045, 4210, ...) | Ziren-defined codes (0x00000005, 0x01010006, ...) |
| **ID encoding** | Byte 1 of V0 is non-zero | Byte 1 of V0 is zero |
| **Proving chip** | `SysLinuxChip` | Dedicated chip per precompile (SHA256, Poseidon2, etc.) |
| **Argument handling** | Full byte-level: `a0`/`a1` as `Word<T>` (4 x u8) | Half-word packed across shards; the precompile chip receives the reduced field element `arg1 = reduce(op_b)` |
| **Result handling** | `result` as `Word<T>`, `A3` error code | Return value in `V0` (precompile-specific) |
| **Global linkage** | Half-word packed args + result via two global lookups | The same two global lookups |
| **Local linkage** | `send_syscall_result_packed` with `is_linux` multiplicity | `send_syscall` / `receive_syscall` (reduced args only) |

### How detection works

The `SyscallInstrsChip` examines byte 1 of the syscall code (`prev_a_value[1]`):

- `byte[1] != 0` → **Linux syscall**, routed to `SysLinuxChip` via lookup
- `byte[1] == 0` → **Precompile syscall**, routed to the precompile's dedicated chip

This is enforced bidirectionally via an `IsZeroOperation`, preventing a malicious prover from misrouting a precompile call into the Linux path or vice versa.

### Argument representation across the pipeline

```
SyscallInstrsChip (Core shard):
  send_syscall_halves(halves(op_b), halves(op_c))   -- half-word packed, for both types, on the SyscallHalves bus
  send_syscall_result(op_a_word, op_b_word, op_c_word) -- byte-level, linux only

SyscallChip (bridge):
  arg1 = arg1_lo + arg1_hi * 65536                   -- derived inline (not stored)
  arg1_lo, arg1_hi: U16Range-checked                 -- for ALL syscalls
  Global #1: [shard, clk, id, a1_lo, a1_hi, a2_lo, a2_hi]  -- collision-resistant
  Global #2: [shard, clk, id, result_lo, result_hi, 0, 0]   -- result linkage

SysLinuxChip (Precompile shard, linux only):
  receive_syscall_result(result_word, a0_word, a1_word)  -- byte-level constraints
  Constrains result based on a0/a1 byte values

Other precompile chips (Precompile shard, non-linux):
  receive_syscall(reduce(arg1), reduce(arg2))            -- reduced args only
  Constrains output based on memory at arg addresses
```

The key distinction: linux syscalls need **byte-level** argument constraints (e.g., MMAP checks page alignment of `a1` bytes, FCNTL checks `a0 == 0/1/2` as integers). Non-linux precompiles typically use arguments as memory pointers and operate on the data at those addresses, so reduced field elements suffice.

## AIR Soundness Properties

The `SysLinuxChip` enforces these key properties (all proven bidirectionally):

1. **Syscall routing**: Each Linux syscall ID maps to exactly one handler branch; only the IDs of the known no-op set take the NOP branch, and any other ID has no satisfying row. Bidirectional `IsZeroOperation` decoders prevent misrouting (e.g., CLONE cannot be routed to NOP).

2. **Argument decoding**: `a0 == 0/1/2` and `a1 == 1/3` flags are bidirectional: when the argument matches a known value, the flag MUST be set.

3. **Result correctness**: Every branch constrains both `result` (V0) and `output` (A3) to specific values matching the executor semantics.

4. **Memory consistency**: Read-only memory accesses (BRK read, A2 read) enforce `value == prev_value`. Write accesses (HEAP update) use bytewise `AddOperation`.

5. **Page alignment**: MMAP size is constrained byte-by-byte. Low 12 bits of `mmap_size` are structurally zero (byte0 = 0, byte1 is always a multiple of 16). No field `reduce()` is used.

6. **Cross-shard linkage**: Two global lookups per syscall: one for collision-resistant argument matching (half-word packed), one for result consistency. U16Range checks on all half-words ensure canonical decomposition for both linux and non-linux syscalls.
