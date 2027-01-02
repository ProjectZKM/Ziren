# MIPS VM
Ziren is a verifiable computation infrastructure based on MIPS32, designed to generate zero-knowledge proofs for programs written in Rust (and Go). Ziren adopts the MIPS32r2 instruction set. The MIPS VM, one of the core components of Ziren, is the execution framework for MIPS32r2 instructions. Below we briefly introduce the advantages of MIPS32r2 over RV32IM and the execution flow of the MIPS VM.


## Advantages of MIPS32r2 over RV32IM

**1. MIPS32r2 is more consistent and offers more complex opcodes**
  - The J/JAL instructions support jump ranges of up to 256MiB, offering greater flexibility for large-scale data processing and complex control flow scenarios.
  - MIPS32r2 has rich set of bit manipulation instructions and additional conditional move instructions (such as MOVZ and MOVN) that ensure precise data handling.
  - MIPS32r2 has integer multiply-add/sub instructions, which can improve arithmetic computation efficiency.
  - MIPS32r2 has SEH and SEB sign extension instructions, which make it very convenient to perform sign extension operations on char and short type data.
   
**2. MIPS32r2 has a long-established ecosystem**
  - MIPS32r2 is a fixed, complete specification that has been in wide use for more than 20 years, so there are no optional extensions whose combinations the zkVM must track.
  - MIPS is used by Optimism's fault-proof VM (Cannon).

**3. The branch-delay slot is part of the proved semantics**
  - A MIPS32 branch or jump takes effect after the instruction in its delay slot. Ziren carries the machine state as the pair `(pc, next_pc)`, so a transfer sets the second component and the delay-slot instruction still executes. The instruction set is proved as specified, delay slot included.
  - A `syscall` in a delay slot continues at the branch or jump target like any other instruction. A halting call is the exception: its proof requires the following instruction to be at `pc + 4`, so the executor refuses one in the delay slot of a taken branch or jump with `HaltInDelaySlot`.


## Execution Flow of MIPS VM

The execution flow of MIPS VM is as follows:
![Ziren MIPS VM execution flow](mips_vm_execution.png)
Before execution, the developer's Rust or Go program is compiled by the Ziren toolchain for the `mipsel-zkm-zkvm-elf` target into a MIPS32r2 ELF binary.

The MIPS VM executes the ELF as follows:
1. The ELF is loaded into a [Program](https://github.com/ProjectZKM/Ziren/tree/main/crates/core/executor/src/program.rs): all data is loaded into the memory image, and all code is decoded into the [Instruction](https://github.com/ProjectZKM/Ziren/tree/main/crates/core/executor/src/instruction.rs) list. The program image is fixed by the verifying key.
2. The executor runs the instructions from the ELF entry point until the program halts (the `HALT` syscall, or `exit_group` for Linux-ABI programs), updating the registers, `HI`/`LO` and memory at each step. It runs either as an interpreter or with a just-in-time compiler. The run is cut into shards: a shard closes when the committed trace area it would produce reaches a fixed limit, so the number of shards depends on the instruction mix, not only on the cycle count.
3. For each shard, the executor records the [events](https://github.com/ProjectZKM/Ziren/tree/main/crates/core/executor/src/events) the prover needs: executed instructions, memory accesses, syscalls and precompile calls. In a multi-GPU deployment the coordinator runs the program once and records only each shard's starting state and inputs, and each GPU worker re-executes its own shard.

After execution, the prover uses the execution record:
  - Each opcode family has its own chip, and every executed instruction becomes one row of its chip; there is no central CPU table. Memory accesses, byte lookups, syscalls and precompiles have their own chips.
  - The chips' traces are proved per shard, and the shard proofs are composed into one proof (see [Prover Architecture](../design/prover-architecture/prover-architecture.md)).

## Memory Layout for guest program
The memory layout for guest program is controlled by VM, runtime and toolchain.

### Address space
Every address a run may use is below `0x7f000000` (`MAX_MEMORY`, one less than the KoalaBear modulus), so no word address wraps around the field. From the top down:

| Range | Use | Who may access it |
| ----- | --- | ----------------- |
| `0x7f000000` and above | none | nothing: any access fails the run |
| `[0x7b000000, 0x7f000000)` | stack, growing down from `0x7f000000` | loads, stores, precompiles |
| `[0x7aff0000, 0x7b000000)` | stack guard | nothing: an access fails with `StackOverflow` |
| `[0x6b000000, 0x7aff0000)` | program I/O (the input region) | loads, stores, precompiles |
| `[_end, 0x6b000000)` | heap | loads, stores, precompiles |
| `[0x10000, _end)` | program image (`.text`, `.rodata`, `.bss`, ...) | loads, stores, precompiles |
| `[0x24, 0x10000)` | unused: the program image starts at `0x10000` | not precompiles |
| `[0x00, 0x24)` | the 36 registers | register operands only |

The registers share the memory argument with memory words, which is why precompiles may not point at them.

### Precompile pointers
Every pointer a precompile receives must satisfy, for the `n` bytes the call reads or writes there:

- the pointer is a multiple of 4;
- the pointer is at least `0x10000` (`PRECOMPILE_PTR_MIN`);
- `ptr + n` is at most `0x7f000000` (`PRECOMPILE_PTR_END`).

Two operands that a call accesses at the same clock must not overlap: the two inputs of `SHA_COMPRESS`, the input and the length word of `KECCAK_SPONGE`, and the two factors and the two results of `U256XU2048_MUL`. The executor refuses such a call with `OverlappingOperands`. An input may overlap the output, which is written one clock later.

The executor refuses any other pointer with `InvalidMemoryAccess` before it touches memory, and the precompile's chip proves the same bounds, so no proof exists for such a call. A pointer into the stack guard also fails the run, as for loads and stores. `POSEIDON2_PERMUTE` also requires each of its 16 input words to be below the KoalaBear modulus; the executor refuses another with `ElementNotCanonical`. In the same way `*_FP_ADD`, `*_FP_SUB` and `*_FP_MUL` require both operands to be below the modulus of the field, and `*_FP2_SUB` all four components. A guest that passed a larger value has to reduce it first: most of these calls had no proof before, but an `*_FP2_SUB` whose second operand was only slightly above the modulus had one and is now refused too. A modular multiplication (`UINT256_MUL`, `*_FP2_MUL`, `ED_ADD` and the Weierstrass doublings) requires the quotient of each product by the modulus to fit in as many bytes as an operand, which holds whenever one factor is below the modulus; the executor refuses another call with `ModularQuotientTooLarge`. The coordinate to decompress must be below the modulus and, as an encoding, that of a point, and a Weierstrass addition takes two points with different x-coordinates. The spans `n`, per pointer:

| Precompile | Pointer | Bytes |
| ---------- | ------- | ----- |
| `SHA_EXTEND` | `w` | 256 |
| `SHA_COMPRESS` | `w`, `h` | 256, 32 |
| `KECCAK_SPONGE` | input, output | the whole input (a multiple of 144), 68 (16 output words, then the input length) |
| `POSEIDON2_PERMUTE` | state | 64 |
| Weierstrass and Edwards add, double | `p`, `q` | one point: 64, or 96 for BLS12-381 |
| Weierstrass decompress, `ED_DECOMPRESS` | slice | two coordinates: 64, or 96 for BLS12-381 |
| `*_FP_ADD`, `*_FP_SUB`, `*_FP_MUL` | `x`, `y` | one field element: 32, or 48 for BLS12-381 |
| `*_FP2_ADD`, `*_FP2_SUB`, `*_FP2_MUL` | `x`, `y` | two field elements: 64, or 96 for BLS12-381 |
| `UINT256_MUL` | `x`, `y` | 32, 64 (`y` then the modulus) |
| `U256XU2048_MUL` | `a`, `b`, `lo`, `hi` | 32, 256, 256, 32 |
| `U256_*` word operations | each operand | 32 |

Buffers from the guest's allocators, statics and stack variables all satisfy these bounds once they are 4-byte aligned.
### Rust guest program
Two kinds of allocators are provided to rust guest program
 - bump allocator: the heap grows up from `_end` and recycles freed small blocks. Program I/O is read into the input region below the stack, the only region where a proof allows a word to start at a nonzero value. The 64 KiB stack guard between the two may never be touched: a stack that grows past `0x7b000000` makes the run fail instead of overwriting the input region and the heap.

|   Section	  |    Start	 |     Size	        |   Access		| Controlled-by |	
| ----------- | ---------- | ---------------- | ----------- | ------------- |
| registers 	|    0x00	   | 36	              |     rw      |     VM        |
| Stack	      | 0x7f000000 |0x4000000 (grows down to 0x7b000000)|		  rw      |   runtime     |
| Stack guard | 0x7aff0000 | 0x10000          |     none    |     VM        |
| Code			  |            |                  |             |               |
|   .text	    |            |.text size        |     ro      |   toolchain   |
|   .rodata	  |            |.rodata size      |     ro      |   toolchain   |
|   .eh_frame	|            |.eh_frame size    |     ro      |   toolchain   |
|   .bss	    |            |.bss size         |     rw      |   toolchain   |
| Program I/O | 0x6b000000 | 0xfff0000	      |     rw      |    runtime    |
| Heap        |	_end       | 0x6b000000 - _end | rw         |    runtime    | 

 - embedded allocator: the same layout, with a [TLS heap](https://github.com/rust-embedded/embedded-alloc) for heap management.

|   Section	  |    Start	 |     Size	        |   Access		| Controlled-by |	
| ----------- | ---------- | ---------------- | ----------- | ------------- |
| registers 	|    0x00	   | 36	              |     rw      |     VM        |
| Stack	      | 0x7f000000 |0x4000000 (grows down to 0x7b000000)|		  rw      |   runtime     |
| Stack guard | 0x7aff0000 | 0x10000          |     none    |     VM        |
| Code			  |            |                  |             |               |
|   .text	    |            |.text size        |     ro      |   toolchain   |
|   .rodata	  |            |.rodata size      |     ro      |   toolchain   |
|   .eh_frame	|            |.eh_frame size    |     ro      |   toolchain   |
|   .bss	    |            |.bss size         |     rw      |   toolchain   |
| Program I/O | 0x6b000000 | 0xfff0000	      |     rw      |    runtime    |
| Heap        |	_end       | 0x6b000000 - _end | rw         |    runtime    | 

### Go guest program
Go guest program is similar to embedded-mode rust guest program, except that the initial args is set by VM at the top of the stack. The memory layout is as follows:

|   Section	  |    Start	 |     Size	        |   Access		| Controlled-by |	
| ----------- | ---------- | ---------------- | ----------- | ------------- |
| registers 	|    0x00	   | 36	              |     rw      |     VM        |
| Stack	      | 0x7f000000 |0x4000000 (grows down to 0x7b000000)|		  rw      |   runtime     |
| Stack guard | 0x7aff0000 | 0x10000          |     none    |     VM        |
|   Initial args | 0x7effc000 |   0x4000      |     ro      |     VM        |
| Code			  |            |                  |             |               |
|   .text	    |            |.text size        |     ro      |   toolchain   |
|   .rodata	  |            |.rodata size      |     ro      |   toolchain   |
|   .eh_frame	|            |.eh_frame size    |     ro      |   toolchain   |
|   .bss	    |            |.bss size         |     rw      |   toolchain   |
| Program I/O | 0x6b000000 | 0xfff0000	      |     rw      |    runtime    |
| Heap (mmap) | 0x20000000 | 0x4b000000 (up to 0x6b000000) | rw  |    VM         |
| brk         | _end       | at most 0x40000000, below 0x6b000000 | rw |   VM        |
