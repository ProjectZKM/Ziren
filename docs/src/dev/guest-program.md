# Guest Program

In Ziren, the guest program is the code that is executed and proven by the zkVM.

Programs written in Rust, Go, C/C++ and other languages can be compiled into a MIPS32r2 little-endian ELF executable with the Ziren toolchain, as long as the result satisfies the zkVM's specification.

Ziren provides Rust runtime libraries for guest programs to handle input and output:
- `zkm_zkvm::io::read::<T>()` reads a value of type `T` from the input stream.
- `zkm_zkvm::io::commit::<T>(&value)` commits a value of type `T` to the public values.

`T` must implement `serde::Deserialize` (for `read`) or `serde::Serialize` (for `commit`). For raw bytes, the following functions bypass serialization and use fewer cycles:
- `zkm_zkvm::io::read_vec()` reads the next input as a `Vec<u8>`.
- `zkm_zkvm::io::commit_slice(&[u8])` commits raw bytes to the public values.

Ziren also provides a Go runtime library, `github.com/ProjectZKM/Ziren/crates/go-runtime/zkvm_runtime`, with:
- `zkvm_runtime.Read[T any]()` for reading structured data;
- `zkvm_runtime.Commit[T any](value)` for committing structured data;
- `zkvm_runtime.VerifyZKMProof(vkDigest, pvDigest)` for verifying another Ziren proof, as `verify_zkm_proof` does in Rust (see [Proof Aggregation](./proof-aggregation.md)): it accumulates the digest of the verified proofs, which `RuntimeExit` commits. A core proof of the guest does not check the inner proofs; request a compressed, Groth16 or PLONK proof;
- `zkvm_runtime.RuntimeExit(code)` for exiting the program.

## Committing before the halt

A program ends with the `HALT` or `exit_group` syscall. The circuit accepts that syscall only in a shard in which the program also commits

- each of the eight words of the public values digest with `COMMIT` (`$v0 = 0x10`, `$a0` the index, `$a1` the word), and
- each of the eight words of the deferred proofs digest with `COMMIT_DEFERRED_PROOFS` (`$v0 = 0x1A`), all zero if the program verifies no proof.

These syscalls are all that ties the digests in the proof to the program. The Rust and Go libraries make them on every exit, `main` returning included, so a guest that uses either has nothing to do, except that the Go library commits the deferred proofs digest only since version 1.2.6: rebuild a Go guest that was built with an older one. A guest with its own entry point or runtime, or with the syscalls written by hand, has to follow these rules:

1. Commit all sixteen words, also when a digest is zero, before every `HALT` and `exit_group`.
2. Commit word 0 of the public values digest first. In front of it the executor closes the shard if 4096 more instructions could reach a shard limit, so that the rest of the run stays in one shard. It does so at every `COMMIT` of word 0: the last one starts the sequence, and the other fifteen words have to follow it, also those that were committed before.
3. Halt within 4096 instructions of that commit. Compute the digests before it, and call no precompile in between.
4. Do not put that `COMMIT` in the delay slot of a branch or a jump.

A word may be committed more than once, always with the same value; word 0 of the public values digest only together with all the others, by rule 2. A program that breaks a rule still executes. If the shard that halts then lacks a word, always so for a word that is never committed and depending on where the shards are cut for rules 2 to 4, proving stops with an error that names the missing words and the rule.

## Guest Program Example

Below are guest programs written in Rust, Go and C/C++.

### Rust Example: [Fibonacci](https://github.com/ProjectZKM/Ziren/blob/main/examples/fibonacci/guest/src/main.rs)

```rust
//! A simple program that takes a number `n` as input, and writes the `n-1`th and `n`th fibonacci
//! number as an output.

// These two lines are necessary for the program to properly compile.
//
// Under the hood, we wrap your main function with some extra code so that it behaves properly
// inside the zkVM.
#![no_std]
#![no_main]
zkm_zkvm::entrypoint!(main);

pub fn main() {
    // Read an input to the program. Behind the scenes, this is a system call that reads from
    // the input stream the host provided.
    let n = zkm_zkvm::io::read::<u32>();

    // Commit n to the public values.
    zkm_zkvm::io::commit(&n);

    // Compute the n'th fibonacci number, using normal Rust code.
    let mut a = 0;
    let mut b = 1;
    for _ in 0..n {
        let mut c = a + b;
        c %= 7919; // Modulus to prevent overflow.
        a = b;
        b = c;
    }

    // Commit the outputs of the program.
    zkm_zkvm::io::commit(&a);
    zkm_zkvm::io::commit(&b);
}
```

### Go Example: [Simple-Go](https://github.com/ProjectZKM/Ziren/blob/main/examples/simple-go/guest/main.go)

```go
package main

import (
	"log"

	"github.com/ProjectZKM/Ziren/crates/go-runtime/zkvm_runtime"
)

func main() {
	a := zkvm_runtime.Read[uint32]()

	if a != 10 {
		log.Fatal("%x != 10", a)
	}

	zkvm_runtime.Commit[uint32](a)
}
```

A Go guest is compiled with the standard Go toolchain for `GOOS=linux GOARCH=mipsle GOMIPS=softfloat`, with the `ziren` build tag and the overlay that `zkm_build::generate_go_overlay_for` produces. The example's [`host/build.rs`](https://github.com/ProjectZKM/Ziren/blob/main/examples/simple-go/host/build.rs) shows the full command; the host then embeds the resulting binary with `include_bytes!`.

The overlay replaces the runtime's `sys_linux_mipsx.s`, so that `exit` commits the public values and the clock calls never reach the zkVM. It must name the runtime file of the Go installation that actually builds the guest: pass `generate_go_overlay_for` the guest's module directory and the same environment as the `go build` command, so a `toolchain` line in `go.mod` or a `GOTOOLCHAIN` value resolves to the same installation. That version of Go (1.25.4 for the examples) must be installed, with its `go` first on `PATH`. A toolchain that `go` downloads by itself lives in the module cache, where `go build` refuses an overlay, and the build stops with an error that says so. A guest built without the overlay still runs, but it halts without committing the public values digest, so no proof of it can be made (see [Committing before the halt](#committing-before-the-halt)).

Go 1.26 moved `futex` and `timer_settime` into Go wrappers. The bundled overlay
also maps two assembly files with complementary Go release constraints. The guest
compiler selects the legacy entry points before Go 1.26 or the split time32/time64
entry points from Go 1.26. Use the generated overlay, not just the common file.
A custom, self-contained single-file overlay still works; if supplying the split
files, provide both. This addresses cross-linking, not support for additional
Linux syscalls. The examples still select Go 1.25.4.

To check the unmodified Simple-Go guest with an installed Go toolchain, put its
`bin` directory first on `PATH` and run `cargo test -p zkm-build --lib cross_link_simple_go -- --ignored`
from the repository root. This test compiles and links but does not run the guest.

With the same toolchain, `cargo test --release -p zkm-prover --lib go_guest -- --ignored` runs
a Go guest that verifies proofs, compares the digest it commits with the Rust one, and proves it
with two inner proofs.

### C/C++ Example: [Fibonacci_C](https://github.com/ProjectZKM/Ziren/blob/main/examples/fibonacci_c_lib/guest/src/main.rs)

For other languages, compile the code to a static library and link it into a Rust guest through FFI. The example compiles [`add.cpp`](https://github.com/ProjectZKM/Ziren/blob/main/examples/fibonacci_c_lib/guest/src/c_lib/add.cpp) and [`modulus.c`](https://github.com/ProjectZKM/Ziren/blob/main/examples/fibonacci_c_lib/guest/src/c_lib/modulus.c) with the `cc` crate in the guest's `build.rs`:

```rust
fn main() {
    cc::Build::new().file("src/c_lib/add.cpp").compile("libadd.a");

    cc::Build::new().file("src/c_lib/modulus.c").compile("libmodulus.a");
}
```

The `cc` crate compiles for the guest target, so it needs a C compiler that emits MIPS32r2 objects; the host's default `cc` emits objects the guest linker rejects as incompatible. Without a MIPS cross compiler, clang works when it is given the guest target's ABI (soft float, no abicalls, static relocation):

```bash
FLAGS="--target=mipsel-unknown-none-elf -march=mips32r2 -msoft-float -mno-abicalls -fno-pic -ffreestanding"
export CC_mipsel_zkm_zkvm_elf=clang CXX_mipsel_zkm_zkvm_elf=clang++ AR_mipsel_zkm_zkvm_elf=llvm-ar
export CFLAGS_mipsel_zkm_zkvm_elf="$FLAGS" CXXFLAGS_mipsel_zkm_zkvm_elf="$FLAGS -fno-exceptions -fno-rtti"
```

The same settings build the `bitcoin` example, whose `secp256k1-sys` dependency compiles C.

`add.cpp`:

```C
extern "C" {
    unsigned int add(unsigned int a, unsigned int b) {
        return a + b;
    }
}
```

The Rust guest declares and calls the C functions:

```rust
#![no_std]
#![no_main]
zkm_zkvm::entrypoint!(main);

// Use the add and modulus functions from the static libraries.
extern "C" {
    fn add(a: u32, b: u32) -> u32;
    fn modulus(a: u32, b: u32) -> u32;
}

pub fn main() {
    let n = zkm_zkvm::io::read::<u32>();

    zkm_zkvm::io::commit(&n);

    let mut a = 0;
    let mut b = 1;
    unsafe {
        for _ in 0..n {
            let mut c = add(a, b);
            c = modulus(c, 7919);
            a = b;
            b = c;
        }
    }

    zkm_zkvm::io::commit(&a);
    zkm_zkvm::io::commit(&b);
}
```

## Compiling Guest Program

The guest program has to be compiled to an ELF file that the zkVM executes. The Ziren toolchain must be installed (see [Installation](../introduction/installation.md)).

To build the guest automatically when compiling or running the host crate, add a `build.rs` file to your `host/` directory (next to the host crate's `Cargo.toml`) that uses the `zkm-build` crate:

```shell
.
├── guest
└── host
    ├── build.rs # Add this file
    ├── Cargo.toml
    └── src
```

`build.rs`:
```rust
fn main() {
    zkm_build::build_program("../guest");
}
```

The host then embeds the compiled ELF with `zkm_sdk::include_elf!("<guest package name>")`.

The Ziren crates are not published on crates.io; depend on them from the Ziren repository. In `host/Cargo.toml`:

```toml
[dependencies]
zkm-sdk = { git = "https://github.com/ProjectZKM/Ziren" }

[build-dependencies]
zkm-build = { git = "https://github.com/ProjectZKM/Ziren" }
```

and in `guest/Cargo.toml`:

```toml
[dependencies]
zkm-zkvm = { git = "https://github.com/ProjectZKM/Ziren" }
```

Pin a tag or a revision (`tag = "..."` or `rev = "..."`) so that the guest ELF, and therefore the program's verifying key, does not change when the repository moves.

### Advanced Build Options

The build can be configured by passing a `BuildArgs` struct to `build_program_with_args()`. `BuildArgs` selects features, extra `rustc` flags, packages, binaries, the output ELF name and directory, and static C/C++ libraries to link.

For example, the following `build.rs` builds every guest program in a `guests` workspace with the default arguments:

```rust
use std::{
    io::{Error, Result},
    path::PathBuf,
};

use zkm_build::build_program_with_args;

fn main() -> Result<()> {
    let workspace_path =
        [env!("CARGO_MANIFEST_DIR"), "guests"].iter().collect::<PathBuf>().canonicalize()?;

    build_program_with_args(
        workspace_path.to_str().ok_or_else(|| {
            Error::other(format!("expected {workspace_path:?} to be valid UTF-8"))
        })?,
        Default::default(),
    );

    Ok(())
}
```
