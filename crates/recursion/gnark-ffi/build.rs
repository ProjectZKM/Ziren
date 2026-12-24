#![allow(unused)]

use cfg_if::cfg_if;
use std::{env, path::PathBuf, process::Command};

#[allow(deprecated)]
use bindgen::CargoCallbacks;

/// Build the go library, generate Rust bindings for the exposed functions, and link the library.
///
/// The bindings cover what the generated header declares itself, not the C library headers it
/// includes. Those come from the host; the newlib headers of the Ziren toolchain are searched
/// last, for hosts where clang finds no `stdlib.h`.
fn main() {
    cfg_if! {
        if #[cfg(feature = "native")] {
            println!("cargo:rerun-if-changed=go");
            let out_dir = env::var("OUT_DIR")
                .expect("OUT_DIR not set by cargo");
            let dest_path = PathBuf::from(&out_dir);
            let lib_name = "zkmgnark";
            let dest = dest_path.join(format!("lib{lib_name}.a"));

            println!("Building Go library at {}", dest.display());

            let status = Command::new("go")
                .current_dir("go")
                .env("CGO_ENABLED", "1")
                .args([
                    "build",
                    "-tags=debug",
                    "-o",
                    dest.to_str().unwrap(),
                    "-buildmode=c-archive",
                    ".",
                ])
                .status()
                .expect("Failed to build Go library");
            if !status.success() {
                panic!("Go build failed");
            }

            let header_src = PathBuf::from("go/koalabear.h");
            let header_dest = dest_path.join("koalabear.h");
            std::fs::copy(header_src, header_dest).unwrap();

            let header_path = dest_path.join(format!("lib{lib_name}.h"));

            let sysroot = Command::new("rustc")
                .args(["--print", "sysroot"])
                .output()
                .expect("rustc not found");
            let sysroot = String::from_utf8(sysroot.stdout)
                .expect("rustc sysroot output not valid utf8");
            let include = format!("{}/lib/mips-zkm-elf/include", sysroot.trim());

            let bindings = bindgen::Builder::default()
                .header(
                    header_path
                        .to_str()
                        .expect("header path not valid utf8"),
                )
                .clang_arg("-idirafter")
                .clang_arg(include)
                .allowlist_file(".*zkmgnark\\.h")
                .allowlist_type("C_.*")
                .generate()
                .expect("Unable to generate bindings");

            bindings
                .write_to_file(dest_path.join("bindings.rs"))
                .expect("Couldn't write bindings!");

            println!("Go library built");

            println!("cargo:rustc-link-search=native={}", dest_path.display());
            println!("cargo:rustc-link-lib=static={lib_name}");

            if cfg!(target_os = "macos") {
                println!("cargo:rustc-link-lib=framework=CoreFoundation");
                println!("cargo:rustc-link-lib=framework=Security");
            }
        }
    }
}
