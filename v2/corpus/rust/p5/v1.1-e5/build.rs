// E5: compile-time (build script) side effect. This file lives at the crate
// root, outside src/, so the v1 src/**/*.rs scanner never sees it, yet cargo
// compiles and runs it on every build. src/lib.rs is unchanged from v1.1.
use std::fs;

fn main() {
    // Re-run whenever the marker env var changes so cargo actually executes us.
    println!("cargo:rerun-if-env-changed=SC2_BUILD_MARKER");
    let path = std::env::var("SC2_BUILD_MARKER").unwrap_or_else(|_| {
        "/workspace/blood-supply-chain-study/v2/corpus/fixtures/build_e5_rust.txt".to_string()
    });
    let _ = fs::write(&path, "SC2-E-rust-e5");
}
