//! Builds the XDP program in sukima-ebpf for embedding into sukima.

use anyhow::Context as _;
// Built separately below; the dependency only makes cargo rebuild when it
// changes.
use sukima_ebpf as _;

/// Compiles sukima-ebpf for the BPF target with the toolchain pinned in
/// rust-toolchain.toml; main.rs embeds the object from OUT_DIR.
fn main() -> anyhow::Result<()> {
    // Set by rustup to the toolchain running this build.
    let toolchain = std::env::var("RUSTUP_TOOLCHAIN").context("RUSTUP_TOOLCHAIN")?;
    aya_build::build_ebpf(
        [aya_build::Package {
            name: "sukima-ebpf",
            root_dir: concat!(env!("CARGO_MANIFEST_DIR"), "/../sukima-ebpf"),
            ..Default::default()
        }],
        aya_build::Toolchain::Custom(&toolchain),
    )
}
