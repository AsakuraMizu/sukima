//! Builds the XDP program in sukima-ebpf for embedding into sukima.

use anyhow::{Context as _, anyhow};
// Built separately below; the dependency only makes cargo rebuild when it
// changes.
use sukima_ebpf as _;

/// Compiles sukima-ebpf for the BPF target with the toolchain pinned in
/// rust-toolchain.toml; main.rs embeds the object from OUT_DIR.
fn main() -> anyhow::Result<()> {
    // Set by rustup to the toolchain running this build.
    let toolchain = std::env::var("RUSTUP_TOOLCHAIN").context("RUSTUP_TOOLCHAIN")?;
    let metadata = cargo_metadata::MetadataCommand::new()
        .no_deps()
        .exec()
        .context("cargo metadata")?;
    let ebpf = metadata
        .packages
        .iter()
        .find(|p| p.name.as_str() == "sukima-ebpf")
        .ok_or_else(|| anyhow!("sukima-ebpf package not found"))?;
    let root_dir = ebpf
        .manifest_path
        .parent()
        .ok_or_else(|| anyhow!("no parent for {}", ebpf.manifest_path))?;
    aya_build::build_ebpf(
        [aya_build::Package {
            name: ebpf.name.as_str(),
            root_dir: root_dir.as_str(),
            ..Default::default()
        }],
        aya_build::Toolchain::Custom(&toolchain),
    )
}
