/// Rebuilds when the `bpf-linker` binary changes; the link step depends on it
/// outside cargo's view.
fn main() {
    let bpf_linker = which::which("bpf-linker").expect("bpf-linker is not in PATH");
    println!("cargo:rerun-if-changed={}", bpf_linker.display());
}
