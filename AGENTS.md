# Repository Instructions

This repository is maintained as a standalone open-source project. Do not commit course reports, schedules, personal scratch files, or task checklists (`TODO.md`, etc.); track open work in GitHub Issues.

Code, comments, commit messages, `README.md`, and `AGENTS.md` are in English. `docs/design.md` is in Chinese.

## Architecture & Invariants

Read `docs/design.md` before making cross-module changes. Update it only when an architectural invariant or residual dependency changes; keep code-level explanations in doc comments rather than mirroring implementation details in `docs/design.md`.

Key invariants to preserve:

- **Single-threaded stack**: `sukima` runs on single-threaded `compio` with `Rc`/`RefCell`. Never hold a `RefCell` borrow across `.await`.
- **No leakage to the kernel**: in `sukima-ebpf`, frames matched as `sukima` traffic must never fall back to `XDP_PASS` on error (e.g. missing socket entry); return `XDP_DROP` so the kernel does not reply with `RST`.
- **Experiment isolation**: comparison switches (alternate transports/resolvers) belong only under `[experiment]` in `sukima/src/config.rs`; never expose them in `config.example.toml` or mix them with user-facing options.
- **No speculative abstractions**: only add enum variants, config fields, or traits when actually used.

## Code Quality & Build Quirks

- Follow `.agents/skills/rust-code-quality/SKILL.md` for Rust structure, API design, safety, concurrency, and documentation.
- Keep `sukima-ebpf/src/lib.rs` (the classifier, tested on the host) and the `sukima-ebpf` build-dependency in `sukima/Cargo.toml`: the dependency reruns `sukima/build.rs` when the eBPF crate's library or its dependencies change, while `aya-build` tracks the eBPF sources themselves.

## Build & Verification

- Do not pass `--workspace` to `cargo build` or `cargo clippy`. `default-members` intentionally excludes `sukima-ebpf`, which is cross-compiled for BPF by `sukima/build.rs`.
- Always run `cargo build` before `./sukima-lab/run.sh`; the script executes prebuilt binaries from `target/debug/` and does not compile.
- Match verification to the change:
  - `sukima` or `sukima-ebpf` changes: `cargo build`, `cargo clippy --all-targets`, `cargo test`, `cargo test -p sukima-ebpf --lib`, and `./sukima-lab/run.sh`.
  - `sukima/src/ingress/` or `sukima-lab/` changes: run `./sukima-lab/run.sh --scenario all` for all non-comparison scenarios on the shared kernel, including agent recovery.
  - Changes affecting VM hosts: also run `./sukima-lab/run.sh --vm`.
  - Changes affecting comparison scenarios: also run `./sukima-lab/run.sh --scenario comparison` and inspect the measured outcomes.
  - Documentation-only changes do not require running the lab.

### `sukima-lab` rules

- The current netns backend executes runs in parallel inside a single shared-kernel container. Do not modify host-global state (non-namespaced sysctls, kernel modules, global bridges) in netns-backed cases, and suffix any temporary namespace created by an `apply` script with `$$`.
- Mark plans that change global kernel state with `requires_vm = true` at the top of the file. Only the host runs in a guest. Gateway scripts still share the Docker host's kernel.
- When running an ad-hoc Docker container command with a timeout, place `timeout` inside the container rather than wrapping `docker run`, so a timeout cannot leave a privileged container running.

## Commits

- Write concise, single-line English imperative commit titles.
