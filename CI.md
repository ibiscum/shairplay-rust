# CI/CD and Development Workflow

This document describes the current CI/CD setup and local validation workflow for `shairplay-rust`.

## Continuous Integration

### GitHub Actions Workflows

#### Main CI workflow (`.github/workflows/ci.yml`)

Triggers:
- `pull_request`
- `push` to `main`
- manual `workflow_dispatch`

Jobs:

1. **quality** (`Format, Clippy, Licenses`)
   - `cargo fmt --all -- --check`
   - release verification script tests:
     - `scripts/release/tests/verify-registry.sh`
     - `scripts/release/tests/verify-metadata.sh`
     - `scripts/release/tests/verify-candidate.sh`
   - `cargo clippy` (default features, all features, and compat feature lane)
   - `cargo deny check`

2. **test** (`Tests (...)`)
   - Matrix runners:
     - `ubuntu-24.04`
     - `ubuntu-24.04-arm`
     - `macos-15-intel`
     - `macos-15`
   - `cargo nextest run --workspace --all-features --locked`
   - dedicated auth-setup feature-combination lanes
   - Linux x86_64 release-profile compatibility lane
   - Linux x86_64 line-coverage gate (`cargo llvm-cov --fail-under-lines 70`)

3. **documentation**
   - `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --locked --no-deps`
   - `cargo test --workspace --all-features --locked --doc`

4. **msrv**
   - checks library build with Rust `1.94.0`

5. **cross-check**
   - `cargo check --lib --all-features --locked` for:
     - `x86_64-unknown-linux-gnu`
     - `x86_64-pc-windows-gnu`

6. **commit-hygiene** (PRs only)
   - validates Conventional Commit PR title
   - blocks banned automated-attribution strings in PR body and commits

7. **secrets**
   - runs gitleaks scan

8. **ci-success**
   - aggregator gate requiring all upstream jobs to succeed (or be skipped)

#### Code scanning workflow (`.github/workflows/codeql.yml`)

Runs CodeQL analysis on:
- `push` to `main`
- `pull_request` to `main`
- weekly schedule

Current language matrix includes:
- `rust`
- `python`

#### Dependabot auto-merge workflow (`.github/workflows/dependabot-auto-merge.yml`)

On Dependabot PRs only:
- enables GitHub auto-merge for `semver-minor` and `semver-patch` updates.

### Required Secrets

No custom repository secrets are required for the main CI workflow.
GitHub-provided tokens are used by CI, CodeQL, and Dependabot automation.

## Dependency Management

This repository currently uses **Dependabot** (`.github/dependabot.yml`) for:
- root Cargo dependencies
- `fuzz/` Cargo dependencies
- rust-toolchain updates
- GitHub Actions updates

Patch/minor updates are grouped by ecosystem as configured in that file.

## Linting and Formatting

### Rustfmt

```bash
cargo fmt --all -- --check
```

### Clippy

Primary local command:

```bash
cargo lint
```

Equivalent direct invocation:

```bash
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

### Cargo aliases

Defined in [`.cargo/config.toml`](/opt/data/shairplay-rust/.cargo/config.toml):
- `cargo lint`
- `cargo fmt-check`
- `cargo test-all`
- `cargo doc-check`

## Security and Policy Checks

### Cargo Deny

```bash
cargo install cargo-deny
cargo deny check
```

### Gitleaks

CI runs gitleaks in the `secrets` job.
Local checks are also wired through lefthook scripts.

## Local Development

### Prerequisites

**Ubuntu/Debian**
```bash
sudo apt-get install libasound2-dev pkg-config
```

**macOS**
```bash
brew install pkg-config
```

### Recommended tools

```bash
rustup component add rustfmt clippy
cargo install cargo-nextest
cargo install cargo-deny
cargo install cargo-llvm-cov
```

### Git hooks

This repository uses **lefthook** (not manual `.git/hooks` scripts).

Install and run:

```bash
brew install lefthook gitleaks   # macOS example
lefthook install
lefthook run pre-push
```

Hook definitions live in [lefthook.yml](/opt/data/shairplay-rust/lefthook.yml).

## Quick local CI simulation

```bash
cargo fmt --all -- --check && \
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings && \
cargo nextest run --workspace --all-features --locked && \
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --all-features --locked --no-deps
```

## Troubleshooting

### MSRV failures

CI MSRV is Rust `1.94.0`. If introducing newer language/library requirements:
1. justify the bump,
2. update CI configuration,
3. update README/toolchain documentation.

### Cross-target failures

The CI cross-check lane validates `--lib` for Linux and Windows GNU targets.
If adding target-specific code paths, run local target checks before opening a PR.
