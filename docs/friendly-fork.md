# Friendly Fork Runbook (shairplay-rust)

This repository is maintained as a **friendly fork** of:

- upstream: `https://github.com/metaneutrons/shairplay-rust`
- fork: `https://github.com/ibiscum/shairplay-rust`

Use this runbook to keep syncing upstream while preserving fork-specific changes.

---

## 1) Confirm this is the right model

Use this workflow when all are true:

1. Upstream is active.
2. You regularly pull upstream changes.
3. This fork keeps local customizations.
4. The project identity remains `shairplay-rust` (not a full rebrand/hard fork).

---

## 2) Configure remotes safely

Goal:

- fetch from upstream;
- prevent accidental pushes to upstream.

```bash
# Ensure origin points to this fork
git remote set-url origin https://github.com/ibiscum/shairplay-rust.git

# Add (or refresh) upstream
git remote add upstream https://github.com/metaneutrons/shairplay-rust.git 2>/dev/null || \
git remote set-url upstream https://github.com/metaneutrons/shairplay-rust.git

# Make upstream non-pushable
git remote set-url --push upstream DISABLED

# Block direct URL pushes to upstream
git config --local url.DISABLED.pushInsteadOf https://github.com/metaneutrons/shairplay-rust
git config --local --add url.DISABLED.pushInsteadOf https://github.com/metaneutrons/shairplay-rust.git
git config --local --add url.DISABLED.pushInsteadOf git@github.com:metaneutrons/shairplay-rust.git
git config --local --add url.DISABLED.pushInsteadOf ssh://git@github.com/metaneutrons/shairplay-rust.git
```

Verify:

```bash
git remote -v
git fetch --dry-run upstream
```

---

## 3) Optional extra guard: pre-push hook

Add `.git/hooks/pre-push`:

```sh
#!/bin/sh
remote_url="${2%/}"
case "$remote_url" in
  https://github.com/metaneutrons/shairplay-rust|https://github.com/metaneutrons/shairplay-rust.git|git@github.com:metaneutrons/shairplay-rust.git|ssh://git@github.com/metaneutrons/shairplay-rust.git)
    echo "Push blocked: refusing to push to $remote_url" >&2
    exit 1
    ;;
esac
exit 0
```

Then:

```bash
chmod +x .git/hooks/pre-push
```

---

## 4) Sync workflow used by this repository

Typical branch flow here:

- integrate upstream changes on `develop`;
- promote validated `develop` to `main`.

Suggested sync sequence:

```bash
git fetch --all --prune
git checkout develop
git merge --ff-only origin/develop
git merge upstream/main
```

If merge conflicts occur and you want to preserve fork changes by default:

```bash
# See conflicted files
git status --short

# Keep our side for all unresolved files (safe default for this fork)
git checkout --ours .

# Optionally take upstream for selected files
# git checkout --theirs path/to/file

# Stage conflict resolutions
git add -A

# Complete merge
git commit
```

For manual conflict editing in specific files:

```bash
git checkout --conflict=merge path/to/file
# edit file, keep wanted hunks, remove conflict markers
git add path/to/file
```

Then run repository validation:

```bash
cargo test -j1
cargo clippy -j1 --all-targets -- -D warnings
```

When ready to promote:

```bash
git checkout main
git merge --ff-only origin/main
git merge --no-ff develop
git push origin main
```

---

## 5) Versioning and releases in this repository

Do **not** use generic downstream suffix examples like `X.Y.Z-<fork>.N` here.

This repository follows its own documented release process:

- production tags: `vX.Y.Z`
- qualification prerelease tags: `vX.Y.Z-repo-standard-test.N`
- release orchestration via Release Please + `release.yml`

See [release-process.md](/opt/data/shairplay-rust/docs/release-process.md) for the authoritative rules and recovery guidance.

---

## 6) Where fork updates usually appear

When syncing upstream or shipping fork-specific behavior, updates commonly touch:

- `Cargo.toml` / `Cargo.lock`
- `CHANGELOG.md`
- protocol/status docs (`AP1-STATUS.md`, `AP2-STATUS.md`, `docs/protocol/`)
- CI/release files (`.github/workflows/`, release scripts)

Keep user-visible behavior and documentation aligned.

---

## 7) Friendly-fork release checklist (repo-specific)

1. Sync upstream into `develop`.
2. Reconcile/verify fork-specific patches still apply cleanly.
3. Run validation commands (`cargo test -j1`, `cargo clippy -j1 --all-targets -- -D warnings`).
4. Update `CHANGELOG.md`.
5. Promote `develop` to `main`.
6. Follow [release-process.md](/opt/data/shairplay-rust/docs/release-process.md) for qualification/production release steps.

