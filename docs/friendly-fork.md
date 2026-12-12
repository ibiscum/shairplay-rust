# Friendly Fork Runbooks (shairplay-rust)

Friendly-fork model for this repository:

- upstream: `https://github.com/metaneutrons/shairplay-rust`
- fork: `https://github.com/ibiscum/shairplay-rust`

Use the runbooks below to keep upstream in sync, preserve fork changes, and
release consistently.

---

## Runbook 1 — Bootstrap and protect remotes

### Goal

Set remotes so you can fetch upstream safely and avoid accidental pushes there.

### Steps

1) Set `origin` to this fork and configure `upstream`:

```bash
git remote set-url origin https://github.com/ibiscum/shairplay-rust.git

git remote add upstream https://github.com/metaneutrons/shairplay-rust.git 2>/dev/null || \
git remote set-url upstream https://github.com/metaneutrons/shairplay-rust.git
```

2) Disable upstream push:

```bash
git remote set-url --push upstream DISABLED

git config --local url.DISABLED.pushInsteadOf https://github.com/metaneutrons/shairplay-rust
git config --local --add url.DISABLED.pushInsteadOf https://github.com/metaneutrons/shairplay-rust.git
git config --local --add url.DISABLED.pushInsteadOf git@github.com:metaneutrons/shairplay-rust.git
git config --local --add url.DISABLED.pushInsteadOf ssh://git@github.com/metaneutrons/shairplay-rust.git
```

3) Verify:

```bash
git remote -v
git fetch --dry-run upstream
```

---

## Runbook 2 — Optional pre-push guard

### Goal

Hard-stop any accidental push to upstream URLs.

### Steps

1) Create `.git/hooks/pre-push`:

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

2) Make executable:

```bash
chmod +x .git/hooks/pre-push
```

---

## Runbook 2b — Safe local CLA-checker usage (fork only by default)

### Goal

Run the contribution-license checker without accidentally publishing statuses to
upstream.

### Steps

1) Default-safe invocation (fork target):

```bash
python3 -I scripts/check-contribution-license.py ibiscum/shairplay-rust <PR_NUMBER>
```

2) Optional custom allowlist for a local run:

```bash
export CLA_ALLOWED_REPOSITORIES=ibiscum/shairplay-rust
python3 -I scripts/check-contribution-license.py ibiscum/shairplay-rust <PR_NUMBER>
```

3) Upstream override (only when you intentionally want it):

```bash
CLA_ALLOW_UPSTREAM_WRITE=1 python3 -I scripts/check-contribution-license.py metaneutrons/shairplay-rust <PR_NUMBER>
```

Without that override, the script refuses to publish statuses outside the
allowlist.

---

## Runbook 3 — Sync upstream into `develop`

### Goal

Integrate upstream changes while keeping fork-specific work.

### Steps

1) Update refs and switch to `develop`:

```bash
git fetch --all --prune
git checkout develop
git merge --ff-only origin/develop
```

2) Merge upstream:

```bash
git merge upstream/main
```

### If GitHub blocks cross-repo PR creation from upstream

GitHub can block PR updates/creation when the head branch lives in the upstream
repository (you do not have write permission there), even if you own this fork.
Use a fork-owned sync branch instead:

```bash
git fetch upstream main
git checkout -b sync-upstream-main upstream/main
git push origin sync-upstream-main
```

Then open the PR inside this fork (for example
`sync-upstream-main -> develop`) so all head-branch permissions stay in
`ibiscum/shairplay-rust`.

3) If conflicts occur (fork-first default):

```bash
git status --short
git checkout --ours .
# optional selective upstream pickup:
# git checkout --theirs path/to/file
git add -A
git commit
```

4) For manual file-level merge:

```bash
git checkout --conflict=merge path/to/file
# edit file, remove conflict markers
git add path/to/file
```

---

## Runbook 4 — Validate `develop` after sync

### Goal

Confirm merged branch is healthy before promotion.

### Steps

Run:

```bash
cargo test -j1
cargo clippy -j1 --all-targets -- -D warnings
```

---

## Runbook 5 — Promote `develop` to `main`

### Goal

Ship validated `develop` to the release branch.

### Steps

1) Prepare `main`:

```bash
git checkout main
git merge --ff-only origin/main
```

2) Merge `develop`:

```bash
git merge --no-ff develop
```

3) Push:

```bash
git push origin main
```

---

## Runbook 6 — Non-publishing release qualification (friendly-fork default)

### Goal

Qualify releases without publishing to any crate registry.

### Policy

- Use **qualification prerelease tags only**: `vX.Y.Z-ibiscum.N`
- Do **not** claim crates.io publication evidence.
- This manual path has **no Release Please dependency**.
- Keep evidence in PR/release notes: commit, tag, workflow run, checksums, and
  explicit non-publishing statement.

### Steps

1) Run local release gates:

```bash
# one-time install if actionlint is missing
go install github.com/rhysd/actionlint/cmd/actionlint@latest

# optional: ensure Go bin directory is in PATH for this shell
export PATH="$HOME/go/bin:$PATH"

bash scripts/release/tests/verify-metadata.sh
bash scripts/release/tests/verify-candidate.sh
bash scripts/release/tests/verify-registry.sh
actionlint
```

2) Build package artifacts locally (no publish):

```bash
cargo package --workspace --locked
cargo publish --workspace --locked --dry-run
```

3) Create a fresh qualification tag (never reuse/move):

```bash
git checkout main
git pull --ff-only origin main
# run your qualification checks

# Example only; replace version/sequence
git tag v0.10.1-ibiscum.1
git push origin v0.10.1-ibiscum.1
```

4) Run your manual qualification workflow (CI or local orchestration) and
record evidence as required by
[release-process.md](/opt/data/shairplay-rust/docs/release-process.md). Do not
rely on Release Please automation for this non-publishing path.

---

## Runbook 7 — Production release (only if you choose to publish)

### Goal

Complete full production qualification per repository policy.

### Rule

Follow [release-process.md](/opt/data/shairplay-rust/docs/release-process.md)
exactly, including registry evidence requirements. Do not manually create or
edit production tags/workflow runs outside that process.

---

## Runbook 8 — Quick checklist (day-to-day)

1. Sync upstream into `develop` (Runbook 3).
2. Validate branch (Runbook 4).
3. Update [CHANGELOG.md](/opt/data/shairplay-rust/CHANGELOG.md).
4. Promote to `main` (Runbook 5).
5. Qualify release as non-publishing (Runbook 6), unless full production
   release is explicitly intended (Runbook 7).

---

## Runbook 9 — Clean up failed deployments

### Goal

Remove failed `release` environment deployments from GitHub when needed.

### Steps

1) List deployment IDs for the `release` environment (force GET):

```bash
gh api -X GET "repos/ibiscum/shairplay-rust/deployments?environment=release&per_page=100" --paginate --jq '.[].id'
```

Equivalent form:

```bash
gh api repos/ibiscum/shairplay-rust/deployments \
  --method GET \
  -f environment=release \
  --paginate \
  --jq '.[].id'
```

If you use `-f environment=...` without `--method GET`/`-X GET`, GitHub may
interpret it as create-deployment and return:

```text
"ref" wasn't supplied. (HTTP 422)
```

2) Mark each deployment inactive, then delete:

```bash
DEPLOY_ID=<id>
gh api repos/ibiscum/shairplay-rust/deployments/$DEPLOY_ID/statuses -X POST -f state=inactive
gh api repos/ibiscum/shairplay-rust/deployments/$DEPLOY_ID -X DELETE
```

3) Optional bulk cleanup:

```bash
for id in $(gh api -X GET "repos/ibiscum/shairplay-rust/deployments?environment=release&per_page=100" --paginate --jq '.[].id'); do
  gh api repos/ibiscum/shairplay-rust/deployments/$id/statuses -X POST -f state=inactive || true
  gh api repos/ibiscum/shairplay-rust/deployments/$id -X DELETE || true
done
```

---

## References

- [release-process.md](/opt/data/shairplay-rust/docs/release-process.md)
- [CHANGELOG.md](/opt/data/shairplay-rust/CHANGELOG.md)
