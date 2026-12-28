# Working in this repository

## Committing

**Never `git add -A` or `git add .` without reading what it staged.** Name paths explicitly, or
run `git status --short` and read it in full before committing.

Untracked build output left on disk from another branch is the specific hazard: it does not belong
to the branch you are on, and a blind `add -A` sweeps it into the commit. This has happened — 609
files and 241MB of `fuzz/target` reached a pull request that had already been pushed, and undoing
it took a history rewrite and a force-push.

Before pushing, check the count against what you meant to change:

```bash
git diff --cached --name-only | wc -l
```

A number much larger than expected means stop and look.

Build output outside the repository root is not covered by a root-anchored `/target` rule, which
is why `.gitignore` says `target/`.

## After a rebase or cherry-pick, check the content, not the log

A conflict can leave a commit carrying someone else's message, or drop a commit's changes while
the branch still shows a commit with its subject. Verify the files say what they should:

```bash
git diff --name-only <base>...HEAD
```

This has happened too: a cherry-pick dropped the fixes a commit was named for, and the branch
looked correct.

## Checks

```bash
cargo test --workspace --locked
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo fmt --all --check
shellcheck --shell=sh install.sh packaging/brew-formula.sh
```

## Workflows

A workflow that has never run is not finished. `workflow_dispatch` it before relying on it: three
separate bugs in `update.yml` and none were visible by reading it.

`CONTRIBUTING.md` has the architecture and the invariants the code depends on. Read it before
changing anything under `effects/` or `rules/`.
