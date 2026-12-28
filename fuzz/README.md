# Fuzzing

`crates/diffguard-lib/src/effects/` reads commands written to be misread. It is around two
thousand lines of that, and `SECURITY.md` counts "a crafted command making `check` hang or use a
lot of memory" as a vulnerability, so it is the part of this repository most worth fuzzing.

```bash
cargo install cargo-fuzz --locked
rustup toolchain install nightly --profile minimal

# The first directory is where new inputs are written, and must exist.
mkdir -p fuzz/corpus/shell fuzz/corpus/rules

cargo +nightly fuzz run shell fuzz/corpus/shell fuzz/seeds/shell -- -max_total_time=300 -timeout=5
cargo +nightly fuzz run rules fuzz/corpus/rules fuzz/seeds/rules -- -max_total_time=300 -timeout=5
```

- **`shell`** puts arbitrary commands through `effects_of`.
- **`rules`** puts arbitrary rules files through `Rules::parse` and then decides with them.

`-timeout=5` matters as much as the crash detection. The hook runs before every action an agent
takes, so a command that takes seconds to read is a denial of service against the agent even when
it eventually answers.

## What a finding means

`check` catches its own panics and blocks, so a crash here stops the user's agent rather than
letting something through. That is the designed behaviour and still a bug: a guard that blocks
everything gets uninstalled. A finding that makes the guard *softer* — a verdict that should have
been `block` coming out as `ask` or `silent` — is the serious kind, and the mode-monotonicity
assertion in `fuzz_targets/shell.rs` is there to catch that shape.

## Seeds, corpus, artifacts

- **`seeds/`** is committed. `seeds/shell` holds every command `tests/tricky.rs` asserts on, so
  the fuzzer starts from everything already known to be hard to read rather than from nothing,
  plus every input that has ever crashed it.
- **`corpus/`** is the fuzzer's own working set. It grows to tens of thousands of files and tens
  of megabytes, it is regenerable from the seeds, and it is not committed. The first directory on
  the command line is the one it writes to, which is why the invocations above name `corpus/`
  first and `seeds/` second.
- **`artifacts/`** is where a crashing input lands. Not committed.

`crates/diffguard-lib/tests/corpus.rs` replays `seeds/` on stable Rust, with the same invariants,
as part of `cargo test`. So:

**When the fuzzer finds something, copy the artifact into `seeds/` and commit it.** The fix then
has a regression test that runs on every commit, on stable, without anyone needing nightly.
