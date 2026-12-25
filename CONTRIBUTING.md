# Contributing

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## How it fits together

```text
adapters/  what an agent recorded  ->  Action
effects/   Action                  ->  Effects (what it would do)
decide     Effects + Rules         ->  Verdict
cli/       files, environment, and talking to Claude Code
```

`scan`, `explain` and the live check share the same middle, so they always agree.

## Rules the code depends on

1. **Never answer "allow".** That would skip prompts the user wanted. Silence is the weakest answer.
2. **When `check` fails, it blocks.** Exit code 2. Nothing may turn an error into silence.
3. **Unknown stays unknown.** If a value can't be worked out, it becomes a `HOLE`. Never guess.
4. **`effects/` and `decide` don't touch the disk.** What they need comes in through `Context`.
5. **Don't print or log whole commands.** They can hold secrets.
6. **Work is bounded.** Commands are untrusted input; see the limits in `effects/shell.rs`.

## Adding a rule

Add cases to `tests/tricky.rs`: some it must catch, **and some that look similar and must stay
silent**. Each case lists every expected effect, so a false alarm fails the test too. People
uninstall noisy guards.
