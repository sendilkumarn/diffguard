# diffguard-lib

The engine behind [diffguard](https://github.com/sendilkumarn/diffguard): it judges what an
agent's action would *do*, rather than how its text looks.

The crate is published as `diffguard-lib`, but the library itself is `diffguard`:

```toml
[dependencies]
diffguard-lib = "0.3"
```

```rust
use diffguard::{Action, Context, Mode, Rules, Verdict, decide};

let action = Action::Shell { command: "rm -rf /".into() };
let ctx = Context::new("/home/u/app", "/home/u/app", "/home/u");
let decision = decide(&action, &ctx, &Rules::from_mode(Mode::Quiet));
assert_eq!(decision.verdict, Verdict::Block);
```

`adapters` produce an `Action`, `effects` works out what it would do, and `decide` applies the
rules. That path never touches files, network or clock itself: anything it needs from disk
arrives through `Context`, so judging is pure and testable.

So `rm -rf ./data`, `find ./data -delete` and `bash -c "rm -rf ./data"` are all treated as the
same thing: deleting `./data`.

## Features

- `clap` — derives `clap::ValueEnum` for `Mode`, for callers that take it as a flag.

## Command line

For the `diffguard` command itself, see [`diffguard-cli`](https://crates.io/crates/diffguard-cli).

## License

Apache-2.0
