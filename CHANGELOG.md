# Changelog

## Unreleased

- The judging engine is now published separately as `diffguard-lib`, so it can be used as a
  library. The crate is `diffguard-lib`; the library it exposes is still `diffguard`, and the
  command is still `diffguard` from `diffguard-cli`.
- `clap` is now optional in the library, behind a `clap` feature.

## 0.1.0 (2026-12-25)

- `scan` finds risky actions in past Claude Code sessions
- `init`, `uninstall` and `doctor` manage a live check that asks about or blocks actions
- `ports` shows open ports an agent is responsible for
- `explain` and `log`
- Linux is supported; macOS is experimental and has not been run on a Mac yet
- Quiet, balanced and strict modes, with per-rule overrides and project rules that only tighten
