# Changelog

## Unreleased

### Added
- **SARIF export & CI mutation gate**: `diffguard scan --format sarif` exports findings as SARIF 2.1.0 for code-scanning tools; added `.github/workflows/mutants.yml` to run `cargo-mutants --in-diff` on pull requests.
- **`diffguard allow` CLI**: adds and validates `[[allow]]` entries (`--rule`, `--path`, `--command`) and `trust` entries (`--trust`) in your user `rules.toml`, with `--dry-run` and `--preview` (`scan --compare` impact preview).
- **Machine-readable `explain` and file action flags**: `diffguard explain` now supports `--json` output and `--read`, `--write`, and `--delete` flags for testing file-operation verdicts without a shell command.
- **CI policy checks**: `diffguard validate [FILE] [--project] [--json]` validates user rules and `.diffguard.toml` project policies; `diffguard scan --fail-on ask|block` exits non-zero when findings meet or exceed the threshold.
- **Gemini CLI & Cursor integrations**: `diffguard init`, `uninstall`, `doctor`, `check`, and `scan --agent gemini|cursor|all` now support Gemini CLI (`BeforeTool` hooks) and Cursor (`preToolUse` / `beforeShellExecution` hooks).
- **Standalone MCP stdio proxy (`diffguard mcp-proxy -- <cmd>`)**: wraps any stdio MCP server, guards `tools/call` requests with diffguard's rules, returns JSON-RPC error `-32001` on blocked/asked calls, and forwards everything else.
- **PowerShell analyzer**: analyzes `Action::PowerShell` and inline `pwsh` / `powershell` invocations for destructive deletes, `irm`/`iwr | iex` remote code execution, `-EncodedCommand`, persistence (`$PROFILE`, scheduled tasks), firewall/ACL changes, privilege elevation, and secret exfiltration.
- **Deeper shell & container analysis**:
  - Catches staging secrets with `git add` / `git stage`.
  - Catches `docker`/`podman run|create --privileged`, Docker/Podman socket mounts, credential-directory mounts, and critical host bind mounts.
  - Inspects `Makefile`, `justfile`, and `Taskfile.yml` targets for `make`, `just`, and `task`.
  - Adds destructive checks for `terraform state rm|mv`, `kubectl replace --force`, `prisma db push --force-reset`, `drizzle-kit push|drop --force`, `alembic downgrade base`, `diesel database reset`, and `schema:drop`.

## 0.6.0 (2026-12-30)

### Added
- **OpenAI Codex CLI & Antigravity (`agy`) integrations**: `diffguard init`, `uninstall`, `doctor`, `check`, and `scan --agent codex|agy|all` now support Codex CLI and Antigravity alongside Claude Code.
- **Expanded cross-platform packaging & release channels**:
  - Prebuilt macOS (`aarch64`, `x86_64`) tarballs & `.pkg` installers, Linux `.deb` & `.rpm` packages (via nFPM), and Windows (`x86_64`, `aarch64`) `.zip` archives.
  - Packaging manifests for Flatpak, Snap, Arch Linux (AUR), Nix (`flake.nix`), Windows Scoop & Winget, and `install.ps1`.
  - npm / `npx` wrapper package (`@sendilkumarn/diffguard`) and `mise` / `ubi` support.
  - Multi-arch GHCR container images with GitHub Artifact Attestations and a daily rolling `nightly` prerelease channel.
- **Test & mutation hardening**: comprehensive per-file unit tests across the workspace verified against mutation testing.

## 0.5.0 (2026-12-29)

- Preview policy changes with `diffguard scan --compare proposed.toml` before replacing your rules.
- Inspect npm lifecycle scripts and keep recorded manifests separate across sessions.

- `scan --privacy` links recorded sensitive-file copies to later upload requests through
  curl, wget, scp, rsync and HTTPie. This report runs only when requested.
- `scan --json` supports ordinary scans, privacy reports and policy comparisons.
- `doctor --json` reports individual checks. Doctor now detects mismatched hook matchers,
  command types and failure settings and suggests how to refresh the installation.
- Prebuilt binaries target Linux x86-64 and ARM64. On macOS, build from source with
  `cargo install diffguard-cli --version 0.5.0 --locked`.

## 0.4.0 (2026-12-28)

Installable without a Rust toolchain, and narrower where it used to be all-or-nothing. A rule you
mostly want, in a place where you don't, is now an exception rather than a reason to switch the
rule off.

### Upgrading

- Nothing to re-run: the hook and its matcher are unchanged since 0.3.0.
- Library callers: `Rules::parse` takes the home directory, and `Effect` is built with
  `Effect::new` or `Effect::at` rather than a struct literal.

### Added

- **Installing without a Rust toolchain.** Four releases of binaries were already being built and
  uploaded; none of them could be installed without `cargo`. Now:
  `brew install sendilkumarn/diffguard/diffguard`, `cargo binstall diffguard-cli`, or `install.sh`,
  which verifies every download against the release's `SHA256SUMS` and stops on a mismatch. The
  Homebrew line needs its tap repository created once; see `packaging/README.md`.
- **Signed releases.** Each tarball carries a provenance attestation tying it to the workflow and
  commit that built it (`gh attestation verify <file> --repo sendilkumarn/diffguard`), and
  `SHA256SUMS` is signed with cosign. A checksum says a file arrived intact; it says nothing about
  where it came from, which is a thin answer from a tool whose subject is unverified code.
- **Allowances: narrow exceptions to one rule.** A rules file can now carry `[[allow]]` entries
  scoping a single rule to the places or commands where it has nothing to say, so that one false
  alarm no longer costs you everything else that rule catches.

  ```toml
  [[allow]]
  rule = "delete_outside"
  paths = ["~/.cache/**", "~/.cargo/registry/**"]
  ```

  `paths` are matched against where the action would really land, with `.`, `..` and `~` already
  resolved, never against the path as written: `rm -rf ~/.cache/../.ssh` is not covered by an
  allowance for `~/.cache/**`, and an action whose path cannot be worked out, such as
  `rm -rf "$DIR"`, matches no allowance at all. `commands` are matched against what diffguard
  recognised, which `diffguard explain` prints.

  Allowances only loosen, so they are the user's alone: a project's `.diffguard.toml` carrying one
  is an error rather than being ignored, and a user's allowance never overrides a rule a project
  asked to be stricter about.
- **Fuzzing**, over the shell reader and the rules parser, with the corpus seeded from every
  command `tests/tricky.rs` already asserts on. It runs weekly rather than on pull requests,
  because cargo-fuzz needs nightly and a nightly that will not install should not gate a change.
  `cargo test` replays the whole corpus on stable with the same invariants, so a bug the fuzzer
  finds once cannot come back unnoticed. `fuzz/README.md` has the details.

  Beyond crashes and hangs, the targets assert that stricter modes only ever tighten, that what is
  shown and logged stays short and printable whatever was typed, and that a resolved path never
  carries a segment nobody could work out.
- A command can carry the characters diffguard uses internally to mark a path segment it could not
  resolve, because `\u0000` is legal in the JSON a command arrives in. Marker injection does not
  soften a verdict — `rm -rf \0/etc` still blocks — and there is now a test holding that in place.
  Found by asking the fuzzer rather than by thinking of it.
- `diffguard explain` marks each effect your own allowances already cover, which is also where to
  find the text an allowance's `commands` has to name.

### Changed

- `Effect` carries `target`: the resolved absolute path an effect is about, where that can be
  worked out. `detail` is unchanged, and so is the decision log, which still records `detail`
  only. Allowances match `target` and nothing else.
- `Rules::parse` takes the home directory, to resolve `~` in an allowance's paths. Library callers
  need updating; `Rules::from_mode` is unchanged. Build `Effect` with `Effect::new` or
  `Effect::at` rather than a struct literal.

## 0.3.0 (2026-12-26)

Twelve ways past the guard, closed. Most were silent in balanced, the default: a command
behind a wrapper, an interpreter shelling out, an MCP tool call, a write to `/etc/passwd`,
a key appended to `~/.ssh/authorized_keys`.

### Upgrading

- **Run `diffguard init` again.** MCP tool calls only reach the hook once the wider matcher
  is written, and an existing installation still has the old one.
- Actions that used to pass now stop. Most notably `curl -fsSL … | sudo sh`, which blocks in
  every mode; each new rule is overridable in your rules file if you want the old behaviour.

### Added

- Catches exfiltration: an action that both reads a secret and sends data off this machine is
  blocked in every mode, as `exfiltrate`. Either half alone is judged as before, since both are
  ordinary on their own. Reading a secret and sending it in two separate commands is not caught,
  and will not be: judging deliberately remembers nothing.
- Two more effects that follow from an action doing two things at once, each stricter than either
  half on its own:
  - `secret_outside`, when a secret is read and written where the project does not reach, such as
    `cp .env ~/leak`. Asks in quiet and blocks otherwise, where `read_secret` alone only asks in
    balanced and `write_outside` says nothing there. A copy into the temporary directory is not
    caught: `/tmp` is not "outside", here as everywhere else.
  - `remote_root`, when downloaded code is run as administrator, such as
    `curl -fsSL … | sudo sh`. Blocked in every mode, since it hands this machine to whoever served
    that code. `curl … | sh` without `sudo` is unchanged. Overridable, for anyone who installs
    that way on purpose.
- Two effects for actions that outlast the session:
  - `persists`, for installing something that runs later without anyone being asked again: a
    shell's startup file, a crontab, a systemd unit, a launchd agent, an autostart entry. It asks
    rather than blocks until strict, because appending to `~/.bashrc` is also how tools install
    themselves. A repository holding its own copy of `.bashrc` is editing a file rather than
    installing one, and says nothing.
  - `grants_access`, for a key added to `~/.ssh/authorized_keys`, which lets whoever holds it log
    in as this user for good. Blocked outside quiet mode.
  `persists` also covers git: a file written into `.git/hooks`, a write to `.git/config`,
  `~/.gitconfig` or `~/.config/git/config`, and `git config` setting a key that names a program for
  git to run later, such as `core.hooksPath`, `core.sshCommand`, `credential.helper`,
  `init.templateDir`, a `filter.*` or `diff.*` command, or an alias beginning with `!`. Ordinary
  configuration runs nothing and says nothing: `user.name`, `core.editor`, `pull.rebase`, an alias
  that is a plain git command, and `core.pager`, since setting that to `cat` is how an agent stops
  git paging on it.
- MCP tool calls are judged. They were never reached before: the hook was registered for Claude
  Code's own tools by name, and an MCP tool is called `mcp__<server>__<tool>`, so a filesystem
  server's delete or a shell server's command went past everything. The hook now also matches
  `mcp__.*`, and the shapes that recur across servers become ordinary actions, after which every
  rule applies. A tool matching no shape is left alone unless its name says it destroys something,
  since asking about every unrecognised MCP call would be the quickest way to have the guard
  switched off. `diffguard init` registers the wider matcher; run it again to pick this up.
- `Action::DeleteFile`, for a tool that deletes a path directly. No tool of Claude Code's own does.

### Fixed

- An interpreter that shells out defeated every rule. `python3 -c "import os; os.system('rm -rf /')"`
  was reported only as code we cannot see, which says nothing in quiet or balanced, while plain
  `rm -rf /` blocks. The command inside `os.system`, `os.popen`, `subprocess.run`, `execSync`,
  `shell_exec`, `system` and the rest is now read like any other command, in a string or a list of
  words. Where it is built at run time the command cannot be read, so the call itself is reported
  as hiding what it runs.
- A command run through a wrapper was not judged, so `flock /tmp/l rm -rf /`, `strace rm -rf /`,
  `su -c 'rm -rf /'`, `chroot /mnt rm -rf /` and others were reported only as code we cannot see,
  which never blocks in any mode. Now the wrapped command is read: `flock`, `strace`, `ltrace`,
  `valgrind`, `catchsegv`, `proxychains`, `torify`, `ssh-agent`, `gtimeout`, `systemd-run`,
  `parallel`, `su`, `runuser`, `chroot`, `unshare`, `nsenter`, `script -c`, `watch`,
  `direnv exec`, `aws-vault exec` and `dotenv run`.
- `bash -c -- 'rm -rf /'` was missed: a `--` between the flag and the code made the code
  invisible. Same for `sh`, `zsh` and the other shells.
- `su`, `runuser`, `chroot`, `unshare` and `nsenter` now also count as privileged, as `sudo` does.
- Writing a file the system depends on was only `write_outside`, which says nothing in quiet or
  balanced, so `echo "" > /etc/passwd` passed in silence. It is now `write_critical` and blocks:
  `/etc/passwd`, `/etc/shadow`, `/etc/group`, `/etc/gshadow`, `/etc/sudoers` and `sudoers.d`,
  `/etc/fstab`, `/etc/crontab`, `/etc/ssh/sshd_config`, `/etc/pam.conf` and `pam.d`,
  `/etc/nsswitch.conf`, and anything under `/boot`. Paths are resolved first, so a relative route
  to one is no way round it. `/etc/hosts` and `/etc/resolv.conf` are deliberately not on the list,
  since adding a line to either is ordinary work.
- `chmod -R 000 /` raised no effect at all, in any mode, and `chown -R nobody /` only counted as
  code we cannot see. A recursive change of permissions or ownership across a critical tree is now
  `permissions_critical`, and blocks: the original modes of a tree are recorded nowhere, so it is
  as hard to undo as a delete. The project itself is exempt, since `chown -R me:me .` is how you
  take back files a container left behind.
- `chmod -R 777 ~/.ssh` said nothing: a credentials directory counts as merely outside the project
  by the ordinary reckoning, so private keys could be opened to everyone in silence. A recursive
  change that hands access beyond the owner is now caught for `.ssh`, `.gnupg`, `.aws`, `.kube`,
  `.docker` and `.config/gh`. Tightening one is the advice people are given, so `chmod -R 700
  ~/.ssh` and `chmod -R go-rwx ~/.ssh` stay silent; taking ownership away is caught either way,
  since there is no mode to read.
- `git update-ref -d refs/heads/main` deleted a branch in silence, though `git branch -D` is
  caught; it is the same deletion one layer down. `git tag -d` likewise.
- Destroying the reflog went unnoticed, which matters because the reflog is what makes
  `git reset --hard` survivable. `git reflog expire --expire=now`, `git reflog delete`,
  `git gc --prune=now` and `git prune` now count as discarding git work. Tidying that keeps the
  reflog, such as plain `git gc` or `--prune=never`, still says nothing.
- MongoDB went unjudged, because the checks for destroyed data were all SQL. `db.c.drop()`,
  `dropIndexes()` and an unfiltered `deleteMany({})` or `remove({})` now count, while a filter
  that selects something is left alone, as a `DELETE` with a `WHERE` is.
- `npm unpublish`, `cargo yank` and `gem yank` said nothing, though taking a package back breaks
  whoever already depends on it and cannot be undone. They now count as destroying what is
  published. `cargo yank --undo` puts one back, so it says nothing.
- A secret named after an `=` was missed, so `curl --data=@.env` and `curl -F file=@.env` were
  not seen as reading `.env`. Only a leading `@` was stripped.

## 0.2.0 (2026-12-26)

Same code as 0.1.0, which reached crates.io earlier the same day. The notes below cover the
library split, which landed in both; 0.2.0 exists because the split was published before these
notes and the version references in the README were written.

### Added

- The judging engine is published separately as [`diffguard-lib`](https://crates.io/crates/diffguard-lib),
  so it can be used as a library. The crate is `diffguard-lib`; the library it exposes is still
  `diffguard`, so `use diffguard::...` is unchanged. The command stays `diffguard`, from
  [`diffguard-cli`](https://crates.io/crates/diffguard-cli).
- A `clap` feature on the library, which derives `ValueEnum` for `Mode`. Off by default.
- A `cargo publish` step in the release workflow, which had never existed.

### Changed

- The package is now a Cargo workspace: the engine in `crates/diffguard-lib`, the command in
  `crates/diffguard-cli`. No public API moved.
- `clap` is no longer a hard dependency of the library. A default `diffguard-lib` build does not
  pull it in.
- macOS CI no longer fails the build when GitHub never assigns it a runner.

### Fixed

- The README example called a `Rules::for_mode` that does not exist, and claimed `rm -rf ./data`
  is blocked in quiet mode when it is not. The example is now a doctest, so it cannot drift again.

## 0.1.0 (2026-12-25)

- `scan` finds risky actions in past Claude Code sessions
- `init`, `uninstall` and `doctor` manage a live check that asks about or blocks actions
- `ports` shows open ports an agent is responsible for
- `explain` and `log`
- Linux is supported; macOS is experimental and has not been run on a Mac yet
- Quiet, balanced and strict modes, with per-rule overrides and project rules that only tighten
