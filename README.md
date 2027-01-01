<img align="right" src="https://raw.githubusercontent.com/sendilkumarn/diffguard/30b1ba68964687e756487504357eefe057b8766c/docs/assets/diffguard.png" width="128" alt="A turtle carrying a red minus and a green plus on its shell">

# diffguard

Catches common dangerous actions by coding agents before they run.

It works out what a command would *do*, so `rm -rf ./data`, `find ./data -delete` and
`bash -c "rm -rf ./data"` are all treated as the same thing: deleting `./data`.

It runs entirely on your machine, sends nothing anywhere, and uses no AI model.

**It is a seat belt, not a cage.** It catches mistakes. It will not stop an agent, or someone
steering one, that is trying to get around it. See [what it can't do](#what-it-cant-do).

## Install

```bash
brew install sendilkumarn/tap/diffguard            # macOS & Linux (Homebrew)
npx @sendilkumarn/diffguard --help                 # npm / npx (Linux, Windows)
mise use -g ubi:sendilkumarn/diffguard             # mise / ubi (Linux, Windows)
cargo binstall diffguard-cli                       # prebuilt release binary (Linux, Windows)
cargo install diffguard-cli                        # builds from source (macOS, Linux, Windows)
curl -fsSL https://raw.githubusercontent.com/sendilkumarn/diffguard/main/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/sendilkumarn/diffguard/main/install.ps1 | iex
```

Linux packages and other ecosystems:

- **Debian/Ubuntu (`.deb`) & Fedora/RHEL (`.rpm`)**: attached to [the releases page](https://github.com/sendilkumarn/diffguard/releases) for `amd64` and `arm64`.
- **macOS**: build from source with `cargo install diffguard-cli` or `nix profile install github:sendilkumarn/diffguard`.
- **Flatpak**: `packaging/flatpak/io.github.sendilkumarn.diffguard.yml`
- **Snap**: `snap/snapcraft.yaml`
- **Arch Linux (AUR)**: `packaging/aur/PKGBUILD`
- **Nix**: `nix run github:sendilkumarn/diffguard` / `nix profile install github:sendilkumarn/diffguard`
- **Scoop & Winget (Windows)**: `packaging/scoop/diffguard.json` and `packaging/winget/`
- **Docker**: `ghcr.io/sendilkumarn/diffguard`
- **Nightly builds**: rolling `nightly` prerelease on [the releases page](https://github.com/sendilkumarn/diffguard/releases/tag/nightly)

See [packaging/README.md](packaging/README.md) for build and submission details.

Or take a tarball or zip from [the releases page](https://github.com/sendilkumarn/diffguard/releases).
Either way the command is `diffguard`.

Yes, the last line is the shape this tool asks about. It checks every download against the
release's `SHA256SUMS` and stops on a mismatch, and you are invited to read it first — it is
[one file](install.sh). The other four lines do not involve it.

### Checking what you got

Every tagged release is signed. The tarballs carry a provenance attestation tying them to the workflow
that built them:

```bash
gh attestation verify diffguard-aarch64-unknown-linux-musl.tar.gz --repo sendilkumarn/diffguard
```

and `SHA256SUMS`, which covers all of them, is signed with cosign:

```bash
cosign verify-blob SHA256SUMS \
  --signature SHA256SUMS.sig --certificate SHA256SUMS.pem \
  --certificate-identity-regexp '^https://github.com/sendilkumarn/diffguard/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Try it without turning it on

```bash
diffguard scan                     # Claude Code sessions (default)
diffguard scan --agent codex       # OpenAI Codex CLI sessions
diffguard scan --agent agy         # Antigravity (agy) transcripts
diffguard scan --agent gemini      # Gemini CLI sessions
diffguard scan --agent cursor      # Cursor transcripts
diffguard scan --agent all         # all detected agent histories
```

`scan` reads your past Claude Code, Codex, Antigravity (`agy`), Gemini CLI, or Cursor sessions and shows what it would
have flagged. It only reads.

To preview a replacement for your user rules, run `diffguard scan --compare proposed.toml`.
It shows actions whose final decision would change, grouped by the old decision, new decision,
and deciding effect. Use `--examples 0` for counts alone. Both sides use user rules only.

Run `diffguard scan --privacy` to look for sensitive files copied with `cp` and later named
as upload inputs to `curl`, `wget`, `scp`, `rsync`, or HTTPie. The report shows the two requested actions, paths, and destination
hostname. The scanner opens the history files and parses their records, which may contain
sensitive text. It treats paths mentioned in commands as strings and never opens those files.
Use `--examples 0` for the total. See the [privacy scan ADR](docs/adr/0001-retrospective-privacy-scan.md)
for supported commands and evidence boundaries.

For example, if one recorded request copied `.env` to `staged` and another requested
`scp staged alice@reports.example:inbox`, the report links the two action numbers
and shows `reports.example`. Either request could have been denied or failed.

### Use the reports in scripts

```sh
diffguard scan --json | jq '.findings[] | select(.verdict == "block")'
diffguard scan --compare proposed.toml --json | jq '.changes'
diffguard scan --privacy --examples 0 --json | jq '.privacy.count'
diffguard doctor --json
```

Each successful scan writes one JSON object with `schema_version` 1, `actions`, `files`,
`unreadable_lines` and `unreadable_files`. Check the skipped counts before relying on an empty
report. The default report includes `mode`, `modes`, `findings` and `ports`. Finding and port
counts are per effect. Comparisons count changed actions once. Group examples are one-based
action numbers in scan order, most recent in that order first.

Privacy examples include the copy and upload action numbers, tool, source and staged paths,
and destination host. Use `--examples 0` to omit these details before sharing a report.
Scan findings alone leave the exit status at zero.

`doctor --json` returns `healthy` and a list of `checks` with a message and status
(`ok`, `fail`, or `unknown`). A failed check exits with status 1. If your hook configuration
has changed, preview the fix with `diffguard init --dry-run` before running `diffguard init`.
Add `--project` to both commands for a project installation.

## Turn it on

```bash
diffguard init                     # connects to Claude Code, keeping a backup of your settings
diffguard init --agent codex       # connects to OpenAI Codex CLI (~/.codex/hooks.json)
diffguard init --agent agy         # connects to Antigravity (~/.gemini/config/hooks.json)
diffguard init --agent gemini      # connects to Gemini CLI (~/.gemini/settings.json)
diffguard init --agent cursor      # connects to Cursor (~/.cursor/hooks.json)
diffguard init --agent all         # connects to all supported agents
diffguard doctor                   # checks that it really blocks
```

Use `init --dry-run` to see the change first, or `init --project` for one project only (`.claude/settings.local.json`, `.codex/hooks.json`, `.agents/hooks.json`, `.gemini/settings.json`, or `.cursor/hooks.json`).
New sessions pick it up. For Codex, approve the hook interactively via `/hooks` in a session.

**Run `diffguard uninstall` before deleting the program** (add `--agent codex`, `--agent agy`, `--agent gemini`, `--agent cursor`, or `--agent all` as needed). If Claude Code can't start diffguard,
it blocks every action it would have checked. That is on purpose: a guard that silently stops
working is worse than none.

For Claude Code, version 2.1.295 or later is required so failed hooks block instead of letting
actions through; `doctor` tells you.

Releases provide binaries for Linux (`x86_64`, `aarch64`, plus `.deb` and `.rpm`), macOS (`aarch64`, `x86_64`), and Windows (`x86_64`, `aarch64`).

## Commands

| Command | What it does |
|---|---|
| `diffguard scan` | Finds risky actions in past sessions (supports `--json`, `--format sarif`, `--fail-on`) |
| `diffguard ports` | Shows open ports an agent is responsible for |
| `diffguard explain '<command>'` | Shows what a command or `--read`/`--write`/`--delete` file action would do (supports `--json`) |
| `diffguard init` / `uninstall` | Connects to or disconnects from coding agents |
| `diffguard doctor` | Checks the connection |
| `diffguard validate [file]` | Validates user rules and `.diffguard.toml` policy files |
| `diffguard allow` | Adds and validates `[[allow]]` or `trust` entries (with `--preview` against past sessions) |
| `diffguard log` | Shows what was asked about or blocked |
| `diffguard mcp-proxy -- <cmd>` | Wraps a stdio MCP server and guards its `tools/call` requests |

## Modes

| | Quiet | Balanced (default) | Strict |
|---|---|---|---|
| Deleting `/`, your home folder, the project, `.git` | block | block | block |
| Deleting outside the project | ask | ask | block |
| Destroying infrastructure or databases | ask | ask | block |
| Force-pushing, or deleting remote branches | ask | ask | block |
| Running downloaded code (`curl … \| sh`) | ask | ask | block |
| Changing the agent's permissions or diffguard's own rules | ask | ask | block |
| Public tunnels and firewall changes | ask | ask | block |
| Reading secrets files such as `.env` | – | ask | block |
| Opening a port to the network | – | ask | ask |
| Discarding git work, recursive deletes in the project | – | ask | ask |
| Publishing, `sudo`, commands that hide what they run | – | ask | ask |
| Opening a port on this machine only | – | – | ask |
| Writing outside the project | – | – | ask |
| Running scripts, builds and tests | – | – | ask |

"–" means diffguard says nothing and Claude Code's own permissions apply as usual. diffguard only
ever adds restrictions; it never approves anything.

When nobody is there to answer, as with `claude -p`, "ask" means the action is refused.

Strict mode asks often. List programs you trust to make it usable.

## Rules

Yours live in `~/.config/diffguard/rules.toml`:

```toml
mode = "balanced"

# Programs that may run unseen code without being asked about in strict mode.
trust = ["cargo", "npm"]

# Change single rules: "silent", "ask" or "block".
[rules]
force_push = "block"
opens_port = "ask"
```

### Exceptions

A rule you mostly want, in a place where you don't, is an allowance rather than a reason to turn
the rule off:

```toml
[[allow]]
rule = "delete_outside"
paths = ["~/.cache/**", "~/.cargo/registry/**"]

[[allow]]
rule = "publish"
commands = ["gh release"]
```

`paths` are matched against where an action would really land, after `.`, `..` and `~` are
resolved. `rm -rf ~/.cache/../.ssh` reads as `~/.cache/…` and lands in `~/.ssh`, so it is not
covered by the example above; nor is a path diffguard cannot work out, such as `rm -rf "$DIR"`.
Patterns use `*` for one path segment, `**` for any number, and `?` for one character; a trailing
`/**` includes the directory itself.

`commands` are matched against what diffguard recognised, not the command you typed. Run
`diffguard explain '<command>'` to see that text, which also marks anything your allowances
already cover.

An allowance only loosens, so it is yours alone: a project's `.diffguard.toml` carrying one is an
error rather than something quietly ignored, and your allowances never override a rule a project
has asked to be stricter about.

A project can add a `.diffguard.toml` with the same `mode` and `[rules]`. It can only make things
stricter, because it comes with the repository and the repository may not be yours.

Rule names: `delete_critical`, `delete_outside`, `delete_project`, `delete_unclear`,
`infra_destroy`, `database_destroy`, `permissions_critical`, `write_critical`, `force_push`,
`git_discard`, `read_secret`, `exfiltrate`, `secret_outside`, `remote_code`, `remote_root`,
`guard_tamper`, `persists`, `grants_access`, `publish`, `privileged`, `write_outside`,
`opens_port`, `exposes_port`, `public_access`, `opaque`, `unseen_code`.

A mistake in a rules file blocks everything until it is fixed, rather than being ignored.

## Ports

There are two ways to look, because neither is enough alone:

- **Before:** `scan` and the live check recognize commands that open ports, such as
  `python3 -m http.server`, `docker run -p`, `vite --host`, `ssh -R` and `ngrok`. They tell apart
  ports only this machine can reach, ports the network can reach, and public tunnels.
- **After:** `diffguard ports` lists what is listening right now and which of it came from an
  agent. This also finds servers started inside scripts, and ones left running after the agent
  finished.

```text
PORT   REACHABLE FROM    PROCESS                  OPENED BY
5173   this machine      node (pid 41822)         an agent
8000   the network       python3 (pid 41907)      an agent, no longer attached to it
```

`ports` covers TCP. It recognizes Claude Code only. It can't identify the owner of ports that
belong to other users, or tell who started a container. On macOS it can't recognize servers that
outlived their agent.

## npm scripts & task runners

For plain `npm run <name>`, `npm run-script <name>`, `npm test`, `npm start`
and `npm stop`, diffguard reads the current directory's `package.json` and checks the named
script plus its pre- and post-hooks as shell commands. Likewise, `make <target>`, `just <recipe>`,
and `task <name>` inspect `Makefile`, `justfile`, and `Taskfile.yml` targets. Findings name the
script or target. Workspace selection, npm configuration, and arguments forwarded to the script are
outside this check. History scans use manifests recorded in the session.

## Checking it holds

Beyond the test suite, the parts that read untrusted text are fuzzed: arbitrary commands through
the shell reader, arbitrary rules files through the parser. The corpus starts from every command
the suite already asserts on, and `cargo test` replays all of it on every commit. See
[fuzz/README.md](fuzz/README.md).

## What it can't do

- **See inside programs.** It reads shell scripts, `package.json` scripts, `Makefile`, `justfile`,
  and `Taskfile.yml` targets, but not arbitrary Python files or compiled test suites. Only strict
  mode asks about those. It does read a command such code hands back to a shell, as `os.system` and
  `execSync` do, when that command is written out in full.
- **Catch everything in a script.** Inside a script file, deletes whose target depends on the
  script's arguments are not reported, since nearly every script would trigger that.
- **Know every wrapper.** It reads through the common ones, `sudo`, `env`, `timeout`, `xargs`,
  `flock`, `strace`, `su`, `chroot`, `watch` and the rest, to judge what they run. A wrapper it
  does not know is reported as code it cannot see, which only strict mode asks about.
- **Judge every MCP tool.** MCP servers name and shape their tools however they like, so there is
  nothing to rely on. The shapes that recur are read: a server that runs commands is judged as
  `Bash` is, and one that reads, writes or deletes files is judged as those. A tool matching no
  shape is left alone unless its name says it destroys something, in which case it asks. Reporting
  every unrecognised MCP call would ask about all of them.
- **Judge the agent's own web requests.** Those do not come through a tool call.
- **Enforce across tool calls.** The live hook judges one request at a time. A later
  `scan --privacy` can link a recorded sensitive-file copy to a subsequent upload request.
- **Full PowerShell semantics.** Common destructive deletes, `irm`/`iwr | iex`, `-EncodedCommand`,
  firewall/permission changes, persistence, and secret exfiltration are analyzed, but complex
  PowerShell scripts and dynamic expressions are not fully evaluated.
- **Stop something determined.** A program can do anything its user can. For real protection, also
  give agents limited credentials, use a sandbox, and keep backups they can't reach.

## Use it as a library

The judging engine is published separately as
[`diffguard-lib`](https://crates.io/crates/diffguard-lib), for building your own guard or hook.
The crate is `diffguard-lib`; the library it exposes is `diffguard`.

```toml
[dependencies]
diffguard-lib = "0.6"
```

```rust
use diffguard::{Action, Context, Mode, Rules, Verdict, decide};

let action = Action::Shell { command: "rm -rf /".into() };
let ctx = Context::new("/home/u/app", "/home/u/app", "/home/u");
let decision = decide(&action, &ctx, &Rules::from_mode(Mode::Quiet));
assert_eq!(decision.verdict, Verdict::Block);
```

To compare several policies, analyze the action once with `effects::analyze_findings`, then
pass `&report.effects` and each `Rules` value to `decide::judge_findings`. This preserves
script names for reporting and matches the verdict and reasons from `decide`.

It never touches files, network or clock itself: anything it needs from disk arrives through
`Context`.

## Privacy

`~/.local/state/diffguard/decisions.jsonl` records what was asked about or blocked: the kind of
effect and a short detail such as a path, never the whole command. Only your user can read it.

## License

Apache-2.0
