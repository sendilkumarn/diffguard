//! The command line. Everything that touches files or the environment is here.

mod allow;
mod check;
mod explain;
mod log;
mod mcp_proxy;
mod ports;
mod privacy;
mod scan;
mod setup;
mod validate;

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::{env, fs, io};

use clap::{Parser, Subcommand, ValueEnum};
use diffguard::{Context, Mode, Rules, Verdict, worktrees};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

/// Coding agent integration target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AgentTarget {
    /// Claude Code
    Claude,
    /// OpenAI Codex CLI
    Codex,
    /// Antigravity (`agy`)
    Agy,
    /// Gemini CLI
    Gemini,
    /// Cursor
    Cursor,
}

/// Coding agent scope for commands that can target one or all agents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AgentScope {
    /// Claude Code
    Claude,
    /// OpenAI Codex CLI
    Codex,
    /// Antigravity (`agy`)
    Agy,
    /// Gemini CLI
    Gemini,
    /// Cursor
    Cursor,
    /// All supported agents (Claude Code, Codex, agy, Gemini CLI, and Cursor)
    All,
}

impl AgentScope {
    pub fn targets(self) -> &'static [AgentTarget] {
        match self {
            Self::Claude => &[AgentTarget::Claude],
            Self::Codex => &[AgentTarget::Codex],
            Self::Agy => &[AgentTarget::Agy],
            Self::Gemini => &[AgentTarget::Gemini],
            Self::Cursor => &[AgentTarget::Cursor],
            Self::All => &[
                AgentTarget::Claude,
                AgentTarget::Codex,
                AgentTarget::Agy,
                AgentTarget::Gemini,
                AgentTarget::Cursor,
            ],
        }
    }
}

/// Minimum verdict severity that causes `diffguard scan --fail-on` to exit non-zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum FailOn {
    /// Exit non-zero if any action is asked about or blocked
    Ask,
    /// Exit non-zero only if any action is blocked
    Block,
}

/// Output format for `diffguard scan`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ScanFormat {
    /// Human-readable summary (default)
    Text,
    /// Single JSON report (equivalent to `--json`)
    Json,
    /// SARIF 2.1.0 report for code-scanning tools
    Sarif,
}

#[derive(Parser)]
#[command(name = "diffguard", version, about = "Catches common dangerous actions by coding agents")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Look for risky actions in past agent sessions. Changes nothing, sends nothing.
    Scan {
        /// Which agent's sessions to scan
        #[arg(long, value_enum, default_value_t = AgentScope::Claude)]
        agent: AgentScope,
        /// Overrides the mode in your rules file
        #[arg(long)]
        mode: Option<Mode>,
        /// Compare your current user rules with a complete proposed rules file
        #[arg(long, value_name = "FILE", conflicts_with = "mode")]
        compare: Option<PathBuf>,
        /// Show requested uploads linked to earlier copies of sensitive files
        #[arg(long, conflicts_with_all = ["compare", "mode"])]
        privacy: bool,
        /// Emit a single JSON report
        #[arg(long, conflicts_with = "format")]
        json: bool,
        /// Output format (text, json, or sarif)
        #[arg(long, value_enum, conflicts_with = "json")]
        format: Option<ScanFormat>,
        /// Where the sessions are [default depends on --agent]
        #[arg(long)]
        path: Option<PathBuf>,
        /// Examples to show for each kind of risk
        #[arg(long, default_value_t = 3)]
        examples: usize,
        /// Exit non-zero if any finding meets or exceeds this severity (ask or block)
        #[arg(long, value_enum, conflicts_with_all = ["compare", "privacy"])]
        fail_on: Option<FailOn>,
    },
    /// Validate user rules and/or project `.diffguard.toml` policy files
    Validate {
        /// Rules file to validate (defaults to user rules and `./.diffguard.toml` if present)
        path: Option<PathBuf>,
        /// Validate as a project `.diffguard.toml` policy (disallows `trust` and `[[allow]]`)
        #[arg(long)]
        project: bool,
        /// Emit a single JSON report
        #[arg(long)]
        json: bool,
    },
    /// Add and validate `[[allow]]` or `trust` entries in your user rules file
    Allow {
        /// Rule name for a new `[[allow]]` entry (e.g. `delete_outside`, `force_push`)
        #[arg(long)]
        rule: Option<String>,
        /// Resolved path glob(s) for `[[allow]]` (must start with `/` or `~/`)
        #[arg(long = "path", value_name = "GLOB")]
        paths: Vec<String>,
        /// Recognized command glob(s) for `[[allow]]`
        #[arg(long = "command", value_name = "GLOB")]
        commands: Vec<String>,
        /// Program name(s) to add to `trust` (silences `unseen_code` in strict mode)
        #[arg(long, value_name = "PROGRAM")]
        trust: Vec<String>,
        /// Validate and print the proposed rules without writing
        #[arg(long)]
        dry_run: bool,
        /// Preview how the proposed rules change past sessions (like `scan --compare`)
        #[arg(long)]
        preview: bool,
        /// Which agent's sessions to scan when `--preview` is set
        #[arg(long, value_enum, default_value_t = AgentScope::Claude)]
        agent: AgentScope,
        /// Session history path when `--preview` is set
        #[arg(long, value_name = "DIR")]
        history_path: Option<PathBuf>,
        /// Examples to show per change when `--preview` is set
        #[arg(long, default_value_t = 3)]
        examples: usize,
    },
    /// Show what an action would do and how each mode treats it. Doesn't run it.
    Explain {
        /// Shell command to analyze
        #[arg(
            required_unless_present_any = ["read", "write", "delete"],
            conflicts_with_all = ["read", "write", "delete"]
        )]
        command: Option<String>,
        /// Explain reading a file at this path
        #[arg(long, value_name = "PATH", conflicts_with_all = ["command", "write", "delete"])]
        read: Option<String>,
        /// Explain writing a file at this path
        #[arg(long, value_name = "PATH", conflicts_with_all = ["command", "read", "delete"])]
        write: Option<String>,
        /// Explain deleting a file at this path
        #[arg(long, value_name = "PATH", conflicts_with_all = ["command", "read", "write"])]
        delete: Option<String>,
        /// Treat `--delete` as recursive
        #[arg(long, requires = "delete")]
        recursive: bool,
        /// Emit a single JSON report
        #[arg(long)]
        json: bool,
    },
    /// Show open ports that an agent is responsible for
    Ports {
        /// Include ports no agent opened
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Connect to a coding agent, so risky actions are stopped before they run
    Init {
        /// Which agent to connect (claude, codex, agy, gemini, cursor, or all)
        #[arg(long, value_enum, default_value_t = AgentScope::Claude)]
        agent: AgentScope,
        /// Only for this project
        #[arg(long)]
        project: bool,
        /// Mode to write if you have no rules file yet
        #[arg(long, default_value = "balanced")]
        mode: Mode,
        /// Show what would change without changing it
        #[arg(long)]
        dry_run: bool,
    },
    /// Disconnect from a coding agent. Do this before deleting the program.
    Uninstall {
        /// Which agent to disconnect (claude, codex, agy, gemini, cursor, or all)
        #[arg(long, value_enum, default_value_t = AgentScope::Claude)]
        agent: AgentScope,
        /// Only for this project
        #[arg(long)]
        project: bool,
    },
    /// Check that the connection to your coding agents works
    Doctor {
        /// Check a specific agent (claude, codex, agy, gemini, cursor, or all)
        #[arg(long, value_enum)]
        agent: Option<AgentScope>,
        /// Emit a single JSON report
        #[arg(long)]
        json: bool,
    },
    /// Show what was recently asked about or blocked
    Log {
        #[arg(short, long, default_value_t = 20)]
        number: usize,
    },
    /// Wrap a stdio MCP server and guard its `tools/call` requests
    McpProxy {
        /// Optional server name used for MCP tool classification
        #[arg(long)]
        server: Option<String>,
        /// The MCP server command and arguments to wrap
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Judge one action, read as JSON from standard input. Agent hooks run this.
    #[command(hide = true)]
    Check {
        /// Which agent invoked this hook (auto-detected if omitted)
        #[arg(long, value_enum)]
        agent: Option<AgentTarget>,
    },
}

pub fn run() -> ExitCode {
    let result = match Cli::parse().command {
        // Has its own error handling, because for it an error must block.
        Command::Check { agent } => return check::run(agent),
        Command::Scan { agent, mode, path, examples, compare, privacy, json, format, fail_on } => {
            let format = format.unwrap_or(if json { ScanFormat::Json } else { ScanFormat::Text });
            let opts = scan::ScanOptions {
                agent,
                mode,
                path,
                examples,
                compare,
                privacy,
                format,
                fail_on,
            };
            match scan::run(opts) {
                Ok(true) => Ok(()),
                Ok(false) => return ExitCode::FAILURE,
                Err(e) => Err(e),
            }
        }
        Command::Validate { path, project, json } => match validate::run(path, project, json) {
            Ok(true) => Ok(()),
            Ok(false) => return ExitCode::FAILURE,
            Err(e) => Err(e),
        },
        Command::Allow {
            rule,
            paths,
            commands,
            trust,
            dry_run,
            preview,
            agent,
            history_path,
            examples,
        } => allow::run(allow::AllowOptions {
            rule,
            paths,
            commands,
            trust,
            dry_run,
            preview,
            agent,
            history_path,
            examples,
        }),
        Command::Explain { command, read, write, delete, recursive, json } => {
            explain::run(explain::ExplainOptions { command, read, write, delete, recursive, json })
        }
        Command::Ports { all, json } => ports::run(all, json),
        Command::Init { agent, project, mode, dry_run } => {
            setup::init(agent, project, mode, dry_run)
        }
        Command::Uninstall { agent, project } => setup::uninstall(agent, project),
        Command::Doctor { agent, json } => match setup::doctor(agent, json) {
            Ok(true) => Ok(()),
            Ok(false) => return ExitCode::FAILURE,
            Err(e) => Err(e),
        },
        Command::Log { number } => log::show(number),
        Command::McpProxy { server, command } => match mcp_proxy::run(server, command) {
            Ok(code) => return code,
            Err(e) => Err(e),
        },
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        // `diffguard scan | head` closing early is not a failure.
        Err(e)
            if e.downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe) =>
        {
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("diffguard: {e}");
            ExitCode::FAILURE
        }
    }
}

fn home() -> Result<String> {
    #[cfg(windows)]
    let home =
        env::var("HOME").or_else(|_| env::var("USERPROFILE")).map_err(|_| "HOME is not set")?;
    #[cfg(not(windows))]
    let home = env::var("HOME").map_err(|_| "HOME is not set")?;
    if !Path::new(&home).is_absolute() {
        return Err("HOME is not an absolute path".into());
    }
    Ok(home)
}

fn rules_path(home: &str) -> PathBuf {
    Path::new(home).join(".config/diffguard/rules.toml")
}

/// The user's rules, tightened by the project's `.diffguard.toml` if given.
fn load_rules(home: &str, project: Option<&str>) -> Result<Rules> {
    let path = rules_path(home);
    let mut rules = match read_policy_file(&path)? {
        Some(text) => Rules::parse(&text, home).map_err(|e| format!("{}: {e}", path.display()))?,
        None => Rules::default(),
    };
    if let Some(project) = project {
        let path = Path::new(project).join(".diffguard.toml");
        if let Some(text) = read_policy_file(&path)? {
            rules.tighten(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        }
    }
    Ok(rules)
}

/// Read a policy file if it genuinely does not exist (`Ok(None)`).
/// Refuses dangling symlinks and non-regular files (such as FIFOs or directories)
/// before opening, so a hostile `.diffguard.toml` cannot hang or silently bypass policy.
fn read_policy_file(path: &Path) -> Result<Option<String>> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display()).into()),
    }
    let meta = fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{}: policy path must be a regular file", path.display()).into());
    }
    fs::read_to_string(path).map(Some).map_err(|e| format!("{}: {e}", path.display()).into())
}

/// Walk up from `cwd` to find the nearest project root carrying `.diffguard.toml` or `.git`.
fn find_project_root(cwd: &str) -> String {
    let start = Path::new(cwd);
    if !start.is_absolute() {
        return cwd.to_string();
    }
    for ancestor in start.ancestors() {
        if fs::symlink_metadata(ancestor.join(".diffguard.toml")).is_ok()
            || fs::symlink_metadata(ancestor.join(".git")).is_ok()
        {
            return ancestor.to_string_lossy().into_owned();
        }
    }
    cwd.to_string()
}

fn read_if_exists(path: &Path) -> Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display()).into()),
    }
}

/// A script's text, if it is an ordinary file of sensible size.
fn read_script(path: &str) -> Option<String> {
    const MAX: u64 = 256 * 1024;
    #[cfg(windows)]
    let path = {
        let b = path.as_bytes();
        if b.len() >= 4
            && b[0] == b'/'
            && b[1].is_ascii_alphabetic()
            && b[2] == b':'
            && (b[3] == b'/' || b[3] == b'\\')
        {
            &path[1..]
        } else {
            path
        }
    };
    // Checked first, because opening a pipe or device could hang.
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX {
        return None;
    }
    fs::read_to_string(path).ok()
}

fn live_context(cwd: &str, project: &str, home: &str) -> Context<'static> {
    let mut ctx = Context::new(cwd, project, home);
    ctx.worktrees = worktrees::find(Path::new(project));
    ctx.read_script = &read_script;
    ctx
}

fn word(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Silent => "silent",
        Verdict::Ask => "ask",
        Verdict::Block => "block",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn agent_scope_targets_and_verdict_words() {
        assert_eq!(AgentScope::Claude.targets(), &[AgentTarget::Claude]);
        assert_eq!(AgentScope::Codex.targets(), &[AgentTarget::Codex]);
        assert_eq!(AgentScope::Agy.targets(), &[AgentTarget::Agy]);
        assert_eq!(AgentScope::Gemini.targets(), &[AgentTarget::Gemini]);
        assert_eq!(AgentScope::Cursor.targets(), &[AgentTarget::Cursor]);
        assert_eq!(
            AgentScope::All.targets(),
            &[
                AgentTarget::Claude,
                AgentTarget::Codex,
                AgentTarget::Agy,
                AgentTarget::Gemini,
                AgentTarget::Cursor,
            ]
        );
        assert_eq!(word(Verdict::Silent), "silent");
        assert_eq!(word(Verdict::Ask), "ask");
        assert_eq!(word(Verdict::Block), "block");
    }

    #[test]
    fn cli_parses_all_subcommands() {
        assert!(matches!(
            Cli::try_parse_from([
                "diffguard",
                "scan",
                "--agent",
                "all",
                "--json",
                "--fail-on",
                "block"
            ])
            .unwrap()
            .command,
            Command::Scan { agent: AgentScope::All, json: true, fail_on: Some(FailOn::Block), .. }
        ));
        assert!(matches!(
            Cli::try_parse_from(["diffguard", "scan", "--format", "sarif"]).unwrap().command,
            Command::Scan { format: Some(ScanFormat::Sarif), json: false, .. }
        ));
        assert!(matches!(
            Cli::try_parse_from(["diffguard", "validate", ".diffguard.toml", "--json"])
                .unwrap()
                .command,
            Command::Validate { path: Some(_), project: false, json: true }
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "diffguard",
                "allow",
                "--rule",
                "delete_outside",
                "--path",
                "~/.cache/**",
                "--trust",
                "cargo",
                "--preview",
                "--dry-run"
            ])
            .unwrap()
            .command,
            Command::Allow { rule: Some(_), dry_run: true, preview: true, .. }
        ));
        assert!(matches!(
            Cli::try_parse_from(["diffguard", "explain", "rm -rf /", "--json"]).unwrap().command,
            Command::Explain { command: Some(_), json: true, .. }
        ));
        assert!(matches!(
            Cli::try_parse_from(["diffguard", "explain", "--read", ".env"]).unwrap().command,
            Command::Explain { read: Some(_), command: None, .. }
        ));
        assert!(matches!(
            Cli::try_parse_from(["diffguard", "explain", "--write", "/etc/passwd"])
                .unwrap()
                .command,
            Command::Explain { write: Some(_), command: None, .. }
        ));
        assert!(matches!(
            Cli::try_parse_from(["diffguard", "explain", "--delete", "/tmp/a"]).unwrap().command,
            Command::Explain { delete: Some(_), command: None, .. }
        ));
        assert!(matches!(
            Cli::try_parse_from(["diffguard", "ports", "--all", "--json"]).unwrap().command,
            Command::Ports { all: true, json: true }
        ));
        assert!(matches!(
            Cli::try_parse_from(["diffguard", "init", "--agent", "codex", "--dry-run"])
                .unwrap()
                .command,
            Command::Init { agent: AgentScope::Codex, dry_run: true, .. }
        ));
        assert!(matches!(
            Cli::try_parse_from(["diffguard", "uninstall", "--project"]).unwrap().command,
            Command::Uninstall { project: true, .. }
        ));
        assert!(matches!(
            Cli::try_parse_from(["diffguard", "doctor", "--json"]).unwrap().command,
            Command::Doctor { json: true, .. }
        ));
        assert!(matches!(
            Cli::try_parse_from(["diffguard", "log", "-n", "5"]).unwrap().command,
            Command::Log { number: 5 }
        ));
        assert!(matches!(
            Cli::try_parse_from(["diffguard", "check", "--agent", "agy"]).unwrap().command,
            Command::Check { agent: Some(AgentTarget::Agy) }
        ));
        assert!(matches!(
            Cli::try_parse_from([
                "diffguard",
                "mcp-proxy",
                "--server",
                "fs",
                "--",
                "npx",
                "server"
            ])
            .unwrap()
            .command,
            Command::McpProxy { server: Some(_), .. }
        ));
    }

    #[test]
    fn load_rules_read_if_exists_and_read_script() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().to_str().unwrap();
        let proj = tmp.path().join("proj");
        fs::create_dir_all(&proj).unwrap();

        // Missing files yield default rules and None.
        assert_eq!(load_rules(home, Some(proj.to_str().unwrap())).unwrap().mode(), Mode::Balanced);
        assert!(read_if_exists(&tmp.path().join("missing")).unwrap().is_none());
        assert!(read_policy_file(&tmp.path().join("missing")).unwrap().is_none());
        // Reading a directory or traversing through a regular file returns an error.
        assert!(read_if_exists(&proj).is_err());
        assert!(read_policy_file(&proj).is_err());
        let plain_file = proj.join("not-a-dir");
        fs::write(&plain_file, "x").unwrap();
        assert!(read_policy_file(&plain_file.join(".diffguard.toml")).is_err());

        // find_project_root walks up to .diffguard.toml or .git.
        let sub = proj.join("a/b");
        fs::create_dir_all(&sub).unwrap();
        assert_eq!(find_project_root(sub.to_str().unwrap()), sub.to_str().unwrap());
        assert_eq!(find_project_root("relative/path"), "relative/path");
        fs::write(proj.join(".diffguard.toml"), "mode = \"strict\"\n").unwrap();
        assert_eq!(find_project_root(sub.to_str().unwrap()), proj.to_str().unwrap());
        fs::remove_file(proj.join(".diffguard.toml")).unwrap();
        fs::create_dir_all(proj.join(".git")).unwrap();
        assert_eq!(find_project_root(sub.to_str().unwrap()), proj.to_str().unwrap());

        // User rules + project tightening.
        let user_rules = rules_path(home);
        fs::create_dir_all(user_rules.parent().unwrap()).unwrap();
        fs::write(&user_rules, "mode = \"quiet\"\n").unwrap();
        fs::write(proj.join(".diffguard.toml"), "mode = \"strict\"\n").unwrap();
        let rules = load_rules(home, Some(proj.to_str().unwrap())).unwrap();
        assert_eq!(rules.mode(), Mode::Quiet);
        assert_eq!(
            rules.verdict(&diffguard::Effect::new(diffguard::Kind::UnseenCode, "cargo")),
            Verdict::Ask
        );

        // read_script reads small files, skips directories and oversized files.
        let script = proj.join("run.sh");
        fs::write(&script, "echo hi").unwrap();
        assert_eq!(read_script(script.to_str().unwrap()).as_deref(), Some("echo hi"));
        assert_eq!(read_script(proj.to_str().unwrap()), None);
        let big = proj.join("big.sh");
        fs::write(&big, vec![b'a'; 256 * 1024 + 1]).unwrap();
        assert_eq!(read_script(big.to_str().unwrap()), None);

        let ctx = live_context(proj.to_str().unwrap(), proj.to_str().unwrap(), home);
        assert_eq!((ctx.read_script)(script.to_str().unwrap()).as_deref(), Some("echo hi"));
    }
}
