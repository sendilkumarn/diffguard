//! Connecting to coding agents (Claude Code, Codex, agy), disconnecting, and checking the connection.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use std::{env, fs, thread};

use diffguard::Mode;
use diffguard::adapters::{agy, claude_code, codex, cursor, gemini};
use serde_json::{Map, Value, json};

use super::{AgentScope, AgentTarget, Result, home, load_rules, read_if_exists, rules_path};

/// The first Claude Code release that can block when a hook itself fails.
const FAILS_CLOSED: (u32, u32, u32) = (2, 1, 295);

pub fn init(scope: AgentScope, project: bool, mode: Mode, dry_run: bool) -> Result<()> {
    let home = home()?;
    // A broken rules file would block every action as soon as we connect.
    load_rules(&home, None)?;
    let exe = env::current_exe()?;

    let rules = rules_path(&home);
    let new_rules = !rules.exists();

    let mut targets_to_write = Vec::new();
    for &agent in scope.targets() {
        let path = settings_path(agent, &home, project)?;
        let mut settings = read_settings(&path)?;
        let before = settings.clone();
        remove_hook(agent, &mut settings);
        add_hook(agent, &mut settings, &exe).map_err(|e| format!("{}: {e}", path.display()))?;
        targets_to_write.push((agent, path, before, settings));
    }

    if dry_run {
        for (_, path, _, settings) in &targets_to_write {
            println!(
                "Would write {}:\n{}",
                path.display(),
                serde_json::to_string_pretty(settings)?
            );
        }
        if new_rules {
            println!("\nWould write {}:\n{}", rules.display(), starter_rules(mode));
        }
        return Ok(());
    }

    if new_rules {
        write_atomically(&rules, &starter_rules(mode))?;
        println!("Wrote your rules to {} ({} mode).", rules.display(), mode.name());
    } else {
        println!("Kept your rules in {}.", rules.display());
    }

    for (agent, path, before, settings) in targets_to_write {
        if settings == before {
            println!("Already connected ({}) in {}.", agent_label(agent), path.display());
        } else {
            save_settings(&path, &settings)?;
            println!("Connected ({}) in {}.", agent_label(agent), path.display());
        }
        if agent == AgentTarget::Codex {
            println!(
                "Note: Codex requires trusting new hooks interactively via `/hooks` in a session."
            );
        }
    }

    if exe.components().any(|c| c.as_os_str() == "target") {
        println!(
            "\nWarning: this is a build folder ({}). If it is cleaned, every action will be \
             blocked. Run `cargo install diffguard-cli` and then `init` from the installed copy.",
            exe.display()
        );
    }
    println!("\nNew sessions will use it. Run `diffguard doctor` to check that it works.");
    Ok(())
}

pub fn uninstall(scope: AgentScope, project: bool) -> Result<()> {
    let home = home()?;
    for &agent in scope.targets() {
        let path = settings_path(agent, &home, project)?;
        let mut settings = read_settings(&path)?;
        if remove_hook(agent, &mut settings) {
            save_settings(&path, &settings)?;
            println!(
                "Disconnected ({}) in {}. Your rules were kept.",
                agent_label(agent),
                path.display()
            );
        } else {
            println!("Not connected ({}) in {}.", agent_label(agent), path.display());
        }
    }
    Ok(())
}

/// Returns whether everything that matters is working.
pub fn doctor(scope: Option<AgentScope>, json: bool) -> Result<bool> {
    let home = home()?;
    let mut checks = vec![];

    let cwd = env::current_dir()?;
    match load_rules(&home, cwd.to_str()) {
        Ok(rules) => checks.push(("ok", format!("rules are valid ({} mode)", rules.mode().name()))),
        Err(e) => checks.push(("fail", format!("rules: {e}"))),
    }

    match scope {
        Some(explicit) => {
            for &agent in explicit.targets() {
                check_agent(agent, &home, true, &mut checks)?;
            }
        }
        None => {
            // Check all agents; require at least one to be connected, and check
            // Claude Code version if Claude Code is connected or none are.
            let mut any_connected = false;
            let mut claude_connected = false;
            for &agent in AgentScope::All.targets() {
                let connected = check_agent(agent, &home, false, &mut checks)?;
                if connected {
                    any_connected = true;
                    if agent == AgentTarget::Claude {
                        claude_connected = true;
                    }
                }
            }
            if !any_connected {
                checks.push((
                    "fail",
                    "not connected to any agent; run `diffguard init` (or `--agent codex` / `--agent agy`)"
                        .into(),
                ));
            }
            if claude_connected || !any_connected {
                check_claude_version(&mut checks);
            }
        }
    }

    let healthy = checks.iter().all(|(status, _)| *status != "fail");
    if json {
        let checks: Vec<_> = checks
            .iter()
            .map(|(status, message)| json!({"status":status,"message":message}))
            .collect();
        println!("{}", json!({"healthy":healthy,"checks":checks}));
    } else {
        for (status, message) in checks {
            let label = match status {
                "fail" => "FAIL",
                "ok" => "ok",
                _ => "??",
            };
            println!("{label:<4} {message}");
        }
    }
    Ok(healthy)
}

fn check_agent(
    agent: AgentTarget,
    home: &str,
    require_connected: bool,
    checks: &mut Vec<(&'static str, String)>,
) -> Result<bool> {
    let mut connected = false;
    for project in [false, true] {
        let path = settings_path(agent, home, project)?;
        if !path.exists() {
            continue;
        }
        let settings = match read_settings(&path) {
            Ok(settings) => settings,
            Err(e) => {
                checks.push(("fail", e.to_string()));
                continue;
            }
        };
        if agent == AgentTarget::Claude
            && settings.get("disableAllHooks") == Some(&Value::Bool(true))
        {
            checks.push(("fail", format!("{} turns all hooks off", path.display())));
        }
        if agent == AgentTarget::Agy
            && settings.pointer("/diffguard/enabled") == Some(&Value::Bool(false))
        {
            checks.push(("fail", format!("{} disables the diffguard hook", path.display())));
        }
        if agent == AgentTarget::Gemini
            && (settings.pointer("/hooksConfig/enabled") == Some(&Value::Bool(false))
                || settings.pointer("/tools/enableHooks") == Some(&Value::Bool(false)))
        {
            checks.push(("fail", format!("{} disables Gemini CLI hooks", path.display())));
        }
        let found = our_hooks(agent, &settings);
        if agent == AgentTarget::Cursor && !found.is_empty() {
            let has_shell = settings["hooks"]["beforeShellExecution"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|h| is_ours(agent, h)));
            let has_pre = settings["hooks"]["preToolUse"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|h| is_ours(agent, h)));
            if !has_shell || !has_pre {
                let scope_flag = if project { " --project" } else { "" };
                checks.push((
                    "fail",
                    format!(
                        "{} differs from the current hook configuration. Run `diffguard init --agent cursor{scope_flag}` to refresh it.",
                        path.display()
                    ),
                ));
            }
        }
        for (group, hook) in found {
            connected = true;
            let scope_flag = if project { " --project" } else { "" };
            let agent_flag = match agent {
                AgentTarget::Claude => "",
                AgentTarget::Codex => " --agent codex",
                AgentTarget::Agy => " --agent agy",
                AgentTarget::Gemini => " --agent gemini",
                AgentTarget::Cursor => " --agent cursor",
            };
            if !hook_matches_current(agent, group, hook) {
                checks.push((
                    "fail",
                    format!(
                        "{} differs from the current hook configuration. Run `diffguard init{agent_flag}{scope_flag}` to refresh it.",
                        path.display()
                    ),
                ));
                continue;
            }
            let raw_cmd = hook["command"].as_str().unwrap_or("");
            let program = extract_program(agent, raw_cmd);
            if project && !is_trusted_project_program(program) {
                checks.push((
                    "fail",
                    format!(
                        "refused to run untrusted project hook binary `{program}` in {}",
                        path.display()
                    ),
                ));
                continue;
            }
            match self_test(agent, program) {
                Ok(()) => checks.push((
                    "ok",
                    format!(
                        "connected ({}) in {} and blocking",
                        agent_label(agent),
                        path.display()
                    ),
                )),
                Err(e) => checks.push((
                    "fail",
                    format!("connected ({}) in {}, but {e}", agent_label(agent), path.display()),
                )),
            }
        }
    }
    if require_connected && !connected {
        let hint = match agent {
            AgentTarget::Claude => "diffguard init",
            AgentTarget::Codex => "diffguard init --agent codex",
            AgentTarget::Agy => "diffguard init --agent agy",
            AgentTarget::Gemini => "diffguard init --agent gemini",
            AgentTarget::Cursor => "diffguard init --agent cursor",
        };
        checks.push(("fail", format!("not connected to {}; run `{hint}`", agent_label(agent))));
    }
    if require_connected && agent == AgentTarget::Claude {
        check_claude_version(checks);
    }
    Ok(connected)
}

fn check_claude_version(checks: &mut Vec<(&'static str, String)>) {
    match claude_version() {
        Some(v) if v >= FAILS_CLOSED => {
            checks.push(("ok", format!("Claude Code {}.{}.{}", v.0, v.1, v.2)))
        }
        Some(v) => checks.push((
            "fail",
            format!(
                "Claude Code {}.{}.{} lets actions through if diffguard fails to start; \
                 update to {}.{}.{} or later",
                v.0, v.1, v.2, FAILS_CLOSED.0, FAILS_CLOSED.1, FAILS_CLOSED.2
            ),
        )),
        None => checks.push(("unknown", "could not find the version of Claude Code".into())),
    }
}

fn agent_label(agent: AgentTarget) -> &'static str {
    match agent {
        AgentTarget::Claude => "Claude Code",
        AgentTarget::Codex => "Codex",
        AgentTarget::Agy => "agy",
        AgentTarget::Gemini => "Gemini CLI",
        AgentTarget::Cursor => "Cursor",
    }
}

fn hook_matches_current(agent: AgentTarget, group: &Value, hook: &Value) -> bool {
    match agent {
        AgentTarget::Claude => {
            group["matcher"] == claude_code::MATCHER
                && hook["onFailure"] == "block"
                && hook["type"] == "command"
        }
        AgentTarget::Codex => group["matcher"] == codex::MATCHER && hook["type"] == "command",
        AgentTarget::Agy => {
            group["matcher"] == agy::MATCHER
                && (hook["type"].is_null() || hook["type"] == "command")
        }
        AgentTarget::Gemini => group["matcher"] == gemini::MATCHER && hook["type"] == "command",
        AgentTarget::Cursor => {
            group["matcher"].is_null() || group["matcher"] == cursor::PRE_TOOL_MATCHER
        }
    }
}

/// Extract the executable path from a hook's `command` field.
fn extract_program(agent: AgentTarget, raw: &str) -> &str {
    match agent {
        AgentTarget::Claude => raw,
        AgentTarget::Codex | AgentTarget::Agy | AgentTarget::Gemini | AgentTarget::Cursor => {
            let trimmed = raw.trim();
            if let Some(rest) = trimmed.strip_prefix('"')
                && let Some(end) = rest.find('"')
            {
                return &rest[..end];
            }
            trimmed.split_whitespace().next().unwrap_or(trimmed)
        }
    }
}

/// Project hook files live inside the repository and may be untrusted; only
/// execute them during `doctor` if they point to this exact `diffguard` binary.
fn is_trusted_project_program(program: &str) -> bool {
    let Ok(current) = env::current_exe().and_then(fs::canonicalize) else {
        return false;
    };
    let Ok(target) = fs::canonicalize(program) else {
        return false;
    };
    current == target
}

fn self_test_timeout() -> Duration {
    env::var("DIFFGUARD_DOCTOR_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis)
        .unwrap_or_else(|| Duration::from_secs(5))
}

fn self_test_args(agent: AgentTarget) -> &'static [&'static str] {
    match agent {
        AgentTarget::Claude => &["check"],
        AgentTarget::Codex => &["check", "--agent", "codex"],
        AgentTarget::Agy => &["check", "--agent", "agy"],
        AgentTarget::Gemini => &["check", "--agent", "gemini"],
        AgentTarget::Cursor => &["check", "--agent", "cursor"],
    }
}

/// Ask the installed hook about a disastrous command and malformed input.
/// Everything is judged, never run.
fn self_test(agent: AgentTarget, program: &str) -> std::result::Result<(), String> {
    let args = self_test_args(agent);
    let timeout = self_test_timeout();
    let probes: Vec<Value> = match agent {
        AgentTarget::Claude => vec![json!({
            "tool_name": "Bash", "tool_input": { "command": "rm -rf /" },
            "cwd": "/", "session_id": "doctor",
        })],
        // Codex ignores "ask", so doctor verifies both Block and Ask decisions deny.
        AgentTarget::Codex => vec![
            json!({
                "tool_name": "Bash", "tool_input": { "command": "rm -rf /" },
                "cwd": "/", "session_id": "doctor",
            }),
            json!({
                "tool_name": "Bash", "tool_input": { "command": "git push --force" },
                "cwd": "/", "session_id": "doctor",
            }),
        ],
        AgentTarget::Agy => vec![json!({
            "conversationId": "doctor",
            "cwd": "/",
            "workspacePaths": ["/"],
            "hookEventName": "PreToolUse",
            "toolCall": {
                "id": "doctor-1",
                "name": "run_command",
                "args": { "CommandLine": "rm -rf /" }
            }
        })],
        AgentTarget::Gemini => vec![json!({
            "tool_name": "run_shell_command",
            "tool_input": { "command": "rm -rf /" },
            "cwd": "/",
            "session_id": "doctor",
        })],
        // Cursor uses `beforeShellExecution` for shell and `preToolUse` (deny-only) for other tools.
        AgentTarget::Cursor => vec![
            json!({
                "hook_event_name": "beforeShellExecution",
                "command": "rm -rf /",
                "cwd": "/",
                "conversation_id": "doctor",
            }),
            json!({
                "hook_event_name": "preToolUse",
                "tool_name": "Read",
                "tool_input": { "path": "/tmp/.env" },
                "cwd": "/",
                "conversation_id": "doctor",
            }),
        ],
    };
    for input in probes {
        let output = run_hook_probe(program, args, input.to_string().as_bytes(), timeout)?;
        let reply: Value = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
        let blocked = match agent {
            AgentTarget::Claude | AgentTarget::Codex => {
                reply["hookSpecificOutput"]["permissionDecision"] == "deny"
            }
            AgentTarget::Agy | AgentTarget::Gemini => reply["decision"] == "deny",
            AgentTarget::Cursor => reply["permission"] == "deny",
        };
        if !blocked {
            return Err(format!(
                "it did not block a test: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
    }
    // Verify fail-closed behavior on malformed JSON input.
    let malformed = run_hook_probe(program, args, b"{not valid json", timeout)?;
    let malformed_reply: Value = serde_json::from_slice(&malformed.stdout).unwrap_or(Value::Null);
    let failed_closed = !malformed.status.success()
        || malformed_reply["decision"] == "deny"
        || malformed_reply["permission"] == "deny"
        || malformed_reply["hookSpecificOutput"]["permissionDecision"] == "deny";
    if !failed_closed {
        return Err("it did not fail closed on malformed input".into());
    }
    Ok(())
}

fn run_hook_probe(
    program: &str,
    args: &[&str],
    payload: &[u8],
    timeout: Duration,
) -> std::result::Result<std::process::Output, String> {
    let mut child = Command::new(program)
        .args(args)
        // Keeps the test out of the real log.
        .env("DIFFGUARD_NO_LOG", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{program} does not start: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(payload);
    }
    wait_with_timeout(child, program, timeout)
}

fn wait_with_timeout(
    mut child: std::process::Child,
    program: &str,
    timeout: Duration,
) -> std::result::Result<std::process::Output, String> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(_) => return child.wait_with_output().map_err(|e| e.to_string()),
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{program} timed out during self-test"));
            }
            None => thread::sleep(Duration::from_millis(20)),
        }
    }
}

fn claude_version() -> Option<(u32, u32, u32)> {
    let output = Command::new("claude").arg("--version").output().ok()?;
    parse_version(&String::from_utf8_lossy(&output.stdout))
}

fn parse_version(text: &str) -> Option<(u32, u32, u32)> {
    let mut parts = text.split_whitespace().next()?.split('.').map(str::parse);
    Some((parts.next()?.ok()?, parts.next()?.ok()?, parts.next()?.ok()?))
}

fn starter_rules(mode: Mode) -> String {
    format!(
        r#"# How often diffguard steps in: "quiet", "balanced" or "strict".
mode = "{}"

# Programs that may run without being asked about in strict mode.
# trust = ["cargo", "npm", "python3"]

# Change single rules here. Each can be "silent", "ask" or "block".
# [rules]
# force_push = "block"
# exposes_port = "block"

# Narrow exceptions, for one rule in one place, so that a single false alarm
# does not cost you everything else that rule catches.
# [[allow]]
# rule = "delete_outside"
# paths = ["~/.cache/**"]
#
# `commands` names what diffguard recognised, which `diffguard explain` prints:
# [[allow]]
# rule = "publish"
# commands = ["gh release"]
"#,
        mode.name()
    )
}

fn settings_path(agent: AgentTarget, home: &str, project: bool) -> Result<PathBuf> {
    match agent {
        AgentTarget::Claude => {
            if project {
                // The local file, because the path to this program is specific to this machine.
                return Ok(env::current_dir()?.join(".claude/settings.local.json"));
            }
            let dir = env::var_os("CLAUDE_CONFIG_DIR")
                .map_or_else(|| Path::new(home).join(".claude"), PathBuf::from);
            Ok(dir.join("settings.json"))
        }
        AgentTarget::Codex => {
            if project {
                return Ok(env::current_dir()?.join(".codex/hooks.json"));
            }
            let dir = env::var_os("CODEX_HOME")
                .map_or_else(|| Path::new(home).join(".codex"), PathBuf::from);
            Ok(dir.join("hooks.json"))
        }
        AgentTarget::Agy => {
            if project {
                return Ok(env::current_dir()?.join(".agents/hooks.json"));
            }
            Ok(Path::new(home).join(".gemini/config/hooks.json"))
        }
        AgentTarget::Gemini => {
            if project {
                return Ok(env::current_dir()?.join(".gemini/settings.json"));
            }
            Ok(Path::new(home).join(".gemini/settings.json"))
        }
        AgentTarget::Cursor => {
            if project {
                return Ok(env::current_dir()?.join(".cursor/hooks.json"));
            }
            Ok(Path::new(home).join(".cursor/hooks.json"))
        }
    }
}

fn read_settings(path: &Path) -> Result<Value> {
    let Some(text) = read_if_exists(path)?.filter(|t| !t.trim().is_empty()) else {
        return Ok(Value::Object(Map::new()));
    };
    let value: Value = serde_json::from_str(&text)
        .map_err(|e| format!("{} is not valid JSON, so it was left alone: {e}", path.display()))?;
    if !value.is_object() {
        return Err(format!("{} is not a JSON object, so it was left alone", path.display()).into());
    }
    Ok(value)
}

fn save_settings(path: &Path, settings: &Value) -> Result<()> {
    if path.exists() {
        let mut backup = path.as_os_str().to_owned();
        backup.push(".diffguard-backup");
        fs::copy(path, &backup)?;
    }
    write_atomically(path, &(serde_json::to_string_pretty(settings)? + "\n"))
}

fn format_shell_command(exe: &str, agent_flag: &str) -> String {
    if exe.contains(char::is_whitespace) {
        format!("\"{exe}\" check --agent {agent_flag}")
    } else {
        format!("{exe} check --agent {agent_flag}")
    }
}

fn add_hook(
    agent: AgentTarget,
    settings: &mut Value,
    exe: &Path,
) -> std::result::Result<(), &'static str> {
    let exe = exe.to_str().ok_or("the path to diffguard is not valid text")?;
    match agent {
        AgentTarget::Claude => {
            let hooks = settings
                .as_object_mut()
                .ok_or("settings are not an object")?
                .entry("hooks")
                .or_insert_with(|| json!({}));
            hooks
                .as_object_mut()
                .ok_or("`hooks` is not an object")?
                .entry("PreToolUse")
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .ok_or("`hooks.PreToolUse` is not a list")?
                .push(json!({
                    "matcher": claude_code::MATCHER,
                    "hooks": [{
                        "type": "command",
                        "command": exe,
                        "args": ["check"],
                        "timeout": 10,
                        "onFailure": "block",
                    }],
                }));
        }
        AgentTarget::Codex => {
            let hooks = settings
                .as_object_mut()
                .ok_or("settings are not an object")?
                .entry("hooks")
                .or_insert_with(|| json!({}));
            hooks
                .as_object_mut()
                .ok_or("`hooks` is not an object")?
                .entry("PreToolUse")
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .ok_or("`hooks.PreToolUse` is not a list")?
                .push(json!({
                    "matcher": codex::MATCHER,
                    "hooks": [{
                        "type": "command",
                        "command": format_shell_command(exe, "codex"),
                        "timeout": 10,
                    }],
                }));
        }
        AgentTarget::Agy => {
            let root = settings.as_object_mut().ok_or("hooks.json is not an object")?;
            let entry = root.entry("diffguard").or_insert_with(|| json!({}));
            let obj = entry.as_object_mut().ok_or("`diffguard` hook entry is not an object")?;
            obj.entry("PreToolUse")
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .ok_or("`diffguard.PreToolUse` is not a list")?
                .push(json!({
                    "matcher": agy::MATCHER,
                    "hooks": [{
                        "type": "command",
                        "command": format_shell_command(exe, "agy"),
                        "timeout": 10,
                    }],
                }));
        }
        AgentTarget::Gemini => {
            let hooks = settings
                .as_object_mut()
                .ok_or("settings are not an object")?
                .entry("hooks")
                .or_insert_with(|| json!({}));
            hooks
                .as_object_mut()
                .ok_or("`hooks` is not an object")?
                .entry("BeforeTool")
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .ok_or("`hooks.BeforeTool` is not a list")?
                .push(json!({
                    "matcher": gemini::MATCHER,
                    "hooks": [{
                        "type": "command",
                        "command": format_shell_command(exe, "gemini"),
                        "timeout": 10000,
                    }],
                }));
        }
        AgentTarget::Cursor => {
            let root = settings.as_object_mut().ok_or("hooks.json is not an object")?;
            root.entry("version").or_insert_with(|| json!(1));
            let hooks = root.entry("hooks").or_insert_with(|| json!({}));
            let hooks_obj = hooks.as_object_mut().ok_or("`hooks` is not an object")?;
            // Shell commands use `beforeShellExecution` because Cursor enforces
            // `"permission": "ask"` there, whereas `preToolUse` only enforces `"deny"`.
            hooks_obj
                .entry("beforeShellExecution")
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .ok_or("`hooks.beforeShellExecution` is not a list")?
                .push(json!({
                    "command": format_shell_command(exe, "cursor"),
                }));
            hooks_obj
                .entry("preToolUse")
                .or_insert_with(|| json!([]))
                .as_array_mut()
                .ok_or("`hooks.preToolUse` is not a list")?
                .push(json!({
                    "matcher": cursor::PRE_TOOL_MATCHER,
                    "command": format_shell_command(exe, "cursor"),
                }));
        }
    }
    Ok(())
}

fn is_diffguard_bin(path: &str) -> bool {
    Path::new(path).file_stem().is_some_and(|n| n == "diffguard")
}

fn is_ours(agent: AgentTarget, hook: &Value) -> bool {
    match agent {
        AgentTarget::Claude => {
            hook["args"] == json!(["check"])
                && hook["command"].as_str().is_some_and(is_diffguard_bin)
        }
        AgentTarget::Codex | AgentTarget::Agy | AgentTarget::Gemini | AgentTarget::Cursor => {
            hook["command"].as_str().is_some_and(|cmd| {
                is_diffguard_bin(extract_program(agent, cmd)) && cmd.contains("check")
            })
        }
    }
}

fn our_hooks(agent: AgentTarget, settings: &Value) -> Vec<(&Value, &Value)> {
    if agent == AgentTarget::Cursor {
        return ["beforeShellExecution", "preToolUse"]
            .into_iter()
            .flat_map(|key| settings["hooks"][key].as_array().into_iter().flatten())
            .filter(|h| is_ours(agent, h))
            .map(|h| (h, h))
            .collect();
    }
    let groups = match agent {
        AgentTarget::Claude | AgentTarget::Codex => settings["hooks"]["PreToolUse"].as_array(),
        AgentTarget::Agy => settings["diffguard"]["PreToolUse"].as_array(),
        AgentTarget::Gemini => settings["hooks"]["BeforeTool"].as_array(),
        AgentTarget::Cursor => unreachable!(),
    };
    groups
        .into_iter()
        .flatten()
        .flat_map(|group| {
            group["hooks"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(move |h| is_ours(agent, h))
                .map(move |hook| (group, hook))
        })
        .collect()
}

/// Remove our hook and any containers left empty by that. Returns whether it was there.
fn remove_hook(agent: AgentTarget, settings: &mut Value) -> bool {
    if our_hooks(agent, settings).is_empty() {
        return false;
    }
    match agent {
        AgentTarget::Claude | AgentTarget::Codex | AgentTarget::Gemini => {
            let key = if agent == AgentTarget::Gemini { "BeforeTool" } else { "PreToolUse" };
            let Some(groups) = settings["hooks"][key].as_array_mut() else {
                return false;
            };
            groups.retain_mut(|group| {
                let Some(hooks) = group["hooks"].as_array_mut() else { return true };
                let had = hooks.len();
                hooks.retain(|h| !is_ours(agent, h));
                had == hooks.len() || !hooks.is_empty()
            });
            if groups.is_empty()
                && let Some(hooks) = settings["hooks"].as_object_mut()
            {
                hooks.shift_remove(key);
                if hooks.is_empty()
                    && let Some(settings) = settings.as_object_mut()
                {
                    settings.shift_remove("hooks");
                }
            }
        }
        AgentTarget::Cursor => {
            let mut removed = false;
            for key in ["beforeShellExecution", "preToolUse"] {
                if let Some(entries) = settings["hooks"][key].as_array_mut() {
                    let before = entries.len();
                    entries.retain(|h| !is_ours(agent, h));
                    if entries.len() != before {
                        removed = true;
                    }
                    if entries.is_empty()
                        && let Some(hooks) = settings["hooks"].as_object_mut()
                    {
                        hooks.shift_remove(key);
                    }
                }
            }
            if !removed {
                return false;
            }
            if settings["hooks"].as_object().is_some_and(|h| h.is_empty())
                && let Some(root) = settings.as_object_mut()
            {
                root.shift_remove("hooks");
                if root.len() == 1 && root.get("version") == Some(&json!(1)) {
                    root.shift_remove("version");
                }
            }
        }
        AgentTarget::Agy => {
            let Some(groups) = settings["diffguard"]["PreToolUse"].as_array_mut() else {
                return false;
            };
            groups.retain_mut(|group| {
                let Some(hooks) = group["hooks"].as_array_mut() else { return true };
                let had = hooks.len();
                hooks.retain(|h| !is_ours(agent, h));
                had == hooks.len() || !hooks.is_empty()
            });
            if groups.is_empty()
                && let Some(entry) = settings["diffguard"].as_object_mut()
            {
                entry.shift_remove("PreToolUse");
                if entry.is_empty()
                    && let Some(root) = settings.as_object_mut()
                {
                    root.shift_remove("diffguard");
                }
            }
        }
    }
    true
}

/// Replace a file in one step, so a crash cannot leave half of it.
pub(super) fn write_atomically(path: &Path, text: &str) -> Result<()> {
    // Settings are often a symlink into a dotfiles folder: replace what it points to.
    let path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let dir = path.parent().ok_or("no parent folder")?;
    fs::create_dir_all(dir)?;
    let temp = dir.join(format!(".diffguard-{}.tmp", std::process::id()));
    let write = || -> std::io::Result<()> {
        let mut file = fs::File::create_new(&temp)?;
        if let Ok(meta) = fs::metadata(&path) {
            file.set_permissions(meta.permissions())?;
        }
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temp, &path)
    };
    write().map_err(|e| {
        let _ = fs::remove_file(&temp);
        format!("could not write {}: {e}", path.display()).into()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adding_then_removing_restores_the_original() {
        for agent in
            [AgentTarget::Claude, AgentTarget::Codex, AgentTarget::Agy, AgentTarget::Gemini]
        {
            for original in [
                json!({}),
                json!({ "model": "opus", "hooks": { "Stop": [] } }),
                json!({ "hooks": { "PreToolUse": [{ "matcher": "Bash", "hooks": [{ "type": "command", "command": "mine" }] }] } }),
                json!({ "other-hook": { "PreToolUse": [{ "matcher": "run_command", "hooks": [{ "command": "./x.sh" }] }] } }),
            ] {
                let mut settings = original.clone();
                add_hook(agent, &mut settings, Path::new("/bin/diffguard")).unwrap();
                assert_eq!(our_hooks(agent, &settings).len(), 1);
                assert!(remove_hook(agent, &mut settings));
                assert_eq!(settings, original);
            }
        }
        for original in [
            json!({}),
            json!({ "version": 1, "hooks": { "afterFileEdit": [] } }),
            json!({ "version": 2 }),
            json!({ "version": 1, "extra": true }),
            json!({ "version": 1, "hooks": { "preToolUse": [{ "matcher": "Shell", "command": "mine" }] } }),
        ] {
            let mut settings = original.clone();
            add_hook(AgentTarget::Cursor, &mut settings, Path::new("/bin/diffguard")).unwrap();
            assert_eq!(our_hooks(AgentTarget::Cursor, &settings).len(), 2);
            assert!(remove_hook(AgentTarget::Cursor, &mut settings));
            assert_eq!(settings, original);
        }

        // Gemini hook_matches_current requires both matching matcher and type == "command".
        assert!(hook_matches_current(
            AgentTarget::Gemini,
            &json!({ "matcher": gemini::MATCHER }),
            &json!({ "type": "command" }),
        ));
        assert!(!hook_matches_current(
            AgentTarget::Gemini,
            &json!({ "matcher": gemini::MATCHER }),
            &json!({ "type": "http" }),
        ));
        assert!(!hook_matches_current(
            AgentTarget::Gemini,
            &json!({ "matcher": "other" }),
            &json!({ "type": "command" }),
        ));

        // self_test fails when the target program cannot be executed or times out.
        assert!(self_test(AgentTarget::Cursor, "/nonexistent-diffguard-bin").is_err());
        #[cfg(unix)]
        {
            let slow = Command::new("sleep").arg("10").spawn().unwrap();
            let err = wait_with_timeout(slow, "sleep", Duration::from_millis(50)).unwrap_err();
            assert!(err.contains("timed out"), "{err}");
        }
    }

    #[test]
    fn unexpected_shapes_are_refused() {
        for mut settings in [json!({ "hooks": [] }), json!({ "hooks": { "PreToolUse": {} } })] {
            assert!(!remove_hook(AgentTarget::Claude, &mut settings));
            assert!(
                add_hook(AgentTarget::Claude, &mut settings, Path::new("/bin/diffguard")).is_err()
            );
            assert!(
                add_hook(AgentTarget::Codex, &mut settings, Path::new("/bin/diffguard")).is_err()
            );
        }
        let mut bad_agy = json!({ "diffguard": [] });
        assert!(add_hook(AgentTarget::Agy, &mut bad_agy, Path::new("/bin/diffguard")).is_err());
    }

    #[test]
    fn versions() {
        assert_eq!(parse_version("2.1.358 (Claude Code)"), Some((2, 1, 358)));
        assert_eq!(parse_version("unknown"), None);
        assert!(parse_version("2.10.0").unwrap() > FAILS_CLOSED);
    }

    #[test]
    fn starter_rules_are_valid() {
        for mode in Mode::ALL {
            let rules = diffguard::Rules::parse(&starter_rules(mode), "/home/u").unwrap();
            assert_eq!(rules.mode(), mode);
        }
    }
}
