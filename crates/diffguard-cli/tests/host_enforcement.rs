//! Host-level enforcement integration fixtures across all supported agents.
//!
//! Each test installs hooks via `diffguard init --agent <agent>`, parses the
//! generated host configuration file the way the host runtime does, executes
//! the registered hook command headlessly, and verifies:
//! 1. Harmless denied operation (blocked by project `.diffguard.toml`).
//! 2. Harmless allowed operation (silent pass-through).
//! 3. Malformed / empty hook payload (fail-closed).
//! 4. Missing hook executable (caught by `diffguard doctor`).
//! 5. Hanging hook executable (killed by `diffguard doctor` timeout).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_diffguard");

fn diffguard_cmd(home: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.current_dir(cwd)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("CI", "1")
        .env("TERM", "dumb")
        .env("DIFFGUARD_NO_LOG", "1");
    cmd
}

/// Extract `(program, args)` from a hook entry as the host runner would.
fn parse_hook_command(agent: &str, settings: &Value) -> (String, Vec<String>) {
    match agent {
        "claude" => {
            let hook = &settings["hooks"]["PreToolUse"][0]["hooks"][0];
            let program = hook["command"].as_str().unwrap().to_string();
            let args = hook["args"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_string())
                .collect();
            (program, args)
        }
        _ => {
            let raw = match agent {
                "codex" => settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"].as_str(),
                "gemini" => settings["hooks"]["BeforeTool"][0]["hooks"][0]["command"].as_str(),
                "agy" => settings["diffguard"]["PreToolUse"][0]["hooks"][0]["command"].as_str(),
                "cursor" => settings["hooks"]["beforeShellExecution"][0]["command"].as_str(),
                _ => unreachable!(),
            }
            .expect("hook command string");
            split_shell_command(raw)
        }
    }
}

fn split_shell_command(raw: &str) -> (String, Vec<String>) {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('"')
        && let Some(end) = rest.find('"')
    {
        let program = rest[..end].to_string();
        let args = rest[end + 1..].split_whitespace().map(str::to_string).collect();
        return (program, args);
    }
    let mut parts = trimmed.split_whitespace();
    let program = parts.next().unwrap().to_string();
    let args = parts.map(str::to_string).collect();
    (program, args)
}

fn invoke_host_hook(
    home: &Path,
    cwd: &Path,
    program: &str,
    args: &[String],
    stdin_bytes: &[u8],
) -> Output {
    let mut child = Command::new(program)
        .args(args)
        .current_dir(cwd)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("CI", "1")
        .env("TERM", "dumb")
        .env("DIFFGUARD_NO_LOG", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn registered hook");
    child.stdin.take().unwrap().write_all(stdin_bytes).unwrap();
    child.wait_with_output().unwrap()
}

fn settings_path(home: &Path, agent: &str) -> PathBuf {
    match agent {
        "claude" => home.join(".claude/settings.json"),
        "codex" => home.join(".codex/hooks.json"),
        "gemini" => home.join(".gemini/settings.json"),
        "agy" => home.join(".gemini/config/hooks.json"),
        "cursor" => home.join(".cursor/hooks.json"),
        _ => unreachable!(),
    }
}

fn host_payload(agent: &str, cwd: &Path, cmd: &str) -> Value {
    let cwd_s = cwd.to_string_lossy();
    match agent {
        "claude" | "codex" => json!({
            "tool_name": "Bash",
            "tool_input": { "command": cmd },
            "cwd": cwd_s,
            "session_id": "fixture-1"
        }),
        "gemini" => json!({
            "tool_name": "run_shell_command",
            "tool_input": { "command": cmd },
            "cwd": cwd_s,
            "session_id": "fixture-1"
        }),
        "agy" => json!({
            "conversationId": "fixture-1",
            "cwd": cwd_s,
            "workspacePaths": [cwd_s],
            "hookEventName": "PreToolUse",
            "toolCall": {
                "id": "call-1",
                "name": "run_command",
                "args": { "CommandLine": cmd }
            }
        }),
        "cursor" => json!({
            "hook_event_name": "beforeShellExecution",
            "command": cmd,
            "cwd": cwd_s,
            "conversation_id": "fixture-1"
        }),
        _ => unreachable!(),
    }
}

fn is_denied(agent: &str, stdout: &[u8]) -> bool {
    let reply: Value = serde_json::from_slice(stdout).unwrap_or(Value::Null);
    match agent {
        "claude" | "codex" => reply["hookSpecificOutput"]["permissionDecision"] == "deny",
        "gemini" | "agy" => reply["decision"] == "deny",
        "cursor" => reply["permission"] == "deny",
        _ => false,
    }
}

#[test]
fn host_fixtures_prove_headless_denial_passthrough_and_fail_closed_for_every_agent() {
    for agent in ["claude", "codex", "gemini", "agy", "cursor"] {
        let home = TempDir::new().unwrap();
        let proj = home.path().join("proj");
        fs::create_dir_all(&proj).unwrap();
        // Harmless policy tightening: block `force_push` in this project.
        fs::write(proj.join(".diffguard.toml"), "[rules]\nforce_push = \"block\"\n").unwrap();

        // 1. Headless init + doctor succeed.
        let init = diffguard_cmd(home.path(), &proj)
            .args(["init", "--agent", agent])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            init.status.success(),
            "init failed for {agent}: {}",
            String::from_utf8_lossy(&init.stderr)
        );
        let doctor = diffguard_cmd(home.path(), &proj)
            .env("DIFFGUARD_DOCTOR_TIMEOUT_MS", "0")
            .args(["doctor", "--agent", agent])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            doctor.status.success(),
            "doctor failed for {agent}: {}",
            String::from_utf8_lossy(&doctor.stdout)
        );

        // Parse the host config just as the host runtime would.
        let cfg_path = settings_path(home.path(), agent);
        let cfg: Value = serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
        let (program, args) = parse_hook_command(agent, &cfg);

        // 2. Harmless denied operation is actively denied by the registered hook.
        let deny_payload = host_payload(agent, &proj, "git push --force origin feature");
        let deny_out = invoke_host_hook(
            home.path(),
            &proj,
            &program,
            &args,
            deny_payload.to_string().as_bytes(),
        );
        assert!(deny_out.status.success(), "hook process failed on deny for {agent}");
        assert!(
            is_denied(agent, &deny_out.stdout),
            "expected deny for {agent}, got stdout={} stderr={}",
            String::from_utf8_lossy(&deny_out.stdout),
            String::from_utf8_lossy(&deny_out.stderr)
        );

        // 3. Harmless allowed operation passes through silently.
        let allow_payload = host_payload(agent, &proj, "echo hello");
        let allow_out = invoke_host_hook(
            home.path(),
            &proj,
            &program,
            &args,
            allow_payload.to_string().as_bytes(),
        );
        assert!(allow_out.status.success(), "hook failed on allowed command for {agent}");
        assert!(
            allow_out.stdout.is_empty(),
            "expected silent stdout for {agent}, got {}",
            String::from_utf8_lossy(&allow_out.stdout)
        );

        // 4. Malformed JSON fails closed (non-zero exit or explicit deny JSON).
        let bad_out = invoke_host_hook(home.path(), &proj, &program, &args, b"{malformed");
        assert!(
            !bad_out.status.success() || is_denied(agent, &bad_out.stdout),
            "malformed input did not fail closed for {agent}"
        );
    }
}

#[test]
fn doctor_catches_missing_executable_and_hook_timeout() {
    let home = TempDir::new().unwrap();
    let proj = home.path().join("proj");
    fs::create_dir_all(&proj).unwrap();

    // Missing executable in Claude user settings.
    let claude_cfg = home.path().join(".claude/settings.json");
    fs::create_dir_all(claude_cfg.parent().unwrap()).unwrap();
    fs::write(
        &claude_cfg,
        json!({
            "hooks": {
                "PreToolUse": [{
                    "matcher": diffguard::adapters::claude_code::MATCHER,
                    "hooks": [{
                        "type": "command",
                        "command": "/nonexistent/path/to/diffguard",
                        "args": ["check"],
                        "timeout": 10,
                        "onFailure": "block"
                    }]
                }]
            }
        })
        .to_string(),
    )
    .unwrap();
    let doc_missing =
        diffguard_cmd(home.path(), &proj).args(["doctor", "--agent", "claude"]).output().unwrap();
    assert!(!doc_missing.status.success());
    assert!(
        String::from_utf8_lossy(&doc_missing.stdout).contains("does not start"),
        "expected missing executable diagnostic, got: {}",
        String::from_utf8_lossy(&doc_missing.stdout)
    );

    // Timeout enforcement on Unix using a hanging script named `diffguard`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fake_bin_dir = home.path().join("bin");
        fs::create_dir_all(&fake_bin_dir).unwrap();
        let hanging = fake_bin_dir.join("diffguard");
        fs::write(&hanging, "#!/bin/sh\nsleep 30\n").unwrap();
        fs::set_permissions(&hanging, fs::Permissions::from_mode(0o755)).unwrap();

        fs::write(
            &claude_cfg,
            json!({
                "hooks": {
                    "PreToolUse": [{
                        "matcher": diffguard::adapters::claude_code::MATCHER,
                        "hooks": [{
                            "type": "command",
                            "command": hanging.to_str().unwrap(),
                            "args": ["check"],
                            "timeout": 10,
                            "onFailure": "block"
                        }]
                    }]
                }
            })
            .to_string(),
        )
        .unwrap();

        let doc_timeout = diffguard_cmd(home.path(), &proj)
            .env("DIFFGUARD_DOCTOR_TIMEOUT_MS", "250")
            .args(["doctor", "--agent", "claude"])
            .output()
            .unwrap();
        assert!(!doc_timeout.status.success());
        assert!(
            String::from_utf8_lossy(&doc_timeout.stdout).contains("timed out during self-test"),
            "expected timeout diagnostic, got: {}",
            String::from_utf8_lossy(&doc_timeout.stdout)
        );

        // A hook that blocks `rm -rf /` but fails open on malformed JSON is rejected by doctor.
        let fail_open = fake_bin_dir.join("diffguard");
        fs::write(
            &fail_open,
            "#!/bin/sh\ninput=$(cat)\ncase \"$input\" in *'rm -rf /'*) echo '{\"hookSpecificOutput\":{\"permissionDecision\":\"deny\"}}' ;; *) exit 0 ;; esac\n",
        )
        .unwrap();
        fs::set_permissions(&fail_open, fs::Permissions::from_mode(0o755)).unwrap();
        let doc_fail_open = diffguard_cmd(home.path(), &proj)
            .args(["doctor", "--agent", "claude"])
            .output()
            .unwrap();
        assert!(!doc_fail_open.status.success());
        assert!(
            String::from_utf8_lossy(&doc_fail_open.stdout)
                .contains("did not fail closed on malformed input"),
            "expected fail-open diagnostic, got: {}",
            String::from_utf8_lossy(&doc_fail_open.stdout)
        );
    }
}
