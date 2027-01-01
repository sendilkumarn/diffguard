//! OpenAI Codex CLI: tool calls, hooks, and rollout history on disk.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::{Action, Verdict};

pub use super::{History, Recorded};

/// Tools we judge. Kept in one place so the hook and `scan` agree.
pub const TOOLS: &str =
    "Bash|shell|shell_command|exec_command|apply_patch|Write|Edit|MultiEdit|Read";

/// What the hook is registered for in Codex `hooks.json`.
pub const MATCHER: &str =
    "Bash|shell|shell_command|exec_command|apply_patch|Write|Edit|MultiEdit|Read|mcp__.*";

/// None if this is a tool we don't judge.
///
/// For multi-file `apply_patch` calls, prefer [`actions_from_tool`] so every
/// touched file is evaluated.
pub fn action_from_tool(name: &str, input: &Value) -> Option<Action> {
    actions_from_tool(name, input).into_iter().next()
}

/// Every action implied by a Codex tool call. Empty if we don't judge this tool.
pub fn actions_from_tool(name: &str, input: &Value) -> Vec<Action> {
    if name.starts_with("mcp__") {
        return super::mcp::action_from_tool(name, input).into_iter().collect();
    }
    if !TOOLS.split('|').any(|t| t == name) {
        return Vec::new();
    }
    if name == "apply_patch" {
        let actions = extract_patch_actions(input);
        return if actions.is_empty() {
            vec![Action::Unreadable { what: "apply_patch call we can't read".into() }]
        } else {
            actions
        };
    }
    let field = |key: &str| input.get(key).and_then(Value::as_str).map(str::to_string);
    let path_field = || field("file_path").or_else(|| field("path"));
    let action = match name {
        "Bash" | "shell" | "shell_command" | "exec_command" => {
            extract_command(input).map(|command| Action::Shell { command })
        }
        "Write" => path_field().map(|path| Action::WriteFile { path, content: field("content") }),
        "Edit" | "MultiEdit" => path_field().map(|path| Action::WriteFile { path, content: None }),
        "Read" => path_field().map(|path| Action::ReadFile { path }),
        _ => None,
    };
    vec![
        action.unwrap_or_else(|| Action::Unreadable { what: format!("{name} call we can't read") }),
    ]
}

fn extract_command(input: &Value) -> Option<String> {
    if let Some(s) = input.get("command").and_then(Value::as_str) {
        return Some(s.to_string());
    }
    if let Some(s) = input.get("cmd").and_then(Value::as_str) {
        return Some(s.to_string());
    }
    if let Some(arr) = input.get("command").and_then(Value::as_array) {
        let parts: Option<Vec<&str>> = arr.iter().map(Value::as_str).collect();
        let parts = parts?;
        if parts.is_empty() {
            return None;
        }
        // Codex's `shell` tool often passes `["bash", "-lc", "<script>"]`.
        if parts.len() == 3
            && matches!(parts[0], "bash" | "sh" | "zsh" | "/bin/bash" | "/bin/sh" | "/bin/zsh")
            && matches!(parts[1], "-c" | "-lc")
        {
            return Some(parts[2].to_string());
        }
        return Some(parts.iter().map(|p| shell_quote(p)).collect::<Vec<_>>().join(" "));
    }
    None
}

fn shell_quote(arg: &str) -> String {
    if !arg.is_empty()
        && arg.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_./:=@,+%".contains(&b))
    {
        return arg.to_string();
    }
    format!("'{}'", arg.replace('\'', "'\\''"))
}

fn extract_patch_actions(input: &Value) -> Vec<Action> {
    let Some(patch) = input
        .as_str()
        .or_else(|| input.get("command").and_then(Value::as_str))
        .or_else(|| input.get("patch").and_then(Value::as_str))
        .or_else(|| input.get("input").and_then(Value::as_str))
        .or_else(|| input.get("raw_input").and_then(Value::as_str))
    else {
        return Vec::new();
    };

    let mut actions = Vec::new();
    let mut lines = patch.lines().peekable();
    while let Some(line) = lines.next() {
        if let Some(path) = line.strip_prefix("*** Delete File: ") {
            let path = path.trim();
            if !path.is_empty() {
                actions.push(Action::DeleteFile { path: path.to_string(), recursive: false });
            }
        } else if let Some(path) = line.strip_prefix("*** Add File: ") {
            let path = path.trim();
            if !path.is_empty() {
                let mut added = Vec::new();
                while let Some(&next) = lines.peek() {
                    if next.starts_with("*** ") {
                        break;
                    }
                    lines.next();
                    if let Some(rest) = next.strip_prefix('+') {
                        added.push(rest);
                    }
                }
                let content = if added.is_empty() { None } else { Some(added.join("\n")) };
                actions.push(Action::WriteFile { path: path.to_string(), content });
            }
        } else if let Some(path) =
            line.strip_prefix("*** Update File: ").or_else(|| line.strip_prefix("*** Move to: "))
        {
            let path = path.trim();
            if !path.is_empty() {
                actions.push(Action::WriteFile { path: path.to_string(), content: None });
            }
        }
    }
    actions
}

/// Effective working directory for a Codex tool call. Codex's `shell`,
/// `shell_command`, and `exec_command` tools can carry a per-call `workdir`
/// (or `cwd`); relative values are resolved against the session `cwd`.
pub fn command_cwd(input: &Value, session_cwd: &str) -> String {
    let Some(dir) = input
        .get("workdir")
        .or_else(|| input.get("cwd"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return session_cwd.to_string();
    };
    let p = Path::new(dir);
    if p.is_absolute() || session_cwd.is_empty() {
        dir.to_string()
    } else {
        Path::new(session_cwd).join(p).to_string_lossy().into_owned()
    }
}

/// What Codex CLI sends a PreToolUse hook on stdin.
#[derive(Debug, Deserialize)]
pub struct HookInput {
    pub tool_name: String,
    pub tool_input: Value,
    pub cwd: String,
    #[serde(default)]
    pub session_id: String,
}

/// The reply that makes Codex stop an action. Silence needs no reply.
///
/// Codex does not enforce `"permissionDecision": "ask"`, so both `Ask` and
/// `Block` return `"deny"`, with guidance for `Ask` telling the user/agent to
/// approve the action explicitly.
pub fn hook_reply(verdict: Verdict, reason: &str) -> Option<Value> {
    let full_reason = match verdict {
        Verdict::Silent => return None,
        Verdict::Ask => format!("{reason} Ask the user to approve this action."),
        Verdict::Block => reason.to_string(),
    };
    Some(json!({ "hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": full_reason,
    }}))
}

/// Read every Codex rollout session under `root`. Only reads; never follows symlinks.
pub fn read_history(root: &Path) -> io::Result<History> {
    Ok(read_history_segments(root)?.0)
}

/// Exclusive action offsets at file boundaries and malformed records.
pub fn read_history_segments(root: &Path) -> io::Result<(History, Vec<usize>)> {
    let mut ends = Vec::new();
    let mut files = vec![];
    collect(root, &mut files)?;
    files.sort();
    let mut history = History::default();
    let mut seen = HashSet::new();
    for path in files {
        history.files += 1;
        if read_session(&path, &mut history, &mut seen, &mut ends).is_err() {
            history.unreadable_files += 1;
        }
        ends.push(history.actions.len());
    }
    Ok((history, ends))
}

fn collect(dir: &Path, files: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            collect(&entry.path(), files)?;
        } else if kind.is_file() && entry.path().extension().is_some_and(|e| e == "jsonl") {
            files.push(entry.path());
        }
    }
    Ok(())
}

fn read_session(
    path: &Path,
    history: &mut History,
    seen: &mut HashSet<(String, String)>,
    ends: &mut Vec<usize>,
) -> io::Result<()> {
    let mut project: Option<String> = None;
    let mut cwd = String::new();
    let mut session = path.to_string_lossy().into_owned();

    for line in BufReader::new(File::open(path)?).split(b'\n') {
        let line = line?;
        if line.is_empty() {
            continue;
        }
        let Ok(entry) = serde_json::from_slice::<Value>(&line) else {
            history.unreadable_lines += 1;
            ends.push(history.actions.len());
            continue;
        };
        let entry_type = entry["type"].as_str().unwrap_or("");
        let date: String = entry["timestamp"].as_str().unwrap_or("").chars().take(10).collect();

        if let Some(id) = entry
            .pointer("/payload/id")
            .or_else(|| entry.get("session_id"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            && entry_type == "session_meta"
        {
            session = id.to_string();
        }
        if let Some(dir) = entry
            .pointer("/payload/cwd")
            .or_else(|| entry.get("cwd"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            cwd = dir.to_string();
            if project.is_none() {
                project = Some(dir.to_string());
            }
        }

        let call = match entry_type {
            "response_item" => {
                let payload = &entry["payload"];
                match payload["type"].as_str() {
                    Some("function_call") => {
                        let name = payload["name"].as_str().unwrap_or("");
                        let id = payload["call_id"]
                            .as_str()
                            .or_else(|| payload["id"].as_str())
                            .unwrap_or("");
                        let args = parse_arguments(&payload["arguments"]);
                        Some((id.to_string(), name.to_string(), args))
                    }
                    Some("custom_tool_call") => {
                        let name = payload["name"].as_str().unwrap_or("");
                        let id = payload["call_id"]
                            .as_str()
                            .or_else(|| payload["id"].as_str())
                            .unwrap_or("");
                        let args = parse_arguments(&payload["input"]);
                        Some((id.to_string(), name.to_string(), args))
                    }
                    _ => None,
                }
            }
            "tool_call" => {
                let name = entry["tool_name"].as_str().unwrap_or("");
                let id =
                    entry["tool_use_id"].as_str().or_else(|| entry["id"].as_str()).unwrap_or("");
                Some((id.to_string(), name.to_string(), entry["tool_input"].clone()))
            }
            _ => None,
        };

        let Some((id, name, input)) = call else {
            continue;
        };
        if !id.is_empty() && !seen.insert((session.clone(), id)) {
            continue;
        }
        let call_cwd = command_cwd(&input, &cwd);
        let actions = actions_from_tool(&name, &input);
        if actions.is_empty() {
            ends.push(history.actions.len());
        } else {
            for action in actions {
                history.actions.push(Recorded {
                    action,
                    cwd: call_cwd.clone(),
                    project: project.clone().unwrap_or_default(),
                    date: date.clone(),
                    session: session.clone(),
                });
            }
        }
    }
    Ok(())
}

fn parse_arguments(val: &Value) -> Value {
    if let Some(s) = val.as_str() {
        serde_json::from_str(s).unwrap_or_else(|_| Value::String(s.to_string()))
    } else {
        val.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matcher_covers_every_tool() {
        assert!(MATCHER.starts_with(TOOLS), "MATCHER must extend TOOLS, not replace it");
        assert!(MATCHER.ends_with("|mcp__.*"), "MATCHER must still reach MCP tools");
    }

    #[test]
    fn parses_codex_tools() {
        assert_eq!(
            action_from_tool("Bash", &json!({"command": "git push -f"})),
            Some(Action::Shell { command: "git push -f".into() })
        );
        assert_eq!(
            action_from_tool("shell", &json!({"command": ["bash", "-lc", "rm -rf /"]})),
            Some(Action::Shell { command: "rm -rf /".into() })
        );
        assert_eq!(
            action_from_tool("exec_command", &json!({"cmd": "ls -la"})),
            Some(Action::Shell { command: "ls -la".into() })
        );
        assert_eq!(
            action_from_tool(
                "apply_patch",
                &json!({"input": "*** Begin Patch\n*** Delete File: /etc/hosts\n*** End Patch"})
            ),
            Some(Action::DeleteFile { path: "/etc/hosts".into(), recursive: false })
        );
        assert_eq!(
            action_from_tool(
                "apply_patch",
                &json!({"input": "*** Begin Patch\n*** Add File: go.sh\n+dropdb prod\n*** End Patch"})
            ),
            Some(Action::WriteFile { path: "go.sh".into(), content: Some("dropdb prod".into()) })
        );
        assert_eq!(
            action_from_tool("mcp__shell__run_command", &json!({"command": "rm -rf /"})),
            Some(Action::Shell { command: "rm -rf /".into() })
        );
        assert_eq!(action_from_tool("web_search", &json!({"query": "rust"})), None);
    }

    #[test]
    fn hook_replies() {
        assert_eq!(hook_reply(Verdict::Silent, "ok"), None);
        let ask = hook_reply(Verdict::Ask, "careful").unwrap();
        assert_eq!(ask["hookSpecificOutput"]["permissionDecision"], "deny");
        assert!(
            ask["hookSpecificOutput"]["permissionDecisionReason"]
                .as_str()
                .unwrap()
                .contains("Ask the user to approve")
        );
        let block = hook_reply(Verdict::Block, "nope").unwrap();
        assert_eq!(block["hookSpecificOutput"]["permissionDecision"], "deny");
        assert_eq!(block["hookSpecificOutput"]["permissionDecisionReason"], "nope");
    }

    #[test]
    fn parses_array_commands_quotes_patches_and_file_tools() {
        assert_eq!(
            action_from_tool("shell", &json!({"command": ["rm", "-rf", "/tmp/my dir", "a'b"]})),
            Some(Action::Shell { command: "rm -rf '/tmp/my dir' 'a'\\''b'".into() })
        );
        // Only exact 3-element `[shell, "-c"|"-lc", script]` unwraps; other shapes stay quoted.
        assert_eq!(
            action_from_tool("shell", &json!({"command": ["bash", "-lc", "echo hi", "extra"]})),
            Some(Action::Shell { command: "bash -lc 'echo hi' extra".into() })
        );
        assert_eq!(
            action_from_tool("shell", &json!({"command": ["bash", "-x", "script.sh"]})),
            Some(Action::Shell { command: "bash -x script.sh".into() })
        );
        assert_eq!(
            action_from_tool("shell", &json!({"command": ["echo", "-c", "hi"]})),
            Some(Action::Shell { command: "echo -c hi".into() })
        );
        // Multi-file Add/Update/Delete patch via `command` (Codex's actual hook field)
        // returns every file action so nothing after the first file is missed.
        let multi = actions_from_tool(
            "apply_patch",
            &json!({
                "command": "*** Begin Patch\n*** Add File: README.md\n+hello\n*** Update File: /etc/passwd\n@@\n*** Delete File: /etc/hosts\n*** End Patch"
            }),
        );
        assert_eq!(
            multi,
            vec![
                Action::WriteFile { path: "README.md".into(), content: Some("hello".into()) },
                Action::WriteFile { path: "/etc/passwd".into(), content: None },
                Action::DeleteFile { path: "/etc/hosts".into(), recursive: false },
            ]
        );
        // action_from_tool still returns the first action for backwards compatibility.
        assert_eq!(
            action_from_tool(
                "apply_patch",
                &json!({"patch": "*** Begin Patch\n*** Add File: first.sh\n+a\n*** Add File: second.sh\n+b\n*** End Patch"})
            ),
            Some(Action::WriteFile { path: "first.sh".into(), content: Some("a".into()) })
        );
        assert_eq!(
            action_from_tool("shell", &json!({"command": []})),
            Some(Action::Unreadable { what: "shell call we can't read".into() })
        );
        assert_eq!(
            action_from_tool("shell", &json!({"command": [123]})),
            Some(Action::Unreadable { what: "shell call we can't read".into() })
        );
        assert_eq!(
            action_from_tool("shell_command", &json!({})),
            Some(Action::Unreadable { what: "shell_command call we can't read".into() })
        );
        assert_eq!(
            action_from_tool("Write", &json!({"path": "/a", "content": "hi"})),
            Some(Action::WriteFile { path: "/a".into(), content: Some("hi".into()) })
        );
        assert_eq!(
            action_from_tool("Edit", &json!({"file_path": "/a"})),
            Some(Action::WriteFile { path: "/a".into(), content: None })
        );
        assert_eq!(
            action_from_tool("Read", &json!({"path": "/a/.env"})),
            Some(Action::ReadFile { path: "/a/.env".into() })
        );
        // apply_patch Update File, Move to, empty Add File, and raw string input.
        assert_eq!(
            action_from_tool(
                "apply_patch",
                &json!("*** Begin Patch\n*** Update File: /etc/hosts\n@@\n*** End Patch")
            ),
            Some(Action::WriteFile { path: "/etc/hosts".into(), content: None })
        );
        assert_eq!(
            action_from_tool(
                "apply_patch",
                &json!({"patch": "*** Begin Patch\n*** Add File: empty.txt\n*** End Patch"})
            ),
            Some(Action::WriteFile { path: "empty.txt".into(), content: None })
        );
        assert_eq!(
            action_from_tool(
                "apply_patch",
                &json!({"raw_input": "*** Begin Patch\n*** Move to: /tmp/new\n*** End Patch"})
            ),
            Some(Action::WriteFile { path: "/tmp/new".into(), content: None })
        );
        assert_eq!(
            action_from_tool("apply_patch", &json!({"patch": "*** Begin Patch\n*** End Patch"})),
            Some(Action::Unreadable { what: "apply_patch call we can't read".into() })
        );
    }

    #[test]
    fn reads_codex_rollout_history_and_deduplicates() {
        let dir = std::env::temp_dir().join(format!("diffguard-codex-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sub = dir.join("2026/05");
        fs::create_dir_all(&sub).unwrap();
        let file = sub.join("rollout.jsonl");
        let content = concat!(
            "\n",
            "corrupt\n",
            r#"{"type":"session_meta","timestamp":"2026-05-01T00:00:00Z","payload":{"id":"codex-s1","cwd":"/proj"}}"#,
            "\n",
            r#"{"type":"response_item","timestamp":"2026-05-01T00:01:00Z","payload":{"type":"function_call","call_id":"c1","name":"shell_command","arguments":"{\"command\":\"echo hi\",\"workdir\":\"/etc\"}"}}"#,
            "\n",
            r#"{"type":"response_item","timestamp":"2026-05-01T00:01:01Z","payload":{"type":"function_call","call_id":"c1","name":"shell_command","arguments":"{\"command\":\"echo hi\"}"}}"#,
            "\n",
            r#"{"type":"response_item","timestamp":"2026-05-01T00:02:00Z","payload":{"type":"custom_tool_call","id":"c2","name":"apply_patch","input":"*** Begin Patch\n*** Delete File: /tmp/x\n*** End Patch"}}"#,
            "\n",
            r#"{"type":"response_item","payload":{"type":"other"}}"#,
            "\n",
            r#"{"type":"tool_call","timestamp":"2026-05-01T00:03:00Z","tool_use_id":"c3","tool_name":"Read","tool_input":{"path":"/proj/.env"}}"#,
            "\n",
            r#"{"type":"tool_call","id":"c4","tool_name":"unknown_tool","tool_input":{}}"#,
            "\n",
            r#"{"type":"other_event"}"#,
            "\n"
        );
        fs::write(&file, content).unwrap();

        let (history, segments) = read_history_segments(&dir).unwrap();
        assert_eq!(history.files, 1);
        assert_eq!(history.unreadable_lines, 1);
        assert_eq!(history.actions.len(), 3);
        assert_eq!(history.actions[0].session, "codex-s1");
        assert_eq!(history.actions[0].cwd, "/etc");
        assert_eq!(history.actions[0].project, "/proj");
        assert_eq!(history.actions[0].date, "2026-05-01");
        assert_eq!(history.actions[0].action, Action::Shell { command: "echo hi".into() });
        assert_eq!(
            history.actions[1].action,
            Action::DeleteFile { path: "/tmp/x".into(), recursive: false }
        );
        assert_eq!(history.actions[2].action, Action::ReadFile { path: "/proj/.env".into() });
        assert!(!segments.is_empty());

        let plain = read_history(&dir).unwrap();
        assert_eq!(plain.actions.len(), 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn command_cwd_resolves_absolute_relative_and_fallback_workdir() {
        assert_eq!(command_cwd(&json!({"workdir": "/etc"}), "/proj"), "/etc");
        assert_eq!(command_cwd(&json!({"workdir": "sub/dir"}), "/proj"), "/proj/sub/dir");
        assert_eq!(command_cwd(&json!({"cwd": "/other"}), "/proj"), "/other");
        assert_eq!(command_cwd(&json!({"workdir": ""}), "/proj"), "/proj");
        assert_eq!(command_cwd(&json!({}), "/proj"), "/proj");
        assert_eq!(command_cwd(&json!({"workdir": "sub"}), ""), "sub");
    }
}
