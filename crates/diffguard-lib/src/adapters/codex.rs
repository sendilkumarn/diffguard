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
pub fn action_from_tool(name: &str, input: &Value) -> Option<Action> {
    if name.starts_with("mcp__") {
        return super::mcp::action_from_tool(name, input);
    }
    if !TOOLS.split('|').any(|t| t == name) {
        return None;
    }
    let field = |key: &str| input.get(key).and_then(Value::as_str).map(str::to_string);
    let path_field = || field("file_path").or_else(|| field("path"));
    let action = match name {
        "Bash" | "shell" | "shell_command" | "exec_command" => {
            extract_command(input).map(|command| Action::Shell { command })
        }
        "apply_patch" => extract_patch_action(input),
        "Write" => path_field().map(|path| Action::WriteFile { path, content: field("content") }),
        "Edit" | "MultiEdit" => path_field().map(|path| Action::WriteFile { path, content: None }),
        "Read" => path_field().map(|path| Action::ReadFile { path }),
        _ => None,
    };
    Some(
        action.unwrap_or_else(|| Action::Unreadable { what: format!("{name} call we can't read") }),
    )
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

fn extract_patch_action(input: &Value) -> Option<Action> {
    let patch = input
        .as_str()
        .or_else(|| input.get("patch").and_then(Value::as_str))
        .or_else(|| input.get("input").and_then(Value::as_str))
        .or_else(|| input.get("raw_input").and_then(Value::as_str))?;

    let mut first: Option<Action> = None;
    let mut lines = patch.lines().peekable();
    while let Some(line) = lines.next() {
        if let Some(path) = line.strip_prefix("*** Delete File: ") {
            let path = path.trim();
            if !path.is_empty() {
                return Some(Action::DeleteFile { path: path.to_string(), recursive: false });
            }
        } else if let Some(path) = line.strip_prefix("*** Add File: ") {
            let path = path.trim();
            if !path.is_empty() && first.is_none() {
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
                first = Some(Action::WriteFile { path: path.to_string(), content });
            }
        } else if let Some(path) =
            line.strip_prefix("*** Update File: ").or_else(|| line.strip_prefix("*** Move to: "))
        {
            let path = path.trim();
            if !path.is_empty() && first.is_none() {
                first = Some(Action::WriteFile { path: path.to_string(), content: None });
            }
        }
    }
    first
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

/// The reply that makes Codex ask or deny. Silence needs no reply.
pub fn hook_reply(verdict: Verdict, reason: &str) -> Option<Value> {
    let decision = match verdict {
        Verdict::Silent => return None,
        Verdict::Ask => "ask",
        Verdict::Block => "deny",
    };
    Some(json!({ "hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": decision,
        "permissionDecisionReason": reason,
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
        if let Some(action) = action_from_tool(&name, &input) {
            history.actions.push(Recorded {
                action,
                cwd: cwd.clone(),
                project: project.clone().unwrap_or_default(),
                date,
                session: session.clone(),
            });
        } else {
            ends.push(history.actions.len());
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
        assert_eq!(
            hook_reply(Verdict::Ask, "careful").unwrap()["hookSpecificOutput"]["permissionDecision"],
            "ask"
        );
        assert_eq!(
            hook_reply(Verdict::Block, "nope").unwrap()["hookSpecificOutput"]["permissionDecision"],
            "deny"
        );
    }
}
