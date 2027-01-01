//! Claude Code: tool calls, and the session history it keeps on disk.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::{Action, Verdict};

pub use super::{History, Recorded};

/// Tools we judge. Kept in one place so the hook and `scan` agree.
pub const TOOLS: &str = "Bash|PowerShell|Monitor|Write|Edit|MultiEdit|NotebookEdit|Read";

/// What the hook is registered for. A matcher holding anything but letters,
/// digits, underscores, hyphens, spaces, commas and pipes is read as a regular
/// expression, which is how `mcp__.*` reaches every MCP tool on every server.
pub const MATCHER: &str = "Bash|PowerShell|Monitor|Write|Edit|MultiEdit|NotebookEdit|Read|mcp__.*";

/// None if this is a tool we don't judge.
pub fn action_from_tool(name: &str, input: &Value) -> Option<Action> {
    if name.starts_with("mcp__") {
        return super::mcp::action_from_tool(name, input);
    }
    if !TOOLS.split('|').any(|t| t == name) {
        return None;
    }
    let field = |key: &str| input.get(key).and_then(Value::as_str).map(str::to_string);
    let write = |key: &str, content| Some(Action::WriteFile { path: field(key)?, content });
    let action = match name {
        "PowerShell" => field("command").map(|command| Action::PowerShell { command }),
        // Monitor can also watch a socket, which has no command.
        "Monitor" if input.get("command").is_none() => return None,
        "Bash" | "Monitor" => field("command").map(|command| Action::Shell { command }),
        "Write" => write("file_path", field("content")),
        "NotebookEdit" => write("notebook_path", None),
        "Read" => field("file_path").map(|path| Action::ReadFile { path }),
        _ => write("file_path", None),
    };
    Some(
        action.unwrap_or_else(|| Action::Unreadable { what: format!("{name} call we can't read") }),
    )
}

/// What Claude Code sends a PreToolUse hook.
#[derive(Debug, Deserialize)]
pub struct HookInput {
    pub tool_name: String,
    pub tool_input: Value,
    pub cwd: String,
    #[serde(default)]
    pub session_id: String,
}

/// The reply that makes Claude Code ask or refuse. Silence needs no reply.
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

/// Read every session under `root`. Only reads; never follows symlinks.
pub fn read_history(root: &Path) -> io::Result<History> {
    Ok(read_history_segments(root)?.0)
}

/// Exclusive action offsets at file boundaries and malformed records.
/// Stateful reports can discard evidence across those gaps.
pub fn read_history_segments(root: &Path) -> io::Result<(History, Vec<usize>)> {
    let mut ends = Vec::new();
    let mut files = vec![];
    collect(root, &mut files)?;
    files.sort();
    let mut history = History::default();
    // Resumed sessions repeat earlier messages, so count each call once.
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
        let get = |key: &str| entry.get(key).and_then(Value::as_str).unwrap_or("").to_string();
        let cwd = get("cwd");
        if project.is_none() && !cwd.is_empty() {
            project = Some(cwd.clone());
        }
        let Some(content) = entry.pointer("/message/content").and_then(Value::as_array) else {
            continue;
        };
        let session = entry["sessionId"]
            .as_str()
            .filter(|id| !id.is_empty())
            .map_or_else(|| path.to_string_lossy(), std::borrow::Cow::Borrowed);
        for block in content.iter().filter(|b| b["type"] == "tool_use") {
            let id = block["id"].as_str().unwrap_or("");
            if !id.is_empty() && !seen.insert((session.to_string(), id.to_string())) {
                continue;
            }
            let name = block["name"].as_str().unwrap_or("");
            if let Some(action) = action_from_tool(name, &block["input"]) {
                history.actions.push(Recorded {
                    action,
                    cwd: cwd.clone(),
                    project: project.clone().unwrap_or_default(),
                    date: get("timestamp").chars().take(10).collect(),
                    session: session.to_string(),
                });
            } else {
                // An unrecognized tool may have changed a tracked file.
                ends.push(history.actions.len());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `MATCHER` repeats `TOOLS` because a `const` cannot be built from
    /// another one here. Keep them from drifting apart.
    #[test]
    fn matcher_covers_every_tool() {
        assert!(MATCHER.starts_with(TOOLS), "MATCHER must extend TOOLS, not replace it");
        assert!(MATCHER.ends_with("|mcp__.*"), "MATCHER must still reach MCP tools");
    }

    #[test]
    fn parses_every_claude_tool_and_hook_reply() {
        assert_eq!(
            action_from_tool("Bash", &json!({"command": "echo hi"})),
            Some(Action::Shell { command: "echo hi".into() })
        );
        assert_eq!(
            action_from_tool("Monitor", &json!({"command": "tail -f log"})),
            Some(Action::Shell { command: "tail -f log".into() })
        );
        assert_eq!(action_from_tool("Monitor", &json!({"socket": "/tmp/s"})), None);
        assert_eq!(
            action_from_tool("PowerShell", &json!({"command": "ls"})),
            Some(Action::PowerShell { command: "ls".into() })
        );
        assert_eq!(
            action_from_tool("PowerShell", &json!({})),
            Some(Action::Unreadable { what: "PowerShell call we can't read".into() })
        );
        assert_eq!(
            action_from_tool("Write", &json!({"file_path": "/a", "content": "x"})),
            Some(Action::WriteFile { path: "/a".into(), content: Some("x".into()) })
        );
        assert_eq!(
            action_from_tool("Edit", &json!({"file_path": "/a"})),
            Some(Action::WriteFile { path: "/a".into(), content: None })
        );
        assert_eq!(
            action_from_tool("MultiEdit", &json!({"file_path": "/a"})),
            Some(Action::WriteFile { path: "/a".into(), content: None })
        );
        assert_eq!(
            action_from_tool("NotebookEdit", &json!({"notebook_path": "/a.ipynb"})),
            Some(Action::WriteFile { path: "/a.ipynb".into(), content: None })
        );
        assert_eq!(
            action_from_tool("Read", &json!({"file_path": "/a/.env"})),
            Some(Action::ReadFile { path: "/a/.env".into() })
        );
        assert_eq!(
            action_from_tool("mcp__shell__run_command", &json!({"command": "id"})),
            Some(Action::Shell { command: "id".into() })
        );
        assert_eq!(action_from_tool("Glob", &json!({"pattern": "*"})), None);
        assert_eq!(
            action_from_tool("Read", &json!({})),
            Some(Action::Unreadable { what: "Read call we can't read".into() })
        );

        assert_eq!(hook_reply(Verdict::Silent, "ok"), None);
        assert_eq!(
            hook_reply(Verdict::Ask, "why").unwrap()["hookSpecificOutput"]["permissionDecision"],
            "ask"
        );
        assert_eq!(
            hook_reply(Verdict::Block, "no").unwrap()["hookSpecificOutput"]["permissionDecision"],
            "deny"
        );
    }

    #[test]
    fn reads_history_with_dedup_malformed_lines_and_unknown_tools() {
        let dir =
            std::env::temp_dir().join(format!("diffguard-claude-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sub = dir.join("proj");
        fs::create_dir_all(&sub).unwrap();
        let session_file = sub.join("s1.jsonl");
        let content = concat!(
            "\n",
            "bad json\n",
            r#"{"cwd":"/app","timestamp":"2026-04-01T12:00:00Z","sessionId":"sess-1","message":{"content":[{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"ls"}},{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"ls"}},{"type":"tool_use","id":"t2","name":"Glob","input":{}}]}}"#,
            "\n",
            r#"{"cwd":"/app/subdir","timestamp":"2026-04-01T12:01:00Z","sessionId":"sess-1","message":{"content":[{"type":"tool_use","id":"t3","name":"Bash","input":{"command":"pwd"}}]}}"#,
            "\n",
            r#"{"cwd":"/app","message":"not an object"}"#,
            "\n"
        );
        fs::write(&session_file, content).unwrap();

        let (history, segments) = read_history_segments(&dir).unwrap();
        assert_eq!(history.files, 1);
        assert_eq!(history.unreadable_lines, 1);
        assert_eq!(history.actions.len(), 2);
        assert_eq!(history.actions[0].session, "sess-1");
        assert_eq!(history.actions[0].project, "/app");
        assert_eq!(history.actions[0].date, "2026-04-01");
        // Project stays the initial cwd even when a later entry changes cwd.
        assert_eq!(history.actions[1].cwd, "/app/subdir");
        assert_eq!(history.actions[1].project, "/app");
        assert!(!segments.is_empty());

        let plain = read_history(&dir).unwrap();
        assert_eq!(plain.actions.len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }
}
