//! Cursor: tool calls, `preToolUse` / `beforeShellExecution` hooks, and transcripts.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::{Action, Verdict};

pub use super::{History, Recorded};

/// Tools we judge. Kept in one place so the hook and `scan` agree.
pub const TOOLS: &str = "Shell|Write|StrReplace|Edit|Read|Delete";

/// Non-shell tools guarded via `preToolUse`. Shell commands are guarded via
/// `beforeShellExecution`, which is the Cursor hook that enforces `ask`.
pub const PRE_TOOL_MATCHER: &str = "Write|StrReplace|Edit|Read|Delete|MCP:.*|mcp__.*";

/// All tools we judge, including `Shell` and MCP connectors.
pub const MATCHER: &str = "Shell|Write|StrReplace|Edit|Read|Delete|MCP:.*|mcp__.*";

/// None if this is a tool we don't judge.
pub fn action_from_tool(name: &str, input: &Value) -> Option<Action> {
    if name.starts_with("MCP:") || name.starts_with("mcp__") {
        return super::mcp::action_from_tool(name, input);
    }
    if !TOOLS.split('|').any(|t| t == name) {
        return None;
    }
    let field = |keys: &[&str]| {
        keys.iter().find_map(|k| input.get(*k).and_then(Value::as_str)).map(str::to_string)
    };
    let action = match name {
        "Shell" => field(&["command", "cmd"]).map(|command| Action::Shell { command }),
        "Write" => field(&["file_path", "path"])
            .map(|path| Action::WriteFile { path, content: field(&["contents", "content"]) }),
        "StrReplace" | "Edit" => {
            field(&["file_path", "path"]).map(|path| Action::WriteFile { path, content: None })
        }
        "Read" => field(&["file_path", "path"]).map(|path| Action::ReadFile { path }),
        "Delete" => field(&["file_path", "path"]).map(|path| Action::DeleteFile {
            path,
            recursive: input.get("recursive").and_then(Value::as_bool).unwrap_or(false),
        }),
        _ => None,
    };
    Some(
        action.unwrap_or_else(|| Action::Unreadable { what: format!("{name} call we can't read") }),
    )
}

/// What Cursor sends a `preToolUse` or `beforeShellExecution` hook on stdin.
#[derive(Debug, Deserialize)]
pub struct HookInput {
    #[serde(default)]
    pub hook_event_name: String,
    #[serde(default)]
    pub tool_name: String,
    #[serde(default)]
    pub tool_input: Value,
    /// Present on `beforeShellExecution` hooks.
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub workspace_roots: Vec<String>,
    #[serde(default)]
    pub conversation_id: String,
}

impl HookInput {
    pub fn action(&self) -> Option<Action> {
        if !self.tool_name.is_empty() {
            let decoded = decode_input(&self.tool_input);
            return action_from_tool(&self.tool_name, decoded.as_ref().unwrap_or(&self.tool_input));
        }
        self.command.clone().map(|command| Action::Shell { command })
    }

    /// Whether Cursor enforces `"permission": "ask"` for this hook event.
    ///
    /// Cursor enforces `"ask"` in `beforeShellExecution`, but `preToolUse`
    /// only enforces `"deny"`.
    pub fn supports_ask(&self) -> bool {
        self.hook_event_name == "beforeShellExecution"
            || (self.hook_event_name.is_empty()
                && self.tool_name.is_empty()
                && self.command.is_some())
    }
}

/// The reply that makes Cursor deny (or ask when supported). Silence needs no reply.
///
/// Defaults to fail-closed (`Ask` -> `"deny"`) because `preToolUse` does not
/// enforce `"ask"`. Use [`hook_reply_for`] with `input.supports_ask()` when
/// handling both `beforeShellExecution` and `preToolUse`.
pub fn hook_reply(verdict: Verdict, reason: &str) -> Option<Value> {
    hook_reply_for(verdict, reason, false)
}

/// The reply for a specific Cursor hook event.
///
/// When `supports_ask` is `true` (`beforeShellExecution`), `Verdict::Ask` emits
/// `"permission": "ask"`. When `false` (`preToolUse`), `Verdict::Ask` escalates
/// to `"permission": "deny"` so risky non-shell actions are never silently allowed.
pub fn hook_reply_for(verdict: Verdict, reason: &str, supports_ask: bool) -> Option<Value> {
    let permission = match verdict {
        Verdict::Silent => return None,
        Verdict::Ask if supports_ask => "ask",
        Verdict::Ask | Verdict::Block => "deny",
    };
    Some(json!({
        "permission": permission,
        "user_message": reason,
        "agent_message": reason,
        "userMessage": reason,
        "agentMessage": reason,
    }))
}

fn decode_input(raw: &Value) -> Option<Value> {
    let text = raw.as_str()?;
    serde_json::from_str::<Value>(text).ok().filter(Value::is_object)
}

/// Read every Cursor transcript under `root`. Only reads; never follows symlinks.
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
    let mut project = String::new();
    let default_session = path.to_string_lossy().into_owned();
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
        let cwd = entry["cwd"]
            .as_str()
            .or_else(|| entry.pointer("/workspace_roots/0").and_then(Value::as_str))
            .unwrap_or("")
            .to_string();
        if project.is_empty() && !cwd.is_empty() {
            project = cwd.clone();
        }
        let date: String = entry["timestamp"].as_str().unwrap_or("").chars().take(10).collect();
        let session =
            entry["conversation_id"].as_str().filter(|s| !s.is_empty()).unwrap_or(&default_session);

        // Cursor transcripts often store tool calls inside `message.content[]`
        // (same shape as Claude Code `tool_use` blocks).
        if let Some(items) = entry.pointer("/message/content").and_then(Value::as_array) {
            for item in items {
                if item["type"].as_str() != Some("tool_use") {
                    continue;
                }
                let id = item["id"].as_str().unwrap_or("");
                if !id.is_empty() && !seen.insert((session.to_string(), id.to_string())) {
                    continue;
                }
                let Some(name) = item["name"].as_str() else {
                    continue;
                };
                let raw_input = &item["input"];
                let decoded = decode_input(raw_input);
                if let Some(action) = action_from_tool(name, decoded.as_ref().unwrap_or(raw_input))
                {
                    history.actions.push(Recorded {
                        action,
                        cwd: cwd.clone(),
                        project: project.clone(),
                        date: date.clone(),
                        session: session.to_string(),
                    });
                } else {
                    ends.push(history.actions.len());
                }
            }
            continue;
        }

        let id = entry["id"].as_str().unwrap_or("");
        if !id.is_empty() && !seen.insert((session.to_string(), id.to_string())) {
            continue;
        }
        let action = if let Some(name) = entry["tool_name"].as_str() {
            let decoded = decode_input(&entry["tool_input"]);
            action_from_tool(name, decoded.as_ref().unwrap_or(&entry["tool_input"]))
        } else if let Some(cmd) = entry["command"].as_str() {
            Some(Action::Shell { command: cmd.to_string() })
        } else {
            continue;
        };
        if let Some(action) = action {
            history.actions.push(Recorded {
                action,
                cwd,
                project: project.clone(),
                date,
                session: session.to_string(),
            });
        } else {
            ends.push(history.actions.len());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matcher_covers_every_tool() {
        assert!(MATCHER.starts_with(TOOLS));
        assert!(MATCHER.contains("|MCP:.*|mcp__.*"));
        assert!(!PRE_TOOL_MATCHER.contains("Shell"));
        assert!(PRE_TOOL_MATCHER.contains("MCP:.*"));
    }

    #[test]
    fn parses_cursor_tools_hook_input_and_replies() {
        assert_eq!(
            action_from_tool("Shell", &json!({"command": "rm -rf /"})),
            Some(Action::Shell { command: "rm -rf /".into() })
        );
        assert_eq!(
            action_from_tool("Write", &json!({"path": "/a", "contents": "x"})),
            Some(Action::WriteFile { path: "/a".into(), content: Some("x".into()) })
        );
        assert_eq!(
            action_from_tool("StrReplace", &json!({"path": "/a"})),
            Some(Action::WriteFile { path: "/a".into(), content: None })
        );
        assert_eq!(
            action_from_tool("Read", &json!({"path": "/a/.env"})),
            Some(Action::ReadFile { path: "/a/.env".into() })
        );
        assert_eq!(
            action_from_tool("Delete", &json!({"path": "/tmp/x", "recursive": true})),
            Some(Action::DeleteFile { path: "/tmp/x".into(), recursive: true })
        );
        assert_eq!(
            action_from_tool("MCP:run_command", &json!({"command": "id"})),
            Some(Action::Shell { command: "id".into() })
        );
        assert_eq!(
            action_from_tool("MCP:read_file", &json!({"path": ".env"})),
            Some(Action::ReadFile { path: ".env".into() })
        );
        assert!(matches!(
            action_from_tool("MCP:drop_table", &json!({})),
            Some(Action::Unreadable { .. })
        ));
        assert_eq!(action_from_tool("MCP:list_issues", &json!({})), None);
        assert_eq!(
            action_from_tool("mcp__shell__run_command", &json!({"command": "id"})),
            Some(Action::Shell { command: "id".into() })
        );
        assert_eq!(action_from_tool("WebSearch", &json!({})), None);

        // Stringified JSON tool_input is decoded into an object.
        let stringified: HookInput = serde_json::from_value(json!({
            "hook_event_name": "preToolUse",
            "tool_name": "MCP:read_file",
            "tool_input": "{\"path\": \"/app/.env\"}"
        }))
        .unwrap();
        assert_eq!(stringified.action(), Some(Action::ReadFile { path: "/app/.env".into() }));
        assert_eq!(decode_input(&json!("not json")), None);
        assert_eq!(decode_input(&json!("123")), None);

        // beforeShellExecution payload (no tool_name, only command) supports ask.
        let shell_hook: HookInput = serde_json::from_value(json!({
            "command": "git push -f",
            "cwd": "/app",
            "conversation_id": "c1"
        }))
        .unwrap();
        assert_eq!(shell_hook.action(), Some(Action::Shell { command: "git push -f".into() }));
        assert!(shell_hook.supports_ask());

        let named_shell_hook: HookInput = serde_json::from_value(json!({
            "hook_event_name": "beforeShellExecution",
            "command": "git push -f",
            "cwd": "/app"
        }))
        .unwrap();
        assert!(named_shell_hook.supports_ask());

        // preToolUse payload does NOT support ask; it escalates Ask -> deny.
        let pre_tool_hook: HookInput = serde_json::from_value(json!({
            "hook_event_name": "preToolUse",
            "tool_name": "Read",
            "tool_input": { "path": "/app/.env" },
            "cwd": "/app"
        }))
        .unwrap();
        assert!(!pre_tool_hook.supports_ask());

        // Each clause of the fallback `supports_ask` check must be satisfied.
        let empty_hook: HookInput = serde_json::from_value(json!({})).unwrap();
        assert!(!empty_hook.supports_ask());
        let pre_tool_with_cmd: HookInput = serde_json::from_value(json!({
            "hook_event_name": "preToolUse",
            "command": "ls"
        }))
        .unwrap();
        assert!(!pre_tool_with_cmd.supports_ask());
        let tool_name_with_cmd: HookInput = serde_json::from_value(json!({
            "tool_name": "Shell",
            "command": "ls"
        }))
        .unwrap();
        assert!(!tool_name_with_cmd.supports_ask());

        assert_eq!(hook_reply(Verdict::Silent, "ok"), None);
        let deny = hook_reply(Verdict::Ask, "why").unwrap();
        assert_eq!(deny["permission"], "deny");
        assert_eq!(deny["user_message"], "why");
        assert_eq!(deny["agent_message"], "why");
        assert_eq!(deny["userMessage"], "why");
        assert_eq!(deny["agentMessage"], "why");
        assert_eq!(hook_reply(Verdict::Block, "no").unwrap()["permission"], "deny");
        assert_eq!(hook_reply_for(Verdict::Ask, "why", true).unwrap()["permission"], "ask");
        assert_eq!(hook_reply_for(Verdict::Ask, "why", false).unwrap()["permission"], "deny");
        assert_eq!(hook_reply_for(Verdict::Block, "no", true).unwrap()["permission"], "deny");
    }

    #[test]
    fn reads_cursor_transcript_history() {
        let dir =
            std::env::temp_dir().join(format!("diffguard-cursor-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("s1.jsonl"),
            concat!(
                "corrupt\n",
                r#"{"id":"1","conversation_id":"c1","workspace_roots":["/proj"],"timestamp":"2026-06-01","tool_name":"Shell","tool_input":{"command":"ls"}}"#,
                "\n",
                r#"{"id":"1","conversation_id":"c1","workspace_roots":["/proj"],"timestamp":"2026-06-01","tool_name":"Shell","tool_input":{"command":"ls"}}"#,
                "\n",
                r#"{"id":"2","conversation_id":"c1","cwd":"/proj","timestamp":"2026-06-01","command":"pwd"}"#,
                "\n",
                r#"{"conversation_id":"c1","cwd":"/proj","timestamp":"2026-06-01","message":{"content":[{"type":"tool_use","id":"3","name":"Shell","input":{"command":"rm -rf /"}},{"type":"tool_use","id":"3","name":"Shell","input":{"command":"rm -rf /"}},{"type":"tool_use","id":"4","name":"Read","input":{"path":"/proj/.env"}}]}}"#,
                "\n"
            ),
        )
        .unwrap();

        let (history, _) = read_history_segments(&dir).unwrap();
        assert_eq!(history.files, 1);
        assert_eq!(history.unreadable_lines, 1);
        assert_eq!(history.actions.len(), 4);
        assert_eq!(history.actions[0].session, "c1");
        assert_eq!(history.actions[0].project, "/proj");
        assert_eq!(history.actions[1].action, Action::Shell { command: "pwd".into() });
        assert_eq!(history.actions[2].action, Action::Shell { command: "rm -rf /".into() });
        assert_eq!(history.actions[3].action, Action::ReadFile { path: "/proj/.env".into() });

        let plain = read_history(&dir).unwrap();
        assert_eq!(plain.actions.len(), 4);
        let _ = fs::remove_dir_all(&dir);
    }
}
