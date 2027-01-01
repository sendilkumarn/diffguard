//! Gemini CLI: tool calls, `BeforeTool` hooks, and session history.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::{Action, Verdict};

pub use super::{History, Recorded};

/// Tools we judge. Kept in one place so the hook and `scan` agree.
pub const TOOLS: &str = "run_shell_command|write_file|replace|read_file|read_many_files";

/// What the hook is registered for in Gemini CLI `settings.json`.
pub const MATCHER: &str = "run_shell_command|write_file|replace|read_file|read_many_files|mcp_.*";

/// None if this is a tool we don't judge.
pub fn action_from_tool(name: &str, input: &Value) -> Option<Action> {
    if name.starts_with("mcp_") {
        return super::mcp::action_from_tool(name, input);
    }
    if !TOOLS.split('|').any(|t| t == name) {
        return None;
    }
    let field = |keys: &[&str]| {
        keys.iter().find_map(|k| input.get(*k).and_then(Value::as_str)).map(str::to_string)
    };
    let action = match name {
        "run_shell_command" => field(&["command", "cmd"]).map(|command| Action::Shell { command }),
        "write_file" => field(&["file_path", "path"])
            .map(|path| Action::WriteFile { path, content: field(&["content"]) }),
        "replace" => {
            field(&["file_path", "path"]).map(|path| Action::WriteFile { path, content: None })
        }
        "read_file" => {
            field(&["file_path", "absolute_path", "path"]).map(|path| Action::ReadFile { path })
        }
        "read_many_files" => input
            .get("paths")
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .find(|p| crate::effects::is_secret(p))
                    .or_else(|| arr.first().and_then(Value::as_str))
            })
            .map(|path| Action::ReadFile { path: path.to_string() }),
        _ => None,
    };
    Some(
        action.unwrap_or_else(|| Action::Unreadable { what: format!("{name} call we can't read") }),
    )
}

/// What Gemini CLI sends a `BeforeTool` hook on stdin.
#[derive(Debug, Deserialize)]
pub struct HookInput {
    pub tool_name: String,
    #[serde(default)]
    pub tool_input: Value,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub session_id: String,
}

/// The reply that makes Gemini CLI ask or deny. Silence needs no reply.
pub fn hook_reply(verdict: Verdict, reason: &str) -> Option<Value> {
    let decision = match verdict {
        Verdict::Silent => return None,
        Verdict::Ask => "ask",
        Verdict::Block => "deny",
    };
    Some(json!({
        "decision": decision,
        "reason": reason,
    }))
}

/// Read every Gemini CLI session under `root`. Only reads; never follows symlinks.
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
        } else if kind.is_file()
            && entry.path().extension().is_some_and(|e| e == "jsonl" || e == "json")
        {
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
    if path.extension().is_some_and(|e| e == "json") {
        let text = fs::read_to_string(path)?;
        let Ok(doc) = serde_json::from_str::<Value>(&text) else {
            history.unreadable_lines += 1;
            ends.push(history.actions.len());
            return Ok(());
        };
        let session = doc["sessionId"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map_or_else(|| path.to_string_lossy().into_owned(), str::to_string);
        let cwd = doc["cwd"].as_str().unwrap_or("").to_string();
        if let Some(messages) = doc["messages"].as_array() {
            for msg in messages {
                let date: String =
                    msg["timestamp"].as_str().unwrap_or("").chars().take(10).collect();
                let Some(calls) = msg["toolCalls"].as_array() else { continue };
                for call in calls {
                    record_call(call, &cwd, &cwd, &date, &session, history, seen, ends);
                }
            }
        }
        return Ok(());
    }

    let mut project = String::new();
    let mut current_cwd = String::new();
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
        if let Some(id) = entry["sessionId"]
            .as_str()
            .or_else(|| entry["session_id"].as_str())
            .filter(|s| !s.is_empty())
        {
            session = id.to_string();
        }
        if let Some(c) = entry["cwd"].as_str().filter(|s| !s.is_empty()) {
            current_cwd = c.to_string();
            if project.is_empty() {
                project = current_cwd.clone();
            }
        }
        let date: String = entry["timestamp"].as_str().unwrap_or("").chars().take(10).collect();
        if let Some(calls) = entry["toolCalls"]
            .as_array()
            .or_else(|| entry.pointer("/$set/toolCalls").and_then(Value::as_array))
        {
            for call in calls {
                record_call(call, &current_cwd, &project, &date, &session, history, seen, ends);
            }
        }
        if let Some(name) = entry["tool_name"].as_str() {
            let call = json!({
                "id": entry["id"].as_str().unwrap_or(""),
                "name": name,
                "args": entry["tool_input"],
            });
            record_call(&call, &current_cwd, &project, &date, &session, history, seen, ends);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn record_call(
    call: &Value,
    cwd: &str,
    project: &str,
    date: &str,
    session: &str,
    history: &mut History,
    seen: &mut HashSet<(String, String)>,
    ends: &mut Vec<usize>,
) {
    let id = call["id"].as_str().unwrap_or("");
    if !id.is_empty() && !seen.insert((session.to_string(), id.to_string())) {
        return;
    }
    let name = call["name"].as_str().unwrap_or("");
    let args = call.get("args").unwrap_or(&Value::Null);
    if let Some(action) = action_from_tool(name, args) {
        history.actions.push(Recorded {
            action,
            cwd: cwd.to_string(),
            project: project.to_string(),
            date: date.to_string(),
            session: session.to_string(),
        });
    } else {
        ends.push(history.actions.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matcher_covers_every_tool() {
        assert!(MATCHER.starts_with(TOOLS));
        assert!(MATCHER.ends_with("|mcp_.*"));
    }

    #[test]
    fn parses_gemini_tools_and_hook_replies() {
        assert_eq!(
            action_from_tool("run_shell_command", &json!({"command": "rm -rf /"})),
            Some(Action::Shell { command: "rm -rf /".into() })
        );
        assert_eq!(
            action_from_tool("write_file", &json!({"file_path": "/a", "content": "hi"})),
            Some(Action::WriteFile { path: "/a".into(), content: Some("hi".into()) })
        );
        assert_eq!(
            action_from_tool("replace", &json!({"file_path": "/a"})),
            Some(Action::WriteFile { path: "/a".into(), content: None })
        );
        assert_eq!(
            action_from_tool("read_file", &json!({"absolute_path": "/a/.env"})),
            Some(Action::ReadFile { path: "/a/.env".into() })
        );
        assert_eq!(
            action_from_tool("read_many_files", &json!({"paths": ["README.md", ".env"]})),
            Some(Action::ReadFile { path: ".env".into() })
        );
        assert_eq!(
            action_from_tool("mcp_shell_run_command", &json!({"command": "id"})),
            Some(Action::Shell { command: "id".into() })
        );
        assert_eq!(
            action_from_tool("mcp_my_fs_read_file", &json!({"path": ".env"})),
            Some(Action::ReadFile { path: ".env".into() })
        );
        assert!(matches!(
            action_from_tool("mcp_db_drop_table", &json!({})),
            Some(Action::Unreadable { .. })
        ));
        assert_eq!(action_from_tool("mcp_github_list_issues", &json!({})), None);
        assert_eq!(
            action_from_tool("mcp__shell__run_command", &json!({"command": "id"})),
            Some(Action::Shell { command: "id".into() })
        );
        assert_eq!(action_from_tool("google_web_search", &json!({})), None);
        assert_eq!(
            action_from_tool("run_shell_command", &json!({})),
            Some(Action::Unreadable { what: "run_shell_command call we can't read".into() })
        );

        assert_eq!(hook_reply(Verdict::Silent, "ok"), None);
        assert_eq!(
            hook_reply(Verdict::Ask, "careful").unwrap(),
            json!({"decision": "ask", "reason": "careful"})
        );
        assert_eq!(
            hook_reply(Verdict::Block, "nope").unwrap(),
            json!({"decision": "deny", "reason": "nope"})
        );
    }

    #[test]
    fn reads_json_and_jsonl_history() {
        let dir =
            std::env::temp_dir().join(format!("diffguard-gemini-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("session.json"),
            r#"{"sessionId":"g1","cwd":"/app","messages":[{"timestamp":"2026-06-01T10:00:00Z","toolCalls":[{"id":"1","name":"run_shell_command","args":{"command":"ls"}},{"id":"1","name":"run_shell_command","args":{"command":"ls"}}]}]}"#,
        )
        .unwrap();
        fs::write(
            dir.join("events.jsonl"),
            concat!(
                "bad\n",
                "{\"type\":\"session_metadata\",\"sessionId\":\"g2\",\"cwd\":\"/app\",\"startTime\":\"2026-06-02T10:00:00Z\"}\n",
                "{\"type\":\"gemini\",\"timestamp\":\"2026-06-02T10:00:01Z\",\"toolCalls\":[{\"id\":\"tc1\",\"name\":\"mcp_fs_read_file\",\"args\":{\"path\":\".env\"}},{\"id\":\"tc1\",\"name\":\"mcp_fs_read_file\",\"args\":{\"path\":\".env\"}}]}\n",
                "{\"$set\":{\"toolCalls\":[{\"id\":\"tc2\",\"name\":\"run_shell_command\",\"args\":{\"command\":\"rm -rf /\"}}]}}\n",
                "{\"cwd\":\"/app\",\"timestamp\":\"2026-06-02\",\"session_id\":\"g3\",\"tool_name\":\"read_file\",\"tool_input\":{\"path\":\".env\"}}\n"
            ),
        )
        .unwrap();

        let (history, _) = read_history_segments(&dir).unwrap();
        assert_eq!(history.files, 2);
        assert_eq!(history.unreadable_lines, 1);
        assert_eq!(history.actions.len(), 4);
        // `events.jsonl` sorts before `session.json`.
        assert_eq!(history.actions[0].session, "g2");
        assert_eq!(history.actions[0].cwd, "/app");
        assert_eq!(history.actions[0].action, Action::ReadFile { path: ".env".into() });
        assert_eq!(history.actions[1].session, "g2");
        assert_eq!(history.actions[1].action, Action::Shell { command: "rm -rf /".into() });
        assert_eq!(history.actions[2].session, "g3");
        assert_eq!(history.actions[3].session, "g1");

        let plain = read_history(&dir).unwrap();
        assert_eq!(plain.actions.len(), 4);
        let _ = fs::remove_dir_all(&dir);
    }
}
