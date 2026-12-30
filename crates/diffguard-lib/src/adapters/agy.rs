//! Antigravity (`agy`): tool calls, lifecycle hooks, and transcript history.

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::{Action, Verdict};

pub use super::{History, Recorded};

/// Tools we judge. Kept in one place so the hook and `scan` agree.
pub const TOOLS: &str = "run_command|write_file|edit_file|read_file|view_file|replace_file_content|multi_replace_file_content|write_to_file|call_mcp_tool";

/// What the hook is registered for in Antigravity `hooks.json`.
pub const MATCHER: &str = "run_command|write_file|edit_file|read_file|view_file|replace_file_content|multi_replace_file_content|write_to_file|call_mcp_tool|mcp__.*";

/// None if this is a tool we don't judge.
pub fn action_from_tool(name: &str, input: &Value) -> Option<Action> {
    if name.starts_with("mcp__") {
        return super::mcp::action_from_tool(name, input);
    }
    if name == "call_mcp_tool" {
        let server = field_any(input, &["ServerName", "server_name"]).unwrap_or_default();
        let tool = field_any(input, &["ToolName", "tool_name"]).unwrap_or_default();
        if tool.is_empty() {
            return Some(Action::Unreadable { what: "call_mcp_tool call we can't read".into() });
        }
        let args = input
            .get("Arguments")
            .or_else(|| input.get("arguments"))
            .cloned()
            .unwrap_or(Value::Null);
        let full = if server.is_empty() {
            format!("mcp__{tool}")
        } else {
            format!("mcp__{server}__{tool}")
        };
        return super::mcp::action_from_tool(&full, &args);
    }
    if !TOOLS.split('|').any(|t| t == name) {
        return None;
    }
    let action =
        match name {
            "run_command" => field_any(input, &["CommandLine", "command"])
                .map(|command| Action::Shell { command }),
            "write_file" | "write_to_file" => field_any(input, &["Path", "TargetFile", "path"])
                .map(|path| Action::WriteFile {
                    path,
                    content: field_any(input, &["Content", "CodeContent", "content"]),
                }),
            "edit_file" | "replace_file_content" | "multi_replace_file_content" => {
                field_any(input, &["Path", "TargetFile", "path"])
                    .map(|path| Action::WriteFile { path, content: None })
            }
            "read_file" | "view_file" => field_any(input, &["Path", "AbsolutePath", "path"])
                .map(|path| Action::ReadFile { path }),
            _ => None,
        };
    Some(
        action.unwrap_or_else(|| Action::Unreadable { what: format!("{name} call we can't read") }),
    )
}

fn field_any(input: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| input.get(*k).and_then(Value::as_str)).map(str::to_string)
}

/// What Antigravity sends a `PreToolUse` hook on stdin (camelCase protojson).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HookInput {
    pub tool_call: ToolCall,
    #[serde(default)]
    pub cwd: String,
    #[serde(default)]
    pub workspace_paths: Vec<String>,
    #[serde(default)]
    pub conversation_id: String,
}

#[derive(Debug, Deserialize)]
pub struct ToolCall {
    #[serde(default)]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub args: Value,
}

/// The reply that makes Antigravity ask or deny. Silence needs no reply.
///
/// Antigravity parses stdout with strict protojson, so only documented fields
/// (`decision`, `reason`) are emitted.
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

/// Read every Antigravity transcript under `root`. Only reads; never follows symlinks.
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
    for path in files {
        history.files += 1;
        if read_session(&path, &mut history, &mut ends).is_err() {
            history.unreadable_files += 1;
        }
        ends.push(history.actions.len());
    }
    Ok((history, ends))
}

fn collect(dir: &Path, files: &mut Vec<PathBuf>) -> io::Result<()> {
    let mut local_jsonl = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            collect(&entry.path(), files)?;
        } else if kind.is_file() && entry.path().extension().is_some_and(|e| e == "jsonl") {
            local_jsonl.push(entry.path());
        }
    }
    // Antigravity writes both `transcript.jsonl` and `transcript_full.jsonl` in
    // the same logs directory; read only `transcript.jsonl` to avoid duplicates.
    let has_compact =
        local_jsonl.iter().any(|p| p.file_name().is_some_and(|n| n == "transcript.jsonl"));
    for path in local_jsonl {
        if has_compact && path.file_name().is_some_and(|n| n == "transcript_full.jsonl") {
            continue;
        }
        files.push(path);
    }
    Ok(())
}

fn session_id_for(path: &Path) -> String {
    // Expected layout: .../<conversation-id>/.system_generated/logs/transcript.jsonl
    let parts: Vec<_> = path.components().map(|c| c.as_os_str().to_string_lossy()).collect();
    if let Some(pos) = parts.iter().position(|c| c == ".system_generated")
        && pos > 0
    {
        return parts[pos - 1].to_string();
    }
    path.to_string_lossy().into_owned()
}

fn read_session(path: &Path, history: &mut History, ends: &mut Vec<usize>) -> io::Result<()> {
    let session = session_id_for(path);
    let mut project = String::new();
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
        if project.is_empty()
            && let Some(dir) = entry
                .get("cwd")
                .and_then(Value::as_str)
                .or_else(|| entry.pointer("/workspacePaths/0").and_then(Value::as_str))
        {
            project = dir.to_string();
        }
        let Some(calls) = entry.get("tool_calls").and_then(Value::as_array) else {
            continue;
        };
        let date: String = entry["created_at"].as_str().unwrap_or("").chars().take(10).collect();
        for call in calls {
            let name = call["name"].as_str().unwrap_or("");
            let args = decode_transcript_args(&call["args"]);
            if let Some(action) = action_from_tool(name, &args) {
                history.actions.push(Recorded {
                    action,
                    cwd: project.clone(),
                    project: project.clone(),
                    date: date.clone(),
                    session: session.clone(),
                });
            } else {
                ends.push(history.actions.len());
            }
        }
    }
    Ok(())
}

/// Antigravity's compact `transcript.jsonl` encodes each tool argument value as
/// a JSON string (for example `"\"ls -la\""`). Decode those values back into
/// plain JSON values while leaving ordinary strings untouched.
fn decode_transcript_args(args: &Value) -> Value {
    let Some(map) = args.as_object() else {
        return args.clone();
    };
    let mut out = Map::with_capacity(map.len());
    for (k, v) in map {
        let decoded = match v.as_str() {
            Some(s) => serde_json::from_str::<Value>(s).unwrap_or_else(|_| v.clone()),
            None => v.clone(),
        };
        out.insert(k.clone(), decoded);
    }
    Value::Object(out)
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
    fn parses_agy_tools() {
        assert_eq!(
            action_from_tool("run_command", &json!({"CommandLine": "rm -rf /"})),
            Some(Action::Shell { command: "rm -rf /".into() })
        );
        assert_eq!(
            action_from_tool("write_file", &json!({"Path": "/app/go.sh", "Content": "echo hi"})),
            Some(Action::WriteFile { path: "/app/go.sh".into(), content: Some("echo hi".into()) })
        );
        assert_eq!(
            action_from_tool("edit_file", &json!({"Path": "/app/.agents/hooks.json"})),
            Some(Action::WriteFile { path: "/app/.agents/hooks.json".into(), content: None })
        );
        assert_eq!(
            action_from_tool("read_file", &json!({"Path": "/app/.env"})),
            Some(Action::ReadFile { path: "/app/.env".into() })
        );
        assert_eq!(
            action_from_tool(
                "call_mcp_tool",
                &json!({"ServerName": "shell", "ToolName": "run_command", "Arguments": {"command": "rm -rf /"}})
            ),
            Some(Action::Shell { command: "rm -rf /".into() })
        );
        assert_eq!(action_from_tool("search_web", &json!({"query": "rust"})), None);
    }

    #[test]
    fn decodes_transcript_stringified_args() {
        let raw = json!({"CommandLine": "\"git push -f\"", "WaitMsBeforeAsync": "5000"});
        let decoded = decode_transcript_args(&raw);
        assert_eq!(decoded["CommandLine"], "git push -f");
        assert_eq!(
            action_from_tool("run_command", &decoded),
            Some(Action::Shell { command: "git push -f".into() })
        );
    }

    #[test]
    fn hook_replies() {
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
    fn handles_mcp_variants_aliases_and_unreadable_inputs() {
        assert_eq!(
            action_from_tool("mcp__fs__delete_file", &json!({"path": "/tmp/x"})),
            Some(Action::DeleteFile { path: "/tmp/x".into(), recursive: false })
        );
        assert_eq!(
            action_from_tool(
                "call_mcp_tool",
                &json!({"tool_name": "run_command", "arguments": {"command": "id"}})
            ),
            Some(Action::Shell { command: "id".into() })
        );
        assert_eq!(
            action_from_tool("call_mcp_tool", &json!({"ServerName": "s"})),
            Some(Action::Unreadable { what: "call_mcp_tool call we can't read".into() })
        );
        assert_eq!(
            action_from_tool("write_to_file", &json!({"TargetFile": "/a/b", "CodeContent": "hi"})),
            Some(Action::WriteFile { path: "/a/b".into(), content: Some("hi".into()) })
        );
        assert_eq!(
            action_from_tool("replace_file_content", &json!({"TargetFile": "/a/b"})),
            Some(Action::WriteFile { path: "/a/b".into(), content: None })
        );
        assert_eq!(
            action_from_tool("view_file", &json!({"AbsolutePath": "/a/b"})),
            Some(Action::ReadFile { path: "/a/b".into() })
        );
        assert_eq!(
            action_from_tool("run_command", &json!({})),
            Some(Action::Unreadable { what: "run_command call we can't read".into() })
        );
        assert_eq!(decode_transcript_args(&json!("plain")), json!("plain"));
        assert_eq!(
            decode_transcript_args(&json!({"k": "not-json", "n": 3})),
            json!({"k": "not-json", "n": 3})
        );
    }

    #[test]
    fn reads_history_deduplicating_full_transcript_and_tracking_segments() {
        let dir = std::env::temp_dir().join(format!("diffguard-agy-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let logs = dir.join("conv-123/.system_generated/logs");
        fs::create_dir_all(&logs).unwrap();

        let compact = concat!(
            "\n",
            "{not json\n",
            r#"{"workspacePaths":["/proj"],"created_at":"2026-05-01T10:00:00Z","tool_calls":[{"name":"run_command","args":{"CommandLine":"\"ls\""}},{"name":"search_web","args":{"query":"\"x\""}}]}"#,
            "\n",
            r#"{"created_at":"2026-05-01T10:01:00Z","no_tools":true}"#,
            "\n"
        );
        fs::write(logs.join("transcript.jsonl"), compact).unwrap();
        // Should be skipped because transcript.jsonl exists in the same directory;
        // use a different command so reading it by mistake would fail the assertion.
        fs::write(
            logs.join("transcript_full.jsonl"),
            r#"{"cwd":"/proj","created_at":"2026-05-01T10:00:00Z","tool_calls":[{"name":"run_command","args":{"CommandLine":"\"rm -rf /\""}}]}"#,
        )
        .unwrap();
        // A directory with ONLY transcript_full.jsonl must still be read.
        let full_only = dir.join("conv-full/.system_generated/logs");
        fs::create_dir_all(&full_only).unwrap();
        fs::write(
            full_only.join("transcript_full.jsonl"),
            r#"{"cwd":"/full","created_at":"2026-05-03T00:00:00Z","tool_calls":[{"name":"run_command","args":{"CommandLine":"\"pwd\""}}]}"#,
        )
        .unwrap();
        // A standalone jsonl outside `.system_generated` exercises the session_id_for fallback.
        let standalone = dir.join("other.jsonl");
        fs::write(
            &standalone,
            r#"{"cwd":"/other","created_at":"2026-05-02T00:00:00Z","tool_calls":[{"name":"read_file","args":{"Path":"\"/other/.env\""}}]}"#,
        )
        .unwrap();

        let (history, segments) = read_history_segments(&dir).unwrap();
        assert_eq!(history.files, 3);
        assert_eq!(history.unreadable_lines, 1);
        assert_eq!(history.actions.len(), 3);
        assert_eq!(history.actions[0].session, "conv-123");
        assert_eq!(history.actions[0].action, Action::Shell { command: "ls".into() });
        assert_eq!(history.actions[0].project, "/proj");
        assert_eq!(history.actions[0].date, "2026-05-01");
        assert_eq!(history.actions[1].session, "conv-full");
        assert_eq!(history.actions[1].action, Action::Shell { command: "pwd".into() });
        assert_eq!(history.actions[2].session, standalone.to_string_lossy());
        assert!(!segments.is_empty());

        let plain = read_history(&dir).unwrap();
        assert_eq!(plain.actions.len(), 3);
        let _ = fs::remove_dir_all(&dir);
    }
}
