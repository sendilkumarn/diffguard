//! Standalone MCP stdio proxy: wraps any MCP server and guards `tools/call`.
//!
//! Useful for MCP clients that do not expose `PreToolUse` hooks.

use std::env;
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;

use diffguard::adapters::mcp;
use diffguard::{Context, Decision, Rules, Verdict, decide};
use serde_json::{Value, json};

use super::{Result, home, live_context, load_rules, log, word};

/// JSON-RPC error code returned when diffguard stops a tool call.
const BLOCKED_CODE: i64 = -32001;
/// JSON-RPC standard Parse error code for unparseable client frames.
const PARSE_ERROR_CODE: i64 = -32700;

pub fn run(server: Option<String>, command: Vec<String>) -> Result<ExitCode> {
    let Some((program, args)) = command.split_first() else {
        return Err(
            "missing MCP server command (usage: diffguard mcp-proxy -- <cmd> [args...])".into()
        );
    };
    let server_name = server.unwrap_or_else(|| {
        Path::new(program).file_stem().and_then(|s| s.to_str()).unwrap_or("mcp").to_string()
    });
    let home = home()?;
    let cwd = env::current_dir()?.to_string_lossy().into_owned();
    let rules = load_rules(&home, Some(&cwd))?;
    let ctx = live_context(&cwd, &cwd, &home);

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("could not start MCP server `{program}`: {e}"))?;

    let mut child_stdin = child.stdin.take().ok_or("failed to open MCP server stdin")?;
    let child_stdout = child.stdout.take().ok_or("failed to open MCP server stdout")?;

    let stdout_lock = Arc::new(Mutex::new(io::stdout()));
    let out_for_child = Arc::clone(&stdout_lock);
    let reader_thread = thread::spawn(move || {
        let mut reader = BufReader::new(child_stdout);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            if let Ok(mut out) = out_for_child.lock() {
                let _ = out.write_all(line.as_bytes());
                let _ = out.flush();
            }
            line.clear();
        }
    });

    let stdin = io::stdin();
    let mut line = String::new();
    let mut stdin_reader = BufReader::new(stdin.lock());
    while stdin_reader.read_line(&mut line)? != 0 {
        let outcome = inspect_rpc_line(&line, &server_name, &ctx, &rules);
        if let Some(forward) = outcome.forward {
            child_stdin.write_all(forward.as_bytes())?;
            child_stdin.flush()?;
        }
        if let Some(reply) = outcome.reply
            && let Ok(mut out) = stdout_lock.lock()
        {
            writeln!(out, "{reply}")?;
            out.flush()?;
        }
        if env::var_os("DIFFGUARD_NO_LOG").is_none() {
            for decision in &outcome.denied {
                let _ = log::record(&home, "mcp-proxy", &cwd, decision);
            }
        }
        line.clear();
    }

    drop(child_stdin);
    let _ = reader_thread.join();
    let status = child.wait()?;
    Ok(if status.success() { ExitCode::SUCCESS } else { ExitCode::FAILURE })
}

#[derive(Debug)]
struct RpcOutcome {
    forward: Option<String>,
    reply: Option<Value>,
    denied: Vec<Decision>,
}

enum SingleAction {
    Forward,
    Deny { reply: Option<Value>, decision: Decision },
}

fn inspect_rpc_line(line: &str, server: &str, ctx: &Context, rules: &Rules) -> RpcOutcome {
    if line.trim().is_empty() {
        return RpcOutcome { forward: None, reply: None, denied: vec![] };
    }
    let Ok(msg) = serde_json::from_str::<Value>(line) else {
        let reply = json!({
            "jsonrpc": "2.0",
            "id": Value::Null,
            "error": {
                "code": PARSE_ERROR_CODE,
                "message": "diffguard (block): unparseable JSON-RPC message was blocked.",
            }
        });
        return RpcOutcome { forward: None, reply: Some(reply), denied: vec![] };
    };
    if let Value::Array(items) = msg {
        let mut allowed = Vec::new();
        let mut replies = Vec::new();
        let mut denied = Vec::new();
        for item in items {
            match inspect_single(&item, server, ctx, rules) {
                SingleAction::Forward => allowed.push(item),
                SingleAction::Deny { reply, decision } => {
                    if let Some(r) = reply {
                        replies.push(r);
                    }
                    denied.push(decision);
                }
            }
        }
        if denied.is_empty() {
            return RpcOutcome { forward: Some(line.to_string()), reply: None, denied };
        }
        let forward = if allowed.is_empty() {
            None
        } else {
            serde_json::to_string(&Value::Array(allowed)).ok().map(|s| format!("{s}\n"))
        };
        let reply = (!replies.is_empty()).then_some(Value::Array(replies));
        return RpcOutcome { forward, reply, denied };
    }

    match inspect_single(&msg, server, ctx, rules) {
        SingleAction::Forward => {
            RpcOutcome { forward: Some(line.to_string()), reply: None, denied: vec![] }
        }
        SingleAction::Deny { reply, decision } => {
            RpcOutcome { forward: None, reply, denied: vec![decision] }
        }
    }
}

fn inspect_single(msg: &Value, server: &str, ctx: &Context, rules: &Rules) -> SingleAction {
    if msg.get("method").and_then(Value::as_str) != Some("tools/call") {
        return SingleAction::Forward;
    }
    let action = match msg.pointer("/params/name").and_then(Value::as_str) {
        Some(tool) if !tool.is_empty() => {
            let args = msg.pointer("/params/arguments").unwrap_or(&Value::Null);
            let full_name = if tool.starts_with("mcp__") || tool.starts_with("MCP:") {
                tool.to_string()
            } else {
                format!("mcp__{server}__{tool}")
            };
            let Some(action) = mcp::action_from_tool(&full_name, args) else {
                return SingleAction::Forward;
            };
            action
        }
        _ => diffguard::Action::Unreadable { what: "MCP tools/call without a tool name".into() },
    };
    let decision = decide(&action, ctx, rules);
    if decision.verdict == Verdict::Silent {
        return SingleAction::Forward;
    }
    let message = format_reason(&decision);
    let reply = msg.get("id").map(|id| {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": BLOCKED_CODE,
                "message": message,
            }
        })
    });
    SingleAction::Deny { reply, decision }
}

fn format_reason(decision: &Decision) -> String {
    let reasons: Vec<String> = decision
        .reasons
        .iter()
        .take(5)
        .map(|(_, e)| format!("{}: {}", e.kind.describe(), e.detail))
        .collect();
    format!("diffguard ({}): {}.", word(decision.verdict), reasons.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use diffguard::Mode;

    #[test]
    fn forwards_non_tool_calls_and_safe_tools_and_blocks_dangerous_ones() {
        let ctx = Context::new("/home/u/app", "/home/u/app", "/home/u");
        let rules = Rules::from_mode(Mode::Balanced);

        // Non-tools/call JSON-RPC methods pass through untouched.
        let list = r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#;
        let out = inspect_rpc_line(list, "fs", &ctx, &rules);
        assert_eq!(out.forward.as_deref(), Some(list));
        assert!(out.reply.is_none());
        assert!(out.denied.is_empty());

        // Safe read-only MCP tool passes through.
        let safe = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_directory","arguments":{"path":"/home/u/app"}}}"#;
        let out = inspect_rpc_line(safe, "fs", &ctx, &rules);
        assert_eq!(out.forward.as_deref(), Some(safe));
        assert!(out.denied.is_empty());

        // Destructive shell command via MCP is denied with matching JSON-RPC id.
        let danger = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_command","arguments":{"command":"rm -rf /"}}}"#;
        let out = inspect_rpc_line(danger, "shell", &ctx, &rules);
        assert!(out.forward.is_none());
        assert_eq!(out.denied.len(), 1);
        assert_eq!(out.denied[0].verdict, Verdict::Block);
        let reply = out.reply.unwrap();
        assert_eq!(reply["id"], 3);
        assert_eq!(reply["error"]["code"], BLOCKED_CODE);
        assert!(reply["error"]["message"].as_str().unwrap().contains("diffguard (block)"));

        // Unreadable dangerous tool name fails closed.
        let drop_table = r#"{"jsonrpc":"2.0","id":"req-4","method":"tools/call","params":{"name":"drop_table","arguments":{}}}"#;
        let out = inspect_rpc_line(drop_table, "db", &ctx, &rules);
        assert!(out.forward.is_none());
        assert_eq!(out.denied.len(), 1);

        // Malformed tools/call without a tool name or with an empty name fails closed.
        let malformed = r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{}}"#;
        let out = inspect_rpc_line(malformed, "db", &ctx, &rules);
        assert!(out.forward.is_none());
        assert_eq!(out.denied.len(), 1);
        let empty_name = r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":""}}"#;
        let out = inspect_rpc_line(empty_name, "db", &ctx, &rules);
        assert!(out.forward.is_none());
        assert_eq!(out.denied.len(), 1);

        // Pre-prefixed `MCP:` and `mcp__` tool names are recognized directly.
        let cursor_prefixed = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"MCP:read_file","arguments":{"path":"/home/u/app/.env"}}}"#;
        let out = inspect_rpc_line(cursor_prefixed, "fs", &ctx, &rules);
        assert!(out.forward.is_none());
        assert_eq!(out.denied.len(), 1);
        let claude_prefixed = r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"mcp__fs__read_file","arguments":{"path":"/home/u/app/.env"}}}"#;
        let out = inspect_rpc_line(claude_prefixed, "fs", &ctx, &rules);
        assert!(out.forward.is_none());
        assert_eq!(out.denied.len(), 1);

        // JSON-RPC 2.0 batch with all safe items forwards untouched.
        let safe_batch = r#"[{"jsonrpc":"2.0","id":10,"method":"tools/list","params":{}}]"#;
        let out = inspect_rpc_line(safe_batch, "fs", &ctx, &rules);
        assert_eq!(out.forward.as_deref(), Some(safe_batch));
        assert!(out.reply.is_none());

        // JSON-RPC 2.0 batch with all dangerous items forwards nothing and returns an error array.
        let danger_batch = r#"[{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"run_command","arguments":{"command":"rm -rf /"}}}]"#;
        let out = inspect_rpc_line(danger_batch, "shell", &ctx, &rules);
        assert!(out.forward.is_none());
        assert_eq!(out.denied.len(), 1);
        assert_eq!(out.reply.unwrap()[0]["id"], 11);

        // Mixed JSON-RPC 2.0 batch forwards only the safe item and denies the dangerous one.
        let mixed_batch = r#"[{"jsonrpc":"2.0","id":12,"method":"tools/list","params":{}},{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"run_command","arguments":{"command":"rm -rf /"}}}]"#;
        let out = inspect_rpc_line(mixed_batch, "shell", &ctx, &rules);
        let fwd: Value = serde_json::from_str(out.forward.as_deref().unwrap()).unwrap();
        assert_eq!(fwd.as_array().unwrap().len(), 1);
        assert_eq!(fwd[0]["id"], 12);
        let reply = out.reply.unwrap();
        assert_eq!(reply.as_array().unwrap().len(), 1);
        assert_eq!(reply[0]["id"], 13);

        // Blank lines are ignored; unparseable lines fail closed with JSON-RPC -32700.
        let blank = inspect_rpc_line("   \n", "shell", &ctx, &rules);
        assert!(blank.forward.is_none());
        assert!(blank.reply.is_none());
        let corrupt = inspect_rpc_line("{not json", "shell", &ctx, &rules);
        assert!(corrupt.forward.is_none());
        assert_eq!(corrupt.reply.unwrap()["error"]["code"], PARSE_ERROR_CODE);
    }
}
