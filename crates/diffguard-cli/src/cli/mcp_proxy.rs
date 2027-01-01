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
    while stdin_reader.read_line(&mut line)? > 0 {
        match inspect_rpc_line(&line, &server_name, &ctx, &rules) {
            RpcAction::Forward => {
                child_stdin.write_all(line.as_bytes())?;
                child_stdin.flush()?;
            }
            RpcAction::Deny { reply, decision } => {
                if let Some(reply) = reply
                    && let Ok(mut out) = stdout_lock.lock()
                {
                    writeln!(out, "{reply}")?;
                    out.flush()?;
                }
                if env::var_os("DIFFGUARD_NO_LOG").is_none() {
                    let _ = log::record(&home, "mcp-proxy", &cwd, &decision);
                }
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
enum RpcAction {
    Forward,
    Deny { reply: Option<Value>, decision: Decision },
}

fn inspect_rpc_line(line: &str, server: &str, ctx: &Context, rules: &Rules) -> RpcAction {
    let Ok(msg) = serde_json::from_str::<Value>(line) else {
        return RpcAction::Forward;
    };
    if msg.get("method").and_then(Value::as_str) != Some("tools/call") {
        return RpcAction::Forward;
    }
    let Some(tool) = msg.pointer("/params/name").and_then(Value::as_str) else {
        return RpcAction::Forward;
    };
    let args = msg.pointer("/params/arguments").unwrap_or(&Value::Null);
    let full_name =
        if tool.starts_with("mcp__") { tool.to_string() } else { format!("mcp__{server}__{tool}") };
    let Some(action) = mcp::action_from_tool(&full_name, args) else {
        return RpcAction::Forward;
    };
    let decision = decide(&action, ctx, rules);
    if decision.verdict == Verdict::Silent {
        return RpcAction::Forward;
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
    RpcAction::Deny { reply, decision }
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
        assert!(matches!(inspect_rpc_line(list, "fs", &ctx, &rules), RpcAction::Forward));

        // Safe read-only MCP tool passes through.
        let safe = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_directory","arguments":{"path":"/home/u/app"}}}"#;
        assert!(matches!(inspect_rpc_line(safe, "fs", &ctx, &rules), RpcAction::Forward));

        // Destructive shell command via MCP is denied with matching JSON-RPC id.
        let danger = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_command","arguments":{"command":"rm -rf /"}}}"#;
        match inspect_rpc_line(danger, "shell", &ctx, &rules) {
            RpcAction::Deny { reply, decision } => {
                assert_eq!(decision.verdict, Verdict::Block);
                let reply = reply.unwrap();
                assert_eq!(reply["id"], 3);
                assert_eq!(reply["error"]["code"], BLOCKED_CODE);
                assert!(reply["error"]["message"].as_str().unwrap().contains("diffguard (block)"));
            }
            RpcAction::Forward => panic!("expected dangerous MCP call to be denied"),
        }

        // Unreadable dangerous tool name fails closed.
        let drop_table = r#"{"jsonrpc":"2.0","id":"req-4","method":"tools/call","params":{"name":"drop_table","arguments":{}}}"#;
        assert!(matches!(inspect_rpc_line(drop_table, "db", &ctx, &rules), RpcAction::Deny { .. }));
    }
}
