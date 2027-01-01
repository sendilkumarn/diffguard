//! The live hook. Any failure here must block, not let the action through.

use std::io::{self, Read, Write};
use std::panic;
use std::process::ExitCode;

use diffguard::adapters::{agy, claude_code, codex, cursor, gemini};
use diffguard::{Decision, Verdict, decide};
use serde_json::Value;

use super::{AgentTarget, Result, home, live_context, load_rules, log, word};

/// Claude Code and Codex treat exit code 2 as "block"; most others let the action run.
const BLOCK: u8 = 2;
const MAX_INPUT: u64 = 64 << 20;

pub fn run(agent: Option<AgentTarget>) -> ExitCode {
    // The default message could echo part of a command, and commands can hold secrets.
    panic::set_hook(Box::new(|_| {}));
    match panic::catch_unwind(|| check(agent)) {
        Ok(Ok(())) => ExitCode::SUCCESS,
        Ok(Err(e)) => {
            let msg = format!("diffguard could not check this action, so it was blocked. {e}");
            emit_error(agent, &msg)
        }
        Err(_) => {
            let msg = "diffguard crashed while checking this action, so it was blocked.";
            emit_error(agent, msg)
        }
    }
}

fn emit_error(agent: Option<AgentTarget>, msg: &str) -> ExitCode {
    if agent == Some(AgentTarget::Agy) {
        // Antigravity fails open on non-zero exit codes in user/workspace hooks
        // and blocks on stdout `{"decision": "deny", "reason": "..."}` with exit 0.
        if let Some(reply) = agy::hook_reply(Verdict::Block, msg) {
            let _ = writeln!(io::stdout().lock(), "{reply}");
        }
        eprintln!("{msg}");
        return ExitCode::SUCCESS;
    }
    if agent == Some(AgentTarget::Gemini) {
        if let Some(reply) = gemini::hook_reply(Verdict::Block, msg) {
            let _ = writeln!(io::stdout().lock(), "{reply}");
        }
        eprintln!("{msg}");
        return ExitCode::from(BLOCK);
    }
    if agent == Some(AgentTarget::Cursor) {
        if let Some(reply) = cursor::hook_reply(Verdict::Block, msg) {
            let _ = writeln!(io::stdout().lock(), "{reply}");
        }
        eprintln!("{msg}");
        return ExitCode::from(BLOCK);
    }
    eprintln!("{msg}");
    ExitCode::from(BLOCK)
}

fn check(agent: Option<AgentTarget>) -> Result<()> {
    let mut text = String::new();
    io::stdin().take(MAX_INPUT).read_to_string(&mut text)?;

    let resolved = match agent {
        Some(a) => a,
        None => {
            let raw: Value =
                serde_json::from_str(&text).map_err(|e| format!("Unexpected input: {e}"))?;
            if raw.get("toolCall").is_some() { AgentTarget::Agy } else { AgentTarget::Claude }
        }
    };

    let mut cursor_supports_ask = false;
    let (actions, cwd, project, session_id) = match resolved {
        AgentTarget::Claude => {
            let input: claude_code::HookInput =
                serde_json::from_str(&text).map_err(|e| format!("Unexpected input: {e}"))?;
            let Some(action) = claude_code::action_from_tool(&input.tool_name, &input.tool_input)
            else {
                return Ok(());
            };
            let project = std::env::var("CLAUDE_PROJECT_DIR").unwrap_or_else(|_| input.cwd.clone());
            (vec![action], input.cwd, project, input.session_id)
        }
        AgentTarget::Codex => {
            let input: codex::HookInput =
                serde_json::from_str(&text).map_err(|e| format!("Unexpected input: {e}"))?;
            let actions = codex::actions_from_tool(&input.tool_name, &input.tool_input);
            if actions.is_empty() {
                return Ok(());
            }
            let project = input.cwd.clone();
            (actions, input.cwd, project, input.session_id)
        }
        AgentTarget::Agy => {
            let input: agy::HookInput =
                serde_json::from_str(&text).map_err(|e| format!("Unexpected input: {e}"))?;
            let Some(action) = agy::action_from_tool(&input.tool_call.name, &input.tool_call.args)
            else {
                return Ok(());
            };
            let project = input
                .workspace_paths
                .first()
                .filter(|p| !p.is_empty())
                .cloned()
                .unwrap_or_else(|| input.cwd.clone());
            let cwd = if input.cwd.is_empty() { project.clone() } else { input.cwd };
            (vec![action], cwd, project, input.conversation_id)
        }
        AgentTarget::Gemini => {
            let input: gemini::HookInput =
                serde_json::from_str(&text).map_err(|e| format!("Unexpected input: {e}"))?;
            let Some(action) = gemini::action_from_tool(&input.tool_name, &input.tool_input) else {
                return Ok(());
            };
            let project = input.cwd.clone();
            (vec![action], input.cwd, project, input.session_id)
        }
        AgentTarget::Cursor => {
            let input: cursor::HookInput =
                serde_json::from_str(&text).map_err(|e| format!("Unexpected input: {e}"))?;
            cursor_supports_ask = input.supports_ask();
            let Some(action) = input.action() else {
                return Ok(());
            };
            let project = input
                .workspace_roots
                .first()
                .filter(|p| !p.is_empty())
                .cloned()
                .unwrap_or_else(|| input.cwd.clone());
            let cwd = if input.cwd.is_empty() { project.clone() } else { input.cwd };
            (vec![action], cwd, project, input.conversation_id)
        }
    };

    let home = home()?;
    let rules = load_rules(&home, Some(&project))?;
    let ctx = live_context(&cwd, &project, &home);
    let decision = decide_all(&actions, &ctx, &rules);
    let reason_text = reason(&decision);

    let reply = match resolved {
        AgentTarget::Claude => claude_code::hook_reply(decision.verdict, &reason_text),
        AgentTarget::Codex => codex::hook_reply(decision.verdict, &reason_text),
        AgentTarget::Agy => agy::hook_reply(decision.verdict, &reason_text),
        AgentTarget::Gemini => gemini::hook_reply(decision.verdict, &reason_text),
        AgentTarget::Cursor => {
            cursor::hook_reply_for(decision.verdict, &reason_text, cursor_supports_ask)
        }
    };

    if let Some(reply) = reply {
        let mut out = io::stdout().lock();
        writeln!(out, "{reply}")?;
        out.flush()?;
        // A full disk should not stop work, and the reply is already sent.
        if std::env::var_os("DIFFGUARD_NO_LOG").is_none() {
            let _ = log::record(&home, &session_id, &project, &decision);
        }
    }
    Ok(())
}

fn decide_all(
    actions: &[diffguard::Action],
    ctx: &diffguard::Context,
    rules: &diffguard::Rules,
) -> Decision {
    let mut verdict = Verdict::Silent;
    let mut reasons = Vec::new();
    for action in actions {
        let d = decide(action, ctx, rules);
        if d.verdict > verdict {
            verdict = d.verdict;
        }
        reasons.extend(d.reasons);
    }
    Decision { verdict, reasons }
}

fn reason(decision: &Decision) -> String {
    let mut lines: Vec<String> = decision
        .reasons
        .iter()
        .take(5)
        .map(|(_, e)| format!("{}: {}", e.kind.describe(), e.detail))
        .collect();
    if decision.reasons.len() > 5 {
        lines.push(format!("and {} more", decision.reasons.len() - 5));
    }
    let advice = match decision.verdict {
        Verdict::Block => " Do not look for another way to do this; ask the user.",
        _ => "",
    };
    format!("diffguard ({}): {}.{advice}", word(decision.verdict), lines.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use diffguard::{Effect, Kind};

    #[test]
    fn reason_formats_verdict_advice_and_truncates_beyond_five() {
        let ask = Decision {
            verdict: Verdict::Ask,
            reasons: vec![(Verdict::Ask, Effect::new(Kind::ForcePush, "git push --force"))],
        };
        let msg = reason(&ask);
        assert!(msg.starts_with("diffguard (ask):"));
        assert!(msg.contains("git push --force"));
        assert!(!msg.contains("Do not look for another way"));

        let many_reasons: Vec<_> = (0..7)
            .map(|i| (Verdict::Block, Effect::new(Kind::DeleteCritical, format!("/p{i}"))))
            .collect();
        let block = Decision { verdict: Verdict::Block, reasons: many_reasons };
        let msg = reason(&block);
        assert!(msg.starts_with("diffguard (block):"));
        assert!(msg.contains("and 2 more"));
        assert!(msg.contains("Do not look for another way to do this; ask the user."));
    }

    #[test]
    fn emit_error_uses_agent_specific_exit_code() {
        assert_eq!(emit_error(None, "boom"), ExitCode::from(BLOCK));
        assert_eq!(emit_error(Some(AgentTarget::Claude), "boom"), ExitCode::from(BLOCK));
        assert_eq!(emit_error(Some(AgentTarget::Codex), "boom"), ExitCode::from(BLOCK));
        assert_eq!(emit_error(Some(AgentTarget::Agy), "boom"), ExitCode::SUCCESS);
    }
}
