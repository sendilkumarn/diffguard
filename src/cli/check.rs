//! The live hook. Any failure here must block, not let the action through.

use std::io::{self, Read, Write};
use std::panic;
use std::process::ExitCode;

use diffguard::adapters::claude_code::{HookInput, action_from_tool, hook_reply};
use diffguard::{Decision, Verdict, decide};

use super::{Result, home, live_context, load_rules, log, word};

/// Claude Code treats exit code 2 as "block"; most others let the action run.
const BLOCK: u8 = 2;
const MAX_INPUT: u64 = 64 << 20;

pub fn run() -> ExitCode {
    // The default message could echo part of a command, and commands can hold secrets.
    panic::set_hook(Box::new(|_| {}));
    match panic::catch_unwind(check) {
        Ok(Ok(())) => ExitCode::SUCCESS,
        Ok(Err(e)) => {
            eprintln!("diffguard could not check this action, so it was blocked. {e}");
            ExitCode::from(BLOCK)
        }
        Err(_) => {
            eprintln!("diffguard crashed while checking this action, so it was blocked.");
            ExitCode::from(BLOCK)
        }
    }
}

fn check() -> Result<()> {
    let mut text = String::new();
    io::stdin().take(MAX_INPUT).read_to_string(&mut text)?;
    let input: HookInput =
        serde_json::from_str(&text).map_err(|e| format!("Unexpected input: {e}"))?;
    let Some(action) = action_from_tool(&input.tool_name, &input.tool_input) else {
        return Ok(());
    };
    let home = home()?;
    let project = std::env::var("CLAUDE_PROJECT_DIR").unwrap_or_else(|_| input.cwd.clone());
    let rules = load_rules(&home, Some(&project))?;
    let decision = decide(&action, &live_context(&input.cwd, &project, &home), &rules);

    if let Some(reply) = hook_reply(decision.verdict, &reason(&decision)) {
        let mut out = io::stdout().lock();
        writeln!(out, "{reply}")?;
        out.flush()?;
        // A full disk should not stop work, and the reply is already sent.
        if std::env::var_os("DIFFGUARD_NO_LOG").is_none() {
            let _ = log::record(&home, &input.session_id, &project, &decision);
        }
    }
    Ok(())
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
