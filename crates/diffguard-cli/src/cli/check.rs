//! The live hook. Any failure here must block, not let the action through.

use std::io::{self, Read, Write};
use std::panic;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use diffguard::adapters::{agy, claude_code, codex, cursor, gemini};
use diffguard::{Action, Decision, Verdict, decide};
use serde_json::Value;

use super::{AgentTarget, Result, find_project_root, home, live_context, load_rules, log, word};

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
            let project = std::env::var("CLAUDE_PROJECT_DIR")
                .unwrap_or_else(|_| find_project_root(&input.cwd));
            (vec![action], input.cwd, project, input.session_id)
        }
        AgentTarget::Codex => {
            let input: codex::HookInput =
                serde_json::from_str(&text).map_err(|e| format!("Unexpected input: {e}"))?;
            let actions = codex::actions_from_tool(&input.tool_name, &input.tool_input);
            if actions.is_empty() {
                return Ok(());
            }
            let cwd = codex::command_cwd(&input.tool_input, &input.cwd);
            let project = find_project_root(&input.cwd);
            (actions, cwd, project, input.session_id)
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
            let actions = gemini::actions_from_tool(&input.tool_name, &input.tool_input);
            if actions.is_empty() {
                return Ok(());
            }
            let cwd = gemini::command_cwd(&input.tool_name, &input.tool_input, &input.cwd);
            let project = find_project_root(&input.cwd);
            (actions, cwd, project, input.session_id)
        }
        AgentTarget::Cursor => {
            let input: cursor::HookInput =
                serde_json::from_str(&text).map_err(|e| format!("Unexpected input: {e}"))?;
            if input.tool_name.is_empty() && input.command.is_none() {
                return Err("Unexpected input: missing tool_name and command".into());
            }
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
    let mut decision = decide_all(&actions, &ctx, &rules);
    let canonical_actions = canonical_symlink_actions(&actions, &cwd);
    if !canonical_actions.is_empty() {
        let canonical_ctx = canonicalize_context(&ctx);
        let canon_decision = decide_all(&canonical_actions, &canonical_ctx, &rules);
        decision.verdict = decision.verdict.max(canon_decision.verdict);
        decision.reasons.extend(canon_decision.reasons);
    }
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

/// For live actions, collect canonicalized symlink targets when they resolve
/// to a different path on disk (including nonexistent targets under symlinked
/// directories and path tokens in shell commands).
fn canonical_symlink_actions(actions: &[Action], cwd: &str) -> Vec<Action> {
    let mut out = Vec::new();
    for action in actions {
        let resolved = match action {
            Action::WriteFile { path, content } => resolve_on_disk(path, cwd)
                .map(|p| Action::WriteFile { path: p, content: content.clone() }),
            Action::ReadFile { path } => {
                resolve_on_disk(path, cwd).map(|p| Action::ReadFile { path: p })
            }
            Action::DeleteFile { path, recursive } => resolve_on_disk(path, cwd)
                .map(|p| Action::DeleteFile { path: p, recursive: *recursive }),
            Action::Shell { command } => {
                rewrite_shell_symlinks(command, cwd).map(|command| Action::Shell { command })
            }
            Action::PowerShell { command } => {
                rewrite_shell_symlinks(command, cwd).map(|command| Action::PowerShell { command })
            }
            _ => None,
        };
        if let Some(extra) = resolved
            && &extra != action
        {
            out.push(extra);
        }
    }
    out
}

/// Rewrites path tokens inside a shell command that cross a symlink on disk
/// so the analyzer also evaluates the canonical target.
fn rewrite_shell_symlinks(command: &str, cwd: &str) -> Option<String> {
    let mut changed = false;
    let mut out = Vec::new();
    for (idx, word) in command.split_whitespace().enumerate() {
        let (prefix, rest) = split_redir_prefix(word);
        let candidate = rest.trim_matches(['"', '\'']);
        let is_path_like = !candidate.is_empty()
            && !candidate.starts_with('-')
            && (candidate.contains('/')
                || (idx > 0 && {
                    let p = Path::new(cwd).join(candidate);
                    p.symlink_metadata().is_ok()
                }));
        if is_path_like && let Some(canon) = resolve_on_disk(candidate, cwd) {
            changed = true;
            if canon.contains(' ') {
                out.push(format!("{prefix}'{}'", canon.replace('\'', "'\\''")));
            } else {
                out.push(format!("{prefix}{canon}"));
            }
            continue;
        }
        out.push(word.to_string());
    }
    changed.then(|| out.join(" "))
}

fn split_redir_prefix(word: &str) -> (&str, &str) {
    for prefix in ["2>>", "&>>", ">>", "2>", "&>", ">", "<"] {
        if let Some(rest) = word.strip_prefix(prefix) {
            return (prefix, rest);
        }
    }
    ("", word)
}

/// Canonicalize context roots so a project opened through a symlinked directory
/// still recognizes its own canonicalized files as inside the project.
fn canonicalize_context<'a>(ctx: &diffguard::Context<'a>) -> diffguard::Context<'a> {
    let canon = |p: &str| {
        std::fs::canonicalize(p)
            .map(|c| c.to_string_lossy().into_owned())
            .unwrap_or_else(|_| p.to_string())
    };
    let mut out =
        diffguard::Context::new(&canon(&ctx.cwd), &canon(&ctx.project), &canon(&ctx.home));
    out.worktrees = ctx.worktrees.iter().map(|w| canon(w)).collect();
    out.read_script = ctx.read_script;
    out
}

fn resolve_on_disk(path: &str, cwd: &str) -> Option<String> {
    let raw = Path::new(path);
    let abs: PathBuf = if raw.is_absolute() { raw.to_path_buf() } else { Path::new(cwd).join(raw) };
    if let Ok(canonical) = std::fs::canonicalize(&abs) {
        let canonical_str = canonical.to_string_lossy().into_owned();
        return (canonical_str != abs.to_string_lossy()).then_some(canonical_str);
    }
    // Nonexistent target under an existing (possibly symlinked) ancestor directory.
    let mut tail = Vec::new();
    let mut cur = abs.as_path();
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        let Some(parent) = cur.parent() else {
            break;
        };
        if let Ok(mut canonical) = std::fs::canonicalize(parent) {
            for part in tail.into_iter().rev() {
                canonical.push(part);
            }
            let canonical_str = canonical.to_string_lossy().into_owned();
            return (canonical_str != abs.to_string_lossy()).then_some(canonical_str);
        }
        cur = parent;
    }
    None
}

fn decide_all(actions: &[Action], ctx: &diffguard::Context, rules: &diffguard::Rules) -> Decision {
    let mut verdict = Verdict::Silent;
    let mut reasons = Vec::new();
    for action in actions {
        let d = decide(action, ctx, rules);
        verdict = verdict.max(d.verdict);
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

    #[cfg(unix)]
    #[test]
    fn expand_symlinks_resolves_read_write_and_delete() {
        use std::os::unix::fs::symlink;
        let tmp = tempfile::TempDir::new().unwrap();
        let target = tmp.path().join("real.txt");
        std::fs::write(&target, "hi").unwrap();
        let link = tmp.path().join("link.txt");
        symlink(&target, &link).unwrap();
        let cwd = tmp.path().to_str().unwrap();
        let canon = std::fs::canonicalize(&target).unwrap().to_string_lossy().into_owned();
        let actions = vec![
            Action::ReadFile { path: "link.txt".into() },
            Action::WriteFile { path: "link.txt".into(), content: Some("x".into()) },
            Action::DeleteFile { path: "link.txt".into(), recursive: true },
        ];
        let expanded = canonical_symlink_actions(&actions, cwd);
        assert!(expanded.contains(&Action::ReadFile { path: canon.clone() }));
        assert!(
            expanded
                .contains(&Action::WriteFile { path: canon.clone(), content: Some("x".into()) })
        );
        assert!(expanded.contains(&Action::DeleteFile { path: canon, recursive: true }));

        // Nonexistent target under a symlinked directory (single and nested) resolves via ancestor.
        let real_dir = tmp.path().join("real dir");
        std::fs::create_dir_all(&real_dir).unwrap();
        let link_dir = tmp.path().join("link_dir");
        symlink(&real_dir, &link_dir).unwrap();
        let canon_dir = std::fs::canonicalize(&real_dir).unwrap();
        let expected_nested = canon_dir.join("sub").join("new.txt").to_string_lossy().into_owned();
        assert_eq!(
            resolve_on_disk("link_dir/sub/new.txt", cwd).as_deref(),
            Some(expected_nested.as_str())
        );

        // Shell and PowerShell symlink token rewriting (including redirection prefixes and spaces).
        let shell_actions = vec![
            Action::Shell { command: "echo pwn >link_dir/sub/new.txt".into() },
            Action::PowerShell { command: "Get-Content link.txt".into() },
        ];
        let rewritten = canonical_symlink_actions(&shell_actions, cwd);
        assert!(rewritten.iter().any(|a| matches!(
            a,
            Action::Shell { command } if command.contains(&format!(">'{expected_nested}'"))
        )));
        assert!(rewritten.iter().any(|a| matches!(
            a,
            Action::PowerShell { command } if command.contains("real.txt")
        )));
        // Plain command inside a symlinked cwd must not rewrite command words, flags, or empty redirections.
        let link_cwd = link_dir.to_str().unwrap();
        std::fs::write(real_dir.join("cmd"), "x").unwrap();
        assert_eq!(rewrite_shell_symlinks("cmd -rf > hello", link_cwd), None);
        assert_eq!(split_redir_prefix("2>>out.log"), ("2>>", "out.log"));
        assert_eq!(split_redir_prefix("plain"), ("", "plain"));
    }
}
