use std::collections::{BTreeMap, HashMap};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use diffguard::adapters::{History, Recorded, agy, claude_code, codex, cursor, gemini};
use diffguard::effects::{AnalysisReport, Finding, analyze_findings};
use diffguard::{Action, Context, Kind, Mode, Rules, Verdict};

use super::{AgentScope, AgentTarget, FailOn, Result, ScanFormat, home, load_rules, word};
use serde_json::{Value, json};

/// What earlier actions in a session tell us about later ones.
#[derive(Default)]
struct Session {
    scripts: HashMap<String, String>,
    worktrees: Vec<String>,
}

pub struct ScanOptions {
    pub agent: AgentScope,
    pub mode: Option<Mode>,
    pub path: Option<PathBuf>,
    pub examples: usize,
    pub compare: Option<PathBuf>,
    pub privacy: bool,
    pub format: ScanFormat,
    pub fail_on: Option<FailOn>,
}

pub fn run(opts: ScanOptions) -> Result<bool> {
    let ScanOptions { agent, mode, path, examples, compare, privacy, format, fail_on } = opts;
    if format == ScanFormat::Sarif && (compare.is_some() || privacy) {
        return Err("--format sarif cannot be combined with --compare or --privacy".into());
    }
    let json = format == ScanFormat::Json;
    let sarif = format == ScanFormat::Sarif;
    let home = home()?;
    let (history, segments) = load_history(agent, path, &home)?;

    let mut out = io::stdout().lock();
    let total = history.actions.len();
    let mut summary = json!({
        "schema_version": 1, "actions":total, "files":history.files,
        "unreadable_lines":history.unreadable_lines,"unreadable_files":history.unreadable_files
    });
    if format == ScanFormat::Text {
        writeln!(
            out,
            "Checked {total} actions in {} session files. Nothing was changed or sent.",
            history.files
        )?;
        if history.unreadable_lines + history.unreadable_files > 0 {
            writeln!(
                out,
                "Skipped {} unreadable lines and {} unreadable files.",
                history.unreadable_lines, history.unreadable_files
            )?;
        }
    }
    if privacy {
        let report = super::privacy::report(&history.actions, &segments, &home, examples);
        if json {
            summary["privacy"] = serde_json::to_value(report)?;
            writeln!(out, "{summary}")?;
        } else {
            for upload in report.examples {
                writeln!(
                    out,
                    "Upload requested to {} (action {}) via {}",
                    upload.host, upload.upload_action, upload.tool
                )?;
                writeln!(
                    out,
                    "  Action {} requested a copy of {:?} to {:?}.",
                    upload.copy_action, upload.source, upload.path
                )?;
            }
            writeln!(out, "Linked upload requests: {}", report.count)?;
        }
        return Ok(true);
    }
    let mut rules = load_rules(&home, None)?;
    if let Some(mode) = mode {
        rules.set_mode(mode);
    }
    let proposed = if let Some(path) = compare {
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        Some(Rules::parse(&text, &home).map_err(|e| format!("{}: {e}", path.display()))?)
    } else {
        None
    };
    let mut sessions: HashMap<&str, Session> = HashMap::new();
    let judged: Vec<(&Recorded, Vec<Finding>)> = history
        .actions
        .iter()
        .map(|r| (r, replay(r, sessions.entry(&r.session).or_default(), &home)))
        .collect();

    if let Some(proposed) = proposed {
        let changes = compare_rules(&judged, &rules, &proposed);
        if json {
            summary["changes"] = Value::Array(
                changes
                    .iter()
                    .map(|((before, after, kind), hits)| {
                        json!({
                            "before":word(*before),"after":word(*after),"kind":kind,
                            "count":hits.len(),"examples":action_numbers(hits,examples)
                        })
                    })
                    .collect(),
            );
            writeln!(out, "{summary}")?;
        } else {
            show_changes(&mut out, changes, examples)?;
        }
        return Ok(true);
    }
    let found = findings(&judged, &rules);
    let passed = !exceeds_fail_on(&found, fail_on);
    if sarif {
        writeln!(out, "{}", build_sarif(&judged, &rules))?;
        return Ok(passed);
    }
    if json {
        summary["mode"] = json!(rules.mode().name());
        summary["findings"] = Value::Array(found.iter().map(|((verdict,kind),hits)| json!({
            "verdict":word(verdict.0),"kind":kind,"count":hits.len(),"examples":action_numbers(hits,examples)
        })).collect());
        summary["modes"] = Value::Array(
            Mode::ALL
                .into_iter()
                .map(|mode| {
                    let (ask, block) = mode_counts(&judged, mode);
                    json!({"mode":mode.name(),"ask":ask,"block":block})
                })
                .collect(),
        );
        summary["ports"] = Value::Array(
            port_hits(&judged)
                .map(|(kind, hits)| {
                    json!({
                        "kind":kind,"count":hits.len(),"examples":action_numbers(&hits,examples)
                    })
                })
                .collect(),
        );
        writeln!(out, "{summary}")?;
        return Ok(passed);
    }
    if total == 0 {
        return Ok(passed);
    }
    modes(&mut out, &judged)?;
    show_findings(&mut out, &found, &rules, examples)?;
    ports(&mut out, &judged, examples)?;
    writeln!(out, "\nThese are actions the agent asked for. Some may have been denied or failed.")?;
    Ok(passed)
}

pub(super) fn preview_compare(
    out: &mut impl Write,
    agent: AgentScope,
    path: Option<PathBuf>,
    examples: usize,
    current: &Rules,
    proposed: &Rules,
    home: &str,
) -> Result<()> {
    let (history, _) = load_history(agent, path, home)?;
    writeln!(
        out,
        "Previewing against {} actions in {} session files:",
        history.actions.len(),
        history.files
    )?;
    let mut sessions: HashMap<&str, Session> = HashMap::new();
    let judged: Vec<(&Recorded, Vec<Finding>)> = history
        .actions
        .iter()
        .map(|r| (r, replay(r, sessions.entry(&r.session).or_default(), home)))
        .collect();
    let changes = compare_rules(&judged, current, proposed);
    show_changes(out, changes, examples)?;
    Ok(())
}

fn exceeds_fail_on(found: &Findings, fail_on: Option<FailOn>) -> bool {
    let min = match fail_on {
        None => return false,
        Some(FailOn::Ask) => Verdict::Ask,
        Some(FailOn::Block) => Verdict::Block,
    };
    found.keys().any(|(verdict, _)| verdict.0 >= min)
}

fn sarif_level(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Block => "error",
        Verdict::Ask => "warning",
        Verdict::Silent => "note",
    }
}

fn kind_id(kind: Kind) -> String {
    serde_json::to_value(kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{kind:?}"))
}

fn build_sarif(judged: &[(&Recorded, Vec<Finding>)], rules: &Rules) -> Value {
    let mut rule_defs: BTreeMap<String, &'static str> = BTreeMap::new();
    let mut results = Vec::new();

    for (index, (recorded, effects)) in judged.iter().enumerate() {
        let uri = if recorded.session.is_empty() {
            "session".to_string()
        } else {
            recorded.session.replace('\\', "/")
        };
        for effect in effects {
            let verdict = effect.verdict(rules);
            if verdict == Verdict::Silent {
                continue;
            }
            let rule_id = kind_id(effect.kind);
            rule_defs.entry(rule_id.clone()).or_insert_with(|| effect.kind.describe());
            let mut props = json!({
                "verdict": word(verdict),
                "action": index + 1,
                "date": recorded.date,
                "project": recorded.project,
                "detail": effect.detail,
            });
            if let Some(target) = &effect.target {
                props["target"] = json!(target);
            }
            results.push(json!({
                "ruleId": rule_id,
                "level": sarif_level(verdict),
                "message": {
                    "text": format!("{}: {}", effect.kind.describe(), effect.detail),
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": uri },
                    }
                }],
                "properties": props,
            }));
        }
    }

    let sarif_rules: Vec<Value> = rule_defs
        .into_iter()
        .map(|(id, desc)| {
            json!({
                "id": id,
                "shortDescription": { "text": desc },
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "diffguard",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/sendilkumarn/diffguard",
                    "rules": sarif_rules,
                }
            },
            "results": results,
        }]
    })
}

fn load_history(
    agent: AgentScope,
    path: Option<PathBuf>,
    home: &str,
) -> Result<(History, Vec<usize>)> {
    if let Some(path) = path {
        return match agent {
            AgentScope::Claude => claude_code::read_history_segments(&path),
            AgentScope::Codex => codex::read_history_segments(&path),
            AgentScope::Agy => agy::read_history_segments(&path),
            AgentScope::Gemini => gemini::read_history_segments(&path),
            AgentScope::Cursor => cursor::read_history_segments(&path),
            AgentScope::All => {
                return Err("--path cannot be combined with --agent all".into());
            }
        }
        .map_err(|e| format!("{}: {e}", path.display()).into());
    }
    match agent {
        AgentScope::Claude => {
            let p = default_history_path(AgentTarget::Claude, home);
            claude_code::read_history_segments(&p)
                .map_err(|e| format!("{}: {e}", p.display()).into())
        }
        AgentScope::Codex => {
            let p = default_history_path(AgentTarget::Codex, home);
            codex::read_history_segments(&p).map_err(|e| format!("{}: {e}", p.display()).into())
        }
        AgentScope::Agy => {
            let p = default_history_path(AgentTarget::Agy, home);
            agy::read_history_segments(&p).map_err(|e| format!("{}: {e}", p.display()).into())
        }
        AgentScope::Gemini => {
            let p = default_history_path(AgentTarget::Gemini, home);
            gemini::read_history_segments(&p).map_err(|e| format!("{}: {e}", p.display()).into())
        }
        AgentScope::Cursor => {
            let p = default_history_path(AgentTarget::Cursor, home);
            cursor::read_history_segments(&p).map_err(|e| format!("{}: {e}", p.display()).into())
        }
        AgentScope::All => {
            let mut merged = History::default();
            let mut segments = Vec::new();
            let mut found_any = false;
            for &target in AgentScope::All.targets() {
                let p = default_history_path(target, home);
                if !p.exists() {
                    continue;
                }
                found_any = true;
                let (h, segs) = match target {
                    AgentTarget::Claude => claude_code::read_history_segments(&p),
                    AgentTarget::Codex => codex::read_history_segments(&p),
                    AgentTarget::Agy => agy::read_history_segments(&p),
                    AgentTarget::Gemini => gemini::read_history_segments(&p),
                    AgentTarget::Cursor => cursor::read_history_segments(&p),
                }
                .map_err(|e| format!("{}: {e}", p.display()))?;
                let offset = merged.actions.len();
                merged.actions.extend(h.actions);
                merged.files += h.files;
                merged.unreadable_lines += h.unreadable_lines;
                merged.unreadable_files += h.unreadable_files;
                segments.extend(segs.into_iter().map(|s| s + offset));
            }
            if !found_any {
                return Err(
                    "no session history found for Claude Code, Codex, agy, Gemini CLI, or Cursor"
                        .into(),
                );
            }
            Ok((merged, segments))
        }
    }
}

fn default_history_path(agent: AgentTarget, home: &str) -> PathBuf {
    let home = Path::new(home);
    match agent {
        AgentTarget::Claude => home.join(".claude/projects"),
        AgentTarget::Codex => std::env::var_os("CODEX_HOME")
            .map_or_else(|| home.join(".codex"), PathBuf::from)
            .join("sessions"),
        AgentTarget::Agy => {
            let cli = home.join(".gemini/antigravity-cli/brain");
            if cli.exists() {
                return cli;
            }
            let app = home.join(".gemini/antigravity/brain");
            if app.exists() {
                return app;
            }
            cli
        }
        AgentTarget::Gemini => home.join(".gemini/tmp"),
        AgentTarget::Cursor => home.join(".cursor/projects"),
    }
}

/// Judge a past action using only what its own session had established. The
/// disk is not consulted: files there may have changed since.
fn replay(r: &Recorded, session: &mut Session, home: &str) -> Vec<Finding> {
    // `signals` is ignored on purpose: `analyze` has already folded it into
    // `effects`, and naming it keeps this exhaustive, so a later field is a
    // compile error here rather than a silent omission.
    let mut ctx = Context::new(&r.cwd, &r.project, home);
    let read_script = |path: &str| session.scripts.get(path).cloned();
    ctx.read_script = &read_script;
    ctx.worktrees.clone_from(&session.worktrees);
    let AnalysisReport { effects, written, worktrees, signals: _ } =
        analyze_findings(&r.action, &ctx);
    match &r.action {
        Action::WriteFile { path, content: None }
        | Action::DeleteFile { path, recursive: false } => {
            if let Some(full) = ctx.resolve_path(path) {
                session.scripts.remove(&full);
            }
        }
        Action::DeleteFile { path, recursive: true } => {
            if let Some(full) = ctx.resolve_path(path) {
                let deleted = std::path::Path::new(&full);
                session.scripts.retain(|file, _| !std::path::Path::new(file).starts_with(deleted));
            }
        }
        _ => {}
    }
    session.scripts.extend(written);
    session.worktrees.extend(worktrees);
    effects
}

fn mode_counts(judged: &[(&Recorded, Vec<Finding>)], mode: Mode) -> (usize, usize) {
    let rules = Rules::from_mode(mode);
    let mut ask = 0;
    let mut block = 0;
    for (_, effects) in judged {
        match strongest(effects, &rules).map(|(verdict, _)| verdict) {
            Some(Verdict::Ask) => ask += 1,
            Some(Verdict::Block) => block += 1,
            _ => {}
        }
    }
    (ask, block)
}

fn modes(out: &mut impl Write, judged: &[(&Recorded, Vec<Finding>)]) -> io::Result<()> {
    writeln!(out, "\nHow often each mode would have stepped in:")?;
    for mode in Mode::ALL {
        let (ask, block) = mode_counts(judged, mode);
        let share = 100.0 * (ask + block) as f64 / judged.len() as f64;
        writeln!(out, "  {:<9} {ask:>5} ask  {block:>4} block  ({share:.1}%)", mode.name())?;
    }
    Ok(())
}

type Hits<'a> = Vec<(usize, &'a Recorded, &'a Finding)>;
type Changes<'a> = BTreeMap<(Verdict, Verdict, Kind), Hits<'a>>;
type Findings<'a> = BTreeMap<(std::cmp::Reverse<Verdict>, Kind), Hits<'a>>;

fn action_numbers(hits: &Hits, examples: usize) -> Vec<usize> {
    hits.iter().rev().take(examples).map(|(number, _, _)| *number).collect()
}

/// Match the first reason returned by judge when effects share the highest verdict.
fn strongest<'a>(effects: &'a [Finding], rules: &Rules) -> Option<(Verdict, &'a Finding)> {
    effects.iter().rev().map(|e| (e.verdict(rules), e)).max_by_key(|(verdict, _)| *verdict)
}

/// Count each changed action once, using its strongest reason on the stricter side.
fn compare_rules<'a>(
    judged: &'a [(&Recorded, Vec<Finding>)],
    current: &Rules,
    proposed: &Rules,
) -> Changes<'a> {
    let mut changes = Changes::new();
    for (index, (recorded, effects)) in judged.iter().enumerate() {
        let (Some((before, old_reason)), Some((after, new_reason))) =
            (strongest(effects, current), strongest(effects, proposed))
        else {
            continue;
        };
        if before != after {
            let reason = if before > after { old_reason } else { new_reason };
            changes.entry((before, after, reason.kind)).or_default().push((
                index + 1,
                recorded,
                reason,
            ));
        }
    }
    changes
}

fn show_changes(out: &mut impl Write, changes: Changes, examples: usize) -> io::Result<()> {
    writeln!(out, "Changed decisions (current user rules -> proposed user rules):")?;
    if changes.is_empty() {
        writeln!(out, "  none")?;
    }
    for ((before, after, kind), hits) in changes {
        writeln!(
            out,
            "  {} -> {}: {} ({})",
            word(before),
            word(after),
            kind.describe(),
            hits.len()
        )?;
        show(out, &hits, examples)?;
    }
    Ok(())
}

fn findings<'a>(judged: &'a [(&Recorded, Vec<Finding>)], rules: &Rules) -> Findings<'a> {
    let mut found = Findings::new();
    for (index, (recorded, effects)) in judged.iter().enumerate() {
        for effect in effects {
            let verdict = effect.verdict(rules);
            if verdict != Verdict::Silent {
                let key = (std::cmp::Reverse(verdict), effect.kind);
                found.entry(key).or_default().push((index + 1, recorded, effect));
            }
        }
    }
    found
}

fn show_findings(
    out: &mut impl Write,
    found: &Findings,
    rules: &Rules,
    examples: usize,
) -> io::Result<()> {
    writeln!(out, "\nWhat your rules ({} mode) would flag:", rules.mode().name())?;
    if found.is_empty() {
        writeln!(out, "  nothing")?;
    }
    for ((verdict, kind), hits) in found {
        writeln!(out, "\n  [{}] {} ({})", word(verdict.0), kind.describe(), hits.len())?;
        if *kind == Kind::UnseenCode {
            common_programs(out, hits)?;
        } else {
            show(out, hits, examples)?;
        }
    }
    Ok(())
}

fn port_hits<'a>(
    judged: &'a [(&Recorded, Vec<Finding>)],
) -> impl Iterator<Item = (Kind, Hits<'a>)> {
    [Kind::PublicAccess, Kind::ExposesPort, Kind::OpensPort].into_iter().filter_map(|kind| {
        let hits: Hits = judged
            .iter()
            .enumerate()
            .flat_map(|(i, (r, effects))| effects.iter().map(move |e| (i + 1, *r, e)))
            .filter(|(_, _, e)| e.kind == kind)
            .collect();
        (!hits.is_empty()).then_some((kind, hits))
    })
}

/// Listed whatever the mode, since a port nobody remembers is easy to miss.
fn ports(
    out: &mut impl Write,
    judged: &[(&Recorded, Vec<Finding>)],
    examples: usize,
) -> io::Result<()> {
    writeln!(out, "\nCommands that open ports:")?;
    let mut any = false;
    for (kind, hits) in port_hits(judged) {
        any = true;
        writeln!(out, "\n  {} ({})", kind.describe(), hits.len())?;
        show(out, &hits, examples)?;
    }
    if !any {
        writeln!(out, "  none recognized")?;
    }
    writeln!(out, "\n  Run `diffguard ports` to see what is open right now.")
}

fn show(out: &mut impl Write, hits: &Hits, examples: usize) -> io::Result<()> {
    for (_, r, effect) in hits.iter().rev().take(examples) {
        let project = r.project.rsplit(['/', '\\']).next().unwrap_or("");
        let session = r.session.rsplit(['/', '\\']).next().unwrap_or(&r.session);
        let session = session.strip_suffix(".jsonl").unwrap_or(session);
        writeln!(out, "      {}  {project}  {}  (session {session:.8})", r.date, effect.detail)?;
    }
    Ok(())
}

fn common_programs(out: &mut impl Write, hits: &Hits) -> io::Result<()> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for (_, _, effect) in hits {
        *counts.entry(effect.rule_detail()).or_default() += 1;
    }
    let mut counts: Vec<_> = counts.into_iter().collect();
    counts.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    let top: Vec<String> = counts.iter().take(8).map(|(name, n)| format!("{name} {n}")).collect();
    writeln!(out, "      mostly: {}", top.join(", "))?;
    writeln!(out, "      List programs under `trust` in your rules file to stop being asked.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use diffguard::Effect;
    use tempfile::TempDir;

    fn rec(action: Action, session: &str) -> Recorded {
        Recorded {
            action,
            cwd: "/home/u/app".into(),
            project: "/home/u/app".into(),
            date: "2026-05-01".into(),
            session: session.into(),
        }
    }

    #[test]
    fn default_history_paths_and_load_history_errors() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().to_str().unwrap();
        assert!(default_history_path(AgentTarget::Claude, home).ends_with(".claude/projects"));
        assert!(default_history_path(AgentTarget::Agy, home).ends_with("antigravity-cli/brain"));

        // App fallback when cli brain dir does not exist.
        let app_brain = tmp.path().join(".gemini/antigravity/brain");
        std::fs::create_dir_all(&app_brain).unwrap();
        assert_eq!(default_history_path(AgentTarget::Agy, home), app_brain);

        // --path + --agent all is rejected.
        let err = load_history(AgentScope::All, Some(tmp.path().to_path_buf()), home).unwrap_err();
        assert!(err.to_string().contains("--path cannot be combined"));

        // --agent all with no history dirs reports a clear error.
        let empty_home = TempDir::new().unwrap();
        let err =
            load_history(AgentScope::All, None, empty_home.path().to_str().unwrap()).unwrap_err();
        assert!(err.to_string().contains("no session history found"));
    }

    #[test]
    fn sarif_helpers_and_builder_cover_all_levels_and_locations() {
        assert_eq!(sarif_level(Verdict::Block), "error");
        assert_eq!(sarif_level(Verdict::Ask), "warning");
        assert_eq!(sarif_level(Verdict::Silent), "note");
        assert_eq!(kind_id(Kind::DeleteCritical), "delete_critical");

        let r1 = rec(Action::Shell { command: "rm -rf /".into() }, "");
        let r2 = rec(Action::Shell { command: "git push --force".into() }, r"dir\s2.jsonl");
        let judged: Vec<(&Recorded, Vec<Finding>)> = vec![
            (
                &r1,
                vec![
                    Finding::from(Effect::at(Kind::DeleteCritical, "/", Some("/".into()))),
                    Finding::from(Effect::new(Kind::OpensPort, "3000")),
                ],
            ),
            (&r2, vec![Finding::from(Effect::new(Kind::ForcePush, "git push --force"))]),
        ];
        let sarif = build_sarif(&judged, &Rules::default());
        assert_eq!(sarif["version"], "2.1.0");
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["ruleId"], "delete_critical");
        assert_eq!(results[0]["level"], "error");
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "session"
        );
        assert_eq!(results[0]["properties"]["action"], 1);
        assert_eq!(results[0]["properties"]["target"], "/");
        assert_eq!(results[1]["ruleId"], "force_push");
        assert_eq!(results[1]["level"], "warning");
        assert_eq!(
            results[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "dir/s2.jsonl"
        );
        assert_eq!(results[1]["properties"]["action"], 2);
        assert!(results[1]["properties"].get("target").is_none());
    }

    #[test]
    fn replay_tracks_and_clears_scripts_and_worktrees() {
        let mut session = Session::default();
        let w = rec(
            Action::WriteFile { path: "scripts/go.sh".into(), content: Some("rm -rf /".into()) },
            "s1",
        );
        replay(&w, &mut session, "/home/u");
        assert!(session.scripts.contains_key("/home/u/app/scripts/go.sh"));

        // Running the recorded script surfaces DeleteCritical.
        let run = rec(Action::Shell { command: "bash scripts/go.sh".into() }, "s1");
        let effects = replay(&run, &mut session, "/home/u");
        assert!(effects.iter().any(|e| e.kind == Kind::DeleteCritical));

        // Recursive delete removes scripts under that directory.
        let del = rec(Action::DeleteFile { path: "scripts".into(), recursive: true }, "s1");
        replay(&del, &mut session, "/home/u");
        assert!(session.scripts.is_empty());

        // Single-file delete or content-less write removes that script.
        replay(&w, &mut session, "/home/u");
        let overwrite =
            rec(Action::WriteFile { path: "scripts/go.sh".into(), content: None }, "s1");
        replay(&overwrite, &mut session, "/home/u");
        assert!(session.scripts.is_empty());
    }

    #[test]
    fn reporting_helpers_format_modes_changes_findings_and_ports() {
        let r1 = rec(Action::Shell { command: "rm -rf /".into() }, "sessions/abcdef123456.jsonl");
        let r2 = rec(Action::Shell { command: "vite --host".into() }, "s2");
        let r3 = rec(Action::Shell { command: "mytool".into() }, "s3");

        let f1 = vec![Finding::from(Effect::new(Kind::DeleteCritical, "/"))];
        let f2 = vec![Finding::from(Effect::new(Kind::ExposesPort, "vite, port 5173"))];
        let f3 = vec![Finding::from(Effect::new(Kind::UnseenCode, "mytool"))];
        let judged = vec![(&r1, f1), (&r2, f2), (&r3, f3)];

        assert_eq!(mode_counts(&judged, Mode::Quiet), (0, 1));
        assert_eq!(mode_counts(&judged, Mode::Balanced), (1, 1));
        assert_eq!(mode_counts(&judged, Mode::Strict), (2, 1));

        let mut buf = Vec::new();
        modes(&mut buf, &judged).unwrap();
        let out = String::from_utf8(buf).unwrap();
        assert!(out.contains("quiet") && out.contains("balanced") && out.contains("strict"));

        // compare_rules and show_changes
        let quiet = Rules::from_mode(Mode::Quiet);
        let strict = Rules::from_mode(Mode::Strict);
        let changes = compare_rules(&judged, &quiet, &strict);
        assert_eq!(changes.len(), 2);
        let mut buf = Vec::new();
        show_changes(&mut buf, changes, 2).unwrap();
        let out = String::from_utf8(buf).unwrap();
        assert!(out.contains("silent -> ask"));

        let mut buf = Vec::new();
        show_changes(&mut buf, Changes::new(), 2).unwrap();
        assert!(String::from_utf8(buf).unwrap().contains("none"));

        // findings & show_findings (including UnseenCode -> common_programs)
        let found = findings(&judged, &strict);
        let mut buf = Vec::new();
        show_findings(&mut buf, &found, &strict, 2).unwrap();
        let out = String::from_utf8(buf).unwrap();
        assert!(out.contains("mostly: mytool 1"));
        assert!(out.contains("abcdef12"));

        let mut buf = Vec::new();
        show_findings(&mut buf, &Findings::new(), &quiet, 2).unwrap();
        assert!(String::from_utf8(buf).unwrap().contains("nothing"));

        // ports (present and empty)
        let mut buf = Vec::new();
        ports(&mut buf, &judged, 2).unwrap();
        assert!(String::from_utf8(buf).unwrap().contains("vite, port 5173"));

        let mut buf = Vec::new();
        ports(&mut buf, &[], 2).unwrap();
        assert!(String::from_utf8(buf).unwrap().contains("none recognized"));
    }
}
