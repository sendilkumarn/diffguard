use std::collections::{BTreeMap, HashMap};
use std::io::{self, Write};
use std::path::PathBuf;

use diffguard::adapters::claude_code::{self, Recorded};
use diffguard::effects::{AnalysisReport, Finding, analyze_findings};
use diffguard::{Action, Context, Kind, Mode, Rules, Verdict};

use super::{Result, home, load_rules, word};

/// What earlier actions in a session tell us about later ones.
#[derive(Default)]
struct Session {
    scripts: HashMap<String, String>,
    worktrees: Vec<String>,
}

pub fn run(
    mode: Option<Mode>,
    path: Option<PathBuf>,
    examples: usize,
    compare: Option<PathBuf>,
    privacy: bool,
) -> Result<()> {
    let home = home()?;
    let path = path.unwrap_or_else(|| PathBuf::from(&home).join(".claude/projects"));
    let (history, segments) = claude_code::read_history_segments(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;

    let mut out = io::stdout().lock();
    let total = history.actions.len();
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
    if privacy {
        return Ok(super::privacy::report(&mut out, &history.actions, &segments, &home, examples)?);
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
        compare_rules(&mut out, &judged, &rules, &proposed, examples)?;
        return Ok(());
    }
    if total == 0 {
        return Ok(());
    }
    modes(&mut out, &judged)?;
    findings(&mut out, &judged, &rules, examples)?;
    ports(&mut out, &judged, examples)?;
    writeln!(out, "\nThese are actions the agent asked for. Some may have been denied or failed.")?;
    Ok(())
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

fn modes(out: &mut impl Write, judged: &[(&Recorded, Vec<Finding>)]) -> io::Result<()> {
    writeln!(out, "\nHow often each mode would have stepped in:")?;
    for mode in Mode::ALL {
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
        let share = 100.0 * (ask + block) as f64 / judged.len() as f64;
        writeln!(out, "  {:<9} {ask:>5} ask  {block:>4} block  ({share:.1}%)", mode.name())?;
    }
    Ok(())
}

type Hits<'a> = Vec<(&'a Recorded, &'a Finding)>;

/// Match the first reason returned by judge when effects share the highest verdict.
fn strongest<'a>(effects: &'a [Finding], rules: &Rules) -> Option<(Verdict, &'a Finding)> {
    effects.iter().rev().map(|e| (e.verdict(rules), e)).max_by_key(|(verdict, _)| *verdict)
}

/// Count each changed action once, using its strongest reason on the stricter side.
fn compare_rules(
    out: &mut impl Write,
    judged: &[(&Recorded, Vec<Finding>)],
    current: &Rules,
    proposed: &Rules,
    examples: usize,
) -> io::Result<()> {
    let mut changes: BTreeMap<(Verdict, Verdict, Kind), Hits> = BTreeMap::new();
    for (recorded, effects) in judged {
        let (Some((before, old_reason)), Some((after, new_reason))) =
            (strongest(effects, current), strongest(effects, proposed))
        else {
            continue;
        };
        if before != after {
            let reason = if before > after { old_reason } else { new_reason };
            changes.entry((before, after, reason.kind)).or_default().push((recorded, reason));
        }
    }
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

fn findings(
    out: &mut impl Write,
    judged: &[(&Recorded, Vec<Finding>)],
    rules: &Rules,
    examples: usize,
) -> io::Result<()> {
    let mut found: BTreeMap<(std::cmp::Reverse<Verdict>, Kind), Hits> = BTreeMap::new();
    for (recorded, effects) in judged {
        for effect in effects {
            let verdict = effect.verdict(rules);
            if verdict != Verdict::Silent {
                let key = (std::cmp::Reverse(verdict), effect.kind);
                found.entry(key).or_default().push((recorded, effect));
            }
        }
    }
    writeln!(out, "\nWhat your rules ({} mode) would flag:", rules.mode().name())?;
    if found.is_empty() {
        writeln!(out, "  nothing")?;
    }
    for ((verdict, kind), hits) in &found {
        writeln!(out, "\n  [{}] {} ({})", word(verdict.0), kind.describe(), hits.len())?;
        if *kind == Kind::UnseenCode {
            common_programs(out, hits)?;
        } else {
            show(out, hits, examples)?;
        }
    }
    Ok(())
}

/// Listed whatever the mode, since a port nobody remembers is easy to miss.
fn ports(
    out: &mut impl Write,
    judged: &[(&Recorded, Vec<Finding>)],
    examples: usize,
) -> io::Result<()> {
    writeln!(out, "\nCommands that open ports:")?;
    let mut any = false;
    for kind in [Kind::PublicAccess, Kind::ExposesPort, Kind::OpensPort] {
        let hits: Hits = judged
            .iter()
            .flat_map(|(r, effects)| effects.iter().map(move |e| (*r, e)))
            .filter(|(_, e)| e.kind == kind)
            .collect();
        if !hits.is_empty() {
            any = true;
            writeln!(out, "\n  {} ({})", kind.describe(), hits.len())?;
            show(out, &hits, examples)?;
        }
    }
    if !any {
        writeln!(out, "  none recognized")?;
    }
    writeln!(out, "\n  Run `diffguard ports` to see what is open right now.")
}

fn show(out: &mut impl Write, hits: &Hits, examples: usize) -> io::Result<()> {
    for (r, effect) in hits.iter().rev().take(examples) {
        let project = r.project.rsplit('/').next().unwrap_or("");
        let session = r.session.rsplit('/').next().unwrap_or(&r.session);
        let session = session.strip_suffix(".jsonl").unwrap_or(session);
        writeln!(out, "      {}  {project}  {}  (session {session:.8})", r.date, effect.detail)?;
    }
    Ok(())
}

fn common_programs(out: &mut impl Write, hits: &Hits) -> io::Result<()> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for (_, effect) in hits {
        *counts.entry(effect.rule_detail()).or_default() += 1;
    }
    let mut counts: Vec<_> = counts.into_iter().collect();
    counts.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
    let top: Vec<String> = counts.iter().take(8).map(|(name, n)| format!("{name} {n}")).collect();
    writeln!(out, "      mostly: {}", top.join(", "))?;
    writeln!(out, "      List programs under `trust` in your rules file to stop being asked.")
}
