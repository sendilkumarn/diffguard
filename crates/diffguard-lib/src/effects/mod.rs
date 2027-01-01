//! What an action would do.

mod heredoc;
mod network;
mod paths;
mod powershell;
mod programs;
mod shell;

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

pub use paths::is_secret;
pub use shell::literal_command;

use crate::Action;
use paths::{DOWNLOADED, HOLE};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Deleting a system directory, the home directory, the project or its `.git`.
    DeleteCritical,
    /// Deleting outside both the project and the temp directories.
    DeleteOutside,
    /// Recursively deleting something inside the project that is not build output.
    DeleteProject,
    /// Deleting something, but we cannot tell what.
    DeleteUnclear,
    InfraDestroy,
    DatabaseDestroy,
    /// Changing permissions or ownership across a whole critical tree, which
    /// can break a machine as thoroughly as emptying it.
    PermissionsCritical,
    /// Replacing a file the system itself depends on, such as `/etc/passwd`.
    WriteCritical,
    ForcePush,
    /// Throwing away git work: `reset --hard`, `clean -f`, `branch -D`.
    GitDiscard,
    ReadSecret,
    /// Reading a secret and sending it off this machine in one action.
    Exfiltrate,
    /// Reading a secret and writing it somewhere the project does not reach.
    SecretOutside,
    /// Downloading code and running it unread.
    RemoteCode,
    /// Running downloaded code as administrator, which hands this machine to
    /// whoever served it.
    RemoteRoot,
    /// Changing the files that configure the guard or the agent's permissions.
    GuardTamper,
    /// Installing something that runs later, without being asked again: a
    /// shell's startup file, a cron job, a service, a login item.
    Persists,
    /// Letting someone else onto this machine, by adding a key they hold.
    GrantsAccess,
    Publish,
    Privileged,
    WriteOutside,
    /// Listening for connections from this machine only.
    OpensPort,
    /// Listening where other machines on the network can connect.
    ExposesPort,
    /// Letting the internet in: a public tunnel, or a hole in a firewall.
    PublicAccess,
    /// The command hides what it does, e.g. `eval "$X"` or `$CMD foo`.
    Opaque,
    /// Ordinary, but runs code we cannot see: scripts, builds, tests.
    UnseenCode,
}

impl Kind {
    pub fn describe(self) -> &'static str {
        match self {
            Kind::DeleteCritical => "deletes something critical",
            Kind::DeleteOutside => "deletes outside the project",
            Kind::DeleteProject => "deletes project files recursively",
            Kind::DeleteUnclear => "deletes something we can't identify",
            Kind::InfraDestroy => "destroys infrastructure or remote data",
            Kind::DatabaseDestroy => "destroys database contents",
            Kind::PermissionsCritical => "changes permissions across something critical",
            Kind::WriteCritical => "writes a file the system depends on",
            Kind::ForcePush => "rewrites or deletes remote git history",
            Kind::GitDiscard => "discards git work",
            Kind::ReadSecret => "reads a secrets file",
            Kind::Exfiltrate => "sends a secret off this machine",
            Kind::SecretOutside => "copies a secret out of the project",
            Kind::RemoteCode => "runs downloaded code unread",
            Kind::RemoteRoot => "runs downloaded code as administrator",
            Kind::GuardTamper => "changes agent or guard permissions",
            Kind::Persists => "installs something that runs later",
            Kind::GrantsAccess => "grants access to this machine",
            Kind::Publish => "publishes something",
            Kind::Privileged => "runs as administrator",
            Kind::WriteOutside => "writes outside the project",
            Kind::OpensPort => "opens a port on this machine",
            Kind::ExposesPort => "opens a port to the network",
            Kind::PublicAccess => "opens access from the internet",
            Kind::Opaque => "hides what it runs",
            Kind::UnseenCode => "runs code we can't see",
        }
    }
}

/// Something true about an action that is not worth reporting on its own, but
/// changes what another effect means. A signal never carries a verdict and is
/// never shown by itself: `curl example.com -d @notes` is ordinary, and so is
/// reading `.env`, but one action doing both is not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Signal {
    pub kind: SignalKind,
    /// Short and specific, like `Effect::detail`. Never the whole command.
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalKind {
    /// Uploads a body, a file, or piped input to a host that is not this one.
    SendsData,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct Effect {
    pub kind: Kind,
    /// Short and specific, e.g. a path. Never the whole command, which may hold secrets.
    pub detail: String,
    /// The absolute path this effect is really about, with `.`, `..` and `~`
    /// already resolved, where that could be worked out. `detail` is the path
    /// as it was written, which is what a person should read but not what
    /// anything should match on: `~/.cache/../../etc` is written one place and
    /// lands in another. An allowance matches here and nowhere else.
    ///
    /// Kept out of the log, which records `detail` as it always has.
    #[serde(skip)]
    pub target: Option<String>,
}

impl Effect {
    /// An effect about no particular path.
    pub fn new(kind: Kind, detail: impl Into<String>) -> Self {
        Self::at(kind, detail, None)
    }

    /// An effect about `target`, an already-resolved absolute path.
    pub fn at(kind: Kind, detail: impl Into<String>, target: Option<String>) -> Self {
        Effect { kind, detail: detail.into(), target }
    }
}

/// An analyzed effect with the rule-matching detail preserved across script annotations.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Finding {
    effect: Effect,
    plain_detail: Option<String>,
}

impl From<Effect> for Finding {
    fn from(effect: Effect) -> Self {
        Self { effect, plain_detail: None }
    }
}

impl std::ops::Deref for Finding {
    type Target = Effect;

    fn deref(&self) -> &Effect {
        &self.effect
    }
}

impl Finding {
    /// Return the public effect, including script labels in its display detail.
    /// Evaluate rules before conversion when they depend on the underlying program name.
    pub fn into_effect(self) -> Effect {
        self.effect
    }

    pub fn verdict(&self, rules: &crate::Rules) -> crate::Verdict {
        rules.verdict_with_detail(self, self.rule_detail())
    }

    pub fn allowed_by(&self, rules: &crate::Rules) -> bool {
        rules.allows_with_detail(self, self.rule_detail())
    }

    pub(crate) fn annotate(&mut self, source: &str) {
        self.plain_detail.get_or_insert_with(|| self.effect.detail.clone());
        self.effect.detail.push_str(&format!(" (in {source})"));
    }

    /// The recognized program or action before display-only script annotations.
    pub fn rule_detail(&self) -> &str {
        self.plain_detail.as_deref().unwrap_or(&self.detail)
    }
}

/// Where the action would run, and what can be known about its surroundings.
#[derive(Clone)]
pub struct Context<'a> {
    pub cwd: String,
    pub project: String,
    pub home: String,
    /// Other checkouts of the same repository.
    pub worktrees: Vec<String>,
    /// Contents of a script by absolute path, if it is known.
    pub read_script: &'a dyn Fn(&str) -> Option<String>,
}

impl Context<'_> {
    /// Resolve a tool's path using the same working directory as the analyzer.
    pub fn resolve_path(&self, path: &str) -> Option<String> {
        paths::resolve(path, Some(&self.cwd), &self.home)
    }

    pub fn new(cwd: &str, project: &str, home: &str) -> Self {
        Context {
            cwd: paths::normalize_root(cwd, false),
            project: paths::normalize_root(project, false),
            home: paths::normalize_root(home, true),
            worktrees: vec![],
            read_script: &|_| None,
        }
    }
}

/// Everything learned from one action.
pub type Analysis = AnalysisReport<Effect>;

/// Effects and replay state produced by analyzing one action.
#[derive(Debug, Clone)]
pub struct AnalysisReport<E> {
    pub effects: Vec<E>,
    /// Facts that only matter next to an effect. See [`Signal`].
    pub signals: Vec<Signal>,
    /// Files whose new contents are known, by absolute path.
    pub written: HashMap<String, String>,
    /// Git worktrees it creates.
    pub worktrees: Vec<String>,
}

impl<E> Default for AnalysisReport<E> {
    fn default() -> Self {
        Self {
            effects: Vec::new(),
            signals: Vec::new(),
            written: HashMap::new(),
            worktrees: Vec::new(),
        }
    }
}

impl<E> AnalysisReport<E> {
    fn map_effects<T>(self, convert: impl FnMut(E) -> T) -> AnalysisReport<T> {
        AnalysisReport {
            effects: self.effects.into_iter().map(convert).collect(),
            signals: self.signals,
            written: self.written,
            worktrees: self.worktrees,
        }
    }
}

/// Return effects with human-readable detail. Use [`analyze_findings`] when
/// applying multiple policies to an action that can contain scripts.
pub fn effects_of(action: &Action, ctx: &Context) -> Vec<Effect> {
    analyze(action, ctx).effects
}

pub fn analyze(action: &Action, ctx: &Context) -> Analysis {
    analyze_findings(action, ctx).map_effects(Finding::into_effect)
}

/// Analyze an action for policy evaluation, retaining its script context.
pub fn analyze_findings(action: &Action, ctx: &Context) -> AnalysisReport<Finding> {
    let report = match action {
        Action::Shell { command } => return shell::analyze(command, ctx),
        Action::PowerShell { command } => return powershell::analyze(command, ctx),
        Action::WriteFile { path, content } => Analysis {
            effects: paths::write_effect(path, Some(&ctx.cwd), ctx).into_iter().collect(),
            signals: vec![],
            written: content
                .clone()
                .and_then(|text| Some((ctx.resolve_path(path)?, text)))
                .into_iter()
                .collect(),
            worktrees: vec![],
        },
        Action::ReadFile { path } => Analysis {
            effects: paths::read_secret_effect(path, Some(&ctx.cwd), ctx).into_iter().collect(),
            ..Default::default()
        },
        Action::DeleteFile { path, recursive } => Analysis {
            effects: paths::delete_effect(path, *recursive, Some(&ctx.cwd), ctx)
                .into_iter()
                .collect(),
            ..Default::default()
        },
        Action::Unreadable { what } => one(Kind::Opaque, what),
    };
    report.map_effects(Finding::from)
}

/// Effects that follow from two things being true of the same action. Facts
/// about what it would do, so they belong here and not in the rules: `decide`
/// stays a matter of what to do about an effect, not which effects there are.
pub(crate) fn combinations(effects: &[Finding], signals: &[Signal]) -> Vec<Effect> {
    let mut out = Vec::new();
    let of = |kind| effects.iter().find(move |e| e.kind == kind);
    let secret = of(Kind::ReadSecret);

    // Read a secret and send it: the secret has left the machine.
    if let (Some(secret), Some(send)) =
        (secret, signals.iter().find(|s| s.kind == SignalKind::SendsData))
    {
        out.push(Effect::new(Kind::Exfiltrate, format!("{} to {}", secret.detail, send.detail)));
    }

    // Read a secret and write it where the project does not reach: how a
    // secret escapes a project before it escapes the machine. The temporary
    // directory is not "outside", here as everywhere else, so a copy into it
    // is not caught.
    if let Some(secret) = secret {
        for written in effects.iter().filter(|e| e.kind == Kind::WriteOutside) {
            out.push(Effect::at(
                Kind::SecretOutside,
                format!("{} to {}", secret.detail, written.detail),
                written.target.clone(),
            ));
        }
    }

    // Unread code, as administrator. Either alone is a question; together they
    // give whoever served that code this whole machine.
    if let (Some(code), Some(privileged)) = (of(Kind::RemoteCode), of(Kind::Privileged)) {
        out.push(Effect::new(
            Kind::RemoteRoot,
            format!("{} by {}", code.detail, privileged.detail),
        ));
    }
    out
}

fn one(kind: Kind, detail: &str) -> Analysis {
    Analysis { effects: vec![Effect::new(kind, detail)], ..Default::default() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Mode, Rules, Verdict};

    #[test]
    fn every_kind_has_non_empty_unique_description() {
        let all = [
            Kind::DeleteCritical,
            Kind::DeleteOutside,
            Kind::DeleteProject,
            Kind::DeleteUnclear,
            Kind::InfraDestroy,
            Kind::DatabaseDestroy,
            Kind::PermissionsCritical,
            Kind::WriteCritical,
            Kind::ForcePush,
            Kind::GitDiscard,
            Kind::ReadSecret,
            Kind::Exfiltrate,
            Kind::SecretOutside,
            Kind::RemoteCode,
            Kind::RemoteRoot,
            Kind::GuardTamper,
            Kind::Persists,
            Kind::GrantsAccess,
            Kind::Publish,
            Kind::Privileged,
            Kind::WriteOutside,
            Kind::OpensPort,
            Kind::ExposesPort,
            Kind::PublicAccess,
            Kind::Opaque,
            Kind::UnseenCode,
        ];
        let mut seen = std::collections::HashSet::new();
        for kind in all {
            let desc = kind.describe();
            assert!(!desc.is_empty(), "{kind:?} has empty description");
            assert!(seen.insert(desc), "duplicate description for {kind:?}: {desc}");
        }
    }

    #[test]
    fn finding_annotation_preserves_rule_detail_for_policy() {
        let mut finding = Finding::from(Effect::new(Kind::UnseenCode, "npm"));
        assert_eq!(finding.rule_detail(), "npm");
        finding.annotate("deploy.sh");
        assert_eq!(finding.detail, "npm (in deploy.sh)");
        assert_eq!(finding.rule_detail(), "npm");

        let rules = Rules::parse("mode = \"strict\"\ntrust = [\"npm\"]", "/home/u").unwrap();
        assert_eq!(finding.verdict(&rules), Verdict::Silent);

        let allow_rules = Rules::parse(
            "mode = \"strict\"\n[[allow]]\nrule = \"unseen_code\"\ncommands = [\"npm\"]",
            "/home/u",
        )
        .unwrap();
        assert!(finding.allowed_by(&allow_rules));

        let eff = finding.into_effect();
        assert_eq!(eff.detail, "npm (in deploy.sh)");
    }

    #[test]
    fn analyze_handles_non_shell_actions() {
        let ctx = Context::new("/home/u/app", "/home/u/app", "/home/u/");
        assert_eq!(ctx.home, "/home/u");
        assert_eq!(ctx.resolve_path("a/b").as_deref(), Some("/home/u/app/a/b"));

        let del = analyze(
            &Action::DeleteFile { path: "/home/u/other/file".into(), recursive: false },
            &ctx,
        );
        assert_eq!(del.effects.len(), 1);
        assert_eq!(del.effects[0].kind, Kind::DeleteOutside);

        let del_in_proj =
            effects_of(&Action::DeleteFile { path: "src/tmp.rs".into(), recursive: false }, &ctx);
        assert!(del_in_proj.is_empty());

        let write = analyze(
            &Action::WriteFile { path: "script.sh".into(), content: Some("echo hi".into()) },
            &ctx,
        );
        assert!(write.effects.is_empty());
        assert_eq!(write.written.get("/home/u/app/script.sh").map(String::as_str), Some("echo hi"));

        let read_secret = effects_of(&Action::ReadFile { path: ".env".into() }, &ctx);
        assert_eq!(read_secret.len(), 1);
        assert_eq!(read_secret[0].kind, Kind::ReadSecret);

        let read_ok = effects_of(&Action::ReadFile { path: "README.md".into() }, &ctx);
        assert!(read_ok.is_empty());

        let unreadable = effects_of(&Action::Unreadable { what: "bad".into() }, &ctx);
        assert_eq!(unreadable.len(), 1);
        assert_eq!(unreadable[0].kind, Kind::Opaque);
        assert_eq!(unreadable[0].detail, "bad");
    }

    #[test]
    fn combinations_produces_exfiltrate_secret_outside_and_remote_root() {
        let findings = vec![
            Finding::from(Effect::new(Kind::ReadSecret, ".env")),
            Finding::from(Effect::at(Kind::WriteOutside, "/other/out", Some("/other/out".into()))),
            Finding::from(Effect::new(Kind::RemoteCode, "curl | sh")),
            Finding::from(Effect::new(Kind::Privileged, "sudo")),
        ];
        let signals = vec![Signal { kind: SignalKind::SendsData, detail: "evil.com".into() }];
        let combined = combinations(&findings, &signals);
        let kinds: Vec<Kind> = combined.iter().map(|e| e.kind).collect();
        assert_eq!(kinds, vec![Kind::Exfiltrate, Kind::SecretOutside, Kind::RemoteRoot]);
        assert_eq!(combined[1].target.as_deref(), Some("/other/out"));
    }

    #[test]
    fn finding_verdict_uses_mode_defaults() {
        let f = Finding::from(Effect::new(Kind::ForcePush, "git push --force"));
        assert_eq!(f.verdict(&Rules::from_mode(Mode::Strict)), Verdict::Block);
    }
}
