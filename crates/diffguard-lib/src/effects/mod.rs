//! What an action would do.

mod heredoc;
mod network;
mod paths;
mod programs;
mod shell;

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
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
        Effect { kind, detail: detail.into(), target: None }
    }

    /// An effect about `target`, an already-resolved absolute path.
    pub fn at(kind: Kind, detail: impl Into<String>, target: Option<String>) -> Self {
        Effect { kind, detail: detail.into(), target }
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
    pub fn new(cwd: &str, project: &str, home: &str) -> Self {
        Context {
            cwd: cwd.into(),
            project: project.into(),
            home: home.trim_end_matches('/').into(),
            worktrees: vec![],
            read_script: &|_| None,
        }
    }
}

/// Everything learned from one action.
#[derive(Debug, Clone, Default)]
pub struct Analysis {
    pub effects: Vec<Effect>,
    /// Facts that only matter next to an effect. See [`Signal`].
    pub signals: Vec<Signal>,
    /// Files whose new contents are known, by absolute path.
    pub written: HashMap<String, String>,
    /// Git worktrees it creates.
    pub worktrees: Vec<String>,
}

pub fn effects_of(action: &Action, ctx: &Context) -> Vec<Effect> {
    analyze(action, ctx).effects
}

pub fn analyze(action: &Action, ctx: &Context) -> Analysis {
    match action {
        Action::Shell { command } => shell::analyze(command, ctx),
        Action::WriteFile { path, content } => Analysis {
            effects: paths::write_effect(path, Some(&ctx.cwd), ctx).into_iter().collect(),
            signals: vec![],
            written: content
                .clone()
                .and_then(|text| Some((paths::resolve(path, Some(&ctx.cwd), &ctx.home)?, text)))
                .into_iter()
                .collect(),
            worktrees: vec![],
        },
        Action::ReadFile { path } if paths::is_secret(path) => {
            one(Kind::ReadSecret, &paths::show(path))
        }
        Action::ReadFile { .. } => Analysis::default(),
        Action::DeleteFile { path, recursive } => Analysis {
            effects: paths::delete_effect(path, *recursive, Some(&ctx.cwd), ctx)
                .into_iter()
                .collect(),
            ..Default::default()
        },
        Action::Unreadable { what } => one(Kind::Opaque, what),
    }
}

/// Effects that follow from two things being true of the same action. Facts
/// about what it would do, so they belong here and not in the rules: `decide`
/// stays a matter of what to do about an effect, not which effects there are.
pub(crate) fn combinations(effects: &[Effect], signals: &[Signal]) -> Vec<Effect> {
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
    if let (Some(secret), Some(written)) = (secret, of(Kind::WriteOutside)) {
        // Carries the written path's target, so an allowance scoped to a
        // place can cover the pair just as it covers `write_outside` alone.
        out.push(Effect::at(
            Kind::SecretOutside,
            format!("{} to {}", secret.detail, written.detail),
            written.target.clone(),
        ));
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
