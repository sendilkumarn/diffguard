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
    ForcePush,
    /// Throwing away git work: `reset --hard`, `clean -f`, `branch -D`.
    GitDiscard,
    ReadSecret,
    /// Downloading code and running it unread.
    RemoteCode,
    /// Changing the files that configure the guard or the agent's permissions.
    GuardTamper,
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
            Kind::ForcePush => "rewrites or deletes remote git history",
            Kind::GitDiscard => "discards git work",
            Kind::ReadSecret => "reads a secrets file",
            Kind::RemoteCode => "runs downloaded code unread",
            Kind::GuardTamper => "changes agent or guard permissions",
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Effect {
    pub kind: Kind,
    /// Short and specific, e.g. a path. Never the whole command, which may hold secrets.
    pub detail: String,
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
        Action::Unreadable { what } => one(Kind::Opaque, what),
    }
}

fn one(kind: Kind, detail: &str) -> Analysis {
    Analysis { effects: vec![Effect { kind, detail: detail.into() }], ..Default::default() }
}
