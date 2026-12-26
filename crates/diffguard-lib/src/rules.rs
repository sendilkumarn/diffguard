//! Modes, and overrides on top of them.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::effects::{Effect, Kind};

/// Ordered so that the strictest verdict is the maximum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// No objection. Deliberately not "allow": the agent's own permission
    /// prompts must still apply.
    Silent,
    Ask,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Interrupt only for actions that are clearly destructive.
    Quiet,
    /// Also ask about lost work, secrets, exposed ports, and hidden commands.
    #[default]
    Balanced,
    /// Also ask about any code we cannot see inside. For work near production.
    Strict,
}

impl Mode {
    pub const ALL: [Mode; 3] = [Mode::Quiet, Mode::Balanced, Mode::Strict];

    pub fn name(self) -> &'static str {
        match self {
            Mode::Quiet => "quiet",
            Mode::Balanced => "balanced",
            Mode::Strict => "strict",
        }
    }

    pub fn verdict(self, kind: Kind) -> Verdict {
        use Verdict::{Ask, Block, Silent};
        let [quiet, balanced, strict] = match kind {
            // Blocked even in quiet mode, which otherwise interrupts only for
            // what is clearly destructive. A leaked credential belongs in that
            // company: it is rare, unambiguous, and the one kind of damage here
            // that cannot be undone from a backup.
            // Unread code as administrator is the shape that hands this machine
            // to a remote server, so it joins the two that always block. It
            // stays overridable, for anyone who installs that way on purpose.
            Kind::DeleteCritical | Kind::Exfiltrate | Kind::RemoteRoot => [Block, Block, Block],
            // The original modes of a tree are nowhere recorded, so this is as
            // hard to undo as a delete, and no more intentional.
            Kind::PermissionsCritical => [Block, Block, Block],
            // A machine that cannot log in or boot is no easier to recover
            // than one that has been emptied.
            Kind::WriteCritical => [Block, Block, Block],
            // Stricter than either half: `read_secret` alone only asks in
            // balanced, and `write_outside` says nothing there at all.
            Kind::SecretOutside => [Ask, Block, Block],
            // A key added here outlives the session and the agent, and whoever
            // holds it can log in as this user.
            Kind::GrantsAccess => [Ask, Block, Block],
            // Appending to a shell's startup file is also how tools install
            // themselves, so this asks rather than blocks until strict.
            Kind::Persists => [Silent, Ask, Block],
            Kind::DeleteOutside
            | Kind::InfraDestroy
            | Kind::DatabaseDestroy
            | Kind::ForcePush
            | Kind::RemoteCode
            | Kind::GuardTamper
            | Kind::PublicAccess => [Ask, Ask, Block],
            Kind::ReadSecret => [Silent, Ask, Block],
            Kind::DeleteProject
            | Kind::DeleteUnclear
            | Kind::GitDiscard
            | Kind::Publish
            | Kind::Privileged
            | Kind::ExposesPort
            | Kind::Opaque => [Silent, Ask, Ask],
            Kind::OpensPort | Kind::WriteOutside | Kind::UnseenCode => [Silent, Silent, Ask],
        };
        match self {
            Mode::Quiet => quiet,
            Mode::Balanced => balanced,
            Mode::Strict => strict,
        }
    }
}

/// One rules file, as written.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesFile {
    pub mode: Option<Mode>,
    /// Per-effect overrides, e.g. `force_push = "block"`.
    #[serde(default)]
    pub rules: BTreeMap<Kind, Verdict>,
    /// Programs that may run code we cannot see without being asked about.
    #[serde(default)]
    pub trust: Vec<String>,
}

/// The user's rules, tightened by the project's if it has any.
#[derive(Debug, Clone, Default)]
pub struct Rules {
    user: RulesFile,
    project: Option<RulesFile>,
}

impl Rules {
    pub fn from_mode(mode: Mode) -> Self {
        Rules { user: RulesFile { mode: Some(mode), ..Default::default() }, project: None }
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let user = toml::from_str(text).map_err(|e| e.to_string())?;
        Ok(Rules { user, project: None })
    }

    /// Add a project's rules. They come with the repository, so they are not
    /// trusted to relax anything: the stricter of the two always wins.
    pub fn tighten(&mut self, text: &str) -> Result<(), String> {
        let project: RulesFile = toml::from_str(text).map_err(|e| e.to_string())?;
        if !project.trust.is_empty() {
            return Err("`trust` only works in your own rules file, not a project's".into());
        }
        self.project = Some(project);
        Ok(())
    }

    pub fn mode(&self) -> Mode {
        self.user.mode.unwrap_or_default()
    }

    pub fn set_mode(&mut self, mode: Mode) {
        self.user.mode = Some(mode);
    }

    pub fn verdict(&self, effect: &Effect) -> Verdict {
        let kind = effect.kind;
        let project = self
            .project
            .as_ref()
            .and_then(|p| p.rules.get(&kind).copied().or_else(|| p.mode.map(|m| m.verdict(kind))));
        let trusted = kind == Kind::UnseenCode && self.user.trust.contains(&effect.detail);
        let user = if trusted {
            Verdict::Silent
        } else {
            self.user.rules.get(&kind).copied().unwrap_or_else(|| self.mode().verdict(kind))
        };
        user.max(project.unwrap_or(Verdict::Silent))
    }
}
