//! Modes, overrides on top of them, and narrow exceptions to single rules.

mod glob;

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

/// A narrow exception to one rule: the places or commands where it has
/// nothing to say. Without these the only lever is the rule itself, and a
/// single false alarm costs the user every other thing that rule catches.
///
/// ```toml
/// [[allow]]
/// rule = "delete_outside"
/// paths = ["~/.cache/**", "~/.cargo/registry/**"]
/// ```
///
/// `paths` is matched against the path an action would really touch, with
/// `.`, `..` and `~` already resolved, never against the path as it was
/// written. `~/.cache/../../etc` reads as `~/.cache/…` and resolves to
/// `/etc`, so matching what was written would be a way through the guard
/// rather than an exception to it. An effect whose target cannot be resolved
/// matches no `paths` allowance at all.
///
/// `commands` is matched against the short description of what was
/// recognised, which is what `diffguard explain` prints: `git push --force`,
/// `npm publish`, `rsync --delete /srv`. It is not the command line, which
/// never leaves the machine and may hold secrets.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allow {
    /// The one rule this makes an exception to.
    pub rule: Kind,
    /// Resolved paths where that rule says nothing.
    #[serde(default)]
    pub paths: Vec<String>,
    /// Recognised commands for which that rule says nothing.
    #[serde(default)]
    pub commands: Vec<String>,
}

impl Allow {
    /// Whether this allowance covers `effect`. The caller has already checked
    /// that the rule matches.
    fn covers(&self, effect: &Effect, home: &str, rule_detail: &str) -> bool {
        let by_path = effect.target.as_ref().is_some_and(|target| {
            self.paths.iter().any(|p| glob::matches(&expand(p, home), target))
        });
        by_path
            || self
                .commands
                .iter()
                .any(|c| glob::matches(c, rule_detail) || glob::matches(c, &effect.detail))
    }

    /// The reasons this allowance could never do anything, which are far more
    /// likely to be a mistake than an intention.
    fn problem(&self) -> Option<String> {
        if self.paths.is_empty() && self.commands.is_empty() {
            return Some(format!(
                "[[allow]] for `{}` lists no paths and no commands. To turn a rule off \
                 everywhere, set it to \"silent\" under [rules] instead.",
                name_of(self.rule)
            ));
        }
        // A relative pattern can never match a resolved path, so it would sit
        // in the file looking like protection that had been lifted.
        if let Some(path) = self.paths.iter().find(|p| !p.starts_with('/') && !p.starts_with('~')) {
            return Some(format!(
                "[[allow]] path `{path}` must start with `/` or `~/`: paths are matched \
                 after being resolved, so a relative one never matches."
            ));
        }
        None
    }
}

/// `~` and `~/…` against this user's home. Any other `~foo` is left alone: it
/// is not a path this ever resolves, so it simply will not match.
fn expand(pattern: &str, home: &str) -> String {
    match pattern.strip_prefix('~') {
        Some("") => home.to_string(),
        Some(rest) if rest.starts_with('/') => format!("{home}{rest}"),
        _ => pattern.to_string(),
    }
}

/// The name a rule is written under in a rules file.
fn name_of(kind: Kind) -> String {
    serde_json::to_value(kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{kind:?}"))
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
    /// Narrow exceptions to single rules. See [`Allow`].
    #[serde(default)]
    pub allow: Vec<Allow>,
}

/// The user's rules, tightened by the project's if it has any.
#[derive(Debug, Clone, Default)]
pub struct Rules {
    user: RulesFile,
    project: Option<RulesFile>,
    /// This user's home directory, for the `~` in an allowance's paths.
    home: String,
}

impl Rules {
    pub fn from_mode(mode: Mode) -> Self {
        Rules {
            user: RulesFile { mode: Some(mode), ..Default::default() },
            project: None,
            home: String::new(),
        }
    }

    /// `home` resolves the `~` in an allowance's paths. Nothing else needs it,
    /// so a caller with no allowances to expand may pass an empty string.
    pub fn parse(text: &str, home: &str) -> Result<Self, String> {
        let user: RulesFile = toml::from_str(text).map_err(|e| e.to_string())?;
        if let Some(problem) = user.allow.iter().find_map(Allow::problem) {
            return Err(problem);
        }
        Ok(Rules { user, project: None, home: home.trim_end_matches('/').to_string() })
    }

    /// Add a project's rules. They come with the repository, so they are not
    /// trusted to relax anything: the stricter of the two always wins.
    pub fn tighten(&mut self, text: &str) -> Result<(), String> {
        let project: RulesFile = toml::from_str(text).map_err(|e| e.to_string())?;
        if !project.trust.is_empty() {
            return Err("`trust` only works in your own rules file, not a project's".into());
        }
        // An allowance only ever relaxes, and a project's rules may not. This
        // is the same reasoning as `trust`, and the reason both are refused
        // rather than ignored: a file whose lines do nothing is worse than one
        // that will not load.
        if !project.allow.is_empty() {
            return Err("`[[allow]]` only works in your own rules file, not a project's".into());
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
        self.verdict_with_detail(effect, &effect.detail)
    }

    pub(crate) fn verdict_with_detail(&self, effect: &Effect, rule_detail: &str) -> Verdict {
        let kind = effect.kind;
        // An allowance answers for the user's side only. A project's rules are
        // applied afterwards and are not affected by it, so a repository that
        // blocks `force_push` keeps blocking it however the user has scoped
        // their own copy of that rule.
        if self.allows_with_detail(effect, rule_detail) {
            return self.project_verdict(kind).unwrap_or(Verdict::Silent);
        }
        let trusted = kind == Kind::UnseenCode
            && self.user.trust.iter().any(|name| name == rule_detail || name == &effect.detail);
        let user = if trusted {
            Verdict::Silent
        } else {
            self.user.rules.get(&kind).copied().unwrap_or_else(|| self.mode().verdict(kind))
        };
        user.max(self.project_verdict(kind).unwrap_or(Verdict::Silent))
    }

    /// Whether one of the user's allowances covers this effect.
    pub fn allows(&self, effect: &Effect) -> bool {
        self.allows_with_detail(effect, &effect.detail)
    }

    pub(crate) fn allows_with_detail(&self, effect: &Effect, rule_detail: &str) -> bool {
        self.user
            .allow
            .iter()
            .filter(|a| a.rule == effect.kind)
            .any(|a| a.covers(effect, &self.home, rule_detail))
    }

    fn project_verdict(&self, kind: Kind) -> Option<Verdict> {
        self.project
            .as_ref()
            .and_then(|p| p.rules.get(&kind).copied().or_else(|| p.mode.map(|m| m.verdict(kind))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_names_and_defaults() {
        assert_eq!(Mode::default(), Mode::Balanced);
        assert_eq!(Mode::Quiet.name(), "quiet");
        assert_eq!(Mode::Balanced.name(), "balanced");
        assert_eq!(Mode::Strict.name(), "strict");
        assert_eq!(Mode::ALL, [Mode::Quiet, Mode::Balanced, Mode::Strict]);
    }

    #[test]
    fn set_mode_and_mode_accessor() {
        let mut rules = Rules::default();
        assert_eq!(rules.mode(), Mode::Balanced);
        rules.set_mode(Mode::Strict);
        assert_eq!(rules.mode(), Mode::Strict);
        assert_eq!(rules.verdict(&Effect::new(Kind::UnseenCode, "cargo")), Verdict::Ask);

        rules.set_mode(Mode::Quiet);
        assert_eq!(rules.mode(), Mode::Quiet);
        assert_eq!(rules.verdict(&Effect::new(Kind::UnseenCode, "cargo")), Verdict::Silent);
    }

    #[test]
    fn expand_handles_bare_tilde_slash_and_other_users() {
        assert_eq!(expand("~", "/home/u"), "/home/u");
        assert_eq!(expand("~/cache/**", "/home/u"), "/home/u/cache/**");
        assert_eq!(expand("~other/cache", "/home/u"), "~other/cache");
        assert_eq!(expand("/var/tmp/**", "/home/u"), "/var/tmp/**");
    }

    #[test]
    fn allows_matches_paths_and_commands() {
        let rules = Rules::parse(
            r#"
            mode = "strict"
            [[allow]]
            rule = "delete_outside"
            paths = ["~", "~/.cache/**"]
            [[allow]]
            rule = "force_push"
            commands = ["git push --force"]
            "#,
            "/home/u/",
        )
        .unwrap();

        let home_exact = Effect::at(Kind::DeleteOutside, "~", Some("/home/u".into()));
        let cache_file = Effect::at(Kind::DeleteOutside, "x", Some("/home/u/.cache/a/b".into()));
        let other_file = Effect::at(Kind::DeleteOutside, "x", Some("/etc/hosts".into()));
        let no_target = Effect::new(Kind::DeleteOutside, "x");
        assert!(rules.allows(&home_exact));
        assert!(rules.allows(&cache_file));
        assert!(!rules.allows(&other_file));
        assert!(!rules.allows(&no_target));
        assert_eq!(rules.verdict(&cache_file), Verdict::Silent);
        assert_eq!(rules.verdict(&other_file), Verdict::Block);

        let fp = Effect::new(Kind::ForcePush, "git push --force");
        assert!(rules.allows(&fp));
        assert_eq!(rules.verdict(&fp), Verdict::Silent);
    }

    #[test]
    fn allow_validation_rejects_empty_and_relative_paths() {
        let empty = Rules::parse(
            r#"
            [[allow]]
            rule = "force_push"
            "#,
            "/home/u",
        );
        assert!(empty.unwrap_err().contains("lists no paths and no commands"));

        let relative = Rules::parse(
            r#"
            [[allow]]
            rule = "delete_outside"
            paths = ["relative/path"]
            "#,
            "/home/u",
        );
        assert!(relative.unwrap_err().contains("must start with `/` or `~/`"));
    }

    #[test]
    fn tighten_rejects_trust_and_allow_and_only_raises_verdict() {
        let mut rules = Rules::parse(
            r#"
            mode = "quiet"
            trust = ["cargo"]
            [[allow]]
            rule = "force_push"
            commands = ["git push --force"]
            "#,
            "/home/u",
        )
        .unwrap();

        assert!(rules.tighten("trust = [\"cargo\"]").is_err());
        assert!(
            rules
                .tighten("[[allow]]\nrule = \"force_push\"\ncommands = [\"git push --force\"]")
                .is_err()
        );

        // Project mode = strict overrides user allow and trust.
        rules.tighten("mode = \"strict\"\n[rules]\nforce_push = \"block\"").unwrap();
        let fp = Effect::new(Kind::ForcePush, "git push --force");
        assert!(rules.allows(&fp));
        assert_eq!(rules.verdict(&fp), Verdict::Block);

        let unseen = Effect::new(Kind::UnseenCode, "cargo");
        assert_eq!(rules.verdict(&unseen), Verdict::Ask);
    }

    #[test]
    fn trust_silences_unseen_code_by_rule_detail_or_effect_detail() {
        let rules = Rules::parse("mode = \"strict\"\ntrust = [\"pytest\"]", "/home/u").unwrap();
        let plain = Effect::new(Kind::UnseenCode, "pytest");
        assert_eq!(rules.verdict(&plain), Verdict::Silent);

        let annotated = Effect::new(Kind::UnseenCode, "pytest (in test.sh)");
        assert_eq!(rules.verdict_with_detail(&annotated, "pytest"), Verdict::Silent);
        assert_eq!(rules.verdict_with_detail(&annotated, "other"), Verdict::Ask);
    }

    #[test]
    fn name_of_returns_snake_case_rule_name() {
        assert_eq!(name_of(Kind::DeleteCritical), "delete_critical");
        assert_eq!(name_of(Kind::UnseenCode), "unseen_code");
    }
}
