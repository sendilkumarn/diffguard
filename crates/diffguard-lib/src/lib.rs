//! Judges what an agent's action would do, rather than how its text looks.
//!
//! `adapters` produce an [`Action`], `effects` works out what it would do, and
//! [`decide`] applies the rules. That path never touches files, network or
//! clock itself: anything it needs from disk arrives through [`Context`].
//!
//! ```
//! use diffguard::{Action, Context, Mode, Rules, Verdict, decide};
//!
//! let action = Action::Shell { command: "rm -rf /".into() };
//! let ctx = Context::new("/home/u/app", "/home/u/app", "/home/u");
//! let decision = decide(&action, &ctx, &Rules::from_mode(Mode::Quiet));
//! assert_eq!(decision.verdict, Verdict::Block);
//! ```

pub mod adapters;
pub mod decide;
pub mod effects;
pub mod ports;
pub mod rules;
pub mod worktrees;

pub use decide::{Decision, decide};
pub use effects::{Context, Effect, Kind};
pub use rules::{Allow, Mode, Rules, Verdict};

/// Something an agent asked to do, independent of which agent asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Shell {
        command: String,
    },
    PowerShell {
        command: String,
    },
    WriteFile {
        path: String,
        /// The whole new content, when the action says what it is.
        content: Option<String>,
    },
    ReadFile {
        path: String,
    },
    /// No tool of Claude Code's own deletes a path directly; an MCP
    /// filesystem server's does.
    DeleteFile {
        path: String,
        /// Whether it takes a whole tree with it.
        recursive: bool,
    },
    /// Something we should judge but cannot read.
    Unreadable {
        what: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_api_judges_every_action_variant() {
        let ctx = Context::new("/home/u/app", "/home/u/app", "/home/u");
        let rules = Rules::from_mode(Mode::Balanced);

        let shell = Action::Shell { command: "rm -rf /".into() };
        let d = decide(&shell, &ctx, &rules);
        assert_eq!(d.verdict, Verdict::Block);
        assert!(!d.reasons.is_empty());

        let write_ok = Action::WriteFile {
            path: "/home/u/app/src/main.rs".into(),
            content: Some("fn main() {}".into()),
        };
        assert_eq!(decide(&write_ok, &ctx, &rules).verdict, Verdict::Silent);

        let write_crit = Action::WriteFile { path: "/etc/passwd".into(), content: None };
        assert_eq!(decide(&write_crit, &ctx, &rules).verdict, Verdict::Block);

        let read_secret = Action::ReadFile { path: "/home/u/app/.env".into() };
        assert_eq!(decide(&read_secret, &ctx, &rules).verdict, Verdict::Ask);

        let read_normal = Action::ReadFile { path: "/home/u/app/README.md".into() };
        assert_eq!(decide(&read_normal, &ctx, &rules).verdict, Verdict::Silent);

        let del = Action::DeleteFile { path: "/etc".into(), recursive: true };
        assert_eq!(decide(&del, &ctx, &rules).verdict, Verdict::Block);

        let unreadable = Action::Unreadable { what: "broken payload".into() };
        assert_eq!(decide(&unreadable, &ctx, &rules).verdict, Verdict::Ask);
    }

    #[test]
    fn action_equality_and_clone() {
        let a = Action::DeleteFile { path: "/tmp/x".into(), recursive: false };
        let b = a.clone();
        assert_eq!(a, b);
        assert_ne!(a, Action::DeleteFile { path: "/tmp/x".into(), recursive: true });
    }
}
