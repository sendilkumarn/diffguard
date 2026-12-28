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

#[cfg(not(unix))]
compile_error!("diffguard needs Linux or macOS");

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
