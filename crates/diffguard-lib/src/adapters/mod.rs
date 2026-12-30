//! Turns what a particular agent records into [`crate::Action`]s.

pub mod agy;
pub mod claude_code;
pub mod codex;
pub mod mcp;

use crate::Action;

/// One action an agent asked for. It may have been denied or failed.
#[derive(Debug, Clone)]
pub struct Recorded {
    pub action: Action,
    pub cwd: String,
    /// Where the session started, taken as the project.
    pub project: String,
    pub date: String,
    pub session: String,
}

#[derive(Debug, Default)]
pub struct History {
    pub actions: Vec<Recorded>,
    pub files: usize,
    pub unreadable_lines: usize,
    pub unreadable_files: usize,
}
