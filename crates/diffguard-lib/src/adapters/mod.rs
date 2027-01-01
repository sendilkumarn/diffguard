//! Turns what a particular agent records into [`crate::Action`]s.

pub mod agy;
pub mod claude_code;
pub mod codex;
pub mod cursor;
pub mod gemini;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_default_is_empty_and_recorded_clones() {
        let history = History::default();
        assert!(history.actions.is_empty());
        assert_eq!(history.files, 0);
        assert_eq!(history.unreadable_lines, 0);
        assert_eq!(history.unreadable_files, 0);

        let rec = Recorded {
            action: Action::ReadFile { path: "/tmp/a".into() },
            cwd: "/tmp".into(),
            project: "/tmp".into(),
            date: "2026-01-01".into(),
            session: "s1".into(),
        };
        let cloned = rec.clone();
        assert_eq!(cloned.action, rec.action);
        assert_eq!(cloned.cwd, "/tmp");
        assert_eq!(cloned.project, "/tmp");
        assert_eq!(cloned.date, "2026-01-01");
        assert_eq!(cloned.session, "s1");
    }
}
