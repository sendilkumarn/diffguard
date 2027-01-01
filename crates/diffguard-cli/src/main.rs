mod cli;

use std::process::ExitCode;

fn main() -> ExitCode {
    cli::run()
}

#[cfg(test)]
mod tests {
    use super::cli::{AgentScope, AgentTarget};

    #[test]
    fn cli_module_is_wired_up() {
        assert_eq!(
            AgentScope::All.targets(),
            &[
                AgentTarget::Claude,
                AgentTarget::Codex,
                AgentTarget::Agy,
                AgentTarget::Gemini,
                AgentTarget::Cursor,
            ]
        );
    }
}
