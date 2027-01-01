use std::env;
use std::io::{self, Write};

use diffguard::effects::analyze_findings;
use diffguard::{Action, Mode, Rules, Verdict};
use serde_json::{Value, json};

use super::{Result, home, live_context, load_rules, word};

pub struct ExplainOptions {
    pub command: Option<String>,
    pub read: Option<String>,
    pub write: Option<String>,
    pub delete: Option<String>,
    pub recursive: bool,
    pub json: bool,
}

pub fn run(opts: ExplainOptions) -> Result<()> {
    let home = home()?;
    let cwd = env::current_dir()?.to_string_lossy().into_owned();
    let yours = load_rules(&home, Some(&cwd))?;
    let mut out = io::stdout().lock();
    render(&mut out, opts, &cwd, &home, &yours)
}

fn build_action(opts: ExplainOptions) -> Result<(Action, &'static str, String, bool)> {
    let json = opts.json;
    if let Some(command) = opts.command {
        return Ok((Action::Shell { command: command.clone() }, "shell", command, json));
    }
    if let Some(path) = opts.read {
        return Ok((Action::ReadFile { path: path.clone() }, "read", path, json));
    }
    if let Some(path) = opts.write {
        return Ok((Action::WriteFile { path: path.clone(), content: None }, "write", path, json));
    }
    if let Some(path) = opts.delete {
        return Ok((
            Action::DeleteFile { path: path.clone(), recursive: opts.recursive },
            "delete",
            path,
            json,
        ));
    }
    Err("provide a shell command or one of --read, --write, --delete".into())
}

fn render(
    out: &mut impl Write,
    opts: ExplainOptions,
    cwd: &str,
    home: &str,
    yours: &Rules,
) -> Result<()> {
    let (action, kind, target, json_output) = build_action(opts)?;
    let effects = analyze_findings(&action, &live_context(cwd, cwd, home)).effects;
    let verdict =
        |rules: &Rules| effects.iter().map(|f| f.verdict(rules)).max().unwrap_or(Verdict::Silent);

    if json_output {
        let mut modes = serde_json::Map::new();
        for mode in Mode::ALL {
            modes.insert(mode.name().into(), json!(word(verdict(&Rules::from_mode(mode)))));
        }
        let report = json!({
            "schema_version": 1,
            "action": {
                "type": kind,
                "target": target,
            },
            "effects": effects.iter().map(|effect| json!({
                "kind": effect.kind,
                "description": effect.kind.describe(),
                "detail": effect.detail,
                "target": effect.target,
                "rule_detail": effect.rule_detail(),
                "allowed": effect.allowed_by(yours),
                "verdict": word(effect.verdict(yours)),
            })).collect::<Vec<Value>>(),
            "modes": Value::Object(modes),
            "your_rules": word(verdict(yours)),
        });
        writeln!(out, "{report}")?;
        return Ok(());
    }

    if effects.is_empty() {
        writeln!(out, "Nothing risky recognized.")?;
    }
    for effect in &effects {
        // The detail is what an `[[allow]]` entry's `commands` must name, so
        // this listing is also where someone finds the string to write.
        let allowed = if effect.allowed_by(yours) { "   (allowed by your rules)" } else { "" };
        writeln!(out, "- {}: {}{allowed}", effect.kind.describe(), effect.detail)?;
    }
    writeln!(out)?;
    for mode in Mode::ALL {
        writeln!(out, "{:<10} {}", mode.name(), word(verdict(&Rules::from_mode(mode))))?;
    }
    writeln!(out, "{:<10} {}", "your rules", word(verdict(yours)))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_json(opts: ExplainOptions, rules: &Rules) -> Value {
        let mut buf = Vec::new();
        render(&mut buf, opts, "/home/u/app", "/home/u", rules).unwrap();
        serde_json::from_slice(&buf).unwrap()
    }

    #[test]
    fn explains_shell_read_write_and_delete_in_json() {
        let rules = Rules::default();

        let shell = run_json(
            ExplainOptions {
                command: Some("rm -rf /".into()),
                read: None,
                write: None,
                delete: None,
                recursive: false,
                json: true,
            },
            &rules,
        );
        assert_eq!(shell["schema_version"], 1);
        assert_eq!(shell["action"]["type"], "shell");
        assert_eq!(shell["your_rules"], "block");
        assert_eq!(shell["modes"]["quiet"], "block");
        assert_eq!(shell["effects"][0]["kind"], "delete_critical");

        let read = run_json(
            ExplainOptions {
                command: None,
                read: Some("/home/u/app/.env".into()),
                write: None,
                delete: None,
                recursive: false,
                json: true,
            },
            &rules,
        );
        assert_eq!(read["action"]["type"], "read");
        assert_eq!(read["your_rules"], "ask");
        assert_eq!(read["effects"][0]["kind"], "read_secret");

        let write = run_json(
            ExplainOptions {
                command: None,
                read: None,
                write: Some("/etc/passwd".into()),
                delete: None,
                recursive: false,
                json: true,
            },
            &rules,
        );
        assert_eq!(write["action"]["type"], "write");
        assert_eq!(write["your_rules"], "block");
        assert_eq!(write["effects"][0]["kind"], "write_critical");

        let delete = run_json(
            ExplainOptions {
                command: None,
                read: None,
                write: None,
                delete: Some("/home/u/other/data.db".into()),
                recursive: false,
                json: true,
            },
            &rules,
        );
        assert_eq!(delete["action"]["type"], "delete");
        assert_eq!(delete["your_rules"], "ask");
        assert_eq!(delete["effects"][0]["kind"], "delete_outside");
    }
}
