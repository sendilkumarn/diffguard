use std::env;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use diffguard::Rules;
use serde_json::{Value, json};

use super::{Result, home, read_if_exists, rules_path};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RuleKind {
    User,
    Project,
}

impl RuleKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Project => "project",
        }
    }
}

struct CheckEntry {
    path: String,
    kind: RuleKind,
    status: &'static str,
    error: Option<String>,
}

impl CheckEntry {
    fn to_json(&self) -> Value {
        let mut obj = json!({
            "path": self.path,
            "kind": self.kind.as_str(),
            "status": self.status,
        });
        if let Some(err) = &self.error {
            obj["error"] = json!(err);
        }
        obj
    }
}

pub fn run(path: Option<PathBuf>, project: bool, json_output: bool) -> Result<bool> {
    let cwd = env::current_dir()?;
    let user_home = home().ok();
    let entries = validate_targets(path.as_deref(), project, user_home.as_deref(), &cwd);
    let valid = entries.iter().all(|e| e.error.is_none());

    let mut out = io::stdout().lock();
    if json_output {
        let report = json!({
            "schema_version": 1,
            "valid": valid,
            "checks": entries.iter().map(CheckEntry::to_json).collect::<Vec<_>>(),
        });
        writeln!(out, "{report}")?;
    } else {
        for entry in &entries {
            match &entry.error {
                None => writeln!(
                    out,
                    "ok    [{}] {} ({})",
                    entry.kind.as_str(),
                    entry.path,
                    entry.status
                )?,
                Some(err) => {
                    writeln!(out, "fail  [{}] {}: {err}", entry.kind.as_str(), entry.path)?
                }
            }
        }
    }
    Ok(valid)
}

fn validate_targets(
    path: Option<&Path>,
    project: bool,
    user_home: Option<&str>,
    cwd: &Path,
) -> Vec<CheckEntry> {
    let effective_home = user_home.unwrap_or("/");
    if let Some(file) = path {
        let kind =
            if project || is_project_filename(file) { RuleKind::Project } else { RuleKind::User };
        return vec![validate_explicit_file(file, kind, effective_home)];
    }

    if project {
        let project_file = cwd.join(".diffguard.toml");
        return vec![validate_explicit_file(&project_file, RuleKind::Project, effective_home)];
    }

    let mut entries = Vec::new();
    let mut base_rules = Rules::default();
    if let Some(home_dir) = user_home {
        let user_file = rules_path(home_dir);
        match read_if_exists(&user_file) {
            Ok(Some(text)) => match Rules::parse(&text, home_dir) {
                Ok(parsed) => {
                    base_rules = parsed;
                    entries.push(CheckEntry {
                        path: user_file.display().to_string(),
                        kind: RuleKind::User,
                        status: "valid",
                        error: None,
                    });
                }
                Err(e) => entries.push(CheckEntry {
                    path: user_file.display().to_string(),
                    kind: RuleKind::User,
                    status: "invalid",
                    error: Some(e.to_string()),
                }),
            },
            Ok(None) => entries.push(CheckEntry {
                path: user_file.display().to_string(),
                kind: RuleKind::User,
                status: "default",
                error: None,
            }),
            Err(e) => entries.push(CheckEntry {
                path: user_file.display().to_string(),
                kind: RuleKind::User,
                status: "error",
                error: Some(e.to_string()),
            }),
        }
    }

    let project_file = cwd.join(".diffguard.toml");
    match read_if_exists(&project_file) {
        Ok(Some(text)) => match base_rules.tighten(&text) {
            Ok(()) => entries.push(CheckEntry {
                path: project_file.display().to_string(),
                kind: RuleKind::Project,
                status: "valid",
                error: None,
            }),
            Err(e) => entries.push(CheckEntry {
                path: project_file.display().to_string(),
                kind: RuleKind::Project,
                status: "invalid",
                error: Some(e.to_string()),
            }),
        },
        Ok(None) => {}
        Err(e) => entries.push(CheckEntry {
            path: project_file.display().to_string(),
            kind: RuleKind::Project,
            status: "error",
            error: Some(e.to_string()),
        }),
    }

    entries
}

fn validate_explicit_file(path: &Path, kind: RuleKind, home: &str) -> CheckEntry {
    let display = path.display().to_string();
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            return CheckEntry { path: display, kind, status: "error", error: Some(e.to_string()) };
        }
    };
    let result = match kind {
        RuleKind::User => Rules::parse(&text, home).map(|_| ()),
        RuleKind::Project => Rules::default().tighten(&text),
    };
    match result {
        Ok(()) => CheckEntry { path: display, kind, status: "valid", error: None },
        Err(e) => CheckEntry { path: display, kind, status: "invalid", error: Some(e.to_string()) },
    }
}

fn is_project_filename(path: &Path) -> bool {
    path.file_name().is_some_and(|n| n == ".diffguard.toml")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn validates_user_and_project_files_and_catches_errors() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let proj = tmp.path().join("proj");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&proj).unwrap();

        // No files yet: user defaults to valid.
        let entries = validate_targets(None, false, Some(home.to_str().unwrap()), &proj);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].status, "default");
        assert!(entries[0].error.is_none());

        // Missing explicit --project file fails.
        let entries = validate_targets(None, true, Some(home.to_str().unwrap()), &proj);
        assert_eq!(entries.len(), 1);
        assert!(entries[0].error.is_some());

        // Valid user rules + valid project rules.
        let user_file = rules_path(home.to_str().unwrap());
        fs::create_dir_all(user_file.parent().unwrap()).unwrap();
        fs::write(
            &user_file,
            "mode = \"balanced\"\n[[allow]]\nrule = \"delete_outside\"\npaths = [\"~/.cache/**\"]\n",
        )
        .unwrap();
        let proj_file = proj.join(".diffguard.toml");
        fs::write(&proj_file, "mode = \"strict\"\n[rules]\nforce_push = \"block\"\n").unwrap();

        let entries = validate_targets(None, false, Some(home.to_str().unwrap()), &proj);
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|e| e.error.is_none() && e.status == "valid"));

        // Explicit .diffguard.toml auto-detects project mode and rejects [[allow]].
        let bad_proj = proj.join(".diffguard.toml");
        fs::write(&bad_proj, "[[allow]]\nrule = \"delete_outside\"\npaths = [\"/tmp/**\"]\n")
            .unwrap();
        let entries = validate_targets(Some(&bad_proj), false, None, &proj);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].kind, RuleKind::Project);
        assert!(entries[0].error.is_some());

        // Explicit custom filename with --project rejects trust.
        let custom_proj = proj.join("ci-policy.toml");
        fs::write(&custom_proj, "trust = [\"cargo\"]\n").unwrap();
        let entries = validate_targets(Some(&custom_proj), true, None, &proj);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].kind, RuleKind::Project);
        assert!(entries[0].error.is_some());

        // Typo in user rules is caught.
        let bad_user = tmp.path().join("bad.toml");
        fs::write(&bad_user, "[rules]\nnot_a_real_rule = \"block\"\n").unwrap();
        let entries = validate_targets(Some(&bad_user), false, None, &proj);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].kind, RuleKind::User);
        assert!(entries[0].error.is_some());
    }
}
