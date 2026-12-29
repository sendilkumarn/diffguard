//! Connecting to Claude Code, disconnecting, and checking the connection.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::{env, fs};

use diffguard::Mode;
use diffguard::adapters::claude_code::MATCHER;
use serde_json::{Map, Value, json};

use super::{Result, home, load_rules, read_if_exists, rules_path};

/// The first Claude Code release that can block when a hook itself fails.
const FAILS_CLOSED: (u32, u32, u32) = (2, 1, 295);

pub fn init(project: bool, mode: Mode, dry_run: bool) -> Result<()> {
    let home = home()?;
    // A broken rules file would block every action as soon as we connect.
    load_rules(&home, None)?;
    let exe = env::current_exe()?;
    let path = settings_path(&home, project)?;
    let mut settings = read_settings(&path)?;
    let before = settings.clone();
    remove_hook(&mut settings);
    add_hook(&mut settings, &exe).map_err(|e| format!("{}: {e}", path.display()))?;

    let rules = rules_path(&home);
    let new_rules = !rules.exists();
    if dry_run {
        println!("Would write {}:\n{}", path.display(), serde_json::to_string_pretty(&settings)?);
        if new_rules {
            println!("\nWould write {}:\n{}", rules.display(), starter_rules(mode));
        }
        return Ok(());
    }

    if new_rules {
        write_atomically(&rules, &starter_rules(mode))?;
        println!("Wrote your rules to {} ({} mode).", rules.display(), mode.name());
    } else {
        println!("Kept your rules in {}.", rules.display());
    }
    if settings == before {
        println!("Already connected in {}.", path.display());
    } else {
        save_settings(&path, &settings)?;
        println!("Connected in {}.", path.display());
    }
    if exe.components().any(|c| c.as_os_str() == "target") {
        println!(
            "\nWarning: this is a build folder ({}). If it is cleaned, every action will be \
             blocked. Run `cargo install diffguard-cli` and then `init` from the installed copy.",
            exe.display()
        );
    }
    println!("\nNew sessions will use it. Run `diffguard doctor` to check that it works.");
    Ok(())
}

pub fn uninstall(project: bool) -> Result<()> {
    let path = settings_path(&home()?, project)?;
    let mut settings = read_settings(&path)?;
    if remove_hook(&mut settings) {
        save_settings(&path, &settings)?;
        println!("Disconnected in {}. Your rules were kept.", path.display());
    } else {
        println!("Not connected in {}.", path.display());
    }
    Ok(())
}

/// Returns whether everything that matters is working.
pub fn doctor(json: bool) -> Result<bool> {
    let home = home()?;
    let mut checks = vec![];
    let mut report = |ok: bool, message: String| {
        checks.push((if ok { "ok" } else { "fail" }, message));
    };

    let cwd = env::current_dir()?;
    match load_rules(&home, cwd.to_str()) {
        Ok(rules) => report(true, format!("rules are valid ({} mode)", rules.mode().name())),
        Err(e) => report(false, format!("rules: {e}")),
    }

    let mut connected = false;
    for project in [false, true] {
        let path = settings_path(&home, project)?;
        let settings = match read_settings(&path) {
            Ok(settings) => settings,
            Err(e) => {
                report(false, e.to_string());
                continue;
            }
        };
        if settings.get("disableAllHooks") == Some(&Value::Bool(true)) {
            report(false, format!("{} turns all hooks off", path.display()));
        }
        for (group, hook) in our_hooks(&settings) {
            connected = true;
            let scope = if project { " --project" } else { "" };
            if group["matcher"] != MATCHER
                || hook["onFailure"] != "block"
                || hook["type"] != "command"
            {
                report(
                    false,
                    format!(
                        "{} differs from the current hook configuration. Run `diffguard init{scope}` to refresh it.",
                        path.display()
                    ),
                );
                continue;
            }
            let program = hook["command"].as_str().unwrap_or("");
            match self_test(program) {
                Ok(()) => report(true, format!("connected in {} and blocking", path.display())),
                Err(e) => report(false, format!("connected in {}, but {e}", path.display())),
            }
        }
    }
    if !connected {
        report(false, "not connected to Claude Code; run `diffguard init`".into());
    }

    match claude_version() {
        Some(v) if v >= FAILS_CLOSED => {
            report(true, format!("Claude Code {}.{}.{}", v.0, v.1, v.2))
        }
        Some(v) => report(
            false,
            format!(
                "Claude Code {}.{}.{} lets actions through if diffguard fails to start; \
                 update to {}.{}.{} or later",
                v.0, v.1, v.2, FAILS_CLOSED.0, FAILS_CLOSED.1, FAILS_CLOSED.2
            ),
        ),
        None => checks.push(("unknown", "could not find the version of Claude Code".into())),
    }
    let healthy = checks.iter().all(|(status, _)| *status != "fail");
    if json {
        let checks: Vec<_> = checks
            .iter()
            .map(|(status, message)| json!({"status":status,"message":message}))
            .collect();
        println!("{}", json!({"healthy":healthy,"checks":checks}));
    } else {
        for (status, message) in checks {
            let label = match status {
                "fail" => "FAIL",
                "ok" => "ok",
                _ => "??",
            };
            println!("{label:<4} {message}");
        }
    }
    Ok(healthy)
}

/// Ask the installed hook about a disastrous command. It is judged, never run.
fn self_test(program: &str) -> std::result::Result<(), String> {
    let input = json!({
        "tool_name": "Bash", "tool_input": { "command": "rm -rf /" },
        "cwd": "/", "session_id": "doctor",
    });
    let mut child = Command::new(program)
        .arg("check")
        // Keeps the test out of the real log.
        .env("DIFFGUARD_NO_LOG", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{program} does not start: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input.to_string().as_bytes()).map_err(|e| e.to_string())?;
    }
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    let reply: Value = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
    if reply["hookSpecificOutput"]["permissionDecision"] == "deny" {
        Ok(())
    } else {
        Err(format!("it did not block a test: {}", String::from_utf8_lossy(&output.stderr).trim()))
    }
}

fn claude_version() -> Option<(u32, u32, u32)> {
    let output = Command::new("claude").arg("--version").output().ok()?;
    parse_version(&String::from_utf8_lossy(&output.stdout))
}

fn parse_version(text: &str) -> Option<(u32, u32, u32)> {
    let mut parts = text.split_whitespace().next()?.split('.').map(str::parse);
    Some((parts.next()?.ok()?, parts.next()?.ok()?, parts.next()?.ok()?))
}

fn starter_rules(mode: Mode) -> String {
    format!(
        r#"# How often diffguard steps in: "quiet", "balanced" or "strict".
mode = "{}"

# Programs that may run without being asked about in strict mode.
# trust = ["cargo", "npm", "python3"]

# Change single rules here. Each can be "silent", "ask" or "block".
# [rules]
# force_push = "block"
# exposes_port = "block"

# Narrow exceptions, for one rule in one place, so that a single false alarm
# does not cost you everything else that rule catches.
# [[allow]]
# rule = "delete_outside"
# paths = ["~/.cache/**"]
#
# `commands` names what diffguard recognised, which `diffguard explain` prints:
# [[allow]]
# rule = "publish"
# commands = ["gh release"]
"#,
        mode.name()
    )
}

fn settings_path(home: &str, project: bool) -> Result<PathBuf> {
    if project {
        // The local file, because the path to this program is specific to this machine.
        return Ok(env::current_dir()?.join(".claude/settings.local.json"));
    }
    let dir = env::var_os("CLAUDE_CONFIG_DIR")
        .map_or_else(|| Path::new(home).join(".claude"), PathBuf::from);
    Ok(dir.join("settings.json"))
}

fn read_settings(path: &Path) -> Result<Value> {
    let Some(text) = read_if_exists(path)?.filter(|t| !t.trim().is_empty()) else {
        return Ok(Value::Object(Map::new()));
    };
    let value: Value = serde_json::from_str(&text)
        .map_err(|e| format!("{} is not valid JSON, so it was left alone: {e}", path.display()))?;
    if !value.is_object() {
        return Err(format!("{} is not a JSON object, so it was left alone", path.display()).into());
    }
    Ok(value)
}

fn save_settings(path: &Path, settings: &Value) -> Result<()> {
    if path.exists() {
        let mut backup = path.as_os_str().to_owned();
        backup.push(".diffguard-backup");
        fs::copy(path, &backup)?;
    }
    write_atomically(path, &(serde_json::to_string_pretty(settings)? + "\n"))
}

fn add_hook(settings: &mut Value, exe: &Path) -> std::result::Result<(), &'static str> {
    let exe = exe.to_str().ok_or("the path to diffguard is not valid text")?;
    let hooks = settings
        .as_object_mut()
        .ok_or("settings are not an object")?
        .entry("hooks")
        .or_insert_with(|| json!({}));
    hooks
        .as_object_mut()
        .ok_or("`hooks` is not an object")?
        .entry("PreToolUse")
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or("`hooks.PreToolUse` is not a list")?
        .push(json!({
            "matcher": MATCHER,
            "hooks": [{
                "type": "command",
                "command": exe,
                "args": ["check"],
                "timeout": 10,
                "onFailure": "block",
            }],
        }));
    Ok(())
}

fn is_ours(hook: &Value) -> bool {
    hook["args"] == json!(["check"])
        && hook["command"]
            .as_str()
            .is_some_and(|c| Path::new(c).file_name().is_some_and(|n| n == "diffguard"))
}

fn our_hooks(settings: &Value) -> Vec<(&Value, &Value)> {
    settings["hooks"]["PreToolUse"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|group| {
            group["hooks"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|h| is_ours(h))
                .map(move |hook| (group, hook))
        })
        .collect()
}

/// Remove our hook and any containers left empty by that. Returns whether it was there.
fn remove_hook(settings: &mut Value) -> bool {
    if our_hooks(settings).is_empty() {
        return false;
    }
    let Some(groups) = settings["hooks"]["PreToolUse"].as_array_mut() else { return false };
    groups.retain_mut(|group| {
        let Some(hooks) = group["hooks"].as_array_mut() else { return true };
        let had = hooks.len();
        hooks.retain(|h| !is_ours(h));
        had == hooks.len() || !hooks.is_empty()
    });
    if groups.is_empty()
        && let Some(hooks) = settings["hooks"].as_object_mut()
    {
        hooks.shift_remove("PreToolUse");
        if hooks.is_empty()
            && let Some(settings) = settings.as_object_mut()
        {
            settings.shift_remove("hooks");
        }
    }
    true
}

/// Replace a file in one step, so a crash cannot leave half of it.
fn write_atomically(path: &Path, text: &str) -> Result<()> {
    // Settings are often a symlink into a dotfiles folder: replace what it points to.
    let path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let dir = path.parent().ok_or("no parent folder")?;
    fs::create_dir_all(dir)?;
    let temp = dir.join(format!(".diffguard-{}.tmp", std::process::id()));
    let write = || -> std::io::Result<()> {
        let mut file = fs::File::create_new(&temp)?;
        if let Ok(meta) = fs::metadata(&path) {
            file.set_permissions(meta.permissions())?;
        }
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temp, &path)
    };
    write().map_err(|e| {
        let _ = fs::remove_file(&temp);
        format!("could not write {}: {e}", path.display()).into()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adding_then_removing_restores_the_original() {
        for original in [
            json!({}),
            json!({ "model": "opus", "hooks": { "Stop": [] } }),
            json!({ "hooks": { "PreToolUse": [{ "matcher": "Bash", "hooks": [{ "type": "command", "command": "mine" }] }] } }),
        ] {
            let mut settings = original.clone();
            add_hook(&mut settings, Path::new("/bin/diffguard")).unwrap();
            assert_eq!(our_hooks(&settings).len(), 1);
            assert!(remove_hook(&mut settings));
            assert_eq!(settings, original);
        }
    }

    #[test]
    fn unexpected_shapes_are_refused() {
        for mut settings in [json!({ "hooks": [] }), json!({ "hooks": { "PreToolUse": {} } })] {
            assert!(!remove_hook(&mut settings));
            assert!(add_hook(&mut settings, Path::new("/bin/diffguard")).is_err());
        }
    }

    #[test]
    fn versions() {
        assert_eq!(parse_version("2.1.358 (Claude Code)"), Some((2, 1, 358)));
        assert_eq!(parse_version("unknown"), None);
        assert!(parse_version("2.10.0").unwrap() > FAILS_CLOSED);
    }

    #[test]
    fn starter_rules_are_valid() {
        for mode in Mode::ALL {
            let rules = diffguard::Rules::parse(&starter_rules(mode), "/home/u").unwrap();
            assert_eq!(rules.mode(), mode);
        }
    }
}
