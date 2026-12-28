//! Replays the fuzzing seeds on stable Rust, as part of the ordinary suite.
//!
//! The fuzzer itself needs nightly and a sanitizer build, so it runs on a
//! schedule rather than on every change. This keeps its inputs useful in
//! between: every curated seed, and every crash it has ever found, is checked
//! here against the same invariants on every commit. A bug the fuzzer found
//! once cannot come back quietly.
//!
//! `fuzz/seeds` is committed and is what this reads. `fuzz/corpus` is the
//! fuzzer's own working set, which grows to tens of thousands of files and is
//! not.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use diffguard::effects::effects_of;
use diffguard::{Action, Context, Mode, Rules, decide};

fn seeds(name: &str) -> Vec<(PathBuf, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds").join(name);
    let Ok(entries) = fs::read_dir(&dir) else {
        panic!("no seeds at {}", dir.display());
    };
    let mut inputs: Vec<(PathBuf, String)> = entries
        .filter_map(|e| {
            let path = e.ok()?.path();
            let text = fs::read_to_string(&path).ok()?;
            Some((path, text))
        })
        .collect();
    inputs.sort();
    assert!(!inputs.is_empty(), "the {name} seed corpus is empty");
    inputs
}

fn ctx() -> Context<'static> {
    Context::new("/home/u/app", "/home/u/app", "/home/u")
}

/// Generous enough that an ordinary input never trips it on a loaded runner,
/// and far short of the ten seconds the hook is given before it is killed.
const BUDGET: Duration = Duration::from_secs(2);

#[test]
fn every_seed_command_is_read_safely() {
    let ctx = ctx();
    let mut slowest = (Duration::ZERO, String::new());

    for (path, command) in seeds("shell") {
        let where_from = path.file_name().unwrap_or_default().to_string_lossy().to_string();
        let started = Instant::now();
        let action = Action::Shell { command: command.clone() };
        let effects = effects_of(&action, &ctx);

        for effect in &effects {
            // What is shown and logged stays short and printable, whatever was
            // typed. A command can hold a secret; a detail must not leak it.
            assert!(
                !effect.detail.chars().any(char::is_control),
                "control character in detail {:?} ({where_from})",
                effect.detail
            );
            assert!(
                effect.detail.chars().count() <= 400,
                "detail of {} characters ({where_from})",
                effect.detail.chars().count()
            );
            if let Some(target) = &effect.target {
                assert!(target.starts_with('/'), "relative target {target:?} ({where_from})");
                // Only the two markers for a segment that could not be
                // worked out. Other control characters are a real part of a
                // real filename. See `fuzz_targets/shell.rs`.
                assert!(
                    !target.contains(['\u{0}', '\u{1}']),
                    "unresolved segment in target {target:?} ({where_from})"
                );
            }
        }

        // Stricter modes only tighten, for every input anyone has fuzzed.
        let mut last = None;
        for mode in Mode::ALL {
            let verdict = decide(&action, &ctx, &Rules::from_mode(mode)).verdict;
            if let Some(previous) = last {
                assert!(previous <= verdict, "{mode:?} relaxes {command:?} ({where_from})");
            }
            last = Some(verdict);
        }

        let took = started.elapsed();
        assert!(took < BUDGET, "{command:?} took {took:?} to read ({where_from})");
        if took > slowest.0 {
            slowest = (took, where_from);
        }
    }
    println!("slowest input: {:?} ({})", slowest.0, slowest.1);
}

#[test]
fn every_seed_rules_file_loads_or_fails_cleanly() {
    let ctx = ctx();
    for (path, text) in seeds("rules") {
        let where_from = path.file_name().unwrap_or_default().to_string_lossy().to_string();
        // Failing to load is a fine outcome: it blocks, which is what a broken
        // rules file should do. Panicking is not.
        let Ok(rules) = Rules::parse(&text, "/home/u") else { continue };
        let started = Instant::now();
        for command in [
            "rm -rf ~/.cache/uv",
            "rm -rf ~/.cache/../../etc",
            "cp .env ~/leak",
            "git push --force origin main",
        ] {
            let action = Action::Shell { command: command.into() };
            decide(&action, &ctx, &rules);
        }
        let took = started.elapsed();
        assert!(took < BUDGET, "{where_from} took {took:?} to apply");
    }
}
