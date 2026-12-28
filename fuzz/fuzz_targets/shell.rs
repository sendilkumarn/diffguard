#![no_main]
//! Arbitrary commands through the shell reader.
//!
//! This is the part worth fuzzing: around two thousand lines of deliberately
//! adversarial parsing, reading commands written to be misread. `SECURITY.md`
//! treats "a crafted command making `check` hang or use a lot of memory" as a
//! vulnerability, and until now nothing looked for one.
//!
//! What a finding here means: `check` catches its own panics and blocks, so a
//! crash is a denial of service against the user's agent rather than a way
//! past the guard. Still a bug, and better found here.
//!
//! The assertions are kept in step with `tests/corpus.rs`, which replays the
//! same corpus on stable Rust as part of the ordinary suite.

use libfuzzer_sys::fuzz_target;

use diffguard::effects::effects_of;
use diffguard::{Action, Context, Mode, Rules, decide};

fuzz_target!(|data: &[u8]| {
    // Commands reach the hook as JSON, so they are always valid UTF-8.
    // Rejecting the rest spends the budget on inputs that can really happen.
    let Ok(command) = std::str::from_utf8(data) else { return };
    if command.len() > 64 * 1024 {
        return;
    }

    let ctx = Context::new("/home/u/app", "/home/u/app", "/home/u");
    let action = Action::Shell { command: command.to_string() };
    let effects = effects_of(&action, &ctx);

    for effect in &effects {
        // Details are shown to the user and written to the log, and a command
        // may hold a secret. `show` is what keeps them short and printable;
        // any path that forgets it is a leak waiting to happen.
        assert!(
            !effect.detail.chars().any(char::is_control),
            "control character in detail {:?} for {command:?}",
            effect.detail
        );
        assert!(
            effect.detail.chars().count() <= 400,
            "detail of {} characters for {command:?}",
            effect.detail.chars().count()
        );
        // A target is the resolved path an allowance matches on. An
        // unresolved one must be absent rather than guessed at, and must
        // never carry a hole left by a variable.
        if let Some(target) = &effect.target {
            assert!(target.starts_with('/'), "relative target {target:?} for {command:?}");
            // The markers `paths.rs` uses for a segment it could not work
            // out: `\0` for a hole, `\u{1}` for one that came from the
            // network. Either in a target would mean an allowance could match
            // a path whose real value nobody knows. Other control characters
            // are fine: a filename on Unix may hold them, and a pattern that
            // names one is naming a real path.
            assert!(
                !target.contains(['\u{0}', '\u{1}']),
                "unresolved segment in target {target:?} for {command:?}"
            );
        }
    }

    // Stricter modes only ever tighten. This is the property the whole mode
    // table rests on, and arbitrary commands are how it gets tested against
    // effect combinations nobody thought to write down.
    let mut last = None;
    for mode in Mode::ALL {
        let verdict = decide(&action, &ctx, &Rules::from_mode(mode)).verdict;
        if let Some(previous) = last {
            assert!(previous <= verdict, "{mode:?} relaxes {previous:?} to {verdict:?}");
        }
        last = Some(verdict);
    }
});
