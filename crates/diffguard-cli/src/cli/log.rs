//! A local record of what was asked about or blocked. Holds effects, not commands.

use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use diffguard::{Decision, Effect, Verdict};
use serde::Serialize;
use serde_json::Value;

use super::{Result, home, read_if_exists};

const MAX_SIZE: u64 = 5 << 20;

#[derive(Serialize)]
struct Entry<'a> {
    time: u64,
    session: &'a str,
    project: &'a str,
    verdict: Verdict,
    effects: Vec<&'a Effect>,
}

fn path(home: &str) -> PathBuf {
    Path::new(home).join(".local/state/diffguard/decisions.jsonl")
}

pub fn record(home: &str, session: &str, project: &str, decision: &Decision) -> Result<()> {
    let path = path(home);
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    if fs::metadata(&path).is_ok_and(|m| m.len() > MAX_SIZE) {
        fs::rename(&path, path.with_extension("old.jsonl"))?;
    }
    let time = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let effects = decision.reasons.iter().map(|(_, e)| e).collect();
    let mut line = serde_json::to_string(&Entry {
        time,
        session,
        project,
        verdict: decision.verdict,
        effects,
    })?;
    line.push('\n');
    // One write in append mode, so parallel sessions don't mix their lines.
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    opts.mode(0o600);
    opts.open(&path)?.write_all(line.as_bytes())?;
    Ok(())
}

pub fn show(number: usize) -> Result<()> {
    let path = path(&home()?);
    let Some(text) = read_if_exists(&path)? else {
        println!("Nothing has been asked about or blocked yet.");
        return Ok(());
    };
    let lines: Vec<&str> = text.lines().collect();
    for line in &lines[lines.len().saturating_sub(number)..] {
        let Ok(entry) = serde_json::from_str::<Value>(line) else { continue };
        let effects: Vec<String> = entry["effects"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|e| {
                let field = |key: &str| e[key].as_str().unwrap_or("").to_string();
                format!("{}: {}", field("kind"), field("detail"))
            })
            .collect();
        println!(
            "{}  {:<5}  {}  {}",
            utc(entry["time"].as_u64().unwrap_or(0)),
            entry["verdict"].as_str().unwrap_or(""),
            entry["project"].as_str().unwrap_or("").rsplit('/').next().unwrap_or(""),
            effects.join("; ")
        );
    }
    Ok(())
}

/// `2026-12-25 13:05 UTC`, using the usual days-to-date arithmetic.
fn utc(seconds: u64) -> String {
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02} UTC", rest / 3600, rest % 3600 / 60)
}

#[cfg(test)]
mod tests {
    use super::*;
    use diffguard::{Effect, Kind};
    use tempfile::TempDir;

    #[test]
    fn dates() {
        assert_eq!(utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(utc(951_782_400), "2000-02-29 00:00 UTC");
        assert_eq!(utc(1_798_203_900), "2026-12-25 13:05 UTC");
    }

    #[test]
    fn record_writes_jsonl_and_rotates_oversized_log() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().to_str().unwrap();
        let decision = Decision {
            verdict: Verdict::Block,
            reasons: vec![(Verdict::Block, Effect::new(Kind::DeleteCritical, "/"))],
        };
        record(home, "sess-1", "/tmp/proj", &decision).unwrap();
        let log_file = path(home);
        let text = fs::read_to_string(&log_file).unwrap();
        let entry: Value = serde_json::from_str(text.trim()).unwrap();
        assert_eq!(entry["session"], "sess-1");
        assert_eq!(entry["project"], "/tmp/proj");
        assert_eq!(entry["verdict"], "block");
        assert_eq!(entry["effects"][0]["kind"], "delete_critical");

        // Trigger rotation when existing file exceeds MAX_SIZE.
        fs::write(&log_file, vec![b'x'; (MAX_SIZE + 1) as usize]).unwrap();
        record(home, "sess-2", "/tmp/proj", &decision).unwrap();
        assert!(log_file.with_extension("old.jsonl").exists());
        let rotated = fs::read_to_string(&log_file).unwrap();
        assert!(rotated.contains("sess-2"));
    }
}
