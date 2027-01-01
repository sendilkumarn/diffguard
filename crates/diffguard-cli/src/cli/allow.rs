use std::io::{self, Write};
use std::path::PathBuf;

use diffguard::Rules;

use super::{AgentScope, Result, home, read_if_exists, rules_path, scan, setup};

pub struct AllowOptions {
    pub rule: Option<String>,
    pub paths: Vec<String>,
    pub commands: Vec<String>,
    pub trust: Vec<String>,
    pub dry_run: bool,
    pub preview: bool,
    pub agent: AgentScope,
    pub history_path: Option<PathBuf>,
    pub examples: usize,
}

pub fn run(opts: AllowOptions) -> Result<()> {
    if opts.rule.is_none() && opts.trust.is_empty() {
        return Err(
            "provide `--rule <RULE>` (with `--path` or `--command`) and/or `--trust <PROGRAM>`"
                .into(),
        );
    }
    if opts.rule.is_none() && (!opts.paths.is_empty() || !opts.commands.is_empty()) {
        return Err("`--path` and `--command` require `--rule <RULE>`".into());
    }
    if opts.rule.as_deref().is_some_and(|r| r.trim().is_empty())
        || opts.paths.iter().any(|p| p.trim().is_empty())
        || opts.commands.iter().any(|c| c.trim().is_empty())
        || opts.trust.iter().any(|t| t.trim().is_empty())
    {
        return Err("allow/trust entries must not be empty".into());
    }

    let home = home()?;
    let path = rules_path(&home);
    let existing = read_if_exists(&path)?.unwrap_or_default();
    let current = if existing.trim().is_empty() {
        Rules::default()
    } else {
        Rules::parse(&existing, &home).map_err(|e| format!("{}: {e}", path.display()))?
    };

    let proposed_text =
        apply_changes(&existing, opts.rule.as_deref(), &opts.paths, &opts.commands, &opts.trust)?;
    let proposed = Rules::parse(&proposed_text, &home)?;

    let mut out = io::stdout().lock();
    if opts.preview {
        scan::preview_compare(
            &mut out,
            opts.agent,
            opts.history_path,
            opts.examples,
            &current,
            &proposed,
            &home,
        )?;
        writeln!(out)?;
    }

    if opts.dry_run {
        writeln!(out, "Proposed {} (not written, --dry-run):", path.display())?;
        write!(out, "{proposed_text}")?;
        return Ok(());
    }

    setup::write_atomically(&path, &proposed_text)?;
    writeln!(out, "Updated {}", path.display())?;
    Ok(())
}

fn apply_changes(
    existing: &str,
    rule: Option<&str>,
    paths: &[String],
    commands: &[String],
    trust: &[String],
) -> Result<String> {
    let mut text = existing.to_string();
    if !trust.is_empty() {
        text = upsert_trust(&text, trust)?;
    }
    if let Some(rule) = rule {
        let mut block = String::new();
        if !text.is_empty() && !text.ends_with('\n') {
            block.push('\n');
        }
        if !text.is_empty() && !text.ends_with("\n\n") {
            block.push('\n');
        }
        block.push_str("[[allow]]\n");
        block.push_str(&format!("rule = {}\n", toml_string(rule)));
        if !paths.is_empty() {
            block.push_str(&format!("paths = {}\n", toml_string_array(paths)));
        }
        if !commands.is_empty() {
            block.push_str(&format!("commands = {}\n", toml_string_array(commands)));
        }
        text.push_str(&block);
    }
    Ok(text)
}

/// Insert or update the top-level `trust = [...]` array in a rules TOML document.
fn upsert_trust(text: &str, additions: &[String]) -> Result<String> {
    let header_end = first_table_offset(text);
    let top = &text[..header_end];
    let rest = &text[header_end..];

    if let Some((start, end, existing_items)) = find_trust_span(top)? {
        let mut merged = existing_items;
        for item in additions {
            if !merged.iter().any(|e| e == item) {
                merged.push(item.clone());
            }
        }
        let mut out = String::with_capacity(text.len() + 64);
        out.push_str(&top[..start]);
        out.push_str(&format!("trust = {}", toml_string_array(&merged)));
        out.push_str(&top[end..]);
        out.push_str(rest);
        return Ok(out);
    }

    let mut deduped = Vec::new();
    for item in additions {
        if !deduped.iter().any(|e| e == item) {
            deduped.push(item.clone());
        }
    }
    let line = format!("trust = {}\n", toml_string_array(&deduped));
    let mut out = String::with_capacity(text.len() + line.len() + 2);
    out.push_str(top);
    if !top.is_empty() && !top.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&line);
    if !rest.is_empty() && !out.ends_with("\n\n") {
        out.push('\n');
    }
    out.push_str(rest);
    Ok(out)
}

/// Byte offset of the first `[table]` or `[[array]]` header at the start of a line.
fn first_table_offset(text: &str) -> usize {
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        if line.trim_start().starts_with('[') {
            return offset;
        }
        offset += line.len();
    }
    text.len()
}

/// Locate a top-level `trust = [...]` assignment and parse its string items.
fn find_trust_span(top: &str) -> Result<Option<(usize, usize, Vec<String>)>> {
    let mut offset = 0;
    let mut found_start = None;
    for line in top.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if let Some(after_key) = trimmed.strip_prefix("trust") {
            let after_ws = after_key.trim_start();
            if after_ws.starts_with('=') {
                let leading = line.len() - trimmed.len();
                found_start = Some(offset + leading);
                break;
            }
        }
        offset += line.len();
    }
    let Some(start) = found_start else {
        return Ok(None);
    };

    let slice = &top[start..];
    let eq = slice.find('=').ok_or("malformed `trust` entry")?;
    let after_eq = &slice[eq + 1..];
    let open_rel = after_eq.find('[').ok_or("`trust` must be a TOML array")?;
    let array_start = start + eq + 1 + open_rel;

    let bytes = top.as_bytes();
    let mut i = array_start + 1;
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut in_comment = false;
    let mut close_idx = None;
    while i < bytes.len() {
        let b = bytes[i];
        if in_comment {
            if b == b'\n' {
                in_comment = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_double = true,
            b'\'' => in_single = true,
            b'#' => in_comment = true,
            b']' => {
                close_idx = Some(i);
                break;
            }
            _ => {}
        }
        i += 1;
    }
    let close = close_idx.ok_or("unterminated `trust` array")?;
    let inner = &top[array_start + 1..close];
    let items = parse_toml_string_items(inner)?;
    Ok(Some((start, close + 1, items)))
}

fn parse_toml_string_items(inner: &str) -> Result<Vec<String>> {
    let mut items = Vec::new();
    let chars: Vec<char> = inner.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            ' ' | '\t' | '\r' | '\n' | ',' => i += 1,
            '#' => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '"' => {
                let start = i;
                i += 1;
                let mut escaped = false;
                while i < chars.len() {
                    let c = chars[i];
                    i += 1;
                    if escaped {
                        escaped = false;
                    } else if c == '\\' {
                        escaped = true;
                    } else if c == '"' {
                        break;
                    }
                }
                let raw: String = chars[start..i].iter().collect();
                let parsed: String = serde_json::from_str(&raw)
                    .map_err(|e| format!("could not parse `trust` item {raw}: {e}"))?;
                items.push(parsed);
            }
            '\'' => {
                i += 1;
                let start = i;
                while i < chars.len() && chars[i] != '\'' {
                    i += 1;
                }
                let parsed: String = chars[start..i].iter().collect();
                items.push(parsed);
                if i < chars.len() {
                    i += 1;
                }
            }
            other => return Err(format!("unexpected character `{other}` in `trust` array").into()),
        }
    }
    Ok(items)
}

fn toml_string(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\""))
}

fn toml_string_array(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|s| toml_string(s)).collect();
    format!("[{}]", inner.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_allow_blocks_and_upserts_trust_entries() {
        let initial = "mode = \"balanced\"\n\n[rules]\nforce_push = \"block\"\n";
        let with_trust = apply_changes(
            initial,
            None,
            &[],
            &[],
            &["cargo".into(), "pytest".into(), "cargo".into()],
        )
        .unwrap();
        assert!(with_trust.contains("trust = [\"cargo\", \"pytest\"]"));
        let parsed = Rules::parse(&with_trust, "/home/u").unwrap();
        assert_eq!(
            parsed.verdict(&diffguard::Effect::new(diffguard::Kind::UnseenCode, "cargo")),
            diffguard::Verdict::Silent
        );

        // Updating existing trust preserves existing items and deduplicates.
        let with_more_trust = apply_changes(&with_trust, None, &[], &[], &["npm".into()]).unwrap();
        assert!(with_more_trust.contains("trust = [\"cargo\", \"pytest\", \"npm\"]"));
        Rules::parse(&with_more_trust, "/home/u").unwrap();

        // Adding [[allow]] block validates cleanly.
        let with_allow = apply_changes(
            &with_more_trust,
            Some("delete_outside"),
            &["~/.cache/**".into()],
            &[],
            &[],
        )
        .unwrap();
        let parsed = Rules::parse(&with_allow, "/home/u").unwrap();
        assert!(parsed.allows(&diffguard::Effect::at(
            diffguard::Kind::DeleteOutside,
            "~/.cache/x",
            Some("/home/u/.cache/x".into())
        )));

        // Invalid relative path is rejected by Rules::parse.
        let bad =
            apply_changes(initial, Some("delete_outside"), &["relative/path".into()], &[], &[])
                .unwrap();
        assert!(Rules::parse(&bad, "/home/u").is_err());
    }
}
