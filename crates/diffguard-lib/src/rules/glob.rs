//! A small glob matcher, for the patterns in an allowance.
//!
//! Deliberately not a dependency: the whole grammar is `*`, `**` and `?`, and
//! a guard should be readable end to end by the person trusting it.
//!
//! - `*` matches any run of characters within one path segment.
//! - `**` matches any run, segment separators included.
//! - `?` matches exactly one character, but not a separator.
//! - Everything else matches itself. There are no character classes, no
//!   alternation and no escaping: a pattern needing those is a sign the
//!   allowance is too broad to be written as one line.
//!
//! A trailing `/**` also matches the directory itself, so
//! `~/.cache/**` covers `~/.cache` as well as everything under it. Allowing a
//! tree and then being asked about its root is nobody's idea of the rule.

/// Whether `text` matches `pattern`.
pub fn matches(pattern: &str, text: &str) -> bool {
    // `a/**` covers `a` itself, not only its contents.
    if let Some(prefix) = pattern.strip_suffix("/**")
        && text == prefix
    {
        return true;
    }
    walk(pattern.as_bytes(), text.as_bytes())
}

/// Backtracking match. Both sides are ASCII-oriented but byte-safe for UTF-8:
/// `?` and `*` step over single bytes, so they can split a multi-byte
/// character. A path that needs a wildcard inside one character is not a case
/// worth the table-driven matcher it would take to get right.
fn walk(pattern: &[u8], text: &[u8]) -> bool {
    // Where to resume if the current `*` or `**` turns out to be too short.
    let (mut p, mut t) = (0, 0);
    let mut retry: Option<(usize, usize, bool)> = None;

    loop {
        if p < pattern.len() {
            match pattern[p] {
                b'*' => {
                    let deep = pattern.get(p + 1) == Some(&b'*');
                    p += if deep { 2 } else { 1 };
                    // Start by matching nothing, and grow on each retry.
                    retry = Some((p, t, deep));
                    continue;
                }
                b'?' if t < text.len() && text[t] != b'/' => {
                    p += 1;
                    t += 1;
                    continue;
                }
                c if t < text.len() && text[t] == c => {
                    p += 1;
                    t += 1;
                    continue;
                }
                _ => {}
            }
        } else if t == text.len() {
            return true;
        }
        // No match here. Give the last wildcard one more character, if it may
        // have that character: a single `*` never crosses a separator.
        match retry {
            Some((rp, rt, deep)) if rt < text.len() && (deep || text[rt] != b'/') => {
                p = rp;
                t = rt + 1;
                retry = Some((rp, t, deep));
            }
            _ => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::matches;

    #[test]
    fn plain_text_matches_itself() {
        assert!(matches("/home/u/.cache", "/home/u/.cache"));
        assert!(!matches("/home/u/.cache", "/home/u/.cachex"));
        assert!(!matches("/home/u/.cache", "/home/u/.cach"));
    }

    #[test]
    fn a_star_stays_inside_one_segment() {
        assert!(matches("/home/u/*", "/home/u/.cache"));
        assert!(!matches("/home/u/*", "/home/u/.cache/foo"));
        assert!(matches("/tmp/build-*/out", "/tmp/build-42/out"));
        assert!(!matches("/tmp/build-*/out", "/tmp/build/42/out"));
    }

    #[test]
    fn a_double_star_crosses_segments() {
        assert!(matches("/home/u/.cache/**", "/home/u/.cache/a/b/c"));
        assert!(matches("/home/u/**/target", "/home/u/a/b/target"));
        assert!(!matches("/home/u/.cache/**", "/home/u/.config/a"));
    }

    #[test]
    fn a_trailing_double_star_covers_the_directory_itself() {
        assert!(matches("/home/u/.cache/**", "/home/u/.cache"));
        assert!(!matches("/home/u/.cache/**", "/home/u/.cach"));
        assert!(!matches("/home/u/.cache/**", "/home/u/.cachez"));
    }

    #[test]
    fn a_question_mark_is_one_character_and_never_a_separator() {
        assert!(matches("/dev/sd?", "/dev/sda"));
        assert!(!matches("/dev/sd?", "/dev/sd"));
        assert!(!matches("/a?c", "/a/c"));
    }

    #[test]
    fn wildcards_backtrack() {
        // The first `*` has to give ground for the suffix to land.
        assert!(matches("/a/*b", "/a/xxxb"));
        assert!(matches("/a/**/b", "/a/x/y/b"));
        assert!(matches("/a/**b", "/a/x/y/zb"));
        assert!(!matches("/a/**/b", "/a/x/y/bc"));
    }

    #[test]
    fn a_bare_double_star_matches_everything() {
        assert!(matches("**", "/anything/at/all"));
        assert!(matches("/**", "/anything/at/all"));
    }

    #[test]
    fn nothing_runs_away_on_a_long_run_of_wildcards() {
        // Pathological backtracking is a denial of service in a hook that runs
        // on every action, so this must stay linear enough to finish.
        let pattern = "/a/".to_string() + &"*".repeat(40) + "b";
        let text = "/a/".to_string() + &"a".repeat(2000);
        assert!(!matches(&pattern, &text));
    }
}
