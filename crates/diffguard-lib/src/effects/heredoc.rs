//! Works around the bash grammar ending a heredoc too early.
//!
//! The grammar stops at the first line that starts with the marker, so with
//! `<<E` a body line like `Everything` ends it, and the rest of the text is
//! read as commands. The shell requires the whole line to match. We find the
//! real end ourselves, then swap in a marker that appears nowhere else.

use std::borrow::Cow;

#[derive(Clone, Copy, PartialEq)]
enum Within {
    /// Between `(` and `)`, including `$(`.
    Parens,
    DoubleQuotes,
    Backticks,
    /// `((` to `))`, where `<<` shifts bits.
    Arithmetic,
    ArithmeticParens,
}

struct Pending {
    marker: String,
    /// `<<-` allows tabs before the end marker.
    strip_tabs: bool,
    replacement: String,
}

pub(super) fn normalize(code: &str) -> Cow<'_, str> {
    if !code.contains("<<") {
        return Cow::Borrowed(code);
    }
    let mut prefix = "DIFFGUARD_END".to_string();
    while code.contains(&prefix) {
        prefix.push('_');
    }

    let bytes = code.as_bytes();
    let at = |i: usize| bytes.get(i).copied().unwrap_or(0);
    let mut out = String::with_capacity(code.len() + 64);
    let mut copied = 0;
    let mut stack: Vec<Within> = vec![];
    let mut pending: Vec<Pending> = vec![];
    let mut count = 0;
    let mut i = 0;
    while i < bytes.len() {
        let within = stack.last().copied();
        if within == Some(Within::DoubleQuotes) {
            match at(i) {
                b'\\' => i += 1,
                b'"' => drop(stack.pop()),
                b'`' => stack.push(Within::Backticks),
                b'$' if at(i + 1) == b'(' => {
                    i += 1;
                    stack.push(Within::Parens);
                }
                _ => {}
            }
            i += 1;
            continue;
        }
        let arithmetic = matches!(within, Some(Within::Arithmetic | Within::ArithmeticParens));
        match at(i) {
            b'\\' => i += 1,
            b'\'' => {
                let escapes = i > 0 && at(i - 1) == b'$';
                i += 1;
                while i < bytes.len() && at(i) != b'\'' {
                    i += if escapes && at(i) == b'\\' { 2 } else { 1 };
                }
            }
            b'"' => stack.push(Within::DoubleQuotes),
            b'`' if within == Some(Within::Backticks) => drop(stack.pop()),
            b'`' => stack.push(Within::Backticks),
            b'(' if arithmetic => stack.push(Within::ArithmeticParens),
            b'(' if at(i + 1) == b'(' => {
                i += 1;
                stack.push(Within::Arithmetic);
            }
            b'(' => stack.push(Within::Parens),
            b')' if within == Some(Within::Arithmetic) => {
                i += usize::from(at(i + 1) == b')');
                stack.pop();
            }
            b')' if matches!(within, Some(Within::Parens | Within::ArithmeticParens)) => {
                stack.pop();
            }
            b'#' if !arithmetic && (i == 0 || b" \t\n;&|(".contains(&at(i - 1))) => {
                while i < bytes.len() && at(i) != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'<' if !arithmetic && at(i + 1) == b'<' => {
                if at(i + 2) == b'<' {
                    i += 3;
                    continue;
                }
                let strip_tabs = at(i + 2) == b'-';
                let start = i + 2 + usize::from(strip_tabs);
                if let Some((marker, quoted, end)) = marker(code, start) {
                    count += 1;
                    let replacement = format!("{prefix}_{count}_");
                    out.push_str(&code[copied..start]);
                    let quote = if quoted { "'" } else { "" };
                    out.push_str(&format!("{quote}{replacement}{quote}"));
                    pending.push(Pending { marker, strip_tabs, replacement });
                    copied = end;
                    i = end;
                    continue;
                }
                i += 1;
            }
            b'\n' if !pending.is_empty() => {
                out.push_str(&code[copied..=i]);
                i += 1;
                for (n, heredoc) in pending.drain(..).enumerate() {
                    if n > 0 {
                        out.push('\n');
                        i = (i + 1).min(code.len());
                    }
                    i = copy_body(code, i, &heredoc, &mut out);
                }
                copied = i;
                // The newline after the last marker still separates commands.
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    out.push_str(&code[copied.min(code.len())..]);
    Cow::Owned(out)
}

/// Copy one body and its new end marker. Returns where the old marker ended.
fn copy_body(code: &str, start: usize, heredoc: &Pending, out: &mut String) -> usize {
    let mut line_start = start;
    while line_start < code.len() {
        let end = code[line_start..].find('\n').map_or(code.len(), |n| line_start + n);
        let line = &code[line_start..end];
        let line = if heredoc.strip_tabs { line.trim_start_matches('\t') } else { line };
        if line == heredoc.marker {
            out.push_str(&code[start..line_start]);
            out.push_str(&heredoc.replacement);
            return end;
        }
        line_start = end + 1;
    }
    // Never closed: the shell takes everything to the end, and so do we.
    out.push_str(&code[start.min(code.len())..]);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&heredoc.replacement);
    code.len()
}

/// The marker after `<<`: its value, whether any of it was quoted, where it ends.
fn marker(code: &str, start: usize) -> Option<(String, bool, usize)> {
    let mut value = String::new();
    let mut quoted = false;
    let mut open: Option<char> = None;
    let mut started = false;
    let mut chars = code[start..].char_indices();
    let mut end = code.len();
    while let Some((n, c)) = chars.next() {
        match (open, c) {
            (Some(q), c) if c == q => open = None,
            (Some(_), c) => value.push(c),
            (None, ' ' | '\t') if !started => continue,
            (None, '\'' | '"') => {
                quoted = true;
                open = Some(c);
            }
            (None, '\\') => {
                quoted = true;
                value.extend(chars.next().map(|(_, c)| c));
            }
            (None, c) if c.is_whitespace() || ";|&()<>`".contains(c) => {
                end = start + n;
                break;
            }
            (None, c) => value.push(c),
        }
        started = true;
    }
    (started && open.is_none()).then_some((value, quoted, end))
}

#[cfg(test)]
mod tests {
    use super::normalize;

    fn check(code: &str, expected: &str) {
        assert_eq!(normalize(code).replace("DIFFGUARD_END", "@"), expected, "{code:?}");
    }

    #[test]
    fn finds_the_real_end() {
        check("a <<E\nEvery\n E\nE\nb", "a <<@_1_\nEvery\n E\n@_1_\nb");
        check("a <<-'E'\n\tx\n\tE\nb", "a <<-'@_1_'\n\tx\n@_1_\nb");
        check("a << \"E F\" | b\nE\nE F\nc", "a <<'@_1_' | b\nE\n@_1_\nc");
        check("a <<A <<\\B\n1\nA\n2\nB\nc", "a <<@_1_ <<'@_2_'\n1\n@_1_\n2\n@_2_\nc");
        check("a <<E\n1\nE\nb <<E\n2\nE\n", "a <<@_1_\n1\n@_1_\nb <<@_2_\n2\n@_2_\n");
        check("a \"$(b <<'E'\nit's \"\nE\n)\"; c", "a \"$(b <<'@_1_'\nit's \"\n@_1_\n)\"; c");
        check("a <<E\nnever closed", "a <<@_1_\nnever closed\n@_1_");
        check("a <<E", "a <<@_1_");
        check("a <<E\n", "a <<@_1_\n\n@_1_".replace("\n\n", "\n").as_str());
        // If the input already contains DIFFGUARD_END, the prefix is extended.
        assert_eq!(
            normalize("cat <<EOF\nDIFFGUARD_END\nEOF\n"),
            "cat <<DIFFGUARD_END__1_\nDIFFGUARD_END\nDIFFGUARD_END__1_\n"
        );
        // Single-quoted escapes, backticks, arithmetic `((...))`, and mid-word `#`
        // must not swallow or corrupt a real heredoc that follows.
        check("echo $'a\\'<<E' && a <<E\nx\nE\n", "echo $'a\\'<<E' && a <<@_1_\nx\n@_1_\n");
        assert_eq!(normalize("echo 'a <<E '\nE\n"), "echo 'a <<E '\nE\n");
        assert_eq!(normalize("echo \"`echo hi` <<E \"\nE\n"), "echo \"`echo hi` <<E \"\nE\n");
        check("((x=1))<<E\nx\nE\n", "((x=1))<<@_1_\nx\n@_1_\n");
        check("echo `echo hi` && a <<E\nx\nE\n", "echo `echo hi` && a <<@_1_\nx\n@_1_\n");
        check("((x = 1 << 2)) && a <<E\nx\nE\n", "((x = 1 << 2)) && a <<@_1_\nx\n@_1_\n");
        check("echo foo#bar <<E\nx\nE\n", "echo foo#bar <<@_1_\nx\n@_1_\n");
    }

    #[test]
    fn leaves_everything_else_alone() {
        for code in [
            "ls",
            "a <<< E\nE",
            "echo '<<E'\nE",
            "echo \"<<E\"\nE",
            "echo $'\\'<<E'\nE",
            "echo $((1<<E))\nE",
            "((x = (1<<E)))\nE",
            "ls # <<E\nE",
            "a <<",
            "a <<'E",
        ] {
            assert_eq!(normalize(code), code);
        }
    }
}
