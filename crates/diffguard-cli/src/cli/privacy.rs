//! Evidence from recorded requests. The tracker stores paths and action numbers only.
use std::collections::HashMap;
use std::io::{self, Write};
use std::path::Path;

use diffguard::adapters::claude_code::Recorded;
use diffguard::effects::{is_secret, literal_command};
use diffguard::{Action, Context};
use url::{Host, Url};

struct Copy {
    source: String,
    action: usize,
}

type Copies = HashMap<String, Copy>;

fn file(ctx: &Context, operand: &str) -> Option<String> {
    if operand.is_empty()
        || operand.starts_with(['-', '~'])
        || operand.ends_with('/')
        || Path::new(operand).file_name().is_none()
        || !ctx.cwd.starts_with('/')
    {
        return None;
    }
    ctx.resolve_path(operand)
}

fn remote_host(raw: &str) -> Option<String> {
    let url = Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    match url.host()? {
        Host::Domain(name) => {
            let name = name.trim_end_matches('.');
            if name == "localhost" || name.ends_with(".localhost") {
                return None;
            }
        }
        Host::Ipv4(ip) if ip.is_loopback() || ip.is_unspecified() => return None,
        Host::Ipv6(ip)
            if ip.is_loopback()
                || ip.is_unspecified()
                || ip.to_ipv4_mapped().is_some_and(|v| v.is_loopback() || v.is_unspecified()) =>
        {
            return None;
        }
        _ => {}
    }
    Some(url.host_str()?.to_owned())
}

/// Match exactly one file operand and one destination. Other flags can change
/// input, output or transfer semantics, so they end the evidence chain.
fn upload<'a>(words: &[&'a str]) -> Option<(&'a str, &'a str)> {
    let (flag, arg, url) = match words {
        ["curl", flag, arg, url] if flag.starts_with('-') => (*flag, *arg, *url),
        ["curl", url, flag, arg] => (*flag, *arg, *url),
        _ => return None,
    };
    let path = match flag {
        "-T" | "--upload-file" if !arg.contains(['[', ']', '{', '}']) => arg,
        "-d" | "--data" | "--data-binary" | "--json" => arg.strip_prefix('@')?,
        _ => return None,
    };
    Some((path, url))
}

fn forget(copies: &mut Copies, path: Option<String>) {
    if let Some(path) = path {
        copies.retain(|file, _| !Path::new(file).starts_with(&path));
    } else {
        copies.clear();
    }
}

pub(super) fn report(
    out: &mut impl Write,
    actions: &[Recorded],
    segments: &[usize],
    home: &str,
    examples: usize,
) -> io::Result<()> {
    let mut count = 0;
    let mut start = 0;
    for &end in segments {
        let mut sessions = HashMap::<&str, Copies>::new();
        for (offset, record) in actions[start..end].iter().enumerate() {
            let number = start + offset + 1;
            let copies = sessions.entry(&record.session).or_default();
            let ctx = Context::new(&record.cwd, &record.project, home);
            match &record.action {
                Action::Shell { command } => {
                    let Some(words) = literal_command(command) else {
                        copies.clear();
                        continue;
                    };
                    if let ["cp", src, dst] | ["cp", "--", src, dst] = words.as_slice() {
                        let Some(dst) = file(&ctx, dst) else {
                            copies.clear();
                            continue;
                        };
                        forget(copies, Some(dst.clone()));
                        if let Some(source) = file(&ctx, src).filter(|s| is_secret(s) && s != &dst)
                        {
                            copies.insert(dst, Copy { source, action: number });
                        }
                    } else if let Some((arg, url)) = upload(&words) {
                        if let Some(path) = file(&ctx, arg)
                            && let Some(copy) = copies.get(&path)
                            && let Some(host) = remote_host(url)
                        {
                            count += 1;
                            if count <= examples {
                                writeln!(out, "Upload requested to {host} (action {number})")?;
                                writeln!(
                                    out,
                                    "  Action {} requested a copy of {:?} to {:?}.",
                                    copy.action, copy.source, path
                                )?;
                            }
                        }
                    } else {
                        copies.clear();
                    }
                }
                Action::ReadFile { .. } => {}
                Action::WriteFile { path, .. } | Action::DeleteFile { path, .. } => {
                    forget(copies, ctx.resolve_path(path))
                }
                Action::Unreadable { .. } => copies.clear(),
            }
        }
        start = end;
    }
    writeln!(out, "Linked upload requests: {count}")
}
