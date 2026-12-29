//! Evidence from recorded requests. The tracker stores paths and action numbers only.
use serde::Serialize;
use std::collections::HashMap;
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

// Only accept a single local source and a remote-shell destination.
// Never include the username or remote path in the report.
fn ssh_host(destination: &str) -> Option<String> {
    let (authority, path) = destination.split_once(':')?;
    if path.starts_with("//")
        || path.starts_with(':')
        || authority.contains('/')
        || authority.starts_with('-')
    {
        return None;
    }
    let host = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    if host.is_empty() || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b)) {
        return None;
    }
    remote_host(&format!("https://{host}"))
}

fn upload<'a>(words: &[&'a str]) -> Option<(&'a str, Option<String>)> {
    let (file, url) = match words {
        ["scp" | "rsync", src, dst] if !src.contains(':') => {
            return Some((src, Some(ssh_host(dst)?)));
        }
        ["wget", "--post-file", file, url] => (*file, *url),
        ["wget", flag, url] => (flag.strip_prefix("--post-file=")?, *url),
        ["http" | "https", "POST" | "PUT" | "PATCH", url, input]
        | ["http" | "https", url, input] => (input.strip_prefix('@')?, *url),
        _ => curl_upload(words)?,
    };
    // A recognized local HTTP request does not invalidate the copy.
    Some((file, remote_host(url)))
}

/// Match exactly one file operand and one destination. Other flags can change
/// input, output or transfer semantics, so they end the evidence chain.
fn curl_upload<'a>(words: &[&'a str]) -> Option<(&'a str, &'a str)> {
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

#[derive(Serialize)]
pub(super) struct Upload {
    pub tool: String,
    pub host: String,
    pub copy_action: usize,
    pub upload_action: usize,
    pub source: String,
    pub path: String,
}

#[derive(Default, Serialize)]
pub(super) struct Report {
    pub count: usize,
    pub examples: Vec<Upload>,
}

pub(super) fn report(
    actions: &[Recorded],
    segments: &[usize],
    home: &str,
    examples: usize,
) -> Report {
    let mut report = Report::default();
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
                    } else if let Some((arg, host)) = upload(&words) {
                        if let Some(host) = host
                            && let Some(path) = file(&ctx, arg)
                            && let Some(copy) = copies.get(&path)
                        {
                            report.count += 1;
                            if report.count <= examples {
                                report.examples.push(Upload {
                                    tool: words[0].to_owned(),
                                    host,
                                    path,
                                    source: copy.source.clone(),
                                    copy_action: copy.action,
                                    upload_action: number,
                                });
                            }
                        }
                        // wget can save the response into the working directory.
                        if words[0] == "wget" {
                            copies.clear();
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
    report
}
