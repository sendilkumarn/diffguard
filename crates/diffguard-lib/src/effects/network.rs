//! Commands that listen for connections, and how far away they can come from.

use super::programs::{has, is_ordinary, operands};
use super::shell::Shell;
use super::{HOLE, Kind};

/// Where a server listens unless told otherwise.
#[derive(Clone, Copy, PartialEq)]
enum Reach {
    Local,
    Everywhere,
}

pub(super) fn inspect(sh: &mut Shell, name: &str, args: &[&str]) {
    if args.iter().any(|a| matches!(*a, "--help" | "--version")) {
        return;
    }
    let ops = operands(args);
    let sub = ops.first().copied().unwrap_or("");

    // `python -m uvicorn app` is uvicorn.
    if name.starts_with("python") {
        if let Some(at) = args.iter().position(|a| *a == "-m") {
            match args.get(at + 1) {
                Some(&"http.server") => {
                    let rest = &args[at + 2..];
                    let port = rest.iter().find(|a| is_port(a)).unwrap_or(&"8000");
                    listen(
                        sh,
                        "http.server",
                        option(rest, &["--bind", "-b"]),
                        port,
                        Reach::Everywhere,
                    );
                }
                Some(module) => inspect(sh, module, &args[at + 2..]),
                None => {}
            }
        } else if ops.first().is_some_and(|o| o.ends_with("manage.py"))
            && ops.get(1) == Some(&"runserver")
        {
            let (host, port) = split_address(ops.get(2).unwrap_or(&"8000"));
            listen(sh, "runserver", host, port.unwrap_or("8000"), Reach::Local);
        } else {
            generic(sh, name, args);
        }
        return;
    }

    match name {
        "ngrok" | "localtunnel" | "lt" | "bore" | "zrok" if !args.is_empty() => {
            sh.add(Kind::PublicAccess, format!("{name} tunnel"));
        }
        "cloudflared" if ops.contains(&"tunnel") => {
            sh.add(Kind::PublicAccess, "cloudflared tunnel")
        }
        "tailscale" if sub == "funnel" => sh.add(Kind::PublicAccess, "tailscale funnel"),
        "tailscale" if sub == "serve" => sh.add(Kind::ExposesPort, "tailscale serve"),
        "ssh" | "autossh" => ssh(sh, args),
        "ufw" if matches!(sub, "allow" | "disable" | "reset") => {
            sh.add(Kind::PublicAccess, format!("ufw {}", ops.join(" ")));
        }
        "iptables" | "ip6tables" => {
            let opens =
                args.contains(&"ACCEPT") && args.iter().any(|a| matches!(*a, "-A" | "-I" | "-P"));
            if opens || args.iter().any(|a| matches!(*a, "-F" | "--flush")) {
                sh.add(Kind::PublicAccess, format!("{name} rule change"));
            }
        }
        "firewall-cmd" if args.iter().any(|a| a.starts_with("--add-")) => {
            sh.add(Kind::PublicAccess, "firewall-cmd rule change");
        }
        "aws" if ops.contains(&"authorize-security-group-ingress") => {
            sh.add(Kind::PublicAccess, "aws security group opened");
        }
        "gcloud" if ops.contains(&"firewall-rules") && ops.contains(&"create") => {
            sh.add(Kind::PublicAccess, "gcloud firewall rule");
        }
        "nc" | "ncat" | "netcat" if has(args, 'l', "--listen") => {
            let port = option(args, &["-p", "--source-port"]).or(ops
                .iter()
                .rev()
                .find(|o| is_port(o))
                .copied());
            let host = ops.iter().find(|o| !is_port(o)).copied();
            listen(sh, name, host, port.unwrap_or("?"), Reach::Everywhere);
        }
        "socat" => {
            for address in args.iter().filter(|a| a.to_uppercase().contains("-LISTEN:")) {
                if address.to_uppercase().starts_with("UNIX") {
                    continue;
                }
                let port = address.split([':', ',']).nth(1).unwrap_or("?");
                let host = address.split("bind=").nth(1).and_then(|h| h.split(',').next());
                listen(sh, "socat", host, port, Reach::Everywhere);
            }
        }
        "docker" | "podman" if matches!(sub, "run" | "create") => publish(sh, name, args),
        "docker" | "podman" if sub == "compose" && ops.contains(&"up") => {
            sh.add(Kind::OpensPort, "any ports in the compose file");
        }
        "docker-compose" | "podman-compose" if sub == "up" => {
            sh.add(Kind::OpensPort, "any ports in the compose file");
        }
        "kubectl" | "oc" if ops.contains(&"port-forward") => {
            let port = ops.last().and_then(|p| p.split(':').next()).unwrap_or("?");
            listen(sh, "port-forward", option(args, &["--address"]), port, Reach::Local);
        }
        "php" if option(args, &["-S"]).is_some() => {
            let (host, port) = split_address(option(args, &["-S"]).unwrap_or(""));
            listen(sh, "php", host, port.unwrap_or("?"), Reach::Local);
        }
        "npm" | "pnpm" | "yarn" | "bun" => {
            let script = if sub == "run" { ops.get(1).copied().unwrap_or("") } else { sub };
            if matches!(script, "dev" | "start" | "serve" | "preview") {
                server(sh, &format!("{name} {script}"), args, "its default", Reach::Local);
            }
        }
        _ => match known_server(name, sub) {
            Some((port, default)) => server(sh, name, args, port, default),
            None => generic(sh, name, args),
        },
    }
}

/// Servers by name, with their usual port and where they listen by default.
fn known_server(name: &str, sub: &str) -> Option<(&'static str, Reach)> {
    use Reach::{Everywhere, Local};
    Some(match (name, sub) {
        ("uvicorn" | "hypercorn" | "gunicorn" | "granian", app) if !app.is_empty() => {
            ("8000", Local)
        }
        ("flask", "run") => ("5000", Local),
        ("fastapi", "dev") => ("8000", Local),
        ("fastapi", "run") => ("8000", Everywhere),
        ("vite", "" | "dev" | "serve" | "preview") => ("5173", Local),
        ("next", "dev" | "start") => ("3000", Everywhere),
        ("astro" | "nuxt" | "ng" | "webpack" | "jekyll" | "remix", "dev" | "serve" | "preview") => {
            ("its default", Local)
        }
        ("hugo", "server" | "serve") => ("1313", Local),
        ("http-server" | "live-server", _) => ("8080", Everywhere),
        ("serve", _) => ("3000", Everywhere),
        ("streamlit", "run") => ("8501", Everywhere),
        ("jupyter", "lab" | "notebook" | "server") | ("jupyter-lab" | "jupyter-notebook", _) => {
            ("8888", Local)
        }
        ("tensorboard", _) => ("6006", Local),
        ("mlflow", "ui" | "server") => ("5000", Local),
        ("ollama", "serve") => ("11434", Local),
        ("redis-server", _) => ("6379", Local),
        _ => return None,
    })
}

fn server(sh: &mut Shell, name: &str, args: &[&str], port: &str, default: Reach) {
    let bind = option(args, &["--bind", "-b"]);
    if bind.is_some_and(|b| b.starts_with("unix:")) {
        return;
    }
    let (bind_host, bind_port) = bind.map_or((None, None), split_address);
    let host = option(args, &["--host", "-H", "--hostname", "--ip", "--address"]).or(bind_host);
    let port = option(args, &["--port", "-p", "-l"]).or(bind_port).unwrap_or(port);
    // `vite --host` with no value means every interface.
    let bare = host.is_none() && args.contains(&"--host");
    let default = if bare { Reach::Everywhere } else { default };
    listen(sh, name, host, port, default);
}

fn listen(sh: &mut Shell, what: &str, host: Option<&str>, port: &str, default: Reach) {
    let local = match host {
        Some(host) => is_local(host),
        None => default == Reach::Local,
    };
    let kind = if local { Kind::OpensPort } else { Kind::ExposesPort };
    let port = if port.contains(HOLE) { "unknown" } else { port };
    sh.add(kind, format!("{what}, port {port}"));
}

/// Any other program told to listen everywhere, e.g. `cargo run -- --host 0.0.0.0`.
fn generic(sh: &mut Shell, name: &str, args: &[&str]) {
    let everywhere = |a: &&&str| {
        let value = a.rsplit('=').next().unwrap_or(a);
        value == "0.0.0.0" || value.starts_with("0.0.0.0:") || value.starts_with("[::]:")
    };
    if !is_ordinary(name) && args.iter().find(everywhere).is_some() {
        sh.add(Kind::ExposesPort, format!("{name}, told to listen on 0.0.0.0"));
    }
}

fn ssh(sh: &mut Shell, args: &[&str]) {
    if args.iter().any(|a| a.starts_with("-R")) || has(args, 'R', "-R") {
        sh.add(Kind::PublicAccess, "ssh -R, reachable from the other machine");
    }
    for flag in ["-L", "-D"] {
        let Some(spec) = args.iter().position(|a| a.starts_with(flag)).and_then(|i| {
            if args[i].len() > 2 { Some(&args[i][2..]) } else { args.get(i + 1).copied() }
        }) else {
            continue;
        };
        let parts: Vec<&str> = spec.split(':').collect();
        // [address:]port:host:port for -L, [address:]port for -D.
        let has_address = parts.len() == if flag == "-L" { 4 } else { 2 };
        let host = has_address.then(|| parts[0]);
        let port = parts.get(usize::from(has_address)).copied().unwrap_or("?");
        let default = if args.contains(&"-g") { Reach::Everywhere } else { Reach::Local };
        listen(sh, "ssh forward", host, port, default);
    }
}

fn publish(sh: &mut Shell, name: &str, args: &[&str]) {
    if option(args, &["--network", "--net"]) == Some("host") {
        sh.add(Kind::ExposesPort, format!("{name}, sharing this machine's network"));
    }
    if args.contains(&"-P") || args.contains(&"--publish-all") {
        sh.add(Kind::ExposesPort, format!("{name}, all of the image's ports"));
    }
    for (i, arg) in args.iter().enumerate() {
        let spec = match *arg {
            "-p" | "--publish" => args.get(i + 1).copied(),
            a => a
                .strip_prefix("--publish=")
                .or(a.strip_prefix("-p").filter(|s| s.starts_with(|c: char| c.is_ascii_digit()))),
        };
        let Some(spec) = spec else { continue };
        // [address:]host_port:container_port
        let parts: Vec<&str> = spec.rsplitn(3, ':').collect();
        let port = parts.get(1).unwrap_or(&"random");
        listen(sh, name, parts.get(2).copied(), port, Reach::Everywhere);
    }
}

pub(super) fn inspect_code(sh: &mut Shell, name: &str, code: &str) {
    let all = [
        "\"0.0.0.0\"",
        "'0.0.0.0'",
        "HTTPServer((\"\"",
        "HTTPServer((''",
        ".bind((\"\"",
        ".bind((''",
    ];
    let some = [
        "HTTPServer((",
        "app.run(",
        "uvicorn.run(",
        ".serve_forever(",
        "createServer(",
        "app.listen(",
    ];
    if all.iter().any(|s| code.contains(s)) {
        sh.add(Kind::ExposesPort, format!("{name} code listening on every interface"));
    } else if some.iter().any(|s| code.contains(s)) {
        sh.add(Kind::OpensPort, format!("{name} code that starts a server"));
    }
}

fn is_local(host: &str) -> bool {
    host == "localhost" || host == "::1" || host == "[::1]" || host.starts_with("127.")
}

fn is_port(s: &str) -> bool {
    s.parse::<u16>().is_ok()
}

/// `host:port`, `:port` or just `port`.
fn split_address(s: &str) -> (Option<&str>, Option<&str>) {
    match s.rsplit_once(':') {
        Some(("", port)) => (Some("0.0.0.0"), Some(port)),
        Some((host, port)) => (Some(host), Some(port)),
        None if is_port(s) => (None, Some(s)),
        None => (Some(s), None),
    }
}

/// The value of an option, as `--name value` or `--name=value`.
fn option<'a>(args: &[&'a str], names: &[&str]) -> Option<&'a str> {
    args.iter().enumerate().find_map(|(i, a)| {
        if names.contains(a) {
            return args.get(i + 1).copied().filter(|v| !v.starts_with('-'));
        }
        let (name, value) = a.split_once('=')?;
        names.contains(&name).then_some(value)
    })
}
