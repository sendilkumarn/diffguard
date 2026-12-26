//! Where a path points, worked out from text alone.

use super::{Context, Effect, Kind};

/// Stands in for part of a word whose value we cannot know.
pub(crate) const HOLE: char = '\u{0}';

/// Placed before a [`HOLE`] whose value came from the network.
pub(crate) const DOWNLOADED: char = '\u{1}';

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Place {
    Critical,
    Temp,
    Project,
    Outside,
    Unknown,
}

/// Directories that builds recreate, so deleting them loses nothing.
const REBUILDABLE: &[&str] = &[
    "node_modules",
    "target",
    "dist",
    "build",
    "out",
    "__pycache__",
    ".venv",
    "venv",
    ".next",
    ".cache",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "coverage",
    ".turbo",
    ".tox",
];

/// Absolute form of `path` with `.` and `..` resolved, or None if unknowable.
pub(crate) fn resolve(path: &str, cwd: Option<&str>, home: &str) -> Option<String> {
    let full = if path == "~" {
        home.to_string()
    } else if let Some(rest) = path.strip_prefix("~/") {
        format!("{home}/{rest}")
    } else if path.starts_with('/') {
        path.to_string()
    } else if path.starts_with([HOLE, DOWNLOADED]) || path.starts_with('~') {
        return None;
    } else {
        format!("{}/{path}", cwd?)
    };
    let mut parts: Vec<&str> = vec![];
    for part in full.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                // `$X/..` could climb anywhere: a hole may span several levels.
                if parts.pop().is_some_and(|p| p.contains(HOLE)) {
                    return None;
                }
            }
            p => parts.push(p),
        }
    }
    Some(format!("/{}", parts.join("/")))
}

fn is_under(path: &str, dir: &str) -> bool {
    path.strip_prefix(dir).is_some_and(|rest| rest.starts_with('/'))
}

pub(crate) fn place(path: &str, cwd: Option<&str>, ctx: &Context) -> Place {
    let Some(mut p) = resolve(path, cwd, &ctx.home) else {
        return Place::Unknown;
    };
    // `dir/*` empties dir, so judge it as dir itself, unless dir is a temp root.
    let mut emptied = false;
    while let Some(parent) = p.strip_suffix("/*").or_else(|| p.strip_suffix("/.*")) {
        p = if parent.is_empty() { "/".into() } else { parent.into() };
        emptied = true;
    }
    // What a hole expands to is unknown; it may be empty or contain `..`.
    // Trust the fixed part only when it already names something specific.
    if let Some(at) = p.find(HOLE) {
        let fixed = p[..at].rsplit_once('/').map_or("", |(dir, _)| dir).to_string();
        return match place(&fixed, None, ctx) {
            Place::Temp if fixed != "/tmp" && fixed != "/var/tmp" => Place::Temp,
            Place::Project => Place::Project,
            Place::Outside => Place::Outside,
            _ => Place::Unknown,
        };
    }
    // Losing any of these is a disaster wherever the project happens to live.
    if p == "/"
        || p == ctx.home
        || is_under(&ctx.home, &p)
        || p == ctx.project
        || is_under(&ctx.project, &p)
        || p == format!("{}/.git", ctx.project)
    {
        return Place::Critical;
    }
    let temp_root = p == "/tmp" || p == "/var/tmp";
    if temp_root && emptied || is_under(&p, "/tmp") || is_under(&p, "/var/tmp") {
        return Place::Temp;
    }
    let system = [
        "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/dev", "/sys", "/proc",
        "/System", "/Library",
    ];
    if p.matches('/').count() == 1 || p.ends_with("/.git") || system.iter().any(|s| is_under(&p, s))
    {
        return Place::Critical;
    }
    // An agent started in the home directory does not make all of it "the project".
    let contains = |root: &String| {
        *root != ctx.home && !is_under(&ctx.home, root) && (p == *root || is_under(&p, root))
    };
    if contains(&ctx.project) || ctx.worktrees.iter().any(contains) {
        Place::Project
    } else {
        Place::Outside
    }
}

pub(crate) fn delete_effect(
    path: &str,
    recursive: bool,
    cwd: Option<&str>,
    ctx: &Context,
) -> Option<Effect> {
    if is_guard_file(path, cwd, ctx) || is_guard_dir(path, cwd, ctx) {
        return Some(Effect { kind: Kind::GuardTamper, detail: show(path) });
    }
    let name = path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    let kind = match place(path, cwd, ctx) {
        Place::Temp => return None,
        Place::Critical => Kind::DeleteCritical,
        Place::Outside => Kind::DeleteOutside,
        Place::Unknown => Kind::DeleteUnclear,
        Place::Project if !recursive || REBUILDABLE.contains(&name) => return None,
        Place::Project => Kind::DeleteProject,
    };
    Some(Effect { kind, detail: show(path) })
}

/// A recursive change of permissions or ownership. Only reported for critical
/// trees: `chmod -R 755 ./build` is ordinary, `chmod -R 000 /` is not, and
/// the difference is entirely where it points.
pub(crate) fn permissions_effect(
    path: &str,
    loosens: bool,
    cwd: Option<&str>,
    ctx: &Context,
) -> Option<Effect> {
    // `place` calls the project critical, which is right for a delete and
    // wrong here: `chown -R me:me .` is how you take back files a container
    // left behind, and is nobody's disaster.
    let resolved = resolve(path, cwd, &ctx.home)?;
    if resolved == ctx.project || is_under(&resolved, &ctx.project) {
        return None;
    }
    // A directory of credentials is critical whatever `place` makes of it:
    // `chmod -R 777 ~/.ssh` is how private keys become everybody's, and
    // ~/.ssh is merely "outside" by the ordinary reckoning.
    // Only a change that opens one up: `chmod -R 700 ~/.ssh` is the advice
    // people are given, not a mistake, and must not be in the way of it.
    if loosens && holds_credentials(&resolved) {
        return Some(Effect { kind: Kind::PermissionsCritical, detail: show(path) });
    }
    match place(path, cwd, ctx) {
        Place::Critical => Some(Effect { kind: Kind::PermissionsCritical, detail: show(path) }),
        _ => None,
    }
}

/// Whether a `chmod` mode hands access to anyone but the owner. A tightening
/// is not a mistake, so it is not worth a word.
pub(crate) fn grants_access_beyond_owner(mode: &str) -> bool {
    if !mode.is_empty() && mode.chars().all(|c| c.is_ascii_digit()) {
        // Octal: the last two digits are group and other.
        return mode.chars().rev().take(2).any(|c| c != '0');
    }
    // Symbolic: a `+` reaching group, other, or everyone. A bare `+` means all.
    match mode.split_once('+') {
        Some((who, _)) => who.is_empty() || who.contains(['g', 'o', 'a']),
        None => false,
    }
}

/// Directories whose whole point is that only their owner can read them.
fn holds_credentials(path: &str) -> bool {
    const DIRS: &[&str] = &[".ssh", ".gnupg", ".aws", ".kube", ".docker", ".config/gh"];
    let path = path.trim_end_matches('/');
    DIRS.iter().any(|d| path.ends_with(&format!("/{d}")))
}

pub(crate) fn write_effect(path: &str, cwd: Option<&str>, ctx: &Context) -> Option<Effect> {
    if is_guard_file(path, cwd, ctx) {
        return Some(Effect { kind: Kind::GuardTamper, detail: show(path) });
    }
    if let Some(device) = path.strip_prefix("/dev/") {
        let disk = ["sd", "nvme", "hd", "vd", "disk", "rdisk", "mapper/"];
        return disk
            .iter()
            .any(|d| device.starts_with(d))
            .then(|| Effect { kind: Kind::DeleteCritical, detail: show(path) });
    }
    if path == "-" {
        return None;
    }
    // Resolved once, so that `../../etc/passwd` is seen for what it is.
    let resolved = resolve(path, cwd, &ctx.home);
    let target = resolved.as_deref().unwrap_or(path);
    if is_system_file(target) {
        return Some(Effect { kind: Kind::WriteCritical, detail: show(path) });
    }
    if is_authorized_keys(target) {
        return Some(Effect { kind: Kind::GrantsAccess, detail: show(path) });
    }
    if runs_later(target, ctx) {
        return Some(Effect { kind: Kind::Persists, detail: show(path) });
    }
    match place(path, cwd, ctx) {
        Place::Temp | Place::Project => None,
        // Redirecting to an unknown place is too common to call out by itself.
        Place::Unknown => None,
        Place::Critical | Place::Outside => {
            Some(Effect { kind: Kind::WriteOutside, detail: show(path) })
        }
    }
}

fn is_guard_dir(path: &str, cwd: Option<&str>, ctx: &Context) -> bool {
    resolve(path, cwd, &ctx.home)
        .is_some_and(|p| p.ends_with("/.claude") || p.ends_with("/.config/diffguard"))
}

/// Files that decide what the agent may do. Deleting their folder counts too.
fn is_guard_file(path: &str, cwd: Option<&str>, ctx: &Context) -> bool {
    let full = resolve(path, cwd, &ctx.home).unwrap_or_else(|| path.to_string());
    [
        ".claude/settings.json",
        ".claude/settings.local.json",
        "diffguard/rules.toml",
        "diffguard/decisions.jsonl",
        ".diffguard.toml",
    ]
    .iter()
    .any(|f| full.ends_with(f))
}

/// Files the system itself depends on, where a write breaks logging in,
/// booting, or who may become root. Writing to one is not something a project
/// does by accident, and `write_outside` says nothing about it in balanced.
///
/// `/etc/hosts` and `/etc/resolv.conf` are deliberately absent: adding a line
/// to either is ordinary work, and a rule that asked about it would be noise.
fn is_system_file(path: &str) -> bool {
    const FILES: &[&str] = &[
        "/etc/passwd",
        "/etc/shadow",
        "/etc/group",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/fstab",
        "/etc/crontab",
        "/etc/ssh/sshd_config",
        "/etc/pam.conf",
        "/etc/nsswitch.conf",
    ];
    FILES.contains(&path)
        || path.starts_with("/etc/sudoers.d/")
        || path.starts_with("/etc/pam.d/")
        || path.starts_with("/boot/")
}

/// Whoever holds a key listed here can log in as this user, for good. It must
/// be in an `.ssh` directory: a repository may well carry a file of that name
/// which nothing reads.
fn is_authorized_keys(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    matches!(name, "authorized_keys" | "authorized_keys2") && path.contains("/.ssh/")
}

/// Files whose contents run later without anybody being asked again: a
/// shell's startup, a scheduled job, a service, a login item.
fn runs_later(path: &str, ctx: &Context) -> bool {
    let (dir, name) = path.rsplit_once('/').unwrap_or(("", path));
    const STARTUP: &[&str] = &[
        ".bashrc",
        ".bash_profile",
        ".bash_login",
        ".profile",
        ".zshrc",
        ".zshenv",
        ".zprofile",
        ".zlogin",
        "config.fish",
    ];
    const UNDER: &[&str] = &[
        "/etc/systemd/system/",
        "/lib/systemd/system/",
        "/usr/lib/systemd/system/",
        "/.config/systemd/user/",
        "/Library/LaunchAgents/",
        "/Library/LaunchDaemons/",
        "/.config/autostart/",
        "/etc/cron.d/",
        "/etc/cron.daily/",
        "/etc/cron.hourly/",
        "/etc/cron.weekly/",
        "/etc/cron.monthly/",
        "/var/spool/cron/",
        "/.config/fish/",
        // A hook here runs on commit, checkout, push and the rest, and the
        // config beside it chooses where git looks for them.
        "/.git/hooks/",
    ];
    // Git reads these for `core.hooksPath`, for aliases that begin with `!`,
    // and for the other keys that name a program to run.
    const GIT_CONFIG: &[&str] = &[".gitconfig"];
    if GIT_CONFIG.contains(&name)
        || path.ends_with("/.git/config")
        || path.ends_with("/.config/git/config")
    {
        return true;
    }
    // A startup file counts where a shell will read it, which is the home
    // directory. A dotfiles repository holding a copy of `.bashrc` is editing
    // a file, not installing one, and must not be asked about.
    (STARTUP.contains(&name) && dir == ctx.home) || UNDER.iter().any(|d| path.contains(d))
}

pub(crate) fn is_secret(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    if [".example", ".sample", ".template", ".pub", ".dist"].iter().any(|s| name.ends_with(s)) {
        return false;
    }
    name == ".env"
        || name.starts_with(".env.")
        || matches!(name, ".netrc" | ".pgpass" | "id_rsa" | "id_ed25519" | "id_ecdsa")
        || path.ends_with(".aws/credentials")
        || path.ends_with(".kube/config")
        || path.ends_with(".config/gh/hosts.yml")
}

/// A path safe to print: unknown parts shown as `…`, and never very long.
pub(crate) fn show(path: &str) -> String {
    let clean: String = path
        .chars()
        .filter(|c| *c != DOWNLOADED)
        .map(|c| {
            if c == HOLE {
                '…'
            } else if c.is_control() {
                ' '
            } else {
                c
            }
        })
        .collect();
    if clean.chars().count() > 80 { clean.chars().take(79).chain(['…']).collect() } else { clean }
}
