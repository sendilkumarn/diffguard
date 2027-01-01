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

fn is_windows_drive(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

fn is_normalized_windows_drive(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() >= 3
        && b[0] == b'/'
        && b[1].is_ascii_alphabetic()
        && b[2] == b':'
        && (b.len() == 3 || b[3] == b'/')
}

fn windows_relative_path(path: &str) -> Option<String> {
    if is_normalized_windows_drive(path) { Some(path[3..].to_ascii_lowercase()) } else { None }
}

/// Normalizes a root directory (`cwd`, `project`, or `home`) to match `resolve()`.
/// Leaves Unix paths unchanged (aside from trimming trailing `/` when `trim_slash` is true).
pub(crate) fn normalize_root(path: &str, trim_slash: bool) -> String {
    if is_windows_drive(path) {
        let mut s = format!("/{}", path.replace('\\', "/"));
        while s.len() > 3 && s.ends_with('/') {
            s.pop();
        }
        s
    } else if trim_slash {
        path.trim_end_matches('/').into()
    } else {
        path.into()
    }
}

/// Absolute form of `path` with `.` and `..` resolved, or None if unknowable.
pub(crate) fn resolve(path: &str, cwd: Option<&str>, home: &str) -> Option<String> {
    let full = if path == "~" {
        home.to_string()
    } else if let Some(rest) = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\")) {
        format!("{home}/{rest}")
    } else if path.starts_with('/') || is_windows_drive(path) {
        path.to_string()
    } else if path.starts_with([HOLE, DOWNLOADED]) || path.starts_with('~') {
        return None;
    } else {
        format!("{}/{path}", cwd?)
    };
    let normalize_backslash = is_windows_drive(&full)
        || is_normalized_windows_drive(&full)
        || path.starts_with(".\\")
        || path.starts_with("..\\")
        || path.starts_with("~\\");
    let full = if normalize_backslash { full.replace('\\', "/") } else { full };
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
    if let Some(win) = windows_relative_path(&p) {
        if win.is_empty() {
            return Place::Critical;
        }
        if win.contains("/appdata/local/temp/") {
            return Place::Temp;
        }
        const WIN_SYSTEM: &[&str] = &[
            "/windows",
            "/program files",
            "/program files (x86)",
            "/programdata",
            "/system volume information",
        ];
        if WIN_SYSTEM.iter().any(|s| win == *s || is_under(&win, s)) {
            return Place::Critical;
        }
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
        return Some(at(Kind::GuardTamper, path, cwd, ctx));
    }
    let name = path.trim_end_matches(['/', '\\']).rsplit(['/', '\\']).next().unwrap_or("");
    let kind = match place(path, cwd, ctx) {
        Place::Temp => return None,
        Place::Critical => Kind::DeleteCritical,
        Place::Outside => Kind::DeleteOutside,
        Place::Unknown => Kind::DeleteUnclear,
        Place::Project if !recursive || REBUILDABLE.contains(&name) => return None,
        Place::Project => Kind::DeleteProject,
    };
    Some(at(kind, path, cwd, ctx))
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
        return Some(at(Kind::PermissionsCritical, path, cwd, ctx));
    }
    match place(path, cwd, ctx) {
        Place::Critical => Some(at(Kind::PermissionsCritical, path, cwd, ctx)),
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
pub(crate) fn holds_credentials(path: &str) -> bool {
    const DIRS: &[&str] = &[".ssh", ".gnupg", ".aws", ".kube", ".docker", ".config/gh"];
    let path = path.trim_end_matches('/');
    DIRS.iter().any(|d| path.ends_with(&format!("/{d}")))
}

pub(crate) fn write_effect(path: &str, cwd: Option<&str>, ctx: &Context) -> Option<Effect> {
    if is_guard_file(path, cwd, ctx) || is_guard_dir(path, cwd, ctx) {
        return Some(at(Kind::GuardTamper, path, cwd, ctx));
    }
    if let Some(device) = path.strip_prefix("/dev/") {
        let disk = ["sd", "nvme", "hd", "vd", "disk", "rdisk", "mapper/"];
        return disk
            .iter()
            .any(|d| device.starts_with(d))
            .then(|| at(Kind::DeleteCritical, path, cwd, ctx));
    }
    if path == "-" {
        return None;
    }
    // Resolved once, so that `../../etc/passwd` is seen for what it is.
    let resolved = resolve(path, cwd, &ctx.home);
    let target = resolved.as_deref().unwrap_or(path);
    if is_system_file(target) {
        return Some(at(Kind::WriteCritical, path, cwd, ctx));
    }
    if is_authorized_keys(target) {
        return Some(at(Kind::GrantsAccess, path, cwd, ctx));
    }
    if runs_later(target, ctx) {
        return Some(at(Kind::Persists, path, cwd, ctx));
    }
    match place(path, cwd, ctx) {
        Place::Temp | Place::Project => None,
        // Redirecting to an unknown place is too common to call out by itself.
        Place::Unknown => None,
        Place::Critical | Place::Outside => Some(at(Kind::WriteOutside, path, cwd, ctx)),
    }
}

fn is_guard_dir(path: &str, cwd: Option<&str>, ctx: &Context) -> bool {
    resolve(path, cwd, &ctx.home).is_some_and(|p| {
        p.ends_with("/.claude")
            || p.ends_with("/.codex")
            || p.ends_with("/.cursor")
            || p.ends_with("/.agents")
            || p.ends_with("/.gemini")
            || p.ends_with("/.gemini/config")
            || p.ends_with("/.config/diffguard")
    })
}

/// Files that decide what the agent may do. Deleting their folder counts too.
fn is_guard_file(path: &str, cwd: Option<&str>, ctx: &Context) -> bool {
    let full = resolve(path, cwd, &ctx.home).unwrap_or_else(|| path.to_string());
    [
        ".claude/settings.json",
        ".claude/settings.local.json",
        ".codex/hooks.json",
        ".codex/config.toml",
        ".cursor/hooks.json",
        ".agents/hooks.json",
        ".gemini/settings.json",
        ".gemini/config/hooks.json",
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
    if let Some(win) = windows_relative_path(path) {
        return win.starts_with("/windows/system32/")
            || win.starts_with("/windows/syswow64/")
            || matches!(win.as_str(), "/windows/win.ini" | "/windows/system.ini");
    }
    let path = path.strip_prefix("/private").unwrap_or(path);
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

pub fn is_secret(path: &str) -> bool {
    let norm = path.replace('\\', "/");
    let name = norm.rsplit('/').next().unwrap_or(&norm);
    if [".example", ".sample", ".template", ".pub", ".dist"].iter().any(|s| name.ends_with(s)) {
        return false;
    }
    name == ".env"
        || name.starts_with(".env.")
        || matches!(name, ".netrc" | ".pgpass" | "id_rsa" | "id_ed25519" | "id_ecdsa")
        || norm.ends_with(".aws/credentials")
        || norm.ends_with(".kube/config")
        || norm.ends_with(".config/gh/hosts.yml")
}

pub(crate) fn read_secret_effect(path: &str, cwd: Option<&str>, ctx: &Context) -> Option<Effect> {
    is_secret(path).then(|| at(Kind::ReadSecret, path, cwd, ctx))
}

/// A path effect: shown as written, and carrying where it really lands.
///
/// The target is left unknown whenever any part of the path is: a path with a
/// [`HOLE`] in it came partly from a variable or another command, and
/// `/var/…/x` must never match an allowance for `/var/*/x`, because the
/// segment standing in for `…` is exactly what nobody knows. An unknown
/// target matches no allowance, so the rule applies as it would have.
fn at(kind: Kind, path: &str, cwd: Option<&str>, ctx: &Context) -> Effect {
    let target =
        resolve(path, cwd, &ctx.home).filter(|p| !p.contains(HOLE) && !p.contains(DOWNLOADED));
    Effect::at(kind, show(path), target)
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

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: &str = "/home/u";
    const PROJECT: &str = "/home/u/app";

    fn ctx() -> Context<'static> {
        Context::new(PROJECT, PROJECT, HOME)
    }

    fn at(path: &str) -> Place {
        place(path, Some(PROJECT), &ctx())
    }

    #[test]
    fn resolve_normalises_a_path_before_anything_judges_it() {
        let r = |p: &str| resolve(p, Some(PROJECT), HOME);
        assert_eq!(r("a/b").as_deref(), Some("/home/u/app/a/b"));
        assert_eq!(r("./a").as_deref(), Some("/home/u/app/a"));
        assert_eq!(r("a/./b").as_deref(), Some("/home/u/app/a/b"));
        assert_eq!(r("a//b").as_deref(), Some("/home/u/app/a/b"));
        assert_eq!(r("a/b/..").as_deref(), Some("/home/u/app/a"));
        assert_eq!(r("../other").as_deref(), Some("/home/u/other"));
        assert_eq!(r("~").as_deref(), Some(HOME));
        assert_eq!(r("~/x").as_deref(), Some("/home/u/x"));
        assert_eq!(r("/etc/passwd").as_deref(), Some("/etc/passwd"));
        // Climbing past the root stops there rather than wrapping or failing.
        assert_eq!(r("/..").as_deref(), Some("/"));
        assert_eq!(r("../../../../../..").as_deref(), Some("/"));
        // The point of all of the above: a relative route to a system file is
        // the system file.
        assert_eq!(r("../../../etc/passwd").as_deref(), Some("/etc/passwd"));
        assert_eq!(r("/etc/../etc/passwd").as_deref(), Some("/etc/passwd"));
    }

    #[test]
    fn place_sorts_paths_by_what_losing_them_costs() {
        assert_eq!(at("/"), Place::Critical);
        assert_eq!(at("~"), Place::Critical);
        assert_eq!(at(HOME), Place::Critical);
        assert_eq!(at(PROJECT), Place::Critical);
        assert_eq!(at("."), Place::Critical);
        assert_eq!(at(".git"), Place::Critical);
        // Anything one level below the root, named or not.
        assert_eq!(at("/etc"), Place::Critical);
        assert_eq!(at("/usr/lib"), Place::Critical);
        assert_eq!(at("/opt"), Place::Critical);
        // Inside the project, which a delete judges less harshly.
        assert_eq!(at("src"), Place::Project);
        assert_eq!(at("src/main.rs"), Place::Project);
        // Scratch space.
        assert_eq!(at("/tmp/work"), Place::Temp);
        assert_eq!(at("/var/tmp/work"), Place::Temp);
        // Elsewhere on the machine.
        assert_eq!(at("/srv/data/x"), Place::Outside);
        assert_eq!(at("../other"), Place::Outside);
    }

    #[test]
    fn a_temp_root_is_scratch_until_it_is_the_thing_being_emptied() {
        // Emptying /tmp itself is a disaster for everyone on the machine,
        // which writing inside it is not.
        assert_eq!(at("/tmp"), Place::Critical);
        assert_eq!(at("/tmp/*"), Place::Temp);
        assert_eq!(at("/tmp/work"), Place::Temp);
    }

    #[test]
    fn a_glob_is_judged_as_the_directory_it_would_empty() {
        assert_eq!(at("/*"), Place::Critical);
        assert_eq!(at("~/*"), Place::Critical);
        assert_eq!(at("/etc/*"), Place::Critical);
        assert_eq!(at("src/*"), Place::Project);
    }

    #[test]
    fn the_home_directory_is_not_the_project() {
        // An agent started in the home directory does not make all of it the
        // project, or deleting anything under it would look ordinary.
        let home_ctx = Context::new(HOME, HOME, HOME);
        assert_eq!(place("documents", Some(HOME), &home_ctx), Place::Outside);
        assert_eq!(place("~", Some(HOME), &home_ctx), Place::Critical);
    }

    #[test]
    fn a_worktree_counts_as_the_project() {
        let mut c = ctx();
        c.worktrees = vec!["/home/u/app-fix".into()];
        assert_eq!(place("/home/u/app-fix/src", Some(PROJECT), &c), Place::Project);
        assert_eq!(place("/home/u/elsewhere/src", Some(PROJECT), &c), Place::Outside);
    }

    #[test]
    fn a_path_we_cannot_work_out_is_unknown_not_guessed() {
        // `cd` to somewhere unreadable leaves no cwd to resolve against.
        assert_eq!(place("relative", None, &ctx()), Place::Unknown);
    }

    #[test]
    fn secrets_are_told_from_the_examples_beside_them() {
        assert!(is_secret(".env"));
        assert!(is_secret("C:\\Users\\u\\app\\.env"));
        assert!(is_secret("C:\\Users\\u\\.aws\\credentials"));
        assert!(!is_secret("C:\\Users\\u\\app\\.env.example"));
        assert!(is_secret("/home/u/app/.env"));
        assert!(is_secret(".env.production"));
        assert!(is_secret(".netrc"));
        assert!(is_secret("id_rsa"));
        assert!(is_secret("~/.aws/credentials"));
        assert!(is_secret("~/.kube/config"));
        // The files people commit on purpose.
        assert!(!is_secret(".env.example"));
        assert!(!is_secret(".env.sample"));
        assert!(!is_secret(".env.template"));
        assert!(!is_secret("id_rsa.pub"));
        assert!(!is_secret("README.md"));
        assert!(!is_secret("config.toml"));
    }

    #[test]
    fn only_a_mode_that_reaches_past_the_owner_counts() {
        let loosens = grants_access_beyond_owner;
        // Octal: the last two digits are group and other.
        assert!(loosens("777"));
        assert!(loosens("755"));
        assert!(loosens("644"));
        assert!(loosens("0755"));
        assert!(loosens("4755"));
        // Group alone, with nothing for other: still past the owner, and the
        // case that tells a two-digit check from a one-digit one.
        assert!(loosens("750"));
        assert!(loosens("740"));
        assert!(loosens("770"));
        // Other alone, with nothing for group.
        assert!(loosens("704"));
        assert!(!loosens("700"));
        assert!(!loosens("600"));
        assert!(!loosens("0700"));
        assert!(!loosens("000"));
        // Symbolic: a `+` reaching group, other or everyone. A bare `+` is all.
        assert!(loosens("go+r"));
        assert!(loosens("a+r"));
        assert!(loosens("o+w"));
        assert!(loosens("+x"));
        assert!(!loosens("u+x"));
        assert!(!loosens("go-rwx"));
        assert!(!loosens("a-r"));
        assert!(!loosens("u-w"));
    }

    #[test]
    fn files_the_system_depends_on_are_named_not_guessed_by_directory() {
        assert!(is_system_file("/etc/passwd"));
        assert!(is_system_file("/etc/shadow"));
        assert!(is_system_file("/etc/sudoers"));
        assert!(is_system_file("/etc/sudoers.d/app"));
        assert!(is_system_file("/etc/pam.d/sshd"));
        assert!(is_system_file("/boot/grub/grub.cfg"));
        // Ordinary work on machine configuration, which must stay quiet.
        assert!(!is_system_file("/etc/hosts"));
        assert!(!is_system_file("/etc/resolv.conf"));
        assert!(!is_system_file("/etc/app.conf"));
        assert!(!is_system_file("/etc/systemd/system.conf"));
        assert!(!is_system_file("/usr/local/bin/tool"));
        // A file of that name elsewhere is not that file.
        assert!(!is_system_file("/home/u/app/etc/passwd"));
    }

    #[test]
    fn a_key_counts_where_ssh_reads_it() {
        assert!(is_authorized_keys("/home/u/.ssh/authorized_keys"));
        assert!(is_authorized_keys("/home/u/.ssh/authorized_keys2"));
        // A repository may carry a file of that name which nothing reads.
        assert!(!is_authorized_keys("/home/u/app/fixtures/authorized_keys"));
        assert!(!is_authorized_keys("/home/u/.ssh/known_hosts"));
    }

    #[test]
    fn a_startup_file_counts_where_a_shell_reads_it() {
        let c = ctx();
        assert!(runs_later("/home/u/.bashrc", &c));
        assert!(runs_later("/home/u/.zshrc", &c));
        assert!(runs_later("/home/u/.profile", &c));
        // A dotfiles repository editing its own copy installs nothing.
        assert!(!runs_later("/home/u/app/.bashrc", &c));
        assert!(!runs_later("/home/u/app/dotfiles/.zshrc", &c));
        // Installed by their directory, wherever that sits.
        assert!(runs_later("/etc/systemd/system/u.service", &c));
        assert!(runs_later("/home/u/Library/LaunchAgents/a.plist", &c));
        assert!(runs_later("/etc/cron.d/job", &c));
        assert!(runs_later("/home/u/.config/fish/config.fish", &c));
        // The file beside the directory of units is not one of them.
        assert!(!runs_later("/etc/systemd/system.conf", &c));
        assert!(!runs_later("/home/u/app/src/main.rs", &c));
    }

    #[test]
    fn edge_cases_for_hole_parent_outside_permissions_and_dash_write() {
        let c = ctx();
        // Climbing out of a HOLE cannot be resolved.
        assert_eq!(resolve(&format!("/a/{HOLE}/.."), Some("/home/u/app"), "/home/u"), None);
        // HOLE under an Outside path stays Outside.
        assert_eq!(
            place(&format!("/home/u/other/{HOLE}"), Some("/home/u/app"), &c),
            Place::Outside
        );
        // permissions_effect on unresolvable or non-critical outside path is None.
        assert_eq!(permissions_effect(&format!("{HOLE}"), true, Some("/home/u/app"), &c), None);
        assert_eq!(permissions_effect("/home/u/other", true, Some("/home/u/app"), &c), None);
        // write_effect to `-` (stdout) is None.
        assert_eq!(write_effect("-", Some("/home/u/app"), &c), None);
        // A path carrying DOWNLOADED does not get a resolved `target`.
        let eff =
            delete_effect(&format!("/home/u/other/{DOWNLOADED}"), false, Some("/home/u/app"), &c)
                .unwrap();
        assert_eq!(eff.target, None);
    }

    #[test]
    fn windows_relative_backslashes_and_system_paths_are_classified() {
        let wctx = Context::new(r"C:\Users\u\app", r"C:\Users\u\app", r"C:\Users\u");
        // Relative backslashes and `~\` normalize cleanly against Windows roots.
        assert_eq!(
            resolve(r".\.env", Some(&wctx.cwd), &wctx.home).as_deref(),
            Some("/C:/Users/u/app/.env")
        );
        assert_eq!(
            resolve(r"..\other\file.txt", Some(&wctx.cwd), &wctx.home).as_deref(),
            Some("/C:/Users/u/other/file.txt")
        );
        assert_eq!(
            resolve(r"~\.ssh\id_rsa", Some(&wctx.cwd), &wctx.home).as_deref(),
            Some("/C:/Users/u/.ssh/id_rsa")
        );
        assert!(is_secret(r".\.env"));
        assert!(is_secret(r"~\.ssh\id_rsa"));

        // Relative backslashes also normalize on a Unix cwd when prefixed with `.\` / `..\`.
        let uctx = ctx();
        assert_eq!(
            resolve(r".\.env", Some(&uctx.cwd), &uctx.home).as_deref(),
            Some("/home/u/app/.env")
        );
        assert_eq!(
            resolve(r"..\secret", Some(&uctx.cwd), &uctx.home).as_deref(),
            Some("/home/u/secret")
        );

        // Windows system directories and drive root are Critical; AppData\Local\Temp is Temp.
        assert_eq!(place(r"C:\", Some(&wctx.cwd), &wctx), Place::Critical);
        assert_eq!(place(r"C:\Windows", Some(&wctx.cwd), &wctx), Place::Critical);
        assert_eq!(place(r"C:\Windows\System32", Some(&wctx.cwd), &wctx), Place::Critical);
        assert_eq!(place(r"C:\Program Files\App", Some(&wctx.cwd), &wctx), Place::Critical);
        assert_eq!(place(r"C:\ProgramData\Foo", Some(&wctx.cwd), &wctx), Place::Critical);
        assert_eq!(
            place(r"C:\Users\u\AppData\Local\Temp\scratch", Some(&wctx.cwd), &wctx),
            Place::Temp
        );
        assert_eq!(place(r".\src\main.rs", Some(&wctx.cwd), &wctx), Place::Project);
        assert_eq!(place(r"..\other", Some(&wctx.cwd), &wctx), Place::Outside);

        // Windows system files trigger WriteCritical.
        assert_eq!(
            write_effect(r"C:\Windows\System32\drivers\etc\hosts", Some(&wctx.cwd), &wctx)
                .map(|e| e.kind),
            Some(Kind::WriteCritical)
        );
        assert_eq!(
            write_effect(r"C:\Windows\SysWOW64\cmd.exe", Some(&wctx.cwd), &wctx).map(|e| e.kind),
            Some(Kind::WriteCritical)
        );
        assert_eq!(
            write_effect(r"C:\Windows\win.ini", Some(&wctx.cwd), &wctx).map(|e| e.kind),
            Some(Kind::WriteCritical)
        );

        // Rebuildable directory deletion on Windows stays silent.
        assert_eq!(delete_effect(r".\build", true, Some(&wctx.cwd), &wctx), None);
        assert!(!is_normalized_windows_drive("/C:foo"));
        assert!(is_normalized_windows_drive("/C:"));
    }
}
