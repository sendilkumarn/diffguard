//! Which TCP ports are open on this machine right now, and whether an agent
//! opened them.
//!
//! Reading commands can only suggest that a port will open. This looks at what
//! is really listening, so it also finds servers started inside scripts.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;

use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpenPort {
    pub address: IpAddr,
    pub port: u16,
    /// Whether other machines may be able to connect, firewall permitting.
    pub exposed: bool,
    /// None if it belongs to another user, whose processes we cannot inspect.
    pub process: Option<Process>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Process {
    pub pid: u32,
    pub name: String,
    pub agent: Option<Agent>,
}

/// How we know an agent is responsible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Agent {
    /// It is the agent program itself.
    Itself,
    /// A running agent started it.
    Child,
    /// It carries an agent's environment, but that agent is no longer its parent.
    LeftRunning,
}

pub fn list() -> io::Result<Vec<OpenPort>> {
    let mut ports = system::list()?;
    ports.sort_by_key(|p| (p.port, p.address));
    ports.dedup();
    Ok(ports)
}

fn open_port(address: IpAddr, port: u16, process: Option<Process>) -> OpenPort {
    let mapped = match address {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(address, IpAddr::V4),
        v4 => v4,
    };
    OpenPort { address: mapped, port, exposed: !mapped.is_loopback(), process }
}

struct Info {
    parent: u32,
    is_agent: bool,
}

/// `marked` is whether the process carries an agent's environment.
fn attribute(pid: u32, marked: bool, processes: &HashMap<u32, Info>) -> Option<Agent> {
    if processes.get(&pid).is_some_and(|p| p.is_agent) {
        return Some(Agent::Itself);
    }
    let mut at = pid;
    // Bounded, because process ids can be reused while we read them.
    for _ in 0..64 {
        let Some(info) = processes.get(&at) else { break };
        if info.is_agent {
            return Some(Agent::Child);
        }
        at = info.parent;
    }
    marked.then_some(Agent::LeftRunning)
}

fn is_agent_program(name: &str, path: &str) -> bool {
    matches!(name, "claude" | "codex" | "agy" | "antigravity")
        || path.contains("/claude/versions/")
        || path.ends_with("/claude")
        || path.ends_with("/codex")
        || path.ends_with("/agy")
        || path.ends_with("/antigravity")
}

#[cfg(target_os = "linux")]
mod system {
    use std::collections::HashMap;
    use std::fs;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::{Info, OpenPort, Process, attribute, is_agent_program, open_port};

    pub fn list() -> io::Result<Vec<OpenPort>> {
        let mut sockets = parse(&fs::read_to_string("/proc/net/tcp")?);
        // Missing when IPv6 is turned off.
        if let Ok(v6) = fs::read_to_string("/proc/net/tcp6") {
            sockets.extend(parse(&v6));
        }
        let pids: Vec<u32> = fs::read_dir("/proc")?
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse().ok())
            .collect();
        let processes: HashMap<u32, Info> =
            pids.iter().filter_map(|&pid| Some((pid, info(pid)?))).collect();
        let owners = owners(&pids);

        let mut ports = vec![];
        for (address, port, inode) in sockets {
            let Some(pids) = owners.get(&inode) else {
                ports.push(open_port(address, port, None));
                continue;
            };
            for &pid in pids {
                let name = fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
                let agent = attribute(pid, marked(pid), &processes);
                let process = Process { pid, name: name.trim().to_string(), agent };
                ports.push(open_port(address, port, Some(process)));
            }
        }
        Ok(ports)
    }

    fn info(pid: u32) -> Option<Info> {
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // The name sits in brackets and may itself contain spaces or brackets.
        let (head, tail) = stat.rsplit_once(") ")?;
        let name = head.split_once(" (")?.1;
        let parent = tail.split(' ').nth(1)?.parse().ok()?;
        let exe = fs::read_link(format!("/proc/{pid}/exe")).unwrap_or_default();
        Some(Info { parent, is_agent: is_agent_program(name, &exe.to_string_lossy()) })
    }

    /// Whether a coding agent's marker is in the environment it started with.
    fn marked(pid: u32) -> bool {
        fs::read(format!("/proc/{pid}/environ")).is_ok_and(|env| {
            env.split(|b| *b == 0).any(|var| {
                var == b"CLAUDECODE=1"
                    || var.starts_with(b"CODEX_SESSION_ID=")
                    || var.starts_with(b"ANTIGRAVITY_CLI=")
            })
        })
    }

    /// Socket inode to the processes holding it.
    fn owners(pids: &[u32]) -> HashMap<u64, Vec<u32>> {
        let mut owners: HashMap<u64, Vec<u32>> = HashMap::new();
        for &pid in pids {
            for fd in fs::read_dir(format!("/proc/{pid}/fd")).into_iter().flatten().flatten() {
                let Ok(target) = fs::read_link(fd.path()) else { continue };
                let target = target.to_string_lossy();
                let inode = target.strip_prefix("socket:[").and_then(|t| t.strip_suffix(']'));
                if let Some(inode) = inode.and_then(|i| i.parse().ok()) {
                    let holders = owners.entry(inode).or_default();
                    if !holders.contains(&pid) {
                        holders.push(pid);
                    }
                }
            }
        }
        owners
    }

    /// Listening sockets in /proc/net/tcp or tcp6.
    fn parse(table: &str) -> Vec<(IpAddr, u16, u64)> {
        const LISTEN: &str = "0A";
        table
            .lines()
            .skip(1)
            .filter_map(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                if *fields.get(3)? != LISTEN {
                    return None;
                }
                let (address, port) = fields.get(1)?.split_once(':')?;
                Some((
                    parse_address(address)?,
                    u16::from_str_radix(port, 16).ok()?,
                    fields.get(9)?.parse().ok()?,
                ))
            })
            .collect()
    }

    /// Hex, in groups of four bytes each stored in this machine's byte order.
    fn parse_address(hex: &str) -> Option<IpAddr> {
        let mut bytes = vec![];
        for start in (0..hex.len()).step_by(8) {
            let word = u32::from_str_radix(hex.get(start..start + 8)?, 16).ok()?;
            bytes.extend(word.to_ne_bytes());
        }
        match bytes.len() {
            4 => Some(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?).into()),
            16 => Some(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?).into()),
            _ => None,
        }
    }

    #[cfg(all(test, target_endian = "little"))]
    mod tests {
        use super::*;

        #[test]
        fn reads_listening_sockets_only() {
            let table = "  sl  local_address rem_address   st ...\n\
                0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 77 1\n\
                1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 78 1\n\
                2: 0100007F:1F90 0100007F:C000 01 00000000:00000000 00:00000000 00000000 1000 0 79 1\n";
            let expected: Vec<(IpAddr, u16, u64)> = vec![
                ("127.0.0.1".parse().unwrap(), 8080, 77),
                ("0.0.0.0".parse().unwrap(), 22, 78),
            ];
            assert_eq!(parse(table), expected);
            assert_eq!(parse_address("00000000000000000000000001000000"), "::1".parse().ok());
            assert_eq!(parse_address("nonsense"), None);
        }
    }
}

#[cfg(target_os = "macos")]
mod system {
    use std::io;
    use std::process::Command;

    use super::{OpenPort, lsof};

    pub fn list() -> io::Result<Vec<OpenPort>> {
        let run = |program: &str, args: &[&str]| -> io::Result<String> {
            let output = Command::new(program).args(args).output()?;
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        };
        let sockets = run("/usr/sbin/lsof", &["-nP", "-iTCP", "-sTCP:LISTEN", "-FpcPn"])?;
        let processes = run("/bin/ps", &["-axo", "pid=,ppid=,comm="])?;
        Ok(lsof::ports(&sockets, &processes))
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod system {
    pub fn list() -> std::io::Result<Vec<super::OpenPort>> {
        Err(std::io::Error::other("listing ports is only supported on Linux and macOS"))
    }
}

/// Reads `lsof` and `ps` output. Compiled for tests everywhere, used on macOS.
///
/// macOS does not let us read another process's environment, so a server that
/// outlived its agent is not recognized there.
#[cfg(any(test, target_os = "macos"))]
mod lsof {
    use std::collections::HashMap;
    use std::net::IpAddr;

    use super::{Info, OpenPort, Process, attribute, is_agent_program, open_port};

    pub fn ports(sockets: &str, processes: &str) -> Vec<OpenPort> {
        let processes: HashMap<u32, Info> = processes
            .lines()
            .filter_map(|line| {
                let (pid, rest) = line.trim_start().split_once(' ')?;
                let (parent, path) = rest.trim_start().split_once(' ')?;
                let name = path.rsplit('/').next()?;
                let is_agent = is_agent_program(name, path);
                Some((pid.parse().ok()?, Info { parent: parent.parse().ok()?, is_agent }))
            })
            .collect();

        // One field per line: p<pid>, c<name>, then n<address>:<port> per socket.
        let (mut pid, mut name) = (0, String::new());
        let mut ports = vec![];
        for line in sockets.lines() {
            let Some(tag) = line.chars().next() else { continue };
            let value = &line[tag.len_utf8()..];
            match tag {
                'p' => pid = value.parse().unwrap_or(0),
                'c' => name = value.to_string(),
                'n' => {
                    let Some((host, port)) = value.rsplit_once(':') else { continue };
                    let host = host.trim_matches(['[', ']']);
                    let host = if host == "*" { "0.0.0.0" } else { host };
                    let (Ok(address), Ok(port)) = (host.parse::<IpAddr>(), port.parse()) else {
                        continue;
                    };
                    let agent = attribute(pid, false, &processes);
                    let process = Process { pid, name: name.clone(), agent };
                    ports.push(open_port(address, port, Some(process)));
                }
                _ => {}
            }
        }
        ports
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_lsof_and_follows_parents() {
        let sockets =
            "p30\ncpython3\nPTCP\nn*:8000\nPTCP\nn[::1]:8001\np9\ncpostgres\nn127.0.0.1:5432\n";
        let processes = "    1     0 /sbin/launchd\n   10     1 /Users/u/.local/bin/claude\n   \
                         20    10 /bin/zsh\n   30    20 /usr/bin/python3\n    9     1 postgres\n";
        let ports = lsof::ports(sockets, processes);
        let summary: Vec<_> = ports
            .iter()
            .map(|p| (p.port, p.exposed, p.process.as_ref().and_then(|p| p.agent)))
            .collect();
        assert_eq!(
            summary,
            [
                (8000, true, Some(Agent::Child)),
                (8001, false, Some(Agent::Child)),
                (5432, false, None)
            ]
        );
    }

    #[test]
    fn attribution() {
        let info = |parent, is_agent| Info { parent, is_agent };
        let processes = HashMap::from([
            (1, info(0, false)),
            (10, info(1, true)),
            (20, info(10, false)),
            (30, info(1, false)),
            // A cycle, as reused process ids could produce.
            (40, info(41, false)),
            (41, info(40, false)),
        ]);
        assert_eq!(attribute(10, false, &processes), Some(Agent::Itself));
        assert_eq!(attribute(20, true, &processes), Some(Agent::Child));
        assert_eq!(attribute(30, true, &processes), Some(Agent::LeftRunning));
        assert_eq!(attribute(30, false, &processes), None);
        assert_eq!(attribute(40, false, &processes), None);
    }

    #[test]
    fn mapped_loopback_is_not_exposed() {
        assert!(!open_port("::ffff:127.0.0.1".parse().unwrap(), 1, None).exposed);
        assert!(open_port("::".parse().unwrap(), 1, None).exposed);
        assert!(open_port("192.168.1.5".parse().unwrap(), 1, None).exposed);
    }

    #[test]
    fn recognizes_all_agent_programs() {
        for name in ["claude", "codex", "agy", "antigravity"] {
            assert!(is_agent_program(name, "/usr/bin/other"));
            assert!(is_agent_program("node", &format!("/usr/local/bin/{name}")));
        }
        assert!(is_agent_program("node", "/Users/u/.local/share/claude/versions/2.0/bin"));
        assert!(!is_agent_program("python3", "/usr/bin/python3"));
    }

    #[test]
    fn lsof_skips_malformed_lines() {
        let sockets = "\npnotanumber\ncapp\nxignored\nnno_colon\nnnot_an_ip:80\nn127.0.0.1:notaport\nn127.0.0.1:9000\n";
        let processes = "badline\n  abc 1 /bin/sh\n";
        let ports = lsof::ports(sockets, processes);
        assert_eq!(ports.len(), 1);
        assert_eq!(ports[0].port, 9000);
        assert!(!ports[0].exposed);
    }

    #[test]
    fn list_returns_sorted_deduplicated_ports() {
        // Exercises `list()` and the platform implementation without failing if restricted.
        if let Ok(ports) = list() {
            for pair in ports.windows(2) {
                assert!((pair[0].port, pair[0].address) <= (pair[1].port, pair[1].address));
                assert_ne!(pair[0], pair[1]);
            }
        }
    }
}
