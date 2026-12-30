use std::io::{self, Write};

use diffguard::ports::{self, Agent, OpenPort};

use super::Result;

pub fn run(all: bool, json: bool) -> Result<()> {
    let ports = ports::list().map_err(|e| format!("could not list ports: {e}"))?;
    let mut out = io::stdout().lock();
    write_ports(&mut out, &ports, all, json)
}

fn write_ports(out: &mut impl Write, ports: &[OpenPort], all: bool, json: bool) -> Result<()> {
    let unknown = ports.iter().filter(|p| p.process.is_none()).count();
    let shown: Vec<&OpenPort> = ports.iter().filter(|p| all || agent(p).is_some()).collect();
    if json {
        writeln!(out, "{}", serde_json::to_string_pretty(&shown)?)?;
        return Ok(());
    }

    if shown.is_empty() {
        writeln!(out, "No open ports found that an agent is responsible for.")?;
    } else {
        writeln!(out, "{:<6} {:<17} {:<24} OPENED BY", "PORT", "REACHABLE FROM", "PROCESS")?;
    }
    for port in &shown {
        let reach = if port.exposed { "the network" } else { "this machine" };
        let process = port
            .process
            .as_ref()
            .map_or("unknown".into(), |p| format!("{} (pid {})", p.name, p.pid));
        let by = match agent(port) {
            Some(Agent::Itself) => "the agent itself",
            Some(Agent::Child) => "an agent",
            Some(Agent::LeftRunning) => "an agent, no longer attached to it",
            None if port.process.is_none() => "another user",
            None => "not an agent",
        };
        writeln!(out, "{:<6} {reach:<17} {process:<24} {by}", port.port)?;
    }
    if unknown > 0 && !all {
        writeln!(
            out,
            "\n{unknown} more belong to other users or the system, so we can't tell who opened them."
        )?;
    }
    Ok(())
}

fn agent(port: &OpenPort) -> Option<Agent> {
    port.process.as_ref()?.agent
}

#[cfg(test)]
mod tests {
    use super::*;
    use diffguard::ports::Process;
    use std::net::{IpAddr, Ipv4Addr};

    fn sample_ports() -> Vec<OpenPort> {
        vec![
            OpenPort {
                address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 3000,
                exposed: false,
                process: Some(Process {
                    pid: 10,
                    name: "claude".into(),
                    agent: Some(Agent::Itself),
                }),
            },
            OpenPort {
                address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                port: 8000,
                exposed: true,
                process: Some(Process {
                    pid: 20,
                    name: "python3".into(),
                    agent: Some(Agent::Child),
                }),
            },
            OpenPort {
                address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 8080,
                exposed: false,
                process: Some(Process {
                    pid: 30,
                    name: "node".into(),
                    agent: Some(Agent::LeftRunning),
                }),
            },
            OpenPort {
                address: IpAddr::V4(Ipv4Addr::LOCALHOST),
                port: 5432,
                exposed: false,
                process: Some(Process { pid: 40, name: "postgres".into(), agent: None }),
            },
            OpenPort {
                address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                port: 22,
                exposed: true,
                process: None,
            },
        ]
    }

    #[test]
    fn renders_empty_agent_only_all_and_json_views() {
        let mut buf = Vec::new();
        write_ports(&mut buf, &[], false, false).unwrap();
        let empty = String::from_utf8(buf).unwrap();
        assert!(empty.contains("No open ports found"));

        let ports = sample_ports();
        let mut buf = Vec::new();
        write_ports(&mut buf, &ports, false, false).unwrap();
        let agents_only = String::from_utf8(buf).unwrap();
        assert!(agents_only.contains("the agent itself"));
        assert!(agents_only.contains("an agent"));
        assert!(agents_only.contains("no longer attached"));
        assert!(!agents_only.contains("postgres"));
        assert!(agents_only.contains("1 more belong to other users"));

        let mut buf = Vec::new();
        write_ports(&mut buf, &ports, true, false).unwrap();
        let all_text = String::from_utf8(buf).unwrap();
        assert!(all_text.contains("not an agent"));
        assert!(all_text.contains("another user"));
        assert!(all_text.contains("the network"));
        assert!(all_text.contains("this machine"));
        assert!(!all_text.contains("more belong to other users"));

        let mut buf = Vec::new();
        write_ports(&mut buf, &ports, false, true).unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&buf).unwrap();
        assert_eq!(parsed.as_array().unwrap().len(), 3);
    }
}
