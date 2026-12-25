use std::io::{self, Write};

use diffguard::ports::{self, Agent, OpenPort};

use super::Result;

pub fn run(all: bool, json: bool) -> Result<()> {
    let ports = ports::list().map_err(|e| format!("could not list ports: {e}"))?;
    let unknown = ports.iter().filter(|p| p.process.is_none()).count();
    let shown: Vec<&OpenPort> = ports.iter().filter(|p| all || agent(p).is_some()).collect();
    let mut out = io::stdout().lock();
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
            Some(Agent::Itself) => "Claude Code itself",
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
