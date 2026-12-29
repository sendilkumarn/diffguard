# ADR 0001 — Link sensitive-file copies to later upload requests

**Status** Accepted. Transfer coverage expanded in 0.5.0.

## Context

The live hook evaluates one requested action at a time. Its existing exfiltration rule can recognize a command that both reads a sensitive file and sends data. Session history raises a different question. If one tool call copies a sensitive file and a later call requests an upload, what evidence connects the two?

A session can contain a legitimate credential read and hundreds of ordinary network requests. Timing alone gives little reason to associate them. Tool-use records also describe requests. A user may have denied one, a command may have failed, or a file may have changed outside the session.

## Decision

Add an opt-in, local `diffguard scan --privacy` report. The first finding needs two recorded actions in order:

1. A literal `cp SOURCE DEST` or `cp -- SOURCE DEST` requests a copy from a path matching Diffguard's existing sensitive-file classifier. Record the normalized source, destination and action number in memory.
2. A later literal upload command names that same destination as its file input.

Supported forms use one local file and one destination. HTTP requests require an explicit HTTP or HTTPS URL.

- `curl` accepts `-T FILE`, `--upload-file FILE`, and `-d`, `--data`, `--data-binary` or `--json` with `@FILE`. The URL may precede or follow that option.
- `wget --post-file FILE URL` and `wget --post-file=FILE URL` clear pending copies after the request because the response may write a local file.
- HTTPie accepts `http URL @FILE` or `https URL @FILE` with an optional POST, PUT or PATCH before the URL.
- `scp FILE [user@]host:path` and `rsync FILE [user@]host:path` support simple hostnames and IPv4. Extra options, multiple sources and daemon syntax are outside this grammar. SSH aliases are reported as typed hostnames without consulting SSH configuration.

Use the Bash parser to recognize a single command with literal arguments. Resolve paths against the working directory recorded for each action. Parse the URL locally and exclude localhost names, loopback addresses and unspecified addresses. Hostnames describe the requested destination; DNS resolution, redirects and actual network traffic are outside the evidence.

For example, the report for a session that requests copying `.env` to `payload` and later uploading `payload` might read:

```text
Upload requested to reports.example (action 5) via curl
  Action 2 requested a copy of "/project/.env" to "/project/payload".
Linked upload requests: 1
```

The two action numbers refer to the current scan. Print an escaped representation of the file paths and only the destination hostname. Omit file contents, raw commands, URL credentials, URL paths and queries. The report writes to standard output. The correlation state is discarded after the scan.

## Evidence boundaries

- Keep state separate by full session identity and history file. Discard it at malformed records or unrecognized tool calls. Splitting a session across files can therefore hide a real link.
- A known overwrite or deletion invalidates the affected path. An unsupported shell command clears the session's pending copies because its writes are unknown. A separate download cannot serve as upload evidence.
- Match explicitly named paths. File contents, symlinks, directory-copy expansion, shell variables, pipelines, copy chains, browser collection and background persistence would each require additional evidence.
- Each finding describes requested operations. The report makes no determination about intent, success, or whether the destination received bytes. An empty report means the supported pattern was absent from the readable history.

## What the scanner reads

The history reader opens JSONL files under the selected history directory and parses complete records. A transcript can already contain credentials, tool results or file-write bodies, so those bytes can enter process memory. Paths named in tool calls are interpreted lexically. The privacy report does not open the referenced files, run the recorded commands or resolve destination hostnames over the network.

The Linux integration test runs the real scanner in a mount namespace containing its executable, loader, required libraries and a read-only history fixture. A control process verifies it can read the transcript and cannot open either the source or the staged copy. The scanner must still report the linked upload. This confinement is applied by the test harness; a normal invocation runs with the caller's filesystem permissions.

## Alternatives and consequences

A time-window rule would detect more candidate pairs, including common unrelated actions such as reading a configuration file before fetching a dependency. Requiring the shared file operand gives the user a concrete link to inspect.

Adding persistent state to the live hook would introduce retention, concurrency and recovery decisions before the finding's noise level is known. A retrospective report lets users evaluate it on their own history while retaining the existing hook, rule modes and decision log.

Start with regression cases for a positive link, replaced files, gaps, session isolation, dependency downloads, loopback destinations and output redaction. Consider additional copy or transfer tools individually once there are histories and counterexamples to test them against.

## Related design

The earlier [single-action exfiltration design](../design/exfiltration.md) describes how effects influence live verdicts. This decision covers retrospective reporting across requested actions.
