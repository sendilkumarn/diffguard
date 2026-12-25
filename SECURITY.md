# Security

Please report these privately, through "Report a vulnerability" on the repository's Security tab:

- `check` letting an action through when it fails, crashes or runs out of time
- a project's `.diffguard.toml` relaxing the user's rules
- secrets from a command appearing in output or in the log
- a crafted command making `check` hang or use a lot of memory

Ordinary missed detections, such as a destructive command it doesn't know, are bugs. Please open a
normal issue with the command. diffguard is not a sandbox, and the README lists its known limits.
