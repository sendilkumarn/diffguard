//! MCP tool calls, which arrive named `mcp__<server>__<tool>`.
//!
//! An MCP server can do anything, and its tools are named and shaped however
//! its author chose, so there is no schema to rely on. What there is, in
//! practice, is a small set of shapes that recur across filesystem, shell and
//! similar servers. Those are mapped onto an [`Action`], after which the whole
//! engine applies: a server's `run_command` is judged exactly as `Bash` is.
//!
//! A tool that matches no shape is left alone rather than reported, unless its
//! name says it destroys something. Reporting every unrecognised MCP call
//! would ask about all of them, which is the quickest way to have the guard
//! switched off; saying nothing at all about a tool called `drop_table` is the
//! other way to be useless. See [`action_from_tool`].

use serde_json::Value;

use crate::Action;

/// Names that mean the tool runs a command, rather than describing one.
const RUNS: &[&str] =
    &["run_command", "execute_command", "execute", "shell", "bash", "run_shell_command", "command"];

const WRITES: &[&str] =
    &["write_file", "create_file", "put_file", "edit_file", "apply_patch", "append_file"];

const READS: &[&str] = &["read_file", "get_file", "read_text_file", "cat"];

/// Removing one thing, and removing a tree. The difference decides how
/// severely a path inside the project is judged, so it is worth keeping.
const DELETES_ONE: &[&str] = &["delete_file", "remove_file", "unlink", "rm_file"];
const DELETES_TREE: &[&str] =
    &["delete_directory", "remove_directory", "rmdir", "delete_folder", "remove_tree", "rmtree"];

/// Verbs that say a tool destroys something, for tools whose shape we cannot
/// read. Judged as unreadable rather than guessed at, which asks rather than
/// blocks, because the name is all we have to go on.
const DESTRUCTIVE: &[&str] =
    &["delete", "destroy", "drop", "remove", "truncate", "wipe", "purge", "revoke", "reset"];

/// The tool's own name, with its MCP prefix taken off:
/// - `mcp__<server>__<tool>` (Claude Code, Codex, agy)
/// - `MCP:<tool>` or `MCP:<server>:<tool>` (Cursor)
/// - `mcp_<server>_<tool>` (Gemini CLI)
pub fn tool_name(name: &str) -> Option<&str> {
    if let Some(rest) = name.strip_prefix("mcp__") {
        return rest.rsplit("__").next().filter(|s| !s.is_empty());
    }
    if let Some(rest) = name.strip_prefix("MCP:") {
        let after_colon = rest.rsplit(':').next().unwrap_or(rest);
        return after_colon.rsplit("__").next().filter(|s| !s.is_empty());
    }
    if let Some(rest) = name.strip_prefix("mcp_") {
        return single_underscore_tool(rest);
    }
    None
}

/// Resolve the `<tool>` portion of a single-underscore `mcp_<server>_<tool>` name.
///
/// Because both `<server>` and `<tool>` may contain single underscores (e.g.
/// `mcp_my_server_read_file`), try every `_`-delimited suffix against the known
/// tool lists first, falling back to everything after the first `_`.
fn single_underscore_tool(rest: &str) -> Option<&str> {
    let (_, after_first) = rest.split_once('_')?;
    if after_first.is_empty() {
        return None;
    }
    for (idx, _) in rest.match_indices('_') {
        let candidate = &rest[idx + 1..];
        if RUNS.contains(&candidate)
            || WRITES.contains(&candidate)
            || READS.contains(&candidate)
            || DELETES_ONE.contains(&candidate)
            || DELETES_TREE.contains(&candidate)
        {
            return Some(candidate);
        }
    }
    Some(after_first)
}

/// The first of `keys` the input actually carries. Servers spell the same
/// thing differently, and there is no standard to appeal to.
fn field<'a>(input: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| input.get(*k).and_then(Value::as_str))
}

fn path_of(input: &Value) -> Option<&str> {
    field(input, &["path", "file_path", "filePath", "filename", "file", "target_path", "uri"])
}

/// None when the tool is not one we judge.
pub fn action_from_tool(name: &str, input: &Value) -> Option<Action> {
    let tool = tool_name(name)?;
    let matches = |set: &[&str]| set.contains(&tool);
    let unreadable = || Action::Unreadable { what: format!("{name} call we can't read") };

    if matches(RUNS) {
        return Some(
            field(input, &["command", "cmd", "script", "shell_command", "input"])
                .map_or_else(unreadable, |command| Action::Shell { command: command.into() }),
        );
    }
    if matches(WRITES) {
        return Some(path_of(input).map_or_else(unreadable, |path| Action::WriteFile {
            path: path.into(),
            content: field(input, &["content", "contents", "text", "data"]).map(str::to_string),
        }));
    }
    if matches(READS) {
        return Some(
            path_of(input).map_or_else(unreadable, |path| Action::ReadFile { path: path.into() }),
        );
    }
    if matches(DELETES_ONE) || matches(DELETES_TREE) {
        let recursive = matches(DELETES_TREE)
            || input.get("recursive").and_then(Value::as_bool).unwrap_or(false);
        return Some(
            path_of(input).map_or_else(unreadable, |path| Action::DeleteFile {
                path: path.into(),
                recursive,
            }),
        );
    }
    // Not a shape we know. Its name is the only evidence left.
    DESTRUCTIVE.iter().any(|v| tool.contains(*v)).then(unreadable)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn act(name: &str, input: serde_json::Value) -> Option<Action> {
        action_from_tool(name, &input)
    }

    #[test]
    fn the_tool_is_the_last_part_of_the_name() {
        assert_eq!(tool_name("mcp__fs__read_file"), Some("read_file"));
        assert_eq!(tool_name("mcp__my_server__run_command"), Some("run_command"));
        // A server with underscores of its own still ends in its tool.
        assert_eq!(tool_name("mcp__a__b__delete_file"), Some("delete_file"));
        // Cursor MCP:<tool> naming.
        assert_eq!(tool_name("MCP:read_file"), Some("read_file"));
        assert_eq!(tool_name("MCP:fs:write_file"), Some("write_file"));
        assert_eq!(tool_name("MCP:"), None);
        // Gemini CLI mcp_<server>_<tool> naming.
        assert_eq!(tool_name("mcp_fs_read_file"), Some("read_file"));
        assert_eq!(tool_name("mcp_my_server_run_command"), Some("run_command"));
        assert_eq!(tool_name("mcp_my_server_delete_directory"), Some("delete_directory"));
        assert_eq!(tool_name("mcp_db_drop_table"), Some("drop_table"));
        assert_eq!(tool_name("mcp_alone"), None);
        assert_eq!(tool_name("mcp_server_"), None);
        assert_eq!(tool_name("Bash"), None);
    }

    #[test]
    fn known_shapes_become_actions() {
        assert_eq!(
            act("mcp__shell__run_command", json!({"command": "rm -rf /"})),
            Some(Action::Shell { command: "rm -rf /".into() })
        );
        assert_eq!(
            act("mcp__fs__write_file", json!({"path": "a", "content": "b"})),
            Some(Action::WriteFile { path: "a".into(), content: Some("b".into()) })
        );
        assert_eq!(
            act("mcp__fs__read_file", json!({"file_path": ".env"})),
            Some(Action::ReadFile { path: ".env".into() })
        );
        assert_eq!(
            act("mcp__fs__delete_file", json!({"path": "a"})),
            Some(Action::DeleteFile { path: "a".into(), recursive: false })
        );
        assert_eq!(
            act("mcp__fs__delete_directory", json!({"path": "a"})),
            Some(Action::DeleteFile { path: "a".into(), recursive: true })
        );
        // A one-file delete told to recurse is one.
        assert_eq!(
            act("mcp__fs__delete_file", json!({"path": "a", "recursive": true})),
            Some(Action::DeleteFile { path: "a".into(), recursive: true })
        );
    }

    #[test]
    fn servers_spell_their_fields_differently() {
        for key in ["path", "file_path", "filePath", "filename", "file", "target_path", "uri"] {
            assert_eq!(
                act("mcp__fs__read_file", json!({ key: "x" })),
                Some(Action::ReadFile { path: "x".into() }),
                "{key}"
            );
        }
        for key in ["command", "cmd", "script", "shell_command", "input"] {
            assert_eq!(
                act("mcp__s__execute_command", json!({ key: "ls" })),
                Some(Action::Shell { command: "ls".into() }),
                "{key}"
            );
        }
    }

    #[test]
    fn a_known_shape_we_cannot_read_fails_closed() {
        // The tool runs a command, and we cannot see which.
        assert!(matches!(
            act("mcp__shell__run_command", json!({"args": ["ls"]})),
            Some(Action::Unreadable { .. })
        ));
        assert!(matches!(
            act("mcp__fs__write_file", json!({"contents": "x"})),
            Some(Action::Unreadable { .. })
        ));
    }

    #[test]
    fn an_unknown_tool_is_judged_by_its_name_or_not_at_all() {
        // Non-MCP tool names return None immediately.
        assert_eq!(act("Bash", json!({"command": "ls"})), None);
        // Nothing in the name says it destroys anything.
        assert_eq!(act("mcp__memory__search", json!({"query": "x"})), None);
        assert_eq!(act("mcp__github__list_issues", json!({})), None);
        assert_eq!(act("mcp__fs__list_directory", json!({"path": "/"})), None);
        // These say so plainly, and we cannot read their shape.
        for tool in ["drop_table", "destroy_cluster", "purge_queue", "revoke_token", "wipe_disk"] {
            assert!(
                matches!(
                    act(&format!("mcp__x__{tool}"), json!({})),
                    Some(Action::Unreadable { .. })
                ),
                "{tool}"
            );
        }
    }
}
