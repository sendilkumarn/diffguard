//! Finds the other git worktrees of a repository by reading `.git` directly.

use std::fs;
use std::path::{Path, PathBuf};

/// The main checkout and every linked worktree of the repository holding `dir`.
///
/// A worktree only counts if its own `.git` file points back at this
/// repository, so a stray entry cannot make an unrelated directory look safe.
pub fn find(dir: &Path) -> Vec<String> {
    let Some(git) = dir.ancestors().map(|d| d.join(".git")).find(|g| g.exists()) else {
        return vec![];
    };
    let common = if git.is_dir() {
        git
    } else {
        // A linked worktree: its .git file names <main>/.git/worktrees/<name>.
        match points_to(&git).and_then(|d| Some(d.parent()?.parent()?.to_path_buf())) {
            Some(common) => common,
            None => return vec![],
        }
    };
    let main = common.parent().map(Path::to_path_buf);
    let linked = fs::read_dir(common.join("worktrees")).into_iter().flatten().flatten().filter_map(
        |entry| {
            let record = entry.path();
            let dot_git = PathBuf::from(fs::read_to_string(record.join("gitdir")).ok()?.trim());
            let back = fs::canonicalize(points_to(&dot_git)?).ok()?;
            (back == fs::canonicalize(&record).ok()?)
                .then(|| dot_git.parent().map(Path::to_path_buf))?
        },
    );
    main.into_iter().chain(linked).map(|p| p.to_string_lossy().into_owned()).collect()
}

fn points_to(dot_git: &Path) -> Option<PathBuf> {
    let text = fs::read_to_string(dot_git).ok()?;
    Some(PathBuf::from(text.trim().strip_prefix("gitdir: ")?))
}
