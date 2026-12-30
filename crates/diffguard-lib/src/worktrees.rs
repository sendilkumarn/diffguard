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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("diffguard-wt-test-{}-{n}-{tag}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn non_git_directory_returns_empty() {
        let tmp = TempDir::new("non-git");
        let sub = tmp.path().join("plain");
        fs::create_dir_all(&sub).unwrap();
        assert!(find(&sub).is_empty());
    }

    #[test]
    fn finds_main_and_valid_linked_worktree_from_both_sides() {
        let tmp = TempDir::new("valid");
        let main = tmp.path().join("main");
        let wt = tmp.path().join("wt-feature");
        let wt_meta = main.join(".git/worktrees/wt-feature");
        fs::create_dir_all(main.join("src")).unwrap();
        fs::create_dir_all(&wt_meta).unwrap();
        fs::create_dir_all(wt.join("nested")).unwrap();

        fs::write(wt.join(".git"), format!("gitdir: {}\n", wt_meta.display())).unwrap();
        fs::write(wt_meta.join("gitdir"), format!("{}\n", wt.join(".git").display())).unwrap();

        let from_main = find(&main.join("src"));
        assert_eq!(from_main.len(), 2);
        assert!(from_main.contains(&main.to_string_lossy().into_owned()));
        assert!(from_main.contains(&wt.to_string_lossy().into_owned()));

        let from_wt = find(&wt.join("nested"));
        assert_eq!(from_wt.len(), 2);
        assert!(from_wt.contains(&main.to_string_lossy().into_owned()));
        assert!(from_wt.contains(&wt.to_string_lossy().into_owned()));
    }

    #[test]
    fn ignores_spoofed_or_broken_worktree_entries() {
        let tmp = TempDir::new("spoof");
        let main = tmp.path().join("main");
        let other = tmp.path().join("other");
        let fake_meta = main.join(".git/worktrees/spoof");
        fs::create_dir_all(&fake_meta).unwrap();
        fs::create_dir_all(&other).unwrap();

        // Points at `other/.git`, which points somewhere else (not back to fake_meta).
        let other_meta = tmp.path().join("elsewhere");
        fs::create_dir_all(&other_meta).unwrap();
        fs::write(other.join(".git"), format!("gitdir: {}\n", other_meta.display())).unwrap();
        fs::write(fake_meta.join("gitdir"), format!("{}\n", other.join(".git").display())).unwrap();

        // Another entry with missing gitdir file.
        fs::create_dir_all(main.join(".git/worktrees/broken")).unwrap();

        let found = find(&main);
        assert_eq!(found, vec![main.to_string_lossy().into_owned()]);
    }

    #[test]
    fn malformed_dot_git_file_returns_empty() {
        let tmp = TempDir::new("bad-file");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        fs::write(repo.join(".git"), "not a gitdir line\n").unwrap();
        assert!(find(&repo).is_empty());

        // Also a gitdir without two parent components.
        fs::write(repo.join(".git"), "gitdir: /\n").unwrap();
        assert!(find(&repo).is_empty());
    }
}
