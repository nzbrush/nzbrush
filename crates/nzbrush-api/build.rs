use std::{
    env,
    path::{Component, Path, PathBuf},
    process::Command,
};

const MAX_SYMREF_HOPS: usize = 4;

fn git(manifest_dir: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(manifest_dir)
        .args(args)
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| {
            String::from_utf8_lossy(&output.stdout)
                .trim_end_matches(['\r', '\n'])
                .to_owned()
        })
        .filter(|s| !s.is_empty())
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                Some(Component::RootDir | Component::Prefix(_)) => {}
                None | Some(Component::ParentDir | Component::CurDir) => out.push(comp),
            },
            _ => out.push(comp),
        }
    }
    out
}

fn git_rev_parse_path(manifest_dir: &Path, args: &[&str]) -> Option<PathBuf> {
    let mut abs_args = Vec::with_capacity(args.len() + 2);
    abs_args.push("rev-parse");
    abs_args.push("--path-format=absolute");
    abs_args.extend_from_slice(args);

    if let Some(raw) = git(manifest_dir, &abs_args) {
        // Older Git (< 2.31) may echo unknown `--path-format=absolute` to stdout and
        // still exit 0; only accept a single-line absolute path before falling back.
        if !raw.contains(['\n', '\r']) {
            let path = Path::new(&raw);
            if path.is_absolute() {
                return Some(normalize_path(path));
            }
        }
    }

    // Fallback for Git < 2.31 where `--path-format=absolute` is unavailable.
    let mut rel_args = Vec::with_capacity(args.len() + 1);
    rel_args.push("rev-parse");
    rel_args.extend_from_slice(args);
    let raw = git(manifest_dir, &rel_args).filter(|s| !s.contains(['\n', '\r']))?;
    let path = PathBuf::from(raw);
    let abs = if path.is_absolute() {
        path
    } else {
        manifest_dir.join(path)
    };
    Some(normalize_path(&abs))
}

fn symbolic_ref_step(manifest_dir: &Path, name: &str) -> Option<String> {
    // `--no-recurse` (Git >= 2.38) advances one hop at a time so intermediate
    // symbolic refs are watched too; fall back to `symbolic-ref -q` on older Git.
    let output = Command::new("git")
        .arg("-C")
        .arg(manifest_dir)
        .args(["symbolic-ref", "-q", "--no-recurse", name])
        .output()
        .ok()?;
    if output.status.success() {
        return Some(
            String::from_utf8_lossy(&output.stdout)
                .trim_end_matches(['\r', '\n'])
                .to_owned(),
        )
        .filter(|s| !s.is_empty());
    }
    if output.status.code() == Some(129) {
        return git(manifest_dir, &["symbolic-ref", "-q", name]);
    }
    None
}

fn push_unique(watched: &mut Vec<PathBuf>, path: PathBuf) {
    if !watched.contains(&path) {
        watched.push(path);
    }
}

fn watch_path_or_ancestor(path: &Path, bounds: &[&Path], watched: &mut Vec<PathBuf>) {
    if path.exists() {
        push_unique(watched, path.to_path_buf());
        return;
    }

    // Never emit a nonexistent path (Cargo would rebuild on every invocation).
    // Instead watch the nearest existing ancestor directory within the git dir so
    // creating the missing file (or intermediate dir for slashed branch names)
    // invalidates the cache, after which the file itself will be watched.
    let Some(bound) = bounds
        .iter()
        .copied()
        .filter(|b| path.starts_with(b))
        .max_by_key(|b| b.components().count())
    else {
        return;
    };

    let mut cur = path.parent();
    while let Some(dir) = cur {
        if dir == bound || !dir.starts_with(bound) {
            break;
        }
        if dir.is_dir() {
            push_unique(watched, dir.to_path_buf());
            break;
        }
        cur = dir.parent();
    }
}

fn checkout_commit(manifest_dir: &Path) -> Option<String> {
    let git_dir = git_rev_parse_path(manifest_dir, &["--git-dir"])?;
    let common_dir = git_rev_parse_path(manifest_dir, &["--git-common-dir"])?;
    let bounds = [git_dir.as_path(), common_dir.as_path()];

    let mut watched = Vec::new();

    // HEAD changes on checkout and detached commits (per-worktree in linked worktrees).
    if let Some(head_path) = git_rev_parse_path(manifest_dir, &["--git-path", "HEAD"]) {
        if head_path.exists() {
            push_unique(&mut watched, head_path);
        }
    }

    // Modern Git reftable repos store all refs in reftable/tables.list (per-worktree
    // and/or common dir). Watch them directly instead of loose-ref ancestors / packed-refs.
    let mut uses_reftable = false;
    if let Some(reftable_path) =
        git_rev_parse_path(manifest_dir, &["--git-path", "reftable/tables.list"])
    {
        if reftable_path.exists() {
            push_unique(&mut watched, reftable_path);
            uses_reftable = true;
        }
    }
    let common_reftable = common_dir.join("reftable").join("tables.list");
    if common_reftable.exists() {
        push_unique(&mut watched, common_reftable);
        uses_reftable = true;
    }

    if !uses_reftable {
        // Follow symbolic refs up to a bounded depth to cover normal branches,
        // chained symbolic refs, and detached HEAD cleanly.
        let mut seen_refs = vec![String::from("HEAD")];
        let mut current = String::from("HEAD");
        for _ in 0..MAX_SYMREF_HOPS {
            let Some(target) = symbolic_ref_step(manifest_dir, &current) else {
                break;
            };
            if let Some(ref_path) = git_rev_parse_path(manifest_dir, &["--git-path", &target]) {
                watch_path_or_ancestor(&ref_path, &bounds, &mut watched);
            }
            if seen_refs.contains(&target) {
                break;
            }
            seen_refs.push(target.clone());
            current = target;
        }

        // Only watch packed-refs when it exists (never fall back to watching `.git` root,
        // which Cargo scans recursively including `.git/objects` and `.git/index`).
        // If packed-refs is later created by `git pack-refs`, pruning the loose branch ref
        // we already watch invalidates Cargo and switches to watching packed-refs.
        if let Some(packed_refs) = git_rev_parse_path(manifest_dir, &["--git-path", "packed-refs"])
        {
            if packed_refs.exists() {
                push_unique(&mut watched, packed_refs);
            }
        }
    }

    for path in watched {
        println!("cargo:rerun-if-changed={}", path.display());
    }

    git(manifest_dir, &["rev-parse", "--verify", "--quiet", "HEAD"])
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=NZBRUSH_BUILD_COMMIT");

    let commit = env::var("NZBRUSH_BUILD_COMMIT")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let manifest_dir = env::var_os("CARGO_MANIFEST_DIR")
                .map(PathBuf::from)
                .or_else(|| env::current_dir().ok())?;
            checkout_commit(&manifest_dir)
        });

    if let Some(id) =
        commit.filter(|s| matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        println!("cargo:rustc-env=NZBRUSH_GIT_COMMIT={id}");
    }
}
