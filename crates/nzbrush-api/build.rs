use std::{env, process::Command};

fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn checkout_commit() -> Option<String> {
    // HEAD changes on checkout, but commits normally update only the branch ref.
    // Ask Git for the paths so linked worktrees are tracked correctly too.
    let branch = git(&["symbolic-ref", "-q", "HEAD"]);
    for name in ["HEAD", "packed-refs"].into_iter().chain(branch.as_deref()) {
        if let Some(path) = git(&["rev-parse", "--git-path", name]) {
            if std::path::Path::new(&path).exists() {
                println!("cargo:rerun-if-changed={path}");
            }
        }
    }
    git(&["rev-parse", "--verify", "HEAD"])
}

fn main() {
    println!("cargo:rerun-if-env-changed=NZBRUSH_BUILD_COMMIT");
    let commit = env::var("NZBRUSH_BUILD_COMMIT")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(checkout_commit);
    if let Some(id) =
        commit.filter(|s| matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        println!("cargo:rustc-env=NZBRUSH_GIT_COMMIT={id}");
    }
}
