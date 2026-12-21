//! End-to-end tests for the read-only L2 `git` WASI component.
//!
//! Every case runs the real `git.wasm` through the Wasmtime engine, Brush and an
//! OverlayVfs, then compares the result with host `git` where the read-only subset is
//! intended to match. Several repository states are adapted from gix's own status test
//! suite (`gix/tests/gix/status.rs` and `gix/tests/fixtures/make_status_repos.sh`,
//! GitoxideLabs/gitoxide): `untracked-only`, `untracked-unborn`, `untracked-added`,
//! `added-unborn`, `racy-git`, `deleted-unstaged`, and `deleted-staged`.
//!
//! gix's suite is library-level (it asserts gix's status data structures) and its
//! `tests/journey/gix.sh` exercises the `gix` plumbing CLI, so neither can be vendored
//! wholesale. These tests reuse the scenarios as a small git-CLI conformance matrix.
//!
//! The `git-mv` scenario is deliberately left out of the host-oracle comparisons: the
//! shim reports the staged rename as delete+add because it does not implement git's
//! rename detection yet.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use nanocell_engine::{EngineOptions, ExecOptions, ExecResult, NanocellEngine, SharedVfs};
use nanocell_vfs::{MountVfs, OverlayVfs, OverlayVfsOptions, SqliteVfs};
use tempfile::TempDir;

fn wasm_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("packages/runtime-brush/wasm")
}

fn make_engine() -> NanocellEngine {
    NanocellEngine::new(EngineOptions {
        wasm_dir: Some(wasm_dir()),
        aot_cache: true,
        aot_cache_dir: Some(std::env::temp_dir().join("nanocell-engine-test-aot")),
        ..Default::default()
    })
    .expect("create NanocellEngine with default toolbox")
}

struct Repo {
    dir: TempDir,
}

impl Repo {
    fn new(prefix: &str) -> Self {
        let dir = tempfile::Builder::new()
            .prefix(prefix)
            .tempdir()
            .expect("create fixture tempdir");
        let repo = Self { dir };
        repo.git(&["init", "-q", "-b", "main"]);
        repo
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn write(&self, rel_path: &str, contents: &str) {
        let path = self.path().join(rel_path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, contents).unwrap();
    }

    fn remove(&self, rel_path: &str) {
        fs::remove_file(self.path().join(rel_path)).unwrap();
    }

    fn host_git_output(&self, args: &[&str]) -> Output {
        let mut cmd = Command::new("git");
        cmd.args(args)
            .current_dir(self.path())
            // Keep host-side assertions deterministic regardless of the developer's config.
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env(
                "GIT_CONFIG_GLOBAL",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
            )
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.com")
            .env("GIT_AUTHOR_DATE", "1700000000 +0000")
            .env("GIT_COMMITTER_DATE", "1700000000 +0000");
        cmd.output()
            .expect("host git must be installed for git e2e fixtures")
    }

    fn git(&self, args: &[&str]) -> String {
        let out = self.host_git_output(args);
        assert!(
            out.status.success(),
            "host git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn vfs(&self) -> SharedVfs {
        let overlay = OverlayVfs::new(OverlayVfsOptions::new(self.path())).unwrap();
        let mut mount_vfs = MountVfs::new(Box::new(SqliteVfs::in_memory().unwrap()));
        mount_vfs.mount("/work", Box::new(overlay)).unwrap();
        Arc::new(Mutex::new(Box::new(mount_vfs)))
    }
}

async fn run_bash(engine: &NanocellEngine, vfs: &SharedVfs, script: &str) -> ExecResult {
    engine
        .exec_bash(
            Arc::clone(vfs),
            script,
            ExecOptions {
                cwd: "/work".to_string(),
                timeout_ms: Some(20_000),
                ..Default::default()
            },
        )
        .await
        .expect("exec git in engine")
}

/// Return the text between an echoed `===NAME===` header and the next header.
fn section(stdout: &str, name: &str) -> String {
    let header = format!("==={name}===");
    let mut lines = stdout.lines();
    assert!(
        lines.any(|line| line == header),
        "missing {header} in:\n{stdout}"
    );
    let mut body = String::new();
    for line in lines {
        if line.starts_with("===") && line.ends_with("===") {
            break;
        }
        body.push_str(line);
        body.push('\n');
    }
    body
}

async fn assert_status_matches_host(engine: &NanocellEngine, repo: &Repo, case: &str, args: &str) {
    let mut host_args = vec!["status", "--porcelain"];
    let command = if args.is_empty() {
        "git status --porcelain".to_string()
    } else {
        host_args.push(args);
        format!("git status --porcelain {args}")
    };
    let expected = repo.git(&host_args);
    let res = run_bash(engine, &repo.vfs(), &command).await;
    assert_eq!(res.exit_code, 0, "{case}: stderr={}", res.stderr);
    assert_eq!(
        res.stdout, expected,
        "{case}: porcelain diverged from host git; stderr={}",
        res.stderr
    );
}

#[tokio::test]
async fn git_status_short_and_flag_clusters_match_porcelain_and_host_git() {
    let repo = Repo::new("nanocell-git-e2e-status-flags-");
    repo.write("README.md", "line1\n");
    repo.write("app.txt", "app\n");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "initial"]);
    repo.write("README.md", "line1\nline2\n");
    repo.write("staged.txt", "staged\n");
    repo.git(&["add", "staged.txt"]);
    repo.write("untracked.txt", "new\n");

    let expected = repo.git(&["status", "--porcelain"]);
    let engine = make_engine();
    let res = run_bash(
        &engine,
        &repo.vfs(),
        r#"
        set -e
        echo "===PORCELAIN==="
        git status --porcelain
        echo "===STATUS_SB==="
        git status -sb
        echo "===STATUS_BS==="
        git status -bs
        echo "===LONG_BRANCH==="
        git status --short --branch
        echo "===END==="
        "#,
    )
    .await;

    assert_eq!(
        res.exit_code, 0,
        "stderr={}\nstdout={}",
        res.stderr, res.stdout
    );
    assert_eq!(section(&res.stdout, "PORCELAIN"), expected);
    let expected_branch = format!("## main\n{expected}");
    assert_eq!(section(&res.stdout, "STATUS_SB"), expected_branch);
    assert_eq!(section(&res.stdout, "STATUS_BS"), expected_branch);
    assert_eq!(section(&res.stdout, "LONG_BRANCH"), expected_branch);
    assert!(res.stderr.is_empty(), "stderr={}", res.stderr);
}

#[tokio::test]
async fn git_status_gix_fixture_scenarios_match_host_porcelain() {
    let engine = make_engine();

    // gix `untracked-unborn`: an unborn branch with only an untracked file.
    let repo = Repo::new("nanocell-git-e2e-untracked-unborn-");
    repo.write("untracked", "");
    assert_status_matches_host(&engine, &repo, "untracked-unborn", "").await;

    // gix `untracked-added`: one staged addition on an unborn branch.
    let repo = Repo::new("nanocell-git-e2e-untracked-added-");
    repo.write("added", "content\n");
    repo.git(&["add", "added"]);
    assert_status_matches_host(&engine, &repo, "untracked-added", "").await;

    // gix `added-unborn`: staged additions, including a nested path.
    let repo = Repo::new("nanocell-git-e2e-added-unborn-");
    repo.write("added", "content\n");
    repo.write("dir/nested", "content\n");
    repo.git(&["add", "added", "dir/nested"]);
    assert_status_matches_host(&engine, &repo, "added-unborn", "").await;

    // gix `racy-git`: staged content differs from both HEAD and the working tree.
    let repo = Repo::new("nanocell-git-e2e-racy-git-");
    repo.write("file", "hi\n");
    repo.git(&["add", "file"]);
    repo.git(&["commit", "-q", "-m", "init"]);
    repo.write("file", "ho\n");
    repo.git(&["add", "file"]);
    repo.write("file", "ha\n");
    assert_status_matches_host(&engine, &repo, "racy-git", "").await;

    // gix `untracked-only`: default status collapses the fully-untracked new/ directory,
    // while `-uall` expands it and `-uno` omits both untracked paths.
    let repo = Repo::new("nanocell-git-e2e-untracked-only-");
    repo.write("this", "");
    repo.write("subdir/that", "");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "init"]);
    repo.write("new/untracked", "");
    repo.write("subdir/untracked", "");
    assert_status_matches_host(&engine, &repo, "untracked-only", "").await;
    assert_status_matches_host(&engine, &repo, "untracked-only -uall", "-uall").await;
    assert_status_matches_host(&engine, &repo, "untracked-only -uno", "-uno").await;

    // Deletion states: unstaged deletion (` D`) and staged deletion (`D `).
    let repo = Repo::new("nanocell-git-e2e-deleted-unstaged-");
    repo.write("f", "hi\n");
    repo.git(&["add", "f"]);
    repo.git(&["commit", "-q", "-m", "init"]);
    repo.remove("f");
    assert_status_matches_host(&engine, &repo, "deleted-unstaged", "").await;

    let repo = Repo::new("nanocell-git-e2e-deleted-staged-");
    repo.write("f", "hi\n");
    repo.git(&["add", "f"]);
    repo.git(&["commit", "-q", "-m", "init"]);
    repo.git(&["rm", "-q", "f"]);
    assert_status_matches_host(&engine, &repo, "deleted-staged", "").await;
}

#[tokio::test]
async fn git_ls_files_pipe_closes_cleanly_without_panicking() {
    // Enough tracked paths that the listing exceeds the engine's 64 KiB pipe high-water
    // mark, forcing an EPIPE once `head` closes its end after the first line.
    let repo = Repo::new("nanocell-git-e2e-pipe-");
    for index in 0..3_000 {
        repo.write(&format!("nanocell-git-e2e-pipe-file-{index:04}.txt"), "x\n");
    }
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "many files"]);
    let first_listed = repo.git(&["ls-files"]).lines().next().unwrap().to_string();

    let engine = make_engine();
    let res = run_bash(
        &engine,
        &repo.vfs(),
        "set -o pipefail\ngit ls-files | head -n 1\n",
    )
    .await;

    assert_eq!(
        res.exit_code, 0,
        "closed pipe must not change the pipeline status; stderr={}",
        res.stderr
    );
    assert_eq!(res.stdout, format!("{first_listed}\n"));
    assert!(
        !res.stderr.contains("panicked") && !res.stderr.contains("Broken pipe"),
        "a closed stdout must not produce a Rust panic; stderr={}",
        res.stderr
    );
}

fn shell_quote(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', "'\\''"))
}

async fn assert_command_matches_host(
    engine: &NanocellEngine,
    repo: &Repo,
    vfs: &SharedVfs,
    args: &[&str],
) {
    let expected = repo.git(args);
    let command = format!(
        "git {}",
        args.iter()
            .map(|arg| shell_quote(arg))
            .collect::<Vec<_>>()
            .join(" ")
    );
    let res = run_bash(engine, vfs, &command).await;
    assert_eq!(
        res.exit_code, 0,
        "`{command}` failed: stderr={}\nstdout={}",
        res.stderr, res.stdout
    );
    assert_eq!(
        res.stdout, expected,
        "`{command}` diverged from host git; stderr={}",
        res.stderr
    );
    assert!(
        res.stderr.is_empty(),
        "`{command}` wrote unexpected stderr: {}",
        res.stderr
    );
}

/// Read-only commands whose output is expected to be byte-for-byte compatible with git.
const HOST_PARITY_COMMANDS: &[&[&str]] = &[
    &["rev-parse", "HEAD"],
    &["rev-parse", "--short=8", "HEAD"],
    &["rev-parse", "--abbrev-ref", "HEAD"],
    &["rev-parse", "--is-inside-work-tree"],
    &["rev-parse", "--verify", "HEAD"],
    &["log", "--oneline"],
    &["log", "--oneline", "-n", "2"],
    &["log", "--oneline", "--reverse"],
    &["log", "--format=%H|%an|%ae|%s", "-n", "2"],
    &["log", "--oneline", "--", "src/extra.rs"],
    &["diff", "--name-only"],
    &["diff", "--name-status"],
    &["diff", "--numstat"],
    &["diff", "--cached", "--name-status"],
    &["diff", "HEAD~1", "HEAD", "--name-status"],
    &["show", "-s", "--format=%s", "HEAD"],
    &["ls-tree", "HEAD"],
    &["ls-tree", "-r", "HEAD"],
    &["ls-tree", "-r", "--name-only", "HEAD"],
    &["ls-files"],
    &["ls-files", "src"],
    &["cat-file", "-t", "HEAD"],
    &["cat-file", "-s", "HEAD:README.md"],
    &["cat-file", "-p", "HEAD:README.md"],
    &["cat-file", "-p", "HEAD"],
    &["branch"],
    &["branch", "--show-current"],
    &["branch", "-v"],
    &["tag"],
    &["tag", "-l"],
    &["show-ref", "--heads"],
    &["symbolic-ref", "HEAD"],
    &["symbolic-ref", "--short", "HEAD"],
    &["merge-base", "main", "feat"],
    &["rev-list", "--count", "HEAD"],
    &["grep", "-n", "beta"],
    &["grep", "-l", "beta"],
    &["grep", "-c", "beta"],
    &["grep", "-n", "-i", "BETA"],
    &["config", "--get", "user.name"],
    &["config", "--get", "user.email"],
    &["remote", "-v"],
];

#[tokio::test]
async fn git_readonly_commands_match_host_git_byte_for_byte() {
    let repo = Repo::new("nanocell-git-e2e-parity-");
    repo.write("README.md", "alpha\nbeta\ngamma\n");
    repo.write("src/lib.rs", "fn greet() {}\n");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "initial commit"]);
    repo.git(&["tag", "v1.0"]);

    repo.git(&["checkout", "-q", "-b", "feat"]);
    repo.write("src/feat.rs", "pub fn feature() {}\n");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "add feature"]);
    repo.git(&["checkout", "-q", "main"]);

    repo.write("README.md", "alpha\nbeta updated\ngamma\n");
    repo.write("src/extra.rs", "pub fn extra() {}\n");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "expand readme and extra"]);
    repo.git(&["tag", "v1.1"]);

    repo.git(&["config", "user.name", "Local Tester"]);
    repo.git(&["config", "user.email", "local@example.com"]);
    repo.git(&["remote", "add", "origin", "https://example.com/nanocell.git"]);
    repo.write("README.md", "alpha\nbeta updated\ngamma\ndelta\n");
    repo.write("untracked.txt", "new\n");

    let engine = make_engine();
    let vfs = repo.vfs();
    for args in HOST_PARITY_COMMANDS {
        assert_command_matches_host(&engine, &repo, &vfs, args).await;
    }
}

#[tokio::test]
async fn git_invalid_revision_and_non_repository_exit_codes_are_stable() {
    let repo = Repo::new("nanocell-git-e2e-errors-");
    repo.write("tracked", "x\n");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-q", "-m", "init"]);
    let engine = make_engine();

    // `git rev-parse --verify` uses 128 for an unknown revision, as host git does.
    let host = repo.host_git_output(&["rev-parse", "--verify", "refs/heads/no-such-branch"]);
    assert_eq!(host.status.code(), Some(128));
    let res = run_bash(
        &engine,
        &repo.vfs(),
        "git rev-parse --verify refs/heads/no-such-branch",
    )
    .await;
    assert_eq!(res.exit_code, 128, "stderr={}", res.stderr);
    assert!(res.stderr.contains("fatal:"), "stderr={}", res.stderr);

    // Running git outside a repository stays a normal fatal 128 rather than a panic.
    let empty = tempfile::tempdir().unwrap();
    let overlay = OverlayVfs::new(OverlayVfsOptions::new(empty.path())).unwrap();
    let mut mount_vfs = MountVfs::new(Box::new(SqliteVfs::in_memory().unwrap()));
    mount_vfs.mount("/work", Box::new(overlay)).unwrap();
    let empty_vfs: SharedVfs = Arc::new(Mutex::new(Box::new(mount_vfs)));
    let res = run_bash(&engine, &empty_vfs, "git status --short").await;
    assert_eq!(res.exit_code, 128, "stderr={}", res.stderr);
    assert!(
        res.stderr.contains("not a git repository"),
        "stderr={}",
        res.stderr
    );
}
