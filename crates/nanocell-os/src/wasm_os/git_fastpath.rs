// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Nanocell Labs

//! In-process read-only `git` fast-path operating directly on [`SharedVfs`].
//!
//! AI coding agents invoke read-only repository inspection commands (`git rev-parse`,
//! `git branch --show-current`, `git symbolic-ref`, `git status --porcelain` / `-s`) hundreds of
//! times per session. Servicing these queries directly in-process against [`SharedVfs`] bypasses
//! Linux micro-VM boot, 9P2000.L round-trips, and `kwemu` guest execution entirely while
//! maintaining strict byte-for-byte output parity with upstream `git`.
//!
//! ## Safety & Fallback Contract
//! Whenever a command, repository format, index version/extension, config option, environment
//! variable, or working-tree edge case falls outside the verified subset (e.g. index v4,
//! reftables, SHA-256 object format, submodules, worktree `.git` files, merge conflicts,
//! rename-detection candidates, `core.autocrlf`, `GIT_*` overrides, shell pipelines), this
//! module returns [`GitFastPathOutcome::FallbackToOs`] with zero side effects so the real guest
//! `git` binary executes it transparently.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::time::Instant;

use flate2::read::ZlibDecoder;
use nanocell_engine::SharedVfs;
use nanocell_vfs::{FileType, Vfs, VfsErrorCode, VfsResult, is_normalized_subpath_or_equal, normalize_path};

use crate::config::{OsCommand, OsExecOutput};

#[inline]
fn join_path(base: &str, child: &str) -> VfsResult<String> {
    nanocell_vfs::join_path(&[base, child])
}

const MAX_INDEX_BYTES: usize = 64 * 1024 * 1024;
const MAX_INDEX_ENTRIES: usize = 200_000;
const MAX_OBJECT_BYTES: usize = 16 * 1024 * 1024;
const MAX_PACK_DELTA_DEPTH: usize = 16;
const MAX_SYMREF_DEPTH: usize = 8;
const MAX_WORKTREE_ENTRIES: usize = 100_000;

/// Mapping between guest filesystem mount path and [`SharedVfs`] prefix.
#[derive(Debug, Clone, Copy)]
pub(crate) struct GitFastPathMount<'a> {
    pub mount_path: &'a str,
    pub vfs_base_prefix: &'a str,
}

impl Default for GitFastPathMount<'static> {
    fn default() -> Self {
        Self {
            mount_path: "/",
            vfs_base_prefix: "/",
        }
    }
}

/// Outcome of attempting to serve a read-only `git` invocation in-process.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) enum GitFastPathOutcome {
    Handled(OsExecOutput),
    FallbackToOs,
}

/// Attempt to execute an [`OsCommand`] via the in-process read-only `git` fast-path.
#[allow(dead_code)]
pub(crate) fn try_exec_git_command(
    vfs: &SharedVfs,
    command: &OsCommand,
    cwd: &str,
    env: &BTreeMap<String, String>,
    mount: GitFastPathMount<'_>,
) -> GitFastPathOutcome {
    match command {
        OsCommand::Argv(argv) => try_exec_git_argv(vfs, argv, cwd, env, mount),
        OsCommand::Shell(script) => try_exec_git_shell(vfs, script, cwd, env, mount),
        OsCommand::ShellWithArgs { script, args } if args.is_empty() => {
            try_exec_git_shell(vfs, script, cwd, env, mount)
        }
        OsCommand::ShellWithArgs { .. } => GitFastPathOutcome::FallbackToOs,
    }
}

/// Attempt to execute a simple shell command string via the in-process read-only `git` fast-path.
///
/// Any shell metacharacter (pipes, redirects, chains, subshells, variables, globs, env
/// assignments) immediately returns [`GitFastPathOutcome::FallbackToOs`].
pub(crate) fn try_exec_git_shell(
    vfs: &SharedVfs,
    script: &str,
    cwd: &str,
    env: &BTreeMap<String, String>,
    mount: GitFastPathMount<'_>,
) -> GitFastPathOutcome {
    let Some(argv) = parse_simple_shell_argv(script) else {
        return GitFastPathOutcome::FallbackToOs;
    };
    try_exec_git_argv(vfs, &argv, cwd, env, mount)
}

/// Attempt to execute an explicit `argv` slice via the in-process read-only `git` fast-path.
pub(crate) fn try_exec_git_argv(
    vfs: &SharedVfs,
    argv: &[String],
    cwd: &str,
    env: &BTreeMap<String, String>,
    mount: GitFastPathMount<'_>,
) -> GitFastPathOutcome {
    let started = Instant::now();
    if has_unsupported_git_env(env) {
        return GitFastPathOutcome::FallbackToOs;
    }
    let Some(parsed) = parse_git_invocation(argv) else {
        return GitFastPathOutcome::FallbackToOs;
    };

    let Ok(mut eff_guest_cwd) = normalize_path(cwd) else {
        return GitFastPathOutcome::FallbackToOs;
    };
    for dir in &parsed.chdir_args {
        if dir.is_empty() {
            continue;
        }
        let next = if dir.starts_with('/') {
            normalize_path(dir)
        } else {
            join_path(&eff_guest_cwd, dir)
        };
        let Ok(norm) = next else {
            return GitFastPathOutcome::FallbackToOs;
        };
        eff_guest_cwd = norm;
    }

    let Some(vfs_cwd) = guest_to_vfs_path(&eff_guest_cwd, mount) else {
        return GitFastPathOutcome::FallbackToOs;
    };
    let Ok(mount_root_norm) = normalize_path(mount.mount_path) else {
        return GitFastPathOutcome::FallbackToOs;
    };
    let Ok(vfs_base_norm) = normalize_path(mount.vfs_base_prefix) else {
        return GitFastPathOutcome::FallbackToOs;
    };

    let Ok(mut guard) = vfs.lock() else {
        return GitFastPathOutcome::FallbackToOs;
    };
    let vfs_ref: &mut dyn Vfs = &mut **guard;

    // Ensure the effective working directory actually exists and is a directory in SharedVfs.
    match vfs_ref.stat(&vfs_cwd) {
        Ok(st) if st.file_type == FileType::Dir => {}
        _ => return GitFastPathOutcome::FallbackToOs,
    }

    let repo = match discover_repo(vfs_ref, &vfs_cwd, &vfs_base_norm, &mount_root_norm) {
        RepoDiscovery::Found(r) => r,
        RepoDiscovery::NotARepo => {
            return GitFastPathOutcome::Handled(make_output(
                128,
                Vec::new(),
                b"fatal: not a git repository (or any of the parent directories): .git\n".to_vec(),
                started,
            ));
        }
        RepoDiscovery::Fallback => return GitFastPathOutcome::FallbackToOs,
    };

    let Some(guest_repo_root) = vfs_to_guest_path(&repo.root, mount) else {
        return GitFastPathOutcome::FallbackToOs;
    };

    match exec_parsed_command(vfs_ref, &repo, &vfs_cwd, &guest_repo_root, &parsed.cmd) {
        Ok(ExecResult {
            exit_code,
            stdout,
            stderr,
        }) => GitFastPathOutcome::Handled(make_output(exit_code, stdout, stderr, started)),
        Err(()) => GitFastPathOutcome::FallbackToOs,
    }
}

fn make_output(
    exit_code: i32,
    stdout_bytes: Vec<u8>,
    stderr_bytes: Vec<u8>,
    started: Instant,
) -> OsExecOutput {
    OsExecOutput {
        exit_code,
        signal: None,
        stdout_bytes,
        stderr_bytes,
        stdout_truncated: false,
        stderr_truncated: false,
        timed_out: false,
        aborted: false,
        duration_ms: started.elapsed().as_secs_f64() * 1000.0,
        network_blocked_count: 0,
        network_blocked_targets: Vec::new(),
    }
}

fn has_unsupported_git_env(env: &BTreeMap<String, String>) -> bool {
    env.keys().any(|k| {
        k.starts_with("GIT_")
            && !matches!(
                k.as_str(),
                "GIT_AUTHOR_NAME"
                    | "GIT_AUTHOR_EMAIL"
                    | "GIT_AUTHOR_DATE"
                    | "GIT_COMMITTER_NAME"
                    | "GIT_COMMITTER_EMAIL"
                    | "GIT_COMMITTER_DATE"
                    | "GIT_TERMINAL_PROMPT"
                    | "GIT_PAGER"
            )
    })
}

fn guest_to_vfs_path(guest_path: &str, mount: GitFastPathMount<'_>) -> Option<String> {
    let g = normalize_path(guest_path).ok()?;
    let m = normalize_path(mount.mount_path).ok()?;
    let base = normalize_path(mount.vfs_base_prefix).ok()?;
    if !is_normalized_subpath_or_equal(&g, &m) {
        return None;
    }
    let rel = if m == "/" {
        g.trim_start_matches('/')
    } else if g == m {
        ""
    } else {
        g[m.len()..].trim_start_matches('/')
    };
    if rel.is_empty() {
        Some(base)
    } else {
        join_path(&base, rel).ok()
    }
}

fn vfs_to_guest_path(vfs_path: &str, mount: GitFastPathMount<'_>) -> Option<String> {
    let v = normalize_path(vfs_path).ok()?;
    let m = normalize_path(mount.mount_path).ok()?;
    let base = normalize_path(mount.vfs_base_prefix).ok()?;
    if !is_normalized_subpath_or_equal(&v, &base) {
        return None;
    }
    let rel = if base == "/" {
        v.trim_start_matches('/')
    } else if v == base {
        ""
    } else {
        v[base.len()..].trim_start_matches('/')
    };
    if rel.is_empty() {
        Some(m)
    } else {
        join_path(&m, rel).ok()
    }
}

// ==================== Simple Shell & Git CLI Parsing ====================

fn parse_simple_shell_argv(script: &str) -> Option<Vec<String>> {
    let trimmed = script.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_token = false;

    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b' ' | b'\t' => {
                if in_token {
                    args.push(std::mem::take(&mut current));
                    in_token = false;
                }
                i += 1;
            }
            b'\'' => {
                in_token = true;
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != b'\'' {
                    i += 1;
                }
                if i >= bytes.len() {
                    return None; // Unterminated quote.
                }
                current.push_str(&trimmed[start..i]);
                i += 1;
            }
            b'"' => {
                in_token = true;
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    let ch = bytes[i];
                    if matches!(ch, b'$' | b'`' | b'\\' | b'\n' | b'\r') {
                        return None;
                    }
                    let ch_str = trimmed[i..].chars().next()?;
                    current.push(ch_str);
                    i += ch_str.len_utf8();
                }
                if i >= bytes.len() {
                    return None;
                }
                i += 1;
            }
            // Reject all shell metacharacters, globs, pipelines, redirects, env assignments, etc.
            b'|' | b'&' | b';' | b'<' | b'>' | b'`' | b'$' | b'(' | b')' | b'*' | b'?' | b'['
            | b']' | b'{' | b'}' | b'~' | b'\\' | b'\n' | b'\r' | b'#' => return None,
            _ => {
                in_token = true;
                let ch_str = trimmed[i..].chars().next()?;
                current.push(ch_str);
                i += ch_str.len_utf8();
            }
        }
    }
    if in_token {
        args.push(current);
    }
    if args.is_empty() {
        return None;
    }
    // Reject leading `FOO=bar git ...` env assignments.
    if args[0].contains('=') {
        return None;
    }
    Some(args)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedGitInvocation {
    chdir_args: Vec<String>,
    cmd: GitSubcommand,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GitSubcommand {
    RevParse(Vec<RevParseItem>),
    BranchShowCurrent,
    SymbolicRef { short: bool, quiet: bool },
    Status {
        porcelain: bool,
        untracked: UntrackedMode,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RevParseItem {
    ShowToplevel,
    IsInsideWorkTree,
    AbbrevRefHead,
    Head,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UntrackedMode {
    No,
    Normal,
    All,
}

fn parse_git_invocation(argv: &[String]) -> Option<ParsedGitInvocation> {
    let first = argv.first()?.as_str();
    let base = match first.rfind('/') {
        Some(idx) => &first[idx + 1..],
        None => first,
    };
    if base != "git" {
        return None;
    }

    let mut idx = 1usize;
    let mut chdir_args = Vec::new();
    while idx < argv.len() {
        let tok = argv[idx].as_str();
        if tok == "-C" {
            idx += 1;
            let dir = argv.get(idx)?.clone();
            chdir_args.push(dir);
            idx += 1;
        } else if let Some(rest) = tok.strip_prefix("-C") {
            if rest.is_empty() {
                return None;
            }
            chdir_args.push(rest.to_string());
            idx += 1;
        } else if tok == "--no-pager" {
            idx += 1;
        } else if tok.starts_with('-') {
            return None;
        } else {
            break;
        }
    }

    let sub = argv.get(idx)?.as_str();
    let rest = &argv[idx + 1..];

    let cmd = match sub {
        "rev-parse" => parse_rev_parse(rest)?,
        "branch" => {
            if rest.len() == 1 && rest[0] == "--show-current" {
                GitSubcommand::BranchShowCurrent
            } else {
                return None;
            }
        }
        "symbolic-ref" => parse_symbolic_ref(rest)?,
        "status" => parse_status(rest)?,
        _ => return None,
    };

    Some(ParsedGitInvocation { chdir_args, cmd })
}

fn parse_rev_parse(args: &[String]) -> Option<GitSubcommand> {
    if args.is_empty() {
        return None;
    }
    let mut items = Vec::with_capacity(args.len());
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--show-toplevel" => {
                items.push(RevParseItem::ShowToplevel);
                i += 1;
            }
            "--is-inside-work-tree" => {
                items.push(RevParseItem::IsInsideWorkTree);
                i += 1;
            }
            "--abbrev-ref" => {
                if args.get(i + 1).map(String::as_str) != Some("HEAD") {
                    return None;
                }
                items.push(RevParseItem::AbbrevRefHead);
                i += 2;
            }
            "HEAD" => {
                items.push(RevParseItem::Head);
                i += 1;
            }
            _ => return None,
        }
    }
    Some(GitSubcommand::RevParse(items))
}

fn parse_symbolic_ref(args: &[String]) -> Option<GitSubcommand> {
    let mut short = false;
    let mut quiet = false;
    let mut target: Option<&str> = None;
    for arg in args {
        match arg.as_str() {
            "--short" => short = true,
            "-q" | "--quiet" => quiet = true,
            "HEAD" if target.is_none() => target = Some("HEAD"),
            _ => return None,
        }
    }
    if target != Some("HEAD") {
        return None;
    }
    Some(GitSubcommand::SymbolicRef { short, quiet })
}

fn parse_status(args: &[String]) -> Option<GitSubcommand> {
    let mut porcelain = false;
    let mut short_flag = false;
    let mut untracked = UntrackedMode::Normal;
    for arg in args {
        match arg.as_str() {
            "--porcelain" | "--porcelain=v1" | "--porcelain=1" => porcelain = true,
            "-s" | "--short" => short_flag = true,
            "-u" | "-unormal" | "--untracked-files" | "--untracked-files=normal" => {
                untracked = UntrackedMode::Normal;
            }
            "-uall" | "--untracked-files=all" => {
                untracked = UntrackedMode::All;
            }
            "-uno" | "--untracked-files=no" => {
                untracked = UntrackedMode::No;
            }
            _ => return None,
        }
    }
    if !porcelain && !short_flag {
        return None;
    }
    Some(GitSubcommand::Status {
        porcelain,
        untracked,
    })
}

// ==================== Repository Discovery & Config Inspection ====================

struct GitRepo {
    root: String,
    git_dir: String,
    config: GitRepoConfig,
}

#[derive(Debug, Clone)]
struct GitRepoConfig {
    filemode: bool,
    status_relative_paths: bool,
    status_color_always: bool,
    has_submodules: bool,
    unsupported_status_config: bool,
}

impl Default for GitRepoConfig {
    fn default() -> Self {
        Self {
            filemode: true,
            status_relative_paths: true,
            status_color_always: false,
            has_submodules: false,
            unsupported_status_config: false,
        }
    }
}

enum RepoDiscovery {
    Found(GitRepo),
    NotARepo,
    Fallback,
}

fn discover_repo(
    vfs: &mut dyn Vfs,
    vfs_cwd: &str,
    vfs_base: &str,
    mount_root: &str,
) -> RepoDiscovery {
    // If cwd is inside a `.git` directory, let real git handle it.
    if vfs_cwd == "/.git"
        || vfs_cwd.ends_with("/.git")
        || vfs_cwd.contains("/.git/")
    {
        return RepoDiscovery::Fallback;
    }

    let mut cur = vfs_cwd.to_string();
    loop {
        let dot_git = match join_path(&cur, ".git") {
            Ok(p) => p,
            Err(_) => return RepoDiscovery::Fallback,
        };
        match vfs.lstat(&dot_git) {
            Ok(st) if st.file_type == FileType::Dir => {
                let head_path = match join_path(&dot_git, "HEAD") {
                    Ok(p) => p,
                    Err(_) => return RepoDiscovery::Fallback,
                };
                match vfs.lstat(&head_path) {
                    Ok(hst) if hst.file_type == FileType::File => {
                        let config = match parse_repo_config(vfs, &cur, &dot_git) {
                            Ok(c) => c,
                            Err(()) => return RepoDiscovery::Fallback,
                        };
                        return RepoDiscovery::Found(GitRepo {
                            root: cur,
                            git_dir: dot_git,
                            config,
                        });
                    }
                    _ => return RepoDiscovery::Fallback,
                }
            }
            Ok(_) => {
                // `.git` is a regular file or symlink (worktree / submodule gitlink).
                return RepoDiscovery::Fallback;
            }
            Err(e) if e.code == VfsErrorCode::Enoent => {}
            Err(_) => return RepoDiscovery::Fallback,
        }

        if cur == vfs_base || cur == "/" {
            break;
        }
        cur = match cur.rfind('/') {
            Some(0) | None => "/".to_string(),
            Some(idx) => cur[..idx].to_string(),
        };
    }

    // Only report "not a git repository" if we walked all the way to filesystem root `/`.
    // When mounted at a subdirectory (e.g. `/workspace`), an ancestor outside the VFS might hold `.git`.
    if mount_root == "/" && vfs_base == "/" {
        RepoDiscovery::NotARepo
    } else {
        RepoDiscovery::Fallback
    }
}

fn parse_repo_config(vfs: &mut dyn Vfs, repo_root: &str, git_dir: &str) -> Result<GitRepoConfig, ()> {
    let mut cfg = GitRepoConfig::default();

    // Check for worktree commondir or reftable directory.
    if vfs.exists(&join_path(git_dir, "commondir").map_err(|_| ())?)
        || vfs.exists(&join_path(git_dir, "reftable").map_err(|_| ())?)
    {
        return Err(());
    }

    // Check `.gitmodules` in repo root.
    if vfs.exists(&join_path(repo_root, ".gitmodules").map_err(|_| ())?) {
        cfg.has_submodules = true;
    }

    let config_path = join_path(git_dir, "config").map_err(|_| ())?;
    let bytes = match vfs.read_file(&config_path) {
        Ok(b) => b,
        Err(e) if e.code == VfsErrorCode::Enoent => return Ok(cfg),
        Err(_) => return Err(()),
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| ())?;

    let mut section = String::new();
    let mut format_version: u32 = 0;

    for raw_line in text.lines() {
        let line = strip_config_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let inner = &line[1..line.len() - 1];
            let sec_name = inner
                .split_ascii_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if sec_name == "submodule" {
                cfg.has_submodules = true;
            }
            if sec_name == "include" || sec_name == "includeif" {
                return Err(());
            }
            section = sec_name;
            continue;
        }
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let val = raw_val.trim().trim_matches('"').to_ascii_lowercase();

        match section.as_str() {
            "core" => match key.as_str() {
                "repositoryformatversion" => {
                    format_version = val.parse::<u32>().map_err(|_| ())?;
                    if format_version > 1 {
                        return Err(());
                    }
                }
                "bare" if parse_git_bool(&val) == Some(true) => return Err(()),
                "worktree" => return Err(()),
                "filemode" => {
                    if let Some(b) = parse_git_bool(&val) {
                        cfg.filemode = b;
                    } else {
                        return Err(());
                    }
                }
                "autocrlf" if val != "false" => cfg.unsupported_status_config = true,
                "eol" | "safecrlf" | "excludesfile" | "attributesfile" | "fsmonitor" => {
                    cfg.unsupported_status_config = true;
                }
                "sparsecheckout" | "splitindex" | "symlinks" => {
                    if key == "symlinks" {
                        if parse_git_bool(&val) == Some(false) {
                            cfg.unsupported_status_config = true;
                        }
                    } else if parse_git_bool(&val) == Some(true) {
                        cfg.unsupported_status_config = true;
                    }
                }
                "ignorecase" if parse_git_bool(&val) == Some(true) => {
                    // Case-insensitive matching differs from VFS exact-case paths.
                    cfg.unsupported_status_config = true;
                }
                "quotepath" if parse_git_bool(&val) == Some(false) => {
                    cfg.unsupported_status_config = true;
                }
                _ => {}
            },
            "extensions" => {
                // Reject sha256, reftable, worktreeconfig, partialclone, etc.
                match (key.as_str(), val.as_str()) {
                    ("objectformat", "sha1") | ("refstorage", "files") => {}
                    _ => return Err(()),
                }
            }
            "status" => match key.as_str() {
                "relativepaths" => {
                    if let Some(b) = parse_git_bool(&val) {
                        cfg.status_relative_paths = b;
                    } else {
                        cfg.unsupported_status_config = true;
                    }
                }
                "showuntrackedfiles" | "submodulesummary" | "renames" | "renamelimit" => {
                    cfg.unsupported_status_config = true;
                }
                _ => {}
            },
            "color" => {
                if (key == "status" || key == "ui") && val == "always" {
                    cfg.status_color_always = true;
                }
            }
            "diff" => {
                if key == "renames" || key == "submodule" {
                    cfg.unsupported_status_config = true;
                }
            }
            _ => {}
        }
    }

    if format_version > 1 {
        return Err(());
    }
    Ok(cfg)
}

fn strip_config_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' | ';' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_git_bool(val: &str) -> Option<bool> {
    match val {
        "true" | "yes" | "on" | "1" => Some(true),
        "false" | "no" | "off" | "0" | "" => Some(false),
        _ => None,
    }
}

// ==================== Command Execution ====================

struct ExecResult {
    exit_code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

#[derive(Debug, Clone)]
enum HeadRef {
    Symbolic { ref_name: String, oid: Option<[u8; 20]> },
    Detached([u8; 20]),
}

fn exec_parsed_command(
    vfs: &mut dyn Vfs,
    repo: &GitRepo,
    vfs_cwd: &str,
    guest_repo_root: &str,
    cmd: &GitSubcommand,
) -> Result<ExecResult, ()> {
    match cmd {
        GitSubcommand::RevParse(items) => {
            let mut out = String::new();
            let mut cached_head: Option<HeadRef> = None;
            for item in items {
                match item {
                    RevParseItem::ShowToplevel => {
                        out.push_str(guest_repo_root);
                        out.push('\n');
                    }
                    RevParseItem::IsInsideWorkTree => {
                        out.push_str("true\n");
                    }
                    RevParseItem::AbbrevRefHead => {
                        let head = match &cached_head {
                            Some(h) => h,
                            None => {
                                cached_head = Some(read_head(vfs, &repo.git_dir)?);
                                cached_head.as_ref().unwrap()
                            }
                        };
                        match head {
                            HeadRef::Symbolic {
                                ref_name,
                                oid: Some(_),
                            } => {
                                let short = ref_name
                                    .strip_prefix("refs/heads/")
                                    .ok_or(())?;
                                out.push_str(short);
                                out.push('\n');
                            }
                            HeadRef::Symbolic { oid: None, .. } => {
                                // Unborn HEAD: real git prints error and exits 128 -> fallback.
                                return Err(());
                            }
                            HeadRef::Detached(_) => {
                                out.push_str("HEAD\n");
                            }
                        }
                    }
                    RevParseItem::Head => {
                        let head = match &cached_head {
                            Some(h) => h,
                            None => {
                                cached_head = Some(read_head(vfs, &repo.git_dir)?);
                                cached_head.as_ref().unwrap()
                            }
                        };
                        let oid = match head {
                            HeadRef::Symbolic { oid: Some(oid), .. } => oid,
                            HeadRef::Detached(oid) => oid,
                            HeadRef::Symbolic { oid: None, .. } => return Err(()),
                        };
                        out.push_str(&oid_to_hex(oid));
                        out.push('\n');
                    }
                }
            }
            Ok(ExecResult {
                exit_code: 0,
                stdout: out.into_bytes(),
                stderr: Vec::new(),
            })
        }
        GitSubcommand::BranchShowCurrent => {
            let head = read_head(vfs, &repo.git_dir)?;
            let mut out = Vec::new();
            if let HeadRef::Symbolic { ref_name, .. } = head
                && let Some(branch) = ref_name.strip_prefix("refs/heads/")
            {
                out.extend_from_slice(branch.as_bytes());
                out.push(b'\n');
            }
            Ok(ExecResult {
                exit_code: 0,
                stdout: out,
                stderr: Vec::new(),
            })
        }
        GitSubcommand::SymbolicRef { short, quiet } => {
            let head = read_head(vfs, &repo.git_dir)?;
            match head {
                HeadRef::Symbolic { ref_name, .. } => {
                    let display = if *short {
                        ref_name
                            .strip_prefix("refs/heads/")
                            .or_else(|| ref_name.strip_prefix("refs/tags/"))
                            .or_else(|| ref_name.strip_prefix("refs/remotes/"))
                            .ok_or(())?
                    } else {
                        ref_name.as_str()
                    };
                    let mut out = display.as_bytes().to_vec();
                    out.push(b'\n');
                    Ok(ExecResult {
                        exit_code: 0,
                        stdout: out,
                        stderr: Vec::new(),
                    })
                }
                HeadRef::Detached(_) => {
                    if *quiet {
                        Ok(ExecResult {
                            exit_code: 1,
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                        })
                    } else {
                        // Delegate non-quiet localized error message to real git.
                        Err(())
                    }
                }
            }
        }
        GitSubcommand::Status {
            porcelain,
            untracked,
        } => exec_git_status(vfs, repo, vfs_cwd, *porcelain, *untracked),
    }
}

// ==================== Refs & Packed-Refs Resolution ====================

fn read_head(vfs: &mut dyn Vfs, git_dir: &str) -> Result<HeadRef, ()> {
    let head_path = join_path(git_dir, "HEAD").map_err(|_| ())?;
    let raw = vfs.read_file(&head_path).map_err(|_| ())?;
    let text = std::str::from_utf8(&raw).map_err(|_| ())?.trim();
    if let Some(target) = text.strip_prefix("ref:") {
        let ref_name = target.trim().to_string();
        if ref_name.is_empty() || ref_name.contains("..") {
            return Err(());
        }
        let oid = resolve_ref(vfs, git_dir, &ref_name, 0)?;
        Ok(HeadRef::Symbolic { ref_name, oid })
    } else if let Some(oid) = parse_hex_oid(text) {
        Ok(HeadRef::Detached(oid))
    } else {
        Err(())
    }
}

fn resolve_ref(
    vfs: &mut dyn Vfs,
    git_dir: &str,
    ref_name: &str,
    depth: usize,
) -> Result<Option<[u8; 20]>, ()> {
    if depth >= MAX_SYMREF_DEPTH {
        return Err(());
    }
    let loose_path = join_path(git_dir, ref_name).map_err(|_| ())?;
    match vfs.read_file(&loose_path) {
        Ok(bytes) => {
            let text = std::str::from_utf8(&bytes).map_err(|_| ())?.trim();
            if let Some(target) = text.strip_prefix("ref:") {
                let next = target.trim();
                if next.is_empty() || next.contains("..") {
                    return Err(());
                }
                return resolve_ref(vfs, git_dir, next, depth + 1);
            }
            let oid = parse_hex_oid(text).ok_or(())?;
            return Ok(Some(oid));
        }
        Err(e) if e.code == VfsErrorCode::Enoent => {}
        Err(_) => return Err(()),
    }

    // Check `.git/packed-refs`.
    let packed_path = join_path(git_dir, "packed-refs").map_err(|_| ())?;
    let bytes = match vfs.read_file(&packed_path) {
        Ok(b) => b,
        Err(e) if e.code == VfsErrorCode::Enoent => return Ok(None),
        Err(_) => return Err(()),
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| ())?;
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
            continue;
        }
        let Some((hex, name)) = line.split_once(' ') else {
            continue;
        };
        if name == ref_name {
            let oid = parse_hex_oid(hex).ok_or(())?;
            return Ok(Some(oid));
        }
    }
    Ok(None)
}

fn parse_hex_oid(hex: &str) -> Option<[u8; 20]> {
    if hex.len() != 40 {
        return None;
    }
    let mut out = [0u8; 20];
    let bytes = hex.as_bytes();
    for i in 0..20 {
        let hi = hex_nibble(bytes[2 * i])?;
        let lo = hex_nibble(bytes[2 * i + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn oid_to_hex(oid: &[u8; 20]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(40);
    for &b in oid {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

// ==================== Pure-Rust FIPS 180-4 SHA-1 ====================

struct Sha1 {
    state: [u32; 5],
    block: [u8; 64],
    block_len: usize,
    total_len: u64,
}

impl Sha1 {
    fn new() -> Self {
        Self {
            state: [
                0x6745_2301,
                0xefcd_ab89,
                0x98ba_dcfe,
                0x1032_5476,
                0xc3d2_e1f0,
            ],
            block: [0u8; 64],
            block_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.block_len > 0 {
            let need = 64 - self.block_len;
            let take = need.min(data.len());
            self.block[self.block_len..self.block_len + take].copy_from_slice(&data[..take]);
            self.block_len += take;
            data = &data[take..];
            if self.block_len == 64 {
                let blk = self.block;
                self.compress(&blk);
                self.block_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut blk = [0u8; 64];
            blk.copy_from_slice(&data[..64]);
            self.compress(&blk);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.block[..data.len()].copy_from_slice(data);
            self.block_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 20] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.update(&[0x80]);
        if self.block_len > 56 {
            self.block[self.block_len..64].fill(0);
            let blk = self.block;
            self.compress(&blk);
            self.block_len = 0;
        }
        self.block[self.block_len..56].fill(0);
        self.block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.block;
        self.compress(&blk);

        let mut digest = [0u8; 20];
        for (i, word) in self.state.iter().enumerate() {
            digest[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        digest
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = self.state;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc_u32),
                _ => (b ^ c ^ d, 0xca62_c1d6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
    }
}

fn git_blob_oid(content: &[u8]) -> [u8; 20] {
    let header = format!("blob {}\0", content.len());
    let mut h = Sha1::new();
    h.update(header.as_bytes());
    h.update(content);
    h.finalize()
}

// ==================== Git Object Store (Loose + Packfile v2) ====================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GitObjectKind {
    Commit,
    Tree,
    Blob,
    Tag,
}

struct PackFileCache {
    loaded: bool,
    packs: Vec<(Vec<u8>, Vec<u8>)>, // (idx_bytes, pack_bytes)
}

impl PackFileCache {
    fn new() -> Self {
        Self {
            loaded: false,
            packs: Vec::new(),
        }
    }

    fn ensure_loaded(&mut self, vfs: &mut dyn Vfs, git_dir: &str) -> Result<(), ()> {
        if self.loaded {
            return Ok(());
        }
        self.loaded = true;
        let pack_dir = join_path(git_dir, "objects/pack").map_err(|_| ())?;
        let entries = match vfs.readdir(&pack_dir) {
            Ok(e) => e,
            Err(e) if e.code == VfsErrorCode::Enoent => return Ok(()),
            Err(_) => return Err(()),
        };
        for ent in entries {
            if let Some(stem) = ent.name.strip_suffix(".idx") {
                let idx_path = join_path(&pack_dir, &ent.name).map_err(|_| ())?;
                let pack_path = join_path(&pack_dir, &format!("{stem}.pack")).map_err(|_| ())?;
                let idx_bytes = vfs.read_file(&idx_path).map_err(|_| ())?;
                let pack_bytes = vfs.read_file(&pack_path).map_err(|_| ())?;
                if idx_bytes.len() < 8 + 256 * 4 + 40
                    || &idx_bytes[0..4] != b"\xfftOc"
                    || u32::from_be_bytes([idx_bytes[4], idx_bytes[5], idx_bytes[6], idx_bytes[7]])
                        != 2
                    || pack_bytes.len() < 32
                    || &pack_bytes[0..4] != b"PACK"
                {
                    return Err(());
                }
                self.packs.push((idx_bytes, pack_bytes));
            }
        }
        Ok(())
    }

    fn read_object(
        &mut self,
        vfs: &mut dyn Vfs,
        git_dir: &str,
        oid: &[u8; 20],
    ) -> Result<(GitObjectKind, Vec<u8>), ()> {
        // Fast path: loose object `.git/objects/<xx>/<yyyy...>`.
        let hex = oid_to_hex(oid);
        let loose_rel = format!("objects/{}/{}", &hex[..2], &hex[2..]);
        let loose_path = join_path(git_dir, &loose_rel).map_err(|_| ())?;
        match vfs.read_file(&loose_path) {
            Ok(compressed) => return decode_loose_object(&compressed),
            Err(e) if e.code == VfsErrorCode::Enoent => {}
            Err(_) => return Err(()),
        }

        // Packfile path (`.git/objects/pack/*.idx` v2 + `.pack`).
        self.ensure_loaded(vfs, git_dir)?;
        for pack_idx in 0..self.packs.len() {
            if let Some(off) = find_oid_in_idx_v2(&self.packs[pack_idx].0, oid)? {
                return self.read_pack_entry_at(pack_idx, off, 0);
            }
        }
        Err(())
    }

    fn read_pack_entry_at(
        &self,
        pack_idx: usize,
        offset: usize,
        depth: usize,
    ) -> Result<(GitObjectKind, Vec<u8>), ()> {
        if depth > MAX_PACK_DELTA_DEPTH {
            return Err(());
        }
        let (idx_bytes, pack) = &self.packs[pack_idx];
        if offset >= pack.len() {
            return Err(());
        }
        let mut pos = offset;
        let first = *pack.get(pos).ok_or(())?;
        pos += 1;
        let obj_type = (first >> 4) & 0x07;
        let mut size: usize = (first & 0x0f) as usize;
        let mut shift = 4u32;
        let mut cur = first;
        while (cur & 0x80) != 0 {
            cur = *pack.get(pos).ok_or(())?;
            pos += 1;
            if shift >= 28 {
                return Err(());
            }
            size |= ((cur & 0x7f) as usize) << shift;
            shift += 7;
        }
        if size > MAX_OBJECT_BYTES {
            return Err(());
        }

        match obj_type {
            1..=4 => {
                let kind = match obj_type {
                    1 => GitObjectKind::Commit,
                    2 => GitObjectKind::Tree,
                    3 => GitObjectKind::Blob,
                    4 => GitObjectKind::Tag,
                    _ => unreachable!(),
                };
                let data = zlib_decompress_bounded(&pack[pos..], size)?;
                Ok((kind, data))
            }
            6 => {
                // OBJ_OFS_DELTA
                let mut b = *pack.get(pos).ok_or(())?;
                pos += 1;
                let mut back_off: usize = (b & 0x7f) as usize;
                while (b & 0x80) != 0 {
                    b = *pack.get(pos).ok_or(())?;
                    pos += 1;
                    back_off = back_off
                        .checked_add(1)
                        .and_then(|v| v.checked_shl(7))
                        .map(|v| v | ((b & 0x7f) as usize))
                        .ok_or(())?;
                }
                let base_offset = offset.checked_sub(back_off).ok_or(())?;
                let delta = zlib_decompress_bounded(&pack[pos..], size)?;
                let (base_kind, base_data) =
                    self.read_pack_entry_at(pack_idx, base_offset, depth + 1)?;
                let patched = apply_git_delta(&base_data, &delta)?;
                Ok((base_kind, patched))
            }
            7 => {
                // OBJ_REF_DELTA
                let base_oid_slice = pack.get(pos..pos + 20).ok_or(())?;
                let mut base_oid = [0u8; 20];
                base_oid.copy_from_slice(base_oid_slice);
                pos += 20;
                let delta = zlib_decompress_bounded(&pack[pos..], size)?;
                let base_offset = find_oid_in_idx_v2(idx_bytes, &base_oid)?.ok_or(())?;
                let (base_kind, base_data) =
                    self.read_pack_entry_at(pack_idx, base_offset, depth + 1)?;
                let patched = apply_git_delta(&base_data, &delta)?;
                Ok((base_kind, patched))
            }
            _ => Err(()),
        }
    }
}

fn decode_loose_object(compressed: &[u8]) -> Result<(GitObjectKind, Vec<u8>), ()> {
    let mut decoder = ZlibDecoder::new(compressed).take((MAX_OBJECT_BYTES + 64) as u64);
    let mut raw = Vec::new();
    decoder.read_to_end(&mut raw).map_err(|_| ())?;
    if raw.len() > MAX_OBJECT_BYTES + 64 {
        return Err(());
    }
    let nul = raw.iter().position(|&b| b == 0).ok_or(())?;
    let header = std::str::from_utf8(&raw[..nul]).map_err(|_| ())?;
    let (kind_str, size_str) = header.split_once(' ').ok_or(())?;
    let declared_size: usize = size_str.parse().map_err(|_| ())?;
    let body = raw[nul + 1..].to_vec();
    if body.len() != declared_size {
        return Err(());
    }
    let kind = match kind_str {
        "commit" => GitObjectKind::Commit,
        "tree" => GitObjectKind::Tree,
        "blob" => GitObjectKind::Blob,
        "tag" => GitObjectKind::Tag,
        _ => return Err(()),
    };
    Ok((kind, body))
}

fn zlib_decompress_bounded(input: &[u8], expected_size: usize) -> Result<Vec<u8>, ()> {
    let mut decoder = ZlibDecoder::new(input).take((expected_size as u64) + 1);
    let mut out = Vec::with_capacity(expected_size.min(64 * 1024));
    decoder.read_to_end(&mut out).map_err(|_| ())?;
    if out.len() != expected_size {
        return Err(());
    }
    Ok(out)
}

fn find_oid_in_idx_v2(idx: &[u8], oid: &[u8; 20]) -> Result<Option<usize>, ()> {
    let fanout_base = 8usize;
    let first_byte = oid[0] as usize;
    let lo = if first_byte == 0 {
        0usize
    } else {
        read_be_u32(idx, fanout_base + (first_byte - 1) * 4)? as usize
    };
    let hi = read_be_u32(idx, fanout_base + first_byte * 4)? as usize;
    let total = read_be_u32(idx, fanout_base + 255 * 4)? as usize;
    if lo > hi || hi > total {
        return Err(());
    }

    let names_base = fanout_base + 256 * 4;
    let crc_base = names_base.checked_add(total.checked_mul(20).ok_or(())?).ok_or(())?;
    let off32_base = crc_base.checked_add(total.checked_mul(4).ok_or(())?).ok_or(())?;
    let off64_base = off32_base.checked_add(total.checked_mul(4).ok_or(())?).ok_or(())?;
    if off64_base > idx.len() {
        return Err(());
    }

    let mut left = lo;
    let mut right = hi;
    while left < right {
        let mid = left + (right - left) / 2;
        let start = names_base + mid * 20;
        let entry = idx.get(start..start + 20).ok_or(())?;
        match entry.cmp(oid.as_slice()) {
            std::cmp::Ordering::Equal => {
                let raw_off = read_be_u32(idx, off32_base + mid * 4)?;
                let offset = if (raw_off & 0x8000_0000) == 0 {
                    raw_off as usize
                } else {
                    let large_idx = (raw_off & 0x7fff_ffff) as usize;
                    let off64_pos = off64_base
                        .checked_add(large_idx.checked_mul(8).ok_or(())?)
                        .ok_or(())?;
                    let b = idx.get(off64_pos..off64_pos + 8).ok_or(())?;
                    let v = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                    usize::try_from(v).map_err(|_| ())?
                };
                return Ok(Some(offset));
            }
            std::cmp::Ordering::Less => left = mid + 1,
            std::cmp::Ordering::Greater => right = mid,
        }
    }
    Ok(None)
}

fn apply_git_delta(base: &[u8], delta: &[u8]) -> Result<Vec<u8>, ()> {
    let mut pos = 0usize;
    let base_len = read_delta_varint(delta, &mut pos)?;
    if base_len != base.len() {
        return Err(());
    }
    let result_len = read_delta_varint(delta, &mut pos)?;
    if result_len > MAX_OBJECT_BYTES {
        return Err(());
    }
    let mut out = Vec::with_capacity(result_len);
    while pos < delta.len() {
        let cmd = delta[pos];
        pos += 1;
        if (cmd & 0x80) != 0 {
            let mut cp_off = 0usize;
            let mut cp_size = 0usize;
            if (cmd & 0x01) != 0 {
                cp_off |= *delta.get(pos).ok_or(())? as usize;
                pos += 1;
            }
            if (cmd & 0x02) != 0 {
                cp_off |= (*delta.get(pos).ok_or(())? as usize) << 8;
                pos += 1;
            }
            if (cmd & 0x04) != 0 {
                cp_off |= (*delta.get(pos).ok_or(())? as usize) << 16;
                pos += 1;
            }
            if (cmd & 0x08) != 0 {
                cp_off |= (*delta.get(pos).ok_or(())? as usize) << 24;
                pos += 1;
            }
            if (cmd & 0x10) != 0 {
                cp_size |= *delta.get(pos).ok_or(())? as usize;
                pos += 1;
            }
            if (cmd & 0x20) != 0 {
                cp_size |= (*delta.get(pos).ok_or(())? as usize) << 8;
                pos += 1;
            }
            if (cmd & 0x40) != 0 {
                cp_size |= (*delta.get(pos).ok_or(())? as usize) << 16;
                pos += 1;
            }
            if cp_size == 0 {
                cp_size = 0x10000;
            }
            let slice = base.get(cp_off..cp_off.checked_add(cp_size).ok_or(())?).ok_or(())?;
            out.extend_from_slice(slice);
        } else if cmd != 0 {
            let n = cmd as usize;
            let slice = delta.get(pos..pos + n).ok_or(())?;
            out.extend_from_slice(slice);
            pos += n;
        } else {
            return Err(());
        }
    }
    if out.len() != result_len {
        return Err(());
    }
    Ok(out)
}

fn read_delta_varint(buf: &[u8], pos: &mut usize) -> Result<usize, ()> {
    let mut val = 0usize;
    let mut shift = 0u32;
    loop {
        let b = *buf.get(*pos).ok_or(())?;
        *pos += 1;
        if shift >= 28 {
            return Err(());
        }
        val |= ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TreeEntry {
    mode: u32,
    oid: [u8; 20],
}

fn load_commit_tree(
    vfs: &mut dyn Vfs,
    git_dir: &str,
    commit_oid: &[u8; 20],
) -> Result<BTreeMap<String, TreeEntry>, ()> {
    let mut packs = PackFileCache::new();
    let (kind, body) = packs.read_object(vfs, git_dir, commit_oid)?;
    if kind != GitObjectKind::Commit {
        return Err(());
    }
    let text = std::str::from_utf8(&body).map_err(|_| ())?;
    let tree_line = text
        .lines()
        .find_map(|l| l.strip_prefix("tree "))
        .ok_or(())?;
    let tree_oid = parse_hex_oid(tree_line.trim()).ok_or(())?;

    let mut flat = BTreeMap::new();
    load_tree_recursive(vfs, git_dir, &mut packs, &tree_oid, "", &mut flat)?;
    Ok(flat)
}

fn load_tree_recursive(
    vfs: &mut dyn Vfs,
    git_dir: &str,
    packs: &mut PackFileCache,
    tree_oid: &[u8; 20],
    prefix: &str,
    out: &mut BTreeMap<String, TreeEntry>,
) -> Result<(), ()> {
    let (kind, body) = packs.read_object(vfs, git_dir, tree_oid)?;
    if kind != GitObjectKind::Tree {
        return Err(());
    }
    let mut pos = 0usize;
    while pos < body.len() {
        let space = body[pos..].iter().position(|&b| b == b' ').ok_or(())? + pos;
        let mode_str = std::str::from_utf8(&body[pos..space]).map_err(|_| ())?;
        let mode = u32::from_str_radix(mode_str, 8).map_err(|_| ())?;
        let nul = body[space + 1..]
            .iter()
            .position(|&b| b == 0)
            .ok_or(())?
            + space
            + 1;
        let name = std::str::from_utf8(&body[space + 1..nul]).map_err(|_| ())?;
        if !is_safe_unquoted_git_path(name) {
            return Err(());
        }
        let oid_start = nul + 1;
        let oid_slice = body.get(oid_start..oid_start + 20).ok_or(())?;
        let mut oid = [0u8; 20];
        oid.copy_from_slice(oid_slice);
        pos = oid_start + 20;

        let rel_path = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };

        match mode {
            0o40000 => {
                load_tree_recursive(vfs, git_dir, packs, &oid, &rel_path, out)?;
            }
            0o100644 | 0o100755 | 0o120000 => {
                if out.len() >= MAX_INDEX_ENTRIES {
                    return Err(());
                }
                out.insert(rel_path, TreeEntry { mode, oid });
            }
            // Submodule (0o160000) or unknown mode -> fallback.
            _ => return Err(()),
        }
    }
    Ok(())
}

// ==================== Git Index (v2 / v3) Parser ====================

#[derive(Debug, Clone)]
struct IndexEntry {
    mode: u32,
    file_size: u32,
    oid: [u8; 20],
}

fn read_index(vfs: &mut dyn Vfs, git_dir: &str) -> Result<BTreeMap<String, IndexEntry>, ()> {
    let index_path = join_path(git_dir, "index").map_err(|_| ())?;
    let bytes = match vfs.read_file(&index_path) {
        Ok(b) => b,
        Err(e) if e.code == VfsErrorCode::Enoent => return Ok(BTreeMap::new()),
        Err(_) => return Err(()),
    };
    parse_index_v2_v3(&bytes)
}

fn parse_index_v2_v3(bytes: &[u8]) -> Result<BTreeMap<String, IndexEntry>, ()> {
    if bytes.len() < 12 + 20 || bytes.len() > MAX_INDEX_BYTES {
        return Err(());
    }
    if &bytes[0..4] != b"DIRC" {
        return Err(());
    }
    let version = read_be_u32(bytes, 4)?;
    if version != 2 && version != 3 {
        // Index v4 (path prefix compression) or unknown -> clean fallback.
        return Err(());
    }
    let count = read_be_u32(bytes, 8)? as usize;
    if count > MAX_INDEX_ENTRIES {
        return Err(());
    }

    // Verify trailing 20-byte SHA-1 checksum of the index file.
    let body_end = bytes.len() - 20;
    let mut sha = Sha1::new();
    sha.update(&bytes[..body_end]);
    let computed = sha.finalize();
    if computed.as_slice() != &bytes[body_end..] {
        return Err(());
    }

    let mut pos = 12usize;
    let mut entries = BTreeMap::new();
    for _ in 0..count {
        let entry_start = pos;
        if pos + 62 > body_end {
            return Err(());
        }
        let mode = read_be_u32(bytes, pos + 24)?;
        let file_size = read_be_u32(bytes, pos + 36)?;
        let mut oid = [0u8; 20];
        oid.copy_from_slice(&bytes[pos + 40..pos + 60]);
        let flags = read_be_u16(bytes, pos + 60)?;
        pos += 62;

        let assume_valid = (flags & 0x8000) != 0;
        let extended = (flags & 0x4000) != 0;
        let stage = (flags >> 12) & 0x03;
        let name_len = (flags & 0x0fff) as usize;

        if assume_valid || stage != 0 {
            return Err(());
        }
        if !matches!(mode, 0o100644 | 0o100755 | 0o120000) {
            // Submodule (0o160000) or non-standard mode -> fallback.
            return Err(());
        }

        if extended {
            if version < 3 || pos + 2 > body_end {
                return Err(());
            }
            let ext_flags = read_be_u16(bytes, pos)?;
            pos += 2;
            // Reject skip-worktree (0x4000), intent-to-add (0x2000), or any unknown ext flag.
            if ext_flags != 0 {
                return Err(());
            }
        }

        let nul_rel = bytes[pos..body_end].iter().position(|&b| b == 0).ok_or(())?;
        if name_len < 0x0fff && nul_rel != name_len {
            return Err(());
        }
        let path = std::str::from_utf8(&bytes[pos..pos + nul_rel]).map_err(|_| ())?;
        if path.is_empty() || !is_safe_unquoted_git_path(path) {
            return Err(());
        }
        let path_owned = path.to_string();

        // Advance past NUL + 8-byte alignment padding (1..=8 NUL bytes).
        let unpadded = (pos + nul_rel) - entry_start;
        let padded = ((unpadded + 8) / 8) * 8;
        pos = entry_start + padded;
        if pos > body_end {
            return Err(());
        }

        entries.insert(
            path_owned,
            IndexEntry {
                mode,
                file_size,
                oid,
            },
        );
    }

    // Validate trailing extensions before the 20-byte checksum.
    while pos < body_end {
        if pos + 8 > body_end {
            return Err(());
        }
        let sig = &bytes[pos..pos + 4];
        let ext_len = read_be_u32(bytes, pos + 4)? as usize;
        pos += 8;
        if pos.checked_add(ext_len).is_none_or(|e| e > body_end) {
            return Err(());
        }
        // Only skip well-known read-only cache extensions; reject mandatory/split/sparse/fsmonitor.
        match sig {
            b"TREE" | b"REUC" | b"UNTR" | b"EOIE" | b"IEOT" => {}
            _ => return Err(()),
        }
        pos += ext_len;
    }

    Ok(entries)
}

#[inline]
fn read_be_u32(buf: &[u8], off: usize) -> Result<u32, ()> {
    let b = buf.get(off..off + 4).ok_or(())?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline]
fn read_be_u16(buf: &[u8], off: usize) -> Result<u16, ()> {
    let b = buf.get(off..off + 2).ok_or(())?;
    Ok(u16::from_be_bytes([b[0], b[1]]))
}

/// Only handle paths that never need C-style quoting (`core.quotepath`), guaranteeing
/// identical output across locales and git versions.
fn is_safe_unquoted_git_path(path: &str) -> bool {
    path.bytes()
        .all(|b| (0x20..0x7f).contains(&b) && b != b'"' && b != b'\\')
}

// ==================== .gitignore Rule Matcher ====================

#[derive(Debug, Clone)]
struct IgnoreRule {
    /// Base directory relative to repo root (`""` for root `.gitignore` / `.git/info/exclude`).
    base_dir: String,
    pattern: String,
    negated: bool,
    dir_only: bool,
    anchored: bool,
}

fn parse_gitignore_lines(base_dir: &str, text: &str) -> Vec<IgnoreRule> {
    let mut rules = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let line = trim_unescaped_trailing_spaces(line);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (negated, rest) = if let Some(r) = line.strip_prefix('!') {
            (true, r)
        } else {
            (false, line)
        };
        if rest.is_empty() {
            continue;
        }
        let mut pat = unescape_gitignore_leading(rest);
        let dir_only = if pat.ends_with('/') {
            pat.pop();
            true
        } else {
            false
        };
        if pat.is_empty() {
            continue;
        }
        let anchored = if let Some(stripped) = pat.strip_prefix('/') {
            pat = stripped.to_string();
            true
        } else {
            pat.contains('/')
        };
        if pat.is_empty() {
            continue;
        }
        rules.push(IgnoreRule {
            base_dir: base_dir.to_string(),
            pattern: pat,
            negated,
            dir_only,
            anchored,
        });
    }
    rules
}

fn trim_unescaped_trailing_spaces(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1] == b' ' {
        let mut backslashes = 0usize;
        let mut k = end - 1;
        while k > 0 && bytes[k - 1] == b'\\' {
            backslashes += 1;
            k -= 1;
        }
        if backslashes % 2 == 1 {
            break;
        }
        end -= 1;
    }
    &s[..end]
}

fn unescape_gitignore_leading(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                if matches!(next, '#' | '!' | ' ') {
                    out.push(next);
                } else {
                    out.push('\\');
                    out.push(next);
                }
            } else {
                out.push('\\');
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn is_ignored(rules: &[IgnoreRule], rel_path: &str, is_dir: bool) -> bool {
    let mut ignored = false;
    for rule in rules {
        if rule.dir_only && !is_dir {
            continue;
        }
        let sub_path = if rule.base_dir.is_empty() {
            rel_path
        } else if let Some(rest) = rel_path.strip_prefix(&rule.base_dir) {
            match rest.strip_prefix('/') {
                Some(r) => r,
                None => continue,
            }
        } else {
            continue;
        };
        let matched = if rule.anchored {
            git_wildmatch(&rule.pattern, sub_path)
        } else {
            let basename = match sub_path.rfind('/') {
                Some(idx) => &sub_path[idx + 1..],
                None => sub_path,
            };
            git_wildmatch(&rule.pattern, basename)
        };
        if matched {
            ignored = !rule.negated;
        }
    }
    ignored
}

/// Git-compatible pathspec wildmatch supporting `*`, `?`, `[...]` classes, and `**` segments.
fn git_wildmatch(pattern: &str, text: &str) -> bool {
    let pat_segs: Vec<&str> = pattern.split('/').collect();
    let txt_segs: Vec<&str> = text.split('/').collect();
    match_segments(&pat_segs, &txt_segs)
}

fn match_segments(pat: &[&str], txt: &[&str]) -> bool {
    if pat.is_empty() {
        return txt.is_empty();
    }
    if pat[0] == "**" {
        // `**` matches 0 or more path segments.
        if match_segments(&pat[1..], txt) {
            return true;
        }
        if !txt.is_empty() {
            return match_segments(pat, &txt[1..]);
        }
        return false;
    }
    if txt.is_empty() {
        return false;
    }
    if match_single_segment(pat[0].as_bytes(), txt[0].as_bytes()) {
        match_segments(&pat[1..], &txt[1..])
    } else {
        false
    }
}

fn match_single_segment(pat: &[u8], txt: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < txt.len() {
        if pi < pat.len() && pat[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if pi < pat.len() && pat[pi] == b'?' {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'\\' && pi + 1 < pat.len() {
            if pat[pi + 1] == txt[ti] {
                pi += 2;
                ti += 1;
            } else if let Some(sp) = star_pi {
                pi = sp + 1;
                star_ti += 1;
                ti = star_ti;
            } else {
                return false;
            }
        } else if pi < pat.len() && pat[pi] == b'[' {
            if let Some((matched, next_pi)) = match_char_class(pat, pi, txt[ti]) {
                if matched {
                    pi = next_pi;
                    ti += 1;
                } else if let Some(sp) = star_pi {
                    pi = sp + 1;
                    star_ti += 1;
                    ti = star_ti;
                } else {
                    return false;
                }
            } else if pat[pi] == txt[ti] {
                pi += 1;
                ti += 1;
            } else if let Some(sp) = star_pi {
                pi = sp + 1;
                star_ti += 1;
                ti = star_ti;
            } else {
                return false;
            }
        } else if pi < pat.len() && pat[pi] == txt[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

fn match_char_class(pat: &[u8], start: usize, ch: u8) -> Option<(bool, usize)> {
    let mut i = start + 1;
    if i >= pat.len() {
        return None;
    }
    let negated = if pat[i] == b'!' || pat[i] == b'^' {
        i += 1;
        true
    } else {
        false
    };
    let mut matched = false;
    let first_idx = i;
    while i < pat.len() {
        if pat[i] == b']' && i > first_idx {
            return Some((if negated { !matched } else { matched }, i + 1));
        }
        let c = pat[i];
        if i + 2 < pat.len() && pat[i + 1] == b'-' && pat[i + 2] != b']' {
            let end_c = pat[i + 2];
            if c <= ch && ch <= end_c {
                matched = true;
            }
            i += 3;
        } else {
            if c == ch {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

// ==================== `git status --porcelain` / `-s` ====================

fn exec_git_status(
    vfs: &mut dyn Vfs,
    repo: &GitRepo,
    vfs_cwd: &str,
    porcelain: bool,
    untracked_mode: UntrackedMode,
) -> Result<ExecResult, ()> {
    if repo.config.has_submodules
        || repo.config.unsupported_status_config
        || (!porcelain && repo.config.status_color_always)
    {
        return Err(());
    }

    // Delegate active merge / rebase / cherry-pick / revert / bisect states to real git.
    for state_file in [
        "MERGE_HEAD",
        "REBASE_HEAD",
        "CHERRY_PICK_HEAD",
        "REVERT_HEAD",
        "BISECT_LOG",
        "rebase-merge",
        "rebase-apply",
    ] {
        if vfs.exists(&join_path(&repo.git_dir, state_file).map_err(|_| ())?) {
            return Err(());
        }
    }

    let head = read_head(vfs, &repo.git_dir)?;
    let head_tree = match &head {
        HeadRef::Symbolic { oid: Some(oid), .. } | HeadRef::Detached(oid) => {
            load_commit_tree(vfs, &repo.git_dir, oid)?
        }
        HeadRef::Symbolic { oid: None, .. } => BTreeMap::new(),
    };
    let index = read_index(vfs, &repo.git_dir)?;

    // 1. Compare HEAD vs Index (X) and Index vs Working Tree (Y).
    let mut staged_adds = 0usize;
    let mut staged_deletes = 0usize;
    let mut status_entries: BTreeMap<String, (char, char)> = BTreeMap::new();

    // Paths deleted from index (present in HEAD, absent from index).
    for head_path in head_tree.keys() {
        if !index.contains_key(head_path) {
            staged_deletes += 1;
            status_entries.insert(head_path.clone(), ('D', ' '));
        }
    }

    // Paths present in index.
    for (rel_path, idx_entry) in &index {
        let x = match head_tree.get(rel_path) {
            None => {
                staged_adds += 1;
                'A'
            }
            Some(head_entry) => {
                if is_symlink_mode(head_entry.mode) != is_symlink_mode(idx_entry.mode) {
                    'T'
                } else if head_entry.oid != idx_entry.oid || head_entry.mode != idx_entry.mode {
                    'M'
                } else {
                    ' '
                }
            }
        };

        let y = compare_index_entry_to_worktree(vfs, &repo.root, rel_path, idx_entry, repo.config.filemode)?;
        if x != ' ' || y != ' ' {
            status_entries.insert(rel_path.clone(), (x, y));
        }
    }

    // Real git runs index rename detection whenever there is both a staged D and a staged A.
    if staged_adds > 0 && staged_deletes > 0 {
        return Err(());
    }

    // 2. Discover untracked files (respecting `.git/info/exclude` and `.gitignore` hierarchy).
    let mut untracked_entries: BTreeSet<String> = BTreeSet::new();
    if untracked_mode != UntrackedMode::No {
        let tracked_dirs = build_tracked_dir_set(&index);
        let mut base_rules = Vec::new();
        let exclude_path = join_path(&repo.git_dir, "info/exclude").map_err(|_| ())?;
        if let Ok(bytes) = vfs.read_file(&exclude_path) {
            let text = std::str::from_utf8(&bytes).map_err(|_| ())?;
            base_rules.extend(parse_gitignore_lines("", text));
        }
        let mut untracked = Vec::new();
        let mut visited = 0usize;
        collect_untracked(
            vfs,
            &repo.root,
            "",
            &index,
            &tracked_dirs,
            &base_rules,
            untracked_mode,
            &mut visited,
            &mut untracked,
        )?;
        for path in untracked {
            untracked_entries.insert(path);
        }
    }

    // 3. Format lines: upstream `git status --porcelain` / `-s` emits all tracked entries first
    // (sorted by path), followed by all untracked (`??`) entries (sorted by path).
    let relative_to_cwd = !porcelain && repo.config.status_relative_paths;
    let cwd_rel = if relative_to_cwd {
        strip_repo_prefix(vfs_cwd, &repo.root)?
    } else {
        ""
    };

    let mut out = String::new();
    for (rel_path, (x, y)) in status_entries {
        if !is_safe_unquoted_git_path(&rel_path) {
            return Err(());
        }
        let display = if relative_to_cwd && !cwd_rel.is_empty() {
            make_relative_path(cwd_rel, &rel_path)
        } else {
            rel_path
        };
        out.push(x);
        out.push(y);
        out.push(' ');
        out.push_str(&display);
        out.push('\n');
    }
    for rel_path in untracked_entries {
        if !is_safe_unquoted_git_path(&rel_path) {
            return Err(());
        }
        let display = if relative_to_cwd && !cwd_rel.is_empty() {
            make_relative_path(cwd_rel, &rel_path)
        } else {
            rel_path
        };
        out.push_str("?? ");
        out.push_str(&display);
        out.push('\n');
    }

    Ok(ExecResult {
        exit_code: 0,
        stdout: out.into_bytes(),
        stderr: Vec::new(),
    })
}

#[inline]
fn is_symlink_mode(mode: u32) -> bool {
    mode == 0o120000
}

fn compare_index_entry_to_worktree(
    vfs: &mut dyn Vfs,
    repo_root: &str,
    rel_path: &str,
    entry: &IndexEntry,
    check_filemode: bool,
) -> Result<char, ()> {
    let full_path = join_path(repo_root, rel_path).map_err(|_| ())?;
    let stat = match vfs.lstat(&full_path) {
        Ok(st) => st,
        Err(e) if e.code == VfsErrorCode::Enoent || e.code == VfsErrorCode::Enotdir => {
            return Ok('D');
        }
        Err(_) => return Err(()),
    };

    match stat.file_type {
        FileType::Dir => Ok('D'),
        FileType::Symlink => {
            if !is_symlink_mode(entry.mode) {
                return Ok('T');
            }
            let target = vfs.readlink(&full_path).map_err(|_| ())?;
            let oid = git_blob_oid(target.as_bytes());
            Ok(if oid == entry.oid { ' ' } else { 'M' })
        }
        FileType::File => {
            if is_symlink_mode(entry.mode) {
                return Ok('T');
            }
            if check_filemode {
                let expected_exec = entry.mode == 0o100755;
                let actual_exec = (stat.mode & 0o100) != 0;
                if expected_exec != actual_exec {
                    return Ok('M');
                }
            }
            if stat.size != entry.file_size as u64 {
                return Ok('M');
            }
            let data = vfs.read_file(&full_path).map_err(|_| ())?;
            let oid = git_blob_oid(&data);
            Ok(if oid == entry.oid { ' ' } else { 'M' })
        }
    }
}

fn build_tracked_dir_set(index: &BTreeMap<String, IndexEntry>) -> BTreeSet<String> {
    let mut dirs = BTreeSet::new();
    for path in index.keys() {
        let mut cur = path.as_str();
        while let Some(idx) = cur.rfind('/') {
            let parent = &cur[..idx];
            if !dirs.insert(parent.to_string()) {
                break;
            }
            cur = parent;
        }
    }
    dirs
}

#[allow(clippy::too_many_arguments)]
fn collect_untracked(
    vfs: &mut dyn Vfs,
    repo_root: &str,
    rel_dir: &str,
    index: &BTreeMap<String, IndexEntry>,
    tracked_dirs: &BTreeSet<String>,
    inherited_rules: &[IgnoreRule],
    mode: UntrackedMode,
    visited: &mut usize,
    out: &mut Vec<String>,
) -> Result<bool, ()> {
    let abs_dir = if rel_dir.is_empty() {
        repo_root.to_string()
    } else {
        join_path(repo_root, rel_dir).map_err(|_| ())?
    };

    let mut entries = vfs.readdir(&abs_dir).map_err(|_| ())?;
    entries.sort_by(|a, b| a.name.cmp(&b.name));

    // Check for nested `.git` repository inside a subdirectory -> fallback to real git.
    if !rel_dir.is_empty() && entries.iter().any(|e| e.name == ".git") {
        return Err(());
    }

    // Load local `.gitignore` rules if present in this directory.
    let mut local_rules_owned: Option<Vec<IgnoreRule>> = None;
    if entries
        .iter()
        .any(|e| e.name == ".gitignore" && e.file_type == FileType::File)
    {
        let gi_path = join_path(&abs_dir, ".gitignore").map_err(|_| ())?;
        let bytes = vfs.read_file(&gi_path).map_err(|_| ())?;
        let text = std::str::from_utf8(&bytes).map_err(|_| ())?;
        let mut merged = inherited_rules.to_vec();
        merged.extend(parse_gitignore_lines(rel_dir, text));
        local_rules_owned = Some(merged);
    }
    let rules = local_rules_owned.as_deref().unwrap_or(inherited_rules);

    let mut found_any_untracked = false;
    for ent in entries {
        if ent.name == ".git" {
            continue;
        }
        *visited += 1;
        if *visited > MAX_WORKTREE_ENTRIES {
            return Err(());
        }
        if !is_safe_unquoted_git_path(&ent.name) {
            return Err(());
        }
        let child_rel = if rel_dir.is_empty() {
            ent.name.clone()
        } else {
            format!("{rel_dir}/{}", ent.name)
        };

        match ent.file_type {
            FileType::Dir => {
                let has_tracked_descendants = tracked_dirs.contains(&child_rel);
                if !has_tracked_descendants && is_ignored(rules, &child_rel, true) {
                    continue;
                }
                if !has_tracked_descendants && mode == UntrackedMode::Normal {
                    // Check if this untracked directory contains at least one non-ignored file.
                    let mut probe_out = Vec::new();
                    let has_file = collect_untracked(
                        vfs,
                        repo_root,
                        &child_rel,
                        index,
                        tracked_dirs,
                        rules,
                        UntrackedMode::All,
                        visited,
                        &mut probe_out,
                    )?;
                    if has_file {
                        out.push(format!("{child_rel}/"));
                        found_any_untracked = true;
                    }
                } else {
                    let sub_has = collect_untracked(
                        vfs,
                        repo_root,
                        &child_rel,
                        index,
                        tracked_dirs,
                        rules,
                        mode,
                        visited,
                        out,
                    )?;
                    if sub_has {
                        found_any_untracked = true;
                    }
                }
            }
            FileType::File | FileType::Symlink => {
                if index.contains_key(&child_rel) {
                    continue;
                }
                if is_ignored(rules, &child_rel, false) {
                    continue;
                }
                out.push(child_rel);
                found_any_untracked = true;
            }
        }
    }

    Ok(found_any_untracked)
}

fn strip_repo_prefix<'a>(vfs_cwd: &'a str, repo_root: &str) -> Result<&'a str, ()> {
    if vfs_cwd == repo_root {
        return Ok("");
    }
    if repo_root == "/" {
        return Ok(vfs_cwd.trim_start_matches('/'));
    }
    vfs_cwd
        .strip_prefix(repo_root)
        .and_then(|s| s.strip_prefix('/'))
        .ok_or(())
}

fn make_relative_path(from_dir: &str, target: &str) -> String {
    let trailing_slash = target.ends_with('/');
    let target_clean = target.trim_end_matches('/');
    let from_parts: Vec<&str> = from_dir.split('/').filter(|s| !s.is_empty()).collect();
    let target_parts: Vec<&str> = target_clean.split('/').filter(|s| !s.is_empty()).collect();

    let mut common = 0usize;
    while common < from_parts.len()
        && common < target_parts.len()
        && from_parts[common] == target_parts[common]
    {
        common += 1;
    }

    let mut out_parts: Vec<&str> = Vec::with_capacity(from_parts.len() + target_parts.len());
    for _ in common..from_parts.len() {
        out_parts.push("..");
    }
    for part in &target_parts[common..] {
        out_parts.push(part);
    }
    let mut joined = out_parts.join("/");
    if trailing_slash && !joined.ends_with('/') {
        joined.push('/');
    }
    joined
}

/// Optional tiny helper checking whether an argv slice is eligible for the fast path.
#[allow(dead_code)]
pub(crate) fn is_git_fastpath_candidate(argv: &[String]) -> bool {
    parse_git_invocation(argv).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nanocell_vfs::{MemoryVfs, MkdirOptions, VfsRwLock, WriteFileOptions};
    use std::fs;
    use std::path::Path;
    use std::process::Command;
    use std::sync::Arc;
    use tempfile::TempDir;

    fn make_shared_vfs(vfs: MemoryVfs) -> SharedVfs {
        Arc::new(VfsRwLock::new(Box::new(vfs)))
    }

    /// Run real host `git` in an isolated environment (`LC_ALL=C`, no user/system gitconfig).
    fn run_real_git(dir: &Path, args: &[&str]) -> (i32, Vec<u8>, Vec<u8>) {
        #[cfg(windows)]
        const NULL_CONFIG: &str = "NUL";
        #[cfg(not(windows))]
        const NULL_CONFIG: &str = "/dev/null";
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", NULL_CONFIG)
            .env("GIT_AUTHOR_NAME", "Nanocell Test")
            .env("GIT_AUTHOR_EMAIL", "test@nanocell.local")
            .env("GIT_COMMITTER_NAME", "Nanocell Test")
            .env("GIT_COMMITTER_EMAIL", "test@nanocell.local")
            .output()
            .expect("host git must be installed for parity tests");
        (
            out.status.code().unwrap_or(-1),
            out.stdout,
            out.stderr,
        )
    }

    /// Recursively mirror a real host directory (including `.git/` and symlinks) into `MemoryVfs`
    /// under `vfs_target`.
    fn mirror_host_dir_to_vfs(host_dir: &Path, vfs: &mut MemoryVfs, vfs_target: &str) {
        vfs.mkdir(
            vfs_target,
            MkdirOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        let mut stack = vec![(host_dir.to_path_buf(), vfs_target.to_string())];
        while let Some((src, dst)) = stack.pop() {
            for entry in fs::read_dir(&src).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name().to_string_lossy().into_owned();
                let child_src = entry.path();
                let child_dst = join_path(&dst, &name).unwrap();
                let meta = fs::symlink_metadata(&child_src).unwrap();
                if meta.file_type().is_symlink() {
                    let target = fs::read_link(&child_src).unwrap();
                    vfs.symlink(&target.to_string_lossy(), &child_dst).unwrap();
                } else if meta.is_dir() {
                    vfs.mkdir(
                        &child_dst,
                        MkdirOptions {
                            recursive: true,
                            mode: None,
                        },
                    )
                    .unwrap();
                    stack.push((child_src, child_dst));
                } else if meta.is_file() {
                    let data = fs::read(&child_src).unwrap();
                    #[cfg(unix)]
                    let mode = {
                        use std::os::unix::fs::PermissionsExt;
                        Some(meta.permissions().mode() & 0o777)
                    };
                    #[cfg(not(unix))]
                    let mode = Some(0o644);
                    vfs.write_file(
                        &child_dst,
                        &data,
                        WriteFileOptions {
                            mode,
                            recursive: true,
                        },
                    )
                    .unwrap();
                }
            }
        }
    }

    fn assert_parity_with_real_git(
        host_repo: &Path,
        host_cwd: &Path,
        vfs_cwd: &str,
        vfs: &SharedVfs,
        args: &[&str],
    ) {
        let (real_code, real_out, real_err) = run_real_git(host_cwd, args);
        let mut argv = vec!["git".to_string()];
        argv.extend(args.iter().map(|s| s.to_string()));
        let env = BTreeMap::new();
        let outcome = try_exec_git_argv(vfs, &argv, vfs_cwd, &env, GitFastPathMount::default());
        let GitFastPathOutcome::Handled(fast) = outcome else {
            panic!("expected Handled for `git {}`, got FallbackToOs", args.join(" "));
        };
        assert_eq!(
            fast.exit_code,
            real_code,
            "exit_code mismatch for `git {}` (fast stderr: {:?}, real stderr: {:?})",
            args.join(" "),
            String::from_utf8_lossy(&fast.stderr_bytes),
            String::from_utf8_lossy(&real_err)
        );
        // For `--show-toplevel`, host path is temp dir whereas VFS path is `/repo`.
        if !args.contains(&"--show-toplevel") {
            assert_eq!(
                String::from_utf8_lossy(&fast.stdout_bytes),
                String::from_utf8_lossy(&real_out),
                "stdout mismatch for `git {}`",
                args.join(" ")
            );
            assert_eq!(
                fast.stdout_bytes, real_out,
                "raw stdout byte mismatch for `git {}`",
                args.join(" ")
            );
        } else {
            assert_eq!(
                String::from_utf8_lossy(&fast.stdout_bytes),
                "/repo\n"
            );
        }
        assert_eq!(
            fast.stderr_bytes, real_err,
            "stderr mismatch for `git {}`",
            args.join(" ")
        );
        let _ = host_repo;
    }

    #[test]
    fn sha1_matches_fips_180_4_test_vectors() {
        let cases = [
            ("", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
            ("abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (
                "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
            ),
        ];
        for (input, expected) in cases {
            let mut h = Sha1::new();
            h.update(input.as_bytes());
            assert_eq!(oid_to_hex(&h.finalize()), expected);
        }

        // Verify git blob hashing matches `git hash-object`.
        assert_eq!(
            oid_to_hex(&git_blob_oid(b"hello world\n")),
            "3b18e512dba79e4c8300dd08aeb37f8e728b8dad"
        );
    }

    #[test]
    fn gitignore_wildmatch_semantics() {
        let rules = parse_gitignore_lines(
            "",
            "\
# comment
*.log
!important.log
build/
/root_only.txt
**/nested/*.tmp
",
        );
        assert!(is_ignored(&rules, "debug.log", false));
        assert!(is_ignored(&rules, "a/b/debug.log", false));
        assert!(!is_ignored(&rules, "important.log", false));
        assert!(is_ignored(&rules, "build", true));
        assert!(!is_ignored(&rules, "build", false));
        assert!(is_ignored(&rules, "root_only.txt", false));
        assert!(!is_ignored(&rules, "sub/root_only.txt", false));
        assert!(is_ignored(&rules, "nested/x.tmp", false));
        assert!(is_ignored(&rules, "a/b/nested/x.tmp", false));
    }

    #[test]
    fn real_git_parity_rev_parse_branch_symbolic_ref_and_status() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();

        assert_eq!(run_real_git(&repo, &["init", "-q", "-b", "main"]).0, 0);
        // Force predictable case-sensitive config even on macOS APFS.
        assert_eq!(run_real_git(&repo, &["config", "core.ignorecase", "false"]).0, 0);
        assert_eq!(run_real_git(&repo, &["config", "core.filemode", "true"]).0, 0);

        // 1. Unborn branch state.
        fs::write(repo.join("first.txt"), b"hello\n").unwrap();
        {
            let mut mem = MemoryVfs::new();
            mirror_host_dir_to_vfs(&repo, &mut mem, "/repo");
            let vfs = make_shared_vfs(mem);
            assert_parity_with_real_git(&repo, &repo, "/repo", &vfs, &["branch", "--show-current"]);
            assert_parity_with_real_git(
                &repo,
                &repo,
                "/repo",
                &vfs,
                &["symbolic-ref", "--short", "HEAD"],
            );
            assert_parity_with_real_git(
                &repo,
                &repo,
                "/repo",
                &vfs,
                &["rev-parse", "--show-toplevel"],
            );
            assert_parity_with_real_git(
                &repo,
                &repo,
                "/repo",
                &vfs,
                &["rev-parse", "--is-inside-work-tree"],
            );
            assert_parity_with_real_git(&repo, &repo, "/repo", &vfs, &["status", "--porcelain"]);
            // Unborn `rev-parse HEAD` safely falls back.
            let fb = try_exec_git_shell(
                &vfs,
                "git rev-parse HEAD",
                "/repo",
                &BTreeMap::new(),
                GitFastPathMount::default(),
            );
            assert!(matches!(fb, GitFastPathOutcome::FallbackToOs));
        }

        // 2. Initial commit with nested directories, .gitignore, executable bit.
        fs::write(
            repo.join(".gitignore"),
            b"*.log\n!keep.log\nignored_dir/\n",
        )
        .unwrap();
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("src/lib.rs"), b"pub fn x() -> u32 { 1 }\n").unwrap();
        fs::write(repo.join("src/remove_me.rs"), b"old\n").unwrap();
        fs::write(repo.join("run.sh"), b"#!/bin/sh\necho ok\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(repo.join("run.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert_eq!(run_real_git(&repo, &["add", "."]).0, 0);
        assert_eq!(run_real_git(&repo, &["commit", "-q", "-m", "initial"]).0, 0);

        // 3. Create rich mixed working tree state:
        // - Staged modification (`M `)
        // - Staged + unstaged modification (`MM`)
        // - Unstaged modification (` M`)
        // - Unstaged deletion (` D`)
        // - Untracked file (`??`)
        // - Ignored file + negated ignored file
        // - Untracked nested directory (`?? untracked_dir/` in normal mode, expanded in `-uall`)
        // - Ignored directory with files inside (must NOT appear!)
        fs::write(repo.join("first.txt"), b"hello staged\n").unwrap();
        assert_eq!(run_real_git(&repo, &["add", "first.txt"]).0, 0);

        fs::write(repo.join("src/lib.rs"), b"pub fn x() -> u32 { 2 }\n").unwrap();
        assert_eq!(run_real_git(&repo, &["add", "src/lib.rs"]).0, 0);
        fs::write(repo.join("src/lib.rs"), b"pub fn x() -> u32 { 3 }\n").unwrap();

        fs::remove_file(repo.join("src/remove_me.rs")).unwrap();
        fs::write(repo.join("new_untracked.txt"), b"fresh\n").unwrap();
        fs::write(repo.join("app.log"), b"ignored\n").unwrap();
        fs::write(repo.join("keep.log"), b"not ignored\n").unwrap();
        fs::create_dir_all(repo.join("ignored_dir/deep")).unwrap();
        fs::write(repo.join("ignored_dir/deep/a.txt"), b"x").unwrap();
        fs::create_dir_all(repo.join("untracked_dir/sub")).unwrap();
        fs::write(repo.join("untracked_dir/sub/file.txt"), b"y").unwrap();
        fs::create_dir_all(repo.join("empty_untracked_dir")).unwrap();

        {
            let mut mem = MemoryVfs::new();
            mirror_host_dir_to_vfs(&repo, &mut mem, "/repo");
            let vfs = make_shared_vfs(mem);

            for args in [
                &["rev-parse", "--show-toplevel"][..],
                &["rev-parse", "--is-inside-work-tree"][..],
                &["rev-parse", "--abbrev-ref", "HEAD"][..],
                &["rev-parse", "HEAD"][..],
                &["branch", "--show-current"][..],
                &["symbolic-ref", "--short", "HEAD"][..],
                &["symbolic-ref", "HEAD"][..],
                &["status", "--porcelain"][..],
                &["status", "-s"][..],
                &["status", "--porcelain", "-uall"][..],
                &["status", "--porcelain", "-uno"][..],
            ] {
                assert_parity_with_real_git(&repo, &repo, "/repo", &vfs, args);
            }

            // Subdirectory cwd parity: `--porcelain` stays repo-relative, `-s` is cwd-relative!
            let sub_host = repo.join("src");
            assert_parity_with_real_git(
                &repo,
                &sub_host,
                "/repo/src",
                &vfs,
                &["rev-parse", "--show-toplevel"],
            );
            assert_parity_with_real_git(
                &repo,
                &sub_host,
                "/repo/src",
                &vfs,
                &["status", "--porcelain"],
            );
            assert_parity_with_real_git(&repo, &sub_host, "/repo/src", &vfs, &["status", "-s"]);

            // Shell invocation + `-C` flag + custom mount mapping (`/workspace` -> `/repo`).
            let mount = GitFastPathMount {
                mount_path: "/workspace",
                vfs_base_prefix: "/repo",
            };
            let res = try_exec_git_shell(
                &vfs,
                "git -C /workspace/src rev-parse --show-toplevel",
                "/",
                &BTreeMap::new(),
                mount,
            );
            let GitFastPathOutcome::Handled(out) = res else {
                panic!("expected Handled with mount mapping");
            };
            assert_eq!(out.exit_code, 0);
            assert_eq!(String::from_utf8_lossy(&out.stdout_bytes), "/workspace\n");
        }

        // 4. Pack refs + objects (`git gc`) AND detached HEAD parity!
        assert_eq!(run_real_git(&repo, &["add", "-A"]).0, 0);
        assert_eq!(run_real_git(&repo, &["commit", "-q", "-m", "second"]).0, 0);
        assert_eq!(run_real_git(&repo, &["gc", "-q"]).0, 0);
        fs::write(repo.join("first.txt"), b"post-gc edit\n").unwrap();

        {
            let mut mem = MemoryVfs::new();
            mirror_host_dir_to_vfs(&repo, &mut mem, "/repo");
            let vfs = make_shared_vfs(mem);
            assert_parity_with_real_git(&repo, &repo, "/repo", &vfs, &["rev-parse", "HEAD"]);
            assert_parity_with_real_git(
                &repo,
                &repo,
                "/repo",
                &vfs,
                &["rev-parse", "--abbrev-ref", "HEAD"],
            );
            assert_parity_with_real_git(&repo, &repo, "/repo", &vfs, &["status", "--porcelain"]);
        }

        // Detached HEAD parity.
        assert_eq!(run_real_git(&repo, &["checkout", "-q", "--detach", "HEAD"]).0, 0);
        {
            let mut mem = MemoryVfs::new();
            mirror_host_dir_to_vfs(&repo, &mut mem, "/repo");
            let vfs = make_shared_vfs(mem);
            assert_parity_with_real_git(
                &repo,
                &repo,
                "/repo",
                &vfs,
                &["rev-parse", "--abbrev-ref", "HEAD"],
            );
            assert_parity_with_real_git(&repo, &repo, "/repo", &vfs, &["branch", "--show-current"]);
            assert_parity_with_real_git(
                &repo,
                &repo,
                "/repo",
                &vfs,
                &["symbolic-ref", "-q", "--short", "HEAD"],
            );
            // Non-quiet symbolic-ref on detached HEAD safely falls back.
            let fb = try_exec_git_shell(
                &vfs,
                "git symbolic-ref --short HEAD",
                "/repo",
                &BTreeMap::new(),
                GitFastPathMount::default(),
            );
            assert!(matches!(fb, GitFastPathOutcome::FallbackToOs));
        }
    }

    #[test]
    fn complex_repos_and_unsupported_features_safely_fallback_to_os() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        assert_eq!(run_real_git(&repo, &["init", "-q", "-b", "main"]).0, 0);
        assert_eq!(run_real_git(&repo, &["config", "core.ignorecase", "false"]).0, 0);
        fs::write(repo.join("a.txt"), b"alpha\n").unwrap();
        assert_eq!(run_real_git(&repo, &["add", "a.txt"]).0, 0);
        assert_eq!(run_real_git(&repo, &["commit", "-q", "-m", "init"]).0, 0);

        // 1. Index v4 MUST trigger FallbackToOs.
        assert_eq!(
            run_real_git(&repo, &["update-index", "--index-version", "4"]).0,
            0
        );
        {
            let mut mem = MemoryVfs::new();
            mirror_host_dir_to_vfs(&repo, &mut mem, "/repo");
            let vfs = make_shared_vfs(mem);
            let out = try_exec_git_shell(
                &vfs,
                "git status --porcelain",
                "/repo",
                &BTreeMap::new(),
                GitFastPathMount::default(),
            );
            assert!(matches!(out, GitFastPathOutcome::FallbackToOs));
        }

        // Reset back to index v2.
        assert_eq!(
            run_real_git(&repo, &["update-index", "--index-version", "2"]).0,
            0
        );

        // 2. Shell pipelines, GIT_DIR env override, and unsupported flags MUST trigger FallbackToOs.
        {
            let mut mem = MemoryVfs::new();
            mirror_host_dir_to_vfs(&repo, &mut mem, "/repo");
            let vfs = make_shared_vfs(mem);

            assert!(matches!(
                try_exec_git_shell(
                    &vfs,
                    "git status --porcelain | wc -l",
                    "/repo",
                    &BTreeMap::new(),
                    GitFastPathMount::default(),
                ),
                GitFastPathOutcome::FallbackToOs
            ));

            let mut env = BTreeMap::new();
            env.insert("GIT_DIR".to_string(), "/other/.git".to_string());
            assert!(matches!(
                try_exec_git_shell(
                    &vfs,
                    "git rev-parse HEAD",
                    "/repo",
                    &env,
                    GitFastPathMount::default(),
                ),
                GitFastPathOutcome::FallbackToOs
            ));
        }

        // 3. Reftable / `.git` file / `.gitmodules` / staged delete+add rename candidate -> FallbackToOs.
        {
            let mut mem = MemoryVfs::new();
            mirror_host_dir_to_vfs(&repo, &mut mem, "/repo");
            mem.mkdir(
                "/repo/.git/reftable",
                MkdirOptions {
                    recursive: true,
                    mode: None,
                },
            )
            .unwrap();
            let vfs = make_shared_vfs(mem);
            assert!(matches!(
                try_exec_git_shell(
                    &vfs,
                    "git rev-parse HEAD",
                    "/repo",
                    &BTreeMap::new(),
                    GitFastPathMount::default(),
                ),
                GitFastPathOutcome::FallbackToOs
            ));
        }

        {
            let mut mem = MemoryVfs::new();
            mirror_host_dir_to_vfs(&repo, &mut mem, "/repo");
            mem.write_file(
                "/repo/.gitmodules",
                b"[submodule \"sub\"]\n\tpath = sub\n",
                WriteFileOptions::default(),
            )
            .unwrap();
            let vfs = make_shared_vfs(mem);
            assert!(matches!(
                try_exec_git_shell(
                    &vfs,
                    "git status --porcelain",
                    "/repo",
                    &BTreeMap::new(),
                    GitFastPathMount::default(),
                ),
                GitFastPathOutcome::FallbackToOs
            ));
        }

        // Staged rename (`git mv a.txt b.txt` -> staged D + staged A) -> FallbackToOs.
        assert_eq!(run_real_git(&repo, &["mv", "a.txt", "b.txt"]).0, 0);
        {
            let mut mem = MemoryVfs::new();
            mirror_host_dir_to_vfs(&repo, &mut mem, "/repo");
            let vfs = make_shared_vfs(mem);
            assert!(matches!(
                try_exec_git_shell(
                    &vfs,
                    "git status --porcelain",
                    "/repo",
                    &BTreeMap::new(),
                    GitFastPathMount::default(),
                ),
                GitFastPathOutcome::FallbackToOs
            ));
        }
    }

    #[test]
    fn not_a_git_repository_returns_exit_128() {
        let mut mem = MemoryVfs::new();
        mem.mkdir(
            "/plain",
            MkdirOptions {
                recursive: true,
                mode: None,
            },
        )
        .unwrap();
        let vfs = make_shared_vfs(mem);
        let outcome = try_exec_git_shell(
            &vfs,
            "git rev-parse --is-inside-work-tree",
            "/plain",
            &BTreeMap::new(),
            GitFastPathMount::default(),
        );
        let GitFastPathOutcome::Handled(out) = outcome else {
            panic!("expected Handled exit 128");
        };
        assert_eq!(out.exit_code, 128);
        assert!(out.stdout_bytes.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&out.stderr_bytes),
            "fatal: not a git repository (or any of the parent directories): .git\n"
        );
    }
}
