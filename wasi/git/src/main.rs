use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use gix::bstr::ByteSlice;
use gix::diff::blob::Algorithm;
use gix::object::Kind;
use gix::sec::Permission;
use lexopt::prelude::*;

// GNU commands exit quietly when their output pipe closes (for example `git log | head`).
// The standard print!/println! macros panic on EPIPE, so this binary swallows the write
// error instead of printing a Rust panic and leaving the shell pipeline with a 101 exit.
macro_rules! println {
    () => {{
        use std::io::Write as _;
        let _ = std::writeln!(std::io::stdout());
    }};
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = std::writeln!(std::io::stdout(), $($arg)*);
    }};
}

macro_rules! print {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = std::write!(std::io::stdout(), $($arg)*);
    }};
}

macro_rules! eprintln {
    () => {{
        use std::io::Write as _;
        let _ = std::writeln!(std::io::stderr());
    }};
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = std::writeln!(std::io::stderr(), $($arg)*);
    }};
}

/// Flush output and terminate with `code`.
///
/// On WASI 0.3 returning an `ExitCode` from `main` only distinguishes success from
/// failure, collapsing git's 128/129 statuses to 1. `std::process::exit` preserves the
/// numeric code (the same approach `curl-wasi` uses).
pub(crate) fn exit_with_code(code: i32) -> ExitCode {
    use std::io::Write as _;
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    std::process::exit(code)
}

mod readonly_ext;

const L3_FALLBACK_PREFIX: &str = "nanocell-git: unsupported in L2 read-only mode (requires L3):";

pub(crate) fn fallback_l3(detail: &str) -> ExitCode {
    eprintln!("{L3_FALLBACK_PREFIX} {detail}");
    exit_with_code(1)
}

// ==================== Shared CLI Parsing Helpers ====================

/// Split `args` at the first standalone `--` (ignoring values of `value_flags`),
/// applying optional token rewrites to the pre-`--` portion before `lexopt` parsing.
pub(crate) fn split_and_normalize_args<'a>(
    args: &'a [String],
    value_flags: &[&str],
    mut rewrite: impl FnMut(&str) -> Option<String>,
) -> (Vec<String>, &'a [String]) {
    let mut pre = Vec::with_capacity(args.len());
    let mut expect_val = false;
    for (i, a) in args.iter().enumerate() {
        if expect_val {
            pre.push(a.clone());
            expect_val = false;
            continue;
        }
        if a == "--" {
            return (pre, &args[i + 1..]);
        }
        if let Some(mapped) = rewrite(a) {
            pre.push(mapped);
            continue;
        }
        if value_flags.contains(&a.as_str()) {
            expect_val = true;
        }
        pre.push(a.clone());
    }
    (pre, &[])
}

pub(crate) fn opt_val_str(parser: &mut lexopt::Parser) -> Result<String, String> {
    parser
        .value()
        .map_err(|e| e.to_string())?
        .string()
        .map_err(|e| e.to_string())
}

pub(crate) fn opt_maybe_val_str(parser: &mut lexopt::Parser) -> Result<Option<String>, String> {
    match parser.optional_value() {
        Some(v) => v.string().map(Some).map_err(|e| e.to_string()),
        None => Ok(None),
    }
}

pub(crate) fn fallback_arg(cmd: &str, arg: lexopt::Arg) -> ExitCode {
    let desc = match arg {
        Short(c) => format!("-{c}"),
        Long(s) => format!("--{s}"),
        Value(v) => v.to_string_lossy().into_owned(),
    };
    fallback_l3(&format!("{cmd} option '{desc}'"))
}

pub(crate) fn check_color_never(cmd: &str, parser: &mut lexopt::Parser) -> Result<(), ExitCode> {
    match opt_maybe_val_str(parser) {
        Ok(Some(v)) if v == "never" => Ok(()),
        Ok(Some(v)) => Err(fallback_l3(&format!("{cmd} option '--color={v}'"))),
        Ok(None) => Err(fallback_l3(&format!("{cmd} option '--color'"))),
        Err(e) => Err(fallback_l3(&format!("{cmd} option '{e}'"))),
    }
}

// ==================== Repository & Formatting Helpers ====================

fn open_repo(git_dir: Option<&Path>, work_tree: Option<&Path>) -> Result<gix::Repository, String> {
    let mut opts = gix::open::Options::isolated();
    opts.permissions.config.git = true;
    opts.permissions.config.system = false;
    opts.permissions.config.user = false;
    opts.permissions.config.env = false;
    opts.permissions.env.identity = Permission::Deny;
    opts.permissions.env.objects = Permission::Deny;
    opts.permissions.env.xdg_config_home = Permission::Deny;
    opts.permissions.env.home = Permission::Deny;

    let mut repo = if let Some(gd) = git_dir {
        gix::open_opts(gd, opts).map_err(|e| format!("fatal: {e}"))?
    } else {
        let cwd = std::env::current_dir().map_err(|e| format!("fatal: cannot get cwd: {e}"))?;
        let (repo_path, _trust) = gix::discover::upwards(&cwd).map_err(|_| {
            "fatal: not a git repository (or any of the parent directories): .git".to_string()
        })?;
        gix::open_opts(repo_path.as_ref(), opts).map_err(|e| format!("fatal: {e}"))?
    };
    if let Some(wt) = work_tree {
        let _ = repo.set_workdir(wt.to_path_buf());
    }
    Ok(repo)
}

pub(crate) fn short_hex(id: &gix::oid, len: usize) -> String {
    let full = id.to_hex().to_string();
    full[..len.min(full.len())].to_string()
}

pub(crate) fn format_timestamp(time: gix::date::Time) -> String {
    time.format_or_unix(gix::date::time::format::ISO8601)
}

pub(crate) fn collect_tree_blobs(
    repo: &gix::Repository,
    tree_id: gix::ObjectId,
    prefix: &str,
    out: &mut BTreeMap<String, (gix::ObjectId, u32)>,
) -> Result<(), String> {
    let obj = repo.find_object(tree_id).map_err(|e| format!("fatal: {e}"))?;
    let tree = obj.try_into_tree().map_err(|e| format!("fatal: {e}"))?;
    for entry in tree.iter() {
        let entry = entry.map_err(|e| format!("fatal: {e}"))?;
        let name = entry.filename().to_str_lossy();
        let full = if prefix.is_empty() {
            name.into_owned()
        } else {
            format!("{prefix}/{name}")
        };
        if entry.mode().is_tree() {
            collect_tree_blobs(repo, entry.object_id(), &full, out)?;
        } else {
            out.insert(full, (entry.object_id(), u32::from(entry.mode().value())));
        }
    }
    Ok(())
}

fn head_tree_blobs(repo: &gix::Repository) -> Result<BTreeMap<String, (gix::ObjectId, u32)>, String> {
    let mut map = BTreeMap::new();
    let Ok(head_id) = repo.head_id() else {
        return Ok(map);
    };
    let commit = repo
        .find_commit(head_id)
        .map_err(|e| format!("fatal: {e}"))?;
    let tree_id = commit.tree_id().map_err(|e| format!("fatal: {e}"))?.detach();
    collect_tree_blobs(repo, tree_id, "", &mut map)?;
    Ok(map)
}

pub(crate) fn index_blobs(repo: &gix::Repository) -> Result<BTreeMap<String, (gix::ObjectId, u32)>, String> {
    let mut map = BTreeMap::new();
    let index = repo
        .index_or_empty()
        .map_err(|e| format!("fatal: {e}"))?;
    for entry in index.entries() {
        let path = entry.path(&index).to_str_lossy().into_owned();
        map.insert(path, (entry.id, entry.mode.bits()));
    }
    Ok(map)
}

pub(crate) fn is_binary(data: &[u8]) -> bool {
    let check = &data[..data.len().min(8000)];
    check.contains(&0)
}

struct StringHunkConsumer(String);

impl gix::diff::blob::unified_diff::ConsumeHunk for StringHunkConsumer {
    type Out = String;

    fn consume_hunk(
        &mut self,
        h: gix::diff::blob::unified_diff::HunkHeader,
        lines: &[(gix::diff::blob::unified_diff::DiffLineKind, &[u8])],
    ) -> std::io::Result<()> {
        use std::fmt::Write as _;
        let b_hdr = if h.before_hunk_len == 0 {
            h.before_hunk_start.saturating_sub(1)
        } else {
            h.before_hunk_start
        };
        let a_hdr = if h.after_hunk_len == 0 {
            h.after_hunk_start.saturating_sub(1)
        } else {
            h.after_hunk_start
        };
        let _ = writeln!(
            self.0,
            "@@ -{b_hdr},{} +{a_hdr},{} @@",
            h.before_hunk_len, h.after_hunk_len
        );
        for &(kind, line) in lines {
            self.0.push(kind.to_prefix());
            self.0.push_str(&String::from_utf8_lossy(line));
            if !line.ends_with(b"\n") {
                self.0.push_str("\n\\ No newline at end of file\n");
            }
        }
        Ok(())
    }

    fn finish(self) -> String {
        self.0
    }
}

pub(crate) fn unified_diff_bytes(
    path: &str,
    old_bytes: Option<&[u8]>,
    new_bytes: Option<&[u8]>,
    context: u32,
) -> String {
    let old = old_bytes.unwrap_or(&[]);
    let new = new_bytes.unwrap_or(&[]);
    if old == new && old_bytes.is_some() && new_bytes.is_some() {
        return String::new();
    }

    let mut out = format!("diff --git a/{path} b/{path}\n");
    if old_bytes.is_none() {
        out.push_str("new file mode 100644\n");
    } else if new_bytes.is_none() {
        out.push_str("deleted file mode 100644\n");
    }

    if is_binary(old) || is_binary(new) {
        out.push_str(&format!("Binary files a/{path} and b/{path} differ\n"));
        return out;
    }

    let old_label = old_bytes.map_or_else(|| "/dev/null".to_string(), |_| format!("a/{path}"));
    let new_label = new_bytes.map_or_else(|| "/dev/null".to_string(), |_| format!("b/{path}"));
    out.push_str(&format!("--- {old_label}\n+++ {new_label}\n"));

    let input = gix::diff::blob::InternedInput::new(old, new);
    let diff = gix::diff::blob::Diff::compute(Algorithm::Histogram, &input);
    let ctx = gix::diff::blob::unified_diff::ContextSize::symmetrical(context);
    if let Ok(hunks) =
        gix::diff::blob::UnifiedDiff::new(&diff, &input, StringHunkConsumer(String::new()), ctx)
            .consume()
    {
        out.push_str(&hunks);
    }
    out
}

pub(crate) fn count_diff_lines(old: &[u8], new: &[u8]) -> (usize, usize) {
    if is_binary(old) || is_binary(new) {
        return (0, 0);
    }
    let input = gix::diff::blob::InternedInput::new(old, new);
    let diff = gix::diff::blob::Diff::compute(Algorithm::Histogram, &input);
    let mut added = 0usize;
    let mut removed = 0usize;
    for h in diff.hunks() {
        removed += (h.before.end - h.before.start) as usize;
        added += (h.after.end - h.after.start) as usize;
    }
    (added, removed)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiffOutputMode {
    NameOnly,
    NameStatus,
    Numstat,
    Stat,
    Patch(u32),
}

pub(crate) fn emit_diff_entry(
    mode: DiffOutputMode,
    status: char,
    path: &str,
    old: Option<&[u8]>,
    new: Option<&[u8]>,
    zero: bool,
) {
    let term = if zero { '\0' } else { '\n' };
    match mode {
        DiffOutputMode::NameOnly => print!("{path}{term}"),
        DiffOutputMode::NameStatus => {
            if zero {
                print!("{status}\0{path}\0");
            } else {
                println!("{status}\t{path}");
            }
        }
        DiffOutputMode::Numstat => {
            let (add, del) = count_diff_lines(old.unwrap_or(&[]), new.unwrap_or(&[]));
            print!("{add}\t{del}\t{path}{term}");
        }
        DiffOutputMode::Stat => {
            let (add, del) = count_diff_lines(old.unwrap_or(&[]), new.unwrap_or(&[]));
            println!(
                " {path} | {} {}{}",
                add + del,
                "+".repeat(add.min(20)),
                "-".repeat(del.min(20))
            );
        }
        DiffOutputMode::Patch(ctx) => {
            print!("{}", unified_diff_bytes(path, old, new, ctx));
        }
    }
}

/// Linear sorted merge-diff of two `BTreeMap`s filtered by `pathspecs`.
pub(crate) fn diff_blob_maps<'a, V>(
    old: &'a BTreeMap<String, V>,
    new: &'a BTreeMap<String, V>,
    pathspecs: &[String],
    eq: impl Fn(&V, &V) -> bool,
) -> Vec<(char, &'a str, Option<&'a V>, Option<&'a V>)> {
    let mut out = Vec::new();
    let mut oi = old.iter().peekable();
    let mut ni = new.iter().peekable();
    loop {
        match (oi.peek(), ni.peek()) {
            (Some(&(ok, ov)), Some(&(nk, nv))) => match ok.cmp(nk) {
                std::cmp::Ordering::Less => {
                    if matches_pathspecs(ok, pathspecs) {
                        out.push(('D', ok.as_str(), Some(ov), None));
                    }
                    oi.next();
                }
                std::cmp::Ordering::Greater => {
                    if matches_pathspecs(nk, pathspecs) {
                        out.push(('A', nk.as_str(), None, Some(nv)));
                    }
                    ni.next();
                }
                std::cmp::Ordering::Equal => {
                    if !eq(ov, nv) && matches_pathspecs(ok, pathspecs) {
                        out.push(('M', ok.as_str(), Some(ov), Some(nv)));
                    }
                    oi.next();
                    ni.next();
                }
            },
            (Some(&(ok, ov)), None) => {
                if matches_pathspecs(ok, pathspecs) {
                    out.push(('D', ok.as_str(), Some(ov), None));
                }
                oi.next();
            }
            (None, Some(&(nk, nv))) => {
                if matches_pathspecs(nk, pathspecs) {
                    out.push(('A', nk.as_str(), None, Some(nv)));
                }
                ni.next();
            }
            (None, None) => break,
        }
    }
    out
}

pub(crate) fn parse_rev_range(
    repo: &gix::Repository,
    spec: &str,
    tips: &mut Vec<gix::ObjectId>,
    hidden: &mut Vec<gix::ObjectId>,
) -> Result<(), String> {
    if let Some((l, r)) = spec.split_once("...") {
        let l_spec = if l.is_empty() { "HEAD" } else { l };
        let r_spec = if r.is_empty() { "HEAD" } else { r };
        let lid = readonly_ext::resolve_commit_id(repo, l_spec)
            .map_err(|_| format!("fatal: bad revision '{spec}'"))?;
        let rid = readonly_ext::resolve_commit_id(repo, r_spec)
            .map_err(|_| format!("fatal: bad revision '{spec}'"))?;
        tips.push(lid);
        tips.push(rid);
        if let Ok(bases) = repo.merge_bases_many(lid, &[rid]) {
            hidden.extend(bases.into_iter().map(|b| b.detach()));
        }
    } else if let Some((l, r)) = spec.split_once("..") {
        let r_spec = if r.is_empty() { "HEAD" } else { r };
        let rid = readonly_ext::resolve_commit_id(repo, r_spec)
            .map_err(|_| format!("fatal: bad revision '{spec}'"))?;
        tips.push(rid);
        if !l.is_empty() {
            let lid = readonly_ext::resolve_commit_id(repo, l)
                .map_err(|_| format!("fatal: bad revision '{spec}'"))?;
            hidden.push(lid);
        }
    } else if let Some(neg) = spec.strip_prefix('^') {
        let id = readonly_ext::resolve_commit_id(repo, neg)
            .map_err(|_| format!("fatal: bad revision '{spec}'"))?;
        hidden.push(id);
    } else {
        let id = readonly_ext::resolve_commit_id(repo, spec)
            .map_err(|_| format!("fatal: bad revision '{spec}'"))?;
        tips.push(id);
    }
    Ok(())
}

pub(crate) fn matches_pathspecs(path: &str, specs: &[String]) -> bool {
    if specs.is_empty() {
        return true;
    }
    specs.iter().any(|s| {
        let clean = s.trim_start_matches("./").trim_end_matches('/');
        clean.is_empty() || clean == "." || path == clean || path.starts_with(&format!("{clean}/"))
    })
}

fn print_commit_header(
    commit: &gix::Commit<'_>,
    custom_format: Option<&str>,
    oneline: bool,
) {
    if let Some(fmt) = custom_format {
        println!("{}", format_commit_custom(fmt, commit));
    } else if oneline {
        let subj = commit
            .message_raw_sloppy()
            .lines()
            .next()
            .map(|l| l.to_str_lossy().into_owned())
            .unwrap_or_default();
        println!("{} {subj}", short_hex(&commit.id().detach(), 7));
    } else {
        println!("commit {}", commit.id());
        if let Ok(author) = commit.author() {
            println!(
                "Author: {} <{}>",
                author.name.to_str_lossy(),
                author.email.to_str_lossy()
            );
            if let Ok(t) = author.time() {
                println!("Date:   {}", format_timestamp(t));
            }
        }
        println!();
        for line in commit.message_raw_sloppy().lines() {
            println!("    {}", line.to_str_lossy());
        }
    }
}

// ==================== Subcommands ====================

fn cmd_rev_parse(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut abbrev_ref = false;
    let mut short_len: Option<usize> = None;
    let mut quiet = false;
    let mut revs: Vec<String> = Vec::new();

    let (pre, post) = split_and_normalize_args(args, &[], |_| None);
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return fallback_l3(&format!("rev-parse option '{e}'")),
    } {
        match arg {
            Long("show-toplevel") => {
                if let Some(wt) = repo.workdir() {
                    println!("{}", wt.display());
                } else {
                    eprintln!("fatal: this operation must be run in a work tree");
                    return exit_with_code(128);
                }
            }
            Long("git-dir") => println!("{}", repo.git_dir().display()),
            Long("git-common-dir") => println!("{}", repo.common_dir().display()),
            Long("is-inside-work-tree") => {
                println!("{}", if repo.workdir().is_some() { "true" } else { "false" });
            }
            Long("is-bare-repository") => {
                println!("{}", if repo.is_bare() { "true" } else { "false" });
            }
            Long("abbrev-ref") => abbrev_ref = true,
            Long("short") => {
                let n = opt_maybe_val_str(&mut parser)
                    .ok()
                    .flatten()
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(7)
                    .max(4);
                short_len = Some(n);
            }
            Long("verify") => {}
            Short('q') | Long("quiet") => quiet = true,
            Value(v) => revs.push(v.to_string_lossy().into_owned()),
            other => return fallback_arg("rev-parse", other),
        }
    }
    revs.extend(post.iter().cloned());

    for r in revs {
        if abbrev_ref && r == "HEAD" {
            match repo.head_name() {
                Ok(Some(name)) => {
                    println!("{}", name.shorten());
                    continue;
                }
                Ok(None) => {
                    println!("HEAD");
                    continue;
                }
                Err(e) => {
                    if !quiet {
                        eprintln!("fatal: {e}");
                    }
                    return exit_with_code(128);
                }
            }
        }
        match repo.rev_parse_single(r.as_str()) {
            Ok(id) => {
                let oid = id.detach();
                if let Some(len) = short_len {
                    println!("{}", short_hex(&oid, len));
                } else {
                    println!("{oid}");
                }
            }
            Err(e) => {
                if !quiet {
                    eprintln!("fatal: ambiguous argument '{r}': {e}");
                }
                return exit_with_code(128);
            }
        }
    }

    ExitCode::SUCCESS
}

fn cmd_status(repo: &gix::Repository, args: &[String]) -> ExitCode {
    #[derive(Clone, Copy)]
    enum UntrackedMode {
        No,
        Normal,
        All,
    }

    let mut short = false;
    let mut show_branch = false;
    let mut untracked_mode = UntrackedMode::Normal;
    let mut pathspecs: Vec<String> = Vec::new();

    let (pre, post) = split_and_normalize_args(args, &[], |a| match a {
        "-uno" => Some("--untracked-files=no".to_string()),
        "-uall" => Some("--untracked-files=all".to_string()),
        "-u" | "-unormal" => Some("--untracked-files=normal".to_string()),
        _ => None,
    });
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return fallback_l3(&format!("status option '{e}'")),
    } {
        match arg {
            Short('s') | Long("short") => short = true,
            Long("porcelain") => match opt_maybe_val_str(&mut parser) {
                Ok(None) => short = true,
                Ok(Some(v)) if v == "v1" => short = true,
                Ok(Some(v)) => return fallback_l3(&format!("status option '--porcelain={v}'")),
                Err(e) => return fallback_l3(&format!("status option '{e}'")),
            },
            Short('b') | Long("branch") => show_branch = true,
            Long("untracked-files") => match opt_maybe_val_str(&mut parser) {
                Ok(None) => untracked_mode = UntrackedMode::Normal,
                Ok(Some(v)) => match v.as_str() {
                    "no" => untracked_mode = UntrackedMode::No,
                    "all" => untracked_mode = UntrackedMode::All,
                    "normal" => untracked_mode = UntrackedMode::Normal,
                    _ => return fallback_l3(&format!("status option '--untracked-files={v}'")),
                },
                Err(e) => return fallback_l3(&format!("status option '{e}'")),
            },
            Long("ignored") => return fallback_l3("status --ignored"),
            Value(v) => pathspecs.push(v.to_string_lossy().into_owned()),
            other => return fallback_arg("status", other),
        }
    }
    pathspecs.extend(post.iter().cloned());

    let branch_label = match repo.head_name() {
        Ok(Some(name)) => name.shorten().to_string(),
        Ok(None) => "HEAD (detached)".to_string(),
        Err(_) => "HEAD".to_string(),
    };

    let head_map = match head_tree_blobs(repo) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{e}");
            return exit_with_code(128);
        }
    };
    let idx_map = match index_blobs(repo) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("{e}");
            return exit_with_code(128);
        }
    };

    // Staged changes: HEAD vs Index
    let mut staged: BTreeMap<String, char> = BTreeMap::new();
    for (st, p, _, _) in diff_blob_maps(&head_map, &idx_map, &pathspecs, |a, b| a.0 == b.0) {
        staged.insert(p.to_string(), st);
    }

    // Worktree changes: Index vs Worktree + untracked files
    let mut unstaged: BTreeMap<String, char> = BTreeMap::new();
    let mut untracked: Vec<String> = Vec::new();
    if let Some(wt) = repo.workdir() {
        for (p, (idx_id, _)) in &idx_map {
            if !matches_pathspecs(p, &pathspecs) {
                continue;
            }
            let full = wt.join(p);
            match std::fs::read(&full) {
                Err(_) => {
                    unstaged.insert(p.clone(), 'D');
                }
                Ok(disk_bytes) => {
                    if let Ok(obj) = repo.find_object(*idx_id) {
                        if obj.data.as_slice() != disk_bytes.as_slice() {
                            unstaged.insert(p.clone(), 'M');
                        }
                    }
                }
            }
        }

        if !matches!(untracked_mode, UntrackedMode::No) {
            let untracked_files = match untracked_mode {
                UntrackedMode::All => gix::status::UntrackedFiles::Files,
                UntrackedMode::Normal => gix::status::UntrackedFiles::Collapsed,
                UntrackedMode::No => unreachable!(),
            };
            if let Ok(status_platform) = repo.status(gix::progress::Discard) {
                if let Ok(iter) = status_platform
                    .untracked_files(untracked_files)
                    .into_index_worktree_iter(Vec::new())
                {
                    for item in iter.flatten() {
                        if let gix::status::index_worktree::Item::DirectoryContents {
                            entry, ..
                        } = item
                        {
                            if matches!(entry.status, gix::dir::entry::Status::Untracked) {
                                let rel = entry.rela_path.to_str_lossy().into_owned();
                                if !matches_pathspecs(&rel, &pathspecs)
                                    || idx_map.contains_key(&rel)
                                {
                                    continue;
                                }
                                match entry.disk_kind {
                                    Some(
                                        gix::dir::entry::Kind::File
                                        | gix::dir::entry::Kind::Symlink,
                                    ) => untracked.push(rel),
                                    Some(gix::dir::entry::Kind::Directory)
                                        if matches!(
                                            untracked_files,
                                            gix::status::UntrackedFiles::Collapsed
                                        ) =>
                                    {
                                        untracked.push(format!("{rel}/"));
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            }
            untracked.sort();
            untracked.dedup();
        }
    }

    if short {
        if show_branch {
            println!("## {branch_label}");
        }
        let mut all_tracked: BTreeMap<String, (char, char)> = BTreeMap::new();
        for (p, ch) in &staged {
            all_tracked.entry(p.clone()).or_insert((' ', ' ')).0 = *ch;
        }
        for (p, ch) in &unstaged {
            all_tracked.entry(p.clone()).or_insert((' ', ' ')).1 = *ch;
        }
        for (p, (x, y)) in &all_tracked {
            println!("{x}{y} {p}");
        }
        for u in &untracked {
            println!("?? {u}");
        }
        return ExitCode::SUCCESS;
    }

    println!("On branch {branch_label}");
    if staged.is_empty() && unstaged.is_empty() && untracked.is_empty() {
        println!("nothing to commit, working tree clean");
        return ExitCode::SUCCESS;
    }
    if !staged.is_empty() {
        println!("Changes to be committed:");
        for (p, ch) in &staged {
            let label = match ch {
                'A' => "new file",
                'D' => "deleted",
                _ => "modified",
            };
            println!("\t{label}:   {p}");
        }
        println!();
    }
    if !unstaged.is_empty() {
        println!("Changes not staged for commit:");
        for (p, ch) in &unstaged {
            let label = if *ch == 'D' { "deleted" } else { "modified" };
            println!("\t{label}:   {p}");
        }
        println!();
    }
    if !untracked.is_empty() {
        println!("Untracked files:");
        for u in &untracked {
            println!("\t{u}");
        }
    }
    ExitCode::SUCCESS
}

fn format_commit_custom(fmt: &str, commit: &gix::Commit<'_>) -> String {
    let id = commit.id().detach();
    let msg = commit.message_raw_sloppy();
    let subject = msg.lines().next().map(|l| l.to_str_lossy()).unwrap_or_default();
    let body = msg
        .lines()
        .skip(1)
        .map(|l| l.to_str_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("\n");
    let author = commit.author().ok();
    let author_name = author
        .as_ref()
        .map(|a| a.name.to_str_lossy().into_owned())
        .unwrap_or_default();
    let author_email = author
        .as_ref()
        .map(|a| a.email.to_str_lossy().into_owned())
        .unwrap_or_default();
    let author_date = author
        .as_ref()
        .and_then(|a| a.time().ok())
        .map(format_timestamp)
        .unwrap_or_default();

    let mut out = String::new();
    let chars: Vec<char> = fmt.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' && i + 1 < chars.len() {
            i += 1;
            match chars[i] {
                'H' => out.push_str(&id.to_string()),
                'h' => out.push_str(&short_hex(&id, 7)),
                's' => out.push_str(&subject),
                'b' => out.push_str(body.trim()),
                'B' => out.push_str(&msg.to_str_lossy()),
                'a' if i + 1 < chars.len() => {
                    i += 1;
                    match chars[i] {
                        'n' => out.push_str(&author_name),
                        'e' => out.push_str(&author_email),
                        'd' | 'i' | 'I' => out.push_str(&author_date),
                        other => {
                            out.push_str("%a");
                            out.push(other);
                        }
                    }
                }
                'n' => out.push('\n'),
                '%' => out.push('%'),
                other => {
                    out.push('%');
                    out.push(other);
                }
            }
        } else {
            out.push(chars[i]);
        }
        i += 1;
    }
    out
}

fn commit_changed_files(
    repo: &gix::Repository,
    commit: &gix::Commit<'_>,
) -> Result<Vec<(char, String, Option<Vec<u8>>, Option<Vec<u8>>)>, String> {
    let cur_tree_id = commit.tree_id().map_err(|e| format!("fatal: {e}"))?.detach();
    let mut cur_blobs = BTreeMap::new();
    collect_tree_blobs(repo, cur_tree_id, "", &mut cur_blobs)?;

    let mut parent_blobs = BTreeMap::new();
    if let Some(parent_id) = commit.parent_ids().next() {
        if let Ok(pcommit) = repo.find_commit(parent_id) {
            if let Ok(ptree) = pcommit.tree_id() {
                collect_tree_blobs(repo, ptree.detach(), "", &mut parent_blobs)?;
            }
        }
    }

    let load = |e: Option<&(gix::ObjectId, u32)>| {
        e.and_then(|(id, _)| repo.find_object(*id).ok().map(|o| o.data.clone()))
    };
    Ok(diff_blob_maps(&parent_blobs, &cur_blobs, &[], |a, b| a.0 == b.0)
        .into_iter()
        .map(|(st, p, o, n)| (st, p.to_string(), load(o), load(n)))
        .collect())
}

fn cmd_log(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut limit: Option<usize> = None;
    let mut oneline = false;
    let mut diff_mode: Option<DiffOutputMode> = None;
    let mut reverse = false;
    let mut custom_format: Option<String> = None;
    let mut rev_spec: Option<String> = None;
    let mut pathspecs: Vec<String> = Vec::new();

    let (pre, post) = split_and_normalize_args(
        args,
        &["-n", "--max-count", "--format", "--pretty"],
        |a| {
            if a.len() > 1 && a.starts_with('-') && a[1..].bytes().all(|b| b.is_ascii_digit()) {
                Some(format!("--max-count={}", &a[1..]))
            } else {
                None
            }
        },
    );
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return fallback_l3(&format!("log option '{e}'")),
    } {
        match arg {
            Long("oneline") => oneline = true,
            Long("stat") => diff_mode = Some(DiffOutputMode::Stat),
            Long("name-only") => diff_mode = Some(DiffOutputMode::NameOnly),
            Long("name-status") => diff_mode = Some(DiffOutputMode::NameStatus),
            Long("reverse") => reverse = true,
            Long("no-merges") | Long("no-decorate") => {}
            Long("decorate") => {
                let _ = opt_maybe_val_str(&mut parser);
            }
            Long("color") => {
                if let Err(code) = check_color_never("log", &mut parser) {
                    return code;
                }
            }
            Short('n') | Long("max-count") => {
                if let Ok(v) = opt_val_str(&mut parser) {
                    limit = v.parse::<usize>().ok();
                }
            }
            Long("format") | Long("pretty") => {
                if let Ok(v) = opt_val_str(&mut parser) {
                    if v == "oneline" {
                        oneline = true;
                    } else {
                        let fmt = v
                            .strip_prefix("format:")
                            .or_else(|| v.strip_prefix("tformat:"))
                            .unwrap_or(&v);
                        custom_format = Some(fmt.to_string());
                    }
                }
            }
            Value(val) => {
                let s = val.to_string_lossy().into_owned();
                if (rev_spec.is_none() && repo.rev_parse_single(s.as_str()).is_ok())
                    || s.contains("..")
                {
                    rev_spec = Some(s);
                } else {
                    pathspecs.push(s);
                }
            }
            other => return fallback_arg("log", other),
        }
    }
    pathspecs.extend(post.iter().cloned());

    let mut tips = Vec::new();
    let mut hidden = Vec::new();
    if let Some(ref spec) = rev_spec {
        if let Err(e) = parse_rev_range(repo, spec, &mut tips, &mut hidden) {
            eprintln!("{e}");
            return exit_with_code(128);
        }
    } else {
        match repo.head_id() {
            Ok(id) => tips.push(id.detach()),
            Err(e) => {
                eprintln!("fatal: {e}");
                return exit_with_code(128);
            }
        }
    }

    let mut walk = repo.rev_walk(tips);
    if !hidden.is_empty() {
        walk = walk.with_hidden(hidden);
    }
    let Ok(iter) = walk.all() else {
        eprintln!("fatal: rev-walk failed");
        return exit_with_code(128);
    };

    let mut commits: Vec<gix::ObjectId> = Vec::new();
    for info in iter.flatten() {
        commits.push(info.id);
        if !reverse && pathspecs.is_empty() {
            if let Some(n) = limit {
                if commits.len() >= n {
                    break;
                }
            }
        }
    }
    if reverse {
        commits.reverse();
    }

    let mut printed = 0usize;
    for cid in commits {
        if let Some(n) = limit {
            if printed >= n {
                break;
            }
        }
        let Ok(commit) = repo.find_commit(cid) else {
            continue;
        };
        let changes = if !pathspecs.is_empty() || diff_mode.is_some() {
            commit_changed_files(repo, &commit).unwrap_or_default()
        } else {
            Vec::new()
        };
        if !pathspecs.is_empty()
            && !changes
                .iter()
                .any(|(_, p, _, _)| matches_pathspecs(p, &pathspecs))
        {
            continue;
        }

        if printed > 0 && custom_format.is_none() && !oneline {
            println!();
        }
        print_commit_header(&commit, custom_format.as_deref(), oneline);

        if let Some(mode) = diff_mode {
            for (st, p, ob, nb) in &changes {
                if matches_pathspecs(p, &pathspecs) {
                    emit_diff_entry(mode, *st, p, ob.as_deref(), nb.as_deref(), false);
                }
            }
        }
        printed += 1;
    }

    ExitCode::SUCCESS
}

fn cmd_show(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut diff_mode: Option<DiffOutputMode> = None;
    let mut no_patch = false;
    let mut oneline = false;
    let mut custom_format: Option<String> = None;
    let mut target: Option<String> = None;

    let (pre, post) = split_and_normalize_args(args, &["--format"], |_| None);
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return fallback_l3(&format!("show option '{e}'")),
    } {
        match arg {
            Long("stat") => diff_mode = Some(DiffOutputMode::Stat),
            Long("name-only") => diff_mode = Some(DiffOutputMode::NameOnly),
            Long("name-status") => diff_mode = Some(DiffOutputMode::NameStatus),
            Short('s') | Long("no-patch") => no_patch = true,
            Long("oneline") => oneline = true,
            Long("format") => {
                if let Ok(v) = opt_val_str(&mut parser) {
                    custom_format = Some(v);
                }
            }
            Value(v) => {
                if target.is_none() {
                    target = Some(v.to_string_lossy().into_owned());
                }
            }
            other => return fallback_arg("show", other),
        }
    }
    if target.is_none() {
        target = post.first().cloned();
    }

    let spec = target.as_deref().unwrap_or("HEAD");
    let Ok(id) = repo.rev_parse_single(spec) else {
        eprintln!("fatal: invalid object name '{spec}'");
        return exit_with_code(128);
    };
    let Ok(obj) = repo.find_object(id.detach()) else {
        eprintln!("fatal: object not found '{spec}'");
        return exit_with_code(128);
    };

    match obj.kind {
        Kind::Blob | Kind::Tag => {
            let _ = std::io::stdout().write_all(&obj.data);
            ExitCode::SUCCESS
        }
        Kind::Tree => {
            if let Ok(tree) = obj.try_into_tree() {
                println!("tree {spec}\n");
                for entry in tree.iter().flatten() {
                    let suffix = if entry.mode().is_tree() { "/" } else { "" };
                    println!("{}{suffix}", entry.filename().to_str_lossy());
                }
            }
            ExitCode::SUCCESS
        }
        Kind::Commit => {
            let commit = obj.into_commit();
            print_commit_header(&commit, custom_format.as_deref(), oneline);
            if no_patch {
                return ExitCode::SUCCESS;
            }
            let mode = diff_mode.unwrap_or(DiffOutputMode::Patch(3));
            if matches!(mode, DiffOutputMode::Patch(_)) {
                println!();
            }
            let changes = commit_changed_files(repo, &commit).unwrap_or_default();
            for (st, p, ob, nb) in &changes {
                emit_diff_entry(mode, *st, p, ob.as_deref(), nb.as_deref(), false);
            }
            ExitCode::SUCCESS
        }
    }
}

fn cmd_diff(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut cached = false;
    let mut diff_mode: Option<DiffOutputMode> = None;
    let mut context: u32 = 3;
    let mut revs: Vec<String> = Vec::new();
    let mut pathspecs: Vec<String> = Vec::new();

    let (pre, post) = split_and_normalize_args(args, &["-U", "--unified"], |_| None);
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return fallback_l3(&format!("diff option '{e}'")),
    } {
        match arg {
            Long("cached") | Long("staged") => cached = true,
            Long("name-only") => diff_mode = Some(DiffOutputMode::NameOnly),
            Long("name-status") => diff_mode = Some(DiffOutputMode::NameStatus),
            Long("stat") => diff_mode = Some(DiffOutputMode::Stat),
            Long("numstat") => diff_mode = Some(DiffOutputMode::Numstat),
            Long("no-color") | Long("patch") | Short('p') => {}
            Long("color") => {
                if let Err(code) = check_color_never("diff", &mut parser) {
                    return code;
                }
            }
            Short('U') | Long("unified") => {
                context = opt_val_str(&mut parser)
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(3);
            }
            Value(v) => {
                let s = v.to_string_lossy().into_owned();
                if let Some((l, r)) = s.split_once("..") {
                    revs.push(if l.is_empty() { "HEAD" } else { l }.to_string());
                    revs.push(if r.is_empty() { "HEAD" } else { r }.to_string());
                } else if revs.len() < 2 && repo.rev_parse_single(s.as_str()).is_ok() {
                    revs.push(s);
                } else {
                    pathspecs.push(s);
                }
            }
            other => return fallback_arg("diff", other),
        }
    }
    pathspecs.extend(post.iter().cloned());

    let load_tree_map = |rev: &str| -> Result<BTreeMap<String, Vec<u8>>, String> {
        let tree_id = readonly_ext::resolve_tree_id(repo, rev)?;
        let mut blobs = BTreeMap::new();
        collect_tree_blobs(repo, tree_id, "", &mut blobs)?;
        let mut content = BTreeMap::new();
        for (p, (oid, _)) in blobs {
            if let Ok(o) = repo.find_object(oid) {
                content.insert(p, o.data.clone());
            }
        }
        Ok(content)
    };

    let load_index_map = || -> Result<BTreeMap<String, Vec<u8>>, String> {
        let blobs = index_blobs(repo)?;
        let mut content = BTreeMap::new();
        for (p, (oid, _)) in blobs {
            if let Ok(o) = repo.find_object(oid) {
                content.insert(p, o.data.clone());
            }
        }
        Ok(content)
    };

    let load_worktree_map = |tracked: &BTreeMap<String, Vec<u8>>| -> BTreeMap<String, Vec<u8>> {
        let mut content = BTreeMap::new();
        if let Some(wt) = repo.workdir() {
            for p in tracked.keys() {
                if let Ok(bytes) = std::fs::read(wt.join(p)) {
                    content.insert(p.clone(), bytes);
                }
            }
        }
        content
    };

    let (old_map, new_map) = if revs.len() >= 2 {
        match (load_tree_map(&revs[0]), load_tree_map(&revs[1])) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(e), _) | (_, Err(e)) => {
                eprintln!("{e}");
                return exit_with_code(128);
            }
        }
    } else if cached {
        let rev = revs.first().map(|s| s.as_str()).unwrap_or("HEAD");
        let old = load_tree_map(rev).unwrap_or_default();
        let new = match load_index_map() {
            Ok(m) => m,
            Err(e) => {
                eprintln!("{e}");
                return exit_with_code(128);
            }
        };
        (old, new)
    } else if revs.len() == 1 {
        let old = match load_tree_map(&revs[0]) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("{e}");
                return exit_with_code(128);
            }
        };
        let new = load_worktree_map(&old);
        (old, new)
    } else {
        let old = match load_index_map() {
            Ok(m) => m,
            Err(e) => {
                eprintln!("{e}");
                return exit_with_code(128);
            }
        };
        let new = load_worktree_map(&old);
        (old, new)
    };

    let mode = diff_mode.unwrap_or(DiffOutputMode::Patch(context));
    for (st, p, ob, nb) in diff_blob_maps(&old_map, &new_map, &pathspecs, |a, b| a == b) {
        emit_diff_entry(mode, st, p, ob.map(Vec::as_slice), nb.map(Vec::as_slice), false);
    }

    ExitCode::SUCCESS
}

fn cmd_branch(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut show_all = false;
    let mut show_remotes = false;
    let mut verbose = false;
    let mut show_current = false;

    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return fallback_l3(&format!("branch '{e}'")),
    } {
        match arg {
            Short('a') | Long("all") => show_all = true,
            Short('r') | Long("remotes") => show_remotes = true,
            Short('v') | Long("verbose") => verbose = true,
            Long("show-current") => show_current = true,
            Short('l') | Long("list") | Long("no-color") => {}
            Long("color") => {
                if let Err(code) = check_color_never("branch", &mut parser) {
                    return code;
                }
            }
            // Any branch creation/deletion/rename falls back to L3
            other => return fallback_arg("branch", other),
        }
    }

    let current = repo
        .head_name()
        .ok()
        .flatten()
        .map(|n| n.as_bstr().to_str_lossy().into_owned());

    if show_current {
        if let Some(ref cur) = current {
            if let Some(short) = cur.strip_prefix("refs/heads/") {
                println!("{short}");
            }
        }
        return ExitCode::SUCCESS;
    }

    let Ok(refs) = repo.references() else {
        return exit_with_code(128);
    };

    let mut entries: Vec<(bool, String, Option<gix::ObjectId>)> = Vec::new();
    if !show_remotes {
        if let Ok(local) = refs.local_branches() {
            for r in local.flatten() {
                let full = r.name().as_bstr().to_str_lossy().into_owned();
                let short = full.strip_prefix("refs/heads/").unwrap_or(&full).to_string();
                let is_cur = current.as_deref() == Some(full.as_str());
                let oid = r.into_fully_peeled_id().ok().map(|id| id.detach());
                entries.push((is_cur, short, oid));
            }
        }
    }
    if show_remotes || show_all {
        if let Ok(remote) = refs.remote_branches() {
            for r in remote.flatten() {
                let full = r.name().as_bstr().to_str_lossy().into_owned();
                let short = full.strip_prefix("refs/remotes/").unwrap_or(&full).to_string();
                let label = if show_all { format!("remotes/{short}") } else { short };
                let oid = r.into_fully_peeled_id().ok().map(|id| id.detach());
                entries.push((false, label, oid));
            }
        }
    }

    entries.sort_by(|a, b| a.1.cmp(&b.1));
    for (is_cur, name, oid) in entries {
        let mark = if is_cur { '*' } else { ' ' };
        if verbose {
            let extra = oid
                .map(|id| {
                    let short = short_hex(&id, 7);
                    let subj = repo
                        .find_commit(id)
                        .ok()
                        .and_then(|c| {
                            c.message_raw_sloppy()
                                .lines()
                                .next()
                                .map(|l| l.to_str_lossy().into_owned())
                        })
                        .unwrap_or_default();
                    format!(" {short} {subj}")
                })
                .unwrap_or_default();
            println!("{mark} {name}{extra}");
        } else {
            println!("{mark} {name}");
        }
    }
    ExitCode::SUCCESS
}

fn cmd_tag(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return fallback_l3(&format!("tag '{e}'")),
    } {
        match arg {
            Short('l') | Long("list") => {}
            other => return fallback_arg("tag", other),
        }
    }

    let Ok(refs) = repo.references() else {
        return exit_with_code(128);
    };
    let mut names = Vec::new();
    if let Ok(tags) = refs.tags() {
        for r in tags.flatten() {
            let full = r.name().as_bstr().to_str_lossy().into_owned();
            names.push(full.strip_prefix("refs/tags/").unwrap_or(&full).to_string());
        }
    }
    names.sort();
    for n in names {
        println!("{n}");
    }
    ExitCode::SUCCESS
}

fn cmd_ls_files(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut zero = false;
    let mut pathspecs: Vec<String> = Vec::new();

    let (pre, post) = split_and_normalize_args(args, &[], |_| None);
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return fallback_l3(&format!("ls-files option '{e}'")),
    } {
        match arg {
            Short('c') | Long("cached") => {}
            Short('z') => zero = true,
            Value(v) => pathspecs.push(v.to_string_lossy().into_owned()),
            other => return fallback_arg("ls-files", other),
        }
    }
    pathspecs.extend(post.iter().cloned());

    let Ok(index) = repo.index_or_empty() else {
        return exit_with_code(128);
    };
    let term = if zero { '\0' } else { '\n' };
    for entry in index.entries() {
        let p = entry.path(&index).to_str_lossy();
        if matches_pathspecs(&p, &pathspecs) {
            print!("{p}{term}");
        }
    }
    ExitCode::SUCCESS
}

fn cmd_ls_tree(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut recursive = false;
    let mut name_only = false;
    let mut rev: Option<String> = None;
    let mut pathspecs: Vec<String> = Vec::new();

    let (pre, post) = split_and_normalize_args(args, &[], |_| None);
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return fallback_l3(&format!("ls-tree option '{e}'")),
    } {
        match arg {
            Short('r') => recursive = true,
            Long("name-only") => name_only = true,
            Value(v) => {
                let s = v.to_string_lossy().into_owned();
                if rev.is_none() {
                    rev = Some(s);
                } else {
                    pathspecs.push(s);
                }
            }
            other => return fallback_arg("ls-tree", other),
        }
    }
    pathspecs.extend(post.iter().cloned());

    let Some(rev_str) = rev else {
        eprintln!("usage: git ls-tree [-r] [--name-only] <tree-ish>");
        return exit_with_code(129);
    };
    let tree_id = match readonly_ext::resolve_tree_id(repo, &rev_str) {
        Ok(id) => id,
        Err(e) => {
            eprintln!("{e}");
            return exit_with_code(128);
        }
    };

    if recursive {
        let mut blobs = BTreeMap::new();
        if let Err(e) = collect_tree_blobs(repo, tree_id, "", &mut blobs) {
            eprintln!("{e}");
            return exit_with_code(128);
        }
        for (p, (oid, mode)) in blobs {
            if !matches_pathspecs(&p, &pathspecs) {
                continue;
            }
            if name_only {
                println!("{p}");
            } else {
                println!("{mode:06o} blob {oid}\t{p}");
            }
        }
    } else if let Ok(tree) = repo.find_object(tree_id).map(|o| o.into_tree()) {
        for entry in tree.iter().flatten() {
            let p = entry.filename().to_str_lossy();
            if !matches_pathspecs(&p, &pathspecs) {
                continue;
            }
            if name_only {
                println!("{p}");
            } else {
                let kind = if entry.mode().is_tree() { "tree" } else { "blob" };
                println!("{:06o} {kind} {}\t{p}", entry.mode().value(), entry.object_id());
            }
        }
    }
    ExitCode::SUCCESS
}

fn cmd_cat_file(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut mode: Option<char> = None;
    let mut spec: Option<String> = None;

    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return fallback_l3(&format!("cat-file '{e}'")),
    } {
        match arg {
            Short(c @ ('e' | 't' | 's' | 'p')) => mode = Some(c),
            Value(v) => {
                if spec.is_none() {
                    spec = Some(v.to_string_lossy().into_owned());
                }
            }
            other => return fallback_arg("cat-file", other),
        }
    }

    let (Some(mode), Some(spec)) = (mode, spec) else {
        eprintln!("usage: git cat-file (-t | -s | -p | -e) <object>");
        return exit_with_code(129);
    };
    let Ok(id) = repo.rev_parse_single(spec.as_str()) else {
        if mode == 'e' {
            return exit_with_code(1);
        }
        eprintln!("fatal: Not a valid object name {spec}");
        return exit_with_code(128);
    };
    let Ok(obj) = repo.find_object(id.detach()) else {
        return exit_with_code(1);
    };
    match mode {
        'e' => ExitCode::SUCCESS,
        't' => {
            println!("{}", readonly_ext::kind_name(obj.kind));
            ExitCode::SUCCESS
        }
        's' => {
            println!("{}", obj.data.len());
            ExitCode::SUCCESS
        }
        'p' => {
            if obj.kind == Kind::Tree {
                if let Ok(tree) = obj.try_into_tree() {
                    for entry in tree.iter().flatten() {
                        let kind = if entry.mode().is_tree() { "tree" } else { "blob" };
                        println!(
                            "{:06o} {kind} {}\t{}",
                            entry.mode().value(),
                            entry.object_id(),
                            entry.filename().to_str_lossy()
                        );
                    }
                }
            } else {
                let _ = std::io::stdout().write_all(&obj.data);
            }
            ExitCode::SUCCESS
        }
        _ => unreachable!(),
    }
}

fn cmd_blame(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut file_path: Option<String> = None;
    let mut rev: Option<String> = None;
    let mut line_range: Option<(usize, usize)> = None;

    let (pre, post) = split_and_normalize_args(args, &["-L"], |_| None);
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return fallback_l3(&format!("blame option '{e}'")),
    } {
        match arg {
            Short('L') => {
                if let Ok(v) = opt_val_str(&mut parser) {
                    if let Some((s, e)) = v.split_once(',') {
                        if let (Ok(st), Ok(en)) = (s.parse::<usize>(), e.parse::<usize>()) {
                            line_range = Some((st.max(1), en));
                        }
                    }
                }
            }
            Value(v) => {
                let s = v.to_string_lossy().into_owned();
                if file_path.is_none() {
                    file_path = Some(s);
                } else {
                    rev = file_path.replace(s);
                }
            }
            other => return fallback_arg("blame", other),
        }
    }
    if let Some(f) = post.first() {
        if let Some(prev) = file_path.replace(f.clone()) {
            rev = Some(prev);
        }
    }

    let Some(rel_path) = file_path else {
        eprintln!("usage: git blame [-L start,end] [<rev>] <file>");
        return exit_with_code(129);
    };
    let start_id = if let Some(ref r) = rev {
        match repo.rev_parse_single(r.as_str()) {
            Ok(id) => id.detach(),
            Err(e) => {
                eprintln!("fatal: {e}");
                return exit_with_code(128);
            }
        }
    } else {
        match repo.head_id() {
            Ok(id) => id.detach(),
            Err(e) => {
                eprintln!("fatal: {e}");
                return exit_with_code(128);
            }
        }
    };

    let Ok(outcome) = repo.blame_file(
        rel_path.as_str().into(),
        start_id,
        gix::repository::blame_file::Options::default(),
    ) else {
        eprintln!("fatal: cannot blame '{rel_path}'");
        return exit_with_code(128);
    };

    for (entry, entry_lines) in outcome.entries_with_lines() {
        let cid = entry.commit_id;
        let author = repo
            .find_commit(cid)
            .ok()
            .and_then(|c| c.author().ok().map(|a| a.name.to_str_lossy().into_owned()))
            .unwrap_or_else(|| "unknown".to_string());
        let base_line = entry.start_in_blamed_file as usize + 1;
        for (offset, line) in entry_lines.iter().enumerate() {
            let lineno = base_line + offset;
            if let Some((st, en)) = line_range {
                if lineno < st || lineno > en {
                    continue;
                }
            }
            let text = line.to_str_lossy();
            let text_trimmed = text.trim_end_matches('\n');
            println!("{} ({:<12} {:>4}) {text_trimmed}", short_hex(&cid, 8), author, lineno);
        }
    }
    ExitCode::SUCCESS
}

fn cmd_remote(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut verbose = false;
    let mut positional: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return fallback_l3(&format!("remote '{e}'")),
    } {
        match arg {
            Short('v') | Long("verbose") => verbose = true,
            Value(v) => positional.push(v.to_string_lossy().into_owned()),
            other => return fallback_arg("remote", other),
        }
    }

    let get_url = match positional.as_slice() {
        [] => None,
        [sub, target] if sub == "get-url" => Some(target.as_str()),
        [first, ..] => return fallback_l3(&format!("remote '{first}'")),
    };

    if let Some(target) = get_url {
        if let Ok(remote) = repo.find_remote(target) {
            if let Some(url) = remote.url(gix::remote::Direction::Fetch) {
                println!("{}", url.to_bstring().to_str_lossy());
                return ExitCode::SUCCESS;
            }
        }
        eprintln!("error: No such remote '{target}'");
        return exit_with_code(2);
    }

    let mut sorted: Vec<String> = repo.remote_names().into_iter().map(|n| n.to_string()).collect();
    sorted.sort();
    for name in sorted {
        if verbose {
            if let Ok(remote) = repo.find_remote(name.as_str()) {
                let fetch = remote
                    .url(gix::remote::Direction::Fetch)
                    .map(|u| u.to_bstring().to_str_lossy().into_owned())
                    .unwrap_or_default();
                let push = remote
                    .url(gix::remote::Direction::Push)
                    .map(|u| u.to_bstring().to_str_lossy().into_owned())
                    .unwrap_or_else(|| fetch.clone());
                println!("{name}\t{fetch} (fetch)");
                println!("{name}\t{push} (push)");
            }
        } else {
            println!("{name}");
        }
    }
    ExitCode::SUCCESS
}

fn cmd_config(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut list = false;
    let mut get = false;
    let mut positional: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return fallback_l3(&format!("config option '{e}'")),
    } {
        match arg {
            Short('l') | Long("list") => list = true,
            Long("get") => get = true,
            Long("local") => {}
            Value(v) => positional.push(v.to_string_lossy().into_owned()),
            other => return fallback_arg("config", other),
        }
    }

    if !list && positional.len() >= 2 {
        return fallback_l3("config write");
    }

    let snap = repo.config_snapshot();
    if list {
        for section in snap.sections() {
            let header = section.header();
            let sec_name = header.name().to_str_lossy();
            let sub = header.subsection_name().map(|s| s.to_str_lossy());
            for key in section.value_names() {
                if let Some(val) = section.value(key.as_str()) {
                    if let Some(ref s) = sub {
                        println!("{sec_name}.{s}.{key}={}", val.to_str_lossy());
                    } else {
                        println!("{sec_name}.{key}={}", val.to_str_lossy());
                    }
                }
            }
        }
        return ExitCode::SUCCESS;
    }

    if (get || positional.len() == 1) && !positional.is_empty() {
        let key = &positional[0];
        if let Some(val) = snap.string(key.as_str()) {
            println!("{}", val.to_str_lossy());
            return ExitCode::SUCCESS;
        }
        return exit_with_code(1);
    }

    fallback_l3("config")
}

fn cmd_rev_list(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut count_only = false;
    let mut reverse = false;
    let mut limit: Option<usize> = None;
    let mut rev: Option<String> = None;

    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return fallback_l3(&format!("rev-list option '{e}'")),
    } {
        match arg {
            Long("count") => count_only = true,
            Long("reverse") => reverse = true,
            Short('n') | Long("max-count") => {
                if let Ok(v) = opt_val_str(&mut parser) {
                    limit = v.parse::<usize>().ok();
                }
            }
            Value(v) => rev = Some(v.to_string_lossy().into_owned()),
            other => return fallback_arg("rev-list", other),
        }
    }

    let spec = rev.as_deref().unwrap_or("HEAD");
    let mut tips = Vec::new();
    let mut hidden = Vec::new();
    if parse_rev_range(repo, spec, &mut tips, &mut hidden).is_err() {
        return exit_with_code(128);
    }

    let mut walk = repo.rev_walk(tips);
    if !hidden.is_empty() {
        walk = walk.with_hidden(hidden);
    }
    let Ok(iter) = walk.all() else {
        return exit_with_code(128);
    };
    let mut ids: Vec<gix::ObjectId> = iter.flatten().map(|info| info.id).collect();
    if reverse {
        ids.reverse();
    }
    if let Some(n) = limit {
        ids.truncate(n);
    }
    if count_only {
        println!("{}", ids.len());
    } else {
        for id in ids {
            println!("{id}");
        }
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    nanocell_wasi_init_cwd::init_cwd();
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let mut git_dir: Option<PathBuf> = None;
    let mut work_tree: Option<PathBuf> = None;
    let mut sub_opt: Option<String> = None;
    let mut sub_args: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(raw_args);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return fallback_l3(&format!("option '{e}'")),
    } {
        match arg {
            Long("version") | Short('v') => {
                println!("git version 2.47.0 (nanocell-gitoxide)");
                return ExitCode::SUCCESS;
            }
            Long("help") | Short('h') => {
                println!(
                    "usage: git [-C <path>] <command> [<args>]\n\
                     Read-only L2 commands (gitoxide): status, diff, diff-tree, log, shortlog, show, grep, rev-parse, rev-list, merge-base, describe, branch, tag, show-ref, for-each-ref, symbolic-ref, ls-files, ls-tree, cat-file, blame, remote, config\n\
                     Write/network commands escalate automatically to L3 when available."
                );
                return ExitCode::SUCCESS;
            }
            Long("no-pager") | Short('P') => {}
            Short('C') => {
                if let Ok(dir) = opt_val_str(&mut parser) {
                    if let Err(e) = std::env::set_current_dir(&dir) {
                        eprintln!("fatal: cannot change to '{dir}': {e}");
                        return exit_with_code(128);
                    }
                }
            }
            Long("git-dir") => {
                if let Ok(p) = opt_val_str(&mut parser) {
                    git_dir = Some(PathBuf::from(p));
                }
            }
            Long("work-tree") => {
                if let Ok(p) = opt_val_str(&mut parser) {
                    work_tree = Some(PathBuf::from(p));
                }
            }
            Short('c') => {
                let _ = parser.value();
            }
            Value(v) => {
                sub_opt = Some(v.to_string_lossy().into_owned());
                if let Ok(rest) = parser.raw_args() {
                    sub_args = rest.map(|s| s.to_string_lossy().into_owned()).collect();
                }
                break;
            }
            other => return fallback_arg("git", other),
        }
    }

    let Some(sub) = sub_opt else {
        eprintln!("usage: git [--version] [--help] [-C <path>] <command> [<args>]");
        return exit_with_code(1);
    };

    // Fast-path write/network subcommands straight to L3 fallback sentinel without touching disk
    match sub.as_str() {
        "add" | "am" | "apply" | "bisect" | "checkout" | "cherry-pick" | "clean" | "clone"
        | "commit" | "fetch" | "gc" | "init" | "merge" | "mv" | "pull" | "push" | "rebase"
        | "reset" | "restore" | "revert" | "rm" | "stash" | "submodule" | "switch" | "worktree" => {
            return fallback_l3(&format!("subcommand '{sub}'"));
        }
        _ => {}
    }

    let repo = match open_repo(git_dir.as_deref(), work_tree.as_deref()) {
        Ok(r) => r,
        Err(msg) => {
            eprintln!("{msg}");
            return exit_with_code(128);
        }
    };

    match sub.as_str() {
        "rev-parse" => cmd_rev_parse(&repo, &sub_args),
        "status" => cmd_status(&repo, &sub_args),
        "log" => cmd_log(&repo, &sub_args),
        "show" => cmd_show(&repo, &sub_args),
        "diff" => cmd_diff(&repo, &sub_args),
        "branch" => cmd_branch(&repo, &sub_args),
        "tag" => cmd_tag(&repo, &sub_args),
        "ls-files" => cmd_ls_files(&repo, &sub_args),
        "ls-tree" => cmd_ls_tree(&repo, &sub_args),
        "cat-file" => cmd_cat_file(&repo, &sub_args),
        "blame" => cmd_blame(&repo, &sub_args),
        "remote" => cmd_remote(&repo, &sub_args),
        "config" => cmd_config(&repo, &sub_args),
        "rev-list" => cmd_rev_list(&repo, &sub_args),
        "grep" => readonly_ext::cmd_grep(&repo, &sub_args),
        "show-ref" => readonly_ext::cmd_show_ref(&repo, &sub_args),
        "for-each-ref" => readonly_ext::cmd_for_each_ref(&repo, &sub_args),
        "symbolic-ref" => readonly_ext::cmd_symbolic_ref(&repo, &sub_args),
        "describe" => readonly_ext::cmd_describe(&repo, &sub_args),
        "shortlog" => readonly_ext::cmd_shortlog(&repo, &sub_args),
        "diff-tree" => readonly_ext::cmd_diff_tree(&repo, &sub_args),
        "merge-base" => readonly_ext::cmd_merge_base(&repo, &sub_args),
        other => fallback_l3(&format!("subcommand '{other}'")),
    }
}
