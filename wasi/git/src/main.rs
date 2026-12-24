use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use gix::bstr::ByteSlice;
use gix::diff::blob::Algorithm;
use gix::object::Kind;
use gix::sec::Permission;
use lexopt::prelude::*;

thread_local! {
    static BUFFERED_STDOUT: RefCell<BufWriter<io::Stdout>> =
        RefCell::new(BufWriter::with_capacity(64 * 1024, io::stdout()));
}

pub(crate) fn flush_buffered_stdout() {
    let _ = BUFFERED_STDOUT.with(|cell| {
        let mut out = cell.borrow_mut();
        match out.flush() {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => std::process::exit(0),
            Err(e) => Err(e),
        }
    });
}

pub(crate) fn write_buffered_stdout(args: std::fmt::Arguments<'_>, newline: bool) {
    BUFFERED_STDOUT.with(|cell| {
        let mut out = cell.borrow_mut();
        let res = if newline {
            out.write_fmt(args).and_then(|()| out.write_all(b"\n"))
        } else {
            out.write_fmt(args)
        };
        if let Err(e) = res
            && e.kind() == io::ErrorKind::BrokenPipe
        {
            std::process::exit(0);
        }
    });
}

pub(crate) fn with_buffered_stdout(f: impl FnOnce(&mut BufWriter<io::Stdout>) -> io::Result<()>) {
    BUFFERED_STDOUT.with(|cell| {
        let mut out = cell.borrow_mut();
        if let Err(e) = f(&mut out)
            && e.kind() == io::ErrorKind::BrokenPipe
        {
            std::process::exit(0);
        }
    });
}

// GNU commands exit quietly and immediately when their output pipe closes (for example
// `git log | head`), using a 64 KiB BufWriter to avoid per-line/per-token WASI syscalls.
macro_rules! println {
    () => {{ crate::write_buffered_stdout(format_args!(""), true); }};
    ($($arg:tt)*) => {{ crate::write_buffered_stdout(format_args!($($arg)*), true); }};
}

macro_rules! print {
    ($($arg:tt)*) => {{ crate::write_buffered_stdout(format_args!($($arg)*), false); }};
}

macro_rules! eprintln {
    () => {{ use std::io::Write as _; let _ = std::writeln!(std::io::stderr()); }};
    ($($arg:tt)*) => {{ use std::io::Write as _; let _ = std::writeln!(std::io::stderr(), $($arg)*); }};
}

/// Flush output and terminate with `code` (WASI 0.3 collapses `ExitCode` to 0/1).
pub(crate) fn exit_with_code(code: i32) -> ExitCode {
    flush_buffered_stdout();
    let _ = std::io::stderr().flush();
    std::process::exit(code)
}

mod readonly_ext;

const OS_FALLBACK_PREFIX: &str = "nanocell-git: unsupported in read-only mode (requires OS Sandbox):";

pub(crate) enum GitErr {
    Fatal(String),
    Usage(&'static str),
    Code(i32),
    CodeMsg(i32, String),
    FallbackOs(String),
}

impl GitErr {
    pub(crate) fn fatal(msg: impl std::fmt::Display) -> Self {
        let s = msg.to_string();
        Self::Fatal(if s.starts_with("fatal: ") { s } else { format!("fatal: {s}") })
    }

    pub(crate) fn fallback_arg(cmd: &str, arg: lexopt::Arg<'_>) -> Self {
        let desc = match arg {
            Short(c) => format!("-{c}"),
            Long(s) => format!("--{s}"),
            Value(v) => v.to_string_lossy().into_owned(),
        };
        Self::FallbackOs(format!("{cmd} option '{desc}'"))
    }
}

pub(crate) type GitResult = Result<ExitCode, GitErr>;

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
        } else if a == "--" {
            return (pre, &args[i + 1..]);
        } else if let Some(mapped) = rewrite(a) {
            pre.push(mapped);
        } else {
            expect_val = value_flags.contains(&a.as_str());
            pre.push(a.clone());
        }
    }
    (pre, &[])
}

pub(crate) fn next_arg<'a>(
    cmd: &str,
    parser: &'a mut lexopt::Parser,
) -> Result<Option<lexopt::Arg<'a>>, GitErr> {
    parser.next().map_err(|e| GitErr::FallbackOs(format!("{cmd} option '{e}'")))
}

pub(crate) fn opt_val_str(parser: &mut lexopt::Parser) -> Result<String, String> {
    parser.value().map_err(|e| e.to_string())?.string().map_err(|e| e.to_string())
}

pub(crate) fn opt_maybe_val_str(parser: &mut lexopt::Parser) -> Result<Option<String>, String> {
    parser.optional_value().map(|v| v.string().map_err(|e| e.to_string())).transpose()
}

pub(crate) fn parse_usize_arg(parser: &mut lexopt::Parser) -> Option<usize> {
    opt_val_str(parser).ok().and_then(|s| s.parse().ok())
}

pub(crate) fn parse_opt_usize_arg(parser: &mut lexopt::Parser, default: usize) -> usize {
    opt_maybe_val_str(parser).ok().flatten().and_then(|s| s.parse().ok()).unwrap_or(default)
}

pub(crate) fn check_color_never(cmd: &str, parser: &mut lexopt::Parser) -> Result<(), GitErr> {
    match opt_maybe_val_str(parser) {
        Ok(Some(v)) if v == "never" => Ok(()),
        Ok(Some(v)) => Err(GitErr::FallbackOs(format!("{cmd} option '--color={v}'"))),
        Ok(None) => Err(GitErr::FallbackOs(format!("{cmd} option '--color'"))),
        Err(e) => Err(GitErr::FallbackOs(format!("{cmd} option '{e}'"))),
    }
}

// ==================== Repository & Formatting Helpers ====================

fn open_repo(git_dir: Option<&Path>, work_tree: Option<&Path>) -> Result<gix::Repository, GitErr> {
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
        gix::open_opts(gd, opts).map_err(GitErr::fatal)?
    } else {
        let cwd = std::env::current_dir().map_err(|e| GitErr::fatal(format!("cannot get cwd: {e}")))?;
        let (repo_path, _) = gix::discover::upwards(&cwd)
            .map_err(|_| GitErr::fatal("not a git repository (or any of the parent directories): .git"))?;
        gix::open_opts(repo_path.as_ref(), opts).map_err(GitErr::fatal)?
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

pub(crate) fn commit_subject(commit: &gix::Commit<'_>) -> String {
    commit.message().map(|m| m.title.to_str_lossy().into_owned()).unwrap_or_default()
}

pub(crate) fn load_blob(repo: &gix::Repository, id: gix::ObjectId) -> Option<Vec<u8>> {
    repo.find_object(id).ok().map(|o| o.detach().data)
}

fn dir_may_match_pathspecs(dir: &str, specs: &[String]) -> bool {
    if specs.is_empty() {
        return true;
    }
    specs.iter().any(|s| {
        let clean = s.trim_start_matches("./").trim_end_matches('/');
        if clean.is_empty() || clean == "." {
            return true;
        }
        dir == clean
            || (dir.len() > clean.len()
                && dir.starts_with(clean)
                && dir.as_bytes()[clean.len()] == b'/')
            || (clean.len() > dir.len()
                && clean.starts_with(dir)
                && clean.as_bytes()[dir.len()] == b'/')
    })
}

pub(crate) fn visit_tree_blobs(
    repo: &gix::Repository,
    tree_id: gix::ObjectId,
    pathspecs: &[String],
    visit: &mut impl FnMut(&str, gix::ObjectId, u32) -> std::ops::ControlFlow<()>,
) -> Result<std::ops::ControlFlow<()>, GitErr> {
    let mut prefix = String::new();
    visit_tree_blobs_rec(repo, tree_id, &mut prefix, pathspecs, visit)
}

fn visit_tree_blobs_rec(
    repo: &gix::Repository,
    tree_id: gix::ObjectId,
    prefix: &mut String,
    pathspecs: &[String],
    visit: &mut impl FnMut(&str, gix::ObjectId, u32) -> std::ops::ControlFlow<()>,
) -> Result<std::ops::ControlFlow<()>, GitErr> {
    let tree = repo.find_tree(tree_id).map_err(GitErr::fatal)?;
    let saved_len = prefix.len();
    for entry in tree.iter() {
        let entry = entry.map_err(GitErr::fatal)?;
        let name = entry.filename().to_str_lossy();
        if saved_len > 0 {
            prefix.push('/');
        }
        prefix.push_str(&name);
        if entry.mode().is_tree() {
            if dir_may_match_pathspecs(prefix, pathspecs) {
                let flow = visit_tree_blobs_rec(repo, entry.object_id(), prefix, pathspecs, visit)?;
                if flow.is_break() {
                    prefix.truncate(saved_len);
                    return Ok(std::ops::ControlFlow::Break(()));
                }
            }
        } else if matches_pathspecs(prefix, pathspecs)
            && visit(prefix, entry.object_id(), u32::from(entry.mode().value())).is_break()
        {
            prefix.truncate(saved_len);
            return Ok(std::ops::ControlFlow::Break(()));
        }
        prefix.truncate(saved_len);
    }
    Ok(std::ops::ControlFlow::Continue(()))
}

pub(crate) fn is_binary(data: &[u8]) -> bool {
    data[..data.len().min(8000)].contains(&0)
}

struct WriteHunkConsumer<'a, W: Write>(&'a mut W);

impl<W: Write> gix::diff::blob::unified_diff::ConsumeHunk for WriteHunkConsumer<'_, W> {
    type Out = ();

    fn consume_hunk(
        &mut self,
        h: gix::diff::blob::unified_diff::HunkHeader,
        lines: &[(gix::diff::blob::unified_diff::DiffLineKind, &[u8])],
    ) -> std::io::Result<()> {
        let b_hdr = if h.before_hunk_len == 0 { h.before_hunk_start.saturating_sub(1) } else { h.before_hunk_start };
        let a_hdr = if h.after_hunk_len == 0 { h.after_hunk_start.saturating_sub(1) } else { h.after_hunk_start };
        writeln!(self.0, "@@ -{b_hdr},{} +{a_hdr},{} @@", h.before_hunk_len, h.after_hunk_len)?;
        for &(kind, line) in lines {
            self.0.write_all(&[kind.to_prefix() as u8])?;
            self.0.write_all(line)?;
            if !line.ends_with(b"\n") {
                self.0.write_all(b"\n\\ No newline at end of file\n")?;
            }
        }
        Ok(())
    }

    fn finish(self) {}
}

pub(crate) fn write_unified_diff_bytes<W: Write>(
    out: &mut W,
    path: &str,
    old_bytes: Option<&[u8]>,
    new_bytes: Option<&[u8]>,
    context: u32,
) -> io::Result<()> {
    let (old, new) = (old_bytes.unwrap_or(&[]), new_bytes.unwrap_or(&[]));
    if old == new && old_bytes.is_some() && new_bytes.is_some() {
        return Ok(());
    }
    writeln!(out, "diff --git a/{path} b/{path}")?;
    if old_bytes.is_none() {
        out.write_all(b"new file mode 100644\n")?;
    } else if new_bytes.is_none() {
        out.write_all(b"deleted file mode 100644\n")?;
    }
    if is_binary(old) || is_binary(new) {
        writeln!(out, "Binary files a/{path} and b/{path} differ")?;
        return Ok(());
    }
    if old_bytes.is_some() {
        writeln!(out, "--- a/{path}")?;
    } else {
        out.write_all(b"--- /dev/null\n")?;
    }
    if new_bytes.is_some() {
        writeln!(out, "+++ b/{path}")?;
    } else {
        out.write_all(b"+++ /dev/null\n")?;
    }

    let input = gix::diff::blob::InternedInput::new(old, new);
    let diff = gix::diff::blob::Diff::compute(Algorithm::Histogram, &input);
    let ctx = gix::diff::blob::unified_diff::ContextSize::symmetrical(context);
    gix::diff::blob::UnifiedDiff::new(&diff, &input, WriteHunkConsumer(out), ctx).consume()
}

pub(crate) fn count_diff_lines(old: &[u8], new: &[u8]) -> (usize, usize) {
    if is_binary(old) || is_binary(new) {
        return (0, 0);
    }
    let input = gix::diff::blob::InternedInput::new(old, new);
    let diff = gix::diff::blob::Diff::compute(Algorithm::Histogram, &input);
    diff.hunks().fold((0, 0), |(add, del), h| {
        (add + (h.after.end - h.after.start) as usize, del + (h.before.end - h.before.start) as usize)
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiffOutputMode {
    NameOnly,
    NameStatus,
    Numstat,
    Stat,
    Patch(u32),
}

impl DiffOutputMode {
    pub(crate) fn needs_bytes(self) -> bool {
        matches!(self, Self::Numstat | Self::Stat | Self::Patch(_))
    }
}

pub(crate) struct TreeChange {
    pub status: char,
    pub path: String,
    pub old: Option<(gix::ObjectId, u32)>,
    pub new: Option<(gix::ObjectId, u32)>,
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
            if zero { print!("{status}\0{path}\0"); } else { println!("{status}\t{path}"); }
        }
        DiffOutputMode::Numstat => {
            let (add, del) = count_diff_lines(old.unwrap_or(&[]), new.unwrap_or(&[]));
            print!("{add}\t{del}\t{path}{term}");
        }
        DiffOutputMode::Stat => {
            let (add, del) = count_diff_lines(old.unwrap_or(&[]), new.unwrap_or(&[]));
            println!(" {path} | {} {}{}", add + del, "+".repeat(add.min(20)), "-".repeat(del.min(20)));
        }
        DiffOutputMode::Patch(ctx) => {
            with_buffered_stdout(|out| write_unified_diff_bytes(out, path, old, new, ctx));
        }
    }
}

pub(crate) fn emit_tree_change(repo: &gix::Repository, mode: DiffOutputMode, ch: &TreeChange, zero: bool) {
    let (ob, nb) = if mode.needs_bytes() {
        (ch.old.and_then(|(id, _)| load_blob(repo, id)), ch.new.and_then(|(id, _)| load_blob(repo, id)))
    } else {
        (None, None)
    };
    emit_diff_entry(mode, ch.status, &ch.path, ob.as_deref(), nb.as_deref(), zero);
}

/// Diff two trees via native `gix-diff` (`diff_tree_to_tree`) without loading blobs.
pub(crate) fn diff_trees(
    repo: &gix::Repository,
    old_tree_id: Option<gix::ObjectId>,
    new_tree_id: Option<gix::ObjectId>,
    pathspecs: &[String],
) -> Result<Vec<TreeChange>, GitErr> {
    use gix::object::tree::diff::ChangeDetached;
    let old_tree = old_tree_id.map(|id| repo.find_tree(id).map_err(GitErr::fatal)).transpose()?;
    let new_tree = new_tree_id.map(|id| repo.find_tree(id).map_err(GitErr::fatal)).transpose()?;
    let raw = repo
        .diff_tree_to_tree(old_tree.as_ref(), new_tree.as_ref(), Some(gix::diff::Options::default()))
        .map_err(GitErr::fatal)?;

    let mut out = Vec::new();
    for ch in raw {
        let tc = match ch {
            ChangeDetached::Addition { location, entry_mode, id, .. } if !entry_mode.is_tree() => {
                Some(TreeChange { status: 'A', path: location.to_str_lossy().into_owned(), old: None, new: Some((id, entry_mode.value().into())) })
            }
            ChangeDetached::Deletion { location, entry_mode, id, .. } if !entry_mode.is_tree() => {
                Some(TreeChange { status: 'D', path: location.to_str_lossy().into_owned(), old: Some((id, entry_mode.value().into())), new: None })
            }
            ChangeDetached::Modification { location, previous_entry_mode, previous_id, entry_mode, id }
                if !entry_mode.is_tree() || !previous_entry_mode.is_tree() =>
            {
                let path = location.to_str_lossy().into_owned();
                let old = (!previous_entry_mode.is_tree()).then_some((previous_id, previous_entry_mode.value().into()));
                let new = (!entry_mode.is_tree()).then_some((id, entry_mode.value().into()));
                let status = match (old.is_some(), new.is_some()) { (false, true) => 'A', (true, false) => 'D', _ => 'M' };
                Some(TreeChange { status, path, old, new })
            }
            _ => None,
        };
        if let Some(tc) = tc.filter(|c| matches_pathspecs(&c.path, pathspecs)) {
            out.push(tc);
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

/// Diff a commit against its first parent (or empty tree for root commits).
pub(crate) fn commit_tree_changes(
    repo: &gix::Repository,
    commit: &gix::Commit<'_>,
    pathspecs: &[String],
) -> Result<Vec<TreeChange>, GitErr> {
    let cur_tree = commit.tree_id().map_err(GitErr::fatal)?.detach();
    let parent_tree = commit
        .parent_ids()
        .next()
        .and_then(|pid| repo.find_commit(pid).ok()?.tree_id().ok().map(|t| t.detach()));
    diff_trees(repo, parent_tree, Some(cur_tree), pathspecs)
}

/// Diff a tree against the index via native `tree_index_status`.
fn diff_tree_to_index(
    repo: &gix::Repository,
    tree_id: gix::ObjectId,
    pathspecs: &[String],
) -> Result<Vec<TreeChange>, GitErr> {
    use gix::diff::index::ChangeRef;
    let index = repo.index_or_empty().map_err(GitErr::fatal)?;
    let mut out = Vec::new();
    repo.tree_index_status(
        &tree_id,
        &index,
        None,
        gix::status::tree_index::TrackRenames::Disabled,
        |change, _, _| {
            let tc = match change {
                ChangeRef::Addition { location, entry_mode, id, .. } => {
                    TreeChange { status: 'A', path: location.to_str_lossy().into_owned(), old: None, new: Some((id.into_owned(), entry_mode.bits())) }
                }
                ChangeRef::Deletion { location, entry_mode, id, .. } => {
                    TreeChange { status: 'D', path: location.to_str_lossy().into_owned(), old: Some((id.into_owned(), entry_mode.bits())), new: None }
                }
                ChangeRef::Modification { location, previous_entry_mode, previous_id, entry_mode, id, .. } => {
                    TreeChange { status: 'M', path: location.to_str_lossy().into_owned(), old: Some((previous_id.into_owned(), previous_entry_mode.bits())), new: Some((id.into_owned(), entry_mode.bits())) }
                }
                ChangeRef::Rewrite { location, source_entry_mode, source_id, entry_mode, id, copy, .. } => {
                    TreeChange { status: if copy { 'C' } else { 'R' }, path: location.to_str_lossy().into_owned(), old: Some((source_id.into_owned(), source_entry_mode.bits())), new: Some((id.into_owned(), entry_mode.bits())) }
                }
            };
            if matches_pathspecs(&tc.path, pathspecs) {
                out.push(tc);
            }
            Ok(std::ops::ControlFlow::Continue(()))
        },
    )
    .map_err(GitErr::fatal)?;
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

/// Stat-cache-backed index-to-worktree changes filtered by `pathspecs`.
fn index_worktree_changes(
    repo: &gix::Repository,
    pathspecs: &[String],
) -> Result<BTreeMap<String, (char, gix::ObjectId)>, GitErr> {
    use gix::status::index_worktree::Item as IwItem;
    use gix::status::plumbing::index_as_worktree::{Change as IwChange, EntryStatus};
    let iter = repo
        .status(gix::progress::Discard)
        .map_err(GitErr::fatal)?
        .untracked_files(gix::status::UntrackedFiles::None)
        .index_worktree_rewrites(None)
        .into_index_worktree_iter(Vec::new())
        .map_err(GitErr::fatal)?;
    let mut modified = BTreeMap::new();
    for item in iter.flatten() {
        if let IwItem::Modification { rela_path, entry, status: EntryStatus::Change(ch), .. } = item {
            let p = rela_path.to_str_lossy().into_owned();
            if matches_pathspecs(&p, pathspecs) {
                let st = if matches!(ch, IwChange::Removed) { 'D' } else { 'M' };
                modified.insert(p, (st, entry.id));
            }
        }
    }
    Ok(modified)
}

/// Parse a git revision spec (single, `^neg`, `a..b`, `a...b`, `a^@`, `a^!`) via `gix::revision::plumbing::Spec`.
pub(crate) fn parse_rev_spec_into(
    repo: &gix::Repository,
    spec: &str,
    tips: &mut Vec<gix::ObjectId>,
    hidden: &mut Vec<gix::ObjectId>,
) -> Result<(), GitErr> {
    use gix::revision::plumbing::Spec;
    let bad = || GitErr::fatal(format!("bad revision '{spec}'"));
    let peel = |id: gix::ObjectId| -> Result<gix::ObjectId, GitErr> {
        repo.find_object(id).map_err(|_| bad())?.peel_to_commit().map(|c| c.id).map_err(|_| bad())
    };
    match repo.rev_parse(spec).map_err(|_| bad())?.detach() {
        Spec::Include(id) => tips.push(peel(id)?),
        Spec::Exclude(id) => hidden.push(peel(id)?),
        Spec::Range { from, to } => {
            hidden.push(peel(from)?);
            tips.push(peel(to)?);
        }
        Spec::Merge { theirs, ours } => {
            let (l, r) = (peel(theirs)?, peel(ours)?);
            tips.extend([l, r]);
            if let Ok(bases) = repo.merge_bases_many(l, &[r]) {
                hidden.extend(bases.into_iter().map(|b| b.detach()));
            }
        }
        Spec::IncludeOnlyParents(id) => {
            let c = repo.find_commit(peel(id)?).map_err(GitErr::fatal)?;
            tips.extend(c.parent_ids().map(|p| p.detach()));
        }
        Spec::ExcludeParents(id) => {
            let cid = peel(id)?;
            tips.push(cid);
            let c = repo.find_commit(cid).map_err(GitErr::fatal)?;
            hidden.extend(c.parent_ids().map(|p| p.detach()));
        }
    }
    Ok(())
}

/// Shared commit-graph walker for `log`, `rev-list`, and `shortlog`.
/// Streams `walk.all()` via callback when `!reverse` to keep memory O(1).
pub(crate) fn walk_commits(
    repo: &gix::Repository,
    specs: &[String],
    mut tips: Vec<gix::ObjectId>,
    reverse: bool,
    mut visit: impl FnMut(gix::ObjectId) -> std::ops::ControlFlow<()>,
) -> Result<(), GitErr> {
    let mut hidden = Vec::new();
    if specs.is_empty() && tips.is_empty() {
        tips.push(repo.head_id().map_err(GitErr::fatal)?.detach());
    } else {
        for s in specs {
            parse_rev_spec_into(repo, s, &mut tips, &mut hidden)?;
        }
    }
    if tips.is_empty() {
        return Ok(());
    }
    let mut walk = repo.rev_walk(tips);
    if !hidden.is_empty() {
        walk = walk.with_hidden(hidden);
    }
    let iter = walk.all().map_err(|_| GitErr::fatal("rev-walk failed"))?;
    if !reverse {
        for info in iter.flatten() {
            if visit(info.id).is_break() {
                break;
            }
        }
    } else {
        let mut commits: Vec<gix::ObjectId> = iter.flatten().map(|info| info.id).collect();
        commits.reverse();
        for cid in commits {
            if visit(cid).is_break() {
                break;
            }
        }
    }
    Ok(())
}

pub(crate) fn matches_pathspecs(path: &str, specs: &[String]) -> bool {
    specs.is_empty()
        || specs.iter().any(|s| {
            let clean = s.trim_start_matches("./").trim_end_matches('/');
            clean.is_empty()
                || clean == "."
                || path == clean
                || (path.len() > clean.len()
                    && path.starts_with(clean)
                    && path.as_bytes()[clean.len()] == b'/')
        })
}

fn print_commit_header(commit: &gix::Commit<'_>, custom_format: Option<&str>, oneline: bool) {
    if let Some(fmt) = custom_format {
        println!("{}", format_commit_custom(fmt, commit));
    } else if oneline {
        println!("{} {}", short_hex(&commit.id().detach(), 7), commit_subject(commit));
    } else {
        println!("commit {}", commit.id());
        if let Ok(author) = commit.author() {
            println!("Author: {} <{}>", author.name.to_str_lossy(), author.email.to_str_lossy());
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

fn format_commit_custom(fmt: &str, commit: &gix::Commit<'_>) -> String {
    let id = commit.id().detach();
    let raw = commit.message_raw_sloppy();
    let msg = commit.message().ok();
    let subject = msg.as_ref().map(|m| m.title.to_str_lossy()).unwrap_or_default();
    let body = msg.as_ref().and_then(|m| m.body).map(|b| b.to_str_lossy()).unwrap_or_default();
    let author = commit.author().ok();
    let author_name = author.as_ref().map(|a| a.name.to_str_lossy()).unwrap_or_default();
    let author_email = author.as_ref().map(|a| a.email.to_str_lossy()).unwrap_or_default();
    let author_date = author.as_ref().and_then(|a| a.time().ok()).map(format_timestamp).unwrap_or_default();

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
                'B' => out.push_str(&raw.to_str_lossy()),
                'a' if i + 1 < chars.len() => {
                    i += 1;
                    match chars[i] {
                        'n' => out.push_str(&author_name),
                        'e' => out.push_str(&author_email),
                        'd' | 'i' | 'I' => out.push_str(&author_date),
                        other => { out.push_str("%a"); out.push(other); }
                    }
                }
                'n' => out.push('\n'),
                '%' => out.push('%'),
                other => { out.push('%'); out.push(other); }
            }
        } else {
            out.push(chars[i]);
        }
        i += 1;
    }
    out
}

fn print_tree_entries(tree: &gix::Tree<'_>, pathspecs: &[String], name_only: bool) {
    for entry in tree.iter().flatten() {
        let p = entry.filename().to_str_lossy();
        if !matches_pathspecs(&p, pathspecs) {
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

// ==================== Subcommands ====================

fn cmd_rev_parse(repo: &gix::Repository, args: &[String]) -> GitResult {
    let (mut abbrev_ref, mut quiet) = (false, false);
    let mut short_len: Option<usize> = None;
    let mut revs: Vec<String> = Vec::new();

    let (pre, post) = split_and_normalize_args(args, &[], |_| None);
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = next_arg("rev-parse", &mut parser)? {
        match arg {
            Long("show-toplevel") => {
                let wt = repo.workdir().ok_or_else(|| GitErr::fatal("this operation must be run in a work tree"))?;
                println!("{}", wt.display());
            }
            Long("git-dir") => println!("{}", repo.git_dir().display()),
            Long("git-common-dir") => println!("{}", repo.common_dir().display()),
            Long("is-inside-work-tree") => println!("{}", repo.workdir().is_some()),
            Long("is-bare-repository") => println!("{}", repo.is_bare()),
            Long("abbrev-ref") => abbrev_ref = true,
            Long("short") => short_len = Some(parse_opt_usize_arg(&mut parser, 7).max(4)),
            Long("verify") => {}
            Short('q') | Long("quiet") => quiet = true,
            Value(v) => revs.push(v.to_string_lossy().into_owned()),
            other => return Err(GitErr::fallback_arg("rev-parse", other)),
        }
    }
    revs.extend(post.iter().cloned());

    for r in revs {
        if abbrev_ref && r == "HEAD" {
            match repo.head_name() {
                Ok(Some(name)) => println!("{}", name.shorten()),
                Ok(None) => println!("HEAD"),
                Err(e) => return Err(if quiet { GitErr::Code(128) } else { GitErr::fatal(e) }),
            }
            continue;
        }
        match repo.rev_parse_single(r.as_str()) {
            Ok(id) => {
                let oid = id.detach();
                if let Some(len) = short_len { println!("{}", short_hex(&oid, len)); } else { println!("{oid}"); }
            }
            Err(e) => return Err(if quiet { GitErr::Code(128) } else { GitErr::fatal(format!("ambiguous argument '{r}': {e}")) }),
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_status(repo: &gix::Repository, args: &[String]) -> GitResult {
    let (mut short, mut show_branch) = (false, false);
    let mut untracked_files = gix::status::UntrackedFiles::Collapsed;
    let mut pathspecs: Vec<String> = Vec::new();

    let (pre, post) = split_and_normalize_args(args, &[], |a| match a {
        "-uno" => Some("--untracked-files=no".to_string()),
        "-uall" => Some("--untracked-files=all".to_string()),
        "-u" | "-unormal" => Some("--untracked-files=normal".to_string()),
        _ => None,
    });
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = next_arg("status", &mut parser)? {
        match arg {
            Short('s') | Long("short") => short = true,
            Long("porcelain") => match opt_maybe_val_str(&mut parser) {
                Ok(None) => short = true,
                Ok(Some(v)) if v == "v1" => short = true,
                Ok(Some(v)) => return Err(GitErr::FallbackOs(format!("status option '--porcelain={v}'"))),
                Err(e) => return Err(GitErr::FallbackOs(format!("status option '{e}'"))),
            },
            Short('b') | Long("branch") => show_branch = true,
            Long("untracked-files") => match opt_maybe_val_str(&mut parser) {
                Ok(None) => untracked_files = gix::status::UntrackedFiles::Collapsed,
                Ok(Some(v)) => untracked_files = match v.as_str() {
                    "no" => gix::status::UntrackedFiles::None,
                    "all" => gix::status::UntrackedFiles::Files,
                    "normal" => gix::status::UntrackedFiles::Collapsed,
                    _ => return Err(GitErr::FallbackOs(format!("status option '--untracked-files={v}'"))),
                },
                Err(e) => return Err(GitErr::FallbackOs(format!("status option '{e}'"))),
            },
            Long("ignored") => return Err(GitErr::FallbackOs("status --ignored".to_string())),
            Value(v) => pathspecs.push(v.to_string_lossy().into_owned()),
            other => return Err(GitErr::fallback_arg("status", other)),
        }
    }
    pathspecs.extend(post.iter().cloned());

    let branch_label = match repo.head_name() {
        Ok(Some(name)) => name.shorten().to_string(),
        Ok(None) => "HEAD (detached)".to_string(),
        Err(_) => "HEAD".to_string(),
    };

    let (mut staged, mut unstaged) = (BTreeMap::new(), BTreeMap::new());
    let mut untracked = Vec::new();

    if repo.workdir().is_some() {
        use gix::diff::index::ChangeRef;
        use gix::status::index_worktree::Item as IwItem;
        use gix::status::plumbing::index_as_worktree::{Change as IwChange, EntryStatus};

        let iter = repo
            .status(gix::progress::Discard)
            .map_err(GitErr::fatal)?
            .untracked_files(untracked_files)
            .tree_index_track_renames(gix::status::tree_index::TrackRenames::Disabled)
            .index_worktree_rewrites(None)
            .into_iter(Vec::new())
            .map_err(GitErr::fatal)?;

        for item in iter.flatten() {
            match item {
                gix::status::Item::TreeIndex(change) => {
                    let (ch, loc) = match change {
                        ChangeRef::Addition { location, .. } => ('A', location),
                        ChangeRef::Deletion { location, .. } => ('D', location),
                        ChangeRef::Modification { location, .. } => ('M', location),
                        ChangeRef::Rewrite { location, copy, .. } => (if copy { 'C' } else { 'R' }, location),
                    };
                    let p = loc.to_str_lossy().into_owned();
                    if matches_pathspecs(&p, &pathspecs) {
                        staged.insert(p, ch);
                    }
                }
                gix::status::Item::IndexWorktree(IwItem::Modification { rela_path, status, .. }) => {
                    let p = rela_path.to_str_lossy().into_owned();
                    if !matches_pathspecs(&p, &pathspecs) { continue; }
                    match status {
                        EntryStatus::Change(IwChange::Removed) => { unstaged.insert(p, 'D'); }
                        EntryStatus::Change(_) => { unstaged.insert(p, 'M'); }
                        EntryStatus::Conflict { .. } => { unstaged.insert(p, 'U'); }
                        EntryStatus::NeedsUpdate(_) | EntryStatus::IntentToAdd => {}
                    }
                }
                gix::status::Item::IndexWorktree(IwItem::DirectoryContents { entry, .. })
                    if matches!(entry.status, gix::dir::entry::Status::Untracked) =>
                {
                    let rel = entry.rela_path.to_str_lossy().into_owned();
                    if !matches_pathspecs(&rel, &pathspecs) { continue; }
                    match entry.disk_kind {
                        Some(gix::dir::entry::Kind::File | gix::dir::entry::Kind::Symlink) => untracked.push(rel),
                        Some(gix::dir::entry::Kind::Directory)
                            if matches!(untracked_files, gix::status::UntrackedFiles::Collapsed) =>
                        {
                            untracked.push(format!("{rel}/"));
                        }
                        _ => {}
                    }
                }
                gix::status::Item::IndexWorktree(_) => {}
            }
        }
        untracked.sort();
        untracked.dedup();
    } else {
        let head_tree = repo.head_tree_id_or_empty().map_err(GitErr::fatal)?.detach();
        for ch in diff_tree_to_index(repo, head_tree, &pathspecs)? {
            staged.insert(ch.path, ch.status);
        }
    }

    if short {
        if show_branch { println!("## {branch_label}"); }
        let mut all_tracked: BTreeMap<String, (char, char)> = BTreeMap::new();
        for (p, ch) in &staged { all_tracked.entry(p.clone()).or_insert((' ', ' ')).0 = *ch; }
        for (p, ch) in &unstaged { all_tracked.entry(p.clone()).or_insert((' ', ' ')).1 = *ch; }
        for (p, (x, y)) in &all_tracked { println!("{x}{y} {p}"); }
        for u in &untracked { println!("?? {u}"); }
        return Ok(ExitCode::SUCCESS);
    }

    println!("On branch {branch_label}");
    if staged.is_empty() && unstaged.is_empty() && untracked.is_empty() {
        println!("nothing to commit, working tree clean");
        return Ok(ExitCode::SUCCESS);
    }
    if !staged.is_empty() {
        println!("Changes to be committed:");
        for (p, ch) in &staged {
            let label = match ch { 'A' => "new file", 'D' => "deleted", _ => "modified" };
            println!("\t{label}:   {p}");
        }
        println!();
    }
    if !unstaged.is_empty() {
        println!("Changes not staged for commit:");
        for (p, ch) in &unstaged {
            println!("\t{}:   {p}", if *ch == 'D' { "deleted" } else { "modified" });
        }
        println!();
    }
    if !untracked.is_empty() {
        println!("Untracked files:");
        for u in &untracked { println!("\t{u}"); }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_log(repo: &gix::Repository, args: &[String]) -> GitResult {
    let (mut oneline, mut reverse) = (false, false);
    let (mut limit, mut diff_mode, mut custom_format, mut rev_spec) = (None, None, None, None);
    let mut pathspecs: Vec<String> = Vec::new();

    let (pre, post) = split_and_normalize_args(
        args,
        &["-n", "--max-count", "--format", "--pretty"],
        |a| (a.len() > 1 && a.starts_with('-') && a[1..].bytes().all(|b| b.is_ascii_digit()))
            .then(|| format!("--max-count={}", &a[1..])),
    );
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = next_arg("log", &mut parser)? {
        match arg {
            Long("oneline") => oneline = true,
            Long("stat") => diff_mode = Some(DiffOutputMode::Stat),
            Long("name-only") => diff_mode = Some(DiffOutputMode::NameOnly),
            Long("name-status") => diff_mode = Some(DiffOutputMode::NameStatus),
            Long("reverse") => reverse = true,
            Long("no-merges") | Long("no-decorate") => {}
            Long("decorate") => { let _ = opt_maybe_val_str(&mut parser); }
            Long("color") => check_color_never("log", &mut parser)?,
            Short('n') | Long("max-count") => limit = parse_usize_arg(&mut parser),
            Long("format") | Long("pretty") => {
                if let Ok(v) = opt_val_str(&mut parser) {
                    if v == "oneline" {
                        oneline = true;
                    } else {
                        let fmt = v.strip_prefix("format:").or_else(|| v.strip_prefix("tformat:")).unwrap_or(&v);
                        custom_format = Some(fmt.to_string());
                    }
                }
            }
            Value(val) => {
                let s = val.to_string_lossy().into_owned();
                if (rev_spec.is_none() && repo.rev_parse_single(s.as_str()).is_ok()) || s.contains("..") {
                    rev_spec = Some(s);
                } else {
                    pathspecs.push(s);
                }
            }
            other => return Err(GitErr::fallback_arg("log", other)),
        }
    }
    pathspecs.extend(post.iter().cloned());

    let specs: Vec<String> = rev_spec.into_iter().collect();
    let mut printed = 0usize;
    walk_commits(repo, &specs, Vec::new(), reverse, |cid| {
        if limit.is_some_and(|n| printed >= n) {
            return std::ops::ControlFlow::Break(());
        }
        let Ok(commit) = repo.find_commit(cid) else {
            return std::ops::ControlFlow::Continue(());
        };
        let changes = if !pathspecs.is_empty() || diff_mode.is_some() {
            commit_tree_changes(repo, &commit, &pathspecs).unwrap_or_default()
        } else {
            Vec::new()
        };
        if !pathspecs.is_empty() && changes.is_empty() {
            return std::ops::ControlFlow::Continue(());
        }
        if printed > 0 && custom_format.is_none() && !oneline {
            println!();
        }
        print_commit_header(&commit, custom_format.as_deref(), oneline);
        if let Some(mode) = diff_mode {
            for ch in &changes {
                emit_tree_change(repo, mode, ch, false);
            }
        }
        printed += 1;
        if limit.is_some_and(|n| printed >= n) {
            std::ops::ControlFlow::Break(())
        } else {
            std::ops::ControlFlow::Continue(())
        }
    })?;
    Ok(ExitCode::SUCCESS)
}

fn cmd_show(repo: &gix::Repository, args: &[String]) -> GitResult {
    let (mut no_patch, mut oneline) = (false, false);
    let (mut diff_mode, mut custom_format, mut target) = (None, None, None);

    let (pre, post) = split_and_normalize_args(args, &["--format"], |_| None);
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = next_arg("show", &mut parser)? {
        match arg {
            Long("stat") => diff_mode = Some(DiffOutputMode::Stat),
            Long("name-only") => diff_mode = Some(DiffOutputMode::NameOnly),
            Long("name-status") => diff_mode = Some(DiffOutputMode::NameStatus),
            Short('s') | Long("no-patch") => no_patch = true,
            Long("oneline") => oneline = true,
            Long("format") => custom_format = opt_val_str(&mut parser).ok(),
            Value(v) => { target.get_or_insert_with(|| v.to_string_lossy().into_owned()); }
            other => return Err(GitErr::fallback_arg("show", other)),
        }
    }
    if target.is_none() { target = post.first().cloned(); }

    let spec = target.as_deref().unwrap_or("HEAD");
    let id = repo.rev_parse_single(spec).map_err(|_| GitErr::fatal(format!("invalid object name '{spec}'")))?;
    let obj = repo.find_object(id.detach()).map_err(|_| GitErr::fatal(format!("object not found '{spec}'")))?;

    match obj.kind {
        Kind::Blob | Kind::Tag => { let _ = std::io::stdout().write_all(&obj.data); }
        Kind::Tree => {
            if let Ok(tree) = obj.try_into_tree() {
                println!("tree {spec}\n");
                for entry in tree.iter().flatten() {
                    println!("{}{}", entry.filename().to_str_lossy(), if entry.mode().is_tree() { "/" } else { "" });
                }
            }
        }
        Kind::Commit => {
            let commit = obj.into_commit();
            print_commit_header(&commit, custom_format.as_deref(), oneline);
            if !no_patch {
                let mode = diff_mode.unwrap_or(DiffOutputMode::Patch(3));
                if matches!(mode, DiffOutputMode::Patch(_)) { println!(); }
                for ch in commit_tree_changes(repo, &commit, &[])? {
                    emit_tree_change(repo, mode, &ch, false);
                }
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_diff(repo: &gix::Repository, args: &[String]) -> GitResult {
    let mut cached = false;
    let mut diff_mode: Option<DiffOutputMode> = None;
    let mut context: u32 = 3;
    let (mut revs, mut pathspecs) = (Vec::new(), Vec::new());

    let (pre, post) = split_and_normalize_args(args, &["-U", "--unified"], |_| None);
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = next_arg("diff", &mut parser)? {
        match arg {
            Long("cached") | Long("staged") => cached = true,
            Long("name-only") => diff_mode = Some(DiffOutputMode::NameOnly),
            Long("name-status") => diff_mode = Some(DiffOutputMode::NameStatus),
            Long("stat") => diff_mode = Some(DiffOutputMode::Stat),
            Long("numstat") => diff_mode = Some(DiffOutputMode::Numstat),
            Long("no-color") | Long("patch") | Short('p') => {}
            Long("color") => check_color_never("diff", &mut parser)?,
            Short('U') | Long("unified") => context = parse_usize_arg(&mut parser).unwrap_or(3) as u32,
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
            other => return Err(GitErr::fallback_arg("diff", other)),
        }
    }
    pathspecs.extend(post.iter().cloned());

    let mode = diff_mode.unwrap_or(DiffOutputMode::Patch(context));

    if revs.len() >= 2 {
        let t1 = readonly_ext::resolve_tree_id(repo, &revs[0])?;
        let t2 = readonly_ext::resolve_tree_id(repo, &revs[1])?;
        for ch in diff_trees(repo, Some(t1), Some(t2), &pathspecs)? {
            emit_tree_change(repo, mode, &ch, false);
        }
        return Ok(ExitCode::SUCCESS);
    }

    if cached {
        let tree_id = match revs.first() {
            Some(r) => readonly_ext::resolve_tree_id(repo, r)?,
            None => repo.head_tree_id_or_empty().map_err(GitErr::fatal)?.detach(),
        };
        for ch in diff_tree_to_index(repo, tree_id, &pathspecs)? {
            emit_tree_change(repo, mode, &ch, false);
        }
        return Ok(ExitCode::SUCCESS);
    }

    let wt = repo.workdir().ok_or_else(|| GitErr::fatal("this operation must be run in a work tree"))?;
    let iw_changes = index_worktree_changes(repo, &pathspecs)?;

    if revs.is_empty() {
        for (path, (st, oid)) in iw_changes {
            let (ob, nb) = if mode.needs_bytes() {
                (load_blob(repo, oid), (st != 'D').then(|| std::fs::read(wt.join(&path)).ok()).flatten())
            } else {
                (None, None)
            };
            emit_diff_entry(mode, st, &path, ob.as_deref(), nb.as_deref(), false);
        }
        return Ok(ExitCode::SUCCESS);
    }

    // Single rev vs worktree: union of (tree -> index) and (index -> worktree) changed paths
    let tree_id = readonly_ext::resolve_tree_id(repo, &revs[0])?;
    let mut candidates: BTreeMap<String, Option<gix::ObjectId>> = BTreeMap::new();
    for ch in diff_tree_to_index(repo, tree_id, &pathspecs)? {
        candidates.insert(ch.path, ch.old.map(|(id, _)| id));
    }
    for (p, (_, oid)) in iw_changes {
        candidates.entry(p).or_insert(Some(oid));
    }
    for (path, old_oid) in candidates {
        let old_bytes = old_oid.and_then(|id| load_blob(repo, id));
        let new_bytes = std::fs::read(wt.join(&path)).ok();
        let st = match (&old_bytes, &new_bytes) {
            (None, Some(_)) => 'A',
            (Some(_), None) => 'D',
            (Some(o), Some(n)) if o != n => 'M',
            _ => continue,
        };
        emit_diff_entry(mode, st, &path, old_bytes.as_deref(), new_bytes.as_deref(), false);
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_branch(repo: &gix::Repository, args: &[String]) -> GitResult {
    let (mut show_all, mut show_remotes, mut verbose, mut show_current) = (false, false, false, false);
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = next_arg("branch", &mut parser)? {
        match arg {
            Short('a') | Long("all") => show_all = true,
            Short('r') | Long("remotes") => show_remotes = true,
            Short('v') | Long("verbose") => verbose = true,
            Long("show-current") => show_current = true,
            Short('l') | Long("list") | Long("no-color") => {}
            Long("color") => check_color_never("branch", &mut parser)?,
            other => return Err(GitErr::fallback_arg("branch", other)),
        }
    }

    let current = repo.head_name().ok().flatten().map(|n| n.as_bstr().to_str_lossy().into_owned());
    if show_current {
        if let Some(short) = current.as_deref().and_then(|c| c.strip_prefix("refs/heads/")) {
            println!("{short}");
        }
        return Ok(ExitCode::SUCCESS);
    }

    let refs = repo.references().map_err(|_| GitErr::Code(128))?;
    let mut entries: Vec<(bool, String, Option<gix::ObjectId>)> = Vec::new();
    let mut push_ref = |r: gix::Reference<'_>, prefix: &str, label_prefix: &str, check_cur: bool| {
        let full = r.name().as_bstr().to_str_lossy().into_owned();
        let short = full.strip_prefix(prefix).unwrap_or(&full);
        let label = if label_prefix.is_empty() { short.to_string() } else { format!("{label_prefix}{short}") };
        let is_cur = check_cur && current.as_deref() == Some(full.as_str());
        let oid = r.into_fully_peeled_id().ok().map(|id| id.detach());
        entries.push((is_cur, label, oid));
    };
    if !show_remotes {
        if let Ok(local) = refs.local_branches() {
            for r in local.flatten() { push_ref(r, "refs/heads/", "", true); }
        }
    }
    if show_remotes || show_all {
        if let Ok(remote) = refs.remote_branches() {
            let lp = if show_all { "remotes/" } else { "" };
            for r in remote.flatten() { push_ref(r, "refs/remotes/", lp, false); }
        }
    }

    entries.sort_by(|a, b| a.1.cmp(&b.1));
    for (is_cur, name, oid) in entries {
        let mark = if is_cur { '*' } else { ' ' };
        if verbose {
            let extra = oid
                .map(|id| {
                    let subj = repo.find_commit(id).ok().map(|c| commit_subject(&c)).unwrap_or_default();
                    format!(" {} {subj}", short_hex(&id, 7))
                })
                .unwrap_or_default();
            println!("{mark} {name}{extra}");
        } else {
            println!("{mark} {name}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_tag(repo: &gix::Repository, args: &[String]) -> GitResult {
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = next_arg("tag", &mut parser)? {
        match arg {
            Short('l') | Long("list") => {}
            other => return Err(GitErr::fallback_arg("tag", other)),
        }
    }
    let refs = repo.references().map_err(|_| GitErr::Code(128))?;
    let mut names: Vec<String> = refs
        .tags()
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .map(|r| {
            let full = r.name().as_bstr().to_str_lossy();
            full.strip_prefix("refs/tags/").unwrap_or(&full).to_string()
        })
        .collect();
    names.sort();
    for n in names { println!("{n}"); }
    Ok(ExitCode::SUCCESS)
}

fn cmd_ls_files(repo: &gix::Repository, args: &[String]) -> GitResult {
    let mut zero = false;
    let mut pathspecs: Vec<String> = Vec::new();
    let (pre, post) = split_and_normalize_args(args, &[], |_| None);
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = next_arg("ls-files", &mut parser)? {
        match arg {
            Short('c') | Long("cached") => {}
            Short('z') => zero = true,
            Value(v) => pathspecs.push(v.to_string_lossy().into_owned()),
            other => return Err(GitErr::fallback_arg("ls-files", other)),
        }
    }
    pathspecs.extend(post.iter().cloned());

    let index = repo.index_or_empty().map_err(|_| GitErr::Code(128))?;
    let term = if zero { '\0' } else { '\n' };
    for entry in index.entries() {
        let p = entry.path(&index).to_str_lossy();
        if matches_pathspecs(&p, &pathspecs) { print!("{p}{term}"); }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_ls_tree(repo: &gix::Repository, args: &[String]) -> GitResult {
    let (mut recursive, mut name_only) = (false, false);
    let (mut rev, mut pathspecs) = (None, Vec::new());

    let (pre, post) = split_and_normalize_args(args, &[], |_| None);
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = next_arg("ls-tree", &mut parser)? {
        match arg {
            Short('r') => recursive = true,
            Long("name-only") => name_only = true,
            Value(v) => {
                let s = v.to_string_lossy().into_owned();
                if rev.is_none() { rev = Some(s); } else { pathspecs.push(s); }
            }
            other => return Err(GitErr::fallback_arg("ls-tree", other)),
        }
    }
    pathspecs.extend(post.iter().cloned());

    let rev_str = rev.ok_or(GitErr::Usage("usage: git ls-tree [-r] [--name-only] <tree-ish>"))?;
    let tree_id = readonly_ext::resolve_tree_id(repo, &rev_str)?;

    if recursive {
        let _ = visit_tree_blobs(repo, tree_id, &pathspecs, &mut |p, oid, mode| {
            if name_only {
                println!("{p}");
            } else {
                println!("{mode:06o} blob {oid}\t{p}");
            }
            std::ops::ControlFlow::Continue(())
        })?;
    } else if let Ok(tree) = repo.find_tree(tree_id) {
        print_tree_entries(&tree, &pathspecs, name_only);
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_cat_file(repo: &gix::Repository, args: &[String]) -> GitResult {
    let (mut mode, mut spec) = (None, None);
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = next_arg("cat-file", &mut parser)? {
        match arg {
            Short(c @ ('e' | 't' | 's' | 'p')) => mode = Some(c),
            Value(v) => { spec.get_or_insert_with(|| v.to_string_lossy().into_owned()); }
            other => return Err(GitErr::fallback_arg("cat-file", other)),
        }
    }
    let (Some(mode), Some(spec)) = (mode, spec) else {
        return Err(GitErr::Usage("usage: git cat-file (-t | -s | -p | -e) <object>"));
    };
    let Ok(id) = repo.rev_parse_single(spec.as_str()) else {
        return Err(if mode == 'e' { GitErr::Code(1) } else { GitErr::fatal(format!("Not a valid object name {spec}")) });
    };
    let oid = id.detach();
    match mode {
        'e' => {
            repo.find_header(oid).map_err(|_| GitErr::Code(1))?;
        }
        't' => {
            let hdr = repo.find_header(oid).map_err(|_| GitErr::Code(1))?;
            println!("{}", readonly_ext::kind_name(hdr.kind()));
        }
        's' => {
            let hdr = repo.find_header(oid).map_err(|_| GitErr::Code(1))?;
            println!("{}", hdr.size());
        }
        'p' => {
            let obj = repo.find_object(oid).map_err(|_| GitErr::Code(1))?;
            if obj.kind == Kind::Tree {
                if let Ok(tree) = obj.try_into_tree() { print_tree_entries(&tree, &[], false); }
            } else {
                flush_buffered_stdout();
                let mut stdout = io::stdout().lock();
                if let Err(e) = stdout.write_all(&obj.data)
                    && e.kind() == io::ErrorKind::BrokenPipe
                {
                    std::process::exit(0);
                }
            }
        }
        _ => unreachable!(),
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_blame(repo: &gix::Repository, args: &[String]) -> GitResult {
    let (mut file_path, mut rev, mut line_range) = (None, None, None);
    let (pre, post) = split_and_normalize_args(args, &["-L"], |_| None);
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = next_arg("blame", &mut parser)? {
        match arg {
            Short('L') => {
                if let Some((st, en)) = opt_val_str(&mut parser)
                    .ok()
                    .and_then(|v| v.split_once(',').and_then(|(s, e)| Some((s.parse::<usize>().ok()?, e.parse::<usize>().ok()?))))
                {
                    line_range = Some((st.max(1), en));
                }
            }
            Value(v) => {
                let s = v.to_string_lossy().into_owned();
                if file_path.is_none() { file_path = Some(s); } else { rev = file_path.replace(s); }
            }
            other => return Err(GitErr::fallback_arg("blame", other)),
        }
    }
    if let Some(f) = post.first() {
        if let Some(prev) = file_path.replace(f.clone()) { rev = Some(prev); }
    }

    let rel_path = file_path.ok_or(GitErr::Usage("usage: git blame [-L start,end] [<rev>] <file>"))?;
    let start_id = match rev.as_deref() {
        Some(r) => repo.rev_parse_single(r).map_err(GitErr::fatal)?.detach(),
        None => repo.head_id().map_err(GitErr::fatal)?.detach(),
    };
    let outcome = repo
        .blame_file(rel_path.as_str().into(), start_id, gix::repository::blame_file::Options::default())
        .map_err(|_| GitErr::fatal(format!("cannot blame '{rel_path}'")))?;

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
            if line_range.is_some_and(|(st, en)| lineno < st || lineno > en) { continue; }
            println!("{} ({:<12} {:>4}) {}", short_hex(&cid, 8), author, lineno, line.to_str_lossy().trim_end_matches('\n'));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_remote(repo: &gix::Repository, args: &[String]) -> GitResult {
    let mut verbose = false;
    let mut positional: Vec<String> = Vec::new();
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = next_arg("remote", &mut parser)? {
        match arg {
            Short('v') | Long("verbose") => verbose = true,
            Value(v) => positional.push(v.to_string_lossy().into_owned()),
            other => return Err(GitErr::fallback_arg("remote", other)),
        }
    }
    let get_url = match positional.as_slice() {
        [] => None,
        [sub, target] if sub == "get-url" => Some(target.as_str()),
        [first, ..] => return Err(GitErr::FallbackOs(format!("remote '{first}'"))),
    };
    if let Some(target) = get_url {
        if let Some(url) = repo.find_remote(target).ok().and_then(|r| r.url(gix::remote::Direction::Fetch).cloned()) {
            println!("{}", url.to_bstring().to_str_lossy());
            return Ok(ExitCode::SUCCESS);
        }
        return Err(GitErr::CodeMsg(2, format!("error: No such remote '{target}'")));
    }

    let mut sorted: Vec<String> = repo.remote_names().into_iter().map(|n| n.to_string()).collect();
    sorted.sort();
    for name in sorted {
        if verbose {
            if let Ok(remote) = repo.find_remote(name.as_str()) {
                let fetch = remote.url(gix::remote::Direction::Fetch).map(|u| u.to_bstring().to_str_lossy().into_owned()).unwrap_or_default();
                let push = remote.url(gix::remote::Direction::Push).map(|u| u.to_bstring().to_str_lossy().into_owned()).unwrap_or_else(|| fetch.clone());
                println!("{name}\t{fetch} (fetch)");
                println!("{name}\t{push} (push)");
            }
        } else {
            println!("{name}");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_config(repo: &gix::Repository, args: &[String]) -> GitResult {
    let (mut list, mut get) = (false, false);
    let mut positional: Vec<String> = Vec::new();
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = next_arg("config", &mut parser)? {
        match arg {
            Short('l') | Long("list") => list = true,
            Long("get") => get = true,
            Long("local") => {}
            Value(v) => positional.push(v.to_string_lossy().into_owned()),
            other => return Err(GitErr::fallback_arg("config", other)),
        }
    }
    if !list && positional.len() >= 2 {
        return Err(GitErr::FallbackOs("config write".to_string()));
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
        return Ok(ExitCode::SUCCESS);
    }
    if (get || positional.len() == 1) && !positional.is_empty() {
        return match snap.string(positional[0].as_str()) {
            Some(val) => { println!("{}", val.to_str_lossy()); Ok(ExitCode::SUCCESS) }
            None => Err(GitErr::Code(1)),
        };
    }
    Err(GitErr::FallbackOs("config".to_string()))
}

fn cmd_rev_list(repo: &gix::Repository, args: &[String]) -> GitResult {
    let (mut count_only, mut reverse) = (false, false);
    let (mut limit, mut rev) = (None, None);
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = next_arg("rev-list", &mut parser)? {
        match arg {
            Long("count") => count_only = true,
            Long("reverse") => reverse = true,
            Short('n') | Long("max-count") => limit = parse_usize_arg(&mut parser),
            Value(v) => rev = Some(v.to_string_lossy().into_owned()),
            other => return Err(GitErr::fallback_arg("rev-list", other)),
        }
    }
    let specs = vec![rev.unwrap_or_else(|| "HEAD".to_string())];
    let mut count = 0usize;
    let need_reverse = reverse && !count_only;
    walk_commits(repo, &specs, Vec::new(), need_reverse, |id| {
        if limit.is_some_and(|n| count >= n) {
            return std::ops::ControlFlow::Break(());
        }
        if !count_only {
            println!("{id}");
        }
        count += 1;
        if limit.is_some_and(|n| count >= n) {
            std::ops::ControlFlow::Break(())
        } else {
            std::ops::ControlFlow::Continue(())
        }
    })
    .map_err(|_| GitErr::Code(128))?;
    if count_only {
        println!("{count}");
    }
    Ok(ExitCode::SUCCESS)
}

fn dispatch() -> GitResult {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let (mut git_dir, mut work_tree, mut sub_opt) = (None, None, None);
    let mut sub_args: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(raw_args);
    while let Some(arg) = next_arg("git", &mut parser)? {
        match arg {
            Long("version") | Short('v') => {
                println!("git version 2.47.0 (nanocell-gitoxide)");
                return Ok(ExitCode::SUCCESS);
            }
            Long("help") | Short('h') => {
                println!(
                    "usage: git [-C <path>] <command> [<args>]\n\
                     Read-only Core Sandbox commands (gitoxide): status, diff, diff-tree, log, shortlog, show, grep, rev-parse, rev-list, merge-base, describe, branch, tag, show-ref, for-each-ref, symbolic-ref, ls-files, ls-tree, cat-file, blame, remote, config\n\
                     Write/network commands escalate automatically to OS Sandbox when available."
                );
                return Ok(ExitCode::SUCCESS);
            }
            Long("no-pager") | Short('P') => {}
            Short('C') => {
                if let Ok(dir) = opt_val_str(&mut parser) {
                    std::env::set_current_dir(&dir)
                        .map_err(|e| GitErr::fatal(format!("cannot change to '{dir}': {e}")))?;
                }
            }
            Long("git-dir") => git_dir = opt_val_str(&mut parser).ok().map(PathBuf::from),
            Long("work-tree") => work_tree = opt_val_str(&mut parser).ok().map(PathBuf::from),
            Short('c') => { let _ = parser.value(); }
            Value(v) => {
                sub_opt = Some(v.to_string_lossy().into_owned());
                if let Ok(rest) = parser.raw_args() {
                    sub_args = rest.map(|s| s.to_string_lossy().into_owned()).collect();
                }
                break;
            }
            other => return Err(GitErr::fallback_arg("git", other)),
        }
    }

    let Some(sub) = sub_opt else {
        return Err(GitErr::CodeMsg(1, "usage: git [--version] [--help] [-C <path>] <command> [<args>]".to_string()));
    };

    // Fast-path write/network subcommands straight to OS Sandbox fallback sentinel without touching disk
    if matches!(
        sub.as_str(),
        "add" | "am" | "apply" | "bisect" | "checkout" | "cherry-pick" | "clean" | "clone"
            | "commit" | "fetch" | "gc" | "init" | "merge" | "mv" | "pull" | "push" | "rebase"
            | "reset" | "restore" | "revert" | "rm" | "stash" | "submodule" | "switch" | "worktree"
    ) {
        return Err(GitErr::FallbackOs(format!("subcommand '{sub}'")));
    }

    let repo = open_repo(git_dir.as_deref(), work_tree.as_deref())?;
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
        other => Err(GitErr::FallbackOs(format!("subcommand '{other}'"))),
    }
}

fn main() -> ExitCode {
    nanocell_wasi_init_cwd::init_cwd();
    match dispatch() {
        Ok(code) => {
            flush_buffered_stdout();
            code
        }
        Err(GitErr::Fatal(msg)) => { eprintln!("{msg}"); exit_with_code(128) }
        Err(GitErr::Usage(msg)) => { eprintln!("{msg}"); exit_with_code(129) }
        Err(GitErr::Code(code)) => exit_with_code(code),
        Err(GitErr::CodeMsg(code, msg)) => { eprintln!("{msg}"); exit_with_code(code) }
        Err(GitErr::FallbackOs(detail)) => { eprintln!("{OS_FALLBACK_PREFIX} {detail}"); exit_with_code(1) }
    }
}
