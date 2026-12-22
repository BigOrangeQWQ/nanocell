use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use gix::bstr::ByteSlice;
use gix::diff::blob::Algorithm;
use gix::object::Kind;
use gix::sec::Permission;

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

const OS_FALLBACK_PREFIX: &str = "nanocell-git: unsupported in read-only mode (requires OS Sandbox):";

pub(crate) fn fallback_os(detail: &str) -> ExitCode {
    eprintln!("{OS_FALLBACK_PREFIX} {detail}");
    exit_with_code(1)
}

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

    if let Some(gd) = git_dir {
        let mut repo = gix::open_opts(gd, opts).map_err(|e| format!("fatal: {e}"))?;
        if let Some(wt) = work_tree {
            let _ = repo.set_workdir(wt.to_path_buf());
        }
        return Ok(repo);
    }

    let cwd = std::env::current_dir().map_err(|e| format!("fatal: cannot get cwd: {e}"))?;
    let (repo_path, _trust) = gix::discover::upwards(&cwd)
        .map_err(|_| "fatal: not a git repository (or any of the parent directories): .git".to_string())?;
    let mut repo = gix::open_opts(repo_path.as_ref(), opts)
        .map_err(|e| format!("fatal: {e}"))?;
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
    let secs = time.seconds;
    let offset = time.offset;
    let sign = if offset >= 0 { '+' } else { '-' };
    let abs_off = offset.unsigned_abs();
    let off_h = abs_off / 3600;
    let off_m = (abs_off % 3600) / 60;
    let local = secs + i64::from(offset);
    let days = local.div_euclid(86_400);
    let rem = local.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02} {hour:02}:{min:02}:{sec:02} {sign}{off_h:02}{off_m:02}")
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
pub(crate) fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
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

    let mut out = String::new();
    out.push_str(&format!("diff --git a/{path} b/{path}\n"));
    if old_bytes.is_none() {
        out.push_str("new file mode 100644\n");
    } else if new_bytes.is_none() {
        out.push_str("deleted file mode 100644\n");
    }

    if is_binary(old) || is_binary(new) {
        out.push_str(&format!("Binary files a/{path} and b/{path} differ\n"));
        return out;
    }

    let old_label = if old_bytes.is_some() {
        format!("a/{path}")
    } else {
        "/dev/null".to_string()
    };
    let new_label = if new_bytes.is_some() {
        format!("b/{path}")
    } else {
        "/dev/null".to_string()
    };
    out.push_str(&format!("--- {old_label}\n+++ {new_label}\n"));

    let input = gix::diff::blob::InternedInput::new(old, new);
    let diff = gix::diff::blob::Diff::compute(Algorithm::Histogram, &input);
    let mut hunk_out = String::new();
    let old_lines: Vec<&[u8]> = split_lines_keep_endings(old);
    let new_lines: Vec<&[u8]> = split_lines_keep_endings(new);

    let ctx = context as usize;
    let mut hunks: Vec<(std::ops::Range<u32>, std::ops::Range<u32>)> = Vec::new();
    for h in diff.hunks() {
        let before = h.before;
        let after = h.after;
        if let Some(last) = hunks.last_mut() {
            if before.start <= last.0.end + (ctx as u32) * 2
                && after.start <= last.1.end + (ctx as u32) * 2
            {
                last.0.end = before.end;
                last.1.end = after.end;
                continue;
            }
        }
        hunks.push((before, after));
    }

    // Build line-by-line hunks using `diff.hunks()` grouped by context
    let raw_hunks: Vec<_> = diff.hunks().collect();
    if raw_hunks.is_empty() {
        return out;
    }

    let mut groups: Vec<Vec<usize>> = Vec::new();
    for (idx, h) in raw_hunks.iter().enumerate() {
        if let Some(group) = groups.last_mut() {
            let prev = &raw_hunks[*group.last().unwrap()];
            if (h.before.start as usize) <= (prev.before.end as usize) + ctx * 2 {
                group.push(idx);
                continue;
            }
        }
        groups.push(vec![idx]);
    }

    for group in groups {
        let first = &raw_hunks[group[0]];
        let last = &raw_hunks[*group.last().unwrap()];
        let b_start = (first.before.start as usize).saturating_sub(ctx);
        let b_end = ((last.before.end as usize) + ctx).min(old_lines.len());
        let a_start = (first.after.start as usize).saturating_sub(ctx);
        let a_end = ((last.after.end as usize) + ctx).min(new_lines.len());

        let b_count = b_end - b_start;
        let a_count = a_end - a_start;
        let b_hdr = if b_count == 0 { b_start } else { b_start + 1 };
        let a_hdr = if a_count == 0 { a_start } else { a_start + 1 };
        hunk_out.push_str(&format!("@@ -{b_hdr},{b_count} +{a_hdr},{a_count} @@\n"));

        let mut cur_b = b_start;
        let mut cur_a = a_start;
        for idx in group {
            let h = &raw_hunks[idx];
            while cur_b < h.before.start as usize {
                append_diff_line(&mut hunk_out, ' ', old_lines[cur_b]);
                cur_b += 1;
                cur_a += 1;
            }
            while cur_b < h.before.end as usize {
                append_diff_line(&mut hunk_out, '-', old_lines[cur_b]);
                cur_b += 1;
            }
            while cur_a < h.after.end as usize {
                append_diff_line(&mut hunk_out, '+', new_lines[cur_a]);
                cur_a += 1;
            }
        }
        while cur_b < b_end {
            append_diff_line(&mut hunk_out, ' ', old_lines[cur_b]);
            cur_b += 1;
        }
    }

    out.push_str(&hunk_out);
    out
}

fn split_lines_keep_endings(bytes: &[u8]) -> Vec<&[u8]> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let mut lines = Vec::new();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            lines.push(&bytes[start..=i]);
            start = i + 1;
        }
    }
    if start < bytes.len() {
        lines.push(&bytes[start..]);
    }
    lines
}

fn append_diff_line(out: &mut String, prefix: char, line: &[u8]) {
    out.push(prefix);
    out.push_str(&String::from_utf8_lossy(line));
    if !line.ends_with(b"\n") {
        out.push_str("\n\\ No newline at end of file\n");
    }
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

pub(crate) fn matches_pathspecs(path: &str, specs: &[String]) -> bool {
    if specs.is_empty() {
        return true;
    }
    specs.iter().any(|s| {
        let clean = s.trim_start_matches("./").trim_end_matches('/');
        clean.is_empty() || clean == "." || path == clean || path.starts_with(&format!("{clean}/"))
    })
}

// ==================== Subcommands ====================

fn cmd_rev_parse(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut abbrev_ref = false;
    let mut short_len: Option<usize> = None;
    let mut verify = false;
    let mut quiet = false;
    let mut printed_any = false;
    let mut revs: Vec<String> = Vec::new();

    for a in args {
        match a.as_str() {
            "--show-toplevel" => {
                if let Some(wt) = repo.workdir() {
                    println!("{}", wt.display());
                    printed_any = true;
                } else {
                    eprintln!("fatal: this operation must be run in a work tree");
                    return exit_with_code(128);
                }
            }
            "--git-dir" => {
                println!("{}", repo.git_dir().display());
                printed_any = true;
            }
            "--git-common-dir" => {
                println!("{}", repo.common_dir().display());
                printed_any = true;
            }
            "--is-inside-work-tree" => {
                println!("{}", if repo.workdir().is_some() { "true" } else { "false" });
                printed_any = true;
            }
            "--is-bare-repository" => {
                println!("{}", if repo.is_bare() { "true" } else { "false" });
                printed_any = true;
            }
            "--abbrev-ref" => abbrev_ref = true,
            "--short" => short_len = Some(7),
            "--verify" => verify = true,
            "-q" | "--quiet" => quiet = true,
            "--" => {}
            s if s.starts_with("--short=") => {
                let n = s["--short=".len()..].parse::<usize>().unwrap_or(7).max(4);
                short_len = Some(n);
            }
            s if s.starts_with('-') => {
                return fallback_os(&format!("rev-parse option '{s}'"));
            }
            _ => revs.push(a.clone()),
        }
    }

    let _ = verify;
    for r in revs {
        if abbrev_ref && r == "HEAD" {
            match repo.head_name() {
                Ok(Some(name)) => {
                    println!("{}", name.shorten());
                    printed_any = true;
                    continue;
                }
                Ok(None) => {
                    println!("HEAD");
                    printed_any = true;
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
                printed_any = true;
            }
            Err(e) => {
                if !quiet {
                    eprintln!("fatal: ambiguous argument '{r}': {e}");
                }
                return exit_with_code(128);
            }
        }
    }

    if !printed_any {
        return ExitCode::SUCCESS;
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
    let mut porcelain = false;
    let mut show_branch = false;
    let mut untracked_mode = UntrackedMode::Normal;
    let mut pathspecs: Vec<String> = Vec::new();
    let mut end_opts = false;

    for a in args {
        if !end_opts && a == "--" {
            end_opts = true;
            continue;
        }
        if !end_opts && a.starts_with('-') {
            match a.as_str() {
                "-s" | "--short" => short = true,
                "--porcelain" | "--porcelain=v1" => {
                    porcelain = true;
                    short = true;
                }
                "-b" | "--branch" => show_branch = true,
                "-uno" | "--untracked-files=no" => untracked_mode = UntrackedMode::No,
                "-uall" | "--untracked-files=all" => untracked_mode = UntrackedMode::All,
                "-u" | "-unormal" | "--untracked-files" | "--untracked-files=normal" => {
                    untracked_mode = UntrackedMode::Normal;
                }
                "--ignored" => return fallback_os("status --ignored"),
                other => {
                    // git status -sb, -bs and similar clusters of the two boolean flags.
                    if other.starts_with('-')
                        && !other.starts_with("--")
                        && other.len() > 2
                        && other[1..].chars().all(|ch| ch == 's' || ch == 'b')
                    {
                        for ch in other[1..].chars() {
                            if ch == 's' {
                                short = true;
                            } else if ch == 'b' {
                                show_branch = true;
                            }
                        }
                    } else {
                        return fallback_os(&format!("status option '{other}'"));
                    }
                }
            }
            continue;
        }
        pathspecs.push(a.clone());
    }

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
    for (p, (idx_id, _)) in &idx_map {
        if !matches_pathspecs(p, &pathspecs) {
            continue;
        }
        match head_map.get(p) {
            None => {
                staged.insert(p.clone(), 'A');
            }
            Some((head_id, _)) if head_id != idx_id => {
                staged.insert(p.clone(), 'M');
            }
            _ => {}
        }
    }
    for p in head_map.keys() {
        if !matches_pathspecs(p, &pathspecs) {
            continue;
        }
        if !idx_map.contains_key(p) {
            staged.insert(p.clone(), 'D');
        }
    }

    // Worktree changes: Index vs Worktree + untracked files
    let mut unstaged: BTreeMap<String, char> = BTreeMap::new();
    let mut untracked: Vec<String> = Vec::new();
    if let Some(wt) = repo.workdir() {
        // Check tracked files against worktree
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

        // Discover untracked files via gix dirwalk / status or simple walk respecting .gitignore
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
                            if matches!(
                                entry.status,
                                gix::dir::entry::Status::Untracked
                            ) {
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
                                        if matches!(untracked_files, gix::status::UntrackedFiles::Collapsed) =>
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
        let _ = porcelain;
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

    let mut changes = Vec::new();
    for (p, (cid, _)) in &cur_blobs {
        match parent_blobs.get(p) {
            None => {
                let nb = repo.find_object(*cid).ok().map(|o| o.data.clone());
                changes.push(('A', p.clone(), None, nb));
            }
            Some((pid, _)) if pid != cid => {
                let ob = repo.find_object(*pid).ok().map(|o| o.data.clone());
                let nb = repo.find_object(*cid).ok().map(|o| o.data.clone());
                changes.push(('M', p.clone(), ob, nb));
            }
            _ => {}
        }
    }
    for (p, (pid, _)) in &parent_blobs {
        if !cur_blobs.contains_key(p) {
            let ob = repo.find_object(*pid).ok().map(|o| o.data.clone());
            changes.push(('D', p.clone(), ob, None));
        }
    }
    changes.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(changes)
}

fn cmd_log(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut limit: Option<usize> = None;
    let mut oneline = false;
    let mut stat = false;
    let mut name_only = false;
    let mut name_status = false;
    let mut reverse = false;
    let mut custom_format: Option<String> = None;
    let mut rev_spec: Option<String> = None;
    let mut pathspecs: Vec<String> = Vec::new();
    let mut in_paths = false;

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if !in_paths && a == "--" {
            in_paths = true;
            i += 1;
            continue;
        }
        if !in_paths && a.starts_with('-') {
            if a == "--oneline" {
                oneline = true;
            } else if a == "--stat" {
                stat = true;
            } else if a == "--name-only" {
                name_only = true;
            } else if a == "--name-status" {
                name_status = true;
            } else if a == "--reverse" {
                reverse = true;
            } else if a == "--no-merges" || a == "--decorate" || a == "--no-decorate" || a == "--color=never" {
                // accepted
            } else if a == "-n" || a == "--max-count" {
                i += 1;
                if i < args.len() {
                    limit = args[i].parse::<usize>().ok();
                }
            } else if let Some(rest) = a.strip_prefix("-n").or_else(|| a.strip_prefix("--max-count=")) {
                limit = rest.parse::<usize>().ok();
            } else if a[1..].chars().all(|c| c.is_ascii_digit()) && a.len() > 1 {
                limit = a[1..].parse::<usize>().ok();
            } else if let Some(fmt) = a
                .strip_prefix("--format=")
                .or_else(|| a.strip_prefix("--pretty=format:"))
                .or_else(|| a.strip_prefix("--pretty=tformat:"))
            {
                custom_format = Some(fmt.to_string());
            } else if a == "--pretty=oneline" {
                oneline = true;
            } else if a == "--format" || a == "--pretty" {
                i += 1;
                if i < args.len() {
                    let v = &args[i];
                    if v == "oneline" {
                        oneline = true;
                    } else {
                        custom_format = Some(
                            v.strip_prefix("format:")
                                .or_else(|| v.strip_prefix("tformat:"))
                                .unwrap_or(v)
                                .to_string(),
                        );
                    }
                }
            } else {
                return fallback_os(&format!("log option '{a}'"));
            }
            i += 1;
            continue;
        }
        if in_paths {
            pathspecs.push(a.clone());
        } else if rev_spec.is_none() && repo.rev_parse_single(a.as_str()).is_ok() || a.contains("..") {
            rev_spec = Some(a.clone());
        } else {
            pathspecs.push(a.clone());
        }
        i += 1;
    }

    let (start_id, hide_id) = if let Some(ref spec) = rev_spec {
        if let Some((from, to)) = spec.split_once("..") {
            let to_s = if to.is_empty() { "HEAD" } else { to };
            let Ok(tid) = repo.rev_parse_single(to_s) else {
                eprintln!("fatal: bad revision '{spec}'");
                return exit_with_code(128);
            };
            let hid = if from.is_empty() {
                None
            } else {
                repo.rev_parse_single(from).ok().map(|id| id.detach())
            };
            (tid.detach(), hid)
        } else {
            let Ok(id) = repo.rev_parse_single(spec.as_str()) else {
                eprintln!("fatal: bad revision '{spec}'");
                return exit_with_code(128);
            };
            (id.detach(), None)
        }
    } else {
        match repo.head_id() {
            Ok(id) => (id.detach(), None),
            Err(e) => {
                eprintln!("fatal: {e}");
                return exit_with_code(128);
            }
        }
    };

    let mut walk = repo.rev_walk([start_id]);
    if let Some(hid) = hide_id {
        walk = walk.with_hidden([hid]);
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
        let changes = if !pathspecs.is_empty() || stat || name_only || name_status {
            commit_changed_files(repo, &commit).unwrap_or_default()
        } else {
            Vec::new()
        };
        if !pathspecs.is_empty()
            && !changes.iter().any(|(_, p, _, _)| matches_pathspecs(p, &pathspecs))
        {
            continue;
        }

        if let Some(ref fmt) = custom_format {
            println!("{}", format_commit_custom(fmt, &commit));
        } else if oneline {
            let subj = commit
                .message_raw_sloppy()
                .lines()
                .next()
                .map(|l| l.to_str_lossy().into_owned())
                .unwrap_or_default();
            println!("{} {subj}", short_hex(&cid, 7));
        } else {
            if printed > 0 {
                println!();
            }
            println!("commit {cid}");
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

        if name_only {
            for (_, p, _, _) in &changes {
                if matches_pathspecs(p, &pathspecs) {
                    println!("{p}");
                }
            }
        } else if name_status {
            for (st, p, _, _) in &changes {
                if matches_pathspecs(p, &pathspecs) {
                    println!("{st}\t{p}");
                }
            }
        } else if stat {
            for (_, p, ob, nb) in &changes {
                if !matches_pathspecs(p, &pathspecs) {
                    continue;
                }
                let (add, del) = count_diff_lines(
                    ob.as_deref().unwrap_or(&[]),
                    nb.as_deref().unwrap_or(&[]),
                );
                println!(" {p} | {} {}{}", add + del, "+".repeat(add.min(20)), "-".repeat(del.min(20)));
            }
        }
        printed += 1;
    }

    ExitCode::SUCCESS
}

fn cmd_show(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut stat = false;
    let mut name_only = false;
    let mut name_status = false;
    let mut no_patch = false;
    let mut oneline = false;
    let mut custom_format: Option<String> = None;
    let mut target: Option<String> = None;

    for a in args {
        match a.as_str() {
            "--stat" => stat = true,
            "--name-only" => name_only = true,
            "--name-status" => name_status = true,
            "-s" | "--no-patch" => no_patch = true,
            "--oneline" => oneline = true,
            "--" => {}
            s if s.starts_with("--format=") => {
                custom_format = Some(s["--format=".len()..].to_string());
            }
            s if s.starts_with('-') => return fallback_os(&format!("show option '{s}'")),
            _ => {
                if target.is_none() {
                    target = Some(a.clone());
                }
            }
        }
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
        Kind::Blob => {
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
            if let Some(ref fmt) = custom_format {
                println!("{}", format_commit_custom(fmt, &commit));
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

            if no_patch {
                return ExitCode::SUCCESS;
            }

            let changes = commit_changed_files(repo, &commit).unwrap_or_default();
            if name_only {
                for (_, p, _, _) in &changes {
                    println!("{p}");
                }
            } else if name_status {
                for (st, p, _, _) in &changes {
                    println!("{st}\t{p}");
                }
            } else if stat {
                for (_, p, ob, nb) in &changes {
                    let (add, del) = count_diff_lines(
                        ob.as_deref().unwrap_or(&[]),
                        nb.as_deref().unwrap_or(&[]),
                    );
                    println!(" {p} | {} {}{}", add + del, "+".repeat(add.min(20)), "-".repeat(del.min(20)));
                }
            } else {
                println!();
                for (_, p, ob, nb) in &changes {
                    print!("{}", unified_diff_bytes(p, ob.as_deref(), nb.as_deref(), 3));
                }
            }
            ExitCode::SUCCESS
        }
        Kind::Tag => {
            let _ = std::io::stdout().write_all(&obj.data);
            ExitCode::SUCCESS
        }
    }
}

fn cmd_diff(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut cached = false;
    let mut name_only = false;
    let mut name_status = false;
    let mut stat = false;
    let mut numstat = false;
    let mut context: u32 = 3;
    let mut revs: Vec<String> = Vec::new();
    let mut pathspecs: Vec<String> = Vec::new();
    let mut in_paths = false;

    for a in args {
        if !in_paths && a == "--" {
            in_paths = true;
            continue;
        }
        if !in_paths && a.starts_with('-') {
            match a.as_str() {
                "--cached" | "--staged" => cached = true,
                "--name-only" => name_only = true,
                "--name-status" => name_status = true,
                "--stat" => stat = true,
                "--numstat" => numstat = true,
                "--no-color" | "--color=never" | "--patch" | "-p" => {}
                s if s.starts_with("-U") => {
                    context = s[2..].parse::<u32>().unwrap_or(3);
                }
                s if s.starts_with("--unified=") => {
                    context = s["--unified=".len()..].parse::<u32>().unwrap_or(3);
                }
                other => return fallback_os(&format!("diff option '{other}'")),
            }
            continue;
        }
        if in_paths {
            pathspecs.push(a.clone());
        } else if let Some((l, r)) = a.split_once("..") {
            revs.push(if l.is_empty() { "HEAD".to_string() } else { l.to_string() });
            revs.push(if r.is_empty() { "HEAD".to_string() } else { r.to_string() });
        } else if revs.len() < 2 && repo.rev_parse_single(a.as_str()).is_ok() {
            revs.push(a.clone());
        } else {
            pathspecs.push(a.clone());
        }
    }

    // Build old/new maps: path -> Option<Vec<u8>>
    let load_tree_map = |rev: &str| -> Result<BTreeMap<String, Vec<u8>>, String> {
        let id = repo
            .rev_parse_single(rev)
            .map_err(|e| format!("fatal: bad revision '{rev}': {e}"))?
            .detach();
        let obj = repo.find_object(id).map_err(|e| format!("fatal: {e}"))?;
        let tree_id = match obj.kind {
            Kind::Commit => obj.into_commit().tree_id().map_err(|e| format!("fatal: {e}"))?.detach(),
            Kind::Tree => id,
            _ => return Err(format!("fatal: '{rev}' is not a commit or tree")),
        };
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

    let mut all_paths: Vec<String> = old_map
        .keys()
        .chain(new_map.keys())
        .cloned()
        .collect();
    all_paths.sort();
    all_paths.dedup();

    for p in all_paths {
        if !matches_pathspecs(&p, &pathspecs) {
            continue;
        }
        let ob = old_map.get(&p).map(|v| v.as_slice());
        let nb = new_map.get(&p).map(|v| v.as_slice());
        if ob == nb {
            continue;
        }
        let st = match (ob, nb) {
            (None, Some(_)) => 'A',
            (Some(_), None) => 'D',
            _ => 'M',
        };
        if name_only {
            println!("{p}");
        } else if name_status {
            println!("{st}\t{p}");
        } else if numstat {
            let (add, del) = count_diff_lines(ob.unwrap_or(&[]), nb.unwrap_or(&[]));
            println!("{add}\t{del}\t{p}");
        } else if stat {
            let (add, del) = count_diff_lines(ob.unwrap_or(&[]), nb.unwrap_or(&[]));
            println!(" {p} | {} {}{}", add + del, "+".repeat(add.min(20)), "-".repeat(del.min(20)));
        } else {
            print!("{}", unified_diff_bytes(&p, ob, nb, context));
        }
    }

    ExitCode::SUCCESS
}

fn cmd_branch(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut show_all = false;
    let mut show_remotes = false;
    let mut verbose = false;
    let mut show_current = false;
    let mut list_mode = false;

    for a in args {
        match a.as_str() {
            "-a" | "--all" => show_all = true,
            "-r" | "--remotes" => show_remotes = true,
            "-v" | "-vv" | "--verbose" => verbose = true,
            "--show-current" => show_current = true,
            "-l" | "--list" => list_mode = true,
            "--no-color" | "--color=never" => {}
            other => {
                // Any branch creation/deletion/rename falls back to OS Sandbox
                return fallback_os(&format!("branch '{other}'"));
            }
        }
    }
    let _ = list_mode;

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
                .and_then(|id| {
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
                    Some(format!(" {short} {subj}"))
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
    let mut list_only = args.is_empty();
    for a in args {
        match a.as_str() {
            "-l" | "--list" => list_only = true,
            other => return fallback_os(&format!("tag '{other}'")),
        }
    }
    if !list_only {
        return fallback_os("tag mutation");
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
    let mut end_opts = false;

    for a in args {
        if !end_opts && a == "--" {
            end_opts = true;
            continue;
        }
        if !end_opts && a.starts_with('-') {
            match a.as_str() {
                "-c" | "--cached" => {}
                "-z" => zero = true,
                other => return fallback_os(&format!("ls-files option '{other}'")),
            }
            continue;
        }
        pathspecs.push(a.clone());
    }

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

    for a in args {
        if a.starts_with('-') {
            match a.as_str() {
                "-r" => recursive = true,
                "--name-only" => name_only = true,
                other => return fallback_os(&format!("ls-tree option '{other}'")),
            }
        } else if rev.is_none() {
            rev = Some(a.clone());
        } else {
            pathspecs.push(a.clone());
        }
    }

    let Some(rev_str) = rev else {
        eprintln!("usage: git ls-tree [-r] [--name-only] <tree-ish>");
        return exit_with_code(129);
    };
    let Ok(id) = repo.rev_parse_single(rev_str.as_str()) else {
        eprintln!("fatal: Not a valid object name {rev_str}");
        return exit_with_code(128);
    };
    let Ok(obj) = repo.find_object(id.detach()) else {
        return exit_with_code(128);
    };
    let tree_id = match obj.kind {
        Kind::Commit => match obj.into_commit().tree_id() {
            Ok(tid) => tid.detach(),
            Err(_) => return exit_with_code(128),
        },
        Kind::Tree => id.detach(),
        _ => {
            eprintln!("fatal: not a tree object");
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
    } else if let Ok(tree) = repo.find_object(tree_id).and_then(|o| Ok(o.into_tree())) {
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
    if args.len() < 2 {
        eprintln!("usage: git cat-file (-t | -s | -p | -e) <object>");
        return exit_with_code(129);
    }
    let mode = args[0].as_str();
    let spec = args[1].as_str();
    let Ok(id) = repo.rev_parse_single(spec) else {
        if mode == "-e" {
            return exit_with_code(1);
        }
        eprintln!("fatal: Not a valid object name {spec}");
        return exit_with_code(128);
    };
    let Ok(obj) = repo.find_object(id.detach()) else {
        return exit_with_code(1);
    };
    match mode {
        "-e" => ExitCode::SUCCESS,
        "-t" => {
            let kind_str = match obj.kind {
                Kind::Blob => "blob",
                Kind::Tree => "tree",
                Kind::Commit => "commit",
                Kind::Tag => "tag",
            };
            println!("{kind_str}");
            ExitCode::SUCCESS
        }
        "-s" => {
            println!("{}", obj.data.len());
            ExitCode::SUCCESS
        }
        "-p" => {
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
        other => fallback_os(&format!("cat-file '{other}'")),
    }
}

fn cmd_blame(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut file_path: Option<String> = None;
    let mut rev: Option<String> = None;
    let mut line_range: Option<(usize, usize)> = None;
    let mut i = 0;

    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            if i + 1 < args.len() {
                file_path = Some(args[i + 1].clone());
            }
            break;
        }
        if a == "-L" && i + 1 < args.len() {
            i += 1;
            if let Some((s, e)) = args[i].split_once(',') {
                if let (Ok(st), Ok(en)) = (s.parse::<usize>(), e.parse::<usize>()) {
                    line_range = Some((st.max(1), en));
                }
            }
            i += 1;
            continue;
        }
        if a.starts_with('-') {
            return fallback_os(&format!("blame option '{a}'"));
        }
        if file_path.is_none() {
            file_path = Some(a.clone());
        } else {
            rev = file_path.replace(a.clone());
        }
        i += 1;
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
    let mut get_url: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-v" | "--verbose" => verbose = true,
            "get-url" if i + 1 < args.len() => {
                i += 1;
                get_url = Some(args[i].clone());
            }
            other => return fallback_os(&format!("remote '{other}'")),
        }
        i += 1;
    }

    let names = repo.remote_names();
    if let Some(target) = get_url {
        if let Ok(remote) = repo.find_remote(target.as_str()) {
            if let Some(url) = remote.url(gix::remote::Direction::Fetch) {
                println!("{}", url.to_bstring().to_str_lossy());
                return ExitCode::SUCCESS;
            }
        }
        eprintln!("error: No such remote '{target}'");
        return exit_with_code(2);
    }

    let mut sorted: Vec<String> = names.into_iter().map(|n| n.to_string()).collect();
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

    for a in args {
        match a.as_str() {
            "-l" | "--list" => list = true,
            "--get" => get = true,
            "--local" => {}
            s if s.starts_with('-') => return fallback_os(&format!("config option '{s}'")),
            _ => positional.push(a.clone()),
        }
    }

    if !list && positional.len() >= 2 {
        return fallback_os("config write");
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

    fallback_os("config")
}

fn cmd_rev_list(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut count_only = false;
    let mut reverse = false;
    let mut limit: Option<usize> = None;
    let mut rev: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "--count" => count_only = true,
            "--reverse" => reverse = true,
            "-n" | "--max-count" if i + 1 < args.len() => {
                i += 1;
                limit = args[i].parse::<usize>().ok();
            }
            s if s.starts_with("-n") => limit = s[2..].parse::<usize>().ok(),
            s if s.starts_with('-') => return fallback_os(&format!("rev-list option '{s}'")),
            _ => rev = Some(a.clone()),
        }
        i += 1;
    }

    let spec = rev.as_deref().unwrap_or("HEAD");
    let (start_id, hide_id) = if let Some((l, r)) = spec.split_once("..") {
        let Ok(tid) = repo.rev_parse_single(if r.is_empty() { "HEAD" } else { r }) else {
            return exit_with_code(128);
        };
        let hid = if l.is_empty() {
            None
        } else {
            repo.rev_parse_single(l).ok().map(|id| id.detach())
        };
        (tid.detach(), hid)
    } else {
        let Ok(id) = repo.rev_parse_single(spec) else {
            return exit_with_code(128);
        };
        (id.detach(), None)
    };

    let mut walk = repo.rev_walk([start_id]);
    if let Some(hid) = hide_id {
        walk = walk.with_hidden([hid]);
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
    let mut i = 0usize;

    while i < raw_args.len() {
        let a = &raw_args[i];
        match a.as_str() {
            "--version" | "-v" => {
                println!("git version 2.47.0 (nanocell-gitoxide)");
                return ExitCode::SUCCESS;
            }
            "--help" | "-h" => {
                println!(
                    "usage: git [-C <path>] <command> [<args>]\n\
                     Read-only commands (gitoxide): status, diff, diff-tree, log, shortlog, show, grep, rev-parse, rev-list, merge-base, describe, branch, tag, show-ref, for-each-ref, symbolic-ref, ls-files, ls-tree, cat-file, blame, remote, config\n\
                     Write/network commands escalate automatically to the OS Sandbox when available."
                );
                return ExitCode::SUCCESS;
            }
            "--no-pager" | "-P" => {
                i += 1;
            }
            "-C" if i + 1 < raw_args.len() => {
                if let Err(e) = std::env::set_current_dir(&raw_args[i + 1]) {
                    eprintln!("fatal: cannot change to '{}': {e}", raw_args[i + 1]);
                    return exit_with_code(128);
                }
                i += 2;
            }
            "--git-dir" if i + 1 < raw_args.len() => {
                git_dir = Some(PathBuf::from(&raw_args[i + 1]));
                i += 2;
            }
            s if s.starts_with("--git-dir=") => {
                git_dir = Some(PathBuf::from(&s["--git-dir=".len()..]));
                i += 1;
            }
            "--work-tree" if i + 1 < raw_args.len() => {
                work_tree = Some(PathBuf::from(&raw_args[i + 1]));
                i += 2;
            }
            s if s.starts_with("--work-tree=") => {
                work_tree = Some(PathBuf::from(&s["--work-tree=".len()..]));
                i += 1;
            }
            "-c" if i + 1 < raw_args.len() => {
                i += 2;
            }
            _ => break,
        }
    }

    if i >= raw_args.len() {
        eprintln!("usage: git [--version] [--help] [-C <path>] <command> [<args>]");
        return exit_with_code(1);
    }

    let sub = raw_args[i].as_str();
    let sub_args = &raw_args[i + 1..];

    // Fast-path write/network subcommands straight to OS Sandbox fallback sentinel without touching disk
    match sub {
        "add" | "am" | "apply" | "bisect" | "checkout" | "cherry-pick" | "clean" | "clone"
        | "commit" | "fetch" | "gc" | "init" | "merge" | "mv" | "pull" | "push" | "rebase"
        | "reset" | "restore" | "revert" | "rm" | "stash" | "submodule" | "switch" | "worktree" => {
            return fallback_os(&format!("subcommand '{sub}'"));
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

    match sub {
        "rev-parse" => cmd_rev_parse(&repo, sub_args),
        "status" => cmd_status(&repo, sub_args),
        "log" => cmd_log(&repo, sub_args),
        "show" => cmd_show(&repo, sub_args),
        "diff" => cmd_diff(&repo, sub_args),
        "branch" => cmd_branch(&repo, sub_args),
        "tag" => cmd_tag(&repo, sub_args),
        "ls-files" => cmd_ls_files(&repo, sub_args),
        "ls-tree" => cmd_ls_tree(&repo, sub_args),
        "cat-file" => cmd_cat_file(&repo, sub_args),
        "blame" => cmd_blame(&repo, sub_args),
        "remote" => cmd_remote(&repo, sub_args),
        "config" => cmd_config(&repo, sub_args),
        "rev-list" => cmd_rev_list(&repo, sub_args),
        "grep" => readonly_ext::cmd_grep(&repo, sub_args),
        "show-ref" => readonly_ext::cmd_show_ref(&repo, sub_args),
        "for-each-ref" => readonly_ext::cmd_for_each_ref(&repo, sub_args),
        "symbolic-ref" => readonly_ext::cmd_symbolic_ref(&repo, sub_args),
        "describe" => readonly_ext::cmd_describe(&repo, sub_args),
        "shortlog" => readonly_ext::cmd_shortlog(&repo, sub_args),
        "diff-tree" => readonly_ext::cmd_diff_tree(&repo, sub_args),
        "merge-base" => readonly_ext::cmd_merge_base(&repo, sub_args),
        other => fallback_os(&format!("subcommand '{other}'")),
    }
}
