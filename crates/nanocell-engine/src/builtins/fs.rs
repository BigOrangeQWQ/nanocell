use std::collections::HashSet;
use std::fmt::Write as _;

use lexopt::prelude::*;
use nanocell_vfs::{FileType, VfsDirent, VfsError, VfsStat};

use crate::builtins::{
    ArgAction, BuiltinErr, BuiltinResult, lexopt_str, lexopt_val_str, normalize_cli_args,
    resolve_path,
};
use crate::pipes::BytePipe;
use crate::registry::ChildRunContext;

/// Join a child entry name onto a VFS or display path without producing duplicate slashes.
pub(crate) fn join_child_path(base: &str, child: &str) -> String {
    let trimmed = base.trim_end_matches('/');
    if trimmed.is_empty() {
        format!("/{child}")
    } else {
        format!("{trimmed}/{child}")
    }
}

/// Stat or lstat a VFS path based on `follow_symlinks`.
pub(crate) fn stat_vfs_path(
    ctx: &ChildRunContext,
    vfs_path: &str,
    follow_symlinks: bool,
) -> Result<VfsStat, VfsError> {
    let mut vfs = crate::lock_vfs(&ctx.vfs)?;
    if follow_symlinks {
        vfs.stat(vfs_path)
    } else {
        vfs.lstat(vfs_path)
    }
}

/// Read a VFS directory and sort its entries lexicographically by name.
pub(crate) fn read_sorted_dir(
    ctx: &ChildRunContext,
    vfs_path: &str,
) -> Result<Vec<VfsDirent>, VfsError> {
    let mut entries = crate::lock_vfs(&ctx.vfs)?.readdir(vfs_path)?;
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

fn format_human_size(bytes: u64, si: bool) -> String {
    let base: f64 = if si { 1000.0 } else { 1024.0 };
    let units = ["", "K", "M", "G", "T", "P"];
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= base && idx + 1 < units.len() {
        val /= base;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes}")
    } else if val < 10.0 {
        let rounded = (val * 10.0).ceil() / 10.0;
        if (rounded - rounded.trunc()).abs() < 1e-9 {
            format!("{:.0}{}", rounded, units[idx])
        } else {
            format!("{rounded:.1}{}", units[idx])
        }
    } else {
        format!("{:.0}{}", val.ceil(), units[idx])
    }
}

fn format_mode_string(ft: FileType, mode: u32) -> String {
    let prefix = match ft {
        FileType::Dir => 'd',
        FileType::Symlink => 'l',
        FileType::File => '-',
    };
    let mut s = String::with_capacity(10);
    s.push(prefix);
    let bits = [
        (0o400, 'r'),
        (0o200, 'w'),
        (0o100, 'x'),
        (0o040, 'r'),
        (0o020, 'w'),
        (0o010, 'x'),
        (0o004, 'r'),
        (0o002, 'w'),
        (0o001, 'x'),
    ];
    for (mask, ch) in bits {
        s.push(if mode & mask != 0 { ch } else { '-' });
    }
    s
}

/// Simple glob matching supporting `*`, `?`, and `[...]` (also `|` separated patterns for `tree -I`/`-P`).
pub(crate) fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern.contains('|') {
        return pattern.split('|').any(|sub| glob_match_single(sub, text));
    }
    glob_match_single(pattern, text)
}

trait GlobAtom: Copy + Ord + PartialEq {
    fn from_ascii(b: u8) -> Self;
}

impl GlobAtom for u8 {
    #[inline]
    fn from_ascii(b: u8) -> Self {
        b
    }
}

impl GlobAtom for char {
    #[inline]
    fn from_ascii(b: u8) -> Self {
        b as char
    }
}

pub(crate) fn glob_match_single(pattern: &str, text: &str) -> bool {
    if pattern.is_ascii() && text.is_ascii() {
        return glob_match_slice(pattern.as_bytes(), text.as_bytes());
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_match_slice(&p, &t)
}

fn glob_match_slice<T: GlobAtom>(p: &[T], t: &[T]) -> bool {
    let qmark = T::from_ascii(b'?');
    let star = T::from_ascii(b'*');
    let lbrack = T::from_ascii(b'[');
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && p[pi] == qmark {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == star {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == lbrack {
            if let Some((matched, next_pi)) = match_char_class(p, pi, t[ti]) {
                if matched {
                    pi = next_pi;
                    ti += 1;
                    continue;
                }
            } else if p[pi] == t[ti] {
                pi += 1;
                ti += 1;
                continue;
            }
            if let Some(sp) = star_pi {
                pi = sp + 1;
                star_ti += 1;
                ti = star_ti;
            } else {
                return false;
            }
        } else if pi < p.len() && p[pi] == t[ti] {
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
    while pi < p.len() && p[pi] == star {
        pi += 1;
    }
    pi == p.len()
}

fn match_char_class<T: GlobAtom>(p: &[T], start: usize, ch: T) -> Option<(bool, usize)> {
    let bang = T::from_ascii(b'!');
    let caret = T::from_ascii(b'^');
    let rbrack = T::from_ascii(b']');
    let dash = T::from_ascii(b'-');
    let mut i = start + 1;
    if i >= p.len() {
        return None;
    }
    let negate = p[i] == bang || p[i] == caret;
    if negate {
        i += 1;
    }
    let mut matched = false;
    let first = i;
    while i < p.len() {
        if p[i] == rbrack && i > first {
            return Some((if negate { !matched } else { matched }, i + 1));
        }
        if i + 2 < p.len() && p[i + 1] == dash && p[i + 2] != rbrack {
            if ch >= p[i] && ch <= p[i + 2] {
                matched = true;
            }
            i += 3;
        } else {
            if ch == p[i] {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

// ==================== `du` ====================

#[derive(Default)]
struct DuOpts {
    summarize: bool,
    all: bool,
    human: bool,
    si: bool,
    bytes: bool,
    apparent_size: bool,
    total: bool,
    null_term: bool,
    dereference: bool,
    max_depth: Option<usize>,
    block_size: u64,
}

fn du_format_size(bytes: u64, opts: &DuOpts) -> String {
    if opts.bytes {
        bytes.to_string()
    } else if opts.human || opts.si {
        format_human_size(bytes, opts.si)
    } else {
        let bs = opts.block_size.max(1);
        if bytes == 0 {
            "0".to_string()
        } else {
            bytes.div_ceil(bs).to_string()
        }
    }
}

fn du_node_size(st: &VfsStat, apparent: bool) -> u64 {
    if st.file_type == FileType::Dir {
        4096
    } else if apparent {
        st.size
    } else if st.size == 0 {
        0
    } else {
        // Round up to 4 KiB blocks when simulating disk allocation (or 1 KiB minimum)
        st.size.div_ceil(4096) * 4096
    }
}

const MAX_DU_DEPTH: usize = 512;

#[allow(clippy::too_many_arguments)]
fn du_walk(
    ctx: &ChildRunContext,
    vfs_path: &str,
    display_path: &str,
    depth: usize,
    opts: &DuOpts,
    seen_inodes: &mut HashSet<i64>,
    active_dirs: &mut HashSet<String>,
    stdout_pipe: &BytePipe,
    out: &mut String,
    err: &mut String,
) -> Option<u64> {
    if ctx.is_cancelled() || stdout_pipe.is_read_closed() || depth > MAX_DU_DEPTH {
        return None;
    }
    let st = match stat_vfs_path(ctx, vfs_path, opts.dereference) {
        Ok(s) => s,
        Err(e) => {
            err.push_str(&format!("du: cannot access '{display_path}': {}\n", e.message));
            return None;
        }
    };

    if st.file_type != FileType::Dir {
        if st.ino != 0 && !seen_inodes.insert(st.ino) {
            return Some(0);
        }
        let sz = du_node_size(&st, opts.apparent_size || opts.bytes);
        let should_print = depth == 0
            || (opts.all
                && !opts.summarize
                && opts.max_depth.is_none_or(|md| depth <= md));
        if should_print {
            let term = if opts.null_term { '\0' } else { '\n' };
            out.push_str(&format!("{}\t{}{term}", du_format_size(sz, opts), display_path));
        }
        return Some(sz);
    }

    let dir_key = if opts.dereference {
        let canon = crate::lock_vfs(&ctx.vfs)
            .and_then(|mut g| g.realpath(vfs_path))
            .unwrap_or_else(|_| vfs_path.to_string());
        if !active_dirs.insert(canon.clone()) {
            return Some(0);
        }
        Some(canon)
    } else {
        None
    };

    let entries = if opts.summarize {
        crate::lock_vfs(&ctx.vfs).and_then(|mut g| g.readdir(vfs_path))
    } else {
        read_sorted_dir(ctx, vfs_path)
    };
    let entries = match entries {
        Ok(list) => list,
        Err(e) => {
            if let Some(k) = dir_key {
                active_dirs.remove(&k);
            }
            err.push_str(&format!(
                "du: cannot read directory '{display_path}': {}\n",
                e.message
            ));
            return None;
        }
    };

    let mut total: u64 = if opts.apparent_size || opts.bytes {
        4096
    } else {
        0
    };
    for ent in entries {
        if ctx.is_cancelled() || stdout_pipe.is_read_closed() {
            if let Some(k) = dir_key {
                active_dirs.remove(&k);
            }
            return None;
        }
        let child_vfs = join_child_path(vfs_path, &ent.name);
        let child_disp = join_child_path(display_path, &ent.name);
        if let Some(sub) = du_walk(
            ctx,
            &child_vfs,
            &child_disp,
            depth + 1,
            opts,
            seen_inodes,
            active_dirs,
            stdout_pipe,
            out,
            err,
        ) {
            total = total.saturating_add(sub);
        }
    }

    if let Some(k) = dir_key {
        active_dirs.remove(&k);
    }

    let should_print =
        depth == 0 || (!opts.summarize && opts.max_depth.is_none_or(|md| depth <= md));
    if should_print {
        let term = if opts.null_term { '\0' } else { '\n' };
        out.push_str(&format!(
            "{}\t{}{term}",
            du_format_size(total, opts),
            display_path
        ));
    }
    Some(total)
}

pub(crate) async fn run_du(
    ctx: &ChildRunContext,
    args: &[String],
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> BuiltinResult {
    let mut opts = DuOpts {
        block_size: 1024,
        ..Default::default()
    };
    let mut targets: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args.iter());
    while let Some(arg) = parser.next()? {
        match arg {
            Short('s') | Long("summarize") => opts.summarize = true,
            Short('a') | Long("all") => opts.all = true,
            Short('h') | Long("human-readable") => {
                opts.human = true;
                opts.si = false;
            }
            Short('H') | Long("si") => {
                opts.si = true;
                opts.human = false;
            }
            Short('b') | Long("bytes") => {
                opts.bytes = true;
                opts.apparent_size = true;
            }
            Long("apparent-size") => opts.apparent_size = true,
            Short('k') => {
                opts.human = false;
                opts.si = false;
                opts.bytes = false;
                opts.block_size = 1024;
            }
            Short('m') => {
                opts.human = false;
                opts.si = false;
                opts.bytes = false;
                opts.block_size = 1024 * 1024;
            }
            Short('c') | Long("total") => opts.total = true,
            Short('0') | Long("null") => opts.null_term = true,
            Short('L') | Long("dereference") => opts.dereference = true,
            Short('x' | 'P') => {}
            Short('d') | Long("max-depth") => {
                let val_str = lexopt_str(&mut parser)?;
                let n = val_str
                    .parse::<usize>()
                    .map_err(|_| BuiltinErr::msg(format!("invalid maximum depth '{val_str}'")))?;
                opts.max_depth = Some(n);
            }
            Value(val) => {
                if let Ok(s) = lexopt_val_str(val) {
                    targets.push(s);
                }
            }
            other => return Err(other.unexpected().into()),
        }
    }

    if targets.is_empty() {
        targets.push(".".to_string());
    }

    let mut out = String::new();
    let mut err = String::new();
    let mut seen_inodes = HashSet::new();
    let mut active_dirs = HashSet::new();
    let mut grand_total: u64 = 0;
    let mut had_err = false;

    for target in &targets {
        if ctx.is_cancelled() || stdout_pipe.is_read_closed() {
            break;
        }
        let full = resolve_path(&ctx.cwd, target);
        match du_walk(
            ctx,
            &full,
            target,
            0,
            &opts,
            &mut seen_inodes,
            &mut active_dirs,
            stdout_pipe,
            &mut out,
            &mut err,
        ) {
            Some(sz) => grand_total = grand_total.saturating_add(sz),
            None => had_err = true,
        }
    }

    if opts.total {
        let term = if opts.null_term { '\0' } else { '\n' };
        out.push_str(&format!("{}\ttotal{term}", du_format_size(grand_total, &opts)));
    }

    if !out.is_empty() {
        let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
    }
    if !err.is_empty() {
        let _ = stderr_pipe.write_all_async(err.as_bytes()).await;
    }
    Ok(if had_err { 1 } else { 0 })
}

// ==================== `df` ====================

fn sum_vfs_tree(ctx: &ChildRunContext, root: &str, max_nodes: usize) -> (u64, u64) {
    let mut stack = vec![root.to_string()];
    let mut bytes: u64 = 0;
    let mut inodes: u64 = 0;
    let mut seen = HashSet::new();

    while let Some(cur) = stack.pop() {
        if inodes as usize >= max_nodes {
            break;
        }
        let Ok(st) = stat_vfs_path(ctx, &cur, false) else {
            continue;
        };
        if st.ino != 0 && !seen.insert(st.ino) {
            continue;
        }
        inodes += 1;
        if st.file_type == FileType::Dir {
            // Skip `/host` browse root to keep `df` instant without traversing the host OS filesystem
            if cur == "/host" && root == "/" {
                continue;
            }
            if let Ok(entries) = crate::lock_vfs(&ctx.vfs).and_then(|mut vfs| vfs.readdir(&cur)) {
                for ent in entries {
                    stack.push(join_child_path(&cur, &ent.name));
                }
            }
        } else {
            bytes = bytes.saturating_add(st.size);
        }
    }
    (bytes, inodes)
}

struct DfRow {
    fs: &'static str,
    fs_type: &'static str,
    total: u64,
    used: u64,
    itotal: u64,
    iused: u64,
    mount: &'static str,
}

fn push_df_row(
    ctx: &ChildRunContext,
    rows: &mut Vec<DfRow>,
    scan_root: &str,
    max_nodes: usize,
    is_tmp: bool,
    mount: &'static str,
) {
    let (used, iused) = sum_vfs_tree(ctx, scan_root, max_nodes);
    let (fs, fs_type, cap, itotal) = if is_tmp {
        ("tmpfs", "tmpfs", 64 * 1024 * 1024, 4096)
    } else {
        ("nanocell-vfs", "sqlitevfs", 1024 * 1024 * 1024, 1_048_576)
    };
    rows.push(DfRow {
        fs,
        fs_type,
        total: cap.max(used),
        used,
        itotal,
        iused,
        mount,
    });
}

pub(crate) async fn run_df(
    ctx: &ChildRunContext,
    args: &[String],
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> BuiltinResult {
    let mut human = false;
    let mut si = false;
    let mut print_type = false;
    let mut inodes_mode = false;
    let mut block_size: u64 = 1024;
    let mut targets: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args.iter());
    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("human-readable") => {
                human = true;
                si = false;
            }
            Short('H') | Long("si") => {
                si = true;
                human = false;
            }
            Short('k') => {
                human = false;
                si = false;
                block_size = 1024;
            }
            Short('m') => {
                human = false;
                si = false;
                block_size = 1024 * 1024;
            }
            Short('T') | Long("print-type") => print_type = true,
            Short('i') | Long("inodes") => inodes_mode = true,
            Short('P' | 'a' | 'l' | 't') | Long("portability" | "all" | "local" | "total") => {}
            Value(val) => {
                if let Ok(s) = lexopt_val_str(val) {
                    targets.push(s);
                }
            }
            other => return Err(other.unexpected().into()),
        }
    }

    let mut rows: Vec<DfRow> = Vec::new();
    let mut had_err = false;

    if targets.is_empty() {
        push_df_row(ctx, &mut rows, "/", 8192, false, "/");
        if crate::lock_vfs(&ctx.vfs).is_ok_and(|mut g| g.exists("/tmp")) {
            push_df_row(ctx, &mut rows, "/tmp", 4096, true, "/tmp");
        }
    } else {
        for t in &targets {
            let full = resolve_path(&ctx.cwd, t);
            let exists = crate::lock_vfs(&ctx.vfs).is_ok_and(|mut g| g.exists(&full));
            if !exists {
                had_err = true;
                let _ = stderr_pipe
                    .write_all_async(format!("df: {t}: No such file or directory\n").as_bytes())
                    .await;
                continue;
            }
            if full == "/tmp" || full.starts_with("/tmp/") {
                push_df_row(ctx, &mut rows, "/tmp", 4096, true, "/tmp");
            } else {
                let mount = if full.starts_with("/home/agent/workspace") {
                    "/home/agent/workspace"
                } else {
                    "/"
                };
                push_df_row(ctx, &mut rows, &full, 4096, false, mount);
            }
        }
    }

    let mut out = String::new();
    let fmt_line = |out: &mut String,
                    fs: &str,
                    ty: &str,
                    c1: &str,
                    c2: &str,
                    c3: &str,
                    c4: &str,
                    mnt: &str| {
        if print_type {
            let _ = writeln!(out, "{fs:<14} {ty:<10} {c1:>10} {c2:>10} {c3:>10} {c4:>5} {mnt}");
        } else {
            let _ = writeln!(out, "{fs:<14} {c1:>10} {c2:>10} {c3:>10} {c4:>5} {mnt}");
        }
    };

    if inodes_mode {
        fmt_line(
            &mut out,
            "Filesystem",
            "Type",
            "Inodes",
            "IUsed",
            "IFree",
            "IUse%",
            "Mounted on",
        );
    } else {
        let size_hdr = if human || si {
            "Size"
        } else if block_size == 1024 * 1024 {
            "1M-blocks"
        } else {
            "1K-blocks"
        };
        fmt_line(
            &mut out,
            "Filesystem",
            "Type",
            size_hdr,
            "Used",
            "Available",
            "Use%",
            "Mounted on",
        );
    }

    let fmt_size = |v: u64| {
        if human || si {
            format_human_size(v, si)
        } else {
            (v / block_size.max(1)).to_string()
        }
    };

    for row in rows {
        let (tot, used) = if inodes_mode {
            (row.itotal, row.iused)
        } else {
            (row.total, row.used)
        };
        let free = tot.saturating_sub(used);
        let pct = if tot == 0 {
            0
        } else {
            (used * 100).div_ceil(tot)
        };
        let (c1, c2, c3) = if inodes_mode {
            (tot.to_string(), used.to_string(), free.to_string())
        } else {
            (fmt_size(tot), fmt_size(used), fmt_size(free))
        };
        fmt_line(
            &mut out,
            row.fs,
            row.fs_type,
            &c1,
            &c2,
            &c3,
            &format!("{pct}%"),
            row.mount,
        );
    }

    let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
    Ok(if had_err { 1 } else { 0 })
}

// ==================== `chmod` ====================

enum ChmodSpec {
    Octal(u32),
    Symbolic(Vec<SymClause>),
}

struct SymClause {
    who_mask: u32, // bits in 0o7777 affected: u=0o4700, g=0o2070, o=0o0007, a=0o7777
    explicit_who: bool,
    ops: Vec<SymOp>,
}

struct SymOp {
    op: char, // '+', '-', '='
    perms: String,
}

fn parse_chmod_spec(spec: &str) -> Result<ChmodSpec, String> {
    let invalid = || format!("invalid mode: '{spec}'");
    if !spec.is_empty() && spec.bytes().all(|b| (b'0'..=b'7').contains(&b)) && spec.len() <= 4 {
        let mode = u32::from_str_radix(spec, 8).map_err(|_| invalid())?;
        return Ok(ChmodSpec::Octal(mode & 0o7777));
    }

    let mut clauses = Vec::new();
    for part in spec.split(',') {
        if part.is_empty() {
            return Err(invalid());
        }
        let chars: Vec<char> = part.chars().collect();
        let mut idx = 0;
        let mut who_mask: u32 = 0;
        let mut explicit_who = false;
        while idx < chars.len() {
            match chars[idx] {
                'u' => {
                    who_mask |= 0o4700;
                    explicit_who = true;
                }
                'g' => {
                    who_mask |= 0o2070;
                    explicit_who = true;
                }
                'o' => {
                    who_mask |= 0o0007;
                    explicit_who = true;
                }
                'a' => {
                    who_mask |= 0o7777;
                    explicit_who = true;
                }
                _ => break,
            }
            idx += 1;
        }
        if !explicit_who {
            who_mask = 0o7777;
        }
        if idx >= chars.len() {
            return Err(invalid());
        }
        let mut ops = Vec::new();
        while idx < chars.len() {
            let op = chars[idx];
            if !matches!(op, '+' | '-' | '=') {
                return Err(invalid());
            }
            idx += 1;
            let mut perms = String::new();
            while idx < chars.len() && !matches!(chars[idx], '+' | '-' | '=') {
                match chars[idx] {
                    'r' | 'w' | 'x' | 'X' | 's' | 't' | 'u' | 'g' | 'o' => perms.push(chars[idx]),
                    _ => return Err(invalid()),
                }
                idx += 1;
            }
            ops.push(SymOp { op, perms });
        }
        clauses.push(SymClause {
            who_mask,
            explicit_who,
            ops,
        });
    }
    Ok(ChmodSpec::Symbolic(clauses))
}

fn apply_chmod_spec(spec: &ChmodSpec, current: u32, is_dir: bool) -> u32 {
    match spec {
        ChmodSpec::Octal(m) => *m,
        ChmodSpec::Symbolic(clauses) => {
            let mut mode = current & 0o7777;
            for clause in clauses {
                // Default umask 0o022 when no explicit who (u/g/o/a) was given for + / =
                let umask_mask = if clause.explicit_who { 0o7777 } else { !0o022 & 0o7777 };
                for op in &clause.ops {
                    let mut perm_bits: u32 = 0;
                    for ch in op.perms.chars() {
                        match ch {
                            'r' => perm_bits |= 0o0444 & clause.who_mask,
                            'w' => perm_bits |= 0o0222 & clause.who_mask,
                            'x' => perm_bits |= 0o0111 & clause.who_mask,
                            'X' => {
                                if is_dir || (mode & 0o0111) != 0 {
                                    perm_bits |= 0o0111 & clause.who_mask;
                                }
                            }
                            's' => {
                                if clause.who_mask & 0o0700 != 0 {
                                    perm_bits |= 0o4000;
                                }
                                if clause.who_mask & 0o0070 != 0 {
                                    perm_bits |= 0o2000;
                                }
                            }
                            't' => perm_bits |= 0o1000,
                            'u' => {
                                let u = (mode >> 6) & 0o7;
                                perm_bits |= ((u << 6) | (u << 3) | u) & clause.who_mask;
                            }
                            'g' => {
                                let g = (mode >> 3) & 0o7;
                                perm_bits |= ((g << 6) | (g << 3) | g) & clause.who_mask;
                            }
                            'o' => {
                                let o = mode & 0o7;
                                perm_bits |= ((o << 6) | (o << 3) | o) & clause.who_mask;
                            }
                            _ => {}
                        }
                    }
                    match op.op {
                        '+' => mode |= perm_bits & umask_mask,
                        '-' => mode &= !perm_bits,
                        '=' => {
                            let clear = clause.who_mask & 0o0777;
                            mode = (mode & !clear) | (perm_bits & umask_mask);
                        }
                        _ => {}
                    }
                }
            }
            mode & 0o7777
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn chmod_apply_path(
    ctx: &ChildRunContext,
    vfs_path: &str,
    display_path: &str,
    spec: &ChmodSpec,
    recursive: bool,
    verbose: bool,
    changes: bool,
    silent: bool,
    out: &mut String,
    err: &mut String,
) -> bool {
    if ctx.is_cancelled() {
        return false;
    }
    let st = crate::lock_vfs(&ctx.vfs).and_then(|mut vfs| vfs.stat(vfs_path));
    let st = match st {
        Ok(s) => s,
        Err(e) => {
            if !silent {
                err.push_str(&format!(
                    "chmod: cannot access '{display_path}': {}\n",
                    e.message
                ));
            }
            return false;
        }
    };
    let old_mode = st.mode & 0o7777;
    let new_mode = apply_chmod_spec(spec, old_mode, st.file_type == FileType::Dir);
    let chmod_res = crate::lock_vfs(&ctx.vfs).and_then(|mut g| g.chmod(vfs_path, new_mode));
    if let Err(e) = chmod_res {
        if !silent {
            err.push_str(&format!(
                "chmod: changing permissions of '{display_path}': {}\n",
                e.message
            ));
        }
        return false;
    }
    if verbose || (changes && old_mode != new_mode) {
        if old_mode != new_mode {
            out.push_str(&format!(
                "mode of '{display_path}' changed from {old_mode:04o} ({}) to {new_mode:04o} ({})\n",
                format_mode_string(st.file_type, old_mode),
                format_mode_string(st.file_type, new_mode),
            ));
        } else if verbose {
            out.push_str(&format!(
                "mode of '{display_path}' retained as {new_mode:04o} ({})\n",
                format_mode_string(st.file_type, new_mode),
            ));
        }
    }
    let mut ok = true;
    if recursive && st.file_type == FileType::Dir {
        let dir_res = if verbose || changes {
            read_sorted_dir(ctx, vfs_path)
        } else {
            crate::lock_vfs(&ctx.vfs).and_then(|mut g| g.readdir(vfs_path))
        };
        match dir_res {
            Ok(list) => {
                for ent in list {
                    if ctx.is_cancelled() {
                        return false;
                    }
                    if ent.file_type == FileType::Symlink {
                        continue;
                    }
                    let child_vfs = join_child_path(vfs_path, &ent.name);
                    let child_disp = join_child_path(display_path, &ent.name);
                    if !chmod_apply_path(
                        ctx,
                        &child_vfs,
                        &child_disp,
                        spec,
                        true,
                        verbose,
                        changes,
                        silent,
                        out,
                        err,
                    ) {
                        ok = false;
                    }
                }
            }
            Err(e) => {
                if !silent {
                    err.push_str(&format!(
                        "chmod: cannot read directory '{display_path}': {}\n",
                        e.message
                    ));
                }
                ok = false;
            }
        }
    }
    ok
}

pub(crate) async fn run_chmod(
    ctx: &ChildRunContext,
    args: &[String],
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> BuiltinResult {
    let mut recursive = false;
    let mut verbose = false;
    let mut changes = false;
    let mut silent = false;
    let mut reference_file: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();

    // Normalize negative symbolic modes (e.g. `-x`, `-w`, `-rwx`) before `--` so `lexopt`
    // parses them as the mode operand rather than rejecting them as unknown short flags.
    let mut has_ref = false;
    let mut seen_mode = false;
    let normalized = normalize_cli_args(args, |a| {
        if a == "--reference" {
            has_ref = true;
            ArgAction::TakeValue
        } else if a.starts_with("--reference=") {
            has_ref = true;
            ArgAction::Pass
        } else if a.starts_with("--") {
            ArgAction::Pass
        } else if a.starts_with('-') && a.len() > 1 {
            if a[1..].chars().all(|c| matches!(c, 'R' | 'v' | 'c' | 'f')) {
                ArgAction::Pass
            } else if !has_ref && !seen_mode {
                seen_mode = true;
                ArgAction::EndOptionsAndPass
            } else {
                ArgAction::Pass
            }
        } else {
            if !has_ref && !seen_mode {
                seen_mode = true;
            }
            ArgAction::Pass
        }
    });

    let mut parser = lexopt::Parser::from_args(normalized.iter());
    while let Some(arg) = parser.next()? {
        match arg {
            Short('R') | Long("recursive") => recursive = true,
            Short('v') | Long("verbose") => verbose = true,
            Short('c') | Long("changes") => changes = true,
            Short('f') | Long("silent") | Long("quiet") => silent = true,
            Long("reference") => reference_file = Some(lexopt_str(&mut parser)?),
            Value(val) => {
                if let Ok(s) = lexopt_val_str(val) {
                    positional.push(s);
                }
            }
            other => return Err(other.unexpected().into()),
        }
    }

    let (spec, files) = if let Some(ref_path) = reference_file {
        let full = resolve_path(&ctx.cwd, &ref_path);
        let st = crate::lock_vfs(&ctx.vfs)
            .and_then(|mut g| g.stat(&full))
            .map_err(|e| {
                BuiltinErr::msg(format!(
                    "failed to get attributes of '{ref_path}': {}",
                    e.message
                ))
            })?;
        (ChmodSpec::Octal(st.mode & 0o7777), &positional[..])
    } else {
        if positional.len() < 2 {
            return Err("missing operand".into());
        }
        (parse_chmod_spec(&positional[0])?, &positional[1..])
    };

    if files.is_empty() {
        return Err("missing operand".into());
    }

    let mut out = String::new();
    let mut err = String::new();
    let mut all_ok = true;
    for f in files {
        let full = resolve_path(&ctx.cwd, f);
        if !chmod_apply_path(
            ctx, &full, f, &spec, recursive, verbose, changes, silent, &mut out, &mut err,
        ) {
            all_ok = false;
        }
    }

    if !out.is_empty() {
        let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
    }
    if !err.is_empty() {
        let _ = stderr_pipe.write_all_async(err.as_bytes()).await;
    }
    Ok(if all_ok { 0 } else { 1 })
}

// ==================== `tree` ====================

#[derive(Default)]
struct TreeOpts {
    max_level: Option<usize>,
    show_all: bool,
    dirs_only: bool,
    full_path: bool,
    no_indent: bool,
    show_perms: bool,
    show_size: bool,
    human: bool,
    classify: bool,
    no_report: bool,
    dirs_first: bool,
    reverse: bool,
    json: bool,
    ignore_pattern: Option<String>,
    include_pattern: Option<String>,
}

fn tree_decorate(
    ctx: &ChildRunContext,
    vfs_path: &str,
    name: &str,
    ft: FileType,
    opts: &TreeOpts,
) -> String {
    let mut meta_parts: Vec<String> = Vec::new();
    let st = if opts.show_perms || opts.show_size || opts.human || opts.classify {
        crate::lock_vfs(&ctx.vfs)
            .ok()
            .and_then(|mut g| g.lstat(vfs_path).ok())
    } else {
        None
    };
    if opts.show_perms {
        if let Some(ref s) = st {
            meta_parts.push(format_mode_string(s.file_type, s.mode));
        }
    }
    if opts.human {
        if let Some(ref s) = st {
            meta_parts.push(format!("{:>5}", format_human_size(s.size, false)));
        }
    } else if opts.show_size {
        if let Some(ref s) = st {
            meta_parts.push(format!("{:>11}", s.size));
        }
    }

    let mut label = String::new();
    if !meta_parts.is_empty() {
        label.push('[');
        label.push_str(&meta_parts.join(" "));
        label.push_str("]  ");
    }
    label.push_str(name);
    if ft == FileType::Symlink {
        if let Ok(target) = crate::lock_vfs(&ctx.vfs).and_then(|mut g| g.readlink(vfs_path)) {
            label.push_str(&format!(" -> {target}"));
        }
    } else if opts.classify {
        match ft {
            FileType::Dir => label.push('/'),
            FileType::File => {
                if st.as_ref().is_some_and(|s| s.mode & 0o111 != 0) {
                    label.push('*');
                }
            }
            FileType::Symlink => label.push('@'),
        }
    }
    label
}

fn read_filtered_tree_entries(
    ctx: &ChildRunContext,
    vfs_path: &str,
    opts: &TreeOpts,
    apply_sort_opts: bool,
) -> Option<Vec<VfsDirent>> {
    let mut entries = crate::lock_vfs(&ctx.vfs)
        .and_then(|mut g| g.readdir(vfs_path))
        .ok()?;
    entries.retain(|e| {
        if !opts.show_all && e.name.starts_with('.') {
            return false;
        }
        if opts.dirs_only && e.file_type != FileType::Dir {
            return false;
        }
        if let Some(ref pat) = opts.ignore_pattern
            && glob_match(pat, &e.name)
        {
            return false;
        }
        if e.file_type != FileType::Dir
            && let Some(ref pat) = opts.include_pattern
            && !glob_match(pat, &e.name)
        {
            return false;
        }
        true
    });
    entries.sort_by(|a, b| {
        if apply_sort_opts && opts.dirs_first {
            let ad = a.file_type == FileType::Dir;
            let bd = b.file_type == FileType::Dir;
            if ad != bd {
                return bd.cmp(&ad);
            }
        }
        if apply_sort_opts && opts.reverse {
            b.name.cmp(&a.name)
        } else {
            a.name.cmp(&b.name)
        }
    });
    Some(entries)
}

/// Iterative streaming `tree` walker: uses a single mutable `prefix` buffer (O(D) instead of
/// O(D^2)) and flushes chunks every 32 KiB so `tree / | head -n 20` terminates early in O(k).
#[allow(clippy::too_many_arguments)]
async fn tree_walk_text_streaming(
    ctx: &ChildRunContext,
    root_vfs: &str,
    root_disp: &str,
    opts: &TreeOpts,
    stdout_pipe: &BytePipe,
    dir_count: &mut usize,
    file_count: &mut usize,
    out: &mut String,
) -> bool {
    const FLUSH_THRESHOLD: usize = 32 * 1024;
    struct TreeFrame {
        vfs_path: String,
        disp_prefix: String,
        entries: Vec<VfsDirent>,
        next_idx: usize,
        depth: usize,
        saved_prefix_len: usize,
    }

    if ctx.is_cancelled()
        || stdout_pipe.is_read_closed()
        || stdout_pipe.had_broken_pipe()
        || opts.max_level.is_some_and(|ml| ml == 0)
    {
        return !stdout_pipe.is_read_closed() && !stdout_pipe.had_broken_pipe();
    }
    let Some(root_entries) = read_filtered_tree_entries(ctx, root_vfs, opts, true) else {
        return true;
    };

    let mut prefix = String::new();
    let mut stack = vec![TreeFrame {
        vfs_path: root_vfs.to_string(),
        disp_prefix: root_disp.to_string(),
        entries: root_entries,
        next_idx: 0,
        depth: 0,
        saved_prefix_len: 0,
    }];

    while let Some(frame) = stack.last_mut() {
        if ctx.is_cancelled() || stdout_pipe.is_read_closed() || stdout_pipe.had_broken_pipe() {
            return false;
        }
        if frame.next_idx >= frame.entries.len() {
            let saved_len = frame.saved_prefix_len;
            stack.pop();
            prefix.truncate(saved_len);
            continue;
        }
        let idx = frame.next_idx;
        frame.next_idx += 1;
        let is_last = idx + 1 == frame.entries.len();
        let ent = &frame.entries[idx];
        let child_vfs = join_child_path(&frame.vfs_path, &ent.name);
        let child_disp = join_child_path(&frame.disp_prefix, &ent.name);
        let ent_ft = ent.file_type;
        let depth = frame.depth;

        let shown_name = if opts.full_path {
            child_disp.as_str()
        } else {
            ent.name.as_str()
        };
        let decorated = tree_decorate(ctx, &child_vfs, shown_name, ent_ft, opts);
        if opts.no_indent {
            out.push_str(&decorated);
            out.push('\n');
        } else {
            let connector = if is_last { "└── " } else { "├── " };
            out.push_str(&prefix);
            out.push_str(connector);
            out.push_str(&decorated);
            out.push('\n');
        }

        if out.len() >= FLUSH_THRESHOLD {
            if !stdout_pipe.write_all_async(out.as_bytes()).await {
                out.clear();
                return false;
            }
            out.clear();
        }

        if ent_ft == FileType::Dir {
            *dir_count += 1;
            let next_depth = depth + 1;
            if opts.max_level.is_none_or(|ml| next_depth < ml)
                && let Some(sub_entries) = read_filtered_tree_entries(ctx, &child_vfs, opts, true)
            {
                let saved_prefix_len = prefix.len();
                if !opts.no_indent {
                    if is_last {
                        prefix.push_str("    ");
                    } else {
                        prefix.push_str("│   ");
                    }
                }
                stack.push(TreeFrame {
                    vfs_path: child_vfs,
                    disp_prefix: child_disp,
                    entries: sub_entries,
                    next_idx: 0,
                    depth: next_depth,
                    saved_prefix_len,
                });
            }
        } else {
            *file_count += 1;
        }
    }
    true
}

fn tree_walk_json(
    ctx: &ChildRunContext,
    vfs_path: &str,
    name: &str,
    depth: usize,
    opts: &TreeOpts,
    dir_count: &mut usize,
    file_count: &mut usize,
) -> serde_json::Value {
    let mut children = Vec::new();
    if !ctx.is_cancelled()
        && opts.max_level.is_none_or(|ml| depth < ml)
        && let Some(entries) = read_filtered_tree_entries(ctx, vfs_path, opts, false)
    {
        for ent in entries {
            if ctx.is_cancelled() {
                break;
            }
            let child_vfs = join_child_path(vfs_path, &ent.name);
            if ent.file_type == FileType::Dir {
                *dir_count += 1;
                children.push(tree_walk_json(
                    ctx,
                    &child_vfs,
                    &ent.name,
                    depth + 1,
                    opts,
                    dir_count,
                    file_count,
                ));
            } else {
                *file_count += 1;
                let kind = match ent.file_type {
                    FileType::Symlink => "link",
                    _ => "file",
                };
                children.push(serde_json::json!({ "type": kind, "name": ent.name }));
            }
        }
    }
    serde_json::json!({
        "type": "directory",
        "name": name,
        "contents": children,
    })
}

pub(crate) async fn run_tree(
    ctx: &ChildRunContext,
    args: &[String],
    stdout_pipe: &BytePipe,
    _stderr_pipe: &BytePipe,
) -> BuiltinResult {
    let mut opts = TreeOpts::default();
    let mut targets: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args.iter());
    while let Some(arg) = parser.next()? {
        match arg {
            Short('a') => opts.show_all = true,
            Short('d') => opts.dirs_only = true,
            Short('f') => opts.full_path = true,
            Short('i') => opts.no_indent = true,
            Short('p') => opts.show_perms = true,
            Short('s') => opts.show_size = true,
            Short('h') => opts.human = true,
            Short('F') => opts.classify = true,
            Short('r') => opts.reverse = true,
            Short('J') => opts.json = true,
            Long("noreport") => opts.no_report = true,
            Long("dirsfirst") => opts.dirs_first = true,
            Short('n' | 'C') | Long("fromfile") => {}
            Short('L') => {
                let val_str =
                    lexopt_str(&mut parser).map_err(|_| "Missing argument to -L option.")?;
                let n = val_str
                    .parse::<usize>()
                    .ok()
                    .filter(|&n| n > 0)
                    .ok_or("Invalid level, must be greater than 0.")?;
                opts.max_level = Some(n);
            }
            Short(flag @ ('I' | 'P')) => {
                let pat = lexopt_str(&mut parser)
                    .map_err(|_| format!("Missing argument to -{flag} option."))?;
                if flag == 'I' {
                    opts.ignore_pattern = Some(pat);
                } else {
                    opts.include_pattern = Some(pat);
                }
            }
            Value(val) => {
                if let Ok(s) = lexopt_val_str(val) {
                    targets.push(s);
                }
            }
            other => return Err(other.unexpected().into()),
        }
    }

    if targets.is_empty() {
        targets.push(".".to_string());
    }

    let mut dir_count = 0usize;
    let mut file_count = 0usize;
    let mut had_err = false;

    if opts.json {
        let mut arr = Vec::new();
        for t in &targets {
            let full = resolve_path(&ctx.cwd, t);
            let st = crate::lock_vfs(&ctx.vfs).and_then(|mut g| g.stat(&full));
            if st.is_ok_and(|s| s.file_type == FileType::Dir) {
                arr.push(tree_walk_json(
                    ctx,
                    &full,
                    t,
                    0,
                    &opts,
                    &mut dir_count,
                    &mut file_count,
                ));
            } else {
                had_err = true;
                arr.push(serde_json::json!({ "type": "directory", "name": t, "error": "error opening dir" }));
            }
        }
        if !opts.no_report {
            arr.push(serde_json::json!({
                "type": "report",
                "directories": dir_count,
                "files": file_count,
            }));
        }
        let s = serde_json::to_string_pretty(&arr).unwrap_or_else(|_| "[]".to_string());
        let _ = stdout_pipe
            .write_all_async(format!("{s}\n").as_bytes())
            .await;
        return Ok(if had_err { 2 } else { 0 });
    }

    let mut out = String::with_capacity(32 * 1024);
    let mut keep_going = true;
    for t in &targets {
        if !keep_going {
            break;
        }
        let full = resolve_path(&ctx.cwd, t);
        let st = crate::lock_vfs(&ctx.vfs).and_then(|mut g| g.stat(&full));
        match st {
            Ok(s) if s.file_type == FileType::Dir => {
                out.push_str(t);
                out.push('\n');
                keep_going = tree_walk_text_streaming(
                    ctx,
                    &full,
                    t,
                    &opts,
                    stdout_pipe,
                    &mut dir_count,
                    &mut file_count,
                    &mut out,
                )
                .await;
            }
            _ => {
                had_err = true;
                out.push_str(&format!("{t}  [error opening dir]\n"));
            }
        }
    }

    if keep_going && !opts.no_report {
        let d_word = if dir_count == 1 {
            "directory"
        } else {
            "directories"
        };
        if opts.dirs_only {
            out.push_str(&format!("\n{dir_count} {d_word}\n"));
        } else {
            let f_word = if file_count == 1 { "file" } else { "files" };
            out.push_str(&format!("\n{dir_count} {d_word}, {file_count} {f_word}\n"));
        }
    }

    if keep_going && !out.is_empty() {
        let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
    }
    Ok(if had_err { 2 } else { 0 })
}
