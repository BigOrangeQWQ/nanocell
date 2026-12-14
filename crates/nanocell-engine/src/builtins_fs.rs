use std::collections::HashSet;

use nanocell_vfs::{FileType, VfsStat, join_path, normalize_path};

use crate::pipes::BytePipe;
use crate::registry::ChildRunContext;

fn resolve_path(cwd: &str, p: &str) -> String {
    if p.starts_with('/') {
        normalize_path(p).unwrap_or_else(|_| p.to_string())
    } else {
        join_path(&[cwd, p]).unwrap_or_else(|_| p.to_string())
    }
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

fn glob_match_single(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && p[pi] == '?' {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == '[' {
            if let Some((matched, next_pi)) = match_char_class(&p, pi, t[ti]) {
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
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn match_char_class(p: &[char], start: usize, ch: char) -> Option<(bool, usize)> {
    let mut i = start + 1;
    if i >= p.len() {
        return None;
    }
    let negate = p[i] == '!' || p[i] == '^';
    if negate {
        i += 1;
    }
    let mut matched = false;
    let first = i;
    while i < p.len() {
        if p[i] == ']' && i > first {
            return Some((if negate { !matched } else { matched }, i + 1));
        }
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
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

#[allow(clippy::too_many_arguments)]
fn du_walk(
    ctx: &ChildRunContext,
    vfs_path: &str,
    display_path: &str,
    depth: usize,
    opts: &DuOpts,
    seen_inodes: &mut HashSet<i64>,
    out: &mut String,
    err: &mut String,
) -> Option<u64> {
    let st = {
        let mut vfs = ctx.vfs.lock().unwrap();
        if opts.dereference {
            vfs.stat(vfs_path)
        } else {
            vfs.lstat(vfs_path)
        }
    };
    let st = match st {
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

    let entries = {
        let mut vfs = ctx.vfs.lock().unwrap();
        vfs.readdir(vfs_path)
    };
    let mut entries = match entries {
        Ok(list) => list,
        Err(e) => {
            err.push_str(&format!(
                "du: cannot read directory '{display_path}': {}\n",
                e.message
            ));
            return None;
        }
    };
    entries.sort_by(|a, b| a.name.cmp(&b.name));

    let mut total: u64 = if opts.apparent_size || opts.bytes {
        4096
    } else {
        0
    };
    for ent in entries {
        let child_vfs = if vfs_path == "/" {
            format!("/{}", ent.name)
        } else {
            format!("{vfs_path}/{}", ent.name)
        };
        let child_disp = if display_path == "/" {
            format!("/{}", ent.name)
        } else if display_path.ends_with('/') {
            format!("{display_path}{}", ent.name)
        } else {
            format!("{display_path}/{}", ent.name)
        };
        if let Some(sub) = du_walk(
            ctx,
            &child_vfs,
            &child_disp,
            depth + 1,
            opts,
            seen_inodes,
            out,
            err,
        ) {
            total = total.saturating_add(sub);
        }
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

pub async fn run_du(
    ctx: &ChildRunContext,
    args: &[String],
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> i32 {
    let mut opts = DuOpts {
        block_size: 1024,
        ..Default::default()
    };
    let mut targets: Vec<String> = Vec::new();
    let mut i = 0;
    let mut end_opts = false;

    while i < args.len() {
        let a = &args[i];
        if !end_opts && a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with("--") {
            match a.as_str() {
                "--summarize" => opts.summarize = true,
                "--all" => opts.all = true,
                "--human-readable" => {
                    opts.human = true;
                    opts.si = false;
                }
                "--si" => {
                    opts.si = true;
                    opts.human = false;
                }
                "--bytes" => {
                    opts.bytes = true;
                    opts.apparent_size = true;
                }
                "--apparent-size" => opts.apparent_size = true,
                "--total" => opts.total = true,
                "--null" => opts.null_term = true,
                "--dereference" => opts.dereference = true,
                _ if a.starts_with("--max-depth=") => {
                    let v = &a["--max-depth=".len()..];
                    match v.parse::<usize>() {
                        Ok(n) => opts.max_depth = Some(n),
                        Err(_) => {
                            let _ = stderr_pipe
                                .write_all_async(
                                    format!("du: invalid maximum depth '{v}'\n").as_bytes(),
                                )
                                .await;
                            return 1;
                        }
                    }
                }
                _ => {
                    let _ = stderr_pipe
                        .write_all_async(format!("du: unrecognized option '{a}'\n").as_bytes())
                        .await;
                    return 1;
                }
            }
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            let chars: Vec<char> = a[1..].chars().collect();
            let mut j = 0;
            while j < chars.len() {
                match chars[j] {
                    's' => opts.summarize = true,
                    'a' => opts.all = true,
                    'h' => {
                        opts.human = true;
                        opts.si = false;
                    }
                    'H' => {
                        opts.si = true;
                        opts.human = false;
                    }
                    'b' => {
                        opts.bytes = true;
                        opts.apparent_size = true;
                    }
                    'k' => {
                        opts.human = false;
                        opts.si = false;
                        opts.bytes = false;
                        opts.block_size = 1024;
                    }
                    'm' => {
                        opts.human = false;
                        opts.si = false;
                        opts.bytes = false;
                        opts.block_size = 1024 * 1024;
                    }
                    'c' => opts.total = true,
                    '0' => opts.null_term = true,
                    'L' => opts.dereference = true,
                    'x' | 'P' => {}
                    'd' => {
                        let rest: String = chars[j + 1..].iter().collect();
                        let val_str = if !rest.is_empty() {
                            rest
                        } else if i + 1 < args.len() {
                            i += 1;
                            args[i].clone()
                        } else {
                            let _ = stderr_pipe
                                .write_all_async(b"du: option requires an argument -- 'd'\n")
                                .await;
                            return 1;
                        };
                        match val_str.parse::<usize>() {
                            Ok(n) => opts.max_depth = Some(n),
                            Err(_) => {
                                let _ = stderr_pipe
                                    .write_all_async(
                                        format!("du: invalid maximum depth '{val_str}'\n")
                                            .as_bytes(),
                                    )
                                    .await;
                                return 1;
                            }
                        }
                        break;
                    }
                    other => {
                        let _ = stderr_pipe
                            .write_all_async(format!("du: invalid option -- '{other}'\n").as_bytes())
                            .await;
                        return 1;
                    }
                }
                j += 1;
            }
            i += 1;
            continue;
        }
        targets.push(a.clone());
        i += 1;
    }

    if targets.is_empty() {
        targets.push(".".to_string());
    }

    let mut out = String::new();
    let mut err = String::new();
    let mut seen_inodes = HashSet::new();
    let mut grand_total: u64 = 0;
    let mut had_err = false;

    for target in &targets {
        let full = resolve_path(&ctx.cwd, target);
        match du_walk(
            ctx,
            &full,
            target,
            0,
            &opts,
            &mut seen_inodes,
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
    if had_err { 1 } else { 0 }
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
        let st = {
            let mut vfs = ctx.vfs.lock().unwrap();
            vfs.lstat(&cur)
        };
        let Ok(st) = st else { continue };
        if st.ino != 0 && !seen.insert(st.ino) {
            continue;
        }
        inodes += 1;
        if st.file_type == FileType::Dir {
            // Skip `/host` browse root to keep `df` instant without traversing the host OS filesystem
            if cur == "/host" && root == "/" {
                continue;
            }
            let list = {
                let mut vfs = ctx.vfs.lock().unwrap();
                vfs.readdir(&cur)
            };
            if let Ok(entries) = list {
                for ent in entries {
                    let child = if cur == "/" {
                        format!("/{}", ent.name)
                    } else {
                        format!("{cur}/{}", ent.name)
                    };
                    stack.push(child);
                }
            }
        } else {
            bytes = bytes.saturating_add(st.size);
        }
    }
    (bytes, inodes)
}

pub async fn run_df(
    ctx: &ChildRunContext,
    args: &[String],
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> i32 {
    let mut human = false;
    let mut si = false;
    let mut print_type = false;
    let mut inodes_mode = false;
    let mut block_size: u64 = 1024;
    let mut targets: Vec<String> = Vec::new();
    let mut end_opts = false;

    for a in args {
        if !end_opts && a == "--" {
            end_opts = true;
            continue;
        }
        if !end_opts && a.starts_with("--") {
            match a.as_str() {
                "--human-readable" => {
                    human = true;
                    si = false;
                }
                "--si" => {
                    si = true;
                    human = false;
                }
                "--print-type" => print_type = true,
                "--inodes" => inodes_mode = true,
                "--portability" | "--all" | "--local" | "--total" => {}
                _ => {
                    let _ = stderr_pipe
                        .write_all_async(format!("df: unrecognized option '{a}'\n").as_bytes())
                        .await;
                    return 1;
                }
            }
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            for ch in a[1..].chars() {
                match ch {
                    'h' => {
                        human = true;
                        si = false;
                    }
                    'H' => {
                        si = true;
                        human = false;
                    }
                    'k' => {
                        human = false;
                        si = false;
                        block_size = 1024;
                    }
                    'm' => {
                        human = false;
                        si = false;
                        block_size = 1024 * 1024;
                    }
                    'T' => print_type = true,
                    'i' => inodes_mode = true,
                    'P' | 'a' | 'l' | 't' => {}
                    other => {
                        let _ = stderr_pipe
                            .write_all_async(format!("df: invalid option -- '{other}'\n").as_bytes())
                            .await;
                        return 1;
                    }
                }
            }
            continue;
        }
        targets.push(a.clone());
    }

    // Virtual filesystem defaults: 1 GiB capacity, 1M inodes (or 64 MiB for /tmp)
    let mut rows: Vec<(String, String, u64, u64, u64, u64, String)> = Vec::new();
    let mut had_err = false;

    if targets.is_empty() {
        let (root_used, root_inodes) = sum_vfs_tree(ctx, "/", 8192);
        let root_total: u64 = 1024 * 1024 * 1024; // 1 GiB virtual capacity
        rows.push((
            "nanocell-vfs".to_string(),
            "sqlitevfs".to_string(),
            root_total.max(root_used),
            root_used,
            1_048_576,
            root_inodes,
            "/".to_string(),
        ));
        let has_tmp = ctx.vfs.lock().unwrap().exists("/tmp");
        if has_tmp {
            let (tmp_used, tmp_inodes) = sum_vfs_tree(ctx, "/tmp", 4096);
            let tmp_total: u64 = 64 * 1024 * 1024;
            rows.push((
                "tmpfs".to_string(),
                "tmpfs".to_string(),
                tmp_total.max(tmp_used),
                tmp_used,
                4096,
                tmp_inodes,
                "/tmp".to_string(),
            ));
        }
    } else {
        for t in &targets {
            let full = resolve_path(&ctx.cwd, t);
            let exists = ctx.vfs.lock().unwrap().exists(&full);
            if !exists {
                had_err = true;
                let _ = stderr_pipe
                    .write_all_async(format!("df: {t}: No such file or directory\n").as_bytes())
                    .await;
                continue;
            }
            if full == "/tmp" || full.starts_with("/tmp/") {
                let (tmp_used, tmp_inodes) = sum_vfs_tree(ctx, "/tmp", 4096);
                let tmp_total: u64 = 64 * 1024 * 1024;
                rows.push((
                    "tmpfs".to_string(),
                    "tmpfs".to_string(),
                    tmp_total.max(tmp_used),
                    tmp_used,
                    4096,
                    tmp_inodes,
                    "/tmp".to_string(),
                ));
            } else {
                let (used, inodes) = sum_vfs_tree(ctx, &full, 4096);
                let total: u64 = 1024 * 1024 * 1024;
                rows.push((
                    "nanocell-vfs".to_string(),
                    "sqlitevfs".to_string(),
                    total.max(used),
                    used,
                    1_048_576,
                    inodes,
                    if full.starts_with("/home/agent/workspace") {
                        "/home/agent/workspace".to_string()
                    } else {
                        "/".to_string()
                    },
                ));
            }
        }
    }

    let mut out = String::new();
    if inodes_mode {
        if print_type {
            out.push_str(&format!(
                "{:<14} {:<10} {:>10} {:>10} {:>10} {:>5} {}\n",
                "Filesystem", "Type", "Inodes", "IUsed", "IFree", "IUse%", "Mounted on"
            ));
        } else {
            out.push_str(&format!(
                "{:<14} {:>10} {:>10} {:>10} {:>5} {}\n",
                "Filesystem", "Inodes", "IUsed", "IFree", "IUse%", "Mounted on"
            ));
        }
        for (fs_name, fs_type, _, _, itotal, iused, mount) in rows {
            let ifree = itotal.saturating_sub(iused);
            let pct = if itotal == 0 {
                0
            } else {
                (iused * 100).div_ceil(itotal)
            };
            if print_type {
                out.push_str(&format!(
                    "{:<14} {:<10} {:>10} {:>10} {:>10} {:>4}% {}\n",
                    fs_name, fs_type, itotal, iused, ifree, pct, mount
                ));
            } else {
                out.push_str(&format!(
                    "{:<14} {:>10} {:>10} {:>10} {:>4}% {}\n",
                    fs_name, itotal, iused, ifree, pct, mount
                ));
            }
        }
    } else {
        let size_hdr = if human || si {
            "Size"
        } else if block_size == 1024 * 1024 {
            "1M-blocks"
        } else {
            "1K-blocks"
        };
        if print_type {
            out.push_str(&format!(
                "{:<14} {:<10} {:>10} {:>10} {:>10} {:>5} {}\n",
                "Filesystem", "Type", size_hdr, "Used", "Available", "Use%", "Mounted on"
            ));
        } else {
            out.push_str(&format!(
                "{:<14} {:>10} {:>10} {:>10} {:>5} {}\n",
                "Filesystem", size_hdr, "Used", "Available", "Use%", "Mounted on"
            ));
        }
        for (fs_name, fs_type, total, used, _, _, mount) in rows {
            let avail = total.saturating_sub(used);
            let pct = if total == 0 {
                0
            } else {
                (used * 100).div_ceil(total)
            };
            let fmt_val = |v: u64| {
                if human || si {
                    format_human_size(v, si)
                } else {
                    (v / block_size.max(1)).to_string()
                }
            };
            if print_type {
                out.push_str(&format!(
                    "{:<14} {:<10} {:>10} {:>10} {:>10} {:>4}% {}\n",
                    fs_name,
                    fs_type,
                    fmt_val(total),
                    fmt_val(used),
                    fmt_val(avail),
                    pct,
                    mount
                ));
            } else {
                out.push_str(&format!(
                    "{:<14} {:>10} {:>10} {:>10} {:>4}% {}\n",
                    fs_name,
                    fmt_val(total),
                    fmt_val(used),
                    fmt_val(avail),
                    pct,
                    mount
                ));
            }
        }
    }

    let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
    if had_err { 1 } else { 0 }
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
    if !spec.is_empty() && spec.bytes().all(|b| (b'0'..=b'7').contains(&b)) && spec.len() <= 4 {
        let mode = u32::from_str_radix(spec, 8)
            .map_err(|_| format!("chmod: invalid mode: '{spec}'"))?;
        return Ok(ChmodSpec::Octal(mode & 0o7777));
    }

    let mut clauses = Vec::new();
    for part in spec.split(',') {
        if part.is_empty() {
            return Err(format!("chmod: invalid mode: '{spec}'"));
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
            return Err(format!("chmod: invalid mode: '{spec}'"));
        }
        let mut ops = Vec::new();
        while idx < chars.len() {
            let op = chars[idx];
            if op != '+' && op != '-' && op != '=' {
                return Err(format!("chmod: invalid mode: '{spec}'"));
            }
            idx += 1;
            let mut perms = String::new();
            while idx < chars.len() && chars[idx] != '+' && chars[idx] != '-' && chars[idx] != '=' {
                match chars[idx] {
                    'r' | 'w' | 'x' | 'X' | 's' | 't' | 'u' | 'g' | 'o' => perms.push(chars[idx]),
                    _ => return Err(format!("chmod: invalid mode: '{spec}'")),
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
    let st = {
        let mut vfs = ctx.vfs.lock().unwrap();
        vfs.stat(vfs_path)
    };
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
    let chmod_res = ctx.vfs.lock().unwrap().chmod(vfs_path, new_mode);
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
        let entries = ctx.vfs.lock().unwrap().readdir(vfs_path);
        match entries {
            Ok(mut list) => {
                list.sort_by(|a, b| a.name.cmp(&b.name));
                for ent in list {
                    if ent.file_type == FileType::Symlink {
                        continue;
                    }
                    let child_vfs = if vfs_path == "/" {
                        format!("/{}", ent.name)
                    } else {
                        format!("{vfs_path}/{}", ent.name)
                    };
                    let child_disp = if display_path == "/" {
                        format!("/{}", ent.name)
                    } else {
                        format!("{display_path}/{}", ent.name)
                    };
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

pub async fn run_chmod(
    ctx: &ChildRunContext,
    args: &[String],
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> i32 {
    let mut recursive = false;
    let mut verbose = false;
    let mut changes = false;
    let mut silent = false;
    let mut reference_file: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();
    let mut end_opts = false;

    for a in args {
        if !end_opts && a == "--" {
            end_opts = true;
            continue;
        }
        if !end_opts && a.starts_with("--") {
            match a.as_str() {
                "--recursive" => recursive = true,
                "--verbose" => verbose = true,
                "--changes" => changes = true,
                "--silent" | "--quiet" => silent = true,
                _ if a.starts_with("--reference=") => {
                    reference_file = Some(a["--reference=".len()..].to_string());
                }
                _ => {
                    let _ = stderr_pipe
                        .write_all_async(format!("chmod: unrecognized option '{a}'\n").as_bytes())
                        .await;
                    return 1;
                }
            }
            continue;
        }
        // Carefully distinguish symbolic mode like `-x` or `-w` from flags once mode is still needed!
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            let is_flag_only = a[1..].chars().all(|c| matches!(c, 'R' | 'v' | 'c' | 'f'));
            if is_flag_only {
                for c in a[1..].chars() {
                    match c {
                        'R' => recursive = true,
                        'v' => verbose = true,
                        'c' => changes = true,
                        'f' => silent = true,
                        _ => {}
                    }
                }
                continue;
            }
            // Otherwise treat as symbolic mode (e.g. `-x`, `-w`, `-rwx`) if no mode parsed yet
            if reference_file.is_none() && positional.is_empty() {
                positional.push(a.clone());
                end_opts = true;
                continue;
            }
        }
        positional.push(a.clone());
    }

    let (spec, files) = if let Some(ref_path) = reference_file {
        let full = resolve_path(&ctx.cwd, &ref_path);
        let st_res = ctx.vfs.lock().unwrap().stat(&full);
        let st = match st_res {
            Ok(s) => s,
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(
                        format!("chmod: failed to get attributes of '{ref_path}': {}\n", e.message)
                            .as_bytes(),
                    )
                    .await;
                return 1;
            }
        };
        (ChmodSpec::Octal(st.mode & 0o7777), &positional[..])
    } else {
        if positional.len() < 2 {
            let _ = stderr_pipe
                .write_all_async(b"chmod: missing operand\n")
                .await;
            return 1;
        }
        match parse_chmod_spec(&positional[0]) {
            Ok(s) => (s, &positional[1..]),
            Err(msg) => {
                let _ = stderr_pipe
                    .write_all_async(format!("{msg}\n").as_bytes())
                    .await;
                return 1;
            }
        }
    };

    if files.is_empty() {
        let _ = stderr_pipe
            .write_all_async(b"chmod: missing operand\n")
            .await;
        return 1;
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
    if all_ok { 0 } else { 1 }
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
        ctx.vfs.lock().unwrap().lstat(vfs_path).ok()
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
        if let Ok(target) = ctx.vfs.lock().unwrap().readlink(vfs_path) {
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

#[allow(clippy::too_many_arguments)]
fn tree_walk_text(
    ctx: &ChildRunContext,
    vfs_path: &str,
    disp_prefix: &str,
    prefix: &str,
    depth: usize,
    opts: &TreeOpts,
    dir_count: &mut usize,
    file_count: &mut usize,
    out: &mut String,
) {
    if opts.max_level.is_some_and(|ml| depth >= ml) {
        return;
    }
    let Ok(mut entries) = ctx.vfs.lock().unwrap().readdir(vfs_path) else {
        return;
    };
    entries.retain(|e| {
        if !opts.show_all && e.name.starts_with('.') {
            return false;
        }
        if opts.dirs_only && e.file_type != FileType::Dir {
            return false;
        }
        if let Some(ref pat) = opts.ignore_pattern {
            if glob_match(pat, &e.name) {
                return false;
            }
        }
        if e.file_type != FileType::Dir {
            if let Some(ref pat) = opts.include_pattern {
                if !glob_match(pat, &e.name) {
                    return false;
                }
            }
        }
        true
    });

    entries.sort_by(|a, b| {
        if opts.dirs_first {
            let ad = a.file_type == FileType::Dir;
            let bd = b.file_type == FileType::Dir;
            if ad != bd {
                return bd.cmp(&ad);
            }
        }
        if opts.reverse {
            b.name.cmp(&a.name)
        } else {
            a.name.cmp(&b.name)
        }
    });

    let total = entries.len();
    for (idx, ent) in entries.into_iter().enumerate() {
        let is_last = idx + 1 == total;
        let child_vfs = if vfs_path == "/" {
            format!("/{}", ent.name)
        } else {
            format!("{vfs_path}/{}", ent.name)
        };
        let child_disp = if disp_prefix == "/" {
            format!("/{}", ent.name)
        } else if disp_prefix.ends_with('/') {
            format!("{disp_prefix}{}", ent.name)
        } else {
            format!("{disp_prefix}/{}", ent.name)
        };

        let shown_name = if opts.full_path {
            child_disp.as_str()
        } else {
            ent.name.as_str()
        };
        let decorated = tree_decorate(ctx, &child_vfs, shown_name, ent.file_type, opts);
        if opts.no_indent {
            out.push_str(&format!("{decorated}\n"));
        } else {
            let connector = if is_last { "└── " } else { "├── " };
            out.push_str(&format!("{prefix}{connector}{decorated}\n"));
        }

        if ent.file_type == FileType::Dir {
            *dir_count += 1;
            let next_prefix = if opts.no_indent {
                String::new()
            } else if is_last {
                format!("{prefix}    ")
            } else {
                format!("{prefix}│   ")
            };
            tree_walk_text(
                ctx,
                &child_vfs,
                &child_disp,
                &next_prefix,
                depth + 1,
                opts,
                dir_count,
                file_count,
                out,
            );
        } else {
            *file_count += 1;
        }
    }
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
    if opts.max_level.is_none_or(|ml| depth < ml) {
        let readdir_res = ctx.vfs.lock().unwrap().readdir(vfs_path);
        if let Ok(mut entries) = readdir_res {
            entries.retain(|e| {
                if !opts.show_all && e.name.starts_with('.') {
                    return false;
                }
                if opts.dirs_only && e.file_type != FileType::Dir {
                    return false;
                }
                if let Some(ref pat) = opts.ignore_pattern {
                    if glob_match(pat, &e.name) {
                        return false;
                    }
                }
                if e.file_type != FileType::Dir {
                    if let Some(ref pat) = opts.include_pattern {
                        if !glob_match(pat, &e.name) {
                            return false;
                        }
                    }
                }
                true
            });
            entries.sort_by(|a, b| a.name.cmp(&b.name));
            for ent in entries {
                let child_vfs = if vfs_path == "/" {
                    format!("/{}", ent.name)
                } else {
                    format!("{vfs_path}/{}", ent.name)
                };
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
    }
    serde_json::json!({
        "type": "directory",
        "name": name,
        "contents": children,
    })
}

pub async fn run_tree(
    ctx: &ChildRunContext,
    args: &[String],
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> i32 {
    let mut opts = TreeOpts::default();
    let mut targets: Vec<String> = Vec::new();
    let mut i = 0;
    let mut end_opts = false;

    while i < args.len() {
        let a = &args[i];
        if !end_opts && a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with("--") {
            match a.as_str() {
                "--noreport" => opts.no_report = true,
                "--dirsfirst" => opts.dirs_first = true,
                "--fromfile" => {}
                _ => {
                    let _ = stderr_pipe
                        .write_all_async(format!("tree: Invalid argument `{a}`.\n").as_bytes())
                        .await;
                    return 1;
                }
            }
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with('-') && a.len() > 1 {
            let chars: Vec<char> = a[1..].chars().collect();
            let mut j = 0;
            while j < chars.len() {
                match chars[j] {
                    'a' => opts.show_all = true,
                    'd' => opts.dirs_only = true,
                    'f' => opts.full_path = true,
                    'i' => opts.no_indent = true,
                    'p' => opts.show_perms = true,
                    's' => opts.show_size = true,
                    'h' => opts.human = true,
                    'F' => opts.classify = true,
                    'r' => opts.reverse = true,
                    'J' => opts.json = true,
                    'n' | 'C' => {}
                    'L' => {
                        let rest: String = chars[j + 1..].iter().collect();
                        let val_str = if !rest.is_empty() {
                            rest
                        } else if i + 1 < args.len() {
                            i += 1;
                            args[i].clone()
                        } else {
                            let _ = stderr_pipe
                                .write_all_async(b"tree: Missing argument to -L option.\n")
                                .await;
                            return 1;
                        };
                        match val_str.parse::<usize>() {
                            Ok(n) if n > 0 => opts.max_level = Some(n),
                            _ => {
                                let _ = stderr_pipe
                                    .write_all_async(
                                        b"tree: Invalid level, must be greater than 0.\n",
                                    )
                                    .await;
                                return 1;
                            }
                        }
                        break;
                    }
                    'I' | 'P' => {
                        let flag = chars[j];
                        let rest: String = chars[j + 1..].iter().collect();
                        let pat = if !rest.is_empty() {
                            rest
                        } else if i + 1 < args.len() {
                            i += 1;
                            args[i].clone()
                        } else {
                            let _ = stderr_pipe
                                .write_all_async(
                                    format!("tree: Missing argument to -{flag} option.\n")
                                        .as_bytes(),
                                )
                                .await;
                            return 1;
                        };
                        if flag == 'I' {
                            opts.ignore_pattern = Some(pat);
                        } else {
                            opts.include_pattern = Some(pat);
                        }
                        break;
                    }
                    other => {
                        let _ = stderr_pipe
                            .write_all_async(
                                format!("tree: Invalid argument `-{other}`.\n").as_bytes(),
                            )
                            .await;
                        return 1;
                    }
                }
                j += 1;
            }
            i += 1;
            continue;
        }
        targets.push(a.clone());
        i += 1;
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
            let st = ctx.vfs.lock().unwrap().stat(&full);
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
        return if had_err { 2 } else { 0 };
    }

    let mut out = String::new();
    for t in &targets {
        let full = resolve_path(&ctx.cwd, t);
        let st = ctx.vfs.lock().unwrap().stat(&full);
        match st {
            Ok(s) if s.file_type == FileType::Dir => {
                out.push_str(&format!("{t}\n"));
                tree_walk_text(
                    ctx,
                    &full,
                    t,
                    "",
                    0,
                    &opts,
                    &mut dir_count,
                    &mut file_count,
                    &mut out,
                );
            }
            _ => {
                had_err = true;
                out.push_str(&format!("{t}  [error opening dir]\n"));
            }
        }
    }

    if !opts.no_report {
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

    let _ = stdout_pipe.write_all_async(out.as_bytes()).await;
    if had_err { 2 } else { 0 }
}
