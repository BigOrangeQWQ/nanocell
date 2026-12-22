use std::collections::HashMap;
use std::fmt::Write as _;

use nanocell_vfs::{MkdirOptions, WriteFileOptions, dirname, join_path, normalize_path};

use crate::pipes::BytePipe;
use crate::registry::ChildRunContext;

fn resolve_path(cwd: &str, p: &str) -> String {
    if p.starts_with('/') {
        normalize_path(p).unwrap_or_else(|_| p.to_string())
    } else {
        join_path(&[cwd, p]).unwrap_or_else(|_| p.to_string())
    }
}

// ==================== `patch` (unified diff applier) ====================

#[derive(Debug, Clone)]
enum HunkLine {
    Context(String),
    Remove(String),
    Add(String),
}

#[derive(Debug, Clone)]
struct Hunk {
    old_start: usize,
    _old_count: usize,
    new_start: usize,
    _new_count: usize,
    lines: Vec<HunkLine>,
    no_newline_old: bool,
    no_newline_new: bool,
}

#[derive(Debug, Clone)]
struct FilePatch {
    old_path: String,
    new_path: String,
    hunks: Vec<Hunk>,
}

fn parse_header_path(raw: &str) -> String {
    let trimmed = raw.trim();
    // Strip trailing timestamp after tab (e.g. `foo.txt\t2026-12-22 10:00:00`)
    let without_tab = trimmed.split('\t').next().unwrap_or(trimmed).trim();
    // Handle quoted paths
    if without_tab.starts_with('"') && without_tab.ends_with('"') && without_tab.len() >= 2 {
        without_tab[1..without_tab.len() - 1].to_string()
    } else {
        without_tab.to_string()
    }
}

fn strip_path_prefix(path: &str, strip: Option<usize>) -> String {
    if path == "/dev/null" {
        return path.to_string();
    }
    let clean = path.trim_start_matches("./");
    match strip {
        Some(0) => clean.to_string(),
        Some(n) => {
            let parts: Vec<&str> = clean.split('/').collect();
            if parts.len() > n {
                parts[n..].join("/")
            } else {
                parts.last().copied().unwrap_or(clean).to_string()
            }
        }
        None => {
            // Default POSIX behavior when -p is omitted: basename (or strip git a/ b/ if present)
            if let Some(rest) = clean.strip_prefix("a/").or_else(|| clean.strip_prefix("b/")) {
                rest.to_string()
            } else {
                clean.to_string()
            }
        }
    }
}

fn parse_hunk_range(token: &str) -> Option<(usize, usize)> {
    let body = token.strip_prefix('-').or_else(|| token.strip_prefix('+'))?;
    if let Some((s, c)) = body.split_once(',') {
        Some((s.parse().ok()?, c.parse().ok()?))
    } else {
        let start = body.parse().ok()?;
        Some((start, 1))
    }
}

fn parse_unified_diff(input: &str) -> Result<Vec<FilePatch>, String> {
    let raw_lines: Vec<&str> = input.lines().collect();
    let mut patches = Vec::new();
    let mut i = 0;

    while i < raw_lines.len() {
        let line = raw_lines[i];
        if line.starts_with("--- ")
            && i + 1 < raw_lines.len()
            && raw_lines[i + 1].starts_with("+++ ")
        {
            let old_path = parse_header_path(&line[4..]);
            let new_path = parse_header_path(&raw_lines[i + 1][4..]);
            i += 2;
            let mut hunks = Vec::new();
            while i < raw_lines.len() {
                let l = raw_lines[i];
                if l.starts_with("--- ") || l.starts_with("diff ") {
                    break;
                }
                if l.starts_with("@@ ") {
                    let parts: Vec<&str> = l.split_whitespace().collect();
                    if parts.len() < 4 {
                        return Err(format!("malformed hunk header: {l}"));
                    }
                    let (old_start, old_count) = parse_hunk_range(parts[1])
                        .ok_or_else(|| format!("invalid old range in hunk: {l}"))?;
                    let (new_start, new_count) = parse_hunk_range(parts[2])
                        .ok_or_else(|| format!("invalid new range in hunk: {l}"))?;
                    i += 1;
                    let mut hlines = Vec::new();
                    let mut seen_old = 0usize;
                    let mut seen_new = 0usize;
                    let mut last_kind: Option<char> = None;
                    let mut no_nl_old = false;
                    let mut no_nl_new = false;

                    while i < raw_lines.len() && (seen_old < old_count || seen_new < new_count) {
                        let hl = raw_lines[i];
                        if hl.starts_with("\\ No newline") {
                            match last_kind {
                                Some('-') => no_nl_old = true,
                                Some('+') => no_nl_new = true,
                                _ => {
                                    no_nl_old = true;
                                    no_nl_new = true;
                                }
                            }
                            i += 1;
                            continue;
                        }
                        if let Some(rest) = hl.strip_prefix(' ') {
                            hlines.push(HunkLine::Context(rest.to_string()));
                            seen_old += 1;
                            seen_new += 1;
                            last_kind = Some(' ');
                            i += 1;
                        } else if let Some(rest) = hl.strip_prefix('-') {
                            hlines.push(HunkLine::Remove(rest.to_string()));
                            seen_old += 1;
                            last_kind = Some('-');
                            i += 1;
                        } else if let Some(rest) = hl.strip_prefix('+') {
                            hlines.push(HunkLine::Add(rest.to_string()));
                            seen_new += 1;
                            last_kind = Some('+');
                            i += 1;
                        } else if hl.is_empty() && seen_old < old_count && seen_new < new_count {
                            // Some diff generators omit the leading space on blank context lines
                            hlines.push(HunkLine::Context(String::new()));
                            seen_old += 1;
                            seen_new += 1;
                            last_kind = Some(' ');
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    // Consume trailing `\ No newline at end of file` after last line of hunk
                    while i < raw_lines.len() && raw_lines[i].starts_with("\\ No newline") {
                        match last_kind {
                            Some('-') => no_nl_old = true,
                            Some('+') => no_nl_new = true,
                            _ => {
                                no_nl_old = true;
                                no_nl_new = true;
                            }
                        }
                        i += 1;
                    }
                    hunks.push(Hunk {
                        old_start,
                        _old_count: old_count,
                        new_start,
                        _new_count: new_count,
                        lines: hlines,
                        no_newline_old: no_nl_old,
                        no_newline_new: no_nl_new,
                    });
                } else {
                    i += 1;
                }
            }
            patches.push(FilePatch {
                old_path,
                new_path,
                hunks,
            });
        } else {
            i += 1;
        }
    }

    if patches.is_empty() {
        return Err("only garbage was found in the patch input".to_string());
    }
    Ok(patches)
}

fn apply_hunks_to_text(
    original: &str,
    hunks: &[Hunk],
    reverse: bool,
) -> Result<String, String> {
    let mut had_trailing_nl = original.ends_with('\n');
    let mut lines: Vec<String> = if original.is_empty() {
        Vec::new()
    } else {
        original.lines().map(|l| l.to_string()).collect()
    };

    let mut line_offset: isize = 0;

    for (h_idx, hunk) in hunks.iter().enumerate() {
        let mut expected: Vec<String> = Vec::new();
        let mut replacement: Vec<String> = Vec::new();
        for hl in &hunk.lines {
            match (hl, reverse) {
                (HunkLine::Context(s), _) => {
                    expected.push(s.clone());
                    replacement.push(s.clone());
                }
                (HunkLine::Remove(s), false) | (HunkLine::Add(s), true) => {
                    expected.push(s.clone());
                }
                (HunkLine::Add(s), false) | (HunkLine::Remove(s), true) => {
                    replacement.push(s.clone());
                }
            }
        }

        let base_start = if reverse {
            hunk.new_start
        } else {
            hunk.old_start
        };
        let target_0 = if base_start == 0 {
            0isize
        } else {
            (base_start as isize - 1) + line_offset
        };

        let matches_at = |pos: usize, buf: &[String]| -> bool {
            if pos + expected.len() > buf.len() {
                return false;
            }
            for (k, exp) in expected.iter().enumerate() {
                if buf[pos + k] != *exp {
                    return false;
                }
            }
            true
        };

        let mut matched_pos: Option<usize> = None;
        if expected.is_empty() {
            let clamped = target_0.clamp(0, lines.len() as isize) as usize;
            matched_pos = Some(clamped);
        } else {
            let preferred = target_0.clamp(0, lines.len() as isize) as usize;
            if matches_at(preferred, &lines) {
                matched_pos = Some(preferred);
            } else {
                // Search outward up to ±200 lines for shifted hunks
                let max_delta = lines.len().min(200);
                for d in 1..=max_delta {
                    if preferred + d <= lines.len() && matches_at(preferred + d, &lines) {
                        matched_pos = Some(preferred + d);
                        break;
                    }
                    if preferred >= d && matches_at(preferred - d, &lines) {
                        matched_pos = Some(preferred - d);
                        break;
                    }
                }
            }
        }

        let Some(pos) = matched_pos else {
            return Err(format!("Hunk #{} FAILED at {}.", h_idx + 1, base_start));
        };

        lines.splice(pos..pos + expected.len(), replacement.clone());
        line_offset += replacement.len() as isize - expected.len() as isize;

        let new_no_nl = if reverse {
            hunk.no_newline_old
        } else {
            hunk.no_newline_new
        };
        if new_no_nl {
            had_trailing_nl = false;
        } else if !replacement.is_empty() && pos + replacement.len() == lines.len() {
            had_trailing_nl = true;
        }
    }

    let mut out = lines.join("\n");
    if !lines.is_empty() && had_trailing_nl {
        out.push('\n');
    }
    Ok(out)
}

pub async fn run_patch(
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> i32 {
    let mut strip: Option<usize> = None;
    let mut input_file: Option<String> = None;
    let mut output_file: Option<String> = None;
    let mut work_dir: Option<String> = None;
    let mut reverse = false;
    let mut dry_run = false;
    let mut silent = false;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "-h" | "--help" => {
                let help = "Usage: patch [OPTION]... [ORIGFILE [PATCHFILE]]\n\n\
                    Apply unified diff patches to VFS files.\n\
                    \x20 -p NUM, --strip=NUM    strip NUM leading path components\n\
                    \x20 -i FILE, --input=FILE  read patch from FILE instead of stdin\n\
                    \x20 -d DIR, --directory=D  change directory to DIR first\n\
                    \x20 -R, --reverse          apply patch in reverse\n\
                    \x20 -o FILE, --output=FILE write patched output to FILE\n\
                    \x20 --dry-run              do not modify any files\n\
                    \x20 -s, --silent           work silently unless an error occurs\n";
                let _ = stdout_pipe.write_all_async(help.as_bytes()).await;
                return 0;
            }
            "-R" | "--reverse" => reverse = true,
            "-N" | "--forward" | "-u" | "--unified" | "-f" | "--force" | "-t" | "--batch" => {}
            "--dry-run" => dry_run = true,
            "-s" | "--silent" | "--quiet" => silent = true,
            "-p" | "--strip" => {
                i += 1;
                let Some(v) = args.get(i).and_then(|s| s.parse::<usize>().ok()) else {
                    let _ = stderr_pipe
                        .write_all_async(b"patch: -p requires a non-negative integer\n")
                        .await;
                    return 2;
                };
                strip = Some(v);
            }
            other if other.starts_with("--strip=") => {
                let Ok(v) = other["--strip=".len()..].parse::<usize>() else {
                    let _ = stderr_pipe
                        .write_all_async(b"patch: invalid --strip value\n")
                        .await;
                    return 2;
                };
                strip = Some(v);
            }
            other if other.starts_with("-p") && other.len() > 2 => {
                let Ok(v) = other[2..].parse::<usize>() else {
                    let _ = stderr_pipe
                        .write_all_async(b"patch: invalid -p value\n")
                        .await;
                    return 2;
                };
                strip = Some(v);
            }
            "-i" | "--input" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    let _ = stderr_pipe
                        .write_all_async(b"patch: -i requires a filename\n")
                        .await;
                    return 2;
                };
                input_file = Some(v.clone());
            }
            other if other.starts_with("--input=") => {
                input_file = Some(other["--input=".len()..].to_string());
            }
            "-o" | "--output" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    let _ = stderr_pipe
                        .write_all_async(b"patch: -o requires a filename\n")
                        .await;
                    return 2;
                };
                output_file = Some(v.clone());
            }
            other if other.starts_with("--output=") => {
                output_file = Some(other["--output=".len()..].to_string());
            }
            "-d" | "--directory" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    let _ = stderr_pipe
                        .write_all_async(b"patch: -d requires a directory\n")
                        .await;
                    return 2;
                };
                work_dir = Some(v.clone());
            }
            other if other.starts_with("--directory=") => {
                work_dir = Some(other["--directory=".len()..].to_string());
            }
            "-F" | "--fuzz" => {
                i += 1; // accept fuzz option
            }
            other if other.starts_with('-') => {
                let _ = stderr_pipe
                    .write_all_async(format!("patch: unrecognized option '{other}'\n").as_bytes())
                    .await;
                return 2;
            }
            val => positional.push(val.to_string()),
        }
        i += 1;
    }

    let base_cwd = match work_dir {
        Some(ref d) => resolve_path(&ctx.cwd, d),
        None => ctx.cwd.clone(),
    };

    let explicit_target = positional.first().cloned();
    if input_file.is_none() && positional.len() >= 2 {
        input_file = Some(positional[1].clone());
    }

    let patch_text = match input_file.as_deref() {
        None | Some("-") => {
            String::from_utf8_lossy(&stdin_pipe.drain_all_async().await).into_owned()
        }
        Some(pf) => {
            let full = resolve_path(&ctx.cwd, pf);
            let read_res = ctx.vfs.lock().unwrap().read_file(&full);
            match read_res {
                Ok(b) => String::from_utf8_lossy(&b).into_owned(),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("patch: {pf}: {}\n", e.message).as_bytes())
                        .await;
                    return 2;
                }
            }
        }
    };

    let file_patches = match parse_unified_diff(&patch_text) {
        Ok(p) => p,
        Err(e) => {
            let _ = stderr_pipe
                .write_all_async(format!("patch: {e}\n").as_bytes())
                .await;
            return 2;
        }
    };

    let mut out_log = String::new();
    let mut err_log = String::new();
    let mut failed = false;

    for fp in &file_patches {
        let (src_hdr, dst_hdr) = if reverse {
            (&fp.new_path, &fp.old_path)
        } else {
            (&fp.old_path, &fp.new_path)
        };
        let is_create = src_hdr == "/dev/null";
        let is_delete = dst_hdr == "/dev/null";

        let target_rel = if let Some(ref exp) = explicit_target {
            exp.clone()
        } else if is_create {
            strip_path_prefix(dst_hdr, strip)
        } else if is_delete {
            strip_path_prefix(src_hdr, strip)
        } else {
            let candidate_new = strip_path_prefix(dst_hdr, strip);
            let candidate_old = strip_path_prefix(src_hdr, strip);
            if ctx.vfs.lock().unwrap().exists(&resolve_path(&base_cwd, &candidate_old)) {
                candidate_old
            } else {
                candidate_new
            }
        };

        let target_vfs = resolve_path(&base_cwd, &target_rel);
        let original = if is_create {
            String::new()
        } else {
            let read_res = ctx.vfs.lock().unwrap().read_file(&target_vfs);
            match read_res {
                Ok(b) => String::from_utf8_lossy(&b).into_owned(),
                Err(e) => {
                    failed = true;
                    let _ = writeln!(err_log, "patch: {target_rel}: {}", e.message);
                    continue;
                }
            }
        };

        let patched = match apply_hunks_to_text(&original, &fp.hunks, reverse) {
            Ok(text) => text,
            Err(e) => {
                failed = true;
                let _ = writeln!(err_log, "patching file {target_rel}\n{e}");
                continue;
            }
        };

        if !silent {
            let _ = writeln!(out_log, "patching file {target_rel}");
        }

        if dry_run {
            continue;
        }

        let write_target = match output_file {
            Some(ref out_p) => resolve_path(&base_cwd, out_p),
            None => target_vfs.clone(),
        };

        if is_delete && patched.is_empty() && output_file.is_none() {
            if let Err(e) = ctx.vfs.lock().unwrap().unlink(&write_target) {
                failed = true;
                let _ = writeln!(err_log, "patch: failed to remove {target_rel}: {}", e.message);
            }
        } else {
            let parent = dirname(&write_target).unwrap_or_else(|_| "/".to_string());
            if parent != "/" {
                let _ = ctx.vfs.lock().unwrap().mkdir(
                    &parent,
                    MkdirOptions {
                        recursive: true,
                        mode: None,
                    },
                );
            }
            if let Err(e) = ctx.vfs.lock().unwrap().write_file(
                &write_target,
                patched.as_bytes(),
                WriteFileOptions {
                    recursive: true,
                    mode: None,
                },
            ) {
                failed = true;
                let _ = writeln!(err_log, "patch: {target_rel}: {}", e.message);
            }
        }
    }

    if !out_log.is_empty() {
        let _ = stdout_pipe.write_all_async(out_log.as_bytes()).await;
    }
    if !err_log.is_empty() {
        let _ = stderr_pipe.write_all_async(err_log.as_bytes()).await;
    }
    if failed { 1 } else { 0 }
}

// ==================== `bc` (arbitrary-precision decimal calculator) ====================

/// Signed arbitrary-precision decimal number represented as `digits * 10^(-scale)`.
/// `digits` is stored in base 10^9 little-endian limbs (`Vec<u32>`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct BigDec {
    neg: bool,
    limbs: Vec<u32>,
    scale: usize,
}

const BASE: u64 = 1_000_000_000;

impl BigDec {
    fn zero() -> Self {
        Self {
            neg: false,
            limbs: Vec::new(),
            scale: 0,
        }
    }

    fn from_i64(v: i64) -> Self {
        if v == 0 {
            return Self::zero();
        }
        let neg = v < 0;
        let mut mag = v.unsigned_abs();
        let mut limbs = Vec::new();
        while mag > 0 {
            limbs.push((mag % BASE) as u32);
            mag /= BASE;
        }
        Self {
            neg,
            limbs,
            scale: 0,
        }
    }

    fn from_f64(v: f64, scale: usize) -> Result<Self, String> {
        if !v.is_finite() {
            return Err("math error: non-finite result".to_string());
        }
        let prec = scale.min(15);
        let s = format!("{v:.prec$}");
        Self::parse_decimal(&s)
    }

    fn is_zero(&self) -> bool {
        self.limbs.iter().all(|&x| x == 0)
    }

    fn normalize(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
        if self.limbs.is_empty() {
            self.neg = false;
        }
    }

    fn trim_trailing_zeros_to(&mut self, min_scale: usize) {
        self.normalize();
        if self.limbs.is_empty() {
            self.scale = min_scale;
            return;
        }
        while self.scale > min_scale {
            let (q, rem) = div_limbs_u32(&self.limbs, 10);
            if rem == 0 {
                self.limbs = q;
                self.scale -= 1;
            } else {
                break;
            }
        }
        self.normalize();
    }

    fn mul_pow10(&self, k: usize) -> Vec<u32> {
        let mut res = self.limbs.clone();
        let mut rem = k;
        while rem >= 9 {
            res = mul_limbs_u32(&res, 1_000_000_000);
            rem -= 9;
        }
        if rem > 0 {
            let factor = 10u32.pow(rem as u32);
            res = mul_limbs_u32(&res, factor);
        }
        res
    }

    fn parse_decimal(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
            (true, r)
        } else if let Some(r) = s.strip_prefix('+') {
            (false, r)
        } else {
            (false, s)
        };
        let (int_part, frac_part) = match rest.split_once('.') {
            Some((a, b)) => (a, b),
            None => (rest, ""),
        };
        let mut limbs: Vec<u32> = Vec::new();
        for ch in int_part.chars().chain(frac_part.chars()) {
            let d = ch
                .to_digit(10)
                .ok_or_else(|| format!("invalid decimal literal '{raw}'"))?;
            limbs = mul_limbs_u32(&limbs, 10);
            add_limbs_u32_in_place(&mut limbs, d);
        }
        let mut d = Self {
            neg,
            limbs,
            scale: frac_part.len(),
        };
        d.normalize();
        Ok(d)
    }

    fn parse_in_base(raw: &str, ibase: u32) -> Result<Self, String> {
        if ibase == 10 {
            return Self::parse_decimal(raw);
        }
        let s = raw.trim();
        let (int_part, frac_part) = match s.split_once('.') {
            Some((a, b)) => (a, b),
            None => (s, ""),
        };
        let mut acc = BigDec::zero();
        let base_dec = BigDec::from_i64(ibase as i64);
        for ch in int_part.chars() {
            let d = parse_bc_digit(ch)?;
            acc = acc.mul(&base_dec).add(&BigDec::from_i64(d as i64));
        }
        if !frac_part.is_empty() {
            let mut denom = BigDec::from_i64(1);
            let mut num = BigDec::zero();
            for ch in frac_part.chars() {
                let d = parse_bc_digit(ch)?;
                num = num.mul(&base_dec).add(&BigDec::from_i64(d as i64));
                denom = denom.mul(&base_dec);
            }
            let frac = num.div(&denom, frac_part.len().max(10))?;
            acc = acc.add(&frac);
        }
        Ok(acc)
    }

    fn to_f64(&self) -> f64 {
        self.format_decimal().parse::<f64>().unwrap_or(0.0)
    }

    fn to_i64_trunc(&self) -> Option<i64> {
        let truncated = self.rescale_trunc(0);
        if truncated.limbs.is_empty() {
            return Some(0);
        }
        let mut acc: u128 = 0;
        for &limb in truncated.limbs.iter().rev() {
            acc = acc.checked_mul(BASE as u128)?.checked_add(limb as u128)?;
        }
        if truncated.neg {
            if acc == (i64::MAX as u128) + 1 {
                Some(i64::MIN)
            } else {
                i64::try_from(acc).ok().map(|v| -v)
            }
        } else {
            i64::try_from(acc).ok()
        }
    }

    fn rescale_trunc(&self, target_scale: usize) -> Self {
        if self.scale == target_scale {
            return self.clone();
        }
        if target_scale > self.scale {
            let limbs = self.mul_pow10(target_scale - self.scale);
            let mut out = Self {
                neg: self.neg,
                limbs,
                scale: target_scale,
            };
            out.normalize();
            out
        } else {
            let mut limbs = self.limbs.clone();
            let mut drop = self.scale - target_scale;
            while drop >= 9 {
                let (q, _) = div_limbs_u32(&limbs, 1_000_000_000);
                limbs = q;
                drop -= 9;
            }
            if drop > 0 {
                let (q, _) = div_limbs_u32(&limbs, 10u32.pow(drop as u32));
                limbs = q;
            }
            let mut out = Self {
                neg: self.neg,
                limbs,
                scale: target_scale,
            };
            out.normalize();
            out
        }
    }

    fn neg_val(&self) -> Self {
        let mut out = self.clone();
        if !out.is_zero() {
            out.neg = !out.neg;
        }
        out
    }

    fn cmp_dec(&self, other: &Self) -> std::cmp::Ordering {
        let a_zero = self.is_zero();
        let b_zero = other.is_zero();
        if a_zero && b_zero {
            return std::cmp::Ordering::Equal;
        }
        match (self.neg, other.neg) {
            (true, false) => return std::cmp::Ordering::Less,
            (false, true) => return std::cmp::Ordering::Greater,
            _ => {}
        }
        let s = self.scale.max(other.scale);
        let a = self.mul_pow10(s - self.scale);
        let b = other.mul_pow10(s - other.scale);
        let ord = cmp_limbs(&a, &b);
        if self.neg { ord.reverse() } else { ord }
    }

    fn add(&self, other: &Self) -> Self {
        let s = self.scale.max(other.scale);
        let a = self.mul_pow10(s - self.scale);
        let b = other.mul_pow10(s - other.scale);
        let (neg, limbs) = if self.neg == other.neg {
            (self.neg, add_limbs(&a, &b))
        } else {
            match cmp_limbs(&a, &b) {
                std::cmp::Ordering::Equal => (false, Vec::new()),
                std::cmp::Ordering::Greater => (self.neg, sub_limbs(&a, &b)),
                std::cmp::Ordering::Less => (other.neg, sub_limbs(&b, &a)),
            }
        };
        let mut out = Self {
            neg,
            limbs,
            scale: s,
        };
        out.normalize();
        out
    }

    fn sub(&self, other: &Self) -> Self {
        self.add(&other.neg_val())
    }

    fn mul(&self, other: &Self) -> Self {
        let limbs = mul_limbs(&self.limbs, &other.limbs);
        let mut out = Self {
            neg: self.neg != other.neg,
            limbs,
            scale: self.scale + other.scale,
        };
        out.normalize();
        out
    }

    fn div(&self, other: &Self, scale: usize) -> Result<Self, String> {
        if other.is_zero() {
            return Err("Runtime error: Divide by zero".to_string());
        }
        // Compute (self * 10^scale) / other with aligned decimal point
        let num = self.mul_pow10(scale + other.scale);
        let den = other.mul_pow10(self.scale);
        let (q, _) = div_limbs(&num, &den);
        let mut out = Self {
            neg: self.neg != other.neg,
            limbs: q,
            scale,
        };
        out.normalize();
        Ok(out)
    }

    fn rem(&self, other: &Self, scale: usize) -> Result<Self, String> {
        if other.is_zero() {
            return Err("Runtime error: Divide by zero".to_string());
        }
        let q = self.div(other, scale)?;
        let prod = q.mul(other);
        let mut r = self.sub(&prod);
        let target_scale = scale.max(self.scale).max(other.scale);
        r.trim_trailing_zeros_to(target_scale.min(r.scale));
        Ok(r)
    }

    fn pow(&self, exp: &Self, scale: usize) -> Result<Self, String> {
        let Some(e) = exp.to_i64_trunc() else {
            return Err("exponent too large".to_string());
        };
        if e == 0 {
            return Ok(Self::from_i64(1));
        }
        let neg_exp = e < 0;
        let mut n = e.unsigned_abs();
        let mut base = self.clone();
        let mut acc = Self::from_i64(1);
        while n > 0 {
            if n & 1 == 1 {
                acc = acc.mul(&base);
            }
            n >>= 1;
            if n > 0 {
                base = base.mul(&base);
            }
        }
        if neg_exp {
            Self::from_i64(1).div(&acc, scale)
        } else {
            Ok(acc)
        }
    }

    fn format_decimal(&self) -> String {
        if self.is_zero() {
            return "0".to_string();
        }
        let mut s = limbs_to_decimal(&self.limbs);
        if self.scale > 0 {
            if s.len() <= self.scale {
                let pad = self.scale - s.len();
                let mut full = String::with_capacity(self.scale + 2);
                full.push('.');
                for _ in 0..pad {
                    full.push('0');
                }
                full.push_str(&s);
                s = full;
            } else {
                let split = s.len() - self.scale;
                s.insert(split, '.');
            }
        }
        if self.neg {
            format!("-{s}")
        } else {
            s
        }
    }

    fn format_in_base(&self, obase: u32) -> String {
        if obase == 10 {
            return self.format_decimal();
        }
        let trunc = self.rescale_trunc(0);
        if trunc.is_zero() {
            return "0".to_string();
        }
        let mut limbs = trunc.limbs;
        let mut digits = Vec::new();
        while !limbs.is_empty() {
            let (q, rem) = div_limbs_u32(&limbs, obase);
            let ch = if rem < 10 {
                (b'0' + rem as u8) as char
            } else {
                (b'A' + (rem - 10) as u8) as char
            };
            digits.push(ch);
            limbs = q;
        }
        digits.reverse();
        let body: String = digits.into_iter().collect();
        if trunc.neg {
            format!("-{body}")
        } else {
            body
        }
    }
}

fn parse_bc_digit(ch: char) -> Result<u32, String> {
    match ch {
        '0'..='9' => Ok(ch as u32 - '0' as u32),
        'A'..='F' => Ok(10 + ch as u32 - 'A' as u32),
        'a'..='f' => Ok(10 + ch as u32 - 'a' as u32),
        _ => Err(format!("invalid digit '{ch}'")),
    }
}

fn trim_limbs(v: &mut Vec<u32>) {
    while v.last() == Some(&0) {
        v.pop();
    }
}

fn cmp_limbs(a: &[u32], b: &[u32]) -> std::cmp::Ordering {
    let mut al = a.len();
    while al > 0 && a[al - 1] == 0 {
        al -= 1;
    }
    let mut bl = b.len();
    while bl > 0 && b[bl - 1] == 0 {
        bl -= 1;
    }
    if al != bl {
        return al.cmp(&bl);
    }
    for i in (0..al).rev() {
        if a[i] != b[i] {
            return a[i].cmp(&b[i]);
        }
    }
    std::cmp::Ordering::Equal
}

fn add_limbs(a: &[u32], b: &[u32]) -> Vec<u32> {
    let len = a.len().max(b.len());
    let mut out = Vec::with_capacity(len + 1);
    let mut carry: u64 = 0;
    for i in 0..len {
        let sum = carry + *a.get(i).unwrap_or(&0) as u64 + *b.get(i).unwrap_or(&0) as u64;
        out.push((sum % BASE) as u32);
        carry = sum / BASE;
    }
    if carry > 0 {
        out.push(carry as u32);
    }
    trim_limbs(&mut out);
    out
}

fn sub_limbs(a: &[u32], b: &[u32]) -> Vec<u32> {
    // Assumes a >= b
    let mut out = Vec::with_capacity(a.len());
    let mut borrow: i64 = 0;
    for i in 0..a.len() {
        let mut diff = a[i] as i64 - *b.get(i).unwrap_or(&0) as i64 - borrow;
        if diff < 0 {
            diff += BASE as i64;
            borrow = 1;
        } else {
            borrow = 0;
        }
        out.push(diff as u32);
    }
    trim_limbs(&mut out);
    out
}

fn mul_limbs_u32(a: &[u32], m: u32) -> Vec<u32> {
    if a.is_empty() || m == 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(a.len() + 1);
    let mut carry: u64 = 0;
    for &x in a {
        let prod = x as u64 * m as u64 + carry;
        out.push((prod % BASE) as u32);
        carry = prod / BASE;
    }
    if carry > 0 {
        out.push(carry as u32);
    }
    trim_limbs(&mut out);
    out
}

fn add_limbs_u32_in_place(a: &mut Vec<u32>, v: u32) {
    let mut carry = v as u64;
    for slot in a.iter_mut() {
        let sum = *slot as u64 + carry;
        *slot = (sum % BASE) as u32;
        carry = sum / BASE;
        if carry == 0 {
            break;
        }
    }
    if carry > 0 {
        a.push(carry as u32);
    }
}

fn mul_limbs(a: &[u32], b: &[u32]) -> Vec<u32> {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    let mut out = vec![0u64; a.len() + b.len()];
    for (i, &av) in a.iter().enumerate() {
        let mut carry: u64 = 0;
        for (j, &bv) in b.iter().enumerate() {
            let cur = out[i + j] + av as u64 * bv as u64 + carry;
            out[i + j] = cur % BASE;
            carry = cur / BASE;
        }
        if carry > 0 {
            out[i + b.len()] += carry;
        }
    }
    let mut res: Vec<u32> = out.into_iter().map(|x| x as u32).collect();
    trim_limbs(&mut res);
    res
}

fn div_limbs_u32(a: &[u32], d: u32) -> (Vec<u32>, u32) {
    if a.is_empty() {
        return (Vec::new(), 0);
    }
    let mut q = vec![0u32; a.len()];
    let mut rem: u64 = 0;
    for i in (0..a.len()).rev() {
        let cur = rem * BASE + a[i] as u64;
        q[i] = (cur / d as u64) as u32;
        rem = cur % d as u64;
    }
    trim_limbs(&mut q);
    (q, rem as u32)
}

fn div_limbs(a: &[u32], b: &[u32]) -> (Vec<u32>, Vec<u32>) {
    let mut b_clean = b.to_vec();
    trim_limbs(&mut b_clean);
    if b_clean.len() == 1 {
        let (q, r) = div_limbs_u32(a, b_clean[0]);
        let rv = if r == 0 { Vec::new() } else { vec![r] };
        return (q, rv);
    }
    if cmp_limbs(a, &b_clean) == std::cmp::Ordering::Less {
        return (Vec::new(), a.to_vec());
    }
    // Long division limb-by-limb using binary search for each quotient limb (simple & exact).
    let mut rem: Vec<u32> = Vec::new();
    let mut q = vec![0u32; a.len()];
    for i in (0..a.len()).rev() {
        if !rem.is_empty() {
            rem.insert(0, a[i]);
        } else if a[i] != 0 {
            rem.push(a[i]);
        }
        if cmp_limbs(&rem, &b_clean) == std::cmp::Ordering::Less {
            continue;
        }
        let mut lo: u32 = 1;
        let mut hi: u32 = (BASE - 1) as u32;
        let mut best: u32 = 0;
        while lo <= hi {
            let mid = lo + (hi - lo) / 2;
            let prod = mul_limbs_u32(&b_clean, mid);
            match cmp_limbs(&prod, &rem) {
                std::cmp::Ordering::Less | std::cmp::Ordering::Equal => {
                    best = mid;
                    lo = mid.saturating_add(1);
                }
                std::cmp::Ordering::Greater => {
                    if mid == 0 {
                        break;
                    }
                    hi = mid - 1;
                }
            }
        }
        if best > 0 {
            let prod = mul_limbs_u32(&b_clean, best);
            rem = sub_limbs(&rem, &prod);
            q[i] = best;
        }
    }
    trim_limbs(&mut q);
    trim_limbs(&mut rem);
    (q, rem)
}

fn limbs_to_decimal(limbs: &[u32]) -> String {
    if limbs.is_empty() {
        return "0".to_string();
    }
    let mut s = limbs.last().unwrap().to_string();
    for &limb in limbs[..limbs.len() - 1].iter().rev() {
        let _ = write!(s, "{limb:09}");
    }
    s
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BcTok {
    Num(String),
    Ident(String),
    Str(String),
    Plus,
    Minus,
    Star,
    Slash,
    Percent,
    Caret,
    LParen,
    RParen,
    LBrace,
    RBrace,
    Comma,
    Semi,
    Newline,
    Assign,
    PlusAssign,
    MinusAssign,
    StarAssign,
    SlashAssign,
    PercentAssign,
    CaretAssign,
    PlusPlus,
    MinusMinus,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    AndAnd,
    OrOr,
    Bang,
}

fn tokenize_bc(src: &str) -> Result<Vec<BcTok>, String> {
    let mut toks = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b' ' || b == b'\t' || b == b'\r' {
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
            i += 2;
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'\n' {
            toks.push(BcTok::Newline);
            i += 1;
            continue;
        }
        if b == b'"' {
            i += 1;
            let mut s = String::new();
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    match bytes[i + 1] {
                        b'n' => s.push('\n'),
                        b't' => s.push('\t'),
                        b'\\' => s.push('\\'),
                        b'"' => s.push('"'),
                        other => s.push(other as char),
                    }
                    i += 2;
                } else {
                    s.push(bytes[i] as char);
                    i += 1;
                }
            }
            if i < bytes.len() {
                i += 1;
            }
            toks.push(BcTok::Str(s));
            continue;
        }
        if b.is_ascii_digit()
            || (b == b'.' && i + 1 < bytes.len() && (bytes[i + 1].is_ascii_digit() || matches!(bytes[i + 1], b'A'..=b'F')))
            || matches!(b, b'A'..=b'F')
        {
            let start = i;
            let mut saw_dot = false;
            while i < bytes.len() {
                let c = bytes[i];
                if c.is_ascii_digit() || matches!(c, b'A'..=b'F') {
                    i += 1;
                } else if c == b'.' && !saw_dot {
                    saw_dot = true;
                    i += 1;
                } else {
                    break;
                }
            }
            toks.push(BcTok::Num(src[start..i].to_string()));
            continue;
        }
        if b.is_ascii_lowercase() || b == b'_' {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_lowercase() || bytes[i].is_ascii_digit() || bytes[i] == b'_')
            {
                i += 1;
            }
            toks.push(BcTok::Ident(src[start..i].to_string()));
            continue;
        }

        let two = if i + 1 < bytes.len() {
            &src[i..i + 2]
        } else {
            ""
        };
        let tok = match two {
            "==" => {
                i += 2;
                BcTok::Eq
            }
            "!=" => {
                i += 2;
                BcTok::Ne
            }
            "<=" => {
                i += 2;
                BcTok::Le
            }
            ">=" => {
                i += 2;
                BcTok::Ge
            }
            "&&" => {
                i += 2;
                BcTok::AndAnd
            }
            "||" => {
                i += 2;
                BcTok::OrOr
            }
            "+=" => {
                i += 2;
                BcTok::PlusAssign
            }
            "-=" => {
                i += 2;
                BcTok::MinusAssign
            }
            "*=" => {
                i += 2;
                BcTok::StarAssign
            }
            "/=" => {
                i += 2;
                BcTok::SlashAssign
            }
            "%=" => {
                i += 2;
                BcTok::PercentAssign
            }
            "^=" => {
                i += 2;
                BcTok::CaretAssign
            }
            "++" => {
                i += 2;
                BcTok::PlusPlus
            }
            "--" => {
                i += 2;
                BcTok::MinusMinus
            }
            _ => {
                i += 1;
                match b {
                    b'+' => BcTok::Plus,
                    b'-' => BcTok::Minus,
                    b'*' => BcTok::Star,
                    b'/' => BcTok::Slash,
                    b'%' => BcTok::Percent,
                    b'^' => BcTok::Caret,
                    b'(' => BcTok::LParen,
                    b')' => BcTok::RParen,
                    b'{' => BcTok::LBrace,
                    b'}' => BcTok::RBrace,
                    b',' => BcTok::Comma,
                    b';' => BcTok::Semi,
                    b'=' => BcTok::Assign,
                    b'<' => BcTok::Lt,
                    b'>' => BcTok::Gt,
                    b'!' => BcTok::Bang,
                    other => return Err(format!("syntax error: unexpected character '{}'", other as char)),
                }
            }
        };
        toks.push(tok);
    }
    Ok(toks)
}

struct BcVm {
    toks: Vec<BcTok>,
    pos: usize,
    scale: usize,
    ibase: u32,
    obase: u32,
    vars: HashMap<String, BigDec>,
    last: BigDec,
    out: String,
    quit: bool,
    steps: usize,
}

impl BcVm {
    fn new(toks: Vec<BcTok>, mathlib: bool) -> Self {
        Self {
            toks,
            pos: 0,
            scale: if mathlib { 20 } else { 0 },
            ibase: 10,
            obase: 10,
            vars: HashMap::new(),
            last: BigDec::zero(),
            out: String::new(),
            quit: false,
            steps: 0,
        }
    }

    fn peek(&self) -> Option<&BcTok> {
        self.toks.get(self.pos)
    }

    fn skip_seps(&mut self) {
        while matches!(self.peek(), Some(BcTok::Semi | BcTok::Newline)) {
            self.pos += 1;
        }
    }

    fn skip_newlines(&mut self) {
        while matches!(self.peek(), Some(BcTok::Newline)) {
            self.pos += 1;
        }
    }

    fn run(&mut self) -> Result<(), String> {
        while self.pos < self.toks.len() && !self.quit {
            self.skip_seps();
            if self.pos >= self.toks.len() {
                break;
            }
            self.exec_stmt()?;
        }
        Ok(())
    }

    fn exec_stmt(&mut self) -> Result<(), String> {
        self.steps += 1;
        if self.steps > 200_000 {
            return Err("execution limit exceeded".to_string());
        }
        match self.peek().cloned() {
            None | Some(BcTok::Semi | BcTok::Newline) => {
                self.pos += 1;
                Ok(())
            }
            Some(BcTok::Str(s)) => {
                self.pos += 1;
                self.out.push_str(&s);
                Ok(())
            }
            Some(BcTok::LBrace) => {
                self.pos += 1;
                loop {
                    self.skip_seps();
                    if matches!(self.peek(), Some(BcTok::RBrace)) {
                        self.pos += 1;
                        break;
                    }
                    if self.pos >= self.toks.len() || self.quit {
                        return Err("unclosed '{'".to_string());
                    }
                    self.exec_stmt()?;
                }
                Ok(())
            }
            Some(BcTok::Ident(ref kw)) if kw == "quit" || kw == "halt" => {
                self.pos += 1;
                self.quit = true;
                Ok(())
            }
            Some(BcTok::Ident(ref kw)) if kw == "print" => {
                self.pos += 1;
                loop {
                    if let Some(BcTok::Str(s)) = self.peek().cloned() {
                        self.pos += 1;
                        self.out.push_str(&s);
                    } else {
                        let (val, _) = self.parse_expr()?;
                        self.last = val.clone();
                        self.out.push_str(&val.format_in_base(self.obase));
                    }
                    if matches!(self.peek(), Some(BcTok::Comma)) {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                Ok(())
            }
            Some(BcTok::Ident(ref kw)) if kw == "if" => {
                self.pos += 1;
                self.expect(BcTok::LParen)?;
                let (cond, _) = self.parse_expr()?;
                self.expect(BcTok::RParen)?;
                self.skip_newlines();
                let body_start = self.pos;
                if !cond.is_zero() {
                    self.exec_stmt()?;
                    self.skip_newlines();
                    if matches!(self.peek(), Some(BcTok::Ident(k)) if k == "else") {
                        self.pos += 1;
                        self.skip_newlines();
                        self.skip_stmt()?;
                    }
                } else {
                    self.pos = body_start;
                    self.skip_stmt()?;
                    self.skip_newlines();
                    if matches!(self.peek(), Some(BcTok::Ident(k)) if k == "else") {
                        self.pos += 1;
                        self.skip_newlines();
                        self.exec_stmt()?;
                    }
                }
                Ok(())
            }
            Some(BcTok::Ident(ref kw)) if kw == "while" => {
                self.pos += 1;
                let cond_start = self.pos;
                loop {
                    self.pos = cond_start;
                    self.expect(BcTok::LParen)?;
                    let (cond, _) = self.parse_expr()?;
                    self.expect(BcTok::RParen)?;
                    self.skip_newlines();
                    if cond.is_zero() || self.quit {
                        self.skip_stmt()?;
                        break;
                    }
                    self.exec_stmt()?;
                }
                Ok(())
            }
            Some(BcTok::Ident(ref kw)) if kw == "for" => {
                self.pos += 1;
                self.expect(BcTok::LParen)?;
                if !matches!(self.peek(), Some(BcTok::Semi)) {
                    let _ = self.parse_expr()?;
                }
                self.expect(BcTok::Semi)?;
                let cond_pos = self.pos;
                // Locate update clause and body start
                let mut depth = 0usize;
                while self.pos < self.toks.len()
                    && !(depth == 0 && matches!(self.peek(), Some(BcTok::Semi)))
                {
                    if matches!(self.peek(), Some(BcTok::LParen)) {
                        depth += 1;
                    } else if matches!(self.peek(), Some(BcTok::RParen)) {
                        depth = depth.saturating_sub(1);
                    }
                    self.pos += 1;
                }
                self.expect(BcTok::Semi)?;
                let upd_pos = self.pos;
                depth = 0;
                while self.pos < self.toks.len()
                    && !(depth == 0 && matches!(self.peek(), Some(BcTok::RParen)))
                {
                    if matches!(self.peek(), Some(BcTok::LParen)) {
                        depth += 1;
                    } else if matches!(self.peek(), Some(BcTok::RParen)) {
                        depth = depth.saturating_sub(1);
                    }
                    self.pos += 1;
                }
                self.expect(BcTok::RParen)?;
                self.skip_newlines();
                let body_pos = self.pos;
                loop {
                    self.pos = cond_pos;
                    let cond_ok = if matches!(self.peek(), Some(BcTok::Semi)) {
                        true
                    } else {
                        let (c, _) = self.parse_expr()?;
                        !c.is_zero()
                    };
                    if !cond_ok || self.quit {
                        self.pos = body_pos;
                        self.skip_stmt()?;
                        break;
                    }
                    self.pos = body_pos;
                    self.exec_stmt()?;
                    self.pos = upd_pos;
                    if !matches!(self.peek(), Some(BcTok::RParen)) {
                        let _ = self.parse_expr()?;
                    }
                }
                Ok(())
            }
            _ => {
                let (val, was_assign) = self.parse_expr()?;
                self.last = val.clone();
                if !was_assign {
                    self.out.push_str(&val.format_in_base(self.obase));
                    self.out.push('\n');
                }
                Ok(())
            }
        }
    }

    fn skip_stmt(&mut self) -> Result<(), String> {
        if matches!(self.peek(), Some(BcTok::LBrace)) {
            let mut depth = 0usize;
            while self.pos < self.toks.len() {
                match self.peek() {
                    Some(BcTok::LBrace) => depth += 1,
                    Some(BcTok::RBrace) => {
                        depth -= 1;
                        self.pos += 1;
                        if depth == 0 {
                            return Ok(());
                        }
                        continue;
                    }
                    _ => {}
                }
                self.pos += 1;
            }
            return Err("unclosed '{'".to_string());
        }
        while self.pos < self.toks.len()
            && !matches!(self.peek(), Some(BcTok::Semi | BcTok::Newline | BcTok::RBrace))
        {
            self.pos += 1;
        }
        Ok(())
    }

    fn expect(&mut self, expected: BcTok) -> Result<(), String> {
        if self.peek() == Some(&expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("syntax error: expected {expected:?}"))
        }
    }

    fn get_var(&self, name: &str) -> BigDec {
        match name {
            "scale" => BigDec::from_i64(self.scale as i64),
            "ibase" => BigDec::from_i64(self.ibase as i64),
            "obase" => BigDec::from_i64(self.obase as i64),
            "last" => self.last.clone(),
            _ => self.vars.get(name).cloned().unwrap_or_else(BigDec::zero),
        }
    }

    fn set_var(&mut self, name: &str, val: BigDec) -> Result<(), String> {
        match name {
            "scale" => {
                let n = val.to_i64_trunc().unwrap_or(0).clamp(0, 100) as usize;
                self.scale = n;
            }
            "ibase" => {
                let n = val.to_i64_trunc().unwrap_or(10);
                if !(2..=16).contains(&n) {
                    return Err("ibase must be between 2 and 16".to_string());
                }
                self.ibase = n as u32;
            }
            "obase" => {
                let n = val.to_i64_trunc().unwrap_or(10);
                if !(2..=16).contains(&n) {
                    return Err("obase must be between 2 and 16".to_string());
                }
                self.obase = n as u32;
            }
            "last" => {
                self.last = val;
            }
            _ => {
                self.vars.insert(name.to_string(), val);
            }
        }
        Ok(())
    }

    fn parse_expr(&mut self) -> Result<(BigDec, bool), String> {
        // Assignment: ident (= | += | -= | *= | /= | %= | ^=) expr
        if let Some(BcTok::Ident(name)) = self.peek().cloned() {
            if let Some(op) = self.toks.get(self.pos + 1).cloned() {
                if matches!(
                    op,
                    BcTok::Assign
                        | BcTok::PlusAssign
                        | BcTok::MinusAssign
                        | BcTok::StarAssign
                        | BcTok::SlashAssign
                        | BcTok::PercentAssign
                        | BcTok::CaretAssign
                ) {
                    self.pos += 2;
                    let (rhs, _) = self.parse_expr()?;
                    let cur = self.get_var(&name);
                    let next = match op {
                        BcTok::Assign => rhs,
                        BcTok::PlusAssign => cur.add(&rhs),
                        BcTok::MinusAssign => cur.sub(&rhs),
                        BcTok::StarAssign => cur.mul(&rhs),
                        BcTok::SlashAssign => cur.div(&rhs, self.scale)?,
                        BcTok::PercentAssign => cur.rem(&rhs, self.scale)?,
                        BcTok::CaretAssign => cur.pow(&rhs, self.scale)?,
                        _ => unreachable!(),
                    };
                    self.set_var(&name, next.clone())?;
                    return Ok((next, true));
                }
            }
        }
        let val = self.parse_or()?;
        Ok((val, false))
    }

    fn parse_or(&mut self) -> Result<BigDec, String> {
        let mut left = self.parse_and()?;
        while matches!(self.peek(), Some(BcTok::OrOr)) {
            self.pos += 1;
            let right = self.parse_and()?;
            left = BigDec::from_i64(if !left.is_zero() || !right.is_zero() { 1 } else { 0 });
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<BigDec, String> {
        let mut left = self.parse_not()?;
        while matches!(self.peek(), Some(BcTok::AndAnd)) {
            self.pos += 1;
            let right = self.parse_not()?;
            left = BigDec::from_i64(if !left.is_zero() && !right.is_zero() { 1 } else { 0 });
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<BigDec, String> {
        if matches!(self.peek(), Some(BcTok::Bang)) {
            self.pos += 1;
            let v = self.parse_not()?;
            return Ok(BigDec::from_i64(if v.is_zero() { 1 } else { 0 }));
        }
        self.parse_rel()
    }

    fn parse_rel(&mut self) -> Result<BigDec, String> {
        let mut left = self.parse_add()?;
        while let Some(op) = self.peek().cloned() {
            if !matches!(
                op,
                BcTok::Eq | BcTok::Ne | BcTok::Lt | BcTok::Le | BcTok::Gt | BcTok::Ge
            ) {
                break;
            }
            self.pos += 1;
            let right = self.parse_add()?;
            let ord = left.cmp_dec(&right);
            let res = match op {
                BcTok::Eq => ord == std::cmp::Ordering::Equal,
                BcTok::Ne => ord != std::cmp::Ordering::Equal,
                BcTok::Lt => ord == std::cmp::Ordering::Less,
                BcTok::Le => ord != std::cmp::Ordering::Greater,
                BcTok::Gt => ord == std::cmp::Ordering::Greater,
                BcTok::Ge => ord != std::cmp::Ordering::Less,
                _ => unreachable!(),
            };
            left = BigDec::from_i64(if res { 1 } else { 0 });
        }
        Ok(left)
    }

    fn parse_add(&mut self) -> Result<BigDec, String> {
        let mut left = self.parse_mul()?;
        while let Some(op) = self.peek().cloned() {
            match op {
                BcTok::Plus => {
                    self.pos += 1;
                    let right = self.parse_mul()?;
                    left = left.add(&right);
                }
                BcTok::Minus => {
                    self.pos += 1;
                    let right = self.parse_mul()?;
                    left = left.sub(&right);
                }
                _ => break,
            }
        }
        Ok(left)
    }

    fn parse_mul(&mut self) -> Result<BigDec, String> {
        let mut left = self.parse_pow()?;
        while let Some(op) = self.peek().cloned() {
            match op {
                BcTok::Star => {
                    self.pos += 1;
                    let right = self.parse_pow()?;
                    let max_s = self.scale.max(left.scale).max(right.scale);
                    let mut prod = left.mul(&right);
                    if prod.scale > max_s {
                        prod = prod.rescale_trunc(max_s);
                    }
                    left = prod;
                }
                BcTok::Slash => {
                    self.pos += 1;
                    let right = self.parse_pow()?;
                    left = left.div(&right, self.scale)?;
                }
                BcTok::Percent => {
                    self.pos += 1;
                    let right = self.parse_pow()?;
                    left = left.rem(&right, self.scale)?;
                }
                _ => break,
            }
        }
        Ok(left)
    }

    fn parse_pow(&mut self) -> Result<BigDec, String> {
        let base = self.parse_unary()?;
        if matches!(self.peek(), Some(BcTok::Caret)) {
            self.pos += 1;
            let exp = self.parse_pow()?;
            return base.pow(&exp, self.scale);
        }
        Ok(base)
    }

    fn parse_unary(&mut self) -> Result<BigDec, String> {
        match self.peek().cloned() {
            Some(BcTok::Minus) => {
                self.pos += 1;
                Ok(self.parse_unary()?.neg_val())
            }
            Some(BcTok::Plus) => {
                self.pos += 1;
                self.parse_unary()
            }
            Some(BcTok::PlusPlus) => {
                self.pos += 1;
                let Some(BcTok::Ident(name)) = self.peek().cloned() else {
                    return Err("++ requires a variable".to_string());
                };
                self.pos += 1;
                let next = self.get_var(&name).add(&BigDec::from_i64(1));
                self.set_var(&name, next.clone())?;
                Ok(next)
            }
            Some(BcTok::MinusMinus) => {
                self.pos += 1;
                let Some(BcTok::Ident(name)) = self.peek().cloned() else {
                    return Err("-- requires a variable".to_string());
                };
                self.pos += 1;
                let next = self.get_var(&name).sub(&BigDec::from_i64(1));
                self.set_var(&name, next.clone())?;
                Ok(next)
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_primary(&mut self) -> Result<BigDec, String> {
        match self.peek().cloned() {
            Some(BcTok::Num(raw)) => {
                self.pos += 1;
                BigDec::parse_in_base(&raw, self.ibase)
            }
            Some(BcTok::LParen) => {
                self.pos += 1;
                let (val, _) = self.parse_expr()?;
                self.expect(BcTok::RParen)?;
                Ok(val)
            }
            Some(BcTok::Ident(name)) => {
                self.pos += 1;
                if matches!(self.peek(), Some(BcTok::LParen)) {
                    self.pos += 1;
                    let (arg, _) = self.parse_expr()?;
                    self.expect(BcTok::RParen)?;
                    return self.call_builtin(&name, arg);
                }
                if matches!(self.peek(), Some(BcTok::PlusPlus)) {
                    self.pos += 1;
                    let old = self.get_var(&name);
                    let next = old.add(&BigDec::from_i64(1));
                    self.set_var(&name, next)?;
                    return Ok(old);
                }
                if matches!(self.peek(), Some(BcTok::MinusMinus)) {
                    self.pos += 1;
                    let old = self.get_var(&name);
                    let next = old.sub(&BigDec::from_i64(1));
                    self.set_var(&name, next)?;
                    return Ok(old);
                }
                Ok(self.get_var(&name))
            }
            other => Err(format!("syntax error near {other:?}")),
        }
    }

    fn call_builtin(&self, name: &str, arg: BigDec) -> Result<BigDec, String> {
        match name {
            "sqrt" => {
                let x = arg.to_f64();
                if x < 0.0 {
                    return Err("Runtime error: Square root of a negative number".to_string());
                }
                BigDec::from_f64(x.sqrt(), self.scale.max(arg.scale))
            }
            "s" => BigDec::from_f64(arg.to_f64().sin(), self.scale.max(6)),
            "c" => BigDec::from_f64(arg.to_f64().cos(), self.scale.max(6)),
            "a" => BigDec::from_f64(arg.to_f64().atan(), self.scale.max(6)),
            "l" => {
                let x = arg.to_f64();
                if x <= 0.0 {
                    return Err("Runtime error: ln of non-positive number".to_string());
                }
                BigDec::from_f64(x.ln(), self.scale.max(6))
            }
            "e" => BigDec::from_f64(arg.to_f64().exp(), self.scale.max(6)),
            "scale" => Ok(BigDec::from_i64(arg.scale as i64)),
            "length" => {
                let s = limbs_to_decimal(&arg.limbs);
                let len = s.len().max(arg.scale).max(1);
                Ok(BigDec::from_i64(len as i64))
            }
            other => Err(format!("Function {other} not defined.")),
        }
    }
}

pub async fn run_bc(
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> i32 {
    let mut mathlib = false;
    let mut files: Vec<String> = Vec::new();

    for a in args {
        match a.as_str() {
            "-h" | "--help" => {
                let help = "Usage: bc [-l] [-q] [FILE...]\n\n\
                    Arbitrary-precision decimal calculator.\n\
                    \x20 -l, --mathlib   define standard math library (scale=20; s, c, a, l, e, sqrt)\n\
                    \x20 -q, --quiet     do not print banner (default)\n";
                let _ = stdout_pipe.write_all_async(help.as_bytes()).await;
                return 0;
            }
            "-l" | "--mathlib" => mathlib = true,
            "-q" | "--quiet" | "-s" | "--standard" | "-w" | "--warn" => {}
            other if other.starts_with('-') && other.len() > 1 => {
                for ch in other[1..].chars() {
                    match ch {
                        'l' => mathlib = true,
                        'q' | 's' | 'w' => {}
                        bad => {
                            let _ = stderr_pipe
                                .write_all_async(format!("bc: invalid option -- '{bad}'\n").as_bytes())
                                .await;
                            return 1;
                        }
                    }
                }
            }
            val => files.push(val.to_string()),
        }
    }

    let mut script = String::new();
    for f in &files {
        let full = resolve_path(&ctx.cwd, f);
        let read_res = ctx.vfs.lock().unwrap().read_file(&full);
        match read_res {
            Ok(b) => {
                script.push_str(&String::from_utf8_lossy(&b));
                script.push('\n');
            }
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("bc: {f}: {}\n", e.message).as_bytes())
                    .await;
                return 1;
            }
        }
    }
    if files.is_empty() {
        let raw = stdin_pipe.drain_all_async().await;
        script.push_str(&String::from_utf8_lossy(&raw));
    }

    let toks = match tokenize_bc(&script) {
        Ok(t) => t,
        Err(e) => {
            let _ = stderr_pipe
                .write_all_async(format!("bc: {e}\n").as_bytes())
                .await;
            return 1;
        }
    };
    let mut vm = BcVm::new(toks, mathlib);
    if let Err(e) = vm.run() {
        let _ = stderr_pipe
            .write_all_async(format!("bc: {e}\n").as_bytes())
            .await;
        return 1;
    }
    if !vm.out.is_empty() {
        let _ = stdout_pipe.write_all_async(vm.out.as_bytes()).await;
    }
    0
}
