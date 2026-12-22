use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::process::ExitCode;

use gix::bstr::{BStr, ByteSlice};
use gix::commit::describe::SelectRef;
use gix::object::Kind;
use gix::refs::TargetRef;
use regex::RegexBuilder;

use crate::{
    civil_from_days, collect_tree_blobs, count_diff_lines, exit_with_code, fallback_os,
    format_timestamp, index_blobs, is_binary, matches_pathspecs, short_hex, unified_diff_bytes,
};

// ==================== Shared Helpers ====================

fn resolve_commit_id(repo: &gix::Repository, spec: &str) -> Result<gix::ObjectId, String> {
    let id = repo
        .rev_parse_single(spec)
        .map_err(|_| format!("fatal: Not a valid object name {spec}"))?;
    let obj = repo
        .find_object(id.detach())
        .map_err(|e| format!("fatal: {e}"))?;
    let commit = obj
        .peel_to_commit()
        .map_err(|_| format!("fatal: object {spec} is not a commit"))?;
    Ok(commit.id)
}

fn resolve_tree_id(repo: &gix::Repository, spec: &str) -> Result<gix::ObjectId, String> {
    let id = repo
        .rev_parse_single(spec)
        .map_err(|_| format!("fatal: Not a valid object name {spec}"))?;
    let obj = repo
        .find_object(id.detach())
        .map_err(|e| format!("fatal: {e}"))?;
    let tree = obj
        .peel_to_tree()
        .map_err(|_| format!("fatal: not a tree object: {spec}"))?;
    Ok(tree.id)
}

/// Follow symbolic references (without peeling annotated tags) to the direct target OID.
fn ref_direct_oid(repo: &gix::Repository, r: &gix::Reference<'_>) -> Option<gix::ObjectId> {
    match r.target() {
        TargetRef::Object(oid) => Some(oid.to_owned()),
        TargetRef::Symbolic(sym) => {
            let mut cur_name = sym.as_bstr().to_str_lossy().into_owned();
            for _ in 0..16 {
                let next = repo.try_find_reference(cur_name.as_str()).ok()??;
                match next.target() {
                    TargetRef::Object(oid) => return Some(oid.to_owned()),
                    TargetRef::Symbolic(s) => {
                        cur_name = s.as_bstr().to_str_lossy().into_owned();
                    }
                }
            }
            None
        }
    }
}

/// If `oid` is an annotated tag object, peel tag layers to its target OID.
fn peel_tag_oid(repo: &gix::Repository, oid: gix::ObjectId) -> Option<(gix::ObjectId, Kind)> {
    let mut cur = oid;
    let mut peeled_any = false;
    for _ in 0..16 {
        let obj = repo.find_object(cur).ok()?;
        if obj.kind == Kind::Tag {
            let tag = obj.try_into_tag().ok()?;
            cur = tag.target_id().ok()?.detach();
            peeled_any = true;
        } else {
            return if peeled_any {
                Some((cur, obj.kind))
            } else {
                None
            };
        }
    }
    None
}

fn format_iso_strict(time: gix::date::Time) -> String {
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
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}{sign}{off_h:02}:{off_m:02}")
}

fn format_date_short(time: gix::date::Time) -> String {
    let local = time.seconds + i64::from(time.offset);
    let days = local.div_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

fn format_date_mode(time: gix::date::Time, mode: Option<&str>) -> Option<String> {
    match mode {
        None | Some("default") | Some("iso") | Some("iso8601") => Some(format_timestamp(time)),
        Some("iso-strict") | Some("iso8601-strict") => Some(format_iso_strict(time)),
        Some("short") => Some(format_date_short(time)),
        Some("unix") => Some(time.seconds.to_string()),
        Some("raw") => {
            let sign = if time.offset >= 0 { '+' } else { '-' };
            let abs = time.offset.unsigned_abs();
            Some(format!("{} {sign}{:02}{:02}", time.seconds, abs / 3600, (abs % 3600) / 60))
        }
        Some(_) => None,
    }
}

/// Simple fnmatch-style glob matcher (`*`, `?`, `[abc]`, `[!abc]`, `[a-z]`).
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_match_slice(&p, &t)
}

fn glob_match_slice(p: &[char], t: &[char]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() {
            match p[pi] {
                '*' => {
                    star_pi = Some(pi);
                    pi += 1;
                    star_ti = ti;
                    continue;
                }
                '?' => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                '\\' if pi + 1 < p.len() => {
                    if p[pi + 1] == t[ti] {
                        pi += 2;
                        ti += 1;
                        continue;
                    }
                }
                '[' => {
                    if let Some((matched, next_pi)) = match_char_class(&p[pi + 1..], t[ti]) {
                        if matched {
                            pi = pi + 1 + next_pi;
                            ti += 1;
                            continue;
                        }
                    } else if t[ti] == '[' {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
                c if c == t[ti] => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                _ => {}
            }
        }
        if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp + 1;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn match_char_class(rest: &[char], ch: char) -> Option<(bool, usize)> {
    let mut i = 0;
    let mut negate = false;
    if i < rest.len() && (rest[i] == '!' || rest[i] == '^') {
        negate = true;
        i += 1;
    }
    let start = i;
    let mut matched = false;
    while i < rest.len() {
        if rest[i] == ']' && i > start {
            return Some((if negate { !matched } else { matched }, i + 1));
        }
        if i + 2 < rest.len() && rest[i + 1] == '-' && rest[i + 2] != ']' {
            if ch >= rest[i] && ch <= rest[i + 2] {
                matched = true;
            }
            i += 3;
        } else {
            if ch == rest[i] {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

fn has_glob_meta(s: &str) -> bool {
    s.contains('*') || s.contains('?') || s.contains('[')
}

/// Natural version comparison (similar to git's `version:refname` / `strverscmp`).
fn version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let (mut i, mut j) = (0usize, 0usize);
    while i < ab.len() && j < bb.len() {
        if ab[i].is_ascii_digit() && bb[j].is_ascii_digit() {
            let i0 = i;
            while i < ab.len() && ab[i].is_ascii_digit() {
                i += 1;
            }
            let j0 = j;
            while j < bb.len() && bb[j].is_ascii_digit() {
                j += 1;
            }
            let na = &a[i0..i];
            let nb = &b[j0..j];
            let sa = na.trim_start_matches('0');
            let sb = nb.trim_start_matches('0');
            let ord = sa
                .len()
                .cmp(&sb.len())
                .then_with(|| sa.cmp(sb))
                .then_with(|| na.len().cmp(&nb.len()));
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        } else {
            let ord = ab[i].cmp(&bb[j]);
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
            i += 1;
            j += 1;
        }
    }
    ab.len().cmp(&bb.len())
}

fn cwd_rel_prefix(repo: &gix::Repository) -> String {
    let Some(wt) = repo.workdir() else {
        return String::new();
    };
    let Ok(cwd) = std::env::current_dir() else {
        return String::new();
    };
    let wt_canon = std::fs::canonicalize(wt).unwrap_or_else(|_| wt.to_path_buf());
    let cwd_canon = std::fs::canonicalize(&cwd).unwrap_or(cwd);
    if let Ok(rel) = cwd_canon.strip_prefix(&wt_canon) {
        let s = rel.to_string_lossy().replace('\\', "/");
        s.trim_matches('/').to_string()
    } else {
        String::new()
    }
}

/// Convert POSIX Basic Regular Expression (BRE) to Extended Regular Expression (ERE) for `regex`.
fn bre_to_ere(pat: &str) -> String {
    let chars: Vec<char> = pat.chars().collect();
    let mut out = String::with_capacity(pat.len() + 8);
    let mut i = 0;
    let mut in_class = false;
    let mut class_start = 0;

    while i < chars.len() {
        let c = chars[i];
        if in_class {
            out.push(c);
            if c == ']' && i > class_start {
                in_class = false;
            }
            i += 1;
            continue;
        }
        if c == '[' {
            in_class = true;
            out.push(c);
            i += 1;
            if i < chars.len() && chars[i] == '^' {
                out.push('^');
                i += 1;
            }
            class_start = i;
            continue;
        }
        if c == '\\' && i + 1 < chars.len() {
            let next = chars[i + 1];
            match next {
                '+' | '?' | '|' | '(' | ')' | '{' | '}' => {
                    out.push(next);
                }
                _ => {
                    out.push('\\');
                    out.push(next);
                }
            }
            i += 2;
            continue;
        }
        match c {
            '+' | '?' | '|' | '(' | ')' | '{' | '}' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
        i += 1;
    }
    out
}

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Blob => "blob",
        Kind::Tree => "tree",
        Kind::Commit => "commit",
        Kind::Tag => "tag",
    }
}

// ==================== 1. git merge-base ====================

pub(crate) fn cmd_merge_base(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut show_all = false;
    let mut is_ancestor = false;
    let mut octopus = false;
    let mut independent = false;
    let mut revs: Vec<String> = Vec::new();

    for a in args {
        if a.starts_with('-') {
            match a.as_str() {
                "-a" | "--all" => show_all = true,
                "--is-ancestor" => is_ancestor = true,
                "--octopus" => octopus = true,
                "--independent" => independent = true,
                other => return fallback_os(&format!("merge-base option '{other}'")),
            }
        } else {
            revs.push(a.clone());
        }
    }

    if is_ancestor {
        if revs.len() != 2 {
            eprintln!("usage: git merge-base --is-ancestor <commit> <commit>");
            return exit_with_code(129);
        }
        let c1 = match resolve_commit_id(repo, &revs[0]) {
            Ok(id) => id,
            Err(e) => {
                eprintln!("{e}");
                return exit_with_code(128);
            }
        };
        let c2 = match resolve_commit_id(repo, &revs[1]) {
            Ok(id) => id,
            Err(e) => {
                eprintln!("{e}");
                return exit_with_code(128);
            }
        };
        return match repo.is_ancestor(c1, c2) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => exit_with_code(1),
            Err(e) => {
                eprintln!("fatal: {e}");
                exit_with_code(128)
            }
        };
    }

    let mut commit_ids: Vec<gix::ObjectId> = Vec::with_capacity(revs.len());
    for r in &revs {
        match resolve_commit_id(repo, r) {
            Ok(id) => commit_ids.push(id),
            Err(e) => {
                eprintln!("{e}");
                return exit_with_code(128);
            }
        }
    }

    if independent {
        if commit_ids.is_empty() {
            eprintln!("usage: git merge-base --independent <commit>...");
            return exit_with_code(129);
        }
        let mut unique: Vec<gix::ObjectId> = Vec::new();
        for id in commit_ids {
            if !unique.contains(&id) {
                unique.push(id);
            }
        }
        let mut kept: Vec<gix::ObjectId> = Vec::new();
        for (i, &cand) in unique.iter().enumerate() {
            let mut dominated = false;
            for (j, &other) in unique.iter().enumerate() {
                if i == j {
                    continue;
                }
                if repo.is_ancestor(cand, other).unwrap_or(false) {
                    dominated = true;
                    break;
                }
            }
            if !dominated {
                kept.push(cand);
            }
        }
        for id in kept {
            println!("{id}");
        }
        return ExitCode::SUCCESS;
    }

    if octopus {
        if commit_ids.is_empty() {
            eprintln!("usage: git merge-base --octopus <commit>...");
            return exit_with_code(129);
        }
        return match repo.merge_base_octopus(commit_ids) {
            Ok(Some(id)) => {
                println!("{id}");
                ExitCode::SUCCESS
            }
            Ok(None) => exit_with_code(1),
            Err(e) => {
                eprintln!("fatal: {e}");
                exit_with_code(128)
            }
        };
    }

    if commit_ids.len() < 2 {
        eprintln!("usage: git merge-base [-a|--all] <commit> <commit>...");
        return exit_with_code(129);
    }

    match repo.merge_bases_many(commit_ids[0], &commit_ids[1..]) {
        Ok(bases) if bases.is_empty() => exit_with_code(1),
        Ok(bases) => {
            if show_all {
                for id in bases {
                    println!("{id}");
                }
            } else {
                println!("{}", bases[0]);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("fatal: {e}");
            exit_with_code(128)
        }
    }
}

// ==================== 2. git symbolic-ref ====================

pub(crate) fn cmd_symbolic_ref(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut short = false;
    let mut quiet = false;
    let mut positional: Vec<String> = Vec::new();
    let mut end_opts = false;

    for a in args {
        if !end_opts && a == "--" {
            end_opts = true;
            continue;
        }
        if !end_opts && a.starts_with('-') {
            match a.as_str() {
                "--short" => short = true,
                "-q" | "--quiet" => quiet = true,
                "-d" | "--delete" | "-m" => return fallback_os("symbolic-ref write"),
                other => return fallback_os(&format!("symbolic-ref option '{other}'")),
            }
            continue;
        }
        positional.push(a.clone());
    }

    if positional.len() >= 2 {
        return fallback_os("symbolic-ref write");
    }

    let Some(name) = positional.first() else {
        eprintln!("usage: git symbolic-ref [-q] [--short] <name>");
        return exit_with_code(129);
    };

    let not_sym = || {
        if !quiet {
            eprintln!("fatal: ref {name} is not a symbolic ref");
            exit_with_code(128)
        } else {
            exit_with_code(1)
        }
    };

    match repo.try_find_reference(name.as_str()) {
        Ok(Some(r)) => match r.target() {
            TargetRef::Symbolic(target) => {
                if short {
                    println!("{}", target.shorten().to_str_lossy());
                } else {
                    println!("{}", target.as_bstr().to_str_lossy());
                }
                ExitCode::SUCCESS
            }
            TargetRef::Object(_) => not_sym(),
        },
        Ok(None) | Err(_) => not_sym(),
    }
}

// ==================== 3. git show-ref ====================

pub(crate) fn cmd_show_ref(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut heads_only = false;
    let mut tags_only = false;
    let mut include_head = false;
    let mut dereference = false;
    let mut hash_only = false;
    let mut abbrev: Option<usize> = None;
    let mut quiet = false;
    let mut verify = false;
    let mut exists_mode = false;
    let mut patterns: Vec<String> = Vec::new();
    let mut end_opts = false;

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if !end_opts && a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with('-') {
            match a.as_str() {
                "--heads" => heads_only = true,
                "--tags" => tags_only = true,
                "--head" => include_head = true,
                "-d" | "--dereference" => dereference = true,
                "-s" | "--hash" => hash_only = true,
                s if s.starts_with("--hash=") => {
                    hash_only = true;
                    abbrev = s["--hash=".len()..].parse::<usize>().ok();
                }
                "--abbrev" => abbrev = Some(7),
                s if s.starts_with("--abbrev=") => {
                    abbrev = s["--abbrev=".len()..].parse::<usize>().ok();
                }
                "-q" | "--quiet" => quiet = true,
                "--verify" => verify = true,
                "--exists" => exists_mode = true,
                other => return fallback_os(&format!("show-ref option '{other}'")),
            }
            i += 1;
            continue;
        }
        patterns.push(a.clone());
        i += 1;
    }

    let fmt_oid = |id: &gix::oid| -> String {
        match abbrev {
            Some(n) => short_hex(id, n.max(4)),
            None => id.to_hex().to_string(),
        }
    };

    if exists_mode {
        if patterns.len() != 1 {
            eprintln!("error: --exists requires a single reference");
            return exit_with_code(129);
        }
        let target = &patterns[0];
        let found = if target == "HEAD" {
            repo.head_id().is_ok()
        } else {
            matches!(repo.try_find_reference(target.as_str()), Ok(Some(_)))
        };
        return if found {
            ExitCode::SUCCESS
        } else {
            if !quiet {
                eprintln!("error: reference does not exist");
            }
            exit_with_code(2)
        };
    }

    if verify {
        if patterns.is_empty() {
            eprintln!("fatal: --verify requires a reference");
            return exit_with_code(128);
        }
        let mut resolved: Vec<(String, gix::ObjectId)> = Vec::new();
        for p in &patterns {
            let oid = if p == "HEAD" {
                repo.head_id().ok().map(|id| id.detach())
            } else {
                repo.try_find_reference(p.as_str())
                    .ok()
                    .flatten()
                    .and_then(|r| ref_direct_oid(repo, &r))
            };
            let Some(oid) = oid else {
                if !quiet {
                    eprintln!("fatal: '{p}' - not a valid ref");
                }
                return exit_with_code(128);
            };
            resolved.push((p.clone(), oid));
        }
        if !quiet {
            for (name, oid) in resolved {
                if hash_only {
                    println!("{}", fmt_oid(&oid));
                } else {
                    println!("{} {name}", fmt_oid(&oid));
                }
                if dereference {
                    if let Some((peeled, _)) = peel_tag_oid(repo, oid) {
                        if hash_only {
                            println!("{}", fmt_oid(&peeled));
                        } else {
                            println!("{} {name}^{{}}", fmt_oid(&peeled));
                        }
                    }
                }
            }
        }
        return ExitCode::SUCCESS;
    }

    let Ok(refs) = repo.references() else {
        return exit_with_code(128);
    };

    let mut entries: Vec<(String, gix::ObjectId)> = Vec::new();

    if heads_only || tags_only {
        if heads_only {
            if let Ok(local) = refs.local_branches() {
                for r in local.flatten() {
                    if let Some(oid) = ref_direct_oid(repo, &r) {
                        entries.push((r.name().as_bstr().to_str_lossy().into_owned(), oid));
                    }
                }
            }
        }
        if tags_only {
            if let Ok(tags) = refs.tags() {
                for r in tags.flatten() {
                    if let Some(oid) = ref_direct_oid(repo, &r) {
                        entries.push((r.name().as_bstr().to_str_lossy().into_owned(), oid));
                    }
                }
            }
        }
    } else if let Ok(all) = refs.all() {
        for r in all.flatten() {
            if let Some(oid) = ref_direct_oid(repo, &r) {
                entries.push((r.name().as_bstr().to_str_lossy().into_owned(), oid));
            }
        }
    }

    entries.sort_by(|a, b| a.0.cmp(&b.0));

    if include_head {
        if let Ok(head_id) = repo.head_id() {
            entries.insert(0, ("HEAD".to_string(), head_id.detach()));
        }
    }

    let mut matched_any = false;
    for (name, oid) in entries {
        if !patterns.is_empty() {
            let ok = patterns.iter().any(|p| {
                name == *p || (name.len() > p.len() && name.ends_with(p.as_str()) && name.as_bytes()[name.len() - p.len() - 1] == b'/')
            });
            if !ok {
                continue;
            }
        }
        matched_any = true;
        if !quiet {
            if hash_only {
                println!("{}", fmt_oid(&oid));
            } else {
                println!("{} {name}", fmt_oid(&oid));
            }
            if dereference {
                if let Some((peeled, _)) = peel_tag_oid(repo, oid) {
                    if hash_only {
                        println!("{}", fmt_oid(&peeled));
                    } else {
                        println!("{} {name}^{{}}", fmt_oid(&peeled));
                    }
                }
            }
        }
    }

    if matched_any {
        ExitCode::SUCCESS
    } else {
        exit_with_code(1)
    }
}

// ==================== 4. git for-each-ref ====================

struct RefRecord {
    full_name: String,
    short_name: String,
    symref: Option<String>,
    symref_short: Option<String>,
    is_head: bool,
    oid: gix::ObjectId,
    kind: Kind,
    size: usize,
    peeled_oid: Option<gix::ObjectId>,
    peeled_kind: Option<Kind>,
    commit_id: Option<gix::ObjectId>,
    author_name: String,
    author_email: String,
    author_time: Option<gix::date::Time>,
    committer_name: String,
    committer_email: String,
    committer_time: Option<gix::date::Time>,
    tagger_name: String,
    tagger_email: String,
    tagger_time: Option<gix::date::Time>,
    creator_str: String,
    creator_time: Option<gix::date::Time>,
    subject: String,
    body: String,
    contents: String,
    upstream: Option<String>,
    upstream_short: Option<String>,
}

fn strip_ref_components(name: &str, count: usize, from_right: bool) -> String {
    let parts: Vec<&str> = name.split('/').collect();
    if count >= parts.len() {
        return String::new();
    }
    if from_right {
        parts[..parts.len() - count].join("/")
    } else {
        parts[count..].join("/")
    }
}

fn parse_for_each_ref_format(fmt: &str) -> Result<Vec<FmtToken>, String> {
    let mut tokens = Vec::new();
    let bytes = fmt.as_bytes();
    let mut i = 0;
    let mut lit = String::new();

    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'%' {
                lit.push('%');
                i += 2;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'(' {
                if !lit.is_empty() {
                    tokens.push(FmtToken::Literal(std::mem::take(&mut lit)));
                }
                let Some(close_rel) = fmt[i + 2..].find(')') else {
                    return Err(format!("for-each-ref unclosed atom in '{fmt}'"));
                };
                let atom = &fmt[i + 2..i + 2 + close_rel];
                let parsed = parse_atom(atom)?;
                tokens.push(FmtToken::Atom(parsed));
                i = i + 2 + close_rel + 1;
                continue;
            }
            if i + 2 < bytes.len() {
                if let Ok(byte) = u8::from_str_radix(&fmt[i + 1..i + 3], 16) {
                    lit.push(byte as char);
                    i += 3;
                    continue;
                }
            }
        }
        let Some(ch) = fmt[i..].chars().next() else {
            break;
        };
        lit.push(ch);
        i += ch.len_utf8();
    }
    if !lit.is_empty() {
        tokens.push(FmtToken::Literal(lit));
    }
    Ok(tokens)
}

enum FmtToken {
    Literal(String),
    Atom(RefAtom),
}

enum RefAtom {
    RefName,
    RefNameShort,
    RefNameStrip(usize, bool),
    ObjectName,
    ObjectNameShort(usize),
    ObjectType,
    ObjectSize,
    PeeledObjectName,
    PeeledObjectNameShort(usize),
    PeeledObjectType,
    Head,
    Symref,
    SymrefShort,
    Upstream,
    UpstreamShort,
    Subject,
    Body,
    Contents,
    AuthorName,
    AuthorEmail,
    AuthorDate(Option<String>),
    CommitterName,
    CommitterEmail,
    CommitterDate(Option<String>),
    TaggerName,
    TaggerEmail,
    TaggerDate(Option<String>),
    Creator,
    CreatorDate(Option<String>),
}

fn parse_atom(atom: &str) -> Result<RefAtom, String> {
    let (base, mod_str) = match atom.split_once(':') {
        Some((b, m)) => (b, Some(m)),
        None => (atom, None),
    };
    match (base, mod_str) {
        ("refname", None) => Ok(RefAtom::RefName),
        ("refname", Some("short")) => Ok(RefAtom::RefNameShort),
        ("refname", Some(m)) if m.starts_with("strip=") || m.starts_with("lstrip=") => {
            let raw = m
                .strip_prefix("strip=")
                .or_else(|| m.strip_prefix("lstrip="))
                .unwrap_or("");
            let num = raw
                .parse::<usize>()
                .map_err(|_| format!("for-each-ref atom '{atom}'"))?;
            Ok(RefAtom::RefNameStrip(num, false))
        }
        ("refname", Some(m)) if m.starts_with("rstrip=") => {
            let raw = m.strip_prefix("rstrip=").unwrap_or("");
            let num = raw
                .parse::<usize>()
                .map_err(|_| format!("for-each-ref atom '{atom}'"))?;
            Ok(RefAtom::RefNameStrip(num, true))
        }
        ("objectname", None) => Ok(RefAtom::ObjectName),
        ("objectname", Some("short")) => Ok(RefAtom::ObjectNameShort(7)),
        ("objectname", Some(m)) if m.starts_with("short=") => {
            let n = m["short=".len()..].parse::<usize>().map_err(|_| format!("for-each-ref atom '{atom}'"))?;
            Ok(RefAtom::ObjectNameShort(n.max(4)))
        }
        ("objecttype", None) => Ok(RefAtom::ObjectType),
        ("objectsize", None) => Ok(RefAtom::ObjectSize),
        ("*objectname", None) => Ok(RefAtom::PeeledObjectName),
        ("*objectname", Some("short")) => Ok(RefAtom::PeeledObjectNameShort(7)),
        ("*objectname", Some(m)) if m.starts_with("short=") => {
            let n = m["short=".len()..].parse::<usize>().map_err(|_| format!("for-each-ref atom '{atom}'"))?;
            Ok(RefAtom::PeeledObjectNameShort(n.max(4)))
        }
        ("*objecttype", None) => Ok(RefAtom::PeeledObjectType),
        ("HEAD", None) => Ok(RefAtom::Head),
        ("symref", None) => Ok(RefAtom::Symref),
        ("symref", Some("short")) => Ok(RefAtom::SymrefShort),
        ("upstream", None) => Ok(RefAtom::Upstream),
        ("upstream", Some("short")) => Ok(RefAtom::UpstreamShort),
        ("subject", None) | ("contents", Some("subject")) => Ok(RefAtom::Subject),
        ("body", None) | ("contents", Some("body")) => Ok(RefAtom::Body),
        ("contents", None) => Ok(RefAtom::Contents),
        ("authorname", None) => Ok(RefAtom::AuthorName),
        ("authoremail", None) => Ok(RefAtom::AuthorEmail),
        ("authordate", m) => {
            if let Some(mode) = m {
                if format_date_mode(gix::date::Time::new(0, 0), Some(mode)).is_none() {
                    return Err(format!("for-each-ref atom '{atom}'"));
                }
            }
            Ok(RefAtom::AuthorDate(m.map(String::from)))
        }
        ("committername", None) => Ok(RefAtom::CommitterName),
        ("committeremail", None) => Ok(RefAtom::CommitterEmail),
        ("committerdate", m) => {
            if let Some(mode) = m {
                if format_date_mode(gix::date::Time::new(0, 0), Some(mode)).is_none() {
                    return Err(format!("for-each-ref atom '{atom}'"));
                }
            }
            Ok(RefAtom::CommitterDate(m.map(String::from)))
        }
        ("taggername", None) => Ok(RefAtom::TaggerName),
        ("taggeremail", None) => Ok(RefAtom::TaggerEmail),
        ("taggerdate", m) => {
            if let Some(mode) = m {
                if format_date_mode(gix::date::Time::new(0, 0), Some(mode)).is_none() {
                    return Err(format!("for-each-ref atom '{atom}'"));
                }
            }
            Ok(RefAtom::TaggerDate(m.map(String::from)))
        }
        ("creator", None) => Ok(RefAtom::Creator),
        ("creatordate", m) => {
            if let Some(mode) = m {
                if format_date_mode(gix::date::Time::new(0, 0), Some(mode)).is_none() {
                    return Err(format!("for-each-ref atom '{atom}'"));
                }
            }
            Ok(RefAtom::CreatorDate(m.map(String::from)))
        }
        _ => Err(format!("for-each-ref atom '%({atom})'")),
    }
}

fn render_ref_format(tokens: &[FmtToken], rec: &RefRecord) -> String {
    let mut out = String::new();
    for tok in tokens {
        match tok {
            FmtToken::Literal(s) => out.push_str(s),
            FmtToken::Atom(atom) => match atom {
                RefAtom::RefName => out.push_str(&rec.full_name),
                RefAtom::RefNameShort => out.push_str(&rec.short_name),
                RefAtom::RefNameStrip(n, right) => {
                    out.push_str(&strip_ref_components(&rec.full_name, *n, *right));
                }
                RefAtom::ObjectName => out.push_str(&rec.oid.to_string()),
                RefAtom::ObjectNameShort(n) => out.push_str(&short_hex(&rec.oid, *n)),
                RefAtom::ObjectType => out.push_str(kind_name(rec.kind)),
                RefAtom::ObjectSize => out.push_str(&rec.size.to_string()),
                RefAtom::PeeledObjectName => {
                    if let Some(pid) = rec.peeled_oid {
                        out.push_str(&pid.to_string());
                    }
                }
                RefAtom::PeeledObjectNameShort(n) => {
                    if let Some(pid) = rec.peeled_oid {
                        out.push_str(&short_hex(&pid, *n));
                    }
                }
                RefAtom::PeeledObjectType => {
                    if let Some(pk) = rec.peeled_kind {
                        out.push_str(kind_name(pk));
                    }
                }
                RefAtom::Head => out.push(if rec.is_head { '*' } else { ' ' }),
                RefAtom::Symref => {
                    if let Some(ref s) = rec.symref {
                        out.push_str(s);
                    }
                }
                RefAtom::SymrefShort => {
                    if let Some(ref s) = rec.symref_short {
                        out.push_str(s);
                    }
                }
                RefAtom::Upstream => {
                    if let Some(ref u) = rec.upstream {
                        out.push_str(u);
                    }
                }
                RefAtom::UpstreamShort => {
                    if let Some(ref u) = rec.upstream_short {
                        out.push_str(u);
                    }
                }
                RefAtom::Subject => out.push_str(&rec.subject),
                RefAtom::Body => out.push_str(&rec.body),
                RefAtom::Contents => out.push_str(&rec.contents),
                RefAtom::AuthorName => out.push_str(&rec.author_name),
                RefAtom::AuthorEmail => {
                    if !rec.author_email.is_empty() {
                        out.push('<');
                        out.push_str(&rec.author_email);
                        out.push('>');
                    }
                }
                RefAtom::AuthorDate(m) => {
                    if let Some(t) = rec.author_time {
                        if let Some(s) = format_date_mode(t, m.as_deref()) {
                            out.push_str(&s);
                        }
                    }
                }
                RefAtom::CommitterName => out.push_str(&rec.committer_name),
                RefAtom::CommitterEmail => {
                    if !rec.committer_email.is_empty() {
                        out.push('<');
                        out.push_str(&rec.committer_email);
                        out.push('>');
                    }
                }
                RefAtom::CommitterDate(m) => {
                    if let Some(t) = rec.committer_time {
                        if let Some(s) = format_date_mode(t, m.as_deref()) {
                            out.push_str(&s);
                        }
                    }
                }
                RefAtom::TaggerName => out.push_str(&rec.tagger_name),
                RefAtom::TaggerEmail => {
                    if !rec.tagger_email.is_empty() {
                        out.push('<');
                        out.push_str(&rec.tagger_email);
                        out.push('>');
                    }
                }
                RefAtom::TaggerDate(m) => {
                    if let Some(t) = rec.tagger_time {
                        if let Some(s) = format_date_mode(t, m.as_deref()) {
                            out.push_str(&s);
                        }
                    }
                }
                RefAtom::Creator => out.push_str(&rec.creator_str),
                RefAtom::CreatorDate(m) => {
                    if let Some(t) = rec.creator_time {
                        if let Some(s) = format_date_mode(t, m.as_deref()) {
                            out.push_str(&s);
                        }
                    }
                }
            },
        }
    }
    out
}

#[derive(Clone)]
struct SortSpec {
    desc: bool,
    key: SortKey,
}

#[derive(Clone, Copy)]
enum SortKey {
    RefName,
    RefNameShort,
    VersionRefName,
    ObjectName,
    ObjectType,
    ObjectSize,
    AuthorDate,
    CommitterDate,
    TaggerDate,
    CreatorDate,
    Subject,
    AuthorName,
    CommitterName,
}

fn parse_sort_spec(raw: &str) -> Result<SortSpec, String> {
    let (desc, key_str) = if let Some(rest) = raw.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix('+') {
        (false, rest)
    } else {
        (false, raw)
    };
    let key = match key_str {
        "refname" => SortKey::RefName,
        "refname:short" => SortKey::RefNameShort,
        "version:refname" | "v:refname" => SortKey::VersionRefName,
        "objectname" => SortKey::ObjectName,
        "objecttype" => SortKey::ObjectType,
        "objectsize" => SortKey::ObjectSize,
        "authordate" => SortKey::AuthorDate,
        "committerdate" => SortKey::CommitterDate,
        "taggerdate" => SortKey::TaggerDate,
        "creatordate" => SortKey::CreatorDate,
        "subject" | "contents:subject" => SortKey::Subject,
        "authorname" => SortKey::AuthorName,
        "committername" => SortKey::CommitterName,
        other => return Err(format!("for-each-ref sort key '{other}'")),
    };
    Ok(SortSpec { desc, key })
}

fn compare_ref_records(a: &RefRecord, b: &RefRecord, spec: &SortSpec, ignore_case: bool) -> std::cmp::Ordering {
    let cmp_str = |x: &str, y: &str| {
        if ignore_case {
            x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase())
        } else {
            x.cmp(y)
        }
    };
    let ord = match spec.key {
        SortKey::RefName => cmp_str(&a.full_name, &b.full_name),
        SortKey::RefNameShort => cmp_str(&a.short_name, &b.short_name),
        SortKey::VersionRefName => version_cmp(&a.full_name, &b.full_name),
        SortKey::ObjectName => a.oid.cmp(&b.oid),
        SortKey::ObjectType => kind_name(a.kind).cmp(kind_name(b.kind)),
        SortKey::ObjectSize => a.size.cmp(&b.size),
        SortKey::AuthorDate => a.author_time.map(|t| t.seconds).unwrap_or(0).cmp(&b.author_time.map(|t| t.seconds).unwrap_or(0)),
        SortKey::CommitterDate => a.committer_time.map(|t| t.seconds).unwrap_or(0).cmp(&b.committer_time.map(|t| t.seconds).unwrap_or(0)),
        SortKey::TaggerDate => a.tagger_time.map(|t| t.seconds).unwrap_or(0).cmp(&b.tagger_time.map(|t| t.seconds).unwrap_or(0)),
        SortKey::CreatorDate => a.creator_time.map(|t| t.seconds).unwrap_or(0).cmp(&b.creator_time.map(|t| t.seconds).unwrap_or(0)),
        SortKey::Subject => cmp_str(&a.subject, &b.subject),
        SortKey::AuthorName => cmp_str(&a.author_name, &b.author_name),
        SortKey::CommitterName => cmp_str(&a.committer_name, &b.committer_name),
    };
    if spec.desc { ord.reverse() } else { ord }
}

fn matches_ref_pattern(refname: &str, pat: &str, ignore_case: bool) -> bool {
    let pat_clean = pat.trim_end_matches('/');
    if pat_clean.is_empty() {
        return true;
    }
    let (rn, p): (Cow<'_, str>, Cow<'_, str>) = if ignore_case {
        (Cow::Owned(refname.to_ascii_lowercase()), Cow::Owned(pat_clean.to_ascii_lowercase()))
    } else {
        (Cow::Borrowed(refname), Cow::Borrowed(pat_clean))
    };
    if has_glob_meta(&p) {
        glob_match(&p, &rn)
    } else {
        rn.as_ref() == p.as_ref() || rn.starts_with(&format!("{p}/"))
    }
}

fn build_ref_record(
    repo: &gix::Repository,
    r: &gix::Reference<'_>,
    head_ref_name: Option<&str>,
) -> Option<RefRecord> {
    let full_name = r.name().as_bstr().to_str_lossy().into_owned();
    let short_name = r.name().shorten().to_str_lossy().into_owned();
    let (symref, symref_short) = match r.target() {
        TargetRef::Symbolic(s) => (
            Some(s.as_bstr().to_str_lossy().into_owned()),
            Some(s.shorten().to_str_lossy().into_owned()),
        ),
        TargetRef::Object(_) => (None, None),
    };
    let oid = ref_direct_oid(repo, r)?;
    let obj = repo.find_object(oid).ok()?;
    let kind = obj.kind;
    let size = obj.data.len();

    let peeled = peel_tag_oid(repo, oid);
    let peeled_oid = peeled.map(|p| p.0);
    let peeled_kind = peeled.map(|p| p.1);

    let mut author_name = String::new();
    let mut author_email = String::new();
    let mut author_time = None;
    let mut committer_name = String::new();
    let mut committer_email = String::new();
    let mut committer_time = None;
    let mut tagger_name = String::new();
    let mut tagger_email = String::new();
    let mut tagger_time = None;
    let mut creator_str = String::new();
    let mut creator_time = None;
    let mut subject = String::new();
    let mut body = String::new();
    let mut contents = String::new();
    let mut commit_id = None;

    let extract_msg = |msg: &BStr| -> (String, String, String) {
        let full = msg.to_str_lossy().into_owned();
        let subj = msg
            .lines()
            .next()
            .map(|l| l.to_str_lossy().into_owned())
            .unwrap_or_default();
        let rest = msg
            .lines()
            .skip(1)
            .map(|l| l.to_str_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("\n");
        (subj, rest.trim_start_matches('\n').to_string(), full)
    };

    match kind {
        Kind::Commit => {
            commit_id = Some(oid);
            if let Ok(commit) = obj.try_into_commit() {
                let (s, b, c) = extract_msg(commit.message_raw_sloppy());
                subject = s;
                body = b;
                contents = c;
                if let Ok(a) = commit.author() {
                    author_name = a.name.to_str_lossy().into_owned();
                    author_email = a.email.to_str_lossy().into_owned();
                    author_time = a.time().ok();
                }
                if let Ok(c) = commit.committer() {
                    committer_name = c.name.to_str_lossy().into_owned();
                    committer_email = c.email.to_str_lossy().into_owned();
                    committer_time = c.time().ok();
                    creator_time = committer_time;
                    creator_str = format!(
                        "{} <{}>",
                        committer_name,
                        committer_email
                    );
                }
            }
        }
        Kind::Tag => {
            if peeled_kind == Some(Kind::Commit) {
                commit_id = peeled_oid;
            }
            if let Ok(tag) = obj.try_into_tag() {
                if let Ok(tag_ref) = tag.decode() {
                    let (s, b, c) = extract_msg(tag_ref.message);
                    subject = s;
                    body = b;
                    contents = c;
                    if let Ok(Some(t)) = tag_ref.tagger() {
                        tagger_name = t.name.to_str_lossy().into_owned();
                        tagger_email = t.email.to_str_lossy().into_owned();
                        tagger_time = t.time().ok();
                        creator_time = tagger_time;
                        creator_str = format!("{} <{}>", tagger_name, tagger_email);
                    }
                }
            }
        }
        _ => {}
    }

    // Resolve optional upstream from git config for local branches
    let (upstream, upstream_short) = if let Some(branch) = full_name.strip_prefix("refs/heads/") {
        let snap = repo.config_snapshot();
        let remote = snap
            .string(format!("branch.{branch}.remote").as_str())
            .map(|v| v.to_str_lossy().into_owned());
        let merge = snap
            .string(format!("branch.{branch}.merge").as_str())
            .map(|v| v.to_str_lossy().into_owned());
        match (remote, merge) {
            (Some(rem), Some(mrg)) => {
                let mrg_short = mrg.strip_prefix("refs/heads/").unwrap_or(&mrg);
                if rem == "." {
                    (Some(mrg.clone()), Some(mrg_short.to_string()))
                } else {
                    (
                        Some(format!("refs/remotes/{rem}/{mrg_short}")),
                        Some(format!("{rem}/{mrg_short}")),
                    )
                }
            }
            _ => (None, None),
        }
    } else {
        (None, None)
    };

    Some(RefRecord {
        is_head: head_ref_name == Some(full_name.as_str()),
        full_name,
        short_name,
        symref,
        symref_short,
        oid,
        kind,
        size,
        peeled_oid,
        peeled_kind,
        commit_id,
        author_name,
        author_email,
        author_time,
        committer_name,
        committer_email,
        committer_time,
        tagger_name,
        tagger_email,
        tagger_time,
        creator_str,
        creator_time,
        subject,
        body,
        contents,
        upstream,
        upstream_short,
    })
}

pub(crate) fn cmd_for_each_ref(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut format = "%(objectname) %(objecttype)\t%(refname)".to_string();
    let mut sorts: Vec<SortSpec> = Vec::new();
    let mut count: Option<usize> = None;
    let mut ignore_case = false;
    let mut merged: Option<String> = None;
    let mut no_merged: Option<String> = None;
    let mut contains: Option<String> = None;
    let mut no_contains: Option<String> = None;
    let mut points_at: Option<String> = None;
    let mut patterns: Vec<String> = Vec::new();
    let mut end_opts = false;

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if !end_opts && a == "--" {
            end_opts = true;
            i += 1;
            continue;
        }
        if !end_opts && a.starts_with('-') {
            match a.as_str() {
                "--format" if i + 1 < args.len() => {
                    i += 1;
                    format = args[i].clone();
                }
                s if s.starts_with("--format=") => {
                    format = s["--format=".len()..].to_string();
                }
                "--sort" if i + 1 < args.len() => {
                    i += 1;
                    match parse_sort_spec(&args[i]) {
                        Ok(sp) => sorts.push(sp),
                        Err(e) => return fallback_os(&e),
                    }
                }
                s if s.starts_with("--sort=") => {
                    match parse_sort_spec(&s["--sort=".len()..]) {
                        Ok(sp) => sorts.push(sp),
                        Err(e) => return fallback_os(&e),
                    }
                }
                "--count" if i + 1 < args.len() => {
                    i += 1;
                    count = args[i].parse::<usize>().ok();
                }
                s if s.starts_with("--count=") => {
                    count = s["--count=".len()..].parse::<usize>().ok();
                }
                "--ignore-case" => ignore_case = true,
                "--merged" => merged = Some("HEAD".to_string()),
                s if s.starts_with("--merged=") => {
                    merged = Some(s["--merged=".len()..].to_string());
                }
                "--no-merged" => no_merged = Some("HEAD".to_string()),
                s if s.starts_with("--no-merged=") => {
                    no_merged = Some(s["--no-merged=".len()..].to_string());
                }
                "--contains" => contains = Some("HEAD".to_string()),
                s if s.starts_with("--contains=") => {
                    contains = Some(s["--contains=".len()..].to_string());
                }
                "--no-contains" => no_contains = Some("HEAD".to_string()),
                s if s.starts_with("--no-contains=") => {
                    no_contains = Some(s["--no-contains=".len()..].to_string());
                }
                "--points-at" => points_at = Some("HEAD".to_string()),
                s if s.starts_with("--points-at=") => {
                    points_at = Some(s["--points-at=".len()..].to_string());
                }
                "--no-color" | "--color=never" => {}
                other => return fallback_os(&format!("for-each-ref option '{other}'")),
            }
            i += 1;
            continue;
        }
        patterns.push(a.clone());
        i += 1;
    }

    let tokens = match parse_for_each_ref_format(&format) {
        Ok(t) => t,
        Err(e) => return fallback_os(&e),
    };

    let merged_id = match merged {
        Some(ref rev) => match resolve_commit_id(repo, rev) {
            Ok(id) => Some(id),
            Err(e) => {
                eprintln!("{e}");
                return exit_with_code(128);
            }
        },
        None => None,
    };
    let no_merged_id = match no_merged {
        Some(ref rev) => match resolve_commit_id(repo, rev) {
            Ok(id) => Some(id),
            Err(e) => {
                eprintln!("{e}");
                return exit_with_code(128);
            }
        },
        None => None,
    };
    let contains_id = match contains {
        Some(ref rev) => match resolve_commit_id(repo, rev) {
            Ok(id) => Some(id),
            Err(e) => {
                eprintln!("{e}");
                return exit_with_code(128);
            }
        },
        None => None,
    };
    let no_contains_id = match no_contains {
        Some(ref rev) => match resolve_commit_id(repo, rev) {
            Ok(id) => Some(id),
            Err(e) => {
                eprintln!("{e}");
                return exit_with_code(128);
            }
        },
        None => None,
    };
    let points_at_id = match points_at {
        Some(ref rev) => match repo.rev_parse_single(rev.as_str()) {
            Ok(id) => Some(id.detach()),
            Err(_) => {
                eprintln!("fatal: Not a valid object name {rev}");
                return exit_with_code(128);
            }
        },
        None => None,
    };

    let head_ref_name = repo
        .head_name()
        .ok()
        .flatten()
        .map(|n| n.as_bstr().to_str_lossy().into_owned());

    let Ok(refs) = repo.references() else {
        return exit_with_code(128);
    };
    let Ok(all) = refs.all() else {
        return exit_with_code(128);
    };

    let mut records: Vec<RefRecord> = Vec::new();
    for r in all.flatten() {
        let full = r.name().as_bstr().to_str_lossy();
        if !patterns.is_empty() && !patterns.iter().any(|p| matches_ref_pattern(&full, p, ignore_case)) {
            continue;
        }
        let Some(rec) = build_ref_record(repo, &r, head_ref_name.as_deref()) else {
            continue;
        };
        if let Some(pid) = points_at_id {
            if rec.oid != pid && rec.peeled_oid != Some(pid) {
                continue;
            }
        }
        if let Some(mid) = merged_id {
            let ok = rec
                .commit_id
                .and_then(|cid| repo.is_ancestor(cid, mid).ok())
                .unwrap_or(false);
            if !ok {
                continue;
            }
        }
        if let Some(nmid) = no_merged_id {
            let is_m = rec
                .commit_id
                .and_then(|cid| repo.is_ancestor(cid, nmid).ok())
                .unwrap_or(false);
            if is_m {
                continue;
            }
        }
        if let Some(cid_target) = contains_id {
            let ok = rec
                .commit_id
                .and_then(|cid| repo.is_ancestor(cid_target, cid).ok())
                .unwrap_or(false);
            if !ok {
                continue;
            }
        }
        if let Some(ncid_target) = no_contains_id {
            let has_c = rec
                .commit_id
                .and_then(|cid| repo.is_ancestor(ncid_target, cid).ok())
                .unwrap_or(false);
            if has_c {
                continue;
            }
        }
        records.push(rec);
    }

    // Default tiebreaker is refname ascending; in git, later `--sort` keys take higher priority.
    records.sort_by(|a, b| {
        for spec in sorts.iter().rev() {
            let ord = compare_ref_records(a, b, spec, ignore_case);
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        }
        a.full_name.cmp(&b.full_name)
    });

    if let Some(n) = count {
        records.truncate(n);
    }

    for rec in &records {
        println!("{}", render_ref_format(&tokens, rec));
    }

    ExitCode::SUCCESS
}

// ==================== 5. git describe ====================

fn collect_filtered_describe_names(
    repo: &gix::Repository,
    select: SelectRef,
    match_globs: &[String],
    exclude_globs: &[String],
) -> Result<gix::hashtable::HashMap<gix::ObjectId, Cow<'static, BStr>>, String> {
    let platform = repo.references().map_err(|e| format!("fatal: {e}"))?;
    let name_allowed = |name: &str| -> bool {
        if !match_globs.is_empty() && !match_globs.iter().any(|g| glob_match(g, name)) {
            return false;
        }
        if exclude_globs.iter().any(|g| glob_match(g, name)) {
            return false;
        }
        true
    };

    let mut map: gix::hashtable::HashMap<gix::ObjectId, Cow<'static, BStr>> = Default::default();
    match select {
        SelectRef::AnnotatedTags => {
            let mut items: Vec<(gix::ObjectId, i64, gix::bstr::BString)> = Vec::new();
            if let Ok(tags) = platform.tags() {
                for r in tags.flatten() {
                    let short = r.name().shorten().to_str_lossy().into_owned();
                    if !name_allowed(&short) {
                        continue;
                    }
                    let Some(oid) = ref_direct_oid(repo, &r) else {
                        continue;
                    };
                    let Ok(obj) = repo.find_object(oid) else {
                        continue;
                    };
                    if obj.kind != Kind::Tag {
                        continue;
                    }
                    let Ok(tag) = obj.try_into_tag() else {
                        continue;
                    };
                    let tag_time = tag
                        .tagger()
                        .ok()
                        .flatten()
                        .map(|s| s.seconds())
                        .unwrap_or(0);
                    let Ok(target) = tag.target_id() else {
                        continue;
                    };
                    let Ok(target_obj) = repo.find_object(target.detach()) else {
                        continue;
                    };
                    let Ok(commit) = target_obj.peel_to_commit() else {
                        continue;
                    };
                    items.push((commit.id, tag_time, r.name().shorten().to_owned()));
                }
            }
            items.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| b.2.cmp(&a.2)));
            for (cid, _, name) in items {
                map.insert(cid, Cow::Owned(name));
            }
        }
        SelectRef::AllTags | SelectRef::AllRefs => {
            let iter = match select {
                SelectRef::AllRefs => platform.all().map_err(|e| format!("fatal: {e}"))?,
                _ => platform.tags().map_err(|e| format!("fatal: {e}"))?,
            };
            let mut items: Vec<(gix::ObjectId, u8, i64, gix::bstr::BString)> = Vec::new();
            for mut r in iter.flatten() {
                let short = r.name().shorten().to_str_lossy().into_owned();
                if !name_allowed(&short) {
                    continue;
                }
                let direct_id = ref_direct_oid(repo, &r);
                let Ok(peeled) = r.peel_to_id() else {
                    continue;
                };
                let Ok(obj) = repo.find_object(peeled.detach()) else {
                    continue;
                };
                if obj.kind != Kind::Commit {
                    continue;
                }
                let (prio, tag_time) = match direct_id {
                    Some(did) if did != peeled.detach() => {
                        let tt = repo
                            .find_object(did)
                            .ok()
                            .and_then(|o| o.try_into_tag().ok())
                            .and_then(|t| t.tagger().ok().flatten().map(|s| s.seconds()))
                            .unwrap_or(0);
                        (1u8, tt)
                    }
                    _ => (0u8, 0i64),
                };
                items.push((peeled.detach(), prio, tag_time, r.name().shorten().to_owned()));
            }
            items.sort_by(|a, b| {
                a.1.cmp(&b.1)
                    .then_with(|| a.2.cmp(&b.2))
                    .then_with(|| b.3.cmp(&a.3))
            });
            for (cid, _, _, name) in items {
                map.insert(cid, Cow::Owned(name));
            }
        }
    }
    Ok(map)
}

pub(crate) fn cmd_describe(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut select = SelectRef::AnnotatedTags;
    let mut always = false;
    let mut long = false;
    let mut exact_match = false;
    let mut first_parent = false;
    let mut abbrev: Option<usize> = None;
    let mut max_candidates: Option<usize> = None;
    let mut dirty_suffix: Option<String> = None;
    let mut match_globs: Vec<String> = Vec::new();
    let mut exclude_globs: Vec<String> = Vec::new();
    let mut revs: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a.starts_with('-') {
            match a.as_str() {
                "--tags" => select = SelectRef::AllTags,
                "--all" => select = SelectRef::AllRefs,
                "--always" => always = true,
                "--long" => long = true,
                "--exact-match" => exact_match = true,
                "--first-parent" => first_parent = true,
                "--dirty" => dirty_suffix = Some("-dirty".to_string()),
                s if s.starts_with("--dirty=") => {
                    dirty_suffix = Some(s["--dirty=".len()..].to_string());
                }
                "--abbrev" if i + 1 < args.len() => {
                    i += 1;
                    abbrev = args[i].parse::<usize>().ok();
                }
                s if s.starts_with("--abbrev=") => {
                    abbrev = s["--abbrev=".len()..].parse::<usize>().ok();
                }
                "--candidates" if i + 1 < args.len() => {
                    i += 1;
                    max_candidates = args[i].parse::<usize>().ok();
                }
                s if s.starts_with("--candidates=") => {
                    max_candidates = s["--candidates=".len()..].parse::<usize>().ok();
                }
                "--match" if i + 1 < args.len() => {
                    i += 1;
                    match_globs.push(args[i].clone());
                }
                s if s.starts_with("--match=") => {
                    match_globs.push(s["--match=".len()..].to_string());
                }
                "--exclude" if i + 1 < args.len() => {
                    i += 1;
                    exclude_globs.push(args[i].clone());
                }
                s if s.starts_with("--exclude=") => {
                    exclude_globs.push(s["--exclude=".len()..].to_string());
                }
                other => return fallback_os(&format!("describe option '{other}'")),
            }
        } else {
            revs.push(a.clone());
        }
        i += 1;
    }

    if dirty_suffix.is_some() && !revs.is_empty() {
        eprintln!("fatal: --dirty is incompatible with commit-ishes");
        return exit_with_code(128);
    }

    let targets: Vec<String> = if revs.is_empty() {
        vec!["HEAD".to_string()]
    } else {
        revs
    };

    let use_custom_names = !match_globs.is_empty() || !exclude_globs.is_empty();
    let custom_names = if use_custom_names {
        match collect_filtered_describe_names(repo, select, &match_globs, &exclude_globs) {
            Ok(m) => Some(m),
            Err(e) => {
                eprintln!("{e}");
                return exit_with_code(128);
            }
        }
    } else {
        None
    };

    let dirty_active = if let Some(ref suf) = dirty_suffix {
        if repo.is_dirty().unwrap_or(false) {
            Some(suf.clone())
        } else {
            None
        }
    } else {
        None
    };

    for spec in &targets {
        let commit_id = match resolve_commit_id(repo, spec) {
            Ok(id) => id,
            Err(e) => {
                eprintln!("{e}");
                return exit_with_code(128);
            }
        };

        let mut format = if let Some(ref names) = custom_names {
            let cache = repo.commit_graph_if_enabled().ok().flatten();
            let mut graph = repo.revision_graph(cache.as_ref());
            let outcome = match gix::revision::plumbing::describe(
                &commit_id,
                &mut graph,
                gix::revision::plumbing::describe::Options {
                    name_by_oid: names.clone(),
                    fallback_to_oid: always && !exact_match,
                    first_parent,
                    max_candidates: max_candidates.unwrap_or(10),
                },
            ) {
                Ok(Some(o)) => o,
                Ok(None) => {
                    eprintln!("fatal: No names found, cannot describe anything.");
                    return exit_with_code(128);
                }
                Err(e) => {
                    eprintln!("fatal: {e}");
                    return exit_with_code(128);
                }
            };
            let hex_len = abbrev.unwrap_or(7);
            let mut fmt = outcome.into_format(hex_len);
            fmt.dirty_suffix = dirty_active.clone();
            fmt
        } else {
            let Ok(commit) = repo.find_commit(commit_id) else {
                eprintln!("fatal: Not a valid commit {spec}");
                return exit_with_code(128);
            };
            let mut plat = commit
                .describe()
                .names(select)
                .id_as_fallback(always && !exact_match)
                .traverse_first_parent(first_parent);
            if let Some(mc) = max_candidates {
                plat = plat.max_candidates(mc);
            }
            let res = match plat.try_resolve() {
                Ok(Some(r)) => r,
                Ok(None) => {
                    eprintln!("fatal: No names found, cannot describe anything.");
                    return exit_with_code(128);
                }
                Err(e) => {
                    eprintln!("fatal: {e}");
                    return exit_with_code(128);
                }
            };
            let mut fmt = match res.format() {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("fatal: {e}");
                    return exit_with_code(128);
                }
            };
            if let Some(a_len) = abbrev {
                fmt.hex_len = a_len;
            }
            fmt.dirty_suffix = dirty_active.clone();
            fmt
        };

        if exact_match && (format.name.is_none() || format.depth != 0) {
            eprintln!("fatal: no tag exactly matches '{commit_id}'");
            return exit_with_code(128);
        }

        if abbrev == Some(0) && !long {
            if let Some(ref name) = format.name {
                let ds = format.dirty_suffix.as_deref().unwrap_or("");
                println!("{}{ds}", name.to_str_lossy());
                continue;
            }
        }

        if long {
            format.long(true);
        }
        println!("{format}");
    }

    ExitCode::SUCCESS
}

// ==================== 6. git shortlog ====================

pub(crate) fn cmd_shortlog(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut summary = false;
    let mut numbered = false;
    let mut show_email = false;
    let mut use_committer = false;
    let mut all_refs = false;
    let mut no_merges = false;
    let mut merges_only = false;
    let mut limit: Option<usize> = None;
    let mut revs: Vec<String> = Vec::new();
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
            match a.as_str() {
                "-s" | "--summary" => summary = true,
                "-n" | "--numbered" => numbered = true,
                "-e" | "--email" => show_email = true,
                "-c" | "--committer" => use_committer = true,
                "--all" => all_refs = true,
                "--no-merges" => no_merges = true,
                "--merges" => merges_only = true,
                "--no-color" | "--color=never" => {}
                "--max-count" if i + 1 < args.len() => {
                    i += 1;
                    limit = args[i].parse::<usize>().ok();
                }
                s if s.starts_with("--max-count=") => {
                    limit = s["--max-count=".len()..].parse::<usize>().ok();
                }
                s if s.len() > 1 && s[1..].bytes().all(|b| b.is_ascii_digit()) => {
                    limit = s[1..].parse::<usize>().ok();
                }
                s if s.len() > 2 && !s.starts_with("--") && s[1..].chars().all(|c| matches!(c, 's' | 'n' | 'e' | 'c')) => {
                    for ch in s[1..].chars() {
                        match ch {
                            's' => summary = true,
                            'n' => numbered = true,
                            'e' => show_email = true,
                            'c' => use_committer = true,
                            _ => {}
                        }
                    }
                }
                other => return fallback_os(&format!("shortlog option '{other}'")),
            }
            i += 1;
            continue;
        }
        if in_paths {
            pathspecs.push(a.clone());
        } else {
            revs.push(a.clone());
        }
        i += 1;
    }

    let mut tips: Vec<gix::ObjectId> = Vec::new();
    let mut hidden: Vec<gix::ObjectId> = Vec::new();

    if all_refs {
        if let Ok(refs) = repo.references() {
            if let Ok(all) = refs.all() {
                for mut r in all.flatten() {
                    if let Ok(id) = r.peel_to_id() {
                        if let Ok(obj) = repo.find_object(id.detach()) {
                            if obj.kind == Kind::Commit {
                                tips.push(id.detach());
                            }
                        }
                    }
                }
            }
        }
    }

    if revs.is_empty() && !all_refs {
        match repo.head_id() {
            Ok(id) => tips.push(id.detach()),
            Err(_) => return ExitCode::SUCCESS,
        }
    } else {
        for r in &revs {
            if let Some((l, right)) = r.split_once("...") {
                let l_spec = if l.is_empty() { "HEAD" } else { l };
                let r_spec = if right.is_empty() { "HEAD" } else { right };
                let (Ok(lid), Ok(rid)) = (resolve_commit_id(repo, l_spec), resolve_commit_id(repo, r_spec)) else {
                    eprintln!("fatal: bad revision '{r}'");
                    return exit_with_code(128);
                };
                tips.push(lid);
                tips.push(rid);
                if let Ok(bases) = repo.merge_bases_many(lid, &[rid]) {
                    for b in bases {
                        hidden.push(b.detach());
                    }
                }
            } else if let Some((l, right)) = r.split_once("..") {
                let r_spec = if right.is_empty() { "HEAD" } else { right };
                match resolve_commit_id(repo, r_spec) {
                    Ok(rid) => tips.push(rid),
                    Err(e) => {
                        eprintln!("{e}");
                        return exit_with_code(128);
                    }
                }
                if !l.is_empty() {
                    match resolve_commit_id(repo, l) {
                        Ok(lid) => hidden.push(lid),
                        Err(e) => {
                            eprintln!("{e}");
                            return exit_with_code(128);
                        }
                    }
                }
            } else if let Some(neg) = r.strip_prefix('^') {
                match resolve_commit_id(repo, neg) {
                    Ok(id) => hidden.push(id),
                    Err(e) => {
                        eprintln!("{e}");
                        return exit_with_code(128);
                    }
                }
            } else {
                match resolve_commit_id(repo, r) {
                    Ok(id) => tips.push(id),
                    Err(e) => {
                        eprintln!("{e}");
                        return exit_with_code(128);
                    }
                }
            }
        }
    }

    if tips.is_empty() {
        return ExitCode::SUCCESS;
    }

    let mut walk = repo.rev_walk(tips);
    if !hidden.is_empty() {
        walk = walk.with_hidden(hidden);
    }
    let Ok(iter) = walk.all() else {
        return exit_with_code(128);
    };

    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut seen_commits = 0usize;

    for info in iter.flatten() {
        let Ok(commit) = repo.find_commit(info.id) else {
            continue;
        };
        let parent_count = commit.parent_ids().count();
        if no_merges && parent_count > 1 {
            continue;
        }
        if merges_only && parent_count <= 1 {
            continue;
        }

        if !pathspecs.is_empty() {
            let Ok(cur_tree) = commit.tree_id() else {
                continue;
            };
            let mut cur_blobs = BTreeMap::new();
            let _ = collect_tree_blobs(repo, cur_tree.detach(), "", &mut cur_blobs);
            let mut parent_blobs = BTreeMap::new();
            if let Some(pid) = commit.parent_ids().next() {
                if let Ok(pc) = repo.find_commit(pid) {
                    if let Ok(pt) = pc.tree_id() {
                        let _ = collect_tree_blobs(repo, pt.detach(), "", &mut parent_blobs);
                    }
                }
            }
            let touched = cur_blobs.iter().any(|(p, (oid, _))| {
                matches_pathspecs(p, &pathspecs)
                    && parent_blobs.get(p).map(|(po, _)| po != oid).unwrap_or(true)
            }) || parent_blobs.keys().any(|p| {
                matches_pathspecs(p, &pathspecs) && !cur_blobs.contains_key(p)
            });
            if !touched {
                continue;
            }
        }

        let sig = if use_committer {
            commit.committer().ok()
        } else {
            commit.author().ok()
        };
        let key = match sig {
            Some(s) => {
                let name = s.name.to_str_lossy();
                if show_email {
                    format!("{name} <{}>", s.email.to_str_lossy())
                } else {
                    name.into_owned()
                }
            }
            None => "unknown".to_string(),
        };
        let subj = commit
            .message_raw_sloppy()
            .lines()
            .next()
            .map(|l| l.to_str_lossy().into_owned())
            .unwrap_or_default();
        groups.entry(key).or_default().push(subj);
        seen_commits += 1;
        if let Some(max) = limit {
            if seen_commits >= max {
                break;
            }
        }
    }

    let mut ordered: Vec<(String, Vec<String>)> = groups.into_iter().collect();
    if numbered {
        ordered.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
    }

    for (author, subjects) in ordered {
        if summary {
            println!("{:>6}\t{author}", subjects.len());
        } else {
            println!("{author} ({}):", subjects.len());
            for s in subjects {
                println!("      {s}");
            }
            println!();
        }
    }

    ExitCode::SUCCESS
}

// ==================== 7. git diff-tree ====================

fn collect_direct_tree_entries(
    repo: &gix::Repository,
    tree_id: gix::ObjectId,
) -> Result<BTreeMap<String, (gix::ObjectId, u32)>, String> {
    let obj = repo.find_object(tree_id).map_err(|e| format!("fatal: {e}"))?;
    let tree = obj.try_into_tree().map_err(|e| format!("fatal: {e}"))?;
    let mut out = BTreeMap::new();
    for entry in tree.iter() {
        let entry = entry.map_err(|e| format!("fatal: {e}"))?;
        let name = entry.filename().to_str_lossy().into_owned();
        out.insert(name, (entry.object_id(), u32::from(entry.mode().value())));
    }
    Ok(out)
}

pub(crate) fn cmd_diff_tree(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut recursive = false;
    let mut root = false;
    let mut no_commit_id = false;
    let mut name_only = false;
    let mut name_status = false;
    let mut stat = false;
    let mut numstat = false;
    let mut patch = false;
    let mut first_parent_merge = false;
    let mut zero = false;
    let mut abbrev: Option<usize> = None;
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
                "-r" => recursive = true,
                "-t" => {}
                "--root" => root = true,
                "--no-commit-id" => no_commit_id = true,
                "--name-only" => name_only = true,
                "--name-status" => name_status = true,
                "--stat" => stat = true,
                "--numstat" => numstat = true,
                "--raw" => {}
                "-p" | "-u" | "--patch" => patch = true,
                "-m" | "--first-parent" => first_parent_merge = true,
                "-z" => zero = true,
                "--abbrev" => abbrev = Some(7),
                s if s.starts_with("--abbrev=") => {
                    abbrev = s["--abbrev=".len()..].parse::<usize>().ok();
                }
                s if s.starts_with("-U") => {
                    context = s[2..].parse::<u32>().unwrap_or(3);
                }
                s if s.starts_with("--unified=") => {
                    context = s["--unified=".len()..].parse::<u32>().unwrap_or(3);
                }
                "--no-color" | "--color=never" => {}
                s if s.len() > 2 && !s.starts_with("--") && s[1..].chars().all(|c| matches!(c, 'r' | 't' | 'p' | 'u' | 'm' | 'z')) => {
                    for ch in s[1..].chars() {
                        match ch {
                            'r' => recursive = true,
                            'p' | 'u' => patch = true,
                            'm' => first_parent_merge = true,
                            'z' => zero = true,
                            't' => {}
                            _ => {}
                        }
                    }
                }
                other => return fallback_os(&format!("diff-tree option '{other}'")),
            }
            continue;
        }
        if in_paths {
            pathspecs.push(a.clone());
        } else if revs.len() < 2 && resolve_tree_id(repo, a).is_ok() {
            revs.push(a.clone());
        } else {
            pathspecs.push(a.clone());
        }
    }

    if revs.is_empty() {
        eprintln!("usage: git diff-tree [-r] [--root] [--no-commit-id] [--name-only|--name-status|--stat|--numstat|-p] <tree-ish> [<tree-ish>]");
        return exit_with_code(129);
    }

    let load_entries = |tree_id: gix::ObjectId| -> Result<BTreeMap<String, (gix::ObjectId, u32)>, String> {
        if recursive {
            let mut map = BTreeMap::new();
            collect_tree_blobs(repo, tree_id, "", &mut map)?;
            Ok(map)
        } else {
            collect_direct_tree_entries(repo, tree_id)
        }
    };

    let mut commit_header: Option<gix::ObjectId> = None;
    let (old_entries, new_entries) = if revs.len() >= 2 {
        let t1 = match resolve_tree_id(repo, &revs[0]) {
            Ok(id) => id,
            Err(e) => {
                eprintln!("{e}");
                return exit_with_code(128);
            }
        };
        let t2 = match resolve_tree_id(repo, &revs[1]) {
            Ok(id) => id,
            Err(e) => {
                eprintln!("{e}");
                return exit_with_code(128);
            }
        };
        match (load_entries(t1), load_entries(t2)) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(e), _) | (_, Err(e)) => {
                eprintln!("{e}");
                return exit_with_code(128);
            }
        }
    } else {
        let commit_id = match resolve_commit_id(repo, &revs[0]) {
            Ok(id) => id,
            Err(e) => {
                eprintln!("{e}");
                return exit_with_code(128);
            }
        };
        let Ok(commit) = repo.find_commit(commit_id) else {
            return exit_with_code(128);
        };
        let parents: Vec<gix::ObjectId> = commit.parent_ids().map(|id| id.detach()).collect();
        if parents.is_empty() && !root {
            return ExitCode::SUCCESS;
        }
        if parents.len() > 1 && !first_parent_merge {
            return ExitCode::SUCCESS;
        }
        commit_header = Some(commit_id);
        let new_tree = match commit.tree_id() {
            Ok(tid) => tid.detach(),
            Err(e) => {
                eprintln!("fatal: {e}");
                return exit_with_code(128);
            }
        };
        let old_map = if let Some(pid) = parents.first() {
            let Ok(pc) = repo.find_commit(*pid) else {
                return exit_with_code(128);
            };
            let Ok(pt) = pc.tree_id() else {
                return exit_with_code(128);
            };
            match load_entries(pt.detach()) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("{e}");
                    return exit_with_code(128);
                }
            }
        } else {
            BTreeMap::new()
        };
        let new_map = match load_entries(new_tree) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("{e}");
                return exit_with_code(128);
            }
        };
        (old_map, new_map)
    };

    let mut all_paths: Vec<String> = old_entries
        .keys()
        .chain(new_entries.keys())
        .cloned()
        .collect();
    all_paths.sort();
    all_paths.dedup();

    let fmt_oid = |oid: Option<gix::ObjectId>| -> String {
        match oid {
            Some(id) => match abbrev {
                Some(n) => short_hex(&id, n.max(4)),
                None => id.to_string(),
            },
            None => match abbrev {
                Some(n) => "0".repeat(n.max(4)),
                None => "0".repeat(40),
            },
        }
    };

    let mut diff_rows: Vec<(char, String, Option<(gix::ObjectId, u32)>, Option<(gix::ObjectId, u32)>)> = Vec::new();
    for p in all_paths {
        if !matches_pathspecs(&p, &pathspecs) {
            continue;
        }
        let o = old_entries.get(&p).copied();
        let n = new_entries.get(&p).copied();
        if o == n {
            continue;
        }
        let st = match (o, n) {
            (None, Some(_)) => 'A',
            (Some(_), None) => 'D',
            _ => 'M',
        };
        diff_rows.push((st, p, o, n));
    }

    if diff_rows.is_empty() {
        return ExitCode::SUCCESS;
    }

    let term = if zero { '\0' } else { '\n' };
    if let Some(cid) = commit_header {
        if !no_commit_id {
            print!("{cid}{term}");
        }
    }

    for (st, p, o, n) in diff_rows {
        if name_only {
            print!("{p}{term}");
        } else if name_status {
            if zero {
                print!("{st}\0{p}\0");
            } else {
                println!("{st}\t{p}");
            }
        } else if numstat {
            let ob = o.and_then(|(id, _)| repo.find_object(id).ok().map(|obj| obj.data.clone()));
            let nb = n.and_then(|(id, _)| repo.find_object(id).ok().map(|obj| obj.data.clone()));
            let (add, del) = count_diff_lines(ob.as_deref().unwrap_or(&[]), nb.as_deref().unwrap_or(&[]));
            print!("{add}\t{del}\t{p}{term}");
        } else if stat {
            let ob = o.and_then(|(id, _)| repo.find_object(id).ok().map(|obj| obj.data.clone()));
            let nb = n.and_then(|(id, _)| repo.find_object(id).ok().map(|obj| obj.data.clone()));
            let (add, del) = count_diff_lines(ob.as_deref().unwrap_or(&[]), nb.as_deref().unwrap_or(&[]));
            println!(" {p} | {} {}{}", add + del, "+".repeat(add.min(20)), "-".repeat(del.min(20)));
        } else if patch {
            let ob = o.and_then(|(id, _)| repo.find_object(id).ok().map(|obj| obj.data.clone()));
            let nb = n.and_then(|(id, _)| repo.find_object(id).ok().map(|obj| obj.data.clone()));
            print!("{}", unified_diff_bytes(&p, ob.as_deref(), nb.as_deref(), context));
        } else {
            let om = o.map(|(_, m)| m).unwrap_or(0);
            let nm = n.map(|(_, m)| m).unwrap_or(0);
            let oo = fmt_oid(o.map(|(id, _)| id));
            let no = fmt_oid(n.map(|(id, _)| id));
            if zero {
                print!(":{om:06o} {nm:06o} {oo} {no} {st}\0{p}\0");
            } else {
                println!(":{om:06o} {nm:06o} {oo} {no} {st}\t{p}");
            }
        }
    }

    ExitCode::SUCCESS
}

// ==================== 8. git grep ====================

#[derive(Clone, Copy, PartialEq, Eq)]
enum GrepPatternMode {
    Basic,
    Extended,
    Fixed,
}

pub(crate) fn cmd_grep(repo: &gix::Repository, args: &[String]) -> ExitCode {
    let mut cached = false;
    let mut ignore_case = false;
    let mut invert_match = false;
    let mut line_number = false;
    let mut files_with_matches = false;
    let mut files_without_match = false;
    let mut count_only = false;
    let mut show_filename: Option<bool> = None;
    let mut pattern_mode = GrepPatternMode::Basic;
    let mut word_regexp = false;
    let mut quiet = false;
    let mut skip_binary = false;
    let mut only_matching = false;
    let mut full_name = false;
    let mut max_count: Option<usize> = None;
    let mut before_ctx: usize = 0;
    let mut after_ctx: usize = 0;
    let mut patterns: Vec<String> = Vec::new();
    let mut positional: Vec<String> = Vec::new();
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
        if !in_paths && a.starts_with('-') && a.len() > 1 {
            match a.as_str() {
                "--cached" => cached = true,
                "-i" | "--ignore-case" => ignore_case = true,
                "-v" | "--invert-match" => invert_match = true,
                "-n" | "--line-number" => line_number = true,
                "-l" | "--files-with-matches" | "--name-only" => files_with_matches = true,
                "-L" | "--files-without-match" => files_without_match = true,
                "-c" | "--count" => count_only = true,
                "-h" => show_filename = Some(false),
                "-H" => show_filename = Some(true),
                "-F" | "--fixed-strings" => pattern_mode = GrepPatternMode::Fixed,
                "-E" | "--extended-regexp" => pattern_mode = GrepPatternMode::Extended,
                "-G" | "--basic-regexp" => pattern_mode = GrepPatternMode::Basic,
                "-w" | "--word-regexp" => word_regexp = true,
                "-q" | "--quiet" => quiet = true,
                "-I" => skip_binary = true,
                "-o" | "--only-matching" => only_matching = true,
                "--full-name" => full_name = true,
                "--no-color" | "--color=never" => {}
                "-e" if i + 1 < args.len() => {
                    i += 1;
                    patterns.push(args[i].clone());
                }
                s if s.starts_with("--regexp=") => {
                    patterns.push(s["--regexp=".len()..].to_string());
                }
                "-m" | "--max-count" if i + 1 < args.len() => {
                    i += 1;
                    max_count = args[i].parse::<usize>().ok();
                }
                s if s.starts_with("--max-count=") => {
                    max_count = s["--max-count=".len()..].parse::<usize>().ok();
                }
                "-A" | "--after-context" if i + 1 < args.len() => {
                    i += 1;
                    after_ctx = args[i].parse::<usize>().unwrap_or(0);
                }
                s if s.starts_with("--after-context=") => {
                    after_ctx = s["--after-context=".len()..].parse::<usize>().unwrap_or(0);
                }
                s if s.starts_with("-A") && s[2..].bytes().all(|b| b.is_ascii_digit()) => {
                    after_ctx = s[2..].parse::<usize>().unwrap_or(0);
                }
                "-B" | "--before-context" if i + 1 < args.len() => {
                    i += 1;
                    before_ctx = args[i].parse::<usize>().unwrap_or(0);
                }
                s if s.starts_with("--before-context=") => {
                    before_ctx = s["--before-context=".len()..].parse::<usize>().unwrap_or(0);
                }
                s if s.starts_with("-B") && s[2..].bytes().all(|b| b.is_ascii_digit()) => {
                    before_ctx = s[2..].parse::<usize>().unwrap_or(0);
                }
                "-C" | "--context" if i + 1 < args.len() => {
                    i += 1;
                    let n = args[i].parse::<usize>().unwrap_or(0);
                    before_ctx = n;
                    after_ctx = n;
                }
                s if s.starts_with("--context=") => {
                    let n = s["--context=".len()..].parse::<usize>().unwrap_or(0);
                    before_ctx = n;
                    after_ctx = n;
                }
                s if s.starts_with("-C") && s[2..].bytes().all(|b| b.is_ascii_digit()) => {
                    let n = s[2..].parse::<usize>().unwrap_or(0);
                    before_ctx = n;
                    after_ctx = n;
                }
                s if !s.starts_with("--")
                    && s[1..].chars().all(|c| {
                        matches!(c, 'i' | 'v' | 'n' | 'l' | 'L' | 'c' | 'h' | 'H' | 'F' | 'E' | 'G' | 'w' | 'q' | 'I' | 'o')
                    }) =>
                {
                    for ch in s[1..].chars() {
                        match ch {
                            'i' => ignore_case = true,
                            'v' => invert_match = true,
                            'n' => line_number = true,
                            'l' => files_with_matches = true,
                            'L' => files_without_match = true,
                            'c' => count_only = true,
                            'h' => show_filename = Some(false),
                            'H' => show_filename = Some(true),
                            'F' => pattern_mode = GrepPatternMode::Fixed,
                            'E' => pattern_mode = GrepPatternMode::Extended,
                            'G' => pattern_mode = GrepPatternMode::Basic,
                            'w' => word_regexp = true,
                            'q' => quiet = true,
                            'I' => skip_binary = true,
                            'o' => only_matching = true,
                            _ => {}
                        }
                    }
                }
                other => return fallback_os(&format!("grep option '{other}'")),
            }
            i += 1;
            continue;
        }
        if in_paths {
            pathspecs.push(a.clone());
        } else {
            positional.push(a.clone());
        }
        i += 1;
    }

    let mut pos_iter = positional.into_iter();
    if patterns.is_empty() {
        let Some(first) = pos_iter.next() else {
            eprintln!("usage: git grep [<options>] [-e] <pattern> [<rev>...] [[--] <path>...]");
            return exit_with_code(129);
        };
        patterns.push(first);
    }

    // Disambiguate remaining positional args before `--` into tree-ishes vs pathspecs
    let mut tree_specs: Vec<(String, gix::ObjectId)> = Vec::new();
    let mut pre_dd_pathspecs: Vec<String> = Vec::new();
    let wt_dir = repo.workdir().map(|p| p.to_path_buf());
    for arg in pos_iter {
        if pre_dd_pathspecs.is_empty() {
            let exists_in_wt = wt_dir
                .as_ref()
                .map(|wt| wt.join(&arg).exists())
                .unwrap_or(false);
            if !exists_in_wt {
                if let Ok(tid) = resolve_tree_id(repo, &arg) {
                    tree_specs.push((arg, tid));
                    continue;
                }
            }
        }
        pre_dd_pathspecs.push(arg);
    }
    pre_dd_pathspecs.extend(pathspecs);
    let pathspecs = pre_dd_pathspecs;

    // Build compiled regexes
    let mut regexes = Vec::with_capacity(patterns.len());
    for raw_pat in &patterns {
        let mut expr = match pattern_mode {
            GrepPatternMode::Fixed => regex::escape(raw_pat),
            GrepPatternMode::Extended => raw_pat.clone(),
            GrepPatternMode::Basic => bre_to_ere(raw_pat),
        };
        if word_regexp {
            expr = format!(r"\b(?:{expr})\b");
        }
        let re = match RegexBuilder::new(&expr).case_insensitive(ignore_case).build() {
            Ok(r) => r,
            Err(e) => {
                eprintln!("fatal: invalid regex '{raw_pat}': {e}");
                return exit_with_code(128);
            }
        };
        regexes.push(re);
    }

    let cwd_prefix = if full_name {
        String::new()
    } else {
        cwd_rel_prefix(repo)
    };

    // Normalize pathspecs relative to cwd_prefix
    let effective_pathspecs: Vec<String> = if cwd_prefix.is_empty() {
        pathspecs
    } else if pathspecs.is_empty() {
        vec![cwd_prefix.clone()]
    } else {
        pathspecs
            .into_iter()
            .map(|p| {
                let clean = p.trim_start_matches("./");
                if clean.is_empty() || clean == "." {
                    cwd_prefix.clone()
                } else {
                    format!("{cwd_prefix}/{clean}")
                }
            })
            .collect()
    };

    let format_display_path = |prefix: Option<&str>, repo_path: &str| -> String {
        let rel = if !cwd_prefix.is_empty() {
            repo_path
                .strip_prefix(&format!("{cwd_prefix}/"))
                .unwrap_or(repo_path)
        } else {
            repo_path
        };
        match prefix {
            Some(rev) => format!("{rev}:{rel}"),
            None => rel.to_string(),
        }
    };

    let print_filename = show_filename.unwrap_or(true);
    let mut any_match = false;

    let mut search_file = |display_path: &str, bytes: &[u8]| -> bool {
        if is_binary(bytes) {
            if skip_binary {
                return false;
            }
            let text = String::from_utf8_lossy(bytes);
            let matched = regexes.iter().any(|re| re.is_match(&text));
            let hit = if invert_match { !matched } else { matched };
            if hit {
                any_match = true;
                if quiet {
                    return true;
                }
                if files_with_matches {
                    println!("{display_path}");
                } else if !files_without_match && !count_only {
                    println!("Binary file {display_path} matches");
                }
            } else if files_without_match {
                any_match = true;
                if !quiet {
                    println!("{display_path}");
                }
            }
            return false;
        }

        let text = String::from_utf8_lossy(bytes);
        let lines: Vec<&str> = text.split('\n').collect();
        // Drop trailing empty element if file ends with '\n'
        let line_slice: &[&str] = if text.ends_with('\n') && !lines.is_empty() {
            &lines[..lines.len() - 1]
        } else {
            &lines
        };

        let mut matching_indices: Vec<usize> = Vec::new();
        for (idx, line) in line_slice.iter().enumerate() {
            let line_clean = line.strip_suffix('\r').unwrap_or(line);
            let raw_hit = regexes.iter().any(|re| re.is_match(line_clean));
            let hit = if invert_match { !raw_hit } else { raw_hit };
            if hit {
                matching_indices.push(idx);
                if let Some(mc) = max_count {
                    if matching_indices.len() >= mc {
                        break;
                    }
                }
            }
        }

        if files_without_match {
            if matching_indices.is_empty() {
                any_match = true;
                if quiet {
                    return true;
                }
                println!("{display_path}");
            }
            return false;
        }

        if matching_indices.is_empty() {
            return false;
        }

        any_match = true;
        if quiet {
            return true;
        }

        if files_with_matches {
            println!("{display_path}");
            return false;
        }

        if count_only {
            if print_filename {
                println!("{display_path}:{}", matching_indices.len());
            } else {
                println!("{}", matching_indices.len());
            }
            return false;
        }

        if only_matching && !invert_match {
            for idx in matching_indices {
                let line_clean = line_slice[idx].strip_suffix('\r').unwrap_or(line_slice[idx]);
                for re in &regexes {
                    for m in re.find_iter(line_clean) {
                        if print_filename {
                            print!("{display_path}:");
                        }
                        if line_number {
                            print!("{}:", idx + 1);
                        }
                        println!("{}", m.as_str());
                    }
                }
            }
            return false;
        }

        if before_ctx == 0 && after_ctx == 0 {
            for idx in matching_indices {
                let line_clean = line_slice[idx].strip_suffix('\r').unwrap_or(line_slice[idx]);
                if print_filename {
                    print!("{display_path}:");
                }
                if line_number {
                    print!("{}:", idx + 1);
                }
                println!("{line_clean}");
            }
            return false;
        }

        // Context lines (`-A`, `-B`, `-C`)
        let match_set: HashSet<usize> = matching_indices.iter().copied().collect();
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        for &idx in &matching_indices {
            let start = idx.saturating_sub(before_ctx);
            let end = (idx + after_ctx).min(line_slice.len().saturating_sub(1));
            if let Some(last) = ranges.last_mut() {
                if start <= last.1 + 1 {
                    last.1 = last.1.max(end);
                    continue;
                }
            }
            ranges.push((start, end));
        }

        for (r_idx, (start, end)) in ranges.iter().enumerate() {
            if r_idx > 0 {
                println!("--");
            }
            for idx in *start..=*end {
                let is_m = match_set.contains(&idx);
                let sep = if is_m { ':' } else { '-' };
                let line_clean = line_slice[idx].strip_suffix('\r').unwrap_or(line_slice[idx]);
                if print_filename {
                    print!("{display_path}{sep}");
                }
                if line_number {
                    print!("{}{sep}", idx + 1);
                }
                println!("{line_clean}");
            }
        }
        false
    };

    if !tree_specs.is_empty() {
        for (rev_label, tree_id) in tree_specs {
            let mut blobs = BTreeMap::new();
            if let Err(e) = collect_tree_blobs(repo, tree_id, "", &mut blobs) {
                eprintln!("{e}");
                return exit_with_code(128);
            }
            for (path, (oid, _)) in blobs {
                if !matches_pathspecs(&path, &effective_pathspecs) {
                    continue;
                }
                let Ok(obj) = repo.find_object(oid) else {
                    continue;
                };
                let disp = format_display_path(Some(&rev_label), &path);
                if search_file(&disp, &obj.data) {
                    return ExitCode::SUCCESS;
                }
            }
        }
    } else if cached {
        let blobs = match index_blobs(repo) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("{e}");
                return exit_with_code(128);
            }
        };
        for (path, (oid, _)) in blobs {
            if !matches_pathspecs(&path, &effective_pathspecs) {
                continue;
            }
            let Ok(obj) = repo.find_object(oid) else {
                continue;
            };
            let disp = format_display_path(None, &path);
            if search_file(&disp, &obj.data) {
                return ExitCode::SUCCESS;
            }
        }
    } else {
        let Some(wt) = repo.workdir() else {
            eprintln!("fatal: this operation must be run in a work tree");
            return exit_with_code(128);
        };
        let blobs = match index_blobs(repo) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("{e}");
                return exit_with_code(128);
            }
        };
        for path in blobs.keys() {
            if !matches_pathspecs(path, &effective_pathspecs) {
                continue;
            }
            let Ok(bytes) = std::fs::read(wt.join(path)) else {
                continue;
            };
            let disp = format_display_path(None, path);
            if search_file(&disp, &bytes) {
                return ExitCode::SUCCESS;
            }
        }
    }

    if any_match {
        ExitCode::SUCCESS
    } else {
        exit_with_code(1)
    }
}
