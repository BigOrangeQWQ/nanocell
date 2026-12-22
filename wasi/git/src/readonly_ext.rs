use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::process::ExitCode;

use gix::bstr::{BStr, ByteSlice};
use gix::commit::describe::SelectRef;
use gix::object::Kind;
use gix::refs::TargetRef;
use lexopt::prelude::*;
use regex::RegexBuilder;

use crate::{
    DiffOutputMode, check_color_never, collect_tree_blobs, diff_blob_maps, emit_diff_entry,
    exit_with_code, fallback_arg, fallback_l3, index_blobs, is_binary, matches_pathspecs,
    opt_maybe_val_str, opt_val_str, parse_rev_range, short_hex, split_and_normalize_args,
};

// ==================== Shared Helpers ====================

pub(crate) fn resolve_commit_id(repo: &gix::Repository, spec: &str) -> Result<gix::ObjectId, String> {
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

pub(crate) fn resolve_tree_id(repo: &gix::Repository, spec: &str) -> Result<gix::ObjectId, String> {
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

fn resolve_opt_commit(
    repo: &gix::Repository,
    spec: &Option<String>,
) -> Result<Option<gix::ObjectId>, String> {
    spec.as_deref()
        .map(|rev| resolve_commit_id(repo, rev))
        .transpose()
}

/// Follow symbolic references (without peeling annotated tags) to the direct target OID.
fn ref_direct_oid(r: &mut gix::Reference<'_>) -> Option<gix::ObjectId> {
    r.follow_to_object().ok().map(|id| id.detach())
}

/// If `oid` is an annotated tag object, peel tag layers to its target OID and kind.
fn peel_tag_oid(repo: &gix::Repository, oid: gix::ObjectId) -> Option<(gix::ObjectId, Kind)> {
    let obj = repo.find_object(oid).ok()?;
    if obj.kind != Kind::Tag {
        return None;
    }
    let peeled = obj.peel_tags_to_end().ok()?;
    Some((peeled.id, peeled.kind))
}

fn format_date_mode(time: gix::date::Time, mode: Option<&str>) -> Option<String> {
    use gix::date::time::format as df;
    match mode {
        None | Some("default" | "iso" | "iso8601") => Some(time.format_or_unix(df::ISO8601)),
        Some("iso-strict" | "iso8601-strict") => Some(time.format_or_unix(df::ISO8601_STRICT)),
        Some("short") => Some(time.format_or_unix(df::SHORT)),
        Some("unix") => Some(time.format_or_unix(df::UNIX)),
        Some("raw") => Some(time.format_or_unix(df::RAW)),
        Some(_) => None,
    }
}

fn glob_match(pattern: &str, text: &str) -> bool {
    gix::glob::wildmatch(pattern.into(), text.into(), gix::glob::wildmatch::Mode::empty())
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
                '+' | '?' | '|' | '(' | ')' | '{' | '}' => out.push(next),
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

pub(crate) fn kind_name(kind: Kind) -> &'static str {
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

    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return fallback_l3(&format!("merge-base option '{e}'")),
    } {
        match arg {
            Short('a') | Long("all") => show_all = true,
            Long("is-ancestor") => is_ancestor = true,
            Long("octopus") => octopus = true,
            Long("independent") => independent = true,
            Value(v) => revs.push(v.to_string_lossy().into_owned()),
            other => return fallback_arg("merge-base", other),
        }
    }

    if is_ancestor {
        if revs.len() != 2 {
            eprintln!("usage: git merge-base --is-ancestor <commit> <commit>");
            return exit_with_code(129);
        }
        let (c1, c2) = match (resolve_commit_id(repo, &revs[0]), resolve_commit_id(repo, &revs[1]))
        {
            (Ok(a), Ok(b)) => (a, b),
            (Err(e), _) | (_, Err(e)) => {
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
        for (i, &cand) in unique.iter().enumerate() {
            let dominated = unique
                .iter()
                .enumerate()
                .any(|(j, &other)| i != j && repo.is_ancestor(cand, other).unwrap_or(false));
            if !dominated {
                println!("{cand}");
            }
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

    let (pre, post) = split_and_normalize_args(args, &[], |_| None);
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return fallback_l3(&format!("symbolic-ref option '{e}'")),
    } {
        match arg {
            Long("short") => short = true,
            Short('q') | Long("quiet") => quiet = true,
            Short('d') | Long("delete") | Short('m') => return fallback_l3("symbolic-ref write"),
            Value(v) => positional.push(v.to_string_lossy().into_owned()),
            other => return fallback_arg("symbolic-ref", other),
        }
    }
    positional.extend(post.iter().cloned());

    if positional.len() >= 2 {
        return fallback_l3("symbolic-ref write");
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

fn print_show_ref_entry(
    repo: &gix::Repository,
    name: &str,
    oid: gix::ObjectId,
    abbrev: Option<usize>,
    hash_only: bool,
    dereference: bool,
) {
    let fmt = |id: &gix::oid| match abbrev {
        Some(n) => short_hex(id, n.max(4)),
        None => id.to_hex().to_string(),
    };
    if hash_only {
        println!("{}", fmt(&oid));
    } else {
        println!("{} {name}", fmt(&oid));
    }
    if dereference {
        if let Some((peeled, _)) = peel_tag_oid(repo, oid) {
            if hash_only {
                println!("{}", fmt(&peeled));
            } else {
                println!("{} {name}^{{}}", fmt(&peeled));
            }
        }
    }
}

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

    let (pre, post) = split_and_normalize_args(args, &[], |_| None);
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return fallback_l3(&format!("show-ref option '{e}'")),
    } {
        match arg {
            Long("heads") => heads_only = true,
            Long("tags") => tags_only = true,
            Long("head") => include_head = true,
            Short('d') | Long("dereference") => dereference = true,
            Short('s') => hash_only = true,
            Long("hash") => {
                hash_only = true;
                if let Ok(Some(v)) = opt_maybe_val_str(&mut parser) {
                    abbrev = v.parse::<usize>().ok();
                }
            }
            Long("abbrev") => {
                abbrev = opt_maybe_val_str(&mut parser)
                    .ok()
                    .flatten()
                    .and_then(|v| v.parse::<usize>().ok())
                    .or(Some(7));
            }
            Short('q') | Long("quiet") => quiet = true,
            Long("verify") => verify = true,
            Long("exists") => exists_mode = true,
            Value(v) => patterns.push(v.to_string_lossy().into_owned()),
            other => return fallback_arg("show-ref", other),
        }
    }
    patterns.extend(post.iter().cloned());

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
                    .and_then(|mut r| ref_direct_oid(&mut r))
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
                print_show_ref_entry(repo, &name, oid, abbrev, hash_only, dereference);
            }
        }
        return ExitCode::SUCCESS;
    }

    let Ok(refs) = repo.references() else {
        return exit_with_code(128);
    };

    let mut entries: Vec<(String, gix::ObjectId)> = Vec::new();
    let mut push_ref = |mut r: gix::Reference<'_>| {
        let name = r.name().as_bstr().to_str_lossy().into_owned();
        if let Some(oid) = ref_direct_oid(&mut r) {
            entries.push((name, oid));
        }
    };

    if heads_only || tags_only {
        if heads_only {
            if let Ok(local) = refs.local_branches() {
                local.flatten().for_each(&mut push_ref);
            }
        }
        if tags_only {
            if let Ok(tags) = refs.tags() {
                tags.flatten().for_each(&mut push_ref);
            }
        }
    } else if let Ok(all) = refs.all() {
        all.flatten().for_each(&mut push_ref);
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
                name == *p
                    || (name.len() > p.len()
                        && name.ends_with(p.as_str())
                        && name.as_bytes()[name.len() - p.len() - 1] == b'/')
            });
            if !ok {
                continue;
            }
        }
        matched_any = true;
        if !quiet {
            print_show_ref_entry(repo, &name, oid, abbrev, hash_only, dereference);
        }
    }

    if matched_any {
        ExitCode::SUCCESS
    } else {
        exit_with_code(1)
    }
}

// ==================== 4. git for-each-ref ====================

#[derive(Default, Clone)]
struct SigInfo {
    name: String,
    email: String,
    time: Option<gix::date::Time>,
}

impl SigInfo {
    fn from_sig(sig: gix::actor::SignatureRef<'_>) -> Self {
        Self {
            name: sig.name.to_str_lossy().into_owned(),
            email: sig.email.to_str_lossy().into_owned(),
            time: sig.time().ok(),
        }
    }
}

#[derive(Clone, Copy)]
enum ActorKind {
    Author,
    Committer,
    Tagger,
    Creator,
}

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
    author: SigInfo,
    committer: SigInfo,
    tagger: SigInfo,
    creator: SigInfo,
    has_creator: bool,
    subject: String,
    body: String,
    contents: String,
    upstream: Option<String>,
    upstream_short: Option<String>,
}

impl RefRecord {
    fn sig(&self, kind: ActorKind) -> &SigInfo {
        match kind {
            ActorKind::Author => &self.author,
            ActorKind::Committer => &self.committer,
            ActorKind::Tagger => &self.tagger,
            ActorKind::Creator => &self.creator,
        }
    }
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
                tokens.push(FmtToken::Atom(parse_atom(atom)?));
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
        let ch = fmt[i..].chars().next().unwrap();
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
    ActorName(ActorKind),
    ActorEmail(ActorKind),
    ActorDate(ActorKind, Option<String>),
}

fn validate_date_mod(atom: &str, m: Option<&str>) -> Result<Option<String>, String> {
    if let Some(mode) = m {
        if format_date_mode(gix::date::Time::new(0, 0), Some(mode)).is_none() {
            return Err(format!("for-each-ref atom '{atom}'"));
        }
    }
    Ok(m.map(String::from))
}

fn parse_atom(atom: &str) -> Result<RefAtom, String> {
    let (base, mod_str) = match atom.split_once(':') {
        Some((b, m)) => (b, Some(m)),
        None => (atom, None),
    };
    let parse_short = |m: &str| -> Result<usize, String> {
        m["short=".len()..]
            .parse::<usize>()
            .map(|n| n.max(4))
            .map_err(|_| format!("for-each-ref atom '{atom}'"))
    };
    match (base, mod_str) {
        ("refname", None) => Ok(RefAtom::RefName),
        ("refname", Some("short")) => Ok(RefAtom::RefNameShort),
        ("refname", Some(m)) if m.starts_with("strip=") || m.starts_with("lstrip=") => {
            let num = m
                .split_once('=')
                .unwrap()
                .1
                .parse::<usize>()
                .map_err(|_| format!("for-each-ref atom '{atom}'"))?;
            Ok(RefAtom::RefNameStrip(num, false))
        }
        ("refname", Some(m)) if m.starts_with("rstrip=") => {
            let num = m
                .split_once('=')
                .unwrap()
                .1
                .parse::<usize>()
                .map_err(|_| format!("for-each-ref atom '{atom}'"))?;
            Ok(RefAtom::RefNameStrip(num, true))
        }
        ("objectname", None) => Ok(RefAtom::ObjectName),
        ("objectname", Some("short")) => Ok(RefAtom::ObjectNameShort(7)),
        ("objectname", Some(m)) if m.starts_with("short=") => {
            Ok(RefAtom::ObjectNameShort(parse_short(m)?))
        }
        ("objecttype", None) => Ok(RefAtom::ObjectType),
        ("objectsize", None) => Ok(RefAtom::ObjectSize),
        ("*objectname", None) => Ok(RefAtom::PeeledObjectName),
        ("*objectname", Some("short")) => Ok(RefAtom::PeeledObjectNameShort(7)),
        ("*objectname", Some(m)) if m.starts_with("short=") => {
            Ok(RefAtom::PeeledObjectNameShort(parse_short(m)?))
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
        ("authorname", None) => Ok(RefAtom::ActorName(ActorKind::Author)),
        ("committername", None) => Ok(RefAtom::ActorName(ActorKind::Committer)),
        ("taggername", None) => Ok(RefAtom::ActorName(ActorKind::Tagger)),
        ("creator", None) => Ok(RefAtom::ActorName(ActorKind::Creator)),
        ("authoremail", None) => Ok(RefAtom::ActorEmail(ActorKind::Author)),
        ("committeremail", None) => Ok(RefAtom::ActorEmail(ActorKind::Committer)),
        ("taggeremail", None) => Ok(RefAtom::ActorEmail(ActorKind::Tagger)),
        ("authordate", m) => Ok(RefAtom::ActorDate(ActorKind::Author, validate_date_mod(atom, m)?)),
        ("committerdate", m) => {
            Ok(RefAtom::ActorDate(ActorKind::Committer, validate_date_mod(atom, m)?))
        }
        ("taggerdate", m) => Ok(RefAtom::ActorDate(ActorKind::Tagger, validate_date_mod(atom, m)?)),
        ("creatordate", m) => {
            Ok(RefAtom::ActorDate(ActorKind::Creator, validate_date_mod(atom, m)?))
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
                RefAtom::ActorName(ActorKind::Creator) => {
                    if rec.has_creator {
                        out.push_str(&format!("{} <{}>", rec.creator.name, rec.creator.email));
                    }
                }
                RefAtom::ActorName(kind) => out.push_str(&rec.sig(*kind).name),
                RefAtom::ActorEmail(kind) => {
                    let email = &rec.sig(*kind).email;
                    if !email.is_empty() {
                        out.push('<');
                        out.push_str(email);
                        out.push('>');
                    }
                }
                RefAtom::ActorDate(kind, m) => {
                    if let Some(t) = rec.sig(*kind).time {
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
    Subject,
    ActorDate(ActorKind),
    ActorName(ActorKind),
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
        "authordate" => SortKey::ActorDate(ActorKind::Author),
        "committerdate" => SortKey::ActorDate(ActorKind::Committer),
        "taggerdate" => SortKey::ActorDate(ActorKind::Tagger),
        "creatordate" => SortKey::ActorDate(ActorKind::Creator),
        "subject" | "contents:subject" => SortKey::Subject,
        "authorname" => SortKey::ActorName(ActorKind::Author),
        "committername" => SortKey::ActorName(ActorKind::Committer),
        other => return Err(format!("for-each-ref sort key '{other}'")),
    };
    Ok(SortSpec { desc, key })
}

fn compare_ref_records(
    a: &RefRecord,
    b: &RefRecord,
    spec: &SortSpec,
    ignore_case: bool,
) -> std::cmp::Ordering {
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
        SortKey::Subject => cmp_str(&a.subject, &b.subject),
        SortKey::ActorDate(k) => a
            .sig(k)
            .time
            .map(|t| t.seconds)
            .unwrap_or(0)
            .cmp(&b.sig(k).time.map(|t| t.seconds).unwrap_or(0)),
        SortKey::ActorName(k) => cmp_str(&a.sig(k).name, &b.sig(k).name),
    };
    if spec.desc { ord.reverse() } else { ord }
}

fn matches_ref_pattern(refname: &str, pat: &str, ignore_case: bool) -> bool {
    let pat_clean = pat.trim_end_matches('/');
    if pat_clean.is_empty() {
        return true;
    }
    let (rn, p): (Cow<'_, str>, Cow<'_, str>) = if ignore_case {
        (
            Cow::Owned(refname.to_ascii_lowercase()),
            Cow::Owned(pat_clean.to_ascii_lowercase()),
        )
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
    r: &mut gix::Reference<'_>,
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
    let oid = ref_direct_oid(r)?;
    let obj = repo.find_object(oid).ok()?;
    let kind = obj.kind;
    let size = obj.data.len();

    let peeled = peel_tag_oid(repo, oid);
    let peeled_oid = peeled.map(|p| p.0);
    let peeled_kind = peeled.map(|p| p.1);

    let mut author = SigInfo::default();
    let mut committer = SigInfo::default();
    let mut tagger = SigInfo::default();
    let mut creator = SigInfo::default();
    let mut has_creator = false;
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
                (subject, body, contents) = extract_msg(commit.message_raw_sloppy());
                if let Ok(a) = commit.author() {
                    author = SigInfo::from_sig(a);
                }
                if let Ok(c) = commit.committer() {
                    committer = SigInfo::from_sig(c);
                    creator = committer.clone();
                    has_creator = true;
                }
            }
        }
        Kind::Tag => {
            if peeled_kind == Some(Kind::Commit) {
                commit_id = peeled_oid;
            }
            if let Ok(tag) = obj.try_into_tag() {
                if let Ok(tag_ref) = tag.decode() {
                    (subject, body, contents) = extract_msg(tag_ref.message);
                    if let Ok(Some(t)) = tag_ref.tagger() {
                        tagger = SigInfo::from_sig(t);
                        creator = tagger.clone();
                        has_creator = true;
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
        author,
        committer,
        tagger,
        creator,
        has_creator,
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

    let (pre, post) = split_and_normalize_args(args, &["--format", "--sort", "--count"], |_| None);
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return fallback_l3(&format!("for-each-ref option '{e}'")),
    } {
        match arg {
            Long("format") => {
                if let Ok(v) = opt_val_str(&mut parser) {
                    format = v;
                }
            }
            Long("sort") => {
                if let Ok(v) = opt_val_str(&mut parser) {
                    match parse_sort_spec(&v) {
                        Ok(sp) => sorts.push(sp),
                        Err(e) => return fallback_l3(&e),
                    }
                }
            }
            Long("count") => {
                if let Ok(v) = opt_val_str(&mut parser) {
                    count = v.parse::<usize>().ok();
                }
            }
            Long("ignore-case") => ignore_case = true,
            Long("merged") => {
                merged = Some(
                    opt_maybe_val_str(&mut parser)
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| "HEAD".to_string()),
                );
            }
            Long("no-merged") => {
                no_merged = Some(
                    opt_maybe_val_str(&mut parser)
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| "HEAD".to_string()),
                );
            }
            Long("contains") => {
                contains = Some(
                    opt_maybe_val_str(&mut parser)
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| "HEAD".to_string()),
                );
            }
            Long("no-contains") => {
                no_contains = Some(
                    opt_maybe_val_str(&mut parser)
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| "HEAD".to_string()),
                );
            }
            Long("points-at") => {
                points_at = Some(
                    opt_maybe_val_str(&mut parser)
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| "HEAD".to_string()),
                );
            }
            Long("no-color") => {}
            Long("color") => {
                if let Err(code) = check_color_never("for-each-ref", &mut parser) {
                    return code;
                }
            }
            Value(v) => patterns.push(v.to_string_lossy().into_owned()),
            other => return fallback_arg("for-each-ref", other),
        }
    }
    patterns.extend(post.iter().cloned());

    let tokens = match parse_for_each_ref_format(&format) {
        Ok(t) => t,
        Err(e) => return fallback_l3(&e),
    };

    let (merged_id, no_merged_id, contains_id, no_contains_id, points_at_id) = match (
        resolve_opt_commit(repo, &merged),
        resolve_opt_commit(repo, &no_merged),
        resolve_opt_commit(repo, &contains),
        resolve_opt_commit(repo, &no_contains),
        points_at
            .as_deref()
            .map(|rev| {
                repo.rev_parse_single(rev)
                    .map(|id| id.detach())
                    .map_err(|_| format!("fatal: Not a valid object name {rev}"))
            })
            .transpose(),
    ) {
        (Ok(a), Ok(b), Ok(c), Ok(d), Ok(e)) => (a, b, c, d, e),
        (Err(e), _, _, _, _)
        | (_, Err(e), _, _, _)
        | (_, _, Err(e), _, _)
        | (_, _, _, Err(e), _)
        | (_, _, _, _, Err(e)) => {
            eprintln!("{e}");
            return exit_with_code(128);
        }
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
    for mut r in all.flatten() {
        let full = r.name().as_bstr().to_str_lossy().into_owned();
        if !patterns.is_empty()
            && !patterns
                .iter()
                .any(|p| matches_ref_pattern(&full, p, ignore_case))
        {
            continue;
        }
        let Some(rec) = build_ref_record(repo, &mut r, head_ref_name.as_deref()) else {
            continue;
        };
        if let Some(pid) = points_at_id {
            if rec.oid != pid && rec.peeled_oid != Some(pid) {
                continue;
            }
        }
        let is_anc = |anc: gix::ObjectId, desc: gix::ObjectId| {
            repo.is_ancestor(anc, desc).unwrap_or(false)
        };
        if let Some(mid) = merged_id {
            if !rec.commit_id.is_some_and(|cid| is_anc(cid, mid)) {
                continue;
            }
        }
        if let Some(nmid) = no_merged_id {
            if rec.commit_id.is_some_and(|cid| is_anc(cid, nmid)) {
                continue;
            }
        }
        if let Some(cid_target) = contains_id {
            if !rec.commit_id.is_some_and(|cid| is_anc(cid_target, cid)) {
                continue;
            }
        }
        if let Some(ncid_target) = no_contains_id {
            if rec.commit_id.is_some_and(|cid| is_anc(ncid_target, cid)) {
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
    let iter = match select {
        SelectRef::AllRefs => platform.all().map_err(|e| format!("fatal: {e}"))?,
        SelectRef::AnnotatedTags | SelectRef::AllTags => {
            platform.tags().map_err(|e| format!("fatal: {e}"))?
        }
    };

    let mut items: Vec<(gix::ObjectId, u8, i64, gix::bstr::BString)> = Vec::new();
    for mut r in iter.flatten() {
        let short_bstr = r.name().shorten().to_owned();
        let short = short_bstr.to_str_lossy();
        if (!match_globs.is_empty() && !match_globs.iter().any(|g| glob_match(g, &short)))
            || exclude_globs.iter().any(|g| glob_match(g, &short))
        {
            continue;
        }
        let Some(direct_id) = ref_direct_oid(&mut r) else {
            continue;
        };
        let Ok(obj) = repo.find_object(direct_id) else {
            continue;
        };
        let is_tag = obj.kind == Kind::Tag;
        if matches!(select, SelectRef::AnnotatedTags) && !is_tag {
            continue;
        }
        let (tag_time, commit_id) = if is_tag {
            let Ok(tag) = obj.try_into_tag() else {
                continue;
            };
            let tt = tag.tagger().ok().flatten().map(|s| s.seconds()).unwrap_or(0);
            let Ok(target) = tag.target_id() else {
                continue;
            };
            let Ok(commit) = repo.find_object(target.detach()).and_then(|o| Ok(o.peel_to_commit()))
            else {
                continue;
            };
            let Ok(commit) = commit else {
                continue;
            };
            (tt, commit.id)
        } else {
            let Ok(commit) = obj.peel_to_commit() else {
                continue;
            };
            (0i64, commit.id)
        };
        items.push((commit_id, u8::from(is_tag), tag_time, short_bstr));
    }

    items.sort_by(|a, b| {
        a.1.cmp(&b.1)
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| b.3.cmp(&a.3))
    });
    let mut map: gix::hashtable::HashMap<gix::ObjectId, Cow<'static, BStr>> = Default::default();
    for (cid, _, _, name) in items {
        map.insert(cid, Cow::Owned(name));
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

    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return fallback_l3(&format!("describe option '{e}'")),
    } {
        match arg {
            Long("tags") => select = SelectRef::AllTags,
            Long("all") => select = SelectRef::AllRefs,
            Long("always") => always = true,
            Long("long") => long = true,
            Long("exact-match") => exact_match = true,
            Long("first-parent") => first_parent = true,
            Long("dirty") => {
                dirty_suffix = Some(
                    opt_maybe_val_str(&mut parser)
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| "-dirty".to_string()),
                );
            }
            Long("abbrev") => {
                if let Ok(v) = opt_val_str(&mut parser) {
                    abbrev = v.parse::<usize>().ok();
                }
            }
            Long("candidates") => {
                if let Ok(v) = opt_val_str(&mut parser) {
                    max_candidates = v.parse::<usize>().ok();
                }
            }
            Long("match") => {
                if let Ok(v) = opt_val_str(&mut parser) {
                    match_globs.push(v);
                }
            }
            Long("exclude") => {
                if let Ok(v) = opt_val_str(&mut parser) {
                    exclude_globs.push(v);
                }
            }
            Value(v) => revs.push(v.to_string_lossy().into_owned()),
            other => return fallback_arg("describe", other),
        }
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

    let custom_names = if !match_globs.is_empty() || !exclude_globs.is_empty() {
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

    let dirty_active = dirty_suffix
        .as_ref()
        .filter(|_| repo.is_dirty().unwrap_or(false))
        .cloned();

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
            let mut fmt = outcome.into_format(abbrev.unwrap_or(7));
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

    let (pre, post) = split_and_normalize_args(args, &["--max-count"], |a| {
        if a.len() > 1 && a.starts_with('-') && a[1..].bytes().all(|b| b.is_ascii_digit()) {
            Some(format!("--max-count={}", &a[1..]))
        } else {
            None
        }
    });
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return fallback_l3(&format!("shortlog option '{e}'")),
    } {
        match arg {
            Short('s') | Long("summary") => summary = true,
            Short('n') | Long("numbered") => numbered = true,
            Short('e') | Long("email") => show_email = true,
            Short('c') | Long("committer") => use_committer = true,
            Long("all") => all_refs = true,
            Long("no-merges") => no_merges = true,
            Long("merges") => merges_only = true,
            Long("no-color") => {}
            Long("color") => {
                if let Err(code) = check_color_never("shortlog", &mut parser) {
                    return code;
                }
            }
            Long("max-count") => {
                if let Ok(v) = opt_val_str(&mut parser) {
                    limit = v.parse::<usize>().ok();
                }
            }
            Value(v) => revs.push(v.to_string_lossy().into_owned()),
            other => return fallback_arg("shortlog", other),
        }
    }
    pathspecs.extend(post.iter().cloned());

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
            if let Err(e) = parse_rev_range(repo, r, &mut tips, &mut hidden) {
                eprintln!("{e}");
                return exit_with_code(128);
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
        if (no_merges && parent_count > 1) || (merges_only && parent_count <= 1) {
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
            if diff_blob_maps(&parent_blobs, &cur_blobs, &pathspecs, |a, b| a.0 == b.0).is_empty()
            {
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
    let mut diff_mode: Option<DiffOutputMode> = None;
    let mut patch = false;
    let mut first_parent_merge = false;
    let mut zero = false;
    let mut abbrev: Option<usize> = None;
    let mut context: u32 = 3;
    let mut revs: Vec<String> = Vec::new();
    let mut pathspecs: Vec<String> = Vec::new();

    let (pre, post) = split_and_normalize_args(args, &["-U", "--unified"], |_| None);
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return fallback_l3(&format!("diff-tree option '{e}'")),
    } {
        match arg {
            Short('r') => recursive = true,
            Short('t') | Long("raw") | Long("no-color") => {}
            Long("root") => root = true,
            Long("no-commit-id") => no_commit_id = true,
            Long("name-only") => diff_mode = Some(DiffOutputMode::NameOnly),
            Long("name-status") => diff_mode = Some(DiffOutputMode::NameStatus),
            Long("stat") => diff_mode = Some(DiffOutputMode::Stat),
            Long("numstat") => diff_mode = Some(DiffOutputMode::Numstat),
            Short('p') | Short('u') | Long("patch") => patch = true,
            Short('m') | Long("first-parent") => first_parent_merge = true,
            Short('z') => zero = true,
            Long("abbrev") => {
                abbrev = opt_maybe_val_str(&mut parser)
                    .ok()
                    .flatten()
                    .and_then(|v| v.parse::<usize>().ok())
                    .or(Some(7));
            }
            Short('U') | Long("unified") => {
                context = opt_val_str(&mut parser)
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(3);
            }
            Long("color") => {
                if let Err(code) = check_color_never("diff-tree", &mut parser) {
                    return code;
                }
            }
            Value(v) => {
                let s = v.to_string_lossy().into_owned();
                if revs.len() < 2 && resolve_tree_id(repo, &s).is_ok() {
                    revs.push(s);
                } else {
                    pathspecs.push(s);
                }
            }
            other => return fallback_arg("diff-tree", other),
        }
    }
    pathspecs.extend(post.iter().cloned());

    if revs.is_empty() {
        eprintln!("usage: git diff-tree [-r] [--root] [--no-commit-id] [--name-only|--name-status|--stat|--numstat|-p] <tree-ish> [<tree-ish>]");
        return exit_with_code(129);
    }

    let load_entries =
        |tree_id: gix::ObjectId| -> Result<BTreeMap<String, (gix::ObjectId, u32)>, String> {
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
        let (t1, t2) = match (resolve_tree_id(repo, &revs[0]), resolve_tree_id(repo, &revs[1])) {
            (Ok(a), Ok(b)) => (a, b),
            (Err(e), _) | (_, Err(e)) => {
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
        if (parents.is_empty() && !root) || (parents.len() > 1 && !first_parent_merge) {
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

    let diff_rows = diff_blob_maps(&old_entries, &new_entries, &pathspecs, |a, b| a == b);
    if diff_rows.is_empty() {
        return ExitCode::SUCCESS;
    }

    let term = if zero { '\0' } else { '\n' };
    if let Some(cid) = commit_header {
        if !no_commit_id {
            print!("{cid}{term}");
        }
    }

    let fmt_oid = |oid: Option<gix::ObjectId>| -> String {
        match oid {
            Some(id) => match abbrev {
                Some(n) => short_hex(&id, n.max(4)),
                None => id.to_string(),
            },
            None => "0".repeat(abbrev.map(|n| n.max(4)).unwrap_or(40)),
        }
    };
    let effective_mode = diff_mode.or_else(|| patch.then_some(DiffOutputMode::Patch(context)));

    for (st, p, o, n) in diff_rows {
        if let Some(mode) = effective_mode {
            let needs_bytes = matches!(
                mode,
                DiffOutputMode::Numstat | DiffOutputMode::Stat | DiffOutputMode::Patch(_)
            );
            let (ob, nb) = if needs_bytes {
                let load = |e: Option<&(gix::ObjectId, u32)>| {
                    e.and_then(|(id, _)| repo.find_object(*id).ok().map(|obj| obj.data.clone()))
                };
                (load(o), load(n))
            } else {
                (None, None)
            };
            emit_diff_entry(mode, st, p, ob.as_deref(), nb.as_deref(), zero);
        } else {
            let om = o.map(|(_, m)| *m).unwrap_or(0);
            let nm = n.map(|(_, m)| *m).unwrap_or(0);
            let oo = fmt_oid(o.map(|(id, _)| *id));
            let no = fmt_oid(n.map(|(id, _)| *id));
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

    let (pre, post) = split_and_normalize_args(
        args,
        &[
            "-e",
            "--regexp",
            "-m",
            "--max-count",
            "-A",
            "--after-context",
            "-B",
            "--before-context",
            "-C",
            "--context",
        ],
        |_| None,
    );
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = match parser.next() {
        Ok(a) => a,
        Err(e) => return fallback_l3(&format!("grep option '{e}'")),
    } {
        match arg {
            Long("cached") => cached = true,
            Short('i') | Long("ignore-case") => ignore_case = true,
            Short('v') | Long("invert-match") => invert_match = true,
            Short('n') | Long("line-number") => line_number = true,
            Short('l') | Long("files-with-matches") | Long("name-only") => {
                files_with_matches = true
            }
            Short('L') | Long("files-without-match") => files_without_match = true,
            Short('c') | Long("count") => count_only = true,
            Short('h') => show_filename = Some(false),
            Short('H') => show_filename = Some(true),
            Short('F') | Long("fixed-strings") => pattern_mode = GrepPatternMode::Fixed,
            Short('E') | Long("extended-regexp") => pattern_mode = GrepPatternMode::Extended,
            Short('G') | Long("basic-regexp") => pattern_mode = GrepPatternMode::Basic,
            Short('w') | Long("word-regexp") => word_regexp = true,
            Short('q') | Long("quiet") => quiet = true,
            Short('I') => skip_binary = true,
            Short('o') | Long("only-matching") => only_matching = true,
            Long("full-name") => full_name = true,
            Long("no-color") => {}
            Long("color") => {
                if let Err(code) = check_color_never("grep", &mut parser) {
                    return code;
                }
            }
            Short('e') | Long("regexp") => {
                if let Ok(v) = opt_val_str(&mut parser) {
                    patterns.push(v);
                }
            }
            Short('m') | Long("max-count") => {
                if let Ok(v) = opt_val_str(&mut parser) {
                    max_count = v.parse::<usize>().ok();
                }
            }
            Short('A') | Long("after-context") => {
                after_ctx = opt_val_str(&mut parser)
                    .ok()
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0);
            }
            Short('B') | Long("before-context") => {
                before_ctx = opt_val_str(&mut parser)
                    .ok()
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0);
            }
            Short('C') | Long("context") => {
                let n = opt_val_str(&mut parser)
                    .ok()
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(0);
                before_ctx = n;
                after_ctx = n;
            }
            Value(v) => positional.push(v.to_string_lossy().into_owned()),
            other => return fallback_arg("grep", other),
        }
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
    let mut pathspecs: Vec<String> = Vec::new();
    let wt_dir = repo.workdir().map(|p| p.to_path_buf());
    for arg in pos_iter {
        if pathspecs.is_empty() {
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
        pathspecs.push(arg);
    }
    pathspecs.extend(post.iter().cloned());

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
                let sep = if match_set.contains(&idx) { ':' } else { '-' };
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
