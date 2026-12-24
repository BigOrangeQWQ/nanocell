use std::borrow::Cow;
use std::collections::{BTreeMap, VecDeque};
use std::io::{self, BufRead};
use std::process::ExitCode;

use gix::bstr::{BStr, ByteSlice};
use gix::commit::describe::SelectRef;
use gix::object::Kind;
use gix::refs::TargetRef;
use lexopt::prelude::*;
use regex::{Regex, RegexBuilder, RegexSetBuilder};

use crate::{
    DiffOutputMode, GitErr, GitResult, TreeChange, check_color_never, commit_subject,
    commit_tree_changes, diff_trees, emit_tree_change, is_binary, load_blob, matches_pathspecs,
    next_arg, opt_maybe_val_str, opt_val_str, parse_opt_usize_arg, parse_usize_arg, short_hex,
    split_and_normalize_args, visit_tree_blobs, walk_commits,
};

// ==================== Shared Helpers ====================

pub(crate) fn resolve_commit_id(repo: &gix::Repository, spec: &str) -> Result<gix::ObjectId, GitErr> {
    let id = repo.rev_parse_single(spec).map_err(|_| GitErr::fatal(format!("Not a valid object name {spec}")))?;
    repo.find_object(id.detach())
        .map_err(GitErr::fatal)?
        .peel_to_commit()
        .map(|c| c.id)
        .map_err(|_| GitErr::fatal(format!("object {spec} is not a commit")))
}

pub(crate) fn resolve_tree_id(repo: &gix::Repository, spec: &str) -> Result<gix::ObjectId, GitErr> {
    let id = repo.rev_parse_single(spec).map_err(|_| GitErr::fatal(format!("Not a valid object name {spec}")))?;
    repo.find_object(id.detach())
        .map_err(GitErr::fatal)?
        .peel_to_tree()
        .map(|t| t.id)
        .map_err(|_| GitErr::fatal(format!("not a tree object: {spec}")))
}

fn ref_direct_oid(r: &mut gix::Reference<'_>) -> Option<gix::ObjectId> {
    r.follow_to_object().ok().map(|id| id.detach())
}

fn peel_tag_oid(repo: &gix::Repository, oid: gix::ObjectId) -> Option<(gix::ObjectId, Kind)> {
    if repo.find_header(oid).ok()?.kind() != Kind::Tag {
        return None;
    }
    let mut cur = oid;
    for _ in 0..64 {
        let tag = repo.find_tag(cur).ok()?;
        let target = tag.target_id().ok()?.detach();
        let hdr = repo.find_header(target).ok()?;
        if hdr.kind() != Kind::Tag {
            return Some((target, hdr.kind()));
        }
        cur = target;
    }
    None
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

/// Natural version comparison (similar to git's `version:refname` / `strverscmp`).
fn version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let (ab, bb) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0usize, 0usize);
    while i < ab.len() && j < bb.len() {
        if ab[i].is_ascii_digit() && bb[j].is_ascii_digit() {
            let (i0, j0) = (i, j);
            while i < ab.len() && ab[i].is_ascii_digit() { i += 1; }
            while j < bb.len() && bb[j].is_ascii_digit() { j += 1; }
            let (na, nb) = (&a[i0..i], &b[j0..j]);
            let (sa, sb) = (na.trim_start_matches('0'), nb.trim_start_matches('0'));
            let ord = sa.len().cmp(&sb.len()).then_with(|| sa.cmp(sb)).then_with(|| na.len().cmp(&nb.len()));
            if ord != std::cmp::Ordering::Equal { return ord; }
        } else {
            let ord = ab[i].cmp(&bb[j]);
            if ord != std::cmp::Ordering::Equal { return ord; }
            i += 1;
            j += 1;
        }
    }
    ab.len().cmp(&bb.len())
}

/// Convert POSIX Basic Regular Expression (BRE) to Extended Regular Expression (ERE) for `regex`.
fn bre_to_ere(pat: &str) -> String {
    let chars: Vec<char> = pat.chars().collect();
    let mut out = String::with_capacity(pat.len() + 8);
    let (mut i, mut in_class, mut class_start) = (0, false, 0);
    while i < chars.len() {
        let c = chars[i];
        if in_class {
            out.push(c);
            if c == ']' && i > class_start { in_class = false; }
            i += 1;
            continue;
        }
        if c == '[' {
            in_class = true;
            out.push(c);
            i += 1;
            if i < chars.len() && chars[i] == '^' { out.push('^'); i += 1; }
            class_start = i;
            continue;
        }
        if c == '\\' && i + 1 < chars.len() {
            let next = chars[i + 1];
            if !matches!(next, '+' | '?' | '|' | '(' | ')' | '{' | '}') { out.push('\\'); }
            out.push(next);
            i += 2;
            continue;
        }
        if matches!(c, '+' | '?' | '|' | '(' | ')' | '{' | '}') { out.push('\\'); }
        out.push(c);
        i += 1;
    }
    out
}

pub(crate) fn kind_name(kind: Kind) -> &'static str {
    match kind { Kind::Blob => "blob", Kind::Tree => "tree", Kind::Commit => "commit", Kind::Tag => "tag" }
}

// ==================== 1. git merge-base ====================

pub(crate) fn cmd_merge_base(repo: &gix::Repository, args: &[String]) -> GitResult {
    let (mut show_all, mut is_ancestor, mut octopus, mut independent) = (false, false, false, false);
    let mut revs: Vec<String> = Vec::new();
    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = next_arg("merge-base", &mut parser)? {
        match arg {
            Short('a') | Long("all") => show_all = true,
            Long("is-ancestor") => is_ancestor = true,
            Long("octopus") => octopus = true,
            Long("independent") => independent = true,
            Value(v) => revs.push(v.to_string_lossy().into_owned()),
            other => return Err(GitErr::fallback_arg("merge-base", other)),
        }
    }

    if is_ancestor {
        if revs.len() != 2 { return Err(GitErr::Usage("usage: git merge-base --is-ancestor <commit> <commit>")); }
        let (c1, c2) = (resolve_commit_id(repo, &revs[0])?, resolve_commit_id(repo, &revs[1])?);
        return if repo.is_ancestor(c1, c2).map_err(GitErr::fatal)? { Ok(ExitCode::SUCCESS) } else { Err(GitErr::Code(1)) };
    }

    let commit_ids: Vec<gix::ObjectId> = revs.iter().map(|r| resolve_commit_id(repo, r)).collect::<Result<_, _>>()?;
    if independent {
        if commit_ids.is_empty() { return Err(GitErr::Usage("usage: git merge-base --independent <commit>...")); }
        let mut unique = Vec::new();
        for id in commit_ids { if !unique.contains(&id) { unique.push(id); } }
        for (i, &cand) in unique.iter().enumerate() {
            if !unique.iter().enumerate().any(|(j, &other)| i != j && repo.is_ancestor(cand, other).unwrap_or(false)) {
                println!("{cand}");
            }
        }
        return Ok(ExitCode::SUCCESS);
    }
    if octopus {
        if commit_ids.is_empty() { return Err(GitErr::Usage("usage: git merge-base --octopus <commit>...")); }
        return match repo.merge_base_octopus(commit_ids).map_err(GitErr::fatal)? {
            Some(id) => { println!("{id}"); Ok(ExitCode::SUCCESS) }
            None => Err(GitErr::Code(1)),
        };
    }
    if commit_ids.len() < 2 {
        return Err(GitErr::Usage("usage: git merge-base [-a|--all] <commit> <commit>..."));
    }
    let bases = repo.merge_bases_many(commit_ids[0], &commit_ids[1..]).map_err(GitErr::fatal)?;
    if bases.is_empty() { return Err(GitErr::Code(1)); }
    if show_all { for id in bases { println!("{id}"); } } else { println!("{}", bases[0]); }
    Ok(ExitCode::SUCCESS)
}

// ==================== 2. git symbolic-ref ====================

pub(crate) fn cmd_symbolic_ref(repo: &gix::Repository, args: &[String]) -> GitResult {
    let (mut short, mut quiet) = (false, false);
    let mut positional: Vec<String> = Vec::new();
    let (pre, post) = split_and_normalize_args(args, &[], |_| None);
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = next_arg("symbolic-ref", &mut parser)? {
        match arg {
            Long("short") => short = true,
            Short('q') | Long("quiet") => quiet = true,
            Short('d') | Long("delete") | Short('m') => return Err(GitErr::FallbackOs("symbolic-ref write".to_string())),
            Value(v) => positional.push(v.to_string_lossy().into_owned()),
            other => return Err(GitErr::fallback_arg("symbolic-ref", other)),
        }
    }
    positional.extend(post.iter().cloned());
    if positional.len() >= 2 { return Err(GitErr::FallbackOs("symbolic-ref write".to_string())); }
    let name = positional.first().ok_or(GitErr::Usage("usage: git symbolic-ref [-q] [--short] <name>"))?;

    if let Ok(Some(r)) = repo.try_find_reference(name.as_str()) {
        if let TargetRef::Symbolic(target) = r.target() {
            println!("{}", if short { target.shorten().to_str_lossy() } else { target.as_bstr().to_str_lossy() });
            return Ok(ExitCode::SUCCESS);
        }
    }
    Err(if quiet { GitErr::Code(1) } else { GitErr::fatal(format!("ref {name} is not a symbolic ref")) })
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
    let fmt = |id: &gix::oid| abbrev.map_or_else(|| id.to_hex().to_string(), |n| short_hex(id, n.max(4)));
    if hash_only { println!("{}", fmt(&oid)); } else { println!("{} {name}", fmt(&oid)); }
    if dereference {
        if let Some((peeled, _)) = peel_tag_oid(repo, oid) {
            if hash_only { println!("{}", fmt(&peeled)); } else { println!("{} {name}^{{}}", fmt(&peeled)); }
        }
    }
}

pub(crate) fn cmd_show_ref(repo: &gix::Repository, args: &[String]) -> GitResult {
    let (mut heads_only, mut tags_only, mut include_head) = (false, false, false);
    let (mut dereference, mut hash_only, mut quiet, mut verify, mut exists_mode) = (false, false, false, false, false);
    let (mut abbrev, mut patterns) = (None, Vec::new());

    let (pre, post) = split_and_normalize_args(args, &[], |_| None);
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = next_arg("show-ref", &mut parser)? {
        match arg {
            Long("heads") => heads_only = true,
            Long("tags") => tags_only = true,
            Long("head") => include_head = true,
            Short('d') | Long("dereference") => dereference = true,
            Short('s') => hash_only = true,
            Long("hash") => {
                hash_only = true;
                if let Ok(Some(v)) = opt_maybe_val_str(&mut parser) { abbrev = v.parse().ok(); }
            }
            Long("abbrev") => abbrev = Some(parse_opt_usize_arg(&mut parser, 7)),
            Short('q') | Long("quiet") => quiet = true,
            Long("verify") => verify = true,
            Long("exists") => exists_mode = true,
            Value(v) => patterns.push(v.to_string_lossy().into_owned()),
            other => return Err(GitErr::fallback_arg("show-ref", other)),
        }
    }
    patterns.extend(post.iter().cloned());

    if exists_mode {
        if patterns.len() != 1 { return Err(GitErr::Usage("error: --exists requires a single reference")); }
        let found = if patterns[0] == "HEAD" { repo.head_id().is_ok() } else { matches!(repo.try_find_reference(patterns[0].as_str()), Ok(Some(_))) };
        return if found { Ok(ExitCode::SUCCESS) } else if quiet { Err(GitErr::Code(2)) } else { Err(GitErr::CodeMsg(2, "error: reference does not exist".to_string())) };
    }

    if verify {
        if patterns.is_empty() { return Err(GitErr::fatal("--verify requires a reference")); }
        let mut resolved = Vec::with_capacity(patterns.len());
        for p in &patterns {
            let oid = if p == "HEAD" {
                repo.head_id().ok().map(|id| id.detach())
            } else {
                repo.try_find_reference(p.as_str()).ok().flatten().and_then(|mut r| ref_direct_oid(&mut r))
            };
            let Some(oid) = oid else {
                return Err(if quiet { GitErr::Code(128) } else { GitErr::fatal(format!("'{p}' - not a valid ref")) });
            };
            resolved.push((p.as_str(), oid));
        }
        if !quiet {
            for (name, oid) in resolved { print_show_ref_entry(repo, name, oid, abbrev, hash_only, dereference); }
        }
        return Ok(ExitCode::SUCCESS);
    }

    let refs = repo.references().map_err(|_| GitErr::Code(128))?;
    let mut entries = Vec::new();
    let mut push_ref = |mut r: gix::Reference<'_>| {
        let name = r.name().as_bstr().to_str_lossy().into_owned();
        if let Some(oid) = ref_direct_oid(&mut r) { entries.push((name, oid)); }
    };
    if heads_only || tags_only {
        if heads_only { if let Ok(local) = refs.local_branches() { local.flatten().for_each(&mut push_ref); } }
        if tags_only { if let Ok(tags) = refs.tags() { tags.flatten().for_each(&mut push_ref); } }
    } else if let Ok(all) = refs.all() {
        all.flatten().for_each(&mut push_ref);
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    if include_head {
        if let Ok(head_id) = repo.head_id() { entries.insert(0, ("HEAD".to_string(), head_id.detach())); }
    }

    let mut matched_any = false;
    for (name, oid) in entries {
        if !patterns.is_empty()
            && !patterns.iter().any(|p| {
                name == *p || (name.len() > p.len() && name.ends_with(p.as_str()) && name.as_bytes()[name.len() - p.len() - 1] == b'/')
            })
        {
            continue;
        }
        matched_any = true;
        if !quiet { print_show_ref_entry(repo, &name, oid, abbrev, hash_only, dereference); }
    }
    if matched_any { Ok(ExitCode::SUCCESS) } else { Err(GitErr::Code(1)) }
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
        Self { name: sig.name.to_str_lossy().into_owned(), email: sig.email.to_str_lossy().into_owned(), time: sig.time().ok() }
    }
}

#[derive(Clone, Copy)]
enum ActorKind { Author, Committer, Tagger, Creator }

#[derive(Default)]
struct NeededFields { object: bool, peeled: bool, body_or_actor: bool, upstream: bool }

#[derive(Default)]
struct RefRecord {
    full_name: String,
    short_name: String,
    symref: Option<String>,
    symref_short: Option<String>,
    is_head: bool,
    oid: Option<gix::ObjectId>,
    kind: Option<Kind>,
    size: u64,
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
    fn oid(&self) -> gix::ObjectId { self.oid.expect("oid initialized") }
    fn kind(&self) -> Kind { self.kind.unwrap_or(Kind::Commit) }
}

fn strip_ref_components(name: &str, count: usize, from_right: bool) -> String {
    let parts: Vec<&str> = name.split('/').collect();
    if count >= parts.len() { return String::new(); }
    if from_right { parts[..parts.len() - count].join("/") } else { parts[count..].join("/") }
}

enum FmtToken { Literal(String), Atom(RefAtom) }

enum RefAtom {
    RefName, RefNameShort, RefNameStrip(usize, bool),
    ObjectName, ObjectNameShort(usize), ObjectType, ObjectSize,
    PeeledObjectName, PeeledObjectNameShort(usize), PeeledObjectType,
    Head, Symref, SymrefShort, Upstream, UpstreamShort,
    Subject, Body, Contents,
    ActorName(ActorKind), ActorEmail(ActorKind), ActorDate(ActorKind, Option<String>),
}

fn parse_for_each_ref_format(fmt: &str) -> Result<Vec<FmtToken>, GitErr> {
    let (mut tokens, mut lit, bytes, mut i) = (Vec::new(), String::new(), fmt.as_bytes(), 0);
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if bytes.get(i + 1) == Some(&b'%') { lit.push('%'); i += 2; continue; }
            if bytes.get(i + 1) == Some(&b'(') {
                if !lit.is_empty() { tokens.push(FmtToken::Literal(std::mem::take(&mut lit))); }
                let close = fmt[i + 2..].find(')').ok_or_else(|| GitErr::FallbackOs(format!("for-each-ref unclosed atom in '{fmt}'")))?;
                tokens.push(FmtToken::Atom(parse_atom(&fmt[i + 2..i + 2 + close])?));
                i = i + 2 + close + 1;
                continue;
            }
            if i + 2 < bytes.len() {
                if let Ok(byte) = u8::from_str_radix(&fmt[i + 1..i + 3], 16) { lit.push(byte as char); i += 3; continue; }
            }
        }
        let Some(ch) = fmt[i..].chars().next() else { break; };
        lit.push(ch);
        i += ch.len_utf8();
    }
    if !lit.is_empty() { tokens.push(FmtToken::Literal(lit)); }
    Ok(tokens)
}

fn parse_atom(atom: &str) -> Result<RefAtom, GitErr> {
    let (base, mod_str) = atom.split_once(':').map_or((atom, None), |(b, m)| (b, Some(m)));
    let bad = || GitErr::FallbackOs(format!("for-each-ref atom '%({atom})'"));
    let parse_num = |m: &str| m.split_once('=').and_then(|(_, v)| v.parse::<usize>().ok()).ok_or_else(bad);
    let date_mod = |m: Option<&str>| -> Result<Option<String>, GitErr> {
        if let Some(mode) = m {
            if format_date_mode(gix::date::Time::new(0, 0), Some(mode)).is_none() { return Err(bad()); }
        }
        Ok(m.map(String::from))
    };
    match (base, mod_str) {
        ("refname", None) => Ok(RefAtom::RefName),
        ("refname", Some("short")) => Ok(RefAtom::RefNameShort),
        ("refname", Some(m)) if m.starts_with("strip=") || m.starts_with("lstrip=") => Ok(RefAtom::RefNameStrip(parse_num(m)?, false)),
        ("refname", Some(m)) if m.starts_with("rstrip=") => Ok(RefAtom::RefNameStrip(parse_num(m)?, true)),
        ("objectname", None) => Ok(RefAtom::ObjectName),
        ("objectname", Some("short")) => Ok(RefAtom::ObjectNameShort(7)),
        ("objectname", Some(m)) if m.starts_with("short=") => Ok(RefAtom::ObjectNameShort(parse_num(m)?.max(4))),
        ("objecttype", None) => Ok(RefAtom::ObjectType),
        ("objectsize", None) => Ok(RefAtom::ObjectSize),
        ("*objectname", None) => Ok(RefAtom::PeeledObjectName),
        ("*objectname", Some("short")) => Ok(RefAtom::PeeledObjectNameShort(7)),
        ("*objectname", Some(m)) if m.starts_with("short=") => Ok(RefAtom::PeeledObjectNameShort(parse_num(m)?.max(4))),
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
        ("authordate", m) => Ok(RefAtom::ActorDate(ActorKind::Author, date_mod(m)?)),
        ("committerdate", m) => Ok(RefAtom::ActorDate(ActorKind::Committer, date_mod(m)?)),
        ("taggerdate", m) => Ok(RefAtom::ActorDate(ActorKind::Tagger, date_mod(m)?)),
        ("creatordate", m) => Ok(RefAtom::ActorDate(ActorKind::Creator, date_mod(m)?)),
        _ => Err(bad()),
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
                RefAtom::RefNameStrip(n, right) => out.push_str(&strip_ref_components(&rec.full_name, *n, *right)),
                RefAtom::ObjectName => out.push_str(&rec.oid().to_string()),
                RefAtom::ObjectNameShort(n) => out.push_str(&short_hex(&rec.oid(), *n)),
                RefAtom::ObjectType => out.push_str(kind_name(rec.kind())),
                RefAtom::ObjectSize => out.push_str(&rec.size.to_string()),
                RefAtom::PeeledObjectName => if let Some(pid) = rec.peeled_oid { out.push_str(&pid.to_string()); },
                RefAtom::PeeledObjectNameShort(n) => if let Some(pid) = rec.peeled_oid { out.push_str(&short_hex(&pid, *n)); },
                RefAtom::PeeledObjectType => if let Some(pk) = rec.peeled_kind { out.push_str(kind_name(pk)); },
                RefAtom::Head => out.push(if rec.is_head { '*' } else { ' ' }),
                RefAtom::Symref => out.push_str(rec.symref.as_deref().unwrap_or("")),
                RefAtom::SymrefShort => out.push_str(rec.symref_short.as_deref().unwrap_or("")),
                RefAtom::Upstream => out.push_str(rec.upstream.as_deref().unwrap_or("")),
                RefAtom::UpstreamShort => out.push_str(rec.upstream_short.as_deref().unwrap_or("")),
                RefAtom::Subject => out.push_str(&rec.subject),
                RefAtom::Body => out.push_str(&rec.body),
                RefAtom::Contents => out.push_str(&rec.contents),
                RefAtom::ActorName(ActorKind::Creator) => {
                    if rec.has_creator { out.push_str(&format!("{} <{}>", rec.creator.name, rec.creator.email)); }
                }
                RefAtom::ActorName(k) => out.push_str(&rec.sig(*k).name),
                RefAtom::ActorEmail(k) => {
                    let email = &rec.sig(*k).email;
                    if !email.is_empty() { out.push('<'); out.push_str(email); out.push('>'); }
                }
                RefAtom::ActorDate(k, m) => {
                    if let Some(s) = rec.sig(*k).time.and_then(|t| format_date_mode(t, m.as_deref())) {
                        out.push_str(&s);
                    }
                }
            },
        }
    }
    out
}

#[derive(Clone, Copy)]
enum SortKey {
    RefName, RefNameShort, VersionRefName, ObjectName, ObjectType, ObjectSize, Subject,
    ActorDate(ActorKind), ActorName(ActorKind),
}

struct SortSpec { desc: bool, key: SortKey }

fn parse_sort_spec(raw: &str) -> Result<SortSpec, GitErr> {
    let (desc, key_str) = raw.strip_prefix('-').map_or_else(|| (false, raw.strip_prefix('+').unwrap_or(raw)), |r| (true, r));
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
        other => return Err(GitErr::FallbackOs(format!("for-each-ref sort key '{other}'"))),
    };
    Ok(SortSpec { desc, key })
}

fn compare_ref_records(a: &RefRecord, b: &RefRecord, spec: &SortSpec, ignore_case: bool) -> std::cmp::Ordering {
    let cmp_str = |x: &str, y: &str| {
        if ignore_case { x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase()) } else { x.cmp(y) }
    };
    let ord = match spec.key {
        SortKey::RefName => cmp_str(&a.full_name, &b.full_name),
        SortKey::RefNameShort => cmp_str(&a.short_name, &b.short_name),
        SortKey::VersionRefName => version_cmp(&a.full_name, &b.full_name),
        SortKey::ObjectName => a.oid().cmp(&b.oid()),
        SortKey::ObjectType => kind_name(a.kind()).cmp(kind_name(b.kind())),
        SortKey::ObjectSize => a.size.cmp(&b.size),
        SortKey::Subject => cmp_str(&a.subject, &b.subject),
        SortKey::ActorDate(k) => a.sig(k).time.map_or(0, |t| t.seconds).cmp(&b.sig(k).time.map_or(0, |t| t.seconds)),
        SortKey::ActorName(k) => cmp_str(&a.sig(k).name, &b.sig(k).name),
    };
    if spec.desc { ord.reverse() } else { ord }
}

fn matches_ref_pattern(refname: &str, pat: &str, ignore_case: bool) -> bool {
    let pat_clean = pat.trim_end_matches('/');
    if pat_clean.is_empty() { return true; }
    let (rn, p): (Cow<'_, str>, Cow<'_, str>) = if ignore_case {
        (Cow::Owned(refname.to_ascii_lowercase()), Cow::Owned(pat_clean.to_ascii_lowercase()))
    } else {
        (Cow::Borrowed(refname), Cow::Borrowed(pat_clean))
    };
    if p.contains(['*', '?', '[']) { glob_match(&p, &rn) } else { rn == p || rn.starts_with(&format!("{p}/")) }
}

#[derive(Clone, Copy)]
enum RawFilterKind { Merged, NoMerged, Contains, NoContains, PointsAt }

enum RefFilter {
    Merged(gix::ObjectId), NoMerged(gix::ObjectId), Contains(gix::ObjectId),
    NoContains(gix::ObjectId), PointsAt(gix::ObjectId),
}

fn compute_needed_fields(tokens: &[FmtToken], sorts: &[SortSpec], filters: &[RefFilter]) -> NeededFields {
    let mut need = NeededFields { object: !filters.is_empty(), peeled: !filters.is_empty(), ..Default::default() };
    for tok in tokens {
        if let FmtToken::Atom(atom) = tok {
            match atom {
                RefAtom::ObjectType | RefAtom::ObjectSize => need.object = true,
                RefAtom::PeeledObjectName | RefAtom::PeeledObjectNameShort(_) | RefAtom::PeeledObjectType => {
                    need.object = true;
                    need.peeled = true;
                }
                RefAtom::Subject | RefAtom::Body | RefAtom::Contents | RefAtom::ActorName(_) | RefAtom::ActorEmail(_) | RefAtom::ActorDate(_, _) => {
                    need.object = true;
                    need.body_or_actor = true;
                }
                RefAtom::Upstream | RefAtom::UpstreamShort => need.upstream = true,
                _ => {}
            }
        }
    }
    for s in sorts {
        match s.key {
            SortKey::ObjectType | SortKey::ObjectSize => need.object = true,
            SortKey::Subject | SortKey::ActorDate(_) | SortKey::ActorName(_) => {
                need.object = true;
                need.body_or_actor = true;
            }
            _ => {}
        }
    }
    need
}

fn split_message_parts(raw: &BStr) -> (String, String, String) {
    let msg = gix::objs::commit::MessageRef::from_bytes(raw.as_ref());
    (
        msg.title.to_str_lossy().into_owned(),
        msg.body.map(|b| b.to_str_lossy().into_owned()).unwrap_or_default(),
        raw.to_str_lossy().into_owned(),
    )
}

fn build_ref_record(
    repo: &gix::Repository,
    r: &mut gix::Reference<'_>,
    head_ref_name: Option<&str>,
    need: &NeededFields,
) -> Option<RefRecord> {
    let full_name = r.name().as_bstr().to_str_lossy().into_owned();
    let short_name = r.name().shorten().to_str_lossy().into_owned();
    let (symref, symref_short) = match r.target() {
        TargetRef::Symbolic(s) => (Some(s.as_bstr().to_str_lossy().into_owned()), Some(s.shorten().to_str_lossy().into_owned())),
        TargetRef::Object(_) => (None, None),
    };
    let oid = ref_direct_oid(r)?;
    let mut rec = RefRecord {
        is_head: head_ref_name == Some(full_name.as_str()),
        full_name,
        short_name,
        symref,
        symref_short,
        oid: Some(oid),
        ..Default::default()
    };

    if need.object {
        let hdr = repo.find_header(oid).ok()?;
        let kind = hdr.kind();
        rec.kind = Some(kind);
        rec.size = hdr.size();
        match kind {
            Kind::Commit => {
                rec.commit_id = Some(oid);
                if need.body_or_actor {
                    if let Ok(commit) = repo.find_commit(oid) {
                        (rec.subject, rec.body, rec.contents) = split_message_parts(commit.message_raw_sloppy());
                        if let Ok(a) = commit.author() { rec.author = SigInfo::from_sig(a); }
                        if let Ok(c) = commit.committer() {
                            rec.committer = SigInfo::from_sig(c);
                            rec.creator = rec.committer.clone();
                            rec.has_creator = true;
                        }
                    }
                }
            }
            Kind::Tag => {
                if need.peeled {
                    if let Some((pid, pk)) = peel_tag_oid(repo, oid) {
                        rec.peeled_oid = Some(pid);
                        rec.peeled_kind = Some(pk);
                        if pk == Kind::Commit {
                            rec.commit_id = Some(pid);
                        }
                    }
                }
                if need.body_or_actor {
                    if let Ok(tag) = repo.find_tag(oid) {
                        if let Ok(tag_ref) = tag.decode() {
                            (rec.subject, rec.body, rec.contents) = split_message_parts(tag_ref.message);
                            if let Ok(Some(t)) = tag_ref.tagger() {
                                rec.tagger = SigInfo::from_sig(t);
                                rec.creator = rec.tagger.clone();
                                rec.has_creator = true;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if need.upstream && rec.full_name.starts_with("refs/heads/") {
        if let Some(Ok(tracking)) = repo.branch_remote_tracking_ref_name(r.name(), gix::remote::Direction::Fetch) {
            rec.upstream = Some(tracking.as_bstr().to_str_lossy().into_owned());
            rec.upstream_short = Some(tracking.shorten().to_str_lossy().into_owned());
        }
    }
    Some(rec)
}

pub(crate) fn cmd_for_each_ref(repo: &gix::Repository, args: &[String]) -> GitResult {
    let mut format = "%(objectname) %(objecttype)\t%(refname)".to_string();
    let (mut sorts, mut raw_filters, mut patterns) = (Vec::new(), Vec::new(), Vec::new());
    let (mut count, mut ignore_case) = (None, false);

    let (pre, post) = split_and_normalize_args(args, &["--format", "--sort", "--count"], |_| None);
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = next_arg("for-each-ref", &mut parser)? {
        match arg {
            Long("format") => if let Ok(v) = opt_val_str(&mut parser) { format = v; },
            Long("sort") => if let Ok(v) = opt_val_str(&mut parser) { sorts.push(parse_sort_spec(&v)?); },
            Long("count") => count = parse_usize_arg(&mut parser),
            Long("ignore-case") => ignore_case = true,
            Long(flag @ ("merged" | "no-merged" | "contains" | "no-contains" | "points-at")) => {
                let kind = match flag {
                    "merged" => RawFilterKind::Merged,
                    "no-merged" => RawFilterKind::NoMerged,
                    "contains" => RawFilterKind::Contains,
                    "no-contains" => RawFilterKind::NoContains,
                    _ => RawFilterKind::PointsAt,
                };
                let rev = opt_maybe_val_str(&mut parser).ok().flatten().unwrap_or_else(|| "HEAD".to_string());
                raw_filters.push((kind, rev));
            }
            Long("no-color") => {}
            Long("color") => check_color_never("for-each-ref", &mut parser)?,
            Value(v) => patterns.push(v.to_string_lossy().into_owned()),
            other => return Err(GitErr::fallback_arg("for-each-ref", other)),
        }
    }
    patterns.extend(post.iter().cloned());

    let tokens = parse_for_each_ref_format(&format)?;
    let filters: Vec<RefFilter> = raw_filters
        .into_iter()
        .map(|(kind, rev)| -> Result<RefFilter, GitErr> {
            Ok(match kind {
                RawFilterKind::Merged => RefFilter::Merged(resolve_commit_id(repo, &rev)?),
                RawFilterKind::NoMerged => RefFilter::NoMerged(resolve_commit_id(repo, &rev)?),
                RawFilterKind::Contains => RefFilter::Contains(resolve_commit_id(repo, &rev)?),
                RawFilterKind::NoContains => RefFilter::NoContains(resolve_commit_id(repo, &rev)?),
                RawFilterKind::PointsAt => RefFilter::PointsAt(
                    repo.rev_parse_single(rev.as_str()).map(|id| id.detach())
                        .map_err(|_| GitErr::fatal(format!("Not a valid object name {rev}")))?,
                ),
            })
        })
        .collect::<Result<_, _>>()?;

    let need = compute_needed_fields(&tokens, &sorts, &filters);
    let head_ref_name = repo.head_name().ok().flatten().map(|n| n.as_bstr().to_str_lossy().into_owned());
    let refs = repo.references().map_err(|_| GitErr::Code(128))?;
    let is_anc = |anc: gix::ObjectId, desc: gix::ObjectId| repo.is_ancestor(anc, desc).unwrap_or(false);

    let mut records = Vec::new();
    for mut r in refs.all().map_err(|_| GitErr::Code(128))?.flatten() {
        let full = r.name().as_bstr().to_str_lossy();
        if !patterns.is_empty() && !patterns.iter().any(|p| matches_ref_pattern(&full, p, ignore_case)) {
            continue;
        }
        let Some(rec) = build_ref_record(repo, &mut r, head_ref_name.as_deref(), &need) else { continue; };
        let keep = filters.iter().all(|f| match *f {
            RefFilter::PointsAt(pid) => rec.oid() == pid || rec.peeled_oid == Some(pid),
            RefFilter::Merged(mid) => rec.commit_id.is_some_and(|cid| is_anc(cid, mid)),
            RefFilter::NoMerged(nmid) => !rec.commit_id.is_some_and(|cid| is_anc(cid, nmid)),
            RefFilter::Contains(t) => rec.commit_id.is_some_and(|cid| is_anc(t, cid)),
            RefFilter::NoContains(t) => !rec.commit_id.is_some_and(|cid| is_anc(t, cid)),
        });
        if keep { records.push(rec); }
    }

    records.sort_by(|a, b| {
        for spec in sorts.iter().rev() {
            let ord = compare_ref_records(a, b, spec, ignore_case);
            if ord != std::cmp::Ordering::Equal { return ord; }
        }
        a.full_name.cmp(&b.full_name)
    });
    if let Some(n) = count { records.truncate(n); }
    for rec in &records { println!("{}", render_ref_format(&tokens, rec)); }
    Ok(ExitCode::SUCCESS)
}

// ==================== 5. git describe ====================

fn collect_filtered_describe_names(
    repo: &gix::Repository,
    select: SelectRef,
    match_globs: &[String],
    exclude_globs: &[String],
) -> Result<gix::hashtable::HashMap<gix::ObjectId, Cow<'static, BStr>>, GitErr> {
    let platform = repo.references().map_err(GitErr::fatal)?;
    let iter = match select {
        SelectRef::AllRefs => platform.all().map_err(GitErr::fatal)?,
        SelectRef::AnnotatedTags | SelectRef::AllTags => platform.tags().map_err(GitErr::fatal)?,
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
        let Some(obj) = ref_direct_oid(&mut r).and_then(|id| repo.find_object(id).ok()) else { continue; };
        let is_tag = obj.kind == Kind::Tag;
        if matches!(select, SelectRef::AnnotatedTags) && !is_tag { continue; }
        let (tag_time, commit_id) = if is_tag {
            let Ok(tag) = obj.try_into_tag() else { continue; };
            let tt = tag.tagger().ok().flatten().map(|s| s.seconds()).unwrap_or(0);
            let Ok(Ok(commit)) = tag.target_id().ok().and_then(|t| repo.find_object(t.detach()).ok()).map(|o| o.peel_to_commit()).ok_or(()) else { continue; };
            (tt, commit.id)
        } else {
            let Ok(commit) = obj.peel_to_commit() else { continue; };
            (0i64, commit.id)
        };
        items.push((commit_id, u8::from(is_tag), tag_time, short_bstr));
    }

    items.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.2.cmp(&b.2)).then_with(|| b.3.cmp(&a.3)));
    let mut map: gix::hashtable::HashMap<gix::ObjectId, Cow<'static, BStr>> = Default::default();
    for (cid, _, _, name) in items { map.insert(cid, Cow::Owned(name)); }
    Ok(map)
}

pub(crate) fn cmd_describe(repo: &gix::Repository, args: &[String]) -> GitResult {
    let mut select = SelectRef::AnnotatedTags;
    let (mut always, mut long, mut exact_match, mut first_parent) = (false, false, false, false);
    let (mut abbrev, mut max_candidates, mut dirty_suffix) = (None, None, None);
    let (mut match_globs, mut exclude_globs, mut revs) = (Vec::new(), Vec::new(), Vec::new());

    let mut parser = lexopt::Parser::from_args(args);
    while let Some(arg) = next_arg("describe", &mut parser)? {
        match arg {
            Long("tags") => select = SelectRef::AllTags,
            Long("all") => select = SelectRef::AllRefs,
            Long("always") => always = true,
            Long("long") => long = true,
            Long("exact-match") => exact_match = true,
            Long("first-parent") => first_parent = true,
            Long("dirty") => dirty_suffix = Some(opt_maybe_val_str(&mut parser).ok().flatten().unwrap_or_else(|| "-dirty".to_string())),
            Long("abbrev") => abbrev = parse_usize_arg(&mut parser),
            Long("candidates") => max_candidates = parse_usize_arg(&mut parser),
            Long("match") => if let Ok(v) = opt_val_str(&mut parser) { match_globs.push(v); },
            Long("exclude") => if let Ok(v) = opt_val_str(&mut parser) { exclude_globs.push(v); },
            Value(v) => revs.push(v.to_string_lossy().into_owned()),
            other => return Err(GitErr::fallback_arg("describe", other)),
        }
    }

    if dirty_suffix.is_some() && !revs.is_empty() {
        return Err(GitErr::fatal("--dirty is incompatible with commit-ishes"));
    }
    let targets = if revs.is_empty() { vec!["HEAD".to_string()] } else { revs };
    let custom_names = (!match_globs.is_empty() || !exclude_globs.is_empty())
        .then(|| collect_filtered_describe_names(repo, select, &match_globs, &exclude_globs))
        .transpose()?;
    let dirty_active = dirty_suffix.filter(|_| repo.is_dirty().unwrap_or(false));
    let ds = dirty_active.as_deref().unwrap_or("");

    for spec in &targets {
        let commit_id = resolve_commit_id(repo, spec)?;
        let no_names = || GitErr::fatal("No names found, cannot describe anything.");
        let mut format = if let Some(ref names) = custom_names {
            let cache = repo.commit_graph_if_enabled().ok().flatten();
            let mut graph = repo.revision_graph(cache.as_ref());
            gix::revision::plumbing::describe(
                &commit_id,
                &mut graph,
                gix::revision::plumbing::describe::Options {
                    name_by_oid: names.clone(),
                    fallback_to_oid: always && !exact_match,
                    first_parent,
                    max_candidates: max_candidates.unwrap_or(10),
                },
            )
            .map_err(GitErr::fatal)?
            .ok_or_else(no_names)?
            .into_format(abbrev.unwrap_or(7))
        } else {
            let commit = repo.find_commit(commit_id).map_err(|_| GitErr::fatal(format!("Not a valid commit {spec}")))?;
            let mut plat = commit.describe().names(select).id_as_fallback(always && !exact_match).traverse_first_parent(first_parent);
            if let Some(mc) = max_candidates { plat = plat.max_candidates(mc); }
            let mut fmt = plat.try_resolve().map_err(GitErr::fatal)?.ok_or_else(no_names)?.format().map_err(GitErr::fatal)?;
            if let Some(a_len) = abbrev { fmt.hex_len = a_len; }
            fmt
        };

        if exact_match && (format.name.is_none() || format.depth != 0) {
            return Err(GitErr::fatal(format!("no tag exactly matches '{commit_id}'")));
        }
        if abbrev == Some(0) && !long {
            if let Some(ref name) = format.name { println!("{}{ds}", name.to_str_lossy()); continue; }
        }
        if long { format.long(true); }
        println!("{format}{ds}");
    }
    Ok(ExitCode::SUCCESS)
}

// ==================== 6. git shortlog ====================

pub(crate) fn cmd_shortlog(repo: &gix::Repository, args: &[String]) -> GitResult {
    let (mut summary, mut numbered, mut show_email, mut use_committer) = (false, false, false, false);
    let (mut all_refs, mut no_merges, mut merges_only) = (false, false, false);
    let (mut limit, mut revs, mut pathspecs) = (None, Vec::new(), Vec::new());

    let (pre, post) = split_and_normalize_args(args, &["--max-count"], |a| {
        (a.len() > 1 && a.starts_with('-') && a[1..].bytes().all(|b| b.is_ascii_digit()))
            .then(|| format!("--max-count={}", &a[1..]))
    });
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = next_arg("shortlog", &mut parser)? {
        match arg {
            Short('s') | Long("summary") => summary = true,
            Short('n') | Long("numbered") => numbered = true,
            Short('e') | Long("email") => show_email = true,
            Short('c') | Long("committer") => use_committer = true,
            Long("all") => all_refs = true,
            Long("no-merges") => no_merges = true,
            Long("merges") => merges_only = true,
            Long("no-color") => {}
            Long("color") => check_color_never("shortlog", &mut parser)?,
            Long("max-count") => limit = parse_usize_arg(&mut parser),
            Value(v) => revs.push(v.to_string_lossy().into_owned()),
            other => return Err(GitErr::fallback_arg("shortlog", other)),
        }
    }
    pathspecs.extend(post.iter().cloned());

    let mut extra_tips = Vec::new();
    if all_refs {
        if let Ok(refs) = repo.references() {
            if let Ok(all) = refs.all() {
                for mut r in all.flatten() {
                    if let Some(id) = r
                        .peel_to_id()
                        .ok()
                        .filter(|id| repo.find_header(id.detach()).is_ok_and(|h| h.kind() == Kind::Commit))
                    {
                        extra_tips.push(id.detach());
                    }
                }
            }
        }
    } else if revs.is_empty() && repo.head_id().is_err() {
        return Ok(ExitCode::SUCCESS);
    }

    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut seen_commits = 0usize;

    walk_commits(repo, &revs, extra_tips, false, |cid| {
        if limit.is_some_and(|max| seen_commits >= max) {
            return std::ops::ControlFlow::Break(());
        }
        let Ok(commit) = repo.find_commit(cid) else {
            return std::ops::ControlFlow::Continue(());
        };
        let parents = commit.parent_ids().count();
        if (no_merges && parents > 1) || (merges_only && parents <= 1) {
            return std::ops::ControlFlow::Continue(());
        }
        if !pathspecs.is_empty() && commit_tree_changes(repo, &commit, &pathspecs).map_or(true, |v| v.is_empty()) {
            return std::ops::ControlFlow::Continue(());
        }
        let sig = if use_committer { commit.committer().ok() } else { commit.author().ok() };
        let key = sig.map_or_else(
            || "unknown".to_string(),
            |s| if show_email { format!("{} <{}>", s.name.to_str_lossy(), s.email.to_str_lossy()) } else { s.name.to_str_lossy().into_owned() },
        );
        groups.entry(key).or_default().push(commit_subject(&commit));
        seen_commits += 1;
        if limit.is_some_and(|max| seen_commits >= max) {
            std::ops::ControlFlow::Break(())
        } else {
            std::ops::ControlFlow::Continue(())
        }
    })?;

    let mut ordered: Vec<(String, Vec<String>)> = groups.into_iter().collect();
    if numbered {
        ordered.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
    }
    for (author, subjects) in ordered {
        if summary {
            println!("{:>6}\t{author}", subjects.len());
        } else {
            println!("{author} ({}):", subjects.len());
            for s in subjects { println!("      {s}"); }
            println!();
        }
    }
    Ok(ExitCode::SUCCESS)
}

// ==================== 7. git diff-tree ====================

fn diff_direct_tree_entries(
    repo: &gix::Repository,
    old_tree: Option<gix::ObjectId>,
    new_tree: gix::ObjectId,
    pathspecs: &[String],
) -> Result<Vec<TreeChange>, GitErr> {
    let read_top = |tid: gix::ObjectId| -> Result<BTreeMap<String, (gix::ObjectId, u32)>, GitErr> {
        let tree = repo.find_tree(tid).map_err(GitErr::fatal)?;
        tree.iter()
            .map(|e| e.map(|e| (e.filename().to_str_lossy().into_owned(), (e.object_id(), u32::from(e.mode().value())))).map_err(GitErr::fatal))
            .collect()
    };
    let (old_map, new_map) = (old_tree.map(read_top).transpose()?.unwrap_or_default(), read_top(new_tree)?);
    let mut out = Vec::new();
    for (p, &ov) in &old_map {
        if !matches_pathspecs(p, pathspecs) { continue; }
        match new_map.get(p) {
            None => out.push(TreeChange { status: 'D', path: p.clone(), old: Some(ov), new: None }),
            Some(&nv) if nv != ov => out.push(TreeChange { status: 'M', path: p.clone(), old: Some(ov), new: Some(nv) }),
            _ => {}
        }
    }
    for (p, &nv) in &new_map {
        if !old_map.contains_key(p) && matches_pathspecs(p, pathspecs) {
            out.push(TreeChange { status: 'A', path: p.clone(), old: None, new: Some(nv) });
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(out)
}

pub(crate) fn cmd_diff_tree(repo: &gix::Repository, args: &[String]) -> GitResult {
    let (mut recursive, mut root, mut no_commit_id, mut patch, mut first_parent_merge, mut zero) =
        (false, false, false, false, false, false);
    let (mut diff_mode, mut abbrev, mut context) = (None, None, 3u32);
    let (mut revs, mut pathspecs) = (Vec::new(), Vec::new());

    let (pre, post) = split_and_normalize_args(args, &["-U", "--unified"], |_| None);
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = next_arg("diff-tree", &mut parser)? {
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
            Long("abbrev") => abbrev = Some(parse_opt_usize_arg(&mut parser, 7)),
            Short('U') | Long("unified") => context = parse_usize_arg(&mut parser).unwrap_or(3) as u32,
            Long("color") => check_color_never("diff-tree", &mut parser)?,
            Value(v) => {
                let s = v.to_string_lossy().into_owned();
                if revs.len() < 2 && resolve_tree_id(repo, &s).is_ok() { revs.push(s); } else { pathspecs.push(s); }
            }
            other => return Err(GitErr::fallback_arg("diff-tree", other)),
        }
    }
    pathspecs.extend(post.iter().cloned());

    if revs.is_empty() {
        return Err(GitErr::Usage("usage: git diff-tree [-r] [--root] [--no-commit-id] [--name-only|--name-status|--stat|--numstat|-p] <tree-ish> [<tree-ish>]"));
    }

    let mut commit_header = None;
    let (old_tree, new_tree) = if revs.len() >= 2 {
        (Some(resolve_tree_id(repo, &revs[0])?), resolve_tree_id(repo, &revs[1])?)
    } else {
        let commit_id = resolve_commit_id(repo, &revs[0])?;
        let commit = repo.find_commit(commit_id).map_err(|_| GitErr::Code(128))?;
        let parents: Vec<gix::ObjectId> = commit.parent_ids().map(|id| id.detach()).collect();
        if (parents.is_empty() && !root) || (parents.len() > 1 && !first_parent_merge) {
            return Ok(ExitCode::SUCCESS);
        }
        commit_header = Some(commit_id);
        let new_t = commit.tree_id().map_err(GitErr::fatal)?.detach();
        let old_t = parents.first().map(|&pid| {
            repo.find_commit(pid).map_err(|_| GitErr::Code(128))?.tree_id().map_err(|_| GitErr::Code(128)).map(|t| t.detach())
        }).transpose()?;
        (old_t, new_t)
    };

    let diff_rows = if recursive {
        diff_trees(repo, old_tree, Some(new_tree), &pathspecs)?
    } else {
        diff_direct_tree_entries(repo, old_tree, new_tree, &pathspecs)?
    };
    if diff_rows.is_empty() { return Ok(ExitCode::SUCCESS); }

    let term = if zero { '\0' } else { '\n' };
    if let Some(cid) = commit_header { if !no_commit_id { print!("{cid}{term}"); } }

    let fmt_oid = |oid: Option<gix::ObjectId>| match oid {
        Some(id) => abbrev.map_or_else(|| id.to_string(), |n| short_hex(&id, n.max(4))),
        None => "0".repeat(abbrev.map_or(40, |n| n.max(4))),
    };
    let effective_mode = diff_mode.or_else(|| patch.then_some(DiffOutputMode::Patch(context)));

    for ch in &diff_rows {
        if let Some(mode) = effective_mode {
            emit_tree_change(repo, mode, ch, zero);
        } else {
            let (om, nm) = (ch.old.map_or(0, |(_, m)| m), ch.new.map_or(0, |(_, m)| m));
            let (oo, no) = (fmt_oid(ch.old.map(|(id, _)| id)), fmt_oid(ch.new.map(|(id, _)| id)));
            if zero {
                print!(":{om:06o} {nm:06o} {oo} {no} {}\0{}\0", ch.status, ch.path);
            } else {
                println!(":{om:06o} {nm:06o} {oo} {no} {}\t{}", ch.status, ch.path);
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}

// ==================== 8. git grep ====================

#[derive(Clone, Copy, PartialEq, Eq)]
enum GrepPatternMode { Basic, Extended, Fixed }

fn print_grep_line(display_path: &str, print_filename: bool, line_number: bool, sep: char, lineno: usize, text: &str) {
    if print_filename { print!("{display_path}{sep}"); }
    if line_number { print!("{lineno}{sep}"); }
    println!("{text}");
}

pub(crate) fn cmd_grep(repo: &gix::Repository, args: &[String]) -> GitResult {
    let (mut cached, mut ignore_case, mut invert_match, mut line_number) = (false, false, false, false);
    let (mut files_with_matches, mut files_without_match, mut count_only) = (false, false, false);
    let (mut show_filename, mut pattern_mode) = (None, GrepPatternMode::Basic);
    let (mut word_regexp, mut quiet, mut skip_binary, mut only_matching, mut full_name) = (false, false, false, false, false);
    let (mut max_count, mut before_ctx, mut after_ctx) = (None, 0usize, 0usize);
    let (mut patterns, mut positional) = (Vec::new(), Vec::new());

    let (pre, post) = split_and_normalize_args(
        args,
        &["-e", "--regexp", "-m", "--max-count", "-A", "--after-context", "-B", "--before-context", "-C", "--context"],
        |_| None,
    );
    let mut parser = lexopt::Parser::from_args(pre);
    while let Some(arg) = next_arg("grep", &mut parser)? {
        match arg {
            Long("cached") => cached = true,
            Short('i') | Long("ignore-case") => ignore_case = true,
            Short('v') | Long("invert-match") => invert_match = true,
            Short('n') | Long("line-number") => line_number = true,
            Short('l') | Long("files-with-matches") | Long("name-only") => files_with_matches = true,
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
            Long("color") => check_color_never("grep", &mut parser)?,
            Short('e') | Long("regexp") => if let Ok(v) = opt_val_str(&mut parser) { patterns.push(v); },
            Short('m') | Long("max-count") => max_count = parse_usize_arg(&mut parser),
            Short('A') | Long("after-context") => after_ctx = parse_usize_arg(&mut parser).unwrap_or(0),
            Short('B') | Long("before-context") => before_ctx = parse_usize_arg(&mut parser).unwrap_or(0),
            Short('C') | Long("context") => {
                let n = parse_usize_arg(&mut parser).unwrap_or(0);
                before_ctx = n;
                after_ctx = n;
            }
            Value(v) => positional.push(v.to_string_lossy().into_owned()),
            other => return Err(GitErr::fallback_arg("grep", other)),
        }
    }

    let mut pos_iter = positional.into_iter();
    if patterns.is_empty() {
        patterns.push(pos_iter.next().ok_or(GitErr::Usage("usage: git grep [<options>] [-e] <pattern> [<rev>...] [[--] <path>...]"))?);
    }

    let (mut tree_specs, mut pathspecs) = (Vec::new(), Vec::new());
    let wt_dir = repo.workdir().map(|p| p.to_path_buf());
    for arg in pos_iter {
        if pathspecs.is_empty() && !wt_dir.as_ref().is_some_and(|wt| wt.join(&arg).exists()) {
            if let Ok(tid) = resolve_tree_id(repo, &arg) { tree_specs.push((arg, tid)); continue; }
        }
        pathspecs.push(arg);
    }
    pathspecs.extend(post.iter().cloned());

    let exprs: Vec<String> = patterns
        .iter()
        .map(|raw_pat| {
            let expr = match pattern_mode {
                GrepPatternMode::Fixed => regex::escape(raw_pat),
                GrepPatternMode::Extended => raw_pat.clone(),
                GrepPatternMode::Basic => bre_to_ere(raw_pat),
            };
            if word_regexp { format!(r"\b(?:{expr})\b") } else { expr }
        })
        .collect();
    let regex_set = RegexSetBuilder::new(&exprs)
        .case_insensitive(ignore_case)
        .build()
        .map_err(|e| GitErr::fatal(format!("invalid regex: {e}")))?;
    let only_regexes: Vec<Regex> = if only_matching && !invert_match {
        exprs
            .iter()
            .map(|e| RegexBuilder::new(e).case_insensitive(ignore_case).build().map_err(|err| GitErr::fatal(format!("invalid regex: {err}"))))
            .collect::<Result<_, _>>()?
    } else {
        Vec::new()
    };

    let cwd_prefix = if full_name {
        String::new()
    } else {
        repo.prefix()
            .ok()
            .flatten()
            .map(|p| p.to_string_lossy().replace('\\', "/").trim_matches('/').to_string())
            .unwrap_or_default()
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
                if clean.is_empty() || clean == "." { cwd_prefix.clone() } else { format!("{cwd_prefix}/{clean}") }
            })
            .collect()
    };

    let print_filename = show_filename.unwrap_or(true);
    let need_context = (before_ctx > 0 || after_ctx > 0) && !files_without_match && !files_with_matches && !count_only && !quiet && !(only_matching && !invert_match);
    let mut any_match = false;
    let mut line_buf: Vec<u8> = Vec::with_capacity(4096);
    let mut before_buf: VecDeque<(usize, String)> = VecDeque::with_capacity(before_ctx);

    let mut visit_reader = |prefix: Option<&str>, repo_path: &str, reader: &mut dyn BufRead| -> bool {
        let rel = if !cwd_prefix.is_empty() {
            repo_path.strip_prefix(&format!("{cwd_prefix}/")).unwrap_or(repo_path)
        } else {
            repo_path
        };
        let display_path = match prefix { Some(rev) => format!("{rev}:{rel}"), None => rel.to_string() };
        let is_hit = |s: &str| regex_set.is_match(s) ^ invert_match;

        let head = match reader.fill_buf() {
            Ok(b) => b,
            Err(_) => return false,
        };
        if is_binary(head) {
            if skip_binary { return false; }
            let mut all = Vec::new();
            if reader.read_to_end(&mut all).is_err() { return false; }
            let text = String::from_utf8_lossy(&all);
            if is_hit(&text) {
                any_match = true;
                if quiet { return true; }
                if files_with_matches { println!("{display_path}"); }
                else if !files_without_match && !count_only { println!("Binary file {display_path} matches"); }
            } else if files_without_match {
                any_match = true;
                if quiet { return true; }
                println!("{display_path}");
            }
            return false;
        }

        // Streaming path for all non-context modes (`-l`, `-L`, `-c`, `-q`, `-o`, default).
        if !need_context {
            let mut match_count = 0usize;
            let mut lineno = 0usize;
            loop {
                if max_count.is_some_and(|mc| match_count >= mc) { break; }
                line_buf.clear();
                let n = match reader.read_until(b'\n', &mut line_buf) {
                    Ok(n) => n,
                    Err(_) => break,
                };
                if n == 0 { break; }
                lineno += 1;
                let trimmed = line_buf.strip_suffix(b"\n").unwrap_or(&line_buf);
                let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
                let line = String::from_utf8_lossy(trimmed);
                if !is_hit(&line) { continue; }
                match_count += 1;
                if !files_without_match {
                    any_match = true;
                    if quiet { return true; }
                    if files_with_matches { println!("{display_path}"); return false; }
                    if !count_only {
                        if only_matching && !invert_match {
                            for re in &only_regexes {
                                for m in re.find_iter(&line) {
                                    print_grep_line(&display_path, print_filename, line_number, ':', lineno, m.as_str());
                                }
                            }
                        } else {
                            print_grep_line(&display_path, print_filename, line_number, ':', lineno, &line);
                        }
                    }
                }
            }
            if files_without_match && match_count == 0 {
                any_match = true;
                if quiet { return true; }
                println!("{display_path}");
            } else if count_only && match_count > 0 {
                if print_filename { println!("{display_path}:{match_count}"); } else { println!("{match_count}"); }
            }
            return false;
        }

        // Streaming context-enabled line printing (`-A`/`-B`/`-C`) with bounded VecDeque ring buffer.
        before_buf.clear();
        let mut match_count = 0usize;
        let mut after_remaining = 0usize;
        let mut last_printed_lineno: Option<usize> = None;
        let mut lineno = 0usize;
        loop {
            let at_max = max_count.is_some_and(|mc| match_count >= mc);
            if at_max && after_remaining == 0 { break; }
            line_buf.clear();
            let n = match reader.read_until(b'\n', &mut line_buf) {
                Ok(n) => n,
                Err(_) => break,
            };
            if n == 0 { break; }
            lineno += 1;
            let trimmed = line_buf.strip_suffix(b"\n").unwrap_or(&line_buf);
            let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
            let line = String::from_utf8_lossy(trimmed);

            if at_max {
                print_grep_line(&display_path, print_filename, line_number, '-', lineno, &line);
                last_printed_lineno = Some(lineno);
                after_remaining -= 1;
                continue;
            }

            if is_hit(&line) {
                match_count += 1;
                any_match = true;
                let first_to_print = before_buf.front().map_or(lineno, |(ln, _)| *ln);
                if let Some(last) = last_printed_lineno
                    && first_to_print > last + 1
                {
                    println!("--");
                }
                while let Some((bln, btext)) = before_buf.pop_front() {
                    print_grep_line(&display_path, print_filename, line_number, '-', bln, &btext);
                }
                print_grep_line(&display_path, print_filename, line_number, ':', lineno, &line);
                last_printed_lineno = Some(lineno);
                after_remaining = after_ctx;
            } else if after_remaining > 0 {
                print_grep_line(&display_path, print_filename, line_number, '-', lineno, &line);
                last_printed_lineno = Some(lineno);
                after_remaining -= 1;
            } else if before_ctx > 0 {
                if before_buf.len() == before_ctx {
                    before_buf.pop_front();
                }
                before_buf.push_back((lineno, line.into_owned()));
            }
        }
        false
    };

    if !tree_specs.is_empty() {
        for (rev_label, tree_id) in tree_specs {
            let flow = visit_tree_blobs(repo, tree_id, &effective_pathspecs, &mut |path, oid, _| {
                if let Some(bytes) = load_blob(repo, oid) {
                    let mut cursor = io::Cursor::new(bytes.as_slice());
                    if visit_reader(Some(&rev_label), path, &mut cursor) {
                        return std::ops::ControlFlow::Break(());
                    }
                }
                std::ops::ControlFlow::Continue(())
            })?;
            if flow.is_break() {
                return Ok(ExitCode::SUCCESS);
            }
        }
    } else {
        let wt = (!cached)
            .then(|| repo.workdir().ok_or_else(|| GitErr::fatal("this operation must be run in a work tree")))
            .transpose()?;
        let index = repo.index_or_empty().map_err(GitErr::fatal)?;
        for entry in index.entries() {
            let path = entry.path(&index).to_str_lossy();
            if !matches_pathspecs(&path, &effective_pathspecs) { continue; }
            let stop = match wt {
                Some(dir) => match std::fs::File::open(dir.join(path.as_ref())) {
                    Ok(file) => {
                        let mut reader = io::BufReader::with_capacity(64 * 1024, file);
                        visit_reader(None, &path, &mut reader)
                    }
                    Err(_) => false,
                },
                None => match load_blob(repo, entry.id) {
                    Some(bytes) => {
                        let mut cursor = io::Cursor::new(bytes.as_slice());
                        visit_reader(None, &path, &mut cursor)
                    }
                    None => false,
                },
            };
            if stop { return Ok(ExitCode::SUCCESS); }
        }
    }

    if any_match { Ok(ExitCode::SUCCESS) } else { Err(GitErr::Code(1)) }
}
