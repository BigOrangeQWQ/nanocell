use std::borrow::Cow;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process;
use walkdir::{DirEntry, WalkDir};

fn main() {
    nanocell_wasi_init_cwd::init_cwd();
    match run() {
        Ok(0) => {}
        Ok(code) => process::exit(code),
        Err(err) => {
            let _ = writeln!(io::stderr(), "find: {err}");
            process::exit(1);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FileTypeFilter {
    File,
    Dir,
    Symlink,
}

#[derive(Clone, Copy)]
enum SizeCmp {
    Less(u64),
    Exact(u64),
    Greater(u64),
}

enum Expr {
    True,
    False,
    Name(String, bool),
    Path(String, bool),
    Type(FileTypeFilter),
    Empty,
    Size(SizeCmp),
    Print,
    Print0,
    Prune,
    Delete,
    Not(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Comma(Box<Expr>, Box<Expr>),
}

impl Expr {
    fn has_action(&self) -> bool {
        match self {
            Expr::Print | Expr::Print0 | Expr::Delete => true,
            Expr::Not(e) => e.has_action(),
            Expr::And(a, b) | Expr::Or(a, b) | Expr::Comma(a, b) => {
                a.has_action() || b.has_action()
            }
            _ => false,
        }
    }
}

struct Options {
    paths: Vec<String>,
    min_depth: Option<usize>,
    max_depth: Option<usize>,
    follow_links: bool,
    depth_first: bool,
    expr: Expr,
}

#[inline]
fn fold_char(c: char, ci: bool) -> char {
    if ci { c.to_ascii_lowercase() } else { c }
}

fn match_char_class(p: &[char], mut i: usize, ch: char, ci: bool) -> Option<(bool, usize)> {
    let ch = fold_char(ch, ci);
    let negate = matches!(p.get(i), Some('!' | '^'));
    if negate {
        i += 1;
    }
    let start = i;
    let mut matched = false;
    while i < p.len() {
        if p[i] == ']' && i > start {
            return Some((matched ^ negate, i + 1));
        }
        let lo = if p[i] == '\\' && i + 1 < p.len() {
            i += 1;
            p[i]
        } else {
            p[i]
        };
        i += 1;
        if i + 1 < p.len() && p[i] == '-' && p[i + 1] != ']' {
            i += 1;
            let hi = if p[i] == '\\' && i + 1 < p.len() {
                i += 1;
                p[i]
            } else {
                p[i]
            };
            i += 1;
            if ch >= fold_char(lo, ci) && ch <= fold_char(hi, ci) {
                matched = true;
            }
        } else if fold_char(lo, ci) == ch {
            matched = true;
        }
    }
    None
}

#[inline]
fn fold_byte(b: u8, ci: bool) -> u8 {
    if ci { b.to_ascii_lowercase() } else { b }
}

fn match_char_class_ascii(p: &[u8], mut i: usize, ch: u8, ci: bool) -> Option<(bool, usize)> {
    let ch = fold_byte(ch, ci);
    let negate = matches!(p.get(i), Some(b'!' | b'^'));
    if negate {
        i += 1;
    }
    let start = i;
    let mut matched = false;
    while i < p.len() {
        if p[i] == b']' && i > start {
            return Some((matched ^ negate, i + 1));
        }
        let lo = if p[i] == b'\\' && i + 1 < p.len() {
            i += 1;
            p[i]
        } else {
            p[i]
        };
        i += 1;
        if i + 1 < p.len() && p[i] == b'-' && p[i + 1] != b']' {
            i += 1;
            let hi = if p[i] == b'\\' && i + 1 < p.len() {
                i += 1;
                p[i]
            } else {
                p[i]
            };
            i += 1;
            if ch >= fold_byte(lo, ci) && ch <= fold_byte(hi, ci) {
                matched = true;
            }
        } else if fold_byte(lo, ci) == ch {
            matched = true;
        }
    }
    None
}

fn wildmatch_ascii(p: &[u8], t: &[u8], case_insensitive: bool) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
            continue;
        }
        if pi < p.len() && p[pi] == b'?' {
            pi += 1;
            ti += 1;
            continue;
        }
        if pi < p.len() && p[pi] == b'[' {
            if let Some((ok, next_pi)) = match_char_class_ascii(p, pi + 1, t[ti], case_insensitive)
            {
                if ok {
                    pi = next_pi;
                    ti += 1;
                    continue;
                }
            } else if t[ti] == b'[' {
                pi += 1;
                ti += 1;
                continue;
            }
        } else if pi < p.len() {
            let (pc, step) = if p[pi] == b'\\' && pi + 1 < p.len() {
                (p[pi + 1], 2)
            } else {
                (p[pi], 1)
            };
            if fold_byte(pc, case_insensitive) == fold_byte(t[ti], case_insensitive) {
                pi += step;
                ti += 1;
                continue;
            }
        }
        if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn wildmatch(pattern: &str, text: &str, case_insensitive: bool) -> bool {
    if pattern.is_ascii() && text.is_ascii() {
        return wildmatch_ascii(pattern.as_bytes(), text.as_bytes(), case_insensitive);
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
            continue;
        }
        if pi < p.len() && p[pi] == '?' {
            pi += 1;
            ti += 1;
            continue;
        }
        if pi < p.len() && p[pi] == '[' {
            if let Some((ok, next_pi)) = match_char_class(&p, pi + 1, t[ti], case_insensitive) {
                if ok {
                    pi = next_pi;
                    ti += 1;
                    continue;
                }
            } else if t[ti] == '[' {
                pi += 1;
                ti += 1;
                continue;
            }
        } else if pi < p.len() {
            let (pc, step) = if p[pi] == '\\' && pi + 1 < p.len() {
                (p[pi + 1], 2)
            } else {
                (p[pi], 1)
            };
            if fold_char(pc, case_insensitive) == fold_char(t[ti], case_insensitive) {
                pi += step;
                ti += 1;
                continue;
            }
        }
        if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn parse_size(raw: &str) -> Result<SizeCmp, String> {
    let (mode, rest) = if let Some(r) = raw.strip_prefix('+') {
        ('+', r)
    } else if let Some(r) = raw.strip_prefix('-') {
        ('-', r)
    } else {
        ('=', raw)
    };
    let (num_str, unit) = match rest.chars().last() {
        Some('c') => (&rest[..rest.len() - 1], 1u64),
        Some('b') => (&rest[..rest.len() - 1], 512u64),
        Some('w') => (&rest[..rest.len() - 1], 2u64),
        Some('k') => (&rest[..rest.len() - 1], 1024u64),
        Some('M') => (&rest[..rest.len() - 1], 1024u64 * 1024),
        Some('G') => (&rest[..rest.len() - 1], 1024u64 * 1024 * 1024),
        _ => (rest, 512u64),
    };
    let n: u64 = num_str
        .parse()
        .map_err(|_| format!("invalid argument `{raw}' to `-size'"))?;
    let bytes = n.saturating_mul(unit);
    Ok(match mode {
        '+' => SizeCmp::Greater(bytes),
        '-' => SizeCmp::Less(bytes),
        _ => SizeCmp::Exact(bytes),
    })
}

struct Parser<'a> {
    tokens: &'a [String],
    pos: usize,
    min_depth: Option<usize>,
    max_depth: Option<usize>,
    follow_links: bool,
    depth_first: bool,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&'a str> {
        self.tokens.get(self.pos).map(String::as_str)
    }

    fn next(&mut self) -> Option<&'a str> {
        let tok = self.tokens.get(self.pos).map(String::as_str);
        if tok.is_some() {
            self.pos += 1;
        }
        tok
    }

    fn require_arg(&mut self, flag: &str) -> Result<&'a str, String> {
        self.next()
            .ok_or_else(|| format!("missing argument to `{flag}'"))
    }

    fn parse_comma(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_or()?;
        while self.peek() == Some(",") {
            self.next();
            let right = self.parse_or()?;
            left = Expr::Comma(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_or(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_and()?;
        while matches!(self.peek(), Some("-o" | "-or")) {
            self.next();
            let right = self.parse_and()?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Expr, String> {
        let mut left = self.parse_not()?;
        loop {
            match self.peek() {
                None | Some(")" | "-o" | "-or" | ",") => break,
                Some(tok) => {
                    if matches!(tok, "-a" | "-and") {
                        self.next();
                    }
                    let right = self.parse_not()?;
                    left = Expr::And(Box::new(left), Box::new(right));
                }
            }
        }
        Ok(left)
    }

    fn parse_not(&mut self) -> Result<Expr, String> {
        if matches!(self.peek(), Some("!" | "-not")) {
            self.next();
            let inner = self.parse_not()?;
            return Ok(Expr::Not(Box::new(inner)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<Expr, String> {
        let Some(tok) = self.next() else {
            return Err("expected expression".to_string());
        };
        match tok {
            "(" => {
                let expr = self.parse_comma()?;
                if self.next() != Some(")") {
                    return Err("missing closing ')'".to_string());
                }
                Ok(expr)
            }
            "-maxdepth" | "-mindepth" => {
                let val = self.require_arg(tok)?;
                let n: usize = val
                    .parse()
                    .map_err(|_| format!("invalid argument `{val}' to `{tok}'"))?;
                if tok == "-maxdepth" {
                    self.max_depth = Some(n);
                } else {
                    self.min_depth = Some(n);
                }
                Ok(Expr::True)
            }
            "-depth" => {
                self.depth_first = true;
                Ok(Expr::True)
            }
            "-follow" => {
                self.follow_links = true;
                Ok(Expr::True)
            }
            "-name" | "-iname" | "-path" | "-wholename" | "-ipath" | "-iwholename" => {
                let pat = self.require_arg(tok)?.to_string();
                let ci = tok.starts_with("-i");
                Ok(if matches!(tok, "-name" | "-iname") {
                    Expr::Name(pat, ci)
                } else {
                    Expr::Path(pat, ci)
                })
            }
            "-type" => {
                let t = match self.require_arg(tok)? {
                    "f" => FileTypeFilter::File,
                    "d" => FileTypeFilter::Dir,
                    "l" => FileTypeFilter::Symlink,
                    other => return Err(format!("unknown argument to -type: {other}")),
                };
                Ok(Expr::Type(t))
            }
            "-empty" => Ok(Expr::Empty),
            "-size" => Ok(Expr::Size(parse_size(self.require_arg(tok)?)?)),
            "-true" => Ok(Expr::True),
            "-false" => Ok(Expr::False),
            "-print" => Ok(Expr::Print),
            "-print0" => Ok(Expr::Print0),
            "-prune" => Ok(Expr::Prune),
            "-delete" => {
                self.depth_first = true;
                Ok(Expr::Delete)
            }
            other => Err(format!("unknown predicate `{other}'")),
        }
    }
}

fn parse_args(args: &[String]) -> Result<Options, String> {
    let mut i = 0;
    let mut follow_links = false;
    let mut paths = Vec::new();

    // Leading flags (-L, -P, -H)
    while i < args.len() {
        match args[i].as_str() {
            "-L" => {
                follow_links = true;
                i += 1;
            }
            "-P" | "-H" => {
                follow_links = false;
                i += 1;
            }
            _ => break,
        }
    }

    // Starting paths: everything before the first expression token (`-`, `!`, `(`)
    while i < args.len() {
        let a = args[i].as_str();
        if a == "!" || a == "(" || a == ")" || a == "," || (a.starts_with('-') && a.len() > 1) {
            break;
        }
        paths.push(args[i].clone());
        i += 1;
    }

    if paths.is_empty() {
        paths.push(".".to_string());
    }

    let expr_tokens = &args[i..];
    let mut parser = Parser {
        tokens: expr_tokens,
        pos: 0,
        min_depth: None,
        max_depth: None,
        follow_links,
        depth_first: false,
    };

    let expr = if expr_tokens.is_empty() {
        Expr::Print
    } else {
        let parsed = parser.parse_comma()?;
        if parser.pos < expr_tokens.len() {
            return Err(format!("unexpected token `{}'", expr_tokens[parser.pos]));
        }
        if parsed.has_action() {
            parsed
        } else {
            Expr::And(Box::new(parsed), Box::new(Expr::Print))
        }
    };

    Ok(Options {
        paths,
        min_depth: parser.min_depth,
        max_depth: parser.max_depth,
        follow_links: parser.follow_links,
        depth_first: parser.depth_first,
        expr,
    })
}

fn entry_basename(path: &Path) -> Cow<'_, str> {
    if let Some(name) = path.file_name() {
        name.to_string_lossy()
    } else {
        path.to_string_lossy()
    }
}

struct EvalCtx<'a> {
    entry: &'a DirEntry,
    display_path: &'a str,
    stdout: &'a mut dyn Write,
    pruned: bool,
    broken_pipe: bool,
    had_err: &'a mut bool,
}

impl EvalCtx<'_> {
    fn eval(&mut self, expr: &Expr) -> bool {
        if self.broken_pipe {
            return false;
        }
        match expr {
            Expr::True => true,
            Expr::False => false,
            Expr::Name(pat, ci) => wildmatch(pat, &entry_basename(self.entry.path()), *ci),
            Expr::Path(pat, ci) => wildmatch(pat, self.display_path, *ci),
            Expr::Type(expected) => {
                let ft = self.entry.file_type();
                match expected {
                    FileTypeFilter::File => ft.is_file(),
                    FileTypeFilter::Dir => ft.is_dir(),
                    FileTypeFilter::Symlink => ft.is_symlink(),
                }
            }
            Expr::Empty => {
                let ft = self.entry.file_type();
                if ft.is_dir() {
                    fs::read_dir(self.entry.path())
                        .map(|mut rd| rd.next().is_none())
                        .unwrap_or(false)
                } else if ft.is_file() {
                    self.entry
                        .metadata()
                        .map(|m| m.len() == 0)
                        .unwrap_or(false)
                } else {
                    false
                }
            }
            Expr::Size(cmp) => {
                let len = self.entry.metadata().map(|m| m.len()).unwrap_or(0);
                match *cmp {
                    SizeCmp::Less(n) => len < n,
                    SizeCmp::Exact(n) => len == n,
                    SizeCmp::Greater(n) => len > n,
                }
            }
            Expr::Print => {
                if let Err(e) = writeln!(self.stdout, "{}", self.display_path) {
                    if e.kind() == io::ErrorKind::BrokenPipe {
                        self.broken_pipe = true;
                    } else {
                        *self.had_err = true;
                    }
                    return false;
                }
                true
            }
            Expr::Print0 => {
                if let Err(e) = write!(self.stdout, "{}\0", self.display_path) {
                    if e.kind() == io::ErrorKind::BrokenPipe {
                        self.broken_pipe = true;
                    } else {
                        *self.had_err = true;
                    }
                    return false;
                }
                true
            }
            Expr::Prune => {
                if self.entry.file_type().is_dir() {
                    self.pruned = true;
                }
                true
            }
            Expr::Delete => {
                let res = if self.entry.file_type().is_dir() {
                    fs::remove_dir(self.entry.path())
                } else {
                    fs::remove_file(self.entry.path())
                };
                if let Err(e) = res {
                    let _ = writeln!(
                        io::stderr(),
                        "find: cannot delete '{}': {e}",
                        self.display_path
                    );
                    *self.had_err = true;
                    false
                } else {
                    true
                }
            }
            Expr::Not(inner) => !self.eval(inner),
            Expr::And(a, b) => self.eval(a) && self.eval(b),
            Expr::Or(a, b) => self.eval(a) || self.eval(b),
            Expr::Comma(a, b) => {
                let _ = self.eval(a);
                self.eval(b)
            }
        }
    }
}

fn run() -> Result<i32, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = parse_args(&args)?;

    let mut stdout = io::BufWriter::with_capacity(64 * 1024, io::stdout().lock());
    let mut had_err = false;
    let mut broken_pipe = false;

    'outer: for root in &opts.paths {
        let mut walker = WalkDir::new(root)
            .follow_links(opts.follow_links)
            .contents_first(opts.depth_first);
        if let Some(max_d) = opts.max_depth {
            walker = walker.max_depth(max_d);
        }

        let mut iter = walker.into_iter();
        while let Some(item) = iter.next() {
            match item {
                Ok(entry) => {
                    if let Some(min_d) = opts.min_depth {
                        if entry.depth() < min_d {
                            continue;
                        }
                    }
                    let display_path = entry.path().to_string_lossy();
                    let mut ctx = EvalCtx {
                        entry: &entry,
                        display_path: &display_path,
                        stdout: &mut stdout,
                        pruned: false,
                        broken_pipe: false,
                        had_err: &mut had_err,
                    };
                    let _ = ctx.eval(&opts.expr);
                    if ctx.broken_pipe {
                        broken_pipe = true;
                        break 'outer;
                    }
                    if ctx.pruned && !opts.depth_first {
                        iter.skip_current_dir();
                    }
                }
                Err(err) => {
                    let _ = writeln!(io::stderr(), "find: {err}");
                    had_err = true;
                }
            }
        }
    }

    if broken_pipe {
        return Ok(0);
    }
    match stdout.flush() {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(0),
        Err(e) => return Err(e.to_string()),
    }
    Ok(if had_err { 1 } else { 0 })
}
