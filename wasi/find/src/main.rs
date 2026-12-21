use globset::{GlobBuilder, GlobMatcher};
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
    Name(GlobMatcher),
    Path(GlobMatcher),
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

fn build_glob(pattern: &str, case_insensitive: bool, literal_sep: bool) -> Result<GlobMatcher, String> {
    GlobBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .literal_separator(literal_sep)
        .backslash_escape(true)
        .build()
        .map(|g| g.compile_matcher())
        .map_err(|e| format!("invalid pattern '{pattern}': {e}"))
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
                Some("-a" | "-and") => {
                    self.next();
                    let right = self.parse_not()?;
                    left = Expr::And(Box::new(left), Box::new(right));
                }
                Some(_) => {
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
            "-maxdepth" => {
                let val = self
                    .next()
                    .ok_or_else(|| "missing argument to `-maxdepth'".to_string())?;
                let n: usize = val
                    .parse()
                    .map_err(|_| format!("invalid argument `{val}' to `-maxdepth'"))?;
                self.max_depth = Some(n);
                Ok(Expr::True)
            }
            "-mindepth" => {
                let val = self
                    .next()
                    .ok_or_else(|| "missing argument to `-mindepth'".to_string())?;
                let n: usize = val
                    .parse()
                    .map_err(|_| format!("invalid argument `{val}' to `-mindepth'"))?;
                self.min_depth = Some(n);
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
            "-name" => {
                let pat = self
                    .next()
                    .ok_or_else(|| "missing argument to `-name'".to_string())?;
                Ok(Expr::Name(build_glob(pat, false, false)?))
            }
            "-iname" => {
                let pat = self
                    .next()
                    .ok_or_else(|| "missing argument to `-iname'".to_string())?;
                Ok(Expr::Name(build_glob(pat, true, false)?))
            }
            "-path" | "-wholename" => {
                let pat = self
                    .next()
                    .ok_or_else(|| format!("missing argument to `{tok}'"))?;
                Ok(Expr::Path(build_glob(pat, false, false)?))
            }
            "-ipath" | "-iwholename" => {
                let pat = self
                    .next()
                    .ok_or_else(|| format!("missing argument to `{tok}'"))?;
                Ok(Expr::Path(build_glob(pat, true, false)?))
            }
            "-type" => {
                let val = self
                    .next()
                    .ok_or_else(|| "missing argument to `-type'".to_string())?;
                let t = match val {
                    "f" => FileTypeFilter::File,
                    "d" => FileTypeFilter::Dir,
                    "l" => FileTypeFilter::Symlink,
                    other => return Err(format!("unknown argument to -type: {other}")),
                };
                Ok(Expr::Type(t))
            }
            "-empty" => Ok(Expr::Empty),
            "-size" => {
                let val = self
                    .next()
                    .ok_or_else(|| "missing argument to `-size'".to_string())?;
                Ok(Expr::Size(parse_size(val)?))
            }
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
            return Err(format!(
                "unexpected token `{}'",
                expr_tokens[parser.pos]
            ));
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

fn entry_basename(path: &Path) -> String {
    if let Some(name) = path.file_name() {
        name.to_string_lossy().into_owned()
    } else {
        path.to_string_lossy().into_owned()
    }
}

fn eval_expr(
    expr: &Expr,
    entry: &DirEntry,
    display_path: &str,
    stdout: &mut dyn Write,
    pruned: &mut bool,
    had_err: &mut bool,
) -> bool {
    match expr {
        Expr::True => true,
        Expr::False => false,
        Expr::Name(glob) => {
            let base = entry_basename(entry.path());
            glob.is_match(&base)
        }
        Expr::Path(glob) => glob.is_match(display_path),
        Expr::Type(expected) => {
            let ft = entry.file_type();
            match expected {
                FileTypeFilter::File => ft.is_file(),
                FileTypeFilter::Dir => ft.is_dir(),
                FileTypeFilter::Symlink => ft.is_symlink(),
            }
        }
        Expr::Empty => {
            let ft = entry.file_type();
            if ft.is_dir() {
                fs::read_dir(entry.path())
                    .map(|mut rd| rd.next().is_none())
                    .unwrap_or(false)
            } else if ft.is_file() {
                entry.metadata().map(|m| m.len() == 0).unwrap_or(false)
            } else {
                false
            }
        }
        Expr::Size(cmp) => {
            let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
            match *cmp {
                SizeCmp::Less(n) => len < n,
                SizeCmp::Exact(n) => len == n,
                SizeCmp::Greater(n) => len > n,
            }
        }
        Expr::Print => {
            let _ = writeln!(stdout, "{display_path}");
            true
        }
        Expr::Print0 => {
            let _ = write!(stdout, "{display_path}\0");
            true
        }
        Expr::Prune => {
            if entry.file_type().is_dir() {
                *pruned = true;
            }
            true
        }
        Expr::Delete => {
            let res = if entry.file_type().is_dir() {
                fs::remove_dir(entry.path())
            } else {
                fs::remove_file(entry.path())
            };
            if let Err(e) = res {
                let _ = writeln!(io::stderr(), "find: cannot delete '{display_path}': {e}");
                *had_err = true;
                false
            } else {
                true
            }
        }
        Expr::Not(inner) => !eval_expr(inner, entry, display_path, stdout, pruned, had_err),
        Expr::And(a, b) => {
            eval_expr(a, entry, display_path, stdout, pruned, had_err)
                && eval_expr(b, entry, display_path, stdout, pruned, had_err)
        }
        Expr::Or(a, b) => {
            eval_expr(a, entry, display_path, stdout, pruned, had_err)
                || eval_expr(b, entry, display_path, stdout, pruned, had_err)
        }
        Expr::Comma(a, b) => {
            let _ = eval_expr(a, entry, display_path, stdout, pruned, had_err);
            eval_expr(b, entry, display_path, stdout, pruned, had_err)
        }
    }
}

fn run() -> Result<i32, String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = parse_args(&args)?;

    let mut stdout = io::stdout().lock();
    let mut had_err = false;

    for root in &opts.paths {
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
                    let display_path = entry.path().to_string_lossy().into_owned();
                    let mut pruned = false;
                    let _ = eval_expr(
                        &opts.expr,
                        &entry,
                        &display_path,
                        &mut stdout,
                        &mut pruned,
                        &mut had_err,
                    );
                    if pruned && !opts.depth_first {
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

    stdout.flush().map_err(|e| e.to_string())?;
    Ok(if had_err { 1 } else { 0 })
}
