use jaq_all::{
    data::{self, Runner},
    fmts::{self, Format, write::Writer},
    jaq_core::{Vars, unwrap_valr},
    json::{
        Map, Val,
        write::{Pp, Styles},
    },
    load,
};
use lexopt::prelude::*;
use std::fs::{self, File};
use std::io::{self, BufRead as _, BufReader, Cursor, Read, Write};
use std::path::Path;
use std::process;

fn parse_format_name(name: &str) -> Result<Format, String> {
    let lower = name.trim().to_ascii_lowercase();
    let canonical = match lower.as_str() {
        "j" => "json",
        "y" | "yml" => "yaml",
        "t" => "toml",
        "x" | "xhtml" => "xml",
        "text" => "raw",
        other => other,
    };
    Format::parse(canonical).ok_or_else(|| {
        format!("unsupported format '{lower}' (expected json, yaml, toml, xml, csv, tsv, cbor, raw)")
    })
}

fn main() {
    nanocell_wasi_init_cwd::init_cwd();
    let all_args: Vec<String> = std::env::args().collect();
    let prog = all_args
        .first()
        .and_then(|raw| Path::new(raw).file_name().and_then(|s| s.to_str()).or(Some(raw.as_str())))
        .unwrap_or("jq");
    match run(prog, all_args.get(1..).unwrap_or(&[])) {
        Ok(0) => {}
        Ok(code) => process::exit(code),
        Err(err) => {
            let _ = writeln!(io::stderr(), "{prog}: {err}");
            process::exit(2);
        }
    }
}

fn parse_single_json(raw: &str, label: &str) -> Result<Val, String> {
    let mut iter = fmts::read::json::parse_many(raw.as_bytes());
    let first = match iter.next() {
        Some(Ok(v)) => v,
        Some(Err(e)) => return Err(format!("invalid JSON text passed to {label}: {e}")),
        None => return Err(format!("invalid JSON text passed to {label}: empty input")),
    };
    if iter.next().is_some() {
        return Err(format!("invalid JSON text passed to {label}: trailing content"));
    }
    Ok(first)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArgPosMode {
    Files,
    Args,
    JsonArgs,
}

fn next_str(parser: &mut lexopt::Parser, err_msg: Option<&str>) -> Result<String, String> {
    parser
        .value()
        .map_err(|e| err_msg.map(str::to_string).unwrap_or_else(|| e.to_string()))?
        .string()
        .map_err(|e| e.to_string())
}

fn next_pair(parser: &mut lexopt::Parser, err_msg: &str) -> Result<(String, String), String> {
    Ok((next_str(parser, Some(err_msg))?, next_str(parser, Some(err_msg))?))
}

fn input_sources(files: &[String]) -> Vec<Option<&str>> {
    if files.is_empty() {
        return vec![None];
    }
    let mut out = Vec::with_capacity(files.len());
    let mut stdin_used = false;
    for path in files {
        if path == "-" {
            if !std::mem::replace(&mut stdin_used, true) {
                out.push(None);
            }
        } else {
            out.push(Some(path.as_str()));
        }
    }
    out
}

fn read_one_source(src: Option<&str>) -> Result<Vec<u8>, String> {
    match src {
        None => {
            let mut buf = Vec::new();
            io::stdin().read_to_end(&mut buf).map_err(|e| e.to_string())?;
            Ok(buf)
        }
        Some(path) => fs::read(path).map_err(|e| format!("{path}: {e}")),
    }
}

struct ExecCtx<'a> {
    filter: &'a data::Filter,
    var_values: Vec<Val>,
    pp: Pp,
    raw_output: bool,
    join_output: bool,
    last_truthy: Option<bool>,
}

impl ExecCtx<'_> {
    fn run(
        &mut self,
        fname: &str,
        inputs: &mut dyn Iterator<Item = Result<Val, String>>,
        null_input: bool,
        out_fmt: Format,
        sink: &mut dyn Write,
    ) -> Result<(), String> {
        let runner = Runner {
            null_input,
            color_err: false,
            writer: Writer {
                format: out_fmt,
                pp: self.pp.clone(),
                join: self.join_output,
            },
        };
        let fname_val = Val::from(fname.to_string());
        let mut broken_pipe = false;
        let res = data::run(
            &runner,
            self.filter,
            Vars::new(self.var_values.clone()),
            (&fname_val, inputs),
            io::Error::other,
            |v| {
                let val = unwrap_valr(v).map_err(|e| io::Error::other(e.to_string()))?;
                self.last_truthy = Some(!matches!(val, Val::Null | Val::Bool(false)));
                let write_res = if self.raw_output || matches!(runner.writer.format, Format::Raw) {
                    if let Val::TStr(ref s) | Val::BStr(ref s) = val {
                        sink.write_all(s).and_then(|()| {
                            if !self.join_output {
                                sink.write_all(b"\n")
                            } else {
                                Ok(())
                            }
                        })
                    } else {
                        fmts::write::write(sink, &runner.writer, &val)
                    }
                } else {
                    fmts::write::write(sink, &runner.writer, &val)
                };
                if let Err(ref e) = write_res
                    && e.kind() == io::ErrorKind::BrokenPipe
                {
                    broken_pipe = true;
                }
                write_res
            },
        );
        if broken_pipe {
            return Ok(());
        }
        res.map_err(|e| e.to_string())
    }

    fn run_bytes(
        &mut self,
        fname: &str,
        in_fmt: Format,
        out_fmt: Format,
        buf: &[u8],
        slurp: bool,
        sink: &mut dyn Write,
    ) -> Result<(), String> {
        let s = fmts::read::bytes_str(in_fmt, buf).map_err(|e| format!("{fname}: {e}"))?;
        let mut inputs = fmts::read::read(in_fmt, Cursor::new(buf), s, slurp)
            .map(|r| r.map_err(|e| e.to_string()));
        self.run(fname, &mut inputs, false, out_fmt, sink)
    }

    fn exit_code(&self, exit_status: bool) -> i32 {
        if !exit_status {
            return 0;
        }
        match self.last_truthy {
            Some(true) => 0,
            Some(false) => 1,
            None => 4,
        }
    }
}

fn run(prog: &str, raw_args: &[String]) -> Result<i32, String> {
    let (is_yq, is_tomlq, is_xq) = (prog == "yq", prog == "tomlq", prog == "xq");

    let (mut raw_output, mut join_output, mut compact) = (false, false, false);
    let (mut null_input, mut raw_input, mut slurp) = (false, false, false);
    let (mut exit_status, mut sort_keys, mut in_place) = (false, false, false);
    let (mut explicit_from, mut explicit_to) = (None, None);
    let mut filter_str: Option<String> = None;
    let mut files: Vec<String> = Vec::new();
    let mut pos_mode = ArgPosMode::Files;

    // Preserve insertion order for both variable bindings and `$ARGS`
    let (mut var_names, mut var_values): (Vec<String>, Vec<Val>) = (Vec::new(), Vec::new());
    let mut named_args: Map = Map::default();
    let mut positional_args: Vec<Val> = Vec::new();

    let mut bind_var = |name: String, val: Val, add_to_named: bool| {
        if add_to_named {
            named_args.insert(Val::from(name.clone()), val.clone());
        }
        if let Some(idx) = var_names.iter().position(|n| n == &name) {
            var_values[idx] = val;
        } else {
            var_names.push(name);
            var_values.push(val);
        }
    };

    // Accept mikefarah/yq-style `yq eval ...` / `yq e ...` leading subcommand
    let start_idx = usize::from(is_yq && matches!(raw_args.first().map(String::as_str), Some("eval" | "e")));
    let mut parser = lexopt::Parser::from_args(&raw_args[start_idx..]);
    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            Short('r') | Long("raw-output") => raw_output = true,
            Short('j') | Long("join-output") => {
                raw_output = true;
                join_output = true;
            }
            Short('c') | Long("compact-output") => compact = true,
            Short('n') | Long("null-input") => null_input = true,
            Short('R') | Long("raw-input") => raw_input = true,
            Short('s') | Long("slurp") => slurp = true,
            Short('e') | Long("exit-status") => exit_status = true,
            Short('S') | Long("sort-keys") => sort_keys = true,
            Short('i') | Long("in-place") | Long("inplace") => in_place = true,
            Short('y') if is_yq => explicit_to = Some(Format::Yaml),
            Short('t') if is_tomlq => explicit_to = Some(Format::Toml),
            Short('x') if is_xq => explicit_to = Some(Format::Xml),
            Short('p') | Long("from") | Long("input-format") => {
                explicit_from = Some(parse_format_name(&next_str(&mut parser, None)?)?);
            }
            Short('o') | Long("to") | Long("output-format") => {
                explicit_to = Some(parse_format_name(&next_str(&mut parser, None)?)?);
            }
            Short('f') | Long("from-file") => {
                let path = next_str(&mut parser, None)?;
                filter_str = Some(fs::read_to_string(&path).map_err(|e| format!("Could not open {path}: {e}"))?);
            }
            Long("arg") => {
                let (name, val) = next_pair(&mut parser, "--arg takes two parameters (e.g. --arg varname value)")?;
                bind_var(name, Val::from(val), true);
            }
            Long("argjson") => {
                let (name, raw) = next_pair(&mut parser, "--argjson takes two parameters (e.g. --argjson varname text)")?;
                bind_var(name, parse_single_json(&raw, "--argjson")?, true);
            }
            Long("rawfile") => {
                let (name, path) = next_pair(&mut parser, "--rawfile takes two parameters")?;
                let content = fs::read_to_string(&path).map_err(|e| format!("Could not open {path}: {e}"))?;
                bind_var(name, Val::from(content), false);
            }
            Long("slurpfile") => {
                let (name, path) = next_pair(&mut parser, "--slurpfile takes two parameters")?;
                let f = File::open(&path).map_err(|e| format!("Could not open {path}: {e}"))?;
                let arr: Vec<Val> = fmts::read::json::read_many(BufReader::new(f))
                    .map(|r| r.map_err(|e| e.to_string()))
                    .collect::<Result<_, _>>()?;
                bind_var(name, Val::Arr(arr.into()), false);
            }
            Long("args") => pos_mode = ArgPosMode::Args,
            Long("jsonargs") => pos_mode = ArgPosMode::JsonArgs,
            Long("help") => {
                let _ = writeln!(
                    io::stdout(),
                    "Usage: {prog} [OPTIONS] FILTER [FILE...]\n\n\
                     Options:\n\
                     \x20 -i, --in-place          edit input file(s) in-place\n\
                     \x20 -p, --from=FMT          input format (json|yaml|toml|xml|csv|tsv|cbor|raw)\n\
                     \x20 -o, --to=FMT            output format (json|yaml|toml|xml|csv|tsv|cbor|raw)\n\
                     \x20 -r, --raw-output        output strings without quotes\n\
                     \x20 -c, --compact-output    compact JSON output\n\
                     \x20 -s, --slurp             read all inputs into an array\n\
                     \x20 -n, --null-input        do not read input\n\
                     \x20 -R, --raw-input         read lines as strings\n\
                     \x20 -S, --sort-keys         sort object keys\n\
                     \x20 -e, --exit-status       set exit code based on output\n\
                     \x20 --arg NAME VALUE        bind string variable\n\
                     \x20 --argjson NAME JSON     bind JSON variable"
                );
                return Ok(0);
            }
            Short('h') => {
                let _ = writeln!(io::stdout(), "Usage: {prog} [OPTIONS] FILTER [FILE...]");
                return Ok(0);
            }
            Value(val) => {
                let s = val.string().map_err(|e| e.to_string())?;
                if filter_str.is_none() {
                    filter_str = Some(s);
                } else {
                    match pos_mode {
                        ArgPosMode::Files => files.push(s),
                        ArgPosMode::Args => positional_args.push(Val::from(s)),
                        ArgPosMode::JsonArgs => positional_args.push(parse_single_json(&s, "--jsonargs")?),
                    }
                }
            }
            other => return Err(other.unexpected().to_string()),
        }
    }
    drop(bind_var);

    if in_place && (files.is_empty() || files.iter().any(|f| f == "-")) {
        return Err("-i/--in-place requires at least one file path (not stdin)".to_string());
    }

    let default_from = if raw_input {
        Format::Raw
    } else if is_yq {
        Format::Yaml
    } else if is_tomlq {
        Format::Toml
    } else if is_xq {
        Format::Xml
    } else {
        Format::Json
    };

    let resolve_input_fmt = |path_opt: Option<&str>| -> Format {
        explicit_from
            .or_else(|| raw_input.then_some(Format::Raw))
            .or_else(|| {
                is_yq.then(|| {
                    path_opt
                        .and_then(|p| Path::new(p).extension()?.to_str())
                        .and_then(Format::parse)
                })?
            })
            .unwrap_or(default_from)
    };

    let resolve_output_fmt = |in_fmt: Format| -> Format {
        explicit_to
            .or_else(|| in_place.then_some(in_fmt))
            .unwrap_or(if is_yq { Format::Yaml } else { Format::Json })
    };

    // Build `$ARGS = { positional: [...], named: {...} }`
    let mut args_obj: Map = Map::default();
    args_obj.insert(Val::from("positional".to_string()), Val::Arr(positional_args.into()));
    args_obj.insert(Val::from("named".to_string()), Val::obj(named_args));
    var_names.push("ARGS".to_string());
    var_values.push(Val::obj(args_obj));

    let filter_src = filter_str.unwrap_or_else(|| ".".to_string());
    let filter = jaq_all::compile_with(&filter_src, jaq_all::defs(), data::funs(), &var_names)
        .map_err(|frs| {
            frs.iter()
                .map(|fr| format!("{}", load::FileReportsDisp::new(fr)))
                .collect::<String>()
        })?;

    let pp = if compact {
        Pp { sort_keys, ..Pp::default() }
    } else {
        Pp {
            indent: Some("  ".to_string()),
            sep_space: true,
            styles: Styles::default(),
            sort_keys,
        }
    };

    let mut ctx = ExecCtx {
        filter: &filter,
        var_values,
        pp,
        raw_output,
        join_output,
        last_truthy: None,
    };

    if in_place {
        for path in &files {
            let in_fmt = resolve_input_fmt(Some(path));
            let out_fmt = resolve_output_fmt(in_fmt);
            let mut out_buf = Vec::new();
            if !slurp && matches!(in_fmt, Format::Json) {
                let f = File::open(path).map_err(|e| format!("{path}: {e}"))?;
                let mut iter = fmts::read::json::read_many(BufReader::new(f))
                    .map(|r| r.map_err(|e| e.to_string()));
                ctx.run(path, &mut iter, false, out_fmt, &mut out_buf)?;
            } else {
                let raw_bytes = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
                ctx.run_bytes(path, in_fmt, out_fmt, &raw_bytes, slurp, &mut out_buf)?;
            }
            fs::write(path, &out_buf).map_err(|e| format!("{path}: {e}"))?;
        }
        return Ok(ctx.exit_code(exit_status));
    }

    let mut stdout = io::BufWriter::with_capacity(64 * 1024, io::stdout().lock());
    if null_input {
        ctx.run("<null>", &mut std::iter::empty(), true, resolve_output_fmt(default_from), &mut stdout)?;
    } else if raw_input && slurp {
        let sources = input_sources(&files);
        let first_fname = files.first().map(String::as_str).unwrap_or("<stdin>");
        let mut combined = String::new();
        for src in sources {
            match src {
                None => {
                    BufReader::new(io::stdin().lock())
                        .read_to_string(&mut combined)
                        .map_err(|e| format!("<stdin>: {e}"))?;
                }
                Some(path) => {
                    let f = File::open(path).map_err(|e| format!("{path}: {e}"))?;
                    BufReader::new(f)
                        .read_to_string(&mut combined)
                        .map_err(|e| format!("{path}: {e}"))?;
                }
            }
        }
        ctx.run(
            first_fname,
            &mut std::iter::once(Ok(Val::from(combined))),
            false,
            resolve_output_fmt(Format::Raw),
            &mut stdout,
        )?;
    } else if slurp {
        let sources = input_sources(&files);
        let first_fname = files.first().map(String::as_str).unwrap_or("<stdin>");
        let first_in_fmt = sources
            .first()
            .copied()
            .map(resolve_input_fmt)
            .unwrap_or(default_from);
        let mut arr: Vec<Val> = Vec::new();
        for src in sources {
            let in_fmt = resolve_input_fmt(src);
            if matches!(in_fmt, Format::Json) {
                match src {
                    None => {
                        for item in fmts::read::json::read_many(BufReader::new(io::stdin().lock())) {
                            arr.push(item.map_err(|e| e.to_string())?);
                        }
                    }
                    Some(path) => {
                        let f = File::open(path).map_err(|e| format!("{path}: {e}"))?;
                        for item in fmts::read::json::read_many(BufReader::new(f)) {
                            arr.push(item.map_err(|e| e.to_string())?);
                        }
                    }
                }
            } else {
                let buf = read_one_source(src)?;
                let s = fmts::read::bytes_str(in_fmt, &buf).map_err(|e| e.to_string())?;
                for item in fmts::read::read(in_fmt, Cursor::new(buf.as_slice()), s, false) {
                    arr.push(item.map_err(|e| e.to_string())?);
                }
            }
        }
        let mut one = std::iter::once(Ok(Val::Arr(arr.into())));
        ctx.run(first_fname, &mut one, false, resolve_output_fmt(first_in_fmt), &mut stdout)?;
    } else {
        for src in input_sources(&files) {
            let label = src.unwrap_or("<stdin>");
            let in_fmt = if raw_input {
                Format::Raw
            } else {
                resolve_input_fmt(src)
            };
            let out_fmt = resolve_output_fmt(in_fmt);
            match in_fmt {
                Format::Raw => match src {
                    None => {
                        let stdin = io::stdin();
                        let mut iter = BufReader::new(stdin.lock())
                            .lines()
                            .map(|r| r.map(Val::from).map_err(|e| e.to_string()));
                        ctx.run(label, &mut iter, false, out_fmt, &mut stdout)?;
                    }
                    Some(path) => {
                        let f = File::open(path).map_err(|e| format!("{path}: {e}"))?;
                        let mut iter = BufReader::new(f)
                            .lines()
                            .map(|r| r.map(Val::from).map_err(|e| e.to_string()));
                        ctx.run(label, &mut iter, false, out_fmt, &mut stdout)?;
                    }
                },
                Format::Json => match src {
                    None => {
                        let stdin = io::stdin();
                        let mut iter = fmts::read::json::read_many(BufReader::new(stdin.lock()))
                            .map(|r| r.map_err(|e| e.to_string()));
                        ctx.run(label, &mut iter, false, out_fmt, &mut stdout)?;
                    }
                    Some(path) => {
                        let f = File::open(path).map_err(|e| format!("{path}: {e}"))?;
                        let mut iter = fmts::read::json::read_many(BufReader::new(f))
                            .map(|r| r.map_err(|e| e.to_string()));
                        ctx.run(label, &mut iter, false, out_fmt, &mut stdout)?;
                    }
                },
                _ => {
                    let buf = read_one_source(src)?;
                    ctx.run_bytes(label, in_fmt, out_fmt, &buf, false, &mut stdout)?;
                }
            }
        }
    }

    match stdout.flush() {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => return Ok(0),
        Err(e) => return Err(e.to_string()),
    }
    Ok(ctx.exit_code(exit_status))
}
