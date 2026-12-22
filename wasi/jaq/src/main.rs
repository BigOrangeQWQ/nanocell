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
use std::io::{self, BufReader, Cursor, Read, Write};
use std::path::Path;
use std::process;

fn argv0_name(raw: &str) -> &str {
    Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(raw)
}

fn parse_format_name(name: &str) -> Result<Format, String> {
    match name.trim().to_ascii_lowercase().as_str() {
        "json" | "j" => Ok(Format::Json),
        "yaml" | "yml" | "y" => Ok(Format::Yaml),
        "toml" | "t" => Ok(Format::Toml),
        "xml" | "xhtml" | "x" => Ok(Format::Xml),
        "csv" => Ok(Format::Csv),
        "tsv" => Ok(Format::Tsv),
        "cbor" => Ok(Format::Cbor),
        "raw" | "text" => Ok(Format::Raw),
        "raw0" => Ok(Format::Raw0),
        other => Err(format!(
            "unsupported format '{other}' (expected json, yaml, toml, xml, csv, tsv, cbor, raw)"
        )),
    }
}

fn format_from_path(path: &str) -> Option<Format> {
    let ext = Path::new(path).extension()?.to_str()?;
    Format::parse(ext)
}

fn main() {
    nanocell_wasi_init_cwd::init_cwd();
    let all_args: Vec<String> = std::env::args().collect();
    let prog = all_args
        .first()
        .map(|s| argv0_name(s))
        .unwrap_or("jq");
    match run(prog, if all_args.len() > 1 { &all_args[1..] } else { &[] }) {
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

fn read_input_sources(files: &[String]) -> Result<Vec<(String, Option<&str>, Vec<u8>)>, String> {
    if files.is_empty() {
        let mut buf = Vec::new();
        io::stdin().read_to_end(&mut buf).map_err(|e| e.to_string())?;
        return Ok(vec![("<stdin>".to_string(), None, buf)]);
    }
    let mut out = Vec::with_capacity(files.len());
    let mut stdin_used = false;
    for path in files {
        if path == "-" {
            if stdin_used {
                continue;
            }
            stdin_used = true;
            let mut buf = Vec::new();
            io::stdin().read_to_end(&mut buf).map_err(|e| e.to_string())?;
            out.push(("<stdin>".to_string(), None, buf));
        } else {
            let buf = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
            out.push((path.clone(), Some(path.as_str()), buf));
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn execute_filter(
    filter: &data::Filter,
    vars: Vars<Val>,
    fname: &Val,
    inputs: &mut dyn Iterator<Item = Result<Val, String>>,
    null_input: bool,
    out_fmt: Format,
    pp: Pp,
    raw_output: bool,
    join_output: bool,
    sink: &mut dyn Write,
    last_truthy: &mut Option<bool>,
) -> Result<(), String> {
    let runner = Runner {
        null_input,
        color_err: false,
        writer: Writer {
            format: out_fmt,
            pp,
            join: join_output,
        },
    };
    data::run(
        &runner,
        filter,
        vars,
        (fname, inputs),
        io::Error::other,
        |v| {
            let val = unwrap_valr(v).map_err(|e| io::Error::other(e.to_string()))?;
            *last_truthy = Some(!matches!(val, Val::Null | Val::Bool(false)));
            if raw_output || matches!(runner.writer.format, Format::Raw) {
                if let Val::TStr(ref s) | Val::BStr(ref s) = val {
                    sink.write_all(s)?;
                    if !join_output {
                        sink.write_all(b"\n")?;
                    }
                    return Ok(());
                }
            }
            fmts::write::write(sink, &runner.writer, &val)
        },
    )
    .map_err(|e| e.to_string())
}

fn run(prog: &str, raw_args: &[String]) -> Result<i32, String> {
    let is_yq = prog == "yq";
    let is_tomlq = prog == "tomlq";
    let is_xq = prog == "xq";

    let mut raw_output = false;
    let mut join_output = false;
    let mut compact = false;
    let mut null_input = false;
    let mut raw_input = false;
    let mut slurp = false;
    let mut exit_status = false;
    let mut sort_keys = false;
    let mut in_place = false;
    let mut explicit_from: Option<Format> = None;
    let mut explicit_to: Option<Format> = None;
    let mut filter_str: Option<String> = None;
    let mut files: Vec<String> = Vec::new();
    let mut pos_mode = ArgPosMode::Files;

    // Preserve insertion order for both variable bindings and `$ARGS`
    let mut var_names: Vec<String> = Vec::new();
    let mut var_values: Vec<Val> = Vec::new();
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
    let start_idx = if is_yq
        && raw_args
            .first()
            .is_some_and(|s| s == "eval" || s == "e")
    {
        1
    } else {
        0
    };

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
                let content = fs::read_to_string(&path)
                    .map_err(|e| format!("Could not open {path}: {e}"))?;
                filter_str = Some(content);
            }
            Long("arg") => {
                let (name, val) = next_pair(
                    &mut parser,
                    "--arg takes two parameters (e.g. --arg varname value)",
                )?;
                bind_var(name, Val::from(val), true);
            }
            Long("argjson") => {
                let (name, raw) = next_pair(
                    &mut parser,
                    "--argjson takes two parameters (e.g. --argjson varname text)",
                )?;
                bind_var(name, parse_single_json(&raw, "--argjson")?, true);
            }
            Long("rawfile") => {
                let (name, path) = next_pair(&mut parser, "--rawfile takes two parameters")?;
                let content = fs::read_to_string(&path)
                    .map_err(|e| format!("Could not open {path}: {e}"))?;
                bind_var(name, Val::from(content), false);
            }
            Long("slurpfile") => {
                let (name, path) = next_pair(&mut parser, "--slurpfile takes two parameters")?;
                let f =
                    File::open(&path).map_err(|e| format!("Could not open {path}: {e}"))?;
                let mut arr: Vec<Val> = Vec::new();
                for item in fmts::read::json::read_many(BufReader::new(f)) {
                    arr.push(item.map_err(|e| e.to_string())?);
                }
                bind_var(name, Val::Arr(arr.into()), false);
            }
            Long("args") => pos_mode = ArgPosMode::Args,
            Long("jsonargs") => pos_mode = ArgPosMode::JsonArgs,
            Long("help") => {
                println!(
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
                println!("Usage: {prog} [OPTIONS] FILTER [FILE...]");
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
                        ArgPosMode::JsonArgs => {
                            let v = parse_single_json(&s, "--jsonargs")?;
                            positional_args.push(v);
                        }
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
        if let Some(f) = explicit_from {
            return f;
        }
        if raw_input {
            return Format::Raw;
        }
        if is_yq {
            if let Some(p) = path_opt {
                if let Some(inferred) = format_from_path(p) {
                    return inferred;
                }
            }
        }
        default_from
    };

    let resolve_output_fmt = |in_fmt: Format| -> Format {
        if let Some(f) = explicit_to {
            return f;
        }
        if in_place {
            return in_fmt;
        }
        if is_yq {
            Format::Yaml
        } else {
            Format::Json
        }
    };

    // Build `$ARGS = { positional: [...], named: {...} }`
    let mut args_obj: Map = Map::default();
    args_obj.insert(
        Val::from("positional".to_string()),
        Val::Arr(positional_args.into()),
    );
    args_obj.insert(Val::from("named".to_string()), Val::obj(named_args));
    var_names.push("ARGS".to_string());
    var_values.push(Val::obj(args_obj));

    let filter_src = filter_str.unwrap_or_else(|| ".".to_string());
    let filter = jaq_all::compile_with(&filter_src, jaq_all::defs(), data::funs(), &var_names)
        .map_err(|frs| {
            let mut msg = String::new();
            for fr in &frs {
                msg.push_str(&format!("{}", load::FileReportsDisp::new(fr)));
            }
            msg
        })?;

    let make_pp = || {
        if compact {
            Pp {
                sort_keys,
                ..Pp::default()
            }
        } else {
            Pp {
                indent: Some("  ".to_string()),
                sep_space: true,
                styles: Styles::default(),
                sort_keys,
            }
        }
    };

    let mut last_truthy: Option<bool> = None;
    let make_vars = || Vars::new(var_values.clone());

    if in_place {
        for path in &files {
            let raw_bytes = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
            let in_fmt = resolve_input_fmt(Some(path));
            let s = fmts::read::bytes_str(in_fmt, &raw_bytes)
                .map_err(|e| format!("{path}: {e}"))?
                .to_string();
            let mut inputs = fmts::read::read(in_fmt, Cursor::new(raw_bytes.as_slice()), &s, slurp)
                .map(|r| r.map_err(|e| e.to_string()));
            let fname = Val::from(path.clone());
            let mut out_buf: Vec<u8> = Vec::new();
            execute_filter(
                &filter,
                make_vars(),
                &fname,
                &mut inputs,
                false,
                resolve_output_fmt(in_fmt),
                make_pp(),
                raw_output,
                join_output,
                &mut out_buf,
                &mut last_truthy,
            )?;
            fs::write(path, &out_buf).map_err(|e| format!("{path}: {e}"))?;
        }
        return finish_exit_status(exit_status, last_truthy);
    }

    let mut stdout = io::stdout().lock();

    if null_input {
        let mut empty = std::iter::empty::<Result<Val, String>>();
        let fname = Val::from("<null>".to_string());
        execute_filter(
            &filter,
            make_vars(),
            &fname,
            &mut empty,
            true,
            resolve_output_fmt(default_from),
            make_pp(),
            raw_output,
            join_output,
            &mut stdout,
            &mut last_truthy,
        )?;
    } else if raw_input {
        let sources = read_input_sources(&files)?;
        let mut combined = String::new();
        for (label, _, bytes) in sources {
            let text = String::from_utf8(bytes).map_err(|e| format!("{label}: {e}"))?;
            combined.push_str(&text);
        }
        let fname = Val::from(files.first().cloned().unwrap_or_else(|| "<stdin>".to_string()));
        let out_fmt = resolve_output_fmt(Format::Raw);
        if slurp {
            let mut one = std::iter::once(Ok(Val::from(combined)));
            execute_filter(
                &filter,
                make_vars(),
                &fname,
                &mut one,
                false,
                out_fmt,
                make_pp(),
                raw_output,
                join_output,
                &mut stdout,
                &mut last_truthy,
            )?;
        } else {
            let mut iter = combined.lines().map(|s| Ok(Val::from(s.to_string())));
            execute_filter(
                &filter,
                make_vars(),
                &fname,
                &mut iter,
                false,
                out_fmt,
                make_pp(),
                raw_output,
                join_output,
                &mut stdout,
                &mut last_truthy,
            )?;
        }
    } else if slurp {
        let sources = read_input_sources(&files)?;
        let mut arr: Vec<Val> = Vec::new();
        let mut first_in_fmt = default_from;
        for (idx, (_, path_hint, buf)) in sources.iter().enumerate() {
            let in_fmt = resolve_input_fmt(*path_hint);
            if idx == 0 {
                first_in_fmt = in_fmt;
            }
            let s = fmts::read::bytes_str(in_fmt, buf).map_err(|e| e.to_string())?;
            for item in fmts::read::read(in_fmt, Cursor::new(buf.as_slice()), s, false) {
                arr.push(item.map_err(|e| e.to_string())?);
            }
        }
        let mut one = std::iter::once(Ok(Val::Arr(arr.into())));
        let fname = Val::from(files.first().cloned().unwrap_or_else(|| "<stdin>".to_string()));
        execute_filter(
            &filter,
            make_vars(),
            &fname,
            &mut one,
            false,
            resolve_output_fmt(first_in_fmt),
            make_pp(),
            raw_output,
            join_output,
            &mut stdout,
            &mut last_truthy,
        )?;
    } else {
        for (label, path_hint, buf) in read_input_sources(&files)? {
            let in_fmt = resolve_input_fmt(path_hint);
            let s = fmts::read::bytes_str(in_fmt, &buf).map_err(|e| e.to_string())?;
            let mut inputs = fmts::read::read(in_fmt, Cursor::new(buf.as_slice()), s, false)
                .map(|r| r.map_err(|e| e.to_string()));
            let fname = Val::from(label);
            execute_filter(
                &filter,
                make_vars(),
                &fname,
                &mut inputs,
                false,
                resolve_output_fmt(in_fmt),
                make_pp(),
                raw_output,
                join_output,
                &mut stdout,
                &mut last_truthy,
            )?;
        }
    }

    stdout.flush().map_err(|e| e.to_string())?;
    finish_exit_status(exit_status, last_truthy)
}

fn finish_exit_status(exit_status: bool, last_truthy: Option<bool>) -> Result<i32, String> {
    if exit_status {
        match last_truthy {
            Some(true) => Ok(0),
            Some(false) => Ok(1),
            None => Ok(4),
        }
    } else {
        Ok(0)
    }
}
