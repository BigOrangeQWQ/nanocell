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
    let mut end_of_flags = false;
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

    let mut args = raw_args[start_idx..].iter().cloned().peekable();
    while let Some(arg) = args.next() {
        if !end_of_flags && arg == "--" {
            end_of_flags = true;
            continue;
        }

        if !end_of_flags && arg.starts_with("--") {
            if let Some(v) = arg.strip_prefix("--from=").or_else(|| arg.strip_prefix("--input-format=")) {
                explicit_from = Some(parse_format_name(v)?);
                continue;
            }
            if let Some(v) = arg.strip_prefix("--to=").or_else(|| arg.strip_prefix("--output-format=")) {
                explicit_to = Some(parse_format_name(v)?);
                continue;
            }
            match arg.as_str() {
                "--raw-output" => raw_output = true,
                "--join-output" => {
                    raw_output = true;
                    join_output = true;
                }
                "--compact-output" => compact = true,
                "--null-input" => null_input = true,
                "--raw-input" => raw_input = true,
                "--slurp" => slurp = true,
                "--exit-status" => exit_status = true,
                "--sort-keys" => sort_keys = true,
                "--in-place" | "--inplace" => in_place = true,
                "--from" | "--input-format" => {
                    let v = args
                        .next()
                        .ok_or_else(|| format!("{arg} takes 1 parameter"))?;
                    explicit_from = Some(parse_format_name(&v)?);
                }
                "--to" | "--output-format" => {
                    let v = args
                        .next()
                        .ok_or_else(|| format!("{arg} takes 1 parameter"))?;
                    explicit_to = Some(parse_format_name(&v)?);
                }
                "--from-file" => {
                    let path = args
                        .next()
                        .ok_or_else(|| "--from-file takes 1 parameter".to_string())?;
                    let content = fs::read_to_string(&path)
                        .map_err(|e| format!("Could not open {path}: {e}"))?;
                    filter_str = Some(content);
                }
                "--arg" => {
                    let name = args
                        .next()
                        .ok_or_else(|| "--arg takes two parameters (e.g. --arg varname value)".to_string())?;
                    let val = args
                        .next()
                        .ok_or_else(|| "--arg takes two parameters (e.g. --arg varname value)".to_string())?;
                    bind_var(name, Val::from(val), true);
                }
                "--argjson" => {
                    let name = args
                        .next()
                        .ok_or_else(|| "--argjson takes two parameters (e.g. --argjson varname text)".to_string())?;
                    let raw = args
                        .next()
                        .ok_or_else(|| "--argjson takes two parameters (e.g. --argjson varname text)".to_string())?;
                    let val = parse_single_json(&raw, "--argjson")?;
                    bind_var(name, val, true);
                }
                "--rawfile" => {
                    let name = args
                        .next()
                        .ok_or_else(|| "--rawfile takes two parameters".to_string())?;
                    let path = args
                        .next()
                        .ok_or_else(|| "--rawfile takes two parameters".to_string())?;
                    let content = fs::read_to_string(&path)
                        .map_err(|e| format!("Could not open {path}: {e}"))?;
                    bind_var(name, Val::from(content), false);
                }
                "--slurpfile" => {
                    let name = args
                        .next()
                        .ok_or_else(|| "--slurpfile takes two parameters".to_string())?;
                    let path = args
                        .next()
                        .ok_or_else(|| "--slurpfile takes two parameters".to_string())?;
                    let f = File::open(&path)
                        .map_err(|e| format!("Could not open {path}: {e}"))?;
                    let mut arr: Vec<Val> = Vec::new();
                    for item in fmts::read::json::read_many(BufReader::new(f)) {
                        arr.push(item.map_err(|e| e.to_string())?);
                    }
                    bind_var(name, Val::Arr(arr.into()), false);
                }
                "--args" => {
                    pos_mode = ArgPosMode::Args;
                }
                "--jsonargs" => {
                    pos_mode = ArgPosMode::JsonArgs;
                }
                "--help" => {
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
                other => return Err(format!("unknown option: {other}")),
            }
            continue;
        }

        if !end_of_flags && arg.starts_with('-') && arg.len() > 1 {
            let mut chars = arg[1..].chars().peekable();
            while let Some(ch) = chars.next() {
                match ch {
                    'r' => raw_output = true,
                    'j' => {
                        raw_output = true;
                        join_output = true;
                    }
                    'c' => compact = true,
                    'n' => null_input = true,
                    'R' => raw_input = true,
                    's' => slurp = true,
                    'e' => exit_status = true,
                    'S' => sort_keys = true,
                    'i' => in_place = true,
                    'y' if is_yq => explicit_to = Some(Format::Yaml),
                    't' if is_tomlq => explicit_to = Some(Format::Toml),
                    'x' if is_xq => explicit_to = Some(Format::Xml),
                    'p' => {
                        let rest: String = chars.collect();
                        let val = if rest.is_empty() {
                            args.next()
                                .ok_or_else(|| "-p takes 1 format parameter".to_string())?
                        } else {
                            rest
                        };
                        explicit_from = Some(parse_format_name(&val)?);
                        break;
                    }
                    'o' => {
                        let rest: String = chars.collect();
                        let val = if rest.is_empty() {
                            args.next()
                                .ok_or_else(|| "-o takes 1 format parameter".to_string())?
                        } else {
                            rest
                        };
                        explicit_to = Some(parse_format_name(&val)?);
                        break;
                    }
                    'f' => {
                        let rest: String = chars.collect();
                        let path = if rest.is_empty() {
                            args.next()
                                .ok_or_else(|| "-f takes 1 parameter".to_string())?
                        } else {
                            rest
                        };
                        let content = fs::read_to_string(&path)
                            .map_err(|e| format!("Could not open {path}: {e}"))?;
                        filter_str = Some(content);
                        break;
                    }
                    'h' => {
                        println!("Usage: {prog} [OPTIONS] FILTER [FILE...]");
                        return Ok(0);
                    }
                    other => return Err(format!("unknown option: -{other}")),
                }
            }
            continue;
        }

        if filter_str.is_none() {
            filter_str = Some(arg);
        } else {
            match pos_mode {
                ArgPosMode::Files => files.push(arg),
                ArgPosMode::Args => positional_args.push(Val::from(arg)),
                ArgPosMode::JsonArgs => {
                    let v = parse_single_json(&arg, "--jsonargs")?;
                    positional_args.push(v);
                }
            }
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

    let emit_val_to = |sink: &mut dyn Write,
                       writer: &Writer,
                       val: Val,
                       last_truthy: &mut Option<bool>|
     -> io::Result<()> {
        *last_truthy = Some(!matches!(val, Val::Null | Val::Bool(false)));
        if raw_output || matches!(writer.format, Format::Raw) {
            if let Val::TStr(ref s) = val {
                sink.write_all(s)?;
                if !join_output {
                    sink.write_all(b"\n")?;
                }
                return Ok(());
            }
            if let Val::BStr(ref s) = val {
                sink.write_all(s)?;
                if !join_output {
                    sink.write_all(b"\n")?;
                }
                return Ok(());
            }
        }
        fmts::write::write(sink, writer, &val)
    };

    let make_vars = || Vars::new(var_values.clone());

    if in_place {
        for path in &files {
            let raw_bytes = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
            let in_fmt = resolve_input_fmt(Some(path));
            let out_fmt = resolve_output_fmt(in_fmt);
            let runner = Runner {
                null_input: false,
                color_err: false,
                writer: Writer {
                    format: out_fmt,
                    pp: make_pp(),
                    join: join_output,
                },
            };
            let s = fmts::read::bytes_str(in_fmt, &raw_bytes)
                .map_err(|e| format!("{path}: {e}"))?
                .to_string();
            let inputs = fmts::read::read(in_fmt, Cursor::new(raw_bytes.as_slice()), &s, slurp);
            let fname = Val::from(path.clone());
            let mut out_buf: Vec<u8> = Vec::new();
            data::run(
                &runner,
                &filter,
                make_vars(),
                (&fname, inputs),
                io::Error::other,
                |v| {
                    let val = unwrap_valr(v).map_err(|e| io::Error::other(e.to_string()))?;
                    emit_val_to(&mut out_buf, &runner.writer, val, &mut last_truthy)
                },
            )
            .map_err(|e| e.to_string())?;
            fs::write(path, &out_buf).map_err(|e| format!("{path}: {e}"))?;
        }
        return finish_exit_status(exit_status, last_truthy);
    }

    let mut stdout = io::stdout().lock();

    if null_input {
        let out_fmt = resolve_output_fmt(default_from);
        let runner = Runner {
            null_input: true,
            color_err: false,
            writer: Writer {
                format: out_fmt,
                pp: make_pp(),
                join: join_output,
            },
        };
        let empty = std::iter::empty::<Result<Val, String>>();
        let fname = Val::from("<null>".to_string());
        data::run(
            &runner,
            &filter,
            make_vars(),
            (&fname, empty),
            io::Error::other,
            |v| {
                let val = unwrap_valr(v).map_err(|e| io::Error::other(e.to_string()))?;
                emit_val_to(&mut stdout, &runner.writer, val, &mut last_truthy)
            },
        )
        .map_err(|e| e.to_string())?;
    } else if raw_input {
        let out_fmt = resolve_output_fmt(Format::Raw);
        let runner = Runner {
            null_input: false,
            color_err: false,
            writer: Writer {
                format: out_fmt,
                pp: make_pp(),
                join: join_output,
            },
        };
        let mut combined = String::new();
        if files.is_empty() {
            io::stdin()
                .read_to_string(&mut combined)
                .map_err(|e| e.to_string())?;
        } else {
            let mut stdin_used = false;
            for path in &files {
                if path == "-" {
                    if !stdin_used {
                        stdin_used = true;
                        io::stdin()
                            .read_to_string(&mut combined)
                            .map_err(|e| e.to_string())?;
                    }
                } else {
                    let content =
                        fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
                    combined.push_str(&content);
                }
            }
        }
        let fname = Val::from(files.first().cloned().unwrap_or_else(|| "<stdin>".to_string()));
        if slurp {
            let one = std::iter::once(Ok::<Val, String>(Val::from(combined)));
            data::run(
                &runner,
                &filter,
                make_vars(),
                (&fname, one),
                io::Error::other,
                |v| {
                    let val = unwrap_valr(v).map_err(|e| io::Error::other(e.to_string()))?;
                    emit_val_to(&mut stdout, &runner.writer, val, &mut last_truthy)
                },
            )
            .map_err(|e| e.to_string())?;
        } else {
            let lines: Vec<Val> = split_raw_lines(&combined)
                .into_iter()
                .map(|s| Val::from(s.to_string()))
                .collect();
            let iter = lines.into_iter().map(Ok::<Val, String>);
            data::run(
                &runner,
                &filter,
                make_vars(),
                (&fname, iter),
                io::Error::other,
                |v| {
                    let val = unwrap_valr(v).map_err(|e| io::Error::other(e.to_string()))?;
                    emit_val_to(&mut stdout, &runner.writer, val, &mut last_truthy)
                },
            )
            .map_err(|e| e.to_string())?;
        }
    } else if slurp {
        let mut arr: Vec<Val> = Vec::new();
        let mut first_in_fmt = default_from;
        if files.is_empty() {
            let mut buf = Vec::new();
            io::stdin().read_to_end(&mut buf).map_err(|e| e.to_string())?;
            let in_fmt = resolve_input_fmt(None);
            first_in_fmt = in_fmt;
            let s = fmts::read::bytes_str(in_fmt, &buf).map_err(|e| e.to_string())?;
            for item in fmts::read::read(in_fmt, Cursor::new(buf.as_slice()), s, false) {
                arr.push(item.map_err(|e| e.to_string())?);
            }
        } else {
            let mut stdin_used = false;
            for (idx, path) in files.iter().enumerate() {
                let (buf, in_fmt) = if path == "-" {
                    if stdin_used {
                        continue;
                    }
                    stdin_used = true;
                    let mut b = Vec::new();
                    io::stdin().read_to_end(&mut b).map_err(|e| e.to_string())?;
                    (b, resolve_input_fmt(None))
                } else {
                    let b = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
                    (b, resolve_input_fmt(Some(path)))
                };
                if idx == 0 {
                    first_in_fmt = in_fmt;
                }
                let s = fmts::read::bytes_str(in_fmt, &buf).map_err(|e| e.to_string())?;
                for item in fmts::read::read(in_fmt, Cursor::new(buf.as_slice()), s, false) {
                    arr.push(item.map_err(|e| e.to_string())?);
                }
            }
        }
        let out_fmt = resolve_output_fmt(first_in_fmt);
        let runner = Runner {
            null_input: false,
            color_err: false,
            writer: Writer {
                format: out_fmt,
                pp: make_pp(),
                join: join_output,
            },
        };
        let one = std::iter::once(Ok::<Val, String>(Val::Arr(arr.into())));
        let fname = Val::from(files.first().cloned().unwrap_or_else(|| "<stdin>".to_string()));
        data::run(
            &runner,
            &filter,
            make_vars(),
            (&fname, one),
            io::Error::other,
            |v| {
                let val = unwrap_valr(v).map_err(|e| io::Error::other(e.to_string()))?;
                emit_val_to(&mut stdout, &runner.writer, val, &mut last_truthy)
            },
        )
        .map_err(|e| e.to_string())?;
    } else if files.is_empty() {
        let mut buf = Vec::new();
        io::stdin().read_to_end(&mut buf).map_err(|e| e.to_string())?;
        let in_fmt = resolve_input_fmt(None);
        let out_fmt = resolve_output_fmt(in_fmt);
        let runner = Runner {
            null_input: false,
            color_err: false,
            writer: Writer {
                format: out_fmt,
                pp: make_pp(),
                join: join_output,
            },
        };
        let s = fmts::read::bytes_str(in_fmt, &buf).map_err(|e| e.to_string())?;
        let inputs = fmts::read::read(in_fmt, Cursor::new(buf.as_slice()), s, false);
        let fname = Val::from("<stdin>".to_string());
        data::run(
            &runner,
            &filter,
            make_vars(),
            (&fname, inputs),
            io::Error::other,
            |v| {
                let val = unwrap_valr(v).map_err(|e| io::Error::other(e.to_string()))?;
                emit_val_to(&mut stdout, &runner.writer, val, &mut last_truthy)
            },
        )
        .map_err(|e| e.to_string())?;
    } else {
        let mut stdin_used = false;
        for path in files {
            let (buf, in_fmt, label) = if path == "-" {
                if stdin_used {
                    continue;
                }
                stdin_used = true;
                let mut b = Vec::new();
                io::stdin().read_to_end(&mut b).map_err(|e| e.to_string())?;
                (b, resolve_input_fmt(None), "<stdin>".to_string())
            } else {
                let b = fs::read(&path).map_err(|e| format!("{path}: {e}"))?;
                let fmt = resolve_input_fmt(Some(&path));
                (b, fmt, path)
            };
            let out_fmt = resolve_output_fmt(in_fmt);
            let runner = Runner {
                null_input: false,
                color_err: false,
                writer: Writer {
                    format: out_fmt,
                    pp: make_pp(),
                    join: join_output,
                },
            };
            let s = fmts::read::bytes_str(in_fmt, &buf).map_err(|e| e.to_string())?;
            let inputs = fmts::read::read(in_fmt, Cursor::new(buf.as_slice()), s, false);
            let fname = Val::from(label);
            data::run(
                &runner,
                &filter,
                make_vars(),
                (&fname, inputs),
                io::Error::other,
                |v| {
                    let val = unwrap_valr(v).map_err(|e| io::Error::other(e.to_string()))?;
                    emit_val_to(&mut stdout, &runner.writer, val, &mut last_truthy)
                },
            )
            .map_err(|e| e.to_string())?;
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

fn split_raw_lines(s: &str) -> Vec<&str> {
    if s.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut start = 0;
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            let end = if i > start && bytes[i - 1] == b'\r' {
                i - 1
            } else {
                i
            };
            out.push(&s[start..end]);
            start = i + 1;
        }
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}
