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
use std::io::{self, BufReader, Read, Write};
use std::process;

fn main() {
    nanocell_wasi_init_cwd::init_cwd();
    match run() {
        Ok(0) => {}
        Ok(code) => process::exit(code),
        Err(err) => {
            let _ = writeln!(io::stderr(), "jq: {err}");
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

fn run() -> Result<i32, String> {
    let mut raw_output = false;
    let mut join_output = false;
    let mut compact = false;
    let mut null_input = false;
    let mut raw_input = false;
    let mut slurp = false;
    let mut exit_status = false;
    let mut sort_keys = false;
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

    let mut args = std::env::args().skip(1).peekable();
    while let Some(arg) = args.next() {
        if !end_of_flags && arg == "--" {
            end_of_flags = true;
            continue;
        }

        if !end_of_flags && arg.starts_with("--") {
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
                    println!("Usage: jq [OPTIONS] FILTER [FILE...]");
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

    // Build `$ARGS = { positional: [...], named: {...} }`
    let mut args_obj: Map = Map::default();
    args_obj.insert(Val::from("positional".to_string()), Val::Arr(positional_args.into()));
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

    let pp = if compact {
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
    };

    let runner = Runner {
        null_input,
        color_err: false,
        writer: Writer {
            format: Format::Json,
            pp,
            join: join_output,
        },
    };

    let mut stdout = io::stdout().lock();
    let mut last_truthy: Option<bool> = None;

    let mut emit_val = |val: Val| -> io::Result<()> {
        last_truthy = Some(!matches!(val, Val::Null | Val::Bool(false)));
        if raw_output {
            if let Val::TStr(ref s) = val {
                stdout.write_all(s)?;
                if !join_output {
                    stdout.write_all(b"\n")?;
                }
                return Ok(());
            }
            if let Val::BStr(ref s) = val {
                stdout.write_all(s)?;
                if !join_output {
                    stdout.write_all(b"\n")?;
                }
                return Ok(());
            }
        }
        fmts::write::write(&mut stdout, &runner.writer, &val)
    };

    let make_vars = || Vars::new(var_values.clone());

    if null_input {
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
                emit_val(val)
            },
        )
        .map_err(|e| e.to_string())?;
    } else if raw_input {
        // GNU jq concatenates all input files (and `-` for stdin) into one raw stream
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
                    let content = fs::read_to_string(path)
                        .map_err(|e| format!("{path}: {e}"))?;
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
                    emit_val(val)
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
                    emit_val(val)
                },
            )
            .map_err(|e| e.to_string())?;
        }
    } else if slurp {
        let mut arr: Vec<Val> = Vec::new();
        if files.is_empty() {
            for item in fmts::read::json::read_many(BufReader::new(io::stdin())) {
                arr.push(item.map_err(|e| e.to_string())?);
            }
        } else {
            let mut stdin_used = false;
            for path in &files {
                if path == "-" {
                    if !stdin_used {
                        stdin_used = true;
                        for item in fmts::read::json::read_many(BufReader::new(io::stdin())) {
                            arr.push(item.map_err(|e| e.to_string())?);
                        }
                    }
                } else {
                    let f = File::open(path).map_err(|e| format!("{path}: {e}"))?;
                    for item in fmts::read::json::read_many(BufReader::new(f)) {
                        arr.push(item.map_err(|e| e.to_string())?);
                    }
                }
            }
        }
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
                emit_val(val)
            },
        )
        .map_err(|e| e.to_string())?;
    } else if files.is_empty() {
        let inputs = fmts::read::json::read_many(BufReader::new(io::stdin()));
        let fname = Val::from("<stdin>".to_string());
        data::run(
            &runner,
            &filter,
            make_vars(),
            (&fname, inputs),
            io::Error::other,
            |v| {
                let val = unwrap_valr(v).map_err(|e| io::Error::other(e.to_string()))?;
                emit_val(val)
            },
        )
        .map_err(|e| e.to_string())?;
    } else {
        let mut stdin_used = false;
        for path in files {
            if path == "-" {
                if !stdin_used {
                    stdin_used = true;
                    let inputs = fmts::read::json::read_many(BufReader::new(io::stdin()));
                    let fname = Val::from("<stdin>".to_string());
                    data::run(
                        &runner,
                        &filter,
                        make_vars(),
                        (&fname, inputs),
                        io::Error::other,
                        |v| {
                            let val = unwrap_valr(v).map_err(|e| io::Error::other(e.to_string()))?;
                            emit_val(val)
                        },
                    )
                    .map_err(|e| e.to_string())?;
                }
            } else {
                let f = File::open(&path).map_err(|e| format!("{path}: {e}"))?;
                let inputs = fmts::read::json::read_many(BufReader::new(f));
                let fname = Val::from(path);
                data::run(
                    &runner,
                    &filter,
                    make_vars(),
                    (&fname, inputs),
                    io::Error::other,
                    |v| {
                        let val = unwrap_valr(v).map_err(|e| io::Error::other(e.to_string()))?;
                        emit_val(val)
                    },
                )
                .map_err(|e| e.to_string())?;
            }
        }
    }

    stdout.flush().map_err(|e| e.to_string())?;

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
