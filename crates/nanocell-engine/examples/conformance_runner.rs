use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use nanocell_engine::{EngineOptions, ExecOptions, NanocellEngine, SharedVfs};
use nanocell_vfs::{MkdirOptions, SqliteVfs, Vfs, WriteFileOptions, dirname};
use serde_json::Value;

const DEFAULT_MIN_JUST_BASH_PCT: f64 = 95.0;
const DEFAULT_MIN_OILS_PCT: f64 = 86.0;

const OILS_TARGET_SPECS: &[&str] = &[
    "pipeline.test.sh",
    "redirect.test.sh",
    "here-doc.test.sh",
    "arith.test.sh",
    "array-basic.test.sh",
    "array-assign.test.sh",
    "array-assoc.test.sh",
    "assign.test.sh",
    "brace-expansion.test.sh",
    "case_.test.sh",
    "command-sub.test.sh",
    "dbracket.test.sh",
    "for-expr.test.sh",
    "glob.test.sh",
    "if_.test.sh",
    "loop.test.sh",
    "quote.test.sh",
    "subshell.test.sh",
    "var-op-len.test.sh",
    "var-op-patsub.test.sh",
    "var-op-slice.test.sh",
    "var-op-strip.test.sh",
    "var-op-test.test.sh",
    "word-split.test.sh",
    "builtin-echo.test.sh",
    "builtin-printf.test.sh",
    "builtin-read.test.sh",
    "builtin-set.test.sh",
    "builtin-eval-source.test.sh",
];

fn wasm_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("dist/toolbox-wasm/base")
}

#[derive(Default)]
struct OilsCase {
    name: String,
    code_lines: Vec<String>,
    exp_stdout: Option<String>,
    exp_status: Option<i32>,
    bash_stdout: Option<String>,
    bash_status: Option<i32>,
    skip_for_bash: bool,
}

enum BlockTarget {
    Default,
    Bash,
    Ignore,
}

fn contains_word_bash(s: &str) -> bool {
    s.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
        .any(|w| w == "bash")
}

fn parse_status_after(meta: &str) -> Option<i32> {
    let idx = meta.find("status:")?;
    let rest = meta[idx + 7..].trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<i32>().ok()
}

fn parse_oils_spec(content: &str) -> Vec<OilsCase> {
    let mut cases = Vec::new();
    let mut cur: Option<OilsCase> = None;
    let mut block_mode: Option<(BlockTarget, Vec<String>)> = None;

    for line in content.split('\n') {
        if let Some((target, mut lines)) = block_mode.take() {
            if line.trim() == "## END" || line.starts_with("## ") {
                if let Some(c) = cur.as_mut() {
                    let mut text = lines.join("\n");
                    if !lines.is_empty() {
                        text.push('\n');
                    }
                    match target {
                        BlockTarget::Bash => c.bash_stdout = Some(text),
                        BlockTarget::Default => c.exp_stdout = Some(text),
                        BlockTarget::Ignore => {}
                    }
                }
                if line.trim() == "## END" {
                    continue;
                }
                // Fall through to parse this `## ...` directive line!
            } else {
                lines.push(line.to_string());
                block_mode = Some((target, lines));
                continue;
            }
        }

        if let Some(title) = line.strip_prefix("#### ") {
            if let Some(prev) = cur.take() {
                cases.push(prev);
            }
            cur = Some(OilsCase {
                name: title.trim().to_string(),
                ..Default::default()
            });
            continue;
        }

        let Some(c) = cur.as_mut() else { continue };

        if let Some(rest) = line.strip_prefix("## ") {
            let meta = rest.trim();
            let first_tok = meta.split_whitespace().next().unwrap_or("");
            let is_ni_or_bug = first_tok == "N-I"
                || first_tok.starts_with("N-I-")
                || first_tok == "BUG"
                || first_tok.starts_with("BUG-");
            let is_ok = first_tok == "OK" || first_tok.starts_with("OK-");

            if is_ni_or_bug && contains_word_bash(meta) {
                if let Some(st) = parse_status_after(meta) {
                    c.bash_status = Some(st);
                } else if let Some(idx) = meta.find("stdout-json:") {
                    if let Ok(Value::String(s)) = serde_json::from_str::<Value>(meta[idx + 12..].trim()) {
                        c.bash_stdout = Some(s);
                    }
                } else if let Some(idx) = meta.find("stdout:") {
                    let v = meta[idx + 7..].trim_start();
                    c.bash_stdout = Some(format!("{v}\n"));
                } else if meta.ends_with("STDOUT:") {
                    block_mode = Some((BlockTarget::Bash, Vec::new()));
                } else {
                    c.skip_for_bash = true;
                }
                continue;
            }

            if is_ok && contains_word_bash(meta) {
                if let Some(st) = parse_status_after(meta) {
                    c.bash_status = Some(st);
                } else if let Some(idx) = meta.find("stdout-json:") {
                    if let Ok(Value::String(s)) = serde_json::from_str::<Value>(meta[idx + 12..].trim()) {
                        c.bash_stdout = Some(s);
                    }
                } else if let Some(idx) = meta.find("stdout:") {
                    let v = meta[idx + 7..].trim_start();
                    c.bash_stdout = Some(format!("{v}\n"));
                } else if meta.ends_with("STDOUT:") {
                    block_mode = Some((BlockTarget::Bash, Vec::new()));
                }
                continue;
            }

            if is_ok || is_ni_or_bug {
                if meta.ends_with("STDOUT:") || meta.ends_with("STDERR:") {
                    block_mode = Some((BlockTarget::Ignore, Vec::new()));
                }
                continue;
            }

            if meta == "STDOUT:" {
                block_mode = Some((BlockTarget::Default, Vec::new()));
            } else if meta == "STDERR:" {
                block_mode = Some((BlockTarget::Ignore, Vec::new()));
            } else if let Some(v) = meta.strip_prefix("stdout:") {
                c.exp_stdout = Some(format!("{}\n", v.trim_start()));
            } else if let Some(v) = meta.strip_prefix("stdout-json:") {
                if let Ok(Value::String(s)) = serde_json::from_str::<Value>(v.trim()) {
                    c.exp_stdout = Some(s);
                }
            } else if let Some(v) = meta.strip_prefix("status:") {
                if let Ok(st) = v.trim().parse::<i32>() {
                    c.exp_status = Some(st);
                }
            }
            continue;
        }

        c.code_lines.push(line.to_string());
    }

    if let Some(prev) = cur {
        cases.push(prev);
    }
    cases
}

/// Whether an oils case needs parts of the harness that this runner doesn't provide.
///
/// `harness_env` says that `$TMP` (a writable VFS scratch directory) and `$SH` (the
/// sandbox's `bash` command) are exported to the case, so cases that only need those
/// can run.
fn should_skip_oils_code(code: &str, harness_env: bool) -> bool {
    if code.contains("$REPO_ROOT")
        || code.contains("argv.py")
        || code.contains("printenv.py")
        || code.contains("read_from_fd.py")
    {
        return true;
    }
    let unavailable: &[&str] = if harness_env { &[] } else { &["$SH", "$TMP"] };
    for &token in unavailable {
        let mut start = 0;
        while let Some(pos) = code[start..].find(token) {
            let after = start + pos + token.len();
            let next_is_word = code[after..]
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || c == '_');
            if !next_is_word {
                return true;
            }
            start = after;
        }
    }
    false
}

struct SuiteResult {
    passed: usize,
    total: usize,
    timed_out: usize,
    errored: usize,
    skipped: usize,
    perfect_suites: usize,
    total_suites: usize,
    elapsed_secs: f64,
    suite_rows: Vec<(String, usize, usize, usize)>,
}

impl SuiteResult {
    fn pct(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            (self.passed as f64 / self.total as f64) * 100.0
        }
    }
}

async fn run_just_bash(
    engine: &NanocellEngine,
    fixtures_dir: &Path,
    dump_fails: bool,
) -> SuiteResult {
    println!("================ just-bash Fixtures (Wasmtime 51 Core Sandbox) ================");
    let mut files: Vec<PathBuf> = fs::read_dir(fixtures_dir)
        .unwrap_or_else(|e| panic!("failed to read just-bash fixtures dir '{}': {e}", fixtures_dir.display()))
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".fixtures.json"))
        })
        .collect();
    files.sort();

    let mut total = 0usize;
    let mut passed = 0usize;
    let mut timed_out = 0usize;
    let mut errored = 0usize;
    let mut perfect_suites = 0usize;
    let mut suite_rows = Vec::new();

    let t0 = Instant::now();
    for path in &files {
        let fname = path.file_name().unwrap().to_str().unwrap();
        let short = fname.replace(".comparison.fixtures.json", "");
        let raw = fs::read_to_string(path).unwrap();
        let data: BTreeMap<String, Value> = serde_json::from_str(&raw).unwrap();

        let vfs: SharedVfs = Arc::new(Mutex::new(Box::new(SqliteVfs::in_memory().unwrap())));
        {
            let mut g = vfs.lock().unwrap();
            g.mkdir(
                "/work",
                MkdirOptions {
                    recursive: true,
                    mode: None,
                },
            )
            .unwrap();
            g.mkdir(
                "/tmp",
                MkdirOptions {
                    recursive: true,
                    mode: None,
                },
            )
            .unwrap();
        }
        let base_snap = vfs.lock().unwrap().snapshot(Some("empty")).unwrap().id;

        let mut f_pass = 0usize;
        let mut f_to = 0usize;
        let mut f_err = 0usize;
        let mut first_fails: Vec<String> = Vec::new();

        for (id, spec) in &data {
            total += 1;
            vfs.lock().unwrap().rollback(&base_snap).unwrap();

            if let Some(files_obj) = spec.get("files").and_then(|v| v.as_object()) {
                let mut g = vfs.lock().unwrap();
                for (rel, content_val) in files_obj {
                    let full = if rel.starts_with('/') {
                        rel.clone()
                    } else {
                        format!("/work/{rel}")
                    };
                    let parent = dirname(&full).unwrap_or_else(|_| "/".to_string());
                    if parent != "/" && !g.exists(&parent) {
                        let _ = g.mkdir(
                            &parent,
                            MkdirOptions {
                                recursive: true,
                                mode: None,
                            },
                        );
                    }
                    let text = if let Some(s) = content_val.as_str() {
                        Some(s.to_string())
                    } else if let Some(s) = content_val.get("content").and_then(|c| c.as_str()) {
                        Some(s.to_string())
                    } else {
                        None
                    };
                    if let Some(t) = text {
                        let _ = g.write_file(&full, t.as_bytes(), WriteFileOptions::default());
                    }
                }
            }

            let command = spec
                .get("command")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let exp_out = spec
                .get("stdout")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let exp_code = spec
                .get("exitCode")
                .and_then(|v| v.as_i64())
                .unwrap_or(0) as i32;

            match engine
                .exec_bash(
                    Arc::clone(&vfs),
                    command,
                    ExecOptions {
                        cwd: "/work".to_string(),
                        timeout_ms: Some(3000),
                        ..Default::default()
                    },
                )
                .await
            {
                Ok(res) if res.timed_out => {
                    f_to += 1;
                    timed_out += 1;
                    if first_fails.len() < 3 {
                        first_fails.push(format!("  [TO] {id}: cmd={:?}", &command[..command.len().min(80)]));
                    }
                }
                Ok(res) => {
                    if res.stdout == exp_out && res.exit_code == exp_code {
                        f_pass += 1;
                        passed += 1;
                    } else if dump_fails || first_fails.len() < 2 {
                        first_fails.push(format!(
                            "  [FAIL] {id}: cmd={:?} exp=({exp_code},{:?}) got=({},{:?}) err={:?}",
                            &command[..command.len().min(100)],
                            &exp_out[..exp_out.len().min(60)],
                            res.exit_code,
                            &res.stdout[..res.stdout.len().min(60)],
                            &res.stderr[..res.stderr.len().min(80)]
                        ));
                    }
                }
                Err(e) => {
                    f_err += 1;
                    errored += 1;
                    if first_fails.len() < 3 {
                        first_fails.push(format!("  [ERR] {id}: {e}"));
                    }
                }
            }
        }

        let pct = if data.is_empty() {
            100.0
        } else {
            (f_pass as f64 / data.len() as f64) * 100.0
        };
        if f_pass == data.len() {
            perfect_suites += 1;
        }
        suite_rows.push((short.clone(), f_pass, data.len(), f_to));
        if f_pass < data.len() {
            println!(
                "  {short:<36} {:>3}/{:<3} ({pct:5.1}%){}{}",
                f_pass,
                data.len(),
                if f_to > 0 { format!(" [TO:{f_to}]") } else { String::new() },
                if f_err > 0 { format!(" [ERR:{f_err}]") } else { String::new() }
            );
            for line in first_fails {
                println!("{line}");
            }
        }
    }

    let elapsed_secs = t0.elapsed().as_secs_f64();
    let pct = (passed as f64 / total.max(1) as f64) * 100.0;
    println!(
        "TOTAL just-bash: {passed}/{total} ({pct:.1}%) | 100% suites={perfect_suites}/{} | fail={} timeout={timed_out} err={errored} | elapsed={elapsed_secs:.2}s\n",
        files.len(),
        total - passed - timed_out - errored,
    );
    SuiteResult {
        passed,
        total,
        timed_out,
        errored,
        skipped: 0,
        perfect_suites,
        total_suites: files.len(),
        elapsed_secs,
        suite_rows,
    }
}

async fn run_oils_spec(
    engine: &NanocellEngine,
    oils_spec_dir: &Path,
    dump_fails: bool,
    harness_env: bool,
) -> SuiteResult {
    println!("================ oils/spec Bash 5 (Wasmtime 51 Core Sandbox) ================");
    // The oils harness exports a handful of variables to each case: a writable scratch
    // directory and the shell under test. Cases that don't need anything else can run.
    let harness_env_vars: BTreeMap<String, String> = if harness_env {
        BTreeMap::from([
            ("TMP".to_string(), "/work/_tmp".to_string()),
            ("TMPDIR".to_string(), "/work/_tmp".to_string()),
            ("SH".to_string(), "bash".to_string()),
        ])
    } else {
        BTreeMap::new()
    };
    let mut total = 0usize;
    let mut passed = 0usize;
    let mut timed_out = 0usize;
    let mut skipped = 0usize;
    let mut perfect_suites = 0usize;
    let mut total_suites = 0usize;
    let mut suite_rows = Vec::new();
    let t0 = Instant::now();

    for &fname in OILS_TARGET_SPECS {
        let full = oils_spec_dir.join(fname);
        if !full.exists() {
            continue;
        }
        total_suites += 1;
        let raw = fs::read_to_string(&full).unwrap();
        let cases = parse_oils_spec(&raw);

        let vfs: SharedVfs = Arc::new(Mutex::new(Box::new(SqliteVfs::in_memory().unwrap())));
        vfs.lock()
            .unwrap()
            .mkdir(
                "/work/_tmp",
                MkdirOptions {
                    recursive: true,
                    mode: None,
                },
            )
            .unwrap();
        let base_snap = vfs.lock().unwrap().snapshot(Some("empty")).unwrap().id;

        let mut f_run = 0usize;
        let mut f_pass = 0usize;
        let mut f_to = 0usize;
        let mut fails: Vec<String> = Vec::new();

        for c in cases {
            let code = c.code_lines.join("\n").trim().to_string();
            let exp_out = c.bash_stdout.or(c.exp_stdout);
            let exp_status = c.bash_status.or(c.exp_status).unwrap_or(0);

            if c.skip_for_bash
                || exp_out.is_none()
                || should_skip_oils_code(&code, harness_env)
            {
                skipped += 1;
                continue;
            }
            let exp_out = exp_out.unwrap();

            f_run += 1;
            total += 1;
            vfs.lock().unwrap().rollback(&base_snap).unwrap();

            match engine
                .exec_bash(
                    Arc::clone(&vfs),
                    &code,
                    ExecOptions {
                        cwd: "/work".to_string(),
                        env: harness_env_vars.clone(),
                        timeout_ms: Some(2000),
                        ..Default::default()
                    },
                )
                .await
            {
                Ok(res) if res.timed_out => {
                    f_to += 1;
                    timed_out += 1;
                    if dump_fails {
                        fails.push(format!("    [TO] {} | code={:?}", c.name, &code[..code.len().min(100)]));
                    }
                }
                Ok(res) => {
                    if res.stdout == exp_out && res.exit_code == exp_status {
                        f_pass += 1;
                        passed += 1;
                    } else if dump_fails {
                        fails.push(format!(
                            "    [FAIL] {} | exp=({exp_status},{:?}) got=({},{:?}) err={:?} | code={:?}",
                            c.name,
                            &exp_out[..exp_out.len().min(60)],
                            res.exit_code,
                            &res.stdout[..res.stdout.len().min(60)],
                            &res.stderr[..res.stderr.len().min(80)],
                            &code[..code.len().min(100)]
                        ));
                    }
                }
                Err(e) => {
                    f_to += 1;
                    timed_out += 1;
                    if dump_fails {
                        fails.push(format!("    [ERR] {} | {e}", c.name));
                    }
                }
            }
        }

        let pct = if f_run == 0 {
            100.0
        } else {
            (f_pass as f64 / f_run as f64) * 100.0
        };
        if f_run > 0 && f_pass == f_run {
            perfect_suites += 1;
        }
        let short = fname.replace(".test.sh", "");
        suite_rows.push((short.clone(), f_pass, f_run, f_to));
        println!(
            "  {:<26} {:>3}/{:<3} ({pct:5.1}%){}",
            short,
            f_pass,
            f_run,
            if f_to > 0 { format!(" [TO:{f_to}]") } else { String::new() }
        );
        for line in fails {
            println!("{line}");
        }
    }

    let elapsed_secs = t0.elapsed().as_secs_f64();
    let pct = (passed as f64 / total.max(1) as f64) * 100.0;
    println!(
        "TOTAL oils/spec: {passed}/{total} ({pct:.1}%) | skipped={skipped} timeout={timed_out} | elapsed={elapsed_secs:.2}s"
    );
    SuiteResult {
        passed,
        total,
        timed_out,
        errored: 0,
        skipped,
        perfect_suites,
        total_suites,
        elapsed_secs,
        suite_rows,
    }
}

struct RunnerConfig {
    just_bash_dir: Option<PathBuf>,
    oils_spec_dir: Option<PathBuf>,
    min_just_bash_pct: f64,
    min_oils_pct: f64,
    dump_fails: bool,
    /// Export `$TMP` (a writable VFS scratch dir) to oils cases that need one.
    harness_env: bool,
    summary_out: Option<PathBuf>,
    json_out: Option<PathBuf>,
}

fn parse_config() -> RunnerConfig {
    let mut cfg = RunnerConfig {
        just_bash_dir: std::env::var("JUST_BASH_FIXTURES_DIR").ok().filter(|s| !s.is_empty()).map(PathBuf::from),
        oils_spec_dir: std::env::var("OILS_SPEC_DIR").ok().filter(|s| !s.is_empty()).map(PathBuf::from),
        min_just_bash_pct: std::env::var("MIN_JUST_BASH_PCT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(DEFAULT_MIN_JUST_BASH_PCT),
        min_oils_pct: std::env::var("MIN_OILS_PCT")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(DEFAULT_MIN_OILS_PCT),
        dump_fails: std::env::var("DUMP_FAILS").is_ok(),
        harness_env: std::env::var("OILS_HARNESS_ENV").is_ok(),
        summary_out: std::env::var("GITHUB_STEP_SUMMARY").ok().filter(|s| !s.is_empty()).map(PathBuf::from),
        json_out: None,
    };

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--just-bash-dir" if i + 1 < args.len() => {
                i += 1;
                cfg.just_bash_dir = Some(PathBuf::from(&args[i]));
            }
            "--oils-spec-dir" if i + 1 < args.len() => {
                i += 1;
                cfg.oils_spec_dir = Some(PathBuf::from(&args[i]));
            }
            "--min-just-bash-pct" if i + 1 < args.len() => {
                i += 1;
                cfg.min_just_bash_pct = args[i].parse().expect("invalid --min-just-bash-pct");
            }
            "--min-oils-pct" if i + 1 < args.len() => {
                i += 1;
                cfg.min_oils_pct = args[i].parse().expect("invalid --min-oils-pct");
            }
            "--summary-out" if i + 1 < args.len() => {
                i += 1;
                cfg.summary_out = Some(PathBuf::from(&args[i]));
            }
            "--json-out" if i + 1 < args.len() => {
                i += 1;
                cfg.json_out = Some(PathBuf::from(&args[i]));
            }
            "--dump-fails" => {
                cfg.dump_fails = true;
            }
            "--harness-env" => {
                cfg.harness_env = true;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                std::process::exit(2);
            }
        }
        i += 1;
    }

    if cfg.just_bash_dir.is_none() && cfg.oils_spec_dir.is_none() {
        eprintln!(
            "Usage: cargo run --release -p nanocell-engine --example conformance_runner -- \\\n  \
             --just-bash-dir <path/to/just-bash/comparison-tests/fixtures> \\\n  \
             --oils-spec-dir <path/to/oils/spec> \\\n  \
             [--min-just-bash-pct 95.0] [--min-oils-pct 86.0] [--summary-out <md>] [--json-out <json>] [--dump-fails]"
        );
        std::process::exit(2);
    }

    cfg
}

fn format_markdown_summary(
    jb: Option<&SuiteResult>,
    oils: Option<&SuiteResult>,
    cfg: &RunnerConfig,
) -> String {
    let mut md = String::new();
    md.push_str("## Shell Conformance Coverage (Core Sandbox Wasmtime 51)\n\n");
    md.push_str("| Suite | Passed / Total | Pass Rate | Gate | 100% Files | Timeouts | Elapsed |\n");
    md.push_str("| --- | ---: | ---: | ---: | ---: | ---: | ---: |\n");
    if let Some(r) = jb {
        let status = if r.total > 0 && r.pct() >= cfg.min_just_bash_pct { "✅" } else { "❌" };
        md.push_str(&format!(
            "| `vercel-labs/just-bash` | **{} / {}** | **{:.1}%** | {status} >= {:.1}% | {} / {} | {} | {:.2}s |\n",
            r.passed, r.total, r.pct(), cfg.min_just_bash_pct, r.perfect_suites, r.total_suites, r.timed_out, r.elapsed_secs
        ));
    }
    if let Some(r) = oils {
        let status = if r.total > 0 && r.pct() >= cfg.min_oils_pct { "✅" } else { "❌" };
        md.push_str(&format!(
            "| `oils-for-unix/oils/spec` | **{} / {}** | **{:.1}%** | {status} >= {:.1}% | {} / {} | {} | {:.2}s |\n",
            r.passed, r.total, r.pct(), cfg.min_oils_pct, r.perfect_suites, r.total_suites, r.timed_out, r.elapsed_secs
        ));
    }
    md.push('\n');

    if let Some(r) = oils {
        md.push_str("<details><summary>oils/spec per-file breakdown</summary>\n\n");
        md.push_str("| Spec | Passed / Run | Pass Rate |\n| --- | ---: | ---: |\n");
        for (name, p, t, to) in &r.suite_rows {
            let pct = if *t == 0 { 100.0 } else { (*p as f64 / *t as f64) * 100.0 };
            let to_note = if *to > 0 { format!(" (TO:{to})") } else { String::new() };
            md.push_str(&format!("| `{name}` | {p} / {t}{to_note} | {pct:.1}% |\n"));
        }
        md.push_str("\n</details>\n");
    }

    md
}

#[tokio::main]
async fn main() {
    let cfg = parse_config();
    let engine = NanocellEngine::new(EngineOptions {
        wasm_dir: Some(wasm_dir()),
        aot_cache: true,
        aot_cache_dir: Some(std::env::temp_dir().join("nanocell-engine-test-aot")),
        ..Default::default()
    })
    .expect("init NanocellEngine");

    let jb = match cfg.just_bash_dir.as_deref() {
        Some(dir) => Some(run_just_bash(&engine, dir, cfg.dump_fails).await),
        None => None,
    };
    let oils = match cfg.oils_spec_dir.as_deref() {
        Some(dir) => Some(run_oils_spec(&engine, dir, cfg.dump_fails, cfg.harness_env).await),
        None => None,
    };

    let mut failed_gate = false;
    println!("\n=== Conformance Gate Summary ===");
    if let Some(r) = jb.as_ref() {
        let ok = r.total > 0 && r.pct() >= cfg.min_just_bash_pct;
        if !ok {
            failed_gate = true;
        }
        println!(
            "  just-bash: {}/{} ({:.1}%) [gate >= {:.1}%, 100% suites={}/{}, to={}, err={}] {}",
            r.passed,
            r.total,
            r.pct(),
            cfg.min_just_bash_pct,
            r.perfect_suites,
            r.total_suites,
            r.timed_out,
            r.errored,
            if ok { "PASS" } else { "FAIL" }
        );
    }
    if let Some(r) = oils.as_ref() {
        let ok = r.total > 0 && r.pct() >= cfg.min_oils_pct;
        if !ok {
            failed_gate = true;
        }
        println!(
            "  oils/spec: {}/{} ({:.1}%) [gate >= {:.1}%, skipped={}, to={}] {}",
            r.passed,
            r.total,
            r.pct(),
            cfg.min_oils_pct,
            r.skipped,
            r.timed_out,
            if ok { "PASS" } else { "FAIL" }
        );
    }

    if let Some(summary_path) = cfg.summary_out.as_deref() {
        let md = format_markdown_summary(jb.as_ref(), oils.as_ref(), &cfg);
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(summary_path)
            .expect("open summary output file");
        f.write_all(md.as_bytes()).expect("write summary output");
    }

    if let Some(json_path) = cfg.json_out.as_deref() {
        let payload = serde_json::json!({
            "justBash": jb.as_ref().map(|r| serde_json::json!({
                "passed": r.passed,
                "total": r.total,
                "passRatePct": (r.pct() * 10.0).round() / 10.0,
                "perfectSuites": r.perfect_suites,
                "totalSuites": r.total_suites,
                "timedOut": r.timed_out,
                "errored": r.errored,
                "elapsedSecs": (r.elapsed_secs * 100.0).round() / 100.0,
            })),
            "oilsSpec": oils.as_ref().map(|r| serde_json::json!({
                "passed": r.passed,
                "total": r.total,
                "passRatePct": (r.pct() * 10.0).round() / 10.0,
                "perfectSuites": r.perfect_suites,
                "totalSuites": r.total_suites,
                "skipped": r.skipped,
                "timedOut": r.timed_out,
                "elapsedSecs": (r.elapsed_secs * 100.0).round() / 100.0,
            })),
        });
        fs::write(json_path, serde_json::to_string_pretty(&payload).unwrap())
            .expect("write json output");
    }

    if failed_gate {
        std::process::exit(1);
    }
}
