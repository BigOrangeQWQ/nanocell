use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use nanocell_engine::{EngineOptions, ExecOptions, NanocellEngine, SharedVfs};
use nanocell_vfs::{MkdirOptions, SqliteVfs, Vfs, WriteFileOptions, dirname};
use serde_json::Value;

const JUST_BASH_FIXTURES_DIR: &str = "/Users/bigorangeqwq/.gemini/antigravity-cli/brain/2fea9e70-feeb-47d3-9887-03d64e23712a/scratch/conformance/just-bash/packages/just-bash/src/comparison-tests/fixtures";
const OILS_SPEC_DIR: &str = "/Users/bigorangeqwq/.gemini/antigravity-cli/brain/2fea9e70-feeb-47d3-9887-03d64e23712a/scratch/conformance/oils/spec";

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
        .join("packages/runtime-brush/wasm")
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

fn should_skip_oils_code(code: &str) -> bool {
    if code.contains("$REPO_ROOT")
        || code.contains("argv.py")
        || code.contains("printenv.py")
        || code.contains("read_from_fd.py")
    {
        return true;
    }
    for token in ["$SH", "$TMP"] {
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

async fn run_just_bash(engine: &NanocellEngine, dump_fails: bool) -> (usize, usize, usize, usize) {
    println!("================ just-bash Fixtures (Wasmtime 51 L2 only) ================");
    let mut files: Vec<PathBuf> = fs::read_dir(JUST_BASH_FIXTURES_DIR)
        .expect("read just-bash fixtures dir")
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

    let pct = (passed as f64 / total.max(1) as f64) * 100.0;
    println!(
        "TOTAL just-bash: {passed}/{total} ({pct:.1}%) | fail={} timeout={timed_out} err={errored} | elapsed={:.2}s\n",
        total - passed - timed_out - errored,
        t0.elapsed().as_secs_f64()
    );
    (passed, total, timed_out, errored)
}

async fn run_oils_spec(engine: &NanocellEngine, dump_fails: bool) -> (usize, usize, usize, usize) {
    println!("================ oils/spec Bash 5 (Wasmtime 51 L2) ================");
    let mut total = 0usize;
    let mut passed = 0usize;
    let mut timed_out = 0usize;
    let mut skipped = 0usize;
    let t0 = Instant::now();

    for &fname in OILS_TARGET_SPECS {
        let full = Path::new(OILS_SPEC_DIR).join(fname);
        if !full.exists() {
            continue;
        }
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

            if c.skip_for_bash || exp_out.is_none() || should_skip_oils_code(&code) {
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
        println!(
            "  {:<26} {:>3}/{:<3} ({pct:5.1}%){}",
            fname.replace(".test.sh", ""),
            f_pass,
            f_run,
            if f_to > 0 { format!(" [TO:{f_to}]") } else { String::new() }
        );
        for line in fails {
            println!("{line}");
        }
    }

    let pct = (passed as f64 / total.max(1) as f64) * 100.0;
    println!(
        "TOTAL oils/spec: {passed}/{total} ({pct:.1}%) | skipped={skipped} timeout={timed_out} | elapsed={:.2}s",
        t0.elapsed().as_secs_f64()
    );
    (passed, total, timed_out, skipped)
}

#[tokio::main]
async fn main() {
    let engine = NanocellEngine::new(EngineOptions {
        wasm_dir: Some(wasm_dir()),
        aot_cache: true,
        aot_cache_dir: Some(std::env::temp_dir().join("nanocell-engine-test-aot")),
        ..Default::default()
    })
    .expect("init NanocellEngine");

    let dump_fails = std::env::var("DUMP_FAILS").is_ok();
    let (jb_pass, jb_total, jb_to, jb_err) = run_just_bash(&engine, dump_fails).await;
    let (oils_pass, oils_total, oils_to, _oils_skip) = run_oils_spec(&engine, dump_fails).await;

    println!("\n=== Phase 2 Conformance Gate Summary ===");
    println!(
        "  just-bash: {jb_pass}/{jb_total} ({:.1}%) [gate >= 939/981 (95.7%), to={jb_to}, err={jb_err}]",
        (jb_pass as f64 / jb_total.max(1) as f64) * 100.0
    );
    println!(
        "  oils/spec: {oils_pass}/{oils_total} ({:.1}%) [gate >= 520/598 (87.0%), to={oils_to}]",
        (oils_pass as f64 / oils_total.max(1) as f64) * 100.0
    );
}
