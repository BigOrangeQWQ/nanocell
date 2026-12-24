//! Pure-Rust Nanocell Core Sandbox memory usage & growth benchmark suite.
//!
//! Runs each scenario in an isolated child process (using `--probe=<name>`) so allocator
//! retention and Wasmtime AOT mappings from earlier scenarios never contaminate later ones.
//!
//! Usage:
//!   cargo run --release -p nanocell-core --example mem_bench -- [OPTIONS]
//!
//! Options:
//!   --json                 Emit structured JSON output
//!   --quick                Use shorter iteration counts for fast local checks
//!   --scenario=<csv>       Run only the specified comma-separated scenarios
//!   --check                Fail with non-zero exit code if growth thresholds are exceeded
//!   --wasm-dir=<path>      Override WASI toolbox wasm directory
//!   --no-aot-cache         Disable Wasmtime on-disk AOT cache

use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::sync::Arc;
use std::time::Instant;

use nanocell_core::{
    ExecRuntime, NanocellRuntime, PtcToolResponse, PtcToolSpec, RuntimeConfig, SessionConfig,
    SessionExecRequest,
};
use serde::{Deserialize, Serialize};

const ALL_SCENARIOS: &[&str] = &[
    "baseline",
    "bash-soak",
    "quickjs-soak",
    "monty-soak",
    "io-churn",
    "vfs-churn",
    "multi-session",
    "lifecycle-churn",
    "toolbox-ramp",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MemSample {
    step: usize,
    label: String,
    rss_mib: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    physical_mib: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    elapsed_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GrowthMetrics {
    ops: usize,
    unit: String,
    baseline_rss_mib: f64,
    end_rss_mib: f64,
    peak_rss_mib: f64,
    delta_rss_mib: f64,
    slope_rss_kib_per_op: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    baseline_physical_mib: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    end_physical_mib: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peak_physical_mib: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    delta_physical_mib: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    slope_physical_kib_per_op: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    after_drop_rss_mib: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    after_drop_physical_mib: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retained_physical_mib: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    per_unit_physical_mib: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ScenarioResult {
    name: String,
    duration_ms: f64,
    metrics: GrowthMetrics,
    samples: Vec<MemSample>,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CheckFailure {
    scenario: String,
    metric: String,
    actual: f64,
    limit: f64,
    unit: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SuiteReport {
    engine: String,
    platform: String,
    quick: bool,
    aot_cache: bool,
    scenarios: Vec<ScenarioResult>,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    failures: Vec<CheckFailure>,
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn bytes_to_mib(bytes: u64) -> f64 {
    round2(bytes as f64 / (1024.0 * 1024.0))
}

#[cfg(target_os = "macos")]
fn read_process_memory_bytes() -> (u64, Option<u64>) {
    unsafe {
        let mut info: libc::rusage_info_v4 = std::mem::zeroed();
        let ret = libc::proc_pid_rusage(
            std::process::id() as libc::c_int,
            libc::RUSAGE_INFO_V4,
            &mut info as *mut libc::rusage_info_v4 as *mut libc::rusage_info_t,
        );
        if ret == 0 {
            return (info.ri_resident_size, Some(info.ri_phys_footprint));
        }
    }
    (0, None)
}

#[cfg(target_os = "linux")]
fn read_process_memory_bytes() -> (u64, Option<u64>) {
    let mut rss = 0u64;
    let mut pss = None;
    if let Ok(text) = std::fs::read_to_string("/proc/self/smaps_rollup") {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("Rss:") {
                if let Some(kb) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok())
                {
                    rss = kb * 1024;
                }
            } else if let Some(rest) = line.strip_prefix("Pss:") {
                if let Some(kb) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok())
                {
                    pss = Some(kb * 1024);
                }
            }
        }
    }
    if rss == 0 {
        if let Ok(text) = std::fs::read_to_string("/proc/self/status") {
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Some(kb) =
                        rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok())
                    {
                        rss = kb * 1024;
                    }
                }
            }
        }
    }
    (rss, pss)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn read_process_memory_bytes() -> (u64, Option<u64>) {
    (0, None)
}

fn capture_sample(step: usize, label: impl Into<String>, started: Instant) -> MemSample {
    let (rss, phys) = read_process_memory_bytes();
    MemSample {
        step,
        label: label.into(),
        rss_mib: bytes_to_mib(rss),
        physical_mib: phys.map(bytes_to_mib),
        elapsed_ms: Some(round1(started.elapsed().as_secs_f64() * 1000.0)),
    }
}

/// Ordinary least squares slope in KiB per unit `step` across `(step, value_mib)` points.
fn linear_slope_kib(points: &[(f64, f64)]) -> f64 {
    if points.len() < 2 {
        return 0.0;
    }
    let n = points.len() as f64;
    let sum_x: f64 = points.iter().map(|(x, _)| *x).sum();
    let sum_y: f64 = points.iter().map(|(_, y)| *y).sum();
    let mean_x = sum_x / n;
    let mean_y = sum_y / n;
    let mut num = 0.0;
    let mut den = 0.0;
    for (x, y) in points {
        let dx = x - mean_x;
        num += dx * (y - mean_y);
        den += dx * dx;
    }
    if den.abs() < f64::EPSILON {
        0.0
    } else {
        round2((num / den) * 1024.0)
    }
}

fn summarize_growth(
    ops: usize,
    unit: &str,
    series: &[MemSample],
    after_drop: Option<&MemSample>,
    per_unit_physical_mib: Option<f64>,
) -> GrowthMetrics {
    let first = series.first().expect("at least one sample");
    let last = series.last().expect("at least one sample");

    let peak_rss = series
        .iter()
        .map(|s| s.rss_mib)
        .fold(f64::NEG_INFINITY, f64::max);
    let rss_pts: Vec<(f64, f64)> = series.iter().map(|s| (s.step as f64, s.rss_mib)).collect();

    let phys_pts: Vec<(f64, f64)> = series
        .iter()
        .filter_map(|s| s.physical_mib.map(|p| (s.step as f64, p)))
        .collect();
    let has_phys = phys_pts.len() == series.len() && !phys_pts.is_empty();

    let baseline_phys = if has_phys { first.physical_mib } else { None };
    let end_phys = if has_phys { last.physical_mib } else { None };
    let peak_phys = if has_phys {
        Some(
            series
                .iter()
                .filter_map(|s| s.physical_mib)
                .fold(f64::NEG_INFINITY, f64::max),
        )
    } else {
        None
    };
    let delta_phys = match (baseline_phys, end_phys) {
        (Some(b), Some(e)) => Some(round2(e - b)),
        _ => None,
    };
    let slope_phys = if has_phys {
        Some(linear_slope_kib(&phys_pts))
    } else {
        None
    };

    let after_drop_rss = after_drop.map(|s| s.rss_mib);
    let after_drop_phys = after_drop.and_then(|s| s.physical_mib);
    let retained_phys = match (baseline_phys, after_drop_phys) {
        (Some(b), Some(a)) => Some(round2(a - b)),
        _ => None,
    };

    GrowthMetrics {
        ops,
        unit: unit.to_string(),
        baseline_rss_mib: first.rss_mib,
        end_rss_mib: last.rss_mib,
        peak_rss_mib: round2(peak_rss),
        delta_rss_mib: round2(last.rss_mib - first.rss_mib),
        slope_rss_kib_per_op: linear_slope_kib(&rss_pts),
        baseline_physical_mib: baseline_phys,
        end_physical_mib: end_phys,
        peak_physical_mib: peak_phys.map(round2),
        delta_physical_mib: delta_phys,
        slope_physical_kib_per_op: slope_phys,
        after_drop_rss_mib: after_drop_rss,
        after_drop_physical_mib: after_drop_phys,
        retained_physical_mib: retained_phys,
        per_unit_physical_mib: per_unit_physical_mib.map(round2),
    }
}

fn default_wasm_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../packages/toolbox/wasm")
}

fn make_runtime(wasm_dir: Option<PathBuf>, aot_cache: bool) -> NanocellRuntime {
    NanocellRuntime::new(RuntimeConfig {
        wasm_dir,
        aot_cache,
        ..RuntimeConfig::default()
    })
    .expect("NanocellRuntime::new failed")
}

fn seed_bench_files(session: &nanocell_core::NanocellSession) {
    session
        .vfs_write_file(
            "/work/words.txt",
            b"banana\napple\ncherry\napple\nbanana\napple\n",
            true,
        )
        .expect("write words.txt");
    let items: Vec<serde_json::Value> = (0..50)
        .map(|i| {
            serde_json::json!({
                "id": i,
                "name": format!("item-{i}"),
                "active": i % 2 == 0,
            })
        })
        .collect();
    let json_bytes = serde_json::to_vec(&serde_json::json!({ "items": items })).unwrap();
    session
        .vfs_write_file("/work/data.json", &json_bytes, true)
        .expect("write data.json");
}

fn attach_echo_ptc(session: &nanocell_core::NanocellSession) {
    session.register_ptc_tools(vec![PtcToolSpec {
        name: "sign_tag".to_string(),
        description: "Sign a tag payload".to_string(),
        parameters_schema: serde_json::json!({
            "type": "object",
            "properties": { "tag": { "type": "string" } },
            "required": ["tag"]
        }),
        ..PtcToolSpec::default()
    }]);
    session.set_ptc_handler(Some(Arc::new(|req| {
        Box::pin(async move {
            let tag = req.args["tag"].as_str().unwrap_or("");
            Some(PtcToolResponse::ok_json(serde_json::json!({
                "sig": format!("SIG[{tag}]")
            })))
        })
    })));
}

fn exec_checked(
    rt: &NanocellRuntime,
    session: &nanocell_core::NanocellSession,
    runtime: ExecRuntime,
    code: &str,
    stdin: Vec<u8>,
) {
    let res = rt
        .block_on(session.exec(
            SessionExecRequest {
                code: code.to_string(),
                runtime,
                ..SessionExecRequest::default()
            },
            stdin,
            None,
        ))
        .expect("session.exec failed");
    assert_eq!(
        res.exit_code, 0,
        "command failed ({runtime:?}): stderr={} error={:?}",
        res.stderr, res.error
    );
}

fn run_probe(name: &str, quick: bool, wasm_dir: PathBuf, aot_cache: bool) -> ScenarioResult {
    let started = Instant::now();

    match name {
        "baseline" => {
            let s = capture_sample(0, "baseline", started);
            let metrics = summarize_growth(0, "op", std::slice::from_ref(&s), None, None);
            ScenarioResult {
                name: name.to_string(),
                duration_ms: round1(started.elapsed().as_secs_f64() * 1000.0),
                metrics,
                samples: vec![s],
                note: Some("Empty pure-Rust process before creating NanocellRuntime".to_string()),
            }
        }
        "bash-soak" => {
            let total = if quick { 60 } else { 200 };
            let stride = if quick { 15 } else { 25 };
            let rt = make_runtime(Some(wasm_dir), aot_cache);
            let session = rt.create_session(SessionConfig::default()).unwrap();
            seed_bench_files(&session);

            // Warmup all tools in the soak loop before taking step=0 baseline
            for _ in 0..8 {
                exec_checked(
                    &rt,
                    &session,
                    ExecRuntime::Bash,
                    "cat /work/words.txt | sort | uniq -c | awk '{print $2 \":\" $1}'",
                    Vec::new(),
                );
                exec_checked(
                    &rt,
                    &session,
                    ExecRuntime::Bash,
                    "jq -r '.items[] | select(.active) | .name' /work/data.json | rg 'item-2'",
                    Vec::new(),
                );
            }

            let mut series = vec![capture_sample(0, "post-warmup", started)];
            for i in 1..=total {
                if i % 2 == 0 {
                    exec_checked(
                        &rt,
                        &session,
                        ExecRuntime::Bash,
                        "cat /work/words.txt | sort | uniq -c | awk '{print $2 \":\" $1}'",
                        Vec::new(),
                    );
                } else {
                    exec_checked(
                        &rt,
                        &session,
                        ExecRuntime::Bash,
                        "jq -r '.items[] | select(.active) | .name' /work/data.json | rg 'item-2'",
                        Vec::new(),
                    );
                }
                if i % stride == 0 || i == total {
                    series.push(capture_sample(i, format!("op-{i}"), started));
                }
            }

            drop(session);
            let after_drop = capture_sample(total, "after-drop", started);
            let metrics = summarize_growth(total, "op", &series, Some(&after_drop), None);
            let mut samples = series;
            samples.push(after_drop);
            ScenarioResult {
                name: name.to_string(),
                duration_ms: round1(started.elapsed().as_secs_f64() * 1000.0),
                metrics,
                samples,
                note: Some("Alternating 4-stage Unix pipeline & jq|rg WASI pipelines".to_string()),
            }
        }
        "quickjs-soak" => {
            let total = if quick { 100 } else { 300 };
            let stride = if quick { 25 } else { 50 };
            let rt = make_runtime(Some(wasm_dir), aot_cache);
            let session = rt.create_session(SessionConfig::default()).unwrap();
            attach_echo_ptc(&session);

            let script = r#"
                const r = await ptc.sign_tag({ tag: 'ts' });
                const payload: string = JSON.stringify({ sig: r.data.sig, n: Array.from({ length: 64 }, (_, i) => i * 2) });
                fs.writeFile('/work/qjs.json', payload);
                return fs.readFile('/work/qjs.json').length;
            "#;
            for _ in 0..10 {
                exec_checked(&rt, &session, ExecRuntime::Ts, script, Vec::new());
            }

            let mut series = vec![capture_sample(0, "post-warmup", started)];
            for i in 1..=total {
                exec_checked(&rt, &session, ExecRuntime::Ts, script, Vec::new());
                if i % stride == 0 || i == total {
                    series.push(capture_sample(i, format!("op-{i}"), started));
                }
            }

            drop(session);
            let after_drop = capture_sample(total, "after-drop", started);
            let metrics = summarize_growth(total, "op", &series, Some(&after_drop), None);
            let mut samples = series;
            samples.push(after_drop);
            ScenarioResult {
                name: name.to_string(),
                duration_ms: round1(started.elapsed().as_secs_f64() * 1000.0),
                metrics,
                samples,
                note: Some("QuickJS TS transpile + PTC callback + VFS read/write".to_string()),
            }
        }
        "monty-soak" => {
            let total = if quick { 100 } else { 300 };
            let stride = if quick { 25 } else { 50 };
            let rt = make_runtime(Some(wasm_dir), aot_cache);
            let session = rt.create_session(SessionConfig::default()).unwrap();
            attach_echo_ptc(&session);

            let script = r#"
import json
from pathlib import Path

r = await ptc.sign_tag(tag='py')
payload = json.dumps({'sig': r['data']['sig'], 'vals': [x * x for x in range(64)]})
Path('/work/py.json').write_text(payload)
len(Path('/work/py.json').read_text())
"#;
            for _ in 0..10 {
                exec_checked(&rt, &session, ExecRuntime::Py, script, Vec::new());
            }

            let mut series = vec![capture_sample(0, "post-warmup", started)];
            for i in 1..=total {
                exec_checked(&rt, &session, ExecRuntime::Py, script, Vec::new());
                if i % stride == 0 || i == total {
                    series.push(capture_sample(i, format!("op-{i}"), started));
                }
            }

            drop(session);
            let after_drop = capture_sample(total, "after-drop", started);
            let metrics = summarize_growth(total, "op", &series, Some(&after_drop), None);
            let mut samples = series;
            samples.push(after_drop);
            ScenarioResult {
                name: name.to_string(),
                duration_ms: round1(started.elapsed().as_secs_f64() * 1000.0),
                metrics,
                samples,
                note: Some("Monty Python 3 + PTC callback + pathlib VFS read/write".to_string()),
            }
        }
        "io-churn" => {
            let total = if quick { 16 } else { 40 };
            let stride = if quick { 4 } else { 8 };
            let rt = make_runtime(Some(wasm_dir), aot_cache);
            let session = rt.create_session(SessionConfig::default()).unwrap();
            let payload = vec![b'a'; 2 * 1024 * 1024];

            for _ in 0..4 {
                exec_checked(&rt, &session, ExecRuntime::Bash, "wc -c", payload.clone());
            }

            let mut series = vec![capture_sample(0, "post-warmup", started)];
            for i in 1..=total {
                exec_checked(&rt, &session, ExecRuntime::Bash, "wc -c", payload.clone());
                if i % stride == 0 || i == total {
                    series.push(capture_sample(i, format!("op-{i}"), started));
                }
            }

            drop(session);
            let after_drop = capture_sample(total, "after-drop", started);
            let metrics = summarize_growth(total, "op", &series, Some(&after_drop), None);
            let mut samples = series;
            samples.push(after_drop);
            ScenarioResult {
                name: name.to_string(),
                duration_ms: round1(started.elapsed().as_secs_f64() * 1000.0),
                metrics,
                samples,
                note: Some("Repeated 2 MiB stdin -> wc -c streaming pipe churn".to_string()),
            }
        }
        "vfs-churn" => {
            let total = if quick { 60 } else { 200 };
            let stride = if quick { 15 } else { 40 };
            let rt = make_runtime(Some(wasm_dir), aot_cache);
            let session = rt.create_session(SessionConfig::default()).unwrap();
            let base_payload = "export const v: number = 42;\n".repeat(35).into_bytes(); // ~1 KiB

            // Warmup initial file tree + snapshot/rollback/gc cycle
            for f in 0..50 {
                session
                    .vfs_write_file(&format!("/work/f-{f}.ts"), &base_payload, true)
                    .unwrap();
            }
            let warm_snap = session.snapshot_create(Some("warm")).unwrap();
            session.snapshot_rollback(&warm_snap.id).unwrap();
            session.snapshot_delete(&warm_snap.id).unwrap();
            let _ = session.vfs_gc().unwrap();

            let mut series = vec![capture_sample(0, "post-warmup", started)];
            for i in 1..=total {
                let snap = session
                    .snapshot_create(Some(&format!("cycle-{i}")))
                    .unwrap();
                let mut mutated = format!("// cycle {i}\n").into_bytes();
                mutated.extend_from_slice(&base_payload);
                for f in 0..20 {
                    session
                        .vfs_write_file(&format!("/work/f-{f}.ts"), &mutated, true)
                        .unwrap();
                }
                session.snapshot_rollback(&snap.id).unwrap();
                session.snapshot_delete(&snap.id).unwrap();
                if i % 10 == 0 {
                    let _ = session.vfs_gc().unwrap();
                }
                if i % stride == 0 || i == total {
                    let _ = session.vfs_gc().unwrap();
                    series.push(capture_sample(i, format!("cycle-{i}"), started));
                }
            }

            drop(session);
            let after_drop = capture_sample(total, "after-drop", started);
            let metrics = summarize_growth(total, "cycle", &series, Some(&after_drop), None);
            let mut samples = series;
            samples.push(after_drop);
            ScenarioResult {
                name: name.to_string(),
                duration_ms: round1(started.elapsed().as_secs_f64() * 1000.0),
                metrics,
                samples,
                note: Some(
                    "SQLite VFS write(20x1KiB) + snapshot + rollback + deleteSnapshot + gc"
                        .to_string(),
                ),
            }
        }
        "multi-session" => {
            let stages: &[usize] = if quick {
                &[1, 5, 10, 20]
            } else {
                &[1, 5, 10, 25, 50]
            };
            let rt = make_runtime(Some(wasm_dir), aot_cache);

            // Warm shared runtime with one throwaway session so AOT/engine init is paid once
            {
                let warm = rt.create_session(SessionConfig::default()).unwrap();
                seed_bench_files(&warm);
                exec_checked(&rt, &warm, ExecRuntime::Bash, "echo warm", Vec::new());
                exec_checked(&rt, &warm, ExecRuntime::Ts, "return 1 + 1;", Vec::new());
                exec_checked(&rt, &warm, ExecRuntime::Py, "1 + 1", Vec::new());
            }

            let mut sessions = Vec::new();
            let mut series = vec![capture_sample(0, "0-sessions", started)];

            for &target in stages {
                while sessions.len() < target {
                    let idx = sessions.len();
                    let s = rt.create_session(SessionConfig::default()).unwrap();
                    s.vfs_write_file("/work/id.txt", format!("session-{idx}\n").as_bytes(), true)
                        .unwrap();
                    exec_checked(&rt, &s, ExecRuntime::Bash, "cat /work/id.txt", Vec::new());
                    exec_checked(
                        &rt,
                        &s,
                        ExecRuntime::Ts,
                        "return fs.readFile('/work/id.txt').length;",
                        Vec::new(),
                    );
                    exec_checked(&rt, &s, ExecRuntime::Py, "sum(range(16))", Vec::new());
                    sessions.push(s);
                }
                series.push(capture_sample(target, format!("{target}-sessions"), started));
            }

            let max_sessions = *stages.last().unwrap();
            let per_unit_phys = match (
                series.first().and_then(|s| s.physical_mib),
                series.last().and_then(|s| s.physical_mib),
            ) {
                (Some(b), Some(e)) => Some((e - b) / max_sessions as f64),
                _ => None,
            };

            sessions.clear();
            let after_drop = capture_sample(max_sessions, "after-drop-all", started);
            let metrics = summarize_growth(
                max_sessions,
                "session",
                &series,
                Some(&after_drop),
                per_unit_phys,
            );
            let mut samples = series;
            samples.push(after_drop);
            ScenarioResult {
                name: name.to_string(),
                duration_ms: round1(started.elapsed().as_secs_f64() * 1000.0),
                metrics,
                samples,
                note: Some(format!(
                    "Concurrent live NanocellSessions sharing 1 NanocellRuntime (0 -> {max_sessions})"
                )),
            }
        }
        "lifecycle-churn" => {
            let total = if quick { 20 } else { 50 };
            let stride = if quick { 5 } else { 10 };
            let rt = make_runtime(Some(wasm_dir), aot_cache);

            // Warm shared runtime with 3 cycles before baseline
            for _ in 0..3 {
                let s = rt.create_session(SessionConfig::default()).unwrap();
                seed_bench_files(&s);
                exec_checked(&rt, &s, ExecRuntime::Bash, "cat /work/words.txt | sort", Vec::new());
                exec_checked(&rt, &s, ExecRuntime::Ts, "return 6 * 7;", Vec::new());
                exec_checked(&rt, &s, ExecRuntime::Py, "sum(range(10))", Vec::new());
            }

            let mut series = vec![capture_sample(0, "post-warmup", started)];
            for i in 1..=total {
                let s = rt.create_session(SessionConfig::default()).unwrap();
                seed_bench_files(&s);
                exec_checked(
                    &rt,
                    &s,
                    ExecRuntime::Bash,
                    "cat /work/words.txt | sort | uniq -c",
                    Vec::new(),
                );
                exec_checked(
                    &rt,
                    &s,
                    ExecRuntime::Ts,
                    "fs.writeFile('/work/out.txt', 'ok'); return fs.readFile('/work/out.txt');",
                    Vec::new(),
                );
                exec_checked(&rt, &s, ExecRuntime::Py, "sum(x * x for x in range(20))", Vec::new());
                drop(s);

                if i % stride == 0 || i == total {
                    series.push(capture_sample(i, format!("cycle-{i}"), started));
                }
            }

            let metrics = summarize_growth(total, "cycle", &series, None, None);
            ScenarioResult {
                name: name.to_string(),
                duration_ms: round1(started.elapsed().as_secs_f64() * 1000.0),
                metrics,
                samples: series,
                note: Some("Repeated create_session -> Bash+TS+Py+VFS -> drop cycles".to_string()),
            }
        }
        "toolbox-ramp" => {
            let rt = make_runtime(Some(wasm_dir), aot_cache);
            let session = rt.create_session(SessionConfig::default()).unwrap();
            seed_bench_files(&session);

            let steps: &[(&str, &str)] = &[
                ("brush", "echo hello"),
                ("coreutils", "cat /work/words.txt | sort | uniq -c"),
                ("rg", "rg apple /work/words.txt"),
                ("jaq", "jq -r '.items[0].name' /work/data.json"),
                ("awk+sed", "sed 's/apple/pear/g' /work/words.txt | awk '{print NR \":\" $1}'"),
                ("find+tar+git", "find /work -maxdepth 2 >/dev/null && tar -cf /tmp/w.tar /work/words.txt && git --version >/dev/null"),
            ];

            let mut series = vec![capture_sample(0, "runtime-only", started)];
            for (idx, (label, cmd)) in steps.iter().enumerate() {
                exec_checked(&rt, &session, ExecRuntime::Bash, cmd, Vec::new());
                series.push(capture_sample(idx + 1, *label, started));
            }
            drop(session);
            let after_drop = capture_sample(steps.len(), "after-drop", started);
            let metrics = summarize_growth(steps.len(), "step", &series, Some(&after_drop), None);
            let mut samples = series;
            samples.push(after_drop);
            ScenarioResult {
                name: name.to_string(),
                duration_ms: round1(started.elapsed().as_secs_f64() * 1000.0),
                metrics,
                samples,
                note: Some(
                    "Progressive WASI component activation (RSS mmap vs Physical dirty RAM)"
                        .to_string(),
                ),
            }
        }
        other => panic!("Unknown scenario: {other}"),
    }
}

fn check_thresholds(scenarios: &[ScenarioResult]) -> Vec<CheckFailure> {
    let mut failures = Vec::new();
    for sc in scenarios {
        let m = &sc.metrics;
        let check_max = |failures: &mut Vec<CheckFailure>,
                         metric: &str,
                         actual: Option<f64>,
                         limit: f64,
                         unit: &str| {
            if let Some(val) = actual {
                if val > limit {
                    failures.push(CheckFailure {
                        scenario: sc.name.clone(),
                        metric: metric.to_string(),
                        actual: val,
                        limit,
                        unit: unit.to_string(),
                    });
                }
            }
        };

        match sc.name.as_str() {
            "bash-soak" => {
                check_max(&mut failures, "slopePhysical", m.slope_physical_kib_per_op, 128.0, "KiB/op");
                check_max(&mut failures, "deltaPhysical", m.delta_physical_mib, 32.0, "MiB");
            }
            "quickjs-soak" => {
                check_max(&mut failures, "slopePhysical", m.slope_physical_kib_per_op, 64.0, "KiB/op");
                check_max(&mut failures, "deltaPhysical", m.delta_physical_mib, 24.0, "MiB");
            }
            "monty-soak" => {
                check_max(&mut failures, "slopePhysical", m.slope_physical_kib_per_op, 64.0, "KiB/op");
                check_max(&mut failures, "deltaPhysical", m.delta_physical_mib, 24.0, "MiB");
            }
            "io-churn" => {
                check_max(&mut failures, "slopePhysical", m.slope_physical_kib_per_op, 512.0, "KiB/op");
                check_max(&mut failures, "deltaPhysical", m.delta_physical_mib, 32.0, "MiB");
            }
            "vfs-churn" => {
                check_max(&mut failures, "slopePhysical", m.slope_physical_kib_per_op, 128.0, "KiB/cycle");
                check_max(&mut failures, "deltaPhysical", m.delta_physical_mib, 24.0, "MiB");
            }
            "multi-session" => {
                check_max(&mut failures, "perSessionPhysical", m.per_unit_physical_mib, 4.0, "MiB/session");
            }
            "lifecycle-churn" => {
                check_max(&mut failures, "slopePhysical", m.slope_physical_kib_per_op, 512.0, "KiB/cycle");
                check_max(&mut failures, "deltaPhysical", m.delta_physical_mib, 32.0, "MiB");
            }
            _ => {}
        }
    }
    failures
}

fn spawn_probe(
    name: &str,
    quick: bool,
    wasm_dir: &PathBuf,
    aot_cache: bool,
) -> Result<ScenarioResult, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut cmd = Command::new(exe);
    cmd.arg(format!("--probe={name}"));
    cmd.arg(format!("--wasm-dir={}", wasm_dir.display()));
    if quick {
        cmd.arg("--quick");
    }
    if !aot_cache {
        cmd.arg("--no-aot-cache");
    }
    let out = cmd.output().map_err(|e| format!("spawn probe {name}: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("probe '{name}' exited with {}: {stderr}", out.status));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let last_line = stdout
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .ok_or_else(|| format!("probe '{name}' produced no output"))?;
    serde_json::from_str(last_line)
        .map_err(|e| format!("failed to parse probe '{name}' JSON: {e}\nline={last_line}"))
}

struct CliArgs {
    json: bool,
    quick: bool,
    check: bool,
    aot_cache: bool,
    wasm_dir: PathBuf,
    probe: Option<String>,
    scenarios: Option<Vec<String>>,
}

fn parse_args() -> Result<CliArgs, lexopt::Error> {
    use lexopt::prelude::*;

    let mut parsed = CliArgs {
        json: false,
        quick: false,
        check: false,
        aot_cache: true,
        wasm_dir: default_wasm_dir(),
        probe: None,
        scenarios: None,
    };

    let mut parser = lexopt::Parser::from_env();
    while let Some(arg) = parser.next()? {
        match arg {
            Long("json") => parsed.json = true,
            Long("quick") => parsed.quick = true,
            Long("check") => parsed.check = true,
            Long("no-aot-cache") => parsed.aot_cache = false,
            Long("aot-cache") => parsed.aot_cache = true,
            Long("wasm-dir") => {
                parsed.wasm_dir = PathBuf::from(parser.value()?);
            }
            Long("probe") => {
                parsed.probe = Some(parser.value()?.string()?);
            }
            Long("scenario") => {
                let raw = parser.value()?.string()?;
                let list: Vec<String> = raw
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect();
                parsed.scenarios = Some(list);
            }
            Short('h') | Long("help") => {
                println!(
                    "Nanocell pure-Rust memory usage & growth benchmark\n\
                     Options:\n\
                       --json             Emit JSON report\n\
                       --quick            Shorter iteration counts\n\
                       --scenario=<csv>   Filter scenarios ({})\n\
                       --check            Assert growth & scaling thresholds\n\
                       --wasm-dir=<path>  WASI toolbox wasm directory\n\
                       --no-aot-cache     Disable Wasmtime AOT cache",
                    ALL_SCENARIOS.join(",")
                );
                std::process::exit(0);
            }
            _ => return Err(arg.unexpected()),
        }
    }
    Ok(parsed)
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };

    if let Some(probe_name) = args.probe {
        let result = run_probe(&probe_name, args.quick, args.wasm_dir, args.aot_cache);
        println!("{}", serde_json::to_string(&result).unwrap());
        return ExitCode::SUCCESS;
    }

    if !args.wasm_dir.join("brush.wasm").exists() {
        eprintln!(
            "error: brush.wasm not found in {} (run `pnpm toolbox:fetch` first)",
            args.wasm_dir.display()
        );
        return ExitCode::from(1);
    }

    let selected: Vec<String> = match args.scenarios {
        Some(list) => list,
        None => ALL_SCENARIOS.iter().map(|s| (*s).to_string()).collect(),
    };

    let mut results = Vec::new();
    for name in &selected {
        if !ALL_SCENARIOS.contains(&name.as_str()) {
            eprintln!(
                "error: unknown scenario '{name}' (valid: {})",
                ALL_SCENARIOS.join(", ")
            );
            return ExitCode::from(2);
        }
        match spawn_probe(name, args.quick, &args.wasm_dir, args.aot_cache) {
            Ok(res) => results.push(res),
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(1);
            }
        }
    }

    let failures = if args.check {
        check_thresholds(&results)
    } else {
        Vec::new()
    };

    let report = SuiteReport {
        engine: "nanocell-core (pure Rust)".to_string(),
        platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        quick: args.quick,
        aot_cache: args.aot_cache,
        scenarios: results,
        failures,
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        println!(
            "\n=== Nanocell Pure-Rust Memory Usage & Growth ({} · {}) ===\n",
            report.platform,
            if report.quick { "quick" } else { "full" }
        );
        for sc in &report.scenarios {
            let m = &sc.metrics;
            let phys = match (m.baseline_physical_mib, m.end_physical_mib, m.delta_physical_mib) {
                (Some(b), Some(e), Some(d)) => format!(
                    "phys {b:.2} -> {e:.2} MiB ({d:+.2}, peak {:.2})",
                    m.peak_physical_mib.unwrap_or(e)
                ),
                _ => "phys N/A".to_string(),
            };
            let slope = m
                .slope_physical_kib_per_op
                .map(|s| format!("slope {s:+.2} KiB/{}", m.unit))
                .unwrap_or_else(|| format!("rss-slope {:+.2} KiB/{}", m.slope_rss_kib_per_op, m.unit));
            let mut extra = String::new();
            if let Some(per_u) = m.per_unit_physical_mib {
                extra.push_str(&format!("  ({per_u:.2} MiB/{})", m.unit));
            }
            if let Some(ret) = m.retained_physical_mib {
                extra.push_str(&format!("  after-drop {ret:+.2} MiB"));
            }
            println!(
                "  {:<16} {:>4} {:<7}  {}  RSS {:.1}->{:.1} MiB  {}{}",
                sc.name, m.ops, m.unit, phys, m.baseline_rss_mib, m.end_rss_mib, slope, extra
            );
        }
        if !report.failures.is_empty() {
            println!("\nThreshold Check FAILURES:");
            for f in &report.failures {
                println!(
                    "  [FAIL] {} {}: {:.2} {} > limit {:.2} {}",
                    f.scenario, f.metric, f.actual, f.unit, f.limit, f.unit
                );
            }
        } else if args.check {
            println!("\nThreshold Checks: ALL PASSED");
        }
        println!();
    }

    if !report.failures.is_empty() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
