//! The vendored curl official test suite.
//!
//! Test data lives in `tests/curl/data/testN` and is read by the harness in
//! `tests/support/`. Run with:
//!
//! ```text
//! cargo test -p nanocell-curl --test curl_suite -- --nocapture
//! ```
//!
//! Every vendored case is one `#[test]` so failures are easy to identify.
//! Cases this client cannot support yet are skipped at runtime for a concrete
//! reason; the summary at the end prints passed/skipped/failed counts and the
//! skip reason histogram.

#[path = "support/mod.rs"]
mod support;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use support::runner::{Outcome, Status};

/// Vendored `tests/curl/data/testN` cases, in numeric order.
const VENDORED: &[u32] = &[
    1, 2, 3, 5, 6, 7, 9, 10, 11, 12, 13,
    14, 15, 17, 18, 21, 22, 23, 24, 25, 26, 27, 29,
    28, 30, 31, 32, 33, 34, 35, 36, 37, 38, 40, 41, 42, 43, 45,
    46, 47, 48, 49, 50, 51, 52, 53, 55, 56, 57, 59, 60,
    61, 63, 64, 66, 77, 78, 97, 151, 152, 160, 164, 978,
    180, 181, 187, 192, 209, 218, 220, 221, 224, 260, 266, 274, 276,
    281, 282, 292, 293, 321, 328, 338, 349, 360, 361, 365, 383, 389, 391,
    395, 398, 425, 435, 457, 477, 500, 506, 507, 522, 528, 690,
    691, 756, 762, 767, 769, 770, 773, 979, 1011, 1012, 1031, 1032, 1054,
    1058, 1064, 1076, 1101, 1109, 1110, 1111, 1118, 1138, 1168, 1176, 1197, 1205,
    1223, 1237, 1247, 1258, 1259, 1271, 1278, 1290, 1292, 1296, 1325, 1333, 1411, 1413,
    1416, 1429, 1438, 1439, 1466, 1473, 1480, 1484, 1494, 1524, 1563, 1644, 1740,
    3014, 3015, 3032, 4658, 5038,
    434,     468,     495,     699,     743,     1639,     1672,     1876,     1877, 
    44,     158,     163,     166,     172,     186,     316,     397,     1025,     1618,  1027,
    1188,     1426,     1690, 
    1681,     1682, 
    490,     491,     2012,     2013, 
    54,     58,     73,     461,     1067,     1121, 
    1334,     1335,     1342,     1343,     1346,  1051, 1052, 1065,
    189,     421,     1041,     1147,     1157,     1457,  489, 1221,
    87,     178,     199,     262,     394,     415,     768,     771,     772,     1033,     1115,     1235,     1240,     1280,     1289,     2105, 
    1024,     1126,     1127,     1128,     1155,     1161,     1164,     1266,     1267,     3059, 
    193,     368,     1029,     1080,     1081,     1089,     1270,     1816,     3009,     4274, 
];

fn vendored_data_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/curl/data")
}

fn curl_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_curl"))
}

fn curl_version() -> &'static str {
    static VERSION: OnceLock<String> = OnceLock::new();
    VERSION.get_or_init(|| {
        if let Ok(output) = Command::new(curl_bin()).arg("--version").output() {
            let text = String::from_utf8_lossy(&output.stdout);
            if let Some(first) = text.lines().next() {
                if let Some(rest) = first.strip_prefix("curl ") {
                    if let Some(version) = rest.split_whitespace().next() {
                        return version.to_string();
                    }
                }
            }
        }
        env!("CARGO_PKG_VERSION").to_string()
    })
}

#[derive(Default)]
struct Stats {
    passed: usize,
    skipped: usize,
    failures: Vec<u32>,
    skip_reasons: BTreeMap<&'static str, usize>,
    failure_reasons: BTreeMap<&'static str, Vec<u32>>,
}

struct Suite {
    done: AtomicUsize,
    stats: Mutex<Stats>,
}

fn suite() -> &'static Suite {
    static SUITE: OnceLock<Suite> = OnceLock::new();
    SUITE.get_or_init(|| Suite {
        done: AtomicUsize::new(0),
        stats: Mutex::new(Stats::default()),
    })
}

fn failure_category(detail: &str) -> &'static str {
    if detail.contains("timed out") {
        "client timeout"
    } else if detail.contains("exit code mismatch") {
        "exit code"
    } else if detail.contains("stdout mismatch") {
        "stdout"
    } else if detail.contains("stderr mismatch") {
        "stderr"
    } else if detail.contains("response data mismatch") {
        "response data"
    } else if detail.contains("file ") && detail.contains(" mismatch") {
        "output file"
    } else if detail.contains("upload mismatch") {
        "upload"
    } else if detail.contains("header mismatch") || detail.contains("line mismatch") {
        "protocol"
    } else if detail.contains("request count mismatch") {
        "request count"
    } else {
        "other"
    }
}

fn print_summary(stats: &Stats) {
    println!("\n=== curl official test suite ===");
    println!("vendored tests: {}", VENDORED.len());
    println!("passed: {}", stats.passed);
    println!("skipped: {}", stats.skipped);
    for (reason, count) in &stats.skip_reasons {
        println!("  {count:4}  {reason}");
    }
    println!("failed: {}", stats.failures.len());
    if !stats.failures.is_empty() {
        for (category, numbers) in &stats.failure_reasons {
            let numbers: Vec<String> = numbers.iter().map(|n| format!("test{n}")).collect();
            println!("  {category}: {}", numbers.join(", "));
        }
    }
}

fn run_case(number: u32) {
    let outcome: Outcome = support::runner::run_test(
        number,
        &vendored_data_dir(),
        &curl_bin(),
        curl_version(),
    );
    let suite = suite();
    let mut stats = suite.stats.lock().unwrap_or_else(|p| p.into_inner());
    match &outcome.status {
        Status::Passed => {
            println!("test{number}: PASS");
            stats.passed += 1;
        }
        Status::Skipped(reason) => {
            println!("test{number}: SKIP ({reason})");
            stats.skipped += 1;
            *stats.skip_reasons.entry(reason).or_default() += 1;
        }
        Status::Failed => {
            println!("test{number}: FAIL\n{}", outcome.detail);
            stats.failures.push(number);
            stats
                .failure_reasons
                .entry(failure_category(&outcome.detail))
                .or_default()
                .push(number);
        }
    }
    let done = suite.done.fetch_add(1, Ordering::SeqCst) + 1;
    if done == VENDORED.len() {
        print_summary(&stats);
    }
    drop(stats);
    assert!(
        !matches!(outcome.status, Status::Failed),
        "curl test {} failed",
        outcome.number
    );
}

macro_rules! vendored_cases {
    ($($name:ident => $number:literal),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                run_case($number);
            }
        )*
    };
}

vendored_cases! {
    test1877 => 1877,
    test1876 => 1876,
    test1672 => 1672,
    test1639 => 1639,
    test0743 => 743,
    test0699 => 699,
    test0495 => 495,
    test0468 => 468,
    test0434 => 434,
    test1618 => 1618,
    test1025 => 1025,
    test0397 => 397,
    test0316 => 316,
    test0186 => 186,
    test0172 => 172,
    test0166 => 166,
    test0163 => 163,
    test0158 => 158,
    test0044 => 44,
    test1027 => 1027,
    test1690 => 1690,
    test1426 => 1426,
    test1188 => 1188,
    test1682 => 1682,
    test1681 => 1681,
    test2013 => 2013,
    test2012 => 2012,
    test0491 => 491,
    test0490 => 490,
    test1121 => 1121,
    test1067 => 1067,
    test0461 => 461,
    test0073 => 73,
    test0058 => 58,
    test0054 => 54,
    test1346 => 1346,
    test1343 => 1343,
    test1342 => 1342,
    test1335 => 1335,
    test1334 => 1334,
    test1065 => 1065,
    test1052 => 1052,
    test1051 => 1051,
    test1457 => 1457,
    test1157 => 1157,
    test1147 => 1147,
    test1041 => 1041,
    test0421 => 421,
    test0189 => 189,
    test1221 => 1221,
    test0489 => 489,
    test2105 => 2105,
    test1289 => 1289,
    test1280 => 1280,
    test1240 => 1240,
    test1235 => 1235,
    test1115 => 1115,
    test1033 => 1033,
    test0772 => 772,
    test0771 => 771,
    test0768 => 768,
    test0415 => 415,
    test0394 => 394,
    test0262 => 262,
    test0199 => 199,
    test0178 => 178,
    test0087 => 87,
    test3059 => 3059,
    test1267 => 1267,
    test1266 => 1266,
    test1164 => 1164,
    test1161 => 1161,
    test1155 => 1155,
    test1128 => 1128,
    test1127 => 1127,
    test1126 => 1126,
    test1024 => 1024,
    test4274 => 4274,
    test3009 => 3009,
    test1816 => 1816,
    test1270 => 1270,
    test1089 => 1089,
    test1081 => 1081,
    test1080 => 1080,
    test1029 => 1029,
    test0368 => 368,
    test0193 => 193,
    test1138 => 1138,
    test0769 => 769,
    test0045 => 45,
    test0042 => 42,
    test0040 => 40,
    test0028 => 28,
    test1740 => 1740,
    test1278 => 1278,
    test0978 => 978,
    test0328 => 328,
    test0224 => 224,
    test0001 => 1,
    test0051 => 51,
    test0002 => 2,
    test0003 => 3,
    test0005 => 5,
    test0006 => 6,
    test0007 => 7,
    test0009 => 9,
    test0010 => 10,
    test0011 => 11,
    test0012 => 12,
    test0013 => 13,
    test0014 => 14,
    test0015 => 15,
    test0017 => 17,
    test0018 => 18,
    test0021 => 21,
    test0022 => 22,
    test0023 => 23,
    test0024 => 24,
    test0025 => 25,
    test0026 => 26,
    test0027 => 27,
    test0029 => 29,
    test0030 => 30,
    test0031 => 31,
    test0032 => 32,
    test0033 => 33,
    test0034 => 34,
    test0035 => 35,
    test0036 => 36,
    test0037 => 37,
    test0038 => 38,
    test0041 => 41,
    test0043 => 43,
    test0046 => 46,
    test0047 => 47,
    test0048 => 48,
    test0049 => 49,
    test0050 => 50,
    test0052 => 52,
    test0053 => 53,
    test0055 => 55,
    test0056 => 56,
    test0057 => 57,
    test0059 => 59,
    test0060 => 60,
    test0061 => 61,
    test0063 => 63,
    test0064 => 64,
    test0066 => 66,
    test0077 => 77,
    test0078 => 78,
    test0097 => 97,
    test0151 => 151,
    test0152 => 152,
    test0160 => 160,
    test0164 => 164,
    test0180 => 180,
    test0181 => 181,
    test0187 => 187,
    test0192 => 192,
    test0209 => 209,
    test0218 => 218,
    test0220 => 220,
    test0221 => 221,
    test0260 => 260,
    test0266 => 266,
    test0274 => 274,
    test0276 => 276,
    test0281 => 281,
    test0282 => 282,
    test0292 => 292,
    test0293 => 293,
    test0321 => 321,
    test0338 => 338,
    test0349 => 349,
    test0360 => 360,
    test0361 => 361,
    test0365 => 365,
    test0383 => 383,
    test0389 => 389,
    test0391 => 391,
    test0395 => 395,
    test0398 => 398,
    test0425 => 425,
    test0435 => 435,
    test0457 => 457,
    test0477 => 477,
    test0500 => 500,
    test0506 => 506,
    test0507 => 507,
    test0522 => 522,
    test0528 => 528,
    test0690 => 690,
    test0691 => 691,
    test0756 => 756,
    test0762 => 762,
    test0767 => 767,
    test0770 => 770,
    test0773 => 773,
    test0979 => 979,
    test1011 => 1011,
    test1012 => 1012,
    test1031 => 1031,
    test1032 => 1032,
    test1054 => 1054,
    test1058 => 1058,
    test1064 => 1064,
    test1076 => 1076,
    test1101 => 1101,
    test1109 => 1109,
    test1110 => 1110,
    test1111 => 1111,
    test1118 => 1118,
    test1168 => 1168,
    test1176 => 1176,
    test1197 => 1197,
    test1205 => 1205,
    test1223 => 1223,
    test1237 => 1237,
    test1247 => 1247,
    test1258 => 1258,
    test1259 => 1259,
    test1271 => 1271,
    test1290 => 1290,
    test1292 => 1292,
    test1296 => 1296,
    test1325 => 1325,
    test1333 => 1333,
    test1411 => 1411,
    test1413 => 1413,
    test1416 => 1416,
    test1429 => 1429,
    test1438 => 1438,
    test1439 => 1439,
    test1466 => 1466,
    test1473 => 1473,
    test1480 => 1480,
    test1484 => 1484,
    test1494 => 1494,
    test1524 => 1524,
    test1563 => 1563,
    test1644 => 1644,
    test3014 => 3014,
    test3015 => 3015,
    test3032 => 3032,
    test4658 => 4658,
    test5038 => 5038,
}

/// Maintainer helper, ignored by default: run every `testN` in
/// `$CURL_SUITE_DATA_DIR` (or `tests/curl/data`) and print the same summary.
/// This is what was used to pick the vendored subset; it does not affect the
/// normal suite.
#[test]
#[ignore]
fn discover_all_http_tests() {
    use std::fs;

    let dir = match std::env::var_os("CURL_SUITE_DATA_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => vendored_data_dir(),
    };
    let mut numbers: Vec<u32> = fs::read_dir(&dir)
        .expect("data dir")
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name();
            let name = name.to_str()?;
            name.strip_prefix("test")?.parse().ok()
        })
        .collect();
    numbers.sort_unstable();

    let mut passed = 0usize;
    let mut skip_reasons: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut failures: Vec<(u32, String)> = Vec::new();
    for number in numbers {
        let outcome = support::runner::run_test(number, &dir, &curl_bin(), curl_version());
        match outcome.status {
            Status::Passed => {
                passed += 1;
                println!("test{number}: ok");
            }
            Status::Skipped(reason) => {
                *skip_reasons.entry(reason).or_default() += 1;
                println!("test{number}: skip ({reason})");
            }
            Status::Failed => {
                println!("test{number}: FAIL\n{}", outcome.detail);
                failures.push((number, outcome.detail));
            }
        }
    }
    println!("\n=== discover summary ===");
    println!("passed: {passed}");
    println!("skipped: {}", skip_reasons.values().sum::<usize>());
    for (reason, count) in &skip_reasons {
        println!("  {count:4}  {reason}");
    }
    println!("failed: {}", failures.len());
    let numbers: Vec<String> = failures.iter().map(|(n, _)| format!("test{n}")).collect();
    println!("failed tests: {}", numbers.join(", "));
    assert!(failures.is_empty());
}
