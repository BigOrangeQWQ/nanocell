use std::collections::BTreeMap;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use super::{
    PTC_ALL_MAX_TOOLS, PTC_ALL_MAX_TOOLS_PER_NAMESPACE, PTC_PROGRESSIVE_THRESHOLD,
    PTC_RECENCY_DECAY, PtcToolSpec,
};

/// Per-tool historical and recency-decayed invocation statistics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtcToolUsageEntry {
    /// Lifetime historical invocation count in this session.
    pub total_calls: u64,
    /// Exponentially decayed recent call weight as of `last_seq`.
    pub recent_ema: f64,
    /// Monotonic session call sequence number at the most recent call to this tool.
    pub last_seq: u64,
}

/// Serializable snapshot of session-wide PTC tool invocation counts and recency weights.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtcUsageSnapshot {
    /// Monotonic counter incremented on every non-preset tool call.
    pub seq: u64,
    /// Keyed by [`PtcToolSpec::catalog_key`] (`"<effective_namespace>.<name>"`).
    pub entries: BTreeMap<String, PtcToolUsageEntry>,
}

impl PtcUsageSnapshot {
    /// Record an invocation of a non-preset tool identified by `catalog_key`.
    ///
    /// Consecutive repeat invocations of the exact same tool (common in PTC `for` loops)
    /// increment `total_calls` without advancing `self.seq` or inflating `recent_ema`, so
    /// a batch loop cannot wipe out the recency of other tools in the working set.
    pub fn record_call(&mut self, catalog_key: &str) {
        let entry = self.entries.entry(catalog_key.to_string()).or_default();
        if self.seq > 0 && entry.last_seq == self.seq {
            entry.total_calls = entry.total_calls.saturating_add(1);
            return;
        }
        self.seq = self.seq.saturating_add(1);
        let now = self.seq;
        let decayed = if entry.last_seq == 0 {
            0.0
        } else {
            let delta = now.saturating_sub(entry.last_seq).min(10_000) as i32;
            entry.recent_ema * PTC_RECENCY_DECAY.powi(delta)
        };
        entry.total_calls = entry.total_calls.saturating_add(1);
        entry.recent_ema = decayed + 1.0;
        entry.last_seq = now;
    }

    /// Evaluate the live decayed recent call weight for `catalog_key` at the current `self.seq`.
    pub fn decayed_recent(&self, catalog_key: &str) -> f64 {
        let Some(entry) = self.entries.get(catalog_key) else {
            return 0.0;
        };
        if entry.total_calls == 0 || entry.last_seq == 0 {
            return 0.0;
        }
        let delta = self.seq.saturating_sub(entry.last_seq).min(10_000) as i32;
        entry.recent_ema * PTC_RECENCY_DECAY.powi(delta)
    }
}

/// Thread-safe live PTC usage tracker shared between runtime executions and `ptc.all()`.
#[derive(Debug, Default)]
pub struct PtcUsageTracker {
    inner: Mutex<PtcUsageSnapshot>,
}

impl PtcUsageTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_snapshot(snapshot: PtcUsageSnapshot) -> Self {
        Self {
            inner: Mutex::new(snapshot),
        }
    }

    pub fn record_call(&self, catalog_key: &str) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.record_call(catalog_key);
        }
    }

    pub fn snapshot(&self) -> PtcUsageSnapshot {
        self.inner
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn replace_snapshot(&self, snapshot: PtcUsageSnapshot) {
        if let Ok(mut guard) = self.inner.lock() {
            *guard = snapshot;
        }
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            *guard = PtcUsageSnapshot::default();
        }
    }
}

/// Select which tool indices per namespace should be expanded in `ptc.all()`.
///
/// Rules:
/// - Total tools `<= 16` ([`PTC_PROGRESSIVE_THRESHOLD`]): every namespace expands all its tools.
/// - Total tools `> 16` (lightweight directory + small hot working set):
///   1. Pre-registered tools (`spec.preset == true`) are always expanded in full without
///      consuming the dynamic hot-tool budget.
///   2. Up to `12` ([`PTC_ALL_MAX_TOOLS`]) dynamic & MCP tools with `total_calls > 0` are
///      expanded, ranked by loop-resilient recency freshness + log-compressed EMA + log frequency:
///      `0.45 * decay^(seq - last_seq) + 0.25 * (ln(1 + recent) / max_ln_recent) + 0.30 * (ln(1 + total) / max_ln_total)`.
///   3. Fair two-pass allocation: every active namespace gets its top tool first, then remaining
///      budget fills in score order up to `4` ([`PTC_ALL_MAX_TOOLS_PER_NAMESPACE`]) hot tools per
///      namespace. Cold namespaces select `0` tools and appear in the compact directory.
///   4. Selected indices within each namespace are sorted by registration order (`idx`) so
///      `ptc.all()` stays deterministic and prompt-cache-friendly.
pub fn select_tools_for_all(
    specs: &[PtcToolSpec],
    usage: &PtcUsageSnapshot,
) -> BTreeMap<String, Vec<usize>> {
    let mut by_ns: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for spec in specs {
        by_ns
            .entry(spec.effective_namespace().to_string())
            .or_default();
    }

    if specs.len() <= PTC_PROGRESSIVE_THRESHOLD {
        for (idx, spec) in specs.iter().enumerate() {
            by_ns
                .entry(spec.effective_namespace().to_string())
                .or_default()
                .push(idx);
        }
        return by_ns;
    }

    // 1. Always expand pre-registered (`preset`) tools without starving dynamic hot tools.
    for (idx, spec) in specs.iter().enumerate() {
        if spec.preset {
            by_ns
                .entry(spec.effective_namespace().to_string())
                .or_default()
                .push(idx);
        }
    }

    let mut remaining = PTC_ALL_MAX_TOOLS;
    if remaining == 0 {
        return by_ns;
    }

    // 2. Score dynamic & MCP tools that have been called (`total_calls > 0`) by recency + history.
    struct Candidate {
        idx: usize,
        ns: String,
        freshness: f64,
        recent_ln: f64,
        hist_ln: f64,
        score: f64,
        last_seq: u64,
        total_calls: u64,
    }

    let mut candidates = Vec::new();
    let mut max_recent_ln = 0.0_f64;
    let mut max_hist_ln = 0.0_f64;

    for (idx, spec) in specs.iter().enumerate() {
        if spec.preset {
            continue;
        }
        let key = spec.catalog_key();
        let Some(entry) = usage.entries.get(&key) else {
            continue;
        };
        if entry.total_calls == 0 {
            continue;
        }
        let delta = usage.seq.saturating_sub(entry.last_seq).min(10_000) as i32;
        let freshness = if entry.last_seq > 0 {
            PTC_RECENCY_DECAY.powi(delta)
        } else {
            0.0
        };
        let recent_ln = (1.0 + usage.decayed_recent(&key)).ln();
        let hist_ln = (1.0 + entry.total_calls as f64).ln();
        max_recent_ln = max_recent_ln.max(recent_ln);
        max_hist_ln = max_hist_ln.max(hist_ln);
        candidates.push(Candidate {
            idx,
            ns: spec.effective_namespace().to_string(),
            freshness,
            recent_ln,
            hist_ln,
            score: 0.0,
            last_seq: entry.last_seq,
            total_calls: entry.total_calls,
        });
    }

    for c in &mut candidates {
        let ema_norm = if max_recent_ln > 1e-12 {
            c.recent_ln / max_recent_ln
        } else {
            0.0
        };
        let hist_norm = if max_hist_ln > 1e-12 {
            c.hist_ln / max_hist_ln
        } else {
            0.0
        };
        c.score = 0.45 * c.freshness + 0.25 * ema_norm + 0.30 * hist_norm;
    }

    candidates.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.last_seq.cmp(&a.last_seq))
            .then_with(|| b.total_calls.cmp(&a.total_calls))
            .then_with(|| a.idx.cmp(&b.idx))
    });

    // 3. Fair two-pass selection: give each active namespace its top tool first, then fill up to
    //    `PTC_ALL_MAX_TOOLS` while capping each namespace at `PTC_ALL_MAX_TOOLS_PER_NAMESPACE`.
    let mut dynamic_counts_per_ns: BTreeMap<String, usize> = BTreeMap::new();
    let mut picked = vec![false; candidates.len()];

    for (pos, c) in candidates.iter().enumerate() {
        if remaining == 0 {
            break;
        }
        let count = dynamic_counts_per_ns.entry(c.ns.clone()).or_insert(0);
        if *count > 0 || *count >= PTC_ALL_MAX_TOOLS_PER_NAMESPACE {
            continue;
        }
        *count += 1;
        remaining -= 1;
        picked[pos] = true;
        by_ns.entry(c.ns.clone()).or_default().push(c.idx);
    }

    for (pos, c) in candidates.iter().enumerate() {
        if remaining == 0 {
            break;
        }
        if picked[pos] {
            continue;
        }
        let count = dynamic_counts_per_ns.entry(c.ns.clone()).or_insert(0);
        if *count >= PTC_ALL_MAX_TOOLS_PER_NAMESPACE {
            continue;
        }
        *count += 1;
        remaining -= 1;
        by_ns.entry(c.ns.clone()).or_default().push(c.idx);
    }

    // 4. Restore stable registration order inside every namespace for prompt-cache stability.
    for indices in by_ns.values_mut() {
        indices.sort_unstable();
    }

    by_ns
}
