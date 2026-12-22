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
    pub fn record_call(&mut self, catalog_key: &str) {
        self.seq = self.seq.saturating_add(1);
        let now = self.seq;
        let entry = self.entries.entry(catalog_key.to_string()).or_default();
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
/// - Total tools `<= 50` ([`PTC_PROGRESSIVE_THRESHOLD`]): every namespace expands all its tools.
/// - Total tools `> 50`:
///   1. Pre-registered tools (`spec.preset == true`) do not participate in frequency counting and
///      are expanded first (consuming from the `50`-tool global cap).
///   2. Remaining budget (`50 - preset_shown`) is allocated to dynamic & MCP tools with
///      `total_calls > 0`, ranked by `0.5 * (recent / max_recent) + 0.5 * (ln(1 + total) / max_ln_total)`.
///   3. Each non-preset namespace expands at most `5` tools (`MAX = 5`) and at least `0` tools
///      (`MIN = 0`, showing only namespace docstring and definition file path when uncalled).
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

    let mut remaining = PTC_ALL_MAX_TOOLS;

    // 1. Expand pre-registered (`preset`) tools first without call-count gating.
    for (idx, spec) in specs.iter().enumerate() {
        if remaining == 0 {
            break;
        }
        if spec.preset {
            by_ns
                .entry(spec.effective_namespace().to_string())
                .or_default()
                .push(idx);
            remaining -= 1;
        }
    }

    if remaining == 0 {
        return by_ns;
    }

    // 2. Score dynamic & MCP tools that have been called (`total_calls > 0`) by recency + history.
    struct Candidate {
        idx: usize,
        recent: f64,
        hist_ln: f64,
        score: f64,
        last_seq: u64,
        total_calls: u64,
    }

    let mut candidates = Vec::new();
    let mut max_recent = 0.0_f64;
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
        let recent = usage.decayed_recent(&key);
        let hist_ln = (1.0 + entry.total_calls as f64).ln();
        max_recent = max_recent.max(recent);
        max_hist_ln = max_hist_ln.max(hist_ln);
        candidates.push(Candidate {
            idx,
            recent,
            hist_ln,
            score: 0.0,
            last_seq: entry.last_seq,
            total_calls: entry.total_calls,
        });
    }

    for c in &mut candidates {
        let r_norm = if max_recent > 1e-12 {
            c.recent / max_recent
        } else {
            0.0
        };
        let h_norm = if max_hist_ln > 1e-12 {
            c.hist_ln / max_hist_ln
        } else {
            0.0
        };
        c.score = 0.5 * r_norm + 0.5 * h_norm;
    }

    candidates.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.last_seq.cmp(&a.last_seq))
            .then_with(|| b.total_calls.cmp(&a.total_calls))
            .then_with(|| a.idx.cmp(&b.idx))
    });

    let mut dynamic_counts_per_ns: BTreeMap<String, usize> = BTreeMap::new();
    for c in candidates {
        if remaining == 0 {
            break;
        }
        let ns = specs[c.idx].effective_namespace().to_string();
        let count = dynamic_counts_per_ns.entry(ns.clone()).or_insert(0);
        if *count >= PTC_ALL_MAX_TOOLS_PER_NAMESPACE {
            continue;
        }
        *count += 1;
        remaining -= 1;
        by_ns.entry(ns).or_default().push(c.idx);
    }

    by_ns
}
