//! Session-level structured audit events and hot-swappable audit sink.

use std::sync::{Arc, RwLock};

use nanocell_engine::EngineAuditEvent;
use nanocell_vfs::FsAuditEvent;
use serde::{Deserialize, Serialize};

/// Structured audit event emitted across filesystem policy, execution, mounts, tools, and network.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum SessionAuditEvent {
    #[serde(rename = "fs.denied", rename_all = "camelCase")]
    FsDenied {
        ts: i64,
        path: String,
        op: String,
        reason: String,
    },
    #[serde(rename = "exec.start", rename_all = "camelCase")]
    ExecStart {
        ts: i64,
        runtime: String,
        cwd: String,
    },
    #[serde(rename = "exec.end", rename_all = "camelCase")]
    ExecEnd {
        ts: i64,
        runtime: String,
        exit_code: i32,
        duration_ms: f64,
    },
    #[serde(rename = "exec.timeout", rename_all = "camelCase")]
    ExecTimeout {
        ts: i64,
        runtime: String,
        timeout_ms: u64,
        duration_ms: f64,
    },
    #[serde(rename = "exec.abort", rename_all = "camelCase")]
    ExecAbort {
        ts: i64,
        runtime: String,
        duration_ms: f64,
    },
    #[serde(rename = "tool.call", rename_all = "camelCase")]
    ToolCall {
        ts: i64,
        command: String,
        args: Vec<String>,
        exit_code: i32,
        duration_ms: f64,
    },
    #[serde(rename = "ptc.call", rename_all = "camelCase")]
    PtcCall {
        ts: i64,
        tool: String,
        ok: bool,
        duration_ms: f64,
    },
    #[serde(rename = "mount.mounted", rename_all = "camelCase")]
    MountMounted {
        ts: i64,
        mount_kind: String,
        guest_path: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        host_dir: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        mode: Option<String>,
    },
    #[serde(rename = "mount.unmounted", rename_all = "camelCase")]
    MountUnmounted { ts: i64, guest_path: String },
    #[serde(rename = "network.blocked", rename_all = "camelCase")]
    NetworkBlocked {
        ts: i64,
        runtime: String,
        count: usize,
        targets: Vec<String>,
    },
}

/// Callback receiving session audit events synchronously on the emitting thread.
pub type SessionAuditSink = Arc<dyn Fn(SessionAuditEvent) + Send + Sync>;

/// Hot-swappable shared audit sink wrapper so existing `PolicyVfs` and device checkers observe
/// runtime audit handler installations and removals immediately.
#[derive(Clone, Default)]
pub struct SharedAuditSink {
    inner: Arc<RwLock<Option<SessionAuditSink>>>,
}

impl SharedAuditSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&self, sink: Option<SessionAuditSink>) {
        if let Ok(mut guard) = self.inner.write() {
            *guard = sink;
        }
    }

    pub fn emit(&self, event: SessionAuditEvent) {
        let cb = self.inner.read().ok().and_then(|g| g.clone());
        if let Some(sink) = cb {
            sink(event);
        }
    }

    /// Build a `nanocell_vfs::AuditCallback` forwarding `FsAuditEvent`s into this shared sink.
    pub fn vfs_callback(&self) -> nanocell_vfs::AuditCallback {
        let shared = self.clone();
        Arc::new(move |ev: FsAuditEvent| {
            shared.emit(SessionAuditEvent::FsDenied {
                ts: ev.ts,
                path: ev.path,
                op: ev.op,
                reason: ev.reason,
            });
        })
    }

    /// Build an `EngineAuditSink` forwarding low-level engine execution events.
    pub fn engine_callback(
        &self,
        runtime: String,
        timeout_ms: Option<u64>,
    ) -> nanocell_engine::EngineAuditSink {
        let shared = self.clone();
        Arc::new(move |ev: EngineAuditEvent| {
            if ev.timed_out {
                shared.emit(SessionAuditEvent::ExecTimeout {
                    ts: ev.ts,
                    runtime: runtime.clone(),
                    timeout_ms: timeout_ms.unwrap_or(0),
                    duration_ms: ev.duration_ms,
                });
            } else if ev.kind == "exec.abort" {
                shared.emit(SessionAuditEvent::ExecAbort {
                    ts: ev.ts,
                    runtime: runtime.clone(),
                    duration_ms: ev.duration_ms,
                });
            } else {
                shared.emit(SessionAuditEvent::ExecEnd {
                    ts: ev.ts,
                    runtime: runtime.clone(),
                    exit_code: ev.exit_code.unwrap_or(0),
                    duration_ms: ev.duration_ms,
                });
            }
        })
    }
}
