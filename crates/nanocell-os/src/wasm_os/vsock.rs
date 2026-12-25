//! Host virtio-vsock packet multiplexer (`wasm_driver_vsock_*`) and blocking stream API
//! shared by `kwtty` (port 1022), `9P2000.L` VFS mounts (port 564), and `kwbox cmd` host
//! commands (port 1020).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::wasm_os::sync_util::{
    FrameQueue, WorkerPermit, Workers, condvar_wait, condvar_wait_timeout, lock_or_recover,
};

pub(crate) const VSOCK_HOST_CID: u64 = 2;
pub(crate) const VSOCK_GUEST_CID: u64 = 3;
pub(crate) const VSOCK_HEADER_SIZE: usize = 44;

const FIRST_HOST_PORT: u32 = 49152;
const DEFAULT_BUF_ALLOC: u32 = 1_048_576;
const MAX_TOTAL_CONNS: usize = 128;
const MAX_GUEST_CONNS: usize = 64;
const MAX_TOTAL_HANDLERS: usize = 32;
const MAX_CTRL_FRAMES: usize = 4096;
const CLOSING_CONN_TTL: Duration = Duration::from_secs(5);

const TYPE_STREAM: u16 = 1;

const OP_REQUEST: u16 = 1;
const OP_RESPONSE: u16 = 2;
const OP_RST: u16 = 3;
const OP_SHUTDOWN: u16 = 4;
const OP_RW: u16 = 5;
const OP_CREDIT_UPDATE: u16 = 6;
const OP_CREDIT_REQUEST: u16 = 7;

const SHUTDOWN_RCV: u32 = 1;
const SHUTDOWN_SEND: u32 = 2;

#[derive(Debug, Clone, Copy)]
pub(crate) struct VsockHeader {
    pub src_cid: u64,
    pub dst_cid: u64,
    pub src_port: u32,
    pub dst_port: u32,
    pub len: u32,
    pub pkt_type: u16,
    pub op: u16,
    pub flags: u32,
    pub buf_alloc: u32,
    pub fwd_cnt: u32,
}

impl VsockHeader {
    pub(crate) fn decode(pkt: &[u8]) -> Option<Self> {
        if pkt.len() < VSOCK_HEADER_SIZE {
            return None;
        }
        Some(Self {
            src_cid: u64::from_le_bytes(pkt[0..8].try_into().ok()?),
            dst_cid: u64::from_le_bytes(pkt[8..16].try_into().ok()?),
            src_port: u32::from_le_bytes(pkt[16..20].try_into().ok()?),
            dst_port: u32::from_le_bytes(pkt[20..24].try_into().ok()?),
            len: u32::from_le_bytes(pkt[24..28].try_into().ok()?),
            pkt_type: u16::from_le_bytes(pkt[28..30].try_into().ok()?),
            op: u16::from_le_bytes(pkt[30..32].try_into().ok()?),
            flags: u32::from_le_bytes(pkt[32..36].try_into().ok()?),
            buf_alloc: u32::from_le_bytes(pkt[36..40].try_into().ok()?),
            fwd_cnt: u32::from_le_bytes(pkt[40..44].try_into().ok()?),
        })
    }

    pub(crate) fn encode(&self, payload: &[u8]) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(VSOCK_HEADER_SIZE + payload.len());
        self.encode_into(&mut pkt, payload);
        pkt
    }

    pub(crate) fn encode_into(&self, pkt: &mut Vec<u8>, payload: &[u8]) {
        pkt.clear();
        pkt.reserve(VSOCK_HEADER_SIZE + payload.len());
        pkt.extend_from_slice(&self.src_cid.to_le_bytes());
        pkt.extend_from_slice(&self.dst_cid.to_le_bytes());
        pkt.extend_from_slice(&self.src_port.to_le_bytes());
        pkt.extend_from_slice(&self.dst_port.to_le_bytes());
        pkt.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        pkt.extend_from_slice(&self.pkt_type.to_le_bytes());
        pkt.extend_from_slice(&self.op.to_le_bytes());
        pkt.extend_from_slice(&self.flags.to_le_bytes());
        pkt.extend_from_slice(&self.buf_alloc.to_le_bytes());
        pkt.extend_from_slice(&self.fwd_cnt.to_le_bytes());
        pkt.extend_from_slice(payload);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnState {
    Connecting,
    Established,
    Closing,
    Closed,
}

struct ConnInner {
    state: ConnState,
    closed_at: Option<Instant>,
    rx_buf: VecDeque<u8>,
    rx_cnt: u32,
    fwd_cnt: u32,
    sent_fwd: u32,
    peer_buf_alloc: u32,
    peer_fwd_cnt: u32,
    tx_cnt: u32,
    peer_shut_send: bool,
    peer_shut_rcv: bool,
    shut_sent: u32,
    error: Option<io::ErrorKind>,
    waiters: u32,
}

/// Result returned by [`InlineVsockHandler::on_data`] after consuming guest-to-host bytes.
pub(crate) enum InlineAction {
    /// Keep the connection open.
    Continue,
    /// Gracefully close the connection after flushing any queued replies.
    Close,
    /// Immediately reset the connection (`OP_RST`).
    #[allow(dead_code)]
    Reset,
}

/// Synchronous, non-blocking connection handler executed inline on the vCPU thread inside
/// [`VsockHost::driver_send_from_guest`], eliminating cross-thread OS wakeups for pure-host
/// services like `9P2000.L`.
pub(crate) trait InlineVsockHandler: Send {
    /// Consume newly arrived guest payload bytes, appending any reply bytes to `out_reply`.
    fn on_data(&mut self, payload: &[u8], out_reply: &mut Vec<u8>) -> InlineAction;
    /// Called once when the connection is closed, reset, or the [`VsockHost`] shuts down.
    fn on_close(&mut self);
}

struct InlineConnState {
    handler: Box<dyn InlineVsockHandler>,
    pending_tx: VecDeque<u8>,
    reply_scratch: Vec<u8>,
    rx_pkt_scratch: Vec<u8>,
    close_after_drain: bool,
    credit_req_pending: bool,
    _port_permit: WorkerPermit,
    _global_permit: WorkerPermit,
}

struct ConnHandle {
    local_port: u32,
    remote_port: u32,
    guest_initiated: bool,
    tx_lock: Mutex<()>,
    inner: Mutex<ConnInner>,
    cv: Condvar,
    inline: Option<Mutex<Option<InlineConnState>>>,
}

impl ConnHandle {
    fn new(local_port: u32, remote_port: u32, state: ConnState, guest_initiated: bool) -> Self {
        Self::with_inline(local_port, remote_port, state, guest_initiated, None)
    }

    fn with_inline(
        local_port: u32,
        remote_port: u32,
        state: ConnState,
        guest_initiated: bool,
        inline: Option<InlineConnState>,
    ) -> Self {
        Self {
            local_port,
            remote_port,
            guest_initiated,
            tx_lock: Mutex::new(()),
            inner: Mutex::new(ConnInner {
                state,
                closed_at: None,
                rx_buf: VecDeque::new(),
                rx_cnt: 0,
                fwd_cnt: 0,
                sent_fwd: 0,
                peer_buf_alloc: 0,
                peer_fwd_cnt: 0,
                tx_cnt: 0,
                peer_shut_send: false,
                peer_shut_rcv: false,
                shut_sent: 0,
                error: None,
                waiters: 0,
            }),
            cv: Condvar::new(),
            inline: inline.map(|s| Mutex::new(Some(s))),
        }
    }

    fn close_inline(&self) {
        if let Some(ref m) = self.inline
            && let Some(mut ist) = lock_or_recover(m).take()
        {
            ist.handler.on_close();
        }
    }

    #[inline]
    fn notify_waiters(&self, c: &ConnInner) {
        if c.waiters == 1 {
            self.cv.notify_one();
        } else if c.waiters > 1 {
            self.cv.notify_all();
        }
    }

    #[inline]
    fn wait<'a>(&self, mut guard: MutexGuard<'a, ConnInner>) -> MutexGuard<'a, ConnInner> {
        guard.waiters += 1;
        let mut guard = condvar_wait(&self.cv, guard);
        guard.waiters -= 1;
        guard
    }

    #[inline]
    fn wait_timeout<'a>(
        &self,
        mut guard: MutexGuard<'a, ConnInner>,
        wait: Duration,
    ) -> MutexGuard<'a, ConnInner> {
        guard.waiters += 1;
        let (mut guard, _) = condvar_wait_timeout(&self.cv, guard, wait);
        guard.waiters -= 1;
        guard
    }

    fn peer_credit(c: &ConnInner) -> u32 {
        c.peer_buf_alloc
            .saturating_sub(c.tx_cnt.wrapping_sub(c.peer_fwd_cnt))
    }
}

type RaiseIrqFn = Arc<dyn Fn() + Send + Sync>;
type ListenerHandler = Arc<dyn Fn(VsockStream) + Send + Sync>;
type InlineListenerFactory = Arc<dyn Fn() -> Option<Box<dyn InlineVsockHandler>> + Send + Sync>;

#[derive(Clone)]
struct ListenerEntry {
    handler: ListenerHandler,
    workers: Arc<Workers>,
    max_conns: usize,
}

#[derive(Clone)]
struct InlineListenerEntry {
    factory: InlineListenerFactory,
    workers: Arc<Workers>,
    max_conns: usize,
}

struct HostState {
    max_payload: usize,
    rx_max: u32,
    probed: bool,
    closed: bool,
    next_port: u32,
    /// Packet already peeked by `driver_rx_len()` and pinned for the matching
    /// `driver_recv_into()` call so concurrent `ctrl_to_guest` arrivals cannot
    /// change the packet length between `wasm_driver_vsock_rx_len` and `recv`.
    staged_rx: Option<Vec<u8>>,
    ctrl_to_guest: VecDeque<Vec<u8>>,
    to_guest: FrameQueue,
    tx_waiters: u32,
    conns: HashMap<(u32, u32), Arc<ConnHandle>>,
    listeners: HashMap<u32, ListenerEntry>,
    inline_listeners: HashMap<u32, InlineListenerEntry>,
    inline_tx_backlog: Vec<Arc<ConnHandle>>,
    /// Recycled packet buffers (avoiding per-RPC `malloc`/`free` on hot inline 9P replies).
    pkt_pool: Vec<Vec<u8>>,
}

/// Host-side virtio-vsock multiplexer bridged to `wasm_driver_vsock_*`.
pub(crate) struct VsockHost {
    guest_cid: AtomicU64,
    max_payload: AtomicUsize,
    /// Lock-free mirror of the front queued packet length for `driver_rx_len()`.
    next_rx_len: AtomicI32,
    state: Mutex<HostState>,
    tx_cv: Condvar,
    handlers: Arc<Workers>,
    raise_irq: RaiseIrqFn,
}

impl VsockHost {
    pub(crate) fn new(raise_irq: RaiseIrqFn) -> Arc<Self> {
        Arc::new(Self {
            guest_cid: AtomicU64::new(VSOCK_GUEST_CID),
            max_payload: AtomicUsize::new(16_384),
            next_rx_len: AtomicI32::new(0),
            handlers: Arc::default(),
            state: Mutex::new(HostState {
                max_payload: 16_384,
                rx_max: (16_384 + VSOCK_HEADER_SIZE) as u32,
                probed: false,
                closed: false,
                next_port: FIRST_HOST_PORT,
                staged_rx: None,
                ctrl_to_guest: VecDeque::new(),
                to_guest: FrameQueue::default(),
                tx_waiters: 0,
                conns: HashMap::new(),
                listeners: HashMap::new(),
                inline_listeners: HashMap::new(),
                inline_tx_backlog: Vec::new(),
                pkt_pool: Vec::with_capacity(8),
            }),
            tx_cv: Condvar::new(),
            raise_irq,
        })
    }

    #[inline]
    fn sync_rx_len(&self, st: &HostState) {
        let len = st
            .staged_rx
            .as_ref()
            .or_else(|| st.ctrl_to_guest.front())
            .or_else(|| st.to_guest.front())
            .map(|p| p.len() as i32)
            .unwrap_or(0);
        self.next_rx_len.store(len, Ordering::Release);
    }

    #[inline]
    fn recycle_pkt(pool: &mut Vec<Vec<u8>>, mut pkt: Vec<u8>) {
        if pool.len() < 16 && pkt.capacity() <= 72 * 1024 {
            pkt.clear();
            pool.push(pkt);
        }
    }

    pub(crate) fn driver_init(&self, guest_cid: u32, rx_max: u32) -> i32 {
        let mut st = lock_or_recover(&self.state);
        if !st.probed && u64::from(guest_cid) >= VSOCK_GUEST_CID {
            self.guest_cid
                .store(u64::from(guest_cid), Ordering::Release);
        }
        st.probed = true;
        st.rx_max = rx_max;
        if (rx_max as usize) > VSOCK_HEADER_SIZE {
            let max_payload = ((rx_max as usize) - VSOCK_HEADER_SIZE).min(65_536);
            st.max_payload = max_payload;
            self.max_payload.store(max_payload, Ordering::Release);
        }
        0
    }

    #[allow(dead_code)]
    pub(crate) fn snapshot_state(&self) -> (u32, u32) {
        let st = lock_or_recover(&self.state);
        (self.guest_cid.load(Ordering::Acquire) as u32, st.rx_max)
    }

    #[allow(dead_code)]
    pub(crate) fn restore_state(&self, guest_cid: u32, rx_max: u32) {
        let mut st = lock_or_recover(&self.state);
        if u64::from(guest_cid) >= VSOCK_GUEST_CID {
            self.guest_cid
                .store(u64::from(guest_cid), Ordering::Release);
        }
        st.probed = true;
        st.rx_max = rx_max;
        if (rx_max as usize) > VSOCK_HEADER_SIZE {
            let max_payload = ((rx_max as usize) - VSOCK_HEADER_SIZE).min(65_536);
            st.max_payload = max_payload;
            self.max_payload.store(max_payload, Ordering::Release);
        }
    }

    pub(crate) fn has_inflight_for_snapshot(&self) -> bool {
        let st = lock_or_recover(&self.state);
        if st.staged_rx.is_some()
            || !st.ctrl_to_guest.is_empty()
            || st.to_guest.front().is_some()
            || !st.inline_tx_backlog.is_empty()
        {
            return true;
        }
        st.conns.values().any(|conn| {
            matches!(
                lock_or_recover(&conn.inner).state,
                ConnState::Connecting | ConnState::Established
            )
        })
    }

    #[inline]
    pub(crate) fn driver_rx_len(&self) -> i32 {
        if self.next_rx_len.load(Ordering::Acquire) == 0 {
            return 0;
        }
        let mut st = lock_or_recover(&self.state);
        if let Some(ref staged) = st.staged_rx {
            return staged.len() as i32;
        }
        let pkt = if let Some(ctrl) = st.ctrl_to_guest.pop_front() {
            ctrl
        } else if let Some(data) = st.to_guest.pop_front() {
            if st.tx_waiters == 1 {
                self.tx_cv.notify_one();
            } else if st.tx_waiters > 1 {
                self.tx_cv.notify_all();
            }
            data
        } else {
            self.sync_rx_len(&st);
            return 0;
        };
        let len = pkt.len() as i32;
        st.staged_rx = Some(pkt);
        self.sync_rx_len(&st);
        len
    }

    #[cfg(test)]
    pub(crate) fn driver_recv(&self) -> Option<Vec<u8>> {
        let mut out = None;
        self.driver_recv_into(usize::MAX, |slice| {
            out = Some(slice.to_vec());
        });
        out
    }

    /// Pop the next host-to-guest packet, deliver its bytes directly via `write_pkt`, and
    /// recycle the backing `Vec<u8>` into `pkt_pool` (zero `malloc`/`free` on hot 9P replies).
    pub(crate) fn driver_recv_into(&self, max: usize, write_pkt: impl FnOnce(&[u8])) -> i32 {
        let (pkt, backlog) = {
            let mut st = lock_or_recover(&self.state);
            let mut pkt = if let Some(staged) = st.staged_rx.take() {
                staged
            } else if let Some(ctrl) = st.ctrl_to_guest.pop_front() {
                ctrl
            } else {
                let Some(data) = st.to_guest.pop_front() else {
                    self.sync_rx_len(&st);
                    return 0;
                };
                if st.tx_waiters == 1 {
                    self.tx_cv.notify_one();
                } else if st.tx_waiters > 1 {
                    self.tx_cv.notify_all();
                }
                data
            };
            self.sync_rx_len(&st);
            if pkt.len() >= VSOCK_HEADER_SIZE {
                let src_port = u32::from_le_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);
                let dst_port = u32::from_le_bytes([pkt[20], pkt[21], pkt[22], pkt[23]]);
                let op = u16::from_le_bytes([pkt[30], pkt[31]]);
                if matches!(op, OP_RW | OP_CREDIT_UPDATE | OP_RESPONSE | OP_SHUTDOWN)
                    && let Some(conn) = st.conns.get(&(src_port, dst_port))
                    && (conn.inline.is_none() || op != OP_RW)
                {
                    let mut c = lock_or_recover(&conn.inner);
                    let latest_fwd = c.fwd_cnt;
                    c.sent_fwd = latest_fwd;
                    pkt[40..44].copy_from_slice(&latest_fwd.to_le_bytes());
                }
            }
            let backlog = if !st.inline_tx_backlog.is_empty() {
                std::mem::take(&mut st.inline_tx_backlog)
            } else {
                Vec::new()
            };
            (pkt, backlog)
        };

        let full_len = pkt.len();
        let n = full_len.min(max);
        write_pkt(&pkt[..n]);

        {
            let mut st = lock_or_recover(&self.state);
            Self::recycle_pkt(&mut st.pkt_pool, pkt);
        }

        for conn in backlog {
            self.flush_inline_conn(&conn);
        }
        full_len as i32
    }

    #[cfg(test)]
    pub(crate) fn driver_send(self: &Arc<Self>, pkt: &[u8]) -> i32 {
        let Some(hdr_slice) = pkt.get(..VSOCK_HEADER_SIZE) else {
            return 0;
        };
        let Ok(hdr): Result<[u8; VSOCK_HEADER_SIZE], _> = hdr_slice.try_into() else {
            return 0;
        };
        let payload = &pkt[VSOCK_HEADER_SIZE..];
        self.driver_send_from_guest(&hdr, payload.len(), |dst| {
            dst.copy_from_slice(payload);
        })
    }

    /// Zero-copy guest-to-host packet ingress: decodes `hdr` and invokes `read_payload`
    /// directly into the destination connection's `rx_buf`, avoiding intermediate scratch buffers.
    pub(crate) fn driver_send_from_guest(
        self: &Arc<Self>,
        hdr: &[u8; VSOCK_HEADER_SIZE],
        payload_len: usize,
        read_payload: impl FnOnce(&mut [u8]),
    ) -> i32 {
        let Some(h) = VsockHeader::decode(hdr) else {
            return 0;
        };
        let expected_cid = self.guest_cid.load(Ordering::Acquire);
        if h.src_cid != expected_cid
            || h.dst_cid != VSOCK_HOST_CID
            || (h.len as usize) != payload_len
        {
            return 0;
        }
        if h.pkt_type != TYPE_STREAM {
            self.send_rst(h.src_cid, h.dst_port, h.src_port, h.pkt_type);
            return 0;
        }

        let key = (h.dst_port, h.src_port);
        let (existing, listener, inline_listener) = {
            let st = lock_or_recover(&self.state);
            match st.conns.get(&key).cloned() {
                Some(conn) => (Some(conn), None, None),
                None if h.op == OP_REQUEST => (
                    None,
                    st.listeners.get(&h.dst_port).cloned(),
                    st.inline_listeners.get(&h.dst_port).cloned(),
                ),
                None => (None, None, None),
            }
        };

        if let Some(conn) = existing {
            if h.op == OP_REQUEST {
                self.reset_conn(&conn);
            } else if conn.inline.is_some() {
                self.handle_inline_packet_with(&conn, h, payload_len, read_payload);
            } else {
                self.handle_conn_packet_with(&conn, h, payload_len, read_payload);
            }
            return 0;
        }

        if h.op != OP_REQUEST {
            if h.op != OP_RST {
                self.send_rst(h.src_cid, h.dst_port, h.src_port, h.pkt_type);
            }
            return 0;
        }

        if let Some(inline_listener) = inline_listener {
            let Some(port_permit) = inline_listener.workers.acquire(inline_listener.max_conns)
            else {
                self.send_rst(h.src_cid, h.dst_port, h.src_port, h.pkt_type);
                return 0;
            };
            let Some(permit) = self.handlers.acquire(MAX_TOTAL_HANDLERS) else {
                self.send_rst(h.src_cid, h.dst_port, h.src_port, h.pkt_type);
                return 0;
            };
            let Some(handler) = (inline_listener.factory)() else {
                self.send_rst(h.src_cid, h.dst_port, h.src_port, h.pkt_type);
                return 0;
            };
            let inline_state = InlineConnState {
                handler,
                pending_tx: VecDeque::new(),
                reply_scratch: Vec::with_capacity(8192),
                rx_pkt_scratch: Vec::new(),
                close_after_drain: false,
                credit_req_pending: false,
                _port_permit: port_permit,
                _global_permit: permit,
            };
            let conn = Arc::new(ConnHandle::with_inline(
                h.dst_port,
                h.src_port,
                ConnState::Established,
                true,
                Some(inline_state),
            ));
            {
                let mut c = lock_or_recover(&conn.inner);
                c.peer_buf_alloc = h.buf_alloc;
                c.peer_fwd_cnt = h.fwd_cnt;
            }
            {
                let mut st = lock_or_recover(&self.state);
                prune_stale_closing_conns(&mut st);
                let guest_conns = st.conns.values().filter(|c| c.guest_initiated).count();
                if st.closed
                    || st.conns.len() >= MAX_TOTAL_CONNS
                    || guest_conns >= MAX_GUEST_CONNS
                    || st.conns.contains_key(&key)
                {
                    drop(st);
                    conn.close_inline();
                    self.send_rst(h.src_cid, h.dst_port, h.src_port, h.pkt_type);
                    return 0;
                }
                st.conns.insert(key, Arc::clone(&conn));
            }
            let _ = self.send_conn_packet(&conn, OP_RESPONSE, 0, &[]);
            return 0;
        }

        let Some(listener) = listener else {
            self.send_rst(h.src_cid, h.dst_port, h.src_port, h.pkt_type);
            return 0;
        };

        let Some(port_permit) = listener.workers.acquire(listener.max_conns) else {
            self.send_rst(h.src_cid, h.dst_port, h.src_port, h.pkt_type);
            return 0;
        };
        let Some(permit) = self.handlers.acquire(MAX_TOTAL_HANDLERS) else {
            self.send_rst(h.src_cid, h.dst_port, h.src_port, h.pkt_type);
            return 0;
        };

        let conn = Arc::new(ConnHandle::new(
            h.dst_port,
            h.src_port,
            ConnState::Established,
            true,
        ));
        {
            let mut c = lock_or_recover(&conn.inner);
            c.peer_buf_alloc = h.buf_alloc;
            c.peer_fwd_cnt = h.fwd_cnt;
        }
        {
            let mut st = lock_or_recover(&self.state);
            prune_stale_closing_conns(&mut st);
            let guest_conns = st.conns.values().filter(|c| c.guest_initiated).count();
            if st.closed
                || st.conns.len() >= MAX_TOTAL_CONNS
                || guest_conns >= MAX_GUEST_CONNS
                || st.conns.contains_key(&key)
            {
                drop(st);
                self.send_rst(h.src_cid, h.dst_port, h.src_port, h.pkt_type);
                return 0;
            }
            st.conns.insert(key, Arc::clone(&conn));
        }
        if !self.send_conn_packet(&conn, OP_RESPONSE, 0, &[]) {
            return 0;
        }

        let stream = VsockStream::new(Arc::clone(self), Arc::clone(&conn));
        let handler = listener.handler;
        if std::thread::Builder::new()
            .name(format!("nanocell-vsock-{}", h.dst_port))
            .spawn(move || {
                let _permit = permit;
                let _port_permit = port_permit;
                handler(stream);
            })
            .is_err()
        {
            self.reset_conn(&conn);
        }
        0
    }

    pub(crate) fn listen_with_limit<F>(&self, port: u32, max_conns: usize, handler: F)
    where
        F: Fn(VsockStream) + Send + Sync + 'static,
    {
        lock_or_recover(&self.state).listeners.insert(
            port,
            ListenerEntry {
                handler: Arc::new(handler),
                workers: Arc::default(),
                max_conns: max_conns.clamp(1, MAX_TOTAL_HANDLERS),
            },
        );
    }

    /// Register a synchronous inline listener whose connections run directly inside
    /// `driver_send_from_guest` on the vCPU thread with zero OS thread handoffs.
    pub(crate) fn listen_inline_with_limit<F>(&self, port: u32, max_conns: usize, factory: F)
    where
        F: Fn() -> Option<Box<dyn InlineVsockHandler>> + Send + Sync + 'static,
    {
        lock_or_recover(&self.state).inline_listeners.insert(
            port,
            InlineListenerEntry {
                factory: Arc::new(factory),
                workers: Arc::default(),
                max_conns: max_conns.clamp(1, MAX_TOTAL_HANDLERS),
            },
        );
    }

    #[allow(dead_code)]
    pub(crate) fn connect(
        self: &Arc<Self>,
        remote_port: u32,
        timeout: Duration,
    ) -> io::Result<VsockStream> {
        self.connect_interruptible(remote_port, timeout, None)
    }

    pub(crate) fn connect_interruptible(
        self: &Arc<Self>,
        remote_port: u32,
        timeout: Duration,
        abort_flag: Option<&Arc<AtomicBool>>,
    ) -> io::Result<VsockStream> {
        if abort_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                format!("vsock connect to port {remote_port} aborted"),
            ));
        }
        let conn = {
            let mut st = lock_or_recover(&self.state);
            prune_stale_closing_conns(&mut st);
            if st.closed {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "vsock closed",
                ));
            }
            if st.conns.len() >= MAX_TOTAL_CONNS {
                return Err(io::Error::other("vsock connection limit reached"));
            }
            let mut local = st.next_port;
            while st.listeners.contains_key(&local) || st.conns.contains_key(&(local, remote_port))
            {
                local = if local >= u32::MAX - 1 {
                    FIRST_HOST_PORT
                } else {
                    local + 1
                };
            }
            st.next_port = if local >= u32::MAX - 1 {
                FIRST_HOST_PORT
            } else {
                local + 1
            };
            let c = Arc::new(ConnHandle::new(
                local,
                remote_port,
                ConnState::Connecting,
                false,
            ));
            st.conns.insert((local, remote_port), Arc::clone(&c));
            c
        };

        self.send_conn_packet(&conn, OP_REQUEST, 0, &[]);

        let deadline = Instant::now() + timeout;
        let mut c = lock_or_recover(&conn.inner);
        while c.state == ConnState::Connecting {
            if abort_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
                drop(c);
                self.reset_conn(&conn);
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    format!("vsock connect to port {remote_port} aborted"),
                ));
            }
            let now = Instant::now();
            if now >= deadline {
                drop(c);
                self.reset_conn(&conn);
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("vsock connect to port {remote_port} timed out"),
                ));
            }
            let remaining = deadline - now;
            let wait = if abort_flag.is_some() {
                remaining.min(Duration::from_millis(50))
            } else {
                remaining
            };
            c = conn.wait_timeout(c, wait);
        }
        if c.state == ConnState::Established {
            drop(c);
            Ok(VsockStream::new(Arc::clone(self), conn))
        } else {
            let kind = c.error.unwrap_or(io::ErrorKind::ConnectionRefused);
            Err(io::Error::new(
                kind,
                format!("vsock connect to port {remote_port} refused"),
            ))
        }
    }

    pub(crate) fn shutdown(&self) {
        let conns: Vec<Arc<ConnHandle>> = {
            let mut st = lock_or_recover(&self.state);
            st.closed = true;
            st.staged_rx = None;
            st.ctrl_to_guest.clear();
            st.to_guest.clear();
            st.listeners.clear();
            st.inline_listeners.clear();
            st.inline_tx_backlog.clear();
            st.pkt_pool.clear();
            self.sync_rx_len(&st);
            let drained = st.conns.drain().map(|(_, c)| c).collect();
            if st.tx_waiters > 0 {
                self.tx_cv.notify_all();
            }
            drained
        };
        for conn in conns {
            conn.close_inline();
            let mut c = lock_or_recover(&conn.inner);
            c.state = ConnState::Closed;
            c.error.get_or_insert(io::ErrorKind::ConnectionAborted);
            conn.notify_waiters(&c);
        }
    }

    pub(crate) fn wait_handlers(&self, timeout: Duration) {
        self.handlers.wait_zero(timeout);
    }

    fn queue_ctrl_to_guest(&self, pkt: Vec<u8>) -> bool {
        {
            let mut st = lock_or_recover(&self.state);
            if st.closed || st.ctrl_to_guest.len() >= MAX_CTRL_FRAMES {
                return false;
            }
            st.ctrl_to_guest.push_back(pkt);
            self.sync_rx_len(&st);
        }
        (self.raise_irq)();
        true
    }

    fn queue_ordered_ctrl_to_guest(&self, pkt: Vec<u8>) -> bool {
        let queued = {
            let mut st = lock_or_recover(&self.state);
            if st.closed {
                false
            } else {
                let ok = st.to_guest.push_ordered_ctrl(pkt);
                if ok {
                    self.sync_rx_len(&st);
                }
                ok
            }
        };
        if queued {
            (self.raise_irq)();
        }
        queued
    }

    fn queue_data_to_guest_interruptible(
        &self,
        conn: &ConnHandle,
        fwd_cnt: u32,
        payload: &[u8],
        deadline: &mut Option<Instant>,
        timeout: Option<Duration>,
        stop: Option<&Arc<AtomicBool>>,
    ) -> io::Result<QueueOutcome> {
        let needed = VSOCK_HEADER_SIZE + payload.len();
        let mut st = lock_or_recover(&self.state);
        if !st.closed && st.to_guest.can_push(needed) {
            if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
                return Ok(QueueOutcome::Interrupted);
            }
            let mut pkt = st
                .pkt_pool
                .pop()
                .unwrap_or_else(|| Vec::with_capacity(needed));
            self.encode_conn_packet_into(&mut pkt, conn, OP_RW, 0, fwd_cnt, payload);
            let _ = st.to_guest.push(pkt);
            self.sync_rx_len(&st);
            drop(st);
            (self.raise_irq)();
            return Ok(QueueOutcome::Queued);
        }
        loop {
            if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
                return Ok(QueueOutcome::Interrupted);
            }
            if st.closed {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "vsock closed",
                ));
            }
            {
                let c = lock_or_recover(&conn.inner);
                if c.state != ConnState::Established {
                    return Err(io::Error::new(
                        c.error.unwrap_or(io::ErrorKind::BrokenPipe),
                        "vsock closed",
                    ));
                }
                if c.peer_shut_rcv {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "guest shut down receive side",
                    ));
                }
            }
            if st.to_guest.can_push(needed) {
                let mut pkt = st
                    .pkt_pool
                    .pop()
                    .unwrap_or_else(|| Vec::with_capacity(needed));
                self.encode_conn_packet_into(&mut pkt, conn, OP_RW, 0, fwd_cnt, payload);
                let _ = st.to_guest.push(pkt);
                self.sync_rx_len(&st);
                drop(st);
                (self.raise_irq)();
                return Ok(QueueOutcome::Queued);
            }
            if deadline.is_none()
                && let Some(d) = timeout
            {
                *deadline = Some(Instant::now() + d);
            }
            let remaining = match *deadline {
                Some(dl) => match dl.checked_duration_since(Instant::now()) {
                    Some(w) if !w.is_zero() => Some(w),
                    _ => return Ok(QueueOutcome::TimedOut),
                },
                None => None,
            };
            let wait = remaining
                .unwrap_or(Duration::from_millis(50))
                .min(Duration::from_millis(50));
            st.tx_waiters += 1;
            let (mut g, _) = condvar_wait_timeout(&self.tx_cv, st, wait);
            g.tx_waiters -= 1;
            st = g;
        }
    }

    fn send_rst(&self, dst_cid: u64, src_port: u32, dst_port: u32, pkt_type: u16) {
        let hdr = VsockHeader {
            src_cid: VSOCK_HOST_CID,
            dst_cid,
            src_port,
            dst_port,
            len: 0,
            pkt_type,
            op: OP_RST,
            flags: 0,
            buf_alloc: 0,
            fwd_cnt: 0,
        };
        self.queue_ctrl_to_guest(hdr.encode(&[]));
    }

    fn encode_conn_packet_into(
        &self,
        pkt: &mut Vec<u8>,
        conn: &ConnHandle,
        op: u16,
        flags: u32,
        fwd_cnt: u32,
        payload: &[u8],
    ) {
        let guest_cid = self.guest_cid.load(Ordering::Acquire);
        let hdr = VsockHeader {
            src_cid: VSOCK_HOST_CID,
            dst_cid: guest_cid,
            src_port: conn.local_port,
            dst_port: conn.remote_port,
            len: payload.len() as u32,
            pkt_type: TYPE_STREAM,
            op,
            flags,
            buf_alloc: DEFAULT_BUF_ALLOC,
            fwd_cnt,
        };
        hdr.encode_into(pkt, payload);
    }

    fn encode_conn_packet_with_fwd(
        &self,
        conn: &ConnHandle,
        op: u16,
        flags: u32,
        fwd_cnt: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(VSOCK_HEADER_SIZE + payload.len());
        self.encode_conn_packet_into(&mut pkt, conn, op, flags, fwd_cnt, payload);
        pkt
    }

    fn encode_conn_packet(&self, conn: &ConnHandle, op: u16, flags: u32, payload: &[u8]) -> Vec<u8> {
        let fwd_cnt = lock_or_recover(&conn.inner).fwd_cnt;
        self.encode_conn_packet_with_fwd(conn, op, flags, fwd_cnt, payload)
    }

    fn send_conn_packet(&self, conn: &ConnHandle, op: u16, flags: u32, payload: &[u8]) -> bool {
        let pkt = self.encode_conn_packet(conn, op, flags, payload);
        // `OP_SHUTDOWN` and `OP_CREDIT_REQUEST` must never overtake earlier `OP_RW`
        // payloads already sitting in `to_guest`.
        let queued = if matches!(op, OP_SHUTDOWN | OP_CREDIT_REQUEST) {
            self.queue_ordered_ctrl_to_guest(pkt)
        } else {
            self.queue_ctrl_to_guest(pkt)
        };
        if !queued && op != OP_RST {
            self.reset_conn(conn);
        }
        queued
    }

    fn forget(&self, conn: &ConnHandle) {
        let mut st = lock_or_recover(&self.state);
        let key = (conn.local_port, conn.remote_port);
        if let Some(cur) = st.conns.get(&key)
            && std::ptr::eq(Arc::as_ptr(cur), conn as *const ConnHandle)
        {
            st.conns.remove(&key);
        }
    }

    fn reset_conn(&self, conn: &ConnHandle) {
        let was_open = {
            let mut c = lock_or_recover(&conn.inner);
            if c.state == ConnState::Closed {
                false
            } else {
                c.state = ConnState::Closed;
                c.error.get_or_insert(io::ErrorKind::ConnectionReset);
                conn.notify_waiters(&c);
                true
            }
        };
        conn.close_inline();
        if was_open {
            self.forget(conn);
            self.tx_cv.notify_all();
            self.send_conn_packet(conn, OP_RST, 0, &[]);
        }
    }

    fn close_inline_graceful(&self, conn: &ConnHandle) {
        let send_shut = {
            let mut c = lock_or_recover(&conn.inner);
            if matches!(c.state, ConnState::Closing | ConnState::Closed) {
                false
            } else {
                c.shut_sent = SHUTDOWN_RCV | SHUTDOWN_SEND;
                c.state = ConnState::Closing;
                c.closed_at = Some(Instant::now());
                true
            }
        };
        if send_shut {
            let _ = self.send_conn_packet(conn, OP_SHUTDOWN, SHUTDOWN_RCV | SHUTDOWN_SEND, &[]);
        }
    }

    /// Push buffered reply bytes from an inline connection into `to_guest` without blocking.
    /// Lock ordering: caller already holds `conn.inline`; this acquires `conn.inner` and
    /// `self.state` separately (never nested in reverse).
    fn flush_inline_state(
        &self,
        conn: &Arc<ConnHandle>,
        ist: &mut InlineConnState,
    ) -> (bool, bool) {
        let max_payload = self.max_payload.load(Ordering::Relaxed);
        let mut pushed_any = false;
        let mut need_credit_req = false;
        let mut queue_full = false;

        // Fast path: `pending_tx` is empty and new reply bytes are in `reply_scratch` (99.9% of RPCs).
        if ist.pending_tx.is_empty() && !ist.reply_scratch.is_empty() {
            let mut pos = 0usize;
            let total = ist.reply_scratch.len();
            while pos < total {
                let (chunk_len, fwd_cnt) = {
                    let mut c = lock_or_recover(&conn.inner);
                    if c.state != ConnState::Established || c.peer_shut_rcv {
                        ist.reply_scratch.clear();
                        return (pushed_any, true);
                    }
                    let credit = ConnHandle::peer_credit(&c) as usize;
                    if credit == 0 {
                        need_credit_req = true;
                        break;
                    }
                    let n = credit.min(max_payload).min(total - pos);
                    c.tx_cnt = c.tx_cnt.wrapping_add(n as u32);
                    let latest_fwd = c.fwd_cnt;
                    c.sent_fwd = latest_fwd;
                    (n, latest_fwd)
                };
                let queued = {
                    let mut st = lock_or_recover(&self.state);
                    if st.closed {
                        ist.reply_scratch.clear();
                        return (pushed_any, true);
                    }
                    let needed = VSOCK_HEADER_SIZE + chunk_len;
                    if st.to_guest.can_push(needed) {
                        let mut pkt = st
                            .pkt_pool
                            .pop()
                            .unwrap_or_else(|| Vec::with_capacity(needed));
                        self.encode_conn_packet_into(
                            &mut pkt,
                            conn,
                            OP_RW,
                            0,
                            fwd_cnt,
                            &ist.reply_scratch[pos..pos + chunk_len],
                        );
                        let _ = st.to_guest.push(pkt);
                        self.sync_rx_len(&st);
                        true
                    } else {
                        if !st.inline_tx_backlog.iter().any(|x| Arc::ptr_eq(x, conn)) {
                            st.inline_tx_backlog.push(Arc::clone(conn));
                        }
                        false
                    }
                };
                if queued {
                    pushed_any = true;
                    pos += chunk_len;
                } else {
                    let mut c = lock_or_recover(&conn.inner);
                    c.tx_cnt = c.tx_cnt.wrapping_sub(chunk_len as u32);
                    queue_full = true;
                    break;
                }
            }
            if pos < total {
                ist.pending_tx.extend(&ist.reply_scratch[pos..]);
            }
            ist.reply_scratch.clear();
        } else {
            if !ist.reply_scratch.is_empty() {
                ist.pending_tx.extend(&ist.reply_scratch);
                ist.reply_scratch.clear();
            }
            while !ist.pending_tx.is_empty() {
                let (chunk_len, fwd_cnt) = {
                    let mut c = lock_or_recover(&conn.inner);
                    if c.state != ConnState::Established || c.peer_shut_rcv {
                        ist.pending_tx.clear();
                        return (pushed_any, true);
                    }
                    let credit = ConnHandle::peer_credit(&c) as usize;
                    if credit == 0 {
                        need_credit_req = true;
                        break;
                    }
                    let n = credit.min(max_payload).min(ist.pending_tx.len());
                    c.tx_cnt = c.tx_cnt.wrapping_add(n as u32);
                    let latest_fwd = c.fwd_cnt;
                    c.sent_fwd = latest_fwd;
                    (n, latest_fwd)
                };
                let queued = {
                    let mut st = lock_or_recover(&self.state);
                    if st.closed {
                        ist.pending_tx.clear();
                        return (pushed_any, true);
                    }
                    let needed = VSOCK_HEADER_SIZE + chunk_len;
                    if st.to_guest.can_push(needed) {
                        let mut pkt = st
                            .pkt_pool
                            .pop()
                            .unwrap_or_else(|| Vec::with_capacity(needed));
                        let (front, back) = ist.pending_tx.as_slices();
                        if front.len() >= chunk_len {
                            self.encode_conn_packet_into(
                                &mut pkt,
                                conn,
                                OP_RW,
                                0,
                                fwd_cnt,
                                &front[..chunk_len],
                            );
                        } else {
                            self.encode_conn_packet_into(&mut pkt, conn, OP_RW, 0, fwd_cnt, &[]);
                            pkt[24..28].copy_from_slice(&(chunk_len as u32).to_le_bytes());
                            pkt.extend_from_slice(front);
                            pkt.extend_from_slice(&back[..chunk_len - front.len()]);
                        }
                        let _ = st.to_guest.push(pkt);
                        self.sync_rx_len(&st);
                        true
                    } else {
                        if !st.inline_tx_backlog.iter().any(|x| Arc::ptr_eq(x, conn)) {
                            st.inline_tx_backlog.push(Arc::clone(conn));
                        }
                        false
                    }
                };
                if queued {
                    ist.pending_tx.drain(..chunk_len);
                    pushed_any = true;
                } else {
                    let mut c = lock_or_recover(&conn.inner);
                    c.tx_cnt = c.tx_cnt.wrapping_sub(chunk_len as u32);
                    queue_full = true;
                    break;
                }
            }
        }

        if pushed_any {
            ist.credit_req_pending = false;
            (self.raise_irq)();
        }
        if need_credit_req && !queue_full && !ist.credit_req_pending {
            ist.credit_req_pending = true;
            let _ = self.send_conn_packet(conn, OP_CREDIT_REQUEST, 0, &[]);
        }
        let done_close = ist.close_after_drain && ist.pending_tx.is_empty();
        (pushed_any, done_close)
    }

    fn flush_inline_conn(&self, conn: &Arc<ConnHandle>) {
        let Some(ref m) = conn.inline else {
            return;
        };
        let mut should_close = false;
        {
            let mut guard = lock_or_recover(m);
            if let Some(ref mut ist) = *guard {
                let (_, done_close) = self.flush_inline_state(conn, ist);
                if done_close {
                    if let Some(mut finished) = guard.take() {
                        finished.handler.on_close();
                    }
                    should_close = true;
                }
            }
        }
        if should_close {
            self.close_inline_graceful(conn);
        }
    }

    fn handle_inline_packet_with(
        &self,
        conn: &Arc<ConnHandle>,
        h: VsockHeader,
        payload_len: usize,
        read_payload: impl FnOnce(&mut [u8]),
    ) {
        let mut send_credit_update = false;
        let mut send_rst = false;
        let mut forget = false;
        let mut close_inline = false;
        let mut run_data = false;

        {
            let mut c = lock_or_recover(&conn.inner);
            c.peer_buf_alloc = h.buf_alloc;
            c.peer_fwd_cnt = h.fwd_cnt;

            if c.state == ConnState::Closing {
                match h.op {
                    OP_RST | OP_SHUTDOWN => {
                        c.state = ConnState::Closed;
                        forget = true;
                        close_inline = true;
                    }
                    _ => {}
                }
            } else {
                match h.op {
                    OP_RW => {
                        if c.state == ConnState::Established && payload_len > 0 {
                            c.rx_cnt = c.rx_cnt.wrapping_add(payload_len as u32);
                            c.fwd_cnt = c.fwd_cnt.wrapping_add(payload_len as u32);
                            run_data = true;
                        }
                    }
                    OP_SHUTDOWN => {
                        if (h.flags & SHUTDOWN_SEND) != 0 {
                            c.peer_shut_send = true;
                        }
                        if (h.flags & SHUTDOWN_RCV) != 0 {
                            c.peer_shut_rcv = true;
                        }
                        if c.peer_shut_send && c.peer_shut_rcv {
                            c.state = ConnState::Closed;
                            send_rst = true;
                            forget = true;
                            close_inline = true;
                        } else if c.peer_shut_send {
                            close_inline = true;
                        }
                    }
                    OP_RST => {
                        if !(c.peer_shut_send && (c.shut_sent & SHUTDOWN_SEND) != 0) {
                            c.error = Some(io::ErrorKind::ConnectionReset);
                        }
                        c.state = ConnState::Closed;
                        forget = true;
                        close_inline = true;
                    }
                    OP_CREDIT_REQUEST => {
                        send_credit_update = true;
                    }
                    OP_CREDIT_UPDATE => {}
                    _ => {
                        c.state = ConnState::Closed;
                        c.error = Some(io::ErrorKind::ConnectionReset);
                        send_rst = true;
                        forget = true;
                        close_inline = true;
                    }
                }
            }
        }

        if run_data {
            let mut do_reset = false;
            let mut do_graceful_close = false;
            let mut pushed_reply = false;

            if let Some(ref m) = conn.inline {
                let mut guard = lock_or_recover(m);
                if let Some(ref mut ist) = *guard {
                    ist.reply_scratch.clear();
                    let action = if payload_len <= 4096 {
                        let mut stack_buf = [0u8; 4096];
                        read_payload(&mut stack_buf[..payload_len]);
                        ist.handler
                            .on_data(&stack_buf[..payload_len], &mut ist.reply_scratch)
                    } else {
                        if ist.rx_pkt_scratch.len() < payload_len {
                            ist.rx_pkt_scratch.resize(payload_len, 0);
                        }
                        read_payload(&mut ist.rx_pkt_scratch[..payload_len]);
                        let act = ist.handler.on_data(
                            &ist.rx_pkt_scratch[..payload_len],
                            &mut ist.reply_scratch,
                        );
                        if ist.rx_pkt_scratch.capacity() > 256 * 1024 {
                            ist.rx_pkt_scratch.clear();
                            ist.rx_pkt_scratch.shrink_to(65_536);
                        }
                        act
                    };
                    match action {
                        InlineAction::Continue => {
                            let (pushed, done_close) = self.flush_inline_state(conn, ist);
                            pushed_reply = pushed;
                            if done_close {
                                if let Some(mut finished) = guard.take() {
                                    finished.handler.on_close();
                                }
                                do_graceful_close = true;
                            }
                        }
                        InlineAction::Close => {
                            ist.close_after_drain = true;
                            let (pushed, done_close) = self.flush_inline_state(conn, ist);
                            pushed_reply = pushed;
                            if done_close {
                                if let Some(mut finished) = guard.take() {
                                    finished.handler.on_close();
                                }
                                do_graceful_close = true;
                            }
                        }
                        InlineAction::Reset => {
                            if let Some(mut finished) = guard.take() {
                                finished.handler.on_close();
                            }
                            do_reset = true;
                        }
                    }
                }
            }

            if do_reset {
                self.reset_conn(conn);
                return;
            }
            if do_graceful_close {
                self.close_inline_graceful(conn);
                return;
            }
            // If a multi-packet 9P request (e.g. 128 KiB TWRITE) hasn't produced a reply yet,
            // make sure the guest receives credit updates so it can finish streaming the frame.
            if !pushed_reply {
                let need_update = {
                    let c = lock_or_recover(&conn.inner);
                    let freed = c.fwd_cnt.wrapping_sub(c.sent_fwd);
                    c.state == ConnState::Established && freed >= DEFAULT_BUF_ALLOC / 4
                };
                if need_update {
                    let _ = self.send_conn_packet(conn, OP_CREDIT_UPDATE, 0, &[]);
                }
            }
            return;
        }

        if h.op == OP_CREDIT_UPDATE && !close_inline {
            self.flush_inline_conn(conn);
        }

        if close_inline {
            conn.close_inline();
            if !forget && !send_rst {
                self.close_inline_graceful(conn);
            }
        }
        if forget {
            self.forget(conn);
        }
        if send_rst {
            self.send_conn_packet(conn, OP_RST, 0, &[]);
        } else if send_credit_update {
            self.send_conn_packet(conn, OP_CREDIT_UPDATE, 0, &[]);
        }
    }

    fn handle_conn_packet_with(
        &self,
        conn: &ConnHandle,
        h: VsockHeader,
        payload_len: usize,
        read_payload: impl FnOnce(&mut [u8]),
    ) {
        let mut send_credit_update = false;
        let mut send_rst = false;
        let mut forget = false;

        {
            let mut c = lock_or_recover(&conn.inner);
            c.peer_buf_alloc = h.buf_alloc;
            c.peer_fwd_cnt = h.fwd_cnt;

            if c.state == ConnState::Closing {
                match h.op {
                    OP_RST | OP_SHUTDOWN => {
                        c.state = ConnState::Closed;
                        forget = true;
                    }
                    _ => {}
                }
                conn.notify_waiters(&c);
            } else {
                match h.op {
                    OP_RESPONSE if c.state == ConnState::Connecting => {
                        c.state = ConnState::Established;
                    }
                    OP_RW => {
                        if c.state == ConnState::Established && payload_len > 0 {
                            if payload_len
                                > (DEFAULT_BUF_ALLOC as usize).saturating_sub(c.rx_buf.len())
                            {
                                drop(c);
                                self.reset_conn(conn);
                                return;
                            }
                            if c.rx_buf.is_empty() {
                                c.rx_buf.clear();
                            }
                            let old_len = c.rx_buf.len();
                            c.rx_buf.resize(old_len + payload_len, 0);
                            let (front, back) = c.rx_buf.as_mut_slices();
                            if back.is_empty() {
                                read_payload(&mut front[old_len..]);
                            } else if back.len() >= payload_len {
                                let start = back.len() - payload_len;
                                read_payload(&mut back[start..]);
                            } else {
                                let slice = c.rx_buf.make_contiguous();
                                read_payload(&mut slice[old_len..]);
                            }
                            c.rx_cnt = c.rx_cnt.wrapping_add(payload_len as u32);
                        }
                    }
                    OP_SHUTDOWN => {
                        if (h.flags & SHUTDOWN_SEND) != 0 {
                            c.peer_shut_send = true;
                        }
                        if (h.flags & SHUTDOWN_RCV) != 0 {
                            c.peer_shut_rcv = true;
                        }
                        if c.peer_shut_send && c.peer_shut_rcv {
                            c.state = ConnState::Closed;
                            send_rst = true;
                            forget = true;
                        }
                    }
                    OP_RST => {
                        if c.state == ConnState::Connecting {
                            c.error = Some(io::ErrorKind::ConnectionRefused);
                        } else if !(c.peer_shut_send && (c.shut_sent & SHUTDOWN_SEND) != 0) {
                            c.error = Some(io::ErrorKind::ConnectionReset);
                        }
                        c.state = ConnState::Closed;
                        forget = true;
                    }
                    OP_CREDIT_REQUEST => {
                        send_credit_update = true;
                    }
                    OP_CREDIT_UPDATE => {}
                    _ => {
                        c.state = ConnState::Closed;
                        c.error = Some(io::ErrorKind::ConnectionReset);
                        send_rst = true;
                        forget = true;
                    }
                }
                conn.notify_waiters(&c);
            }
        }

        if forget {
            self.forget(conn);
        }
        if send_rst {
            self.send_conn_packet(conn, OP_RST, 0, &[]);
        } else if send_credit_update {
            self.send_conn_packet(conn, OP_CREDIT_UPDATE, 0, &[]);
        }
    }
}

fn prune_stale_closing_conns(st: &mut HostState) {
    let now = Instant::now();
    st.conns.retain(|_, conn| {
        let c = lock_or_recover(&conn.inner);
        !(c.state == ConnState::Closing
            && c.closed_at
                .is_some_and(|t| now.saturating_duration_since(t) >= CLOSING_CONN_TTL))
    });
}

enum QueueOutcome {
    Queued,
    Interrupted,
    TimedOut,
}

/// Result of an interruptible write on [`VsockStream`], reporting exact queued progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteInterruptibleOutcome {
    Completed,
    Interrupted { written: usize },
    TimedOut { written: usize },
}

/// Blocking bidirectional stream over a guest-host virtio-vsock connection.
#[derive(Clone)]
pub(crate) struct VsockStream {
    lease: Arc<StreamLease>,
}

struct StreamLease {
    host: Arc<VsockHost>,
    conn: Arc<ConnHandle>,
}

impl Drop for StreamLease {
    fn drop(&mut self) {
        let is_closing = lock_or_recover(&self.conn.inner).state == ConnState::Closing;
        if !is_closing {
            self.host.reset_conn(&self.conn);
        }
    }
}

fn remaining_time(
    deadline: Option<Instant>,
    message: &'static str,
) -> io::Result<Option<Duration>> {
    let Some(deadline) = deadline else {
        return Ok(None);
    };
    deadline
        .checked_duration_since(Instant::now())
        .filter(|wait| !wait.is_zero())
        .map(Some)
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, message))
}

impl VsockStream {
    fn new(host: Arc<VsockHost>, conn: Arc<ConnHandle>) -> Self {
        Self {
            lease: Arc::new(StreamLease { host, conn }),
        }
    }

    pub(crate) fn read_chunk(&self, buf: &mut [u8], deadline: Option<Instant>) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let (n, need_credit_update) = {
            let mut c = lock_or_recover(&self.lease.conn.inner);
            loop {
                let remaining = remaining_time(deadline, "vsock read timed out")?;
                if !c.rx_buf.is_empty() {
                    let take = buf.len().min(c.rx_buf.len());
                    let (front, back) = c.rx_buf.as_slices();
                    let n1 = take.min(front.len());
                    buf[..n1].copy_from_slice(&front[..n1]);
                    if take > n1 {
                        buf[n1..take].copy_from_slice(&back[..take - n1]);
                    }
                    c.rx_buf.drain(..take);
                    c.fwd_cnt = c.fwd_cnt.wrapping_add(take as u32);
                    let in_flight = c.rx_cnt.wrapping_sub(c.sent_fwd);
                    let freed = c.fwd_cnt.wrapping_sub(c.sent_fwd);
                    let need_update = c.state == ConnState::Established
                        && (freed >= DEFAULT_BUF_ALLOC / 4
                            || (c.rx_buf.is_empty()
                                && DEFAULT_BUF_ALLOC.saturating_sub(in_flight)
                                    < DEFAULT_BUF_ALLOC / 2
                                && freed > 0));
                    break (take, need_update);
                }
                if c.peer_shut_send {
                    return Ok(0);
                }
                if matches!(c.state, ConnState::Closing | ConnState::Closed) {
                    if let Some(kind) = c.error {
                        return Err(io::Error::new(kind, "vsock connection closed"));
                    }
                    return Ok(0);
                }
                if let Some(wait) = remaining {
                    c = self.lease.conn.wait_timeout(c, wait);
                } else {
                    c = self.lease.conn.wait(c);
                }
            }
        };

        if need_credit_update {
            self.lease
                .host
                .send_conn_packet(&self.lease.conn, OP_CREDIT_UPDATE, 0, &[]);
        }
        Ok(n)
    }

    #[allow(dead_code)]
    pub(crate) fn read_exact_deadline(
        &self,
        mut buf: &mut [u8],
        deadline: Option<Instant>,
    ) -> io::Result<()> {
        while !buf.is_empty() {
            let n = self.read_chunk(buf, deadline)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "vsock unexpected EOF",
                ));
            }
            buf = &mut buf[n..];
        }
        Ok(())
    }

    /// Read a complete length-prefixed 9P2000.L frame (`[size: u32 LE][type][tag][body...]`)
    /// under a single `conn.inner` lock whenever the full frame is already buffered.
    #[allow(dead_code)]
    pub(crate) fn read_frame_9p(
        &self,
        buf: &mut Vec<u8>,
        max_size: usize,
        timeout: Option<Duration>,
    ) -> io::Result<usize> {
        const P9_HDR_LEN: usize = 7;
        let header_deadline = timeout.map(|d| Instant::now() + d);
        let mut body_deadline = header_deadline;
        let mut frame_size: Option<usize> = None;
        let mut filled = 0usize;
        let mut need_credit_update = false;

        let result = {
            let mut c = lock_or_recover(&self.lease.conn.inner);
            loop {
                if frame_size.is_none() && c.rx_buf.len() >= 4 {
                    let mut len_buf = [0u8; 4];
                    let (front, back) = c.rx_buf.as_slices();
                    let n1 = 4.min(front.len());
                    len_buf[..n1].copy_from_slice(&front[..n1]);
                    if n1 < 4 {
                        len_buf[n1..4].copy_from_slice(&back[..4 - n1]);
                    }
                    let size = u32::from_le_bytes(len_buf) as usize;
                    if size < P9_HDR_LEN || size > max_size {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("invalid 9P frame size {size} (max {max_size})"),
                        ));
                    }
                    frame_size = Some(size);
                    buf.resize(size, 0);

                    // Single-lock fast path: entire 9P frame is already buffered.
                    if c.rx_buf.len() >= size {
                        let (front, back) = c.rx_buf.as_slices();
                        let take1 = size.min(front.len());
                        buf[..take1].copy_from_slice(&front[..take1]);
                        if size > take1 {
                            buf[take1..size].copy_from_slice(&back[..size - take1]);
                        }
                        c.rx_buf.drain(..size);
                        c.fwd_cnt = c.fwd_cnt.wrapping_add(size as u32);
                        let in_flight = c.rx_cnt.wrapping_sub(c.sent_fwd);
                        let freed = c.fwd_cnt.wrapping_sub(c.sent_fwd);
                        need_credit_update = c.state == ConnState::Established
                            && (freed >= DEFAULT_BUF_ALLOC / 4
                                || (c.rx_buf.is_empty()
                                    && DEFAULT_BUF_ALLOC.saturating_sub(in_flight)
                                        < DEFAULT_BUF_ALLOC / 2
                                    && freed > 0));
                        break Ok(size);
                    }
                }

                if let Some(size) = frame_size
                    && !c.rx_buf.is_empty()
                {
                    let want = size - filled;
                    let take = want.min(c.rx_buf.len());
                    let (front, back) = c.rx_buf.as_slices();
                    let n1 = take.min(front.len());
                    buf[filled..filled + n1].copy_from_slice(&front[..n1]);
                    if take > n1 {
                        buf[filled + n1..filled + take].copy_from_slice(&back[..take - n1]);
                    }
                    c.rx_buf.drain(..take);
                    filled += take;
                    c.fwd_cnt = c.fwd_cnt.wrapping_add(take as u32);
                    let in_flight = c.rx_cnt.wrapping_sub(c.sent_fwd);
                    let freed = c.fwd_cnt.wrapping_sub(c.sent_fwd);
                    if c.state == ConnState::Established
                        && (freed >= DEFAULT_BUF_ALLOC / 4
                            || (c.rx_buf.is_empty()
                                && DEFAULT_BUF_ALLOC.saturating_sub(in_flight)
                                    < DEFAULT_BUF_ALLOC / 2
                                && freed > 0))
                    {
                        need_credit_update = true;
                    }
                    if filled == size {
                        break Ok(size);
                    }
                    if need_credit_update {
                        need_credit_update = false;
                        drop(c);
                        self.lease.host.send_conn_packet(
                            &self.lease.conn,
                            OP_CREDIT_UPDATE,
                            0,
                            &[],
                        );
                        c = lock_or_recover(&self.lease.conn.inner);
                        continue;
                    }
                }

                if c.peer_shut_send {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "vsock unexpected EOF",
                    ));
                }
                if matches!(c.state, ConnState::Closing | ConnState::Closed) {
                    if let Some(kind) = c.error {
                        return Err(io::Error::new(kind, "vsock connection closed"));
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "vsock unexpected EOF",
                    ));
                }

                let active_deadline = if frame_size.is_some() {
                    if body_deadline.is_none() {
                        body_deadline = Some(Instant::now() + Duration::from_secs(30));
                    }
                    body_deadline
                } else {
                    header_deadline
                };
                let remaining = remaining_time(active_deadline, "vsock read timed out")?;
                if let Some(wait) = remaining {
                    c = self.lease.conn.wait_timeout(c, wait);
                } else {
                    c = self.lease.conn.wait(c);
                }
            }
        };

        if need_credit_update {
            self.lease
                .host
                .send_conn_packet(&self.lease.conn, OP_CREDIT_UPDATE, 0, &[]);
        }
        result
    }

    fn write_all_inner(
        &self,
        data: &[u8],
        mut deadline: Option<Instant>,
        timeout: Option<Duration>,
        stop: Option<&Arc<AtomicBool>>,
    ) -> io::Result<WriteInterruptibleOutcome> {
        if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Ok(WriteInterruptibleOutcome::Interrupted { written: 0 });
        }
        let _tx = lock_or_recover(&self.lease.conn.tx_lock);
        if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Ok(WriteInterruptibleOutcome::Interrupted { written: 0 });
        }
        let max_payload = self.lease.host.max_payload.load(Ordering::Relaxed);
        let mut pos = 0usize;
        while pos < data.len() {
            let remaining_data = &data[pos..];
            let (chunk_len, fwd_cnt) = {
                let mut c = lock_or_recover(&self.lease.conn.inner);
                let mut last_credit_req: Option<Instant> = None;
                loop {
                    if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
                        return Ok(WriteInterruptibleOutcome::Interrupted { written: pos });
                    }
                    if c.state != ConnState::Established {
                        return Err(io::Error::new(
                            c.error.unwrap_or(io::ErrorKind::BrokenPipe),
                            "vsock closed",
                        ));
                    }
                    if c.peer_shut_rcv {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "guest shut down receive side",
                        ));
                    }
                    let credit = ConnHandle::peer_credit(&c) as usize;
                    if credit > 0 {
                        if let Some(dl) = deadline
                            && Instant::now() >= dl
                        {
                            return Ok(WriteInterruptibleOutcome::TimedOut { written: pos });
                        }
                        let n = credit.min(max_payload).min(remaining_data.len());
                        c.tx_cnt = c.tx_cnt.wrapping_add(n as u32);
                        break (n, c.fwd_cnt);
                    }
                    if deadline.is_none()
                        && let Some(d) = timeout
                    {
                        deadline = Some(Instant::now() + d);
                    }
                    let remaining = match deadline {
                        Some(dl) => match dl.checked_duration_since(Instant::now()) {
                            Some(w) if !w.is_zero() => Some(w),
                            _ => return Ok(WriteInterruptibleOutcome::TimedOut { written: pos }),
                        },
                        None => None,
                    };
                    if last_credit_req
                        .is_none_or(|t| t.elapsed() >= Duration::from_millis(200))
                    {
                        last_credit_req = Some(Instant::now());
                        drop(c);
                        self.lease.host.send_conn_packet(
                            &self.lease.conn,
                            OP_CREDIT_REQUEST,
                            0,
                            &[],
                        );
                        c = lock_or_recover(&self.lease.conn.inner);
                        continue;
                    }
                    let interval = if stop.is_some() {
                        Duration::from_millis(50)
                    } else {
                        Duration::from_millis(200)
                    };
                    let wait = remaining.unwrap_or(interval).min(interval);
                    c = self.lease.conn.wait_timeout(c, wait);
                }
            };
            match self.lease.host.queue_data_to_guest_interruptible(
                &self.lease.conn,
                fwd_cnt,
                &data[pos..pos + chunk_len],
                &mut deadline,
                timeout,
                stop,
            ) {
                Ok(QueueOutcome::Queued) => {
                    pos += chunk_len;
                }
                Ok(QueueOutcome::Interrupted) => {
                    let mut c = lock_or_recover(&self.lease.conn.inner);
                    c.tx_cnt = c.tx_cnt.wrapping_sub(chunk_len as u32);
                    return Ok(WriteInterruptibleOutcome::Interrupted { written: pos });
                }
                Ok(QueueOutcome::TimedOut) => {
                    let mut c = lock_or_recover(&self.lease.conn.inner);
                    c.tx_cnt = c.tx_cnt.wrapping_sub(chunk_len as u32);
                    return Ok(WriteInterruptibleOutcome::TimedOut { written: pos });
                }
                Err(err) => {
                    let mut c = lock_or_recover(&self.lease.conn.inner);
                    c.tx_cnt = c.tx_cnt.wrapping_sub(chunk_len as u32);
                    return Err(err);
                }
            }
        }
        Ok(WriteInterruptibleOutcome::Completed)
    }

    pub(crate) fn write_all_interruptible(
        &self,
        data: &[u8],
        deadline: Option<Instant>,
        stop: Option<&Arc<AtomicBool>>,
    ) -> io::Result<WriteInterruptibleOutcome> {
        self.write_all_inner(data, deadline, None, stop)
    }

    #[allow(dead_code)]
    pub(crate) fn write_all_timeout(
        &self,
        data: &[u8],
        timeout: Option<Duration>,
    ) -> io::Result<()> {
        match self.write_all_inner(data, None, timeout, None)? {
            WriteInterruptibleOutcome::Completed => Ok(()),
            WriteInterruptibleOutcome::TimedOut { .. } => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "vsock write timed out",
            )),
            WriteInterruptibleOutcome::Interrupted { .. } => Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "vsock write interrupted",
            )),
        }
    }

    pub(crate) fn write_all_deadline(
        &self,
        data: &[u8],
        deadline: Option<Instant>,
    ) -> io::Result<()> {
        match self.write_all_interruptible(data, deadline, None)? {
            WriteInterruptibleOutcome::Completed => Ok(()),
            WriteInterruptibleOutcome::TimedOut { .. } => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "vsock write timed out",
            )),
            WriteInterruptibleOutcome::Interrupted { .. } => Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "vsock write interrupted",
            )),
        }
    }

    pub(crate) fn is_peer_closed(&self) -> bool {
        let c = lock_or_recover(&self.lease.conn.inner);
        c.state != ConnState::Established || c.peer_shut_send || c.peer_shut_rcv
    }

    #[allow(dead_code)]
    pub(crate) fn shutdown_write(&self) {
        let send_shut = {
            let mut c = lock_or_recover(&self.lease.conn.inner);
            if c.state != ConnState::Established || (c.shut_sent & SHUTDOWN_SEND) != 0 {
                false
            } else {
                c.shut_sent |= SHUTDOWN_SEND;
                self.lease.conn.notify_waiters(&c);
                true
            }
        };
        if send_shut {
            self.lease.host.tx_cv.notify_all();
            self.lease.host.send_conn_packet(
                &self.lease.conn,
                OP_SHUTDOWN,
                SHUTDOWN_SEND,
                &[],
            );
        }
    }

    pub(crate) fn close(&self) {
        let send_shut = {
            let mut c = lock_or_recover(&self.lease.conn.inner);
            if matches!(c.state, ConnState::Closing | ConnState::Closed) {
                false
            } else {
                c.shut_sent = SHUTDOWN_RCV | SHUTDOWN_SEND;
                c.state = ConnState::Closing;
                c.closed_at = Some(Instant::now());
                self.lease.conn.notify_waiters(&c);
                true
            }
        };
        if send_shut {
            // Keep the connection tracked in `Closing` state until peer OP_SHUTDOWN/OP_RST
            // arrives so late guest credit/shutdown packets do not draw a spurious OP_RST.
            self.lease.host.tx_cv.notify_all();
            self.lease.host.send_conn_packet(
                &self.lease.conn,
                OP_SHUTDOWN,
                SHUTDOWN_RCV | SHUTDOWN_SEND,
                &[],
            );
        }
    }

    pub(crate) fn reset(&self) {
        self.lease.host.reset_conn(&self.lease.conn);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vsock_stream_roundtrips_guest_listener_and_credit_updates() {
        let host = VsockHost::new(Arc::new(|| {}));
        host.driver_init(3, 65_536);

        let received = Arc::new(Mutex::new(Vec::new()));
        let rec_clone = Arc::clone(&received);
        host.listen_with_limit(564, 4, move |stream| {
            let mut buf = [0u8; 4];
            if stream.read_exact_deadline(&mut buf, None).is_ok() {
                rec_clone.lock().unwrap().extend_from_slice(&buf);
                let _ = stream.write_all_deadline(b"pong", None);
            }
            stream.close();
        });

        let req = VsockHeader {
            src_cid: VSOCK_GUEST_CID,
            dst_cid: VSOCK_HOST_CID,
            src_port: 10_001,
            dst_port: 564,
            len: 0,
            pkt_type: TYPE_STREAM,
            op: OP_REQUEST,
            flags: 0,
            buf_alloc: DEFAULT_BUF_ALLOC,
            fwd_cnt: 0,
        };
        host.driver_send(&req.encode(&[]));
        let resp = host.driver_recv().expect("OP_RESPONSE");
        assert_eq!(VsockHeader::decode(&resp).unwrap().op, OP_RESPONSE);

        let rw = VsockHeader {
            op: OP_RW,
            ..req
        };
        host.driver_send(&rw.encode(b"ping"));

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut got_pong = false;
        while Instant::now() < deadline {
            if let Some(pkt) = host.driver_recv() {
                let h = VsockHeader::decode(&pkt).unwrap();
                if h.op == OP_RW && &pkt[VSOCK_HEADER_SIZE..] == b"pong" {
                    got_pong = true;
                    break;
                }
            } else {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        assert!(got_pong);
        assert_eq!(&*received.lock().unwrap(), b"ping");
        host.shutdown();
    }

    #[test]
    fn vsock_ctrl_frames_bypass_full_data_queue_and_closing_ignores_late_credit() {
        let host = VsockHost::new(Arc::new(|| {}));
        host.driver_init(3, 65_536);

        let conn_tx = Arc::new(Mutex::new(None::<VsockStream>));
        let conn_tx_clone = Arc::clone(&conn_tx);
        host.listen_with_limit(1022, 4, move |stream| {
            *conn_tx_clone.lock().unwrap() = Some(stream);
        });

        let req = VsockHeader {
            src_cid: VSOCK_GUEST_CID,
            dst_cid: VSOCK_HOST_CID,
            src_port: 20_001,
            dst_port: 1022,
            len: 0,
            pkt_type: TYPE_STREAM,
            op: OP_REQUEST,
            flags: 0,
            buf_alloc: DEFAULT_BUF_ALLOC,
            fwd_cnt: 0,
        };
        host.driver_send(&req.encode(&[]));
        let resp = host.driver_recv().expect("OP_RESPONSE");
        assert_eq!(VsockHeader::decode(&resp).unwrap().op, OP_RESPONSE);

        // Wait for listener thread to store stream.
        let deadline = Instant::now() + Duration::from_secs(2);
        let stream = loop {
            if let Some(s) = conn_tx.lock().unwrap().take() {
                break s;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(2));
        };

        // Write payload then immediately close gracefully: OP_RW must precede OP_SHUTDOWN
        // so the guest never observes EOF before draining final output frames.
        stream.write_all_deadline(b"final-reply", None).unwrap();
        stream.close();
        drop(stream);
        let data_pkt = host.driver_recv().expect("OP_RW before OP_SHUTDOWN");
        let data_hdr = VsockHeader::decode(&data_pkt).unwrap();
        assert_eq!(data_hdr.op, OP_RW);
        assert_eq!(&data_pkt[VSOCK_HEADER_SIZE..], b"final-reply");
        let shut = host.driver_recv().expect("OP_SHUTDOWN");
        assert_eq!(VsockHeader::decode(&shut).unwrap().op, OP_SHUTDOWN);

        // Late guest credit update must NOT provoke a spurious OP_RST.
        let credit = VsockHeader {
            op: OP_CREDIT_UPDATE,
            ..req
        };
        host.driver_send(&credit.encode(&[]));
        assert!(host.driver_recv().is_none());

        // Peer OP_SHUTDOWN completes teardown cleanly.
        let peer_shut = VsockHeader {
            op: OP_SHUTDOWN,
            flags: SHUTDOWN_RCV | SHUTDOWN_SEND,
            ..req
        };
        host.driver_send(&peer_shut.encode(&[]));
        assert!(host.driver_recv().is_none());

        host.shutdown();
    }

    #[test]
    fn driver_recv_stamps_monotonic_fwd_cnt_when_ctrl_overtakes_data() {
        let host = VsockHost::new(Arc::new(|| {}));
        host.driver_init(3, 65_536);

        let conn_slot = Arc::new(Mutex::new(None::<VsockStream>));
        let conn_slot_clone = Arc::clone(&conn_slot);
        host.listen_with_limit(2000, 4, move |stream| {
            *conn_slot_clone.lock().unwrap() = Some(stream);
        });

        let req = VsockHeader {
            src_cid: VSOCK_GUEST_CID,
            dst_cid: VSOCK_HOST_CID,
            src_port: 30_001,
            dst_port: 2000,
            len: 0,
            pkt_type: TYPE_STREAM,
            op: OP_REQUEST,
            flags: 0,
            buf_alloc: DEFAULT_BUF_ALLOC,
            fwd_cnt: 0,
        };
        host.driver_send(&req.encode(&[]));
        let resp = host.driver_recv().expect("OP_RESPONSE");
        assert_eq!(VsockHeader::decode(&resp).unwrap().op, OP_RESPONSE);

        let deadline = Instant::now() + Duration::from_secs(2);
        let stream = loop {
            if let Some(s) = conn_slot.lock().unwrap().take() {
                break s;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(2));
        };

        // Guest sends 100 bytes; host reads 40 bytes (fwd_cnt=40) then queues an OP_RW.
        let rw = VsockHeader { op: OP_RW, ..req };
        host.driver_send(&rw.encode(&[b'a'; 100]));
        let mut buf = [0u8; 40];
        stream.read_exact_deadline(&mut buf, None).unwrap();
        stream.write_all_deadline(b"payload", None).unwrap();

        // Host reads remaining 60 bytes (fwd_cnt=100) and triggers an OP_CREDIT_UPDATE in
        // ctrl_to_guest, which overtakes the already-queued OP_RW in to_guest.
        let mut rest = [0u8; 60];
        stream.read_exact_deadline(&mut rest, None).unwrap();
        let credit_req = VsockHeader {
            op: OP_CREDIT_REQUEST,
            ..req
        };
        host.driver_send(&credit_req.encode(&[]));

        let first = host.driver_recv().expect("OP_CREDIT_UPDATE");
        let h1 = VsockHeader::decode(&first).unwrap();
        assert_eq!(h1.op, OP_CREDIT_UPDATE);
        assert_eq!(h1.fwd_cnt, 100);

        let second = host.driver_recv().expect("OP_RW");
        let h2 = VsockHeader::decode(&second).unwrap();
        assert_eq!(h2.op, OP_RW);
        assert_eq!(h2.fwd_cnt, 100, "queued OP_RW must never regress fwd_cnt");
        assert_eq!(&second[VSOCK_HEADER_SIZE..], b"payload");

        host.shutdown();
    }

    #[test]
    fn timed_out_queue_write_does_not_leak_sent_fwd() {
        let host = VsockHost::new(Arc::new(|| {}));
        host.driver_init(3, 65_536);

        let conn_slot = Arc::new(Mutex::new(None::<VsockStream>));
        let conn_slot_clone = Arc::clone(&conn_slot);
        host.listen_with_limit(2001, 4, move |stream| {
            *conn_slot_clone.lock().unwrap() = Some(stream);
        });

        let req = VsockHeader {
            src_cid: VSOCK_GUEST_CID,
            dst_cid: VSOCK_HOST_CID,
            src_port: 30_002,
            dst_port: 2001,
            len: 0,
            pkt_type: TYPE_STREAM,
            op: OP_REQUEST,
            flags: 0,
            buf_alloc: 64 * 1024 * 1024,
            fwd_cnt: 0,
        };
        host.driver_send(&req.encode(&[]));
        let _ = host.driver_recv().expect("OP_RESPONSE");

        let deadline = Instant::now() + Duration::from_secs(2);
        let stream = loop {
            if let Some(s) = conn_slot.lock().unwrap().take() {
                break s;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(2));
        };

        // Fill to_guest so the next write times out in queue_data_to_guest_interruptible.
        let big = vec![b'x'; 16_384];
        loop {
            match stream.write_all_deadline(&big, Some(Instant::now() + Duration::from_millis(20)))
            {
                Ok(()) => continue,
                Err(e) if e.kind() == io::ErrorKind::TimedOut => break,
                Err(e) => panic!("unexpected write error: {e}"),
            }
        }

        // Advance fwd_cnt via guest data + host read; no packet has been popped yet so sent_fwd == 0.
        let rw = VsockHeader { op: OP_RW, ..req };
        host.driver_send(&rw.encode(b"hello-world"));
        let mut buf = [0u8; 11];
        stream.read_exact_deadline(&mut buf, None).unwrap();
        assert_eq!(lock_or_recover(&stream.lease.conn.inner).fwd_cnt, 11);
        assert_eq!(lock_or_recover(&stream.lease.conn.inner).sent_fwd, 0);

        // A timed-out write (larger than any remaining FrameQueue byte slack) must NOT advance sent_fwd.
        let err = stream
            .write_all_deadline(&big, Some(Instant::now() + Duration::from_millis(20)))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            lock_or_recover(&stream.lease.conn.inner).sent_fwd,
            0,
            "failed queue write must not corrupt sent_fwd"
        );

        host.shutdown();
    }

    #[test]
    fn write_all_interruptible_stops_cleanly_without_duplicating_bytes() {
        let host = VsockHost::new(Arc::new(|| {}));
        host.driver_init(3, 65_536);

        let conn_slot = Arc::new(Mutex::new(None::<VsockStream>));
        let conn_slot_clone = Arc::clone(&conn_slot);
        host.listen_with_limit(2002, 4, move |stream| {
            *conn_slot_clone.lock().unwrap() = Some(stream);
        });

        // Give guest only 16 bytes of peer credit so a 48-byte write blocks after the first 16 bytes.
        let req = VsockHeader {
            src_cid: VSOCK_GUEST_CID,
            dst_cid: VSOCK_HOST_CID,
            src_port: 30_003,
            dst_port: 2002,
            len: 0,
            pkt_type: TYPE_STREAM,
            op: OP_REQUEST,
            flags: 0,
            buf_alloc: 16,
            fwd_cnt: 0,
        };
        host.driver_send(&req.encode(&[]));
        let _ = host.driver_recv().expect("OP_RESPONSE");

        let deadline = Instant::now() + Duration::from_secs(2);
        let stream = loop {
            if let Some(s) = conn_slot.lock().unwrap().take() {
                break s;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(2));
        };

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let trigger = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            stop_bg.store(true, Ordering::Release);
        });

        let payload: Vec<u8> = (0..48u8).collect();
        let started = Instant::now();
        let outcome = stream
            .write_all_interruptible(&payload, None, Some(&stop))
            .unwrap();
        trigger.join().unwrap();

        assert_eq!(outcome, WriteInterruptibleOutcome::Interrupted { written: 16 });
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "interruptible write must wake promptly on stop flag"
        );

        // Drain queued frames and confirm only the exact 16 bytes were queued (no duplication).
        let mut received = Vec::new();
        while let Some(pkt) = host.driver_recv() {
            let h = VsockHeader::decode(&pkt).unwrap();
            if h.op == OP_RW {
                received.extend_from_slice(&pkt[VSOCK_HEADER_SIZE..]);
            }
        }
        assert_eq!(received, payload[..16]);

        // tx_lock must be released immediately after returning.
        assert!(stream.lease.conn.tx_lock.try_lock().is_ok());

        host.shutdown();
    }

    #[test]
    fn connect_interruptible_aborts_and_resets_without_redialing() {
        let host = VsockHost::new(Arc::new(|| {}));
        host.driver_init(3, 65_536);

        let abort = Arc::new(AtomicBool::new(false));
        let abort_bg = Arc::clone(&abort);
        let trigger = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            abort_bg.store(true, Ordering::Release);
        });

        let started = Instant::now();
        let err = host
            .connect_interruptible(1022, Duration::from_secs(5), Some(&abort))
            .err()
            .expect("expected Interrupted");
        trigger.join().unwrap();

        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        assert!(started.elapsed() < Duration::from_secs(1));

        let mut req_count = 0usize;
        let mut rst_count = 0usize;
        while let Some(pkt) = host.driver_recv() {
            let h = VsockHeader::decode(&pkt).unwrap();
            match h.op {
                OP_REQUEST => req_count += 1,
                OP_RST => rst_count += 1,
                _ => {}
            }
        }
        assert_eq!(req_count, 1, "must dial only once");
        assert_eq!(rst_count, 1, "must reset connecting handle on abort");
        assert!(lock_or_recover(&host.state).conns.is_empty());

        host.shutdown();
    }

    #[test]
    fn shutdown_write_half_closes_and_is_peer_closed_detects_guest_close() {
        let host = VsockHost::new(Arc::new(|| {}));
        host.driver_init(3, 65_536);

        let conn_slot = Arc::new(Mutex::new(None::<VsockStream>));
        let conn_slot_clone = Arc::clone(&conn_slot);
        host.listen_with_limit(2003, 4, move |stream| {
            *conn_slot_clone.lock().unwrap() = Some(stream);
        });

        let req = VsockHeader {
            src_cid: VSOCK_GUEST_CID,
            dst_cid: VSOCK_HOST_CID,
            src_port: 30_004,
            dst_port: 2003,
            len: 0,
            pkt_type: TYPE_STREAM,
            op: OP_REQUEST,
            flags: 0,
            buf_alloc: DEFAULT_BUF_ALLOC,
            fwd_cnt: 0,
        };
        host.driver_send(&req.encode(&[]));
        let _ = host.driver_recv().expect("OP_RESPONSE");

        let deadline = Instant::now() + Duration::from_secs(2);
        let stream = loop {
            if let Some(s) = conn_slot.lock().unwrap().take() {
                break s;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(2));
        };

        assert!(!stream.is_peer_closed());
        stream.shutdown_write();
        let shut = host.driver_recv().expect("OP_SHUTDOWN");
        let sh = VsockHeader::decode(&shut).unwrap();
        assert_eq!(sh.op, OP_SHUTDOWN);
        assert_eq!(sh.flags, SHUTDOWN_SEND);
        assert!(!stream.is_peer_closed());

        // RX remains open after half-close.
        let rw = VsockHeader { op: OP_RW, ..req };
        host.driver_send(&rw.encode(b"still-rx"));
        let mut buf = [0u8; 8];
        stream.read_exact_deadline(&mut buf, None).unwrap();
        assert_eq!(&buf, b"still-rx");

        // Guest closing triggers is_peer_closed() immediately.
        let guest_shut = VsockHeader {
            op: OP_SHUTDOWN,
            flags: SHUTDOWN_SEND,
            ..req
        };
        host.driver_send(&guest_shut.encode(&[]));
        assert!(stream.is_peer_closed());

        host.shutdown();
    }

    #[test]
    fn vsock_driver_send_from_guest_read_frame_9p_and_snapshot_helpers() {
        assert_eq!(DEFAULT_BUF_ALLOC, 1_048_576);
        let host = VsockHost::new(Arc::new(|| {}));
        assert!(!host.has_inflight_for_snapshot());
        host.driver_init(7, 65_536);
        assert_eq!(host.snapshot_state(), (7, 65_536));

        let host2 = VsockHost::new(Arc::new(|| {}));
        host2.restore_state(7, 65_536);
        assert_eq!(host2.snapshot_state(), (7, 65_536));
        assert_eq!(
            lock_or_recover(&host2.state).max_payload,
            65_536 - VSOCK_HEADER_SIZE
        );

        let conn_slot = Arc::new(Mutex::new(None::<VsockStream>));
        let conn_slot_clone = Arc::clone(&conn_slot);
        host.listen_with_limit(564, 4, move |stream| {
            *conn_slot_clone.lock().unwrap() = Some(stream);
        });

        let req = VsockHeader {
            src_cid: 7,
            dst_cid: VSOCK_HOST_CID,
            src_port: 40_001,
            dst_port: 564,
            len: 0,
            pkt_type: TYPE_STREAM,
            op: OP_REQUEST,
            flags: 0,
            buf_alloc: DEFAULT_BUF_ALLOC,
            fwd_cnt: 0,
        };
        host.driver_send(&req.encode(&[]));
        assert!(host.has_inflight_for_snapshot());
        let _ = host.driver_recv().expect("OP_RESPONSE");

        let deadline = Instant::now() + Duration::from_secs(2);
        let stream = loop {
            if let Some(s) = conn_slot.lock().unwrap().take() {
                break s;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(2));
        };

        let encode_hdr_with_len = |op: u16, payload_len: usize| -> [u8; VSOCK_HEADER_SIZE] {
            let h = VsockHeader { op, ..req };
            let mut raw: [u8; VSOCK_HEADER_SIZE] = h.encode(&[]).try_into().unwrap();
            raw[24..28].copy_from_slice(&(payload_len as u32).to_le_bytes());
            raw
        };

        // Build a complete 9P frame [len=11, type=100, tag=42, body="abcd"] and send via
        // zero-copy driver_send_from_guest.
        let mut p9_frame = Vec::new();
        p9_frame.extend_from_slice(&11u32.to_le_bytes());
        p9_frame.push(100);
        p9_frame.extend_from_slice(&42u16.to_le_bytes());
        p9_frame.extend_from_slice(b"abcd");

        let hdr_bytes = encode_hdr_with_len(OP_RW, p9_frame.len());
        host.driver_send_from_guest(&hdr_bytes, p9_frame.len(), |dst| {
            dst.copy_from_slice(&p9_frame);
        });

        let mut frame_buf = Vec::new();
        let n = stream
            .read_frame_9p(&mut frame_buf, 65_536, Some(Duration::from_secs(1)))
            .unwrap();
        assert_eq!(n, 11);
        assert_eq!(frame_buf, p9_frame);

        // Fragmented 9P frame split across two OP_RW packets.
        let mut p9_frag = Vec::new();
        p9_frag.extend_from_slice(&13u32.to_le_bytes());
        p9_frag.push(116);
        p9_frag.extend_from_slice(&9u16.to_le_bytes());
        p9_frag.extend_from_slice(b"123456");

        let h1 = encode_hdr_with_len(OP_RW, 5);
        host.driver_send_from_guest(&h1, 5, |dst| dst.copy_from_slice(&p9_frag[..5]));
        let host_bg = Arc::clone(&host);
        let tail = p9_frag[5..].to_vec();
        let h2 = encode_hdr_with_len(OP_RW, tail.len());
        let sender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(10));
            host_bg.driver_send_from_guest(&h2, tail.len(), |dst| dst.copy_from_slice(&tail));
        });
        let n2 = stream
            .read_frame_9p(&mut frame_buf, 65_536, Some(Duration::from_secs(1)))
            .unwrap();
        sender.join().unwrap();
        assert_eq!(n2, 13);
        assert_eq!(frame_buf, p9_frag);

        host.shutdown();
    }

    #[test]
    fn inline_reply_larger_than_peer_buf_alloc_queues_credit_request_in_order_without_livelock() {
        struct BigReplyHandler {
            expected_reply: Vec<u8>,
            received_chunks: Arc<Mutex<Vec<Vec<u8>>>>,
        }

        impl InlineVsockHandler for BigReplyHandler {
            fn on_data(&mut self, payload: &[u8], out_reply: &mut Vec<u8>) -> InlineAction {
                self.received_chunks.lock().unwrap().push(payload.to_vec());
                out_reply.extend_from_slice(&self.expected_reply);
                InlineAction::Continue
            }

            fn on_close(&mut self) {}
        }

        let host = VsockHost::new(Arc::new(|| {}));
        host.driver_init(3, 65_536);

        const PEER_BUF_ALLOC: u32 = 256 * 1024;
        const REPLY_LEN: usize = 512 * 1024;
        let expected_reply: Vec<u8> = (0..REPLY_LEN).map(|i| (i.wrapping_mul(31) & 0xff) as u8).collect();
        let expected_clone = expected_reply.clone();
        let received_chunks = Arc::new(Mutex::new(Vec::new()));
        let received_clone = Arc::clone(&received_chunks);

        host.listen_inline_with_limit(564, 4, move || {
            Some(Box::new(BigReplyHandler {
                expected_reply: expected_clone.clone(),
                received_chunks: Arc::clone(&received_clone),
            }))
        });

        let req = VsockHeader {
            src_cid: VSOCK_GUEST_CID,
            dst_cid: VSOCK_HOST_CID,
            src_port: 50_001,
            dst_port: 564,
            len: 0,
            pkt_type: TYPE_STREAM,
            op: OP_REQUEST,
            flags: 0,
            buf_alloc: PEER_BUF_ALLOC,
            fwd_cnt: 0,
        };
        host.driver_send(&req.encode(&[]));
        let resp = host.driver_recv().expect("OP_RESPONSE");
        assert_eq!(VsockHeader::decode(&resp).unwrap().op, OP_RESPONSE);

        // Send a >4 KiB (16 KiB) guest packet to also exercise InlineConnState::rx_pkt_scratch.
        let large_req_payload: Vec<u8> = (0..16_384).map(|i| (i & 0xff) as u8).collect();
        let rw = VsockHeader { op: OP_RW, ..req };
        host.driver_send(&rw.encode(&large_req_payload));
        assert_eq!(received_chunks.lock().unwrap().len(), 1);
        assert_eq!(received_chunks.lock().unwrap()[0], large_req_payload);

        // 1. Drain queued frames: ALL first 256 KiB of OP_RW must arrive strictly BEFORE
        //    OP_CREDIT_REQUEST (ordered behind data in to_guest, NOT overtaking via ctrl_to_guest).
        let mut received = Vec::with_capacity(REPLY_LEN);
        let mut saw_credit_req = false;
        let mut credit_req_count = 0usize;
        while let Some(pkt) = host.driver_recv() {
            let h = VsockHeader::decode(&pkt).unwrap();
            match h.op {
                OP_RW => {
                    assert!(
                        !saw_credit_req,
                        "OP_CREDIT_REQUEST must never overtake earlier OP_RW frames"
                    );
                    received.extend_from_slice(&pkt[VSOCK_HEADER_SIZE..]);
                }
                OP_CREDIT_REQUEST => {
                    assert_eq!(
                        received.len(),
                        PEER_BUF_ALLOC as usize,
                        "OP_CREDIT_REQUEST must be queued only after exhausting peer_buf_alloc"
                    );
                    saw_credit_req = true;
                    credit_req_count += 1;
                }
                other => panic!("unexpected op {other}"),
            }
        }
        assert_eq!(received.len(), PEER_BUF_ALLOC as usize);
        assert_eq!(credit_req_count, 1);

        // 2. Stale OP_CREDIT_UPDATE(fwd_cnt = 0) must NOT trigger a second OP_CREDIT_REQUEST storm.
        let stale_update = VsockHeader {
            op: OP_CREDIT_UPDATE,
            fwd_cnt: 0,
            ..req
        };
        host.driver_send(&stale_update.encode(&[]));
        assert!(
            host.driver_recv().is_none(),
            "stale credit update with fwd_cnt=0 must not trigger another OP_CREDIT_REQUEST"
        );

        // 3. Advancing fwd_cnt to PEER_BUF_ALLOC drains the remaining 256 KiB cleanly.
        let credit_update = VsockHeader {
            op: OP_CREDIT_UPDATE,
            fwd_cnt: PEER_BUF_ALLOC,
            ..req
        };
        host.driver_send(&credit_update.encode(&[]));
        while let Some(pkt) = host.driver_recv() {
            let h = VsockHeader::decode(&pkt).unwrap();
            assert_eq!(h.op, OP_RW, "remaining drain should only emit OP_RW frames");
            received.extend_from_slice(&pkt[VSOCK_HEADER_SIZE..]);
        }
        assert_eq!(received.len(), REPLY_LEN);
        assert_eq!(received, expected_reply);

        // Verify a second large (>4 KiB) packet reuses rx_pkt_scratch without corrupting bytes.
        let second_req_payload: Vec<u8> = (0..16_384).map(|i| ((i + 7) & 0xff) as u8).collect();
        let rw2 = VsockHeader {
            op: OP_RW,
            fwd_cnt: REPLY_LEN as u32,
            ..req
        };
        host.driver_send(&rw2.encode(&second_req_payload));
        assert_eq!(received_chunks.lock().unwrap().len(), 2);
        assert_eq!(received_chunks.lock().unwrap()[1], second_req_payload);

        host.shutdown();
    }

    #[test]
    fn driver_rx_len_pins_front_packet_against_concurrent_ctrl_preemption() {
        let host = VsockHost::new(Arc::new(|| {}));
        host.driver_init(3, 65_536);

        let conn_slot = Arc::new(Mutex::new(None::<VsockStream>));
        let conn_slot_clone = Arc::clone(&conn_slot);
        host.listen_with_limit(2010, 4, move |stream| {
            *conn_slot_clone.lock().unwrap() = Some(stream);
        });

        let req = VsockHeader {
            src_cid: VSOCK_GUEST_CID,
            dst_cid: VSOCK_HOST_CID,
            src_port: 30_010,
            dst_port: 2010,
            len: 0,
            pkt_type: TYPE_STREAM,
            op: OP_REQUEST,
            flags: 0,
            buf_alloc: 65_536,
            fwd_cnt: 0,
        };
        host.driver_send(&req.encode(&[]));
        let _ = host.driver_recv().expect("OP_RESPONSE");

        let deadline = Instant::now() + Duration::from_secs(2);
        let stream = loop {
            if let Some(s) = conn_slot.lock().unwrap().take() {
                break s;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(2));
        };

        // Queue a 1024-byte OP_RW payload in `to_guest` and peek its length via `driver_rx_len()`.
        let data = vec![0x5Au8; 1024];
        stream.write_all_timeout(&data, Some(Duration::from_secs(1))).unwrap();
        let promised_len = host.driver_rx_len();
        assert_eq!(promised_len, (VSOCK_HEADER_SIZE + data.len()) as i32);

        // Before `driver_recv_into()` runs, enqueue a 44-byte control packet in `ctrl_to_guest`.
        host.send_rst(VSOCK_GUEST_CID, 49_999, 1022, TYPE_STREAM);

        // `driver_recv_into()` MUST still return the pinned 1024-byte OP_RW whose length was
        // promised by `driver_rx_len()`, so guest `kwvsock` never drops packets on length mismatch.
        let mut first = Vec::new();
        let first_len = host.driver_recv_into(promised_len as usize, |slice| {
            first.extend_from_slice(slice);
        });
        assert_eq!(first_len, promised_len);
        let h1 = VsockHeader::decode(&first).unwrap();
        assert_eq!(h1.op, OP_RW);
        assert_eq!(h1.len as usize, data.len());

        // The control packet is delivered immediately on the very next `driver_rx_len()` + `recv`.
        assert_eq!(host.driver_rx_len(), VSOCK_HEADER_SIZE as i32);
        let second = host.driver_recv().expect("queued OP_RST");
        let h2 = VsockHeader::decode(&second).unwrap();
        assert_eq!(h2.op, OP_RST);
        assert_eq!(h2.len, 0);

        host.shutdown();
    }
}
