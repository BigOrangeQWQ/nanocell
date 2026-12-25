//! Host virtio-vsock packet multiplexer (`wasm_driver_vsock_*`) and blocking stream API
//! shared by `kwtty` (port 1022), `9P2000.L` VFS mounts (port 564), and `kwbox cmd` host
//! commands (port 1020).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::wasm_os::sync_util::{
    FrameQueue, Workers, condvar_wait, condvar_wait_timeout, lock_or_recover,
};

pub(crate) const VSOCK_HOST_CID: u64 = 2;
pub(crate) const VSOCK_GUEST_CID: u64 = 3;
pub(crate) const VSOCK_HEADER_SIZE: usize = 44;

const FIRST_HOST_PORT: u32 = 49152;
const DEFAULT_BUF_ALLOC: u32 = 262_144;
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
        pkt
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
}

struct ConnHandle {
    local_port: u32,
    remote_port: u32,
    guest_initiated: bool,
    tx_lock: Mutex<()>,
    inner: Mutex<ConnInner>,
    cv: Condvar,
}

impl ConnHandle {
    fn new(local_port: u32, remote_port: u32, state: ConnState, guest_initiated: bool) -> Self {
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
            }),
            cv: Condvar::new(),
        }
    }

    fn peer_credit(c: &ConnInner) -> u32 {
        c.peer_buf_alloc
            .saturating_sub(c.tx_cnt.wrapping_sub(c.peer_fwd_cnt))
    }
}

type RaiseIrqFn = Arc<dyn Fn() + Send + Sync>;
type ListenerHandler = Arc<dyn Fn(VsockStream) + Send + Sync>;

#[derive(Clone)]
struct ListenerEntry {
    handler: ListenerHandler,
    workers: Arc<Workers>,
    max_conns: usize,
}

struct HostState {
    guest_cid: u64,
    max_payload: usize,
    probed: bool,
    closed: bool,
    next_port: u32,
    ctrl_to_guest: VecDeque<Vec<u8>>,
    to_guest: FrameQueue,
    conns: HashMap<(u32, u32), Arc<ConnHandle>>,
    listeners: HashMap<u32, ListenerEntry>,
}

/// Host-side virtio-vsock multiplexer bridged to `wasm_driver_vsock_*`.
pub(crate) struct VsockHost {
    state: Mutex<HostState>,
    tx_cv: Condvar,
    handlers: Arc<Workers>,
    raise_irq: RaiseIrqFn,
}

impl VsockHost {
    pub(crate) fn new(raise_irq: RaiseIrqFn) -> Arc<Self> {
        Arc::new(Self {
            handlers: Arc::default(),
            state: Mutex::new(HostState {
                guest_cid: VSOCK_GUEST_CID,
                max_payload: 16_384,
                probed: false,
                closed: false,
                next_port: FIRST_HOST_PORT,
                ctrl_to_guest: VecDeque::new(),
                to_guest: FrameQueue::default(),
                conns: HashMap::new(),
                listeners: HashMap::new(),
            }),
            tx_cv: Condvar::new(),
            raise_irq,
        })
    }

    pub(crate) fn driver_init(&self, guest_cid: u32, rx_max: u32) -> i32 {
        let mut st = lock_or_recover(&self.state);
        if !st.probed && u64::from(guest_cid) >= VSOCK_GUEST_CID {
            st.guest_cid = u64::from(guest_cid);
        }
        st.probed = true;
        if (rx_max as usize) > VSOCK_HEADER_SIZE {
            st.max_payload = ((rx_max as usize) - VSOCK_HEADER_SIZE).min(65_536);
        }
        0
    }

    pub(crate) fn driver_rx_len(&self) -> i32 {
        let st = lock_or_recover(&self.state);
        st.ctrl_to_guest
            .front()
            .or_else(|| st.to_guest.front())
            .map(|p| p.len() as i32)
            .unwrap_or(0)
    }

    pub(crate) fn driver_recv(&self) -> Option<Vec<u8>> {
        let mut st = lock_or_recover(&self.state);
        if let Some(ctrl) = st.ctrl_to_guest.pop_front() {
            Some(ctrl)
        } else {
            let data = st.to_guest.pop_front();
            if data.is_some() {
                self.tx_cv.notify_all();
            }
            data
        }
    }

    pub(crate) fn driver_send(self: &Arc<Self>, pkt: &[u8]) -> i32 {
        let Some(h) = VsockHeader::decode(pkt) else {
            return 0;
        };
        let expected_cid = lock_or_recover(&self.state).guest_cid;
        if h.src_cid != expected_cid
            || h.dst_cid != VSOCK_HOST_CID
            || (h.len as usize) != pkt.len() - VSOCK_HEADER_SIZE
        {
            return 0;
        }
        if h.pkt_type != TYPE_STREAM {
            self.send_rst(h.src_cid, h.dst_port, h.src_port, h.pkt_type);
            return 0;
        }

        let key = (h.dst_port, h.src_port);
        let existing = lock_or_recover(&self.state).conns.get(&key).cloned();

        if let Some(conn) = existing {
            if h.op == OP_REQUEST {
                self.reset_conn(&conn);
            } else {
                self.handle_conn_packet(&conn, h, &pkt[VSOCK_HEADER_SIZE..]);
            }
            return 0;
        }

        if h.op != OP_REQUEST {
            if h.op != OP_RST {
                self.send_rst(h.src_cid, h.dst_port, h.src_port, h.pkt_type);
            }
            return 0;
        }

        let listener = lock_or_recover(&self.state).listeners.get(&h.dst_port).cloned();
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

    pub(crate) fn connect(
        self: &Arc<Self>,
        remote_port: u32,
        timeout: Duration,
    ) -> io::Result<VsockStream> {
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
            let now = Instant::now();
            if now >= deadline {
                drop(c);
                self.reset_conn(&conn);
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("vsock connect to port {remote_port} timed out"),
                ));
            }
            let (guard, _) = condvar_wait_timeout(&conn.cv, c, deadline - now);
            c = guard;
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
            st.ctrl_to_guest.clear();
            st.to_guest.clear();
            st.listeners.clear();
            let drained = st.conns.drain().map(|(_, c)| c).collect();
            self.tx_cv.notify_all();
            drained
        };
        for conn in conns {
            let mut c = lock_or_recover(&conn.inner);
            c.state = ConnState::Closed;
            c.error.get_or_insert(io::ErrorKind::ConnectionAborted);
            conn.cv.notify_all();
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
                st.to_guest.push_ordered_ctrl(pkt)
            }
        };
        if queued {
            (self.raise_irq)();
        }
        queued
    }

    fn queue_data_to_guest_deadline(
        &self,
        conn: &ConnHandle,
        pkt: Vec<u8>,
        deadline: Option<Instant>,
    ) -> io::Result<()> {
        let needed = pkt.len();
        let mut st = lock_or_recover(&self.state);
        loop {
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
                let _ = st.to_guest.push(pkt);
                drop(st);
                (self.raise_irq)();
                return Ok(());
            }
            let remaining = remaining_time(deadline, "vsock transmit queue timed out")?;
            let wait = remaining
                .unwrap_or(Duration::from_millis(50))
                .min(Duration::from_millis(50));
            let (g, _) = condvar_wait_timeout(&self.tx_cv, st, wait);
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

    fn encode_conn_packet(&self, conn: &ConnHandle, op: u16, flags: u32, payload: &[u8]) -> Vec<u8> {
        let fwd_cnt = {
            let mut c = lock_or_recover(&conn.inner);
            c.sent_fwd = c.fwd_cnt;
            c.fwd_cnt
        };
        let guest_cid = lock_or_recover(&self.state).guest_cid;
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
        hdr.encode(payload)
    }

    fn send_conn_packet(&self, conn: &ConnHandle, op: u16, flags: u32, payload: &[u8]) -> bool {
        let pkt = self.encode_conn_packet(conn, op, flags, payload);
        // `OP_SHUTDOWN` acts as an in-order stream FIN and must never overtake earlier
        // `OP_RW` payloads already sitting in `to_guest`.
        let queued = if op == OP_SHUTDOWN {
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
                conn.cv.notify_all();
                true
            }
        };
        if was_open {
            self.forget(conn);
            self.tx_cv.notify_all();
            self.send_conn_packet(conn, OP_RST, 0, &[]);
        }
    }

    fn handle_conn_packet(&self, conn: &ConnHandle, h: VsockHeader, payload: &[u8]) {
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
                conn.cv.notify_all();
            } else {
                match h.op {
                    OP_RESPONSE if c.state == ConnState::Connecting => {
                        c.state = ConnState::Established;
                    }
                    OP_RW => {
                        if c.state == ConnState::Established && !payload.is_empty() {
                            if payload.len()
                                > (DEFAULT_BUF_ALLOC as usize).saturating_sub(c.rx_buf.len())
                            {
                                drop(c);
                                self.reset_conn(conn);
                                return;
                            }
                            c.rx_cnt = c.rx_cnt.wrapping_add(payload.len() as u32);
                            c.rx_buf.extend(payload);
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
                conn.cv.notify_all();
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
                    let (g, _) = condvar_wait_timeout(&self.lease.conn.cv, c, wait);
                    c = g;
                } else {
                    c = condvar_wait(&self.lease.conn.cv, c);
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

    pub(crate) fn write_all_deadline(
        &self,
        mut data: &[u8],
        deadline: Option<Instant>,
    ) -> io::Result<()> {
        let _tx = lock_or_recover(&self.lease.conn.tx_lock);
        let max_payload = lock_or_recover(&self.lease.host.state).max_payload;
        while !data.is_empty() {
            let chunk_len = {
                let mut c = lock_or_recover(&self.lease.conn.inner);
                let mut asked_credit = false;
                loop {
                    let remaining = remaining_time(deadline, "vsock write timed out")?;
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
                        let n = credit.min(max_payload).min(data.len());
                        c.tx_cnt = c.tx_cnt.wrapping_add(n as u32);
                        break n;
                    }
                    if !asked_credit {
                        asked_credit = true;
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
                    let interval = Duration::from_millis(200);
                    let wait = remaining.unwrap_or(interval).min(interval);
                    let (g, timed_out) = condvar_wait_timeout(&self.lease.conn.cv, c, wait);
                    c = g;
                    if timed_out {
                        asked_credit = false;
                    }
                }
            };
            let pkt = self.lease.host.encode_conn_packet(
                &self.lease.conn,
                OP_RW,
                0,
                &data[..chunk_len],
            );
            if let Err(err) = self
                .lease
                .host
                .queue_data_to_guest_deadline(&self.lease.conn, pkt, deadline)
            {
                // Roll back reserved credit if the frame was never queued.
                let mut c = lock_or_recover(&self.lease.conn.inner);
                c.tx_cnt = c.tx_cnt.wrapping_sub(chunk_len as u32);
                return Err(err);
            }
            data = &data[chunk_len..];
        }
        Ok(())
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
                self.lease.conn.cv.notify_all();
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
}
