// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Nanocell Labs

//! Pure-Rust user-space SLiRP IPv4 NAT network stack (`wasm_driver_net_*`) enforcing
//! Nanocell's [`NetworkPolicy`] (domain/CIDR allow & deny rules, SSRF private-network
//! blocking, optional HTTP `CONNECT` proxy tunneling, and per-exec [`NetworkBlockTracker`]
//! telemetry).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant};

use nanocell_engine::{
    NetworkBlockTracker, NetworkDeniedReason, NetworkPolicy, establish_http_connect_tunnel,
    parse_http_proxy,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::Notify;
use tokio::task::AbortHandle;

use crate::wasm_os::io_ring::{
    AdaptiveIrqCoalescer, IrqCoalesceConfig, IrqCoalesceFlags, IrqCoalesceStats,
};
use crate::wasm_os::kernel_wait::rss_flow_hash;
use crate::wasm_os::sync_util::{
    FrameQueue, WorkerPermit, Workers, fill_random_best_effort, lock_or_recover, read_or_recover,
    write_or_recover,
};

const ETH_ARP: u16 = 0x0806;
const ETH_IP: u16 = 0x0800;
/// IEEE 802 Local Experimental EtherType 1 used by `kwnet` to advertise optional
/// paravirt capabilities (e.g. `NETIF_F_GRO`) without adding new host imports.
/// Legacy hosts (such as `js/core/net.ts`) silently ignore unknown EtherTypes.
const ETH_KWNET_FEAT: u16 = 0x88b5;
const KWNET_FEAT_MAGIC: [u8; 4] = *b"KWNF";
const KWNET_FEAT_VERSION: u8 = 1;
const KWNET_FEAT_RX_GRO: u8 = 1 << 0;
const KWNET_FEAT_MIN_FRAME_LEN: usize = ETH_HDR_LEN + 8;

const PROTO_ICMP: u8 = 1;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;

pub(crate) const GUEST_MAC_DEFAULT: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
const GW_MAC: [u8; 6] = [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02];

#[inline]
fn mac_to_u64(mac: [u8; 6]) -> u64 {
    u64::from_be_bytes([0, 0, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]])
}

#[inline]
fn u64_to_mac(v: u64) -> [u8; 6] {
    let b = v.to_be_bytes();
    [b[2], b[3], b[4], b[5], b[6], b[7]]
}

const NET_IP: u32 = u32::from_be_bytes([10, 0, 2, 0]);
const MASK_IP: u32 = u32::from_be_bytes([255, 255, 255, 0]);
const GW_IP: u32 = u32::from_be_bytes([10, 0, 2, 2]);
const DNS_IP: u32 = u32::from_be_bytes([10, 0, 2, 3]);
const GUEST_IP: u32 = u32::from_be_bytes([10, 0, 2, 15]);

const ETH_HDR_LEN: usize = 14;
const IPV4_MIN_HDR_LEN: usize = 20;
const IPV4_MAX_TOTAL_LEN: usize = 65_535;
const TCP_MIN_HDR_LEN: usize = 20;
const TCP_STANDARD_MSS: usize = 1460;
/// Maximum guest TX Ethernet frame length accepted for TSO/GSO super-frames:
/// 14 B Ethernet + 65,535 B max IPv4 packet = 65,549 B (matches `KWNET_MAX_FRAME`
/// in `kwnet.c` and fits inside `MAX_PACKET_BYTES` = 65,560 B).
const TX_TSO_MAX_FRAME_LEN: usize = ETH_HDR_LEN + IPV4_MAX_TOTAL_LEN;
/// Maximum single TCP payload in a guest TSO/GSO super-frame (65,535 - 20 IP - 20 TCP).
#[cfg(test)]
const TX_TSO_MAX_PAYLOAD: usize = IPV4_MAX_TOTAL_LEN - IPV4_MIN_HDR_LEN - TCP_MIN_HDR_LEN;
/// Upstream Tokio `TcpStream` write batch size (>= 2 full 64 KiB TSO super-frames per write).
const TX_UPSTREAM_WRITE_CHUNK: usize = 131_072;

const RCVBUF: usize = 524_288;
const SNDBUF_HIGH: usize = 524_288;
/// Coalesced RX GRO/LRO TCP segment payload cap for host->guest superframes:
/// 14 B Eth + 20 B IPv4 + 20 B TCP + 65,480 B payload = 65,534 B
/// (<= `KWNET_MAX_FRAME` 65,549 B and <= `MAX_PACKET_BYTES` 65,560 B;
/// IPv4 total_len = 65,520 B <= 65,535 B). `kwnet.c` marks RX `CHECKSUM_UNNECESSARY`
/// and delivers superframes directly into the IPv4/TCP stack with `SKB_GSO_TCPV4`.
const RX_GRO_MAX_PAYLOAD: usize = 65_480;
/// Maximum host->guest RX GRO Ethernet frame length (`54 + 65,480 = 65,534 B`).
#[cfg(test)]
const RX_GRO_MAX_FRAME_LEN: usize =
    ETH_HDR_LEN + IPV4_MIN_HDR_LEN + TCP_MIN_HDR_LEN + RX_GRO_MAX_PAYLOAD;
/// Upstream socket read coalescing buffer: exact 2x `RX_GRO_MAX_PAYLOAD` (130,960 B)
/// so bulk `TcpStream` reads never leave a 56-byte runt tail frame.
const RX_GRO_READ_BUF: usize = RX_GRO_MAX_PAYLOAD * 2;
/// Recycled RX frame buffer pool cap (matches 2 MiB `FrameQueue` / 64 KiB = 32 superframes).
const FRAME_POOL_MAX: usize = 32;
const GUEST_GRO_UNSET: u8 = 0;
const GUEST_GRO_EXPLICIT_OFF: u8 = 1;
const GUEST_GRO_EXPLICIT_ON: u8 = 2;

/// Host->guest RX GRO/LRO superframe coalescing policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[allow(dead_code)]
pub(crate) enum RxGroMode {
    /// Auto-detect guest GRO/LRO capability via explicit `0x88B5` `KWNF` feature frames,
    /// `NETIF_F_HW_CSUM` offload (`CHECKSUM_PARTIAL`/zero csum), or TX TSO superframes.
    /// Legacy non-GRO guests fall back cleanly to `<= c.mss` MTU frames with valid
    /// RFC 791 IPv4 + RFC 793 TCP checksums.
    Auto = 0,
    /// Always coalesce host->guest TCP RX up to `RX_GRO_MAX_PAYLOAD` (65,480 B) with
    /// `CHECKSUM_UNNECESSARY` offload.
    ForceEnabled = 1,
    /// Always segment host->guest TCP RX at `c.mss` (<= 1,460 B) with valid RFC 791 IPv4
    /// and RFC 793 TCP checksums (standard 1500 B MTU legacy behavior).
    Disabled = 2,
}

impl RxGroMode {
    #[inline]
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::ForceEnabled,
            2 => Self::Disabled,
            _ => Self::Auto,
        }
    }
}

/// Snapshot of host->guest TCP RX GRO/LRO coalescing telemetry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct RxGroStats {
    /// Host->guest TCP RX superframes whose payload exceeded the connection's MSS.
    pub(crate) rx_gro_superframes: u64,
    /// Total TCP payload bytes delivered inside RX GRO superframes.
    pub(crate) rx_gro_bytes: u64,
    /// Host->guest TCP RX data frames whose payload was `<= c.mss` (standard MTU).
    pub(crate) rx_mtu_frames: u64,
}
const MAX_CTRL_RX_FRAMES: usize = 2048;
const MAX_TCP_CONNS: usize = 256;
const MAX_DNS_JOBS: usize = 64;
const RTO_INITIAL: Duration = Duration::from_millis(800);
const RTO_MAX: Duration = Duration::from_secs(8);
const MAX_RETRIES: u32 = 8;
const DNS_CACHE_TTL: Duration = Duration::from_secs(300);
const SNIFF_TLS_MAX_BYTES: usize = 16 * 1024;
const SNIFF_HTTP_MAX_BYTES: usize = 8 * 1024;

type RaiseIrqFn = Arc<dyn Fn() + Send + Sync>;
type FlowIrqFn = Arc<dyn Fn(u32) + Send + Sync>;

/// Extract optional symmetric TCP/UDP 4-tuple RSS flow hash and TCP `PSH`/`FIN` urgency flags
/// directly from an outgoing host->guest Ethernet frame.
#[inline]
fn inspect_eth_frame_irq_hints(frame: &[u8]) -> (Option<u32>, bool, bool) {
    if frame.len() < ETH_HDR_LEN + IPV4_MIN_HDR_LEN {
        return (None, false, false);
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype != ETH_IP || (frame[14] >> 4) != 4 {
        return (None, false, false);
    }
    let ihl = ((frame[14] & 0x0f) as usize) * 4;
    let l4 = ETH_HDR_LEN + ihl;
    if ihl < IPV4_MIN_HDR_LEN || l4 + 4 > frame.len() {
        return (None, false, false);
    }
    let proto = frame[23];
    let src_ip = u32::from_be_bytes([frame[26], frame[27], frame[28], frame[29]]);
    let dst_ip = u32::from_be_bytes([frame[30], frame[31], frame[32], frame[33]]);
    match proto {
        PROTO_TCP if l4 + TCP_MIN_HDR_LEN <= frame.len() => {
            let sport = u16::from_be_bytes([frame[l4], frame[l4 + 1]]);
            let dport = u16::from_be_bytes([frame[l4 + 2], frame[l4 + 3]]);
            let flags = frame[l4 + 13];
            let is_psh = (flags & TCP_PSH) != 0;
            let is_fin = (flags & (TCP_FIN | TCP_SYN | TCP_RST)) != 0;
            (Some(rss_flow_hash(src_ip, sport, dst_ip, dport)), is_psh, is_fin)
        }
        PROTO_UDP if l4 + 8 <= frame.len() => {
            let sport = u16::from_be_bytes([frame[l4], frame[l4 + 1]]);
            let dport = u16::from_be_bytes([frame[l4 + 2], frame[l4 + 3]]);
            (Some(rss_flow_hash(src_ip, sport, dst_ip, dport)), false, false)
        }
        _ => (None, false, false),
    }
}

/// Lazy shared lightweight multi-thread Tokio runtime (2 worker threads) used when
/// `SlirpNetStack::new` is called outside a multi-threaded Tokio runtime.
fn shared_net_runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(4)
            .thread_name("nanocell-net-io")
            .enable_all()
            .build()
            .expect("failed to build nanocell-net-io Tokio runtime")
    })
}

fn resolve_runtime_handle() -> tokio::runtime::Handle {
    match tokio::runtime::Handle::try_current() {
        Ok(h) if h.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => h,
        _ => shared_net_runtime().handle().clone(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpState {
    Connecting,
    SynRcvd,
    Established,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct TcpKey {
    gport: u16,
    dst_ip: u32,
    dst_port: u16,
}

struct DnsCacheEntry {
    ip: u32,
    domain: String,
    expires: Instant,
}

struct TcpConn {
    _permit: WorkerPermit,
    key: TcpKey,
    domain: Option<String>,
    opened_at: Instant,
    last_activity: Instant,
    bytes_tx: u64,
    bytes_rx: u64,
    upstream_tx: VecDeque<u8>,
    upstream_fin: bool,
    upstream_fin_sent: bool,
    close_after_tx_drain: bool,
    tx_stalled_on_rxq: bool,
    tx_notify: Arc<Notify>,
    rx_notify: Arc<Notify>,
    irs: u32,
    rcv_nxt: u32,
    iss: u32,
    snd_una: u32,
    snd_nxt: u32,
    mss: usize,
    rx_gro_capable: bool,
    snd_wscale: u8,
    rcv_wscale: u8,
    snd_wl: u32,
    snd_wl1: u32,
    snd_wl2: u32,
    sendq: VecDeque<u8>,
    state: TcpState,
    remote_eof: bool,
    fin_sent: bool,
    guest_fin: bool,
    rto: Duration,
    retries: u32,
    deadline: Option<Instant>,
    rx_abort: Option<AbortHandle>,
    tx_abort: Option<AbortHandle>,
}

impl TcpConn {
    fn enqueue(&mut self, data: &[u8]) -> bool {
        if data.len() > (SNDBUF_HIGH + RX_GRO_READ_BUF).saturating_sub(self.sendq.len()) {
            return false;
        }
        self.sendq.extend(data);
        true
    }

    fn rcv_wnd(&self) -> u16 {
        let avail = RCVBUF.saturating_sub(self.upstream_tx.len());
        (avail >> self.rcv_wscale).min(65_535) as u16
    }

    fn take_abort_handles(&mut self) -> (Option<AbortHandle>, Option<AbortHandle>) {
        (self.rx_abort.take(), self.tx_abort.take())
    }
}

struct NetInner {
    guest_mac: [u8; 6],
    staged_rx: Option<(Vec<u8>, bool)>,
    ctrl_rx_queue: VecDeque<Vec<u8>>,
    rx_queue: FrameQueue,
    rx_irq_in_flight: bool,
    frame_pool: Vec<Vec<u8>>,
    tcp: HashMap<TcpKey, Arc<Mutex<TcpConn>>>,
    dns_tasks: HashMap<u64, AbortHandle>,
    next_dns_task_id: u64,
    dns_cache: VecDeque<DnsCacheEntry>,
    closed: bool,
}

#[derive(Default)]
struct TimerWakeupState {
    has_tcp: bool,
    flush_requested: bool,
    stopped: bool,
}

#[derive(Default)]
struct TimerWakeup {
    state: Mutex<TimerWakeupState>,
    notify: Notify,
}

impl TimerWakeup {
    fn set_has_tcp(&self, has_tcp: bool) {
        let mut st = lock_or_recover(&self.state);
        if st.has_tcp != has_tcp {
            st.has_tcp = has_tcp;
            if has_tcp {
                self.notify.notify_one();
            }
        }
    }

    fn request_flush(&self) {
        let mut st = lock_or_recover(&self.state);
        if !st.stopped && st.has_tcp {
            st.flush_requested = true;
            self.notify.notify_one();
        }
    }

    fn stop(&self) {
        lock_or_recover(&self.state).stopped = true;
        self.notify.notify_waiters();
        self.notify.notify_one();
    }
}

async fn drive_net_timer(weak: Weak<SlirpNetStack>, timer_wakeup: Arc<TimerWakeup>) {
    loop {
        loop {
            // Register waiter before inspecting mutex state so no wakeup can be lost.
            let notified = timer_wakeup.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let wait_mode = {
                let mut st = lock_or_recover(&timer_wakeup.state);
                if st.stopped {
                    return;
                }
                if !st.has_tcp {
                    None
                } else if st.flush_requested {
                    st.flush_requested = false;
                    Some(Duration::ZERO)
                } else {
                    Some(Duration::from_millis(100))
                }
            };
            match wait_mode {
                None => {
                    notified.await;
                }
                Some(Duration::ZERO) => break,
                Some(dur) => {
                    let _ = tokio::time::timeout(dur, notified).await;
                    let mut st = lock_or_recover(&timer_wakeup.state);
                    st.flush_requested = false;
                    if st.stopped {
                        return;
                    }
                    break;
                }
            }
        }
        let Some(s) = weak.upgrade() else { break };
        if s.stop.load(Ordering::Relaxed) {
            break;
        }
        s.tick_timers();
        {
            let inner = lock_or_recover(&s.inner);
            timer_wakeup.set_has_tcp(!inner.tcp.is_empty());
        }
        drop(s);
    }
}

/// Host user-space SLiRP NAT stack bridged to `wasm_driver_net_*` with live [`NetworkPolicy`]
/// enforcement.
pub(crate) struct SlirpNetStack {
    policy: RwLock<Arc<NetworkPolicy>>,
    tracker: RwLock<Option<Arc<NetworkBlockTracker>>>,
    inner: Mutex<NetInner>,
    guest_mac_atomic: AtomicU64,
    ip_id: AtomicU16,
    staged_rx_len: AtomicUsize,
    next_rx_len: AtomicUsize,
    timer_wakeup: Arc<TimerWakeup>,
    timer_abort: AbortHandle,
    rx_backpressure: AtomicBool,
    rx_gro_mode: AtomicU8,
    guest_gro_explicit: AtomicU8,
    guest_gro_max_payload: AtomicUsize,
    guest_tx_tso_seen: AtomicBool,
    rx_gro_superframes: AtomicU64,
    rx_gro_bytes: AtomicU64,
    rx_mtu_frames: AtomicU64,
    rx_irq_coalescer: AdaptiveIrqCoalescer,
    has_flow_irq_callback: AtomicBool,
    flow_irq_callback: RwLock<Option<FlowIrqFn>>,
    raise_irq: RaiseIrqFn,
    runtime: tokio::runtime::Handle,
    connections: Arc<Workers>,
    dns_jobs: Arc<Workers>,
    stop: AtomicBool,
}

impl Drop for SlirpNetStack {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.timer_wakeup.stop();
        self.timer_abort.abort();
        let (conns, dns_aborts) = {
            let mut inner = lock_or_recover(&self.inner);
            inner.closed = true;
            let conns: Vec<Arc<Mutex<TcpConn>>> = inner.tcp.drain().map(|(_, c)| c).collect();
            let dns_aborts: Vec<AbortHandle> = inner.dns_tasks.drain().map(|(_, h)| h).collect();
            (conns, dns_aborts)
        };
        for h in dns_aborts {
            h.abort();
        }
        for c in conns {
            let (rx_abort, tx_abort) = {
                let mut cg = lock_or_recover(&c);
                cg.state = TcpState::Closed;
                cg.upstream_tx.clear();
                cg.tx_notify.notify_waiters();
                cg.rx_notify.notify_waiters();
                cg.take_abort_handles()
            };
            if let Some(h) = rx_abort {
                h.abort();
            }
            if let Some(h) = tx_abort {
                h.abort();
            }
        }
    }
}

impl SlirpNetStack {
    pub(crate) fn new(policy: Arc<NetworkPolicy>, raise_irq: RaiseIrqFn) -> Arc<Self> {
        let runtime = resolve_runtime_handle();
        let timer_wakeup = Arc::new(TimerWakeup::default());
        Arc::new_cyclic(|weak| {
            let timer_weak = Weak::clone(weak);
            let wakeup = Arc::clone(&timer_wakeup);
            let timer_handle = runtime.spawn(async move {
                drive_net_timer(timer_weak, wakeup).await;
            });
            Self {
                policy: RwLock::new(policy),
                tracker: RwLock::new(None),
                inner: Mutex::new(NetInner {
                    guest_mac: GUEST_MAC_DEFAULT,
                    staged_rx: None,
                    ctrl_rx_queue: VecDeque::new(),
                    rx_queue: FrameQueue::default(),
                    rx_irq_in_flight: false,
                    frame_pool: Vec::with_capacity(FRAME_POOL_MAX),
                    tcp: HashMap::new(),
                    dns_tasks: HashMap::new(),
                    next_dns_task_id: 1,
                    dns_cache: VecDeque::new(),
                    closed: false,
                }),
                guest_mac_atomic: AtomicU64::new(mac_to_u64(GUEST_MAC_DEFAULT)),
                ip_id: AtomicU16::new(1),
                staged_rx_len: AtomicUsize::new(0),
                next_rx_len: AtomicUsize::new(0),
                timer_wakeup,
                timer_abort: timer_handle.abort_handle(),
                rx_backpressure: AtomicBool::new(false),
                rx_gro_mode: AtomicU8::new(RxGroMode::Auto as u8),
                guest_gro_explicit: AtomicU8::new(GUEST_GRO_UNSET),
                guest_gro_max_payload: AtomicUsize::new(RX_GRO_MAX_PAYLOAD),
                guest_tx_tso_seen: AtomicBool::new(false),
                rx_gro_superframes: AtomicU64::new(0),
                rx_gro_bytes: AtomicU64::new(0),
                rx_mtu_frames: AtomicU64::new(0),
                rx_irq_coalescer: AdaptiveIrqCoalescer::default(),
                has_flow_irq_callback: AtomicBool::new(false),
                flow_irq_callback: RwLock::new(None),
                raise_irq,
                runtime,
                connections: Arc::default(),
                dns_jobs: Arc::default(),
                stop: AtomicBool::new(false),
            }
        })
    }

    /// Hot-swap the active [`NetworkPolicy`] and optional per-exec [`NetworkBlockTracker`].
    /// Clears cached DNS entries and immediately resets any open TCP connections that violate
    /// the new policy.
    pub(crate) fn set_policy(
        &self,
        policy: Arc<NetworkPolicy>,
        tracker: Option<Arc<NetworkBlockTracker>>,
    ) {
        let allow = policy.allow_network;
        *write_or_recover(&self.policy) = Arc::clone(&policy);
        *write_or_recover(&self.tracker) = tracker;
        lock_or_recover(&self.inner).dns_cache.clear();
        if !allow {
            self.close_all_tcp();
            return;
        }
        let open_conns: Vec<Arc<Mutex<TcpConn>>> = lock_or_recover(&self.inner)
            .tcp
            .values()
            .cloned()
            .collect();
        for conn in open_conns {
            let (key, domain) = {
                let c = lock_or_recover(&conn);
                if c.state == TcpState::Closed {
                    continue;
                }
                (c.key, c.domain.clone())
            };
            if let Err(reason) =
                self.authorize_tcp_target(&policy, key.dst_ip, key.dst_port, domain.as_deref())
            {
                let host_label =
                    domain.unwrap_or_else(|| Ipv4Addr::from(key.dst_ip).to_string());
                self.record_blocked(&format!("{host_label}:{}", key.dst_port), &reason);
                self.reject_conn(&conn);
            }
        }
    }

    fn current_policy(&self) -> Arc<NetworkPolicy> {
        Arc::clone(&*read_or_recover(&self.policy))
    }

    fn record_blocked(&self, target: &str, reason: &NetworkDeniedReason) {
        if let Some(tracker) = read_or_recover(&self.tracker).as_ref() {
            tracker.record(target, reason);
        }
    }

    #[inline]
    fn sync_rx_len(&self, inner: &mut NetInner) {
        let staged = inner.staged_rx.as_ref().map_or(0, |(f, _)| f.len());
        let len = if staged != 0 {
            staged
        } else {
            inner
                .ctrl_rx_queue
                .front()
                .or_else(|| inner.rx_queue.front())
                .map_or(0, Vec::len)
        };
        if len == 0 {
            inner.rx_irq_in_flight = false;
        }
        self.staged_rx_len.store(staged, Ordering::Release);
        self.next_rx_len.store(len, Ordering::Release);
    }

    #[inline]
    fn dispatch_irq(&self, flow_hash: Option<u32>) {
        if self.has_flow_irq_callback.load(Ordering::Acquire)
            && let Some(cb) = read_or_recover(&self.flow_irq_callback).as_ref()
        {
            cb(flow_hash.unwrap_or(0));
            return;
        }
        (self.raise_irq)();
    }

    /// Install an optional SMP RSS flow-hash-aware IRQ callback (`Fn(flow_hash: u32)`) so
    /// `SlirpNetStack` routes host->guest net IRQs across `0..num_vcpus` via
    /// [`crate::wasm_os::kernel_wait::DeviceIrqRouter`] while remaining 100% compatible with
    /// legacy `raise_irq` when unset.
    #[allow(dead_code)]
    pub(crate) fn set_flow_irq_callback(&self, cb: Option<FlowIrqFn>) {
        let has = cb.is_some();
        *write_or_recover(&self.flow_irq_callback) = cb;
        self.has_flow_irq_callback.store(has, Ordering::Release);
    }

    /// Configure adaptive RX IRQ moderation (`AdaptiveIrqCoalescer`) on this stack.
    #[allow(dead_code)]
    pub(crate) fn set_rx_irq_coalescing_config(&self, cfg: IrqCoalesceConfig) {
        self.rx_irq_coalescer.set_config(cfg);
    }

    /// Snapshot live adaptive RX IRQ coalescing statistics.
    #[allow(dead_code)]
    pub(crate) fn rx_irq_coalesce_stats(&self) -> IrqCoalesceStats {
        self.rx_irq_coalescer.stats()
    }

    /// Reset adaptive RX IRQ coalescing counters and burst state.
    #[allow(dead_code)]
    pub(crate) fn reset_rx_irq_coalesce_stats(&self) {
        self.rx_irq_coalescer.reset_stats();
    }

    #[inline]
    fn recycle_frame(pool: &mut Vec<Vec<u8>>, mut frame: Vec<u8>) {
        if pool.len() < FRAME_POOL_MAX && frame.capacity() <= 72 * 1024 {
            frame.clear();
            pool.push(frame);
        }
    }

    #[allow(dead_code)]
    pub(crate) fn set_rx_gro_mode(&self, mode: RxGroMode) {
        self.rx_gro_mode.store(mode as u8, Ordering::Release);
    }

    #[allow(dead_code)]
    pub(crate) fn rx_gro_mode(&self) -> RxGroMode {
        RxGroMode::from_u8(self.rx_gro_mode.load(Ordering::Acquire))
    }

    #[allow(dead_code)]
    pub(crate) fn rx_gro_stats(&self) -> RxGroStats {
        RxGroStats {
            rx_gro_superframes: self.rx_gro_superframes.load(Ordering::Relaxed),
            rx_gro_bytes: self.rx_gro_bytes.load(Ordering::Relaxed),
            rx_mtu_frames: self.rx_mtu_frames.load(Ordering::Relaxed),
        }
    }

    #[cfg(test)]
    pub(crate) fn reset_rx_gro_stats(&self) {
        self.rx_gro_superframes.store(0, Ordering::Relaxed);
        self.rx_gro_bytes.store(0, Ordering::Relaxed);
        self.rx_mtu_frames.store(0, Ordering::Relaxed);
    }

    /// Resolve effective `(gro_enabled, max_seg_payload, skip_tcp_csum)` for a TCP connection.
    #[inline]
    fn effective_rx_gro(&self, c: &TcpConn) -> (bool, usize, bool) {
        let mss = c.mss.clamp(536, TCP_STANDARD_MSS);
        match self.rx_gro_mode() {
            RxGroMode::Disabled => (false, mss, false),
            RxGroMode::ForceEnabled => (true, RX_GRO_MAX_PAYLOAD, true),
            RxGroMode::Auto => match self.guest_gro_explicit.load(Ordering::Acquire) {
                GUEST_GRO_EXPLICIT_ON => {
                    let cap = self
                        .guest_gro_max_payload
                        .load(Ordering::Acquire)
                        .clamp(mss, RX_GRO_MAX_PAYLOAD);
                    (cap > mss, cap, true)
                }
                GUEST_GRO_EXPLICIT_OFF => (false, mss, false),
                _ => {
                    if c.rx_gro_capable || self.guest_tx_tso_seen.load(Ordering::Acquire) {
                        (true, RX_GRO_MAX_PAYLOAD, true)
                    } else {
                        (false, mss, false)
                    }
                }
            },
        }
    }

    /// Handle optional `kwnet` paravirt feature advertisement frame (`ETH_KWNET_FEAT = 0x88B5`):
    /// `[14B ETH] + "KWNF" (4B) + version=1 (1B) + flags (1B: bit0=RX_GRO) + max_rx_payload_be (2B)`.
    fn handle_kwnet_feat(&self, f: &[u8]) {
        if f.len() < KWNET_FEAT_MIN_FRAME_LEN
            || f[14..18] != KWNET_FEAT_MAGIC
            || f[18] != KWNET_FEAT_VERSION
        {
            return;
        }
        let mut gmac = [0u8; 6];
        gmac.copy_from_slice(&f[6..12]);
        if (gmac[0] & 1) == 0 && gmac != [0; 6] {
            self.set_guest_mac(gmac);
        }
        let flags = f[19];
        let raw_max = u16::from_be_bytes([f[20], f[21]]) as usize;
        if (flags & KWNET_FEAT_RX_GRO) != 0 {
            let cap = if raw_max == 0 {
                RX_GRO_MAX_PAYLOAD
            } else {
                raw_max.clamp(TCP_STANDARD_MSS, RX_GRO_MAX_PAYLOAD)
            };
            self.guest_gro_max_payload.store(cap, Ordering::Release);
            self.guest_gro_explicit
                .store(GUEST_GRO_EXPLICIT_ON, Ordering::Release);
        } else {
            self.guest_gro_explicit
                .store(GUEST_GRO_EXPLICIT_OFF, Ordering::Release);
        }
    }

    fn set_guest_mac(&self, mac: [u8; 6]) {
        let packed = mac_to_u64(mac);
        if self.guest_mac_atomic.load(Ordering::Relaxed) == packed {
            return;
        }
        let mut inner = lock_or_recover(&self.inner);
        inner.guest_mac = mac;
        self.guest_mac_atomic.store(packed, Ordering::Release);
    }

    pub(crate) fn mac(&self) -> [u8; 6] {
        u64_to_mac(self.guest_mac_atomic.load(Ordering::Acquire))
    }

    pub(crate) fn restore_mac(&self, mac: [u8; 6]) {
        self.set_guest_mac(mac);
    }

    /// Return the length of the next queued RX frame and pin it in `staged_rx` so a concurrent
    /// control frame pushed into `ctrl_rx_queue` cannot preempt or truncate the peeked frame
    /// before `recv_frame_into()` runs. Lock-free on empty polls and repeated peeks.
    #[inline]
    pub(crate) fn rx_len(&self) -> usize {
        let staged = self.staged_rx_len.load(Ordering::Acquire);
        if staged != 0 {
            return staged;
        }
        if self.next_rx_len.load(Ordering::Acquire) == 0 {
            return 0;
        }
        let mut inner = lock_or_recover(&self.inner);
        if let Some((ref f, _)) = inner.staged_rx {
            return f.len();
        }
        let next = if let Some(f) = inner.ctrl_rx_queue.pop_front() {
            Some((f, false))
        } else {
            inner.rx_queue.pop_front().map(|f| (f, true))
        };
        let len = next.as_ref().map_or(0, |(f, _)| f.len());
        inner.staged_rx = next;
        self.sync_rx_len(&mut inner);
        len
    }

    #[cfg(test)]
    pub(crate) fn recv_frame(&self) -> Option<Vec<u8>> {
        let (frame, popped_data) = {
            let mut inner = lock_or_recover(&self.inner);
            let res = if let Some((f, is_data)) = inner.staged_rx.take() {
                (Some(f), is_data)
            } else if let Some(f) = inner.ctrl_rx_queue.pop_front() {
                (Some(f), false)
            } else {
                let f = inner.rx_queue.pop_front();
                let popped = f.is_some();
                (f, popped)
            };
            self.sync_rx_len(&mut inner);
            res
        };
        if popped_data && self.rx_backpressure.load(Ordering::Acquire) {
            self.timer_wakeup.request_flush();
        }
        frame
    }

    /// Pop the next queued RX Ethernet frame (preferring the frame pinned by [`Self::rx_len`]),
    /// deliver its bytes directly via `write_frame`, and recycle the backing `Vec<u8>` into
    /// `frame_pool` under a single mutex acquisition.
    ///
    /// # Contract
    /// `write_frame` runs while `self.inner` is locked and **must not** re-enter `SlirpNetStack`.
    pub(crate) fn recv_frame_into(&self, max: usize, write_frame: impl FnOnce(&[u8])) -> usize {
        if self.next_rx_len.load(Ordering::Acquire) == 0 {
            return 0;
        }
        let (full_len, popped_data) = {
            let mut inner = lock_or_recover(&self.inner);
            let (frame, popped_data) = if let Some((f, is_data)) = inner.staged_rx.take() {
                (Some(f), is_data)
            } else if let Some(f) = inner.ctrl_rx_queue.pop_front() {
                (Some(f), false)
            } else {
                let f = inner.rx_queue.pop_front();
                let popped = f.is_some();
                (f, popped)
            };
            self.sync_rx_len(&mut inner);
            let Some(frame) = frame else {
                return 0;
            };
            let full_len = frame.len();
            let n = full_len.min(max);
            write_frame(&frame[..n]);
            Self::recycle_frame(&mut inner.frame_pool, frame);
            (full_len, popped_data)
        };
        if popped_data && self.rx_backpressure.load(Ordering::Acquire) {
            self.timer_wakeup.request_flush();
        }
        full_len
    }

    pub(crate) fn send_frame(self: &Arc<Self>, frame: &[u8]) {
        if self.stop.load(Ordering::Relaxed) || frame.len() < 14 {
            return;
        }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        match ethertype {
            ETH_ARP => self.handle_arp(frame),
            ETH_IP => self.handle_ipv4(frame),
            ETH_KWNET_FEAT => self.handle_kwnet_feat(frame),
            _ => {}
        }
    }

    pub(crate) fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let (conns, dns_aborts) = {
            let mut inner = lock_or_recover(&self.inner);
            inner.closed = true;
            inner.staged_rx = None;
            inner.ctrl_rx_queue.clear();
            inner.rx_queue.clear();
            inner.frame_pool.clear();
            self.sync_rx_len(&mut inner);
            let conns: Vec<Arc<Mutex<TcpConn>>> = inner.tcp.drain().map(|(_, c)| c).collect();
            let dns_aborts: Vec<AbortHandle> = inner.dns_tasks.drain().map(|(_, h)| h).collect();
            self.timer_wakeup.stop();
            (conns, dns_aborts)
        };
        self.timer_abort.abort();
        for h in dns_aborts {
            h.abort();
        }
        for c in conns {
            let (rx_abort, tx_abort) = {
                let mut cg = lock_or_recover(&c);
                cg.state = TcpState::Closed;
                cg.upstream_tx.clear();
                cg.tx_notify.notify_waiters();
                cg.rx_notify.notify_waiters();
                cg.take_abort_handles()
            };
            if let Some(h) = rx_abort {
                h.abort();
            }
            if let Some(h) = tx_abort {
                h.abort();
            }
        }
    }

    fn close_all_tcp(&self) {
        let conns: Vec<Arc<Mutex<TcpConn>>> = {
            let mut inner = lock_or_recover(&self.inner);
            let conns = inner.tcp.drain().map(|(_, c)| c).collect();
            self.timer_wakeup.set_has_tcp(false);
            conns
        };
        for c in conns {
            let rst_info = {
                let mut cg = lock_or_recover(&c);
                if cg.state == TcpState::Closed {
                    None
                } else {
                    let info = (cg.key, cg.snd_nxt, cg.rcv_nxt);
                    cg.state = TcpState::Closed;
                    cg.deadline = None;
                    cg.upstream_tx.clear();
                    cg.tx_notify.notify_waiters();
                    cg.rx_notify.notify_waiters();
                    let aborts = cg.take_abort_handles();
                    Some((info, aborts))
                }
            };
            if let Some(((key, snd_nxt, rcv_nxt), (rx_abort, tx_abort))) = rst_info {
                if let Some(h) = rx_abort {
                    h.abort();
                }
                if let Some(h) = tx_abort {
                    h.abort();
                }
                self.send_tcp_raw(
                    key.dst_ip,
                    key.dst_port,
                    key.gport,
                    snd_nxt,
                    rcv_nxt,
                    TCP_RST | TCP_ACK,
                    0,
                    &[],
                    &[],
                );
            }
        }
    }

    fn emit(&self, frame: Vec<u8>) -> bool {
        let (flow_hash, is_psh, is_fin) = inspect_eth_frame_irq_hints(&frame);
        let should_raise = {
            let mut inner = lock_or_recover(&self.inner);
            if inner.closed || !inner.rx_queue.push(frame) {
                return false;
            }
            self.sync_rx_len(&mut inner);
            let mut flags = if inner.rx_irq_in_flight {
                IrqCoalesceFlags::NAPI_IN_FLIGHT
            } else {
                IrqCoalesceFlags::NONE
            };
            if is_psh {
                flags = flags | IrqCoalesceFlags::PSH;
            }
            if is_fin {
                flags = flags | IrqCoalesceFlags::FIN;
            }
            let raise = self.rx_irq_coalescer.on_event(1, flags).should_raise();
            if raise {
                inner.rx_irq_in_flight = true;
            }
            raise
        };
        if should_raise {
            self.dispatch_irq(flow_hash);
        }
        true
    }

    fn emit_ctrl(&self, frame: Vec<u8>) -> bool {
        let (flow_hash, _, _) = inspect_eth_frame_irq_hints(&frame);
        {
            let mut inner = lock_or_recover(&self.inner);
            if inner.closed || inner.ctrl_rx_queue.len() >= MAX_CTRL_RX_FRAMES {
                return false;
            }
            inner.ctrl_rx_queue.push_back(frame);
            self.sync_rx_len(&mut inner);
            let _ = self.rx_irq_coalescer.on_event(1, IrqCoalesceFlags::CTRL);
            inner.rx_irq_in_flight = true;
        }
        self.dispatch_irq(flow_hash);
        true
    }

    fn emit_ordered_ctrl(&self, frame: Vec<u8>) -> bool {
        let (flow_hash, _, is_fin) = inspect_eth_frame_irq_hints(&frame);
        {
            let mut inner = lock_or_recover(&self.inner);
            if inner.closed || !inner.rx_queue.push_ordered_ctrl(frame) {
                return false;
            }
            self.sync_rx_len(&mut inner);
            let flags = if is_fin {
                IrqCoalesceFlags::FIN | IrqCoalesceFlags::CTRL
            } else {
                IrqCoalesceFlags::CTRL
            };
            let _ = self.rx_irq_coalescer.on_event(1, flags);
            inner.rx_irq_in_flight = true;
        }
        self.dispatch_irq(flow_hash);
        true
    }

    fn remember_dns(&self, ip: u32, domain: &str) {
        let now = Instant::now();
        let mut inner = lock_or_recover(&self.inner);
        inner
            .dns_cache
            .retain(|e| e.expires > now && !(e.ip == ip && e.domain == domain));
        if inner.dns_cache.len() >= 512 {
            inner.dns_cache.pop_front();
        }
        inner.dns_cache.push_back(DnsCacheEntry {
            ip,
            domain: domain.to_string(),
            expires: now + DNS_CACHE_TTL,
        });
    }

    fn lookup_dns_cache(&self, ip: u32) -> Option<String> {
        let now = Instant::now();
        lock_or_recover(&self.inner)
            .dns_cache
            .iter()
            .rev()
            .find(|e| e.ip == ip && e.expires > now)
            .map(|e| e.domain.clone())
    }

    /// Evaluate a guest outbound TCP destination against `policy`, returning the resolved host
    /// target IPv4 address or the policy denial reason.
    fn authorize_tcp_target(
        &self,
        policy: &NetworkPolicy,
        dst_ip: u32,
        dst_port: u16,
        cached_domain: Option<&str>,
    ) -> Result<Ipv4Addr, NetworkDeniedReason> {
        if !policy.allow_network {
            return Err(NetworkDeniedReason::NetworkDisabled);
        }
        let target_ip = if dst_ip == GW_IP {
            // QEMU SLiRP convention: 10.0.2.2 aliases host loopback ONLY when policy allows loopback.
            Ipv4Addr::LOCALHOST
        } else if (dst_ip & MASK_IP) == NET_IP {
            return Err(NetworkDeniedReason::PrivateOrReservedIp(IpAddr::V4(
                Ipv4Addr::from(dst_ip),
            )));
        } else {
            Ipv4Addr::from(dst_ip)
        };

        let domain_allowed = if let Some(domain) = cached_domain {
            policy.check_domain(domain)?
        } else {
            false
        };
        policy.check_ip(IpAddr::V4(target_ip), domain_allowed)?;
        let _ = dst_port;
        Ok(target_ip)
    }

    fn handle_arp(&self, f: &[u8]) {
        if f.len() < 42 {
            return;
        }
        let op = u16::from_be_bytes([f[20], f[21]]);
        if op != 1 {
            return;
        }
        let sip = u32::from_be_bytes([f[28], f[29], f[30], f[31]]);
        let tip = u32::from_be_bytes([f[38], f[39], f[40], f[41]]);
        if tip == sip || tip == GUEST_IP || (tip & MASK_IP) != NET_IP {
            return;
        }
        let mut gmac = [0u8; 6];
        gmac.copy_from_slice(&f[22..28]);
        self.set_guest_mac(gmac);

        let mut r = vec![0u8; 42];
        r[0..6].copy_from_slice(&gmac);
        r[6..12].copy_from_slice(&GW_MAC);
        r[12..14].copy_from_slice(&ETH_ARP.to_be_bytes());
        r[14..16].copy_from_slice(&1u16.to_be_bytes());
        r[16..18].copy_from_slice(&ETH_IP.to_be_bytes());
        r[18] = 6;
        r[19] = 4;
        r[20..22].copy_from_slice(&2u16.to_be_bytes());
        r[22..28].copy_from_slice(&GW_MAC);
        r[28..32].copy_from_slice(&tip.to_be_bytes());
        r[32..38].copy_from_slice(&gmac);
        r[38..42].copy_from_slice(&sip.to_be_bytes());
        self.emit_ctrl(r);
    }

    fn handle_ipv4(self: &Arc<Self>, f: &[u8]) {
        if f.len() < ETH_HDR_LEN + IPV4_MIN_HDR_LEN
            || f.len() > TX_TSO_MAX_FRAME_LEN
            || (f[14] >> 4) != 4
        {
            return;
        }
        let ihl = ((f[14] & 0x0f) as usize) * 4;
        if ihl < IPV4_MIN_HDR_LEN || ETH_HDR_LEN + ihl > f.len() {
            return;
        }
        let total = u16::from_be_bytes([f[16], f[17]]) as usize;
        let frag = u16::from_be_bytes([f[20], f[21]]);
        if (frag & 0x3fff) != 0 {
            return;
        }
        let proto = f[23];
        let src = u32::from_be_bytes([f[26], f[27], f[28], f[29]]);
        let dst = u32::from_be_bytes([f[30], f[31], f[32], f[33]]);
        let l4 = ETH_HDR_LEN + ihl;
        let (end, is_gso_zero_len) = if total == 0 {
            // Linux `NETIF_F_TSO` / `GSO` zero-length IPv4 marker: derive L4 payload bounds
            // from the frame length. Only valid for TCP; UDP/ICMP must carry a real total_len.
            if proto != PROTO_TCP {
                return;
            }
            (f.len(), true)
        } else {
            if total < ihl || ETH_HDR_LEN + total > f.len() {
                return;
            }
            (ETH_HDR_LEN + total, false)
        };
        {
            let mut gmac = [0u8; 6];
            gmac.copy_from_slice(&f[6..12]);
            self.set_guest_mac(gmac);
        }
        match proto {
            PROTO_TCP => self.handle_tcp(f, src, dst, l4, end, is_gso_zero_len),
            PROTO_UDP => self.handle_udp(f, src, dst, l4, end),
            PROTO_ICMP => self.handle_icmp(f, src, dst, l4, end),
            _ => {}
        }
    }

    fn write_ip_header(
        &self,
        f: &mut Vec<u8>,
        src: u32,
        dst: u32,
        proto: u8,
        l4_len: usize,
        dst_mac: Option<[u8; 6]>,
    ) {
        let gmac = dst_mac.unwrap_or_else(|| self.mac());
        let ip_id = self.ip_id.fetch_add(1, Ordering::Relaxed);
        let total_len = 34 + l4_len;
        f.clear();
        f.resize(total_len, 0);
        f[0..6].copy_from_slice(&gmac);
        f[6..12].copy_from_slice(&GW_MAC);
        f[12..14].copy_from_slice(&ETH_IP.to_be_bytes());
        f[14] = 0x45;
        f[16..18].copy_from_slice(&((20 + l4_len) as u16).to_be_bytes());
        f[18..20].copy_from_slice(&ip_id.to_be_bytes());
        f[20..22].copy_from_slice(&0x4000u16.to_be_bytes());
        f[22] = 64;
        f[23] = proto;
        f[26..30].copy_from_slice(&src.to_be_bytes());
        f[30..34].copy_from_slice(&dst.to_be_bytes());
        let csum = fold_checksum(sum16(&f[14..34], 0));
        f[24..26].copy_from_slice(&csum.to_be_bytes());
    }

    fn build_ip_frame(
        &self,
        src: u32,
        dst: u32,
        proto: u8,
        l4_len: usize,
        dst_mac: Option<[u8; 6]>,
    ) -> Vec<u8> {
        let mut f = Vec::with_capacity(34 + l4_len);
        self.write_ip_header(&mut f, src, dst, proto, l4_len, dst_mac);
        f
    }

    fn send_udp(
        &self,
        src: u32,
        sport: u16,
        dst: u32,
        dport: u16,
        payload: &[u8],
        dst_mac: Option<[u8; 6]>,
    ) {
        let udp_len = 8 + payload.len();
        let mut f = self.build_ip_frame(src, dst, PROTO_UDP, udp_len, dst_mac);
        f[34..36].copy_from_slice(&sport.to_be_bytes());
        f[36..38].copy_from_slice(&dport.to_be_bytes());
        f[38..40].copy_from_slice(&(udp_len as u16).to_be_bytes());
        f[42..42 + payload.len()].copy_from_slice(payload);
        let mut csum = l4_checksum(&f[34..34 + udp_len], src, dst, PROTO_UDP);
        if csum == 0 {
            csum = 0xffff;
        }
        f[40..42].copy_from_slice(&csum.to_be_bytes());
        self.emit_ctrl(f);
    }

    #[allow(clippy::too_many_arguments)]
    fn send_tcp_raw(
        &self,
        src_ip: u32,
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        wnd: u16,
        opts: &[u8],
        payload: &[u8],
    ) -> bool {
        let hl = 20 + opts.len();
        let total = hl + payload.len();
        let mut f = self.build_ip_frame(src_ip, GUEST_IP, PROTO_TCP, total, None);
        f[34..36].copy_from_slice(&sport.to_be_bytes());
        f[36..38].copy_from_slice(&dport.to_be_bytes());
        f[38..42].copy_from_slice(&seq.to_be_bytes());
        f[42..46].copy_from_slice(&(if (flags & TCP_ACK) != 0 { ack } else { 0 }).to_be_bytes());
        f[46] = ((hl / 4) as u8) << 4;
        f[47] = flags;
        f[48..50].copy_from_slice(&wnd.to_be_bytes());
        if !opts.is_empty() {
            f[54..54 + opts.len()].copy_from_slice(opts);
        }
        if !payload.is_empty() {
            f[34 + hl..34 + hl + payload.len()].copy_from_slice(payload);
        }
        // Compute valid RFC 793 TCP checksum on control/raw packets (zero-payload headers are
        // 20-28 B, ~2 ns, keeping legacy non-offload stacks 100% compliant).
        let tcp_csum = l4_checksum(&f[34..34 + total], src_ip, GUEST_IP, PROTO_TCP);
        f[50..52].copy_from_slice(&tcp_csum.to_be_bytes());
        if payload.is_empty() {
            if (flags & TCP_FIN) != 0 {
                self.emit_ordered_ctrl(f)
            } else {
                self.emit_ctrl(f)
            }
        } else {
            self.emit(f)
        }
    }

    /// Zero-intermediate-copy, zero-payload-memset TCP data segment emitter directly from
    /// `sendq` using recycled `frame_pool` buffers. Writes a valid RFC 791 IPv4 header
    /// checksum on every frame; skips host L4 TCP payload checksum when `skip_tcp_csum`
    /// is negotiated (`kwnet` `CHECKSUM_UNNECESSARY`), and computes full RFC 793 TCP
    /// checksum on legacy non-GRO fallback frames.
    ///
    /// Caller raises the guest net IRQ once after flushing a batch.
    #[allow(clippy::too_many_arguments)]
    fn send_tcp_from_deque(
        &self,
        src_ip: u32,
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        wnd: u16,
        sendq: &VecDeque<u8>,
        off: usize,
        len: usize,
        seg_mss: usize,
        skip_tcp_csum: bool,
    ) -> bool {
        let frame_len = 54 + len;
        let mut f = {
            let mut inner = lock_or_recover(&self.inner);
            if inner.closed || !inner.rx_queue.can_push(frame_len) {
                return false;
            }
            inner
                .frame_pool
                .pop()
                .unwrap_or_else(|| Vec::with_capacity(frame_len))
        };
        f.clear();
        if f.capacity() < frame_len {
            f.reserve(frame_len);
        }

        let gmac = self.mac();
        let ip_id = self.ip_id.fetch_add(1, Ordering::Relaxed);
        let mut hdr = [0u8; 54];
        hdr[0..6].copy_from_slice(&gmac);
        hdr[6..12].copy_from_slice(&GW_MAC);
        hdr[12..14].copy_from_slice(&ETH_IP.to_be_bytes());
        hdr[14] = 0x45;
        hdr[16..18].copy_from_slice(&((40 + len) as u16).to_be_bytes());
        hdr[18..20].copy_from_slice(&ip_id.to_be_bytes());
        hdr[20..22].copy_from_slice(&0x4000u16.to_be_bytes());
        hdr[22] = 64;
        hdr[23] = PROTO_TCP;
        hdr[26..30].copy_from_slice(&src_ip.to_be_bytes());
        hdr[30..34].copy_from_slice(&GUEST_IP.to_be_bytes());
        let ip_csum = fold_checksum(sum16(&hdr[14..34], 0));
        hdr[24..26].copy_from_slice(&ip_csum.to_be_bytes());

        hdr[34..36].copy_from_slice(&sport.to_be_bytes());
        hdr[36..38].copy_from_slice(&dport.to_be_bytes());
        hdr[38..42].copy_from_slice(&seq.to_be_bytes());
        hdr[42..46].copy_from_slice(&(if (flags & TCP_ACK) != 0 { ack } else { 0 }).to_be_bytes());
        hdr[46] = 0x50;
        hdr[47] = flags;
        hdr[48..50].copy_from_slice(&wnd.to_be_bytes());

        f.extend_from_slice(&hdr);
        extend_deque_range(sendq, off, len, &mut f);

        if !skip_tcp_csum {
            let tcp_csum = l4_checksum(&f[34..], src_ip, GUEST_IP, PROTO_TCP);
            f[50..52].copy_from_slice(&tcp_csum.to_be_bytes());
        }

        {
            let mut inner = lock_or_recover(&self.inner);
            if inner.closed || !inner.rx_queue.push(f) {
                return false;
            }
            self.sync_rx_len(&mut inner);
        }

        if len > seg_mss {
            self.rx_gro_superframes.fetch_add(1, Ordering::Relaxed);
            self.rx_gro_bytes.fetch_add(len as u64, Ordering::Relaxed);
        } else {
            self.rx_mtu_frames.fetch_add(1, Ordering::Relaxed);
        }
        true
    }

    fn handle_icmp(&self, f: &[u8], src: u32, dst: u32, l4: usize, end: usize) {
        if end - l4 < 8 || f[l4] != 8 {
            return;
        }
        if dst == GW_IP || dst == DNS_IP {
            let len = end - l4;
            let mut r = self.build_ip_frame(dst, src, PROTO_ICMP, len, None);
            r[34..34 + len].copy_from_slice(&f[l4..end]);
            r[34] = 0; // Echo Reply
            r[36] = 0;
            r[37] = 0;
            let csum = fold_checksum(sum16(&r[34..34 + len], 0));
            r[36..38].copy_from_slice(&csum.to_be_bytes());
            self.emit_ctrl(r);
            return;
        }
        if dst == GUEST_IP
            || (dst >> 28) == 14
            || dst == u32::MAX
            || dst == (NET_IP | !MASK_IP)
        {
            return;
        }
        // External unicast IP: reply with ICMP Type 3 Code 13 (Administratively Prohibited)
        // sourced from GW_IP quoting the original IP header + first 8 bytes of payload.
        self.send_icmp_unreachable(f, l4, src, GW_IP, 13);
    }

    fn send_icmp_unreachable(&self, f: &[u8], l4: usize, src: u32, dst: u32, code: u8) {
        let quote_end = f.len().min(l4 + 8);
        let quote = &f[14..quote_end];
        let len = 8 + quote.len();
        let mut r = self.build_ip_frame(dst, src, PROTO_ICMP, len, None);
        r[34] = 3;
        r[35] = code;
        r[42..42 + quote.len()].copy_from_slice(quote);
        let csum = fold_checksum(sum16(&r[34..34 + len], 0));
        r[36..38].copy_from_slice(&csum.to_be_bytes());
        self.emit_ctrl(r);
    }

    fn handle_udp(self: &Arc<Self>, f: &[u8], src: u32, dst: u32, l4: usize, end: usize) {
        if end - l4 < 8 {
            return;
        }
        let sport = u16::from_be_bytes([f[l4], f[l4 + 1]]);
        let dport = u16::from_be_bytes([f[l4 + 2], f[l4 + 3]]);
        let ulen = u16::from_be_bytes([f[l4 + 4], f[l4 + 5]]) as usize;
        let pend = end.min(l4 + ulen);
        if pend < l4 + 8 {
            return;
        }
        let payload = &f[l4 + 8..pend];
        let subnet_bcast = NET_IP | !MASK_IP;
        if dport == 67 && (dst == u32::MAX || dst == GW_IP || dst == subnet_bcast) {
            self.handle_dhcp(payload);
            return;
        }
        if dport == 53 && (dst == DNS_IP || dst == GW_IP) {
            if payload.len() > 4096 {
                return;
            }
            let Some(permit) = self.dns_jobs.acquire(MAX_DNS_JOBS) else {
                return;
            };
            let q = payload.to_vec();
            let weak = Arc::downgrade(self);
            let mut inner = lock_or_recover(&self.inner);
            if inner.closed {
                return;
            }
            let task_id = inner.next_dns_task_id;
            inner.next_dns_task_id = inner.next_dns_task_id.wrapping_add(1);
            let handle = self.runtime.spawn(async move {
                let _permit = permit;
                let _guard = DnsTaskGuard {
                    weak: Weak::clone(&weak),
                    task_id,
                };
                handle_dns_query_async(weak, &q, src, sport, dst).await;
            });
            inner.dns_tasks.insert(task_id, handle.abort_handle());
            return;
        }
        if dst == u32::MAX || dst == subnet_bcast || (dst >> 28) == 14 {
            return;
        }
        self.send_icmp_unreachable(f, l4, src, dst, 3);
    }

    fn handle_dhcp(&self, p: &[u8]) {
        if p.len() < 240 || p[0] != 1 {
            return;
        }
        if u32::from_be_bytes([p[236], p[237], p[238], p[239]]) != 0x6382_5363 {
            return;
        }
        let mut msg_type = 0u8;
        let mut i = 240usize;
        while i < p.len() && p[i] != 255 {
            if p[i] == 0 {
                i += 1;
                continue;
            }
            if i + 2 > p.len() {
                break;
            }
            let len = p[i + 1] as usize;
            if p[i] == 53 && len >= 1 && i + 2 < p.len() {
                msg_type = p[i + 2];
            }
            i += 2 + len;
        }
        let reply_type = match msg_type {
            1 => 2,
            3 | 8 => 5,
            _ => return,
        };

        let mut opts = Vec::with_capacity(64);
        opts.extend_from_slice(&[53, 1, reply_type, 54, 4]);
        opts.extend_from_slice(&GW_IP.to_be_bytes());
        if msg_type != 8 {
            opts.extend_from_slice(&[51, 4]);
            opts.extend_from_slice(&86400u32.to_be_bytes());
        }
        opts.extend_from_slice(&[1, 4]);
        opts.extend_from_slice(&MASK_IP.to_be_bytes());
        opts.extend_from_slice(&[3, 4]);
        opts.extend_from_slice(&GW_IP.to_be_bytes());
        opts.extend_from_slice(&[6, 4]);
        opts.extend_from_slice(&DNS_IP.to_be_bytes());
        opts.extend_from_slice(&[28, 4]);
        opts.extend_from_slice(&(NET_IP | !MASK_IP).to_be_bytes());
        opts.push(255);

        let mut r = vec![0u8; 240 + opts.len()];
        r[0] = 2;
        r[1] = 1;
        r[2] = 6;
        r[4..8].copy_from_slice(&p[4..8]);
        r[10..12].copy_from_slice(&p[10..12]);
        r[12..16].copy_from_slice(&p[12..16]);
        if msg_type != 8 {
            r[16..20].copy_from_slice(&GUEST_IP.to_be_bytes());
        }
        r[20..24].copy_from_slice(&GW_IP.to_be_bytes());
        r[28..44].copy_from_slice(&p[28..44]);
        r[236..240].copy_from_slice(&0x6382_5363u32.to_be_bytes());
        r[240..].copy_from_slice(&opts);

        if reply_type == 5 {
            let mut chaddr = [0u8; 6];
            chaddr.copy_from_slice(&p[28..34]);
            self.set_guest_mac(chaddr);
        }
        self.send_udp(GW_IP, 67, u32::MAX, 68, &r, Some([0xff; 6]));
    }

    #[cfg(test)]
    fn handle_dns_query(&self, q: &[u8], src: u32, sport: u16, dst: u32) {
        self.handle_dns_query_with(q, src, sport, dst, resolve_ipv4_system);
    }

    #[cfg(test)]
    fn handle_dns_query_with<F>(&self, q: &[u8], src: u32, sport: u16, dst: u32, resolver: F)
    where
        F: FnOnce(&str) -> DnsLookupResult,
    {
        let Some(parsed) = parse_dns_query(q) else {
            return;
        };
        let (rcode, addrs) = match self.precheck_dns_query(&parsed) {
            DnsPrecheck::Immediate(rcode, addrs) => (rcode, addrs),
            DnsPrecheck::Resolve {
                policy,
                domain_allowed,
            } => {
                let result = resolver(&parsed.name);
                self.finalize_dns_lookup(&policy, &parsed.name, domain_allowed, result)
            }
        };
        self.emit_dns_reply(q, parsed.qend, src, sport, dst, rcode, &addrs);
    }

    fn precheck_dns_query(&self, parsed: &ParsedDnsQuery) -> DnsPrecheck {
        let policy = self.current_policy();
        match policy.check_domain(&parsed.name) {
            Err(reason) => {
                if parsed.qtype == 1 {
                    self.record_blocked(&format!("{}:53", parsed.name), &reason);
                }
                DnsPrecheck::Immediate(5, Vec::new()) // REFUSED
            }
            Ok(domain_allowed) if parsed.qtype == 1 && parsed.qclass == 1 => {
                if let Ok(ip) = parsed.name.parse::<Ipv4Addr>() {
                    match policy.check_ip(IpAddr::V4(ip), domain_allowed) {
                        Ok(()) => {
                            self.remember_dns(u32::from(ip), &parsed.name);
                            DnsPrecheck::Immediate(0, vec![ip])
                        }
                        Err(reason) => {
                            self.record_blocked(&format!("{}:53", parsed.name), &reason);
                            DnsPrecheck::Immediate(5, Vec::new())
                        }
                    }
                } else if policy.default_deny && !domain_allowed {
                    let reason = NetworkDeniedReason::NotAllowlisted(parsed.name.clone());
                    self.record_blocked(&format!("{}:53", parsed.name), &reason);
                    DnsPrecheck::Immediate(5, Vec::new())
                } else {
                    DnsPrecheck::Resolve {
                        policy,
                        domain_allowed,
                    }
                }
            }
            Ok(_) => {
                // Return NOERROR with 0 answers for AAAA / other record types for instant IPv4 fallback.
                DnsPrecheck::Immediate(0, Vec::new())
            }
        }
    }

    fn finalize_dns_lookup(
        &self,
        policy: &NetworkPolicy,
        name: &str,
        domain_allowed: bool,
        result: DnsLookupResult,
    ) -> (u16, Vec<Ipv4Addr>) {
        match result {
            DnsLookupResult::Ipv4(raw_ips) if !raw_ips.is_empty() => {
                let mut allowed = Vec::new();
                let mut last_denied = None;
                for ip in raw_ips {
                    match policy.check_ip(IpAddr::V4(ip), domain_allowed) {
                        Ok(()) => allowed.push(ip),
                        Err(reason) => last_denied = Some(reason),
                    }
                }
                if allowed.is_empty() {
                    if let Some(reason) = last_denied {
                        self.record_blocked(&format!("{name}:53"), &reason);
                    }
                    (5, Vec::new())
                } else {
                    for ip in &allowed {
                        self.remember_dns(u32::from(*ip), name);
                    }
                    (0, allowed)
                }
            }
            DnsLookupResult::Ipv6Only => (0, Vec::new()), // NOERROR empty for fast fallback
            DnsLookupResult::Ipv4(_) | DnsLookupResult::NxDomain => (3, Vec::new()), // NXDOMAIN
            DnsLookupResult::ServFail => (2, Vec::new()), // SERVFAIL
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_dns_reply(
        &self,
        q: &[u8],
        qend: usize,
        src: u32,
        sport: u16,
        dst: u32,
        rcode: u16,
        addrs: &[Ipv4Addr],
    ) {
        let mut r = Vec::with_capacity(qend + addrs.len() * 16);
        r.extend_from_slice(&q[..qend]);
        let flags: u16 = ((u16::from(q[2]) & 1) << 8) | 0x8080 | rcode;
        r[2..4].copy_from_slice(&flags.to_be_bytes());
        r[6..8].copy_from_slice(&(addrs.len() as u16).to_be_bytes());
        r[8..10].copy_from_slice(&0u16.to_be_bytes());
        r[10..12].copy_from_slice(&0u16.to_be_bytes());
        for ip in addrs {
            r.extend_from_slice(&0xc00cu16.to_be_bytes());
            r.extend_from_slice(&1u16.to_be_bytes());
            r.extend_from_slice(&1u16.to_be_bytes());
            r.extend_from_slice(&60u32.to_be_bytes());
            r.extend_from_slice(&4u16.to_be_bytes());
            r.extend_from_slice(&ip.octets());
        }
        self.send_udp(dst, 53, src, sport, &r, None);
    }

    fn handle_tcp(
        self: &Arc<Self>,
        f: &[u8],
        src_ip: u32,
        dst_ip: u32,
        l4: usize,
        end: usize,
        is_gso_zero_len: bool,
    ) {
        if end - l4 < TCP_MIN_HDR_LEN {
            return;
        }
        let hl = ((f[l4 + 12] >> 4) as usize) * 4;
        if hl < TCP_MIN_HDR_LEN || l4 + hl > end {
            return;
        }
        let payload = &f[l4 + hl..end];
        let is_tso_frame = is_gso_zero_len || payload.len() > TCP_STANDARD_MSS;
        let used_hw_csum = if is_tso_frame {
            self.guest_tx_tso_seen.store(true, Ordering::Release);
            true
        } else {
            // Normal-sized TCP frames: accept `NETIF_F_HW_CSUM` (`CHECKSUM_PARTIAL` pseudo-header
            // sum or zero) in O(1) without scanning payload; validate full RFC 793 checksum on
            // software-checksummed frames so corrupted normal segments are dropped safely.
            let raw_csum = u16::from_be_bytes([f[l4 + 16], f[l4 + 17]]);
            let hw = raw_csum == 0
                || raw_csum == tcp_partial_pseudo_csum(src_ip, dst_ip, end - l4)
                || raw_csum == tcp_partial_pseudo_csum(src_ip, dst_ip, 0);
            if !hw && l4_checksum(&f[l4..end], src_ip, dst_ip, PROTO_TCP) != 0 {
                return;
            }
            hw
        };
        let sport = u16::from_be_bytes([f[l4], f[l4 + 1]]);
        let dport = u16::from_be_bytes([f[l4 + 2], f[l4 + 3]]);
        let seq = u32::from_be_bytes([f[l4 + 4], f[l4 + 5], f[l4 + 6], f[l4 + 7]]);
        let ack = u32::from_be_bytes([f[l4 + 8], f[l4 + 9], f[l4 + 10], f[l4 + 11]]);
        let flags = f[l4 + 13];
        let win = u16::from_be_bytes([f[l4 + 14], f[l4 + 15]]);

        let key = TcpKey {
            gport: sport,
            dst_ip,
            dst_port: dport,
        };
        let existing = lock_or_recover(&self.inner).tcp.get(&key).cloned();

        if (flags & (TCP_SYN | TCP_ACK | TCP_RST)) == TCP_SYN {
            if let Some(c) = existing {
                let same_irs = lock_or_recover(&c).irs == seq;
                if same_irs {
                    self.tcp_segment(&c, seq, ack, flags, win, payload);
                    return;
                }
                self.close_conn(&c);
            }

            let mut mss = 536usize;
            let mut wscale: Option<u8> = None;
            let mut i = l4 + 20;
            while i < l4 + hl {
                let kind = f[i];
                if kind == 0 {
                    break;
                }
                if kind == 1 {
                    i += 1;
                    continue;
                }
                if i + 2 > l4 + hl {
                    break;
                }
                let olen = (f[i + 1] as usize).max(2);
                if i + olen > l4 + hl {
                    break;
                }
                if kind == 2 && olen >= 4 {
                    mss = (u16::from_be_bytes([f[i + 2], f[i + 3]]) as usize).clamp(536, 1460);
                } else if kind == 3 && olen >= 3 {
                    wscale = Some(f[i + 2].min(14));
                }
                i += olen;
            }

            let policy = self.current_policy();
            let cached = self.lookup_dns_cache(dst_ip);
            if let Err(reason) =
                self.authorize_tcp_target(&policy, dst_ip, dport, cached.as_deref())
            {
                let host_label = cached
                    .unwrap_or_else(|| Ipv4Addr::from(dst_ip).to_string());
                self.record_blocked(&format!("{host_label}:{dport}"), &reason);
                self.send_tcp_raw(
                    dst_ip,
                    dport,
                    sport,
                    0,
                    seq.wrapping_add(1),
                    TCP_RST | TCP_ACK,
                    0,
                    &[],
                    &[],
                );
                return;
            }

            let Some(permit) = self.connections.acquire(MAX_TCP_CONNS) else {
                self.send_tcp_raw(
                    dst_ip,
                    dport,
                    sport,
                    0,
                    seq.wrapping_add(1),
                    TCP_RST | TCP_ACK,
                    0,
                    &[],
                    &[],
                );
                return;
            };

            let mut iss_bytes = [0u8; 4];
            fill_random_best_effort(&mut iss_bytes);
            let iss = u32::from_le_bytes(iss_bytes);
            let rcv_wscale = if wscale.is_some() { 4 } else { 0 };
            let snd_wscale = wscale.unwrap_or(0);

            let now = Instant::now();
            let conn = Arc::new(Mutex::new(TcpConn {
                _permit: permit,
                key,
                domain: cached,
                opened_at: now,
                last_activity: now,
                bytes_tx: 0,
                bytes_rx: 0,
                upstream_tx: VecDeque::new(),
                upstream_fin: false,
                upstream_fin_sent: false,
                close_after_tx_drain: false,
                tx_stalled_on_rxq: false,
                tx_notify: Arc::new(Notify::new()),
                rx_notify: Arc::new(Notify::new()),
                irs: seq,
                rcv_nxt: seq.wrapping_add(1),
                iss,
                snd_una: iss,
                snd_nxt: iss,
                mss,
                rx_gro_capable: used_hw_csum,
                snd_wscale,
                rcv_wscale,
                snd_wl: iss.wrapping_add(1).wrapping_add(u32::from(win)),
                snd_wl1: seq,
                snd_wl2: iss,
                sendq: VecDeque::new(),
                state: TcpState::Connecting,
                remote_eof: false,
                fin_sent: false,
                guest_fin: false,
                rto: RTO_INITIAL,
                retries: 0,
                deadline: None,
                rx_abort: None,
                tx_abort: None,
            }));

            {
                let mut inner = lock_or_recover(&self.inner);
                if inner.closed || inner.tcp.contains_key(&key) {
                    return;
                }
                inner.tcp.insert(key, Arc::clone(&conn));
                self.timer_wakeup.set_has_tcp(true);
            }

            let weak = Arc::downgrade(self);
            let worker = Arc::clone(&conn);
            let handle = self.runtime.spawn(async move {
                drive_tcp_connect(weak, worker).await;
            });
            {
                let mut c = lock_or_recover(&conn);
                if c.state == TcpState::Closed {
                    handle.abort();
                } else {
                    c.rx_abort = Some(handle.abort_handle());
                }
            }
            return;
        }

        if let Some(c) = existing {
            self.tcp_segment(&c, seq, ack, flags, win, payload);
            return;
        }

        if (flags & TCP_RST) != 0 {
            return;
        }
        if (flags & TCP_ACK) != 0 {
            self.send_tcp_raw(dst_ip, dport, sport, ack, 0, TCP_RST, 0, &[], &[]);
        } else {
            let rcv =
                seq.wrapping_add(payload.len() as u32 + if (flags & TCP_FIN) != 0 { 1 } else { 0 });
            self.send_tcp_raw(dst_ip, dport, sport, 0, rcv, TCP_RST | TCP_ACK, 0, &[], &[]);
        }
    }

    fn send_syn_ack_locked(&self, c: &mut TcpConn) {
        let mut opts = vec![2, 4, 0x05, 0xb4];
        if c.snd_wscale > 0 || c.rcv_wscale > 0 {
            opts.extend_from_slice(&[1, 3, 3, c.rcv_wscale]);
        }
        let wnd = c.rcv_wnd();
        self.send_tcp_raw(
            c.key.dst_ip,
            c.key.dst_port,
            c.key.gport,
            c.iss,
            c.rcv_nxt,
            TCP_SYN | TCP_ACK,
            wnd,
            &opts,
            &[],
        );
        c.snd_nxt = c.iss.wrapping_add(1);
        c.deadline = Some(Instant::now() + c.rto);
    }

    fn flush_locked(&self, c: &mut TcpConn) {
        if c.state != TcpState::Established {
            return;
        }
        let was_stalled = c.tx_stalled_on_rxq;
        c.tx_stalled_on_rxq = false;
        let mut sent = false;
        let mut sent_data = false;
        let mut frames_sent = 0u32;
        let mut sent_psh = false;
        let mut fin_emitted = false;
        let mut queue_full = false;
        let (_gro_enabled, max_seg, skip_tcp_csum) = self.effective_rx_gro(c);
        let seg_mss = c.mss.clamp(536, TCP_STANDARD_MSS);
        loop {
            let off = seq_diff(c.snd_nxt, c.snd_una);
            if off < 0 {
                break;
            }
            let off_u = off as usize;
            let unsent = c.sendq.len().saturating_sub(off_u);
            let room = seq_diff(c.snd_wl, c.snd_nxt);
            if unsent == 0 || room <= 0 {
                break;
            }
            let n = unsent.min(room as usize).min(max_seg);
            let is_last_in_flush = n == unsent || n == room as usize;
            let flags = if is_last_in_flush {
                TCP_PSH | TCP_ACK
            } else {
                TCP_ACK
            };
            let wnd = c.rcv_wnd();
            if !self.send_tcp_from_deque(
                c.key.dst_ip,
                c.key.dst_port,
                c.key.gport,
                c.snd_nxt,
                c.rcv_nxt,
                flags,
                wnd,
                &c.sendq,
                off_u,
                n,
                seg_mss,
                skip_tcp_csum,
            ) {
                queue_full = true;
                break;
            }
            c.snd_nxt = c.snd_nxt.wrapping_add(n as u32);
            sent = true;
            sent_data = true;
            frames_sent = frames_sent.saturating_add(1);
            if is_last_in_flush {
                sent_psh = true;
            }
        }
        if c.remote_eof && !c.fin_sent && seq_diff(c.snd_nxt, c.snd_una) as usize == c.sendq.len() {
            let wnd = c.rcv_wnd();
            self.send_tcp_raw(
                c.key.dst_ip,
                c.key.dst_port,
                c.key.gport,
                c.snd_nxt,
                c.rcv_nxt,
                TCP_FIN | TCP_ACK,
                wnd,
                &[],
                &[],
            );
            c.snd_nxt = c.snd_nxt.wrapping_add(1);
            c.fin_sent = true;
            sent = true;
            fin_emitted = true;
        }
        if sent_data && !fin_emitted {
            let flow_hash = rss_flow_hash(c.key.dst_ip, c.key.dst_port, GUEST_IP, c.key.gport);
            let should_raise = {
                let mut inner = lock_or_recover(&self.inner);
                let mut coalesce_flags = if inner.rx_irq_in_flight {
                    IrqCoalesceFlags::NAPI_IN_FLIGHT
                } else {
                    IrqCoalesceFlags::NONE
                };
                if sent_psh {
                    coalesce_flags = coalesce_flags | IrqCoalesceFlags::PSH;
                }
                let raise = self
                    .rx_irq_coalescer
                    .on_event(frames_sent, coalesce_flags)
                    .should_raise();
                if raise {
                    inner.rx_irq_in_flight = true;
                }
                raise
            };
            if should_raise {
                self.dispatch_irq(Some(flow_hash));
            }
        }
        if sent {
            c.last_activity = Instant::now();
        }
        if queue_full {
            c.tx_stalled_on_rxq = true;
            self.rx_backpressure.store(true, Ordering::SeqCst);
            let retry = Instant::now() + Duration::from_millis(20);
            c.deadline = Some(c.deadline.map_or(retry, |d| d.min(retry)));
        } else if was_stalled {
            c.deadline = if c.snd_una != c.snd_nxt
                || (!c.sendq.is_empty() && seq_diff(c.snd_wl, c.snd_nxt) <= 0)
            {
                Some(Instant::now() + c.rto)
            } else {
                None
            };
        } else if (sent || (!c.sendq.is_empty() && seq_diff(c.snd_wl, c.snd_nxt) <= 0))
            && c.deadline.is_none()
        {
            c.deadline = Some(Instant::now() + c.rto);
        }
    }

    fn tcp_segment(
        self: &Arc<Self>,
        conn: &Arc<Mutex<TcpConn>>,
        seq: u32,
        ack: u32,
        flags: u8,
        win: u16,
        payload: &[u8],
    ) {
        let mut should_close = false;

        {
            let mut c = lock_or_recover(conn);
            if c.state == TcpState::Closed {
                return;
            }
            if (flags & TCP_RST) != 0 {
                should_close = true;
            } else if (flags & TCP_SYN) != 0 {
                if c.state == TcpState::SynRcvd {
                    c.snd_nxt = c.iss;
                    self.send_syn_ack_locked(&mut c);
                }
            } else if (flags & TCP_ACK) != 0 && c.state != TcpState::Connecting {
                if seq_lt(c.snd_una, ack) && seq_le(ack, c.snd_nxt) {
                    let mut n = seq_diff(ack, c.snd_una);
                    if c.state == TcpState::SynRcvd {
                        c.state = TcpState::Established;
                        c.last_activity = Instant::now();
                        n -= 1;
                    }
                    if c.fin_sent && ack == c.snd_nxt {
                        n -= 1;
                    }
                    if n > 0 {
                        let was_full = c.sendq.len() >= SNDBUF_HIGH;
                        let drop_n = (n as usize).min(c.sendq.len());
                        if drop_n == c.sendq.len() {
                            c.sendq.clear();
                        } else {
                            c.sendq.drain(..drop_n);
                        }
                        if was_full && c.sendq.len() < SNDBUF_HIGH {
                            c.rx_notify.notify_one();
                        }
                    }
                    c.snd_una = ack;
                    c.retries = 0;
                    c.rto = RTO_INITIAL;
                    c.deadline = if c.snd_una != c.snd_nxt {
                        Some(Instant::now() + c.rto)
                    } else {
                        None
                    };
                }

                if c.state == TcpState::Established {
                    let scaled_win = u32::from(win) << c.snd_wscale;
                    let cur_win = u32::try_from(seq_diff(c.snd_wl, ack)).unwrap_or(0);
                    if seq_le(c.snd_una, ack)
                        && seq_le(ack, c.snd_nxt)
                        && (seq_lt(c.snd_wl1, seq)
                            || (c.snd_wl1 == seq
                                && (seq_lt(c.snd_wl2, ack)
                                    || (c.snd_wl2 == ack && scaled_win > cur_win))))
                    {
                        let prev_wl = c.snd_wl;
                        let new_wl = ack.wrapping_add(scaled_win);
                        c.snd_wl = new_wl;
                        c.snd_wl1 = seq;
                        c.snd_wl2 = ack;
                        if seq_lt(prev_wl, new_wl) {
                            c.rto = RTO_INITIAL;
                            c.retries = 0;
                            if c.snd_una == c.snd_nxt {
                                c.deadline = None;
                            }
                        }
                    }
                    if c.snd_una == c.snd_nxt {
                        c.retries = 0;
                    }

                    let mut need_ack = false;
                    let mut notify_tx = false;
                    let has_fin = (flags & TCP_FIN) != 0;
                    if !payload.is_empty() || has_fin {
                        let skip = seq_diff(c.rcv_nxt, seq);
                        let total_seg = payload.len() as i32 + i32::from(has_fin);
                        if skip >= 0 && skip < total_seg {
                            let start = (skip as usize).min(payload.len());
                            let slice = &payload[start..];
                            let mut consumed_all_payload = true;
                            if !slice.is_empty() && !c.guest_fin {
                                let room = RCVBUF.saturating_sub(c.upstream_tx.len());
                                let accept = slice.len().min(room);
                                if accept < slice.len() {
                                    consumed_all_payload = false;
                                }
                                if accept > 0 {
                                    c.upstream_tx.extend(&slice[..accept]);
                                    c.bytes_tx += accept as u64;
                                    c.last_activity = Instant::now();
                                    c.rcv_nxt = c.rcv_nxt.wrapping_add(accept as u32);
                                    notify_tx = true;
                                }
                            }
                            if has_fin && consumed_all_payload && !c.guest_fin {
                                c.guest_fin = true;
                                c.upstream_fin = true;
                                c.rcv_nxt = c.rcv_nxt.wrapping_add(1);
                                notify_tx = true;
                            }
                        }
                        need_ack = true;
                    } else if seq == c.rcv_nxt.wrapping_sub(1) {
                        // RFC 1122 TCP keepalive probe (seq == rcv_nxt - 1, 0 bytes).
                        c.last_activity = Instant::now();
                        need_ack = true;
                    }

                    if notify_tx {
                        c.tx_notify.notify_one();
                    }

                    let before = c.snd_nxt;
                    self.flush_locked(&mut c);
                    if need_ack && c.snd_nxt == before {
                        let wnd = c.rcv_wnd();
                        self.send_tcp_raw(
                            c.key.dst_ip,
                            c.key.dst_port,
                            c.key.gport,
                            c.snd_nxt,
                            c.rcv_nxt,
                            TCP_ACK,
                            wnd,
                            &[],
                            &[],
                        );
                    }
                    if c.guest_fin && c.fin_sent && c.snd_una == c.snd_nxt {
                        if c.upstream_tx.is_empty() && c.upstream_fin_sent {
                            should_close = true;
                        } else {
                            c.close_after_tx_drain = true;
                            c.tx_notify.notify_one();
                        }
                    }
                }
            }
        }

        if should_close {
            self.close_conn(conn);
        }
    }

    fn tick_timers(&self) {
        self.rx_backpressure.store(false, Ordering::SeqCst);
        if self.rx_irq_coalescer.poll_flush_expired() {
            lock_or_recover(&self.inner).rx_irq_in_flight = true;
            self.dispatch_irq(None);
        }
        let now = Instant::now();
        let conns: Vec<Arc<Mutex<TcpConn>>> = lock_or_recover(&self.inner)
            .tcp
            .values()
            .cloned()
            .collect();
        for conn in conns {
            let mut should_reject = false;
            {
                let mut c = lock_or_recover(&conn);
                if c.state == TcpState::Closed {
                    continue;
                }
                if (c.state == TcpState::Connecting
                    && c.opened_at.elapsed() > Duration::from_secs(30))
                    || (c.state == TcpState::Established
                        && c.bytes_tx == 0
                        && c.bytes_rx == 0
                        && c.last_activity.elapsed() > Duration::from_secs(120))
                {
                    drop(c);
                    self.reject_conn(&conn);
                    continue;
                }
                if c.tx_stalled_on_rxq {
                    self.flush_locked(&mut c);
                    if c.tx_stalled_on_rxq {
                        continue;
                    }
                }
                let Some(dl) = c.deadline else { continue };
                if now < dl {
                    continue;
                }
                c.deadline = None;
                c.retries += 1;
                if c.retries > MAX_RETRIES {
                    should_reject = true;
                } else {
                    c.rto = (c.rto * 2).min(RTO_MAX);
                    if c.state == TcpState::SynRcvd {
                        c.snd_nxt = c.iss;
                        self.send_syn_ack_locked(&mut c);
                    } else if seq_diff(c.snd_nxt, c.snd_una) > 0 {
                        c.snd_nxt = c.snd_una;
                        c.fin_sent = false;
                        self.flush_locked(&mut c);
                    } else if !c.sendq.is_empty() {
                        let wnd = c.rcv_wnd();
                        self.send_tcp_raw(
                            c.key.dst_ip,
                            c.key.dst_port,
                            c.key.gport,
                            c.snd_una.wrapping_sub(1),
                            c.rcv_nxt,
                            TCP_ACK,
                            wnd,
                            &[],
                            &[],
                        );
                        c.deadline = Some(now + c.rto);
                    }
                }
            }
            if should_reject {
                self.reject_conn(&conn);
            }
        }
    }

    fn close_conn_for_rst(
        &self,
        conn: &Arc<Mutex<TcpConn>>,
    ) -> Option<(TcpKey, u32, u32, TcpState)> {
        let (info, (rx_abort, tx_abort)) = {
            let mut c = lock_or_recover(conn);
            if c.state == TcpState::Closed {
                return None;
            }
            let prev_state = c.state;
            let res = (c.key, c.snd_nxt, c.rcv_nxt, prev_state);
            c.state = TcpState::Closed;
            c.deadline = None;
            c.tx_stalled_on_rxq = false;
            c.upstream_tx.clear();
            c.tx_notify.notify_waiters();
            c.rx_notify.notify_waiters();
            let aborts = c.take_abort_handles();
            (res, aborts)
        };
        if let Some(h) = rx_abort {
            h.abort();
        }
        if let Some(h) = tx_abort {
            h.abort();
        }
        let key = info.0;
        let mut inner = lock_or_recover(&self.inner);
        if inner.tcp.get(&key).is_some_and(|cur| Arc::ptr_eq(cur, conn)) {
            inner.tcp.remove(&key);
        }
        if inner.tcp.is_empty() {
            self.timer_wakeup.set_has_tcp(false);
        }
        Some(info)
    }

    fn reject_conn(&self, conn: &Arc<Mutex<TcpConn>>) {
        if let Some((key, snd_nxt, rcv_nxt, prev_state)) = self.close_conn_for_rst(conn) {
            let seq = if prev_state == TcpState::Connecting {
                0
            } else {
                snd_nxt
            };
            self.send_tcp_raw(
                key.dst_ip,
                key.dst_port,
                key.gport,
                seq,
                rcv_nxt,
                TCP_RST | TCP_ACK,
                0,
                &[],
                &[],
            );
        }
    }

    fn close_conn(&self, conn: &Arc<Mutex<TcpConn>>) {
        let _ = self.close_conn_for_rst(conn);
    }
}


mod dns_sniff;
#[allow(unused_imports)]
use dns_sniff::*;

#[cfg(test)]
mod tests;
