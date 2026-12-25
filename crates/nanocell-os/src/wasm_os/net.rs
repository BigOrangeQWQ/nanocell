//! Pure-Rust user-space SLiRP IPv4 NAT network stack (`wasm_driver_net_*`) enforcing
//! Nanocell's [`NetworkPolicy`] (domain/CIDR allow & deny rules, SSRF private-network
//! blocking, optional HTTP `CONNECT` proxy tunneling, and per-exec [`NetworkBlockTracker`]
//! telemetry).

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

use nanocell_engine::{
    NetworkBlockTracker, NetworkDeniedReason, NetworkPolicy, establish_http_connect_tunnel_sync,
};

use crate::wasm_os::sync_util::{
    FrameQueue, WorkerPermit, Workers, condvar_wait, condvar_wait_timeout,
    fill_random_best_effort, lock_or_recover, read_or_recover, write_or_recover,
};

const ETH_ARP: u16 = 0x0806;
const ETH_IP: u16 = 0x0800;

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

const RCVBUF: usize = 262_144;
const SNDBUF_HIGH: usize = 524_288;
const MAX_CTRL_RX_FRAMES: usize = 2048;
const MAX_TCP_CONNS: usize = 64;
const MAX_DNS_JOBS: usize = 8;
const RTO_INITIAL: Duration = Duration::from_millis(800);
const RTO_MAX: Duration = Duration::from_secs(8);
const MAX_RETRIES: u32 = 8;
const DNS_CACHE_TTL: Duration = Duration::from_secs(300);
const SNIFF_TLS_MAX_BYTES: usize = 16 * 1024;
const SNIFF_HTTP_MAX_BYTES: usize = 8 * 1024;

type RaiseIrqFn = Arc<dyn Fn() + Send + Sync>;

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
    tx_cv: Arc<Condvar>,
    irs: u32,
    rcv_nxt: u32,
    iss: u32,
    snd_una: u32,
    snd_nxt: u32,
    mss: usize,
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
    stream: Option<TcpStream>,
}

impl TcpConn {
    fn enqueue(&mut self, data: &[u8]) -> bool {
        if data.len() > (SNDBUF_HIGH + 65_536).saturating_sub(self.sendq.len()) {
            return false;
        }
        self.sendq.extend(data);
        true
    }

    fn rcv_wnd(&self) -> u16 {
        let avail = RCVBUF.saturating_sub(self.upstream_tx.len());
        (avail >> self.rcv_wscale).min(65_535) as u16
    }
}

struct NetInner {
    guest_mac: [u8; 6],
    ip_id: u16,
    ctrl_rx_queue: VecDeque<Vec<u8>>,
    rx_queue: FrameQueue,
    tcp: HashMap<TcpKey, Arc<Mutex<TcpConn>>>,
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
    cv: Condvar,
}

impl TimerWakeup {
    fn set_has_tcp(&self, has_tcp: bool) {
        let mut st = lock_or_recover(&self.state);
        if st.has_tcp != has_tcp {
            st.has_tcp = has_tcp;
            if has_tcp {
                self.cv.notify_one();
            }
        }
    }

    fn request_flush(&self) {
        let mut st = lock_or_recover(&self.state);
        if !st.stopped && st.has_tcp {
            st.flush_requested = true;
            self.cv.notify_one();
        }
    }

    fn stop(&self) {
        lock_or_recover(&self.state).stopped = true;
        self.cv.notify_all();
    }
}

/// Host user-space SLiRP NAT stack bridged to `wasm_driver_net_*` with live [`NetworkPolicy`]
/// enforcement.
pub(crate) struct SlirpNetStack {
    policy: RwLock<Arc<NetworkPolicy>>,
    tracker: RwLock<Option<Arc<NetworkBlockTracker>>>,
    inner: Mutex<NetInner>,
    guest_mac_atomic: AtomicU64,
    timer_wakeup: Arc<TimerWakeup>,
    rx_backpressure: AtomicBool,
    raise_irq: RaiseIrqFn,
    connections: Arc<Workers>,
    dns_jobs: Arc<Workers>,
    stop: AtomicBool,
}

impl Drop for SlirpNetStack {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.timer_wakeup.stop();
    }
}

impl SlirpNetStack {
    pub(crate) fn new(policy: Arc<NetworkPolicy>, raise_irq: RaiseIrqFn) -> Arc<Self> {
        let timer_wakeup = Arc::new(TimerWakeup::default());
        let stack = Arc::new(Self {
            policy: RwLock::new(policy),
            tracker: RwLock::new(None),
            inner: Mutex::new(NetInner {
                guest_mac: GUEST_MAC_DEFAULT,
                ip_id: 1,
                ctrl_rx_queue: VecDeque::new(),
                rx_queue: FrameQueue::default(),
                tcp: HashMap::new(),
                dns_cache: VecDeque::new(),
                closed: false,
            }),
            guest_mac_atomic: AtomicU64::new(mac_to_u64(GUEST_MAC_DEFAULT)),
            timer_wakeup: Arc::clone(&timer_wakeup),
            rx_backpressure: AtomicBool::new(false),
            raise_irq,
            connections: Arc::default(),
            dns_jobs: Arc::default(),
            stop: AtomicBool::new(false),
        });

        let weak = Arc::downgrade(&stack);
        let _ = std::thread::Builder::new()
            .name("nanocell-os-net-timer".into())
            .spawn(move || {
                loop {
                    {
                        let mut st = lock_or_recover(&timer_wakeup.state);
                        while !st.stopped && !st.has_tcp {
                            st = condvar_wait(&timer_wakeup.cv, st);
                        }
                        if st.stopped {
                            break;
                        }
                        if !st.flush_requested {
                            let (next_st, _) = condvar_wait_timeout(
                                &timer_wakeup.cv,
                                st,
                                Duration::from_millis(100),
                            );
                            st = next_st;
                        }
                        st.flush_requested = false;
                        if st.stopped {
                            break;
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
            });

        stack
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

    fn set_guest_mac(&self, mac: [u8; 6]) {
        let mut inner = lock_or_recover(&self.inner);
        inner.guest_mac = mac;
        self.guest_mac_atomic
            .store(mac_to_u64(mac), Ordering::Release);
    }

    pub(crate) fn mac(&self) -> [u8; 6] {
        u64_to_mac(self.guest_mac_atomic.load(Ordering::Acquire))
    }

    pub(crate) fn restore_mac(&self, mac: [u8; 6]) {
        self.set_guest_mac(mac);
    }

    pub(crate) fn rx_len(&self) -> usize {
        let inner = lock_or_recover(&self.inner);
        inner
            .ctrl_rx_queue
            .front()
            .or_else(|| inner.rx_queue.front())
            .map_or(0, Vec::len)
    }

    pub(crate) fn recv_frame(&self) -> Option<Vec<u8>> {
        let (frame, popped_data) = {
            let mut inner = lock_or_recover(&self.inner);
            if let Some(f) = inner.ctrl_rx_queue.pop_front() {
                (Some(f), false)
            } else {
                let f = inner.rx_queue.pop_front();
                let popped = f.is_some();
                (f, popped)
            }
        };
        if popped_data && self.rx_backpressure.load(Ordering::Acquire) {
            self.timer_wakeup.request_flush();
        }
        frame
    }

    pub(crate) fn send_frame(self: &Arc<Self>, frame: &[u8]) {
        if self.stop.load(Ordering::Relaxed) || frame.len() < 14 {
            return;
        }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        match ethertype {
            ETH_ARP => self.handle_arp(frame),
            ETH_IP => self.handle_ipv4(frame),
            _ => {}
        }
    }

    pub(crate) fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let conns: Vec<Arc<Mutex<TcpConn>>> = {
            let mut inner = lock_or_recover(&self.inner);
            inner.closed = true;
            inner.ctrl_rx_queue.clear();
            inner.rx_queue.clear();
            let conns = inner.tcp.drain().map(|(_, c)| c).collect();
            self.timer_wakeup.stop();
            conns
        };
        for c in conns {
            let mut cg = lock_or_recover(&c);
            cg.state = TcpState::Closed;
            cg.upstream_tx.clear();
            if let Some(s) = cg.stream.take() {
                let _ = s.shutdown(Shutdown::Both);
            }
            cg.tx_cv.notify_all();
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
                    if let Some(s) = cg.stream.take() {
                        let _ = s.shutdown(Shutdown::Both);
                    }
                    cg.tx_cv.notify_all();
                    Some(info)
                }
            };
            if let Some((key, snd_nxt, rcv_nxt)) = rst_info {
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

    fn can_emit_data(&self, frame_len: usize) -> bool {
        let inner = lock_or_recover(&self.inner);
        !inner.closed && inner.rx_queue.can_push(frame_len)
    }

    fn emit(&self, frame: Vec<u8>) -> bool {
        {
            let mut inner = lock_or_recover(&self.inner);
            if inner.closed || !inner.rx_queue.push(frame) {
                return false;
            }
        }
        (self.raise_irq)();
        true
    }

    fn emit_ctrl(&self, frame: Vec<u8>) -> bool {
        {
            let mut inner = lock_or_recover(&self.inner);
            if inner.closed || inner.ctrl_rx_queue.len() >= MAX_CTRL_RX_FRAMES {
                return false;
            }
            inner.ctrl_rx_queue.push_back(frame);
        }
        (self.raise_irq)();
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
        if f.len() < 34 || (f[14] >> 4) != 4 {
            return;
        }
        let ihl = ((f[14] & 0x0f) as usize) * 4;
        if ihl < 20 || 14 + ihl > f.len() {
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
        let l4 = 14 + ihl;
        let end = if total > 0 {
            f.len().min(14 + total)
        } else {
            f.len()
        };
        if end < l4 {
            return;
        }
        {
            let mut gmac = [0u8; 6];
            gmac.copy_from_slice(&f[6..12]);
            self.set_guest_mac(gmac);
        }
        match proto {
            PROTO_TCP => self.handle_tcp(f, dst, l4, end),
            PROTO_UDP => self.handle_udp(f, src, dst, l4, end),
            PROTO_ICMP => self.handle_icmp(f, src, dst, l4, end),
            _ => {}
        }
    }

    fn build_ip_frame(
        &self,
        src: u32,
        dst: u32,
        proto: u8,
        l4_len: usize,
        dst_mac: Option<[u8; 6]>,
    ) -> Vec<u8> {
        let (gmac, ip_id) = {
            let mut inner = lock_or_recover(&self.inner);
            inner.ip_id = inner.ip_id.wrapping_add(1);
            (inner.guest_mac, inner.ip_id)
        };
        let mut f = vec![0u8; 34 + l4_len];
        f[0..6].copy_from_slice(&dst_mac.unwrap_or(gmac));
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
        let csum = l4_checksum(&f[34..34 + total], src_ip, GUEST_IP, PROTO_TCP);
        f[50..52].copy_from_slice(&csum.to_be_bytes());
        if payload.is_empty() {
            self.emit_ctrl(f)
        } else {
            self.emit(f)
        }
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
            let stack = Arc::clone(self);
            let _ = std::thread::Builder::new()
                .name("nanocell-os-dns".into())
                .spawn(move || {
                    let _permit = permit;
                    stack.handle_dns_query(&q, src, sport, dst);
                });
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

    fn handle_dns_query(&self, q: &[u8], src: u32, sport: u16, dst: u32) {
        self.handle_dns_query_with(q, src, sport, dst, resolve_ipv4_system);
    }

    fn handle_dns_query_with<F>(&self, q: &[u8], src: u32, sport: u16, dst: u32, resolver: F)
    where
        F: FnOnce(&str) -> DnsLookupResult,
    {
        if q.len() < 12 || (q[2] & 0x80) != 0 {
            return;
        }
        if u16::from_be_bytes([q[4], q[5]]) != 1 {
            return;
        }
        let mut labels = Vec::new();
        let mut i = 12usize;
        while i < q.len() && q[i] != 0 {
            if (q[i] & 0xc0) != 0 {
                return;
            }
            let len = q[i] as usize;
            if len == 0 || len > 63 || i + 1 + len > q.len() {
                return;
            }
            let Ok(s) = std::str::from_utf8(&q[i + 1..i + 1 + len]) else {
                return;
            };
            if !is_valid_dns_label(s) {
                return;
            }
            labels.push(s.to_string());
            i += 1 + len;
        }
        if i + 5 > q.len() {
            return;
        }
        let qtype = u16::from_be_bytes([q[i + 1], q[i + 2]]);
        let qclass = u16::from_be_bytes([q[i + 3], q[i + 4]]);
        let qend = i + 5;
        let name = labels.join(".").to_ascii_lowercase();
        if name.is_empty() || name.len() > 253 {
            return;
        }

        let policy = self.current_policy();
        let (rcode, addrs): (u16, Vec<Ipv4Addr>) = match policy.check_domain(&name) {
            Err(reason) => {
                if qtype == 1 {
                    self.record_blocked(&format!("{name}:53"), &reason);
                }
                (5, Vec::new()) // REFUSED
            }
            Ok(domain_allowed) if qtype == 1 && qclass == 1 => {
                if let Ok(ip) = name.parse::<Ipv4Addr>() {
                    match policy.check_ip(IpAddr::V4(ip), domain_allowed) {
                        Ok(()) => {
                            self.remember_dns(u32::from(ip), &name);
                            (0, vec![ip])
                        }
                        Err(reason) => {
                            self.record_blocked(&format!("{name}:53"), &reason);
                            (5, Vec::new())
                        }
                    }
                } else if policy.default_deny && !domain_allowed {
                    let reason = NetworkDeniedReason::NotAllowlisted(name.clone());
                    self.record_blocked(&format!("{name}:53"), &reason);
                    (5, Vec::new())
                } else {
                    match resolver(&name) {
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
                                    self.remember_dns(u32::from(*ip), &name);
                                }
                                (0, allowed)
                            }
                        }
                        DnsLookupResult::Ipv6Only => (0, Vec::new()), // NOERROR empty for fast fallback
                        DnsLookupResult::Ipv4(_) | DnsLookupResult::NxDomain => (3, Vec::new()), // NXDOMAIN
                        DnsLookupResult::ServFail => (2, Vec::new()), // SERVFAIL
                    }
                }
            }
            Ok(_) => {
                // Return NOERROR with 0 answers for AAAA / other record types for instant IPv4 fallback.
                (0, Vec::new())
            }
        };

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

    fn handle_tcp(self: &Arc<Self>, f: &[u8], dst_ip: u32, l4: usize, end: usize) {
        if end - l4 < 20 {
            return;
        }
        let hl = ((f[l4 + 12] >> 4) as usize) * 4;
        if hl < 20 || l4 + hl > end {
            return;
        }
        let sport = u16::from_be_bytes([f[l4], f[l4 + 1]]);
        let dport = u16::from_be_bytes([f[l4 + 2], f[l4 + 3]]);
        let seq = u32::from_be_bytes([f[l4 + 4], f[l4 + 5], f[l4 + 6], f[l4 + 7]]);
        let ack = u32::from_be_bytes([f[l4 + 8], f[l4 + 9], f[l4 + 10], f[l4 + 11]]);
        let flags = f[l4 + 13];
        let win = u16::from_be_bytes([f[l4 + 14], f[l4 + 15]]);
        let payload = &f[l4 + hl..end];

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
                tx_cv: Arc::new(Condvar::new()),
                irs: seq,
                rcv_nxt: seq.wrapping_add(1),
                iss,
                snd_una: iss,
                snd_nxt: iss,
                mss,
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
                stream: None,
            }));

            {
                let mut inner = lock_or_recover(&self.inner);
                if inner.closed || inner.tcp.contains_key(&key) {
                    return;
                }
                inner.tcp.insert(key, Arc::clone(&conn));
                self.timer_wakeup.set_has_tcp(true);
            }

            let stack = Arc::clone(self);
            let worker = Arc::clone(&conn);
            if std::thread::Builder::new()
                .name(format!("nanocell-os-tcp-{sport}"))
                .spawn(move || stack.drive_tcp_connect(worker))
                .is_err()
            {
                self.close_conn(&conn);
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

    fn drive_tcp_connect(self: &Arc<Self>, conn: Arc<Mutex<TcpConn>>) {
        let (key, domain) = {
            let c = lock_or_recover(&conn);
            if c.state == TcpState::Closed {
                return;
            }
            (c.key, c.domain.clone())
        };
        let policy = self.current_policy();
        let dial_ip =
            match self.authorize_tcp_target(&policy, key.dst_ip, key.dst_port, domain.as_deref()) {
                Ok(ip) => ip,
                Err(reason) => {
                    let host_label =
                        domain.unwrap_or_else(|| Ipv4Addr::from(key.dst_ip).to_string());
                    self.record_blocked(&format!("{host_label}:{}", key.dst_port), &reason);
                    self.reject_conn(&conn);
                    return;
                }
            };

        let stream_res = if let Some(proxy_raw) = policy
            .proxy_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let target_host = domain.as_deref().unwrap_or_default();
            let authority = if target_host.is_empty() {
                format!("{dial_ip}:{}", key.dst_port)
            } else {
                format!("{target_host}:{}", key.dst_port)
            };
            establish_http_connect_tunnel_sync(proxy_raw, &authority, Duration::from_secs(15))
        } else {
            let addr = SocketAddr::V4(SocketAddrV4::new(dial_ip, key.dst_port));
            TcpStream::connect_timeout(&addr, Duration::from_secs(15))
        };

        let stream = match stream_res {
            Ok(s) => s,
            Err(_) => {
                self.reject_conn(&conn);
                return;
            }
        };
        let _ = stream.set_nodelay(true);
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
        let (Ok(reader), Ok(writer)) = (stream.try_clone(), stream.try_clone()) else {
            self.close_conn(&conn);
            return;
        };

        {
            let mut c = lock_or_recover(&conn);
            if c.state != TcpState::Connecting {
                let _ = stream.shutdown(Shutdown::Both);
                return;
            }
            c.stream = Some(stream);
            c.state = TcpState::SynRcvd;
            self.send_syn_ack_locked(&mut c);
        }

        let tx_stack = Arc::clone(self);
        let tx_conn = Arc::clone(&conn);
        if std::thread::Builder::new()
            .name(format!("nanocell-os-tcp-tx-{}", key.gport))
            .spawn(move || tx_stack.drive_upstream_tx(tx_conn, writer))
            .is_err()
        {
            self.reject_conn(&conn);
            return;
        }

        self.drive_upstream_rx(conn, reader);
    }

    fn write_upstream_chunk(
        &self,
        conn: &Arc<Mutex<TcpConn>>,
        writer: &mut TcpStream,
        data: &[u8],
    ) -> bool {
        let mut written = 0usize;
        while written < data.len() {
            match writer.write(&data[written..]) {
                Ok(0) => {
                    self.reject_conn(conn);
                    return false;
                }
                Ok(n) => {
                    written += n;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    if self.stop.load(Ordering::Relaxed)
                        || lock_or_recover(conn).state == TcpState::Closed
                    {
                        return false;
                    }
                    continue;
                }
                Err(_) => {
                    self.reject_conn(conn);
                    return false;
                }
            }
        }
        true
    }

    fn drive_upstream_tx(&self, conn: Arc<Mutex<TcpConn>>, mut writer: TcpStream) {
        let (key, tx_cv) = {
            let c = lock_or_recover(&conn);
            (c.key, Arc::clone(&c.tx_cv))
        };
        let mut sniff_done = !policy_needs_host_sniff(&self.current_policy());
        let mut sniff_buf: Vec<u8> = Vec::new();

        loop {
            let (chunk, send_fin) = {
                let mut c = lock_or_recover(&conn);
                while c.state != TcpState::Closed && c.upstream_tx.is_empty() && !c.upstream_fin {
                    c = condvar_wait(&tx_cv, c);
                }
                if c.state == TcpState::Closed {
                    return;
                }
                let take = c.upstream_tx.len().min(32_768);
                let prev_wnd = c.rcv_wnd();
                let data: Vec<u8> = c.upstream_tx.drain(..take).collect();
                let new_wnd = c.rcv_wnd();
                if take > 0 && new_wnd > prev_wnd && prev_wnd < 4096 {
                    self.send_tcp_raw(
                        c.key.dst_ip,
                        c.key.dst_port,
                        c.key.gport,
                        c.snd_nxt,
                        c.rcv_nxt,
                        TCP_ACK,
                        new_wnd,
                        &[],
                        &[],
                    );
                }
                let fin = c.upstream_fin && c.upstream_tx.is_empty();
                (data, fin)
            };

            if !sniff_done {
                if !chunk.is_empty() {
                    sniff_buf.extend_from_slice(&chunk);
                }
                match sniff_protocol_host(&sniff_buf) {
                    SniffOutcome::NeedMore
                        if !send_fin && sniff_buf.len() < SNIFF_TLS_MAX_BYTES =>
                    {
                        continue;
                    }
                    SniffOutcome::Host(host) => {
                        let policy = self.current_policy();
                        if let Err(reason) = check_sniffed_host(&policy, &host) {
                            self.record_blocked(&format!("{host}:{}", key.dst_port), &reason);
                            self.reject_conn(&conn);
                            return;
                        }
                        {
                            let mut c = lock_or_recover(&conn);
                            if c.domain.is_none() {
                                c.domain = Some(host);
                            }
                        }
                        sniff_done = true;
                        let to_write = std::mem::take(&mut sniff_buf);
                        if !to_write.is_empty()
                            && !self.write_upstream_chunk(&conn, &mut writer, &to_write)
                        {
                            return;
                        }
                    }
                    SniffOutcome::NoHost | SniffOutcome::NeedMore => {
                        sniff_done = true;
                        let to_write = std::mem::take(&mut sniff_buf);
                        if !to_write.is_empty()
                            && !self.write_upstream_chunk(&conn, &mut writer, &to_write)
                        {
                            return;
                        }
                    }
                }
            } else if !chunk.is_empty() && !self.write_upstream_chunk(&conn, &mut writer, &chunk) {
                return;
            }

            if send_fin {
                let _ = writer.shutdown(Shutdown::Write);
                let should_close = {
                    let mut c = lock_or_recover(&conn);
                    c.upstream_fin_sent = true;
                    c.close_after_tx_drain && c.upstream_tx.is_empty()
                };
                if should_close {
                    self.close_conn(&conn);
                }
                return;
            }
        }
    }

    fn drive_upstream_rx(&self, conn: Arc<Mutex<TcpConn>>, mut reader: TcpStream) {
        let mut buf = [0u8; 16_384];
        loop {
            loop {
                let (closed, full) = {
                    let c = lock_or_recover(&conn);
                    (c.state == TcpState::Closed, c.sendq.len() >= SNDBUF_HIGH)
                };
                if closed {
                    return;
                }
                if !full {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }

            match reader.read(&mut buf) {
                Ok(0) => {
                    let mut c = lock_or_recover(&conn);
                    if c.state == TcpState::Closed {
                        return;
                    }
                    c.remote_eof = true;
                    self.flush_locked(&mut c);
                    return;
                }
                Ok(n) => {
                    let mut c = lock_or_recover(&conn);
                    if c.state == TcpState::Closed {
                        return;
                    }
                    if !c.enqueue(&buf[..n]) {
                        drop(c);
                        self.reject_conn(&conn);
                        return;
                    }
                    c.bytes_rx += n as u64;
                    c.last_activity = Instant::now();
                    self.flush_locked(&mut c);
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    if self.stop.load(Ordering::Relaxed)
                        || lock_or_recover(&conn).state == TcpState::Closed
                    {
                        return;
                    }
                    continue;
                }
                Err(_) => {
                    self.reject_conn(&conn);
                    return;
                }
            }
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
        let mut queue_full = false;
        let mut stack_buf = [0u8; 2048];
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
            let n = unsent.min(room as usize).min(c.mss);
            if !self.can_emit_data(34 + 20 + n) {
                queue_full = true;
                break;
            }
            let mut heap_buf;
            let seg: &[u8] = if n <= stack_buf.len() {
                copy_deque_range(&c.sendq, off_u, &mut stack_buf[..n]);
                &stack_buf[..n]
            } else {
                heap_buf = vec![0u8; n];
                copy_deque_range(&c.sendq, off_u, &mut heap_buf);
                &heap_buf
            };
            let wnd = c.rcv_wnd();
            if !self.send_tcp_raw(
                c.key.dst_ip,
                c.key.dst_port,
                c.key.gport,
                c.snd_nxt,
                c.rcv_nxt,
                TCP_PSH | TCP_ACK,
                wnd,
                &[],
                seg,
            ) {
                queue_full = true;
                break;
            }
            c.snd_nxt = c.snd_nxt.wrapping_add(n as u32);
            sent = true;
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
                        let drop_n = (n as usize).min(c.sendq.len());
                        c.sendq.drain(..drop_n);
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
                        c.tx_cv.notify_one();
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
                            c.tx_cv.notify_one();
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
        let info = {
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
            if let Some(s) = c.stream.take() {
                let _ = s.shutdown(Shutdown::Both);
            }
            c.tx_cv.notify_all();
            res
        };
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

fn copy_deque_range(q: &VecDeque<u8>, off: usize, dst: &mut [u8]) {
    let n = dst.len();
    let (front, back) = q.as_slices();
    if off < front.len() {
        let first = n.min(front.len() - off);
        dst[..first].copy_from_slice(&front[off..off + first]);
        if first < n {
            dst[first..].copy_from_slice(&back[..n - first]);
        }
    } else {
        let back_off = off - front.len();
        dst.copy_from_slice(&back[back_off..back_off + n]);
    }
}

fn is_valid_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum DnsLookupResult {
    Ipv4(Vec<Ipv4Addr>),
    Ipv6Only,
    NxDomain,
    ServFail,
}

fn classify_resolved_addrs(addrs: impl IntoIterator<Item = SocketAddr>) -> DnsLookupResult {
    let mut v4 = Vec::new();
    let mut saw_v6 = false;
    for addr in addrs {
        match addr {
            SocketAddr::V4(a) => {
                if !v4.contains(a.ip()) {
                    v4.push(*a.ip());
                }
            }
            SocketAddr::V6(_) => {
                saw_v6 = true;
            }
        }
    }
    if !v4.is_empty() {
        DnsLookupResult::Ipv4(v4)
    } else if saw_v6 {
        DnsLookupResult::Ipv6Only
    } else {
        DnsLookupResult::NxDomain
    }
}

fn classify_dns_error(err: &std::io::Error) -> DnsLookupResult {
    if matches!(
        err.kind(),
        std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
    ) {
        return DnsLookupResult::ServFail;
    }
    let msg = err.to_string().to_ascii_lowercase();
    if msg.contains("try again")
        || msg.contains("temporary")
        || msg.contains("non-recoverable")
        || msg.contains("timed out")
        || msg.contains("timeout")
        || msg.contains("servfail")
        || msg.contains("server fail")
    {
        DnsLookupResult::ServFail
    } else {
        DnsLookupResult::NxDomain
    }
}

fn resolve_ipv4_system(name: &str) -> DnsLookupResult {
    if let Ok(ip) = name.parse::<Ipv4Addr>() {
        return DnsLookupResult::Ipv4(vec![ip]);
    }
    match (name, 0u16).to_socket_addrs() {
        Ok(addrs) => classify_resolved_addrs(addrs),
        Err(e) => classify_dns_error(&e),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SniffOutcome {
    NeedMore,
    NoHost,
    Host(String),
}

fn policy_needs_host_sniff(policy: &NetworkPolicy) -> bool {
    !policy.deny_domains.is_empty() || (policy.default_deny && !policy.allow_domains.is_empty())
}

fn check_sniffed_host(policy: &NetworkPolicy, host: &str) -> Result<(), NetworkDeniedReason> {
    match policy.check_domain(host) {
        Err(reason) => Err(reason),
        Ok(false) if policy.default_deny => {
            Err(NetworkDeniedReason::NotAllowlisted(host.to_string()))
        }
        Ok(_) => Ok(()),
    }
}

fn sniff_tls_sni(buf: &[u8]) -> SniffOutcome {
    if buf.is_empty() {
        return SniffOutcome::NeedMore;
    }
    if buf[0] != 0x16 {
        return SniffOutcome::NoHost;
    }
    if buf.len() >= 2 && buf[1] != 0x03 {
        return SniffOutcome::NoHost;
    }
    if buf.len() < 5 {
        return SniffOutcome::NeedMore;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if rec_len < 4 {
        return SniffOutcome::NoHost;
    }
    let rec_end = 5usize.saturating_add(rec_len);
    let avail = buf.len().min(rec_end);
    let need_or = |need: usize, limit: usize| -> Option<SniffOutcome> {
        if need <= avail {
            None
        } else if need <= limit && need <= SNIFF_TLS_MAX_BYTES && buf.len() < SNIFF_TLS_MAX_BYTES {
            Some(SniffOutcome::NeedMore)
        } else {
            Some(SniffOutcome::NoHost)
        }
    };

    if buf.len() > 5 && buf[5] != 0x01 {
        return SniffOutcome::NoHost;
    }
    if let Some(out) = need_or(9, rec_end) {
        return out;
    }
    if buf[5] != 0x01 {
        return SniffOutcome::NoHost;
    }
    let hs_len = ((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | (buf[8] as usize);
    let hs_end = 9usize.saturating_add(hs_len);
    let limit = hs_end.min(rec_end);

    // ClientHello: legacy_version (2) + random (32)
    let mut pos = 9usize;
    if let Some(out) = need_or(pos + 34, limit) {
        return out;
    }
    pos += 34;

    // legacy_session_id (1-byte length + bytes)
    if let Some(out) = need_or(pos + 1, limit) {
        return out;
    }
    let sid_len = buf[pos] as usize;
    pos += 1;
    if let Some(out) = need_or(pos + sid_len, limit) {
        return out;
    }
    pos += sid_len;

    // cipher_suites (2-byte length + bytes)
    if let Some(out) = need_or(pos + 2, limit) {
        return out;
    }
    let cs_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    if let Some(out) = need_or(pos + cs_len, limit) {
        return out;
    }
    pos += cs_len;

    // legacy_compression_methods (1-byte length + bytes)
    if let Some(out) = need_or(pos + 1, limit) {
        return out;
    }
    let cm_len = buf[pos] as usize;
    pos += 1;
    if let Some(out) = need_or(pos + cm_len, limit) {
        return out;
    }
    pos += cm_len;

    if pos == limit {
        return SniffOutcome::NoHost;
    }
    if let Some(out) = need_or(pos + 2, limit) {
        return out;
    }
    let ext_total = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos.saturating_add(ext_total);
    if ext_end > limit {
        return SniffOutcome::NoHost;
    }

    while pos < ext_end {
        if let Some(out) = need_or(pos + 4, ext_end) {
            return out;
        }
        let ext_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let ext_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        let next_pos = pos.saturating_add(ext_len);
        if let Some(out) = need_or(next_pos, ext_end) {
            return out;
        }
        if ext_type == 0x0000 {
            let ext = &buf[pos..next_pos];
            if ext.len() < 2 {
                return SniffOutcome::NoHost;
            }
            let list_len = u16::from_be_bytes([ext[0], ext[1]]) as usize;
            let list_end = 2usize.saturating_add(list_len).min(ext.len());
            let mut j = 2usize;
            while j + 3 <= list_end {
                let name_type = ext[j];
                let name_len = u16::from_be_bytes([ext[j + 1], ext[j + 2]]) as usize;
                j += 3;
                if j.saturating_add(name_len) > list_end {
                    break;
                }
                if name_type == 0x00
                    && let Ok(raw) = std::str::from_utf8(&ext[j..j + name_len])
                {
                    let host = raw.trim().trim_end_matches('.').to_ascii_lowercase();
                    if !host.is_empty() {
                        return SniffOutcome::Host(host);
                    }
                }
                j += name_len;
            }
            return SniffOutcome::NoHost;
        }
        pos = next_pos;
    }

    SniffOutcome::NoHost
}

fn find_crlf(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|w| w == b"\r\n")
}

fn extract_http_host_value(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() {
        return String::new();
    }
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return format!("[{}]", &rest[..end]).to_ascii_lowercase();
        }
        return s.to_ascii_lowercase();
    }
    let host = match s.rfind(':') {
        Some(idx) if s[idx + 1..].bytes().all(|b| b.is_ascii_digit()) => &s[..idx],
        _ => s,
    };
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn sniff_http_host(buf: &[u8]) -> SniffOutcome {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"PUT ",
        b"DELETE ",
        b"HEAD ",
        b"PATCH ",
        b"OPTIONS ",
        b"CONNECT ",
    ];
    if buf.is_empty() {
        return SniffOutcome::NeedMore;
    }
    let mut full_match = false;
    let mut partial_match = false;
    for m in METHODS {
        if buf.starts_with(m) {
            full_match = true;
            break;
        }
        if buf.len() < m.len() && m.starts_with(buf) {
            partial_match = true;
        }
    }
    if !full_match {
        return if partial_match {
            SniffOutcome::NeedMore
        } else {
            SniffOutcome::NoHost
        };
    }

    let capped = buf.len() >= SNIFF_HTTP_MAX_BYTES;
    let slice = &buf[..buf.len().min(SNIFF_HTTP_MAX_BYTES)];
    let Some(first_crlf) = find_crlf(slice) else {
        return if capped {
            SniffOutcome::NoHost
        } else {
            SniffOutcome::NeedMore
        };
    };

    let mut pos = first_crlf + 2;
    loop {
        let rest = &slice[pos..];
        if rest.starts_with(b"\r\n") {
            return SniffOutcome::NoHost;
        }
        let Some(rel) = find_crlf(rest) else {
            return if capped {
                SniffOutcome::NoHost
            } else {
                SniffOutcome::NeedMore
            };
        };
        let line = &rest[..rel];
        pos += rel + 2;
        if line.len() >= 5 && line[..5].eq_ignore_ascii_case(b"host:") {
            let Ok(raw) = std::str::from_utf8(&line[5..]) else {
                return SniffOutcome::NoHost;
            };
            let host = extract_http_host_value(raw);
            return if host.is_empty() {
                SniffOutcome::NoHost
            } else {
                SniffOutcome::Host(host)
            };
        }
    }
}

fn sniff_protocol_host(buf: &[u8]) -> SniffOutcome {
    match sniff_tls_sni(buf) {
        SniffOutcome::Host(h) => return SniffOutcome::Host(h),
        SniffOutcome::NeedMore => return SniffOutcome::NeedMore,
        SniffOutcome::NoHost => {}
    }
    sniff_http_host(buf)
}

fn sum16(data: &[u8], mut acc: u32) -> u32 {
    let mut i = 0;
    while i + 1 < data.len() {
        acc += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        acc += u32::from(data[i]) << 8;
    }
    acc
}

fn fold_checksum(mut acc: u32) -> u16 {
    while (acc >> 16) != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

fn l4_checksum(segment: &[u8], src: u32, dst: u32, proto: u8) -> u16 {
    let pseudo = (src >> 16)
        + (src & 0xffff)
        + (dst >> 16)
        + (dst & 0xffff)
        + u32::from(proto)
        + (segment.len() as u32);
    fold_checksum(sum16(segment, pseudo))
}

fn seq_diff(a: u32, b: u32) -> i32 {
    a.wrapping_sub(b) as i32
}

fn seq_lt(a: u32, b: u32) -> bool {
    seq_diff(a, b) < 0
}

fn seq_le(a: u32, b: u32) -> bool {
    seq_diff(a, b) <= 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use nanocell_engine::{DomainPattern, IpCidr};

    #[test]
    fn network_policy_blocks_ssrf_and_enforces_allow_deny() {
        let policy = Arc::new(NetworkPolicy {
            allow_network: true,
            block_private_networks: true,
            default_deny: false,
            deny_cidrs: vec![IpCidr::parse("1.1.1.1/32").unwrap()],
            allow_cidrs: vec![],
            deny_domains: vec![DomainPattern::parse("evil.example").unwrap()],
            allow_domains: vec![],
            proxy_url: None,
        });
        let stack = SlirpNetStack::new(Arc::clone(&policy), Arc::new(|| {}));

        // Cloud IMDS (169.254.169.254) and host loopback alias (10.0.2.2) are blocked.
        assert!(
            stack
                .authorize_tcp_target(&policy, u32::from(Ipv4Addr::new(169, 254, 169, 254)), 80, None)
                .is_err()
        );
        assert!(stack.authorize_tcp_target(&policy, GW_IP, 8080, None).is_err());

        // Denied CIDR (1.1.1.1) is blocked; public IP (8.8.8.8) is allowed.
        assert!(
            stack
                .authorize_tcp_target(&policy, u32::from(Ipv4Addr::new(1, 1, 1, 1)), 443, None)
                .is_err()
        );
        assert_eq!(
            stack
                .authorize_tcp_target(&policy, u32::from(Ipv4Addr::new(8, 8, 8, 8)), 443, None)
                .unwrap(),
            Ipv4Addr::new(8, 8, 8, 8)
        );

        // Denied domain cached on an otherwise-public IP is still blocked.
        assert!(
            stack
                .authorize_tcp_target(
                    &policy,
                    u32::from(Ipv4Addr::new(8, 8, 8, 8)),
                    443,
                    Some("evil.example")
                )
                .is_err()
        );

        assert!(is_valid_dns_label("api-v1"));
        assert!(!is_valid_dns_label("bad\r\nheader"));
        assert!(!is_valid_dns_label("bad host"));

        stack.shutdown();
    }

    fn build_dns_query(txid: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut q = Vec::with_capacity(64);
        q.extend_from_slice(&txid.to_be_bytes());
        q.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q
    }

    fn make_established_conn(stack: &SlirpNetStack, gport: u16) -> Arc<Mutex<TcpConn>> {
        let permit = stack
            .connections
            .acquire(MAX_TCP_CONNS)
            .expect("worker permit");
        let now = Instant::now();
        Arc::new(Mutex::new(TcpConn {
            _permit: permit,
            key: TcpKey {
                gport,
                dst_ip: u32::from(Ipv4Addr::new(93, 184, 216, 34)),
                dst_port: 80,
            },
            domain: None,
            opened_at: now,
            last_activity: now,
            bytes_tx: 0,
            bytes_rx: 0,
            upstream_tx: VecDeque::new(),
            upstream_fin: false,
            upstream_fin_sent: false,
            close_after_tx_drain: false,
            tx_stalled_on_rxq: false,
            tx_cv: Arc::new(Condvar::new()),
            irs: 1000,
            rcv_nxt: 1001,
            iss: 5000,
            snd_una: 5001,
            snd_nxt: 5001,
            mss: 1460,
            snd_wscale: 0,
            rcv_wscale: 0,
            snd_wl: 5001 + 4096,
            snd_wl1: 1001,
            snd_wl2: 5001,
            sendq: VecDeque::new(),
            state: TcpState::Established,
            remote_eof: false,
            fin_sent: false,
            guest_fin: false,
            rto: RTO_INITIAL,
            retries: 0,
            deadline: None,
            stream: None,
        }))
    }

    #[test]
    fn drop_without_shutdown_terminates_timer_thread() {
        let policy = Arc::new(NetworkPolicy::default());
        let stack = SlirpNetStack::new(policy, Arc::new(|| {}));
        let weak = Arc::downgrade(&stack);
        let wakeup = Arc::clone(&stack.timer_wakeup);

        // Give the timer thread time to park on `condvar_wait`.
        std::thread::sleep(Duration::from_millis(20));

        // Drop without calling `shutdown()` — must not leak an `Arc<SlirpNetStack>` cycle.
        drop(stack);

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline
            && (weak.upgrade().is_some() || Arc::strong_count(&wakeup) > 1)
        {
            std::thread::sleep(Duration::from_millis(5));
        }

        assert!(
            weak.upgrade().is_none(),
            "SlirpNetStack leaked after drop without shutdown"
        );
        assert_eq!(
            Arc::strong_count(&wakeup),
            1,
            "timer thread did not exit after SlirpNetStack drop"
        );
        assert!(lock_or_recover(&wakeup.state).stopped);
    }

    #[test]
    fn default_deny_with_allow_cidrs_refuses_unallowlisted_dns_queries() {
        let policy = Arc::new(NetworkPolicy {
            allow_network: true,
            block_private_networks: true,
            default_deny: true,
            deny_cidrs: vec![],
            allow_cidrs: vec![IpCidr::parse("1.2.3.4/32").unwrap()],
            deny_domains: vec![],
            allow_domains: vec![],
            proxy_url: None,
        });
        let tracker = Arc::new(NetworkBlockTracker::default());
        let stack = SlirpNetStack::new(Arc::clone(&policy), Arc::new(|| {}));
        stack.set_policy(policy, Some(Arc::clone(&tracker)));

        for (txid, domain) in [(0x1001, "localhost"), (0x1002, "exfil.example")] {
            let query = build_dns_query(txid, domain, 1);
            stack.handle_dns_query(&query, GUEST_IP, 55555, DNS_IP);
            let frame = stack.recv_frame().expect("DNS REFUSED reply frame");
            let dns = &frame[42..];
            let flags = u16::from_be_bytes([dns[2], dns[3]]);
            let ancount = u16::from_be_bytes([dns[6], dns[7]]);
            assert_eq!(flags & 0x000f, 5, "expected REFUSED for {domain}");
            assert_eq!(ancount, 0);
        }

        let (count, targets) = tracker.snapshot();
        assert_eq!(count, 2);
        assert!(targets.iter().any(|t| t.contains("localhost:53")));
        assert!(targets.iter().any(|t| t.contains("exfil.example:53")));

        // IPv4 literal matching `allow_cidrs` resolves locally without external DNS.
        let ip_ok = build_dns_query(0x1003, "1.2.3.4", 1);
        stack.handle_dns_query(&ip_ok, GUEST_IP, 55556, DNS_IP);
        let frame = stack.recv_frame().expect("DNS reply for allowed IP literal");
        let dns = &frame[42..];
        assert_eq!(u16::from_be_bytes([dns[2], dns[3]]) & 0x000f, 0);
        assert_eq!(u16::from_be_bytes([dns[6], dns[7]]), 1);
        assert_eq!(&dns[dns.len() - 4..], &[1, 2, 3, 4]);

        // IPv4 literal outside `allow_cidrs` is refused locally.
        let ip_denied = build_dns_query(0x1004, "5.6.7.8", 1);
        stack.handle_dns_query(&ip_denied, GUEST_IP, 55557, DNS_IP);
        let frame = stack.recv_frame().expect("DNS reply for denied IP literal");
        let dns = &frame[42..];
        assert_eq!(u16::from_be_bytes([dns[2], dns[3]]) & 0x000f, 5);
        assert_eq!(u16::from_be_bytes([dns[6], dns[7]]), 0);

        stack.shutdown();
    }

    #[test]
    fn duplicate_fin_ack_still_flushes_and_closes_connection() {
        let policy = Arc::new(NetworkPolicy::default());
        let stack = SlirpNetStack::new(policy, Arc::new(|| {}));
        let conn = make_established_conn(&stack, 41000);
        let key = {
            let mut c = lock_or_recover(&conn);
            c.irs = 999;
            c.rcv_nxt = 1001; // Guest FIN at seq=1000 already consumed.
            c.guest_fin = true;
            c.upstream_fin = true;
            c.upstream_fin_sent = true;
            c.remote_eof = true;
            c.sendq = VecDeque::from(b"tail".to_vec());
            c.key
        };
        lock_or_recover(&stack.inner)
            .tcp
            .insert(key, Arc::clone(&conn));

        // Duplicate retransmitted FIN+ACK (seq=1000, skip=1 >= total_seg=1) must still flush.
        stack.tcp_segment(&conn, 1000, 5001, TCP_FIN | TCP_ACK, 4096, &[]);
        {
            let c = lock_or_recover(&conn);
            assert_eq!(c.state, TcpState::Established);
            assert!(c.fin_sent, "flush_locked must send pending FIN");
            assert_eq!(c.snd_nxt, 5006, "flush_locked must send 4 data bytes + FIN");
        }
        let mut flushed_frames = 0;
        while stack.recv_frame().is_some() {
            flushed_frames += 1;
        }
        assert!(flushed_frames >= 2, "expected data + FIN frames");

        // Another duplicate FIN+ACK carrying the ACK for our data+FIN must close cleanly.
        stack.tcp_segment(&conn, 1000, 5006, TCP_FIN | TCP_ACK, 4096, &[]);
        {
            let c = lock_or_recover(&conn);
            assert_eq!(c.state, TcpState::Closed);
            assert_eq!(c.snd_una, 5006);
            assert_eq!(c.snd_nxt, 5006);
        }
        assert!(lock_or_recover(&stack.inner).tcp.is_empty());
        assert!(
            stack.recv_frame().is_some(),
            "expected ACK reply for duplicate FIN+ACK"
        );

        stack.shutdown();
    }

    #[test]
    fn out_of_range_and_stale_acks_do_not_corrupt_snd_wl() {
        let policy = Arc::new(NetworkPolicy::default());
        let stack = SlirpNetStack::new(policy, Arc::new(|| {}));
        let conn = make_established_conn(&stack, 42000);
        let key = {
            let mut c = lock_or_recover(&conn);
            c.snd_una = 5001;
            c.snd_nxt = 5010;
            c.snd_wl = 5001 + 4096;
            c.snd_wl1 = 1001;
            c.snd_wl2 = 5001;
            c.sendq = VecDeque::from(vec![b'x'; 9]);
            c.key
        };
        lock_or_recover(&stack.inner)
            .tcp
            .insert(key, Arc::clone(&conn));

        // Out-of-range ACK (`ack > snd_nxt`) must not corrupt `snd_wl`.
        stack.tcp_segment(&conn, 1001, 5011, TCP_ACK, u16::MAX, &[]);
        {
            let c = lock_or_recover(&conn);
            assert_eq!(c.snd_wl, 5001 + 4096);
            assert_eq!(c.snd_wl1, 1001);
            assert_eq!(c.snd_wl2, 5001);
        }

        // Stale ACK (`ack < snd_una`) must not corrupt `snd_wl`.
        stack.tcp_segment(&conn, 1001, 5000, TCP_ACK, 0, &[]);
        {
            let c = lock_or_recover(&conn);
            assert_eq!(c.snd_wl, 5001 + 4096);
            assert_eq!(c.snd_wl1, 1001);
            assert_eq!(c.snd_wl2, 5001);
        }

        // Reordered segment (`seq < snd_wl1`) must not overwrite `snd_wl` even with valid ACK.
        stack.tcp_segment(&conn, 1000, 5005, TCP_ACK, 0, &[]);
        {
            let c = lock_or_recover(&conn);
            assert_eq!(c.snd_una, 5005);
            assert_eq!(c.snd_wl, 5001 + 4096);
            assert_eq!(c.snd_wl1, 1001);
            assert_eq!(c.snd_wl2, 5001);
        }

        // Valid in-order ACK updates `snd_wl`, `snd_wl1`, and `snd_wl2`.
        stack.tcp_segment(&conn, 1001, 5005, TCP_ACK, 8192, &[]);
        {
            let c = lock_or_recover(&conn);
            assert_eq!(c.snd_wl, 5005 + 8192);
            assert_eq!(c.snd_wl1, 1001);
            assert_eq!(c.snd_wl2, 5005);
        }

        // Reordered pure ACK with same `(seq, ack)` and smaller window must not shrink `snd_wl`.
        stack.tcp_segment(&conn, 1001, 5005, TCP_ACK, 1024, &[]);
        assert_eq!(lock_or_recover(&conn).snd_wl, 5005 + 8192);

        // Window-opening pure ACK with same `(seq, ack)` and larger window updates `snd_wl`.
        stack.tcp_segment(&conn, 1001, 5005, TCP_ACK, 16384, &[]);
        assert_eq!(lock_or_recover(&conn).snd_wl, 5005 + 16384);

        stack.shutdown();
    }

    #[test]
    fn tick_timers_preserves_receive_only_stream_and_resets_idle() {
        let Some(stale_instant) = Instant::now().checked_sub(Duration::from_secs(125)) else {
            return;
        };
        let policy = Arc::new(NetworkPolicy::default());
        let stack = SlirpNetStack::new(policy, Arc::new(|| {}));

        let rx_only = make_established_conn(&stack, 43001);
        let rx_key = {
            let mut c = lock_or_recover(&rx_only);
            c.opened_at = stale_instant;
            c.last_activity = stale_instant;
            c.bytes_tx = 0;
            c.bytes_rx = 256;
            c.key
        };

        let idle = make_established_conn(&stack, 43002);
        let idle_key = {
            let mut c = lock_or_recover(&idle);
            c.opened_at = stale_instant;
            c.last_activity = stale_instant;
            c.bytes_tx = 0;
            c.bytes_rx = 0;
            c.key
        };

        {
            let mut inner = lock_or_recover(&stack.inner);
            inner.tcp.insert(rx_key, Arc::clone(&rx_only));
            inner.tcp.insert(idle_key, Arc::clone(&idle));
        }

        stack.tick_timers();

        assert_eq!(lock_or_recover(&rx_only).state, TcpState::Established);
        assert!(lock_or_recover(&stack.inner).tcp.contains_key(&rx_key));

        assert_eq!(lock_or_recover(&idle).state, TcpState::Closed);
        assert!(!lock_or_recover(&stack.inner).tcp.contains_key(&idle_key));

        stack.shutdown();
    }

    fn build_ipv4_eth_frame(src: u32, dst: u32, proto: u8, l4_payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; 34 + l4_payload.len()];
        f[0..6].copy_from_slice(&GW_MAC);
        f[6..12].copy_from_slice(&GUEST_MAC_DEFAULT);
        f[12..14].copy_from_slice(&ETH_IP.to_be_bytes());
        f[14] = 0x45;
        f[16..18].copy_from_slice(&((20 + l4_payload.len()) as u16).to_be_bytes());
        f[22] = 64;
        f[23] = proto;
        f[26..30].copy_from_slice(&src.to_be_bytes());
        f[30..34].copy_from_slice(&dst.to_be_bytes());
        let csum = fold_checksum(sum16(&f[14..34], 0));
        f[24..26].copy_from_slice(&csum.to_be_bytes());
        f[34..].copy_from_slice(l4_payload);
        f
    }

    fn build_tls_client_hello(sni: Option<&str>) -> Vec<u8> {
        let mut exts = Vec::new();
        // Dummy extension (type 0x0017 = extended_master_secret, empty) before SNI.
        exts.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);
        if let Some(host) = sni {
            let hbytes = host.as_bytes();
            let list_len = (1 + 2 + hbytes.len()) as u16;
            let ext_len = 2 + list_len;
            exts.extend_from_slice(&0x0000u16.to_be_bytes());
            exts.extend_from_slice(&ext_len.to_be_bytes());
            exts.extend_from_slice(&list_len.to_be_bytes());
            exts.push(0x00); // host_name
            exts.extend_from_slice(&(hbytes.len() as u16).to_be_bytes());
            exts.extend_from_slice(hbytes);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        body.extend_from_slice(&[0xaa; 32]); // random
        body.push(0x00); // session_id len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher_suites len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.extend_from_slice(&[0x01, 0x00]); // compression_methods
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let hs_len = body.len();
        let mut hs = Vec::with_capacity(4 + hs_len);
        hs.push(0x01); // ClientHello
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn icmp_external_echo_returns_admin_prohibited_and_subnet_broadcast_udp_is_dropped() {
        let policy = Arc::new(NetworkPolicy::default());
        let stack = SlirpNetStack::new(policy, Arc::new(|| {}));

        // 1. ICMP Echo Request to external unicast IP (8.8.8.8) -> Type 3 Code 13 from GW_IP.
        let mut echo = vec![8u8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01, b'p', b'i', b'n', b'g'];
        let echo_csum = fold_checksum(sum16(&echo, 0));
        echo[2..4].copy_from_slice(&echo_csum.to_be_bytes());
        let ext_ip = u32::from(Ipv4Addr::new(8, 8, 8, 8));
        let req = build_ipv4_eth_frame(GUEST_IP, ext_ip, PROTO_ICMP, &echo);
        stack.send_frame(&req);

        let reply = stack.recv_frame().expect("ICMP Admin Prohibited reply");
        assert_eq!(u32::from_be_bytes(reply[26..30].try_into().unwrap()), GW_IP);
        assert_eq!(
            u32::from_be_bytes(reply[30..34].try_into().unwrap()),
            GUEST_IP
        );
        assert_eq!(reply[23], PROTO_ICMP);
        assert_eq!(reply[34], 3, "ICMP Destination Unreachable");
        assert_eq!(reply[35], 13, "ICMP Administratively Prohibited");
        assert_eq!(fold_checksum(sum16(&reply[34..], 0)), 0);
        // Quotes original 20-byte IP header + first 8 bytes of ICMP payload.
        assert_eq!(&reply[42..], &req[14..42]);

        // 2. ICMP Echo Request to GW_IP still gets Echo Reply (Type 0).
        let gw_req = build_ipv4_eth_frame(GUEST_IP, GW_IP, PROTO_ICMP, &echo);
        stack.send_frame(&gw_req);
        let gw_reply = stack.recv_frame().expect("ICMP Echo Reply from GW_IP");
        assert_eq!(gw_reply[34], 0);

        // 3. ICMP Echo Request to subnet broadcast (10.0.2.255) is silently dropped.
        let subnet_bcast = NET_IP | !MASK_IP;
        let bcast_echo = build_ipv4_eth_frame(GUEST_IP, subnet_bcast, PROTO_ICMP, &echo);
        stack.send_frame(&bcast_echo);
        assert!(stack.recv_frame().is_none());

        // 4. UDP to subnet broadcast (10.0.2.255:9999) is silently dropped (no ICMP error).
        let mut udp = vec![0u8; 12];
        udp[0..2].copy_from_slice(&50000u16.to_be_bytes());
        udp[2..4].copy_from_slice(&9999u16.to_be_bytes());
        udp[4..6].copy_from_slice(&12u16.to_be_bytes());
        udp[8..12].copy_from_slice(b"ping");
        let bcast_udp = build_ipv4_eth_frame(GUEST_IP, subnet_bcast, PROTO_UDP, &udp);
        stack.send_frame(&bcast_udp);
        assert!(
            stack.recv_frame().is_none(),
            "subnet broadcast UDP must be silently dropped"
        );

        // 5. UDP to port 67 at an external IP is NOT intercepted as DHCP -> ICMP Port Unreachable.
        let mut ext_udp = vec![0u8; 12];
        ext_udp[0..2].copy_from_slice(&50001u16.to_be_bytes());
        ext_udp[2..4].copy_from_slice(&67u16.to_be_bytes());
        ext_udp[4..6].copy_from_slice(&12u16.to_be_bytes());
        let ext_dhcp_like = build_ipv4_eth_frame(GUEST_IP, ext_ip, PROTO_UDP, &ext_udp);
        stack.send_frame(&ext_dhcp_like);
        let unreach = stack.recv_frame().expect("ICMP Port Unreachable");
        assert_eq!(unreach[23], PROTO_ICMP);
        assert_eq!(unreach[34], 3);
        assert_eq!(unreach[35], 3);

        stack.shutdown();
    }

    fn bind_loopback_tcp_or_skip() -> Option<std::net::TcpListener> {
        match std::net::TcpListener::bind("127.0.0.1:0") {
            Ok(listener) => Some(listener),
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AddrNotAvailable
                ) =>
            {
                eprintln!("skipping loopback test: cannot bind 127.0.0.1:0 ({err})");
                None
            }
            Err(err) => panic!("bind loopback: {err}"),
        }
    }

    #[test]
    fn keepalive_probe_is_acked_and_half_close_flushes_upstream_tx_before_closing() {
        let policy = Arc::new(NetworkPolicy::default());
        let stack = SlirpNetStack::new(policy, Arc::new(|| {}));

        // 1. Guest TCP keepalive probe (0 bytes, seq == rcv_nxt - 1) receives immediate ACK.
        let ka_conn = make_established_conn(&stack, 44001);
        let ka_key = lock_or_recover(&ka_conn).key;
        lock_or_recover(&stack.inner)
            .tcp
            .insert(ka_key, Arc::clone(&ka_conn));

        stack.tcp_segment(&ka_conn, 1000, 5001, TCP_ACK, 4096, &[]);
        let ack_frame = stack
            .recv_frame()
            .expect("keepalive probe must elicit an immediate ACK");
        assert_eq!(ack_frame[23], PROTO_TCP);
        assert_eq!(ack_frame[47], TCP_ACK);
        assert_eq!(
            u32::from_be_bytes(ack_frame[38..42].try_into().unwrap()),
            5001
        );
        assert_eq!(
            u32::from_be_bytes(ack_frame[42..46].try_into().unwrap()),
            1001
        );

        // Zero-window probe reply opening the window resets RTO and retries.
        {
            let mut c = lock_or_recover(&ka_conn);
            c.snd_wl = 5001;
            c.rto = RTO_MAX;
            c.retries = 4;
        }
        stack.tcp_segment(&ka_conn, 1001, 5001, TCP_ACK, 8192, &[]);
        {
            let c = lock_or_recover(&ka_conn);
            assert_eq!(c.rto, RTO_INITIAL);
            assert_eq!(c.retries, 0);
        }

        // 2. Half-close must NOT close and drop `upstream_tx` before `drive_upstream_tx` flushes it.
        let Some(listener) = bind_loopback_tcp_or_skip() else {
            stack.shutdown();
            return;
        };
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).expect("connect loopback");
        let (mut server, _) = listener.accept().expect("accept loopback");
        server
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        let hc_conn = make_established_conn(&stack, 44002);
        let payload = b"flush-me-before-half-close";
        let hc_key = {
            let mut c = lock_or_recover(&hc_conn);
            c.upstream_tx.extend(payload);
            c.guest_fin = true;
            c.upstream_fin = true;
            c.upstream_fin_sent = false;
            c.remote_eof = true;
            c.fin_sent = true;
            c.snd_una = 5001;
            c.snd_nxt = 5002; // Our FIN awaiting guest ACK.
            c.key
        };
        lock_or_recover(&stack.inner)
            .tcp
            .insert(hc_key, Arc::clone(&hc_conn));

        // Guest ACKs our FIN while `upstream_tx` still holds unsent bytes.
        stack.tcp_segment(&hc_conn, 1002, 5002, TCP_ACK, 4096, &[]);
        {
            let c = lock_or_recover(&hc_conn);
            assert_eq!(
                c.state,
                TcpState::Established,
                "must stay open until upstream_tx drains and shuts down"
            );
            assert!(c.close_after_tx_drain);
            assert_eq!(c.upstream_tx.len(), payload.len());
        }

        // Running `drive_upstream_tx` flushes all bytes, shuts down write-half, and closes cleanly.
        stack.drive_upstream_tx(Arc::clone(&hc_conn), client);

        let mut received = Vec::new();
        server.read_to_end(&mut received).expect("read upstream");
        assert_eq!(received, payload);
        {
            let c = lock_or_recover(&hc_conn);
            assert_eq!(c.state, TcpState::Closed);
            assert!(c.upstream_fin_sent);
        }
        assert!(!lock_or_recover(&stack.inner).tcp.contains_key(&hc_key));

        // Calling `reject_conn` on an already-closed connection must NOT emit a spurious RST.
        while stack.recv_frame().is_some() {}
        stack.reject_conn(&hc_conn);
        assert!(
            stack.recv_frame().is_none(),
            "closed connection must not emit spurious RST"
        );

        stack.shutdown();
    }

    #[test]
    fn sniff_tls_sni_and_http_host_extract_hostnames_including_split_chunks() {
        // 1. TLS ClientHello with SNI split at every byte boundary.
        let hello = build_tls_client_hello(Some("API.Evil.Example."));
        for split in 0..hello.len() {
            let outcome = sniff_tls_sni(&hello[..split]);
            assert!(
                matches!(outcome, SniffOutcome::NeedMore | SniffOutcome::Host(_)),
                "unexpected outcome {outcome:?} at split {split}"
            );
            if split < 50 {
                assert_eq!(outcome, SniffOutcome::NeedMore);
            }
        }
        assert_eq!(
            sniff_tls_sni(&hello),
            SniffOutcome::Host("api.evil.example".to_string())
        );

        // TLS ClientHello without SNI extension -> NoHost.
        let no_sni = build_tls_client_hello(None);
        assert_eq!(sniff_tls_sni(&no_sni), SniffOutcome::NoHost);

        // Non-TLS / non-HTTP protocol -> NoHost.
        assert_eq!(
            sniff_protocol_host(b"SSH-2.0-OpenSSH_9.6\r\n"),
            SniffOutcome::NoHost
        );

        // 2. HTTP Host header including split chunks, ports, and IPv6 brackets.
        let req = b"GET /secret HTTP/1.1\r\nUser-Agent: curl/8\r\nHost: Evil.Example:8080\r\n\r\n";
        assert_eq!(sniff_http_host(&req[..2]), SniffOutcome::NeedMore);
        assert_eq!(sniff_http_host(&req[..40]), SniffOutcome::NeedMore);
        assert_eq!(sniff_http_host(&req[..50]), SniffOutcome::NeedMore);
        assert_eq!(
            sniff_http_host(req),
            SniffOutcome::Host("evil.example".to_string())
        );

        let ipv6_req = b"POST /api HTTP/1.1\r\nhOsT: [2001:DB8::1]:8443\r\n\r\n";
        assert_eq!(
            sniff_http_host(ipv6_req),
            SniffOutcome::Host("[2001:db8::1]".to_string())
        );

        let http10_no_host = b"GET / HTTP/1.0\r\n\r\n";
        assert_eq!(sniff_http_host(http10_no_host), SniffOutcome::NoHost);

        // 3. End-to-end: `drive_upstream_tx` blocks denied TLS SNI before writing any bytes upstream.
        let policy = Arc::new(NetworkPolicy {
            allow_network: true,
            block_private_networks: false,
            default_deny: false,
            deny_cidrs: vec![],
            allow_cidrs: vec![],
            deny_domains: vec![DomainPattern::parse("*.evil.example").unwrap()],
            allow_domains: vec![],
            proxy_url: None,
        });
        let tracker = Arc::new(NetworkBlockTracker::default());
        let stack = SlirpNetStack::new(Arc::clone(&policy), Arc::new(|| {}));
        stack.set_policy(policy, Some(Arc::clone(&tracker)));

        let Some(listener) = bind_loopback_tcp_or_skip() else {
            stack.shutdown();
            return;
        };
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).expect("connect loopback");
        let (mut server, _) = listener.accept().expect("accept loopback");
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let conn = make_established_conn(&stack, 44010);
        let key = {
            let mut c = lock_or_recover(&conn);
            c.key.dst_port = 443;
            c.upstream_tx.extend(&hello);
            c.key
        };
        lock_or_recover(&stack.inner)
            .tcp
            .insert(key, Arc::clone(&conn));

        stack.drive_upstream_tx(Arc::clone(&conn), client);

        let mut upstream_seen = Vec::new();
        let _ = server.read_to_end(&mut upstream_seen);
        assert!(
            upstream_seen.is_empty(),
            "blocked SNI payload must never reach upstream socket"
        );
        assert_eq!(lock_or_recover(&conn).state, TcpState::Closed);

        let (blocked_count, targets) = tracker.snapshot();
        assert_eq!(blocked_count, 1);
        assert!(targets.iter().any(|t| t.contains("api.evil.example:443")));

        let rst = stack.recv_frame().expect("RST frame on SNI policy block");
        assert_eq!(rst[23], PROTO_TCP);
        assert_eq!(rst[47], TCP_RST | TCP_ACK);

        stack.shutdown();
    }

    #[test]
    fn dns_ipv6_only_returns_noerror_empty_and_nxdomain_for_missing() {
        // 1. Address and error classification helpers.
        let v6_only = [SocketAddr::new(
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            0,
        )];
        assert_eq!(classify_resolved_addrs(v6_only), DnsLookupResult::Ipv6Only);

        let mixed = [
            SocketAddr::new(IpAddr::V6("2001:db8::1".parse().unwrap()), 0),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 0),
        ];
        assert_eq!(
            classify_resolved_addrs(mixed),
            DnsLookupResult::Ipv4(vec![Ipv4Addr::new(93, 184, 216, 34)])
        );
        assert_eq!(
            classify_resolved_addrs(std::iter::empty()),
            DnsLookupResult::NxDomain
        );

        let nx_macos = std::io::Error::other(
            "failed to lookup address information: nodename nor servname provided, or not known",
        );
        assert_eq!(classify_dns_error(&nx_macos), DnsLookupResult::NxDomain);

        let nx_linux = std::io::Error::other(
            "failed to lookup address information: Name or service not known",
        );
        assert_eq!(classify_dns_error(&nx_linux), DnsLookupResult::NxDomain);

        let temp_err = std::io::Error::other(
            "failed to lookup address information: Temporary failure in name resolution",
        );
        assert_eq!(classify_dns_error(&temp_err), DnsLookupResult::ServFail);

        let timeout_err = std::io::Error::new(std::io::ErrorKind::TimedOut, "dns timed out");
        assert_eq!(classify_dns_error(&timeout_err), DnsLookupResult::ServFail);

        // 2. End-to-end DNS reply RCODEs through `handle_dns_query_with`.
        let policy = Arc::new(NetworkPolicy::default());
        let stack = SlirpNetStack::new(policy, Arc::new(|| {}));

        // IPv6-only -> RCODE 0 (NOERROR) with 0 answers.
        let q_v6 = build_dns_query(0x2001, "ipv6only.example", 1);
        stack.handle_dns_query_with(&q_v6, GUEST_IP, 55601, DNS_IP, |_| {
            DnsLookupResult::Ipv6Only
        });
        let f_v6 = stack.recv_frame().expect("DNS NOERROR empty reply");
        let dns_v6 = &f_v6[42..];
        assert_eq!(u16::from_be_bytes([dns_v6[2], dns_v6[3]]) & 0x000f, 0);
        assert_eq!(u16::from_be_bytes([dns_v6[6], dns_v6[7]]), 0);

        // Missing host -> RCODE 3 (NXDOMAIN).
        let q_nx = build_dns_query(0x2002, "missing.invalid", 1);
        stack.handle_dns_query_with(&q_nx, GUEST_IP, 55602, DNS_IP, |_| {
            DnsLookupResult::NxDomain
        });
        let f_nx = stack.recv_frame().expect("DNS NXDOMAIN reply");
        let dns_nx = &f_nx[42..];
        assert_eq!(u16::from_be_bytes([dns_nx[2], dns_nx[3]]) & 0x000f, 3);
        assert_eq!(u16::from_be_bytes([dns_nx[6], dns_nx[7]]), 0);

        // Transient failure -> RCODE 2 (SERVFAIL).
        let q_sf = build_dns_query(0x2003, "flaky.example", 1);
        stack.handle_dns_query_with(&q_sf, GUEST_IP, 55603, DNS_IP, |_| {
            DnsLookupResult::ServFail
        });
        let f_sf = stack.recv_frame().expect("DNS SERVFAIL reply");
        let dns_sf = &f_sf[42..];
        assert_eq!(u16::from_be_bytes([dns_sf[2], dns_sf[3]]) & 0x000f, 2);
        assert_eq!(u16::from_be_bytes([dns_sf[6], dns_sf[7]]), 0);

        stack.shutdown();
    }

    #[test]
    fn restore_mac_updates_mac_and_outbound_ethernet_destinations() {
        let policy = Arc::new(NetworkPolicy::default());
        let stack = SlirpNetStack::new(policy, Arc::new(|| {}));
        assert_eq!(stack.mac(), GUEST_MAC_DEFAULT);

        let restored = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        stack.restore_mac(restored);
        assert_eq!(stack.mac(), restored);

        // 1. Outbound TCP frame emitted immediately after restore_mac (before any guest frame)
        // must address the restored guest MAC, not GUEST_MAC_DEFAULT.
        assert!(stack.send_tcp_raw(
            GW_IP,
            80,
            45000,
            100,
            200,
            TCP_RST | TCP_ACK,
            0,
            &[],
            &[],
        ));
        let tcp_frame = stack
            .recv_frame()
            .expect("outbound TCP frame after restore_mac");
        assert_eq!(&tcp_frame[0..6], &restored);
        assert_eq!(&tcp_frame[6..12], &GW_MAC);

        // 2. Outbound UDP/DNS reply emitted immediately after restore_mac also uses restored MAC.
        let q = build_dns_query(0x3001, "ipv6only.example", 1);
        stack.handle_dns_query_with(&q, GUEST_IP, 55700, DNS_IP, |_| {
            DnsLookupResult::Ipv6Only
        });
        let dns_frame = stack
            .recv_frame()
            .expect("outbound DNS frame after restore_mac");
        assert_eq!(&dns_frame[0..6], &restored);
        assert_eq!(&dns_frame[6..12], &GW_MAC);

        // 3. ARP request from restored guest MAC elicits an ARP reply addressed to restored MAC.
        let mut arp_req = vec![0u8; 42];
        arp_req[0..6].copy_from_slice(&[0xff; 6]);
        arp_req[6..12].copy_from_slice(&restored);
        arp_req[12..14].copy_from_slice(&ETH_ARP.to_be_bytes());
        arp_req[14..16].copy_from_slice(&1u16.to_be_bytes());
        arp_req[16..18].copy_from_slice(&ETH_IP.to_be_bytes());
        arp_req[18] = 6;
        arp_req[19] = 4;
        arp_req[20..22].copy_from_slice(&1u16.to_be_bytes());
        arp_req[22..28].copy_from_slice(&restored);
        arp_req[28..32].copy_from_slice(&GUEST_IP.to_be_bytes());
        arp_req[38..42].copy_from_slice(&GW_IP.to_be_bytes());
        stack.send_frame(&arp_req);

        let arp_reply = stack.recv_frame().expect("ARP reply after restore_mac");
        assert_eq!(u16::from_be_bytes([arp_reply[12], arp_reply[13]]), ETH_ARP);
        assert_eq!(u16::from_be_bytes([arp_reply[20], arp_reply[21]]), 2);
        assert_eq!(&arp_reply[0..6], &restored);
        assert_eq!(&arp_reply[32..38], &restored);
        assert_eq!(stack.mac(), restored);

        // 4. ICMP reply to an echo request sourced from restored MAC also addresses restored MAC.
        let mut echo = vec![8u8, 0, 0, 0, 0x01, 0x02, 0x00, 0x01, b'o', b'k'];
        let echo_csum = fold_checksum(sum16(&echo, 0));
        echo[2..4].copy_from_slice(&echo_csum.to_be_bytes());
        let mut icmp_req = build_ipv4_eth_frame(GUEST_IP, GW_IP, PROTO_ICMP, &echo);
        icmp_req[6..12].copy_from_slice(&restored);
        stack.send_frame(&icmp_req);

        let icmp_reply = stack.recv_frame().expect("ICMP reply after restore_mac");
        assert_eq!(&icmp_reply[0..6], &restored);
        assert_eq!(icmp_reply[23], PROTO_ICMP);
        assert_eq!(icmp_reply[34], 0);
        assert_eq!(stack.mac(), restored);

        stack.shutdown();
    }
}
