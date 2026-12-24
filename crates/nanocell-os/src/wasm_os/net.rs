//! Pure-Rust user-space SLiRP IPv4 NAT network stack (`wasm_driver_net_*`) enforcing
//! Nanocell's [`NetworkPolicy`] (domain/CIDR allow & deny rules, SSRF private-network
//! blocking, optional HTTP `CONNECT` proxy tunneling, and per-exec [`NetworkBlockTracker`]
//! telemetry).

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

use nanocell_engine::{
    NetworkBlockTracker, NetworkDeniedReason, NetworkPolicy, establish_http_connect_tunnel_sync,
};

use crate::wasm_os::sync_util::{
    FrameQueue, WorkerPermit, Workers, condvar_wait, fill_random, lock_or_recover, read_or_recover,
    write_or_recover,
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

const NET_IP: u32 = u32::from_be_bytes([10, 0, 2, 0]);
const MASK_IP: u32 = u32::from_be_bytes([255, 255, 255, 0]);
const GW_IP: u32 = u32::from_be_bytes([10, 0, 2, 2]);
const DNS_IP: u32 = u32::from_be_bytes([10, 0, 2, 3]);
const GUEST_IP: u32 = u32::from_be_bytes([10, 0, 2, 15]);

const RCVBUF: usize = 262_144;
const SNDBUF_HIGH: usize = 524_288;
const MAX_TCP_CONNS: usize = 64;
const MAX_DNS_JOBS: usize = 8;
const RTO_INITIAL: Duration = Duration::from_millis(800);
const RTO_MAX: Duration = Duration::from_secs(8);
const MAX_RETRIES: u32 = 8;
const DNS_CACHE_TTL: Duration = Duration::from_secs(300);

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
    bytes_tx: u64,
    upstream_tx: VecDeque<u8>,
    upstream_fin: bool,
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
    rx_queue: FrameQueue,
    tcp: HashMap<TcpKey, Arc<Mutex<TcpConn>>>,
    dns_cache: VecDeque<DnsCacheEntry>,
    closed: bool,
}

/// Host user-space SLiRP NAT stack bridged to `wasm_driver_net_*` with live [`NetworkPolicy`]
/// enforcement.
pub(crate) struct SlirpNetStack {
    policy: RwLock<Arc<NetworkPolicy>>,
    tracker: RwLock<Option<Arc<NetworkBlockTracker>>>,
    inner: Mutex<NetInner>,
    raise_irq: RaiseIrqFn,
    connections: Arc<Workers>,
    dns_jobs: Arc<Workers>,
    stop: AtomicBool,
}

impl SlirpNetStack {
    pub(crate) fn new(policy: Arc<NetworkPolicy>, raise_irq: RaiseIrqFn) -> Arc<Self> {
        let stack = Arc::new(Self {
            policy: RwLock::new(policy),
            tracker: RwLock::new(None),
            inner: Mutex::new(NetInner {
                guest_mac: GUEST_MAC_DEFAULT,
                ip_id: 1,
                rx_queue: FrameQueue::default(),
                tcp: HashMap::new(),
                dns_cache: VecDeque::new(),
                closed: false,
            }),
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
                    std::thread::sleep(Duration::from_millis(100));
                    let Some(s) = weak.upgrade() else { break };
                    if s.stop.load(Ordering::Relaxed) {
                        break;
                    }
                    s.tick_timers();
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

    pub(crate) fn mac(&self) -> [u8; 6] {
        GUEST_MAC_DEFAULT
    }

    pub(crate) fn rx_len(&self) -> usize {
        lock_or_recover(&self.inner)
            .rx_queue
            .front()
            .map(|f| f.len())
            .unwrap_or(0)
    }

    pub(crate) fn recv_frame(&self) -> Option<Vec<u8>> {
        lock_or_recover(&self.inner).rx_queue.pop_front()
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
            inner.rx_queue.clear();
            inner.tcp.drain().map(|(_, c)| c).collect()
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
        let conns: Vec<Arc<Mutex<TcpConn>>> = lock_or_recover(&self.inner)
            .tcp
            .drain()
            .map(|(_, c)| c)
            .collect();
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

    fn emit(&self, frame: Vec<u8>) {
        {
            let mut inner = lock_or_recover(&self.inner);
            if inner.closed || !inner.rx_queue.push(frame) {
                return;
            }
        }
        (self.raise_irq)();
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
        lock_or_recover(&self.inner).guest_mac = gmac;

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
        self.emit(r);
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
            lock_or_recover(&self.inner).guest_mac = gmac;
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
        self.emit(f);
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
    ) {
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
        self.emit(f);
    }

    fn handle_icmp(&self, f: &[u8], src: u32, dst: u32, l4: usize, end: usize) {
        if end - l4 < 8 || f[l4] != 8 || (dst != GW_IP && dst != DNS_IP) {
            return;
        }
        let len = end - l4;
        let mut r = self.build_ip_frame(dst, src, PROTO_ICMP, len, None);
        r[34..34 + len].copy_from_slice(&f[l4..end]);
        r[34] = 0; // Echo Reply
        r[36] = 0;
        r[37] = 0;
        let csum = fold_checksum(sum16(&r[34..34 + len], 0));
        r[36..38].copy_from_slice(&csum.to_be_bytes());
        self.emit(r);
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
        self.emit(r);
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
        if dport == 67 {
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
        if dst == u32::MAX || (dst >> 28) == 14 {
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
            lock_or_recover(&self.inner).guest_mac = chaddr;
        }
        self.send_udp(GW_IP, 67, u32::MAX, 68, &r, Some([0xff; 6]));
    }

    fn handle_dns_query(&self, q: &[u8], src: u32, sport: u16, dst: u32) {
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
                if policy.default_deny && !domain_allowed && policy.allow_cidrs.is_empty() {
                    let reason = NetworkDeniedReason::NotAllowlisted(name.clone());
                    self.record_blocked(&format!("{name}:53"), &reason);
                    (5, Vec::new())
                } else {
                    match resolve_ipv4_system(&name) {
                        Ok(raw_ips) if !raw_ips.is_empty() => {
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
                        Ok(_) => (3, Vec::new()), // NXDOMAIN
                        Err(_) => (2, Vec::new()), // SERVFAIL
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
            fill_random(&mut iss_bytes);
            let iss = u32::from_le_bytes(iss_bytes);
            let rcv_wscale = if wscale.is_some() { 4 } else { 0 };
            let snd_wscale = wscale.unwrap_or(0);

            let conn = Arc::new(Mutex::new(TcpConn {
                _permit: permit,
                key,
                domain: cached,
                opened_at: Instant::now(),
                bytes_tx: 0,
                upstream_tx: VecDeque::new(),
                upstream_fin: false,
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
                    let rcv_nxt = lock_or_recover(&conn).rcv_nxt;
                    self.send_tcp_raw(
                        key.dst_ip,
                        key.dst_port,
                        key.gport,
                        0,
                        rcv_nxt,
                        TCP_RST | TCP_ACK,
                        0,
                        &[],
                        &[],
                    );
                    self.close_conn(&conn);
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
                let rcv_nxt = lock_or_recover(&conn).rcv_nxt;
                self.send_tcp_raw(
                    key.dst_ip,
                    key.dst_port,
                    key.gport,
                    0,
                    rcv_nxt,
                    TCP_RST | TCP_ACK,
                    0,
                    &[],
                    &[],
                );
                self.close_conn(&conn);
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

    fn drive_upstream_tx(&self, conn: Arc<Mutex<TcpConn>>, mut writer: TcpStream) {
        let tx_cv = Arc::clone(&lock_or_recover(&conn).tx_cv);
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

            if !chunk.is_empty() && writer.write_all(&chunk).is_err() {
                self.reject_conn(&conn);
                return;
            }
            if send_fin {
                let _ = writer.shutdown(Shutdown::Write);
                return;
            }
        }
    }

    fn drive_upstream_rx(&self, conn: Arc<Mutex<TcpConn>>, mut reader: TcpStream) {
        let key = lock_or_recover(&conn).key;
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
                    let c = lock_or_recover(&conn);
                    if c.state == TcpState::Closed {
                        return;
                    }
                    let (snd_nxt, rcv_nxt) = (c.snd_nxt, c.rcv_nxt);
                    drop(c);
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
                    self.close_conn(&conn);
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
        let mut sent = false;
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
            let mut seg = Vec::with_capacity(n);
            for i in 0..n {
                seg.push(c.sendq[off_u + i]);
            }
            let wnd = c.rcv_wnd();
            self.send_tcp_raw(
                c.key.dst_ip,
                c.key.dst_port,
                c.key.gport,
                c.snd_nxt,
                c.rcv_nxt,
                TCP_PSH | TCP_ACK,
                wnd,
                &[],
                &seg,
            );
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
        if (sent || (!c.sendq.is_empty() && seq_diff(c.snd_wl, c.snd_nxt) <= 0))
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
                    if seq_le(c.snd_una, ack) {
                        c.snd_wl = ack.wrapping_add(u32::from(win) << c.snd_wscale);
                    }
                    if c.snd_una == c.snd_nxt {
                        c.retries = 0;
                    }

                    let mut need_ack = false;
                    let mut notify_tx = false;
                    let has_fin = (flags & TCP_FIN) != 0;
                    if !payload.is_empty() || has_fin {
                        let skip = seq_diff(c.rcv_nxt, seq);
                        if skip < 0 {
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
                            return;
                        }
                        let total_seg = payload.len() as i32 + i32::from(has_fin);
                        if skip > 0 && skip >= total_seg {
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
                            return;
                        }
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
                        should_close = true;
                    }
                }
            }
        }

        if should_close {
            self.close_conn(conn);
        }
    }

    fn tick_timers(&self) {
        let now = Instant::now();
        let conns: Vec<Arc<Mutex<TcpConn>>> = lock_or_recover(&self.inner)
            .tcp
            .values()
            .cloned()
            .collect();
        for conn in conns {
            let mut should_close = false;
            {
                let mut c = lock_or_recover(&conn);
                if c.state == TcpState::Closed {
                    continue;
                }
                if (c.state == TcpState::Connecting
                    && c.opened_at.elapsed() > Duration::from_secs(30))
                    || (c.state == TcpState::Established
                        && c.bytes_tx == 0
                        && c.opened_at.elapsed() > Duration::from_secs(120))
                {
                    drop(c);
                    self.reject_conn(&conn);
                    continue;
                }
                let Some(dl) = c.deadline else { continue };
                if now < dl {
                    continue;
                }
                c.deadline = None;
                c.retries += 1;
                if c.retries > MAX_RETRIES {
                    self.send_tcp_raw(
                        c.key.dst_ip,
                        c.key.dst_port,
                        c.key.gport,
                        c.snd_nxt,
                        c.rcv_nxt,
                        TCP_RST | TCP_ACK,
                        0,
                        &[],
                        &[],
                    );
                    should_close = true;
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
            if should_close {
                self.close_conn(&conn);
            }
        }
    }

    fn reject_conn(&self, conn: &Arc<Mutex<TcpConn>>) {
        let c = lock_or_recover(conn);
        self.send_tcp_raw(
            c.key.dst_ip,
            c.key.dst_port,
            c.key.gport,
            c.snd_nxt,
            c.rcv_nxt,
            TCP_RST | TCP_ACK,
            0,
            &[],
            &[],
        );
        drop(c);
        self.close_conn(conn);
    }

    fn close_conn(&self, conn: &Arc<Mutex<TcpConn>>) {
        let key = {
            let mut c = lock_or_recover(conn);
            if c.state == TcpState::Closed {
                return;
            }
            c.state = TcpState::Closed;
            c.deadline = None;
            c.upstream_tx.clear();
            if let Some(s) = c.stream.take() {
                let _ = s.shutdown(Shutdown::Both);
            }
            c.tx_cv.notify_all();
            c.key
        };
        let mut inner = lock_or_recover(&self.inner);
        if inner.tcp.get(&key).is_some_and(|cur| Arc::ptr_eq(cur, conn)) {
            inner.tcp.remove(&key);
        }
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

fn resolve_ipv4_system(name: &str) -> std::io::Result<Vec<Ipv4Addr>> {
    if let Ok(ip) = name.parse::<Ipv4Addr>() {
        return Ok(vec![ip]);
    }
    let mut out = Vec::new();
    for addr in (name, 0u16).to_socket_addrs()? {
        if let SocketAddr::V4(v4) = addr
            && !out.contains(v4.ip())
        {
            out.push(*v4.ip());
        }
    }
    Ok(out)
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
}
