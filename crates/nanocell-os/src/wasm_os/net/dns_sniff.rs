use super::*;

pub(super) struct DnsTaskGuard {
    pub(super) weak: Weak<SlirpNetStack>,
    pub(super) task_id: u64,
}

impl Drop for DnsTaskGuard {
    fn drop(&mut self) {
        if let Some(stack) = self.weak.upgrade() {
            lock_or_recover(&stack.inner)
                .dns_tasks
                .remove(&self.task_id);
        }
    }
}

pub(super) struct ParsedDnsQuery {
    pub(super) qend: usize,
    pub(super) qtype: u16,
    pub(super) qclass: u16,
    pub(super) name: String,
}

pub(super) enum DnsPrecheck {
    Immediate(u16, Vec<Ipv4Addr>),
    Resolve {
        policy: Arc<NetworkPolicy>,
        domain_allowed: bool,
    },
}

pub(super) fn parse_dns_query(q: &[u8]) -> Option<ParsedDnsQuery> {
    if q.len() < 12 || (q[2] & 0x80) != 0 {
        return None;
    }
    if u16::from_be_bytes([q[4], q[5]]) != 1 {
        return None;
    }
    let mut labels = Vec::new();
    let mut i = 12usize;
    while i < q.len() && q[i] != 0 {
        if (q[i] & 0xc0) != 0 {
            return None;
        }
        let len = q[i] as usize;
        if len == 0 || len > 63 || i + 1 + len > q.len() {
            return None;
        }
        let s = std::str::from_utf8(&q[i + 1..i + 1 + len]).ok()?;
        if !is_valid_dns_label(s) {
            return None;
        }
        labels.push(s.to_string());
        i += 1 + len;
    }
    if i + 5 > q.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([q[i + 1], q[i + 2]]);
    let qclass = u16::from_be_bytes([q[i + 3], q[i + 4]]);
    let qend = i + 5;
    let name = labels.join(".").to_ascii_lowercase();
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    Some(ParsedDnsQuery {
        qend,
        qtype,
        qclass,
        name,
    })
}

pub(super) async fn handle_dns_query_async(
    weak: Weak<SlirpNetStack>,
    q: &[u8],
    src: u32,
    sport: u16,
    dst: u32,
) {
    let Some(parsed) = parse_dns_query(q) else {
        return;
    };
    let precheck = {
        let Some(stack) = weak.upgrade() else { return };
        stack.precheck_dns_query(&parsed)
    };
    let (rcode, addrs) = match precheck {
        DnsPrecheck::Immediate(rcode, addrs) => (rcode, addrs),
        DnsPrecheck::Resolve {
            policy,
            domain_allowed,
        } => {
            let result = resolve_ipv4_async(&parsed.name).await;
            let Some(stack) = weak.upgrade() else { return };
            stack.finalize_dns_lookup(&policy, &parsed.name, domain_allowed, result)
        }
    };
    if let Some(stack) = weak.upgrade() {
        stack.emit_dns_reply(q, parsed.qend, src, sport, dst, rcode, &addrs);
    }
}

pub(super) async fn drive_tcp_connect(weak: Weak<SlirpNetStack>, conn: Arc<Mutex<TcpConn>>) {
    let (key, domain, policy, dial_ip) = {
        let Some(stack) = weak.upgrade() else { return };
        let (key, domain) = {
            let c = lock_or_recover(&conn);
            if c.state == TcpState::Closed {
                return;
            }
            (c.key, c.domain.clone())
        };
        let policy = stack.current_policy();
        let dial_ip =
            match stack.authorize_tcp_target(&policy, key.dst_ip, key.dst_port, domain.as_deref()) {
                Ok(ip) => ip,
                Err(reason) => {
                    let host_label =
                        domain.unwrap_or_else(|| Ipv4Addr::from(key.dst_ip).to_string());
                    stack.record_blocked(&format!("{host_label}:{}", key.dst_port), &reason);
                    stack.reject_conn(&conn);
                    return;
                }
            };
        (key, domain, policy, dial_ip)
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
        match parse_http_proxy(proxy_raw) {
            Ok(proxy) => match tokio::time::timeout(
                Duration::from_secs(15),
                establish_http_connect_tunnel(&proxy, &authority),
            )
            .await
            {
                Ok(Ok(stream)) => Ok(stream),
                Ok(Err(_)) | Err(_) => Err(()),
            },
            Err(_) => Err(()),
        }
    } else {
        let addr = SocketAddr::V4(SocketAddrV4::new(dial_ip, key.dst_port));
        match tokio::time::timeout(Duration::from_secs(15), tokio::net::TcpStream::connect(addr))
            .await
        {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(_)) | Err(_) => Err(()),
        }
    };

    let stream = match stream_res {
        Ok(s) => s,
        Err(()) => {
            if let Some(stack) = weak.upgrade() {
                stack.reject_conn(&conn);
            }
            return;
        }
    };
    let _ = stream.set_nodelay(true);
    let (reader, writer) = stream.into_split();

    {
        let Some(stack) = weak.upgrade() else { return };
        let mut c = lock_or_recover(&conn);
        if c.state != TcpState::Connecting {
            return;
        }
        c.state = TcpState::SynRcvd;
        stack.send_syn_ack_locked(&mut c);

        let tx_weak = Weak::clone(&weak);
        let tx_conn = Arc::clone(&conn);
        let tx_handle = stack.runtime.spawn(async move {
            drive_upstream_tx(tx_weak, tx_conn, writer).await;
        });
        c.tx_abort = Some(tx_handle.abort_handle());
    }

    drive_upstream_rx(weak, conn, reader).await;
}

pub(super) async fn write_upstream_chunk(
    weak: &Weak<SlirpNetStack>,
    conn: &Arc<Mutex<TcpConn>>,
    writer: &mut OwnedWriteHalf,
    data: &[u8],
) -> bool {
    let mut written = 0usize;
    while written < data.len() {
        match tokio::time::timeout(Duration::from_secs(10), writer.write(&data[written..])).await {
            Ok(Ok(0)) => {
                if let Some(stack) = weak.upgrade() {
                    stack.reject_conn(conn);
                }
                return false;
            }
            Ok(Ok(n)) => {
                written += n;
            }
            Ok(Err(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::Interrupted
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::WouldBlock
                ) =>
            {
                let Some(stack) = weak.upgrade() else {
                    return false;
                };
                if stack.stop.load(Ordering::Relaxed)
                    || lock_or_recover(conn).state == TcpState::Closed
                {
                    return false;
                }
            }
            Err(_) => {
                let Some(stack) = weak.upgrade() else {
                    return false;
                };
                if stack.stop.load(Ordering::Relaxed)
                    || lock_or_recover(conn).state == TcpState::Closed
                {
                    return false;
                }
            }
            Ok(Err(_)) => {
                if let Some(stack) = weak.upgrade() {
                    stack.reject_conn(conn);
                }
                return false;
            }
        }
    }
    true
}

pub(super) async fn drive_upstream_tx(
    weak: Weak<SlirpNetStack>,
    conn: Arc<Mutex<TcpConn>>,
    mut writer: OwnedWriteHalf,
) {
    let (key, tx_notify, mut sniff_done) = {
        let Some(stack) = weak.upgrade() else { return };
        let c = lock_or_recover(&conn);
        (
            c.key,
            Arc::clone(&c.tx_notify),
            !policy_needs_host_sniff(&stack.current_policy()),
        )
    };
    let mut sniff_buf: Vec<u8> = Vec::new();
    let mut chunk_buf: Vec<u8> = Vec::new();

    loop {
        let send_fin = loop {
            let notified = tx_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let next = {
                let Some(stack) = weak.upgrade() else { return };
                let mut c = lock_or_recover(&conn);
                if c.state == TcpState::Closed {
                    return;
                }
                if c.upstream_tx.is_empty() && !c.upstream_fin {
                    None
                } else {
                    let take = c.upstream_tx.len().min(TX_UPSTREAM_WRITE_CHUNK);
                    let prev_avail = RCVBUF.saturating_sub(c.upstream_tx.len());
                    let prev_wnd = c.rcv_wnd();
                    drain_deque_into(&mut c.upstream_tx, take, &mut chunk_buf);
                    let new_wnd = c.rcv_wnd();
                    if take > 0 && new_wnd > prev_wnd && prev_avail < RCVBUF / 2 {
                        stack.send_tcp_raw(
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
                    Some(fin)
                }
            };

            if let Some(fin) = next {
                break fin;
            }
            notified.await;
        };

        if !sniff_done {
            let outcome = if sniff_buf.is_empty() {
                sniff_protocol_host(&chunk_buf)
            } else {
                if !chunk_buf.is_empty() {
                    sniff_buf.extend_from_slice(&chunk_buf);
                }
                sniff_protocol_host(&sniff_buf)
            };
            let buffered_len = if sniff_buf.is_empty() {
                chunk_buf.len()
            } else {
                sniff_buf.len()
            };
            match outcome {
                SniffOutcome::NeedMore if !send_fin && buffered_len < SNIFF_TLS_MAX_BYTES => {
                    if sniff_buf.is_empty() && !chunk_buf.is_empty() {
                        sniff_buf.extend_from_slice(&chunk_buf);
                    }
                    continue;
                }
                SniffOutcome::Host(host) => {
                    {
                        let Some(stack) = weak.upgrade() else { return };
                        let policy = stack.current_policy();
                        if let Err(reason) = check_sniffed_host(&policy, &host) {
                            stack.record_blocked(&format!("{host}:{}", key.dst_port), &reason);
                            stack.reject_conn(&conn);
                            return;
                        }
                        let mut c = lock_or_recover(&conn);
                        if c.domain.is_none() {
                            c.domain = Some(host);
                        }
                    }
                    sniff_done = true;
                    let ok = if sniff_buf.is_empty() {
                        chunk_buf.is_empty()
                            || write_upstream_chunk(&weak, &conn, &mut writer, &chunk_buf).await
                    } else {
                        let to_write = std::mem::take(&mut sniff_buf);
                        to_write.is_empty()
                            || write_upstream_chunk(&weak, &conn, &mut writer, &to_write).await
                    };
                    if !ok {
                        return;
                    }
                }
                SniffOutcome::NoHost | SniffOutcome::NeedMore => {
                    sniff_done = true;
                    let ok = if sniff_buf.is_empty() {
                        chunk_buf.is_empty()
                            || write_upstream_chunk(&weak, &conn, &mut writer, &chunk_buf).await
                    } else {
                        let to_write = std::mem::take(&mut sniff_buf);
                        to_write.is_empty()
                            || write_upstream_chunk(&weak, &conn, &mut writer, &to_write).await
                    };
                    if !ok {
                        return;
                    }
                }
            }
        } else if !chunk_buf.is_empty()
            && !write_upstream_chunk(&weak, &conn, &mut writer, &chunk_buf).await
        {
            return;
        }

        if send_fin {
            let _ = writer.shutdown().await;
            if let Some(stack) = weak.upgrade() {
                let should_close = {
                    let mut c = lock_or_recover(&conn);
                    c.upstream_fin_sent = true;
                    c.close_after_tx_drain && c.upstream_tx.is_empty()
                };
                if should_close {
                    stack.close_conn(&conn);
                }
            }
            return;
        }
    }
}

pub(super) async fn drive_upstream_rx(
    weak: Weak<SlirpNetStack>,
    conn: Arc<Mutex<TcpConn>>,
    mut reader: OwnedReadHalf,
) {
    let rx_notify = Arc::clone(&lock_or_recover(&conn).rx_notify);
    let mut buf = vec![0u8; RX_GRO_READ_BUF];
    loop {
        let read_cap = loop {
            let notified = rx_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let ready_cap = {
                let Some(stack) = weak.upgrade() else { return };
                let c = lock_or_recover(&conn);
                if c.state == TcpState::Closed {
                    return;
                }
                if c.sendq.len() < SNDBUF_HIGH {
                    let (gro_enabled, max_seg, _) = stack.effective_rx_gro(&c);
                    let target = if gro_enabled {
                        max_seg.saturating_mul(2).clamp(max_seg, RX_GRO_READ_BUF)
                    } else {
                        ((65_536 / max_seg).max(1) * max_seg).min(RX_GRO_READ_BUF)
                    };
                    Some(target)
                } else {
                    None
                }
            };
            if let Some(cap) = ready_cap {
                break cap;
            }
            notified.await;
        };

        let initial_read = match reader.try_read(&mut buf[..read_cap]) {
            Ok(n) => Ok(Ok(n)),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                tokio::time::timeout(Duration::from_secs(60), reader.read(&mut buf[..read_cap]))
                    .await
            }
            Err(e) => Ok(Err(e)),
        };

        match initial_read {
            Ok(Ok(0)) => {
                let Some(stack) = weak.upgrade() else { return };
                let mut c = lock_or_recover(&conn);
                if c.state == TcpState::Closed {
                    return;
                }
                c.remote_eof = true;
                stack.flush_locked(&mut c);
                return;
            }
            Ok(Ok(mut filled)) => {
                let mut hit_eof = false;
                // Greedily coalesce any immediately readable bytes from the kernel socket
                // receive buffer without ever blocking (zero added latency on short/interactive
                // reads, and eliminates partial-chunk / 56 B runt tail frames on bulk streams).
                while filled < read_cap {
                    match reader.try_read(&mut buf[filled..read_cap]) {
                        Ok(0) => {
                            hit_eof = true;
                            break;
                        }
                        Ok(k) => {
                            filled += k;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
                let Some(stack) = weak.upgrade() else { return };
                let mut c = lock_or_recover(&conn);
                if c.state == TcpState::Closed {
                    return;
                }
                if !c.enqueue(&buf[..filled]) {
                    drop(c);
                    stack.reject_conn(&conn);
                    return;
                }
                c.bytes_rx += filled as u64;
                c.last_activity = Instant::now();
                if hit_eof {
                    c.remote_eof = true;
                }
                stack.flush_locked(&mut c);
                if hit_eof {
                    return;
                }
            }
            Ok(Err(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::Interrupted
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::WouldBlock
                ) =>
            {
                let Some(stack) = weak.upgrade() else { return };
                if stack.stop.load(Ordering::Relaxed)
                    || lock_or_recover(&conn).state == TcpState::Closed
                {
                    return;
                }
            }
            Err(_) => {
                let Some(stack) = weak.upgrade() else { return };
                if stack.stop.load(Ordering::Relaxed)
                    || lock_or_recover(&conn).state == TcpState::Closed
                {
                    return;
                }
            }
            Ok(Err(_)) => {
                if let Some(stack) = weak.upgrade() {
                    stack.reject_conn(&conn);
                }
                return;
            }
        }
    }
}

pub(super) fn drain_deque_into(q: &mut VecDeque<u8>, take: usize, dst: &mut Vec<u8>) {
    dst.clear();
    if take == 0 {
        return;
    }
    dst.reserve(take);
    let (front, back) = q.as_slices();
    let first = take.min(front.len());
    dst.extend_from_slice(&front[..first]);
    if first < take {
        dst.extend_from_slice(&back[..take - first]);
    }
    if take == q.len() {
        q.clear();
    } else {
        q.drain(..take);
    }
}

pub(super) fn extend_deque_range(q: &VecDeque<u8>, off: usize, len: usize, dst: &mut Vec<u8>) {
    if len == 0 {
        return;
    }
    let (front, back) = q.as_slices();
    if off < front.len() {
        let first = len.min(front.len() - off);
        dst.extend_from_slice(&front[off..off + first]);
        if first < len {
            dst.extend_from_slice(&back[..len - first]);
        }
    } else {
        let back_off = off - front.len();
        dst.extend_from_slice(&back[back_off..back_off + len]);
    }
}

pub(super) fn is_valid_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DnsLookupResult {
    Ipv4(Vec<Ipv4Addr>),
    Ipv6Only,
    NxDomain,
    ServFail,
}

pub(super) fn classify_resolved_addrs(addrs: impl IntoIterator<Item = SocketAddr>) -> DnsLookupResult {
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

pub(super) fn classify_dns_error(err: &std::io::Error) -> DnsLookupResult {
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

pub(super) async fn resolve_ipv4_async(name: &str) -> DnsLookupResult {
    if let Ok(ip) = name.parse::<Ipv4Addr>() {
        return DnsLookupResult::Ipv4(vec![ip]);
    }
    match tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((name, 0u16)),
    )
    .await
    {
        Ok(Ok(addrs)) => classify_resolved_addrs(addrs),
        Ok(Err(e)) => classify_dns_error(&e),
        Err(_) => DnsLookupResult::ServFail,
    }
}

#[cfg(test)]
pub(super) fn resolve_ipv4_system(name: &str) -> DnsLookupResult {
    use std::net::ToSocketAddrs as _;
    if let Ok(ip) = name.parse::<Ipv4Addr>() {
        return DnsLookupResult::Ipv4(vec![ip]);
    }
    match (name, 0u16).to_socket_addrs() {
        Ok(addrs) => classify_resolved_addrs(addrs),
        Err(e) => classify_dns_error(&e),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SniffOutcome {
    NeedMore,
    NoHost,
    Host(String),
}

pub(super) fn policy_needs_host_sniff(policy: &NetworkPolicy) -> bool {
    !policy.deny_domains.is_empty() || (policy.default_deny && !policy.allow_domains.is_empty())
}

pub(super) fn check_sniffed_host(policy: &NetworkPolicy, host: &str) -> Result<(), NetworkDeniedReason> {
    match policy.check_domain(host) {
        Err(reason) => Err(reason),
        Ok(false) if policy.default_deny => {
            Err(NetworkDeniedReason::NotAllowlisted(host.to_string()))
        }
        Ok(_) => Ok(()),
    }
}

pub(super) fn sniff_tls_sni(buf: &[u8]) -> SniffOutcome {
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

pub(super) fn find_crlf(data: &[u8]) -> Option<usize> {
    data.windows(2).position(|w| w == b"\r\n")
}

pub(super) fn extract_http_host_value(raw: &str) -> String {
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

pub(super) fn sniff_http_host(buf: &[u8]) -> SniffOutcome {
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

pub(super) fn sniff_protocol_host(buf: &[u8]) -> SniffOutcome {
    match sniff_tls_sni(buf) {
        SniffOutcome::Host(h) => return SniffOutcome::Host(h),
        SniffOutcome::NeedMore => return SniffOutcome::NeedMore,
        SniffOutcome::NoHost => {}
    }
    sniff_http_host(buf)
}

pub(super) fn sum16(data: &[u8], mut acc: u32) -> u32 {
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

pub(super) fn fold_checksum(mut acc: u32) -> u16 {
    while (acc >> 16) != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

#[inline]
pub(super) fn tcp_partial_pseudo_csum(src: u32, dst: u32, tcp_len: usize) -> u16 {
    let mut acc = (src >> 16)
        + (src & 0xffff)
        + (dst >> 16)
        + (dst & 0xffff)
        + u32::from(PROTO_TCP)
        + (tcp_len as u32);
    while (acc >> 16) != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc as u16
}

pub(super) fn l4_checksum(segment: &[u8], src: u32, dst: u32, proto: u8) -> u16 {
    let pseudo = (src >> 16)
        + (src & 0xffff)
        + (dst >> 16)
        + (dst & 0xffff)
        + u32::from(proto)
        + (segment.len() as u32);
    fold_checksum(sum16(segment, pseudo))
}

pub(super) fn seq_diff(a: u32, b: u32) -> i32 {
    a.wrapping_sub(b) as i32
}

pub(super) fn seq_lt(a: u32, b: u32) -> bool {
    seq_diff(a, b) < 0
}

pub(super) fn seq_le(a: u32, b: u32) -> bool {
    seq_diff(a, b) <= 0
}


