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
        tx_notify: Arc::new(Notify::new()),
        rx_notify: Arc::new(Notify::new()),
        irs: 1000,
        rcv_nxt: 1001,
        iss: 5000,
        snd_una: 5001,
        snd_nxt: 5001,
        mss: 1460,
        rx_gro_capable: true,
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
        rx_abort: None,
        tx_abort: None,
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
    use std::io::Read as _;
    let Some(listener) = bind_loopback_tcp_or_skip() else {
        stack.shutdown();
        return;
    };
    let addr = listener.local_addr().unwrap();
    let client = std::net::TcpStream::connect(addr).expect("connect loopback");
    client.set_nonblocking(true).expect("set_nonblocking");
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
    let weak = Arc::downgrade(&stack);
    stack.runtime.block_on(async {
        let stream = tokio::net::TcpStream::from_std(client).expect("tokio TcpStream");
        let (_reader, writer) = stream.into_split();
        drive_upstream_tx(weak, Arc::clone(&hc_conn), writer).await;
    });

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

    use std::io::Read as _;
    let Some(listener) = bind_loopback_tcp_or_skip() else {
        stack.shutdown();
        return;
    };
    let addr = listener.local_addr().unwrap();
    let client = std::net::TcpStream::connect(addr).expect("connect loopback");
    client.set_nonblocking(true).expect("set_nonblocking");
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

    let weak = Arc::downgrade(&stack);
    stack.runtime.block_on(async {
        let stream = tokio::net::TcpStream::from_std(client).expect("tokio TcpStream");
        let (_reader, writer) = stream.into_split();
        drive_upstream_tx(weak, Arc::clone(&conn), writer).await;
    });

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

#[test]
fn tcp_lro_coalesces_large_sendq_and_recv_frame_into_tracks_rx_len() {
    let policy = Arc::new(NetworkPolicy::default());
    let stack = SlirpNetStack::new(policy, Arc::new(|| {}));
    assert_eq!(stack.rx_len(), 0);

    let conn_arc = make_established_conn(&stack, 49152);
    let mut conn = lock_or_recover(&conn_arc);
    let start_seq = conn.snd_nxt;
    conn.snd_una = start_seq;
    conn.snd_wl = start_seq.wrapping_add(65_536);

    // Queue 20 KiB of payload (would have been 14 separate 1460B frames without LRO).
    let payload: Vec<u8> = (0..20_480u32)
        .map(|i| (i.wrapping_mul(31) & 0xff) as u8)
        .collect();
    conn.sendq.extend(payload.iter().copied());

    stack.flush_locked(&mut conn);
    assert_eq!(
        conn.snd_nxt,
        start_seq.wrapping_add(payload.len() as u32),
        "all 20 KiB should coalesce and advance snd_nxt in 1 LRO segment"
    );
    assert_eq!(
        conn.sendq.len(),
        payload.len(),
        "unacked bytes remain in sendq until guest ACK"
    );

    let expected_frame_len = 54 + payload.len();
    assert_eq!(stack.rx_len(), expected_frame_len);

    let mut received = Vec::new();
    let n = stack.recv_frame_into(65_560, |frame| received.extend_from_slice(frame));
    assert_eq!(n, expected_frame_len);
    assert_eq!(stack.rx_len(), 0);
    assert_eq!(received[23], PROTO_TCP);
    assert_eq!(&received[54..], payload.as_slice());

    // Simulate guest ACK freeing sendq, then send a second coalesced segment reusing the pool.
    let payload2 = vec![0xA5u8; 4096];
    conn.sendq.clear();
    conn.snd_una = conn.snd_nxt;
    conn.snd_wl = conn.snd_nxt.wrapping_add(65_536);
    conn.sendq.extend(payload2.iter().copied());
    stack.flush_locked(&mut conn);
    assert_eq!(stack.rx_len(), 54 + payload2.len());
    let mut received2 = Vec::new();
    let n2 = stack.recv_frame_into(65_560, |frame| received2.extend_from_slice(frame));
    assert_eq!(n2, 54 + payload2.len());
    assert_eq!(&received2[54..], payload2.as_slice());
    assert_eq!(stack.rx_len(), 0);

    drop(conn);
    stack.shutdown();
}

#[test]
fn rx_len_pins_front_frame_against_concurrent_ctrl_preemption() {
    let policy = Arc::new(NetworkPolicy::default());
    let stack = SlirpNetStack::new(policy, Arc::new(|| {}));

    let data_frame = vec![0x11u8; 60];
    let ctrl_frame = vec![0x22u8; 300];

    assert!(stack.emit(data_frame.clone()));
    // Guest peeks rx_len() -> pins the 60-byte data frame in `staged_rx`.
    assert_eq!(stack.rx_len(), 60);

    // Host thread concurrently enqueues a larger 300-byte control reply (e.g. DNS/DHCP).
    assert!(stack.emit_ctrl(ctrl_frame.clone()));
    // Repeated rx_len() must still report the pinned 60-byte frame.
    assert_eq!(stack.rx_len(), 60);

    // Guest allocates a 60-byte buffer and receives the pinned data frame intact (no truncation).
    let mut first = Vec::new();
    let n1 = stack.recv_frame_into(60, |bytes| first.extend_from_slice(bytes));
    assert_eq!(n1, 60);
    assert_eq!(first, data_frame);

    // Next rx_len() surfaces the full 300-byte control frame.
    assert_eq!(stack.rx_len(), 300);
    let mut second = Vec::new();
    let n2 = stack.recv_frame_into(300, |bytes| second.extend_from_slice(bytes));
    assert_eq!(n2, 300);
    assert_eq!(second, ctrl_frame);
    assert_eq!(stack.rx_len(), 0);

    stack.shutdown();
}

fn current_os_thread_count() -> Option<usize> {
    #[cfg(target_os = "macos")]
    {
        let mut info = std::mem::MaybeUninit::<libc::proc_taskinfo>::zeroed();
        let size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
        let ret = unsafe {
            libc::proc_pidinfo(
                std::process::id() as libc::c_int,
                libc::PROC_PIDTASKINFO,
                0,
                info.as_mut_ptr().cast(),
                size,
            )
        };
        if ret == size {
            let info = unsafe { info.assume_init() };
            return Some(info.pti_threadnum as usize);
        }
        None
    }
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Threads:") {
                return rest.trim().parse().ok();
            }
        }
        None
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn build_tcp_eth_frame(
    src_ip: u32,
    sport: u16,
    dst_ip: u32,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    win: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut l4 = vec![0u8; 20 + payload.len()];
    l4[0..2].copy_from_slice(&sport.to_be_bytes());
    l4[2..4].copy_from_slice(&dport.to_be_bytes());
    l4[4..8].copy_from_slice(&seq.to_be_bytes());
    l4[8..12].copy_from_slice(&ack.to_be_bytes());
    l4[12] = 0x50;
    l4[13] = flags;
    l4[14..16].copy_from_slice(&win.to_be_bytes());
    l4[20..].copy_from_slice(payload);
    let csum = l4_checksum(&l4, src_ip, dst_ip, PROTO_TCP);
    l4[16..18].copy_from_slice(&csum.to_be_bytes());
    build_ipv4_eth_frame(src_ip, dst_ip, PROTO_TCP, &l4)
}

fn build_udp_eth_frame(
    src_ip: u32,
    sport: u16,
    dst_ip: u32,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let ulen = (8 + payload.len()) as u16;
    let mut l4 = vec![0u8; ulen as usize];
    l4[0..2].copy_from_slice(&sport.to_be_bytes());
    l4[2..4].copy_from_slice(&dport.to_be_bytes());
    l4[4..6].copy_from_slice(&ulen.to_be_bytes());
    l4[8..].copy_from_slice(payload);
    let mut csum = l4_checksum(&l4, src_ip, dst_ip, PROTO_UDP);
    if csum == 0 {
        csum = 0xffff;
    }
    l4[6..8].copy_from_slice(&csum.to_be_bytes());
    build_ipv4_eth_frame(src_ip, dst_ip, PROTO_UDP, &l4)
}

#[test]
fn high_concurrency_64_tcp_and_dns_sessions_integrity_and_teardown() {
    use tokio::io::AsyncWriteExt as _;

    const N_TCP: usize = 64;
    const N_DNS: usize = 64;
    const PAYLOAD_LEN: usize = 4096;

    let Some(std_listener) = bind_loopback_tcp_or_skip() else {
        return;
    };
    let server_port = std_listener.local_addr().unwrap().port();
    std_listener.set_nonblocking(true).unwrap();

    // Dedicated 1-worker Tokio runtime for the loopback echo server so the server itself
    // spawns 0 per-connection OS threads.
    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_name("test-echo-srv")
        .enable_all()
        .build()
        .expect("server runtime");
    let server_task = server_rt.spawn(async move {
        let listener =
            tokio::net::TcpListener::from_std(std_listener).expect("tokio TcpListener");
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let _ = sock.set_nodelay(true);
            tokio::spawn(async move {
                let (mut r, mut w) = sock.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
                let _ = w.shutdown().await;
            });
        }
    });

    // Dedicated 2-worker Tokio runtime entered as the ambient runtime so we can verify
    // both 0 per-connection OS threads spawned and 0 leaked Tokio tasks on teardown.
    let net_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(2)
        .thread_name("test-net-rt")
        .enable_all()
        .build()
        .expect("net runtime");
    assert_eq!(net_rt.metrics().num_workers(), 2);

    // Give runtimes time to settle before taking baseline OS thread count.
    std::thread::sleep(Duration::from_millis(20));
    let threads_before = current_os_thread_count();
    let mut peak_threads = threads_before.unwrap_or(0);

    let policy = Arc::new(NetworkPolicy {
        allow_network: true,
        block_private_networks: false,
        default_deny: false,
        deny_cidrs: vec![],
        allow_cidrs: vec![],
        deny_domains: vec![],
        allow_domains: vec![],
        proxy_url: None,
    });
    let stack = {
        let _guard = net_rt.enter();
        SlirpNetStack::new(policy, Arc::new(|| {}))
    };
    let start = Instant::now();

    struct TcpSession {
        gport: u16,
        snd_nxt: u32,
        rcv_nxt: u32,
        established: bool,
        done: bool,
        expected: Vec<u8>,
        received: Vec<u8>,
    }

    let mut sessions: Vec<TcpSession> = (0..N_TCP)
        .map(|i| {
            let gport = 50_000 + i as u16;
            let isn = 10_000 + (i as u32) * 1000;
            let expected: Vec<u8> = (0..PAYLOAD_LEN)
                .map(|j| ((i.wrapping_mul(37).wrapping_add(j)) & 0xff) as u8)
                .collect();
            TcpSession {
                gport,
                snd_nxt: isn.wrapping_add(1),
                rcv_nxt: 0,
                established: false,
                done: false,
                expected,
                received: Vec::with_capacity(PAYLOAD_LEN),
            }
        })
        .collect();

    // Fire all 64 TCP SYNs simultaneously.
    for (i, s) in sessions.iter().enumerate() {
        let isn = 10_000 + (i as u32) * 1000;
        let syn = build_tcp_eth_frame(
            GUEST_IP,
            s.gport,
            GW_IP,
            server_port,
            isn,
            0,
            TCP_SYN,
            65_535,
            &[],
        );
        stack.send_frame(&syn);
    }

    // Track 64 UDP DNS queries (paced up to MAX_DNS_JOBS concurrent in flight).
    let mut dns_sent = 0usize;
    let mut dns_in_flight = 0usize;
    let mut dns_done = [false; N_DNS];
    let mut dns_completed = 0usize;
    let mut tcp_completed = 0usize;

    let send_dns_query = |idx: usize, stack: &Arc<SlirpNetStack>| {
        let txid = 0x4000 + idx as u16;
        let sport = 56_000 + idx as u16;
        let q = if idx % 2 == 0 {
            let oct = ((idx / 2) + 1) as u8;
            build_dns_query(txid, &format!("1.2.3.{oct}"), 1)
        } else {
            build_dns_query(txid, &format!("svc-{idx}.example"), 28) // AAAA
        };
        let frame = build_udp_eth_frame(GUEST_IP, sport, DNS_IP, 53, &q);
        stack.send_frame(&frame);
    };

    let deadline = Instant::now() + Duration::from_secs(15);
    while (tcp_completed < N_TCP || dns_completed < N_DNS) && Instant::now() < deadline {
        while dns_sent < N_DNS && dns_in_flight < MAX_DNS_JOBS {
            send_dns_query(dns_sent, &stack);
            dns_sent += 1;
            dns_in_flight += 1;
        }

        if let Some(t) = current_os_thread_count() {
            peak_threads = peak_threads.max(t);
        }

        let mut progressed = false;
        while let Some(frame) = stack.recv_frame() {
            progressed = true;
            if frame.len() < 34 || frame[23] == PROTO_ICMP {
                continue;
            }
            if frame[23] == PROTO_UDP && frame.len() >= 54 {
                let sport = u16::from_be_bytes([frame[34], frame[35]]);
                let dport = u16::from_be_bytes([frame[36], frame[37]]);
                if sport == 53 && dport >= 56_000 && dport < 56_000 + N_DNS as u16 {
                    let idx = (dport - 56_000) as usize;
                    let dns = &frame[42..];
                    let txid = u16::from_be_bytes([dns[0], dns[1]]);
                    let rcode = u16::from_be_bytes([dns[2], dns[3]]) & 0x000f;
                    let ancount = u16::from_be_bytes([dns[6], dns[7]]);
                    assert_eq!(txid, 0x4000 + idx as u16);
                    assert_eq!(rcode, 0);
                    if idx % 2 == 0 {
                        let oct = ((idx / 2) + 1) as u8;
                        assert_eq!(ancount, 1);
                        assert_eq!(&dns[dns.len() - 4..], &[1, 2, 3, oct]);
                    } else {
                        assert_eq!(ancount, 0);
                    }
                    if !dns_done[idx] {
                        dns_done[idx] = true;
                        dns_completed += 1;
                        dns_in_flight = dns_in_flight.saturating_sub(1);
                    }
                }
                continue;
            }
            if frame[23] == PROTO_TCP && frame.len() >= 54 {
                let sport = u16::from_be_bytes([frame[34], frame[35]]);
                let dport = u16::from_be_bytes([frame[36], frame[37]]);
                if sport != server_port || dport < 50_000 || dport >= 50_000 + N_TCP as u16 {
                    continue;
                }
                let idx = (dport - 50_000) as usize;
                let seq = u32::from_be_bytes(frame[38..42].try_into().unwrap());
                let hl = ((frame[46] >> 4) as usize) * 4;
                let flags = frame[47];
                let payload = &frame[34 + hl..];
                let s = &mut sessions[idx];
                assert_eq!(
                    flags & TCP_RST,
                    0,
                    "unexpected RST on TCP session {idx}"
                );

                if (flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK) && !s.established {
                    s.established = true;
                    s.rcv_nxt = seq.wrapping_add(1);
                    // Send ACK + payload chunks + FIN.
                    let ack_f = build_tcp_eth_frame(
                        GUEST_IP,
                        s.gport,
                        GW_IP,
                        server_port,
                        s.snd_nxt,
                        s.rcv_nxt,
                        TCP_ACK,
                        65_535,
                        &[],
                    );
                    stack.send_frame(&ack_f);
                    for chunk in s.expected.chunks(1400) {
                        let data_f = build_tcp_eth_frame(
                            GUEST_IP,
                            s.gport,
                            GW_IP,
                            server_port,
                            s.snd_nxt,
                            s.rcv_nxt,
                            TCP_PSH | TCP_ACK,
                            65_535,
                            chunk,
                        );
                        s.snd_nxt = s.snd_nxt.wrapping_add(chunk.len() as u32);
                        stack.send_frame(&data_f);
                    }
                    let fin_f = build_tcp_eth_frame(
                        GUEST_IP,
                        s.gport,
                        GW_IP,
                        server_port,
                        s.snd_nxt,
                        s.rcv_nxt,
                        TCP_FIN | TCP_ACK,
                        65_535,
                        &[],
                    );
                    s.snd_nxt = s.snd_nxt.wrapping_add(1);
                    stack.send_frame(&fin_f);
                } else if s.established && !s.done {
                    let mut need_ack = false;
                    if !payload.is_empty() && seq == s.rcv_nxt {
                        s.received.extend_from_slice(payload);
                        s.rcv_nxt = s.rcv_nxt.wrapping_add(payload.len() as u32);
                        need_ack = true;
                    }
                    if (flags & TCP_FIN) != 0 && seq.wrapping_add(payload.len() as u32) == s.rcv_nxt {
                        s.rcv_nxt = s.rcv_nxt.wrapping_add(1);
                        s.done = true;
                        tcp_completed += 1;
                        need_ack = true;
                    }
                    if need_ack {
                        let ack_f = build_tcp_eth_frame(
                            GUEST_IP,
                            s.gport,
                            GW_IP,
                            server_port,
                            s.snd_nxt,
                            s.rcv_nxt,
                            TCP_ACK,
                            65_535,
                            &[],
                        );
                        stack.send_frame(&ack_f);
                    }
                }
            }
        }
        if !progressed {
            std::thread::sleep(Duration::from_micros(200));
        }
    }

    let elapsed = start.elapsed();
    eprintln!(
        "[net-bench] 64 TCP (4KiB echo each) + 64 DNS completed in {:?} | threads_before={:?} peak_threads={} delta={}",
        elapsed,
        threads_before,
        peak_threads,
        peak_threads.saturating_sub(threads_before.unwrap_or(0)),
    );

    assert_eq!(tcp_completed, N_TCP, "all 64 TCP sessions must complete");
    assert_eq!(dns_completed, N_DNS, "all 64 DNS queries must complete");
    for (i, s) in sessions.iter().enumerate() {
        assert_eq!(
            s.received, s.expected,
            "echo payload mismatch on TCP session {i}"
        );
    }

    stack.shutdown();
    stack.connections.wait_zero(Duration::from_secs(2));
    stack.dns_jobs.wait_zero(Duration::from_secs(2));
    assert!(lock_or_recover(&stack.inner).tcp.is_empty());
    assert!(lock_or_recover(&stack.inner).dns_tasks.is_empty());

    let task_deadline = Instant::now() + Duration::from_secs(2);
    while net_rt.metrics().num_alive_tasks() > 0 && Instant::now() < task_deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        net_rt.metrics().num_alive_tasks(),
        0,
        "all spawned Tokio tasks must exit cleanly after shutdown"
    );
    assert_eq!(net_rt.metrics().num_workers(), 2);

    server_task.abort();
    drop(server_rt);
    drop(stack);
    drop(net_rt);
}

#[test]
fn drop_without_shutdown_cancels_active_tcp_and_dns_tasks() {
    let Some(std_listener) = bind_loopback_tcp_or_skip() else {
        return;
    };
    let server_port = std_listener.local_addr().unwrap().port();
    std_listener.set_nonblocking(true).unwrap();

    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_name("test-drop-srv")
        .enable_all()
        .build()
        .expect("server runtime");
    // Hold accepted sockets open indefinitely to verify Drop cancels parked RX/TX tasks.
    let held_sockets: Arc<Mutex<Vec<tokio::net::TcpStream>>> = Arc::new(Mutex::new(Vec::new()));
    let held_bg = Arc::clone(&held_sockets);
    let server_task = server_rt.spawn(async move {
        let listener =
            tokio::net::TcpListener::from_std(std_listener).expect("tokio TcpListener");
        while let Ok((sock, _)) = listener.accept().await {
            lock_or_recover(&held_bg).push(sock);
        }
    });

    let net_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("test-drop-net")
        .enable_all()
        .build()
        .expect("net runtime");

    let policy = Arc::new(NetworkPolicy {
        allow_network: true,
        block_private_networks: false,
        default_deny: false,
        deny_cidrs: vec![],
        allow_cidrs: vec![],
        deny_domains: vec![],
        allow_domains: vec![],
        proxy_url: None,
    });
    let stack = {
        let _guard = net_rt.enter();
        SlirpNetStack::new(policy, Arc::new(|| {}))
    };
    let weak = Arc::downgrade(&stack);
    let connections = Arc::clone(&stack.connections);
    let dns_jobs = Arc::clone(&stack.dns_jobs);

    // Open 16 active TCP connections and wait until all 16 reach SynRcvd (RX+TX tasks parked).
    for i in 0..16u16 {
        let syn = build_tcp_eth_frame(
            GUEST_IP,
            52_000 + i,
            GW_IP,
            server_port,
            1000 + u32::from(i) * 100,
            0,
            TCP_SYN,
            65_535,
            &[],
        );
        stack.send_frame(&syn);
    }
    let mut syn_acks = 0usize;
    let deadline = Instant::now() + Duration::from_secs(5);
    while syn_acks < 16 && Instant::now() < deadline {
        if let Some(frame) = stack.recv_frame() {
            if frame.len() >= 54
                && frame[23] == PROTO_TCP
                && (frame[47] & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK)
            {
                syn_acks += 1;
            }
        } else {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    assert_eq!(syn_acks, 16, "all 16 TCP connections must connect");
    assert!(
        net_rt.metrics().num_alive_tasks() >= 33,
        "expected timer + 16*2 TCP tasks alive before drop"
    );

    // Drop without calling `shutdown()` — must not cycle-leak and must abort all 33+ tasks.
    drop(stack);

    assert!(
        weak.upgrade().is_none(),
        "SlirpNetStack must drop immediately with Weak task references"
    );
    connections.wait_zero(Duration::from_secs(2));
    dns_jobs.wait_zero(Duration::from_secs(2));
    let task_deadline = Instant::now() + Duration::from_secs(2);
    while net_rt.metrics().num_alive_tasks() > 0 && Instant::now() < task_deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        net_rt.metrics().num_alive_tasks(),
        0,
        "all TCP/timer tasks must cancel promptly on Drop"
    );

    server_task.abort();
    lock_or_recover(&held_sockets).clear();
    drop(server_rt);
    drop(net_rt);
}

#[derive(Clone, Copy)]
enum TxCsumMode {
    Full,
    PartialPseudo,
    PartialZeroLen,
    Zero,
    Bogus(u16),
}

#[allow(clippy::too_many_arguments)]
fn build_tcp_tso_eth_frame(
    src_ip: u32,
    sport: u16,
    dst_ip: u32,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    win: u16,
    ip_opts: &[u8],
    tcp_opts: &[u8],
    payload: &[u8],
    gso_zero_ip_len: bool,
    csum_mode: TxCsumMode,
) -> Vec<u8> {
    assert_eq!(ip_opts.len() % 4, 0);
    assert_eq!(tcp_opts.len() % 4, 0);
    let ihl = IPV4_MIN_HDR_LEN + ip_opts.len();
    let tcp_hl = TCP_MIN_HDR_LEN + tcp_opts.len();
    let tcp_len = tcp_hl + payload.len();
    let ip_len = ihl + tcp_len;
    let mut f = vec![0u8; ETH_HDR_LEN + ip_len];
    f[0..6].copy_from_slice(&GW_MAC);
    f[6..12].copy_from_slice(&GUEST_MAC_DEFAULT);
    f[12..14].copy_from_slice(&ETH_IP.to_be_bytes());
    f[14] = 0x40 | ((ihl / 4) as u8);
    let wire_ip_total = if gso_zero_ip_len { 0u16 } else { ip_len as u16 };
    f[16..18].copy_from_slice(&wire_ip_total.to_be_bytes());
    f[20..22].copy_from_slice(&0x4000u16.to_be_bytes());
    f[22] = 64;
    f[23] = PROTO_TCP;
    f[26..30].copy_from_slice(&src_ip.to_be_bytes());
    f[30..34].copy_from_slice(&dst_ip.to_be_bytes());
    if !ip_opts.is_empty() {
        f[34..34 + ip_opts.len()].copy_from_slice(ip_opts);
    }
    let ip_csum = fold_checksum(sum16(&f[ETH_HDR_LEN..ETH_HDR_LEN + ihl], 0));
    f[24..26].copy_from_slice(&ip_csum.to_be_bytes());

    let l4 = ETH_HDR_LEN + ihl;
    f[l4..l4 + 2].copy_from_slice(&sport.to_be_bytes());
    f[l4 + 2..l4 + 4].copy_from_slice(&dport.to_be_bytes());
    f[l4 + 4..l4 + 8].copy_from_slice(&seq.to_be_bytes());
    f[l4 + 8..l4 + 12].copy_from_slice(&ack.to_be_bytes());
    f[l4 + 12] = ((tcp_hl / 4) as u8) << 4;
    f[l4 + 13] = flags;
    f[l4 + 14..l4 + 16].copy_from_slice(&win.to_be_bytes());
    if !tcp_opts.is_empty() {
        f[l4 + 20..l4 + tcp_hl].copy_from_slice(tcp_opts);
    }
    f[l4 + tcp_hl..].copy_from_slice(payload);
    let csum = match csum_mode {
        TxCsumMode::Full => l4_checksum(&f[l4..], src_ip, dst_ip, PROTO_TCP),
        TxCsumMode::PartialPseudo => tcp_partial_pseudo_csum(src_ip, dst_ip, tcp_len),
        TxCsumMode::PartialZeroLen => tcp_partial_pseudo_csum(src_ip, dst_ip, 0),
        TxCsumMode::Zero => 0,
        TxCsumMode::Bogus(v) => v,
    };
    f[l4 + 16..l4 + 18].copy_from_slice(&csum.to_be_bytes());
    f
}

fn handshake_loopback_conn(
    stack: &Arc<SlirpNetStack>,
    gport: u16,
    server_port: u16,
    isn: u32,
    wscale: Option<u8>,
) -> (u32, u32, u8) {
    let mut tcp_opts = vec![2, 4, 0x05, 0xb4]; // MSS 1460
    if let Some(ws) = wscale {
        tcp_opts.extend_from_slice(&[1, 3, 3, ws]);
    }
    let syn = build_tcp_tso_eth_frame(
        GUEST_IP,
        gport,
        GW_IP,
        server_port,
        isn,
        0,
        TCP_SYN,
        65_535,
        &[],
        &tcp_opts,
        &[],
        false,
        TxCsumMode::PartialPseudo,
    );
    stack.send_frame(&syn);

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Some(frame) = stack.recv_frame() {
            if frame.len() >= 54
                && frame[23] == PROTO_TCP
                && u16::from_be_bytes([frame[34], frame[35]]) == server_port
                && u16::from_be_bytes([frame[36], frame[37]]) == gport
                && (frame[47] & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK)
            {
                let peer_seq = u32::from_be_bytes(frame[38..42].try_into().unwrap());
                let rcv_nxt = peer_seq.wrapping_add(1);
                let snd_nxt = isn.wrapping_add(1);
                let hl = ((frame[46] >> 4) as usize) * 4;
                let mut peer_wscale = 0u8;
                let mut i = 54usize;
                while i < 34 + hl {
                    let k = frame[i];
                    if k == 0 {
                        break;
                    }
                    if k == 1 {
                        i += 1;
                        continue;
                    }
                    if i + 2 > 34 + hl {
                        break;
                    }
                    let olen = (frame[i + 1] as usize).max(2);
                    if i + olen > 34 + hl {
                        break;
                    }
                    if k == 3 && olen >= 3 {
                        peer_wscale = frame[i + 2];
                    }
                    i += olen;
                }
                let ack = build_tcp_tso_eth_frame(
                    GUEST_IP,
                    gport,
                    GW_IP,
                    server_port,
                    snd_nxt,
                    rcv_nxt,
                    TCP_ACK,
                    65_535,
                    &[],
                    &[],
                    &[],
                    false,
                    TxCsumMode::PartialPseudo,
                );
                stack.send_frame(&ack);
                return (snd_nxt, rcv_nxt, peer_wscale);
            }
        } else {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    panic!("timed out waiting for SYN+ACK on port {gport}");
}

#[test]
fn tcp_tx_tso_gso_super_frame_ingestion_and_header_validation() {
    use tokio::io::AsyncReadExt as _;

    let Some(std_listener) = bind_loopback_tcp_or_skip() else {
        return;
    };
    let server_port = std_listener.local_addr().unwrap().port();
    std_listener.set_nonblocking(true).unwrap();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("test-tso-val")
        .enable_all()
        .build()
        .expect("runtime");

    let received_all = Arc::new(Mutex::new(Vec::<u8>::new()));
    let received_bg = Arc::clone(&received_all);
    let server_task = rt.spawn(async move {
        let listener =
            tokio::net::TcpListener::from_std(std_listener).expect("tokio TcpListener");
        let (mut sock, _) = listener.accept().await.expect("accept");
        let mut buf = Vec::new();
        sock.read_to_end(&mut buf).await.expect("read_to_end");
        *lock_or_recover(&received_bg) = buf;
    });

    let policy = Arc::new(NetworkPolicy {
        allow_network: true,
        block_private_networks: false,
        default_deny: false,
        deny_cidrs: vec![],
        allow_cidrs: vec![],
        deny_domains: vec![],
        allow_domains: vec![],
        proxy_url: None,
    });
    let stack = {
        let _guard = rt.enter();
        SlirpNetStack::new(policy, Arc::new(|| {}))
    };

    let gport = 54_100u16;
    let (mut snd_nxt, rcv_nxt, peer_wscale) =
        handshake_loopback_conn(&stack, gport, server_port, 100_000, Some(4));
    assert_eq!(peer_wscale, 4);

    let key = TcpKey {
        gport,
        dst_ip: GW_IP,
        dst_port: server_port,
    };
    let conn = lock_or_recover(&stack.inner)
        .tcp
        .get(&key)
        .cloned()
        .expect("established TCP conn");

    let mut expected = Vec::new();

    // 1. Max-size 65,535 B IPv4 TSO super-frame (65,495 B TCP payload) with CHECKSUM_PARTIAL.
    let tso_max: Vec<u8> = (0..TX_TSO_MAX_PAYLOAD)
        .map(|i| ((i.wrapping_mul(17).wrapping_add(3)) & 0xff) as u8)
        .collect();
    let f_max = build_tcp_tso_eth_frame(
        GUEST_IP,
        gport,
        GW_IP,
        server_port,
        snd_nxt,
        rcv_nxt,
        TCP_PSH | TCP_ACK,
        65_535,
        &[],
        &[],
        &tso_max,
        false,
        TxCsumMode::PartialPseudo,
    );
    assert_eq!(f_max.len(), TX_TSO_MAX_FRAME_LEN);
    stack.send_frame(&f_max);
    snd_nxt = snd_nxt.wrapping_add(tso_max.len() as u32);
    expected.extend_from_slice(&tso_max);
    assert_eq!(
        lock_or_recover(&conn).rcv_nxt,
        snd_nxt,
        "65,495 B TSO super-frame must advance rcv_nxt in ONE shot"
    );
    let ack1 = stack.recv_frame().expect("ACK for 65,495 B TSO frame");
    assert_eq!(
        u32::from_be_bytes(ack1[42..46].try_into().unwrap()),
        snd_nxt
    );

    // 2. GSO zero-length IPv4 marker (`ip_total_len == 0`) with 4 B IP options + 12 B TCP options.
    let gso_payload: Vec<u8> = (0..65_440usize)
        .map(|i| ((i.wrapping_mul(29).wrapping_add(0x5a)) & 0xff) as u8)
        .collect();
    let ip_opts = [1u8; 4]; // 4 B NOP IP options (IHL = 24)
    let tcp_opts = [1u8; 12]; // 12 B NOP TCP options (data offset = 32)
    let f_gso = build_tcp_tso_eth_frame(
        GUEST_IP,
        gport,
        GW_IP,
        server_port,
        snd_nxt,
        rcv_nxt,
        TCP_PSH | TCP_ACK,
        65_535,
        &ip_opts,
        &tcp_opts,
        &gso_payload,
        true,
        TxCsumMode::Zero,
    );
    assert_eq!(u16::from_be_bytes([f_gso[16], f_gso[17]]), 0);
    stack.send_frame(&f_gso);
    snd_nxt = snd_nxt.wrapping_add(gso_payload.len() as u32);
    expected.extend_from_slice(&gso_payload);
    assert_eq!(
        lock_or_recover(&conn).rcv_nxt,
        snd_nxt,
        "ip_total_len==0 GSO super-frame with IP/TCP opts must advance rcv_nxt in ONE shot"
    );
    let _ = stack.recv_frame().expect("ACK for GSO zero-len frame");

    // 3. Normal-sized frame with NETIF_F_HW_CSUM (PartialPseudo) and full RFC 793 checksum.
    let hw_small = b"hw-csum-normal-segment";
    let f_hw = build_tcp_tso_eth_frame(
        GUEST_IP,
        gport,
        GW_IP,
        server_port,
        snd_nxt,
        rcv_nxt,
        TCP_PSH | TCP_ACK,
        65_535,
        &[],
        &[],
        hw_small,
        false,
        TxCsumMode::PartialPseudo,
    );
    stack.send_frame(&f_hw);
    snd_nxt = snd_nxt.wrapping_add(hw_small.len() as u32);
    expected.extend_from_slice(hw_small);
    assert_eq!(lock_or_recover(&conn).rcv_nxt, snd_nxt);
    let _ = stack.recv_frame().expect("ACK for HW_CSUM normal frame");

    let sw_small = b"full-csum-normal-segment";
    let f_sw = build_tcp_tso_eth_frame(
        GUEST_IP,
        gport,
        GW_IP,
        server_port,
        snd_nxt,
        rcv_nxt,
        TCP_PSH | TCP_ACK,
        65_535,
        &[],
        &[],
        sw_small,
        false,
        TxCsumMode::Full,
    );
    stack.send_frame(&f_sw);
    snd_nxt = snd_nxt.wrapping_add(sw_small.len() as u32);
    expected.extend_from_slice(sw_small);
    assert_eq!(lock_or_recover(&conn).rcv_nxt, snd_nxt);
    let _ = stack.recv_frame().expect("ACK for full-csum normal frame");

    // 4. Normal-sized frame with corrupted TCP checksum is safely dropped.
    let bad_normal = b"corrupted-normal-segment";
    let f_bad_csum = build_tcp_tso_eth_frame(
        GUEST_IP,
        gport,
        GW_IP,
        server_port,
        snd_nxt,
        rcv_nxt,
        TCP_PSH | TCP_ACK,
        65_535,
        &[],
        &[],
        bad_normal,
        false,
        TxCsumMode::Bogus(0xdead),
    );
    stack.send_frame(&f_bad_csum);
    assert_eq!(
        lock_or_recover(&conn).rcv_nxt,
        snd_nxt,
        "corrupted normal-sized TCP frame must be rejected"
    );

    // 5. Oversized TSO frame (> 1460 B) skips full-payload TCP checksum even with bogus csum.
    let tso_skip_csum = vec![0x77u8; 4096];
    let f_tso_skip = build_tcp_tso_eth_frame(
        GUEST_IP,
        gport,
        GW_IP,
        server_port,
        snd_nxt,
        rcv_nxt,
        TCP_PSH | TCP_ACK,
        65_535,
        &[],
        &[],
        &tso_skip_csum,
        false,
        TxCsumMode::Bogus(0xdead),
    );
    stack.send_frame(&f_tso_skip);
    snd_nxt = snd_nxt.wrapping_add(tso_skip_csum.len() as u32);
    expected.extend_from_slice(&tso_skip_csum);
    assert_eq!(lock_or_recover(&conn).rcv_nxt, snd_nxt);
    let _ = stack.recv_frame();

    // 6. Strict bounds & header validation rejects all malformed frames.
    // 6a. Frame exceeding TX_TSO_MAX_FRAME_LEN (65,550 B).
    let mut f_too_big = f_gso.clone();
    f_too_big.resize(TX_TSO_MAX_FRAME_LEN + 1, 0);
    stack.send_frame(&f_too_big);
    assert_eq!(lock_or_recover(&conn).rcv_nxt, snd_nxt);

    // 6b. Truncated IPv4 frame (ip_total_len > frame.len() - 14).
    let mut f_trunc = build_tcp_tso_eth_frame(
        GUEST_IP,
        gport,
        GW_IP,
        server_port,
        snd_nxt,
        rcv_nxt,
        TCP_PSH | TCP_ACK,
        65_535,
        &[],
        &[],
        b"abc",
        false,
        TxCsumMode::Zero,
    );
    f_trunc[16..18].copy_from_slice(&2000u16.to_be_bytes());
    stack.send_frame(&f_trunc);
    assert_eq!(lock_or_recover(&conn).rcv_nxt, snd_nxt);

    // 6c. IPv4 total_len < IHL.
    let mut f_short_tot = f_trunc.clone();
    f_short_tot[16..18].copy_from_slice(&12u16.to_be_bytes());
    stack.send_frame(&f_short_tot);
    assert_eq!(lock_or_recover(&conn).rcv_nxt, snd_nxt);

    // 6d. IPv4 IHL < 20.
    let mut f_bad_ihl = f_hw.clone();
    f_bad_ihl[14] = 0x43; // IHL = 12
    stack.send_frame(&f_bad_ihl);
    assert_eq!(lock_or_recover(&conn).rcv_nxt, snd_nxt);

    // 6e. TCP data offset < 20 and TCP data offset past end of IP packet.
    let mut f_bad_doff = f_hw.clone();
    f_bad_doff[46] = 0x30; // TCP hdr len = 12
    stack.send_frame(&f_bad_doff);
    assert_eq!(lock_or_recover(&conn).rcv_nxt, snd_nxt);
    let mut f_over_doff = build_tcp_tso_eth_frame(
        GUEST_IP,
        gport,
        GW_IP,
        server_port,
        snd_nxt,
        rcv_nxt,
        TCP_ACK,
        65_535,
        &[],
        &[],
        &[],
        false,
        TxCsumMode::Zero,
    );
    f_over_doff[46] = 0xf0; // TCP hdr len = 60 > 20
    stack.send_frame(&f_over_doff);
    assert_eq!(lock_or_recover(&conn).rcv_nxt, snd_nxt);

    // 6f. `ip_total_len == 0` must be rejected for non-TCP (ICMP echo to GW_IP).
    while stack.recv_frame().is_some() {}
    let mut echo = vec![8u8, 0, 0, 0, 0x01, 0x02, 0x00, 0x01];
    let echo_csum = fold_checksum(sum16(&echo, 0));
    echo[2..4].copy_from_slice(&echo_csum.to_be_bytes());
    let mut icmp_zero_len = build_ipv4_eth_frame(GUEST_IP, GW_IP, PROTO_ICMP, &echo);
    icmp_zero_len[16..18].copy_from_slice(&0u16.to_be_bytes());
    stack.send_frame(&icmp_zero_len);
    assert!(
        stack.recv_frame().is_none(),
        "ICMP frame with ip_total_len==0 must be rejected"
    );

    // 7. Send FIN and verify the upstream loopback socket received the exact stream.
    let fin = build_tcp_tso_eth_frame(
        GUEST_IP,
        gport,
        GW_IP,
        server_port,
        snd_nxt,
        rcv_nxt,
        TCP_FIN | TCP_ACK,
        65_535,
        &[],
        &[],
        &[],
        false,
        TxCsumMode::PartialPseudo,
    );
    stack.send_frame(&fin);

    rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("server finish timeout")
            .expect("server join");
    });

    let got = lock_or_recover(&received_all);
    assert_eq!(got.len(), expected.len());
    assert_eq!(got.as_slice(), expected.as_slice());

    stack.shutdown();
    drop(stack);
    drop(rt);
}

#[test]
fn tcp_tx_tso_super_frame_enforces_tls_sni_and_http_host_policy() {
    use tokio::io::AsyncReadExt as _;

    let Some(std_listener) = bind_loopback_tcp_or_skip() else {
        return;
    };
    let server_port = std_listener.local_addr().unwrap().port();
    std_listener.set_nonblocking(true).unwrap();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("test-tso-policy")
        .enable_all()
        .build()
        .expect("runtime");

    let seen_chunks: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_bg = Arc::clone(&seen_chunks);
    let server_task = rt.spawn(async move {
        let listener =
            tokio::net::TcpListener::from_std(std_listener).expect("tokio TcpListener");
        for _ in 0..3 {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut buf = Vec::new();
            let _ = sock.read_to_end(&mut buf).await;
            lock_or_recover(&seen_bg).push(buf);
        }
    });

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
    let stack = {
        let _guard = rt.enter();
        SlirpNetStack::new(Arc::clone(&policy), Arc::new(|| {}))
    };
    stack.set_policy(policy, Some(Arc::clone(&tracker)));

    // 1. Denied HTTP Host inside a 64 KiB GSO super-frame (ip_total_len == 0).
    let (snd1, rcv1, _) = handshake_loopback_conn(&stack, 54_201, server_port, 200_000, Some(4));
    let mut http_bad =
        b"POST /upload HTTP/1.1\r\nHost: upload.evil.example\r\nContent-Length: 65000\r\n\r\n"
            .to_vec();
    http_bad.resize(65_000, b'A');
    let f_http_bad = build_tcp_tso_eth_frame(
        GUEST_IP,
        54_201,
        GW_IP,
        server_port,
        snd1,
        rcv1,
        TCP_PSH | TCP_ACK,
        65_535,
        &[],
        &[],
        &http_bad,
        true,
        TxCsumMode::PartialZeroLen,
    );
    stack.send_frame(&f_http_bad);
    let mut saw_rst1 = false;
    let dl1 = Instant::now() + Duration::from_secs(3);
    while !saw_rst1 && Instant::now() < dl1 {
        if let Some(f) = stack.recv_frame() {
            if f.len() >= 54 && f[23] == PROTO_TCP && (f[47] & TCP_RST) != 0 {
                saw_rst1 = true;
            }
        } else {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    assert!(saw_rst1, "denied HTTP Host TSO super-frame must emit RST");

    // 2. Denied TLS SNI inside a 64 KiB TSO super-frame.
    let (snd2, rcv2, _) = handshake_loopback_conn(&stack, 54_202, server_port, 300_000, Some(4));
    let mut tls_bad = build_tls_client_hello(Some("sni.evil.example"));
    tls_bad.resize(65_000, 0x00);
    let f_tls_bad = build_tcp_tso_eth_frame(
        GUEST_IP,
        54_202,
        GW_IP,
        server_port,
        snd2,
        rcv2,
        TCP_PSH | TCP_ACK,
        65_535,
        &[],
        &[],
        &tls_bad,
        false,
        TxCsumMode::PartialPseudo,
    );
    stack.send_frame(&f_tls_bad);
    let mut saw_rst2 = false;
    let dl2 = Instant::now() + Duration::from_secs(3);
    while !saw_rst2 && Instant::now() < dl2 {
        if let Some(f) = stack.recv_frame() {
            if f.len() >= 54 && f[23] == PROTO_TCP && (f[47] & TCP_RST) != 0 {
                saw_rst2 = true;
            }
        } else {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    assert!(saw_rst2, "denied TLS SNI TSO super-frame must emit RST");

    // 3. Allowed HTTP Host inside a 64 KiB TSO super-frame reaches upstream intact.
    let (snd3, rcv3, _) = handshake_loopback_conn(&stack, 54_203, server_port, 400_000, Some(4));
    let mut http_ok =
        b"POST /ok HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: 65000\r\n\r\n".to_vec();
    http_ok.resize(65_000, b'Z');
    let f_http_ok = build_tcp_tso_eth_frame(
        GUEST_IP,
        54_203,
        GW_IP,
        server_port,
        snd3,
        rcv3,
        TCP_PSH | TCP_ACK | TCP_FIN,
        65_535,
        &[],
        &[],
        &http_ok,
        true,
        TxCsumMode::PartialZeroLen,
    );
    stack.send_frame(&f_http_ok);

    rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("server finish timeout")
            .expect("server join");
    });

    let seen = lock_or_recover(&seen_chunks);
    assert_eq!(seen.len(), 3);
    assert!(
        seen[0].is_empty(),
        "denied HTTP Host TSO payload must not leak upstream"
    );
    assert!(
        seen[1].is_empty(),
        "denied TLS SNI TSO payload must not leak upstream"
    );
    assert_eq!(seen[2], http_ok);

    let (blocked_count, targets) = tracker.snapshot();
    assert_eq!(blocked_count, 2);
    assert!(targets.iter().any(|t| t.contains("upload.evil.example")));
    assert!(targets.iter().any(|t| t.contains("sni.evil.example")));

    stack.shutdown();
    drop(stack);
    drop(rt);
}

#[test]
fn bench_16mib_guest_to_host_tx_mtu_vs_tso_superframes() {
    use tokio::io::AsyncReadExt as _;

    const TOTAL_BYTES: usize = 16 * 1024 * 1024;
    const MTU_SEG: usize = TCP_STANDARD_MSS; // 1,460 B
    const TSO_SEG: usize = RX_GRO_MAX_PAYLOAD; // 65,480 B

    let Some(std_listener) = bind_loopback_tcp_or_skip() else {
        return;
    };
    let server_port = std_listener.local_addr().unwrap().port();
    std_listener.set_nonblocking(true).unwrap();

    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_name("bench-tx-srv")
        .enable_all()
        .build()
        .expect("server runtime");

    let net_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("bench-tx-net")
        .enable_all()
        .build()
        .expect("net runtime");

    let sink_results: Arc<Mutex<Vec<(usize, u64)>>> = Arc::new(Mutex::new(Vec::new()));
    let sink_bg = Arc::clone(&sink_results);
    let server_task = server_rt.spawn(async move {
        let listener =
            tokio::net::TcpListener::from_std(std_listener).expect("tokio TcpListener");
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 131_072];
            let mut total = 0usize;
            let mut acc = 0u64;
            loop {
                let n = sock.read(&mut buf).await.expect("read");
                if n == 0 {
                    break;
                }
                total += n;
                for &b in &buf[..n] {
                    acc = acc.wrapping_add(u64::from(b));
                }
            }
            lock_or_recover(&sink_bg).push((total, acc));
        }
    });

    let policy = Arc::new(NetworkPolicy {
        allow_network: true,
        block_private_networks: false,
        default_deny: false,
        deny_cidrs: vec![],
        allow_cidrs: vec![],
        deny_domains: vec![],
        allow_domains: vec![],
        proxy_url: None,
    });
    let stack = {
        let _guard = net_rt.enter();
        SlirpNetStack::new(policy, Arc::new(|| {}))
    };

    // Deterministic 16 MiB upload buffer + expected byte-sum checksum.
    let payload: Vec<u8> = (0..TOTAL_BYTES)
        .map(|i| ((i.wrapping_mul(131).wrapping_add(7)) & 0xff) as u8)
        .collect();
    let expected_sum: u64 = payload.iter().map(|&b| u64::from(b)).sum();

    let run_upload = |gport: u16, seg_size: usize, is_tso: bool| -> (Duration, usize) {
        let (mut snd_nxt, rcv_nxt, peer_wscale) =
            handshake_loopback_conn(&stack, gport, server_port, 1_000_000, Some(4));
        let mut snd_una = snd_nxt;
        let mut peer_wnd: usize = RCVBUF;
        let mut offset = 0usize;
        let mut frames = 0usize;

        // Reusable frame scratch buffer (mirrors Linux skb/bounce buffer).
        let mut frame_buf = vec![0u8; 54 + seg_size];
        frame_buf[0..6].copy_from_slice(&GW_MAC);
        frame_buf[6..12].copy_from_slice(&GUEST_MAC_DEFAULT);
        frame_buf[12..14].copy_from_slice(&ETH_IP.to_be_bytes());
        frame_buf[14] = 0x45;
        frame_buf[20..22].copy_from_slice(&0x4000u16.to_be_bytes());
        frame_buf[22] = 64;
        frame_buf[23] = PROTO_TCP;
        frame_buf[26..30].copy_from_slice(&GUEST_IP.to_be_bytes());
        frame_buf[30..34].copy_from_slice(&GW_IP.to_be_bytes());
        frame_buf[34..36].copy_from_slice(&gport.to_be_bytes());
        frame_buf[36..38].copy_from_slice(&server_port.to_be_bytes());
        frame_buf[42..46].copy_from_slice(&rcv_nxt.to_be_bytes());
        frame_buf[46] = 0x50;
        frame_buf[48..50].copy_from_slice(&65_535u16.to_be_bytes());

        let partial_zero_csum = tcp_partial_pseudo_csum(GUEST_IP, GW_IP, 0);
        let start = Instant::now();

        while offset < TOTAL_BYTES {
            // Drain incoming ACKs to update `snd_una` and `peer_wnd`.
            while let Some(rx) = stack.recv_frame() {
                if rx.len() >= 54
                    && rx[23] == PROTO_TCP
                    && u16::from_be_bytes([rx[36], rx[37]]) == gport
                {
                    assert_eq!(rx[47] & TCP_RST, 0, "unexpected RST during TX benchmark");
                    let ack = u32::from_be_bytes(rx[42..46].try_into().unwrap());
                    let wnd =
                        (u16::from_be_bytes([rx[48], rx[49]]) as usize) << peer_wscale;
                    if seq_le(snd_una, ack) && seq_le(ack, snd_nxt) {
                        snd_una = ack;
                    }
                    peer_wnd = wnd;
                }
            }

            let in_flight = seq_diff(snd_nxt, snd_una).max(0) as usize;
            let avail_wnd = peer_wnd.saturating_sub(in_flight);
            let remaining = TOTAL_BYTES - offset;
            let n = remaining.min(seg_size);
            if avail_wnd < n {
                std::thread::yield_now();
                continue;
            }

            let frame_len = 54 + n;
            let f = &mut frame_buf[..frame_len];
            if is_tso {
                // GSO zero-length IPv4 marker + CHECKSUM_PARTIAL (0 software payload checksum).
                f[16..18].copy_from_slice(&0u16.to_be_bytes());
                f[24..26].copy_from_slice(&0u16.to_be_bytes());
                f[38..42].copy_from_slice(&snd_nxt.to_be_bytes());
                f[47] = TCP_PSH | TCP_ACK;
                f[50..52].copy_from_slice(&partial_zero_csum.to_be_bytes());
                f[54..].copy_from_slice(&payload[offset..offset + n]);
            } else {
                // Pre-TSO 1,460 B MTU frame with full IPv4 + software TCP checksum.
                f[16..18].copy_from_slice(&((40 + n) as u16).to_be_bytes());
                f[24..26].copy_from_slice(&0u16.to_be_bytes());
                let ip_csum = fold_checksum(sum16(&f[14..34], 0));
                f[24..26].copy_from_slice(&ip_csum.to_be_bytes());
                f[38..42].copy_from_slice(&snd_nxt.to_be_bytes());
                f[47] = TCP_PSH | TCP_ACK;
                f[50..52].copy_from_slice(&0u16.to_be_bytes());
                f[54..].copy_from_slice(&payload[offset..offset + n]);
                let tcp_csum = l4_checksum(&f[34..], GUEST_IP, GW_IP, PROTO_TCP);
                f[50..52].copy_from_slice(&tcp_csum.to_be_bytes());
            }

            stack.send_frame(f);
            snd_nxt = snd_nxt.wrapping_add(n as u32);
            offset += n;
            frames += 1;
        }

        // Send FIN and wait for the server sink to receive all 16 MiB.
        let fin = build_tcp_tso_eth_frame(
            GUEST_IP,
            gport,
            GW_IP,
            server_port,
            snd_nxt,
            rcv_nxt,
            TCP_FIN | TCP_ACK,
            65_535,
            &[],
            &[],
            &[],
            false,
            TxCsumMode::PartialPseudo,
        );
        stack.send_frame(&fin);
        let target_len = if gport == 54_301 { 1 } else { 2 };
        let dl = Instant::now() + Duration::from_secs(10);
        while lock_or_recover(&sink_results).len() < target_len && Instant::now() < dl {
            while stack.recv_frame().is_some() {}
            std::thread::sleep(Duration::from_micros(200));
        }
        (start.elapsed(), frames)
    };

    let (mtu_dur, mtu_frames) = run_upload(54_301, MTU_SEG, false);
    let (tso_dur, tso_frames) = run_upload(54_302, TSO_SEG, true);

    server_rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("server finish timeout")
            .expect("server join");
    });

    let results = lock_or_recover(&sink_results);
    assert_eq!(results.len(), 2);
    assert_eq!(results[0], (TOTAL_BYTES, expected_sum), "MTU-1460 upload mismatch");
    assert_eq!(results[1], (TOTAL_BYTES, expected_sum), "TSO-64KiB upload mismatch");
    assert_eq!(mtu_frames, TOTAL_BYTES.div_ceil(MTU_SEG));
    assert_eq!(tso_frames, TOTAL_BYTES.div_ceil(TSO_SEG));

    let mib = (TOTAL_BYTES as f64) / (1024.0 * 1024.0);
    let mtu_mibs = mib / mtu_dur.as_secs_f64();
    let tso_mibs = mib / tso_dur.as_secs_f64();
    eprintln!(
        "[net-tx-bench] 16 MiB guest->host TX | MTU-1460B: {:.2} ms ({:.1} MiB/s, {} frames) | TSO-64KiB+HW_CSUM: {:.2} ms ({:.1} MiB/s, {} frames) | speedup: {:.2}x",
        mtu_dur.as_secs_f64() * 1000.0,
        mtu_mibs,
        mtu_frames,
        tso_dur.as_secs_f64() * 1000.0,
        tso_mibs,
        tso_frames,
        tso_mibs / mtu_mibs,
    );

    stack.shutdown();
    stack.connections.wait_zero(Duration::from_secs(2));
    let task_deadline = Instant::now() + Duration::from_secs(2);
    while net_rt.metrics().num_alive_tasks() > 0 && Instant::now() < task_deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(net_rt.metrics().num_alive_tasks(), 0);

    drop(server_rt);
    drop(stack);
    drop(net_rt);
}

fn build_kwnet_feat_frame(flags: u8, max_rx_payload: u16) -> Vec<u8> {
    let mut f = vec![0u8; KWNET_FEAT_MIN_FRAME_LEN];
    f[0..6].copy_from_slice(&GW_MAC);
    f[6..12].copy_from_slice(&GUEST_MAC_DEFAULT);
    f[12..14].copy_from_slice(&ETH_KWNET_FEAT.to_be_bytes());
    f[14..18].copy_from_slice(&KWNET_FEAT_MAGIC);
    f[18] = KWNET_FEAT_VERSION;
    f[19] = flags;
    f[20..22].copy_from_slice(&max_rx_payload.to_be_bytes());
    f
}

fn assert_valid_ipv4_tcp_rx_frame(frame: &[u8], expected_src_ip: u32, verify_tcp_csum: bool) {
    assert!(
        frame.len() >= 54 && frame.len() <= RX_GRO_MAX_FRAME_LEN,
        "RX TCP frame length {} out of bounds [54..={}]",
        frame.len(),
        RX_GRO_MAX_FRAME_LEN
    );
    assert_eq!(u16::from_be_bytes([frame[12], frame[13]]), ETH_IP);
    assert_eq!(frame[14], 0x45, "IPv4 v4 IHL=20 required");
    let ip_tot_len = u16::from_be_bytes([frame[16], frame[17]]) as usize;
    assert_eq!(ip_tot_len, frame.len() - ETH_HDR_LEN);
    assert!(ip_tot_len <= IPV4_MAX_TOTAL_LEN);
    assert_eq!(
        u16::from_be_bytes([frame[20], frame[21]]) & 0x3fff,
        0,
        "RX frame must not be IP-fragmented"
    );
    assert_eq!(frame[23], PROTO_TCP);
    assert_eq!(
        u32::from_be_bytes(frame[26..30].try_into().unwrap()),
        expected_src_ip
    );
    assert_eq!(
        u32::from_be_bytes(frame[30..34].try_into().unwrap()),
        GUEST_IP
    );
    assert_eq!(
        fold_checksum(sum16(&frame[14..34], 0)),
        0,
        "invalid IPv4 header checksum on RX frame"
    );
    if verify_tcp_csum {
        assert_eq!(
            l4_checksum(&frame[34..], expected_src_ip, GUEST_IP, PROTO_TCP),
            0,
            "invalid RFC 793 TCP checksum on RX frame"
        );
    }
}

#[test]
fn rx_gro_negotiation_and_legacy_mtu_fallback_with_checksums() {
    let policy = Arc::new(NetworkPolicy::default());
    let stack = SlirpNetStack::new(policy, Arc::new(|| {}));
    assert_eq!(stack.rx_gro_mode(), RxGroMode::Auto);

    // 1. Legacy non-GRO connection (`rx_gro_capable == false`, no 0x88B5, no TSO):
    // must segment strictly at `c.mss` (1,460 B) with valid IPv4 + RFC 793 TCP checksums.
    let legacy_conn = make_established_conn(&stack, 55_100);
    let src_ip = lock_or_recover(&legacy_conn).key.dst_ip;
    let payload_10k: Vec<u8> = (0..10_240usize)
        .map(|i| ((i.wrapping_mul(41).wrapping_add(5)) & 0xff) as u8)
        .collect();
    {
        let mut c = lock_or_recover(&legacy_conn);
        c.rx_gro_capable = false;
        c.snd_wl = c.snd_nxt.wrapping_add(65_536);
        c.sendq.extend(&payload_10k);
        stack.flush_locked(&mut c);
    }

    let mut reassembled = Vec::new();
    let mut frame_count = 0usize;
    let mut last_flags = 0u8;
    let mut expected_seq = 5001u32;
    while let Some(f) = stack.recv_frame() {
        assert_valid_ipv4_tcp_rx_frame(&f, src_ip, true);
        let seq = u32::from_be_bytes(f[38..42].try_into().unwrap());
        assert_eq!(seq, expected_seq);
        let p = &f[54..];
        assert!(
            p.len() <= TCP_STANDARD_MSS,
            "legacy non-GRO guest must receive <= 1460 B frames, got {}",
            p.len()
        );
        expected_seq = expected_seq.wrapping_add(p.len() as u32);
        reassembled.extend_from_slice(p);
        last_flags = f[47];
        frame_count += 1;
    }
    assert_eq!(reassembled, payload_10k);
    assert_eq!(frame_count, payload_10k.len().div_ceil(TCP_STANDARD_MSS));
    assert_eq!(last_flags, TCP_PSH | TCP_ACK);
    let st_legacy = stack.rx_gro_stats();
    assert_eq!(st_legacy.rx_gro_superframes, 0);
    assert_eq!(st_legacy.rx_gro_bytes, 0);
    assert_eq!(st_legacy.rx_mtu_frames, frame_count as u64);

    // 2. Malformed 0x88B5 frames (bad magic, bad version, truncated) must be ignored.
    let mut bad_magic = build_kwnet_feat_frame(KWNET_FEAT_RX_GRO, 32_768);
    bad_magic[14] = b'X';
    stack.send_frame(&bad_magic);
    let mut bad_ver = build_kwnet_feat_frame(KWNET_FEAT_RX_GRO, 32_768);
    bad_ver[18] = 99;
    stack.send_frame(&bad_ver);
    stack.send_frame(&bad_magic[..18]);
    assert_eq!(
        stack.guest_gro_explicit.load(Ordering::Acquire),
        GUEST_GRO_UNSET
    );

    // 3. Explicit 0x88B5 `KWNF` capability frame with `KWNET_FEAT_RX_GRO` and 32 KiB cap.
    stack.reset_rx_gro_stats();
    let feat_32k = build_kwnet_feat_frame(KWNET_FEAT_RX_GRO, 32_768);
    stack.send_frame(&feat_32k);

    let payload_70k: Vec<u8> = (0..70_000usize)
        .map(|i| ((i.wrapping_mul(19).wrapping_add(11)) & 0xff) as u8)
        .collect();
    {
        let mut c = lock_or_recover(&legacy_conn);
        c.sendq.clear();
        c.snd_una = c.snd_nxt;
        c.snd_wl = c.snd_nxt.wrapping_add(131_072);
        c.sendq.extend(&payload_70k);
        stack.flush_locked(&mut c);
    }
    let mut sizes = Vec::new();
    let mut got_70k = Vec::new();
    while let Some(f) = stack.recv_frame() {
        assert_valid_ipv4_tcp_rx_frame(&f, src_ip, false);
        sizes.push(f.len() - 54);
        got_70k.extend_from_slice(&f[54..]);
    }
    assert_eq!(sizes, vec![32_768, 32_768, 4_464]);
    assert_eq!(got_70k, payload_70k);
    let st_32k = stack.rx_gro_stats();
    assert_eq!(st_32k.rx_gro_superframes, 3);
    assert_eq!(st_32k.rx_gro_bytes, 70_000);
    assert_eq!(st_32k.rx_mtu_frames, 0);

    // 4. Explicit 0x88B5 `KWNF` with `flags = 0` (`NETIF_F_GRO` off) reverts to MTU + full csum.
    stack.reset_rx_gro_stats();
    stack.send_frame(&build_kwnet_feat_frame(0, 0));
    {
        let mut c = lock_or_recover(&legacy_conn);
        c.sendq.clear();
        c.snd_una = c.snd_nxt;
        c.snd_wl = c.snd_nxt.wrapping_add(65_536);
        c.sendq.extend(vec![0x5au8; 4_000]);
        stack.flush_locked(&mut c);
    }
    let mut off_frames = 0usize;
    while let Some(f) = stack.recv_frame() {
        assert_valid_ipv4_tcp_rx_frame(&f, src_ip, true);
        assert!(f.len() - 54 <= TCP_STANDARD_MSS);
        off_frames += 1;
    }
    assert_eq!(off_frames, 3); // 1460 + 1460 + 1080
    assert_eq!(stack.rx_gro_stats().rx_gro_superframes, 0);
    assert_eq!(stack.rx_gro_stats().rx_mtu_frames, 3);

    // 5. Explicit 0x88B5 with `max_rx_payload = 0` unlocks full 65,480 B superframe.
    stack.reset_rx_gro_stats();
    stack.send_frame(&build_kwnet_feat_frame(KWNET_FEAT_RX_GRO, 0));
    let full_gro_payload = vec![0x3cu8; RX_GRO_MAX_PAYLOAD];
    {
        let mut c = lock_or_recover(&legacy_conn);
        c.sendq.clear();
        c.snd_una = c.snd_nxt;
        c.snd_wl = c.snd_nxt.wrapping_add(131_072);
        c.sendq.extend(&full_gro_payload);
        stack.flush_locked(&mut c);
    }
    let full_frame = stack.recv_frame().expect("single 65,480 B GRO superframe");
    assert_eq!(full_frame.len(), RX_GRO_MAX_FRAME_LEN);
    assert!(full_frame.len() <= TX_TSO_MAX_FRAME_LEN);
    assert_valid_ipv4_tcp_rx_frame(&full_frame, src_ip, false);
    assert_eq!(&full_frame[54..], full_gro_payload.as_slice());
    assert!(stack.recv_frame().is_none());
    let st_full = stack.rx_gro_stats();
    assert_eq!(st_full.rx_gro_superframes, 1);
    assert_eq!(st_full.rx_gro_bytes, RX_GRO_MAX_PAYLOAD as u64);

    // 6. `RxGroMode::Disabled` overrides advertised GRO cleanly.
    stack.set_rx_gro_mode(RxGroMode::Disabled);
    assert_eq!(stack.rx_gro_mode(), RxGroMode::Disabled);
    {
        let mut c = lock_or_recover(&legacy_conn);
        c.sendq.clear();
        c.snd_una = c.snd_nxt;
        c.snd_wl = c.snd_nxt.wrapping_add(65_536);
        c.sendq.extend(vec![0x99u8; 3_000]);
        stack.flush_locked(&mut c);
    }
    let mut dis_frames = 0usize;
    while let Some(f) = stack.recv_frame() {
        assert_valid_ipv4_tcp_rx_frame(&f, src_ip, true);
        assert!(f.len() - 54 <= TCP_STANDARD_MSS);
        dis_frames += 1;
    }
    assert_eq!(dis_frames, 3);

    // 7. Auto-upgrade on a fresh stack when guest sends a TX TSO superframe.
    let stack2 = SlirpNetStack::new(Arc::new(NetworkPolicy::default()), Arc::new(|| {}));
    let auto_conn = make_established_conn(&stack2, 55_101);
    let auto_key = {
        let mut c = lock_or_recover(&auto_conn);
        c.rx_gro_capable = false;
        c.key
    };
    lock_or_recover(&stack2.inner)
        .tcp
        .insert(auto_key, Arc::clone(&auto_conn));
    // Guest sends a 4 KiB TX TSO superframe -> stack2 auto-detects GRO/TSO capability.
    let tx_tso = build_tcp_tso_eth_frame(
        GUEST_IP,
        auto_key.gport,
        auto_key.dst_ip,
        auto_key.dst_port,
        1001,
        5001,
        TCP_PSH | TCP_ACK,
        65_535,
        &[],
        &[],
        &vec![b'T'; 4096],
        false,
        TxCsumMode::PartialPseudo,
    );
    stack2.send_frame(&tx_tso);
    while stack2.recv_frame().is_some() {}
    {
        let mut c = lock_or_recover(&auto_conn);
        c.snd_wl = c.snd_nxt.wrapping_add(65_536);
        c.sendq.extend(vec![b'R'; 24_000]);
        stack2.flush_locked(&mut c);
    }
    let auto_rx = stack2.recv_frame().expect("auto-upgraded GRO superframe");
    assert_eq!(auto_rx.len(), 54 + 24_000);
    assert_valid_ipv4_tcp_rx_frame(&auto_rx, auto_key.dst_ip, false);

    stack.shutdown();
    stack2.shutdown();
}

#[test]
fn rx_gro_window_clamping_partial_ack_retransmit_and_fin_boundary() {
    let policy = Arc::new(NetworkPolicy::default());
    let stack = SlirpNetStack::new(policy, Arc::new(|| {}));
    let conn = make_established_conn(&stack, 55_200);
    let key = lock_or_recover(&conn).key;
    lock_or_recover(&stack.inner)
        .tcp
        .insert(key, Arc::clone(&conn));

    // 1. TCP window clamping (`snd_wnd`): queue 100,000 B with only 10,000 B guest window.
    let data_100k: Vec<u8> = (0..100_000usize)
        .map(|i| ((i.wrapping_mul(53).wrapping_add(9)) & 0xff) as u8)
        .collect();
    let s0 = {
        let mut c = lock_or_recover(&conn);
        let s0 = c.snd_nxt;
        c.snd_una = s0;
        c.snd_wl = s0.wrapping_add(10_000);
        c.sendq.extend(&data_100k);
        stack.flush_locked(&mut c);
        assert_eq!(c.snd_nxt, s0.wrapping_add(10_000));
        s0
    };
    let f1 = stack.recv_frame().expect("window-clamped 10,000 B frame");
    assert_valid_ipv4_tcp_rx_frame(&f1, key.dst_ip, false);
    assert_eq!(f1.len(), 54 + 10_000);
    assert_eq!(f1[47], TCP_PSH | TCP_ACK);
    assert_eq!(u32::from_be_bytes(f1[38..42].try_into().unwrap()), s0);
    assert_eq!(&f1[54..], &data_100k[..10_000]);
    assert!(stack.recv_frame().is_none());

    // 2. Guest ACKs the first 10,000 B and opens window by 65,536 B:
    // must emit 65,480 B GRO superframe (ACK) + 56 B tail clamped to window (PSH|ACK).
    stack.tcp_segment(
        &conn,
        1001,
        s0.wrapping_add(10_000),
        TCP_ACK,
        65_535,
        &[],
    );
    let f2 = stack.recv_frame().expect("65,480 B GRO superframe");
    assert_valid_ipv4_tcp_rx_frame(&f2, key.dst_ip, false);
    assert_eq!(f2.len(), RX_GRO_MAX_FRAME_LEN);
    assert_eq!(f2[47], TCP_ACK);
    assert_eq!(
        u32::from_be_bytes(f2[38..42].try_into().unwrap()),
        s0.wrapping_add(10_000)
    );
    assert_eq!(&f2[54..], &data_100k[10_000..10_000 + RX_GRO_MAX_PAYLOAD]);

    let f3 = stack.recv_frame().expect("55 B window-clamped remainder");
    assert_valid_ipv4_tcp_rx_frame(&f3, key.dst_ip, false);
    assert_eq!(f3.len(), 54 + 55); // 65,535 - 65,480 = 55 B
    assert_eq!(f3[47], TCP_PSH | TCP_ACK);
    assert_eq!(
        u32::from_be_bytes(f3[38..42].try_into().unwrap()),
        s0.wrapping_add(10_000 + RX_GRO_MAX_PAYLOAD as u32)
    );
    assert_eq!(
        &f3[54..],
        &data_100k[10_000 + RX_GRO_MAX_PAYLOAD..10_000 + 65_535]
    );
    assert!(stack.recv_frame().is_none());

    // 3. Partial ACK on the 65,480 B GRO superframe (guest ACKs only 14,600 B, keeps win=0)
    // followed by RTO retransmission of exact remaining unacked bytes.
    let partial_ack = s0.wrapping_add(10_000 + 14_600);
    stack.tcp_segment(&conn, 1001, partial_ack, TCP_ACK, 50_935, &[]);
    {
        let mut c = lock_or_recover(&conn);
        assert_eq!(c.snd_una, partial_ack);
        assert_eq!(c.sendq.len(), 100_000 - 10_000 - 14_600);
        assert!(c.deadline.is_some(), "RTO timer must remain armed after partial ACK");
        // Force RTO expiration and keep window covering remaining 50,935 B.
        c.snd_wl = partial_ack.wrapping_add(50_935);
        c.deadline = Some(Instant::now() - Duration::from_millis(1));
    }
    stack.tick_timers();
    let retx = stack.recv_frame().expect("RTO retransmitted GRO superframe");
    assert_valid_ipv4_tcp_rx_frame(&retx, key.dst_ip, false);
    assert_eq!(
        u32::from_be_bytes(retx[38..42].try_into().unwrap()),
        partial_ack
    );
    assert_eq!(retx.len(), 54 + 50_935);
    assert_eq!(
        &retx[54..],
        &data_100k[10_000 + 14_600..10_000 + 14_600 + 50_935]
    );
    assert!(stack.recv_frame().is_none());

    // 4. `FIN` flush boundary: ACK all 100k, enqueue 12,345 B + remote_eof ->
    // must flush 12,345 B data (PSH|ACK, NO FIN) followed immediately by 0 B FIN|ACK.
    let tail_start = s0.wrapping_add(100_000);
    let tail_payload: Vec<u8> = (0..12_345usize).map(|i| (i & 0xff) as u8).collect();
    {
        let mut c = lock_or_recover(&conn);
        c.sendq.clear();
        c.snd_una = tail_start;
        c.snd_nxt = tail_start;
        c.snd_wl = tail_start.wrapping_add(65_535);
        c.sendq.extend(&tail_payload);
        c.remote_eof = true;
        stack.flush_locked(&mut c);
        assert!(c.fin_sent);
        assert_eq!(c.snd_nxt, tail_start.wrapping_add(12_345 + 1));
    }
    let tail_data = stack.recv_frame().expect("final data superframe before FIN");
    assert_valid_ipv4_tcp_rx_frame(&tail_data, key.dst_ip, false);
    assert_eq!(tail_data.len(), 54 + 12_345);
    assert_eq!(tail_data[47], TCP_PSH | TCP_ACK);
    assert_eq!(tail_data[47] & TCP_FIN, 0, "FIN must not merge into GRO data");
    assert_eq!(
        u32::from_be_bytes(tail_data[38..42].try_into().unwrap()),
        tail_start
    );
    assert_eq!(&tail_data[54..], tail_payload.as_slice());

    let fin_frame = stack.recv_frame().expect("ordered FIN|ACK frame after data");
    assert_valid_ipv4_tcp_rx_frame(&fin_frame, key.dst_ip, true);
    assert_eq!(fin_frame.len(), 54);
    assert_eq!(fin_frame[47], TCP_FIN | TCP_ACK);
    assert_eq!(
        u32::from_be_bytes(fin_frame[38..42].try_into().unwrap()),
        tail_start.wrapping_add(12_345)
    );
    assert!(stack.recv_frame().is_none());

    stack.shutdown();
}

#[test]
fn rx_gro_preserves_network_policy_enforcement() {
    let policy = Arc::new(NetworkPolicy {
        allow_network: true,
        block_private_networks: true,
        default_deny: false,
        deny_cidrs: vec![IpCidr::parse("1.1.1.1/32").unwrap()],
        allow_cidrs: vec![],
        deny_domains: vec![DomainPattern::parse("blocked.example").unwrap()],
        allow_domains: vec![],
        proxy_url: None,
    });
    let tracker = Arc::new(NetworkBlockTracker::default());
    let stack = SlirpNetStack::new(Arc::clone(&policy), Arc::new(|| {}));
    stack.set_policy(policy, Some(Arc::clone(&tracker)));
    stack.set_rx_gro_mode(RxGroMode::ForceEnabled);
    stack.send_frame(&build_kwnet_feat_frame(KWNET_FEAT_RX_GRO, 0));

    // 1. SSRF IMDS target (169.254.169.254:80) is rejected with RST|ACK even with GRO enabled.
    let imds_syn = build_tcp_tso_eth_frame(
        GUEST_IP,
        55_301,
        u32::from(Ipv4Addr::new(169, 254, 169, 254)),
        80,
        1000,
        0,
        TCP_SYN,
        65_535,
        &[],
        &[2, 4, 0x05, 0xb4],
        &[],
        false,
        TxCsumMode::PartialPseudo,
    );
    stack.send_frame(&imds_syn);
    let rst1 = stack.recv_frame().expect("RST for blocked IMDS");
    assert_valid_ipv4_tcp_rx_frame(&rst1, u32::from(Ipv4Addr::new(169, 254, 169, 254)), true);
    assert_eq!(rst1[47], TCP_RST | TCP_ACK);

    // 2. Denied CIDR (1.1.1.1:443) is rejected with RST|ACK.
    let cidr_syn = build_tcp_tso_eth_frame(
        GUEST_IP,
        55_302,
        u32::from(Ipv4Addr::new(1, 1, 1, 1)),
        443,
        2000,
        0,
        TCP_SYN,
        65_535,
        &[],
        &[2, 4, 0x05, 0xb4],
        &[],
        false,
        TxCsumMode::PartialPseudo,
    );
    stack.send_frame(&cidr_syn);
    let rst2 = stack.recv_frame().expect("RST for denied CIDR");
    assert_valid_ipv4_tcp_rx_frame(&rst2, u32::from(Ipv4Addr::new(1, 1, 1, 1)), true);
    assert_eq!(rst2[47], TCP_RST | TCP_ACK);

    let (count, targets) = tracker.snapshot();
    assert_eq!(count, 2);
    assert!(targets.iter().any(|t| t.contains("169.254.169.254:80")));
    assert!(targets.iter().any(|t| t.contains("1.1.1.1:443")));
    assert!(lock_or_recover(&stack.inner).tcp.is_empty());

    stack.shutdown();
}

#[test]
fn bench_16mib_host_to_guest_rx_mtu_vs_gro_superframes() {
    use tokio::io::AsyncWriteExt as _;

    const TOTAL_BYTES: usize = 16 * 1024 * 1024;
    const WRITE_CHUNK: usize = 256 * 1024;

    let Some(std_listener) = bind_loopback_tcp_or_skip() else {
        return;
    };
    let server_port = std_listener.local_addr().unwrap().port();
    std_listener.set_nonblocking(true).unwrap();

    // Deterministic 16 MiB download payload + expected byte-sum checksum.
    let payload: Arc<Vec<u8>> = Arc::new(
        (0..TOTAL_BYTES)
            .map(|i| ((i.wrapping_mul(131).wrapping_add(17)) & 0xff) as u8)
            .collect(),
    );
    let expected_sum: u64 = payload.iter().map(|&b| u64::from(b)).sum();

    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_name("bench-rx-srv")
        .enable_all()
        .build()
        .expect("server runtime");

    let net_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("bench-rx-net")
        .enable_all()
        .build()
        .expect("net runtime");

    let payload_bg = Arc::clone(&payload);
    let server_task = server_rt.spawn(async move {
        let listener =
            tokio::net::TcpListener::from_std(std_listener).expect("tokio TcpListener");
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let _ = sock.set_nodelay(true);
            let mut off = 0usize;
            while off < payload_bg.len() {
                let end = (off + WRITE_CHUNK).min(payload_bg.len());
                sock.write_all(&payload_bg[off..end])
                    .await
                    .expect("server write_all");
                off = end;
            }
            sock.shutdown().await.expect("server shutdown");
        }
    });

    let policy = Arc::new(NetworkPolicy {
        allow_network: true,
        block_private_networks: false,
        default_deny: false,
        deny_cidrs: vec![],
        allow_cidrs: vec![],
        deny_domains: vec![],
        allow_domains: vec![],
        proxy_url: None,
    });
    let irq_count = Arc::new(AtomicU64::new(0));
    let irq_count_cb = Arc::clone(&irq_count);
    let guest_thread = std::thread::current();
    let stack = {
        let _guard = net_rt.enter();
        SlirpNetStack::new(
            policy,
            Arc::new(move || {
                irq_count_cb.fetch_add(1, Ordering::Relaxed);
                guest_thread.unpark();
            }),
        )
    };

    let run_download = |gport: u16, enable_gro: bool| -> (Duration, usize, u64, RxGroStats, u64) {
        stack.reset_rx_gro_stats();
        irq_count.store(0, Ordering::Relaxed);
        if enable_gro {
            stack.set_rx_gro_mode(RxGroMode::Auto);
            stack.send_frame(&build_kwnet_feat_frame(KWNET_FEAT_RX_GRO, 0));
        } else {
            stack.set_rx_gro_mode(RxGroMode::Disabled);
        }

        // Handshake with Linux-like window scale (wscale=7 -> 8 MiB receive window).
        let (snd_nxt, mut rcv_nxt, _) =
            handshake_loopback_conn(&stack, gport, server_port, 2_000_000, Some(7));

        // Pre-built reusable guest ACK frame (mirrors kwnet fast ACK).
        let mut ack_buf = build_tcp_tso_eth_frame(
            GUEST_IP,
            gport,
            GW_IP,
            server_port,
            snd_nxt,
            rcv_nxt,
            TCP_ACK,
            65_535,
            &[],
            &[],
            &[],
            false,
            TxCsumMode::PartialPseudo,
        );
        let ack_partial_csum = tcp_partial_pseudo_csum(GUEST_IP, GW_IP, 20);
        ack_buf[50..52].copy_from_slice(&ack_partial_csum.to_be_bytes());

        let start = Instant::now();
        let mut total_rx = 0usize;
        let mut sum = 0u64;
        let mut data_frames = 0usize;
        let mut saw_fin = false;
        let mut unacked = 0usize;

        let dl = Instant::now() + Duration::from_secs(15);
        while !saw_fin && Instant::now() < dl {
            let mut drained = 0usize;
            while stack.rx_len() > 0 {
                let n = stack.recv_frame_into(65_560, |frame| {
                    if frame.len() < 54 || frame[23] != PROTO_TCP {
                        return;
                    }
                    if u16::from_be_bytes([frame[36], frame[37]]) != gport {
                        return;
                    }
                    let flags = frame[47];
                    assert_eq!(flags & TCP_RST, 0, "unexpected RST during RX benchmark");
                    let seq = u32::from_be_bytes(frame[38..42].try_into().unwrap());
                    let hl = ((frame[46] >> 4) as usize) * 4;
                    let p = &frame[34 + hl..];

                    if !p.is_empty() {
                        if enable_gro {
                            assert!(frame.len() <= RX_GRO_MAX_FRAME_LEN);
                        } else {
                            assert!(p.len() <= TCP_STANDARD_MSS);
                        }
                        // Verify valid IPv4 header checksum on every data frame; on legacy
                        // non-GRO MTU frames also verify full RFC 793 TCP checksum.
                        assert_eq!(fold_checksum(sum16(&frame[14..34], 0)), 0);
                        if !enable_gro {
                            assert_eq!(
                                l4_checksum(&frame[34..], GW_IP, GUEST_IP, PROTO_TCP),
                                0
                            );
                        }
                        assert_eq!(seq, rcv_nxt, "RX TCP sequence gap");
                        for &b in p {
                            sum = sum.wrapping_add(u64::from(b));
                        }
                        rcv_nxt = rcv_nxt.wrapping_add(p.len() as u32);
                        total_rx += p.len();
                        unacked += p.len();
                        data_frames += 1;
                    }
                    if (flags & TCP_FIN) != 0
                        && seq.wrapping_add(p.len() as u32) == rcv_nxt
                    {
                        rcv_nxt = rcv_nxt.wrapping_add(1);
                        saw_fin = true;
                    }
                });
                if n == 0 {
                    break;
                }
                drained += 1;
                // Batched NAPI-style ACK every ~128 KiB to keep the 512 KiB sendq streaming.
                if unacked >= 131_072 {
                    ack_buf[42..46].copy_from_slice(&rcv_nxt.to_be_bytes());
                    stack.send_frame(&ack_buf);
                    unacked = 0;
                }
            }
            if unacked > 0 || saw_fin {
                ack_buf[42..46].copy_from_slice(&rcv_nxt.to_be_bytes());
                stack.send_frame(&ack_buf);
                unacked = 0;
            }
            if drained == 0 && !saw_fin && stack.rx_len() == 0 {
                std::thread::park_timeout(Duration::from_millis(1));
            }
        }
        let elapsed = start.elapsed();
        let irqs = irq_count.load(Ordering::Relaxed);

        // Send guest FIN+ACK to close cleanly.
        let fin = build_tcp_tso_eth_frame(
            GUEST_IP,
            gport,
            GW_IP,
            server_port,
            snd_nxt,
            rcv_nxt,
            TCP_FIN | TCP_ACK,
            65_535,
            &[],
            &[],
            &[],
            false,
            TxCsumMode::PartialPseudo,
        );
        stack.send_frame(&fin);
        assert!(saw_fin, "timed out waiting for server FIN");
        assert_eq!(total_rx, TOTAL_BYTES, "incomplete 16 MiB RX download");
        (elapsed, data_frames, sum, stack.rx_gro_stats(), irqs)
    };

    let (mtu_dur, mtu_frames, mtu_sum, mtu_stats, mtu_irqs) = run_download(55_401, false);
    let (gro_dur, gro_frames, gro_sum, gro_stats, gro_irqs) = run_download(55_402, true);

    server_rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("server finish timeout")
            .expect("server join");
    });

    assert_eq!(mtu_sum, expected_sum, "MTU-1460 RX checksum mismatch");
    assert_eq!(gro_sum, expected_sum, "GRO-64KiB RX checksum mismatch");
    assert!(
        mtu_frames >= TOTAL_BYTES.div_ceil(TCP_STANDARD_MSS),
        "expected at least {} MTU-1460 frames, got {}",
        TOTAL_BYTES.div_ceil(TCP_STANDARD_MSS),
        mtu_frames
    );
    assert_eq!(mtu_stats.rx_gro_superframes, 0);
    assert_eq!(mtu_stats.rx_mtu_frames, mtu_frames as u64);
    assert!(
        gro_frames < mtu_frames / 20,
        "expected >= 20x frame reduction with RX GRO, got {} vs {}",
        gro_frames,
        mtu_frames
    );
    assert!(gro_stats.rx_gro_superframes >= 200);
    assert!(gro_stats.rx_gro_bytes >= (TOTAL_BYTES - RX_GRO_MAX_PAYLOAD) as u64);

    let mib = (TOTAL_BYTES as f64) / (1024.0 * 1024.0);
    let mtu_mibs = mib / mtu_dur.as_secs_f64();
    let gro_mibs = mib / gro_dur.as_secs_f64();
    let frame_reduction = (mtu_frames as f64) / (gro_frames as f64);
    assert!(gro_irqs > 0 && mtu_irqs > 0);
    eprintln!(
        "[net-rx-bench] 16 MiB host->guest RX | MTU-1460B: {:.2} ms ({:.1} MiB/s, {} frames, {} irqs) | GRO-64KiB: {:.2} ms ({:.1} MiB/s, {} frames, {} irqs, gro_sf={}, gro_bytes={}) | speedup: {:.2}x | frame reduction: {:.1}x",
        mtu_dur.as_secs_f64() * 1000.0,
        mtu_mibs,
        mtu_frames,
        mtu_irqs,
        gro_dur.as_secs_f64() * 1000.0,
        gro_mibs,
        gro_frames,
        gro_irqs,
        gro_stats.rx_gro_superframes,
        gro_stats.rx_gro_bytes,
        gro_mibs / mtu_mibs,
        frame_reduction,
    );

    stack.shutdown();
    stack.connections.wait_zero(Duration::from_secs(2));
    let task_deadline = Instant::now() + Duration::from_secs(2);
    while net_rt.metrics().num_alive_tasks() > 0 && Instant::now() < task_deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(net_rt.metrics().num_alive_tasks(), 0);

    drop(server_rt);
    drop(stack);
    drop(net_rt);
}

#[test]
fn bursty_4096_small_packet_tcp_rx_irq_suppression_and_4vcpu_rss_benchmark() {
    use crate::wasm_os::kernel_wait::{
        DeviceIrqKind, DeviceIrqRouter, IrqRouteHint, IrqRoutingMode,
    };
    use std::sync::atomic::AtomicU32;

    const TOTAL_PACKETS: usize = 4_096;
    const PKT_BYTES: usize = 64;
    const BURST_SIZE: usize = 32;

    let policy = Arc::new(NetworkPolicy {
        allow_network: true,
        block_private_networks: false,
        default_deny: false,
        deny_cidrs: vec![],
        allow_cidrs: vec![],
        deny_domains: vec![],
        allow_domains: vec![],
        proxy_url: None,
    });

    let irq_count = Arc::new(AtomicU64::new(0));
    let irq_cb_cnt = Arc::clone(&irq_count);
    let stack = SlirpNetStack::new(
        Arc::clone(&policy),
        Arc::new(move || {
            irq_cb_cnt.fetch_add(1, Ordering::Relaxed);
        }),
    );

    // -------------------------------------------------------------------
    // Part 1: Interactive single-packet RPC -> 0 added latency & immediate PSH/FIN
    // -------------------------------------------------------------------
    stack.set_rx_irq_coalescing_config(IrqCoalesceConfig::default());
    stack.reset_rx_irq_coalesce_stats();
    irq_count.store(0, Ordering::Relaxed);

    let rpc_conn = make_established_conn(&stack, 51_000);
    for rpc_idx in 0..8u8 {
        let before_irqs = irq_count.load(Ordering::Relaxed);
        {
            let mut c = lock_or_recover(&rpc_conn);
            assert!(c.enqueue(&[rpc_idx; PKT_BYTES]));
            stack.flush_locked(&mut c);
        }
        let after_irqs = irq_count.load(Ordering::Relaxed);
        assert_eq!(
            after_irqs,
            before_irqs + 1,
            "single-packet interactive RPC #{rpc_idx} must raise immediate IRQ with 0 delay"
        );
        // Guest drains immediately and returns to idle.
        let frame = stack.recv_frame().expect("interactive RPC frame missing");
        assert_eq!(frame.len(), 54 + PKT_BYTES);
        assert_ne!(frame[47] & TCP_PSH, 0, "interactive RPC frame must carry PSH");
        assert_eq!(stack.rx_len(), 0);
    }
    assert_eq!(
        stack.rx_irq_coalesce_stats().irqs_suppressed,
        0,
        "interactive RPCs must have 0 suppressed IRQs"
    );

    // -------------------------------------------------------------------
    // Part 2: Bursty 4,096 small-packet TCP RX — baseline vs adaptive
    // -------------------------------------------------------------------
    let run_burst = |gport: u16, cfg: IrqCoalesceConfig| -> (u64, usize, usize, bool, IrqCoalesceStats) {
        stack.set_rx_irq_coalescing_config(cfg);
        stack.reset_rx_irq_coalesce_stats();
        irq_count.store(0, Ordering::Relaxed);

        let conn = make_established_conn(&stack, gport);
        let mut expected_seq = lock_or_recover(&conn).snd_nxt;
        let mut rx_packets = 0usize;
        let mut rx_bytes = 0usize;
        let mut saw_fin = false;
        let mut psh_seen = 0usize;
        let mut expected_sum = 0u64;
        let mut actual_sum = 0u64;

        for burst_start in (0..TOTAL_PACKETS).step_by(BURST_SIZE) {
            let burst_end = (burst_start + BURST_SIZE).min(TOTAL_PACKETS);
            // Host receives a burst of 32 small 64-byte TCP segments back-to-back.
            for idx in burst_start..burst_end {
                let byte_val = (idx & 0xFF) as u8;
                let payload = [byte_val; PKT_BYTES];
                expected_sum = expected_sum.wrapping_add(u64::from(byte_val) * PKT_BYTES as u64);
                let mut c = lock_or_recover(&conn);
                assert!(c.enqueue(&payload));
                stack.flush_locked(&mut c);
            }

            // On final burst, signal remote EOF -> FIN must deliver immediately!
            if burst_end == TOTAL_PACKETS {
                let before_fin = irq_count.load(Ordering::Relaxed);
                {
                    let mut c = lock_or_recover(&conn);
                    c.remote_eof = true;
                    stack.flush_locked(&mut c);
                }
                let after_fin = irq_count.load(Ordering::Relaxed);
                assert_eq!(
                    after_fin,
                    before_fin + 1,
                    "TCP FIN must ALWAYS raise an immediate IRQ!"
                );
            }

            // Guest NAPI poll drains all queued RX frames on wakeup and ACKs the window.
            while stack.rx_len() > 0 {
                let n = stack.recv_frame_into(2048, |frame| {
                    assert!(frame.len() >= 54 && frame[23] == PROTO_TCP);
                    let flags = frame[47];
                    let seq = u32::from_be_bytes(frame[38..42].try_into().unwrap());
                    let hl = ((frame[46] >> 4) as usize) * 4;
                    let p = &frame[34 + hl..];
                    assert_eq!(seq, expected_seq, "TCP sequence gap during 4096-pkt burst");
                    if !p.is_empty() {
                        for &b in p {
                            actual_sum = actual_sum.wrapping_add(u64::from(b));
                        }
                        expected_seq = expected_seq.wrapping_add(p.len() as u32);
                        rx_bytes += p.len();
                        rx_packets += 1;
                        if (flags & TCP_PSH) != 0 {
                            psh_seen += 1;
                        }
                    }
                    if (flags & TCP_FIN) != 0 {
                        expected_seq = expected_seq.wrapping_add(1);
                        saw_fin = true;
                    }
                });
                assert!(n > 0);
            }

            // Advance guest ACK/window so sendq never stalls across 4,096 packets.
            {
                let mut c = lock_or_recover(&conn);
                let acked = seq_diff(expected_seq, c.snd_una).max(0) as usize;
                let drop_n = acked.min(c.sendq.len());
                c.sendq.drain(..drop_n);
                c.snd_una = expected_seq;
                c.snd_wl = expected_seq.wrapping_add(262_144);
            }
        }

        assert_eq!(rx_packets, TOTAL_PACKETS, "0 dropped packets required");
        assert_eq!(rx_bytes, TOTAL_PACKETS * PKT_BYTES);
        assert_eq!(actual_sum, expected_sum, "payload checksum mismatch");
        assert!(saw_fin, "final TCP FIN must be delivered");
        assert!(psh_seen > 0, "PSH flags must be preserved");

        (
            irq_count.load(Ordering::Relaxed),
            rx_packets,
            rx_bytes,
            saw_fin,
            stack.rx_irq_coalesce_stats(),
        )
    };

    let (base_irqs, base_pkts, _, _, _) = run_burst(52_001, IrqCoalesceConfig::disabled());
    let (adapt_irqs, adapt_pkts, adapt_bytes, adapt_fin, adapt_stats) =
        run_burst(52_002, IrqCoalesceConfig::default());

    assert_eq!(base_pkts, TOTAL_PACKETS);
    assert_eq!(adapt_pkts, TOTAL_PACKETS);
    assert!(adapt_fin);

    let reduction_pct =
        100.0 * ((base_irqs.saturating_sub(adapt_irqs)) as f64) / (base_irqs.max(1) as f64);
    assert!(
        reduction_pct >= 85.0,
        "expected >=85% IRQ reduction on bursty 4096 small-packet TCP RX, got {:.1}% (baseline={} vs adaptive={}, stats={:?})",
        reduction_pct,
        base_irqs,
        adapt_irqs,
        adapt_stats
    );

    // -------------------------------------------------------------------
    // Part 3: 4-vCPU RSS flow-hash routing across 32 TCP flows via DeviceIrqRouter
    // -------------------------------------------------------------------
    let router = Arc::new(DeviceIrqRouter::new(4, IrqRoutingMode::MultiQueueRss));
    let irq_words: Arc<[AtomicU32; 4]> = Arc::new(std::array::from_fn(|_| AtomicU32::new(0)));
    let r_cb = Arc::clone(&router);
    let w_cb = Arc::clone(&irq_words);
    stack.set_flow_irq_callback(Some(Arc::new(move |flow_hash| {
        let _ = r_cb.route_irq_on_atomics(
            &*w_cb,
            DeviceIrqKind::Net,
            IrqRouteHint::FlowHash(flow_hash),
        );
    })));
    stack.set_rx_irq_coalescing_config(IrqCoalesceConfig::disabled());

    for flow_idx in 0..32u16 {
        let conn = make_established_conn(&stack, 53_000 + flow_idx);
        {
            let mut c = lock_or_recover(&conn);
            assert!(c.enqueue(&[0x42; PKT_BYTES]));
            stack.flush_locked(&mut c);
        }
        let _ = stack.recv_frame();
    }
    let rss_stats = router.stats();
    assert_eq!(rss_stats.total_irqs_routed, 32);
    assert_eq!(rss_stats.net_irqs, 32);
    for (cpu, &cnt) in rss_stats.per_vcpu_irqs.iter().enumerate() {
        assert!(
            cnt >= 3,
            "vCPU {cpu} starved under 32-flow RSS routing: {:?}",
            rss_stats.per_vcpu_irqs
        );
    }

    eprintln!(
        "[net 4096-pkt RX IRQ bench] pkts={} bytes={} | baseline_irqs={} vs adaptive_irqs={} => {:.1}% IRQ reduction (suppressed={}, napi_in_flight={}, fin_flushes={}) | 4-vCPU RSS 32-flow dist={:?}",
        adapt_pkts,
        adapt_bytes,
        base_irqs,
        adapt_irqs,
        reduction_pct,
        adapt_stats.irqs_suppressed,
        adapt_stats.napi_in_flight_suppressed,
        adapt_stats.immediate_fin_ctrl_flushes,
        rss_stats.per_vcpu_irqs,
    );

    stack.set_flow_irq_callback(None);
    stack.shutdown();
}
