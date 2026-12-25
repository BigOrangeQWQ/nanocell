//! Host-command bridge speaking `unkernel`'s `kwbox cmd` binary protocol over virtio-vsock
//! port `1020`, forwarding guest invocations of registered host commands to Nanocell's
//! [`HostCommandHandler`].

use std::collections::BTreeSet;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use nanocell_engine::{HostCommandHandler, HostCommandRequest};
use wasmtime::{Result, bail};

use crate::wasm_os::kwtty::{KwttyExecOptions, encode_frame, exec_subprocess};
use crate::wasm_os::sync_util::{lock_or_recover, read_or_recover, write_or_recover};
use crate::wasm_os::vsock::{VsockHost, VsockStream, WriteInterruptibleOutcome};

pub(crate) const CMD_VSOCK_PORT: u32 = 1020;
const CMD_START: u8 = 1;
const CMD_DATA: u8 = 2;
const CMD_EXIT: u8 = 4;
const CMD_ERROR: u8 = 5;
const CMD_EOF: u8 = 7;
const CMD_STDERR: u8 = 8;
const CMD_STDIN: u8 = 9;
const CMD_ARG: u8 = 10;
const CMD_ENV: u8 = 11;

const START_HEADER_LEN: usize = 20;
const MAX_FRAME_WRITE: usize = 16_384;
const MAX_CMD_STDIN_BYTES: usize = 8 * 1024 * 1024;
const MAX_CMD_ARGS: usize = 4096;
const MAX_CMD_ENVS: usize = 1024;
const MAX_CMD_HANDSHAKE_BYTES: usize = 1024 * 1024;
const MAX_CMD_CONNS: usize = 16;
const MAX_CMD_EXEC_TIMEOUT: Duration = Duration::from_secs(300);
const CMD_POLL_SLICE: Duration = Duration::from_millis(50);

/// Commands that must NEVER be shadowed inside the Linux guest by host-command shims.
const EXCLUDED_GUEST_COMMANDS: &[&str] = &[
    "kwcmd", "kwbox", "node", "qjs", "js", "ts", "tsx", "python", "python3",
];

/// Callback invoked after a host command finishes so the VM can flush guest 9P caches if
/// the host command mutated the shared VFS.
pub(crate) type PostCommandHook = Arc<dyn Fn() + Send + Sync>;

/// Host-side `kwbox cmd` server listening on vsock port `1020`.
pub(crate) struct CmdBridgeServer {
    handler: RwLock<Option<HostCommandHandler>>,
    allowed_commands: RwLock<BTreeSet<String>>,
    exec_abort: RwLock<Option<Arc<AtomicBool>>>,
    exec_deadline: RwLock<Option<Instant>>,
    runtime_handle: tokio::runtime::Handle,
    synced: Mutex<BTreeSet<String>>,
    on_after_cmd: PostCommandHook,
}

impl CmdBridgeServer {
    pub(crate) fn attach(
        vsock: &Arc<VsockHost>,
        runtime_handle: tokio::runtime::Handle,
        on_after_cmd: PostCommandHook,
    ) -> Arc<Self> {
        let server = Arc::new(Self {
            handler: RwLock::new(None),
            allowed_commands: RwLock::new(BTreeSet::new()),
            exec_abort: RwLock::new(None),
            exec_deadline: RwLock::new(None),
            runtime_handle,
            synced: Mutex::new(BTreeSet::new()),
            on_after_cmd,
        });
        let srv = Arc::clone(&server);
        vsock.listen_with_limit(CMD_VSOCK_PORT, MAX_CMD_CONNS, move |stream| {
            srv.serve_connection(stream);
        });
        server
    }

    /// Update the live [`HostCommandHandler`] used for subsequent `kwbox cmd` invocations.
    pub(crate) fn set_handler(&self, handler: Option<HostCommandHandler>) {
        *write_or_recover(&self.handler) = handler;
    }

    /// Restrict the commands accepted over vsock port 1020 for the current execution.
    pub(crate) fn set_allowed_commands(&self, commands: &[String]) {
        let filtered: BTreeSet<String> = commands
            .iter()
            .filter(|name| is_valid_bridge_command(name))
            .cloned()
            .collect();
        *write_or_recover(&self.allowed_commands) = filtered;
    }

    /// Bind an abort flag for the active execution so in-flight host commands cancel promptly.
    pub(crate) fn set_abort_flag(&self, abort_flag: Option<Arc<AtomicBool>>) {
        *write_or_recover(&self.exec_abort) = abort_flag;
    }

    /// Bind an execution deadline for the active execution so in-flight host commands and
    /// stdin reads honor the active timeout.
    pub(crate) fn set_exec_deadline(&self, deadline: Option<Instant>) {
        *write_or_recover(&self.exec_deadline) = deadline;
    }

    /// Synchronize guest shims under `/usr/bin/kwbox cmd sync <names...>` whenever the
    /// allowed command set changes.
    pub(crate) fn sync_commands(
        &self,
        vsock: &Arc<VsockHost>,
        commands: &[String],
        timeout_ms: u64,
        abort_flag: Option<&Arc<AtomicBool>>,
    ) -> Result<()> {
        let filtered: BTreeSet<String> = commands
            .iter()
            .filter(|name| is_valid_bridge_command(name))
            .cloned()
            .collect();

        {
            let current = lock_or_recover(&self.synced);
            if *current == filtered {
                return Ok(());
            }
        }

        let mut args = vec!["cmd".to_string(), "sync".to_string()];
        args.extend(filtered.iter().cloned());
        let mut opts = KwttyExecOptions::simple("/usr/bin/kwbox", args);
        opts.user = Some("root".to_string());
        opts.timeout_ms = Some(timeout_ms);
        opts.abort_flag = abort_flag.cloned();

        let res = exec_subprocess(vsock, &opts)?;
        if res.aborted {
            bail!("kwbox cmd sync aborted");
        }
        if res.timed_out {
            bail!("kwbox cmd sync timed out");
        }
        if res.exit_code != Some(0) {
            let msg = format!(
                "{} {}",
                res.stderr_lossy().trim(),
                res.stdout_lossy().trim()
            );
            bail!(
                "kwbox cmd sync failed (exit {:?}): {}",
                res.exit_code,
                msg.trim()
            );
        }
        *lock_or_recover(&self.synced) = filtered;
        Ok(())
    }

    fn serve_connection(&self, stream: VsockStream) {
        let mut argv: Vec<String> = Vec::new();
        let mut env: Vec<(String, String)> = Vec::new();
        let mut handshake_bytes = 0usize;

        let abort_flag = read_or_recover(&self.exec_abort).clone();
        let active_exec_deadline = *read_or_recover(&self.exec_deadline);

        let default_handshake_dl = Instant::now() + Duration::from_secs(10);
        let handshake_dl = Some(match active_exec_deadline {
            Some(dl) => dl.min(default_handshake_dl),
            None => default_handshake_dl,
        });
        let start = loop {
            let (ftype, flags, payload) =
                match read_cmd_frame_interruptible(&stream, handshake_dl, abort_flag.as_ref()) {
                    Ok(CmdFrameOutcome::Frame(ftype, flags, payload)) => (ftype, flags, payload),
                    Ok(CmdFrameOutcome::Aborted | CmdFrameOutcome::TimedOut) | Err(_) => {
                        stream.reset();
                        return;
                    }
                };
            handshake_bytes = handshake_bytes.saturating_add(payload.len() + 4);
            if handshake_bytes > MAX_CMD_HANDSHAKE_BYTES {
                stream.reset();
                return;
            }
            match ftype {
                CMD_ARG => {
                    if argv.len() >= MAX_CMD_ARGS {
                        stream.reset();
                        return;
                    }
                    argv.push(String::from_utf8_lossy(&payload).into_owned());
                }
                CMD_ENV => {
                    if env.len() >= MAX_CMD_ENVS {
                        stream.reset();
                        return;
                    }
                    let kv = String::from_utf8_lossy(&payload);
                    if let Some((k, v)) = kv.split_once('=')
                        && !k.is_empty()
                    {
                        env.push((k.to_string(), v.to_string()));
                    }
                }
                CMD_START => {
                    break payload;
                }
                _ if (flags & 1) != 0 => {
                    stream.reset();
                    return;
                }
                _ => {}
            }
        };

        if start.len() < START_HEADER_LEN {
            stream.reset();
            return;
        }
        let Some(name) = argv.first().cloned() else {
            stream.reset();
            return;
        };
        let proto_ver = u16::from_le_bytes([start[0], start[1]]);
        if proto_ver < 1 {
            send_error_and_close(&stream, "kwcmd protocol version unsupported");
            return;
        }
        let cwd_raw = String::from_utf8_lossy(&start[START_HEADER_LEN..]).into_owned();
        let cwd = if cwd_raw.is_empty() {
            "/".to_string()
        } else {
            cwd_raw
        };

        let handler = read_or_recover(&self.handler).clone();
        let Some(handler) = handler else {
            send_error_and_close(&stream, "host command bridge is not configured");
            return;
        };

        // Enforce host-side command allowlist so a guest connecting directly to vsock port
        // 1020 cannot invoke commands outside the registered shim set.
        let is_allowed = is_valid_bridge_command(&name)
            && read_or_recover(&self.allowed_commands).contains(&name);
        if !is_allowed {
            send_error_and_close(&stream, "command not allowed");
            return;
        }

        // Pull all guest stdin chunks via CMD_STDIN requests until CMD_EOF.
        let mut stdin_bytes = Vec::new();
        let stdin_dl = Some(
            active_exec_deadline.unwrap_or_else(|| Instant::now() + MAX_CMD_EXEC_TIMEOUT),
        );
        loop {
            let Ok(req_frame) = encode_frame(CMD_STDIN, 0, &[]) else {
                stream.reset();
                return;
            };
            match stream.write_all_interruptible(&req_frame, stdin_dl, abort_flag.as_ref()) {
                Ok(WriteInterruptibleOutcome::Completed) => {}
                _ => {
                    stream.reset();
                    return;
                }
            }
            match read_cmd_frame_interruptible(&stream, stdin_dl, abort_flag.as_ref()) {
                Ok(CmdFrameOutcome::Frame(CMD_EOF, _, _)) => break,
                Ok(CmdFrameOutcome::Frame(CMD_DATA, _, chunk)) => {
                    if stdin_bytes.len().saturating_add(chunk.len()) > MAX_CMD_STDIN_BYTES {
                        send_error_and_close(
                            &stream,
                            "host command stdin exceeds 8 MiB limit",
                        );
                        return;
                    }
                    stdin_bytes.extend_from_slice(&chunk);
                }
                Ok(CmdFrameOutcome::Frame(_, flags, _)) if (flags & 1) != 0 => {
                    stream.reset();
                    return;
                }
                Ok(CmdFrameOutcome::Frame(_, _, _)) => continue,
                Ok(CmdFrameOutcome::Aborted | CmdFrameOutcome::TimedOut) | Err(_) => {
                    stream.reset();
                    return;
                }
            }
        }

        let req = HostCommandRequest {
            command: name.clone(),
            args: argv.into_iter().skip(1).collect(),
            env,
            cwd,
            stdin: stdin_bytes,
        };

        let exec_timeout = active_exec_deadline
            .map(|dl| dl.saturating_duration_since(Instant::now()))
            .unwrap_or(MAX_CMD_EXEC_TIMEOUT);
        let peer_stream = stream.clone();
        let response = self.runtime_handle.block_on(async move {
            if abort_flag
                .as_ref()
                .is_some_and(|f| f.load(Ordering::Relaxed))
            {
                return Err("host command aborted");
            }
            if peer_stream.is_peer_closed() {
                return Err("guest disconnected");
            }
            if active_exec_deadline.is_some_and(|dl| Instant::now() >= dl) {
                return Err("host command timed out");
            }
            let fut = handler(req);
            tokio::pin!(fut);
            let timeout_sleep = tokio::time::sleep(exec_timeout);
            tokio::pin!(timeout_sleep);
            let mut poll_tick = tokio::time::interval(Duration::from_millis(25));
            loop {
                tokio::select! {
                    res = &mut fut => return Ok(res),
                    _ = &mut timeout_sleep => return Err("host command timed out"),
                    _ = poll_tick.tick() => {
                        if abort_flag.as_ref().is_some_and(|f| f.load(Ordering::Relaxed)) {
                            return Err("host command aborted");
                        }
                        if peer_stream.is_peer_closed() {
                            return Err("guest disconnected");
                        }
                    }
                }
            }
        });

        let write_dl = Some(Instant::now() + Duration::from_secs(30));
        match response {
            Ok(Some(res)) => {
                (self.on_after_cmd)();
                for chunk in res.stdout.chunks(MAX_FRAME_WRITE) {
                    if let Ok(frame) = encode_frame(CMD_DATA, 0, chunk)
                        && stream.write_all_deadline(&frame, write_dl).is_err()
                    {
                        stream.reset();
                        return;
                    }
                }
                for chunk in res.stderr.chunks(MAX_FRAME_WRITE) {
                    if let Ok(frame) = encode_frame(CMD_STDERR, 0, chunk)
                        && stream.write_all_deadline(&frame, write_dl).is_err()
                    {
                        stream.reset();
                        return;
                    }
                }
                let code = (res.exit_code & 0xff) as u8;
                if let Ok(exit_frame) = encode_frame(CMD_EXIT, 0, &[0, code]) {
                    let _ = stream.write_all_deadline(&exit_frame, write_dl);
                }
                stream.close();
            }
            Ok(None) => {
                send_error_and_close(&stream, "the host does not provide this command");
            }
            Err(reason) => {
                if stream.is_peer_closed() {
                    stream.reset();
                } else {
                    send_error_and_close(&stream, reason);
                }
            }
        }
    }
}

pub(crate) fn is_valid_bridge_command(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 64
        || name.starts_with("host.")
        || EXCLUDED_GUEST_COMMANDS.contains(&name)
    {
        return false;
    }
    let bytes = name.as_bytes();
    let first_ok = bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_' || bytes[0] == b'+';
    let rest_ok = bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'));
    first_ok && rest_ok
}

enum CmdFrameOutcome {
    Frame(u8, u8, Vec<u8>),
    TimedOut,
    Aborted,
}

fn read_exact_interruptible(
    stream: &VsockStream,
    mut buf: &mut [u8],
    deadline: Option<Instant>,
    abort_flag: Option<&Arc<AtomicBool>>,
) -> io::Result<Result<(), bool>> {
    while !buf.is_empty() {
        if abort_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
            return Ok(Err(true));
        }
        let now = Instant::now();
        if let Some(dl) = deadline
            && now >= dl
        {
            return Ok(Err(false));
        }
        let slice_dl = match (deadline, abort_flag) {
            (Some(dl), Some(_)) => Some(dl.min(now + CMD_POLL_SLICE)),
            (Some(dl), None) => Some(dl),
            (None, Some(_)) => Some(now + CMD_POLL_SLICE),
            (None, None) => None,
        };
        match stream.read_chunk(buf, slice_dl) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "vsock unexpected EOF",
                ));
            }
            Ok(n) => buf = &mut buf[n..],
            Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(Ok(()))
}

fn read_cmd_frame_interruptible(
    stream: &VsockStream,
    deadline: Option<Instant>,
    abort_flag: Option<&Arc<AtomicBool>>,
) -> io::Result<CmdFrameOutcome> {
    let mut hdr = [0u8; 4];
    match read_exact_interruptible(stream, &mut hdr, deadline, abort_flag)? {
        Ok(()) => {}
        Err(true) => return Ok(CmdFrameOutcome::Aborted),
        Err(false) => return Ok(CmdFrameOutcome::TimedOut),
    }
    let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
    let mut payload = vec![0u8; len];
    if len > 0 {
        match read_exact_interruptible(stream, &mut payload, deadline, abort_flag)? {
            Ok(()) => {}
            Err(true) => return Ok(CmdFrameOutcome::Aborted),
            Err(false) => return Ok(CmdFrameOutcome::TimedOut),
        }
    }
    Ok(CmdFrameOutcome::Frame(hdr[0], hdr[1], payload))
}

fn send_error_and_close(stream: &VsockStream, msg: &str) {
    if let Ok(frame) = encode_frame(CMD_ERROR, 0, msg.as_bytes()) {
        let dl = Some(Instant::now() + Duration::from_secs(5));
        let _ = stream.write_all_deadline(&frame, dl);
    }
    stream.close();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_filters_bridge_command_names() {
        assert!(is_valid_bridge_command("my-tool"));
        assert!(is_valid_bridge_command("deploy_v2.1"));
        assert!(!is_valid_bridge_command(""));
        assert!(!is_valid_bridge_command("kwbox"));
        assert!(!is_valid_bridge_command("kwcmd"));
        assert!(!is_valid_bridge_command("node"));
        assert!(!is_valid_bridge_command("qjs"));
        assert!(!is_valid_bridge_command("js"));
        assert!(!is_valid_bridge_command("ts"));
        assert!(!is_valid_bridge_command("tsx"));
        assert!(!is_valid_bridge_command("python"));
        assert!(!is_valid_bridge_command("python3"));
        assert!(!is_valid_bridge_command("host.mount"));
        assert!(!is_valid_bridge_command("../escape"));
        assert!(!is_valid_bridge_command("-flag"));
    }

    #[test]
    fn rejects_unallowlisted_command_over_vsock() {
        use crate::wasm_os::vsock::{VSOCK_GUEST_CID, VSOCK_HEADER_SIZE, VSOCK_HOST_CID, VsockHeader};

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let vsock = VsockHost::new(Arc::new(|| {}));
        vsock.driver_init(3, 65_536);

        let invoked = Arc::new(AtomicBool::new(false));
        let invoked_clone = Arc::clone(&invoked);
        let bridge = CmdBridgeServer::attach(&vsock, rt.handle().clone(), Arc::new(|| {}));
        bridge.set_handler(Some(Arc::new(move |_req| {
            invoked_clone.store(true, Ordering::SeqCst);
            Box::pin(async { None })
        })));
        bridge.set_allowed_commands(&["allowed-tool".to_string()]);

        let req = VsockHeader {
            src_cid: VSOCK_GUEST_CID,
            dst_cid: VSOCK_HOST_CID,
            src_port: 30_001,
            dst_port: CMD_VSOCK_PORT,
            len: 0,
            pkt_type: 1,
            op: 1, // OP_REQUEST
            flags: 0,
            buf_alloc: 262_144,
            fwd_cnt: 0,
        };
        vsock.driver_send(&req.encode(&[]));
        let _ = vsock.driver_recv().expect("OP_RESPONSE");

        // Send CMD_ARG("forbidden-tool") + CMD_START(ver=1, cwd="/work")
        let mut payload = encode_frame(CMD_ARG, 0, b"forbidden-tool").unwrap();
        let mut start = vec![0u8; START_HEADER_LEN];
        start[0..2].copy_from_slice(&1u16.to_le_bytes());
        start.extend_from_slice(b"/work");
        payload.extend_from_slice(&encode_frame(CMD_START, 0, &start).unwrap());
        let rw = VsockHeader { op: 5, ..req };
        vsock.driver_send(&rw.encode(&payload));

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut got_error = None;
        while Instant::now() < deadline {
            if let Some(pkt) = vsock.driver_recv() {
                let h = VsockHeader::decode(&pkt).unwrap();
                if h.op == 5 && pkt.len() > VSOCK_HEADER_SIZE + 4 {
                    let body = &pkt[VSOCK_HEADER_SIZE..];
                    if body[0] == CMD_ERROR {
                        got_error = Some(String::from_utf8_lossy(&body[4..]).into_owned());
                        break;
                    }
                }
            } else {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        assert_eq!(
            got_error.as_deref(),
            Some("command not allowed"),
            "expected unprefixed 'command not allowed' error, got {got_error:?}"
        );
        assert!(!invoked.load(Ordering::SeqCst));
        vsock.shutdown();
    }

    #[test]
    fn abort_cancels_handshake_and_stdin_loops_promptly() {
        use crate::wasm_os::vsock::{
            VSOCK_GUEST_CID, VSOCK_HEADER_SIZE, VSOCK_HOST_CID, VsockHeader,
        };

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let vsock = VsockHost::new(Arc::new(|| {}));
        vsock.driver_init(3, 65_536);

        let invoked = Arc::new(AtomicBool::new(false));
        let invoked_clone = Arc::clone(&invoked);
        let bridge = CmdBridgeServer::attach(&vsock, rt.handle().clone(), Arc::new(|| {}));
        bridge.set_handler(Some(Arc::new(move |_req| {
            invoked_clone.store(true, Ordering::SeqCst);
            Box::pin(async { None })
        })));
        bridge.set_allowed_commands(&["allowed-tool".to_string()]);

        // 1. Abort during handshake must reset promptly (well under 10s handshake timeout).
        let abort_hs = Arc::new(AtomicBool::new(false));
        bridge.set_abort_flag(Some(Arc::clone(&abort_hs)));
        let req1 = VsockHeader {
            src_cid: VSOCK_GUEST_CID,
            dst_cid: VSOCK_HOST_CID,
            src_port: 31_001,
            dst_port: CMD_VSOCK_PORT,
            len: 0,
            pkt_type: 1,
            op: 1,
            flags: 0,
            buf_alloc: 262_144,
            fwd_cnt: 0,
        };
        vsock.driver_send(&req1.encode(&[]));
        let _ = vsock.driver_recv().expect("OP_RESPONSE");

        let started = Instant::now();
        abort_hs.store(true, Ordering::Release);
        let mut saw_rst = false;
        let dl = Instant::now() + Duration::from_secs(1);
        while Instant::now() < dl {
            if let Some(pkt) = vsock.driver_recv()
                && VsockHeader::decode(&pkt).is_some_and(|h| h.op == 3)
            {
                saw_rst = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(saw_rst, "expected OP_RST on handshake abort");
        assert!(started.elapsed() < Duration::from_secs(1));

        // 2. Abort during stdin loop must reset promptly and never invoke handler.
        let abort_stdin = Arc::new(AtomicBool::new(false));
        bridge.set_abort_flag(Some(Arc::clone(&abort_stdin)));
        let req2 = VsockHeader {
            src_port: 31_002,
            ..req1
        };
        vsock.driver_send(&req2.encode(&[]));
        let _ = vsock.driver_recv().expect("OP_RESPONSE");

        let mut payload = encode_frame(CMD_ARG, 0, b"allowed-tool").unwrap();
        let mut start = vec![0u8; START_HEADER_LEN];
        start[0..2].copy_from_slice(&1u16.to_le_bytes());
        start.extend_from_slice(b"/work");
        payload.extend_from_slice(&encode_frame(CMD_START, 0, &start).unwrap());
        let rw = VsockHeader { op: 5, ..req2 };
        vsock.driver_send(&rw.encode(&payload));

        // Wait for CMD_STDIN prompt, then abort without sending CMD_EOF.
        let dl = Instant::now() + Duration::from_secs(1);
        let mut got_stdin_req = false;
        while Instant::now() < dl {
            if let Some(pkt) = vsock.driver_recv() {
                let h = VsockHeader::decode(&pkt).unwrap();
                if h.op == 5 && pkt.len() >= VSOCK_HEADER_SIZE + 4 && pkt[VSOCK_HEADER_SIZE] == CMD_STDIN {
                    got_stdin_req = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(got_stdin_req);

        let started_stdin = Instant::now();
        abort_stdin.store(true, Ordering::Release);
        let mut saw_rst2 = false;
        let dl2 = Instant::now() + Duration::from_secs(1);
        while Instant::now() < dl2 {
            if let Some(pkt) = vsock.driver_recv()
                && VsockHeader::decode(&pkt).is_some_and(|h| h.op == 3)
            {
                saw_rst2 = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(saw_rst2, "expected OP_RST on stdin abort");
        assert!(started_stdin.elapsed() < Duration::from_secs(1));
        assert!(!invoked.load(Ordering::SeqCst));

        // 3. Active exec_deadline is honored during stdin drain.
        bridge.set_abort_flag(None);
        bridge.set_exec_deadline(Some(Instant::now() + Duration::from_millis(80)));
        let req3 = VsockHeader {
            src_port: 31_003,
            ..req1
        };
        vsock.driver_send(&req3.encode(&[]));
        let _ = vsock.driver_recv().expect("OP_RESPONSE");
        let rw3 = VsockHeader { op: 5, ..req3 };
        vsock.driver_send(&rw3.encode(&payload));

        let started_dl = Instant::now();
        let mut saw_rst3 = false;
        let dl3 = Instant::now() + Duration::from_secs(1);
        while Instant::now() < dl3 {
            if let Some(pkt) = vsock.driver_recv()
                && VsockHeader::decode(&pkt).is_some_and(|h| h.op == 3)
            {
                saw_rst3 = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(saw_rst3, "expected OP_RST when exec_deadline expires during stdin");
        assert!(started_dl.elapsed() < Duration::from_secs(1));
        assert!(!invoked.load(Ordering::SeqCst));

        vsock.shutdown();
    }

    #[test]
    fn guest_disconnect_aborts_inflight_handler_and_skips_on_after_cmd() {
        use crate::wasm_os::vsock::{
            VSOCK_GUEST_CID, VSOCK_HEADER_SIZE, VSOCK_HOST_CID, VsockHeader,
        };
        use std::sync::atomic::AtomicUsize;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let vsock = VsockHost::new(Arc::new(|| {}));
        vsock.driver_init(3, 65_536);

        let after_calls = Arc::new(AtomicUsize::new(0));
        let after_clone = Arc::clone(&after_calls);
        let started_handler = Arc::new(AtomicBool::new(false));
        let started_clone = Arc::clone(&started_handler);
        let dropped_handler = Arc::new(AtomicBool::new(false));
        let dropped_clone = Arc::clone(&dropped_handler);

        let bridge = CmdBridgeServer::attach(
            &vsock,
            rt.handle().clone(),
            Arc::new(move || {
                after_clone.fetch_add(1, Ordering::SeqCst);
            }),
        );
        bridge.set_handler(Some(Arc::new(move |_req| {
            let started = Arc::clone(&started_clone);
            let dropped = Arc::clone(&dropped_clone);
            Box::pin(async move {
                struct DropFlag(Arc<AtomicBool>);
                impl Drop for DropFlag {
                    fn drop(&mut self) {
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
                let _guard = DropFlag(dropped);
                started.store(true, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_secs(30)).await;
                None
            })
        })));
        bridge.set_allowed_commands(&["slow-tool".to_string()]);
        // Explicitly leave abort_flag as None to verify peer-close polling runs unconditionally.
        bridge.set_abort_flag(None);

        let req = VsockHeader {
            src_cid: VSOCK_GUEST_CID,
            dst_cid: VSOCK_HOST_CID,
            src_port: 32_001,
            dst_port: CMD_VSOCK_PORT,
            len: 0,
            pkt_type: 1,
            op: 1,
            flags: 0,
            buf_alloc: 262_144,
            fwd_cnt: 0,
        };
        vsock.driver_send(&req.encode(&[]));
        let _ = vsock.driver_recv().expect("OP_RESPONSE");

        let mut payload = encode_frame(CMD_ARG, 0, b"slow-tool").unwrap();
        let mut start = vec![0u8; START_HEADER_LEN];
        start[0..2].copy_from_slice(&1u16.to_le_bytes());
        start.extend_from_slice(b"/work");
        payload.extend_from_slice(&encode_frame(CMD_START, 0, &start).unwrap());
        let rw = VsockHeader { op: 5, ..req };
        vsock.driver_send(&rw.encode(&payload));

        // Wait for CMD_STDIN prompt, then send CMD_EOF so handler starts running.
        let dl = Instant::now() + Duration::from_secs(1);
        while Instant::now() < dl {
            if let Some(pkt) = vsock.driver_recv() {
                let h = VsockHeader::decode(&pkt).unwrap();
                if h.op == 5
                    && pkt.len() >= VSOCK_HEADER_SIZE + 4
                    && pkt[VSOCK_HEADER_SIZE] == CMD_STDIN
                {
                    let eof = encode_frame(CMD_EOF, 0, &[]).unwrap();
                    vsock.driver_send(&rw.encode(&eof));
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        }

        // Wait until handler future is running, then simulate `kill $!` (guest OP_SHUTDOWN).
        let dl2 = Instant::now() + Duration::from_secs(1);
        while Instant::now() < dl2 && !started_handler.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(started_handler.load(Ordering::SeqCst));

        let killed = Instant::now();
        let shut = VsockHeader {
            op: 4, // OP_SHUTDOWN
            flags: 3, // SHUTDOWN_RCV | SHUTDOWN_SEND
            ..req
        };
        vsock.driver_send(&shut.encode(&[]));

        let dl3 = Instant::now() + Duration::from_secs(1);
        while Instant::now() < dl3 && !dropped_handler.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            dropped_handler.load(Ordering::SeqCst),
            "in-flight host handler must be aborted promptly on guest kill"
        );
        assert!(killed.elapsed() < Duration::from_secs(1));
        assert_eq!(
            after_calls.load(Ordering::SeqCst),
            0,
            "on_after_cmd must not run when handler was aborted"
        );

        vsock.shutdown();
    }
}
