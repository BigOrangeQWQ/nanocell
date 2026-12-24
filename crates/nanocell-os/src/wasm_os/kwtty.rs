//! Subprocess execution client speaking `unkernel`'s `kwtty` binary protocol over
//! virtio-vsock port `1022`, with real-time stdout/stderr streaming, bounded capture,
//! and responsive timeout / abort cancellation.

use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use nanocell_engine::{BoundedCapture, OutputChunkCallback};
use wasmtime::{Result, bail, format_err};

use crate::wasm_os::vsock::{VsockHost, VsockStream};

pub(crate) const TTY_PORT: u32 = 1022;
const TTY_VERSION: u16 = 1;
const TTY_MAX_WRITE: usize = 4096;
const TTY_MAX_PAYLOAD: usize = 65_535;
const OPENED_SIZE: usize = 14;
const POLL_SLICE: Duration = Duration::from_millis(50);

const FRAME_OPEN: u8 = 1;
const FRAME_DATA: u8 = 2;
const FRAME_EXIT: u8 = 4;
const FRAME_ERROR: u8 = 5;
const FRAME_SIGNAL: u8 = 6;
const FRAME_STDIN_EOF: u8 = 7;
const FRAME_STDERR: u8 = 8;

/// Options for executing a guest process via `kwtty`.
pub(crate) struct KwttyExecOptions {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    pub user: Option<String>,
    pub env: BTreeMap<String, String>,
    pub stdin: Option<Vec<u8>>,
    pub timeout_ms: Option<u64>,
    pub max_output_bytes: usize,
    pub capture_output: bool,
    pub abort_flag: Option<Arc<AtomicBool>>,
    pub on_stdout_chunk: Option<OutputChunkCallback>,
    pub on_stderr_chunk: Option<OutputChunkCallback>,
}

impl KwttyExecOptions {
    pub(crate) fn simple(
        program: impl Into<String>,
        args: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
            cwd: None,
            user: None,
            env: BTreeMap::new(),
            stdin: None,
            timeout_ms: Some(30_000),
            max_output_bytes: 256 * 1024,
            capture_output: true,
            abort_flag: None,
            on_stdout_chunk: None,
            on_stderr_chunk: None,
        }
    }
}

/// Captured output and termination metadata from a `kwtty` execution.
#[derive(Debug, Clone)]
pub(crate) struct KwttyExecResult {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub timed_out: bool,
    pub aborted: bool,
}

impl KwttyExecResult {
    pub(crate) fn stdout_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    pub(crate) fn stderr_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

pub(crate) fn encode_frame(ftype: u8, flags: u8, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > TTY_MAX_PAYLOAD {
        bail!(
            "kwtty frame payload {} exceeds {}",
            payload.len(),
            TTY_MAX_PAYLOAD
        );
    }
    let mut out = Vec::with_capacity(4 + payload.len());
    out.push(ftype);
    out.push(flags);
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

fn push_opt(buf: &mut Vec<u8>, tag: u8, value: &[u8]) -> Result<()> {
    if value.len() > TTY_MAX_PAYLOAD {
        bail!("kwtty option {tag} value too large ({} bytes)", value.len());
    }
    buf.push(tag);
    buf.extend_from_slice(&(value.len() as u16).to_le_bytes());
    buf.extend_from_slice(value);
    Ok(())
}

fn encode_open_payload(
    program: &str,
    args: &[String],
    cwd: Option<&str>,
    user: Option<&str>,
    env: &BTreeMap<String, String>,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(&TTY_VERSION.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // rows
    out.extend_from_slice(&0u16.to_le_bytes()); // cols
    out.extend_from_slice(&0u16.to_le_bytes()); // xpixel
    out.extend_from_slice(&0u16.to_le_bytes()); // ypixel

    for (k, v) in env {
        if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
            continue;
        }
        let kv = format!("{k}={v}");
        push_opt(&mut out, 2, kv.as_bytes())?;
    }
    if program.is_empty() || program.contains('\0') {
        bail!("kwtty invalid program {program:?}");
    }
    push_opt(&mut out, 131, program.as_bytes())?;
    for a in args {
        if a.contains('\0') {
            bail!("kwtty argument contains NUL");
        }
        push_opt(&mut out, 131, a.as_bytes())?;
    }
    if let Some(dir) = cwd {
        if dir.is_empty() || dir.contains('\0') {
            bail!("kwtty invalid cwd {dir:?}");
        }
        push_opt(&mut out, 132, dir.as_bytes())?;
    }
    // pipes = true (separate stdout/stderr, non-PTY)
    push_opt(&mut out, 133, &[])?;

    let u = user.unwrap_or("");
    if u.contains('\0') || u.contains(':') || u.contains('\n') {
        bail!("kwtty invalid user {u:?}");
    }
    let user_tag = if u.is_empty() || u == "root" || u == "0" {
        7
    } else {
        7 | 128
    };
    push_opt(&mut out, user_tag, u.as_bytes())?;

    if out.len() > TTY_MAX_PAYLOAD {
        bail!("kwtty OPEN payload too large ({} bytes)", out.len());
    }
    Ok(out)
}

fn sanitize_error_msg(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| {
            if c.is_control() && c != '\t' && c != '\n' {
                '?'
            } else {
                c
            }
        })
        .collect()
}

fn is_aborted(flag: Option<&Arc<AtomicBool>>) -> bool {
    flag.is_some_and(|f| f.load(Ordering::Relaxed))
}

enum ReadFrameOutcome {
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
        if is_aborted(abort_flag) {
            return Ok(Err(true)); // aborted
        }
        let now = Instant::now();
        if let Some(dl) = deadline
            && now >= dl
        {
            return Ok(Err(false)); // timed out
        }
        let slice_dl = match (deadline, abort_flag) {
            (Some(dl), Some(_)) => Some(dl.min(now + POLL_SLICE)),
            (Some(dl), None) => Some(dl),
            (None, Some(_)) => Some(now + POLL_SLICE),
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
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                // Loop back to check abort_flag and overall deadline.
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(Ok(()))
}

fn read_frame_interruptible(
    stream: &VsockStream,
    deadline: Option<Instant>,
    abort_flag: Option<&Arc<AtomicBool>>,
) -> io::Result<ReadFrameOutcome> {
    let mut hdr = [0u8; 4];
    match read_exact_interruptible(stream, &mut hdr, deadline, abort_flag)? {
        Ok(()) => {}
        Err(true) => return Ok(ReadFrameOutcome::Aborted),
        Err(false) => return Ok(ReadFrameOutcome::TimedOut),
    }
    let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
    let mut payload = vec![0u8; len];
    if len > 0 {
        match read_exact_interruptible(stream, &mut payload, deadline, abort_flag)? {
            Ok(()) => {}
            Err(true) => return Ok(ReadFrameOutcome::Aborted),
            Err(false) => return Ok(ReadFrameOutcome::TimedOut),
        }
    }
    Ok(ReadFrameOutcome::Frame(hdr[0], hdr[1], payload))
}

enum HandshakeOutcome<T> {
    Ready(T),
    TimedOut,
    Aborted,
}

fn connect_kwtty_retry(
    vsock: &Arc<VsockHost>,
    deadline: Option<Instant>,
    abort_flag: Option<&Arc<AtomicBool>>,
) -> Result<HandshakeOutcome<VsockStream>> {
    let connect_limit = deadline.unwrap_or_else(|| Instant::now() + Duration::from_secs(30));
    loop {
        if is_aborted(abort_flag) {
            return Ok(HandshakeOutcome::Aborted);
        }
        let now = Instant::now();
        if now >= connect_limit {
            if deadline.is_some() {
                return Ok(HandshakeOutcome::TimedOut);
            }
            bail!("kwtty: timed out waiting for guest terminal server on vsock port {TTY_PORT}");
        }
        let slice = (connect_limit - now).min(Duration::from_millis(250));
        match vsock.connect(TTY_PORT, slice) {
            Ok(stream) => return Ok(HandshakeOutcome::Ready(stream)),
            Err(e)
                if e.kind() == io::ErrorKind::ConnectionRefused
                    || e.kind() == io::ErrorKind::TimedOut =>
            {
                let sleep_for = Duration::from_millis(15)
                    .min(connect_limit.saturating_duration_since(Instant::now()));
                if sleep_for.is_zero() {
                    if deadline.is_some() {
                        return Ok(HandshakeOutcome::TimedOut);
                    }
                    bail!(
                        "kwtty: timed out waiting for guest terminal server on vsock port {TTY_PORT}"
                    );
                }
                std::thread::sleep(sleep_for);
            }
            Err(e) => return Err(format_err!("kwtty connect failed: {e}")),
        }
    }
}

fn read_opened(
    stream: &VsockStream,
    deadline: Option<Instant>,
    abort_flag: Option<&Arc<AtomicBool>>,
) -> Result<HandshakeOutcome<()>> {
    loop {
        match read_frame_interruptible(stream, deadline, abort_flag)
            .map_err(|e| format_err!("kwtty failed reading OPENED: {e}"))?
        {
            ReadFrameOutcome::Frame(FRAME_OPEN, _, payload) => {
                if payload.len() < OPENED_SIZE {
                    bail!("kwtty short OPENED frame ({} bytes)", payload.len());
                }
                let ver = u16::from_le_bytes([payload[0], payload[1]]);
                if ver != TTY_VERSION {
                    bail!("kwtty unsupported version {ver}");
                }
                return Ok(HandshakeOutcome::Ready(()));
            }
            ReadFrameOutcome::Frame(FRAME_ERROR, _, payload) => {
                bail!("kwtty: {}", sanitize_error_msg(&payload));
            }
            ReadFrameOutcome::Frame(ftype, flags, _) => {
                if ftype == FRAME_DATA || ftype == FRAME_EXIT || (flags & 1) != 0 {
                    bail!("kwtty unexpected frame {ftype} before OPENED");
                }
            }
            ReadFrameOutcome::TimedOut => {
                return Ok(HandshakeOutcome::TimedOut);
            }
            ReadFrameOutcome::Aborted => {
                return Ok(HandshakeOutcome::Aborted);
            }
        }
    }
}

fn cancelled_result(timed_out: bool, aborted: bool) -> KwttyExecResult {
    KwttyExecResult {
        stdout: Vec::new(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        exit_code: Some(if aborted { 130 } else { 124 }),
        signal: Some(9),
        timed_out,
        aborted,
    }
}

fn signal_kill_and_reset(stream: &VsockStream) {
    if let Ok(kill) = encode_frame(FRAME_SIGNAL, 1, b"KILL") {
        let deadline = Instant::now() + Duration::from_millis(150);
        let _ = stream.write_all_deadline(&kill, Some(deadline));
    }
    // Wait briefly for the guest process to tear down cleanly before resetting the vsock stream.
    let grace = Instant::now() + Duration::from_millis(250);
    while Instant::now() < grace {
        match read_frame_interruptible(stream, Some(grace), None) {
            Ok(ReadFrameOutcome::Frame(FRAME_EXIT, _, _)) => {
                stream.close();
                return;
            }
            Ok(ReadFrameOutcome::Frame(_, _, _)) => continue,
            _ => break,
        }
    }
    stream.reset();
}

/// Run a command inside the guest Linux VM over `kwtty` pipes (`stdout` + `stderr` separated).
pub(crate) fn exec_subprocess(
    vsock: &Arc<VsockHost>,
    opts: &KwttyExecOptions,
) -> Result<KwttyExecResult> {
    if opts.program.is_empty() {
        bail!("kwtty: exec requires a non-empty program name");
    }
    let deadline = match opts.timeout_ms {
        Some(ms) if ms > 0 => Some(
            Instant::now()
                .checked_add(Duration::from_millis(ms))
                .ok_or_else(|| format_err!("kwtty: timeout_ms is out of range"))?,
        ),
        _ => None,
    };

    if is_aborted(opts.abort_flag.as_ref()) {
        return Ok(cancelled_result(false, true));
    }

    // Validate and encode the OPEN frame before dialing vsock so invalid arguments never
    // open a throwaway connection.
    let open_payload = encode_open_payload(
        &opts.program,
        &opts.args,
        opts.cwd.as_deref(),
        opts.user.as_deref(),
        &opts.env,
    )?;
    let open_frame = encode_frame(FRAME_OPEN, 0, &open_payload)?;

    let stream = match connect_kwtty_retry(vsock, deadline, opts.abort_flag.as_ref())? {
        HandshakeOutcome::Ready(s) => s,
        HandshakeOutcome::TimedOut => return Ok(cancelled_result(true, false)),
        HandshakeOutcome::Aborted => return Ok(cancelled_result(false, true)),
    };

    let open_dl = deadline.unwrap_or_else(|| Instant::now() + Duration::from_secs(30));
    if let Err(e) = stream.write_all_deadline(&open_frame, Some(open_dl)) {
        stream.reset();
        if e.kind() == io::ErrorKind::TimedOut && deadline.is_some() {
            return Ok(cancelled_result(true, false));
        }
        return Err(format_err!("kwtty write OPEN failed: {e}"));
    }

    match read_opened(&stream, Some(open_dl), opts.abort_flag.as_ref()) {
        Ok(HandshakeOutcome::Ready(())) => {}
        Ok(HandshakeOutcome::TimedOut) => {
            signal_kill_and_reset(&stream);
            if deadline.is_some() {
                return Ok(cancelled_result(true, false));
            }
            bail!("kwtty: timed out waiting for OPENED handshake");
        }
        Ok(HandshakeOutcome::Aborted) => {
            signal_kill_and_reset(&stream);
            return Ok(cancelled_result(false, true));
        }
        Err(e) => {
            stream.reset();
            return Err(e);
        }
    }

    let stop_stdin = Arc::new(AtomicBool::new(false));
    let stop_stdin_tx = Arc::clone(&stop_stdin);
    let stdin_data = opts.stdin.clone();
    let tx_stream = stream.clone();
    let tx_handle = std::thread::Builder::new()
        .name("nanocell-kwtty-stdin".into())
        .spawn(move || {
            let write_interruptible = |frame: &[u8]| -> bool {
                if stop_stdin_tx.load(Ordering::Acquire) {
                    return false;
                }
                let slice_dl = match deadline {
                    Some(dl) => Some(dl.min(Instant::now() + Duration::from_millis(100))),
                    None => Some(Instant::now() + Duration::from_millis(100)),
                };
                match tx_stream.write_all_deadline(frame, slice_dl) {
                    Ok(()) => true,
                    Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                        if stop_stdin_tx.load(Ordering::Acquire)
                            || deadline.is_some_and(|dl| Instant::now() >= dl)
                        {
                            return false;
                        }
                        tx_stream.write_all_deadline(frame, deadline).is_ok()
                    }
                    Err(_) => false,
                }
            };
            if let Some(bytes) = stdin_data {
                for chunk in bytes.chunks(TTY_MAX_WRITE) {
                    if stop_stdin_tx.load(Ordering::Acquire) {
                        return;
                    }
                    if let Ok(frame) = encode_frame(FRAME_DATA, 0, chunk)
                        && !write_interruptible(&frame)
                    {
                        return;
                    }
                }
            }
            if !stop_stdin_tx.load(Ordering::Acquire)
                && let Ok(eof) = encode_frame(FRAME_STDIN_EOF, 0, &[])
            {
                let _ = write_interruptible(&eof);
            }
        })
        .map_err(|e| {
            stream.reset();
            format_err!("kwtty: failed to spawn stdin thread: {e}")
        })?;

    let capture_cap = if opts.capture_output {
        opts.max_output_bytes
    } else {
        0
    };
    let stdout_cap = BoundedCapture::new(capture_cap, None);
    let stderr_cap = BoundedCapture::new(capture_cap, None);
    let mut exit_code = None;
    let mut signal = None;
    let mut timed_out = false;
    let mut aborted = false;
    let mut loop_err: Option<wasmtime::Error> = None;

    loop {
        match read_frame_interruptible(&stream, deadline, opts.abort_flag.as_ref()) {
            Ok(ReadFrameOutcome::Frame(ftype, flags, payload)) => match ftype {
                FRAME_DATA => {
                    if !payload.is_empty() {
                        if let Some(cb) = &opts.on_stdout_chunk {
                            cb(&payload);
                        }
                        if opts.capture_output {
                            stdout_cap.push(&payload);
                        }
                    }
                }
                FRAME_STDERR => {
                    if !payload.is_empty() {
                        if let Some(cb) = &opts.on_stderr_chunk {
                            cb(&payload);
                        }
                        if opts.capture_output {
                            stderr_cap.push(&payload);
                        }
                    }
                }
                FRAME_EXIT => {
                    if payload.len() >= 2 {
                        match payload[0] {
                            0 => exit_code = Some(i32::from(payload[1])),
                            1 => signal = Some(i32::from(payload[1])),
                            _ => {}
                        }
                    }
                    break;
                }
                FRAME_ERROR => {
                    stop_stdin.store(true, Ordering::Release);
                    stream.reset();
                    loop_err = Some(format_err!("kwtty: {}", sanitize_error_msg(&payload)));
                    break;
                }
                _ => {
                    if (flags & 1) != 0 {
                        stop_stdin.store(true, Ordering::Release);
                        stream.reset();
                        loop_err = Some(format_err!("kwtty unknown critical frame {ftype}"));
                        break;
                    }
                }
            },
            Ok(ReadFrameOutcome::TimedOut) => {
                timed_out = true;
                exit_code = Some(124);
                signal = Some(9);
                stop_stdin.store(true, Ordering::Release);
                signal_kill_and_reset(&stream);
                break;
            }
            Ok(ReadFrameOutcome::Aborted) => {
                aborted = true;
                exit_code = Some(130);
                signal = Some(9);
                stop_stdin.store(true, Ordering::Release);
                signal_kill_and_reset(&stream);
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                stop_stdin.store(true, Ordering::Release);
                stream.reset();
                loop_err = Some(format_err!(
                    "kwtty: unexpected EOF before receiving EXIT frame"
                ));
                break;
            }
            Err(e) => {
                stop_stdin.store(true, Ordering::Release);
                stream.reset();
                loop_err = Some(format_err!("kwtty read error: {e}"));
                break;
            }
        }
    }

    stop_stdin.store(true, Ordering::Release);
    if loop_err.is_none() && !timed_out && !aborted {
        stream.close();
    }
    let _ = tx_handle.join();
    if let Some(err) = loop_err {
        return Err(err);
    }

    let (stdout, stdout_truncated) = stdout_cap.take_bytes();
    let (stderr, stderr_truncated) = stderr_cap.take_bytes();

    Ok(KwttyExecResult {
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
        exit_code,
        signal,
        timed_out,
        aborted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_frame_and_open_payload_validate_limits_and_tags() {
        assert!(encode_frame(FRAME_DATA, 0, &vec![0u8; TTY_MAX_PAYLOAD + 1]).is_err());
        let f = encode_frame(FRAME_DATA, 0, b"hi").unwrap();
        assert_eq!(f, vec![FRAME_DATA, 0, 2, 0, b'h', b'i']);

        let mut env = BTreeMap::new();
        env.insert("OK".to_string(), "1".to_string());
        env.insert("BAD=KEY".to_string(), "2".to_string());
        let p_root = encode_open_payload(
            "/bin/sh",
            &["-c".to_string(), "echo hi".to_string()],
            Some("/work"),
            Some("root"),
            &env,
        )
        .unwrap();
        // Root user uses non-critical tag 7.
        assert!(p_root.windows(7).any(|w| w == [7, 4, 0, b'r', b'o', b'o', b't']));

        let p_user = encode_open_payload(
            "/bin/sh",
            &[],
            None,
            Some("nobody"),
            &BTreeMap::new(),
        )
        .unwrap();
        // Non-root user uses critical tag 7 | 128 = 135.
        assert!(
            p_user
                .windows(9)
                .any(|w| w == [7 | 128, 6, 0, b'n', b'o', b'b', b'o', b'd', b'y'])
        );

        assert!(encode_open_payload("", &[], None, None, &BTreeMap::new()).is_err());
        assert!(
            encode_open_payload("/bin/sh", &["a\0b".to_string()], None, None, &BTreeMap::new())
                .is_err()
        );
        assert!(encode_open_payload("/bin/sh", &[], None, Some("a:b"), &BTreeMap::new()).is_err());
    }

    #[test]
    fn exec_subprocess_returns_structured_timeout_and_abort_before_connect() {
        let vsock = VsockHost::new(Arc::new(|| {}));
        vsock.driver_init(3, 65_536);

        let abort = Arc::new(AtomicBool::new(true));
        let mut abort_opts = KwttyExecOptions::simple("/bin/true", Vec::<String>::new());
        abort_opts.abort_flag = Some(abort);
        let res = exec_subprocess(&vsock, &abort_opts).unwrap();
        assert!(res.aborted);
        assert_eq!(res.exit_code, Some(130));

        let mut timeout_opts = KwttyExecOptions::simple("/bin/true", Vec::<String>::new());
        timeout_opts.timeout_ms = Some(40);
        let res = exec_subprocess(&vsock, &timeout_opts).unwrap();
        assert!(res.timed_out);
        assert_eq!(res.exit_code, Some(124));

        vsock.shutdown();
    }
}
