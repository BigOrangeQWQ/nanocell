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

use crate::wasm_os::vsock::{VsockHost, VsockStream, WriteInterruptibleOutcome};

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
            bail!("kwtty invalid env entry {k:?}");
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

    let u = match user {
        Some(u) => {
            if u.is_empty()
                || u.len() > 64
                || u.contains('\0')
                || u.contains(':')
                || u.contains('\n')
            {
                bail!("kwtty invalid user {u:?}");
            }
            u
        }
        None => "",
    };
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

enum ReadExactOutcome {
    Complete,
    TimedOut { read: usize },
    Aborted { read: usize },
}

#[cfg(test)]
#[allow(dead_code)]
enum ReadFrameOutcome {
    Frame(u8, u8, Vec<u8>),
    TimedOut { mid_frame: bool },
    Aborted { mid_frame: bool },
}

enum ReadFrameIntoOutcome {
    Frame(u8, u8),
    TimedOut { mid_frame: bool },
    Aborted { mid_frame: bool },
}

fn read_exact_interruptible(
    stream: &VsockStream,
    buf: &mut [u8],
    deadline: Option<Instant>,
    abort_flag: Option<&Arc<AtomicBool>>,
) -> io::Result<ReadExactOutcome> {
    let mut read = 0usize;
    while read < buf.len() {
        if is_aborted(abort_flag) {
            return Ok(ReadExactOutcome::Aborted { read });
        }
        let now = Instant::now();
        if let Some(dl) = deadline
            && now >= dl
        {
            return Ok(ReadExactOutcome::TimedOut { read });
        }
        let slice_dl = match (deadline, abort_flag) {
            (Some(dl), Some(_)) => Some(dl.min(now + POLL_SLICE)),
            (Some(dl), None) => Some(dl),
            (None, Some(_)) => Some(now + POLL_SLICE),
            (None, None) => None,
        };
        match stream.read_chunk(&mut buf[read..], slice_dl) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "vsock unexpected EOF",
                ));
            }
            Ok(n) => read += n,
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                // Loop back to check abort_flag and overall deadline.
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(ReadExactOutcome::Complete)
}

fn read_frame_into_interruptible(
    stream: &VsockStream,
    payload: &mut Vec<u8>,
    deadline: Option<Instant>,
    abort_flag: Option<&Arc<AtomicBool>>,
) -> io::Result<ReadFrameIntoOutcome> {
    let mut hdr = [0u8; 4];
    match read_exact_interruptible(stream, &mut hdr, deadline, abort_flag)? {
        ReadExactOutcome::Complete => {}
        ReadExactOutcome::Aborted { read } => {
            payload.clear();
            return Ok(ReadFrameIntoOutcome::Aborted {
                mid_frame: read > 0,
            });
        }
        ReadExactOutcome::TimedOut { read } => {
            payload.clear();
            return Ok(ReadFrameIntoOutcome::TimedOut {
                mid_frame: read > 0,
            });
        }
    }
    let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
    payload.resize(len, 0);
    if len > 0 {
        match read_exact_interruptible(stream, payload, deadline, abort_flag)? {
            ReadExactOutcome::Complete => {}
            ReadExactOutcome::Aborted { .. } => {
                payload.clear();
                return Ok(ReadFrameIntoOutcome::Aborted { mid_frame: true });
            }
            ReadExactOutcome::TimedOut { .. } => {
                payload.clear();
                return Ok(ReadFrameIntoOutcome::TimedOut { mid_frame: true });
            }
        }
    }
    Ok(ReadFrameIntoOutcome::Frame(hdr[0], hdr[1]))
}

#[cfg(test)]
fn read_frame_interruptible(
    stream: &VsockStream,
    deadline: Option<Instant>,
    abort_flag: Option<&Arc<AtomicBool>>,
) -> io::Result<ReadFrameOutcome> {
    let mut payload = Vec::new();
    match read_frame_into_interruptible(stream, &mut payload, deadline, abort_flag)? {
        ReadFrameIntoOutcome::Frame(ftype, flags) => {
            Ok(ReadFrameOutcome::Frame(ftype, flags, payload))
        }
        ReadFrameIntoOutcome::TimedOut { mid_frame } => {
            Ok(ReadFrameOutcome::TimedOut { mid_frame })
        }
        ReadFrameIntoOutcome::Aborted { mid_frame } => {
            Ok(ReadFrameOutcome::Aborted { mid_frame })
        }
    }
}

enum HandshakeOutcome<T> {
    Ready(T),
    TimedOut,
    Aborted,
}

enum OpenedOutcome {
    Ready,
    TimedOut,
    Aborted,
}

fn connect_kwtty_retry(
    vsock: &Arc<VsockHost>,
    deadline: Option<Instant>,
    abort_flag: Option<&Arc<AtomicBool>>,
) -> Result<HandshakeOutcome<VsockStream>> {
    let connect_limit = deadline.unwrap_or_else(|| Instant::now() + Duration::from_secs(30));
    let mut backoff_ms = 1u64;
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
        let remaining = connect_limit - now;
        match vsock.connect_interruptible(TTY_PORT, remaining, abort_flag) {
            Ok(stream) => return Ok(HandshakeOutcome::Ready(stream)),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                return Ok(HandshakeOutcome::Aborted);
            }
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                if deadline.is_some() {
                    return Ok(HandshakeOutcome::TimedOut);
                }
                bail!("kwtty: timed out waiting for guest terminal server on vsock port {TTY_PORT}");
            }
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                let sleep_for = Duration::from_millis(backoff_ms)
                    .min(connect_limit.saturating_duration_since(Instant::now()));
                backoff_ms = (backoff_ms * 2).min(15);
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
    payload: &mut Vec<u8>,
    deadline: Option<Instant>,
    abort_flag: Option<&Arc<AtomicBool>>,
) -> Result<OpenedOutcome> {
    loop {
        match read_frame_into_interruptible(stream, payload, deadline, abort_flag)
            .map_err(|e| format_err!("kwtty failed reading OPENED: {e}"))?
        {
            ReadFrameIntoOutcome::Frame(FRAME_OPEN, _) => {
                if payload.len() < OPENED_SIZE {
                    bail!("kwtty short OPENED frame ({} bytes)", payload.len());
                }
                let ver = u16::from_le_bytes([payload[0], payload[1]]);
                if ver != TTY_VERSION {
                    bail!("kwtty unsupported version {ver}");
                }
                return Ok(OpenedOutcome::Ready);
            }
            ReadFrameIntoOutcome::Frame(FRAME_ERROR, _) => {
                bail!("kwtty: {}", sanitize_error_msg(payload));
            }
            ReadFrameIntoOutcome::Frame(ftype, flags) => {
                if ftype == FRAME_DATA
                    || ftype == FRAME_STDERR
                    || ftype == FRAME_EXIT
                    || (flags & 1) != 0
                {
                    bail!("kwtty unexpected frame {ftype} before OPENED");
                }
            }
            ReadFrameIntoOutcome::TimedOut { .. } => {
                return Ok(OpenedOutcome::TimedOut);
            }
            ReadFrameIntoOutcome::Aborted { .. } => {
                return Ok(OpenedOutcome::Aborted);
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

fn signal_kill_and_reset(stream: &VsockStream, rx_mid_frame: bool, tx_dirty: bool) {
    if tx_dirty {
        // A partial frame was left on the TX stream; sending FRAME_SIGNAL would be
        // misinterpreted as payload bytes, so reset the stream directly.
        stream.reset();
        return;
    }
    if let Ok(kill) = encode_frame(FRAME_SIGNAL, 1, b"KILL") {
        let deadline = Instant::now() + Duration::from_millis(150);
        let _ = stream.write_all_deadline(&kill, Some(deadline));
    }
    if rx_mid_frame {
        // The RX stream stopped mid-frame, so draining via frame parsing could
        // misinterpret arbitrary payload bytes as FRAME_EXIT.
        stream.reset();
        return;
    }
    // Wait briefly for the guest process to tear down cleanly before resetting the vsock stream.
    let grace = Instant::now() + Duration::from_millis(250);
    let mut drain_buf = Vec::new();
    while Instant::now() < grace {
        match read_frame_into_interruptible(stream, &mut drain_buf, Some(grace), None) {
            Ok(ReadFrameIntoOutcome::Frame(FRAME_EXIT, _)) => {
                stream.close();
                return;
            }
            Ok(ReadFrameIntoOutcome::Frame(_, _)) => continue,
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
    match stream.write_all_interruptible(&open_frame, Some(open_dl), opts.abort_flag.as_ref()) {
        Ok(WriteInterruptibleOutcome::Completed) => {}
        Ok(WriteInterruptibleOutcome::Interrupted { .. }) => {
            stream.reset();
            return Ok(cancelled_result(false, true));
        }
        Ok(WriteInterruptibleOutcome::TimedOut { .. }) => {
            stream.reset();
            if deadline.is_some() {
                return Ok(cancelled_result(true, false));
            }
            bail!("kwtty write OPEN timed out");
        }
        Err(e) => {
            stream.reset();
            return Err(format_err!("kwtty write OPEN failed: {e}"));
        }
    }

    let mut frame_buf = Vec::with_capacity(4096);
    match read_opened(&stream, &mut frame_buf, Some(open_dl), opts.abort_flag.as_ref()) {
        Ok(OpenedOutcome::Ready) => {}
        Ok(OpenedOutcome::TimedOut) => {
            stream.reset();
            if deadline.is_some() {
                return Ok(cancelled_result(true, false));
            }
            bail!("kwtty: timed out waiting for OPENED handshake");
        }
        Ok(OpenedOutcome::Aborted) => {
            stream.reset();
            return Ok(cancelled_result(false, true));
        }
        Err(e) => {
            stream.reset();
            return Err(e);
        }
    }

    let stop_stdin = Arc::new(AtomicBool::new(false));
    let partial_frame_sent = Arc::new(AtomicBool::new(false));
    let has_stdin = opts.stdin.as_ref().is_some_and(|b| !b.is_empty());
    let mut tx_handle = if !has_stdin {
        // Fast path (~95%+ of commands): no stdin bytes to stream — write the 4-byte
        // `FRAME_STDIN_EOF` inline without spawning & joining a dedicated OS thread.
        const STDIN_EOF_FRAME: [u8; 4] = [FRAME_STDIN_EOF, 0, 0, 0];
        match stream.write_all_interruptible(&STDIN_EOF_FRAME, deadline, opts.abort_flag.as_ref()) {
            Ok(WriteInterruptibleOutcome::Completed) => {}
            Ok(WriteInterruptibleOutcome::Interrupted { written }) => {
                signal_kill_and_reset(&stream, false, written > 0 && written < STDIN_EOF_FRAME.len());
                return Ok(cancelled_result(false, true));
            }
            Ok(WriteInterruptibleOutcome::TimedOut { written }) => {
                signal_kill_and_reset(&stream, false, written > 0 && written < STDIN_EOF_FRAME.len());
                return Ok(cancelled_result(true, false));
            }
            Err(_) => {
                // Guest may have already exited and closed stdin before reading EOF; keep draining RX.
            }
        }
        None
    } else {
        let stop_stdin_tx = Arc::clone(&stop_stdin);
        let partial_frame_tx = Arc::clone(&partial_frame_sent);
        let stdin_data = opts.stdin.clone();
        let tx_stream = stream.clone();
        Some(
            std::thread::Builder::new()
                .name("nanocell-kwtty-stdin".into())
                .spawn(move || {
                    let write_interruptible = |frame: &[u8]| -> bool {
                        match tx_stream.write_all_interruptible(
                            frame,
                            deadline,
                            Some(&stop_stdin_tx),
                        ) {
                            Ok(WriteInterruptibleOutcome::Completed) => true,
                            Ok(WriteInterruptibleOutcome::Interrupted { written })
                            | Ok(WriteInterruptibleOutcome::TimedOut { written }) => {
                                if written > 0 && written < frame.len() {
                                    partial_frame_tx.store(true, Ordering::Release);
                                }
                                false
                            }
                            Err(_) => {
                                partial_frame_tx.store(true, Ordering::Release);
                                false
                            }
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
                })?,
        )
    };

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
        match read_frame_into_interruptible(
            &stream,
            &mut frame_buf,
            deadline,
            opts.abort_flag.as_ref(),
        ) {
            Ok(ReadFrameIntoOutcome::Frame(ftype, flags)) => match ftype {
                FRAME_DATA => {
                    if !frame_buf.is_empty() {
                        if let Some(cb) = &opts.on_stdout_chunk {
                            cb(&frame_buf);
                        }
                        if opts.capture_output {
                            stdout_cap.push(&frame_buf);
                        }
                    }
                }
                FRAME_STDERR => {
                    if !frame_buf.is_empty() {
                        if let Some(cb) = &opts.on_stderr_chunk {
                            cb(&frame_buf);
                        }
                        if opts.capture_output {
                            stderr_cap.push(&frame_buf);
                        }
                    }
                }
                FRAME_OPEN => {
                    stop_stdin.store(true, Ordering::Release);
                    stream.reset();
                    loop_err = Some(format_err!(
                        "kwtty protocol error: unexpected duplicate OPENED frame"
                    ));
                    break;
                }
                FRAME_EXIT => {
                    if frame_buf.len() < 3 || frame_buf[0] > 1 {
                        stop_stdin.store(true, Ordering::Release);
                        stream.reset();
                        loop_err = Some(format_err!(
                            "kwtty protocol error: malformed EXIT frame"
                        ));
                        break;
                    }
                    match frame_buf[0] {
                        0 => exit_code = Some(i32::from(frame_buf[1])),
                        1 => signal = Some(i32::from(frame_buf[1])),
                        _ => unreachable!(),
                    }
                    break;
                }
                FRAME_ERROR => {
                    stop_stdin.store(true, Ordering::Release);
                    stream.close();
                    loop_err = Some(format_err!("kwtty: {}", sanitize_error_msg(&frame_buf)));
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
            Ok(ReadFrameIntoOutcome::TimedOut { mid_frame }) => {
                timed_out = true;
                exit_code = Some(124);
                signal = Some(9);
                stop_stdin.store(true, Ordering::Release);
                if let Some(handle) = tx_handle.take() {
                    let _ = handle.join();
                }
                signal_kill_and_reset(
                    &stream,
                    mid_frame,
                    partial_frame_sent.load(Ordering::Acquire),
                );
                break;
            }
            Ok(ReadFrameIntoOutcome::Aborted { mid_frame }) => {
                aborted = true;
                exit_code = Some(130);
                signal = Some(9);
                stop_stdin.store(true, Ordering::Release);
                if let Some(handle) = tx_handle.take() {
                    let _ = handle.join();
                }
                signal_kill_and_reset(
                    &stream,
                    mid_frame,
                    partial_frame_sent.load(Ordering::Acquire),
                );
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
    if let Some(handle) = tx_handle.take() {
        let _ = handle.join();
    }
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
        assert!(encode_open_payload("/bin/sh", &[], None, Some(""), &BTreeMap::new()).is_err());
        assert!(
            encode_open_payload("/bin/sh", &[], None, Some(&"a".repeat(65)), &BTreeMap::new())
                .is_err()
        );
        for (k, v) in [
            ("", "1"),
            ("BAD=KEY", "2"),
            ("BAD\0KEY", "3"),
            ("OK", "BAD\0VAL"),
        ] {
            let mut bad_env = BTreeMap::new();
            bad_env.insert(k.to_string(), v.to_string());
            assert!(
                encode_open_payload("/bin/sh", &[], None, None, &bad_env).is_err(),
                "expected invalid env ({k:?}, {v:?}) to fail"
            );
        }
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

    #[test]
    fn read_frame_tracks_mid_frame_and_signal_kill_respects_rx_and_tx_framing() {
        use crate::wasm_os::vsock::{
            VSOCK_GUEST_CID, VSOCK_HEADER_SIZE, VSOCK_HOST_CID, VsockHeader,
        };
        use std::sync::Mutex;

        let vsock = VsockHost::new(Arc::new(|| {}));
        vsock.driver_init(3, 65_536);

        let stream_slot = Arc::new(Mutex::new(None::<VsockStream>));
        let stream_slot_clone = Arc::clone(&stream_slot);
        vsock.listen_with_limit(TTY_PORT, 4, move |s| {
            *stream_slot_clone.lock().unwrap() = Some(s);
        });

        let req = VsockHeader {
            src_cid: VSOCK_GUEST_CID,
            dst_cid: VSOCK_HOST_CID,
            src_port: 40_001,
            dst_port: TTY_PORT,
            len: 0,
            pkt_type: 1,
            op: 1, // OP_REQUEST
            flags: 0,
            buf_alloc: 262_144,
            fwd_cnt: 0,
        };
        vsock.driver_send(&req.encode(&[]));
        let _ = vsock.driver_recv().expect("OP_RESPONSE");

        let deadline = Instant::now() + Duration::from_secs(2);
        let stream = loop {
            if let Some(s) = stream_slot.lock().unwrap().take() {
                break s;
            }
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(2));
        };

        // Timeout with zero bytes read -> mid_frame == false.
        let out = read_frame_interruptible(
            &stream,
            Some(Instant::now() + Duration::from_millis(20)),
            None,
        )
        .unwrap();
        assert!(matches!(out, ReadFrameOutcome::TimedOut { mid_frame: false }));

        // Feed partial payload (4-byte header advertising 10 bytes + 2 bytes of payload).
        let rw = VsockHeader { op: 5, ..req };
        let partial = [FRAME_DATA, 0, 10, 0, b'a', b'b'];
        vsock.driver_send(&rw.encode(&partial));
        let out = read_frame_interruptible(
            &stream,
            Some(Instant::now() + Duration::from_millis(30)),
            None,
        )
        .unwrap();
        assert!(matches!(out, ReadFrameOutcome::TimedOut { mid_frame: true }));

        // Feed a spoofed FRAME_EXIT inside the remaining payload bytes; signal_kill_and_reset
        // with rx_mid_frame=true must send FRAME_SIGNAL then immediately OP_RST (NOT OP_SHUTDOWN).
        let spoofed_exit = encode_frame(FRAME_EXIT, 0, &[0, 0]).unwrap();
        vsock.driver_send(&rw.encode(&spoofed_exit));

        signal_kill_and_reset(&stream, true, false);
        let mut saw_kill = false;
        let mut saw_rst = false;
        let mut saw_shutdown = false;
        while let Some(pkt) = vsock.driver_recv() {
            let h = VsockHeader::decode(&pkt).unwrap();
            if h.op == 5 && pkt.len() > VSOCK_HEADER_SIZE {
                let body = &pkt[VSOCK_HEADER_SIZE..];
                if body.first() == Some(&FRAME_SIGNAL) {
                    saw_kill = true;
                }
            } else if h.op == 3 {
                saw_rst = true;
            } else if h.op == 4 {
                saw_shutdown = true;
            }
        }
        assert!(saw_kill, "expected FRAME_SIGNAL when TX is clean");
        assert!(saw_rst, "expected OP_RST when RX stopped mid-frame");
        assert!(!saw_shutdown, "must not treat payload bytes as FRAME_EXIT");

        vsock.shutdown();
    }

    #[test]
    fn abort_during_blocked_stdin_does_not_deadlock_or_corrupt_framing() {
        use crate::wasm_os::vsock::{
            VSOCK_GUEST_CID, VSOCK_HEADER_SIZE, VSOCK_HOST_CID, VsockHeader,
        };

        let vsock = VsockHost::new(Arc::new(|| {}));
        vsock.driver_init(3, 65_536);

        let abort = Arc::new(AtomicBool::new(false));
        let abort_bg = Arc::clone(&abort);
        let vsock_bg = Arc::clone(&vsock);

        // Simulate guest kwtty accepting OPEN with tiny credit (just enough for OPEN + partial stdin),
        // then stalling credit while host tries to write stdin.
        let guest = std::thread::spawn(move || {
            let mut host_port = None;
            let mut seen_rw_bytes = 0usize;
            let mut saw_partial_stdin = false;
            let mut saw_kill_after_partial = false;
            let mut saw_rst = false;
            let mut opened_sent = false;
            let open_deadline = Instant::now() + Duration::from_secs(3);

            while Instant::now() < open_deadline {
                if let Some(pkt) = vsock_bg.driver_recv() {
                    let h = VsockHeader::decode(&pkt).unwrap();
                    match h.op {
                        1 => {
                            // OP_REQUEST -> send OP_RESPONSE with small credit (only 256 bytes).
                            host_port = Some(h.src_port);
                            let resp = VsockHeader {
                                src_cid: VSOCK_GUEST_CID,
                                dst_cid: VSOCK_HOST_CID,
                                src_port: TTY_PORT,
                                dst_port: h.src_port,
                                len: 0,
                                pkt_type: 1,
                                op: 2, // OP_RESPONSE
                                flags: 0,
                                buf_alloc: 256,
                                fwd_cnt: 0,
                            };
                            vsock_bg.driver_send(&resp.encode(&[]));
                        }
                        5 => {
                            let body = &pkt[VSOCK_HEADER_SIZE..];
                            seen_rw_bytes += body.len();
                            if !opened_sent && body.first() == Some(&FRAME_OPEN) {
                                opened_sent = true;
                                let mut opened = vec![0u8; OPENED_SIZE];
                                opened[0..2].copy_from_slice(&TTY_VERSION.to_le_bytes());
                                let opened_frame = encode_frame(FRAME_OPEN, 0, &opened).unwrap();
                                let rw = VsockHeader {
                                    src_cid: VSOCK_GUEST_CID,
                                    dst_cid: VSOCK_HOST_CID,
                                    src_port: TTY_PORT,
                                    dst_port: host_port.unwrap(),
                                    len: 0,
                                    pkt_type: 1,
                                    op: 5,
                                    flags: 0,
                                    buf_alloc: 256,
                                    fwd_cnt: 0,
                                };
                                vsock_bg.driver_send(&rw.encode(&opened_frame));
                            } else if opened_sent && !saw_partial_stdin && body.first() == Some(&FRAME_DATA) {
                                // Partial stdin frame has been queued and credit is now exhausted;
                                // trigger abort while the stdin thread is blocked waiting for credit.
                                saw_partial_stdin = true;
                                abort_bg.store(true, Ordering::Release);
                            } else if saw_partial_stdin && body.starts_with(&[FRAME_SIGNAL, 1, 4, 0]) {
                                saw_kill_after_partial = true;
                            }
                        }
                        3 => {
                            saw_rst = true;
                            break;
                        }
                        _ => {}
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            (seen_rw_bytes, saw_partial_stdin, saw_kill_after_partial, saw_rst)
        });

        let mut opts = KwttyExecOptions::simple("/bin/cat", Vec::<String>::new());
        opts.stdin = Some(vec![b'Z'; 4096]);
        opts.timeout_ms = None;
        opts.abort_flag = Some(abort);

        let started = Instant::now();
        let res = exec_subprocess(&vsock, &opts).unwrap();
        let (seen_rw_bytes, saw_partial_stdin, saw_kill_after_partial, saw_rst) =
            guest.join().unwrap();

        assert!(res.aborted);
        assert_eq!(res.exit_code, Some(130));
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "abort during stalled stdin must not deadlock"
        );
        assert!(seen_rw_bytes > 0);
        assert!(saw_partial_stdin, "expected partial stdin frame before abort");
        assert!(
            !saw_kill_after_partial,
            "must not inject FRAME_SIGNAL after a partial stdin frame"
        );
        assert!(saw_rst, "expected OP_RST on dirty TX abort");

        vsock.shutdown();
    }

    fn run_mock_kwtty_guest(
        vsock: &Arc<VsockHost>,
        post_open_frames: Vec<Vec<u8>>,
        send_opened: bool,
    ) -> std::thread::JoinHandle<(bool, bool, bool)> {
        use crate::wasm_os::vsock::{
            VSOCK_GUEST_CID, VSOCK_HEADER_SIZE, VSOCK_HOST_CID, VsockHeader,
        };
        let vsock_bg = Arc::clone(vsock);
        std::thread::spawn(move || {
            let mut host_port = None;
            let mut saw_signal = false;
            let mut saw_rst = false;
            let mut saw_shutdown = false;
            let mut sent_reply = false;
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if let Some(pkt) = vsock_bg.driver_recv() {
                    let h = VsockHeader::decode(&pkt).unwrap();
                    match h.op {
                        1 => {
                            host_port = Some(h.src_port);
                            let resp = VsockHeader {
                                src_cid: VSOCK_GUEST_CID,
                                dst_cid: VSOCK_HOST_CID,
                                src_port: TTY_PORT,
                                dst_port: h.src_port,
                                len: 0,
                                pkt_type: 1,
                                op: 2,
                                flags: 0,
                                buf_alloc: 262_144,
                                fwd_cnt: 0,
                            };
                            vsock_bg.driver_send(&resp.encode(&[]));
                        }
                        5 => {
                            let body = &pkt[VSOCK_HEADER_SIZE..];
                            if body.first() == Some(&FRAME_SIGNAL) {
                                saw_signal = true;
                            }
                            if !sent_reply && body.first() == Some(&FRAME_OPEN) {
                                sent_reply = true;
                                let rw = VsockHeader {
                                    src_cid: VSOCK_GUEST_CID,
                                    dst_cid: VSOCK_HOST_CID,
                                    src_port: TTY_PORT,
                                    dst_port: host_port.unwrap(),
                                    len: 0,
                                    pkt_type: 1,
                                    op: 5,
                                    flags: 0,
                                    buf_alloc: 262_144,
                                    fwd_cnt: 0,
                                };
                                if send_opened {
                                    let mut opened = vec![0u8; OPENED_SIZE];
                                    opened[0..2].copy_from_slice(&TTY_VERSION.to_le_bytes());
                                    let f = encode_frame(FRAME_OPEN, 0, &opened).unwrap();
                                    vsock_bg.driver_send(&rw.encode(&f));
                                }
                                for frame in &post_open_frames {
                                    vsock_bg.driver_send(&rw.encode(frame));
                                }
                            }
                        }
                        3 => {
                            saw_rst = true;
                            break;
                        }
                        4 => {
                            saw_shutdown = true;
                            break;
                        }
                        _ => {}
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            (saw_signal, saw_rst, saw_shutdown)
        })
    }

    #[test]
    fn rejects_malformed_exit_duplicate_open_and_early_stderr() {
        // 1. Malformed EXIT (short payload & invalid kind > 1) -> error + OP_RST.
        for bad_exit in [vec![0u8, 0], vec![2u8, 0, 0]] {
            let vsock = VsockHost::new(Arc::new(|| {}));
            vsock.driver_init(3, 65_536);
            let frame = encode_frame(FRAME_EXIT, 0, &bad_exit).unwrap();
            let guest = run_mock_kwtty_guest(&vsock, vec![frame], true);
            let opts = KwttyExecOptions::simple("/bin/true", Vec::<String>::new());
            let err = exec_subprocess(&vsock, &opts).unwrap_err();
            let (_, saw_rst, _) = guest.join().unwrap();
            assert!(
                err.to_string().contains("malformed EXIT frame"),
                "unexpected error: {err}"
            );
            assert!(saw_rst, "expected OP_RST on malformed EXIT");
            vsock.shutdown();
        }

        // 2. Duplicate FRAME_OPEN after OPENED -> error + OP_RST.
        {
            let vsock = VsockHost::new(Arc::new(|| {}));
            vsock.driver_init(3, 65_536);
            let mut dup = vec![0u8; OPENED_SIZE];
            dup[0..2].copy_from_slice(&TTY_VERSION.to_le_bytes());
            let frame = encode_frame(FRAME_OPEN, 0, &dup).unwrap();
            let guest = run_mock_kwtty_guest(&vsock, vec![frame], true);
            let opts = KwttyExecOptions::simple("/bin/true", Vec::<String>::new());
            let err = exec_subprocess(&vsock, &opts).unwrap_err();
            let (_, saw_rst, _) = guest.join().unwrap();
            assert!(
                err.to_string().contains("duplicate OPENED frame"),
                "unexpected error: {err}"
            );
            assert!(saw_rst, "expected OP_RST on duplicate OPENED");
            vsock.shutdown();
        }

        // 3. Early FRAME_STDERR before OPENED -> error + OP_RST.
        {
            let vsock = VsockHost::new(Arc::new(|| {}));
            vsock.driver_init(3, 65_536);
            let frame = encode_frame(FRAME_STDERR, 0, b"early").unwrap();
            let guest = run_mock_kwtty_guest(&vsock, vec![frame], false);
            let opts = KwttyExecOptions::simple("/bin/true", Vec::<String>::new());
            let err = exec_subprocess(&vsock, &opts).unwrap_err();
            let (_, saw_rst, _) = guest.join().unwrap();
            assert!(
                err.to_string().contains("unexpected frame 8 before OPENED"),
                "unexpected error: {err}"
            );
            assert!(saw_rst, "expected OP_RST on early STDERR");
            vsock.shutdown();
        }

        // 4. FRAME_ERROR after OPENED closes gracefully (OP_SHUTDOWN, not OP_RST).
        {
            let vsock = VsockHost::new(Arc::new(|| {}));
            vsock.driver_init(3, 65_536);
            let frame = encode_frame(FRAME_ERROR, 0, b"boom").unwrap();
            let guest = run_mock_kwtty_guest(&vsock, vec![frame], true);
            let opts = KwttyExecOptions::simple("/bin/true", Vec::<String>::new());
            let err = exec_subprocess(&vsock, &opts).unwrap_err();
            let (_, saw_rst, saw_shutdown) = guest.join().unwrap();
            assert!(err.to_string().contains("boom"), "unexpected error: {err}");
            assert!(saw_shutdown, "expected graceful OP_SHUTDOWN on post-OPENED FRAME_ERROR");
            assert!(!saw_rst, "must not reset on post-OPENED FRAME_ERROR");
            vsock.shutdown();
        }
    }

    #[test]
    fn invalid_env_and_user_rejected_before_connect() {
        let vsock = VsockHost::new(Arc::new(|| {}));
        vsock.driver_init(3, 65_536);

        let mut opts_env = KwttyExecOptions::simple("/bin/true", Vec::<String>::new());
        opts_env.env.insert("BAD=NAME".to_string(), "1".to_string());
        assert!(exec_subprocess(&vsock, &opts_env).is_err());
        assert!(
            vsock.driver_recv().is_none(),
            "invalid env must fail before dialing vsock"
        );

        let mut opts_user = KwttyExecOptions::simple("/bin/true", Vec::<String>::new());
        opts_user.user = Some(String::new());
        assert!(exec_subprocess(&vsock, &opts_user).is_err());
        assert!(
            vsock.driver_recv().is_none(),
            "empty user must fail before dialing vsock"
        );

        vsock.shutdown();
    }

    #[test]
    fn read_opened_abort_resets_without_sending_frame_signal() {
        let vsock = VsockHost::new(Arc::new(|| {}));
        vsock.driver_init(3, 65_536);

        // Guest accepts connect and receives OPEN, but never sends OPENED.
        let guest = run_mock_kwtty_guest(&vsock, Vec::new(), false);

        let abort = Arc::new(AtomicBool::new(false));
        let abort_bg = Arc::clone(&abort);
        let trigger = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            abort_bg.store(true, Ordering::Release);
        });

        let mut opts = KwttyExecOptions::simple("/bin/true", Vec::<String>::new());
        opts.timeout_ms = Some(5_000);
        opts.abort_flag = Some(abort);

        let res = exec_subprocess(&vsock, &opts).unwrap();
        trigger.join().unwrap();
        let (saw_signal, saw_rst, _) = guest.join().unwrap();

        assert!(res.aborted);
        assert_eq!(res.exit_code, Some(130));
        assert!(saw_rst, "expected OP_RST on pre-OPENED abort");
        assert!(
            !saw_signal,
            "must NOT send FRAME_SIGNAL before session is OPENED"
        );

        vsock.shutdown();
    }
}
