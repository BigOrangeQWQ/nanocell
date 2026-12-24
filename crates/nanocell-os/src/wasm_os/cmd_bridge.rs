//! Host-command bridge speaking `unkernel`'s `kwbox cmd` binary protocol over virtio-vsock
//! port `1020`, forwarding guest invocations of registered host commands to Nanocell's
//! [`HostCommandHandler`].

use std::collections::BTreeSet;
use std::io;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use nanocell_engine::{HostCommandHandler, HostCommandRequest};
use wasmtime::{Result, bail};

use crate::wasm_os::kwtty::{KwttyExecOptions, encode_frame, exec_subprocess};
use crate::wasm_os::sync_util::{lock_or_recover, read_or_recover, write_or_recover};
use crate::wasm_os::vsock::{VsockHost, VsockStream};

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
const MAX_CMD_CONNS: usize = 16;

/// Commands that must NEVER be shadowed inside the Linux guest by host-command shims.
const EXCLUDED_GUEST_COMMANDS: &[&str] = &["kwcmd", "kwbox", "node", "qjs", "python", "python3"];

/// Callback invoked after a host command finishes so the VM can flush guest 9P caches if
/// the host command mutated the shared VFS.
pub(crate) type PostCommandHook = Arc<dyn Fn() + Send + Sync>;

/// Host-side `kwbox cmd` server listening on vsock port `1020`.
pub(crate) struct CmdBridgeServer {
    handler: RwLock<Option<HostCommandHandler>>,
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

    /// Synchronize guest shims under `/usr/bin/kwbox cmd sync <names...>` whenever the
    /// allowed command set changes.
    pub(crate) fn sync_commands(
        &self,
        vsock: &Arc<VsockHost>,
        commands: &[String],
        timeout_ms: u64,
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

        let res = exec_subprocess(vsock, &opts)?;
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
        let mut start_payload: Option<Vec<u8>> = None;

        let handshake_dl = Some(Instant::now() + Duration::from_secs(10));
        loop {
            let Ok((ftype, flags, payload)) = read_cmd_frame(&stream, handshake_dl) else {
                stream.reset();
                return;
            };
            match ftype {
                CMD_ARG => {
                    argv.push(String::from_utf8_lossy(&payload).into_owned());
                }
                CMD_ENV => {
                    let kv = String::from_utf8_lossy(&payload);
                    if let Some((k, v)) = kv.split_once('=')
                        && !k.is_empty()
                    {
                        env.push((k.to_string(), v.to_string()));
                    }
                }
                CMD_START => {
                    start_payload = Some(payload);
                    break;
                }
                _ if (flags & 1) != 0 => break,
                _ => {}
            }
        }

        let Some(start) = start_payload.filter(|p| p.len() >= START_HEADER_LEN) else {
            stream.reset();
            return;
        };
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

        // Pull all guest stdin chunks via CMD_STDIN requests until CMD_EOF.
        let mut stdin_bytes = Vec::new();
        let stdin_dl = Some(Instant::now() + Duration::from_secs(30));
        loop {
            let Ok(req_frame) = encode_frame(CMD_STDIN, 0, &[]) else {
                break;
            };
            if stream.write_all_deadline(&req_frame, stdin_dl).is_err() {
                stream.reset();
                return;
            }
            match read_cmd_frame(&stream, stdin_dl) {
                Ok((CMD_EOF, _, _)) => break,
                Ok((CMD_DATA, _, chunk)) => {
                    let room = MAX_CMD_STDIN_BYTES.saturating_sub(stdin_bytes.len());
                    if room > 0 {
                        stdin_bytes.extend_from_slice(&chunk[..chunk.len().min(room)]);
                    }
                }
                Ok(_) => continue,
                Err(_) => break,
            }
        }

        let req = HostCommandRequest {
            command: name.clone(),
            args: argv.into_iter().skip(1).collect(),
            env,
            cwd,
            stdin: stdin_bytes,
        };

        let response = self.runtime_handle.block_on(handler(req));
        (self.on_after_cmd)();

        let write_dl = Some(Instant::now() + Duration::from_secs(30));
        match response {
            Some(res) => {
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
            None => {
                send_error_and_close(&stream, &format!("{name}: command not found"));
            }
        }
    }
}

pub(crate) fn is_valid_bridge_command(name: &str) -> bool {
    if name.is_empty() || name.len() > 64 || EXCLUDED_GUEST_COMMANDS.contains(&name) {
        return false;
    }
    let bytes = name.as_bytes();
    let first_ok = bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_' || bytes[0] == b'+';
    let rest_ok = bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'));
    first_ok && rest_ok
}

fn read_cmd_frame(stream: &VsockStream, deadline: Option<Instant>) -> io::Result<(u8, u8, Vec<u8>)> {
    let mut hdr = [0u8; 4];
    stream.read_exact_deadline(&mut hdr, deadline)?;
    let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
    let mut payload = vec![0u8; len];
    if len > 0 {
        stream.read_exact_deadline(&mut payload, deadline)?;
    }
    Ok((hdr[0], hdr[1], payload))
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
        assert!(!is_valid_bridge_command("python"));
        assert!(!is_valid_bridge_command("python3"));
        assert!(!is_valid_bridge_command("../escape"));
        assert!(!is_valid_bridge_command("-flag"));
    }
}
