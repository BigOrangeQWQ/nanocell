// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Nanocell Labs

//! Paravirt bare-metal crypto & compression offload engine (`/dev/kwaccel`).
//!
//! Implements the synchronous, non-suspending, SMP-safe host side of
//! `unkernel.wasm_driver_accel_op(desc_ptr: i64) -> i32`:
//!
//! - **SHA-256 / SHA-512** (one-shot and streaming) via hardware-accelerated `sha2`.
//! - **AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305** stateless AEAD seal/open via `ring::aead`.
//! - **Streaming & one-shot compression**:
//!   - **Zstd** (one-shot + streaming via `zstd::zstd_safe`, enforcing an 8 MiB max window cap).
//!   - **Zlib / Gzip / Raw Deflate** (one-shot + streaming `windowBits` via `flate2`).
//!   - **LZ4** (one-shot block + streaming LZ4 Frame via `lz4_flex`).
//! - **Asymmetric crypto offload**:
//!   - **X25519** RFC 7748 key agreement via `x25519-dalek`.
//!   - **Ed25519** verify & sign, **ECDSA P-256** verify, and **RSA** PKCS#1/PSS verify via `ring`.
//! - **Strict guest-memory bounds checks** on every descriptor and scatter-gather segment,
//!   resource caps (256 hash handles/VM, 64 streaming compression handles/VM, 16 MiB/op,
//!   64 KiB AAD), and **snapshot-safe** epoch invalidation (`-ESTALE` on pre-restore handles).

use std::collections::HashMap;
use std::ops::Range;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256, Sha512};

use crate::wasm_os::sync_util::lock_or_recover;

mod codec;
mod crypto;
#[cfg(test)]
mod tests;

use codec::{lz4_codec, zlib_stream, zstd_codec};
use crypto::{AeadAlg, aead_open_in_place, aead_seal_in_place};

// ---------------------------------------------------------------------------
// Locked ABI v1 constants (shared with drivers/misc/kwaccel.c & guest shims)
// ---------------------------------------------------------------------------

pub(crate) const KWACCEL_ABI_VERSION: u32 = 1;
pub(crate) const KWACCEL_MAX_HANDLES: usize = 256;
pub(crate) const KWACCEL_MAX_STREAM_HANDLES: usize = 64;
pub(crate) const KWACCEL_MAX_OP_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const KWACCEL_MAX_AAD_BYTES: usize = 64 * 1024;
pub(crate) const KWACCEL_MAX_SG: usize = 4097;
pub(crate) const KWACCEL_MAX_ZSTD_WINDOW_LOG: u32 = 23; // 8 MiB

// Streaming status flags packed into upper 32 bits of `desc.out_caps`
// (lower 32 bits carry exact `in_consumed`).
pub(crate) const KWACCEL_STREAM_EOF: u32 = 1 << 0;
pub(crate) const KWACCEL_STREAM_MORE_OUT: u32 = 1 << 1;

pub(crate) const KWACCEL_SG_SIZE: usize = 16;
pub(crate) const KWACCEL_DESC_SIZE: usize = 112;

// Opcodes
pub(crate) const KWACCEL_OP_QUERY: u32 = 0x00;
pub(crate) const KWACCEL_OP_SHA256_ONESHOT: u32 = 0x10;
pub(crate) const KWACCEL_OP_SHA256_INIT: u32 = 0x11;
pub(crate) const KWACCEL_OP_SHA256_UPDATE: u32 = 0x12;
pub(crate) const KWACCEL_OP_SHA256_FINAL: u32 = 0x13;
pub(crate) const KWACCEL_OP_SHA512_ONESHOT: u32 = 0x18;
pub(crate) const KWACCEL_OP_SHA512_INIT: u32 = 0x19;
pub(crate) const KWACCEL_OP_SHA512_UPDATE: u32 = 0x1A;
pub(crate) const KWACCEL_OP_SHA512_FINAL: u32 = 0x1B;
pub(crate) const KWACCEL_OP_HANDLE_FREE: u32 = 0x1F;
pub(crate) const KWACCEL_OP_AES_128_GCM_SEAL: u32 = 0x20;
pub(crate) const KWACCEL_OP_AES_128_GCM_OPEN: u32 = 0x21;
pub(crate) const KWACCEL_OP_AES_256_GCM_SEAL: u32 = 0x22;
pub(crate) const KWACCEL_OP_AES_256_GCM_OPEN: u32 = 0x23;
pub(crate) const KWACCEL_OP_CHACHA20_POLY1305_SEAL: u32 = 0x24;
pub(crate) const KWACCEL_OP_CHACHA20_POLY1305_OPEN: u32 = 0x25;
pub(crate) const KWACCEL_OP_ZSTD_COMPRESS: u32 = 0x30;
pub(crate) const KWACCEL_OP_ZSTD_DECOMPRESS: u32 = 0x31;
pub(crate) const KWACCEL_OP_ZLIB_COMPRESS: u32 = 0x32;
pub(crate) const KWACCEL_OP_ZLIB_DECOMPRESS: u32 = 0x33;
pub(crate) const KWACCEL_OP_LZ4_COMPRESS: u32 = 0x34;
pub(crate) const KWACCEL_OP_LZ4_DECOMPRESS: u32 = 0x35;

// Shared-memory io_ring control opcodes (KW_HOST_EXT_ABI.h)
pub(crate) const KWACCEL_OP_IORING_REGISTER: u32 = 0x40;
pub(crate) const KWACCEL_OP_IORING_KICK: u32 = 0x41;
pub(crate) const KWACCEL_OP_IORING_UNREGISTER: u32 = 0x42;

// ELF Build-ID execve / mmap(PROT_EXEC) notification opcodes (KW_HOST_EXT_ABI.h)
pub(crate) const KWACCEL_OP_ELF_MAP_NOTIFY: u32 = 0x50;
pub(crate) const KWACCEL_OP_ELF_UNMAP_NOTIFY: u32 = 0x51;

// Zero-double-cache DAX RO control opcodes (KW_HOST_EXT_ABI.h)
pub(crate) const KWACCEL_OP_DAX_INFO: u32 = 0x60;
pub(crate) const KWACCEL_OP_DAX_BIND_BLK: u32 = 0x61;
pub(crate) const KWACCEL_OP_DAX_MAP: u32 = 0x62;
pub(crate) const KWACCEL_OP_DAX_UNMAP: u32 = 0x63;

// Streaming compression opcodes (0x70..0x7F; zero collision with host_ext 0x40..0x6F)
pub(crate) const KWACCEL_OP_ZSTD_COMP_INIT: u32 = 0x70;
pub(crate) const KWACCEL_OP_ZSTD_DECOMP_INIT: u32 = 0x71;
pub(crate) const KWACCEL_OP_ZSTD_STREAM_UPDATE: u32 = 0x72;
pub(crate) const KWACCEL_OP_ZSTD_STREAM_FINISH: u32 = 0x73;
pub(crate) const KWACCEL_OP_ZLIB_DEFLATE_INIT: u32 = 0x74;
pub(crate) const KWACCEL_OP_ZLIB_INFLATE_INIT: u32 = 0x75;
pub(crate) const KWACCEL_OP_ZLIB_STREAM_UPDATE: u32 = 0x76;
pub(crate) const KWACCEL_OP_ZLIB_STREAM_FINISH: u32 = 0x77;
pub(crate) const KWACCEL_OP_LZ4F_COMP_INIT: u32 = 0x78;
pub(crate) const KWACCEL_OP_LZ4F_DECOMP_INIT: u32 = 0x79;
pub(crate) const KWACCEL_OP_LZ4F_STREAM_UPDATE: u32 = 0x7A;
pub(crate) const KWACCEL_OP_LZ4F_STREAM_FINISH: u32 = 0x7B;
pub(crate) const KWACCEL_OP_STREAM_FREE: u32 = 0x7F;

// Asymmetric crypto opcodes (0x80..0x8F)
pub(crate) const KWACCEL_OP_ED25519_VERIFY: u32 = 0x80;
pub(crate) const KWACCEL_OP_ED25519_SIGN: u32 = 0x81;
pub(crate) const KWACCEL_OP_X25519: u32 = 0x82;
pub(crate) const KWACCEL_OP_ECDSA_P256_VERIFY: u32 = 0x83;
pub(crate) const KWACCEL_OP_RSA_VERIFY: u32 = 0x84;

// Capability bits returned in `desc.out_caps` by `KWACCEL_OP_QUERY`
pub(crate) const KWACCEL_CAP_SHA256: u64 = 1 << 0;
pub(crate) const KWACCEL_CAP_SHA512: u64 = 1 << 1;
pub(crate) const KWACCEL_CAP_AES_128_GCM: u64 = 1 << 2;
pub(crate) const KWACCEL_CAP_AES_256_GCM: u64 = 1 << 3;
pub(crate) const KWACCEL_CAP_CHACHA20_POLY1305: u64 = 1 << 4;
pub(crate) const KWACCEL_CAP_ZSTD: u64 = 1 << 5;
pub(crate) const KWACCEL_CAP_ZLIB: u64 = 1 << 6;
pub(crate) const KWACCEL_CAP_LZ4: u64 = 1 << 7;
pub(crate) const KWACCEL_CAP_ZSTD_STREAM: u64 = 1 << 8;
pub(crate) const KWACCEL_CAP_ZLIB_STREAM: u64 = 1 << 9;
pub(crate) const KWACCEL_CAP_LZ4_STREAM: u64 = 1 << 10;
pub(crate) const KWACCEL_CAP_ED25519: u64 = 1 << 11;
pub(crate) const KWACCEL_CAP_X25519: u64 = 1 << 12;
pub(crate) const KWACCEL_CAP_ECDSA_P256: u64 = 1 << 13;
pub(crate) const KWACCEL_CAP_RSA_VERIFY: u64 = 1 << 14;
pub(crate) const KWACCEL_CAP_IO_RING: u64 = 1 << 16;
pub(crate) const KWACCEL_CAP_ELF_BUILDID: u64 = 1 << 17;
pub(crate) const KWACCEL_CAP_DAX_RO: u64 = 1 << 18;

// Optional per-driver feature bits (KW_HOST_EXT_ABI.h)
pub(crate) const KWBLK_F_DAX_RO: u32 = 1 << 6;
pub(crate) const KWBLK_F_IO_RING: u32 = 1 << 7;
pub(crate) const KWVSOCK_F_IO_RING: u32 = 1 << 1;

// Standard io_ring ring_id conventions (KW_HOST_EXT_ABI.h)
pub(crate) const KW_IO_RING_ID_BLOCK: u32 = 0;
pub(crate) const KW_IO_RING_ID_NET: u32 = 1;
pub(crate) const KW_IO_RING_ID_VSOCK: u32 = 2;
pub(crate) const KW_IO_RING_ID_SMP_BASE: u32 = 16;

// ELF Build-ID notification ABI constants (128-byte struct kw_elf_notify_event)
pub(crate) const KW_ELF_NOTIFY_MAGIC: u32 = 0x4B57_454C; // "KWEL"
pub(crate) const KW_ELF_NOTIFY_VERSION: u32 = 1;
pub(crate) const KW_ELF_BUILD_ID_MAX: usize = 64;
pub(crate) const KW_ELF_NOTIFY_EVENT_SIZE: usize = 128;

pub(crate) const KW_ELF_EV_EXEC_MAP: u32 = 1;
pub(crate) const KW_ELF_EV_MMAP_EXEC: u32 = 2;
pub(crate) const KW_ELF_EV_UNMAP_OR_SMC: u32 = 3;
pub(crate) const KW_ELF_EV_MM_EXIT: u32 = 4;

pub(crate) const KW_ELF_NOTIFY_F_PIE: u8 = 1 << 0;
pub(crate) const KW_ELF_NOTIFY_F_HAS_BUILD_ID: u8 = 1 << 1;
pub(crate) const KW_ELF_NOTIFY_F_MAIN_EXE: u8 = 1 << 2;

// Zero-double-cache DAX RO ABI constants (32-byte struct kwdax_info)
pub(crate) const KWDAX_INFO_SIZE: usize = 32;
pub(crate) const KWDAX_SLOT_AUTO: u32 = 0xFFFF_FFFF;
pub(crate) const KWDAX_F_ZERO_COPY: u32 = 1 << 0;
pub(crate) const KWDAX_F_DIRECT_FLAT: u32 = 1 << 1;

// Linux errno values (returned negated)
const EIO: i32 = 5;
const E2BIG: i32 = 7;
const EBADF: i32 = 9;
const EFAULT: i32 = 14;
const EINVAL: i32 = 22;
const EMFILE: i32 = 24;
const ENOSPC: i32 = 28;
const EBADMSG: i32 = 74;
const EOPNOTSUPP: i32 = 95;
const ESTALE: i32 = 116;

const STREAM_CHUNK_BYTES: usize = 64 * 1024;
const INLINE_SG_CAP: usize = 16;

// ---------------------------------------------------------------------------
// Wire-exact host-extension payloads (mirroring KW_HOST_EXT_ABI.h)
// ---------------------------------------------------------------------------

/// Exact 128-byte wire mirror of `struct kw_elf_notify_event` (`KW_HOST_EXT_ABI.h`).
#[repr(C)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KwElfNotifyEvent {
    pub magic: u32,
    pub version: u32,
    pub event_kind: u32,
    pub elf_type: u16,
    pub build_id_len: u8,
    pub flags: u8,
    pub mm_pgd: u64,
    pub load_bias: u64,
    pub text_start: u64,
    pub text_len: u64,
    pub file_offset: u64,
    pub pid: u32,
    pub _reserved: u32,
    pub build_id: [u8; KW_ELF_BUILD_ID_MAX],
}

impl KwElfNotifyEvent {
    pub(crate) fn decode(raw: &[u8; KW_ELF_NOTIFY_EVENT_SIZE]) -> Result<Self, i32> {
        let u16_at = |off: usize| u16::from_le_bytes([raw[off], raw[off + 1]]);
        let u32_at = |off: usize| {
            u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]])
        };
        let u64_at = |off: usize| {
            u64::from_le_bytes([
                raw[off],
                raw[off + 1],
                raw[off + 2],
                raw[off + 3],
                raw[off + 4],
                raw[off + 5],
                raw[off + 6],
                raw[off + 7],
            ])
        };

        let magic = u32_at(0);
        let version = u32_at(4);
        let event_kind = u32_at(8);
        let elf_type = u16_at(12);
        let build_id_len = raw[14];
        let flags = raw[15];
        let reserved = u32_at(60);

        if magic != KW_ELF_NOTIFY_MAGIC
            || version != KW_ELF_NOTIFY_VERSION
            || usize::from(build_id_len) > KW_ELF_BUILD_ID_MAX
            || reserved != 0
        {
            return Err(-EINVAL);
        }

        let mut build_id = [0u8; KW_ELF_BUILD_ID_MAX];
        build_id.copy_from_slice(&raw[64..128]);

        Ok(Self {
            magic,
            version,
            event_kind,
            elf_type,
            build_id_len,
            flags,
            mm_pgd: u64_at(16),
            load_bias: u64_at(24),
            text_start: u64_at(32),
            text_len: u64_at(40),
            file_offset: u64_at(48),
            pid: u32_at(56),
            _reserved: reserved,
            build_id,
        })
    }

    #[cfg(test)]
    pub(crate) fn encode(&self) -> [u8; KW_ELF_NOTIFY_EVENT_SIZE] {
        let mut raw = [0u8; KW_ELF_NOTIFY_EVENT_SIZE];
        raw[0..4].copy_from_slice(&self.magic.to_le_bytes());
        raw[4..8].copy_from_slice(&self.version.to_le_bytes());
        raw[8..12].copy_from_slice(&self.event_kind.to_le_bytes());
        raw[12..14].copy_from_slice(&self.elf_type.to_le_bytes());
        raw[14] = self.build_id_len;
        raw[15] = self.flags;
        raw[16..24].copy_from_slice(&self.mm_pgd.to_le_bytes());
        raw[24..32].copy_from_slice(&self.load_bias.to_le_bytes());
        raw[32..40].copy_from_slice(&self.text_start.to_le_bytes());
        raw[40..48].copy_from_slice(&self.text_len.to_le_bytes());
        raw[48..56].copy_from_slice(&self.file_offset.to_le_bytes());
        raw[56..60].copy_from_slice(&self.pid.to_le_bytes());
        raw[60..64].copy_from_slice(&self._reserved.to_le_bytes());
        raw[64..128].copy_from_slice(&self.build_id);
        raw
    }

    /// Format the raw `NT_GNU_BUILD_ID` bytes as lowercase hex when `HAS_BUILD_ID` is set.
    pub(crate) fn build_id_hex(&self) -> Option<String> {
        if (self.flags & KW_ELF_NOTIFY_F_HAS_BUILD_ID) == 0 || self.build_id_len == 0 {
            return None;
        }
        let n = usize::from(self.build_id_len).min(KW_ELF_BUILD_ID_MAX);
        let mut hex = String::with_capacity(n * 2);
        for &b in &self.build_id[..n] {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        Some(hex)
    }
}

/// Exact 32-byte wire mirror of `struct kwdax_info` (`KW_HOST_EXT_ABI.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct KwDaxInfo {
    pub base_addr: u64,
    pub aperture_bytes: u64,
    pub slot_bytes: u32,
    pub page_size: u32,
    pub flags: u32,
    pub reserved: u32,
}

impl KwDaxInfo {
    pub(crate) fn encode(&self) -> [u8; KWDAX_INFO_SIZE] {
        let mut raw = [0u8; KWDAX_INFO_SIZE];
        raw[0..8].copy_from_slice(&self.base_addr.to_le_bytes());
        raw[8..16].copy_from_slice(&self.aperture_bytes.to_le_bytes());
        raw[16..20].copy_from_slice(&self.slot_bytes.to_le_bytes());
        raw[20..24].copy_from_slice(&self.page_size.to_le_bytes());
        raw[24..28].copy_from_slice(&self.flags.to_le_bytes());
        raw[28..32].copy_from_slice(&self.reserved.to_le_bytes());
        raw
    }

    #[cfg(test)]
    pub(crate) fn decode(raw: &[u8; KWDAX_INFO_SIZE]) -> Self {
        let u32_at = |off: usize| u32::from_le_bytes(raw[off..off + 4].try_into().unwrap());
        let u64_at = |off: usize| u64::from_le_bytes(raw[off..off + 8].try_into().unwrap());
        Self {
            base_addr: u64_at(0),
            aperture_bytes: u64_at(8),
            slot_bytes: u32_at(16),
            page_size: u32_at(20),
            flags: u32_at(24),
            reserved: u32_at(28),
        }
    }
}

// Compile-time ABI size and field-offset assertions (exact parity with KW_HOST_EXT_ABI.h).
const _: () = {
    use std::mem::{offset_of, size_of};

    assert!(size_of::<KwElfNotifyEvent>() == KW_ELF_NOTIFY_EVENT_SIZE);
    assert!(offset_of!(KwElfNotifyEvent, magic) == 0);
    assert!(offset_of!(KwElfNotifyEvent, version) == 4);
    assert!(offset_of!(KwElfNotifyEvent, event_kind) == 8);
    assert!(offset_of!(KwElfNotifyEvent, elf_type) == 12);
    assert!(offset_of!(KwElfNotifyEvent, build_id_len) == 14);
    assert!(offset_of!(KwElfNotifyEvent, flags) == 15);
    assert!(offset_of!(KwElfNotifyEvent, mm_pgd) == 16);
    assert!(offset_of!(KwElfNotifyEvent, load_bias) == 24);
    assert!(offset_of!(KwElfNotifyEvent, text_start) == 32);
    assert!(offset_of!(KwElfNotifyEvent, text_len) == 40);
    assert!(offset_of!(KwElfNotifyEvent, file_offset) == 48);
    assert!(offset_of!(KwElfNotifyEvent, pid) == 56);
    assert!(offset_of!(KwElfNotifyEvent, _reserved) == 60);
    assert!(offset_of!(KwElfNotifyEvent, build_id) == 64);

    assert!(size_of::<KwDaxInfo>() == KWDAX_INFO_SIZE);
    assert!(offset_of!(KwDaxInfo, base_addr) == 0);
    assert!(offset_of!(KwDaxInfo, aperture_bytes) == 8);
    assert!(offset_of!(KwDaxInfo, slot_bytes) == 16);
    assert!(offset_of!(KwDaxInfo, page_size) == 20);
    assert!(offset_of!(KwDaxInfo, flags) == 24);
    assert!(offset_of!(KwDaxInfo, reserved) == 28);
};

/// Zero-new-import control-plane extension callbacks multiplexed over
/// `unkernel.wasm_driver_accel_op` (`KWACCEL_CAP_IO_RING | KWACCEL_CAP_ELF_BUILDID |
/// KWACCEL_CAP_DAX_RO`).
pub(crate) trait HostExtHandler {
    fn ext_capabilities(&self) -> u64 {
        0
    }

    fn io_ring_register(
        &self,
        _ring_id: u32,
        _ring_phys: u64,
        _ring_bytes: u32,
        _features: u32,
    ) -> Result<(), i32> {
        Err(-EOPNOTSUPP)
    }

    fn io_ring_kick(&self, _ring_id: u32, _flags: u32) -> Result<u32, i32> {
        Err(-EOPNOTSUPP)
    }

    fn io_ring_unregister(&self, _ring_id: u32) -> Result<(), i32> {
        Err(-EOPNOTSUPP)
    }

    fn on_elf_map_notify(&self, _ev: &KwElfNotifyEvent) -> Result<(), i32> {
        Err(-EOPNOTSUPP)
    }

    fn on_elf_unmap_notify(&self, _ev: &KwElfNotifyEvent) -> Result<(), i32> {
        Err(-EOPNOTSUPP)
    }

    fn dax_info(&self) -> Result<KwDaxInfo, i32> {
        Err(-EOPNOTSUPP)
    }

    /// Returns `(fd_id, direct_base_or_0)`.
    fn dax_bind_blk(&self, _blk_dev: u32) -> Result<(u32, u64), i32> {
        Err(-EOPNOTSUPP)
    }

    /// Returns `(slot_idx, linear_addr)`.
    fn dax_map(
        &self,
        _fd_id: u32,
        _slot: u32,
        _file_off: u64,
        _len: u32,
    ) -> Result<(u32, u64), i32> {
        Err(-EOPNOTSUPP)
    }

    fn dax_unmap(&self, _slot: u32) -> Result<(), i32> {
        Err(-EOPNOTSUPP)
    }
}

struct NoopHostExt;
impl HostExtHandler for NoopHostExt {}

// ---------------------------------------------------------------------------
// Guest memory abstraction (allows zero-overhead binding in vm.rs + unit tests)
// ---------------------------------------------------------------------------

/// Read/write view over guest linear `memory 0`.
pub(crate) trait GuestMem {
    fn mem_len(&self) -> usize;
    fn mem_read(&self, addr: usize, dst: &mut [u8]);
    fn mem_write(&self, addr: usize, src: &[u8]);
}

#[derive(Clone, Copy, Debug)]
struct KwaccelDesc {
    abi_version: u32,
    opcode: u32,
    flags: u32,
    handle: u32,
    in_sg_addr: u64,
    in_sg_count: u32,
    in_len: u32,
    out_sg_addr: u64,
    out_sg_count: u32,
    out_cap: u32,
    key_addr: u64,
    key_len: u32,
    nonce_len: u32,
    nonce_addr: u64,
    aad_addr: u64,
    aad_len: u32,
    tag_len: u32,
    tag_addr: u64,
    #[allow(dead_code)]
    out_len: u32,
    #[allow(dead_code)]
    param: i32,
    #[allow(dead_code)]
    out_caps: u64,
}

impl KwaccelDesc {
    fn decode(raw: &[u8; KWACCEL_DESC_SIZE]) -> Self {
        let u32_at = |off: usize| {
            u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]])
        };
        let i32_at = |off: usize| {
            i32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]])
        };
        let u64_at = |off: usize| {
            u64::from_le_bytes([
                raw[off],
                raw[off + 1],
                raw[off + 2],
                raw[off + 3],
                raw[off + 4],
                raw[off + 5],
                raw[off + 6],
                raw[off + 7],
            ])
        };
        Self {
            abi_version: u32_at(0),
            opcode: u32_at(4),
            flags: u32_at(8),
            handle: u32_at(12),
            in_sg_addr: u64_at(16),
            in_sg_count: u32_at(24),
            in_len: u32_at(28),
            out_sg_addr: u64_at(32),
            out_sg_count: u32_at(40),
            out_cap: u32_at(44),
            key_addr: u64_at(48),
            key_len: u32_at(56),
            nonce_len: u32_at(60),
            nonce_addr: u64_at(64),
            aad_addr: u64_at(72),
            aad_len: u32_at(80),
            tag_len: u32_at(84),
            tag_addr: u64_at(88),
            out_len: u32_at(96),
            param: i32_at(100),
            out_caps: u64_at(104),
        }
    }
}

#[allow(clippy::large_enum_variant)]
enum SgList {
    Inline([Range<usize>; INLINE_SG_CAP], usize),
    Heap(Vec<Range<usize>>),
}

impl SgList {
    #[inline]
    fn as_slice(&self) -> &[Range<usize>] {
        match self {
            Self::Inline(arr, len) => &arr[..*len],
            Self::Heap(v) => v.as_slice(),
        }
    }
}

#[inline]
fn checked_range(mem_len: usize, addr: u64, len: u64) -> Result<Range<usize>, i32> {
    let start = usize::try_from(addr).map_err(|_| -EFAULT)?;
    let len = usize::try_from(len).map_err(|_| -EFAULT)?;
    let end = start.checked_add(len).ok_or(-EFAULT)?;
    if end > mem_len {
        return Err(-EFAULT);
    }
    Ok(start..end)
}

fn read_sg_list<M: GuestMem>(
    mem: &M,
    sg_addr: u64,
    sg_count: u32,
    expected_total: u32,
) -> Result<SgList, i32> {
    let expected = expected_total as usize;
    if expected > KWACCEL_MAX_OP_BYTES {
        return Err(-E2BIG);
    }
    let count = sg_count as usize;
    if count > KWACCEL_MAX_SG {
        return Err(-EINVAL);
    }
    if count == 0 {
        if expected != 0 {
            return Err(-EINVAL);
        }
        return Ok(SgList::Inline(std::array::from_fn(|_| 0..0), 0));
    }

    let table_bytes = count.checked_mul(KWACCEL_SG_SIZE).ok_or(-EINVAL)? as u64;
    let table_range = checked_range(mem.mem_len(), sg_addr, table_bytes)?;

    let mut total: usize = 0;
    let mut raw = [0u8; KWACCEL_SG_SIZE];
    if count <= INLINE_SG_CAP {
        let mut arr: [Range<usize>; INLINE_SG_CAP] = std::array::from_fn(|_| 0..0);
        for (i, slot) in arr.iter_mut().take(count).enumerate() {
            mem.mem_read(table_range.start + i * KWACCEL_SG_SIZE, &mut raw);
            let seg_addr = u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]);
            let seg_len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
            let seg_flags = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
            if seg_flags != 0 {
                return Err(-EINVAL);
            }
            let r = checked_range(mem.mem_len(), seg_addr, u64::from(seg_len))?;
            total = total.checked_add(r.len()).ok_or(-E2BIG)?;
            if total > KWACCEL_MAX_OP_BYTES {
                return Err(-E2BIG);
            }
            *slot = r;
        }
        if total != expected {
            return Err(-EINVAL);
        }
        return Ok(SgList::Inline(arr, count));
    }

    let mut vec = Vec::with_capacity(count);
    for i in 0..count {
        mem.mem_read(table_range.start + i * KWACCEL_SG_SIZE, &mut raw);
        let seg_addr = u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
        let seg_len = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let seg_flags = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        if seg_flags != 0 {
            return Err(-EINVAL);
        }
        let r = checked_range(mem.mem_len(), seg_addr, u64::from(seg_len))?;
        total = total.checked_add(r.len()).ok_or(-E2BIG)?;
        if total > KWACCEL_MAX_OP_BYTES {
            return Err(-E2BIG);
        }
        vec.push(r);
    }
    if total != expected {
        return Err(-EINVAL);
    }
    Ok(SgList::Heap(vec))
}

fn gather_sg<M: GuestMem>(mem: &M, sg: &SgList, total: usize) -> Vec<u8> {
    let mut buf = vec![0u8; total];
    let mut off = 0usize;
    for r in sg.as_slice() {
        let n = r.len();
        if n > 0 {
            mem.mem_read(r.start, &mut buf[off..off + n]);
            off += n;
        }
    }
    buf
}

fn scatter_sg<M: GuestMem>(mem: &M, sg: &SgList, src: &[u8]) -> Result<(), i32> {
    let mut off = 0usize;
    for r in sg.as_slice() {
        if off >= src.len() {
            break;
        }
        let n = r.len().min(src.len() - off);
        if n > 0 {
            mem.mem_write(r.start, &src[off..off + n]);
            off += n;
        }
    }
    if off != src.len() {
        return Err(-ENOSPC);
    }
    Ok(())
}

fn stream_sg<M: GuestMem>(mem: &M, sg: &SgList, mut f: impl FnMut(&[u8])) {
    let mut chunk = [0u8; STREAM_CHUNK_BYTES];
    for r in sg.as_slice() {
        let mut pos = r.start;
        while pos < r.end {
            let n = (r.end - pos).min(STREAM_CHUNK_BYTES);
            mem.mem_read(pos, &mut chunk[..n]);
            f(&chunk[..n]);
            pos += n;
        }
    }
}

// ---------------------------------------------------------------------------
// Streaming handle table with snapshot-restore epoch invalidation
// ---------------------------------------------------------------------------

enum StreamState {
    Sha256(Box<Sha256>),
    Sha512(Box<Sha512>),
    ZstdComp(Box<zstd_codec::ZstdCompStream>),
    ZstdDecomp(Box<zstd_codec::ZstdDecompStream>),
    ZlibComp(Box<zlib_stream::ZlibCompStream>),
    ZlibDecomp(Box<zlib_stream::ZlibDecompStream>),
    Lz4fComp(Box<lz4_codec::Lz4fCompStream>),
    Lz4fDecomp(Box<lz4_codec::Lz4fDecompStream>),
}

impl StreamState {
    #[inline]
    fn is_comp_stream(&self) -> bool {
        !matches!(self, Self::Sha256(_) | Self::Sha512(_))
    }
}

struct HandleTable {
    next_id: u16,
    comp_count: usize,
    entries: HashMap<u32, StreamState>,
}

impl Default for HandleTable {
    fn default() -> Self {
        Self {
            next_id: 1,
            comp_count: 0,
            entries: HashMap::new(),
        }
    }
}

/// SMP-safe, snapshot-aware host offload engine attached to each `VmState`.
pub(crate) struct AccelHost {
    /// Monotonic restore epoch (`1` on fresh boot; incremented on every snapshot restore).
    epoch: AtomicU64,
    handles: Mutex<HandleTable>,
}

impl Default for AccelHost {
    fn default() -> Self {
        Self::new()
    }
}

impl AccelHost {
    pub(crate) fn new() -> Self {
        Self {
            epoch: AtomicU64::new(1),
            handles: Mutex::new(HandleTable::default()),
        }
    }

    /// Returns the bitmask of host-enabled `KWACCEL_CAP_*` capabilities.
    #[inline]
    pub(crate) fn capabilities(&self) -> u64 {
        let ring_asym_caps = KWACCEL_CAP_ED25519 | KWACCEL_CAP_ECDSA_P256 | KWACCEL_CAP_RSA_VERIFY;
        KWACCEL_CAP_SHA256
            | KWACCEL_CAP_SHA512
            | KWACCEL_CAP_AES_128_GCM
            | KWACCEL_CAP_AES_256_GCM
            | KWACCEL_CAP_CHACHA20_POLY1305
            | KWACCEL_CAP_ZSTD
            | KWACCEL_CAP_ZLIB
            | KWACCEL_CAP_LZ4
            | KWACCEL_CAP_ZSTD_STREAM
            | KWACCEL_CAP_ZLIB_STREAM
            | KWACCEL_CAP_LZ4_STREAM
            | KWACCEL_CAP_X25519
            | ring_asym_caps
    }

    /// Current non-zero 16-bit epoch tag embedded in the upper 16 bits of every handle.
    #[inline]
    fn current_epoch_tag(&self) -> u16 {
        let e = self.epoch.load(Ordering::Acquire);
        ((e.saturating_sub(1) % 65_535) + 1) as u16
    }

    /// Called on VM snapshot restore. Invalidates all streaming handles from earlier epochs
    /// so subsequent guest calls using pre-snapshot handles receive `-ESTALE` and fall back
    /// cleanly to software.
    pub(crate) fn on_snapshot_restore(&self) {
        let mut tbl = lock_or_recover(&self.handles);
        tbl.entries.clear();
        tbl.comp_count = 0;
        tbl.next_id = 1;
        self.epoch.fetch_add(1, Ordering::AcqRel);
    }

    fn alloc_handle(&self, state: StreamState) -> Result<u32, i32> {
        let mut tbl = lock_or_recover(&self.handles);
        let is_comp = state.is_comp_stream();
        if is_comp && tbl.comp_count >= KWACCEL_MAX_STREAM_HANDLES {
            return Err(-EMFILE);
        }
        if tbl.entries.len() >= KWACCEL_MAX_HANDLES {
            return Err(-EMFILE);
        }
        let tag = u32::from(self.current_epoch_tag()) << 16;
        for _ in 0..=u16::MAX {
            let id = tbl.next_id;
            tbl.next_id = if id == u16::MAX { 1 } else { id + 1 };
            let handle = tag | u32::from(id);
            if let std::collections::hash_map::Entry::Vacant(e) = tbl.entries.entry(handle) {
                e.insert(state);
                if is_comp {
                    tbl.comp_count += 1;
                }
                return Ok(handle);
            }
        }
        Err(-EMFILE)
    }

    fn free_handle_locked(&self, handle: u32) -> Result<(), i32> {
        let mut tbl = lock_or_recover(&self.handles);
        self.check_handle_epoch(handle)?;
        let removed = tbl.entries.remove(&handle).ok_or(-EBADF)?;
        if removed.is_comp_stream() {
            tbl.comp_count = tbl.comp_count.saturating_sub(1);
        }
        Ok(())
    }

    fn check_handle_epoch(&self, handle: u32) -> Result<(), i32> {
        if handle == 0 {
            return Err(-EBADF);
        }
        let tag = (handle >> 16) as u16;
        if tag != self.current_epoch_tag() {
            return Err(-ESTALE);
        }
        Ok(())
    }

    /// Execute one synchronous `kwaccel` descriptor residing in guest `memory 0`
    /// without optional host extensions (backwards-compatible standalone entry point).
    pub(crate) fn execute<M: GuestMem>(&self, mem: &M, desc_ptr: u64) -> i32 {
        self.execute_with_ext(mem, &NoopHostExt, desc_ptr)
    }

    /// Execute one synchronous `kwaccel` or `kw_host_ext` (`0x40..0x63`) descriptor
    /// residing in guest `memory 0`.
    pub(crate) fn execute_with_ext<M: GuestMem, E: HostExtHandler>(
        &self,
        mem: &M,
        ext: &E,
        desc_ptr: u64,
    ) -> i32 {
        let desc_range = match checked_range(mem.mem_len(), desc_ptr, KWACCEL_DESC_SIZE as u64) {
            Ok(r) => r,
            Err(e) => return e,
        };
        let mut raw = [0u8; KWACCEL_DESC_SIZE];
        mem.mem_read(desc_range.start, &mut raw);
        let desc = KwaccelDesc::decode(&raw);

        if desc.abi_version != KWACCEL_ABI_VERSION || desc.flags != 0 {
            return -EINVAL;
        }

        match self.dispatch(mem, ext, desc_range.start, &desc) {
            Ok(rc) => rc,
            Err(errno) => errno,
        }
    }

    fn dispatch<M: GuestMem, E: HostExtHandler>(
        &self,
        mem: &M,
        ext: &E,
        desc_addr: usize,
        desc: &KwaccelDesc,
    ) -> Result<i32, i32> {
        match desc.opcode {
            KWACCEL_OP_QUERY => {
                write_u32_field(mem, desc_addr, 12, u32::from(self.current_epoch_tag()));
                write_u32_field(mem, desc_addr, 96, KWACCEL_MAX_OP_BYTES as u32);
                write_u64_field(
                    mem,
                    desc_addr,
                    104,
                    self.capabilities() | ext.ext_capabilities(),
                );
                Ok(0)
            }
            KWACCEL_OP_SHA256_ONESHOT => self.op_sha256_oneshot(mem, desc_addr, desc).map(|()| 0),
            KWACCEL_OP_SHA256_INIT => {
                let handle = self.alloc_handle(StreamState::Sha256(Box::new(Sha256::new())))?;
                write_u32_field(mem, desc_addr, 12, handle);
                Ok(0)
            }
            KWACCEL_OP_SHA256_UPDATE => self.op_hash_update(mem, desc, false).map(|()| 0),
            KWACCEL_OP_SHA256_FINAL => self.op_hash_final(mem, desc_addr, desc, false).map(|()| 0),

            KWACCEL_OP_SHA512_ONESHOT => self.op_sha512_oneshot(mem, desc_addr, desc).map(|()| 0),
            KWACCEL_OP_SHA512_INIT => {
                let handle = self.alloc_handle(StreamState::Sha512(Box::new(Sha512::new())))?;
                write_u32_field(mem, desc_addr, 12, handle);
                Ok(0)
            }
            KWACCEL_OP_SHA512_UPDATE => self.op_hash_update(mem, desc, true).map(|()| 0),
            KWACCEL_OP_SHA512_FINAL => self.op_hash_final(mem, desc_addr, desc, true).map(|()| 0),

            KWACCEL_OP_HANDLE_FREE | KWACCEL_OP_STREAM_FREE => {
                self.free_handle_locked(desc.handle)?;
                Ok(0)
            }

            KWACCEL_OP_AES_128_GCM_SEAL => self
                .op_aead(mem, desc_addr, desc, AeadAlg::Aes128Gcm, true)
                .map(|()| 0),
            KWACCEL_OP_AES_128_GCM_OPEN => self
                .op_aead(mem, desc_addr, desc, AeadAlg::Aes128Gcm, false)
                .map(|()| 0),
            KWACCEL_OP_AES_256_GCM_SEAL => self
                .op_aead(mem, desc_addr, desc, AeadAlg::Aes256Gcm, true)
                .map(|()| 0),
            KWACCEL_OP_AES_256_GCM_OPEN => self
                .op_aead(mem, desc_addr, desc, AeadAlg::Aes256Gcm, false)
                .map(|()| 0),
            KWACCEL_OP_CHACHA20_POLY1305_SEAL => self
                .op_aead(mem, desc_addr, desc, AeadAlg::ChaCha20Poly1305, true)
                .map(|()| 0),
            KWACCEL_OP_CHACHA20_POLY1305_OPEN => self
                .op_aead(mem, desc_addr, desc, AeadAlg::ChaCha20Poly1305, false)
                .map(|()| 0),

            KWACCEL_OP_ZSTD_COMPRESS => self.op_zstd_compress(mem, desc_addr, desc).map(|()| 0),
            KWACCEL_OP_ZSTD_DECOMPRESS => self.op_zstd_decompress(mem, desc_addr, desc).map(|()| 0),
            KWACCEL_OP_ZLIB_COMPRESS => self.op_zlib_compress(mem, desc_addr, desc).map(|()| 0),
            KWACCEL_OP_ZLIB_DECOMPRESS => self.op_zlib_decompress(mem, desc_addr, desc).map(|()| 0),
            KWACCEL_OP_LZ4_COMPRESS => self.op_lz4_compress(mem, desc_addr, desc).map(|()| 0),
            KWACCEL_OP_LZ4_DECOMPRESS => self.op_lz4_decompress(mem, desc_addr, desc).map(|()| 0),

            // Streaming compression ops (0x70..0x7B; 0x7F handled above)
            KWACCEL_OP_ZSTD_COMP_INIT => {
                let stream = zstd_codec::ZstdCompStream::new(desc.param)?;
                let handle = self.alloc_handle(StreamState::ZstdComp(Box::new(stream)))?;
                write_u32_field(mem, desc_addr, 12, handle);
                Ok(0)
            }
            KWACCEL_OP_ZSTD_DECOMP_INIT => {
                let stream = zstd_codec::ZstdDecompStream::new(desc.param)?;
                let handle = self.alloc_handle(StreamState::ZstdDecomp(Box::new(stream)))?;
                write_u32_field(mem, desc_addr, 12, handle);
                Ok(0)
            }
            KWACCEL_OP_ZSTD_STREAM_UPDATE => {
                self.op_zstd_stream_step(mem, desc_addr, desc, false).map(|()| 0)
            }
            KWACCEL_OP_ZSTD_STREAM_FINISH => {
                self.op_zstd_stream_step(mem, desc_addr, desc, true).map(|()| 0)
            }
            KWACCEL_OP_ZLIB_DEFLATE_INIT => {
                let stream = zlib_stream::ZlibCompStream::new(desc.param)?;
                let handle = self.alloc_handle(StreamState::ZlibComp(Box::new(stream)))?;
                write_u32_field(mem, desc_addr, 12, handle);
                Ok(0)
            }
            KWACCEL_OP_ZLIB_INFLATE_INIT => {
                let stream = zlib_stream::ZlibDecompStream::new(desc.param)?;
                let handle = self.alloc_handle(StreamState::ZlibDecomp(Box::new(stream)))?;
                write_u32_field(mem, desc_addr, 12, handle);
                Ok(0)
            }
            KWACCEL_OP_ZLIB_STREAM_UPDATE => {
                self.op_zlib_stream_step(mem, desc_addr, desc, false).map(|()| 0)
            }
            KWACCEL_OP_ZLIB_STREAM_FINISH => {
                self.op_zlib_stream_step(mem, desc_addr, desc, true).map(|()| 0)
            }
            KWACCEL_OP_LZ4F_COMP_INIT => {
                let stream = lz4_codec::Lz4fCompStream::new(desc.param)?;
                let handle = self.alloc_handle(StreamState::Lz4fComp(Box::new(stream)))?;
                write_u32_field(mem, desc_addr, 12, handle);
                Ok(0)
            }
            KWACCEL_OP_LZ4F_DECOMP_INIT => {
                let stream = lz4_codec::Lz4fDecompStream::new();
                let handle = self.alloc_handle(StreamState::Lz4fDecomp(Box::new(stream)))?;
                write_u32_field(mem, desc_addr, 12, handle);
                Ok(0)
            }
            KWACCEL_OP_LZ4F_STREAM_UPDATE => {
                self.op_lz4f_stream_step(mem, desc_addr, desc, false).map(|()| 0)
            }
            KWACCEL_OP_LZ4F_STREAM_FINISH => {
                self.op_lz4f_stream_step(mem, desc_addr, desc, true).map(|()| 0)
            }

            // Asymmetric crypto ops (0x80..0x84)
            KWACCEL_OP_ED25519_VERIFY => self.op_ed25519_verify(mem, desc).map(|()| 0),
            KWACCEL_OP_ED25519_SIGN => self.op_ed25519_sign(mem, desc_addr, desc).map(|()| 0),
            KWACCEL_OP_X25519 => self.op_x25519(mem, desc_addr, desc).map(|()| 0),
            KWACCEL_OP_ECDSA_P256_VERIFY => self.op_ecdsa_p256_verify(mem, desc).map(|()| 0),
            KWACCEL_OP_RSA_VERIFY => self.op_rsa_verify(mem, desc).map(|()| 0),

            // Shared-memory io_ring control-plane ops (KWACCEL_CAP_IO_RING)
            KWACCEL_OP_IORING_REGISTER => {
                if desc.in_sg_count != 0 || desc.out_sg_count != 0 {
                    return Err(-EINVAL);
                }
                ext.io_ring_register(desc.handle, desc.in_sg_addr, desc.in_len, desc.param as u32)?;
                Ok(0)
            }
            KWACCEL_OP_IORING_KICK => {
                if desc.in_sg_count != 0 || desc.out_sg_count != 0 {
                    return Err(-EINVAL);
                }
                let drained = ext.io_ring_kick(desc.handle, desc.param as u32)?;
                write_u32_field(mem, desc_addr, 96, drained);
                Ok(i32::try_from(drained).unwrap_or(i32::MAX))
            }
            KWACCEL_OP_IORING_UNREGISTER => {
                if desc.in_sg_count != 0 || desc.out_sg_count != 0 {
                    return Err(-EINVAL);
                }
                ext.io_ring_unregister(desc.handle)?;
                Ok(0)
            }

            // ELF Build-ID execve / mmap(PROT_EXEC) notification ops (KWACCEL_CAP_ELF_BUILDID)
            KWACCEL_OP_ELF_MAP_NOTIFY => {
                if desc.in_sg_count != 0
                    || desc.out_sg_count != 0
                    || desc.in_len as usize != KW_ELF_NOTIFY_EVENT_SIZE
                {
                    return Err(-EINVAL);
                }
                let ev_range = checked_range(
                    mem.mem_len(),
                    desc.in_sg_addr,
                    KW_ELF_NOTIFY_EVENT_SIZE as u64,
                )?;
                let mut raw_ev = [0u8; KW_ELF_NOTIFY_EVENT_SIZE];
                mem.mem_read(ev_range.start, &mut raw_ev);
                let ev = KwElfNotifyEvent::decode(&raw_ev)?;
                if ev.event_kind != KW_ELF_EV_EXEC_MAP && ev.event_kind != KW_ELF_EV_MMAP_EXEC {
                    return Err(-EINVAL);
                }
                ext.on_elf_map_notify(&ev)?;
                Ok(0)
            }
            KWACCEL_OP_ELF_UNMAP_NOTIFY => {
                if desc.in_sg_count != 0
                    || desc.out_sg_count != 0
                    || desc.in_len as usize != KW_ELF_NOTIFY_EVENT_SIZE
                {
                    return Err(-EINVAL);
                }
                let ev_range = checked_range(
                    mem.mem_len(),
                    desc.in_sg_addr,
                    KW_ELF_NOTIFY_EVENT_SIZE as u64,
                )?;
                let mut raw_ev = [0u8; KW_ELF_NOTIFY_EVENT_SIZE];
                mem.mem_read(ev_range.start, &mut raw_ev);
                let ev = KwElfNotifyEvent::decode(&raw_ev)?;
                if ev.event_kind != KW_ELF_EV_UNMAP_OR_SMC && ev.event_kind != KW_ELF_EV_MM_EXIT {
                    return Err(-EINVAL);
                }
                ext.on_elf_unmap_notify(&ev)?;
                Ok(0)
            }

            // Zero-double-cache DAX RO control-plane ops (KWACCEL_CAP_DAX_RO)
            KWACCEL_OP_DAX_INFO => {
                if desc.in_sg_count != 0
                    || desc.out_sg_count != 0
                    || (desc.out_cap as usize) < KWDAX_INFO_SIZE
                {
                    return Err(-EINVAL);
                }
                let out_range =
                    checked_range(mem.mem_len(), desc.out_sg_addr, KWDAX_INFO_SIZE as u64)?;
                let info = ext.dax_info()?;
                mem.mem_write(out_range.start, &info.encode());
                write_u32_field(mem, desc_addr, 96, KWDAX_INFO_SIZE as u32);
                Ok(0)
            }
            KWACCEL_OP_DAX_BIND_BLK => {
                if desc.in_sg_count != 0 || desc.out_sg_count != 0 {
                    return Err(-EINVAL);
                }
                let (fd_id, direct_base) = ext.dax_bind_blk(desc.handle)?;
                write_u32_field(mem, desc_addr, 96, fd_id);
                write_u64_field(mem, desc_addr, 104, direct_base);
                Ok(0)
            }
            KWACCEL_OP_DAX_MAP => {
                if desc.in_sg_count != 0 || desc.out_sg_count != 0 {
                    return Err(-EINVAL);
                }
                let (slot, linear_addr) =
                    ext.dax_map(desc.handle, desc.param as u32, desc.in_sg_addr, desc.in_len)?;
                let slot_i32 = i32::try_from(slot).map_err(|_| -E2BIG)?;
                write_u32_field(mem, desc_addr, 96, slot);
                write_u64_field(mem, desc_addr, 104, linear_addr);
                Ok(slot_i32)
            }
            KWACCEL_OP_DAX_UNMAP => {
                if desc.in_sg_count != 0 || desc.out_sg_count != 0 {
                    return Err(-EINVAL);
                }
                ext.dax_unmap(desc.handle)?;
                Ok(0)
            }

            _ => Err(-EOPNOTSUPP),
        }
    }

    fn op_sha256_oneshot<M: GuestMem>(
        &self,
        mem: &M,
        desc_addr: usize,
        desc: &KwaccelDesc,
    ) -> Result<(), i32> {
        let in_sg = read_sg_list(mem, desc.in_sg_addr, desc.in_sg_count, desc.in_len)?;
        let out_sg = read_sg_list(mem, desc.out_sg_addr, desc.out_sg_count, desc.out_cap)?;
        if desc.out_cap < 32 {
            return Err(-ENOSPC);
        }
        let mut hasher = Sha256::new();
        stream_sg(mem, &in_sg, |chunk| hasher.update(chunk));
        let digest = hasher.finalize();
        scatter_sg(mem, &out_sg, &digest)?;
        write_u32_field(mem, desc_addr, 96, 32);
        Ok(())
    }

    fn op_sha512_oneshot<M: GuestMem>(
        &self,
        mem: &M,
        desc_addr: usize,
        desc: &KwaccelDesc,
    ) -> Result<(), i32> {
        let in_sg = read_sg_list(mem, desc.in_sg_addr, desc.in_sg_count, desc.in_len)?;
        let out_sg = read_sg_list(mem, desc.out_sg_addr, desc.out_sg_count, desc.out_cap)?;
        if desc.out_cap < 64 {
            return Err(-ENOSPC);
        }
        let mut hasher = Sha512::new();
        stream_sg(mem, &in_sg, |chunk| hasher.update(chunk));
        let digest = hasher.finalize();
        scatter_sg(mem, &out_sg, &digest)?;
        write_u32_field(mem, desc_addr, 96, 64);
        Ok(())
    }

    fn op_hash_update<M: GuestMem>(
        &self,
        mem: &M,
        desc: &KwaccelDesc,
        is_sha512: bool,
    ) -> Result<(), i32> {
        let in_sg = read_sg_list(mem, desc.in_sg_addr, desc.in_sg_count, desc.in_len)?;
        let mut tbl = lock_or_recover(&self.handles);
        self.check_handle_epoch(desc.handle)?;
        let entry = tbl.entries.get_mut(&desc.handle).ok_or(-EBADF)?;
        match (entry, is_sha512) {
            (StreamState::Sha256(h), false) => {
                stream_sg(mem, &in_sg, |chunk| h.update(chunk));
                Ok(())
            }
            (StreamState::Sha512(h), true) => {
                stream_sg(mem, &in_sg, |chunk| h.update(chunk));
                Ok(())
            }
            _ => Err(-EINVAL),
        }
    }

    fn op_hash_final<M: GuestMem>(
        &self,
        mem: &M,
        desc_addr: usize,
        desc: &KwaccelDesc,
        is_sha512: bool,
    ) -> Result<(), i32> {
        let need = if is_sha512 { 64u32 } else { 32u32 };
        let out_sg = read_sg_list(mem, desc.out_sg_addr, desc.out_sg_count, desc.out_cap)?;
        if desc.out_cap < need {
            return Err(-ENOSPC);
        }

        // Check epoch + algorithm match atomically under the handle-table lock before consuming.
        let removed = {
            let mut tbl = lock_or_recover(&self.handles);
            self.check_handle_epoch(desc.handle)?;
            match tbl.entries.get(&desc.handle) {
                Some(StreamState::Sha256(_)) if !is_sha512 => {}
                Some(StreamState::Sha512(_)) if is_sha512 => {}
                Some(_) => return Err(-EINVAL),
                None => return Err(-EBADF),
            }
            tbl.entries.remove(&desc.handle).ok_or(-EBADF)?
        };

        match removed {
            StreamState::Sha256(h) => {
                let digest = h.finalize();
                scatter_sg(mem, &out_sg, &digest)?;
            }
            StreamState::Sha512(h) => {
                let digest = h.finalize();
                scatter_sg(mem, &out_sg, &digest)?;
            }
            _ => return Err(-EINVAL),
        }
        write_u32_field(mem, desc_addr, 96, need);
        Ok(())
    }

    fn op_aead<M: GuestMem>(
        &self,
        mem: &M,
        desc_addr: usize,
        desc: &KwaccelDesc,
        alg: AeadAlg,
        is_seal: bool,
    ) -> Result<(), i32> {
        let expected_key_len = match alg {
            AeadAlg::Aes128Gcm => 16u32,
            AeadAlg::Aes256Gcm | AeadAlg::ChaCha20Poly1305 => 32u32,
        };
        if desc.key_len != expected_key_len || desc.nonce_len != 12 || desc.tag_len != 16 {
            return Err(-EINVAL);
        }
        if desc.aad_len as usize > KWACCEL_MAX_AAD_BYTES {
            return Err(-E2BIG);
        }
        if desc.in_len as usize > KWACCEL_MAX_OP_BYTES {
            return Err(-E2BIG);
        }
        if desc.out_cap < desc.in_len {
            return Err(-ENOSPC);
        }

        let key_range = checked_range(mem.mem_len(), desc.key_addr, u64::from(desc.key_len))?;
        let nonce_range = checked_range(mem.mem_len(), desc.nonce_addr, 12)?;
        let tag_range = checked_range(mem.mem_len(), desc.tag_addr, 16)?;
        let aad_range = if desc.aad_len > 0 {
            Some(checked_range(
                mem.mem_len(),
                desc.aad_addr,
                u64::from(desc.aad_len),
            )?)
        } else {
            None
        };

        let in_sg = read_sg_list(mem, desc.in_sg_addr, desc.in_sg_count, desc.in_len)?;
        let out_sg = read_sg_list(mem, desc.out_sg_addr, desc.out_sg_count, desc.out_cap)?;

        let mut key = ZeroizeArray([0u8; 32]);
        mem.mem_read(key_range.start, &mut key.0[..desc.key_len as usize]);
        let mut nonce = [0u8; 12];
        mem.mem_read(nonce_range.start, &mut nonce);
        let mut aad = vec![0u8; desc.aad_len as usize];
        if let Some(r) = aad_range {
            mem.mem_read(r.start, &mut aad);
        }

        // Gather input before touching output so in-place (in_sg == out_sg) works safely.
        // Wrapped in `ZeroizeVec` so host-side plaintext/key material is scrubbed on drop.
        let mut payload = ZeroizeVec(gather_sg(mem, &in_sg, desc.in_len as usize));

        if is_seal {
            let tag = aead_seal_in_place(
                alg,
                &key.0[..desc.key_len as usize],
                &nonce,
                &aad,
                &mut payload.0,
            )?;
            scatter_sg(mem, &out_sg, &payload.0)?;
            mem.mem_write(tag_range.start, &tag);
            write_u32_field(mem, desc_addr, 96, desc.in_len);
            Ok(())
        } else {
            let mut tag = [0u8; 16];
            mem.mem_read(tag_range.start, &mut tag);
            // Only write plaintext to guest output memory AFTER authentication succeeds.
            aead_open_in_place(
                alg,
                &key.0[..desc.key_len as usize],
                &nonce,
                &aad,
                &mut payload.0,
                &tag,
            )?;
            scatter_sg(mem, &out_sg, &payload.0)?;
            write_u32_field(mem, desc_addr, 96, desc.in_len);
            Ok(())
        }
    }

    fn op_zstd_compress<M: GuestMem>(
        &self,
        mem: &M,
        desc_addr: usize,
        desc: &KwaccelDesc,
    ) -> Result<(), i32> {
        let in_sg = read_sg_list(mem, desc.in_sg_addr, desc.in_sg_count, desc.in_len)?;
        let out_sg = read_sg_list(mem, desc.out_sg_addr, desc.out_sg_count, desc.out_cap)?;
        let src = gather_sg(mem, &in_sg, desc.in_len as usize);
        let level = if desc.param == 0 {
            3
        } else {
            desc.param.clamp(-7, 19)
        };
        let mut dst = vec![0u8; desc.out_cap as usize];
        let written = zstd_codec::oneshot_compress(&src, &mut dst, level)?;
        scatter_sg(mem, &out_sg, &dst[..written])?;
        write_u32_field(mem, desc_addr, 96, written as u32);
        Ok(())
    }

    fn op_zstd_decompress<M: GuestMem>(
        &self,
        mem: &M,
        desc_addr: usize,
        desc: &KwaccelDesc,
    ) -> Result<(), i32> {
        let in_sg = read_sg_list(mem, desc.in_sg_addr, desc.in_sg_count, desc.in_len)?;
        let out_sg = read_sg_list(mem, desc.out_sg_addr, desc.out_sg_count, desc.out_cap)?;
        let src = gather_sg(mem, &in_sg, desc.in_len as usize);
        if src.is_empty() {
            return Err(-EBADMSG);
        }
        check_zstd_window_cap(&src)?;
        let mut dst = vec![0u8; desc.out_cap as usize];
        let written = zstd_codec::oneshot_decompress(&src, &mut dst)?;
        scatter_sg(mem, &out_sg, &dst[..written])?;
        write_u32_field(mem, desc_addr, 96, written as u32);
        Ok(())
    }

    fn op_lz4_compress<M: GuestMem>(
        &self,
        mem: &M,
        desc_addr: usize,
        desc: &KwaccelDesc,
    ) -> Result<(), i32> {
        let in_sg = read_sg_list(mem, desc.in_sg_addr, desc.in_sg_count, desc.in_len)?;
        let out_sg = read_sg_list(mem, desc.out_sg_addr, desc.out_sg_count, desc.out_cap)?;
        let src = gather_sg(mem, &in_sg, desc.in_len as usize);
        let accel = if desc.param <= 0 {
            1u32
        } else {
            (desc.param as u32).min(65_537)
        };
        let mut dst = vec![0u8; desc.out_cap as usize];
        let written = lz4_codec::compress_block(&src, &mut dst, accel)?;
        scatter_sg(mem, &out_sg, &dst[..written])?;
        write_u32_field(mem, desc_addr, 96, written as u32);
        Ok(())
    }

    fn op_lz4_decompress<M: GuestMem>(
        &self,
        mem: &M,
        desc_addr: usize,
        desc: &KwaccelDesc,
    ) -> Result<(), i32> {
        let in_sg = read_sg_list(mem, desc.in_sg_addr, desc.in_sg_count, desc.in_len)?;
        let out_sg = read_sg_list(mem, desc.out_sg_addr, desc.out_sg_count, desc.out_cap)?;
        let src = gather_sg(mem, &in_sg, desc.in_len as usize);
        if src.is_empty() {
            return Err(-EBADMSG);
        }
        let mut dst = vec![0u8; desc.out_cap as usize];
        let written = lz4_codec::decompress_block(&src, &mut dst)?;
        scatter_sg(mem, &out_sg, &dst[..written])?;
        write_u32_field(mem, desc_addr, 96, written as u32);
        Ok(())
    }

    fn op_stream_step<M: GuestMem>(
        &self,
        mem: &M,
        desc_addr: usize,
        desc: &KwaccelDesc,
        step_fn: impl FnOnce(&mut StreamState, &[u8], &mut [u8]) -> Result<(usize, usize, u32), i32>,
    ) -> Result<(), i32> {
        let in_sg = read_sg_list(mem, desc.in_sg_addr, desc.in_sg_count, desc.in_len)?;
        let out_sg = read_sg_list(mem, desc.out_sg_addr, desc.out_sg_count, desc.out_cap)?;
        let src = if desc.in_len > 0 {
            gather_sg(mem, &in_sg, desc.in_len as usize)
        } else {
            Vec::new()
        };
        let mut dst = vec![0u8; desc.out_cap as usize];

        let (in_used, out_written, status) = {
            let mut tbl = lock_or_recover(&self.handles);
            self.check_handle_epoch(desc.handle)?;
            let entry = tbl.entries.get_mut(&desc.handle).ok_or(-EBADF)?;
            step_fn(entry, &src, &mut dst)?
        };

        if out_written > 0 {
            scatter_sg(mem, &out_sg, &dst[..out_written])?;
        }
        write_u32_field(mem, desc_addr, 96, out_written as u32);
        write_u64_field(
            mem,
            desc_addr,
            104,
            pack_stream_result(in_used as u32, status),
        );
        Ok(())
    }

    fn op_zstd_stream_step<M: GuestMem>(
        &self,
        mem: &M,
        desc_addr: usize,
        desc: &KwaccelDesc,
        is_finish: bool,
    ) -> Result<(), i32> {
        let directive = if is_finish { 2 } else { desc.param };
        self.op_stream_step(mem, desc_addr, desc, |state, src, dst| match state {
            StreamState::ZstdComp(s) => s.step(src, dst, directive),
            StreamState::ZstdDecomp(s) => s.step(src, dst, is_finish),
            _ => Err(-EINVAL),
        })
    }

    fn op_zlib_stream_step<M: GuestMem>(
        &self,
        mem: &M,
        desc_addr: usize,
        desc: &KwaccelDesc,
        is_finish: bool,
    ) -> Result<(), i32> {
        let flush = if is_finish { 4 } else { desc.param };
        self.op_stream_step(mem, desc_addr, desc, |state, src, dst| match state {
            StreamState::ZlibComp(s) => s.step(src, dst, flush),
            StreamState::ZlibDecomp(s) => s.step(src, dst, flush),
            _ => Err(-EINVAL),
        })
    }

    fn op_lz4f_stream_step<M: GuestMem>(
        &self,
        mem: &M,
        desc_addr: usize,
        desc: &KwaccelDesc,
        is_finish: bool,
    ) -> Result<(), i32> {
        let directive = if is_finish { 2 } else { desc.param };
        self.op_stream_step(mem, desc_addr, desc, |state, src, dst| match state {
            StreamState::Lz4fComp(s) => s.step(src, dst, directive),
            StreamState::Lz4fDecomp(s) => s.step(src, dst, is_finish),
            _ => Err(-EINVAL),
        })
    }

    fn op_ed25519_verify<M: GuestMem>(&self, mem: &M, desc: &KwaccelDesc) -> Result<(), i32> {
        if desc.key_len != 32 || desc.aad_len != 64 {
            return Err(-EINVAL);
        }
        let key_range = checked_range(mem.mem_len(), desc.key_addr, 32)?;
        let sig_range = checked_range(mem.mem_len(), desc.aad_addr, 64)?;
        let in_sg = read_sg_list(mem, desc.in_sg_addr, desc.in_sg_count, desc.in_len)?;
        let mut pubkey = [0u8; 32];
        mem.mem_read(key_range.start, &mut pubkey);
        let mut sig = [0u8; 64];
        mem.mem_read(sig_range.start, &mut sig);
        let msg = gather_sg(mem, &in_sg, desc.in_len as usize);
        crypto::ed25519_verify(&pubkey, &msg, &sig)
    }

    fn op_ed25519_sign<M: GuestMem>(
        &self,
        mem: &M,
        desc_addr: usize,
        desc: &KwaccelDesc,
    ) -> Result<(), i32> {
        if desc.key_len != 32 {
            return Err(-EINVAL);
        }
        if desc.out_cap < 64 {
            return Err(-ENOSPC);
        }
        let key_range = checked_range(mem.mem_len(), desc.key_addr, 32)?;
        let in_sg = read_sg_list(mem, desc.in_sg_addr, desc.in_sg_count, desc.in_len)?;
        let out_sg = read_sg_list(mem, desc.out_sg_addr, desc.out_sg_count, desc.out_cap)?;
        let mut seed = ZeroizeArray([0u8; 32]);
        mem.mem_read(key_range.start, &mut seed.0);
        let msg = gather_sg(mem, &in_sg, desc.in_len as usize);
        let sig = crypto::ed25519_sign(&seed.0, &msg)?;
        scatter_sg(mem, &out_sg, &sig)?;
        write_u32_field(mem, desc_addr, 96, 64);
        Ok(())
    }

    fn op_x25519<M: GuestMem>(
        &self,
        mem: &M,
        desc_addr: usize,
        desc: &KwaccelDesc,
    ) -> Result<(), i32> {
        if desc.key_len != 32 || desc.nonce_len != 32 {
            return Err(-EINVAL);
        }
        if desc.out_cap < 32 {
            return Err(-ENOSPC);
        }
        let scalar_range = checked_range(mem.mem_len(), desc.key_addr, 32)?;
        let peer_range = checked_range(mem.mem_len(), desc.nonce_addr, 32)?;
        let out_sg = read_sg_list(mem, desc.out_sg_addr, desc.out_sg_count, desc.out_cap)?;
        let mut scalar = ZeroizeArray([0u8; 32]);
        mem.mem_read(scalar_range.start, &mut scalar.0);
        let mut peer = [0u8; 32];
        mem.mem_read(peer_range.start, &mut peer);
        let shared = ZeroizeArray(crypto::x25519(&scalar.0, &peer)?);
        scatter_sg(mem, &out_sg, &shared.0)?;
        write_u32_field(mem, desc_addr, 96, 32);
        Ok(())
    }

    fn op_ecdsa_p256_verify<M: GuestMem>(&self, mem: &M, desc: &KwaccelDesc) -> Result<(), i32> {
        // aad layout: [pubkey_len: u16 LE][sig_len: u16 LE][pubkey][sig]
        if desc.aad_len < 4 || desc.aad_len as usize > KWACCEL_MAX_AAD_BYTES {
            return Err(-EINVAL);
        }
        let aad_range = checked_range(mem.mem_len(), desc.aad_addr, u64::from(desc.aad_len))?;
        let mut aad = vec![0u8; desc.aad_len as usize];
        mem.mem_read(aad_range.start, &mut aad);
        let pk_len = usize::from(u16::from_le_bytes([aad[0], aad[1]]));
        let sig_len = usize::from(u16::from_le_bytes([aad[2], aad[3]]));
        if pk_len == 0 || sig_len == 0 || 4usize.checked_add(pk_len).and_then(|v| v.checked_add(sig_len)) != Some(aad.len()) {
            return Err(-EINVAL);
        }
        let pubkey = &aad[4..4 + pk_len];
        let sig = &aad[4 + pk_len..];
        let in_sg = read_sg_list(mem, desc.in_sg_addr, desc.in_sg_count, desc.in_len)?;
        let msg = gather_sg(mem, &in_sg, desc.in_len as usize);
        crypto::ecdsa_p256_verify(desc.param, pubkey, &msg, sig)
    }

    fn op_rsa_verify<M: GuestMem>(&self, mem: &M, desc: &KwaccelDesc) -> Result<(), i32> {
        // aad layout: [n_len: u16][e_len: u16][sig_len: u16][reserved: u16][n][e][sig]
        if desc.aad_len < 8 || desc.aad_len as usize > KWACCEL_MAX_AAD_BYTES {
            return Err(-EINVAL);
        }
        let aad_range = checked_range(mem.mem_len(), desc.aad_addr, u64::from(desc.aad_len))?;
        let mut aad = vec![0u8; desc.aad_len as usize];
        mem.mem_read(aad_range.start, &mut aad);
        let n_len = usize::from(u16::from_le_bytes([aad[0], aad[1]]));
        let e_len = usize::from(u16::from_le_bytes([aad[2], aad[3]]));
        let sig_len = usize::from(u16::from_le_bytes([aad[4], aad[5]]));
        let reserved = u16::from_le_bytes([aad[6], aad[7]]);
        if reserved != 0
            || n_len == 0
            || n_len > 1024
            || e_len == 0
            || e_len > 16
            || sig_len == 0
            || sig_len > 1024
            || 8usize
                .checked_add(n_len)
                .and_then(|v| v.checked_add(e_len))
                .and_then(|v| v.checked_add(sig_len))
                != Some(aad.len())
        {
            return Err(-EINVAL);
        }
        let n = &aad[8..8 + n_len];
        let e = &aad[8 + n_len..8 + n_len + e_len];
        let sig = &aad[8 + n_len + e_len..];
        let in_sg = read_sg_list(mem, desc.in_sg_addr, desc.in_sg_count, desc.in_len)?;
        let msg = gather_sg(mem, &in_sg, desc.in_len as usize);
        crypto::rsa_verify(desc.param, n, e, &msg, sig)
    }

    fn op_zlib_compress<M: GuestMem>(
        &self,
        mem: &M,
        desc_addr: usize,
        desc: &KwaccelDesc,
    ) -> Result<(), i32> {
        use std::io::Write;

        let level = match desc.param {
            -1 => flate2::Compression::default(),
            0..=9 => flate2::Compression::new(desc.param as u32),
            _ => return Err(-EINVAL),
        };
        let in_sg = read_sg_list(mem, desc.in_sg_addr, desc.in_sg_count, desc.in_len)?;
        let out_sg = read_sg_list(mem, desc.out_sg_addr, desc.out_sg_count, desc.out_cap)?;
        let src = gather_sg(mem, &in_sg, desc.in_len as usize);
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), level);
        enc.write_all(&src).map_err(|_| -EBADMSG)?;
        let out = enc.finish().map_err(|_| -EBADMSG)?;
        if out.len() > desc.out_cap as usize {
            return Err(-ENOSPC);
        }
        scatter_sg(mem, &out_sg, &out)?;
        write_u32_field(mem, desc_addr, 96, out.len() as u32);
        Ok(())
    }

    fn op_zlib_decompress<M: GuestMem>(
        &self,
        mem: &M,
        desc_addr: usize,
        desc: &KwaccelDesc,
    ) -> Result<(), i32> {
        use std::io::Read;

        let in_sg = read_sg_list(mem, desc.in_sg_addr, desc.in_sg_count, desc.in_len)?;
        let out_sg = read_sg_list(mem, desc.out_sg_addr, desc.out_sg_count, desc.out_cap)?;
        let src = gather_sg(mem, &in_sg, desc.in_len as usize);
        if src.is_empty() {
            return Err(-EBADMSG);
        }
        let cap = desc.out_cap as usize;
        let mut dec = flate2::read::ZlibDecoder::new(src.as_slice());
        let mut dst = Vec::new();
        (&mut dec)
            .take((cap as u64).saturating_add(1))
            .read_to_end(&mut dst)
            .map_err(|_| -EBADMSG)?;
        if dst.len() > cap {
            return Err(-ENOSPC);
        }
        if dec.total_in() != src.len() as u64 {
            // Trailing bytes: let libkwzlib fall back to libz for exact uncompress2 *sourceLen.
            return Err(-EBADMSG);
        }
        scatter_sg(mem, &out_sg, &dst)?;
        write_u32_field(mem, desc_addr, 96, dst.len() as u32);
        Ok(())
    }
}

#[inline]
fn zeroize_slice(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to a `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

struct ZeroizeArray<const N: usize>([u8; N]);
impl<const N: usize> Drop for ZeroizeArray<N> {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
    }
}

struct ZeroizeVec(Vec<u8>);
impl Drop for ZeroizeVec {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
    }
}

#[inline]
fn pack_stream_result(in_consumed: u32, status: u32) -> u64 {
    (u64::from(status) << 32) | u64::from(in_consumed)
}

fn check_zstd_window_cap(src: &[u8]) -> Result<(), i32> {
    const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
    if src.len() < 5 || src[..4] != ZSTD_MAGIC {
        return Err(-EBADMSG);
    }
    let fhd = src[4];
    let single_segment = (fhd & 0x20) != 0;
    if !single_segment {
        if src.len() < 6 {
            return Err(-EBADMSG);
        }
        // RFC 8878 Section 3.1.1.1.2: Window_Descriptor byte
        let wd = src[5];
        let exponent = u32::from(wd >> 3);
        let mantissa = u64::from(wd & 7);
        let shift = 10 + exponent;
        if shift >= 63 {
            return Err(-E2BIG);
        }
        let window_base = 1u64 << shift;
        let window_size = window_base.saturating_add((window_base >> 3).saturating_mul(mantissa));
        if window_size > (1u64 << KWACCEL_MAX_ZSTD_WINDOW_LOG) {
            return Err(-E2BIG);
        }
    }
    Ok(())
}

#[inline]
fn write_u32_field<M: GuestMem>(mem: &M, desc_addr: usize, off: usize, val: u32) {
    mem.mem_write(desc_addr + off, &val.to_le_bytes());
}

#[inline]
fn write_u64_field<M: GuestMem>(mem: &M, desc_addr: usize, off: usize, val: u64) {
    mem.mem_write(desc_addr + off, &val.to_le_bytes());
}
