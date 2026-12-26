// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Nanocell Labs

//! Paravirt bare-metal crypto & compression offload engine (`/dev/kwaccel`).
//!
//! Implements the synchronous, non-suspending, SMP-safe host side of
//! `unkernel.wasm_driver_accel_op(desc_ptr: i64) -> i32`:
//!
//! - **SHA-256 / SHA-512** (one-shot and streaming) via hardware-accelerated `sha2`.
//! - **AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305** stateless AEAD seal/open
//!   (via `ring::aead` when `feature = "kwaccel-ring"` is enabled, with a verified
//!   constant-time pure-Rust fallback otherwise so `nanocell-os` builds with zero extra deps).
//! - **Streaming & one-shot compression**:
//!   - **Zstd** (one-shot + streaming `INIT`/`UPDATE`/`FINISH` via `zstd` when
//!     `feature = "kwaccel-zstd"` is enabled, or verified RFC 8878 pure-Rust codec otherwise,
//!     enforcing an 8 MiB max window cap).
//!   - **Zlib / Gzip / Raw Deflate** (one-shot + streaming `windowBits` via `flate2`).
//!   - **LZ4** (one-shot block + streaming LZ4 Frame with XXH32 checksums).
//! - **Asymmetric crypto offload**:
//!   - **X25519** RFC 7748 key agreement (constant-time pure-Rust Curve25519 Montgomery ladder).
//!   - **Ed25519** verify & sign, **ECDSA P-256** verify, and **RSA** PKCS#1/PSS verify
//!     (via `ring` hardware ASM when `feature = "kwaccel-ring"` is enabled).
//! - **Strict guest-memory bounds checks** on every descriptor and scatter-gather segment,
//!   resource caps (256 hash handles/VM, 64 streaming compression handles/VM, 16 MiB/op,
//!   64 KiB AAD), and **snapshot-safe** epoch invalidation (`-ESTALE` on pre-restore handles).

#![allow(unexpected_cfgs)]

use std::collections::HashMap;
use std::ops::Range;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256, Sha512};

use crate::wasm_os::sync_util::lock_or_recover;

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
#[cfg(feature = "kwaccel-ring")]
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
        let ring_asym_caps = if cfg!(feature = "kwaccel-ring") {
            KWACCEL_CAP_ED25519 | KWACCEL_CAP_ECDSA_P256 | KWACCEL_CAP_RSA_VERIFY
        } else {
            0
        };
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

    fn op_zstd_stream_step<M: GuestMem>(
        &self,
        mem: &M,
        desc_addr: usize,
        desc: &KwaccelDesc,
        is_finish: bool,
    ) -> Result<(), i32> {
        let in_sg = read_sg_list(mem, desc.in_sg_addr, desc.in_sg_count, desc.in_len)?;
        let out_sg = read_sg_list(mem, desc.out_sg_addr, desc.out_sg_count, desc.out_cap)?;
        let src = if desc.in_len > 0 {
            gather_sg(mem, &in_sg, desc.in_len as usize)
        } else {
            Vec::new()
        };
        let mut dst = vec![0u8; desc.out_cap as usize];
        let directive = if is_finish { 2 } else { desc.param };

        let (in_used, out_written, status) = {
            let mut tbl = lock_or_recover(&self.handles);
            self.check_handle_epoch(desc.handle)?;
            match tbl.entries.get_mut(&desc.handle).ok_or(-EBADF)? {
                StreamState::ZstdComp(s) => s.step(&src, &mut dst, directive)?,
                StreamState::ZstdDecomp(s) => s.step(&src, &mut dst, is_finish)?,
                _ => return Err(-EINVAL),
            }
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

    fn op_zlib_stream_step<M: GuestMem>(
        &self,
        mem: &M,
        desc_addr: usize,
        desc: &KwaccelDesc,
        is_finish: bool,
    ) -> Result<(), i32> {
        let in_sg = read_sg_list(mem, desc.in_sg_addr, desc.in_sg_count, desc.in_len)?;
        let out_sg = read_sg_list(mem, desc.out_sg_addr, desc.out_sg_count, desc.out_cap)?;
        let src = if desc.in_len > 0 {
            gather_sg(mem, &in_sg, desc.in_len as usize)
        } else {
            Vec::new()
        };
        let mut dst = vec![0u8; desc.out_cap as usize];
        let flush = if is_finish { 4 } else { desc.param };

        let (in_used, out_written, status) = {
            let mut tbl = lock_or_recover(&self.handles);
            self.check_handle_epoch(desc.handle)?;
            match tbl.entries.get_mut(&desc.handle).ok_or(-EBADF)? {
                StreamState::ZlibComp(s) => s.step(&src, &mut dst, flush)?,
                StreamState::ZlibDecomp(s) => s.step(&src, &mut dst, flush)?,
                _ => return Err(-EINVAL),
            }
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

    fn op_lz4f_stream_step<M: GuestMem>(
        &self,
        mem: &M,
        desc_addr: usize,
        desc: &KwaccelDesc,
        is_finish: bool,
    ) -> Result<(), i32> {
        let in_sg = read_sg_list(mem, desc.in_sg_addr, desc.in_sg_count, desc.in_len)?;
        let out_sg = read_sg_list(mem, desc.out_sg_addr, desc.out_sg_count, desc.out_cap)?;
        let src = if desc.in_len > 0 {
            gather_sg(mem, &in_sg, desc.in_len as usize)
        } else {
            Vec::new()
        };
        let mut dst = vec![0u8; desc.out_cap as usize];
        let directive = if is_finish { 2 } else { desc.param };

        let (in_used, out_written, status) = {
            let mut tbl = lock_or_recover(&self.handles);
            self.check_handle_epoch(desc.handle)?;
            match tbl.entries.get_mut(&desc.handle).ok_or(-EBADF)? {
                StreamState::Lz4fComp(s) => s.step(&src, &mut dst, directive)?,
                StreamState::Lz4fDecomp(s) => s.step(&src, &mut dst, is_finish)?,
                _ => return Err(-EINVAL),
            }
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
        asym_crypto::ed25519_verify(&pubkey, &msg, &sig)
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
        let sig = asym_crypto::ed25519_sign(&seed.0, &msg)?;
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
        let shared = ZeroizeArray(asym_crypto::x25519(&scalar.0, &peer)?);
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
        asym_crypto::ecdsa_p256_verify(desc.param, pubkey, &msg, sig)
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
        asym_crypto::rsa_verify(desc.param, n, e, &msg, sig)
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

#[cfg(feature = "kwaccel-zstd")]
fn map_zstd_err(code: usize) -> i32 {
    let name = zstd::zstd_safe::get_error_name(code);
    if name.contains("Destination buffer is too small") {
        -ENOSPC
    } else if name.contains("Frame requires too much memory") {
        -E2BIG
    } else {
        -EBADMSG
    }
}

#[inline]
fn write_u32_field<M: GuestMem>(mem: &M, desc_addr: usize, off: usize, val: u32) {
    mem.mem_write(desc_addr + off, &val.to_le_bytes());
}

#[inline]
fn write_u64_field<M: GuestMem>(mem: &M, desc_addr: usize, off: usize, val: u64) {
    mem.mem_write(desc_addr + off, &val.to_le_bytes());
}

// ---------------------------------------------------------------------------
// AEAD backend: `ring::aead` hardware ASM when `kwaccel-ring` is enabled,
// verified constant-time pure-Rust fallback otherwise.
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum AeadAlg {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

#[cfg(feature = "kwaccel-ring")]
fn aead_seal_in_place(
    alg: AeadAlg,
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    in_out: &mut [u8],
) -> Result<[u8; 16], i32> {
    let ring_alg = match alg {
        AeadAlg::Aes128Gcm => &ring::aead::AES_128_GCM,
        AeadAlg::Aes256Gcm => &ring::aead::AES_256_GCM,
        AeadAlg::ChaCha20Poly1305 => &ring::aead::CHACHA20_POLY1305,
    };
    let unbound = ring::aead::UnboundKey::new(ring_alg, key).map_err(|_| -EINVAL)?;
    let k = ring::aead::LessSafeKey::new(unbound);
    let n = ring::aead::Nonce::assume_unique_for_key(*nonce);
    let tag = k
        .seal_in_place_separate_tag(n, ring::aead::Aad::from(aad), in_out)
        .map_err(|_| -EIO)?;
    let mut out_tag = [0u8; 16];
    out_tag.copy_from_slice(tag.as_ref());
    Ok(out_tag)
}

#[cfg(feature = "kwaccel-ring")]
fn aead_open_in_place(
    alg: AeadAlg,
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    in_out: &mut [u8],
    tag: &[u8; 16],
) -> Result<(), i32> {
    let ring_alg = match alg {
        AeadAlg::Aes128Gcm => &ring::aead::AES_128_GCM,
        AeadAlg::Aes256Gcm => &ring::aead::AES_256_GCM,
        AeadAlg::ChaCha20Poly1305 => &ring::aead::CHACHA20_POLY1305,
    };
    let unbound = ring::aead::UnboundKey::new(ring_alg, key).map_err(|_| -EINVAL)?;
    let k = ring::aead::LessSafeKey::new(unbound);
    let n = ring::aead::Nonce::assume_unique_for_key(*nonce);
    let t = ring::aead::Tag::from(*tag);
    k.open_in_place_separate_tag(n, ring::aead::Aad::from(aad), t, in_out, 0..)
        .map_err(|_| -EBADMSG)?;
    Ok(())
}

#[cfg(not(feature = "kwaccel-ring"))]
fn aead_seal_in_place(
    alg: AeadAlg,
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    in_out: &mut [u8],
) -> Result<[u8; 16], i32> {
    match alg {
        AeadAlg::Aes128Gcm | AeadAlg::Aes256Gcm => Ok(soft_aes_gcm::seal(key, nonce, aad, in_out)),
        AeadAlg::ChaCha20Poly1305 => {
            let k: &[u8; 32] = key.try_into().map_err(|_| -EINVAL)?;
            Ok(soft_chacha20_poly1305::seal(k, nonce, aad, in_out))
        }
    }
}

#[cfg(not(feature = "kwaccel-ring"))]
fn aead_open_in_place(
    alg: AeadAlg,
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    in_out: &mut [u8],
    tag: &[u8; 16],
) -> Result<(), i32> {
    let ok = match alg {
        AeadAlg::Aes128Gcm | AeadAlg::Aes256Gcm => {
            soft_aes_gcm::open(key, nonce, aad, in_out, tag)
        }
        AeadAlg::ChaCha20Poly1305 => {
            let k: &[u8; 32] = key.try_into().map_err(|_| -EINVAL)?;
            soft_chacha20_poly1305::open(k, nonce, aad, in_out, tag)
        }
    };
    if ok { Ok(()) } else { Err(-EBADMSG) }
}

#[cfg(not(feature = "kwaccel-ring"))]
#[inline]
fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// Pure-Rust AES-128/256-GCM (NIST FIPS 197 + SP 800-38D) fallback
// ---------------------------------------------------------------------------

#[cfg(not(feature = "kwaccel-ring"))]
mod soft_aes_gcm {
    use super::ct_eq_16;

    const SBOX: [u8; 256] = [
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab,
        0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4,
        0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71,
        0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
        0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6,
        0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb,
        0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45,
        0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
        0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44,
        0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a,
        0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49,
        0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
        0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08, 0xba, 0x78, 0x25,
        0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e,
        0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1,
        0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb,
        0x16,
    ];

    const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

    struct AesKey {
        rounds: usize,
        rk: [[u8; 16]; 15],
    }

    impl AesKey {
        fn new(key: &[u8]) -> Self {
            let nk = key.len() / 4; // 4 (AES-128) or 8 (AES-256)
            let rounds = nk + 6; // 10 or 14
            let mut w = [[0u8; 4]; 60];
            for i in 0..nk {
                w[i].copy_from_slice(&key[4 * i..4 * i + 4]);
            }
            for i in nk..(4 * (rounds + 1)) {
                let mut temp = w[i - 1];
                if i % nk == 0 {
                    temp = [
                        SBOX[temp[1] as usize] ^ RCON[(i / nk) - 1],
                        SBOX[temp[2] as usize],
                        SBOX[temp[3] as usize],
                        SBOX[temp[0] as usize],
                    ];
                } else if nk == 8 && i % nk == 4 {
                    temp = [
                        SBOX[temp[0] as usize],
                        SBOX[temp[1] as usize],
                        SBOX[temp[2] as usize],
                        SBOX[temp[3] as usize],
                    ];
                }
                for j in 0..4 {
                    w[i][j] = w[i - nk][j] ^ temp[j];
                }
            }
            let mut rk = [[0u8; 16]; 15];
            for r in 0..=rounds {
                for c in 0..4 {
                    rk[r][4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
                }
            }
            Self { rounds, rk }
        }

        #[inline]
        fn xtime(x: u8) -> u8 {
            (x << 1) ^ (0x1b & 0u8.wrapping_sub(x >> 7))
        }

        fn encrypt_block(&self, input: [u8; 16]) -> [u8; 16] {
            let mut s = input;
            for i in 0..16 {
                s[i] ^= self.rk[0][i];
            }
            for r in 1..=self.rounds {
                // SubBytes + ShiftRows
                let t = [
                    SBOX[s[0] as usize],
                    SBOX[s[5] as usize],
                    SBOX[s[10] as usize],
                    SBOX[s[15] as usize],
                    SBOX[s[4] as usize],
                    SBOX[s[9] as usize],
                    SBOX[s[14] as usize],
                    SBOX[s[3] as usize],
                    SBOX[s[8] as usize],
                    SBOX[s[13] as usize],
                    SBOX[s[2] as usize],
                    SBOX[s[7] as usize],
                    SBOX[s[12] as usize],
                    SBOX[s[1] as usize],
                    SBOX[s[6] as usize],
                    SBOX[s[11] as usize],
                ];
                if r < self.rounds {
                    for c in 0..4 {
                        let o = 4 * c;
                        let (a0, a1, a2, a3) = (t[o], t[o + 1], t[o + 2], t[o + 3]);
                        let x = a0 ^ a1 ^ a2 ^ a3;
                        s[o] = a0 ^ x ^ Self::xtime(a0 ^ a1) ^ self.rk[r][o];
                        s[o + 1] = a1 ^ x ^ Self::xtime(a1 ^ a2) ^ self.rk[r][o + 1];
                        s[o + 2] = a2 ^ x ^ Self::xtime(a2 ^ a3) ^ self.rk[r][o + 2];
                        s[o + 3] = a3 ^ x ^ Self::xtime(a3 ^ a0) ^ self.rk[r][o + 3];
                    }
                } else {
                    for i in 0..16 {
                        s[i] = t[i] ^ self.rk[r][i];
                    }
                }
            }
            s
        }
    }

    #[inline]
    fn gf_mul(x: u128, y: u128) -> u128 {
        const R: u128 = 0xe100_0000_0000_0000_0000_0000_0000_0000;
        let mut z = 0u128;
        let mut v = y;
        for i in 0..128 {
            let bit = (x >> (127 - i)) & 1;
            z ^= v & 0u128.wrapping_sub(bit);
            let lsb = v & 1;
            v >>= 1;
            v ^= R & 0u128.wrapping_sub(lsb);
        }
        z
    }

    fn ghash_update(h: u128, mut acc: u128, data: &[u8]) -> u128 {
        let mut chunks = data.chunks_exact(16);
        for blk in &mut chunks {
            let b = u128::from_be_bytes(blk.try_into().unwrap());
            acc = gf_mul(acc ^ b, h);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let mut last = [0u8; 16];
            last[..rem.len()].copy_from_slice(rem);
            acc = gf_mul(acc ^ u128::from_be_bytes(last), h);
        }
        acc
    }

    fn compute_tag(aes: &AesKey, h: u128, j0: [u8; 16], aad: &[u8], ct: &[u8]) -> [u8; 16] {
        let mut acc = 0u128;
        acc = ghash_update(h, acc, aad);
        acc = ghash_update(h, acc, ct);
        let mut lengths = [0u8; 16];
        lengths[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
        lengths[8..].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
        acc = gf_mul(acc ^ u128::from_be_bytes(lengths), h);
        let s = u128::from_be_bytes(aes.encrypt_block(j0));
        (acc ^ s).to_be_bytes()
    }

    fn gctr(aes: &AesKey, j0: [u8; 16], data: &mut [u8]) {
        let mut ctr_block = j0;
        let mut ctr = u32::from_be_bytes(ctr_block[12..16].try_into().unwrap());
        for chunk in data.chunks_mut(16) {
            ctr = ctr.wrapping_add(1);
            ctr_block[12..16].copy_from_slice(&ctr.to_be_bytes());
            let ks = aes.encrypt_block(ctr_block);
            for (b, k) in chunk.iter_mut().zip(ks.iter()) {
                *b ^= *k;
            }
        }
    }

    pub(super) fn seal(key: &[u8], nonce: &[u8; 12], aad: &[u8], in_out: &mut [u8]) -> [u8; 16] {
        let aes = AesKey::new(key);
        let h = u128::from_be_bytes(aes.encrypt_block([0u8; 16]));
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[15] = 1;
        gctr(&aes, j0, in_out);
        compute_tag(&aes, h, j0, aad, in_out)
    }

    pub(super) fn open(
        key: &[u8],
        nonce: &[u8; 12],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &[u8; 16],
    ) -> bool {
        let aes = AesKey::new(key);
        let h = u128::from_be_bytes(aes.encrypt_block([0u8; 16]));
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[15] = 1;
        let expected = compute_tag(&aes, h, j0, aad, in_out);
        if !ct_eq_16(&expected, tag) {
            return false;
        }
        gctr(&aes, j0, in_out);
        true
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust ChaCha20-Poly1305 (RFC 8439) fallback
// ---------------------------------------------------------------------------

#[cfg(not(feature = "kwaccel-ring"))]
mod soft_chacha20_poly1305 {
    use super::ct_eq_16;

    #[inline]
    fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(7);
    }

    fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
        let mut st = [0u32; 16];
        st[0] = 0x6170_7865;
        st[1] = 0x3320_646e;
        st[2] = 0x7962_2d32;
        st[3] = 0x6b20_6574;
        for i in 0..8 {
            st[4 + i] = u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().unwrap());
        }
        st[12] = counter;
        st[13] = u32::from_le_bytes(nonce[0..4].try_into().unwrap());
        st[14] = u32::from_le_bytes(nonce[4..8].try_into().unwrap());
        st[15] = u32::from_le_bytes(nonce[8..12].try_into().unwrap());

        let mut w = st;
        for _ in 0..10 {
            qr(&mut w, 0, 4, 8, 12);
            qr(&mut w, 1, 5, 9, 13);
            qr(&mut w, 2, 6, 10, 14);
            qr(&mut w, 3, 7, 11, 15);
            qr(&mut w, 0, 5, 10, 15);
            qr(&mut w, 1, 6, 11, 12);
            qr(&mut w, 2, 7, 8, 13);
            qr(&mut w, 3, 4, 9, 14);
        }
        let mut out = [0u8; 64];
        for i in 0..16 {
            out[4 * i..4 * i + 4].copy_from_slice(&w[i].wrapping_add(st[i]).to_le_bytes());
        }
        out
    }

    fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], data: &mut [u8]) {
        let mut ctr = 1u32;
        for chunk in data.chunks_mut(64) {
            let ks = chacha20_block(key, ctr, nonce);
            ctr = ctr.wrapping_add(1);
            for (b, k) in chunk.iter_mut().zip(ks.iter()) {
                *b ^= *k;
            }
        }
    }

    struct Poly1305 {
        r: [u64; 5],
        h: [u64; 5],
        pad: [u64; 4],
    }

    impl Poly1305 {
        fn new(otk: &[u8; 32]) -> Self {
            let mut r_bytes = [0u8; 16];
            r_bytes.copy_from_slice(&otk[..16]);
            r_bytes[3] &= 15;
            r_bytes[7] &= 15;
            r_bytes[11] &= 15;
            r_bytes[15] &= 15;
            r_bytes[4] &= 252;
            r_bytes[8] &= 252;
            r_bytes[12] &= 252;

            let t0 = u64::from(u32::from_le_bytes(r_bytes[0..4].try_into().unwrap()));
            let t1 = u64::from(u32::from_le_bytes(r_bytes[4..8].try_into().unwrap()));
            let t2 = u64::from(u32::from_le_bytes(r_bytes[8..12].try_into().unwrap()));
            let t3 = u64::from(u32::from_le_bytes(r_bytes[12..16].try_into().unwrap()));

            let r = [
                t0 & 0x03ff_ffff,
                ((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff,
                ((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff,
                ((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff,
                (t3 >> 8) & 0x03ff_ffff,
            ];
            let pad = [
                u64::from(u32::from_le_bytes(otk[16..20].try_into().unwrap())),
                u64::from(u32::from_le_bytes(otk[20..24].try_into().unwrap())),
                u64::from(u32::from_le_bytes(otk[24..28].try_into().unwrap())),
                u64::from(u32::from_le_bytes(otk[28..32].try_into().unwrap())),
            ];
            Self { r, h: [0; 5], pad }
        }

        fn block(&mut self, msg: &[u8; 16], hibit: u64) {
            let t0 = u64::from(u32::from_le_bytes(msg[0..4].try_into().unwrap()));
            let t1 = u64::from(u32::from_le_bytes(msg[4..8].try_into().unwrap()));
            let t2 = u64::from(u32::from_le_bytes(msg[8..12].try_into().unwrap()));
            let t3 = u64::from(u32::from_le_bytes(msg[12..16].try_into().unwrap()));

            let h0 = self.h[0] + (t0 & 0x03ff_ffff);
            let h1 = self.h[1] + (((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff);
            let h2 = self.h[2] + (((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff);
            let h3 = self.h[3] + (((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff);
            let h4 = self.h[4] + (t3 >> 8) + hibit;

            let [r0, r1, r2, r3, r4] = self.r;
            let (s1, s2, s3, s4) = (r1 * 5, r2 * 5, r3 * 5, r4 * 5);

            let mut d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
            let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
            let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
            let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
            let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

            let mut c = d0 >> 26;
            d0 &= 0x03ff_ffff;
            d1 += c;
            c = d1 >> 26;
            d1 &= 0x03ff_ffff;
            d2 += c;
            c = d2 >> 26;
            d2 &= 0x03ff_ffff;
            d3 += c;
            c = d3 >> 26;
            d3 &= 0x03ff_ffff;
            d4 += c;
            c = d4 >> 26;
            d4 &= 0x03ff_ffff;
            d0 += c * 5;
            c = d0 >> 26;
            d0 &= 0x03ff_ffff;
            d1 += c;

            self.h = [d0, d1, d2, d3, d4];
        }

        fn update_padded(&mut self, data: &[u8]) {
            let mut chunks = data.chunks_exact(16);
            for blk in &mut chunks {
                self.block(blk.try_into().unwrap(), 1 << 24);
            }
            let rem = chunks.remainder();
            if !rem.is_empty() {
                let mut padded = [0u8; 16];
                padded[..rem.len()].copy_from_slice(rem);
                // RFC 8439 AEAD pads with zeros to 16-byte boundary before Poly1305.
                self.block(&padded, 1 << 24);
            }
        }

        fn finalize(mut self) -> [u8; 16] {
            let mut c = self.h[1] >> 26;
            self.h[1] &= 0x03ff_ffff;
            self.h[2] += c;
            c = self.h[2] >> 26;
            self.h[2] &= 0x03ff_ffff;
            self.h[3] += c;
            c = self.h[3] >> 26;
            self.h[3] &= 0x03ff_ffff;
            self.h[4] += c;
            c = self.h[4] >> 26;
            self.h[4] &= 0x03ff_ffff;
            self.h[0] += c * 5;
            c = self.h[0] >> 26;
            self.h[0] &= 0x03ff_ffff;
            self.h[1] += c;

            // Compute h + 5 - 2^130
            let mut g0 = self.h[0] + 5;
            c = g0 >> 26;
            g0 &= 0x03ff_ffff;
            let mut g1 = self.h[1] + c;
            c = g1 >> 26;
            g1 &= 0x03ff_ffff;
            let mut g2 = self.h[2] + c;
            c = g2 >> 26;
            g2 &= 0x03ff_ffff;
            let mut g3 = self.h[3] + c;
            c = g3 >> 26;
            g3 &= 0x03ff_ffff;
            let g4 = self.h[4].wrapping_add(c).wrapping_sub(1 << 26);

            let mask = (g4 >> 63).wrapping_sub(1); // all 1s if h >= p, else 0
            let nmask = !mask;
            let h0 = (self.h[0] & nmask) | (g0 & mask);
            let h1 = (self.h[1] & nmask) | (g1 & mask);
            let h2 = (self.h[2] & nmask) | (g2 & mask);
            let h3 = (self.h[3] & nmask) | (g3 & mask);
            let h4 = (self.h[4] & nmask) | (g4 & mask);

            let f0 = ((h0) | (h1 << 26)) & 0xffff_ffff;
            let f1 = ((h1 >> 6) | (h2 << 20)) & 0xffff_ffff;
            let f2 = ((h2 >> 12) | (h3 << 14)) & 0xffff_ffff;
            let f3 = ((h3 >> 18) | (h4 << 8)) & 0xffff_ffff;

            let mut acc = f0 + self.pad[0];
            let o0 = acc as u32;
            acc = f1 + self.pad[1] + (acc >> 32);
            let o1 = acc as u32;
            acc = f2 + self.pad[2] + (acc >> 32);
            let o2 = acc as u32;
            acc = f3 + self.pad[3] + (acc >> 32);
            let o3 = acc as u32;

            let mut tag = [0u8; 16];
            tag[0..4].copy_from_slice(&o0.to_le_bytes());
            tag[4..8].copy_from_slice(&o1.to_le_bytes());
            tag[8..12].copy_from_slice(&o2.to_le_bytes());
            tag[12..16].copy_from_slice(&o3.to_le_bytes());
            tag
        }
    }

    fn compute_tag(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
        let block0 = chacha20_block(key, 0, nonce);
        let otk: &[u8; 32] = block0[..32].try_into().unwrap();
        let mut poly = Poly1305::new(otk);
        poly.update_padded(aad);
        poly.update_padded(ct);
        let mut lengths = [0u8; 16];
        lengths[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
        lengths[8..].copy_from_slice(&(ct.len() as u64).to_le_bytes());
        poly.block(&lengths, 1 << 24);
        poly.finalize()
    }

    pub(super) fn seal(
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        in_out: &mut [u8],
    ) -> [u8; 16] {
        chacha20_xor(key, nonce, in_out);
        compute_tag(key, nonce, aad, in_out)
    }

    pub(super) fn open(
        key: &[u8; 32],
        nonce: &[u8; 12],
        aad: &[u8],
        in_out: &mut [u8],
        tag: &[u8; 16],
    ) -> bool {
        let expected = compute_tag(key, nonce, aad, in_out);
        if !ct_eq_16(&expected, tag) {
            return false;
        }
        chacha20_xor(key, nonce, in_out);
        true
    }
}

// ---------------------------------------------------------------------------
// Streaming Zlib / Gzip / Raw Deflate engine (flate2, supports all windowBits)
// ---------------------------------------------------------------------------

mod zlib_stream {
    use super::{EBADMSG, EINVAL, KWACCEL_STREAM_EOF, KWACCEL_STREAM_MORE_OUT};
    use flate2::{Compress, Compression, Crc, Decompress, FlushCompress, FlushDecompress, Status};

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Wrapper {
        Raw,
        Zlib,
        Gzip,
    }

    pub(super) struct ZlibCompStream {
        wrapper: Wrapper,
        inner: Compress,
        crc: Crc,
        pending_out: Vec<u8>,
        pending_pos: usize,
        deflate_done: bool,
    }

    impl ZlibCompStream {
        pub(super) fn new(packed_param: i32) -> Result<Self, i32> {
            let level_raw = (packed_param & 0xFF) as i8 as i32;
            let wbits_raw = ((packed_param >> 8) & 0xFF) as i8 as i32;
            let level = match level_raw {
                -1 => Compression::default(),
                0..=9 => Compression::new(level_raw as u32),
                _ => return Err(-EINVAL),
            };
            let wrapper = match wbits_raw {
                0 | 8..=15 => Wrapper::Zlib,
                -15..=-8 => Wrapper::Raw,
                24..=31 => Wrapper::Gzip,
                _ => return Err(-EINVAL),
            };
            let inner = Compress::new(level, wrapper == Wrapper::Zlib);
            let mut pending_out = Vec::new();
            if wrapper == Wrapper::Gzip {
                // Standard 10-byte RFC 1952 gzip header (CM=deflate, OS=unknown)
                pending_out.extend_from_slice(&[
                    0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF,
                ]);
            }
            Ok(Self {
                wrapper,
                inner,
                crc: Crc::new(),
                pending_out,
                pending_pos: 0,
                deflate_done: false,
            })
        }

        fn drain_pending(&mut self, dst: &mut [u8]) -> usize {
            let avail = self.pending_out.len().saturating_sub(self.pending_pos);
            if avail == 0 || dst.is_empty() {
                return 0;
            }
            let n = avail.min(dst.len());
            dst[..n].copy_from_slice(&self.pending_out[self.pending_pos..self.pending_pos + n]);
            self.pending_pos += n;
            if self.pending_pos == self.pending_out.len() {
                self.pending_out.clear();
                self.pending_pos = 0;
            }
            n
        }

        pub(super) fn step(
            &mut self,
            input: &[u8],
            output: &mut [u8],
            flush_param: i32,
        ) -> Result<(usize, usize, u32), i32> {
            let flush = match flush_param {
                0 => FlushCompress::None,
                1 => FlushCompress::Partial,
                2 => FlushCompress::Sync,
                3 => FlushCompress::Full,
                4 => FlushCompress::Finish,
                _ => return Err(-EINVAL),
            };

            let mut out_pos = self.drain_pending(output);
            if self.pending_pos < self.pending_out.len() {
                return Ok((0, out_pos, KWACCEL_STREAM_MORE_OUT));
            }
            if self.deflate_done {
                return Ok((0, out_pos, KWACCEL_STREAM_EOF));
            }

            let mut in_pos = 0usize;
            while out_pos < output.len() {
                let before_in = self.inner.total_in();
                let before_out = self.inner.total_out();
                let st = self
                    .inner
                    .compress(&input[in_pos..], &mut output[out_pos..], flush)
                    .map_err(|_| -EBADMSG)?;
                let consumed = (self.inner.total_in() - before_in) as usize;
                let produced = (self.inner.total_out() - before_out) as usize;
                if self.wrapper == Wrapper::Gzip && consumed > 0 {
                    self.crc.update(&input[in_pos..in_pos + consumed]);
                }
                in_pos += consumed;
                out_pos += produced;

                match st {
                    Status::StreamEnd => {
                        self.deflate_done = true;
                        if self.wrapper == Wrapper::Gzip {
                            self.pending_out.extend_from_slice(&self.crc.sum().to_le_bytes());
                            self.pending_out
                                .extend_from_slice(&self.crc.amount().to_le_bytes());
                            out_pos += self.drain_pending(&mut output[out_pos..]);
                        }
                        break;
                    }
                    Status::Ok => {
                        if consumed == 0 && produced == 0 {
                            break;
                        }
                        if in_pos == input.len() && flush == FlushCompress::None {
                            break;
                        }
                    }
                    Status::BufError => break,
                }
            }

            let status = if self.deflate_done && self.pending_pos == self.pending_out.len() {
                KWACCEL_STREAM_EOF
            } else if self.pending_pos < self.pending_out.len()
                || (flush == FlushCompress::Finish && !self.deflate_done)
            {
                KWACCEL_STREAM_MORE_OUT
            } else {
                0
            };
            Ok((in_pos, out_pos, status))
        }
    }

    enum GzipHeaderPhase {
        Fixed,
        ExtraLen,
        ExtraData(usize),
        Fname,
        Fcomment,
        Fhcrc,
        Done,
    }

    struct GzipHeaderParser {
        phase: GzipHeaderPhase,
        buf: [u8; 10],
        buf_len: usize,
        flg: u8,
    }

    impl GzipHeaderParser {
        fn new() -> Self {
            Self {
                phase: GzipHeaderPhase::Fixed,
                buf: [0u8; 10],
                buf_len: 0,
                flg: 0,
            }
        }

        fn advance_after_fixed(&mut self) {
            if (self.flg & 0x04) != 0 {
                self.phase = GzipHeaderPhase::ExtraLen;
                self.buf_len = 0;
            } else if (self.flg & 0x08) != 0 {
                self.phase = GzipHeaderPhase::Fname;
            } else if (self.flg & 0x10) != 0 {
                self.phase = GzipHeaderPhase::Fcomment;
            } else if (self.flg & 0x02) != 0 {
                self.phase = GzipHeaderPhase::Fhcrc;
                self.buf_len = 0;
            } else {
                self.phase = GzipHeaderPhase::Done;
            }
        }

        fn advance_after_extra(&mut self) {
            if (self.flg & 0x08) != 0 {
                self.phase = GzipHeaderPhase::Fname;
            } else if (self.flg & 0x10) != 0 {
                self.phase = GzipHeaderPhase::Fcomment;
            } else if (self.flg & 0x02) != 0 {
                self.phase = GzipHeaderPhase::Fhcrc;
                self.buf_len = 0;
            } else {
                self.phase = GzipHeaderPhase::Done;
            }
        }

        fn advance_after_fname(&mut self) {
            if (self.flg & 0x10) != 0 {
                self.phase = GzipHeaderPhase::Fcomment;
            } else if (self.flg & 0x02) != 0 {
                self.phase = GzipHeaderPhase::Fhcrc;
                self.buf_len = 0;
            } else {
                self.phase = GzipHeaderPhase::Done;
            }
        }

        fn advance_after_fcomment(&mut self) {
            if (self.flg & 0x02) != 0 {
                self.phase = GzipHeaderPhase::Fhcrc;
                self.buf_len = 0;
            } else {
                self.phase = GzipHeaderPhase::Done;
            }
        }

        /// Returns `(bytes_consumed, header_done)`.
        fn feed(&mut self, input: &[u8]) -> Result<(usize, bool), i32> {
            let mut pos = 0usize;
            while pos < input.len() {
                match self.phase {
                    GzipHeaderPhase::Fixed => {
                        let need = 10 - self.buf_len;
                        let take = need.min(input.len() - pos);
                        self.buf[self.buf_len..self.buf_len + take]
                            .copy_from_slice(&input[pos..pos + take]);
                        self.buf_len += take;
                        pos += take;
                        if self.buf_len == 10 {
                            if self.buf[0] != 0x1F || self.buf[1] != 0x8B || self.buf[2] != 0x08 {
                                return Err(-EBADMSG);
                            }
                            if (self.buf[3] & 0xE0) != 0 {
                                return Err(-EBADMSG);
                            }
                            self.flg = self.buf[3];
                            self.advance_after_fixed();
                        }
                    }
                    GzipHeaderPhase::ExtraLen => {
                        let need = 2 - self.buf_len;
                        let take = need.min(input.len() - pos);
                        self.buf[self.buf_len..self.buf_len + take]
                            .copy_from_slice(&input[pos..pos + take]);
                        self.buf_len += take;
                        pos += take;
                        if self.buf_len == 2 {
                            let xlen = usize::from(u16::from_le_bytes([self.buf[0], self.buf[1]]));
                            if xlen == 0 {
                                self.advance_after_extra();
                            } else {
                                self.phase = GzipHeaderPhase::ExtraData(xlen);
                            }
                        }
                    }
                    GzipHeaderPhase::ExtraData(rem) => {
                        let take = rem.min(input.len() - pos);
                        pos += take;
                        if take == rem {
                            self.advance_after_extra();
                        } else {
                            self.phase = GzipHeaderPhase::ExtraData(rem - take);
                        }
                    }
                    GzipHeaderPhase::Fname => {
                        let b = input[pos];
                        pos += 1;
                        if b == 0 {
                            self.advance_after_fname();
                        }
                    }
                    GzipHeaderPhase::Fcomment => {
                        let b = input[pos];
                        pos += 1;
                        if b == 0 {
                            self.advance_after_fcomment();
                        }
                    }
                    GzipHeaderPhase::Fhcrc => {
                        let need = 2 - self.buf_len;
                        let take = need.min(input.len() - pos);
                        self.buf_len += take;
                        pos += take;
                        if self.buf_len == 2 {
                            self.phase = GzipHeaderPhase::Done;
                        }
                    }
                    GzipHeaderPhase::Done => return Ok((pos, true)),
                }
            }
            Ok((pos, matches!(self.phase, GzipHeaderPhase::Done)))
        }
    }

    enum DecompPhase {
        AutoDetect { probe: [u8; 2], probe_len: usize },
        GzipHeader(GzipHeaderParser),
        Inflate,
        GzipTrailer { buf: [u8; 8], len: usize },
        Done,
    }

    pub(super) struct ZlibDecompStream {
        wrapper: Wrapper,
        inner: Decompress,
        crc: Crc,
        phase: DecompPhase,
        replay_buf: [u8; 2],
        replay_pos: usize,
        replay_len: usize,
    }

    impl ZlibDecompStream {
        pub(super) fn new(wbits: i32) -> Result<Self, i32> {
            let (wrapper, inner, phase) = match wbits {
                0 | 8..=15 => (Wrapper::Zlib, Decompress::new(true), DecompPhase::Inflate),
                -15..=-8 => (Wrapper::Raw, Decompress::new(false), DecompPhase::Inflate),
                24..=31 => (
                    Wrapper::Gzip,
                    Decompress::new(false),
                    DecompPhase::GzipHeader(GzipHeaderParser::new()),
                ),
                40..=47 => (
                    Wrapper::Zlib,
                    Decompress::new(true),
                    DecompPhase::AutoDetect {
                        probe: [0; 2],
                        probe_len: 0,
                    },
                ),
                _ => return Err(-EINVAL),
            };
            Ok(Self {
                wrapper,
                inner,
                crc: Crc::new(),
                phase,
                replay_buf: [0; 2],
                replay_pos: 0,
                replay_len: 0,
            })
        }

        pub(super) fn step(
            &mut self,
            input: &[u8],
            output: &mut [u8],
            flush_param: i32,
        ) -> Result<(usize, usize, u32), i32> {
            let flush = match flush_param {
                0 => FlushDecompress::None,
                1..=3 => FlushDecompress::Sync,
                4 => FlushDecompress::Finish,
                _ => return Err(-EINVAL),
            };

            let mut in_pos = 0usize;
            let mut out_pos = 0usize;

            loop {
                match &mut self.phase {
                    DecompPhase::Done => {
                        return Ok((in_pos, out_pos, KWACCEL_STREAM_EOF));
                    }
                    DecompPhase::AutoDetect { probe, probe_len } => {
                        let need = 2 - *probe_len;
                        let take = need.min(input.len() - in_pos);
                        probe[*probe_len..*probe_len + take]
                            .copy_from_slice(&input[in_pos..in_pos + take]);
                        *probe_len += take;
                        in_pos += take;
                        if *probe_len < 2 {
                            return Ok((in_pos, out_pos, 0));
                        }
                        let p = *probe;
                        if p[0] == 0x1F && p[1] == 0x8B {
                            self.wrapper = Wrapper::Gzip;
                            self.inner = Decompress::new(false);
                            let mut parser = GzipHeaderParser::new();
                            let _ = parser.feed(&p)?;
                            self.phase = DecompPhase::GzipHeader(parser);
                        } else {
                            self.wrapper = Wrapper::Zlib;
                            self.inner = Decompress::new(true);
                            self.replay_buf = p;
                            self.replay_pos = 0;
                            self.replay_len = 2;
                            self.phase = DecompPhase::Inflate;
                        }
                    }
                    DecompPhase::GzipHeader(parser) => {
                        let (used, done) = parser.feed(&input[in_pos..])?;
                        in_pos += used;
                        if done {
                            self.phase = DecompPhase::Inflate;
                        } else {
                            return Ok((in_pos, out_pos, 0));
                        }
                    }
                    DecompPhase::Inflate => {
                        if output.len() == out_pos && flush != FlushDecompress::Finish {
                            break;
                        }
                        let using_replay = self.replay_pos < self.replay_len;
                        let src_slice = if using_replay {
                            &self.replay_buf[self.replay_pos..self.replay_len]
                        } else {
                            &input[in_pos..]
                        };
                        let before_in = self.inner.total_in();
                        let before_out = self.inner.total_out();
                        let st = self
                            .inner
                            .decompress(src_slice, &mut output[out_pos..], flush)
                            .map_err(|_| -EBADMSG)?;
                        let consumed = (self.inner.total_in() - before_in) as usize;
                        let produced = (self.inner.total_out() - before_out) as usize;
                        if using_replay {
                            self.replay_pos += consumed;
                        } else {
                            in_pos += consumed;
                        }
                        if self.wrapper == Wrapper::Gzip && produced > 0 {
                            self.crc.update(&output[out_pos..out_pos + produced]);
                        }
                        out_pos += produced;

                        match st {
                            Status::StreamEnd => {
                                if self.wrapper == Wrapper::Gzip {
                                    self.phase = DecompPhase::GzipTrailer {
                                        buf: [0; 8],
                                        len: 0,
                                    };
                                } else {
                                    self.phase = DecompPhase::Done;
                                    return Ok((in_pos, out_pos, KWACCEL_STREAM_EOF));
                                }
                            }
                            Status::Ok => {
                                if consumed == 0 && produced == 0 {
                                    break;
                                }
                                if out_pos == output.len() {
                                    break;
                                }
                            }
                            Status::BufError => break,
                        }
                    }
                    DecompPhase::GzipTrailer { buf, len } => {
                        let need = 8 - *len;
                        let take = need.min(input.len() - in_pos);
                        buf[*len..*len + take].copy_from_slice(&input[in_pos..in_pos + take]);
                        *len += take;
                        in_pos += take;
                        if *len == 8 {
                            let expected_crc = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
                            let expected_sz = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
                            if expected_crc != self.crc.sum() || expected_sz != self.crc.amount() {
                                return Err(-EBADMSG);
                            }
                            self.phase = DecompPhase::Done;
                            return Ok((in_pos, out_pos, KWACCEL_STREAM_EOF));
                        }
                        return Ok((in_pos, out_pos, 0));
                    }
                }
            }

            let status = if matches!(self.phase, DecompPhase::Done) {
                KWACCEL_STREAM_EOF
            } else if out_pos == output.len() && in_pos < input.len() {
                KWACCEL_STREAM_MORE_OUT
            } else {
                0
            };
            Ok((in_pos, out_pos, status))
        }
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust LZ4 Block + LZ4 Frame (XXH32) Codec
// ---------------------------------------------------------------------------

mod lz4_codec {
    use super::{EBADMSG, EINVAL, ENOSPC, EOPNOTSUPP, KWACCEL_STREAM_EOF, KWACCEL_STREAM_MORE_OUT};

    const LZ4F_MAGIC: u32 = 0x184D_2204;
    const LZ4F_SKIPPABLE_BASE: u32 = 0x184D_2A50;
    const LZ4F_SKIPPABLE_MASK: u32 = 0xFFFF_FFF0;
    const LZ4_HASH_LOG: usize = 12;
    const LZ4_HASH_SIZE: usize = 1 << LZ4_HASH_LOG;
    const MIN_MATCH: usize = 4;
    const LAST_LITERALS: usize = 5;
    const MF_LIMIT: usize = 12;

    #[inline]
    fn read_u32_le(b: &[u8], i: usize) -> u32 {
        u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
    }

    #[inline]
    fn hash4(v: u32) -> usize {
        (v.wrapping_mul(2_654_435_761) >> (32 - LZ4_HASH_LOG)) as usize
    }

    fn write_len(dst: &mut [u8], mut out_pos: usize, mut len: usize) -> Result<usize, i32> {
        while len >= 255 {
            if out_pos >= dst.len() {
                return Err(-ENOSPC);
            }
            dst[out_pos] = 255;
            out_pos += 1;
            len -= 255;
        }
        if out_pos >= dst.len() {
            return Err(-ENOSPC);
        }
        dst[out_pos] = len as u8;
        Ok(out_pos + 1)
    }

    /// Standard LZ4 block compression (compatible with `LZ4_compress_default` / `LZ4_compress_fast`).
    pub(super) fn compress_block(src: &[u8], dst: &mut [u8], accel: u32) -> Result<usize, i32> {
        let n = src.len();
        if n == 0 {
            return Ok(0);
        }
        let mut out_pos = 0usize;
        let mut anchor = 0usize;

        if n >= MF_LIMIT {
            let mut table = [u32::MAX; LZ4_HASH_SIZE];
            let mflimit = n - MF_LIMIT;
            let match_limit = n - LAST_LITERALS;
            let mut ip;
            let step_base = (accel.clamp(1, 65_537) as usize) << 6;

            table[hash4(read_u32_le(src, 0))] = 0;
            ip = 1;

            'outer: while ip <= mflimit {
                let mut skip = step_base;
                let match_pos;
                loop {
                    let h = hash4(read_u32_le(src, ip));
                    let cand = table[h];
                    table[h] = ip as u32;
                    if cand != u32::MAX {
                        let c = cand as usize;
                        if ip - c <= 65_535 && read_u32_le(src, c) == read_u32_le(src, ip) {
                            match_pos = c;
                            break;
                        }
                    }
                    let step = skip >> 6;
                    skip += 1;
                    ip += step;
                    if ip > mflimit {
                        break 'outer;
                    }
                }

                // Extend match forward
                let mut ml = MIN_MATCH;
                while ip + ml < match_limit && src[match_pos + ml] == src[ip + ml] {
                    ml += 1;
                }

                // Emit token + literals + offset + matchlen
                let lit_len = ip - anchor;
                let ml_enc = ml - MIN_MATCH;
                let tok_lit = lit_len.min(15) as u8;
                let tok_ml = ml_enc.min(15) as u8;
                if out_pos >= dst.len() {
                    return Err(-ENOSPC);
                }
                dst[out_pos] = (tok_lit << 4) | tok_ml;
                out_pos += 1;

                if lit_len >= 15 {
                    out_pos = write_len(dst, out_pos, lit_len - 15)?;
                }
                if out_pos + lit_len > dst.len() {
                    return Err(-ENOSPC);
                }
                dst[out_pos..out_pos + lit_len].copy_from_slice(&src[anchor..anchor + lit_len]);
                out_pos += lit_len;

                let offset = (ip - match_pos) as u16;
                if out_pos + 2 > dst.len() {
                    return Err(-ENOSPC);
                }
                dst[out_pos..out_pos + 2].copy_from_slice(&offset.to_le_bytes());
                out_pos += 2;

                if ml_enc >= 15 {
                    out_pos = write_len(dst, out_pos, ml_enc - 15)?;
                }

                ip += ml;
                anchor = ip;
                if ip <= mflimit {
                    table[hash4(read_u32_le(src, ip - 2))] = (ip - 2) as u32;
                }
            }
        }

        // Trailing literals
        let lit_len = n - anchor;
        let tok_lit = lit_len.min(15) as u8;
        if out_pos >= dst.len() {
            return Err(-ENOSPC);
        }
        dst[out_pos] = tok_lit << 4;
        out_pos += 1;
        if lit_len >= 15 {
            out_pos = write_len(dst, out_pos, lit_len - 15)?;
        }
        if out_pos + lit_len > dst.len() {
            return Err(-ENOSPC);
        }
        dst[out_pos..out_pos + lit_len].copy_from_slice(&src[anchor..n]);
        out_pos += lit_len;
        Ok(out_pos)
    }

    /// Standard LZ4 block decompression with optional prefix history (for dependent LZ4F blocks).
    pub(super) fn decompress_block_with_dict(
        src: &[u8],
        dst: &mut [u8],
        dict: &[u8],
    ) -> Result<usize, i32> {
        let mut ip = 0usize;
        let mut op = 0usize;

        while ip < src.len() {
            let token = src[ip];
            ip += 1;

            let mut lit_len = usize::from(token >> 4);
            if lit_len == 15 {
                loop {
                    if ip >= src.len() {
                        return Err(-EBADMSG);
                    }
                    let b = src[ip];
                    ip += 1;
                    lit_len = lit_len.checked_add(usize::from(b)).ok_or(-EBADMSG)?;
                    if b != 255 {
                        break;
                    }
                }
            }

            if ip.checked_add(lit_len).is_none_or(|e| e > src.len()) {
                return Err(-EBADMSG);
            }
            if op.checked_add(lit_len).is_none_or(|e| e > dst.len()) {
                return Err(-ENOSPC);
            }
            dst[op..op + lit_len].copy_from_slice(&src[ip..ip + lit_len]);
            ip += lit_len;
            op += lit_len;

            if ip == src.len() {
                break;
            }

            if ip + 2 > src.len() {
                return Err(-EBADMSG);
            }
            let offset = usize::from(u16::from_le_bytes([src[ip], src[ip + 1]]));
            ip += 2;
            if offset == 0 || offset > op + dict.len() {
                return Err(-EBADMSG);
            }

            let mut match_len = usize::from(token & 0x0F) + MIN_MATCH;
            if (token & 0x0F) == 15 {
                loop {
                    if ip >= src.len() {
                        return Err(-EBADMSG);
                    }
                    let b = src[ip];
                    ip += 1;
                    match_len = match_len.checked_add(usize::from(b)).ok_or(-EBADMSG)?;
                    if b != 255 {
                        break;
                    }
                }
            }

            if op.checked_add(match_len).is_none_or(|e| e > dst.len()) {
                return Err(-ENOSPC);
            }

            if offset <= op {
                let mut mpos = op - offset;
                if offset >= match_len {
                    dst.copy_within(mpos..mpos + match_len, op);
                    op += match_len;
                } else {
                    for _ in 0..match_len {
                        dst[op] = dst[mpos];
                        op += 1;
                        mpos += 1;
                    }
                }
            } else {
                let from_dict = offset - op;
                let dict_start = dict.len() - from_dict;
                let take_dict = from_dict.min(match_len);
                dst[op..op + take_dict].copy_from_slice(&dict[dict_start..dict_start + take_dict]);
                op += take_dict;
                let rem = match_len - take_dict;
                if rem > 0 {
                    for mpos in 0..rem {
                        dst[op] = dst[mpos];
                        op += 1;
                    }
                }
            }
        }
        Ok(op)
    }

    pub(super) fn decompress_block(src: &[u8], dst: &mut [u8]) -> Result<usize, i32> {
        decompress_block_with_dict(src, dst, &[])
    }

    // Standard XXH32 (used by LZ4 Frame spec for header/block/content checksums)
    const P1: u32 = 0x9E37_79B1;
    const P2: u32 = 0x85EB_CA77;
    const P3: u32 = 0xC2B2_AE3D;
    const P4: u32 = 0x27D4_EB2F;
    const P5: u32 = 0x1656_67B1;

    #[inline]
    fn xxh32_round(acc: u32, lane: u32) -> u32 {
        acc.wrapping_add(lane.wrapping_mul(P2))
            .rotate_left(13)
            .wrapping_mul(P1)
    }

    struct Xxh32 {
        total_len: u64,
        v: [u32; 4],
        buf: [u8; 16],
        buf_len: usize,
    }

    impl Xxh32 {
        fn new(seed: u32) -> Self {
            Self {
                total_len: 0,
                v: [
                    seed.wrapping_add(P1).wrapping_add(P2),
                    seed.wrapping_add(P2),
                    seed,
                    seed.wrapping_sub(P1),
                ],
                buf: [0; 16],
                buf_len: 0,
            }
        }

        fn update(&mut self, data: &[u8]) {
            self.total_len = self.total_len.wrapping_add(data.len() as u64);
            let mut pos = 0usize;
            if self.buf_len > 0 {
                let take = (16 - self.buf_len).min(data.len());
                self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
                self.buf_len += take;
                pos += take;
                if self.buf_len == 16 {
                    let b = self.buf;
                    for (i, v) in self.v.iter_mut().enumerate() {
                        *v = xxh32_round(*v, read_u32_le(&b, i * 4));
                    }
                    self.buf_len = 0;
                }
            }
            while pos + 16 <= data.len() {
                for (i, v) in self.v.iter_mut().enumerate() {
                    *v = xxh32_round(*v, read_u32_le(data, pos + i * 4));
                }
                pos += 16;
            }
            if pos < data.len() {
                let rem = data.len() - pos;
                self.buf[..rem].copy_from_slice(&data[pos..]);
                self.buf_len = rem;
            }
        }

        fn digest(&self) -> u32 {
            let mut h = if self.total_len >= 16 {
                self.v[0]
                    .rotate_left(1)
                    .wrapping_add(self.v[1].rotate_left(7))
                    .wrapping_add(self.v[2].rotate_left(12))
                    .wrapping_add(self.v[3].rotate_left(18))
            } else {
                self.v[2].wrapping_add(P5)
            };
            h = h.wrapping_add(self.total_len as u32);

            let mut pos = 0usize;
            while pos + 4 <= self.buf_len {
                h = h
                    .wrapping_add(read_u32_le(&self.buf, pos).wrapping_mul(P3))
                    .rotate_left(17)
                    .wrapping_mul(P4);
                pos += 4;
            }
            while pos < self.buf_len {
                h = h
                    .wrapping_add(u32::from(self.buf[pos]).wrapping_mul(P5))
                    .rotate_left(11)
                    .wrapping_mul(P1);
                pos += 1;
            }

            h ^= h >> 15;
            h = h.wrapping_mul(P2);
            h ^= h >> 13;
            h = h.wrapping_mul(P3);
            h ^= h >> 16;
            h
        }

        fn oneshot(data: &[u8]) -> u32 {
            let mut h = Self::new(0);
            h.update(data);
            h.digest()
        }
    }

    fn block_size_from_id(id: u8) -> Result<usize, i32> {
        match id {
            0 | 4 => Ok(64 * 1024),
            5 => Ok(256 * 1024),
            6 => Ok(1024 * 1024),
            7 => Ok(4 * 1024 * 1024),
            _ => Err(-EINVAL),
        }
    }

    pub(super) struct Lz4fCompStream {
        block_max: usize,
        content_checksum: bool,
        block_checksum: bool,
        in_buf: Vec<u8>,
        out_buf: Vec<u8>,
        out_pos: usize,
        scratch: Vec<u8>,
        xxh: Xxh32,
        ended: bool,
    }

    impl Lz4fCompStream {
        pub(super) fn new(flags: i32) -> Result<Self, i32> {
            let f = flags as u32;
            let bsid_raw = (f & 0x0F) as u8;
            let bsid = if bsid_raw == 0 { 4 } else { bsid_raw };
            let block_max = block_size_from_id(bsid)?;
            let content_checksum = (f & (1 << 4)) != 0;
            let block_checksum = (f & (1 << 5)) != 0;

            // Emit 7-byte LZ4F header (Version=01, B.Indep=1)
            let flg = 0x60u8
                | if block_checksum { 0x10 } else { 0 }
                | if content_checksum { 0x04 } else { 0 };
            let bd = bsid << 4;
            let hc = ((Xxh32::oneshot(&[flg, bd]) >> 8) & 0xFF) as u8;

            let mut out_buf = Vec::with_capacity(64);
            out_buf.extend_from_slice(&LZ4F_MAGIC.to_le_bytes());
            out_buf.push(flg);
            out_buf.push(bd);
            out_buf.push(hc);

            Ok(Self {
                block_max,
                content_checksum,
                block_checksum,
                in_buf: Vec::new(),
                out_buf,
                out_pos: 0,
                scratch: Vec::new(),
                xxh: Xxh32::new(0),
                ended: false,
            })
        }

        fn flush_block(&mut self) {
            if self.in_buf.is_empty() {
                return;
            }
            if self.content_checksum {
                self.xxh.update(&self.in_buf);
            }
            let raw_len = self.in_buf.len();
            if self.scratch.len() < raw_len {
                self.scratch.resize(raw_len, 0);
            }
            match compress_block(&self.in_buf, &mut self.scratch[..raw_len], 1) {
                Ok(comp_len) if comp_len < raw_len => {
                    self.out_buf
                        .extend_from_slice(&(comp_len as u32).to_le_bytes());
                    self.out_buf.extend_from_slice(&self.scratch[..comp_len]);
                    if self.block_checksum {
                        let bc = Xxh32::oneshot(&self.scratch[..comp_len]);
                        self.out_buf.extend_from_slice(&bc.to_le_bytes());
                    }
                }
                _ => {
                    let hdr = (raw_len as u32) | 0x8000_0000;
                    self.out_buf.extend_from_slice(&hdr.to_le_bytes());
                    self.out_buf.extend_from_slice(&self.in_buf);
                    if self.block_checksum {
                        let bc = Xxh32::oneshot(&self.in_buf);
                        self.out_buf.extend_from_slice(&bc.to_le_bytes());
                    }
                }
            }
            self.in_buf.clear();
        }

        fn drain(&mut self, dst: &mut [u8]) -> usize {
            let avail = self.out_buf.len().saturating_sub(self.out_pos);
            if avail == 0 || dst.is_empty() {
                return 0;
            }
            let n = avail.min(dst.len());
            dst[..n].copy_from_slice(&self.out_buf[self.out_pos..self.out_pos + n]);
            self.out_pos += n;
            if self.out_pos == self.out_buf.len() {
                self.out_buf.clear();
                self.out_pos = 0;
            }
            n
        }

        pub(super) fn step(
            &mut self,
            input: &[u8],
            output: &mut [u8],
            directive: i32,
        ) -> Result<(usize, usize, u32), i32> {
            if !(0..=2).contains(&directive) {
                return Err(-EINVAL);
            }
            if self.ended {
                let wrote = self.drain(output);
                let status = if self.out_pos == self.out_buf.len() {
                    KWACCEL_STREAM_EOF
                } else {
                    KWACCEL_STREAM_MORE_OUT
                };
                return Ok((0, wrote, status));
            }

            let mut out_written = self.drain(output);
            if self.out_pos < self.out_buf.len() {
                return Ok((0, out_written, KWACCEL_STREAM_MORE_OUT));
            }

            let mut in_pos = 0usize;
            while in_pos < input.len() {
                let space = self.block_max - self.in_buf.len();
                let take = space.min(input.len() - in_pos);
                self.in_buf.extend_from_slice(&input[in_pos..in_pos + take]);
                in_pos += take;
                if self.in_buf.len() == self.block_max {
                    self.flush_block();
                    out_written += self.drain(&mut output[out_written..]);
                    if self.out_pos < self.out_buf.len() {
                        return Ok((in_pos, out_written, KWACCEL_STREAM_MORE_OUT));
                    }
                }
            }

            if directive == 1 {
                self.flush_block();
                out_written += self.drain(&mut output[out_written..]);
            } else if directive == 2 {
                self.flush_block();
                // EndMark = 0x00000000
                self.out_buf.extend_from_slice(&0u32.to_le_bytes());
                if self.content_checksum {
                    let cc = self.xxh.digest();
                    self.out_buf.extend_from_slice(&cc.to_le_bytes());
                }
                self.ended = true;
                out_written += self.drain(&mut output[out_written..]);
            }

            let status = if self.ended && self.out_pos == self.out_buf.len() {
                KWACCEL_STREAM_EOF
            } else if self.out_pos < self.out_buf.len() {
                KWACCEL_STREAM_MORE_OUT
            } else {
                0
            };
            Ok((in_pos, out_written, status))
        }
    }

    enum Lz4fDecState {
        Magic,
        SkippableLen,
        SkippableBody(usize),
        HeaderPrefix,
        HeaderExtra(usize),
        BlockHeader,
        BlockData { size: usize, uncompressed: bool },
        ContentChecksum,
        Done,
    }

    pub(super) struct Lz4fDecompStream {
        state: Lz4fDecState,
        block_indep: bool,
        block_checksum: bool,
        content_checksum: bool,
        block_max: usize,
        hdr_bytes: Vec<u8>,
        acc: Vec<u8>,
        history: Vec<u8>,
        out_buf: Vec<u8>,
        out_pos: usize,
        xxh: Xxh32,
    }

    impl Lz4fDecompStream {
        pub(super) fn new() -> Self {
            Self {
                state: Lz4fDecState::Magic,
                block_indep: true,
                block_checksum: false,
                content_checksum: false,
                block_max: 64 * 1024,
                hdr_bytes: Vec::with_capacity(16),
                acc: Vec::new(),
                history: Vec::new(),
                out_buf: Vec::new(),
                out_pos: 0,
                xxh: Xxh32::new(0),
            }
        }

        fn drain(&mut self, dst: &mut [u8]) -> usize {
            let avail = self.out_buf.len().saturating_sub(self.out_pos);
            if avail == 0 || dst.is_empty() {
                return 0;
            }
            let n = avail.min(dst.len());
            dst[..n].copy_from_slice(&self.out_buf[self.out_pos..self.out_pos + n]);
            self.out_pos += n;
            if self.out_pos == self.out_buf.len() {
                self.out_buf.clear();
                self.out_pos = 0;
            }
            n
        }

        fn push_history(&mut self, decoded: &[u8]) {
            if self.block_indep {
                return;
            }
            const MAX_HIST: usize = 64 * 1024;
            if decoded.len() >= MAX_HIST {
                self.history.clear();
                self.history
                    .extend_from_slice(&decoded[decoded.len() - MAX_HIST..]);
            } else {
                let total = self.history.len() + decoded.len();
                if total > MAX_HIST {
                    let drop = total - MAX_HIST;
                    self.history.drain(..drop);
                }
                self.history.extend_from_slice(decoded);
            }
        }

        pub(super) fn step(
            &mut self,
            input: &[u8],
            output: &mut [u8],
            _is_finish: bool,
        ) -> Result<(usize, usize, u32), i32> {
            let mut out_written = self.drain(output);
            if self.out_pos < self.out_buf.len() {
                return Ok((0, out_written, KWACCEL_STREAM_MORE_OUT));
            }
            if matches!(self.state, Lz4fDecState::Done) {
                return Ok((0, out_written, KWACCEL_STREAM_EOF));
            }

            let mut in_pos = 0usize;
            while in_pos < input.len() {
                match self.state {
                    Lz4fDecState::Done => break,
                    Lz4fDecState::Magic => {
                        let need = 4 - self.acc.len();
                        let take = need.min(input.len() - in_pos);
                        self.acc.extend_from_slice(&input[in_pos..in_pos + take]);
                        in_pos += take;
                        if self.acc.len() == 4 {
                            let magic = read_u32_le(&self.acc, 0);
                            self.acc.clear();
                            if magic == LZ4F_MAGIC {
                                self.hdr_bytes.clear();
                                self.state = Lz4fDecState::HeaderPrefix;
                            } else if (magic & LZ4F_SKIPPABLE_MASK) == LZ4F_SKIPPABLE_BASE {
                                self.state = Lz4fDecState::SkippableLen;
                            } else {
                                return Err(-EBADMSG);
                            }
                        }
                    }
                    Lz4fDecState::SkippableLen => {
                        let need = 4 - self.acc.len();
                        let take = need.min(input.len() - in_pos);
                        self.acc.extend_from_slice(&input[in_pos..in_pos + take]);
                        in_pos += take;
                        if self.acc.len() == 4 {
                            let len = read_u32_le(&self.acc, 0) as usize;
                            self.acc.clear();
                            self.state = if len == 0 {
                                Lz4fDecState::Magic
                            } else {
                                Lz4fDecState::SkippableBody(len)
                            };
                        }
                    }
                    Lz4fDecState::SkippableBody(rem) => {
                        let take = rem.min(input.len() - in_pos);
                        in_pos += take;
                        if take == rem {
                            self.state = Lz4fDecState::Magic;
                        } else {
                            self.state = Lz4fDecState::SkippableBody(rem - take);
                        }
                    }
                    Lz4fDecState::HeaderPrefix => {
                        let need = 2 - self.hdr_bytes.len();
                        let take = need.min(input.len() - in_pos);
                        self.hdr_bytes
                            .extend_from_slice(&input[in_pos..in_pos + take]);
                        in_pos += take;
                        if self.hdr_bytes.len() == 2 {
                            let flg = self.hdr_bytes[0];
                            let bd = self.hdr_bytes[1];
                            if (flg >> 6) != 0b01 || (flg & 0x02) != 0 {
                                return Err(-EBADMSG);
                            }
                            if (flg & 0x01) != 0 {
                                // Custom dictionary ID: let caller fall back to real liblz4
                                return Err(-EOPNOTSUPP);
                            }
                            if (bd & 0x8F) != 0 {
                                return Err(-EBADMSG);
                            }
                            self.block_indep = (flg & 0x20) != 0;
                            self.block_checksum = (flg & 0x10) != 0;
                            self.content_checksum = (flg & 0x04) != 0;
                            self.block_max = block_size_from_id((bd >> 4) & 0x07)?;
                            let has_content_size = (flg & 0x08) != 0;
                            let extra = (if has_content_size { 8 } else { 0 }) + 1; // +1 for HC
                            self.state = Lz4fDecState::HeaderExtra(extra);
                        }
                    }
                    Lz4fDecState::HeaderExtra(rem) => {
                        let take = rem.min(input.len() - in_pos);
                        self.hdr_bytes
                            .extend_from_slice(&input[in_pos..in_pos + take]);
                        in_pos += take;
                        if take == rem {
                            let hc = *self.hdr_bytes.last().ok_or(-EBADMSG)?;
                            let desc_bytes = &self.hdr_bytes[..self.hdr_bytes.len() - 1];
                            let expected_hc = ((Xxh32::oneshot(desc_bytes) >> 8) & 0xFF) as u8;
                            if hc != expected_hc {
                                return Err(-EBADMSG);
                            }
                            self.xxh = Xxh32::new(0);
                            self.history.clear();
                            self.state = Lz4fDecState::BlockHeader;
                        } else {
                            self.state = Lz4fDecState::HeaderExtra(rem - take);
                        }
                    }
                    Lz4fDecState::BlockHeader => {
                        let need = 4 - self.acc.len();
                        let take = need.min(input.len() - in_pos);
                        self.acc.extend_from_slice(&input[in_pos..in_pos + take]);
                        in_pos += take;
                        if self.acc.len() == 4 {
                            let bh = read_u32_le(&self.acc, 0);
                            self.acc.clear();
                            if bh == 0 {
                                self.state = if self.content_checksum {
                                    Lz4fDecState::ContentChecksum
                                } else {
                                    Lz4fDecState::Done
                                };
                            } else {
                                let uncompressed = (bh & 0x8000_0000) != 0;
                                let size = (bh & 0x7FFF_FFFF) as usize;
                                if size > self.block_max {
                                    return Err(-EBADMSG);
                                }
                                let total_need = size + if self.block_checksum { 4 } else { 0 };
                                self.acc.reserve(total_need);
                                self.state = Lz4fDecState::BlockData { size, uncompressed };
                            }
                        }
                    }
                    Lz4fDecState::BlockData { size, uncompressed } => {
                        let total_need = size + if self.block_checksum { 4 } else { 0 };
                        let need = total_need - self.acc.len();
                        let take = need.min(input.len() - in_pos);
                        self.acc.extend_from_slice(&input[in_pos..in_pos + take]);
                        in_pos += take;
                        if self.acc.len() == total_need {
                            let payload = &self.acc[..size];
                            if self.block_checksum {
                                let got = read_u32_le(&self.acc, size);
                                if got != Xxh32::oneshot(payload) {
                                    return Err(-EBADMSG);
                                }
                            }
                            if uncompressed {
                                self.out_buf.extend_from_slice(payload);
                                if self.content_checksum {
                                    self.xxh.update(payload);
                                }
                                let hist_slice = self.out_buf[self.out_buf.len() - size..].to_vec();
                                self.push_history(&hist_slice);
                            } else {
                                let mut dec = vec![0u8; self.block_max];
                                let dec_n =
                                    decompress_block_with_dict(payload, &mut dec, &self.history)?;
                                dec.truncate(dec_n);
                                if self.content_checksum {
                                    self.xxh.update(&dec);
                                }
                                self.push_history(&dec);
                                self.out_buf.extend_from_slice(&dec);
                            }
                            self.acc.clear();
                            self.state = Lz4fDecState::BlockHeader;
                            out_written += self.drain(&mut output[out_written..]);
                            if self.out_pos < self.out_buf.len() {
                                return Ok((in_pos, out_written, KWACCEL_STREAM_MORE_OUT));
                            }
                        }
                    }
                    Lz4fDecState::ContentChecksum => {
                        let need = 4 - self.acc.len();
                        let take = need.min(input.len() - in_pos);
                        self.acc.extend_from_slice(&input[in_pos..in_pos + take]);
                        in_pos += take;
                        if self.acc.len() == 4 {
                            let expected = read_u32_le(&self.acc, 0);
                            self.acc.clear();
                            if expected != self.xxh.digest() {
                                return Err(-EBADMSG);
                            }
                            self.state = Lz4fDecState::Done;
                            break;
                        }
                    }
                }
            }

            let status = if matches!(self.state, Lz4fDecState::Done)
                && self.out_pos == self.out_buf.len()
            {
                KWACCEL_STREAM_EOF
            } else if self.out_pos < self.out_buf.len() {
                KWACCEL_STREAM_MORE_OUT
            } else {
                0
            };
            Ok((in_pos, out_written, status))
        }
    }
}

// ---------------------------------------------------------------------------
// Zstd One-Shot + Streaming Codec
// Uses `zstd::zstd_safe` when `feature = "kwaccel-zstd"` is enabled, and a
// verified RFC 8878 pure-Rust streaming encoder & decoder otherwise.
// ---------------------------------------------------------------------------

mod zstd_codec {
    use super::{
        E2BIG, EBADMSG, EINVAL, ENOSPC, EOPNOTSUPP, KWACCEL_MAX_ZSTD_WINDOW_LOG,
        KWACCEL_STREAM_EOF, KWACCEL_STREAM_MORE_OUT,
    };

    #[cfg(feature = "kwaccel-zstd")]
    fn map_zstd_err(code: usize) -> i32 {
        let name = zstd::zstd_safe::get_error_name(code);
        if name.contains("Destination buffer is too small") {
            -ENOSPC
        } else if name.contains("Frame requires too much memory") {
            -E2BIG
        } else {
            -EBADMSG
        }
    }

    #[cfg(feature = "kwaccel-zstd")]
    pub(super) fn oneshot_compress(src: &[u8], dst: &mut [u8], level: i32) -> Result<usize, i32> {
        let mut cctx = zstd::zstd_safe::CCtx::create();
        cctx.set_parameter(zstd::zstd_safe::CParameter::CompressionLevel(level))
            .map_err(|_| -EINVAL)?;
        cctx.set_parameter(zstd::zstd_safe::CParameter::WindowLog(
            KWACCEL_MAX_ZSTD_WINDOW_LOG,
        ))
        .map_err(|_| -EINVAL)?;
        cctx.compress2(dst, src).map_err(map_zstd_err)
    }

    #[cfg(feature = "kwaccel-zstd")]
    pub(super) fn oneshot_decompress(src: &[u8], dst: &mut [u8]) -> Result<usize, i32> {
        let frame_size = zstd::zstd_safe::find_frame_compressed_size(src).map_err(|_| -EBADMSG)?;
        if frame_size != src.len() {
            return Err(-EBADMSG);
        }
        let mut dctx = zstd::zstd_safe::DCtx::create();
        dctx.set_parameter(zstd::zstd_safe::DParameter::WindowLogMax(
            KWACCEL_MAX_ZSTD_WINDOW_LOG,
        ))
        .map_err(|_| -EINVAL)?;
        dctx.decompress(dst, src).map_err(map_zstd_err)
    }

    #[cfg(feature = "kwaccel-zstd")]
    pub(super) struct ZstdCompStream {
        cctx: zstd::zstd_safe::CCtx<'static>,
        ended: bool,
    }

    #[cfg(feature = "kwaccel-zstd")]
    impl ZstdCompStream {
        pub(super) fn new(level_param: i32) -> Result<Self, i32> {
            let level = if level_param == 0 {
                3
            } else {
                level_param.clamp(-7, 19)
            };
            let mut cctx = zstd::zstd_safe::CCtx::create();
            cctx.set_parameter(zstd::zstd_safe::CParameter::CompressionLevel(level))
                .map_err(|_| -EINVAL)?;
            cctx.set_parameter(zstd::zstd_safe::CParameter::WindowLog(
                KWACCEL_MAX_ZSTD_WINDOW_LOG,
            ))
            .map_err(|_| -EINVAL)?;
            Ok(Self { cctx, ended: false })
        }

        pub(super) fn step(
            &mut self,
            input: &[u8],
            output: &mut [u8],
            directive: i32,
        ) -> Result<(usize, usize, u32), i32> {
            use zstd::zstd_safe::zstd_sys::ZSTD_EndDirective;
            let end_op = match directive {
                0 => ZSTD_EndDirective::ZSTD_e_continue,
                1 => ZSTD_EndDirective::ZSTD_e_flush,
                2 => ZSTD_EndDirective::ZSTD_e_end,
                _ => return Err(-EINVAL),
            };
            if self.ended {
                return Ok((0, 0, KWACCEL_STREAM_EOF));
            }
            let mut in_buf = zstd::zstd_safe::InBuffer::around(input);
            let mut out_buf = zstd::zstd_safe::OutBuffer::around(output);
            let rem = self
                .cctx
                .compress_stream2(&mut out_buf, &mut in_buf, end_op)
                .map_err(map_zstd_err)?;
            let status = if directive == 2 && rem == 0 {
                self.ended = true;
                KWACCEL_STREAM_EOF
            } else if rem > 0 {
                KWACCEL_STREAM_MORE_OUT
            } else {
                0
            };
            Ok((in_buf.pos(), out_buf.pos(), status))
        }
    }

    #[cfg(feature = "kwaccel-zstd")]
    pub(super) struct ZstdDecompStream {
        dctx: zstd::zstd_safe::DCtx<'static>,
        done: bool,
    }

    #[cfg(feature = "kwaccel-zstd")]
    impl ZstdDecompStream {
        pub(super) fn new(max_wlog_param: i32) -> Result<Self, i32> {
            let wlog = if max_wlog_param <= 0 {
                KWACCEL_MAX_ZSTD_WINDOW_LOG
            } else {
                (max_wlog_param as u32).min(KWACCEL_MAX_ZSTD_WINDOW_LOG)
            };
            let mut dctx = zstd::zstd_safe::DCtx::create();
            dctx.set_parameter(zstd::zstd_safe::DParameter::WindowLogMax(wlog))
                .map_err(|_| -EINVAL)?;
            Ok(Self { dctx, done: false })
        }

        pub(super) fn step(
            &mut self,
            input: &[u8],
            output: &mut [u8],
            _is_finish: bool,
        ) -> Result<(usize, usize, u32), i32> {
            if self.done {
                return Ok((0, 0, KWACCEL_STREAM_EOF));
            }
            let mut in_buf = zstd::zstd_safe::InBuffer::around(input);
            let mut out_buf = zstd::zstd_safe::OutBuffer::around(output);
            let hint = self
                .dctx
                .decompress_stream(&mut out_buf, &mut in_buf)
                .map_err(map_zstd_err)?;
            let status = if hint == 0 {
                self.done = true;
                KWACCEL_STREAM_EOF
            } else if out_buf.pos() == output.len() {
                KWACCEL_STREAM_MORE_OUT
            } else {
                0
            };
            Ok((in_buf.pos(), out_buf.pos(), status))
        }
    }

    // -----------------------------------------------------------------------
    // Pure-Rust RFC 8878 Zstd Streaming Codec (offline default backend)
    // -----------------------------------------------------------------------
    #[cfg(not(feature = "kwaccel-zstd"))]
    mod soft {
        use super::*;

        const ZSTD_MAGIC: u32 = 0xFD2F_B528;
        const SKIPPABLE_BASE: u32 = 0x184D_2A50;
        const SKIPPABLE_MASK: u32 = 0xFFFF_FFF0;
        const MAX_BLOCK_SIZE: usize = 128 * 1024;
        const HASH_BITS: usize = 14;
        const HASH_SIZE: usize = 1 << HASH_BITS;

        // RFC 8878 Table 6, 7, 8: Predefined FSE distributions
        const PREDEF_LL_NORM: [i16; 36] = [
            4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1,
            1, 1, 1, -1, -1, -1, -1,
        ];
        const PREDEF_ML_NORM: [i16; 53] = [
            1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
        ];
        const PREDEF_OF_NORM: [i16; 29] = [
            1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1,
            -1,
        ];

        // RFC 8878 Table 13: Literals_Length_Code -> (baseline, num_extra_bits)
        const LL_TABLE: [(u32, u8); 36] = [
            (0, 0),
            (1, 0),
            (2, 0),
            (3, 0),
            (4, 0),
            (5, 0),
            (6, 0),
            (7, 0),
            (8, 0),
            (9, 0),
            (10, 0),
            (11, 0),
            (12, 0),
            (13, 0),
            (14, 0),
            (15, 0),
            (16, 1),
            (18, 1),
            (20, 1),
            (22, 1),
            (24, 2),
            (28, 2),
            (32, 3),
            (40, 3),
            (48, 4),
            (64, 6),
            (128, 7),
            (256, 8),
            (512, 9),
            (1024, 10),
            (2048, 11),
            (4096, 12),
            (8192, 13),
            (16384, 14),
            (32768, 15),
            (65536, 16),
        ];

        // RFC 8878 Table 14: Match_Length_Code -> (baseline, num_extra_bits)
        const ML_TABLE: [(u32, u8); 53] = [
            (3, 0),
            (4, 0),
            (5, 0),
            (6, 0),
            (7, 0),
            (8, 0),
            (9, 0),
            (10, 0),
            (11, 0),
            (12, 0),
            (13, 0),
            (14, 0),
            (15, 0),
            (16, 0),
            (17, 0),
            (18, 0),
            (19, 0),
            (20, 0),
            (21, 0),
            (22, 0),
            (23, 0),
            (24, 0),
            (25, 0),
            (26, 0),
            (27, 0),
            (28, 0),
            (29, 0),
            (30, 0),
            (31, 0),
            (32, 0),
            (33, 0),
            (34, 0),
            (35, 1),
            (37, 1),
            (39, 1),
            (41, 1),
            (43, 2),
            (47, 2),
            (51, 3),
            (59, 3),
            (67, 4),
            (83, 4),
            (99, 5),
            (131, 7),
            (259, 8),
            (515, 9),
            (1027, 10),
            (2051, 11),
            (4099, 12),
            (8195, 13),
            (16387, 14),
            (32771, 15),
            (65539, 16),
        ];

        // --- Streaming XXH64 (seed=0) for RFC 8878 Content_Checksum ---
        const P64_1: u64 = 0x9E37_79B1_85EB_CA87;
        const P64_2: u64 = 0xC2B2_AE3D_27D4_EB4F;
        const P64_3: u64 = 0x1656_67B1_9E37_79F9;
        const P64_4: u64 = 0x85EB_CA77_C2B2_AE63;
        const P64_5: u64 = 0x27D4_EB2F_1656_67C5;

        #[inline]
        fn read_u64_le(b: &[u8], i: usize) -> u64 {
            u64::from_le_bytes([
                b[i],
                b[i + 1],
                b[i + 2],
                b[i + 3],
                b[i + 4],
                b[i + 5],
                b[i + 6],
                b[i + 7],
            ])
        }

        #[inline]
        fn read_u32_le(b: &[u8], i: usize) -> u32 {
            u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
        }

        #[inline]
        fn xxh64_round(acc: u64, lane: u64) -> u64 {
            acc.wrapping_add(lane.wrapping_mul(P64_2))
                .rotate_left(31)
                .wrapping_mul(P64_1)
        }

        #[inline]
        fn xxh64_merge(acc: u64, val: u64) -> u64 {
            let v = xxh64_round(0, val);
            (acc ^ v).wrapping_mul(P64_1).wrapping_add(P64_4)
        }

        struct Xxh64 {
            total_len: u64,
            v: [u64; 4],
            buf: [u8; 32],
            buf_len: usize,
        }

        impl Xxh64 {
            fn new() -> Self {
                Self {
                    total_len: 0,
                    v: [
                        P64_1.wrapping_add(P64_2),
                        P64_2,
                        0,
                        0u64.wrapping_sub(P64_1),
                    ],
                    buf: [0; 32],
                    buf_len: 0,
                }
            }

            fn update(&mut self, data: &[u8]) {
                self.total_len = self.total_len.wrapping_add(data.len() as u64);
                let mut pos = 0usize;
                if self.buf_len > 0 {
                    let take = (32 - self.buf_len).min(data.len());
                    self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
                    self.buf_len += take;
                    pos += take;
                    if self.buf_len == 32 {
                        let b = self.buf;
                        for (i, v) in self.v.iter_mut().enumerate() {
                            *v = xxh64_round(*v, read_u64_le(&b, i * 8));
                        }
                        self.buf_len = 0;
                    }
                }
                while pos + 32 <= data.len() {
                    for (i, v) in self.v.iter_mut().enumerate() {
                        *v = xxh64_round(*v, read_u64_le(data, pos + i * 8));
                    }
                    pos += 32;
                }
                if pos < data.len() {
                    let rem = data.len() - pos;
                    self.buf[..rem].copy_from_slice(&data[pos..]);
                    self.buf_len = rem;
                }
            }

            fn digest32(&self) -> u32 {
                let mut h = if self.total_len >= 32 {
                    let mut acc = self.v[0]
                        .rotate_left(1)
                        .wrapping_add(self.v[1].rotate_left(7))
                        .wrapping_add(self.v[2].rotate_left(12))
                        .wrapping_add(self.v[3].rotate_left(18));
                    for &lane in &self.v {
                        acc = xxh64_merge(acc, lane);
                    }
                    acc
                } else {
                    P64_5
                };
                h = h.wrapping_add(self.total_len);

                let mut pos = 0usize;
                while pos + 8 <= self.buf_len {
                    let k = xxh64_round(0, read_u64_le(&self.buf, pos));
                    h = (h ^ k)
                        .rotate_left(27)
                        .wrapping_mul(P64_1)
                        .wrapping_add(P64_4);
                    pos += 8;
                }
                while pos + 4 <= self.buf_len {
                    h ^= u64::from(read_u32_le(&self.buf, pos)).wrapping_mul(P64_1);
                    h = h
                        .rotate_left(23)
                        .wrapping_mul(P64_2)
                        .wrapping_add(P64_3);
                    pos += 4;
                }
                while pos < self.buf_len {
                    h ^= u64::from(self.buf[pos]).wrapping_mul(P64_5);
                    h = h.rotate_left(11).wrapping_mul(P64_1);
                    pos += 1;
                }

                h ^= h >> 33;
                h = h.wrapping_mul(P64_2);
                h ^= h >> 29;
                h = h.wrapping_mul(P64_3);
                h ^= h >> 32;
                h as u32
            }
        }

        // --- Bitstream readers & writers ---
        struct RevBitReader<'a> {
            data: &'a [u8],
            bits_left: usize,
        }

        impl<'a> RevBitReader<'a> {
            fn new(data: &'a [u8]) -> Result<Self, i32> {
                let Some(&last) = data.last() else {
                    return Err(-EBADMSG);
                };
                if last == 0 {
                    return Err(-EBADMSG);
                }
                let lz = last.leading_zeros() as usize;
                let total_bits = data.len() * 8 - 1 - lz;
                Ok(Self {
                    data,
                    bits_left: total_bits,
                })
            }

            #[inline]
            fn read_bits(&mut self, n: usize) -> Result<u32, i32> {
                if n == 0 {
                    return Ok(0);
                }
                if n > self.bits_left || n > 32 {
                    return Err(-EBADMSG);
                }
                let pos = self.bits_left - n;
                let byte_idx = pos / 8;
                let bit_off = pos % 8;
                let mut val = 0u64;
                let avail = (self.data.len() - byte_idx).min(8);
                for i in 0..avail {
                    val |= u64::from(self.data[byte_idx + i]) << (i * 8);
                }
                let mask = if n == 32 {
                    u64::from(u32::MAX)
                } else {
                    (1u64 << n) - 1
                };
                self.bits_left = pos;
                Ok(((val >> bit_off) & mask) as u32)
            }

            /// Peek `n` bits (zero-padded on the right if fewer than `n` remain) for Huffman.
            #[inline]
            fn peek_bits_padded(&self, n: usize) -> u32 {
                if n == 0 || self.bits_left == 0 {
                    return 0;
                }
                if self.bits_left >= n {
                    let pos = self.bits_left - n;
                    let byte_idx = pos / 8;
                    let bit_off = pos % 8;
                    let mut val = 0u64;
                    let avail = (self.data.len() - byte_idx).min(8);
                    for i in 0..avail {
                        val |= u64::from(self.data[byte_idx + i]) << (i * 8);
                    }
                    let mask = (1u64 << n) - 1;
                    ((val >> bit_off) & mask) as u32
                } else {
                    let avail_bits = self.bits_left;
                    let mut val = 0u64;
                    let avail = self.data.len().min(8);
                    for (i, &b) in self.data.iter().take(avail).enumerate() {
                        val |= u64::from(b) << (i * 8);
                    }
                    let mask = (1u64 << avail_bits) - 1;
                    ((val & mask) << (n - avail_bits)) as u32
                }
            }
        }

        struct FwdBitWriter {
            buf: Vec<u8>,
            acc: u64,
            acc_bits: usize,
        }

        impl FwdBitWriter {
            fn new() -> Self {
                Self {
                    buf: Vec::new(),
                    acc: 0,
                    acc_bits: 0,
                }
            }

            #[inline]
            fn write_bits(&mut self, val: u32, n: usize) {
                if n == 0 {
                    return;
                }
                let mask = if n >= 32 {
                    u64::from(u32::MAX)
                } else {
                    (1u64 << n) - 1
                };
                self.acc |= (u64::from(val) & mask) << self.acc_bits;
                self.acc_bits += n;
                while self.acc_bits >= 8 {
                    self.buf.push(self.acc as u8);
                    self.acc >>= 8;
                    self.acc_bits -= 8;
                }
            }

            fn finish_with_sentinel(mut self) -> Vec<u8> {
                self.write_bits(1, 1);
                if self.acc_bits > 0 {
                    self.buf.push(self.acc as u8);
                }
                self.buf
            }
        }

        // --- FSE Table (RFC 8878 Section 4.1) ---
        #[derive(Clone, Copy)]
        struct FseEntry {
            symbol: u8,
            num_bits: u8,
            baseline: u16,
        }

        #[derive(Clone)]
        struct FseTable {
            accuracy_log: u8,
            entries: Vec<FseEntry>,
        }

        impl FseTable {
            fn build(norm: &[i16], accuracy_log: u8) -> Result<Self, i32> {
                if accuracy_log > 9 {
                    return Err(-EBADMSG);
                }
                let table_size = 1usize << accuracy_log;
                let mut symbols = vec![0u8; table_size];
                let mut high_threshold = table_size;
                let mut next_state = vec![0u16; norm.len()];

                // Step 1: place -1 ("less than 1") symbols at the high end
                for (sym, &prob) in norm.iter().enumerate() {
                    if prob == -1 {
                        if high_threshold == 0 {
                            return Err(-EBADMSG);
                        }
                        high_threshold -= 1;
                        symbols[high_threshold] = sym as u8;
                        next_state[sym] = 1;
                    } else if prob > 0 {
                        next_state[sym] = prob as u16;
                    }
                }

                // Step 2: spread remaining symbols using RFC 8878 step
                let step = (table_size >> 1) + (table_size >> 3) + 3;
                let mask = table_size - 1;
                let mut pos = 0usize;
                for (sym, &prob) in norm.iter().enumerate() {
                    if prob <= 0 {
                        continue;
                    }
                    for _ in 0..(prob as usize) {
                        symbols[pos] = sym as u8;
                        pos = (pos + step) & mask;
                        while pos >= high_threshold {
                            pos = (pos + step) & mask;
                        }
                    }
                }
                if pos != 0 {
                    return Err(-EBADMSG);
                }

                // Step 3: compute num_bits and baseline for each state
                let mut entries = Vec::with_capacity(table_size);
                for &sym in &symbols {
                    let s = usize::from(sym);
                    let ns = next_state[s];
                    next_state[s] = ns.wrapping_add(1);
                    if ns == 0 {
                        return Err(-EBADMSG);
                    }
                    let num_bits = accuracy_log - (15 - ns.leading_zeros() as u8);
                    let baseline = (ns << num_bits).wrapping_sub(table_size as u16);
                    entries.push(FseEntry {
                        symbol: sym,
                        num_bits,
                        baseline,
                    });
                }

                Ok(Self {
                    accuracy_log,
                    entries,
                })
            }

            fn rle(symbol: u8) -> Self {
                Self {
                    accuracy_log: 0,
                    entries: vec![FseEntry {
                        symbol,
                        num_bits: 0,
                        baseline: 0,
                    }],
                }
            }

            /// Decode FSE normalized distribution header (RFC 8878 Section 4.1.1).
            /// Returns `(table, bytes_consumed)`.
            fn decode_header(src: &[u8], max_symbol: usize, max_log: u8) -> Result<(Self, usize), i32> {
                if src.is_empty() {
                    return Err(-EBADMSG);
                }
                let mut bit_pos = 0usize;
                let total_bits = src.len() * 8;

                let read_fwd = |bit_pos: &mut usize, n: usize| -> Result<u32, i32> {
                    if *bit_pos + n > total_bits {
                        return Err(-EBADMSG);
                    }
                    let byte_idx = *bit_pos / 8;
                    let bit_off = *bit_pos % 8;
                    let mut val = 0u64;
                    let avail = (src.len() - byte_idx).min(8);
                    for i in 0..avail {
                        val |= u64::from(src[byte_idx + i]) << (i * 8);
                    }
                    let mask = (1u64 << n) - 1;
                    *bit_pos += n;
                    Ok(((val >> bit_off) & mask) as u32)
                };

                let accuracy_log = (read_fwd(&mut bit_pos, 4)? + 5) as u8;
                if accuracy_log > max_log {
                    return Err(-EBADMSG);
                }
                let mut remaining = (1i32 << accuracy_log) + 1;
                let mut threshold = 1i32 << accuracy_log;
                let mut nb_bits = (accuracy_log as usize) + 1;
                let mut norm = Vec::with_capacity(max_symbol + 1);
                let mut prev_zero = false;

                while remaining > 1 && norm.len() <= max_symbol {
                    if prev_zero {
                        loop {
                            let rep = read_fwd(&mut bit_pos, 2)? as usize;
                            for _ in 0..rep {
                                if norm.len() > max_symbol {
                                    return Err(-EBADMSG);
                                }
                                norm.push(0);
                            }
                            if rep < 3 {
                                break;
                            }
                        }
                        if norm.len() > max_symbol {
                            break;
                        }
                    }

                    let max_val = (2 * threshold - 1) - remaining;
                    let low_bits = nb_bits - 1;
                    let mut val = read_fwd(&mut bit_pos, low_bits)? as i32;
                    if val >= max_val {
                        let extra = read_fwd(&mut bit_pos, 1)? as i32;
                        val += extra << low_bits;
                        if val >= threshold {
                            val -= max_val;
                        }
                    }
                    let prob = val - 1;
                    remaining -= if prob < 0 { -prob } else { prob };
                    norm.push(prob as i16);
                    prev_zero = prob == 0;

                    if remaining < 1 {
                        return Err(-EBADMSG);
                    }
                    while remaining < threshold {
                        nb_bits -= 1;
                        threshold >>= 1;
                    }
                }
                if remaining != 1 {
                    return Err(-EBADMSG);
                }
                let bytes_used = bit_pos.div_ceil(8);
                let table = Self::build(&norm, accuracy_log)?;
                Ok((table, bytes_used))
            }

            /// Reverse FSE transition for encoding: find state `s` emitting `sym` that
            /// transitions to `target_next_state`. Returns `(prev_state, num_bits, bit_val)`.
            #[inline]
            fn encode_transition(&self, sym: u8, target_next_state: u16) -> (u16, usize, u32) {
                for (idx, e) in self.entries.iter().enumerate() {
                    if e.symbol == sym {
                        let span = 1u16 << e.num_bits;
                        if target_next_state >= e.baseline && target_next_state < e.baseline + span {
                            return (
                                idx as u16,
                                usize::from(e.num_bits),
                                u32::from(target_next_state - e.baseline),
                            );
                        }
                    }
                }
                unreachable!("symbol not present in predefined FSE table")
            }

            #[inline]
            fn first_state_for(&self, sym: u8) -> u16 {
                for (idx, e) in self.entries.iter().enumerate() {
                    if e.symbol == sym {
                        return idx as u16;
                    }
                }
                unreachable!("symbol not present in predefined FSE table")
            }
        }

        // --- Huffman Table (RFC 8878 Section 4.2) ---
        #[derive(Clone)]
        struct HuffTable {
            max_bits: u8,
            // Indexed by `max_bits`-bit prefix: (symbol, num_bits)
            entries: Vec<(u8, u8)>,
        }

        impl HuffTable {
            fn decode(src: &[u8]) -> Result<(Self, usize), i32> {
                if src.is_empty() {
                    return Err(-EBADMSG);
                }
                let header_byte = src[0];
                let mut weights = Vec::with_capacity(256);

                let bytes_used = if header_byte >= 128 {
                    let num_syms = usize::from(header_byte - 127);
                    let need = 1 + num_syms.div_ceil(2);
                    if src.len() < need {
                        return Err(-EBADMSG);
                    }
                    for i in 0..num_syms {
                        let b = src[1 + i / 2];
                        let w = if i % 2 == 0 { b >> 4 } else { b & 0x0F };
                        weights.push(w);
                    }
                    need
                } else {
                    let comp_size = usize::from(header_byte);
                    if comp_size == 0 || src.len() < 1 + comp_size {
                        return Err(-EBADMSG);
                    }
                    let comp = &src[1..1 + comp_size];
                    let (fse, hdr_n) = FseTable::decode_header(comp, 12, 6)?;
                    if hdr_n >= comp.len() {
                        return Err(-EBADMSG);
                    }
                    let mut br = RevBitReader::new(&comp[hdr_n..])?;
                    let mut s1 = br.read_bits(usize::from(fse.accuracy_log))? as usize;
                    let mut s2 = br.read_bits(usize::from(fse.accuracy_log))? as usize;
                    loop {
                        let e1 = fse.entries[s1];
                        weights.push(e1.symbol);
                        if weights.len() > 255 {
                            return Err(-EBADMSG);
                        }
                        if br.bits_left < usize::from(e1.num_bits) {
                            weights.push(fse.entries[s2].symbol);
                            break;
                        }
                        let b1 = br.read_bits(usize::from(e1.num_bits))? as usize;
                        s1 = usize::from(e1.baseline) + b1;

                        let e2 = fse.entries[s2];
                        weights.push(e2.symbol);
                        if weights.len() > 255 {
                            return Err(-EBADMSG);
                        }
                        if br.bits_left < usize::from(e2.num_bits) {
                            weights.push(fse.entries[s1].symbol);
                            break;
                        }
                        let b2 = br.read_bits(usize::from(e2.num_bits))? as usize;
                        s2 = usize::from(e2.baseline) + b2;
                    }
                    1 + comp_size
                };

                // Compute last weight so sum of 2^(w-1) is exact power of 2
                let mut weight_sum: u32 = 0;
                for &w in &weights {
                    if w > 11 {
                        return Err(-EBADMSG);
                    }
                    if w > 0 {
                        weight_sum += 1u32 << (w - 1);
                    }
                }
                if weight_sum == 0 {
                    return Err(-EBADMSG);
                }
                let max_bits = (32 - weight_sum.leading_zeros()) as u8;
                if max_bits > 11 {
                    return Err(-EBADMSG);
                }
                let total = 1u32 << max_bits;
                let left = total.checked_sub(weight_sum).ok_or(-EBADMSG)?;
                if left == 0 || !left.is_power_of_two() {
                    return Err(-EBADMSG);
                }
                let last_w = (left.trailing_zeros() as u8) + 1;
                weights.push(last_w);
                if weights.len() > 256 {
                    return Err(-EBADMSG);
                }

                // Build canonical prefix table (RFC 8878 Section 4.2.1.3)
                let mut rank_count = [0usize; 12];
                for &w in &weights {
                    rank_count[usize::from(w)] += 1;
                }
                let mut rank_idx = [0usize; 12];
                let mut idx = 0usize;
                for w in 1..=usize::from(max_bits) {
                    rank_idx[w] = idx;
                    idx += rank_count[w] * (1usize << (w - 1));
                }
                let table_size = 1usize << max_bits;
                if idx != table_size {
                    return Err(-EBADMSG);
                }
                let mut entries = vec![(0u8, 0u8); table_size];
                for (sym, &w) in weights.iter().enumerate() {
                    if w == 0 {
                        continue;
                    }
                    let num_bits = max_bits + 1 - w;
                    let span = 1usize << (w - 1);
                    let start = rank_idx[usize::from(w)];
                    for slot in &mut entries[start..start + span] {
                        *slot = (sym as u8, num_bits);
                    }
                    rank_idx[usize::from(w)] = start + span;
                }
                Ok((Self { max_bits, entries }, bytes_used))
            }

            fn decode_stream(&self, src: &[u8], out: &mut Vec<u8>, expected_len: usize) -> Result<(), i32> {
                let mut br = RevBitReader::new(src)?;
                let mb = usize::from(self.max_bits);
                let start_len = out.len();
                while br.bits_left > 0 {
                    let idx = br.peek_bits_padded(mb) as usize;
                    let (sym, nb) = self.entries[idx];
                    if nb == 0 || usize::from(nb) > br.bits_left {
                        return Err(-EBADMSG);
                    }
                    br.bits_left -= usize::from(nb);
                    out.push(sym);
                    if out.len() - start_len > expected_len {
                        return Err(-EBADMSG);
                    }
                }
                if out.len() - start_len != expected_len {
                    return Err(-EBADMSG);
                }
                Ok(())
            }
        }

        // --- Sequence helpers ---
        #[inline]
        fn ll_code_and_extra(ll: u32) -> (u8, u8, u32) {
            if ll < 16 {
                return (ll as u8, 0, 0);
            }
            for (code, &(base, bits)) in LL_TABLE.iter().enumerate().skip(16) {
                let span = 1u32 << bits;
                if ll < base + span {
                    return (code as u8, bits, ll - base);
                }
            }
            unreachable!("ll exceeds 128 KiB block")
        }

        #[inline]
        fn ml_code_and_extra(ml: u32) -> (u8, u8, u32) {
            if ml < 35 {
                return ((ml - 3) as u8, 0, 0);
            }
            for (code, &(base, bits)) in ML_TABLE.iter().enumerate().skip(32) {
                let span = 1u32 << bits;
                if ml < base + span {
                    return (code as u8, bits, ml - base);
                }
            }
            unreachable!("ml exceeds 128 KiB block")
        }

        #[inline]
        fn of_code_and_extra(offset_val: u32) -> (u8, u8, u32) {
            let code = (31 - offset_val.leading_zeros()) as u8;
            let extra = offset_val - (1u32 << code);
            (code, code, extra)
        }

        struct Seq {
            ll: u32,
            ml: u32,
            off_val: u32,
        }

        fn compress_block_zstd(
            src: &[u8],
            window: &[u8],
            rep: &mut [usize; 3],
            ll_fse: &FseTable,
            ml_fse: &FseTable,
            of_fse: &FseTable,
            out: &mut Vec<u8>,
        ) -> u8 {
            // Check RLE block first (all bytes identical)
            if !src.is_empty() && src.iter().all(|&b| b == src[0]) {
                out.push(src[0]);
                return 1; // RLE_Block
            }

            if src.len() < 16 {
                out.extend_from_slice(src);
                return 0; // Raw_Block
            }

            let mut hash_tbl = [u32::MAX; HASH_SIZE];
            let mut literals: Vec<u8> = Vec::with_capacity(src.len() / 2);
            let mut seqs: Vec<Seq> = Vec::new();
            let mut cur_rep = *rep;

            // Index tail of previous window for cross-block matches (up to 64 KiB)
            let win_len = window.len();
            let hist_start = win_len.saturating_sub(64 * 1024);
            let mut anchor = 0usize;
            let mut ip = 0usize;
            let limit = src.len().saturating_sub(5);

            // Seed hash table with sparse positions from recent window
            if win_len >= 4 {
                let mut wp = hist_start;
                while wp + 4 <= win_len {
                    let v = read_u32_le(window, wp);
                    let h = (v.wrapping_mul(2_654_435_761) >> (32 - HASH_BITS)) as usize;
                    hash_tbl[h] = wp as u32;
                    wp += 4;
                }
            }

            while ip < limit {
                let v = read_u32_le(src, ip);
                let h = (v.wrapping_mul(2_654_435_761) >> (32 - HASH_BITS)) as usize;
                let prev = hash_tbl[h];
                let abs_ip = win_len + ip;
                hash_tbl[h] = abs_ip as u32;

                if prev != u32::MAX {
                    let p = prev as usize;
                    let off = abs_ip - p;
                    if off > 0 && off <= 128 * 1024 {
                        // Verify 4-byte match and extend
                        let mut ml = 0usize;
                        let max_ml = src.len() - ip;
                        while ml < max_ml {
                            let m_abs = p + ml;
                            let b = if m_abs < win_len {
                                window[m_abs]
                            } else {
                                src[m_abs - win_len]
                            };
                            if b != src[ip + ml] {
                                break;
                            }
                            ml += 1;
                        }
                        if ml >= 4 {
                            let ll = ip - anchor;
                            literals.extend_from_slice(&src[anchor..ip]);
                            let off_val = if ll > 0 {
                                if off == cur_rep[0] {
                                    1u32
                                } else if off == cur_rep[1] {
                                    cur_rep[1] = cur_rep[0];
                                    cur_rep[0] = off;
                                    2u32
                                } else if off == cur_rep[2] {
                                    cur_rep[2] = cur_rep[1];
                                    cur_rep[1] = cur_rep[0];
                                    cur_rep[0] = off;
                                    3u32
                                } else {
                                    cur_rep[2] = cur_rep[1];
                                    cur_rep[1] = cur_rep[0];
                                    cur_rep[0] = off;
                                    (off + 3) as u32
                                }
                            } else {
                                cur_rep[2] = cur_rep[1];
                                cur_rep[1] = cur_rep[0];
                                cur_rep[0] = off;
                                (off + 3) as u32
                            };
                            seqs.push(Seq {
                                ll: ll as u32,
                                ml: ml as u32,
                                off_val,
                            });
                            ip += ml;
                            anchor = ip;
                            continue;
                        }
                    }
                }
                ip += 1;
            }

            if seqs.is_empty() {
                out.extend_from_slice(src);
                return 0; // Raw_Block
            }

            // Trailing literals
            literals.extend_from_slice(&src[anchor..]);

            // Assemble Compressed_Block into temp buffer to verify size < src.len()
            let mut blk = Vec::with_capacity(literals.len() + seqs.len() * 4 + 32);

            // 1. Literals section header (Raw_Literals_Block = type 0)
            let lit_len = literals.len();
            if lit_len < 32 {
                blk.push((lit_len as u8) << 3);
            } else if lit_len < 4096 {
                let hdr = (lit_len << 4) | 0x04;
                blk.push((hdr & 0xFF) as u8);
                blk.push(((hdr >> 8) & 0xFF) as u8);
            } else {
                let hdr = (lit_len << 4) | 0x0C;
                blk.push((hdr & 0xFF) as u8);
                blk.push(((hdr >> 8) & 0xFF) as u8);
                blk.push(((hdr >> 16) & 0xFF) as u8);
            }
            blk.extend_from_slice(&literals);

            // 2. Sequences section header
            let nseq = seqs.len();
            if nseq < 128 {
                blk.push(nseq as u8);
            } else if nseq < 0x7F00 {
                blk.push(((nseq >> 8) + 128) as u8);
                blk.push((nseq & 0xFF) as u8);
            } else {
                blk.push(255);
                let adj = nseq - 0x7F00;
                blk.push((adj & 0xFF) as u8);
                blk.push(((adj >> 8) & 0xFF) as u8);
            }

            // Symbol_Compression_Modes = 0 (all Predefined_Mode: LL=0, OF=0, ML=0)
            blk.push(0x00);

            // 3. Encode sequences in reverse order using Predefined FSE tables
            let mut bw = FwdBitWriter::new();
            let last = &seqs[nseq - 1];
            let (ll_c, ll_eb, ll_ev) = ll_code_and_extra(last.ll);
            let (ml_c, ml_eb, ml_ev) = ml_code_and_extra(last.ml);
            let (of_c, of_eb, of_ev) = of_code_and_extra(last.off_val);

            let mut ll_st = ll_fse.first_state_for(ll_c);
            let mut ml_st = ml_fse.first_state_for(ml_c);
            let mut of_st = of_fse.first_state_for(of_c);

            bw.write_bits(ll_ev, usize::from(ll_eb));
            bw.write_bits(ml_ev, usize::from(ml_eb));
            bw.write_bits(of_ev, usize::from(of_eb));

            for seq in seqs[..nseq - 1].iter().rev() {
                let (lc, leb, lev) = ll_code_and_extra(seq.ll);
                let (mc, meb, mev) = ml_code_and_extra(seq.ml);
                let (oc, oeb, oev) = of_code_and_extra(seq.off_val);

                let (of_prev, of_nb, of_bits) = of_fse.encode_transition(oc, of_st);
                let (ml_prev, ml_nb, ml_bits) = ml_fse.encode_transition(mc, ml_st);
                let (ll_prev, ll_nb, ll_bits) = ll_fse.encode_transition(lc, ll_st);

                of_st = of_prev;
                ml_st = ml_prev;
                ll_st = ll_prev;

                bw.write_bits(of_bits, of_nb);
                bw.write_bits(ml_bits, ml_nb);
                bw.write_bits(ll_bits, ll_nb);

                bw.write_bits(lev, usize::from(leb));
                bw.write_bits(mev, usize::from(meb));
                bw.write_bits(oev, usize::from(oeb));
            }

            bw.write_bits(u32::from(ml_st), usize::from(ml_fse.accuracy_log));
            bw.write_bits(u32::from(of_st), usize::from(of_fse.accuracy_log));
            bw.write_bits(u32::from(ll_st), usize::from(ll_fse.accuracy_log));
            blk.extend_from_slice(&bw.finish_with_sentinel());

            if blk.len() < src.len() {
                *rep = cur_rep;
                out.extend_from_slice(&blk);
                2 // Compressed_Block
            } else {
                out.extend_from_slice(src);
                0 // Raw_Block
            }
        }

        pub(in super::super) struct ZstdCompStream {
            window_max: usize,
            in_buf: Vec<u8>,
            window: Vec<u8>,
            out_buf: Vec<u8>,
            out_pos: usize,
            rep: [usize; 3],
            ll_fse: FseTable,
            ml_fse: FseTable,
            of_fse: FseTable,
            xxh: Xxh64,
            ended: bool,
        }

        impl ZstdCompStream {
            pub(in super::super) fn new(level_param: i32) -> Result<Self, i32> {
                if !(-7..=19).contains(&level_param) {
                    return Err(-EINVAL);
                }
                let ll_fse = FseTable::build(&PREDEF_LL_NORM, 6)?;
                let ml_fse = FseTable::build(&PREDEF_ML_NORM, 6)?;
                let of_fse = FseTable::build(&PREDEF_OF_NORM, 5)?;

                // Frame header: Magic + FHD (Content_Checksum=1, Single_Segment=0) + Window_Desc (128 KiB, log=17)
                let mut out_buf = Vec::with_capacity(64);
                out_buf.extend_from_slice(&ZSTD_MAGIC.to_le_bytes());
                out_buf.push(0x04); // Content_Checksum_flag = 1
                out_buf.push((17u8 - 10) << 3); // Window_Descriptor = 128 KiB (<= 8 MiB cap)

                Ok(Self {
                    window_max: 128 * 1024,
                    in_buf: Vec::new(),
                    window: Vec::new(),
                    out_buf,
                    out_pos: 0,
                    rep: [1, 4, 8],
                    ll_fse,
                    ml_fse,
                    of_fse,
                    xxh: Xxh64::new(),
                    ended: false,
                })
            }

            fn emit_block(&mut self, last_block: bool) {
                let mut body = Vec::new();
                let btype = if self.in_buf.is_empty() {
                    0u8
                } else {
                    self.xxh.update(&self.in_buf);
                    compress_block_zstd(
                        &self.in_buf,
                        &self.window,
                        &mut self.rep,
                        &self.ll_fse,
                        &self.ml_fse,
                        &self.of_fse,
                        &mut body,
                    )
                };

                let bsize = if btype == 1 {
                    self.in_buf.len()
                } else {
                    body.len()
                };
                let hdr = (if last_block { 1u32 } else { 0u32 })
                    | (u32::from(btype) << 1)
                    | ((bsize as u32) << 3);
                self.out_buf.push((hdr & 0xFF) as u8);
                self.out_buf.push(((hdr >> 8) & 0xFF) as u8);
                self.out_buf.push(((hdr >> 16) & 0xFF) as u8);
                self.out_buf.extend_from_slice(&body);

                // Update sliding window
                if !self.in_buf.is_empty() {
                    let total = self.window.len() + self.in_buf.len();
                    if total > self.window_max {
                        let drop = total - self.window_max;
                        if drop >= self.window.len() {
                            self.window.clear();
                            let keep = self.in_buf.len().min(self.window_max);
                            let start = self.in_buf.len() - keep;
                            self.window.extend_from_slice(&self.in_buf[start..]);
                        } else {
                            self.window.drain(..drop);
                            self.window.extend_from_slice(&self.in_buf);
                        }
                    } else {
                        self.window.extend_from_slice(&self.in_buf);
                    }
                    self.in_buf.clear();
                }
            }

            fn drain(&mut self, dst: &mut [u8]) -> usize {
                let avail = self.out_buf.len().saturating_sub(self.out_pos);
                if avail == 0 || dst.is_empty() {
                    return 0;
                }
                let n = avail.min(dst.len());
                dst[..n].copy_from_slice(&self.out_buf[self.out_pos..self.out_pos + n]);
                self.out_pos += n;
                if self.out_pos == self.out_buf.len() {
                    self.out_buf.clear();
                    self.out_pos = 0;
                }
                n
            }

            pub(in super::super) fn step(
                &mut self,
                input: &[u8],
                output: &mut [u8],
                directive: i32,
            ) -> Result<(usize, usize, u32), i32> {
                if !(0..=2).contains(&directive) {
                    return Err(-EINVAL);
                }
                if self.ended {
                    let wrote = self.drain(output);
                    let status = if self.out_pos == self.out_buf.len() {
                        KWACCEL_STREAM_EOF
                    } else {
                        KWACCEL_STREAM_MORE_OUT
                    };
                    return Ok((0, wrote, status));
                }

                let mut out_written = self.drain(output);
                if self.out_pos < self.out_buf.len() {
                    return Ok((0, out_written, KWACCEL_STREAM_MORE_OUT));
                }

                let mut in_pos = 0usize;
                while in_pos < input.len() {
                    let space = MAX_BLOCK_SIZE - self.in_buf.len();
                    let take = space.min(input.len() - in_pos);
                    self.in_buf.extend_from_slice(&input[in_pos..in_pos + take]);
                    in_pos += take;
                    if self.in_buf.len() == MAX_BLOCK_SIZE {
                        let is_last = directive == 2 && in_pos == input.len();
                        self.emit_block(is_last);
                        if is_last {
                            let csum = self.xxh.digest32();
                            self.out_buf.extend_from_slice(&csum.to_le_bytes());
                            self.ended = true;
                        }
                        out_written += self.drain(&mut output[out_written..]);
                        if self.out_pos < self.out_buf.len() {
                            return Ok((in_pos, out_written, KWACCEL_STREAM_MORE_OUT));
                        }
                    }
                }

                if !self.ended {
                    if directive == 1 && !self.in_buf.is_empty() {
                        self.emit_block(false);
                        out_written += self.drain(&mut output[out_written..]);
                    } else if directive == 2 {
                        self.emit_block(true);
                        let csum = self.xxh.digest32();
                        self.out_buf.extend_from_slice(&csum.to_le_bytes());
                        self.ended = true;
                        out_written += self.drain(&mut output[out_written..]);
                    }
                }

                let status = if self.ended && self.out_pos == self.out_buf.len() {
                    KWACCEL_STREAM_EOF
                } else if self.out_pos < self.out_buf.len() {
                    KWACCEL_STREAM_MORE_OUT
                } else {
                    0
                };
                Ok((in_pos, out_written, status))
            }
        }

        enum DecState {
            Magic,
            SkippableLen,
            SkippableBody(usize),
            FrameHeaderDesc,
            FrameHeaderRest {
                fhd: u8,
                need: usize,
            },
            BlockHeader,
            BlockBody {
                last: bool,
                btype: u8,
                bsize: usize,
                payload_len: usize,
            },
            ContentChecksum,
            Done,
        }

        pub(in super::super) struct ZstdDecompStream {
            max_window_bytes: usize,
            state: DecState,
            acc: Vec<u8>,
            window_size: usize,
            has_checksum: bool,
            expected_fcs: Option<u64>,
            decoded_total: u64,
            window: Vec<u8>,
            out_buf: Vec<u8>,
            out_pos: usize,
            xxh: Xxh64,
            rep: [usize; 3],
            huff: Option<HuffTable>,
            ll_fse: Option<FseTable>,
            ml_fse: Option<FseTable>,
            of_fse: Option<FseTable>,
            predef_ll: FseTable,
            predef_ml: FseTable,
            predef_of: FseTable,
        }

        impl ZstdDecompStream {
            pub(in super::super) fn new(max_wlog_param: i32) -> Result<Self, i32> {
                let wlog = if max_wlog_param <= 0 {
                    KWACCEL_MAX_ZSTD_WINDOW_LOG
                } else {
                    (max_wlog_param as u32).min(KWACCEL_MAX_ZSTD_WINDOW_LOG)
                };
                Ok(Self {
                    max_window_bytes: 1usize << wlog,
                    state: DecState::Magic,
                    acc: Vec::new(),
                    window_size: 128 * 1024,
                    has_checksum: false,
                    expected_fcs: None,
                    decoded_total: 0,
                    window: Vec::new(),
                    out_buf: Vec::new(),
                    out_pos: 0,
                    xxh: Xxh64::new(),
                    rep: [1, 4, 8],
                    huff: None,
                    ll_fse: None,
                    ml_fse: None,
                    of_fse: None,
                    predef_ll: FseTable::build(&PREDEF_LL_NORM, 6)?,
                    predef_ml: FseTable::build(&PREDEF_ML_NORM, 6)?,
                    predef_of: FseTable::build(&PREDEF_OF_NORM, 5)?,
                })
            }

            fn drain(&mut self, dst: &mut [u8]) -> usize {
                let avail = self.out_buf.len().saturating_sub(self.out_pos);
                if avail == 0 || dst.is_empty() {
                    return 0;
                }
                let n = avail.min(dst.len());
                dst[..n].copy_from_slice(&self.out_buf[self.out_pos..self.out_pos + n]);
                self.out_pos += n;
                if self.out_pos == self.out_buf.len() {
                    self.out_buf.clear();
                    self.out_pos = 0;
                }
                n
            }

            fn append_output(&mut self, data: &[u8]) -> Result<(), i32> {
                self.decoded_total = self
                    .decoded_total
                    .checked_add(data.len() as u64)
                    .ok_or(-E2BIG)?;
                if let Some(fcs) = self.expected_fcs
                    && self.decoded_total > fcs
                {
                    return Err(-EBADMSG);
                }
                if self.has_checksum {
                    self.xxh.update(data);
                }
                self.out_buf.extend_from_slice(data);
                if self.window_size > 0 {
                    let total = self.window.len() + data.len();
                    if total > self.window_size {
                        let drop = total - self.window_size;
                        if drop >= self.window.len() {
                            self.window.clear();
                            let keep = data.len().min(self.window_size);
                            self.window
                                .extend_from_slice(&data[data.len() - keep..]);
                        } else {
                            self.window.drain(..drop);
                            self.window.extend_from_slice(data);
                        }
                    } else {
                        self.window.extend_from_slice(data);
                    }
                }
                Ok(())
            }

            fn decode_compressed_block(&mut self, src: &[u8]) -> Result<Vec<u8>, i32> {
                if src.is_empty() {
                    return Err(-EBADMSG);
                }
                // 1. Literals section
                let b0 = src[0];
                let lit_type = b0 & 0x03;
                let size_format = (b0 >> 2) & 0x03;
                let mut pos;
                let mut literals: Vec<u8> = Vec::new();

                match lit_type {
                    0 | 1 => {
                        let (regen_size, hdr_len) = match size_format {
                            0 | 2 => (usize::from(b0 >> 3), 1usize),
                            1 => {
                                if src.len() < 2 {
                                    return Err(-EBADMSG);
                                }
                                let v = (usize::from(b0) >> 4) | (usize::from(src[1]) << 4);
                                (v, 2usize)
                            }
                            3 => {
                                if src.len() < 3 {
                                    return Err(-EBADMSG);
                                }
                                let v = (usize::from(b0) >> 4)
                                    | (usize::from(src[1]) << 4)
                                    | (usize::from(src[2]) << 12);
                                (v, 3usize)
                            }
                            _ => unreachable!(),
                        };
                        if regen_size > MAX_BLOCK_SIZE {
                            return Err(-EBADMSG);
                        }
                        pos = hdr_len;
                        if lit_type == 0 {
                            if pos + regen_size > src.len() {
                                return Err(-EBADMSG);
                            }
                            literals.extend_from_slice(&src[pos..pos + regen_size]);
                            pos += regen_size;
                        } else {
                            if pos >= src.len() {
                                return Err(-EBADMSG);
                            }
                            literals.resize(regen_size, src[pos]);
                            pos += 1;
                        }
                    }
                    2 | 3 => {
                        let (single_stream, regen_size, comp_size, hdr_len) = match size_format {
                            0 | 1 => {
                                if src.len() < 3 {
                                    return Err(-EBADMSG);
                                }
                                let v = u32::from(src[0])
                                    | (u32::from(src[1]) << 8)
                                    | (u32::from(src[2]) << 16);
                                let regen = ((v >> 4) & 0x3FF) as usize;
                                let comp = ((v >> 14) & 0x3FF) as usize;
                                (size_format == 0, regen, comp, 3usize)
                            }
                            2 => {
                                if src.len() < 4 {
                                    return Err(-EBADMSG);
                                }
                                let v = read_u32_le(src, 0);
                                let regen = ((v >> 4) & 0x3FFF) as usize;
                                let comp = ((v >> 18) & 0x3FFF) as usize;
                                (false, regen, comp, 4usize)
                            }
                            3 => {
                                if src.len() < 5 {
                                    return Err(-EBADMSG);
                                }
                                let v = u64::from(src[0])
                                    | (u64::from(src[1]) << 8)
                                    | (u64::from(src[2]) << 16)
                                    | (u64::from(src[3]) << 24)
                                    | (u64::from(src[4]) << 32);
                                let regen = ((v >> 4) & 0x3_FFFF) as usize;
                                let comp = ((v >> 22) & 0x3_FFFF) as usize;
                                (false, regen, comp, 5usize)
                            }
                            _ => unreachable!(),
                        };
                        if regen_size > MAX_BLOCK_SIZE || hdr_len + comp_size > src.len() {
                            return Err(-EBADMSG);
                        }
                        let lit_end = hdr_len + comp_size;
                        pos = hdr_len;
                        if lit_type == 2 {
                            let (ht, used) = HuffTable::decode(&src[pos..lit_end])?;
                            self.huff = Some(ht);
                            pos += used;
                        }
                        let ht = self.huff.as_ref().ok_or(-EBADMSG)?;
                        literals.reserve(regen_size);
                        if single_stream {
                            ht.decode_stream(&src[pos..lit_end], &mut literals, regen_size)?;
                        } else {
                            if pos + 6 > lit_end {
                                return Err(-EBADMSG);
                            }
                            let s1 = usize::from(u16::from_le_bytes([src[pos], src[pos + 1]]));
                            let s2 = usize::from(u16::from_le_bytes([src[pos + 2], src[pos + 3]]));
                            let s3 = usize::from(u16::from_le_bytes([src[pos + 4], src[pos + 5]]));
                            pos += 6;
                            if pos + s1 + s2 + s3 > lit_end {
                                return Err(-EBADMSG);
                            }
                            let s4 = lit_end - (pos + s1 + s2 + s3);
                            let chunk = regen_size.div_ceil(4);
                            let last_chunk = regen_size.checked_sub(chunk * 3).ok_or(-EBADMSG)?;
                            ht.decode_stream(&src[pos..pos + s1], &mut literals, chunk)?;
                            pos += s1;
                            ht.decode_stream(&src[pos..pos + s2], &mut literals, chunk)?;
                            pos += s2;
                            ht.decode_stream(&src[pos..pos + s3], &mut literals, chunk)?;
                            pos += s3;
                            ht.decode_stream(&src[pos..pos + s4], &mut literals, last_chunk)?;
                        }
                        pos = lit_end;
                    }
                    _ => unreachable!(),
                }

                // 2. Sequences section
                if pos >= src.len() {
                    return Err(-EBADMSG);
                }
                let seq_b0 = src[pos];
                pos += 1;
                let nseq = if seq_b0 == 0 {
                    0usize
                } else if seq_b0 < 128 {
                    usize::from(seq_b0)
                } else if seq_b0 < 255 {
                    if pos >= src.len() {
                        return Err(-EBADMSG);
                    }
                    let v = ((usize::from(seq_b0) - 128) << 8) + usize::from(src[pos]);
                    pos += 1;
                    v
                } else {
                    if pos + 2 > src.len() {
                        return Err(-EBADMSG);
                    }
                    let v = usize::from(u16::from_le_bytes([src[pos], src[pos + 1]])) + 0x7F00;
                    pos += 2;
                    v
                };

                if nseq == 0 {
                    if pos != src.len() {
                        return Err(-EBADMSG);
                    }
                    return Ok(literals);
                }

                if pos >= src.len() {
                    return Err(-EBADMSG);
                }
                let modes = src[pos];
                pos += 1;
                if (modes & 0x03) != 0 {
                    return Err(-EBADMSG);
                }
                let ll_mode = (modes >> 6) & 0x03;
                let of_mode = (modes >> 4) & 0x03;
                let ml_mode = (modes >> 2) & 0x03;

                let ll_tbl = match ll_mode {
                    0 => self.predef_ll.clone(),
                    1 => {
                        if pos >= src.len() || src[pos] > 35 {
                            return Err(-EBADMSG);
                        }
                        let sym = src[pos];
                        pos += 1;
                        FseTable::rle(sym)
                    }
                    2 => {
                        let (t, used) = FseTable::decode_header(&src[pos..], 35, 9)?;
                        pos += used;
                        t
                    }
                    3 => self.ll_fse.clone().ok_or(-EBADMSG)?,
                    _ => unreachable!(),
                };
                let of_tbl = match of_mode {
                    0 => self.predef_of.clone(),
                    1 => {
                        if pos >= src.len() || src[pos] > 31 {
                            return Err(-EBADMSG);
                        }
                        let sym = src[pos];
                        pos += 1;
                        FseTable::rle(sym)
                    }
                    2 => {
                        let (t, used) = FseTable::decode_header(&src[pos..], 31, 8)?;
                        pos += used;
                        t
                    }
                    3 => self.of_fse.clone().ok_or(-EBADMSG)?,
                    _ => unreachable!(),
                };
                let ml_tbl = match ml_mode {
                    0 => self.predef_ml.clone(),
                    1 => {
                        if pos >= src.len() || src[pos] > 52 {
                            return Err(-EBADMSG);
                        }
                        let sym = src[pos];
                        pos += 1;
                        FseTable::rle(sym)
                    }
                    2 => {
                        let (t, used) = FseTable::decode_header(&src[pos..], 52, 9)?;
                        pos += used;
                        t
                    }
                    3 => self.ml_fse.clone().ok_or(-EBADMSG)?,
                    _ => unreachable!(),
                };

                self.ll_fse = Some(ll_tbl.clone());
                self.of_fse = Some(of_tbl.clone());
                self.ml_fse = Some(ml_tbl.clone());

                let mut br = RevBitReader::new(&src[pos..])?;
                let mut ll_st = br.read_bits(usize::from(ll_tbl.accuracy_log))? as usize;
                let mut of_st = br.read_bits(usize::from(of_tbl.accuracy_log))? as usize;
                let mut ml_st = br.read_bits(usize::from(ml_tbl.accuracy_log))? as usize;

                let mut out = Vec::with_capacity(literals.len().saturating_mul(2).min(MAX_BLOCK_SIZE));
                let mut lit_pos = 0usize;

                for seq_i in 0..nseq {
                    let ll_e = *ll_tbl.entries.get(ll_st).ok_or(-EBADMSG)?;
                    let of_e = *of_tbl.entries.get(of_st).ok_or(-EBADMSG)?;
                    let ml_e = *ml_tbl.entries.get(ml_st).ok_or(-EBADMSG)?;

                    let ll_sym = usize::from(ll_e.symbol);
                    let of_sym = usize::from(of_e.symbol);
                    let ml_sym = usize::from(ml_e.symbol);
                    if ll_sym >= LL_TABLE.len() || ml_sym >= ML_TABLE.len() || of_sym > 31 {
                        return Err(-EBADMSG);
                    }

                    // Order per RFC 8878: Offset extra, Match_Length extra, Literals_Length extra
                    let of_extra = br.read_bits(of_sym)?;
                    let (ml_base, ml_eb) = ML_TABLE[ml_sym];
                    let ml_extra = br.read_bits(usize::from(ml_eb))?;
                    let (ll_base, ll_eb) = LL_TABLE[ll_sym];
                    let ll_extra = br.read_bits(usize::from(ll_eb))?;

                    let ll = (ll_base + ll_extra) as usize;
                    let ml = (ml_base + ml_extra) as usize;
                    let off_val = ((1u64 << of_sym) + u64::from(of_extra)) as usize;

                    if seq_i + 1 < nseq {
                        let ll_b = br.read_bits(usize::from(ll_e.num_bits))? as usize;
                        let ml_b = br.read_bits(usize::from(ml_e.num_bits))? as usize;
                        let of_b = br.read_bits(usize::from(of_e.num_bits))? as usize;
                        ll_st = usize::from(ll_e.baseline) + ll_b;
                        ml_st = usize::from(ml_e.baseline) + ml_b;
                        of_st = usize::from(of_e.baseline) + of_b;
                    }

                    // Resolve repeat offset (RFC 8878 Section 3.1.1.5)
                    let offset = if off_val > 3 {
                        let o = off_val - 3;
                        self.rep[2] = self.rep[1];
                        self.rep[1] = self.rep[0];
                        self.rep[0] = o;
                        o
                    } else if ll > 0 {
                        match off_val {
                            1 => self.rep[0],
                            2 => {
                                self.rep.swap(0, 1);
                                self.rep[0]
                            }
                            3 => {
                                let o = self.rep[2];
                                self.rep[2] = self.rep[1];
                                self.rep[1] = self.rep[0];
                                self.rep[0] = o;
                                o
                            }
                            _ => return Err(-EBADMSG),
                        }
                    } else {
                        match off_val {
                            1 => {
                                self.rep.swap(0, 1);
                                self.rep[0]
                            }
                            2 => {
                                let o = self.rep[2];
                                self.rep[2] = self.rep[1];
                                self.rep[1] = self.rep[0];
                                self.rep[0] = o;
                                o
                            }
                            3 => {
                                let o = self.rep[0].checked_sub(1).ok_or(-EBADMSG)?;
                                if o == 0 {
                                    return Err(-EBADMSG);
                                }
                                self.rep[2] = self.rep[1];
                                self.rep[1] = self.rep[0];
                                self.rep[0] = o;
                                o
                            }
                            _ => return Err(-EBADMSG),
                        }
                    };

                    if lit_pos + ll > literals.len() || out.len() + ll + ml > MAX_BLOCK_SIZE {
                        return Err(-EBADMSG);
                    }
                    out.extend_from_slice(&literals[lit_pos..lit_pos + ll]);
                    lit_pos += ll;

                    let total_hist = self.window.len() + out.len();
                    if offset == 0 || offset > total_hist || offset > self.window_size {
                        return Err(-EBADMSG);
                    }

                    if offset <= out.len() {
                        for mpos in (out.len() - offset..).take(ml) {
                            let b = out[mpos];
                            out.push(b);
                        }
                    } else {
                        let from_win = offset - out.len();
                        let win_start = self.window.len() - from_win;
                        let take_win = from_win.min(ml);
                        out.extend_from_slice(&self.window[win_start..win_start + take_win]);
                        let rem = ml - take_win;
                        for mpos in 0..rem {
                            let b = out[mpos];
                            out.push(b);
                        }
                    }
                }

                if br.bits_left != 0 {
                    return Err(-EBADMSG);
                }
                if lit_pos < literals.len() {
                    if out.len() + (literals.len() - lit_pos) > MAX_BLOCK_SIZE {
                        return Err(-EBADMSG);
                    }
                    out.extend_from_slice(&literals[lit_pos..]);
                }
                Ok(out)
            }

            pub(in super::super) fn step(
                &mut self,
                input: &[u8],
                output: &mut [u8],
                _is_finish: bool,
            ) -> Result<(usize, usize, u32), i32> {
                let mut out_written = self.drain(output);
                if self.out_pos < self.out_buf.len() {
                    return Ok((0, out_written, KWACCEL_STREAM_MORE_OUT));
                }
                if matches!(self.state, DecState::Done) {
                    return Ok((0, out_written, KWACCEL_STREAM_EOF));
                }

                let mut in_pos = 0usize;
                while in_pos < input.len() {
                    match self.state {
                        DecState::Done => break,
                        DecState::Magic => {
                            let need = 4 - self.acc.len();
                            let take = need.min(input.len() - in_pos);
                            self.acc.extend_from_slice(&input[in_pos..in_pos + take]);
                            in_pos += take;
                            if self.acc.len() == 4 {
                                let m = read_u32_le(&self.acc, 0);
                                self.acc.clear();
                                if m == ZSTD_MAGIC {
                                    self.state = DecState::FrameHeaderDesc;
                                } else if (m & SKIPPABLE_MASK) == SKIPPABLE_BASE {
                                    self.state = DecState::SkippableLen;
                                } else {
                                    return Err(-EBADMSG);
                                }
                            }
                        }
                        DecState::SkippableLen => {
                            let need = 4 - self.acc.len();
                            let take = need.min(input.len() - in_pos);
                            self.acc.extend_from_slice(&input[in_pos..in_pos + take]);
                            in_pos += take;
                            if self.acc.len() == 4 {
                                let len = read_u32_le(&self.acc, 0) as usize;
                                self.acc.clear();
                                self.state = if len == 0 {
                                    DecState::Magic
                                } else {
                                    DecState::SkippableBody(len)
                                };
                            }
                        }
                        DecState::SkippableBody(rem) => {
                            let take = rem.min(input.len() - in_pos);
                            in_pos += take;
                            if take == rem {
                                self.state = DecState::Magic;
                            } else {
                                self.state = DecState::SkippableBody(rem - take);
                            }
                        }
                        DecState::FrameHeaderDesc => {
                            let fhd = input[in_pos];
                            in_pos += 1;
                            if (fhd & 0x08) != 0 {
                                // Reserved bit must be 0
                                return Err(-EBADMSG);
                            }
                            let did_flag = fhd & 0x03;
                            if did_flag != 0 {
                                // Custom dictionary frame: fall back cleanly to real libzstd
                                return Err(-EOPNOTSUPP);
                            }
                            let single_segment = (fhd & 0x20) != 0;
                            let fcs_flag = fhd >> 6;
                            let fcs_len = match (fcs_flag, single_segment) {
                                (0, false) => 0usize,
                                (0, true) => 1usize,
                                (1, _) => 2usize,
                                (2, _) => 4usize,
                                (3, _) => 8usize,
                                _ => unreachable!(),
                            };
                            let wd_len = if single_segment { 0usize } else { 1usize };
                            let need = wd_len + fcs_len;
                            self.has_checksum = (fhd & 0x04) != 0;
                            self.acc.clear();
                            if need == 0 {
                                self.window_size = self.max_window_bytes;
                                self.expected_fcs = None;
                                self.reset_frame_state();
                                self.state = DecState::BlockHeader;
                            } else {
                                self.state = DecState::FrameHeaderRest { fhd, need };
                            }
                        }
                        DecState::FrameHeaderRest { fhd, need } => {
                            let rem = need - self.acc.len();
                            let take = rem.min(input.len() - in_pos);
                            self.acc.extend_from_slice(&input[in_pos..in_pos + take]);
                            in_pos += take;
                            if self.acc.len() == need {
                                let single_segment = (fhd & 0x20) != 0;
                                let mut p = 0usize;
                                let mut win_sz = 0u64;
                                if !single_segment {
                                    let wd = self.acc[0];
                                    p = 1;
                                    let exp = u32::from(wd >> 3);
                                    let mant = u64::from(wd & 7);
                                    let shift = 10 + exp;
                                    if shift >= 63 {
                                        return Err(-E2BIG);
                                    }
                                    let base = 1u64 << shift;
                                    win_sz = base.saturating_add((base >> 3).saturating_mul(mant));
                                    if win_sz > self.max_window_bytes as u64 {
                                        return Err(-E2BIG);
                                    }
                                }
                                let fcs_slice = &self.acc[p..];
                                let fcs = match fcs_slice.len() {
                                    0 => None,
                                    1 => Some(u64::from(fcs_slice[0])),
                                    2 => Some(
                                        u64::from(u16::from_le_bytes([fcs_slice[0], fcs_slice[1]]))
                                            + 256,
                                    ),
                                    4 => Some(u64::from(read_u32_le(fcs_slice, 0))),
                                    8 => Some(read_u64_le(fcs_slice, 0)),
                                    _ => return Err(-EBADMSG),
                                };
                                if single_segment {
                                    let ss = fcs.ok_or(-EBADMSG)?;
                                    if ss > self.max_window_bytes as u64 {
                                        return Err(-E2BIG);
                                    }
                                    win_sz = ss;
                                }
                                self.window_size = win_sz as usize;
                                self.expected_fcs = fcs;
                                self.acc.clear();
                                self.reset_frame_state();
                                self.state = DecState::BlockHeader;
                            }
                        }
                        DecState::BlockHeader => {
                            let need = 3 - self.acc.len();
                            let take = need.min(input.len() - in_pos);
                            self.acc.extend_from_slice(&input[in_pos..in_pos + take]);
                            in_pos += take;
                            if self.acc.len() == 3 {
                                let h = u32::from(self.acc[0])
                                    | (u32::from(self.acc[1]) << 8)
                                    | (u32::from(self.acc[2]) << 16);
                                self.acc.clear();
                                let last = (h & 1) != 0;
                                let btype = ((h >> 1) & 3) as u8;
                                let bsize = (h >> 3) as usize;
                                if btype == 3 || bsize > MAX_BLOCK_SIZE {
                                    return Err(-EBADMSG);
                                }
                                let payload_len = match btype {
                                    0 | 2 => bsize,
                                    1 => 1,
                                    _ => return Err(-EBADMSG),
                                };
                                if payload_len == 0 {
                                    self.state = if last {
                                        if self.has_checksum {
                                            DecState::ContentChecksum
                                        } else {
                                            self.finish_verify_fcs()?;
                                            DecState::Done
                                        }
                                    } else {
                                        DecState::BlockHeader
                                    };
                                } else {
                                    self.state = DecState::BlockBody {
                                        last,
                                        btype,
                                        bsize,
                                        payload_len,
                                    };
                                }
                            }
                        }
                        DecState::BlockBody {
                            last,
                            btype,
                            bsize,
                            payload_len,
                        } => {
                            let need = payload_len - self.acc.len();
                            let take = need.min(input.len() - in_pos);
                            self.acc.extend_from_slice(&input[in_pos..in_pos + take]);
                            in_pos += take;
                            if self.acc.len() == payload_len {
                                let payload = std::mem::take(&mut self.acc);
                                let decoded = match btype {
                                    0 => payload,
                                    1 => vec![payload[0]; bsize],
                                    2 => self.decode_compressed_block(&payload)?,
                                    _ => return Err(-EBADMSG),
                                };
                                self.append_output(&decoded)?;
                                self.state = if last {
                                    if self.has_checksum {
                                        DecState::ContentChecksum
                                    } else {
                                        self.finish_verify_fcs()?;
                                        DecState::Done
                                    }
                                } else {
                                    DecState::BlockHeader
                                };
                                out_written += self.drain(&mut output[out_written..]);
                                if self.out_pos < self.out_buf.len() {
                                    return Ok((in_pos, out_written, KWACCEL_STREAM_MORE_OUT));
                                }
                            }
                        }
                        DecState::ContentChecksum => {
                            let need = 4 - self.acc.len();
                            let take = need.min(input.len() - in_pos);
                            self.acc.extend_from_slice(&input[in_pos..in_pos + take]);
                            in_pos += take;
                            if self.acc.len() == 4 {
                                let expected = read_u32_le(&self.acc, 0);
                                self.acc.clear();
                                if expected != self.xxh.digest32() {
                                    return Err(-EBADMSG);
                                }
                                self.finish_verify_fcs()?;
                                self.state = DecState::Done;
                                break;
                            }
                        }
                    }
                }

                let status = if matches!(self.state, DecState::Done)
                    && self.out_pos == self.out_buf.len()
                {
                    KWACCEL_STREAM_EOF
                } else if self.out_pos < self.out_buf.len() {
                    KWACCEL_STREAM_MORE_OUT
                } else {
                    0
                };
                Ok((in_pos, out_written, status))
            }

            fn reset_frame_state(&mut self) {
                self.decoded_total = 0;
                self.window.clear();
                self.xxh = Xxh64::new();
                self.rep = [1, 4, 8];
                self.huff = None;
                self.ll_fse = None;
                self.ml_fse = None;
                self.of_fse = None;
            }

            fn finish_verify_fcs(&self) -> Result<(), i32> {
                if let Some(fcs) = self.expected_fcs
                    && self.decoded_total != fcs
                {
                    return Err(-EBADMSG);
                }
                Ok(())
            }
        }

        pub(in super::super) fn oneshot_compress(
            src: &[u8],
            dst: &mut [u8],
            level: i32,
        ) -> Result<usize, i32> {
            let mut enc = ZstdCompStream::new(level)?;
            let mut in_pos = 0usize;
            let mut out_pos = 0usize;
            loop {
                let (used, wrote, status) = enc.step(&src[in_pos..], &mut dst[out_pos..], 2)?;
                in_pos += used;
                out_pos += wrote;
                if (status & KWACCEL_STREAM_EOF) != 0 {
                    return Ok(out_pos);
                }
                if out_pos == dst.len() {
                    return Err(-ENOSPC);
                }
                if used == 0 && wrote == 0 {
                    return Err(-ENOSPC);
                }
            }
        }

        pub(in super::super) fn oneshot_decompress(src: &[u8], dst: &mut [u8]) -> Result<usize, i32> {
            let mut dec = ZstdDecompStream::new(KWACCEL_MAX_ZSTD_WINDOW_LOG as i32)?;
            let mut in_pos = 0usize;
            let mut out_pos = 0usize;
            loop {
                let (used, wrote, status) = dec.step(&src[in_pos..], &mut dst[out_pos..], true)?;
                in_pos += used;
                out_pos += wrote;
                if (status & KWACCEL_STREAM_EOF) != 0 {
                    if in_pos != src.len() {
                        // Reject trailing bytes / multi-frame bombs in one-shot API
                        return Err(-EBADMSG);
                    }
                    return Ok(out_pos);
                }
                if out_pos == dst.len() && (status & KWACCEL_STREAM_MORE_OUT) != 0 {
                    return Err(-ENOSPC);
                }
                if used == 0 && wrote == 0 {
                    return Err(-EBADMSG);
                }
            }
        }
    }

    #[cfg(not(feature = "kwaccel-zstd"))]
    pub(super) use soft::{ZstdCompStream, ZstdDecompStream, oneshot_compress, oneshot_decompress};
}

// ---------------------------------------------------------------------------
// Asymmetric Crypto Offload:
// - Constant-time pure-Rust RFC 7748 X25519 (always enabled)
// - Hardware-accelerated Ed25519, ECDSA P-256, RSA via `ring` (`kwaccel-ring`)
// ---------------------------------------------------------------------------

mod asym_crypto {
    use super::EBADMSG;
    #[cfg(feature = "kwaccel-ring")]
    use super::EINVAL;
    #[cfg(not(feature = "kwaccel-ring"))]
    use super::EOPNOTSUPP;

    // Constant-time Curve25519 field arithmetic over GF(2^255 - 19) using 5x51-bit limbs.
    #[derive(Clone, Copy)]
    struct Fe([u64; 5]);

    const MASK51: u64 = (1u64 << 51) - 1;

    impl Fe {
        const ZERO: Self = Self([0, 0, 0, 0, 0]);
        const ONE: Self = Self([1, 0, 0, 0, 0]);

        fn from_bytes(bytes: &[u8; 32]) -> Self {
            let load64 = |off: usize| -> u64 {
                u64::from_le_bytes([
                    bytes[off],
                    bytes[off + 1],
                    bytes[off + 2],
                    bytes[off + 3],
                    bytes[off + 4],
                    bytes[off + 5],
                    bytes[off + 6],
                    bytes[off + 7],
                ])
            };
            let h0 = load64(0) & MASK51;
            let h1 = (load64(6) >> 3) & MASK51;
            let h2 = (load64(12) >> 6) & MASK51;
            let h3 = (load64(19) >> 1) & MASK51;
            // RFC 7748 Section 5: mask the most significant bit of u-coordinate
            let h4 = (load64(24) >> 12) & MASK51;
            Self([h0, h1, h2, h3, h4])
        }

        #[inline]
        fn add(self, o: Self) -> Self {
            Self([
                self.0[0] + o.0[0],
                self.0[1] + o.0[1],
                self.0[2] + o.0[2],
                self.0[3] + o.0[3],
                self.0[4] + o.0[4],
            ])
        }

        #[inline]
        fn sub(self, o: Self) -> Self {
            // Add 4*p to guarantee no underflow even when operands are unreduced sums
            const FOUR_P0: u64 = 0x001F_FFFF_FFFF_FFB4;
            const FOUR_P1234: u64 = 0x001F_FFFF_FFFF_FFFC;
            let mut r = [
                (self.0[0] + FOUR_P0) - o.0[0],
                (self.0[1] + FOUR_P1234) - o.0[1],
                (self.0[2] + FOUR_P1234) - o.0[2],
                (self.0[3] + FOUR_P1234) - o.0[3],
                (self.0[4] + FOUR_P1234) - o.0[4],
            ];
            let mut c = r[0] >> 51;
            r[0] &= MASK51;
            r[1] += c;
            c = r[1] >> 51;
            r[1] &= MASK51;
            r[2] += c;
            c = r[2] >> 51;
            r[2] &= MASK51;
            r[3] += c;
            c = r[3] >> 51;
            r[3] &= MASK51;
            r[4] += c;
            c = r[4] >> 51;
            r[4] &= MASK51;
            r[0] += c * 19;
            Self(r)
        }

        #[inline]
        fn mul(self, o: Self) -> Self {
            let a = self.0;
            let b = o.0;
            let b1_19 = u128::from(b[1]) * 19;
            let b2_19 = u128::from(b[2]) * 19;
            let b3_19 = u128::from(b[3]) * 19;
            let b4_19 = u128::from(b[4]) * 19;

            let a0 = u128::from(a[0]);
            let a1 = u128::from(a[1]);
            let a2 = u128::from(a[2]);
            let a3 = u128::from(a[3]);
            let a4 = u128::from(a[4]);
            let b0 = u128::from(b[0]);
            let b1 = u128::from(b[1]);
            let b2 = u128::from(b[2]);
            let b3 = u128::from(b[3]);
            let b4 = u128::from(b[4]);

            let mut t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
            let mut t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
            let mut t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
            let mut t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
            let mut t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

            let mut c = t0 >> 51;
            t0 &= u128::from(MASK51);
            t1 += c;
            c = t1 >> 51;
            t1 &= u128::from(MASK51);
            t2 += c;
            c = t2 >> 51;
            t2 &= u128::from(MASK51);
            t3 += c;
            c = t3 >> 51;
            t3 &= u128::from(MASK51);
            t4 += c;
            c = t4 >> 51;
            t4 &= u128::from(MASK51);
            t0 += c * 19;
            c = t0 >> 51;
            t0 &= u128::from(MASK51);
            t1 += c;

            Self([t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64])
        }

        #[inline]
        fn mul_a24(self) -> Self {
            const A24: u128 = 121_665;
            let mut t0 = u128::from(self.0[0]) * A24;
            let mut t1 = u128::from(self.0[1]) * A24;
            let mut t2 = u128::from(self.0[2]) * A24;
            let mut t3 = u128::from(self.0[3]) * A24;
            let mut t4 = u128::from(self.0[4]) * A24;

            let mut c = t0 >> 51;
            t0 &= u128::from(MASK51);
            t1 += c;
            c = t1 >> 51;
            t1 &= u128::from(MASK51);
            t2 += c;
            c = t2 >> 51;
            t2 &= u128::from(MASK51);
            t3 += c;
            c = t3 >> 51;
            t3 &= u128::from(MASK51);
            t4 += c;
            c = t4 >> 51;
            t4 &= u128::from(MASK51);
            t0 += c * 19;
            c = t0 >> 51;
            t0 &= u128::from(MASK51);
            t1 += c;

            Self([t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64])
        }

        #[inline]
        fn sq(self) -> Self {
            self.mul(self)
        }

        fn pow2k(mut self, k: usize) -> Self {
            for _ in 0..k {
                self = self.sq();
            }
            self
        }

        /// Fermat inversion `self^(p-2) mod p` via standard Curve25519 addition chain.
        fn invert(self) -> Self {
            let t0 = self.sq();
            let t1 = t0.pow2k(2);
            let t1 = self.mul(t1);
            let t0 = t0.mul(t1);
            let t2 = t0.sq();
            let t1 = t1.mul(t2);
            let t2 = t1.pow2k(5);
            let t1 = t2.mul(t1);
            let t2 = t1.pow2k(10);
            let t2 = t2.mul(t1);
            let t3 = t2.pow2k(20);
            let t2 = t3.mul(t2);
            let t2 = t2.pow2k(10);
            let t1 = t2.mul(t1);
            let t2 = t1.pow2k(50);
            let t2 = t2.mul(t1);
            let t3 = t2.pow2k(100);
            let t2 = t3.mul(t2);
            let t2 = t2.pow2k(50);
            let t1 = t2.mul(t1);
            let t1 = t1.pow2k(5);
            t1.mul(t0)
        }

        fn to_bytes(self) -> [u8; 32] {
            let mut h = self.0;
            // Full carry chain
            for _ in 0..2 {
                let mut c = h[0] >> 51;
                h[0] &= MASK51;
                h[1] += c;
                c = h[1] >> 51;
                h[1] &= MASK51;
                h[2] += c;
                c = h[2] >> 51;
                h[2] &= MASK51;
                h[3] += c;
                c = h[3] >> 51;
                h[3] &= MASK51;
                h[4] += c;
                c = h[4] >> 51;
                h[4] &= MASK51;
                h[0] += c * 19;
            }
            // Constant-time conditional subtraction of p = 2^255 - 19
            let mut q = (h[0] + 19) >> 51;
            q = (h[1] + q) >> 51;
            q = (h[2] + q) >> 51;
            q = (h[3] + q) >> 51;
            q = (h[4] + q) >> 51;

            h[0] += 19 * q;
            let mut c = h[0] >> 51;
            h[0] &= MASK51;
            h[1] += c;
            c = h[1] >> 51;
            h[1] &= MASK51;
            h[2] += c;
            c = h[2] >> 51;
            h[2] &= MASK51;
            h[3] += c;
            c = h[3] >> 51;
            h[3] &= MASK51;
            h[4] += c;
            h[4] &= MASK51;

            let mut out = [0u8; 32];
            out[0..8].copy_from_slice(&(h[0] | (h[1] << 51)).to_le_bytes());
            out[8..16].copy_from_slice(&((h[1] >> 13) | (h[2] << 38)).to_le_bytes());
            out[16..24].copy_from_slice(&((h[2] >> 26) | (h[3] << 25)).to_le_bytes());
            out[24..32].copy_from_slice(&((h[3] >> 39) | (h[4] << 12)).to_le_bytes());
            out
        }
    }

    #[inline]
    fn cswap(swap: u64, a: &mut Fe, b: &mut Fe) {
        let mask = 0u64.wrapping_sub(swap & 1);
        for i in 0..5 {
            let d = mask & (a.0[i] ^ b.0[i]);
            a.0[i] ^= d;
            b.0[i] ^= d;
        }
    }

    /// RFC 7748 X25519 scalar multiplication (rejects all-zero low-order shared secret).
    pub(super) fn x25519(scalar: &[u8; 32], u_coord: &[u8; 32]) -> Result<[u8; 32], i32> {
        let mut k = *scalar;
        k[0] &= 248;
        k[31] &= 127;
        k[31] |= 64;

        let x_1 = Fe::from_bytes(u_coord);
        let mut x_2 = Fe::ONE;
        let mut z_2 = Fe::ZERO;
        let mut x_3 = x_1;
        let mut z_3 = Fe::ONE;
        let mut swap = 0u64;

        for t in (0..255).rev() {
            let kt = u64::from((k[t / 8] >> (t & 7)) & 1);
            swap ^= kt;
            cswap(swap, &mut x_2, &mut x_3);
            cswap(swap, &mut z_2, &mut z_3);
            swap = kt;

            let a = x_2.add(z_2);
            let aa = a.sq();
            let b = x_2.sub(z_2);
            let bb = b.sq();
            let e = aa.sub(bb);
            let c = x_3.add(z_3);
            let d = x_3.sub(z_3);
            let da = d.mul(a);
            let cb = c.mul(b);
            x_3 = da.add(cb).sq();
            z_3 = x_1.mul(da.sub(cb).sq());
            x_2 = aa.mul(bb);
            z_2 = e.mul(aa.add(e.mul_a24()));
        }
        cswap(swap, &mut x_2, &mut x_3);
        cswap(swap, &mut z_2, &mut z_3);

        let out = x_2.mul(z_2.invert()).to_bytes();
        // Constant-time all-zero check (RFC 7748 Section 6.1)
        let mut acc = 0u8;
        for &b in &out {
            acc |= b;
        }
        if acc == 0 {
            return Err(-EBADMSG);
        }
        Ok(out)
    }

    #[cfg(feature = "kwaccel-ring")]
    pub(super) fn ed25519_verify(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), i32> {
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, pubkey)
            .verify(msg, sig)
            .map_err(|_| -EBADMSG)
    }

    #[cfg(not(feature = "kwaccel-ring"))]
    pub(super) fn ed25519_verify(
        _pubkey: &[u8; 32],
        _msg: &[u8],
        _sig: &[u8; 64],
    ) -> Result<(), i32> {
        Err(-EOPNOTSUPP)
    }

    #[cfg(feature = "kwaccel-ring")]
    pub(super) fn ed25519_sign(seed: &[u8; 32], msg: &[u8]) -> Result<[u8; 64], i32> {
        let kp = ring::signature::Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| -EINVAL)?;
        let sig = kp.sign(msg);
        let mut out = [0u8; 64];
        out.copy_from_slice(sig.as_ref());
        Ok(out)
    }

    #[cfg(not(feature = "kwaccel-ring"))]
    pub(super) fn ed25519_sign(_seed: &[u8; 32], _msg: &[u8]) -> Result<[u8; 64], i32> {
        Err(-EOPNOTSUPP)
    }

    #[cfg(feature = "kwaccel-ring")]
    pub(super) fn ecdsa_p256_verify(
        format: i32,
        pubkey: &[u8],
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), i32> {
        let alg = match format {
            0 => &ring::signature::ECDSA_P256_SHA256_ASN1,
            1 => &ring::signature::ECDSA_P256_SHA256_FIXED,
            _ => return Err(-EINVAL),
        };
        ring::signature::UnparsedPublicKey::new(alg, pubkey)
            .verify(msg, sig)
            .map_err(|_| -EBADMSG)
    }

    #[cfg(not(feature = "kwaccel-ring"))]
    pub(super) fn ecdsa_p256_verify(
        _format: i32,
        _pubkey: &[u8],
        _msg: &[u8],
        _sig: &[u8],
    ) -> Result<(), i32> {
        Err(-EOPNOTSUPP)
    }

    #[cfg(feature = "kwaccel-ring")]
    pub(super) fn rsa_verify(
        alg_id: i32,
        n: &[u8],
        e: &[u8],
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), i32> {
        let alg: &ring::signature::RsaParameters = match alg_id {
            0 => &ring::signature::RSA_PKCS1_2048_8192_SHA256,
            1 => &ring::signature::RSA_PKCS1_2048_8192_SHA384,
            2 => &ring::signature::RSA_PKCS1_2048_8192_SHA512,
            3 => &ring::signature::RSA_PSS_2048_8192_SHA256,
            4 => &ring::signature::RSA_PSS_2048_8192_SHA384,
            5 => &ring::signature::RSA_PSS_2048_8192_SHA512,
            _ => return Err(-EINVAL),
        };
        // Strip leading zero padding if caller passed ASN.1 signed-int style buffers
        let n_trim = n
            .iter()
            .position(|&b| b != 0)
            .map_or(&n[n.len()..], |i| &n[i..]);
        let e_trim = e
            .iter()
            .position(|&b| b != 0)
            .map_or(&e[e.len()..], |i| &e[i..]);
        if n_trim.len() < 256 || e_trim.is_empty() {
            return Err(-EINVAL);
        }
        let pk = ring::signature::RsaPublicKeyComponents {
            n: n_trim,
            e: e_trim,
        };
        pk.verify(alg, msg, sig).map_err(|_| -EBADMSG)
    }

    #[cfg(not(feature = "kwaccel-ring"))]
    pub(super) fn rsa_verify(
        _alg_id: i32,
        _n: &[u8],
        _e: &[u8],
        _msg: &[u8],
        _sig: &[u8],
    ) -> Result<(), i32> {
        Err(-EOPNOTSUPP)
    }
}

// ---------------------------------------------------------------------------
// Unit tests: NIST / RFC vectors, scatter-gather, in-place, snapshot epoch,
// handle caps, and OOB / integer-overflow fuzz checks
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct TestMem {
        buf: RefCell<Vec<u8>>,
    }

    impl TestMem {
        fn new(size: usize) -> Self {
            Self {
                buf: RefCell::new(vec![0u8; size]),
            }
        }

        fn write_bytes(&self, addr: usize, data: &[u8]) {
            self.buf.borrow_mut()[addr..addr + data.len()].copy_from_slice(data);
        }

        fn read_bytes(&self, addr: usize, len: usize) -> Vec<u8> {
            self.buf.borrow()[addr..addr + len].to_vec()
        }

        fn write_sg(&self, table_addr: usize, segs: &[(u64, u32, u32)]) {
            for (i, &(addr, len, flags)) in segs.iter().enumerate() {
                let mut raw = [0u8; KWACCEL_SG_SIZE];
                raw[0..8].copy_from_slice(&addr.to_le_bytes());
                raw[8..12].copy_from_slice(&len.to_le_bytes());
                raw[12..16].copy_from_slice(&flags.to_le_bytes());
                self.write_bytes(table_addr + i * KWACCEL_SG_SIZE, &raw);
            }
        }

        fn write_desc(&self, desc_addr: usize, d: &KwaccelDesc) {
            let mut raw = [0u8; KWACCEL_DESC_SIZE];
            raw[0..4].copy_from_slice(&d.abi_version.to_le_bytes());
            raw[4..8].copy_from_slice(&d.opcode.to_le_bytes());
            raw[8..12].copy_from_slice(&d.flags.to_le_bytes());
            raw[12..16].copy_from_slice(&d.handle.to_le_bytes());
            raw[16..24].copy_from_slice(&d.in_sg_addr.to_le_bytes());
            raw[24..28].copy_from_slice(&d.in_sg_count.to_le_bytes());
            raw[28..32].copy_from_slice(&d.in_len.to_le_bytes());
            raw[32..40].copy_from_slice(&d.out_sg_addr.to_le_bytes());
            raw[40..44].copy_from_slice(&d.out_sg_count.to_le_bytes());
            raw[44..48].copy_from_slice(&d.out_cap.to_le_bytes());
            raw[48..56].copy_from_slice(&d.key_addr.to_le_bytes());
            raw[56..60].copy_from_slice(&d.key_len.to_le_bytes());
            raw[60..64].copy_from_slice(&d.nonce_len.to_le_bytes());
            raw[64..72].copy_from_slice(&d.nonce_addr.to_le_bytes());
            raw[72..80].copy_from_slice(&d.aad_addr.to_le_bytes());
            raw[80..84].copy_from_slice(&d.aad_len.to_le_bytes());
            raw[84..88].copy_from_slice(&d.tag_len.to_le_bytes());
            raw[88..96].copy_from_slice(&d.tag_addr.to_le_bytes());
            raw[96..100].copy_from_slice(&d.out_len.to_le_bytes());
            raw[100..104].copy_from_slice(&d.param.to_le_bytes());
            raw[104..112].copy_from_slice(&d.out_caps.to_le_bytes());
            self.write_bytes(desc_addr, &raw);
        }

        fn read_desc(&self, desc_addr: usize) -> KwaccelDesc {
            let b = self.read_bytes(desc_addr, KWACCEL_DESC_SIZE);
            KwaccelDesc::decode(b.as_slice().try_into().unwrap())
        }
    }

    impl GuestMem for TestMem {
        fn mem_len(&self) -> usize {
            self.buf.borrow().len()
        }
        fn mem_read(&self, addr: usize, dst: &mut [u8]) {
            let b = self.buf.borrow();
            dst.copy_from_slice(&b[addr..addr + dst.len()]);
        }
        fn mem_write(&self, addr: usize, src: &[u8]) {
            let mut b = self.buf.borrow_mut();
            b[addr..addr + src.len()].copy_from_slice(src);
        }
    }

    fn empty_desc(opcode: u32) -> KwaccelDesc {
        KwaccelDesc {
            abi_version: KWACCEL_ABI_VERSION,
            opcode,
            flags: 0,
            handle: 0,
            in_sg_addr: 0,
            in_sg_count: 0,
            in_len: 0,
            out_sg_addr: 0,
            out_sg_count: 0,
            out_cap: 0,
            key_addr: 0,
            key_len: 0,
            nonce_len: 0,
            nonce_addr: 0,
            aad_addr: 0,
            aad_len: 0,
            tag_len: 0,
            tag_addr: 0,
            out_len: 0,
            param: 0,
            out_caps: 0,
        }
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(s.len() % 2 == 0);
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn query_reports_caps_and_epoch() {
        let host = AccelHost::new();
        let mem = TestMem::new(4096);
        let d = empty_desc(KWACCEL_OP_QUERY);
        mem.write_desc(0x100, &d);
        assert_eq!(host.execute(&mem, 0x100), 0);
        let out = mem.read_desc(0x100);
        assert_eq!(out.handle, 1);
        assert_eq!(out.out_len as usize, KWACCEL_MAX_OP_BYTES);
        assert_ne!(out.out_caps & KWACCEL_CAP_SHA256, 0);
        assert_ne!(out.out_caps & KWACCEL_CAP_SHA512, 0);
        assert_ne!(out.out_caps & KWACCEL_CAP_AES_128_GCM, 0);
        assert_ne!(out.out_caps & KWACCEL_CAP_AES_256_GCM, 0);
        assert_ne!(out.out_caps & KWACCEL_CAP_CHACHA20_POLY1305, 0);
        assert_ne!(out.out_caps & KWACCEL_CAP_ZLIB, 0);
    }

    #[test]
    fn zlib_compress_decompress_roundtrip_and_errors() {
        let host = AccelHost::new();
        let mem = TestMem::new(64 * 1024);
        let payload: Vec<u8> = (0..8192).map(|i| ((i * 31) ^ (i >> 3)) as u8).collect();
        mem.write_bytes(0x1000, &payload);
        mem.write_sg(0x400, &[(0x1000, payload.len() as u32, 0)]);
        mem.write_sg(0x500, &[(0x4000, 16384, 0)]);

        // Invalid level -> -EINVAL
        let mut d = empty_desc(KWACCEL_OP_ZLIB_COMPRESS);
        d.in_sg_addr = 0x400;
        d.in_sg_count = 1;
        d.in_len = payload.len() as u32;
        d.out_sg_addr = 0x500;
        d.out_sg_count = 1;
        d.out_cap = 16384;
        d.param = 10;
        mem.write_desc(0x100, &d);
        assert_eq!(host.execute(&mem, 0x100), -EINVAL);

        // Default level (-1) compress
        d.param = -1;
        mem.write_desc(0x100, &d);
        assert_eq!(host.execute(&mem, 0x100), 0);
        let comp_len = mem.read_desc(0x100).out_len;
        assert!(comp_len > 0 && (comp_len as usize) < payload.len());

        // Decompress round-trip
        mem.write_sg(0x600, &[(0x4000, comp_len, 0)]);
        mem.write_sg(0x700, &[(0x8000, payload.len() as u32, 0)]);
        let mut dec = empty_desc(KWACCEL_OP_ZLIB_DECOMPRESS);
        dec.in_sg_addr = 0x600;
        dec.in_sg_count = 1;
        dec.in_len = comp_len;
        dec.out_sg_addr = 0x700;
        dec.out_sg_count = 1;
        dec.out_cap = payload.len() as u32;
        mem.write_desc(0x100, &dec);
        assert_eq!(host.execute(&mem, 0x100), 0);
        assert_eq!(mem.read_desc(0x100).out_len as usize, payload.len());
        assert_eq!(mem.read_bytes(0x8000, payload.len()), payload);

        // Too-small output cap -> -ENOSPC
        mem.write_sg(0x700, &[(0x8000, (payload.len() - 1) as u32, 0)]);
        dec.out_cap = (payload.len() - 1) as u32;
        mem.write_desc(0x100, &dec);
        assert_eq!(host.execute(&mem, 0x100), -ENOSPC);

        // Trailing bytes -> -EBADMSG (falls back cleanly to libz for uncompress2)
        mem.write_bytes(0x4000 + comp_len as usize, &[0xFF]);
        mem.write_sg(0x600, &[(0x4000, comp_len + 1, 0)]);
        mem.write_sg(0x700, &[(0x8000, payload.len() as u32, 0)]);
        dec.in_len = comp_len + 1;
        dec.out_cap = payload.len() as u32;
        mem.write_desc(0x100, &dec);
        assert_eq!(host.execute(&mem, 0x100), -EBADMSG);
    }

    #[test]
    fn sha256_and_sha512_nist_vectors_scatter_gather_and_streaming() {
        let host = AccelHost::new();
        let mem = TestMem::new(256 * 1024);

        // NIST FIPS 180-4 "abc" split across 3 non-contiguous segments
        mem.write_bytes(0x1000, b"a");
        mem.write_bytes(0x2000, b"b");
        mem.write_bytes(0x3000, b"c");
        mem.write_sg(0x400, &[(0x1000, 1, 0), (0x2000, 1, 0), (0x3000, 1, 0)]);
        // Split output digest across two 16-byte segments
        mem.write_sg(0x500, &[(0x4000, 16, 0), (0x4100, 16, 0)]);

        let mut d = empty_desc(KWACCEL_OP_SHA256_ONESHOT);
        d.in_sg_addr = 0x400;
        d.in_sg_count = 3;
        d.in_len = 3;
        d.out_sg_addr = 0x500;
        d.out_sg_count = 2;
        d.out_cap = 32;
        mem.write_desc(0x100, &d);
        assert_eq!(host.execute(&mem, 0x100), 0);
        assert_eq!(mem.read_desc(0x100).out_len, 32);

        let mut got = mem.read_bytes(0x4000, 16);
        got.extend_from_slice(&mem.read_bytes(0x4100, 16));
        assert_eq!(
            got,
            hex_decode("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );

        // Streaming SHA-512 over NIST FIPS 180-4 "abc"
        let init = empty_desc(KWACCEL_OP_SHA512_INIT);
        mem.write_desc(0x100, &init);
        assert_eq!(host.execute(&mem, 0x100), 0);
        let handle = mem.read_desc(0x100).handle;
        assert_ne!(handle, 0);

        let mut upd = empty_desc(KWACCEL_OP_SHA512_UPDATE);
        upd.handle = handle;
        upd.in_sg_addr = 0x400;
        upd.in_sg_count = 3;
        upd.in_len = 3;
        mem.write_desc(0x100, &upd);
        assert_eq!(host.execute(&mem, 0x100), 0);

        mem.write_sg(0x580, &[(0x5000, 64, 0)]);
        let mut fin = empty_desc(KWACCEL_OP_SHA512_FINAL);
        fin.handle = handle;
        fin.out_sg_addr = 0x580;
        fin.out_sg_count = 1;
        fin.out_cap = 64;
        mem.write_desc(0x100, &fin);
        assert_eq!(host.execute(&mem, 0x100), 0);
        assert_eq!(mem.read_desc(0x100).out_len, 64);
        assert_eq!(
            mem.read_bytes(0x5000, 64),
            hex_decode(
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                 2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
            )
        );
        // Handle was consumed by FINAL -> reusing returns -EBADF
        assert_eq!(host.execute(&mem, 0x100), -EBADF);
    }

    #[allow(clippy::too_many_arguments)]
    fn run_aead_vector(
        seal_op: u32,
        open_op: u32,
        key_hex: &str,
        nonce_hex: &str,
        aad_hex: &str,
        pt_hex: &str,
        expected_ct_hex: &str,
        expected_tag_hex: &str,
    ) {
        let host = AccelHost::new();
        let mem = TestMem::new(64 * 1024);

        let key = hex_decode(key_hex);
        let nonce = hex_decode(nonce_hex);
        let aad = hex_decode(aad_hex);
        let pt = hex_decode(pt_hex);
        let expected_ct = hex_decode(expected_ct_hex);
        let expected_tag = hex_decode(expected_tag_hex);

        mem.write_bytes(0x1000, &key);
        mem.write_bytes(0x1100, &nonce);
        mem.write_bytes(0x1200, &aad);
        mem.write_bytes(0x2000, &pt);

        let (in_sg_count, out_sg_count) = if pt.is_empty() {
            (0, 0)
        } else if pt.len() > 7 {
            mem.write_sg(0x400, &[(0x2000, 7, 0), (0x2007, (pt.len() - 7) as u32, 0)]);
            mem.write_sg(0x500, &[(0x3000, 11.min(pt.len()) as u32, 0), (0x3100, pt.len().saturating_sub(11) as u32, 0)]);
            (2, if pt.len() > 11 { 2 } else { 1 })
        } else {
            mem.write_sg(0x400, &[(0x2000, pt.len() as u32, 0)]);
            mem.write_sg(0x500, &[(0x3000, pt.len() as u32, 0)]);
            (1, 1)
        };

        let mut d = empty_desc(seal_op);
        d.in_sg_addr = 0x400;
        d.in_sg_count = in_sg_count;
        d.in_len = pt.len() as u32;
        d.out_sg_addr = 0x500;
        d.out_sg_count = out_sg_count;
        d.out_cap = pt.len() as u32;
        d.key_addr = 0x1000;
        d.key_len = key.len() as u32;
        d.nonce_addr = 0x1100;
        d.nonce_len = nonce.len() as u32;
        d.aad_addr = if aad.is_empty() { 0 } else { 0x1200 };
        d.aad_len = aad.len() as u32;
        d.tag_addr = 0x1800;
        d.tag_len = 16;
        mem.write_desc(0x100, &d);

        assert_eq!(host.execute(&mem, 0x100), 0);
        assert_eq!(mem.read_desc(0x100).out_len as usize, pt.len());

        let mut ct = Vec::new();
        if pt.len() > 11 {
            ct.extend_from_slice(&mem.read_bytes(0x3000, 11));
            ct.extend_from_slice(&mem.read_bytes(0x3100, pt.len() - 11));
        } else {
            ct.extend_from_slice(&mem.read_bytes(0x3000, pt.len()));
        }
        let tag = mem.read_bytes(0x1800, 16);
        assert_eq!(ct, expected_ct);
        assert_eq!(tag, expected_tag);

        // Open in-place (in_sg == out_sg) and verify exact plaintext recovery
        let mut open = d;
        open.opcode = open_op;
        open.in_sg_addr = 0x500;
        open.in_sg_count = out_sg_count;
        open.out_sg_addr = 0x500;
        open.out_sg_count = out_sg_count;
        mem.write_desc(0x100, &open);
        assert_eq!(host.execute(&mem, 0x100), 0);

        let mut recovered = Vec::new();
        if pt.len() > 11 {
            recovered.extend_from_slice(&mem.read_bytes(0x3000, 11));
            recovered.extend_from_slice(&mem.read_bytes(0x3100, pt.len() - 11));
        } else {
            recovered.extend_from_slice(&mem.read_bytes(0x3000, pt.len()));
        }
        assert_eq!(recovered, pt);

        // Tamper 1 bit of tag -> must return -EBADMSG and NOT overwrite out buffer
        let mut bad_tag = tag.clone();
        bad_tag[0] ^= 0x01;
        mem.write_bytes(0x1800, &bad_tag);
        mem.write_bytes(0x6000, &vec![0xAAu8; pt.len()]);
        if !pt.is_empty() {
            mem.write_bytes(0x2000, &ct);
            mem.write_sg(0x400, &[(0x2000, pt.len() as u32, 0)]);
            mem.write_sg(0x680, &[(0x6000, pt.len() as u32, 0)]);
            open.in_sg_addr = 0x400;
            open.in_sg_count = 1;
            open.out_sg_addr = 0x680;
            open.out_sg_count = 1;
        }
        mem.write_desc(0x100, &open);
        assert_eq!(host.execute(&mem, 0x100), -EBADMSG);
        assert_eq!(mem.read_bytes(0x6000, pt.len()), vec![0xAAu8; pt.len()]);
    }

    #[test]
    fn aes_128_gcm_nist_sp800_38d_vectors() {
        // Test Case 1: empty PT, empty AAD
        run_aead_vector(
            KWACCEL_OP_AES_128_GCM_SEAL,
            KWACCEL_OP_AES_128_GCM_OPEN,
            "00000000000000000000000000000000",
            "000000000000000000000000",
            "",
            "",
            "",
            "58e2fccefa7e3061367f1d57a4e7455a",
        );
        // Test Case 4: 60-byte PT + 20-byte AAD
        run_aead_vector(
            KWACCEL_OP_AES_128_GCM_SEAL,
            KWACCEL_OP_AES_128_GCM_OPEN,
            "feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "d9313225f88406e5a55909c5aff5269a\
             86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525\
             b16aedf5aa0de657ba637b39",
            "42831ec2217774244b7221b784d0d49c\
             e3aa212f2c02a4e035c17e2329aca12e\
             21d514b25466931c7d8f6a5aac84aa05\
             1ba30b396a0aac973d58e091",
            "5bc94fbc3221a5db94fae95ae7121a47",
        );
    }

    #[test]
    fn aes_256_gcm_nist_sp800_38d_vectors() {
        // Test Case 13: empty PT, empty AAD
        run_aead_vector(
            KWACCEL_OP_AES_256_GCM_SEAL,
            KWACCEL_OP_AES_256_GCM_OPEN,
            "0000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000",
            "",
            "",
            "",
            "530f8afbc74536b9a963b4f1c4cb738b",
        );
        // Test Case 16: 60-byte PT + 20-byte AAD
        run_aead_vector(
            KWACCEL_OP_AES_256_GCM_SEAL,
            KWACCEL_OP_AES_256_GCM_OPEN,
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "d9313225f88406e5a55909c5aff5269a\
             86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525\
             b16aedf5aa0de657ba637b39",
            "522dc1f099567d07f47f37a32a84427d\
             643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838\
             c5f61e6393ba7a0abcc9f662",
            "76fc6ece0f4e1768cddf8853bb2d551b",
        );
    }

    #[test]
    fn chacha20_poly1305_rfc8439_section_2_8_2_vector() {
        run_aead_vector(
            KWACCEL_OP_CHACHA20_POLY1305_SEAL,
            KWACCEL_OP_CHACHA20_POLY1305_OPEN,
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
            "070000004041424344454647",
            "50515253c0c1c2c3c4c5c6c7",
            "4c616469657320616e642047656e746c\
             656d656e206f662074686520636c6173\
             73206f66202739393a20496620492063\
             6f756c64206f6666657220796f75206f\
             6e6c79206f6e652074697020666f7220\
             746865206675747572652c2073756e73\
             637265656e20776f756c642062652069\
             742e",
            "d31a8d34648e60db7b86afbc53ef7ec2\
             a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b\
             1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58\
             fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b\
             6116",
            "1ae10b594f09e26a7e902ecbd0600691",
        );
    }

    #[test]
    fn snapshot_restore_invalidates_streaming_handles_with_estale() {
        let host = AccelHost::new();
        let mem = TestMem::new(16 * 1024);

        let init = empty_desc(KWACCEL_OP_SHA256_INIT);
        mem.write_desc(0x100, &init);
        assert_eq!(host.execute(&mem, 0x100), 0);
        let old_handle = mem.read_desc(0x100).handle;

        // Simulate snapshot restore: epoch bumps, old handles invalidate with -ESTALE.
        host.on_snapshot_restore();

        let mut upd = empty_desc(KWACCEL_OP_SHA256_UPDATE);
        upd.handle = old_handle;
        mem.write_desc(0x100, &upd);
        assert_eq!(host.execute(&mem, 0x100), -ESTALE);

        let mut fin = empty_desc(KWACCEL_OP_SHA256_FINAL);
        fin.handle = old_handle;
        mem.write_sg(0x400, &[(0x1000, 32, 0)]);
        fin.out_sg_addr = 0x400;
        fin.out_sg_count = 1;
        fin.out_cap = 32;
        mem.write_desc(0x100, &fin);
        assert_eq!(host.execute(&mem, 0x100), -ESTALE);

        // Fresh handle in new epoch succeeds cleanly.
        mem.write_desc(0x100, &init);
        assert_eq!(host.execute(&mem, 0x100), 0);
        let new_handle = mem.read_desc(0x100).handle;
        assert_ne!(new_handle >> 16, old_handle >> 16);

        fin.handle = new_handle;
        mem.write_desc(0x100, &fin);
        assert_eq!(host.execute(&mem, 0x100), 0);
        assert_eq!(
            mem.read_bytes(0x1000, 32),
            hex_decode("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
    }

    #[test]
    fn handle_cap_and_oob_overflow_fuzz_checks() {
        let host = AccelHost::new();
        let mem = TestMem::new(8192);

        // OOB descriptor address / wrapping u64::MAX
        assert_eq!(host.execute(&mem, 8192), -EFAULT);
        assert_eq!(host.execute(&mem, 8192 - KWACCEL_DESC_SIZE as u64 + 1), -EFAULT);
        assert_eq!(host.execute(&mem, u64::MAX - 16), -EFAULT);

        // Invalid ABI version & non-zero flags
        let mut d = empty_desc(KWACCEL_OP_QUERY);
        d.abi_version = 99;
        mem.write_desc(0x100, &d);
        assert_eq!(host.execute(&mem, 0x100), -EINVAL);

        d.abi_version = KWACCEL_ABI_VERSION;
        d.flags = 1;
        mem.write_desc(0x100, &d);
        assert_eq!(host.execute(&mem, 0x100), -EINVAL);

        // Exceeds 16 MiB cap
        let mut big = empty_desc(KWACCEL_OP_SHA256_ONESHOT);
        big.in_len = (KWACCEL_MAX_OP_BYTES as u32) + 1;
        mem.write_desc(0x100, &big);
        assert_eq!(host.execute(&mem, 0x100), -E2BIG);

        // SG segment integer overflow (u64::MAX - 4 + 16)
        mem.write_sg(0x400, &[(u64::MAX - 4, 16, 0)]);
        mem.write_sg(0x500, &[(0x1000, 32, 0)]);
        let mut ovf = empty_desc(KWACCEL_OP_SHA256_ONESHOT);
        ovf.in_sg_addr = 0x400;
        ovf.in_sg_count = 1;
        ovf.in_len = 16;
        ovf.out_sg_addr = 0x500;
        ovf.out_sg_count = 1;
        ovf.out_cap = 32;
        mem.write_desc(0x100, &ovf);
        assert_eq!(host.execute(&mem, 0x100), -EFAULT);

        // SG sum mismatch
        mem.write_sg(0x400, &[(0x800, 8, 0)]);
        mem.write_desc(0x100, &ovf); // in_len=16, sg_sum=8
        assert_eq!(host.execute(&mem, 0x100), -EINVAL);

        // Non-zero SG flags
        mem.write_sg(0x400, &[(0x800, 16, 1)]);
        mem.write_desc(0x100, &ovf);
        assert_eq!(host.execute(&mem, 0x100), -EINVAL);

        // Handle cap: 256 succeeds, 257 fails with -EMFILE, freeing one re-opens slot
        let mut allocated = Vec::new();
        let init = empty_desc(KWACCEL_OP_SHA256_INIT);
        for _ in 0..KWACCEL_MAX_HANDLES {
            mem.write_desc(0x100, &init);
            assert_eq!(host.execute(&mem, 0x100), 0);
            allocated.push(mem.read_desc(0x100).handle);
        }
        mem.write_desc(0x100, &init);
        assert_eq!(host.execute(&mem, 0x100), -EMFILE);

        let mut free_d = empty_desc(KWACCEL_OP_HANDLE_FREE);
        free_d.handle = allocated[0];
        mem.write_desc(0x100, &free_d);
        assert_eq!(host.execute(&mem, 0x100), 0);

        mem.write_desc(0x100, &init);
        assert_eq!(host.execute(&mem, 0x100), 0);
    }

    #[test]
    fn zstd_opcode_honors_feature_gate() {
        let host = AccelHost::new();
        let mem = TestMem::new(64 * 1024);
        let payload = vec![b'A'; 4096];
        mem.write_bytes(0x1000, &payload);
        mem.write_sg(0x400, &[(0x1000, payload.len() as u32, 0)]);
        mem.write_sg(0x500, &[(0x4000, 8192, 0)]);

        let mut d = empty_desc(KWACCEL_OP_ZSTD_COMPRESS);
        d.in_sg_addr = 0x400;
        d.in_sg_count = 1;
        d.in_len = payload.len() as u32;
        d.out_sg_addr = 0x500;
        d.out_sg_count = 1;
        d.out_cap = 8192;
        mem.write_desc(0x100, &d);

        assert_eq!(host.execute(&mem, 0x100), 0);
        let comp_len = mem.read_desc(0x100).out_len;
        assert!(comp_len > 0 && (comp_len as usize) < payload.len());

        // Decompress round-trip
        mem.write_sg(0x600, &[(0x4000, comp_len, 0)]);
        mem.write_sg(0x700, &[(0x8000, payload.len() as u32, 0)]);
        let mut dec = empty_desc(KWACCEL_OP_ZSTD_DECOMPRESS);
        dec.in_sg_addr = 0x600;
        dec.in_sg_count = 1;
        dec.in_len = comp_len;
        dec.out_sg_addr = 0x700;
        dec.out_sg_count = 1;
        dec.out_cap = payload.len() as u32;
        mem.write_desc(0x100, &dec);
        assert_eq!(host.execute(&mem, 0x100), 0);
        assert_eq!(mem.read_desc(0x100).out_len as usize, payload.len());
        assert_eq!(mem.read_bytes(0x8000, payload.len()), payload);

        // Corrupt zstd frame must return -EBADMSG
        mem.write_bytes(0x4000, &[0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01]);
        mem.write_sg(0x600, &[(0x4000, 6, 0)]);
        dec.in_len = 6;
        mem.write_desc(0x100, &dec);
        assert_eq!(host.execute(&mem, 0x100), -EBADMSG);

        // Non-single-segment frame declaring > 8 MiB window (windowLog = 24 -> 16 MiB)
        // must be rejected with -E2BIG.
        let big_hdr: [u8; 9] = [
            0x28, 0xB5, 0x2F, 0xFD, // ZSTD magic
            0x00, // FHD: Single_Segment=0
            (24 - 10) << 3, // Window_Descriptor: 16 MiB (> 8 MiB cap)
            0x01, 0x00, 0x00, // empty last raw block
        ];
        mem.write_bytes(0x4000, &big_hdr);
        mem.write_sg(0x600, &[(0x4000, big_hdr.len() as u32, 0)]);
        dec.in_len = big_hdr.len() as u32;
        mem.write_desc(0x100, &dec);
        assert_eq!(host.execute(&mem, 0x100), -E2BIG);
    }

    #[test]
    fn host_ext_dispatch_roundtrip_validation_and_legacy_fallback() {
        #[derive(Default)]
        struct MockHostExt {
            registered: Mutex<Vec<(u32, u64, u32, u32)>>,
            kicks: Mutex<Vec<(u32, u32)>>,
            unregistered: Mutex<Vec<u32>>,
            elf_maps: Mutex<Vec<KwElfNotifyEvent>>,
            elf_unmaps: Mutex<Vec<KwElfNotifyEvent>>,
            dax_unmaps: Mutex<Vec<u32>>,
        }

        impl HostExtHandler for MockHostExt {
            fn ext_capabilities(&self) -> u64 {
                KWACCEL_CAP_IO_RING | KWACCEL_CAP_ELF_BUILDID | KWACCEL_CAP_DAX_RO
            }

            fn io_ring_register(
                &self,
                ring_id: u32,
                ring_phys: u64,
                ring_bytes: u32,
                features: u32,
            ) -> Result<(), i32> {
                self.registered
                    .lock()
                    .unwrap()
                    .push((ring_id, ring_phys, ring_bytes, features));
                Ok(())
            }

            fn io_ring_kick(&self, ring_id: u32, flags: u32) -> Result<u32, i32> {
                self.kicks.lock().unwrap().push((ring_id, flags));
                Ok(7)
            }

            fn io_ring_unregister(&self, ring_id: u32) -> Result<(), i32> {
                self.unregistered.lock().unwrap().push(ring_id);
                Ok(())
            }

            fn on_elf_map_notify(&self, ev: &KwElfNotifyEvent) -> Result<(), i32> {
                self.elf_maps.lock().unwrap().push(ev.clone());
                Ok(())
            }

            fn on_elf_unmap_notify(&self, ev: &KwElfNotifyEvent) -> Result<(), i32> {
                self.elf_unmaps.lock().unwrap().push(ev.clone());
                Ok(())
            }

            fn dax_info(&self) -> Result<KwDaxInfo, i32> {
                Ok(KwDaxInfo {
                    base_addr: 0x0700_0000,
                    aperture_bytes: 16 * 1024 * 1024,
                    slot_bytes: 64 * 1024,
                    page_size: 4096,
                    flags: KWDAX_F_ZERO_COPY,
                    reserved: 0,
                })
            }

            fn dax_bind_blk(&self, blk_dev: u32) -> Result<(u32, u64), i32> {
                if blk_dev == 0 {
                    Ok((42, 0))
                } else {
                    Err(-19)
                }
            }

            fn dax_map(
                &self,
                fd_id: u32,
                slot: u32,
                file_off: u64,
                len: u32,
            ) -> Result<(u32, u64), i32> {
                assert_eq!(fd_id, 42);
                assert_eq!(file_off, 0x1_0000);
                assert_eq!(len, 0x1_0000);
                let resolved_slot = if slot == KWDAX_SLOT_AUTO { 5 } else { slot };
                Ok((resolved_slot, 0x0700_0000 + u64::from(resolved_slot) * 0x1_0000))
            }

            fn dax_unmap(&self, slot: u32) -> Result<(), i32> {
                self.dax_unmaps.lock().unwrap().push(slot);
                Ok(())
            }
        }

        let host = AccelHost::new();
        let ext = MockHostExt::default();
        let mem = TestMem::new(16 * 1024);

        // 1. Legacy execute() does NOT advertise ext caps and rejects 0x40..0x63 with -EOPNOTSUPP.
        let q = empty_desc(KWACCEL_OP_QUERY);
        mem.write_desc(0x100, &q);
        assert_eq!(host.execute(&mem, 0x100), 0);
        assert_eq!(
            mem.read_desc(0x100).out_caps
                & (KWACCEL_CAP_IO_RING | KWACCEL_CAP_ELF_BUILDID | KWACCEL_CAP_DAX_RO),
            0
        );
        let reg_legacy = empty_desc(KWACCEL_OP_IORING_REGISTER);
        mem.write_desc(0x100, &reg_legacy);
        assert_eq!(host.execute(&mem, 0x100), -EOPNOTSUPP);

        // 2. execute_with_ext() advertises all 3 host-ext capability bits in QUERY.
        mem.write_desc(0x100, &q);
        assert_eq!(host.execute_with_ext(&mem, &ext, 0x100), 0);
        let caps = mem.read_desc(0x100).out_caps;
        assert_ne!(caps & KWACCEL_CAP_IO_RING, 0);
        assert_ne!(caps & KWACCEL_CAP_ELF_BUILDID, 0);
        assert_ne!(caps & KWACCEL_CAP_DAX_RO, 0);

        // 3. IO_RING register / kick / unregister.
        let mut d_reg = empty_desc(KWACCEL_OP_IORING_REGISTER);
        d_reg.handle = KW_IO_RING_ID_BLOCK;
        d_reg.in_sg_addr = 0x2000;
        d_reg.in_len = 3712;
        d_reg.param = 0x09;
        mem.write_desc(0x100, &d_reg);
        assert_eq!(host.execute_with_ext(&mem, &ext, 0x100), 0);
        assert_eq!(
            ext.registered.lock().unwrap().as_slice(),
            &[(KW_IO_RING_ID_BLOCK, 0x2000, 3712, 0x09)]
        );

        let mut d_kick = empty_desc(KWACCEL_OP_IORING_KICK);
        d_kick.handle = KW_IO_RING_ID_BLOCK;
        d_kick.param = 0;
        mem.write_desc(0x100, &d_kick);
        assert_eq!(host.execute_with_ext(&mem, &ext, 0x100), 7);
        assert_eq!(mem.read_desc(0x100).out_len, 7);

        let mut d_unreg = empty_desc(KWACCEL_OP_IORING_UNREGISTER);
        d_unreg.handle = KW_IO_RING_ID_BLOCK;
        mem.write_desc(0x100, &d_unreg);
        assert_eq!(host.execute_with_ext(&mem, &ext, 0x100), 0);
        assert_eq!(ext.unregistered.lock().unwrap().as_slice(), &[KW_IO_RING_ID_BLOCK]);

        // 4. ELF_MAP_NOTIFY & ELF_UNMAP_NOTIFY (valid + invalid magic/kind/len/OOB).
        let mut build_id = [0u8; KW_ELF_BUILD_ID_MAX];
        build_id[..4].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let ev = KwElfNotifyEvent {
            magic: KW_ELF_NOTIFY_MAGIC,
            version: KW_ELF_NOTIFY_VERSION,
            event_kind: KW_ELF_EV_EXEC_MAP,
            elf_type: 3,
            build_id_len: 4,
            flags: KW_ELF_NOTIFY_F_PIE | KW_ELF_NOTIFY_F_HAS_BUILD_ID | KW_ELF_NOTIFY_F_MAIN_EXE,
            mm_pgd: 0x0020_0000,
            load_bias: 0x0000_aaaa_0000_0000,
            text_start: 0x0000_aaaa_0000_1000,
            text_len: 0x4000,
            file_offset: 0x1000,
            pid: 42,
            _reserved: 0,
            build_id,
        };
        mem.write_bytes(0x400, &ev.encode());
        let mut d_elf = empty_desc(KWACCEL_OP_ELF_MAP_NOTIFY);
        d_elf.in_sg_addr = 0x400;
        d_elf.in_len = KW_ELF_NOTIFY_EVENT_SIZE as u32;
        mem.write_desc(0x100, &d_elf);
        assert_eq!(host.execute_with_ext(&mem, &ext, 0x100), 0);
        assert_eq!(ext.elf_maps.lock().unwrap().len(), 1);
        assert_eq!(
            ext.elf_maps.lock().unwrap()[0].build_id_hex().as_deref(),
            Some("deadbeef")
        );

        // Wrong kind on UNMAP -> -EINVAL
        d_elf.opcode = KWACCEL_OP_ELF_UNMAP_NOTIFY;
        mem.write_desc(0x100, &d_elf);
        assert_eq!(host.execute_with_ext(&mem, &ext, 0x100), -EINVAL);

        // Valid UNMAP_OR_SMC
        let mut unmap_ev = ev.clone();
        unmap_ev.event_kind = KW_ELF_EV_UNMAP_OR_SMC;
        mem.write_bytes(0x400, &unmap_ev.encode());
        assert_eq!(host.execute_with_ext(&mem, &ext, 0x100), 0);
        assert_eq!(ext.elf_unmaps.lock().unwrap().len(), 1);

        // Bad magic -> -EINVAL; OOB pointer -> -EFAULT
        let mut bad_ev = ev.clone();
        bad_ev.magic = 0x1234_5678;
        mem.write_bytes(0x400, &bad_ev.encode());
        d_elf.opcode = KWACCEL_OP_ELF_MAP_NOTIFY;
        mem.write_desc(0x100, &d_elf);
        assert_eq!(host.execute_with_ext(&mem, &ext, 0x100), -EINVAL);

        d_elf.in_sg_addr = 16 * 1024 - 64;
        mem.write_desc(0x100, &d_elf);
        assert_eq!(host.execute_with_ext(&mem, &ext, 0x100), -EFAULT);

        // 5. DAX_INFO / DAX_BIND_BLK / DAX_MAP (returning slot > 0 + linear_addr) / DAX_UNMAP.
        let mut d_info = empty_desc(KWACCEL_OP_DAX_INFO);
        d_info.out_sg_addr = 0x600;
        d_info.out_cap = KWDAX_INFO_SIZE as u32;
        mem.write_desc(0x100, &d_info);
        assert_eq!(host.execute_with_ext(&mem, &ext, 0x100), 0);
        assert_eq!(mem.read_desc(0x100).out_len, KWDAX_INFO_SIZE as u32);
        let info_raw: [u8; KWDAX_INFO_SIZE] = mem.read_bytes(0x600, KWDAX_INFO_SIZE).try_into().unwrap();
        let info = KwDaxInfo::decode(&info_raw);
        assert_eq!(info.base_addr, 0x0700_0000);
        assert_eq!(info.aperture_bytes, 16 * 1024 * 1024);
        assert_eq!(info.slot_bytes, 64 * 1024);
        assert_eq!(info.flags, KWDAX_F_ZERO_COPY);

        let mut d_bind = empty_desc(KWACCEL_OP_DAX_BIND_BLK);
        d_bind.handle = 0;
        mem.write_desc(0x100, &d_bind);
        assert_eq!(host.execute_with_ext(&mem, &ext, 0x100), 0);
        assert_eq!(mem.read_desc(0x100).out_len, 42);
        assert_eq!(mem.read_desc(0x100).out_caps, 0);

        let mut d_map = empty_desc(KWACCEL_OP_DAX_MAP);
        d_map.handle = 42;
        d_map.param = KWDAX_SLOT_AUTO as i32;
        d_map.in_sg_addr = 0x1_0000;
        d_map.in_len = 0x1_0000;
        mem.write_desc(0x100, &d_map);
        assert_eq!(host.execute_with_ext(&mem, &ext, 0x100), 5);
        assert_eq!(mem.read_desc(0x100).out_len, 5);
        assert_eq!(mem.read_desc(0x100).out_caps, 0x0705_0000);

        let mut d_dax_unmap = empty_desc(KWACCEL_OP_DAX_UNMAP);
        d_dax_unmap.handle = 5;
        mem.write_desc(0x100, &d_dax_unmap);
        assert_eq!(host.execute_with_ext(&mem, &ext, 0x100), 0);
        assert_eq!(ext.dax_unmaps.lock().unwrap().as_slice(), &[5]);
    }

    fn make_mixed_corpus(len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let text = b"The quick brown fox jumps over the lazy dog. /usr/lib/aarch64-linux-gnu/ossl-modules/kwcrypto.so ";
        let mut i = 0usize;
        while out.len() < len {
            let rem = len - out.len();
            match i % 5 {
                0..=2 => {
                    let take = rem.min(text.len());
                    out.extend_from_slice(&text[..take]);
                }
                3 => {
                    let take = rem.min(128);
                    out.resize(out.len() + take, b'Z');
                }
                _ => {
                    let take = rem.min(64);
                    for j in 0..take {
                        let v = ((i * 73 + j * 31) ^ (j >> 2)) as u8;
                        out.push(v);
                    }
                }
            }
            i += 1;
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn stream_run_chunked(
        host: &AccelHost,
        init_op: u32,
        init_param: i32,
        upd_op: u32,
        fin_op: u32,
        input: &[u8],
        in_chunk: usize,
        out_chunk: usize,
    ) -> Result<Vec<u8>, i32> {
        let mem_sz = (in_chunk + out_chunk + 16 * 1024).max(64 * 1024);
        let mem = TestMem::new(mem_sz);
        let in_addr = 0x2000usize;
        let out_addr = in_addr + in_chunk.max(4096) + 0x1000;

        let mut init = empty_desc(init_op);
        init.param = init_param;
        mem.write_desc(0x100, &init);
        let rc = host.execute(&mem, 0x100);
        if rc != 0 {
            return Err(rc);
        }
        let handle = mem.read_desc(0x100).handle;
        assert_ne!(handle, 0);

        let mut out = Vec::new();
        let mut pos = 0usize;

        while pos < input.len() {
            let chunk = &input[pos..input.len().min(pos + in_chunk)];
            let mut sub_pos = 0usize;
            while sub_pos < chunk.len() {
                let slice = &chunk[sub_pos..];
                mem.write_bytes(in_addr, slice);
                mem.write_sg(0x400, &[(in_addr as u64, slice.len() as u32, 0)]);
                mem.write_sg(0x500, &[(out_addr as u64, out_chunk as u32, 0)]);

                let mut d = empty_desc(upd_op);
                d.handle = handle;
                d.in_sg_addr = 0x400;
                d.in_sg_count = 1;
                d.in_len = slice.len() as u32;
                d.out_sg_addr = 0x500;
                d.out_sg_count = 1;
                d.out_cap = out_chunk as u32;
                d.param = 0;
                mem.write_desc(0x100, &d);
                let rc = host.execute(&mem, 0x100);
                if rc != 0 {
                    let mut f = empty_desc(KWACCEL_OP_STREAM_FREE);
                    f.handle = handle;
                    mem.write_desc(0x100, &f);
                    let _ = host.execute(&mem, 0x100);
                    return Err(rc);
                }
                let res = mem.read_desc(0x100);
                let used = (res.out_caps & 0xFFFF_FFFF) as usize;
                let flags = (res.out_caps >> 32) as u32;
                if res.out_len > 0 {
                    out.extend_from_slice(&mem.read_bytes(out_addr, res.out_len as usize));
                }
                sub_pos += used;
                if (flags & KWACCEL_STREAM_EOF) != 0 {
                    let mut f = empty_desc(KWACCEL_OP_STREAM_FREE);
                    f.handle = handle;
                    mem.write_desc(0x100, &f);
                    assert_eq!(host.execute(&mem, 0x100), 0);
                    return Ok(out);
                }
                if used == 0 && res.out_len == 0 {
                    break;
                }
            }
            pos += chunk.len();
        }

        // Drain finish until EOF
        for _ in 0..4096 {
            mem.write_sg(0x500, &[(out_addr as u64, out_chunk as u32, 0)]);
            let mut d = empty_desc(fin_op);
            d.handle = handle;
            d.out_sg_addr = 0x500;
            d.out_sg_count = 1;
            d.out_cap = out_chunk as u32;
            mem.write_desc(0x100, &d);
            let rc = host.execute(&mem, 0x100);
            if rc != 0 {
                let mut f = empty_desc(KWACCEL_OP_STREAM_FREE);
                f.handle = handle;
                mem.write_desc(0x100, &f);
                let _ = host.execute(&mem, 0x100);
                return Err(rc);
            }
            let res = mem.read_desc(0x100);
            let flags = (res.out_caps >> 32) as u32;
            if res.out_len > 0 {
                out.extend_from_slice(&mem.read_bytes(out_addr, res.out_len as usize));
            }
            if (flags & KWACCEL_STREAM_EOF) != 0 {
                let mut f = empty_desc(KWACCEL_OP_STREAM_FREE);
                f.handle = handle;
                mem.write_desc(0x100, &f);
                assert_eq!(host.execute(&mem, 0x100), 0);
                return Ok(out);
            }
        }
        panic!("stream failed to reach EOF");
    }

    #[test]
    fn streaming_zlib_gzip_raw_chunked_4k_roundtrip_and_errors() {
        let host = AccelHost::new();
        let corpus = make_mixed_corpus(140 * 1024);

        let pack_zlib = |level: i8, wbits: i8| -> i32 {
            (((wbits as u8) as i32) << 8) | ((level as u8) as i32)
        };

        // Test Raw (-15), Zlib (15), and Gzip (31) with 4 KiB input & small 1 KiB output chunks
        for &(enc_wb, dec_wb, label) in &[
            (-15i8, -15i32, "raw"),
            (15i8, 15i32, "zlib"),
            (31i8, 31i32, "gzip"),
            (31i8, 47i32, "gzip-autodetect"),
            (15i8, 47i32, "zlib-autodetect"),
        ] {
            let compressed = stream_run_chunked(
                &host,
                KWACCEL_OP_ZLIB_DEFLATE_INIT,
                pack_zlib(6, enc_wb),
                KWACCEL_OP_ZLIB_STREAM_UPDATE,
                KWACCEL_OP_ZLIB_STREAM_FINISH,
                &corpus,
                4096,
                1024,
            )
            .unwrap_or_else(|e| panic!("{label} compress failed: {e}"));
            assert!(
                compressed.len() < corpus.len() / 2,
                "{label}: expected good ratio, got {}",
                compressed.len()
            );
            if enc_wb == 31 {
                assert_eq!(&compressed[..2], &[0x1F, 0x8B], "gzip magic");
            }

            let recovered = stream_run_chunked(
                &host,
                KWACCEL_OP_ZLIB_INFLATE_INIT,
                dec_wb,
                KWACCEL_OP_ZLIB_STREAM_UPDATE,
                KWACCEL_OP_ZLIB_STREAM_FINISH,
                &compressed,
                4096,
                1024,
            )
            .unwrap_or_else(|e| panic!("{label} decompress failed: {e}"));
            assert_eq!(recovered, corpus, "{label} parity mismatch");

            // Corrupt gzip CRC trailer -> must reject with -EBADMSG
            if enc_wb == 31 && dec_wb == 31 {
                let mut tampered = compressed.clone();
                let n = tampered.len();
                tampered[n - 5] ^= 0xFF;
                let err = stream_run_chunked(
                    &host,
                    KWACCEL_OP_ZLIB_INFLATE_INIT,
                    31,
                    KWACCEL_OP_ZLIB_STREAM_UPDATE,
                    KWACCEL_OP_ZLIB_STREAM_FINISH,
                    &tampered,
                    4096,
                    4096,
                );
                assert_eq!(err, Err(-EBADMSG));
            }
        }

        // Invalid windowBits -> -EINVAL
        assert_eq!(
            stream_run_chunked(
                &host,
                KWACCEL_OP_ZLIB_DEFLATE_INIT,
                pack_zlib(6, 99),
                KWACCEL_OP_ZLIB_STREAM_UPDATE,
                KWACCEL_OP_ZLIB_STREAM_FINISH,
                b"abc",
                4096,
                4096,
            ),
            Err(-EINVAL)
        );
    }

    #[test]
    fn streaming_zstd_chunked_4k_roundtrip_cli_interop_and_errors() {
        let host = AccelHost::new();
        let corpus = make_mixed_corpus(280 * 1024); // spans > 2 full 128 KiB Zstd blocks

        let compressed = stream_run_chunked(
            &host,
            KWACCEL_OP_ZSTD_COMP_INIT,
            3,
            KWACCEL_OP_ZSTD_STREAM_UPDATE,
            KWACCEL_OP_ZSTD_STREAM_FINISH,
            &corpus,
            4096,
            1024,
        )
        .expect("zstd streaming compress");
        assert_eq!(&compressed[..4], &[0x28, 0xB5, 0x2F, 0xFD]);
        assert!(
            compressed.len() < corpus.len() / 2,
            "expected compression, got {} / {}",
            compressed.len(),
            corpus.len()
        );

        let recovered = stream_run_chunked(
            &host,
            KWACCEL_OP_ZSTD_DECOMP_INIT,
            0,
            KWACCEL_OP_ZSTD_STREAM_UPDATE,
            KWACCEL_OP_ZSTD_STREAM_FINISH,
            &compressed,
            4096,
            1024,
        )
        .expect("zstd streaming decompress");
        assert_eq!(recovered, corpus);

        // Corrupt checksum trailer -> -EBADMSG
        let mut bad = compressed.clone();
        *bad.last_mut().unwrap() ^= 0x55;
        assert_eq!(
            stream_run_chunked(
                &host,
                KWACCEL_OP_ZSTD_DECOMP_INIT,
                0,
                KWACCEL_OP_ZSTD_STREAM_UPDATE,
                KWACCEL_OP_ZSTD_STREAM_FINISH,
                &bad,
                4096,
                4096,
            ),
            Err(-EBADMSG)
        );

        // Frame with dictionary ID -> -EOPNOTSUPP (triggers seamless libkwzstd fallback)
        let dict_frame: [u8; 8] = [0x28, 0xB5, 0x2F, 0xFD, 0x01, 0x00, 0x2A, 0x01];
        assert_eq!(
            stream_run_chunked(
                &host,
                KWACCEL_OP_ZSTD_DECOMP_INIT,
                0,
                KWACCEL_OP_ZSTD_STREAM_UPDATE,
                KWACCEL_OP_ZSTD_STREAM_FINISH,
                &dict_frame,
                4096,
                4096,
            ),
            Err(-EOPNOTSUPP)
        );

        // Bidirectional wire-level interoperability check against upstream `zstd` CLI if present
        let zstd_bin = if std::path::Path::new("/opt/homebrew/bin/zstd").exists() {
            Some("/opt/homebrew/bin/zstd")
        } else if std::path::Path::new("/usr/bin/zstd").exists() {
            Some("/usr/bin/zstd")
        } else {
            None
        };
        if let Some(bin) = zstd_bin {
            use std::io::Write;
            use std::process::{Command, Stdio};

            // 1. Upstream `zstd -d` must decode our streaming-compressed frame bit-for-bit
            let mut child = Command::new(bin)
                .arg("-d")
                .arg("-c")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn zstd -d");
            child.stdin.take().unwrap().write_all(&compressed).unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "upstream zstd -d rejected our frame: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(out.stdout, corpus);

            // 2. Our streaming decoder must decode real upstream `zstd -1`, `-3`, and `-19` frames!
            for lvl in ["-1", "-3", "-19"] {
                let mut child = Command::new(bin)
                    .args([lvl, "-c", "--check"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .expect("spawn zstd compress");
                child.stdin.take().unwrap().write_all(&corpus).unwrap();
                let out = child.wait_with_output().unwrap();
                assert!(out.status.success());

                let dec = stream_run_chunked(
                    &host,
                    KWACCEL_OP_ZSTD_DECOMP_INIT,
                    0,
                    KWACCEL_OP_ZSTD_STREAM_UPDATE,
                    KWACCEL_OP_ZSTD_STREAM_FINISH,
                    &out.stdout,
                    4096,
                    2048,
                )
                .unwrap_or_else(|e| panic!("failed decoding upstream zstd {lvl} frame: {e}"));
                assert_eq!(dec, corpus, "upstream zstd {lvl} decode parity mismatch");
            }
        }
    }

    #[test]
    fn lz4_oneshot_and_streaming_frame_roundtrip_and_errors() {
        let host = AccelHost::new();
        let mem = TestMem::new(128 * 1024);
        let block_in = make_mixed_corpus(32 * 1024);

        // One-shot LZ4 block compress + decompress
        mem.write_bytes(0x1000, &block_in);
        mem.write_sg(0x400, &[(0x1000, block_in.len() as u32, 0)]);
        mem.write_sg(0x500, &[(0xA000, 40 * 1024, 0)]);
        let mut comp = empty_desc(KWACCEL_OP_LZ4_COMPRESS);
        comp.in_sg_addr = 0x400;
        comp.in_sg_count = 1;
        comp.in_len = block_in.len() as u32;
        comp.out_sg_addr = 0x500;
        comp.out_sg_count = 1;
        comp.out_cap = 40 * 1024;
        comp.param = 1;
        mem.write_desc(0x100, &comp);
        assert_eq!(host.execute(&mem, 0x100), 0);
        let clen = mem.read_desc(0x100).out_len;
        assert!(clen > 0 && (clen as usize) < block_in.len());

        mem.write_sg(0x600, &[(0xA000, clen, 0)]);
        mem.write_sg(0x700, &[(0x14000, block_in.len() as u32, 0)]);
        let mut dec = empty_desc(KWACCEL_OP_LZ4_DECOMPRESS);
        dec.in_sg_addr = 0x600;
        dec.in_sg_count = 1;
        dec.in_len = clen;
        dec.out_sg_addr = 0x700;
        dec.out_sg_count = 1;
        dec.out_cap = block_in.len() as u32;
        mem.write_desc(0x100, &dec);
        assert_eq!(host.execute(&mem, 0x100), 0);
        assert_eq!(mem.read_desc(0x100).out_len as usize, block_in.len());
        assert_eq!(mem.read_bytes(0x14000, block_in.len()), block_in);

        // Streaming LZ4 Frame (64 KiB blocks + content checksum + block checksum)
        let corpus = make_mixed_corpus(200 * 1024);
        let flags = 4 | (1 << 4) | (1 << 5); // 64KB + content_csum + block_csum
        let framed = stream_run_chunked(
            &host,
            KWACCEL_OP_LZ4F_COMP_INIT,
            flags,
            KWACCEL_OP_LZ4F_STREAM_UPDATE,
            KWACCEL_OP_LZ4F_STREAM_FINISH,
            &corpus,
            4096,
            1024,
        )
        .expect("lz4f streaming compress");
        assert_eq!(&framed[..4], &[0x04, 0x22, 0x4D, 0x18]);

        let recovered = stream_run_chunked(
            &host,
            KWACCEL_OP_LZ4F_DECOMP_INIT,
            0,
            KWACCEL_OP_LZ4F_STREAM_UPDATE,
            KWACCEL_OP_LZ4F_STREAM_FINISH,
            &framed,
            4096,
            1024,
        )
        .expect("lz4f streaming decompress");
        assert_eq!(recovered, corpus);

        // Tampered content checksum -> -EBADMSG
        let mut bad = framed.clone();
        *bad.last_mut().unwrap() ^= 0x01;
        assert_eq!(
            stream_run_chunked(
                &host,
                KWACCEL_OP_LZ4F_DECOMP_INIT,
                0,
                KWACCEL_OP_LZ4F_STREAM_UPDATE,
                KWACCEL_OP_LZ4F_STREAM_FINISH,
                &bad,
                4096,
                4096,
            ),
            Err(-EBADMSG)
        );

        // Interop against upstream `lz4` CLI if available
        let lz4_bin = if std::path::Path::new("/opt/homebrew/bin/lz4").exists() {
            Some("/opt/homebrew/bin/lz4")
        } else if std::path::Path::new("/usr/bin/lz4").exists() {
            Some("/usr/bin/lz4")
        } else {
            None
        };
        if let Some(bin) = lz4_bin {
            use std::io::Write;
            use std::process::{Command, Stdio};

            let mut child = Command::new(bin)
                .args(["-d", "-c"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn lz4 -d");
            child.stdin.take().unwrap().write_all(&framed).unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(
                out.status.success(),
                "upstream lz4 -d rejected our frame: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(out.stdout, corpus);

            // Upstream `lz4 -c` (uses dependent blocks + content checksum by default) -> our decoder
            let mut child = Command::new(bin)
                .arg("-c")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn lz4 -c");
            child.stdin.take().unwrap().write_all(&corpus).unwrap();
            let out = child.wait_with_output().unwrap();
            assert!(out.status.success());
            let dec = stream_run_chunked(
                &host,
                KWACCEL_OP_LZ4F_DECOMP_INIT,
                0,
                KWACCEL_OP_LZ4F_STREAM_UPDATE,
                KWACCEL_OP_LZ4F_STREAM_FINISH,
                &out.stdout,
                4096,
                2048,
            )
            .expect("decode upstream lz4 frame");
            assert_eq!(dec, corpus);
        }
    }

    #[test]
    fn streaming_handle_cap_64_exhaustion_snapshot_estale_and_drop() {
        let host = AccelHost::new();
        let mem = TestMem::new(16 * 1024);

        let mut handles = Vec::new();
        for i in 0..KWACCEL_MAX_STREAM_HANDLES {
            let op = match i % 3 {
                0 => KWACCEL_OP_ZLIB_DEFLATE_INIT,
                1 => KWACCEL_OP_ZSTD_COMP_INIT,
                _ => KWACCEL_OP_LZ4F_COMP_INIT,
            };
            let mut d = empty_desc(op);
            if op == KWACCEL_OP_ZLIB_DEFLATE_INIT {
                d.param = (15 << 8) | 6;
            }
            mem.write_desc(0x100, &d);
            assert_eq!(host.execute(&mem, 0x100), 0);
            handles.push(mem.read_desc(0x100).handle);
        }

        // 65th streaming compression handle MUST fail with -EMFILE
        let mut extra = empty_desc(KWACCEL_OP_ZSTD_DECOMP_INIT);
        mem.write_desc(0x100, &extra);
        assert_eq!(host.execute(&mem, 0x100), -EMFILE);

        // SHA-256 handle table still has capacity independent of the 64-stream cap
        let sha = empty_desc(KWACCEL_OP_SHA256_INIT);
        mem.write_desc(0x100, &sha);
        assert_eq!(host.execute(&mem, 0x100), 0);
        let sha_h = mem.read_desc(0x100).handle;

        // Free one compression stream -> re-opens exactly 1 slot; double-free -> -EBADF
        let mut free_d = empty_desc(KWACCEL_OP_STREAM_FREE);
        free_d.handle = handles[0];
        mem.write_desc(0x100, &free_d);
        assert_eq!(host.execute(&mem, 0x100), 0);
        assert_eq!(host.execute(&mem, 0x100), -EBADF);

        mem.write_desc(0x100, &extra);
        assert_eq!(host.execute(&mem, 0x100), 0);
        extra.handle = mem.read_desc(0x100).handle;

        // Snapshot restore invalidates all handles with -ESTALE and resets counter to 0
        host.on_snapshot_restore();
        let mut upd = empty_desc(KWACCEL_OP_ZSTD_STREAM_UPDATE);
        upd.handle = extra.handle;
        mem.write_desc(0x100, &upd);
        assert_eq!(host.execute(&mem, 0x100), -ESTALE);

        let mut free_sha = empty_desc(KWACCEL_OP_HANDLE_FREE);
        free_sha.handle = sha_h;
        mem.write_desc(0x100, &free_sha);
        assert_eq!(host.execute(&mem, 0x100), -ESTALE);

        // Fresh compression stream succeeds after restore
        let mut fresh = empty_desc(KWACCEL_OP_ZSTD_COMP_INIT);
        fresh.param = 3;
        mem.write_desc(0x100, &fresh);
        assert_eq!(host.execute(&mem, 0x100), 0);
    }

    #[test]
    fn asymmetric_crypto_x25519_ed25519_ecdsa_p256_rsa_parity_and_errors() {
        let host = AccelHost::new();
        let mem = TestMem::new(64 * 1024);

        // 1. X25519 RFC 7748 Section 5.2 vector 1 & Section 6.1 DH vector
        let s1 = hex_decode("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u1 = hex_decode("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let exp1 = hex_decode("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");

        mem.write_bytes(0x1000, &s1);
        mem.write_bytes(0x1100, &u1);
        mem.write_sg(0x500, &[(0x2000, 32, 0)]);
        let mut x = empty_desc(KWACCEL_OP_X25519);
        x.key_addr = 0x1000;
        x.key_len = 32;
        x.nonce_addr = 0x1100;
        x.nonce_len = 32;
        x.out_sg_addr = 0x500;
        x.out_sg_count = 1;
        x.out_cap = 32;
        mem.write_desc(0x100, &x);
        assert_eq!(host.execute(&mem, 0x100), 0);
        assert_eq!(mem.read_desc(0x100).out_len, 32);
        assert_eq!(mem.read_bytes(0x2000, 32), exp1);

        // RFC 7748 Section 6.1 Alice/Bob key exchange
        let alice_priv =
            hex_decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let bob_pub =
            hex_decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let shared_exp =
            hex_decode("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        mem.write_bytes(0x1000, &alice_priv);
        mem.write_bytes(0x1100, &bob_pub);
        mem.write_desc(0x100, &x);
        assert_eq!(host.execute(&mem, 0x100), 0);
        assert_eq!(mem.read_bytes(0x2000, 32), shared_exp);

        // Low-order all-zero peer point must be rejected with -EBADMSG
        mem.write_bytes(0x1100, &[0u8; 32]);
        mem.write_desc(0x100, &x);
        assert_eq!(host.execute(&mem, 0x100), -EBADMSG);

        #[cfg(feature = "kwaccel-ring")]
        {
            // 2. Ed25519 RFC 8032 Section 7.1 Test Vector 1 (empty) & Vector 3 (0xaf82)
            let seed1 =
                hex_decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
            let pk1 =
                hex_decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
            let sig1_exp = hex_decode(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                 5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            );
            mem.write_bytes(0x1000, &seed1);
            mem.write_sg(0x500, &[(0x2000, 64, 0)]);
            let mut sign = empty_desc(KWACCEL_OP_ED25519_SIGN);
            sign.key_addr = 0x1000;
            sign.key_len = 32;
            sign.out_sg_addr = 0x500;
            sign.out_sg_count = 1;
            sign.out_cap = 64;
            mem.write_desc(0x100, &sign);
            assert_eq!(host.execute(&mem, 0x100), 0);
            assert_eq!(mem.read_desc(0x100).out_len, 64);
            assert_eq!(mem.read_bytes(0x2000, 64), sig1_exp);

            mem.write_bytes(0x1000, &pk1);
            mem.write_bytes(0x1200, &sig1_exp);
            let mut ver = empty_desc(KWACCEL_OP_ED25519_VERIFY);
            ver.key_addr = 0x1000;
            ver.key_len = 32;
            ver.aad_addr = 0x1200;
            ver.aad_len = 64;
            mem.write_desc(0x100, &ver);
            assert_eq!(host.execute(&mem, 0x100), 0);

            // Tamper 1 bit of Ed25519 signature -> -EBADMSG
            let mut bad_sig = sig1_exp.clone();
            bad_sig[63] ^= 0x80;
            mem.write_bytes(0x1200, &bad_sig);
            mem.write_desc(0x100, &ver);
            assert_eq!(host.execute(&mem, 0x100), -EBADMSG);

            // 3. ECDSA P-256 SHA-256 ASN.1 DER & Fixed 64B verify
            let rng = ring::rand::SystemRandom::new();
            let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(
                &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                &rng,
            )
            .unwrap();
            let kp_asn1 = ring::signature::EcdsaKeyPair::from_pkcs8(
                &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                pkcs8.as_ref(),
                &rng,
            )
            .unwrap();
            let msg = b"TLS 1.3 CertificateVerify transcript hash payload";
            let ec_sig = kp_asn1.sign(&rng, msg).unwrap();
            let ec_pk = ring::signature::KeyPair::public_key(&kp_asn1).as_ref();

            let mut ec_aad = Vec::new();
            ec_aad.extend_from_slice(&(ec_pk.len() as u16).to_le_bytes());
            ec_aad.extend_from_slice(&(ec_sig.as_ref().len() as u16).to_le_bytes());
            ec_aad.extend_from_slice(ec_pk);
            ec_aad.extend_from_slice(ec_sig.as_ref());

            mem.write_bytes(0x3000, msg);
            mem.write_sg(0x400, &[(0x3000, msg.len() as u32, 0)]);
            mem.write_bytes(0x3400, &ec_aad);
            let mut ec_d = empty_desc(KWACCEL_OP_ECDSA_P256_VERIFY);
            ec_d.in_sg_addr = 0x400;
            ec_d.in_sg_count = 1;
            ec_d.in_len = msg.len() as u32;
            ec_d.aad_addr = 0x3400;
            ec_d.aad_len = ec_aad.len() as u32;
            ec_d.param = 0; // ASN.1
            mem.write_desc(0x100, &ec_d);
            assert_eq!(host.execute(&mem, 0x100), 0);

            // Tampered message -> -EBADMSG
            mem.write_bytes(0x3000, b"X");
            mem.write_desc(0x100, &ec_d);
            assert_eq!(host.execute(&mem, 0x100), -EBADMSG);

            // 4. RSA-2048 PKCS#1 v1.5 SHA-256 & RSA-PSS SHA-256 (generated by OpenSSL 3)
            let rsa_msg = b"Nanocell kwaccel RSA-2048 verification test vector!";
            let rsa_n = hex_decode(
                "c1049917ef69d01bfdf5579459d4ab7608f451d8d0db477ca2ffb70b120d4ce3\
                 b41bc956d1b0f3485cde9fbb24ec5f78bf3e3349ba3a05faf36f20df9f061cea\
                 5dd5ab5e4f691f5e0e8f9371d248029bd51067a33f9bf1edc56ab154e94e25e9\
                 66c703f22a9150023923a0665c381fc47126bf074b054f31373002836cd9e0b9\
                 bfd01397af6518f5ce8731a1ee895932229227ce89bfbaae2c25074783009d3e\
                 c0718f0823782d37ac4728be7038769a59c0a60581044b99263bd587b16b4bd9\
                 81885e6a2e0667f06587001e7fc3420b0dd1f578c2b07f81f4e7691213bd1566\
                 2a4acbb4ad7c823ddd0363065fe011117dcd8116f9b81555b5520704852e91cb",
            );
            let rsa_e = [0x01u8, 0x00, 0x01]; // 65537
            let sig_pkcs1 = hex_decode(
                "a44845bdc919e7fd147f6c43afa63e7b191eefaee25a683ace4aa31e390743c1\
                 c0f491e23dac0b93ac1547ba653c588da4f0a8f01548a5dae260b0cc6dcacdfd\
                 59031aa307fa95cfc711846a0852b459d3e8dfc2f0045424b904ae20886eb439\
                 d00bc0cd9c426516845da6bb8c7099b7a3010b63aed96d078703d71952198121\
                 4a6f9fcd4d49ee2072b432a7fe1ffdb89123b46d8f925dd90b6254ee211f206c\
                 001d1a52b4577d7b1a31f9d87ba317a93f45aa50c41dd33d47b9c3b03862aca4\
                 ca14ad77cd3512b4708a78735b162f456e0c27eff3ff777403af58908162c1d7\
                 fee06007f7f1e5c05671a0213966b8e4cf6717a234061c113061cc9dd6bb6b0d",
            );
            let sig_pss = hex_decode(
                "15c00c812f03dd8a74a2e29c699fb7102c0c94a1c4288567d88c70eabb37f02f\
                 6b30de96a254ad72a39ef99b126c37b686b6145ad52475bc9395f02409a50683\
                 288f219f012b2cce9a09435716e2b648978e6191f264cf43b75f9894de4d329c\
                 c9ef4e188f200046ae8e70ecc7e6798208191223f097421046f5cb42e49e31b8\
                 1d769787b7c4181c12dbe5c176670eba5c9d7d20dde08abc69b91951695402e3\
                 c493214b8303148e520cfcfdcad58772cd0a64d23d02377d4ba652339ee1aa89\
                 418e400fcc19209df63c956a5ef31ac1e701bdaf2499054132c44e4a4c4682c6\
                 b849c5e14744c89c9daa93bd93519e04368d1e3831d4139e8d49bf4f22499689",
            );

            for &(param, ref sig) in &[(0i32, sig_pkcs1), (3i32, sig_pss)] {
                let mut rsa_aad = Vec::new();
                rsa_aad.extend_from_slice(&(rsa_n.len() as u16).to_le_bytes());
                rsa_aad.extend_from_slice(&(rsa_e.len() as u16).to_le_bytes());
                rsa_aad.extend_from_slice(&(sig.len() as u16).to_le_bytes());
                rsa_aad.extend_from_slice(&0u16.to_le_bytes());
                rsa_aad.extend_from_slice(&rsa_n);
                rsa_aad.extend_from_slice(&rsa_e);
                rsa_aad.extend_from_slice(sig);

                mem.write_bytes(0x4000, rsa_msg);
                mem.write_sg(0x400, &[(0x4000, rsa_msg.len() as u32, 0)]);
                mem.write_bytes(0x5000, &rsa_aad);

                let mut rd = empty_desc(KWACCEL_OP_RSA_VERIFY);
                rd.in_sg_addr = 0x400;
                rd.in_sg_count = 1;
                rd.in_len = rsa_msg.len() as u32;
                rd.aad_addr = 0x5000;
                rd.aad_len = rsa_aad.len() as u32;
                rd.param = param;
                mem.write_desc(0x100, &rd);
                assert_eq!(host.execute(&mem, 0x100), 0, "RSA param={param} verify");

                // Tamper 1 bit of signature -> -EBADMSG
                let mut bad_aad = rsa_aad.clone();
                *bad_aad.last_mut().unwrap() ^= 0x01;
                mem.write_bytes(0x5000, &bad_aad);
                mem.write_desc(0x100, &rd);
                assert_eq!(host.execute(&mem, 0x100), -EBADMSG);
            }
        }
    }

    #[test]
    fn streaming_compression_and_asymmetric_throughput_benchmark() {
        use std::time::Instant;

        let host = AccelHost::new();
        let corpus = make_mixed_corpus(256 * 1024); // 256 KiB realistic mixed corpus
        let iters = 4usize;
        let total_mib = (corpus.len() * iters) as f64 / (1024.0 * 1024.0);

        let bench_stream = |name: &str,
                            c_init: u32,
                            c_param: i32,
                            d_init: u32,
                            d_param: i32,
                            upd: u32,
                            fin: u32| {
            let t0 = Instant::now();
            let mut last_comp = Vec::new();
            for _ in 0..iters {
                last_comp =
                    stream_run_chunked(&host, c_init, c_param, upd, fin, &corpus, 4096, 16384)
                        .unwrap();
            }
            let c_mib_s = total_mib / t0.elapsed().as_secs_f64();

            let t1 = Instant::now();
            for _ in 0..iters {
                let dec =
                    stream_run_chunked(&host, d_init, d_param, upd, fin, &last_comp, 4096, 16384)
                        .unwrap();
                assert_eq!(dec.len(), corpus.len());
            }
            let d_mib_s = total_mib / t1.elapsed().as_secs_f64();
            eprintln!(
                "[kwaccel bench] {name:8} (4KiB stream): compress={c_mib_s:7.1} MiB/s, decompress={d_mib_s:7.1} MiB/s (ratio {:.2}x)",
                corpus.len() as f64 / last_comp.len() as f64
            );
        };

        bench_stream(
            "zlib",
            KWACCEL_OP_ZLIB_DEFLATE_INIT,
            (15 << 8) | 1,
            KWACCEL_OP_ZLIB_INFLATE_INIT,
            15,
            KWACCEL_OP_ZLIB_STREAM_UPDATE,
            KWACCEL_OP_ZLIB_STREAM_FINISH,
        );
        bench_stream(
            "gzip",
            KWACCEL_OP_ZLIB_DEFLATE_INIT,
            (31 << 8) | 1,
            KWACCEL_OP_ZLIB_INFLATE_INIT,
            31,
            KWACCEL_OP_ZLIB_STREAM_UPDATE,
            KWACCEL_OP_ZLIB_STREAM_FINISH,
        );
        bench_stream(
            "zstd",
            KWACCEL_OP_ZSTD_COMP_INIT,
            3,
            KWACCEL_OP_ZSTD_DECOMP_INIT,
            0,
            KWACCEL_OP_ZSTD_STREAM_UPDATE,
            KWACCEL_OP_ZSTD_STREAM_FINISH,
        );
        bench_stream(
            "lz4f",
            KWACCEL_OP_LZ4F_COMP_INIT,
            4 | (1 << 4),
            KWACCEL_OP_LZ4F_DECOMP_INIT,
            0,
            KWACCEL_OP_LZ4F_STREAM_UPDATE,
            KWACCEL_OP_LZ4F_STREAM_FINISH,
        );

        // Asymmetric ops/sec benchmark
        let mem = TestMem::new(16 * 1024);
        let scalar =
            hex_decode("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let peer = hex_decode("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        mem.write_bytes(0x1000, &scalar);
        mem.write_bytes(0x1100, &peer);
        mem.write_sg(0x500, &[(0x2000, 32, 0)]);
        let mut x = empty_desc(KWACCEL_OP_X25519);
        x.key_addr = 0x1000;
        x.key_len = 32;
        x.nonce_addr = 0x1100;
        x.nonce_len = 32;
        x.out_sg_addr = 0x500;
        x.out_sg_count = 1;
        x.out_cap = 32;
        mem.write_desc(0x100, &x);
        let x_iters = 50usize;
        let tx = Instant::now();
        for _ in 0..x_iters {
            assert_eq!(host.execute(&mem, 0x100), 0);
        }
        let x_ops = x_iters as f64 / tx.elapsed().as_secs_f64();
        eprintln!("[kwaccel bench] X25519:           {x_ops:8.0} ops/s");

        #[cfg(feature = "kwaccel-ring")]
        {
            let pk = hex_decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
            let sig = hex_decode(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                 5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            );
            mem.write_bytes(0x1000, &pk);
            mem.write_bytes(0x1200, &sig);
            let mut ed = empty_desc(KWACCEL_OP_ED25519_VERIFY);
            ed.key_addr = 0x1000;
            ed.key_len = 32;
            ed.aad_addr = 0x1200;
            ed.aad_len = 64;
            mem.write_desc(0x100, &ed);
            let ed_iters = 200usize;
            let te = Instant::now();
            for _ in 0..ed_iters {
                assert_eq!(host.execute(&mem, 0x100), 0);
            }
            eprintln!(
                "[kwaccel bench] Ed25519 verify:   {:8.0} ops/s",
                ed_iters as f64 / te.elapsed().as_secs_f64()
            );

            let rng = ring::rand::SystemRandom::new();
            let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(
                &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                &rng,
            )
            .unwrap();
            let kp = ring::signature::EcdsaKeyPair::from_pkcs8(
                &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
                pkcs8.as_ref(),
                &rng,
            )
            .unwrap();
            let msg = b"benchmark message";
            let ec_sig = kp.sign(&rng, msg).unwrap();
            let ec_pk = ring::signature::KeyPair::public_key(&kp).as_ref();
            let mut ec_aad = Vec::new();
            ec_aad.extend_from_slice(&(ec_pk.len() as u16).to_le_bytes());
            ec_aad.extend_from_slice(&(ec_sig.as_ref().len() as u16).to_le_bytes());
            ec_aad.extend_from_slice(ec_pk);
            ec_aad.extend_from_slice(ec_sig.as_ref());
            mem.write_bytes(0x2000, msg);
            mem.write_sg(0x400, &[(0x2000, msg.len() as u32, 0)]);
            mem.write_bytes(0x2400, &ec_aad);
            let mut ecd = empty_desc(KWACCEL_OP_ECDSA_P256_VERIFY);
            ecd.in_sg_addr = 0x400;
            ecd.in_sg_count = 1;
            ecd.in_len = msg.len() as u32;
            ecd.aad_addr = 0x2400;
            ecd.aad_len = ec_aad.len() as u32;
            mem.write_desc(0x100, &ecd);
            let ec_iters = 200usize;
            let tec = Instant::now();
            for _ in 0..ec_iters {
                assert_eq!(host.execute(&mem, 0x100), 0);
            }
            eprintln!(
                "[kwaccel bench] ECDSA P256 verify:{:8.0} ops/s",
                ec_iters as f64 / tec.elapsed().as_secs_f64()
            );

            let rsa_msg = b"Nanocell kwaccel RSA-2048 verification test vector!";
            let rsa_n = hex_decode(
                "c1049917ef69d01bfdf5579459d4ab7608f451d8d0db477ca2ffb70b120d4ce3\
                 b41bc956d1b0f3485cde9fbb24ec5f78bf3e3349ba3a05faf36f20df9f061cea\
                 5dd5ab5e4f691f5e0e8f9371d248029bd51067a33f9bf1edc56ab154e94e25e9\
                 66c703f22a9150023923a0665c381fc47126bf074b054f31373002836cd9e0b9\
                 bfd01397af6518f5ce8731a1ee895932229227ce89bfbaae2c25074783009d3e\
                 c0718f0823782d37ac4728be7038769a59c0a60581044b99263bd587b16b4bd9\
                 81885e6a2e0667f06587001e7fc3420b0dd1f578c2b07f81f4e7691213bd1566\
                 2a4acbb4ad7c823ddd0363065fe011117dcd8116f9b81555b5520704852e91cb",
            );
            let rsa_e = [0x01u8, 0x00, 0x01];
            let sig_pkcs1 = hex_decode(
                "a44845bdc919e7fd147f6c43afa63e7b191eefaee25a683ace4aa31e390743c1\
                 c0f491e23dac0b93ac1547ba653c588da4f0a8f01548a5dae260b0cc6dcacdfd\
                 59031aa307fa95cfc711846a0852b459d3e8dfc2f0045424b904ae20886eb439\
                 d00bc0cd9c426516845da6bb8c7099b7a3010b63aed96d078703d71952198121\
                 4a6f9fcd4d49ee2072b432a7fe1ffdb89123b46d8f925dd90b6254ee211f206c\
                 001d1a52b4577d7b1a31f9d87ba317a93f45aa50c41dd33d47b9c3b03862aca4\
                 ca14ad77cd3512b4708a78735b162f456e0c27eff3ff777403af58908162c1d7\
                 fee06007f7f1e5c05671a0213966b8e4cf6717a234061c113061cc9dd6bb6b0d",
            );
            let mut rsa_aad = Vec::new();
            rsa_aad.extend_from_slice(&(rsa_n.len() as u16).to_le_bytes());
            rsa_aad.extend_from_slice(&(rsa_e.len() as u16).to_le_bytes());
            rsa_aad.extend_from_slice(&(sig_pkcs1.len() as u16).to_le_bytes());
            rsa_aad.extend_from_slice(&0u16.to_le_bytes());
            rsa_aad.extend_from_slice(&rsa_n);
            rsa_aad.extend_from_slice(&rsa_e);
            rsa_aad.extend_from_slice(&sig_pkcs1);
            mem.write_bytes(0x2000, rsa_msg);
            mem.write_sg(0x400, &[(0x2000, rsa_msg.len() as u32, 0)]);
            mem.write_bytes(0x2800, &rsa_aad);
            let mut rd = empty_desc(KWACCEL_OP_RSA_VERIFY);
            rd.in_sg_addr = 0x400;
            rd.in_sg_count = 1;
            rd.in_len = rsa_msg.len() as u32;
            rd.aad_addr = 0x2800;
            rd.aad_len = rsa_aad.len() as u32;
            mem.write_desc(0x100, &rd);
            let rsa_iters = 200usize;
            let tr = Instant::now();
            for _ in 0..rsa_iters {
                assert_eq!(host.execute(&mem, 0x100), 0);
            }
            eprintln!(
                "[kwaccel bench] RSA-2048 verify:  {:8.0} ops/s",
                rsa_iters as f64 / tr.elapsed().as_secs_f64()
            );
        }
    }
}
