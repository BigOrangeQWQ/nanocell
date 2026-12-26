// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Nanocell Labs

//! Zero-disk ephemeral sparse RAM block device (`EphemeralRamDisk`).
//!
//! Designed for short-lived AI Agent sandboxes that do not need persistent ext4 overlay storage:
//! - **Sparse 4 KiB block storage**: only non-zero 4 KiB blocks consume host RAM; unwritten holes
//!   read back as zeroes with zero heap allocations.
//! - **Sharded `RwLock` concurrency (`KWBLK_F_ANY_CPU_RW`)**: 64 independent block shards match
//!   multi-vCPU SMP read/write throughput without a global block lock.
//! - **Automatic memory reclamation**: overwriting a block with all zeroes or invoking
//!   [`EphemeralRamDisk::discard_range`] (`TRIM` / `BLKDISCARD` / `WRITE_ZEROES`) immediately
//!   releases the backing 4 KiB allocation back to the allocator and quota pool.
//! - **Hard `max_resident_bytes` quota**: atomic CAS reservation enforces strict memory ceilings
//!   for 256/512 MiB containers, returning `StorageFull` (`-ENOSPC`) once full while still
//!   permitting overwrites of already-resident blocks and zero-reclamation writes.
//! - **0.00 ms `flush()`**: eliminates SQLite `fsync` stalls (~19 ms) on ephemeral agent runs.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io;
use std::sync::RwLock;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use wasmtime::{Result, bail};

use crate::wasm_os::disk::{
    BlockDevice, COMPACT_BLOCK_SIZE, F_ANY_CPU_RW, F_DISCARD, F_FLUSH, F_WRITE_ZEROES,
    decode_kwsparse_4k,
};
use crate::wasm_os::sync_util::{read_or_recover, write_or_recover};

/// Fixed sparse block granularity (4 KiB), aligned with `unkernel` and ext4 default block size.
pub(crate) const RAM_DISK_BLOCK_SIZE: usize = COMPACT_BLOCK_SIZE;
/// Number of independent `RwLock` shards (power of two for fast bitmask indexing).
const RAM_DISK_SHARDS: usize = 64;
/// Upper bound on virtual disk capacity (64 GiB), matching `disk.rs`.
const MAX_RAM_DISK_SIZE: u64 = 64 << 30;
/// Default resident RAM ceiling (128 MiB) when callers do not supply a custom container quota.
#[allow(dead_code)]
pub(crate) const DEFAULT_MAX_RESIDENT_BYTES: usize = 128 * 1024 * 1024;

type BlockBuf = Box<[u8; RAM_DISK_BLOCK_SIZE]>;
type ShardMap = HashMap<u64, BlockBuf>;

/// Snapshot of runtime counters and resident memory usage for [`EphemeralRamDisk`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct RamDiskStats {
    pub disk_size_bytes: u64,
    pub resident_blocks: usize,
    pub resident_bytes: usize,
    pub max_resident_blocks: usize,
    pub max_resident_bytes: usize,
    pub read_ops: u64,
    pub write_ops: u64,
    pub discard_ops: u64,
    pub flush_ops: u64,
    pub reclaimed_blocks: u64,
    pub enospc_rejects: u64,
}

#[inline]
fn shard_index(blk: u64) -> usize {
    // Mix sequential and strided block numbers evenly across all 64 shards.
    let mixed = blk.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    ((mixed ^ (mixed >> 32)) as usize) & (RAM_DISK_SHARDS - 1)
}

#[inline]
fn is_zero_slice(buf: &[u8]) -> bool {
    let (chunks, rem) = buf.as_chunks::<8>();
    chunks.iter().all(|c| u64::from_ne_bytes(*c) == 0) && rem.iter().all(|&b| b == 0)
}

#[inline]
fn enospc_error() -> io::Error {
    #[cfg(unix)]
    {
        // `from_raw_os_error(ENOSPC)` yields `ErrorKind::StorageFull` AND raw errno 28 (`-ENOSPC`).
        io::Error::from_raw_os_error(libc::ENOSPC)
    }
    #[cfg(not(unix))]
    {
        io::Error::new(
            io::ErrorKind::StorageFull,
            "ephemeral RAM disk resident byte quota exhausted",
        )
    }
}

#[inline]
fn closed_error() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "ephemeral RAM disk closed")
}

/// Zero-disk, SMP-concurrent, sparse 4 KiB in-memory [`BlockDevice`] with a hard resident RAM cap.
pub(crate) struct EphemeralRamDisk {
    size: u64,
    max_blocks: usize,
    resident_blocks: AtomicUsize,
    closed: AtomicBool,
    shards: Box<[RwLock<ShardMap>; RAM_DISK_SHARDS]>,
    read_ops: AtomicU64,
    write_ops: AtomicU64,
    discard_ops: AtomicU64,
    flush_ops: AtomicU64,
    reclaimed_blocks: AtomicU64,
    enospc_rejects: AtomicU64,
}

impl EphemeralRamDisk {
    /// Construct an empty sparse RAM block device of `disk_size` bytes capped at
    /// `max_resident_bytes` of resident non-zero 4 KiB blocks.
    pub(crate) fn new(disk_size: u64, max_resident_bytes: usize) -> Result<Self> {
        if disk_size == 0 || disk_size > MAX_RAM_DISK_SIZE {
            bail!(
                "invalid ephemeral RAM disk size {disk_size} (must be 1..={MAX_RAM_DISK_SIZE})"
            );
        }
        let max_blocks = max_resident_bytes / RAM_DISK_BLOCK_SIZE;
        let shards = Box::new(std::array::from_fn(|_| RwLock::new(HashMap::new())));
        Ok(Self {
            size: disk_size,
            max_blocks,
            resident_blocks: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            shards,
            read_ops: AtomicU64::new(0),
            write_ops: AtomicU64::new(0),
            discard_ops: AtomicU64::new(0),
            flush_ops: AtomicU64::new(0),
            reclaimed_blocks: AtomicU64::new(0),
            enospc_rejects: AtomicU64::new(0),
        })
    }

    /// Populate an [`EphemeralRamDisk`] from a `KWSPARS1` (raw or gzip) sparse disk template
    /// while enforcing `max_resident_bytes`.
    #[allow(dead_code)]
    pub(crate) fn from_kwsparse(template: &[u8], max_resident_bytes: usize) -> Result<Self> {
        let img = decode_kwsparse_4k(template)?;
        let disk = Self::new(img.size, max_resident_bytes)?;
        let mut loaded = 0usize;
        for (blk, data) in img.blocks_4k {
            if is_zero_slice(&data) {
                continue;
            }
            if !disk.try_reserve_block() {
                bail!(
                    "KWSPARS1 template exceeds ephemeral RAM disk quota ({} bytes)",
                    disk.max_resident_bytes()
                );
            }
            let shard = &disk.shards[shard_index(blk)];
            let mut map = write_or_recover(shard);
            if map.insert(blk, Box::new(data)).is_some() {
                // Duplicate block index in template: release redundant reservation.
                disk.resident_blocks.fetch_sub(1, Ordering::AcqRel);
            } else {
                loaded += 1;
            }
        }
        debug_assert_eq!(loaded, disk.resident_blocks());
        Ok(disk)
    }

    /// Number of non-zero 4 KiB blocks currently resident in RAM.
    #[inline]
    pub(crate) fn resident_blocks(&self) -> usize {
        self.resident_blocks.load(Ordering::Acquire)
    }

    /// Current resident payload bytes (`resident_blocks * 4096`).
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn resident_bytes(&self) -> usize {
        self.resident_blocks().saturating_mul(RAM_DISK_BLOCK_SIZE)
    }

    /// Hard ceiling on resident payload bytes (`(max_resident_bytes / 4096) * 4096`).
    #[inline]
    pub(crate) fn max_resident_bytes(&self) -> usize {
        self.max_blocks.saturating_mul(RAM_DISK_BLOCK_SIZE)
    }

    /// Snapshot of current telemetry and memory accounting.
    #[allow(dead_code)]
    pub(crate) fn stats(&self) -> RamDiskStats {
        let resident_blocks = self.resident_blocks();
        RamDiskStats {
            disk_size_bytes: self.size,
            resident_blocks,
            resident_bytes: resident_blocks.saturating_mul(RAM_DISK_BLOCK_SIZE),
            max_resident_blocks: self.max_blocks,
            max_resident_bytes: self.max_resident_bytes(),
            read_ops: self.read_ops.load(Ordering::Relaxed),
            write_ops: self.write_ops.load(Ordering::Relaxed),
            discard_ops: self.discard_ops.load(Ordering::Relaxed),
            flush_ops: self.flush_ops.load(Ordering::Relaxed),
            reclaimed_blocks: self.reclaimed_blocks.load(Ordering::Relaxed),
            enospc_rejects: self.enospc_rejects.load(Ordering::Relaxed),
        }
    }

    /// Atomically reserve one 4 KiB block slot against the hard `max_blocks` ceiling.
    #[inline]
    fn try_reserve_block(&self) -> bool {
        let mut cur = self.resident_blocks.load(Ordering::Acquire);
        loop {
            if cur >= self.max_blocks {
                return false;
            }
            match self.resident_blocks.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    #[inline]
    fn release_blocks(&self, count: usize) {
        if count > 0 {
            self.resident_blocks.fetch_sub(count, Ordering::AcqRel);
            self.reclaimed_blocks
                .fetch_add(count as u64, Ordering::Relaxed);
        }
    }

    #[inline]
    fn validate_range(&self, offset: u64, len: u64, op_name: &str) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(closed_error());
        }
        if offset.checked_add(len).is_none_or(|end| end > self.size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{op_name} outside ephemeral RAM disk"),
            ));
        }
        Ok(())
    }

    fn zero_partial_block(&self, blk: u64, in_blk: usize, len: usize) {
        let mut map = write_or_recover(&self.shards[shard_index(blk)]);
        if let Entry::Occupied(mut occ) = map.entry(blk) {
            let buf = occ.get_mut();
            buf[in_blk..in_blk + len].fill(0);
            if is_zero_slice(buf.as_slice()) {
                occ.remove();
                self.release_blocks(1);
            }
        }
    }

    fn remove_full_block(&self, blk: u64) {
        let mut map = write_or_recover(&self.shards[shard_index(blk)]);
        if map.remove(&blk).is_some() {
            self.release_blocks(1);
        }
    }

    /// Discard (`TRIM` / `WRITE_ZEROES`) the byte range `[offset, offset + len)`, immediately
    /// reclaiming all full 4 KiB blocks and any partially zeroed blocks that become all-zero.
    ///
    /// For large ranges (such as `fstrim` or `mkfs` discarding gigabytes of sparse disk), scans
    /// only resident entries in each shard rather than probing every hole in `[offset, offset+len)`.
    pub(crate) fn discard_range(&self, offset: u64, len: u64) -> io::Result<()> {
        self.validate_range(offset, len, "discard")?;
        self.discard_ops.fetch_add(1, Ordering::Relaxed);
        if len == 0 {
            return Ok(());
        }

        let bs = RAM_DISK_BLOCK_SIZE as u64;
        let end = offset + len;
        let mut cur = offset;

        // 1. Handle unaligned leading partial block (if any).
        let head_off = (cur % bs) as usize;
        if head_off != 0 {
            let blk = cur / bs;
            let take = ((RAM_DISK_BLOCK_SIZE - head_off) as u64).min(end - cur) as usize;
            self.zero_partial_block(blk, head_off, take);
            cur += take as u64;
        }

        // 2. Reclaim all whole 4 KiB blocks in [first_full_blk, last_full_blk).
        let first_full_blk = cur / bs;
        let last_full_blk = end / bs;
        if first_full_blk < last_full_blk {
            let full_count = last_full_blk - first_full_blk;
            let current_resident = self.resident_blocks() as u64;
            if full_count <= 256 || full_count <= current_resident {
                for blk in first_full_blk..last_full_blk {
                    self.remove_full_block(blk);
                }
            } else {
                // Fast sparse sweep: O(resident_blocks) instead of O(discard_len / 4 KiB).
                for shard in self.shards.iter() {
                    let mut map = write_or_recover(shard);
                    if map.is_empty() {
                        continue;
                    }
                    let before = map.len();
                    map.retain(|&blk, _| blk < first_full_blk || blk >= last_full_blk);
                    let removed = before - map.len();
                    if removed > 0 {
                        self.release_blocks(removed);
                    }
                }
            }
            cur = last_full_blk * bs;
        }

        // 3. Handle unaligned trailing partial block (if any).
        if cur < end {
            let blk = cur / bs;
            let take = (end - cur) as usize;
            self.zero_partial_block(blk, 0, take);
        }

        Ok(())
    }
}

impl BlockDevice for EphemeralRamDisk {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_only(&self) -> bool {
        false
    }

    fn flags(&self) -> u32 {
        F_FLUSH | F_DISCARD | F_WRITE_ZEROES | F_ANY_CPU_RW
    }

    fn read_at(&self, mut off: u64, mut dst: &mut [u8]) -> io::Result<()> {
        self.validate_range(off, dst.len() as u64, "read")?;
        self.read_ops.fetch_add(1, Ordering::Relaxed);
        let bs = RAM_DISK_BLOCK_SIZE as u64;
        while !dst.is_empty() {
            let blk = off / bs;
            let in_blk = (off % bs) as usize;
            let take = (RAM_DISK_BLOCK_SIZE - in_blk).min(dst.len());
            let map = read_or_recover(&self.shards[shard_index(blk)]);
            if let Some(buf) = map.get(&blk) {
                dst[..take].copy_from_slice(&buf[in_blk..in_blk + take]);
            } else {
                dst[..take].fill(0);
            }
            drop(map);
            off += take as u64;
            dst = &mut dst[take..];
        }
        Ok(())
    }

    fn read_streaming(
        &self,
        mut off: u64,
        mut len: usize,
        sink: &mut dyn FnMut(&[u8]),
        zero_sink: &mut dyn FnMut(usize),
    ) -> io::Result<()> {
        self.validate_range(off, len as u64, "read")?;
        self.read_ops.fetch_add(1, Ordering::Relaxed);
        let bs = RAM_DISK_BLOCK_SIZE as u64;
        let mut zero_run = 0usize;
        while len > 0 {
            let blk = off / bs;
            let in_blk = (off % bs) as usize;
            let take = (RAM_DISK_BLOCK_SIZE - in_blk).min(len);
            let map = read_or_recover(&self.shards[shard_index(blk)]);
            if let Some(buf) = map.get(&blk) {
                if zero_run > 0 {
                    zero_sink(zero_run);
                    zero_run = 0;
                }
                sink(&buf[in_blk..in_blk + take]);
            } else {
                zero_run += take;
            }
            drop(map);
            off += take as u64;
            len -= take;
        }
        if zero_run > 0 {
            zero_sink(zero_run);
        }
        Ok(())
    }

    fn write_at(&self, mut off: u64, mut src: &[u8]) -> io::Result<()> {
        self.validate_range(off, src.len() as u64, "write")?;
        self.write_ops.fetch_add(1, Ordering::Relaxed);
        let bs = RAM_DISK_BLOCK_SIZE as u64;
        while !src.is_empty() {
            let blk = off / bs;
            let in_blk = (off % bs) as usize;
            let take = (RAM_DISK_BLOCK_SIZE - in_blk).min(src.len());
            let full_block = in_blk == 0 && take == RAM_DISK_BLOCK_SIZE;
            let chunk = &src[..take];

            let mut map = write_or_recover(&self.shards[shard_index(blk)]);
            if self.closed.load(Ordering::Acquire) {
                return Err(closed_error());
            }
            match map.entry(blk) {
                Entry::Occupied(mut occ) => {
                    if full_block && is_zero_slice(chunk) {
                        occ.remove();
                        self.release_blocks(1);
                    } else {
                        let buf = occ.get_mut();
                        buf[in_blk..in_blk + take].copy_from_slice(chunk);
                        if is_zero_slice(buf.as_slice()) {
                            occ.remove();
                            self.release_blocks(1);
                        }
                    }
                }
                Entry::Vacant(vac) => {
                    if !is_zero_slice(chunk) {
                        if !self.try_reserve_block() {
                            self.enospc_rejects.fetch_add(1, Ordering::Relaxed);
                            return Err(enospc_error());
                        }
                        let mut buf = Box::new([0u8; RAM_DISK_BLOCK_SIZE]);
                        buf[in_blk..in_blk + take].copy_from_slice(chunk);
                        vac.insert(buf);
                    }
                }
            }
            drop(map);
            off += take as u64;
            src = &src[take..];
        }
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(closed_error());
        }
        // Ephemeral RAM disk has zero persistence requirement -> 0.00 ms no-op flush.
        self.flush_ops.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn discard(&self, off: u64, len: u64) -> io::Result<()> {
        self.discard_range(off, len)
    }

    fn write_zeroes(&self, off: u64, len: u64) -> io::Result<()> {
        self.discard_range(off, len)
    }

    fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        for shard in self.shards.iter() {
            let mut map = write_or_recover(shard);
            let removed = map.len();
            map.clear();
            map.shrink_to_fit();
            if removed > 0 {
                self.release_blocks(removed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;
    use std::time::Instant;

    #[test]
    fn sparse_hole_reads_and_streaming_zero_allocations() {
        let disk = EphemeralRamDisk::new(64 * 1024 * 1024, 16 * 1024 * 1024).unwrap();
        assert_eq!(disk.size(), 64 * 1024 * 1024);
        assert!(!disk.read_only());
        assert_eq!(
            disk.flags(),
            F_FLUSH | F_DISCARD | F_WRITE_ZEROES | F_ANY_CPU_RW
        );
        assert_eq!(disk.resident_blocks(), 0);
        assert_eq!(disk.resident_bytes(), 0);

        // Unwritten regions read back as zero without allocating blocks.
        let mut buf = vec![0xAAu8; 12_288];
        disk.read_at(4096 * 100 + 13, &mut buf).unwrap();
        assert!(buf.iter().all(|&b| b == 0));
        assert_eq!(disk.resident_blocks(), 0);

        // Write a single middle block, verify read_streaming coalesces holes around it.
        let payload = vec![0x5Au8; 4096];
        disk.write_at(4096 * 2, &payload).unwrap();
        assert_eq!(disk.resident_blocks(), 1);
        assert_eq!(disk.resident_bytes(), 4096);

        let mut data_chunks = Vec::new();
        let mut zero_runs = Vec::new();
        disk.read_streaming(
            0,
            4096 * 5,
            &mut |slice| data_chunks.push(slice.to_vec()),
            &mut |zlen| zero_runs.push(zlen),
        )
        .unwrap();
        assert_eq!(zero_runs, vec![8192, 8192]);
        assert_eq!(data_chunks.len(), 1);
        assert_eq!(data_chunks[0], payload);

        // Out-of-bounds read/write rejected.
        let mut tiny = [0u8; 16];
        assert_eq!(
            disk.read_at(disk.size() - 8, &mut tiny).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            disk.write_at(disk.size() - 8, &tiny).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn zero_writes_auto_reclaim_full_and_partial_blocks() {
        let disk = EphemeralRamDisk::new(1024 * 1024, 64 * 1024).unwrap();

        // Writing zeroes into unwritten holes allocates nothing.
        let zeros = vec![0u8; 8192];
        disk.write_at(0, &zeros).unwrap();
        assert_eq!(disk.resident_blocks(), 0);

        // Partial non-zero write allocates 1 block.
        disk.write_at(512, b"nanocell-ram").unwrap();
        assert_eq!(disk.resident_blocks(), 1);

        // Overwriting the non-zero slice with zeroes reclaims the whole 4 KiB block immediately.
        disk.write_at(512, &[0u8; 12]).unwrap();
        assert_eq!(disk.resident_blocks(), 0);
        assert_eq!(disk.stats().reclaimed_blocks, 1);

        // Full-block non-zero write across 3 blocks, then full-block zero-write reclaims middle.
        let pattern = vec![0x7Fu8; 3 * 4096];
        disk.write_at(4096, &pattern).unwrap();
        assert_eq!(disk.resident_blocks(), 3);

        disk.write_at(2 * 4096, &[0u8; 4096]).unwrap();
        assert_eq!(disk.resident_blocks(), 2);

        let mut verify = vec![0xEEu8; 3 * 4096];
        disk.read_at(4096, &mut verify).unwrap();
        assert!(verify[..4096].iter().all(|&b| b == 0x7F));
        assert!(verify[4096..8192].iter().all(|&b| b == 0));
        assert!(verify[8192..].iter().all(|&b| b == 0x7F));
    }

    #[test]
    fn discard_range_reclaims_aligned_unaligned_and_huge_sparse_ranges() {
        let disk = EphemeralRamDisk::new(4 * 1024 * 1024 * 1024, 16 * 1024 * 1024).unwrap();

        // Write 4 consecutive blocks [0..16 KiB).
        disk.write_at(0, &vec![0x33u8; 16 * 1024]).unwrap();
        assert_eq!(disk.resident_blocks(), 4);

        // Unaligned discard covering tail of blk 0, all of blk 1 & 2, and head of blk 3.
        disk.discard_range(2048, 2048 + 8192 + 1024).unwrap();
        assert_eq!(disk.resident_blocks(), 2); // blk 0 and blk 3 still partially non-zero.

        let mut out = vec![0xFFu8; 16 * 1024];
        disk.read_at(0, &mut out).unwrap();
        assert!(out[..2048].iter().all(|&b| b == 0x33));
        assert!(out[2048..13_312].iter().all(|&b| b == 0));
        assert!(out[13_312..].iter().all(|&b| b == 0x33));

        // Discarding the remaining non-zero bytes of blk 0 reclaims it automatically.
        disk.discard_range(0, 2048).unwrap();
        assert_eq!(disk.resident_blocks(), 1);

        // Scatter a few blocks across 4 GiB and run a huge 4 GiB discard (fast sparse sweep).
        disk.write_at(512 * 1024 * 1024, &[1u8; 4096]).unwrap();
        disk.write_at(3 * 1024 * 1024 * 1024, &[2u8; 4096]).unwrap();
        assert_eq!(disk.resident_blocks(), 3);

        let t0 = Instant::now();
        disk.discard_range(0, disk.size()).unwrap();
        assert!(
            t0.elapsed().as_millis() < 250,
            "sparse 4 GiB discard should be fast, took {:?}",
            t0.elapsed()
        );
        assert_eq!(disk.resident_blocks(), 0);
        assert_eq!(disk.resident_bytes(), 0);
    }

    #[test]
    fn hard_quota_enforces_enospc_and_allows_overwrites_and_reclaim() {
        // Hard 3-block (12 KiB) quota on a 1 MiB virtual disk.
        let disk = EphemeralRamDisk::new(1024 * 1024, 3 * 4096 + 1000).unwrap();
        assert_eq!(disk.max_resident_bytes(), 3 * 4096);

        disk.write_at(0, &[1u8; 4096]).unwrap();
        disk.write_at(4096, &[2u8; 4096]).unwrap();
        disk.write_at(8192, &[3u8; 4096]).unwrap();
        assert_eq!(disk.resident_blocks(), 3);
        assert_eq!(disk.resident_bytes(), 12_288);

        // 4th distinct non-zero block MUST fail with StorageFull (-ENOSPC).
        let err = disk.write_at(12_288, &[4u8; 4096]).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::StorageFull);
        #[cfg(unix)]
        assert_eq!(err.raw_os_error(), Some(libc::ENOSPC));
        assert_eq!(disk.resident_blocks(), 3);
        assert_eq!(disk.stats().enospc_rejects, 1);

        // Overwriting an existing resident block MUST succeed at full quota.
        disk.write_at(4096, &[0x99u8; 4096]).unwrap();
        let mut check = [0u8; 4096];
        disk.read_at(4096, &mut check).unwrap();
        assert!(check.iter().all(|&b| b == 0x99));

        // Zero-write to an unwritten hole MUST succeed at full quota.
        disk.write_at(16_384, &[0u8; 4096]).unwrap();

        // Reclaiming one block unlocks a new allocation immediately.
        disk.discard(4096, 4096).unwrap();
        assert_eq!(disk.resident_blocks(), 2);
        disk.write_at(12_288, &[4u8; 4096]).unwrap();
        assert_eq!(disk.resident_blocks(), 3);
    }

    #[test]
    fn flush_is_zero_millisecond_noop_and_close_releases_all_memory() {
        let disk = EphemeralRamDisk::new(16 * 1024 * 1024, 4 * 1024 * 1024).unwrap();
        for blk in 0..64u64 {
            disk.write_at(blk * 4096, &[0xABu8; 4096]).unwrap();
        }
        assert_eq!(disk.resident_blocks(), 64);

        let t0 = Instant::now();
        for _ in 0..10_000 {
            disk.flush().unwrap();
        }
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let per_flush_ms = elapsed_ms / 10_000.0;
        assert!(
            per_flush_ms < 0.05,
            "expected ~0.00 ms flush, measured {per_flush_ms:.6} ms"
        );
        assert_eq!(disk.stats().flush_ops, 10_000);

        disk.close();
        assert_eq!(disk.resident_blocks(), 0);
        assert_eq!(disk.resident_bytes(), 0);
        assert_eq!(disk.flush().unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn concurrent_multithread_rw_discard_and_quota_stress() {
        // 8 threads hammering overlapping and disjoint blocks under a tight 128-block quota.
        let max_blocks = 128usize;
        let disk = Arc::new(
            EphemeralRamDisk::new(64 * 1024 * 1024, max_blocks * RAM_DISK_BLOCK_SIZE).unwrap(),
        );
        let mut handles = Vec::new();

        for tid in 0..8u8 {
            let d = Arc::clone(&disk);
            handles.push(thread::spawn(move || {
                let mut rbuf = [0u8; 4096];
                for iter in 0..500u64 {
                    // Disjoint per-thread band (blocks tid*8 .. tid*8+8) for exact integrity check.
                    let own_blk = (tid as u64) * 8 + (iter % 8);
                    let marker = tid.wrapping_add(1).wrapping_mul(17) ^ (iter as u8);
                    let wbuf = [if marker == 0 { 1 } else { marker }; 4096];
                    match d.write_at(own_blk * 4096, &wbuf) {
                        Ok(()) => {
                            d.read_at(own_blk * 4096, &mut rbuf).unwrap();
                            assert_eq!(rbuf, wbuf);
                        }
                        Err(e) => assert_eq!(e.kind(), io::ErrorKind::StorageFull),
                    }

                    // Shared contention band (blocks 100..260) exercising quota ceiling + TRIM.
                    let shared_blk = 100 + ((iter * 31 + tid as u64 * 7) % 160);
                    if iter % 3 == 0 {
                        d.discard_range(shared_blk * 4096, 4096).unwrap();
                    } else if iter % 5 == 0 {
                        d.write_at(shared_blk * 4096, &[0u8; 4096]).unwrap();
                    } else {
                        let _ = d.write_at(shared_blk * 4096, &[tid + 1; 4096]);
                    }

                    // Hard invariant: resident blocks MUST NEVER exceed max_blocks.
                    assert!(d.resident_blocks() <= max_blocks);
                    d.flush().unwrap();
                }
            }));
        }

        for h in handles {
            h.join().unwrap();
        }

        assert!(disk.resident_blocks() <= max_blocks);
        // Verify exact accounting: sum of shard lens == atomic resident_blocks.
        let actual_count: usize = disk
            .shards
            .iter()
            .map(|s| read_or_recover(s).len())
            .sum();
        assert_eq!(actual_count, disk.resident_blocks());

        // Full discard must reclaim everything cleanly back to 0.
        disk.discard_range(0, disk.size()).unwrap();
        assert_eq!(disk.resident_blocks(), 0);
    }

    #[test]
    fn from_kwsparse_loads_sparse_template_and_enforces_quota() {
        // Build a minimal valid KWSPARS1 image: 2 blocks (8 KiB), 1 non-zero block at index 1.
        let mut template = Vec::new();
        template.extend_from_slice(b"KWSPARS1");
        template.extend_from_slice(&(8192u64).to_le_bytes()); // disk size
        template.extend_from_slice(&(4096u32).to_le_bytes()); // block size
        template.extend_from_slice(&(1u32).to_le_bytes()); // 1 stored block
        template.extend_from_slice(&(1u64).to_le_bytes()); // block index = 1 (u64 LE)
        let block_data = [0x42u8; 4096];
        template.extend_from_slice(&block_data);

        // Quota too small (0 blocks) -> rejected cleanly.
        assert!(EphemeralRamDisk::from_kwsparse(&template, 0).is_err());

        // Quota of 1 block -> succeeds, block 0 is zero hole, block 1 has 0x42.
        let disk = EphemeralRamDisk::from_kwsparse(&template, 4096).unwrap();
        assert_eq!(disk.size(), 8192);
        assert_eq!(disk.resident_blocks(), 1);
        let mut all = vec![0xFFu8; 8192];
        disk.read_at(0, &mut all).unwrap();
        assert!(all[..4096].iter().all(|&b| b == 0));
        assert!(all[4096..].iter().all(|&b| b == 0x42));
    }
}
