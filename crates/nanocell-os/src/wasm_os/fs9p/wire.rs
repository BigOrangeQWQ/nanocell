use super::*;

pub(super) fn validate_guest_mount_path(guest_path: &str) -> Result<()> {
    if !guest_path.starts_with('/')
        || guest_path == "/"
        || guest_path.contains('\0')
        || guest_path.contains(',')
        || guest_path.split('/').any(|seg| seg == "..")
    {
        bail!("invalid guest mount path {guest_path:?}");
    }
    Ok(())
}

pub(super) fn lock_range(start: u64, length: u64) -> (u64, u64) {
    if length == 0 {
        (start, u64::MAX)
    } else {
        (start, start.saturating_add(length - 1))
    }
}

pub(super) fn range_to_length(start: u64, end_inclusive: u64) -> u64 {
    if end_inclusive == u64::MAX {
        0
    } else {
        (end_inclusive - start).saturating_add(1)
    }
}

pub(super) fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start <= b_end && b_start <= a_end
}

pub(super) fn subtract_owner_locks(
    list: &mut Vec<ByteRangeLock>,
    conn_id: u64,
    proc_id: u32,
    client_id: &str,
    cut_start: u64,
    cut_end: u64,
) {
    let mut updated = Vec::with_capacity(list.len());
    for lock in list.drain(..) {
        if lock.conn_id != conn_id
            || lock.proc_id != proc_id
            || lock.client_id != client_id
            || !ranges_overlap(lock.start, lock.end_inclusive, cut_start, cut_end)
        {
            updated.push(lock);
            continue;
        }
        if lock.start < cut_start {
            let mut left = lock.clone();
            left.end_inclusive = cut_start - 1;
            updated.push(left);
        }
        if lock.end_inclusive > cut_end {
            let mut right = lock;
            right.start = cut_end + 1;
            updated.push(right);
        }
    }
    *list = updated;
}

pub(super) fn coalesce_locks(list: &mut Vec<ByteRangeLock>) {
    list.sort_by(|a, b| {
        (a.conn_id, a.fid, a.proc_id, &a.client_id, a.is_write, a.start).cmp(&(
            b.conn_id,
            b.fid,
            b.proc_id,
            &b.client_id,
            b.is_write,
            b.start,
        ))
    });
    let mut merged: Vec<ByteRangeLock> = Vec::with_capacity(list.len());
    for lock in list.drain(..) {
        if let Some(prev) = merged.last_mut()
            && prev.conn_id == lock.conn_id
            && prev.fid == lock.fid
            && prev.proc_id == lock.proc_id
            && prev.client_id == lock.client_id
            && prev.is_write == lock.is_write
            && (prev.end_inclusive == u64::MAX
                || prev.end_inclusive.saturating_add(1) >= lock.start)
        {
            prev.end_inclusive = prev.end_inclusive.max(lock.end_inclusive);
        } else {
            merged.push(lock);
        }
    }
    *list = merged;
}

#[inline]
pub(super) fn fnv1a_64_update(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

pub(super) fn fnv1a_64(s: &str) -> u64 {
    fnv1a_64_update(0xcbf2_9ce4_8422_2325, s.as_bytes())
}

pub(super) fn fnv1a_64_mapped(vfs_prefix: &str, rel_path: &str, child_name: Option<&str>) -> u64 {
    let mut h = fnv1a_64_update(0xcbf2_9ce4_8422_2325, vfs_prefix.as_bytes());
    if !rel_path.is_empty() {
        if vfs_prefix != "/" {
            h = fnv1a_64_update(h, b"/");
        }
        h = fnv1a_64_update(h, rel_path.as_bytes());
    }
    if let Some(name) = child_name {
        if !rel_path.is_empty() || vfs_prefix != "/" {
            h = fnv1a_64_update(h, b"/");
        }
        h = fnv1a_64_update(h, name.as_bytes());
    }
    h
}

pub(super) fn fnv1a_20(s: &str) -> u64 {
    (fnv1a_64(s) & 0x000f_ffff).max(1)
}

pub(super) fn compute_qid_path(file_type: FileType, ino: i64, mapped_path: &str, export_hash: u64) -> u64 {
    // Hash the full path whenever the backend has no stable inode number (e.g. Windows
    // OverlayVfs lower entries with ino=0, or MountVfs virtual ancestors with ino=1) so
    // Linux v9fs never aliases distinct files or directories onto the same inode.
    if ino <= 0 || (file_type == FileType::Dir && mapped_path != "/" && ino <= 1) {
        return (fnv1a_64(mapped_path) & 0x7fff_ffff_ffff_ffff) | (1u64 << 63) | 2;
    }
    let lo = (ino as u64) & 0x0000_0fff_ffff_ffff;
    (export_hash << 44) | lo
}

/// Zero-allocation equivalent of [`compute_qid_path`] that skips path string formatting
/// completely on the common `ino > 1` (or non-dir `ino > 0`) path and streams FNV-1a
/// over `(vfs_prefix, rel_path, child_name)` only when the hash fallback triggers.
pub(super) fn compute_qid_path_parts(
    file_type: FileType,
    ino: i64,
    vfs_prefix: &str,
    rel_path: &str,
    child_name: Option<&str>,
    export_hash: u64,
) -> u64 {
    let is_root = vfs_prefix == "/" && rel_path.is_empty() && child_name.is_none();
    if ino <= 0 || (file_type == FileType::Dir && !is_root && ino <= 1) {
        let h = fnv1a_64_mapped(vfs_prefix, rel_path, child_name);
        return (h & 0x7fff_ffff_ffff_ffff) | (1u64 << 63) | 2;
    }
    let lo = (ino as u64) & 0x0000_0fff_ffff_ffff;
    (export_hash << 44) | lo
}

#[inline]
pub(super) fn qid_version(st: &VfsStat, _vfs_epoch: u64) -> u32 {
    // Derive QID version strictly from the entry's own metadata (matching upstream `unkernel`
    // `qidOf`) so unchanged directories/mountpoints keep a stable QID version across execs.
    // Per-exec VFS swaps flush Linux's 9P dcache/page cache explicitly via `drop_guest_caches()`.
    let mixed = (st.rev as u32)
        ^ (st.mtime_ms as u32)
        ^ (st.ctime_ms as u32)
        ^ (st.size as u32)
        ^ ((st.size >> 32) as u32);
    let v = mixed.wrapping_add(1);
    if v == 0 { 1 } else { v }
}

pub(super) fn stat_to_qid(
    st: &VfsStat,
    mapped_path: &str,
    export_hash: u64,
    vfs_epoch: u64,
) -> (u8, u32, u64) {
    let qt = match st.file_type {
        FileType::Dir => QTDIR,
        FileType::Symlink => QTSYMLINK,
        FileType::File => QTFILE,
    };
    (
        qt,
        qid_version(st, vfs_epoch),
        compute_qid_path(st.file_type, st.ino, mapped_path, export_hash),
    )
}

pub(super) fn stat_to_qid_parts(
    st: &VfsStat,
    vfs_prefix: &str,
    rel_path: &str,
    export_hash: u64,
    vfs_epoch: u64,
) -> (u8, u32, u64) {
    let qt = match st.file_type {
        FileType::Dir => QTDIR,
        FileType::Symlink => QTSYMLINK,
        FileType::File => QTFILE,
    };
    (
        qt,
        qid_version(st, vfs_epoch),
        compute_qid_path_parts(st.file_type, st.ino, vfs_prefix, rel_path, None, export_hash),
    )
}

pub(super) fn vfs_err_to_errno(err: VfsError) -> u32 {
    match err.code {
        VfsErrorCode::Enoent => ENOENT,
        VfsErrorCode::Eexist => EEXIST,
        VfsErrorCode::Eisdir => EISDIR,
        VfsErrorCode::Enotdir => ENOTDIR,
        VfsErrorCode::Enotempty => ENOTEMPTY,
        VfsErrorCode::Einval => EINVAL,
        VfsErrorCode::Eacces => EACCES,
        VfsErrorCode::Enospc => ENOSPC,
        VfsErrorCode::Eloop => ELOOP,
        VfsErrorCode::Erofs => EROFS,
        VfsErrorCode::Enametoolong => ENAMETOOLONG,
        VfsErrorCode::Efbig => EFBIG,
        VfsErrorCode::Enxio => 6,
        VfsErrorCode::Ebadf => EBADF,
        VfsErrorCode::Epipe => EPIPE,
        VfsErrorCode::Eintr => 4,
        VfsErrorCode::Eio => EIO,
    }
}

pub(super) fn ms_to_sec_nsec(ms: i64) -> (u64, u64) {
    if ms <= 0 {
        return (0, 0);
    }
    let ms_u = ms as u64;
    (ms_u / 1000, (ms_u % 1000) * 1_000_000)
}

pub(super) fn sec_nsec_to_ms(sec: u64, nsec: u64) -> i64 {
    sec.saturating_mul(1000)
        .saturating_add(nsec / 1_000_000)
        .min(i64::MAX as u64) as i64
}

pub(super) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(super) fn validate_component(name: &str) -> std::result::Result<(), u32> {
    if name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\0')
    {
        return Err(EINVAL);
    }
    Ok(())
}

pub(super) fn join_rel(base: &str, name: &str) -> String {
    if base.is_empty() {
        name.to_string()
    } else {
        format!("{base}/{name}")
    }
}

pub(super) fn parent_rel(rel: &str) -> &str {
    match rel.rfind('/') {
        Some(idx) => &rel[..idx],
        None => "",
    }
}

pub(super) struct Reader<'a> {
    pub(super) buf: &'a [u8],
    pub(super) p: usize,
}

impl<'a> Reader<'a> {
    pub(super) fn new(buf: &'a [u8]) -> Self {
        Self { buf, p: 0 }
    }

    pub(super) fn take(&mut self, n: usize) -> std::result::Result<&'a [u8], u32> {
        let end = self.p.checked_add(n).ok_or(EINVAL)?;
        if end > self.buf.len() {
            return Err(EINVAL);
        }
        let s = &self.buf[self.p..end];
        self.p = end;
        Ok(s)
    }

    pub(super) fn u8(&mut self) -> std::result::Result<u8, u32> {
        Ok(self.take(1)?[0])
    }

    pub(super) fn u16(&mut self) -> std::result::Result<u16, u32> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub(super) fn u32(&mut self) -> std::result::Result<u32, u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub(super) fn u64(&mut self) -> std::result::Result<u64, u32> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub(super) fn str(&mut self) -> std::result::Result<&'a str, u32> {
        let len = self.u16()? as usize;
        let b = self.take(len)?;
        std::str::from_utf8(b).map_err(|_| EILSEQ)
    }

    pub(super) fn bytes(&mut self, n: usize) -> std::result::Result<&'a [u8], u32> {
        self.take(n)
    }
}

pub(super) struct Writer {
    pub(super) buf: Vec<u8>,
}

impl Writer {
    pub(super) fn new(cap: usize) -> Self {
        let mut buf = Vec::with_capacity(cap.max(HDR_LEN));
        buf.resize(HDR_LEN, 0);
        Self { buf }
    }

    pub(super) fn reset(&mut self) {
        const MAX_RETAINED_CAP: usize = DEFAULT_MSIZE as usize + 64;
        self.buf.clear();
        if self.buf.capacity() > MAX_RETAINED_CAP {
            self.buf.shrink_to(MAX_RETAINED_CAP);
        }
        self.buf.resize(HDR_LEN, 0);
    }

    pub(super) fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub(super) fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub(super) fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub(super) fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub(super) fn bytes(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    pub(super) fn str(&mut self, s: &str) {
        let b = s.as_bytes();
        let len = b.len().min(u16::MAX as usize);
        self.u16(len as u16);
        self.bytes(&b[..len]);
    }

    pub(super) fn qid(&mut self, st: &VfsStat, mapped_path: &str, export_hash: u64, vfs_epoch: u64) {
        let (qt, ver, path) = stat_to_qid(st, mapped_path, export_hash, vfs_epoch);
        self.u8(qt);
        self.u32(ver);
        self.u64(path);
    }

    pub(super) fn qid_parts(
        &mut self,
        st: &VfsStat,
        vfs_prefix: &str,
        rel_path: &str,
        export_hash: u64,
        vfs_epoch: u64,
    ) {
        let (qt, ver, path) = stat_to_qid_parts(st, vfs_prefix, rel_path, export_hash, vfs_epoch);
        self.u8(qt);
        self.u32(ver);
        self.u64(path);
    }

    pub(super) fn finish_in_place(&mut self, mtype: u8, tag: u16) -> &[u8] {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_le_bytes());
        self.buf[4] = mtype;
        self.buf[5..7].copy_from_slice(&tag.to_le_bytes());
        &self.buf
    }
}

#[inline]
pub(super) fn push_readdir_entry(
    buf: &mut Vec<u8>,
    qtype: u8,
    qid_path: u64,
    next_offset: u64,
    dtype: u8,
    name: &str,
) {
    let nb = name.as_bytes();
    let len = nb.len().min(u16::MAX as usize);
    buf.push(qtype);
    buf.extend_from_slice(&0u32.to_le_bytes()); // version: 0 for freshness
    buf.extend_from_slice(&qid_path.to_le_bytes());
    buf.extend_from_slice(&next_offset.to_le_bytes());
    buf.push(dtype);
    buf.extend_from_slice(&(len as u16).to_le_bytes());
    buf.extend_from_slice(&nb[..len]);
}

#[inline]
pub(super) fn push_readdirplus_entry(
    buf: &mut Vec<u8>,
    st: &VfsStat,
    qid_path: u64,
    next_offset: u64,
    name: &str,
    vfs_epoch: u64,
) {
    let (qtype, dtype, fmt) = match st.file_type {
        FileType::Dir => (QTDIR, DT_DIR, S_IFDIR),
        FileType::Symlink => (QTSYMLINK, DT_LNK, S_IFLNK),
        FileType::File => (QTFILE, DT_REG, S_IFREG),
    };
    let qver = qid_version(st, vfs_epoch);
    let mode = fmt | (st.mode & 0o7777);
    let (mtime_sec, mtime_nsec) = ms_to_sec_nsec(st.mtime_ms);
    let nb = name.as_bytes();
    let len = nb.len().min(u16::MAX as usize);
    // qid[13]: type[1] version[4] path[8]
    buf.push(qtype);
    buf.extend_from_slice(&qver.to_le_bytes());
    buf.extend_from_slice(&qid_path.to_le_bytes());
    // offset[8]
    buf.extend_from_slice(&next_offset.to_le_bytes());
    // type[1]
    buf.push(dtype);
    // mode[4]
    buf.extend_from_slice(&mode.to_le_bytes());
    // size[8]
    buf.extend_from_slice(&st.size.to_le_bytes());
    // mtime_sec[8] mtime_nsec[8]
    buf.extend_from_slice(&mtime_sec.to_le_bytes());
    buf.extend_from_slice(&mtime_nsec.to_le_bytes());
    // nlink[4]
    buf.extend_from_slice(&st.nlink.to_le_bytes());
    // name[s]: len[2] bytes[len]
    buf.extend_from_slice(&(len as u16).to_le_bytes());
    buf.extend_from_slice(&nb[..len]);
}

#[inline]
pub(super) fn write_getattr_body(
    w: &mut Writer,
    st: &VfsStat,
    vfs_prefix: &str,
    rel_path: &str,
    export_hash: u64,
    vfs_epoch: u64,
) {
    let fmt = match st.file_type {
        FileType::Dir => S_IFDIR,
        FileType::Symlink => S_IFLNK,
        FileType::File => S_IFREG,
    };
    let (as_, an) = ms_to_sec_nsec(st.atime_ms);
    let (ms, mn) = ms_to_sec_nsec(st.mtime_ms);
    let (cs, cn) = ms_to_sec_nsec(st.ctime_ms);
    w.u64(P9_STATS_BASIC);
    w.qid_parts(st, vfs_prefix, rel_path, export_hash, vfs_epoch);
    w.u32(fmt | (st.mode & 0o7777));
    w.u32(st.uid);
    w.u32(st.gid);
    w.u64(u64::from(st.nlink));
    w.u64(0); // rdev
    w.u64(st.size);
    w.u64(u64::from(P9_OPTIMAL_BLKSIZE));
    w.u64(st.size.div_ceil(512));
    w.u64(as_);
    w.u64(an);
    w.u64(ms);
    w.u64(mn);
    w.u64(cs);
    w.u64(cn);
    w.u64(0);
    w.u64(0);
    w.u64(0); // gen
    w.u64(0); // data_version
}

