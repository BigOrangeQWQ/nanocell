use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};

/// WASI-compatible read-into-memory backing for `memmap2`.
///
/// WASI 0.3 has no POSIX `mmap(2)` syscall, so read-only / copy-on-write mappings
/// read the requested byte range from `&File` while restoring the file's original
/// seek offset (required by callers such as `gix-index` that read `&mut File` after
/// mapping it).
pub struct MmapInner {
    data: Box<[u8]>,
}

impl MmapInner {
    fn read_range(len: usize, file: &File, offset: u64) -> io::Result<MmapInner> {
        let mut f = file;
        let orig_pos = f.stream_position()?;
        let res = (|| -> io::Result<Box<[u8]>> {
            f.seek(SeekFrom::Start(offset))?;
            let mut buf = Vec::with_capacity(len);
            f.take(len as u64).read_to_end(&mut buf)?;
            Ok(buf.into_boxed_slice())
        })();
        let _ = f.seek(SeekFrom::Start(orig_pos));
        Ok(MmapInner { data: res? })
    }

    pub fn map(len: usize, file: &File, offset: u64, _: bool, _: bool) -> io::Result<MmapInner> {
        Self::read_range(len, file, offset)
    }

    pub fn map_exec(
        len: usize,
        file: &File,
        offset: u64,
        _: bool,
        _: bool,
    ) -> io::Result<MmapInner> {
        Self::read_range(len, file, offset)
    }

    pub fn map_mut(
        len: usize,
        file: &File,
        offset: u64,
        _: bool,
        _: bool,
    ) -> io::Result<MmapInner> {
        Self::read_range(len, file, offset)
    }

    pub fn map_copy(
        len: usize,
        file: &File,
        offset: u64,
        _: bool,
        _: bool,
    ) -> io::Result<MmapInner> {
        Self::read_range(len, file, offset)
    }

    pub fn map_copy_read_only(
        len: usize,
        file: &File,
        offset: u64,
        _: bool,
        _: bool,
    ) -> io::Result<MmapInner> {
        Self::read_range(len, file, offset)
    }

    pub fn map_anon(
        len: usize,
        _: bool,
        _: bool,
        _: Option<u8>,
        _: bool,
    ) -> io::Result<MmapInner> {
        Ok(MmapInner {
            data: vec![0u8; len].into_boxed_slice(),
        })
    }

    pub fn flush(&self, _: usize, _: usize) -> io::Result<()> {
        Ok(())
    }

    pub fn flush_async(&self, _: usize, _: usize) -> io::Result<()> {
        Ok(())
    }

    pub fn make_read_only(&mut self) -> io::Result<()> {
        Ok(())
    }

    pub fn make_exec(&mut self) -> io::Result<()> {
        Ok(())
    }

    pub fn make_mut(&mut self) -> io::Result<()> {
        Ok(())
    }

    #[inline]
    pub fn ptr(&self) -> *const u8 {
        self.data.as_ptr()
    }

    #[inline]
    pub fn mut_ptr(&mut self) -> *mut u8 {
        self.data.as_mut_ptr()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.data.len()
    }
}

pub fn file_len(file: &File) -> io::Result<u64> {
    Ok(file.metadata()?.len())
}
