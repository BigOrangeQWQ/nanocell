// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Nanocell Labs

//! Compression codec backends for `/dev/kwaccel`:
//! - `zlib_stream`: Zlib / Gzip / Raw Deflate via `flate2`.
//! - `lz4_codec`: LZ4 block & streaming LZ4 Frame via `lz4_flex`.
//! - `zstd_codec`: Zstd one-shot & streaming via `zstd::zstd_safe`.

use super::{
    E2BIG, EBADMSG, EINVAL, ENOSPC, EOPNOTSUPP, KWACCEL_MAX_ZSTD_WINDOW_LOG, KWACCEL_STREAM_EOF,
    KWACCEL_STREAM_MORE_OUT, check_zstd_window_cap,
};

pub(super) mod zlib_stream {
    use super::{EBADMSG, EINVAL, KWACCEL_STREAM_EOF, KWACCEL_STREAM_MORE_OUT};
    use flate2::{Compress, Compression, Crc, Decompress, FlushCompress, FlushDecompress, Status};

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Wrapper {
        Raw,
        Zlib,
        Gzip,
    }

    pub(crate) struct ZlibCompStream {
        wrapper: Wrapper,
        inner: Compress,
        crc: Crc,
        pending_out: Vec<u8>,
        pending_pos: usize,
        deflate_done: bool,
    }

    impl ZlibCompStream {
        pub(crate) fn new(packed_param: i32) -> Result<Self, i32> {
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

        pub(crate) fn step(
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

    pub(crate) struct ZlibDecompStream {
        wrapper: Wrapper,
        inner: Decompress,
        crc: Crc,
        phase: DecompPhase,
        replay_buf: [u8; 2],
        replay_pos: usize,
        replay_len: usize,
    }

    impl ZlibDecompStream {
        pub(crate) fn new(wbits: i32) -> Result<Self, i32> {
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

        pub(crate) fn step(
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



pub(super) mod lz4_codec {
    use std::io::{self, Read, Write};

    use lz4_flex::block::DecompressError;
    use lz4_flex::frame::{BlockSize, FrameDecoder, FrameEncoder, FrameInfo};

    use super::{EBADMSG, EINVAL, ENOSPC, KWACCEL_STREAM_EOF, KWACCEL_STREAM_MORE_OUT};

    pub(crate) fn compress_block(src: &[u8], dst: &mut [u8], _accel: u32) -> Result<usize, i32> {
        lz4_flex::block::compress_into(src, dst).map_err(|_| -ENOSPC)
    }

    pub(crate) fn decompress_block(src: &[u8], dst: &mut [u8]) -> Result<usize, i32> {
        lz4_flex::block::decompress_into(src, dst).map_err(|e| match e {
            DecompressError::OutputTooSmall { .. } => -ENOSPC,
            _ => -EBADMSG,
        })
    }

    fn block_size_from_id(id: u8) -> Result<BlockSize, i32> {
        match id {
            0 | 4 => Ok(BlockSize::Max64KB),
            5 => Ok(BlockSize::Max256KB),
            6 => Ok(BlockSize::Max1MB),
            7 => Ok(BlockSize::Max4MB),
            _ => Err(-EINVAL),
        }
    }

    pub(crate) struct Lz4fCompStream {
        encoder: Option<FrameEncoder<Vec<u8>>>,
        out_buf: Vec<u8>,
        out_pos: usize,
        ended: bool,
    }

    impl Lz4fCompStream {
        pub(crate) fn new(flags: i32) -> Result<Self, i32> {
            let f = flags as u32;
            let bsid_raw = (f & 0x0F) as u8;
            let bsid = if bsid_raw == 0 { 4 } else { bsid_raw };
            let block_size = block_size_from_id(bsid)?;
            let content_checksum = (f & (1 << 4)) != 0;
            let block_checksums = (f & (1 << 5)) != 0;

            let mut info = FrameInfo::new();
            info.block_size = block_size;
            info.content_checksum = content_checksum;
            info.block_checksums = block_checksums;

            Ok(Self {
                encoder: Some(FrameEncoder::with_frame_info(info, Vec::with_capacity(64))),
                out_buf: Vec::new(),
                out_pos: 0,
                ended: false,
            })
        }

        fn pull_encoder_output(&mut self) {
            if let Some(enc) = self.encoder.as_mut() {
                let inner = enc.get_mut();
                if !inner.is_empty() {
                    if self.out_pos == self.out_buf.len() {
                        self.out_buf.clear();
                        self.out_pos = 0;
                    }
                    self.out_buf.extend_from_slice(inner);
                    inner.clear();
                }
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

        pub(crate) fn step(
            &mut self,
            input: &[u8],
            output: &mut [u8],
            directive: i32,
        ) -> Result<(usize, usize, u32), i32> {
            if !matches!(directive, 0..=2) {
                return Err(-EINVAL);
            }
            if self.ended {
                let written = self.drain(output);
                let more = self.out_pos < self.out_buf.len();
                let status = if more { KWACCEL_STREAM_MORE_OUT } else { KWACCEL_STREAM_EOF };
                return Ok((0, written, status));
            }

            let mut consumed = 0usize;
            if let Some(enc) = self.encoder.as_mut() {
                if !input.is_empty() {
                    enc.write_all(input).map_err(|_| -EBADMSG)?;
                    consumed = input.len();
                }
                if directive == 1 {
                    enc.flush().map_err(|_| -EBADMSG)?;
                }
            }
            self.pull_encoder_output();

            if directive == 2 {
                if let Some(enc) = self.encoder.take() {
                    let final_bytes = enc.finish().map_err(|_| -EBADMSG)?;
                    if !final_bytes.is_empty() {
                        if self.out_pos == self.out_buf.len() {
                            self.out_buf.clear();
                            self.out_pos = 0;
                        }
                        self.out_buf.extend_from_slice(&final_bytes);
                    }
                }
                self.ended = true;
            }

            let written = self.drain(output);
            let more = self.out_pos < self.out_buf.len();
            let status = if self.ended && !more {
                KWACCEL_STREAM_EOF
            } else if more {
                KWACCEL_STREAM_MORE_OUT
            } else {
                0
            };
            Ok((consumed, written, status))
        }
    }

    pub(crate) struct Lz4fDecompStream {
        in_buf: Vec<u8>,
        decoder: Option<FrameDecoder<io::Cursor<Vec<u8>>>>,
        done: bool,
    }

    impl Lz4fDecompStream {
        pub(crate) fn new() -> Self {
            Self {
                in_buf: Vec::new(),
                decoder: None,
                done: false,
            }
        }

        pub(crate) fn step(
            &mut self,
            input: &[u8],
            output: &mut [u8],
            is_finish: bool,
        ) -> Result<(usize, usize, u32), i32> {
            if self.done {
                return Ok((0, 0, KWACCEL_STREAM_EOF));
            }
            if !input.is_empty() {
                if self.decoder.is_some() {
                    return Err(-EINVAL);
                }
                self.in_buf.extend_from_slice(input);
            }
            if !is_finish && self.decoder.is_none() {
                return Ok((input.len(), 0, 0));
            }

            let dec = self.decoder.get_or_insert_with(|| {
                let raw = std::mem::take(&mut self.in_buf);
                FrameDecoder::new(io::Cursor::new(raw))
            });

            let mut out_pos = 0usize;
            while out_pos < output.len() {
                match dec.read(&mut output[out_pos..]) {
                    Ok(0) => {
                        self.done = true;
                        break;
                    }
                    Ok(n) => {
                        out_pos += n;
                    }
                    Err(_) => return Err(-EBADMSG),
                }
            }

            let status = if self.done {
                KWACCEL_STREAM_EOF
            } else if out_pos == output.len() && !output.is_empty() {
                KWACCEL_STREAM_MORE_OUT
            } else {
                0
            };
            Ok((input.len(), out_pos, status))
        }
    }
}

pub(super) mod zstd_codec {
    use super::{
        E2BIG, EBADMSG, EINVAL, ENOSPC, EOPNOTSUPP, KWACCEL_MAX_ZSTD_WINDOW_LOG,
        KWACCEL_STREAM_EOF, KWACCEL_STREAM_MORE_OUT, check_zstd_window_cap,
    };

    const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

    fn map_zstd_err(code: usize) -> i32 {
        let name = zstd::zstd_safe::get_error_name(code);
        if name.contains("Destination buffer is too small") {
            -ENOSPC
        } else if name.contains("Frame requires too much memory") {
            -E2BIG
        } else if name.contains("Dictionary mismatch") {
            -EOPNOTSUPP
        } else {
            -EBADMSG
        }
    }

    fn check_frame_dict_and_window(hdr: &[u8]) -> Result<(), i32> {
        if hdr.len() >= 5 && hdr[0..4] == ZSTD_MAGIC {
            let fhd = hdr[4];
            if (fhd & 0x03) != 0 {
                return Err(-EOPNOTSUPP);
            }
            let single_segment = (fhd & 0x20) != 0;
            if !single_segment && hdr.len() >= 6 {
                check_zstd_window_cap(hdr)?;
            }
        }
        Ok(())
    }

    pub(crate) fn oneshot_compress(src: &[u8], dst: &mut [u8], level: i32) -> Result<usize, i32> {
        if !(-7..=19).contains(&level) {
            return Err(-EINVAL);
        }
        let eff_level = if level == 0 { 3 } else { level };
        let mut cctx = zstd::zstd_safe::CCtx::create();
        cctx.set_parameter(zstd::zstd_safe::CParameter::CompressionLevel(eff_level))
            .map_err(|_| -EINVAL)?;
        cctx.set_parameter(zstd::zstd_safe::CParameter::WindowLog(
            KWACCEL_MAX_ZSTD_WINDOW_LOG,
        ))
        .map_err(|_| -EINVAL)?;
        cctx.set_parameter(zstd::zstd_safe::CParameter::ChecksumFlag(true))
            .map_err(|_| -EINVAL)?;
        cctx.compress2(dst, src).map_err(map_zstd_err)
    }

    pub(crate) fn oneshot_decompress(src: &[u8], dst: &mut [u8]) -> Result<usize, i32> {
        check_zstd_window_cap(src)?;
        check_frame_dict_and_window(src)?;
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

    pub(crate) struct ZstdCompStream {
        cctx: zstd::zstd_safe::CCtx<'static>,
        ended: bool,
    }

    impl ZstdCompStream {
        pub(crate) fn new(level_param: i32) -> Result<Self, i32> {
            if !(-7..=19).contains(&level_param) {
                return Err(-EINVAL);
            }
            let level = if level_param == 0 { 3 } else { level_param };
            let mut cctx = zstd::zstd_safe::CCtx::create();
            cctx.set_parameter(zstd::zstd_safe::CParameter::CompressionLevel(level))
                .map_err(|_| -EINVAL)?;
            cctx.set_parameter(zstd::zstd_safe::CParameter::WindowLog(
                KWACCEL_MAX_ZSTD_WINDOW_LOG,
            ))
            .map_err(|_| -EINVAL)?;
            cctx.set_parameter(zstd::zstd_safe::CParameter::ChecksumFlag(true))
                .map_err(|_| -EINVAL)?;
            Ok(Self { cctx, ended: false })
        }

        pub(crate) fn step(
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

    pub(crate) struct ZstdDecompStream {
        dctx: zstd::zstd_safe::DCtx<'static>,
        hdr_peek: [u8; 6],
        hdr_len: usize,
        hdr_checked: bool,
        done: bool,
    }

    impl ZstdDecompStream {
        pub(crate) fn new(max_wlog_param: i32) -> Result<Self, i32> {
            let wlog = if max_wlog_param <= 0 {
                KWACCEL_MAX_ZSTD_WINDOW_LOG
            } else {
                (max_wlog_param as u32).min(KWACCEL_MAX_ZSTD_WINDOW_LOG)
            };
            let mut dctx = zstd::zstd_safe::DCtx::create();
            dctx.set_parameter(zstd::zstd_safe::DParameter::WindowLogMax(wlog))
                .map_err(|_| -EINVAL)?;
            Ok(Self {
                dctx,
                hdr_peek: [0u8; 6],
                hdr_len: 0,
                hdr_checked: false,
                done: false,
            })
        }

        pub(crate) fn step(
            &mut self,
            input: &[u8],
            output: &mut [u8],
            is_finish: bool,
        ) -> Result<(usize, usize, u32), i32> {
            if self.done {
                return Ok((0, 0, KWACCEL_STREAM_EOF));
            }
            if !self.hdr_checked && !input.is_empty() {
                let take = (6 - self.hdr_len).min(input.len());
                self.hdr_peek[self.hdr_len..self.hdr_len + take].copy_from_slice(&input[..take]);
                self.hdr_len += take;
                if self.hdr_len >= 5 {
                    check_frame_dict_and_window(&self.hdr_peek[..self.hdr_len])?;
                    let single_seg = (self.hdr_peek[4] & 0x20) != 0;
                    if single_seg || self.hdr_len >= 6 || self.hdr_peek[0..4] != ZSTD_MAGIC {
                        self.hdr_checked = true;
                    }
                }
            }
            let out_cap = output.len();
            let (in_pos, out_pos, hint) = {
                let mut in_buf = zstd::zstd_safe::InBuffer::around(input);
                let mut out_buf = zstd::zstd_safe::OutBuffer::around(output);
                let hint = self
                    .dctx
                    .decompress_stream(&mut out_buf, &mut in_buf)
                    .map_err(map_zstd_err)?;
                (in_buf.pos(), out_buf.pos(), hint)
            };
            let status = if hint == 0 {
                self.done = true;
                KWACCEL_STREAM_EOF
            } else if out_pos == out_cap && out_cap > 0 {
                KWACCEL_STREAM_MORE_OUT
            } else if is_finish && in_pos == input.len() && out_pos == 0 {
                return Err(-EBADMSG);
            } else {
                0
            };
            Ok((in_pos, out_pos, status))
        }
    }
}
