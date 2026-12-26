// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Nanocell Labs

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
