// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Nanocell Labs

//! Cryptographic offload backends for `/dev/kwaccel`.
//!
//! - AEAD (`AES-128-GCM`, `AES-256-GCM`, `ChaCha20-Poly1305`) via `ring::aead`.
//! - Asymmetric signatures (`Ed25519`, `ECDSA P-256`, `RSA PKCS#1/PSS`) via `ring::signature`.
//! - `X25519` (RFC 7748) key agreement via constant-time `x25519-dalek`.

use super::{EBADMSG, EINVAL, EIO};

#[derive(Clone, Copy)]
pub(super) enum AeadAlg {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

fn ring_aead_alg(alg: AeadAlg) -> &'static ring::aead::Algorithm {
    match alg {
        AeadAlg::Aes128Gcm => &ring::aead::AES_128_GCM,
        AeadAlg::Aes256Gcm => &ring::aead::AES_256_GCM,
        AeadAlg::ChaCha20Poly1305 => &ring::aead::CHACHA20_POLY1305,
    }
}

pub(super) fn aead_seal_in_place(
    alg: AeadAlg,
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    in_out: &mut [u8],
) -> Result<[u8; 16], i32> {
    let unbound = ring::aead::UnboundKey::new(ring_aead_alg(alg), key).map_err(|_| -EINVAL)?;
    let k = ring::aead::LessSafeKey::new(unbound);
    let n = ring::aead::Nonce::assume_unique_for_key(*nonce);
    let tag = k
        .seal_in_place_separate_tag(n, ring::aead::Aad::from(aad), in_out)
        .map_err(|_| -EIO)?;
    let mut out_tag = [0u8; 16];
    out_tag.copy_from_slice(tag.as_ref());
    Ok(out_tag)
}

pub(super) fn aead_open_in_place(
    alg: AeadAlg,
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    in_out: &mut [u8],
    tag: &[u8; 16],
) -> Result<(), i32> {
    let unbound = ring::aead::UnboundKey::new(ring_aead_alg(alg), key).map_err(|_| -EINVAL)?;
    let k = ring::aead::LessSafeKey::new(unbound);
    let n = ring::aead::Nonce::assume_unique_for_key(*nonce);
    let t = ring::aead::Tag::from(*tag);
    k.open_in_place_separate_tag(n, ring::aead::Aad::from(aad), t, in_out, 0..)
        .map_err(|_| -EBADMSG)?;
    Ok(())
}

/// RFC 7748 X25519 scalar multiplication (rejects all-zero low-order shared secrets).
pub(super) fn x25519(scalar: &[u8; 32], u_coord: &[u8; 32]) -> Result<[u8; 32], i32> {
    let secret = x25519_dalek::StaticSecret::from(*scalar);
    let peer = x25519_dalek::PublicKey::from(*u_coord);
    let shared = secret.diffie_hellman(&peer);
    if !shared.was_contributory() {
        return Err(-EBADMSG);
    }
    Ok(shared.to_bytes())
}

pub(super) fn ed25519_verify(pubkey: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), i32> {
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, pubkey)
        .verify(msg, sig)
        .map_err(|_| -EBADMSG)
}

pub(super) fn ed25519_sign(seed: &[u8; 32], msg: &[u8]) -> Result<[u8; 64], i32> {
    let kp = ring::signature::Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| -EINVAL)?;
    let sig = kp.sign(msg);
    let mut out = [0u8; 64];
    out.copy_from_slice(sig.as_ref());
    Ok(out)
}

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
