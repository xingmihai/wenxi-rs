//! Shared crypto primitives for the Tianyi / C139 / Wopan / Guangya protocols.
//!
//! Dart uses `pointycastle` + `crypto`.  The Rust crate already depends on
//! `aes`, `rsa`, `md-5`, `sha2`, `hmac` and `base64`, but not on `sha1` or
//! `flate2`; SHA-1 is implemented here because Tianyi upload/rapid-transfer
//! signatures and Guangya OSS signatures need HMAC-SHA1.

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes128;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs8::DecodePublicKey;
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Encrypt, RsaPublicKey};

use wenxi_core::error::{AppError, AppResult};

use crate::util::decode_base64_flexible;

pub fn random_bytes(len: usize) -> Vec<u8> {
    use rand::RngCore;
    let mut buf = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut buf);
    buf
}

pub fn random_hex(len: usize) -> String {
    hex::encode(random_bytes(len))
}

pub fn md5_hex(data: &[u8]) -> String {
    use md5::Digest;
    let mut hasher = md5::Md5::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// RFC 3174 SHA-1.  Small enough to keep the crate dependency set unchanged.
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn hmac_sha1(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..20].copy_from_slice(&sha1(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + message.len());
    inner.extend(block.iter().map(|b| b ^ 0x36));
    inner.extend_from_slice(message);
    let inner_hash = sha1(&inner);
    let mut outer = Vec::with_capacity(64 + 20);
    outer.extend(block.iter().map(|b| b ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    sha1(&outer).to_vec()
}

fn pkcs7_pad(data: &[u8], block: usize) -> Vec<u8> {
    let pad = block - (data.len() % block);
    let mut out = Vec::with_capacity(data.len() + pad);
    out.extend_from_slice(data);
    out.extend(std::iter::repeat(pad as u8).take(pad));
    out
}

fn pkcs7_unpad(data: &[u8], block: usize) -> AppResult<Vec<u8>> {
    if data.is_empty() || data.len() % block != 0 {
        return Err(AppError::new("加密响应长度无效"));
    }
    let pad = *data.last().unwrap() as usize;
    if pad == 0 || pad > block || pad > data.len() {
        return Err(AppError::new("加密响应填充无效"));
    }
    if !data[data.len() - pad..].iter().all(|b| *b as usize == pad) {
        return Err(AppError::new("加密响应填充无效"));
    }
    Ok(data[..data.len() - pad].to_vec())
}

fn aes128(key: &[u8]) -> AppResult<Aes128> {
    if key.len() != 16 {
        return Err(AppError::new("加密参数无效"));
    }
    Aes128::new_from_slice(key).map_err(|_| AppError::new("加密参数无效"))
}

pub fn aes_ecb_encrypt_pkcs7(plain: &[u8], key: &[u8]) -> AppResult<Vec<u8>> {
    let cipher = aes128(key)?;
    let mut data = pkcs7_pad(plain, 16);
    for chunk in data.chunks_mut(16) {
        let arr: [u8; 16] = chunk.try_into().map_err(|_| AppError::new("加密参数无效"))?;
        let mut block = aes::Block::from(arr);
        cipher.encrypt_block(&mut block);
        chunk.copy_from_slice(&block);
    }
    Ok(data)
}

pub fn aes_cbc_encrypt_pkcs7(plain: &[u8], key: &[u8], iv: &[u8]) -> AppResult<Vec<u8>> {
    if iv.len() != 16 {
        return Err(AppError::new("加密参数无效"));
    }
    let cipher = aes128(key)?;
    let mut data = pkcs7_pad(plain, 16);
    let mut prev = [0u8; 16];
    prev.copy_from_slice(iv);
    for chunk in data.chunks_mut(16) {
        for i in 0..16 {
            chunk[i] ^= prev[i];
        }
        let arr: [u8; 16] = chunk.try_into().map_err(|_| AppError::new("加密参数无效"))?;
        let mut block = aes::Block::from(arr);
        cipher.encrypt_block(&mut block);
        chunk.copy_from_slice(&block);
        prev.copy_from_slice(&block);
    }
    Ok(data)
}

pub fn aes_cbc_decrypt_pkcs7(ciphertext: &[u8], key: &[u8], iv: &[u8]) -> AppResult<Vec<u8>> {
    if iv.len() != 16 || ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(AppError::new("加密响应长度无效"));
    }
    let cipher = aes128(key)?;
    let mut out = ciphertext.to_vec();
    let mut prev = [0u8; 16];
    prev.copy_from_slice(iv);
    for chunk in out.chunks_mut(16) {
        let saved: [u8; 16] = chunk.try_into().map_err(|_| AppError::new("加密参数无效"))?;
        let mut block = aes::Block::from(saved);
        cipher.decrypt_block(&mut block);
        for i in 0..16 {
            chunk[i] = block[i] ^ prev[i];
        }
        prev = saved;
    }
    pkcs7_unpad(&out, 16)
}

/// Parse an X.509 SPKI or PKCS#1 RSA public key (PEM or bare Base64 DER).
pub fn parse_rsa_public_key(value: &str) -> AppResult<RsaPublicKey> {
    let re = regex::Regex::new(
        r"-----BEGIN (?:RSA )?PUBLIC KEY-----|-----END (?:RSA )?PUBLIC KEY-----|\s",
    )
    .unwrap();
    let cleaned = re.replace_all(value, "");
    let der = decode_base64_flexible(&cleaned)
        .map_err(|_| AppError::new("无法读取官方登录加密公钥，请稍后重试"))?;
    let key = RsaPublicKey::from_public_key_der(&der)
        .or_else(|_| RsaPublicKey::from_pkcs1_der(&der))
        .map_err(|_| AppError::new("无法读取官方登录加密公钥，请稍后重试"))?;
    let bits = key.size() * 8;
    if !(1024..=4096).contains(&bits) {
        return Err(AppError::new("登录加密公钥无效"));
    }
    Ok(key)
}

/// RSAES-PKCS1-v1_5, matching Dart `LoginRsa.encrypt` (Base64 output).
pub fn rsa_encrypt(key: &RsaPublicKey, data: &[u8]) -> AppResult<Vec<u8>> {
    if data.len() + 11 > key.size() {
        return Err(AppError::new("账号或密码过长"));
    }
    key.encrypt(&mut rand::thread_rng(), Pkcs1v15Encrypt, data)
        .map_err(|_| AppError::new("登录加密失败，请稍后重试"))
}

pub fn rsa_encrypt_base64(key: &RsaPublicKey, data: &[u8]) -> AppResult<String> {
    Ok(base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        rsa_encrypt(key, data)?,
    ))
}

/// Dart `LoginRsa.encryptTianyi`: CESU-8 encode the UTF-16 code units, RSA
/// encrypt and return lowercase hex with leading `00` pairs removed.
pub fn rsa_encrypt_tianyi(key: &RsaPublicKey, value: &str) -> AppResult<String> {
    let mut bytes = Vec::new();
    for unit in value.encode_utf16() {
        if unit < 0x80 {
            bytes.push(unit as u8);
        } else if unit < 0x800 {
            bytes.push(0xc0 | (unit >> 6) as u8);
            bytes.push(0x80 | (unit & 0x3f) as u8);
        } else {
            bytes.push(0xe0 | (unit >> 12) as u8);
            bytes.push(0x80 | ((unit >> 6) & 0x3f) as u8);
            bytes.push(0x80 | (unit & 0x3f) as u8);
        }
    }
    let encrypted = rsa_encrypt(key, &bytes)?;
    let mut hexed = hex::encode(encrypted);
    while hexed.starts_with("00") {
        hexed.drain(..2);
    }
    Ok(hexed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_matches_rfc3174() {
        assert_eq!(
            hex::encode(sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex::encode(sha1(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
    }

    #[test]
    fn hmac_sha1_matches_rfc2202() {
        let key = [0x0b_u8; 20];
        assert_eq!(
            hex::encode(hmac_sha1(&key, b"Hi There")),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
    }

    #[test]
    fn aes_cbc_roundtrip() {
        let key = b"0123456789abcdef";
        let iv = b"fedcba9876543210";
        let plain = b"{\"hello\":\"world\"}";
        let cipher = aes_cbc_encrypt_pkcs7(plain, key, iv).unwrap();
        assert_eq!(aes_cbc_decrypt_pkcs7(&cipher, key, iv).unwrap(), plain);
    }

    #[test]
    fn aes_ecb_matches_known_vector() {
        // NIST FIPS-197 AES-128 ECB single block.  The first block is
        // independent of the PKCS#7 block appended by our helper.
        let key = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let plain = hex::decode("00112233445566778899aabbccddeeff").unwrap();
        let cipher = aes_ecb_encrypt_pkcs7(&plain, &key).unwrap();
        assert_eq!(cipher.len(), 32);
        assert_eq!(
            hex::encode(&cipher[..16]),
            "69c4e0d86a7b0430d8cdb78070b4c55a"
        );
    }
}
