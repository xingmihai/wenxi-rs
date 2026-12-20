//! Port of `lib/core/crypto_box.dart`.
//!
//! AES-256-GCM, PBKDF2-HMAC-SHA1 and AES-CBC with PKCS#7 padding used by the
//! backup snapshot format and login protocols.

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncrypt, BlockEncryptMut, KeyInit, KeyIvInit};
use aes::Aes256;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha1::Sha1;

use crate::error::{require, AppError, AppResult};

type HmacSha1 = Hmac<Sha1>;

pub struct CryptoBox;

fn aes_block_encrypt(cipher: &Aes256, block: &[u8; 16]) -> [u8; 16] {
    let mut data = aes::cipher::Block::<Aes256>::clone_from_slice(block);
    cipher.encrypt_block(&mut data);
    let mut out = [0u8; 16];
    out.copy_from_slice(&data);
    out
}

fn ghash_mul(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    for i in 0..128 {
        if (x >> (127 - i)) & 1 == 1 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb == 1 {
            v ^= 0xe100_0000_0000_0000_0000_0000_0000_0000u128;
        }
    }
    z
}

fn ghash_update(state: u128, h: u128, data: &[u8]) -> u128 {
    let mut y = state;
    let mut chunks = data.chunks_exact(16);
    for chunk in &mut chunks {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        y = ghash_mul(y ^ u128::from_be_bytes(block), h);
    }
    let remainder = chunks.remainder();
    if !remainder.is_empty() {
        let mut block = [0u8; 16];
        block[..remainder.len()].copy_from_slice(remainder);
        y = ghash_mul(y ^ u128::from_be_bytes(block), h);
    }
    y
}

fn gcm_encrypt(key: &[u8], nonce: &[u8; 12], plain: &[u8]) -> (Vec<u8>, [u8; 16]) {
    let cipher = Aes256::new_from_slice(key).expect("valid AES-256 key");
    let h = u128::from_be_bytes(aes_block_encrypt(&cipher, &[0u8; 16]));
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let mut counter: u32 = 2;
    let mut ciphertext = Vec::with_capacity(plain.len());
    for chunk in plain.chunks(16) {
        let mut counter_block = j0;
        counter_block[12..].copy_from_slice(&counter.to_be_bytes());
        let keystream = aes_block_encrypt(&cipher, &counter_block);
        for (index, byte) in chunk.iter().enumerate() {
            ciphertext.push(byte ^ keystream[index]);
        }
        counter = counter.wrapping_add(1);
    }

    let mut y = ghash_update(0, h, &ciphertext);
    let mut lengths = [0u8; 16];
    lengths[8..].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
    y = ghash_mul(y ^ u128::from_be_bytes(lengths), h);
    let mask = aes_block_encrypt(&cipher, &j0);
    let mut tag = [0u8; 16];
    let y_bytes = y.to_be_bytes();
    for i in 0..16 {
        tag[i] = mask[i] ^ y_bytes[i];
    }
    (ciphertext, tag)
}

fn gcm_decrypt(key: &[u8], nonce: &[u8; 12], ciphertext: &[u8], tag: &[u8; 16]) -> Option<Vec<u8>> {
    let cipher = Aes256::new_from_slice(key).ok()?;
    let h = u128::from_be_bytes(aes_block_encrypt(&cipher, &[0u8; 16]));
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let mut y = ghash_update(0, h, ciphertext);
    let mut lengths = [0u8; 16];
    lengths[8..].copy_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
    y = ghash_mul(y ^ u128::from_be_bytes(lengths), h);
    let mask = aes_block_encrypt(&cipher, &j0);
    let mut expected = [0u8; 16];
    let y_bytes = y.to_be_bytes();
    for i in 0..16 {
        expected[i] = mask[i] ^ y_bytes[i];
    }
    let mut difference = 0u8;
    for i in 0..16 {
        difference |= expected[i] ^ tag[i];
    }
    if difference != 0 {
        return None;
    }

    let mut plain = Vec::with_capacity(ciphertext.len());
    let mut counter: u32 = 2;
    for chunk in ciphertext.chunks(16) {
        let mut counter_block = j0;
        counter_block[12..].copy_from_slice(&counter.to_be_bytes());
        let keystream = aes_block_encrypt(&cipher, &counter_block);
        for (index, byte) in chunk.iter().enumerate() {
            plain.push(byte ^ keystream[index]);
        }
        counter = counter.wrapping_add(1);
    }
    Some(plain)
}

fn pbkdf2_sha1(password: &[u8], salt: &[u8], rounds: u32, length: usize) -> Vec<u8> {
    let mut derived = Vec::with_capacity(length);
    let mut block_index: u32 = 1;
    while derived.len() < length {
        let mut mac = <HmacSha1 as Mac>::new_from_slice(password).expect("HMAC accepts any key length");
        mac.update(salt);
        mac.update(&block_index.to_be_bytes());
        let mut u = mac.finalize().into_bytes();
        let mut t = u;
        for _ in 1..rounds {
            let mut mac = <HmacSha1 as Mac>::new_from_slice(password).expect("HMAC accepts any key length");
            mac.update(&u);
            u = mac.finalize().into_bytes();
            for index in 0..t.len() {
                t[index] ^= u[index];
            }
        }
        let remaining = length - derived.len();
        derived.extend_from_slice(&t[..remaining.min(t.len())]);
        block_index = block_index.wrapping_add(1);
    }
    derived
}

impl CryptoBox {
    pub fn random(length: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; length];
        rand::rngs::OsRng.fill_bytes(&mut bytes);
        bytes
    }

    pub fn seal(key: &[u8], plain: &[u8], iv: Option<&[u8]>) -> AppResult<Vec<u8>> {
        let generated;
        let nonce_slice = match iv {
            Some(value) => value,
            None => {
                generated = CryptoBox::random(12);
                &generated
            }
        };
        require(key.len() == 32 && nonce_slice.len() == 12, "加密参数无效")?;
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(nonce_slice);
        let (ciphertext, tag) = gcm_encrypt(key, &nonce, plain);

        let mut packed = Vec::with_capacity(12 + plain.len() + 16);
        packed.extend_from_slice(&nonce);
        packed.extend_from_slice(&ciphertext);
        packed.extend_from_slice(&tag);
        Ok(packed)
    }

    pub fn open(key: &[u8], packed: &[u8]) -> AppResult<Vec<u8>> {
        require(key.len() == 32 && packed.len() >= 28, "加密数据格式错误")?;
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&packed[..12]);
        let ciphertext = &packed[12..packed.len() - 16];
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&packed[packed.len() - 16..]);
        gcm_decrypt(key, &nonce, ciphertext, &tag)
            .ok_or_else(|| AppError::new("密码错误或加密数据已损坏"))
    }

    pub fn derive(password: &str, salt: &[u8], rounds: u32) -> AppResult<Vec<u8>> {
        require(
            (100_000..=2_000_000).contains(&rounds)
                && (16..=64).contains(&salt.len()),
            "备份密钥参数无效",
        )?;
        Ok(pbkdf2_sha1(password.as_bytes(), salt, rounds, 32))
    }

    pub fn aes_cbc(encrypt: bool, data: &[u8], key: &[u8], iv: &[u8]) -> AppResult<Vec<u8>> {
        require(key.len() == 32 && iv.len() == 16, "加密参数无效")?;
        if encrypt {
            let encryptor = cbc::Encryptor::<Aes256>::new_from_slices(key, iv)
                .map_err(|_| AppError::new("加密参数无效"))?;
            Ok(encryptor.encrypt_padded_vec_mut::<Pkcs7>(data))
        } else {
            let decryptor = cbc::Decryptor::<Aes256>::new_from_slices(key, iv)
                .map_err(|_| AppError::new("加密参数无效"))?;
            decryptor
                .decrypt_padded_vec_mut::<Pkcs7>(data)
                .map_err(|_| AppError::new("密码错误或加密数据已损坏"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::CryptoBox;

    #[test]
    fn aes_gcm_matches_nist_vectors() {
        // NIST GCM test case 13 (AES-256, all-zero key and IV, empty plaintext).
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let packed = CryptoBox::seal(&key, &[], Some(&nonce)).unwrap();
        assert_eq!(packed[..12], nonce);
        assert_eq!(
            hex::encode(&packed[12..]),
            "530f8afbc74536b9a963b4f1c4cb738b"
        );

        // NIST GCM test case 14 (single zero block).
        let plain = [0u8; 16];
        let packed = CryptoBox::seal(&key, &plain, Some(&nonce)).unwrap();
        assert_eq!(
            hex::encode(&packed[12..]),
            "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"
        );
    }

    #[test]
    fn seal_open_roundtrip_and_tamper_detection() {
        let key = CryptoBox::random(32);
        let packed = CryptoBox::seal(&key, b"hello world", None).unwrap();
        assert_eq!(CryptoBox::open(&key, &packed).unwrap(), b"hello world");

        let mut tampered = packed.clone();
        tampered[15] ^= 1;
        assert_eq!(
            CryptoBox::open(&key, &tampered).unwrap_err().message,
            "密码错误或加密数据已损坏"
        );
    }

    #[test]
    fn pbkdf2_matches_rfc_6070() {
        let derived = super::pbkdf2_sha1(b"password", b"salt", 1, 20);
        assert_eq!(
            hex::encode(derived),
            "0c60c80f961f0e71f3a9b524af6012062fe037a6"
        );
    }

    #[test]
    fn aes_cbc_roundtrip() {
        let key = CryptoBox::random(32);
        let iv = CryptoBox::random(16);
        let sealed = CryptoBox::aes_cbc(true, b"backup payload", &key, &iv).unwrap();
        let opened = CryptoBox::aes_cbc(false, &sealed, &key, &iv).unwrap();
        assert_eq!(opened, b"backup payload");
    }
}
