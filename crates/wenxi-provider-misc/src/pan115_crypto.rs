//! 115 m115 wire protocol, adapted from SheltonZhu/115driver (MIT).
//!
//! Port of `lib/data/providers/pan115_crypto.dart`.

use base64::Engine;
use rand::Rng;
use rsa::BigUint;
use serde_json::Value;

use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, Json};

const N_HEX: &str = concat!(
    "8686980c0f5a24c4b9d43020cd2c22703ff3f450756529058b1cf88f09b86021",
    "36477198a6e2683149659bd122c33592fdb5ad47944ad1ea4d36c6b172aad633",
    "8c3bb6ac6227502d010993ac967d1aef00f0c8e038de2e4d3bc2ec368af2e9f1",
    "0a6f1eda4f7262f136420c07c331b871bf139f74f3010e3c4fe57df3afb71683"
);

pub(crate) const SEED: [u8; 144] = [
    0xf0, 0xe5, 0x69, 0xae, 0xbf, 0xdc, 0xbf, 0x8a, 0x1a, 0x45, 0xe8, 0xbe,
    0x7d, 0xa6, 0x73, 0xb8, 0xde, 0x8f, 0xe7, 0xc4, 0x45, 0xda, 0x86, 0xc4,
    0x9b, 0x64, 0x8b, 0x14, 0x6a, 0xb4, 0xf1, 0xaa, 0x38, 0x01, 0x35, 0x9e,
    0x26, 0x69, 0x2c, 0x86, 0x00, 0x6b, 0x4f, 0xa5, 0x36, 0x34, 0x62, 0xa6,
    0x2a, 0x96, 0x68, 0x18, 0xf2, 0x4a, 0xfd, 0xbd, 0x6b, 0x97, 0x8f, 0x4d,
    0x8f, 0x89, 0x13, 0xb7, 0x6c, 0x8e, 0x93, 0xed, 0x0e, 0x0d, 0x48, 0x3e,
    0xd7, 0x2f, 0x88, 0xd8, 0xfe, 0xfe, 0x7e, 0x86, 0x50, 0x95, 0x4f, 0xd1,
    0xeb, 0x83, 0x26, 0x34, 0xdb, 0x66, 0x7b, 0x9c, 0x7e, 0x9d, 0x7a, 0x81,
    0x32, 0xea, 0xb6, 0x33, 0xde, 0x3a, 0xa9, 0x59, 0x34, 0x66, 0x3b, 0xaa,
    0xba, 0x81, 0x60, 0x48, 0xb9, 0xd5, 0x81, 0x9c, 0xf8, 0x6c, 0x84, 0x77,
    0xff, 0x54, 0x78, 0x26, 0x5f, 0xbe, 0xe8, 0x1e, 0x36, 0x9f, 0x34, 0x80,
    0x5c, 0x45, 0x2c, 0x9b, 0x76, 0xd5, 0x1b, 0x8f, 0xcc, 0xc3, 0xb8, 0xf5,
];

pub(crate) const CLIENT: [u8; 12] = [
    0x78, 0x06, 0xad, 0x4c, 0x33, 0x86, 0x5d, 0x18, 0x4c, 0x01, 0x3f, 0x46,
];

/// `Pan115Cipher` from the Dart provider.
#[derive(Clone)]
pub struct Pan115Cipher {
    pub key: [u8; 16],
}

impl Pan115Cipher {
    /// New cipher with a fresh random 16-byte key (Dart `Pan115Cipher.new`).
    pub fn new() -> Self {
        let mut key = [0u8; 16];
        rand::thread_rng().fill(&mut key);
        Self { key }
    }

    /// Cipher with an explicit key (used by tests and by callers with a fixed
    /// key; the Dart constructor accepts `key: List<int>?`).
    pub fn with_key(key: &[u8]) -> AppResult<Self> {
        require(
            key.len() == 16,
            "115 加密参数无效",
        )?;
        let mut fixed = [0u8; 16];
        fixed.copy_from_slice(key);
        Ok(Self { key: fixed })
    }

    fn modulus() -> &'static BigUint {
        use std::sync::OnceLock;
        static MODULUS: OnceLock<BigUint> = OnceLock::new();
        MODULUS.get_or_init(|| {
            let bytes = hex::decode(N_HEX).expect("valid modulus hex");
            BigUint::from_bytes_be(&bytes)
        })
    }

    fn exponent() -> BigUint {
        BigUint::from(65537u32)
    }

    pub(crate) fn derive(seed: &[u8], size: usize) -> Vec<u8> {
        (0..size)
            .map(|i| {
                let a = seed[i].wrapping_add(SEED[size * i]);
                let b = SEED[size * (size - i - 1)];
                (a & 255) ^ b
            })
            .collect()
    }

    pub(crate) fn xor(data: &[u8], key: &[u8]) -> Vec<u8> {
        let m = data.len() % 4;
        data.iter()
            .enumerate()
            .map(|(i, &byte)| {
                let index = if i < m { i } else { i - m } % key.len();
                byte ^ key[index]
            })
            .collect()
    }

    fn rsa(bytes: &[u8]) -> AppResult<Vec<u8>> {
        let value = BigUint::from_bytes_be(bytes);
        let modulus = Self::modulus();
        require(&value < modulus, "115 加密响应无效")?;
        let powered = value.modpow(&Self::exponent(), modulus);
        let raw = powered.to_bytes_be();
        let mut out = vec![0u8; 128];
        if raw.len() > 128 {
            return Err(AppError::new("115 加密响应无效"));
        }
        out[128 - raw.len()..].copy_from_slice(&raw);
        Ok(out)
    }

    pub fn encode(&self, payload: &Json) -> AppResult<String> {
        let mut rng = rand::thread_rng();
        self.encode_with_padding(payload, || rng.gen_range(1..=255u8))
    }

    /// Deterministic encoder used by the offline round-trip tests.
    pub(crate) fn encode_with_padding<F: FnMut() -> u8>(
        &self,
        payload: &Json,
        mut pad: F,
    ) -> AppResult<String> {
        let text = og_encoded(payload);
        let inner = Self::xor(&Self::xor(text.as_bytes(), &Self::derive(&self.key, 4)), &CLIENT);
        let mut reversed = inner;
        reversed.reverse();
        let mut bytes = Vec::with_capacity(16 + reversed.len());
        bytes.extend_from_slice(&self.key);
        bytes.extend_from_slice(&reversed);

        let mut output = Vec::new();
        let mut offset = 0;
        while offset < bytes.len() {
            let end = (offset + 117).min(bytes.len());
            let part = &bytes[offset..end];
            let mut block = Vec::with_capacity(128);
            block.push(0);
            block.push(2);
            for _ in 0..(125 - part.len()) {
                block.push(pad());
            }
            block.push(0);
            block.extend_from_slice(part);
            output.extend_from_slice(&Self::rsa(&block)?);
            offset += 117;
        }
        Ok(base64::engine::general_purpose::STANDARD.encode(output))
    }

    pub fn decode(&self, encoded: &str) -> AppResult<Json> {
        require(encoded.len() <= 1024 * 1024, "115 下载响应过大")?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|_| AppError::new("115 下载响应无法解密，请重试"))?;
        require(
            !bytes.is_empty() && bytes.len() % 128 == 0,
            "115 加密响应长度无效",
        )?;
        let mut output = Vec::new();
        let mut offset = 0;
        while offset < bytes.len() {
            let block = Self::rsa(&bytes[offset..offset + 128])?;
            let separator = block[2..]
                .iter()
                .position(|b| *b == 0)
                .map(|p| p + 2);
            require(
                block[0] == 0
                    && (block[1] == 1 || block[1] == 2)
                    && separator.map(|s| s >= 10).unwrap_or(false),
                "115 加密响应填充无效",
            )?;
            let separator = separator.unwrap_or(0);
            output.extend_from_slice(&block[separator + 1..]);
            offset += 128;
        }
        require(output.len() > 16, "115 下载响应为空")?;
        let derived16 = Self::derive(&output[..16], 12);
        let mut decoded = Self::xor(&output[16..], &derived16);
        decoded.reverse();
        let decoded = Self::xor(&decoded, &Self::derive(&self.key, 4));
        let text = String::from_utf8(decoded)
            .map_err(|_| AppError::new("115 下载响应无法解密，请重试"))?;
        let value: Value = serde_json::from_str(&text)
            .map_err(|_| AppError::new("115 下载响应无法解密，请重试"))?;
        match value {
            Value::Object(map) => Ok(as_json(&Value::Object(map))),
            _ => Err(AppError::new("115 下载响应格式无效")),
        }
    }
}

impl std::fmt::Debug for Pan115Cipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pan115Cipher")
    }
}

impl Default for Pan115Cipher {
    fn default() -> Self {
        Self::new()
    }
}

/// Dart `jsonEncode(payload)`.
fn og_encoded(payload: &Json) -> String {
    serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn derive_and_xor_match_dart_algorithm() {
        let key: Vec<u8> = (0u8..16).collect();
        let derived4 = Pan115Cipher::derive(&key, 4);
        assert_eq!(derived4.len(), 4);
        // Manual expansion of the Dart formula.
        for i in 0..4 {
            let expected = ((key[i].wrapping_add(SEED[4 * i])) & 255) ^ SEED[4 * (4 - i - 1)];
            assert_eq!(derived4[i], expected);
        }
        let data = b"hello world";
        let xored = Pan115Cipher::xor(data, &derived4);
        assert_eq!(xored.len(), data.len());
        // Re-applying XOR with the same key restores the original bytes.
        assert_eq!(Pan115Cipher::xor(&xored, &derived4), data.to_vec());
    }

    #[test]
    fn encode_matches_independent_reference_vector() {
        // Reference computed with a Python reimplementation of the Dart
        // algorithm using the same deterministic padding sequence
        // (LCG: state = state * 1103515245 + 12345, pad = (state >> 16) % 255 + 1).
        let cipher = Pan115Cipher::with_key(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])
            .unwrap();
        let payload = as_json(&json!({"pickcode": "abc123"}));
        let mut state: u64 = 0x1234_5678;
        let encoded = cipher.encode_with_padding(&payload, || {
            state = state.wrapping_mul(1103515245).wrapping_add(12345);
            (((state >> 16) % 255) + 1) as u8
        }).unwrap();
        assert_eq!(
            encoded,
            "gotiw/7Iv1FCk3igznvWNqawDC3+xg7tJllAaiUSkkWeqLmfyxkCA4Gh4Fap/k96EBLtZ4DPduqiFOKYD7ndi8V0JfcyVe2oYGNjbS2iyRqSZyCra6PTV9w/7hCioX3SI0BurAnuXIKWnZJ8g9IEeDfQ0hFG3HepoHZzhAaCeWw="
        );
    }

    #[test]
    fn decode_rejects_bad_shapes_with_chinese_messages() {
        let cipher = Pan115Cipher::with_key(&[7u8; 16]).unwrap();
        let err = cipher.decode("!!!not-base64!!!").unwrap_err();
        assert_eq!(err.message, "115 下载响应无法解密，请重试");

        let err = cipher.decode("AAAA").unwrap_err();
        assert_eq!(err.message, "115 加密响应长度无效");

        let oversized = "A".repeat(1024 * 1024 + 1);
        let err = cipher.decode(&oversized).unwrap_err();
        assert_eq!(err.message, "115 下载响应过大");

        let zeros = base64::engine::general_purpose::STANDARD.encode(vec![0u8; 128]);
        let err = cipher.decode(&zeros).unwrap_err();
        assert_eq!(err.message, "115 加密响应填充无效");
    }

    #[test]
    fn rejects_invalid_key() {
        let err = Pan115Cipher::with_key(&[0u8; 15]).unwrap_err();
        assert_eq!(err.message, "115 加密参数无效");
    }
}
