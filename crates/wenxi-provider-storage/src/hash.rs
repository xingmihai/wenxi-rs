//! Digest helpers (SHA-1, HMAC-SHA1) and the Weiyun incremental SHA-1 state.
//!
//! `sha1` is not a workspace dependency, so the small implementation below is
//! used for PikPak hashing, Feijipan COS signing and Weiyun checkpoints.

use md5::{Digest as Md5Digest, Md5};
use sha2::Sha256;

use wenxi_core::error::{require, AppResult};
use wenxi_core::json::Json;
use wenxi_core::uploads::{UploadFile, UploadPhase, UploadProgress, UploadProgressCallback};

pub fn md5_hex(data: &[u8]) -> String {
    let mut hasher = Md5::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks(64) {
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
        for (i, word) in w.iter().enumerate() {
            let (f, k) = if i < 20 {
                ((b & c) | ((!b) & d), 0x5a827999u32)
            } else if i < 40 {
                (b ^ c ^ d, 0x6ed9eba1u32)
            } else if i < 60 {
                ((b & c) | (b & d) | (c & d), 0x8f1bbcdcu32)
            } else {
                (b ^ c ^ d, 0xca62c1d6u32)
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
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

pub fn sha1_hex(data: &[u8]) -> String {
    hex::encode(sha1(data))
}

pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let digest = sha1(key);
        key_block[..20].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + data.len());
    let mut outer = Vec::with_capacity(84);
    for byte in key_block.iter() {
        inner.push(byte ^ 0x36);
        outer.push(byte ^ 0x5c);
    }
    inner.extend_from_slice(data);
    let inner_hash = sha1(&inner);
    outer.extend_from_slice(&inner_hash);
    sha1(&outer)
}

/// Port of `lib/data/uploads/weiyun_hash.dart`: incremental SHA-1 that can
/// report an unpadded little-endian checkpoint at MiB boundaries.
pub struct WeiyunHash {
    state: [u32; 5],
    buffer: [u8; 64],
    words: [u32; 80],
    used: usize,
    length: usize,
}

impl Default for WeiyunHash {
    fn default() -> Self {
        Self::new()
    }
}

impl WeiyunHash {
    pub fn new() -> Self {
        Self {
            state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0],
            buffer: [0; 64],
            words: [0; 80],
            used: 0,
            length: 0,
        }
    }

    fn rotate(value: u32, count: u32) -> u32 {
        value.rotate_left(count)
    }

    pub fn add(&mut self, bytes: &[u8]) {
        self.length += bytes.len();
        let mut offset = 0usize;
        while offset < bytes.len() {
            let count = (bytes.len() - offset).min(64 - self.used);
            self.buffer[self.used..self.used + count].copy_from_slice(&bytes[offset..offset + count]);
            offset += count;
            self.used += count;
            if self.used == 64 {
                self.block();
                self.used = 0;
            }
        }
    }

    fn block(&mut self) {
        for i in 0..16 {
            self.words[i] = u32::from_be_bytes([
                self.buffer[i * 4],
                self.buffer[i * 4 + 1],
                self.buffer[i * 4 + 2],
                self.buffer[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            self.words[i] = Self::rotate(
                self.words[i - 3] ^ self.words[i - 8] ^ self.words[i - 14] ^ self.words[i - 16],
                1,
            );
        }
        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];
        let mut e = self.state[4];
        for i in 0..80 {
            let (f, k) = if i < 20 {
                ((b & c) | ((!b) & d), 0x5a827999u32)
            } else if i < 40 {
                (b ^ c ^ d, 0x6ed9eba1u32)
            } else if i < 60 {
                ((b & c) | (b & d) | (c & d), 0x8f1bbcdcu32)
            } else {
                (b ^ c ^ d, 0xca62c1d6u32)
            };
            let temp = Self::rotate(a, 5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(self.words[i]);
            e = d;
            d = c;
            c = Self::rotate(b, 30);
            b = a;
            a = temp;
        }
        let values = [a, b, c, d, e];
        for (index, value) in values.iter().enumerate() {
            self.state[index] = self.state[index].wrapping_add(*value);
        }
    }

    fn hex(&self, little: bool) -> String {
        let mut out = String::with_capacity(40);
        for word in self.state.iter() {
            let bytes = if little { word.to_le_bytes() } else { word.to_be_bytes() };
            for byte in bytes {
                out.push_str(&format!("{byte:02x}"));
            }
        }
        out
    }

    pub fn checkpoint(&self) -> AppResult<String> {
        require(self.used == 0, "微云校验位置必须位于完整数据块边界")?;
        Ok(self.hex(true))
    }

    pub fn finish(&mut self) -> String {
        let length_bits = (self.length as u64) * 8;
        let pad_len = if self.used < 56 { 56 - self.used } else { 120 - self.used } + 8;
        let mut padding = vec![0u8; pad_len];
        padding[0] = 0x80;
        padding[pad_len - 8..].copy_from_slice(&length_bits.to_be_bytes());
        self.add(&padding);
        self.hex(false)
    }

    pub async fn plan(
        source: &UploadFile,
        on_progress: &Option<UploadProgressCallback>,
    ) -> AppResult<Json> {
        const BLOCK: i64 = 1024 * 1024;
        let size = source.size;
        let last = if size == 0 { 0 } else { (size - 1) % BLOCK + 1 };
        let check = if last == 0 { 0 } else { (last - 1) % 128 + 1 };
        let before = size - last;
        let mut state = WeiyunHash::new();
        let mut blocks: Vec<serde_json::Value> = Vec::new();
        async fn read(
            source: &UploadFile,
            state: &mut WeiyunHash,
            start: i64,
            end: i64,
            total: i64,
            on_progress: &Option<UploadProgressCallback>,
        ) -> AppResult<(i64, Vec<u8>)> {
            let mut offset = start;
            let mut out = Vec::new();
            if start < end {
                let mut stream = source.read_range(start, end)?;
                while let Some(chunk) = futures::StreamExt::next(&mut stream).await {
                    let chunk = chunk?;
                    state.add(&chunk);
                    offset += chunk.len() as i64;
                    out.extend_from_slice(&chunk);
                    if let Some(cb) = on_progress {
                        cb(UploadProgress::new(UploadPhase::Preparing, offset, total));
                    }
                }
            }
            Ok((offset, out))
        }
        let mut offset = 0i64;
        while offset < before {
            let (_, _) = read(source, &mut state, offset, offset + BLOCK, size, on_progress).await?;
            let mut item = serde_json::Map::new();
            item.insert("sha".into(), serde_json::Value::String(state.checkpoint()?));
            item.insert("offset".into(), serde_json::Value::Number(offset.into()));
            item.insert("size".into(), serde_json::Value::Number(BLOCK.into()));
            blocks.push(serde_json::Value::Object(item));
            offset += BLOCK;
        }
        let (_, _) = read(source, &mut state, before, size - check, size, on_progress).await?;
        let check_sha = state.checkpoint()?;
        let tail = if check > 0 {
            let mut stream = source.read_range(size - check, size)?;
            let mut tail_bytes = Vec::new();
            while let Some(chunk) = futures::StreamExt::next(&mut stream).await {
                let chunk = chunk?;
                state.add(&chunk);
                tail_bytes.extend_from_slice(&chunk);
            }
            tail_bytes
        } else {
            Vec::new()
        };
        let full = state.finish();
        let mut item = serde_json::Map::new();
        item.insert("sha".into(), serde_json::Value::String(full));
        item.insert("offset".into(), serde_json::Value::Number(before.into()));
        item.insert("size".into(), serde_json::Value::Number(last.into()));
        blocks.push(serde_json::Value::Object(item));
        let mut result = serde_json::Map::new();
        result.insert("block_size".into(), serde_json::Value::Number(BLOCK.into()));
        result.insert("check_sha".into(), serde_json::Value::String(check_sha));
        result.insert(
            "check_data".into(),
            serde_json::Value::String(base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                &tail,
            )),
        );
        result.insert(
            "block_info_list".into(),
            serde_json::Value::Array(blocks),
        );
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_matches_reference_vectors() {
        assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
        assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            sha1_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
    }

    #[test]
    fn hmac_sha1_matches_reference_vectors() {
        // RFC 2202 test case 1.
        assert_eq!(
            hex::encode(hmac_sha1(&[0x0b; 20], b"Hi There")),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
        assert_eq!(
            hex::encode(hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
    }

    #[test]
    fn weiyun_hash_matches_sha1_at_finish() {
        let mut h = WeiyunHash::new();
        h.add(b"abc");
        assert_eq!(h.finish(), "a9993e364706816aba3e25717850c26c9cd0d89d");
    }
}
