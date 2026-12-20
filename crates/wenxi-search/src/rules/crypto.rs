//! Self-contained digest, MAC, AES-CBC, RC4 and RSA helpers used by the
//! parser-rule workflow/codecs.  `wenxi-search` intentionally keeps its
//! dependency list small, so these primitives live inside the `rules` module
//! instead of adding new workspace dependencies.

use std::cmp::Ordering;

use base64::Engine;
use rand::RngCore;

use super::bigint::BigInt;

fn rotl32(value: u32, shift: u32) -> u32 {
    value.rotate_left(shift)
}

fn rotr32(value: u32, shift: u32) -> u32 {
    value.rotate_right(shift)
}

fn rotr64(value: u64, shift: u32) -> u64 {
    value.rotate_right(shift)
}

pub fn random_bytes(length: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; length];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    bytes
}

pub fn random_hex(length: usize) -> String {
    hex::encode(random_bytes(length))
}

// ---------------------------------------------------------------- MD5 ----

const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a,
    0xa8304613, 0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
    0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340,
    0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8,
    0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
    0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92,
    0xffeff47d, 0x85845dd1, 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
    0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

const MD5_S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5,
    9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11,
    16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10,
    15, 21,
];

pub fn md5(data: &[u8]) -> Vec<u8> {
    let mut message = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_le_bytes());
    let mut state: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    for block in message.chunks_exact(64) {
        let mut words = [0u32; 16];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            words[i] = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);
        for i in 0..64 {
            let (f, g) = if i < 16 {
                ((b & c) | (!b & d), i)
            } else if i < 32 {
                ((d & b) | (!d & c), (5 * i + 1) % 16)
            } else if i < 48 {
                (b ^ c ^ d, (3 * i + 5) % 16)
            } else {
                (c ^ (b | !d), (7 * i) % 16)
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a
                .wrapping_add(f)
                .wrapping_add(MD5_K[i])
                .wrapping_add(words[g]);
            b = b.wrapping_add(rotl32(sum, MD5_S[i]));
            a = temp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }
    let mut out = Vec::with_capacity(16);
    for word in state {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out
}

// --------------------------------------------------------------- SHA-1 ----

pub fn sha1(data: &[u8]) -> Vec<u8> {
    let mut message = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    let mut h: [u32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
    for block in message.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..80 {
            w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, word) in w.iter().enumerate() {
            let (f, k) = if i < 20 {
                ((b & c) | (!b & d), 0x5a827999u32)
            } else if i < 40 {
                (b ^ c ^ d, 0x6ed9eba1)
            } else if i < 60 {
                ((b & c) | (b & d) | (c & d), 0x8f1bbcdc)
            } else {
                (b ^ c ^ d, 0xca62c1d6)
            };
            let temp = rotl32(a, 5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = rotl32(b, 30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = Vec::with_capacity(20);
    for word in h {
        out.extend_from_slice(&word.to_be_bytes());
    }
    out
}

// --------------------------------------------------------- SHA-224/256 ----

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
    0x1f83d9ab, 0x5be0cd19,
];

const SHA224_IV: [u32; 8] = [
    0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511,
    0x64f98fa7, 0xbefa4fa4,
];

fn sha256_with_iv(data: &[u8], iv: [u32; 8]) -> [u32; 8] {
    let mut message = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    let mut h = iv;
    for block in message.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            let s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
            let ch = (e & f) ^ (!e & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    h
}

pub fn sha256(data: &[u8]) -> Vec<u8> {
    let h = sha256_with_iv(data, SHA256_IV);
    let mut out = Vec::with_capacity(32);
    for word in h {
        out.extend_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha224(data: &[u8]) -> Vec<u8> {
    let h = sha256_with_iv(data, SHA224_IV);
    let mut out = Vec::with_capacity(28);
    for word in h.iter().take(7) {
        out.extend_from_slice(&word.to_be_bytes());
    }
    out
}

// --------------------------------------------------------- SHA-384/512 ----

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

const SHA512_IV: [u64; 8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
];

const SHA384_IV: [u64; 8] = [
    0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
    0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
];

fn sha512_with_iv(data: &[u8], iv: [u64; 8]) -> [u64; 8] {
    let mut message = data.to_vec();
    let bit_len = (data.len() as u128).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 128 != 112 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    let mut h = iv;
    for block in message.chunks_exact(128) {
        let mut w = [0u64; 80];
        for (i, chunk) in block.chunks_exact(8).enumerate() {
            w[i] = u64::from_be_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5],
                chunk[6], chunk[7],
            ]);
        }
        for i in 16..80 {
            let s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
            let s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..80 {
            let s1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
            let ch = (e & f) ^ (!e & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    h
}

pub fn sha512(data: &[u8]) -> Vec<u8> {
    let h = sha512_with_iv(data, SHA512_IV);
    let mut out = Vec::with_capacity(64);
    for word in h {
        out.extend_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha384(data: &[u8]) -> Vec<u8> {
    let h = sha512_with_iv(data, SHA384_IV);
    let mut out = Vec::with_capacity(48);
    for word in h.iter().take(6) {
        out.extend_from_slice(&word.to_be_bytes());
    }
    out
}

/// Dart `digest(name)`; returns `None` for unsupported algorithms.
pub fn digest(name: &str, data: &[u8]) -> Option<Vec<u8>> {
    match name {
        "md5" => Some(md5(data)),
        "sha1" => Some(sha1(data)),
        "sha224" => Some(sha224(data)),
        "sha256" => Some(sha256(data)),
        "sha384" => Some(sha384(data)),
        "sha512" => Some(sha512(data)),
        _ => None,
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256(data))
}

pub fn sha256_hex_str(text: &str) -> String {
    sha256_hex(text.as_bytes())
}

fn digest_block_and_fn(name: &str) -> Option<(usize, fn(&[u8]) -> Vec<u8>)> {
    match name {
        "md5" => Some((64, md5 as fn(&[u8]) -> Vec<u8>)),
        "sha1" => Some((64, sha1)),
        "sha224" => Some((64, sha224)),
        "sha256" => Some((64, sha256)),
        "sha384" => Some((128, sha384)),
        "sha512" => Some((128, sha512)),
        _ => None,
    }
}

pub fn hmac(name: &str, key: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let (block, digest_fn) = digest_block_and_fn(name)?;
    let mut padded_key = if key.len() > block {
        digest_fn(key)
    } else {
        key.to_vec()
    };
    padded_key.resize(block, 0);
    let mut inner = Vec::with_capacity(block + data.len());
    inner.extend(padded_key.iter().map(|byte| byte ^ 0x36));
    inner.extend_from_slice(data);
    let inner_hash = digest_fn(&inner);
    let mut outer = Vec::with_capacity(block + inner_hash.len());
    outer.extend(padded_key.iter().map(|byte| byte ^ 0x5c));
    outer.extend_from_slice(&inner_hash);
    Some(digest_fn(&outer))
}

pub fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    length: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(length);
    let mut block_index: u32 = 1;
    while out.len() < length {
        let mut message = salt.to_vec();
        message.extend_from_slice(&block_index.to_be_bytes());
        let mut u = hmac("sha256", password, &message).unwrap_or_default();
        let mut t = u.clone();
        for _ in 1..iterations {
            u = hmac("sha256", password, &u).unwrap_or_default();
            for i in 0..t.len() {
                t[i] ^= u[i];
            }
        }
        out.extend_from_slice(&t);
        block_index = block_index.wrapping_add(1);
    }
    out.truncate(length);
    out
}

// ----------------------------------------------------------------- AES ----

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe,
    0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4,
    0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7,
    0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3,
    0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75, 0x09,
    0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3,
    0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe,
    0x39, 0x4a, 0x4c, 0x58, 0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85,
    0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92,
    0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c,
    0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19,
    0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14,
    0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2,
    0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5,
    0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08, 0xba, 0x78, 0x25,
    0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86,
    0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e,
    0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf, 0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42,
    0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

fn aes_inv_sbox() -> [u8; 256] {
    let mut out = [0u8; 256];
    for (i, &value) in AES_SBOX.iter().enumerate() {
        out[value as usize] = i as u8;
    }
    out
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            product ^= a;
        }
        let high = a & 0x80;
        a <<= 1;
        if high != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    product
}

struct AesKey {
    round_keys: Vec<[u8; 16]>,
    rounds: usize,
}

fn aes_expand_key(key: &[u8]) -> Option<AesKey> {
    let nk = match key.len() {
        16 => 4,
        24 => 6,
        32 => 8,
        _ => return None,
    };
    let rounds = nk + 6;
    let total_words = 4 * (rounds + 1);
    let mut w = vec![[0u8; 4]; total_words];
    for i in 0..nk {
        w[i] = [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]];
    }
    const RCON: [u8; 11] = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];
    for i in nk..total_words {
        let mut temp = w[i - 1];
        if i % nk == 0 {
            temp = [
                AES_SBOX[temp[1] as usize],
                AES_SBOX[temp[2] as usize],
                AES_SBOX[temp[3] as usize],
                AES_SBOX[temp[0] as usize],
            ];
            temp[0] ^= RCON[i / nk];
        } else if nk > 6 && i % nk == 4 {
            temp = [
                AES_SBOX[temp[0] as usize],
                AES_SBOX[temp[1] as usize],
                AES_SBOX[temp[2] as usize],
                AES_SBOX[temp[3] as usize],
            ];
        }
        for j in 0..4 {
            w[i][j] = w[i - nk][j] ^ temp[j];
        }
    }
    let mut round_keys = Vec::with_capacity(rounds + 1);
    for round in 0..=rounds {
        let mut block = [0u8; 16];
        for column in 0..4 {
            block[column * 4..column * 4 + 4]
                .copy_from_slice(&w[round * 4 + column]);
        }
        round_keys.push(block);
    }
    Some(AesKey { round_keys, rounds })
}

fn add_round_key(state: &mut [u8; 16], key: &[u8; 16]) {
    for i in 0..16 {
        state[i] ^= key[i];
    }
}

fn shift_rows(state: &mut [u8; 16]) {
    let copy = *state;
    for row in 0..4 {
        for column in 0..4 {
            state[row + 4 * column] = copy[row + 4 * ((column + row) % 4)];
        }
    }
}

fn inv_shift_rows(state: &mut [u8; 16]) {
    let copy = *state;
    for row in 0..4 {
        for column in 0..4 {
            state[row + 4 * column] = copy[row + 4 * ((column + 4 - row) % 4)];
        }
    }
}

fn mix_columns(state: &mut [u8; 16]) {
    for column in 0..4 {
        let base = 4 * column;
        let (a0, a1, a2, a3) = (state[base], state[base + 1], state[base + 2], state[base + 3]);
        state[base] = gf_mul(a0, 2) ^ gf_mul(a1, 3) ^ a2 ^ a3;
        state[base + 1] = a0 ^ gf_mul(a1, 2) ^ gf_mul(a2, 3) ^ a3;
        state[base + 2] = a0 ^ a1 ^ gf_mul(a2, 2) ^ gf_mul(a3, 3);
        state[base + 3] = gf_mul(a0, 3) ^ a1 ^ a2 ^ gf_mul(a3, 2);
    }
}

fn inv_mix_columns(state: &mut [u8; 16]) {
    for column in 0..4 {
        let base = 4 * column;
        let (a0, a1, a2, a3) = (state[base], state[base + 1], state[base + 2], state[base + 3]);
        state[base] = gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9);
        state[base + 1] = gf_mul(a0, 9) ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13);
        state[base + 2] = gf_mul(a0, 13) ^ gf_mul(a1, 9) ^ gf_mul(a2, 14) ^ gf_mul(a3, 11);
        state[base + 3] = gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9) ^ gf_mul(a3, 14);
    }
}

fn aes_encrypt_block(block: &[u8; 16], key: &AesKey) -> [u8; 16] {
    let mut state = *block;
    add_round_key(&mut state, &key.round_keys[0]);
    for round in 1..=key.rounds {
        for byte in state.iter_mut() {
            *byte = AES_SBOX[*byte as usize];
        }
        shift_rows(&mut state);
        if round != key.rounds {
            mix_columns(&mut state);
        }
        add_round_key(&mut state, &key.round_keys[round]);
    }
    state
}

fn aes_decrypt_block(block: &[u8; 16], key: &AesKey) -> [u8; 16] {
    let inv = aes_inv_sbox();
    let mut state = *block;
    add_round_key(&mut state, &key.round_keys[key.rounds]);
    for round in (0..key.rounds).rev() {
        inv_shift_rows(&mut state);
        for byte in state.iter_mut() {
            *byte = inv[*byte as usize];
        }
        add_round_key(&mut state, &key.round_keys[round]);
        if round != 0 {
            inv_mix_columns(&mut state);
        }
    }
    state
}

pub fn aes_cbc_encrypt(data: &[u8], key: &[u8], iv: &[u8]) -> Option<Vec<u8>> {
    let aes_key = aes_expand_key(key)?;
    if iv.len() != 16 {
        return None;
    }
    let pad = 16 - (data.len() % 16);
    let mut padded = data.to_vec();
    padded.extend(std::iter::repeat(pad as u8).take(pad));
    let mut previous = [0u8; 16];
    previous.copy_from_slice(iv);
    let mut out = Vec::with_capacity(padded.len());
    for chunk in padded.chunks_exact(16) {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = chunk[i] ^ previous[i];
        }
        let encrypted = aes_encrypt_block(&block, &aes_key);
        out.extend_from_slice(&encrypted);
        previous = encrypted;
    }
    Some(out)
}

pub fn aes_cbc_decrypt(data: &[u8], key: &[u8], iv: &[u8]) -> Option<Vec<u8>> {
    let aes_key = aes_expand_key(key)?;
    if iv.len() != 16 || data.is_empty() || data.len() % 16 != 0 {
        return None;
    }
    let mut previous = [0u8; 16];
    previous.copy_from_slice(iv);
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks_exact(16) {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        let decrypted = aes_decrypt_block(&block, &aes_key);
        for i in 0..16 {
            out.push(decrypted[i] ^ previous[i]);
        }
        previous = block;
    }
    let pad = *out.last()? as usize;
    if pad < 1 || pad > 16 || pad > out.len() {
        return None;
    }
    if !out[out.len() - pad..].iter().all(|&byte| byte as usize == pad) {
        return None;
    }
    out.truncate(out.len() - pad);
    Some(out)
}

pub fn aes_cbc(encrypt: bool, data: &[u8], key: &[u8], iv: &[u8]) -> Option<Vec<u8>> {
    if encrypt {
        aes_cbc_encrypt(data, key, iv)
    } else {
        aes_cbc_decrypt(data, key, iv)
    }
}

// ----------------------------------------------------------------- RC4 ----

pub fn rc4(data: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    if key.is_empty() {
        return None;
    }
    let mut state: [u8; 256] = [0; 256];
    for (i, slot) in state.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let mut j: usize = 0;
    for i in 0..256 {
        j = (j + state[i] as usize + key[i % key.len()] as usize) & 255;
        state.swap(i, j);
    }
    let mut i: usize = 0;
    j = 0;
    let mut out = Vec::with_capacity(data.len());
    for byte in data {
        i = (i + 1) & 255;
        j = (j + state[i] as usize) & 255;
        state.swap(i, j);
        let index = (state[i] as usize + state[j] as usize) & 255;
        out.push(byte ^ state[index]);
    }
    Some(out)
}

// ----------------------------------------------------------------- RSA ----

#[derive(Debug, Clone)]
pub struct RsaPublicKey {
    pub n: BigInt,
    pub e: BigInt,
}

fn parse_tlv<'a>(input: &'a [u8], position: &mut usize) -> Option<(u8, &'a [u8])> {
    if *position >= input.len() {
        return None;
    }
    let tag = input[*position];
    *position += 1;
    if *position >= input.len() {
        return None;
    }
    let first = input[*position];
    *position += 1;
    let length = if first & 0x80 == 0 {
        first as usize
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || *position + count > input.len() {
            return None;
        }
        let mut value = 0usize;
        for _ in 0..count {
            value = value.checked_mul(256)?.checked_add(input[*position] as usize)?;
            *position += 1;
        }
        value
    };
    if *position + length > input.len() {
        return None;
    }
    let content = &input[*position..*position + length];
    *position += length;
    Some((tag, content))
}

/// Parse a PEM encoded RSA public key (SubjectPublicKeyInfo or PKCS#1).
pub fn parse_rsa_public_key_pem(pem: &str) -> Option<RsaPublicKey> {
    let cleaned: String = pem
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            !(trimmed.starts_with("-----BEGIN") || trimmed.starts_with("-----END"))
        })
        .flat_map(|line| line.chars())
        .filter(|ch| !ch.is_whitespace())
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(cleaned.as_bytes())
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(cleaned.as_bytes()))
        .ok()?;
    let mut position = 0usize;
    let (tag, sequence) = parse_tlv(&der, &mut position)?;
    if tag != 0x30 {
        return None;
    }
    let mut inner = 0usize;
    let (first_tag, _first_content) = parse_tlv(sequence, &mut inner)?;
    let pkcs1: &[u8] = if first_tag == 0x30 {
        let (second_tag, second_content) = parse_tlv(sequence, &mut inner)?;
        if second_tag != 0x03 || inner != sequence.len() {
            return None;
        }
        if second_content.is_empty() || second_content[0] != 0 {
            return None;
        }
        let mut nested = 0usize;
        let (nested_tag, nested_content) = parse_tlv(&second_content[1..], &mut nested)?;
        if nested_tag != 0x30 || nested != second_content.len() - 1 {
            return None;
        }
        nested_content
    } else if first_tag == 0x02 {
        sequence
    } else {
        return None;
    };
    let mut pos = 0usize;
    let (n_tag, n_bytes) = parse_tlv(pkcs1, &mut pos)?;
    let (e_tag, e_bytes) = parse_tlv(pkcs1, &mut pos)?;
    if n_tag != 0x02 || e_tag != 0x02 || pos != pkcs1.len() {
        return None;
    }
    let n = BigInt::from_bytes_be(n_bytes);
    let e = BigInt::from_bytes_be(e_bytes);
    if !n.is_odd()
        || n.bit_length() < 1024
        || n.bit_length() > 4096
        || e.cmp(&BigInt::from_u64(3)) == Ordering::Less
        || !e.is_odd()
        || e.bit_length() > 32
    {
        return None;
    }
    Some(RsaPublicKey { n, e })
}

fn mgf1_sha1(seed: &[u8], length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length);
    let mut counter: u32 = 0;
    while out.len() < length {
        let mut input = seed.to_vec();
        input.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&sha1(&input));
        counter = counter.wrapping_add(1);
    }
    out.truncate(length);
    out
}

/// RSAES-OAEP encryption with SHA-1/MGF1-SHA-1 (the `kdown_download` codec).
pub fn rsa_oaep_sha1_encrypt(key: &RsaPublicKey, message: &[u8]) -> Option<Vec<u8>> {
    let k = (key.n.bit_length() + 7) / 8;
    if k < 2 * 20 + 2 || message.len() > k - 2 * 20 - 2 {
        return None;
    }
    let l_hash = sha1(b"");
    let db_len = k - 20 - 1;
    let mut db = Vec::with_capacity(db_len);
    db.extend_from_slice(&l_hash);
    db.extend(std::iter::repeat(0u8).take(db_len - l_hash.len() - 1 - message.len()));
    db.push(0x01);
    db.extend_from_slice(message);
    let seed = random_bytes(20);
    let db_mask = mgf1_sha1(&seed, db_len);
    let masked_db: Vec<u8> = db.iter().zip(db_mask.iter()).map(|(a, b)| a ^ b).collect();
    let seed_mask = mgf1_sha1(&masked_db, 20);
    let masked_seed: Vec<u8> = seed.iter().zip(seed_mask.iter()).map(|(a, b)| a ^ b).collect();
    let mut em = Vec::with_capacity(k);
    em.push(0x00);
    em.extend_from_slice(&masked_seed);
    em.extend_from_slice(&masked_db);
    let m = BigInt::from_bytes_be(&em);
    let c = m.pow_mod(&key.e, &key.n);
    Some(c.to_bytes_be(k))
}

/// RSASSA-PKCS1-v1_5 verification with SHA-256 (bundle signatures).
pub fn rsa_verify_sha256_pkcs1v15(key: &RsaPublicKey, message: &[u8], signature: &[u8]) -> bool {
    let k = (key.n.bit_length() + 7) / 8;
    if signature.len() != k {
        return false;
    }
    let s = BigInt::from_bytes_be(signature);
    if s.cmp(&key.n) != Ordering::Less {
        return false;
    }
    let m = s.pow_mod(&key.e, &key.n);
    let em = m.to_bytes_be(k);
    const PREFIX: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
        0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
    ];
    let digest = sha256(message);
    if k < 2 + 8 + 1 + PREFIX.len() + digest.len() {
        return false;
    }
    let ps_len = k - 3 - PREFIX.len() - digest.len();
    let mut expected = vec![0u8; k];
    expected[0] = 0x00;
    expected[1] = 0x01;
    for byte in expected.iter_mut().skip(2).take(ps_len) {
        *byte = 0xff;
    }
    expected[2 + ps_len] = 0x00;
    expected[3 + ps_len..3 + ps_len + PREFIX.len()].copy_from_slice(&PREFIX);
    expected[3 + ps_len + PREFIX.len()..].copy_from_slice(&digest);
    expected == em
}

/// RSAES-PKCS1-v1_5 encryption (workflow `rsaEncrypt`).  Mirrors
/// `wenxi_core::login_crypto::LoginRsa` but works on our parsed key.
pub fn rsa_pkcs1v15_encrypt(key: &RsaPublicKey, message: &[u8]) -> Option<Vec<u8>> {
    let k = (key.n.bit_length() + 7) / 8;
    if message.len() > k.saturating_sub(11) {
        return None;
    }
    let ps_len = k - message.len() - 3;
    let mut em = Vec::with_capacity(k);
    em.push(0x00);
    em.push(0x02);
    for _ in 0..ps_len {
        let mut byte = 0u8;
        while byte == 0 {
            byte = random_bytes(1)[0];
        }
        em.push(byte);
    }
    em.push(0x00);
    em.extend_from_slice(message);
    let m = BigInt::from_bytes_be(&em);
    let c = m.pow_mod(&key.e, &key.n);
    Some(c.to_bytes_be(k))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_of(value: &[u8]) -> String {
        hex::encode(value)
    }

    #[test]
    fn digests_match_known_vectors() {
        assert_eq!(hex_of(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(hex_of(&sha1(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(
            hex_of(&sha224(b"abc")),
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
        assert_eq!(
            hex_of(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_of(&sha384(b"abc")),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            hex_of(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn hmac_and_pbkdf2_vectors() {
        assert_eq!(
            hex_of(&hmac("sha256", b"Jefe", b"what do ya want for nothing?").unwrap()),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex_of(&hmac("sha256", &[0x0bu8; 20], b"Hi There").unwrap()),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex_of(&pbkdf2_hmac_sha256(b"password", b"salt", 1, 32)),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
    }

    #[test]
    fn aes_cbc_nist_vector_and_roundtrip() {
        let key = hex::decode("2b7e151628aed2a6abf7158809cf4f3c").unwrap();
        let iv = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let plain = hex::decode("6bc1bee22e409f96e93d7e117393172a").unwrap();
        let cipher = aes_cbc_encrypt(&plain, &key, &iv).unwrap();
        assert_eq!(
            hex_of(&cipher[..16]),
            "7649abac8119b246cee98e9b12e9197d"
        );
        assert_eq!(aes_cbc_decrypt(&cipher, &key, &iv).unwrap(), plain);
        // Unicode roundtrip with a 16-byte key.
        let key = b"1234567890123456";
        let iv = b"0123456789012345";
        let cipher = aes_cbc_encrypt("中文😀".as_bytes(), key, iv).unwrap();
        assert_eq!(
            String::from_utf8(aes_cbc_decrypt(&cipher, key, iv).unwrap()).unwrap(),
            "中文😀"
        );
        assert!(aes_cbc_decrypt(&cipher[..15], key, iv).is_none());
    }

    #[test]
    fn rc4_vector() {
        assert_eq!(
            hex_of(&rc4(b"Plaintext", b"Key").unwrap()).to_uppercase(),
            "BBF316E8D940AF0AD3"
        );
    }
}
