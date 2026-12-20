//! Port of `lib/data/providers/aliyun_signature.dart`.
//!
//! The web device protocol uses a compact, recoverable secp256k1 signature:
//! deterministic ECDSA (RFC 6979, HMAC-SHA256), low-S normalization and a
//! recovery id byte. PointyCastle in Dart is not available here, so the curve
//! arithmetic is implemented with `rsa::BigUint` (already a dependency).

use hmac::{Hmac, Mac};
use rand::RngCore;
use regex::Regex;
use rsa::BigUint;
use sha2::{Digest, Sha256};

use wenxi_core::error::{require, AppError, AppResult};

type HmacSha256 = Hmac<Sha256>;

pub const APP_ID: &str = "5dde4e1bdf9e4966b387ba58f4b3fdc3";

const P_HEX: &str = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F";
const N_HEX: &str = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141";
const GX_HEX: &str = "79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798";
const GY_HEX: &str = "483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8";

fn from_hex(value: &str) -> BigUint {
    BigUint::parse_bytes(value.as_bytes(), 16).unwrap_or_else(|| BigUint::from(0u32))
}

fn field_p() -> BigUint {
    from_hex(P_HEX)
}

fn curve_n() -> BigUint {
    from_hex(N_HEX)
}

fn generator() -> Point {
    Point {
        x: from_hex(GX_HEX),
        y: from_hex(GY_HEX),
        infinity: false,
    }
}

fn sub_mod(a: &BigUint, b: &BigUint, m: &BigUint) -> BigUint {
    if a >= b {
        (a - b) % m
    } else {
        let diff = (b - a) % m;
        if diff == BigUint::from(0u32) {
            BigUint::from(0u32)
        } else {
            m - diff
        }
    }
}

fn inv_mod(a: &BigUint, m: &BigUint) -> BigUint {
    // Both the field prime and the curve order are prime, so Fermat's little
    // theorem gives the modular inverse.
    a.modpow(&(m - BigUint::from(2u32)), m)
}

#[derive(Clone, Debug)]
struct Point {
    x: BigUint,
    y: BigUint,
    infinity: bool,
}

impl Point {
    fn infinity() -> Self {
        Self {
            x: BigUint::from(0u32),
            y: BigUint::from(0u32),
            infinity: true,
        }
    }

    fn double(&self) -> Self {
        let p = field_p();
        if self.infinity || self.y == BigUint::from(0u32) {
            return Self::infinity();
        }
        let num = (&self.x * &self.x * BigUint::from(3u32)) % &p;
        let den = (&self.y * BigUint::from(2u32)) % &p;
        let lambda = (&num * inv_mod(&den, &p)) % &p;
        let x3 = sub_mod(
            &sub_mod(&(&lambda * &lambda % &p), &self.x, &p),
            &self.x,
            &p,
        );
        let y3 = sub_mod(
            &(&lambda * sub_mod(&self.x, &x3, &p) % &p),
            &self.y,
            &p,
        );
        Self {
            x: x3,
            y: y3,
            infinity: false,
        }
    }

    fn add(&self, other: &Self) -> Self {
        let p = field_p();
        if self.infinity {
            return other.clone();
        }
        if other.infinity {
            return self.clone();
        }
        if self.x == other.x {
            if (&self.y + &other.y) % &p == BigUint::from(0u32) {
                return Self::infinity();
            }
            return self.double();
        }
        let dx = sub_mod(&other.x, &self.x, &p);
        let dy = sub_mod(&other.y, &self.y, &p);
        let lambda = (&dy * inv_mod(&dx, &p)) % &p;
        let x3 = sub_mod(
            &sub_mod(&(&lambda * &lambda % &p), &self.x, &p),
            &other.x,
            &p,
        );
        let y3 = sub_mod(
            &(&lambda * sub_mod(&self.x, &x3, &p) % &p),
            &self.y,
            &p,
        );
        Self {
            x: x3,
            y: y3,
            infinity: false,
        }
    }

    fn multiply(&self, scalar: &BigUint) -> Self {
        let one = BigUint::from(1u32);
        let mut result = Self::infinity();
        let mut current = self.clone();
        let bits = scalar.bits();
        for bit in 0..bits {
            if (&((scalar >> bit) & &one)) == &one {
                result = result.add(&current);
            }
            current = current.double();
        }
        result
    }

    fn uncompressed_hex(&self) -> String {
        format!(
            "04{}{}",
            pad_hex(&self.x, 32),
            pad_hex(&self.y, 32)
        )
    }
}

fn pad_hex(value: &BigUint, length: usize) -> String {
    let bytes = value.to_bytes_be();
    let mut out = vec![0u8; length.saturating_sub(bytes.len())];
    out.extend_from_slice(&bytes);
    hex::encode(out)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

/// RFC 6979 deterministic nonce (HMAC-SHA256), matching PointyCastle's
/// `HMacDSAKCalculator`.
fn deterministic_k(private: &BigUint, digest: &[u8]) -> BigUint {
    let n = curve_n();
    let x = private.to_bytes_be();
    let mut x_bytes = vec![0u8; 32usize.saturating_sub(x.len())];
    x_bytes.extend_from_slice(&x);

    let hash_int = BigUint::from_bytes_be(digest);
    let z = if hash_int >= n {
        &hash_int - &n
    } else {
        hash_int
    };
    let z_bytes_raw = z.to_bytes_be();
    let mut z_bytes = vec![0u8; 32usize.saturating_sub(z_bytes_raw.len())];
    z_bytes.extend_from_slice(&z_bytes_raw);

    let mut v = [0x01u8; 32];
    let mut k = [0x00u8; 32];

    let mut data = Vec::with_capacity(97);
    data.extend_from_slice(&v);
    data.push(0x00);
    data.extend_from_slice(&x_bytes);
    data.extend_from_slice(&z_bytes);
    k = hmac_sha256(&k, &data);
    v = hmac_sha256(&k, &v);

    let mut data = Vec::with_capacity(97);
    data.extend_from_slice(&v);
    data.push(0x01);
    data.extend_from_slice(&x_bytes);
    data.extend_from_slice(&z_bytes);
    k = hmac_sha256(&k, &data);
    v = hmac_sha256(&k, &v);

    loop {
        v = hmac_sha256(&k, &v);
        let candidate = BigUint::from_bytes_be(&v);
        if candidate > BigUint::from(0u32) && candidate < n {
            return candidate;
        }
        let mut data = Vec::with_capacity(33);
        data.extend_from_slice(&v);
        data.push(0x00);
        k = hmac_sha256(&k, &data);
        v = hmac_sha256(&k, &v);
    }
}

pub struct AliyunSignature;

impl AliyunSignature {
    /// Dart `AliyunSignature.privateKey()`.
    pub fn private_key() -> String {
        let n = curve_n();
        let mut rng = rand::rngs::OsRng;
        loop {
            let mut bytes = [0u8; 32];
            rng.fill_bytes(&mut bytes);
            let number = BigUint::from_bytes_be(&bytes);
            if number > BigUint::from(0u32) && number < n {
                return hex::encode(bytes);
            }
        }
    }

    /// Dart `AliyunSignature.sign`; returns `(signature, publicKey)`.
    pub fn sign(
        private_key: &str,
        device_id: &str,
        user_id: &str,
        nonce: u64,
    ) -> AppResult<(String, String)> {
        let re = Regex::new(r"^[a-fA-F0-9]{64}$").unwrap();
        require(
            re.is_match(private_key),
            "阿里设备密钥格式无效，请重新登录",
        )?;
        let private = from_hex(private_key);
        let n = curve_n();
        require(
            private > BigUint::from(0u32) && private < n,
            "阿里设备密钥无效，请重新登录",
        )?;

        let mut hasher = Sha256::new();
        hasher.update(format!("{APP_ID}:{device_id}:{user_id}:{nonce}").as_bytes());
        let digest = hasher.finalize();
        let digest_bytes = digest.as_slice();

        let k = deterministic_k(&private, digest_bytes);
        let point = generator().multiply(&k);
        require(!point.infinity, "阿里设备密钥签名失败，请重新登录")?;
        let r = &point.x % &n;
        let e_raw = BigUint::from_bytes_be(digest_bytes);
        let e = if e_raw >= n { &e_raw - &n } else { e_raw.clone() };
        let s_raw = (inv_mod(&k, &n) * ((e + (&private * &r) % &n) % &n)) % &n;
        require(
            r != BigUint::from(0u32) && s_raw != BigUint::from(0u32),
            "阿里设备密钥签名失败，请重新登录",
        )?;
        let half_n = &n >> 1usize;
        let s = if s_raw > half_n { &n - &s_raw } else { s_raw };

        let public = generator().multiply(&private);
        let inverse = inv_mod(&s, &n);
        let hash = e_raw; // reduced modulo n by the multiplication below
        let recovery_point = generator()
            .multiply(&((&hash * &inverse) % &n))
            .add(&public.multiply(&((&r * &inverse) % &n)));
        let odd_y = (&recovery_point.y & BigUint::from(1u32)) == BigUint::from(1u32);
        let x_ge_n = recovery_point.x >= n;
        let recovery = (if odd_y { 1u8 } else { 0u8 }) | (if x_ge_n { 2u8 } else { 0u8 });

        let signature = format!(
            "{}{}{:02x}",
            pad_hex(&r, 32),
            pad_hex(&s, 32),
            recovery
        );
        Ok((signature, public.uncompressed_hex()))
    }
}

/// Error helper retained for parity with Dart's AppException type.
pub fn signature_error(message: impl Into<String>) -> AppError {
    AppError::new(message)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_ONE: &str = "0000000000000000000000000000000000000000000000000000000000000001";
    const KEY_TWO: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn signature_matches_reference_vector_one() {
        let (signature, public_key) = AliyunSignature::sign(KEY_ONE, "dev-1", "user-1", 0).unwrap();
        assert_eq!(
            signature,
            "76ff5375a2aacb71a1c5415741169b3db76d86d0d07a7ab752fe808fc34fc224528159017adfb3cdf74c49b2eb88e711823de3ccfb4f41240f4b91f9d42c83db00"
        );
        assert_eq!(
            public_key,
            "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
        );
        // Low-S normalization.
        let n = curve_n();
        let s = from_hex(&signature[64..128]);
        assert!(s <= (&n >> 1usize));
    }

    #[test]
    fn signature_matches_reference_vector_two() {
        let (signature, public_key) =
            AliyunSignature::sign(KEY_TWO, "deviceXYZ", "userABC", 42).unwrap();
        assert_eq!(
            signature,
            "73d1bc5e537535c0a3228ad41f1eb91c8f1f05816d8c4695dd686a562e69766e238911b6a491a37039eddc15c50f2a01668ec2d3397ba14b09de3a077e3b32c101"
        );
        assert_eq!(
            public_key,
            "044646ae5047316b4230d0086c8acec687f00b1cd9d1dc634f6cb358ac0a9a8ffffe77b4dd0a4bfb95851f3b7355c781dd60f8418fc8a65d14907aff47c903a559"
        );
    }

    #[test]
    fn signature_recovery_point_matches_public_key() {
        let (signature, public_key) = AliyunSignature::sign(KEY_TWO, "dev", "user", 7).unwrap();
        let n = curve_n();
        let r = from_hex(&signature[0..64]);
        let s = from_hex(&signature[64..128]);
        let digest = Sha256::digest(format!("{APP_ID}:dev:user:7").as_bytes());
        let hash = BigUint::from_bytes_be(&digest);
        let inverse = inv_mod(&s, &n);
        let public = generator().multiply(&from_hex(KEY_TWO));
        let point = generator()
            .multiply(&((&hash * &inverse) % &n))
            .add(&public.multiply(&((&r * &inverse) % &n)));
        assert_eq!(&point.x % &n, r);
        let _ = public_key;
        let recovery = u8::from_str_radix(&signature[128..130], 16).unwrap();
        let expected = (if (&point.y & BigUint::from(1u32)) == BigUint::from(1u32) {
            1
        } else {
            0
        }) | (if point.x >= n { 2 } else { 0 });
        assert_eq!(recovery, expected);
    }

    #[test]
    fn rejects_invalid_private_keys() {
        let error = AliyunSignature::sign("not-hex", "d", "u", 0).unwrap_err();
        assert_eq!(error.message, "阿里设备密钥格式无效，请重新登录");
        let zero = "0".repeat(64);
        let error = AliyunSignature::sign(&zero, "d", "u", 0).unwrap_err();
        assert_eq!(error.message, "阿里设备密钥无效，请重新登录");
        let high = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        let error = AliyunSignature::sign(high, "d", "u", 0).unwrap_err();
        assert_eq!(error.message, "阿里设备密钥无效，请重新登录");
    }

    #[test]
    fn private_key_is_valid_hex() {
        let key = AliyunSignature::private_key();
        assert_eq!(key.len(), 64);
        assert!(key.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        let number = from_hex(&key);
        assert!(number > BigUint::from(0u32) && number < curve_n());
        assert_ne!(key, AliyunSignature::private_key());
    }
}
