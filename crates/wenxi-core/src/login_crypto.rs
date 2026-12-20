//! Port of `lib/core/login_crypto.dart`.
//!
//! The providers' login protocols use RSAES-PKCS1-v1_5 (JSEncrypt).

use base64::Engine;
use rsa::traits::PublicKeyParts;
use rsa::{BigUint, Pkcs1v15Encrypt, RsaPublicKey};

use crate::error::{AppError, AppResult};

pub struct LoginRsa {
    key: RsaPublicKey,
}

fn is_odd(value: &BigUint) -> bool {
    value
        .to_bytes_be()
        .last()
        .map(|byte| byte & 1 == 1)
        .unwrap_or(false)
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

fn parse_pkcs1(sequence: &[u8]) -> Option<(BigUint, BigUint)> {
    let mut position = 0usize;
    let (modulus_tag, modulus) = parse_tlv(sequence, &mut position)?;
    if modulus_tag != 0x02 {
        return None;
    }
    let (exponent_tag, exponent) = parse_tlv(sequence, &mut position)?;
    if exponent_tag != 0x02 || position != sequence.len() {
        return None;
    }
    Some((
        BigUint::from_bytes_be(modulus),
        BigUint::from_bytes_be(exponent),
    ))
}

fn parse_public_key(value: &str) -> Option<RsaPublicKey> {
    if value.len() > 8192 {
        return None;
    }
    let header = regex::Regex::new(
        r"-----BEGIN (?:RSA )?PUBLIC KEY-----|-----END (?:RSA )?PUBLIC KEY-----|\s",
    )
    .ok()?;
    let cleaned = header.replace_all(value, "");
    let der = base64::engine::general_purpose::STANDARD
        .decode(cleaned.as_bytes())
        .or_else(|_| {
            base64::engine::general_purpose::STANDARD_NO_PAD.decode(cleaned.as_bytes())
        })
        .ok()?;

    let mut position = 0usize;
    let (tag, sequence) = parse_tlv(&der, &mut position)?;
    if tag != 0x30 {
        return None;
    }

    let mut inner = 0usize;
    let (first_tag, _first_content) = parse_tlv(sequence, &mut inner)?;
    let pkcs1_sequence: &[u8] = if first_tag == 0x30 {
        let (second_tag, second_content) = parse_tlv(sequence, &mut inner)?;
        if second_tag != 0x03 || inner != sequence.len() {
            return None;
        }
        if second_content.is_empty() || second_content[0] != 0 {
            return None;
        }
        let mut nested_position = 0usize;
        let (nested_tag, nested_content) =
            parse_tlv(&second_content[1..], &mut nested_position)?;
        if nested_tag != 0x30 || nested_position != second_content.len() - 1 {
            return None;
        }
        nested_content
    } else if first_tag == 0x02 {
        sequence
    } else {
        return None;
    };

    let (modulus, exponent) = parse_pkcs1(pkcs1_sequence)?;
    if !is_odd(&modulus)
        || modulus.bits() < 1024
        || modulus.bits() > 4096
        || exponent < BigUint::from(3u8)
        || !is_odd(&exponent)
        || exponent.bits() > 32
    {
        return None;
    }
    RsaPublicKey::new(modulus, exponent).ok()
}

impl LoginRsa {
    pub fn new(public_key: &str) -> AppResult<Self> {
        let key = parse_public_key(public_key)
            .ok_or_else(|| AppError::new("无法读取官方登录加密公钥，请稍后重试"))?;
        Ok(Self { key })
    }

    pub fn encrypt(&self, value: &str) -> AppResult<String> {
        let plain = value.as_bytes().to_vec();
        let encrypted = self.encrypt_bytes(plain)?;
        Ok(base64::engine::general_purpose::STANDARD.encode(encrypted))
    }

    /// The current Tianyi login bundle returns raw hexadecimal RSA output.
    /// Its JS encoder handles UTF-16 code units individually (CESU-8), including
    /// surrogate pairs in passwords. Captcha's separate RSA protocol uses Base64.
    pub fn encrypt_tianyi(&self, value: &str) -> AppResult<String> {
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
        let encrypted = self.encrypt_bytes(bytes)?;
        let mut text = hex::encode(encrypted);
        while text.starts_with("00") {
            text.drain(..2);
        }
        Ok(text)
    }

    fn encrypt_bytes(&self, mut plain: Vec<u8>) -> AppResult<Vec<u8>> {
        let key_size = (self.key.n().bits() + 7) / 8;
        let max_size = key_size.saturating_sub(11);
        if plain.len() > max_size {
            plain.fill(0);
            return Err(AppError::new("账号或密码过长"));
        }
        let mut rng = rand::rngs::OsRng;
        let result = self
            .key
            .encrypt(&mut rng, Pkcs1v15Encrypt, &plain)
            .map_err(|_| AppError::new("登录加密失败"));
        plain.fill(0);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::LoginRsa;

    const PUBLIC_KEY: &str = r#"-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCxJrkiaQ02o6RGQbmrUWjIpuLZ
7+iXVUL6jPKEd0ogw3zR/7xdCS4Y/bYLse5swa/jXDZG4XB/5wiGib5/8s0IQjxZ
j7Iyw5PqJ3E8C9520Dll2cZTMrjQLJ9ILi5XKXizBEMKP4fTOfRW1VGZG1Tx0UPJ
SCrEvEpBgenstdMJuQIDAQAB
-----END PUBLIC KEY-----"#;

    #[test]
    fn parses_and_encrypts() {
        let key = LoginRsa::new(PUBLIC_KEY).unwrap();
        let encrypted = key.encrypt("hello").unwrap();
        assert_eq!(
            base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &encrypted)
                .unwrap()
                .len(),
            128
        );
        let hex_text = key.encrypt_tianyi("密码😀").unwrap();
        assert_eq!(hex_text.len(), 256);
        assert!(!hex_text.starts_with("00"));
    }

    #[test]
    fn rejects_invalid_key_and_long_plaintext() {
        let error = LoginRsa::new("not a key").err().unwrap();
        assert_eq!(error.message, "无法读取官方登录加密公钥，请稍后重试");
        let key = LoginRsa::new(PUBLIC_KEY).unwrap();
        let error = key.encrypt(&"a".repeat(200)).err().unwrap();
        assert_eq!(error.message, "账号或密码过长");
    }
}
