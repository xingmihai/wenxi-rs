//! Minimal arbitrary-precision signed integer used by workflow expressions
//! (Dart `BigInt` in `workflow_expression.dart`) and by the offline RSA
//! helpers.  Magnitudes are little-endian base-2^32 limbs; signed bitwise
//! operations use an explicit two's-complement width.

use std::cmp::Ordering;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BigInt {
    neg: bool,
    mag: Vec<u32>,
}

impl Default for BigInt {
    fn default() -> Self {
        Self::zero()
    }
}

impl BigInt {
    pub fn zero() -> Self {
        Self { neg: false, mag: Vec::new() }
    }

    pub fn one() -> Self {
        Self::from_u64(1)
    }

    pub fn from_u64(value: u64) -> Self {
        let mut mag = vec![value as u32, (value >> 32) as u32];
        while mag.last() == Some(&0) {
            mag.pop();
        }
        Self { neg: false, mag }
    }

    pub fn from_i64(value: i64) -> Self {
        if value < 0 {
            let mut out = Self::from_u64(value.unsigned_abs());
            out.neg = true;
            out
        } else {
            Self::from_u64(value as u64)
        }
    }

    fn normalize(&mut self) {
        while self.mag.last() == Some(&0) {
            self.mag.pop();
        }
        if self.mag.is_empty() {
            self.neg = false;
        }
    }

    pub fn is_zero(&self) -> bool {
        self.mag.is_empty()
    }

    pub fn is_negative(&self) -> bool {
        self.neg && !self.mag.is_empty()
    }

    pub fn is_odd(&self) -> bool {
        self.mag.first().map(|l| l & 1 == 1).unwrap_or(false)
    }

    pub fn abs(&self) -> Self {
        Self { neg: false, mag: self.mag.clone() }
    }

    pub fn negated(&self) -> Self {
        if self.is_zero() {
            self.clone()
        } else {
            Self { neg: !self.neg, mag: self.mag.clone() }
        }
    }

    pub fn bit_length(&self) -> usize {
        Self::bit_length_mag(&self.mag)
    }

    fn bit_length_mag(mag: &[u32]) -> usize {
        match mag.last() {
            Some(&top) if top != 0 => {
                (mag.len() - 1) * 32 + (32 - top.leading_zeros() as usize)
            }
            _ => 0,
        }
    }

    fn bit_at(&self, index: usize) -> bool {
        let limb = index / 32;
        self.mag
            .get(limb)
            .map(|value| (value >> (index % 32)) & 1 == 1)
            .unwrap_or(false)
    }

    fn cmp_mag(a: &[u32], b: &[u32]) -> Ordering {
        if a.len() != b.len() {
            return a.len().cmp(&b.len());
        }
        for i in (0..a.len()).rev() {
            if a[i] != b[i] {
                return a[i].cmp(&b[i]);
            }
        }
        Ordering::Equal
    }

    pub fn cmp(&self, other: &Self) -> Ordering {
        match (self.is_negative(), other.is_negative()) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => Self::cmp_mag(&self.mag, &other.mag),
            (true, true) => Self::cmp_mag(&other.mag, &self.mag),
        }
    }

    fn add_mag(a: &[u32], b: &[u32]) -> Vec<u32> {
        let len = a.len().max(b.len());
        let mut out = Vec::with_capacity(len + 1);
        let mut carry = 0u64;
        for i in 0..len {
            let x = *a.get(i).unwrap_or(&0) as u64
                + *b.get(i).unwrap_or(&0) as u64
                + carry;
            out.push(x as u32);
            carry = x >> 32;
        }
        if carry != 0 {
            out.push(carry as u32);
        }
        out
    }

    /// Requires `a >= b`.
    fn sub_mag(a: &[u32], b: &[u32]) -> Vec<u32> {
        let mut out = Vec::with_capacity(a.len());
        let mut borrow = 0i64;
        for i in 0..a.len() {
            let mut diff =
                a[i] as i64 - borrow - *b.get(i).unwrap_or(&0) as i64;
            if diff < 0 {
                diff += 1i64 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out.push(diff as u32);
        }
        while out.last() == Some(&0) {
            out.pop();
        }
        out
    }

    pub fn add(&self, other: &Self) -> Self {
        let mut out = if self.neg == other.neg {
            Self { neg: self.neg, mag: Self::add_mag(&self.mag, &other.mag) }
        } else {
            match Self::cmp_mag(&self.mag, &other.mag) {
                Ordering::Equal => Self::zero(),
                Ordering::Greater => Self {
                    neg: self.neg,
                    mag: Self::sub_mag(&self.mag, &other.mag),
                },
                Ordering::Less => Self {
                    neg: other.neg,
                    mag: Self::sub_mag(&other.mag, &self.mag),
                },
            }
        };
        out.normalize();
        out
    }

    pub fn sub(&self, other: &Self) -> Self {
        self.add(&other.negated())
    }

    fn mul_mag(a: &[u32], b: &[u32]) -> Vec<u32> {
        if a.is_empty() || b.is_empty() {
            return Vec::new();
        }
        let mut out = vec![0u32; a.len() + b.len()];
        for i in 0..a.len() {
            let ai = a[i] as u64;
            let mut carry = 0u64;
            for j in 0..b.len() {
                let index = i + j;
                let cur = out[index] as u64 + ai * b[j] as u64 + carry;
                out[index] = cur as u32;
                carry = cur >> 32;
            }
            let mut index = i + b.len();
            while carry != 0 {
                if index >= out.len() {
                    out.push(0);
                }
                let cur = out[index] as u64 + carry;
                out[index] = cur as u32;
                carry = cur >> 32;
                index += 1;
            }
        }
        while out.last() == Some(&0) {
            out.pop();
        }
        out
    }

    pub fn mul(&self, other: &Self) -> Self {
        let mut out = Self {
            neg: self.neg != other.neg,
            mag: Self::mul_mag(&self.mag, &other.mag),
        };
        out.normalize();
        out
    }

    fn div_rem_mag(a: &[u32], b: &[u32]) -> (Vec<u32>, Vec<u32>) {
        if Self::cmp_mag(a, b) == Ordering::Less {
            return (Vec::new(), a.to_vec());
        }
        let mut quotient = vec![0u32; a.len()];
        let mut remainder: Vec<u32> = Vec::new();
        let bits = Self::bit_length_mag(a);
        for i in (0..bits).rev() {
            // remainder <<= 1
            let mut carry = 0u32;
            for limb in remainder.iter_mut() {
                let next = *limb >> 31;
                *limb = (*limb << 1) | carry;
                carry = next;
            }
            if carry != 0 {
                remainder.push(carry);
            }
            if (a[i / 32] >> (i % 32)) & 1 == 1 {
                let mut add = 1u64;
                for limb in remainder.iter_mut() {
                    let sum = *limb as u64 + add;
                    *limb = sum as u32;
                    add = sum >> 32;
                    if add == 0 {
                        break;
                    }
                }
                if add != 0 {
                    remainder.push(add as u32);
                }
            }
            if Self::cmp_mag(&remainder, b) != Ordering::Less {
                remainder = Self::sub_mag(&remainder, b);
                quotient[i / 32] |= 1u32 << (i % 32);
            }
        }
        while quotient.last() == Some(&0) {
            quotient.pop();
        }
        while remainder.last() == Some(&0) {
            remainder.pop();
        }
        (quotient, remainder)
    }

    /// Dart `~/` (truncating toward zero) and `%` pair.
    pub fn div_rem_trunc(&self, other: &Self) -> Option<(Self, Self)> {
        if other.is_zero() {
            return None;
        }
        let (q_mag, r_mag) = Self::div_rem_mag(&self.mag, &other.mag);
        let mut q = Self { neg: self.neg != other.neg, mag: q_mag };
        q.normalize();
        let mut r = Self { neg: self.neg, mag: r_mag };
        r.normalize();
        Some((q, r))
    }

    /// Euclidean remainder with a positive modulus (Dart `%` with positive RHS).
    pub fn rem_euclid(&self, modulus: &Self) -> Self {
        let m = modulus.abs();
        if m.is_zero() {
            return self.clone();
        }
        let remainder = self
            .div_rem_trunc(&m)
            .map(|(_, r)| r)
            .unwrap_or_else(Self::zero);
        if remainder.is_negative() {
            remainder.add(&m)
        } else {
            remainder
        }
    }

    fn twos(&self, width: usize) -> Vec<u32> {
        let mut out = vec![0u32; width];
        for (i, &limb) in self.mag.iter().enumerate() {
            if i < width {
                out[i] = limb;
            }
        }
        if self.is_negative() {
            for limb in out.iter_mut() {
                *limb = !*limb;
            }
            let mut carry = 1u64;
            for limb in out.iter_mut() {
                let sum = *limb as u64 + carry;
                *limb = sum as u32;
                carry = sum >> 32;
                if carry == 0 {
                    break;
                }
            }
        }
        out
    }

    fn from_twos(mut limbs: Vec<u32>) -> Self {
        let negative = limbs
            .last()
            .map(|limb| limb & 0x8000_0000 != 0)
            .unwrap_or(false);
        if negative {
            for limb in limbs.iter_mut() {
                *limb = !*limb;
            }
            let mut carry = 1u64;
            for limb in limbs.iter_mut() {
                let sum = *limb as u64 + carry;
                *limb = sum as u32;
                carry = sum >> 32;
                if carry == 0 {
                    break;
                }
            }
            let mut out = Self { neg: true, mag: limbs };
            out.normalize();
            out
        } else {
            let mut out = Self { neg: false, mag: limbs };
            out.normalize();
            out
        }
    }

    fn bitwise(&self, other: &Self, op: fn(u32, u32) -> u32) -> Self {
        let width = self.mag.len().max(other.mag.len()) + 1;
        let a = self.twos(width);
        let b = other.twos(width);
        let limbs = a
            .iter()
            .zip(b.iter())
            .map(|(x, y)| op(*x, *y))
            .collect::<Vec<u32>>();
        Self::from_twos(limbs)
    }

    pub fn bit_and(&self, other: &Self) -> Self {
        self.bitwise(other, |a, b| a & b)
    }

    pub fn bit_or(&self, other: &Self) -> Self {
        self.bitwise(other, |a, b| a | b)
    }

    pub fn bit_xor(&self, other: &Self) -> Self {
        self.bitwise(other, |a, b| a ^ b)
    }

    fn shl_mag(a: &[u32], bits: usize) -> Vec<u32> {
        if a.is_empty() {
            return Vec::new();
        }
        let limb_shift = bits / 32;
        let bit_shift = bits % 32;
        let mut out = vec![0u32; limb_shift];
        if bit_shift == 0 {
            out.extend_from_slice(a);
            return out;
        }
        let mut carry = 0u32;
        for &limb in a {
            out.push((limb << bit_shift) | carry);
            carry = limb >> (32 - bit_shift);
        }
        if carry != 0 {
            out.push(carry);
        }
        out
    }

    pub fn shl(&self, bits: usize) -> Self {
        if self.is_zero() {
            return Self::zero();
        }
        Self { neg: self.neg, mag: Self::shl_mag(&self.mag, bits) }
    }

    fn shr_mag(a: &[u32], bits: usize) -> (Vec<u32>, bool) {
        if a.is_empty() {
            return (Vec::new(), false);
        }
        let limb_shift = bits / 32;
        let bit_shift = bits % 32;
        if limb_shift >= a.len() {
            let dropped = a.iter().any(|&limb| limb != 0);
            return (Vec::new(), dropped);
        }
        let mut dropped = false;
        for limb in a.iter().take(limb_shift) {
            if *limb != 0 {
                dropped = true;
            }
        }
        if bit_shift != 0 {
            let mask = (1u32 << bit_shift) - 1;
            if a[limb_shift] & mask != 0 {
                dropped = true;
            }
        }
        let mut out = vec![0u32; a.len() - limb_shift];
        for i in 0..out.len() {
            let src = i + limb_shift;
            let mut value = a[src] >> bit_shift;
            if bit_shift != 0 && src + 1 < a.len() {
                value |= a[src + 1] << (32 - bit_shift);
            }
            out[i] = value;
        }
        while out.last() == Some(&0) {
            out.pop();
        }
        (out, dropped)
    }

    /// Arithmetic right shift (floor division by 2^bits), matching Dart `>>`.
    pub fn shr(&self, bits: usize) -> Self {
        if self.is_zero() {
            return Self::zero();
        }
        let (mag, dropped) = Self::shr_mag(&self.mag, bits);
        if !self.neg {
            let mut out = Self { neg: false, mag };
            out.normalize();
            out
        } else {
            let mut out = Self { neg: true, mag };
            out.normalize();
            if dropped {
                out = out.sub(&Self::from_u64(1));
            }
            out
        }
    }

    pub fn parse(source: &str) -> Option<Self> {
        let mut text = source;
        let mut negative = false;
        if let Some(rest) = text.strip_prefix('-') {
            negative = true;
            text = rest;
        } else if let Some(rest) = text.strip_prefix('+') {
            text = rest;
        }
        let (radix, digits) = if let Some(rest) = text.strip_prefix("0x") {
            (16u32, rest)
        } else if let Some(rest) = text.strip_prefix("0X") {
            (16u32, rest)
        } else {
            (10u32, text)
        };
        if digits.is_empty() {
            return None;
        }
        let mut mag: Vec<u32> = Vec::new();
        for ch in digits.chars() {
            let digit = ch.to_digit(radix)?;
            let mut carry = digit as u64;
            for limb in mag.iter_mut() {
                let cur = *limb as u64 * radix as u64 + carry;
                *limb = cur as u32;
                carry = cur >> 32;
            }
            if carry != 0 {
                mag.push(carry as u32);
            }
        }
        let mut out = Self { neg: negative && !mag.is_empty(), mag };
        out.normalize();
        Some(out)
    }

    pub fn to_radix_string(&self, radix: u32) -> String {
        if self.is_zero() {
            return "0".to_string();
        }
        let mut digits = Vec::new();
        let mut mag = self.mag.clone();
        while !mag.is_empty() {
            let mut rem: u64 = 0;
            for limb in mag.iter_mut().rev() {
                let cur = (rem << 32) | *limb as u64;
                *limb = (cur / radix as u64) as u32;
                rem = cur % radix as u64;
            }
            while mag.last() == Some(&0) {
                mag.pop();
            }
            digits.push(std::char::from_digit(rem as u32, radix).unwrap_or('0'));
        }
        if self.neg {
            digits.push('-');
        }
        digits.iter().rev().collect()
    }

    pub fn to_i64_wrapping(&self) -> i64 {
        let low = self.mag.first().copied().unwrap_or(0) as u64
            | ((self.mag.get(1).copied().unwrap_or(0) as u64) << 32);
        if self.neg {
            low.wrapping_neg() as i64
        } else {
            low as i64
        }
    }

    /// Clamp a signed value to `0..=max` (Dart `.toInt().clamp(0, len)`).
    pub fn to_usize_clamped(&self, max: usize) -> usize {
        if self.is_negative() {
            return 0;
        }
        if self.bit_length() > 63 {
            return max;
        }
        let value = self.to_i64_wrapping() as u64;
        if value > max as u64 {
            max
        } else {
            value as usize
        }
    }

    pub fn from_bytes_be(bytes: &[u8]) -> Self {
        let mut mag = Vec::new();
        let mut end = bytes.len();
        while end > 0 {
            let start = end.saturating_sub(4);
            let mut limb = 0u32;
            for &byte in &bytes[start..end] {
                limb = (limb << 8) | byte as u32;
            }
            mag.push(limb);
            end = start;
        }
        let mut out = Self { neg: false, mag };
        out.normalize();
        out
    }

    pub fn to_bytes_be(&self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for position in 0..len {
            let from_low = len - 1 - position;
            let limb = self.mag.get(from_low / 4).copied().unwrap_or(0);
            out[position] = (limb >> (8 * (from_low % 4))) as u8;
        }
        out
    }

    /// Modular exponentiation (`self^exponent mod modulus`), exponent >= 0.
    pub fn pow_mod(&self, exponent: &Self, modulus: &Self) -> Self {
        if modulus.is_zero() {
            return Self::zero();
        }
        let modulus = modulus.abs();
        if modulus == Self::one() {
            return Self::zero();
        }
        let base = self.rem_euclid(&modulus);
        let mut result = Self::one();
        let exp = exponent.abs();
        for index in (0..exp.bit_length()).rev() {
            result = result.mul(&result).rem_euclid(&modulus);
            if exp.bit_at(index) {
                result = result.mul(&base).rem_euclid(&modulus);
            }
        }
        result
    }
}

impl std::fmt::Display for BigInt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_radix_string(10))
    }
}

#[cfg(test)]
mod tests {
    use super::BigInt;

    fn parse(s: &str) -> BigInt {
        BigInt::parse(s).unwrap()
    }

    #[test]
    fn arithmetic_matches_dart_expectations() {
        assert_eq!(
            parse("18446744073709551615")
                .mul(&parse("18446744073709551615"))
                .to_string(),
            "340282366920938463426481119284349108225"
        );
        // Division truncates toward zero, modulo is Euclidean.
        assert_eq!(parse("-7").div_rem_trunc(&parse("2")).unwrap().0.to_string(), "-3");
        assert_eq!(parse("-7").rem_euclid(&parse("3")).to_string(), "2");
        assert_eq!(parse("-7").shr(1).to_string(), "-4");
        assert_eq!(
            parse("-1").bit_and(&parse("0xffffffffffffffff")).to_radix_string(16),
            "ffffffffffffffff"
        );
        assert_eq!(
            parse("0xcbf29ce484222325")
                .add(&parse("0x100000001b3"))
                .to_radix_string(16),
            "cbf29de4842224d8"
        );
    }

    #[test]
    fn radix_parsing_and_bounds() {
        assert_eq!(parse("0xff").to_string(), "255");
        assert_eq!(parse("-0x10").to_string(), "-16");
        assert_eq!(parse("255").to_radix_string(16), "ff");
        assert_eq!(parse("-5").to_radix_string(16), "-5");
        let big = BigInt::one().shl(512);
        assert_eq!(big.bit_length(), 513);
        assert_eq!(BigInt::one().shl(511).bit_length(), 512);
    }
}
