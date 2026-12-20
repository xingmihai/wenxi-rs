//! Port of `lib/core/natural_name.dart`.
//!
//! Case-insensitive names whose numeric segments compare by value; Chinese text
//! compares by untoned pinyin.

use std::cmp::Ordering;

use fancy_regex::Regex;
use pinyin::ToPinyin;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NaturalName {
    parts: Vec<(String, Option<u128>)>,
}

impl NaturalName {
    pub fn new(name: &str) -> Self {
        Self { parts: split(name) }
    }
}

impl Ord for NaturalName {
    fn cmp(&self, other: &Self) -> Ordering {
        for i in 0..self.parts.len().min(other.parts.len()) {
            let (text_a, num_a) = &self.parts[i];
            let (text_b, num_b) = &other.parts[i];
            let result = match (num_a, num_b) {
                (Some(a), Some(b)) => a.cmp(b),
                _ => text_a.cmp(text_b),
            };
            if result != Ordering::Equal {
                return result;
            }
        }
        self.parts.len().cmp(&other.parts.len())
    }
}

impl PartialOrd for NaturalName {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn split(name: &str) -> Vec<(String, Option<u128>)> {
    let lowered = name.to_lowercase();
    let numbered = Regex::new(r"第\s*([零〇一二两三四五六七八九十百千]+)\s*([集话章期部季])").unwrap();
    let replaced = numbered
        .replace_all(&lowered, |caps: &fancy_regex::Captures| {
            format!(
                "第{}{}",
                chinese_number(&caps[1]),
                &caps[2]
            )
        })
        .to_string();
    let normalized = pinyin_key(&replaced);
    let parts = Regex::new(r"\d+|\D+").unwrap();
    parts
        .find_iter(&normalized)
        .filter_map(|m| m.ok())
        .map(|m| {
            let text = m.as_str().to_string();
            let num = text.parse::<u128>().ok();
            (text, num)
        })
        .collect()
}

fn pinyin_key(name: &str) -> String {
    if !name.chars().any(|c| ('\u{3400}'..='\u{9fff}').contains(&c)) {
        return name.to_string();
    }
    let mut out = String::with_capacity(name.len());
    for (pinyin, ch) in name.to_pinyin().zip(name.chars()) {
        match pinyin {
            Some(p) => out.push_str(p.plain()),
            None => out.push(ch),
        }
    }
    out
}

fn chinese_number(value: &str) -> u64 {
    fn digit(c: char) -> Option<u64> {
        Some(match c {
            '零' | '〇' => 0,
            '一' => 1,
            '二' | '两' => 2,
            '三' => 3,
            '四' => 4,
            '五' => 5,
            '六' => 6,
            '七' => 7,
            '八' => 8,
            '九' => 9,
            _ => return None,
        })
    }
    fn unit(c: char) -> Option<u64> {
        Some(match c {
            '十' => 10,
            '百' => 100,
            '千' => 1000,
            _ => return None,
        })
    }
    let mut total = 0u64;
    let mut current = 0u64;
    for ch in value.chars() {
        if let Some(u) = unit(ch) {
            total += (if current == 0 { 1 } else { current }) * u;
            current = 0;
        } else {
            current = current * 10 + digit(ch).unwrap_or(0);
        }
    }
    total + current
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_segments_compare_by_value() {
        assert!(NaturalName::new("file2") < NaturalName::new("file10"));
        assert_eq!(NaturalName::new("A.txt"), NaturalName::new("a.TXT"));
    }

    #[test]
    fn chinese_episode_numbers() {
        assert!(NaturalName::new("第2集") < NaturalName::new("第10集"));
    }
}
