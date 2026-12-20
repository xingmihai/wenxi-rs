//! Port of `lib/domain/cloud_file_time.dart`.

use chrono::{
    DateTime, Datelike, Duration, Local, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Timelike,
};
use regex::Regex;
use std::sync::OnceLock;

const MAX_MICROS: i64 = 253_402_214_400_000_000;

fn re(pattern: &'static str) -> Regex {
    Regex::new(pattern).unwrap()
}

fn local_from_parts(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<DateTime<Local>> {
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let date = NaiveDate::from_ymd_opt(year, month, day)?;
    let time = NaiveTime::from_hms_opt(hour, minute, second)?;
    let naive = NaiveDateTime::new(date, time);
    Local.from_local_datetime(&naive).earliest()
}

fn fractional_units(digits: &str, precision: usize) -> i64 {
    let mut padded = digits.to_string();
    if padded.len() < precision {
        padded.push_str(&"0".repeat(precision - padded.len()));
    }
    padded[..precision].parse::<i64>().unwrap_or(0)
}

/// Providers return local dates, ISO dates, compact dates, or Unix timestamps.
pub fn cloud_file_date(value: &str) -> Option<DateTime<Local>> {
    let raw = value.trim();
    if raw.is_empty() || raw.len() > 64 {
        return None;
    }
    if let Some(caps) = re(r"^(\d{4})(\d{2})(\d{2})(?:(\d{2})(\d{2})(\d{2}))?$").captures(raw) {
        let year: i32 = caps[1].parse().ok()?;
        if (1970..=9999).contains(&year) {
            let month: u32 = caps[2].parse().ok()?;
            let day: u32 = caps[3].parse().ok()?;
            let hour: u32 = caps.get(4).map(|m| m.as_str().parse().unwrap_or(0)).unwrap_or(0);
            let minute: u32 = caps.get(5).map(|m| m.as_str().parse().unwrap_or(0)).unwrap_or(0);
            let second: u32 = caps.get(6).map(|m| m.as_str().parse().unwrap_or(0)).unwrap_or(0);
            return local_from_parts(year, month, day, hour, minute, second);
        }
    }
    if let Some(caps) = re(r"^(-?\d+)(?:\.(\d+))?$").captures(raw) {
        if raw.starts_with('-') {
            return None;
        }
        let whole: i128 = caps[1].parse().ok()?;
        let scale: i128 = if whole < 100_000_000_000 {
            1_000_000
        } else if whole >= 100_000_000_000_000 {
            1
        } else {
            1000
        };
        if whole > MAX_MICROS as i128 / scale {
            return None;
        }
        let fraction = if scale == 1 {
            0i128
        } else {
            fractional_units(
                caps.get(2).map(|m| m.as_str()).unwrap_or(""),
                if scale == 1_000_000 { 6 } else { 3 },
            ) as i128
        };
        let microseconds = whole * scale + fraction;
        if microseconds <= 0 || microseconds > MAX_MICROS as i128 {
            return None;
        }
        return Local.timestamp_micros(microseconds as i64).single();
    }
    let normalized = raw.replace('/', "-");
    let caps = re(
        r"(?i)^(\d{4})-(\d{1,2})-(\d{1,2})(?:[ T](\d{1,2}):(\d{2})(?::(\d{2})(?:\.(\d+))?)?)?(Z|[+-]\d{2}:?\d{2})?$",
    )
    .captures(&normalized)?;
    let year: i32 = caps[1].parse().ok()?;
    let month: u32 = caps[2].parse().ok()?;
    let day: u32 = caps[3].parse().ok()?;
    let hour: u32 = caps.get(4).map(|m| m.as_str().parse().unwrap_or(0)).unwrap_or(0);
    let minute: u32 = caps.get(5).map(|m| m.as_str().parse().unwrap_or(0)).unwrap_or(0);
    let second: u32 = caps.get(6).map(|m| m.as_str().parse().unwrap_or(0)).unwrap_or(0);
    let local = local_from_parts(year, month, day, hour, minute, second)?;
    let fraction = caps.get(7).map(|m| m.as_str()).unwrap_or("");
    let zone = caps.get(8).map(|m| m.as_str());
    let Some(zone) = zone else {
        return Some(local + Duration::microseconds(fractional_units(fraction, 6)));
    };
    let zone_upper = zone.to_uppercase();
    if zone_upper != "Z" {
        let digits = zone_upper[1..].replace(':', "");
        if digits.len() != 4 {
            return None;
        }
        let hh: u32 = digits[..2].parse().ok()?;
        let mm: u32 = digits[2..].parse().ok()?;
        if hh > 23 || mm > 59 {
            return None;
        }
    }
    let date = format!("{year:04}-{month:02}-{day:02}");
    let frac = if fraction.is_empty() {
        String::new()
    } else {
        format!(".{}", &fraction[..fraction.len().min(9)])
    };
    let zone = if zone_upper == "Z" {
        "Z".to_string()
    } else {
        let digits = zone_upper[1..].replace(':', "");
        format!("{}{}:{}", &zone_upper[..1], &digits[..2], &digits[2..])
    };
    let iso = format!(
        "{date}T{:02}:{:02}:{:02}{frac}{zone}",
        hour, minute, second
    );
    DateTime::parse_from_rfc3339(&iso)
        .ok()
        .map(|d| d.with_timezone(&Local))
}

fn days_in_month(year: i32, month: u32) -> u32 {
    let next = if month == 12 {
        NaiveDate::from_ymd_opt(year + 1, 1, 1)
    } else {
        NaiveDate::from_ymd_opt(year, month + 1, 1)
    };
    match next {
        Some(d) => (d - Duration::days(1)).day(),
        None => 30,
    }
}

fn local_midnight(date: NaiveDate) -> Option<DateTime<Local>> {
    let naive = NaiveDateTime::new(date, NaiveTime::from_hms_opt(0, 0, 0)?);
    Local.from_local_datetime(&naive).earliest()
}

/// Relative labels provide an approximate sort key; keep their original text
/// for display. Use the time the listing was loaded for a stable reference.
pub fn cloud_file_sort_date(value: &str, reference: &DateTime<Local>) -> Option<DateTime<Local>> {
    if let Some(absolute) = cloud_file_date(value) {
        return Some(absolute);
    }
    let raw = value.trim();
    if raw.is_empty() || raw.len() > 64 {
        return None;
    }
    let caps = re(
        r"^(刚刚|今天|昨天|前天|(\d+)\s*(秒|分钟|小时|天|周|个月|月|年)前)(?:\s*(\d{1,2}):(\d{2}))?$",
    )
    .captures(raw)?;
    let local = reference.with_timezone(&Local);
    let epoch = Local.with_ymd_and_hms(1970, 1, 1, 0, 0, 0).single()?;
    let amount: i64 = caps.get(2).map(|m| m.as_str().parse().unwrap_or(0)).unwrap_or(0);
    let unit = caps.get(3).map(|m| m.as_str());
    let mut date: DateTime<Local>;
    match unit {
        None => {
            let base = NaiveDate::from_ymd_opt(local.year(), local.month(), local.day())?;
            let target = match &caps[1] {
                "昨天" => base - Duration::days(1),
                "前天" => base - Duration::days(2),
                _ => base,
            };
            date = local_midnight(target)?;
        }
        Some("秒") | Some("分钟") | Some("小时") => {
            let seconds = match unit {
                Some("小时") => 3600,
                Some("分钟") => 60,
                _ => 1,
            };
            if amount > local.signed_duration_since(epoch).num_seconds() / seconds {
                return None;
            }
            date = local - Duration::seconds(amount * seconds);
        }
        Some("天") | Some("周") => {
            let days = if unit == Some("周") { 7 } else { 1 };
            if amount > (local.year() as i64 - 1969) * 366 / days {
                return None;
            }
            let base = NaiveDate::from_ymd_opt(local.year(), local.month(), local.day())?;
            let target = base - Duration::days(amount * days);
            date = local_midnight(target)?;
        }
        _ => {
            let months = if unit == Some("年") { 12 } else { 1 };
            let available = (local.year() as i64 - 1970) * 12 + local.month() as i64 - 1;
            if amount > available / months {
                return None;
            }
            let target = local.year() as i64 * 12 + local.month() as i64 - 1 - amount * months;
            let year = (target / 12) as i32;
            let month = (target % 12 + 1) as u32;
            let last_day = days_in_month(year, month);
            let day = local.day().min(last_day);
            let base = NaiveDate::from_ymd_opt(year, month, day)?;
            date = local_midnight(base)?;
        }
    }
    if let Some(hour) = caps.get(4) {
        let hour: u32 = hour.as_str().parse().ok()?;
        let minute: u32 = caps.get(5)?.as_str().parse().ok()?;
        let with_time = local_from_parts(date.year(), date.month(), date.day(), hour, minute, 0)?;
        date = with_time;
    }
    if date < epoch {
        return None;
    }
    Some(date)
}

fn two(value: u32) -> String {
    format!("{value:02}")
}

fn format_date(date: &DateTime<Local>) -> String {
    format!("{:04}-{}-{}", date.year(), two(date.month()), two(date.day()))
}

pub fn format_cloud_file_time(value: &str) -> String {
    let raw = value.trim();
    if let Some(date) = cloud_file_date(raw) {
        if re(r"^\d{4}[-/]\d{1,2}[-/]\d{1,2}$|^\d{8}$").is_match(raw) {
            return format_date(&date);
        }
        return format!(
            "{} {}:{}",
            format_date(&date),
            two(date.hour()),
            two(date.minute())
        );
    }
    if re(r"^(?:刚刚|今天|昨天|前天|\d+\s*(?:秒|分钟|小时|天|周|个月|月|年)前)(?:\s*\d{1,2}:\d{2})?$")
        .is_match(raw)
    {
        raw.to_string()
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_compact_and_iso_dates() {
        assert!(cloud_file_date("20240102").is_some());
        assert!(cloud_file_date("2024-01-02 03:04:05").is_some());
        assert!(cloud_file_date("1700000000").is_some());
        assert!(cloud_file_date("not a date").is_none());
    }

    #[test]
    fn formats_compact_dates() {
        assert_eq!(format_cloud_file_time("20240102"), "2024-01-02");
        assert_eq!(format_cloud_file_time("昨天"), "昨天");
    }
}
