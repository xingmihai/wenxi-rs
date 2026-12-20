//! Port of `lib/playback/playlist_order.dart` and `recent_playback.dart`.

use serde_json::{json, Value};

use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::natural_name::NaturalName;
use wenxi_core::playback_domain::PlaybackPlaylistOrder;

pub fn playlist_order_label(order: PlaybackPlaylistOrder) -> &'static str {
    match order {
        PlaybackPlaylistOrder::Source => "文件顺序",
        PlaybackPlaylistOrder::Ascending => "集数正序",
        PlaybackPlaylistOrder::Descending => "集数倒序",
    }
}

/// Order entry indices by source order or natural name order.
pub fn ordered_playback_indices(names: &[String], order: PlaybackPlaylistOrder) -> Vec<usize> {
    let mut result: Vec<usize> = (0..names.len()).collect();
    if order == PlaybackPlaylistOrder::Source {
        return result;
    }
    let natural: Vec<NaturalName> = names.iter().map(|n| NaturalName::new(n)).collect();
    result.sort_by(|a, b| {
        let compared = natural[*a].cmp(&natural[*b]);
        if compared == std::cmp::Ordering::Equal {
            a.cmp(b)
        } else if order == PlaybackPlaylistOrder::Ascending {
            compared
        } else {
            compared.reverse()
        }
    });
    result
}

#[derive(Debug, Clone, PartialEq)]
pub struct RecentPlayback {
    pub key: String,
    pub name: String,
    pub position_ms: i64,
    pub duration_ms: i64,
    pub updated_at: i64,
}

impl RecentPlayback {
    pub fn to_json(&self) -> Json {
        as_json(&json!({
            "key": self.key,
            "name": self.name,
            "positionMs": self.position_ms,
            "durationMs": self.duration_ms,
            "updatedAt": self.updated_at,
        }))
    }

    pub fn from_json(value: &Json) -> Self {
        Self {
            key: value.str("key"),
            name: value.str("name"),
            position_ms: value.integer("positionMs"),
            duration_ms: value.integer("durationMs"),
            updated_at: value.integer("updatedAt"),
        }
    }
}

/// Keep the most recently played entries, one record per key, newest first.
pub fn merge_recent(entries: Vec<RecentPlayback>, limit: usize) -> Vec<RecentPlayback> {
    let mut out: Vec<RecentPlayback> = Vec::new();
    for entry in entries {
        if let Some(index) = out.iter().position(|e| e.key == entry.key) {
            if out[index].updated_at < entry.updated_at {
                out[index] = entry;
            }
        } else {
            out.push(entry);
        }
    }
    out.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
    out.truncate(limit);
    out
}

/// Parse a JSON array of recent entries, ignoring invalid values.
pub fn parse_recent(value: Option<&Value>) -> Vec<RecentPlayback> {
    value
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|v| {
                    let object = v.as_object()?;
                    let json = as_json(v);
                    let _ = object;
                    Some(RecentPlayback::from_json(&json))
                })
                .filter(|entry| !entry.key.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorts_episodes_naturally() {
        let names = vec!["第10集".to_string(), "第2集".to_string(), "第1集".to_string()];
        let asc = ordered_playback_indices(&names, PlaybackPlaylistOrder::Ascending);
        assert_eq!(asc, vec![2, 1, 0]);
        let desc = ordered_playback_indices(&names, PlaybackPlaylistOrder::Descending);
        assert_eq!(desc, vec![0, 1, 2]);
    }

    #[test]
    fn merges_recent_by_key() {
        let entries = vec![
            RecentPlayback { key: "a".into(), name: "a".into(), position_ms: 1, duration_ms: 2, updated_at: 1 },
            RecentPlayback { key: "a".into(), name: "a".into(), position_ms: 2, duration_ms: 2, updated_at: 2 },
            RecentPlayback { key: "b".into(), name: "b".into(), position_ms: 1, duration_ms: 2, updated_at: 3 },
        ];
        let merged = merge_recent(entries, 10);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].key, "b");
        assert_eq!(merged[1].position_ms, 2);
    }
}
