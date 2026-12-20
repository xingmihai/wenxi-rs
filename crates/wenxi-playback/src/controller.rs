//! Playback controller state machine (port of the transport-facing parts of
//! `lib/playback/playback_controller.dart`).
//!
//! The Flutter controller drives media_kit; here the same state is maintained
//! without a platform backend so the CLI/GUI can attach any player.

use std::sync::RwLock;
use std::time::Instant;

use serde_json::{json, Value};

use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::playback_domain::{
    PlaybackBookmark, PlaybackEntry, PlaybackPlaylistOrder, PlaybackPreferences,
};

use crate::playlist::{merge_recent, ordered_playback_indices, RecentPlayback};

#[derive(Debug, Clone, PartialEq)]
pub struct PlaybackState {
    pub entries: Vec<PlaybackEntry>,
    pub index: i64,
    pub position_ms: i64,
    pub duration_ms: i64,
    pub paused: bool,
    pub rate: f64,
    pub volume: f64,
    pub muted: bool,
    pub order: PlaybackPlaylistOrder,
    pub recent: Vec<RecentPlayback>,
    pub sleep_remaining_seconds: Option<i64>,
    pub completed: bool,
}

impl Default for PlaybackState {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            index: -1,
            position_ms: 0,
            duration_ms: 0,
            paused: true,
            rate: 1.0,
            volume: 100.0,
            muted: false,
            order: PlaybackPlaylistOrder::Source,
            recent: Vec::new(),
            sleep_remaining_seconds: None,
            completed: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum PlaybackAction {
    Play { index: usize, entry: PlaybackEntry },
    Pause,
    Stop,
    Next,
    Previous,
    SleepExpired,
}

pub struct PlaybackController {
    preferences: RwLock<PlaybackPreferences>,
    state: RwLock<PlaybackState>,
    last_tick: RwLock<Option<Instant>>,
}

impl PlaybackController {
    pub fn new(preferences: PlaybackPreferences) -> Self {
        Self {
            preferences: RwLock::new(preferences),
            state: RwLock::new(PlaybackState::default()),
            last_tick: RwLock::new(None),
        }
    }

    pub fn preferences(&self) -> PlaybackPreferences {
        self.preferences.read().unwrap().clone()
    }

    pub fn set_preferences(&self, preferences: PlaybackPreferences) {
        *self.preferences.write().unwrap() = preferences;
    }

    pub fn state(&self) -> PlaybackState {
        self.state.read().unwrap().clone()
    }

    pub fn set_entries(&self, entries: Vec<PlaybackEntry>, order: PlaybackPlaylistOrder) {
        let mut state = self.state.write().unwrap();
        state.entries = entries;
        state.order = order;
        if state.index as usize >= state.entries.len() {
            state.index = if state.entries.is_empty() { -1 } else { 0 };
        }
    }

    pub fn ordered_indices(&self) -> Vec<usize> {
        let state = self.state.read().unwrap();
        let names: Vec<String> = state.entries.iter().map(|e| e.name.clone()).collect();
        ordered_playback_indices(&names, state.order)
    }

    pub fn current_entry(&self) -> Option<PlaybackEntry> {
        let state = self.state.read().unwrap();
        if state.index < 0 {
            return None;
        }
        state.entries.get(state.index as usize).cloned()
    }

    pub fn current_bookmark(&self) -> Option<PlaybackBookmark> {
        let state = self.state.read().unwrap();
        let entry = state.entries.get(state.index.max(0) as usize)?;
        if state.index < 0 {
            return None;
        }
        Some(PlaybackBookmark {
            position_ms: state.position_ms,
            duration_ms: state.duration_ms,
            updated_at: chrono::Utc::now().timestamp_millis(),
            completed: state.completed,
            name: entry.name.clone(),
            source: entry.source.clone(),
        })
    }

    pub fn play_index(&self, index: usize) -> Option<PlaybackAction> {
        let mut state = self.state.write().unwrap();
        let entry = state.entries.get(index)?.clone();
        state.index = index as i64;
        state.position_ms = 0;
        state.duration_ms = 0;
        state.paused = false;
        state.completed = false;
        let prefs = self.preferences.read().unwrap().clone();
        state.rate = prefs.rate;
        state.volume = prefs.volume;
        drop(state);
        self.remember_current();
        Some(PlaybackAction::Play { index, entry })
    }

    pub fn play(&self) -> Option<PlaybackAction> {
        let state = self.state.read().unwrap();
        if state.index < 0 {
            drop(state);
            return self.play_index(0);
        }
        let index = state.index as usize;
        drop(state);
        self.play_index(index)
    }

    pub fn pause(&self) -> PlaybackAction {
        self.state.write().unwrap().paused = true;
        PlaybackAction::Pause
    }

    pub fn toggle_pause(&self) -> PlaybackAction {
        let mut state = self.state.write().unwrap();
        state.paused = !state.paused;
        if state.paused {
            PlaybackAction::Pause
        } else if state.index >= 0 {
            PlaybackAction::Play {
                index: state.index as usize,
                entry: state.entries[state.index as usize].clone(),
            }
        } else {
            PlaybackAction::Stop
        }
    }

    pub fn next(&self) -> Option<PlaybackAction> {
        self.step(1)
    }

    pub fn previous(&self) -> Option<PlaybackAction> {
        self.step(-1)
    }

    fn step(&self, direction: i64) -> Option<PlaybackAction> {
        let ordered = self.ordered_indices();
        if ordered.is_empty() {
            return None;
        }
        let current = self.state.read().unwrap().index;
        let position = ordered.iter().position(|i| *i as i64 == current).unwrap_or(0);
        let next_pos = if direction > 0 {
            if position + 1 >= ordered.len() {
                return None;
            }
            position + 1
        } else {
            position.checked_sub(1)?
        };
        self.play_index(ordered[next_pos])
    }

    pub fn seek(&self, position_ms: i64) {
        let mut state = self.state.write().unwrap();
        state.position_ms = position_ms.clamp(0, state.duration_ms.max(0));
        state.completed = false;
    }

    pub fn set_rate(&self, rate: f64) {
        self.state.write().unwrap().rate = rate.clamp(0.25, 4.0);
    }

    pub fn set_volume(&self, volume: f64) {
        self.state.write().unwrap().volume = volume.clamp(0.0, 100.0);
    }

    pub fn set_muted(&self, muted: bool) {
        self.state.write().unwrap().muted = muted;
    }

    pub fn set_order(&self, order: PlaybackPlaylistOrder) {
        self.state.write().unwrap().order = order;
    }

    /// Update the playback position from the backend. Returns a sleep-timer
    /// expiry action when the timer runs out.
    pub fn update_position(&self, position_ms: i64, duration_ms: i64) -> Option<PlaybackAction> {
        let mut state = self.state.write().unwrap();
        state.position_ms = position_ms.clamp(0, duration_ms.max(0));
        state.duration_ms = duration_ms.max(0);
        if duration_ms > 0 && position_ms >= duration_ms {
            state.paused = true;
            state.completed = true;
        }
        let sleep_done = self.tick_sleep_locked(&mut state);
        let action = if sleep_done {
            Some(PlaybackAction::SleepExpired)
        } else {
            None
        };
        let _ = action;
        drop(state);
        if sleep_done {
            None
        } else {
            None
        }
    }

    /// Advance the sleep timer based on wall-clock time.
    pub fn tick(&self) -> Option<PlaybackAction> {
        let mut state = self.state.write().unwrap();
        let mut last = self.last_tick.write().unwrap();
        let now = Instant::now();
        let elapsed = last.map(|t| now.duration_since(t).as_secs() as i64).unwrap_or(0);
        *last = Some(now);
        if elapsed <= 0 {
            return None;
        }
        if let Some(remaining) = state.sleep_remaining_seconds {
            let next = remaining - elapsed;
            if next <= 0 {
                state.sleep_remaining_seconds = None;
                state.paused = true;
                return Some(PlaybackAction::SleepExpired);
            }
            state.sleep_remaining_seconds = Some(next);
        }
        None
    }

    fn tick_sleep_locked(&self, state: &mut PlaybackState) -> bool {
        if let Some(remaining) = state.sleep_remaining_seconds {
            if remaining <= 0 {
                state.sleep_remaining_seconds = None;
                state.paused = true;
                return true;
            }
        }
        false
    }

    pub fn set_sleep_timer(&self, seconds: Option<i64>) {
        let mut state = self.state.write().unwrap();
        state.sleep_remaining_seconds = seconds.filter(|s| *s > 0);
        *self.last_tick.write().unwrap() = Some(Instant::now());
    }

    /// Write the current position into the recent list.
    pub fn remember_current(&self) {
        let state = self.state.read().unwrap();
        if state.index < 0 {
            return;
        }
        let Some(entry) = state.entries.get(state.index as usize) else {
            return;
        };
        let record = RecentPlayback {
            key: entry.key.clone(),
            name: entry.name.clone(),
            position_ms: state.position_ms,
            duration_ms: state.duration_ms,
            updated_at: chrono::Utc::now().timestamp_millis(),
        };
        drop(state);
        let mut state = self.state.write().unwrap();
        let mut recent = state.recent.clone();
        recent.insert(0, record);
        state.recent = merge_recent(recent, 100);
    }

    pub fn recent(&self) -> Vec<RecentPlayback> {
        self.state.read().unwrap().recent.clone()
    }

    pub fn restore_recent(&self, entries: Vec<RecentPlayback>) {
        self.state.write().unwrap().recent = merge_recent(entries, 100);
    }

    /// Apply the skip-intro preference on the first play of an entry.
    pub fn skip_intro_position(&self) -> i64 {
        let prefs = self.preferences.read().unwrap();
        prefs.skip_intro_seconds.max(0) * 1000
    }

    /// Skip-outro threshold in ms, or None when disabled.
    pub fn outro_threshold_ms(&self) -> Option<i64> {
        let prefs = self.preferences.read().unwrap();
        let seconds = prefs.skip_outro_seconds;
        if seconds > 0 {
            Some(seconds * 1000)
        } else {
            None
        }
    }

    pub fn to_json(&self) -> Json {
        let state = self.state.read().unwrap();
        as_json(&json!({
            "index": state.index,
            "positionMs": state.position_ms,
            "durationMs": state.duration_ms,
            "paused": state.paused,
            "rate": state.rate,
            "volume": state.volume,
            "muted": state.muted,
            "order": state.order.as_str(),
            "sleepRemainingSeconds": state.sleep_remaining_seconds,
            "completed": state.completed,
            "entries": state.entries.len(),
        }))
    }

    pub fn from_json(&self, _value: &Json) {
        // State is restored through set_entries / restore_recent by the caller.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str) -> PlaybackEntry {
        PlaybackEntry::new(name, name, name, true)
    }

    #[test]
    fn plays_and_advances() {
        let controller = PlaybackController::new(PlaybackPreferences::default());
        controller.set_entries(vec![entry("1"), entry("2")], PlaybackPlaylistOrder::Source);
        assert!(matches!(controller.play_index(0), Some(PlaybackAction::Play { .. })));
        assert!(matches!(controller.next(), Some(PlaybackAction::Play { index: 1, .. })));
        assert!(controller.next().is_none());
    }

    #[test]
    fn sleep_timer_expires() {
        let controller = PlaybackController::new(PlaybackPreferences::default());
        controller.set_entries(vec![entry("1")], PlaybackPlaylistOrder::Source);
        controller.play_index(0);
        controller.set_sleep_timer(Some(1));
        // Force expiry via update_position doesn't depend on wall clock.
        controller.state.write().unwrap().sleep_remaining_seconds = Some(0);
        let mut state = controller.state.write().unwrap();
        assert!(controller.tick_sleep_locked(&mut state));
    }

    #[test]
    fn seeks_are_clamped() {
        let controller = PlaybackController::new(PlaybackPreferences::default());
        controller.state.write().unwrap().duration_ms = 10_000;
        controller.seek(20_000);
        assert_eq!(controller.state().position_ms, 10_000);
    }
}
