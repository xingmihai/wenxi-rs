//! `wenxi-playback`: playback state machine, local stream proxy, subtitle
//! matching/parsing, playlist ordering and DLNA casting.
//!
//! Rust rewrite of `lib/playback/`.

pub mod cast;
pub mod controller;
pub mod playlist;
pub mod stream_proxy;
pub mod subtitles;

pub use controller::{PlaybackAction, PlaybackController, PlaybackState};
pub use playlist::{merge_recent, ordered_playback_indices, playlist_order_label, RecentPlayback};
pub use stream_proxy::{StreamProxy, StreamSource};
pub use subtitles::{parse_subtitles, sort_subtitles, subtitle_match_score, PlaybackSubtitle, SubtitleCue};
