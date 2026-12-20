//! `wenxi-app`: application services — state store, backup/restore, cloud
//! favorites and the central cloud repository.

pub mod backup;
pub mod cloud_repository;
pub mod favorites;
pub mod state_store;

pub use backup::{
    apply_backup, build_backup_payload, decrypt_backup, encode_plain_backup, encrypt_backup,
    is_plain_backup,
};
pub use cloud_repository::{CloudRepository, Vault};
pub use favorites::{CloudFavorite, CloudFavoriteFolder, CloudFavoriteSort, CloudFavorites};
pub use state_store::{decode_plain_state, encode_plain_state, StateStore};

pub mod announcements;
pub mod app_update;
pub mod backgrounds;
pub mod cleanup_outbox;
pub mod cloud_command;
pub mod cloud_search;
pub mod external_player_history;
pub mod playback_store;
pub mod startup_recovery;
