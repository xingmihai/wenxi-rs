//! Port of `lib/data/cleanup_outbox.dart`: durable queue of temporary
//! cloud-cleanup requests produced by downloads/previews.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use wenxi_core::error::{require, AppError, AppResult};
use wenxi_core::json::{as_json, Json, JsonExt};
use wenxi_core::models::DownloadCleanup;
use wenxi_core::operation_progress::{OperationProgress, OperationStage};

use crate::state_store::StateStore;
use wenxi_http::{JsonHttp, RequestBody};

/// Dart `cleanupKey`: SHA-256 over the JSON encoding of `DownloadCleanup.toJson`.
/// The Dart map order is `url, method, body, [action], headers`; header names
/// are sorted here so the Rust digest is stable across `HashMap` iteration
/// order (single-header cleanups match the Flutter digest exactly).
pub fn cleanup_key(cleanup: &DownloadCleanup) -> String {
    let mut map = Json::new();
    map.insert("url".into(), json!(cleanup.url));
    map.insert("method".into(), json!(cleanup.method));
    map.insert(
        "body".into(),
        match &cleanup.body {
            Some(body) => json!(body),
            None => Value::Null,
        },
    );
    if let Some(action) = &cleanup.action {
        map.insert("action".into(), Value::Object(action.clone()));
    }
    let mut headers: Vec<(&String, &String)> = cleanup.headers.iter().collect();
    headers.sort_by(|left, right| left.0.cmp(right.0));
    let mut header_map = Json::new();
    for (key, value) in headers {
        header_map.insert(key.clone(), Value::String(value.clone()));
    }
    map.insert("headers".into(), Value::Object(header_map));
    let encoded = serde_json::to_string(&Value::Object(map)).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(encoded.as_bytes());
    hex::encode(hasher.finalize())
}

pub type CleanupActionFuture = Pin<Box<dyn Future<Output = AppResult<()>> + Send>>;
pub type CleanupActionExecutor =
    Arc<dyn Fn(Json) -> CleanupActionFuture + Send + Sync>;

pub struct CleanupOutbox {
    store: Arc<StateStore>,
    http: JsonHttp,
    execute_action: StdMutex<Option<CleanupActionExecutor>>,
    gate: tokio::sync::Mutex<()>,
    pub progress: OperationProgress,
    leases: StdMutex<HashMap<String, i64>>,
}

impl CleanupOutbox {
    pub fn new(store: Arc<StateStore>, http: JsonHttp) -> Self {
        Self {
            store,
            http,
            execute_action: StdMutex::new(None),
            gate: tokio::sync::Mutex::new(()),
            progress: OperationProgress::new(),
            leases: StdMutex::new(HashMap::new()),
        }
    }

    pub fn set_execute_action(&self, executor: CleanupActionExecutor) {
        *self.execute_action.lock().unwrap() = Some(executor);
    }

    pub fn pending_count(&self) -> usize {
        self.store.data().obj("cleanups").len()
    }

    pub async fn stage(
        &self,
        cleanup: &DownloadCleanup,
        account_id: Option<&str>,
    ) -> AppResult<()> {
        let key = cleanup_key(cleanup);
        let mut data = self.store.data();
        let mut cleanups = data.obj("cleanups");
        let mut entry = Json::new();
        entry.insert("payload".into(), Value::Object(cleanup.to_json()));
        if let Some(account_id) = account_id {
            entry.insert("accountId".into(), json!(account_id));
        }
        entry.insert("ready".into(), json!(false));
        entry.insert("attempts".into(), json!(0));
        entry.insert(
            "createdAt".into(),
            json!(chrono::Utc::now().timestamp_millis()),
        );
        cleanups.insert(key, Value::Object(entry));
        data.insert("cleanups".into(), Value::Object(cleanups));
        self.store.replace(data).await
    }

    pub fn retain(&self, cleanup: Option<&DownloadCleanup>) {
        let Some(cleanup) = cleanup else {
            return;
        };
        let key = cleanup_key(cleanup);
        let mut leases = self.leases.lock().unwrap();
        *leases.entry(key).or_insert(0) += 1;
    }

    pub async fn release(&self, cleanup: Option<&DownloadCleanup>) -> AppResult<()> {
        let Some(cleanup) = cleanup else {
            return Ok(());
        };
        let key = cleanup_key(cleanup);
        {
            let mut leases = self.leases.lock().unwrap();
            let count = leases.get(&key).copied().unwrap_or(1) - 1;
            if count <= 0 {
                leases.remove(&key);
            } else {
                leases.insert(key, count);
            }
        }
        self.reconcile(false).await
    }

    fn used_keys(&self, draft: &Json) -> HashSet<String> {
        let mut keys: HashSet<String> = self
            .leases
            .lock()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        for task in draft.list("tasks") {
            let status = task.str("status");
            if matches!(status.as_str(), "completed" | "cancelled") {
                continue;
            }
            if let Some(cleanup) = task
                .obj("spec")
                .get("cleanup")
                .filter(|value| value.is_object())
            {
                keys.insert(cleanup_key(&DownloadCleanup::from_json(&as_json(cleanup))));
            }
        }
        keys
    }

    fn is_used(&self, draft: &Json, key: &str) -> bool {
        self.used_keys(draft).contains(key)
    }

    fn needs_reconcile(&self, draft: &Json, recover_orphans: bool) -> bool {
        match draft.get("cleanups") {
            Some(Value::Null) | None => {}
            Some(value) if !value.is_object() => return true,
            Some(_) => {}
        }
        if !recover_orphans {
            return false;
        }
        let candidates: Vec<(String, Value)> = draft
            .obj("cleanups")
            .into_iter()
            .filter(|(_, value)| !as_json(value).boolean("ready"))
            .collect();
        if candidates.is_empty() {
            return false;
        }
        let used = self.used_keys(draft);
        candidates
            .iter()
            .any(|(key, _)| !used.contains(key.as_str()))
    }

    pub async fn reconcile(&self, recover_orphans: bool) -> AppResult<()> {
        if !self.needs_reconcile(&self.store.data(), recover_orphans) {
            return Ok(());
        }
        let mut data = self.store.data();
        self.reconcile_in_draft(&mut data, recover_orphans);
        self.store.replace(data).await
    }

    /// Startup queue repair can mark orphans in the same atomic snapshot.
    pub fn reconcile_in_draft(&self, draft: &mut Json, recover_orphans: bool) {
        let mut entries = draft.obj("cleanups");
        match draft.get("cleanups") {
            Some(Value::Null) | None => {}
            Some(value) if !value.is_object() => {
                draft.insert("cleanups".into(), Value::Object(entries.clone()));
            }
            Some(_) => {}
        }
        if entries.is_empty() || !recover_orphans {
            return;
        }
        let used = self.used_keys(draft);
        let snapshot: Vec<(String, Value)> = entries.clone().into_iter().collect();
        for (key, value) in snapshot {
            let item = as_json(&value);
            // Leases protect previews and the gap between resolution and queue insertion.
            if !item.boolean("ready") && !used.contains(&key) {
                let mut next = item;
                next.insert("ready".into(), json!(true));
                entries.insert(key, Value::Object(next));
            }
        }
        draft.insert("cleanups".into(), Value::Object(entries));
    }

    pub async fn ready(&self, cleanup: Option<&DownloadCleanup>) -> AppResult<()> {
        let Some(cleanup) = cleanup else {
            return Ok(());
        };
        let key = cleanup_key(cleanup);
        let mut data = self.store.data();
        let mut entries = data.obj("cleanups");
        let present = entries
            .get(&key)
            .map(|value| !value.is_null())
            .unwrap_or(false);
        if present && !self.is_used(&data, &key) {
            let mut item = as_json(entries.get(&key).unwrap());
            item.insert("ready".into(), json!(true));
            entries.insert(key, Value::Object(item));
        }
        data.insert("cleanups".into(), Value::Object(entries));
        self.store.replace(data).await
    }

    /// Mark cleanup in the same transaction that removes its owning records.
    /// Other downloads and preview leases still protect shared resources.
    pub fn ready_in_draft(&self, draft: &mut Json, cleanups: &[&DownloadCleanup]) {
        let mut entries = draft.obj("cleanups");
        for cleanup in cleanups {
            let key = cleanup_key(cleanup);
            let present = entries
                .get(&key)
                .map(|value| !value.is_null())
                .unwrap_or(false);
            if present && !self.is_used(draft, &key) {
                let mut item = as_json(entries.get(&key).unwrap());
                item.insert("ready".into(), json!(true));
                entries.insert(key, Value::Object(item));
            }
        }
        draft.insert("cleanups".into(), Value::Object(entries));
    }

    async fn execute_entry(&self, key: &str, item: &Json) -> AppResult<()> {
        let cleanup = DownloadCleanup::from_json(&item.obj("payload"));
        if let Some(action) = &cleanup.action {
            let executor = self
                .execute_action
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| AppError::new("云端清理尚未准备好"))?;
            let mut payload = action.clone();
            if item.has("accountId") {
                payload.insert("accountId".into(), json!(item.str("accountId")));
            }
            executor(payload).await?;
        } else {
            let headers = cleanup.headers.clone();
            let content_type = headers
                .get("Content-Type")
                .cloned()
                .unwrap_or_else(|| "application/json".to_string());
            let body = cleanup.body.clone().map(RequestBody::Text);
            let response = self
                .http
                .request(
                    &cleanup.method,
                    &cleanup.url,
                    body,
                    &headers,
                    true,
                    Some(&content_type),
                )
                .await?;
            require(response.successful(), "云端清理失败")?;
            if response.body.trim_start().starts_with('{') {
                let json = response.json()?;
                require(
                    (!json.has("errno") || json.integer("errno") == 0)
                        && (!json.has("status")
                            || (json.integer("status") >= 200 && json.integer("status") < 300))
                        && (!json.has("code")
                            || matches!(json.str("code").as_str(), "0" | "0000" | "OK" | "200"))
                        && (!json.has("success") || json.boolean("success"))
                        && json.str("error").is_empty(),
                    "云端清理未成功",
                )?;
            }
        }
        let mut data = self.store.data();
        if !self.is_used(&data, key) {
            let mut cleanups = data.obj("cleanups");
            cleanups.remove(key);
            data.insert("cleanups".into(), Value::Object(cleanups));
            self.store.replace(data).await?;
        }
        Ok(())
    }

    pub async fn drain(&self) -> AppResult<()> {
        let _guard = self.gate.lock().await;
        self.progress
            .run(|| async {
                let entries: Vec<(String, Value)> =
                    self.store.data().obj("cleanups").into_iter().collect();
                for (key, value) in entries {
                    let item = as_json(&value);
                    if !item.boolean("ready") || self.is_used(&self.store.data(), &key) {
                        continue;
                    }
                    let step = OperationProgress::step(
                        OperationStage::Cleanup,
                        || async { self.execute_entry(&key, &item).await },
                        None,
                    )
                    .await;
                    if step.is_err() {
                        let mut data = self.store.data();
                        let mut cleanups = data.obj("cleanups");
                        let current = as_json(
                            &cleanups.get(&key).cloned().unwrap_or(Value::Null),
                        );
                        if !current.is_empty() {
                            let mut next = current;
                            next.insert(
                                "attempts".into(),
                                json!(next.integer("attempts") + 1),
                            );
                            next.insert(
                                "error".into(),
                                json!("云端清理失败，稍后重试"),
                            );
                            cleanups.insert(key.clone(), Value::Object(next));
                        }
                        data.insert("cleanups".into(), Value::Object(cleanups));
                        let _ = self.store.replace(data).await;
                    }
                }
                Ok::<(), AppError>(())
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cleanup(action: Value) -> DownloadCleanup {
        DownloadCleanup {
            url: "https://example.com/cleanup".into(),
            method: "POST".into(),
            body: Some("{}".into()),
            action: Some(as_json(&action)),
            headers: HashMap::from([("Content-Type".to_string(), "application/json".to_string())]),
        }
    }

    #[test]
    fn cleanup_key_is_stable_and_matches_dart_shape() {
        let value = cleanup(json!({"op": "delete"}));
        let key = cleanup_key(&value);
        assert_eq!(key.len(), 64);
        assert_eq!(key, cleanup_key(&value.clone()));
        // Same payload parsed back from its JSON keeps the same digest.
        let parsed = DownloadCleanup::from_json(&value.to_json());
        assert_eq!(key, cleanup_key(&parsed));
    }

    #[tokio::test]
    async fn stages_marks_ready_and_reconciles_orphans() {
        let store = Arc::new(StateStore::memory(Json::new()));
        let outbox = CleanupOutbox::new(store.clone(), JsonHttp::new());
        let value = cleanup(json!({"op": "delete"}));
        outbox.stage(&value, Some("account")).await.unwrap();
        assert_eq!(outbox.pending_count(), 1);
        {
            let data = store.data();
            let entry = data.obj("cleanups").into_values().next().unwrap();
            let entry = as_json(&entry);
            assert_eq!(entry.str("accountId"), "account");
            assert!(!entry.boolean("ready"));
            assert_eq!(entry.integer("attempts"), 0);
        }
        // Retained by a preview lease -> reconcile must not mark it ready.
        outbox.retain(Some(&value));
        outbox.reconcile(true).await.unwrap();
        assert!(!store
            .data()
            .obj("cleanups")
            .into_values()
            .next()
            .map(|value| as_json(&value).boolean("ready"))
            .unwrap());
        outbox.release(Some(&value)).await.unwrap();
        outbox.reconcile(true).await.unwrap();
        assert!(store
            .data()
            .obj("cleanups")
            .into_values()
            .next()
            .map(|value| as_json(&value).boolean("ready"))
            .unwrap());

        let second = cleanup(json!({"op": "other"}));
        outbox.stage(&second, None).await.unwrap();
        outbox.ready(Some(&second)).await.unwrap();
        assert_eq!(outbox.pending_count(), 2);
    }

    #[tokio::test]
    async fn drain_executes_actions_and_records_failures() {
        let store = Arc::new(StateStore::memory(Json::new()));
        let outbox = CleanupOutbox::new(store.clone(), JsonHttp::new());
        let received = Arc::new(StdMutex::new(Vec::<Json>::new()));
        let received_for_callback = received.clone();
        outbox.set_execute_action(Arc::new(move |payload| {
            let received = received_for_callback.clone();
            Box::pin(async move {
                received.lock().unwrap().push(payload);
                Ok(())
            })
        }));
        let value = cleanup(json!({"op": "delete"}));
        outbox.stage(&value, Some("acc")).await.unwrap();
        outbox.ready(Some(&value)).await.unwrap();
        outbox.drain().await.unwrap();
        assert_eq!(outbox.pending_count(), 0);
        let calls = received.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].str("op"), "delete");
        assert_eq!(calls[0].str("accountId"), "acc");

        // A failing executor keeps the entry and bumps attempts/error.
        let failing = CleanupOutbox::new(store.clone(), JsonHttp::new());
        failing.set_execute_action(Arc::new(|_| {
            Box::pin(async { Err(AppError::new("boom")) })
        }));
        let value = cleanup(json!({"op": "retry"}));
        failing.stage(&value, None).await.unwrap();
        failing.ready(Some(&value)).await.unwrap();
        failing.drain().await.unwrap();
        assert_eq!(failing.pending_count(), 1);
        let entry = as_json(
            &store
                .data()
                .obj("cleanups")
                .into_values()
                .next()
                .unwrap(),
        );
        assert_eq!(entry.integer("attempts"), 1);
        assert_eq!(entry.str("error"), "云端清理失败，稍后重试");
    }
}
