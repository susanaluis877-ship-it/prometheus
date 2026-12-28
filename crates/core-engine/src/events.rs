//! Persistent Event Center (`RouterEvent`) tracking subscription internal rule failovers & blocks.

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const MAX_EVENTS: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EventKind {
    RuleTargetOffline,
    SameRegionFailover,
    SameRegionExhausted,
    RelayFallbackDirect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventSeverity {
    Critical,
    Warning,
    Info,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterEvent {
    pub id: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub kind: EventKind,
    pub severity: EventSeverity,
    pub subscription_id: String,
    pub subscription_name: String,
    pub rule_id: String,
    pub rule_expr: String,
    pub failed_node: String,
    pub expected_country: Option<String>,
    pub backup_node: Option<String>,
    pub blocked_hits: u64,
    pub message: String,
    pub resolved: bool,
}

pub struct EventStore {
    storage_path: PathBuf,
    events: Mutex<Vec<RouterEvent>>,
    version: AtomicU64,
}

impl EventStore {
    pub fn load_for_config_path(config_path: &Path) -> Self {
        let storage_path = config_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("events.json");
        let events = fs::read_to_string(&storage_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Vec<RouterEvent>>(&s).ok())
            .unwrap_or_default();
        Self {
            storage_path,
            events: Mutex::new(events),
            version: AtomicU64::new(1),
        }
    }

    #[inline]
    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Relaxed)
    }

    pub fn list(&self) -> Vec<RouterEvent> {
        self.events.lock().clone()
    }

    pub fn unresolved_count(&self) -> usize {
        self.events
            .lock()
            .iter()
            .filter(|e| !e.resolved && e.severity != EventSeverity::Info)
            .count()
    }

    pub fn get(&self, event_id: &str) -> Option<RouterEvent> {
        self.events.lock().iter().find(|e| e.id == event_id).cloned()
    }

    /// Upserts an active event keyed by `(subscription_id, rule_id, kind)`.
    /// If an unresolved event for the same rule & kind already exists, increments `blocked_hits`
    /// and moves it to the top instead of creating duplicate noise.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_rule_event(
        &self,
        kind: EventKind,
        severity: EventSeverity,
        subscription_id: &str,
        subscription_name: &str,
        rule_id: &str,
        rule_expr: &str,
        failed_node: &str,
        expected_country: Option<String>,
        backup_node: Option<String>,
        increment_blocked: bool,
        message: String,
    ) -> RouterEvent {
        let now = now_ms();
        let mut guard = self.events.lock();

        if let Some(pos) = guard.iter().position(|e| {
            !e.resolved
                && e.subscription_id == subscription_id
                && e.rule_id == rule_id
                && e.kind == kind
        }) {
            let mut existing = guard.remove(pos);
            existing.updated_at_ms = now;
            existing.severity = severity;
            existing.failed_node = failed_node.to_string();
            existing.expected_country = expected_country.or(existing.expected_country);
            existing.backup_node = backup_node;
            existing.message = message;
            if increment_blocked {
                existing.blocked_hits = existing.blocked_hits.saturating_add(1);
            }
            guard.insert(0, existing.clone());
            self.persist_locked(&guard);
            return existing;
        }

        let evt = RouterEvent {
            id: format!("evt-{}", &Uuid::new_v4().to_string()[..8]),
            created_at_ms: now,
            updated_at_ms: now,
            kind,
            severity,
            subscription_id: subscription_id.to_string(),
            subscription_name: subscription_name.to_string(),
            rule_id: rule_id.to_string(),
            rule_expr: rule_expr.to_string(),
            failed_node: failed_node.to_string(),
            expected_country,
            backup_node,
            blocked_hits: if increment_blocked { 1 } else { 0 },
            message,
            resolved: severity == EventSeverity::Info,
        };
        guard.insert(0, evt.clone());
        if guard.len() > MAX_EVENTS {
            guard.truncate(MAX_EVENTS);
        }
        self.persist_locked(&guard);
        evt
    }

    pub fn resolve_by_id(&self, event_id: &str) -> bool {
        let mut guard = self.events.lock();
        if let Some(e) = guard.iter_mut().find(|e| e.id == event_id) {
            e.resolved = true;
            e.updated_at_ms = now_ms();
            self.persist_locked(&guard);
            return true;
        }
        false
    }

    pub fn resolve_by_rule(&self, subscription_id: &str, rule_id: &str) {
        let mut guard = self.events.lock();
        let now = now_ms();
        let mut changed = false;
        for e in guard.iter_mut() {
            if !e.resolved && e.subscription_id == subscription_id && e.rule_id == rule_id {
                e.resolved = true;
                e.updated_at_ms = now;
                changed = true;
            }
        }
        if changed {
            self.persist_locked(&guard);
        }
    }

    pub fn upsert_relay_fallback_event(
        &self,
        owner_is_sub: bool,
        owner_id: &str,
        owner_name: &str,
        detour_name: &str,
        error_summary: &str,
        increment_hits: bool,
    ) -> RouterEvent {
        let rule_id = format!("detour::{}", detour_name);
        let rule_expr = format!("{} (前置跳板: {})", owner_name, detour_name);
        let msg = format!(
            "{}「{}」配置的前置跳板「{}」不可用（{}），已自动降级为本地直连落地节点（30秒熔断冷却）",
            if owner_is_sub { "订阅" } else { "节点" },
            owner_name,
            detour_name,
            error_summary
        );
        self.upsert_rule_event(
            EventKind::RelayFallbackDirect,
            EventSeverity::Warning,
            owner_id,
            owner_name,
            &rule_id,
            &rule_expr,
            detour_name,
            None,
            Some("DIRECT (直连降级)".to_string()),
            increment_hits,
            msg,
        )
    }

    pub fn resolve_relay_events_for_pair(&self, owner_id: &str, detour_name: &str) {
        let rule_id = format!("detour::{}", detour_name);
        self.resolve_by_rule(owner_id, &rule_id);
    }

    pub fn resolve_relay_events_for_owner(&self, owner_id: &str) {
        let mut guard = self.events.lock();
        let now = now_ms();
        let mut changed = false;
        for e in guard.iter_mut() {
            if !e.resolved
                && e.kind == EventKind::RelayFallbackDirect
                && e.subscription_id == owner_id
            {
                e.resolved = true;
                e.updated_at_ms = now;
                changed = true;
            }
        }
        if changed {
            self.persist_locked(&guard);
        }
    }

    pub fn remove_by_subscription(&self, subscription_id: &str) {
        let mut guard = self.events.lock();
        let before = guard.len();
        guard.retain(|e| e.subscription_id != subscription_id);
        if guard.len() != before {
            self.persist_locked(&guard);
        }
    }

    pub fn clear_resolved(&self) {
        let mut guard = self.events.lock();
        guard.retain(|e| !e.resolved);
        self.persist_locked(&guard);
    }

    fn persist_locked(&self, list: &[RouterEvent]) {
        self.version.fetch_add(1, Ordering::Relaxed);
        if let Ok(json) = serde_json::to_string_pretty(list) {
            let _ = core_config::write_file_atomic_preserving_user(
                &self.storage_path,
                json.as_bytes(),
            );
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
