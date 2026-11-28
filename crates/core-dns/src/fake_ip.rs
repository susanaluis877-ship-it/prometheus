use ipnet::Ipv4Net;
use lru::LruCache;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Serialize, Deserialize)]
struct PersistedFakeIpSnapshot {
    cursor: u32,
    /// Ordered from least-recently-used to most-recently-used so LRU priority survives restarts.
    entries: Vec<(String, Ipv4Addr)>,
}

pub struct FakeIpPool {
    net: Ipv4Net,
    gateway_ip: Ipv4Addr,
    dns_server_ip: Ipv4Addr,
    storage_path: Option<PathBuf>,
    dirty: AtomicBool,
    inner: Mutex<FakeIpInner>,
}

struct FakeIpInner {
    start_u32: u32,
    end_u32: u32,
    cursor: u32,
    domain_to_ip: LruCache<String, Ipv4Addr>,
    ip_to_domain: HashMap<Ipv4Addr, String>,
}

impl FakeIpPool {
    pub fn new(net: Ipv4Net, capacity: usize) -> Self {
        Self::new_with_persistence(net, capacity, None)
    }

    pub fn new_with_persistence(
        net: Ipv4Net,
        capacity: usize,
        storage_path: Option<PathBuf>,
    ) -> Self {
        let base = u32::from(net.network());
        let broadcast = u32::from(net.broadcast());
        let gateway_ip = Ipv4Addr::from(base.saturating_add(1));
        let dns_server_ip = Ipv4Addr::from(base.saturating_add(2));
        let start_u32 = base.saturating_add(10);
        let end_u32 = broadcast.saturating_sub(1).max(start_u32);
        let cap = NonZeroUsize::new(capacity.max(256)).unwrap();

        let mut domain_to_ip = LruCache::new(cap);
        let mut ip_to_domain = HashMap::with_capacity(capacity.min(8192));
        let mut cursor = start_u32;

        if let Some(ref path) = storage_path {
            if let Ok(raw) = fs::read_to_string(path) {
                if let Ok(snap) = serde_json::from_str::<PersistedFakeIpSnapshot>(&raw) {
                    if snap.cursor >= start_u32 && snap.cursor <= end_u32 {
                        cursor = snap.cursor;
                    }
                    for (dom, ip) in snap.entries {
                        let norm = normalize_domain(&dom);
                        if norm.is_empty()
                            || !net.contains(&ip)
                            || ip == gateway_ip
                            || ip == dns_server_ip
                        {
                            continue;
                        }
                        if let Some(old_dom) = ip_to_domain.remove(&ip) {
                            domain_to_ip.pop(&old_dom);
                        }
                        if domain_to_ip.len() == domain_to_ip.cap().get() {
                            if let Some((_, evicted_ip)) = domain_to_ip.pop_lru() {
                                ip_to_domain.remove(&evicted_ip);
                            }
                        }
                        domain_to_ip.put(norm.clone(), ip);
                        ip_to_domain.insert(ip, norm);
                    }
                }
            }
        }

        Self {
            net,
            gateway_ip,
            dns_server_ip,
            storage_path,
            dirty: AtomicBool::new(false),
            inner: Mutex::new(FakeIpInner {
                start_u32,
                end_u32,
                cursor,
                domain_to_ip,
                ip_to_domain,
            }),
        }
    }

    pub fn gateway_ip(&self) -> Ipv4Addr {
        self.gateway_ip
    }

    pub fn dns_server_ip(&self) -> Ipv4Addr {
        self.dns_server_ip
    }

    pub fn network(&self) -> Ipv4Net {
        self.net
    }

    pub fn is_fake_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                self.net.contains(&v4) && v4 != self.gateway_ip && v4 != self.dns_server_ip
            }
            IpAddr::V6(_) => false,
        }
    }

    pub fn allocate_or_get(&self, raw_domain: &str) -> Ipv4Addr {
        let domain = normalize_domain(raw_domain);
        let mut guard = self.inner.lock();
        if let Some(&ip) = guard.domain_to_ip.get(&domain) {
            return ip;
        }

        // Find next unused IP or evict LRU entry
        let span = (guard.end_u32 - guard.start_u32 + 1) as usize;
        let mut chosen_ip = Ipv4Addr::from(guard.cursor);
        for _ in 0..span.min(4096) {
            let candidate = Ipv4Addr::from(guard.cursor);
            guard.cursor = if guard.cursor >= guard.end_u32 {
                guard.start_u32
            } else {
                guard.cursor + 1
            };
            if !guard.ip_to_domain.contains_key(&candidate) {
                chosen_ip = candidate;
                break;
            }
        }

        if let Some(old_domain) = guard.ip_to_domain.remove(&chosen_ip) {
            guard.domain_to_ip.pop(&old_domain);
        }

        if guard.domain_to_ip.len() == guard.domain_to_ip.cap().get() {
            if let Some((_, evicted_ip)) = guard.domain_to_ip.pop_lru() {
                guard.ip_to_domain.remove(&evicted_ip);
            }
        }

        guard.domain_to_ip.put(domain.clone(), chosen_ip);
        guard.ip_to_domain.insert(chosen_ip, domain);
        self.dirty.store(true, Ordering::Relaxed);
        chosen_ip
    }

    /// Associates a previously unmapped Fake-IP `ip` with `raw_domain` (e.g. recovered via TLS SNI
    /// or HTTP Host sniffing on a pre-existing browser connection).
    pub fn bind_existing_ip(&self, ip: Ipv4Addr, raw_domain: &str) {
        if !self.is_fake_ip(IpAddr::V4(ip)) {
            return;
        }
        let domain = normalize_domain(raw_domain);
        if domain.is_empty() {
            return;
        }
        let mut guard = self.inner.lock();
        if let Some(prev_ip) = guard.domain_to_ip.pop(&domain) {
            guard.ip_to_domain.remove(&prev_ip);
        }
        if let Some(prev_dom) = guard.ip_to_domain.remove(&ip) {
            guard.domain_to_ip.pop(&prev_dom);
        }
        if guard.domain_to_ip.len() == guard.domain_to_ip.cap().get() {
            if let Some((_, evicted_ip)) = guard.domain_to_ip.pop_lru() {
                guard.ip_to_domain.remove(&evicted_ip);
            }
        }
        guard.domain_to_ip.put(domain.clone(), ip);
        guard.ip_to_domain.insert(ip, domain);
        self.dirty.store(true, Ordering::Relaxed);
    }

    pub fn lookup_domain(&self, ip: Ipv4Addr) -> Option<String> {
        let mut guard = self.inner.lock();
        let domain = guard.ip_to_domain.get(&ip)?.clone();
        let _ = guard.domain_to_ip.get(&domain);
        Some(domain)
    }

    /// Atomically persists any new Fake-IP mappings to `<config_dir>/fakeip-cache.json` off the DNS hot path.
    pub fn flush_if_dirty(&self) {
        let Some(ref path) = self.storage_path else {
            return;
        };
        if !self.dirty.swap(false, Ordering::AcqRel) {
            return;
        }
        let snapshot = {
            let guard = self.inner.lock();
            // `LruCache::iter()` yields most-recently-used -> least-recently-used; reverse so reload preserves MRU!
            let mut entries: Vec<(String, Ipv4Addr)> = guard
                .domain_to_ip
                .iter()
                .map(|(k, &v)| (k.clone(), v))
                .collect();
            entries.reverse();
            PersistedFakeIpSnapshot {
                cursor: guard.cursor,
                entries,
            }
        };
        if let Ok(bytes) = serde_json::to_vec(&snapshot) {
            let _ = write_cache_file(path, &bytes);
        }
    }
}

fn write_cache_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    core_config::write_file_atomic_preserving_user(path, bytes)
}

pub fn normalize_domain(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fake_ip_allocation_persistence_and_reverse_lookup() {
        let dir = std::env::temp_dir().join(format!("prom-fakeip-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let cache_path = dir.join("fakeip-cache.json");

        let pool =
            FakeIpPool::new_with_persistence("198.18.0.0/15".parse().unwrap(), 1024, Some(cache_path.clone()));
        let ip1 = pool.allocate_or_get("Api.GitHub.com.");
        let ip2 = pool.allocate_or_get("api.github.com");
        assert_eq!(ip1, ip2);
        assert!(pool.is_fake_ip(IpAddr::V4(ip1)));
        assert_eq!(
            pool.lookup_domain(ip1).as_deref(),
            Some("api.github.com")
        );

        let stale_ip: Ipv4Addr = "198.18.9.33".parse().unwrap();
        pool.bind_existing_ip(stale_ip, "claude.ai");
        pool.flush_if_dirty();

        // Reload into a brand-new `FakeIpPool` (simulating daemon restart / self-update!)
        let reloaded =
            FakeIpPool::new_with_persistence("198.18.0.0/15".parse().unwrap(), 1024, Some(cache_path));
        assert_eq!(
            reloaded.lookup_domain(ip1).as_deref(),
            Some("api.github.com")
        );
        assert_eq!(
            reloaded.lookup_domain(stale_ip).as_deref(),
            Some("claude.ai")
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
