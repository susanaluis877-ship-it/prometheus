use ipnet::Ipv4Net;
use lru::LruCache;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroUsize;

pub struct FakeIpPool {
    net: Ipv4Net,
    gateway_ip: Ipv4Addr,
    dns_server_ip: Ipv4Addr,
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
        let base = u32::from(net.network());
        let broadcast = u32::from(net.broadcast());
        let gateway_ip = Ipv4Addr::from(base.saturating_add(1));
        let dns_server_ip = Ipv4Addr::from(base.saturating_add(2));
        let start_u32 = base.saturating_add(10);
        let end_u32 = broadcast.saturating_sub(1).max(start_u32);
        let cap = NonZeroUsize::new(capacity.max(256)).unwrap();

        Self {
            net,
            gateway_ip,
            dns_server_ip,
            inner: Mutex::new(FakeIpInner {
                start_u32,
                end_u32,
                cursor: start_u32,
                domain_to_ip: LruCache::new(cap),
                ip_to_domain: HashMap::with_capacity(capacity.min(8192)),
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
        chosen_ip
    }

    pub fn lookup_domain(&self, ip: Ipv4Addr) -> Option<String> {
        let mut guard = self.inner.lock();
        let domain = guard.ip_to_domain.get(&ip)?.clone();
        let _ = guard.domain_to_ip.get(&domain);
        Some(domain)
    }
}

pub fn normalize_domain(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fake_ip_allocation_and_reverse_lookup() {
        let pool = FakeIpPool::new("198.18.0.0/15".parse().unwrap(), 1024);
        let ip1 = pool.allocate_or_get("Api.GitHub.com.");
        let ip2 = pool.allocate_or_get("api.github.com");
        assert_eq!(ip1, ip2);
        assert!(pool.is_fake_ip(IpAddr::V4(ip1)));
        assert_eq!(
            pool.lookup_domain(ip1).as_deref(),
            Some("api.github.com")
        );
    }
}
