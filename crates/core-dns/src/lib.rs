pub mod fake_ip;

pub use fake_ip::{normalize_domain, FakeIpPool};

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use hickory_proto::op::{Header, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::domain::Label;
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::BinDecodable;
use lru::LruCache;
use parking_lot::{Mutex, RwLock};
use rand::Rng;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use url::Url;

const DEFAULT_ALIDNS_DOH: &str = "https://dns.alidns.com/dns-query";
const ALIDNS_BOOTSTRAP_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5));
const ALIDNS_SECONDARY_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(223, 6, 6, 6));
const DEFAULT_DNSPOD_DOH: &str = "https://doh.pub/dns-query";
const DNSPOD_BOOTSTRAP_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 12, 12, 12));

/// Abstraction allowing `core-dns` to send UDP `:53` and DoH (`RFC 8484`) queries via `ProtectedDialer`.
#[async_trait]
pub trait ProtectedUdpExchange: Send + Sync {
    async fn exchange_udp(&self, server: SocketAddr, packet: &[u8]) -> Result<Vec<u8>>;
    async fn exchange_doh(
        &self,
        doh_url: &str,
        bootstrap_ip: Option<IpAddr>,
        packet: &[u8],
    ) -> Result<Vec<u8>> {
        let _ = (doh_url, bootstrap_ip, packet);
        bail!("DoH transport not implemented")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum UpstreamResolver {
    Udp(SocketAddr),
    UdpHost(String, u16),
    Doh(String),
}

pub struct DnsEngine {
    fake_pool: Arc<FakeIpPool>,
    resolvers: RwLock<Vec<UpstreamResolver>>,
    policies: RwLock<Vec<(String, UpstreamResolver)>>,
    fake_ip_filter: RwLock<Vec<String>>,
    system_resolvers: RwLock<Vec<SocketAddr>>,
    scoped_domain_resolvers: RwLock<Vec<(String, Vec<SocketAddr>)>>,
    local_search_domains: RwLock<Vec<String>>,
    /// Keyed by `(prefer_system_dns, domain)` so public/proxy resolutions never poison
    /// split-horizon `DIRECT` corporate DNS resolutions (and vice versa).
    cache: Mutex<LruCache<(bool, String), (IpAddr, Instant)>>,
    udp_exchange: Arc<dyn ProtectedUdpExchange>,
}

impl DnsEngine {
    pub fn new(
        fake_pool: Arc<FakeIpPool>,
        nameservers: &[String],
        udp_exchange: Arc<dyn ProtectedUdpExchange>,
    ) -> Self {
        Self {
            fake_pool,
            resolvers: RwLock::new(parse_resolvers(nameservers)),
            policies: RwLock::new(Vec::new()),
            fake_ip_filter: RwLock::new(Vec::new()),
            system_resolvers: RwLock::new(Vec::new()),
            scoped_domain_resolvers: RwLock::new(Vec::new()),
            local_search_domains: RwLock::new(Vec::new()),
            #[cfg(target_os = "ios")]
            cache: Mutex::new(LruCache::new(NonZeroUsize::new(512).unwrap())),
            #[cfg(not(target_os = "ios"))]
            cache: Mutex::new(LruCache::new(NonZeroUsize::new(2048).unwrap())),
            udp_exchange,
        }
    }

    pub fn fake_pool(&self) -> &Arc<FakeIpPool> {
        &self.fake_pool
    }

    pub fn update_nameservers(&self, nameservers: &[String]) {
        *self.resolvers.write() = parse_resolvers(nameservers);
    }

    pub fn update_policies(&self, raw_policies: &HashMap<String, String>) {
        let mut compiled = Vec::with_capacity(raw_policies.len());
        for (pat, target) in raw_policies {
            if let Some(res) = parse_single_resolver(target) {
                compiled.push((pat.trim().to_ascii_lowercase(), res));
            }
        }
        *self.policies.write() = compiled;
    }

    /// Updates optional `fake_ip_filter` patterns; matching domains bypass Fake-IP allocation
    /// in TUN DNS and return their real IPv4 `A` record directly.
    pub fn update_fake_ip_filter(&self, patterns: &[String]) {
        let compiled: Vec<String> = patterns
            .iter()
            .map(|p| p.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|p| !p.is_empty())
            .collect();
        *self.fake_ip_filter.write() = compiled;
    }

    fn should_skip_fake_ip(&self, domain: &str) -> bool {
        let guard = self.fake_ip_filter.read();
        if guard.is_empty() {
            return false;
        }
        guard.iter().any(|pat| domain_matches_policy(pat, domain))
    }

    /// Updates discovered host/DHCP/VPN system DNS servers & search domains (filtering out Fake-IPs).
    /// Clears cached A records only when the active system DNS server set actually changes.
    pub fn update_system_dns(
        &self,
        servers: Vec<SocketAddr>,
        search_domains: Vec<String>,
        scoped_domain_servers: Vec<(String, Vec<SocketAddr>)>,
    ) {
        let filtered_servers: Vec<SocketAddr> = servers
            .into_iter()
            .filter(|sa| !self.fake_pool.is_fake_ip(sa.ip()) && !sa.ip().is_loopback())
            .collect();
        let filtered_scoped: Vec<(String, Vec<SocketAddr>)> = scoped_domain_servers
            .into_iter()
            .filter_map(|(dom, srvs)| {
                let norm = normalize_domain(&dom);
                let valid: Vec<SocketAddr> = srvs
                    .into_iter()
                    .filter(|sa| !self.fake_pool.is_fake_ip(sa.ip()) && !sa.ip().is_loopback())
                    .collect();
                if norm.is_empty() || valid.is_empty() {
                    None
                } else {
                    Some((norm, valid))
                }
            })
            .collect();
        let norm_search: Vec<String> = search_domains
            .into_iter()
            .map(|d| normalize_domain(&d))
            .filter(|d| !d.is_empty())
            .collect();

        let mut changed = false;
        {
            let mut g = self.system_resolvers.write();
            if *g != filtered_servers {
                *g = filtered_servers;
                changed = true;
            }
        }
        {
            let mut g = self.scoped_domain_resolvers.write();
            if *g != filtered_scoped {
                *g = filtered_scoped;
                changed = true;
            }
        }
        {
            let mut g = self.local_search_domains.write();
            if *g != norm_search {
                *g = norm_search;
            }
        }
        if changed {
            self.cache.lock().clear();
        }
    }

    /// Processes a DNS query intercepted from TUN (`:53`), returning Fake-IP for `A` queries
    /// and empty `NOERROR` for `AAAA` / `HTTPS` / `SVCB` so clients stick to Fake-IPv4.
    pub async fn handle_tun_dns_packet(&self, raw_query: &[u8]) -> Result<Vec<u8>> {
        let req = Message::from_bytes(raw_query).context("解析 DNS 请求报文失败")?;
        let mut resp = Message::new();
        let mut header = Header::response_from_request(req.header());
        header.set_recursion_available(true);
        header.set_response_code(ResponseCode::NoError);

        for query in req.queries() {
            resp.add_query(query.clone());
        }

        let Some(first_q) = req.queries().first() else {
            resp.set_header(header);
            return Ok(resp.to_vec()?);
        };

        let domain = dns_name_to_domain(first_q.name());
        match first_q.query_type() {
            RecordType::A => {
                if domain == "localhost" {
                    let mut rec = Record::from_rdata(
                        first_q.name().clone(),
                        1,
                        RData::A(A(Ipv4Addr::LOCALHOST)),
                    );
                    rec.set_dns_class(DNSClass::IN);
                    resp.add_answer(rec);
                    resp.set_header(header);
                    return Ok(resp.to_vec()?);
                }
                if self.should_skip_fake_ip(&domain) {
                    // Bypass Fake-IP and return the real IPv4 `A` record via protected upstream DNS
                    // (explicitly disabling OS `lookup_host` fallback to avoid self-recursion).
                    match self
                        .resolve_real_ip_inner(&domain, true, true, false)
                        .await
                    {
                        Ok(IpAddr::V4(real_ip)) => {
                            let mut rec = Record::from_rdata(
                                first_q.name().clone(),
                                60,
                                RData::A(A(real_ip)),
                            );
                            rec.set_dns_class(DNSClass::IN);
                            resp.add_answer(rec);
                            resp.set_header(header);
                            return Ok(resp.to_vec()?);
                        }
                        _ => {
                            header.set_response_code(ResponseCode::NXDomain);
                            resp.set_header(header);
                            return Ok(resp.to_vec()?);
                        }
                    }
                }
                let ip = self.fake_pool.allocate_or_get(&domain);
                let mut rec = Record::from_rdata(first_q.name().clone(), 1, RData::A(A(ip)));
                rec.set_dns_class(DNSClass::IN);
                resp.add_answer(rec);
                resp.set_header(header);
                Ok(resp.to_vec()?)
            }
            RecordType::AAAA | RecordType::HTTPS | RecordType::SVCB => {
                resp.set_header(header);
                Ok(resp.to_vec()?)
            }
            _ => {
                // For non-A/AAAA queries (TXT/SRV/PTR/CNAME), try local/corporate DNS first if domain is
                // scoped/internal, otherwise fall back cleanly between configured & system DNS.
                let sys = self.system_resolvers.read().clone();
                let prefer_sys = self.is_local_or_scoped_domain(&domain);
                if prefer_sys {
                    for sa in &sys {
                        if let Ok(reply) = self.query_system_udp_fast(*sa, raw_query).await {
                            return Ok(reply);
                        }
                    }
                }
                let resolvers = self.resolvers.read().clone();
                for res in resolvers {
                    if let Ok(reply) = self.query_resolver(&res, raw_query, true).await {
                        return Ok(reply);
                    }
                }
                if !prefer_sys {
                    for sa in &sys {
                        if let Ok(reply) = self.query_system_udp_fast(*sa, raw_query).await {
                            return Ok(reply);
                        }
                    }
                }
                header.set_response_code(ResponseCode::ServFail);
                resp.set_header(header);
                Ok(resp.to_vec()?)
            }
        }
    }

    /// Resolves a `DIRECT` target hostname to its real IP address.
    /// Prefers discovered host/DHCP/VPN corporate DNS FIRST (with fast 500ms timeout & public DNS/DoH
    /// fallback) so split-horizon and intranet-only domains resolve to their internal corporate IPs
    /// natively without affecting proxied overseas traffic.
    pub async fn resolve_direct_ip(&self, host: &str) -> Result<IpAddr> {
        self.resolve_real_ip_inner(host, true, true, true).await
    }

    /// Resolves a real hostname to `IpAddr` (used for proxy server endpoints & explicit IP-CIDR lookups).
    /// Prefers configured DNS/DoH first for public hosts to prevent captive/Wi-Fi DNS hijacking of proxy
    /// servers, while honoring corporate scoped/search domains and falling back to system/DHCP DNS on NXDOMAIN.
    pub async fn resolve_real_ip(&self, host: &str) -> Result<IpAddr> {
        self.resolve_real_ip_inner(host, true, false, true).await
    }

    fn is_local_or_scoped_domain(&self, domain: &str) -> bool {
        if !domain.contains('.')
            || domain == "local"
            || domain.ends_with(".local")
            || domain == "lan"
            || domain.ends_with(".lan")
            || domain.ends_with(".corp")
            || domain.ends_with(".internal")
            || domain.ends_with(".intranet")
            || domain.ends_with(".home.arpa")
            || domain.ends_with(".localdomain")
        {
            return true;
        }
        {
            let scoped = self.scoped_domain_resolvers.read();
            if scoped
                .iter()
                .any(|(d, _)| domain == d || domain.ends_with(&format!(".{}", d)))
            {
                return true;
            }
        }
        {
            let search = self.local_search_domains.read();
            if search
                .iter()
                .any(|d| domain == d || domain.ends_with(&format!(".{}", d)))
            {
                return true;
            }
        }
        false
    }

    async fn query_system_udp_fast(&self, server: SocketAddr, wire: &[u8]) -> Result<Vec<u8>> {
        tokio::time::timeout(
            Duration::from_millis(500),
            self.udp_exchange.exchange_udp(server, wire),
        )
        .await
        .context("系统/DHCP DNS 响应超时")?
    }

    async fn try_system_dns_for_domain(
        &self,
        domain: &str,
        wire: &[u8],
    ) -> Option<(IpAddr, Duration)> {
        // 1. Domain-scoped corporate VPN resolvers from `scutil --dns`
        let scoped_servers: Vec<SocketAddr> = {
            let guard = self.scoped_domain_resolvers.read();
            guard
                .iter()
                .filter(|(d, _)| domain == d || domain.ends_with(&format!(".{}", d)))
                .flat_map(|(_, srvs)| srvs.iter().copied())
                .collect()
        };
        for sa in scoped_servers {
            if let Ok(raw_resp) = self.query_system_udp_fast(sa, wire).await {
                if let Some((ip, ttl)) = extract_first_ipv4(&raw_resp) {
                    if !self.fake_pool.is_fake_ip(ip) {
                        return Some((ip, ttl));
                    }
                }
            }
        }

        // 2. Host/DHCP corporate DNS servers (e.g. `10.0.0.53:53`)
        let sys_servers = self.system_resolvers.read().clone();
        for sa in sys_servers {
            if let Ok(raw_resp) = self.query_system_udp_fast(sa, wire).await {
                if let Some((ip, ttl)) = extract_first_ipv4(&raw_resp) {
                    if !self.fake_pool.is_fake_ip(ip) {
                        return Some((ip, ttl));
                    }
                }
            }
        }
        None
    }

    async fn resolve_real_ip_inner(
        &self,
        host: &str,
        allow_policy_doh: bool,
        prefer_system_dns: bool,
        allow_os_fallback: bool,
    ) -> Result<IpAddr> {
        let trimmed = host.trim().trim_matches(|c| c == '[' || c == ']');
        if let Ok(ip) = IpAddr::from_str(trimmed) {
            return Ok(ip);
        }
        let domain = normalize_domain(trimmed);
        if domain == "localhost" {
            return Ok(IpAddr::V4(Ipv4Addr::LOCALHOST));
        }
        if domain == "dns.alidns.com" {
            return Ok(ALIDNS_BOOTSTRAP_IP);
        }
        if domain == "doh.pub" {
            return Ok(DNSPOD_BOOTSTRAP_IP);
        }

        let cache_key = (prefer_system_dns, domain.clone());
        {
            let mut cache = self.cache.lock();
            if let Some((ip, exp)) = cache.get(&cache_key).copied() {
                if Instant::now() < exp {
                    return Ok(ip);
                }
                cache.pop(&cache_key);
            }
        }

        let wire_res = build_a_query_wire(&domain);

        if let Ok(ref wire) = wire_res {
            // 1. Check domain-specific `nameserver-policy` (e.g. `*.example.com` -> custom DoH)
            if allow_policy_doh {
                let matched_policy = {
                    let guard = self.policies.read();
                    guard
                        .iter()
                        .find(|(pat, _)| domain_matches_policy(pat, &domain))
                        .map(|(_, r)| r.clone())
                };
                if let Some(pol_res) = matched_policy {
                    if let Ok(raw_resp) = self.query_resolver(&pol_res, wire, false).await {
                        if let Some((ip, ttl)) = extract_first_ipv4(&raw_resp) {
                            if !self.fake_pool.is_fake_ip(ip) {
                                self.cache.lock().put(cache_key, (ip, Instant::now() + ttl));
                                return Ok(ip);
                            }
                        }
                    }
                }
            }

            // 2. For `DIRECT` traffic OR known corporate/local/search domains: query real system/DHCP/VPN DNS FIRST!
            let query_sys_first = prefer_system_dns || self.is_local_or_scoped_domain(&domain);
            if query_sys_first {
                if let Some((ip, ttl)) = self.try_system_dns_for_domain(&domain, wire).await {
                    self.cache.lock().put(cache_key, (ip, Instant::now() + ttl));
                    return Ok(ip);
                }
            }

            // 3. Try configured resolvers + built-in AliDNS & DNSPod DoH fallback when UDP :53 is blocked
            let mut resolvers = self.resolvers.read().clone();
            if !resolvers
                .iter()
                .any(|r| matches!(r, UpstreamResolver::Doh(_)))
            {
                resolvers.insert(0, UpstreamResolver::Doh(DEFAULT_ALIDNS_DOH.to_string()));
            }
            resolvers.push(UpstreamResolver::Doh(DEFAULT_DNSPOD_DOH.to_string()));

            for res in resolvers {
                if let Ok(raw_resp) = self.query_resolver(&res, wire, false).await {
                    if let Some((ip, ttl)) = extract_first_ipv4(&raw_resp) {
                        if !self.fake_pool.is_fake_ip(ip) {
                            self.cache.lock().put(cache_key, (ip, Instant::now() + ttl));
                            return Ok(ip);
                        }
                    }
                }
            }

            // 4. Fallback to system/DHCP/VPN DNS if public DNS returned NXDOMAIN (e.g. intranet host or proxy)
            if !query_sys_first {
                if let Some((ip, ttl)) = self.try_system_dns_for_domain(&domain, wire).await {
                    self.cache.lock().put(cache_key, (ip, Instant::now() + ttl));
                    return Ok(ip);
                }
            }
        }

        // 5. Last-resort OS resolver (filtering out Fake-IP ranges such as Surge/Clash 198.18.0.0/15)
        if allow_os_fallback {
            match tokio::net::lookup_host((trimmed, 0)).await {
                Ok(lookup) => {
                    for sock_addr in lookup {
                        let ip = sock_addr.ip();
                        if !self.fake_pool.is_fake_ip(ip) {
                            self.cache
                                .lock()
                                .put(cache_key, (ip, Instant::now() + Duration::from_secs(60)));
                            return Ok(ip);
                        }
                    }
                }
                Err(os_err) => {
                    if let Err(wire_err) = wire_res {
                        return Err(wire_err);
                    }
                    return Err(os_err).with_context(|| format!("DNS 解析失败: {}", domain));
                }
            }
        } else if let Err(wire_err) = wire_res {
            return Err(wire_err);
        }

        bail!("无法解析域名真实 IP: {}", host)
    }

    /// Resolves a DNS server's own hostname (for DoH or `host:port` UDP policy resolvers)
    /// using built-in bootstrap DoH, configured IP resolvers, or system DNS, caching under `(false, host)`.
    async fn resolve_bootstrap_host(&self, host: &str) -> Result<Option<IpAddr>> {
        let trimmed = host.trim().trim_matches(|c| c == '[' || c == ']');
        if let Ok(ip) = trimmed.parse::<IpAddr>() {
            return Ok(Some(ip));
        }
        let norm_h = normalize_domain(trimmed);
        if norm_h.is_empty() {
            return Ok(None);
        }
        if norm_h == "localhost" {
            return Ok(Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        }
        if norm_h == "dns.alidns.com" {
            return Ok(Some(ALIDNS_BOOTSTRAP_IP));
        }
        if norm_h == "doh.pub" {
            return Ok(Some(DNSPOD_BOOTSTRAP_IP));
        }

        let boot_key = (false, norm_h.clone());
        let cached_boot = {
            let mut c = self.cache.lock();
            c.get(&boot_key).and_then(|(ip, exp)| {
                if Instant::now() < *exp {
                    Some(*ip)
                } else {
                    None
                }
            })
        };
        if let Some(ip) = cached_boot {
            return Ok(Some(ip));
        }

        let boot_wire = build_a_query_wire(&norm_h)?;

        // 1. Built-in bootstrap DoH endpoints (immune to UDP :53 blocks / captive hijacking)
        for (boot_url, boot_ip) in [
            (DEFAULT_ALIDNS_DOH, ALIDNS_BOOTSTRAP_IP),
            (DEFAULT_ALIDNS_DOH, ALIDNS_SECONDARY_IP),
            (DEFAULT_DNSPOD_DOH, DNSPOD_BOOTSTRAP_IP),
        ] {
            if let Ok(resp) = self
                .udp_exchange
                .exchange_doh(boot_url, Some(boot_ip), &boot_wire)
                .await
            {
                if let Some((ip, ttl)) = extract_first_ipv4(&resp) {
                    if !self.fake_pool.is_fake_ip(ip) {
                        self.cache.lock().put(boot_key, (ip, Instant::now() + ttl));
                        return Ok(Some(ip));
                    }
                }
            }
        }

        // 2. Fallback to configured numeric UDP resolvers (e.g. `223.5.5.5:53`)
        let udp_servers: Vec<SocketAddr> = self
            .resolvers
            .read()
            .iter()
            .filter_map(|r| match r {
                UpstreamResolver::Udp(sa) => Some(*sa),
                _ => None,
            })
            .collect();
        for sa in udp_servers {
            if let Ok(resp) = self.udp_exchange.exchange_udp(sa, &boot_wire).await {
                if let Some((ip, ttl)) = extract_first_ipv4(&resp) {
                    if !self.fake_pool.is_fake_ip(ip) {
                        self.cache.lock().put(boot_key, (ip, Instant::now() + ttl));
                        return Ok(Some(ip));
                    }
                }
            }
        }

        // 3. Fallback to discovered host/DHCP/VPN system DNS (e.g. corporate internal DNS hostname)
        if let Some((ip, ttl)) = self.try_system_dns_for_domain(&norm_h, &boot_wire).await {
            self.cache.lock().put(boot_key, (ip, Instant::now() + ttl));
            return Ok(Some(ip));
        }

        Ok(None)
    }

    async fn query_resolver(
        &self,
        resolver: &UpstreamResolver,
        wire: &[u8],
        _raw_passthrough: bool,
    ) -> Result<Vec<u8>> {
        match resolver {
            UpstreamResolver::Udp(sa) => self.udp_exchange.exchange_udp(*sa, wire).await,
            UpstreamResolver::UdpHost(host, port) => {
                let ip = self
                    .resolve_bootstrap_host(host)
                    .await?
                    .ok_or_else(|| anyhow!("无法解析上游 DNS 服务器域名: {}:{}", host, port))?;
                let sa = SocketAddr::new(ip, *port);
                self.udp_exchange.exchange_udp(sa, wire).await
            }
            UpstreamResolver::Doh(doh_url) => {
                let bootstrap_ip = if doh_url.contains("dns.alidns.com")
                    || doh_url.contains("223.5.5.5")
                {
                    Some(ALIDNS_BOOTSTRAP_IP)
                } else if doh_url.contains("223.6.6.6") {
                    Some(ALIDNS_SECONDARY_IP)
                } else if doh_url.contains("doh.pub") || doh_url.contains("1.12.12.12") {
                    Some(DNSPOD_BOOTSTRAP_IP)
                } else if let Ok(u) = Url::parse(doh_url) {
                    if let Some(h) = u.host_str() {
                        self.resolve_bootstrap_host(h).await?
                    } else {
                        None
                    }
                } else {
                    None
                };

                self.udp_exchange
                    .exchange_doh(doh_url, bootstrap_ip, wire)
                    .await
            }
        }
    }
}

/// Extracts a normalized domain string from a DNS wire `Name`, preserving IDNA punycode decoding
/// for `xn--` labels without introducing presentation-format backslash escapes on relaxed ASCII labels.
fn dns_name_to_domain(name: &Name) -> String {
    let mut out = String::new();
    for (idx, raw_label) in name.iter().enumerate() {
        if idx > 0 {
            out.push('.');
        }
        if raw_label.starts_with(b"xn--") {
            if let Ok(lbl) = Label::from_raw_bytes(raw_label) {
                out.push_str(&lbl.to_utf8());
                continue;
            }
        }
        out.push_str(&String::from_utf8_lossy(raw_label));
    }
    normalize_domain(&out)
}

/// Parses a domain name into an FQDN DNS wire `Name`, accepting both standard IDNA/UTF-8 names
/// and non-strict RFC 2181 intranet labels containing underscores (`_`) in any position (e.g.,
/// `svc_agent.corp.example`, `end_.corp.example`, `_srv.corp.example`) or legacy leading hyphens.
fn parse_dns_query_name(domain: &str) -> Result<Name> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        bail!("无效的域名: 域名为空");
    }
    let fqdn = format!("{}.", trimmed);
    if let Ok(name) = Name::from_str_relaxed(&fqdn) {
        return Ok(name);
    }

    let mut labels = Vec::new();
    for raw_label in trimmed.split('.') {
        if raw_label.is_empty() {
            bail!("无效的域名: 包含空标签 '{}'", domain);
        }
        let label = Label::from_utf8(raw_label)
            .or_else(|_| Label::from_ascii(raw_label))
            .or_else(|err| {
                if raw_label.bytes().all(|b| b.is_ascii_graphic()) {
                    Label::from_raw_bytes(raw_label.as_bytes())
                } else {
                    Err(err)
                }
            })
            .with_context(|| format!("无效的域名标签 '{}'", raw_label))?;
        labels.push(label);
    }
    let mut name = Name::from_labels(labels).context("无效的域名")?;
    name.set_fqdn(true);
    Ok(name)
}

fn build_a_query_wire(domain: &str) -> Result<Vec<u8>> {
    let name = parse_dns_query_name(domain)?;
    let mut msg = Message::new();
    let tx_id: u16 = rand::thread_rng().gen();
    msg.set_id(tx_id);
    msg.set_message_type(MessageType::Query);
    msg.set_op_code(OpCode::Query);
    msg.set_recursion_desired(true);
    msg.add_query(Query::query(name, RecordType::A));
    Ok(msg.to_vec()?)
}

fn extract_first_ipv4(raw_resp: &[u8]) -> Option<(IpAddr, Duration)> {
    let parsed = Message::from_bytes(raw_resp).ok()?;
    for ans in parsed.answers() {
        if let Some(RData::A(a)) = ans.data() {
            let ip = IpAddr::V4(a.0);
            let ttl = Duration::from_secs(ans.ttl().clamp(15, 600) as u64);
            return Some((ip, ttl));
        }
    }
    None
}

fn domain_matches_policy(pat: &str, domain: &str) -> bool {
    let pat = pat.trim().trim_end_matches('.');
    if pat.is_empty() {
        return false;
    }
    if pat == "*" {
        return true;
    }
    if let Some(rest) = pat.strip_prefix("+.") {
        domain == rest || domain.ends_with(&format!(".{}", rest))
    } else if let Some(rest) = pat.strip_prefix("*.") {
        domain.ends_with(&format!(".{}", rest))
    } else if let Some(rest) = pat.strip_prefix('.') {
        domain.ends_with(&format!(".{}", rest))
    } else {
        domain == pat
    }
}

fn is_valid_dns_host_token(host: &str) -> bool {
    !host.is_empty()
        && host.contains('.')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

fn parse_single_resolver(raw: &str) -> Option<UpstreamResolver> {
    // Strip optional Clash policy outbound suffixes such as `#DIRECT` / `#PROXY`
    let cleaned = raw.trim().split('#').next().unwrap_or("").trim();
    if cleaned.is_empty() {
        return None;
    }
    if cleaned.starts_with("https://") {
        return Some(UpstreamResolver::Doh(cleaned.to_string()));
    }

    // Support `udp://host:port`, `host:port`, `ip:port`, and bare `ip` / `host`
    let addr_part = cleaned
        .strip_prefix("udp://")
        .unwrap_or(cleaned)
        .trim_end_matches('/');
    if addr_part.is_empty() || addr_part.contains("://") {
        return None;
    }
    if let Ok(sa) = SocketAddr::from_str(addr_part) {
        return Some(UpstreamResolver::Udp(sa));
    }
    if let Ok(ip) = IpAddr::from_str(addr_part) {
        return Some(UpstreamResolver::Udp(SocketAddr::new(ip, 53)));
    }
    if let Some((h, p_str)) = addr_part.rsplit_once(':') {
        if let Ok(port) = p_str.parse::<u16>() {
            if port > 0 {
                let host = h.trim().trim_matches(|c| c == '[' || c == ']');
                if let Ok(ip) = IpAddr::from_str(host) {
                    return Some(UpstreamResolver::Udp(SocketAddr::new(ip, port)));
                }
                if is_valid_dns_host_token(host) {
                    return Some(UpstreamResolver::UdpHost(normalize_domain(host), port));
                }
            }
        }
        return None;
    }
    if is_valid_dns_host_token(addr_part) {
        return Some(UpstreamResolver::UdpHost(normalize_domain(addr_part), 53));
    }
    None
}

fn parse_resolvers(raw: &[String]) -> Vec<UpstreamResolver> {
    let mut out: Vec<UpstreamResolver> =
        raw.iter().filter_map(|s| parse_single_resolver(s)).collect();
    if out.is_empty() {
        out.push(UpstreamResolver::Doh(DEFAULT_ALIDNS_DOH.to_string()));
        out.push(UpstreamResolver::Udp(
            SocketAddr::from_str("223.5.5.5:53").unwrap(),
        ));
    }
    out
}

#[allow(dead_code)]
fn _assert_object_safe(_: &dyn ProtectedUdpExchange) -> Result<()> {
    Err(anyhow!("unused"))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyExchange;
    #[async_trait]
    impl ProtectedUdpExchange for DummyExchange {
        async fn exchange_udp(&self, _server: SocketAddr, _packet: &[u8]) -> Result<Vec<u8>> {
            bail!("not used in fake-ip unit test")
        }
    }

    #[tokio::test]
    async fn test_tun_dns_fake_ip_and_aaaa_suppression() {
        let pool = Arc::new(FakeIpPool::new("198.18.0.0/15".parse().unwrap(), 512));
        let engine = DnsEngine::new(pool.clone(), &[], Arc::new(DummyExchange));

        let mut q_a = Message::new();
        q_a.set_id(42);
        q_a.set_recursion_desired(true);
        q_a.add_query(Query::query(
            Name::from_utf8("www.google.com.").unwrap(),
            RecordType::A,
        ));
        let resp_bytes = engine
            .handle_tun_dns_packet(&q_a.to_vec().unwrap())
            .await
            .unwrap();
        let resp = Message::from_bytes(&resp_bytes).unwrap();
        assert_eq!(resp.response_code(), ResponseCode::NoError);
        assert_eq!(resp.answers().len(), 1);
        let RData::A(a_rec) = resp.answers()[0].data().unwrap() else {
            panic!("expected A record");
        };
        assert!(pool.is_fake_ip(IpAddr::V4(a_rec.0)));
        assert_eq!(
            pool.lookup_domain(a_rec.0).as_deref(),
            Some("www.google.com")
        );

        for rtype in [RecordType::AAAA, RecordType::HTTPS] {
            let mut q = Message::new();
            q.set_id(43);
            q.add_query(Query::query(
                Name::from_utf8("www.google.com.").unwrap(),
                rtype,
            ));
            let rb = engine
                .handle_tun_dns_packet(&q.to_vec().unwrap())
                .await
                .unwrap();
            let rm = Message::from_bytes(&rb).unwrap();
            assert_eq!(rm.response_code(), ResponseCode::NoError);
            assert!(rm.answers().is_empty());
        }
    }

    struct SplitHorizonMockExchange {
        corp_dns: SocketAddr,
        public_dns: SocketAddr,
    }

    fn make_a_reply(req_wire: &[u8], ip: Option<Ipv4Addr>) -> Vec<u8> {
        let req = Message::from_bytes(req_wire).unwrap();
        let mut resp = Message::new();
        let mut hdr = Header::response_from_request(req.header());
        hdr.set_recursion_available(true);
        if let Some(q) = req.queries().first() {
            resp.add_query(q.clone());
            if let Some(v4) = ip {
                hdr.set_response_code(ResponseCode::NoError);
                let mut rec = Record::from_rdata(q.name().clone(), 60, RData::A(A(v4)));
                rec.set_dns_class(DNSClass::IN);
                resp.add_answer(rec);
            } else {
                hdr.set_response_code(ResponseCode::NXDomain);
            }
        }
        resp.set_header(hdr);
        resp.to_vec().unwrap()
    }

    #[async_trait]
    impl ProtectedUdpExchange for SplitHorizonMockExchange {
        async fn exchange_udp(&self, server: SocketAddr, packet: &[u8]) -> Result<Vec<u8>> {
            let req = Message::from_bytes(packet)?;
            let dom = dns_name_to_domain(req.queries()[0].name());
            if server == self.corp_dns {
                match dom.as_str() {
                    "intranet.example.com" => Ok(make_a_reply(packet, Some(Ipv4Addr::new(10, 20, 30, 40)))),
                    "wiki.example.com" => Ok(make_a_reply(packet, Some(Ipv4Addr::new(10, 20, 30, 50)))),
                    "svc_agent.corp.example" => Ok(make_a_reply(packet, Some(Ipv4Addr::new(10, 20, 30, 60)))),
                    "app_node_01.internal.example" => Ok(make_a_reply(packet, Some(Ipv4Addr::new(10, 20, 30, 61)))),
                    "my-vps.example.com" => Ok(make_a_reply(packet, Some(Ipv4Addr::new(192, 0, 2, 99)))),
                    _ => Ok(make_a_reply(packet, None)),
                }
            } else if server == self.public_dns {
                match dom.as_str() {
                    "wiki.example.com" => Ok(make_a_reply(packet, Some(Ipv4Addr::new(198, 51, 100, 33)))),
                    "public-only.example.cn" => Ok(make_a_reply(packet, Some(Ipv4Addr::new(114, 114, 114, 114)))),
                    "my-vps.example.com" => Ok(make_a_reply(packet, Some(Ipv4Addr::new(203, 0, 113, 44)))),
                    _ => Ok(make_a_reply(packet, None)),
                }
            } else {
                bail!("unreachable mock server {}", server)
            }
        }
    }

    #[tokio::test]
    async fn test_corporate_intranet_split_horizon_dns_and_fallback() {
        let pool = Arc::new(FakeIpPool::new("198.18.0.0/15".parse().unwrap(), 512));
        let corp_dns: SocketAddr = "10.0.0.53:53".parse().unwrap();
        let public_dns: SocketAddr = "223.5.5.5:53".parse().unwrap();
        let mock = Arc::new(SplitHorizonMockExchange {
            corp_dns,
            public_dns,
        });
        let engine = DnsEngine::new(pool, &["223.5.5.5:53".to_string()], mock);
        engine.update_system_dns(
            vec![corp_dns],
            vec!["corp.example".to_string()],
            Vec::new(),
        );

        // 1. Intranet-only domain: public returns NXDOMAIN, corporate DNS resolves `10.20.30.40`
        let intra_ip = engine.resolve_direct_ip("intranet.example.com").await.unwrap();
        assert_eq!(intra_ip, IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40)));

        // 2. Split-horizon domain: public lookup (`resolve_real_ip`) MUST NOT poison `resolve_direct_ip`!
        let wiki_pub_ip = engine.resolve_real_ip("wiki.example.com").await.unwrap();
        assert_eq!(wiki_pub_ip, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 33)));
        let wiki_direct_ip = engine.resolve_direct_ip("wiki.example.com").await.unwrap();
        assert_eq!(wiki_direct_ip, IpAddr::V4(Ipv4Addr::new(10, 20, 30, 50)));
        // And `resolve_real_ip` remains unaffected by the corporate cache entry too!
        let wiki_pub_ip_again = engine.resolve_real_ip("wiki.example.com").await.unwrap();
        assert_eq!(
            wiki_pub_ip_again,
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 33))
        );

        // 3. Public-only domain where corporate DNS returns NXDOMAIN -> smoothly falls back to configured public DNS!
        let pub_ip = engine.resolve_direct_ip("public-only.example.cn").await.unwrap();
        assert_eq!(pub_ip, IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114)));

        // 4. Proxy server endpoint (`resolve_real_ip`) prefers configured public DNS over DHCP DNS!
        let vps_ip = engine.resolve_real_ip("my-vps.example.com").await.unwrap();
        assert_eq!(vps_ip, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 44)));
    }

    #[tokio::test]
    async fn test_underscore_domains_wire_encoding_and_direct_resolution() {
        for valid in [
            "svc_agent.corp.example",
            "app_node_01.internal.example",
            "end_.corp.example",
            "_srv.corp.example",
            "-legacy.corp.example",
            "my_dev_box",
        ] {
            let wire = build_a_query_wire(valid).expect("underscore/relaxed domain must encode");
            let parsed = Message::from_bytes(&wire).expect("encoded query must decode cleanly");
            assert_eq!(parsed.queries().len(), 1);
            assert_eq!(dns_name_to_domain(parsed.queries()[0].name()), valid);
        }

        assert!(build_a_query_wire("").is_err());
        assert!(build_a_query_wire("bad..corp.example").is_err());

        let pool = Arc::new(FakeIpPool::new("198.18.0.0/15".parse().unwrap(), 512));
        let corp_dns: SocketAddr = "10.0.0.53:53".parse().unwrap();
        let public_dns: SocketAddr = "223.5.5.5:53".parse().unwrap();
        let mock = Arc::new(SplitHorizonMockExchange {
            corp_dns,
            public_dns,
        });
        let engine = DnsEngine::new(pool.clone(), &["223.5.5.5:53".to_string()], mock);
        engine.update_system_dns(
            vec![corp_dns],
            vec!["corp.example".to_string()],
            Vec::new(),
        );

        // 1. TUN DNS Fake-IP allocation + reverse lookup works seamlessly for underscore domains
        let q_wire = build_a_query_wire("svc_agent.corp.example").unwrap();
        let resp_wire = engine.handle_tun_dns_packet(&q_wire).await.unwrap();
        let resp = Message::from_bytes(&resp_wire).unwrap();
        assert_eq!(resp.response_code(), ResponseCode::NoError);
        let RData::A(fake_a) = resp.answers()[0].data().unwrap() else {
            panic!("expected Fake-IP A record");
        };
        assert!(pool.is_fake_ip(IpAddr::V4(fake_a.0)));
        assert_eq!(
            pool.lookup_domain(fake_a.0).as_deref(),
            Some("svc_agent.corp.example")
        );

        // 2. Direct upstream DNS resolution succeeds for middle & multi-underscore domains
        let direct_ip = engine
            .resolve_direct_ip("svc_agent.corp.example")
            .await
            .unwrap();
        assert_eq!(direct_ip, IpAddr::V4(Ipv4Addr::new(10, 20, 30, 60)));

        let multi_ip = engine
            .resolve_direct_ip("app_node_01.internal.example")
            .await
            .unwrap();
        assert_eq!(multi_ip, IpAddr::V4(Ipv4Addr::new(10, 20, 30, 61)));
    }

    #[tokio::test]
    async fn test_tun_dns_fake_ip_filter_returns_real_ip() {
        let pool = Arc::new(FakeIpPool::new("198.18.0.0/15".parse().unwrap(), 512));
        let corp_dns: SocketAddr = "10.0.0.53:53".parse().unwrap();
        let public_dns: SocketAddr = "223.5.5.5:53".parse().unwrap();
        let mock = Arc::new(SplitHorizonMockExchange {
            corp_dns,
            public_dns,
        });
        let engine = DnsEngine::new(pool.clone(), &["223.5.5.5:53".to_string()], mock);
        engine.update_system_dns(
            vec![corp_dns],
            vec!["corp.example".to_string()],
            Vec::new(),
        );
        engine.update_fake_ip_filter(&[
            "svc_agent.corp.example".to_string(),
            "*.internal.example".to_string(),
        ]);

        // 1. Exact filter match -> returns real IPv4 `10.20.30.60`, NOT Fake-IP
        let q1 = build_a_query_wire("svc_agent.corp.example").unwrap();
        let r1 = Message::from_bytes(&engine.handle_tun_dns_packet(&q1).await.unwrap()).unwrap();
        assert_eq!(r1.response_code(), ResponseCode::NoError);
        let RData::A(a1) = r1.answers()[0].data().unwrap() else {
            panic!("expected real A record");
        };
        assert_eq!(a1.0, Ipv4Addr::new(10, 20, 30, 60));
        assert!(!pool.is_fake_ip(IpAddr::V4(a1.0)));

        // 2. Wildcard filter match -> returns real IPv4 `10.20.30.61`, NOT Fake-IP
        let q2 = build_a_query_wire("app_node_01.internal.example").unwrap();
        let r2 = Message::from_bytes(&engine.handle_tun_dns_packet(&q2).await.unwrap()).unwrap();
        assert_eq!(r2.response_code(), ResponseCode::NoError);
        let RData::A(a2) = r2.answers()[0].data().unwrap() else {
            panic!("expected real A record");
        };
        assert_eq!(a2.0, Ipv4Addr::new(10, 20, 30, 61));

        // 3. Unmatched domain still receives Fake-IP
        let q3 = build_a_query_wire("public-only.example.cn").unwrap();
        let r3 = Message::from_bytes(&engine.handle_tun_dns_packet(&q3).await.unwrap()).unwrap();
        let RData::A(a3) = r3.answers()[0].data().unwrap() else {
            panic!("expected Fake-IP A record");
        };
        assert!(pool.is_fake_ip(IpAddr::V4(a3.0)));

        // 4. Filtered domain with NXDOMAIN returns NXDomain cleanly (no recursion, no Fake-IP)
        let q4 = build_a_query_wire("missing_svc.internal.example").unwrap();
        let r4 = Message::from_bytes(&engine.handle_tun_dns_packet(&q4).await.unwrap()).unwrap();
        assert_eq!(r4.response_code(), ResponseCode::NXDomain);
        assert!(r4.answers().is_empty());
    }

    struct PolicyUdpHostMockExchange {
        public_dns: SocketAddr,
        custom_policy_dns: SocketAddr,
    }

    #[async_trait]
    impl ProtectedUdpExchange for PolicyUdpHostMockExchange {
        async fn exchange_udp(&self, server: SocketAddr, packet: &[u8]) -> Result<Vec<u8>> {
            let req = Message::from_bytes(packet)?;
            let dom = dns_name_to_domain(req.queries()[0].name());
            if server == self.public_dns {
                match dom.as_str() {
                    "dns-api.provider.example" => {
                        Ok(make_a_reply(packet, Some(Ipv4Addr::new(198, 51, 100, 10))))
                    }
                    _ => Ok(make_a_reply(packet, None)),
                }
            } else if server == self.custom_policy_dns {
                match dom.as_str() {
                    "node-a.edge.example" => {
                        Ok(make_a_reply(packet, Some(Ipv4Addr::new(203, 0, 113, 88))))
                    }
                    _ => Ok(make_a_reply(packet, None)),
                }
            } else {
                bail!("unexpected UDP server {}", server)
            }
        }
    }

    #[tokio::test]
    async fn test_nameserver_policy_hostname_port_udp_resolver() {
        assert_eq!(
            parse_single_resolver("dns-api.provider.example:22850"),
            Some(UpstreamResolver::UdpHost(
                "dns-api.provider.example".to_string(),
                22850
            ))
        );
        assert_eq!(
            parse_single_resolver("udp://dns-api.provider.example:22850#DIRECT"),
            Some(UpstreamResolver::UdpHost(
                "dns-api.provider.example".to_string(),
                22850
            ))
        );
        assert_eq!(
            parse_single_resolver("https://doh.provider.example/dns-query#DIRECT"),
            Some(UpstreamResolver::Doh(
                "https://doh.provider.example/dns-query".to_string()
            ))
        );
        assert_eq!(parse_single_resolver("tls://dns.provider.example:853"), None);

        let pool = Arc::new(FakeIpPool::new("198.18.0.0/15".parse().unwrap(), 512));
        let public_dns: SocketAddr = "223.5.5.5:53".parse().unwrap();
        let custom_policy_dns: SocketAddr = "198.51.100.10:22850".parse().unwrap();
        let mock = Arc::new(PolicyUdpHostMockExchange {
            public_dns,
            custom_policy_dns,
        });
        let engine = DnsEngine::new(pool, &["223.5.5.5:53".to_string()], mock);
        let mut policies = HashMap::new();
        policies.insert(
            "*.edge.example".to_string(),
            "dns-api.provider.example:22850".to_string(),
        );
        engine.update_policies(&policies);

        // `node-a.edge.example` returns NXDOMAIN on public DNS, but resolves via bootstrapped
        // hostname:port UDP policy resolver `dns-api.provider.example:22850` -> `198.51.100.10:22850`!
        let ip = engine.resolve_real_ip("node-a.edge.example").await.unwrap();
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88)));
    }
}
