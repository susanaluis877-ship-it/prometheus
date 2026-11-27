pub mod fake_ip;

pub use fake_ip::{normalize_domain, FakeIpPool};

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use hickory_proto::op::{Header, Message, MessageType, OpCode, Query, ResponseCode};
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

#[derive(Debug, Clone)]
enum UpstreamResolver {
    Udp(SocketAddr),
    Doh(String),
}

pub struct DnsEngine {
    fake_pool: Arc<FakeIpPool>,
    resolvers: RwLock<Vec<UpstreamResolver>>,
    policies: RwLock<Vec<(String, UpstreamResolver)>>,
    cache: Mutex<LruCache<String, (IpAddr, Instant)>>,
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

        let domain = normalize_domain(&first_q.name().to_utf8());
        match first_q.query_type() {
            RecordType::A => {
                let ip = if domain == "localhost" {
                    Ipv4Addr::LOCALHOST
                } else {
                    self.fake_pool.allocate_or_get(&domain)
                };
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
                let resolvers = self.resolvers.read().clone();
                for res in resolvers {
                    if let Ok(reply) = self.query_resolver(&res, raw_query, true).await {
                        return Ok(reply);
                    }
                }
                header.set_response_code(ResponseCode::ServFail);
                resp.set_header(header);
                Ok(resp.to_vec()?)
            }
        }
    }

    /// Resolves a real hostname to `IpAddr`, honoring subscription `nameserver-policy` and DoH fallback.
    pub async fn resolve_real_ip(&self, host: &str) -> Result<IpAddr> {
        self.resolve_real_ip_inner(host, true).await
    }

    async fn resolve_real_ip_inner(&self, host: &str, allow_policy_doh: bool) -> Result<IpAddr> {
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

        {
            let mut cache = self.cache.lock();
            if let Some((ip, exp)) = cache.get(&domain).copied() {
                if Instant::now() < exp {
                    return Ok(ip);
                }
                cache.pop(&domain);
            }
        }

        let wire = build_a_query_wire(&domain)?;

        // 1. Check domain-specific `nameserver-policy` (e.g. `*.bestvmr.com` -> custom AliDNS DoH)
        if allow_policy_doh {
            let matched_policy = {
                let guard = self.policies.read();
                guard
                    .iter()
                    .find(|(pat, _)| domain_matches_policy(pat, &domain))
                    .map(|(_, r)| r.clone())
            };
            if let Some(pol_res) = matched_policy {
                if let Ok(raw_resp) = self.query_resolver(&pol_res, &wire, false).await {
                    if let Some((ip, ttl)) = extract_first_ipv4(&raw_resp) {
                        self.cache.lock().put(domain, (ip, Instant::now() + ttl));
                        return Ok(ip);
                    }
                }
            }
        }

        // 2. Try configured resolvers + built-in AliDNS & DNSPod DoH fallback when UDP :53 is blocked
        let mut resolvers = self.resolvers.read().clone();
        if !resolvers
            .iter()
            .any(|r| matches!(r, UpstreamResolver::Doh(_)))
        {
            resolvers.insert(0, UpstreamResolver::Doh(DEFAULT_ALIDNS_DOH.to_string()));
        }
        resolvers.push(UpstreamResolver::Doh(DEFAULT_DNSPOD_DOH.to_string()));

        for res in resolvers {
            if let Ok(raw_resp) = self.query_resolver(&res, &wire, false).await {
                if let Some((ip, ttl)) = extract_first_ipv4(&raw_resp) {
                    self.cache.lock().put(domain, (ip, Instant::now() + ttl));
                    return Ok(ip);
                }
            }
        }

        // 3. Last-resort OS resolver (filtering out Fake-IP ranges such as Surge/Clash 198.18.0.0/15)
        let lookup = tokio::net::lookup_host((trimmed, 0))
            .await
            .with_context(|| format!("DNS 解析失败: {}", domain))?;
        for sock_addr in lookup {
            let ip = sock_addr.ip();
            if !self.fake_pool.is_fake_ip(ip) {
                self.cache
                    .lock()
                    .put(domain, (ip, Instant::now() + Duration::from_secs(60)));
                return Ok(ip);
            }
        }

        bail!("无法解析域名真实 IP: {}", host)
    }

    async fn query_resolver(
        &self,
        resolver: &UpstreamResolver,
        wire: &[u8],
        _raw_passthrough: bool,
    ) -> Result<Vec<u8>> {
        match resolver {
            UpstreamResolver::Udp(sa) => self.udp_exchange.exchange_udp(*sa, wire).await,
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
                        if let Ok(ip) = h.parse::<IpAddr>() {
                            Some(ip)
                        } else {
                            let norm_h = normalize_domain(h);
                            let cached_boot = {
                                let mut c = self.cache.lock();
                                c.get(&norm_h).and_then(|(ip, exp)| {
                                    if Instant::now() < *exp {
                                        Some(*ip)
                                    } else {
                                        None
                                    }
                                })
                            };
                            if let Some(ip) = cached_boot {
                                Some(ip)
                            } else {
                                let boot_wire = build_a_query_wire(&norm_h)?;
                                let mut resolved_boot = None;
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
                                            self.cache
                                                .lock()
                                                .put(norm_h, (ip, Instant::now() + ttl));
                                            resolved_boot = Some(ip);
                                            break;
                                        }
                                    }
                                }
                                resolved_boot
                            }
                        }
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

fn build_a_query_wire(domain: &str) -> Result<Vec<u8>> {
    let name = Name::from_utf8(format!("{}.", domain)).context("无效的域名")?;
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
    if let Some(rest) = pat.strip_prefix("+.") {
        domain == rest || domain.ends_with(&format!(".{}", rest))
    } else if let Some(rest) = pat.strip_prefix("*.") {
        domain.ends_with(&format!(".{}", rest))
    } else {
        domain == pat
    }
}

fn parse_single_resolver(raw: &str) -> Option<UpstreamResolver> {
    let trimmed = raw.trim();
    if trimmed.starts_with("https://") {
        Some(UpstreamResolver::Doh(trimmed.to_string()))
    } else if let Ok(sa) = SocketAddr::from_str(trimmed) {
        Some(UpstreamResolver::Udp(sa))
    } else if let Ok(ip) = IpAddr::from_str(trimmed) {
        Some(UpstreamResolver::Udp(SocketAddr::new(ip, 53)))
    } else {
        None
    }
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
}
