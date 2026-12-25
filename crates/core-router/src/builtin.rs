//! High-precision, zero-DNS-leak Built-in Ruleset Database (`Loyalsoldier` curated GeoSite & GeoIP).
//!
//! Design invariants:
//! 1. Ships with compressed baseline rulesets embedded at compile time (`assets/*.zz`) so fresh
//!    installs work 100% offline out of the box.
//! 2. Supports atomic online hot-reload into `<config_dir>/rulesets/` with strict entry-count
//!    thresholds and anti-pollution canary checks (ensuring foreign domains/IPs like `claude.ai`,
//!    `google.com`, `1.1.1.1`, `8.8.8.8` can never be misclassified into `CN` direct lists).
//! 3. Lookups are allocation-free (`O(label_count)` `&str` slice probes for domains, `O(log N)`
//!    merged interval binary search for IPv4/IPv6 CIDRs).

use anyhow::{bail, Context, Result};
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{BufRead, BufReader, Cursor, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const EMBEDDED_GEOIP_CN_ZZ: &[u8] = include_bytes!("../assets/geoip-cn.txt.zz");
const EMBEDDED_GEOSITE_CN_ZZ: &[u8] = include_bytes!("../assets/geosite-cn.txt.zz");
const EMBEDDED_APPLE_CN_ZZ: &[u8] = include_bytes!("../assets/geosite-apple-cn.txt.zz");
const EMBEDDED_ADS_ZZ: &[u8] = include_bytes!("../assets/geosite-ads.txt.zz");

const FOREIGN_DOMAIN_CANARIES: &[&str] = &[
    "claude.ai",
    "api.anthropic.com",
    "www.google.com",
    "dl.google.com",
    "update.googleapis.com",
    "api.openai.com",
    "github.com",
    "x.com",
    "telegram.org",
];

/// Overseas Google/Alphabet root domains partially present in upstream Loyalsoldier `geosite-cn`
/// via legacy China-CDN `full:` entries (e.g. `dl.google.com`, `update.googleapis.com`,
/// `redirector.gvt1.com`). Stripping them by exact domain suffix keeps `gcloud-cli`, Homebrew,
/// Android SDK, and TLS handshakes routed through the user's proxy instead of broken CN direct paths.
const GEOSITE_CN_EXCLUDED_FOREIGN_ROOTS: &[&str] = &[
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "gvt1.com",
    "gvt2.com",
    "pki.goog",
    "youtubeeducation.com",
];

const FOREIGN_IP_CANARIES: &[IpAddr] = &[
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
    IpAddr::V4(Ipv4Addr::new(149, 154, 167, 50)),
    IpAddr::V4(Ipv4Addr::new(104, 18, 0, 1)),
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuiltinRulesetStatus {
    pub source_label: String,
    pub updated_at_ms: Option<u64>,
    pub geoip_cn_count: usize,
    pub geosite_cn_count: usize,
    pub apple_cn_count: usize,
    pub ads_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedRulesetMeta {
    updated_at_ms: u64,
    source_label: String,
}

/// Compact, zero-per-entry-allocation domain matcher backed by a single flat ASCII byte arena
/// and sorted `(offset, len)` span tables. Cuts RAM by ~5x compared to `HashSet<String>` (vital
/// for staying well under iOS `NEPacketTunnelProvider`'s 50 MB Jetsam memory ceiling).
#[derive(Debug, Clone, Default)]
pub struct DomainSetMatcher {
    arena: Box<[u8]>,
    exact: Box<[(u32, u16)]>,
    suffix: Box<[(u32, u16)]>,
    total_entries: usize,
}

impl DomainSetMatcher {
    pub fn parse_from_text(text: &str) -> Self {
        Self::parse_from_reader(Cursor::new(text.as_bytes()), |_| true).unwrap_or_default()
    }

    pub fn parse_from_text_filtered<F: FnMut(&str) -> bool>(text: &str, allow_line: F) -> Self {
        Self::parse_from_reader(Cursor::new(text.as_bytes()), allow_line).unwrap_or_default()
    }

    /// Streams lines directly from a `BufRead` (e.g. `BufReader<ZlibDecoder>`) into the compact
    /// ASCII arena without allocating an intermediate multi-megabyte `String`.
    pub fn parse_from_reader<R: BufRead, F: FnMut(&str) -> bool>(
        mut reader: R,
        mut allow_line: F,
    ) -> Result<Self> {
        let mut arena: Vec<u8> = Vec::with_capacity(64 * 1024);
        let mut exact: Vec<(u32, u16)> = Vec::new();
        let mut suffix: Vec<(u32, u16)> = Vec::new();
        let mut raw_line = String::with_capacity(128);

        loop {
            raw_line.clear();
            let n = reader.read_line(&mut raw_line).context("读取域名规则流失败")?;
            if n == 0 {
                break;
            }
            if !allow_line(&raw_line) {
                continue;
            }
            let Some((is_exact, trimmed)) = parse_domain_rule_line(&raw_line) else {
                continue;
            };
            if trimmed.len() > u16::MAX as usize || arena.len() + trimmed.len() > u32::MAX as usize
            {
                continue;
            }
            let off = arena.len() as u32;
            arena.extend(trimmed.bytes().map(|b| b.to_ascii_lowercase()));
            let span = (off, trimmed.len() as u16);
            if is_exact {
                exact.push(span);
            } else {
                suffix.push(span);
            }
        }

        fn slice_of<'a>(a: &'a [u8], (off, len): (u32, u16)) -> &'a [u8] {
            let start = off as usize;
            &a[start..start + len as usize]
        }

        exact.sort_unstable_by(|&a, &b| slice_of(&arena, a).cmp(slice_of(&arena, b)));
        exact.dedup_by(|a, b| slice_of(&arena, *a) == slice_of(&arena, *b));

        suffix.sort_unstable_by(|&a, &b| slice_of(&arena, a).cmp(slice_of(&arena, b)));
        suffix.dedup_by(|a, b| slice_of(&arena, *a) == slice_of(&arena, *b));

        let total_entries = exact.len() + suffix.len();
        Ok(Self {
            arena: arena.into_boxed_slice(),
            exact: exact.into_boxed_slice(),
            suffix: suffix.into_boxed_slice(),
            total_entries,
        })
    }

    /// Streams a compressed or plain domain list using ~8 KB RAM solely to count valid entries
    /// (so disabled rulesets like `geosite-ads` keep accurate counts with 0 MB steady heap).
    pub fn count_from_reader<R: BufRead>(mut reader: R) -> Result<usize> {
        let mut count = 0usize;
        let mut raw_line = String::with_capacity(128);
        loop {
            raw_line.clear();
            let n = reader.read_line(&mut raw_line).context("统计域名规则流失败")?;
            if n == 0 {
                break;
            }
            if parse_domain_rule_line(&raw_line).is_some() {
                count += 1;
            }
        }
        Ok(count)
    }

    #[inline]
    fn contains_span(&self, spans: &[(u32, u16)], needle: &[u8]) -> bool {
        spans
            .binary_search_by(|&(off, len)| {
                let start = off as usize;
                self.arena[start..start + len as usize].cmp(needle)
            })
            .is_ok()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.total_entries
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.total_entries == 0
    }

    /// Zero-allocation domain lookup checking exact match first, then walking parent labels.
    #[inline]
    pub fn matches(&self, norm_domain: &str) -> bool {
        if norm_domain.is_empty() {
            return false;
        }
        let bytes = norm_domain.as_bytes();
        if self.contains_span(&self.exact, bytes) || self.contains_span(&self.suffix, bytes) {
            return true;
        }
        let mut cur = norm_domain;
        while let Some((_, parent)) = cur.split_once('.') {
            if self.contains_span(&self.suffix, parent.as_bytes()) {
                return true;
            }
            cur = parent;
        }
        false
    }
}

#[derive(Debug, Clone, Default)]
pub struct CidrSetMatcher {
    v4_ranges: Vec<(u32, u32)>,
    v6_ranges: Vec<(u128, u128)>,
    raw_cidr_count: usize,
}

impl CidrSetMatcher {
    pub fn parse_from_text(text: &str) -> Result<Self> {
        Self::parse_from_reader(Cursor::new(text.as_bytes()))
    }

    pub fn parse_from_reader<R: BufRead>(mut reader: R) -> Result<Self> {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        let mut count = 0usize;
        let mut raw_line = String::with_capacity(64);

        loop {
            raw_line.clear();
            let n = reader.read_line(&mut raw_line).context("读取 CIDR 规则流失败")?;
            if n == 0 {
                break;
            }
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let net: IpNet = line
                .parse()
                .with_context(|| format!("无效的 CIDR 规则行: '{}'", line))?;
            count += 1;
            match net {
                IpNet::V4(n4) => {
                    v4.push((u32::from(n4.network()), u32::from(n4.broadcast())));
                }
                IpNet::V6(n6) => {
                    v6.push((u128::from(n6.network()), u128::from(n6.broadcast())));
                }
            }
        }

        Ok(Self {
            v4_ranges: merge_u32_intervals(v4),
            v6_ranges: merge_u128_intervals(v6),
            raw_cidr_count: count,
        })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.raw_cidr_count
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.raw_cidr_count == 0
    }

    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let val = u32::from(v4);
                let idx = self.v4_ranges.partition_point(|&(start, _)| start <= val);
                idx > 0 && val <= self.v4_ranges[idx - 1].1
            }
            IpAddr::V6(v6) => {
                let val = u128::from(v6);
                let idx = self.v6_ranges.partition_point(|&(start, _)| start <= val);
                idx > 0 && val <= self.v6_ranges[idx - 1].1
            }
        }
    }
}

enum AdsRulesetSource {
    Embedded,
    CachedFile(PathBuf),
    Preloaded(DomainSetMatcher),
}

pub struct BuiltinRulesetDb {
    pub geoip_cn: CidrSetMatcher,
    pub geosite_cn: DomainSetMatcher,
    pub apple_cn: DomainSetMatcher,
    ads_source: AdsRulesetSource,
    ads_lazy: OnceLock<DomainSetMatcher>,
    pub status: BuiltinRulesetStatus,
}

static EMBEDDED_BASELINE: OnceLock<std::sync::Arc<BuiltinRulesetDb>> = OnceLock::new();

impl BuiltinRulesetDb {
    /// Checks `CATEGORY-ADS` lazily: `geosite-ads.txt.zz` (~200k entries, ~6 MB compiled RAM) is
    /// ONLY decompressed and indexed if `reject_ads` is actually enabled, saving ~10 MB peak RAM
    /// inside iOS `NEPacketTunnelProvider`'s 50 MB Jetsam ceiling.
    #[inline]
    pub fn matches_ads(&self, norm_domain: &str) -> bool {
        match &self.ads_source {
            AdsRulesetSource::Preloaded(m) => m.matches(norm_domain),
            AdsRulesetSource::Embedded => self
                .ads_lazy
                .get_or_init(|| {
                    let reader = BufReader::new(ZlibDecoder::new(EMBEDDED_ADS_ZZ));
                    DomainSetMatcher::parse_from_reader(reader, |_| true).unwrap_or_default()
                })
                .matches(norm_domain),
            AdsRulesetSource::CachedFile(path) => self
                .ads_lazy
                .get_or_init(|| {
                    fs::File::open(path)
                        .ok()
                        .and_then(|f| {
                            let reader = BufReader::new(ZlibDecoder::new(f));
                            DomainSetMatcher::parse_from_reader(reader, |_| true).ok()
                        })
                        .unwrap_or_else(|| {
                            let reader = BufReader::new(ZlibDecoder::new(EMBEDDED_ADS_ZZ));
                            DomainSetMatcher::parse_from_reader(reader, |_| true)
                                .unwrap_or_default()
                        })
                })
                .matches(norm_domain),
        }
    }

    /// Returns the shared compile-time embedded baseline ruleset (stream-parsed once per process
    /// with lazy `CATEGORY-ADS` loading for minimal memory footprint).
    pub fn embedded_baseline() -> std::sync::Arc<Self> {
        EMBEDDED_BASELINE
            .get_or_init(|| {
                let geoip_cn = CidrSetMatcher::parse_from_reader(BufReader::new(ZlibDecoder::new(
                    EMBEDDED_GEOIP_CN_ZZ,
                )))
                .expect("embedded geoip-cn");
                let geosite_cn = DomainSetMatcher::parse_from_reader(
                    BufReader::new(ZlibDecoder::new(EMBEDDED_GEOSITE_CN_ZZ)),
                    |l| !is_excluded_foreign_cn_line(l) && is_allowed_apple_cn_line(l),
                )
                .expect("embedded geosite-cn");
                let apple_cn = DomainSetMatcher::parse_from_reader(
                    BufReader::new(ZlibDecoder::new(EMBEDDED_APPLE_CN_ZZ)),
                    is_allowed_apple_cn_line,
                )
                .expect("embedded geosite-apple-cn");
                let ads_count = DomainSetMatcher::count_from_reader(BufReader::new(
                    ZlibDecoder::new(EMBEDDED_ADS_ZZ),
                ))
                .expect("embedded geosite-ads count");

                let db = Self::verify_and_build(
                    geoip_cn,
                    geosite_cn,
                    apple_cn,
                    AdsRulesetSource::Embedded,
                    ads_count,
                    "内置权威基准库 (Loyalsoldier)".to_string(),
                    None,
                )
                .expect("embedded baseline rulesets must pass verification");
                std::sync::Arc::new(db)
            })
            .clone()
    }

    /// Loads updated rulesets from `<ruleset_dir>` if present and valid; otherwise falls back to
    /// the embedded baseline without failing startup.
    pub fn load_from_dir_or_embedded(ruleset_dir: Option<&Path>) -> std::sync::Arc<Self> {
        if let Some(dir) = ruleset_dir {
            if let Ok(custom) = Self::try_load_cached_dir(dir) {
                return std::sync::Arc::new(custom);
            }
        }
        Self::embedded_baseline()
    }

    fn try_load_cached_dir(dir: &Path) -> Result<Self> {
        let meta_bytes = fs::read(dir.join("meta.json"))?;
        let meta: PersistedRulesetMeta = serde_json::from_slice(&meta_bytes)?;

        let geoip_cn = CidrSetMatcher::parse_from_reader(BufReader::new(ZlibDecoder::new(
            fs::File::open(dir.join("geoip-cn.txt.zz"))?,
        )))?;
        let geosite_cn = DomainSetMatcher::parse_from_reader(
            BufReader::new(ZlibDecoder::new(fs::File::open(
                dir.join("geosite-cn.txt.zz"),
            )?)),
            |l| !is_excluded_foreign_cn_line(l) && is_allowed_apple_cn_line(l),
        )?;
        let apple_cn = DomainSetMatcher::parse_from_reader(
            BufReader::new(ZlibDecoder::new(fs::File::open(
                dir.join("geosite-apple-cn.txt.zz"),
            )?)),
            is_allowed_apple_cn_line,
        )?;
        let ads_path = dir.join("geosite-ads.txt.zz");
        let ads_count = DomainSetMatcher::count_from_reader(BufReader::new(ZlibDecoder::new(
            fs::File::open(&ads_path)?,
        )))?;

        Self::verify_and_build(
            geoip_cn,
            geosite_cn,
            apple_cn,
            AdsRulesetSource::CachedFile(ads_path),
            ads_count,
            meta.source_label,
            Some(meta.updated_at_ms),
        )
    }

    /// Validates, compiles, and atomically persists freshly downloaded upstream ruleset texts.
    pub fn compile_verify_and_persist(
        geoip_txt: &str,
        cn_txt: &str,
        apple_txt: &str,
        ads_txt: &str,
        source_label: String,
        updated_at_ms: u64,
        ruleset_dir: &Path,
    ) -> Result<Self> {
        let mut compiled = Self::compile_and_verify(
            geoip_txt,
            cn_txt,
            apple_txt,
            ads_txt,
            source_label.clone(),
            Some(updated_at_ms),
        )?;

        fs::create_dir_all(ruleset_dir).context("创建规则库缓存目录失败")?;
        core_config::fix_user_ownership_if_root(ruleset_dir);
        write_atomic_zz(&ruleset_dir.join("geoip-cn.txt.zz"), geoip_txt.as_bytes())?;
        write_atomic_zz(&ruleset_dir.join("geosite-cn.txt.zz"), cn_txt.as_bytes())?;
        write_atomic_zz(
            &ruleset_dir.join("geosite-apple-cn.txt.zz"),
            apple_txt.as_bytes(),
        )?;
        let ads_path = ruleset_dir.join("geosite-ads.txt.zz");
        write_atomic_zz(&ads_path, ads_txt.as_bytes())?;

        let meta = PersistedRulesetMeta {
            updated_at_ms,
            source_label,
        };
        let meta_json = serde_json::to_vec_pretty(&meta)?;
        core_config::write_file_atomic_preserving_user(&ruleset_dir.join("meta.json"), &meta_json)?;

        // Drop preloaded ads arena once safely persisted so disabled ads stay lazy in RAM
        compiled.ads_source = AdsRulesetSource::CachedFile(ads_path);
        compiled.ads_lazy = OnceLock::new();
        Ok(compiled)
    }

    pub fn compile_and_verify(
        geoip_txt: &str,
        cn_txt: &str,
        apple_txt: &str,
        ads_txt: &str,
        source_label: String,
        updated_at_ms: Option<u64>,
    ) -> Result<Self> {
        let geoip_cn = CidrSetMatcher::parse_from_text(geoip_txt)?;
        let geosite_cn = DomainSetMatcher::parse_from_text_filtered(cn_txt, |l| {
            !is_excluded_foreign_cn_line(l) && is_allowed_apple_cn_line(l)
        });
        let apple_cn =
            DomainSetMatcher::parse_from_text_filtered(apple_txt, is_allowed_apple_cn_line);
        let ads = DomainSetMatcher::parse_from_text(ads_txt);
        let ads_count = ads.len();

        Self::verify_and_build(
            geoip_cn,
            geosite_cn,
            apple_cn,
            AdsRulesetSource::Preloaded(ads),
            ads_count,
            source_label,
            updated_at_ms,
        )
    }

    fn verify_and_build(
        geoip_cn: CidrSetMatcher,
        geosite_cn: DomainSetMatcher,
        apple_cn: DomainSetMatcher,
        ads_source: AdsRulesetSource,
        ads_count: usize,
        source_label: String,
        updated_at_ms: Option<u64>,
    ) -> Result<Self> {
        // 1. Sanity threshold checks against truncated / hijacked responses
        if geoip_cn.len() < 5_000 {
            bail!(
                "GEOIP-CN 规则条目数异常偏少 ({} < 5000)，已拒绝加载以防污染",
                geoip_cn.len()
            );
        }
        if geosite_cn.len() < 40_000 {
            bail!(
                "GEOSITE-CN 规则条目数异常偏少 ({} < 40000)，已拒绝加载以防污染",
                geosite_cn.len()
            );
        }
        if apple_cn.len() < 50 {
            bail!(
                "APPLE-CN 规则条目数异常偏少 ({} < 50)，已拒绝加载",
                apple_cn.len()
            );
        }
        if ads_count < 20_000 {
            bail!(
                "CATEGORY-ADS 规则条目数异常偏少 ({} < 20000)，已拒绝加载",
                ads_count
            );
        }

        // 2. Anti-pollution canary verification: core foreign services MUST NEVER match CN direct sets!
        for &canary in FOREIGN_DOMAIN_CANARIES {
            if geosite_cn.matches(canary) || apple_cn.matches(canary) {
                bail!(
                    "规则库防污染哨兵告警：海外核心域名 '{}' 被误纳入大陆直连集，已中止加载",
                    canary
                );
            }
        }
        for &ip_canary in FOREIGN_IP_CANARIES {
            if geoip_cn.contains(ip_canary) {
                bail!(
                    "规则库防污染哨兵告警：海外/Anycast IP '{}' 被误纳入 GEOIP-CN，已中止加载",
                    ip_canary
                );
            }
        }

        let status = BuiltinRulesetStatus {
            source_label,
            updated_at_ms,
            geoip_cn_count: geoip_cn.len(),
            geosite_cn_count: geosite_cn.len(),
            apple_cn_count: apple_cn.len(),
            ads_count,
        };

        Ok(Self {
            geoip_cn,
            geosite_cn,
            apple_cn,
            ads_source,
            ads_lazy: OnceLock::new(),
            status,
        })
    }
}

/// Checks whether a normalized domain belongs to China TLDs (`.cn`, `.中国`, `.中國`) or `geosite_cn`.
#[inline]
pub fn is_explicit_cn_domain(norm_domain: &str, db: &BuiltinRulesetDb) -> bool {
    if norm_domain == "cn"
        || norm_domain.ends_with(".cn")
        || norm_domain.ends_with(".xn--fiqs8s")
        || norm_domain.ends_with(".xn--fiqz9s")
    {
        return true;
    }
    db.geosite_cn.matches(norm_domain)
}

/// Checks whether an IP or domain belongs to private LAN / CGNAT / mDNS local scope (`PRIVATE-NET`).
/// Note: Intentionally excludes `198.18.0.0/15` (Fake-IP pool) so un-reversed Fake-IPs never leak to DIRECT!
#[inline]
pub fn is_private_lan_target(norm_domain: Option<&str>, dst_ip: Option<IpAddr>) -> bool {
    if let Some(ip) = dst_ip {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                if v4.is_private()
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
                {
                    return true;
                }
            }
            IpAddr::V6(v6) => {
                if v6.is_loopback()
                    || (v6.segments()[0] & 0xfe00) == 0xfc00
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
                {
                    return true;
                }
            }
        }
    }
    if let Some(d) = norm_domain {
        if !d.contains('.')
            || d == "local"
            || d.ends_with(".local")
            || d == "lan"
            || d.ends_with(".lan")
            || d == "corp"
            || d.ends_with(".corp")
            || d.ends_with(".internal")
            || d.ends_with(".intranet")
            || d.ends_with(".home.arpa")
            || d.ends_with(".localdomain")
            || d == "router.asus.com"
        {
            return true;
        }
    }
    false
}

#[inline]
fn parse_domain_rule_line(raw_line: &str) -> Option<(bool, &str)> {
    let line = raw_line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    // Strip trailing attributes like `@cn` if present
    let token = line.split_whitespace().next().unwrap_or(line);
    let (is_exact, raw_domain) = if let Some(rest) = token.strip_prefix("full:") {
        (true, rest)
    } else if token.starts_with("regexp:") || token.starts_with("keyword:") {
        // Intentionally skip regex rules to guarantee deterministic lookup & zero ReDoS
        return None;
    } else {
        let cleaned = token
            .strip_prefix("domain:")
            .or_else(|| token.strip_prefix("+."))
            .or_else(|| token.strip_prefix('.'))
            .unwrap_or(token);
        (false, cleaned)
    };

    let trimmed = raw_domain.trim().trim_end_matches('.');
    if trimmed.is_empty() || (!is_exact && trimmed.contains('*')) {
        return None;
    }
    Some((is_exact, trimmed))
}

/// Strips Siri / Apple Intelligence endpoints so `APPLE-CN -> DIRECT` accelerates App Store & OS
/// updates without breaking overseas Apple Intelligence.
#[inline]
fn is_allowed_apple_cn_line(raw_line: &str) -> bool {
    let low = raw_line.trim().to_ascii_lowercase();
    !low.contains("guzzoni")
        && !low.contains("siri.apple.com")
        && !low.contains("swallow")
        && !low.contains("apple-relay")
        && !low.contains("smoot.apple.com")
}

fn is_excluded_foreign_cn_line(raw_line: &str) -> bool {
    let line = raw_line.trim();
    if line.is_empty() || line.starts_with('#') {
        return false;
    }
    let token = line.split_whitespace().next().unwrap_or(line);
    let cleaned = token
        .strip_prefix("full:")
        .or_else(|| token.strip_prefix("domain:"))
        .or_else(|| token.strip_prefix("+."))
        .or_else(|| token.strip_prefix('.'))
        .unwrap_or(token);
    let d = normalize_host(cleaned);
    if d.is_empty() {
        return false;
    }
    GEOSITE_CN_EXCLUDED_FOREIGN_ROOTS
        .iter()
        .any(|&root| d == root || d.ends_with(&format!(".{}", root)))
}

fn normalize_host(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn write_atomic_zz(dest: &Path, raw: &[u8]) -> Result<()> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
    enc.write_all(raw)?;
    let compressed = enc.finish()?;
    core_config::write_file_atomic_preserving_user(dest, &compressed)?;
    Ok(())
}

fn merge_u32_intervals(mut v: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    if v.is_empty() {
        return v;
    }
    v.sort_unstable_by_key(|&(s, _)| s);
    let mut merged = Vec::with_capacity(v.len());
    let mut cur = v[0];
    for &(s, e) in &v[1..] {
        if s <= cur.1.saturating_add(1) {
            if e > cur.1 {
                cur.1 = e;
            }
        } else {
            merged.push(cur);
            cur = (s, e);
        }
    }
    merged.push(cur);
    merged
}

fn merge_u128_intervals(mut v: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    if v.is_empty() {
        return v;
    }
    v.sort_unstable_by_key(|&(s, _)| s);
    let mut merged = Vec::with_capacity(v.len());
    let mut cur = v[0];
    for &(s, e) in &v[1..] {
        if s <= cur.1.saturating_add(1) {
            if e > cur.1 {
                cur.1 = e;
            }
        } else {
            merged.push(cur);
            cur = (s, e);
        }
    }
    merged.push(cur);
    merged
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_embedded_baseline_loads_and_matches_accurately() {
        let db = BuiltinRulesetDb::embedded_baseline();
        assert!(db.status.geoip_cn_count >= 8_000);
        assert!(db.status.geosite_cn_count >= 80_000);
        assert!(db.status.apple_cn_count >= 100);
        assert!(db.status.ads_count >= 100_000);

        // Explicit CN domains match
        assert!(is_explicit_cn_domain("www.taobao.com", &db));
        assert!(is_explicit_cn_domain("api.bilibili.com", &db));
        assert!(is_explicit_cn_domain("gov.cn", &db));

        // Apple CN exact CDN matches without polluting Apple Intelligence / overseas subdomains!
        assert!(db.apple_cn.matches("a1.mzstatic.com"));
        assert!(!db.apple_cn.matches("apple-relay.apple.com"));
        assert!(!db.apple_cn.matches("guzzoni.apple.com"));
        assert!(!db.apple_cn.matches("tv.apple.com"));
        assert!(!is_explicit_cn_domain("claude.ai", &db));
        assert!(!is_explicit_cn_domain("www.google.com", &db));
        assert!(!is_explicit_cn_domain("dl.google.com", &db));
        assert!(!is_explicit_cn_domain("dl.l.google.com", &db));
        assert!(!is_explicit_cn_domain("update.googleapis.com", &db));
        assert!(!is_explicit_cn_domain("fonts.gstatic.com", &db));
        assert!(!is_explicit_cn_domain("redirector.gvt1.com", &db));

        // Explicit CN IPv4 matches; foreign/anycast IPv4 does NOT match
        assert!(db.geoip_cn.contains("223.5.5.5".parse().unwrap()));
        assert!(db.geoip_cn.contains("114.114.114.114".parse().unwrap()));
        assert!(!db.geoip_cn.contains("198.51.100.41".parse().unwrap()));
        assert!(!db.geoip_cn.contains("1.1.1.1".parse().unwrap()));
    }
}
