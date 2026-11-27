//! Country/Region code normalization & fallback node-name inference.
//!
//! Primary source of truth is live exit probing (`GET http://cp.cloudflare.com/cdn-cgi/trace` -> `loc=XX`).
//! Name inference is used strictly as an offline fallback when a node has never completed a probe.

/// Maps an ISO-3166-1 alpha-2 country code (e.g. `"US"`, `"HK"`) to a concise Chinese label.
pub fn country_display_name(code: &str) -> &'static str {
    match code.trim().to_ascii_uppercase().as_str() {
        "HK" => "香港",
        "TW" => "台湾",
        "MO" => "澳门",
        "JP" => "日本",
        "SG" => "新加坡",
        "KR" => "韩国",
        "US" => "美国",
        "CA" => "加拿大",
        "GB" | "UK" => "英国",
        "DE" => "德国",
        "FR" => "法国",
        "NL" => "荷兰",
        "IT" => "意大利",
        "ES" => "西班牙",
        "CH" => "瑞士",
        "SE" => "瑞典",
        "RU" => "俄罗斯",
        "UA" => "乌克兰",
        "TR" => "土耳其",
        "AU" => "澳大利亚",
        "NZ" => "新西兰",
        "IN" => "印度",
        "MY" => "马来西亚",
        "TH" => "泰国",
        "VN" => "越南",
        "PH" => "菲律宾",
        "ID" => "印尼",
        "BR" => "巴西",
        "AR" => "阿根廷",
        "KZ" => "哈萨克斯坦",
        "AE" => "阿联酋",
        "CN" => "中国大陆",
        _ => "其他地区",
    }
}

/// Offline fallback: infers ISO-3166-1 alpha-2 country code from node name keywords/flags.
pub fn infer_country_from_name(name: &str) -> Option<String> {
    let lower = name.to_ascii_lowercase();
    let patterns: &[(&[&str], &str)] = &[
        (&["🇭🇰", "hongkong", "hong kong", "香港"], "HK"),
        (&["🇹🇼", "taiwan", "台湾", "台北", "新北"], "TW"),
        (&["🇲🇴", "macao", "macau", "澳门"], "MO"),
        (&["🇯🇵", "japan", "日本", "东京", "大阪", "tokyo", "osaka"], "JP"),
        (&["🇸🇬", "singapore", "新加坡", "狮城"], "SG"),
        (&["🇰🇷", "korea", "韩国", "首尔", "seoul"], "KR"),
        (&["🇺🇸", "united states", "america", "美国", "洛杉矶", "圣何塞", "西雅图", "usa"], "US"),
        (&["🇨🇦", "canada", "加拿大", "多伦多", "温哥华"], "CA"),
        (&["🇬🇧", "united kingdom", "britain", "england", "kingdom", "英国", "伦敦"], "GB"),
        (&["🇩🇪", "germany", "德国", "法兰克福", "frankfurt"], "DE"),
        (&["🇫🇷", "france", "法国", "巴黎"], "FR"),
        (&["🇳🇱", "netherlands", "holland", "荷兰", "阿姆斯特丹"], "NL"),
        (&["🇮🇹", "italy", "意大利", "米兰"], "IT"),
        (&["🇨🇭", "switzerland", "瑞士", "苏黎世"], "CH"),
        (&["🇷🇺", "russia", "俄罗斯", "莫斯科"], "RU"),
        (&["🇺🇦", "ukraine", "乌克兰"], "UA"),
        (&["🇹🇷", "turkey", "türkiye", "土耳其", "伊斯坦布尔"], "TR"),
        (&["🇦🇺", "australia", "澳大利亚", "澳洲", "悉尼"], "AU"),
        (&["🇮🇳", "india", "印度", "孟买"], "IN"),
        (&["🇲🇾", "malaysia", "马来西亚", "吉隆坡"], "MY"),
        (&["🇹🇭", "thailand", "泰国", "曼谷"], "TH"),
        (&["🇻🇳", "vietnam", "越南"], "VN"),
        (&["🇵🇭", "philippines", "菲律宾", "马尼拉"], "PH"),
        (&["🇮🇩", "indonesia", "印尼", "印度尼西亚", "雅加达"], "ID"),
        (&["🇧🇷", "brazil", "巴西", "圣保罗"], "BR"),
        (&["🇰🇿", "kazakhstan", "哈萨克"], "KZ"),
    ];

    for (keys, code) in patterns {
        if keys.iter().any(|k| lower.contains(k)) {
            return Some((*code).to_string());
        }
    }

    // Check short ASCII prefix tokens like `TW01`, `HK-01`, `US_02`, `JP01`, `SG-1`
    let short_prefixes: &[(&str, &str)] = &[
        ("hk", "HK"),
        ("tw", "TW"),
        ("jp", "JP"),
        ("sg", "SG"),
        ("kr", "KR"),
        ("us", "US"),
        ("uk", "GB"),
        ("gb", "GB"),
        ("de", "DE"),
        ("fr", "FR"),
        ("ca", "CA"),
        ("au", "AU"),
        ("my", "MY"),
    ];
    let trimmed = lower.trim();
    for (pfx, code) in short_prefixes {
        if let Some(rest) = trimmed.strip_prefix(pfx) {
            if rest.is_empty()
                || rest
                    .chars()
                    .next()
                    .map(|c| c.is_ascii_digit() || c == '-' || c == '_' || c == ' ')
                    .unwrap_or(false)
            {
                return Some((*code).to_string());
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_infer_country_from_node_names() {
        assert_eq!(infer_country_from_name("Hongkong 077-429").as_deref(), Some("HK"));
        assert_eq!(infer_country_from_name("TW01-直连").as_deref(), Some("TW"));
        assert_eq!(infer_country_from_name("USA 025").as_deref(), Some("US"));
        assert_eq!(infer_country_from_name("Singapore 034").as_deref(), Some("SG"));
        assert_eq!(infer_country_from_name("Kingdom 081").as_deref(), Some("GB"));
        assert_eq!(infer_country_from_name("Malaysia 075").as_deref(), Some("MY"));
    }
}
