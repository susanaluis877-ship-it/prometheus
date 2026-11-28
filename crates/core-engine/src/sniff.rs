//! Zero-loss TLS ClientHello SNI & HTTP/1.x Host sniffing with stream rewind (`PrefixedStream`).
//!
//! Recovers the real target domain when a TUN client connects to an unmapped Fake-IP (`198.18.0.0/15`)
//! cached from a previous session or external TUN tool, without losing a single byte of payload.

use core_dns::normalize_domain;
use core_outbound::BoxedStream;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

const SNIFF_READ_TIMEOUT: Duration = Duration::from_millis(120);
const MAX_SNIFF_BYTES: usize = 8192;

pub struct PrefixedStream {
    prefix: Vec<u8>,
    pos: usize,
    inner: BoxedStream,
}

impl PrefixedStream {
    pub fn new(prefix: Vec<u8>, inner: BoxedStream) -> BoxedStream {
        if prefix.is_empty() {
            return inner;
        }
        Box::new(Self {
            prefix,
            pos: 0,
            inner,
        })
    }
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let rem = &self.prefix[self.pos..];
            let to_copy = rem.len().min(buf.remaining());
            buf.put_slice(&rem[..to_copy]);
            self.pos += to_copy;
            if self.pos >= self.prefix.len() {
                self.prefix = Vec::new();
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Peeks up to the initial TLS ClientHello or HTTP request header on `stream`, extracts the
/// target hostname if present, and returns a rewound `BoxedStream` containing every byte read.
pub async fn sniff_domain_and_rewind(mut stream: BoxedStream) -> (Option<String>, BoxedStream) {
    let mut captured = Vec::with_capacity(2048);
    let _ = tokio::time::timeout(SNIFF_READ_TIMEOUT, async {
        let mut chunk = [0u8; 2048];
        loop {
            let Ok(n) = stream.read(&mut chunk).await else {
                break;
            };
            if n == 0 {
                break;
            }
            captured.extend_from_slice(&chunk[..n]);

            // If TLS Handshake record (`0x16 0x03 ...`), read until full record (up to 8 KiB) so
            // large post-quantum ClientHellos (`X25519MLKEM768`) are parsed cleanly!
            if captured.len() >= 5 && captured[0] == 0x16 && captured[1] == 0x03 {
                let rec_len = u16::from_be_bytes([captured[3], captured[4]]) as usize;
                let target_len = (5 + rec_len).min(MAX_SNIFF_BYTES);
                if extract_tls_sni(&captured).is_some() || captured.len() >= target_len {
                    break;
                }
                continue;
            }

            if extract_http_host(&captured).is_some()
                || captured.windows(4).any(|w| w == b"\r\n\r\n")
                || captured.len() >= 2048
            {
                break;
            }
            break;
        }
    })
    .await;

    let domain = extract_tls_sni(&captured).or_else(|| extract_http_host(&captured));
    let rewound = PrefixedStream::new(captured, stream);
    (domain, rewound)
}

pub fn extract_tls_sni(buf: &[u8]) -> Option<String> {
    // TLS Record Header: [ContentType=0x16 (Handshake), Major=0x03, Minor, LenHi, LenLo]
    if buf.len() < 43 || buf[0] != 0x16 || buf[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let rec_end = (5 + rec_len).min(buf.len());

    // Handshake Header: [HandshakeType=0x01 (ClientHello), Len24(3B)]
    if *buf.get(5)? != 0x01 {
        return None;
    }
    let hs_len =
        ((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | (buf[8] as usize);
    let hs_end = (9 + hs_len).min(rec_end);

    // Skip ClientVersion (2B) + Random (32B)
    let mut pos = 9 + 2 + 32;
    if pos >= hs_end {
        return None;
    }

    // SessionID
    let sid_len = *buf.get(pos)? as usize;
    pos += 1 + sid_len;
    if pos + 2 > hs_end {
        return None;
    }

    // CipherSuites
    let cs_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > hs_end {
        return None;
    }

    // CompressionMethods
    let cm_len = buf[pos] as usize;
    pos += 1 + cm_len;
    if pos + 2 > hs_end {
        return None;
    }

    // Extensions
    let ext_total_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total_len).min(hs_end);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let ext_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        let cur_ext_end = (pos + ext_len).min(ext_end);

        if ext_type == 0x0000 && pos + 2 <= cur_ext_end {
            let list_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
            let mut s_pos = pos + 2;
            let s_end = (s_pos + list_len).min(cur_ext_end);
            while s_pos + 3 <= s_end {
                let name_type = buf[s_pos];
                let name_len = u16::from_be_bytes([buf[s_pos + 1], buf[s_pos + 2]]) as usize;
                s_pos += 3;
                if s_pos + name_len <= s_end && name_type == 0x00 {
                    if let Ok(raw_host) = std::str::from_utf8(&buf[s_pos..s_pos + name_len]) {
                        if let Some(clean) = sanitize_sniffed_host(raw_host) {
                            return Some(clean);
                        }
                    }
                }
                s_pos += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

pub fn extract_http_host(buf: &[u8]) -> Option<String> {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
    ];
    if !METHODS.iter().any(|m| buf.starts_with(m)) {
        return None;
    }
    let header_slice = match buf.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(idx) => &buf[..idx],
        None => &buf[..buf.len().min(4096)],
    };
    let text = std::str::from_utf8(header_slice).ok()?;
    for line in text.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let host_only = v.trim().split(':').next().unwrap_or("");
                return sanitize_sniffed_host(host_only);
            }
        }
    }
    None
}

fn sanitize_sniffed_host(raw: &str) -> Option<String> {
    let norm = normalize_domain(raw);
    if norm.is_empty() || norm.len() > 253 || !norm.contains('.') {
        return None;
    }
    if norm.parse::<IpAddr>().is_ok() {
        return None;
    }
    if norm
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
    {
        Some(norm)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_sample_tls_client_hello(sni: &str) -> Vec<u8> {
        let sni_bytes = sni.as_bytes();
        let mut sni_ext_body = Vec::new();
        let list_len = (3 + sni_bytes.len()) as u16;
        sni_ext_body.extend_from_slice(&list_len.to_be_bytes());
        sni_ext_body.push(0x00); // host_name
        sni_ext_body.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        sni_ext_body.extend_from_slice(sni_bytes);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000u16.to_be_bytes()); // server_name
        exts.extend_from_slice(&(sni_ext_body.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext_body);

        let mut hs_body = Vec::new();
        hs_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        hs_body.extend_from_slice(&[0xAA; 32]); // Random
        hs_body.push(0x00); // SessionID len = 0
        hs_body.extend_from_slice(&2u16.to_be_bytes());
        hs_body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        hs_body.push(0x01);
        hs_body.push(0x00); // null compression
        hs_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hs_body.extend_from_slice(&exts);

        let mut rec = Vec::new();
        rec.push(0x16);
        rec.extend_from_slice(&[0x03, 0x01]);
        let hs_total = 4 + hs_body.len();
        rec.extend_from_slice(&(hs_total as u16).to_be_bytes());
        rec.push(0x01); // ClientHello
        rec.push(((hs_body.len() >> 16) & 0xFF) as u8);
        rec.push(((hs_body.len() >> 8) & 0xFF) as u8);
        rec.push((hs_body.len() & 0xFF) as u8);
        rec.extend_from_slice(&hs_body);
        rec
    }

    #[tokio::test]
    async fn test_sniff_tls_sni_and_full_rewind() {
        let hello = build_sample_tls_client_hello("Claude.AI");
        let (mut c, s) = tokio::io::duplex(4096);
        let expected = hello.clone();
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            c.write_all(&expected).await.unwrap();
            c.shutdown().await.unwrap();
        });

        let (dom, mut rewound) = sniff_domain_and_rewind(Box::new(s)).await;
        assert_eq!(dom.as_deref(), Some("claude.ai"));

        let mut replay = Vec::new();
        rewound.read_to_end(&mut replay).await.unwrap();
        assert_eq!(replay, hello);
    }

    #[test]
    fn test_extract_http_host_header() {
        let req = b"GET /v1/messages HTTP/1.1\r\nUser-Agent: curl\r\nHost: api.anthropic.com:8080\r\n\r\n";
        assert_eq!(extract_http_host(req).as_deref(), Some("api.anthropic.com"));
    }
}
