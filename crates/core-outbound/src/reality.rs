//! Pure-Rust TLS 1.3 XTLS-REALITY client handshake & async record layer implementation.
//!
//! Implements RFC 8446 TLS 1.3 key schedule (`TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`,
//! `TLS_CHACHA20_POLY1305_SHA256`) combined with Xray-core's REALITY specification:
//! - `ClientHello.SessionId` AEAD authentication (`X25519` + `HKDF-SHA256("REALITY")` + `AES-256-GCM`)
//! - Server temporary `Ed25519` certificate verification via `HMAC-SHA512(auth_key, cert_pubkey)`
//! - Standard TLS 1.3 `CertificateVerify` (`Ed25519` 0x0807) and `Finished` verification
//! - Non-blocking `AsyncRead` / `AsyncWrite` TLS 1.3 record framing.

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Key, Nonce, Tag};
use anyhow::{anyhow, bail, Context, Result};
use aws_lc_rs::kem::{Ciphertext as KemCiphertext, DecapsulationKey, ML_KEM_768};
use base64::Engine;
use bytes::{Buf, BytesMut};
use chacha20poly1305::ChaCha20Poly1305;
use ed25519_dalek::{Signature as EdSignature, Verifier, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::io;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
const TLS_AES_256_GCM_SHA384: u16 = 0x1302;
const TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
const MAX_TLS_PLAINTEXT: usize = 16384;

#[cfg(target_os = "ios")]
const REALITY_IO_BUF_CAP: usize = 4 * 1024;
#[cfg(not(target_os = "ios"))]
const REALITY_IO_BUF_CAP: usize = 32 * 1024;

#[cfg(target_os = "ios")]
const REALITY_READ_SCRATCH_LEN: usize = 8192;
#[cfg(not(target_os = "ios"))]
const REALITY_READ_SCRATCH_LEN: usize = 16384;

#[inline]
fn reclaim_oversized_empty_buf(buf: &mut BytesMut) {
    #[cfg(target_os = "ios")]
    if buf.is_empty() && buf.capacity() > 32 * 1024 {
        *buf = BytesMut::with_capacity(REALITY_IO_BUF_CAP);
    }
    #[cfg(not(target_os = "ios"))]
    let _ = buf;
}

#[derive(Debug, Clone)]
pub struct RealityClientConfig {
    pub server_name: String,
    pub public_key_b64: String,
    pub short_id_hex: Option<String>,
    pub alpn: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tls13Suite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Tls13Suite {
    fn from_u16(id: u16) -> Result<Self> {
        match id {
            TLS_AES_128_GCM_SHA256 => Ok(Self::Aes128GcmSha256),
            TLS_AES_256_GCM_SHA384 => Ok(Self::Aes256GcmSha384),
            TLS_CHACHA20_POLY1305_SHA256 => Ok(Self::ChaCha20Poly1305Sha256),
            other => bail!("服务端选择了不支持的 TLS 1.3 加密套件: 0x{:04x}", other),
        }
    }

    fn hash_len(self) -> usize {
        match self {
            Self::Aes256GcmSha384 => 48,
            _ => 32,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }
}

pub enum RecordCipher {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha20(Box<ChaCha20Poly1305>),
}

pub struct TrafficKeys {
    cipher: RecordCipher,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficKeys {
    pub fn from_secret(suite: Tls13Suite, secret: &[u8]) -> Result<Self> {
        let key_bytes = hkdf_expand_label(suite, secret, b"key", b"", suite.key_len())?;
        let iv_vec = hkdf_expand_label(suite, secret, b"iv", b"", 12)?;
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec);

        let cipher = match suite {
            Tls13Suite::Aes128GcmSha256 => {
                RecordCipher::Aes128(Box::new(Aes128Gcm::new(Key::<Aes128Gcm>::from_slice(&key_bytes))))
            }
            Tls13Suite::Aes256GcmSha384 => {
                RecordCipher::Aes256(Box::new(Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_bytes))))
            }
            Tls13Suite::ChaCha20Poly1305Sha256 => RecordCipher::ChaCha20(Box::new(
                ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(&key_bytes)),
            )),
        };

        Ok(Self { cipher, iv, seq: 0 })
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let mut nonce = self.iv;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        self.seq = self.seq.wrapping_add(1);
        nonce
    }

    pub fn seal_record(&mut self, content_type: u8, payload: &[u8]) -> Result<Vec<u8>> {
        let encrypted_len = payload.len() + 1 + 16;
        if encrypted_len > u16::MAX as usize {
            bail!("TLS 记录长度超限");
        }
        let header = [
            0x17u8,
            0x03,
            0x03,
            (encrypted_len >> 8) as u8,
            (encrypted_len & 0xff) as u8,
        ];
        let mut buf = Vec::with_capacity(5 + encrypted_len);
        buf.extend_from_slice(&header);
        buf.extend_from_slice(payload);
        buf.push(content_type);

        let nonce = self.next_nonce();
        let tag = match &self.cipher {
            RecordCipher::Aes128(c) => c
                .encrypt_in_place_detached(Nonce::from_slice(&nonce), &header, &mut buf[5..])
                .map_err(|_| anyhow!("TLS 1.3 AES-128-GCM 加密失败"))?,
            RecordCipher::Aes256(c) => c
                .encrypt_in_place_detached(Nonce::from_slice(&nonce), &header, &mut buf[5..])
                .map_err(|_| anyhow!("TLS 1.3 AES-256-GCM 加密失败"))?,
            RecordCipher::ChaCha20(c) => c
                .encrypt_in_place_detached(
                    chacha20poly1305::Nonce::from_slice(&nonce),
                    &header,
                    &mut buf[5..],
                )
                .map_err(|_| anyhow!("TLS 1.3 ChaCha20-Poly1305 加密失败"))?,
        };
        buf.extend_from_slice(tag.as_slice());
        Ok(buf)
    }

    pub fn open_record(&mut self, header: &[u8; 5], ciphertext_and_tag: &mut [u8]) -> Result<(u8, usize)> {
        if ciphertext_and_tag.len() < 17 {
            bail!("TLS 1.3 密文记录过短");
        }
        let split_at = ciphertext_and_tag.len() - 16;
        let (body, tag_slice) = ciphertext_and_tag.split_at_mut(split_at);
        let nonce = self.next_nonce();

        match &self.cipher {
            RecordCipher::Aes128(c) => c
                .decrypt_in_place_detached(
                    Nonce::from_slice(&nonce),
                    header,
                    body,
                    Tag::from_slice(tag_slice),
                )
                .map_err(|_| anyhow!("TLS 1.3 AES-128-GCM 解密校验失败"))?,
            RecordCipher::Aes256(c) => c
                .decrypt_in_place_detached(
                    Nonce::from_slice(&nonce),
                    header,
                    body,
                    Tag::from_slice(tag_slice),
                )
                .map_err(|_| anyhow!("TLS 1.3 AES-256-GCM 解密校验失败"))?,
            RecordCipher::ChaCha20(c) => c
                .decrypt_in_place_detached(
                    chacha20poly1305::Nonce::from_slice(&nonce),
                    header,
                    body,
                    chacha20poly1305::Tag::from_slice(tag_slice),
                )
                .map_err(|_| anyhow!("TLS 1.3 ChaCha20-Poly1305 解密校验失败"))?,
        }

        // Strip trailing zero padding per RFC 8446 Section 5.4
        let mut end = body.len();
        while end > 0 && body[end - 1] == 0 {
            end -= 1;
        }
        if end == 0 {
            bail!("TLS 1.3 解密后缺少内层 ContentType");
        }
        let inner_type = body[end - 1];
        Ok((inner_type, end - 1))
    }
}

pub fn decode_reality_public_key(b64: &str) -> Result<[u8; 32]> {
    let trimmed = b64.trim();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(trimmed))
        .context("REALITY public_key (pbk) Base64 解码失败")?;
    if bytes.len() != 32 {
        bail!("REALITY public_key 长度必须为 32 字节 (实际 {} 字节)", bytes.len());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

pub fn decode_short_id(sid_opt: Option<&str>) -> Result<[u8; 8]> {
    let mut out = [0u8; 8];
    let Some(raw) = sid_opt.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(out);
    };
    if raw.len() > 16 {
        bail!("REALITY short_id (sid) 最长不能超过 16 个十六进制字符");
    }
    let padded = if raw.len() % 2 == 1 {
        format!("{}0", raw)
    } else {
        raw.to_string()
    };
    let decoded = hex::decode(&padded).context("REALITY short_id 必须为有效的十六进制字符串")?;
    out[..decoded.len()].copy_from_slice(&decoded);
    Ok(out)
}

/// Performs the full REALITY TLS 1.3 handshake over `io_stream` and returns an async `RealityTlsStream`.
pub async fn connect_reality<S>(mut io_stream: S, cfg: &RealityClientConfig) -> Result<RealityTlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let server_pbk_bytes = decode_reality_public_key(&cfg.public_key_b64)?;
    let server_pbk = X25519PublicKey::from(server_pbk_bytes);
    let short_id = decode_short_id(cfg.short_id_hex.as_deref())?;

    let client_eph_sk = X25519StaticSecret::random_from_rng(OsRng);
    let client_eph_pk = X25519PublicKey::from(&client_eph_sk);

    // Hybrid Post-Quantum X25519MLKEM768 (0x11ec) key share required by modern Xray 26.x REALITY
    let mlkem_dk = DecapsulationKey::generate(&ML_KEM_768)
        .map_err(|_| anyhow!("生成 ML-KEM-768 密钥对失败"))?;
    let mlkem_ek = mlkem_dk
        .encapsulation_key()
        .map_err(|_| anyhow!("导出 ML-KEM-768 公钥失败"))?;
    let mlkem_ek_bytes = mlkem_ek
        .key_bytes()
        .map_err(|_| anyhow!("序列化 ML-KEM-768 公钥失败"))?;
    let hybrid_x25519_sk = X25519StaticSecret::random_from_rng(OsRng);
    let hybrid_x25519_pk = X25519PublicKey::from(&hybrid_x25519_sk);
    let mut hybrid_11ec_share = Vec::with_capacity(1216);
    hybrid_11ec_share.extend_from_slice(mlkem_ek_bytes.as_ref());
    hybrid_11ec_share.extend_from_slice(hybrid_x25519_pk.as_bytes());

    let mut client_random = [0u8; 32];
    OsRng.fill_bytes(&mut client_random);

    // 1. REALITY ECDH & AuthKey derivation: HKDF-SHA256(salt = random[..20], ikm = shared, info = "REALITY")
    let reality_shared = client_eph_sk.diffie_hellman(&server_pbk);
    let hk = Hkdf::<Sha256>::new(Some(&client_random[..20]), reality_shared.as_bytes());
    let mut auth_key = [0u8; 32];
    hk.expand(b"REALITY", &mut auth_key)
        .map_err(|_| anyhow!("HKDF 派生 REALITY AuthKey 失败"))?;

    // 2. Build TLS 1.3 ClientHello with zeroed 32-byte SessionId at offset 39..71
    let mut hello_raw = build_tls13_client_hello_with_pq(
        &client_random,
        &[0u8; 32],
        &cfg.server_name,
        client_eph_pk.as_bytes(),
        Some(&hybrid_11ec_share),
        &cfg.alpn,
    );
    debug_assert_eq!(&hello_raw[39..71], &[0u8; 32]);

    // 3. Seal [ver(3B), 0, timestamp(4B BE), short_id(8B)] using AES-256-GCM(auth_key, nonce=random[20..32], aad=hello_raw)
    let mut plain_sid = [0u8; 16];
    plain_sid[0] = 26;
    plain_sid[1] = 10;
    plain_sid[2] = 21;
    plain_sid[3] = 0;
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    plain_sid[4..8].copy_from_slice(&now_ts.to_be_bytes());
    plain_sid[8..16].copy_from_slice(&short_id);

    let reality_aead = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&auth_key));
    let mut sealed_sid = plain_sid.to_vec();
    let sid_tag = reality_aead
        .encrypt_in_place_detached(
            Nonce::from_slice(&client_random[20..32]),
            &hello_raw,
            &mut sealed_sid,
        )
        .map_err(|_| anyhow!("加密 REALITY SessionId 失败"))?;
    sealed_sid.extend_from_slice(sid_tag.as_slice());
    hello_raw[39..71].copy_from_slice(&sealed_sid);

    // 4. Send ClientHello record
    let mut ch_record = Vec::with_capacity(5 + hello_raw.len());
    ch_record.extend_from_slice(&[
        0x16,
        0x03,
        0x01,
        (hello_raw.len() >> 8) as u8,
        (hello_raw.len() & 0xff) as u8,
    ]);
    ch_record.extend_from_slice(&hello_raw);
    io_stream.write_all(&ch_record).await?;
    io_stream.flush().await?;

    // 5. Read ServerHello
    let server_hello_msg = read_plaintext_server_hello(&mut io_stream).await?;
    let parsed_sh = parse_server_hello(&server_hello_msg)?;
    let suite = Tls13Suite::from_u16(parsed_sh.cipher_suite)?;

    // Begin Transcript Hash with ClientHello + ServerHello
    let mut transcript = TranscriptBuf::new();
    transcript.update(&hello_raw);
    transcript.update(&server_hello_msg);

    // 6. RFC 8446 Key Schedule: Handshake Traffic Secrets (supports both X25519MLKEM768 and X25519)
    let tls_shared_ikm: Vec<u8> = match parsed_sh.server_key_share {
        ServerKeyShare::X25519(srv_pk_bytes) => {
            let server_eph_pk = X25519PublicKey::from(srv_pk_bytes);
            client_eph_sk
                .diffie_hellman(&server_eph_pk)
                .as_bytes()
                .to_vec()
        }
        ServerKeyShare::X25519MlKem768 {
            mlkem_ciphertext,
            x25519_pub,
        } => {
            let mlkem_ss = mlkem_dk
                .decapsulate(KemCiphertext::from(&mlkem_ciphertext[..]))
                .map_err(|_| anyhow!("X25519MLKEM768 后量子密钥解封装失败"))?;
            let x25519_ss =
                hybrid_x25519_sk.diffie_hellman(&X25519PublicKey::from(x25519_pub));
            let mut combined = Vec::with_capacity(64);
            combined.extend_from_slice(mlkem_ss.as_ref());
            combined.extend_from_slice(x25519_ss.as_bytes());
            combined
        }
    };

    let zeros = vec![0u8; suite.hash_len()];
    let early_secret = hkdf_extract(suite, &zeros, &zeros);
    let empty_hash = transcript_hash_empty(suite);
    let derived_1 = hkdf_expand_label(suite, &early_secret, b"derived", &empty_hash, suite.hash_len())?;
    let handshake_secret = hkdf_extract(suite, &derived_1, &tls_shared_ikm);

    let ch_sh_hash = transcript.current_hash(suite);
    let c_hs_secret = hkdf_expand_label(suite, &handshake_secret, b"c hs traffic", &ch_sh_hash, suite.hash_len())?;
    let s_hs_secret = hkdf_expand_label(suite, &handshake_secret, b"s hs traffic", &ch_sh_hash, suite.hash_len())?;

    let mut s_hs_keys = TrafficKeys::from_secret(suite, &s_hs_secret)?;
    let mut c_hs_keys = TrafficKeys::from_secret(suite, &c_hs_secret)?;

    // 7. Read encrypted server handshake messages: EncryptedExtensions, Certificate, CertificateVerify, Finished
    let mut hs_buf = BytesMut::new();
    let mut server_ed25519_pk: Option<[u8; 32]> = None;
    let mut cert_verified = false;
    let mut server_finished_ok = false;

    while !server_finished_ok {
        while let Some((msg_type, full_msg)) = take_handshake_msg(&mut hs_buf)? {
            match msg_type {
                0x08 => {
                    // EncryptedExtensions
                    transcript.update(&full_msg);
                }
                0x0b => {
                    // Certificate: Verify REALITY temporary Ed25519 cert with HMAC-SHA512(auth_key, pubkey)
                    let (ed_pk, cert_sig) = extract_ed25519_cert_and_sig(&full_msg[4..])?;
                    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&auth_key)
                        .map_err(|_| anyhow!("HMAC-SHA512 初始化失败"))?;
                    mac.update(&ed_pk);
                    let expected_sig = mac.finalize().into_bytes();

                    if expected_sig.as_slice().ct_eq(&cert_sig).unwrap_u8() != 1 {
                        bail!("REALITY 服务端证书 HMAC 校验不匹配 (可能遭遇回落/中间人拦截或 pbk/sid/sni 配置有误)");
                    }
                    server_ed25519_pk = Some(ed_pk);
                    transcript.update(&full_msg);
                }
                0x0f => {
                    // CertificateVerify
                    let ed_pk = server_ed25519_pk
                        .ok_or_else(|| anyhow!("收到 CertificateVerify 前未收到服务端证书"))?;
                    let pre_cv_hash = transcript.current_hash(suite);
                    verify_tls13_ed25519_cv(&ed_pk, &pre_cv_hash, &full_msg[4..])?;
                    cert_verified = true;
                    transcript.update(&full_msg);
                }
                0x14 => {
                    // Server Finished
                    if !cert_verified {
                        bail!("收到 Server Finished 前未完成 REALITY 证书校验");
                    }
                    let pre_fin_hash = transcript.current_hash(suite);
                    let s_fin_key =
                        hkdf_expand_label(suite, &s_hs_secret, b"finished", b"", suite.hash_len())?;
                    let expected_verify = compute_hmac(suite, &s_fin_key, &pre_fin_hash)?;
                    if expected_verify.ct_eq(&full_msg[4..]).unwrap_u8() != 1 {
                        bail!("TLS 1.3 Server Finished 校验失败");
                    }
                    transcript.update(&full_msg);
                    server_finished_ok = true;
                    break;
                }
                _ => {
                    transcript.update(&full_msg);
                }
            }
        }
        if server_finished_ok {
            break;
        }
        let (rtype, plain) = read_encrypted_record(&mut io_stream, &mut s_hs_keys).await?;
        match rtype {
            0x16 => hs_buf.extend_from_slice(&plain),
            0x15 => bail!("REALITY 握手阶段收到 TLS Alert: {:?}", plain),
            other => bail!("REALITY 握手阶段收到非预期记录类型: 0x{:02x}", other),
        }
    }

    // 8. Derive Master Secret & Application Traffic Secrets
    let derived_2 = hkdf_expand_label(suite, &handshake_secret, b"derived", &empty_hash, suite.hash_len())?;
    let master_secret = hkdf_extract(suite, &derived_2, &zeros);
    let s_fin_transcript_hash = transcript.current_hash(suite);

    let c_ap_secret = hkdf_expand_label(
        suite,
        &master_secret,
        b"c ap traffic",
        &s_fin_transcript_hash,
        suite.hash_len(),
    )?;
    let s_ap_secret = hkdf_expand_label(
        suite,
        &master_secret,
        b"s ap traffic",
        &s_fin_transcript_hash,
        suite.hash_len(),
    )?;

    // 9. Send Client ChangeCipherSpec (middlebox compatibility) + Encrypted Client Finished
    let c_fin_key = hkdf_expand_label(suite, &c_hs_secret, b"finished", b"", suite.hash_len())?;
    let c_verify_data = compute_hmac(suite, &c_fin_key, &s_fin_transcript_hash)?;
    let mut c_fin_msg = Vec::with_capacity(4 + c_verify_data.len());
    c_fin_msg.push(0x14);
    c_fin_msg.push(0x00);
    c_fin_msg.push(0x00);
    c_fin_msg.push(c_verify_data.len() as u8);
    c_fin_msg.extend_from_slice(&c_verify_data);

    let mut out_flight = Vec::with_capacity(6 + 5 + c_fin_msg.len() + 17);
    out_flight.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    let encrypted_c_fin = c_hs_keys.seal_record(0x16, &c_fin_msg)?;
    out_flight.extend_from_slice(&encrypted_c_fin);
    io_stream.write_all(&out_flight).await?;
    io_stream.flush().await?;

    let read_keys = TrafficKeys::from_secret(suite, &s_ap_secret)?;
    let write_keys = TrafficKeys::from_secret(suite, &c_ap_secret)?;

    Ok(RealityTlsStream::with_secrets(
        io_stream,
        suite,
        s_ap_secret,
        c_ap_secret,
        read_keys,
        write_keys,
    ))
}

/// Full-duplex async TLS 1.3 stream established after REALITY authentication.
pub struct RealityTlsStream<S> {
    inner: S,
    suite: Tls13Suite,
    read_secret: Vec<u8>,
    write_secret: Vec<u8>,
    read_keys: TrafficKeys,
    write_keys: TrafficKeys,
    raw_in: BytesMut,
    plain_in: BytesMut,
    post_hs_buf: BytesMut,
    write_cipher_buf: BytesMut,
    read_direct_raw: bool,
    close_notify_sent: bool,
    eof: bool,
}

impl<S> RealityTlsStream<S> {
    pub fn new(inner: S, read_keys: TrafficKeys, write_keys: TrafficKeys) -> Self {
        Self::with_secrets(
            inner,
            Tls13Suite::Aes128GcmSha256,
            Vec::new(),
            Vec::new(),
            read_keys,
            write_keys,
        )
    }

    pub fn with_secrets(
        inner: S,
        suite: Tls13Suite,
        read_secret: Vec<u8>,
        write_secret: Vec<u8>,
        read_keys: TrafficKeys,
        write_keys: TrafficKeys,
    ) -> Self {
        Self {
            inner,
            suite,
            read_secret,
            write_secret,
            read_keys,
            write_keys,
            raw_in: BytesMut::with_capacity(REALITY_IO_BUF_CAP),
            plain_in: BytesMut::with_capacity(REALITY_IO_BUF_CAP),
            post_hs_buf: BytesMut::new(),
            write_cipher_buf: BytesMut::with_capacity(REALITY_IO_BUF_CAP),
            read_direct_raw: false,
            close_notify_sent: false,
            eof: false,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send + Sync> crate::VisionTransportStream
    for RealityTlsStream<S>
{
    fn switch_read_to_direct_raw(&mut self) {
        self.read_direct_raw = true;
        if !self.raw_in.is_empty() {
            self.plain_in.extend_from_slice(&self.raw_in.split());
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for RealityTlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        loop {
            if !this.plain_in.is_empty() {
                let to_copy = this.plain_in.len().min(buf.remaining());
                buf.put_slice(&this.plain_in.split_to(to_copy));
                reclaim_oversized_empty_buf(&mut this.plain_in);
                return Poll::Ready(Ok(()));
            }
            if this.read_direct_raw {
                if !this.raw_in.is_empty() {
                    let to_copy = this.raw_in.len().min(buf.remaining());
                    buf.put_slice(&this.raw_in.split_to(to_copy));
                    reclaim_oversized_empty_buf(&mut this.raw_in);
                    return Poll::Ready(Ok(()));
                }
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }

            // Try parsing a complete TLS record from `raw_in`
            if this.raw_in.len() >= 5 {
                let rec_type = this.raw_in[0];
                let rec_len = u16::from_be_bytes([this.raw_in[3], this.raw_in[4]]) as usize;
                // Allow RFC 8446 record padding + AEAD expansion (matches rustls 18432B ciphertext bound)
                if rec_len > MAX_TLS_PLAINTEXT + 2048 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TLS 1.3 记录长度超出上限",
                    )));
                }
                if this.raw_in.len() >= 5 + rec_len {
                    let mut frame = this.raw_in.split_to(5 + rec_len);
                    if rec_type == 0x14 {
                        // Ignore middlebox ChangeCipherSpec
                        continue;
                    }
                    if rec_type != 0x17 {
                        if rec_type == 0x15 {
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("收到非预期明文 TLS 记录类型: 0x{:02x}", rec_type),
                        )));
                    }

                    let mut header = [0u8; 5];
                    header.copy_from_slice(&frame[..5]);
                    let body = &mut frame[5..];
                    let (inner_type, plain_len) = this
                        .read_keys
                        .open_record(&header, body)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

                    match inner_type {
                        0x17 => {
                            if plain_len > 0 {
                                this.plain_in.extend_from_slice(&body[..plain_len]);
                            }
                            continue;
                        }
                        0x16 => {
                            // Post-handshake messages (`NewSessionTicket` 0x04, `KeyUpdate` 0x18 per RFC 8446 §4.6)
                            if plain_len > 0 {
                                this.post_hs_buf.extend_from_slice(&body[..plain_len]);
                                while let Some((mtype, full_msg)) = take_handshake_msg(&mut this.post_hs_buf)
                                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?
                                {
                                    if mtype == 0x18 && !this.read_secret.is_empty() {
                                        let hlen = this.suite.hash_len();
                                        let next_read = hkdf_expand_label(
                                            this.suite,
                                            &this.read_secret,
                                            b"traffic upd",
                                            b"",
                                            hlen,
                                        )
                                        .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
                                        this.read_keys = TrafficKeys::from_secret(this.suite, &next_read)
                                            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
                                        this.read_secret = next_read;

                                        // If peer requested reciprocal KeyUpdate (`update_requested == 1`)
                                        if full_msg.len() >= 5 && full_msg[4] == 1 && !this.write_secret.is_empty() {
                                            let ku_reply = [0x18u8, 0x00, 0x00, 0x01, 0x00];
                                            let ku_rec = this
                                                .write_keys
                                                .seal_record(0x16, &ku_reply)
                                                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
                                            this.write_cipher_buf.extend_from_slice(&ku_rec);

                                            let next_write = hkdf_expand_label(
                                                this.suite,
                                                &this.write_secret,
                                                b"traffic upd",
                                                b"",
                                                hlen,
                                            )
                                            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
                                            this.write_keys = TrafficKeys::from_secret(this.suite, &next_write)
                                                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
                                            this.write_secret = next_write;
                                        }
                                    }
                                }
                            }
                            continue;
                        }
                        0x15 => {
                            // close_notify or error alert
                            this.eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        _ => continue,
                    }
                }
            }

            // Pull more bytes from underlying TCP socket
            let mut tmp = [0u8; REALITY_READ_SCRATCH_LEN];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        this.eof = true;
                        if !this.raw_in.is_empty() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "TLS 1.3 记录未完整接收即断开连接",
                            )));
                        }
                        return Poll::Ready(Ok(()));
                    }
                    this.raw_in.extend_from_slice(filled);
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RealityTlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        // Flush any pending encrypted record bytes first
        while !this.write_cipher_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_cipher_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS 底层连接已断开",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.write_cipher_buf.advance(n);
                    reclaim_oversized_empty_buf(&mut this.write_cipher_buf);
                }
            }
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if this.close_notify_sent {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TLS 1.3 连接已发送 close_notify",
            )));
        }

        let chunk_len = buf.len().min(MAX_TLS_PLAINTEXT);
        let record = this
            .write_keys
            .seal_record(0x17, &buf[..chunk_len])
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
        this.write_cipher_buf.extend_from_slice(&record);

        // Attempt immediate write
        while !this.write_cipher_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_cipher_buf) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS 底层连接已断开",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.write_cipher_buf.advance(n);
                    reclaim_oversized_empty_buf(&mut this.write_cipher_buf);
                }
            }
        }

        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.write_cipher_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_cipher_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "flush write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_cipher_buf.advance(n),
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        // 1. Flush any queued encrypted application records first.
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }

        // 2. Send a proper RFC 8446 TLS 1.3 encrypted `close_notify` alert (`0x15`: warning=1, close_notify=0)
        // instead of issuing a raw TCP FIN (`SHUT_WR`) on the outer REALITY socket. Sending a raw TCP FIN
        // without TLS `close_notify` causes Xray-core's `reality.Conn` to race teardown and emit an
        // out-of-sequence 24B record (triggering `TLS 1.3 AES-128-GCM 解密校验失败` on idle/half-closed streams).
        let this = self.as_mut().get_mut();
        if !this.close_notify_sent {
            let alert_rec = this
                .write_keys
                .seal_record(0x15, &[0x01, 0x00])
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))?;
            this.write_cipher_buf.extend_from_slice(&alert_rec);
            this.close_notify_sent = true;
        }

        // 3. Flush the encrypted `close_notify` record to the underlying transport without half-closing
        // the raw TCP socket so the peer can still cleanly finish any in-flight downlink records and its own `close_notify`.
        // If the peer already closed the transport (e.g. right after sending its own `close_notify`),
        // ignore benign peer-closed write errors during shutdown so half-close completes cleanly.
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e))
                if matches!(
                    e.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::NotConnected
                        | io::ErrorKind::WriteZero
                ) =>
            {
                self.get_mut().write_cipher_buf.clear();
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }
}

// ============================================================================
// TLS 1.3 Wire Helpers & Key Schedule Primitives
// ============================================================================

pub fn build_tls13_client_hello(
    client_random: &[u8; 32],
    session_id: &[u8; 32],
    sni: &str,
    x25519_pub: &[u8; 32],
    alpn_list: &[String],
) -> Vec<u8> {
    build_tls13_client_hello_with_pq(client_random, session_id, sni, x25519_pub, None, alpn_list)
}

pub fn build_tls13_client_hello_with_pq(
    client_random: &[u8; 32],
    session_id: &[u8; 32],
    sni: &str,
    x25519_pub: &[u8; 32],
    pq_11ec_share: Option<&[u8]>,
    alpn_list: &[String],
) -> Vec<u8> {
    let mut exts = Vec::with_capacity(1600);

    // Leading GREASE extension (matches Chrome uTLS)
    push_ext(&mut exts, 0x3a3a, &[]);

    // 1. server_name (0x0000)
    let sni_bytes = sni.as_bytes();
    let mut sni_ext = Vec::with_capacity(5 + sni_bytes.len());
    let list_len = (3 + sni_bytes.len()) as u16;
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0x00); // host_name
    sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(sni_bytes);
    push_ext(&mut exts, 0x0000, &sni_ext);

    // 2. extended_master_secret (0x0017) & renegotiation_info (0xff01)
    push_ext(&mut exts, 0x0017, &[]);
    push_ext(&mut exts, 0xff01, &[0x00]);

    // 3. supported_groups (0x000a): GREASE + X25519MLKEM768 (0x11ec) + x25519 (0x001d) + P-256 + P-384
    if pq_11ec_share.is_some() {
        push_ext(
            &mut exts,
            0x000a,
            &[
                0x00, 0x0a, 0xea, 0xea, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18,
            ],
        );
    } else {
        push_ext(
            &mut exts,
            0x000a,
            &[0x00, 0x08, 0xea, 0xea, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18],
        );
    }

    // 4. ec_point_formats (0x000b) & session_ticket (0x0023)
    push_ext(&mut exts, 0x000b, &[0x01, 0x00]);
    push_ext(&mut exts, 0x0023, &[]);

    // 5. ALPN (0x0010)
    let protocols: Vec<&str> = if alpn_list.is_empty() {
        vec!["h2", "http/1.1"]
    } else {
        alpn_list.iter().map(|s| s.as_str()).collect()
    };
    let mut alpn_body = Vec::new();
    for p in protocols {
        alpn_body.push(p.len() as u8);
        alpn_body.extend_from_slice(p.as_bytes());
    }
    let mut alpn_ext = Vec::with_capacity(2 + alpn_body.len());
    alpn_ext.extend_from_slice(&(alpn_body.len() as u16).to_be_bytes());
    alpn_ext.extend_from_slice(&alpn_body);
    push_ext(&mut exts, 0x0010, &alpn_ext);

    // 6. status_request / OCSP (0x0005)
    push_ext(&mut exts, 0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00]);

    // 7. signature_algorithms (0x000d) & signed_certificate_timestamp (0x0012)
    push_ext(
        &mut exts,
        0x000d,
        &[
            0x00, 0x10, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01,
            0x08, 0x06, 0x06, 0x01,
        ],
    );
    push_ext(&mut exts, 0x0012, &[]);

    // 8. key_share (0x0033): GREASE + optional X25519MLKEM768 (0x11ec, 1216B) + x25519 (0x001d, 32B)
    let mut shares = Vec::with_capacity(1264);
    shares.extend_from_slice(&[0xea, 0xea, 0x00, 0x01, 0x00]);
    if let Some(pq) = pq_11ec_share {
        shares.extend_from_slice(&0x11ecu16.to_be_bytes());
        shares.extend_from_slice(&(pq.len() as u16).to_be_bytes());
        shares.extend_from_slice(pq);
    }
    shares.extend_from_slice(&0x001du16.to_be_bytes());
    shares.extend_from_slice(&32u16.to_be_bytes());
    shares.extend_from_slice(x25519_pub);

    let mut ks_ext = Vec::with_capacity(2 + shares.len());
    ks_ext.extend_from_slice(&(shares.len() as u16).to_be_bytes());
    ks_ext.extend_from_slice(&shares);
    push_ext(&mut exts, 0x0033, &ks_ext);

    // 9. psk_key_exchange_modes (0x002d): psk_dhe_ke (0x01)
    push_ext(&mut exts, 0x002d, &[0x01, 0x01]);

    // 10. supported_versions (0x002b): GREASE + TLS 1.3 (0x0304) + TLS 1.2 (0x0303)
    push_ext(&mut exts, 0x002b, &[0x06, 0xda, 0xda, 0x03, 0x04, 0x03, 0x03]);

    // 11. trailing GREASE
    push_ext(&mut exts, 0x7a7a, &[0x00]);

    // Assemble ClientHello body
    let suites: &[u16] = &[
        0x5a5a,
        TLS_AES_128_GCM_SHA256,
        TLS_AES_256_GCM_SHA384,
        TLS_CHACHA20_POLY1305_SHA256,
        0xc02b,
        0xc02f,
        0xc02c,
        0xc030,
        0xcca9,
        0xcca8,
        0xc013,
        0xc014,
        0x009c,
        0x009d,
        0x002f,
        0x0035,
    ];

    // Pad ClientHello to >= 512 bytes like Chrome/BoringSSL
    let base_len = 4 + 2 + 32 + 1 + 32 + 2 + suites.len() * 2 + 2 + 2 + exts.len();
    if base_len < 512 {
        let pad_len = (512 - base_len).saturating_sub(4);
        push_ext(&mut exts, 0x0015, &vec![0u8; pad_len]);
    }

    let mut body = Vec::with_capacity(128 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(client_random); // 32B Random
    body.push(32); // SessionId length = 32
    body.extend_from_slice(session_id); // 32B SessionId (starts at hello_raw[39])

    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for &s in suites {
        body.extend_from_slice(&s.to_be_bytes());
    }

    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut msg = Vec::with_capacity(4 + body.len());
    msg.push(0x01); // HandshakeType::ClientHello
    let blen = body.len() as u32;
    msg.push(((blen >> 16) & 0xff) as u8);
    msg.push(((blen >> 8) & 0xff) as u8);
    msg.push((blen & 0xff) as u8);
    msg.extend_from_slice(&body);
    msg
}

fn push_ext(buf: &mut Vec<u8>, ext_type: u16, data: &[u8]) {
    buf.extend_from_slice(&ext_type.to_be_bytes());
    buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
    buf.extend_from_slice(data);
}

enum ServerKeyShare {
    X25519([u8; 32]),
    X25519MlKem768 {
        mlkem_ciphertext: Box<[u8; 1088]>,
        x25519_pub: [u8; 32],
    },
}

struct ParsedServerHello {
    cipher_suite: u16,
    server_key_share: ServerKeyShare,
}

async fn read_plaintext_server_hello<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>> {
    loop {
        let mut hdr = [0u8; 5];
        stream
            .read_exact(&mut hdr)
            .await
            .context("读取 ServerHello 记录头失败")?;
        let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut payload = vec![0u8; rlen];
        stream.read_exact(&mut payload).await?;

        match hdr[0] {
            0x14 => continue,
            0x16 => {
                if payload.is_empty() || payload[0] != 0x02 {
                    bail!("握手记录首包非 ServerHello");
                }
                return Ok(payload);
            }
            0x15 => bail!("服务端拒绝握手并返回 TLS Alert: {:?}", payload),
            other => bail!("预期 ServerHello，收到记录类型 0x{:02x}", other),
        }
    }
}

fn parse_server_hello(msg: &[u8]) -> Result<ParsedServerHello> {
    if msg.len() < 42 || msg[0] != 0x02 {
        bail!("ServerHello 长度或类型无效");
    }
    let body_len = ((msg[1] as usize) << 16) | ((msg[2] as usize) << 8) | (msg[3] as usize);
    if msg.len() < 4 + body_len {
        bail!("ServerHello 消息体不完整");
    }
    let body = &msg[4..4 + body_len];
    // [0..2] version, [2..34] server_random
    let sid_len = body[34] as usize;
    let mut pos = 35 + sid_len;
    if pos + 5 > body.len() {
        bail!("ServerHello 字段截断");
    }
    let cipher_suite = u16::from_be_bytes([body[pos], body[pos + 1]]);
    pos += 2;
    pos += 1; // compression_method

    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let exts_end = (pos + exts_len).min(body.len());

    let mut is_tls13 = false;
    let mut key_share_opt: Option<ServerKeyShare> = None;

    while pos + 4 <= exts_end {
        let etype = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let elen = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > exts_end {
            break;
        }
        let edata = &body[pos..pos + elen];
        pos += elen;

        match etype {
            0x002b => {
                if edata == [0x03, 0x04] {
                    is_tls13 = true;
                }
            }
            0x0033 => {
                if edata.len() >= 4 {
                    let group = u16::from_be_bytes([edata[0], edata[1]]);
                    let klen = u16::from_be_bytes([edata[2], edata[3]]) as usize;
                    if group == 0x001d && klen == 32 && edata.len() >= 36 {
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(&edata[4..36]);
                        key_share_opt = Some(ServerKeyShare::X25519(pk));
                    } else if group == 0x11ec && klen == 1120 && edata.len() >= 1124 {
                        let mut ct = Box::new([0u8; 1088]);
                        ct.copy_from_slice(&edata[4..1092]);
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(&edata[1092..1124]);
                        key_share_opt = Some(ServerKeyShare::X25519MlKem768 {
                            mlkem_ciphertext: ct,
                            x25519_pub: pk,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    if !is_tls13 {
        bail!("服务端未协商 TLS 1.3 (可能触发了 REALITY 降级或非 TLS 1.3 站点)");
    }
    let server_key_share = key_share_opt.ok_or_else(|| {
        anyhow!("ServerHello 缺少 X25519 / X25519MLKEM768 key_share (可能收到 HelloRetryRequest)")
    })?;
    Ok(ParsedServerHello {
        cipher_suite,
        server_key_share,
    })
}

async fn read_encrypted_record<S: AsyncRead + Unpin>(
    stream: &mut S,
    keys: &mut TrafficKeys,
) -> Result<(u8, Vec<u8>)> {
    loop {
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).await?;
        let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut body = vec![0u8; rlen];
        stream.read_exact(&mut body).await?;
        if hdr[0] == 0x14 {
            continue;
        }
        if hdr[0] != 0x17 {
            bail!("预期 TLS 1.3 加密记录 (0x17)，收到 0x{:02x}", hdr[0]);
        }
        let (inner_type, plain_len) = keys.open_record(&hdr, &mut body)?;
        body.truncate(plain_len);
        return Ok((inner_type, body));
    }
}

fn take_handshake_msg(buf: &mut BytesMut) -> Result<Option<(u8, Vec<u8>)>> {
    if buf.len() < 4 {
        return Ok(None);
    }
    let mtype = buf[0];
    let mlen = ((buf[1] as usize) << 16) | ((buf[2] as usize) << 8) | (buf[3] as usize);
    if mlen > 256 * 1024 {
        bail!("TLS 握手消息过大: {} bytes", mlen);
    }
    if buf.len() < 4 + mlen {
        return Ok(None);
    }
    let full = buf.split_to(4 + mlen).to_vec();
    Ok(Some((mtype, full)))
}

/// Extracts the 32-byte Ed25519 public key and 64-byte certificate signature from a TLS 1.3 `Certificate` body.
fn extract_ed25519_cert_and_sig(cert_msg_body: &[u8]) -> Result<([u8; 32], [u8; 64])> {
    if cert_msg_body.len() < 8 {
        bail!("TLS Certificate 消息过短");
    }
    let ctx_len = cert_msg_body[0] as usize;
    let pos = 1 + ctx_len;
    if pos + 6 > cert_msg_body.len() {
        bail!("TLS Certificate 列表截断");
    }
    // Skip 3B certificate_list_len, read first cert_data_len (3B)
    let cert_len = ((cert_msg_body[pos + 3] as usize) << 16)
        | ((cert_msg_body[pos + 4] as usize) << 8)
        | (cert_msg_body[pos + 5] as usize);
    let cert_start = pos + 6;
    if cert_start + cert_len > cert_msg_body.len() {
        bail!("X.509 证书数据不完整");
    }
    let cert_der = &cert_msg_body[cert_start..cert_start + cert_len];

    // Parse outer X.509 Certificate SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (_, outer_content) = parse_der_tlv(cert_der, 0x30)?;
    let (tbs_total_len, _tbs_content) = parse_der_tlv_with_total(outer_content, 0x30)?;
    let after_tbs = &outer_content[tbs_total_len..];
    let (sig_alg_total_len, _) = parse_der_tlv_with_total(after_tbs, 0x30)?;
    let sig_bitstring_raw = &after_tbs[sig_alg_total_len..];
    let (_, sig_bits) = parse_der_tlv(sig_bitstring_raw, 0x03)?;
    if sig_bits.len() != 65 || sig_bits[0] != 0x00 {
        let ascii_preview: String = cert_der
            .iter()
            .filter_map(|&b| if (0x20..=0x7e).contains(&b) { Some(b as char) } else { None })
            .take(120)
            .collect();
        bail!(
            "服务端证书非 REALITY 64 字节签名格式 (len={}, cert_preview='{}')",
            sig_bits.len(),
            ascii_preview
        );
    }
    let mut cert_sig = [0u8; 64];
    cert_sig.copy_from_slice(&sig_bits[1..65]);

    // Locate Ed25519 SubjectPublicKeyInfo pattern inside tbsCertificate:
    // SEQUENCE { SEQUENCE { OID 1.3.101.112 (06 03 2b 65 70) }, BIT STRING (03 21 00 <32B pubkey>) }
    const ED25519_SPKI_PREFIX: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    let spki_pos = cert_der
        .windows(ED25519_SPKI_PREFIX.len())
        .position(|w| w == ED25519_SPKI_PREFIX)
        .ok_or_else(|| anyhow!("服务端证书不包含 Ed25519 公钥 (非 REALITY 临时证书)"))?;
    let pk_offset = spki_pos + ED25519_SPKI_PREFIX.len();
    if pk_offset + 32 > cert_der.len() {
        bail!("Ed25519 公钥数据截断");
    }
    let mut ed_pk = [0u8; 32];
    ed_pk.copy_from_slice(&cert_der[pk_offset..pk_offset + 32]);

    Ok((ed_pk, cert_sig))
}

fn parse_der_tlv(input: &[u8], expected_tag: u8) -> Result<(usize, &[u8])> {
    let (_, content) = parse_der_tlv_with_total(input, expected_tag)?;
    Ok((content.len(), content))
}

fn parse_der_tlv_with_total(input: &[u8], expected_tag: u8) -> Result<(usize, &[u8])> {
    if input.len() < 2 || input[0] != expected_tag {
        bail!("ASN.1 DER 标签不匹配 (expected 0x{:02x})", expected_tag);
    }
    let len_byte = input[1];
    let (hdr_len, content_len) = if (len_byte & 0x80) == 0 {
        (2usize, len_byte as usize)
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 3 || input.len() < 2 + num_octets {
            bail!("ASN.1 DER 长度字段无效");
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        (2 + num_octets, len)
    };
    if input.len() < hdr_len + content_len {
        bail!("ASN.1 DER 内容截断");
    }
    Ok((hdr_len + content_len, &input[hdr_len..hdr_len + content_len]))
}

fn verify_tls13_ed25519_cv(ed_pk_bytes: &[u8; 32], transcript_hash: &[u8], cv_body: &[u8]) -> Result<()> {
    if cv_body.len() < 4 {
        bail!("CertificateVerify 过短");
    }
    let scheme = u16::from_be_bytes([cv_body[0], cv_body[1]]);
    let sig_len = u16::from_be_bytes([cv_body[2], cv_body[3]]) as usize;
    if scheme != 0x0807 || sig_len != 64 || cv_body.len() < 4 + 64 {
        bail!("REALITY CertificateVerify 必须为 Ed25519 (0x0807)");
    }
    let vk = VerifyingKey::from_bytes(ed_pk_bytes).context("无效的 Ed25519 公钥")?;
    let sig = EdSignature::from_slice(&cv_body[4..68]).context("无效的 Ed25519 签名")?;

    let mut signed_msg = Vec::with_capacity(64 + 34 + transcript_hash.len());
    signed_msg.extend_from_slice(&[0x20u8; 64]);
    signed_msg.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
    signed_msg.extend_from_slice(transcript_hash);

    vk.verify(&signed_msg, &sig)
        .context("TLS 1.3 Ed25519 CertificateVerify 验签失败")
}

pub struct TranscriptBuf {
    bytes: Vec<u8>,
}

impl TranscriptBuf {
    pub fn new() -> Self {
        Self {
            bytes: Vec::with_capacity(2048),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.bytes.extend_from_slice(data);
    }

    pub fn current_hash(&self, suite: Tls13Suite) -> Vec<u8> {
        match suite {
            Tls13Suite::Aes256GcmSha384 => Sha384::digest(&self.bytes).to_vec(),
            _ => Sha256::digest(&self.bytes).to_vec(),
        }
    }
}

pub fn transcript_hash_empty(suite: Tls13Suite) -> Vec<u8> {
    match suite {
        Tls13Suite::Aes256GcmSha384 => Sha384::digest(b"").to_vec(),
        _ => Sha256::digest(b"").to_vec(),
    }
}

pub fn hkdf_extract(suite: Tls13Suite, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    match suite {
        Tls13Suite::Aes256GcmSha384 => {
            let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
            prk.to_vec()
        }
        _ => {
            let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
            prk.to_vec()
        }
    }
}

pub fn hkdf_expand_label(
    suite: Tls13Suite,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> Result<Vec<u8>> {
    let full_label_len = 6 + label.len();
    let mut hkdf_label = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    hkdf_label.extend_from_slice(&(out_len as u16).to_be_bytes());
    hkdf_label.push(full_label_len as u8);
    hkdf_label.extend_from_slice(b"tls13 ");
    hkdf_label.extend_from_slice(label);
    hkdf_label.push(context.len() as u8);
    hkdf_label.extend_from_slice(context);

    let mut out = vec![0u8; out_len];
    match suite {
        Tls13Suite::Aes256GcmSha384 => {
            let hk = Hkdf::<Sha384>::from_prk(secret).map_err(|_| anyhow!("无效的 PRK"))?;
            hk.expand(&hkdf_label, &mut out)
                .map_err(|_| anyhow!("HKDF-SHA384 expand 失败"))?;
        }
        _ => {
            let hk = Hkdf::<Sha256>::from_prk(secret).map_err(|_| anyhow!("无效的 PRK"))?;
            hk.expand(&hkdf_label, &mut out)
                .map_err(|_| anyhow!("HKDF-SHA256 expand 失败"))?;
        }
    }
    Ok(out)
}

pub fn compute_hmac(suite: Tls13Suite, key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    match suite {
        Tls13Suite::Aes256GcmSha384 => {
            let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(key)
                .map_err(|_| anyhow!("HMAC-SHA384 key error"))?;
            mac.update(data);
            Ok(mac.finalize().into_bytes().to_vec())
        }
        _ => {
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
                .map_err(|_| anyhow!("HMAC-SHA256 key error"))?;
            mac.update(data);
            Ok(mac.finalize().into_bytes().to_vec())
        }
    }
}

/// Server-side REALITY TLS 1.3 handshake acceptor used for full end-to-end automated integration testing!
pub async fn accept_reality_for_test<S>(
    mut io_stream: S,
    server_reality_sk: &X25519StaticSecret,
    expected_short_id: [u8; 8],
) -> Result<RealityTlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    use ed25519_dalek::{Signer, SigningKey};

    // 1. Read ClientHello record
    let mut hdr = [0u8; 5];
    io_stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x16 {
        bail!("Expected TLS Handshake record");
    }
    let rlen = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    let mut ch_msg = vec![0u8; rlen];
    io_stream.read_exact(&mut ch_msg).await?;
    if ch_msg.len() < 75 || ch_msg[0] != 0x01 || ch_msg[38] != 32 {
        bail!("Invalid ClientHello layout");
    }

    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&ch_msg[6..38]);
    let mut encrypted_sid = [0u8; 32];
    encrypted_sid.copy_from_slice(&ch_msg[39..71]);

    // Extract client X25519 key_share from ClientHello extensions
    let client_x25519_bytes = extract_client_x25519_key_share(&ch_msg)?;
    let client_x25519_pk = X25519PublicKey::from(client_x25519_bytes);

    // Verify REALITY SessionId AEAD
    let reality_shared = server_reality_sk.diffie_hellman(&client_x25519_pk);
    let hk = Hkdf::<Sha256>::new(Some(&client_random[..20]), reality_shared.as_bytes());
    let mut auth_key = [0u8; 32];
    hk.expand(b"REALITY", &mut auth_key).unwrap();

    let mut aad_hello = ch_msg.clone();
    aad_hello[39..71].fill(0);

    let reality_aead = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&auth_key));
    let mut sid_body = encrypted_sid[..16].to_vec();
    reality_aead
        .decrypt_in_place_detached(
            Nonce::from_slice(&client_random[20..32]),
            &aad_hello,
            &mut sid_body,
            Tag::from_slice(&encrypted_sid[16..32]),
        )
        .map_err(|_| anyhow!("Mock REALITY server: SessionId AEAD authentication failed"))?;

    if sid_body[8..16] != expected_short_id {
        bail!("Mock REALITY server: short_id mismatch");
    }

    // 2. Build ServerHello (TLS_AES_128_GCM_SHA256)
    let suite = Tls13Suite::Aes128GcmSha256;
    let server_eph_sk = X25519StaticSecret::random_from_rng(OsRng);
    let server_eph_pk = X25519PublicKey::from(&server_eph_sk);
    let mut server_random = [0u8; 32];
    OsRng.fill_bytes(&mut server_random);

    let mut sh_exts = Vec::new();
    push_ext(&mut sh_exts, 0x002b, &[0x03, 0x04]); // TLS 1.3
    let mut ks = Vec::with_capacity(36);
    ks.extend_from_slice(&0x001du16.to_be_bytes());
    ks.extend_from_slice(&32u16.to_be_bytes());
    ks.extend_from_slice(server_eph_pk.as_bytes());
    push_ext(&mut sh_exts, 0x0033, &ks);

    let mut sh_body = Vec::new();
    sh_body.extend_from_slice(&[0x03, 0x03]);
    sh_body.extend_from_slice(&server_random);
    sh_body.push(32);
    sh_body.extend_from_slice(&encrypted_sid);
    sh_body.extend_from_slice(&TLS_AES_128_GCM_SHA256.to_be_bytes());
    sh_body.push(0x00);
    sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
    sh_body.extend_from_slice(&sh_exts);

    let mut sh_msg = Vec::with_capacity(4 + sh_body.len());
    sh_msg.push(0x02);
    let sh_len = sh_body.len() as u32;
    sh_msg.extend_from_slice(&[
        ((sh_len >> 16) & 0xff) as u8,
        ((sh_len >> 8) & 0xff) as u8,
        (sh_len & 0xff) as u8,
    ]);
    sh_msg.extend_from_slice(&sh_body);

    let mut transcript = TranscriptBuf::new();
    transcript.update(&ch_msg);
    transcript.update(&sh_msg);

    // Derive Handshake Secrets
    let tls_shared = server_eph_sk.diffie_hellman(&client_x25519_pk);
    let zeros = [0u8; 32];
    let early_secret = hkdf_extract(suite, &zeros, &zeros);
    let empty_hash = transcript_hash_empty(suite);
    let derived_1 = hkdf_expand_label(suite, &early_secret, b"derived", &empty_hash, 32)?;
    let hs_secret = hkdf_extract(suite, &derived_1, tls_shared.as_bytes());
    let ch_sh_hash = transcript.current_hash(suite);
    let c_hs_secret = hkdf_expand_label(suite, &hs_secret, b"c hs traffic", &ch_sh_hash, 32)?;
    let s_hs_secret = hkdf_expand_label(suite, &hs_secret, b"s hs traffic", &ch_sh_hash, 32)?;

    let mut s_hs_keys = TrafficKeys::from_secret(suite, &s_hs_secret)?;
    let mut c_hs_keys = TrafficKeys::from_secret(suite, &c_hs_secret)?;

    // Build EncryptedExtensions (0x08)
    let ee_msg = vec![0x08, 0x00, 0x00, 0x02, 0x00, 0x00];
    transcript.update(&ee_msg);

    // Build temporary Ed25519 X.509 Certificate signed with HMAC-SHA512(auth_key, ed_pub)
    let ed_signing = SigningKey::generate(&mut OsRng);
    let ed_pub_bytes = ed_signing.verifying_key().to_bytes();
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&auth_key).unwrap();
    mac.update(&ed_pub_bytes);
    let hmac_sig = mac.finalize().into_bytes();
    let cert_der = build_minimal_reality_ed25519_cert(&ed_pub_bytes, hmac_sig.as_slice());

    let mut cert_entry = Vec::new();
    let clen = cert_der.len() as u32;
    cert_entry.extend_from_slice(&[
        ((clen >> 16) & 0xff) as u8,
        ((clen >> 8) & 0xff) as u8,
        (clen & 0xff) as u8,
    ]);
    cert_entry.extend_from_slice(&cert_der);
    cert_entry.extend_from_slice(&[0x00, 0x00]); // cert extensions

    let mut cert_body = Vec::new();
    cert_body.push(0x00); // cert_request_context
    let list_len = cert_entry.len() as u32;
    cert_body.extend_from_slice(&[
        ((list_len >> 16) & 0xff) as u8,
        ((list_len >> 8) & 0xff) as u8,
        (list_len & 0xff) as u8,
    ]);
    cert_body.extend_from_slice(&cert_entry);

    let mut cert_msg = vec![
        0x0b,
        ((cert_body.len() >> 16) & 0xff) as u8,
        ((cert_body.len() >> 8) & 0xff) as u8,
        (cert_body.len() & 0xff) as u8,
    ];
    cert_msg.extend_from_slice(&cert_body);
    transcript.update(&cert_msg);

    // CertificateVerify (0x0f)
    let pre_cv_hash = transcript.current_hash(suite);
    let mut cv_to_sign = Vec::new();
    cv_to_sign.extend_from_slice(&[0x20u8; 64]);
    cv_to_sign.extend_from_slice(b"TLS 1.3, server CertificateVerify\x00");
    cv_to_sign.extend_from_slice(&pre_cv_hash);
    let ed_sig = ed_signing.sign(&cv_to_sign);

    let mut cv_msg = vec![0x0f, 0x00, 0x00, 68, 0x08, 0x07, 0x00, 64];
    cv_msg.extend_from_slice(&ed_sig.to_bytes());
    transcript.update(&cv_msg);

    // Server Finished (0x14)
    let pre_fin_hash = transcript.current_hash(suite);
    let s_fin_key = hkdf_expand_label(suite, &s_hs_secret, b"finished", b"", 32)?;
    let s_verify = compute_hmac(suite, &s_fin_key, &pre_fin_hash)?;
    let mut s_fin_msg = vec![0x14, 0x00, 0x00, s_verify.len() as u8];
    s_fin_msg.extend_from_slice(&s_verify);
    transcript.update(&s_fin_msg);

    // Send ServerHello + encrypted handshake flight
    let mut wire_flight = Vec::new();
    wire_flight.extend_from_slice(&[
        0x16,
        0x03,
        0x03,
        (sh_msg.len() >> 8) as u8,
        (sh_msg.len() & 0xff) as u8,
    ]);
    wire_flight.extend_from_slice(&sh_msg);
    let mut combined_hs = Vec::new();
    combined_hs.extend_from_slice(&ee_msg);
    combined_hs.extend_from_slice(&cert_msg);
    combined_hs.extend_from_slice(&cv_msg);
    combined_hs.extend_from_slice(&s_fin_msg);
    wire_flight.extend_from_slice(&s_hs_keys.seal_record(0x16, &combined_hs)?);
    io_stream.write_all(&wire_flight).await?;
    io_stream.flush().await?;

    // Derive Application Traffic Secrets
    let derived_2 = hkdf_expand_label(suite, &hs_secret, b"derived", &empty_hash, 32)?;
    let master_secret = hkdf_extract(suite, &derived_2, &zeros);
    let fin_hash = transcript.current_hash(suite);
    let c_ap_secret = hkdf_expand_label(suite, &master_secret, b"c ap traffic", &fin_hash, 32)?;
    let s_ap_secret = hkdf_expand_label(suite, &master_secret, b"s ap traffic", &fin_hash, 32)?;

    // Read Client Finished
    let (ctype, c_fin_plain) = read_encrypted_record(&mut io_stream, &mut c_hs_keys).await?;
    if ctype != 0x16 || c_fin_plain.len() < 4 || c_fin_plain[0] != 0x14 {
        bail!("Expected Client Finished");
    }
    let c_fin_key = hkdf_expand_label(suite, &c_hs_secret, b"finished", b"", 32)?;
    let expected_c_fin = compute_hmac(suite, &c_fin_key, &fin_hash)?;
    if expected_c_fin.ct_eq(&c_fin_plain[4..]).unwrap_u8() != 1 {
        bail!("Client Finished mismatch");
    }

    Ok(RealityTlsStream::new(
        io_stream,
        TrafficKeys::from_secret(suite, &c_ap_secret)?,
        TrafficKeys::from_secret(suite, &s_ap_secret)?,
    ))
}

fn extract_client_x25519_key_share(ch_msg: &[u8]) -> Result<[u8; 32]> {
    let sid_len = ch_msg[38] as usize;
    let mut pos = 39 + sid_len;
    let cs_len = u16::from_be_bytes([ch_msg[pos], ch_msg[pos + 1]]) as usize;
    pos += 2 + cs_len;
    let comp_len = ch_msg[pos] as usize;
    pos += 1 + comp_len;
    let exts_len = u16::from_be_bytes([ch_msg[pos], ch_msg[pos + 1]]) as usize;
    pos += 2;
    let end = (pos + exts_len).min(ch_msg.len());
    while pos + 4 <= end {
        let etype = u16::from_be_bytes([ch_msg[pos], ch_msg[pos + 1]]);
        let elen = u16::from_be_bytes([ch_msg[pos + 2], ch_msg[pos + 3]]) as usize;
        pos += 4;
        let edata = &ch_msg[pos..pos + elen];
        pos += elen;
        if etype == 0x0033 && edata.len() >= 2 {
            let mut kpos = 2;
            while kpos + 4 <= edata.len() {
                let grp = u16::from_be_bytes([edata[kpos], edata[kpos + 1]]);
                let klen = u16::from_be_bytes([edata[kpos + 2], edata[kpos + 3]]) as usize;
                kpos += 4;
                if grp == 0x001d && klen == 32 && kpos + 32 <= edata.len() {
                    let mut out = [0u8; 32];
                    out.copy_from_slice(&edata[kpos..kpos + 32]);
                    return Ok(out);
                }
                kpos += klen;
            }
        }
    }
    bail!("ClientHello missing X25519 key_share")
}

fn build_minimal_reality_ed25519_cert(ed_pub: &[u8; 32], hmac_sig: &[u8]) -> Vec<u8> {
    // Minimal valid DER X.509 Certificate structure:
    // SEQUENCE { tbsCertificate SEQUENCE { serial INTEGER 1, sigAlg Ed25519, issuer SEQUENCE{}, validity SEQUENCE{}, subject SEQUENCE{}, spki Ed25519 }, sigAlg Ed25519, BIT STRING(hmac_sig) }
    let mut tbs_inner = Vec::new();
    tbs_inner.extend_from_slice(&[0x02, 0x01, 0x01]); // serialNumber = 1
    tbs_inner.extend_from_slice(&[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]); // alg Ed25519
    tbs_inner.extend_from_slice(&[0x30, 0x00]); // issuer
    tbs_inner.extend_from_slice(&[0x30, 0x00]); // validity
    tbs_inner.extend_from_slice(&[0x30, 0x00]); // subject
    // SPKI
    tbs_inner.extend_from_slice(&[
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ]);
    tbs_inner.extend_from_slice(ed_pub);

    let tbs = wrap_der_seq(&tbs_inner);
    let sig_alg = [0x30u8, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
    let mut sig_bit = vec![0x03u8, 0x41, 0x00];
    sig_bit.extend_from_slice(&hmac_sig[..64]);

    let mut cert_inner = Vec::new();
    cert_inner.extend_from_slice(&tbs);
    cert_inner.extend_from_slice(&sig_alg);
    cert_inner.extend_from_slice(&sig_bit);
    wrap_der_seq(&cert_inner)
}

fn wrap_der_seq(content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + content.len());
    out.push(0x30);
    if content.len() < 128 {
        out.push(content.len() as u8);
    } else if content.len() < 256 {
        out.push(0x81);
        out.push(content.len() as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(content.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(content);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_reality_tls13_handshake_and_duplex_io() {
        let server_sk = X25519StaticSecret::random_from_rng(OsRng);
        let server_pk = X25519PublicKey::from(&server_sk);
        let pbk_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(server_pk.as_bytes());
        let expected_sid = decode_short_id(Some("6ba85179e30d4fc2")).unwrap();

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn(async move {
            let mut s_tls = accept_reality_for_test(server_io, &server_sk, expected_sid)
                .await
                .unwrap();
            let mut buf = [0u8; 128];
            let n = s_tls.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"hello reality");
            s_tls.write_all(b"world from reality").await.unwrap();
            s_tls.flush().await.unwrap();
        });

        let cfg = RealityClientConfig {
            server_name: "www.apple.com".to_string(),
            public_key_b64: pbk_b64,
            short_id_hex: Some("6ba85179e30d4fc2".to_string()),
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
        };
        let mut c_tls = connect_reality(client_io, &cfg).await.unwrap();
        c_tls.write_all(b"hello reality").await.unwrap();
        c_tls.flush().await.unwrap();

        let mut resp = [0u8; 128];
        let n = c_tls.read(&mut resp).await.unwrap();
        assert_eq!(&resp[..n], b"world from reality");

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_reality_poll_shutdown_sends_tls13_close_notify_without_raw_tcp_fin() {
        let server_sk = X25519StaticSecret::random_from_rng(OsRng);
        let server_pk = X25519PublicKey::from(&server_sk);
        let pbk_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(server_pk.as_bytes());
        let expected_sid = decode_short_id(Some("6ba85179e30d4fc2")).unwrap();

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server_task = tokio::spawn(async move {
            let mut s_tls = accept_reality_for_test(server_io, &server_sk, expected_sid)
                .await
                .unwrap();
            let mut req = Vec::new();
            // Client will call `shutdown()` immediately after writing; server must see clean TLS EOF
            // via decrypted `close_notify` (0x15) and STILL be able to send its response back!
            s_tls.read_to_end(&mut req).await.unwrap();
            assert_eq!(req, b"half-close request");

            s_tls.write_all(b"clean downlink after close_notify").await.unwrap();
            s_tls.flush().await.unwrap();
            s_tls.shutdown().await.unwrap();
        });

        let cfg = RealityClientConfig {
            server_name: "www.apple.com".to_string(),
            public_key_b64: pbk_b64,
            short_id_hex: Some("6ba85179e30d4fc2".to_string()),
            alpn: vec!["h2".to_string(), "http/1.1".to_string()],
        };
        let mut c_tls = connect_reality(client_io, &cfg).await.unwrap();
        c_tls.write_all(b"half-close request").await.unwrap();
        c_tls.flush().await.unwrap();
        c_tls.shutdown().await.unwrap();

        // Subsequent writes after `close_notify` must be rejected cleanly with BrokenPipe.
        let write_after = c_tls.write(b"late").await;
        assert!(matches!(write_after, Err(ref e) if e.kind() == io::ErrorKind::BrokenPipe));

        let mut resp = Vec::new();
        c_tls.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"clean downlink after close_notify");

        server_task.await.unwrap();
    }
}
