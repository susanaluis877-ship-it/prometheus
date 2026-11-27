//! Xray `xtls-rprx-vision` flow framing stream (`VisionStream`).
//!
//! Frame format per Xray-core specification:
//! - Initial frame in each direction: `[UUID(16B), command(1B), content_len(2B BE), padding_len(2B BE), content, padding]`
//! - Continuation frames (`command == 0x00`): `[command(1B), content_len(2B BE), padding_len(2B BE), content, padding]`
//! - Once `command == 0x01 (End)` or `0x02 (Direct)` is sent/received, that direction switches permanently to raw copy!

use bytes::{Buf, BufMut, BytesMut};
use rand::Rng;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use uuid::Uuid;

pub const CMD_PADDING_CONTINUE: u8 = 0x00;
pub const CMD_PADDING_END: u8 = 0x01;
pub const CMD_PADDING_DIRECT: u8 = 0x02;

pub struct VisionStream<S> {
    inner: S,
    user_uuid: [u8; 16],

    // Read state
    read_expect_uuid: bool,
    read_padding_active: bool,
    read_wire_buf: BytesMut,
    read_plain_buf: BytesMut,
    read_remaining_content: usize,
    read_remaining_padding: usize,
    read_end_after_frame: bool,
    read_direct_splice_after_frame: bool,

    // Write state
    write_send_uuid: bool,
    write_padding_active: bool,
    write_packets_padded: u8,
    write_wire_buf: BytesMut,
}

impl<S> VisionStream<S> {
    pub fn new(inner: S, uuid: Uuid) -> Self {
        Self {
            inner,
            user_uuid: *uuid.as_bytes(),
            read_expect_uuid: true,
            read_padding_active: true,
            read_wire_buf: BytesMut::with_capacity(32 * 1024),
            read_plain_buf: BytesMut::with_capacity(32 * 1024),
            read_remaining_content: 0,
            read_remaining_padding: 0,
            read_end_after_frame: false,
            read_direct_splice_after_frame: false,
            write_send_uuid: true,
            write_padding_active: true,
            write_packets_padded: 0,
            write_wire_buf: BytesMut::with_capacity(32 * 1024),
        }
    }
}

impl<S: crate::VisionTransportStream> crate::VisionTransportStream for VisionStream<S> {
    fn switch_read_to_direct_raw(&mut self) {
        self.inner.switch_read_to_direct_raw();
    }
}

impl<S: crate::VisionTransportStream> VisionStream<S> {
    fn process_read_frames(&mut self) -> io::Result<()> {
        loop {
            if !self.read_padding_active {
                if !self.read_wire_buf.is_empty() {
                    self.read_plain_buf.extend_from_slice(&self.read_wire_buf.split());
                }
                return Ok(());
            }

            if self.read_remaining_content > 0 {
                let avail = self.read_wire_buf.len().min(self.read_remaining_content);
                if avail == 0 {
                    return Ok(());
                }
                self.read_plain_buf
                    .extend_from_slice(&self.read_wire_buf.split_to(avail));
                self.read_remaining_content -= avail;
                if self.read_remaining_content > 0 {
                    return Ok(());
                }
            }

            if self.read_remaining_padding > 0 {
                let avail = self.read_wire_buf.len().min(self.read_remaining_padding);
                if avail == 0 {
                    return Ok(());
                }
                self.read_wire_buf.advance(avail);
                self.read_remaining_padding -= avail;
                if self.read_remaining_padding > 0 {
                    return Ok(());
                }
            }

            if self.read_end_after_frame {
                self.read_padding_active = false;
                self.read_end_after_frame = false;
                if self.read_direct_splice_after_frame {
                    self.read_direct_splice_after_frame = false;
                    self.inner.switch_read_to_direct_raw();
                }
                continue;
            }

            // Need next Vision frame header
            if self.read_expect_uuid {
                if self.read_wire_buf.len() < 21 {
                    return Ok(());
                }
                if self.read_wire_buf[..16] != self.user_uuid {
                    self.read_padding_active = false;
                    self.read_expect_uuid = false;
                    continue;
                }
                self.read_wire_buf.advance(16);
                self.read_expect_uuid = false;
            } else if self.read_wire_buf.len() < 5 {
                return Ok(());
            }

            let cmd = self.read_wire_buf[0];
            let content_len = u16::from_be_bytes([self.read_wire_buf[1], self.read_wire_buf[2]]) as usize;
            let padding_len = u16::from_be_bytes([self.read_wire_buf[3], self.read_wire_buf[4]]) as usize;
            self.read_wire_buf.advance(5);

            match cmd {
                CMD_PADDING_CONTINUE => {}
                CMD_PADDING_END => {
                    self.read_end_after_frame = true;
                }
                CMD_PADDING_DIRECT => {
                    self.read_end_after_frame = true;
                    self.read_direct_splice_after_frame = true;
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("未知的 XTLS-Vision 命令字节: 0x{:02x}", other),
                    ));
                }
            }

            self.read_remaining_content = content_len;
            self.read_remaining_padding = padding_len;
            if content_len == 0 && padding_len == 0 && self.read_end_after_frame {
                self.read_padding_active = false;
                self.read_end_after_frame = false;
                if self.read_direct_splice_after_frame {
                    self.read_direct_splice_after_frame = false;
                    self.inner.switch_read_to_direct_raw();
                }
            }
        }
    }
}

impl<S: crate::VisionTransportStream> AsyncRead for VisionStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        loop {
            this.process_read_frames()?;

            if !this.read_plain_buf.is_empty() {
                let n = this.read_plain_buf.len().min(buf.remaining());
                buf.put_slice(&this.read_plain_buf.split_to(n));
                return Poll::Ready(Ok(()));
            }

            let mut tmp = [0u8; 32768];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    this.read_wire_buf.extend_from_slice(filled);
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for VisionStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        while !this.write_wire_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_wire_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Vision 底层写入断开",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_wire_buf.advance(n),
            }
        }

        if !this.write_padding_active {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let chunk_len = buf.len().min(8192);
        let chunk = &buf[..chunk_len];

        // Determine XTLS-Vision command based on inner TLS 1.3 handshake vs ApplicationData
        let is_tls_handshake = chunk.len() >= 3 && chunk[0] == 0x16 && chunk[1] == 0x03;
        let is_tls_appdata = chunk.len() >= 3 && chunk[0] == 0x17 && chunk[1] == 0x03;

        let cmd = if this.write_send_uuid && !is_tls_handshake {
            // Non-TLS inner payload (e.g. plain HTTP): pad initial packet and end padding
            this.write_padding_active = false;
            CMD_PADDING_END
        } else if is_tls_appdata {
            // End client->server Vision padding while keeping uplink protected by outer TLS
            this.write_padding_active = false;
            CMD_PADDING_END
        } else if this.write_packets_padded >= 6 {
            this.write_padding_active = false;
            CMD_PADDING_END
        } else {
            CMD_PADDING_CONTINUE
        };

        let pad_len: u16 = if chunk_len < 900 && cmd == CMD_PADDING_CONTINUE {
            rand::thread_rng().gen_range(64..=256)
        } else {
            rand::thread_rng().gen_range(0..=64)
        };

        if this.write_send_uuid {
            this.write_wire_buf.extend_from_slice(&this.user_uuid);
            this.write_send_uuid = false;
        }
        this.write_wire_buf.put_u8(cmd);
        this.write_wire_buf
            .extend_from_slice(&(chunk_len as u16).to_be_bytes());
        this.write_wire_buf.extend_from_slice(&pad_len.to_be_bytes());
        this.write_wire_buf.extend_from_slice(chunk);
        if pad_len > 0 {
            let start = this.write_wire_buf.len();
            this.write_wire_buf.resize(start + pad_len as usize, 0);
            rand::thread_rng().fill(&mut this.write_wire_buf[start..]);
        }
        this.write_packets_padded = this.write_packets_padded.saturating_add(1);

        while !this.write_wire_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_wire_buf) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Vision 底层写入断开",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_wire_buf.advance(n),
            }
        }

        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while !this.write_wire_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_wire_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Vision flush zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_wire_buf.advance(n),
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn test_vision_stream_tls_handshake_to_direct_transition() {
        let uuid = Uuid::new_v4();
        let (c_raw, s_raw) = tokio::io::duplex(64 * 1024);
        let mut c_vis = VisionStream::new(c_raw, uuid);
        let mut s_vis = VisionStream::new(s_raw, uuid);

        // 1. Simulated inner TLS ClientHello (0x16 0x03 0x01 ...)
        let fake_ch = b"\x16\x03\x01\x00\x05hello";
        c_vis.write_all(fake_ch).await.unwrap();
        c_vis.flush().await.unwrap();

        let mut recv1 = vec![0u8; 32];
        let n1 = s_vis.read(&mut recv1).await.unwrap();
        assert_eq!(&recv1[..n1], fake_ch);

        // 2. Simulated inner TLS ApplicationData (0x17 0x03 0x03 ...) triggers CMD_PADDING_DIRECT
        let fake_app = b"\x17\x03\x03\x00\x08GET / OK";
        c_vis.write_all(fake_app).await.unwrap();
        c_vis.flush().await.unwrap();

        // 3. Subsequent raw payload without padding overhead
        c_vis.write_all(b"RAW-STREAM-PAYLOAD").await.unwrap();
        c_vis.flush().await.unwrap();

        let mut recv_all = Vec::new();
        while recv_all.len() < fake_app.len() + b"RAW-STREAM-PAYLOAD".len() {
            let mut chunk = [0u8; 64];
            let n = s_vis.read(&mut chunk).await.unwrap();
            recv_all.extend_from_slice(&chunk[..n]);
        }
        let mut expected = fake_app.to_vec();
        expected.extend_from_slice(b"RAW-STREAM-PAYLOAD");
        assert_eq!(recv_all, expected);
    }
}
