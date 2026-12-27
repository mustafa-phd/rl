//! وحدات بروتوكول `QUIC` (`RFC 9000`): ترميز `VarInt`، تعدد التدفقات، الهجرة، و`0-RTT`.

use super::TransportError;
use secret_primitives::hmac_framing::DomainHmacVerifier;
use secret_primitives::{CtDigest32, constant_time_eq, constant_time_eq_choice};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use ttl_store::{BoundedTtlStore, OverflowPolicy};

/// الحد الأقصى لقيمة عدد صحيح متغير الطول في `QUIC` (`2^62 - 1` وفق RFC 9000 §16).
pub const QUIC_VARINT_MAX: u64 = (1u64 << 62) - 1;
const DEFAULT_QUIC_MAX_STREAMS: usize = 256;
const DEFAULT_QUIC_STREAM_PENDING_BYTES: usize = 64 * 1024;
const DEFAULT_QUIC_STREAM_DELIVERED_BYTES: usize = 256 * 1024;
const DEFAULT_QUIC_TOTAL_PENDING_BYTES: usize = 512 * 1024;
const DEFAULT_QUIC_ZERO_RTT_NONCES: usize = 1_024;

/// يفك ترميز عدد صحيح متغير الطول وفق `QUIC` (`RFC 9000` §16) بدون أي تخصيص على الكومة.
/// يعيد `(القيمة، عدد البايتات المستهلكة)`.
pub fn decode_quic_varint(buf: &[u8]) -> Result<(u64, usize), TransportError> {
    let first = *buf.first().ok_or(TransportError::InvalidQuicVarInt)?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        return Err(TransportError::InvalidQuicVarInt);
    }
    let mut val = u64::from(first & 0x3F);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Ok((val, len))
}

/// يرمّز قيمة `QUIC VarInt` في مخزن ثابت الحجم (بحد أقصى 8 بايتات) دون تخصيص.
pub fn encode_quic_varint(value: u64, out: &mut [u8; 8]) -> Result<usize, TransportError> {
    if value > QUIC_VARINT_MAX {
        return Err(TransportError::InvalidQuicVarInt);
    }
    if value < (1u64 << 6) {
        out[0] = value as u8;
        Ok(1)
    } else if value < (1u64 << 14) {
        let bytes = ((value as u16) | (0b01 << 14)).to_be_bytes();
        out[..2].copy_from_slice(&bytes);
        Ok(2)
    } else if value < (1u64 << 30) {
        let bytes = ((value as u32) | (0b10 << 30)).to_be_bytes();
        out[..4].copy_from_slice(&bytes);
        Ok(4)
    } else {
        let bytes = (value | (0b11 << 62)).to_be_bytes();
        out[..8].copy_from_slice(&bytes);
        Ok(8)
    }
}

/// حالة تدفق `QUIC` مستقل بسقوف صارمة للبايتات المعلّقة والمسلَّمة لمنع استنزاف الذاكرة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicStreamBuffer {
    next_offset: u64,
    pending: BTreeMap<u64, Vec<u8>>,
    pending_bytes: usize,
    max_pending_bytes: usize,
    delivered: Vec<u8>,
    max_delivered_bytes: usize,
}

impl Default for QuicStreamBuffer {
    fn default() -> Self {
        Self::with_limits(
            DEFAULT_QUIC_STREAM_PENDING_BYTES,
            DEFAULT_QUIC_STREAM_DELIVERED_BYTES,
        )
    }
}

impl QuicStreamBuffer {
    pub const fn with_limits(max_pending_bytes: usize, max_delivered_bytes: usize) -> Self {
        Self {
            next_offset: 0,
            pending: BTreeMap::new(),
            pending_bytes: 0,
            max_pending_bytes,
            delivered: Vec::new(),
            max_delivered_bytes,
        }
    }

    /// يدخل قطعة بيانات عند إزاحة `offset` مع فرض سقف البايتات المعلّقة والمسلَّمة.
    pub fn push_frame(&mut self, offset: u64, data: &[u8]) -> Result<(), usize> {
        if offset >= self.next_offset {
            let existing_len = self.pending.get(&offset).map_or(0, Vec::len);
            let next_pending = self
                .pending_bytes
                .saturating_sub(existing_len)
                .saturating_add(data.len());
            if next_pending > self.max_pending_bytes {
                return Err(self.max_pending_bytes);
            }
            self.pending_bytes = next_pending;
            self.pending.insert(offset, data.to_vec());
        }
        while let Some(chunk) = self.pending.get(&self.next_offset) {
            if self.delivered.len().saturating_add(chunk.len()) > self.max_delivered_bytes {
                return Err(self.max_delivered_bytes);
            }
            let Some(chunk) = self.pending.remove(&self.next_offset) else {
                break;
            };
            self.pending_bytes = self.pending_bytes.saturating_sub(chunk.len());
            self.next_offset = self.next_offset.saturating_add(chunk.len() as u64);
            self.delivered.extend_from_slice(&chunk);
        }
        Ok(())
    }

    pub fn delivered(&self) -> &[u8] {
        &self.delivered
    }

    pub const fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }
}

/// نموذج اتصال `QUIC` محدود السعة عبر `BoundedTtlStore` و`DomainHmacVerifier`.
#[derive(Debug)]
pub struct QuicConnection {
    connection_id: [u8; 8],
    peer_addr: SocketAddr,
    address_validated: bool,
    retry_verifier: DomainHmacVerifier,
    streams: BoundedTtlStore<u64, QuicStreamBuffer>,
    seen_zero_rtt_nonces: BoundedTtlStore<[u8; 16], ()>,
    max_stream_pending_bytes: usize,
    max_stream_delivered_bytes: usize,
    max_total_pending_bytes: usize,
    total_pending_bytes: usize,
}

impl QuicConnection {
    pub fn new(
        connection_id: [u8; 8],
        peer_addr: SocketAddr,
        retry_secret: [u8; 32],
        address_validated: bool,
    ) -> Self {
        Self::with_limits(
            connection_id,
            peer_addr,
            retry_secret,
            address_validated,
            DEFAULT_QUIC_MAX_STREAMS,
            DEFAULT_QUIC_STREAM_PENDING_BYTES,
            DEFAULT_QUIC_STREAM_DELIVERED_BYTES,
            DEFAULT_QUIC_TOTAL_PENDING_BYTES,
            DEFAULT_QUIC_ZERO_RTT_NONCES,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_limits(
        connection_id: [u8; 8],
        peer_addr: SocketAddr,
        retry_secret: [u8; 32],
        address_validated: bool,
        max_streams: usize,
        max_stream_pending_bytes: usize,
        max_stream_delivered_bytes: usize,
        max_total_pending_bytes: usize,
        max_zero_rtt_nonces: usize,
    ) -> Self {
        Self {
            connection_id,
            peer_addr,
            address_validated,
            retry_verifier: DomainHmacVerifier::new(
                b"level20-quic-retry-v1",
                "QuicRetryVerifier",
                retry_secret,
            ),
            streams: BoundedTtlStore::new(max_streams, OverflowPolicy::RejectOnFull),
            seen_zero_rtt_nonces: BoundedTtlStore::new(
                max_zero_rtt_nonces,
                OverflowPolicy::RejectOnFull,
            ),
            max_stream_pending_bytes,
            max_stream_delivered_bytes,
            max_total_pending_bytes,
            total_pending_bytes: 0,
        }
    }

    pub const fn connection_id(&self) -> [u8; 8] {
        self.connection_id
    }

    pub const fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    pub const fn is_address_validated(&self) -> bool {
        self.address_validated
    }

    pub fn active_stream_count(&self) -> usize {
        self.streams.len()
    }

    pub const fn total_pending_bytes(&self) -> usize {
        self.total_pending_bytes
    }

    pub fn zero_rtt_nonce_count(&self) -> usize {
        self.seen_zero_rtt_nonces.len()
    }

    /// يُنشئ رمز `Retry` مصادَقًا بـ `HMAC-SHA256` مربوطًا بعنوان العميل ونافذة الزمن عبر `CtDigest32`.
    pub fn issue_retry_token(&self, peer_addr: SocketAddr, epoch_sec: u64) -> CtDigest32 {
        let bucket = (epoch_sec / 60).to_be_bytes();
        match peer_addr {
            SocketAddr::V4(v4) => {
                let ip = v4.ip().octets();
                let port = v4.port().to_be_bytes();
                self.retry_verifier
                    .compute_tag(&[&self.connection_id, &[4], &ip, &port, &bucket])
            }
            SocketAddr::V6(v6) => {
                let ip = v6.ip().octets();
                let port = v6.port().to_be_bytes();
                self.retry_verifier
                    .compute_tag(&[&self.connection_id, &[6], &ip, &port, &bucket])
            }
        }
    }

    /// يتحقق من رمز `Retry` بزمن ثابت ويعتمد عنوان النظير.
    pub fn validate_retry_token(
        &mut self,
        peer_addr: SocketAddr,
        token: &CtDigest32,
        now_sec: u64,
    ) -> Result<(), TransportError> {
        let cur = self.issue_retry_token(peer_addr, now_sec);
        let prev = self.issue_retry_token(peer_addr, now_sec.saturating_sub(60));
        let ok = constant_time_eq_choice(token.as_slice(), cur.as_slice())
            | constant_time_eq_choice(token.as_slice(), prev.as_slice());
        if bool::from(ok) {
            self.peer_addr = peer_addr;
            self.address_validated = true;
            Ok(())
        } else {
            Err(TransportError::InvalidRetryToken)
        }
    }

    /// هجرة الاتصال إلى عنوان `IP`/منفذ جديد بالاعتماد على مطابقة `Connection ID` بزمن ثابت.
    pub fn migrate_path(
        &mut self,
        offered_cid: [u8; 8],
        new_peer_addr: SocketAddr,
        path_challenge_ok: bool,
    ) -> Result<(), TransportError> {
        if !constant_time_eq(&offered_cid, &self.connection_id) || !path_challenge_ok {
            return Err(TransportError::InvalidRetryToken);
        }
        self.peer_addr = new_peer_addr;
        self.address_validated = true;
        Ok(())
    }

    /// يستقبل بيانات `STREAM` على تدفق مستقل مع فرض سقف التدفقات والبايتات المعلّقة.
    pub fn push_stream_frame(
        &mut self,
        stream_id: u64,
        offset: u64,
        data: &[u8],
    ) -> Result<(), TransportError> {
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            let before = stream.pending_bytes();
            let projected_total = self.total_pending_bytes.saturating_add(data.len());
            if offset >= stream.next_offset && projected_total > self.max_total_pending_bytes {
                return Err(TransportError::StreamBufferLimitExceeded {
                    stream_id,
                    max_bytes: self.max_total_pending_bytes,
                });
            }
            stream.push_frame(offset, data).map_err(|max_bytes| {
                TransportError::StreamBufferLimitExceeded {
                    stream_id,
                    max_bytes,
                }
            })?;
            let after = stream.pending_bytes();
            self.total_pending_bytes = self
                .total_pending_bytes
                .saturating_sub(before)
                .saturating_add(after);
            return Ok(());
        }

        if self.streams.len() >= self.streams.max_entries() {
            return Err(TransportError::StreamLimitExceeded {
                max_streams: self.streams.max_entries(),
            });
        }
        let mut buf = QuicStreamBuffer::with_limits(
            self.max_stream_pending_bytes,
            self.max_stream_delivered_bytes,
        );
        buf.push_frame(offset, data).map_err(|max_bytes| {
            TransportError::StreamBufferLimitExceeded {
                stream_id,
                max_bytes,
            }
        })?;
        let added = buf.pending_bytes();
        if self.total_pending_bytes.saturating_add(added) > self.max_total_pending_bytes {
            return Err(TransportError::StreamBufferLimitExceeded {
                stream_id,
                max_bytes: self.max_total_pending_bytes,
            });
        }
        self.streams.insert_permanent(stream_id, buf).map_err(|_| {
            TransportError::StreamLimitExceeded {
                max_streams: self.streams.max_entries(),
            }
        })?;
        self.total_pending_bytes = self.total_pending_bytes.saturating_add(added);
        Ok(())
    }

    /// يعيد البيانات المسلمة بالترتيب لتدفق معيّن.
    pub fn stream_delivered(&self, stream_id: u64) -> Result<&[u8], TransportError> {
        self.streams
            .get(&stream_id)
            .map(QuicStreamBuffer::delivered)
            .ok_or(TransportError::UnknownQuicStream { stream_id })
    }

    /// يفحص قبول طلب `0-RTT`: يرفض غير المتكافئ والمعاد تشغيله وعند امتلاء سجل `BoundedTtlStore`.
    pub fn admit_zero_rtt(
        &mut self,
        is_idempotent: bool,
        replay_nonce: [u8; 16],
    ) -> Result<(), TransportError> {
        if !is_idempotent || self.seen_zero_rtt_nonces.get(&replay_nonce).is_some() {
            return Err(TransportError::ZeroRttRejected);
        }
        self.seen_zero_rtt_nonces
            .insert_permanent(replay_nonce, ())
            .map(|_| ())
            .map_err(|_| TransportError::ZeroRttRejected)
    }

    /// يفحص قبول طلب `0-RTT` مع مهلة صلاحية `TTL` لتقليم الرموز المنتهية تلقائيًا.
    pub fn admit_zero_rtt_at(
        &mut self,
        is_idempotent: bool,
        replay_nonce: [u8; 16],
        now_sec: u64,
        ttl_secs: u64,
    ) -> Result<(), TransportError> {
        if !is_idempotent
            || self
                .seen_zero_rtt_nonces
                .get_live(&replay_nonce, now_sec)
                .is_some()
        {
            return Err(TransportError::ZeroRttRejected);
        }
        self.seen_zero_rtt_nonces
            .insert(
                replay_nonce,
                (),
                now_sec.saturating_add(ttl_secs.max(1)),
                now_sec,
            )
            .map(|_| ())
            .map_err(|_| TransportError::ZeroRttRejected)
    }
}
