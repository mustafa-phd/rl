//! وحدة الدرس 20.3: بروتوكولات النقل (`TCP` و`UDP` و`QUIC` — RFC 9000).
//!
//! تتضمن:
//! - آلة حالة مصافحة `TCP` الثلاثية (`Listen` -> `SynReceived` -> `Established` -> `TimeWait`)
//!   مع نافذة منزلقة وتحكم ازدحام (`AIMD`)، وتوليد/تحقق ملفات `SYN Cookie` بلا حالة عبر `HMAC-SHA256`.
//! - حارس تضخيم `UDP` وحدود `MTU` لمنع التجزئة والانتحال.
//! - ترميز وفك `QUIC VarInt` (`RFC 9000` §16) صفري التخصيص، وتعدد تدفقات مستقل بلا حجب رأس الطابور،
//!   وهجرة معرّف الاتصال (`Connection ID`)، ورمز `Retry` المصادَق، وحراسة إعادة تشغيل `0-RTT`.

use secret_primitives::hmac_framing::DomainHmacVerifier;
use secret_primitives::{CtDigest32, constant_time_eq, constant_time_eq_choice};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use thiserror::Error;
use ttl_store::{BoundedTtlStore, OverflowPolicy};

/// الحد الأقصى لقيمة عدد صحيح متغير الطول في `QUIC` (`2^62 - 1` وفق RFC 9000 §16).
pub const QUIC_VARINT_MAX: u64 = (1u64 << 62) - 1;
const DEFAULT_QUIC_MAX_STREAMS: usize = 256;
const DEFAULT_QUIC_STREAM_PENDING_BYTES: usize = 64 * 1024;
const DEFAULT_QUIC_STREAM_DELIVERED_BYTES: usize = 256 * 1024;
const DEFAULT_QUIC_TOTAL_PENDING_BYTES: usize = 512 * 1024;
const DEFAULT_QUIC_ZERO_RTT_NONCES: usize = 1_024;

/// أخطاء طبقة النقل (`TCP`/`UDP`/`QUIC`) المغلقة على الفشل.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum TransportError {
    #[error("invalid TCP state transition from {state:?} on event `{event}`")]
    InvalidTcpTransition {
        state: TcpState,
        event: &'static str,
    },
    #[error("TCP sequence or ACK number mismatch (expected {expected}, got {got})")]
    TcpSequenceMismatch { expected: u32, got: u32 },
    #[error("SYN cookie verification failed")]
    InvalidSynCookie,
    #[error("UDP payload ({payload_bytes} B) exceeds safe non-fragmenting MTU ({max_payload} B)")]
    UdpExceedsMtu {
        payload_bytes: usize,
        max_payload: usize,
    },
    #[error(
        "UDP amplification cap exceeded: response {response_bytes} B > {max_factor}x request {request_bytes} B"
    )]
    UdpAmplificationBlocked {
        request_bytes: usize,
        response_bytes: usize,
        max_factor: usize,
    },
    #[error("QUIC variable-length integer is truncated or exceeds 2^62 - 1")]
    InvalidQuicVarInt,
    #[error("QUIC Retry token authentication failed or expired")]
    InvalidRetryToken,
    #[error("QUIC 0-RTT request rejected: non-idempotent method or replayed token")]
    ZeroRttRejected,
    #[error("QUIC stream {stream_id} not found or closed")]
    UnknownQuicStream { stream_id: u64 },
    #[error("QUIC active stream limit ({max_streams}) exceeded")]
    StreamLimitExceeded { max_streams: usize },
    #[error("QUIC stream {stream_id} buffer cap ({max_bytes} B) exceeded")]
    StreamBufferLimitExceeded { stream_id: u64, max_bytes: usize },
}

/// حالات اتصال `TCP` الأساسية (RFC 9293).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    Listen,
    SynReceived,
    Established,
    TimeWait,
    Closed,
}

/// آلة حالة مصافحة `TCP` الثلاثية مع تتبع أرقام التتابع والإقرار والنافذة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpHandshake {
    state: TcpState,
    server_isn: u32,
    next_expected_client_seq: u32,
    recv_window: u16,
}

impl TcpHandshake {
    /// ينشئ مستمع `TCP` جديدًا برقم تتابع ابتدائي للخادم ونافذة استقبال.
    pub const fn listen(server_isn: u32, recv_window: u16) -> Self {
        Self {
            state: TcpState::Listen,
            server_isn,
            next_expected_client_seq: 0,
            recv_window,
        }
    }

    pub const fn state(&self) -> TcpState {
        self.state
    }

    pub const fn recv_window(&self) -> u16 {
        self.recv_window
    }

    /// يستقبل حزمة `SYN` من العميل ويعيد `(server_isn, ack_num)` لإرسال `SYN-ACK`.
    pub fn on_syn(&mut self, client_isn: u32) -> Result<(u32, u32), TransportError> {
        if self.state != TcpState::Listen {
            return Err(TransportError::InvalidTcpTransition {
                state: self.state,
                event: "SYN",
            });
        }
        self.next_expected_client_seq = client_isn.wrapping_add(1);
        self.state = TcpState::SynReceived;
        Ok((self.server_isn, self.next_expected_client_seq))
    }

    /// يستقبل حزمة `ACK` النهائية لإتمام المصافحة الثلاثية.
    pub fn on_handshake_ack(
        &mut self,
        client_seq: u32,
        client_ack: u32,
    ) -> Result<(), TransportError> {
        if self.state != TcpState::SynReceived {
            return Err(TransportError::InvalidTcpTransition {
                state: self.state,
                event: "ACK",
            });
        }
        if client_seq != self.next_expected_client_seq {
            return Err(TransportError::TcpSequenceMismatch {
                expected: self.next_expected_client_seq,
                got: client_seq,
            });
        }
        let expected_ack = self.server_isn.wrapping_add(1);
        if client_ack != expected_ack {
            return Err(TransportError::TcpSequenceMismatch {
                expected: expected_ack,
                got: client_ack,
            });
        }
        self.state = TcpState::Established;
        Ok(())
    }

    /// ينتقل إلى حالة `TIME_WAIT` عند إغلاق الاتصال لضمان تصريف الحزم المتأخرة.
    pub fn enter_time_wait(&mut self) -> Result<(), TransportError> {
        if self.state != TcpState::Established {
            return Err(TransportError::InvalidTcpTransition {
                state: self.state,
                event: "FIN",
            });
        }
        self.state = TcpState::TimeWait;
        Ok(())
    }

    /// يغلق الاتصال بعد انقضاء مهلة `2*MSL`.
    pub fn expire_time_wait(&mut self) -> Result<(), TransportError> {
        if self.state != TcpState::TimeWait {
            return Err(TransportError::InvalidTcpTransition {
                state: self.state,
                event: "2MSL_EXPIRE",
            });
        }
        self.state = TcpState::Closed;
        Ok(())
    }
}

/// متحكم ازدحام `TCP` بنمط `AIMD` (بداية بطيئة ثم زيادة جمعية وتخفيض ضربي).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CongestionController {
    cwnd_mss: u32,
    ssthresh_mss: u32,
}

impl CongestionController {
    pub const fn new(initial_cwnd_mss: u32, initial_ssthresh_mss: u32) -> Self {
        let cwnd = if initial_cwnd_mss == 0 {
            1
        } else {
            initial_cwnd_mss
        };
        let ssthresh = if initial_ssthresh_mss < 2 {
            2
        } else {
            initial_ssthresh_mss
        };
        Self {
            cwnd_mss: cwnd,
            ssthresh_mss: ssthresh,
        }
    }

    pub const fn cwnd_mss(&self) -> u32 {
        self.cwnd_mss
    }

    pub const fn ssthresh_mss(&self) -> u32 {
        self.ssthresh_mss
    }

    /// عند وصول `ACK` سليم في كل دورة: يضاعف في البداية البطيئة أو يزيد بمقدار 1 في تجنب الازدحام.
    pub fn on_rtt_ack(&mut self) {
        if self.cwnd_mss < self.ssthresh_mss {
            self.cwnd_mss = self
                .cwnd_mss
                .saturating_mul(2)
                .min(self.ssthresh_mss.max(1));
        } else {
            self.cwnd_mss = self.cwnd_mss.saturating_add(1);
        }
    }

    /// عند فقدان حزمة: يخفض عتبة البداية البطيئة ونافذة الازدحام إلى النصف (بحد أدنى 2).
    pub fn on_packet_loss(&mut self) {
        self.ssthresh_mss = (self.cwnd_mss / 2).max(2);
        self.cwnd_mss = self.ssthresh_mss;
    }
}

/// مولّد ومدقّق ملفات `SYN Cookie` بلا حالة عبر `secret_primitives::DomainHmacVerifier`.
#[derive(Debug)]
pub struct SynCookieEngine {
    verifier: DomainHmacVerifier,
}

impl SynCookieEngine {
    pub const fn new(secret: [u8; 32]) -> Self {
        Self {
            verifier: DomainHmacVerifier::new(b"level20-syn-cookie-v1", "SynCookieEngine", secret),
        }
    }

    fn compute_tag(
        &self,
        client_addr: SocketAddr,
        server_port: u16,
        client_isn: u32,
        epoch_bucket: u32,
    ) -> [u8; 4] {
        let srv_port = server_port.to_be_bytes();
        let isn = client_isn.to_be_bytes();
        let epoch = epoch_bucket.to_be_bytes();
        let digest = match client_addr {
            SocketAddr::V4(v4) => {
                let ip = v4.ip().octets();
                let port = v4.port().to_be_bytes();
                self.verifier
                    .compute_tag(&[&[4], &ip, &port, &srv_port, &isn, &epoch])
            }
            SocketAddr::V6(v6) => {
                let ip = v6.ip().octets();
                let port = v6.port().to_be_bytes();
                self.verifier
                    .compute_tag(&[&[6], &ip, &port, &srv_port, &isn, &epoch])
            }
        };
        let bytes = digest.as_bytes();
        [bytes[0], bytes[1], bytes[2], bytes[3]]
    }

    /// يُصدر رقم تتابع ابتدائي مشفَّر كملف `SYN Cookie` دون تخصيص جدول حالة قبل إتمام المصافحة.
    pub fn issue(
        &self,
        client_addr: SocketAddr,
        server_port: u16,
        client_isn: u32,
        epoch_bucket: u32,
    ) -> u32 {
        u32::from_be_bytes(self.compute_tag(client_addr, server_port, client_isn, epoch_bucket))
    }

    /// يتحقق من `client_ack - 1` بزمن ثابت مع السماح بنافذة دورة واحدة سابقة.
    pub fn verify(
        &self,
        client_addr: SocketAddr,
        server_port: u16,
        client_seq: u32,
        client_ack: u32,
        current_epoch_bucket: u32,
    ) -> Result<(), TransportError> {
        let client_isn = client_seq.wrapping_sub(1);
        let offered = client_ack.wrapping_sub(1).to_be_bytes();
        let cur = self.compute_tag(client_addr, server_port, client_isn, current_epoch_bucket);
        let prev = self.compute_tag(
            client_addr,
            server_port,
            client_isn,
            current_epoch_bucket.saturating_sub(1),
        );
        let ok = constant_time_eq_choice(&offered, &cur) | constant_time_eq_choice(&offered, &prev);
        if bool::from(ok) {
            Ok(())
        } else {
            Err(TransportError::InvalidSynCookie)
        }
    }
}

/// حارس طبقة `UDP` لمنع التجزئة وتضخيم هجمات حجب الخدمة الموزّعة قبل التحقق من العنوان.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpAmplificationGuard {
    max_unfragmented_payload: usize,
    max_amplification_factor: usize,
}

impl UdpAmplificationGuard {
    /// يُنشئ حارسًا بحد حمولة آمنة (مثل `1200` بايت لـ `QUIC`) وسقف تضخيم (مثل `3` أضعاف وفق RFC 9000 §8.1).
    pub const fn new(max_unfragmented_payload: usize, max_amplification_factor: usize) -> Self {
        Self {
            max_unfragmented_payload,
            max_amplification_factor,
        }
    }

    /// يفحص إمكانية إرسال رد `UDP` لنظير لم يُتحقق من عنوانه بعد (أو تحقق منه).
    pub const fn check_response(
        &self,
        request_bytes: usize,
        response_bytes: usize,
        address_validated: bool,
    ) -> Result<(), TransportError> {
        if response_bytes > self.max_unfragmented_payload {
            return Err(TransportError::UdpExceedsMtu {
                payload_bytes: response_bytes,
                max_payload: self.max_unfragmented_payload,
            });
        }
        if !address_validated {
            let allowed = request_bytes.saturating_mul(self.max_amplification_factor);
            if response_bytes > allowed {
                return Err(TransportError::UdpAmplificationBlocked {
                    request_bytes,
                    response_bytes,
                    max_factor: self.max_amplification_factor,
                });
            }
        }
        Ok(())
    }
}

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
