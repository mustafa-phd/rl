//! وحدة الدرس 20.3: بروتوكولات النقل (`TCP` و`UDP` و`QUIC` — RFC 9000).
//!
//! تتضمن:
//! - آلة حالة مصافحة `TCP` الثلاثية (`Listen` -> `SynReceived` -> `Established` -> `TimeWait`)
//!   مع نافذة منزلقة وتحكم ازدحام (`AIMD`)، وتوليد/تحقق ملفات `SYN Cookie` بلا حالة عبر `HMAC-SHA256`.
//! - حارس تضخيم `UDP` وحدود `MTU` لمنع التجزئة والانتحال.
//! - ترميز وفك `QUIC VarInt` (`RFC 9000` §16) صفري التخصيص، وتعدد تدفقات مستقل بلا حجب رأس الطابور،
//!   وهجرة معرّف الاتصال (`Connection ID`)، ورمز `Retry` المصادَق، وحراسة إعادة تشغيل `0-RTT`.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use subtle::ConstantTimeEq;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

/// الحد الأقصى لقيمة عدد صحيح متغير الطول في `QUIC` (`2^62 - 1` وفق RFC 9000 §16).
pub const QUIC_VARINT_MAX: u64 = (1u64 << 62) - 1;

/// أخطاء طبقة النقل (`TCP`/`UDP`/`QUIC`) المغلقة على الفشل.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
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

/// مولّد ومدقّق ملفات `SYN Cookie` بلا حالة باستخدام `HMAC-SHA256` لمقاومة فيضان `SYN`.
pub struct SynCookieEngine<'a> {
    secret: &'a [u8; 32],
}

impl<'a> SynCookieEngine<'a> {
    pub const fn new(secret: &'a [u8; 32]) -> Self {
        Self { secret }
    }

    fn compute_tag(
        &self,
        client_addr: SocketAddr,
        server_port: u16,
        client_isn: u32,
        epoch_bucket: u32,
    ) -> [u8; 4] {
        let Ok(mut mac) = HmacSha256::new_from_slice(self.secret) else {
            return [0u8; 4];
        };
        mac.update(b"level20-syn-cookie-v1");
        match client_addr {
            SocketAddr::V4(v4) => {
                mac.update(&[4]);
                mac.update(&v4.ip().octets());
                mac.update(&v4.port().to_be_bytes());
            }
            SocketAddr::V6(v6) => {
                mac.update(&[6]);
                mac.update(&v6.ip().octets());
                mac.update(&v6.port().to_be_bytes());
            }
        }
        mac.update(&server_port.to_be_bytes());
        mac.update(&client_isn.to_be_bytes());
        mac.update(&epoch_bucket.to_be_bytes());
        let out = mac.finalize().into_bytes();
        [out[0], out[1], out[2], out[3]]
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
        let ok = offered.ct_eq(&cur) | offered.ct_eq(&prev);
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

/// حالة تدفق `QUIC` مستقل (فقدان حزمة في تدفق لا يعطّل التدفقات الأخرى).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuicStreamBuffer {
    next_offset: u64,
    pending: BTreeMap<u64, Vec<u8>>,
    delivered: Vec<u8>,
}

impl QuicStreamBuffer {
    /// يدخل قطعة بيانات عند إزاحة `offset` ويفرّغ أي بيانات متصلة جاهزة للتسليم فورًا.
    pub fn push_frame(&mut self, offset: u64, data: &[u8]) {
        if offset >= self.next_offset {
            self.pending.insert(offset, data.to_vec());
        }
        while let Some(chunk) = self.pending.remove(&self.next_offset) {
            self.next_offset = self.next_offset.saturating_add(chunk.len() as u64);
            self.delivered.extend_from_slice(&chunk);
        }
    }

    pub fn delivered(&self) -> &[u8] {
        &self.delivered
    }
}

/// نموذج اتصال `QUIC` يدعم تعدد التدفقات المستقلة، وهجرة `Connection ID`،
/// ورمز `Retry` المصادَق، ومنع إعادة تشغيل `0-RTT`.
pub struct QuicConnection {
    connection_id: [u8; 8],
    peer_addr: SocketAddr,
    address_validated: bool,
    retry_secret: [u8; 32],
    streams: BTreeMap<u64, QuicStreamBuffer>,
    seen_zero_rtt_nonces: HashSet<[u8; 16]>,
}

impl Drop for QuicConnection {
    fn drop(&mut self) {
        use sha2::digest::zeroize::Zeroize as _;
        self.retry_secret.zeroize();
    }
}

impl fmt::Debug for QuicConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicConnection")
            .field("connection_id", &self.connection_id)
            .field("peer_addr", &self.peer_addr)
            .field("address_validated", &self.address_validated)
            .field("retry_secret", &"[REDACTED]")
            .field("streams", &self.streams)
            .field("seen_zero_rtt_nonces", &self.seen_zero_rtt_nonces)
            .finish()
    }
}

impl QuicConnection {
    pub fn new(
        connection_id: [u8; 8],
        peer_addr: SocketAddr,
        retry_secret: [u8; 32],
        address_validated: bool,
    ) -> Self {
        Self {
            connection_id,
            peer_addr,
            address_validated,
            retry_secret,
            streams: BTreeMap::new(),
            seen_zero_rtt_nonces: HashSet::new(),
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

    /// يُنشئ رمز `Retry` مصادَقًا بـ `HMAC-SHA256` مربوطًا بعنوان العميل ونافذة الزمن.
    pub fn issue_retry_token(&self, peer_addr: SocketAddr, epoch_sec: u64) -> [u8; 32] {
        let Ok(mut mac) = HmacSha256::new_from_slice(&self.retry_secret) else {
            return [0u8; 32];
        };
        mac.update(b"level20-quic-retry-v1");
        mac.update(&self.connection_id);
        match peer_addr {
            SocketAddr::V4(v4) => {
                mac.update(&[4]);
                mac.update(&v4.ip().octets());
                mac.update(&v4.port().to_be_bytes());
            }
            SocketAddr::V6(v6) => {
                mac.update(&[6]);
                mac.update(&v6.ip().octets());
                mac.update(&v6.port().to_be_bytes());
            }
        }
        mac.update(&(epoch_sec / 60).to_be_bytes());
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        out
    }

    /// يتحقق من رمز `Retry` بزمن ثابت ويعتمد عنوان النظير.
    pub fn validate_retry_token(
        &mut self,
        peer_addr: SocketAddr,
        token: &[u8; 32],
        now_sec: u64,
    ) -> Result<(), TransportError> {
        let cur = self.issue_retry_token(peer_addr, now_sec);
        let prev = self.issue_retry_token(peer_addr, now_sec.saturating_sub(60));
        let ok = token.ct_eq(&cur) | token.ct_eq(&prev);
        if bool::from(ok) {
            self.peer_addr = peer_addr;
            self.address_validated = true;
            Ok(())
        } else {
            Err(TransportError::InvalidRetryToken)
        }
    }

    /// هجرة الاتصال إلى عنوان `IP`/منفذ جديد (مثلاً من Wi-Fi إلى 5G) بالاعتماد على مطابقة `Connection ID`.
    pub fn migrate_path(
        &mut self,
        offered_cid: [u8; 8],
        new_peer_addr: SocketAddr,
        path_challenge_ok: bool,
    ) -> Result<(), TransportError> {
        if !bool::from(offered_cid.ct_eq(&self.connection_id)) || !path_challenge_ok {
            return Err(TransportError::InvalidRetryToken);
        }
        self.peer_addr = new_peer_addr;
        self.address_validated = true;
        Ok(())
    }

    /// يستقبل بيانات `STREAM` على تدفق مستقل دون أن يعيق التدفقات الأخرى.
    pub fn push_stream_frame(&mut self, stream_id: u64, offset: u64, data: &[u8]) {
        self.streams
            .entry(stream_id)
            .or_default()
            .push_frame(offset, data);
    }

    /// يعيد البيانات المسلمة بالترتيب لتدفق معيّن.
    pub fn stream_delivered(&self, stream_id: u64) -> Result<&[u8], TransportError> {
        self.streams
            .get(&stream_id)
            .map(QuicStreamBuffer::delivered)
            .ok_or(TransportError::UnknownQuicStream { stream_id })
    }

    /// يفحص قبول طلب `0-RTT`: يرفض فورًا الطلبات غير المتكافئة (`!is_idempotent`) أو الرموز المعاد تشغيلها.
    pub fn admit_zero_rtt(
        &mut self,
        is_idempotent: bool,
        replay_nonce: [u8; 16],
    ) -> Result<(), TransportError> {
        if !is_idempotent || !self.seen_zero_rtt_nonces.insert(replay_nonce) {
            return Err(TransportError::ZeroRttRejected);
        }
        Ok(())
    }
}
