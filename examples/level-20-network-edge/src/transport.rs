//! وحدة الدرس 20.3: بروتوكولات النقل (`TCP` و`UDP` و`QUIC` — RFC 9000).
//!
//! تتضمن:
//! - آلة حالة مصافحة `TCP` الثلاثية (`Listen` -> `SynReceived` -> `Established` -> `TimeWait`)
//!   مع نافذة منزلقة وتحكم ازدحام (`AIMD`)، وتوليد/تحقق ملفات `SYN Cookie` بلا حالة عبر `HMAC-SHA256`.
//! - حارس تضخيم `UDP` وحدود `MTU` لمنع التجزئة والانتحال.
//! - ترميز وفك `QUIC VarInt` (`RFC 9000` §16) صفري التخصيص، وتعدد تدفقات مستقل بلا حجب رأس الطابور،
//!   وهجرة معرّف الاتصال (`Connection ID`)، ورمز `Retry` المصادَق، وحراسة إعادة تشغيل `0-RTT`.

use secret_primitives::constant_time_eq_choice;
use secret_primitives::hmac_framing::DomainHmacVerifier;
use std::net::SocketAddr;
use thiserror::Error;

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
    #[error("QUIC stream {stream_id} pending frame cap ({max_frames}) exceeded")]
    StreamFrameLimitExceeded { stream_id: u64, max_frames: usize },
    #[error("QUIC stream {stream_id} received conflicting overlapping data at offset {offset}")]
    StreamFrameConflict { stream_id: u64, offset: u64 },
    #[error("QUIC path challenge missing, expired, or response mismatch")]
    InvalidPathResponse,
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

mod quic;
mod quic_stream;
pub use quic::{
    PathChallenged, PathValidated, QUIC_VARINT_MAX, QuicConnection, QuicPathMigration,
    QuicPathState, decode_quic_varint, encode_quic_varint,
};
pub use quic_stream::QuicStreamBuffer;
