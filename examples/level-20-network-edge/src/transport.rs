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
mod quic_stream {
    //! مخزن إعادة تجميع تدفقات `QUIC` (`QuicStreamBuffer`) بسقوف صارمة لمنع استنزاف الذاكرة.

    use super::TransportError;
    use std::collections::BTreeMap;

    pub(super) const DEFAULT_QUIC_STREAM_PENDING_BYTES: usize = 64 * 1024;
    pub(super) const DEFAULT_QUIC_STREAM_PENDING_FRAMES: usize = 256;
    pub(super) const DEFAULT_QUIC_STREAM_DELIVERED_BYTES: usize = 256 * 1024;

    /// حالة تدفق `QUIC` مستقل بسقوف صارمة لعدد الإطارات والبايتات المعلّقة والمسلَّمة لمنع استنزاف الذاكرة.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct QuicStreamBuffer {
        next_offset: u64,
        pending: BTreeMap<u64, Vec<u8>>,
        pending_bytes: usize,
        max_pending_bytes: usize,
        max_pending_frames: usize,
        delivered: Vec<u8>,
        max_delivered_bytes: usize,
    }

    impl Default for QuicStreamBuffer {
        fn default() -> Self {
            Self::with_frame_limits(
                DEFAULT_QUIC_STREAM_PENDING_BYTES,
                DEFAULT_QUIC_STREAM_DELIVERED_BYTES,
                DEFAULT_QUIC_STREAM_PENDING_FRAMES,
            )
        }
    }

    impl QuicStreamBuffer {
        pub const fn with_limits(max_pending_bytes: usize, max_delivered_bytes: usize) -> Self {
            Self::with_frame_limits(
                max_pending_bytes,
                max_delivered_bytes,
                DEFAULT_QUIC_STREAM_PENDING_FRAMES,
            )
        }

        pub const fn with_frame_limits(
            max_pending_bytes: usize,
            max_delivered_bytes: usize,
            max_pending_frames: usize,
        ) -> Self {
            Self {
                next_offset: 0,
                pending: BTreeMap::new(),
                pending_bytes: 0,
                max_pending_bytes,
                max_pending_frames: if max_pending_frames == 0 {
                    1
                } else {
                    max_pending_frames
                },
                delivered: Vec::new(),
                max_delivered_bytes,
            }
        }

        /// يدخل قطعة بيانات عند إزاحة `offset` مع تشذيب التداخل، ودمج النطاقات المتداخلة، ورفض الإطارات
        /// الفارغة والمتعارضة، والتحقق الذري من جميع السقوف قبل أي تعديل للحالة.
        pub fn push_frame(&mut self, offset: u64, data: &[u8]) -> Result<(), TransportError> {
            self.push_frame_for_stream(0, offset, data, self.max_pending_bytes)
        }

        pub(super) fn push_frame_for_stream(
            &mut self,
            stream_id: u64,
            offset: u64,
            data: &[u8],
            effective_max_pending: usize,
        ) -> Result<(), TransportError> {
            if data.is_empty() {
                return Ok(());
            }
            let end = offset.checked_add(data.len() as u64).ok_or(
                TransportError::StreamBufferLimitExceeded {
                    stream_id,
                    max_bytes: effective_max_pending,
                },
            )?;
            if offset < self.next_offset {
                Self::verify_overlap(stream_id, 0, &self.delivered, offset, data)?;
            }
            if end <= self.next_offset {
                return Ok(());
            }
            let (eff_offset, eff_data) = if offset < self.next_offset {
                let skip = (self.next_offset - offset) as usize;
                (self.next_offset, &data[skip..])
            } else {
                (offset, data)
            };
            let eff_end = eff_offset + eff_data.len() as u64;

            let mut merged_start = eff_offset;
            let mut merged_end = eff_end;
            let mut first_overlap_key: Option<u64> = None;
            let mut overlap_count = 0usize;
            let mut removed_bytes = 0usize;

            if let Some((&k, v)) = self.pending.range(..=eff_offset).next_back() {
                let v_end = k.saturating_add(v.len() as u64);
                if v_end > eff_offset {
                    Self::verify_overlap(stream_id, k, v, eff_offset, eff_data)?;
                    merged_start = merged_start.min(k);
                    merged_end = merged_end.max(v_end);
                    first_overlap_key = Some(k);
                    overlap_count += 1;
                    removed_bytes += v.len();
                }
            }
            for (&k, v) in self.pending.range(eff_offset..eff_end) {
                if first_overlap_key == Some(k) {
                    continue;
                }
                Self::verify_overlap(stream_id, k, v, eff_offset, eff_data)?;
                let v_end = k.saturating_add(v.len() as u64);
                merged_end = merged_end.max(v_end);
                overlap_count += 1;
                removed_bytes += v.len();
            }

            let merged_len = usize::try_from(merged_end - merged_start).map_err(|_| {
                TransportError::StreamBufferLimitExceeded {
                    stream_id,
                    max_bytes: effective_max_pending,
                }
            })?;

            // حساب حجم التسليم الفوري المحتمل قبل تعديل أي حالة لضمان الذرية
            if merged_start == self.next_offset {
                let mut immediate_deliver = merged_len;
                let mut cursor = merged_end;
                while let Some(next_chunk) = self.pending.get(&cursor) {
                    immediate_deliver = immediate_deliver.saturating_add(next_chunk.len());
                    cursor = cursor.saturating_add(next_chunk.len() as u64);
                }
                if self.delivered.len().saturating_add(immediate_deliver) > self.max_delivered_bytes
                {
                    return Err(TransportError::StreamBufferLimitExceeded {
                        stream_id,
                        max_bytes: self.max_delivered_bytes,
                    });
                }
            } else {
                let next_pending_frames = self
                    .pending
                    .len()
                    .saturating_sub(overlap_count)
                    .saturating_add(1);
                if next_pending_frames > self.max_pending_frames {
                    return Err(TransportError::StreamFrameLimitExceeded {
                        stream_id,
                        max_frames: self.max_pending_frames,
                    });
                }
                let next_pending_bytes = self
                    .pending_bytes
                    .saturating_sub(removed_bytes)
                    .saturating_add(merged_len);
                if next_pending_bytes > effective_max_pending {
                    return Err(TransportError::StreamBufferLimitExceeded {
                        stream_id,
                        max_bytes: effective_max_pending,
                    });
                }
            }

            let mut merged = vec![0u8; merged_len];
            while let Some((&k, _)) = self.pending.range(merged_start..eff_end).next() {
                if let Some(old) = self.pending.remove(&k) {
                    self.pending_bytes = self.pending_bytes.saturating_sub(old.len());
                    let dst_off = (k - merged_start) as usize;
                    merged[dst_off..dst_off + old.len()].copy_from_slice(&old);
                }
            }
            let in_off = (eff_offset - merged_start) as usize;
            merged[in_off..in_off + eff_data.len()].copy_from_slice(eff_data);

            if merged_start == self.next_offset {
                self.next_offset = self.next_offset.saturating_add(merged.len() as u64);
                self.delivered.extend_from_slice(&merged);
                while let Some(chunk) = self.pending.remove(&self.next_offset) {
                    self.pending_bytes = self.pending_bytes.saturating_sub(chunk.len());
                    self.next_offset = self.next_offset.saturating_add(chunk.len() as u64);
                    self.delivered.extend_from_slice(&chunk);
                }
            } else {
                self.pending_bytes = self.pending_bytes.saturating_add(merged.len());
                self.pending.insert(merged_start, merged);
            }
            Ok(())
        }

        fn verify_overlap(
            stream_id: u64,
            existing_off: u64,
            existing: &[u8],
            new_off: u64,
            new_data: &[u8],
        ) -> Result<(), TransportError> {
            let ov_start = existing_off.max(new_off);
            let ov_end = existing_off
                .saturating_add(existing.len() as u64)
                .min(new_off.saturating_add(new_data.len() as u64));
            if ov_start < ov_end {
                let e_idx = (ov_start - existing_off) as usize;
                let n_idx = (ov_start - new_off) as usize;
                let len = (ov_end - ov_start) as usize;
                if existing[e_idx..e_idx + len] != new_data[n_idx..n_idx + len] {
                    return Err(TransportError::StreamFrameConflict {
                        stream_id,
                        offset: ov_start,
                    });
                }
            }
            Ok(())
        }

        pub fn delivered(&self) -> &[u8] {
            &self.delivered
        }

        pub const fn pending_bytes(&self) -> usize {
            self.pending_bytes
        }

        pub fn pending_frames(&self) -> usize {
            self.pending.len()
        }
    }
}
pub use quic::{
    PathChallenged, PathValidated, QUIC_VARINT_MAX, QuicConnection, QuicPathMigration,
    QuicPathState, decode_quic_varint, encode_quic_varint,
};
pub use quic_stream::QuicStreamBuffer;
