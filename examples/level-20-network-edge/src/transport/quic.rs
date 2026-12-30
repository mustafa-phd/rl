//! وحدات بروتوكول `QUIC` (`RFC 9000`): ترميز `VarInt`، تعدد التدفقات، الهجرة المحمية بـ `PATH_CHALLENGE`،
//! ذاكرة منع إعادة تشغيل رموز `Retry`، و`0-RTT`.

use super::TransportError;
use super::quic_stream::{
    DEFAULT_QUIC_STREAM_DELIVERED_BYTES, DEFAULT_QUIC_STREAM_PENDING_BYTES,
    DEFAULT_QUIC_STREAM_PENDING_FRAMES, QuicStreamBuffer,
};
use secret_primitives::hmac_framing::DomainHmacVerifier;
use secret_primitives::{CtDigest32, SecretKeyBytes, constant_time_eq, constant_time_eq_choice};
use std::fmt;
use std::net::SocketAddr;
use ttl_store::{BoundedTtlStore, MonotonicReplayStore, MonotonicWatermark, OverflowPolicy};

/// الحد الأقصى لقيمة عدد صحيح متغير الطول في `QUIC` (`2^62 - 1` وفق RFC 9000 §16).
pub use quic_varint_primitives::QUIC_VARINT_MAX;
const DEFAULT_QUIC_MAX_STREAMS: usize = 256;
const DEFAULT_QUIC_TOTAL_PENDING_BYTES: usize = 512 * 1024;
const DEFAULT_QUIC_ZERO_RTT_NONCES: usize = 1_024;
const DEFAULT_QUIC_RETRY_TOKENS: usize = 1_024;
const QUIC_RETRY_REPLAY_WINDOW_SECS: u64 = 120;
const QUIC_PATH_CHALLENGE_TTL_SECS: u64 = 30;

mod sealed {
    pub trait Sealed {}
}

/// سمة حالة مختومة (`Sealed Trait`) لهجرة مسار `QUIC` تمنع تجاوز تحدي `PATH_CHALLENGE`.
///
/// ```compile_fail,E0277
/// use level_20_network_edge::transport::QuicPathState;
///
/// struct FakeValidated;
/// // ❌ لا يُترجم: السمة QuicPathState مختومة ولا يمكن تطبيقها خارج الحزمة
/// impl QuicPathState for FakeValidated {}
/// ```
pub trait QuicPathState: sealed::Sealed {}

/// حالة مسار `QUIC` بعد إصدار تحدي `PATH_CHALLENGE` وقبل التحقق من `PATH_RESPONSE`؛
/// تحمل رمز التحدي السريّ داخل هذه الحالة وحدها ليُصفَّر تلقائيًا فور الانتقال إلى [`PathValidated`].
#[derive(Debug)]
pub struct PathChallenged {
    challenge_token: SecretKeyBytes<8>,
}

/// حالة مسار `QUIC` بعد التحقق بزمن ثابت من `PATH_RESPONSE` ومعرّف الاتصال `Connection ID`؛
/// لا تحتفظ بأي بايتات سرية بعد إتمام الهجرة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathValidated(());

impl sealed::Sealed for PathChallenged {}
impl sealed::Sealed for PathValidated {}
impl QuicPathState for PathChallenged {}
impl QuicPathState for PathValidated {}

/// مقبض هجرة مسار `QUIC` مقيد بالحالة النوعية المختومة (`PathChallenged` -> `PathValidated`)
/// ومربوط بمعرّف الاتصال (`connection_id`).
///
/// ```compile_fail,E0599
/// use level_20_network_edge::transport::QuicConnection;
/// use std::net::SocketAddr;
///
/// let client: SocketAddr = "203.0.113.10:54321".parse().unwrap();
/// let cellular: SocketAddr = "198.51.100.44:60000".parse().unwrap();
/// let mut quic = QuicConnection::new([1; 8], client, [0x77; 32], true);
/// let challenged = quic.initiate_path_challenge(cellular, [0xAA; 8], 100);
/// // ❌ لا يُترجم: لا يمكن قراءة validated_peer_addr قبل إتمام PATH_RESPONSE
/// let _ = challenged.validated_peer_addr();
/// ```
pub struct QuicPathMigration<S: QuicPathState> {
    connection_id: [u8; 8],
    candidate_addr: SocketAddr,
    state: S,
}

impl<S: QuicPathState> fmt::Debug for QuicPathMigration<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicPathMigration")
            .field("connection_id", &self.connection_id)
            .field("candidate_addr", &self.candidate_addr)
            .finish()
    }
}

impl<S: QuicPathState> QuicPathMigration<S> {
    pub const fn connection_id(&self) -> [u8; 8] {
        self.connection_id
    }
}

impl QuicPathMigration<PathChallenged> {
    pub fn challenge_token(&self) -> [u8; 8] {
        *self.state.challenge_token.as_bytes()
    }

    pub const fn candidate_addr(&self) -> SocketAddr {
        self.candidate_addr
    }
}

impl QuicPathMigration<PathValidated> {
    pub const fn validated_peer_addr(&self) -> SocketAddr {
        self.candidate_addr
    }
}

/// خطأ إتمام هجرة مسار `QUIC` مخصّص على المكدس بصفر تخصيص على الكومة؛
/// يعيد المقبض المعلّق في `pending` عند الاستجابة المنتحَلة القابلة لإعادة المحاولة (`RFC 9000` §8.2.3)،
/// ويعيد `None` عند انتهاء الصلاحية أو تقادم المقبض أو انتمائه لاتصال آخر كي يُسقَط ويُصفَّر فورًا.
#[derive(Debug)]
pub struct PathMigrationError {
    pub error: TransportError,
    pub pending: Option<QuicPathMigration<PathChallenged>>,
}

impl fmt::Display for PathMigrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.error.fmt(f)
    }
}

impl std::error::Error for PathMigrationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// يفك ترميز عدد صحيح متغير الطول وفق `QUIC` (`RFC 9000` §16) بدون أي تخصيص على الكومة
/// بالتفويض إلى `quic-varint-primitives`. يعيد `(القيمة، عدد البايتات المستهلكة)`.
pub fn decode_quic_varint(buf: &[u8]) -> Result<(u64, usize), TransportError> {
    let (val, rest) = quic_varint_primitives::decode_quic_varint(buf)
        .map_err(|_| TransportError::InvalidQuicVarInt)?;
    Ok((val, buf.len() - rest.len()))
}

/// يرمّز قيمة `QUIC VarInt` في مخزن ثابت الحجم (بحد أقصى 8 بايتات) دون تخصيص
/// بالتفويض إلى `quic-varint-primitives`.
pub fn encode_quic_varint(value: u64, out: &mut [u8; 8]) -> Result<usize, TransportError> {
    let encoded = quic_varint_primitives::encode_quic_varint(value)
        .map_err(|_| TransportError::InvalidQuicVarInt)?;
    let len = encoded.len();
    out[..len].copy_from_slice(encoded.as_slice());
    Ok(len)
}

struct PendingPathChallenge {
    candidate_addr: SocketAddr,
    token: SecretKeyBytes<8>,
    expires_at: u64,
}

/// نموذج اتصال `QUIC` محدود السعة عبر `BoundedTtlStore` و`DomainHmacVerifier`
/// مع منع إعادة تشغيل `Retry` والتحقق التشفيري من `PATH_CHALLENGE`/`PATH_RESPONSE`.
///
/// ```compile_fail,E0624
/// use level_20_network_edge::transport::QuicConnection;
/// use std::net::SocketAddr;
///
/// let client: SocketAddr = "203.0.113.10:54321".parse().unwrap();
/// let cellular: SocketAddr = "198.51.100.44:60000".parse().unwrap();
/// let mut quic = QuicConnection::new([1; 8], client, [0x77; 32], true);
/// // ❌ لا يُترجم: الدالة migrate_path خاصة لمنع تجاوز مقبض QuicPathMigration<PathChallenged>
/// let _ = quic.migrate_path([1; 8], cellular, [0xAA; 8], 100);
/// ```
pub struct QuicConnection {
    connection_id: [u8; 8],
    peer_addr: SocketAddr,
    address_validated: bool,
    retry_verifier: DomainHmacVerifier,
    redeemed_retry_tokens: MonotonicReplayStore<CtDigest32>,
    path_challenge_clock: MonotonicWatermark,
    pending_path_challenge: Option<PendingPathChallenge>,
    streams: BoundedTtlStore<u64, QuicStreamBuffer>,
    seen_zero_rtt_nonces: MonotonicReplayStore<[u8; 16]>,
    max_stream_pending_bytes: usize,
    max_stream_pending_frames: usize,
    max_stream_delivered_bytes: usize,
    max_total_pending_bytes: usize,
    total_pending_bytes: usize,
}

impl fmt::Debug for QuicConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicConnection")
            .field("connection_id", &self.connection_id)
            .field("peer_addr", &self.peer_addr)
            .field("address_validated", &self.address_validated)
            .field("retry_verifier", &"[REDACTED]")
            .field(
                "pending_path_challenge",
                &self.pending_path_challenge.is_some(),
            )
            .field("active_streams", &self.streams.len())
            .field("total_pending_bytes", &self.total_pending_bytes)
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
            redeemed_retry_tokens: MonotonicReplayStore::new(DEFAULT_QUIC_RETRY_TOKENS),
            path_challenge_clock: MonotonicWatermark::new(),
            pending_path_challenge: None,
            streams: BoundedTtlStore::new(max_streams, OverflowPolicy::RejectOnFull),
            seen_zero_rtt_nonces: MonotonicReplayStore::new(max_zero_rtt_nonces),
            max_stream_pending_bytes,
            max_stream_pending_frames: DEFAULT_QUIC_STREAM_PENDING_FRAMES,
            max_stream_delivered_bytes,
            max_total_pending_bytes,
            total_pending_bytes: 0,
        }
    }

    pub fn set_max_stream_pending_frames(&mut self, max_frames: usize) {
        self.max_stream_pending_frames = max_frames.max(1);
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

    /// يتحقق من رمز `Retry` بزمن ثابت ويرفض إعادة استخدامه خلال نافذة الـ 120 ثانية.
    pub fn validate_retry_token(
        &mut self,
        peer_addr: SocketAddr,
        token: &CtDigest32,
        now_sec: u64,
    ) -> Result<(), TransportError> {
        let effective_now = self.redeemed_retry_tokens.effective_now(now_sec);
        let cur = self.issue_retry_token(peer_addr, effective_now);
        let prev = self.issue_retry_token(peer_addr, effective_now.saturating_sub(60));
        let ok = constant_time_eq_choice(token.as_slice(), cur.as_slice())
            | constant_time_eq_choice(token.as_slice(), prev.as_slice());
        if !bool::from(ok) {
            return Err(TransportError::InvalidRetryToken);
        }
        self.redeemed_retry_tokens
            .check_and_record_with_ttl(token, now_sec, QUIC_RETRY_REPLAY_WINDOW_SECS)
            .map_err(|_| TransportError::InvalidRetryToken)?;
        self.peer_addr = peer_addr;
        self.address_validated = true;
        Ok(())
    }

    /// يُصدر تحدي `PATH_CHALLENGE` بطول 8 بايت للتحقق من ملكية المسار الجديد قبل هجرة الاتصال.
    pub fn initiate_path_challenge(
        &mut self,
        new_peer_addr: SocketAddr,
        challenge_token: [u8; 8],
        now_sec: u64,
    ) -> QuicPathMigration<PathChallenged> {
        if let Ok((_now, deadline)) = self
            .path_challenge_clock
            .try_observe_with_ttl(now_sec, QUIC_PATH_CHALLENGE_TTL_SECS)
        {
            self.pending_path_challenge = Some(PendingPathChallenge {
                candidate_addr: new_peer_addr,
                token: SecretKeyBytes::new(challenge_token),
                expires_at: deadline.as_unix(),
            });
        } else {
            self.pending_path_challenge = None;
        }
        QuicPathMigration {
            connection_id: self.connection_id,
            candidate_addr: new_peer_addr,
            state: PathChallenged {
                challenge_token: SecretKeyBytes::new(challenge_token),
            },
        }
    }

    /// يُتمّ هجرة المسار بترقية [`QuicPathMigration<PathChallenged>`] إلى [`QuicPathMigration<PathValidated>`]
    /// بعد التحقق بزمن ثابت من ارتباط المقبض بـ `connection_id` ورمز التحدي النشط و`PATH_RESPONSE`.
    /// يعيد المقبض المعلّق داخل [`PathMigrationError::pending`] عند وصول استجابة منتحَلة قابلة لإعادة المحاولة.
    pub fn complete_path_migration(
        &mut self,
        migration: QuicPathMigration<PathChallenged>,
        offered_cid: [u8; 8],
        response_token: [u8; 8],
        now_sec: u64,
    ) -> Result<QuicPathMigration<PathValidated>, PathMigrationError> {
        if !constant_time_eq(&migration.connection_id, &self.connection_id) {
            return Err(PathMigrationError {
                error: TransportError::InvalidPathResponse,
                pending: None,
            });
        }
        let Some(pending) = &self.pending_path_challenge else {
            return Err(PathMigrationError {
                error: TransportError::InvalidPathResponse,
                pending: None,
            });
        };
        let now = self.path_challenge_clock.observe(now_sec);
        if now >= pending.expires_at {
            self.pending_path_challenge = None;
            return Err(PathMigrationError {
                error: TransportError::InvalidPathResponse,
                pending: None,
            });
        }
        let addr_ok = pending.candidate_addr == migration.candidate_addr;
        let tok_ok = constant_time_eq(
            migration.state.challenge_token.as_slice(),
            pending.token.as_slice(),
        );
        if !(addr_ok & tok_ok) {
            return Err(PathMigrationError {
                error: TransportError::InvalidPathResponse,
                pending: None,
            });
        }
        if let Err(error) =
            self.migrate_path(offered_cid, migration.candidate_addr, response_token, now)
        {
            return Err(PathMigrationError {
                error,
                pending: Some(migration),
            });
        }
        let QuicPathMigration {
            connection_id,
            candidate_addr,
            state: _zeroized_challenge,
        } = migration;
        Ok(QuicPathMigration {
            connection_id,
            candidate_addr,
            state: PathValidated(()),
        })
    }

    /// يهاجر الاتصال إلى `new_peer_addr` فقط بعد مطابقة `Connection ID` و`PATH_RESPONSE` بزمن ثابت.
    fn migrate_path(
        &mut self,
        offered_cid: [u8; 8],
        new_peer_addr: SocketAddr,
        response_token: [u8; 8],
        now_sec: u64,
    ) -> Result<(), TransportError> {
        let Some(pending) = &self.pending_path_challenge else {
            return Err(TransportError::InvalidPathResponse);
        };
        let now = self.path_challenge_clock.observe(now_sec);
        if now >= pending.expires_at {
            self.pending_path_challenge = None;
            return Err(TransportError::InvalidPathResponse);
        }
        if pending.candidate_addr != new_peer_addr {
            return Err(TransportError::InvalidPathResponse);
        }
        let cid_ok = constant_time_eq(&offered_cid, &self.connection_id);
        let tok_ok = constant_time_eq(&response_token, pending.token.as_slice());
        if !(cid_ok & tok_ok) {
            return Err(TransportError::InvalidPathResponse);
        }
        self.pending_path_challenge = None;
        self.peer_addr = new_peer_addr;
        self.address_validated = true;
        Ok(())
    }

    /// يستقبل بيانات `STREAM` على تدفق مستقل مع تحديث ذري لـ `total_pending_bytes` في مساري النجاح والخطأ.
    pub fn push_stream_frame(
        &mut self,
        stream_id: u64,
        offset: u64,
        data: &[u8],
    ) -> Result<(), TransportError> {
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            let before = stream.pending_bytes();
            let other_pending = self.total_pending_bytes.saturating_sub(before);
            let conn_allowance = self.max_total_pending_bytes.saturating_sub(other_pending);
            let effective_cap = self.max_stream_pending_bytes.min(conn_allowance);
            stream.push_frame_for_stream(stream_id, offset, data, effective_cap)?;
            self.total_pending_bytes = other_pending.saturating_add(stream.pending_bytes());
            return Ok(());
        }

        if self.streams.len() >= self.streams.max_entries() {
            return Err(TransportError::StreamLimitExceeded {
                max_streams: self.streams.max_entries(),
            });
        }
        let conn_allowance = self
            .max_total_pending_bytes
            .saturating_sub(self.total_pending_bytes);
        let effective_cap = self.max_stream_pending_bytes.min(conn_allowance);
        let mut buf = QuicStreamBuffer::with_frame_limits(
            self.max_stream_pending_bytes,
            self.max_stream_delivered_bytes,
            self.max_stream_pending_frames,
        );
        buf.push_frame_for_stream(stream_id, offset, data, effective_cap)?;
        let added = buf.pending_bytes();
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

    /// يقلّم رموز `0-RTT` المنتهية عند الطابع الزمني `now_sec` مع تحديث علامة الساعة الرتيبة،
    /// ويعيد عدد المدخلات المزالة.
    pub fn prune_expired_zero_rtt(&mut self, now_sec: u64) -> usize {
        self.seen_zero_rtt_nonces.prune_expired(now_sec)
    }

    /// يفحص قبول طلب `0-RTT`: يقلّم الرموز المنتهية عند آخر علامة زمنية مرصودة ثم يرفض غير المتكافئ
    /// والمعاد تشغيله وعند امتلاء سجل `MonotonicReplayStore`.
    pub fn admit_zero_rtt(
        &mut self,
        is_idempotent: bool,
        replay_nonce: [u8; 16],
    ) -> Result<(), TransportError> {
        if !is_idempotent {
            return Err(TransportError::ZeroRttRejected);
        }
        self.seen_zero_rtt_nonces
            .check_and_record_permanent(&replay_nonce)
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
        if !is_idempotent {
            return Err(TransportError::ZeroRttRejected);
        }
        self.seen_zero_rtt_nonces
            .check_and_record_with_ttl(&replay_nonce, now_sec, ttl_secs)
            .map(|_| ())
            .map_err(|_| TransportError::ZeroRttRejected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_rtt_clock_rollback_blocks_replay_and_enforces_capacity() {
        let peer: SocketAddr = "203.0.113.10:54321".parse().unwrap();
        let mut quic =
            QuicConnection::with_limits([1; 8], peer, [0x77; 32], true, 4, 64, 64, 128, 2);

        // Advance monotonic watermark to 1_000.
        quic.admit_zero_rtt_at(true, [0xA1; 16], 1_000, 10)
            .expect("first 0-RTT nonce admitted");
        assert_eq!(quic.zero_rtt_nonce_count(), 1);

        // Roll clock back to 900 with ttl=10 (raw 900 + 10 <= watermark 1_000).
        // Nonce must still be stored with watermark-derived deadline (1_010).
        quic.admit_zero_rtt_at(true, [0xB2; 16], 900, 10)
            .expect("second 0-RTT nonce admitted under rollback");
        assert_eq!(quic.zero_rtt_nonce_count(), 2);

        // Replaying the rolled-back nonce must be rejected.
        assert_eq!(
            quic.admit_zero_rtt_at(true, [0xB2; 16], 900, 10),
            Err(TransportError::ZeroRttRejected)
        );
        assert_eq!(
            quic.admit_zero_rtt_at(true, [0xB2; 16], 1_005, 10),
            Err(TransportError::ZeroRttRejected)
        );

        // Store is full (max_zero_rtt_nonces = 2): RejectOnFull must hold under rollback.
        assert_eq!(
            quic.admit_zero_rtt_at(true, [0xC3; 16], 850, 5),
            Err(TransportError::ZeroRttRejected)
        );
        assert_eq!(quic.zero_rtt_nonce_count(), 2);

        // Once watermark reaches 1_010, both nonces expire and new admission succeeds.
        assert_eq!(quic.prune_expired_zero_rtt(1_010), 2);
        quic.admit_zero_rtt_at(true, [0xC3; 16], 1_010, 10)
            .expect("admission succeeds after expiry");
        assert_eq!(quic.zero_rtt_nonce_count(), 1);
    }

    #[test]
    fn path_challenge_fails_closed_on_clock_overflow_without_poisoning_clock() {
        let client: SocketAddr = "203.0.113.10:54321".parse().unwrap();
        let cellular: SocketAddr = "198.51.100.44:60000".parse().unwrap();
        let mut quic = QuicConnection::new([1; 8], client, [0x77; 32], true);

        let overflow_mig = quic.initiate_path_challenge(cellular, [0xAA; 8], u64::MAX);
        let overflow_err = quic
            .complete_path_migration(overflow_mig, [1; 8], [0xAA; 8], u64::MAX)
            .unwrap_err();
        assert_eq!(overflow_err.error, TransportError::InvalidPathResponse);
        assert!(overflow_err.pending.is_none());

        // Clock was not poisoned, so a subsequent valid challenge succeeds.
        let valid_mig = quic.initiate_path_challenge(cellular, [0xBB; 8], 1_000);
        let validated = quic
            .complete_path_migration(valid_mig, [1; 8], [0xBB; 8], 1_005)
            .expect("valid migration succeeds after rejected overflow");
        assert_eq!(validated.validated_peer_addr(), cellular);
    }
}
