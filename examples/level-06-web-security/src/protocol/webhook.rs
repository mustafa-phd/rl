//! مدقّق توقيعات `Webhooks` بـ `HMAC-SHA256` المسبوق بالطول ومنع إعادة التشغيل (`WebhookVerifier`).

use crate::key_domains::WebhookNonceDomain;
use secret_primitives::{CtDigest32, MinLenSecret};
use std::sync::Mutex;
use thiserror::Error;
use token_primitives::{compute_hs256_mac_framed, hex_decode_fixed, hex_encode};
use ttl_store::keyed::{BlindedKey, KeyBlinder};
use ttl_store::{MonotonicReplayStore, ReplayError};
use zeroize::ZeroizeOnDrop;

const DEFAULT_MAX_SEEN_KEYS: usize = 10_000;
const MIN_WEBHOOK_SECRET_LEN: usize = 32;
const DEFAULT_WEBHOOK_MAX_SKEW_SECS: u64 = 300;

/// أخطاء توقيع والتحقق من `Webhooks` ومنع إعادة التشغيل.
#[non_exhaustive]
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WebhookError {
    #[error("webhook HMAC secret must be at least 32 bytes")]
    WeakSecret,
    #[error("webhook nonce must not be empty")]
    EmptyNonce,
    #[error("webhook timestamp outside allowed freshness window")]
    StaleTimestamp,
    #[error("webhook signature must be a 64-character hex-encoded SHA-256 tag")]
    MalformedSignature,
    #[error("webhook HMAC-SHA256 verification failed")]
    InvalidSignature,
    #[error("webhook nonce replay rejected")]
    ReplayedNonce,
    #[error("webhook nonce replay store capacity exceeded")]
    NonceCapacityExceeded,
    #[error("webhook nonce store lock poisoned")]
    StatePoisoned,
    #[error("OS CSPRNG unavailable while initializing webhook nonce store")]
    RngUnavailable,
}

#[derive(Debug)]
struct WebhookNonceState {
    store: MonotonicReplayStore<BlindedKey<WebhookNonceDomain>>,
}

fn i64_to_ordered_u64(ts: i64) -> u64 {
    (ts as u64) ^ (1u64 << 63)
}

/// مدقّق `Webhooks` إنتاجي بـ `HMAC-SHA256` مسبوق بالطول (`Length-Prefixed`) مع نافذة حداثة
/// ومخزن `nonce` محدود السعة لمنع إعادة التشغيل (الدرس 6.5ج).
///
/// يوقّع ويتحقق من المدخل الثنائي التالي بترتيب `Big-Endian`:
/// `timestamp_i64_be || (nonce.len() as u64)_be || nonce || (raw_body.len() as u64)_be || raw_body`
///
/// # ثوابت الأمان
/// - يرفض أي سرّ يقل طوله عن 32 بايت (`256` بت) ويصفّره تلقائيًا عند الإسقاط (`ZeroizeOnDrop`).
/// - يفحص الحداثة عبر `now_unix.abs_diff(timestamp) <= max_skew_secs` بلا خطر فيضان `i64::MIN`.
/// - يقارن وسم `HMAC-SHA256` بزمن ثابت (`subtle::ConstantTimeEq`) **قبل** لمس مخزن `nonce`
///   حتى لا يستطيع المهاجم إخلاء `nonces` صالحة بطلبات مزوَّرة.
/// - يحدّ حجم مخزن `seen_nonces` بسياسة **الرفض المغلق (`RejectOnFull`)** بعد تقليم قيم `nonces`
///   المنتهية صلاحيتها (يرفض الطلبات الجديدة بـ [`WebhookError::NonceCapacityExceeded`] بدل إخلاء
///   `nonces` حيّة وقبول إعادة التشغيل)؛ وفي بيئات الإنتاج الموزَّعة يُستبدل بمخزن مشترك
///   مع قيد `UNIQUE` و `TTL > max_skew_secs`.
#[derive(Debug)]
pub struct WebhookVerifier {
    secret: MinLenSecret<MIN_WEBHOOK_SECRET_LEN>,
    blinder: KeyBlinder<WebhookNonceDomain>,
    max_skew_secs: u64,
    state: Mutex<WebhookNonceState>,
}

impl Drop for WebhookVerifier {
    fn drop(&mut self) {
        if let Ok(state) = self.state.get_mut() {
            state.store.clear();
        }
    }
}

impl ZeroizeOnDrop for WebhookVerifier {}

impl WebhookVerifier {
    /// ينشئ مدقّقًا بنافذة حداثة افتراضية (`300` ثانية) وسقف افتراضي لقيم `nonces` (`10_000`).
    pub fn try_new(secret: Vec<u8>) -> Result<Self, WebhookError> {
        Self::try_with_config(secret, DEFAULT_WEBHOOK_MAX_SKEW_SECS, DEFAULT_MAX_SEEN_KEYS)
    }

    /// ينشئ مدقّقًا بنافذة حداثة مخصّصة وسقف صريح لمخزن قيم `nonces`.
    pub fn try_with_config(
        secret: Vec<u8>,
        max_skew_secs: u64,
        max_nonces: usize,
    ) -> Result<Self, WebhookError> {
        let secret = MinLenSecret::<MIN_WEBHOOK_SECRET_LEN>::try_new(secret)
            .map_err(|_| WebhookError::WeakSecret)?;
        let blinder = KeyBlinder::try_new().map_err(|_| WebhookError::RngUnavailable)?;
        let store = MonotonicReplayStore::new(max_nonces.max(1));
        Ok(Self {
            secret,
            blinder,
            max_skew_secs,
            state: Mutex::new(WebhookNonceState { store }),
        })
    }

    /// يحسب توقيع `HMAC-SHA256` الست عشري (64 حرفًا) للبايتات الخام المربوطة بـ `timestamp` و `nonce`.
    pub fn sign(
        &self,
        timestamp: i64,
        nonce: &str,
        raw_body: &[u8],
    ) -> Result<String, WebhookError> {
        if nonce.is_empty() {
            return Err(WebhookError::EmptyNonce);
        }
        let tag = self.compute_mac(timestamp, nonce, raw_body);
        hex_encode(tag.as_slice()).map_err(|_| WebhookError::MalformedSignature)
    }

    /// يتحقق من صلاحية توقيع إشعار الويب (`Webhook`) وحداثته وعدم إعادة تشغيل `nonce`.
    pub fn verify(
        &self,
        now_unix: i64,
        timestamp: i64,
        nonce: &str,
        raw_body: &[u8],
        provided_sig_hex: &str,
    ) -> Result<(), WebhookError> {
        if nonce.is_empty() {
            return Err(WebhookError::EmptyNonce);
        }
        if now_unix.abs_diff(timestamp) > self.max_skew_secs {
            return Err(WebhookError::StaleTimestamp);
        }
        let provided_tag = hex_decode_fixed::<32>(provided_sig_hex)
            .map(CtDigest32::new)
            .ok_or(WebhookError::MalformedSignature)?;
        let expected_tag = self.compute_mac(timestamp, nonce, raw_body);

        if expected_tag != provided_tag {
            return Err(WebhookError::InvalidSignature);
        }

        let now_ordered = i64_to_ordered_u64(now_unix);
        let ts_ordered = i64_to_ordered_u64(timestamp);
        let expires_at_ordered = ts_ordered
            .checked_add(self.max_skew_secs)
            .and_then(|ts| ts.checked_add(1));
        let blinded = self.blinder.blind(nonce);

        let mut guard = self.state.lock().map_err(|_| WebhookError::StatePoisoned)?;
        let effective_now = guard.store.effective_now(now_ordered);
        if effective_now.abs_diff(ts_ordered) > self.max_skew_secs {
            return Err(WebhookError::StaleTimestamp);
        }
        let res = match expires_at_ordered {
            Some(exp) => guard
                .store
                .check_and_record_until(&blinded, now_ordered, exp)
                .map(|_| ()),
            None => guard.store.check_and_record_permanent(&blinded).map(|()| {
                let _ = guard.store.observe_time(now_ordered);
            }),
        };
        res.map_err(|err| match err {
            ReplayError::Replayed => WebhookError::ReplayedNonce,
            ReplayError::CapacityExceeded => WebhookError::NonceCapacityExceeded,
            ReplayError::ExpiredDeadline => WebhookError::StaleTimestamp,
            _ => WebhookError::ReplayedNonce,
        })
    }

    /// يعيد عدد قيم `nonces` المخزَّنة حاليًا في ذاكرة التخزين المؤقت المحدود.
    pub fn tracked_nonces_len(&self) -> Result<usize, WebhookError> {
        let guard = self.state.lock().map_err(|_| WebhookError::StatePoisoned)?;
        Ok(guard.store.len())
    }

    fn compute_mac(&self, timestamp: i64, nonce: &str, raw_body: &[u8]) -> CtDigest32 {
        compute_hs256_mac_framed(
            &self.secret,
            &timestamp.to_be_bytes(),
            &[nonce.as_bytes(), raw_body],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_verifier_blinds_nonces_and_redacts_debug() {
        let verifier = WebhookVerifier::try_with_config(vec![0xEFu8; 32], 300, 4).unwrap();
        let ts = 1_760_000_000i64;
        let sig = verifier
            .sign(ts, "nonce-secret-blinded-1", b"payload")
            .unwrap();
        assert_eq!(
            verifier.verify(ts, ts, "nonce-secret-blinded-1", b"payload", &sig),
            Ok(())
        );
        assert_eq!(
            verifier.verify(ts, ts, "nonce-secret-blinded-1", b"payload", &sig),
            Err(WebhookError::ReplayedNonce)
        );
        let rendered = format!("{verifier:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("nonce-secret-blinded-1"));
    }

    #[test]
    fn webhook_verifier_rejects_replays_at_i64_max_boundary() {
        for max_skew in [0u64, 300u64] {
            let verifier = WebhookVerifier::try_with_config(vec![0xABu8; 32], max_skew, 4).unwrap();
            let sig = verifier
                .sign(i64::MAX, "nonce-max-boundary", b"payload")
                .unwrap();
            assert_eq!(
                verifier.verify(i64::MAX, i64::MAX, "nonce-max-boundary", b"payload", &sig),
                Ok(())
            );
            assert_eq!(
                verifier.verify(i64::MAX, i64::MAX, "nonce-max-boundary", b"payload", &sig),
                Err(WebhookError::ReplayedNonce)
            );
        }
    }

    #[test]
    fn webhook_verifier_rejects_pruned_nonce_replay_after_ntp_clock_rollback() {
        let verifier = WebhookVerifier::try_with_config(vec![0xCDu8; 32], 60, 2).unwrap();
        let body = br#"{"event":"payout.created"}"#;
        let ts_initial = 1_760_000_000i64;
        let sig_initial = verifier.sign(ts_initial, "nonce-rollback-1", body).unwrap();

        // 1. Accept initial webhook at ts_initial.
        assert_eq!(
            verifier.verify(
                ts_initial,
                ts_initial,
                "nonce-rollback-1",
                body,
                &sig_initial
            ),
            Ok(())
        );
        assert_eq!(verifier.tracked_nonces_len().unwrap(), 1);

        // 2. Advance clock past max_skew_secs so nonce-rollback-1 expires and is pruned.
        let ts_later = ts_initial + 120;
        let sig_later = verifier.sign(ts_later, "nonce-later", body).unwrap();
        assert_eq!(
            verifier.verify(ts_later, ts_later, "nonce-later", body, &sig_later),
            Ok(())
        );
        assert_eq!(verifier.tracked_nonces_len().unwrap(), 1);

        // 3. Step server wall clock backward into the original freshness window and replay.
        // Monotonic watermark remains at ts_later, so replay must fail closed with StaleTimestamp.
        assert_eq!(
            verifier.verify(
                ts_initial,
                ts_initial,
                "nonce-rollback-1",
                body,
                &sig_initial
            ),
            Err(WebhookError::StaleTimestamp)
        );
        assert_eq!(verifier.tracked_nonces_len().unwrap(), 1);
    }

    #[test]
    fn rejected_replayed_or_stale_webhook_does_not_advance_watermark() {
        let verifier = WebhookVerifier::try_with_config(vec![0xDEu8; 32], 300, 2).unwrap();
        let body = br#"{"event":"invoice.paid"}"#;
        let ts_initial = 1_760_000_000i64;
        let sig_initial = verifier.sign(ts_initial, "nonce-a", body).unwrap();

        assert_eq!(
            verifier.verify(ts_initial, ts_initial, "nonce-a", body, &sig_initial),
            Ok(())
        );

        // Replaying nonce-a with a later now_unix (+250s, still within max_skew=300s)
        // must fail with ReplayedNonce WITHOUT advancing the monotonic watermark to +250s.
        assert_eq!(
            verifier.verify(ts_initial + 250, ts_initial, "nonce-a", body, &sig_initial),
            Err(WebhookError::ReplayedNonce)
        );

        // A valid fresh webhook signed at ts_initial - 100s (within 300s of ts_initial,
        // but outside 300s of ts_initial + 250s) must still succeed.
        let ts_fresh = ts_initial - 100;
        let sig_fresh = verifier.sign(ts_fresh, "nonce-b", body).unwrap();
        assert_eq!(
            verifier.verify(ts_initial, ts_fresh, "nonce-b", body, &sig_fresh),
            Ok(())
        );

        // CapacityExceeded at a later now_unix (+200s) must also leave the watermark intact.
        let sig_overflow = verifier.sign(ts_initial + 200, "nonce-c", body).unwrap();
        assert_eq!(
            verifier.verify(
                ts_initial + 200,
                ts_initial + 200,
                "nonce-c",
                body,
                &sig_overflow
            ),
            Err(WebhookError::NonceCapacityExceeded)
        );
        assert_eq!(verifier.tracked_nonces_len().unwrap(), 2);
    }
}
