//! مخزن `TTL` محدود السعة ومفصول بالنطاق (`KeyedTtlStore<D, V>`) يحوّل المفاتيح الخام
//! (الأحادية أو المركّبة `&[&[u8]]`) مباشرةً على المكدس إلى بصمات [`CtDigest32`] عبر `HMAC-SHA256`
//! بمفتاح عشوائي خاص بكل مثيل (`SecretKeyBytes<32>`) دون أي تخصيص على الكومة للمفاتيح.
//!
//! # ضمانات وقت الترجمة (`compile_fail`)
//!
//! 1. **السمة المختومة [`KeyDomain`]:** لا يمكن تنفيذها خارج حزمة `ttl-store` لمنع اختلاق نطاقات
//!    فارغة أو متصادمة:
//!
//! ```compile_fail,E0277
//! use ttl_store::keyed::KeyDomain;
//!
//! struct ExternalDomain;
//! // ❌ خطأ ترجمة E0277: KeyDomain سمة مختومة لا يمكن تنفيذها خارج ttl-store
//! impl KeyDomain for ExternalDomain {
//!     const DOMAIN: &'static [u8] = b"external.forged.domain";
//! }
//! ```
//!
//! 2. **حراسة `ZeroizeOnDrop` بالقيد `V: ZeroizeOnDrop`:** لا يرث [`KeyedTtlStore`] سمة
//!    `ZeroizeOnDrop` إلا عندما يطبّق نوع القيمة `V` سمة `ZeroizeOnDrop`، مما يمنع تضمين قيم
//!    سرية غير مُصفَّرة مثل `String` داخل نوع يدّعي التصفير التلقائي:
//!
//! ```compile_fail,E0277
//! use ttl_store::keyed::{JwtRevocationDomain, KeyedTtlStore, ZeroizeOnDrop};
//!
//! fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
//!
//! // ❌ خطأ ترجمة E0277: String لا يطبّق ZeroizeOnDrop
//! assert_zeroize_on_drop::<KeyedTtlStore<JwtRevocationDomain, String>>();
//! ```
//!
//! 3. **عدم تسريب التباين (`PhantomData<fn() -> D>`):** علامات النطاق المختومة لا تورّث تباينًا
//!    مملوكًا ولا تسقط قيود `Send`/`Sync` غير مقصودة على [`KeyedTtlStore`].

use std::fmt;
use std::marker::PhantomData;

use secret_primitives::{CtDigest32, SecretKeyBytes};
use token_primitives::{compute_hs256_mac_framed, compute_hs256_mac_length_prefixed};
use zeroize::Zeroize;
pub use zeroize::ZeroizeOnDrop;

use crate::{BoundedTtlStore, CapacityExceeded, OverflowPolicy};

mod sealed {
    pub trait Sealed {}
}

/// سمة مختومة تفصل نطاق مفاتيح [`KeyedTtlStore`] وقت الترجمة وداخل مدخل `HMAC-SHA256`.
///
/// جميع النطاقات المعتمدة لمخازن الأمان في المستويين 5 و 6 معرَّفة ومفحوصة الفرادة وقت الترجمة
/// داخل هذه الوحدة فقط.
pub trait KeyDomain: sealed::Sealed {
    /// وسم النطاق المسبوق بالطول داخل حساب `HMAC-SHA256` (يجب ألا يكون فارغًا).
    const DOMAIN: &'static [u8];
}

macro_rules! define_key_domains {
    (
        $(
            $(#[$meta:meta])*
            $name:ident => $tag:literal
        ),+ $(,)?
    ) => {
        $(
            $(#[$meta])*
            pub struct $name;

            impl sealed::Sealed for $name {}

            impl KeyDomain for $name {
                const DOMAIN: &'static [u8] = $tag;
            }
        )+

        const _: () = {
            const ALL_DOMAINS: &[&[u8]] = &[$($name::DOMAIN),+];
            let mut i = 0;
            while i < ALL_DOMAINS.len() {
                assert!(
                    !ALL_DOMAINS[i].is_empty(),
                    "KeyDomain::DOMAIN must not be empty"
                );
                assert!(
                    ALL_DOMAINS[i].len() <= 120,
                    "KeyDomain::DOMAIN must fit in stack framing buffer"
                );
                let mut j = i + 1;
                while j < ALL_DOMAINS.len() {
                    assert!(
                        !bytes_eq(ALL_DOMAINS[i], ALL_DOMAINS[j]),
                        "KeyDomain::DOMAIN tags must be pairwise unique"
                    );
                    j += 1;
                }
                i += 1;
            }
        };
    };
}

const fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

define_key_domains! {
    /// نطاق قائمة إلغاء رموز `JWT` (`jti`) في `level-05-web-db::auth::revocation`.
    JwtRevocationDomain => b"level05.auth.jwt_revocation",
    /// نطاق مفاتيح التكافؤ المركّبة `(tenant_id, idempotency_key)` في `level-05-web-db::rest_patterns`.
    IdempotencyKeyDomain => b"level05.rest.idempotency_key",
    /// نطاق قيم `nonce` لمدقّق `WebhookVerifier` في `level-06-web-security::protocol::webhook`.
    WebhookNonceDomain => b"level06.protocol.webhook_nonce",
    /// نطاق مفاتيح الحجز المتكافئ في `level-06-web-security::protocol::concurrency`.
    ReservationKeyDomain => b"level06.protocol.reservation_key",
    /// نطاق سجلات تحديد معدل محاولات الدخول على مستوى الحساب في `level-06-web-security::auth::rate_limit`.
    LoginAccountRateLimitDomain => b"level06.auth.login_account_rate_limit",
    /// نطاق سجلات تحديد معدل محاولات الدخول على مستوى `IP/Subnet` في `level-06-web-security::auth::rate_limit`.
    LoginIpRateLimitDomain => b"level06.auth.login_ip_rate_limit",
    /// نطاق تحدّيات `WebAuthn` المعلّقة في `level-06-web-security::modern_auth::webauthn`.
    WebAuthnChallengeDomain => b"level06.modern_auth.webauthn_challenge",
    /// نطاق معرّفات مفاتيح `WebAuthn` / `Passkeys` المسجّلة في `level-06-web-security::modern_auth::webauthn`.
    WebAuthnCredentialDomain => b"level06.modern_auth.webauthn_credential",
    /// نطاق حالات تدفق `OAuth` المعلّقة (`state`) في `level-06-web-security::modern_auth::oauth_mixup`.
    OAuthStateDomain => b"level06.modern_auth.oauth_state",
    /// نطاق معرّفات `selector` لجلسات «تذكّرني» في `level-06-web-security::modern_auth::remember_me`.
    RememberMeSelectorDomain => b"level06.modern_auth.remember_me_selector",
    /// نطاق الرموز المستهلَكة في خدمة استرداد الحسابات `level-06-web-security::modern_auth::recovery`.
    RecoveryUsedTokenDomain => b"level06.modern_auth.recovery_used_token",
    /// نطاق رموز تفعيل البريد النشطة في `level-06-web-security::modern_auth::recovery`.
    RecoveryEmailVerifyDomain => b"level06.modern_auth.recovery_email_verify",
    /// نطاق رموز إعادة تعيين كلمة المرور النشطة في `level-06-web-security::modern_auth::recovery`.
    RecoveryPasswordResetDomain => b"level06.modern_auth.recovery_password_reset",
    /// نطاق إصدارات الجلسة (`session_version`) في `level-06-web-security::modern_auth::recovery`.
    RecoverySessionVersionDomain => b"level06.modern_auth.recovery_session_version",
}

/// مقبض مفتاح مُعمّى بطول 32 بايت على المكدس ومفصول بالنطاق `D`، يُصفَّر تلقائيًا عند الإسقاط
/// ويحجب محتواه في `Debug`.
///
/// يُستخدم لتمرير مفاتيح محجوزة (مثل `IdempotencyLease`) دون أي تخصيص كومة أو إعادة حساب `HMAC`.
pub struct BlindedKey<D: KeyDomain> {
    digest: CtDigest32,
    _domain: PhantomData<fn() -> D>,
}

impl<D: KeyDomain> Clone for BlindedKey<D> {
    fn clone(&self) -> Self {
        Self {
            digest: self.digest.clone(),
            _domain: PhantomData,
        }
    }
}

impl<D: KeyDomain> PartialEq for BlindedKey<D> {
    fn eq(&self, other: &Self) -> bool {
        self.digest == other.digest
    }
}

impl<D: KeyDomain> Eq for BlindedKey<D> {}

impl<D: KeyDomain> Drop for BlindedKey<D> {
    fn drop(&mut self) {
        self.digest.zeroize();
    }
}

impl<D: KeyDomain> ZeroizeOnDrop for BlindedKey<D> {}

impl<D: KeyDomain> fmt::Debug for BlindedKey<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlindedKey")
            .field("digest", &self.digest)
            .finish()
    }
}

/// مخزن `TTL` محدود السعة يحوّل المفاتيح الخام (نصية أو شرائح بايت مركّبة `&[&[u8]]`) مباشرةً
/// إلى [`CtDigest32`] على المكدس مفصول بالنطاق المختوم `D` باستخدام مفتاح `HMAC-SHA256` بطول 256 بت.
///
/// - لا يوفّر منشئًا قابلًا للانهيار (`new`)؛ استخدم [`Self::try_new`] أو [`Self::from_key`].
/// - يستخدم `PhantomData<fn() -> D>` لتفادي تسريب التباين أو سمات `Send`/`Sync` غير المقصودة.
/// - يصفّر `hmac_key` ويُفرّغ مخزن `BoundedTtlStore` عند الإسقاط (مما يصفّر كل بصمات `CtDigest32`
///   في موضعها داخل الخريطة وكومة الانتهاء)، ولا يطبّق `ZeroizeOnDrop` إلا عند `V: ZeroizeOnDrop`.
pub struct KeyedTtlStore<D: KeyDomain, V> {
    hmac_key: SecretKeyBytes<32>,
    store: BoundedTtlStore<CtDigest32, V>,
    _domain: PhantomData<fn() -> D>,
}

impl<D: KeyDomain, V> Drop for KeyedTtlStore<D, V> {
    fn drop(&mut self) {
        self.hmac_key.zeroize();
        // `BoundedTtlStore::clear` drops every `CtDigest32` key in-place inside both the
        // `HashMap` table and `BinaryHeap` buffer, triggering `CtDigest32`'s `ZeroizeOnDrop`.
        self.store.clear();
    }
}

impl<D: KeyDomain, V: ZeroizeOnDrop> ZeroizeOnDrop for KeyedTtlStore<D, V> {}

impl<D: KeyDomain, V> fmt::Debug for KeyedTtlStore<D, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyedTtlStore")
            .field("hmac_key", &"[REDACTED]")
            .field("len", &self.store.len())
            .field("max_entries", &self.store.max_entries())
            .finish()
    }
}

impl<D: KeyDomain, V> KeyedTtlStore<D, V> {
    /// ينشئ مخزنًا محدود السعة بمفتاح `HMAC-SHA256` عشوائي من مولّد النظام (`getrandom`) دون `panic!`.
    pub fn try_new(
        max_entries: usize,
        overflow_policy: OverflowPolicy,
    ) -> Result<Self, getrandom::Error> {
        const {
            assert!(!D::DOMAIN.is_empty(), "KeyDomain::DOMAIN must not be empty");
        }
        let hmac_key = SecretKeyBytes::<32>::try_from_writer(|out| getrandom::fill(out))?;
        Ok(Self::from_key(hmac_key, max_entries, overflow_policy))
    }

    /// ينشئ مخزنًا محدود السعة بمفتاح `HMAC-SHA256` مُشتق أو محدَّد صراحةً من المستدعي.
    pub fn from_key(
        hmac_key: SecretKeyBytes<32>,
        max_entries: usize,
        overflow_policy: OverflowPolicy,
    ) -> Self {
        const {
            assert!(!D::DOMAIN.is_empty(), "KeyDomain::DOMAIN must not be empty");
        }
        Self {
            hmac_key,
            store: BoundedTtlStore::new(max_entries, overflow_policy),
            _domain: PhantomData,
        }
    }

    /// يحسب بصمة `HMAC-SHA256` المسبوقة بالطول لشرائح مفتاح مركّبة `&[&[u8]]` مباشرةً على المكدس
    /// دون أي تخصيص على الكومة (`["ab", "c"] != ["a", "bc"]`).
    fn derive_key_parts(&self, parts: &[&[u8]]) -> CtDigest32 {
        const {
            assert!(!D::DOMAIN.is_empty(), "KeyDomain::DOMAIN must not be empty");
            assert!(
                D::DOMAIN.len() <= 120,
                "KeyDomain::DOMAIN must fit in stack framing buffer"
            );
        }
        const STACK_PARTS_CAP: usize = 8;
        if parts.len() < STACK_PARTS_CAP {
            let mut framed = [D::DOMAIN; STACK_PARTS_CAP];
            framed[1..=parts.len()].copy_from_slice(parts);
            return compute_hs256_mac_length_prefixed(&self.hmac_key, &framed[..=parts.len()]);
        }

        // Zero-allocation fallback for composite keys with >= 8 parts:
        // length-prefix `D::DOMAIN` on the stack and stream `parts` identically to
        // `compute_hs256_mac_length_prefixed(&self.hmac_key, &[D::DOMAIN, ...parts])`.
        let mut domain_prefix = [0u8; 128];
        domain_prefix[..8].copy_from_slice(&(D::DOMAIN.len() as u64).to_be_bytes());
        let domain_end = 8 + D::DOMAIN.len();
        domain_prefix[8..domain_end].copy_from_slice(D::DOMAIN);
        compute_hs256_mac_framed(&self.hmac_key, &domain_prefix[..domain_end], parts)
    }

    /// يشتق مقبض مفتاح مُعمّى [`BlindedKey<D>`] لمفتاح نصي دون تخصيص كومة.
    pub fn blind_key(&self, key: &str) -> BlindedKey<D> {
        self.blind_parts(&[key.as_bytes()])
    }

    /// يشتق مقبض مفتاح مُعمّى [`BlindedKey<D>`] لشريحة بايتات واحدة دون تخصيص كومة.
    pub fn blind_bytes(&self, key: &[u8]) -> BlindedKey<D> {
        self.blind_parts(&[key])
    }

    /// يشتق مقبض مفتاح مُعمّى [`BlindedKey<D>`] لمفتاح مركّب `&[&[u8]]` دون تخصيص كومة.
    pub fn blind_parts(&self, parts: &[&[u8]]) -> BlindedKey<D> {
        BlindedKey {
            digest: self.derive_key_parts(parts),
            _domain: PhantomData,
        }
    }

    /// يعيد عدد السجلات المخزّنة حاليًا.
    pub fn len(&self) -> usize {
        self.store.len()
    }

    /// يعيد `true` إذا كان المخزن فارغًا.
    pub fn is_empty(&self) -> bool {
        self.store.is_empty()
    }

    /// يعيد السقف الأقصى للسجلات المسموح بتخزينها.
    pub fn max_entries(&self) -> usize {
        self.store.max_entries()
    }

    /// يفرغ جميع السجلات ويصفّر بصمات المفاتيح في موضعها.
    pub fn clear(&mut self) {
        self.store.clear();
    }

    /// يعيد أقرب وقت انتهاء (`expires_at_unix`) لسجل مؤقت حيّ في المخزن بزمن `O(1)`.
    pub fn earliest_live_expiry(&self) -> Option<u64> {
        self.store.earliest_live_expiry()
    }

    /// يقلّم جميع السجلات المنتهية صلاحيتها عند اللحظة `now_unix`.
    pub fn prune_expired(&mut self, now_unix: u64) -> usize {
        self.store.prune_expired(now_unix)
    }

    /// يُخلي السجل المؤقت الحيّ الأقرب انتهاءً (لا يُخلي السجلات الدائمة أبدًا).
    pub fn evict_one_soonest(&mut self) -> bool {
        self.store.evict_one_soonest()
    }

    /// يُخلي السجل المؤقت الحيّ الأقرب انتهاءً الذي يطابق `predicate` (لا يُخلي السجلات الدائمة أبدًا).
    pub fn evict_soonest_matching<F>(&mut self, predicate: F) -> bool
    where
        F: FnMut(&V) -> bool,
    {
        self.store.evict_soonest_matching(predicate)
    }

    /// يحتفظ فقط بالسجلات التي تحقق الشرط `f(&mut V) -> bool`.
    pub fn retain<F>(&mut self, mut f: F)
    where
        F: FnMut(&mut V) -> bool,
    {
        self.store.retain(|_, value| f(value));
    }

    /// يعيد مكرّرًا على جميع القيم المخزّنة حاليًا (بغض النظر عن الساعة).
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.store.values()
    }

    /// يعيد مكرّرًا على جميع القيم الحية عند اللحظة `now_unix`.
    pub fn values_live(&self, now_unix: u64) -> impl Iterator<Item = &V> {
        self.store.values_live(now_unix)
    }

    // ---- عمليات المفاتيح النصية (`&str`) ----

    /// يتحقق مما إذا كان المفتاح موجودًا (بغض النظر عن الساعة).
    pub fn contains_key(&self, key: &str) -> bool {
        self.contains_parts(&[key.as_bytes()])
    }

    /// يتحقق مما إذا كان المفتاح موجودًا وحيًا عند اللحظة `now_unix`.
    pub fn contains_live(&self, key: &str, now_unix: u64) -> bool {
        self.contains_live_parts(&[key.as_bytes()], now_unix)
    }

    /// يعيد مرجعًا للقيمة المخزّنة بغض النظر عن الساعة.
    pub fn get(&self, key: &str) -> Option<&V> {
        self.get_parts(&[key.as_bytes()])
    }

    /// يعيد مرجعًا للقيمة فقط إذا كانت حية عند اللحظة `now_unix`.
    pub fn get_live(&self, key: &str, now_unix: u64) -> Option<&V> {
        self.get_live_parts(&[key.as_bytes()], now_unix)
    }

    /// يعيد مرجعًا قابلًا للتعديل للقيمة المخزّنة بغض النظر عن الساعة.
    pub fn get_mut(&mut self, key: &str) -> Option<&mut V> {
        self.get_mut_parts(&[key.as_bytes()])
    }

    /// يعيد مرجعًا قابلًا للتعديل للقيمة فقط إذا كانت حية عند اللحظة `now_unix`.
    pub fn get_live_mut(&mut self, key: &str, now_unix: u64) -> Option<&mut V> {
        self.get_live_mut_parts(&[key.as_bytes()], now_unix)
    }

    /// يعيد القيمة مع وقت الانتهاء الاختياري والجيل `(value, expires_at_unix, generation)`.
    pub fn get_entry(&self, key: &str) -> Option<(&V, Option<u64>, u64)> {
        self.get_entry_parts(&[key.as_bytes()])
    }

    /// يعيد مرجعًا قابلًا للتعديل للقيمة مع وقت الانتهاء والجيل `(value, expires_at_unix, generation)`.
    pub fn get_entry_mut(&mut self, key: &str) -> Option<(&mut V, Option<u64>, u64)> {
        self.get_entry_mut_parts(&[key.as_bytes()])
    }

    /// يحدّث وقت انتهاء سجل قائم في مكانه دون إعادة تخصيص، ويُرجع رقم الجيل الجديد.
    pub fn update_expiry(&mut self, key: &str, new_expires_at: Option<u64>) -> Option<u64> {
        self.update_expiry_parts(&[key.as_bytes()], new_expires_at)
    }

    /// يدرج أو يحدّث سجلًا مؤقتًا ينتهي عند `expires_at_unix` بعد تقليم المنتهي عند `now_unix`.
    pub fn insert(
        &mut self,
        key: &str,
        value: V,
        expires_at_unix: u64,
        now_unix: u64,
    ) -> Result<u64, CapacityExceeded> {
        self.insert_parts(&[key.as_bytes()], value, expires_at_unix, now_unix)
    }

    /// يدرج أو يحدّث سجلًا دائمًا لا ينتهي بمرور الزمن.
    pub fn insert_permanent(&mut self, key: &str, value: V) -> Result<u64, CapacityExceeded> {
        self.insert_permanent_parts(&[key.as_bytes()], value)
    }

    /// يزيل المفتاح فورًا ويعيد قيمته (إن وُجدت).
    pub fn remove(&mut self, key: &str) -> Option<V> {
        self.remove_parts(&[key.as_bytes()])
    }

    /// يزيل المفتاح فورًا ويعيد قيمته فقط إذا كانت حية عند اللحظة `now_unix`.
    pub fn remove_live(&mut self, key: &str, now_unix: u64) -> Option<V> {
        self.remove_live_parts(&[key.as_bytes()], now_unix)
    }

    // ---- عمليات المفاتيح المركّبة (`&[&[u8]]`) ----

    /// يتحقق مما إذا كان المفتاح المركّب موجودًا (بغض النظر عن الساعة).
    pub fn contains_parts(&self, parts: &[&[u8]]) -> bool {
        let digest = self.derive_key_parts(parts);
        self.store.get(&digest).is_some()
    }

    /// يتحقق مما إذا كان المفتاح المركّب موجودًا وحيًا عند اللحظة `now_unix`.
    pub fn contains_live_parts(&self, parts: &[&[u8]], now_unix: u64) -> bool {
        let digest = self.derive_key_parts(parts);
        self.store.get_live(&digest, now_unix).is_some()
    }

    /// يعيد مرجعًا للقيمة المخزّنة لمفتاح مركّب بغض النظر عن الساعة.
    pub fn get_parts(&self, parts: &[&[u8]]) -> Option<&V> {
        let digest = self.derive_key_parts(parts);
        self.store.get(&digest)
    }

    /// يعيد مرجعًا للقيمة المخزّنة لمفتاح مركّب فقط إذا كانت حية عند اللحظة `now_unix`.
    pub fn get_live_parts(&self, parts: &[&[u8]], now_unix: u64) -> Option<&V> {
        let digest = self.derive_key_parts(parts);
        self.store.get_live(&digest, now_unix)
    }

    /// يعيد مرجعًا قابلًا للتعديل للقيمة المخزّنة لمفتاح مركّب بغض النظر عن الساعة.
    pub fn get_mut_parts(&mut self, parts: &[&[u8]]) -> Option<&mut V> {
        let digest = self.derive_key_parts(parts);
        self.store.get_mut(&digest)
    }

    /// يعيد مرجعًا قابلًا للتعديل للقيمة المخزّنة لمفتاح مركّب فقط إذا كانت حية عند اللحظة `now_unix`.
    pub fn get_live_mut_parts(&mut self, parts: &[&[u8]], now_unix: u64) -> Option<&mut V> {
        let digest = self.derive_key_parts(parts);
        self.store.get_live_mut(&digest, now_unix)
    }

    /// يعيد القيمة ووقت الانتهاء والجيل لمفتاح مركّب.
    pub fn get_entry_parts(&self, parts: &[&[u8]]) -> Option<(&V, Option<u64>, u64)> {
        let digest = self.derive_key_parts(parts);
        self.store.get_entry(&digest)
    }

    /// يعيد مرجعًا قابلًا للتعديل للقيمة ووقت الانتهاء والجيل لمفتاح مركّب.
    pub fn get_entry_mut_parts(&mut self, parts: &[&[u8]]) -> Option<(&mut V, Option<u64>, u64)> {
        let digest = self.derive_key_parts(parts);
        self.store.get_entry_mut(&digest)
    }

    /// يحدّث وقت انتهاء سجل قائم لمفتاح مركّب في مكانه.
    pub fn update_expiry_parts(
        &mut self,
        parts: &[&[u8]],
        new_expires_at: Option<u64>,
    ) -> Option<u64> {
        let digest = self.derive_key_parts(parts);
        self.store.update_expiry(&digest, new_expires_at)
    }

    /// يدرج أو يحدّث سجلًا مؤقتًا لمفتاح مركّب `&[&[u8]]`.
    pub fn insert_parts(
        &mut self,
        parts: &[&[u8]],
        value: V,
        expires_at_unix: u64,
        now_unix: u64,
    ) -> Result<u64, CapacityExceeded> {
        let digest = self.derive_key_parts(parts);
        self.store.insert(digest, value, expires_at_unix, now_unix)
    }

    /// يدرج أو يحدّث سجلًا دائمًا لمفتاح مركّب `&[&[u8]]`.
    pub fn insert_permanent_parts(
        &mut self,
        parts: &[&[u8]],
        value: V,
    ) -> Result<u64, CapacityExceeded> {
        let digest = self.derive_key_parts(parts);
        self.store.insert_permanent(digest, value)
    }

    /// يزيل المفتاح المركّب فورًا ويعيد قيمته.
    pub fn remove_parts(&mut self, parts: &[&[u8]]) -> Option<V> {
        let digest = self.derive_key_parts(parts);
        self.store.remove(&digest)
    }

    /// يزيل المفتاح المركّب فورًا ويعيد قيمته فقط إذا كانت حية عند اللحظة `now_unix`.
    pub fn remove_live_parts(&mut self, parts: &[&[u8]], now_unix: u64) -> Option<V> {
        let digest = self.derive_key_parts(parts);
        self.store.remove_live(&digest, now_unix)
    }

    // ---- عمليات المفاتيح المُعمّاة مسبقًا (`BlindedKey<D>`) ----

    /// يعيد القيمة ووقت الانتهاء والجيل لمفتاح مُعمّى مسبقًا دون إعادة حساب `HMAC`.
    pub fn get_entry_blinded(&self, key: &BlindedKey<D>) -> Option<(&V, Option<u64>, u64)> {
        self.store.get_entry(&key.digest)
    }

    /// يعيد مرجعًا قابلًا للتعديل للقيمة ووقت الانتهاء والجيل لمفتاح مُعمّى مسبقًا.
    pub fn get_entry_mut_blinded(
        &mut self,
        key: &BlindedKey<D>,
    ) -> Option<(&mut V, Option<u64>, u64)> {
        self.store.get_entry_mut(&key.digest)
    }

    /// يدرج أو يحدّث سجلًا مؤقتًا لمفتاح مُعمّى مسبقًا دون إعادة حساب `HMAC`.
    pub fn insert_blinded(
        &mut self,
        key: &BlindedKey<D>,
        value: V,
        expires_at_unix: u64,
        now_unix: u64,
    ) -> Result<u64, CapacityExceeded> {
        self.store
            .insert(key.digest.clone(), value, expires_at_unix, now_unix)
    }

    /// يزيل سجلًا لمفتاح مُعمّى مسبقًا ويعيد قيمته.
    pub fn remove_blinded(&mut self, key: &BlindedKey<D>) -> Option<V> {
        self.store.remove(&key.digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn keyed_ttl_store_enforces_capacity_ttl_zeroize_and_redacts_debug() {
        assert_zeroize_on_drop::<BlindedKey<JwtRevocationDomain>>();
        assert_zeroize_on_drop::<KeyedTtlStore<JwtRevocationDomain, CtDigest32>>();
        assert_zeroize_on_drop::<KeyedTtlStore<IdempotencyKeyDomain, zeroize::Zeroizing<u64>>>();

        let mut store =
            KeyedTtlStore::<JwtRevocationDomain, u64>::try_new(2, OverflowPolicy::RejectOnFull)
                .expect("OS CSPRNG available");
        store.insert("raw-secret-key-1", 10, 1_100, 1_000).unwrap();
        store.insert("raw-secret-key-2", 20, 1_200, 1_000).unwrap();
        assert_eq!(
            store.insert("raw-secret-key-3", 30, 1_300, 1_050),
            Err(CapacityExceeded)
        );

        let rendered = format!("{store:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("raw-secret-key-1"));
        assert!(!rendered.contains("raw-secret-key-2"));

        // After expiry at 1_100, key-1 is pruned and key-3 fits.
        store.insert("raw-secret-key-3", 30, 1_300, 1_100).unwrap();
        assert_eq!(store.get_live("raw-secret-key-1", 1_100), None);
        assert_eq!(store.get_live("raw-secret-key-2", 1_100), Some(&20));
        assert_eq!(store.get_live("raw-secret-key-3", 1_100), Some(&30));
    }

    #[test]
    fn keyed_ttl_store_separates_domains_and_instances() {
        let store_a =
            KeyedTtlStore::<JwtRevocationDomain, u32>::try_new(4, OverflowPolicy::RejectOnFull)
                .expect("OS CSPRNG available");
        let store_b =
            KeyedTtlStore::<WebhookNonceDomain, u32>::try_new(4, OverflowPolicy::RejectOnFull)
                .expect("OS CSPRNG available");
        assert_ne!(
            store_a.derive_key_parts(&[b"same-input"]),
            store_b.derive_key_parts(&[b"same-input"])
        );

        // Even with identical HMAC key, distinct sealed domains produce distinct digests.
        let fixed_a = KeyedTtlStore::<JwtRevocationDomain, u32>::from_key(
            SecretKeyBytes::new([0x42u8; 32]),
            4,
            OverflowPolicy::RejectOnFull,
        );
        let fixed_b = KeyedTtlStore::<WebhookNonceDomain, u32>::from_key(
            SecretKeyBytes::new([0x42u8; 32]),
            4,
            OverflowPolicy::RejectOnFull,
        );
        assert_ne!(
            fixed_a.derive_key_parts(&[b"same-input"]),
            fixed_b.derive_key_parts(&[b"same-input"])
        );
    }

    #[test]
    fn composite_parts_prevent_concatenation_ambiguity_and_match_long_fallback() {
        let store = KeyedTtlStore::<IdempotencyKeyDomain, u64>::from_key(
            SecretKeyBytes::new([0x7Au8; 32]),
            8,
            OverflowPolicy::RejectOnFull,
        );
        assert_ne!(
            store.derive_key_parts(&[b"ab", b"c"]),
            store.derive_key_parts(&[b"a", b"bc"])
        );

        // Verify >= 8 parts stack-framed fallback matches `compute_hs256_mac_length_prefixed` byte-for-byte.
        let ten_parts: [&[u8]; 10] = [
            b"p0", b"p1", b"p2", b"p3", b"p4", b"p5", b"p6", b"p7", b"p8", b"p9",
        ];
        let actual = store.derive_key_parts(&ten_parts);
        let mut expected_parts = Vec::with_capacity(11);
        expected_parts.push(IdempotencyKeyDomain::DOMAIN);
        expected_parts.extend_from_slice(&ten_parts);
        let expected =
            compute_hs256_mac_length_prefixed(&SecretKeyBytes::new([0x7Au8; 32]), &expected_parts);
        assert_eq!(actual, expected);
    }
}
