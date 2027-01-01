//! آلة حالة المصافحة المختومة (`mod handshake`) مع مدقّق مصادقة مملوك للخادم (`HandshakeVerifier`).
//!
//! تفرض هذه الوحدة ثابتَين أمنيَّين معًا:
//! 1. **الختم الصارم (`Sealed Typestate`):** لا يمكن إنشاء علامة [`Authenticated`] أو تنفيذ السمة
//!    [`Phase`] من خارج الوحدة، وحجم [`Session<Authenticated>`] يساوي `16` بايتًا بالضبط (`0` بايت للعلامة).
//! 2. **ملكية الخادم للسر (بلا عمى منطقي):** لا تقبل دالة [`Session::try_authenticate`] أبدًا
//!    وسمًا متوقَّعًا (`expected_tag`) من المستدعي؛ بل يملك [`HandshakeVerifier`] المفتاح السري داخليًا
//!    ويحسب الوسم المتوقَّع بنفسه فوق `(sid, nonce)` عبر `HMAC-SHA256` مفصول النطاق بمقارنة ثابتة الزمن.

use core::marker::PhantomData;
use secret_primitives::{CtDigest32, hmac_framing::DomainHmacVerifier};
use zeroize::ZeroizeOnDrop;

/// وحدة ختم خاصة تمنع أي حزمة خارجية من تزوير مرحلة جديدة للسمة [`Phase`].
mod sealed {
    pub trait Sealed {}
}

/// سمة مختومة (`Sealed Trait`) تحصر مراحل [`Session`] في المراحل المعتمدة فقط.
///
/// ```compile_fail,E0277
/// use level_12_verification::handshake::Phase;
///
/// struct ForgedPhase;
/// // ❌ خطأ ترجمة E0277: السمة مختومة عبر `mod sealed` الخاص
/// impl Phase for ForgedPhase {}
/// ```
pub trait Phase: sealed::Sealed {}

impl<T: sealed::Sealed> Phase for T {}

/// مرحلة ابتدائية: جلسة غير متصلة بعد (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Disconnected(());

/// مرحلة المصافحة: بانتظار التحقق من وسم المصادقة المملوك للخادم (علامة صفرية الحجم).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Handshaking(());

/// مرحلة مصادَق عليها: لا يمكن بلوغها إلا عبر [`Session::<Handshaking>::try_authenticate`].
///
/// ```compile_fail,E0423
/// use level_12_verification::handshake::Authenticated;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن تزويره من خارج الوحدة
/// let _forged = Authenticated(());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Authenticated(());

impl sealed::Sealed for Disconnected {}
impl sealed::Sealed for Handshaking {}
impl sealed::Sealed for Authenticated {}

/// جلسة مصافحة محروسة بالنوع (`Sealed Typestate`) بحجم `16` بايتًا فقط (`sid` + `nonce`).
///
/// ```compile_fail,E0599
/// use level_12_verification::handshake::Session;
///
/// let hs = Session::start(42, 9001);
/// // ❌ خطأ ترجمة E0599: لا يمكن استدعاء `authenticated_ids()` قبل اجتياز المصادقة
/// let _ = hs.authenticated_ids();
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Session<P: Phase> {
    sid: u64,
    nonce: u64,
    _phase: PhantomData<fn() -> P>,
}

const _: () = assert!(core::mem::size_of::<Session<Disconnected>>() == 16);
const _: () = assert!(core::mem::size_of::<Session<Handshaking>>() == 16);
const _: () = assert!(core::mem::size_of::<Session<Authenticated>>() == 16);

impl<P: Phase> Session<P> {
    /// معرّف الجلسة.
    pub const fn sid(&self) -> u64 {
        self.sid
    }

    /// الرقم العشوائي الفريد للمصافحة (`nonce`).
    pub const fn nonce(&self) -> u64 {
        self.nonce
    }
}

/// بادئة النطاق القانونية لوسوم مصافحة [`HandshakeVerifier`] لمنع إعادة التشغيل عبر النطاقات.
pub const HANDSHAKE_MAC_DOMAIN: &[u8] = b"handshake-v1";

/// مدقّق مصافحة مملوك للخادم (`HMAC-SHA256` مفصول النطاق `handshake-v1`).
///
/// يحتفظ بالمفتاح السري داخليًا (حقل خاص) ولا يقبل أبدًا `expected_tag` من المستدعي،
/// فيُغلق ثغرة «العمى المنطقي» التي تسمح للمهاجم بتمرير أصفار للوسم والمتوقَّع معًا.
///
/// ```
/// use level_12_verification::handshake::{HandshakeVerifier, Session};
///
/// let verifier = HandshakeVerifier::new([0x42u8; 32]);
/// assert!(core::mem::needs_drop::<HandshakeVerifier>());
/// assert_eq!(format!("{verifier:?}"), "HandshakeVerifier([REDACTED])");
///
/// let hs = Session::start(42, 9001);
/// // وسم صفري أو مزوَّر يُرفض حتمًا لأن المتوقَّع محسوب داخليًا من سر الخادم
/// let hs = hs.try_authenticate(&[0u8; 32], &verifier).unwrap_err();
/// let tag = verifier.compute_tag(42, 9001);
/// let authed = hs.try_authenticate(tag.as_slice(), &verifier).unwrap();
/// assert_eq!(authed.authenticated_ids(), (42, 9001));
/// ```
///
/// ```compile_fail,E0369
/// use level_12_verification::handshake::HandshakeVerifier;
///
/// let first_verifier = HandshakeVerifier::new([0x11u8; 32]);
/// let second_verifier = HandshakeVerifier::new([0x11u8; 32]);
/// // ❌ خطأ ترجمة E0369: لا يُشتق `PartialEq` لمنع المقارنة غير ثابتة الزمن للمفتاح السري
/// let _ = first_verifier == second_verifier;
/// ```
#[derive(ZeroizeOnDrop)]
pub struct HandshakeVerifier {
    inner: DomainHmacVerifier,
}

impl core::fmt::Debug for HandshakeVerifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HandshakeVerifier([REDACTED])")
    }
}

impl HandshakeVerifier {
    /// يُنشئ مدقّق مصافحة مملوكًا للخادم بمفتاح سري بطول `32` بايت ونطاق `handshake-v1`.
    pub const fn new(key: [u8; 32]) -> Self {
        Self {
            inner: DomainHmacVerifier::new(HANDSHAKE_MAC_DOMAIN, "HandshakeVerifier", key),
        }
    }

    /// يحسب وسم `HMAC-SHA256` المتوقَّع فوق `(sid, nonce)` بترتيب `Big-Endian`.
    pub fn compute_tag(&self, sid: u64, nonce: u64) -> CtDigest32 {
        let sid_bytes = sid.to_be_bytes();
        let nonce_bytes = nonce.to_be_bytes();
        self.inner.compute_tag(&[&sid_bytes, &nonce_bytes])
    }

    /// يتحقق بزمن ثابت من صحة `tag` المرسل من العميل مقابل الوسم المحسوب داخليًا من سر الخادم.
    pub fn verify_handshake(&self, sid: u64, nonce: u64, tag: &[u8]) -> bool {
        let sid_bytes = sid.to_be_bytes();
        let nonce_bytes = nonce.to_be_bytes();
        self.inner.verify_tag(&[&sid_bytes, &nonce_bytes], tag)
    }
}

impl Session<Disconnected> {
    /// يُنشئ جلسة جديدة غير متصلة (`Disconnected`).
    pub const fn new_disconnected(sid: u64, nonce: u64) -> Self {
        Self {
            sid,
            nonce,
            _phase: PhantomData,
        }
    }

    /// ينقل الجلسة من [`Disconnected`] إلى [`Handshaking`].
    pub const fn begin_handshake(self) -> Session<Handshaking> {
        Session {
            sid: self.sid,
            nonce: self.nonce,
            _phase: PhantomData,
        }
    }
}

impl Session<Handshaking> {
    /// بوابة مباشرة لبدء المصافحة في مرحلة [`Handshaking`].
    pub const fn start(sid: u64, nonce: u64) -> Self {
        Self {
            sid,
            nonce,
            _phase: PhantomData,
        }
    }

    /// انتقال خطّي محروس (`Move`): ينقل الجلسة من [`Handshaking`] إلى [`Authenticated`]
    /// فقط إذا تحقّق `verifier` المملوك للخادم من `tag` فوق `(self.sid, self.nonce)`.
    ///
    /// عند فشل التحقق تُعاد الجلسة نفسها داخل `Err(self)` دون فقدانها.
    pub fn try_authenticate(
        self,
        tag: &[u8],
        verifier: &HandshakeVerifier,
    ) -> Result<Session<Authenticated>, Self> {
        if verifier.verify_handshake(self.sid, self.nonce, tag) {
            Ok(Session {
                sid: self.sid,
                nonce: self.nonce,
                _phase: PhantomData,
            })
        } else {
            Err(self)
        }
    }
}

impl Session<Authenticated> {
    /// لا تتاح قراءة معرّفات الجلسة المصادَق عليها إلا بعد اجتياز [`Session::try_authenticate`].
    pub const fn authenticated_ids(&self) -> (u64, u64) {
        (self.sid, self.nonce)
    }
}
