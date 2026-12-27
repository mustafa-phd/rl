//! آلة حالة المصافحة المختومة (`mod handshake`) مع مدقّق مصادقة مملوك للخادم (`HandshakeVerifier`).
//!
//! تفرض هذه الوحدة ثابتَين معًا (درس 12.4):
//! 1. **الختم الصارم (`Sealed Typestate`):** لا يمكن إنشاء علامة [`Authenticated`] أو تنفيذ السمة
//!    [`Phase`] من خارج الوحدة، ويبقى حجم [`Session<Authenticated>`] مساويًا لـ `16` بايتًا.
//! 2. **ملكية الخادم للسر (بلا عمى منطقي):** يحتفظ [`HandshakeVerifier`] بالمفتاح السري داخليًا
//!    ولا تقبل [`Session::try_authenticate`] أبدًا وسمًا متوقَّعًا (`expected_tag`) من المستدعي.

use core::marker::PhantomData;
use secret_primitives::{CtDigest32, ZeroizeOnDrop, hmac_framing::DomainHmacVerifier};

/// وحدة ختم خاصة تمنع أي حزمة خارجية من تزوير مرحلة جديدة للسمة [`Phase`].
mod sealed {
    pub trait Sealed {}
}

/// سمة مختومة (`Sealed Trait`) تحصر مراحل [`Session`] في المراحل المعتمدة فقط.
///
/// ```compile_fail,E0277
/// use ex_12_invariants::handshake::Phase;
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
/// use ex_12_invariants::handshake::Authenticated;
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
/// use ex_12_invariants::handshake::Session;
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
/// ```
/// use ex_12_invariants::handshake::HandshakeVerifier;
///
/// let verifier = HandshakeVerifier::new([0x42u8; 32]);
/// assert!(core::mem::needs_drop::<HandshakeVerifier>());
/// assert_eq!(format!("{verifier:?}"), "HandshakeVerifier([REDACTED])");
/// assert!(!verifier.verify_handshake(42, 9001, &[0u8; 32]));
/// let tag = verifier.compute_tag(42, 9001);
/// assert!(verifier.verify_handshake(42, 9001, tag.as_slice()));
/// ```
///
/// ```compile_fail,E0369
/// use ex_12_invariants::handshake::HandshakeVerifier;
///
/// let a = HandshakeVerifier::new([0x11u8; 32]);
/// let b = HandshakeVerifier::new([0x11u8; 32]);
/// // ❌ خطأ ترجمة E0369: لا يُشتق `PartialEq` لمنع المقارنة غير ثابتة الزمن للمفتاح السري
/// let _ = a == b;
/// ```
pub struct HandshakeVerifier {
    inner: DomainHmacVerifier,
}

impl ZeroizeOnDrop for HandshakeVerifier {}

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
    /// - عند نجاح التحقق: أعد `Ok(Session<Authenticated>)` بالمعرّفين نفسيهما.
    /// - عند فشل التحقق (بما في ذلك الوسم الصفري أو المزوَّر): أعد `Err(self)`.
    #[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
    pub fn try_authenticate(
        self,
        tag: &[u8],
        verifier: &HandshakeVerifier,
    ) -> Result<Session<Authenticated>, Self> {
        todo!(
            "تحقّق من tag عبر verifier.verify_handshake ثم انقل الجلسة إلى Authenticated أو أعد Err(self)"
        )
    }
}

impl Session<Authenticated> {
    /// لا تتاح قراءة معرّفات الجلسة المصادَق عليها إلا بعد اجتياز [`Session::try_authenticate`].
    pub const fn authenticated_ids(&self) -> (u64, u64) {
        (self.sid, self.nonce)
    }
}
