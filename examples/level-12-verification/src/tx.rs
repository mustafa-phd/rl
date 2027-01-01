//! آلة حالة المعاملة المختومة (`VerifiedTx<State>`) ومدقّق توقيع `HMAC-SHA256` (`KeyedTxVerifier`).

use core::marker::PhantomData;
use secret_primitives::{CtDigest32, hmac_framing::DomainHmacVerifier};
use zeroize::ZeroizeOnDrop;

/// وحدة ختم خاصة تمنع أي حزمة خارجية من تزوير حالة جديدة لـ [`VerifiedTx`].
mod sealed {
    pub trait Sealed {}
}

/// سمة مختومة (`Sealed Trait`) لحالات المعاملة في نمط `Typestate`.
pub trait TxState: sealed::Sealed {}

/// حالة ابتدائية: معاملة مسودة لم تُوقَّع بعد (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Draft(());
/// حالة وسيطة: معاملة موقَّعة جاهزة للاعتماد (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signed(());
/// حالة نهائية: معاملة معتمدة لا يمكن إعادة توقيعها أو تعديلها (علامة صفرية الحجم غير قابلة للإنشاء خارجيًا).
///
/// ```compile_fail,E0423
/// use level_12_verification::Committed;
///
/// // ❌ خطأ ترجمة E0423: هيكل صف بحقل خاص لا يمكن إنشاؤه من خارج الوحدة
/// let _forged = Committed(());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Committed(());

impl sealed::Sealed for Draft {}
impl sealed::Sealed for Signed {}
impl sealed::Sealed for Committed {}

impl TxState for Draft {}
impl TxState for Signed {}
impl TxState for Committed {}

/// آلة حالة معاملة محروسة بالنوع (`Sealed Typestate`) بصفر كلفة تشغيل (`0B` للعلامة).
///
/// استخدام `PhantomData<fn() -> State>` بدل `PhantomData<State>` يفصل علامة الحالة
/// عن الملكية فلا يسرّب `!Send`/`!Sync` إلى الهيكل، كما تمنع `mod sealed` حقن حالات خارجية:
///
/// ```compile_fail,E0277
/// use level_12_verification::{TxState, VerifiedTx};
///
/// struct Forged;
/// impl TxState for Forged {} // ❌ خطأ ترجمة: السمة مختومة عبر mod sealed الخاص
/// ```
///
/// ```compile_fail,E0599
/// use level_12_verification::VerifiedTx;
///
/// let draft = VerifiedTx::new_draft(1, 500);
/// let _ = draft.commit(); // ❌ خطأ ترجمة: لا يمكن اعتماد مسودة قبل التوقيع
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedTx<State: TxState> {
    id: u64,
    amount: u64,
    _state: PhantomData<fn() -> State>,
}

impl<State: TxState> VerifiedTx<State> {
    /// معرف المعاملة.
    pub const fn id(&self) -> u64 {
        self.id
    }

    /// قيمة المعاملة.
    pub const fn amount(&self) -> u64 {
        self.amount
    }
}

/// سمة التحقق من توقيع معاملة [`VerifiedTx`] المرتبط مباشرةً بـ `(id, amount)` وشريحة التوقيع.
///
/// تمنع تمرير قيمة منطقية خام (`bool`) وتفرض التحقق الفعلي من التوقيع قبل إصدار `VerifiedTx<Signed>`،
/// كما أنها مختومة عبر `mod sealed` لمنع الحزم الخارجية من تزوير مدقّق توقيع متساهل:
///
/// ```compile_fail,E0277
/// use level_12_verification::TxSignatureVerifier;
///
/// struct ForgedVerifier;
/// // ❌ خطأ ترجمة E0277: السمة مختومة عبر mod sealed الخاص لمنع تزوير مدقّق التوقيع
/// impl TxSignatureVerifier for ForgedVerifier {
///     fn verify_tx_signature(&self, _id: u64, _amount: u64, _signature: &[u8]) -> bool {
///         true
///     }
/// }
/// ```
pub trait TxSignatureVerifier: sealed::Sealed {
    /// يتحقق من صحة `signature` للمعاملة ذات المعرّف `id` والقيمة `amount`.
    fn verify_tx_signature(&self, id: u64, amount: u64, signature: &[u8]) -> bool;
}

/// بادئة النطاق القانونية لوسوم معاملات [`KeyedTxVerifier`] لمنع إعادة التشغيل عبر النطاقات.
pub const TX_MAC_DOMAIN: &[u8] = b"tx-v1";

/// مدقّق توقيع مشفَّر (`HMAC-SHA256` مفصول النطاق `tx-v1`) يربط التوقيع بـ `(id, amount)` ومفتاح
/// سري بطول 32 بايت عبر النواة الموحّدة [`DomainHmacVerifier`]، مع مقارنة ثابتة الزمن لوسوم
/// [`CtDigest32`] بطول 32 بايت، وتصفير متطاير تلقائي للمفتاح عند الإسقاط (`ZeroizeOnDrop`)،
/// وحجب المفتاح في `Debug` (`KeyedTxVerifier([REDACTED])`) وحذف `Clone`/`Copy`/`PartialEq`/`Eq`.
///
/// ```
/// use level_12_verification::KeyedTxVerifier;
///
/// let key = [0x5Au8; 32];
/// let verifier = KeyedTxVerifier::new(key);
/// assert!(core::mem::needs_drop::<KeyedTxVerifier>());
/// let compact = format!("{verifier:?}");
/// let pretty = format!("{verifier:#?}");
/// assert_eq!(compact, "KeyedTxVerifier([REDACTED])");
/// assert_eq!(pretty, "KeyedTxVerifier([REDACTED])");
/// for output in [&compact, &pretty] {
///     assert!(!output.contains("90"));
///     assert!(!output.contains("5a"));
///     assert!(!output.contains("5A"));
/// }
/// ```
///
/// ```compile_fail,E0369
/// use level_12_verification::KeyedTxVerifier;
///
/// let first_verifier = KeyedTxVerifier::new([0x11u8; 32]);
/// let second_verifier = KeyedTxVerifier::new([0x11u8; 32]);
/// // ❌ خطأ ترجمة E0369: لا يُشتق `PartialEq` لتجنّب المقارنة غير ثابتة الزمن للمفتاح السري
/// let _ = first_verifier == second_verifier;
/// ```
#[derive(ZeroizeOnDrop)]
pub struct KeyedTxVerifier {
    inner: DomainHmacVerifier,
}

impl sealed::Sealed for KeyedTxVerifier {}

impl core::fmt::Debug for KeyedTxVerifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KeyedTxVerifier([REDACTED])")
    }
}

impl KeyedTxVerifier {
    /// يُنشئ مدقّق توقيع `HMAC-SHA256` مرتبطًا بمفتاح سري بطول 32 بايت ونطاق `tx-v1`.
    pub const fn new(key: [u8; 32]) -> Self {
        Self {
            inner: DomainHmacVerifier::new(TX_MAC_DOMAIN, "KeyedTxVerifier", key),
        }
    }

    /// يحسب وسم `HMAC-SHA256` بطول 32 بايت فوق الحقول القانونية `(id, amount)` بترتيب `Big-Endian`.
    pub fn compute_tag(&self, id: u64, amount: u64) -> CtDigest32 {
        let id_bytes = id.to_be_bytes();
        let amount_bytes = amount.to_be_bytes();
        self.inner.compute_tag(&[&id_bytes, &amount_bytes])
    }
}

impl TxSignatureVerifier for KeyedTxVerifier {
    fn verify_tx_signature(&self, id: u64, amount: u64, signature: &[u8]) -> bool {
        let id_bytes = id.to_be_bytes();
        let amount_bytes = amount.to_be_bytes();
        self.inner
            .verify_tag(&[&id_bytes, &amount_bytes], signature)
    }
}

impl VerifiedTx<Draft> {
    /// إنشاء معاملة في حالة المسودة (`Draft`) — بوابة البناء الوحيدة.
    pub const fn new_draft(id: u64, amount: u64) -> Self {
        Self {
            id,
            amount,
            _state: PhantomData,
        }
    }

    /// انتقال خطّي (`Move`): يستهلك المسودة ولا ينتقل إلى `Signed` إلا عند اجتياز
    /// مدقّق التوقيع [`TxSignatureVerifier`] المرتبط بـ `(self.id, self.amount)`.
    pub fn sign(
        self,
        signature: &[u8],
        verifier: &impl TxSignatureVerifier,
    ) -> Result<VerifiedTx<Signed>, Self> {
        if verifier.verify_tx_signature(self.id, self.amount, signature) {
            Ok(VerifiedTx {
                id: self.id,
                amount: self.amount,
                _state: PhantomData,
            })
        } else {
            Err(self)
        }
    }
}

impl VerifiedTx<Signed> {
    /// انتقال خطّي (`Move`): يستهلك الحالة الموقّعة ويعتمدها نهائيًا (`Committed`).
    pub const fn commit(self) -> VerifiedTx<Committed> {
        VerifiedTx {
            id: self.id,
            amount: self.amount,
            _state: PhantomData,
        }
    }
}

impl VerifiedTx<Committed> {
    /// قراءة إيصال المعاملة المعتمدة فقط.
    pub const fn receipt(&self) -> (u64, u64) {
        (self.id, self.amount)
    }
}
