//! أمثلة واختبارات عملية للمستوى 12: التحقق الصوري (`proptest` و `Kani`) ونظام التخرج المتكامل.
//!
//! - **النواة الأساسية (الدروس 12.1–12.4):** `safe_midpoint`، `clamp_u32`، `saturating_discount`،
//!   `encode_u32`/`decode_u32`، `normalize_spaces`، `rle_encode`/`rle_decode`، إعادة تصدير [`RingQueue`]،
//!   وآلة الحالة المختومة `VerifiedTx<State>` (`mod sealed` + `PhantomData<fn() -> State>`).
//! - **مواصفات التحقق الاستنتاجي (`formal/`):** `verus_ring_buffer.rs` و `creusot_bounded_counter.rs`
//!   مع سكربت التحقق الموحّد `verify_formal.sh`.
//! - **نظام التخرج المتكامل (الدرس 12.5 — `capstone_system`):**
//!   - [`protocol`]: بروتوكول ثنائي مؤطَّر Big-Endian بصفر مسارات `panic!`
//!   - [`queue`]: طابور حلقي محدود السعة `RingQueue<T, N>` بثوابت رياضية مثبتة
//!   - [`service`]: خدمة `Tokio` غير متزامنة بضغط عكسي وإغلاق منظّم
//!   - [`fuzz`]: محرك Fuzzing حتمي داخل الحزمة مع قالب `cargo-fuzz` + `Arbitrary`

#![forbid(unsafe_code)]

use core::marker::PhantomData;
use secret_primitives::{CtDigest32, hmac_framing::DomainHmacVerifier};
use zeroize::ZeroizeOnDrop;

pub mod fuzz;
pub mod protocol;
pub mod queue;
pub mod service;

pub use crate::queue::RingQueue;

/// حساب نقطة المنتصف بين عددين من نوع `u32` دون أي خطر فيضان (`overflow`).
///
/// ```
/// assert_eq!(level_12_verification::safe_midpoint(u32::MAX - 2, u32::MAX), u32::MAX - 1);
/// assert_eq!(level_12_verification::safe_midpoint(10, 20), 15);
/// ```
pub fn safe_midpoint(a: u32, b: u32) -> u32 {
    if a <= b {
        a + (b - a) / 2
    } else {
        b + (a - b) / 2
    }
}

/// حصر القيمة داخل المجال `[lo, hi]` مع التحقق من الشرط المسبق `lo <= hi`.
///
/// ```
/// assert_eq!(level_12_verification::clamp_u32(0, 10, 20), 10);
/// assert_eq!(level_12_verification::clamp_u32(15, 10, 20), 15);
/// assert_eq!(level_12_verification::clamp_u32(99, 10, 20), 20);
/// ```
#[cfg_attr(kani, kani::requires(lo <= hi))]
#[cfg_attr(
    kani,
    kani::ensures(|&res| {
        res >= lo
            && res <= hi
            && ((val < lo && res == lo)
                || (val > hi && res == hi)
                || (val >= lo && val <= hi && res == val))
    })
)]
pub fn clamp_u32(val: u32, lo: u32, hi: u32) -> u32 {
    assert!(lo <= hi, "precondition violated: lo ({lo}) > hi ({hi})");
    if val < lo {
        lo
    } else if val > hi {
        hi
    } else {
        val
    }
}

/// خصم آمن بالتشبع (`saturating_sub`): لا يفيض أبدًا تحت الصفر.
pub fn saturating_discount(price: u32, discount: u32) -> u32 {
    price.saturating_sub(discount)
}

/// ترميز `u32` إلى 4 بايتات بترتيب Big-Endian.
pub fn encode_u32(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}

/// فك ترميز 4 بايتات Big-Endian إلى `u32`.
pub fn decode_u32(bytes: [u8; 4]) -> u32 {
    u32::from_be_bytes(bytes)
}

/// تطبيع المسافات (دالة Idempotent: تطبيقها مرتين يعطي نفس نتيجة تطبيقها مرة واحدة).
pub fn normalize_spaces(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for (idx, word) in s.split_whitespace().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

/// أخطاء فك ترميز طول التكرار (`Run-Length Decoding`) المغلقة على الفشل.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RleDecodeError {
    /// تجاوز طول المخرجات المحسوب السقف المسموح به `max_output` قبل أي تخصيص على الكومة.
    OutputTooLarge { max_output: usize },
    /// فاض مجموع أطوال التكرار عن سعة `usize`.
    LengthOverflow,
}

impl core::fmt::Display for RleDecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::OutputTooLarge { max_output } => {
                write!(
                    f,
                    "RLE decoded output exceeds max_output ({max_output} bytes)"
                )
            }
            Self::LengthOverflow => f.write_str("RLE decoded output length overflowed usize"),
        }
    }
}

impl core::error::Error for RleDecodeError {}

/// ترميز طول التكرار (Run-Length Encoding) لكتل حتى 255 عنصرًا متتاليًا.
///
/// ```
/// let raw = [1u8, 1, 1, 2, 2, 3];
/// let enc = level_12_verification::rle_encode(&raw);
/// assert_eq!(level_12_verification::rle_decode(&enc, raw.len()).unwrap(), raw);
/// ```
pub fn rle_encode(input: &[u8]) -> Vec<(u8, u8)> {
    let mut out = Vec::new();
    for &b in input {
        match out.last_mut() {
            Some((val, cnt)) if *val == b && *cnt < u8::MAX => *cnt += 1,
            _ => out.push((b, 1)),
        }
    }
    out
}

/// فك ترميز طول التكرار (Run-Length Decoding) بسقف مخرجات صريح (`max_output`) مغلق على الفشل.
///
/// يجمع الطول الناتج أولًا بعملية `checked_add` ويرفض الفيضان ([`RleDecodeError::LengthOverflow`])
/// أو تجاوز السقف ([`RleDecodeError::OutputTooLarge`]) **قبل** أي تخصيص على الكومة لمنع قنابل فك الضغط.
pub fn rle_decode(encoded: &[(u8, u8)], max_output: usize) -> Result<Vec<u8>, RleDecodeError> {
    let total_len = encoded.iter().try_fold(0usize, |acc, &(_, cnt)| {
        let next = acc
            .checked_add(usize::from(cnt))
            .ok_or(RleDecodeError::LengthOverflow)?;
        if next > max_output {
            return Err(RleDecodeError::OutputTooLarge { max_output });
        }
        Ok(next)
    })?;
    let mut out = Vec::with_capacity(total_len);
    for &(val, cnt) in encoded {
        out.extend(core::iter::repeat_n(val, usize::from(cnt)));
    }
    Ok(out)
}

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
/// let a = KeyedTxVerifier::new([0x11u8; 32]);
/// let b = KeyedTxVerifier::new([0x11u8; 32]);
/// // ❌ خطأ ترجمة E0369: لا يُشتق `PartialEq` لتجنّب المقارنة غير ثابتة الزمن للمفتاح السري
/// let _ = a == b;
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

#[cfg(kani)]
mod verification {
    use super::*;

    /// برهان صوري على كل أزواج `(u32, u32)`: لا فيضان، وتطابق دقيق مع مرجع `u64` وتبديلية.
    #[kani::proof]
    fn prove_safe_midpoint_all_u32() {
        let a: u32 = kani::any();
        let b: u32 = kani::any();
        let m = safe_midpoint(a, b);
        let expected = ((u64::from(a) + u64::from(b)) / 2) as u32;
        assert_eq!(m, expected);
        assert!(m >= a.min(b));
        assert!(m <= a.max(b));
        assert_eq!(m, safe_midpoint(b, a));
    }

    /// برهان صوري على `clamp_u32` مع تقييد الشرط المسبق عبر `kani::assume`.
    #[kani::proof]
    fn prove_clamp_u32() {
        let val: u32 = kani::any();
        let lo: u32 = kani::any();
        let hi: u32 = kani::any();
        kani::assume(lo <= hi);

        let r = clamp_u32(val, lo, hi);
        assert!(r >= lo && r <= hi);
        if val < lo {
            assert_eq!(r, lo);
        } else if val > hi {
            assert_eq!(r, hi);
        } else {
            assert_eq!(r, val);
        }
    }

    /// برهان صوري على خاصية الرحلة الكاملة لكل قيم `u32`.
    #[kani::proof]
    fn prove_u32_codec_roundtrip() {
        let x: u32 = kani::any();
        assert_eq!(decode_u32(encode_u32(x)), x);
    }

    /// برهان صوري مع حلقة محدودة (`#[kani::unwind(9)]`) على جمع شريحة 8 بايتات.
    #[kani::proof]
    #[kani::unwind(9)]
    fn prove_bounded_sum() {
        let arr: [u8; 8] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= arr.len());

        let mut sum: u16 = 0;
        for &byte in arr.iter().take(n) {
            sum += u16::from(byte);
        }
        assert!(sum <= (n as u16) * 255);
    }

    /// برهان عقد دالة `clamp_u32` عبر `#[kani::proof_for_contract]`.
    #[kani::proof_for_contract(clamp_u32)]
    fn verify_clamp_u32_contract() {
        let val: u32 = kani::any();
        let lo: u32 = kani::any();
        let hi: u32 = kani::any();
        let _ = clamp_u32(val, lo, hi);
    }

    /// برهان مستدعٍ يستخدم العقد المثبَت لـ `clamp_u32` عبر `#[kani::stub_verified]`.
    #[kani::proof]
    #[kani::stub_verified(clamp_u32)]
    fn prove_caller_with_clamp_u32_contract() {
        let raw: u32 = kani::any();
        let bounded = clamp_u32(raw, 10, 100);
        assert!(bounded >= 10 && bounded <= 100);
        if raw < 10 {
            assert_eq!(bounded, 10);
        } else if raw > 100 {
            assert_eq!(bounded, 100);
        } else {
            assert_eq!(bounded, raw);
        }
    }

    /// برهان صوري على `saturating_discount` مع فحوص القابلية للوصول (`kani::cover!`).
    #[kani::proof]
    fn prove_saturating_discount_with_reachability() {
        let price: u32 = kani::any();
        let discount: u32 = kani::any();
        let out = saturating_discount(price, discount);

        assert!(out <= price);
        if discount >= price {
            assert_eq!(out, 0);
            kani::cover!(discount > price, "discount exceeding price saturates to 0");
        } else {
            assert_eq!(out, price - discount);
            kani::cover!(out > 0, "partial discount leaves positive remainder");
        }
    }

    /// بديل تجريدي لحساب وسم `HMAC-SHA256` داخل براهين Kani فقط لتفادي انفجار معادلات SHA-256
    /// أثناء التحقق من ثوابت آلة الحالة `VerifiedTx<State>`.
    fn kani_stub_compute_tag(_this: &DomainHmacVerifier, fields: &[&[u8]]) -> CtDigest32 {
        let mut out = [0u8; 32];
        if let Some(first) = fields.first()
            && first.len() >= 8
        {
            out[..8].copy_from_slice(&first[..8]);
        }
        if let Some(second) = fields.get(1)
            && second.len() >= 8
        {
            out[8..16].copy_from_slice(&second[..8]);
        }
        CtDigest32::new(out)
    }

    /// برهان صوري لثوابت آلة الحالة المختومة `VerifiedTx<State>` لكل القيم الرمزية.
    #[kani::proof]
    #[kani::unwind(34)]
    #[kani::stub(DomainHmacVerifier::compute_tag, kani_stub_compute_tag)]
    fn prove_verified_tx_typestate_invariants() {
        let id: u64 = kani::any();
        let amount: u64 = kani::any();
        let key: [u8; 32] = kani::any();
        let signature: [u8; 32] = kani::any();

        let verifier = KeyedTxVerifier::new(key);
        let expected = verifier.compute_tag(id, amount);
        let draft = VerifiedTx::new_draft(id, amount);
        match draft.sign(&signature, &verifier) {
            Ok(signed) => {
                assert_eq!(signature, *expected.as_bytes());
                let committed = signed.commit();
                assert_eq!(committed.receipt(), (id, amount));
            }
            Err(returned_draft) => {
                assert_ne!(signature, *expected.as_bytes());
                assert_eq!(returned_draft.id(), id);
                assert_eq!(returned_draft.amount(), amount);
            }
        }
    }
}
