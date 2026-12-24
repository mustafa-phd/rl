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

/// مدقّق توقيع مرجعي حتمي يربط التوقيع بـ `(id, amount)` ومفتاح سري ثابت الطول،
/// مصمَّم لإنهاء سريع في براهين `Kani` الرمزية مع مقارنة ثابتة الزمن عبر
/// [`secret_primitives::constant_time_eq`]، وتصفير تلقائي للمفتاح عند الإسقاط (`ZeroizeOnDrop`)،
/// وحجب المفتاح في `Debug` (`KeyedTxVerifier([REDACTED])`) وحذف `Clone`/`Copy`/`PartialEq`/`Eq`.
///
/// ```
/// use level_12_verification::KeyedTxVerifier;
///
/// let key: u64 = 0x1234_5678_9876_5432;
/// let verifier = KeyedTxVerifier::new(key);
/// assert!(core::mem::needs_drop::<KeyedTxVerifier>());
/// let compact = format!("{verifier:?}");
/// let pretty = format!("{verifier:#?}");
/// assert_eq!(compact, "KeyedTxVerifier([REDACTED])");
/// assert_eq!(pretty, "KeyedTxVerifier([REDACTED])");
/// for output in [&compact, &pretty] {
///     assert!(!output.contains(&key.to_string()));
///     assert!(!output.contains(&format!("{key:x}")));
///     assert!(!output.contains(&format!("{key:X}")));
/// }
/// ```
///
/// ```compile_fail,E0369
/// use level_12_verification::KeyedTxVerifier;
///
/// let a = KeyedTxVerifier::new(1);
/// let b = KeyedTxVerifier::new(1);
/// // ❌ خطأ ترجمة E0369: لا يُشتق `PartialEq` لتجنّب المقارنة غير ثابتة الزمن للمفتاح السري
/// let _ = a == b;
/// ```
#[derive(ZeroizeOnDrop)]
pub struct KeyedTxVerifier {
    key: u64,
}

impl sealed::Sealed for KeyedTxVerifier {}

impl core::fmt::Debug for KeyedTxVerifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KeyedTxVerifier([REDACTED])")
    }
}

impl KeyedTxVerifier {
    /// يُنشئ مدقّق توقيع مرتبطًا بمفتاح سري.
    pub const fn new(key: u64) -> Self {
        Self { key }
    }

    /// يحسب وسم التوقيع الحتمي المربوط بـ `(id, amount)` والمفتاح السري.
    pub const fn compute_tag(&self, id: u64, amount: u64) -> [u8; 8] {
        let mixed = self.key.wrapping_add(id.rotate_left(17))
            ^ amount.rotate_right(13)
            ^ id.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        mixed.to_be_bytes()
    }
}

impl TxSignatureVerifier for KeyedTxVerifier {
    fn verify_tx_signature(&self, id: u64, amount: u64, signature: &[u8]) -> bool {
        if signature.len() != 8 {
            return false;
        }
        let expected = self.compute_tag(id, amount);
        secret_primitives::constant_time_eq(&expected, signature)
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

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn verified_tx_sealed_typestate_is_zero_overhead_and_send_sync() {
        use rl_test_utils::{assert_send_sync, assert_zeroize_on_drop};
        assert_send_sync::<VerifiedTx<Draft>>();
        assert_send_sync::<VerifiedTx<Signed>>();
        assert_send_sync::<VerifiedTx<Committed>>();

        assert_eq!(core::mem::size_of::<VerifiedTx<Draft>>(), 16);
        assert_eq!(core::mem::size_of::<VerifiedTx<Committed>>(), 16);

        assert_zeroize_on_drop::<KeyedTxVerifier>();
        assert!(core::mem::needs_drop::<KeyedTxVerifier>());

        let verifier = KeyedTxVerifier::new(0xA5A5_5A5A_1234_5678);
        assert_eq!(format!("{verifier:?}"), "KeyedTxVerifier([REDACTED])");
        assert_eq!(format!("{verifier:#?}"), "KeyedTxVerifier([REDACTED])");
        let valid_sig = verifier.compute_tag(7, 500);
        let wrong_tx_sig = verifier.compute_tag(7, 501);

        let draft = VerifiedTx::new_draft(7, 500);
        let draft = draft
            .sign(&[], &verifier)
            .expect_err("empty signature keeps Draft");
        let draft = draft
            .sign(&[0u8; 8], &verifier)
            .expect_err("invalid signature keeps Draft");
        let draft = draft
            .sign(&wrong_tx_sig, &verifier)
            .expect_err("signature bound to different amount must fail");
        let signed = draft
            .sign(&valid_sig, &verifier)
            .expect("valid signature transitions");
        let committed = signed.commit();
        assert_eq!(committed.id(), 7);
        assert_eq!(committed.amount(), 500);
        assert_eq!(committed.receipt(), (7, 500));
    }

    #[test]
    fn rle_decode_handles_empty_and_zero_count_runs_with_exact_capacity() {
        let empty = rle_decode(&[], 0).expect("empty slice fits zero budget");
        assert!(empty.is_empty());
        assert_eq!(empty.capacity(), 0);

        let decoded = rle_decode(&[(0xAA, 0), (0xBB, 3), (0xCC, 0), (0xDD, 2)], 5)
            .expect("decoded length equals exact budget");
        assert_eq!(decoded, vec![0xBB, 0xBB, 0xBB, 0xDD, 0xDD]);
        assert_eq!(decoded.capacity(), 5);
    }

    #[test]
    fn rle_decode_rejects_expansion_bomb_before_allocation() {
        let bomb = [(0xFFu8, u8::MAX); 64]; // 16_320 bytes if expanded
        assert_eq!(
            rle_decode(&bomb, 1024),
            Err(RleDecodeError::OutputTooLarge { max_output: 1024 })
        );
        assert_eq!(
            rle_decode(&[(0xAA, 10), (0xBB, 1)], 10),
            Err(RleDecodeError::OutputTooLarge { max_output: 10 })
        );
        assert_eq!(rle_decode(&[(0xAA, 10), (0xBB, 0)], 10), Ok(vec![0xAA; 10]));

        let err: &dyn core::error::Error = &RleDecodeError::LengthOverflow;
        assert!(err.to_string().contains("overflow"));
        assert!(
            RleDecodeError::OutputTooLarge { max_output: 64 }
                .to_string()
                .contains("64")
        );
    }

    #[test]
    fn normalize_spaces_handles_unicode_whitespace() {
        // مسافة غير قابلة للكسر (\u{00A0})، مسافة عريضة (\u{2003})، ومسافة أيديوغرافية (\u{3000})
        let samples = [
            "\u{00A0}rust\u{00A0}\u{00A0}lang\u{00A0}",
            "\u{2003}\tمرحبا\u{3000}\u{00A0}بالعالم\n\u{00A0}",
            "\u{00A0}\u{2003}\u{3000}",
        ];
        let expected = ["rust lang", "مرحبا بالعالم", ""];
        for (input, exp) in samples.into_iter().zip(expected) {
            let once = normalize_spaces(input);
            assert_eq!(once, exp);
            assert_eq!(normalize_spaces(&once), once);
        }
    }

    /// استراتيجية موزونة تضمن زيارة القيم الحدية (`0`, `1`, `u32::MAX - 1`, `u32::MAX`)
    /// اتساقًا مع تحذير الدرس 12.1 أن `any::<u32>()` سحب عشوائي منتظم لا يضمن إصابتها
    /// ضمن 256 حالة افتراضية (بينما تغطي حزم **Kani** في وحدة `verification` أدناه
    /// البرهان الشامل على جميع قيم `u32`).
    fn boundary_weighted_u32() -> impl Strategy<Value = u32> {
        prop_oneof![
            1 => Just(0u32),
            1 => Just(1u32),
            1 => Just(u32::MAX - 1),
            1 => Just(u32::MAX),
            8 => any::<u32>(),
        ]
    }

    proptest! {
        // 1) خاصية الرحلة الكاملة (Roundtrip): decode(encode(x)) == x
        #[test]
        fn prop_u32_codec_roundtrip(x in boundary_weighted_u32()) {
            prop_assert_eq!(decode_u32(encode_u32(x)), x);
        }

        // 2) خاصية الرحلة الكاملة على ترميز RLE لأي شريحة بايتات ضمن سقف صريح
        #[test]
        fn prop_rle_roundtrip(bytes in prop::collection::vec(0u8..8, 0..300)) {
            let encoded = rle_encode(&bytes);
            prop_assert_eq!(rle_decode(&encoded, bytes.len()), Ok(bytes.clone()));
            if let Some(smaller) = bytes.len().checked_sub(1) {
                prop_assert_eq!(
                    rle_decode(&encoded, smaller),
                    Err(RleDecodeError::OutputTooLarge { max_output: smaller })
                );
            }
        }

        // 3) خاصية عدم التغير بالتكرار (Idempotence): f(f(s)) == f(s) شاملة مسافات Unicode
        #[test]
        fn prop_normalize_spaces_is_idempotent(s in "[a-z \\t\\n\\u{00A0}\\u{2003}\\u{3000}]{0,64}") {
            let once = normalize_spaces(&s);
            prop_assert_eq!(normalize_spaces(&once), once);
        }

        // 4) خصائص safe_midpoint: ضمن الحدود + تبديلية دون فيضان (والبرهان الشامل في Kani أدناه)
        #[test]
        fn prop_safe_midpoint_bounds_and_symmetry(
            a in boundary_weighted_u32(),
            b in boundary_weighted_u32()
        ) {
            let m = safe_midpoint(a, b);
            let expected = ((u64::from(a) + u64::from(b)) / 2) as u32;
            prop_assert_eq!(m, expected);
            prop_assert!(m >= a.min(b));
            prop_assert!(m <= a.max(b));
            prop_assert_eq!(m, safe_midpoint(b, a));
        }

        // 5) خصائص clamp_u32 والخصم الآمن بالتشبع (والبرهان الشامل في Kani أدناه)
        #[test]
        fn prop_clamp_and_saturating_discount(
            val in boundary_weighted_u32(),
            a in boundary_weighted_u32(),
            b in boundary_weighted_u32()
        ) {
            let lo = a.min(b);
            let hi = a.max(b);
            let clamped = clamp_u32(val, lo, hi);
            prop_assert!(clamped >= lo && clamped <= hi);
            if val < lo {
                prop_assert_eq!(clamped, lo);
            } else if val > hi {
                prop_assert_eq!(clamped, hi);
            } else {
                prop_assert_eq!(clamped, val);
            }

            let discounted = saturating_discount(a, b);
            prop_assert!(discounted <= a);
            if b >= a {
                prop_assert_eq!(discounted, 0);
            }
        }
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

    /// برهان صوري لثوابت آلة الحالة المختومة `VerifiedTx<State>` لكل القيم الرمزية.
    #[kani::proof]
    fn prove_verified_tx_typestate_invariants() {
        let id: u64 = kani::any();
        let amount: u64 = kani::any();
        let key: u64 = kani::any();
        let signature: [u8; 8] = kani::any();

        let verifier = KeyedTxVerifier::new(key);
        let expected = verifier.compute_tag(id, amount);
        let draft = VerifiedTx::new_draft(id, amount);
        match draft.sign(&signature, &verifier) {
            Ok(signed) => {
                assert_eq!(signature, expected);
                let committed = signed.commit();
                assert_eq!(committed.receipt(), (id, amount));
            }
            Err(returned_draft) => {
                assert_ne!(signature, expected);
                assert_eq!(returned_draft.id(), id);
                assert_eq!(returned_draft.amount(), amount);
            }
        }
    }
}
