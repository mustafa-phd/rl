//! أمثلة واختبارات عملية للمستوى 12: التحقق الصوري (`proptest` و `Kani`) ونظام التخرج المتكامل.
//!
//! - **النواة الأساسية (الدروس 12.1–12.4):** `safe_midpoint`، `clamp_u32`، `saturating_discount`،
//!   `encode_u32`/`decode_u32`، `normalize_spaces`، `rle_encode`/`rle_decode`، `RingBuffer`،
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

pub mod fuzz;
pub mod protocol;
pub mod queue;
pub mod service;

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
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// ترميز طول التكرار (Run-Length Encoding) لكتل حتى 255 عنصرًا متتاليًا.
///
/// ```
/// let raw = [1u8, 1, 1, 2, 2, 3];
/// let enc = level_12_verification::rle_encode(&raw);
/// assert_eq!(level_12_verification::rle_decode(&enc), raw);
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

/// فك ترميز طول التكرار (Run-Length Decoding).
pub fn rle_decode(encoded: &[(u8, u8)]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(val, cnt) in encoded {
        for _ in 0..cnt {
            out.push(val);
        }
    }
    out
}

/// طابور حلقي محدود السعة (Bounded Ring Buffer) بثوابت واضحة مناسبة لـ `proptest` و **Kani**.
///
/// الثوابت (Invariants):
/// - `len <= N` دائمًا.
/// - `head < N` عندما تكون `N > 0`.
/// - ترتيب الإخراج مطابق لترتيب الإدخال (FIFO).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RingBuffer<T: Copy + Default, const N: usize> {
    buf: [T; N],
    head: usize,
    len: usize,
}

impl<T: Copy + Default, const N: usize> Default for RingBuffer<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Copy + Default, const N: usize> RingBuffer<T, N> {
    /// إنشاء طابور حلقي فارغ بسعة ثابتة `N`.
    pub fn new() -> Self {
        Self {
            buf: [T::default(); N],
            head: 0,
            len: 0,
        }
    }

    pub const fn capacity(&self) -> usize {
        N
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub const fn is_full(&self) -> bool {
        self.len == N
    }

    /// إدراج عنصر في نهاية الطابور؛ يعيد `Err(value)` إذا كان ممتلئًا (بدون أي `panic!`).
    pub fn push(&mut self, value: T) -> Result<(), T> {
        if self.len == N {
            return Err(value);
        }
        let dist_to_end = N - self.head;
        let tail = if self.len < dist_to_end {
            self.head + self.len
        } else {
            self.len - dist_to_end
        };
        self.buf[tail] = value;
        self.len += 1;
        Ok(())
    }

    /// إخراج أقدم عنصر من مقدمة الطابور؛ يعيد `None` إذا كان فارغًا.
    pub fn pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        let value = self.buf[self.head];
        self.head = if self.head + 1 == N { 0 } else { self.head + 1 };
        self.len -= 1;
        Some(value)
    }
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
/// تمنع تمرير قيمة منطقية خام (`bool`) وتفرض التحقق الفعلي من التوقيع قبل إصدار `VerifiedTx<Signed>`.
pub trait TxSignatureVerifier {
    /// يتحقق من صحة `signature` للمعاملة ذات المعرّف `id` والقيمة `amount`.
    fn verify_tx_signature(&self, id: u64, amount: u64, signature: &[u8]) -> bool;
}

/// مدقّق توقيع مرجعي حتمي يربط التوقيع بـ `(id, amount)` ومفتاح سري ثابت الطول،
/// مصمَّم لإنهاء سريع في براهين `Kani` الرمزية دون تبعيات خارجية، مع حجب المفتاح في `Debug`
/// وحذف `PartialEq`/`Eq` المشتقين قصيري الدائرة.
#[derive(Clone, Copy)]
pub struct KeyedTxVerifier {
    key: u64,
}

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
        let mut diff = 0u8;
        let mut i = 0usize;
        while i < 8 {
            diff |= expected[i] ^ signature[i];
            i += 1;
        }
        diff == 0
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
    use std::collections::VecDeque;

    #[test]
    fn ring_buffer_zero_capacity_never_panics() {
        let mut rb = RingBuffer::<u8, 0>::new();
        assert!(rb.is_empty());
        assert!(rb.is_full());
        assert_eq!(rb.push(7), Err(7));
        assert_eq!(rb.pop(), None);
    }

    #[test]
    fn verified_tx_sealed_typestate_is_zero_overhead_and_send_sync() {
        use rl_test_utils::assert_send_sync;
        assert_send_sync::<VerifiedTx<Draft>>();
        assert_send_sync::<VerifiedTx<Signed>>();
        assert_send_sync::<VerifiedTx<Committed>>();

        assert_eq!(core::mem::size_of::<VerifiedTx<Draft>>(), 16);
        assert_eq!(core::mem::size_of::<VerifiedTx<Committed>>(), 16);

        let verifier = KeyedTxVerifier::new(0xA5A5_5A5A_1234_5678);
        assert_eq!(format!("{verifier:?}"), "KeyedTxVerifier([REDACTED])");
        let valid_sig = verifier.compute_tag(7, 500);
        let wrong_tx_sig = verifier.compute_tag(7, 501);

        let draft = VerifiedTx::new_draft(7, 500);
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

    #[derive(Debug, Clone)]
    enum Op {
        Push(u8),
        Pop,
    }

    fn op_strategy() -> impl Strategy<Value = Op> {
        prop_oneof![any::<u8>().prop_map(Op::Push), Just(Op::Pop)]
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

        // 2) خاصية الرحلة الكاملة على ترميز RLE لأي شريحة بايتات
        #[test]
        fn prop_rle_roundtrip(bytes in prop::collection::vec(0u8..8, 0..300)) {
            let encoded = rle_encode(&bytes);
            prop_assert_eq!(rle_decode(&encoded), bytes);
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

        // 6) خاصية المرجع القياسي (Oracle) وحفظ الثوابت على RingBuffer مقابل VecDeque
        #[test]
        fn prop_ring_buffer_matches_vecdeque_oracle(ops in prop::collection::vec(op_strategy(), 0..100)) {
            const CAP: usize = 8;
            let mut rb = RingBuffer::<u8, CAP>::new();
            let mut oracle = VecDeque::with_capacity(CAP);

            for op in ops {
                match op {
                    Op::Push(v) => {
                        let actual = rb.push(v);
                        if oracle.len() < CAP {
                            oracle.push_back(v);
                            prop_assert_eq!(actual, Ok(()));
                        } else {
                            prop_assert_eq!(actual, Err(v));
                        }
                    }
                    Op::Pop => {
                        prop_assert_eq!(rb.pop(), oracle.pop_front());
                    }
                }
                // فحص الثوابت بعد كل عملية
                prop_assert_eq!(rb.len(), oracle.len());
                prop_assert!(rb.len() <= CAP);
                prop_assert_eq!(rb.is_empty(), oracle.is_empty());
                prop_assert_eq!(rb.is_full(), oracle.len() == CAP);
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

    /// عملية رمزية على `RingBuffer` تُولَّد عبر `kani::Arbitrary` لاختبار كل التسلسلات المحدودة.
    #[derive(Clone, Copy)]
    enum RingBufOp {
        Push(u8),
        Pop,
    }

    impl kani::Arbitrary for RingBufOp {
        fn any() -> Self {
            if kani::any() {
                Self::Push(kani::any())
            } else {
                Self::Pop
            }
        }
    }

    /// برهان صوري لثوابت الطابور الحلقي `RingBuffer<u8, 3>` وترتيب FIFO عبر حلقة رمزية محدودة ومراجع على المكدس.
    #[kani::proof]
    #[kani::unwind(8)]
    fn prove_ring_buffer_fifo_and_invariants() {
        const CAP: usize = 3;
        const STEPS: usize = 6;

        let mut rb = RingBuffer::<u8, CAP>::new();
        let mut oracle = [0u8; CAP];
        let mut oracle_len: usize = 0;
        let mut head_wrapped = false;
        let mut tail_wrapped = false;

        for _ in 0..STEPS {
            let op: RingBufOp = kani::any();
            match op {
                RingBufOp::Push(v) => {
                    let tail_wraps = rb.len < CAP && rb.len >= CAP - rb.head;
                    let res = rb.push(v);
                    if oracle_len < CAP {
                        oracle[oracle_len] = v;
                        oracle_len += 1;
                        assert_eq!(res, Ok(()));
                        if tail_wraps {
                            tail_wrapped = true;
                        }
                    } else {
                        assert_eq!(res, Err(v));
                    }
                }
                RingBufOp::Pop => {
                    let prev_head = rb.head;
                    let expected = if oracle_len == 0 {
                        None
                    } else {
                        let front = oracle[0];
                        let mut i = 1;
                        while i < oracle_len {
                            oracle[i - 1] = oracle[i];
                            i += 1;
                        }
                        oracle_len -= 1;
                        Some(front)
                    };
                    let popped = rb.pop();
                    assert_eq!(popped, expected);
                    if popped.is_some() && prev_head == CAP - 1 && rb.head == 0 {
                        head_wrapped = true;
                    }
                }
            }

            assert_eq!(rb.len(), oracle_len);
            assert!(rb.len() <= CAP);
            assert_eq!(rb.is_empty(), oracle_len == 0);
            assert_eq!(rb.is_full(), oracle_len == CAP);
        }

        kani::cover!(head_wrapped, "RingBuffer head wrap-around is reachable");
        kani::cover!(tail_wrapped, "RingBuffer tail wrap-around is reachable");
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

    /// برهان صوري: السعة الصفرية والالتفاف الكامل في `RingBuffer` خاليان من `panic!` والفيضان.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_ring_buffer_zero_capacity_and_wraparound() {
        let mut zero = RingBuffer::<u8, 0>::new();
        let x: u8 = kani::any();
        assert_eq!(zero.push(x), Err(x));
        assert_eq!(zero.pop(), None);

        let mut rb = RingBuffer::<u8, 3>::new();
        let v0: u8 = kani::any();
        let v1: u8 = kani::any();
        let v2: u8 = kani::any();
        let v3: u8 = kani::any();
        assert_eq!(rb.push(v0), Ok(()));
        assert_eq!(rb.push(v1), Ok(()));
        assert_eq!(rb.push(v2), Ok(()));
        assert_eq!(rb.push(v3), Err(v3));
        assert_eq!(rb.pop(), Some(v0));
        assert_eq!(rb.push(v3), Ok(()));
        assert_eq!(rb.pop(), Some(v1));
        assert_eq!(rb.pop(), Some(v2));
        assert_eq!(rb.pop(), Some(v3));
        assert!(rb.is_empty());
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
