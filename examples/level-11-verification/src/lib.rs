//! أمثلة واختبارات عملية للمستوى 11: التحقق الصوري (`proptest` و `Kani`) ونظام التخرج المتكامل.
//!
//! - **النواة الأساسية (الدروس 11.1–11.4):** `safe_midpoint`، `clamp_u32`، `saturating_discount`،
//!   `encode_u32`/`decode_u32`، `normalize_spaces`، `rle_encode`/`rle_decode`، و `RingBuffer`.
//! - **نظام التخرج المتكامل (الدرس 11.5 — `capstone_system`):**
//!   - [`protocol`]: بروتوكول ثنائي مؤطَّر Big-Endian بصفر مسارات `panic!`
//!   - [`queue`]: طابور حلقي محدود السعة `RingQueue<T, N>` بثوابت رياضية مثبتة
//!   - [`service`]: خدمة `Tokio` غير متزامنة بضغط عكسي وإغلاق منظّم
//!   - [`fuzz`]: محرك Fuzzing حتمي داخل الحزمة مع قالب `cargo-fuzz` + `Arbitrary`

#![forbid(unsafe_code)]

pub mod fuzz;
pub mod protocol;
pub mod queue;
pub mod service;

/// حساب نقطة المنتصف بين عددين من نوع `u32` دون أي خطر فيضان (`overflow`).
///
/// ```
/// assert_eq!(level_11_verification::safe_midpoint(u32::MAX - 2, u32::MAX), u32::MAX - 1);
/// assert_eq!(level_11_verification::safe_midpoint(10, 20), 15);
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
/// assert_eq!(level_11_verification::clamp_u32(0, 10, 20), 10);
/// assert_eq!(level_11_verification::clamp_u32(15, 10, 20), 15);
/// assert_eq!(level_11_verification::clamp_u32(99, 10, 20), 20);
/// ```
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
/// let enc = level_11_verification::rle_encode(&raw);
/// assert_eq!(level_11_verification::rle_decode(&enc), raw);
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
        let tail = (self.head + self.len) % N;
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
        self.head = (self.head + 1) % N;
        self.len -= 1;
        Some(value)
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

    #[derive(Debug, Clone)]
    enum Op {
        Push(u8),
        Pop,
    }

    fn op_strategy() -> impl Strategy<Value = Op> {
        prop_oneof![any::<u8>().prop_map(Op::Push), Just(Op::Pop)]
    }

    proptest! {
        // 1) خاصية الرحلة الكاملة (Roundtrip): decode(encode(x)) == x
        #[test]
        fn prop_u32_codec_roundtrip(x in any::<u32>()) {
            prop_assert_eq!(decode_u32(encode_u32(x)), x);
        }

        // 2) خاصية الرحلة الكاملة على ترميز RLE لأي شريحة بايتات
        #[test]
        fn prop_rle_roundtrip(bytes in prop::collection::vec(0u8..8, 0..300)) {
            let encoded = rle_encode(&bytes);
            prop_assert_eq!(rle_decode(&encoded), bytes);
        }

        // 3) خاصية عدم التغير بالتكرار (Idempotence): f(f(s)) == f(s)
        #[test]
        fn prop_normalize_spaces_is_idempotent(s in "[a-z \\t\\n]{0,64}") {
            let once = normalize_spaces(&s);
            prop_assert_eq!(normalize_spaces(&once), once);
        }

        // 4) خصائص safe_midpoint: ضمن الحدود + تبديلية دون فيضان
        #[test]
        fn prop_safe_midpoint_bounds_and_symmetry(a in any::<u32>(), b in any::<u32>()) {
            let m = safe_midpoint(a, b);
            prop_assert!(m >= a.min(b));
            prop_assert!(m <= a.max(b));
            prop_assert_eq!(m, safe_midpoint(b, a));
        }

        // 5) خصائص clamp_u32 والخصم الآمن بالتشبع
        #[test]
        fn prop_clamp_and_saturating_discount(val in any::<u32>(), a in any::<u32>(), b in any::<u32>()) {
            let lo = a.min(b);
            let hi = a.max(b);
            let clamped = clamp_u32(val, lo, hi);
            prop_assert!(clamped >= lo && clamped <= hi);
            if val >= lo && val <= hi {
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

    /// برهان صوري على كل أزواج `(u32, u32)`: لا فيضان، والنتيجة بين الحدين وتبديلية.
    #[kani::proof]
    fn prove_safe_midpoint_all_u32() {
        let a: u32 = kani::any();
        let b: u32 = kani::any();
        let m = safe_midpoint(a, b);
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
        if val >= lo && val <= hi {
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

    /// برهان صوري لثوابت الطابور الحلقي `RingBuffer<u8, 4>` وترتيب FIFO بلا panic.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_ring_buffer_fifo_and_invariants() {
        let mut rb = RingBuffer::<u8, 4>::new();
        let a: u8 = kani::any();
        let b: u8 = kani::any();
        let c: u8 = kani::any();

        assert!(rb.push(a).is_ok());
        assert!(rb.push(b).is_ok());
        assert_eq!(rb.pop(), Some(a));
        assert!(rb.push(c).is_ok());
        assert!(rb.len() <= rb.capacity());
        assert_eq!(rb.pop(), Some(b));
        assert_eq!(rb.pop(), Some(c));
        assert_eq!(rb.pop(), None);
        assert!(rb.is_empty());
    }
}
