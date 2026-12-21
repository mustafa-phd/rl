//! # مختبر المستوى 11: تصميم الثوابت الموجَّه بالبرهان ومشروع التخرج (`Invariants & Capstone`)
//!
//! الهدف: بناء نواة نقية خالية من `unsafe` وبصفر تبعيات خارجية تُجسّد مبادئ المستوى 11:
//! 1. **التمرين 1 (حساب آمن من الفيضان):** `safe_midpoint` لحساب المنتصف بين عددين `u32` دون فيضان.
//! 2. **التمرين 2 (درس 11.4):** `BoundedIndex<N>` و `read_slot` لحراسة ثابت الفهرس `idx < N` بالنوع.
//! 3. **التمرين 3 (درس 11.4):** `PositiveBalance::sub` لرفض الصفر والفيضان السالب (`underflow`).
//! 4. **التمرين 4 (درس 11.4):** `ValidRange` لفرض الثابت `start <= end` وحساب `len` دون فيضان سالب.
//! 5. **التمرين 5 (مشروع التخرج — درس 11.5):** الطابور الحلقي `RingQueue<T, N>` بضغط عكسي صريح وترتيب FIFO عبر دورات الالتفاف.
//! 6. **التمرين 6 (مشروع التخرج — درس 11.5):** محلّل ترويسة إطار ثنائي Big-Endian (`parse_frame_header`) بلا `panic!`.
//!
//! شغّل الاختبارات من داخل مجلد `exercises/`:
//! ```text
//! cargo test -p ex-11-invariants
//! ```

#![forbid(unsafe_code)]

// ============================================================================
// التمرين 1: حساب نقطة المنتصف دون فيضان (`safe_midpoint`)
// ============================================================================

/// احسب نقطة المنتصف بين `a` و `b` من نوع `u32` دون أي خطر فيضان (`overflow`).
///
/// - يجب أن تعمل الدالة حتى عند `a = u32::MAX` و `b = u32::MAX`.
/// - يجب أن تكون النتيجة تبديلية: `safe_midpoint(a, b) == safe_midpoint(b, a)`.
///
/// تلميح: تجنّب `(a + b) / 2`؛ قارن بين `a` و `b` ثم استخدم `lo + (hi - lo) / 2`.
pub fn safe_midpoint(_a: u32, _b: u32) -> u32 {
    todo!("احسب نقطة المنتصف بين a و b دون فيضان باستخدام lo + (hi - lo) / 2")
}

// ============================================================================
// التمرين 2 (درس 11.4): فهرس محروس بالنوع (`BoundedIndex<N>`) + قراءة آمنة
// ============================================================================

/// فهرس محروس بالنوع يضمن رياضيًا أن القيمة الداخلية تحقق دائمًا `idx < N`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundedIndex<const N: usize>(usize);

impl<const N: usize> BoundedIndex<N> {
    /// بوابة الإنشاء الوحيدة: أعد `Some(Self(idx))` فقط إذا كان `idx < N`، وإلا `None`.
    pub fn new(idx: usize) -> Option<Self> {
        // ثابت مكسور عمدًا: يقبل أي فهرس دون التحقق من idx < N. أصلحه!
        Some(Self(idx))
    }

    /// أعد قيمة الفهرس الداخلية المضمونة ضمن `[0, N)`.
    pub const fn get(self) -> usize {
        self.0
    }
}

/// اقرأ العنصر المقابل للفهرس المحروس `idx` من المصفوفة `table` دون إمكانية تجاوز الحدود.
///
/// تلميح: بما أن `BoundedIndex<N>` يفرض `idx.get() < N` عند الإنشاء، فإن `table[idx.get()]` آمن دائمًا.
pub fn read_slot<T: Copy, const N: usize>(_table: &[T; N], _idx: BoundedIndex<N>) -> T {
    todo!("اقرأ العنصر table[idx.get()] بعد حراسة الثابت idx < N في BoundedIndex::new")
}

// ============================================================================
// التمرين 3 (درس 11.4): رصيد موجب دائمًا (`PositiveBalance`)
// ============================================================================

/// رصيد مالي محروس بالنوع يضمن أن قيمته الداخلية أكبر من الصفر دائمًا (`value > 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PositiveBalance(u64);

impl PositiveBalance {
    /// بوابة الإنشاء: أعد `Some(Self(value))` فقط إذا كان `value > 0`، وإلا `None`.
    pub const fn new(value: u64) -> Option<Self> {
        if value > 0 { Some(Self(value)) } else { None }
    }

    /// أعد القيمة الداخلية للرصيد.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// اخصم `amount` من الرصيد مع الحفاظ على الثابت `> 0`.
    ///
    /// - إذا حدث فيضان سالب (`amount > self.0`) أو أصبحت النتيجة `0`، أعد `None`.
    /// - وإلا أعد `Some(PositiveBalance)` بالقيمة المتبقية.
    ///
    /// تلميح: ادمج `self.0.checked_sub(amount)` مع `Self::new`.
    #[allow(clippy::should_implement_trait)]
    pub fn sub(self, _amount: u64) -> Option<Self> {
        todo!("استخدم self.0.checked_sub(amount).and_then(Self::new) لرفض الصفر والفيضان السالب")
    }
}

// ============================================================================
// التمرين 4 (درس 11.4): نطاق صالح (`ValidRange`) بثابت `start <= end`
// ============================================================================

/// نطاق عددي محروس بحقول خاصة يفرض الثابت الرياضي `start <= end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidRange {
    start: u32,
    end: u32,
}

impl ValidRange {
    /// بوابة الإنشاء: ارفض النطاق المقلوب (`start > end`) بـ `None`، وإلا أعد `Some(Self { start, end })`.
    pub fn new(start: u32, end: u32) -> Option<Self> {
        // ثابت مكسور عمدًا: يقبل النطاق المقلوب start > end دون تحقق. أصلحه!
        Some(Self { start, end })
    }

    /// بداية النطاق.
    pub const fn start(&self) -> u32 {
        self.start
    }

    /// نهاية النطاق.
    pub const fn end(&self) -> u32 {
        self.end
    }

    /// طول النطاق `end - start`؛ يستحيل حدوث `underflow` لأن الثابت `start <= end` محروس عند الإنشاء.
    pub fn len(&self) -> u32 {
        todo!("أعد self.end - self.start بعد فرض الثابت start <= end في ValidRange::new")
    }

    /// يعيد `true` إذا كان النطاق فارغًا (`start == end`).
    pub const fn is_empty(&self) -> bool {
        self.start == self.end
    }
}

// ============================================================================
// التمرين 5 (مشروع التخرج — درس 11.5): طابور حلقي ثابت السعة (`RingQueue<T, N>`)
// ============================================================================

/// طابور حلقي ثابت السعة على المكدس (`Zero-Alloc`) يفرض الضغط العكسي الصريح وترتيب FIFO.
///
/// الثوابت المحروسة:
/// - `self.len <= N` دائمًا.
/// - عندما يكون `N > 0`: كلّ من `self.head < N` و `self.tail < N`.
/// - عندما يكون `N == 0`: يرفض `try_push` دائمًا بـ `Err(item)` ويعيد `try_pop` دائمًا `None` دون `panic!`.
#[derive(Debug)]
pub struct RingQueue<T, const N: usize> {
    buf: [Option<T>; N],
    head: usize,
    tail: usize,
    len: usize,
}

impl<T, const N: usize> RingQueue<T, N> {
    /// أنشئ طابورًا حلقيًا فارغًا بسعة ثابتة `N`.
    pub fn new() -> Self {
        Self {
            buf: core::array::from_fn(|_| None),
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    /// السعة القصوى للطابور.
    pub const fn capacity(&self) -> usize {
        N
    }

    /// عدد العناصر المخزّنة حاليًا.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// يعيد `true` إذا كان الطابور فارغًا.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// يعيد `true` إذا بلغ الطابور سعته القصوى `N`.
    pub const fn is_full(&self) -> bool {
        self.len == N
    }

    /// أضف عنصرًا إلى ذيل الطابور بضغط عكسي صريح.
    ///
    /// - إذا كان الطابور ممتلئًا (`self.len == N`، بما في ذلك `N == 0`)، أعد `Err(item)` دون `panic!`.
    /// - وإلا خزّن `Some(item)` في `self.buf[self.tail]`، حدّث `self.tail = (self.tail + 1) % N`،
    ///   وزد `self.len` بمقدار 1 ثم أعد `Ok(())`.
    pub fn try_push(&mut self, _item: T) -> Result<(), T> {
        let _ = (&self.buf, self.head, self.tail);
        todo!("تحقق من self.len == N لإرجاع Err(item)، ثم خزّن العنصر وحدّث tail و len")
    }

    /// أخرج أقدم عنصر من مقدمة الطابور بترتيب FIFO.
    ///
    /// - إذا كان الطابور فارغًا (`self.len == 0`)، أعد `None`.
    /// - وإلا اسحب العنصر عبر `self.buf[self.head].take()`، حدّث `self.head = (self.head + 1) % N`،
    ///   وأنقص `self.len` بمقدار 1.
    pub fn try_pop(&mut self) -> Option<T> {
        todo!("تحقق من self.len == 0 لإرجاع None، ثم اسحب self.buf[self.head].take() وحدّث head و len")
    }
}

impl<T, const N: usize> Default for RingQueue<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// التمرين 6 (مشروع التخرج — درس 11.5): محلّل ترويسة إطار Big-Endian بلا `panic!`
// ============================================================================

/// الرقم السحري المعتمد لترويسة الإطار (`"RL"`).
pub const FRAME_MAGIC: [u8; 2] = *b"RL";
/// طول الترويسة الثابت بالبايتات: `magic(2) + version(1) + kind(1) + seq(4) + payload_len(2) = 10`.
pub const FRAME_HEADER_LEN: usize = 10;
/// الحد الأقصى المسموح به لطول الحمولة.
pub const MAX_FRAME_PAYLOAD: usize = 1024;

/// ترويسة إطار صالحة مفكوكة من بايتات Big-Endian.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub version: u8,
    pub kind: u8,
    pub seq: u32,
    pub payload_len: u16,
}

/// أخطاء فك ترويسة الإطار الصريحة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    Truncated,
    InvalidMagic,
    UnsupportedVersion(u8),
    PayloadTooLarge(usize),
}

/// حلّل ترويسة إطار ثنائي Big-Endian بطول `FRAME_HEADER_LEN` (10 بايت) دون أي `panic!`.
///
/// القواعد المطلوبة بالترتيب:
/// 1. إذا كان `raw.len() < FRAME_HEADER_LEN` أعد `Err(FrameError::Truncated)`.
/// 2. إذا لم يطابق `[raw[0], raw[1]]` القيمة `FRAME_MAGIC` أعد `Err(FrameError::InvalidMagic)`.
/// 3. إذا كان `version != 1` أعد `Err(FrameError::UnsupportedVersion(version))`.
/// 4. اقرأ `kind = raw[3]` و `seq` (Big-Endian `u32` من `raw[4..8]`) و `payload_len` (Big-Endian `u16` من `raw[8..10]`).
/// 5. إذا كان `usize::from(payload_len) > MAX_FRAME_PAYLOAD` أعد `Err(FrameError::PayloadTooLarge(usize::from(payload_len)))`.
/// 6. وإلا أعد `Ok(FrameHeader { version, kind, seq, payload_len })`.
pub fn parse_frame_header(_raw: &[u8]) -> Result<FrameHeader, FrameError> {
    todo!("حلّل ترويسة الإطار Big-Endian مع التحقق من الطول والرقم السحري والإصدار وحد الحمولة بلا panic!")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_midpoint_handles_boundaries_and_symmetry_without_overflow() {
        assert_eq!(safe_midpoint(10, 20), 15);
        assert_eq!(safe_midpoint(20, 10), 15);
        assert_eq!(safe_midpoint(0, 0), 0);
        assert_eq!(safe_midpoint(u32::MAX, u32::MAX), u32::MAX);
        assert_eq!(safe_midpoint(u32::MAX - 2, u32::MAX), u32::MAX - 1);
        assert_eq!(safe_midpoint(u32::MAX, u32::MAX - 2), u32::MAX - 1);
        assert_eq!(safe_midpoint(0, u32::MAX), u32::MAX / 2);
        assert_eq!(safe_midpoint(u32::MAX, 0), u32::MAX / 2);
    }

    #[test]
    fn bounded_index_enforces_upper_bound_and_reads_slot() {
        let table = [10u32, 20, 30, 40];
        let first = BoundedIndex::<4>::new(0).expect("الفهرس 0 صالح ضمن 4");
        let mid = BoundedIndex::<4>::new(2).expect("الفهرس 2 صالح ضمن 4");
        let last = BoundedIndex::<4>::new(3).expect("الفهرس 3 صالح ضمن 4");

        assert_eq!(read_slot(&table, first), 10);
        assert_eq!(read_slot(&table, mid), 30);
        assert_eq!(read_slot(&table, last), 40);
        assert_eq!(BoundedIndex::<4>::new(4), None);
        assert_eq!(BoundedIndex::<4>::new(usize::MAX), None);
        assert_eq!(BoundedIndex::<0>::new(0), None);
    }

    #[test]
    fn positive_balance_sub_rejects_zero_and_underflow() {
        assert_eq!(PositiveBalance::new(0), None);
        let balance = PositiveBalance::new(100).expect("الرصيد 100 موجب وصالح");

        let remaining = balance.sub(40).expect("الخصم 40 يبقي رصيدًا موجبًا");
        assert_eq!(remaining.get(), 60);
        assert_eq!(balance.sub(0).map(PositiveBalance::get), Some(100));
        assert_eq!(balance.sub(100), None);
        assert_eq!(balance.sub(101), None);
        assert_eq!(balance.sub(u64::MAX), None);
    }

    #[test]
    fn valid_range_enforces_ordering_and_computes_len_without_underflow() {
        assert_eq!(ValidRange::new(10, 5), None);
        assert_eq!(ValidRange::new(u32::MAX, 0), None);

        let empty = ValidRange::new(7, 7).expect("النطاق [7, 7] صالح وفارغ");
        assert_eq!(empty.start(), 7);
        assert_eq!(empty.end(), 7);
        assert_eq!(empty.len(), 0);
        assert!(empty.is_empty());

        let range = ValidRange::new(10, 25).expect("النطاق [10, 25] صالح");
        assert_eq!(range.len(), 15);
        assert!(!range.is_empty());

        let full = ValidRange::new(0, u32::MAX).expect("النطاق الكامل صالح");
        assert_eq!(full.len(), u32::MAX);
    }

    #[test]
    fn ring_queue_enforces_backpressure_and_fifo_wrap_around() {
        let mut q: RingQueue<u32, 4> = RingQueue::new();
        assert_eq!(q.capacity(), 4);
        assert!(q.is_empty());
        assert!(!q.is_full());
        assert_eq!(q.try_pop(), None);

        for i in 0..4 {
            assert_eq!(q.try_push(i), Ok(()));
        }
        assert!(q.is_full());
        assert_eq!(q.len(), 4);
        assert_eq!(q.try_push(99), Err(99));

        for step in 0..100u32 {
            assert_eq!(q.try_pop(), Some(step));
            assert_eq!(q.len(), 3);
            assert_eq!(q.try_push(step + 4), Ok(()));
            assert_eq!(q.len(), 4);
        }

        for expected in 100..104u32 {
            assert_eq!(q.try_pop(), Some(expected));
        }
        assert!(q.is_empty());
        assert_eq!(q.try_pop(), None);
    }

    #[test]
    fn ring_queue_handles_zero_capacity_and_owned_values() {
        let mut zero = RingQueue::<u8, 0>::default();
        assert_eq!(zero.capacity(), 0);
        assert!(zero.is_empty());
        assert!(zero.is_full());
        assert_eq!(zero.try_push(7), Err(7));
        assert_eq!(zero.try_pop(), None);

        let mut owned: RingQueue<String, 2> = RingQueue::new();
        assert_eq!(owned.try_push(String::from("alpha")), Ok(()));
        assert_eq!(owned.try_push(String::from("beta")), Ok(()));
        assert_eq!(
            owned.try_push(String::from("gamma")),
            Err(String::from("gamma"))
        );
        assert_eq!(owned.try_pop().as_deref(), Some("alpha"));
        assert_eq!(owned.try_push(String::from("gamma")), Ok(()));
        assert_eq!(owned.try_pop().as_deref(), Some("beta"));
        assert_eq!(owned.try_pop().as_deref(), Some("gamma"));
        assert_eq!(owned.try_pop(), None);
    }

    #[test]
    fn parse_frame_header_validates_bounds_magic_version_and_max_payload() {
        assert_eq!(parse_frame_header(&[]), Err(FrameError::Truncated));
        assert_eq!(parse_frame_header(&[0u8; 9]), Err(FrameError::Truncated));

        let bad_magic = [b'X', b'L', 1, 2, 0, 0, 0, 7, 0, 4];
        assert_eq!(parse_frame_header(&bad_magic), Err(FrameError::InvalidMagic));

        let bad_ver = [b'R', b'L', 2, 2, 0, 0, 0, 7, 0, 4];
        assert_eq!(
            parse_frame_header(&bad_ver),
            Err(FrameError::UnsupportedVersion(2))
        );

        let too_large = [b'R', b'L', 1, 1, 0, 0, 0, 1, 0x04, 0x01]; // 1025 > 1024
        assert_eq!(
            parse_frame_header(&too_large),
            Err(FrameError::PayloadTooLarge(1025))
        );

        let valid = [b'R', b'L', 1, 2, 0x00, 0x00, 0x01, 0x02, 0x04, 0x00]; // seq=258, len=1024
        assert_eq!(
            parse_frame_header(&valid),
            Ok(FrameHeader {
                version: 1,
                kind: 2,
                seq: 258,
                payload_len: 1024,
            })
        );
    }
}
