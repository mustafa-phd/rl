//! # مختبر المستوى 4: التزامن النظمي، الذرّيات، `Future`/`Pin`، والإجماع الموزَّع
//!
//! الهدف: بناء لبنات التزامن الأساسية للمستوى 4 عبر الدروس `4.1` حتى `4.6` مع عزل `unsafe`
//! حصريًا داخل `OnceSignal` (مع تعليقات `// SAFETY:` صريحة وإلزام `#[forbid(unsafe_code)]`
//! على جميع الوحدات الأخرى) ودعم التحقق الشامل من التداخلات عبر `loom`:
//! 1. **درس 4.1 (`threads`):** الاختزال المتوازي عبر `std::thread::scope` (`scoped_parallel_max`)
//!    والضغط العكسي بقناة محدودة `std::sync::mpsc::sync_channel` (`bounded_try_send_and_drain`).
//! 2. **درسا 4.2 و 4.3 (`lib.rs`):** `BoundedCounter`، `OnceSignal` (نشر بيانات غير ذرّية عبر
//!    `UnsafeCell`)، و `DropBarrier` بضمانات التزامن وترتيب الذاكرة (`Happens-Before`) تحت التزاحم
//!    وفحص النماذج بـ `loom`.
//! 3. **درس 4.4 (`futures`):** تنفيذ `Future::poll` مع `Pin<&mut Self>` (`SumFuture` و `TwoStageStateMachine`)
//!    ومنفّذا الاستطلاع والمفاعل الآمنان (`poll_to_ready` و `block_on_reactor`).
//! 4. **درس 4.5 (`async_locks`):** انضباط تحرير الأقفال عبر `.await` للحفاظ على `Send`
//!    (`push_and_len_send`) وتجميع الإطارات الآمن للإلغاء (`CancelSafeFrameAccumulator` و `CancelSafeFrameFuture`).
//! 5. **درس 4.6 (`consensus`):** نصاب Raft و BFT (`raft_quorum` و `bft_quorum`)
//!    وثوابت أمان الانتخاب والمحاكاة الحتمية بالبذرة (`ElectionSafetyTracker` و `seeded_dst_election_trace`).
//! 6. **تدريبات تشخيص المترجم (`drills/`):** 5 ملفات مستقلة تفشل عمدًا على أخطاء تزامن حقيقية،
//!    يُتحقّق منها عبر الاختبار `drills_compile_and_pass`.
//! 7. **مشروع المرحلة (`milestone`):** منسّق مهام متزامن ومسيَّج بالنصاب (`src/milestone.rs`).
//!
//! شغّل الاختبارات من جذر المستودع:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics
//! RUSTFLAGS="--cfg loom" cargo test --release --manifest-path exercises/Cargo.toml -p ex-04-atomics
//! ```

#[forbid(unsafe_code)]
pub mod async_locks;
#[forbid(unsafe_code)]
pub mod consensus;
#[forbid(unsafe_code)]
pub mod futures;
#[forbid(unsafe_code)]
pub mod milestone;
#[forbid(unsafe_code)]
pub mod threads;

/// طبقة تجريد رقيقة تبدّل بدائيات التزامن بين `std` و `loom` عند التجميع تحت `cfg(all(loom, test))`.
mod sync {
    #[cfg(all(loom, test))]
    pub use loom::cell::UnsafeCell;
    #[cfg(all(loom, test))]
    pub use loom::sync::Arc;
    #[cfg(all(loom, test))]
    #[allow(unused_imports)]
    pub use loom::sync::atomic::{AtomicU8, AtomicUsize, Ordering, fence};
    #[cfg(all(loom, test))]
    pub use loom::thread;

    #[cfg(not(all(loom, test)))]
    #[allow(unused_imports)]
    pub use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering, fence};

    #[cfg(not(all(loom, test)))]
    #[derive(Debug)]
    pub struct UnsafeCell<T>(std::cell::UnsafeCell<T>);

    #[cfg(not(all(loom, test)))]
    impl<T> UnsafeCell<T> {
        pub fn new(data: T) -> Self {
            Self(std::cell::UnsafeCell::new(data))
        }

        #[allow(dead_code)]
        pub fn with<R>(&self, f: impl FnOnce(*const T) -> R) -> R {
            f(self.0.get())
        }

        #[allow(dead_code)]
        pub fn with_mut<R>(&self, f: impl FnOnce(*mut T) -> R) -> R {
            f(self.0.get())
        }
    }
}

#[allow(unused_imports)]
use crate::sync::{AtomicU8, AtomicUsize, Ordering, UnsafeCell, fence};

/// عدّاد ذرّي خالٍ من الأقفال لا يتجاوز السقف `max` أبدًا تحت تزاحم الخيوط.
pub struct BoundedCounter {
    count: AtomicUsize,
    max: usize,
}

impl BoundedCounter {
    pub fn new(max: usize) -> Self {
        Self {
            count: AtomicUsize::new(0),
            max,
        }
    }

    pub fn current(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    pub fn max(&self) -> usize {
        self.max
    }

    /// حاول زيادة العدّاد بمقدار 1 ذرّيًا دون تجاوز `self.max` تحت التزاحم المتزامن.
    ///
    /// - إذا كانت القيمة الحالية `< self.max`، زدها بمقدار 1 وأعد `Some(new_value)`
    ///   بحيث يحصل كل خيط فائز على رقم فريد ضمن `1..=self.max`.
    /// - إذا بلغت السقف `self.max`، أعد `None` دون تجاوز السقف أبدًا.
    /// - يجب أن تكون العملية خالية من الأقفال وبترتيب ذاكرة يضمن رؤية القيم المحدّثة عبر الخيوط.
    pub fn try_increment(&self) -> Option<usize> {
        todo!("نفّذ زيادة ذرّية محدودة بسقف self.max تحت التزاحم")
    }
}

/// إشارة نشر أحادية آمنة لبيانات غير ذرّية عبر `UnsafeCell` مع عدّة منتجين وقارئين
/// بآلة حالات ذرّية ثلاثية (`EMPTY` -> `PUBLISHING` -> `READY`) تضمن علاقة `Happens-Before`
/// بين النشر والقراءة (ويُحصَر `unsafe` داخل هذه البنية فقط مع تعليقات `// SAFETY:` صريحة).
pub struct OnceSignal {
    state: AtomicU8,
    payload: UnsafeCell<usize>,
}

// SAFETY: يمتلك المنتج الوحيد الذي ينجح في نقل `state` من `EMPTY` إلى `PUBLISHING` حق الكتابة
// الحصري في `payload` قبل إعلان `READY` بترتيب `Release`؛ ولا يقرأ أي مستهلك من `payload` إلا
// بعد ملاحظة `READY` بترتيب `Acquire`، مما يؤسس علاقة Happens-Before تمنع أي سباق بيانات.
unsafe impl Sync for OnceSignal {}

impl OnceSignal {
    const EMPTY: u8 = 0;
    const PUBLISHING: u8 = 1;
    const READY: u8 = 2;

    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(Self::EMPTY),
            payload: UnsafeCell::new(0),
        }
    }

    /// انشر `value` مرة واحدة فقط بأمان داخل `UnsafeCell` حتى عند تنافس عدّة خيوط منتجة في آنٍ واحد.
    ///
    /// - يجب أن يفوز منتج واحد فقط ويعيد `true`؛ بينما يعيد أي منتج لاحق أو خاسر `false`
    ///   دون الكتابة فوق `payload` (حتى لو كانت القيمة المنشورة `0`).
    /// - استخدم واجهة `self.payload.with_mut(...)` (مع تعليق `// SAFETY:`) حتى يتحقّق `loom`
    ///   من عدم وجود سباق بيانات، وأسّس علاقة `Happens-Before` مع `try_read` عند إعلان الجاهزية.
    pub fn publish(&self, value: usize) -> bool {
        let _ = (value, Self::EMPTY, Self::PUBLISHING, Self::READY);
        todo!("نفّذ النشر الأحادي المتزامن عبر UnsafeCell بآلة الحالات الثلاثية وترتيب ذاكرة سليم")
    }

    /// اقرأ القيمة المنشورة من `UnsafeCell` إن كانت الإشارة جاهزة بالفعل (`READY`).
    ///
    /// - أعد `Some(value)` عبر `self.payload.with(...)` (مع تعليق `// SAFETY:`) فقط بعد اكتمال
    ///   نشر القيمة بضمان `Happens-Before` مع المنتج الفائز.
    /// - أعد `None` ما دامت الإشارة فارغة أو قيد النشر.
    pub fn try_read(&self) -> Option<usize> {
        let _ = (&self.state, &self.payload, Self::READY);
        todo!("اقرأ القيمة المنشورة بأمان من UnsafeCell عند اكتمال الجاهزية فقط")
    }
}

impl Default for OnceSignal {
    fn default() -> Self {
        Self::new()
    }
}

/// حاجز إسقاط بأسلوب `Arc`: يُعيد `true` للخيط الأخير فقط الذي يُنقص العداد من `1` إلى `0`.
pub struct DropBarrier {
    refs: AtomicUsize,
}

impl DropBarrier {
    pub fn new(initial_refs: usize) -> Self {
        Self {
            refs: AtomicUsize::new(initial_refs),
        }
    }

    pub fn remaining(&self) -> usize {
        self.refs.load(Ordering::Acquire)
    }

    /// أنقص عداد المراجع بمقدار 1 بأسلوب `Arc::drop`:
    ///
    /// - الخيط الوحيد الذي ينقص العدّاد من `1` إلى `0` يعيد `true` (المالك الأخير) ويجب أن
    ///   يؤسّس ترتيب الذاكرة علاقة `Happens-Before` مع جميع عمليات التحرير السابقة عبر كل الخيوط
    ///   (استخدم `fence` المستورد من `crate::sync` حتى يرصد `loom` الحاجز).
    /// - جميع الخيوط الأخرى تعيد `false` مع تجنّب حاجز قراءة غير ضروري على المسار السريع.
    pub fn release_one(&self) -> bool {
        todo!("نفّذ إنقاص العدّاد وانتخاب المالك الأخير بضمان Happens-Before")
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::sync::atomic::AtomicBool;
    use std::thread;

    #[test]
    fn bounded_counter_never_exceeds_max_under_contention() {
        let counter = BoundedCounter::new(50);
        let successes = AtomicUsize::new(0);
        let sum = AtomicUsize::new(0);
        let done = AtomicBool::new(false);

        thread::scope(|s| {
            let observer = s.spawn(|| {
                loop {
                    let current = counter.current();
                    assert!(
                        current <= 50,
                        "القيمة الحالية {current} يجب ألا تتجاوز السقف 50 أثناء التزاحم"
                    );
                    if done.load(Ordering::Acquire) {
                        break;
                    }
                    thread::yield_now();
                }
            });

            let mut workers = Vec::with_capacity(8);
            for _ in 0..8 {
                workers.push(s.spawn(|| {
                    for _ in 0..30 {
                        if let Some(v) = counter.try_increment() {
                            assert!(
                                v >= 1 && v <= counter.max(),
                                "القيمة المُعادة {v} يجب أن تكون ضمن النطاق 1..={}",
                                counter.max()
                            );
                            successes.fetch_add(1, Ordering::Relaxed);
                            sum.fetch_add(v, Ordering::Relaxed);
                        }
                    }
                }));
            }

            let worker_results: Vec<_> = workers.into_iter().map(|h| h.join()).collect();
            done.store(true, Ordering::Release);
            observer.join().unwrap();
            for result in worker_results {
                result.unwrap();
            }
        });

        assert_eq!(counter.current(), 50);
        assert_eq!(successes.load(Ordering::Relaxed), 50);
        assert_eq!(
            sum.load(Ordering::Relaxed),
            1275,
            "مجموع القيم الفريدة من 1 إلى 50 يجب أن يساوي 1275"
        );
        assert_eq!(counter.try_increment(), None);

        let zero_counter = BoundedCounter::new(0);
        assert_eq!(zero_counter.current(), 0);
        assert_eq!(zero_counter.try_increment(), None);
        assert_eq!(zero_counter.current(), 0);
    }

    #[test]
    fn once_signal_publishes_value_across_threads() {
        let signal = OnceSignal::new();
        assert_eq!(signal.try_read(), None);

        thread::scope(|s| {
            let producer = s.spawn(|| {
                assert!(signal.publish(2024));
                assert!(!signal.publish(9999));
            });

            let consumer = s.spawn(|| {
                loop {
                    if let Some(v) = signal.try_read() {
                        return v;
                    }
                    thread::yield_now();
                }
            });

            producer.join().unwrap();
            assert_eq!(consumer.join().unwrap(), 2024);
        });
    }

    #[test]
    fn once_signal_publishes_zero_payload_across_threads() {
        let signal = OnceSignal::new();
        assert_eq!(signal.try_read(), None);

        thread::scope(|s| {
            let producer = s.spawn(|| {
                assert!(signal.publish(0));
                assert!(!signal.publish(1));
            });

            let consumer = s.spawn(|| {
                loop {
                    if let Some(v) = signal.try_read() {
                        return v;
                    }
                    thread::yield_now();
                }
            });

            producer.join().unwrap();
            assert_eq!(consumer.join().unwrap(), 0);
        });

        assert_eq!(signal.try_read(), Some(0));
    }

    #[test]
    fn once_signal_allows_exactly_one_winner_under_multi_producer_contention() {
        const PRODUCERS: usize = 8;
        const READERS: usize = 4;

        for round in 0..32 {
            let signal = OnceSignal::new();
            let barrier = Barrier::new(PRODUCERS + READERS);

            thread::scope(|s| {
                let signal_ref = &signal;
                let barrier_ref = &barrier;
                let mut producer_handles = Vec::with_capacity(PRODUCERS);
                for id in 0..PRODUCERS {
                    let value = 1_000 + round * 100 + id;
                    producer_handles.push(s.spawn(move || {
                        barrier_ref.wait();
                        if signal_ref.publish(value) {
                            Some(value)
                        } else {
                            None
                        }
                    }));
                }

                let mut reader_handles = Vec::with_capacity(READERS);
                for _ in 0..READERS {
                    reader_handles.push(s.spawn(move || {
                        barrier_ref.wait();
                        loop {
                            if let Some(v) = signal_ref.try_read() {
                                return v;
                            }
                            thread::yield_now();
                        }
                    }));
                }

                let winners: Vec<usize> = producer_handles
                    .into_iter()
                    .filter_map(|h| h.join().unwrap())
                    .collect();
                assert_eq!(winners.len(), 1, "يجب أن ينجح منتج واحد فقط في النشر");

                let expected = winners[0];
                for h in reader_handles {
                    assert_eq!(
                        h.join().unwrap(),
                        expected,
                        "يجب أن يرى القارئ قيمة المنتج الفائز بالضبط"
                    );
                }
                assert_eq!(signal.try_read(), Some(expected));
            });
        }
    }

    #[test]
    fn drop_barrier_elects_exactly_one_last_owner() {
        let barrier = DropBarrier::new(16);
        let work_done = AtomicUsize::new(0);
        let last_owner_count = AtomicUsize::new(0);

        thread::scope(|s| {
            for _ in 0..16 {
                s.spawn(|| {
                    work_done.fetch_add(1, Ordering::Relaxed);
                    if barrier.release_one() {
                        assert_eq!(
                            barrier.remaining(),
                            0,
                            "يجب أن يصل العداد إلى 0 عند انتخاب المالك الأخير"
                        );
                        assert_eq!(
                            work_done.load(Ordering::Relaxed),
                            16,
                            "يجب أن يرى المالك الأخير جميع أعمال الخيوط الـ 16 بعد Release و fence(Acquire)"
                        );
                        last_owner_count.fetch_add(1, Ordering::Relaxed);
                    }
                });
            }
        });

        assert_eq!(barrier.remaining(), 0);
        assert_eq!(last_owner_count.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn drop_barrier_sequential_boundary_counts() {
        let single = DropBarrier::new(1);
        assert_eq!(single.remaining(), 1);
        assert!(single.release_one());
        assert_eq!(single.remaining(), 0);

        let pair = DropBarrier::new(2);
        assert_eq!(pair.remaining(), 2);
        assert!(!pair.release_one());
        assert_eq!(pair.remaining(), 1);
        assert!(pair.release_one());
        assert_eq!(pair.remaining(), 0);
    }

    fn is_ident_continue_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'_'
    }

    fn consume_raw_string(bytes: &[u8], i: usize) -> Option<usize> {
        if i > 0 && is_ident_continue_byte(bytes[i - 1]) {
            return None;
        }
        let prefix_end = if bytes[i] == b'r' {
            i + 1
        } else if (bytes[i] == b'b' || bytes[i] == b'c')
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'r'
        {
            i + 2
        } else {
            return None;
        };

        let mut j = prefix_end;
        while j < bytes.len() && bytes[j] == b'#' {
            j += 1;
        }
        if j >= bytes.len() || bytes[j] != b'"' {
            return None;
        }

        let hashes = j - prefix_end;
        j += 1;
        while j < bytes.len() {
            if bytes[j] == b'"' {
                let mut k = j + 1;
                let mut matched = 0;
                while matched < hashes && k < bytes.len() && bytes[k] == b'#' {
                    matched += 1;
                    k += 1;
                }
                if matched == hashes {
                    return Some(k);
                }
            }
            j += 1;
        }

        Some(bytes.len())
    }

    fn consume_char_or_byte_literal(src: &str, i: usize) -> Option<usize> {
        let bytes = src.as_bytes();
        let (is_byte, quote_idx) = if bytes[i] == b'\'' {
            (false, i)
        } else if bytes[i] == b'b'
            && (i == 0 || !is_ident_continue_byte(bytes[i - 1]))
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'\''
        {
            (true, i + 1)
        } else {
            return None;
        };

        let content_start = quote_idx + 1;
        if content_start >= bytes.len() {
            return None;
        }

        if bytes[content_start] == b'\\' {
            let esc_start = content_start + 1;
            if esc_start >= bytes.len() {
                return None;
            }
            let after_esc = match bytes[esc_start] {
                b'x' => {
                    if esc_start + 3 <= bytes.len()
                        && bytes[esc_start + 1].is_ascii_hexdigit()
                        && bytes[esc_start + 2].is_ascii_hexdigit()
                    {
                        esc_start + 3
                    } else {
                        return None;
                    }
                }
                b'u' if !is_byte && esc_start + 1 < bytes.len() && bytes[esc_start + 1] == b'{' => {
                    let mut k = esc_start + 2;
                    let mut has_hex = false;
                    while k < bytes.len() && (bytes[k].is_ascii_hexdigit() || bytes[k] == b'_') {
                        if bytes[k].is_ascii_hexdigit() {
                            has_hex = true;
                        }
                        k += 1;
                    }
                    if has_hex && k < bytes.len() && bytes[k] == b'}' {
                        k + 1
                    } else {
                        return None;
                    }
                }
                b'n' | b'r' | b't' | b'\\' | b'0' | b'\'' | b'"' => esc_start + 1,
                _ => return None,
            };
            if after_esc < bytes.len() && bytes[after_esc] == b'\'' {
                return Some(after_esc + 1);
            }
            return None;
        }

        let ch = src[content_start..].chars().next()?;
        if ch == '\'' || ch == '\n' || ch == '\r' || (is_byte && !ch.is_ascii()) {
            return None;
        }
        let after_ch = content_start + ch.len_utf8();
        if after_ch < bytes.len() && bytes[after_ch] == b'\'' {
            Some(after_ch + 1)
        } else {
            None
        }
    }

    fn consume_quoted_string(src: &str, i: usize) -> Option<usize> {
        let bytes = src.as_bytes();
        let quote_idx = if bytes[i] == b'"' {
            i
        } else if (bytes[i] == b'b' || bytes[i] == b'c')
            && (i == 0 || !is_ident_continue_byte(bytes[i - 1]))
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'"'
        {
            i + 1
        } else {
            return None;
        };

        let mut j = quote_idx + 1;
        while j < bytes.len() {
            if bytes[j] == b'\\' {
                j += 1;
                if j < bytes.len() {
                    let escaped = src[j..].chars().next().expect("valid UTF-8 boundary");
                    j += escaped.len_utf8();
                }
                continue;
            }
            if bytes[j] == b'"' {
                return Some(j + 1);
            }
            let ch = src[j..].chars().next().expect("valid UTF-8 boundary");
            j += ch.len_utf8();
        }

        Some(bytes.len())
    }

    /// يزيل تعليقات Rust (`//...` و `/* ... */` المتداخلة) مع الحفاظ على السلاسل النصية العادية والخام والمحارف والبايتات.
    fn strip_rust_comments(src: &str) -> String {
        let bytes = src.as_bytes();
        let mut out = String::with_capacity(src.len());
        let mut i = 0;
        let mut block_depth = 0usize;

        while i < bytes.len() {
            if block_depth > 0 {
                if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    block_depth += 1;
                    i += 2;
                } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    block_depth -= 1;
                    i += 2;
                } else {
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
                continue;
            }

            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }

            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth = 1;
                i += 2;
                continue;
            }

            if let Some(end) = consume_raw_string(bytes, i) {
                out.push_str(&src[i..end]);
                i = end;
                continue;
            }

            if let Some(end) = consume_char_or_byte_literal(src, i) {
                out.push_str(&src[i..end]);
                i = end;
                continue;
            }

            if let Some(end) = consume_quoted_string(src, i) {
                out.push_str(&src[i..end]);
                i = end;
                continue;
            }

            let ch = src[i..].chars().next().expect("valid UTF-8 boundary");
            out.push(ch);
            i += ch.len_utf8();
        }

        out
    }

    /// يستبدل السلاسل النصية وحرفيات المحارف/البايتات بمسافات في شيفرة مجردة من التعليقات.
    fn mask_rust_literals(code: &str) -> String {
        let bytes = code.as_bytes();
        let mut out = String::with_capacity(code.len());
        let mut i = 0;

        while i < bytes.len() {
            if let Some(end) = consume_raw_string(bytes, i)
                .or_else(|| consume_char_or_byte_literal(code, i))
                .or_else(|| consume_quoted_string(code, i))
            {
                for b in &bytes[i..end] {
                    out.push(if *b == b'\n' { '\n' } else { ' ' });
                }
                i = end;
                continue;
            }

            let ch = code[i..].chars().next().expect("valid UTF-8 boundary");
            out.push(ch);
            i += ch.len_utf8();
        }

        out
    }

    /// يضغط المسافات المتتالية إلى مسافة واحدة ويزيل المسافات المحيطة بـ `(`, `)`, `;`, `,` لتوحيد المطابقة.
    fn compact_tokens(code: &str) -> String {
        let mut out = String::with_capacity(code.len());
        let mut prev_space = false;
        for ch in code.chars() {
            if ch.is_whitespace() {
                if !prev_space && !out.is_empty() {
                    out.push(' ');
                    prev_space = true;
                }
            } else {
                if matches!(ch, '(' | ')' | ';' | ',') && out.ends_with(' ') {
                    out.pop();
                }
                out.push(ch);
                prev_space = matches!(ch, '(');
            }
        }
        out
    }

    /// يتحقق من وجود معرّف أو كلمة محجوزة بحدود كلمة كاملة داخل شيفرة مقنّعة الحرفيات.
    fn contains_ident(masked_code: &str, ident: &str) -> bool {
        let bytes = masked_code.as_bytes();
        let needle = ident.as_bytes();
        if needle.is_empty() || needle.len() > bytes.len() {
            return false;
        }
        let mut i = 0;
        while i + needle.len() <= bytes.len() {
            if &bytes[i..i + needle.len()] == needle
                && (i == 0 || !is_ident_continue_byte(bytes[i - 1]))
                && (i + needle.len() == bytes.len()
                    || !is_ident_continue_byte(bytes[i + needle.len()]))
            {
                return true;
            }
            i += 1;
        }
        false
    }

    /// يستخرج جسم الدالة المتوازن بالأقواس المعقوفة `fn <fn_name>(...) { ... }` مع تخطي الحرفيات.
    fn extract_fn_body<'a>(stripped: &'a str, fn_name: &str) -> Option<&'a str> {
        let bytes = stripped.as_bytes();
        let name_bytes = fn_name.as_bytes();
        let mut i = 0;

        while i < bytes.len() {
            if let Some(end) = consume_raw_string(bytes, i)
                .or_else(|| consume_char_or_byte_literal(stripped, i))
                .or_else(|| consume_quoted_string(stripped, i))
            {
                i = end;
                continue;
            }

            let is_fn_kw = i + 2 <= bytes.len()
                && &bytes[i..i + 2] == b"fn"
                && (i == 0 || !is_ident_continue_byte(bytes[i - 1]))
                && (i + 2 == bytes.len() || !is_ident_continue_byte(bytes[i + 2]));

            if is_fn_kw {
                let mut j = i + 2;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j + name_bytes.len() <= bytes.len()
                    && &bytes[j..j + name_bytes.len()] == name_bytes
                    && (j + name_bytes.len() == bytes.len()
                        || !is_ident_continue_byte(bytes[j + name_bytes.len()]))
                {
                    let mut k = j + name_bytes.len();
                    let mut paren_depth = 0usize;
                    let mut bracket_depth = 0usize;
                    let mut body_open = None;
                    while k < bytes.len() {
                        if let Some(end) = consume_raw_string(bytes, k)
                            .or_else(|| consume_char_or_byte_literal(stripped, k))
                            .or_else(|| consume_quoted_string(stripped, k))
                        {
                            k = end;
                            continue;
                        }
                        match bytes[k] {
                            b'(' => paren_depth += 1,
                            b')' => paren_depth = paren_depth.saturating_sub(1),
                            b'[' => bracket_depth += 1,
                            b']' => bracket_depth = bracket_depth.saturating_sub(1),
                            b'{' if paren_depth == 0 && bracket_depth == 0 => {
                                body_open = Some(k);
                                break;
                            }
                            b';' if paren_depth == 0 && bracket_depth == 0 => break,
                            _ => {}
                        }
                        let ch = stripped[k..].chars().next().expect("valid UTF-8 boundary");
                        k += ch.len_utf8();
                    }

                    if let Some(open_idx) = body_open {
                        let mut depth = 1usize;
                        let mut m = open_idx + 1;
                        while m < bytes.len() {
                            if let Some(end) = consume_raw_string(bytes, m)
                                .or_else(|| consume_char_or_byte_literal(stripped, m))
                                .or_else(|| consume_quoted_string(stripped, m))
                            {
                                m = end;
                                continue;
                            }
                            match bytes[m] {
                                b'{' => depth += 1,
                                b'}' => {
                                    depth -= 1;
                                    if depth == 0 {
                                        return Some(&stripped[open_idx + 1..m]);
                                    }
                                }
                                _ => {}
                            }
                            let ch = stripped[m..].chars().next().expect("valid UTF-8 boundary");
                            m += ch.len_utf8();
                        }
                        return None;
                    }
                }
            }

            let ch = stripped[i..].chars().next().expect("valid UTF-8 boundary");
            i += ch.len_utf8();
        }

        None
    }

    fn verify_drill_source_invariants(file_name: &str, raw_src: &str) -> Result<(), String> {
        let stripped = strip_rust_comments(raw_src);
        let masked = mask_rust_literals(&stripped);
        let compact_masked = compact_tokens(&masked);

        match file_name {
            "01_rc_not_send.rs" => {
                if !contains_ident(&masked, "Arc") || !compact_masked.contains("thread::spawn(") {
                    return Err(
                        "انتهاك ثابت التدريب 01: يجب استخدام `Arc` مع `thread::spawn` لمشاركة النص عبر الخيط دون نسخه."
                            .to_string(),
                    );
                }
                if !compact_masked.contains("assert_eq!(") {
                    return Err(
                        "انتهاك تأكيدات التدريب 01: يجب الإبقاء على تأكيدات `assert_eq!`."
                            .to_string(),
                    );
                }
                for required in ["\"worker-payload:ok\"", "\"worker-payload\""] {
                    if !stripped.contains(required) {
                        return Err(format!(
                            "انتهاك تأكيدات التدريب 01: يجب الإبقاء على التحقق من {required}."
                        ));
                    }
                }
            }
            "02_refcell_not_sync.rs" => {
                if !contains_ident(&masked, "Arc") || !compact_masked.contains("thread::spawn(") {
                    return Err(
                        "انتهاك ثابت التدريب 02: يجب الإبقاء على `Arc` وتوليد الخيوط عبر `thread::spawn`."
                            .to_string(),
                    );
                }
                if !compact_masked.contains("assert_eq!(")
                    || !contains_ident(&masked, "100")
                    || !contains_ident(&masked, "200")
                {
                    return Err(
                        "انتهاك تأكيدات التدريب 02: يجب الإبقاء على حلقة الزيادة `100` والتحقق النهائي `assert_eq!(..., 200)`."
                            .to_string(),
                    );
                }
            }
            "03_scoped_vs_static_lifetime.rs" => {
                let Some(fn_body) = extract_fn_body(&stripped, "parallel_sum") else {
                    return Err(
                        "انتهاك بنية التدريب 03: يجب الإبقاء على الدالة `fn parallel_sum` بجسم متوازن."
                            .to_string(),
                    );
                };
                let masked_body = mask_rust_literals(fn_body);
                let compact_body = compact_tokens(&masked_body);
                if !compact_body.contains("scope(") || !compact_body.contains(".spawn(") {
                    return Err(
                        "انتهاك ثابت التدريب 03: يجب استخدام `thread::scope` مع `.spawn(...)` داخل `parallel_sum`."
                            .to_string(),
                    );
                }
                if contains_ident(&masked_body, "Arc")
                    || compact_body.contains(".to_vec()")
                    || compact_body.contains(".to_owned()")
                {
                    return Err(
                        "انتهاك قيد التدريب 03: يُمنع نسخ الشريحة أو استخدام `Arc`؛ استعر الشريحة مباشرةً عبر `thread::scope`."
                            .to_string(),
                    );
                }
                let Some(main_body) = extract_fn_body(&stripped, "main") else {
                    return Err("انتهاك بنية التدريب 03: يجب الإبقاء على `fn main`.".to_string());
                };
                let masked_main = mask_rust_literals(main_body);
                if !contains_ident(&masked_main, "parallel_sum")
                    || !compact_tokens(&masked_main).contains("assert_eq!(")
                    || !contains_ident(&masked_main, "210")
                {
                    return Err(
                        "انتهاك تأكيدات التدريب 03: يجب الإبقاء على استدعاء `parallel_sum` و`assert_eq!(..., 210)` داخل `main`."
                            .to_string(),
                    );
                }
            }
            "04_pin_unpin_self_ref.rs" => {
                if contains_ident(&masked, "unsafe") {
                    return Err(
                        "انتهاك قيد التدريب 04: يُمنع استخدام `unsafe`؛ ثبّت الـ `Future` على المكدّس بأمان عبر `pin!`."
                            .to_string(),
                    );
                }
                if !contains_ident(&masked, "PhantomPinned")
                    || !compact_masked.contains("impl Future for PinnedCountdown")
                {
                    return Err(
                        "انتهاك ثابت التدريب 04: يجب الإبقاء على `PhantomPinned` وتطبيق `impl Future for PinnedCountdown`."
                            .to_string(),
                    );
                }
                let Some(fn_body) = extract_fn_body(&stripped, "drive_pinned") else {
                    return Err(
                        "انتهاك بنية التدريب 04: يجب الإبقاء على الدالة `fn drive_pinned` بجسم متوازن."
                            .to_string(),
                    );
                };
                let masked_body = mask_rust_literals(fn_body);
                let compact_body = compact_tokens(&masked_body);
                if !compact_body.contains("pin!(") || !compact_body.contains(".poll(") {
                    return Err(
                        "انتهاك ثابت التدريب 04: يجب استخدام `pin!(...)` و`.poll(...)` داخل `drive_pinned`."
                            .to_string(),
                    );
                }
                let Some(main_body) = extract_fn_body(&stripped, "main") else {
                    return Err("انتهاك بنية التدريب 04: يجب الإبقاء على `fn main`.".to_string());
                };
                let masked_main = mask_rust_literals(main_body);
                if !contains_ident(&masked_main, "drive_pinned")
                    || !compact_tokens(&masked_main).contains("assert_eq!(")
                    || !contains_ident(&masked_main, "42")
                {
                    return Err(
                        "انتهاك تأكيدات التدريب 04: يجب الإبقاء على استدعاء `drive_pinned` و`assert_eq!(..., 42)` داخل `main`."
                            .to_string(),
                    );
                }
            }
            "05_mutex_guard_across_await.rs" => {
                if extract_fn_body(&stripped, "assert_send").is_none()
                    || !compact_masked.contains("Future + Send")
                {
                    return Err(
                        "انتهاك ثابت التدريب 05: يجب الإبقاء على دالة التحقق `fn assert_send<F: Future + Send>`."
                            .to_string(),
                    );
                }
                let Some(fn_body) = extract_fn_body(&stripped, "record_and_yield") else {
                    return Err(
                        "انتهاك بنية التدريب 05: يجب الإبقاء على الدالة `async fn record_and_yield` بجسم متوازن."
                            .to_string(),
                    );
                };
                let masked_body = mask_rust_literals(fn_body);
                let compact_body = compact_tokens(&masked_body);
                if !compact_body.contains(".lock()") || !compact_body.contains(".await") {
                    return Err(
                        "انتهاك ثابت التدريب 05: يجب الإبقاء على قفل الـ `Mutex` (`.lock()`) ونقطة `.await` داخل `record_and_yield`."
                            .to_string(),
                    );
                }
                let Some(main_body) = extract_fn_body(&stripped, "main") else {
                    return Err("انتهاك بنية التدريب 05: يجب الإبقاء على `fn main`.".to_string());
                };
                let masked_main = mask_rust_literals(main_body);
                let compact_main = compact_tokens(&masked_main);
                if !compact_main.contains("assert_send(")
                    || !compact_main.contains("record_and_yield(")
                    || !compact_main.contains("assert_eq!(")
                    || !compact_main.contains("vec![1, 2, 3]")
                {
                    return Err(
                        "انتهاك تأكيدات التدريب 05: يجب الإبقاء على `assert_send(record_and_yield(...))` والتحقق من `vec![1, 2, 3]` داخل `main`."
                            .to_string(),
                    );
                }
            }
            _ => {}
        }

        Ok(())
    }

    /// فحص ذاتي لحارس التدريبات لضمان دقة إزالة التعليقات وتقنيع الحرفيات ورفض التحايل وقبول الحلول المرجعية.
    fn assert_drill_harness_self_checks() {
        // 1. دقة strip_rust_comments و mask_rust_literals مع الحرفيات الصعبة
        let odd_byte_quote = "let q = b'\"';\n// \"hidden_comment\"\nlet ok = 1;";
        let stripped_byte_quote = strip_rust_comments(odd_byte_quote);
        assert!(
            !stripped_byte_quote.contains("hidden_comment"),
            "self-check: odd b'\"' must not invert comment stripping"
        );
        assert!(stripped_byte_quote.contains("b'\"'"));

        let odd_char_quote =
            "let q = '\"'; /* hidden_block */ let esc = ('\\'', b'\\\\', '\\u{22}', b'\\x22');";
        let stripped_char_quote = strip_rust_comments(odd_char_quote);
        assert!(
            !stripped_char_quote.contains("hidden_block"),
            "self-check: odd '\"' must not invert comment stripping"
        );
        assert!(stripped_char_quote.contains("'\\u{22}'"));

        let raw_and_lifetimes = "fn f<'a>(s: &'a str) -> &'static str {\n    let _a = br#\"/* keep_br */\"#;\n    let _b = cr\"// keep_cr\";\n    'outer: loop { break 'outer \"ok\"; }\n} // strip_me\n";
        let stripped_lifetimes = strip_rust_comments(raw_and_lifetimes);
        assert!(stripped_lifetimes.contains("'a"));
        assert!(stripped_lifetimes.contains("keep_br"));
        assert!(stripped_lifetimes.contains("keep_cr"));
        assert!(!stripped_lifetimes.contains("strip_me"));

        // 2. رفض `fn main() {}` لجميع التدريبات الخمسة
        let all_drills = [
            "01_rc_not_send.rs",
            "02_refcell_not_sync.rs",
            "03_scoped_vs_static_lifetime.rs",
            "04_pin_unpin_self_ref.rs",
            "05_mutex_guard_across_await.rs",
        ];
        for drill in all_drills {
            assert!(
                verify_drill_source_invariants(drill, "fn main() {}").is_err(),
                "self-check: empty fn main() {{}} must be rejected for {drill}"
            );
        }

        // 3. قبول الحلول المرجعية الصحيحة ورفض محاولات التحايل لكل تدريب
        let valid_01 = r#"
use std::sync::Arc;
use std::thread;
fn main() {
    let label = Arc::new(String::from("worker-payload"));
    let worker_label = Arc::clone(&label);
    let handle = thread::spawn(move || format!("{}:ok", worker_label));
    assert_eq!(handle.join().unwrap(), "worker-payload:ok");
    assert_eq!(label.as_str(), "worker-payload");
}
"#;
        assert!(verify_drill_source_invariants("01_rc_not_send.rs", valid_01).is_ok());
        let bypass_01 = r#"
fn main() {
    let _fake = "Arc thread::spawn assert_eq! \"worker-payload:ok\" \"worker-payload\"";
}
"#;
        assert!(verify_drill_source_invariants("01_rc_not_send.rs", bypass_01).is_err());

        let valid_02 = r#"
use std::sync::{Arc, Mutex};
use std::thread;
fn main() {
    let counter = Arc::new(Mutex::new(0u32));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let c = Arc::clone(&counter);
        handles.push(thread::spawn(move || {
            for _ in 0..100 { *c.lock().unwrap() += 1; }
        }));
    }
    for h in handles { h.join().unwrap(); }
    assert_eq!(*counter.lock().unwrap(), 200);
}
"#;
        assert!(verify_drill_source_invariants("02_refcell_not_sync.rs", valid_02).is_ok());
        let bypass_02 = "use std::sync::Arc; fn main() { let _ = Arc::new(200); assert_eq!(200, 200); /* thread::spawn( 100 */ }";
        assert!(verify_drill_source_invariants("02_refcell_not_sync.rs", bypass_02).is_err());

        let valid_03 = r#"
use std::thread;
fn parallel_sum(data: &[u32]) -> u32 {
    let (left, right) = data.split_at(data.len() / 2);
    thread::scope(|s| {
        let h1 = s.spawn(|| left.iter().sum::<u32>());
        let h2 = s.spawn(|| right.iter().sum::<u32>());
        h1.join().unwrap() + h2.join().unwrap()
    })
}
fn main() {
    let nums = [10, 20, 30, 40, 50, 60];
    assert_eq!(parallel_sum(&nums), 210);
}
"#;
        assert!(
            verify_drill_source_invariants("03_scoped_vs_static_lifetime.rs", valid_03).is_ok()
        );
        let bypass_03_arc = r#"
use std::sync::Arc;
fn parallel_sum(data: &[u32]) -> u32 {
    let _a = Arc::new(data.to_vec());
    std::thread::scope(|s| s.spawn(|| 210).join().unwrap())
}
fn main() { assert_eq!(parallel_sum(&[]), 210); }
"#;
        assert!(
            verify_drill_source_invariants("03_scoped_vs_static_lifetime.rs", bypass_03_arc)
                .is_err()
        );

        let valid_04 = r#"
use std::future::Future;
use std::marker::PhantomPinned;
use std::pin::{Pin, pin};
use std::task::{Context, Poll, Waker};
struct PinnedCountdown { remaining: u32, _pin: PhantomPinned }
impl Future for PinnedCountdown {
    type Output = u32;
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        if self.remaining == 0 { Poll::Ready(42) } else { Poll::Pending }
    }
}
fn drive_pinned<F: Future>(fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut pinned = pin!(fut);
    loop {
        if let Poll::Ready(val) = pinned.as_mut().poll(&mut cx) { return val; }
    }
}
fn main() { assert_eq!(drive_pinned(PinnedCountdown { remaining: 0, _pin: PhantomPinned }), 42); }
"#;
        assert!(verify_drill_source_invariants("04_pin_unpin_self_ref.rs", valid_04).is_ok());
        let bypass_04_unsafe = valid_04.replace(
            "let mut pinned = pin!(fut);",
            "let mut pinned = unsafe { Pin::new_unchecked(&mut fut) };",
        );
        assert!(
            verify_drill_source_invariants("04_pin_unpin_self_ref.rs", &bypass_04_unsafe).is_err()
        );

        let valid_05 = r#"
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
async fn record_and_yield(log: Arc<Mutex<Vec<u32>>>, item: u32) -> usize {
    let len = {
        let mut guard = log.lock().unwrap();
        guard.push(item);
        guard.len()
    };
    std::future::ready(()).await;
    len
}
fn assert_send<F: Future + Send>(fut: F) -> F { fut }
fn main() {
    let log = Arc::new(Mutex::new(vec![1, 2]));
    let mut fut = std::pin::pin!(assert_send(record_and_yield(Arc::clone(&log), 3)));
    let mut cx = Context::from_waker(Waker::noop());
    let len = loop { if let Poll::Ready(val) = fut.as_mut().poll(&mut cx) { break val; } };
    assert_eq!(len, 3);
    assert_eq!(*log.lock().unwrap(), vec![1, 2, 3]);
}
"#;
        assert!(verify_drill_source_invariants("05_mutex_guard_across_await.rs", valid_05).is_ok());
        let bypass_05_no_await = valid_05.replace("std::future::ready(()).await;", "");
        assert!(
            verify_drill_source_invariants("05_mutex_guard_across_await.rs", &bypass_05_no_await)
                .is_err()
        );
    }

    #[test]
    fn drills_compile_and_pass() {
        use std::fs;
        use std::path::Path;
        use std::process::Command;

        assert_drill_harness_self_checks();

        let drills_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("drills");
        let expected_drills = [
            "01_rc_not_send.rs",
            "02_refcell_not_sync.rs",
            "03_scoped_vs_static_lifetime.rs",
            "04_pin_unpin_self_ref.rs",
            "05_mutex_guard_across_await.rs",
        ];

        let out_dir = std::env::temp_dir().join(format!(
            "ex_04_drills_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&out_dir).expect("إنشاء مجلد مؤقت لترجمة التدريبات");

        let mut failures = Vec::new();
        for file_name in expected_drills {
            let src_path = drills_dir.join(file_name);
            let raw_src =
                fs::read_to_string(&src_path).expect("قراءة ملف التدريب للتحقق من ثوابته");
            if let Err(msg) = verify_drill_source_invariants(file_name, &raw_src) {
                failures.push(format!("[{file_name}] {msg}"));
                continue;
            }

            let bin_name = file_name.trim_end_matches(".rs");
            let bin_path = out_dir.join(bin_name);

            let compile = Command::new("rustc")
                .args(["--edition", "2024", "-D", "warnings"])
                .arg(&src_path)
                .arg("-o")
                .arg(&bin_path)
                .output()
                .expect("فشل تشغيل rustc لترجمة ملف التدريب");

            if !compile.status.success() {
                let stderr = String::from_utf8_lossy(&compile.stderr);
                failures.push(format!("[{file_name}] فشل الترجمة:\n{stderr}"));
                continue;
            }

            let run = Command::new(&bin_path)
                .output()
                .expect("فشل تشغيل الملف الثنائي للتدريب");
            if !run.status.success() {
                let stderr = String::from_utf8_lossy(&run.stderr);
                failures.push(format!("[{file_name}] فشل التشغيل:\n{stderr}"));
            }
        }

        let _ = fs::remove_dir_all(&out_dir);

        assert!(
            failures.is_empty(),
            "توجد تدريبات غير مُصلَحة في drills/:\n\n{}",
            failures.join("\n---\n")
        );
    }
}

#[cfg(all(loom, test))]
mod loom_tests {
    use super::*;
    use crate::sync::{Arc, UnsafeCell, thread};

    #[test]
    fn loom_bounded_counter_never_exceeds_max() {
        loom::model(|| {
            let counter = Arc::new(BoundedCounter::new(2));
            let c1 = Arc::clone(&counter);
            let c2 = Arc::clone(&counter);

            let t1 = thread::spawn(move || {
                let mut wins = Vec::new();
                while let Some(v) = c1.try_increment() {
                    wins.push(v);
                }
                wins
            });

            let t2 = thread::spawn(move || {
                let mut wins = Vec::new();
                while let Some(v) = c2.try_increment() {
                    wins.push(v);
                }
                wins
            });

            let mut all = t1.join().unwrap();
            all.extend(t2.join().unwrap());
            all.sort_unstable();
            assert_eq!(all, vec![1, 2]);
            assert_eq!(counter.current(), 2);
        });
    }

    #[test]
    fn loom_once_signal_publishes_non_atomic_payload_with_release_acquire() {
        loom::model(|| {
            let signal = Arc::new(OnceSignal::new());
            let prod = Arc::clone(&signal);

            let producer = thread::spawn(move || {
                assert!(prod.publish(0xCAFE_BABE));
                assert!(!prod.publish(0xDEAD_BEEF));
            });

            if let Some(v) = signal.try_read() {
                assert_eq!(v, 0xCAFE_BABE);
            }

            producer.join().unwrap();
            assert_eq!(signal.try_read(), Some(0xCAFE_BABE));
        });
    }

    #[test]
    fn loom_once_signal_allows_single_winner_under_two_producers() {
        loom::model(|| {
            let signal = Arc::new(OnceSignal::new());
            let p1 = Arc::clone(&signal);
            let p2 = Arc::clone(&signal);

            let t1 = thread::spawn(move || p1.publish(11));
            let t2 = thread::spawn(move || p2.publish(22));

            let mid_read = signal.try_read();
            let w1 = t1.join().unwrap();
            let w2 = t2.join().unwrap();

            assert!(w1 ^ w2, "يجب أن ينجح منتج واحد فقط في النشر");
            let expected = if w1 { 11 } else { 22 };
            if let Some(observed) = mid_read {
                assert_eq!(observed, expected);
            }
            assert_eq!(signal.try_read(), Some(expected));
        });
    }

    #[test]
    fn loom_drop_barrier_synchronizes_non_atomic_writes_before_last_owner() {
        loom::model(|| {
            let barrier = Arc::new(DropBarrier::new(2));
            let cell_a = Arc::new(UnsafeCell::new(0usize));
            let cell_b = Arc::new(UnsafeCell::new(0usize));

            let b1 = Arc::clone(&barrier);
            let a1 = Arc::clone(&cell_a);
            let b_cell_1 = Arc::clone(&cell_b);

            let t1 = thread::spawn(move || {
                a1.with_mut(|ptr| {
                    // SAFETY: الخيط t1 وحده يكتب في cell_a قبل استدعاء release_one.
                    unsafe {
                        *ptr = 101;
                    }
                });
                if b1.release_one() {
                    let a_val = a1.with_mut(|ptr| {
                        // SAFETY: t1 هو المالك الأخير بعد Release -> fence(Acquire).
                        unsafe { *ptr }
                    });
                    let b_val = b_cell_1.with_mut(|ptr| {
                        // SAFETY: t1 هو المالك الأخير بعد Release -> fence(Acquire).
                        unsafe { *ptr }
                    });
                    assert_eq!((a_val, b_val), (101, 202));
                    true
                } else {
                    false
                }
            });

            cell_b.with_mut(|ptr| {
                // SAFETY: الخيط الرئيسي وحده يكتب في cell_b قبل استدعاء release_one.
                unsafe {
                    *ptr = 202;
                }
            });
            let main_last = if barrier.release_one() {
                let a_val = cell_a.with_mut(|ptr| {
                    // SAFETY: الخيط الرئيسي هو المالك الأخير بعد Release -> fence(Acquire).
                    unsafe { *ptr }
                });
                let b_val = cell_b.with_mut(|ptr| {
                    // SAFETY: الخيط الرئيسي هو المالك الأخير بعد Release -> fence(Acquire).
                    unsafe { *ptr }
                });
                assert_eq!((a_val, b_val), (101, 202));
                true
            } else {
                false
            };

            let t1_last = t1.join().unwrap();
            assert!(t1_last ^ main_last, "يجب انتخاب مالك أخير واحد بالضبط");
            assert_eq!(barrier.remaining(), 0);
        });
    }
}
