#![deny(unsafe_op_in_unsafe_fn)]

//! مخصّص عدّ التخصيصات المشترك للاختبارات والأمثلة (`dev-dependencies` فقط) عبر مساحة عمل الدورة.
//!
//! تجمع هذه الحزمة المعزولة التنفيذ الوحيد المدقَّق لـ [`std::alloc::GlobalAlloc`] فوق
//! [`std::alloc::System`] في الوحدة الفرعية المعزولة `global_alloc` بصفر تبعيات خارجية، مع طبقة
//! قياس آمنة بالكامل (`#[forbid(unsafe_code)]`) تضم [`CountingAllocator`] و [`AllocStats`]
//! و [`AllocDelta`] و [`measure_allocs`] و [`assert_zero_allocs`] و [`assert_max_allocs`]
//! و [`assert_exact_allocs`] و [`assert_allocs_eq`] بحيث تبقى اختبارات ميزانية التخصيص وأمثلة
//! المستويات خالية تمامًا من كتل `unsafe` المكرَّرة.

mod global_alloc;

#[forbid(unsafe_code)]
mod tracking {
    use std::cell::Cell;
    use std::cmp::Ordering as CmpOrdering;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// عدّادات التخصيص المحلية للخيط المستخدمة في نوافذ القياس (`measure_stats` / `measure_allocs`).
    ///
    /// تعتمد حصريًا على `Cell<usize>` و `Cell<bool>` بلا `Drop` وتُهيّأ عبر `const { ... }`
    /// داخل `thread_local!`، فلا تُجري أي تخصيص على الكومة ولا أي قفل ولا أي تهيئة كسولة.
    struct ThreadScope {
        allocs: Cell<usize>,
        allocs_zeroed: Cell<usize>,
        reallocs: Cell<usize>,
        deallocs: Cell<usize>,
        bytes_allocated: Cell<usize>,
        bytes_deallocated: Cell<usize>,
        active_depth: Cell<usize>,
        active_allocator: Cell<usize>,
        in_hook: Cell<bool>,
    }

    impl ThreadScope {
        const fn new() -> Self {
            Self {
                allocs: Cell::new(0),
                allocs_zeroed: Cell::new(0),
                reallocs: Cell::new(0),
                deallocs: Cell::new(0),
                bytes_allocated: Cell::new(0),
                bytes_deallocated: Cell::new(0),
                active_depth: Cell::new(0),
                active_allocator: Cell::new(0),
                in_hook: Cell::new(false),
            }
        }

        fn reset_counters(&self) {
            self.allocs.set(0);
            self.allocs_zeroed.set(0);
            self.reallocs.set(0);
            self.deallocs.set(0);
            self.bytes_allocated.set(0);
            self.bytes_deallocated.set(0);
        }

        fn snapshot(&self) -> AllocStats {
            AllocStats {
                allocs: self.allocs.get(),
                allocs_zeroed: self.allocs_zeroed.get(),
                reallocs: self.reallocs.get(),
                deallocs: self.deallocs.get(),
                bytes_allocated: self.bytes_allocated.get(),
                bytes_deallocated: self.bytes_deallocated.get(),
            }
        }
    }

    thread_local! {
        static THREAD_SCOPE: ThreadScope = const { ThreadScope::new() };
    }

    /// حارس RAII يفعّل نطاق القياس المحلي للخيط ويستعيد الحالة السابقة حتى عند وقوع `panic!`.
    struct MeasureGuard {
        prev_depth: usize,
        prev_allocator: usize,
        active: bool,
    }

    impl MeasureGuard {
        fn enter(allocator: &CountingAllocator) -> Self {
            let allocator_addr = std::ptr::from_ref(allocator).addr();
            THREAD_SCOPE
                .try_with(|scope| {
                    let prev_depth = scope.active_depth.get();
                    let prev_allocator = scope.active_allocator.get();
                    if prev_depth == 0 {
                        scope.reset_counters();
                    }
                    scope.active_depth.set(prev_depth.saturating_add(1));
                    scope.active_allocator.set(allocator_addr);
                    Self {
                        prev_depth,
                        prev_allocator,
                        active: true,
                    }
                })
                .unwrap_or(Self {
                    prev_depth: 0,
                    prev_allocator: 0,
                    active: false,
                })
        }

        fn snapshot(&self) -> AllocStats {
            if !self.active {
                return AllocStats::default();
            }
            THREAD_SCOPE
                .try_with(ThreadScope::snapshot)
                .unwrap_or_default()
        }
    }

    impl Drop for MeasureGuard {
        fn drop(&mut self) {
            if !self.active {
                return;
            }
            let prev_depth = self.prev_depth;
            let prev_allocator = self.prev_allocator;
            let _ = THREAD_SCOPE.try_with(|scope| {
                scope.active_depth.set(prev_depth);
                scope.active_allocator.set(prev_allocator);
            });
        }
    }

    /// مخصّص ذاكرة يلتف حول [`std::alloc::System`] ويُسجّل عدد العمليات والبايتات بعدّادات ذرّية خالية من الأقفال.
    ///
    /// - تُرجع [`Self::snapshot`] المجاميع **العامة على مستوى العملية** عبر جميع الخيوط.
    /// - تقيس [`Self::measure_stats`] و [`Self::measure_allocs`] و [`Self::assert_zero_allocs`]
    ///   التخصيصات المنفَّذة **على الخيط المستدعي فقط**، لعزل القياسات عن ضجيج الخيوط المتزامنة
    ///   (مثل خيط `libtest` الرئيسي أو خيوط العمل الخلفية).
    pub struct CountingAllocator {
        allocs: AtomicUsize,
        allocs_zeroed: AtomicUsize,
        reallocs: AtomicUsize,
        deallocs: AtomicUsize,
        bytes_allocated: AtomicUsize,
        bytes_deallocated: AtomicUsize,
    }

    impl CountingAllocator {
        /// ينشئ مخصّصًا بعدّادات صفرية قابلًا للاستخدام كـ `#[global_allocator]` ثابت.
        pub const fn new() -> Self {
            Self {
                allocs: AtomicUsize::new(0),
                allocs_zeroed: AtomicUsize::new(0),
                reallocs: AtomicUsize::new(0),
                deallocs: AtomicUsize::new(0),
                bytes_allocated: AtomicUsize::new(0),
                bytes_deallocated: AtomicUsize::new(0),
            }
        }

        /// يلتقط لقطة فورية للمجاميع **العامة على مستوى العملية** (عبر جميع الخيوط) لعدّادات
        /// التخصيص والتحرير والبايتات.
        ///
        /// للقياس المعزول على الخيط المستدعي فقط دون تأثّر بالخيوط المتزامنة، استخدم
        /// [`Self::measure_stats`] أو [`Self::measure_allocs`] أو [`Self::assert_zero_allocs`].
        pub fn snapshot(&self) -> AllocStats {
            AllocStats {
                allocs: self.allocs.load(Ordering::SeqCst),
                allocs_zeroed: self.allocs_zeroed.load(Ordering::SeqCst),
                reallocs: self.reallocs.load(Ordering::SeqCst),
                deallocs: self.deallocs.load(Ordering::SeqCst),
                bytes_allocated: self.bytes_allocated.load(Ordering::SeqCst),
                bytes_deallocated: self.bytes_deallocated.load(Ordering::SeqCst),
            }
        }

        /// ينفّذ الدالة `f` ويُرجع نتيجتها مع فرق الإحصاءات الكاملة ([`AllocStats`]) للتخصيصات
        /// التي نُفِّذت **على الخيط المستدعي فقط** خلال النطاق.
        ///
        /// يدعم الاستدعاء المتداخل والمتتابع ويستعيد حالة الخيط تلقائيًا عبر RAII حتى عند وقوع `panic!`.
        pub fn measure_stats<T>(&self, f: impl FnOnce() -> T) -> (T, AllocStats) {
            let guard = MeasureGuard::enter(self);
            let before = guard.snapshot();
            let result = f();
            let after = guard.snapshot();
            drop(guard);
            (result, after.delta_since(before))
        }

        /// ينفّذ الدالة `f` ويُرجع نتيجتها مع فرق التخصيصات وإعادات التخصيص ([`AllocDelta`])
        /// المنفَّذة **على الخيط المستدعي فقط** خلال النطاق.
        pub fn measure_allocs<T>(&self, f: impl FnOnce() -> T) -> (T, AllocDelta) {
            let (result, stats) = self.measure_stats(f);
            (result, stats.to_delta())
        }

        /// يتحقق من أن الدالة `f` لا تُجري أي تخصيص أو إعادة تخصيص على الكومة **على الخيط المستدعي**،
        /// وإلا يُطلق panic واضحًا يبيّن العدد والبايتات المقيسة.
        pub fn assert_zero_allocs<T>(&self, label: &str, f: impl FnOnce() -> T) -> T {
            let (result, stats) = self.measure_stats(f);
            let delta = stats.to_delta();
            assert_eq!(
                delta,
                AllocDelta::ZERO,
                "{label} must perform zero heap allocations: measured={delta:?} (bytes_allocated={})",
                stats.bytes_allocated
            );
            result
        }

        /// يتحقق من أن التخصيصات وإعادات التخصيص **على الخيط المستدعي** لا تتجاوز الحد الأقصى `max`،
        /// وإلا يُطلق panic واضحًا يبيّن القياس والبايتات والحد المسموح.
        pub fn assert_max_allocs<T>(
            &self,
            label: &str,
            max: AllocDelta,
            f: impl FnOnce() -> T,
        ) -> T {
            let (result, stats) = self.measure_stats(f);
            let delta = stats.to_delta();
            assert!(
                delta.allocs <= max.allocs && delta.reallocs <= max.reallocs,
                "{label} exceeded allocation budget: measured={delta:?} (bytes_allocated={}), max={max:?}",
                stats.bytes_allocated
            );
            result
        }

        /// يتحقق من أن التخصيصات وإعادات التخصيص **على الخيط المستدعي** تطابق القيمة `expected` تمامًا،
        /// وإلا يُطلق panic واضحًا يبيّن القياس والبايتات والقيمة المتوقعة.
        pub fn assert_exact_allocs<T>(
            &self,
            label: &str,
            expected: AllocDelta,
            f: impl FnOnce() -> T,
        ) -> T {
            let (result, stats) = self.measure_stats(f);
            let delta = stats.to_delta();
            assert_eq!(
                delta, expected,
                "{label} allocation count mismatch: measured={delta:?} (bytes_allocated={}), expected={expected:?}",
                stats.bytes_allocated
            );
            result
        }

        /// يتحقق من تطابق عدد التخصيصات وإعادات التخصيص بين `lhs` و `rhs` **على الخيط المستدعي**،
        /// ويُرجع نتيجتي الدالتين `(T, U)`، وإلا يُطلق panic يبيّن قياس كل طرف وبايتاته.
        pub fn assert_allocs_eq<T, U>(
            &self,
            label: &str,
            lhs: impl FnOnce() -> T,
            rhs: impl FnOnce() -> U,
        ) -> (T, U) {
            let (lhs_res, lhs_stats) = self.measure_stats(lhs);
            let (rhs_res, rhs_stats) = self.measure_stats(rhs);
            let lhs_delta = lhs_stats.to_delta();
            let rhs_delta = rhs_stats.to_delta();
            assert_eq!(
                lhs_delta, rhs_delta,
                "{label} allocation parity mismatch: lhs={lhs_delta:?} (bytes_allocated={}), rhs={rhs_delta:?} (bytes_allocated={})",
                lhs_stats.bytes_allocated, rhs_stats.bytes_allocated
            );
            (lhs_res, rhs_res)
        }

        pub(crate) fn on_alloc(&self, size: usize, zeroed: bool) {
            self.allocs.fetch_add(1, Ordering::SeqCst);
            if zeroed {
                self.allocs_zeroed.fetch_add(1, Ordering::SeqCst);
            }
            self.bytes_allocated.fetch_add(size, Ordering::SeqCst);
            self.record_thread_alloc(size, zeroed);
        }

        pub(crate) fn on_realloc(&self, old_size: usize, new_size: usize) {
            self.reallocs.fetch_add(1, Ordering::SeqCst);
            match new_size.cmp(&old_size) {
                CmpOrdering::Greater => {
                    self.bytes_allocated
                        .fetch_add(new_size - old_size, Ordering::SeqCst);
                }
                CmpOrdering::Less => {
                    self.bytes_deallocated
                        .fetch_add(old_size - new_size, Ordering::SeqCst);
                }
                CmpOrdering::Equal => {}
            }
            self.record_thread_realloc(old_size, new_size);
        }

        pub(crate) fn on_dealloc(&self, size: usize) {
            self.deallocs.fetch_add(1, Ordering::SeqCst);
            self.bytes_deallocated.fetch_add(size, Ordering::SeqCst);
            self.record_thread_dealloc(size);
        }

        fn record_thread_alloc(&self, size: usize, zeroed: bool) {
            let self_addr = std::ptr::from_ref(self).addr();
            let _ = THREAD_SCOPE.try_with(|scope| {
                if scope.active_depth.get() == 0
                    || scope.active_allocator.get() != self_addr
                    || scope.in_hook.get()
                {
                    return;
                }
                scope.in_hook.set(true);
                scope.allocs.set(scope.allocs.get().wrapping_add(1));
                if zeroed {
                    scope
                        .allocs_zeroed
                        .set(scope.allocs_zeroed.get().wrapping_add(1));
                }
                scope
                    .bytes_allocated
                    .set(scope.bytes_allocated.get().wrapping_add(size));
                scope.in_hook.set(false);
            });
        }

        fn record_thread_realloc(&self, old_size: usize, new_size: usize) {
            let self_addr = std::ptr::from_ref(self).addr();
            let _ = THREAD_SCOPE.try_with(|scope| {
                if scope.active_depth.get() == 0
                    || scope.active_allocator.get() != self_addr
                    || scope.in_hook.get()
                {
                    return;
                }
                scope.in_hook.set(true);
                scope.reallocs.set(scope.reallocs.get().wrapping_add(1));
                match new_size.cmp(&old_size) {
                    CmpOrdering::Greater => {
                        scope.bytes_allocated.set(
                            scope
                                .bytes_allocated
                                .get()
                                .wrapping_add(new_size - old_size),
                        );
                    }
                    CmpOrdering::Less => {
                        scope.bytes_deallocated.set(
                            scope
                                .bytes_deallocated
                                .get()
                                .wrapping_add(old_size - new_size),
                        );
                    }
                    CmpOrdering::Equal => {}
                }
                scope.in_hook.set(false);
            });
        }

        fn record_thread_dealloc(&self, size: usize) {
            let self_addr = std::ptr::from_ref(self).addr();
            let _ = THREAD_SCOPE.try_with(|scope| {
                if scope.active_depth.get() == 0
                    || scope.active_allocator.get() != self_addr
                    || scope.in_hook.get()
                {
                    return;
                }
                scope.in_hook.set(true);
                scope.deallocs.set(scope.deallocs.get().wrapping_add(1));
                scope
                    .bytes_deallocated
                    .set(scope.bytes_deallocated.get().wrapping_add(size));
                scope.in_hook.set(false);
            });
        }
    }

    impl Default for CountingAllocator {
        fn default() -> Self {
            Self::new()
        }
    }

    /// لقطة كاملة لإحصاءات التخصيص والتحرير وحجم البايتات التي سجلها [`CountingAllocator`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct AllocStats {
        pub allocs: usize,
        pub allocs_zeroed: usize,
        pub reallocs: usize,
        pub deallocs: usize,
        pub bytes_allocated: usize,
        pub bytes_deallocated: usize,
    }

    impl AllocStats {
        /// يحسب الفرق بين اللقطة الحالية ولقطة سابقة (`self - before`).
        pub const fn delta_since(self, before: Self) -> Self {
            Self {
                allocs: self.allocs.saturating_sub(before.allocs),
                allocs_zeroed: self.allocs_zeroed.saturating_sub(before.allocs_zeroed),
                reallocs: self.reallocs.saturating_sub(before.reallocs),
                deallocs: self.deallocs.saturating_sub(before.deallocs),
                bytes_allocated: self.bytes_allocated.saturating_sub(before.bytes_allocated),
                bytes_deallocated: self
                    .bytes_deallocated
                    .saturating_sub(before.bytes_deallocated),
            }
        }

        /// يستخلص ملخّص التخصيصات وإعادات التخصيص ([`AllocDelta`]) لاختبارات الميزانية.
        pub const fn to_delta(&self) -> AllocDelta {
            AllocDelta {
                allocs: self.allocs,
                reallocs: self.reallocs,
            }
        }
    }

    /// فرق التخصيصات وإعادات التخصيص المقيسة عبر نطاق تنفيذ واحد.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct AllocDelta {
        pub allocs: usize,
        pub reallocs: usize,
    }

    impl AllocDelta {
        /// قيمة الميزانية الصفرية (صفر تخصيصات وصفر إعادات تخصيص).
        pub const ZERO: Self = Self {
            allocs: 0,
            reallocs: 0,
        };

        /// ينشئ قيمة [`AllocDelta`] محدَّدة لعدد التخصيصات وإعادات التخصيص.
        pub const fn new(allocs: usize, reallocs: usize) -> Self {
            Self { allocs, reallocs }
        }

        /// يُعيد `true` إذا لم يحدث أي تخصيص أو إعادة تخصيص خلال النطاق.
        pub const fn is_zero(self) -> bool {
            self.allocs == 0 && self.reallocs == 0
        }
    }

    /// دالة مساعدة حرة لقياس [`AllocDelta`] **على الخيط المستدعي فقط** باستخدام مخصّص
    /// [`CountingAllocator`] مُمرَّر.
    pub fn measure_allocs<T>(
        allocator: &CountingAllocator,
        f: impl FnOnce() -> T,
    ) -> (T, AllocDelta) {
        allocator.measure_allocs(f)
    }

    /// دالة مساعدة حرة لقياس [`AllocStats`] الكاملة **على الخيط المستدعي فقط** باستخدام مخصّص
    /// [`CountingAllocator`] مُمرَّر.
    pub fn measure_stats<T>(
        allocator: &CountingAllocator,
        f: impl FnOnce() -> T,
    ) -> (T, AllocStats) {
        allocator.measure_stats(f)
    }

    /// دالة مساعدة حرة لتأكيد انعدام التخصيص على الكومة **على الخيط المستدعي** باستخدام مخصّص
    /// [`CountingAllocator`] مُمرَّر.
    pub fn assert_zero_allocs<T>(
        allocator: &CountingAllocator,
        label: &str,
        f: impl FnOnce() -> T,
    ) -> T {
        allocator.assert_zero_allocs(label, f)
    }

    /// دالة مساعدة حرة لتأكيد عدم تجاوز التخصيصات وإعادات التخصيص للحد الأقصى `max`
    /// **على الخيط المستدعي** باستخدام مخصّص [`CountingAllocator`] مُمرَّر.
    pub fn assert_max_allocs<T>(
        allocator: &CountingAllocator,
        label: &str,
        max: AllocDelta,
        f: impl FnOnce() -> T,
    ) -> T {
        allocator.assert_max_allocs(label, max, f)
    }

    /// دالة مساعدة حرة لتأكيد تطابق التخصيصات وإعادات التخصيص مع القيمة `expected` تمامًا
    /// **على الخيط المستدعي** باستخدام مخصّص [`CountingAllocator`] مُمرَّر.
    pub fn assert_exact_allocs<T>(
        allocator: &CountingAllocator,
        label: &str,
        expected: AllocDelta,
        f: impl FnOnce() -> T,
    ) -> T {
        allocator.assert_exact_allocs(label, expected, f)
    }

    /// دالة مساعدة حرة لتأكيد تطابق التخصيصات وإعادات التخصيص بين دالتين `lhs` و `rhs`
    /// **على الخيط المستدعي** باستخدام مخصّص [`CountingAllocator`] مُمرَّر.
    pub fn assert_allocs_eq<T, U>(
        allocator: &CountingAllocator,
        label: &str,
        lhs: impl FnOnce() -> T,
        rhs: impl FnOnce() -> U,
    ) -> (T, U) {
        allocator.assert_allocs_eq(label, lhs, rhs)
    }
}

pub use tracking::{
    AllocDelta, AllocStats, CountingAllocator, assert_allocs_eq, assert_exact_allocs,
    assert_max_allocs, assert_zero_allocs, measure_allocs, measure_stats,
};

/// ماكرو تصريحي يُعلن عن مخصّص عام (`#[global_allocator]`) من نوع [`CountingAllocator`]
/// لوحدات الاختبار التي تحتوي على عدّة دوال اختبار ولا تستخدم قالب `allocation_budget_suite!`.
#[macro_export]
macro_rules! declare_counting_allocator {
    () => {
        $crate::declare_counting_allocator!(static ALLOC);
    };
    ($vis:vis static $name:ident) => {
        #[global_allocator]
        $vis static $name: $crate::CountingAllocator = $crate::CountingAllocator::new();
    };
}

/// ماكرو تصريحي يُعلن عن `#[global_allocator] pub(crate) static ALLOC: CountingAllocator`
/// ويربط الوحدات الفرعية اختياريًا ويولّد اختبارًا تسلسليًا وحيدًا حتميًا (`#[test]`) لميزانيات التخصيص
/// دون تكرار شيفرة الإعداد عبر ملفات `allocation_budgets*.rs`.
#[macro_export]
macro_rules! allocation_budget_suite {
    (
        $(modules {
            $($(#[$mod_meta:meta])* mod $mod_name:ident;)*
        })?
        $(#[$test_meta:meta])*
        runner $runner_name:ident {
            $($check:path),* $(,)?
        }
    ) => {
        $crate::declare_counting_allocator!(pub(crate) static ALLOC);

        $($(
            $(#[$mod_meta])*
            mod $mod_name;
        )*)?

        $(#[$test_meta])*
        #[test]
        fn $runner_name() {
            $($check();)*
        }
    };
    (
        $(modules {
            $($(#[$mod_meta:meta])* mod $mod_name:ident;)*
        })?
        $(#[$test_meta:meta])*
        test $test_name:ident $(-> $ret:ty)? $body:block
    ) => {
        $crate::declare_counting_allocator!(pub(crate) static ALLOC);

        $($(
            $(#[$mod_meta])*
            mod $mod_name;
        )*)?

        $(#[$test_meta])*
        #[test]
        fn $test_name() $(-> $ret)? $body
    };
    (
        $(modules {
            $($(#[$mod_meta:meta])* mod $mod_name:ident;)*
        })?
        harness_main $body:block
    ) => {
        $crate::declare_counting_allocator!(pub(crate) static ALLOC);

        $($(
            $(#[$mod_meta])*
            mod $mod_name;
        )*)?

        fn main() $body
    };
}
