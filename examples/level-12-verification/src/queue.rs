//! طابور حلقي محدود السعة (`RingQueue<T, N>`) بترتيب FIFO صارم وضغط عكسي صريح دون أي `panic!`.
//!
//! الثوابت الرياضية المحروسة بعد كل عملية:
//! - `self.len <= N` دائمًا.
//! - عند `N == 0`: `self.head == 0 && self.tail == 0 && self.len == 0`، ويرفض `try_push` دائمًا دون قسمة على صفر.
//! - عند `N > 0`: `self.head < N && self.tail < N` والعلاقة الدائرية بين `head` و `tail` و `len` محفوظة دائمًا.

/// طابور حلقي ثابت السعة يدعم أي نوع مملوك `T` (بما في ذلك `Frame`) دون الحاجة إلى `Copy` أو `Default`.
#[derive(Debug)]
pub struct RingQueue<T, const N: usize> {
    buf: [Option<T>; N],
    head: usize,
    tail: usize,
    len: usize,
}

impl<T, const N: usize> Default for RingQueue<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const N: usize> RingQueue<T, N> {
    /// إنشاء طابور حلقي فارغ بسعة ثابتة `N`.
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

    /// معاينة أقدم عنصر في مقدمة الطابور دون إخراجه.
    pub fn peek(&self) -> Option<&T> {
        if self.len == 0 {
            return None;
        }
        self.buf.get(self.head).and_then(Option::as_ref)
    }

    /// إدراج عنصر في ذيل الطابور؛ يعيد `Err(item)` كضغط عكسي صريح عند الامتلاء دون `panic!`.
    pub fn try_push(&mut self, item: T) -> Result<(), T> {
        if self.len == N {
            return Err(item);
        }
        if let Some(slot) = self.buf.get_mut(self.tail) {
            *slot = Some(item);
            self.tail = Self::advance(self.tail);
            self.len += 1;
            Ok(())
        } else {
            Err(item)
        }
    }

    /// إدراج عنصر يُبنى كسولًا عند توفر سعة فقط؛ يعيد `Err(make)` دون استدعاء `make`
    /// عند الامتلاء أو عند `N == 0`، لتفادي أي تخصيص مهدر على المسار المرفوض.
    pub fn try_push_with<F>(&mut self, make: F) -> Result<(), F>
    where
        F: FnOnce() -> T,
    {
        if self.len == N {
            return Err(make);
        }
        if let Some(slot) = self.buf.get_mut(self.tail) {
            *slot = Some(make());
            self.tail = Self::advance(self.tail);
            self.len += 1;
            Ok(())
        } else {
            Err(make)
        }
    }

    /// إخراج أقدم عنصر من مقدمة الطابور بترتيب FIFO؛ يعيد `None` إذا كان فارغًا.
    pub fn try_pop(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        let item = self.buf.get_mut(self.head).and_then(Option::take)?;
        self.head = Self::advance(self.head);
        self.len -= 1;
        Some(item)
    }

    /// تفريغ جميع العناصر المتبقية بترتيب FIFO (مفيد عند الإغلاق المنظّم).
    pub fn drain_all(&mut self) -> Vec<T> {
        let mut out = Vec::with_capacity(self.len);
        while let Some(item) = self.try_pop() {
            out.push(item);
        }
        out
    }

    /// فحص صريح لثوابت الطابور الرياضية — مناسب للاختبارات والـ Fuzzing و **Kani**.
    pub const fn check_invariants(&self) -> bool {
        if N == 0 {
            return self.len == 0 && self.head == 0 && self.tail == 0;
        }
        if self.len > N || self.head >= N || self.tail >= N {
            return false;
        }
        let dist_to_end = N - self.head;
        let expected_tail = if self.len < dist_to_end {
            self.head + self.len
        } else {
            self.len - dist_to_end
        };
        self.tail == expected_tail
    }

    #[inline]
    const fn advance(idx: usize) -> usize {
        let next = idx + 1;
        if next == N { 0 } else { next }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::collections::VecDeque;

    #[test]
    fn zero_and_one_capacity_boundaries() {
        let mut zero = RingQueue::<u8, 0>::default();
        assert!(zero.check_invariants());
        assert!(zero.is_empty());
        assert!(zero.is_full());
        assert_eq!(zero.peek(), None);
        assert_eq!(zero.try_push(42), Err(42));
        assert_eq!(zero.try_pop(), None);
        assert!(zero.check_invariants());

        let mut one = RingQueue::<String, 1>::new();
        assert_eq!(one.try_push(String::from("a")), Ok(()));
        assert_eq!(one.peek().map(String::as_str), Some("a"));
        assert_eq!(one.try_push(String::from("b")), Err(String::from("b")));
        assert_eq!(one.try_pop().as_deref(), Some("a"));
        assert_eq!(one.try_pop(), None);
        assert!(one.check_invariants());
    }

    #[test]
    fn wrap_around_fifo_and_drain() {
        let mut q = RingQueue::<u32, 4>::new();
        for i in 0..4 {
            assert_eq!(q.try_push(i), Ok(()));
            assert!(q.check_invariants());
        }
        assert_eq!(q.try_push(99), Err(99));

        for step in 0..128u32 {
            assert_eq!(q.peek(), Some(&step));
            assert_eq!(q.try_pop(), Some(step));
            assert_eq!(q.try_push(step + 4), Ok(()));
            assert!(q.check_invariants());
        }

        assert_eq!(q.drain_all(), vec![128, 129, 130, 131]);
        assert!(q.is_empty());
        assert!(q.check_invariants());
    }

    #[test]
    fn try_push_with_skips_builder_when_full_or_zero_capacity() {
        let mut zero = RingQueue::<String, 0>::new();
        let mut calls = 0usize;
        let err = zero.try_push_with(|| {
            calls += 1;
            String::from("never")
        });
        assert!(err.is_err());
        assert_eq!(calls, 0);
        assert!(zero.check_invariants());

        let mut q = RingQueue::<u32, 3>::new();
        for expected in 0..3u32 {
            let res = q.try_push_with(|| {
                calls += 1;
                expected
            });
            assert!(res.is_ok());
            assert!(q.check_invariants());
        }
        assert_eq!(calls, 3);

        // عند الامتلاء لا يُستدعى المُغلق نهائيًا ويُعاد داخل Err
        let rejected = q.try_push_with(|| {
            calls += 1;
            999
        });
        assert!(rejected.is_err());
        assert_eq!(calls, 3);
        assert!(q.check_invariants());

        // بعد إخراج عنصر والالتفاف ينجح الإدراج الكسول بترتيب FIFO
        assert_eq!(q.try_pop(), Some(0));
        let wrapped = q.try_push_with(|| {
            calls += 1;
            3
        });
        assert!(wrapped.is_ok());
        assert_eq!(calls, 4);
        assert_eq!(q.drain_all(), vec![1, 2, 3]);
        assert!(q.check_invariants());
    }

    #[derive(Debug, Clone)]
    enum QueueOp {
        Push(u16),
        PushLazy(u16),
        Pop,
        Peek,
    }

    fn queue_op_strategy() -> impl Strategy<Value = QueueOp> {
        prop_oneof![
            any::<u16>().prop_map(QueueOp::Push),
            any::<u16>().prop_map(QueueOp::PushLazy),
            Just(QueueOp::Pop),
            Just(QueueOp::Peek),
        ]
    }

    proptest! {
        #[test]
        fn prop_ring_queue_matches_vecdeque_oracle(ops in prop::collection::vec(queue_op_strategy(), 0..150)) {
            const CAP: usize = 6;
            let mut q = RingQueue::<u16, CAP>::new();
            let mut oracle = VecDeque::with_capacity(CAP);

            for op in ops {
                match op {
                    QueueOp::Push(v) => {
                        let res = q.try_push(v);
                        if oracle.len() < CAP {
                            oracle.push_back(v);
                            prop_assert_eq!(res, Ok(()));
                        } else {
                            prop_assert_eq!(res, Err(v));
                        }
                    }
                    QueueOp::PushLazy(v) => {
                        let mut invoked = false;
                        let res = q.try_push_with(|| {
                            invoked = true;
                            v
                        });
                        if oracle.len() < CAP {
                            oracle.push_back(v);
                            prop_assert!(res.is_ok());
                            prop_assert!(invoked);
                        } else {
                            prop_assert!(res.is_err());
                            prop_assert!(!invoked);
                        }
                    }
                    QueueOp::Pop => {
                        prop_assert_eq!(q.try_pop(), oracle.pop_front());
                    }
                    QueueOp::Peek => {
                        prop_assert_eq!(q.peek(), oracle.front());
                    }
                }
                prop_assert!(q.check_invariants());
                prop_assert_eq!(q.len(), oracle.len());
                prop_assert!(q.len() <= CAP);
                prop_assert_eq!(q.is_empty(), oracle.is_empty());
                prop_assert_eq!(q.is_full(), oracle.len() == CAP);
            }
        }
    }
}

#[cfg(kani)]
mod verification {
    use super::*;

    /// عملية رمزية على `RingQueue` تُولَّد عبر `kani::Arbitrary`.
    #[derive(Clone, Copy)]
    enum SymbolicQueueOp {
        Push(u16),
        Pop,
        Peek,
    }

    impl kani::Arbitrary for SymbolicQueueOp {
        fn any() -> Self {
            let tag: u8 = kani::any();
            kani::assume(tag < 3);
            match tag {
                0 => Self::Push(kani::any()),
                1 => Self::Pop,
                _ => Self::Peek,
            }
        }
    }

    /// برهان صوري: `RingQueue<u16, 3>` يحافظ على الثوابت وترتيب FIFO عبر أي تسلسل رمزي محدود.
    #[kani::proof]
    #[kani::unwind(8)]
    fn prove_ring_queue_invariants_and_fifo() {
        const CAP: usize = 3;
        const STEPS: usize = 6;

        let mut q = RingQueue::<u16, CAP>::new();
        let mut oracle = [0u16; CAP];
        let mut oracle_len: usize = 0;
        let mut head_wrapped = false;
        let mut tail_wrapped = false;

        assert!(q.check_invariants());

        for _ in 0..STEPS {
            let op: SymbolicQueueOp = kani::any();
            match op {
                SymbolicQueueOp::Push(v) => {
                    let prev_tail = q.tail;
                    let res = q.try_push(v);
                    if oracle_len < CAP {
                        oracle[oracle_len] = v;
                        oracle_len += 1;
                        assert_eq!(res, Ok(()));
                        if prev_tail == CAP - 1 && q.tail == 0 {
                            tail_wrapped = true;
                        }
                    } else {
                        assert_eq!(res, Err(v));
                    }
                }
                SymbolicQueueOp::Pop => {
                    let prev_head = q.head;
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
                    let popped = q.try_pop();
                    assert_eq!(popped, expected);
                    if popped.is_some() && prev_head == CAP - 1 && q.head == 0 {
                        head_wrapped = true;
                    }
                }
                SymbolicQueueOp::Peek => {
                    let expected = if oracle_len == 0 {
                        None
                    } else {
                        Some(oracle[0])
                    };
                    assert_eq!(q.peek().copied(), expected);
                }
            }

            assert!(q.check_invariants());
            assert_eq!(q.len(), oracle_len);
            assert!(q.len() <= CAP);
            assert_eq!(q.is_empty(), oracle_len == 0);
            assert_eq!(q.is_full(), oracle_len == CAP);
        }

        kani::cover!(head_wrapped, "RingQueue head wrap-around is reachable");
        kani::cover!(tail_wrapped, "RingQueue tail wrap-around is reachable");
    }

    /// برهان صوري: السعة الصفرية `N == 0` لا تسبّب قسمة على صفر أو panic أبدًا،
    /// ولا تستدعي مُغلق `try_push_with`.
    #[kani::proof]
    fn prove_ring_queue_zero_capacity_safe() {
        let mut q = RingQueue::<u8, 0>::new();
        let x: u8 = kani::any();
        let mut called = false;
        assert!(q.check_invariants());
        assert_eq!(q.try_push(x), Err(x));
        assert!(
            q.try_push_with(|| {
                called = true;
                x
            })
            .is_err()
        );
        assert!(!called);
        assert_eq!(q.try_pop(), None);
        assert_eq!(q.peek(), None);
        assert!(q.check_invariants());
    }

    /// برهان صوري: `try_push_with` لا يستدعي المُغلق عند الامتلاء ويحفظ الثوابت وترتيب FIFO عبر الالتفاف.
    #[kani::proof]
    #[kani::unwind(8)]
    fn prove_ring_queue_try_push_with_lazy_and_wraparound() {
        const CAP: usize = 3;
        const STEPS: usize = 6;

        let mut q = RingQueue::<u16, CAP>::new();
        let mut oracle = [0u16; CAP];
        let mut oracle_len: usize = 0;
        let mut skipped_when_full = false;
        let mut tail_wrapped = false;

        for _ in 0..STEPS {
            let push_op: bool = kani::any();
            if push_op {
                let v: u16 = kani::any();
                let prev_tail = q.tail;
                let mut called = false;
                let res = q.try_push_with(|| {
                    called = true;
                    v
                });
                if oracle_len < CAP {
                    oracle[oracle_len] = v;
                    oracle_len += 1;
                    assert!(res.is_ok());
                    assert!(called);
                    if prev_tail == CAP - 1 && q.tail == 0 {
                        tail_wrapped = true;
                    }
                } else {
                    assert!(res.is_err());
                    assert!(!called);
                    skipped_when_full = true;
                }
            } else {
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
                assert_eq!(q.try_pop(), expected);
            }

            assert!(q.check_invariants());
            assert_eq!(q.len(), oracle_len);
        }

        kani::cover!(
            skipped_when_full,
            "try_push_with skips builder closure when queue is full"
        );
        kani::cover!(tail_wrapped, "try_push_with reaches tail wrap-around");
    }
}
