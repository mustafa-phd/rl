//! مواصفة وبرهان استنتاجي مستقل بأداة **Verus** (فوق محرك Z3) لطابور حلقي محدود السعة
//! مع عدّاد تسلسلي رتيب وإذن كتابة خطّي (`Tracked<WritePermit>`).
//!
//! يُشغَّل هذا الملف مباشرةً عبر مدقّق `verus` (خارج `cargo test` القياسي حتى لا يعتمد
//! بناء مساحة عمل Rust على تثبيت Verus):
//!
//! ```bash
//! verus examples/level-12-verification/formal/verus_ring_buffer.rs
//! ```
//!
//! أو عبر سكربت التحقق الموحّد:
//!
//! ```bash
//! ./examples/level-12-verification/verify_formal.sh
//! ```

use vstd::prelude::*;

pub mod ring_buffer {
    use vstd::prelude::*;
    use vstd::resource::Loc;
    use vstd::resource::ghost_var::{GhostVar, GhostVarAuth};

    verus! {

/// إذن كتابة شبح خطّي غير قابل للتزوير (`Tracked` Ghost Capability):
/// صفري الحجم وقت التشغيل ويُمحى قبل توليد كود الآلة، ويحتفظ برمز `GhostVar<()>` خاص
/// مقترن بسلطة `GhostVarAuth<()>` وحيدة تُخصَّص داخليًا في `BoundedRingBuffer::new`؛
/// وبذلك تمنع خصوصية الوحدة مع خطّية `Tracked` تزوير الإذن أو نسخه أو إصدار بديل مطابق له.
pub tracked struct WritePermit {
    token: GhostVar<()>,
}

impl WritePermit {
    /// المعرف الفريد المغلق لإذن الكتابة (`closed spec fn`): يتيح فحص المطابقة في العقود
    /// دون كشف حقل `GhostVar<()>` الخاص أو السماح ببناء `WritePermit` خارج الوحدة.
    pub closed spec fn id(&self) -> Loc {
        self.token.id()
    }
}

/// طابور حلقي محدود السعة بترتيب FIFO وتسلسل رتيب خالٍ من الفيضان.
///
/// الثوابت البنيوية (`well_formed`):
/// - `self.cap > 0`
/// - `self.buf@.len() == self.cap`
/// - `self.head < self.cap`
/// - `self.len <= self.cap`
/// - `self.model@.len() == self.len`
/// - كل عنصر منطقي `model@[i]` يطابق الخانة الدائرية `buf@[(head + i) % cap]`.
pub struct BoundedRingBuffer {
    buf: Vec<u64>,
    cap: usize,
    head: usize,
    len: usize,
    next_seq: u64,
    /// النموذج الرياضي النقي (Ghost): يُمحى بالكامل قبل توليد كود الآلة (0 بايت).
    model: Ghost<Seq<u64>>,
    /// سلطة الهوية الفريدة (`GhostVarAuth<()>`) المقترنة بإذن الكتابة الخطّي `Tracked<WritePermit>`.
    auth: Tracked<GhostVarAuth<()>>,
}

impl BoundedRingBuffer {
    /// دالة مواصفات نقية (`spec fn`): حساب الفهرس الدائري على الأعداد الصحيحة الرياضية `int`.
    pub closed spec fn slot_index(&self, offset: int) -> int {
        (self.head as int + offset) % (self.cap as int)
    }

    /// الثابت التمثيلي الكامل (`Representation Invariant`) للبنية.
    pub closed spec fn well_formed(&self) -> bool {
        &&& self.cap > 0
        &&& self.buf@.len() == self.cap as int
        &&& self.head < self.cap
        &&& self.len <= self.cap
        &&& self.model@.len() == self.len as int
        &&& forall|i: int|
            0 <= i < self.len as int ==>
                #[trigger] self.model@[i] == self.buf@[self.slot_index(i)]
    }

    /// الرؤية الرياضية للطابور (`View`): المتتالية المنطقية للعناصر بترتيب FIFO.
    pub closed spec fn view(&self) -> Seq<u64> {
        self.model@
    }

    /// السعة المنطقية الثابتة.
    pub closed spec fn cap_spec(&self) -> nat {
        self.cap as nat
    }

    /// المعرف الفريد المنطقي للطابور المرتبط بسلطة `GhostVarAuth<()>`.
    pub closed spec fn id_spec(&self) -> Loc {
        self.auth@.id()
    }

    /// رقم التسلسل التالي المنطقي.
    pub closed spec fn next_seq_spec(&self) -> nat {
        self.next_seq as nat
    }

    /// لمّة برهان (`proof fn`): تثبت أن الفهرس الدائري يقع دائمًا ضمن `[0, cap)`.
    proof fn lemma_slot_in_bounds(&self, offset: int)
        requires
            self.cap > 0,
            0 <= offset < self.cap as int,
            0 <= self.head < self.cap,
        ensures
            0 <= self.slot_index(offset) < self.cap as int,
    {
        // Z3 يثبت حدود باقي القسمة تلقائيًا عند توفر cap > 0 و head + offset >= 0.
        assert(self.head as int + offset >= 0);
    }

    /// لمّة برهان (`proof fn`): عند وجود عنصر في الفهرس `0 <= i < len < cap` فإن
    /// خانته الدائرية لا تتطابق أبدًا مع خانة الذيل `slot_index(len)`.
    proof fn lemma_tail_distinct_from_live_slots(&self, i: int)
        requires
            self.well_formed(),
            self.len < self.cap,
            0 <= i < self.len as int,
        ensures
            self.slot_index(i) != self.slot_index(self.len as int),
    {
        let h = self.head as int;
        let c = self.cap as int;
        let l = self.len as int;
        assert(0 <= i < l < c);
        // الفرق بين (h + l) و (h + i) هو (l - i) ويحقق 0 < l - i < c،
        // لذا يستحيل تطابق باقيهما عند القسمة على c.
        assert(0 < l - i < c);
        if h + i < c && h + l < c {
            assert((h + i) % c == h + i) by (nonlinear_arith)
                requires 0 <= h + i < c;
            assert((h + l) % c == h + l) by (nonlinear_arith)
                requires 0 <= h + l < c;
        } else if h + i < c && h + l >= c {
            assert((h + i) % c == h + i) by (nonlinear_arith)
                requires 0 <= h + i < c;
            assert((h + l) % c == h + l - c) by (nonlinear_arith)
                requires c <= h + l < 2 * c;
            assert(h + l - c < h + i);
        } else {
            assert((h + i) % c == h + i - c) by (nonlinear_arith)
                requires c <= h + i < 2 * c;
            assert((h + l) % c == h + l - c) by (nonlinear_arith)
                requires c <= h + l < 2 * c;
        }
    }

    /// إنشاء طابور حلقي فارغ بسعة موجبة `cap > 0` مع تخصيص زوج قدرة فريد
    /// (`GhostVarAuth<()>` / `GhostVar<()>`) وإذن كتابة خطّي وحيد غير قابل للتزوير.
    pub fn new(cap: usize) -> (res: (Self, Tracked<WritePermit>))
        requires
            cap > 0,
        ensures
            res.0.well_formed(),
            res.0.view() == Seq::<u64>::empty(),
            res.0.cap_spec() == cap as nat,
            res.0.next_seq_spec() == 0,
            res.1@.id() == res.0.id_spec(),
    {
        let mut buf: Vec<u64> = Vec::new();
        let mut i: usize = 0;
        while i < cap
            invariant
                i <= cap,
                buf@.len() == i as int,
            decreases cap - i,
        {
            buf.push(0u64);
            i += 1;
        }
        let tracked (auth, permit_token) = GhostVarAuth::new(());
        let rb = BoundedRingBuffer {
            buf,
            cap,
            head: 0,
            len: 0,
            next_seq: 0,
            model: Ghost(Seq::empty()),
            auth: Tracked(auth),
        };
        let tracked permit = WritePermit { token: permit_token };
        (rb, Tracked(permit))
    }

    /// طول الطابور الحالي (بدون كلفة إضافية).
    pub fn len(&self) -> (res: usize)
        requires
            self.well_formed(),
        ensures
            res as int == self.view().len(),
            res as nat <= self.cap_spec(),
    {
        self.len
    }

    /// إدراج عنصر في ذيل الطابور باستخدام إذن الكتابة الخطّي `Tracked<&WritePermit>`.
    ///
    /// يضمن العقد:
    /// - عدم حدوث فيضان حسابي في حساب `tail` (حتى عند `head + len >= usize::MAX`).
    /// - حفظ الثابت `well_formed()`.
    /// - عند النجاح (`Ok(())`): تصبح الرؤية المنطقية `old(self).view().push(value)`.
    /// - عند الامتلاء (`Err(v)`): لا تتغير الرؤية المنطقية وتُعاد القيمة `v == value`.
    pub fn try_push(
        &mut self,
        value: u64,
        Tracked(permit): Tracked<&WritePermit>,
    ) -> (res: Result<(), u64>)
        requires
            old(self).well_formed(),
            permit.id() == old(self).id_spec(),
        ensures
            final(self).well_formed(),
            final(self).cap_spec() == old(self).cap_spec(),
            final(self).id_spec() == old(self).id_spec(),
            final(self).next_seq_spec() == old(self).next_seq_spec(),
            match res {
                Ok(()) => {
                    &&& old(self).view().len() < old(self).cap_spec() as int
                    &&& final(self).view() == old(self).view().push(value)
                }
                Err(returned) => {
                    &&& old(self).view().len() == old(self).cap_spec() as int
                    &&& final(self).view() == old(self).view()
                    &&& returned == value
                }
            },
    {
        if self.len == self.cap {
            return Err(value);
        }

        // حساب الذيل بلا أي خطر فيضان (بدون جمع head + len مباشرةً):
        let dist_to_end = self.cap - self.head;
        let tail = if self.len < dist_to_end {
            self.head + self.len
        } else {
            self.len - dist_to_end
        };

        proof {
            let h = self.head as int;
            let c = self.cap as int;
            let l = self.len as int;
            let t = tail as int;
            assert((h + l) % c == t) by (nonlinear_arith)
                requires
                    0 <= h < c,
                    0 <= l < c,
                    (l < c - h && t == h + l) || (l >= c - h && t == l - (c - h));
            assert(tail as int == self.slot_index(self.len as int));
            self.lemma_slot_in_bounds(self.len as int);
        }

        let ghost old_self = *self;
        self.buf.set(tail, value);
        self.len += 1;
        self.model = Ghost(self.model@.push(value));

        proof {
            assert forall|i: int| 0 <= i < self.len as int implies
                #[trigger] self.model@[i] == self.buf@[self.slot_index(i)] by
            {
                if i < old_self.len as int {
                    old_self.lemma_tail_distinct_from_live_slots(i);
                    assert(self.slot_index(i) == old_self.slot_index(i));
                    assert(self.slot_index(i) != tail as int);
                    assert(self.buf@[self.slot_index(i)] == old_self.buf@[old_self.slot_index(i)]);
                } else {
                    assert(i == old_self.len as int);
                    assert(self.slot_index(i) == tail as int);
                }
            };
        }

        Ok(())
    }

    /// إخراج أقدم عنصر بترتيب FIFO مع إثبات عدم الفيضان وحفظ `well_formed()`.
    pub fn try_pop(&mut self) -> (res: Option<u64>)
        requires
            old(self).well_formed(),
        ensures
            final(self).well_formed(),
            final(self).cap_spec() == old(self).cap_spec(),
            final(self).id_spec() == old(self).id_spec(),
            final(self).next_seq_spec() == old(self).next_seq_spec(),
            match res {
                Some(v) => {
                    &&& old(self).view().len() > 0
                    &&& v == old(self).view()[0]
                    &&& final(self).view() == old(self).view().skip(1)
                }
                None => {
                    &&& old(self).view().len() == 0
                    &&& final(self).view() == old(self).view()
                }
            },
    {
        if self.len == 0 {
            return None;
        }

        let ghost old_self = *self;
        let value = self.buf[self.head];

        // تحديث head بالتفاف آمن بلا قسمة أو فيضان:
        self.head = if self.head + 1 == self.cap {
            0
        } else {
            self.head + 1
        };
        self.len -= 1;
        self.model = Ghost(self.model@.skip(1));

        proof {
            let old_h = old_self.head as int;
            let new_h = self.head as int;
            let c = old_self.cap as int;
            assert((old_h + 0) % c == old_h) by (nonlinear_arith)
                requires 0 <= old_h < c;
            assert(old_self.slot_index(0) == old_self.head as int);
            assert(value == old_self.model@[0]);
            assert forall|i: int| 0 <= i < self.len as int implies
                #[trigger] self.model@[i] == self.buf@[self.slot_index(i)] by
            {
                assert(self.model@[i] == old_self.model@[i + 1]);
                assert((new_h + i) % c == (old_h + (i + 1)) % c) by (nonlinear_arith)
                    requires
                        0 <= old_h < c,
                        0 <= i < c,
                        (old_h + 1 == c && new_h == 0) || (old_h + 1 < c && new_h == old_h + 1);
                assert(self.slot_index(i) == old_self.slot_index(i + 1));
            };
        }

        Some(value)
    }

    /// تخصيص رقم تسلسل رتيب جديد (`Monotonic Sequence`) خالٍ من الفيضان عبر فحص صريح لحد `u64::MAX`.
    pub fn allocate_seq(&mut self, Tracked(permit): Tracked<&WritePermit>) -> (res: Option<u64>)
        requires
            old(self).well_formed(),
            permit.id() == old(self).id_spec(),
        ensures
            final(self).well_formed(),
            final(self).cap_spec() == old(self).cap_spec(),
            final(self).id_spec() == old(self).id_spec(),
            final(self).view() == old(self).view(),
            match res {
                Some(seq) => {
                    &&& seq as nat == old(self).next_seq_spec()
                    &&& final(self).next_seq_spec() == old(self).next_seq_spec() + 1
                }
                None => {
                    &&& old(self).next_seq_spec() == u64::MAX as nat
                    &&& final(self).next_seq_spec() == old(self).next_seq_spec()
                }
            },
    {
        if self.next_seq == u64::MAX {
            None
        } else {
            let current = self.next_seq;
            self.next_seq = current + 1;
            Some(current)
        }
    }
}

    } // verus!
} // pub mod ring_buffer

use ring_buffer::{BoundedRingBuffer, WritePermit};

verus! {

/// مثال برهان تطبيقي خارج وحدة `ring_buffer` يثبت حفظ ترتيب FIFO والرتابة دون أي فيضان،
/// مع التحقق من سلامة زوج القدرة الفريد (`GhostVarAuth<()>` / `GhostVar<()>`) عبر `id()` و `id_spec()`.
pub fn verified_roundtrip_demo() {
    let (mut rb, Tracked(permit)): (BoundedRingBuffer, Tracked<WritePermit>) =
        BoundedRingBuffer::new(2);
    let s0 = rb.allocate_seq(Tracked(&permit));
    assert(s0 == Some(0u64));

    let r1 = rb.try_push(10, Tracked(&permit));
    let r2 = rb.try_push(20, Tracked(&permit));
    let r3 = rb.try_push(30, Tracked(&permit));
    assert(r1.is_ok());
    assert(r2.is_ok());
    assert(r3 == Err(30u64));

    let p1 = rb.try_pop();
    assert(p1 == Some(10u64));
    let r4 = rb.try_push(30, Tracked(&permit));
    assert(r4.is_ok());
    let p2 = rb.try_pop();
    assert(p2 == Some(20u64));
    let p3 = rb.try_pop();
    assert(p3 == Some(30u64));
    let p4 = rb.try_pop();
    assert(p4.is_none());
}

pub fn main() {}

} // verus!
