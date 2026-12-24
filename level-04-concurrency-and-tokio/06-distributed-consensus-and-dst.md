# 4.6 الإجماع الموزَّع (`Raft`/`BFT`) واختبار المحاكاة الحتمية (`DST`)

تفشل الأنظمة الموزَّعة بطرق نادرة يصعب تكرارها (انقسام شبكة، تأخير وإعادة ترتيب رسائل، توقّف عقد)؛ لذلك تجمع هندسة النظم عالية الموثوقية بين **خوارزميات الإجماع** (**Raft** للأعطال غير الخبيثة و **BFT** للأعطال البيزنطية) و **اختبار المحاكاة الحتمية (`Deterministic Simulation Testing` - DST)**.

يعزل **DST** الساعة والشبكة والعشوائية خلف سمات (`Clock`/`Network`/`Rng`) ويُشغّل النظام في **بيئة محاكاة أحادية الخيط** تحكمها بذرة واحدة (`seed`)، مما يضمن إعادة إنتاج حتمية داخل المحاكي.

**خريطة الدرس:** نبدأ بلبنات المحاكاة الحتمية (`DST`) وكيف نعزل الزمن والعشوائية والشبكة في Rust، ثم نبني محاكاة **Raft** المتدرّجة في 3 خطوات، ثم نعالج تسييج القراءات (`Read Fencing`) و`Pre-Vote` و`InstallSnapshot`، ثم نعرض إجماع **HotStuff** البيزنطي وكشف الازدواجية وخصائص أمان Raft ومقارنتها بـ Paxos وBFT.

## لبنات المحاكاة الحتمية (`DST`): عزل عدم الحتمية وترتيب الأحداث

لكي يعيد المحاكي إنتاج نفس العطل الشبكي بتًّا لبت عند تمرير نفس البذرة (`seed`)، نعزل المصادر الثلاثة لعدم الحتمية (الساعة، العشوائية، الشبكة) خلف سمات، ونعتمد أربع لبنات قياسية في Rust:

- **`clk: &impl Clock, rng: &mut impl Rng, net: &mut impl Network`:** صياغة `impl Trait` في موضع المعاملات اختصار لـ **تعميم ثابت الإرسال (Static Dispatch)** مكافئ لـ `<C: Clock, R: Rng, N: Network>`؛ يولّد المترجم نسخة مخصّصة (`Monomorphization`) لكل بيئة (حقيقية أو محاكى DST) بصفر كلفة `vtable`.
- **`BinaryHeap<Reverse<Event>>`:** طابور الأولوية القياسي في Rust هو **Max-Heap** (يُخرج الأكبر أولًا)؛ تغليف الحدث داخل `std::cmp::Reverse<T>` يعكس ناتج `Ord::cmp` ليحوّله إلى **Min-Heap** يُخرج الحدث الأقرب زمنيًا أولًا.
- **مقارنة صفّية `(self.at, self.seq).cmp(&(o.at, o.seq))`:** تقارن الطابع الزمني `at` أولًا ثم تفكّ التعادل تلقائيًا برقم التسلسل `seq`، مما يضمن **ترتيبًا كليًا حتميًا** بلا أي عشوائية.
- **`BTreeMap` / `BTreeSet` بدل `HashMap` / `HashSet`:** لأن `HashMap` يستخدم بذرة عشوائية لـ `SipHash` في كل تشغيل، يتغير ترتيب التكرار عبر التشغيلات؛ أما `BTreeMap`/`BTreeSet` فترتيبهما حتمي بالمفتاح وهو شرط أساسي لإعادة الإنتاج بتًّا لبت في DST.

فيما يلي أصغر مثال يوضّح تحويل `BinaryHeap` إلى **Min-Heap** حتمي عبر `Reverse<(at, seq)>`:

```rust
use std::cmp::Reverse;
use std::collections::BinaryHeap;

let mut q = BinaryHeap::new();
q.push(Reverse((20u64, 1u64, "late")));
q.push(Reverse((10u64, 2u64, "second")));
q.push(Reverse((10u64, 1u64, "first")));
assert_eq!(q.pop().unwrap().0.2, "first");
assert_eq!(q.pop().unwrap().0.2, "second");
```

## مثال عملي متدرّج: محاكاة **Raft** الحتمية (`DST`) في 3 خطوات

نبني نواة المحاكاة الحتمية تدريجيًا من الأسفل للأعلى، بحيث تتحقّق من كل طبقة وحدها قبل دمجها في عنقود متعدد الدورات (وللمختبر الكامل مع `Pre-Vote` و`InstallSnapshot` و`ReadIndex` راجع الواجهة [`raft_dst.rs`](../examples/level-04-tokio/src/raft_dst.rs) ووحداتها `src/raft_dst/{cluster,node,sim_kernel}.rs`):

### الخطوة 1: عزل الساعة والعشوائية وطابور الأحداث الحتمي (`Clock` / `Rng` / `BinaryHeap<Reverse<Event>>`)

نجمع الآن السمات الثلاث (`Clock`، `Rng`، `Network`) مع طابور الأولوية الحتمي لحقن إسقاط الحزم وإعادة الترتيب بتكرار مطابق 100% لنفس البذرة:

```rust
use std::cmp::{Ordering, Reverse};
use std::collections::BinaryHeap;

trait Clock { fn now(&self) -> u64; }
trait Rng {
    fn next_u64(&mut self) -> u64;
    fn range(&mut self, lo: u64, hi: u64) -> u64 { lo + (self.next_u64() % (hi - lo)) }
}
trait Network { fn send(&mut self, from: usize, to: usize, tag: &'static str); }

struct SimClock(u64);
impl Clock for SimClock { fn now(&self) -> u64 { self.0 } }

struct SimRng(u64);
impl Rng for SimRng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

struct Event { at: u64, seq: u64, from: usize, to: usize, tag: &'static str }
impl PartialEq for Event { fn eq(&self, o: &Self) -> bool { (self.at, self.seq) == (o.at, o.seq) } }
impl Eq for Event {}
impl Ord for Event { fn cmp(&self, o: &Self) -> Ordering { (self.at, self.seq).cmp(&(o.at, o.seq)) } }
impl PartialOrd for Event { fn partial_cmp(&self, o: &Self) -> Option<Ordering> { Some(self.cmp(o)) } }

struct SimNet { q: BinaryHeap<Reverse<Event>>, seq: u64, now: u64, rng: SimRng, drop_pct: u64 }
impl Network for SimNet {
    fn send(&mut self, from: usize, to: usize, tag: &'static str) {
        if (self.rng.next_u64() % 100) < self.drop_pct { return; } // حقن إسقاط حزم
        let delay = self.rng.range(1, 5); // تأخير متغيّر يولّد إعادة ترتيب (Reordering)
        self.seq += 1;
        self.q.push(Reverse(Event { at: self.now + delay, seq: self.seq, from, to, tag }));
    }
}

fn run_schedule(seed: u64) -> Vec<(u64, usize, usize, &'static str)> {
    let clk = SimClock(10);
    let mut net = SimNet { q: BinaryHeap::new(), seq: 0, now: clk.now(), rng: SimRng(seed), drop_pct: 20 };
    for (i, tag) in ["vote", "hb", "append", "ack", "sync"].into_iter().enumerate() {
        net.send(i % 3, (i + 1) % 3, tag);
    }
    let mut delivered = Vec::new();
    while let Some(Reverse(ev)) = net.q.pop() {
        delivered.push((ev.at, ev.from, ev.to, ev.tag));
    }
    delivered
}

fn main() {
    let run_a = run_schedule(42);
    let run_b = run_schedule(42);
    assert_eq!(run_a, run_b); // إعادة إنتاج حتمية 100% لنفس البذرة
    assert!(run_a.windows(2).all(|w| w[0].0 <= w[1].0));
    println!("DST schedule verified: delivered={}", run_a.len());
    // DST schedule verified: delivered=3
}
```

### الخطوة 2: آلة حالة عقدة `Raft` (الانتخاب، النسخ التدريجي، واختبار انحدار Fig.2)

فوق طبقة المحاكاة، نطبّق قواعد **Raft Fig.2** داخل `Node::handle` عبر ثلاث ثوابت أمنية تمنع تباعد السجلات:

- **رفض الدورات المتأخرة (`term < self.term`):** أي طلب `AppendReq` يحمل دورةً أقدم من دورة العقدة الحالية يُرفض فورًا دون تعديل السجل أو تصفير مهلة الانتخاب.
- **تنحية `Candidate` في نفس الدورة (`Fig.2`):** عند استلام `AppendReq` في نفس الدورة يتحوّل `Candidate` إلى `Follower` ويُصفّر مهلة الانتخاب حتى لو تعارض `prev_idx`، مما يمنع انقسام التصويت المستمر.
- **قاعدة الالتزام الآمن (`§5.4.2`):** لا يرفع القائد مؤشّر `commit` إلا لمدخل كُتب في **دورته الحالية** وتكرّر لدى أغلبية العقد (`n / 2 + 1`)، مع تخزين حالة التتبع في `BTreeMap` و `BTreeSet` للحفاظ على حتمية المحاكاة.

```rust
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry { term: u64, cmd: u64 }
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role { Follower, Candidate, Leader }
#[derive(Clone, Debug, PartialEq, Eq)]
enum Rpc {
    AppendReq { term: u64, prev_idx: usize, prev_term: u64, entries: Vec<Entry>, commit: usize },
    AppendResp { term: u64, ok: bool, matched: usize },
}

struct Node {
    id: usize, n: usize, term: u64, role: Role, log: Vec<Entry>, commit: usize,
    votes: BTreeSet<usize>, next_index: BTreeMap<usize, usize>, matched: BTreeMap<usize, usize>, deadline: u64,
}

impl Node {
    fn new(id: usize, n: usize, deadline: u64) -> Self {
        Self {
            id, n, term: 0, role: Role::Follower, log: Vec::new(), commit: 0,
            votes: BTreeSet::new(), next_index: BTreeMap::new(), matched: BTreeMap::new(), deadline,
        }
    }
    fn term_at(&self, i: usize) -> Option<u64> {
        if i == 0 { Some(0) } else { self.log.get(i - 1).map(|e| e.term) }
    }
    fn handle(&mut self, from: usize, rpc: Rpc, now: u64, out: &mut Vec<(usize, Rpc)>) {
        match rpc {
            Rpc::AppendReq { term, prev_idx, prev_term, entries, commit } => {
                if term < self.term {
                    out.push((from, Rpc::AppendResp { term: self.term, ok: false, matched: 0 }));
                    return;
                }
                if term > self.term { self.term = term; }
                self.role = Role::Follower; self.votes.clear(); self.deadline = now + 15; // Raft Fig.2
                if self.term_at(prev_idx) != Some(prev_term) {
                    out.push((from, Rpc::AppendResp { term: self.term, ok: false, matched: 0 }));
                    return;
                }
                let last_new = prev_idx + entries.len();
                for (i, e) in entries.into_iter().enumerate() {
                    let idx = prev_idx + i;
                    if self.log.get(idx).is_some_and(|old| old.term != e.term) { self.log.truncate(idx); }
                    if idx >= self.log.len() { self.log.push(e); }
                }
                self.commit = self.commit.max(commit.min(last_new));
                out.push((from, Rpc::AppendResp { term: self.term, ok: true, matched: last_new }));
            }
            Rpc::AppendResp { term, ok, matched } => {
                if term > self.term { self.term = term; self.role = Role::Follower; return; }
                if self.role != Role::Leader || term != self.term { return; }
                if ok {
                    let new_match = self.matched.get(&from).copied().unwrap_or(0).max(matched);
                    self.matched.insert(from, new_match);
                    self.next_index.insert(from, new_match + 1);
                    for i in (self.commit + 1..=self.log.len()).rev() {
                        // قاعدة Raft §5.4.2: لا يُلتزم إلا بمداخل الدورة الحالية عند تحقق النصاب
                        if self.log[i - 1].term == self.term
                            && 1 + self.matched.values().filter(|&&m| m >= i).count() >= self.n / 2 + 1
                        {
                            self.commit = i; break;
                        }
                    }
                } else {
                    let floor = self.matched.get(&from).copied().unwrap_or(0) + 1;
                    let next = self.next_index.entry(from).or_insert(floor);
                    *next = (*next).saturating_sub(1).max(floor);
                }
            }
        }
    }
}

fn main() {
    let mut out = Vec::new();
    let mut cand = Node::new(1, 5, 50);
    cand.term = 3; cand.role = Role::Candidate; cand.votes.insert(1);
    cand.handle(0, Rpc::AppendReq { term: 2, prev_idx: 0, prev_term: 0, entries: vec![], commit: 0 }, 50, &mut out);
    assert!(cand.role == Role::Candidate && cand.votes.contains(&1) && cand.deadline == 50);
    assert_eq!(out.pop(), Some((0, Rpc::AppendResp { term: 3, ok: false, matched: 0 })));
    // اختبار انحدار Fig.2: تعارض prev_idx في نفس الدورة يحوّل Candidate إلى Follower ويصفّر المهلة
    cand.handle(0, Rpc::AppendReq { term: 3, prev_idx: 2, prev_term: 3, entries: vec![], commit: 0 }, 50, &mut out);
    assert!(cand.role == Role::Follower && cand.votes.is_empty() && cand.deadline > 50);
    assert_eq!(out.pop(), Some((0, Rpc::AppendResp { term: 3, ok: false, matched: 0 })));
    // تحقق §5.4.2: التزام القائد عند بلوغ نصاب 3 من 5 عقد (القائد + تابعين)
    let mut leader = Node::new(0, 5, 10);
    leader.term = 4; leader.role = Role::Leader; leader.log.push(Entry { term: 4, cmd: 99 });
    leader.handle(1, Rpc::AppendResp { term: 4, ok: true, matched: 1 }, 10, &mut out);
    assert_eq!(leader.commit, 0);
    leader.handle(2, Rpc::AppendResp { term: 4, ok: true, matched: 1 }, 10, &mut out);
    assert_eq!((leader.commit, leader.id), (1, 0));
    println!("Raft Fig.2 & §5.4.2 invariants verified");
    // Raft Fig.2 & §5.4.2 invariants verified
}
```

> **النسخ التدريجي (`next_index` و `match_index`) وبوابة `InstallSnapshot`:** يحتفظ القائد لكل تابع بمؤشّرين لضبط النسخ والضغط في `src/raft_dst/node.rs` (المُعاد تصديرها عبر [`raft_dst.rs`](../examples/level-04-tokio/src/raft_dst.rs)):

- **`next_index[peer]` و `match_index[peer]`:** يبدأ `next_index` عند `log.len() + 1` ويرسل الشريحة الناقصة فقط `self.log[next - 1..]` مع `prev_idx`/`prev_term` الحقيقيين، بينما يسجّل `match_index` أعلى فهرس مؤكَّد.
- **التقدّم الرتيب وبوابة `InstallSnapshot`:** تحوّل `.copied()` المرجع `Option<&usize>` إلى `Option<usize>` لحماية `matched` من الردود المتأخرة، وتُعيد `entry(from).or_insert(floor)` مرجعًا `&mut usize` لتقليص `*next` دون النزول أسفل `floor = match_index + 1`؛ وعندما يصبح `next_index <= snapshot_index` ينتقل القائد تلقائيًا إلى **`InstallSnapshot`**.

**ثوابت العقدة الواحدة قبل توسيعها إلى عنقود من 5 عقد:**
- **انضباط `Raft Fig.2`:** تنحية `Candidate` إلى `Follower` وتصفير المهلة عند استلام `AppendReq` في نفس الدورة — حتى عند فشل مطابقة `prev_idx` — يمنع تعطّل القيادة الحية.
- **قيد الالتزام `Raft §5.4.2`:** لا يرفع القائد `commit` إلا لمدخل يحمل `self.term` الحالي بعد بلوغ النصاب (`n / 2 + 1`)، ما يمنع التراجع عن مداخل ملتزَم بها بعد إعادة انتخاب.

### الخطوة 3: محاكاة عنقود حتمية متعددة الدورات (`40` بذرة) والتحقق من `Election Safety` و `State Machine Safety`

نجمع طبقة المحاكاة وآلة حالة العقدة لاختبار عنقود من 5 عقد عبر 40 بذرة مع إسقاط 15% من الحزم وإعادة ترتيبها، ونتحقّق في كل نبضة ساعة من ثابتي **أمان الانتخاب (قائد واحد على الأكثر لكل دورة)** و**أمان آلة الحالة (تطابق الأمر الملتزَم به عند الفهرس 1 عبر جميع النسخ)**:

```rust
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn range(&mut self, lo: u64, hi: u64) -> u64 { lo + (self.next() % (hi - lo)) }
}
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)] struct Entry { term: u64, cmd: u64 }
#[derive(Clone, Copy, PartialEq, Eq)] enum Role { Follower, Candidate, Leader }
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Rpc { VoteReq(u64, usize, u64), VoteResp(u64, bool), AppendReq(u64, Vec<Entry>, usize), AppendResp(u64, bool, usize) }
#[derive(PartialEq, Eq, PartialOrd, Ord)] struct Ev { at: u64, seq: u64, from: usize, to: usize, rpc: Rpc }
struct Net { q: BinaryHeap<Reverse<Ev>>, seq: u64, now: u64, rng: Rng, drop_pct: u64 }
impl Net {
    fn send(&mut self, from: usize, to: usize, rpc: Rpc) {
        if (self.rng.next() % 100) < self.drop_pct { return; }
        self.seq += 1;
        let at = self.now + self.rng.range(1, 5);
        self.q.push(Reverse(Ev { at, seq: self.seq, from, to, rpc }));
    }
}
struct Node {
    id: usize, term: u64, voted_for: Option<usize>, role: Role, log: Vec<Entry>,
    commit: usize, votes: BTreeSet<usize>, matched: BTreeMap<usize, usize>, deadline: u64,
}
impl Node {
    fn last(&self) -> (u64, usize) { (self.log.last().map_or(0, |e| e.term), self.log.len()) }
    fn step_down(&mut self, term: u64, now: u64, rng: &mut Rng) {
        self.term = term; self.role = Role::Follower; self.voted_for = None; self.votes.clear(); self.deadline = now + rng.range(12, 28);
    }
    fn bcast(&self, net: &mut Net) {
        for p in (0..5).filter(|&p| p != self.id) { net.send(self.id, p, Rpc::AppendReq(self.term, self.log.clone(), self.commit)); }
    }
    fn handle(&mut self, from: usize, rpc: Rpc, now: u64, rng: &mut Rng, net: &mut Net) {
        match rpc {
            Rpc::VoteReq(term, li, lt) => {
                if term > self.term { self.step_down(term, now, rng); }
                let ok = term == self.term && (lt, li) >= self.last() && self.voted_for.is_none_or(|v| v == from);
                if ok { self.voted_for = Some(from); self.deadline = now + rng.range(12, 28); }
                net.send(self.id, from, Rpc::VoteResp(self.term, ok));
            }
            Rpc::VoteResp(term, ok) => {
                if term > self.term { self.step_down(term, now, rng); return; }
                if self.role == Role::Candidate && term == self.term && ok && self.votes.insert(from) && self.votes.len() >= 3 {
                    self.role = Role::Leader; self.matched.clear(); self.deadline = now + 4; self.bcast(net);
                }
            }
            Rpc::AppendReq(term, entries, commit) => {
                if term > self.term { self.step_down(term, now, rng); }
                else if term < self.term { net.send(self.id, from, Rpc::AppendResp(self.term, false, 0)); return; }
                else { self.role = Role::Follower; self.votes.clear(); self.deadline = now + rng.range(12, 28); }
                let n = entries.len();
                for (i, e) in entries.into_iter().enumerate() {
                    if self.log.get(i).is_some_and(|o| o.term != e.term) { self.log.truncate(i); }
                    if i >= self.log.len() { self.log.push(e); }
                }
                self.commit = self.commit.max(commit.min(n));
                net.send(self.id, from, Rpc::AppendResp(self.term, true, n));
            }
            Rpc::AppendResp(term, ok, m) => {
                if term > self.term { self.step_down(term, now, rng); return; }
                if self.role != Role::Leader || term != self.term || !ok { return; }
                self.matched.insert(from, self.matched.get(&from).copied().unwrap_or(0).max(m));
                if let Some(i) = (self.commit + 1..=self.log.len()).rev().find(|&i| self.log[i - 1].term == self.term && 1 + self.matched.values().filter(|&&v| v >= i).count() >= 3) { self.commit = i; }
            }
        }
    }
}
fn simulate(seed: u64) -> usize {
    let (mut now, mut rng) = (0u64, Rng(seed));
    let mut net = Net { q: BinaryHeap::new(), seq: 0, now: 0, rng: Rng(seed ^ 99), drop_pct: 15 };
    let mut nodes: Vec<Node> = (0..5).map(|id| Node { id, term: 0, voted_for: None, role: Role::Follower, log: vec![], commit: 0, votes: BTreeSet::new(), matched: BTreeMap::new(), deadline: rng.range(12, 28) }).collect();
    let (mut leaders, mut submitted) = (BTreeMap::new(), false);
    for _ in 0..140 {
        now += 1; net.now = now;
        while net.q.peek().is_some_and(|Reverse(e)| e.at <= now) { let Reverse(ev) = net.q.pop().unwrap(); nodes[ev.to].handle(ev.from, ev.rpc, now, &mut rng, &mut net); }
        for id in 0..5 {
            if now < nodes[id].deadline { continue; }
            if nodes[id].role == Role::Leader { nodes[id].deadline = now + 4; nodes[id].bcast(&mut net); } else {
                let n = &mut nodes[id]; n.term += 1; n.role = Role::Candidate; n.voted_for = Some(id);
                n.votes = BTreeSet::from([id]); n.deadline = now + rng.range(12, 28); let (lt, li) = n.last();
                for p in (0..5).filter(|&p| p != id) { net.send(id, p, Rpc::VoteReq(n.term, li, lt)); }
            }
        }
        for n in nodes.iter().filter(|n| n.role == Role::Leader) { assert_eq!(*leaders.entry(n.term).or_insert(n.id), n.id, "Election Safety {seed}"); }
        if !submitted { if let Some(l) = nodes.iter_mut().find(|n| n.role == Role::Leader) { l.log.push(Entry { term: l.term, cmd: seed }); l.bcast(&mut net); submitted = true; } }
    }
    let c: Vec<&Entry> = nodes.iter().filter(|n| n.commit >= 1).map(|n| &n.log[0]).collect();
    assert!(!c.is_empty() && c.windows(2).all(|w| w[0] == w[1]), "State Machine Safety"); c.len()
}
fn main() {
    println!("DST verified 40 deterministic multi-term seeds | committed_replicas={}", (1..=40).map(simulate).sum::<usize>());
    // DST verified 40 deterministic multi-term seeds | committed_replicas=200
}
```

### محاكاة شبكة ووقت في Tokio (`turmoil`) ومختبر Cargo القابل للتشغيل

**ماذا أثبتت محاكاة الـ 40 بذرة وكيف نرفعها إلى `Tokio` الإنتاجي؟**
- **حتمية بتًّا لبت (`Bit-for-Bit Reproducibility`):** الاعتماد على مولّد `SplitMix64` و`BinaryHeap<Reverse<Ev>>` و`BTreeMap`/`BTreeSet` يعني أن أي بذرة تفشل في CI يمكن إعادة تشغيلها محليًا بالترتيب نفسه تمامًا.
- **فحص الثوابت في كل نبضة ساعة:** التحقق المستمر من `leaders.entry(n.term)` و`c.windows(2).all(|w| w[0] == w[1])` يلتقط انتهاك `Election Safety` أو `State Machine Safety` في لحظة وقوعه.
- **التوسّع نحو `turmoil`:** عند اختبار مهام `async` حقيقية فوق `Tokio`، يقدّم `turmoil` طبقة شبكة افتراضية مع عزل أقسام (`partition`) وإسقاط حزم (`fail_rate`) داخل خيط واحد.

```rust
// [خارجي: يتطلب turmoil = "0.6" أو tokio مع ميزة test-util]
use std::time::Duration;

fn build_sim() -> turmoil::Sim<'static> {
    turmoil::Builder::new()
        .simulation_duration(Duration::from_secs(60))
        .fail_rate(0.1) // إسقاط 10% من الحزم أو عزل عقدة بـ sim.partition("node-a", "node-b")
        .build()
}
// يعمل المحاكي في خيط واحد وبساعة افتراضية: ساعات من الزمن المحاكى تُختبر في ملي ثوانٍ
```

> **مختبر عملي كامل بصفر تبعيات إضافية:** جرّب [`dst_primitives.rs`](../examples/level-04-tokio/src/dst_primitives.rs) (`SplitMix64` و`NodeSet`) ووحدتَي [`raft_dst.rs`](../examples/level-04-tokio/src/raft_dst.rs) (`SimCluster::try_new` و`Pre-Vote` و`InstallSnapshot` و`ReadIndex`) و[`bft_dst.rs`](../examples/level-04-tokio/src/bft_dst.rs) (`BftCluster::try_with_standard_quorum` و`SignerSet`) عبر:
> `cargo test --manifest-path examples/Cargo.toml -p level-04-tokio` و `cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example raft_dst_sim`

### عقود الأخطاء المكتوبة بدل الذعر (`Typed Error Contracts over Panics`)

في محاكاة الأعطال الحتمية (**DST**)، إطلاق `assert_eq!` أو `.expect()` داخل كود الإنتاج يُسقط أداة التشغيل فجأة قبل أن يتمكّن المحاكي من تسجيل البذرة الفاشلة أو تقليصها (**Shrinking**) أو فحص نوع الانتهاك برمجيًا. لذلك يعتمد المختبر المرجعي في `examples/level-04-tokio` قاعدة صارمة: **صفر `panic!` في مسارات الإنتاج، وكل انتهاك أو استنفاد يُعاد قيمةً مكتوبة النوع عبر `Result`**:

```rust
let next_id = u64::MAX.checked_add(1).ok_or("JobIdExhausted");
assert_eq!(next_id, Err("JobIdExhausted"));
```

- **أوليّات حتمية مشتركة:** يجمع [`dst_primitives.rs`](../examples/level-04-tokio/src/dst_primitives.rs) مولّد `SplitMix64` وقناع `NodeSet` (`u128` بقدرة 128 عقدة وسمة `Copy`) ويُعاد تصديره كـ `SignerSet` في [`bft_dst.rs`](../examples/level-04-tokio/src/bft_dst.rs) بلا تكرار.
- **رصد أمان Raft بلا ذعر:** يسجّل `SimCluster::tick` أي تعارض في القادة داخل حالة العنقود بدل إطلاق `assert_eq!`، فتعيد `SimCluster::verify_invariants` و `SimCluster::try_run_ticks` الخطأ `Err(InvariantViolation::ElectionSafety { .. })` حتميًا مع حماية `NodeId` وتهيئة `RaftNode::try_new` عبر `SimConfigError`.
- **تمرير أخطاء BFT عبر `Result`:** تمنع `ReplicaId` و `View` و `BlockId` في [`bft_dst.rs`](../examples/level-04-tokio/src/bft_dst.rs) الخلط الصامت، وتعيد `BftCluster::run_honest_view` و `run_view_sequence` النوع `Result<_, BftError>` لتمرير أخطاء `QuorumCertificate::try_new` عبر `?` دون `.expect()` تمامًا مثل `run_equivocating_view`.
- **استنفاد معرّفات الطابور الدائم:** تعيد `DurableJobStore::enqueue` و `DurableJobStore::claim_next` في [`durable_queue.rs`](../examples/level-04-tokio/src/durable_queue.rs) أخطاء `JobError::JobIdExhausted` و `JobError::LeaseTokenExhausted` عند بلوغ `u64::MAX` بدل الذعر مع إبقاء فهارس الطابور متسقة.

**توقّع الخطأ القريب قبل القراءة:** في عنقود زوجي مكوَّن من `4` عقد، ماذا يحدث لثابت `Election Safety` إذا عرّفت النصاب بـ `n / 2` بدلًا من `n / 2 + 1` عند انقسام الشبكة إلى نصفين؟

### خطأ قريب (Near-Miss)

```rust
// ❌ [runtime] استخدام نصاب n / 2 بدل n / 2 + 1 يسمح بانقسام القيادة (Split-Brain) في نفس الدورة!
let n_nodes = 4usize;
let broken_quorum = n_nodes / 2; // خطأ إجماع: 2 لا يضمن تقاطع الأغلبية في عنقود من 4 عقد!
// انقسام شبكة إلى نصفين متكافئين: [0, 1] و [2, 3]
let partitions = [vec![0usize, 1], vec![2, 3]];
let mut leaders_in_term_1 = 0;

for part in &partitions {
    let votes = part.len(); // كل نصف يحصل على صوتين في نفس الدورة 1
    if votes >= broken_quorum {
        leaders_in_term_1 += 1;
    }
}

// ينهار وقت التشغيل: قائدان في الدورة 1 (انتهاك Election Safety)!
assert!(leaders_in_term_1 <= 1, "Split-Brain: leaders={leaders_in_term_1}");
```

**لماذا يفشل؟** يشترط أمان الإجماع تقاطع أي نصابين في عقدة واحدة على الأقل (`2 * quorum > n`)؛ عندما يكون النصاب `n / 2` في عنقود زوجي (`4 / 2 = 2`)، ينجح كل جانب من الانقسام في انتخاب قائد مستقل في نفس الدورة، فتنقسم الحالة (`Split-Brain`).

## تسييج القراءات من القائد القديم (Stale-Leader Read Fencing)

عند انقسام الشبكة، قد يظن **القائد القديم المعزول** أنه ما زال قائدًا بينما انتخبت الأغلبية قائدًا جديدًا والتزمت بكتابات أحدث؛ لو أجاب القائد القديم من ذاكرته المحلية مباشرةً لخرق **الخطّية (Linearizability)** وأرجع بيانات متقادمة.

لكن **نبضة النصاب وحدها لا تكفي لقائد منتخب حديثًا**: وفق قاعدة Raft §5.4.2 / §8، لا يلتزم القائد الجديد مباشرةً بمداخل دورات سابقة قبل أن يلتزم بمدخل من دورته الحالية؛ لذلك قد تكون قيمة `commit_index` لديه متأخرة عن آخر كتابة ملتزَم بها في العنقود حتى لو ردّت عليه الأغلبية. لتحقيق **`ReadIndex` خطّي آمن** يلزم اجتماع ثلاثة شروط:

1. **مدخل `No-Op` عند الانتخاب (شرط الالتزام في الدورة الحالية — Raft §8):** يلحق القائد فور انتخابه مدخلًا داخليًا فارغًا (`No-Op`) بدورته الحالية ويلتزم به عبر نصاب؛ بذلك يُثبِّت ضمنيًا جميع المداخل السابقة ويُحدِّث `commit_index` على عنقود خامل دون انتظار كتابة عميل جديدة (مع فصله عن مخرجات أوامر العملاء).
2. **تأكيد النصاب في نفس الدورة (`ReadIndex`):** يسجّل القائد `read_index = commit_index` ويرسل نبضة `AppendEntries` لتأكيد قيادته من أغلبية في **نفس الدورة** — القائد المعزول لن يحصل على النصاب فيتوقف تلقائيًا، وتُصفَّر حالة التأكيد فور التنازل أو الانتقال لدورة جديدة لمنع تسرب جولات قديمة.
3. **انتظار التطبيق المحلي (`last_applied >= read_index`):** لا يخدم القائد القراءة إلا بعد أن تطبّق آلة الحالات المحلية جميع المداخل حتى `read_index`.

- **عقود التأجير (`Leader Leases`):** تتجنّب جولة الشبكة عبر نافذة زمنية محلية، لكنها تفترض **انحراف ساعة محدودًا (Bounded Clock Drift)**؛ أي توقف GC طويل أو قفزة ساعة قد يكسر أمانها.

## تحصين **Raft** الإنتاجي: التصويت المسبق (`Pre-Vote`) وضغط السجل (`InstallSnapshot`)

تُضيف بيئات الإنتاج (مثل `etcd` و`TiKV`) آليتين جوهريتين فوق نواة **Raft** الأساسية لمنع انهيار التوفر ونفاد الذاكرة:

### 1) التصويت المسبق (`Pre-Vote` — Raft PhD §9.6)

```text
              انتهاء المهلة               نصاب PreVote               نصاب RequestVote
  ┌──────────┐ (بلا رفع term) ┌──────────────┐ (term += 1) ┌───────────┐ ───────────────► ┌────────┐
  │ Follower ├───────────────►│ PreCandidate ├────────────►│ Candidate │                  │ Leader │
  └────▲─────┘                └──────┬───────┘             └─────┬─────┘                  └───┬────┘
       └─────────────────────────────┴───────────────────────────┴────────────────────────────┘
                    استلام دورة أعلى أو نبضة AppendEntries من قائد صالح في نفس الدورة
```

- **المشكلة بدون `Pre-Vote`:** عندما ينفصل تابع وحيد عن العنقود، تنتهي مهلة انتخابه مرارًا فيرفع `current_term` إلى أرقام ضخمة؛ وعند التئام الانقسام يُرسل `RequestVote` بدورة أعلى فيُجبر القائد السليم على التنحّي ويُعطّل الكتابة رغم أن التابع المعزول يملك سجلًا متأخرًا لن يفوز أصلًا.
- **الآلية (`Role::PreCandidate`):**
  - عند انتهاء المهلة تدخل العقدة **`PreCandidate`** وتبث **`PreVoteRequest { next_term: current_term + 1, .. }`** **دون رفع `current_term` ودون تعديل `voted_for`**.
  - يرفض القرين الطلب إن سمع من قائد حي خلال **`ELECTION_TIMEOUT_MIN`** (`last_leader_contact`)، ويُعيد صدى `next_term` في **`PreVoteResponse`**؛ ولا يُحتسب أي صوت إلا بمطابقة **`next_term == current_term + 1`** (لتجاهل الردود المتأخرة) قبل الانتقال إلى `Candidate` ورفع `current_term`.
- **متى يتوقف أثرها؟** إذا فُصل القائد الفعلي عن الأغلبية وتجاوزت الأغلبية `ELECTION_TIMEOUT_MIN` بلا نبضات، تمنح الأغلبية `PreVote` فورًا وتنتخب قائدًا جديدًا بلا تأخير إضافي يُذكر.

### 2) ضغط السجل ولقطات الحالة (`Log Compaction` و `InstallSnapshot` — Raft §7)

- **المشكلة:** نمو `Vec<Entry>` إلى الأبد يستنفد الذاكرة والقرص ويُبطئ تعافي العقد.
- **الفهرسة المُزاحة (`Offset-Aware Indexing`):** تحتفظ العقدة بحدّ اللقطة **`(snapshot_index, snapshot_term)`** مع لقطة حالة آلة الحالات؛ فيصبح الفهرس الفعلي في المتجه `local_idx = raft_index - snapshot_index - 1`، ويُحسب `last_log_index() = snapshot_index + log.len()`. عند استدعاء **`compact_log(up_to_index)`** تُزال المداخل المطبَّقة `..=up_to_index` من `log` وتُحفظ في `snapshot_data`.
- **التحويل التلقائي إلى `InstallSnapshot`:** في `broadcast_append_entries`، إذا تراجع **`next_index[peer] <= snapshot_index`** (لأن التابع معزول منذ ما قبل الضغط)، يُرسل القائد **`Rpc::InstallSnapshot`** ببيانات اللقطة دفعة واحدة؛ فيُحدِّث التابع حالته (`snapshot_index` و`commit_index` و`last_applied`) ويردّ بـ `InstallSnapshotReply` ليواصل القائد بعدها نسخ المداخل اللاحقة بـ `AppendEntries` المعتاد دون خرق **Log Matching** أو **State Machine Safety**.

## الإجماع البيزنطي بأسلوب **HotStuff** المبسّط (ذي المرحلتين) وكشف الازدواجية (`Equivocation`)

> **تنبيه معماري دقيق (3 مراحل في الورقة الأصلية مقابل مرحلتين في المحاكي):** بروتوكول **HotStuff الأساسي** (Yin et al., PODC 2019) **ثلاثي المراحل (`Prepare` ← `Pre-Commit` ← `Commit` ثم `Decide`)** لتحقيق استجابة خطّية ($O(n)$) عند `View Change`.

- **نطاق المحاكي التعليمي ([`bft_dst.rs`](../examples/level-04-tokio/src/bft_dst.rs)):** نسخة مبسّطة **ثنائية المرحلة (`Prepare` ← `Commit`)** تركز على توضيح القفل العابر للجولات (`locked_qc`)، وقاعدة **`safeNode`**، وتقاطع النصاب البيزنطي (`2q - n >= f + 1`).

في نموذج **BFT** قد يرسل قائد خبيث كتلتين متعارضتين (`block_a` و`block_b`) إلى مجموعتين من النسخ الصادقة في نفس الجولة (`View`) أو يحاول في جولة أعلى الكتابة فوق كتلة مقفولة، بينما تصوّت النسخ البيزنطية لكلا الكتلتين معًا (**Equivocation**). يعالج محاكي [`bft_dst.rs`](../examples/level-04-tokio/src/bft_dst.rs) هذا الهجوم عبر ثلاث ركائز:

| المرحلة / المكون | القاعدة الصارمة | لماذا تمنع التفرّع (`Split-Brain`) عند `f < n / 3`؟ |
| --- | --- | --- |
| **1. `Prepare` + `QuorumCertificate`** | تصوّت النسخة الصادقة لكتلة واحدة على الأكثر في `(view, Prepare)`، وتُشكَّل شهادة **`Prepare QC`** عند جمع `quorum = n - f` صوتًا متميزًا. | أي شهادتَي نصاب تتقاطعان في `2q - n >= f + 1` نسخة؛ لذا توجد **نسخة صادقة واحدة على الأقل** في التقاطع ترفض التصويت لكتلتين. |
| **2أ. القفل العابر للجولات في `vote_commit`** | تتحقق النسخة من `Phase::Prepare` والنصاب، وترفض فورًا (`None`) قبل تعديل `voted_in` أو `locked_qc` أي شهادة أقدم من القفل (`prepare_qc.view < locked_qc.view`) أو لكتلة مخالفة في نفس جولته (`prepare_qc.view == locked_qc.view && prepare_qc.block_id != locked_qc.block_id`)، وتُحدّث `locked_qc` رتيبًا فقط عند `prepare_qc.view > locked_qc.view`؛ ولا التزام إلا بـ **`Commit QC`**. | يمنع أصوات `Commit` المتأخرة أو المتعارضة ويحفظ الأمان (Safety) عبر الجولات. |
| **2ب. شرط `safeNode` في `vote_prepare`** | ترفض النسخة الجولات الأقدم (`view < locked_qc.view`) وأي كتلة مخالفة في `view >= locked_qc.view` **إلا إذا حمل المقترح `justify_qc` صالحة من نوع `Prepare`** بنصاب مكتمل و `justify_qc.view > locked_qc.view`. | يسمح بفكّ القفل (الحيوية / Liveness) فقط بشهادة نصاب أعلى دون تمكين قائد منفرد من تجاوز القفل. |
| **3. كاشف الازدواجية (`EquivocationDetector`)** | يسجّل `(replica, view, phase) -> block_id` ويرصد فورًا أي تصويت ثانٍ بكتلة مختلفة (`EquivocationEvidence`). | يكشف العقد البيزنطية حتميًا (ومصدرًا لـ Slashing/العزل)؛ لكنه **لا يمنع كسر الأمان إذا وصل `f >= n / 3`** لأن العقد البيزنطية تكفي وحدها لإكمال نصابين متعارضين (`{0,2,3}` و`{1,2,3}` في `n=4, f=2`). |

## خصائص أمان **Raft** الخمس وتغيير العضوية (`Joint Consensus` §6)

يُبنى برهان سلامة **Raft** (ورقة Raft، الشكل 3) على خمس خصائص مترابطة:

1. **Election Safety (أمان الانتخاب):** يُنتخب قائد واحد على الأكثر في أي دورة (`term`).
2. **Leader Append-Only (إلحاق القائد فقط):** لا يحذف القائد ولا يستبدل أي مدخل في سجله؛ يلحق مداخل جديدة فقط.
3. **Log Matching (تطابق السجلات):** إذا اشترك سجلان في مدخل له نفس الفهرس ونفس الدورة، فهما متطابقان في جميع المداخل السابقة حتى ذلك الفهرس.
4. **Leader Completeness (اكتمال القائد):** أي مدخل مُلتزَم به في دورة ما سيكون موجودًا حتمًا في سجلات جميع القادة لكل دورة أعلى.
5. **State Machine Safety (أمان آلة الحالات):** إذا طبّقت عقدة مدخلًا عند فهرس معيّن، فلن تطبّق أي عقدة أخرى أمرًا مختلفًا عند ذلك الفهرس.

### تغيير عضوية العنقود عبر الإجماع المشترك (`Joint Consensus` — Raft §6)

لا يمكن تبديل تكوين العنقود مباشرةً من `C_old` إلى `C_new`؛ لأن العقد تستلم التكوين الجديد في لحظات مختلفة، مما يسمح بانبثاق أغلبيتين منفصلتين متزامنتين (`C_old` و`C_new`) وحدوث **Split-Brain**. يحلّ **Joint Consensus (§6)** المشكلة عبر مرحلتين تُنسخان في السجل مثل أي مدخل آخر:

1. **مرحلة الانتقال (`C_old,new`):** يلحق القائد مدخل التكوين المشترك **`C_old,new`**؛ وبمجرد إلحاقه تتطلب كل القرارات (الانتخاب والالتزام) **أغلبية في `C_old` وأغلبية في `C_new` معًا**، مما يستحيل معه انتخاب قائدين.
2. **مرحلة التثبيت (`C_new`):** بعد الالتزام بـ `C_old,new` يلحق القائد مدخل **`C_new`**؛ وبمجرد الالتزام به تُسحب عضوية العقد القديمة بأمان (ويتنحّى القائد نفسه إذا لم يكن ضمن `C_new`). *(في الإنتاج يُستخدم أيضًا التغيير بعقدة واحدة في كل مرة `Single-Server Membership Change` كتحسين أبسط يضمن تقاطع الأغلبيات تلقائيًا).*

## مقارنة: **Raft** مقابل **Paxos/Multi-Paxos** و**BFT**، ونماذج الاتساق، ودور **DST** و**Jepsen**

| المعيار | **Raft** (مثل etcd / TiKV) | **BFT** (مثل PBFT / HotStuff) |
| --- | --- | --- |
| **نموذج الأعطال** | **Crash-Fault Tolerant (CFT):** العقد تتعطل أو تنفصل لكنها لا تزوّر الرسائل | **Byzantine Fault Tolerant:** العقد المخترَقة قد ترسل رسائل متناقضة أو مزوّرة |
| **الحد الأدنى لتحمّل `f` عطلًا** | **`2f + 1`** (3 عقد لتحمّل عطل 1، و5 لتحمّل 2) | **`3f + 1`** (4 عقد لتحمّل عقدة خبيثة واحدة) |
| **التكلفة والاستخدام** | أسرع وأبسط — قواعد البيانات وأنظمة التخزين الداخلية | جولات تواقيع تشفيرية أكثر — الشبكات المفتوحة وبيئات انعدام الثقة |

### **Raft** مقابل **Paxos / Multi-Paxos**

| المعيار | **Raft** | **Paxos / Multi-Paxos** |
| --- | --- | --- |
| **البنية والفهم** | مُقسّم صراحةً (انتخاب قائد، نسخ سجل، أمان) لتسهيل التنفيذ | Basic Paxos لقرار واحد؛ Multi-Paxos يترك تفاصيل كثيرة للتطبيق |
| **السجل والفجوات** | **قائد قوي وسجل متصل بلا فجوات**؛ البيانات تتدفق من القائد للتابعين فقط | يسمح بقبول قيم خارج الترتيب مع فجوات تُملأ لاحقًا |
| **تغيير العضوية** | محدّد صراحةً في الورقة عبر **`Joint Consensus` (§6)** | غير محدّد في البروتوكول الأساسي ويتطلب امتدادات مخصّصة |
| **أمثلة إنتاجية** | `etcd`، `TiKV`، `CockroachDB`، `Consul` | Google `Chubby`/`Spanner`، `Cassandra` LWT |

### مقارنة نماذج الاتساق (Consistency Models)

| نموذج الاتساق | الترتيب الزمني الحقيقي (Real-Time) | الترتيب الكلي العام (Total Order) | التكلفة والتوفر | مثال عملي |
| --- | --- | --- | --- | --- |
| **الخطّية (`Linearizability`)** | **نعم** — كل قراءة ترى أحدث كتابة مكتملة زمنيًا | **نعم** | أعلى زمن استجابة؛ يتوقف الجانب المعزول عند الانقسام (CP) | قراءات `ReadIndex` في **Raft** / `etcd` |
| **التسلسلي (`Sequential Consistency`)** | **لا** — لا يلتزم بساعة الجدار بين العملاء | **نعم** — جميع العقد ترى نفس الترتيب مع حفظ ترتيب كل عميل | أقل تقييدًا من الخطّية لكنه ما زال يتطلب تنسيقًا عامًا | عملاء قراءة فقط يقرؤون رتيبًا (Monotonically) من تابع متأخر قليلًا يطبّق السجل بالترتيب دون خرق ترتيب برنامج كل عميل |
| **السببي (`Causal Consistency`)** | **لا** | **لا** — يحفظ فقط ترتيب السبب والنتيجة (الأحداث المتزامنة قد تُرى بترتيب مختلف) | **أقوى نموذج متوفر تحت الانقسام (AP)** | ساعات المتجهات (Vector Clocks) و **CRDTs** |

- **قاعدة DST الذهبية (FoundationDB / TigerBeetle):** اعزل الوقت والشبكة والعشوائية خلف سمات (`Clock`/`Network`/`Rng`)؛ هكذا يعمل **نفس كود آلة الحالات** في الإنتاج وفي محاكي أحادي الخيط دون تعديل.
- **تكامل DST (الصندوق الأبيض) مع Jepsen (الصندوق الأسود):**
  - **دور DST:** يختبر منطق البروتوكول داخل العملية بسرعة وحتمية كاملة (ملايين الجداول ببذرة قابلة للتكرار)، لكنه يعتمد على شبكة وقرص مُحاكَيَين.
  - **دور Jepsen المكمّل:** يشغّل الثنائيات الحقيقية على شبكة ونظام تشغيل وقرص فعليين، ويحقن أعطالًا واقعية (انقسامات `iptables`، قتل عمليات `SIGKILL`، انحراف الساعة)، ثم يتحقّق من السجل التاريخي للعملاء عبر مدقّقات متخصّصة مثل **Knossos** (لفحص خطّية كائن واحد — Single-Object Linearizability) و **Elle** (لفحص عزل المعاملات والتسلسلية الصارمة — Transactional Isolation & Strict Serializability) لكشف علل التسلسل ونظام الملفات والنشر التي قد لا تظهر داخل المحاكي.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يتفوق DST على اختبارات التكامل بالشبكة الحقيقية؟** اختبار الشبكة الحقيقي بطيء وغير متكرر؛ أما DST فيضغط ساعات من الانقسامات وإعادة الترتيب في ملي ثوانٍ، وعند فشل ثابت أمان عند `seed=2026` تعيد تشغيل نفس البذرة حتميًا حتى إصلاح العلة.
- **حدود الحتمية بصراحة:** تكون إعادة الإنتاج حتمية **فقط داخل بيئة المحاكاة أحادية الخيط**؛ تنكسر الحتمية فورًا إذا تسرّب أي مصدر عشوائية خارجي مثل `SystemTime::now()` أو `thread::spawn` غير المُجدوَل أو التكرار على **`HashMap`** (بسبب بذرة `SipHash` العشوائية في كل تشغيل) أو إدخال/إخراج حقيقي من نظام التشغيل.
- **ديمومة الحالة الدائمة (`current_term`، `voted_for`، `log`) وحقن الأعطال متعدد البذور (`Crash / Restart` + `Partitions`):**
  - **لماذا الحفظ قبل الردّ على أي RPC إلزامي؟** تفرض ورقة Raft تثبيت الثلاثية الدائمة (`current_term` و `voted_for` و `log`) على التخزين المستقر (عبر `fsync` في الإنتاج) **قبل** إرسال أي ردّ على `RequestVote` أو `AppendEntries`. نسيان حفظ `voted_for` قبل الردّ يسمح لعقدة تنهار وتُعيد التشغيل بنسيان صوتها والتصويت لمرشّح ثانٍ في **نفس الدورة (`term`)**، فيُخرق **Election Safety**؛ ونسيان حفظ `log` قد يُفقد مداخل ملتزَم بها بعد إعادة التشغيل فيُخرق **State Machine Safety**.
  - **حقن الأعطال الحتمي متعدد البذور:** يختبر الـ DST الإنتاجي العنقود عبر عشرات البذور بحقن متزامن لانقسامات الشبكة (`Partitions`)، وإسقاط الرسائل وتكرارها وإعادة ترتيبها، وتعطّل العقد وإعادة تشغيلها مع إسقاط الحالة المتطايرة واستعادة الحالة الدائمة فقط.
  - **حدود المحاكي المرجعي مقابل مختبر التدريب:** يركّز [`raft_dst.rs`](../examples/level-04-tokio/src/raft_dst.rs) (ووحداته `src/raft_dst/{cluster,node,sim_kernel}.rs`) على محاكاة أعطال الشبكة في الذاكرة مع `Pre-Vote` و `InstallSnapshot` و `ReadIndex` دون محاكاة قرص دائم؛ أمّا مختبر التنفيذ العملي في [`ex-04-atomics/src/raft.rs`](../exercises/ex-04-atomics/src/raft.rs) فيُدرّبك مباشرةً على ديمومة الحالة الدائمة وتعطّل العقد وإعادة تشغيلها تحت محاكي أعطال حتمي متعدد البذور.

## خطأ شائع

> **الخطأ:** استخدام `HashMap` للتكرار على العقد أو الرسائل داخل محاكي DST مع افتراض أن التشغيل سيبقى حتميًا.
> **التصحيح:** يولّد `HashMap` في Rust بذرة `SipHash` عشوائية في كل تشغيل، مما يغيّر ترتيب إرسال الرسائل ويكسر مطابقة البذرة؛ استخدم **`BTreeMap`** و **`BTreeSet`** و **`BinaryHeap`** و **`Vec`** في كل كود محاكاة حتمي.

## توقّع النتيجة

وفق قيد الانتخاب في **Raft §5.4.1 (`Election Restriction`)**، إذا تقدّم مرشّح بسجل أقصر لكنه يحمل دورة أحدث `(term=3, idx=2)` أمام ناخب بسجل أطول في دورة أقدم `(term=2, idx=10)`، هل يمنحه الناخب صوته؟ وما ناتج الدالة التالية للحالات الثلاث؟

```rust
// Raft §5.4.1: سجل المرشّح محدَّث على الأقل مثل الناخب إذا كانت دورته الأخيرة أكبر،
// أو تساوت الدورتان وكان فهرسه الأخير أكبر أو مساويًا.
fn is_log_up_to_date(cand: (u64, u64), voter: (u64, u64)) -> bool {
    cand >= voter
}

let cases = [
    ("shorter_newer_term", (3, 2), (2, 10)),
    ("same_term_shorter", (3, 4), (3, 5)),
    ("same_term_equal", (3, 5), (3, 5)),
];
for (label, cand, voter) in cases {
    println!("{label} -> {}", is_log_up_to_date(cand, voter));
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع: **`shorter_newer_term -> true`** ثم **`same_term_shorter -> false`** ثم **`same_term_equal -> true`**.
تقارن الـ Tuple في Rust الحقل الأول (`last_term`) قبل الثاني (`last_idx`) معجميًا؛ لذا تغلب الدورة الأحدث طولَ السجل الأقدم، وعند تساوي الدورة يشترط Raft §5.4.1 أن يكون الفهرس مساويًا أو أكبر لضمان **Leader Completeness**.

</details>

## تحدي

اكتب دالة `honest_overlap(nodes: usize, quorum_a: usize, quorum_b: usize, byzantine: usize) -> Option<usize>` تفحص سلامة تقاطع نصابين (قد يكونان غير متساويين) داخل عنقود من `nodes` عقدة بوجود ما يصل إلى `byzantine` عقدة خبيثة:

- احسب حجم التقاطع الإجباري بمبدأ برج الحمام: `(quorum_a + quorum_b).saturating_sub(nodes)`.
- إذا تجاوز التقاطع `byzantine`، أعد `Some(overlap - byzantine)` كحدّ أدنى مضمون للعقد الصادقة المشتركة؛ وإلّا أعد `None` لاحتمال Split-Brain.
- اختبرها في `main` على عنقود من `6` عقد مع `byzantine = 1` للأزواج `(3, 3)` و `(4, 4)` و `(5, 5)` و `(5, 4)`.

<details>
<summary>الحل المقترح</summary>

```rust
fn honest_overlap(
    nodes: usize,
    quorum_a: usize,
    quorum_b: usize,
    byzantine: usize,
) -> Option<usize> {
    if quorum_a > nodes || quorum_b > nodes {
        return None;
    }
    let overlap = (quorum_a + quorum_b).saturating_sub(nodes);
    overlap.checked_sub(byzantine).filter(|&honest| honest >= 1)
}

fn main() {
    // عنقود من 6 عقد يتحمّل عقدة بيزنطية واحدة (byzantine = 1):
    assert_eq!(honest_overlap(6, 3, 3, 1), None); // تقاطع 0 -> Split-Brain فوري
    assert_eq!(honest_overlap(6, 4, 4, 1), Some(1)); // تقاطع 2 -> عقدة صادقة واحدة على الأقل
    assert_eq!(honest_overlap(6, 5, 5, 1), Some(3)); // نصاب PBFT/HotStuff (n - f = 5)
    assert_eq!(honest_overlap(6, 5, 4, 1), Some(2)); // انقسام غير متماثل آمن
    println!("honest_overlap verified: (6, 5, 5, 1) -> {:?}", honest_overlap(6, 5, 5, 1));
    // honest_overlap verified: (6, 5, 5, 1) -> Some(3)
}
```

- **قاعدة الأمان (Safety):** أي نصابين `q_a` و `q_b` يضمنان عدم تضارب القرارات فقط عندما يحققان `q_a + q_b - n >= f + 1`، لأن طرح `f` عقدة بيزنطية يُبقي عقدة صادقة واحدة على الأقل تشهد على القرار السابق.
- **الموازنة مع الحيوية (Liveness):** رفع النصاب يزيد عدد العقد الصادقة في التقاطع، لكن أي نصاب يتجاوز `n - f` سيتوقف عن التقدم إذا صمتت `f` عقدة في وقت واحد.

</details>

> **مختبر بداية عملي (`Starter Lab`) ومشروع المرحلة:** طبّق `raft_quorum` و `bft_quorum` و `ElectionSafetyTracker` و `seeded_dst_election_trace` في [`ex-04-atomics/src/consensus.rs`](../exercises/ex-04-atomics/src/consensus.rs).
> ثم ابنِ `RaftNode<S>` بالتخزين الدائم (`RaftStorage`) ومحاكي `SimCluster` عبر 30 بذرة في [`ex-04-atomics/src/raft.rs`](../exercises/ex-04-atomics/src/raft.rs)، وأكمل [`ex-04-atomics/src/milestone.rs`](../exercises/ex-04-atomics/src/milestone.rs).

---

- يضمن **Raft (`2f+1`)** سلامة الإجماع عبر تزايد الدورات (`term`)، وحداثة السجل في `RequestVote`، وقاعدة الالتزام في الدورة الحالية (§5.4.2)، وتسييج قراءات القائد (`ReadIndex`).
- اختر **BFT (`3f+1`)** عندما لا تثق بصدق العقد المشاركة.
- طبّق **DST** بعزل `Clock`/`Network`/`Rng` واستخدام `BinaryHeap` و`BTreeMap` داخل محاكي أحادي الخيط لإعادة إنتاج أعطال التزامن حتميًا ضمن حدود بيئة المحاكاة.

**المصادر:** [ورقة Raft (Ongaro & Ousterhout)](https://raft.github.io/raft.pdf)، [أطروحة Raft للدكتوراه — `Pre-Vote` و`InstallSnapshot` (Ongaro)](https://web.stanford.edu/~ouster/cgi-bin/papers/OngaroPhD.pdf)، [ورقة HotStuff BFT (Yin et al.)](https://arxiv.org/abs/1803.05069)، [DDIA Ch. 8–9 (Kleppmann)](https://dataintensive.net/)، [ورقة PBFT (Castro & Liskov)](https://pmg.csail.mit.edu/papers/osdi99.pdf)، [Database Internals (Petrov)](https://www.databass.dev/)، [FoundationDB Simulation & Testing](https://apple.github.io/foundationdb/testing.html)، [TigerBeetle DST (VOPR)](https://docs.tigerbeetle.com/about/vopr/)، [توثيق `turmoil`](https://docs.rs/turmoil) | **السابق:** [4.5 أوقات التشغيل غير المتزامنة (`Tokio`، `smol`، `async-std`)](05-tokio-runtime-patterns-and-pitfalls.md) | **التالي:** [5.1 واجهات الويب و `HTTP`: `Axum`, `hyper`, `reqwest`](../level-05-web-and-databases/01-web-apis-axum-hyper-reqwest.md) | **الدليل:** [دليل المستوى](./README.md)
