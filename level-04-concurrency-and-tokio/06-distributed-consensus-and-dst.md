# 4.6 الإجماع الموزَّع (`Raft`/`BFT`) واختبار المحاكاة الحتمية (`DST`)

الأنظمة الموزَّعة تفشل بطرق نادرة يصعب تكرارها (انقسام شبكة، تأخير رسائل، انحراف ساعات)؛ لذلك تجمع هندسة النظم عالية الموثوقية بين **خوارزميات الإجماع** (**Raft** للأعطال غير الخبيثة و**BFT** للأعطال البيزنطية) و**اختبار المحاكاة الحتمية (`Deterministic Simulation Testing` - DST)** الذي يستبدل الشبكة والساعة والعشوائية بنسخٍ مُحاكاة تحكمها **بذرة رقمية واحدة (`seed`)**، فيُعيد إنتاج أعقد أخطاء التزامن بنسبة 100%.

## مثال عملي: محاكاة حتمية لانتخاب قائد (`Raft Quorum`) مع بذرة قابلة لإعادة الإنتاج

```rust
// مولّد عشوائي حتمي بسيط (LCG) — نفس البذرة تنتج نفس سيناريو الأعطال دائمًا
struct SimRng(u64);
impl SimRng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
        self.0
    }
    fn chance(&mut self, percent: u64) -> bool { (self.next_u64() % 100) < percent }
}

#[derive(Debug, Default)]
struct Node { term: u64, voted_for: Option<usize>, is_leader: bool }

// محاكاة جولة انتخاب على شبكة غير موثوقة (قد تسقط 30% من الرسائل!)
fn simulate_election(seed: u64, n_nodes: usize) -> usize {
    let mut rng = SimRng(seed);
    let mut nodes: Vec<Node> = (0..n_nodes).map(|_| Node::default()).collect();
    let quorum = n_nodes / 2 + 1;

    for candidate in 0..n_nodes {
        let term = 1;
        let mut votes = 0;
        for voter in 0..n_nodes {
            // محاكاة سقوط الحزم (Packet Drop) بشكل حتمي حسب البذرة
            if voter != candidate && rng.chance(30) { continue; }
            if nodes[voter].voted_for.is_none() && nodes[voter].term <= term {
                nodes[voter].term = term;
                nodes[voter].voted_for = Some(candidate);
                votes += 1;
            }
        }
        if votes >= quorum {
            nodes[candidate].is_leader = true;
        }
    }
    let leaders = nodes.iter().filter(|n| n.is_leader).count();
    // ثابت أمان Raft (Election Safety): يستحيل وجود أكثر من قائد في نفس الدورة (Term)!
    assert!(leaders <= 1, "انتهاك أمان الإجماع عند البذرة {seed}: leaders={leaders}");
    leaders
}

fn main() {
    let mut elected_runs = 0;
    for seed in 1..=200 {
        elected_runs += simulate_election(seed, 5);
    }
    println!("DST verified 200 deterministic seeds | elected_runs={elected_runs}");
}
```

### محاكاة شبكة ووقت في Tokio (`turmoil` / `madsim`)

```rust
// [خارجي: يتطلب turmoil = "0.6" أو tokio مع ميزة test-util]
// let mut sim = turmoil::Builder::new()
//     .simulation_duration(Duration::from_secs(60))
//     .fail_rate(0.1) // إسقاط 10% من الحزم أو عزل عقدة بـ sim.partition("node-a", "node-b")
//     .build();
// // يعمل المحاكي في خيط واحد وبساعة افتراضية (Virtual Clock): ساعات من الزمن الحقيقي تُختبر في ملي ثوانٍ!
```

### خطأ قريب (Near-Miss)

```rust
struct Node { id: usize }

// ❌ محاولة استعارة عنصرين قابلين للتعديل من نفس المصفوفة في آنٍ واحد أثناء محاكاة إرسال رسالة
fn send_msg(nodes: &mut [Node], from: usize, to: usize) {
    let src = &mut nodes[from];
    let dst = &mut nodes[to]; // خطأ ترجمة E0499: استعارتان &mut متزامنتان لـ `nodes`!
    let _ = (src.id, dst.id);
}

fn main() {}
```

**لماذا يفشل؟** المترجم لا يعلم إن كان `from == to`؛ لو تساويا لحصلت على مرجعين `&mut` لنفس العقدة (UB). في محاكيات DST نمرّر الرسائل عبر **طابور أحداث (`VecDeque<Event>`)** أو نستخدم `nodes.split_at_mut(...)` بدل تعديل عقدتين مباشرةً.

## مقارنة: **Raft** مقابل **BFT** ودور **DST**

| المعيار | **Raft** (مثل etcd / TiKV) | **BFT** (مثل Tendermint / HotStuff) |
| --- | --- | --- |
| **نموذج الأعطال** | **Crash-Fault Tolerant (CFT):** العقد قد تتعطل أو تنفصل لكنها لا تكذب | **Byzantine Fault Tolerant:** حتى العقد المخترَقة قد تزوّر رسائل متناقضة |
| **الحد الأدنى للعقد لتحمّل `f` عطلًا** | **`2f + 1`** (مثلًا 3 عقد لتحمّل عطل 1، و5 لتحمّل 2) | **`3f + 1`** (مثلًا 4 عقد لتحمّل عقدة خبيثة واحدة) |
| **التكلفة والاستخدام** | أسرع وأبسط — قواعد البيانات وأنظمة التخزين الداخلية | جولات تواقيع تشفيرية أكثر — الشبكات المفتوحة وبيئات انعدام الثقة |

- **قاعدة DST الذهبية (FoundationDB / TigerBeetle):** اعزل الإدخال/الإخراج والوقت والعشوائية خلف سمات (`trait Clock`, `trait Network`, `trait Rng`)؛ هكذا يشتغل **نفس كود الإنتاج** في المحاكي الحتمي بخيط واحد دون أي تعديل!

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يتفوق DST على اختبارات التكامل التقليدية؟** اختبار شبكة حقيقي بطيء وغير قابل للتكرار؛ أما DST فيضغط **أيامًا من انقطاعات الشبكة وإعادة التشغيل** في ثوانٍ، وإذا فشل ثابت أمان (`assert!`) عند البذرة `seed=42917`، يمكنك تشغيل نفس البذرة مرارًا في المنقّح حتى تُصلح الخطأ جذريًا.
- **ما الذي يكسر حتمية DST؟** استدعاء `SystemTime::now()` أو `HashMap` ببذرة عشوائية أو `thread::spawn` غير مُجدول؛ استبدل `HashMap` بـ **`BTreeMap`** (ترتيب حتمي دائمًا!) والوقت بـ **ساعة افتراضية (`u64` ticks)**.

## خطأ شائع

> **الخطأ:** استخدام `HashMap` للتكرار على العقد داخل محاكي DST مع افتراض أن التشغيل حتمي.
> **التصحيح:** `HashMap` في Rust يولّد بذرة عشوائية جديدة لـ `SipHash` في كل تشغيل، مما يغيّر ترتيب إرسال الرسائل ويكسر إعادة الإنتاج! استخدم **`BTreeMap`** أو `Vec` المفهرس في كل كود محاكاة حتمي.

## توقّع النتيجة

في نظام Raft مكوّن من **4 عقد**، ما حجم النصاب (`Quorum`) اللازم لانتخاب قائد، وما أقصى عدد عقد يمكن أن تتعطل دون توقف النظام؟

```rust
fn raft_quorum(n: usize) -> (usize, usize) {
    let quorum = n / 2 + 1;
    let max_faults = n - quorum;
    (quorum, max_faults)
}

fn main() {
    println!("n=3 -> {:?} | n=4 -> {:?} | n=5 -> {:?}", raft_quorum(3), raft_quorum(4), raft_quorum(5));
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع: **`n=3 -> (2, 1) | n=4 -> (3, 1) | n=5 -> (3, 2)`**.
لاحظ لماذا تكون عناقيد Raft **فردية دائمًا (3، 5، 7)**: عنقود من 4 عقد يتحمّل عطلًا واحدًا فقط مثل عنقود من 3 عقد، لكنه يحتاج 3 أصوات بدل 2 (أبطأ وأقل توفرًا)!

</details>

## تحدي

اكتب دالة `bft_quorum(n: usize) -> Option<(usize, usize)>` تحسب `(quorum, max_byzantine_faults)` لنظام BFT حيث `f = (n - 1) / 3` و `quorum = 2 * f + 1` (وتعيد `None` إذا كان `n < 4`)، ثم تحقّق في `main` من القيم لـ `n = 3, 4, 7, 10`.

<details>
<summary>الحل المقترح</summary>

```rust
fn bft_quorum(n: usize) -> Option<(usize, usize)> {
    if n < 4 { return None; }
    let f = (n - 1) / 3;
    let quorum = 2 * f + 1;
    Some((quorum, f))
}

fn main() {
    assert_eq!(bft_quorum(3), None);
    assert_eq!(bft_quorum(4), Some((3, 1)));
    assert_eq!(bft_quorum(7), Some((5, 2)));
    assert_eq!(bft_quorum(10), Some((7, 3)));
    println!("bft_quorum verified: n=7 -> {:?}", bft_quorum(7));
}
```

</details>

---

- اختر **Raft (`2f+1`)** للأنظمة الداخلية الموثوقة، و**BFT (`3f+1`)** عندما قد تكون بعض العقد خبيثة.
- طبّق **DST** بعزل الساعة والشبكة والعشوائية خلف سمات (`traits`) والتحكم فيها ببذرة واحدة (`seed`) قابلة لإعادة الإنتاج.
- استخدم **`BTreeMap`** بدل `HashMap` داخل المحاكي لضمان حتمية 100% في ترتيب الأحداث.

**المصادر:** ورقة Raft (Ongaro & Ousterhout)، هندسة الاختبار في FoundationDB و TigerBeetle، توثيق `turmoil` و `madsim` | **التالي:** [5.1 تخطيط الذاكرة ومحلية الذاكرة المخبئية](../level-05-performance-profiling-simd/01-memory-layout-and-cache-locality.md)
