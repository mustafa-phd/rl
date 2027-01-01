# 4.6 الإجماع الموزَّع (`Raft`/`BFT`) واختبار المحاكاة الحتمية (`DST`)

**لديك 5 خوادم تخزّن بيانات مهمة؛ كيف تتفق كلها على الترتيب نفسه لكل عملية كتابة حتى لو انقطعت الشبكة فجأةً أو تعطّل أحد الخوادم؟** هذه هي مشكلة **الإجماع الموزَّع** التي تحلّها خوارزميات مثل **`Raft`** (للأعطال العادية) وبروتوكولات **تحمّل الأعطال البيزنطية (`BFT`)** (للعقد الخبيثة). ولأن أعطال الشبكة نادرة ويصعب تكرارها، نختبرها بـ **المحاكاة الحتمية (`DST`)** داخل خيط واحد ببذرة ثابتة.

**خريطة الدرس:** نبدأ من جذر المشكلة بتعريف ثلاث ركائز أساسية قبل أي قاعدة معقّدة: **القائد (`Leader`)**، **الدورة (`Term`)**، و**النصاب (`Quorum`)**. ثم نطبّق قواعد **خوارزمية الإجماع (`Raft`)** الأساسية، ثم نبني نواة المحاكاة الحتمية (`DST`) القابلة لإعادة الإنتاج ببذرة واحدة. ونختم بقسم متقدم اختياري لـ `ReadIndex` و**التصويت المسبق (Pre-Vote)** و`InstallSnapshot` و`HotStuff BFT`.

---

## مثال عملي: جذر الإجماع الموزَّع — القائد (`Leader`)، الدورة (`Term`)، والنصاب (`Quorum`)

إذا سمحت لكل خادم بقبول أوامر الكتابة بمفرده، فستختلف السجلات بين الخوادم عند انقطاع الشبكة وتفسد البيانات (**Split-Brain**).

تخيّل مجلس إدارة من 5 أعضاء يصوّتون على قرارات الشركة:
- **القائد (`Leader`):** رئيس جلسة واحد فقط يرتّب القرارات ويمليها على البقية؛ فيختفي التضارب ما دام هناك رئيس واحد.
- **الدورة (`Term`):** رقم انتخابي متزايد (`1، 2، 3...`) يعمل كساعة منطقية؛ إذا وصلتك رسالة من رئيس يحمل رقم دورة أقدم تتجاهلها فورًا لأن فترته انتهت.
- **النصاب (`Quorum`):** أغلبية صارمة (`n / 2 + 1`، أي 3 من 5، و2 من 3، و**1 من 1** في العنقود أحادي العقدة). أي أغلبيتين في المجلس تتقاطعان حتمًا في عضو واحد على الأقل، فيستحيل انتخاب رئيسين في الدورة نفسها.

عند الحالة الحدية **`nodes == 1`** تحقق العقدة الوحيدة النصاب الذاتي فور تصويتها لنفسها (`1 >= majority_size(1)`) دون انتظار أقران غير موجودين؛ لذلك تفحص [`election.rs`](../examples/level-04-tokio/src/raft_dst/node/election.rs) (`RaftNode::start_pre_vote` و`RaftNode::start_election`) شرط `reached_quorum` مباشرةً بعد صوت العقدة فتنتقل فورًا من التصويت المسبق إلى الانتخاب ثم القيادة.

يوضّح المثال التالي حساب النصاب شاملًا العنقود أحادي العقدة وتثبيت قاعدة قائد واحد لكل دورة:

```rust
use std::collections::BTreeMap;
const fn majority_size(nodes: usize) -> usize {
    nodes / 2 + 1
}
fn record_leader(leaders: &mut BTreeMap<u64, usize>, term: u64, leader: usize) -> bool {
    *leaders.entry(term).or_insert(leader) == leader
}
assert_eq!(majority_size(1), 1); // الحالة الحدية: العقدة الوحيدة تحقق النصاب الذاتي بصوتها
assert_eq!(majority_size(3), 2);
assert_eq!(majority_size(5), 3);
let self_votes = 1usize;
assert!(self_votes >= majority_size(1));
let mut leaders = BTreeMap::new();
assert!(record_leader(&mut leaders, 1, 0));
assert!(!record_leader(&mut leaders, 1, 2)); // رفض قائد ثانٍ في الدورة 1 نفسها
println!("quorum_1={} quorum_5={}", majority_size(1), majority_size(5));
// quorum_1=1 quorum_5=3
```

الضمان الرياضي هنا هو تقاطع الأغلبية الصارمة (`2 * majority_size(nodes) > nodes`) الذي يصدق على `nodes == 1` (`2 * 1 > 1`) كما يصدق على `3` و`5`، فيمنع وجود نصابين منفصلين في آنٍ واحد دون تعليق العنقود أحادي العقدة بانتظار أقران غير موجودين؛ وتكشف `record_leader` فورًا أي انتهاك لـ **أمان الانتخاب (`Election Safety`)** برفض تسجيل قائد ثانٍ في الدورة `term` نفسها داخل `BTreeMap`.

### خطأ قريب (Near-Miss): تعريف النصاب بـ `n / 2` في عنقود زوجي

في عنقود من 4 عقد، النصاب `4 / 2 = 2` يسمح لنصفي الشبكة المنقسمة بانتخاب قائدين في الدورة نفسها:

```rust
// ❌ [runtime] النصاب n / 2 في عنقود من 4 عقد يسمح بانقسام القيادة (Split-Brain)
let n_nodes = 4usize;
let broken_quorum = n_nodes / 2;
let partitions = [vec![0usize, 1], vec![2, 3]];
let mut leaders_in_term_1 = 0;
for part in &partitions {
    if part.len() >= broken_quorum {
        leaders_in_term_1 += 1;
    }
}
assert!(leaders_in_term_1 <= 1, "Split-Brain: leaders={leaders_in_term_1}");
```

ينفجر هذا التأكيد لأن كل نصف شبكة (`2` عقدة) استوفى شرط النصاب الخاطئ `4 / 2 = 2` وانتخب قائدًا مستقلًا؛ واستبداله بـ `n / 2 + 1 = 3` يمنع انقسام القيادة تمامًا.

---

## 1. قواعد `Raft` الأساسية (رفض القديم، تنحية المرشّح، والالتزام الآمن)

كيف تتعامل العقدة مع رسائل متأخرة من دورة قديمة، ومتى يعتبر القائد أن مدخلًا في السجل أصبح نهائيًا (`Committed`) لا يمكن التراجع عنه؟

الأمر أشبه بحكم مباراة يرفض أي بطاقة من شوط سابق (رفض الدورة الأقدم)، وإذا ظهر رئيس الجلسة الشرعي يتنحّى المرشّح المنافس فورًا. ولا يُعتمد القرار رسميًا إلا بعد أن يوقّع عليه النصاب **في الدورة الحالية** (قاعدة `Raft §5.4.2`). يوضّح المثال التالي رفض الدورة المتأخرة وتنحية `Candidate` في الدورة نفسها:

```rust,lib
pub enum Role {
    Follower,
    Candidate,
}
pub fn on_append_req(
    term: &mut u64, role: &mut Role, deadline: &mut u64,
    req_term: u64, log_terms: &[u64], prev_idx: usize, prev_term: u64, now: u64,
) -> bool {
    if req_term < *term {
        return false;
    }
    *term = req_term;
    *role = Role::Follower;
    *deadline = now + 15;
    log_terms.get(prev_idx).copied() == Some(prev_term)
}
```

يحفظ فحص `if req_term < *term` رتابة الدورات برفض أي رسالة قديمة دون لمس حالة العقدة أو مهلتها؛ أمّا عند وصول `req_term >= *term` فتفرض قاعدة `Raft` تنحّي `Candidate` فورًا إلى `Role::Follower` وتجديد `*deadline = now + 15`، مع التحقق المباشر من اتساق السجل المحلي عبر `log_terms.get(prev_idx).copied() == Some(prev_term)` بدل الوثوق بقيمة `bool` خام.

ومع طول عمر العنقود، لا تكفي قواعد السلامة المنطقية وحدها إذا ظلّت خرائط السجل أو الأصوات تنمو في الذاكرة بلا سقف تحت طوفان رسائل خصومي:
- **سقف سجلّ العقدة (`max_log_entries`):** قبل قبول اقتراح جديد أو إلحاق مدخلات جديدة، تُفحص السعة المتاحة بعد أي اقتطاع للمدخلات المتعارضة؛ فإن تجاوز الطول الجديد السقف (قبل تفريغ السجل بضغط اللقطات)، تُرفض العملية مغلقًا دون تعديل السجل.
- **سقف جدول الدورات (`max_terms`):** عند تسجيل قائد دورة في `BTreeMap`، تبقى الدورات المسجّلة مسبقًا خاضعةً لفحص تعارض القادة دائمًا، بينما يُرفض إدراج دورة جديدة بعد بلوغ السقف حتى لا يستهلك طوفان الانتخابات الذاكرة.
- **تقييد كاشف الازدواجية في `BFT` وتقليم `O(log N + K)`:** يفرض [`EquivocationDetector`](../examples/level-04-tokio/src/bft_dst/types.rs) سقفَين صريحَين (`max_seen_votes` و`max_evidences`) مع حصر `flagged_byzantine` بـ `SignerSet::MAX_NODES` لرفض الفيضان مغلقًا.
  - **مفتاح `View` أولًا:** يرتّب `seen_votes` مفتاحه في `BTreeMap` على هيئة `(View, ReplicaId, Phase)` فتتجمع الجولات القديمة في بادئة متصلة تقتطعها `prune_before_view` عبر `BTreeMap::split_off` بزمن `O(log N + K)` بدل مسح `O(N)`.

> **مختبر بداية عملي:** طبّق سقف السجل (`RaftError::LogCapacityExceeded`) في [`exercises/ex-04-atomics/src/raft.rs`](../exercises/ex-04-atomics/src/raft.rs) وسقف الدورات (`ElectionSafetyError::CapacityExceeded`) في [`exercises/ex-04-atomics/src/consensus.rs`](../exercises/ex-04-atomics/src/consensus.rs).

---

## 2. المحاكاة الحتمية (`DST`): اختبار آلاف الأعطال في ملي ثوانٍ

اختبارات الشبكة الحقيقية بطيئة وغير متكررة؛ لو ظهر خطأ نادر عند تأخر حزمة 12 مللي ثانية، لن تستطيع إعادة إنتاجه لتصحيحه.

بدل اختبار الطائرة في عاصفة حقيقية لا تتكرر، يضعها المهندسون في جهاز محاكاة رقمي تحكمه بذرة واحدة (`seed = 42`). كلما أعدت تشغيل البذرة `42` تتكرر العاصفة نفسها بالترتيب نفسه بالضبط، فتصلح العطل وتتحقق منه بثقة. إليك طابور أحداث زمني مرتّب ومولّد حتمي ببذرة ثابتة:

```rust
use std::cmp::Reverse;
use std::collections::BinaryHeap;

fn run_schedule(mut seed: u64) -> Vec<(u64, u64, &'static str)> {
    let mut queue = BinaryHeap::new();
    let mut seq = 0u64;
    for tag in ["vote", "hb", "append", "ack"] {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let roll = seed >> 32;
        if roll % 100 >= 20 {
            seq += 1;
            queue.push(Reverse((10 + roll % 4, seq, tag)));
        }
    }
    std::iter::from_fn(|| queue.pop().map(|Reverse(event)| event)).collect()
}

assert_eq!(run_schedule(42), run_schedule(42));
```

تتحقّق الحتمية الكاملة في `run_schedule` بفضل قرارين تصميميين: ترتيب الأحداث زمنيًا عبر `BinaryHeap<Reverse<(at, seq, tag)>>` مع `seq` لفك التعادل، وتوليد إسقاط الحزم والتأخير من بذرة واحدة `seed = 42`.

كما يستبدل التنفيذ الإنتاجي `HashMap` بـ **`BTreeMap`** ويعزل الساعة والشبكة خلف سمات (`TickClock`/`Network`/`Rng` في [`sim_kernel.rs`](../examples/level-04-tokio/src/raft_dst/sim_kernel.rs)) حتى يعمل كود البروتوكول نفسه في الإنتاج والمحاكاة دون تغيّر ترتيب التكرار.

> **مختبر عملي كامل:** جرّب [`dst_primitives.rs`](../examples/level-04-tokio/src/dst_primitives.rs) (`NodeSet` وسقف `MAX_NODES`) و [`raft_dst.rs`](../examples/level-04-tokio/src/raft_dst.rs) و [`bft_dst.rs`](../examples/level-04-tokio/src/bft_dst.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-04-tokio` و `cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example raft_dst_sim`.

---

## لماذا يعمل هكذا ومتى يتوقف؟

يلخّص الجدول التالي الفروق الجوهرية بين بروتوكولات تحمّل أعطال التوقّف (**`CFT`** — *Crash Fault Tolerance* مثل `Raft`) وبروتوكولات تحمّل الأعطال البيزنطية (**`BFT`**) لمساعدتك على اختيار النموذج المناسب لبيئة الثقة:

| المعيار | **خوارزمية الإجماع (Raft)** (`etcd` / `TiKV`) | **BFT** (التسامح العملي `PBFT` / `HotStuff`) |
| --- | --- | --- |
| **نموذج الأعطال** | أعطال توقّف وانقطاع شبكة فقط (`CFT`) | عقد خبيثة قد تزوّر أو تناقض رسائلها |
| **الحد الأدنى لتحمّل `f` عطلًا** | `2f + 1` (3 لتحمّل 1، و 5 لتحمّل 2) | `3f + 1` (4 لتحمّل عقدة خبيثة واحدة) |
| **الاستخدام الأنسب** | قواعد البيانات والتنسيق الداخلي الموثوق | الشبكات المفتوحة وبيئات انعدام الثقة |

---

## قسم متقدم يمكن تخطيه: `ReadIndex`، **Pre-Vote**، `InstallSnapshot`، و `HotStuff BFT`

> هذا القسم يجمع التحصينات الإنتاجية العميقة لـ Raft و BFT؛ يمكنك تخطيه في القراءة الأولى والعودة إليه عند بناء عنقود حقيقي.

- **تسييج القراءات (`ReadIndex`):** قد يظن قائد معزول أنه ما زال قائدًا ويعيد بيانات قديمة. لضمان **الخطّية (`Linearizability`)** يلزم: (1) إلحاق مدخل `No-Op` عند الانتخاب وتأكيده بنصاب، (2) تأكيد القيادة بنبضة `AppendEntries` من أغلبية في الدورة نفسها، (3) انتظار تطبيق آلة الحالات حتى `read_index`.
- **التصويت المسبق (Pre-Vote):** يمنع تابعًا معزولًا من رفع `term` مرارًا وإجبار قائد سليم على التنحّي عند التئام الشبكة؛ يدخل التابع حالة `PreCandidate` ويستطلع الأغلبية قبل رفع `term`.
- **ضغط السجل (`InstallSnapshot`):** يقصّ السجل عند `(snapshot_index, snapshot_term)`؛ وإذا تأخر تابع لما قبل اللقطة يرسل القائد اللقطة دفعة واحدة ثم يواصل بـ `AppendEntries`.
- **ديمومة الحالة وتغيير العضوية:** يجب تثبيت `(current_term, voted_for, log)` على القرص (`fsync`) قبل الردّ على أي استدعاء إجراء بعيد (`RPC`)؛ ولتغيير عضوية العنقود نستخدم `Joint Consensus` (`C_old,new` ثم `C_new`) أو تغيير عقدة واحدة كل مرة.
- **تكامل `DST` مع `turmoil` و `Jepsen`:** استخدم `turmoil` لمحاكاة مهام `Tokio` الحقيقية، و `Jepsen` (`Knossos`/`Elle`) لاختبار الثنائيات على شبكة وقرص حقيقيين؛ وتذكّر إعادة الأخطاء كقيم `Result` مكتوبة بدل `panic!` ليتمكن المحاكي من تسجيل البذرة الفاشلة.

### خريطة وحدات `raft_dst` و`bft_dst`

- **نواة المحاكاة (`raft_dst`):** تعزل [`sim_kernel.rs`](../examples/level-04-tokio/src/raft_dst/sim_kernel.rs) (`SimClock` و`NodeId` و`Network` و`SimNetwork` و`SimRng` و`FaultConfig` و`NetworkStats`) الساعة والشبكة الحتمية.
- **العنقود ومولّد العشوائية:** يدير [`cluster.rs`](../examples/level-04-tokio/src/raft_dst/cluster.rs) (`SimCluster` و`TraceEvent` و`InvariantViolation`) العنقود وفحص الثوابت بمولّد `SplitMix64` من [`examples/rl-test-utils/src/lib.rs`](../examples/rl-test-utils/src/lib.rs).
  - **ساعة النبضات المشتركة (`ttl-store`):** تعيد `sim_kernel.rs` تصدير سمة النبضات الرتيبة `TickClock` (`now(&self) -> u64`) من [`examples/ttl-store/src/clock.rs`](../examples/ttl-store/src/clock.rs) لعزل نبضات المحاكاة الحتمية، بدل الساعة الجدارية القابلة للفشل `Clock`.
- **آلة حالة عقدة Raft:** تقسّم [`node.rs`](../examples/level-04-tokio/src/raft_dst/node.rs) (`RaftNode`) الأنواع في [`node/types.rs`](../examples/level-04-tokio/src/raft_dst/node/types.rs) (`LogEntry` و`LogPayload` و`PreVoteRequest` و`RequestVote` و`Rpc`).
  - **الانتخاب والنسخ:** يدير [`node/election.rs`](../examples/level-04-tokio/src/raft_dst/node/election.rs) `start_pre_vote` و`begin_read_fence`، ويتولى [`node/replication.rs`](../examples/level-04-tokio/src/raft_dst/node/replication.rs) `on_tick` و`handle_rpc`.

#### وحدات الإجماع البيزنطي (`bft_dst`)

- **إدارة العنقود (`bft_dst.rs`):** يدير [`bft_dst.rs`](../examples/level-04-tokio/src/bft_dst.rs) عنقود `BftCluster` وحدّ `MIN_NODES` وتمرير سقوف الكاشف عبر `try_new` و`try_new_with_detector_limits`.
- **أنواع رسائل الإجماع (`bft_dst/types.rs`):** تفصل [`bft_dst/types.rs`](../examples/level-04-tokio/src/bft_dst/types.rs) أنواع `ReplicaId` و`View` و`BlockId` و`Phase` و`Proposal` و`Vote` و`QuorumCertificate`.
- **كاشف الازدواجية (`EquivocationDetector`):** يفرض سقفَي `DEFAULT_MAX_SEEN_VOTES` و`DEFAULT_MAX_EVIDENCES` و`EquivocationEvidence` مع مفتاح `seen_votes` لتقليم `prune_before_view` بـ `split_off` بزمن `O(log N + K)`.
- **حالة النسخة (`bft_dst/replica.rs`):** تعرّف [`bft_dst/replica.rs`](../examples/level-04-tokio/src/bft_dst/replica.rs) أنواع `BftReplica` و`ReplicaBehavior` و`ViewOutcome` و`InlineQcs` و`InlineQcsIntoIter`.
- **التحقّق غير المشروط من `justify_qc`:** عند استدعاء `vote_prepare` تتحقّق النسخة من أي شهادة نصاب مرفقة `justify_qc` بلا شرط قبل فحص `locked_qc`، فتفحص مطابقة العنقود بـ `matches_cluster` ورتابة الجولة وتطابق الكتلة لمنع تمرير شهادة مزوّرة.

---

## خطأ شائع

> **الخطأ:** استخدام `HashMap` للتكرار على العقد أو الرسائل داخل محاكي `DST` مع افتراض أن التشغيل سيبقى حتميًا.
> **التصحيح:** يولّد `HashMap` بذرة `SipHash` مختلفة في كل تشغيل فتكسر الحتمية؛ استخدم `BTreeMap` و `BTreeSet` و `BinaryHeap` و `Vec` في كل محاكاة حتمية.

## توقّع النتيجة

وفق قيد الانتخاب في **Raft §5.4.1**، إذا تقدّم مرشّح بسجل أقصر لكنه يحمل دورة أحدث `(term=3, idx=2)` أمام ناخب بسجل أطول في دورة أقدم `(term=2, idx=10)`، ما ناتج الدالة التالية للحالات الثلاث؟

```rust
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

سيطبع **`shorter_newer_term -> true`** ثم **`same_term_shorter -> false`** ثم **`same_term_equal -> true`**.
تقارن الصفوف (`Tuple`) في Rust الحقل الأول (`last_term`) قبل الثاني (`last_idx`)؛ لذا تغلب الدورة الأحدث طولَ السجل الأقدم، وعند تساوي الدورة يشترط بروتوكول Raft أن يكون الفهرس مساويًا أو أكبر.

</details>

## تحدي

اكتب دالة `honest_overlap(nodes: usize, quorum_a: usize, quorum_b: usize, byzantine: usize) -> Option<usize>` تحسب الحدّ الأدنى المضمون للعقد الصادقة المشتركة بين نصابين داخل عنقود من `nodes` عقدة بوجود `byzantine` عقدة خبيثة (`overlap = quorum_a.saturating_sub(nodes - quorum_b)`، ثم طرح `byzantine` وإرجاع `Some` فقط إن بقي `>= 1`). اختبرها على عنقود من `6` عقد مع `byzantine = 1`.

<details>
<summary>الحل المقترح</summary>

```rust
fn honest_overlap(
    nodes: usize, quorum_a: usize, quorum_b: usize, byzantine: usize,
) -> Option<usize> {
    if quorum_a > nodes || quorum_b > nodes {
        return None;
    }
    let overlap = quorum_a.saturating_sub(nodes - quorum_b);
    overlap.checked_sub(byzantine).filter(|&honest| honest >= 1)
}
assert_eq!(honest_overlap(6, 3, 3, 1), None);
assert_eq!(honest_overlap(6, 4, 4, 1), Some(1));
assert_eq!(honest_overlap(6, 5, 5, 1), Some(3));
assert_eq!(honest_overlap(6, 5, 4, 1), Some(2));
println!("honest_overlap=(6,5,5,1)->{:?}", honest_overlap(6, 5, 5, 1));
// honest_overlap=(6,5,5,1)->Some(3)
```

يتحقق ثابت الأمان البيزنطي فقط إذا بقي بعد طرح `byzantine` من التقاطع الأدنى `quorum_a.saturating_sub(nodes - quorum_b)` عقدة صادقة واحدة على الأقل، ولذلك ترفض `honest_overlap` الحالة `(6, 3, 3, 1)` بـ `None` وتعيد `Some(3)` للحالة `(6, 5, 5, 1)`.

</details>

> **مختبر بداية عملي (`Starter Lab`) ومشروع المرحلة:** طبّق `raft_quorum` و `bft_quorum` و `ElectionSafetyTracker` و `seeded_dst_election_trace` في [`ex-04-atomics/src/consensus.rs`](../exercises/ex-04-atomics/src/consensus.rs).
> ثم ابنِ `RaftNode<S>` بالتخزين الدائم (`RaftStorage`) وفهارس `usize` وسجل `VecDeque<LogEntry>` وحقن الساعة والشبكة والعشوائية وسجل التتبّع في `start_election` مع محاكي `SimCluster` عبر 30 بذرة في [`ex-04-atomics/src/raft.rs`](../exercises/ex-04-atomics/src/raft.rs)، وأكمل [`ex-04-atomics/src/milestone.rs`](../exercises/ex-04-atomics/src/milestone.rs).

---

- يقوم **Raft (`2f+1`)** على ثلاث ركائز: قائد واحد لكل دورة (`Term`)، أغلبية متقاطعة (`Quorum = n/2 + 1`)، والالتزام الآمن في الدورة الحالية.
- اختر **BFT (`3f+1`)** عندما لا تثق بصدق العقد المشاركة.
- طبّق **DST** بعزل الساعة والشبكة والعشوائية واستخدام `BinaryHeap` و `BTreeMap` لإعادة إنتاج أعطال التزامن حتميًا ببذرة واحدة.

**المصادر:** [ورقة Raft (Ongaro & Ousterhout)](https://raft.github.io/raft.pdf)، [أطروحة Raft للدكتوراه — `Pre-Vote` و `InstallSnapshot` (Ongaro)](https://web.stanford.edu/~ouster/cgi-bin/papers/OngaroPhD.pdf)، [ورقة HotStuff BFT (Yin et al.)](https://arxiv.org/abs/1803.05069)، [DDIA Ch. 8–9 (Kleppmann)](https://dataintensive.net/)، [ورقة PBFT (Castro & Liskov)](https://pmg.csail.mit.edu/papers/osdi99.pdf)، [Database Internals (Petrov)](https://www.databass.dev/)، [FoundationDB Simulation & Testing](https://apple.github.io/foundationdb/testing.html)، [TigerBeetle DST (VOPR)](https://docs.tigerbeetle.com/about/vopr/)، [توثيق `turmoil`](https://docs.rs/turmoil) | **السابق:** [4.5ب طوابير المهام الدائمة وعمّال الإغلاق الآمن (`Transactional Outbox` و `WAL`)](05b-durable-queues-and-graceful-workers.md) | **التالي:** [5.1 واجهات الويب و `HTTP`: `Axum`, `hyper`, `reqwest`](../level-05-web-and-databases/01-web-apis-axum-hyper-reqwest.md) | **الدليل:** [دليل المستوى](./README.md)
