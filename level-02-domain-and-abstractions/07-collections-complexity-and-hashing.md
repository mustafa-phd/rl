# 2.7 هياكل البيانات، التعقيد الخوارزمي (`Big-O`)، والتجزئة الآمنة (`SipHash`)

عند تخزين البيانات والبحث فيها، لا يكفي أن يعمل الكود؛ اختيار هيكل البيانات المناسب من `std::collections` يحسم السرعة والأمان معًا: **`Vec`** افتراضيًا للقوائم، **`VecDeque`** للطوابير، **`HashMap`/`HashSet`** للبحث السريع بمتوسط `O(1)` مع حماية ضد هجمات التصادم، **`BTreeMap`/`BTreeSet`** للبيانات المرتّبة واستعلامات المجال، و **`BinaryHeap`** لطوابير الأولوية.

**خريطة الدرس:** نبدأ بـ `HashMap` وواجهة `Entry API`، ثم الهياكل المرتّبة والطوابير (`BTreeMap`/`BTreeSet`، `VecDeque`، `BinaryHeap`) في **مثال عملي**، ثم عقد **`Borrow<Q>`** للبحث دون تخصيص ذاكرة، ثم **سقوف السعة المغلقة** لحماية الخرائط من استنزاف الذاكرة (`OOM DoS`)، ونختم بقسم متقدم اختياري حول تصميم `SwissTable` و `BTreeMap` ودفاع `SipHash-1-3` وتبديل دالة التجزئة (`Hasher`).

## 1. `HashMap` وواجهة `Entry API`: التحديث ببحث واحد

**المشكلة في جملة:** كيف تُحدّث عدّاد كلمة داخل خريطة (`HashMap`) دون البحث عن المفتاح مرتين (`contains_key` ثم `insert`)؟

**تشبيه حسي واضح:** واجهة **`Entry API`** مثل **عامل مكتبة يفتح درج البطاقة مرة واحدة**: إن وجد البطاقة زاد الرقم عليها، وإن لم يجدها وضع بطاقة جديدة بقيمة `0` وزادها — كل ذلك بفتح الدرج مرة واحدة فقط.

**كود قصير:** تُرجع `freq.entry(word).or_insert(0)` مرجعًا حصريًا `&mut u32` لقيمة الخانة ببحث تجزئة واحد:

```rust
let mut freq: std::collections::HashMap<&str, u32> = std::collections::HashMap::new();
for word in ["rust", "sys", "rust", "sec", "rust"] {
    *freq.entry(word).or_insert(0) += 1;
}
println!("rust={}", freq["rust"]);
// rust=3
```

تحسب `freq.entry(word)` موقع المفتاح في الجدول مرة واحدة فقط، ثم تعيد `.or_insert(0)` مرجعًا حصريًا `&mut u32` إلى القيمة الحالية أو المُدرجة للتو، فيفكّ `*` المرجع ليضيف `1` مباشرةً في المكان بزمن متوقّع `O(1)`.

### خطأ قريب (Near-Miss): استخدام `f64` كمفتاح في `HashMap`

تشترط `HashMap` أن يحقق المفتاح `Eq + Hash`؛ ولأن أعداد الفاصلة العائمة (`f64`) لا تحقق `Eq` (بسبب `NaN != NaN`)، يرفض المترجم استخدامها كمفتاح:

```rust
// ❌ استخدام f64 كمفتاح في HashMap
let mut scores: std::collections::HashMap<f64, &str> = std::collections::HashMap::new();
scores.insert(9.5, "alice"); // خطأ ترجمة E0599: `f64` لا يطبّق `Eq` ولا `Hash`
```

**لماذا يفشل؟** لأن `NaN != NaN` يخرق شرط المساواة الكاملة `Eq` فيفسد جدول التجزئة؛ استخدم أعدادًا صحيحة مُقاسة (مثل السنتات `u64`).

## 2. الترتيب الحتمي (`BTreeMap`/`BTreeSet`)، الطوابير (`VecDeque`)، والأولوية (`BinaryHeap`)

- **`BTreeMap` و `BTreeSet`:** تحفظان العناصر مرتّبةً دائمًا وتدعمان استعلامات المجال (`.range(1..=1024)`) بزمن `O(log n)`.
- **`VecDeque`:** طابور حقيقي يدعم `push_back` و `pop_front` بمتوسط `O(1)`، بعكس `Vec::remove(0)` الذي يزيح كل العناصر بـ `O(n)`.
- **`BinaryHeap`:** طابور أولوية (`Max-Heap`) يُخرج العنصر الأكبر أولًا بـ `O(log n)`، ومع `Reverse<T>` يتحوّل إلى `Min-Heap`.

## مثال عملي: دمج `BTreeMap` و `VecDeque` و `BinaryHeap`

**المشكلة في جملة:** استخدام `Vec` أو `HashMap` لكل مسألة يُجبرك على فرزٍ متكرّرٍ مكلف أو إزاحة عناصر بـ `O(n)` عند سحب أول عنصر من طابور.

**تشبيه حسي واضح:** `BTreeMap` مثل فهرس مكتبة مرتّب أبجديًا يتيح سحب نطاق كامل بسرعة، و`VecDeque` مثل طابور انتظار حقيقي يدخل من الخلف ويخرج من الأمام، و`BinaryHeap` مثل غرفة طوارئ تُخرج الحالة الأعلى أولويةً فورًا — وحدود هذا التشبيه أن `BinaryHeap` لا يحفظ بقية العناصر مرتّبةً بالكامل بل يضمن فقط أن الأكبر في القمة.

**كود قصير:** نجمع الهياكل المرتّبة والطابور وطابور الأولوية في مسار فحص واحد:

```rust
let ports = std::collections::BTreeMap::from([
    (443u16, "https"), (22, "ssh"), (80, "http"), (8080, "alt"),
]);
let well_known: Vec<_> = ports.range(1..=1024).collect();

let mut queue = std::collections::VecDeque::from(["req1", "req2"]);
queue.push_back("req3");
let first = queue.pop_front();

let mut alerts = std::collections::BinaryHeap::from([
    (1u8, "info"),
    (9, "critical"),
    (5, "warn"),
]);
println!("well_known={well_known:?}");
// well_known=[(22, "ssh"), (80, "http"), (443, "https")]
println!("first={first:?} | top={:?}", alerts.pop());
// first=Some("req1") | top=Some((9, "critical"))
```

تستخرج `ports.range(1..=1024)` المنافذ المحجوزة مرتّبةً تصاعديًا (`22`، `80`، `443`) دون مسح كامل الخريطة، بينما يسحب `queue.pop_front()` الطلب الأول بزمن `O(1)`، وتُخرج `alerts.pop()` التنبيه الأعلى أولوية `(9, "critical")`.

---

## 3. عقد `Borrow<Q>`: البحث دون تخصيص ذاكرة (`Zero-Allocation Lookups`)

**المشكلة في جملة:** كيف تبحث في `HashMap<ServiceName, u16>` باستخدام شريحة `&str` مباشرةً دون تخصيص `String` مؤقت في كل استعلام؟

**تشبيه حسي واضح:** مثل البحث في دليل الهاتف باسم مكتوب على ورقة مؤقتة (`&str`) بدل طباعة بطاقة هوية رسمية جديدة (`String`) لكل بحث.

**كود قصير:** بتطبيق `Borrow<str>` (بشرط تطابق `Hash` و `Eq` بين `ServiceName` و `str`)، يقبل `get("auth")` شريحة `&str` مباشرةً:

```rust
#[derive(Hash, PartialEq, Eq)]
struct ServiceName(String);
impl std::borrow::Borrow<str> for ServiceName {
    fn borrow(&self) -> &str {
        &self.0
    }
}

let mut ports: std::collections::HashMap<ServiceName, u16> = std::collections::HashMap::new();
ports.insert(ServiceName("auth".into()), 8443);
println!("auth_port={:?}", ports.get("auth"));
// auth_port=Some(8443)
```

تقبل `HashMap::get<Q: ?Sized>(&self, k: &Q)` أي نوع مستعار `Q` بشرط `K: Borrow<Q>` و `Q: Hash + Eq`، وتشترط `Borrow<Q>` تطابق نتائج `Hash` و `Eq` و `Ord` بين الأصل والنسخة المستعارة وإلا اختفت المفاتيح داخل الخريطة. ودون تطبيق `Borrow<str>`، يرفض المترجم البحث بـ `&str` على المفتاح المخصص بـ **`E0277`**:

```rust
// ❌ محاولة البحث بـ &str على مفتاح مخصص دون Borrow<str>
#[derive(Hash, PartialEq, Eq)]
struct RawKey(String); // لا يطبّق Borrow<str>

let mut map: std::collections::HashMap<RawKey, u16> = std::collections::HashMap::new();
map.insert(RawKey("auth".into()), 443);
println!("{:?}", map.get::<str>("auth")); // خطأ ترجمة E0277: `RawKey: Borrow<str>` is not satisfied
```

**لماذا يفشل؟** لأن `RawKey` لم يطبّق `Borrow<str>`، فلا يملك المترجم ضمانًا بأن تجزئة `&str` تطابق تجزئة `RawKey` فيرفض الاستعلام بالخطأ **`E0277`**.

---

## 4. سقوف السعة المغلقة (`Fail-Closed Capacity Bounds`) ضد استنزاف الذاكرة

**المشكلة في جملة:** لماذا يُعدّ إدراج مفاتيح قادمة من مدخلات غير موثوقة في `HashMap` أو `BTreeMap` بلا سقف أعلى ثغرة حرمان من الخدمة (`OOM DoS`) حتى عندما تكون التجزئة محمية بـ `SipHash-1-3`؟

حماية `SipHash-1-3` تمنع تباطؤ البحث إلى `O(n²)`، لكنها لا تمنع مهاجمًا من إرسال ملايين المعرّفات المختلفة حتى تمتلئ الذاكرة وينهار الخادم (`OOM Abort`). لذلك، سقف السعة في أي مخزن أمني ليس «تحسين أداء» بل **ثابت أمني إلزامي**: نفحص `len() >= max_entries` **قبل** الإدراج أو التخصيص، ونفشل مغلقًا بخطأ صريح (`CapacityExceeded`) مع إبقاء الحالة السابقة سليمة.

**تشبيه حسي واضح:** السجلّ المقيّد بسقف يشبه **خزانة أمانات بعدد أدراج ثابت**: عندما تمتلئ كل الأدراج يرفض الموظف استلام حقائب جديدة فورًا قبل محاولة حشرها بالقوة، فتبقى أمانات العملاء الحاليين سليمة دون فوضى.

```rust
#[derive(Debug, PartialEq, Eq)]
enum StoreError {
    Duplicate(u64),
    CapacityExceeded { max: usize },
}

struct BoundedRegistry {
    entries: std::collections::HashMap<u64, String>,
    max_entries: usize,
}

impl BoundedRegistry {
    fn with_capacity(max_entries: usize) -> Self {
        // نستخدم HashMap::new() كي لا يسبّب رقم سقف كبير تخصيصًا مسبقًا مفرطًا
        Self { entries: std::collections::HashMap::new(), max_entries }
    }

    fn insert(&mut self, id: u64, label: &str) -> Result<(), StoreError> {
        let is_full = self.entries.len() >= self.max_entries;
        match self.entries.entry(id) {
            std::collections::hash_map::Entry::Occupied(_) => Err(StoreError::Duplicate(id)),
            std::collections::hash_map::Entry::Vacant(slot) => {
                if is_full {
                    return Err(StoreError::CapacityExceeded { max: self.max_entries });
                }
                slot.insert(label.to_owned());
                Ok(())
            }
        }
    }
}

let mut registry = BoundedRegistry::with_capacity(2);
let first = registry.insert(1, "alice");
let second = registry.insert(2, "bob");
let dup = registry.insert(1, "dup");
let overflow = registry.insert(3, "charlie");
println!(
    "ok={first:?},{second:?} | dup={dup:?} | full={overflow:?} | len={}",
    registry.entries.len()
);
// ok=Ok(()),Ok(()) | dup=Err(Duplicate(1)) | full=Err(CapacityExceeded { max: 2 }) | len=2
```

حساب `let is_full = self.entries.len() >= self.max_entries` قبل `match self.entries.entry(id)` يحقق شرطين معًا ببحث واحد: يبقى خطأ التكرار `Duplicate` دقيقًا للمفاتيح الموجودة، ويُرفض أي مفتاح جديد عند الامتلاء بـ `CapacityExceeded` **قبل** تخصيص `String` أو توسيع الجدول.

في الحزمة المرجعية [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/)، تُطبَّق سقوف السعة المغلقة الفشل عبر كل مخازن الذاكرة لمنع استنزاف الذاكرة (`OOM DoS`):
- يقيّد `AuthStore` ([`auth.rs`](../examples/level-02-auth-fsm/src/auth.rs)) عدد الهويات عبر `DEFAULT_MAX_IDENTITIES` (`10_000` هوية).
- يقيّد `IncidentStore` ([`incident.rs`](../examples/level-02-auth-fsm/src/incident.rs)) عدد الحوادث عبر `DEFAULT_MAX_INCIDENTS` (`10_000` حادث).
- يقيّد `Task::new` ([`task.rs`](../examples/level-02-auth-fsm/src/task.rs)) عدد الوسوم الفريدة لكل مهمة عبر `DEFAULT_MAX_TAGS_PER_TASK` (`32` وسمًا)، بينما يقيّد `TaskIndex` عدد المهام والوسوم الموحَّدة عبر `DEFAULT_MAX_TASKS` (`10_000` مهمة) و`DEFAULT_MAX_INDEX_TAGS` (`10_000` وسم) قبل تعديل أي خريطة داخلية.
- يقيّد `AuditLog` ([`audit.rs`](../examples/level-02-auth-fsm/src/audit.rs)) عدد أحداث التدقيق عبر `DEFAULT_MAX_AUDIT_EVENTS` (`10_000` حدث)، وتُعيد السمة `AuditSink::record` النوع `Result<(), AuthError>` ليفشل التسجيل مغلقًا عند امتلاء السجل.

تحمي هذه السقوف الافتراضية جميع المجموعات من النموّ غير المقيَّد، مع إتاحة ضبط السقف صراحةً عبر `with_capacity(...)`.

وعندما يمتلك هيكل واحد أكثر من خريطة مترابطة (مثل سجلّات النشر وعدادات البيئات معًا)، نُخصّص سقفًا مستقلًا لكل مجموعة ونفحص السقفين **قبل** تعديل أي خريطة؛ بحيث يُرفض الطلب فورًا عند تجاوز أي سقف دون ترك إدخال يتيم.

> **مختبر بداية عملي:** طبّق السقفين المستقلّين (`max_records` و`max_envs`) وخطأ `DeployError::CapacityExceeded` في `ReleaseLedger` داخل [`exercises/ex-02-typestate/src/milestone.rs`](../exercises/ex-02-typestate/src/milestone.rs).

---

## مقارنة هياكل البيانات وتعقيدها الزمني (`Big-O`)

يُلخّص الجدول التالي التعقيد الزمني لعمليات الإدراج والبحث والترتيب في مجموعات المكتبة القياسية لمساعدتك في اختيار الهيكل الأنسب:

| الهيكل | الإدراج / الحذف | البحث | الترتيب | متى تختاره؟ |
| --- | --- | --- | --- | --- |
| **`Vec<T>`** | نهاية `O(1)`*، بداية `O(n)` | `O(n)` (أو `O(log n)` مرتبًا) | حسب الإدراج | **الخيار الافتراضي**؛ أسرع محلية في ذاكرة التخزين المؤقت حتى للبيانات الصغيرة |
| **`VecDeque<T>`** | بداية ونهاية `O(1)`* | `O(1)` بالفهرس | طابور (الأول دخولًا أول خروجًا `FIFO`) | طوابير المهام، نوافذ انزلاقية، البحث بالعرض أولًا (`BFS`) |
| **`HashMap<K, V>` / `HashSet<T>`** | `O(1)` متوقّع | `O(1)` متوقّع | عشوائي | فهرسة سريعة أو فحص عضوية غير مرتّب |
| **`BTreeMap<K, V>` / `BTreeSet<T>`** | `O(log n)` | `O(log n)` | **مرتّب دائمًا** | مفاتيح مرتّبة، استعلامات المجال (`.range(..)`), إخراج حتمي |
| **`BinaryHeap<T>`** | `push`/`pop` بـ `O(log n)` | `peek` بـ `O(1)` | Max-Heap (الأكبر أولًا) | جدولة الأولويات (ومع `Reverse<T>` للـ Min-Heap) |

*\*بمتوسط `O(1)` (`Amortized`): قد يعيد التخصيص عند امتلاء السعة؛ استخدم `with_capacity(n)` إن عرفت الحجم مسبقًا.*

---

## قسم متقدم يمكن تخطيه: `SwissTable` و `BTreeMap` ودفاع `SipHash-1-3` ضد هجمات تصادم التجزئة (`HashDoS`)

> يمكنك تخطي هذا القسم في القراءة الأولى والعودة إليه عند ضبط أداء الخوادم أو تأمينها ضد هجمات التصادم.

### أ) لماذا `HashMap` و `BTreeMap` في Rust صديقتان لذاكرة التخزين المؤقت في المعالج؟

- تعتمد `HashMap` على محرك **`hashbrown` (`SwissTable`)** بعنونة مفتوحة ومصفوفة بايتات تحكم تفحص 8–16 خانة متجاورة دفعة واحدة عبر تعليمات المعالجة المتجهة أحادية التعليمة ومتعددة البيانات (**SIMD** — *Single Instruction, Multiple Data*) دون لمس المفاتيح إلا عند التطابق. وانتبه: `remove` و `clear` **لا تقلّص السعة** تلقائيًا؛ استدعِ `shrink_to_fit()` بعد الذروات الكبيرة.
- تعتمد `BTreeMap` على شجرة B بمعامل تفرّع `B = 6` (حتى 11 مفتاحًا متجاورًا في العقدة الواحدة)، فتتفوّق على الشجرة الحمراء-السوداء بتقليل **إخفاقات الذاكرة المخبئية (`Cache Misses`)** وعدد التخصيصات.

### ب) دفاع `SipHash-1-3` ضد `HashDoS` وتبديل دالة التجزئة (`Hasher`)

تستخدم `HashMap::new()` دالة التجزئة **`SipHash-1-3`** بمفتاح عشوائي لمنع هجمات حجب الخدمة عبر تصادم التجزئة (**HashDoS** — التي تُدهور إدراج `n` مفتاحًا متصادمًا إلى `O(n²)`). وتُخصَّص `SipHash-1-3` لجداول التجزئة فقط وليست بديلًا عن دوال التجزئة التشفيرية مثل `SHA-256` أو خوارزمية تجزئة كلمات المرور `Argon2id`. ولا تبدّلها بدالة غير تشفيرية (مثل `FxHash` أو `AHash`) إلا للمفاتيح **الداخلية الموثوقة 100%** عبر `HashMap::with_hasher`:

```rust
#[derive(Default)]
struct IdHasher(u64); // لمفاتيح u64 داخلية موثوقة فقط!
impl std::hash::Hasher for IdHasher {
    fn write(&mut self, bytes: &[u8]) {
        self.0 = bytes.iter().fold(self.0, |acc, &byte| acc.rotate_left(8) ^ u64::from(byte));
    }
    fn finish(&self) -> u64 {
        self.0
    }
}
let mut workers: std::collections::HashMap<u64, &str, std::hash::BuildHasherDefault<IdHasher>> =
    Default::default();
workers.insert(101, "worker-a");
println!("101 -> {:?}", workers.get(&101));
// 101 -> Some("worker-a")
```

يطبّق `IdHasher` دالتي `write` و`finish` لتجنّب كلفة `SipHash-1-3` مع مفاتيح `u64` داخلية موثوقة فقط، ويُمرَّر `BuildHasherDefault<IdHasher>` كمعامل نوع ثالث لـ `HashMap` فتعمل عمليات الإدراج والاستعلام بالواجهة القياسية نفسها.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **متى يتفوق `Vec` على `HashMap`؟** للعناصر القليلة جدًا (أقل من ~15 عنصرًا)، البحث الخطي في `Vec` المتجاور داخل ذاكرة التخزين المؤقت أسرع فعليًا من حساب التجزئة وفحص جدول `HashMap`.
- **متى يتوقف `HashMap` عن التفوّق على `BTreeMap`؟** عندما تحتاج استعلامات مجال (`.range(a..=b)`), أو ترتيبًا حتميًا للمفاتيح عند التسلسل والتشفير، أو تجنّب طفرات زمن إعادة التخصيص الكبيرة.

## خطأ شائع

> **الخطأ:** كتابة `if !map.contains_key(&k) { map.insert(k, v); }`، أو تخصيص `String` جديد عند كل `map.get(&key.to_string())`، أو استخدام `vec.remove(0)` داخل حلقة كطابور.
> **التصحيح:** استخدم **`map.entry(k).or_insert(v)`** لحساب التجزئة مرة واحدة؛ استغل **`Borrow<Q>`** بتمرير `&str` مباشرةً؛ واستخدم **`VecDeque::pop_front()`** بدل `Vec::remove(0)` التي تُحوّل الحلقة من `O(n)` إلى `O(n²)`!

## توقّع النتيجة

ما الترتيب الذي ستُطبع به الأرقام باستخدام `std::cmp::Reverse` داخل `BinaryHeap`؟

```rust
let mut min_heap = std::collections::BinaryHeap::from([
    std::cmp::Reverse(30), std::cmp::Reverse(10), std::cmp::Reverse(20),
]);
while let Some(std::cmp::Reverse(val)) = min_heap.pop() {
    print!("{val} ");
}
println!();
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`10 20 30`**. لأن `BinaryHeap` في Rust هو **Max-Heap** افتراضيًا، والتغليف بـ **`Reverse(x)`** يعكس المقارنة فيحوّله إلى **Min-Heap** بصفر بايتات إضافية.
</details>

## تحدي

اكتب دالة `sliding_window_max_sum(nums: &[u32], k: usize) -> Option<u64>` تستخدم **`VecDeque<u32>`** لحساب أكبر مجموع لنافذة متجاورة طولها `k` في زمن **`O(n)`**:

- حدّث النافذة عبر `push_back` و`pop_front`، واجمع المجموع في `u64` لمنع فيضان `u32` في وضع التطوير.
- أعد `None` فورًا في زمن `O(1)` إذا كانت `k == 0` أو `k > nums.len()`، واختبرها على نافذة صالحة، وعلى `&[u32::MAX, 1]` مع `k = 1`، وعلى الحالتين الحدّيتين واطبع النتائج.

<details>
<summary>الحل المقترح</summary>

```rust
fn sliding_window_max_sum(nums: &[u32], k: usize) -> Option<u64> {
    if k == 0 || k > nums.len() {
        return None;
    }
    let mut win: std::collections::VecDeque<u32> = nums[..k].iter().copied().collect();
    let mut sum: u64 = win.iter().map(|&val| u64::from(val)).sum();
    let mut best = sum;
    for &next_val in &nums[k..] {
        if let Some(oldest) = win.pop_front() {
            sum = sum - u64::from(oldest) + u64::from(next_val);
        }
        win.push_back(next_val);
        best = best.max(sum);
    }
    Some(best)
}

let ok = sliding_window_max_sum(&[2, 5, 1, 8, 2, 9, 1], 3);
let max_edge = sliding_window_max_sum(&[u32::MAX, 1], 1);
let zero = sliding_window_max_sum(&[2, 5], 0);
let over = sliding_window_max_sum(&[2, 5], 3);
println!("ok={ok:?} | max={max_edge:?} | zero={zero:?} | over={over:?}");
// ok=Some(19) | max=Some(4294967295) | zero=None | over=None
```

يعيد الحارس الأول `None` فورًا في زمن `O(1)` دون مسح الشريحة إذا كانت `k == 0` أو `k > nums.len()`. ثم نجمع في `u64` ونطرح أقدم عنصر قبل جمع العنصر الجديد، فلا يقع فيضان في `debug` حتى مع حافة `&[u32::MAX, 1]` عند `k = 1`.

</details>

---

- اختر `Vec` افتراضيًا، `VecDeque` للطوابير `O(1)`، `HashMap` للبحث غير المرتّب، `BTreeMap` للترتيب واستعلامات المجال، و `BinaryHeap` للأولويات.
- عقد `Borrow<Q>` (بشرط تطابق `Hash`/`Eq`/`Ord`) يتيح البحث في `HashMap` و `BTreeMap` بصفر تخصيصات Heap.
- `SipHash-1-3` يحمي من **HashDoS**، بينما يحمي **سقف السعة المغلق (`CapacityExceeded`)** مخازن `HashMap`/`BTreeMap`/`BTreeSet` من استنزاف الذاكرة (`OOM DoS`)؛ راجع `AuthStore` و`IncidentStore` في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) ومختبر [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [توثيق `std::collections` (دليل اختيار الهيكل)](https://doc.rust-lang.org/std/collections/index.html)، [توثيق `std::borrow::Borrow`](https://doc.rust-lang.org/std/borrow/trait.Borrow.html)، [The Rust Programming Language (Ch. 8)](https://doc.rust-lang.org/book/)، [Rust Performance Book](https://nnethercote.github.io/perf-book/) | **السابق:** [2.6ب تحصين `Typestate` بالسمات المختومة والباني المؤمَّن بالأنواع](06b-typestate-hardening-and-type-level-programming.md) | **التالي:** [3.1 Cargo ومساحات العمل](../level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md) | **الدليل:** [دليل المستوى](./README.md)
