# 2.7 هياكل البيانات، التعقيد الخوارزمي (`Big-O`)، والتجزئة الآمنة (`SipHash`)

اختيار هيكل البيانات المناسب من `std::collections` يحسم الأداء والأمان معًا: **`Vec`** افتراضيًا لمحلية الكاش، **`VecDeque`** للطوابير، **`HashMap`/`HashSet`** (المبنيين على **SwissTable**) للبحث بـ `O(1)` مع حماية **`SipHash-1-3`** ضد هجمات التصادم، **`BTreeMap`/`BTreeSet`** للترتيب الحتمي ومحلية عُقد شجرة B، و **`BinaryHeap`** لطوابير الأولوية.

**خريطة الدرس:** نبدأ من الصفر بـ `HashMap` وواجهة `Entry API`، ثم الهياكل المرتّبة والطوابير (`BTreeMap`/`BTreeSet`، `VecDeque`، `BinaryHeap`) قبل جمعها في **مثال عملي** متكامل، ثم نفكّك عقد **`Borrow<Q>`** للبحث صفري التخصيص، ومعمارية **SwissTable (`hashbrown`)** مقارنةً بـ **`BTreeMap`**، وأخيرًا نموذج تهديد **HashDoS** ودور **`SipHash-1-3`** وتبديل `BuildHasher`.

## `HashMap` وواجهة `Entry API`: التحديث ببحث تجزئة واحد

بدل البحث في الخريطة مرتين (`get` ثم `insert`)، تُرجع **`freq.entry(word)`** تعدادًا يمثّل خانة المفتاح، وتُعيد `.or_insert(0)` مرجعًا حصريًا **`&mut u32`** للقيمة الموجودة أو المُدرجة للتو؛ فيفكّ `*` المرجع ليضيف `1` ببحث تجزئة واحد فقط (`O(1)` متوقّع):

```rust
use std::collections::HashMap;

let mut freq: HashMap<&str, u32> = HashMap::new();
for word in ["rust", "sys", "rust", "sec", "rust"] {
    *freq.entry(word).or_insert(0) += 1;
}
assert_eq!(freq["rust"], 3);
```

### خطأ قريب (Near-Miss)

تشترط `HashMap` أن يحقق المفتاح `Eq + Hash`؛ ولأن أعداد الفاصلة العائمة (`f64`) لا تحقق `Eq` (بسبب `NaN != NaN`)، يرفض المترجم استخدامها كمفتاح مباشرةً:

```rust
use std::collections::HashMap;

// ❌ استخدام f64 كمفتاح في HashMap
let mut scores: HashMap<f64, &str> = HashMap::new();
scores.insert(9.5, "alice"); // خطأ ترجمة E0599: `f64` لا يطبّق `Eq` ولا `Hash` (بسبب NaN != NaN)
```

**لماذا يفشل؟** مفاتيح `HashMap` تتطلب `Eq + Hash`؛ والعدد العشري `f64` يخرق الانعكاس لأن `NaN != NaN`، مما يفسد جدول التجزئة. استخدم أعدادًا صحيحة مُقاسة (مثل السنتات `u64`) أو غلافًا مرتّبًا للـ floats.

## الترتيب الحتمي (`BTreeMap`/`BTreeSet`)، الطوابير (`VecDeque`)، والأولوية (`BinaryHeap`)

عندما تحتاج ترتيبًا حتميًا أو استعلامات مجال أو طوابير سريعة، اختر الهيكل المطابق لنمط الوصول:

### 1. `BTreeMap` و `BTreeSet` مع استعلامات المجال (`.range`)

تحفظ **`BTreeMap`** و **`BTreeSet`** العناصر مرتّبةً دائمًا وتدعم استعلامات المجال الشامل (`1..=1024`) بزمن `O(log n)`، وتُنتج `.range(...)` مراجع يمكن نسخها بـ `.copied()`:

```rust
use std::collections::{BTreeMap, BTreeSet};

let ports = BTreeMap::from([(443u16, "https"), (22, "ssh"), (80, "http"), (8080, "alt")]);
let well_known: Vec<_> = ports.range(1..=1024).collect();
let allowed = BTreeSet::from([443u16, 22, 80, 443]);
let mid: Vec<_> = allowed.range(50..=500).copied().collect();
assert_eq!((well_known.len(), mid), (3, vec![80, 443]));
```

### 2. `VecDeque`: طابور FIFO حقيقي بزمن `O(1)`

توفّر **`VecDeque`** الإدراج في النهاية والسحب من البداية بزمن `O(1)` (`push_back` و `pop_front`)، بعكس `Vec::remove(0)` الذي يزيح كل العناصر بـ `O(n)`:

```rust
use std::collections::VecDeque;

let mut queue = VecDeque::from(["req1", "req2"]);
queue.push_back("req3");
assert_eq!(queue.pop_front(), Some("req1"));
assert_eq!(queue.len(), 2);
```

### 3. `BinaryHeap`: طابور الأولوية (`Max-Heap`)

يُبنى **`BinaryHeap`** من مصفوفة عبر `From<[T; N]>` ويُخرج العنصر الأكبر أولًا بـ `O(log n)`؛ ومع الصفوف `(u8, &str)` تُقارن الأولوية الأولى أولًا:

```rust
use std::collections::BinaryHeap;

let mut alerts = BinaryHeap::from([(1u8, "info"), (9, "critical"), (5, "warn")]);
assert_eq!(alerts.pop(), Some((9, "critical")));
```

## مثال عملي: دمج `BTreeMap` و `VecDeque` و `BinaryHeap`

الآن نجمع الهياكل المرتّبة والطابور وطابور الأولوية في مسار فحص واحد:

```rust
use std::collections::{BTreeMap, BinaryHeap, VecDeque};

let ports = BTreeMap::from([(443u16, "https"), (22, "ssh"), (80, "http"), (8080, "alt")]);
let well_known: Vec<_> = ports.range(1..=1024).collect();

let mut queue = VecDeque::from(["req1", "req2"]);
queue.push_back("req3");
let first = queue.pop_front();

let mut alerts = BinaryHeap::from([(1u8, "info"), (9, "critical"), (5, "warn")]);
let top = alerts.pop();

println!("well_known={well_known:?}");
// well_known=[(22, "ssh"), (80, "http"), (443, "https")]
println!("first={first:?} | top={top:?}");
// first=Some("req1") | top=Some((9, "critical"))
```

---

## عقد `Borrow<Q>`: البحث صفري التخصيص (Zero-Allocation Lookups)

لماذا ينجح `map.get("alice")` على خريطة من النوع `HashMap<String, u32>` **دون تخصيص `String` مؤقت على الـ Heap**؟ السر في التوقيع العام لدالة `get`:

```text
pub fn get<Q: ?Sized>(&self, k: &Q) -> Option<&V>
where
    K: Borrow<Q>,
    Q: Hash + Eq,
```

- **`Q: ?Sized`:** يسمح بتمرير أنواع غير معلومة الحجم مثل `str` أو `[u8]` أو `Path` عبر مرجع `&Q`.
- **العقد الرياضي الصارم لـ `Borrow<Q>`:** بعكس `AsRef<Q>` (التي تحوّل المرجع فقط)، تشترط `Borrow<Q>` أن تكون نتائج **`Hash` و `Eq` و `Ord` متطابقة تمامًا** بين القيمة المملوكة `K` والنسخة المستعارة `Q` (مثلاً `hash(&String::from("auth")) == hash("auth")`). كسر هذا العقد لا يسبّب خطأ ترجمة لكنه يُخفي المفاتيح داخل الخريطة!

```rust
use std::borrow::Borrow;
use std::collections::HashMap;

#[derive(Hash, PartialEq, Eq)]
struct ServiceName(String);

// تنفيذ Borrow<str> بشرط تطابق Hash و Eq بين ServiceName و str
impl Borrow<str> for ServiceName {
    fn borrow(&self) -> &str { &self.0 }
}

let mut ports: HashMap<ServiceName, u16> = HashMap::new();
ports.insert(ServiceName("auth".into()), 8443);

// بحث بـ &str مباشرةً: 0 تخصيصات Heap!
assert_eq!(ports.get("auth"), Some(&8443));
println!("auth_port={:?}", ports.get("auth"));
// auth_port=Some(8443)
```

### خطأ قريب: غياب `Borrow<str>` يمنع البحث بـ `&str`

عندما نُغلّف `String` داخل نوع جديد (`RawKey`) دون تنفيذ `Borrow<str>`، يعجز `HashMap::get` عن قبول `&str` مباشرةً ويشترط تمرير `&RawKey`:

```rust
use std::collections::HashMap;

#[derive(Hash, PartialEq, Eq)]
struct RawKey(String); // لا يطبّق Borrow<str>

// ❌ محاولة البحث بـ &str على مفتاح مخصص دون Borrow<str>
let mut map: HashMap<RawKey, u16> = HashMap::new();
map.insert(RawKey("auth".into()), 443);
println!("{:?}", map.get::<str>("auth")); // خطأ ترجمة E0277: `RawKey: Borrow<str>` is not satisfied
```

**لماذا يفشل؟** دون تطبيق `Borrow<str>` على `RawKey`، لا يضمن المترجم أن تجزئة `"auth"` تطابق تجزئة `RawKey("auth")` فيرفض الاستدعاء بـ **`E0277`**.

---

## المعمارية العتادية: `SwissTable` (`hashbrown`) مقابل محلية الكاش في `BTreeMap`

### 1. كيف تعمل `HashMap` في Rust من الداخل؟ (`SwissTable` + فحص SIMD)

لا تستخدم `HashMap` في Rust قوائم مرتبطة لكل خانة (**Separate Chaining**) لأن القفز بين عُقد مبعثرة يدمّر كاش المعالج؛ بل تستخدم محرك **`hashbrown` (SwissTable)** المبني على **العنونة المفتوحة (Open Addressing)** ومصفوفة مسطّحة من بايتات التحكم:

```text
تجزئة 64-بت للمفتاح في hashbrown:
┌───────────────────┬───────────────────────────────────────┐
│ H2 (أعلى 7 بتات)  │        H1 (البتات السفلية)            │
│  تُخزّن في بايت   │     تحدد المجموعة الأولية في الجدول   │
│     التحكم        │       (عبر قناع سعة الجدول)           │
└───────────────────┴───────────────────────────────────────┘

مصفوفة بايتات التحكم (1 بايت لكل خانة، تُفحص كمجموعات من 16 بايت تحت SSE2 على x86_64):
┌────┬────┬────┬────┬────┬────┬────┬────┬────┬────┬────┬────┬────┬────┬────┬────┐
│0xFF│0x3A│0x7F│0x80│0x12│0x3A│0xFF│ ... (16 بايت في سجل SSE2، أو 8 بايت في NEON/بديل قياسي) │
└────┴────┴────┴────┴────┴────┴────┴────┴────┴────┴────┴────┴────┴────┴────┴────┘
  │    │         └── 0x80 = محذوف (Deleted)
  │    └──────────── 0xxxxxxx = مشغول (يحمل H2) -> يُقارن المفتاح الفعلي عند التطابق فقط!
  └───────────────── 0xFF = فارغ (Empty) -> يتوقف البحث فورًا
```

- **قفزة الأداء وتكيّف عرض المجموعة مع المعمارية:** تحت تعليمة **`SSE2` على `x86_64`**، يقارن المعالج `H2` مع **16 خانة متجاورة دفعة واحدة** (بينما تستخدم `hashbrown` عرض مجموعة **8 بايت أو 16 بايت** بحسب المعمارية المستهدفة، مثل 8 بايت عبر `NEON` أو بديل SWAR القياسي على المنصات الأخرى)، ولا يلمس بيانات المفاتيح الكبيرة إلا عند تطابق نادر في `H2`، مما يسمح بمعامل امتلاء عالٍ (`87.5%`) مع كاش ساخن جدًا.
- **احتفاظ السعة بعد الحذف (`remove` و `clear`):** استدعاء `map.remove(&k)` أو حتى `map.clear()` **لا يُقلّص سعة الجدول (`capacity`) ولا يعيد الذاكرة للنظام**! إذا شهد الخادم ذروة مؤقتة بمليون مفتاح ثم حُذفت، تظل الذاكرة محجوزة؛ لتقليصها صراحةً استدعِ `map.shrink_to_fit()` (أو `shrink_to(min)`) أو استبدل الخريطة بـ `HashMap::new()`.

### 2. لماذا اختارت Rust شجرة `BTreeMap` بدل الشجرة الحمراء-السوداء (`Red-Black Tree`)؟

في لغة مثل C++ (`std::map`)، تحتوي كل عقدة في الشجرة الثنائية على **مفتاح واحد + مؤشرين + لون** في تخصيص Heap مستقل — ما يسبّب **Cache Miss** عند كل خطوة نزول!
أما `BTreeMap` في Rust فتعامل الذاكرة بواقعية العتاد عبر شجرة B بمعامل تفرّع **`B = 6`** (حتى **11 مفتاحًا متجاورًا** داخل مصفوفة واحدة في كل عقدة):

```text
Red-Black Tree (قفزات عشوائية في الـ Heap):
  [K] ──► [K] ──► [K] ──► [K]   (تخصيص لكل عنصر، ارتفاع كبير، Cache Misses متكررة)

BTreeMap في Rust (B = 6، حتى 11 مفتاحًا متجاورًا في العقدة الواحدة):
  ┌────────────────────────────────────────────┐
  │ K0 | K1 | K2 | K3 | K4 | K5 | ... | K10   │ ← متجاورة في سطور كاش 64-بايت
  └────────────────────────────────────────────┘
     │    │    │                                  (ارتفاع أقل بكثير وتخصيصات أقل بـ ~6–11x)
```

---

## دفاع `SipHash-1-3` ضد `HashDoS` ومقايضات المجزّئات غير التشفيرية

- **نموذج التهديد (`HashDoS`):** إذا استقبل خادمك مفاتيح من مستخدم غير موثوق (رؤوس HTTP، معاملات JSON، استعلامات)، واستخدم مجزّئًا حتميًا سريعًا غير مشفّر، يستطيع المهاجم توليد آلاف المفاتيح المتصادمة في نفس الخانة، مما يُدهور زمن عملية البحث أو الإدراج الواحدة من `O(1)` إلى **`O(n)`**، فتتدهور تكلفة إدراج أو فحص `n` مفتاحًا متصادمًا إلى **`O(n²)`** وتشلّ المعالج (Denial of Service).
- **الدفاع الافتراضي وحدود `SipHash-1-3`:** تستخدم `HashMap::new()` مُنشئ `RandomState` الذي يبذر **`SipHash-1-3`** بمفتاح عشوائي مستقل لكل خريطة — محصّن ضد هجمات التصادم الخوارزمي. **تحذير أمني:** `SipHash-1-3` دالة عشوائية زائفة بمفتاح (PRF) مصممة **لمقاومة HashDoS في جداول التجزئة فقط وليست دالة تجزئة تشفيرية عامة الأغراض** (إخراجها 64 بت فقط؛ للسلامة والتوقيعات استخدم `SHA-256` أو `BLAKE3` أو `HMAC`، ولكلمات المرور استخدم `Argon2id`).
- **متى تبدّل المجزّئ؟** فقط عندما تكون المفاتيح **داخلية وموثوقة 100%** (مثل جداول الرموز في مترجم أو معرفات رقمية داخلية)، حيث تقلّص المجزّئات السريعة مثل `FxHash` أو `AHash` زمن التجزئة للمفاتيح الصغيرة عبر تمرير `BuildHasher` مخصص إلى `HashMap::with_hasher`.
- **مزج البتات داخل `Hasher::write`:** يدوّر المثال التالي البتات يسارًا (`rotate_left(8)`) ثم يمزج كل بايت بمعامل **XOR البتّي `^`** (يُنتج `1` عند اختلاف البتّين و`0` عند تطابقهما، ونظيره التراكمي **`^=`** اختصار لـ `x = x ^ ...` الشائع في المجزّئات):

```rust
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

// مجزّئ هوية صفري التكلفة لمفاتيح u64 داخلية موثوقة فقط (غير آمن ضد HashDoS للمدخلات الخارجية!)
#[derive(Default)]
struct IdentityU64Hasher(u64);
impl Hasher for IdentityU64Hasher {
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(b);
        }
    }
    fn write_u64(&mut self, i: u64) { self.0 = i; }
    fn finish(&self) -> u64 { self.0 }
}

let mut internal: HashMap<u64, &str, BuildHasherDefault<IdentityU64Hasher>> =
    HashMap::with_hasher(BuildHasherDefault::default());
internal.insert(101, "worker-a");
internal.insert(202, "worker-b");
println!("101 -> {:?}", internal.get(&101));
// 101 -> Some("worker-a")
```

---

## مقارنة هياكل البيانات وتعقيدها الزمني (`Big-O`)

| الهيكل | الإدراج / الحذف | البحث | الترتيب | متى تختاره؟ |
| --- | --- | --- | --- | --- |
| **`Vec<T>`** | نهاية `O(1)`*، بداية `O(n)` | `O(n)` (أو `O(log n)` مرتبًا) | حسب الإدراج | **الخيار الافتراضي**؛ أسرع محلية كاش حتى للبيانات الصغيرة |
| **`VecDeque<T>`** | بداية ونهاية `O(1)`* | `O(1)` بالفهرس | FIFO / Deque | طوابير المهام، نوافذ انزلاقية، BFS |
| **`HashMap<K, V>` / `HashSet<T>`** | `O(1)` متوقّع | `O(1)` متوقّع | عشوائي | فهرسة سريعة (`SwissTable`) أو فحص عضوية غير مرتّب |
| **`BTreeMap<K, V>` / `BTreeSet<T>`** | `O(log n)` | `O(log n)` | **مرتّب دائمًا** | مفاتيح مرتّبة، استعلامات المجال (`.range(..)`), إخراج حتمي |
| **`BinaryHeap<T>`** | `push`/`pop` بـ `O(log n)` | `peek` بـ `O(1)` | Max-Heap (الأكبر أولًا) | جدولة الأولويات، Dijkstra (مع `Reverse<T>` للـ Min-Heap) |

*\*`O(1)` مُطفأ (Amortized): قد يعيد التخصيص عند امتلاء السعة؛ استخدم `with_capacity(n)` إن عرفت الحجم مسبقًا.*

## لماذا يعمل هكذا ومتى يتوقف؟

- **متى يتفوق `Vec` على `HashMap`؟** للعناصر القليلة جدًا (أقل من ~15 عنصرًا)، البحث الخطي في `Vec` المتجاور في الكاش أسرع فعليًا من حساب `SipHash` وفحص بايتات التحكم في `HashMap`!
- **متى يتوقف `HashMap` عن التفوّق على `BTreeMap`؟** عندما تحتاج استعلامات مجال (`.range(a..=b)`), أو ترتيبًا حتميًا للمفاتيح عند التسلسل والتشفير، أو تجنّب طفرات زمن إعادة التخصيص الكبيرة لجدول التجزئة.

## خطأ شائع

> **الخطأ:** كتابة `if !map.contains_key(&k) { map.insert(k, v); }`، أو تخصيص `String` جديد عند كل `map.get(&key.to_string())`، أو استخدام `vec.remove(0)` داخل حلقة كطابور.
> **التصحيح:** استخدم **`map.entry(k).or_insert(v)`** لحساب التجزئة مرة واحدة؛ استغل **`Borrow<Q>`** بتمرير `&str` مباشرةً؛ واستخدم **`VecDeque::pop_front()`** بدل `Vec::remove(0)` التي تزيح كل العناصر وتُحوّل الحلقة من `O(n)` إلى `O(n²)`!

## توقّع النتيجة

ما الترتيب الذي ستُطبع به الأرقام باستخدام `std::cmp::Reverse` داخل `BinaryHeap`؟
```rust
use std::cmp::Reverse;
use std::collections::BinaryHeap;

let mut min_heap = BinaryHeap::from([Reverse(30), Reverse(10), Reverse(20)]);
while let Some(Reverse(v)) = min_heap.pop() {
    print!("{v} ");
}
println!();
```
<details>
<summary>تحقق من توقعك</summary>

سيطبع **`10 20 30`**. لأن `BinaryHeap` في Rust هو **Max-Heap** افتراضيًا، والتغليف بـ **`Reverse(x)`** يعكس المقارنة فيحوّله إلى **Min-Heap** بأقل تكلفة (صفر بايتات إضافية!).
</details>

## تحدي

اكتب دالة `sliding_window_max_sum(nums: &[u32], k: usize) -> Option<u32>` تستخدم **`VecDeque<u32>`** لحساب أكبر مجموع لنافذة متجاورة طولها `k` في زمن **`O(n)`** (عبر `push_back` و `pop_front` بدل إعادة جمع النافذة في كل خطوة)، وتعيد `None` إذا كانت `k == 0` أو `k > nums.len()`. اختبرها بتأكيدات `assert_eq!`.
<details>
<summary>الحل المقترح</summary>

```rust
use std::collections::VecDeque;

fn sliding_window_max_sum(nums: &[u32], k: usize) -> Option<u32> {
    if k == 0 || k > nums.len() {
        return None;
    }
    let mut win = VecDeque::with_capacity(k);
    let mut sum = 0u32;
    let mut best = 0u32;
    for &x in nums {
        win.push_back(x);
        sum += x;
        if win.len() > k {
            if let Some(old) = win.pop_front() {
                sum -= old;
            }
        }
        if win.len() == k && sum > best {
            best = sum;
        }
    }
    Some(best)
}

assert_eq!(sliding_window_max_sum(&[2, 5, 1, 8, 2, 9, 1], 3), Some(19));
assert_eq!(sliding_window_max_sum(&[1, 2], 5), None);
println!("max_sum={:?}", sliding_window_max_sum(&[2, 5, 1, 8, 2, 9, 1], 3));
// max_sum=Some(19)
```
</details>

---

- اختر `Vec` افتراضيًا، `VecDeque` للطوابير `O(1)`، `HashMap` (`SwissTable` + SIMD) للبحث غير المرتّب، `BTreeMap` (عُقد B-tree صديقة للكاش) للترتيب والمجالات، و`BinaryHeap` للأولويات.
- عقد `Borrow<Q>` (بشرط تطابق `Hash`/`Eq`/`Ord`) يتيح البحث في `HashMap` و`BTreeMap` بصفر تخصيصات Heap.
- `SipHash-1-3` يحمي من هجمات **HashDoS**؛ لا تستبدله بمجزّئ غير تشفيري (`FxHash`/`AHash`) إلا للمفاتيح الموثوقة داخليًا، وجرّب `Entry API` و`BTreeMap` عمليًا في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/) ومختبر البدء [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [توثيق `std::collections` (دليل اختيار الهيكل)](https://doc.rust-lang.org/std/collections/index.html)، [توثيق `std::borrow::Borrow`](https://doc.rust-lang.org/std/borrow/trait.Borrow.html)، [The Rust Programming Language (Ch. 8)](https://doc.rust-lang.org/book/)، [Rust Performance Book](https://nnethercote.github.io/perf-book/) | **السابق:** [2.6ب تحصين `Typestate` بالسمات المختومة والباني المؤمَّن بالأنواع](06b-typestate-hardening-and-type-level-programming.md) | **التالي:** [3.1 Cargo ومساحات العمل](../level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md) | **الدليل:** [دليل المستوى](./README.md)
