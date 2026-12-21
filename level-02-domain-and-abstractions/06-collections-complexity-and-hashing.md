# 2.6 هياكل البيانات، التعقيد الخوارزمي (`Big-O`)، والتجزئة الآمنة (`SipHash`)

اختيار هيكل البيانات المناسب من `std::collections` يحسم الأداء والأمان معًا: **`Vec`** افتراضيًا لمحلية الكاش، **`VecDeque`** للطوابير، **`HashMap`/`HashSet`** للبحث بـ `O(1)` مع حماية **SipHash** ضد هجمات التصادم، **`BTreeMap`/`BTreeSet`** للترتيب الحتمي والبحث بالمجالات، و**`BinaryHeap`** لطوابير الأولوية.

## مثال عملي
```rust
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, VecDeque};

fn main() {
    // 1) HashMap + Entry API: عدّ التكرارات ببحث واحد (O(1) متوقّع) بدل بحثين (get ثم insert)
    let mut freq: HashMap<&str, u32> = HashMap::new();
    for word in ["rust", "sys", "rust", "sec", "rust"] {
        *freq.entry(word).or_insert(0) += 1;
    }

    // 2) BTreeMap و BTreeSet: ترتيب حتمي دائم + استعلام مجال O(log n) (وعناصر فريدة في BTreeSet)
    let mut ports: BTreeMap<u16, &str> = BTreeMap::from([(443, "https"), (22, "ssh"), (80, "http")]);
    ports.insert(8080, "alt-http");
    let well_known: Vec<_> = ports.range(1..=1024).collect();
    let allowed: BTreeSet<u16> = BTreeSet::from([443, 22, 80, 443]); // مرتّب وفريد: [22, 80, 443]
    let mid_ports: Vec<_> = allowed.range(50..=500).copied().collect();
    assert!(allowed.contains(&443) && mid_ports == vec![80, 443]);

    // 3) VecDeque: طابور FIFO حقيقي O(1) من الطرفين (بعكس Vec::remove(0) الذي يكلف O(n)!)
    let mut queue = VecDeque::from(["req1", "req2"]);
    queue.push_back("req3");
    let first = queue.pop_front();

    // 4) BinaryHeap: Max-Heap لاستخراج الأعلى أولوية في O(log n)
    let mut alerts = BinaryHeap::from([(1u8, "info"), (9, "critical"), (5, "warn")]);
    let top = alerts.pop();

    println!("rust_freq={} | well_known={:?} | mid={:?} | first={:?} | top={:?}", freq["rust"], well_known, mid_ports, first, top);
}
```

### خطأ قريب (Near-Miss)
```rust
use std::collections::HashMap;

// ❌ استخدام f64 كمفتاح في HashMap
fn main() {
    let mut scores: HashMap<f64, &str> = HashMap::new();
    scores.insert(9.5, "alice"); // خطأ ترجمة E0599: `f64` لا يطبّق `Eq` ولا `Hash` (بسبب NaN != NaN)
}
```
**لماذا يفشل؟** مفاتيح `HashMap` تتطلب `Eq + Hash`؛ والعدد العشري `f64` يخرق الانعكاس لأن `NaN != NaN`، مما يفسد جدول التجزئة. استخدم أعدادًا صحيحة مُقاسة (مثل السنتات `u64`) أو غلافًا مرتّبًا للـ floats.

## مقارنة هياكل البيانات وتعقيدها الزمني (`Big-O`)
| الهيكل | الإدراج / الحذف | البحث | الترتيب | متى تختاره؟ |
| --- | --- | --- | --- | --- |
| **`Vec<T>`** | نهاية `O(1)`*، بداية `O(n)` | `O(n)` (أو `O(log n)` مرتبًا) | حسب الإدراج | **الخيار الافتراضي**؛ أسرع محلية كاش حتى للبيانات الصغيرة |
| **`VecDeque<T>`** | بداية ونهاية `O(1)`* | `O(1)` بالفهرس | FIFO / Deque | طوابير المهام، نوافذ انزلاقية، BFS |
| **`HashMap<K, V>` / `HashSet<T>`** | `O(1)` متوقّع | `O(1)` متوقّع | عشوائي | فهرسة سريعة أو فحص عضوية فريد غير مرتّب |
| **`BTreeMap<K, V>` / `BTreeSet<T>`** | `O(log n)` | `O(log n)` | **مرتّب دائمًا** | عناصر/مفاتيح فريدة مرتّبة، استعلامات المجال (`.range(..)`), إخراج حتمي |
| **`BinaryHeap<T>`** | `push`/`pop` بـ `O(log n)` | `peek` بـ `O(1)` | Max-Heap (الأكبر أولًا) | جدولة الأولويات، خوارزمية Dijkstra (مع `Reverse<T>` للـ Min-Heap) |

*\*`O(1)` مُطفأ (Amortized): قد يعيد التخصيص عند امتلاء السعة؛ استخدم `with_capacity(n)` إن عرفت الحجم مسبقًا.*

## لماذا يعمل هكذا ومتى يتوقف؟
- **لماذا تختار Rust خوارزمية `SipHash-1-3` افتراضيًا في `HashMap`؟** لحماية خادمك من هجوم **HashDoS**: المهاجم يرسل آلاف المفاتيح المصممة للتصادم في نفس الخانة فيحوّل `O(1)` إلى `O(n²)` ويُشلّ المعالج! `SipHash` يستخدم بذرة عشوائية لكل خريطة، وللمفاتيح **الداخلية الموثوقة** يمكن استبداله بـ `FxHashMap` أو `AHashMap`.
- **متى يتفوق `Vec` على `HashMap`؟** للعناصر القليلة جدًا (أقل من ~15 عنصرًا)، البحث الخطي في `Vec` المتجاور في الكاش أسرع فعليًا من حساب التجزئة وقفزات الذاكرة في `HashMap`!

## خطأ شائع
> **الخطأ:** كتابة `if !map.contains_key(&k) { map.insert(k, v); }` أو استخدام `vec.remove(0)` داخل حلقة كطابور.
> **التصحيح:** استخدم **`map.entry(k).or_insert(v)`** لحساب التجزئة والبحث مرة واحدة بدل مرتين؛ واستخدم **`VecDeque::pop_front()`** بدل `Vec::remove(0)` التي تزيح كل العناصر وتُحوّل الحلقة من `O(n)` إلى `O(n²)`!

## توقّع النتيجة
ما الترتيب الذي ستُطبع به الأرقام باستخدام `std::cmp::Reverse` داخل `BinaryHeap`؟
```rust
use std::cmp::Reverse;
use std::collections::BinaryHeap;

fn main() {
    let mut min_heap = BinaryHeap::from([Reverse(30), Reverse(10), Reverse(20)]);
    while let Some(Reverse(v)) = min_heap.pop() {
        print!("{v} ");
    }
    println!();
}
```
<details>
<summary>تحقق من توقعك</summary>

سيطبع **`10 20 30`**. لأن `BinaryHeap` في Rust هو **Max-Heap** افتراضيًا، والتغليف بـ **`Reverse(x)`** يعكس المقارنة فيحوّله إلى **Min-Heap** بأقل تكلفة (صفر بايتات إضافية!).
</details>

## تحدي
اكتب دالة `top_k_words(words: &[&str], k: usize) -> Vec<(&str, u32)>` تعدّ تكرار الكلمات باستخدام `HashMap` و `Entry API`، ثم تُعيد أكثر `k` كلمات تكرارًا مرتّبة تنازليًا (وعند التساوي أبجديًا). اختبرها في `main`.
<details>
<summary>الحل المقترح</summary>

```rust
use std::collections::HashMap;

fn top_k_words<'a>(words: &[&'a str], k: usize) -> Vec<(&'a str, u32)> {
    let mut counts: HashMap<&'a str, u32> = HashMap::with_capacity(words.len());
    for &w in words {
        *counts.entry(w).or_insert(0) += 1;
    }
    let mut items: Vec<_> = counts.into_iter().collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    items.truncate(k);
    items
}

fn main() {
    let data = ["b", "a", "c", "a", "b", "a"];
    assert_eq!(top_k_words(&data, 2), vec![("a", 3), ("b", 2)]);
    println!("{:?}", top_k_words(&data, 2));
}
```
</details>

---
- اختر `Vec` افتراضيًا، `VecDeque` للطوابير `O(1)`، `HashMap`/`HashSet` للبحث السريع، `BTreeMap`/`BTreeSet` للترتيب الحتمي والمجالات، و`BinaryHeap` للأولويات.
- `SipHash` في `HashMap` يحمي ضد هجمات **HashDoS**؛ لا تستبدله بمجزّئ غير تشفيري إلا للمفاتيح الموثوقة داخليًا.
- استخدم `with_capacity(n)` عند معرفة الحجم مسبقًا لتقليل إعادة التخصيص في Heap؛ وجرّب `HashMap` (`Entry API`) مع `BTreeMap`/`BTreeSet` عمليًا في [`examples/level-02-auth-fsm/`](../examples/level-02-auth-fsm/).

**المصادر:** [توثيق `std::collections` (دليل اختيار الهيكل)](https://doc.rust-lang.org/std/collections/index.html)، [The Rust Programming Language (Ch. 8)](https://doc.rust-lang.org/book/)، [Rust Performance Book](https://nnethercote.github.io/perf-book/) | **التالي:** [3.1 Cargo ومساحات العمل](../level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md)
