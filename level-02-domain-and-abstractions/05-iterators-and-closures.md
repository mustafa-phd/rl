# 2.5 المكررات والدوال المغلقة (`Iterator`, `Fn`/`FnMut`/`FnOnce`)

عند معالجة قائمة بيانات عبر عدة خطوات — مثل التصفية ثم التحويل ثم الجمع — تضطر في لغات كثيرة إلى إنشاء مصفوفة مؤقتة بعد كل خطوة. في Rust، **المكررات (`Iterator`) كسولة**: لا تُنفّذ أي عمل ولا تحجز مصفوفات وسيطة حتى يطلب المستهلك النتيجة النهائية (مثل `sum()` أو `collect()`), وتعمل مع **الدوال المغلقة (`Closures`)** لتُدمج السلسلة كلها في حلقة واحدة سريعة.

**خريطة الدرس:** نبدأ بصياغة الدالة المغلقة (`|x| ...`) وتصنيفها (`Fn`، `FnMut`، `FnOnce`)، ثم **`std::array::from_fn`** وسلسلة مكرّرات كسولة في **مثال عملي**، ثم نبني **مكرّرًا مخصصًا** ونعيد الدوال المغلقة، ثم التجميع بقصر الدائرة `collect::<Result<Vec<_>, _>>()`، ونختم بقسم متقدم اختياري يشرح تحويل الدوال المغلقة داخليًا و `for<'a>` ودمج المكررات.

## 1. الدوال المغلقة (`|x| ...`) وتصنيفها (`Fn`، `FnMut`، `FnOnce`)

**المشكلة في جملة:** كيف تمرّر قطعة منطق صغيرة (مثل شرط تصفية أو معادلة تحويل) لدالة أخرى مع السماح لها بقراءة متغيرات من النطاق المحيط؟

**تشبيه حسي واضح:** الدالة المغلقة مثل **ورقة تعليمات صغيرة تحملها معك وتلتقط أرقامًا من السبورة القريبة**: إذا كانت تقرأ الرقم فقط فهي **`Fn`**، وإذا عدّلت الرقم فهي **`FnMut`**، وإذا أخذت البطاقة وأتلفتها فهي **`FnOnce`**.

**كود قصير:** نكتب دالة مغلقة تقرأ `threshold` (`Fn`) وأخرى تعدّل `hits` (`FnMut`):

```rust
let threshold = 20u32;
let is_slow = |x: u32| x > threshold; // Fn: يستعير threshold للقراءة فقط

let mut hits = 0u32;
let mut count_hit = |x: u32| { if x > threshold { hits += 1; } }; // FnMut: يعدّل hits
count_hit(45);
count_hit(12);
count_hit(30);
println!("45={} | hits={hits}", is_slow(45));
// 45=true | hits=2
```

**ما يحدث خطوة خطوة:**
1. توضع معاملات الدالة المغلقة بين خطّين عموديين **`|x|`**، وتلتقط تلقائيًا المتغيرات التي تستخدمها من النطاق المحيط.
2. لأن `is_slow` تقرأ `threshold` فقط، تصنّفها Rust كـ **`Fn`** ويمكن استدعاؤها مرارًا.
3. لأن `count_hit` تعدّل `hits`، تصنّفها Rust كـ **`FnMut`** وتتطلب أن يكون المتغير `mut`.
4. إذا استهلك جسم الدالة قيمة ملتقطة (مثل `drop(secret)`), تصبح **`FnOnce`** ولا تُستدعى إلا مرة واحدة؛ بينما تحدّد **`move`** فقط أن المتغيرات تدخل بالملكية بدل الاستعارة.

### خطأ قريب (Near-Miss): استدعاء دالة `FnOnce` مرتين

حين ينقل الإغلاق قيمة مملوكة ويستهلكها داخل جسمه (مثل `drop(secret)`), لا يعود قابلًا للاستدعاء أكثر من مرة، فيمنع المترجم الاستدعاء الثاني:

```rust
// ❌ استدعاء دالة مغلقة من نوع FnOnce (تستهلك متغيرًا) مرتين
let secret = String::from("key");
let consume = move || drop(secret); // نقلت secret وأتلفته → تطبّق FnOnce فقط!

consume();
consume(); // خطأ ترجمة E0382: use of moved value: `consume`
```

**لماذا يفشل؟** بمجرد استهلاك `secret` لم تعد القيمة موجودة؛ لذا لا تطبّق الدالة إلا `FnOnce` ويرفض المترجم الاستدعاء الثاني بـ **`E0382`**.

## 2. بناء المصفوفات ثابتة الطول بإغلاق: `std::array::from_fn`

في [الدرس 2.2](02-generics-and-trait-bounds.md) كتبنا حلقة `for` يدوية لجمع متجهين `VecN<const N: usize>`. الآن تمنحك **`std::array::from_fn(|i| ...)`** بناء `[T; N]` مباشرةً لكل فهرس `0..N` دون مصفوفة مؤقتة:

```rust
struct VecN<const N: usize> { vals: [f64; N] }

impl<const N: usize> VecN<N> {
    fn new(vals: [f64; N]) -> Self { Self { vals } }
    fn add(self, rhs: Self) -> Self {
        Self::new(std::array::from_fn(|i| self.vals[i] + rhs.vals[i]))
    }
}

let d = VecN::<2>::new([1.0, 2.0]).add(VecN::new([3.0, 4.0]));
println!("sum={:?}", d.vals);
// sum=[4.0, 6.0]
```

## مثال عملي: سلسلة مكرّرات كسولة صفرية التخصيص مع `Fn` و `FnMut`

نجمع المكرّرات الكسولة (`.iter().copied().filter().map().sum()`) مع إغلاق `FnMut` في خط معالجة واحد لا يخصّص أي `Vec` وسيط:

```rust
let latencies_ms = [12u32, 45, 8, 120, 30, 5];
let threshold = 20;

let slow_sum: u32 = latencies_ms
    .iter().copied()
    .filter(|&x| x > threshold)
    .map(|x| x - threshold)
    .sum();

let mut hits = 0u32;
let mut count_hit = |x: u32| { if x > threshold { hits += 1; } };
for &x in &latencies_ms { count_hit(x); }
println!("slow_sum={slow_sum}, hits={hits}");
// slow_sum=135, hits=3
```

---

## 3. استقلالية `move` عن `Fn` والالتقاط المنفصل للحقول

يظن كثيرون أن `move || ...` تجعل الدالة `FnOnce` فقط — وهذا خطأ شائع:
- **`move`** تحدد **كيف تدخل المتغيرات** إلى الدالة المغلقة (بالملكية بدل الاستعارة).
- **`Fn` / `FnMut` / `FnOnce`** تتحدد **بما يفعله جسم الدالة**: إذا قرأ الحقل المملوك فقط دون إتلافه تظل الدالة **`Fn`** وتُستدعى مرارًا:

```rust
fn call_twice<F: Fn(&str) -> String>(f: F) -> (String, String) { (f("a"), f("b")) }

let prefix = String::from("srv");
let tagger = move |msg: &str| format!("{prefix}:{msg}"); // تملك prefix وتقرؤها فقط -> Fn!
let (first, second) = call_twice(tagger);

let add: fn(i32, i32) -> i32 = |a, b| a + b; // غير ملتقطة -> مؤشر دالة fn
println!("{first} | {second} | sum={}", add(2, 3));
// srv:a | srv:b | sum=5
```

وبفضل **الالتقاط المنفصل للحقول (`Disjoint Capture`)**، إذا قرأت دالة مغلقة حقلًا واحدًا مثل `cfg.port` يلتقط المترجم ذلك الحقل وحده، فيظل بإمكانك تعديل `cfg.host`. وانتبه: عند استخدام `move` مع نوع `Copy` مثل `u32` تُنسخ القيمة داخل الدالة ويبقى الأصل دون تغيير:

```rust
struct Config { host: String, port: u16 }

let mut cfg = Config { host: "127.0.0.1".into(), port: 8080 };
let read_port = || cfg.port; // يلتقط cfg.port فقط
cfg.host.push_str(":tls");
assert_eq!(read_port(), 8080);

let mut count = 0u32;
let mut inc_copy = move || {
    count += 1;
    count
}; // ينسخ count لأن u32: Copy!
assert_eq!((inc_copy(), count), (1, 0));
println!("host={} port={} | orig_count={count}", cfg.host, read_port());
// host=127.0.0.1:tls port=8080 | orig_count=0
```

---

## 4. بناء مكرّر مخصص (`Iterator`/`FromIterator`) وإرجاع الدوال المغلقة

تحوّل Rust حلقة `for x in coll` إلى استدعاء `IntoIterator::into_iter(coll)` ثم سحب العناصر بـ `next()`. لبناء مكرّر مخصص يكفي تعريف `type Item` ودالة `next(&mut self) -> Option<Self::Item>`:

```rust
struct StepRange { cur: u32, end: u32, step: u32 }
impl Iterator for StepRange {
    type Item = u32;
    fn next(&mut self) -> Option<u32> {
        if self.cur >= self.end { return None; }
        let val = self.cur;
        self.cur += self.step;
        Some(val)
    }
}
let nums: Vec<u32> = StepRange { cur: 1, end: 8, step: 2 }.collect();
println!("nums={nums:?}");
// nums=[1, 3, 5, 7]
```

ولتمكين نوعك المخصص من استقبال `.collect()` مباشرةً، طبّق سمة **`FromIterator`**:

```rust
struct SumStats { count: usize, total: u32 }
impl FromIterator<u32> for SumStats {
    fn from_iter<I: IntoIterator<Item = u32>>(iter: I) -> Self {
        iter.into_iter().fold(Self { count: 0, total: 0 }, |acc, x| Self {
            count: acc.count + 1, total: acc.total + x,
        })
    }
}
let stats: SumStats = [1u32, 3, 5, 7].into_iter().collect();
println!("count={} total={}", stats.count, stats.total);
// count=4 total=16
```

ولإرجاع دالة مغلقة من دالة: استخدم **`impl Fn(...) -> ...`** عند وجود مسار واحد (صفر تكلفة)، أو **`Box<dyn Fn(...) -> ...>`** عند إرجاع دوال مغلقة مختلفة في فروع `if/else`:

```rust
fn make_scaler(k: u32) -> impl Fn(u32) -> u32 { move |x| x * k }
fn make_op(add_one: bool) -> Box<dyn Fn(u32) -> u32> {
    if add_one { Box::new(|x| x + 1) } else { Box::new(|x| x * 2) }
}

let (scale, op) = (make_scaler(3), make_op(true));
println!("res={}", op(scale(5)));
// res=16
```

---

## 5. التجميع بقصر الدائرة: `collect::<Result<Vec<_>, _>>()`

عندما تمرّ سلسلة من `Result<T, E>` إلى **`.collect::<Result<Vec<_>, _>>()`**، يقلبها المترجم إلى `Result<Vec<T>, E>` ويتوقف فور ظهور أول `Err(e)` دون تقييم بقية العناصر:

```rust
let raw = ["80", "443", "bad", "8080"];
let mut evaluated = 0usize;
let parsed: Result<Vec<u16>, _> = raw
    .iter()
    .map(|s| {
        evaluated += 1;
        s.parse::<u16>()
    })
    .collect::<Result<Vec<_>, _>>();
assert!(parsed.is_err() && evaluated == 3); // توقف عند "bad" ولم يلمس "8080"
assert_eq!(
    ["80", "443"].iter().map(|s| s.parse::<u16>()).collect::<Result<Vec<_>, _>>(),
    Ok(vec![80, 443]),
);
```

---

## مقارنة سمات الدوال المغلقة (`Fn` vs `FnMut` vs `FnOnce`)

| السمة | كيف يستخدم الجسم الحقول الملتقطة؟ | عدد مرات الاستدعاء | العلاقة الهرمية |
| --- | --- | --- | --- |
| **`Fn`** | قراءة فقط (`&self`) — حتى مع `move`! | أي عدد عبر `&self` | يحقق `FnMut` و `FnOnce` |
| **`FnMut`** | تعديل الحقول (`&mut self`) | عدة مرات بالتتابع | يحقق `FnOnce` |
| **`FnOnce`** | استهلاك/نقل حقل (`self`) | **مرة واحدة فقط** | الأعمّ (يقبل كل الدوال المغلقة) |

- **طرق التكرار:** `.iter()` يعطي `&T`، و `.iter_mut()` يعطي `&mut T`، و `.into_iter()` يستهلك المجموعة ويعطي `T`.

---

## قسم متقدم يمكن تخطيه: تفكيك الدوال المغلقة، قيود `for<'a>`، ودمج المكررات

> يمكنك تخطي هذا القسم في القراءة الأولى والعودة إليه عند كتابة دوال عامة تقبل دوال مغلقة تستعير مراجع محلية.

### أ) كيف يفكّك المترجم الدالة المغلقة ويدمج المكررات؟

يولّد المترجم لكل دالة مغلقة **هيكلًا مجهولًا فريدًا** على المكدس يحمل المتغيرات الملتقطة كحقول (وحجمه `0` بايت إن لم يلتقط شيئًا)، ثم يدمج سلسلة `.iter().filter().map().sum()` في حلقة آلة واحدة دون تخصيص مصفوفات وسيطة وبلا فحوصات حدود متكررة. وفي المكررات المتفرّعة مثل `Chain` و `FlatMap` يتفوّق التكرار الداخلي (`fold`/`for_each`) على `next()` بتقليل الفحوصات الشرطية.

### ب) القيود عالية الرتبة على الأعمار (`for<'a>` — HRTB)

عندما تُنشئ دالةٌ متغيرًا محليًا بداخلها وتمرّر مرجعًا إليه لدالة مغلقة، يعني القيد **`where F: for<'a> Fn(&'a str) -> &'a str`** أن `F` تعمل لأي عمر محلي تختاره الدالة المناداة بنفسها (وليس عمرًا يختاره المستدعي في رأس الدالة):

```rust
fn transform_local<F>(f: F) -> String
where
    F: for<'a> Fn(&'a str) -> &'a str,
{
    let local = String::from("  rust-systems  ");
    f(&local).to_owned()
}

println!("cleaned={}", transform_local(|s| s.trim()));
// cleaned=rust-systems
```

### خطأ قريب: رفع العمر `'a` إلى رأس الدالة بدل `for<'a>`

إذا كُتب العمر `'a` على توقيع الدالة نفسه، يختاره المستدعي فيكون أطول من عمر المتغيرات المحلية داخل الدالة فيرفضه المترجم:

```rust
// ❌ وضع `'a` على الدالة يعني أن المستدعي يختار `'a` (أطول من جسم الدالة!)
fn bad_transform<'a, F>(f: F) -> String
where
    F: Fn(&'a str) -> &'a str,
{
    let local = String::from("  rust  ");
    f(&local).to_owned() // خطأ ترجمة E0597: `local` does not live long enough
}
println!("{}", bad_transform(|s| s.trim()));
```

**لماذا يفشل؟** لأن `'a` يمتد لما بعد انتهاء الدالة بينما `local` يُدمَّر عند نهايتها (`E0597`). الحل هو `for<'a>`.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا المكررات أسرع أحيانًا من `for i in 0..v.len()`؟** الفهرسة اليدوية `v[i]` تفرض فحص حدود (`i < len`) في كل دورة؛ بينما `.iter()` يتقدم بالمؤشر مباشرةً داخل النطاق المضمون مما يسهّل على المترجم دمج السلسلة وتسريعها.
- **احذر من التخصيص الخفي:** استدعاء `.collect::<Vec<_>>()` في منتصف سلسلة طويلة يخصص ذاكرة Heap ويكسر الاندماج؛ أبقِ السلسلة كسولة واجمع في النهاية فقط (أو استخدم `.sum()`/`.fold()`/`.for_each()`).

## خطأ شائع

> **الخطأ:** كتابة `data.iter().map(|x| println!("{x}"));` دون مستهلك ثم الاستغراب لماذا لم يُطبع شيء، أو الظن أن إضافة `move` تمنع الدالة المغلقة من تطبيق `Fn`.
> **التصحيح:** `map` محوّل كسول لا يفعل شيئًا وحده — للتأثيرات الجانبية استخدم `for` أو `.for_each(...)`. و `move` يحدد طريقة الالتقاط فقط بينما يحدد جسم الدالة سمة `Fn`/`FnMut`/`FnOnce`.

## توقّع النتيجة

كم مرة ستُطبع كلمة `"check"` في هذا الكود؟

```rust
let first_big = [1, 2, 10, 20, 30]
    .iter()
    .inspect(|x| println!("check {x}"))
    .find(|&&x| x >= 10);
println!("found={first_big:?}");
```

<details>
<summary>تحقق من توقعك</summary>

**3 مرات فقط** (`1`, `2`, `10`) ثم يتوقف فورًا!
لأن المكررات كسولة، `find` توقف السحب فور العثور على أول مطابقة (`10`) ولم تلمس `20` و `30` إطلاقًا.
</details>

## تحدي

ابنِ مكرّرًا مخصصًا `struct Countdown(u32)` يطبّق `Iterator<Item = u32>` ويعيد الأرقام تنازليًا من `n` حتى `1` (ثم `None`)، واكتب دالة `fn make_offset(delta: u32) -> impl Fn(u32) -> u32`، ثم اجمع ناتج `Countdown(3).map(make_offset(10))` في `Vec<u32>` وتحقق أنه يساوي `[13, 12, 11]`.

<details>
<summary>الحل المقترح</summary>

```rust
struct Countdown(u32);
impl Iterator for Countdown {
    type Item = u32;
    fn next(&mut self) -> Option<u32> {
        if self.0 == 0 { return None; }
        let cur = self.0;
        self.0 -= 1;
        Some(cur)
    }
}
fn make_offset(delta: u32) -> impl Fn(u32) -> u32 { move |x| x + delta }
let out: Vec<u32> = Countdown(3).map(make_offset(10)).collect();
assert_eq!(out, vec![13, 12, 11]);
println!("countdown={out:?}");
// countdown=[13, 12, 11]
```
</details>

---

- الدوال المغلقة تُفكّك إلى هياكل مجهولة على المكدس؛ و `move` مستقل عن `Fn`/`FnMut`/`FnOnce` التي يحددها سلوك جسم الدالة، بينما تبني `std::array::from_fn(|i| ...)` مصفوفات `[T; N]` مباشرةً.
- استخدم `.collect::<Result<Vec<_>, _>>()` لتجميع النتائج بقصر الدائرة، و `for<'a>` عندما تحتاج الدالة المناداة لتمرير مراجع محلية للدالة المغلقة.
- سلاسل `Iterator` كسولة وتندمج في حلقة واحدة بلا تخصيص وسيط؛ اطلب دائمًا أضعف قيد ممكن (`FnOnce` ثم `FnMut` ثم `Fn`)، وطبّقها عمليًا في [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [The Rust Programming Language (Ch. 13)](https://doc.rust-lang.org/book/)، [The Rustonomicon — Higher-Rank Trait Bounds (HRTBs)](https://doc.rust-lang.org/nomicon/hrtb.html)، [The Rust Reference — Closure Types](https://doc.rust-lang.org/reference/types/closure.html)، [The Rust Performance Book](https://nnethercote.github.io/perf-book/) | **السابق:** [2.4 المؤشرات الذكية والتعديل الداخلي](04-smart-pointers-and-interior-mutability.md) | **التالي:** [2.6 نمط الحالة بالأنواع (`Typestate`)، `Newtype`، وفرض الثوابت وقت الترجمة](06-typestate-and-invariants.md) | **الدليل:** [دليل المستوى](./README.md)
