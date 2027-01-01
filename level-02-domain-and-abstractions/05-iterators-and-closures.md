# 2.5 المكررات والدوال المغلقة (`Iterator`, `Fn`/`FnMut`/`FnOnce`)

عند معالجة قائمة بيانات عبر عدة خطوات — مثل التصفية ثم التحويل ثم الجمع — تضطر في لغات كثيرة إلى إنشاء مصفوفة مؤقتة بعد كل خطوة. في Rust، **المكررات (`Iterator`) كسولة**: لا تُنفّذ أي عمل ولا تحجز مصفوفات وسيطة حتى يطلب المستهلك النتيجة النهائية (مثل `sum()` أو `collect()`), وتعمل مع **الدوال المغلقة (`Closures`)** لتُدمج السلسلة كلها في حلقة واحدة سريعة.

**خريطة الدرس:** نبدأ بصياغة الدالة المغلقة (`|x| ...`) وتصنيفها (`Fn`، `FnMut`، `FnOnce`)، ثم **`std::array::from_fn`** وسلسلة مكرّرات كسولة في **مثال عملي**، ثم نبني **مكرّرًا مخصصًا** ونعيد الدوال المغلقة، ثم التجميع بقصر الدائرة `collect::<Result<Vec<_>, _>>()`، ونختم بقسم متقدم اختياري يشرح تحويل الدوال المغلقة داخليًا و `for<'a>` ودمج المكررات.

## 1. الدوال المغلقة (`|x| ...`) وتصنيفها (`Fn`، `FnMut`، `FnOnce`)

**المشكلة في جملة:** كيف تمرّر قطعة منطق صغيرة (مثل شرط تصفية أو معادلة تحويل) لدالة أخرى مع السماح لها بقراءة متغيرات من النطاق المحيط؟

**تشبيه حسي واضح:** الدالة المغلقة مثل **ورقة تعليمات صغيرة تحملها معك وتلتقط أرقامًا من السبورة القريبة**: إذا كانت تقرأ الرقم فقط فهي **`Fn`**، وإذا عدّلت الرقم فهي **`FnMut`**، وإذا أخذت البطاقة وأتلفتها فهي **`FnOnce`**.

**كود قصير:** نكتب دالة مغلقة تقرأ `threshold` (`Fn`) وأخرى تعدّل `hits` (`FnMut`):

```rust
let threshold = 20u32;
let is_slow = |ms: u32| ms > threshold; // Fn: يستعير threshold للقراءة فقط

let mut hits = 0u32;
let mut count_hit = |ms: u32| hits += u32::from(ms > threshold); // FnMut: يعدّل hits
count_hit(45);
count_hit(12);
count_hit(30);
println!("45={} | hits={hits}", is_slow(45));
// 45=true | hits=2
```

توضع معاملات الدالة المغلقة بين خطّين عموديين **`|ms|`**، وتلتقط تلقائيًا المتغيرات التي تستخدمها من النطاق المحيط. لأن `is_slow` تقرأ `threshold` فقط تصنّفها Rust كـ **`Fn`** وتُستدعى مرارًا، بينما تعدّل `count_hit` المتغير `hits` فتصبح **`FnMut`** وتتطلب أن يكون المتغير `mut`.

وإذا استهلك جسم الدالة قيمة ملتقطة (مثل `drop(secret)`), تصبح **`FnOnce`** ولا تُستدعى إلا مرة واحدة؛ أما الكلمة المفتاحية **`move`** فتحدّد فقط أن المتغيرات تدخل بالملكية بدل الاستعارة.

### خطأ قريب (Near-Miss): استدعاء دالة `FnOnce` مرتين

حين تنقل الدالة المغلقة قيمة مملوكة وتستهلكها داخل جسمها (مثل `drop(secret)`), لا تعود قابلةً للاستدعاء أكثر من مرة، فيمنع المترجم الاستدعاء الثاني:

```rust
// ❌ استدعاء دالة مغلقة من نوع FnOnce (تستهلك متغيرًا) مرتين
let secret = String::from("key");
let consume = move || drop(secret); // نقلت secret وأتلفته → تطبّق FnOnce فقط!

consume();
consume(); // خطأ ترجمة E0382: use of moved value: `consume`
```

**لماذا يفشل؟** بمجرد استهلاك `secret` لم تعد القيمة موجودة؛ لذا لا تطبّق الدالة إلا `FnOnce` ويرفض المترجم الاستدعاء الثاني بـ **`E0382`**.

## 2. بناء المصفوفات ثابتة الطول بدالة مغلقة: `std::array::from_fn`

**المشكلة في جملة:** تهيئة مصفوفة ثابتة الطول `[T; N]` بحلقة `for` يدوية يتطلب مصفوفة مؤقتة بقيم افتراضية حتى لو لم يكن `T` يطبّق `Default` أو `Copy`.

**تشبيه حسي واضح:** **`std::array::from_fn(|i| ...)`** مثل خط تجميع آلي يبني كل خانة مباشرةً في مكانها النهائي اعتمادًا على رقمها `i` — وحدود هذا التشبيه أنه يُقيّم الدالة المغلقة بالترتيب من `0` إلى `N - 1` لمصفوفات ذات طول ثابت معروف وقت الترجمة فقط.

**كود قصير:** نعيد كتابة جمع `VecN<const N: usize>` من [الدرس 2.2](02-generics-and-trait-bounds.md) بسطر واحد واضح:

```rust
struct VecN<const N: usize> {
    vals: [f64; N],
}
impl<const N: usize> VecN<N> {
    fn new(vals: [f64; N]) -> Self {
        Self { vals }
    }
    fn add(self, rhs: Self) -> Self {
        Self::new(std::array::from_fn(|i| self.vals[i] + rhs.vals[i]))
    }
}
let sum_vec = VecN::<2>::new([1.0, 2.0]).add(VecN::new([3.0, 4.0]));
println!("sum={:?}", sum_vec.vals);
// sum=[4.0, 6.0]
```

تستدعي `std::array::from_fn` الدالة المغلقة لكل فهرس وتجمع العنصرين المقابلين مباشرةً داخل المصفوفة الناتجة دون الحاجة لتهيئة مصفوفة مؤقتة `[0.0; N]`.

## مثال عملي: سلسلة مكرّرات كسولة صفرية التخصيص مع `Fn` و `FnMut`

**المشكلة في جملة:** تصفية قائمة أرقام ثم تحويلها وجمعها بحلقات منفصلة ومصفوفات وسيطة يهدر الذاكرة ويكرّر المرور على البيانات.

**تشبيه حسي واضح:** سلسلة المكرّرات الكسولة مثل أنابيب متصلة لا تتحرّك فيها قطرة ماء إلا عندما يفتح المستهلك الصنبور في النهاية (`.sum()`) — وحدود هذا التشبيه أن إضافة `.collect::<Vec<_>>()` في المنتصف تكسر الكسل وتخصّص ذاكرة وسيطة.

**كود قصير:** نجمع المكرّرات الكسولة مع دالة مغلقة من نوع `FnMut` في خط معالجة واحد لا يخصّص أي `Vec` وسيط:

```rust
let latencies_ms = [12u32, 45, 8, 120, 30, 5];
let threshold = 20;
let slow_sum: u32 = latencies_ms.iter().copied()
    .filter(|&ms| ms > threshold)
    .map(|ms| ms - threshold)
    .sum();
let mut hits = 0u32;
let mut count_hit = |ms: u32| hits += u32::from(ms > threshold);
for &ms in &latencies_ms {
    count_hit(ms);
}
println!("slow_sum={slow_sum}, hits={hits}");
// slow_sum=135, hits=3
```

تسحب `.sum()` العناصر واحدًا تلو الآخر عبر `filter` و`map` فتجمع الفروق `(45-20) + (120-20) + (30-20) = 135` دون تخصيص أي متجه وسيط، بينما تعدّل الدالة المغلقة `count_hit` المتغير الخارجي `hits` عبر `&mut` (لذلك تطبّق `FnMut`) لتسجّل `3` حالات بطء.

---

## 3. استقلالية `move` عن `Fn` والالتقاط المنفصل للحقول

**المشكلة في جملة:** يخلط كثيرون بين كلمة `move` وبين سمة `FnOnce`، أو يظنون أن التقاط حقل من هيكل يمنع تعديل بقية حقوله.

**تشبيه حسي واضح:** كلمة **`move`** تحدّد «كيف تدخل الأدوات إلى حقيبة الدالة» (نقل ملكية بدل استعارة)، بينما تحدّد **`Fn`/`FnMut`/`FnOnce`** «ماذا تفعل الدالة بتلك الأدوات أثناء العمل» — وحدود هذا التشبيه أن الأنواع التي تطبّق `Copy` مثل `u32` تُنسخ داخل الحقيبة ويبقى الأصل منفصلًا.

- **`move`** تحدد **كيف تدخل المتغيرات** إلى الدالة المغلقة (بالملكية بدل الاستعارة).
- **`Fn` / `FnMut` / `FnOnce`** تتحدد **بما يفعله جسم الدالة**: إذا قرأ الحقل المملوك فقط دون إتلافه تظل الدالة **`Fn`** وتُستدعى مرارًا:

```rust
fn call_twice<F: Fn(&str) -> String>(func: F) -> (String, String) {
    (func("a"), func("b"))
}

let prefix = String::from("srv");
let tagger = move |msg: &str| format!("{prefix}:{msg}"); // تملك prefix وتقرؤها فقط -> Fn!
let (first, second) = call_twice(tagger);

let add: fn(i32, i32) -> i32 = |lhs, rhs| lhs + rhs; // غير ملتقطة -> مؤشر دالة fn
println!("{first} | {second} | sum={}", add(2, 3));
// srv:a | srv:b | sum=5
```

ينقل `move` ملكية `prefix` إلى `tagger`، لكن لأن جسمها يقرأها فقط دون إتلافها تظل تطبّق `Fn` وتُستدعى مرتين داخل `call_twice`. ولأن `|lhs, rhs| lhs + rhs` لا يلتقط أي متغير خارجي، يتحوّل تلقائيًا إلى مؤشر دالة عادي `fn(i32, i32) -> i32`.

وبفضل **الالتقاط المنفصل للحقول (`Disjoint Capture`)**، إذا قرأت دالة مغلقة حقلًا واحدًا مثل `cfg.port` يلتقط المترجم ذلك الحقل وحده، فيظل بإمكانك تعديل `cfg.host`. وانتبه: عند استخدام `move` مع نوع `Copy` مثل `u32` تُنسخ القيمة داخل الدالة ويبقى الأصل دون تغيير:

```rust
struct Config {
    host: String,
    port: u16,
}
let mut cfg = Config { host: "127.0.0.1".into(), port: 8080 };
let read_port = || cfg.port; // يلتقط cfg.port فقط
cfg.host.push_str(":tls");
let mut count = 0u32;
let mut inc_copy = move || {
    count += 1;
    count
}; // ينسخ count لأن u32: Copy!
println!("inc={} | orig_count={count} | host={} port={}", inc_copy(), cfg.host, read_port());
// inc=1 | orig_count=0 | host=127.0.0.1:tls port=8080
```

يلتقط `read_port` الحقل `cfg.port` وحده، ما يتيح تعديل `cfg.host` بالتوازي ثم استدعاء `read_port()`. أما `move` مع `count` (`u32: Copy`) فينسخ القيمة داخل `inc_copy`، فيرتفع العدّاد الداخلي إلى `1` بينما يبقى `count` الأصلي `0`.

---

## 4. بناء مكرّر مخصص (`Iterator`/`FromIterator`) وإرجاع الدوال المغلقة

**المشكلة في جملة:** كيف تجعل هيكلك الخاص يعمل مع حلقة `for` وكل محوّلات المكتبة القياسية (`.map` و`.collect`)، وكيف تُرجع دالةً مغلقةً من دالة أخرى؟

**تشبيه حسي واضح:** تنفيذ `Iterator` مثل تزويد قطارك بمقبس قياسي يركب على كل سكك Rust (`for` و`.filter` و`.sum`)، بينما إرجاع `impl Fn` كإعطاء مسار واحد ثابت مقابل `Box<dyn Fn>` لمفترق طرق — وحدود هذا التشبيه أن كل دالة مغلقة لها نوع فريد مجهول فلا يمكن إرجاع اثنتين مختلفتين بـ `impl Fn`.

تحوّل Rust حلقة `for x in coll` إلى استدعاء `IntoIterator::into_iter(coll)` ثم سحب العناصر بـ `next()`. لبناء مكرّر مخصص يكفي تعريف `type Item` ودالة `next(&mut self) -> Option<Self::Item>`:

```rust
struct StepRange {
    cur: u32,
    end: u32,
    step: u32,
}
impl Iterator for StepRange {
    type Item = u32;
    fn next(&mut self) -> Option<u32> {
        if self.cur >= self.end {
            return None;
        }
        let val = self.cur;
        self.cur += self.step;
        Some(val)
    }
}
println!("{:?}", StepRange { cur: 1, end: 8, step: 2 }.collect::<Vec<u32>>());
// [1, 3, 5, 7]
```

تعيد `next` القيمة الحالية ثم تزيد `cur` بمقدار `step` حتى تبلغ `end` فتعيد `None`، وبفضل تنفيذ `Iterator` وحده تصبح كل محوّلات المكتبة القياسية مثل `.collect()` متاحة تلقائيًا.

ولتمكين نوعك المخصص من استقبال `.collect()` مباشرةً، طبّق سمة **`FromIterator`**:

```rust
struct SumStats {
    count: usize,
    total: u32,
}
impl FromIterator<u32> for SumStats {
    fn from_iter<I: IntoIterator<Item = u32>>(iter: I) -> Self {
        iter.into_iter().fold(Self { count: 0, total: 0 }, |acc, val| Self {
            count: acc.count + 1,
            total: acc.total + val,
        })
    }
}
let stats: SumStats = [1u32, 3, 5, 7].into_iter().collect();
println!("count={} total={}", stats.count, stats.total);
// count=4 total=16
```

يمرّر `.collect()` المكرّر إلى `SumStats::from_iter` الذي يطوي العناصر بـ `fold` لحساب العدد (`4`) والمجموع (`16`) في مرور واحد دون تخصيص متجه وسيط.

ولإرجاع دالة مغلقة من دالة: استخدم **`impl Fn(...) -> ...`** عند وجود مسار واحد (صفر تكلفة)، أو **`Box<dyn Fn(...) -> ...>`** عند إرجاع دوال مغلقة مختلفة في فروع `if/else`:

```rust
fn make_scaler(factor: u32) -> impl Fn(u32) -> u32 {
    move |val| val * factor
}
fn make_op(add_one: bool) -> Box<dyn Fn(u32) -> u32> {
    if add_one {
        Box::new(|val| val + 1)
    } else {
        Box::new(|val| val * 2)
    }
}

let scale = make_scaler(3);
let op = make_op(true);
println!("res={}", op(scale(5)));
// res=16
```

تعيد `make_scaler(3)` نوعًا معتمًا واحدًا (`impl Fn`) يضرب المدخل في `3` بصفر تخصيص، بينما تعيد `make_op(true)` كائن سمة على الكومة (`Box<dyn Fn>`) ليقبل فرعا `if/else` دالتَين مغلقتَين مختلفتَي النوع.

---

## 5. التجميع بقصر الدائرة: `collect::<Result<Vec<_>, _>>()`

**المشكلة في جملة:** عند تحليل قائمة نصوص قد يفشل أحدها، نريد التوقف فور أول خطأ وإرجاع `Result<Vec<T>, E>` بدل جمع كل الأخطاء أو كتابة حلقة يدوية.

**تشبيه حسي واضح:** هذا التجميع مثل مفتّش جودة يفحص قطعًا على حزام ناقل: يوقف الحزام فور أول قطعة تالفة ويُعيد تقرير العطل مباشرةً — وحدود هذا التشبيه أنه يُرجع أول خطأ فقط، فإذا أردت جمع كل الأخطاء دفعةً واحدةً فاستخدم `partition` أو حلقة صريحة.

**كود قصير:** عندما تمرّ سلسلة من `Result<T, E>` إلى **`.collect::<Result<Vec<_>, _>>()`**، يقلبها المترجم إلى `Result<Vec<T>, E>` ويتوقف فور ظهور أول `Err(e)`:

```rust
let raw = ["80", "443", "not-a-port", "8080"];
let mut evaluated = 0usize;
let parsed: Result<Vec<u16>, _> = raw
    .iter()
    .map(|entry| {
        evaluated += 1;
        entry.parse::<u16>()
    })
    .collect::<Result<Vec<_>, _>>();
println!("is_err={} | evaluated={evaluated}", parsed.is_err());
// is_err=true | evaluated=3
let ok: Result<Vec<u16>, _> = ["80", "443"].iter().map(|entry| entry.parse::<u16>()).collect();
println!("ok={ok:?}");
// ok=Ok([80, 443])
```

يقيّم المكرّر `"80"` و`"443"` ثم يفشل عند `"not-a-port"` فيتوقف فورًا عند `evaluated == 3` دون لمس `"8080"`، بينما يُرجع المسار الثاني `Ok(vec![80, 443])` في خطوة واحدة عندما تنجح كل العناصر.

---

## مقارنة سمات الدوال المغلقة (`Fn` vs `FnMut` vs `FnOnce`)

يُلخّص الجدول التالي الفروق الحاسمة بين سمات الدوال المغلقة الثلاث وعلاقتها الهرمية:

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

### ب) القيود عالية الرتبة على الأعمار (`for<'a>` — *Higher-Rank Trait Bounds* / HRTB)

كما رأينا مع مؤشرات الدوال في [الدرس 1.8](../level-01-foundations/08-lifetime-variance.md)، عندما تُنشئ دالةٌ متغيرًا محليًا بداخلها وتمرّر مرجعًا إليه لدالة مغلقة، يعني القيد **`where F: for<'a> Fn(&'a str) -> &'a str`** أن `F` تعمل لأي عمر محلي تختاره الدالة المناداة بنفسها (وليس عمرًا يختاره المستدعي في رأس الدالة):

```rust
fn transform_local<F>(transform: F) -> String
where
    F: for<'a> Fn(&'a str) -> &'a str,
{
    let local = String::from("  rust-systems  ");
    transform(&local).to_owned()
}

println!("cleaned={}", transform_local(|text| text.trim()));
// cleaned=rust-systems
```

يُنشئ `transform_local` النص المحلي `local` داخل الدالة ويمرّر `&local` إلى `transform` لأن القيد `for<'a> Fn(&'a str) -> &'a str` يضمن قبولها لأي عمر داخلي، ثم نحوّل الشريحة العائدة إلى `String` مملوك بـ `.to_owned()` قبل إسقاط `local`.

**لماذا نستخدم `for<'a>` بدل `<'a>` على رأس الدالة؟** رفع `'a` إلى توقيع الدالة يجعل المستدعي يختار عمرًا أطول من `local` فيرفضه المترجم بـ `E0597` — وقد برهنّا هذا الخطأ القريب تفصيلًا في [الدرس 1.8 (التباين و`for<'a>`)](../level-01-foundations/08-lifetime-variance.md).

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
    .inspect(|val| println!("check {val}"))
    .find(|&&val| val >= 10);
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
        if self.0 == 0 {
            return None;
        }
        let cur = self.0;
        self.0 -= 1;
        Some(cur)
    }
}
fn make_offset(delta: u32) -> impl Fn(u32) -> u32 {
    move |x| x + delta
}
let out: Vec<u32> = Countdown(3).map(make_offset(10)).collect();
println!("out={out:?}");
// out=[13, 12, 11]
```

يطبّق `Countdown` السمة `Iterator` بإرجاع القيمة الحالية وتنقيص `self.0` حتى الصفر ثم إرجاع `None`، بينما تعيد `make_offset` دالة مغلقة تلتقط `delta` بالملكية عبر `move` لتضيف `10` لكل عنصر داخل `.map(...)`.

</details>

---

- الدوال المغلقة تُفكّك إلى هياكل مجهولة على المكدس؛ و `move` مستقل عن `Fn`/`FnMut`/`FnOnce` التي يحددها سلوك جسم الدالة، بينما تبني `std::array::from_fn(|i| ...)` مصفوفات `[T; N]` مباشرةً.
- استخدم `.collect::<Result<Vec<_>, _>>()` لتجميع النتائج بقصر الدائرة، و `for<'a>` عندما تحتاج الدالة المناداة لتمرير مراجع محلية للدالة المغلقة.
- سلاسل `Iterator` كسولة وتندمج في حلقة واحدة بلا تخصيص وسيط؛ اطلب دائمًا أضعف قيد ممكن (`FnOnce` ثم `FnMut` ثم `Fn`)، وطبّقها عمليًا في [`exercises/ex-02-typestate/`](../exercises/ex-02-typestate/).

**المصادر:** [The Rust Programming Language (Ch. 13)](https://doc.rust-lang.org/book/)، [The Rustonomicon — Higher-Rank Trait Bounds (HRTBs)](https://doc.rust-lang.org/nomicon/hrtb.html)، [The Rust Reference — Closure Types](https://doc.rust-lang.org/reference/types/closure.html)، [The Rust Performance Book](https://nnethercote.github.io/perf-book/) | **السابق:** [2.4 المؤشرات الذكية والتعديل الداخلي](04-smart-pointers-and-interior-mutability.md) | **التالي:** [2.6 نمط الحالة بالأنواع (`Typestate`)، `Newtype`، وفرض الثوابت وقت الترجمة](06-typestate-and-invariants.md) | **الدليل:** [دليل المستوى](./README.md)
