# 2.4 المكررات والدوال المغلقة (`Iterator`, `Fn`/`FnMut`/`FnOnce`)

المكررات (`Iterator`) في Rust **كسولة (Lazy)** — لا تُنفّذ أي عمل ولا تخصّص مصفوفات وسيطة حتى يستدعي المستهلك دالة مثل `sum()` أو `collect()`، وغالبًا ما يدمجها المترجم في حلقة واحدة سريعة تزيل فحوصات الحدود (Bounds Checks).

## مثال عملي

```rust
fn main() {
    let latencies_ms = [12u32, 45, 8, 120, 30, 5];
    let threshold = 20;

    // سلسلة مكررات صفرية التخصيص (Zero-allocation pipeline):
    // لا تُنشئ أي Vec وسيط؛ عنصر واحد يمر بكل المراحل دفعة واحدة
    let slow_sum: u32 = latencies_ms
        .iter()                         // يستعير &u32
        .copied()                       // ينسخ u32 رخيصًا
        .filter(|&x| x > threshold)     // Closure تستعير threshold (تطبّق Fn)
        .map(|x| x - threshold)         // تحويل كل عنصر
        .sum();                         // المستهلك (Consumer) الذي يشغّل السلسلة

    // الدوال المغلقة تُصنّف تلقائيًا حسب طريقة التقاط البيئة:
    let mut hits = 0u32;
    let mut count_hit = |x: u32| {      // يلتقط hits بـ &mut → يطبّق FnMut
        if x > threshold { hits += 1; }
    };
    for &x in &latencies_ms { count_hit(x); }

    println!("slow_sum={slow_sum}, hits={hits}");
}
```

### خطأ قريب (Near-Miss)

```rust
// ❌ استدعاء دالة مغلقة من نوع FnOnce (تستهلك متغيرًا) مرتين
fn main() {
    let secret = String::from("key");
    let consume = move || drop(secret); // نقلت secret وأتلفته → تطبّق FnOnce فقط!

    consume();
    consume(); // خطأ ترجمة E0382: use of moved value: `consume`
}
```

**لماذا يفشل؟** بمجرد أن تستهلك الدالة المغلقة متغيرًا ملتقطًا (`drop(secret)`) لا يمكن استدعاؤها مرة ثانية لأن القيمة لم تعد موجودة؛ لذا لا تطبّق إلا `FnOnce`.

## مقارنة سمات الدوال المغلقة (`Fn` vs `FnMut` vs `FnOnce`)

| السمة | كيف تلتقط البيئة؟ | عدد مرات الاستدعاء | العلاقة الهرمية |
| --- | --- | --- | --- |
| **`Fn`** | استعارة قراءة (`&T`) | أي عدد (حتى بالتوازي) | يحقق `FnMut` و `FnOnce` |
| **`FnMut`** | استعارة تعديل (`&mut T`) | عدة مرات بالتتابع | يحقق `FnOnce` |
| **`FnOnce`** | نقل ملكية (`T`) | **مرة واحدة فقط** | الأعمّ (يقبل كل الـ Closures) |

- **مقارنة طرق التكرار:** `.iter()` يعطي `&T` (يُبقي المجموعة)، `.iter_mut()` يعطي `&mut T` (تعديل بالمكان)، `.into_iter()` يستهلك المجموعة ويعطي `T`.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا المكررات أسرع أحيانًا من `for i in 0..v.len()`؟** الفهرسة اليدوية `v[i]` تفرض فحص حدود (`i < len`) في كل دورة؛ بينما `.iter()` يتقدم بالمؤشر مباشرةً داخل النطاق المضمون مما يسهّل على LLVM توليد تعليمات **SIMD (Auto-vectorization)**.
- **احذر من التخصيص الخفي:** استدعاء `.collect::<Vec<_>>()` في منتصف سلسلة طويلة يخصص ذاكرة Heap؛ أبقِ السلسلة كسولة واجمع في النهاية فقط (أو لا تجمع أصلًا واستخدم `.sum()`/`.fold()`/`.for_each()`).

## خطأ شائع

> **الخطأ:** كتابة `data.iter().map(|x| println!("{x}"));` دون مستهلك ثم الاستغراب لماذا لم يُطبع شيء.
> **التصحيح:** `map` محوّل كسول لا يفعل شيئًا وحده (وسيحذّرك المترجم `unused Map that must be used`)؛ للتأثيرات الجانبية استخدم `for` أو `.for_each(...)`.

## توقّع النتيجة

كم مرة ستُطبع كلمة `"check"` في هذا الكود؟

```rust
fn main() {
    let first_big = [1, 2, 10, 20, 30]
        .iter()
        .inspect(|x| println!("check {x}"))
        .find(|&&x| x >= 10);
    println!("found={first_big:?}");
}
```

<details>
<summary>تحقق من توقعك</summary>

**3 مرات فقط** (`1`, `2`, `10`) ثم يتوقف فورًا!
لأن المكررات كسولة، `find` توقف السحب فور العثور على أول مطابقة (`10`) ولم تلمس `20` و `30` إطلاقًا.

</details>

## تحدي

لديك مصفوفة سجلات `let logs = ["INFO ok", "ERR disk", "ERR net", "INFO done"];`. باستخدام سلسلة مكررات واحدة (دون حلقة `for` يدوية)، احسب عدد السطور التي تبدأ بـ `"ERR "` واستخرج مجموع أطوال الرسائل بعد `"ERR "` (تلميح: `filter_map(|s| s.strip_prefix("ERR "))`).

<details>
<summary>الحل المقترح</summary>

```rust
fn main() {
    let logs = ["INFO ok", "ERR disk", "ERR net", "INFO done"];
    let (count, total_len) = logs
        .iter()
        .filter_map(|s| s.strip_prefix("ERR "))
        .fold((0usize, 0usize), |(c, len), msg| (c + 1, len + msg.len()));
    println!("count={count}, total_len={total_len}");
}
```

</details>

---

- سلاسل `Iterator` كسولة ولا تخصّص ذاكرة وسيطة؛ العمل يبدأ فقط عند المستهلك (`sum`, `find`, `fold`, `collect`).
- عند كتابة دوال تقبل Closure، اطلب أضعف قيد ممكن (`FnOnce` إن كنت تستدعيها مرة، ثم `FnMut`، ثم `Fn`).
- المكررات تزيل فحوصات الحدود المتكررة وتمكّن المترجم من تحسينات SIMD تلقائيًا.

**المصادر:** [The Rust Programming Language (Ch. 13)](https://doc.rust-lang.org/book/)، [The Rust Performance Book](https://nnethercote.github.io/perf-book/) | **التالي:** [2.5 المؤشرات الذكية والتعديل الداخلي](05-smart-pointers-and-interior-mutability.md)
