# 7.3 التحسين الصفري التخصيص والمسارات الساخنة (`Zero-Allocation & Hot Paths`)

في المسار الساخن (`Hot Path`) الذي يتكرر ملايين المرات في الثانية، كل استدعاء غير ضروري لمخصّص الذاكرة (`malloc`/`free` عبر `String::new` أو `Vec::new` أو `format!`) يسرق عشرات إلى مئات الدورات ويزيد التجزئة والتنازع؛ **إعادة استخدام المخازن (`clear()` + `with_capacity`)**، و **`Cow<'_, str>`**، و **مخازن المكدّس (`Stack Buffers`)**، و **مخصّص الساحة (`Bump Arena`)** تزيل التخصيص تمامًا من الحلقة الساخنة.

**خريطة الدرس:** نبدأ بمثال عملي يجمع `Cow<'_, str>` وإعادة استخدام `String` عبر `std::fmt::Write`، ثم نفكّك صياغة Rust من المبادئ الأولى (`Cow<'_, str>`، `ToOwned`، `&mut Vec<T>` مقابل `&mut [T]`، و `std::fmt::Write`)، ثم نطبّق **مخزن المكدّس** و **مخصّص الساحة (`BumpArena`)** ونشرح ميكانيكا **كاش الخيوط المحلي (`tcache`) والتجزئة (`Fragmentation`)** داخل المخصّصات الحديثة.

## مثال عملي: إعادة استخدام مخزن واحد (`clear()`) + `Cow` لتصفير تخصيصات الـ Heap

```rust
use std::borrow::Cow;
use std::fmt::Write;

// 1) صفر تخصيص في الحالة الشائعة (عندما لا يحتوي النص على محرف الجدولة '\t')
fn sanitize(input: &str) -> Cow<'_, str> {
    if !input.contains('\t') {
        Cow::Borrowed(input) // لا تخصيص Heap!
    } else {
        Cow::Owned(input.replace('\t', " "))
    }
}

// 2) إعادة استخدام نفس String عبر كل دورة: clear() يصفّر len ويبقي capacity محجوزة
fn format_batch(ids: &[u32]) -> usize {
    let mut scratch = String::with_capacity(64); // تخصيص واحد فقط خارج الحلقة!
    let mut total_bytes = 0;
    for &id in ids {
        scratch.clear(); // لا يحرّر الذاكرة المحجوزة!
        let _ = write!(&mut scratch, "id={id}");
        total_bytes += scratch.len();
    }
    total_bytes
}

fn main() {
    assert!(matches!(sanitize("clean"), Cow::Borrowed(_)));
    assert!(matches!(sanitize("has\ttab"), Cow::Owned(_)));
    assert_eq!(format_batch(&[1, 22, 333]), 15);
    println!("zero-alloc hot path verified");
}
```

### تفكيك صياغة Rust من المبادئ الأولى (`Cow`، `ToOwned`، `&mut Vec<T>`، و `std::fmt::Write`)

فهم الأنواع والسمات الأربع التالية يفسّر لماذا تتيح Rust مسارات ساخنة صفرية التخصيص بأمان تام وقت الترجمة:

- **`Cow<'_, str>` (النسخ عند الكتابة والعمر المجهول `'_`):**
  - `Cow<'a, B>` هو `enum` ذو حالتين فقط: `Borrowed(&'a B)` أو `Owned(<B as ToOwned>::Owned)`.
  - كتابة **`'_`** في توقيع `fn sanitize(input: &str) -> Cow<'_, str>` هي اختصار صريح لربط عمر القيمة المرجعة بعمر المدخل `input` (مكافئة لـ `fn sanitize<'a>(input: &'a str) -> Cow<'a, str>`).
  - بفضل تطبيق `Deref<Target = str>`، يتعامل المستدعي مع النتيجة كـ `&str` موحّد سواء جاءت من استعارة مجانية أو من `String` مخصّص.
- **سمة `ToOwned` (وعلاقتها بـ `Clone` و `Borrow`):** لا يمكن تطبيق `Clone` على `str` أو `[u8]` لأنهما غير محدّدَي الحجم (`?Sized`) ولا يمكن إرجاعهما بالقيمة؛ لذا تعمّم **`ToOwned`** النسخ لتحويل نوع مستعار إلى نظيره المملوك (`str → String`، `[T] → Vec<T>`). وتكمّلها السمة العكسية **`Borrow<B>`** التي تستعير `String` كـ `&str` دون تخصيص.
- **`&mut Vec<T>` مقابل `&mut [T]`:**
  - شريحة **`&mut [T]`** مؤشر سمين `(ptr, len)` فقط؛ تتيح تعديل العناصر الموجودة في مكانها (`buf[i] = x`)، لكنها **تعجز عن تغيير الطول** (`push`/`clear`/`reserve`) لأنها لا تملك حقل `capacity`.
  - مرجع **`&mut Vec<T>`** يمنح وصولًا حصريًا لرأس المتجه الكامل `(ptr, len, cap)`، ما يتيح تفريغه بـ `clear()` وإعادة ملئه داخل حلقة ساخنة مع الاحتفاظ بنفس كتلة الـ Heap المحجوزة.
- **`std::fmt::Write` مقابل `std::io::Write`:** سمة **`std::fmt::Write`** تكتب نصوص UTF-8 مباشرة في مخزن ذاكري مثل `String` عبر `write_str(&mut self, s: &str) -> fmt::Result` (تُرجع `<String as fmt::Write>::write_str` القيمة `Ok(())` دائمًا، وتُعالَج حالة نفاد الذاكرة `OOM` عبر معالج أخطاء التخصيص لا عبر `Err(fmt::Error)`)، بلا `io::Error` ولا استدعاءات نظام؛ بينما **`std::io::Write`** مخصّصة لتدفقات البايتات الخام (`&[u8]`) مع `io::Result` للملفات والمقابس و `Vec<u8>`.

> **تطبيق عملي قابل للتشغيل:** جرّب دوال `format_batch_alloc` و `format_batch_reuse` و `append_csv` في [`lib.rs`](../examples/level-07-performance/src/lib.rs) وقياسات إعادة استخدام المخازن في [`layout_and_hot_path.rs`](../examples/level-07-performance/benches/layout_and_hot_path.rs):
> ```bash
> cargo test --manifest-path examples/Cargo.toml -p level-07-performance
> cargo bench --manifest-path examples/Cargo.toml -p level-07-performance --bench layout_and_hot_path
> ```
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق `append_csv_reuse` و `sanitize_tabs` في [`ex-07-perf-swar`](../exercises/ex-07-perf-swar/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-07-perf-swar`.

### خطأ قريب (Near-Miss)

```rust
// ❌ محاولة تمرير Vec معاد استخدامه بالملكية (Move) داخل حلقة بدل الاستعارة الحصرية `&mut`
fn fill_buf(mut buf: Vec<u8>, n: u8) -> usize {
    buf.clear();
    buf.push(n);
    buf.len()
}

fn main() {
    let buf = Vec::with_capacity(16);
    for i in 0..3 {
        let _ = fill_buf(buf, i); // خطأ ترجمة E0382: use of moved value `buf` في التكرار الثاني!
    }
}
```

**لماذا يفشل؟** نقل ملكية `buf` إلى `fill_buf` يحرّر الذاكرة في نهاية أول دورة ويمنع إعادة استخدامه؛ مرّر **`&mut Vec<u8>`** ليبقى المخزن حيًا ومعاد الاستخدام طوال الحلقة.

---

## أنماط المكدّس والساحة (`Stack Buffer` و `Bump Arena`) وميكانيكا المخصّصات

### 1. مخزن المكدّس (`Stack Buffer`) ونمط الساحة (`Bump Arena`) المرتبط بالعمر

عندما تكون الأحجام صغيرة ومحدودة السقف (مثل ترويسة بطول ≤ 64 بايت)، يزيل **مخزن المكدّس** الـ Heap تمامًا؛ وعندما تُنشأ مئات الكائنات قصيرة العمر لطلب واحد ثم تُهدم دفعة واحدة، يحوّل **مخصّص الساحة (`Bump Arena`)** كل تخصيص إلى **تحريك مؤشر واحد `O(1)`** مع تحرير جماعي فوري بـ `reset()`. لاحظ كيف يضمن مدقّق الاستعارة (`Borrow Checker`) أن أي شريحة مستعارة من الساحة لا يمكن أن تعيش بعد استدعاء `reset(&mut self)`:

```rust
use std::fmt::{self, Write};

// 1) مخزن مكدّس ثابت الحجم يطبّق fmt::Write بلا أي تخصيص Heap
struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    fn new() -> Self { Self { buf: [0; N], len: 0 } }
    fn as_str(&self) -> &str { std::str::from_utf8(&self.buf[..self.len]).unwrap() }
}

impl<const N: usize> Write for StackBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        if self.len + bytes.len() > N { return Err(fmt::Error); }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }
}

// 2) مخصّص ساحة مبسّط (Bump Arena): تخصيص O(1) وتحرير جماعي فوري بـ reset()
struct BumpArena {
    storage: Vec<u8>,
    cursor: usize,
}

impl BumpArena {
    fn with_capacity(bytes: usize) -> Self {
        Self { storage: vec![0; bytes], cursor: 0 }
    }

    // الشريحة المرجعة مربوطة بعمر `&mut self`: يستحيل استدعاء reset() بينما لا تزال حية!
    fn alloc_bytes(&mut self, data: &[u8], align: usize) -> Option<&mut [u8]> {
        debug_assert!(align.is_power_of_two());
        let aligned = (self.cursor + (align - 1)) & !(align - 1);
        let end = aligned.checked_add(data.len())?;
        if end > self.storage.len() { return None; }
        self.storage[aligned..end].copy_from_slice(data);
        self.cursor = end;
        Some(&mut self.storage[aligned..end])
    }

    fn reset(&mut self) { self.cursor = 0; }
}

fn main() {
    let mut key = StackBuf::<32>::new();
    write!(&mut key, "req:{}:ok", 42).unwrap();
    assert_eq!(key.as_str(), "req:42:ok");

    let mut arena = BumpArena::with_capacity(256);
    {
        let s1 = arena.alloc_bytes(b"header", 8).unwrap();
        assert_eq!(s1, b"header");
    }
    let used_before = arena.cursor;
    arena.reset(); // تحرير O(1) لكل ما خُصّص في الطلب!
    assert!(used_before >= 6 && arena.cursor == 0);
    println!("stack_key={}, arena_reset_from={}B", key.as_str(), used_before);
}
```

> **ملاحظة سلامة (`BumpArena::alloc_bytes`):** محاذاة عنوان الأساس لـ `Vec<u8>` تساوي **`1` بايت فقط**؛ لذا فإن محاذاة الإزاحة `self.cursor` تحاذي الإزاحة داخل شريحة البايتات فحسب ولا تضمن محاذاة مؤشرات لأنواع تتطلب محاذاة أكبر من `1` (مثل `u64` أو `T`). عند تخصيص أنواع ذات محاذاة `> 1` يجب محاذاة عنوان البداية الفعلي (`storage.as_ptr() as usize + cursor`) أو بناء الساحة فوق تخزين محاذًى صراحةً.

### 2. داخل مخصّص الذاكرة: كاش الخيوط المحلي (`Thread-Local Caches`) والتجزئة

لماذا يتفاوت أداء `malloc`/`free` بدرجة كبيرة في الخوادم متعددة الخيوط؟

- **كاش الخيوط المحلي (`tcache` / `jemalloc` / `mimalloc`):** المخصّص الساذج يستخدم قفلًا عامًا واحدًا يتوقف عنده جميع الأنوية. المخصّصات الحديثة تُخصّص لكل خيط **قوائم حرة محلية (`Thread-Local Caches`)** مقسّمة إلى **فئات أحجام (`Size Classes`: 16B, 32B, 48B, 64B, ...)**؛ في المسار السريع يصبح التخصيص سحبًا من قائمة محلية بلا أي قفل (`Lock-Free`).
- **التجزئة الداخلية مقابل الخارجية (`Internal` vs `External Fragmentation`):**
  - **الداخلية:** طلب `33` بايت يُقرّب إلى فئة `48` أو `64` بايت، فتهدر `15–31` بايت في كل كائن.
  - **الخارجية:** تناوب تخصيصات قصيرة العمر مع كائنات طويلة العمر يخلّف فجوات صغيرة مبعثرة تمنع إعادة الصفحات لنظام التشغيل وترفع استهلاك `RSS` وإخفاقات `TLB`.
- **فخّ التحرير عبر خيط مختلف (`Cross-Thread Deallocation`):** إذا خصّص الخيط A رسائل `Vec<u8>` ثم حرّرها الخيط B، لا يستطيع B إعادتها إلى كاشه المحلي بسهولة بل يدفعها لقائمة تحرير عن بُعد (`Remote Free-List`) عبر عمليات ذرّية وتنازع كاش؛ إعادة استخدام مخازن محلية لكل خيط أو تدويرها عبر `Pool` يزيل هذا العبء تمامًا.

## مقارنة تقنيات إزالة التخصيص وتحسين المسار الساخن

| التقنية | ماذا توفر؟ | البديل البطيء الذي تستبدله |
| --- | --- | --- |
| **`buf.clear()` + `write!(&mut buf, ...)`** | صفر تخصيص داخل الحلقة | `format!(...)` الذي يخصّص `String` جديدًا في كل دورة |
| **`Vec::with_capacity(n)`** | تخصيص واحد بالحجم المطلوب | إعادة التخصيص والنسخ المتكرر (`realloc`) مع نمو المتجه |
| **`Cow<'_, str>` / `&[u8]`** | استعارة مجانية في المسار الشائع | `.to_string()` / `.to_vec()` غير المشروط |
| **مخزن المكدّس (`[u8; N]` / `SmallVec`)** | صفر تخصيص Heap للأحجام الصغيرة | `String`/`Vec` على الـ Heap لبيانات ≤ 32 بايت |
| **مخصّص الساحة (`bumpalo` / `BumpArena`)** | تخصيص **O(1)** بتحريك مؤشر وتحرير جماعي (`reset()`) | آلاف استدعاءات `malloc`/`free` لكائنات طلب واحد أو AST |
| **تنسيق الأرقام السريع (`itoa` / `ryu`)** | تحويل الأعداد لنص أسرع بـ 5×–10× | مسار `std::fmt` العام ذو التوجيه الديناميكي في حلقات JSON/Logs |
| **`#[cold]` على مسارات الأخطاء** | يُخرج كود الخطأ النادر من كاش التعليمات (`I-Cache`) | خلط كود الخطأ الضخم داخل المسار الساخن وإرباك متنبّئ التفرعات |

## لماذا يعمل هكذا ومتى يتوقف؟

- **ما دور `#[inline]` و `#[cold]`؟** `#[inline]` يُتيح للمترجم دمج دالة صغيرة عبر حدود الحزم (`Cross-Crate Inlining`)، بينما `#[cold]` يخبر LLVM أن مسار الخطأ نادر الحدوث فينقله بعيدًا ليحافظ على كثافة `L1 I-Cache` وتنبؤ التفرعات في المسار الساخن.
- **حدود مخزن المكدّس ومخصّص الساحة:** لا تضع مصفوفات ضخمة (عشرات الكيلوبايت) على المكدّس لئلا تسبّب `Stack Overflow` أو نسخًا باهظًا عند النقل؛ وفي مخصّص الساحة تذكّر أن تحرير الكائنات الفردية قبل `reset()` غير ممكن وأن دوال `Drop` المعقدة لا تُستدعى تلقائيًا لكائنات الساحة الخام.
- **المخصّص العام (`jemalloc` / `mimalloc`) وإعدادات `[profile.release]` و PGO:** في الخوادم متعددة الخيوط، استبدال مخصّص النظام عبر `#[global_allocator]` بـ **`jemalloc`** (`tikv-jemallocator`) أو **`mimalloc`** يقلّل التنازع والتجزئة. وبعد تنظيف المسار الساخن، ارفع كفاءة الشفرة المولّدة في `Cargo.toml` بـ `lto = "thin"` (أو `true`)، و `codegen-units = 1`، و `panic = "abort"`، و **PGO** (`-C profile-generate` ثم `-C profile-use` لزيادة نموذجية 5%–15%).

## خطأ شائع

> **الخطأ:** وضع `#[inline(always)]` على كل الدوال ظنًا أن هذا يجعل البرنامج أسرع دائمًا.
> **التصحيح:** الإفراط في `#[inline(always)]` يُضخّم حجم الكود التنفيذي (**Code Bloat**) فيُخرج التعليمات من `L1 I-Cache` ويرفع خانات **Frontend Bound** ويُبطّئ البرنامج فعليًا! اترك قرار الـ Inlining لـ LLVM واستخدم `#[inline]` بانتقائية بعد القياس فقط.

## توقّع النتيجة

هل تنخفض قيمة `v.capacity()` بعد استدعاء `v.clear()`؟

```rust
fn main() {
    let mut v = Vec::with_capacity(100);
    v.extend(0..50);
    v.clear();
    println!("len={}, cap={}", v.len(), v.capacity());
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`len=0, cap=100`**؛ لأن `clear()` يُسقط العناصر ويصفّر `len` فقط مع الإبقاء على المخزن المحجوز (`capacity`) جاهزًا للدورة التالية دون أي `malloc` جديد!

</details>

## تحدي

اكتب دالة `append_csv(buf: &mut String, items: &[u32])` تفرّغ `buf` (`clear()`) ثم تكتب العناصر مفصولة بفاصلة باستخدام `std::fmt::Write` دون أي تخصيص جديد إذا كانت السعة كافية، وتحقّق في `main` أن `buf.capacity()` لم تتغير بعد استدعائها مرتين!

<details>
<summary>الحل المقترح</summary>

```rust
use std::fmt::Write;

fn append_csv(buf: &mut String, items: &[u32]) {
    buf.clear();
    for (i, &n) in items.iter().enumerate() {
        if i > 0 { buf.push(','); }
        let _ = write!(buf, "{n}");
    }
}

fn main() {
    let mut buf = String::with_capacity(64);
    let initial_cap = buf.capacity();
    append_csv(&mut buf, &[10, 20, 30]);
    assert_eq!(buf, "10,20,30");
    append_csv(&mut buf, &[1, 2]);
    assert_eq!(buf, "1,2");
    assert_eq!(buf.capacity(), initial_cap); // صفر إعادة تخصيص!
    println!("cap preserved = {initial_cap}");
}
```

</details>

---

- انقل تخصيص المخازن (`String`/`Vec`) خارج الحلقة الساخنة وأعد استخدامها عبر `&mut Vec<T>` و `clear()` و `std::fmt::Write`.
- استخدم **`Cow<'_, str>`** (`ToOwned`) لتجنب النسخ غير الضروري، ومخازن المكدّس للأحجام الصغيرة، و **`BumpArena`** / `bumpalo` لكائنات الطلب الواحد.
- انتبه لتجزئة الـ Heap والتحرير عبر خيوط مختلفة؛ وبدّل المخصّص بـ `jemalloc`/`mimalloc` ثم فعّل `lto` و `panic = "abort"` و PGO مع التحقق بالقياس.

**المصادر:** [*The Rust Performance Book* (Heap Allocations, Inlining)](https://nnethercote.github.io/perf-book/)، David Drysdale — [*Effective Rust*](https://effective-rust.com/)، Brendan Gregg — *Systems Performance*، أوراق `jemalloc` (Jason Evans) و `mimalloc` (Daan Leijen) | **السابق:** [7.2 التحليل (Profiling) والقياس الدقيق (`perf`, Flamegraphs, `criterion`)](02-profiling-and-benchmarking.md) | **التالي:** [7.4 المعالجة المتجهية (`SIMD`): Auto-Vectorization و `std::simd` و `std::arch`](04-simd-vectorization-and-intrinsics.md)
