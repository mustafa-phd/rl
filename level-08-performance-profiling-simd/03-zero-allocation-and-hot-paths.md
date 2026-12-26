# 8.3 التحسين الصفري التخصيص والمسارات الساخنة (`Zero-Allocation & Hot Paths`)

في المسار الساخن الذي يتكرر ملايين المرات في الثانية، كل استدعاء غير ضروري لمخصّص الذاكرة على الكومة يهدر عشرات إلى مئات الدورات ويزيد التجزئة والتنازع؛ **إعادة استخدام المخازن**، و**الاستعارة المشروطة**، و**مخازن المكدّس**، و**مخصّص الساحة** تزيل التخصيص تمامًا من الحلقة الساخنة.

**خريطة الدرس:** نبدأ ببرنامج عملي قصير يُعيد استخدام مخزن نصي واحد بصفر تخصيصات داخل حلقة، ثم نشرح الاستعارة المشروطة، فالمثال العملي الجامع، ثم نبني مخزن المكدّس ومخصّص الساحة ونستعرض منظومة النسخ الصفري في Rust، ونختم بملحق التحصين الإنتاجي.

## نظرة أولى عملية: إعادة استخدام مخزن واحد بصفر تخصيصات

عندما تنادي `format!("req={id}")` داخل حلقة، يطلب البرنامج من مخصّص الكومة (`Heap Allocator`) كتلة ذاكرة جديدة ثم يحرّرها في كل دورة. بدلًا من ذلك، نحجز سعة واحدة خارج الحلقة عبر **`String::with_capacity`**، ثم نستدعي **`clear()`** في بداية كل دورة لتصفير الطول (`len = 0`) مع **الاحتفاظ بالذاكرة المحجوزة (`capacity`)**، ونكتب مباشرةً عبر سمة **`std::fmt::Write`**:

```rust
#![forbid(unsafe_code)]
use std::fmt::Write;

let mut scratch = String::with_capacity(32);
let cap_before = scratch.capacity();
let mut total_bytes = 0;
for id in [7u32, 42, 108] {
    scratch.clear();
    let _ = write!(&mut scratch, "req={id}");
    total_bytes += scratch.len();
}
assert_eq!(scratch.capacity(), cap_before);
println!("total_bytes={total_bytes}, cap={}", scratch.capacity());
// total_bytes=18, cap=32
```

بقيت السعة `32` ثابتة طوال الدورات الثلاث بصفر تخصيصات داخل الحلقة. الآن نضيف الأداة الثانية لتصفير التخصيصات: الاستعارة المشروطة عبر `Cow<'_, str>`.

## 1. الاستعارة المشروطة عبر `Cow<'_, str>` وسمة `ToOwned`

**المشكلة:** كيف تعيد دالةٌ نصًا مستعارًا بلا تخصيص في الحالات النظيفة، وتخصّص نصًا جديدًا فقط في الحالات النادرة التي تتطلب تعديلًا؟

**التشبيه:** **`Cow<'a, B>`** (النسخ عند الكتابة — *Clone-on-Write*) يعمل كـ **استمارة جاهزة**: إذا كانت البيانات صحيحة تُسلّمها كما هي بلا طباعة جديدة، ولا تطبع نسخةً معدّلة إلا عند وجود خطأ؛ ويتوقف التشبيه إذا كانت أغلب المدخلات تتطلب تعديلًا فهنا لا يوفّر `Cow` شيئًا.

في أغلب الطلبات لا يحتاج النص إلى تعديل أصلًا، فلماذا نخصّص `String` جديدًا في كل مرة؟ **`Cow<'a, B>`** هو `enum` بحالتين:
- **`Borrowed(&'a B)`:** صفر تخصيص في المسار الشائع.
- **`Owned(<B as ToOwned>::Owned)`:** يُخصّص `String` جديدًا عند الحاجة للتعديل فقط.

وتُعمّم سمة **`ToOwned`** النسخ للأنواع غير محدّدة الحجم (`?Sized` مثل `str → String`) وتكمّلها `Borrow<B>`، كما يربط العمر المختصر **`'_`** النتيجة بعمر المدخل تلقائيًا. وبفضل `Deref<Target = str>` يتعامل المستدعي مع النتيجة كـ `&str` واحد في الحالتين.

أما لإعادة استخدام المخزن، فلاحظ الفارق بين `&mut [T]` و `&mut Vec<T>`: الشريحة `&mut [T]` تملك `(ptr, len)` فقط فتعدّل العناصر دون تغيير الطول، بينما يمنح `&mut Vec<T>` (أو `&mut String`) وصولًا لرأس المخزن الكامل `(ptr, len, cap)` بحيث يُصفّر `clear()` الطول ويبقي السعة المحجوزة جاهزة للدورة التالية.

## مثال عملي: إعادة استخدام مخزن واحد (`clear()`) + `Cow` لتصفير تخصيصات الـ Heap

### أ. تطبيع مسار HTTP بلا تخصيص في المسار الشائع عبر `Cow<'_, str>`

**المشكلة:** معظم مسارات HTTP نظيفة لا تحتوي على `//`، لكن إرجاع `String` دائمًا يفرض تخصيص Heap ونسخًا لكل طلب.

**التشبيه:** **`Cow<'_, str>`** يشبه **نسخة قراءة من وثيقة رسمية**: إن لم تحتج لتعديلها تُمرّر الأصل مباشرةً (`Cow::Borrowed` بصفر تخصيص)، ولا تصوّر نسخةً جديدةً (`Cow::Owned`) إلا عند الحاجة الفعلية لتصحيح خطأ؛ ويتوقف التشبيه إذا كانت أغلب المدخلات تحتاج تعديلًا فهنا لا يضيف `Cow` فائدة.

```rust
#![forbid(unsafe_code)]
use std::borrow::Cow;
fn normalize_path(path: &str) -> Cow<'_, str> {
    if !path.contains("//") {
        return Cow::Borrowed(path);
    }
    let mut out = String::with_capacity(path.len());
    for part in path.split('/').filter(|s| !s.is_empty()) {
        out.push('/');
        out.push_str(part);
    }
    Cow::Owned(out)
}
assert!(matches!(normalize_path("/api/v1/health"), Cow::Borrowed(_)));
assert_eq!(normalize_path("/api//v1///health").as_ref(), "/api/v1/health");
```

**شرح خطوةً بخطوة:**
1. يفحص `path.contains("//")` المسار الشائع ويعيد `Cow::Borrowed(path)` بصفر تخصيص ونسخ.
2. عند وجود `//` فقط نخصّص `String::with_capacity(path.len())` مرة واحدة ونبني المسار المطبَّع في `Cow::Owned`.
3. يتعامل المستدعي مع الحالتين كـ `&str` موحّد بفضل `AsRef<str>` و`Deref<Target = str>`.

### ب. إعادة استخدام مخزن `String` واحد عبر `clear()` و`std::fmt::Write`

**المشكلة:** تنسيق آلاف المعرّفات داخل حلقة باستخدام `format!("id={id}")` يطلق آلاف استدعاءات `malloc`/`free`.

**التشبيه:** الأمر يشبه **سبورة بيضاء قابلة للمسح (`scratch.clear()`)**: تمسح الكتابة القديمة (`len = 0`) وتكتب المعرّف الجديد على نفس السبورة (`capacity` محفوظة) بدل شراء ورقة جديدة في كل دورة؛ ويتوقف التشبيه إذا حملت السبورة أسرارًا حساسة، إذ يجب تصفيرها بـ `zeroize` لا `clear()`.

```rust
#![forbid(unsafe_code)]
use std::fmt::Write;
fn format_batch(ids: &[u32]) -> usize {
    let mut scratch = String::with_capacity(64);
    let mut total_bytes = 0;
    for &id in ids {
        scratch.clear();
        let _ = write!(&mut scratch, "id={id}");
        total_bytes += scratch.len();
    }
    total_bytes
}
assert_eq!(format_batch(&[1, 22, 333]), 15);
println!("zero-alloc hot path verified");
// zero-alloc hot path verified
```

**شرح خطوةً بخطوة:**
1. نحجز `String::with_capacity(64)` مرة واحدة قبل دخول الحلقة.
2. يُصفّر `scratch.clear()` الطول فقط ويبقي السعة المحجوزة، ثم يكتب `write!` المعرّف مباشرةً فيها.
3. نجمع الأطوال بصفر تخصيصات داخل الحلقة فيطبع `zero-alloc hot path verified`.

> **تطبيق عملي قابل للتشغيل:** جرّب دوال `format_batch_alloc` و `format_batch_reuse` و `append_csv` في [`lib.rs`](../examples/level-08-performance/src/lib.rs) وقياسات إعادة استخدام المخازن في [`layout_and_hot_path.rs`](../examples/level-08-performance/benches/layout_and_hot_path.rs):
> ```bash
> cargo test --manifest-path examples/Cargo.toml -p level-08-performance
> cargo bench --manifest-path examples/Cargo.toml -p level-08-performance --bench layout_and_hot_path
> ```
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق `format_kv_pairs_reuse` و `sanitize_tabs` في [`ex-08-perf-swar`](../exercises/ex-08-perf-swar/src/zero_copy.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-08-perf-swar`.

### خطأ قريب (Near-Miss)

لإعادة استخدام مخزن `Vec<u8>` عبر تكرارات الحلقة، يقع كثير من المبتدئين في تمريره بالملكية (`Move`) إلى دالة مساعدة بدل استعارته حصريًا عبر `&mut`:

```rust
// ❌ محاولة تمرير Vec معاد استخدامه بالملكية (Move) داخل حلقة بدل الاستعارة الحصرية `&mut`
fn fill_buf(mut buf: Vec<u8>, n: u8) -> usize {
    buf.clear();
    buf.push(n);
    buf.len()
}

let buf = Vec::with_capacity(16);
for i in 0..3 {
    let _ = fill_buf(buf, i); // خطأ ترجمة E0382: use of moved value `buf` في التكرار الثاني!
}
```

**لماذا يفشل؟** نقل ملكية `buf` إلى `fill_buf` يحرّر الذاكرة في نهاية أول دورة ويمنع إعادة استخدامه؛ مرّر **`&mut Vec<u8>`** ليبقى المخزن حيًا ومعاد الاستخدام طوال الحلقة.

---

## 2. مخزن المكدّس (`StackBuf<N>`) ومخصّص الساحة (`BumpArena`)

عندما تكون الأحجام صغيرة ومحدودة السقف (مثل ترويسة بطول ≤ 64 بايت)، يزيل **مخزن المكدّس** الـ Heap تمامًا؛ وعندما تُنشأ مئات الكائنات قصيرة العمر لطلب واحد ثم تُهدم دفعة واحدة، يحوّل **مخصّص الساحة (`Bump Arena`)** كل تخصيص إلى **تحريك مؤشر واحد `O(1)`** مع تحرير جماعي فوري بـ `reset()`.

يوضّح المخطط التالي كيف يضمن مدقّق الاستعارة سلامة `Cow` و `BumpArena` وقت الترجمة:

```text
[1] مسار Cow<'_, str> الصفري التخصيص:
  path: &str  --+--> (لا يوجد "//") --> Cow::Borrowed(path)    [0 alloc, نفس العنوان!]
                +--> (يوجد "//")    --> Cow::Owned(String)     [1 alloc عند الحاجة فقط]

[2] مخصّص الساحة (BumpArena) وتقييد العمر بـ &mut self:
  storage: [ header (6B) | pad (2B) | body (12B) | ........... مساحة حرة ........... ]
           ^                         ^            ^                                  ^
           0                         8            cursor=20                          cap=256
  s1: &'a mut [u8] حيّة ==> arena.reset() مرفوض وقت الترجمة (E0502)!
  بعد سقوط s1           ==> arena.reset() يُعيد cursor = 0 بتكلفة O(1) بلا free().
```

### أ. مخزن المكدّس (`StackBuf<const N: usize>`) بلا أي تخصيص Heap

**المشكلة:** كيف نجمع مفتاحًا نصيًا قصيرًا (بطول `<= 32` بايت) دون أي تخصيص على الكومة (`Heap`)؟

**التشبيه:** **`StackBuf<const N>`** يشبه **مفكرة جيب بحجم ثابت `N` ورقة**: سريعة جدًا لأنها في يدك مباشرةً (المكدّس) ولا تحتاج الذهاب للمستودع (الكومة)، وتعيد خطأ فوريًا عند الامتلاء؛ ويتوقف التشبيه عند الأحجام الكبيرة (عشرات الكيلوبايت) حيث يهدّد المكدّس بـ `Stack Overflow`.

```rust
#![forbid(unsafe_code)]
struct StackBuf<const N: usize> { buf: [u8; N], len: usize }
impl<const N: usize> StackBuf<N> {
    fn new() -> Self { Self { buf: [0; N], len: 0 } }
    fn push_str(&mut self, s: &str) -> bool {
        let b = s.as_bytes();
        if self.len + b.len() > N { return false; }
        self.buf[self.len..self.len + b.len()].copy_from_slice(b);
        self.len += b.len();
        true
    }
    fn as_str(&self) -> &str { std::str::from_utf8(&self.buf[..self.len]).unwrap() }
}
let mut key = StackBuf::<32>::new();
assert!(key.push_str("req:42:ok") && key.as_str() == "req:42:ok");
```

**شرح خطوةً بخطوة:**
1. يثبّت الثابت المعمّم `const N: usize` حجم المصفوفة `[u8; N]` على المكدّس وقت الترجمة.
2. تفحص `push_str` السعة ثم تنسخ البايتات وتزيد `self.len` بصفر تخصيصات Heap.
3. تُعيد `as_str()` شريحة `&str` للجزء المكتوب فقط. *(التنفيذ الكامل مع سمة `fmt::Write` موجود في الملحق أدناه).*

### ب. مخصّص الساحة (`BumpArena`) وتقييد العمر بـ `&mut self`

**المشكلة:** كيف نخصّص مئات الشرائح القصيرة لطلب واحد بزمن `O(1)` ثم نحرّرها دفعة واحدة بـ `reset()` دون خطر `Use-After-Reset`؟

**التشبيه:** **`BumpArena`** يعمل كـ **شريط قياس طويل مع مؤشر متحرك (`cursor`)**: كل تخصيص يدفع المؤشر للأمام خطوةً واحدة فقط، و`reset()` يُعيد المؤشر إلى الصفر دفعةً واحدة؛ وبفضل حذف مدد الصلاحية يرفض المترجم استدعاء `reset()` ما دامت أي شريحة مستعارة حيّة، ويتوقف التشبيه عند الحاجة لتحرير كائن واحد منفرد قبل نهاية الطلب.

```rust
#![forbid(unsafe_code)]
struct BumpArena { storage: Vec<u8>, cursor: usize }
impl BumpArena {
    fn alloc_bytes(&mut self, data: &[u8], align: usize) -> Option<&mut [u8]> {
        let start = self.cursor.checked_add(align - 1)? & !(align - 1);
        let slot = self.storage.get_mut(start..start.checked_add(data.len())?)?;
        slot.copy_from_slice(data);
        self.cursor = start + data.len();
        Some(slot)
    }
    fn reset(&mut self) { self.cursor = 0; }
}
let mut arena = BumpArena { storage: vec![0; 64], cursor: 0 };
assert_eq!(arena.alloc_bytes(b"hdr", 8).unwrap(), b"hdr");
arena.reset();
```

**شرح خطوةً بخطوة:**
1. تحاذي `start = self.cursor.checked_add(align - 1)? & !(align - 1)` الإزاحة لأعلى مضاعف لقوة 2 دون قسمة وبحماية فيضان.
2. ترث الشريحة المرجَعة `&mut [u8]` عمر `&mut self`، فيستحيل استدعاء `arena.reset()` بينما الشريحة حيّة (`E0502`).
3. بعد سقوط الشريحة يعيد `arena.reset()` المؤشر إلى `0` بتكلفة `O(1)` بلا أي استدعاء `free()`.

> **ملاحظة سلامة (`BumpArena::alloc_bytes`):** محاذاة عنوان الأساس لـ `Vec<u8>` تساوي **`1` بايت فقط**؛ لذا فإن محاذاة الإزاحة `self.cursor` تحاذي الإزاحة داخل شريحة البايتات فحسب ولا تضمن محاذاة مؤشرات لأنواع تتطلب محاذاة أكبر من `1` (مثل `u64`). عند تخصيص أنواع ذات محاذاة `> 1` يجب محاذاة عنوان البداية الفعلي أو بناء الساحة فوق تخزين محاذًى صراحةً.

## 3. منظومة النسخ الصفري ومقارنة تقنيات المسار الساخن

**المشكلة:** كيف نتجنب نسخ الحمولات الشبكية وتخصيص النصوص القصيرة وفك تسلسل البيانات عند تمريرها بين المهام والعمليات في الأنظمة الإنتاجية؟

عندما تتجاوز الحاجة `Cow` و `clear()`، توفّر منظومة Rust أربع حزم إنتاجية لكل منها توازن واضح بين الأداء وحدود الثقة:

| الحزمة | الآلية الجوهرية | متى تختارها؟ | المفاضلة / الحد الأمني |
| --- | --- | --- | --- |
| **`CompactString`** (`compact_str`) | تخزين مضمّن على المكدّس (**`SSO`** — *Small String Optimization* حتى **24 بايت** على 64-بت) بنفس حجم `String` | معرفات قصيرة، مفاتيح JSON، وسوم UTF-8 قصيرة | تحويلها إلى `String` المملوك عند الطول `<= 24` يتطلب تخصيصًا إن احتجته صراحةً |
| **`bytes::Bytes`** | شريحة مرجعية ذرّية (`Arc`-backed) تدعم `clone()` و `slice()` بتكلفة `O(1)` بلا نسخ | خوادم الشبكة (`hyper`/`Tokio`/`tonic`) لتمرير حمولات عبر المهام | الاحتفاظ بشريحة 10 بايت من مخزن 1 MiB يُبقي الـ 1 MiB كاملًا حيًا حتى تُسقط الشريحة |
| **`zerocopy`** | سمات اشتقاق (`FromBytes`/`IntoBytes`/`Immutable`) تفحص المحاذاة وصلاحية البتات وقت الترجمة | ترويسات الشبكة وملفات ثنائية ذات تخطيط ثابت (`#[repr(C)]`) بلا `unsafe` يدوي | يشترط أنواعًا ذات تمثيل بتّي صالح لكل الأنماط (لا `bool` عشوائي ولا `enum` بلا تحقق) |
| **`rkyv`** | فك تسلسل صفري النسخ (`Archived<T>`) مباشرةً من مخزن بايتات | كاش **التواصل بين العمليات (`IPC` — Inter-Process Communication)** وبيانات `mmap` الداخلية | لا تستخدم `access_unchecked` على مدخلات غير موثوقة أبدًا؛ استخدم التحقق الكامل (`rkyv::access` / `bytecheck`) |

```rust
// [خارجي: يتطلب حزم compact_str و bytes في Cargo.toml]
use bytes::Bytes;
use compact_str::CompactString;

fn demo_zero_copy_ecosystem() {
    let tag = CompactString::new("user:42"); // 0 تخصيص Heap (<= 24B مضمّنة)
    let frame = Bytes::from_static(b"HDR:payload-body");
    let body = frame.slice(4..); // قصّ صفري النسخ (O(1) بزيادة عدّاد مرجعي فقط)
    assert_eq!(tag.as_str(), "user:42");
    assert_eq!(&body[..], b"payload-body");
}
```

ويلخّص الجدول التالي متى تختار كل تقنية لتصفير التخصيصات في المسار الساخن:

| التقنية | ماذا توفر؟ | البديل البطيء الذي تستبدله |
| --- | --- | --- |
| **`buf.clear()` + `write!(&mut buf, ...)`** | صفر تخصيص داخل الحلقة | `format!(...)` الذي يخصّص `String` جديدًا في كل دورة |
| **`Vec::with_capacity(n)`** | تخصيص واحد بالحجم المطلوب | إعادة التخصيص والنسخ المتكرر (`realloc`) مع نمو المتجه |
| **`Cow<'_, str>` / `&[u8]`** | استعارة مجانية في المسار الشائع | `.to_string()` / `.to_vec()` غير المشروط |
| **مخزن المكدّس (`[u8; N]` / `SmallVec`)** | صفر تخصيص Heap للأحجام الصغيرة | `String`/`Vec` على الـ Heap لبيانات ≤ 32 بايت |
| **مخصّص الساحة (`bumpalo` / `BumpArena`)** | تخصيص **O(1)** بتحريك مؤشر وتحرير جماعي (`reset()`) | آلاف استدعاءات `malloc`/`free` لكائنات طلب واحد أو **شجرة النحو المجردة (`AST` — Abstract Syntax Tree)** |
| **تنسيق الأرقام السريع (`itoa` / `ryu`)** | تحويل الأعداد لنص أسرع بـ 5×–10× | مسار `std::fmt` العام ذو التوجيه الديناميكي في حلقات JSON/Logs |
| **`#[cold]` و `#[inline(never)]` على الأخطاء** | يُخرج كود الخطأ النادر من **كاش التعليمات (`I-Cache` — Instruction Cache)** | خلط كود الخطأ الضخم داخل المسار الساخن وإرباك متنبّئ التفرعات |

## لماذا يعمل هكذا ومتى يتوقف؟

- **ما دور `#[inline]` و `#[cold]`؟** `#[inline]` يُتيح للمترجم دمج دالة صغيرة عبر حدود الحزم (`Cross-Crate Inlining`)، بينما `#[cold]` يخبر LLVM أن مسار الخطأ نادر الحدوث فينقله بعيدًا ليحافظ على كثافة `L1 I-Cache` وتنبؤ التفرعات في المسار الساخن.
- **حدود مخزن المكدّس ومخصّص الساحة:** لا تضع مصفوفات ضخمة (عشرات الكيلوبايت) على المكدّس لئلا تسبّب `Stack Overflow` أو نسخًا باهظًا عند النقل؛ وفي مخصّص الساحة تذكّر أن تحرير الكائنات الفردية قبل `reset()` غير ممكن وأن دوال `Drop` المعقدة لا تُستدعى تلقائيًا لكائنات الساحة الخام.
- **المخصّص العام (`jemalloc` / `mimalloc`) و `[profile.release]`:** في الخوادم متعددة الخيوط، استبدال مخصّص النظام عبر `#[global_allocator]` بـ **`jemalloc`** أو **`mimalloc`** يقلّل التنازع والتجزئة. وبعد تنظيف المسار الساخن، فعّل `lto = "thin"` و `codegen-units = 1` و `panic = "abort"` و**التحسين الموجَّه بالملف الشخصي (`PGO` — Profile-Guided Optimization)** مع التحقق بالقياس.

## خطأ شائع

> **الخطأ:** وضع `#[inline(always)]` على كل الدوال ظنًا أن هذا يجعل البرنامج أسرع دائمًا.
> **التصحيح:** الإفراط في `#[inline(always)]` يُضخّم حجم الكود التنفيذي (**Code Bloat**) فيُخرج التعليمات من `L1 I-Cache` ويرفع خانات **Frontend Bound** ويُبطّئ البرنامج فعليًا! اترك قرار الـ Inlining لـ LLVM واستخدم `#[inline]` بانتقائية بعد القياس فقط.

## توقّع النتيجة

هل تنخفض قيمة `v.capacity()` بعد استدعاء `v.clear()`؟

```rust
let mut v = Vec::with_capacity(100);
v.extend(0..50);
v.clear();
println!("len={}, cap={}", v.len(), v.capacity());
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`len=0, cap=100`**؛ لأن `clear()` يُسقط العناصر ويصفّر `len` فقط مع الإبقاء على المخزن المحجوز (`capacity`) جاهزًا للدورة التالية دون أي `malloc` جديد!

</details>

## تحدي

اكتب دالة `append_csv(buf: &mut String, items: &[u32])` تفرّغ `buf` (`clear()`) ثم تكتب العناصر مفصولة بفاصلة باستخدام `std::fmt::Write` دون أي تخصيص جديد إذا كانت السعة كافية، وتحقّق بـ `assert_eq!` أن `buf.capacity()` لم تتغير بعد استدعائها مرتين!

<details>
<summary>الحل المقترح</summary>

```rust
#![forbid(unsafe_code)]
use std::fmt::Write;
fn append_csv(buf: &mut String, items: &[u32]) {
    buf.clear();
    for (i, &n) in items.iter().enumerate() {
        if i > 0 { buf.push(','); }
        let _ = write!(buf, "{n}");
    }
}
let mut buf = String::with_capacity(64);
let initial_cap = buf.capacity();
append_csv(&mut buf, &[10, 20, 30]);
assert_eq!(buf, "10,20,30");
append_csv(&mut buf, &[1, 2]);
assert_eq!((buf.as_str(), buf.capacity()), ("1,2", initial_cap));
```

</details>

## ملحق التحصين الإنتاجي: تصفير الذاكرة (`CWE-226`)، مخصّصات `tcache`، والتوازي التعليمي (`ILP`)

بعد إتقان تصفير تخصيصات الـ Heap في المسار الساخن، يجمع هذا الملحق التحصين الأمني ضد تسريب المخازن المعاد استخدامها، وميكانيكا مخصّصات الذاكرة، واختناقات خط الأنابيب داخل المعالج.

### 1. الأمن مقابل إعادة الاستخدام: تصفير الذاكرة (`CWE-226`) وحذف الكتابة الميتة (`LLVM DSE`)

إعادة استخدام المخازن عبر `clear()` أو `arena.reset()` تُصفّر `len`/`cursor` **دون مسح البايتات القديمة في الذاكرة**! إذا حمل المخزن مفتاح جلسة أو كلمة مرور أو **رمز ويب (`JWT` — JSON Web Token)** ثم أُعيد استخدامه لمستأجر آخر أو كُشف عبر تفريغ نواة (`Core Dump`)، تقع ثغرة **إعادة استخدام الموارد دون مسح (`CWE-226`)**.

- **لماذا لا تكفي `buf.fill(0)` قبل `drop`؟** يرى محسّن **LLVM** أن المخزن لن يُقرأ مجددًا قبل تحريره، فيحذف حلقة التصفير بالكامل كـ **حذف كتابة ميتة (`Dead-Store Elimination — DSE`)**!
- **الحل الآمن وحدّه:** استخدم حزمة **`zeroize`** (`Zeroize` / `ZeroizeOnDrop`) في الإنتاج، أو على مستوى `std` اكتب كل بايت عبر `std::ptr::write_volatile` متبوعًا بحاجز مترجم `compiler_fence(Ordering::SeqCst)`. تذكّر أن `write_volatile` تمنع `DSE` على `buf` نفسه لكنها لا تمسح النسخ المتبقية في سجلات المعالج أو `Stack Spills` أو مخازن `realloc` السابقة عند نمو `Vec`؛ لذا احفظ الأسرار داخل مخازن ثابتة السعة (`Zeroizing<[u8; 32]>`):

```rust
use std::ptr::write_volatile;
use std::sync::atomic::{compiler_fence, Ordering};

// تصفير حتمي مقاوم لحذف الكتابة الميتة (LLVM DSE) وآمن تحت Miri
fn secure_zeroize(buf: &mut [u8]) {
    for slot in buf.iter_mut() {
        // SAFETY: `slot` مرجع حصري صالح وقابل للكتابة إلى عنصر `u8` داخل `buf`.
        unsafe { write_volatile(slot, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

let mut secret_buf = *b"top-secret-session-token";
secure_zeroize(&mut secret_buf);
assert!(secret_buf.iter().all(|&b| b == 0));
println!("zeroized {} bytes safely", secret_buf.len());
// zeroized 24 bytes safely
```

**شرح خطوةً بخطوة:**
1. تكتب `write_volatile(slot, 0)` الصفر في كل بايت من `buf` بشكل إلزامي لا يستطيع محسّن `LLVM DSE` حذفه.
2. يمنع حاجز `compiler_fence(Ordering::SeqCst)` إعادة ترتيب التصفير مع بقية التعليمات المحيطة.
3. تثبت `assert!` تصفير البايتات الـ `24` بالكامل بأمان وتحت فحص `Miri`.

وفي شيفرة الإنتاج، تختصر حزمة `zeroize` هذا النمط تلقائيًا عند إسقاط المفتاح دون كتابة أي `unsafe` يدوي:

```rust
// [خارجي: يتطلب حزمة zeroize في Cargo.toml مع ميزة derive]
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Zeroize, ZeroizeOnDrop)]
struct SessionKey([u8; 32]);
```

**شرح خطوةً بخطوة:**
1. يولّد الاشتقاق `#[derive(Zeroize, ZeroizeOnDrop)]` دالة `Drop` تصفّر مصفوفة `[u8; 32]` حتميًا عند خروج `SessionKey` من النطاق.
2. يزيل هذا الاشتقاق الحاجة لكتابة أي شيفرة `unsafe` يدوية في مشروعك مع الحفاظ على ضمانات التصفير.

### 2. داخل مخصّص الذاكرة: كاش الخيوط المحلي (`tcache`) والتجزئة والتحرير العابر للخيوط

- **كاش الخيوط المحلي (`tcache` / `jemalloc` / `mimalloc`):** تُخصّص المخصّصات الحديثة لكل خيط قوائم حرة محلية مقسّمة إلى **فئات أحجام (`Size Classes`: 16B, 32B, 48B, 64B, ...)**؛ في المسار السريع يصبح التخصيص سحبًا محليًا بلا أي قفل (`Lock-Free`).
- **التجزئة الداخلية مقابل الخارجية:** الداخلية تهدر بايتات التقريب لفئة الحجم (طلب `33B` يأخذ `48B`/`64B`)، والخارجية تنشأ من تناوب كائنات قصيرة وطويلة العمر فتمنع إعادة الصفحات لنظام التشغيل وترفع **حجم الذاكرة المقيمة (`RSS` — Resident Set Size)** وإخفاقات **مخزن ترجمة العناوين (`TLB` — Translation Lookaside Buffer)**.
- **فخّ التحرير عبر خيط مختلف (`Cross-Thread Deallocation`):** إذا خصّص الخيط A رسائل `Vec<u8>` ثم حرّرها الخيط B، يدفعها B لقائمة تحرير عن بُعد (`Remote Free-List`) عبر عمليات ذرّية وتنازع كاش؛ تدوير مخازن محلية لكل خيط أو عبر `Pool` يزيل هذا العبء تمامًا.

### 3. ميكانيكا المعالج في المسار الساخن: التوازي التعليمي (`ILP`)، فكّ الحلقات، وتوقّفات `Store-to-Load Forwarding`

حتى بعد تصفير تخصيصات الـ Heap، قد يظل المسار الساخن **Backend Core Bound** بسبب ثلاث آليات داخل خط أنابيب التنفيذ خارج الترتيب (`Out-of-Order Execution`):

- **التوازي على مستوى التعليمات (`ILP`):** يستطيع المعالج إصدار **4–6 تعليمات في الدورة الواحدة** بشرط ألّا تعتمد كل تعليمة على نتيجة السابقة. فصل التجميع إلى **4 مجمّعات مستقلة** عبر `as_chunks::<4>()` يكسر سلسلة التبعية ويُشبع وحدات الحساب:

```rust
#![forbid(unsafe_code)]

fn sum_u64_ilp4(xs: &[u64]) -> u64 {
    let (chunks, rem) = xs.as_chunks::<4>();
    let (mut a0, mut a1, mut a2, mut a3) = (0u64, 0u64, 0u64, 0u64);
    for &[x0, x1, x2, x3] in chunks {
        a0 = a0.wrapping_add(x0);
        a1 = a1.wrapping_add(x1);
        a2 = a2.wrapping_add(x2);
        a3 = a3.wrapping_add(x3);
    }
    let tail = rem.iter().copied().fold(0u64, u64::wrapping_add);
    a0.wrapping_add(a1).wrapping_add(a2).wrapping_add(a3).wrapping_add(tail)
}

let data: Vec<u64> = (1..=100).collect();
assert_eq!(sum_u64_ilp4(&data), 5050);
println!("ilp4_sum={}", sum_u64_ilp4(&data));
// ilp4_sum=5050
```

**شرح خطوةً بخطوة:**
1. تقسّم `xs.as_chunks::<4>()` الشريحة إلى كتل من `4` عناصر وذيل متبقٍ دون أي فحص حدود داخل الحلقة.
2. تجمع المجمّعات الأربعة المستقلة `(a0..a3)` بالتوازي داخل خط أنابيب المعالج (`ILP` — *Instruction-Level Parallelism*) بدل انتظار سلسلة تبعية واحدة.
3. نجمع الذيل `tail` والمجمّعات الأربعة في النهاية لنحصل على المجموع الدقيق `5050`.

- **فكّ الحلقات (`Loop Unrolling`):** يقلّل عبء العدّاد والقفزات، لكن المبالغة فيه (`16×`/`32×`) تُغرق السجلات (`Register Spilling`) وتُخرج الحلقة من `uOp Cache` / `L1 I-Cache` فتحوّلها إلى `Frontend Bound`.
- **توقّفات تمرير الكتابة إلى القراءة (`Store-to-Load Forwarding Stalls`):** عند قراءة عنوان كُتب لتوّه، يمرّره المعالج من `Store Buffer` خلال ~4–5 دورات؛ لكن القراءة الأعرض من الكتابة السابقة أو المتداخلة جزئيًا (كتابة أربعة `u8` ثم قراءتها كـ `u64`) تُفشل التمرير وتوقف خط الأنابيب **`~10–15+` دورة**. طابق عرض الكتابة مع عرض القراءة دائمًا.

### 4. تطبيق `std::fmt::Write` على `StackBuf<const N: usize>`

لإتاحة ماكرو `write!(&mut key, ...)` مباشرةً فوق مخزن المكدّس بصفر تخصيصات، نطبّق سمة `std::fmt::Write`:

```rust
#![forbid(unsafe_code)]
use std::fmt::{self, Write};

struct StackBuf<const N: usize> { buf: [u8; N], len: usize }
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
let mut key = StackBuf::<32>::new();
write!(&mut key, "req:{}:ok", 42).unwrap();
assert_eq!(key.as_str(), "req:42:ok");
println!("stack_key={}", key.as_str());
// stack_key=req:42:ok
```

**شرح خطوةً بخطوة:**
1. تفحص `write_str` ألا يتجاوز `self.len + bytes.len()` السعة الثابتة `N` فترجع `Err(fmt::Error)` بأمان عند الامتلاء.
2. تنسخ البايتات إلى المصفوفة الداخلية على المكدّس وتحدّث `self.len` بصفر تخصيصات كومة.
3. يتيح تطبيق `std::fmt::Write` استخدام ماكرو `write!(&mut key, "req:{}:ok", 42)` مباشرةً فوق المخزن المكدّسي.

---

- انقل تخصيص المخازن (`String`/`Vec`) خارج الحلقة الساخنة وأعد استخدامها عبر `&mut Vec<T>` و `clear()` و `std::fmt::Write`.
- استخدم **`Cow<'_, str>`** (`ToOwned`) لتجنب النسخ غير الضروري، ومخازن المكدّس للأحجام الصغيرة، و **`BumpArena`** / `bumpalo` لكائنات الطلب الواحد.
- صفّر المخازن التي تحمل أسرارًا عبر **`zeroize`** (`write_volatile` + `compiler_fence`) لمنع `CWE-226` و `LLVM DSE`، وانتبه لتجزئة الـ Heap والتحرير العابر للخيوط.

**المصادر:** [*The Rust Performance Book* (Heap Allocations, Inlining)](https://nnethercote.github.io/perf-book/)، David Drysdale — [*Effective Rust*](https://effective-rust.com/)، [Brendan Gregg — *Systems Performance*](https://www.brendangregg.com/systems-performance-2nd-edition-book.html)، وورقتا [`jemalloc` (Jason Evans)](https://people.freebsd.org/~jasone/jemalloc/bsdcan2006/jemalloc.pdf) و [`mimalloc` (Daan Leijen)](https://www.microsoft.com/en-us/research/publication/mimalloc-free-list-sharding-in-action/) | **السابق:** [8.2 التحليل (Profiling) والقياس الدقيق (`perf`, Flamegraphs, `criterion`)](02-profiling-and-benchmarking.md) | **التالي:** [8.4 المعالجة المتجهية (`SIMD`): Auto-Vectorization و `std::simd` و `std::arch`](04-simd-vectorization-and-intrinsics.md) | **الدليل:** [دليل المستوى](./README.md)
