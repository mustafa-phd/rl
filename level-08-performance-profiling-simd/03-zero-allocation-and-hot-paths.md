# 8.3 التحسين الصفري التخصيص والمسارات الساخنة (`Zero-Allocation & Hot Paths`)

في المسار الساخن الذي يتكرر ملايين المرات في الثانية، كل استدعاء غير ضروري لمخصّص الذاكرة على الكومة يهدر عشرات إلى مئات الدورات ويزيد التجزئة والتنازع؛ **إعادة استخدام المخازن**، و**الاستعارة المشروطة**، و**مخازن المكدّس**، و**مخصّص الساحة** تزيل التخصيص تمامًا من الحلقة الساخنة.

**خريطة الدرس:** نبدأ ببرنامج عملي قصير يُعيد استخدام مخزن نصي واحد بصفر تخصيصات داخل حلقة، ثم نشرح الاستعارة المشروطة، فالمثال العملي الجامع، ثم نبني مخزن المكدّس ومخصّص الساحة ونستعرض منظومة النسخ الصفري في Rust، ونختم بملحق التحصين الإنتاجي.

## نظرة أولى عملية: إعادة استخدام مخزن واحد بصفر تخصيصات

**المشكلة:** استدعاء `format!("req={id}")` داخل حلقة ساخنة يطلب كتلة ذاكرة جديدة من مخصّص الكومة ثم يحرّرها في كل دورة، ما يهدر مئات الدورات.

**التشبيه:** فكّر في `String::with_capacity(32)` مع `clear()` كـ **سبّورة بيضاء تمسحها بعد كل مسألة وتكتب عليها مجددًا**: تبقى المساحة المحجوزة (`capacity`) ثابتة بلا شراء لوح جديد، ويتوقف التشبيه إذا تضخّم سطر نادر جدًا فعندها تحتاج `shrink_to` كي لا تحتجز ذاكرة زائدة طويلًا.

```rust
#![forbid(unsafe_code)]
use std::fmt::Write;

fn main() {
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
}
```

يحجز `String::with_capacity(32)` المخزن مرة واحدة قبل الحلقة، وتُصفّر `scratch.clear()` الطول مع الإبقاء على السعة المحجوزة ليكتب `write!` مباشرةً في الذاكرة نفسها دون أي تخصيص جديد (`cap == 32`). الآن نضيف الأداة الثانية لتصفير التخصيصات: الاستعارة المشروطة عبر `Cow<'_, str>`.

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

```rust,lib
use std::borrow::Cow;
pub fn normalize_path(path: &str) -> Cow<'_, str> {
    if !path.contains("//") {
        return Cow::Borrowed(path);
    }
    let mut out = String::with_capacity(path.len());
    let mut prev_slash = false;
    for ch in path.chars() {
        if !(ch == '/' && prev_slash) {
            out.push(ch);
        }
        prev_slash = ch == '/';
    }
    Cow::Owned(out)
}
```

يختصر الشرط `path.contains("//")` المسار الشائع إلى `Cow::Borrowed(path)` بصفر تخصيص ونسخ (بما في ذلك `"/"` و `"/api/v1/health"`).

وعند وجود شرطات مكررة يدمجها العلم `prev_slash` داخل `String::with_capacity(path.len())` فيُبقي `"//"` مسارًا جذريًا `"/"` بدل إفراغه إلى `""` كما يحدث مع `split('/').filter(...)`؛ ويتعامل المستدعي مع الحالتين كـ `&str` واحد عبر `Deref<Target = str>` (راجع التنفيذ المرجعي واختباراته في [`examples/level-08-performance/src/lib.rs`](../examples/level-08-performance/src/lib.rs)).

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

تُبقي `scratch.clear()` سعة `String::with_capacity(64)` محجوزة عبر جميع دورات الحلقة بينما يكتب `write!` كل معرّف مباشرةً فيها، فتُنجَز الدفعة كاملةً بصفر تخصيصات كومة داخل المسار الساخن.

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
fn fill_buf(mut buf: Vec<u8>, byte: u8) -> usize {
    buf.clear();
    buf.push(byte);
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

[2] مخصّص الساحة (BumpArena): تخصيص متزامن عبر &self وإعادة ضبط عبر &mut self:
  storage: [ a: u64 (8B, محاذًى) | b: u32 (4B) | ........ مساحة حرة ........ ]
           ^                     ^             ^                             ^
           0                     8             cursor=12                     cap=64
  a و b حيّان معًا (&self) ==> arena.reset() مرفوض وقت الترجمة (E0502)!
  بعد سقوط a و b          ==> arena.reset() يُعيد cursor = 0 بتكلفة O(1) بلا free().
```

### أ. مخزن المكدّس (`StackBuf<const N: usize>`) بلا أي تخصيص Heap

**المشكلة:** كيف نجمع مفتاحًا نصيًا قصيرًا (بطول `<= 32` بايت) دون أي تخصيص على الكومة (`Heap`)؟

**التشبيه:** **`StackBuf<const N>`** يشبه **مفكرة جيب بحجم ثابت `N` ورقة**: سريعة جدًا لأنها في يدك مباشرةً (المكدّس) ولا تحتاج الذهاب للمستودع (الكومة)، وتعيد خطأ فوريًا عند الامتلاء؛ ويتوقف التشبيه عند الأحجام الكبيرة (عشرات الكيلوبايت) حيث يهدّد المكدّس بـ `Stack Overflow`.

```rust
#![forbid(unsafe_code)]

struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    const fn new() -> Self {
        Self { buf: [0u8; N], len: 0 }
    }

    fn push_str(&mut self, text: &str) -> bool {
        let bytes = text.as_bytes();
        if self.len + bytes.len() > N {
            return false;
        }
        self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        true
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.buf[..self.len]).expect("push_str only writes valid UTF-8")
    }
}

let mut key = StackBuf::<32>::new();
assert!(key.push_str("req:42:"));
assert!(key.push_str("ok"));
assert_eq!(key.as_str(), "req:42:ok");
```

يثبّت الثابت المعمّم `const N: usize` مصفوفة `[u8; N]` على المكدّس وقت الترجمة، فتنسخ `push_str` البايتات داخل السعة المتاحة بصفر تخصيصات كومة، بينما تقرأ `as_str()` الشريحة المكتوبة فقط `&self.buf[..self.len]` كـ `&str` صالح *(والتنفيذ الكامل مع سمة `fmt::Write` موجود في الملحق أدناه)*.

وفي الحزم الإنتاجية نُعيد استخدام [`FixedAscii`](../examples/stack-buf-primitives/src/lib.rs) عبر `from_lower_hex` للترميز الست عشري على المكدّس بدل تكرار حلقات `write!` لكل بايت.

### ب. مخصّص الساحة (`BumpArena`): تخصيص متزامن عبر `&self` وإعادة ضبط عبر `&mut self`

**المشكلة:** كيف نخصّص عدة كائنات `&mut T` **متزامنة** لطلب واحد بزمن `O(1)` وبمحاذاة حقيقية، ثم نحرّرها دفعةً واحدة بـ `reset()` دون خطر `Use-After-Reset` أو تسريب هدّامات `Drop`؟

**التشبيه:** **`BumpArena`** يعمل كـ **شريط قياس طويل ذي مؤشر متحرك (`cursor`)**: كل تخصيص يأخذ `&self` فيقصّ قطعة منفصلة ويدفع المؤشر للأمام دون إلغاء القطع السابقة، بينما تشترط `reset(&mut self)` استعادة الشريط كاملًا؛ فيرفض المترجم (`E0502`) إعادة الضبط ما دامت أي قطعة مستعارة حيّة. ويتوقف التشبيه عند الحاجة لتحرير كائن واحد منفرد أو استدعاء `Drop` لكائنات الساحة.

```rust
// [خارجي: يتطلب حزمة level-08-performance في Cargo.toml]
use level_08_performance::BumpArena;

#[test]
fn demo_bump_arena() {
    let mut arena = BumpArena::with_capacity(64);
    let first = arena.alloc(10u64).unwrap();
    let second = arena.alloc(20u32).unwrap();
    let raw = arena.alloc_bytes(b"hdr", 8).unwrap();
    *first += 5;
    assert_eq!(*first, 15);
    assert_eq!(*second, 20);
    assert_eq!(raw.as_ref(), &b"hdr"[..]);
    assert_eq!((first as *const u64 as usize) % 8, 0);
    arena.reset();
    assert_eq!(arena.used(), 0);
}
```

تعمل سلامة `BumpArena` على ثلاثة ثوابت متكاملة:
- **`&self` في `alloc` و`alloc_bytes`:** يسمح بوجود مراجع حصرية متزامنة (`first` و`second` و`raw`) من الساحة نفسها لأن كل تخصيص يقتطع نطاقًا منفصلًا عبر `NonNull<u8>` و`Cell<usize>` دون إعادة وسم المخزن الكامل (`Stacked Borrows` / `Tree Borrows`)، كما يُبقي `Cell` الساحة `!Sync` لمنع سباق البيانات.
- **محاذاة العنوان الفعلي وحماية الفيضان:** تحسب الساحة حشو المحاذاة عبر `align_offset` على عنوان الذاكرة الحقيقي مع `checked_add` وفحص `is_power_of_two()`، وتتعامل مع الأنواع عديمة الحجم دون استهلاك أي بايت.
- **منع تسريب الهدّامات و`Use-After-Reset`:** يقيّد `T: Copy` التخصيص بأنواع بلا `Drop`، بينما يشترط `reset(&mut self)` مرجعًا حصريًا فيرفض المترجم استدعاءه ما دام أي مرجع مخصّص حيًّا (`E0502`). *(التنفيذ الذاتي الكامل موجود في الملحق أدناه).*

> **تطبيق مرجعي كامل:** راجع تنفيذ `BumpArena` و`alloc` و`alloc_bytes` و`reset` واختباراته في [`examples/level-08-performance/src/arena.rs`](../examples/level-08-performance/src/arena.rs).

### ج. مسارات الرفض الصفرية التخصيص وأخطاء صدّ الإغراق (`Zero-Alloc Rejection Errors`)

**المشكلة:** استخدام `io::Error::new` مع `format!` عند رفض مدخلات متجاوزة للحد أو منتهية المهلة يخصّص كائنات على الكومة لكل طلب مرفوض، فيحوّل آلية الدفاع إلى أداة تضخيم للذاكرة تحت هجمات حجب الخدمة (`DoS`).

**التشبيه:** الفرق بين `io::Error::new(kind, format!(...))` و `io::Error::from(kind)` يشبه الفرق بين **طباعة خطاب رفض مخصّص لكل متسلل عند البوابة** ورفع **إشارة حمراء ثابتة بلا ورق**؛ ويتوقف التشبيه عند الأخطاء التشغيلية النادرة داخل مسار مصادَق عليه حيث تفيد رسالة تشخيصية مفصّلة في السجلات.

لإبقاء مسار الرفض عند صفر تخصيصات كومة، نعيد `io::Error::from(ErrorKind::...)` (التي تخزّن نوع الخطأ مضمّنًا دون حجز `Box` أو `String`) أو نوع خطأ مكدّسيًا ينفّذ `Copy`:

```rust
use std::io::{self, ErrorKind};

fn check_line_len(line: &[u8], max_bytes: usize) -> io::Result<()> {
    if max_bytes == 0 {
        return Err(io::Error::from(ErrorKind::InvalidInput));
    }
    if line.len() > max_bytes {
        return Err(io::Error::from(ErrorKind::InvalidData));
    }
    Ok(())
}

let err = check_line_len(b"123456", 5).unwrap_err();
println!("kind={:?}", err.kind());
// kind=InvalidData
```

تُعيد `io::Error::from(ErrorKind::...)` نوع الخطأ الدقيق (`InvalidInput` أو `InvalidData`) مضمّنًا دون أي `format!` أو `Box` على الكومة، فيبقى مسار الرفض حصينًا ضد تضخيم الذاكرة تحت الإغراق (كما في [`examples/bounded-io-primitives/src/lib.rs`](../examples/bounded-io-primitives/src/lib.rs) و [`examples/level-09-crypto-pqc/src/framing.rs`](../examples/level-09-crypto-pqc/src/framing.rs)).

### د. حراسة ميزانية التخصيص الحتمية (`Allocation Budgets`) عبر `CountingAllocator`

**المشكلة:** حتى لو كتبت مسارًا ساخنًا صفري التخصيص اليوم، قد يُعيد تعديلٌ لاحقٌ (مثل استبدال `Vec::with_capacity` بـ `.filter().collect()`) تخصيصات الكومة وإعادة التخصيص بصمت دون أن يفشل أي اختبار وظيفي.

**التشبيه:** **ميزانية التخصيص (`Allocation Budget`)** تشبه **ميزان الوزن عند بوابة الشحن** الذي يوقف الطرد فور تجاوز الوزن المسموح ولو كان محتواه سليمًا؛ ويتوقف التشبيه لأن عدّاد المخصّص العام يقيس عمليات الكومة على الخيط المستدعي فقط ولا يقيس حجم المكدّس أو زمن المعالج.

لضمان تخصيص وحيد بصفر إعادة تخصيص (`reallocs: 0`) نحدّد السعة الدقيقة مسبقًا قبل النسخ، ثم نثبّت ذلك في اختبار ميزانية مستقل:

```rust
fn build_exact_page(src: &[u64], limit: usize) -> Vec<u64> {
    let take = src.len().min(limit);
    let mut out = Vec::with_capacity(take);
    out.extend_from_slice(&src[..take]);
    out
}
let page = build_exact_page(&[50, 40, 30, 20, 10], 5);
assert_eq!(page.len(), 5);
assert_eq!(page.capacity(), 5);
println!("len={} cap={} reallocs=0", page.len(), page.capacity());
// len=5 cap=5 reallocs=0
```

تُطابق `Vec::with_capacity(take)` الطول النهائي بدقة فتُلغي أي إعادة تخصيص (`reallocs = 0`).

لجعل حراسة الميزانيات حتمية دون تكرار إعداد `#[global_allocator]` في كل ملف اختبار، تجمع [`rl-alloc-counter`](../examples/rl-alloc-counter/src/lib.rs) مخصّص `CountingAllocator` ودوال القياس (`assert_zero_allocs` و`assert_max_allocs` و`AllocDelta`) مع الماكرو التصريحي `allocation_budget_suite!` الذي يُعلن عن `static ALLOC` ويشغّل فحوص الحزمة تسلسليًا داخل اختبار وحيد.

تولّد [`rl-test-utils`](../examples/rl-test-utils/src/lib.rs) (`SplitMix64`) مدخلات قياس حتمية، بينما يُبقي عزل هذه الحراسة داخل `tests/allocation_budgets.rs` حزم `#![no_std]` نقية ويمنع تعارض `#[global_allocator]` مع `loom`.

## 3. منظومة النسخ الصفري ومقارنة تقنيات المسار الساخن

**المشكلة:** كيف نتجنب نسخ الحمولات الشبكية وتخصيص النصوص القصيرة وفك تسلسل البيانات عند تمريرها بين المهام والعمليات في الأنظمة الإنتاجية؟

**التشبيه:** فكّر في أدوات النسخ الصفري كإصدار بطاقات مطالعة مرقّمة تشير مباشرةً إلى رفّ محدد داخل مستودع واحد بدل تصوير الكتاب كاملًا لكل قارئ جديد؛ فتتشارك المهام الذاكرة نفسها دون نسخ بايت واحد — وحدود هذا التشبيه أن الاحتفاظ ببطاقة صغيرة من مستودع ضخم يُبقي المخزن الأصلي حيًا حتى تسقط آخر بطاقة، كما أن القراءة المباشرة للبايتات غير الموثوقة تتطلب فحص صلاحية صارمًا قبل الاستعمال.

عندما تتجاوز الحاجة `Cow` و `clear()`، توفّر منظومة Rust أربع حزم إنتاجية لكل منها توازن واضح بين الأداء وحدود الثقة:

| الحزمة | الآلية الجوهرية | متى تختارها؟ | المفاضلة / الحد الأمني |
| --- | --- | --- | --- |
| **`CompactString`** (`compact_str`) | تخزين مضمّن على المكدّس (**`SSO`** — *Small String Optimization* حتى **24 بايت** على 64-بت) بنفس حجم `String` | معرفات قصيرة، مفاتيح JSON، وسوم UTF-8 قصيرة | تحويلها إلى `String` المملوك عند الطول `<= 24` يتطلب تخصيصًا إن احتجته صراحةً |
| **`bytes::Bytes`** | شريحة مرجعية ذرّية (`Arc`-backed) تدعم `clone()` و `slice()` بتكلفة `O(1)` بلا نسخ | خوادم الشبكة (`hyper`/`Tokio`/`tonic`) لتمرير حمولات عبر المهام | الاحتفاظ بشريحة 10 بايت من مخزن 1 MiB يُبقي الـ 1 MiB كاملًا حيًا حتى تُسقط الشريحة |
| **`zerocopy`** | سمات اشتقاق (`FromBytes`/`IntoBytes`/`Immutable`) تفحص المحاذاة وصلاحية البتات وقت الترجمة | ترويسات الشبكة وملفات ثنائية ذات تخطيط ثابت (`#[repr(C)]`) بلا `unsafe` يدوي | يشترط أنواعًا ذات تمثيل بتّي صالح لكل الأنماط (لا `bool` عشوائي ولا `enum` بلا تحقق) |
| **`rkyv`** | فك تسلسل صفري النسخ (`Archived<T>`) مباشرةً من مخزن بايتات | التخزين المؤقت **للتواصل بين العمليات (`IPC` — Inter-Process Communication)** وبيانات `mmap` الداخلية | لا تستخدم `access_unchecked` على مدخلات غير موثوقة أبدًا؛ استخدم التحقق الكامل (`rkyv::access` / `bytecheck`) |

```rust
// [خارجي: يتطلب حزم compact_str و bytes في Cargo.toml]
use bytes::Bytes;
use compact_str::CompactString;

#[test]
fn demo_zero_copy_ecosystem() {
    let tag = CompactString::new("user:42"); // 0 تخصيص Heap (<= 24B مضمّنة)
    let frame = Bytes::from_static(b"HDR:payload-body");
    let body = frame.slice(4..); // قصّ صفري النسخ (O(1) بزيادة عدّاد مرجعي فقط)
    assert_eq!(tag.as_str(), "user:42");
    assert_eq!(&body[..], b"payload-body");
}
```

يُخزَّن `"user:42"` داخل `CompactString` مضمّنًا على المكدّس (`<= 24` بايت، صفر تخصيص)، ويقصّ `frame.slice(4..)` الحمولة بزمن `O(1)` عبر زيادة العدّاد المرجعي فقط دون نسخ أي بايت؛ ويلخّص الجدول التالي متى تختار كل تقنية في المسار الساخن:

| التقنية | ماذا توفر؟ | البديل البطيء الذي تستبدله |
| --- | --- | --- |
| **`buf.clear()` + `write!(&mut buf, ...)`** | صفر تخصيص داخل الحلقة | `format!(...)` الذي يخصّص `String` جديدًا في كل دورة |
| **`Vec::with_capacity(n)`** | تخصيص واحد بالحجم المطلوب | إعادة التخصيص والنسخ المتكرر (`realloc`) مع نمو المتجه |
| **`Cow<'_, str>` / `&[u8]`** | استعارة مجانية في المسار الشائع | `.to_string()` / `.to_vec()` غير المشروط |
| **مخزن المكدّس (`[u8; N]` / `SmallVec`)** | صفر تخصيص Heap للأحجام الصغيرة | `String`/`Vec` على الـ Heap لبيانات ≤ 32 بايت |
| **مخصّص الساحة (`bumpalo` / `BumpArena`)** | تخصيص **O(1)** بتحريك مؤشر وتحرير جماعي (`reset()`) | آلاف استدعاءات `malloc`/`free` لكائنات طلب واحد أو **شجرة النحو المجردة (`AST` — Abstract Syntax Tree)** |
| **تنسيق الأرقام السريع (`itoa` / `ryu`)** | تحويل الأعداد لنص أسرع بـ 5×–10× | مسار `std::fmt` العام ذو التوجيه الديناميكي في حلقات JSON/Logs |
| **`#[cold]` و `#[inline(never)]` على الأخطاء** | يُخرج كود الخطأ النادر من **الذاكرة المخبأة للتعليمات (`I-Cache` — Instruction Cache)** | خلط كود الخطأ الضخم داخل المسار الساخن وإرباك متنبّئ التفرعات |

## لماذا يعمل هكذا ومتى يتوقف؟

- **ما دور `#[inline]` و `#[cold]`؟** `#[inline]` يُتيح للمترجم دمج دالة صغيرة عبر حدود الحزم (`Cross-Crate Inlining`)، بينما `#[cold]` يخبر LLVM أن مسار الخطأ نادر الحدوث فينقله بعيدًا ليحافظ على كثافة `L1 I-Cache` وتنبؤ التفرعات في المسار الساخن.
- **حدود مخزن المكدّس ومخصّص الساحة:** لا تضع مصفوفات ضخمة (عشرات الكيلوبايت) على المكدّس لئلا تسبّب `Stack Overflow` أو نسخًا باهظًا عند النقل؛ وفي مخصّص الساحة تذكّر أن تحرير الكائنات الفردية قبل `reset()` غير ممكن وأن دوال `Drop` المعقدة لا تُستدعى تلقائيًا لكائنات الساحة الخام.
- **المخصّص العام (`jemalloc` / `mimalloc`) و `[profile.release]`:** في الخوادم متعددة الخيوط، استبدال مخصّص النظام عبر `#[global_allocator]` بـ **`jemalloc`** أو **`mimalloc`** يقلّل التنازع والتجزئة. وبعد تنظيف المسار الساخن، فعّل `lto = "thin"` و `codegen-units = 1` و `panic = "abort"` و**التحسين الموجَّه بالملف الشخصي (`PGO` — Profile-Guided Optimization)** مع التحقق بالقياس.

## خطأ شائع

> **الخطأ:** وضع `#[inline(always)]` على كل الدوال ظنًا أن هذا يجعل البرنامج أسرع دائمًا.
> **التصحيح:** الإفراط في `#[inline(always)]` يُضخّم حجم الكود التنفيذي (**Code Bloat**) فيُخرج التعليمات من `L1 I-Cache` ويرفع خانات **Frontend Bound** ويُبطّئ البرنامج فعليًا! اترك قرار الـ Inlining لـ LLVM واستخدم `#[inline]` بانتقائية بعد القياس فقط.

## توقّع النتيجة

هل تنخفض قيمة `buffer.capacity()` بعد استدعاء `buffer.clear()`؟

```rust
let mut buffer = Vec::with_capacity(100);
buffer.extend(0..50);
buffer.clear();
println!("len={}, cap={}", buffer.len(), buffer.capacity());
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
    for (i, &num) in items.iter().enumerate() {
        if i > 0 {
            buf.push(',');
        }
        let _ = write!(buf, "{num}");
    }
}
let mut buf = String::with_capacity(64);
let initial_cap = buf.capacity();
append_csv(&mut buf, &[10, 20, 30]);
assert_eq!(buf.as_str(), "10,20,30");
assert_eq!(buf.capacity(), initial_cap);
```

تُصفّر `buf.clear()` الطول مع الإبقاء على `initial_cap` محجوزًا، وتكتب `write!(buf, "{num}")` العناصر مباشرةً في المخزن نفسه فتثبت `assert_eq!` إنتاج `"10,20,30"` دون أي إعادة تخصيص.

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
assert!(secret_buf.iter().all(|&byte| byte == 0));
println!("zeroized {} bytes safely", secret_buf.len());
// zeroized 24 bytes safely
```

تفرض `write_volatile` كتابة الصفر في كل بايت بحيث يعجز `LLVM DSE` عن حذفها، ويمنع `compiler_fence(Ordering::SeqCst)` إعادة ترتيب التصفير مع التعليمات المحيطة — مع بقاء الكود سليمًا تمامًا تحت مُفسّر Rust الرسمي لكشف السلوك غير المعرّف (`Miri`).

وفي شيفرة الإنتاج، تختصر حزمة `zeroize` هذا النمط تلقائيًا عند إسقاط المفتاح دون كتابة أي `unsafe` يدوي:

```rust
// [خارجي: يتطلب حزمة zeroize في Cargo.toml مع ميزة derive]
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Zeroize, ZeroizeOnDrop)]
struct SessionKey([u8; 32]);
```

يولّد الاشتقاق `#[derive(Zeroize, ZeroizeOnDrop)]` دالة `Drop` تصفّر `[u8; 32]` حتميًا عند خروج `SessionKey` من النطاق دون الحاجة لكتابة أي `unsafe` يدوي.

### 2. داخل مخصّص الذاكرة: الذاكرة المخبأة المحلية للخيوط (`tcache`) والتجزئة والتحرير العابر للخيوط

- **الذاكرة المخبأة المحلية للخيوط (`tcache` / `jemalloc` / `mimalloc`):** تُخصّص المخصّصات الحديثة لكل خيط قوائم حرة محلية مقسّمة إلى **فئات أحجام (`Size Classes`: 16B, 32B, 48B, 64B, ...)**؛ في المسار السريع يصبح التخصيص سحبًا محليًا بلا أي قفل (`Lock-Free`).
- **التجزئة الداخلية مقابل الخارجية:** الداخلية تهدر بايتات التقريب لفئة الحجم (طلب `33B` يأخذ `48B`/`64B`)، والخارجية تنشأ من تناوب كائنات قصيرة وطويلة العمر فتمنع إعادة الصفحات لنظام التشغيل وترفع **حجم الذاكرة المقيمة (`RSS` — Resident Set Size)** وإخفاقات **مخزن ترجمة العناوين (`TLB` — Translation Lookaside Buffer)**.
- **فخّ التحرير عبر خيط مختلف (`Cross-Thread Deallocation`):** إذا خصّص الخيط A رسائل `Vec<u8>` ثم حرّرها الخيط B، يدفعها B لقائمة تحرير عن بُعد (`Remote Free-List`) عبر عمليات ذرّية وتنازع على الذاكرة المخبأة؛ تدوير مخازن محلية لكل خيط أو عبر `Pool` يزيل هذا العبء تمامًا.

### 3. ميكانيكا المعالج في المسار الساخن: التوازي التعليمي (`ILP`)، فكّ الحلقات، وتوقّفات `Store-to-Load Forwarding`

حتى بعد تصفير تخصيصات الـ Heap، قد يظل المسار الساخن **Backend Core Bound** بسبب ثلاث آليات داخل خط أنابيب التنفيذ خارج الترتيب (`Out-of-Order Execution`):

- **التوازي على مستوى التعليمات (`ILP`):** يستطيع المعالج إصدار **4–6 تعليمات في الدورة الواحدة** بشرط ألّا تعتمد كل تعليمة على نتيجة السابقة. فصل التجميع إلى **4 مجمّعات مستقلة** عبر `as_chunks::<4>()` يكسر سلسلة التبعية ويُشبع وحدات الحساب:

```rust
#![forbid(unsafe_code)]
fn sum_u64_ilp4(xs: &[u64]) -> u64 {
    let (chunks, rem) = xs.as_chunks::<4>();
    let mut acc = [0u64; 4];
    for &[x0, x1, x2, x3] in chunks {
        acc[0] = acc[0].wrapping_add(x0);
        acc[1] = acc[1].wrapping_add(x1);
        acc[2] = acc[2].wrapping_add(x2);
        acc[3] = acc[3].wrapping_add(x3);
    }
    let tail = rem.iter().copied().fold(0u64, u64::wrapping_add);
    acc.into_iter().fold(tail, u64::wrapping_add)
}
let data: Vec<u64> = (1..=100).collect();
assert_eq!(sum_u64_ilp4(&data), 5050);
```

تُزيل `xs.as_chunks::<4>()` فحوصات الحدود داخل الحلقة، وتكسر المجمّعات الأربعة المستقلة (`acc[0..4]`) سلسلة التبعية المتسلسلة ليُشبع المعالج وحدات الحساب بالتوازي (**`ILP`** — *Instruction-Level Parallelism*) قبل دمجها مع الذيل في النهاية.

- **فكّ الحلقات (`Loop Unrolling`):** يقلّل عبء العدّاد والقفزات، لكن المبالغة فيه (`16×`/`32×`) تُغرق السجلات (`Register Spilling`) وتُخرج الحلقة من `uOp Cache` / `L1 I-Cache` فتحوّلها إلى `Frontend Bound`.
- **توقّفات تمرير الكتابة إلى القراءة (`Store-to-Load Forwarding Stalls`):** عند قراءة عنوان كُتب لتوّه، يمرّره المعالج من `Store Buffer` خلال ~4–5 دورات؛ لكن القراءة الأعرض من الكتابة السابقة أو المتداخلة جزئيًا (كتابة أربعة `u8` ثم قراءتها كـ `u64`) تُفشل التمرير وتوقف خط الأنابيب **`~10–15+` دورة**. طابق عرض الكتابة مع عرض القراءة دائمًا.

### 4. تطبيق `std::fmt::Write` على `StackBuf<const N: usize>`

لإتاحة ماكرو `write!(&mut key, ...)` مباشرةً فوق مخزن المكدّس بصفر تخصيصات، نطبّق سمة `std::fmt::Write`:

```rust,lib
use std::fmt::{self, Write};

pub struct StackBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> Write for StackBuf<N> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if self.len + text.len() > N {
            return Err(fmt::Error);
        }
        self.buf[self.len..self.len + text.len()].copy_from_slice(text.as_bytes());
        self.len += text.len();
        Ok(())
    }
}
```

تتحقق `write_str` من السعة الثابتة `N` فتُرجع `Err(fmt::Error)` عند الامتلاء بدل تجاوز الحدود، وتنسخ البايتات إلى المصفوفة المكدّسية لتُتيح استخدام `write!` مباشرةً فوق `StackBuf` بصفر تخصيصات كومة.

### 5. التنفيذ السليم لمخصّص الساحة (`alloc_from` و `BumpArena`) دون كسر السلامة

**المشكلة:** قبول دالة آمنة (`fn`) مؤشرًا خامًا مثل `NonNull<u8>` وسعةً `cap` يسمح لأي مستدعٍ بتمرير مؤشر معلَّق وإحداث **خطأ تجزئة (`SIGSEGV`) أو سلوك غير معرّف (`UB`)** بلا `unsafe`.

**التشبيه:** فكّر في `alloc_from` فوق شريحة `&mut [MaybeUninit<u8>]` كـ **قصّ قسائم متتالية من شريط واحد تملكه**: تقتطع `split_at_mut` خانة `head` المحاذية وتُعيد بقية الشريط `rest` منفصلةً تمامًا، فيمنع نظام الأنواع تمرير مؤشر عشوائي أو تداخل مرجعَين `&mut`؛ ويتوقف التشبيه عند الحاجة إلى تحرير جماعي بـ `reset(&mut self)` حيث نغلف الكتلة داخل نوع `BumpArena`.

نبدأ بحساب نطاق المحاذاة المأمون ضد الفيضان بصفر `unsafe` فوق شريحة `&[u8]`:

```rust
#![forbid(unsafe_code)]

fn next_aligned_range<T>(buf: &[u8], cursor: usize) -> Option<(usize, usize)> {
    let pad = buf.get(cursor..)?.as_ptr().align_offset(align_of::<T>());
    let start = cursor.checked_add(pad)?;
    let end = start.checked_add(size_of::<T>())?;
    (end <= buf.len()).then_some((start, end))
}

let buf = [0u8; 64];
let (start1, end1) = next_aligned_range::<u64>(&buf, 0).unwrap();
let (start2, end2) = next_aligned_range::<u32>(&buf, end1).unwrap();
assert_eq!(end1 - start1, 8);
assert_eq!(end2 - start2, 4);
println!("ranges=({start1}..{end1}), ({start2}..{end2})");
// ranges=(0..8), (8..12)
```

تضمن `buf.get(cursor..)?` بقاء الإزاحة داخل الشريحة بصفر `unsafe`، وتحسب `align_offset` الحشو الحقيقي لعنوان الذاكرة مع حماية الفيضان عبر `checked_add`؛ فتنتج نطاقَين محاذيَين ومنفصلَين لـ `u64` ثم `u32`.

والآن نطبّق **`alloc_from`** بواجهة آمنة تقبل `&mut [MaybeUninit<u8>]` فقط وتعيد المرجع الحصري `&mut T` مع بقية الشريحة `rest` لتخصيصات متزامنة سليمة تحت `Miri`:

```rust
use std::mem::MaybeUninit;
fn alloc_from<'a, T: Copy>(
    buf: &'a mut [MaybeUninit<u8>],
    val: T,
) -> Option<(&'a mut T, &'a mut [MaybeUninit<u8>])> {
    let pad = buf.as_ptr().align_offset(align_of::<T>());
    let end = pad.checked_add(size_of::<T>()).filter(|&end| end <= buf.len())?;
    let (head, rest) = buf.split_at_mut(end);
    let slot = head[pad..].as_mut_ptr().cast::<MaybeUninit<T>>();
    // SAFETY: `head[pad..]` حصري ومحاذٍ لـ `T` ويتسع لـ `size_of::<T>()` بايت.
    Some((unsafe { (*slot).write(val) }, rest))
}
let mut buf = [MaybeUninit::uninit(); 32];
let (first, rest) = alloc_from(&mut buf, 42u64).unwrap();
let (second, _) = alloc_from(rest, 7u32).unwrap();
println!("first={first}, second={second}");
// first=42, second=7
```

قبول `&mut [MaybeUninit<u8>]` فقط يرفض تمرير أي مؤشر خام مثل `NonNull::dangling()` وقت الترجمة (`E0308`) ويربط عمر `&mut T` و`rest` بعمر `buf`، بينما تفصل `split_at_mut(end)` موضع `head` عن `rest` بالكامل فتظل `first` و`second` حيّتين معًا بسلامة تامة تحت `Miri`، ويمنع `T: Copy` تسريب الهدّامات.

وفي الخطوة الأخيرة نفصل مسؤولية الساحة المملوكة على الكومة إلى طبقتين واضحتين تفرضان ثوابت السلامة كلٌّ على حدة (راجع التنفيذ الكامل الذي يجمعهما في `BumpArena` مع اختبارات `compile_fail` و`Miri` في [`examples/level-08-performance/src/arena.rs`](../examples/level-08-performance/src/arena.rs)).

أولًا، نُغلف امتلاك الكتلة الخام داخل وحدة خاصة (`mod owned_slab`) بحقول خاصة (`ptr` و`cap`) حتى لا تستطيع أي شيفرة آمنة تزوير المؤشّر أو تغيير السعة: تعالج `with_capacity` حالة السعة الصفرية (`bytes == 0`) بإعادة `NonNull::dangling()` دون استدعاء `std::alloc::alloc` (إذ إن تخصيص `0` بايت عبر `alloc` يسبّب سلوكًا غير معرّف `UB` فوريًا)، كما تحمي `Drop` بشرط `self.cap == 0` قبل استدعاء `dealloc`:

```rust
mod owned_slab {
    use std::{
        alloc::{Layout, alloc, dealloc, handle_alloc_error},
        ptr::NonNull,
    };

    pub struct OwnedSlab {
        ptr: NonNull<u8>,
        cap: usize,
    }

    impl OwnedSlab {
        pub fn with_capacity(bytes: usize) -> Self {
            if bytes == 0 {
                return Self {
                    ptr: NonNull::dangling(),
                    cap: 0,
                };
            }
            let layout = Layout::array::<u8>(bytes).expect("valid arena layout");
            // SAFETY: `bytes > 0` وبالتالي `layout.size() > 0` ومحاذاة `u8` (`1`) صالحة لـ `alloc`.
            let raw = unsafe { alloc(layout) };
            let Some(ptr) = NonNull::new(raw) else {
                handle_alloc_error(layout);
            };
            Self { ptr, cap: bytes }
        }

        pub fn capacity(&self) -> usize {
            self.cap
        }
    }

    impl Drop for OwnedSlab {
        fn drop(&mut self) {
            if self.cap == 0 {
                return;
            }
            let layout = Layout::array::<u8>(self.cap).expect("stored capacity is valid");
            // SAFETY: `self.cap > 0`، و`self.ptr` حُجز بنفس `layout`، ولا توجد مراجع حيّة.
            unsafe { dealloc(self.ptr.as_ptr(), layout) };
        }
    }
}

let empty_slab = owned_slab::OwnedSlab::with_capacity(0);
assert_eq!(empty_slab.capacity(), 0);
let heap_slab = owned_slab::OwnedSlab::with_capacity(64);
assert_eq!(heap_slab.capacity(), 64);
```

بإخفاء `ptr` و`cap` داخل `mod owned_slab` وتخطّي `alloc` و`dealloc` عند السعة الصفرية، يصبح دورة حياة الذاكرة محصّنة تمامًا ضد التخصيص الصفري والتحرير المزدوج.

ثانيًا، نضيف فوق هذه الكتلة منطق **مؤشّر الدفع (`BumpCursor`)** بصفر `unsafe`: يعتمد `reserve_bytes(&self, len)` على `Cell<usize>` لتقديم الإزاحة بمرجع مشترك مع حماية الفيضان عبر `checked_add`، بينما يشترط **`reset(&mut self)`** مرجعًا حصريًا فيمنع المترجم تصفير المؤشّر ما دامت أي مراجع مخصّصة من الساحة لا تزال حيّة:

```rust
use std::cell::Cell;

struct BumpCursor {
    cap: usize,
    cursor: Cell<usize>,
}

impl BumpCursor {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            cursor: Cell::new(0),
        }
    }

    fn used(&self) -> usize {
        self.cursor.get()
    }

    fn reserve_bytes(&self, len: usize) -> Option<usize> {
        let start = self.cursor.get();
        let end = start.checked_add(len)?;
        if end > self.cap {
            return None;
        }
        self.cursor.set(end);
        Some(start)
    }

    fn reset(&mut self) {
        *self.cursor.get_mut() = 0;
    }
}

let mut bump = BumpCursor::new(64);
assert_eq!(bump.reserve_bytes(24), Some(0));
assert_eq!(bump.used(), 24);
bump.reset();
assert_eq!(bump.used(), 0);
```

فصل ملكية الكتلة الخام (`OwnedSlab`) عن حركة المؤشّر وإعادة التصفير (`BumpCursor`) يجعل كل ثابت سلامة واضحًا ومستقلًّا: `unsafe` محصور فقط في `alloc`/`dealloc` المحميين بشرط `cap > 0`، بينما يتولّى نظام الاستعارة حماية `reset(&mut self)` بصفر كلفة تشغيلية.

---

- انقل تخصيص المخازن (`String`/`Vec`) خارج الحلقة الساخنة وأعد استخدامها عبر `&mut Vec<T>` و `clear()` و `std::fmt::Write`.
- استخدم **`Cow<'_, str>`** (`ToOwned`) لتجنب النسخ غير الضروري، ومخازن المكدّس للأحجام الصغيرة، و **`BumpArena`** / `bumpalo` لكائنات الطلب الواحد.
- صفّر المخازن التي تحمل أسرارًا عبر **`zeroize`** (`write_volatile` + `compiler_fence`) لمنع `CWE-226` و `LLVM DSE`، وانتبه لتجزئة الـ Heap والتحرير العابر للخيوط.

**المصادر:** [*The Rust Performance Book* (Heap Allocations, Inlining)](https://nnethercote.github.io/perf-book/)، David Drysdale — [*Effective Rust*](https://effective-rust.com/)، [Brendan Gregg — *Systems Performance*](https://www.brendangregg.com/systems-performance-2nd-edition-book.html)، وورقتا [`jemalloc` (Jason Evans)](https://people.freebsd.org/~jasone/jemalloc/bsdcan2006/jemalloc.pdf) و [`mimalloc` (Daan Leijen)](https://www.microsoft.com/en-us/research/publication/mimalloc-free-list-sharding-in-action/) | **السابق:** [8.2 التحليل (Profiling) والقياس الدقيق (`perf`, Flamegraphs, `criterion`)](02-profiling-and-benchmarking.md) | **التالي:** [8.4 المعالجة المتجهية (`SIMD`): Auto-Vectorization و `std::simd` و `std::arch`](04-simd-vectorization-and-intrinsics.md) | **الدليل:** [دليل المستوى](./README.md)
