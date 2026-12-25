# 8.3 التحسين الصفري التخصيص والمسارات الساخنة (`Zero-Allocation & Hot Paths`)

في المسار الساخن (`Hot Path`) الذي يتكرر ملايين المرات في الثانية، كل استدعاء غير ضروري لمخصّص الذاكرة (`malloc`/`free` عبر `String::new` أو `Vec::new` أو `format!`) يسرق عشرات إلى مئات الدورات ويزيد التجزئة والتنازع؛ **إعادة استخدام المخازن (`clear()` + `with_capacity`)**، و **`Cow<'_, str>`**، و **مخازن المكدّس (`Stack Buffers`)**، و **مخصّص الساحة (`Bump Arena`)** تزيل التخصيص تمامًا من الحلقة الساخنة.

**خريطة الدرس:** نبدأ ببناء تقنيات تصفير التخصيص تدريجيًا (`Cow<'_, str>` مع `ToOwned`، ثم إعادة استخدام المخزن بـ `&mut Vec`/`&mut String` و `clear()` و `fmt::Write`) حتى المثال العملي الجامع، ثم نبني **مخزن المكدّس (`StackBuf<const N>`)** و **مخصّص الساحة (`BumpArena`)** ونشرح ميكانيكا **كاش الخيوط المحلي (`tcache`)** والتوازي التعليمي (`ILP`).

## البناء المتدرّج: تصفير تخصيصات الـ Heap خطوة بخطوة

بدل تجميع كل تقنيات المسار الساخن في دالة واحدة منذ البداية، نفهم كل أداة وحدها بأصغر مثال ممكن.

### الخطوة 1: الاستعارة المشروطة عبر `Cow<'_, str>` وسمة `ToOwned`

في أغلب الطلبات لا يحتاج النص إلى تعديل، فلماذا نخصّص `String` جديدًا في كل مرة؟ **`Cow<'a, B>`** هو `enum` بحالتين: `Borrowed(&'a B)` (صفر تخصيص) أو `Owned(<B as ToOwned>::Owned)` (يُخصّص عند الحاجة فقط)، وتُعمّم سمة **`ToOwned`** النسخ للأنواع غير محدّدة الحجم (`?Sized` مثل `str → String`) وتكمّلها `Borrow<B>`. كما يربط العمر المختصر **`'_`** النتيجة بعمر المدخل تلقائيًا:

```rust
use std::borrow::Cow;

fn trim_leading_slash(s: &str) -> Cow<'_, str> {
    if let Some(rest) = s.strip_prefix("//") {
        Cow::Owned(format!("/{rest}"))
    } else {
        Cow::Borrowed(s) // صفر تخصيص في المسار الساخن
    }
}

assert!(matches!(trim_leading_slash("/ok"), Cow::Borrowed("/ok")));
assert_eq!(trim_leading_slash("//ok"), "/ok");
```

بفضل تطبيق `Deref<Target = str>`، يتعامل المستدعي مع النتيجة كـ `&str` واحد سواء جاءت من استعارة مجانية أو من `String` مملوك.

### الخطوة 2: إعادة استخدام المخزن (`&mut Vec<T>` مقابل `&mut [T]`، `clear()`، و `std::fmt::Write`)

شريحة **`&mut [T]`** تملك `(ptr, len)` فقط فتعدّل العناصر دون تغيير الطول، بينما يمنح **`&mut Vec<T>`** (أو `&mut String`) وصولًا لرأس المخزن الكامل `(ptr, len, cap)` بحيث يُصفّر **`clear()`** الطول ويبقي السعة المحجوزة جاهزة للدورة التالية. وتكتب **`std::fmt::Write`** نصوص UTF-8 مباشرة في `String` بلا `io::Error` (بخلاف `std::io::Write` المخصّصة لتدفقات البايتات والملفات):

```rust
use std::fmt::Write;

let mut scratch = String::with_capacity(32);
let cap_before = scratch.capacity();
for id in 0..3u32 {
    scratch.clear(); // يُصفّر len ويحفظ capacity
    let _ = write!(&mut scratch, "req={id}");
}
assert_eq!(scratch.capacity(), cap_before);
```

الآن نجمع `Cow<'_, str>` وإعادة استخدام `String` في المثال العملي الكامل.

## مثال عملي: إعادة استخدام مخزن واحد (`clear()`) + `Cow` لتصفير تخصيصات الـ Heap

يُعيد المثال استخدام سعة `String` نفسها عبر `clear()` بدل تخصيص مخزن جديد في كل دورة، ويوظّف `Cow<'_, str>` لتجنّب النسخ عندما لا يحتاج النص إلى تعديل:

```rust
use std::borrow::Cow;
use std::fmt::Write;

// 1) صفر تخصيص في الحالة الشائعة (مسار HTTP نظيف لا يحتوي على شرطات مزدوجة "//")
fn normalize_path(path: &str) -> Cow<'_, str> {
    if !path.contains("//") {
        return Cow::Borrowed(path); // لا تخصيص Heap!
    }
    let mut out = String::with_capacity(path.len());
    let mut prev_slash = false;
    for ch in path.chars() {
        if ch == '/' && prev_slash {
            continue;
        }
        prev_slash = ch == '/';
        out.push(ch);
    }
    Cow::Owned(out)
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

assert!(matches!(normalize_path("/api/v1/health"), Cow::Borrowed(_)));
let normalized = normalize_path("/api//v1///health");
assert!(matches!(normalized, Cow::Owned(_)));
assert_eq!(normalized.as_ref(), "/api/v1/health");
assert_eq!(format_batch(&[1, 22, 333]), 15);
println!("zero-alloc hot path verified");
// zero-alloc hot path verified
```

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

## أنماط المكدّس والساحة (`Stack Buffer` و `Bump Arena`) وميكانيكا المخصّصات

### 1. مخزن المكدّس (`Stack Buffer`) ونمط الساحة (`Bump Arena`) المرتبط بالعمر

قبل قراءة التطبيق، لاحظ كيف يضمن المترجم سلامة المكدّس والساحة وقت الترجمة:
- **تعميم الثوابت `StackBuf<const N: usize>`:** الثابت `N` جزء من النوع وقت الترجمة، فتُخزَّن `[u8; N]` على المكدّس بلا أي Heap ويولّد المترجم نسخة مخصّصة لكل حجم.
- **حذف مدد الصلاحية في `alloc_bytes(&mut self, ...) -> Option<&mut [u8]>`:** ترث الشريحة المرجعة عمر `&mut self`، فيرفض المترجم استدعاء `arena.reset()` طالما بقيت أي شريحة حية (`Use-After-Reset` مستحيل!).
- **سمات المخصّص والتضمين (`#[global_allocator]` و `#[inline(never)]`):** تُبدّل الأولى مخصّص النظام (`jemalloc`/`mimalloc`/`dhat::Alloc`)، بينما تمنع الثانية تضمين الدوال الباردة داخل الحلقات الساخنة لحماية `L1 I-Cache`.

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

عندما تكون الأحجام صغيرة ومحدودة السقف (مثل ترويسة بطول ≤ 64 بايت)، يزيل **مخزن المكدّس** الـ Heap تمامًا؛ وعندما تُنشأ مئات الكائنات قصيرة العمر لطلب واحد ثم تُهدم دفعة واحدة، يحوّل **مخصّص الساحة (`Bump Arena`)** كل تخصيص إلى **تحريك مؤشر واحد `O(1)`** مع تحرير جماعي فوري بـ `reset()`.

لمحاذاة الإزاحة `cursor` لأعلى مضاعف لقوة العدد 2 (`align`) دون قسمة، نضيف `align - 1` بفحص فيضان `checked_add` ثم نصفّر البتات السفلية بالقناع البتّي `& !(align - 1)`. ويضمن مدقّق الاستعارة أن أي شريحة مستعارة من `alloc_bytes(&mut self, ...)` لا تعيش بعد `reset(&mut self)`:

#### 1) مخزن المكدّس (`StackBuf<N>`) بلا أي تخصيص Heap

عندما تكون الأحجام صغيرة ومحدودة السقف (مثل ترويسة بطول ≤ 64 بايت)، يطبّق `StackBuf<N>` سمة `fmt::Write` مباشرةً فوق مصفوفة مكدّس ثابتة:

```rust
use std::fmt::{self, Write};

// مخزن مكدّس ثابت الحجم يطبّق fmt::Write بلا أي تخصيص Heap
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

#### 2) مخصّص الساحة (`BumpArena`) وتقييد العمر بـ `&mut self`

عندما تُنشأ مئات الكائنات قصيرة العمر لطلب واحد ثم تُهدم دفعة واحدة، يحوّل **`BumpArena`** كل تخصيص إلى تحريك مؤشر واحد `O(1)` مع محاذاة الإزاحة عبر `checked_add(align - 1)? & !(align - 1)`. ويضمن مدقّق الاستعارة أن أي شريحة مستعارة من `alloc_bytes(&mut self, ...)` لا تعيش بعد `reset(&mut self)`:

```rust
// مخصّص ساحة مبسّط (Bump Arena): تخصيص O(1) وتحرير جماعي فوري بـ reset()
struct BumpArena { storage: Vec<u8>, cursor: usize }

impl BumpArena {
    fn with_capacity(bytes: usize) -> Self { Self { storage: vec![0; bytes], cursor: 0 } }

    // الشريحة المرجعة مربوطة بعمر `&mut self`: يستحيل استدعاء reset() بينما لا تزال حية!
    fn alloc_bytes(&mut self, data: &[u8], align: usize) -> Option<&mut [u8]> {
        assert!(align.is_power_of_two(), "align must be a power of two");
        let aligned = self.cursor.checked_add(align - 1)? & !(align - 1);
        let end = aligned.checked_add(data.len())?;
        if end > self.storage.len() { return None; }
        self.storage[aligned..end].copy_from_slice(data);
        self.cursor = end;
        Some(&mut self.storage[aligned..end])
    }

    fn reset(&mut self) { self.cursor = 0; }
}

let mut arena = BumpArena::with_capacity(256);
{
    let s1 = arena.alloc_bytes(b"header", 8).unwrap();
    assert_eq!(s1, b"header");
}
let used_before = arena.cursor;
arena.reset(); // تحرير O(1) لكل ما خُصّص في الطلب!
assert!(used_before >= 6 && arena.cursor == 0);
println!("arena_reset_from={}B", used_before);
// arena_reset_from=6B
```

> **ملاحظة سلامة (`BumpArena::alloc_bytes`):** محاذاة عنوان الأساس لـ `Vec<u8>` تساوي **`1` بايت فقط**؛ لذا فإن محاذاة الإزاحة `self.cursor` تحاذي الإزاحة داخل شريحة البايتات فحسب ولا تضمن محاذاة مؤشرات لأنواع تتطلب محاذاة أكبر من `1` (مثل `u64` أو `T`). عند تخصيص أنواع ذات محاذاة `> 1` يجب محاذاة عنوان البداية الفعلي (`storage.as_ptr() as usize + cursor`) أو بناء الساحة فوق تخزين محاذًى صراحةً.

### 2. داخل مخصّص الذاكرة: كاش الخيوط المحلي (`Thread-Local Caches`) والتجزئة

لماذا يتفاوت أداء `malloc`/`free` بدرجة كبيرة في الخوادم متعددة الخيوط؟

- **كاش الخيوط المحلي (`tcache` / `jemalloc` / `mimalloc`):** المخصّص الساذج يستخدم قفلًا عامًا واحدًا يتوقف عنده جميع الأنوية. المخصّصات الحديثة تُخصّص لكل خيط **قوائم حرة محلية (`Thread-Local Caches`)** مقسّمة إلى **فئات أحجام (`Size Classes`: 16B, 32B, 48B, 64B, ...)**؛ في المسار السريع يصبح التخصيص سحبًا من قائمة محلية بلا أي قفل (`Lock-Free`).
- **التجزئة الداخلية مقابل الخارجية (`Internal` vs `External Fragmentation`):**
  - **الداخلية:** طلب `33` بايت يُقرّب إلى فئة `48` أو `64` بايت، فتهدر `15–31` بايت في كل كائن.
  - **الخارجية:** تناوب تخصيصات قصيرة العمر مع كائنات طويلة العمر يخلّف فجوات صغيرة مبعثرة تمنع إعادة الصفحات لنظام التشغيل وترفع استهلاك `RSS` وإخفاقات `TLB`.
- **فخّ التحرير عبر خيط مختلف (`Cross-Thread Deallocation`):** إذا خصّص الخيط A رسائل `Vec<u8>` ثم حرّرها الخيط B، لا يستطيع B إعادتها إلى كاشه المحلي بسهولة بل يدفعها لقائمة تحرير عن بُعد (`Remote Free-List`) عبر عمليات ذرّية وتنازع كاش؛ إعادة استخدام مخازن محلية لكل خيط أو تدويرها عبر `Pool` يزيل هذا العبء تمامًا.

### 3. الأمن مقابل إعادة الاستخدام: تصفير الذاكرة (`CWE-226`) وحذف المخازن الميتة (`LLVM DSE`)

إعادة استخدام المخازن عبر `clear()` أو `arena.reset()` تُصفّر `len`/`cursor` **دون مسح البايتات القديمة في الذاكرة**! إذا حمل المخزن مفتاح جلسة أو كلمة مرور أو رمز `JWT` ثم أُعيد استخدامه لمستأجر آخر أو كُشف عبر تفريغ نواة (`Core Dump`)، تقع ثغرة **إعادة استخدام الموارد دون مسح (`CWE-226`)**.

- **لماذا لا تكفي `buf.fill(0)` قبل `drop`؟** يرى محسّن **LLVM** أن المخزن لن يُقرأ مجددًا قبل تحريره، فيحذف حلقة التصفير بالكامل كـ **حذف كتابة ميتة (`Dead-Store Elimination — DSE`)**!
- **الحل الآمن:** استخدم حزمة **`zeroize`** (`Zeroize` / `ZeroizeOnDrop`) في الإنتاج، أو على مستوى `std` اكتب كل بايت عبر **`std::ptr::write_volatile`** متبوعًا بحاجز مترجم **`compiler_fence(Ordering::SeqCst)`** لمنع LLVM من حذف التصفير أو إعادة ترتيبه:
- **حدّ مهم في `secure_zeroize`:** تمنع `write_volatile` مع `compiler_fence(Ordering::SeqCst)` حذف التصفير (`DSE`) على المخزن `buf` نفسه، لكنها لا تمسح النسخ المتبقية في سجلات المعالج أو تسريب المكدّس (`Stack Spills`) أو مخازن `realloc` السابقة عند نمو `Vec`؛ لذا احفظ الأسرار داخل مخازن ثابتة السعة (`Zeroizing<[u8; 32]>`).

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

وفي شيفرة الإنتاج، تختصر حزمة `zeroize` هذا النمط تلقائيًا عند إسقاط المفتاح دون كتابة أي `unsafe` يدوي:

```rust
// [خارجي: يتطلب حزمة zeroize في Cargo.toml مع ميزة derive]
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Zeroize, ZeroizeOnDrop)]
struct SessionKey([u8; 32]);
```

### 4. منظومة التحليل والنسخ الصفري في Rust (`CompactString`، `bytes::Bytes`، `zerocopy`، `rkyv`)

عندما تتجاوز الحاجة `Cow` و `clear()`، توفّر منظومة Rust أربع حزم إنتاجية لكل منها توازن واضح بين الأداء وحدود الثقة:

| الحزمة | الآلية الجوهرية | متى تختارها؟ | المفاضلة / الحد الأمني |
| --- | --- | --- | --- |
| **`CompactString`** (`compact_str`) | تخزين مضمّن على المكدّس (`SSO` حتى **24 بايت** على 64-بت) بنفس حجم `String` | معرفات قصيرة، مفاتيح JSON، وسوم UTF-8 قصيرة | تحويلها إلى `String` المملوك عند الطول `<= 24` يتطلب تخصيصًا إن احتجته صراحةً |
| **`bytes::Bytes`** | شريحة مرجعية ذرّية (`Arc`-backed) تدعم `clone()` و `slice()` بتكلفة `O(1)` بلا نسخ | خوادم الشبكة (`hyper`/`Tokio`/`tonic`) لتمرير حمولات عبر المهام | الاحتفاظ بشريحة 10 بايت من مخزن 1 MiB يُبقي الـ 1 MiB كاملًا حيًا حتى تُسقط الشريحة |
| **`zerocopy`** | سمات اشتقاق (`FromBytes`/`IntoBytes`/`Immutable`) تفحص المحاذاة وصلاحية البتات وقت الترجمة | ترويسات الشبكة وملفات ثنائية ذات تخطيط ثابت (`#[repr(C)]`) بلا `unsafe` يدوي | يشترط أنواعًا ذات تمثيل بتّي صالح لكل الأنماط (لا `bool` عشوائي ولا `enum` بلا تحقق) |
| **`rkyv`** | فك تسلسل صفري النسخ (`Archived<T>`) مباشرةً من مخزن بايتات | كاش IPC أو بيانات داخلية فائقة السرعة ومحمّلة بـ `mmap` | **قاعدة أمنية:** لا تستخدم `access_unchecked` على مدخلات غير موثوقة أبدًا؛ استخدم التحقق الكامل (`rkyv::access` / `bytecheck`) وإلا تسبّب UB! |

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

### 5. ميكانيكا المعالج في المسار الساخن: التوازي التعليمي (`ILP`)، فكّ الحلقات (`Loop Unrolling`)، وتوقّفات `Store-to-Load Forwarding`

حتى بعد تصفير تخصيصات الـ Heap بالكامل، قد يظل المسار الساخن **مقيّدًا بالواجهة الخلفية (`Backend Core Bound`)** بسبب ثلاثة اختناقات دقيقة داخل خط أنابيب التنفيذ خارج الترتيب (`Out-of-Order Execution`):

- **التوازي على مستوى التعليمات (`Instruction-Level Parallelism — ILP`):** يستطيع المعالج الحديث إصدار **4–6 تعليمات في دورة الساعة الواحدة**، بشرط ألّا تعتمد كل تعليمة على نتيجة السابقة! حلقة تجمع في مجمّع وحيد (`acc = acc.wrapping_add(x)`) تُجبر المعالج على انتظار سلسلة تبعية واحدة (`Dependency Chain`).
- **كسر السلسلة بـ `xs.as_chunks::<4>()`:** تُعيد الدالة مصفوفات ثابتة الطول `&[[u64; 4]]` زائد ذيل `&[u64]` لحذف فحوصات الحدود، فتتيح فصل التجميع إلى **4 مجمّعات مستقلة** (`a0..a3`) تُشبع وحدات الحساب بالتوازي:

```rust
// كسر سلسلة التبعية بـ 4 مجمّعات مستقلة لرفع ILP وفكّ الحلقة يدويًا عبر as_chunks::<4>()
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

- **فكّ الحلقات (`Loop Unrolling`):** يقلّل عبء عدّاد الحلقة والقفزات الشرطية ويكشف لـ LLVM وجدولة المعالج تعليمات مستقلة للتنفيذ المتوازي. لكن **المبالغة في الفكّ (مثل عامل 16× أو 32×)** تُغرق السجلات المعمارية فتسبّب تسريبًا إلى المكدّس (`Register Spilling`) وتضخّمًا يُخرج الحلقة من كاش التعليمات الدقيقة (`uOp Cache` / `L1 I-Cache`)، فيتحوّل التسريع إلى تباطؤ `Frontend Bound`.
- **توقّفات تمرير الكتابة إلى القراءة (`Store-to-Load Forwarding Stalls`):**
  - **آلية التمرير ومتى تتعطل:** عند قراءة عنوان كُتب لتوّه، يمرّره المعالج من **مخزن الكتابات (`Store Buffer`)** خلال ~4–5 دورات. لكن **القراءة الأعرض من الكتابة السابقة أو المتداخلة جزئيًا** (كتابة أربعة `u8` ثم قراءتها كـ `u64` واحد) تُفشل التمرير وتوقف خط الأنابيب **`~10–15+` دورة** حتى يُفرَّغ المخزن إلى L1d!
  - **القاعدة:** طابق عرض الكتابة مع عرض القراءة (أو جمّع البايتات داخل سجل عبر الإزاحة والـ `OR` قبل كتابتها ككلمة واحدة).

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
- **المخصّص العام (`jemalloc` / `mimalloc`) و `[profile.release]` و PGO:** في الخوادم متعددة الخيوط، استبدال مخصّص النظام عبر `#[global_allocator]` بـ **`jemalloc`** أو **`mimalloc`** يقلّل التنازع والتجزئة. وبعد تنظيف المسار الساخن، فعّل `lto = "thin"` و `codegen-units = 1` و `panic = "abort"` و **PGO** (`-C profile-generate`/`-C profile-use`) مع القياس.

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
assert_eq!(buf, "1,2");
assert_eq!(buf.capacity(), initial_cap); // صفر إعادة تخصيص!
println!("cap preserved = {initial_cap}");
// cap preserved = 64
```

</details>

---

- انقل تخصيص المخازن (`String`/`Vec`) خارج الحلقة الساخنة وأعد استخدامها عبر `&mut Vec<T>` و `clear()` و `std::fmt::Write`.
- استخدم **`Cow<'_, str>`** (`ToOwned`) لتجنب النسخ غير الضروري، ومخازن المكدّس للأحجام الصغيرة، و **`BumpArena`** / `bumpalo` لكائنات الطلب الواحد.
- انتبه لتجزئة الـ Heap والتحرير عبر خيوط مختلفة؛ وبدّل المخصّص بـ `jemalloc`/`mimalloc` ثم فعّل `lto` و `panic = "abort"` و PGO مع التحقق بالقياس.

**المصادر:** [*The Rust Performance Book* (Heap Allocations, Inlining)](https://nnethercote.github.io/perf-book/)، David Drysdale — [*Effective Rust*](https://effective-rust.com/)، [Brendan Gregg — *Systems Performance*](https://www.brendangregg.com/systems-performance-2nd-edition-book.html)، وورقتا [`jemalloc` (Jason Evans)](https://people.freebsd.org/~jasone/jemalloc/bsdcan2006/jemalloc.pdf) و [`mimalloc` (Daan Leijen)](https://www.microsoft.com/en-us/research/publication/mimalloc-free-list-sharding-in-action/) | **السابق:** [8.2 التحليل (Profiling) والقياس الدقيق (`perf`, Flamegraphs, `criterion`)](02-profiling-and-benchmarking.md) | **التالي:** [8.4 المعالجة المتجهية (`SIMD`): Auto-Vectorization و `std::simd` و `std::arch`](04-simd-vectorization-and-intrinsics.md) | **الدليل:** [دليل المستوى](./README.md)
