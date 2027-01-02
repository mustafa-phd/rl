# 7.5 فاحصات الذاكرة والخيوط (`ASan`/`TSan`/`MSan`)، التتبع المهيكَل (`tracing`)، وتفريغ الذاكرة (`Core Dumps`)

بينما يفحص مُفسّر Rust (**`Miri`**) كود Rust النقي بالتفسير البطيء ولا يعبر حدود C، تكمل **فاحصات الذاكرة والخيوط والعتاد في بنية التحسين (`LLVM`: `ASan`, `TSan`, `MSan`, `LSan`, `HWASan`, `UBSan`)** الدائرة بفحص الكود المترجَم بسرعة شبه أصلية **عبر حدود واجهة الدوال الأجنبية (`FFI`)**؛ وفي الإنتاج يوفّر **`tracing`** تتبّعًا مهيكَلًا، وتكشف **ملفات تفريغ الذاكرة (`Core Dumps`)** حالة الذاكرة لحظة الانهيار.

> **حدود الملكية:** هذا الدرس (**7.5**) مرجع حلقات `ASan`/`TSan`/`Miri` عبر FFI، وتأسيس `tracing`، وتحليل `Core Dumps`. لدمج فاحصات الذاكرة والخيوط مع الاختبار العشوائي `cargo-fuzz`/`AFL++` راجع [9.4](../level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md)، ولتصدير `tracing` عبر بروتوكول القياس المفتوح (`OTLP`) راجع [11.5](../level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md).

**خريطة الدرس:** برنامج `tracing` كامل قابل للتشغيل ← حلقة `Miri` (الترادف في Rust النقي) ← حلقة `ASan` الكاملة (فيضان الكومة ← التقرير الحقيقي ← الإصلاح) ← حلقة `TSan` الكاملة (سباق البيانات ← التقرير الحقيقي ← الإصلاح) ← مثال عملي لفحص حدود FFI بلا فيضان وخطأ قريب (`RefCell`) ← إشارات الانهيار ← ملحق فاحصات الذاكرة والخيوط و`Core Dumps`.

## برنامجك الأول: تتبّع مهيكَل حقيقي بـ `tracing` و`tracing-subscriber`

في خدمات `async` تتداخل مئات المهام على الخيوط نفسها، فلا يربط السطر النصي المجرّد الحدث بمعرّف الطلب، وقد تُسرّب طباعة الوسائط أسرارًا حساسة في السجلات.

يعمل `Span` داخل `tracing` كملف حالة مرقّم يرافق الطلب عبر كل محطة مع طمس الخانات السرية (`skip`)، فيرى المشغّل سجل JSON منظّمًا قابلًا للفرز بلا تسريب؛ ومع ذلك يضيف التتبّع المهيكَل عبئًا طفيفًا لذا تُضبط مستوياته بـ `EnvFilter`.

```rust
// [خارجي: يتطلب tracing = "0.1" و tracing-subscriber بخصائص env-filter و json]
#[tracing::instrument(skip(secret_key, payload), fields(req_id = %id))]
fn handle_request(id: u64, payload: &[u8], secret_key: &[u8]) {
    tracing::info!(
        bytes = payload.len(),
        secret_len = secret_key.len(),
        "request verified"
    );
}

fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt().json().with_env_filter("info").init();
    handle_request(9042, &[0x10, 0x20, 0x30, 0x40], b"TOP-SECRET-KEY");
    std::process::ExitCode::SUCCESS
}
```

عند تشغيله يخرج سجل JSON مهيكَل حقيقي يربط الحدث بنطاق التتبّع (`Span`) دون تسريب بايت واحد من `secret_key` أو إغراق السجل بحمولة `payload`:

```text
{"timestamp":"...Z","level":"INFO","fields":{"message":"request verified","bytes":4,"secret_len":14},
 "target":"tracing_spans","span":{"id":9042,"req_id":"9042","name":"handle_request"}}
```

يربط `#[tracing::instrument(skip(secret_key, payload), fields(req_id = %id))]` كل حدث `tracing::info!` بمعرّف الطلب في مخرج JSON مع حجب `secret_key` و`payload` عن السجل.

لتشغيل المثال التطبيقي الكامل من مساحة عمل الحزم راجع [`tracing_spans.rs`](../examples/level-07-unsafe-miri/examples/tracing_spans.rs):
`cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example tracing_spans`

---

## 1. حلقة التحقق في Rust النقي: `Miri` وحدوده أمام C FFI

تعلّم أدوات التحليل الديناميكي لا يكتمل بقراءة أسمائها؛ بل برؤية **خطأٍ حقيقي**، ثم **قراءة تقرير الأداة الحقيقي**، ثم التحقّق من **الإصلاح بصفر أخطاء**.

في [7.2](02-aliasing-and-stacked-borrows.md) طبّقنا الحلقة الكاملة لـ **`cargo +nightly miri run`** (الكتابة المباشرة `target = 20;` بعد اشتقاق `raw_ptr: *mut i32` تطرد الوسم `<519>`، فيصدر Miri تقرير `attempting a write access using <519> at alloc212[0x0]` مع سطري الإنشاء والإبطال، ثم يختفي الخطأ بعد ترتيب الوصول).

تذكّر حدّ Miri الجوهري: **لا ينفّذ دوال C الخارجية**؛ وهنا ننتقل إلى فاحصات الذاكرة والخيوط في محرّك التحسين **LLVM** بدءًا بـ `ASan`.

---

## 2. فاحص العناوين `ASan` (`-Zsanitizer=address`): كشف فيضان الكومة وإصلاحه

عند الحساب المؤشّري اليدوي في `unsafe` أو عبر حدود C FFI، قد تكتب بايتًا واحدًا بعد نهاية تخصيص على الكومة؛ يمرّ الكود أحيانًا بلا انهيار فوري لكنه يفسد ذاكرة مجاورة ويفتح ثغرة استغلال.

يحيط فاحص العناوين والذاكرة (`AddressSanitizer` / `ASan`) كل تخصيص كومة بمناطق حمراء محظورة (`Redzones`) ويسجّل خريطة حالة في ذاكرة ظلّية (`Shadow Memory`)، فيوقف مجرد لمس بايت واحد داخل المنطقة الحمراء البرنامج فورًا بالتقرير الكامل؛ غير أن ASan يبطّئ التنفيذ بنحو `~2×` فيُستخدم في الاختبارات والاختبار العشوائي (`Fuzzing`) لا الإنتاج.

### 1) كود معطوب (يكتب بايتًا واحدًا بعد نهاية `Vec` بطول 4)

في المقتطف التالي نُخصّص `Vec` بطول 4 بايتات ثم نكتب عمدًا عند الإزاحة `4` خارج حدود التخصيص (`[0..4)`):

```rust
// [أداة: مثال heap-buffer-overflow للتحقق بـ ASan — لا يصحّ تشغيله]
let mut buf = vec![10u8, 20, 30, 40];
let ptr = buf.as_mut_ptr();
// SAFETY: (غير متحقق عمدًا — كتابة 1 بايت خارج حدود [0..4) لتجربة ASan)
unsafe {
    *ptr.add(4) = 0xFF; // ❌ فيضان كومة بمقدار بايت واحد
}
println!("{buf:?}");
```

**لماذا يُعدّ هذا فيضان كومة (`heap-buffer-overflow`)؟** يحجز المتجه `buf` أربعة بايتات صالحة فقط على الكومة (الفهارس `0..4`)، ويستخرج `ptr = buf.as_mut_ptr()` مؤشّرًا خامًا إلى أول بايت منها. داخل كتلة `unsafe` يتقدّم `ptr.add(4)` إلى أول بايت خارج التخصيص — مباشرةً داخل المنطقة الحمراء المسمّمة (`Redzone`) التي يضعها `ASan` حول كل تخصيص — فتقع الكتابة `*ptr.add(4) = 0xFF` في ذاكرة غير مملوكة.

قد يمرّر `println!("{buf:?}")` التنفيذ بلا انهيار فوري عند غياب الفاحص؛ نفّذه على `nightly` بالأمر القابل للتكرار لترى إيقاف `ASan` الفوري:

```bash
RUSTFLAGS="-Zsanitizer=address" cargo +nightly run --target x86_64-unknown-linux-gnu
```

### 2) تقرير ASan الحقيقي وكيف تقرأه؟

بمجرد تنفيذ الكتابة عند الإزاحة `4` يوقف ASan العملية فورًا ويطبع التقرير الحقيقي التالي:

```text
=================================================================
==6283==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x7b8088be0014
WRITE of size 1 at 0x7b8088be0014 thread T0
    #0 0x555653eb1f3c  (demo+0x109f3c)
0x7b8088be0014 is located 0 bytes after 4-byte region [0x7b8088be0010,0x7b8088be0014)
allocated by thread T0 here:
    #0 0x555653e834d4  (demo+0xdb4d4)
SUMMARY: AddressSanitizer: heap-buffer-overflow (demo+0x109f3c)
Shadow bytes around the buggy address:
=>0x7b8088be0000: fa fa[04]fa fa fa fa fa fa fa fa fa fa fa fa fa
  Partially addressable: 01 02 03 04 05 06 07 | Heap left redzone: fa
```

**كيف تقرأ تقرير ASan في 3 سطور؟**
- **نوع الخطأ والعملية (`heap-buffer-overflow` + `WRITE of size 1`):** كتابة بايت واحد في عنوان غير مملوك داخل الكومة بواسطة الخيط `T0`.
- **موقع الخطأ (`0 bytes after 4-byte region [0x...10, 0x...14)`):** يثبت بدقة وجود خطأ «تجاوز بمقدار واحد» (`off-by-one`) عند الإزاحة `4` مباشرةً بعد `Vec` بطول 4 بايتات.
- **خريطة الظل (`fa fa[04]fa`):** الرمز `[04]` يعني 4 بايتات صالحة فقط في هذا المقطع من 8 بايتات، محاطة بـ `fa` (المنطقة الحمراء المسمّمة على الكومة).

### 3) الإصلاح السليم (يجتاز ASan بصفر أخطاء)

استبدل التفكيك الخام بفحص حدود آمن عبر `get_mut` (أو فحص `offset + len <= cap` قبل استدعاء C):

```rust
let mut buf = vec![10u8, 20, 30, 40];
if let Some(slot) = buf.get_mut(3) {
    *slot = 0xFF;
}
println!("{buf:?}");
// [10, 20, 30, 255]
```

يتحقّق `buf.get_mut(3)` من وقوع الفهرس داخل `[0..4)` قبل الكتابة؛ فلا يلمس أي منطقة حمراء لـ `ASan` ويحدّث الخانة الأخيرة إلى `0xFF` بأمان. وبعد فحص حدود الذاكرة، ننتقل إلى فحص التزامن وسباقات البيانات بين الخيوط عبر `TSan`.

---

## 3. فاحص الخيوط `TSan` (`-Zsanitizer=thread`): كشف سباق البيانات وإصلاحه

إذا شاركتَ مؤشّرًا خامًا `*mut u64` بين خيطين عبر `unsafe impl Send` دون قفل أو ذرّية، يقع سباق بيانات (`Data Race` — سلوك غير معرّف `UB`) وتُفقَد تحديثات عشوائيًا دون أي خطأ ترجمة.

يعمل فاحص الخيوط (`ThreadSanitizer` — `TSan`) كمراقب حركة طيران يسجّل لكل موقع ذاكرة آخر خيط قرأه أو كتبه ورتبته الزمنية (`Happens-Before`)؛ وبمجرد وصول خيطين لنفس العنوان مع وجود كتابة بلا مزامنة، يرفع إنذار `data race` بمكدّسي الخيطين معًا، غير أنه يبطّئ البرنامج `5×–15×` ويتطلب `-Zbuild-std`.

### 1) كود معطوب (كتابة متنافسة بلا مزامنة عبر خيطين)

في المقتطف التالي نمرّر نفس المؤشّر الخام `*mut u64` إلى خيطين يجمعان فيه `10_000` مرة بلا أي قفل أو عملية ذرّية:

```rust
// [أداة: مثال data race للتحقق بـ TSan — لا يصحّ تشغيله]
#[derive(Clone, Copy)]
struct RawCounter(*mut u64);

// SAFETY: (غير متحقق عمدًا — سباق بيانات متعمّد لتجربة TSan)
unsafe impl Send for RawCounter {}

fn bump(counter: RawCounter) {
    for _ in 0..10_000 {
        // SAFETY: (غير متحقق عمدًا — كتابة متنافسة بلا مزامنة لتجربة TSan)
        unsafe { *counter.0 += 1; }
    }
}

let mut val = Box::new(0u64);
let counter = RawCounter(&raw mut *val);
let t1 = std::thread::spawn(move || bump(counter));
let t2 = std::thread::spawn(move || bump(counter));
t1.join().unwrap();
t2.join().unwrap();
println!("val={}", *val); // مثال فعلي فاسد: val=15951 بدل 20000!
```

يلتفّ `unsafe impl Send` على حماية المترجم ليمرّر `*mut u64` نفسه إلى خيطين متوازيين يقرآن ويكتبان بلا قفل أو ذرّية، فتُفقَد تحديثات عشوائيًا ويصيده `TSan` كسباق بيانات (`UB`).

نفّذه على `nightly` مع إعادة بناء `std` عبر `-Zbuild-std` (يتطلب مكوّن `rust-src`):

```bash
RUSTFLAGS="-Zsanitizer=thread" cargo +nightly run -Zbuild-std --target x86_64-unknown-linux-gnu
```

### 2) تقرير TSan الحقيقي وكيف تقرأه؟

عند التنفيذ يطبع البرنامج قيمة فاسدة (مثل `val=15951`) ويصدر TSan التقرير الحقيقي التالي:

```text
==================
WARNING: ThreadSanitizer: data race (pid=6391)
  Read of size 8 at 0x720400000000 by thread T2:
    #0 demo::bump src/main.rs:8 (demo+0x19d648)
    #1 demo::main::{closure#1} src/main.rs:12 (demo+0x19d690)
  Previous write of size 8 at 0x720400000000 by thread T1:
    #0 demo::bump src/main.rs:8 (demo+0x19d54c)
    #1 demo::main::{closure#0} src/main.rs:12 (demo+0x19d594)
  Location is heap block of size 8 at 0x720400000000 allocated by main thread:
    #0 malloc ??:? (demo+0x10e950)
    #9 demo::main src/main.rs:10 (demo+0x1a2190)
SUMMARY: ThreadSanitizer: data race src/main.rs:8 in demo::bump
==================
```

**كيف تقرأ تقرير TSan في 3 سطور؟**
- **الوصول المتعارض الأول (`Read of size 8 ... by thread T2`):** الخيط `T2` يقرأ 8 بايتات عند السطر `8` (`*p.0 += 1` داخل `bump` المستدعاة من السطر `12`) من نفس العنوان `0x720400000000`.
- **الوصول المتعارض السابق (`Previous write of size 8 ... by thread T1`):** الخيط `T1` كتب في نفس العنوان عند السطر `8` (`*p.0 += 1` داخل `bump` المستدعاة من السطر `12`) دون أي علاقة `Happens-Before` (لا قفل ولا ذرّية).
- **مصدر التخصيص (`Location is heap block of size 8 ... allocated by main thread`):** يربط العنوان المتنازَع عليه مباشرةً بـ `Box::new(0u64)` في السطر `10`.

### 3) الإصلاح السليم (يجتاز TSan بصفر تحذيرات ويطبع `val=20000`)

استبدل المؤشّر الخام بـ **`Arc<AtomicU64>`** و`fetch_add` الآمن، فيجتاز البرنامج TSan بصفر تحذيرات وبنتيجة حتمية `val=20000`:

```rust
use std::sync::{Arc, atomic::{AtomicU64, Ordering}};
let counter = Arc::new(AtomicU64::new(0));
let mut handles = Vec::new();
for _ in 0..2 {
    let shared = Arc::clone(&counter);
    handles.push(std::thread::spawn(move || {
        for _ in 0..10_000 {
            shared.fetch_add(1, Ordering::Relaxed);
        }
    }));
}
for handle in handles {
    handle.join().unwrap();
}
println!("val={}", counter.load(Ordering::Relaxed)); // val=20000
```

تحوّل `fetch_add(1, Ordering::Relaxed)` كل زيادة إلى عملية ذرّية غير قابلة للتقطيع فوق `Arc<AtomicU64>` دون أي `unsafe`، فيجتاز البرنامج `TSan` بصفر تحذيرات وبنتيجة حتمية `val=20000`.

---

## مثال عملي: فحص حدود FFI بلا فيضان (`checked_add?`) وخطأ قريب (`RefCell`)

عند تمرير إزاحة `offset` وطول `len` إلى دالة C، قد يلتفّ الجمع العادي `offset + len` في وضع `--release` ليبدو أصغر من السعة `cap` فيفتح ثغرة فيضان مخزن يصيدها `ASan`.

يشبه هذا الالتفاف عدّاد مسافات سيارة قديم يعود إلى الصفر بعد `999,999`: إضافة `1` إلى `usize::MAX` بالجمع العادي تلتفّ إلى `0 <= cap` وتخدع الفحص؛ أما `checked_add` فتُعيد `None` فورًا كجرس إنذار فيضان دون إطلاق `panic!`، لتترك لك معالجة `Option` بأمان عبر `?` و`then_some`.

```rust
fn check_range(cap: usize, offset: usize, len: usize) -> Option<usize> {
    let end = offset.checked_add(len)?;
    (end <= cap).then_some(end)
}

assert_eq!(check_range(4, 1, 2), Some(3));
assert_eq!(check_range(4, usize::MAX, 1), None);
println!("valid={:?}, overflow={:?}", check_range(4, 1, 2), check_range(4, usize::MAX, 1));
// valid=Some(3), overflow=None
```

يقطع `offset.checked_add(len)?` التفاف الجمع قبل مقارنة `end <= cap`، فيُرفض `(usize::MAX, 1)` فورًا بـ `None` دون `panic!` ودون السماح بفيضان مخزن.

### خطأ قريب (Near-Miss): مشاركة `RefCell` عبر الخيوط (`E0277`)

في Safe Rust لا تحتاج إلى `TSan` لاكتشاف سباق بيانات بسيط، لأن مشاركة `RefCell<u32>` (`!Sync`) عبر `Arc` بين خيطين تُرفض وقت الترجمة (`E0277`):

```rust
// ❌ مشاركة RefCell (ليس Sync) بين خيطين: Rust تمنع سباق البيانات وقت الترجمة
use std::cell::RefCell;
use std::sync::Arc;
use std::thread;

let shared = Arc::new(RefCell::new(0u32));
let clone = Arc::clone(&shared);
thread::spawn(move || { // خطأ ترجمة E0277: `RefCell<u32>` is not `Sync`
    *clone.borrow_mut() += 1;
});
```

**لماذا يفشل؟** يمنع المترجم سباقات البيانات في Safe Rust بسمتَي `Send`/`Sync`؛ لكن عند دخول `unsafe` أو C FFI تختفي هذه الحماية ويصبح **`TSan`** ضروريًا.

---

## 4. فرز إشارات الانهيار مثل خطأ التجزئة (`SIGSEGV` / `SIGBUS` / `SIGABRT`) وخط التشخيص الرباعي

عندما تنهار خدمة إنتاجية بسبب كود `unsafe` أو مكتبة C، تحدّد إشارة النظام نقطة البدء في التشخيص:

| الإشارة | السبب الجذري على مستوى النظام | نقطة البدء في التشخيص |
| --- | --- | --- |
| **`SIGSEGV`** | خطأ صفحة ذاكرة غير مخصّصة أو غير صالحة | شغّل **ASan** وافحص المكدّس بـ `coredumpctl debug` و`thread apply all bt` |
| **`SIGBUS`** | ملف `mmap` مقصوص على Linux، أو وصول غير محاذٍ | تحقّق من حجم ملف `mmap` وافحص المحاذاة بـ **Miri** وحقول `#[repr(packed)]` |
| **`SIGABRT`** | إجهاض متعمّد أو فساد في مخصّص الذاكرة | راجع `panic = "abort"` وحالة الكومة وقت الانهيار |

وتتكامل طبقات التحقق الأربع من الترجمة حتى الإنتاج كما يلي:

```text
[1. وقت الترجمة]  rustc + clippy (-D warnings)
        v
[2. Rust النقي]   cargo +nightly miri test (-Zmiri-tree-borrows -Zmiri-strict-provenance)
        v
[3. حدود C FFI]   LLVM Sanitizers: ASan / LSan / HWASan / TSan / MSan / UBSan
        v
[4. الإنتاج]      tracing (JSON Spans + skip للأسرار) + Core Dumps (split-debuginfo)
```

بدمج هذه الطبقات الأربع، يُكشَف الخطأ في أبكر مرحلة ممكنة وتُختصر ساعات التشخيص الإنتاجي إلى دقائق معدودة.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `tracing` بدل `log` في `async`؟** لأن `Span` ينتقل مع المهمة عبر `.instrument(span)` مهما تنقّلت بين الخيوط، بينما تفقد السجلات النصية البسيطة سياق الطلب.
- **حدود فاحصات الذاكرة والخيوط:** لا يمكن تفعيل `ASan` و`TSan` معًا في بناء واحد؛ خصّص لكل فاحص وظيفة تكامل مستمر (**CI**) مستقلة. ويمرَّر `--target` لعزل `RUSTFLAGS` عن `build.rs` والماكرو الإجرائية، بينما يتطلب `MSan` و`TSan` إعادة بناء `std` عبر `-Zbuild-std` وتثبيت `rust-src`.
- **حماية الأسرار في السجلات والتفريغات:** وجّه سجلات `tracing` بصيغة JSON إلى `stdout` مع `skip(...)` للأسرار، ولا ترفع ملفات `Core Dump` غير منقّحة إلى تخزين مشترك لأنها تكشف الذاكرة الخام والمفاتيح العابرة.

## خطأ شائع

> **الخطأ:** وضع `#[tracing::instrument]` فوق دالة تستقبل كلمة مرور أو مفتاح تشفير دون `skip(...)`، أو الاكتفاء بـ Miri على شيفرة تستدعي مكتبة C.
> **التصحيح:** استخدم دائمًا `#[tracing::instrument(skip(password, key))]`، وأضف `ASan` و`TSan` لفحص حدود C FFI والخيوط الحقيقية.

## توقّع النتيجة

ما الفرق عند فحص `offset = usize::MAX` و`len = 1` أمام سعة `cap = 4` بـ `wrapping_add` مقابل `checked_add`؟

```rust
let cap = 4usize;
let offset = usize::MAX;
let len = 1usize;
let wrapped_ok = offset.wrapping_add(len) <= cap;
let checked_ok = offset.checked_add(len).is_some_and(|end| end <= cap);
println!("wrapped_ok={wrapped_ok}, checked_ok={checked_ok}");
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`wrapped_ok=true, checked_ok=false`**! لأن `wrapping_add` (ومثله `+` في `--release`) يلتفّ إلى `0 <= 4` خداعًا، بينما ترفض `checked_add` الفيضان فورًا وتعيد `None`.

</details>

## تحدي

اكتب دالة آمنة `parse_tagged_frame<'a>(frame: &'a [u8]) -> Option<(u8, &'a [u8])>` تفكّك ترويسة إطار ثنائي مكوّنة من بايت وسم (`tag`) يليه طول الحمولة ببايتين بترتيب البايت الأكبر أولًا (`Big-Endian u16`)، ثم تقتطع الحمولة بأمان وتعيد `None` دون `panic!` عند قِصَر الترويسة أو نقص بايتات الحمولة، واختبرها مع إطار سليم وإطار مقطوع وترويسة ناقصة.

<details>
<summary>الحل المقترح</summary>

```rust
fn parse_tagged_frame<'a>(frame: &'a [u8]) -> Option<(u8, &'a [u8])> {
    let (&tag, after_tag) = frame.split_first()?;
    let (len_bytes, body) = after_tag.split_at_checked(2)?;
    let payload_len = usize::from(u16::from_be_bytes([len_bytes[0], len_bytes[1]]));
    let payload = body.get(..payload_len)?;
    Some((tag, payload))
}

let valid_frame = [0x07u8, 0x00, 0x02, 0xAA, 0xBB, 0xCC];
let truncated_frame = [0x07u8, 0x00, 0x05, 0xAA, 0xBB];
let short_header = [0x07u8, 0x00];
assert_eq!(
    parse_tagged_frame(&valid_frame),
    Some((0x07, &[0xAA, 0xBB][..]))
);
assert_eq!(parse_tagged_frame(&truncated_frame), None);
assert_eq!(parse_tagged_frame(&short_header), None);
println!(
    "valid={:?}, truncated={:?}",
    parse_tagged_frame(&valid_frame),
    parse_tagged_frame(&truncated_frame)
);
// valid=Some((7, [170, 187])), truncated=None
```

تعتمد `parse_tagged_frame` على `split_first` و`split_at_checked(2)` لفصل بايت الوسم وبايتي الطول دون فهرسة مباشرة قد تسبّب `panic!`، ثم تحوّل الطول بأمان عبر `u16::from_be_bytes` وتقتطع الحمولة بـ `body.get(..payload_len)`؛ فتُرفض الترويسة الناقصة أو الحمولة المقطوعة بإرجاع `None` فورًا.

</details>

> **مختبر بداية عملي (`Starter Lab`):** طبّق `checked_ffi_slice` و`AuditSpan::record_redacted` بصفر تبعيات في [`ex-07-unsafe-ffi/src/observability.rs`](../exercises/ex-07-unsafe-ffi/src/observability.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi` و`cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi`.

---

## ملحق: مصفوفة فاحصات الذاكرة والخيوط، أعلام `UBSan` الليلية، وسياسة `split-debuginfo` و`Core Dumps`

### 1. مصفوفة مقارنة أدوات التشخيص وفاحصات LLVM

| الأداة | ماذا تكتشف؟ | عبر C FFI؟ | التكلفة |
| --- | --- | --- | --- |
| **Miri** | كل سلوك غير معرّف (`UB`) في Rust (الترادف، Uninit، تسريب) | **لا** | بطيء (10×–100×) — لاختبارات الوحدة |
| **ASan** (`AddressSanitizer`) | Use-after-free، Buffer overflow، تسريب | **نعم** | ~2× — ممتاز لـ `unsafe` وFFI وFuzzing |
| **LSan** (`LeakSanitizer`) | تسريب الذاكرة دون تتبّع كل قراءة/كتابة | **نعم** | شبه صفري — يفحص عند خروج العملية |
| **HWASan** (`HWAddressSanitizer`) | الاستخدام بعد التحرير (`UAF`) وتجاوز الحدود (`Overflow`) بوسوم عتادية على معمارية `ARM64` في Linux | **نعم** | ~1.3×–1.5× وبذاكرة أقل من ASan |
| **TSan** (`ThreadSanitizer`) | سباقات البيانات في الخيوط والذرّيات وFFI | **نعم** | ~5×–15× — لاختبارات التزامن |
| **MSan** (`MemorySanitizer`) | قراءة ذاكرة غير مهيّأة | **نعم** | ~3× — يتطلب إعادة بناء `std` والتبعيات |
| **UBSan** (`UndefinedBehaviorSanitizer`) | UB لغة C (فيضان بإشارة، `NULL`/محاذاة، إزاحة) | **نعم** | ~1.2×–1.5× — مع `-fno-sanitize-recover=all` |
| **`tracing`** | مسار الطلبات عبر `async` بنطاقات التتبع (`Spans`) وJSON | — | شبه صفرية عند تعطيل المستوى |
| **Core Dumps** | صورة الذاكرة والمكدّسات لحظة الانهيار | **نعم** | فقط عند حدوث الانهيار |

### 2. أوامر فاحصات الذاكرة والخيوط وأعلام `UBSan` الليلية (`-Z ub-checks=on`)

لا يوفّر `rustc` الخيار `-Z sanitizer=undefined`؛ لذا نفعّل `UBSan` لجهة C عبر `CFLAGS` مع ربط `libubsan` وإقرانها بفحوص Rust التشغيلية (`-Z ub-checks=on` على `nightly`):

```bash
# 1) فاحصات LLVM للذاكرة والخيوط على nightly (يتطلب -Z build-std تثبيت rust-src أولًا):
RUSTFLAGS="-Z sanitizer=address"   cargo +nightly test --target x86_64-unknown-linux-gnu
RUSTFLAGS="-Z sanitizer=leak"      cargo +nightly test --target x86_64-unknown-linux-gnu
RUSTFLAGS="-Z sanitizer=hwaddress" cargo +nightly test --target aarch64-unknown-linux-gnu
RUSTFLAGS="-Z sanitizer=thread"    cargo +nightly test -Z build-std --target x86_64-unknown-linux-gnu
RUSTFLAGS="-Z sanitizer=memory"    cargo +nightly test -Z build-std --target x86_64-unknown-linux-gnu

# 2) UBSan عبر حدود C FFI + فحوص Rust التشغيلية (يتطلب libubsan):
CFLAGS="-fsanitize=undefined -fno-sanitize-recover=all" \
  RUSTFLAGS="-C debug-assertions=on -C overflow-checks=on -C link-arg=-fsanitize=undefined" \
  cargo test --target x86_64-unknown-linux-gnu

# 3) وعلى nightly نضيف -Z ub-checks=on لفحوص السلوك غير المعرّف في Rust:
CFLAGS="-fsanitize=undefined -fno-sanitize-recover=all" \
  RUSTFLAGS="-C debug-assertions=on -C overflow-checks=on -Z ub-checks=on \
  -C link-arg=-fsanitize=undefined" \
  cargo +nightly test --target x86_64-unknown-linux-gnu
```

يمرّر الخيار `--target` أعلام الفاحص إلى الهدف وحده دون إفساد `build.rs` أو الماكرو الإجرائية، بينما يعيد `-Z build-std` بناء المكتبة القياسية لتغطية `TSan` و`MSan`.

### 3. سياسة `split-debuginfo` و`Core Dumps` في الإنتاج

- **فصل رموز التنقيح:** تجنّب شحن `debuginfo=2` داخل ثنائي الإنتاج المنشور؛ افصل الرموز عبر **`split-debuginfo=packed`** أو **`objcopy --only-keep-debug`** واحفظ ملف الرموز في مخزن خاص لتحليل `Core Dump` لاحقًا.
- **توجيه المضيف وتعطيل التفريغ للخدمات الحساسة:** يتحكم معامل النواة **`kernel.core_pattern`** في توجيه التفريغات على مستوى المضيف في الحاويات و`systemd`. وللخدمات الحساسة للأسرار عطّل التفريغ بـ `ulimit -c 0` (أو `LimitCORE=0`) وبرمجيًا عبر **`prctl(PR_SET_DUMPABLE, 0)`** لمنع التفريغ وإلحاق `ptrace`:

```bash
# تفعيل Core Dump وفصل رموز التنقيح للتحليل اللاحق:
ulimit -c unlimited
RUSTFLAGS="-C debuginfo=2 -C split-debuginfo=packed" cargo build --release
# أو يدويًا:
# objcopy --only-keep-debug target/release/my_app my_app.debug && strip --strip-debug target/release/my_app
coredumpctl list
coredumpctl debug <PID>                        # داخل GDB: thread apply all bt
rust-gdb target/release/my_app core.12345 -ex "thread apply all bt" -batch
rust-lldb target/release/my_app -c core.12345  # داخل lldb: bt all

# تعطيل Core Dumps في الخدمات الحساسة للأسرار:
ulimit -c 0                                    # وبرمجيًا: prctl(PR_SET_DUMPABLE, 0)
```

بفصل رموز التنقيح خارج الثنائي المنشور (`split-debuginfo=packed`) تحافظ على صغر حجم الإصدار الإنتاجي دون فقدان القدرة على تحليل مكدّسات الخيوط عند الانهيار، بينما تمنع `ulimit -c 0` و`prctl` تسريب المفاتيح العابرة في الخدمات الحساسة.

---

- اجمع **Miri** (لـ Rust النقي) مع **ASan/LSan/HWASan/TSan/MSan/UBSan** (لحدود C FFI واختبارات التزامن والتسريب)، وتدرّب على قراءة تقاريرها الحقيقية قبل الإصلاح.
- استخدم **`tracing`** و`tracing-subscriber` بنطاقات تتبّع (`Spans`) وحقول JSON مهيكَلة بدل السجلات النصية، وتذكّر `skip(...)` للأسرار.
- افصل رموز التنقيح بـ **`split-debuginfo=packed`** لتحليل **Core Dumps** عبر `coredumpctl`/`rust-gdb`/`rust-lldb`، وعطّل التفريغ للخدمات الحساسة بـ `ulimit -c 0` و`prctl(PR_SET_DUMPABLE, 0)`.

**المصادر:** [The Rust Unstable Book (Sanitizers)](https://doc.rust-lang.org/beta/unstable-book/compiler-flags/sanitizer.html)، [توثيق `tracing`](https://docs.rs/tracing/) و[`tracing-subscriber`](https://docs.rs/tracing-subscriber/)، [Linux `core(5)` Manual](https://man7.org/linux/man-pages/man5/core.5.html) | **السابق:** [7.4 المخصصات المخصصة والتحقق بـ Miri](04-custom-allocators-and-miri.md) | **التالي:** [7.6 قواعد `unsafe` و FFI والمتانة في إصدار Rust 2024](06-rust-2024-edition-features.md) | **الدليل:** [دليل المستوى](./README.md)
