# 7.5 المعقّمات (`ASan`/`TSan`/`MSan`)، التتبع المهيكَل (`tracing`)، وتفريغ النواة (`Core Dumps`)

بينما يكتشف **Miri** أخطاء الذاكرة في كود Rust النقي بالتفسير البطيء ولا يعبر حدود C، تكمل **معقّمات LLVM (`ASan`, `TSan`, `MSan`, `LSan`, `HWASan`, `UBSan`)** الدائرة بفحص الكود المترجَم بسرعة شبه أصلية **وعبر حدود FFI مع C**؛ وفي الإنتاج يوفّر **`tracing`** تتبعًا مهيكَلًا مترابطًا للمهام المتزامنة، وتكشف **تفريغات النواة (`Core Dumps`)** حالة الذاكرة الدقيقة لحظة الانهيار.

> **حدود الملكية والترابط المنهجي:** هذا الدرس (**7.5**) هو المرجع الأساسي لتشغيل **معقّمات LLVM** (`ASan`/`TSan`/`MSan`) عبر حدود FFI، وتأسيس **`tracing`** (`Span`/`Event`)، وتحليل **تفريغات النواة (`Core Dumps`)**.

- **دمج المعقّمات مع الاختبار العشوائي (`cargo-fuzz`/`AFL++`):** راجع [9.4 الاختبار العشوائي وتحصين سلسلة التوريد](../level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md).
- **تصدير `tracing` عبر `OpenTelemetry`/`OTLP` وW3C Trace Context:** راجع [11.5 أمن سلسلة التوريد المتقدم والمراقبة الموزَّعة](../level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md).

**خريطة الدرس:** نبدأ بمقارنة أدوات التشخيص ومعقّمات LLVM (`ASan`/`TSan`/`MSan`/`UBSan`) وإشارات الانهيار (`SIGSEGV`/`SIGBUS`/`SIGABRT`)، ثم نبني تدريجيًا حارس حدود FFI وسياق التتبّع المهيكَل `Span`، ثم نطبّقها في المثال العملي وأوامر التشغيل الفعلية.

## مقارنة أدوات التشخيص والمعقّمات: متى تستخدم كل أداة؟

| الأداة | ماذا تكتشف؟ | هل تعمل عبر C FFI؟ | التكلفة |
| --- | --- | --- | --- |
| **Miri** | كل UB في Rust (Stacked Borrows، Uninit، تسريب) | **لا** (لا ينفّذ C) | بطيء (10×–100×) — لاختبارات الوحدة |
| **ASan** (`AddressSanitizer`) | Use-after-free، Buffer overflow (Heap/Stack)، تسريب الذاكرة | **نعم** | ~2× — ممتاز لـ `unsafe` و FFI و Fuzzing |
| **LSan** (`LeakSanitizer`) | تسريب الذاكرة (Memory Leaks) دون تتبع كل عملية قراءة/كتابة | **نعم** | شبه صفري أثناء التشغيل — يفحص عند خروج العملية |
| **HWASan** (`HWAddressSanitizer`) | Use-after-free و Buffer overflow بوسوم مؤشرات عتادية على ARM64 Linux | **نعم** | ~1.3×–1.5× وبذاكرة أقل بكثير من ASan — عملي على ARM64 |
| **TSan** (`ThreadSanitizer`) | سباقات البيانات (Data Races) في الخيوط والـ Atomics و FFI | **نعم** | ~5×–15× — اختبارات التزامن الحقيقية |
| **MSan** (`MemorySanitizer`) | قراءة ذاكرة غير مهيأة (Uninitialized Reads) | **نعم** (بشرط إعادة بناء التبعيات بـ MSan) | ~3× — كود `MaybeUninit` و FFI |
| **UBSan** (`UndefinedBehaviorSanitizer`) | UB لغة C وحدود LLVM (فيضان الصحيح ذي الإشارة، فك إشارة `NULL`/غير محاذى، إزاحة خارج النطاق، قيم `bool`/`enum` غير صالحة) | **نعم** (الأقوى عند ترجمة C بـ `-fsanitize=undefined -fno-sanitize-recover=all`) | ~1.2×–1.5× — ممتاز لحدود C FFI و Fuzzing |
| **`tracing`** | مسار الطلبات عبر `async`/الخيوط بـ Spans وحقول JSON مهيكلة | — | شبه صفرية عند تعطيل المستوى |
| **Core Dumps** | صورة كاملة للذاكرة والمكدسات لحظة `SIGSEGV`/`SIGBUS`/`SIGABRT` (عبر `coredumpctl`/GDB/LLDB) | **نعم** | فقط عند حدوث الانهيار |

### فرز إشارات الانهيار الأساسية (`SIGSEGV` / `SIGBUS` / `SIGABRT`)

| الإشارة | السبب الجذري على مستوى النظام | نقطة البدء في التشخيص |
| --- | --- | --- |
| **`SIGSEGV`** | خطأ صفحة ذاكرة غير مخصّصة أو غير صالحة (Invalid/Unmapped Page Fault) | شغّل **ASan** وافحص المكدس عبر `coredumpctl debug` أو `rust-gdb` بالأمر `thread apply all bt` |
| **`SIGBUS`** | الوصول لملف `mmap` مقصوص/مبتور (Truncated `mmap` File) على Linux، أو وصول غير محاذٍ أو خطأ ناقل عتادي (Unaligned Access / Bus Fault) | تحقّق من تقلّص حجم الملف المُسقَط بـ `mmap`، وافحص المحاذاة بـ **Miri** وراجع حقول `#[repr(packed)]` |
| **`SIGABRT`** | إجهاض متعمّد أو فساد في مخصّص الذاكرة (Allocator Corruption) | تحقّق من إعداد `panic = "abort"` وحالة الـ Heap وقت الانهيار |

### خط أنابيب التحقق والتشخيص متعدد الطبقات (Rust + C FFI)

لا تكفي أداة واحدة لكشف كل عيوب الذاكرة عبر Rust و C؛ يوضح المخطط التالي كيف تتكامل الطبقات الأربع من الترجمة حتى الإنتاج:

```text
[1. وقت الترجمة]  rustc + clippy (-D warnings)
        │  يكشف خرق Send/Sync و lifetimes و Rust 2024 unsafe lints
        v
[2. Rust النقي]   cargo +nightly miri test (-Zmiri-tree-borrows -Zmiri-strict-provenance)
        │  يكشف UB الترادف، uninit، المحاذاة الرمزية، والتسريب (بلا كود C)
        v
[3. حدود C FFI]   LLVM Sanitizers: ASan / LSan / HWASan / TSan / MSan / UBSan
        │  يفحص الذاكرة والخيوط و UB جهة C بسرعة شبه أصلية عبر FFI
        v
[4. الإنتاج]      tracing (JSON Spans + skip للأسرار) + Core Dumps (split-debuginfo)
```

عند ظهور انهيار في الإنتاج (`SIGSEGV`/`SIGBUS`/`SIGABRT`)، يحدّد `tracing` سياق الطلب ثم يعيدك `Core Dump` والمعقّمات إلى السبب الجذري بسرعة.

## البناء المتدرّج: حارس حدود FFI وسياق التتبّع المهيكَل

قبل الجمع بين الفحص الأمني والتتبع المهيكَل، نبني كل لبنة وحدها بأصغر مثال ممكن.

### الخطوة 1: فحص حدود المخزن بلا فيضان (`checked_add?` و `then_some`)

عند تمرير إزاحة `offset` وطول `len` إلى دالة C، قد يلتف الجمع العادي `offset + len` في وضع `release` ليبدو أصغر من السعة `cap`. تُرجع **`checked_add`** القيمة `None` عند الفيضان بدل الالتفاف، ثم يُعيد **`(end <= cap).then_some(end)`** النهاية الصالحة داخل `Option<usize>` بلا `panic!`:

```rust
fn check_range(cap: usize, offset: usize, len: usize) -> Option<usize> {
    let end = offset.checked_add(len)?;
    (end <= cap).then_some(end)
}

assert_eq!(check_range(4, 1, 2), Some(3));
assert_eq!(check_range(4, usize::MAX, 1), None);
```

بهذين السطرين نُغلق ثغرة القراءة خارج الحدود التي يلتقطها `ASan` قبل أن تصل إلى كود C أصلًا.

### الخطوة 2: ربط الحدث بسياق طلب (`Span<'a>` و `impl fmt::Display`)

في التتبّع المهيكَل نربط كل حدث بسياق العملية (`req_id`). يسمح المعامل **`fields: impl fmt::Display`** بتمرير أي نوع قابل للطباعة (`&str` أو `String`) بإرسال ثابت بلا تخصيص `Box<dyn Display>`؛ وفي حزمة `tracing` الفعلية يولّد الماكرو **`#[tracing::instrument(skip(secret_key), fields(req_id = %id))]`** هذا السياق تلقائيًا حيث تحجب `skip(...)` الأسرار، وتستخدم البادئة **`%`** سمة `Display` (بينما **`?`** تستخدم `Debug`):

```rust
use std::fmt;

fn log_field(label: &str, value: impl fmt::Display) {
    println!("{label}={value}");
}

log_field("range", "1..3");
// range=1..3
log_field("req_id", 9042u64);
// req_id=9042
```

الآن ندمج حارس الحدود مع سياق `Span<'a>` وأوامر تشغيل المعقّمات و`Core Dumps` في المثال العملي الكامل.

## مثال عملي: سياق تتبع مهيكَل (`Span`) + حارس حدود آمن لبيانات FFI

يربط هذا المثال بين التتبع المهيكَل (`Span`) وحارس حدود آمن يتحقق من صحة المؤشر وطول المخزن قبل تحويله إلى شريحة Rust صالحة:

```rust
use std::fmt;

// نمذجة فكرة Span في `tracing`: ربط كل حدث بسياق العملية (request_id) بدل نصوص مبعثرة
struct Span<'a> {
    name: &'a str,
    req_id: u64,
}

impl<'a> Span<'a> {
    fn new(name: &'a str, req_id: u64) -> Self { Self { name, req_id } }
    fn event(&self, level: &str, msg: &str, fields: impl fmt::Display) {
        println!("[{level}] span={} req_id={} msg=\"{msg}\" {fields}", self.name, self.req_id);
        // [INFO] span=ffi_decode req_id=9042 msg="extent verified" range=1..3
    }
}

// دالة تحقق حدود قبل تمرير نطاق إزاحة وطول إلى مكتبة C عبر FFI (تمنع Buffer Over-read الذي يصيده ASan)
fn checked_ffi_extent(cap: usize, offset: usize, len: usize) -> Option<usize> {
    let end = offset.checked_add(len)?;
    (end <= cap).then_some(end)
}

let span = Span::new("ffi_decode", 9042);
let packet = [0x10u8, 0x20, 0x30, 0x40];
match checked_ffi_extent(packet.len(), 1, 2) {
    Some(end) => span.event("INFO", "extent verified", format!("range=1..{end}")),
    // [INFO] span=ffi_decode req_id=9042 msg="extent verified" range=1..3
    None => span.event("ERROR", "out of bounds rejected", "offset=1 len=2"),
}
```

### تشغيل معقّمات LLVM و `tracing` و `Core Dumps` عمليًا

تجمع الأوامر التالية سير العمل العملي لتشغيل معقّمات الذاكرة والخيوط (على `nightly` مع `--target`)، وتفعيل `UBSan` عبر حدود C FFI، ثم ضبط تفريغات الذاكرة (`Core Dumps`) وفصل رموز التنقيح أو تعطيلها في الخدمات الحساسة:

```bash
# 1) معقّمات LLVM (على nightly — تكشف أخطاء unsafe و C FFI بسرعة قريبة من الأصلية):
# يتطلب -Z build-std تثبيت rust-src أولًا: rustup +nightly component add rust-src
RUSTFLAGS="-Z sanitizer=address"   cargo +nightly test --target x86_64-unknown-linux-gnu # ASan
RUSTFLAGS="-Z sanitizer=leak"      cargo +nightly test --target x86_64-unknown-linux-gnu # LSan (كشف تسريب الذاكرة فقط)
RUSTFLAGS="-Z sanitizer=hwaddress" cargo +nightly test --target aarch64-unknown-linux-gnu # HWASan (ARM64 Linux)
RUSTFLAGS="-Z sanitizer=thread"    cargo +nightly test -Z build-std --target x86_64-unknown-linux-gnu # TSan
RUSTFLAGS="-Z sanitizer=memory"    cargo +nightly test -Z build-std --target x86_64-unknown-linux-gnu # MSan
# UBSan (كشف السلوك غير المعرّف على مستوى LLVM/C عبر حدود FFI):
# - لا يوفّر rustc الخيار `-Z sanitizer=undefined`؛ لتفعيل UBSan عبر حدود FFI ترجم جهة C بـ
#   `CFLAGS="-fsanitize=undefined -fno-sanitize-recover=all"` لإيقاف التنفيذ فورًا عند فيضان
#   الصحيح ذي الإشارة أو فك إشارة null/غير محاذى أو إزاحة خاطئة، واقرنها بفحوص Rust التشغيلية
#   مع ربط مكتبة وقت تشغيل UBSan (`libubsan` عبر مترجم C مثبّت يدعم UBSan):
CFLAGS="-fsanitize=undefined -fno-sanitize-recover=all" \
  RUSTFLAGS="-C debug-assertions=on -C overflow-checks=on -C link-arg=-fsanitize=undefined" \
  cargo test --target x86_64-unknown-linux-gnu # UBSan لجهة C + فحوص Rust (يتطلب libubsan)
# وعلى nightly يمكن إضافة `-Z ub-checks=on` لفحوص السلوك غير المعرّف التشغيلية في Rust:
CFLAGS="-fsanitize=undefined -fno-sanitize-recover=all" \
  RUSTFLAGS="-C debug-assertions=on -C overflow-checks=on -Z ub-checks=on -C link-arg=-fsanitize=undefined" \
  cargo +nightly test --target x86_64-unknown-linux-gnu # UBSan (C FFI) + Rust ub-checks

# 2) تفعيل Core Dump ثم تحليله بعد الانهيار (Post-Mortem Debugging على Linux):
ulimit -c unlimited
# للإنتاج: تجنّب شحن debuginfo=2 داخل الثنائي المنشور عبر فصله بـ split-debuginfo = "packed"
# أو فصل الرموز بـ objcopy --only-keep-debug والاحتفاظ بملف الرموز لتحليل Core Dump لاحقًا:
RUSTFLAGS="-C debuginfo=2 -C split-debuginfo=packed" cargo build --release
# أو يدويًا على Linux: objcopy --only-keep-debug target/release/my_app my_app.debug && strip --strip-debug target/release/my_app
coredumpctl list                               # سرد تفريغات systemd-coredump (يتحكم بها kernel.core_pattern على المضيف)
coredumpctl debug <PID>                        # فتح التفريغ مباشرة؛ وفي GDB نفّذ: thread apply all bt
rust-gdb target/release/my_app core.12345 -ex "thread apply all bt" -batch
rust-lldb target/release/my_app -c core.12345  # داخل lldb: نفّذ `bt all` لعرض كل الخيوط!

# 3) تعطيل Core Dumps في الإنتاج للخدمات الحساسة للأسرار:
ulimit -c 0                                    # على مستوى القشرة/الخدمة، وبرمجيًا: prctl(PR_SET_DUMPABLE, 0)
```

أما على مستوى التتبّع الهيكلي في الشيفرة، فيُظهر المقطع التالي كيف يحجب `#[tracing::instrument(skip(secret_key))]` الأسرار تلقائيًا من السجلات:

```rust
// [خارجي: يتطلب tracing = "0.1" و tracing-subscriber = { version = "0.3", features = ["env-filter", "json"] }]
#[tracing::instrument(skip(secret_key), fields(req_id = %id))]
async fn handle_request(id: u64, secret_key: &[u8]) {
    tracing::info!(bytes = secret_key.len(), "processing authenticated request");
}
// في main: tracing_subscriber::fmt().json().with_env_filter("info,my_crate=debug").init();
```

> **تطبيق عملي قابل للتشغيل:** نفّذ مثال `tracing` الكامل بصيغة JSON مع حجب `secret_key` مباشرة من [`tracing_spans.rs`](../examples/level-07-unsafe-miri/examples/tracing_spans.rs):
> `cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example tracing_spans`

### خطأ قريب (Near-Miss)

في Safe Rust لا تحتاج إلى `TSan` لاكتشاف سباق بيانات بسيط، لأن محاولة مشاركة نوع غير `Sync` مثل `RefCell<u32>` عبر `Arc` بين خيطين تُرفض فورًا وقت الترجمة (`E0277`):

```rust
use std::cell::RefCell;
use std::sync::Arc;
use std::thread;

// ❌ مشاركة RefCell (ليس Sync) بين خيطين: Rust تمنع سباق البيانات وقت الترجمة قبل الحاجة لـ TSan
let shared = Arc::new(RefCell::new(0u32));
let clone = Arc::clone(&shared);
thread::spawn(move || { // خطأ ترجمة E0277: `RefCell<u32>` cannot be shared between threads safely
    *clone.borrow_mut() += 1;
});
```

**لماذا يفشل؟** في Safe Rust يمنع المترجم سباقات البيانات بسمتَي `Send`/`Sync`؛ لكن بمجرد دخول **`unsafe`** أو مكتبات **C عبر FFI** تختفي هذه الحماية — وهنا يصبح **TSan** ضروريًا لاكتشاف سباقات البيانات الحقيقية وقت التشغيل.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا نستخدم `log` البسيط في أنظمة Tokio غير المتزامنة؟** لأن 1000 مهمة تتداخل على نفس الخيوط؛ السطر النصي المجرد لا يخبرك أي طلب (`req_id`) طبع الخطأ. **`tracing`** يربط الـ `Span` بالمهمة (`.instrument(span)`) فينتقل معها كلما تحولت بين الخيوط!
- **حدود المعقّمات:**
  - لا يمكنك تفعيل `ASan` و `TSan` معًا في نفس البناء؛ شغّل لكل واحد منهما وظيفة CI منفصلة. تمرير `--target` يعزل `RUSTFLAGS` عن سكربتات البناء (`build.rs`) والماكرو الإجرائية (`proc-macros`)، بينما تتطلب إعادة بناء المكتبة القياسية (`std`) مع `MSan` و `TSan` تمرير `-Z build-std` مع تثبيت `rust-src`.
  - أما **`UBSan`** فيُكمّل فحوص `debug_assertions` و Miri ولا يغني عنها؛ قيمته العظمى تظهر عند ترجمة جهة C بـ `-fsanitize=undefined -fno-sanitize-recover=all` حتى يفشل الاختبار فورًا عند أول UB في كود C بدل الاستمرار بصمت.
- **أمان `Core Dumps` وفصل رموز التنقيح (`split-debuginfo` و `kernel.core_pattern`):**
  - **منع التسريب وتعطيل التفريغ:** لا ترفع ملفات Core Dump غير منقّحة إلى تخزين سحابي مشترك أبدًا؛ فهي تحتوي صورة خامًا لذاكرة العملية وتكشف المفاتيح والأسرار العابرة. للخدمات الحساسة، عطّل التفريغ بـ `ulimit -c 0` (أو `LimitCORE=0` في systemd) وداخل العملية عبر `prctl(PR_SET_DUMPABLE, 0)` لمنع التفريغ وإلحاق `ptrace` غير المخوّل.
  - **فصل الرموز وتوجيه المضيف:** عند الاحتياج للتحليل اللاحق دون تضخيم ثنائي الإنتاج بـ `debuginfo=2`، افصل الرموز عبر **`split-debuginfo`** (في Cargo/rustc) أو **`objcopy --only-keep-debug`** واحفظ ملف الرموز في مخزن خاص. وتذكّر أن معامل النواة **`kernel.core_pattern`** هو الذي يوجّه تفريغات النواة على **مستوى المضيف (Host)** في بيئات `systemd` والحاويات، فلا يكفي تعديل إعدادات الحاوية وحدها دون مراعاته.
- **مراقبة الحاويات والسحابة:** وجّه سجلات `tracing` بصيغة JSON إلى `stdout` ليلتقطها مجمّع السجلات تلقائيًا، واحجب الحقول الحساسة دائمًا بـ `skip(...)`.

## خطأ شائع

> **الخطأ:** وضع `#[tracing::instrument]` فوق دالة تستقبل كلمة مرور أو مفتاح تشفير دون `skip(...)`.
> **التصحيح:** الماكرو يطبع **جميع معاملات الدالة تلقائيًا** في السجلات! استخدم دائمًا `#[tracing::instrument(skip(password, key))]` أو `skip_all` مع تحديد الحقول الآمنة صراحةً.

## توقّع النتيجة

ماذا يحدث عند فحص `offset = usize::MAX` و `len = 1` أمام سعة `cap = 4` باستخدام `wrapping_add` مقابل `checked_add`؟

```rust
let (cap, offset, len) = (4usize, usize::MAX, 1usize);
let wrapped_ok = offset.wrapping_add(len) <= cap;
let checked_ok = offset.checked_add(len).is_some_and(|end| end <= cap);
println!("wrapped_ok={wrapped_ok}, checked_ok={checked_ok}");
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`wrapped_ok=true, checked_ok=false`**!
في وضع `release` يلتف الجمع العادي `offset + len` (تمامًا مثل `wrapping_add`) من `usize::MAX + 1` إلى `0`، فيجتاز شرط `<= 4` خداعًا ويسمح بتجاوز المخزن عبر FFI؛ بينما ترفض `checked_add` الفيضان فورًا وتعيد `None`.

</details>

## تحدي

اكتب هيكلًا `AuditSpan<'a> { op: &'a str, id: u64 }` مع دالة `record(&self, ok: bool, detail: &str) -> String` تُعيد سجلًا بصيغة JSON مهيكَلة (`{"op":"...","id":...,"ok":...,"detail":"..."}`)، واختبرها لعملية ناجحة وأخرى فاشلة.

<details>
<summary>الحل المقترح</summary>

```rust
struct AuditSpan<'a> {
    op: &'a str,
    id: u64,
}

impl<'a> AuditSpan<'a> {
    fn record(&self, ok: bool, detail: &str) -> String {
        // تنبيه أمني: بناء JSON عبر `format!` هنا للتبسيط التعليمي بصفر تبعيات فقط،
        // وهو عرضة لحقن JSON / السجلات (JSON / Log Injection) إذا حوى `detail` المحارف `"` أو `\` أو `\n`؛
        // في الإنتاج استخدم `serde_json` أو `tracing-subscriber` لتهريب المحارف بأمان.
        format!("{{\"op\":\"{}\",\"id\":{},\"ok\":{},\"detail\":\"{}\"}}", self.op, self.id, ok, detail)
    }
}

let span = AuditSpan { op: "verify_sig", id: 77 };
let ok_log = span.record(true, "valid");
let err_log = span.record(false, "bad_mac");
assert!(ok_log.contains("\"ok\":true"));
assert!(err_log.contains("\"ok\":false"));
println!("{ok_log}\n{err_log}");
// {"op":"verify_sig","id":77,"ok":true,"detail":"valid"}
// {"op":"verify_sig","id":77,"ok":false,"detail":"bad_mac"}
```

</details>

> **مختبر بداية عملي (`Starter Lab`):** طبّق `checked_ffi_slice` (حماية الفيضان بـ `checked_add`) و `AuditSpan::record_redacted` (تسجيل JSON مهيكَل يحجب الأسرار) من اختبارات فاشلة بصفر تبعيات في [`ex-07-unsafe-ffi/src/observability.rs`](../exercises/ex-07-unsafe-ffi/src/observability.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi` و `cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi`.

---

- اجمع **Miri** (لـ Rust النقي) مع **ASan/LSan/HWASan/TSan/MSan/UBSan** (لـ `unsafe` و C FFI واختبارات التزامن والتسريب و UB جهة C عبر `-fsanitize=undefined -fno-sanitize-recover=all` على x86_64 و ARM64 Linux).
- استخدم **`tracing`** بـ Spans وحقول مهيكلة بدل السجلات النصية العشوائية، وتذكّر `skip(...)` للأسرار.
- أبقِ رموز التنقيح (`debuginfo = 2` أو ملفات الرموز المنفصلة) جاهزة لتحليل **Core Dumps** عبر `coredumpctl`/`rust-gdb` (`thread apply all bt`)/`rust-lldb`، وعطّل التفريغ في خدمات الإنتاج الحساسة عبر `ulimit -c 0` و `prctl(PR_SET_DUMPABLE, 0)`.

**المصادر:** [The Rust Unstable Book (Sanitizers)](https://doc.rust-lang.org/beta/unstable-book/compiler-flags/sanitizer.html)، [توثيق `tracing`](https://docs.rs/tracing/) و [`tracing-subscriber`](https://docs.rs/tracing-subscriber/)، [Linux `core(5)` Manual](https://man7.org/linux/man-pages/man5/core.5.html) | **السابق:** [7.4 المخصصات المخصصة والتحقق بـ Miri](04-custom-allocators-and-miri.md) | **التالي:** [7.6 قواعد `unsafe` و FFI والمتانة في إصدار Rust 2024](06-rust-2024-edition-features.md) | **الدليل:** [دليل المستوى](./README.md)
