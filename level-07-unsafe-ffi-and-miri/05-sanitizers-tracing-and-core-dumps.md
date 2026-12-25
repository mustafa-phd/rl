# 7.5 المعقّمات (`ASan`/`TSan`/`MSan`)، التتبع المهيكَل (`tracing`)، وتفريغ النواة (`Core Dumps`)

بينما يفحص **Miri** كود Rust النقي بالتفسير البطيء ولا يعبر حدود C، تكمل **معقّمات LLVM (`ASan`, `TSan`, `MSan`, `LSan`, `HWASan`, `UBSan`)** الدائرة بفحص الكود المترجَم بسرعة شبه أصلية **عبر حدود واجهة الدوال الأجنبية (`FFI`)**؛ وفي الإنتاج يوفّر **`tracing`** تتبّعًا مهيكَلًا للمهام المتزامنة، وتكشف **تفريغات النواة (`Core Dumps`)** حالة الذاكرة لحظة الانهيار.

> **حدود الملكية والترابط المنهجي:** هذا الدرس (**7.5**) هو المرجع الأساسي لمعقّمات LLVM عبر FFI، وتأسيس `tracing` (`Span`/`Event`)، وتحليل تفريغات النواة. لدمج المعقّمات مع `cargo-fuzz`/`AFL++` راجع [9.4](../level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md)، ولتصدير `tracing` عبر `OpenTelemetry`/`OTLP` راجع [11.5](../level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md).

**خريطة الدرس:** برنامج عملي قصير يجمع حارس حدود FFI مع سجل `Span` مهيكَل ← منع التفاف الحدود بـ `checked_add?` ← سياق التتبّع المهيكَل `tracing` وحجب الأسرار ← إشارات الانهيار وخط التشخيص الرباعي ← خطأ قريب (`RefCell` عبر الخيوط) ← ملحق التحصين (مصفوفة المعقّمات وأعلام `UBSan` الليلية وسياسة `split-debuginfo` و`Core Dumps`).

## برنامجك الأول: حارس حدود FFI مع سجل `Span` مهيكَل

قبل أي جداول مقارنة أو مخططات، لنشغّل برنامجًا قصيرًا يتحقق من نطاق حزمة `[0x10, 0x20, 0x30, 0x40]` عند الإزاحة `1` والطول `2` دون فيضان، ثم يطبع سجلًا مهيكَلًا مربوطًا بمعرّف الطلب `9042`:

```rust
fn checked_ffi_extent(cap: usize, offset: usize, len: usize) -> Option<usize> {
    offset.checked_add(len).filter(|&end| end <= cap)
}
struct Span<'a> { name: &'a str, req_id: u64 }
impl<'a> Span<'a> {
    fn info(&self, msg: &str, range: std::ops::Range<usize>) {
        println!("[INFO] span={} req_id={} msg=\"{msg}\" range={range:?}", self.name, self.req_id);
        // [INFO] span=ffi_decode req_id=9042 msg="extent verified" range=1..3
    }
}
let packet = [0x10u8, 0x20, 0x30, 0x40];
if let Some(end) = checked_ffi_extent(packet.len(), 1, 2) {
    Span { name: "ffi_decode", req_id: 9042 }.info("extent verified", 1..end);
}
```

بهذه الأسطر القليلة أغلقنا ثغرة القراءة خارج الحدود التي يصيدها `ASan` وربطنا السجل بسياق الطلب بدل نص مبعثر. الآن نفصّل كل آلية وحدها.

---

## 1. فحص حدود FFI بلا فيضان (`checked_add?` و`then_some`)

**المشكلة:** عند تمرير إزاحة `offset` وطول `len` إلى دالة C، قد يلتفّ الجمع العادي `offset + len` في وضع `--release` ليبدو أصغر من السعة `cap` فيفتح ثغرة قراءة خارج الحدود.

**التشبيه:** فكّر في عدّاد مسافات سيارة قديم يعود إلى الصفر بعد `999,999`: إذا أضفتَ `1` إلى `usize::MAX` بالجمع العادي، يلتفّ إلى `0 <= cap` ويخدع الفحص؛ أما **`checked_add`** فتُعيد `None` فورًا كـ **جرس إنذار فيضان**، ويتوقف التشبيه هنا لأن `checked_add` لا يُطلق `panic!` بل يترك لك معالجة `Option` بأمان عبر `?` و`then_some`.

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

**شرح خطوةً بخطوة:**
1. يحسب `offset.checked_add(len)?` نهاية النطاق ويعيد `None` فورًا إذا وقع فيضان عددي.
2. يتحقق `(end <= cap).then_some(end)` أن النهاية لا تتجاوز سعة الحزمة `cap`.
3. ينجح النطاق `1..3` داخل سعة `4` ويُرفض `(usize::MAX, 1)` فورًا بلا `panic!`.

---

## 2. التتبّع المهيكَل (`tracing`: `Span` و`Event` وحجب الأسرار)

**المشكلة:** في خدمات `async` تتداخل مئات المهام على نفس الخيوط؛ السطر النصي المجرد لا يخبرك أي طلب (`req_id`) أنتج الخطأ، وقد يُسرّب طباعة الوسائط أسرارًا حساسة.

**التشبيه:** **`Span`** يشبه **ملف قضية برقم تسلسلي (`req_id`)** ينتقل مع الطلب عبر كل مكتب (خيط)، وكل **`Event`** هو مذكرة مؤرخة داخل ذلك الملف؛ بينما **`skip(secret_key)`** تشبه **شريط طمس أسود** يمنع طباعة المفتاح السري، ويتوقف التشبيه لأن `tracing` يصفّر تكلفة الأحداث المعطّلة عند الفلترة.

يولّد الماكرو **`#[tracing::instrument(skip(secret_key), fields(req_id = %id))]`** هذا السياق تلقائيًا، حيث تستخدم **`%`** سمة `Display` وتستخدم **`?`** سمة `Debug`:

```rust
// [خارجي: يتطلب tracing = "0.1" و tracing-subscriber بخصائص env-filter و json]
#[tracing::instrument(skip(secret_key), fields(req_id = %id))]
async fn handle_request(id: u64, secret_key: &[u8]) {
    tracing::info!(bytes = secret_key.len(), "processing authenticated request");
}
// في main:
// tracing_subscriber::fmt().json().with_env_filter("info,my_crate=debug").init();
```

**شرح خطوةً بخطوة:**
1. ينشئ `#[tracing::instrument(...)]` مدى زمنيًا (`Span`) لكل استدعاء ويربطه بحقل `req_id` عبر `Display` (`%id`).
2. تستبعد `skip(secret_key)` بايتات المفتاح السري من التسجيل التلقائي وتكتفي بطولها `bytes = secret_key.len()`.
3. يخرج `tracing_subscriber::fmt().json()` السجلات بصيغة JSON مهيكَلة جاهزة للبحث والفرز.

> **تطبيق عملي قابل للتشغيل:** نفّذ مثال `tracing` الكامل بصيغة JSON مع حجب `secret_key` مباشرة من [`tracing_spans.rs`](../examples/level-07-unsafe-miri/examples/tracing_spans.rs):
> `cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example tracing_spans`

---

## مثال عملي: تتبّع مسارَي القبول والرفض لحارس حدود FFI

**المشكلة:** كيف نسجّل حقولًا مهيكَلة مختلفة لحدث القبول (`range=...`) وحدث الرفض (`offset=... len=...`) عبر دالة `Span::event` واحدة بلا تخصيص غير ضروري؟

**التشبيه:** المعامل المعمّم **`impl fmt::Display`** يعمل كـ **منفذ طباعة موحّد**: يقبل نصًا ثابتًا `&str` في مسار الرفض أو نصًا منسّقًا `String` في مسار القبول دون إجبار المسار السريع على تخصيص ذاكرة؛ ويتوقف التشبيه عند الإنتاج الحقيقي حيث نستخدم `tracing-subscriber` لمنع حقن JSON.

```rust
use std::fmt;

struct Span<'a> { name: &'a str, req_id: u64 }
impl<'a> Span<'a> {
    fn event(&self, lvl: &str, msg: &str, fields: impl fmt::Display) {
        println!("[{lvl}] span={} req_id={} msg=\"{msg}\" {fields}", self.name, self.req_id);
        // [ERROR] span=ffi_decode req_id=9043 msg="out of bounds rejected" offset=3 len=4
    }
}
let span = Span { name: "ffi_decode", req_id: 9043 };
let packet = [0x10u8, 0x20, 0x30, 0x40];
match 3usize.checked_add(4).filter(|&end| end <= packet.len()) {
    Some(end) => span.event("INFO", "extent verified", format!("range=3..{end}")),
    None => span.event("ERROR", "out of bounds rejected", "offset=3 len=4"),
}
```

**شرح خطوةً بخطوة:**
1. تقبل `Span::event` أي قيمة تطبّق `fmt::Display` في `fields`، فتطبعها مرتبطةً باسم `span` ومعرّف `req_id`.
2. يفحص `3usize.checked_add(4).filter(|&end| end <= packet.len())` حدود الحزمة بطول `4` فيعيد `None`.
3. يتفرّع `match` إلى مسار الرفض ويطبع سجل `[ERROR]` مهيكَلًا يحمل سبب الرفض دون لمس ذاكرة خارج الحزمة.

### خطأ قريب (Near-Miss): مشاركة `RefCell` عبر الخيوط (`E0277`)

في Safe Rust لا تحتاج إلى `TSan` لاكتشاف سباق بيانات بسيط، لأن مشاركة `RefCell<u32>` (`!Sync`) عبر `Arc` بين خيطين تُرفض وقت الترجمة (`E0277`):

```rust
use std::cell::RefCell;
use std::sync::Arc;
use std::thread;

// ❌ مشاركة RefCell (ليس Sync) بين خيطين: Rust تمنع سباق البيانات وقت الترجمة
let shared = Arc::new(RefCell::new(0u32));
let clone = Arc::clone(&shared);
thread::spawn(move || { // خطأ ترجمة E0277: `RefCell<u32>` is not `Sync`
    *clone.borrow_mut() += 1;
});
```

**لماذا يفشل؟** يمنع المترجم سباقات البيانات في Safe Rust بسمتَي `Send`/`Sync`؛ لكن عند دخول `unsafe` أو C FFI تختفي هذه الحماية ويصبح **`TSan`** ضروريًا.

---

## 3. فرز إشارات الانهيار (`SIGSEGV` / `SIGBUS` / `SIGABRT`) وخط التشخيص الرباعي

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
- **حدود المعقّمات:** لا يمكن تفعيل `ASan` و`TSan` معًا في بناء واحد؛ شغّل لكل معقّم وظيفة CI مستقلة. ويمرَّر `--target` لعزل `RUSTFLAGS` عن `build.rs` والماكرو الإجرائية، بينما يتطلب `MSan` و`TSan` إعادة بناء `std` عبر `-Z build-std` وتثبيت `rust-src`.
- **حماية الأسرار في السجلات والتفريغات:** وجّه سجلات `tracing` بصيغة JSON إلى `stdout` مع `skip(...)` للأسرار، ولا ترفع ملفات `Core Dump` غير منقّحة إلى تخزين مشترك لأنها تكشف الذاكرة الخام والمفاتيح العابرة.

## خطأ شائع

> **الخطأ:** وضع `#[tracing::instrument]` فوق دالة تستقبل كلمة مرور أو مفتاح تشفير دون `skip(...)`.
> **التصحيح:** الماكرو يطبع **جميع معاملات الدالة تلقائيًا**؛ استخدم دائمًا `#[tracing::instrument(skip(password, key))]` أو `skip_all`.

## توقّع النتيجة

ما الفرق عند فحص `offset = usize::MAX` و`len = 1` أمام سعة `cap = 4` بـ `wrapping_add` مقابل `checked_add`؟

```rust
let (cap, offset, len) = (4usize, usize::MAX, 1usize);
let wrapped_ok = offset.wrapping_add(len) <= cap;
let checked_ok = offset.checked_add(len).is_some_and(|end| end <= cap);
println!("wrapped_ok={wrapped_ok}, checked_ok={checked_ok}");
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`wrapped_ok=true, checked_ok=false`**! لأن `wrapping_add` (ومثله `+` في `--release`) يلتفّ إلى `0 <= 4` خداعًا، بينما ترفض `checked_add` الفيضان فورًا وتعيد `None`.
</details>

## تحدي

اكتب هيكلًا `AuditSpan<'a> { op: &'a str, id: u64 }` مع دالة `record(&self, ok: bool, detail: &str) -> String` تُعيد سجل JSON مهيكَلًا (`{"op":"...","id":...,"ok":...,"detail":"..."}`) واختبرها لعملية ناجحة وأخرى فاشلة.

<details>
<summary>الحل المقترح</summary>

```rust
struct AuditSpan<'a> { op: &'a str, id: u64 }
impl<'a> AuditSpan<'a> {
    fn record(&self, ok: bool, detail: &str) -> String {
        let (op, id) = (self.op, self.id);
        // للتبسيط التعليمي فقط؛ في الإنتاج استخدم `serde_json` أو `tracing-subscriber`.
        format!("{{\"op\":\"{op}\",\"id\":{id},\"ok\":{ok},\"detail\":\"{detail}\"}}")
    }
}
let span = AuditSpan { op: "verify_sig", id: 77 };
let (ok_log, err_log) = (span.record(true, "valid"), span.record(false, "bad_mac"));
assert!(ok_log.contains("\"ok\":true") && err_log.contains("\"ok\":false"));
println!("{ok_log}");
// {"op":"verify_sig","id":77,"ok":true,"detail":"valid"}
println!("{err_log}");
// {"op":"verify_sig","id":77,"ok":false,"detail":"bad_mac"}
```

</details>

> **مختبر بداية عملي (`Starter Lab`):** طبّق `checked_ffi_slice` و`AuditSpan::record_redacted` بصفر تبعيات في [`ex-07-unsafe-ffi/src/observability.rs`](../exercises/ex-07-unsafe-ffi/src/observability.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi` و`cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi`.

---

## ملحق: مصفوفة المعقّمات، أعلام `UBSan` الليلية، وسياسة `split-debuginfo` و`Core Dumps`

### 1. مصفوفة مقارنة أدوات التشخيص ومعقّمات LLVM

| الأداة | ماذا تكتشف؟ | عبر C FFI؟ | التكلفة |
| --- | --- | --- | --- |
| **Miri** | كل سلوك غير معرّف (`UB`) في Rust (الترادف، Uninit، تسريب) | **لا** | بطيء (10×–100×) — لاختبارات الوحدة |
| **ASan** (`AddressSanitizer`) | Use-after-free، Buffer overflow، تسريب | **نعم** | ~2× — ممتاز لـ `unsafe` وFFI وFuzzing |
| **LSan** (`LeakSanitizer`) | تسريب الذاكرة دون تتبّع كل قراءة/كتابة | **نعم** | شبه صفري — يفحص عند خروج العملية |
| **HWASan** (`HWAddressSanitizer`) | UAF وOverflow بوسوم عتادية على ARM64 Linux | **نعم** | ~1.3×–1.5× وبذاكرة أقل من ASan |
| **TSan** (`ThreadSanitizer`) | سباقات البيانات في الخيوط والذرّيات وFFI | **نعم** | ~5×–15× — لاختبارات التزامن |
| **MSan** (`MemorySanitizer`) | قراءة ذاكرة غير مهيّأة | **نعم** | ~3× — يتطلب إعادة بناء `std` والتبعيات |
| **UBSan** (`UndefinedBehaviorSanitizer`) | UB لغة C (فيضان بإشارة، `NULL`/محاذاة، إزاحة) | **نعم** | ~1.2×–1.5× — مع `-fno-sanitize-recover=all` |
| **`tracing`** | مسار الطلبات عبر `async` بـ Spans وJSON | — | شبه صفرية عند تعطيل المستوى |
| **Core Dumps** | صورة الذاكرة والمكدّسات لحظة الانهيار | **نعم** | فقط عند حدوث الانهيار |

### 2. أوامر المعقّمات وأعلام `UBSan` الليلية (`-Z ub-checks=on`)

لا يوفّر `rustc` الخيار `-Z sanitizer=undefined`؛ لذا نفعّل `UBSan` لجهة C عبر `CFLAGS` مع ربط `libubsan` وإقرانها بفحوص Rust التشغيلية (`-Z ub-checks=on` على `nightly`):

```bash
# 1) معقّمات LLVM على nightly (يتطلب -Z build-std تثبيت rust-src أولًا):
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
  RUSTFLAGS="-C debug-assertions=on -C overflow-checks=on -Z ub-checks=on -C link-arg=-fsanitize=undefined" \
  cargo +nightly test --target x86_64-unknown-linux-gnu
```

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

---

- اجمع **Miri** (لـ Rust النقي) مع **ASan/LSan/HWASan/TSan/MSan/UBSan** (لحدود C FFI واختبارات التزامن والتسريب على x86_64 وARM64 Linux).
- استخدم **`tracing`** بـ Spans وحقول JSON مهيكَلة بدل السجلات النصية، وتذكّر `skip(...)` للأسرار.
- افصل رموز التنقيح بـ **`split-debuginfo=packed`** لتحليل **Core Dumps** عبر `coredumpctl`/`rust-gdb`/`rust-lldb`، وعطّل التفريغ للخدمات الحساسة بـ `ulimit -c 0` و`prctl(PR_SET_DUMPABLE, 0)`.

**المصادر:** [The Rust Unstable Book (Sanitizers)](https://doc.rust-lang.org/beta/unstable-book/compiler-flags/sanitizer.html)، [توثيق `tracing`](https://docs.rs/tracing/) و[`tracing-subscriber`](https://docs.rs/tracing-subscriber/)، [Linux `core(5)` Manual](https://man7.org/linux/man-pages/man5/core.5.html) | **السابق:** [7.4 المخصصات المخصصة والتحقق بـ Miri](04-custom-allocators-and-miri.md) | **التالي:** [7.6 قواعد `unsafe` و FFI والمتانة في إصدار Rust 2024](06-rust-2024-edition-features.md) | **الدليل:** [دليل المستوى](./README.md)
