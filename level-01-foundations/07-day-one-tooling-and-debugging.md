# 1.7 أدوات اليوم الأول والتنقيح (`clippy`, `rustfmt`, `dbg!`, `lldb`/`gdb`)

**مترجم Rust (`rustc`) ليس خصمك بل أقوى أداة تنقيح لديك؛ ومع اقترانه بـ `rustfmt` و`clippy` و`dbg!` و`eprintln!` و`lldb`/`gdb`، تختصر ساعات البحث عن الأخطاء من اليوم الأول.**

**خريطة الدرس:** نبدأ بالفحص الفوري بـ `dbg!` و`debug_assert!` وأوامر الطرفية اليومية (`cargo check` و`clippy` و`rustfmt`)، ثم منهجية قراءة تشخيصات `rustc` السريعة، ثم كتم التحذيرات ذاتي التنظيف (`#[expect]` مقابل `#[allow]`)، ثم فصل مخرجات التشخيص (`eprintln!`) عن البيانات (`println!`). ونختم بقسم متقدم اختياري لورقة أوامر `rust-lldb`/`rust-gdb` وأدوات التشخيص المتقدمة.

---

## مثال عملي: الفحص السريع بـ `dbg!` و`debug_assert!`

**المشكلة في جملة:** طباعة القيم المؤقتة بـ `println!` تتطلب تفكيك التعبيرات إلى متغيرات إضافية، بينما فحوصات الثوابت المكلفة لا نريدها أن تبطّئ نسخة الإنتاج.

**تشبيه حسي واضح:** `dbg!(expr)` مثل عداد فحص شفاف تركّبه في منتصف الأنبوب: يعرض القيمة مع `[الملف:السطر]` على قناة الأخطاء `stderr` ثم يمرّر القيمة نفسها لتكمل مسارها. أما `debug_assert!` فمثل حسّاس اختبار يعمل في الورشة (`debug`) ويُزال تلقائيًا عند التسليم (`--release`).

**كود قصير:**

```rust
fn normalize_score(raw: i32, bonus: i32) -> i32 {
    let total = dbg!(raw + bonus);
    debug_assert!(total >= 0, "المجموع لا يجب أن يكون سالبًا: {total}");
    total.clamp(0, 100)
}

let score = normalize_score(85, 20);
println!("final_score={score}");
// final_score=100
```

**ما يحدث خطوة خطوة:**
1. يطبع `dbg!(raw + bonus)` القيمة `105` مع موقع السطر ثم يُعيد `105` إلى `total`.
2. يتحقّق `debug_assert!` من الشرط في وضع التطوير فقط، ثم تحصر `.clamp(0, 100)` النتيجة في `[0, 100]`.

### أوامر اليوم الأول الأساسية في الطرفية

تغطّي هذه الأوامر المختصرة دورة العمل اليومية من التنسيق والتحليل الساكن إلى الاختبار والتشخيص:

```bash
cargo fmt --check                         # يتحقق من التنسيق القياسي (أو cargo fmt لتطبيقه)
cargo clippy --all-targets -- -D warnings # يحوّل تحذيرات clippy لأخطاء صارمة في CI
cargo clippy -- -D clippy::dbg_macro      # يمنع تسريب dbg! إلى الإنتاج في CI
cargo test -- --nocapture                 # يشغّل اختبارات #[test] مع إظهار مخرجات println!
cargo doc --no-deps --open                # يولّد توثيق مشروعك ويفتحه محليًا في المتصفح
RUST_BACKTRACE=1 cargo run                # يطبع مسار الاستدعاءات عند أي panic!
rustc --explain E0382                     # يشرح رمز الخطأ من المترجم مع أمثلة وحلول
```

### خطأ قريب (Near-Miss): طباعة مصفوفة بـ `{}` بدل `{:?}` (`E0277`)

المحدّد `{}` مخصّص لقيم العرض النصي فقط، لذلك يرفض المترجم استخدامه مع المصفوفات ويقترح `{:?}`:

```rust
// ❌ محاولة طباعة مصفوفة بمحدّد Display `{}` بدلًا من Debug `{:?}`
let ports: [i32; 3] = [80, 443, 8080];
println!("{ports}"); // خطأ ترجمة E0277: `[i32; 3]` doesn't implement `std::fmt::Display`
```

**لماذا يفشل؟** `{}` مخصّص للعرض النصي (`Display`) والمصفوفات لا تطبّقه؛ اقرأ سطر `note:` في رسالة `rustc` — سيقترح عليك `{ports:?}` أو `dbg!(ports)`.

---

## 2. منهجية قراءة تشخيصات `rustc` وأدوات الفحص الساكن

**المشكلة في جملة:** عندما تظهر عدة أخطاء طويلة في الطرفية، يميل المبتدئ إلى التعديل العشوائي بدل قراءة السطر التشخيصي الذي يشير مباشرةً إلى السبب والحل.

**تشبيه حسي واضح:** فكّر في `cargo check` و`cargo clippy` و`cargo fmt` كفريق مراجعة من ثلاثة خبراء يعملون قبل تشغيل البرنامج: `cargo check` يتحقق من الأنواع والاستعارة خلال أجزاء من الثانية دون توليد ملف تنفيذي، و`cargo clippy` ينبّهك إلى الأنماط المضلّلة أو المكلِفة، و`cargo fmt` يوحّد شكل الكود تلقائيًا.

أما تنظيم الوحدات بـ `mod`/`pub`/`use` وكتابة اختبارات الوحدة بـ `#[cfg(test)]`/`#[test]` فندرسهما بالتفصيل في [3.1](../level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md) و[3.3](../level-03-tooling-errors-testing-macros/03-testing-and-documentation.md).

**كود قصير (تجنّب تحذيرات `clippy` بكتابة شرط واضح ومباشر):**

```rust
fn clamp_port(port: u16) -> u16 {
    port.max(1024)
}

let low = clamp_port(80);
let high = clamp_port(8080);
println!("low={low}, high={high}");
// low=1024, high=8080
```

**ما يحدث خطوة خطوة:**
1. تقترح `clippy` استبدال `if port < 1024 { 1024 } else { port }` بالدالة القياسية الأوضح `port.max(1024)`.
2. يمكنك التحقق من أي تحذير فورًا عبر `cargo clippy --all-targets -- -D warnings` ومن شرح أي رمز خطأ عبر `rustc --explain E0382`.

---

## 3. كتم التحذيرات ذاتي التنظيف: `#[expect]` مقابل `#[allow]`

**المشكلة في جملة:** عندما تكتم تحذيرًا مؤقتًا بـ `#[allow(lint)]` ثم تزيل سبب التحذير لاحقًا، تبقى السمة خاملةً إلى الأبد وقد تُخفي أخطاءً جديدةً بصمت.

**تشبيه حسي واضح:** `#[allow]` مثل فصل جرس الإنذار ونسيانه مفصولًا للأبد؛ أما **`#[expect(lint, reason = "...")]`** فمثل مؤقّت ذكي يُنذرك فور زوال المشكلة (`unfulfilled_lint_expectations`) لتعيد توصيل الجرس وتحذف الاستثناء.

**كود قصير:**

```rust
#[expect(unused_variables, reason = "معامل محجوز لربط التتبّع في الإصدار القادم")]
fn dispatch_job(job_id: u32, trace_id: &str) -> u32 {
    job_id * 2
}

let dispatched = dispatch_job(21, "req-001");
println!("dispatched={dispatched}");
// dispatched=42
```

**ما يحدث خطوة خطوة:**
1. تكتم `#[expect]` تحذير `unused_variables` ما دام `trace_id` غير مستخدم مع توثيق السبب.
2. لحظة استخدام `trace_id` لاحقًا، يُنبّهك المترجم فورًا لحذف `#[expect]`.

### خطأ قريب (Near-Miss): بقاء `#[expect]` قديمة بعد إصلاح الكود

السمة الداخلية `#![deny(...)]` (مع `!`) تحوّل التحذير إلى خطأ ترجمة على مستوى الملف كله:

<!-- verify: uncoded-compile-fail -->
```rust
// ❌ تفعيل deny على التوقعات غير المتحقّقة يفضح سمات #[expect] القديمة فورًا
#![deny(unfulfilled_lint_expectations)]

#[expect(dead_code, reason = "كانت غير مستخدمة سابقًا")]
fn active_helper() -> i32 {
    7
}

println!("{}", active_helper());
```

**لماذا يفشل؟** لأن `active_helper` أصبحت مستخدمةً فلم يظهر تحذير `dead_code`، فتفشل `#[expect]` وتجبرك على حذفها.

---

## 4. فصل رسائل التشخيص (`eprintln!`) عن المخرجات (`println!`)

**المشكلة في جملة:** طباعة رسائل الخطأ والتنقيح عبر `println!` تخلطها مع البيانات الفعلية للبرنامج على القناة القياسية `stdout`، مما يُفسد أي أداة أخرى تقرأ مخرجات برنامجك.

**تشبيه حسي واضح:** تخيّل برنامجك كخطّ إنتاج له مخرجان منفصلان: **`println!`** يرسل المنتج النهائي النظيف إلى `stdout`، بينما **`eprintln!`** (ومثله `dbg!`) يرسل تنبيهات الفنيين والأعطال إلى قناة الأخطاء `stderr` حتى لا تلوّث البيانات.

**كود قصير:**

```rust
fn check_port(port: u16) -> bool {
    if port < 1024 {
        eprintln!("warning: privileged port {port}");
        return false;
    }
    true
}

let ok = check_port(8080);
println!("port_ok={ok}");
// port_ok=true
```

**ما يحدث خطوة خطوة:**
1. عند تمرير منفذ غير صالح، تكتب `eprintln!` التحذير على `stderr` دون تلويث `stdout` وتُعيد `false`.
2. عند نجاح الفحص (`8080`)، تُعيد `true` وتطبع `println!` النتيجة النظيفة `port_ok=true` على `stdout`. *(أما التحكم برموز خروج العملية عبر `std::process::ExitCode` ومقارنتها بـ `std::process::exit` فندرسه بالتفصيل في [3.5](../level-03-tooling-errors-testing-macros/05-cli-streams-files-and-processes.md).)*

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **كيف تقرأ خطأ `rustc` في 5 ثوانٍ؟** اقرأ **الخطأ الأول فقط**، ركّز على رمزه (`E0502`) ثم سطر `note:` و`help:` — فالمترجم يقترح التصحيح الحرفي في أغلب الحالات.
- **مأزق `dbg!` مع الملكية:** `dbg!(x)` **ينقل ملكية `x`** ثم يعيدها؛ إذا مرّرت `String` دون استلام الناتج أو دون استعارة (`dbg!(&s)`) ستُستهلك `s` فورًا!

---

## قسم متقدم يمكن تخطيه: ورقة أوامر `rust-lldb`/`rust-gdb` والتشخيص المتقدم

> يمكنك تخطي هذا القسم في المرور الأول والعودة إليه عند التنقيح التفاعلي أو فحص نسخ `--release`.

### أ) أوامر `rust-lldb` و`rust-gdb` (مع Pretty-Printers لـ Rust)

يجمع الجدول التالي الأوامر التفاعلية الأكثر استخدامًا عند تتبّع المتغيرات ونقاط التوقف داخل منقّحي `rust-lldb` و`rust-gdb`:

| الأمر (`lldb`) | المعادل في `gdb` | الوظيفة أثناء الجلسة التفاعلية |
| --- | --- | --- |
| **`b <fn\|file:line>`** | `break` | وضع نقطة توقف عند دالة أو سطر محدد |
| **`run [args]`** / **`n`** / **`s`** | `r` / `next` / `step` | التشغيل، التقدّم سطرًا (Step Over)، والدخول داخل الدالة (Step Into) |
| **`p <expr>`** / **`bt`** | `print` / `backtrace` | طباعة قيمة متغير وعرض مكدّس الاستدعاءات الكامل |
| **`b rust_panic`** | `break rust_panic` | التوقف الفوري لحظة إطلاق أي `panic!` |
| **`frame variable`** | `info locals` + `info args` | عرض المتغيرات المحلية والمعاملات في الإطار الحالي |

### ب) تنقيح `--release` وخريطة الأدوات المتقدمة

- أضف `debug = "line-tables-only"` تحت `[profile.release]` في `Cargo.toml` للحصول على أرقام الأسطر في تتبّعات المكدّس (`Backtraces`) و`perf` و`lldb` دون إبطاء الأداء.
- لتجاوز `dbg!`: استخدم **Miri** لكشف السلوك غير المعرّف (`UB`) في `unsafe` (المستوى 7)، وفاحصات الذاكرة والخيوط (**Sanitizers**: `ASan` للذاكرة و`TSan` للسباقات) عند ربط اللغات الأجنبية (**FFI** — *Foreign Function Interface*)، و **`rr`** للتنقيح العكسي، و **`perf`** / **`cargo-show-asm`** لتحليل الأداء والتجميع.
- للتحقق الحتمي من عدم تسرب تخصيصات خفية على الكومة أثناء اختبارات أمثلة المستوى 1 (`level-01-basics` و`level-01-borrow-lab` و`level-01-log-scanner`)، تعتمد حزم المستوى في `[dev-dependencies]` على الحزمة المشتركة [`examples/rl-alloc-counter/src/lib.rs`](../examples/rl-alloc-counter/src/lib.rs) التي توفّر مخصّص العدّ `CountingAllocator` ودوال `assert_zero_allocs` و`assert_max_allocs` بقياس معزول لكل خيط.

---

## خطأ شائع

- **الخطأ 1:** ترك `dbg!(secret_token)` في الإنتاج أو الاعتماد على `debug_assert!` للتحقق من مدخلات المستخدم.
  - **التصحيح:** `dbg!` تطبع حتى في `release` و`debug_assert!` تُحذف تمامًا في `release`؛ فعّل `clippy::dbg_macro` في خطوط التكامل المستمر (**CI** — *Continuous Integration*)، وتحقق من مدخلات المستخدم صراحةً في كود التشغيل (انظر `Result` في [2.1](../level-02-domain-and-abstractions/01-structs-enums-and-adts.md)).
- **الخطأ 2:** طباعة رسائل الخطأ والتحذيرات عبر `println!` بدل `eprintln!`.
  - **التصحيح:** استخدم `eprintln!` لإرسال التحذيرات والأخطاء إلى `stderr`، وأبقِ `stdout` نظيفًا لمخرجات البرنامج الفعلية.

## توقّع النتيجة

هل يترجم الكود التالي أم يفشل؟ ولماذا؟ *(نكتب `let _ = ...` لتجاهل القيمة المعادة من `dbg!` صراحةً دون ربطها بمتغير.)*

```rust
let name = String::from("Rust");
let _ = dbg!(&name);
println!("still owned: {name}");
```

<details>
<summary>تحقق من توقعك</summary>

**يترجم بنجاح** ويطبع `name` عبر `dbg!` ثم `still owned: Rust`؛ لأننا مرّرنا مرجعًا `&name` فلم تنتقل الملكية.

</details>

### تحقق ذاتي سريع

1. لماذا نُفضّل `#[expect(lint, reason = "...")]` على `#[allow(lint)]` في كود الإنتاج؟
2. لماذا نفصل رسائل الخطأ في `eprintln!` عن البيانات في `println!`؟

<details>
<summary>تحقق من إجاباتك</summary>

1. لأن `#[expect]` يُطلق تحذيرًا فور زوال السبب فيجبرك على حذف الكتم القديم تلقائيًا.
2. حتى تبقى قناة البيانات `stdout` صافيةً لأي أداة تقرأ مخرجات البرنامج، بينما تذهب التحذيرات والتشخيصات إلى قناة الأخطاء `stderr`.

</details>

## تحدي

اكتب دالة `next_retry(task_name: &str, retries: &mut u8) -> (bool, u8)` تزيد `*retries` بمقدار `1` إن كان أقل من `3` وتعيد `(true, *retries)` مع فحص القيم عبر `let _ = dbg!((task_name, &*retries));`، وإلا تعيد `(false, *retries)`. اطبع نتيجتي الاستدعاءين المتتاليين.

<details>
<summary>الحل المقترح</summary>

```rust
fn next_retry(task_name: &str, retries: &mut u8) -> (bool, u8) {
    if *retries >= 3 {
        return (false, *retries);
    }
    *retries += 1;
    let _ = dbg!((task_name, &*retries));
    (true, *retries)
}

let task_name = String::from("sync-job");
let mut retries: u8 = 2;
let first = next_retry(&task_name, &mut retries);
let second = next_retry(&task_name, &mut retries);
println!("first={first:?}, second={second:?}, task={task_name}");
// first=(true, 3), second=(false, 3), task=sync-job
```

**شرح خطوةً بخطوة:**
1. تتحقق `next_retry` من بلوغ `*retries >= 3` فتُعيد `(false, *retries)` فورًا دون تعديل.
2. عند السماح بالمحاولة تزيد `*retries` وتفحص `(task_name, &*retries)` عبر `dbg!` دون نقل الملكية، ثم نطبع نتيجتي الاستدعاءين `first` و`second`.

</details>

---

- اجعل `cargo fmt` و`cargo clippy -- -D warnings` عادةً تلقائيةً، واستخدم `#[expect(lint, reason = "...")]` بدل `#[allow]` للتنظيف الذاتي.
- افصل التشخيصات عبر `eprintln!` و`dbg!(&x)` عن البيانات في `println!`، وتابع إلى الوحدات والاختبارات في [3.1](../level-03-tooling-errors-testing-macros/01-cargo-and-workspaces.md) و[3.3](../level-03-tooling-errors-testing-macros/03-testing-and-documentation.md) وإلى `ExitCode` في [3.5](../level-03-tooling-errors-testing-macros/05-cli-streams-files-and-processes.md).
- اقرأ أول خطأ في `rustc` وركّز على `help:`، وطبّق `clippy` و`rustfmt` على [`examples/level-01-log-scanner/`](../examples/level-01-log-scanner/) ومختبر البدء [`exercises/ex-01-ownership/`](../exercises/ex-01-ownership/).

**المصادر:** [The Rustc Book (Lint Levels & `expect`)](https://doc.rust-lang.org/rustc/lints/levels.html)، [Clippy Documentation](https://doc.rust-lang.org/clippy/)، توثيق [`std::process::ExitCode`](https://doc.rust-lang.org/std/process/struct.ExitCode.html)، [Rust Debugging Guide (`rust-lldb`/`rust-gdb`)](https://rustc-dev-guide.rust-lang.org/debugging-support-in-rustc.html)، [LLDB–GDB Command Map](https://lldb.llvm.org/use/map.html)، [Rustlings](https://rustlings.rust-lang.org/) | **السابق:** [1.6 السلاسل النصية (`UTF-8`) ومسارات نظام التشغيل (`OsStr`, `Path`)](06-utf8-strings-and-os-paths.md) | **التالي:** [1.8 التباين والتوريث الفرعي لمدد الصلاحية (`Lifetime Subtyping & Variance`)](08-lifetime-variance.md) | **الدليل:** [دليل المستوى](./README.md)
