# 1.7 أدوات اليوم الأول والتنقيح (`clippy`, `rustfmt`, `dbg!`, `lldb`/`gdb`)

**مترجم Rust (`rustc`) ليس خصمك بل أقوى أداة تنقيح لديك؛ ومع اقترانه بـ `rustfmt` و`clippy` و`dbg!` و`ExitCode` و`lldb`/`gdb`، تختصر ساعات البحث عن الأخطاء من اليوم الأول.**

**خريطة الدرس:** نبدأ بالفحص الفوري بـ `dbg!` و`debug_assert!` وأوامر الطرفية اليومية، ثم تنظيم الوحدات والاختبارات (`mod`/`pub`/`#[test]`)، ثم كتم التحذيرات ذاتي التنظيف (`#[expect]` مقابل `#[allow]`)، ثم رموز الخروج الآمنة (`ExitCode` مقابل `process::exit`). ونختم بقسم متقدم اختياري لورقة أوامر `rust-lldb`/`rust-gdb` وأدوات التشخيص المتقدمة.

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
assert_eq!(score, 100);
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

## 2. أساسيات الوحدات والاختبار (`mod`, `pub`, `#[cfg(test)]`, `#[test]`)

**المشكلة في جملة:** كيف ننظّم الدوال في وحدات معزولة ونكتب اختبارات تتحقق من الكود دون أن تزيد حجم الملف التنفيذي النهائي؟

**تشبيه حسي واضح:** `mod` مثل غرفة مغلقة تكون أغراضها خاصةً افتراضيًا حتى تضع عليها لافتة **`pub`**. أما `#[cfg(test)]` فمثل ورشة فحص لا تُبنى أصلًا إلا عند تشغيل `cargo test`، وتستورد ما في الغرفة الأب عبر `use super::*;`.

**كود قصير:**

```rust
pub fn clamp_port(port: u16) -> u16 {
    port.max(1024)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clamp_port_enforces_unprivileged_floor() {
        assert_eq!(clamp_port(80), 1024);
        assert_eq!(clamp_port(8080), 8080);
    }
}
```

**ما يحدث خطوة خطوة:**
1. تجعل `pub` الدالة `clamp_port` مرئيةً خارج وحدتها.
2. تُبنى وحدة `mod tests` فقط عند تنفيذ `cargo test`، ويمكنك تصفية اختبار بعينه عبر `cargo test clamp_port`.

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

assert_eq!(dispatch_job(21, "req-001"), 42);
println!("dispatched=42");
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
fn active_helper() -> i32 { 7 }

println!("{}", active_helper());
```

**لماذا يفشل؟** لأن `active_helper` أصبحت مستخدمةً فلم يظهر تحذير `dead_code`، فتفشل `#[expect]` وتجبرك على حذفها.

---

## 4. رموز الخروج الآمنة: `ExitCode` مقابل `std::process::exit`

**المشكلة في جملة:** استدعاء `std::process::exit(1)` يُنهي العملية فورًا فيتخطّى كل دوال `Drop` في مساحة المستخدم: لا تُفرَّغ مخازن الكتابة ولا تُحذَف الملفات المؤقتة ولا تُصفَّر الأسرار.

**تشبيه حسي واضح:** `process::exit(1)` مثل فصل الكهرباء عن المكتب فجأة؛ بينما إرجاع **`ExitCode`** من `fn main()` مثل إغلاق المكتب بنظام يضمن حفظ الملفات وإقفال الأدراج (`Drop`) قبل المغادرة. ولطباعة رسائل الخطأ على قناة `stderr` نستخدم **`eprintln!`**.

**كود قصير:**

```rust
use std::process::ExitCode;

fn run_cli(valid: bool) -> ExitCode {
    let _audit_buf = String::from("audit-entry");
    if !valid {
        eprintln!("invalid input");
        return ExitCode::from(2); // ✅ يُنفَّذ Drop لـ _audit_buf قبل الخروج
    }
    ExitCode::SUCCESS
}
fn main() -> ExitCode {
    let code = run_cli(true);
    assert_eq!(code, ExitCode::SUCCESS);
    code
}
```

**ما يحدث خطوة خطوة:**
1. تعيد `run_cli` الرمز `ExitCode::from(2)` عند الفشل مع تنفيذ `Drop` لـ `_audit_buf` بالكامل.
2. تستقبل `main` الرمز وتُنهي العملية بنظافة مع `ExitCode::SUCCESS`.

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

- أضف `debug = "line-tables-only"` تحت `[profile.release]` في `Cargo.toml` للحصول على أرقام الأسطر في Backtraces و`perf` و`lldb` دون إبطاء الأداء.
- لتجاوز `dbg!`: استخدم **Miri** لكشف السلوك غير المعرّف (`UB`) في `unsafe` (المستوى 7)، وفاحصات الذاكرة والخيوط (**Sanitizers**: `ASan` للذاكرة و`TSan` للسباقات) عند ربط اللغات الأجنبية (**FFI** — *Foreign Function Interface*)، و **`rr`** للتنقيح العكسي، و **`perf`** / **`cargo-show-asm`** لتحليل الأداء والتجميع.
- للتحقق الحتمي من عدم تسرب تخصيصات خفية على الكومة أثناء اختبارات أمثلة المستوى 1 (`level-01-basics` و`level-01-borrow-lab` و`level-01-log-scanner`)، تعتمد حزم المستوى في `[dev-dependencies]` على الحزمة المشتركة [`examples/rl-alloc-counter/src/lib.rs`](../examples/rl-alloc-counter/src/lib.rs) التي توفّر مخصّص العدّ `CountingAllocator` ودوال `assert_zero_allocs` و`assert_max_allocs` بقياس معزول لكل خيط.

---

## خطأ شائع

- **الخطأ 1:** ترك `dbg!(secret_token)` في الإنتاج أو الاعتماد على `debug_assert!` للتحقق من مدخلات المستخدم.
  - **التصحيح:** `dbg!` تطبع حتى في `release` و`debug_assert!` تُحذف تمامًا في `release`؛ استخدم `Result`/`assert!` وفعّل `clippy::dbg_macro` في خطوط التكامل المستمر (**CI** — *Continuous Integration*).
- **الخطأ 2:** استدعاء `std::process::exit(1)` داخل دالة تملك مخازن مؤقتة أو أسرارًا.
  - **التصحيح:** أعد `Result` إلى `main` واجعل `main` تُرجع `ExitCode` لضمان تشغيل كل دوال `Drop`.

## توقّع النتيجة

هل يترجم الكود التالي أم يفشل؟ ولماذا؟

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
2. ما الذي تتخطاه `std::process::exit(1)` مقارنةً بإرجاع `ExitCode` من `main`؟

<details>
<summary>تحقق من إجاباتك</summary>

1. لأن `#[expect]` يُطلق تحذيرًا فور زوال السبب فيجبرك على حذف الكتم القديم تلقائيًا.
2. تتخطى جميع دوال `Drop` في مساحة المستخدم (تفريغ `BufWriter`، حذف الملفات المؤقتة، وتصفير الأسرار).

</details>

## تحدي

اكتب دالة `next_retry(task_name: &str, retries: &mut u8) -> (bool, u8)` تزيد `*retries` بمقدار `1` إن كان أقل من `3` وتعيد `(true, *retries)` مع فحص القيم عبر `let _ = dbg!((task_name, &*retries));`، وإلا تعيد `(false, *retries)`. اختبرها بـ `assert_eq!`.

<details>
<summary>الحل المقترح</summary>

```rust
fn next_retry(task_name: &str, retries: &mut u8) -> (bool, u8) {
    if *retries >= 3 { return (false, *retries); }
    *retries += 1;
    let _ = dbg!((task_name, &*retries));
    (true, *retries)
}

let task_name = String::from("sync-job");
let mut retries: u8 = 2;
assert_eq!(next_retry(&task_name, &mut retries), (true, 3));
assert_eq!(next_retry(&task_name, &mut retries), (false, 3));
println!("task={task_name}, retries={retries}");
// task=sync-job, retries=3
```

</details>

---

- اجعل `cargo fmt` و`cargo clippy -- -D warnings` عادةً تلقائيةً، واستخدم `#[expect(lint, reason = "...")]` بدل `#[allow]` للتنظيف الذاتي.
- استخدم `fn main() -> ExitCode` بدل `std::process::exit` لضمان تشغيل كل دوال `Drop` وتفريغ المخازن.
- اقرأ أول خطأ في `rustc` وركّز على `help:`، واستخدم `dbg!(&x)` دون نقل الملكية، وطبّق `clippy` و`rustfmt` على [`examples/level-01-log-scanner/`](../examples/level-01-log-scanner/) ومختبر البدء [`exercises/ex-01-ownership/`](../exercises/ex-01-ownership/).
- في اختبارات الحزم المرجعية (مثل [`examples/level-01-borrow-lab/`](../examples/level-01-borrow-lab/))، تُجمع أدوات الاختبار المشتركة في [`examples/rl-test-utils/src/lib.rs`](../examples/rl-test-utils/src/lib.rs).

**المصادر:** [The Rustc Book (Lint Levels & `expect`)](https://doc.rust-lang.org/rustc/lints/levels.html)، [Clippy Documentation](https://doc.rust-lang.org/clippy/)، توثيق [`std::process::ExitCode`](https://doc.rust-lang.org/std/process/struct.ExitCode.html)، [Rust Debugging Guide (`rust-lldb`/`rust-gdb`)](https://rustc-dev-guide.rust-lang.org/debugging-support-in-rustc.html)، [LLDB–GDB Command Map](https://lldb.llvm.org/use/map.html)، [Rustlings](https://rustlings.rust-lang.org/) | **السابق:** [1.6 السلاسل النصية (`UTF-8`) ومسارات نظام التشغيل (`OsStr`, `Path`)](06-utf8-strings-and-os-paths.md) | **التالي:** [1.8 التباين والتوريث الفرعي لمدد الصلاحية (`Lifetime Subtyping & Variance`)](08-lifetime-variance.md) | **الدليل:** [دليل المستوى](./README.md)
