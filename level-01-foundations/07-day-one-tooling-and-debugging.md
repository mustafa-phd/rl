# 1.7 أدوات اليوم الأول والتنقيح (`clippy`, `rustfmt`, `dbg!`, `lldb`/`gdb`)

مترجم Rust (`rustc`) ليس خصمك بل **أقوى أداة تنقيح لديك**؛ ومع اقترانه بـ **`rustfmt`** (تنسيق موحّد)، **`clippy`** (تحليل ساكن يكتشف الأخطاء المنطقية والأداء)، **`dbg!`** (فحص فوري للقيم مع اسم الملف والسطر)، و**`RUST_BACKTRACE`** مع **`lldb`/`gdb`**، تقلّ ساعات البحث عن الأخطاء من اليوم الأول.

في هذا الدرس نغطّي سلسلة أدوات اليوم الأول بمعيار الإنتاج: فحص الشيفرة عبر `fmt`/`clippy`/`dbg!`، كتم التحذيرات ذاتي التنظيف عبر **`#[expect(lint)]`** (Rust 1.81+) مقابل `#[allow(lint)]`، إنهاء البرامج بأمان عبر **`std::process::ExitCode`** دون تخطي `Drop`، وورقة أوامر مركّزة للتنقيح التفاعلي بـ **`rust-lldb`/`rust-gdb`**.

## مثال عملي

```rust
fn normalize_score(raw: i32, bonus: i32) -> i32 {
    // dbg! يطبع [الملف:السطر] التعبير = القيمة على stderr، ثم يُعيد القيمة نفسها (ملكية كاملة!)
    let total = dbg!(raw + bonus);
    // debug_assert! يعمل في وضع debug فقط ويُحذف كليًا في --release (صفر تكلفة إنتاجية)
    debug_assert!(total >= 0, "المجموع لا يجب أن يكون سالبًا: {total}");
    total.clamp(0, 100)
}

fn main() {
    let score = normalize_score(85, 20);
    println!("final_score={score}");
}
```

### تفكيك صياغة Rust من المبادئ الأولى (`dbg!`، `debug_assert!`، `#[expect(...)]`، و `fn main() -> ExitCode`)

- **`let total = dbg!(raw + bonus);`:** على عكس `println!`، يأخذ ماكرو `dbg!` **ملكية** التعبير، يطبعه على `stderr` مع `[file:line]`، ثم **يُعيد القيمة نفسها**؛ لذا يمكنك إدراجه مباشرةً داخل أي تعبير حسابي (ومرّر `dbg!(&val)` إن أردت الاحتفاظ بالملكية).
- **`debug_assert!(cond, "...")`:** ماكرو فحص يُترجم في ملف التعريف `dev` (وعند `debug-assertions = true`) ويُحذف كليًا في `--release`، بخلاف `assert!` الذي يبقى مفعّلًا في الإنتاج.
- **`#[expect(unused_variables, reason = "...")]` و `#![deny(...)]`:** السمة الخارجية `#[...]` تنطبق على الدالة التالية لها فقط وتقبل `reason = "..."` للتوثيق، بينما السمة الداخلية `#![...]` (بعلامة `!`) تنطبق على كامل الحزمة أو الوحدة.
- **`fn main() -> ExitCode` و `impl Drop for FlushGuard<'_>`:** تقبل `main` أي نوع يطبّق `std::process::Termination` (مثل `()` أو `Result` أو `ExitCode`)؛ وتضمن العودة الطبيعية تشغيل `Drop` على `_guard` (حيث `'_` عمر مجهول في `impl`).

### أوامر اليوم الأول الأساسية في الطرفية

```bash
cargo fmt --check                         # يتحقق من التنسيق القياسي (أو cargo fmt لتطبيقه)
cargo clippy --all-targets -- -D warnings # يحوّل تحذيرات clippy لأخطاء صارمة في CI
RUST_BACKTRACE=1 cargo run                # يطبع مسار الاستدعاءات (Stack Trace) عند أي panic!
rustc --explain E0382                     # يشرح رمز الخطأ من المترجم مع أمثلة وحلول
rust-lldb target/debug/my_app             # أو rust-gdb: تنقيح تفاعلي بنقاط التوقف (Breakpoints)
```

### خطأ قريب (Near-Miss)

```rust
// ❌ محاولة طباعة مصفوفة بمحدّد Display `{}` بدلًا من Debug `{:?}`
fn main() {
    let ports: [i32; 3] = [80, 443, 8080];
    println!("{ports}"); // خطأ ترجمة E0277: `[i32; 3]` doesn't implement `std::fmt::Display`
}
```

**لماذا يفشل؟** المحدّد `{}` يتطلب سمة العرض للمستخدم **`Display`**، والمصفوفات لا تطبّقها لأن Rust لا تفرض شكل عرض واحدًا لها؛ بينما تطبّق سمة التنقيح **`Debug`** (`{:?}`). اقرأ سطر `note:` في رسالة `rustc` — سيقترح عليك مباشرةً استخدام `{ports:?}` أو `dbg!(ports)`.

## كتم التحذيرات ذاتي التنظيف: `#[expect(lint)]` مقابل `#[allow(lint)]`

عندما تحتاج لكتم تحذير مبرّر مؤقتًا (مثل معامل محجوز لبروتوكول أو كود مؤقت)، قدّم **Rust 1.81** السمة **`#[expect(lint)]`** لتحلّ محل `#[allow(lint)]`:

| السمة | إذا ظهر التحذير فعلًا | إذا اختفى التحذير بعد إعادة الهيكلة (Refactor) | متى تستخدمها؟ |
| --- | --- | --- | --- |
| **`#[allow(lint)]`** | تكتمه بصمت | **تبقى صامتة للأبد** وتُخفي أخطاءً مستقبلية جديدة! | فقط في الشيفرة المولّدة آليًا (Macros) حيث قد يظهر التحذير أو لا يظهر |
| **`#[expect(lint, reason = "...")]`** | تكتمه بنجاح | **تطلق تحذير `unfulfilled_lint_expectations`** لتجبرك على حذف السمة القديمة | **الافتراضي في كل كود إنتاجي** — تنظيف ذاتي مضمون |

```rust
// ✅ #[expect] تثبت أن التحذير متوقّع ومبرّر؛ لو استُخدم trace_id لاحقًا سينبّهك المترجم لحذفها!
#[expect(unused_variables, reason = "معامل محجوز لربط التتبّع في الإصدار القادم")]
fn dispatch_job(job_id: u32, trace_id: &str) -> u32 {
    job_id * 2
}

fn main() {
    assert_eq!(dispatch_job(21, "req-001"), 42);
    println!("dispatched=42");
}
```

### خطأ قريب (Near-Miss): بقاء `#[expect]` قديمة بعد إصلاح الكود

```rust
// ❌ تفعيل deny على التوقعات غير المتحقّقة يفضح سمات #[expect] القديمة فورًا
#![deny(unfulfilled_lint_expectations)]

#[expect(dead_code, reason = "كانت غير مستخدمة سابقًا")]
fn active_helper() -> i32 {
    7
}

fn main() {
    // active_helper مُستخدمة الآن ← خطأ ترجمة: this lint expectation is unfulfilled
    println!("{}", active_helper());
}
```

**لماذا يفشل؟** لأن `active_helper` أصبحت مستخدمة فعلًا فلم ينطلق تحذير `dead_code`؛ وهنا تفشل سمة `#[expect]` (بعكس `#[allow]` التي كانت ستبقى خاملة) وتُخبرك فورًا أن السمة لم تعد لازمة.

## رموز الخروج الآمنة: `std::process::ExitCode` مقابل `std::process::exit`

أحد أكثر أخطاء أدوات CLI خفاءً هو استدعاء `std::process::exit(1)` لإرجاع رمز خطأ لنظام التشغيل:
- **`std::process::exit(code)`** يُنهي العملية **فورًا على مستوى نظام التشغيل** دون تفكيك المكدّس (**No Stack Unwinding**) — أي **لا يُستدعى أي `Drop`** للمتغيرات المحلية! النتيجة: مخازن الكتابة (`BufWriter`) لا تُفرَّغ للقرص، والملفات المؤقتة لا تُحذَف، وأقفال الموارد لا تُحرَّر.
- **`fn main() -> std::process::ExitCode`** تُرجع رمز الخروج (`ExitCode::SUCCESS` أو `ExitCode::FAILURE` أو `ExitCode::from(code)`) **كقيمة عائدة طبيعية**، فيضمن المترجم تنفيذ كل دوال `Drop` بترتيبها العكسي قبل إنهاء العملية.

> **ملاحظة:** نستخدم هنا `struct` و`impl` (إلى جانب `match` و`Option` في دروس المستوى الثاني) كسقالة مبسّطة لتوضيح `Drop`؛ راجع [2.1 الهياكل، التعدادات، والأنواع الجبرية](../level-02-domain-and-abstractions/01-structs-enums-and-adts.md).

```rust
use std::process::ExitCode;

struct FlushGuard<'a>(&'a str);

impl Drop for FlushGuard<'_> {
    fn drop(&mut self) {
        // ✅ يُنفَّذ حتمًا عند العودة بـ ExitCode، لكنه كان سيتخطّى كليًا لو استدعينا process::exit!
        println!("flushed buffer: {}", self.0);
    }
}

fn run_cli(valid: bool) -> ExitCode {
    let _guard = FlushGuard("audit.log");
    if !valid {
        eprintln!("invalid input");
        return ExitCode::from(2);
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let code = run_cli(true);
    assert_eq!(code, ExitCode::SUCCESS);
    code
}
```

## ورقة أوامر `rust-lldb` و `rust-gdb` (التنقيح التفاعلي)

الأداتان **`rust-lldb`** و**`rust-gdb`** هما غلافان رسميان يحمّلان تلقائيًا عارضات Rust (**Pretty-Printers**) لتظهر `String` و`Vec` و`Option` و`Result` بشكل مقروء بدل مؤشرات خام. احرص على الترجمة بوضع `debug` (الافتراضي في `cargo build`):

| الأمر | الاختصار / المعادل في `gdb` | الوظيفة أثناء الجلسة التفاعلية |
| --- | --- | --- |
| **`b <fn\|file:line>`** | `breakpoint set` / `break` | وضع نقطة توقف عند دالة (مثل `b normalize_score`) أو سطر محدد (`b main.rs:12`) |
| **`run [args]`** | `r` | تشغيل البرنامج مع تمرير وسيطات سطر الأوامر حتى أول نقطة توقف |
| **`n`** | `next` | التقدم سطرًا واحدًا (**Step Over**) دون الدخول داخل الدوال المُستدعاة |
| **`s`** | `step` | الدخول داخل الدالة في السطر الحالي (**Step Into**) لتتبعها داخليًا |
| **`p <expr>`** | `print` | طباعة قيمة متغير أو تعبير في الإطار الحالي (مثل `p total` أو `p scores`) |
| **`bt`** | `backtrace` | عرض مكدّس الاستدعاءات الكامل لمعرفة المسار الذي أوصل التنفيذ هنا |
| **`frame variable`** | `fr v` (`lldb`) / `info locals` (`gdb`) | عرض كل المتغيرات المحلية والمعاملات في الإطار الحالي دفعة واحدة |

## مقارنة أدوات التنقيح والفحص في Rust

| الأداة | متى تعمل؟ | ماذا تكشف؟ | متى تختارها؟ |
| --- | --- | --- | --- |
| **رسائل `rustc` + `--explain`** | وقت الترجمة | أخطاء الملكية والأنواع مع **اقتراح الحل المباشر** | أول خطوة دائمًا — اقرأ سطر `help:` و `note:` |
| **`cargo fmt`** | قبل الحفظ / CI | فوضى المسافات والتنسيق | تلقائيًا عند الحفظ (`formatOnSave`) |
| **`cargo clippy`** | وقت التحليل الساكن | أكثر من 700 خطأ شائع (مثل `clone()` زائد، تعقيد غير ضروري، أخطاء منطقية) | يوميًا وقبل كل Commit |
| **`dbg!(expr)`** | وقت التشغيل | قيمة التعبير + الملف + رقم السطر دون كسر التعبيرات | فحص سريع لقيمة متغيرة داخل دالة |
| **`RUST_BACKTRACE=1` / `full`** | عند حدوث `panic!` | تسلسل الدوال الذي قاد إلى الانهيار | تشخيص `unwrap()` أو فهرسة خارج الحدود |
| **`rust-lldb` / `rust-gdb`** | وقت التشغيل التفاعلي | فحص الذاكرة والسجلات والخيوط خطوة بخطوة | أعطال معقدة، `unsafe`، أو حلقات معلّقة |

## لماذا يعمل هكذا ومتى يتوقف؟

- **كيف تقرأ خطأ `rustc` بذكاء في 5 ثوانٍ؟** اقرأ **الأول فقط** (الأخطاء اللاحقة غالبًا أثر جانبي للأول)، ركّز على **رمز الخطأ** (`E0502`)، ثم السطر الأزرق (`note:`) والأخضر (`help:`) — المترجم يقترح التصحيح الحرفي في أغلب الحالات.
- **مأزق `dbg!` مع الملكية:** `dbg!(x)` **ينقل ملكية `x`** ثم يعيدها؛ إذا مرّرت `String` دون استلام الناتج أو استعارة (`dbg!(&s)`), فستُستهلك `s` ولن تستطيع استخدامها لاحقًا!

## خطأ شائع

> **الخطأ 1:** ترك `dbg!(secret_token)` في كود الإنتاج أو الاعتماد على `debug_assert!` للتحقق من مدخلات المستخدم.
> **التصحيح:** `dbg!` يطبع على `stderr` دائمًا حتى في `release`، و`debug_assert!` يُحذف تمامًا في `release`؛ استخدم `assert!` أو `Result` للتحقق الأمني من المدخلات، وأزل `dbg!` قبل الدمج.
>
> **الخطأ 2:** استدعاء `std::process::exit(1)` داخل دالة تملك ملفًا أو مخزنًا مؤقتًا أو قفلًا.
> **التصحيح:** `exit()` تتخطى كل `Drop` فورًا؛ أعد `Result` إلى `main` واجعل `main` ترجع `ExitCode` لضمان تنظيف كل الموارد قبل الإغلاق.

## توقّع النتيجة

هل يترجم الكود التالي أم يفشل؟ ولماذا؟

```rust
fn main() {
    let name = String::from("Rust");
    let _ = dbg!(&name);
    println!("still owned: {name}");
}
```

<details>
<summary>تحقق من توقعك</summary>

**يترجم بنجاح** ويطبع `name` عبر `dbg!` ثم `still owned: Rust`.
لأننا مرّرنا مرجعًا **`&name`** إلى `dbg!` فلم تنتقل ملكية `name`؛ لو كتبنا `dbg!(name)` دون حفظ قيمته المرجعة لانتقلت ملكية `name` وانتهى عمرها ففشل `println!`.

</details>

## تحدي

اكتب دالة `next_retry(task_name: &str, retries: &mut u8) -> (bool, u8)` تزيد `*retries` بمقدار `1` إن كان أقل من `3` وتعيد `(true, *retries)` مع فحص القيم عبر `let _ = dbg!((task_name, &*retries));` دون نقل ملكية `task_name`، وإلا تعيد `(false, *retries)`. اختبرها في `main` باستخدام `assert_eq!` للتحقق من سقف المحاولات وبقاء `task_name` مملوكًا بعد الاستعارة.

<details>
<summary>الحل المقترح</summary>

```rust
fn next_retry(task_name: &str, retries: &mut u8) -> (bool, u8) {
    if *retries >= 3 {
        return (false, *retries);
    }
    *retries += 1;
    let _ = dbg!((task_name, &*retries)); // استعارة فقط للحفاظ على ملكية task_name
    (true, *retries)
}

fn main() {
    let task_name = String::from("sync-job");
    let mut retries: u8 = 2;
    assert_eq!(next_retry(&task_name, &mut retries), (true, 3));
    assert_eq!(next_retry(&task_name, &mut retries), (false, 3));
    println!("task={task_name}, retries={retries}");
}
```

</details>

---

- اجعل `cargo fmt` و `cargo clippy -- -D warnings` عادة تلقائية، واستخدم **`#[expect(lint, reason = "...")]`** بدل `#[allow]` لتنظيف الكتم القديم تلقائيًا.
- استخدم **`fn main() -> ExitCode`** بدل `std::process::exit` لضمان تشغيل كل دوال `Drop` وتفريغ المخازن قبل الإنهاء.
- اقرأ أول خطأ في `rustc` وركّز على `help:`، واستخدم `dbg!(&x)` للاستعارة دون نقل الملكية، وأوامر `rust-lldb`/`rust-gdb` (`b`, `run`, `n`, `s`, `p`, `bt`, `frame variable`) للتنقيح العميق؛ وطبّق `clippy` و`rustfmt` على [`examples/level-01-log-scanner/`](../examples/level-01-log-scanner/) ومختبر البدء [`exercises/ex-01-ownership/`](../exercises/ex-01-ownership/).

**المصادر:** [The Rustc Book (Lint Levels & `expect`)](https://doc.rust-lang.org/rustc/lints/levels.html)، [Clippy Documentation](https://doc.rust-lang.org/clippy/)، توثيق [`std::process::ExitCode`](https://doc.rust-lang.org/std/process/struct.ExitCode.html)، [Rust Debugging Guide (`rust-lldb`/`rust-gdb`)](https://doc.rust-lang.org/rustc/codegen-options/index.html#debuginfo)، [Rustlings](https://rustlings.rust-lang.org/) | **السابق:** [1.6 السلاسل النصية (`UTF-8`) ومسارات نظام التشغيل (`OsStr`, `Path`)](06-utf8-strings-and-os-paths.md) | **التالي:** [1.8 التباين والتوريث الفرعي لمدد الصلاحية (`Lifetime Subtyping & Variance`)](08-lifetime-variance.md)
