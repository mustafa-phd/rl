# 1.7 أدوات اليوم الأول والتنقيح (`clippy`, `rustfmt`, `dbg!`, `lldb`/`gdb`)

مترجم Rust (`rustc`) ليس خصمك بل **أقوى أداة تنقيح لديك**؛ ومع اقترانه بـ **`rustfmt`** (تنسيق موحّد)، **`clippy`** (تحليل ساكن يكتشف الأخطاء المنطقية والأداء)، **`dbg!`** (فحص فوري للقيم مع اسم الملف والسطر)، و**`RUST_BACKTRACE`** مع **`lldb`/`gdb`**، تقلّ ساعات البحث عن الأخطاء من اليوم الأول.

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
// ❌ نسيان #[derive(Debug)] عند تمرير struct إلى dbg! أو {:?}
struct Packet {
    id: u16,
}

fn main() {
    let p = Packet { id: 7 };
    dbg!(p); // خطأ ترجمة E0277: `Packet` doesn't implement `Debug`
}
```

**لماذا يفشل؟** الماكرو `dbg!` (ومحدّد الطباعة `{:?}`) يشترط تطبيق السمة `std::fmt::Debug`، ولا يولّدها المترجم تلقائيًا حتى لا يُسرّب حقولًا سرية في السجلات دون إذنك. أضف `#[derive(Debug)]` فوق `struct Packet`.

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

> **الخطأ:** ترك `dbg!(secret_token)` في كود الإنتاج أو الاعتماد على `debug_assert!` للتحقق من مدخلات المستخدم.
> **التصحيح:** `dbg!` يطبع على `stderr` دائمًا حتى في `release`، و`debug_assert!` يُحذف تمامًا في `release`؛ استخدم `assert!` أو `Result` للتحقق الأمني من المدخلات، وأزل `dbg!` قبل الدمج.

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

اكتب هيكلًا `#[derive(Debug)] struct Task { id: u32, retries: u8 }` ودالة `next_retry(task: &mut Task) -> Result<u8, &'static str>` تزيد `retries` بمقدار 1 إن كان أقل من `3` وتعيد `Ok(task.retries)` (مع فحص القيمة بـ `dbg!(&task)` دون نقل الملكية)، وإلا تعيد `Err("max retries reached")`. اختبرها في `main`.

<details>
<summary>الحل المقترح</summary>

```rust
#[derive(Debug)]
struct Task {
    id: u32,
    retries: u8,
}

fn next_retry(task: &mut Task) -> Result<u8, &'static str> {
    if task.retries >= 3 {
        return Err("max retries reached");
    }
    task.retries += 1;
    let _ = dbg!(&task); // استعارة فقط للحفاظ على صلاحية task
    Ok(task.retries)
}

fn main() {
    let mut t = Task { id: 1, retries: 2 };
    assert_eq!(next_retry(&mut t), Ok(3));
    assert_eq!(next_retry(&mut t), Err("max retries reached"));
    println!("task id={} done", t.id);
}
```

</details>

---

- اجعل `cargo fmt` و `cargo clippy -- -D warnings` عادة تلقائية منذ اليوم الأول.
- اقرأ أول خطأ في `rustc` وركّز على `help:`، واستخدم `rustc --explain EXXXX` لفهم القاعدة الجذرية.
- استخدم `dbg!(&x)` للاستعارة دون نقل الملكية، و`RUST_BACKTRACE=1` عند أي `panic!`, و`rust-lldb`/`rust-gdb` للتنقيح العميق.

**المصادر:** [The Rustc Book](https://doc.rust-lang.org/rustc/)، [Clippy Documentation](https://doc.rust-lang.org/clippy/)، [Rust Debugging Guide (`rust-lldb`/`rust-gdb`)](https://doc.rust-lang.org/rustc/codegen-options/index.html#debuginfo)، [Rustlings](https://rustlings.rust-lang.org/) | **التالي:** [2.1 الهياكل، التعدادات، والأنواع الجبرية](../level-02-domain-and-abstractions/01-structs-enums-and-adts.md)
