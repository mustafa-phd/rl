# 3.5 سطر الأوامر، التدفقات، الملفات، العمليات، و `Serde`

برامج الأنظمة الحقيقية تتفاعل مع البيئة عبر 5 ركائز: قراءة الوسيطات والمتغيرات (**`std::env`** و **`clap`**)، الإدخال/الإخراج المخزَّن مؤقتًا (**`BufReader`/`BufWriter`**)، نظام الملفات (**`std::fs`**)، تشغيل العمليات الفرعية وربط الأنابيب (**`std::process::Command`**)، والتسلسل الآمن للبيانات (**`serde`** لـ JSON/TOML/Bincode).

## مثال عملي

```rust
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::process::{Command, Stdio};

// 1) معالجة تدفق (Stream) عبر BufRead/Write: تعمل مع ملف أو stdin أو شريحة بايتات في الاختبارات!
fn filter_lines<R: BufRead, W: Write>(reader: R, mut writer: W, needle: &str) -> io::Result<usize> {
    let mut count = 0;
    for line in reader.lines() {
        let line = line?;
        if line.contains(needle) {
            writeln!(writer, "{line}")?;
            count += 1;
        }
    }
    writer.flush()?; // مهم مع BufWriter لضمان تفريغ البايتات المتبقية
    Ok(count)
}

fn main() -> io::Result<()> {
    // اختبار التدفق بذاكرة محلية (Cursor/Slice) بلا ملفات مؤقتة
    let input = b"INFO ok\nERROR disk full\nERROR timeout\n";
    let mut out = Vec::new();
    let matched = filter_lines(BufReader::new(&input[..]), BufWriter::new(&mut out), "ERROR")?;
    assert_eq!(matched, 2);

    // 2) تشغيل عملية فرعية بأمان عبر Command (تمرير الوسيطات كمصفوفة يمنع Shell Injection!)
    let status = Command::new("true") // برنامج قياسي على Unix يعيد كود خروج 0
        .stdin(Stdio::null())
        .status()?;
    println!("matched={matched} | exit_ok={} | env_set={}", status.success(), std::env::var_os("PATH").is_some());
    Ok(())
}
```

### واجهة CLI احترافية بـ `clap` + تسلسل بـ `serde` (JSON / TOML / Bincode)

```rust
// [خارجي: يتطلب clap = { version = "4", features = ["derive"] } و serde = { version = "1", features = ["derive"] } و serde_json]
use clap::Parser;
use serde::{Deserialize, Serialize};

#[derive(Parser)]
#[command(version, about = "أداة تحليل سجلات سريعة")]
struct Cli {
    #[arg(short, long)]
    input: std::path::PathBuf,
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Serialize, Deserialize)]
struct Report { matched: usize, status: String }
// نفس الهيكل يُحفظ بصيغ متعددة: serde_json::to_string(&r) أو toml::to_string(&r) أو bincode::serialize(&r)
```

> **تطبيق عملي قابل للتشغيل:** شغّل أداة CLI الكاملة بـ `clap` و `BufReader`/`BufWriter` و `serde_json` في [`level-03-cli/src/main.rs`](../examples/level-03-cli/src/main.rs):
> ```bash
> cargo run --manifest-path examples/Cargo.toml -p level-03-cli -- --help
> printf 'INFO ok\nERROR disk full\n' | cargo run --manifest-path examples/Cargo.toml -p level-03-cli -- --pattern ERROR --json
> ```

> **مختبر بداية عملي (`Starter Lab`):** طبّق `filter_lines` مع `flush()` و `emit_report` لفصل `stdout`/`stderr` وإرجاع `ExitCode` في [`ex-03-errors-and-macros`](../exercises/ex-03-errors-and-macros/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros`.

### خطأ قريب (Near-Miss)

```rust
use std::io::Write;

// ❌ تمرير `&str` بدل `&[u8]` إلى `Write::write_all`
fn write_header(buf: &mut Vec<u8>) {
    // خطأ ترجمة error[E0308] (mismatched types): الدالة write_all تتوقع &[u8] وليس &str
    let _ = buf.write_all("HEADER"); // استخدم b"HEADER" أو "HEADER".as_bytes()
}

fn main() {}
```

**لماذا يفشل؟** سمة `std::io::Write` تتعامل مع **بايتات خام (`&[u8]`)** وليس نصوصًا (`&str`)؛ يجب تحويل النص بـ `.as_bytes()` أو استخدام حرفية البايت `b"HEADER"` أو `write!(buf, "HEADER")`.

## مقارنة أدوات I/O والعمليات والتسلسل

| الحاجة | الأداة المناسبة | السبب والحدّ |
| --- | --- | --- |
| **قراءة/كتابة ملف كامل صغير** | `std::fs::read` / `read_to_string` / `write` | سطر واحد؛ لكن لا تستخدمه لملفات ضخمة (جيجابايت) حتى لا تستنفد الذاكرة |
| **قراءة/كتابة سطر بسطر أو ملف ضخم** | **`BufReader`** / **`BufWriter`** | يجمع آلاف الاستدعاءات في Syscall واحد (تسريع 10×–100×!) |
| **وسيطات سطر الأوامر** | `std::env::args_os()` (بسيط) / **`clap`** (إنتاجي) | `clap` يولّد `--help`، التحقق من الأنواع، والإكمال التلقائي تلقائيًا |
| **تشغيل أوامر خارجية وربط أنابيب** | **`Command::new(prog).arg(...)`** + `Stdio::piped()` | يستدعي `execve` مباشرة **دون `sh -c`** فيمنع ثغرات **Command Injection** |
| **تبادل البيانات (`serde`)** | **JSON** (واجهات ويب) / **TOML** (إعدادات) / **Bincode** (ثنائي فائق السرعة) | فصل كامل بين بنية البيانات (`struct`) وصيغة الترميز |

## نظافة عمليات نظام التشغيل (OS Process Hygiene)

أداة CLI الاحترافية تفصل **البيانات الصافية على `stdout`** عن **رسائل التشخيص والأخطاء على `stderr`**، وتُرجع **رمز خروج صريحًا** (`0` للنجاح وغير صفري للفشل) حتى تعمل بسلاسة داخل أنابيب Unix (`|`) ونصوص الأتمتة.

- **`stdin` / `stdout` / `stderr`:** اطبع المخرجات القابلة للتحليل (مثل JSON) على `stdout` (`println!`)، ووجّه التحذيرات والأخطاء فقط إلى `stderr` (`eprintln!`).
- **رموز الخروج (`ExitCode`):** أعِد `ExitCode::SUCCESS` (`0`) عند النجاح، و`ExitCode::FAILURE` (`1`) أو رمزًا مخصصًا عند الخطأ (تعتمد عليه السكربتات عبر `&&` و `$?`).
- **البيئة والأذونات:** اقرأ الأسرار من متغيرات البيئة (`std::env::var_os`) بدل وسيطات سطر الأوامر المكشوفة في `ps`، وعالج `io::ErrorKind::PermissionDenied` برسالة واضحة على `stderr`.

```rust
use std::io::Write;
use std::process::ExitCode;

// ✅ البيانات الصافية على stdout والتشخيص على stderr → يعمل بأمان مع `| jq`
fn emit_report(mut stdout: impl Write, mut stderr: impl Write) -> ExitCode {
    let _ = writeln!(stderr, "WARN: skipped 1 malformed line");
    let _ = writeln!(stdout, r#"{{"matched":2}}"#);
    ExitCode::SUCCESS
}

fn main() {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = emit_report(&mut out, &mut err);
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(std::str::from_utf8(&out).unwrap().starts_with('{')); // JSON صافٍ جاهز للأنبوب
}
```

```rust
// ❌ [runtime] طباعة التحذيرات إلى stdout (مثل println!) تُفسد الأنابيب مثل `| jq`
use std::io::Write;

fn main() {
    let mut stdout = Vec::new();
    writeln!(stdout, "WARN: skipped 1 malformed line").unwrap(); // تلوّث stdout!
    writeln!(stdout, r#"{{"matched":2}}"#).unwrap();
    let payload = std::str::from_utf8(&stdout).unwrap();
    assert!(payload.starts_with('{'), "انكسر محلّل JSON/jq بسبب طباعة التحذير على stdout!");
}
```

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `Command::new("grep").arg(user_input)` آمن بينما `Command::new("sh").args(["-c", &format!("grep {user_input}")])` ثغرة خطيرة؟** الأول يمرّر `user_input` كوسيط واحد حرفي للبرنامج، أما الثاني فيُشغّل صدفة (`sh`) تفسّر `; rm -rf /` كأمر جديد (**OS Command Injection**)!
- **فخّ الـ Deadlock في الأنابيب (`Stdio::piped()`):** إذا أرسلت بيانات ضخمة إلى `child.stdin` قبل قراءة `child.stdout`، قد يمتلئ مخزن النواة (64KB) فيتوقف الأب والابن بانتظار بعضهما! استخدم `child.wait_with_output()` أو خيطًا منفصلًا للكتابة.

## خطأ شائع

> **الخطأ:** الكتابة داخل حلقة مباشرةً إلى `File` أو `stdout()` دون تغليفها بـ `BufWriter` أو `stdout().lock()`.
> **التصحيح:** كل `write()` على `File` غير مغلَّف يستدعي النواة (Syscall) فورًا؛ غلّف الملف بـ **`BufWriter::new(file)`** واقفل `stdout().lock()` للحصول على أداء أعلى بعشرات المرات.

## توقّع النتيجة

لماذا يجب استدعاء `writer.flush()?` صراحةً قبل انتهاء الدالة عند استخدام `BufWriter`؟

```rust
use std::io::{self, BufWriter, Write};

fn write_msg() -> io::Result<Vec<u8>> {
    let mut inner = Vec::new();
    {
        let mut w = BufWriter::new(&mut inner);
        w.write_all(b"rust-io")?;
        w.flush()?; // يلتقط أي خطأ كتابة بدل تجاهله الصامت في Drop!
    }
    Ok(inner)
}

fn main() {
    println!("{}", String::from_utf8(write_msg().unwrap()).unwrap());
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`rust-io`**.
صحيح أن `BufWriter::drop` يحاول تفريغ المخزن تلقائيًا، لكن `Drop` **لا يستطيع إرجاع `Result`** فيتجاهل أخطاء القرص الممتلئ بصمت! استدعاء `w.flush()?` صراحةً يضمن التقاط أي خطأ I/O.

</details>

## تحدي

اكتب دالة `count_non_empty<R: BufRead>(reader: R) -> io::Result<usize>` تعدّ الأسطر غير الفارغة (بعد `trim()`) من أي تدفق `BufRead` دون تحميل الملف كله في الذاكرة، واختبرها في `main` على `b"a\n  \nb\n\nc\n"`.

<details>
<summary>الحل المقترح</summary>

```rust
use std::io::{self, BufRead, BufReader};

fn count_non_empty<R: BufRead>(reader: R) -> io::Result<usize> {
    let mut count = 0;
    for line in reader.lines() {
        if !line?.trim().is_empty() {
            count += 1;
        }
    }
    Ok(count)
}

fn main() -> io::Result<()> {
    let sample = b"a\n  \nb\n\nc\n";
    let n = count_non_empty(BufReader::new(&sample[..]))?;
    assert_eq!(n, 3);
    println!("non_empty={n}");
    Ok(())
}
```

</details>

---

- صمّم دوال I/O بسمتَي `BufRead` و `Write` لتكون سريعة وقابلة للاختبار في الذاكرة دون ملفات حقيقية.
- مرّر الوسيطات دائمًا عبر `Command::new(prog).arg(...)` ولا تستخدم `sh -c` مع مدخلات المستخدم أبدًا.
- استخدم `clap` لواجهات CLI و `serde` لفصل نموذج البيانات عن صيغ JSON/TOML/Bincode.

**المصادر:** توثيق `std::io` و `std::process::Command`، `clap` Docs، `serde.rs` | **التالي:** [3.6 النشر على `Crates.io` والإصدارات الدلالية (`SemVer`)](06-publishing-crates-and-semver.md)
