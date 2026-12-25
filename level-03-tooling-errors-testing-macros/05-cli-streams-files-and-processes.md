# 3.5 سطر الأوامر، التدفقات، الملفات، العمليات، و `Serde`

برامج الأنظمة الحقيقية تتفاعل مع البيئة عبر 5 ركائز: قراءة الوسيطات والمتغيرات (**`std::env`** و **`clap`**)، الإدخال/الإخراج المخزَّن مؤقتًا (**`BufReader`/`BufWriter`**)، نظام الملفات (**`std::fs`**)، تشغيل العمليات الفرعية وربط الأنابيب (**`std::process::Command`**)، والتسلسل الآمن للبيانات (**`serde`** لـ JSON/TOML/Postcard وبدائل ثنائية مُصانة مثل `rkyv`/`borsh`).

**خريطة الدرس:** نبدأ من الصفر بلبنات التدفقات (`BufRead`/`Write` و `io::Result`) ثم نطبّقها في **مثال عملي** مع `Command`، ثم نشرح القراءة الصفرية التخصيص بـ `read_line`، ونقارن أدوات `I/O` والعمليات و `Serde` ونظافة عمليات نظام التشغيل.

## لبنات التدفقات والإدخال/الإخراج (`<R: BufRead, W: Write>`، `io::Result<T>`، و `&input[..]`)

لماذا نصمّم دوال معالجة السجلات في Rust فوق سمتَي **`BufRead`** و **`Write`** بدل ربطها مباشرةً بـ `File` أو `stdin`؟ لأن السمات تفصل منطق المعالجة عن مصدر البايتات، فتعمل الدالة نفسها في الإنتاج على ملفات جيجابايت دون تحميلها في الذاكرة، وتُختبَر في ثوانٍ على شريحة بايتات محلية بلا ملفات مؤقتة. ثبّت هذه القواعد الأربع قبل المثال العملي:

- **`fn filter_lines<R: BufRead, W: Write>(reader: R, mut writer: W, needle: &str) -> io::Result<usize>`:** معاملا نوع عامّان بقيود سمات I/O: يقبل `R` أي قارئ مخزَّن (`BufReader<File>` أو `BufReader<&[u8]>`) ويقبل `W` أي كاتب (`BufWriter<Vec<u8>>` أو `stdout`)؛ وكلمة `mut writer` محلية لجسم الدالة ولا تغيّر التوقيع الخارجي.
- **`io::Result<T>` (مثل `io::Result<usize>`):** اسم بديل (Type Alias) لـ `std::result::Result<T, std::io::Error>`؛ إرجاعه من دوال التدفقات مثل `filter_lines` يسمح باستعمال `?` مباشرةً لانتشار أخطاء الإدخال/الإخراج والعمليات الفرعية إلى المستدعي.
- **`BufReader::new(&input[..])`:** `input` نوعه `&[u8; N]` (مرجع مصفوفة ثابتة لا يطبّق `Read` مباشرةً)، بينما الشريحة **`&[u8]`** تطبّق `Read`؛ اللاحقة `[..]` تحوّله إلى شريحة `&[u8]` جاهزة للاختبار في الذاكرة.
- **`let line = line?;` و `writeln!(writer, "{line}")?;`:** المكرّر `reader.lines()` يُنتج `io::Result<String>` لكل سطر (لأن قراءة I/O قد تفشل بأي لحظة)؛ يُفكّ `?` القيمة أو يُعيد الخطأ، وتعمل `writeln!` مع أي نوع يطبّق `std::io::Write`.

## مثال عملي (1): تصفية تدفق عبر `BufRead` و `Write`

نبدأ أولًا بخطوة مركّزة تقرأ شريحة بايتات في الذاكرة (`&input[..]`) سطرًا بسطر عبر `BufReader` دون فتح أي ملف حقيقي، لنرى كيف يحوّل `BufRead` أي مصدر بايتات إلى تدفق أسطر قابل للاختبار:

```rust
use std::io::{BufRead, BufReader};

let input = b"INFO ok\nERROR disk full\nERROR timeout\n";
let reader = BufReader::new(&input[..]);
let mut matched = 0usize;
for line in reader.lines() {
    if line.expect("سطر UTF-8 صالح").contains("ERROR") {
        matched += 1;
    }
}
assert_eq!(matched, 2);
println!("matched={matched}");
// matched=2
```

الآن نُعمّم الفكرة نفسها داخل دالة عامة `filter_lines<R: BufRead, W: Write>` تستخدم `io::Result<usize>` و `?` وتفرّغ الكاتب بـ `writer.flush()?`، فتعمل الشيفرة نفسها مع ملف حقيقي أو `stdin` أو `Vec<u8>` في الذاكرة دون تعديل سطر واحد:

```rust
use std::io::{self, BufRead, BufReader, BufWriter, Write};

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

let input = b"INFO ok\nERROR disk full\nERROR timeout\n";
let mut out = Vec::new();
let matched = filter_lines(BufReader::new(&input[..]), BufWriter::new(&mut out), "ERROR")
    .expect("تصفية التدفق في الذاكرة لا تفشل");
assert_eq!(matched, 2);
println!("matched={matched}");
// matched=2
```

## مثال عملي (2): تشغيل عملية فرعية بأمان عبر `Command`

تمرير اسم البرنامج ووسيطاته عبر `Command::new` يستدعي نظام التشغيل مباشرةً دون `sh -c` فيمنع حقن الأوامر (**Shell Injection**)، وتقرأ `std::env::var_os` متغيرات البيئة بأمان:

```rust
use std::process::{Command, Stdio};

// ملاحظة منصة: `true` أداة قياسية على Unix
let status = Command::new("true").stdin(Stdio::null()).status().unwrap();
assert!(status.success());
println!("exit_ok={} | env_set={}", status.success(), std::env::var_os("PATH").is_some());
// exit_ok=true | env_set=true
```

### 1. القراءة الصفرية التخصيص عبر `BufRead::read_line` وإعادة استخدام المخزن (`buf.clear()`)

المكرّر `reader.lines()` مريح وممتاز للملفات الصغيرة، لكنه يخصّص **`String` جديدًا على الكومة (Heap) لكل سطر** ثم يحرّره في نهاية الدورة! عند معالجة ملف سجلات يحوي 10 ملايين سطر، يُحدث هذا ضغطًا هائلًا على مخصّص الذاكرة. البديل الإنتاجي هو حلقة **`BufRead::read_line(&mut buf)`** مع إعادة استخدام `String` واحد عبر **`buf.clear()`** (التي تُصفّر الطول `len` إلى `0` مع **الاحتفاظ بالسعة `capacity`**، فلا يحدث أي تخصيص جديد بعد أطول سطر):

```rust
use std::io::{self, BufRead, BufReader, BufWriter, Write};

fn filter_lines_zero_alloc<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    needle: &str,
) -> io::Result<usize> {
    let mut buf = String::new(); // مخزن واحد يُعاد استخدامه لكل الأسطر
    let mut count = 0;

    while reader.read_line(&mut buf)? > 0 {
        // ✅ تجريد نهاية سطر واحدة بدقة (LF أو CRLF) بدل trim_end_matches التي تأكل `\r\r\n` بصمت!
        let line = buf.strip_suffix('\n').unwrap_or(&buf);
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.contains(needle) {
            writeln!(writer, "{line}")?;
            count += 1;
        }
        buf.clear(); // صفّر الطول واحتفظ بالسعة (capacity) دون إعادة تخصيص!
    }
    writer.flush()?;
    Ok(count)
}

let input = b"INFO ok\nERROR disk full\r\nERROR forged\r\r\n";
let mut out = Vec::new();
let matched =
    filter_lines_zero_alloc(BufReader::new(&input[..]), BufWriter::new(&mut out), "ERROR")
        .unwrap();
assert_eq!(matched, 2);
// لاحظ: حُذفت `\r\n` النهائية فقط بينما بقيت `\r` الداخلية مكشوفة ولم تُبتلع بصمت
assert_eq!(String::from_utf8(out).unwrap(), "ERROR disk full\nERROR forged\r\n");
```

- **لماذا لا نستخدم `trim_end_matches(&['\r', '\n'][..])`؟** لأنها تحذف **كل** محارف `\r` و `\n` المتتالية في نهاية السطر بشراهة؛ فتبتلع تسلسلات مثل `\r\r\n` بصمت (ما يفتح باب التلاعب بالسجلات `Log Injection` أو اختلاف تأطير البروتوكولات). استخدام `strip_suffix('\n')` ثم `strip_suffix('\r')` يجرّد نهاية سطر واحدة فقط بدقة.

#### القراءة المقيَّدة الحجم والآمنة لنهايات `CRLF` (`read_until` + `take(max_line_bytes + 2)`)

في السجلات الخام قد تمرّ بايتات ليست `UTF-8` صالحة (فتُفشل `read_line`) أو يصل تدفق ضخم بلا `\n` ليستنفد الذاكرة (**OOM DoS**). لتفادي الخطرَين، اقرأ بايتات خامًا بـ `read_until(b'\n', &mut buf)` بعد تقييد القارئ بـ **`(&mut reader).take(max_line_bytes + 2)`** (كما في حزمة `bounded-io-primitives`).

لماذا **`+ 2`**؟ لأن سطرًا صالحًا بطول `max_line_bytes` بالضبط ينتهي ببايتَين (`\r\n`)؛ فالتوقّف عند `+ 1` يبتر `\n` ويرفض السطر خطأً، بينما `+ 2` يسمح بتجريد `\n` (و`\r` عند وجود `\n` فقط) ثم رفض ما يتجاوز `max_line_bytes`:

```rust
use std::io::{BufRead, BufReader, Read};

let (mut r, mut buf, max) = (BufReader::new(&b"12345\r\n"[..]), Vec::new(), 5);
(&mut r).take((max + 2) as u64).read_until(b'\n', &mut buf).unwrap();
let line = buf.strip_suffix(b"\n").map_or(buf.as_slice(), |s| s.strip_suffix(b"\r").unwrap_or(s));
assert!(line.len() <= max && line == b"12345");
```

بالمقابل، انتبه إلى الخطأ الشائع التالي داخل حلقة `read_line` عند نسيان تفريغ المخزن بين الأسطر:

```rust
// ❌ [runtime] نسيان `buf.clear()` داخل حلقة `read_line` يراكم الأسطر السابقة ويُفسد المطابقة والذاكرة!
use std::io::{BufRead, BufReader};

let input = b"ERROR first\nINFO second\n";
let mut reader = BufReader::new(&input[..]);
let mut buf = String::new();
let mut matched = 0;

while reader.read_line(&mut buf).unwrap() > 0 {
    if buf.contains("ERROR") {
        matched += 1;
    }
    // ❌ نسينا `buf.clear()`! في الدورة الثانية يصبح `buf` = "ERROR first\nINFO second\n" فيطابق خطأً!
}
assert_eq!(matched, 1, "نسيان buf.clear() جعل السطر INFO يطابق ERROR أيضًا (matched={matched})!");
```

### 2. مقارنة استراتيجيات تمرير السمات: `<R: BufRead, W: Write>` مقابل `impl Write` مقابل `&mut dyn Write`

ستصادف في دوال I/O ثلاث صيغ لتمرير `Write` (مثل `filter_lines<R: BufRead, W: Write>` أعلاه و`emit_report(mut stdout: impl Write, ...)` أدناه)؛ اختيار الصيغة الصحيحة يوازن بين الأداء، مرونة وقت التشغيل، وحجم الملف التنفيذي:

| الصيغة | نوع التوزيع | متى تختارها؟ | القيد أو المفاضلة |
| --- | --- | --- | --- |
| **`fn f<R: BufRead, W: Write>(r: R, w: W)`** | **ساكن (Static / Monomorphized)** | عندما تحتاج **تحديد النوع صراحةً بـ Turbofish** (`f::<BufReader<File>, _>`) أو ربط معاملَين بنفس النوع `<W: Write>(a: W, b: W)` | يولّد نسخة كود آلة لكل تركيبة أنواع مختلفة |
| **`fn f(mut w: impl Write)`** | **ساكن (Static)** — اختصار لنوع عام مجهول | واجهات نظيفة لا تحتاج Turbofish؛ وفي `emit_report(stdout: impl Write, stderr: impl Write)` يسمح بـ **نوعين مختلفين** تلقائيًا | لا يمكن للمستدعي تمرير Turbofish، ولا يمكن إرجاع نوعين مختلفين من دالة واحدة |
| **`fn f(w: &mut dyn Write)`** | **ديناميكي (Dynamic / vtable)** | عندما يُحدَّد المخرج **وقت التشغيل** (مثل `--output file.txt` مقابل `stdout`) أو لتقليل حجم الملف التنفيذي وزمن الترجمة | قفزة `vtable` طفيفة (ضئيلة جدًا مقارنة بزمن I/O الفعلي) |

```rust
use std::io::{self, Write};

fn write_audit(sink: &mut dyn Write, msg: &str) -> io::Result<()> {
    writeln!(sink, "AUDIT: {msg}")
}

let (mut file_buf, mut stdout_buf) = (Vec::new(), Vec::new());
let write_to_file = true; // قرار يُتخذ وقت التشغيل (مثل علم CLI)
let target: &mut dyn Write = if write_to_file { &mut file_buf } else { &mut stdout_buf };
write_audit(target, "login_ok").unwrap();
assert_eq!(file_buf, b"AUDIT: login_ok\n");
assert!(stdout_buf.is_empty());
```

### واجهة CLI احترافية بـ `clap` + تسلسل بـ `serde` (JSON / TOML / Postcard)

بدل تحليل معاملات سطر الأوامر يدويًا عبر `std::env::args()`، يحوّل ماكرو **`#[derive(Parser)]`** في حزمة `clap` حقول هيكل عادي إلى خيارات مُحقَّقة الأنواع مع رسالة `--help` وإصدار `--version` تلقائيًا، بينما يفصل **`serde`** (`Serialize` و `Deserialize`) بنية البيانات عن صيغة الإخراج حتى تُسلسل الهيكل نفسه إلى JSON أو TOML أو Postcard دون تكرار منطق التحويل:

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
// نفس الهيكل يُحفظ بصيغ متعددة: serde_json::to_string(&r) أو toml::to_string(&r) أو postcard::to_allocvec(&r)
```

> **تطبيق عملي قابل للتشغيل:** شغّل أداة CLI الكاملة بـ `clap` و `BufReader`/`BufWriter` و `serde_json` في [`level-03-cli/src/main.rs`](../examples/level-03-cli/src/main.rs):
> ```bash
> cargo run --manifest-path examples/Cargo.toml -p level-03-cli -- --help
> printf 'INFO ok\nERROR disk full\n' | cargo run --manifest-path examples/Cargo.toml -p level-03-cli -- --pattern ERROR --json
> ```

> **مختبر بداية عملي (`Starter Lab`):** طبّق `extract_tagged_records` مع `flush()` و `write_pipeline_summary` لفصل `stdout`/`stderr` وإرجاع `ExitCode` في [`ex-03-errors-and-macros`](../exercises/ex-03-errors-and-macros/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros`.

### خطأ قريب (Near-Miss)

تعمل سمة `std::io::Write` على مستوى **بايتات خام (`&[u8]`)** وليس نصوص UTF-8 (`&str`)، لأن التدفقات والملفات قد تحمل بيانات ثنائية غير نصية. لذلك يرفض المترجم تمرير نص `&str` مباشرةً إلى `write_all` كما يظهر هنا:

```rust
use std::io::Write;

// ❌ تمرير `&str` بدل `&[u8]` إلى `Write::write_all`
let mut buf = Vec::new();
// خطأ ترجمة error[E0308] (mismatched types): الدالة write_all تتوقع &[u8] وليس &str
let _ = buf.write_all("HEADER"); // استخدم b"HEADER" أو "HEADER".as_bytes()
```

**لماذا يفشل؟** سمة `std::io::Write` تتعامل مع **بايتات خام (`&[u8]`)** وليس نصوصًا (`&str`)؛ يجب تحويل النص بـ `.as_bytes()` أو استخدام حرفية البايت `b"HEADER"` أو `write!(buf, "HEADER")`.

## مقارنة أدوات I/O والعمليات والتسلسل

| الحاجة | الأداة المناسبة | السبب والحدّ |
| --- | --- | --- |
| **قراءة/كتابة ملف كامل صغير** | `std::fs::read` / `read_to_string` / `write` | سطر واحد؛ لكن لا تستخدمه لملفات ضخمة (جيجابايت) حتى لا تستنفد الذاكرة |
| **قراءة/كتابة سطر بسطر أو ملف ضخم** | **`BufReader`** / **`BufWriter`** | يجمع آلاف الاستدعاءات في Syscall واحد (تسريع 10×–100×!) |
| **وسيطات سطر الأوامر** | `std::env::args_os()` (بسيط) / **`clap`** (إنتاجي) | `clap` يولّد `--help`، التحقق من الأنواع، والإكمال التلقائي تلقائيًا |
| **تشغيل أوامر خارجية وربط أنابيب** | **`Command::new(prog).arg(...)`** + `Stdio::piped()` | يستدعي `execve` مباشرة **دون `sh -c`** فيمنع ثغرات **Command Injection** |
| **تبادل البيانات (`serde` والبدائل الثنائية)** | **JSON** (ويب) / **TOML** (إعدادات) / **`postcard`** أو **`rkyv`** أو **`borsh`** (ثنائي) | يفصل البنية عن صيغة الترميز: اختر `postcard` المدمج لـ `serde`/`no_std`، أو `rkyv` لفك التسلسل الصفري النسخ، أو `borsh` للترميز الحتمي؛ وتجنّب **`bincode`** (**`RUSTSEC-2025-0141`** — توقّف تطويره في ديسمبر 2025)، مع تقييد حجم التخصيص دائمًا لمدخلات غير موثوقة لمنع OOM DoS |

## نظافة عمليات نظام التشغيل (OS Process Hygiene)

أداة CLI الاحترافية تفصل **البيانات الصافية على `stdout`** عن **رسائل التشخيص والأخطاء على `stderr`**، وتُرجع **رمز خروج صريحًا** (`0` للنجاح وغير صفري للفشل) حتى تعمل بسلاسة داخل أنابيب Unix (`|`) ونصوص الأتمتة.

- **`stdin` / `stdout` / `stderr`:** اطبع المخرجات القابلة للتحليل (مثل JSON) على `stdout` (`println!`)، ووجّه التحذيرات والأخطاء فقط إلى `stderr` (`eprintln!`).
- **معالجة `BrokenPipe` (`SIGPIPE`):** عند تمرير مخرجات أداتك عبر أنبوب يغلق القراءة مبكرًا (مثل `my-cli | head -n 5`)، تُعيد الكتابة إلى `stdout` الخطأ `io::ErrorKind::BrokenPipe` (بينما ينهار `println!` بـ `panic!`). اكتب عبر `writeln!(stdout.lock(), ...)` وعالج `Err(e) if e.kind() == io::ErrorKind::BrokenPipe` بالخروج النظيف برمز **`ExitCode::SUCCESS` (`0`)**.
- **الكتابة الذرّية للملفات (`Atomic File Writes`):** لا تستبدل ملفًا حرجًا بـ `fs::write` مباشرةً لأنه يفرّغ الملف أولًا فيتركه تالفًا عند أي انقطاع؛ بدلًا من ذلك أنشئ ملفًا مؤقتًا **في نفس المجلد** (نفس نظام الملفات)، اكتب ثم استدعِ `flush()` و **`file.sync_all()`** (`fsync` للملف)، ثم بدّله ذرّيًا بـ **`std::fs::rename(tmp_path, target_path)`**، وأخيرًا استدعِ **`File::open(parent_dir)?.sync_all()?`** (`fsync` للمجلد الأب) لضمان بقاء قيد المجلد بعد انقطاع الكهرباء على Unix.
- **رموز الخروج (`ExitCode`):** أعِد `ExitCode::SUCCESS` (`0`) عند النجاح، و`ExitCode::FAILURE` (`1`) أو رمزًا مخصصًا عند الخطأ (تعتمد عليه السكربتات عبر `&&` و `$?`).
- **البيئة والأذونات:** اقرأ الأسرار من متغيرات البيئة (`std::env::var_os`) بدل وسيطات سطر الأوامر المكشوفة في `ps`، وعالج `io::ErrorKind::PermissionDenied` برسالة واضحة على `stderr`.

```text
  stdin / File ──► BufReader (read_line + buf.clear())
                         │
                         ├──► stdout (JSON / بيانات صافية) ──► flush() ──► `| jq`
                         ├──► stderr (تحذيرات وأخطاء تشخيصية فقط)
                         └──► ExitCode (0 نجاح / 1 فشل؛ BrokenPipe -> 0 نظيف)
```

يطبّق المثال التالي هذا الفصل عمليًا بين مخرجات `stdout` الصافية وتحذيرات `stderr`:

```rust
use std::io::Write;
use std::process::ExitCode;

// ✅ البيانات الصافية على stdout والتشخيص على stderr → يعمل بأمان مع `| jq`
fn emit_report(
    mut stdout: impl Write,
    mut stderr: impl Write,
) -> ExitCode {
    let _ = writeln!(stderr, "WARN: skipped 1 malformed line");
    let _ = writeln!(stdout, r#"{{"matched":2}}"#);
    ExitCode::SUCCESS
}

let (mut out, mut err) = (Vec::new(), Vec::new());
let code = emit_report(&mut out, &mut err);
assert_eq!(code, ExitCode::SUCCESS);
assert!(std::str::from_utf8(&out).unwrap().starts_with('{')); // JSON صافٍ جاهز للأنبوب
```

بالمقابل، يوضح المثال القريب التالي كيف يُفسد خلط التحذيرات مع مخرجات `stdout` أدوات التحليل في الأنابيب مثل `jq`:

```rust
// ❌ [runtime] طباعة التحذيرات إلى stdout (مثل println!) تُفسد الأنابيب مثل `| jq`
use std::io::Write;

let mut stdout = Vec::new();
writeln!(stdout, "WARN: skipped 1 malformed line").unwrap(); // تلوّث stdout!
writeln!(stdout, r#"{{"matched":2}}"#).unwrap();
let payload = std::str::from_utf8(&stdout).unwrap();
assert!(payload.starts_with('{'), "انكسر محلّل JSON/jq بسبب طباعة التحذير على stdout!");
```

## لماذا يعمل هكذا ومتى يتوقف؟

- **منع OS Command Injection و Argument Injection:** استخدام `Command::new("grep").arg(user_input)` بدل `sh -c` يمنع حقن أوامر الصدفة (`; rm -rf /`)، لكنه **لا يمنع وحده ثغرة حقن الوسيطات (`Argument Injection`)** إذا مرّر المهاجم قيمة تبدأ بشرطة مثل `"--file=/etc/passwd"` أو `"-f"`! القاعدة الأمنية الإلزامية: مرّر دائمًا الفاصل **`"--"`** قبل أي وسيط موضعي غير موثوق (`Command::new("grep").arg("--").arg(user_pattern).arg(user_path)`).
- **ثغرة ملفات `.bat`/`.cmd` على Windows (`CVE-2024-24576` — BatBadBut):** على Windows يستدعي تشغيل ملفات `.bat`/`.cmd` مترجم `cmd.exe` ضمنيًا مما أتاح حقن أوامر عبر الوسيطات؛ عالجتها Rust بتشديد الهروب والرفض في **Rust 1.77.2** ثم تحصين إضافي في **Rust 1.81.0** — ومع ذلك تجنّب تشغيل سكربتات batch بمدخلات غير موثوقة.

### تفادي الـ Deadlock في الأنابيب (`Stdio::piped()` مقابل إعادة التوجيه عبر ملف)

مخزن أنبوب النواة محدود (~64 KiB). فإذا كتبت حمولة ضخمة (مثل 256 KiB إلى `cat`) في `child.stdin` *قبل* استدعاء `child.wait_with_output()`، سيعلق الأب والابن في **Deadlock**؛ لأن `wait_with_output()` لا يبدأ تفريغ `stdout`/`stderr` إلا بعد انتهاء الكتابة بينما تمتلئ قناة المخرجات وتوقف العملية الفرعية.

لحل المشكلة على **خيط واحد متزامن** دون أي Deadlock، نكتب الحمولة أولًا في ملف مؤقت ثم نُعيد مؤشر القراءة لبدايته ونمرّره إلى العملية الفرعية عبر **`Stdio::from(file)`**، ثم نستدعي `output()` ليقرأ الابن من الملف مباشرةً بينما نلتقط مخرجاته بالكامل.

أما إذا احتجت لتدفق مباشر عبر `Stdio::piped()` دون ملف وسيط، فستتعلم فصل الكتابة في خيط محصور بـ `std::thread::scope` في [4.1 الخيوط والقنوات](../level-04-concurrency-and-tokio/01-threads-channels-and-sync.md) أو عبر `tokio::process` في [4.5 أنماط Tokio](../level-04-concurrency-and-tokio/05-tokio-runtime-patterns-and-pitfalls.md):

```rust
use std::fs::{self, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::process::{Command, Stdio};

fn feed_through_cat_via_file(payload: &[u8]) -> io::Result<Vec<u8>> {
    // ملاحظة منصة: `cat` أداة قياسية على Unix
    let path = std::env::temp_dir().join(format!("rl-pipe-demo-{}.bin", std::process::id()));
    let mut input_file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&path)?;
    input_file.write_all(payload)?;
    input_file.seek(SeekFrom::Start(0))?;

    let output = Command::new("cat")
        .stdin(Stdio::from(input_file)) // يقرأ الابن من ملف لا من أنبوب 64 KiB ← بلا Deadlock!
        .stdout(Stdio::piped())
        .output();
    let _ = fs::remove_file(&path);
    let output = output?;

    assert!(output.status.success());
    Ok(output.stdout)
}

let big = vec![b'x'; 256 * 1024]; // أكبر بكثير من مخزن الأنبوب (64 KiB) — بلا Deadlock!
let echoed = feed_through_cat_via_file(&big).unwrap();
assert_eq!(echoed.len(), big.len());
```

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

println!("{}", String::from_utf8(write_msg().unwrap()).unwrap());
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`rust-io`**.
صحيح أن `BufWriter::drop` يحاول تفريغ المخزن تلقائيًا، لكن `Drop` **لا يستطيع إرجاع `Result`** فيتجاهل أخطاء القرص الممتلئ بصمت! استدعاء `w.flush()?` صراحةً يضمن التقاط أي خطأ I/O.

</details>

## تحدي

اكتب دالة `count_non_empty<R: BufRead>(reader: R) -> io::Result<usize>` تعدّ الأسطر غير الفارغة (بعد `trim()`) من أي تدفق `BufRead` دون تحميل الملف كله في الذاكرة، واختبرها على `b"a\n  \nb\n\nc\n"`.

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

let sample = b"a\n  \nb\n\nc\n";
let n = count_non_empty(BufReader::new(&sample[..])).unwrap();
assert_eq!(n, 3);
println!("non_empty={n}");
// non_empty=3
```

</details>

---

- صمّم دوال I/O بسمتَي `BufRead` و `Write`، واستخدم حلقة `read_line(&mut buf)` + `buf.clear()` بدل `reader.lines()` للملفات الضخمة؛ واختر بين `<R, W>` و`impl Write` و`&mut dyn Write` حسب الحاجة للـ Turbofish أو اختيار المخرج وقت التشغيل.
- مرّر الوسيطات دائمًا عبر `Command::new(prog).arg(...)` ولا تستخدم `sh -c` مع مدخلات المستخدم أبدًا.
- استخدم `clap` لواجهات CLI و `serde` مع JSON/TOML أو البدائل الثنائية المُصانة (`postcard`/`rkyv`/`borsh`) بدل `bincode` المتوقف (`RUSTSEC-2025-0141`).

**المصادر:** [توثيق `std::io`](https://doc.rust-lang.org/std/io/index.html) و [`std::process::Command`](https://doc.rust-lang.org/std/process/struct.Command.html)، [The Rust Reference (Trait objects, `impl Trait`)](https://doc.rust-lang.org/reference/)، [Effective Rust (Item 12–13)](https://effective-rust.com/)، [Rust for Rustaceans (Ch. 2)](https://rust-for-rustaceans.com/)، [`clap` Docs](https://docs.rs/clap/)، [`serde.rs`](https://serde.rs/)، [RustSec Advisory Database](https://rustsec.org/) | **السابق:** [3.4 الماكروز التصريحية والإجرائية](04-macros-declarative-and-procedural.md) | **التالي:** [3.6 النشر على `Crates.io` والإصدارات الدلالية (`SemVer`)](06-publishing-crates-and-semver.md) | **الدليل:** [دليل المستوى](./README.md)
