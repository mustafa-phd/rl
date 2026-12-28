# 3.5 سطر الأوامر، التدفقات، الملفات، العمليات، و `Serde`

برامج الأنظمة الحقيقية تتفاعل مع البيئة عبر 5 ركائز: قراءة الوسيطات والمتغيرات (**`std::env`** و **`clap`**)، الإدخال/الإخراج المخزَّن مؤقتًا (**`BufReader`/`BufWriter`**)، نظام الملفات (**`std::fs`**)، تشغيل العمليات الفرعية (**`std::process::Command`**)، والتسلسل الآمن للبيانات (**`serde`** لصيغ التبادل النصية مثل JSON و TOML وصيغة Postcard وبدائل ثنائية مُصانة مثل `rkyv`/`borsh`).

**خريطة الدرس:** نبدأ بالتدفقات المخزَّنة (`BufRead` و `Write`)، ثم القراءة الصفرية التخصيص بـ `read_line` + `buf.clear()` وبدائية القراءة المقيّدة المشتركة (`bounded-io-primitives`)، ثم تشغيل العمليات الفرعية بـ `Command` ونظافة مخرجات `stdout`/`stderr`، ونختم بـ `clap` و `serde` وقسم متقدم اختياري لتفادي `Deadlock` في الأنابيب والكتابة الذرّية.

---

## مثال عملي: تصفية تدفق عبر `BufRead` و `Write`

**المشكلة في جملة:** نريد معالجة ملفات سجلات ضخمة دون تحميلها كلها في الذاكرة، واختبار المنطق نفسه في ثوانٍ على بايتات محلية بلا ملفات مؤقتة.

**تشبيه حسي واضح:** سمتا **`BufRead`** و **`Write`** تشبهان **صنبور مياه وأنبوب تصريف قياسيين**: لا تهمّ دالة التصفية هل يأتي الماء من خزان ضخم (`File`) أم من كوب اختبار صغير (`&[u8]`)؛ ويتوقف التشبيه عند استدعاء `flush()`، لأن `BufWriter` يحتفظ بآخر البايتات في مخزنه حتى تفرّغه صراحةً.

**كود قصير:**

```rust
use std::io::{self, BufRead, BufReader, BufWriter, Write};
fn filter_log<R: BufRead, W: Write>(r: R, mut w: W, pat: &str) -> io::Result<usize> {
    let mut n = 0;
    for line in r.lines() {
        let line = line?;
        if line.contains(pat) {
            writeln!(w, "{line}")?;
            n += 1;
        }
    }
    w.flush().map(|()| n)
}
let r = BufReader::new(&b"INFO ok\nERR disk\nERR net\n"[..]);
println!("n={}", filter_log(r, BufWriter::new(Vec::new()), "ERR").unwrap());
// n=2
```

**ما يحدث خطوة خطوة:**
1. **`io::Result<usize>`** هو اسم بديل لـ `Result<usize, io::Error>` يسمح بنشر أخطاء القراءة عبر `let line = line?;` وأخطاء الكتابة عبر `writeln!` دون إسقاط أي خطأ بصمت.
2. **`&b"..."[..]`** يحوّل مرجع المصفوفة `&[u8; N]` إلى شريحة `&[u8]` تطبّق `Read`، فيغلّفها `BufReader::new`.
3. **`w.flush().map(|()| n)`** يفرّغ مخزن `BufWriter` قبل الخروج ويلتقط أي خطأ كتابة بدل تجاهله الصامت في `Drop`.

### خطأ قريب: تمرير `&str` بدل `&[u8]` إلى `Write::write_all`

تعمل سمة `std::io::Write` على بايتات خام (`&[u8]`) لا نصوص بترميز `UTF-8`، لأن التدفقات قد تحمل بيانات ثنائية غير نصية:

```rust
use std::io::Write;

// ❌ تمرير `&str` بدل `&[u8]` إلى `Write::write_all`
let mut buf = Vec::new();
// خطأ ترجمة error[E0308] (mismatched types): الدالة write_all تتوقع &[u8] وليس &str
let _ = buf.write_all("HEADER"); // استخدم b"HEADER" أو "HEADER".as_bytes()
```

**لماذا يفشل؟** حوّل النص بـ `.as_bytes()` أو استخدم حرفية البايت `b"HEADER"` أو ماكرو `write!(buf, "HEADER")`.

---

## 1. القراءة الصفرية التخصيص عبر `read_line` وإعادة استخدام المخزن (`buf.clear()`)

**المشكلة في جملة:** المكرّر `reader.lines()` يخصّص `String` جديدًا على الكومة لكل سطر؛ ومع 10 ملايين سطر يضغط ذلك بشدة على مخصّص الذاكرة.

**تشبيه حسي واضح:** `read_line(&mut buf)` مع `buf.clear()` يشبه **استخدام دلو واحد تُفرغه بعد كل غرفة وتعيد ملأه** بدل شراء دلو جديد لكل سطر؛ ويتوقف التشبيه إذا نسيت `buf.clear()`، لأن `read_line` **يُلحق** السطر الجديد بنهاية المخزن ولا يستبدله!

**كود قصير:**

```rust,lib
use std::io::{self, BufRead, Write};
pub fn filter_zero_alloc<R: BufRead, W: Write>(mut r: R, mut w: W, q: &str) -> io::Result<usize> {
    let mut buf = String::new();
    let mut count = 0;
    while r.read_line(&mut buf)? > 0 {
        let line = buf.strip_suffix('\n').unwrap_or(&buf);
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.contains(q) {
            writeln!(w, "{line}")?;
            count += 1;
        }
        buf.clear(); // يصفّر الطول ويحتفظ بالسعة (capacity) دون تخصيص جديد!
    }
    w.flush().map(|()| count)
}
```

**ما يحدث خطوة خطوة:**
1. **`strip_suffix('\n')` ثم `strip_suffix('\r')`** يجرّد نهاية سطر واحدة بدقة (سواء كانت `\n` في Unix أو `\r\n` في Windows) دون ابتلاع فواصل إضافية تفتح باب `Log Injection`.
2. **`buf.clear()`** يصفّر الطول مع إبقاء السعة محجوزة، فتتوقف التخصيصات تمامًا بعد أطول سطر.

وللسجلات الخام غير الموثوقة (لمنع هجمات حجب الخدمة باستنزاف الذاكرة `OOM DoS`)، قيّد القراءة بـ `(&mut r).take((max + 2) as u64).read_until(b'\n', &mut buf)` (الزيادة `+ 2` تسمح بـ `\r\n` في سطر بطول `max` بالضبط):

```rust
use std::io::{BufRead, BufReader, Read};

let mut r = BufReader::new(&b"12345\r\n"[..]);
let mut buf = Vec::new();
let max = 5;
(&mut r).take((max + 2) as u64).read_until(b'\n', &mut buf).unwrap();
let line = buf.strip_suffix(b"\n").map_or(buf.as_slice(), |s| s.strip_suffix(b"\r").unwrap_or(s));
assert!(line.len() <= max && line == b"12345");
```

**ما يحدث خطوة خطوة:**
1. يقيّد `(&mut r).take((max + 2) as u64)` القراءة بـ `7` بايتات كحد أقصى (5 بايتات للمحتوى + `\r\n`) لمنع استنزاف الذاكرة (`OOM DoS`) عند غياب السطر الجديد.
2. يجرّد `strip_suffix(b"\n")` ثم `strip_suffix(b"\r")` نهاية السطر بدقة ويتحقق أن طول `line` لا يتجاوز `max`.

بالمقابل، انتبه لخطأ نسيان `buf.clear()` في حلقة `read_line`:

```rust
// ❌ [runtime] نسيان `buf.clear()` في حلقة `read_line` يراكم الأسطر السابقة ويُفسد المطابقة!
use std::io::{BufRead, BufReader};

let input = b"ERROR first\nINFO second\n";
let mut reader = BufReader::new(&input[..]);
let mut buf = String::new();
let mut matched = 0;
while reader.read_line(&mut buf).unwrap() > 0 {
    if buf.contains("ERROR") {
        matched += 1;
    }
    // ❌ نسينا `buf.clear()`! في الدورة الثانية يصبح `buf` = "ERROR first\nINFO second\n"!
}
assert_eq!(matched, 1, "نسيان buf.clear() جعل السطر INFO يطابق ERROR أيضًا (matched={matched})!");
```

**لماذا يفشل وقت التشغيل؟** لأن `read_line` يُلحق كل سطر جديد بنهاية `buf` دون مسح السطر السابق، فتبقى كلمة `"ERROR"` عالقة في الذاكرة وتطابق السطر الثاني خطأً.

### حزمة مساحة العمل المشتركة: القراءة المقيّدة (`bounded-io-primitives`)

**المشكلة في جملة:** تكرار حلقة `take(max + 2).read_until` وتجريد `\r\n` يدويًا في كل حزمة يضاعف أخطاء حدود البايتات ويترك ثغرات استنزاف الذاكرة (`OOM DoS`) عند نسيان فحص السقف.

**تشبيه حسي واضح:** حزمة [`bounded-io-primitives`](../examples/bounded-io-primitives/src/lib.rs) تشبه **بوابة قياس موحّدة عند مدخل المستودع**: تمرّر كل سطر داخل السقف المعتمد وتُعيد فورًا رفضًا صريحًا (`InvalidData`) لأي شحنة تتجاوزه دون تحميلها في الذاكرة؛ ويتوقف التشبيه عند ترميز النصوص، لأن البدائية تعمل على شرائح بايتات خام (`&[u8]`) لتتفادى فرض `UTF-8` قبل التحقق.

**كود قصير:**

```rust
// [خارجي: يتطلب bounded-io-primitives] قراءة الأسطر والتدفقات بسقف بايتات صارم
use bounded_io_primitives::{for_each_bounded_line, read_to_end_bounded};
use std::io::BufReader;

#[test]
fn bounded_io_primitives_demo() {
    let mut lines = Vec::new();
    for_each_bounded_line(BufReader::new(&b"ok\r\nerr\n"[..]), 8, |line| {
        lines.push(line.to_vec());
        Ok(())
    })
    .unwrap();
    assert_eq!(lines, vec![b"ok".to_vec(), b"err".to_vec()]);
    assert!(read_to_end_bounded(&b"123456"[..], 4).is_err());
}
```

**ما يحدث خطوة خطوة:**
1. تقرأ **`for_each_bounded_line`** كل سطر بسقف `max_line_bytes` وتجرّد `\n` و `\r\n` فقط دون إسقاط `\r` العاري عند `EOF`.
2. تقرأ **`read_to_end_bounded`** تدفق `Read` حتى `max_bytes + 1` بايت على الأكثر ثم تفشل بإغلاق آمن (`InvalidData`) فور تجاوز السقف، وتُعاد استخدامها عبر `level-03-core-lib` و `level-04-tokio`.

---

## 2. مقارنة تمرير السمات (`<W: Write>` مقابل `impl Write` مقابل `&mut dyn Write`)

**المشكلة في جملة:** كيف نختار صيغة تمرير سمة `Write` عندما نحتاج أقصى سرعة وقت الترجمة مقابل اختيار المخرج (ملف أو شاشة) وقت التشغيل؟

**تشبيه حسي واضح:** التوزيع الساكن (`<W: Write>` و `impl Write`) يشبه **تصنيع وصلة مخصّصة لكل أنبوب في المصنع**، بينما التوزيع الديناميكي (`&mut dyn Write`) يشبه **محوّلًا موحّدًا** تختار وجهته وقت التشغيل بضغطة زر؛ ويتوقف التشبيه عند كلفة المحوّل، فهي ضئيلة جدًا مقارنة بزمن الإدخال والإخراج الفعلي.

يلخّص الجدول التالي الفارق بين الصيغ الثلاث وحدود كل صيغة:

| الصيغة | نوع التوزيع | متى تختارها؟ | القيد أو المفاضلة |
| --- | --- | --- | --- |
| **`fn f<R: BufRead, W: Write>(r: R, w: W)`** | **ساكن (Static)** | عند الحاجة لـ Turbofish أو ربط معاملَين بنفس النوع | يولّد نسخة كود لكل تركيبة أنواع |
| **`fn f(mut w: impl Write)`** | **ساكن (Static)** | واجهات نظيفة لا تحتاج Turbofish وتسمح بنوعين مختلفين | لا يقبل Turbofish صريحًا |
| **`fn f(w: &mut dyn Write)`** | **ديناميكي (`vtable`)** | عندما يُحدَّد المخرج **وقت التشغيل** (ملف مقابل `stdout`) | قفزة `vtable` ضئيلة جدًا مقارنة بزمن الإدخال والإخراج (`I/O`) |

**كود قصير:** تُظهر الشيفرة التالية اختيار المخرج وقت التشغيل عبر `&mut dyn Write`:

```rust
use std::io::{self, Write};

fn write_audit(sink: &mut dyn Write, msg: &str) -> io::Result<()> {
    writeln!(sink, "AUDIT: {msg}")
}
let mut file_buf = Vec::new();
let mut stdout_buf = Vec::new();
let write_to_file = true; // قرار يُتخذ وقت التشغيل (مثل علم CLI)
let target: &mut dyn Write = if write_to_file { &mut file_buf } else { &mut stdout_buf };
write_audit(target, "login_ok").unwrap();
assert_eq!(file_buf, b"AUDIT: login_ok\n");
assert!(stdout_buf.is_empty());
```

**ما يحدث خطوة خطوة:**
1. تقبل `write_audit` أي كاتب عبر `&mut dyn Write` دون تقييد النوع وقت الترجمة.
2. يُقرّر المتغير `write_to_file` وقت التشغيل أي مخزن يُمرَّر كـ `target`.
3. تُكتب رسالة التدقيق إلى `file_buf` وحده ويبقى `stdout_buf` فارغًا.

---

## 3. تشغيل العمليات الفرعية بـ `Command` ونظافة `stdout`/`stderr`

**المشكلة في جملة:** تشغيل أوامر خارجية عبر `sh -c` يفتح ثغرة حقن أوامر (**Shell Injection**)، وخلط رسائل التحذير مع بيانات `stdout` يكسر أنابيب Unix مثل `| jq`.

**تشبيه حسي واضح:** `Command::new(prog).arg(...)` يشبه **الاتصال المباشر بالمصنع وتسليمه قائمة الطلبات مغلّفة** بدل إملائها على وسيط قد يسيء تفسير الفواصل؛ بينما فصل `stdout` عن `stderr` يشبه **إرسال الفاتورة الصافية في مظروف مستقل عن ملاحظات التوصيل**.

**كود قصير:**

```rust
use std::io::Write;
use std::process::{Command, ExitCode, Stdio};
fn emit_report(mut stdout: impl Write, mut stderr: impl Write) -> ExitCode {
    let _ = writeln!(stderr, "WARN: skipped 1 malformed line");
    let _ = writeln!(stdout, r#"{{"matched":2}}"#);
    ExitCode::SUCCESS
}
// ملاحظة منصة: `true` أداة قياسية على Unix
let status = Command::new("true").stdin(Stdio::null()).status().unwrap();
let mut out = Vec::new();
let mut err = Vec::new();
assert_eq!(emit_report(&mut out, &mut err), ExitCode::SUCCESS);
assert!(status.success() && std::str::from_utf8(&out).unwrap().starts_with('{'));
println!("exit_ok={} | env_set={}", status.success(), std::env::var_os("PATH").is_some());
// exit_ok=true | env_set=true
```

**ما يحدث خطوة خطوة:**
1. **`Command::new("true")`** يستدعي نظام التشغيل مباشرةً دون `sh -c`؛ ومع مدخلات المستخدم مرّر دائمًا الفاصل **`"--"`** قبل أي وسيط موضعي لمنع حقن الوسيطات (`Argument Injection`).
2. **`stdout`** يحمل JSON صافيًا جاهزًا لـ `| jq`، بينما **`stderr`** يحمل التحذيرات فقط، وتعيد الدالة **`ExitCode::SUCCESS`** (`0`).
3. اقرأ الأسرار من **`std::env::var_os`** بدل وسيطات سطر الأوامر المكشوفة في `ps`.

بالمقابل، يفسد خلط التحذيرات مع `stdout` أدوات الأنابيب فورًا:

```rust
// ❌ [runtime] طباعة التحذيرات إلى stdout (مثل println!) تُفسد الأنابيب مثل `| jq`
use std::io::Write;

let mut stdout = Vec::new();
writeln!(stdout, "WARN: skipped 1 malformed line").unwrap(); // تلوّث stdout!
writeln!(stdout, r#"{{"matched":2}}"#).unwrap();
let payload = std::str::from_utf8(&stdout).unwrap();
assert!(payload.starts_with('{'), "انكسر محلّل JSON/jq بسبب طباعة التحذير على stdout!");
```

**لماذا يفشل وقت التشغيل؟** لأن سطر `WARN:` طُبع على `stdout` قبل كائن JSON، فتتلقى أداة `jq` نصًا غير صالح وتنهار فورًا؛ وجّه التحذيرات دائمًا إلى `stderr`.

---

## 4. واجهة سطر الأوامر (`CLI`) بـ `clap` وتسلسل البيانات بـ `serde`

**المشكلة في جملة:** تحليل وسيطات سطر الأوامر يدويًا من `std::env::args()` وكتابة محلّل نصوص لكل صيغة مخرجات يُضاعف الأخطاء ويُهدر الوقت.

**تشبيه حسي واضح:** **`clap`** يشبه **مكتب استقبال يراجع الاستمارة ويطبع دليل الاستخدام (`--help`) تلقائيًا**، بينما يشبه **`serde`** **مترجمًا فوريًا يفصل بنية البيانات عن لغة الإخراج** (JSON أو TOML أو صيغة ثنائية)؛ ويتوقف التشبيه عند المدخلات غير الموثوقة، إذ يظل تقييد حجم التخصيص مسؤوليتك.

**كود قصير:** يحوّل `#[derive(Parser)]` حقول الهيكل إلى خيارات مُحقَّقة تلقائيًا، وتجهّز `Serialize`/`Deserialize` هيكل `Report` لأي صيغة:

```rust
// [خارجي: يتطلب clap (مع derive) و serde (مع derive) و serde_json]
use clap::Parser;
#[derive(Parser)]
#[command(version, about = "أداة تحليل سجلات سريعة")]
struct Cli {
    #[arg(short, long)]
    input: std::path::PathBuf,
    #[arg(long, default_value_t = false)]
    json: bool,
}
#[derive(serde::Serialize, serde::Deserialize)]
struct Report {
    matched: usize,
    status: String,
}
```

**ما يحدث خطوة خطوة:**
1. يولّد `#[derive(Parser)]` محلّل الوسيطات ورسائل `--help` و `--version` من حقول `Cli` مباشرةً.
2. يفصل `#[derive(Serialize, Deserialize)]` تعريف `Report` عن صيغة التبادل، فتبدّل بين JSON و TOML و `postcard` دون تعديل الهيكل.

ويُبيّن الجدول التالي الأداة الأنسب لكل مهمة إدخال وإخراج أو تبادل بيانات:

| الحاجة | الأداة المناسبة | السبب والحدّ |
| --- | --- | --- |
| **ملف صغير كامل** | `std::fs::read` / `read_to_string` | سطر واحد؛ لا تستخدمه لملفات جيجابايت حتى لا تنفد الذاكرة |
| **ملف ضخم أو تدفق** | **`BufReader`** / **`BufWriter`** | يجمع آلاف العمليات في Syscall واحد (تسريع 10×–100×) |
| **وسيطات سطر الأوامر** | `std::env::args_os()` / **`clap`** | `clap` يولّد `--help` والتحقق من الأنواع تلقائيًا |
| **تبادل البيانات (`serde`)** | JSON / TOML / **`postcard`** / **`rkyv`** / **`borsh`** | تجنّب **`bincode`** (**`RUSTSEC-2025-0141`** — متوقف)، وقيّد حجم التخصيص دائمًا لمدخلات غير موثوقة |

> **تطبيق عملي قابل للتشغيل:** شغّل أداة CLI الكاملة في [`level-03-cli/src/main.rs`](../examples/level-03-cli/src/main.rs):
> ```bash
> printf 'INFO ok\nERROR disk full\n' \
>   | cargo run --manifest-path examples/Cargo.toml -p level-03-cli -- --pattern ERROR --json
> ```

> **مختبر بداية عملي (`Starter Lab`):** طبّق `extract_tagged_records` و `write_pipeline_summary` في [`ex-03-errors-and-macros`](../exercises/ex-03-errors-and-macros/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros`.

---

## قسم متقدم يمكن تخطيه: تفادي `Deadlock` في الأنابيب، `BrokenPipe`، والكتابة الذرّية

- **تفادي `Deadlock` في أنابيب `Command`:** مخزن أنبوب النواة محدود (~64 KiB)؛ الكتابة المباشرة لـ 256 KiB في `child.stdin` قبل `wait_with_output()` تُجمّد الأب والابن معًا. على خيط واحد، أنشئ ملفًا مؤقتًا فريدًا بخيار **`create_new(true)`** (لمنع التصادم وسباقات الروابط الرمزية في `/tmp`، أو استخدم `tempfile` إنتاجيًا) ومرّره عبر **`Stdio::from(file)`** (أو استخدم `std::thread::scope` في [4.1](../level-04-concurrency-and-tokio/01-threads-channels-and-sync.md)):

```rust
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

fn create_unique_temp_file() -> io::Result<(PathBuf, File)> {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    for attempt in 0u32..64 {
        let path = std::env::temp_dir().join(format!("rl-pipe-{pid}-{nanos}-{attempt}.bin"));
        match OpenOptions::new().create_new(true).read(true).write(true).open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(ErrorKind::AlreadyExists, "failed to allocate unique temp file"))
}

fn feed_cat_via_file(payload: &[u8]) -> io::Result<Vec<u8>> {
    let (path, mut file) = create_unique_temp_file()?;
    file.write_all(payload)?;
    file.seek(SeekFrom::Start(0))?;
    let out = Command::new("cat").stdin(Stdio::from(file)).stdout(Stdio::piped()).output();
    let _ = fs::remove_file(&path);
    Ok(out?.stdout)
}

let big = vec![b'x'; 256 * 1024]; // أكبر من أنبوب 64 KiB — بلا Deadlock!
assert_eq!(feed_cat_via_file(&big).unwrap().len(), big.len());
```

**ما يحدث خطوة خطوة:**
1. تنشئ `create_unique_temp_file` ملفًا مؤقتًا جديدًا حصريًا عبر `create_new(true)` مع معرّف فريد (`pid` + طابع نانوثانية + عدّاد محاولات)، فتتجنّب الكتابة فوق ملف موجود أو سباق الروابط الرمزية في المجلد المؤقت.
2. تكتب `feed_cat_via_file` الحمولة الكبيرة (`256 KiB`) وتعيد المؤشر إلى البداية بـ `seek(SeekFrom::Start(0))`، ثم تمرّر الملف إلى مدخل `cat` عبر `Stdio::from(file)` وتحذفه فورًا بعد التقاط المخرجات.

- **معالجة `BrokenPipe` (إشارة انقطاع الأنبوب `SIGPIPE`):** عند تمرير مخرجاتك إلى `| head -n 5`، ينهار `println!` بـ `panic!`. اكتب عبر `writeln!(stdout.lock(), ...)` وعالج `io::ErrorKind::BrokenPipe` بالخروج النظيف بـ `ExitCode::SUCCESS`.
- **الكتابة الذرّية للملفات (`Atomic File Writes`):** لا تستبدل ملفًا حرجًا بـ `fs::write` مباشرةً؛ اكتب في ملف مؤقت في نفس المجلد، استدعِ `flush()` و `sync_all()`، بدّله بـ `fs::rename`، ثم استدعِ `sync_all()` على المجلد الأب.

## لماذا يعمل هكذا ومتى يتوقف؟

- **أمن `Command`:** استخدام `Command::new("grep").arg("--").arg(user_input)` يمنع كلًا من حقن أوامر الصدفة وحقن الوسيطات (`--file=...`). كما أن ملفات `.bat`/`.cmd` على Windows (ثغرة `CVE-2024-24576` المسجَّلة في قائمة الثغرات الشائعة `CVE`) حُصّنت في Rust 1.77.2 و 1.81.0 لكن يُنصح بتجنب تشغيلها بمدخلات غير موثوقة.
- **متى تتوقف عن `BufRead` المتزامن؟** عند إدارة مئات الاتصالات أو العمليات الفرعية المتزامنة، انتقل إلى `tokio::io` و `tokio::process` في [4.5 أنماط Tokio](../level-04-concurrency-and-tokio/05-tokio-runtime-patterns-and-pitfalls.md).

## خطأ شائع

> **الخطأ:** الكتابة داخل حلقة مباشرةً إلى `File` أو `stdout()` دون تغليفها بـ `BufWriter` أو `stdout().lock()`.
> **التصحيح:** كل `write()` غير مغلَّف يستدعي النواة (Syscall) فورًا؛ غلّف الملف بـ **`BufWriter::new(file)`** واقفل `stdout().lock()` للحصول على أداء أعلى بعشرات المرات.

## توقّع النتيجة

لماذا يجب استدعاء `writer.flush()?` صراحةً قبل انتهاء الدالة عند استخدام `BufWriter`؟

```rust
use std::io::{self, BufWriter, Write};

fn write_msg() -> io::Result<Vec<u8>> {
    let mut inner = Vec::new();
    {
        let mut w = BufWriter::new(&mut inner);
        w.write_all(b"rust-io")?;
        w.flush()?;
    }
    Ok(inner)
}

println!("{}", String::from_utf8(write_msg().unwrap()).unwrap());
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`rust-io`**.
صحيح أن `BufWriter::drop` يحاول تفريغ المخزن تلقائيًا، لكن `Drop` **لا يستطيع إرجاع `Result`** فيتجاهل أخطاء القرص الممتلئ بصمت! استدعاء `w.flush()?` صراحةً يضمن التقاط أي خطأ I/O.

</details>

## تحدي

اكتب دالة `count_non_empty<R: BufRead>(reader: R) -> io::Result<usize>` تعدّ الأسطر غير الفارغة (بعد `trim()`) من أي تدفق `BufRead` دون تحميل الملف كله في الذاكرة، واختبرها على `b"a\n  \nb\n\nc\n"`.

<details><summary>الحل المقترح</summary>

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
println!("non_empty={n}");
// non_empty=3
```

**شرح خطوةً بخطوة:**
1. تقرأ `count_non_empty` التدفق سطرًا بسطر عبر `reader.lines()` دون تحميل الملف كاملًا في الذاكرة وتعدّ الأسطر غير الفارغة بعد `trim()`.
2. نختبرها على عيّنة `BufReader` تحتوي أسطرًا فارغة ومسافات بيضاء فتعيد `3`.

</details>

---

- صمّم دوال I/O بسمتَي `BufRead` و `Write`، واستخدم `read_line(&mut buf)` + `buf.clear()` بدل `reader.lines()` للملفات الضخمة.
- مرّر الوسيطات عبر `Command::new(prog).arg("--").arg(...)` دون `sh -c`، وافصل `stdout` (بيانات) عن `stderr` (تشخيص) مع `ExitCode`.
- استخدم `clap` لواجهات CLI و `serde` مع JSON/TOML أو البدائل الثنائية المُصانة (`postcard`/`rkyv`/`borsh`) بدل `bincode` المتوقف (`RUSTSEC-2025-0141`).

**المصادر:** [توثيق `std::io`](https://doc.rust-lang.org/std/io/index.html) و [`std::process::Command`](https://doc.rust-lang.org/std/process/struct.Command.html)، [The Rust Reference (Trait objects, `impl Trait`)](https://doc.rust-lang.org/reference/)، [Effective Rust (Item 12–13)](https://effective-rust.com/)، [Rust for Rustaceans (Ch. 2)](https://rust-for-rustaceans.com/)، [`clap` Docs](https://docs.rs/clap/)، [`serde.rs`](https://serde.rs/)، [RustSec Advisory Database](https://rustsec.org/) | **السابق:** [3.4ب الماكروز الإجرائية (`Procedural Macros`)](04b-procedural-macros.md) | **التالي:** [3.6 النشر على `Crates.io` والإصدارات الدلالية (`SemVer`)](06-publishing-crates-and-semver.md) | **الدليل:** [دليل المستوى](./README.md)
