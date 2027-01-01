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

fn filter_log<R: BufRead, W: Write>(
    reader: R,
    mut writer: W,
    pattern: &str,
) -> io::Result<usize> {
    let mut matched = 0;
    for line in reader.lines() {
        let line = line?;
        if line.contains(pattern) {
            writeln!(writer, "{line}")?;
            matched += 1;
        }
    }
    writer.flush().map(|()| matched)
}

let reader = BufReader::new(&b"INFO ok\nERR disk\nERR net\n"[..]);
let matched = filter_log(reader, BufWriter::new(Vec::new()), "ERR").unwrap();
println!("matched={matched}");
// matched=2
```

اعتماد `io::Result<usize>` ينشر أخطاء القراءة والكتابة عبر `?` دون إسقاط أي خطأ بصمت، بينما يحوّل `&b"..."[..]` المصفوفة الثابتة إلى شريحة `&[u8]` تقبلها `BufReader::new`. والأهم أن `writer.flush().map(|()| matched)` يفرّغ مخزن `BufWriter` صراحةً لالتقاط أي خطأ كتابة بدل تجاهله الصامت داخل `Drop`.

### خطأ قريب: تمرير `&str` بدل `&[u8]` إلى `Write::write_all`

تعمل سمة `std::io::Write` على بايتات خام (`&[u8]`) لا نصوص بترميز `UTF-8`، لأن التدفقات قد تحمل بيانات ثنائية غير نصية:

```rust
// ❌ تمرير `&str` بدل `&[u8]` إلى `Write::write_all`
use std::io::Write;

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

pub fn filter_zero_alloc<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    query: &str,
) -> io::Result<usize> {
    let mut buf = String::new();
    let mut count = 0;
    while reader.read_line(&mut buf)? > 0 {
        let line = buf.strip_suffix('\n').unwrap_or(&buf);
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.contains(query) {
            writeln!(writer, "{line}")?;
            count += 1;
        }
        buf.clear(); // يصفّر الطول ويحتفظ بالسعة (capacity) دون تخصيص جديد!
    }
    writer.flush().map(|()| count)
}
```

تجريد `'\n'` ثم `'\r'` بـ `strip_suffix` يزيل نهاية سطر واحدة بدقة (سواء كانت Unix أو Windows) دون ابتلاع فواصل إضافية، بينما يصفّر `buf.clear()` الطول مع إبقاء السعة محجوزة فتتوقف التخصيصات تمامًا بعد أطول سطر.

وللسجلات الخام غير الموثوقة (لمنع هجمات حجب الخدمة باستنزاف الذاكرة `OOM DoS`)، قيّد القراءة بـ `(&mut reader).take((max_len + 2) as u64).read_until(b'\n', &mut buf)` (الزيادة `+ 2` تسمح بـ `\r\n` في سطر بطول `max_len` بالضبط):

```rust
use std::io::{BufRead, BufReader, Read};

let mut reader = BufReader::new(&b"12345\r\n"[..]);
let mut buf = Vec::new();
let max_len = 5;
(&mut reader).take((max_len + 2) as u64).read_until(b'\n', &mut buf).unwrap();
let line = buf
    .strip_suffix(b"\n")
    .map_or(buf.as_slice(), |trimmed| trimmed.strip_suffix(b"\r").unwrap_or(trimmed));
assert!(line.len() <= max_len && line == b"12345");
```

تقييد القراءة عبر `(&mut reader).take((max_len + 2) as u64)` يفرض سقفًا صارمًا (`7` بايتات للمحتوى و`\r\n`) يمنع استنزاف الذاكرة (`OOM DoS`) إذا خلا التدفق من سطر جديد، ثم يؤكّد تجريد نهاية السطر أن طول `line` لا يتجاوز `max_len`.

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

تفرض **`for_each_bounded_line`** سقف `max_line_bytes` وتجرّد `\n` و`\r\n` فقط دون إسقاط `\r` العاري عند `EOF`، بينما تتوقف **`read_to_end_bounded`** عند `max_bytes + 1` بايت وتفشل بإغلاق آمن (`InvalidData`) فور تجاوز السقف، وتُعاد استخدامها عبر `level-03-core-lib` و`level-04-tokio`.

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

قبول `&mut dyn Write` في `write_audit` يؤجّل اختيار الوجهة إلى وقت التشغيل، فيقرّر `write_to_file` توجيه رسالة التدقيق إلى `file_buf` وحده مع بقاء `stdout_buf` فارغًا دون تكرار الشيفرة.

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

استدعاء **`Command::new("true")`** يخاطب نظام التشغيل مباشرةً دون `sh -c` (ومع مدخلات المستخدم مرّر دائمًا الفاصل **`"--"`** قبل أي وسيط موضعي لمنع حقن الوسيطات)، بينما يحافظ فصل `stdout` الصافي عن تحذيرات `stderr` مع **`ExitCode::SUCCESS`** على سلامة الأنابيب مثل `| jq`، وتُقرأ الأسرار من **`std::env::var_os`** بدل وسيطات السطر المكشوفة في `ps`.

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

يولّد `#[derive(Parser)]` محلّل الوسيطات ورسائل `--help` و`--version` مباشرةً من حقول `Cli`، بينما يفصل `#[derive(Serialize, Deserialize)]` بنية `Report` عن صيغة التبادل فتبدّل بين JSON وTOML و`postcard` دون المساس بالهيكل.

ويُبيّن الجدول التالي الأداة الأنسب لكل مهمة إدخال وإخراج أو تبادل بيانات:

| الحاجة | الأداة المناسبة | السبب والحدّ |
| --- | --- | --- |
| **ملف صغير كامل** | `std::fs::read` / `read_to_string` | سطر واحد؛ لا تستخدمه لملفات جيجابايت حتى لا تنفد الذاكرة |
| **ملف ضخم أو تدفق** | **`BufReader`** / **`BufWriter`** | يجمع آلاف العمليات في Syscall واحد (تسريع 10×–100×) |
| **وسيطات سطر الأوامر** | `std::env::args_os()` / **`clap`** | `clap` يولّد `--help` والتحقق من الأنواع تلقائيًا |
| **تبادل البيانات (`serde`)** | JSON / TOML / **`postcard`** / **`rkyv`** / **`borsh`** | تجنّب **`bincode`** (**`RUSTSEC-2025-0141`** — متوقف)، وقيّد حجم التخصيص دائمًا لمدخلات غير موثوقة |

> **تطبيق عملي قابل للتشغيل:** شغّل أداة CLI الكاملة في [`examples/level-03-cli/src/main.rs`](../examples/level-03-cli/src/main.rs):
> ```bash
> printf 'INFO ok\nERROR disk full\n' \
>   | cargo run --manifest-path examples/Cargo.toml -p level-03-cli -- --pattern ERROR --json
> ```

> **مختبر بداية عملي (`Starter Lab`):** طبّق `extract_tagged_records` و `write_pipeline_summary` في [`ex-03-errors-and-macros`](../exercises/ex-03-errors-and-macros/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros`.

---

## قسم متقدم يمكن تخطيه: تفادي `Deadlock` في الأنابيب، `BrokenPipe`، والكتابة الذرّية

- **تفادي `Deadlock` في أنابيب `Command` وتنظيف الملف المؤقت بـ `Drop`:** مخزن أنبوب النواة محدود (~64 KiB)، لذا الكتابة المباشرة لـ 256 KiB قبل `wait_with_output()` تُجمّد الأب والابن. على خيط واحد، ننشئ ملفًا حصريًا بـ **`create_new(true)`** محميًا بحارس **`TempFileGuard`** (`Drop`) لضمان حذفه حتى عند الإرجاع المبكر عبر `?`، ثم نمرّره بـ **`Stdio::from(file)`** (أو نستخدم `std::thread::scope` في [4.1](../level-04-concurrency-and-tokio/01-threads-channels-and-sync.md)):

```rust
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

struct TempFileGuard {
    path: PathBuf,
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn create_unique_temp_file() -> io::Result<(TempFileGuard, File)> {
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    for attempt in 0u32..64 {
        let path = std::env::temp_dir().join(format!("rl-pipe-{pid}-{nanos}-{attempt}.bin"));
        match OpenOptions::new().create_new(true).read(true).write(true).open(&path) {
            Ok(file) => return Ok((TempFileGuard { path }, file)),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(ErrorKind::AlreadyExists, "failed to allocate unique temp file"))
}

fn feed_cat_via_file(payload: &[u8]) -> io::Result<Vec<u8>> {
    let (_guard, mut file) = create_unique_temp_file()?;
    file.write_all(payload)?;
    file.seek(SeekFrom::Start(0))?;
    let out = Command::new("cat")
        .stdin(Stdio::from(file))
        .stdout(Stdio::piped())
        .output()?;
    Ok(out.stdout)
}

let big = vec![b'x'; 256 * 1024]; // أكبر من أنبوب 64 KiB — بلا Deadlock!
assert_eq!(feed_cat_via_file(&big).unwrap().len(), big.len());
```

لماذا نستخدم حارس **`TempFileGuard`** بدل استدعاء `fs::remove_file(&path)` يدويًا في نهاية الدالة؟ لو فشلت `file.write_all(payload)?` (مثل امتلاء القرص) أو `file.seek(...)?`، لخرجت الدالة مبكرًا قبل بلوغ سطر الحذف وتراكمت ملفات مؤقتة يتيمة على القرص.

ربط الحارس بمتغيّر مسمّى `_guard` (لا `_` وحده الذي يُسقط القيمة فورًا) يُبقيه حيًا حتى نهاية نطاق `feed_cat_via_file`؛ وعند أي خروج — نجاحًا أو خطأً مبكرًا بـ `?` — يُغلق مقبض `file` أولًا ثم يستدعي `Drop::drop` لحذف الملف بحتمية كاملة، بينما يمنع `create_new(true)` التصادم وسباقات الروابط الرمزية.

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
        let mut writer = BufWriter::new(&mut inner);
        writer.write_all(b"rust-io")?;
        writer.flush()?;
    }
    Ok(inner)
}

println!("{}", String::from_utf8(write_msg().unwrap()).unwrap());
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`rust-io`**.
صحيح أن `BufWriter::drop` يحاول تفريغ المخزن تلقائيًا، لكن `Drop` **لا يستطيع إرجاع `Result`** فيتجاهل أخطاء القرص الممتلئ بصمت! استدعاء `writer.flush()?` صراحةً يضمن التقاط أي خطأ I/O.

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
let non_empty = count_non_empty(BufReader::new(&sample[..])).unwrap();
println!("non_empty={non_empty}");
// non_empty=3
```

تقرأ `count_non_empty` التدفق سطرًا بسطر عبر `reader.lines()` دون تحميل الملف كاملًا في الذاكرة، وتتجاهل الأسطر الفارغة أو المحتوية على مسافات فقط بعد `trim()` لتعيد `3` على العيّنة المختبرة.

</details>

ولدمج فحص المسار (`Path::components()`) مع قراءة ملفات القرص عبر `std::fs::read_to_string` ونشر `io::Error` بـ `?` والتعافي من السطور التالفة وتجميع الإحصاءات في `HashMap`، طبّق دالة `scan_log_file` (`ScanReportTuple`) في تمرين [`exercises/ex-03-errors-and-macros/src/log_scanner.rs`](../exercises/ex-03-errors-and-macros/src/log_scanner.rs).

---

- صمّم دوال I/O بسمتَي `BufRead` و `Write`، واستخدم `read_line(&mut buf)` + `buf.clear()` بدل `reader.lines()` للملفات الضخمة.
- مرّر الوسيطات عبر `Command::new(prog).arg("--").arg(...)` دون `sh -c`، وافصل `stdout` (بيانات) عن `stderr` (تشخيص) مع `ExitCode`.
- استخدم `clap` لواجهات CLI و `serde` مع JSON/TOML أو البدائل الثنائية المُصانة (`postcard`/`rkyv`/`borsh`) بدل `bincode` المتوقف (`RUSTSEC-2025-0141`).

**المصادر:** [توثيق `std::io`](https://doc.rust-lang.org/std/io/index.html) و [`std::process::Command`](https://doc.rust-lang.org/std/process/struct.Command.html)، [The Rust Reference (Trait objects, `impl Trait`)](https://doc.rust-lang.org/reference/)، [Effective Rust (Item 12–13)](https://effective-rust.com/)، [Rust for Rustaceans (Ch. 2)](https://rust-for-rustaceans.com/)، [`clap` Docs](https://docs.rs/clap/)، [`serde.rs`](https://serde.rs/)، [RustSec Advisory Database](https://rustsec.org/) | **السابق:** [3.4ب الماكروز الإجرائية (`Procedural Macros`)](04b-procedural-macros.md) | **التالي:** [3.6 النشر على `Crates.io` والإصدارات الدلالية (`SemVer`)](06-publishing-crates-and-semver.md) | **الدليل:** [دليل المستوى](./README.md)
