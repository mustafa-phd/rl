# 1.6 السلاسل النصية (`UTF-8`) ومسارات نظام التشغيل (`OsStr`, `Path`)

**كل `String` و`&str` في Rust مضمونة أن تكون نصًا بترميز `UTF-8` صالحًا (حيث يشغل الحرف بين 1 و4 بايتات)، بينما أسماء الملفات في نظام التشغيل قد تحتوي بايتات خامًا غير صالحة كـ `UTF-8`؛ لذلك تفصل Rust بين النصوص المضمونة (`&str`) وسلاسل النظام (`&OsStr`) والمسارات (`&Path`).**

**خريطة الدرس:** نبدأ بالفرق بين البايتات والحروف وبناء المسارات بـ `Path`، ثم نفهم كيف يعمل ترميز `UTF-8` والاقتطاع الآمن، ثم ندرس `CStr`/`CString` و`Cow<'a, str>` للنسخ عند الكتابة فقط، ثم نُغلق فخ الأمان في `Path::join` ونربطه بقراءة الملفات عبر `Result` و`?`. ونختم بقسم متقدم اختياري حول أنظمة الملفات والترميز الداخلي `WTF-8` وحدود `Path::components()`.

---

## مثال عملي: البايتات مقابل الحروف في `UTF-8` وبناء المسارات

### 1. طول النص بالبايتات (`len`) مقابل الحروف (`chars` و`char_indices`)

**المشكلة في جملة:** عندما تقيس طول نص عربي أو يحتوي على إيموجي، قد يُفاجئك أن `s.len()` أكبر من عدد الحروف المرئية، وأن قطع النص عند فهرس عشوائي قد يُطلق `panic!`.

**تشبيه حسي واضح:** تخيّل قطارًا عرباته مختلفة الطول: الحرف الإنجليزي عربة طولها **1 بايت**، والعربي **2 بايت**، والإيموجي **4 بايتات**. الدالة `.len()` تقيس طول القطار كله بالبايتات، بينما `.char_indices()` تعطيك بداية كل عربة سليمة مع حرفها.

**كود قصير:**

```rust
let s = "ع🦀";
println!("bytes={} | chars={}", s.len(), s.chars().count());
// bytes=6 | chars=2
for (byte_idx, ch) in s.char_indices() {
    println!("  byte[{byte_idx}] => '{ch}'");
    //   byte[0] => 'ع'
    //   byte[2] => '🦀'
}
```

**ما يحدث خطوة خطوة:**
1. `'ع'` يشغل بايتين (`0..2`) و`'🦀'` يشغل 4 بايتات (`2..6`)، فالمجموع 6 بايتات وحرفان.
2. تُعيد `char_indices()` الفهرس البايتي لبداية كل حرف فقط (`0` ثم `2`).

### خطأ قريب (Near-Miss): فهرسة `&str` برقم صحيح (`E0277`)

بسبب تغيّر طول الحرف في `UTF-8` من بايت واحد إلى أربعة، ترفض Rust فهرسة `&str` برقم صحيح كما في C أو Python:

```rust
// ❌ محاولة فهرسة &str برقم صحيح كما في C/Python
let word = "مرحبا";
let first = word[0]; // خطأ ترجمة E0277: نوع `str` لا يقبل الفهرسة بـ `{integer}`
println!("{first}");
```

**لماذا يفشل؟** لأن `word[0]` غامض في UTF-8: هل تريد البايت الأول (نصف حرف غير صالح) أم الحرف الأول؟ استخدم `.as_bytes()[0]` للبايت أو `.chars().next()` للحرف.

---

### 2. المسار المستعار (`&Path`) مقابل المملوك (`PathBuf`)

**المشكلة في جملة:** بناء المسارات بدمج النصوص `"dir/" + file` يُدخل فواصل مكرّرة أو غير منظّمة ويفشل مع أسماء الملفات التي ليست `UTF-8` صالحًا على أنظمة Linux.

**تشبيه حسي واضح:** `&Path` و`PathBuf` نظيران لـ `&str` و`String` لكنهما مخصّصان لعناوين الملفات: يختاران الفاصل الصحيح لنظامك، ويعرضان المسار بأمان عبر `.display()` دون افتراض `UTF-8`.

**كود قصير:**

```rust
use std::path::{Path, PathBuf};

fn config_path(base: &Path, name: &str) -> PathBuf {
    base.join("config").join(name)
}

let path = config_path(Path::new("/etc/app"), "settings.toml");
println!("path={} | ext={:?}", path.display(), path.extension());
// path=/etc/app/config/settings.toml | ext=Some("toml")
```

**ما يحدث خطوة خطوة:**
1. تنضم المقاطع عبر `.join(...)` بالفاصل القياسي لنظام التشغيل.
2. تُعيد `.extension()` الامتداد كـ `Option<&OsStr>`، وتعرض `.display()` المسار بأمان مع `{}`.

> **مختبر بداية عملي (`Starter Lab`):** طبّق `safe_utf8_prefix` و`safe_join` في [`ex-01-ownership`](../exercises/ex-01-ownership/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership`.

---

## 2. كيف يعمل `UTF-8` ولماذا الاقتطاع الآمن بزمن `O(1)`؟

**المشكلة في جملة:** كيف تتأكد Rust من أن فهرسًا بايتيًا يقع على بداية حرف سليم دون مسح السلسلة من أولها، وكيف تقتطع نصًا دون `panic!`؟

**تشبيه حسي واضح:** في `UTF-8`، كل بايت يحمل «إشارة مرور» في بتّاته العليا: كل بايت تكملة داخل حرف متعدد البايتات يبدأ حتمًا بـ **`10xxxxxx`** (`(b & 0xC0) == 0x80`)، ولا يبدأ أي حرف جديد بـ `10` أبدًا! لذلك يكفي فحص بايت واحد لمعرفة هل أنت في منتصف حرف أم على حدّ سليم (`is_char_boundary`)، أو التراجع 3 بايتات على الأكثر (`floor_char_boundary`).

| طول الحرف | نطاق Unicode | نمط البتّات (البادئة) | مثال |
| --- | --- | --- | --- |
| **1 بايت** | `U+0000..=U+007F` (ASCII) | `0xxxxxxx` | `'A'` (`0x41`) |
| **2 بايت** | `U+0080..=U+07FF` (العربية) | `110xxxxx 10xxxxxx` | `'ع'` (`0xD8 0xB9`) |
| **3 بايتات** | `U+0800..=U+FFFF` | `1110xxxx 10xxxxxx 10xxxxxx` | `'€'` (`0xE2 0x82 0xAC`) |
| **4 بايتات** | `U+10000..=U+10FFFF` (الإيموجي) | `11110xxx 10xxxxxx 10xxxxxx 10xxxxxx` | `'🦀'` (`0xF0 0x9F 0xA6 0x80`) |

**كود قصير (فحص الحدود والاقتطاع الآمن ورفض البايتات الفاسدة):**

```rust
let text = "Aع€🦀"; // 1 + 2 + 3 + 4 = 10 بايتات
let bytes = text.as_bytes();
assert_eq!((bytes[0] >> 7, bytes[1] >> 5, bytes[2] & 0xC0), (0, 0b110, 0x80));
assert!(!text.is_char_boundary(2));

let cut = text.floor_char_boundary(5);
assert_eq!((cut, &text[..cut]), (3, "Aع"));

// رفض Overlong '/' وSurrogate وخارج النطاق
for bad in [&[0xC0u8, 0xAF][..], &[0xED, 0xA0, 0x80], &[0xF4, 0x90, 0x80, 0x80]] {
    assert!(std::str::from_utf8(bad).is_err());
}
println!("cut={cut} | prefix='{}'", &text[..cut]);
// cut=3 | prefix='Aع'
```

**ما يحدث خطوة خطوة:**
1. نتحقّق أن البايت `2` بايت تكملة (`10xxxxxx`) فتعطي `is_char_boundary(2)` القيمة `false` بزمن `O(1)`.
2. تتراجع `floor_char_boundary(5)` إلى الفهرس `3` قبل منتصف `'€'` فيكون القطع `&text[..3]` آمنًا دائمًا.
3. ترفض `std::str::from_utf8` الترميزات المفرطة الطول والبدائل غير المقترنة ونقاط الترميز فوق `U+10FFFF`.

---

## 3. سلاسل C (`CStr`/`CString`) والنسخ عند الكتابة (`Cow<'a, str>`)

**المشكلة في جملة:** أحيانًا نحتاج تمرير نص إلى مكتبة C تتوقع بايتًا صفريًا `\0` في النهاية، وأحيانًا نعالج ملايين السطور التي لا يحتاج أغلبها أي تعديل ولا نريد تخصيص `String` لكل سطر.

**تشبيه حسي واضح:**
- **`CString` / `&CStr`:** مثل رسالة مختومة بعلامة نهاية `\0` (وتمنع وجود `\0` في المنتصف)، وتدعم النصوص الحرفية `c"..."` بلا تخصيص.
- **`Cow<'a, str>` (*Copy-on-Write*):** مثل استعارة مستند أصلي (`Cow::Borrowed`) ما دمت لا تعدّل عليه، وتصوير نسخة جديدة (`Cow::Owned`) **فقط** لحظة الحاجة لتعديله.

**كود قصير (`CStr`/`CString` و`Cow<'a, str>`):**

```rust
use std::borrow::Cow;
use std::ffi::{CStr, CString};

let literal: &CStr = c"hello-ffi";
assert_eq!(literal.to_bytes_with_nul(), b"hello-ffi\0");
assert!(CString::new("bad\0nul").is_err());

fn normalize_tabs<'a>(line: &'a str) -> Cow<'a, str> {
    if line.contains('\t') { Cow::Owned(line.replace('\t', "  ")) } else { Cow::Borrowed(line) }
}
let (clean, fixed) = (normalize_tabs("status=ok"), normalize_tabs("key\tval"));
assert!(matches!(clean, Cow::Borrowed(_)) && matches!(fixed, Cow::Owned(_)));
println!("clean={clean} | fixed={fixed}");
// clean=status=ok | fixed=key  val
```

**ما يحدث خطوة خطوة:**
1. يُنشئ الحرفي `c"hello-ffi"` مرجعًا `&'static CStr` منتهيًا بـ `\0`، بينما يرفض `CString::new` أي `\0` داخلي.
2. تُعيد `normalize_tabs` شريحةً مستعارةً بصفر تخصيص للسطر النظيف، وتخصّص `String` فقط عند وجود `\t`.

---

## 4. فخ الأمان في `Path::join` وبناء مسارات آمنة عبر `Path::components()`

**المشكلة في جملة:** إذا مرّرتَ مسارًا قادمًا من مستخدم مثل `"/etc/passwd"` أو `"../secret"` إلى `root.join(user_path)`، قد يتسرّب الخادم إلى ملفات خارج المجلد المسموح (**Path Traversal**).

**تشبيه حسي واضح:** `Path::join` تفعل شيئًا مفاجئًا: إذا كان المسار الأيمن مطلقًا (يبدأ بـ `/`)، **ترمي المجلد الأساسي `root` في سلة المهملات** وتستبدله بالمسار الأيمن صامتًا! الحل هو تفتيش كل قطعة في المسار عبر `components()` وقبول المقاطع العادية (`Component::Normal`) فقط.

**كود قصير (توضيح الفخ + دالة الفحص الآمن `safe_path`):**

```rust
use std::{io::{Error, ErrorKind}, path::{Component, Path, PathBuf}};
assert_eq!(Path::new("/srv").join("/etc/passwd"), Path::new("/etc/passwd"));
fn safe_path(base: &Path, untrusted: &Path) -> Result<PathBuf, Error> {
    let mut full = PathBuf::from(base);
    for comp in untrusted.components() {
        match comp {
            Component::Normal(seg) => full.push(seg),
            Component::CurDir => {}
            _ => return Err(Error::new(ErrorKind::InvalidInput, "مسار غير آمن")),
        }
    }
    Ok(full)
}
assert!(safe_path(Path::new("/srv"), Path::new("app.txt")).is_ok());
```

**ما يحدث خطوة خطوة:**
1. يُظهر السطر الأول فخ `join`: استُبدل `/srv` بـ `/etc/passwd` صامتًا!
2. تفحص `safe_path` كل مقطع: تقبل `Normal` وتتجاهل `.` (`CurDir`) وترفض `RootDir` و`Prefix` و`ParentDir` (`..`).

**كود قصير (دمج الفحص مع قراءة الملف عبر `Result` و`?`):**

```rust
use std::io::{Error, ErrorKind};
use std::path::{Component, Path, PathBuf};
fn load_safe(base: &Path, untrusted: &Path) -> Result<String, Error> {
    let mut full = PathBuf::from(base);
    for comp in untrusted.components() {
        match comp {
            Component::Normal(seg) => full.push(seg),
            Component::CurDir => {}
            _ => return Err(Error::new(ErrorKind::InvalidInput, "مسار غير آمن")),
        }
    }
    std::fs::read_to_string(&full)
}
let bad = load_safe(Path::new("/tmp"), Path::new("../etc/passwd"));
assert!(matches!(bad, Err(e) if e.kind() == ErrorKind::InvalidInput));
```

**ما يحدث خطوة خطوة:**
1. توحيد نوع الخطأ تحت `std::io::Error` يتيح تمرير أخطاء الفحص وقراءة الملف بسلاسة دون `.unwrap()`.
2. نفحص نوع الخطأ بـ `e.kind()` لأن `std::io::Error` لا يطبّق `==`. (لتصميم تعدادات أخطاء مخصّصة راجع [2.1](../level-02-domain-and-abstractions/01-structs-enums-and-adts.md) و[3.2](../level-03-tooling-errors-testing-macros/02-error-engineering.md)).

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينهار `&s[0..1]` على النص العربي؟** لأن الفهرسة تعمل بالبايتات وتُطلق `panic!` إذا وقع الحد عند بايت تكملة `10xxxxxx`؛ استخدم `s.get(...)` أو `s.floor_char_boundary(i)`.
- **متى لا تكفي `.chars()`؟** الحرف العربي المشكَّل `"مَ"` يتكون من قيمتَي `char` (`'م'` + `'َ'`)؛ لعدم فصل التشكيل أو أعلام الإيموجي نستخدم **Grapheme Clusters** (حزمة `unicode-segmentation`).

---

## قسم متقدم يمكن تخطيه: أنظمة الملفات في Linux وحدود `Path::components()`

> يمكنك تخطي هذا القسم في المرور الأول والعودة إليه عند بناء خدمات ملفات إنتاجية على Linux.

- **أسماء الملفات غير الصالحة كـ `UTF-8`:** تقبل أنظمة ملفات Linux المتوافقة مع معيار أنظمة يونكس **POSIX** (مثل `ext4` و`xfs`) أي تسلسل بايتات خام عدا `0x00` و`/`، ولذلك تخزّن Rust نوع `OsStr` كبايتات خام دون اشتراط `UTF-8` وتفشل `.to_str()` إذا احتوى الاسم بايتات غير صالحة.
- **متى لا يكفي `Path::components()` وحده؟** فحص المقاطع يمنع `..` والمسار المطلق نصيًا، لكنه لا يغلق ثغرة سباق الفحص ثم الاستخدام (**TOCTOU** — *Time-of-Check to Time-of-Use*) مع الروابط الرمزية؛ والحل الإنتاجي على Linux هو **`openat2` مع `RESOLVE_BENEATH`** أو مكتبة **`cap-std`**.
- **البدائيات المشتركة في المسار:** في الحزم المرجعية [`level-01-borrow-lab`](../examples/level-01-borrow-lab/) و[`level-01-log-scanner`](../examples/level-01-log-scanner/)، تُعزل دوال اقتطاع `UTF-8` وحجب الأسرار (`safe_utf8_prefix` و`redact_secrets`) في حزمة [`redact-primitives`](../examples/redact-primitives/)، بينما تُعزل قراءة السطور المقيدة الحجم (`for_each_bounded_line`) في حزمة [`bounded-io-primitives`](../examples/bounded-io-primitives/).

---

## خطأ شائع

- **الخطأ 1:** تحويل المسار عبر `path.to_str().unwrap()` للطباعة أو التمرير.
  - **التصحيح:** استخدم `path.display()` للطباعة و`&Path`/`&OsStr` للتمرير لأن أسماء الملفات قد لا تكون `UTF-8`.
- **الخطأ 2:** تمرير مسار من مستخدم مباشرةً إلى `base_dir.join(user_path)`.
  - **التصحيح:** أي مسار مطلق يستبدل `base_dir` بالكامل؛ افحص دائمًا `Path::components()`.

## توقّع النتيجة

ما ناتج الطباعة في الكود التالي؟

```rust
let s = "مَ"; // حرف ميم + فتحة
println!("bytes={} | chars={}", s.len(), s.chars().count());
println!("slice={:?}", s.get(0..1));
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع `bytes=4 | chars=2` ثم `slice=None`؛ لأن `'م'` بايتان والفتحة `'َ'` بايتان، والحد `1` يقع على بايت تكملة في منتصف `'م'` فتُعيد `s.get(0..1)` القيمة `None` بأمان.

</details>

### تحقق ذاتي سريع

1. لماذا يُعدّ `Path::new("/var/app").join("/etc/passwd")` ثغرة أمنية خطيرة؟
2. متى تختار `Cow<'a, str>` بدل إرجاع `String` دائمًا؟

<details>
<summary>تحقق من إجاباتك</summary>

1. لأن أي مسار مطلق على اليمين يستبدل المسار الأساسي بالكامل صامتًا.
2. عندما تمرّ أغلب المدخلات دون تعديل؛ فتُعيد `Cow::Borrowed` بصفر تخصيص، وتخصّص `Cow::Owned` فقط عند التعديل.

</details>

## تحدي

اكتب دالة `split_at_ceil_boundary(s: &str, min_bytes: usize) -> (&str, &str)` تقسّم `s` عند أقرب حدّ حرف `UTF-8` صالح يساوي أو يتجاوز `min_bytes` دون أي `panic!`، واختبرها على `"سلام"` و`"ع🦀!"` وقارنها بـ `ceil_char_boundary`.

<details>
<summary>الحل المقترح</summary>

```rust
fn split_at_ceil_boundary(s: &str, min_bytes: usize) -> (&str, &str) {
    if min_bytes >= s.len() { return (s, ""); }
    let mut cut = min_bytes;
    while !s.is_char_boundary(cut) { cut += 1; }
    s.split_at(cut)
}

assert_eq!(split_at_ceil_boundary("سلام", 1), ("س", "لام"));
assert_eq!(split_at_ceil_boundary("", 5), ("", ""));
let emoji = "ع🦀!";
let pair = split_at_ceil_boundary(emoji, 3);
assert_eq!(pair, emoji.split_at(emoji.ceil_char_boundary(3)));
println!("head='{}' | tail='{}'", pair.0, pair.1);
// head='ع🦀' | tail='!'
```

</details>

**تطبيق عملي:**
- جرّب `UTF-8` و`Cow<'a, str>` في [`examples/level-01-basics/src/bin/lifetimes_and_utf8.rs`](../examples/level-01-basics/src/bin/lifetimes_and_utf8.rs) وفي [`examples/level-01-borrow-lab/`](../examples/level-01-borrow-lab/) ([`normalize.rs`](../examples/level-01-borrow-lab/src/normalize.rs) و[`parser.rs`](../examples/level-01-borrow-lab/src/parser.rs)، مع اختبارات حتمية عبر [`examples/rl-test-utils/src/lib.rs`](../examples/rl-test-utils/src/lib.rs)).
- راجع تنقيح السجلات في [`examples/level-01-log-scanner/src/lib.rs`](../examples/level-01-log-scanner/src/lib.rs) (`LogRecord::parse_and_redact` و`RedactedPreview`) وأداة [`main.rs`](../examples/level-01-log-scanner/src/main.rs) مع مختبر [`exercises/ex-01-ownership/`](../exercises/ex-01-ownership/).
- تفصل حزمة البدائيات المشتركة تصنيف المفاتيح وقصّ `UTF-8` في [`examples/redact-primitives/src/key_classify.rs`](../examples/redact-primitives/src/key_classify.rs) (`safe_utf8_prefix` و`is_sensitive_key`) عن محرّك الحجب نفسه في [`examples/redact-primitives/src/lib.rs`](../examples/redact-primitives/src/lib.rs) (`redact_secrets`).

---

- فرّق بين **البايتات (`len`)** و**قيم Unicode (`chars`)** و**الأحرف المرئية (Graphemes)**؛ بايتات التكملة `10xxxxxx` تجعل `is_char_boundary` و`floor_char_boundary` تعمل بزمن `O(1)`.
- تعامل مع المسارات عبر `Path`/`OsStr` وتجنب `to_str().unwrap()`.
- لا تثق أبدًا في `base.join(untrusted)` لأن المسار المطلق يستبدل `base` صامتًا؛ افحص دائمًا عبر `Path::components()`.
- استخدم `Cow<'a, str>` لتفادي التخصيص على المدخلات النظيفة، و`Result<String, std::io::Error>` مع `?` لقراءة الملفات بأمان.

**المصادر:** [The Rust Programming Language (Ch. 8.2)](https://doc.rust-lang.org/book/ch08-02-strings.html)، [توثيق `std::path::Path::join`](https://doc.rust-lang.org/std/path/struct.Path.html#method.join)، [توثيق `std::ffi::OsStr`](https://doc.rust-lang.org/std/ffi/struct.OsStr.html)، [توثيق `std::error::Error`](https://doc.rust-lang.org/std/error/trait.Error.html)، [مواصفة WTF-8 Encoding](https://simonsapin.github.io/wtf-8/) | **السابق:** [1.5 مدد الصلاحية (`Lifetimes`)](05-lifetimes.md) | **التالي:** [1.7 أدوات اليوم الأول والتنقيح (`clippy`, `rustfmt`, `dbg!`, `lldb`/`gdb`)](07-day-one-tooling-and-debugging.md) | **الدليل:** [دليل المستوى](./README.md)
