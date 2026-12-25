# 1.6 السلاسل النصية (`UTF-8`) ومسارات نظام التشغيل (`OsStr`, `Path`)

كل `String` و `&str` في Rust مضمونة أن تكون **UTF-8 صالحة** (حيث يأخذ الحرف بين 1 و4 بايتات)، بينما أسماء الملفات ومتغيرات البيئة في نظام التشغيل قد تحوي بايتات غير صالحة كـ UTF-8؛ لذلك تفصل Rust بين **النص المضمون (`String`/`&str`)** و**سلاسل النظام (`OsString`/`&OsStr`)** و**المسارات (`PathBuf`/`&Path`)** لمنع انهيارات التحويل الخفية وثغرات اجتياز المسارات.

**خريطة الدرس:** نبدأ بعدّ البايتات مقابل الحروف وبناء المسارات بـ `Path`، ثم نفكّك بنية بتّات `UTF-8` و`is_char_boundary` و`from_utf8` و`floor_char_boundary` في مقاطع ذرية صغيرة، ثم نقارن `OsStr`/`CString` و`Cow<'a, str>` وتمثيل `WTF-8`، ونختم بحماية المسارات ضد `Path::join` وتمرير أخطاء القراءة عبر `Result` و`?`.

## مثال عملي: عدّ البايتات مقابل الحروف في `UTF-8` وبناء المسارات بـ `Path`

### 1. طول النص بالبايتات (`len`) مقابل الحروف (`chars`) وفهارسها (`char_indices`)

عندما تقيس طول نص عربي أو يحتوي على إيموجي في Rust، قد يفاجئك أن `s.len()` أكبر من عدد الحروف التي تراها بعينك. السبب أن `UTF-8` ترميز متغير الطول: الحرف الإنجليزي يأخذ بايتًا واحدًا، والحرف العربي يأخذ بايتين، والإيموجي يأخذ 4 بايتات؛ لذا تُعيد **`s.len()`** عدد البايتات، بينما تعطيك **`s.char_indices()`** كل حرف مع فهرسه البايتي الآمن:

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

### 2. المسار المستعار (`&Path`) مقابل المملوك (`PathBuf`)

ماذا لو انتقلنا من النصوص العادية إلى **مسارات الملفات** على نظام التشغيل؟ لا تفترض أن كل مسار ملف هو `UTF-8` صالح (فأنظمة التشغيل تسمح ببايتات خام)، كما أن الفاصل يختلف بين Linux (`/`) و Windows (`\`). لذلك يوفّر Rust الزوج **`&Path` / `PathBuf`** كنظير لـ `&str` / `String`: تبني `base.join(...)` المسار بالفاصل الصحيح، وتمنحك `.display()` عرضًا آمنًا للطباعة بـ `{}`، وتُعيد `.extension()` الامتداد كـ `Option<&OsStr>`:

```rust
use std::path::{Path, PathBuf};

fn config_path(base: &Path, name: &str) -> PathBuf {
    base.join("config").join(name)
}

let path = config_path(Path::new("/etc/app"), "settings.toml");
println!("path={} | ext={:?}", path.display(), path.extension());
// path=/etc/app/config/settings.toml | ext=Some("toml")
```

> **مختبر بداية عملي (`Starter Lab`):** طبّق `safe_utf8_prefix` (قصّ آمن على حدود `UTF-8` للعربية والإيموجي) و `safe_join` (ضمّ مسار عبر `Path::components()` وإرجاع `Option<PathBuf>` لرفض `RootDir`/`Prefix`/`ParentDir` مع حفظ `OsStr` الخام دون افتراض `UTF-8`) في [`ex-01-ownership`](../exercises/ex-01-ownership/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership`.

### خطأ قريب (Near-Miss): فهرسة `&str` برقم صحيح (`E0277`)

المبرمج المعتاد على C أو Python يتوقع أن يُعيد `word[0]` الحرف الأول من النص بزمن ثابت `O(1)`، لكن ترميز **UTF-8** يجعل كل حرف يمتد من بايت واحد إلى أربعة بايتات. لذلك ترفض Rust فهرسة `&str` برقم صحيح كما في المثال التالي:

```rust
// ❌ محاولة فهرسة &str برقم صحيح كما في C/Python
let word = "مرحبا";
let first = word[0]; // خطأ ترجمة E0277: نوع `str` لا يقبل الفهرسة بـ `{integer}`
println!("{first}");
```

**لماذا يفشل؟** الفهرسة بـ `word[0]` غامضة في UTF-8: هل تقصد البايت الأول (`0xD9` غير صالح كحرف مستقل)، أم الحرف الأول الذي يتطلب مسحًا خطيًا `O(n)` عند الفهارس العامة؟ تمنعها Rust وقت الترجمة وتُجبرك على التصريح بنيّتك عبر `.as_bytes()[0]` للبايت أو `.chars().next()` للحرف.

## بنية بتّات `UTF-8` ولماذا تعمل `is_char_boundary` بزمن `O(1)`؟

صُمّم ترميز **UTF-8** ليكون **ذاتي المزامنة (Self-Synchronizing)**؛ أي أن البتّات العليا لكل بايت تخبرك فورًا هل هذا البايت بداية حرف جديد أم بايت تكملة (**Continuation Byte**) داخل حرف متعدد البايتات:

| طول الحرف | نطاق Unicode | نمط البتّات (البادئة) | بتّات القيمة | مثال |
| --- | --- | --- | --- | --- |
| **1 بايت** | `U+0000..=U+007F` (ASCII) | `0xxxxxxx` | 7 بتّات | `'A'` (`0x41`) |
| **2 بايت** | `U+0080..=U+07FF` (العربية واللاتينية الموسّعة) | `110xxxxx 10xxxxxx` | 11 بتًّا | `'ع'` (`0xD8 0xB9`) |
| **3 بايتات** | `U+0800..=U+FFFF` (معظم لغات العالم والرموز) | `1110xxxx 10xxxxxx 10xxxxxx` | 16 بتًّا | `'€'` (`0xE2 0x82 0xAC`) |
| **4 بايتات** | `U+10000..=U+10FFFF` (الإيموجي والرموز التكميلية) | `11110xxx 10xxxxxx 10xxxxxx 10xxxxxx` | 21 بتًّا | `'🦀'` (`0xF0 0x9F 0xA6 0x80`) |

### 1. فحص حدود الحرف بزمن `O(1)` عبر `is_char_boundary`

لاحظ أن **كل بايت تكملة يبدأ حتمًا بالبادئة `10xxxxxx`** (`(byte & 0xC0) == 0x80`)، بينما **لا يبدأ أي بايت أول لحرف بـ `10` أبدًا**. لذلك تفحص `is_char_boundary(i)` بايتًا واحدًا فقط عند الفهرس `i` (أو `i == s.len()`) دون مسح السلسلة من بدايتها (نستخدم البادئة `0b` للثنائي و `0x` للست عشري):

```rust
let text = "Aع€🦀"; // 1 + 2 + 3 + 4 = 10 بايتات
let bytes = text.as_bytes();
assert_eq!(bytes[0] >> 7, 0);        // 'A': 0xxxxxxx
assert_eq!(bytes[1] >> 5, 0b110);    // 'ع': 110xxxxx (بداية حرف)
assert_eq!(bytes[2] & 0xC0, 0x80);   // 'ع': 10xxxxxx (بايت تكملة)
assert!(!text.is_char_boundary(2));  // O(1): فحص بايت واحد فقط
```

### 2. رفض تسلسلات `UTF-8` غير القانونية عبر `std::str::from_utf8`

تحرّم مواصفة UTF-8 (RFC 3629) ثلاث فئات خطرة ترفضها `std::str::from_utf8` حتمًا (وإهمالها تاريخيًا فتح ثغرات تجاوز مرشّحات المسارات وXSS):
1. **الترميزات المفرطة الطول (Overlong Encodings):** مثل تمثيل `'/'` (`0x2F`) ببايتين `0xC0 0xAF`.
2. **البدائل غير المقترنة (Unpaired Surrogates):** النطاق `U+D800..=U+DFFF` المحجوز لـ UTF-16.
3. **نقاط الترميز خارج النطاق (`> U+10FFFF`):** أي قيمة تتجاوز الحد الأقصى لـ Unicode:

```rust
let invalid: [&[u8]; 3] = [
    &[0xC0, 0xAF],             // Overlong '/'
    &[0xED, 0xA0, 0x80],       // Surrogate U+D800
    &[0xF4, 0x90, 0x80, 0x80], // U+110000 (> U+10FFFF)
];
for sample in invalid {
    assert!(std::str::from_utf8(sample).is_err());
}
```

### 3. الاقتطاع الآمن بـ `floor_char_boundary`

تُعيد الدالة القياسية `s.floor_char_boundary(index)` أقرب حدّ حرف صالح يقلّ عن أو يساوي `index` بزمن `O(1)` (بتراجع 3 بايتات على الأكثر)، فيبقى القطع `&text[..cut]` آمنًا تمامًا بلا `panic!`:

```rust
let text = "Aع€🦀";
let cut = text.floor_char_boundary(5);
assert_eq!(cut, 3); // 'A' (1) + 'ع' (2) = 3؛ يتوقف قبل منتصف '€'
println!("cut={cut} | prefix='{}'", &text[..cut]);
// cut=3 | prefix='Aع'
```

## مقارنة: وحدات النص وأنواع سلاسل النظام

| النوع / العرض | ماذا يمثّل؟ | التكلفة | متى تستخدمه؟ |
| --- | --- | --- | --- |
| **`.bytes()` / `&[u8]`** | بايتات خام (`u8`) | `O(1)` للفهرسة | البروتوكولات الثنائية وفحص ASCII (`is_ascii()`) |
| **`.chars()`** | قيم Unicode القياسية (`char` = 4 بايتات) | `O(n)` للوصول بالترتيب | معالجة الأحرف الفردية غير المركّبة |
| **Grapheme Clusters** (حزمة `unicode-segmentation`) | ما يراه الإنسان حرفًا واحدًا (مثل حرف + تشكيل أو علم `🇸🇦`) | `O(n)` | عدّ الأحرف الظاهرة للمستخدم أو اقتطاع النصوص في الواجهات |
| **`OsString` / `&OsStr`** | سلسلة بترميز نظام التشغيل الخام | بدون نسخ عند الاستعارة | وسيطات `std::env::args_os()` ومتغيرات البيئة |
| **`CString` / `&CStr`** | سلسلة C منتهية ببايت صفري (`\0` / `0x00`) وخالية من أي `0x00` داخلي | تحقق `O(n)` عند الإنشاء؛ استعارة بلا نسخ | حدود **C/POSIX FFI** (نداءات `libc` والمكتبات المكتوبة بـ C) |
| **`PathBuf` / `&Path`** | غلاف دلالي فوق `OsString`/`OsStr` للمسارات | Zero-cost wrapper | كل عمليات الملفات (`join`, `parent`, `extension`) |

### `CString` و `&CStr` (سلاسل حدود C)

على عكس `String`/`&str` (UTF-8 بطول صريح تسمح بوجود `0x00` داخليًا)، يمثّل **`CString`** و **`&CStr`** سلاسل C المنتهية بـ `0x00` مع حظر أي `0x00` داخلي. ويدعم Rust النصوص الحرفية **`c"..."`** من نوع `&'static CStr` بلا تخصيص Heap (وتُكتب شرائح البايتات الحرفية بالبادئة `b"..."`).

في المثال التالي نستخدم **`.expect("رسالة")`** لفكّ `Ok(v)` — وهي تشبه `.unwrap()` لكنها ترفق رسالة توضح الثابت المضمون (وهو آمن هنا لأن النص الحرفي ثابت وخالٍ من `\0`):

```rust
use std::ffi::{CStr, CString};

let literal: &CStr = c"hello-ffi";
assert_eq!(literal.to_bytes_with_nul(), b"hello-ffi\0");

let owned = CString::new("path/to/sock").expect("بلا بايت صفري داخلي");
assert_eq!(owned.as_c_str().to_str(), Ok("path/to/sock"));
assert!(CString::new("bad\0nul").is_err());
println!("cstr={owned:?}");
// cstr="path/to/sock"
```

## النسخ عند الكتابة فقط: `Cow<'a, str>` (`Copy-on-Write`)

عند معالجة السجلات أو تطبيع النصوص (مثل تنظيف المسافات أو إخفاء الأسرار)، غالبية المدخلات لا تحتاج أي تعديل. بدل تخصيص `String` جديد لكل سطر، تمنحك **`std::borrow::Cow<'a, str>`** مسارين في نوع واحد:
- **`Cow::Borrowed(&'a str)`:** المسار السريع صفري النسخ عندما يكون النص صالحًا كما هو.
- **`Cow::Owned(String)`:** يخصّص `String` جديدًا على Heap **فقط** عند الحاجة الفعلية للتعديل:

```rust
use std::borrow::Cow;

fn normalize_tabs<'a>(line: &'a str) -> Cow<'a, str> {
    if line.contains('\t') {
        Cow::Owned(line.replace('\t', "  "))
    } else {
        Cow::Borrowed(line)
    }
}

let clean = normalize_tabs("status=ok");
let fixed = normalize_tabs("key\tval");
assert!(matches!(clean, Cow::Borrowed(_)));
assert!(matches!(fixed, Cow::Owned(_)));
println!("clean={clean} | fixed={fixed}");
// clean=status=ok | fixed=key  val
```

## أنظمة الملفات عبر الأنظمة وتمثيل `WTF-8` على Windows

- **Linux / POSIX (`ext4`, `xfs`):** المسار تسلسل بايتات خام (عدا `0x00` و `/`) دون إلزام بـ UTF-8، الفاصل **`/`**، و**حساس لحالة الأحرف** (`App` ≠ `app`).
- **macOS (`HFS+` مقابل `APFS`):** يفرض UTF-8 صالحًا لأسماء الملفات بفاصل **`/`**؛ نظام **`HFS+`** القديم يطبّع الأسماء قسرًا إلى `NFD`، بينما **`APFS`** الحديث يحفظ البايتات كما كُتبت مع مطابقة غير حساسة للتطبيع عند البحث.
- **Windows (`NTFS`) وتمثيل `WTF-8`:** واجهات Windows تقبل سلاسل **UTF-16** قد تحوي بدائل غير مقترنة (**Unpaired Surrogates**، أي **WTF-16**). تخزّن Rust النوع `OsString`/`&OsStr` على Windows بترميز **`WTF-8`** الداخلي ليظل التحويل إلى `&str` صفري النسخ عند صلاحية UTF-8 دون فقدان أي بايت؛ لكنه تمثيل داخلي فقط لا يُرسل عبر الشبكة أو JSON.
- **الخلاصة:** لا تبنِ مسارات بـ `format!("{dir}/{file}")`؛ استخدم `Path` — مع الانتباه لفخّ المسار المطلق أدناه!

## فخّ الأمان في `Path::join` وبناء مسارات آمنة عبر `Path::components()`

### 1. الفخّ: استبدال المسار الأساسي صامتًا

وفق مواصفة `std::path::Path::join`، **إذا كان المسار الأيمن مطلقًا** (يبدأ بـ `/` على Unix أو بادئة قرص مثل `C:\` على Windows)، فإن `join` **تتخلّص بالكامل من المسار الأساسي (`root`) وتستبدله بالمسار الأيمن صامتًا**!

```rust
use std::path::Path;

let root = Path::new("/srv/static");
let trapped = root.join(Path::new("/etc/passwd"));
assert_eq!(trapped, Path::new("/etc/passwd")); // ⚠️ استُبدل root بالكامل!
println!("trapped={}", trapped.display());
// trapped=/etc/passwd
```

### 2. الحل الآمن: تفكيك المقاطع بـ `Path::components()`

لإغلاق ثغرة اجتياز المسار (**Path Traversal**)، نفحص كل مقطع في `requested.components()` ولا نقبل إلا `Component::Normal(seg)` ونتجاهل `.` (`CurDir`)، ونرفض فورًا `RootDir` و `Prefix` و `ParentDir` (`..`):

```rust
use std::path::{Component, Path, PathBuf};

fn resolve_static_asset(
    root: &Path,
    requested: &Path,
    allowed_ext: &str,
) -> Result<PathBuf, &'static str> {
    let mut resolved = root.to_path_buf();
    for comp in requested.components() {
        match comp {
            Component::Normal(seg) => resolved.push(seg),
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) => return Err("مسار مطلق مرفوض"),
            Component::ParentDir => return Err("محاولة صعود خارج الجذر مرفوضة"),
        }
    }
    match resolved.extension() {
        Some(os_ext) if os_ext.to_str() == Some(allowed_ext) => Ok(resolved),
        _ => Err("امتداد غير مسموح"),
    }
}

let root = Path::new("/srv/static");
assert_eq!(resolve_static_asset(root, Path::new("/etc/passwd"), "png"), Err("مسار مطلق مرفوض"));
assert_eq!(
    resolve_static_asset(root, Path::new("../a.png"), "png"),
    Err("محاولة صعود خارج الجذر مرفوضة"),
);
assert_eq!(
    resolve_static_asset(root, Path::new("icons/logo.png"), "png"),
    Ok(PathBuf::from("/srv/static/icons/logo.png")),
);
```

### 3. دمج التحقق من المسار مع قراءة الملف عبر `Result<String, std::io::Error>` و `?`

تُعيد `std::fs::read_to_string` النوع `Result<String, std::io::Error>`، ولكي يعمل عامل `?` مباشرةً في `load_safe` بلا `.unwrap()` أو `match` يدوي نُوحّد خطأ فحص المسار تحت `std::io::Error` نفسه. نُنشئ خطأ المسار المرفوض عبر `std::io::Error::new(ErrorKind::InvalidInput, "مسار غير آمن")` داخل `safe_path`، ثم نُمرّر الخطأين بـ `?` ونفحص نوع الخطأ بـ `e.kind()` لأن `std::io::Error` لا يدعم `==`:

```rust
use std::io::{Error, ErrorKind};
use std::path::{Component, Path, PathBuf};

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

fn load_safe(base: &Path, untrusted: &Path) -> Result<String, Error> {
    let full = safe_path(base, untrusted)?;
    let content = std::fs::read_to_string(&full)?;
    Ok(content)
}

let bad = load_safe(Path::new("/tmp"), Path::new("../etc/passwd"));
assert!(matches!(bad, Err(e) if e.kind() == ErrorKind::InvalidInput));
assert!(load_safe(Path::new("/tmp"), Path::new("no_such_file_999.log")).is_err());
```

> **امتداد للمستوى 2 و 3:** لتصميم تعدادات أخطاء مهيكَلة (`enum`) وتطبيق سمات `Display` و `std::error::Error` و `From` للتحويل التلقائي بعامل `?` ووسائط `impl Into<String>`، راجع [2.1 الهياكل، التعدادات، والأنواع الجبرية](../level-02-domain-and-abstractions/01-structs-enums-and-adts.md) و [3.2 هندسة معالجة الأخطاء](../level-03-tooling-errors-testing-macros/02-error-engineering.md).

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينهار `&s[0..1]` على النص العربي؟** لأن الفهرسة تعمل **بالبايتات** وتستدعي `panic!` إذا وقع الحد عند بايت تكملة `10xxxxxx`. استخدم `s.get(0..1)` أو `s.floor_char_boundary(i)`.
- **متى لا تكفي `.chars()`؟** الحرف العربي المشكَّل مثل `"مَ"` يتكون من قيمتَي `char` (`'م'` + الفتحة `'َ'`)، وإيموجي الأعلام يتكون من قيمتين أيضًا؛ لعدم فصل التشكيل نحتاج **Grapheme Clusters**.
- **متى لا يكفي `resolve_static_asset` وحده؟**
  - **ثغرات Windows الخاصة:** لا يمنع `Path::components()` أسماء الأجهزة المحجوزة (`CON`, `NUL`, `AUX`, `PRN`, `COM1`–`COM9`, `LPT1`–`LPT9`) ولا تيارات NTFS البديلة (`report.txt:hidden`) ولا النقاط والمسافات الختامية (`secret.env.`).
  - **ثغرة السباق `TOCTOU` والروابط الرمزية (`Symlinks`):** حتى مع `canonicalize()` ثم `Path::starts_with` (التي تقارن بمقاطع كاملة، لذا `/var/app_evil` لا يطابق `/var/app`)، تبقى نافذة سباق بين التحقق والفتح؛ والحل الإنتاجي هو **`openat2` مع `RESOLVE_BENEATH`** على Linux أو مكتبة **`cap-std`**.

## خطأ شائع

- **الخطأ 1:** تحويل المسار إلى `&str` عبر `path.to_str().unwrap()` لتمريره أو طباعته.
  - **التصحيح:** قد يحتوي اسم الملف على بايتات غير صالحة كـ UTF-8 فتنهار `.unwrap()` بـ `panic!`. استخدم `path.display()` للطباعة، و`&Path`/`&OsStr` للتمرير، و`to_string_lossy()` لنص عرض آمن.
- **الخطأ 2:** تمرير اسم ملف قادم من مستخدم مباشرةً إلى `base_dir.join(user_path)` مع افتراض أنه سيبقى داخل `base_dir`.
  - **التصحيح:** إذا أرسل المهاجم `"/etc/passwd"` فإن `join` تستبدل `base_dir` بالكامل! افحص دائمًا `Path::components()` لقبول `Component::Normal` فقط.

## توقّع النتيجة

ما ناتج الطباعة في الكود التالي؟

```rust
let s = "مَ"; // حرف ميم + فتحة
println!("bytes={} | chars={}", s.len(), s.chars().count());
println!("slice={:?}", s.get(0..1));
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع:
`bytes=4 | chars=2`
`slice=None`
لأن `'م'` يأخذ بايتين والفتحة `'َ'` تأخذ بايتين (المجموع 4 بايتات وقيمتا `char`)، والحد `1` يقع على بايت تكملة (`10xxxxxx`) في منتصف حرف `'م'`، لذا أعادت `s.get(0..1)` القيمة **`None`** بأمان بدل `panic!`.

</details>

### تحقق ذاتي سريع

1. لماذا يُعدّ `Path::new("/var/app").join("/etc/passwd")` ثغرة أمنية خطيرة؟
2. متى تختار `Cow<'a, str>` بدل إرجاع `String` دائمًا؟

<details>
<summary>تحقق من إجاباتك</summary>

1. لأن أي مسار مطلق على اليمين يستبدل المسار الأساسي بالكامل صامتًا فيُرجع `/etc/passwd` بدل رفضه.
2. عندما تمرّ أغلب المدخلات دون تعديل؛ فتُعيد `Cow::Borrowed` بصفر تخصيص، وتخصّص `Cow::Owned` فقط عند الحاجة للتعديل.

</details>

## تحدي

اكتب دالة `split_at_ceil_boundary(s: &str, min_bytes: usize) -> (&str, &str)` تقسّم `s` إلى زوج `(head, tail)` عند أقرب حدّ حرف `UTF-8` صالح يساوي أو يتجاوز `min_bytes` **دون أي `panic!`** (باستخدام `is_char_boundary` ثم `s.split_at(cut)`).

- أعد `("", s)` عند `min_bytes == 0`، وأعد `(s, "")` عند `min_bytes >= s.len()`.
- اختبرها على نص عربي (`"سلام"`) وإيموجي بـ 4 بايتات (`"ع🦀!"`) ونص فارغ، وتحقّق من تطابقها مع `ceil_char_boundary`.

<details>
<summary>الحل المقترح</summary>

```rust
fn split_at_ceil_boundary(s: &str, min_bytes: usize) -> (&str, &str) {
    if min_bytes >= s.len() {
        return (s, "");
    }
    let mut cut = min_bytes;
    while !s.is_char_boundary(cut) {
        cut += 1;
    }
    s.split_at(cut)
}

assert_eq!(split_at_ceil_boundary("سلام", 1), ("س", "لام"));
assert_eq!(split_at_ceil_boundary("سلام", 4), ("سل", "ام"));
assert_eq!(split_at_ceil_boundary("", 5), ("", ""));

let emoji = "ع🦀!";
let (head, tail) = split_at_ceil_boundary(emoji, 3);
assert_eq!((head, tail), ("ع🦀", "!"));
assert_eq!((head, tail), emoji.split_at(emoji.ceil_char_boundary(3)));
println!("head='{head}' | tail='{tail}'");
// head='ع🦀' | tail='!'
```

</details>

> **تطبيق عملي:** جرّب فحص `UTF-8` وحجب الأسرار بـ `Cow<'a, str>` في [`examples/level-01-borrow-lab/`](../examples/level-01-borrow-lab/) ([`normalize.rs`](../examples/level-01-borrow-lab/src/normalize.rs) و [`parser.rs`](../examples/level-01-borrow-lab/src/parser.rs))، و [`examples/level-01-log-scanner/`](../examples/level-01-log-scanner/)، ومختبر البدء [`exercises/ex-01-ownership/`](../exercises/ex-01-ownership/) (`redact_secret_cow`).

---

- فرّق دائمًا بين **البايتات (`len`)** و **قيم Unicode (`chars`)** و **الأحرف المرئية (Graphemes)**؛ فبايتات التكملة `10xxxxxx` هي ما يجعل `is_char_boundary` و `floor_char_boundary` تعمل بزمن `O(1)`.
- على Windows تخزّن Rust النوع `OsStr`/`OsString` بترميز **`WTF-8`** الداخلي لحفظ البدائل غير المقترنة بلا فقدان، لذا تعامل مع المسارات عبر `Path`/`OsStr` وتجنب `to_str().unwrap()`.
- لا تثق أبدًا في `base.join(untrusted)` لأن أي مسار مطلق يستبدل `base` صامتًا؛ تحقّق دائمًا عبر `Path::components()`.
- استخدم **`Cow<'a, str>`** لتجنب التخصيص غير الضروري على المدخلات النظيفة، و `Result<String, std::io::Error>` مع `?` لتمرير أخطاء المسار والقراءة بأمان بلا `.unwrap()`.

**المصادر:** [The Rust Programming Language (Ch. 8.2)](https://doc.rust-lang.org/book/ch08-02-strings.html)، [توثيق `std::path::Path::join`](https://doc.rust-lang.org/std/path/struct.Path.html#method.join)، [توثيق `std::ffi::OsStr`](https://doc.rust-lang.org/std/ffi/struct.OsStr.html)، [توثيق `std::error::Error`](https://doc.rust-lang.org/std/error/trait.Error.html)، [مواصفة WTF-8 Encoding](https://simonsapin.github.io/wtf-8/) | **السابق:** [1.5 مدد الصلاحية (`Lifetimes`)](05-lifetimes.md) | **التالي:** [1.7 أدوات اليوم الأول والتنقيح (`clippy`, `rustfmt`, `dbg!`, `lldb`/`gdb`)](07-day-one-tooling-and-debugging.md) | **الدليل:** [دليل المستوى](./README.md)
