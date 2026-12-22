# 1.1 Cargo، المتغيرات، الثبات، والأنواع الأساسية

> **مسار المبتدئ المقترح في المستوى 1:** ادرس **1.1–1.4** ثم **1.6–1.7** أولًا، ثم انتقل إلى **المستوى 2**، وبعدها عُد إلى الدرسين المتقدمين **1.5 (مدد الصلاحية)** و **1.8 (تباين مدد الصلاحية)** لتقليل الحمل المعرفي والاعتماديات المتقدمة قبل إتقان الهياكل والسمات.

في Rust، يدير **Cargo** البناء وحتمية التبعيات عبر `Cargo.lock`، وكل متغير **ثابت (Immutable) افتراضيًا** بنوع ساكن يُحسم وقت الترجمة؛ لتعديل القيمة أضف `mut`، ولتغيير النوع أو إعادة الربط استخدم **التظليل (Shadowing)**، وللثوابت فرّق بدقة بين **`const`** (تُضمَّن وقت الترجمة ولا عنوان ثابت مضمون لها) و **`static`** (عنوان ذاكرة ثابت واحد طوال عمر البرنامج).

في هذا الدرس نضبط الأسس العملية التي يعتمد عليها كل ما يلي: أوامر **Cargo** وحتمية **`Cargo.lock`** وتحصين سلسلة التوريد، التمييز الدقيق بين `let mut` والتظليل و `const` و `static` وتعديله الآمن، **الأنواع الأساسية وترتيب البايتات والمحاذاة** (`char`، `f32`/`f64`، `i128`/`u128`/`isize`، Endianness، و `align_of`/`size_of`)، صيغة **`::<T>` (Turbofish)**، **أساسيات الوحدات (`mod`/`pub`/`use`)**، ومخاطر التحويل الصامت بـ **`as`** وفيضان الأعداد الصحيحة.

## مثال عملي

```rust
use std::sync::atomic::{AtomicUsize, Ordering};

const MAX_CONN: u16 = 4_096;          // ثابت وقت الترجمة: يُضمَّن في كل موضع استخدام ولا عنوان ثابت مضمون له
static SERVICE_TAG: &str = "core-rx"; // بايتات "core-rx" في .rodata؛ أما المؤشر العريض (ptr, len) ففي .data.rel.ro (تحت PIE/ASLR)
static ACTIVE_CONNS: AtomicUsize = AtomicUsize::new(0); // تعديل آمن لـ static عبر التعديل الداخلي (في .data/.bss)

mod net {
    pub const DEFAULT_PORT: u16 = 8080; // عنصر عام داخل وحدة فرعية
}

fn main() {
    use net::DEFAULT_PORT;            // استيراد الاسم إلى النطاق الحالي

    let port: u16 = DEFAULT_PORT;     // عدد صحيح غير سالب (16 بت)
    let mut retries = 3u8;            // قابل للتعديل بفضل mut
    retries -= 1;                     // ✅ تعديل القيمة بنفس النوع

    let port = port.to_string();      // ✅ تظليل (Shadowing): ربط جديد بنوع String
    let ratio: f64 = 0.75;            // عدد عشري 64 بت (IEEE 754)
    let active: bool = true;
    let symbol: char = 'ض';           // قيمة Unicode قياسية بحجم 4 بايت (ليس بايت ASCII واحدًا)
    let pair: (&str, usize) = ("rx", 64);     // Tuple: أنواع مختلفة بطول ثابت
    let bytes: [u8; 3] = [0x41, 0x42, 0x43];  // Array: نوع واحد بطول ثابت على Stack

    // صيغة Turbofish `::<T>` لتحديد المعامل النوعي صراحةً عندما لا يُستنتج من السياق
    let u64_bytes = std::mem::size_of::<u64>();
    let u64_align = std::mem::align_of::<u64>();
    let mut buf = Vec::<u8>::with_capacity(4);
    buf.extend_from_slice(&bytes);

    // `&SERVICE_TAG` نوعه `&&str` (عنوان المؤشر العريض المخزّن)، بينما `.as_ptr()` عنوان بايتات النص نفسها
    let tag_slot_addr: &&str = &SERVICE_TAG;
    let tag_bytes_ptr: *const u8 = SERVICE_TAG.as_ptr();
    let conn_id = ACTIVE_CONNS.fetch_add(1, Ordering::Relaxed) + 1;

    println!("max={MAX_CONN}, tag={SERVICE_TAG} (slot={tag_slot_addr:p}, bytes={tag_bytes_ptr:p}), conn={conn_id}");
    println!("port={port}, retries={retries}, ratio={ratio}, active={active}, symbol={symbol}");
    println!("pair=({}, {}), u64={u64_bytes}B (align={u64_align}B), buf={buf:?}", pair.0, pair.1);
}
```

### تفكيك صياغة Rust من المبادئ الأولى (`let mut`، `3u8`، `[u8; 3]`، `::<T>`، `&SERVICE_TAG`، و `mod`/`pub`/`use`)

- **`let mut retries = 3u8;` و `const MAX_CONN: u16 = 4_096;`:** اللاحقة النوعية `3u8` تحدّد نوع العدد الحرفي مباشرةً (`u8`) دون `: u8`، والشرطة السفلية `4_096` فاصل بصري يتجاهله المترجم لتسهيل قراءة الأرقام الكبيرة.
- **`pair: (&str, usize)` مقابل `bytes: [u8; 3]`:** الصفّ (Tuple) يجمع أنواعًا مختلفة ويُفهرس بـ `pair.0` و `pair.1`؛ أما المصفوفة `[T; N]` فتخزّن عناصر من **نفس النوع** `T` بطول ثابت `N` معروف وقت الترجمة مباشرةً على الـ Stack.
- **`&SERVICE_TAG` مقابل `SERVICE_TAG.as_ptr()` و `.data.rel.ro`:** بايتات النص الحرفي `"core-rx"` تُخزَّن في قسم **`.rodata`** للقراءة فقط، لكن المتغير `static SERVICE_TAG: &str` نفسه مؤشر عريض `(ptr, len)` يحتاج إعادة تموضع (Relocation) عند تحميل الثنائي في أنظمة **PIE/ASLR** الحديثة؛ لذلك يضعه الرابط في **`.data.rel.ro`** (يُكتب أثناء التحميل ثم يُحول للقراءة فقط). ومن ثم فإن `&SERVICE_TAG` نوعه **`&&str`** (عنوان خانة المؤشر العريض)، بينما **`SERVICE_TAG.as_ptr()`** يعطي عنوان بايتات النص الفعلية في `.rodata`.
- **`std::mem::size_of::<u64>()` و `align_of::<u64>()`:** علامة **`::`** مسار للوصول إلى الوحدات والدوال المرتبطة بالنوع، بينما **`::<T>`** (Turbofish) تُمرّر معامل النوع صراحةً عندما لا يمكن استنتاجه من الوسائط.
- **`mod` و `pub` و `use`:** كل العناصر في Rust **خاصة افتراضيًا (Private by default)** داخل وحدتها (`mod`)؛ تفتح **`pub`** الرؤية خارج الوحدة، وتختصر **`use`** المسار داخل النطاق الحالي دون نسخ أي شيفرة.
- **محدّدات التنسيق `{tag_slot_addr:p}` و `{buf:?}`:** الصيغة `{var}` تستدعي `Display`، بينما `:p` تطبع عنوان الذاكرة بالنظام الست عشري (Pointer)، و `:?` تستدعي `Debug` لطباعة المصفوفات والمتجهات والهياكل أثناء التنقيح.

### خطأ قريب (Near-Miss)

```rust
// ❌ محاولة تغيير نوع متغير mut دون استخدام التظليل (let)
fn main() {
    let mut input = "42";
    input = input.len(); // خطأ ترجمة E0308: متوقع &str ووُجد usize
}
```

**لماذا يفشل؟** `mut` يسمح بتعديل **القيمة فقط** مع ثبات النوع، بينما `let input = input.len();` ينشئ ربطًا جديدًا بنوع مختلف (`usize`) ويبقي المتغير الجديد ثابتًا افتراضيًا.

## مقارنة: `let mut` مقابل التظليل مقابل `const` مقابل `static`

| الأداة | تعديل القيمة | تغيير النوع | تحديد النوع | التمثيل في الذاكرة ووقت التقييم |
| --- | --- | --- | --- | --- |
| **`let mut x`** | نعم في نفس المكان | لا | اختياري | متغير على Stack يُقيّم وقت التشغيل |
| **التظليل (`let x = ...`)** | ينشئ متغيرًا جديدًا ثابتًا | نعم | اختياري | ربط جديد على Stack (قد يغطي القديم في نفس النطاق) |
| **`const X: T`** | لا أبدًا | لا | **إجباري** | يُضمَّن (Inlined) في كل موضع استخدام وقت الترجمة؛ **لا عنوان ثابت مضمون** |
| **`static X: T`** | لا مباشرةً؛ عبر **التعديل الداخلي الآمن** (`AtomicUsize`, `Mutex`, `OnceLock`) | لا | **إجباري** | **عنوان ذاكرة واحد ثابت** (في `.rodata`، أو `.data.rel.ro` للمؤشرات تحت PIE/ASLR، أو `.data`/`.bss` للحالة المتغيرة) يعيش طوال عمر البرنامج |

- **لماذا نكتب «لا عنوان ثابت مضمون» لـ `const`؟** يمكنك أخذ مرجع مثل `&MAX_CONN` بفضل **الترقية الساكنة (Static Promotion)**، لكن المترجم غير ملزم بمنحه نفس العنوان عبر جميع مواضع الاستخدام أو وحدات الترجمة؛ لذا لا تعتمد على مساواة العناوين مع `const`.
- **تعديل `static` بأمان دون `static mut`:** في Rust الحديث، أخذ مراجع لـ `static mut` مرفوض افتراضيًا (`static_mut_refs`) لخطورة سباقات البيانات والترادف؛ بدلًا منه استخدم **التعديل الداخلي الآمن (Interior Mutability)** مثل `AtomicUsize` و `Mutex<T>` و `OnceLock<T>` التي تخزّن حالتها في `.data`/`.bss` بضمانات تزامن كاملة.
- **متى تختار `const` ومتى تختار `static`؟** اختر **`const`** افتراضيًا للثوابت العددية والنصوص الصغيرة لأن تضمينها يلغي قراءة الذاكرة. اختر **`static`** فقط عندما تحتاج **عنوان ذاكرة ثابتًا وفريدًا** (مثل الجداول الكبيرة التي لا تريد نسخها في كل استدعاء، أو مؤشر يُمرّر عبر واجهة نظام، أو حالة مشتركة على مستوى البرنامج).

## الأنواع الأساسية، ترتيب البايتات (`Endianness`)، والمحاذاة (`Alignment`)

إضافةً إلى الأعداد الصحيحة الشائعة (`i8`..`i64` و `u8`..`u64` و `usize`)، تضبط هندسة الأنظمة أربع تفاصيل حاسمة في تمثيل البيانات على العتاد:

| المفهوم / النوع | الحجم والخصائص الجوهرية | فخ هندسي أو قاعدة عملية |
| --- | --- | --- |
| **`i128` / `u128` و `isize` / `usize`** | `i128`/`u128` (16 بايت) للمعرفات والحسابات عالية الدقة؛ `isize`/`usize` بحجم مؤشر المنصة (8 بايت على 64-بت) | استخدم `usize` للفهارس والأحجام، و `isize` لإزاحات المؤشرات الموقّعة (`offset`) |
| **`char`** | **4 بايت دائمًا** — يمثّل قيمة Unicode قياسية (**Unicode Scalar Value**: `U+0000..=U+D7FF` و `U+E000..=U+10FFFF`) | ليس بايت ASCII واحدًا كما في C؛ للبايت الخام استخدم `u8` (`b'A'`) لا `char` |
| **`f32` / `f64` (IEEE-754)** | أعداد عشرية 32/64 بت؛ تدعم `NaN` و `±INFINITY` | **`NaN != NaN` دائمًا**؛ لا تعتمد على `==` لاكتشاف `NaN` بل استخدم `.is_nan()` و `.total_cmp()` للفرز الحتمي |
| **ترتيب البايتات (`Endianness`)** | `to_le_bytes()` / `from_le_bytes()` (ترتيب x86/ARM الصغير) مقابل `to_be_bytes()` / `from_be_bytes()` (ترتيب الشبكة Big-Endian) | لا تفترض ترتيب المضيف في البروتوكولات والملفات؛ حوّل صراحةً عند حدود الإدخال/الإخراج |
| **المحاذاة والحشو (`Alignment` & `Padding`)** | `align_of::<T>()` تحدّد مضاعف العنوان المطلوب، و `size_of::<T>()` تشمل الحشو (Padding) | في `struct` قد يضيف المترجم بايتات حشو بين الحقول أو في النهاية لمطابقة أكبر محاذاة |

```rust
use std::mem::{align_of, size_of};

struct PacketMeta {
    flags: u8,
    seq: u32,
}

fn main() {
    // 1) char = 4 بايت، و u128 = 16 بايت
    assert_eq!(size_of::<char>(), 4);
    assert_eq!(size_of::<u128>(), 16);

    // 2) IEEE-754: NaN لا يساوي نفسه أبدًا
    let a = f64::NAN;
    let b = f64::NAN;
    assert!(a.is_nan());
    assert_ne!(a, b);
    assert!(a.total_cmp(&f64::INFINITY).is_gt());

    // 3) ترتيب البايتات (Endianness): تحويل صريح لترتيب الشبكة (Big-Endian) والمحلي الصغير (Little-Endian)
    let port: u16 = 0x1F90; // 8080
    assert_eq!(port.to_be_bytes(), [0x1F, 0x90]);
    assert_eq!(port.to_le_bytes(), [0x90, 0x1F]);
    assert_eq!(u16::from_be_bytes([0x1F, 0x90]), 8080);

    // 4) المحاذاة والحشو: 1 بايت + 4 بايت → حجم فعلي 8 بايت بمحاذاة 4 بايت (3 بايت حشو)
    assert_eq!(align_of::<PacketMeta>(), 4);
    assert_eq!(size_of::<PacketMeta>(), 8);
    let meta = PacketMeta { flags: 1, seq: 99 };
    println!("flags={}, seq={}, size={}B", meta.flags, meta.seq, size_of::<PacketMeta>());
}
```

## صيغة Turbofish (`::<T>`): لماذا توجد نقطتان قبل `<T>`؟

في Rust تُستخدم العلامتان `<` و `>` للمقارنة (`a < b`) ولتحديد المعاملات النوعية معًا؛ ولو كتبت `size_of<u64>()` في تعبير، لالتبس على المحلّل النحوي هل `<` عملية مقارنة أم معامل نوعي. لذلك تفصل Rust الصيغة بـ **`::<T>`** (تُلقّب بـ **Turbofish**):

- **مع الدوال الحرة:** `std::mem::size_of::<u64>()` — الدالة لا تستقبل معاملات، فلا يملك المترجم أي دليل لاستنتاج `T` دون `::<u64>`.
- **مع الدوال المرتبطة بالأنواع:** `Vec::<u8>::new()` — تحدد نوع العنصر `u8` مباشرةً عند الإنشاء بدل كتابة `let v: Vec<u8> = Vec::new();`.
- **متى لا تحتاجها؟** إذا كان النوع واضحًا من توقيع المتغير (`let v: Vec<u8> = Vec::new();`) أو من أول استخدام (`v.push(1u8);`)، يستنتج المترجم `T` تلقائيًا.

## فخاخ التحويل بـ `as` وفيضان الأعداد الصحيحة

المعامل **`as`** بين الأعداد الصحيحة في Rust **لا يتحقق من النطاق أبدًا** ولا يُطلق `panic!`؛ بل يجري أحد ثلاثة سلوكيات صامتة:
1. **اقتطاع البتات العليا (`Truncation`)** عند التضييق (`300u16 as u8 == 44`).
2. **تمديد الإشارة (`Sign Extension`)** عند توسيع عدد موقّع إلى عدد غير موقّع أكبر: يُمدَّد بت الإشارة `1` أولًا إلى العرض الجديد ثم يُفسَّر كعدد غير موقّع (`-1i8 as u16 == 65535`، أي `0xFFFF`).
3. **تشبّع تحويل العشري إلى صحيح (`Float-to-Int Saturation`):** تحويل `f64`/`f32` عبر `as` إلى عدد صحيح يتشبّع صامتًا عند الحدود ويحوّل **`NaN` إلى `0`** (`f64::NAN as u32 == 0` و `f64::INFINITY as u32 == u32::MAX`) بدل السلوك غير المعرّف.

لذلك استبدل `as` في التحويلات الحساسة بـ **`TryFrom` / `TryInto`** (`u8::try_from(wide)`) التي تُرجع `Result` صريحًا عند خروج القيمة عن النطاق.

```rust
fn main() {
    // 1) اقتطاع صامت (Truncation): 300 = 0x012C → يُحفظ البايت الأدنى فقط 0x2C = 44
    let wide: u16 = 300;
    let truncated = wide as u8;
    assert_eq!(truncated, 44);

    // 2) تمديد الإشارة (Sign Extension): -1i8 (0xFF) → يمتد إلى 0xFFFF = 65535u16
    let neg: i8 = -1;
    let extended_u16 = neg as u16;
    assert_eq!(extended_u16, 65_535);
    assert_eq!(neg as u8, 255);
    assert_eq!(255u8 as i8, -1);

    // 3) تشبّع العشري إلى صحيح عبر `as`: NaN → 0، و +∞ → MAX
    let nan_val: f64 = "NaN".parse().unwrap_or(0.0);
    assert!(nan_val.is_nan());
    assert_eq!(nan_val as u32, 0);
    assert_eq!(f64::INFINITY as u32, u32::MAX);

    // 4) البديل الآمن: TryFrom/TryInto للتحويل المفحوص، ودوال الفيضان الصريحة للحساب
    let narrowed_err = u8::try_from(wide);
    assert!(narrowed_err.is_err());
    let safe_narrowed = u8::try_from(wide).unwrap_or(u8::MAX);
    assert_eq!(safe_narrowed, 255);

    assert_eq!(250u8.checked_add(10), None);            // يكشف الفيضان دون panic
    assert_eq!(250u8.saturating_add(10), 255);          // يتوقف عند الحد الأقصى
    assert_eq!(250u8.wrapping_add(10), 4);              // التفاف صريح متطابق في debug و release
    assert_eq!(250u8.overflowing_add(10), (4, true));   // يُرجع الناتج الملتف مع راية الفيضان
    assert_eq!(200u8.strict_add(50), 250);              // يطلق panic! دائمًا عند الفيضان حتى في --release (مستقر منذ Rust 1.91)
    println!("truncated={truncated}, extended_u16={extended_u16}, safe={safe_narrowed}");
}
```

| العملية | سلوك `debug` | سلوك `--release` | متى تستخدمها؟ |
| --- | --- | --- | --- |
| **`a + b`** | `panic!` عند الفيضان | يلتف افتراضيًا ما لم يُفعّل `overflow-checks = true` | حسابات عادية مضمونة ضمن النطاق |
| **`checked_add`** | يُرجع `None` عند الفيضان | يُرجع `None` عند الفيضان | **حسابات الأمن والأحجام والحدود** |
| **`saturating_add`** | يتشبّع عند `MIN`/`MAX` | يتشبّع عند `MIN`/`MAX` | العدادات والمهل الزمنية (`TIMEOUT`) |
| **`wrapping_add`** | يلتف بانتظام (mod $2^n$) | يلتف بانتظام (mod $2^n$) | التشفير ودوال التجزئة (`Hash`) والـ Checksums |
| **`overflowing_add`** | يُرجع `(wrapped, overflowed)` | يُرجع `(wrapped, overflowed)` | حسابات متعددة الكلمات (BigInt / Carry Flag) |
| **`strict_add`** *(Rust 1.91+)* | `panic!` عند الفيضان | **`panic!` عند الفيضان دائمًا** | عندما يكون الفيضان خللًا برمجيًا حتميًا لا يجوز التفافه أبدًا |
| **`u8::try_from(x)`** | `Ok(v)` أو `Err(...)` | `Ok(v)` أو `Err(...)` | **التحويل الآمن بين الأنواع العددية بدل `as`** |
| **`x as T`** | اقتطاع/تمديد إشارة/تشبّع عشري صامت | اقتطاع/تمديد إشارة/تشبّع عشري صامت | فقط بعد إثبات النطاق أو عند قصد تمثيل بتّي صريح |

## أوامر Cargo، بنية `Cargo.toml`، وحتمية وسلسلة توريد البناء

- **أوامر Cargo اليومية:** `cargo new app` للإنشاء، `cargo check` لفحص الأنواع والاستعارة بسرعة دون توليد ملف تنفيذي، `cargo run` للبناء والتشغيل، `cargo build --release` للتفعيل الكامل لتحسينات LLVM، و `cargo build --locked` لإجبار البناء على احترام `Cargo.lock` حرفيًا في بيئات CI والإنتاج.
- **مفاتيح حاسمة في `Cargo.toml`:**
  - **`edition = "2021"` / `"2024"`:** يحدّد إصدار اللغة وتوافق القواعد دون كسر الحزم القديمة داخل نفس المشروع.
  - **`[workspace]`:** يجمع عدة حزم (`members = [...]`) تحت `Cargo.lock` واحد ومجلد `target/` مشترك.
  - **`[lints]` و `[lints] workspace = true`:** يوحّد سياسات تحذيرات `rustc` و `clippy` (مثل منع `unsafe_code` أو التحويلات الخطرة) مركزيًا عبر كل حزم مساحة العمل.
- **`Cargo.toml` مقابل `Cargo.lock`:** يحدد `Cargo.toml` نطاقات الإصدارات المسموحة (SemVer مثل `1.4`)، بينما يثبّت `Cargo.lock` **الإصدار الدقيق وبصمة التحقق (Checksum)** لكل تبعية وتبعية فرعية لتحقيق بناء حتمي قابل للتكرار (Deterministic Build).
- **تحصين سلسلة التوريد (`Supply Chain Security`):** إلى جانب `Cargo.lock` و `--locked`، تعتمد فرق الأنظمة والأمن أربع أدوات قياسية: **`cargo audit`** (فحص الثغرات المعروفة في قاعدة RustSec)، **`cargo deny`** (سياسات التراخيص والمصادر والثغرات والتبعيات المكررة)، **`cargo vendor`** (تخزين الشيفرة المصدرية للتبعيات محليًا للبناء المعزول)، و **`cargo-vet`** (توثيق ومراجعة تدقيق التبعيات بشيفرة موقّعة قبل اعتمادها).

| نوع الحزمة | هل نُدخل `Cargo.lock` في Git؟ | لماذا؟ |
| --- | --- | --- |
| **حزمة تنفيذية (`Binary`: `src/main.rs`)** | **نعم — دائمًا** | يضمن أن كل مطوّر وخادم CI ونسخة إنتاج يبني نفس شجرة التبعيات بالبايت دون مفاجآت ترقية صامتة |
| **حزمة مكتبية (`Library`: `src/lib.rs`)** | **لا** | يتجاهل Cargo ملف `Cargo.lock` الخاص بالمكتبات عند استيرادها؛ تركه خارج Git يتيح لاختبارات المكتبة اكتشاف التوافق مع أحدث إصدارات SemVer المسموحة |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا الثبات افتراضي؟** يمنع الطفرات العرضية ويجعل مواضع التغيير مرئية فورًا عند قراءة الكود، وهو حجر الأساس لقواعد الملكية والتزامن لاحقًا.
- **حدود `as`:** في Rust يُفترض أن المبرمج يقصد دلالات البتات عند كتابة `as`؛ لذلك لا يمنع المترجم `300u16 as u8` ولا يحذّر منه افتراضيًا. في أنظمة الأمن أو تحليل الحزم الشبكية، يؤدي تحويل طول سالب (`-1i32 as usize`) عبر **تمديد الإشارة** إلى رقم ضخم جدًا (**`18446744073709551615` على معمارية 64-بت** حيث `usize` بعرض 64 بت) يسبّب رفض تخصيص أو تجاوز حدود خطير. استخدم `usize::try_from(len)` بدلًا منه.

## خطأ شائع

> **الخطأ:** الاعتماد على `cargo run` دون `--release` لقياس الأداء، أو افتراض أن `as` يتحقق من تجاوز النطاق مثلما يفعل `debug` مع `+`، أو تعديل `static` عبر `static mut`.
> **التصحيح:** وضع `debug` يفحص فيضان العمليات الحسابية (`+`/`-`/`*`) ويعطّل التحسينات، لكنه **لا يفحص `as` أبدًا**. في الإنتاج استخدم `--release` (وفعّل `overflow-checks = true` عند الحاجة) مع `TryFrom`/`TryInto` ودوال `checked_*`/`saturating_*`/`strict_*`، واعتمد `Atomic*`/`Mutex`/`OnceLock` بدلًا من `static mut`.

## توقّع النتيجة

ما القيمتان اللتان سيطبعهما هذا البرنامج؟

```rust
fn main() {
    let x = 10u8;
    {
        let x = x.checked_add(250);
        println!("داخل النطاق: {x:?}");
    }
    let narrowed = 260u16 as u8;
    let sign_ext = -1i8 as u16;
    println!("خارج النطاق: x={x}, narrowed={narrowed}, sign_ext={sign_ext}");
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`داخل النطاق: None`** (لأن `10 + 250 = 260` يتجاوز `u8::MAX = 255`)، ثم **`خارج النطاق: x=10, narrowed=4, sign_ext=65535`**؛ لأن التظليل يعيش داخل القوسين `{ ... }` فقط، بينما `260u16 as u8` يقتطع البتات العليا (`260 - 256 = 4`) بصمت، و `-1i8 as u16` يجري **تمديد إشارة** من `0xFF` إلى `0xFFFF` (`65535`).

</details>

## تحدي

عرّف ثابتًا `TIMEOUT_MS: u32 = 1_500` وثابتًا ساكنًا `APP_NAME: &str = "edge-gw"`، ثم احسب حجم ومحاذاة `u32` بالبايتات باستخدام Turbofish (`std::mem::size_of::<u32>()` و `std::mem::align_of::<u32>()`). ابدأ بنص `let retries = "###";`، وظلّله إلى `u32` بأمان باستخدام `u32::try_from(retries.len()).unwrap_or(u32::MAX)`، ثم احسب إجمالي المهلة باستخدام `saturating_mul(TIMEOUT_MS)` واطبع `APP_NAME` وحجم ومحاذاة `u32` وإجمالي المهلة.

<details>
<summary>الحل المقترح</summary>

```rust
const TIMEOUT_MS: u32 = 1_500;
static APP_NAME: &str = "edge-gw";

fn main() {
    let u32_size = std::mem::size_of::<u32>();   // Turbofish لتحديد النوع صراحةً
    let u32_align = std::mem::align_of::<u32>();
    let retries = "###";                         // &str: طول النص يمثّل عدد المحاولات (3)
    let retries: u32 = u32::try_from(retries.len()).unwrap_or(u32::MAX); // ✅ تحويل مفحوص عبر TryFrom
    let total = retries.saturating_mul(TIMEOUT_MS);
    println!("app={APP_NAME}, u32={u32_size}B (align={u32_align}B), إجمالي المهلة={total}ms");
}
```

</details>

---

- المتغيرات ثابتة افتراضيًا؛ استخدم `mut` لتعديل القيمة فقط، والتظليل لتغيير النوع، و `const` للتضمين وقت الترجمة (بلا عنوان ثابت مضمون)، و `static` لعنوان ثابت وحيد مع التعديل الداخلي الآمن (`Atomic*`/`Mutex`/`OnceLock`) بدل `static mut`.
- اضبط تمثيل البيانات على العتاد: `char` بحجم 4 بايت، `NaN != NaN` في IEEE-754، `to_le_bytes`/`from_be_bytes` لترتيب البايتات، و `size_of::<T>`/`align_of::<T>` للمحاذاة والحشو، مع حدود الرؤية `mod`/`pub`/`use`.
- لا تثق بـ `as` عند التضييق أو تمديد الإشارة أو تحويل العشري؛ استخدم `TryFrom`/`TryInto` ودوال `checked_*`/`saturating_*`/`overflowing_*`/`strict_*` في حسابات الأنظمة الحساسة.
- ثبّت `Cargo.lock` داخل Git للتطبيقات التنفيذية مع `--locked` و `[workspace]` و `[lints] workspace = true` وأدوات سلسلة التوريد (`cargo audit`, `cargo deny`, `cargo vendor`, `cargo-vet`)؛ وطبّق أساسيات المستوى عمليًا في [`examples/level-01-log-scanner/`](../examples/level-01-log-scanner/) ومختبر البدء [`exercises/ex-01-ownership/`](../exercises/ex-01-ownership/).

**المصادر:** [The Rust Programming Language (Ch. 1–3)](https://doc.rust-lang.org/book/)، [The Rust Reference (Items & Type Casts)](https://doc.rust-lang.org/reference/)، [The Cargo Book (Cargo.toml vs Cargo.lock)](https://doc.rust-lang.org/cargo/guide/cargo-toml-vs-cargo-lock.html) | **التالي:** [1.2 الدوال، التعبيرات، والتحكم في المسار](02-functions-and-control-flow.md)
