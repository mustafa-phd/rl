# 11.1 الهندسة العكسية ولغة التجميع (`x86_64` / `ARM64`)

عندما تترجم برنامج Rust، يحوّله المترجم إلى تعليمات آلة رقمية داخل ملف تنفيذي (بصيغة **`ELF`** — *Executable and Linkable Format* على Linux). **الهندسة العكسية (`Reverse Engineering`)** وقراءة **لغة التجميع (`Disassembly`)** تعني قراءة هذه التعليمات للتحقق مما ولّده المترجم فعليًا، وحتى لتحليل **الثنائيات المجرَّدة (`Stripped Binaries`)** التي حُذفت منها أسماء الدوال.

**خريطة الدرس:** برنامج عملي يثبّت واجهة دالة ويقيس مؤشرًا عريضًا ← اتفاقيات الاستدعاء وإطارات المكدس ← تثبيت حدود الواجهة الثنائية في Rust ← المؤشرات العريضة وجدول الدوال الافتراضية ← تحسينات الفجوات ← مثال عملي وخطأ كائن السمة ← ملحق التحصين المتقدّم للإنتاج.

## برنامجك الأول: دالة بواجهة ثابتة ومؤشر عريض

**المشكلة:** كيف تظهر دالة Rust ذات واجهة ثابتة ومؤشر كائن السمة (`&dyn Verifier`) داخل الملف التنفيذي (`ELF`) قبل الغوص في تعليمات التجميع؟

**التشبيه:** تصدير دالة بـ `extern "C"` و`#[unsafe(no_mangle)]` يشبه **تثبيت لافتة باب رسمية بلغة متّفق عليها دوليًا** حتى يعثر عليها أي رابط أو محلّل عكسي باسمها الدقيق، بينما يشبه `&dyn Verifier` **بطاقة عبور مزدوجة (`16B`)** تحمل رقم الغرفة ودليل الخدمات معًا؛ ويتوقف التشبيه لأن المترجم لا يتحقق من تطابق توقيع المستدعي الأجنبي وقت الربط.

```rust
use std::mem::size_of;

trait Verifier { fn ok(&self, x: u64) -> bool; }
struct Gate(u64);
impl Verifier for Gate { fn ok(&self, x: u64) -> bool { (x ^ self.0) == 0 } }

// SAFETY: اسم الرمز `fast_xor` فريد ولا يتصادم مع رموز الرابط.
#[unsafe(no_mangle)]
pub extern "C" fn fast_xor(a: u64, b: u64) -> u64 { a ^ b }

let gate = Gate(0xAA);
let obj: &dyn Verifier = &gate;
let (x, sz) = (fast_xor(0xAA, 0xFF), size_of::<&dyn Verifier>());
println!("xor=0x{x:X} | ok={} | dyn={sz}B", obj.ok(0xAA));
// xor=0x55 | ok=true | dyn=16B
```

**شرح خطوةً بخطوة:**
1. يثبّت `#[unsafe(no_mangle)]` مع `extern "C"` اسم الدالة `fast_xor` واتفاقية استدعائها في الملف التنفيذي فتُعيد `0x55` (`0xAA ^ 0xFF`).
2. يحول `let obj: &dyn Verifier = &gate;` المرجع إلى مؤشر عريض بحجم `16` بايت على معمارية 64-بت (عنوان البيانات + عنوان `vtable`)، ثم يستدعي `obj.ok(0xAA)` ديناميكيًا. الآن سنفكّك كل فكرة من هذه الأفكار واحدةً تلو الأخرى.

---

## 1. اتفاقيات الاستدعاء وإطارات المكدس (`System V AMD64` مقابل `AAPCS64`)

**المشكلة:** على مستوى المعالج لا توجد أسماء متغيرات؛ فكيف تتفق الدالة المستدعية مع الدالة المستدعاة على مكان المعاملات، ومكان النتيجة، والسجلات التي يجب حفظها؟

**التشبيه:** الأمر يشبه **بروتوكول تسليم طرود بين موظفَين**: يضع المُرسِل الطرد الأول في الخانة 1 والثاني في الخانة 2، ويستلم الإيصال من خانة النتيجة؛ ويتوقف التشبيه لأن المعالج لا يفحص نوع الطرد، فإن أخطأت الاتفاقية قرأ بايتات عشوائية بصمت.

تحدّد **اتفاقية الاستدعاء (`Calling Convention`)** هذا العقد الصارم بين **سجلات المعالج (`Registers`)** و **المكدس (`Stack`)** وفق اتفاقيتَي Linux القياسيتين: **`System V AMD64`** (معيار `x86_64` على Unix/Linux) و **`AAPCS64`** (*ARM Architecture Procedure Call Standard* لـ `ARM64`):

| البُعد | `x86_64` — **`System V AMD64`** (Linux / BSD) | `ARM64` — **`AAPCS64`** (Linux ARM64) |
| --- | --- | --- |
| **معاملات الأعداد والمؤشرات** | `rdi`, `rsi`, `rdx`, `rcx`, `r8`, `r9` (ثم المكدس) | `x0`, `x1`, `x2`, `x3`, `x4`, `x5`, `x6`, `x7` (ثم المكدس) |
| **معاملات الفاصلة العائمة / المعالجة المتجهية (`SIMD`)** | `xmm0..xmm7` | `v0..v7` (`d0..d7` / `s0..s7`) |
| **قيمة الإرجاع** | `rax` (و`rdx` حتى `16B`)؛ الأكبر عبر مؤشر خفي `sret` في `rdi` | `x0` (و`x1` حتى `16B`)؛ الأكبر عبر مؤشر النتيجة في `x8` |
| **سجلات محفوظة (`Callee-Saved`)** | `rbx`, `rbp`, `r12..r15` (تحفظها الدالة المستدعاة) | `x19..x28`، ومؤشر الإطار `x29` (`fp`)، و`sp` |
| **سجلات مؤقتة (`Caller-Saved`)** | `rax`, `rcx`, `rdx`, `rsi`, `rdi`, `r8..r11` | `x0..x15` (`x16`/`x17` للرابط، `x30` سجل العودة `lr`) |
| **محاذاة المكدس (`Stack Alignment`)** | `rsp` محاذًى لـ `16B` قبل `call` (يصبح `% 16 == 8` عند الدخول) | `sp` محاذًى لـ `16B` دائمًا وإلا استثناء عتادي |
| **المنطقة الحمراء (`Red Zone`)** | `128B` أسفل `rsp` للدوال الورقية (ممنوعة في النواة) | لا توجد `Red Zone` في Linux `AAPCS64` القياسي |

وعند دخول أي دالة غير ورقية وخروجها، يُنشئ المترجم **إطار المكدس (`Stack Frame`)** — وهو المساحة المحلية المحجوزة لمتغيرات الدالة وعنوان العودة — عبر مقدمة (**`Prologue`**) وخاتمة (**`Epilogue`**):

```text
# x86_64 (System V AMD64 — مع مؤشر الإطار)          # ARM64 (AAPCS64)
push  rbp                  ; حفظ مؤشر الإطار السابق  stp  x29, x30, [sp, #-32]! ; حفظ fp/lr وحجز 32B
mov   rbp, rsp             ; تثبيت بداية الإطار      mov  x29, sp               ; تثبيت fp
sub   rsp, 0x20            ; حجز متغيرات محلية 32B   ...                        ; جسم الدالة (bl)
...                        ; جسم الدالة              ldp  x29, x30, [sp], #32   ; استعادة fp/lr
leave                      ; mov rsp, rbp; pop rbp   ret                        ; قفز إلى x30 (lr)
ret                        ; سحب عنوان العودة
```

**شرح خطوةً بخطوة:**
1. تحفظ المقدمة (`Prologue`) مؤشر الإطار السابق (`rbp` أو `x29`/`x30`) وتحجز مساحة المتغيرات المحلية على المكدس.
2. تستعيد الخاتمة (`Epilogue`) الإطار السابق وتقفز إلى عنوان العودة (`ret`).
3. في بناء `--release` قد يحذف المترجم مؤشر الإطار لتوفير سجل، لذا فعّل `-C force-frame-pointers=yes` عند التحليل بـ `perf`.

---

## 2. تثبيت الواجهة الثنائية (`ABI`) في Rust: لماذا `extern "Rust"` غير مستقر؟

**المشكلة:** يغيّر مترجم Rust ترتيب حقول الهياكل ويشوّه أسماء الدوال افتراضيًا لتحسين الأداء، فكيف نثبّت اسم الدالة وتخطيط الهيكل للتعامل مع C أو لتتبّعها في التجميع؟

**التشبيه:** واجهة `extern "Rust"` تشبه **مخزنًا داخليًا يعيد ترتيب رفوفه كل أسبوع لتسريع الجلب**، بينما `#[repr(C)]` و`extern "C"` هما **مخطط جمركي موحّد** لا يتغير؛ ويتوقف التشبيه لأن `#[unsafe(no_mangle)]` تثبّت اللافتة فقط ولا تثبّت ترتيب الرفوف.

```rust
#[repr(C)]
struct Packet { tag: u8, len: u32 } // يثبّت ترتيب الحقول كما كُتبت مع حشو متوقع

// SAFETY: اسم الرمز `add_len` فريد ولا يتصادم مع رموز الرابط.
#[unsafe(no_mangle)]
pub extern "C" fn add_len(p: &Packet, extra: u32) -> u32 {
    p.len.wrapping_add(extra)
}

let pkt = Packet { tag: 1, len: 64 };
println!("sum={} | size={}B", add_len(&pkt, 16), std::mem::size_of::<Packet>());
// sum=80 | size=8B
```

**شرح خطوةً بخطوة:**
1. يمنع `#[repr(C)]` إعادة ترتيب الحقول (`Struct Field Reordering`) التي يجريها `#[repr(Rust)]` لتقليص الحشو (`Padding`) وإسقاط الأنواع الصفرية (`ZST`).
2. تمنع `#[unsafe(no_mangle)]` (الإلزامية في **Rust 2024** لأن تصادم الرموز وقت الربط يسبّب **سلوكًا غير معرَّف `UB`**) تشويه الاسم (`Name Mangling`) فقط، بينما تثبّت `extern "C"` اتفاقية الاستدعاء (`System V AMD64` أو `AAPCS64`).
3. لظهور الدالة مستقلّةً في التجميع داخل نفس الحزمة دون تضمين، أضف `#[inline(never)]`.

*(تذكير سريع: في `size_of::<Packet>()` يمرّر `::<T>` النوع صراحةً وقت الترجمة؛ راجع [الدرس 1.1](../level-01-foundations/01-cargo-variables-and-types.md) و[الدرس 2.2](../level-02-domain-and-abstractions/02-generics-and-trait-bounds.md)).*

---

## 3. المؤشرات العريضة (`Fat Pointers`) وجدول الدوال الافتراضية (`Vtable`)

**المشكلة:** بعد تجريد الرموز (`strip`)، كيف تميّز في التجميع بين مؤشّر C عادي ومؤشّر شريحة `&[T]` أو سلسلة `&str` أو كائن سمة `&dyn Trait` في Rust؟

**التشبيه:** مؤشّر C العادي يشبه **مفتاح غرفة يحمل رقمها فقط (`8B`)**، أما المؤشر العريض في Rust فيشبه **بطاقة مزدوجة (`16B`)** تحمل رقم الغرفة ومعها إما عدد السكان (`len`) أو دليل الخدمات (`vtable_ptr`)؛ ويتوقف التشبيه لأن سلاسل `&str` لا تنتهي ببايت صفري `\0` بل تعتمد كليًا على هذا الطول.

يوضّح المخطط التالي كيف يمرّر المعالج زوج `(data_ptr, vtable_ptr)` في سجلّين متجاورين (`rdi`/`rsi` على `x86_64` أو `x0`/`x1` على `ARM64`) مع جدول **`Vtable`** في قسم القراءة فقط بعد الربط (`.data.rel.ro`):

```text
  Stack (نمو للأسفل)               Registers (System V)           .data.rel.ro (Vtable)
+----------------------------+     +--------------------+        +------------------------+
| Saved RIP (عنوان العودة)   |     | rdi = data_ptr     |---+    | +0x00: drop_in_place   |
+----------------------------+     | rsi = vtable_ptr   |---|--->| +0x08: size  (u64 LE)  |
| Saved RBP  <--- rbp        |     | rdx = arg_1        |   |    | +0x10: align (2^k)     |
+----------------------------+     +--------------------+   |    | +0x18: method_0        |
| Local vars <--- rsp        |                              |    +------------------------+
+----------------------------+     Object in RAM            |
| Red Zone (128B للورقية)    |     +--------------------+   |
+----------------------------+     | Gate { key: u64 }  |<--+
                                   +--------------------+
```

عند استدعاء `obj.check(token)`، يولّد المترجم استدعاءً غير مباشر عبر الـ `Vtable` (مثل `call qword ptr [rax + 0x18]`). أما مع **التعميم (`Monomorphization`)** مثل `fn f<T: Verifier>(v: &T)`، فينسخ المترجم دالة مستقلة لكل نوع ملموس بلا أي `Vtable` ويضمّنها لسرعة أعلى على حساب حجم الثنائي.

يفصّل الجدول التالي التخطيط الفعلي لـ `Vtable` في `rustc` على معمارية 64-بت (تفصيل تنفيذي لـ `rustc` وليس ABI مضمونًا عبر الإصدارات):

| الإزاحة (`64-bit`) | الحقل في الـ `Vtable` | المعنى العملي عند التحليل العكسي |
| --- | --- | --- |
| **`+0x00`** | `drop_in_place::<T>` | `0x0` (`NULL`) إذا لم يحتج النوع لـ `Drop`، أو مؤشّر دالة الهدم إن احتاجه |
| **`+0x08`** | `size` (`usize`) | حجم النوع الملموس بالبايت — عدد صحيح صغير لا عنوان كود! |
| **`+0x10`** | `align` (`usize`) | محاذاة النوع بالبايت (قوة للعدد 2 مثل `1, 2, 4, 8`) |
| **`+0x18`** | `method_0` | مؤشر أول دالة في السمة (وتليه بقية الدوال عند `+0x20` ...) |

**شرح خطوةً بخطوة:**
1. عند استدعاء `obj.check(token)`، يقفز المعالج استدعاءً غير مباشر عبر `Vtable` (`call qword ptr [rax + 0x18]`)، بينما ينسخ التعميم (`Monomorphization`) دالة مستقلة لكل نوع بلا `Vtable`.
2. في **Ghidra**، أي ترويسة في `.data.rel.ro` تبدأ بـ `0x0` أو مؤشر دالة يتلوها **عددان صغيران** (`size` و`align`) ثم عناوين دوال هي بصمة `Rust Vtable`.
3. لا تعتمد `&str` على `\0` بل تُخزَّن متلاصقةً في `.rodata`، فتُقرأ بتتبّع زوج `(ptr, len)` في موقع الاستدعاء.

---

## 4. تحسينات الفجوات (`Niche Optimizations`)

**المشكلة:** تغليف نوع داخل `Option<T>` يحتاج عادةً بايتًا إضافيًا للتمييز بين `Some` و`None`؛ كيف يتفادى `rustc` هذه الكلفة الزائدة في الذاكرة؟

**التشبيه:** تخيّل **استمارة تطلب رقم هاتف غير صفري**: بدل إضافة خانة منفصلة لـ «لا يوجد رقم»، تتفق على أن القيمة `0` تعني «فارغ»؛ ويتوقف التشبيه عند `Option<bool>` لأن قيم الفجوة (`2..=255`) ليست ثابتة الرقم في المواصفة بخلاف `0x0` في المراجع.

```rust
use std::mem::size_of;
use std::num::NonZeroU64;

assert_eq!(size_of::<Option<&u64>>(), 8);       // 0x0 مضمونة لـ None (NPO)
assert_eq!(size_of::<Option<NonZeroU64>>(), 8); // 0 مضمونة لـ None (NPO)
assert_eq!(size_of::<Option<bool>>(), 1);       // فجوة ضمن 2..=255 لـ None
println!("niche sizes: &u64={}B, NonZero={}B, bool={}B",
    size_of::<Option<&u64>>(), size_of::<Option<NonZeroU64>>(), size_of::<Option<bool>>());
// niche sizes: &u64=8B, NonZero=8B, bool=1B
```

**شرح خطوةً بخطوة:**
1. المرجع `&u64` لا يكون `0x0` أبدًا، و`NonZeroU64` لا يكون `0` أبدًا، فيستغل المترجم هذه القيمة المستحيلة (**الفجوة — `Niche`**) لتمثيل `None` بلا بايت إضافي.
2. في التجميع يظهر فحص `if let Some(p) = opt_ref` كتعليمة `test rdi, rdi; je ...` تمامًا كفحص `NULL` في C.
3. يحتل `Option<bool>` بايتًا واحدًا لأن `bool` لا يقبل إلا `0` أو `1`، فتُستخدم إحدى القيم في `2..=255` لتمثيل `None`.

---

## مثال عملي: تتبّع بصمة ABI و `Vtable` واسم النوع في `.rodata`

**المشكلة:** نريد التحقق عمليًا من أن الثنائي يحتفظ بحجم المؤشر العريض (`2 * usize`) وباسم النوع في `.rodata` مع تثبيت توقيع دالة `extern "C"`.

**التشبيه:** يشبه ذلك **بصمة طرود مشحونة**: حتى لو نزعت اسم الموظف (`strip`)، تبقى أبعاد الصندوق (`16B`) وملصق المحتوى (`.rodata`) واضحَين على جهاز الفحص.

<!-- verify: nondeterministic-stdout -->
```rust
use std::{any::type_name, mem::size_of};

trait Verifier { fn check(&self, token: u64) -> bool; }
struct Gate { key: u64 }
impl Verifier for Gate {
    fn check(&self, token: u64) -> bool { (token ^ self.key) == 0 }
}

let gate = Gate { key: 0xDEAD_BEEF };
let obj: &dyn Verifier = &gate; // زوج (data_ptr, vtable_ptr) بحجم 16B
assert_eq!(size_of::<&dyn Verifier>(), 2 * size_of::<usize>());
assert!(obj.check(0xDEAD_BEEF));
println!("type={} | dyn_size={}B", type_name::<Gate>(), size_of::<&dyn Verifier>());
// type=<crate>::Gate | dyn_size=16B
```

**شرح خطوةً بخطوة:**
1. يحوّل التعيين `let obj: &dyn Verifier = &gate;` المرجع العادي إلى مؤشّر عريض يحمل عنوان `gate` وعنوان جدول `Vtable`.
2. يؤكّد `size_of::<&dyn Verifier>() == 2 * size_of::<usize>()` حجم `16` بايت على معمارية 64-بت.
3. تكشف `type_name::<Gate>()` أن سلاسل أسماء الأنواع تبقى مخزَّنة في قسم `.rodata` حتى بعد تجريد جدول الرموز.

> **حزمة عملية ومختبر بداية:** جرّب `rotl32` ومصنّف تشويه الرموز `classify_rust_symbol` ومحلّل ترويسة `parse_vtable_header` في `abi.rs` داخل [`examples/level-11-security`](../examples/level-11-security)، وطبّقها أولًا من اختبارات فاشلة في [`exercises/ex-11-hardening`](../exercises/ex-11-hardening/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-11-hardening`.

### خطأ قريب (Near-Miss)

عند تصميم سمة لفحص البايتات عبر إرسال ديناميكي (`&dyn RawInspect`)، قد يضيف المبرمج دالة عامة `<T>` داخل السمة دون أن ينتبه إلى أن جدول `Vtable` ثابت الحجم وقت الترجمة:

```rust,compile_fail,E0038
trait RawInspect {
    fn decode<T>(&self, x: T); // دالة عامة لا يمكن وضعها في Vtable ثابت!
}

// ❌ خطأ ترجمة E0038: سمة غير متوافقة مع التوجيه الديناميكي (Not Dyn-Compatible)
fn inspect(v: &dyn RawInspect) { let _ = v; }
```

**لماذا يفشل؟** جدول `Vtable` في الثنائي مصفوفة عناوين دوال **ثابتة الحجم وقت الترجمة**. الدالة العامة `fn decode<T>` يمكن استدعاؤها بعدد غير محصور من الأنواع `T` عبر التعميم (`Monomorphization`)، فلا يمكن حجز خانة واحدة لها في الجدول، فيرفض المترجم بناء `dyn RawInspect` بالخطأ **`E0038`**.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا تبقى بصمات Rust حتى بعد تجريد الرموز (`strip`)؟** أمر `strip` يحذف جدول الرموز فقط ولا يمس `.rodata` ولا `.data.rel.ro`؛ فتبقى سلاسل `panic!` و`type_name` وجداول `Vtable`. لا تعتمد أبدًا على إخفاء الشيفرة كبديل للتشفير أو عزل الأسرار.
- **حدود ABI الافتراضي في Rust:** التمثيل `extern "Rust"` غير مستقر وقد يعيد ترتيب المعاملات أو يضمّن الدالة؛ لتثبيت التوقيع في التجميع استخدم `extern "C"` و`#[inline(never)]`.
- **متى يختفي فحص الحدود (`panic_bounds_check`)؟** عندما تفهرس عبر المكرّرات (`iter()`) أو `get()` أو تثبت الحد مسبقًا (`assert!(i < buf.len())`)، يحذف محرّك التحسين `LLVM` فحص الحدود تمامًا — والتحقق الحقيقي يكون عبر `cargo asm --release` لا بالتخمين.

## خطأ شائع

> **الخطأ:** تفعيل `strip = true` وحده والاعتقاد أن الثنائي أصبح عصيًا على الهندسة العكسية أو خاليًا من أسماء الحزم والمسارات.
> **التصحيح:** `strip` يحذف جدول الرموز فقط، بينما تبقى سلاسل `panic!` ومسارات المصدر وجداول `Vtable` في `.rodata` و`.data.rel.ro`؛ امحُ المسارات بـ `--remap-path-prefix` وفعّل `panic = "abort"` ولا تضع أسرارًا ثابتة أبدًا داخل الثنائي.

## توقّع النتيجة

كم حجم المرجع `&[u8]` (شريحة) مقارنةً بالمرجع `&u8` على معمارية 64-بت، ولماذا يظهر في سجلّين (`rdi`, `rsi`) عند التمرير؟

```rust
use std::mem::size_of;
println!("&u8={}B | &[u8]={}B", size_of::<&u8>(), size_of::<&[u8]>());
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`&u8=8B | &[u8]=16B`**.
لأن الشريحة `&[u8]` مؤشر عريض `(ptr, len)`، فيمرّره المترجم في سجلّين متجاورين (`rdi`/`rsi` على `x86_64` أو `x0`/`x1` على `ARM64`) — وهي أبرز علامة لتمييز شرائح Rust وسلاسل `&str` في Ghidra.

</details>

## تحدي

اكتب دالة `#[unsafe(no_mangle)] pub extern "C" fn bswap_and_rotr64(x: u64, n: u32) -> u64` تعكس ترتيب بايتات `x` عبر `swap_bytes()` ثم تُدوّر الناتج يمينًا بمقدار `n` بت عبر `rotate_right(n)`، وتحقّق من أن `0x0102_0304_0506_0708` عند `n = 8` ينتج `0x0108_0706_0504_0302` (على `x86_64` يُترجمها LLVM لتعليمتَي `bswap rax` و`ror rax, cl`).

<details>
<summary>الحل المقترح</summary>

```rust
// SAFETY: اسم الرمز `bswap_and_rotr64` فريد ولا يتصادم مع رموز الرابط.
#[unsafe(no_mangle)]
pub extern "C" fn bswap_and_rotr64(x: u64, n: u32) -> u64 {
    x.swap_bytes().rotate_right(n)
}

assert_eq!(bswap_and_rotr64(0x0102_0304_0506_0708, 0), 0x0807_0605_0403_0201);
assert_eq!(bswap_and_rotr64(0x0102_0304_0506_0708, 8), 0x0108_0706_0504_0302);
println!("bswap_and_rotr64 ABI verified");
// bswap_and_rotr64 ABI verified
```

**شرح خطوةً بخطوة:**
1. تصدّر `#[unsafe(no_mangle)] pub extern "C"` الرمز بواجهة C القياسية، وتعكس `swap_bytes()` البايتات قبل التدوير اليميني `rotate_right(n)`.
2. تتحقّق عبارتا `assert_eq!` من عكس البايتات وحده (`n = 0`) ومن الجمع بين العكس والتدوير بمقدار `8` بتات يمينًا.

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

بعد إتقان اتفاقيات الاستدعاء والمؤشرات العريضة وجداول `Vtable`، يجمع هذا الملحق تفاصيل تحليل الثنائيات المجرَّدة وتقليص البصمة الثنائية في خطوط الإنتاج.

### 1. تشويه الرموز (`v0` مقابل `legacy`) وبصمة `panic_bounds_check`

- **تشويه الرموز (`Symbol Mangling`):** يضيف المترجم معلومات النوع والوحدة إلى اسم الدالة منعًا لتصادم الأسماء عند الربط:
  - **صيغة `v0`** (الافتراضية في **`rustc 1.97+`**، `-C symbol-mangling-version=v0`، RFC 2603) تبدأ بالبادئة **`_R`** متبوعةً بوسم المسار (`_RNv` للعناصر العادية، `_RINv` للدوال العامة، `_RNC` للإغلاقات) وتُرمّز المعاملات العامة بدقة بلا غموض، ويفكّ `objdump -dC` الحديث و`rustfilt` وGhidra تشويهها.
  - **صيغة `legacy`** (الافتراضية تاريخيًا حتى `rustc 1.96`) تنتج أسماء بصيغة `_ZN...17h<16-hex-hash>E`.
  - **إيجابيات كاذبة في `classify_rust_symbol`:** فحص `symbol.starts_with("_R")` وحده يصنّف رموز C مثل `_READ` و`_RESET` خطأً كـ `v0`، لذا افحص وسوم جذر `v0` الصالحة بعد `_R` (`_RN`، `_RI`، `_RC`) قبل التفويض إلى `rustfilt` أو `rustc-demangle` (انظر مختبر [`ex-11-hardening`](../exercises/ex-11-hardening/src/lib.rs)).
  - **التطبيق المرجعي في المستوى 11:** توفّر [`examples/level-11-security/src/abi.rs`](../examples/level-11-security/src/abi.rs) (المُصدَّرة عبر [`examples/level-11-security/src/lib.rs`](../examples/level-11-security/src/lib.rs)) تصنيف `ManglingScheme` (`classify_rust_symbol`) وفك ترويسة `VtableHeader` (`parse_vtable_header`).
- **بصمة `core::panicking::panic_bounds_check`:** كل فهرسة `slice[i]` لم يثبت LLVM سلامتها تولّد مقارنة `cmp i, len; jae .Lpanic` تقفز لكتلة باردة تمرّر هيكل `core::panic::Location` (اسم الملف والسطر والعمود). البحث عنها في Ghidra يدلّك فورًا على حلقات معالجة المخازن.

### 2. فحص التجميع الفعلي وتقليص البصمة الثنائية (`cargo asm`, `objdump`, `RUSTFLAGS`)

استخدم الأوامر التالية لفحص التجميع الناتج لأي دالة وتقليص الرموز والمسارات المحلية المسربة في بناء الإصدار:

```bash
# 1) فك تجميع دالة واحدة بتحسينات الإصدار (يتطلب cargo-show-asm):
cargo asm --release my_crate::fast_xor

# 2) فك تجميع الثنائي مع فك تشويه أسماء Rust (Demangle):
objdump -dC target/release/my_app | grep -A 20 "<fast_xor>:"

# 3) إزالة المسارات وتجريد الرموز أو فصل DWARF في أرشيف .dwp (مع debuginfo=2):
RUSTFLAGS="-C debuginfo=2 -C split-debuginfo=packed -C strip=symbols -C panic=abort \
  --remap-path-prefix=$HOME=/build --remap-path-prefix=$PWD=/src" \
  cargo build --release
```

### 3. ماذا تُزيل أعلام التحصين وماذا تترك خلفها؟

| الإجراء / العلم | ما الذي يُزيله فعليًا؟ | ما الذي **يبقى** في الثنائي رغم ذلك؟ |
| --- | --- | --- |
| **`-C strip=debuginfo`** | أقسام معلومات التنقيح الثقيلة (`DWARF`) فقط — يُبقي `.symtab` لأدوات `perf` | `.symtab`/`.strtab`، دوال `.text`، جداول `Vtable` في `.data.rel.ro`، و`.rodata` |
| **`-C split-debuginfo=packed`** | يفصل `DWARF` في أرشيف `.dwp` مستقل (**يتطلب `debug = true` في `[profile.release]` أو `-C debuginfo=2`** لأن `[profile.release]` يُعطّل `debug = false` افتراضيًا فلا يُنتج أي `DWARF` دونه) | دوال `.text`، سلاسل `.rodata`، جداول `Vtable`، و`.symtab` ما لم تُضف `strip` |
| **`-C strip=symbols`** (`strip = true`) | جدول الرموز (`.symtab`/`.strtab`) ومعلومات `DWARF` معًا | دوال `.text`، جداول `Vtable` في `.data.rel.ro`، سلاسل `.rodata`، و`.dynsym` |
| **`-C panic=abort`** | شيفرة فك المكدس (`Unwinding`) ومنصّات الهبوط (يُصغّر الثنائي ~10–25%) | رسائل `panic!` ومواقع `Location`، ويبقى `.eh_frame` ما لم تمرّر `-C force-unwind-tables=no` |
| **`--remap-path-prefix`** | المسارات المحلية الحساسة (اسم المستخدم ومسار المشروع ومسار `.cargo/registry`) | أسماء الملفات النسبية (`src/main.rs`) وأسماء الحزم في `type_name::<T>()` |

### 4. خريطة أدوات التحليل العكسي لثنائيات Rust

| المعمارية / الأداة | الدور الهندسي | ما تبحث عنه عند التحليل العكسي |
| --- | --- | --- |
| **`x86_64` (`System V AMD64`)** | المعاملات: `rdi..r9` — الإرجاع: `rax, rdx` | إطار المكدس (`rbp`/`rsp`)، `call`/`ret`، وحجم المؤشر العريض (`16B`) |
| **`ARM64` (`AAPCS64`)** | المعاملات: `x0..x7` — الإرجاع: `x0, x1` — العودة: `x30` | `stp x29, x30, [sp, #-32]!` في المقدمة و`bl`/`ret` |
| **`cargo-show-asm` / `objdump -dC`** | فك تجميع دالة أو ثنائي مع فك التشويه | التحقق من التحسينات واختفاء `panic_bounds_check` غير الضروري |
| **Ghidra / `radare2` / `strings`** | تحليل الثنائيات المجرَّدة (`strip = true`) | سلاسل `panic!`، أزواج `(ptr, len)` في `.rodata`، وجداول `Vtable` في `.data.rel.ro` |

---

- ميّز دوال وهياكل Rust في التجميع عبر المؤشرات العريضة (`&[T]`, `&str`, `&dyn Trait` = `16B` في سجلّين)، جداول `Vtable` في `.data.rel.ro`، وتحسينات الفجوات (`Option<&T>` = `8B`).
- تحقق من كود الآلة الفعلي بـ `cargo-show-asm` و`objdump -dC` وفق اتفاقيتي `System V AMD64` و`AAPCS64`، وثبّت حدود `ABI` بـ `#[unsafe(no_mangle)]` + `extern "C"` + `#[repr(C)]`.
- تذكّر أن `strip=symbols` لا يزيل `.rodata` ولا `panic_bounds_check`؛ اقرنه بـ `panic=abort` و`--remap-path-prefix` ولا تضع أي سر داخل الثنائي.

**المصادر:** [System V AMD64 ABI](https://gitlab.com/x86-psABIs/x86-64-ABI)، [ARM64 AAPCS64 Spec](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst)، [Rust Reference (ABI & Type Layout)](https://doc.rust-lang.org/reference/type-layout.html)، [Rust Inline Assembly](https://doc.rust-lang.org/reference/inline-assembly.html)، [`cargo-show-asm`](https://github.com/pacak/cargo-show-asm)، [Ghidra Docs](https://ghidra-sre.org/) | **السابق:** [10.4 تقنية **eBPF** ومراقبة النواة والشبكة بلغة Rust (`aya`)](../level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md) | **التالي:** [11.2 دفاعات الذاكرة والقنوات الجانبية](02-memory-mitigations-and-side-channels.md) | **الدليل:** [دليل المستوى](./README.md)
