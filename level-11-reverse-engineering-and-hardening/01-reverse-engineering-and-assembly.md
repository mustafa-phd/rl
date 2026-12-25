# 11.1 الهندسة العكسية ولغة التجميع (`x86_64` / `ARM64`)

قراءة لغة التجميع (**Disassembly**) تُمكّنك من التحقق مما ولّده المترجم فعليًا ومن تحليل ثنائيات Rust المجرَّدة من الرموز (**Stripped Binaries**)؛ بفهم **اتفاقيات الاستدعاء** (`System V AMD64` و `AAPCS64`)، **إطارات المكدس (Stack Frames)**، وبصمات Rust الثنائية (المؤشرات السمينة **Fat Pointers**، جداول **Vtables** في `.data.rel.ro`، تحسينات الفجوات **Niche Optimizations**، أسماء الرموز المشوَّهة **Mangled Names**، وسلاسل `panic!`).

**خريطة الدرس:** نبدأ باتفاقيات الاستدعاء وإطارات المكدس (`System V AMD64` مقابل `AAPCS64`) ومخطط المؤشر السمين وجدول `Vtable`، ثم نربطها بتراكيب Rust (`&dyn`، Turbofish `::<T>`، `#[unsafe(no_mangle)]` + `extern "C"`) ونطبّقها في مثال عملي وخطأ `E0038`، وأخيرًا نرسم خريطة بصمات ثنائيات Rust في Ghidra و `radare2` و `objdump` وما يزيله التحصين فعليًا وما يبقى.

## اتفاقيات الاستدعاء وإطارات المكدس بعمق (`System V AMD64` مقابل `AAPCS64`)

عند فتح ثنائي مجرَّد في Ghidra أو `objdump`، أول سؤال تطرحه على كل دالة هو: **أين تقع المعاملات، وأين تعود النتيجة، وما السجلات التي تحفظها الدالة؟**

| البُعد | `x86_64` — **`System V AMD64`** (Linux / BSD) | `ARM64` — **`AAPCS64`** (Linux ARM64) |
| --- | --- | --- |
| **معاملات الأعداد والمؤشرات** | `rdi`, `rsi`, `rdx`, `rcx`, `r8`, `r9` (ثم المكدس من اليمين لليسار) | `x0`, `x1`, `x2`, `x3`, `x4`, `x5`, `x6`, `x7` (ثم المكدس) |
| **معاملات الفاصلة العائمة / SIMD** | `xmm0..xmm7` | `v0..v7` (`d0..d7` / `s0..s7`) |
| **قيمة الإرجاع** | `rax` (و `rdx` للثاني حتى 16B مثل `&[u8]` أو `Option<u64>`)؛ القيم أو الهياكل **أكبر من 16B** تُمرَّر عبر مؤشر خفي (`sret`) في `rdi` (فتُزاح بقية المعاملات بدءًا من `rsi`) ويُعاد المؤشر نفسه في `rax` | `x0` (و `x1` حتى 16B)؛ الهياكل الأكبر عبر مؤشر النتيجة غير المباشر في `x8` دون إزاحة `x0` |
| **سجلات محفوظة عبر الاستدعاء (`Callee-Saved`)** | `rbx`, `rbp`, `r12`, `r13`, `r14`, `r15` (يجب على الدالة المستدعاة حفظها واستعادتها) | `x19..x28`، ومؤشر الإطار `x29` (`fp`)، ومؤشر المكدس `sp` |
| **سجلات مؤقتة (`Caller-Saved`)** | `rax`, `rcx`, `rdx`, `rsi`, `rdi`, `r8..r11` (يحق للدالة الكتابة فوقها بحرية) | `x0..x15` (`x16`/`x17` للرابط PLT، `x18` محجوز للمنصة؛ وتعليمة `bl` تكتب فوق `x30` (`lr`) فتحفظه الدوال غير الورقية فقط من أجل `ret` الخاصة بها) |
| **محاذاة المكدس (`Stack Alignment`)** | `rsp` محاذًى لـ **16 بايت** قبل تعليمة `call` (تُدفع 8B عنوان العودة فيصبح `rsp % 16 == 8` عند دخول الدالة) | `sp` محاذًى لـ **16 بايت** دائمًا عند أي وصول للذاكرة (وإلا استثناء عتادي `Alignment Fault`) |
| **المنطقة الحمراء (`Red Zone`)** | **128 بايت أسفل `rsp`** متاحة للدوال الورقية (Leaf) بلا تحريك `rsp` (ممنوعة في النواة عبر `-C no-redzone=yes` أو هدف مخصّص) | **لا توجد Red Zone** في Linux `AAPCS64` القياسي |

### مقدمة وخاتمة إطار المكدس (`Prologue` / `Epilogue`)

عند دخول أي دالة غير ورقية وخروجها، يُنشئ المترجم إطار المكدس ويفكّكه عبر تسلسل تعليمات قياسي يختلف بين `x86_64` و`ARM64` كما يلي:

```text
# x86_64 (System V AMD64 — مع مؤشر الإطار)          # ARM64 (AAPCS64)
push  rbp                  ; حفظ مؤشر الإطار السابق   stp  x29, x30, [sp, #-32]! ; حفظ fp/lr وحجز 32B
mov   rbp, rsp             ; تثبيت بداية الإطار       mov  x29, sp               ; تثبيت fp
sub   rsp, 0x20            ; حجز متغيرات محلية (32B)  ...                        ; جسم الدالة (bl للاستدعاء)
...                        ; جسم الدالة               ldp  x29, x30, [sp], #32   ; استعادة fp/lr وتحرير الإطار
leave                      ; = mov rsp, rbp; pop rbp  ret                        ; قفز إلى x30 (lr)
ret                        ; سحب عنوان العودة من rsp
```

> **ملاحظة ميدانية:** في بناء `--release` قد يحذف LLVM مؤشر الإطار (`Frame Pointer Omission`) لتوفير سجل `rbp`/`x29`، فتختفي `push rbp` ويُخاطَب المكدس مباشرةً عبر إزاحات من `rsp`/`sp`. لتسهيل التتبع (`perf` و `DWARF`-less stack unwinding) في الإنتاج، فعّل `-C force-frame-pointers=yes`.

يُظهر المخطط التالي كيف يرتبط إطار المكدس (`System V AMD64`) بمؤشر `&dyn Trait` السمين (`16B` في `rdi`/`rsi`) وجدول الدوال الافتراضية في قسم `.data.rel.ro`:

```text
  Stack (نمو نحو العناوين الأدنى)          Registers (System V AMD64)          .data.rel.ro (Vtable)
+-----------------------------------+      +----------------------+          +-------------------------+
| Saved RIP (عنوان العودة)          |      | rdi = data_ptr       |----+     | +0x00: drop_in_place    |
+-----------------------------------+      | rsi = vtable_ptr     |----|---->| +0x08: size  (u64 LE)   |
| Saved RBP  <--- rbp               |      | rdx = arg_1 (token)  |    |     | +0x10: align (2^k)      |
+-----------------------------------+      +----------------------+    |     | +0x18: method_0 (check) |
| Local vars (32B) <--- rsp         |                                  |     +-------------------------+
+-----------------------------------+      Heap / Stack Object         |
| Red Zone (128B للدوال الورقية)    |      +----------------------+    |
+-----------------------------------+      | Gate { key: u64 }    |<---+
                                           +----------------------+
```

### لماذا `extern "Rust"` غير مستقر ويُعيد ترتيب الحقول والمعاملات؟

بالمقارنة مع C (`#[repr(C)]` و `extern "C"`):
- **إعادة ترتيب حقول الهياكل (`Struct Field Reordering`):** في Rust الافتراضي (`#[repr(Rust)]`) يرتّب المترجم الحقول من الأكبر محاذاةً إلى الأصغر لتقليص حشو المحاذاة (`Padding`)، لذا قد لا تطابق إزاحة حقل في Ghidra ترتيبه في الكود المصدري.
- **إعادة ترتيب وتفكيك المعاملات (`ScalarPair` / Register Packing):** قد يفكّك المترجم هيكلًا صغيرًا إلى سجلات متفرقة، أو يعيد ترتيب المعاملات لتقليل حركات `mov`، أو يُسقط معاملات غير مستخدمة (`ZST` مثل `()` و `PhantomData<T>` لا تستهلك أي سجل أو بايت!).
- **متى يهمك ذلك وقواعد `unsafe_op_in_unsafe_fn` (Rust 2024)؟** ثبّت تخطيط الحقول بـ `#[repr(C)]` واتفاقية الاستدعاء بـ `extern "C"` عند حدود ABI، وفي **Rust 2024** يلزم حصر كل قراءة لمؤشر خام (`*const T`) داخل كتلة `unsafe { ... }` صريحة حتى لو كانت الدالة نفسها `unsafe fn`.

## التأسيس اللغوي: كيف تُترجم تراكيب Rust إلى كود آلة؟

قبل قراءة المثال والتجميع، اربط كل تركيب لغوي سنستخدمه بما يولّده المترجم فعليًا في الثنائي:

- **`&dyn Verifier` (التوجيه الديناميكي) مقابل التعميم (`fn f<T: Verifier>(v: &T)`):**
  - مع **`&dyn Verifier`** ينشئ المترجم **مؤشرًا سمينًا (Fat Pointer)** بحجم `16` بايت (على 64-بت): أول 8 بايت هي `data_ptr` (عنوان الكائن)، وثاني 8 بايت هي `vtable_ptr` (عنوان جدول دوال السمة في `.data.rel.ro`).
  - عند `obj.check(token)` يولّد المترجم استدعاءً غير مباشر عبر الـ Vtable مثل `call qword ptr [rax + 0x18]` (إذ ينقل المترجم `vtable_ptr` إلى السجل المؤقت `rax` لأن `rsi` يحمل `token` وفق اتفاقية `System V AMD64`)؛ ميزة هذا جسم دالة واحد أصغر حجمًا، وثمنه استدعاء غير مباشر يمنع التضمين (`Inlining`).
  - مع **التعميم (`Monomorphization`)** ينسخ المترجم دالة مستقلة لكل نوع ملموس (`f::<Gate>`) بلا أي `vtable` ويستبدل الاستدعاء بـ `call` مباشر أو يضمّنه بالكامل — أسرع تنفيذًا، لكنه يُضخّم حجم الثنائي ويكشف تعدد النسخ في المحلّل العكسي.
- **عامل Turbofish (`::<T>`):** في `size_of::<&dyn Verifier>()` و `type_name::<Gate>()` لا توجد معاملات للدالة كي يستنتج المترجم النوع `T` منها، فنمرّر معامل النوع صراحةً بـ `::<T>`. القيمتان تُحسبان وقت الترجمة (`size_of` تصبح ثابتًا فوريًا `0x10` في كود الآلة، و `type_name` تشير إلى سلسلة في `.rodata`).
- **لماذا نحتاج `#[unsafe(no_mangle)]` و `extern "C"` معًا؟** الخاصيتان مستقلتان تمامًا: `#[unsafe(no_mangle)]` تمنع تشويه اسم الرمز فقط (فيظهر `<fast_xor>` بدل `_ZN...fast_xor...E`) لكنها تُبقي اتفاقية الاستدعاء `extern "Rust"` غير المستقرة؛ بينما `extern "C"` تثبّت اتفاقية الاستدعاء (`System V AMD64` أو `AAPCS64`) لكنها لا تمنع تشويه الاسم! لتثبيت **الاسم والتوقيع الثنائي معًا** يلزم الجمع بينهما (مع `#[inline(never)]` إن أردت منع التضمين داخل نفس الحزمة).

> **ملاحظة (Rust 2024):** يشترط إصدار Rust 2024 كتابة `#[unsafe(no_mangle)]` بدلًا من `#[no_mangle]` لأن تصدير اسم رمز غير مشوّه قد يسبّب تصادم رموز (Duplicate Symbols) وسلوكًا غير معرّف (UB) وقت الربط، كما في [الدرس 7.6](../level-07-unsafe-ffi-and-miri/06-rust-2024-edition-features.md).

للتحقق السريع من حجم المؤشّر السمين (`Fat Pointer`) عبر Turbofish `::<&dyn Verifier>()` قبل قراءة المثال الكامل:

```rust
use std::mem::size_of;

trait Verifier {}
assert_eq!(size_of::<&dyn Verifier>(), 2 * size_of::<usize>()); // data_ptr + vtable_ptr = 16B على 64-بت
```

## مثال عملي: تتبّع بصمة ABI و Vtable والاسم المشوَّه في Rust

يجمع المثال التالي بين التوجيه الديناميكي (`&dyn Verifier`) وتصدير دالة بواجهة C ثابتة (`#[unsafe(no_mangle)]` + `extern "C"`) وفحص اسم النوع في `.rodata`:

```rust
use std::any::type_name;
use std::mem::size_of;

trait Verifier {
    fn check(&self, token: u64) -> bool;
}

struct Gate { key: u64 }
impl Verifier for Gate {
    fn check(&self, token: u64) -> bool { (token ^ self.key) == 0 }
}

// #[unsafe(no_mangle)] + extern "C" يثبّت اسم الرمز واتفاقية الاستدعاء (rdi/rsi على x86_64، و x0/x1 على ARM64)
#[unsafe(no_mangle)]
pub extern "C" fn fast_xor(a: u64, b: u64) -> u64 { a ^ b }

let gate = Gate { key: 0xDEAD_BEEF };
let obj: &dyn Verifier = &gate; // مؤشر سمين (Fat Pointer) = (data_ptr, vtable_ptr)
assert_eq!(size_of::<&dyn Verifier>(), 2 * size_of::<usize>());
assert!(obj.check(0xDEAD_BEEF));
assert_eq!(fast_xor(0xAA, 0xFF), 0x55);
println!("type={} | dyn_size={}B", type_name::<Gate>(), size_of::<&dyn Verifier>());
// type=<crate>::Gate | dyn_size=16B
```

### فحص التجميع الفعلي وتقليص البصمة الثنائية (`cargo asm`, `objdump`, `RUSTFLAGS`)

لتحويل هذه القواعد إلى فحص عملي على ثنائياتك، تتيح الأوامر التالية استعراض التجميع الناتج لدالة محددة وتقليص الرموز والمسارات المسربة في بناء الإصدار:

```bash
# 1) فك تجميع دالة واحدة بتحسينات الإصدار (يتطلب cargo-show-asm):
cargo asm --release my_crate::fast_xor

# 2) فك تجميع الثنائي مع فك تشويه أسماء Rust (Demangle):
objdump -dC target/release/my_app | grep -A 20 "<fast_xor>:"

# 3) إزالة مسارات الجهاز والمشروع وتجريد الرموز (مع strip = true و panic = "abort" في [profile.release]):
RUSTFLAGS="-C strip=symbols -C panic=abort --remap-path-prefix=$HOME=/build --remap-path-prefix=$PWD=/src" \
  cargo build --release
```

> **حزمة عملية:** جرّب `rotl32` ومصنّف تشويه الرموز `classify_rust_symbol` ومحلّل ترويسة `parse_vtable_header` في `abi.rs` داخل [`examples/level-11-security`](../examples/level-11-security).
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق `rotl32` ومصنّف تشويه الرموز `classify_rust_symbol` ومحلّل ترويسة `parse_vtable_header` من اختبارات فاشلة بصفر تبعيات في [`ex-11-hardening`](../exercises/ex-11-hardening/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-11-hardening`.

### خطأ قريب (Near-Miss)

عند تصميم سمة لفحص البايتات عبر إرسال ديناميكي (`&dyn RawInspect`)، قد يضيف المبرمج دالة عامة `<T>` داخل السمة دون أن ينتبه إلى أن جدول `vtable` ثابت الحجم وقت الترجمة:

```rust,compile_fail,E0038
trait RawInspect {
    fn decode<T>(&self, x: T); // دالة عامة (Generic) لا يمكن وضعها في Vtable ثابت!
}

// ❌ خطأ ترجمة E0038: محاولة بناء مؤشر &dyn (يحتاج Vtable) لسمة غير متوافقة مع Dyn (Not Dyn-Compatible)
fn inspect(v: &dyn RawInspect) { let _ = v; }
```

**لماذا يفشل؟** جدول `vtable` في الثنائي مصفوفة عناوين دوال **ثابتة الحجم وقت الترجمة**؛ الدالة العامة `fn decode<T>` يمكن استدعاؤها بعدد غير محصور من الأنواع `T` عبر Monomorphization (كل نوع ينتج عنوان دالة مختلف)، فلا يمكن حجز خانة واحدة لها داخل الـ Vtable، فيرفض المترجم بناء `dyn RawInspect` بالخطأ **`E0038`** (*trait `RawInspect` is not dyn compatible*).

---

## بصمات ثنائيات Rust في Ghidra و `radare2` و `objdump`

تترك ثنائيات Rust بصمات معمارية واضحة تميّزها فورًا عن ثنائيات C/C++ حتى بعد تجريد الرموز:

### 1. المؤشرات السمينة (`Fat Pointers`) والسلاسل غير المنتهية بصفر (`Non-Null-Terminated UTF-8`)

- **المؤشرات السمينة (`16B` على 64-بت):** كل من `&[T]` و `&str` و `&dyn Trait` يُمرَّر كزوج سجلّين متجاورين (`rdi` = المؤشر، `rsi` = الطول أو `vtable_ptr` على `x86_64`؛ و `x0`/`x1` على `ARM64`). إذا رأيت دالة تأخذ مؤشرًا لـ `.rodata` متبوعًا فورًا بعدد صحيح صغير (الطول)، فهي شبه يقينًا تأخذ `&str` أو `&[u8]`.
- **سلاسل Rust بلا `\0` (Null Terminator):** بخلاف C، لا تنتهي سلاسل `&str` ببايت صفري؛ يدمج الرابط سلاسل `.rodata` متلاصقةً بلا فواصل. لذلك عندما تشغّل `strings` أو تفتح `.rodata` في Ghidra ستظهر عشرات النصوص ملتصقة في كتلة واحدة ضخمة — والطريقة الصحيحة لقراءتها هي تتبّع زوج `(ptr, len)` في موقع الاستدعاء!

### 2. التخطيط الدقيق لجدول الدوال الافتراضية (`Vtable Layout` في `.data.rel.ro`)

عندما ترى في Ghidra مرجعًا ثابتًا في قسم `.data.rel.ro` يُمرَّر كثاني سجل مع مؤشر كائن (`&dyn Trait`)، فإن تخطيط `rustc` الفعلي للـ Vtable على معمارية 64-بت (تفصيل تنفيذي لـ `rustc` وليس ABI مضمونًا عبر الإصدارات) يكون كما يلي:

| الإزاحة (`64-bit`) | الحقل في الـ Vtable | المعنى العملي عند التحليل العكسي |
| --- | --- | --- |
| **`+0x00`** | `drop_in_place::<T>` | في `rustc` الحديث: `0x0` (`NULL`) إذا تحقق `!needs_drop::<T>()` (مثل `Gate`)، ومؤشر دالة إلى `drop_in_place::<T>` إذا احتاج النوع لشيفرة هدم (`Drop`)؛ بينما كانت إصدارات `rustc` الأقدم فقط تولّد دالة `ret` فارغة |
| **`+0x08`** | `size` (`usize`) | حجم النوع الملموس بالبايت (`size_of::<Gate>() == 8`) — رقم صحيح صغير لا مؤشر كود! |
| **`+0x10`** | `align` (`usize`) | محاذاة النوع بالبايت (قوة للعدد 2 مثل `1, 2, 4, 8`) |
| **`+0x18`** | `method_0` | مؤشر أول دالة في السمة (في مثالنا `Gate::check`) |
| **`+0x20` ...** | `method_1`, ... | مؤشرات بقية دوال السمة بالترتيب |

> **إشارة ذهبية في Ghidra:** إذا رأيت ترويسة في `.data.rel.ro` تبدأ بمؤشر دالة أو `0x0` (`NULL`) للأنواع بلا `Drop`، يليها **عددان صحيحان صغيران ليسا عنوانين** (`size` و `align`)، ثم مؤشرات دوال السمة، فقد عثرت على **Rust Vtable** — ومنها تستنتج حجم النوع الملموس وتجمع كل دوال السمة بضربة واحدة!

### 3. تحسينات الفجوات (`Niche Optimizations`)

يستغل `rustc` القيم غير القانونية في بعض الأنواع لدمج وسم التعداد (`Enum Discriminant`) دون زيادة الحجم:

```rust
use std::mem::size_of;
use std::num::NonZeroU64;

assert_eq!(size_of::<Option<&u64>>(), 8);       // القيمة 0x0 (Null) مضمونة لـ None (Null Pointer Optimization)
assert_eq!(size_of::<Option<NonZeroU64>>(), 8); // القيمة 0 مضمونة لـ None (Null Pointer Optimization)
assert_eq!(size_of::<Option<bool>>(), 1);       // يستخدم rustc إحدى الفجوات (2..=255) لـ None وقيمتها الدقيقة غير مضمونة
println!("niche sizes verified: 8B, 8B, 1B");
// niche sizes verified: 8B, 8B, 1B
```

في التجميع، يظهر فحص `if let Some(p) = opt_ref` كتعليمة `test rdi, rdi; je ...` فقط — تمامًا مثل فحص `NULL` في C، دون أي بايت وسم إضافي! بينما في `Option<bool>` (أو `Option<Option<bool>>`) يختار المترجم إحدى القيم غير المستخدَمة في النطاق `2..=255` لتمثيل `None` دون ضمان قيمة رقمية ثابتة للوسم في مواصفة تخطيط Rust.

### 4. تشويه الرموز (`Legacy` مقابل `v0`) وبصمة `panic_bounds_check`

- **تشويه الرموز (`v0` مقابل `legacy`):**
  - النسخة الحديثة **`v0`** (الافتراضية في **`rustc 1.97+`**، `-C symbol-mangling-version=v0`، RFC 2603؛ بينما يولّد `rustc 1.85–1.96` بادئة `_ZN` افتراضيًا ما لم تُمرّر العلم صراحةً) تبدأ بالبادئة **`_R`** متبوعةً بوسم المسار (مثل **`_RNv`** للعناصر العادية، و **`_RINv`** لنسخ الدوال العامة `Generics`، و **`_RNC`** للإغلاقات `Closures`) وتُرمّز المعاملات العامة والأنواع والـ `const generics` بدقة كاملة بلا غموض، ويدعم `objdump -dC` الحديث و `rustfilt` و Ghidra فك تشويهها.
  - التشويه التقليدي **`legacy`** (الافتراضي تاريخيًا حتى `rustc 1.96` ولا يزال يظهر في الثنائيات وسلاسل الأدوات الأقدم، `-C symbol-mangling-version=legacy`) ينتج أسماء بصيغة `_ZN...17h<16-hex-hash>E` (مشتقة من تنسيق Itanium C++ مع هاش فريد للنسخة).
  - **إيجابيات كاذبة في `classify_rust_symbol` (مختبر [`ex-11-hardening`](../exercises/ex-11-hardening/src/lib.rs)):** فحص `symbol.starts_with("_R")` وحده يُصنّف رموز C مثل `_READ` و `_RESET` خطأً كـ `ManglingScheme::V0`. قبل التفويض إلى `rustfilt` أو `rustc-demangle`، افحص وسوم جذر `v0` الصالحة بعد `_R` (`_RN`، `_RI`، `_RC`) وتحقّق من بنية `v0` صالحة.
- **بصمة `core::panicking::panic_bounds_check`:** كل فهرسة شريحة `slice[i]` لم ينجح LLVM في إثبات سلامتها تولّد مقارنة `cmp i, len; jae .Lpanic` تقفز إلى كتلة باردة تستدعي `core::panicking::panic_bounds_check` وتمرّر مؤشرًا لهيكل `core::panic::Location` (يحتوي اسم الملف ورقم السطر والعمود). البحث عن هذه الاستدعاءات في Ghidra يدلّك فورًا على حلقات معالجة المخازن والمحلّلات!

### 5. ماذا تُزيل أعلام التحصين (`strip`, `panic=abort`, `--remap-path-prefix`) وماذا تترك خلفها؟

| الإجراء / العلم | ما الذي يُزيله فعليًا؟ | ما الذي **يبقى** في الثنائي رغم ذلك؟ |
| --- | --- | --- |
| **`-C strip=debuginfo`** (أو `strip = "debuginfo"`) | أقسام معلومات التنقيح الثقيلة (`DWARF`) فقط — يُقلّص حجم الثنائي مع **إبقاء `.symtab`** لتسهيل التتبع والأداء بـ `perf` و `flamegraph` في الإنتاج | جدول الرموز `.symtab`/`.strtab` (أسماء الدوال الداخلية)، دوال `.text`، جداول الـ Vtables في `.data.rel.ro`، سلاسل `.rodata`، و `.dynsym` |
| **`-C split-debuginfo=packed`** (مع `debug = true`) | يفصل معلومات التنقيح `DWARF` خارج الثنائي في أرشيف `.dwp` مستقل للتحليل والتتبع دون تضخيم ثنائي الإنتاج | دوال `.text`، سلاسل `.rodata`، جداول الـ Vtables في `.data.rel.ro`، و `.symtab` ما لم تُضِف `strip`، مع حفظ ملف `.dwp` منفصلًا في بيئة البناء |
| **`-C strip=symbols`** (أو `strip = true`) | جدول الرموز (`.symtab` / `.strtab`) ومعلومات التنقيح (`DWARF`) معًا | جميع دوال `.text`، جداول الـ Vtables في `.data.rel.ro`، سلاسل `.rodata`، وأسماء الدوال المصدَّرة في `.dynsym` |
| **`-C panic=abort`** | شيفرة فك المكدس (`Unwinding`) ومنصّات الهبوط (`Landing Pads`) وجزء من بنية الـ panic (يُصغّر الثنائي ~10–25%) | رسائل `panic!` ومواقع `Location` ومكالمات `panic_bounds_check`، كما يبقى `.eh_frame` على `x86_64` Linux ما لم تُمرِّر `-C force-unwind-tables=no` (وتحتفظ `std` المبنية مسبقًا بجداول فك المكدس ما لم تُبنَ عبر `-Z build-std`؛ ولتقليص المواقع في Nightly: `-Z location-detail=none` مع `-Z build-std`) |
| **`--remap-path-prefix=$HOME=/build`** | المسارات المحلية الحساسة (اسم المستخدم، مسار المشروع، مسار `.cargo/registry`) | أسماء الملفات النسبية (مثل `src/main.rs`) وأسماء الحزم المضمَّنة في رسائل الأخطاء أو `type_name::<T>()` |

## خريطة السجلات وأدوات التحليل العكسي لثنائيات Rust

| المعمارية / الأداة | اتفاقية الاستدعاء / الدور | ما تبحث عنه عند التحليل العكسي |
| --- | --- | --- |
| **`x86_64` (System V AMD64)** | المعاملات: `rdi, rsi, rdx, rcx, r8, r9` — الإرجاع: `rax, rdx` | إطار المكدس (`rbp`/`rsp`)، تعليمات `call`/`ret`، وحجم المؤشر السمين (16B) |
| **`ARM64` (`AAPCS64`)** | المعاملات: `x0..x7` — الإرجاع: `x0, x1` — عنوان العودة: `x30` (`lr`) | `stp x29, x30, [sp, #-16]!` في مقدمة الدالة و `bl`/`ret` |
| **`cargo-show-asm` (`cargo asm`) / `objdump -dC`** | فك تجميع دالة واحدة أو ثنائي كامل مع فك التشويه (Demangle) | فحص التحسينات (`-C opt-level=3`) والتأكد من اختفاء فحوصات الحدود (`panic_bounds_check`) غير الضرورية |
| **Ghidra / `radare2` / `strings`** | تحليل الثنائيات المجرَّدة (`strip = true`) | سلاسل مسارات `panic!`، أزواج `(ptr, len)` في `.rodata`، وجداول `vtable` (`drop`, `size`, `align`, methods) في `.data.rel.ro` |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا تبقى بصمات Rust حتى بعد `strip`؟** `strip` يحذف الرموز فقط ولا يمس `.rodata` ولا `.data.rel.ro`؛ فتبقى سلاسل `panic!` و `type_name` وجداول `vtable`. استخدم `panic = "abort"` و `strip = true` مع `--remap-path-prefix`، ولا تعتمد أبدًا على إخفاء الشيفرة كبديل للتشفير أو عزل الأسرار.
- **حدود ABI الافتراضي في Rust:** التمثيل `extern "Rust"` غير مستقر وقد يعيد ترتيب المعاملات أو يضمّن الدالة؛ لتثبيت التوقيع في التجميع استخدم `extern "C"` و `#[inline(never)]`.
- **متى يختفي `panic_bounds_check`؟** عندما تُفهرس عبر المكرّرات (`iter()`) أو `get()` أو تقنع المحلّل بالحدود (`assert!(i < buf.len())`)، يحذف LLVM فحص الحدود تمامًا — والتحقق الحقيقي يكون عبر `cargo asm --release` لا بالتخمين.

## خطأ شائع

> **الخطأ:** تفعيل `strip = true` وحده والاعتقاد أن الثنائي أصبح عصيًا على الهندسة العكسية أو خاليًا من أسماء الحزم والمسارات.
> **التصحيح:** `strip` يحذف جدول الرموز فقط، لكن سلاسل `panic!` ومسارات المصدر وجداول الـ Vtable تبقى في `.rodata` و `.data.rel.ro`؛ امحُ المسارات بـ `--remap-path-prefix` وفعّل `panic = "abort"` ولا تضع أسرارًا ثابتة أبدًا داخل الثنائي.

## توقّع النتيجة

كم حجم المؤشر المرجعي `&[u8]` (شريحة) مقارنةً بالمؤشر المرجعي `&u8` على معمارية 64-بت، ولماذا يظهر في سجلّين (`rdi`, `rsi`) عند التمرير؟

```rust
use std::mem::size_of;
println!("&u8={}B | &[u8]={}B", size_of::<&u8>(), size_of::<&[u8]>());
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`&u8=8B | &[u8]=16B`**.
لأن الشريحة `&[u8]` مؤشر سمين `(ptr, len)`، فيمرّره المترجم في سجلّين متجاورين (`rdi`/`rsi` على `x86_64` أو `x0`/`x1` على `ARM64`) — وهي أبرز علامة لتمييز شرائح Rust وسلاسل `&str` في Ghidra.

</details>

## تحدي

اكتب دالة `#[unsafe(no_mangle)] pub extern "C" fn bswap_and_rotr64(x: u64, n: u32) -> u64` تعكس ترتيب بايتات `x` عبر `swap_bytes()` ثم تُدوّر الناتج يمينًا بمقدار `n` بت عبر `rotate_right(n)`، وتحقّق من أن `0x0102_0304_0506_0708` عند `n = 8` ينتج `0x0108_0706_0504_0302` (على `x86_64` يُترجمها LLVM لتعليمتَي `bswap rax` و`ror rax, cl`).

<details>
<summary>الحل المقترح</summary>

```rust
#[unsafe(no_mangle)]
pub extern "C" fn bswap_and_rotr64(x: u64, n: u32) -> u64 {
    x.swap_bytes().rotate_right(n)
}

assert_eq!(bswap_and_rotr64(0x0102_0304_0506_0708, 0), 0x0807_0605_0403_0201);
assert_eq!(bswap_and_rotr64(0x0102_0304_0506_0708, 8), 0x0108_0706_0504_0302);
println!("bswap_and_rotr64 ABI verified");
// bswap_and_rotr64 ABI verified
```

</details>

---

- ميّز دوال وهياكل Rust في التجميع عبر المؤشرات السمينة (`&[T]`, `&str`, `&dyn Trait` = 16B في سجلّين)، جداول الـ Vtable (`drop`, `size`, `align`, methods) في `.data.rel.ro`، وتحسينات الفجوات (`Option<&T>` = 8B).
- تحقق من كود الآلة الفعلي بـ `cargo-show-asm` و `objdump -dC` وفق اتفاقيتي `System V AMD64` و `AAPCS64`، وثبّت حدود ABI بـ `#[unsafe(no_mangle)]` + `extern "C"` + `#[repr(C)]`.
- تذكّر أن `strip=symbols` لا يزيل `.rodata` ولا `panic_bounds_check`؛ اقرنه بـ `panic=abort` و `--remap-path-prefix` ولا تضع أي سر داخل الثنائي.

**المصادر:** [System V AMD64 ABI](https://gitlab.com/x86-psABIs/x86-64-ABI)، [ARM64 AAPCS64 Spec](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst)، [Rust Reference (ABI & Type Layout)](https://doc.rust-lang.org/reference/type-layout.html)، [Rust Inline Assembly](https://doc.rust-lang.org/reference/inline-assembly.html)، [`cargo-show-asm`](https://github.com/pacak/cargo-show-asm)، [Ghidra Docs](https://ghidra-sre.org/) | **السابق:** [10.4 تقنية **eBPF** ومراقبة النواة والشبكة بلغة Rust (`aya`)](../level-10-os-nostd-and-ebpf/04-ebpf-kernel-observability-aya.md) | **التالي:** [11.2 دفاعات الذاكرة والقنوات الجانبية](02-memory-mitigations-and-side-channels.md) | **الدليل:** [دليل المستوى](./README.md)
