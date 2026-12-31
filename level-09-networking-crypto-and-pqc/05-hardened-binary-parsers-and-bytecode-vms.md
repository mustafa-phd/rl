# 9.5 محلّلات الصيغ الثنائية المحصَّنة (`ELF64`) وآلات الشيفرة الوسيطة الآمنة (`Bytecode VMs`)

تحليل ملفات تنفيذية غير موثوقة بـ **صيغة الملفات التنفيذية والربط 64-بت في Linux/Unix (`ELF64` — Executable and Linkable Format 64-bit)** أو تنفيذ شيفرة وسيطة (`Bytecode`) خارجية هما من أخطر أسطح الهجوم في أنظمة التشغيل والخدمات السحابية؛ في Rust نحصّن المحلّلات تحت **`#![forbid(unsafe_code)]`** بالتحليل **الصفري النسخ (`&'a [u8]`)** مع `usize::try_from` و `checked_mul`/`checked_add` و `slice.get()`.

ونحصّن **آلة الشيفرة الوسيطة (`Bytecode VM`)** بستة سدود حتمية: **سقف وقود (`fuel`)**، **مكدس وذاكرة خطية ومخزن مخرجات محدود السقف**، **استدعاءات مضيف قائمة على الصلاحيات (`Capability-Based Hostcalls`)**، **تصنيف أخطاء مهيكل بلا `panic!` مع حسابات `checked_*`**، **شرط انعدام الانهيارات (`0 Panics`)**، و**التحقق السكوني لأهداف القفز المحفوظ في نوع صفري النسخ (`VerifiedProgram<'a>`)**.

**خريطة الدرس:** تحليل ترويسة `ELF64` صفري النسخ ← تشريح `ELF64` ورؤية المحمّل مقابل الرابط ← اقتطاع جدول ترويسات البرنامج بحساب مفحوص ← معمارية آلة الشيفرة الوسيطة والسدود الستة ← التحقق السكوني لأهداف القفز وفخ `i64::MIN / -1` ← خطوة القسمة المقيَّدة بالوقود ← ملحق التحصين الإنتاجي الاختياري.

## نظرة أولى عملية: تحليل ترويسة `ELF64` صفري النسخ

**المشكلة:** كيف تقرأ معمارية ملف تنفيذي خام (`&[u8]`) دون `unsafe` ودون أن ينهار المحلّل بـ `panic!` على الملفات المبتورة أو الفاسدة؟

**التشبيه:** ترويسة `ELF64` (`64` بايتًا) تشبه **بطاقة هوية مطبوعة بخانات ثابتة**: تتحقّق أولًا من اكتمال البطاقة (`raw.get(..64)?`) ثم من الختم السحري (`\x7fELF`) والفئة (`64-bit`) وترتيب البايتات (`Little-Endian`) والإصدار (`EI_VERSION` و `e_version == 1`) قبل قراءة خانة المعمارية (`e_machine`)؛ ويتوقف التشبيه عند جداول المقاطع المتغيّرة التي تحتاج حسابات `checked_mul`/`checked_add`.

```rust
#![forbid(unsafe_code)]

fn parse_elf64_arch(raw: &[u8]) -> Option<u16> {
    let header = raw.get(..64)?;
    if &header[0..7] != b"\x7fELF\x02\x01\x01" {
        return None;
    }
    if header[20..24] != 1u32.to_le_bytes() {
        return None;
    }
    Some(u16::from_le_bytes([header[18], header[19]]))
}

fn main() {
    let mut elf = [0u8; 64];
    elf[0..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
    let Some(arch) = parse_elf64_arch(&elf) else {
        return;
    };
    println!("arch=0x{arch:X}, short={:?}", parse_elf64_arch(&elf[..16]));
    // arch=0x3E, short=None
}
```

**لماذا نفحص `raw.get(..64)?` قبل أي قراءة؟** تقتطع `raw.get(..64)?` شريحة `header` كاملةً وتعيد `None` بأمان على `&elf[..16]`، ثم تتحقّق من `\x7fELF` و`EI_CLASS=2` و`EI_DATA=1` و`EI_VERSION=1` و`e_version == 1` قبل قراءة `e_machine` (`0x3E` لـ `x86_64`) بصفر نسخ وبدون `unsafe`.

---

## 1. تشريح ملف `ELF64` ورؤية المحمّل (`Program Headers`) مقابل الرابط (`Section Headers`)

**المشكلة:** الوثوق بـ **ترويسات المقاطع (`Section Headers`)** في `ELF64` فخٌ شائع؛ فالنواة (`execve` و `ld.so`) تتجاهلها وتنفّذ **`Program Headers` (`PT_LOAD`)** التي قد تخفي شيفرة خبيثة.

**التشبيه:** الفرق يشبه **فهرس كتاب مقابل الصفحات الفعلية المطبوعة**: المحمّل (`execve`) ينفّذ الصفحات المشار إليها في `Program Headers` (`PT_LOAD`) مباشرةً، ويمكن لمهاجم تمزيق الفهرس (`Section Headers`) أو طباعة فهرس مزوَّر بينما تظل الشيفرة الخبيثة عاملة؛ ويتوقف التشبيه لأن بعض ملفات `ELF64` الكبيرة تستخدم المدخل الأول `shdr[0]` لتخزين الأعداد الموسَّعة.

```text
ELF64 File (&'a [u8]):
+--------------------------------+-----+----------------------------------+
| ELF64 Header [0..64)           | ... | Program Headers Table            |
| Magic "\x7fELF", Class=2,      |     | [phoff..phoff + phentsize*phnum) |
| e_version=1, e_ehsize=64       |     | Guard: phoff >= 64, phentsize==56|
+--------------------------------+-----+----------------------------------+
  ^                                      ^
  +--- overlap forbidden if phnum > 0 ---+  checked_mul + checked_add + get()
```

| الإزاحة | الحقل | النوع | الدلالة الأمنية والتحقق الإجباري |
| --- | --- | --- | --- |
| `0..16` | `e_ident` | `[u8; 16]` | `\x7FELF` + `EI_CLASS=2` (64-bit) + `EI_DATA` (`1`=`Endianness::Little`، `2`=`Endianness::Big`) + `EI_VERSION=1` |
| `16..18` | `e_type` | `u16` | `2` = **`ET_EXEC`** (تنفيذي ثابت العنوان)، `3` = **`ET_DYN`** (**ملف مستقل عن الموضع `PIE`**)، `1` = **`ET_REL`** (ملف كائني) |
| `18..20` | `e_machine` | `u16` | المعمارية (`0x3E` = `x86_64`، `0xB7` = `AArch64`) |
| `20..24` | `e_version` | `u32` | نسخة صيغة الملف التنفيذي (`ELF`) — تحقق إلزامي **`e_version == 1`** |
| `32..40` | `e_phoff` | `u64` | إزاحة **جدول ترويسات البرنامج (`Program Headers`)** |
| `52..58` | `e_ehsize`/`e_phentsize`/`e_phnum` | `u16`×3 | حجم الترويسة (`64`)، حجم المدخل (`56`)، وعدد شرائح التحميل |

- **ثوابت كل شريحة `Elf64_Phdr` (`56` بايت):** تحدّد **`PT_LOAD`** (`1`) الشرائح المحمَّلة، و **`PT_GNU_STACK`** مكدسًا غير قابل للتنفيذ (**`NX` — No-Execute**)، و **`PT_GNU_RELRO`** قفل **جدول الإزاحات العام (`GOT` — Global Offset Table)** للقراءة فقط؛ ونفرض سياسة **`W^X` (`Write XOR Execute` — الكتابة أو التنفيذ حصريًا بالبوابة المنطقية الحصرية `XOR`)** برفض أي شريحة تجمع الكتابة والتنفيذ (`PF_W | PF_X`)، مع اشتراط `p_filesz <= p_memsz`.

```rust
#![forbid(unsafe_code)]
fn phdr_wx_and_nx_ok(phdr: &[u8; 56]) -> bool {
    let p_type = u32::from_le_bytes([phdr[0], phdr[1], phdr[2], phdr[3]]);
    let p_flags = u32::from_le_bytes([phdr[4], phdr[5], phdr[6], phdr[7]]);
    match p_type {
        1 => (p_flags & 0x3) != 0x3,          // PT_LOAD: رفض PF_W | PF_X (W^X)
        0x6474_E551 => (p_flags & 0x1) == 0,  // PT_GNU_STACK: اشتراط NX (بلا PF_X)
        _ => true,
    }
}
let mut load_rx = [0u8; 56];
load_rx[0..8].copy_from_slice(&[1, 0, 0, 0, 5, 0, 0, 0]); // PT_LOAD, PF_R | PF_X
assert!(phdr_wx_and_nx_ok(&load_rx));
println!("phdr_rx_ok={}", phdr_wx_and_nx_ok(&load_rx));
// phdr_rx_ok=true
```

**كيف يفرض هذا الفحص سياستَي `W^X` و`NX`؟** لأي شريحة `PT_LOAD` (`1`) نرفض الجمع بين الكتابة والتنفيذ (`(p_flags & 0x3) == 0x3`)، وللمكدس `PT_GNU_STACK` (`0x6474_E551`) نتحقّق من غياب بتّ التنفيذ `PF_X = 0x1` تحت `#![forbid(unsafe_code)]`.

---

## 2. اقتطاع جدول ترويسات البرنامج (`Program Headers`) بحساب مفحوص (`checked_mul`/`checked_add`/`usize::try_from`)

**المشكلة:** حساب نهاية **ترويسات البرنامج (`Program Headers`)** بـ `as usize` يسبّب اقتطاع أعداد (`Integer Truncation`) أو التفافًا صامتًا في `--release` يؤدي لقراءة خارج الحدود.

**التشبيه:** الحساب المفحوص يشبه **مهندس جسور يتحقق من الوزن الأقصى قبل السماح للشاحنة بالعبور**: بدل انتظار الانهيار أو الالتفاف، يُعيد `checked_mul` و `checked_add` و `usize::try_from` خطأً مهيكلًا فور أي فيضان؛ ويتوقف التشبيه لأن فحص الحدود وحده لا يكفي دون منع تداخل الجدول مع الترويسة (`off < HEADER_LEN`).

```rust
#![forbid(unsafe_code)]
fn slice_phdrs(raw: &[u8], off: u64, desc_size: u16, count: u16) -> Option<&[u8]> {
    if count == 0 {
        return Some(&[]);
    }
    if off < 64 || desc_size != 56 {
        return None;
    }
    let bytes = u64::from(desc_size).checked_mul(u64::from(count))?;
    let end = off.checked_add(bytes)?;
    raw.get(usize::try_from(off).ok()?..usize::try_from(end).ok()?)
}
let img = [0u8; 176];
assert_eq!(slice_phdrs(&img, 64, 56, 2).map(<[u8]>::len), Some(112));
assert!([(64, 64), (u64::MAX, 56)]
    .iter()
    .all(|&(offset, desc_size)| slice_phdrs(&img, offset, desc_size, 2).is_none()));
```

**كيف يُمنع فيضان الحساب وتداخل الترويسة؟** نرفض تداخل **جدول ترويسات البرنامج (`Program Headers`)** مع ترويسة `ELF64` (`off < 64`) أو `desc_size != 56`، ثم نحسب النهاية `end` عبر `checked_mul`/`checked_add` ونحوّل `off` و`end` بـ `usize::try_from` قبل استدعاء `raw.get(...)` (طابق `program_table` في [`examples/level-09-crypto-pqc/src/binary_vm/elf64.rs`](../examples/level-09-crypto-pqc/src/binary_vm/elf64.rs)).

### خطأ قريب (Near-Miss): الفهرسة المباشرة بـ `u64` بدل `usize::try_from`

يوضح المثال التالي كيف يرفض نظام الأنواع في Rust استخدام إزاحة `u64` خام لفهرسة شريحة `&[u8]` دون تحويل صريح آمن:

```rust
// ❌ محاولة فهرسة شريحة &[u8] مباشرةً بإزاحة u64 مقروءة من ترويسة ELF64
fn read_section(file: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let end = offset + size;
    file.get(offset..end) // خطأ ترجمة E0277: فهارس الشرائح يجب أن تكون usize وليست u64!
}
```

**لماذا يفشل؟** نظام الأنواع يمنع فهرسة الشرائح بـ `u64`؛ ولا تستخدم `as usize` أبدًا بل `usize::try_from` مع `checked_add`.

---

## 3. معمارية آلة الشيفرة الوسيطة المحصَّنة والسدود الستة

**المشكلة:** تشغيل شيفرة وسيطة خارجية غير موثوقة يعرّض الخادم لحلقات لا نهائية، وفيضان المكدس، والقفز إلى منتصف تعليمة متعددة البايتات، واستغلال صلاحيات النظام، وانهيار `i64::MIN / -1`.

**التشبيه:** **آلة الشيفرة الوسيطة (`Bytecode VM`)** المحصَّنة تشبه **بيئة معزولة (`Sandbox`) محكومة برصيد وقود محدود وتصريح خروج صريح**: فكل خطوة تستهلك وحدة وقود (`fuel.checked_sub(1)`)، والمكدس والذاكرة مقيدان بسقف ثابت على المكدس، ولا يمكن للبرنامج طباعة أو إرسال أي قيمة إلا بتصريح صريح (`CAP_EMIT`).

ويتوقف التشبيه أمام قنوات العتاد الجانبية — مثل `Spectre` مع **الترجمة الفورية وقت التشغيل (`JIT` — Just-In-Time Compilation)** — التي تتطلب عزل نظام تشغيل عبر **مرشّح استدعاءات النظام (`seccomp-bpf` — Secure Computing Mode with BPF)**.

1. **سقف الوقود الحتمي (`Deterministic Fuel`):** خصم وحدة وقود قبل كل تعليمة عبر `fuel.checked_sub(1)` لمنع الحلقات اللانهائية.
2. **مكدس وذاكرة خطية محدودة السقف:** مصفوفات ثابتة الحجم مع `get`/`get_mut` بصفر تخصيصات كومة (`AllocDelta::ZERO`).
3. **استدعاءات مضيف بالصلاحيات (`Capability-Based Hostcalls`):** رفض أي استدعاء لا يملك البتّ الموافق في قناع `caps: u32`.
4. **تصنيف أخطاء مهيكل بلا `panic!`:** فصل القسمة على صفر عن فيضان **`i64::MIN / -1`** (الذي يُطلق على `x86_64` **استثناء خطأ القسمة `#DE` — Divide Error** / **إشارة الخطأ الحسابي `SIGFPE` — Floating-Point Exception** في تعليمة `idiv` و `panic!` في Rust).
5. **شرط انعدام الانهيارات (`0 Panics`):** التحقق عبر `cargo-fuzz` والاختبار التفاضلي.
6. **التحقق السكوني لأهداف القفز (`VerifiedProgram<'a>`):** منع القفز إلى منتصف تعليمة بخريطتي بتّات `[u64; 4]` على المكدس مع فرض سقف `MAX_CODE_LEN` قبل بدء التنفيذ لمنع **هجوم استنزاف المعالج قبل خصم الوقود (`Pre-Fuel DoS` — استنزاف زمن التحقق السكوني قبل بدء عدّاد الوقود)**.

```rust
#![forbid(unsafe_code)]

const CAP_EMIT: u32 = 1 << 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostEmitError {
    MissingCapability,
    OutputBufferFull,
}

fn host_emit(
    capabilities: u32,
    output: &mut [i64; 2],
    output_len: &mut usize,
    value: i64,
) -> Result<(), HostEmitError> {
    if (capabilities & CAP_EMIT) == 0 {
        return Err(HostEmitError::MissingCapability);
    }
    let slot = output
        .get_mut(*output_len)
        .ok_or(HostEmitError::OutputBufferFull)?;
    *slot = value;
    *output_len += 1;
    Ok(())
}

let mut output = [0i64; 2];
let mut output_len = 0usize;
assert_eq!(
    host_emit(0, &mut output, &mut output_len, 7),
    Err(HostEmitError::MissingCapability),
);
assert_eq!(host_emit(CAP_EMIT, &mut output, &mut output_len, 42), Ok(()));
println!("emitted={} len={output_len}", output[0]); // emitted=42 len=1
```

**لماذا نفحص `CAP_EMIT` قبل لمس المخزن؟** يتحقّق `host_emit` من الصلاحية أولًا ويعيد `HostEmitError::MissingCapability` عند غيابها، ثم يكتب داخل `[i64; 2]` عبر `get_mut(*output_len)` بلا تخصيص كومة وبلا `panic!` عند الامتلاء (`HostEmitError::OutputBufferFull`).

---

## مثال عملي: خطوة القسمة المقيَّدة بالوقود وفصل `DivisionByZero` عن `IntOverflow`

**المشكلة:** كيف تكتب خطوة قسمة حسابية في آلة شيفرة وسيطة تضمن عدم حدوث `panic!` سواء نفد الوقود أو كان المقسوم عليه صفرًا أو قُسِم `i64::MIN` على `-1`؟

**التشبيه:** خطوة القسمة الحسابية تعمل كـ **معاملة بنكية محكومة بثلاثة فحوصات متسلسلة**: خصم وحدة الوقود أولًا (`fuel.checked_sub(1)`)، ثم فحص المقسوم عليه `divisor == 0`، وأخيرًا استخدام `checked_div` لالتقاط فيضان `i64::MIN / -1`؛ ويتوقف التشبيه عند حلقة التنفيذ الكاملة وسحب المعاملات من المكدس والقفز الشرطي (`OP_JNZ`)، التي يعرضها الملحق الاختياري في `run_sandbox`.

```rust,lib
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArithErr {
    OutOfFuel,
    DivisionByZero,
    IntOverflow,
}

pub fn checked_vm_div(fuel: &mut u32, dividend: i64, divisor: i64) -> Result<i64, ArithErr> {
    *fuel = fuel.checked_sub(1).ok_or(ArithErr::OutOfFuel)?;
    if divisor == 0 {
        return Err(ArithErr::DivisionByZero);
    }
    dividend.checked_div(divisor).ok_or(ArithErr::IntOverflow)
}
```

**لماذا نفصل `divisor == 0` عن `checked_div`؟** يخصم `fuel.checked_sub(1)` الوقود أولًا، ثم يفصل `divisor == 0` (`DivisionByZero`) عن فيضان `i64::MIN / -1` (`IntOverflow`) الذي يُعيد فيه `checked_div` القيمة `None` (راجع `VerifiedProgram<'a>` و`run_vm` في [`vm.rs`](../examples/level-09-crypto-pqc/src/binary_vm/vm.rs)).

- **تطبيق عملي قابل للتشغيل:** استعرض محلّل `ELF64` وآلة الشيفرة الوسيطة في [`bounds.rs`](../examples/level-09-crypto-pqc/src/binary_vm/bounds.rs) و [`elf64.rs`](../examples/level-09-crypto-pqc/src/binary_vm/elf64.rs) و [`vm.rs`](../examples/level-09-crypto-pqc/src/binary_vm/vm.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`.
- **أهداف الاختبار العشوائي (`level-09-fuzz`):** راجع [`fuzz_elf64.rs`](../examples/level-09-fuzz/src/binary_vm/fuzz_elf64.rs) و [`fuzz_vm.rs`](../examples/level-09-fuzz/src/binary_vm/fuzz_vm.rs) و [`oracles_elf64.rs`](../examples/level-09-fuzz/src/binary_vm/oracles_elf64.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-fuzz`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `parse_elf64_magic_and_class` و `Vm::exec_bounded` بصفر تبعيات في [`ex-09-constant-time/src/binary_vm.rs`](../exercises/ex-09-constant-time/src/binary_vm.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

---

## مقارنة طبقات تحليل `ELF64` ودفاعات آلة الشيفرة الوسيطة

| المكوّن | نقطة الهجوم الأخطر | التحصين الإجباري في Rust |
| --- | --- | --- |
| **`ELF64` — `Program Headers`** | تداخل شرائح `PT_LOAD`، انتهاك `W^X`، أو فيضان `p_offset + p_filesz` | اعتمد `Program Headers` أولًا + `W^X` و `p_filesz <= p_memsz` + عزل `4 KiB` + `checked_*` |
| **`ELF64` — `Section Headers`** | جداول مزيَّفة أو مجرَّدة (`e_shoff == 0`) أو ترقيم موسَّع مشوَّه في `shdr[0]` | لا تثق بها كبديل عن `PT_LOAD` + تحقق موحَّد من `shdr[0]` + منع التداخل مع `[0..64)` |
| **آلة الشيفرة الوسيطة (`VM`)** | حلقات لا نهائية، فيضان مكدس/أعداد، تجاوز ذاكرة، استغلال استدعاءات المضيف | `fuel` + `MAX_STACK`/`MAX_MEM` + صلاحيات استدعاء المضيف (`Hostcall`) + `checked_*` + `VerifiedProgram<'a>` |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نرفض `unsafe` وتحويل المؤشرات (`*(ptr as *const ElfHeader)`)؟** لأن الملف الخارجي قد يكون غير محاذٍ أو يحتوي بتّات غير صالحة — وهذا **سلوك غير معرّف (`UB` — Undefined Behavior)** فوري؛ بينما القراءة بـ `from_le_bytes` آمنة 100% ويختصرها محرّك التحسين `LLVM` لتعليمة حمل واحدة.
- **متى تتوقف آلة الشيفرة الوسيطة عن كفايتها كعزل أمني؟** تحمي من أخطاء الذاكرة والـ `DoS` المنطقي لكنها لا تمنع قنوات العتاد الجانبية (مثل `Spectre` مع `JIT`)؛ للملفات عالية الخطورة أضف عزل نظام تشغيل (`seccomp-bpf`/حاويات).
- **متى تستخدم مكتبة جاهزة؟** لتحليل ملفات `ELF64` الكاملة في الإنتاج استخدم **`object`** أو **`goblin`** مع سقف لحجم الملف.

## خطأ شائع

> **الخطأ:** حساب `let end = offset as usize + size as usize;` عند قراءة مقطع `ELF64`، أو فحص `Section Headers` فقط وتجاهل `Program Headers`.
> **التصحيح:** استخدم `usize::try_from` و `checked_add` دائمًا، واعتمد في `ELF64` على **`Program Headers` (`PT_LOAD`)** لأنها الرؤية الفعلية التي تحمّلها نواة Linux.

## توقّع النتيجة

ما نتيجة تشغيل `step_fuel` على 4 خطوات إذا كان الوقود `fuel = 2` مقارنةً بـ `fuel = 4`؟

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FuelError {
    OutOfFuel,
}

fn step_fuel(steps: u32, mut fuel: u32) -> Result<u32, FuelError> {
    let mut done = 0;
    for _ in 0..steps {
        fuel = fuel.checked_sub(1).ok_or(FuelError::OutOfFuel)?;
        done += 1;
    }
    Ok(done)
}

println!("fuel=2 -> {:?} | fuel=4 -> {:?}", step_fuel(4, 2), step_fuel(4, 4));
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`fuel=2 -> Err(OutOfFuel) | fuel=4 -> Ok(4)`**؛ يوقف سدّ الوقود التنفيذ عند الخطوة الثالثة عندما يكون `fuel = 2` بينما تكتمل الخطوات الأربع عند `fuel = 4`.

</details>

## تحدي

اكتب دالة `check_pt_load(flags: u32, off: u64, fsz: u64, msz: u64, file_len: usize) -> bool` تفرض سياسة `W^X` (`(flags & 0x3) != 0x3`)، و `fsz <= msz`، وعدم فيضان `off + fsz` وبقائه ضمن `file_len`.

<details>
<summary>الحل المقترح</summary>

```rust
#![forbid(unsafe_code)]
fn check_pt_load(flags: u32, off: u64, fsz: u64, msz: u64, file_len: usize) -> bool {
    let Some(end) = off.checked_add(fsz).and_then(|end_u64| usize::try_from(end_u64).ok()) else {
        return false;
    };
    (flags & 0x3) != 0x3 && fsz <= msz && end <= file_len
}
assert!(check_pt_load(5, 128, 64, 64, 256));  // PF_R | PF_X صالح
assert!(!check_pt_load(7, 128, 64, 64, 256)); // PF_R | PF_W | PF_X انتهاك W^X
assert!(!check_pt_load(4, u64::MAX, 1, 1, 256)); // فيضان مرفوض
println!("PT_LOAD W^X & bounds check ok");
// PT_LOAD W^X & bounds check ok
```

**لماذا تفشل حالة `u64::MAX` فورًا؟** تحسب `check_pt_load` النهاية عبر `off.checked_add(fsz)` و`usize::try_from` لمنع الالتفاف، وتفرض `W^X` (`(flags & 0x3) != 0x3`) و`fsz <= msz` وبقاء النهاية ضمن `file_len`.

</details>

---

## ملحق التحصين الإنتاجي: `VerifiedProgram<'a>`، `run_sandbox`، وفحوصات `ELF64` المتقدّمة (اختياري ويمكن تخطيه في القراءة الأولى)

> **ملاحظة:** هذا الملحق **اختياري ويمكن تخطيه في القراءة الأولى**؛ يجمع التنفيذ الكامل لمدقّق أهداف القفز `VerifiedProgram<'a>`، وحلقة `run_sandbox` ذات التعليمات الخمس (`Halt`/`Push`/`Jmp`/`Emit`/`Jnz`)، وملخّص `ELF64 PT_LOAD` مع فحص `e_version == 1`، والضمانات الخمس العميقة في `binary_vm/`.

### 1. برهان التحقق السكوني صفري النسخ (`VerifiedProgram<'a>`)، المحلّل الموحَّد، وحلقة `run_sandbox`

نبني هذا التصميم المحصَّن على أربع مراحل متسلسلة؛ كل مرحلة تُغلق ثغرة أمنية مستقلة قبل الانتقال إلى التالية *(التنفيذ المرجعي الكامل متاح في [`examples/level-09-crypto-pqc/src/binary_vm/vm.rs`](../examples/level-09-crypto-pqc/src/binary_vm/vm.rs))*.

أولًا، نعتمد **دالة فكّ ترميز واحدة مشتركة (`decode_instruction`)** يستخدمها كلٌّ من المدقّق والمنفّذ معًا؛ فوجود جدول تعليمات وحيد يستبعد أي تباين بين ما يتحقّق منه المدقّق السكوني وما ينفّذه المحرّك وقت التشغيل:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecodedInstr {
    Halt,
    Push(u8),
    Jmp(u8),
    Emit,
    Jnz(u8),
}

fn decode_instruction(code: &[u8], ip: usize) -> Option<(DecodedInstr, usize)> {
    let opcode = *code.get(ip)?;
    match opcode {
        0 => Some((DecodedInstr::Halt, ip.checked_add(1)?)),
        1 => {
            let immediate = *code.get(ip.checked_add(1)?)?;
            Some((DecodedInstr::Push(immediate), ip.checked_add(2)?))
        }
        6 => {
            let target = *code.get(ip.checked_add(1)?)?;
            Some((DecodedInstr::Jmp(target), ip.checked_add(2)?))
        }
        9 => Some((DecodedInstr::Emit, ip.checked_add(1)?)),
        11 => {
            let target = *code.get(ip.checked_add(1)?)?;
            Some((DecodedInstr::Jnz(target), ip.checked_add(2)?))
        }
        _ => None,
    }
}

assert_eq!(decode_instruction(&[1, 42, 0], 0), Some((DecodedInstr::Push(42), 2)));
assert_eq!(decode_instruction(&[1], 0), None);
```

ترفض `decode_instruction` أي تعليمة مبتورة مثل `[1]` دون معامل فوري، وتحسب `next_ip` عبر `checked_add` حتى لا يحدث فيضان في مؤشّر التعليمات أبدًا.

#### المرحلة الثانية: التحقّق السكوني صفريّ النسخ لأهداف القفز (`verify_program`)

ثانيًا، نتحقّق سكونيًا من كل هدف قفز قبل بدء أي تنفيذ داخل **`verify_program`** باستخدام خريطتي بتّات ثابتتين على المكدس (`[u64; 4]` لتغطية حتى `256` بايتًا) بصفر تخصيص كومة.

تسجّل الدالة بداية كل تعليمة في `valid_starts` وكل هدف قفز في `jump_targets`؛ والشرط `(jump_targets[word] & !valid_starts[word]) == 0` يرفض `[6, 3, 1, 9, 0]` لأن الفهرس `3` يقع داخل معامل `Push` فيمنع تهريب تعليمة `Emit` (`9`):

```rust
const MAX_CODE_LEN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecodedInstr {
    Halt,
    Push(u8),
    Jmp(u8),
    Emit,
    Jnz(u8),
}

fn decode_instruction(code: &[u8], ip: usize) -> Option<(DecodedInstr, usize)> {
    let opcode = *code.get(ip)?;
    match opcode {
        0 => Some((DecodedInstr::Halt, ip.checked_add(1)?)),
        1 => Some((DecodedInstr::Push(*code.get(ip.checked_add(1)?)?), ip.checked_add(2)?)),
        6 => Some((DecodedInstr::Jmp(*code.get(ip.checked_add(1)?)?), ip.checked_add(2)?)),
        9 => Some((DecodedInstr::Emit, ip.checked_add(1)?)),
        11 => Some((DecodedInstr::Jnz(*code.get(ip.checked_add(1)?)?), ip.checked_add(2)?)),
        _ => None,
    }
}

struct VerifiedProgram<'a>(&'a [u8]);

impl<'a> VerifiedProgram<'a> {
    fn as_bytes(&self) -> &'a [u8] {
        self.0
    }
}

fn verify_program(code: &[u8]) -> Option<VerifiedProgram<'_>> {
    if code.len() > MAX_CODE_LEN {
        return None;
    }
    let mut valid_starts = [0u64; 4];
    let mut jump_targets = [0u64; 4];
    let mut ip = 0usize;

    while ip < code.len() {
        valid_starts[ip / 64] |= 1u64 << (ip % 64);
        let (instr, next_ip) = decode_instruction(code, ip)?;
        if let DecodedInstr::Jmp(target) | DecodedInstr::Jnz(target) = instr {
            let target_idx = usize::from(target);
            if target_idx >= code.len() {
                return None;
            }
            jump_targets[target_idx / 64] |= 1u64 << (target_idx % 64);
        }
        ip = next_ip;
    }

    let all_targets_valid = (0..4).all(|word| (jump_targets[word] & !valid_starts[word]) == 0);
    all_targets_valid.then_some(VerifiedProgram(code))
}

// رفض القفز إلى منتصف معامل Push (الفهرس 3 داخل معامل التعليمة عند 2)
assert!(verify_program(&[6, 3, 1, 9, 0]).is_none());
let Some(verified) = verify_program(&[1, 42, 1, 7, 9, 0]) else { return };
assert_eq!(verified.as_bytes().len(), 6);
```

بمجرد مرور البرنامج عبر `verify_program` بنجاح، نمتلك برهانًا سكونيًا على أن كل قفز يستهدف بداية تعليمة صالحة داخل حدود الشيفرة، وأن أي بايتات غير معروفة أو مبتورة قد رُفضت مسبقًا.

#### المرحلة الثالثة: المكدس المحدود بلا `panic!` (`VmStack`)

ثالثًا، نعزل حالة مكدس الآلة داخل **`VmStack`** بسعة ثابتة (`[i64; 4]`) وبلا أي فهرسة غير مفحوصة؛ فتعيد `push` خطأ `SandboxError::StackOverflow` عبر `get_mut` عند الامتلاء.

وتعيد `pop` خطأ `SandboxError::StackUnderflow` عبر `checked_sub(1)` و`get` عند الفراغ، فلا يمكن لأي برنامج معادٍ إجبار الآلة على الانهيار بتجاوز حدود المكدس:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SandboxError {
    StackOverflow,
    StackUnderflow,
}

struct VmStack {
    slots: [i64; 4],
    sp: usize,
}

impl VmStack {
    fn new() -> Self {
        Self { slots: [0; 4], sp: 0 }
    }

    fn push(&mut self, value: i64) -> Result<(), SandboxError> {
        *self.slots.get_mut(self.sp).ok_or(SandboxError::StackOverflow)? = value;
        self.sp += 1;
        Ok(())
    }

    fn pop(&mut self) -> Result<i64, SandboxError> {
        self.sp = self.sp.checked_sub(1).ok_or(SandboxError::StackUnderflow)?;
        self.slots.get(self.sp).copied().ok_or(SandboxError::StackUnderflow)
    }
}

let mut stack = VmStack::new();
assert_eq!(stack.pop(), Err(SandboxError::StackUnderflow));
assert_eq!(stack.push(42), Ok(()));
assert_eq!(stack.pop(), Ok(42));
```

بهذا العزل لا تتسرّب أي فهرسة خام إلى حلقة التنفيذ، وتتحوّل كل محاولة إفراط في الدفع أو السحب إلى قيمة خطأ صريحة قابلة للمعالجة.

#### المرحلة الرابعة: حلقة التنفيذ المحصَّنة بالوقود والصلاحيات (`run_sandbox`)

رابعًا، نكتب حلقة التنفيذ **`run_sandbox`** التي تستقبل مرجعًا إلى برنامجٍ مُتحقَّق منه `program: &VerifiedProgram<'_>`، مع تقييد `VerifiedProgram::from_verified` بـ `pub(crate)` حتى لا يزوّر أي مستدعٍ خارجي بايتات خام بوصفها متحقَّقًا منها (وفي الحزمة المرافقة تفرض الدالة العضو `VerifiedProgram::execute(&self, fuel, caps)` هذا القيد على مستوى الأنواع).

وتعتمد الحلقة على المحلّل نفسه **`decode_instruction`** لقراءة كل تعليمة، وتفرض سقف الوقود `fuel` (`OutOfFuel`) وإنهاء البرنامج بـ `Halt` (`MissingHalt`)، وتفحص قناع الصلاحية `(caps & CAP_EMIT) == 0` **قبل** سحب أي قيمة من المكدس حتى لا تُفسد حالته عند رفض الصلاحية:

```rust,lib
pub const CAP_EMIT: u32 = 1 << 0;
enum DecodedInstr {
    Halt, Push(u8), Jmp(u8), Emit, Jnz(u8),
}
fn decode_instruction(code: &[u8], ip: usize) -> Option<(DecodedInstr, usize)> {
    match *code.get(ip)? {
        0 => Some((DecodedInstr::Halt, ip.checked_add(1)?)),
        1 => Some((DecodedInstr::Push(*code.get(ip.checked_add(1)?)?), ip.checked_add(2)?)),
        6 => Some((DecodedInstr::Jmp(*code.get(ip.checked_add(1)?)?), ip.checked_add(2)?)),
        9 => Some((DecodedInstr::Emit, ip.checked_add(1)?)),
        11 => Some((DecodedInstr::Jnz(*code.get(ip.checked_add(1)?)?), ip.checked_add(2)?)),
        _ => None,
    }
}
pub struct VerifiedProgram<'a>(&'a [u8]);
impl<'a> VerifiedProgram<'a> {
    pub(crate) fn from_verified(code: &'a [u8]) -> Self {
        Self(code)
    }
    pub fn from_checked_bytecode(code: &'a [u8]) -> Result<Self, SandboxError> {
        let mut ip = 0;
        while ip < code.len() {
            let (_, next_ip) = decode_instruction(code, ip).ok_or(SandboxError::MissingHalt)?;
            ip = next_ip;
        }
        Ok(Self::from_verified(code))
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxError {
    StackUnderflow, StackOverflow, MissingHalt, CapabilityDenied, OutOfFuel,
}
pub fn run_sandbox(program: &VerifiedProgram<'_>, fuel: u32, caps: u32)
    -> Result<(i64, usize), SandboxError> {
    use {DecodedInstr::*, SandboxError::*};
    let mut slots = [0i64; 4];
    let mut sp = 0usize;
    let mut ip = 0usize;
    let mut out = 0usize;
    for _ in 0..fuel {
        let (instr, next_ip) = decode_instruction(program.0, ip).ok_or(MissingHalt)?;
        ip = next_ip;
        match instr {
            Halt => return Ok((*slots.get(sp.wrapping_sub(1)).ok_or(StackUnderflow)?, out)),
            Push(imm) => {
                *slots.get_mut(sp).ok_or(StackOverflow)? = i64::from(imm);
                sp += 1;
            }
            Jmp(dst) => ip = usize::from(dst),
            Emit if (caps & CAP_EMIT) == 0 => return Err(CapabilityDenied),
            Emit => (sp, out) = (sp.checked_sub(1).ok_or(StackUnderflow)?, out + 1),
            Jnz(dst) if *slots.get(sp.wrapping_sub(1)).ok_or(StackUnderflow)? != 0 => {
                sp -= 1;
                ip = usize::from(dst);
            }
            Jnz(_) => sp = sp.checked_sub(1).ok_or(StackUnderflow)?,
        }
    }
    Err(OutOfFuel)
}
```

**لماذا يغلق هذا التصميم الموحَّد ثغرات تهريب التعليمات وتجاوز الصلاحيات؟**
- **فكّ ترميز وحيد مشترك (`decode_instruction`):** يقرأ كل من `verify_program` و`run_sandbox` (وكذلك `VerifiedProgram::execute(&self, fuel, caps)` في الحزمة المرافقة) البايتات عبر `decode_instruction` نفسه، فتستحيل فجوة التباين بين ما يُتحقّق منه وما يُنفَّذ فعلًا.
- **حاجز نوعي محكم (`&VerifiedProgram<'_>`) وخريطتا `[u64; 4]` بصفر تخصيص كومة:** تسجّل `verify_program` بداية كل تعليمة في `valid_starts` وكل هدف قفز في `jump_targets`؛ والشرط `(jump_targets[word] & !valid_starts[word]) == 0` يرفض `[6, 3, 1, 9, 0]` لأن الفهرس `3` يقع داخل معامل `Push` فيمنع تهريب تعليمة `Emit` (`9`)، ويمنع تقييد `from_verified` بـ `pub(crate)` تزوير البرنامج من خارج الحزمة.
- **فحص الصلاحية قبل تعديل المكدس:** عند تعليمة `Emit`، تفحص `run_sandbox` القناع `(caps & CAP_EMIT) == 0` **قبل** خفض مؤشّر المكدس، فتُرفض التعليمة فورًا بـ `CapabilityDenied` دون تعديل المكدس أو استهلاك قيمته. وتفرض الحلقة سقف `fuel` (`OutOfFuel`) وتعيد `MissingHalt` إذا انتهت الشيفرة دون `Halt`.

وفي الحزمة المرافقة [`examples/level-09-crypto-pqc/src/binary_vm/vm.rs`](../examples/level-09-crypto-pqc/src/binary_vm/vm.rs) (`cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`)، تتحقّق `VerifiedProgram::verify` قبل `execute` مباشرةً:

```rust
// [خارجي: يتطلب level-09-crypto-pqc]
use level_09_crypto_pqc::binary_vm::{CAP_EMIT, VerifiedProgram, VmError};

pub fn run_verified_demo() -> Result<(i64, usize), VmError> {
    let prog = VerifiedProgram::verify(&[1, 42, 1, 7, 9, 0])?;
    let (top, out) = prog.execute(50, CAP_EMIT)?;
    Ok((top, out.len()))
}
```

تمرّ الشيفرة `[1, 42, 1, 7, 9, 0]` عبر المدقّق السكوني الحقيقي `VerifiedProgram::verify` قبل أي تنفيذ، ثم تشغّل `prog.execute(50, CAP_EMIT)` الآلة بسقف `50` وحدة وقود وصلاحية `CAP_EMIT` وتعيد `(42, 1)` بأمان.

### 2. ملخّص شرائح `ELF64 PT_LOAD` مع فحص `e_version == 1` والضمانات الخمس في `binary_vm/`

يقرأ محلّل `ELF64` الصفريّ النسخ الملف على ثلاث مراحل واضحة تحت `#![forbid(unsafe_code)]` ودون أي `.unwrap()`.

أولًا، تتحقّق **`validate_elf64_header`** من الختم السحري (`\x7fELF\x02\x01\x01`) ومن `e_version == 1` و`e_ehsize == 64` عبر `first_chunk().copied()` بلا فهرسة مباشرة، ثم تعيد هيكل `Elf64HeaderInfo` صريح الحقول:

```rust,lib
const ELF64_HEADER_SIZE: u16 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elf64HeaderInfo {
    pub phdr_offset: u64,
    pub phdr_entry_size: u16,
    pub phdr_count: u16,
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    bytes.get(offset..)?.first_chunk().copied().map(u16::from_le_bytes)
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    bytes.get(offset..)?.first_chunk().copied().map(u32::from_le_bytes)
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    bytes.get(offset..)?.first_chunk().copied().map(u64::from_le_bytes)
}

pub fn validate_elf64_header(raw: &[u8]) -> Option<Elf64HeaderInfo> {
    let header = raw.get(..usize::from(ELF64_HEADER_SIZE))?;
    if header.get(..7)? != b"\x7fELF\x02\x01\x01" {
        return None;
    }
    if read_u32_le(header, 20)? != 1 || read_u16_le(header, 52)? != ELF64_HEADER_SIZE {
        return None;
    }
    Some(Elf64HeaderInfo {
        phdr_offset: read_u64_le(header, 32)?,
        phdr_entry_size: read_u16_le(header, 54)?,
        phdr_count: read_u16_le(header, 56)?,
    })
}
```

تعتمد هذه المرحلة على `first_chunk().copied()` لقراءة الأعداد الصحيحة بأمان تام دون فهرسة مباشرة، وتعيد `None` فور أي نقص في الطول أو اختلاف في الختم السحري أو رقم الإصدار.

#### عزل جدول `Program Headers` بأمان (`locate_phdr_table`)

ثانيًا، تعزل **`locate_phdr_table`** جدول `Program Headers` بحسابات `checked_mul` و`checked_add`؛ فتقبل ملفات `ET_REL` التي تحمل `phdr_count == 0` وترفض التداخل مع الترويسة (`phdr_offset < 64`) أو الحجم الخاطئ (`phdr_entry_size != 56`).

كما تحوّل الإزاحة والنهاية إلى `usize` عبر `usize::try_from` قبل استدعاء `raw.get(start..end)` لرفض أي التفاف حسابي على معماريات `32-bit` أو قيم متطرّفة:

```rust,lib
const ELF64_HEADER_SIZE: u16 = 64;
const ELF64_PHDR_SIZE: u16 = 56;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elf64HeaderInfo {
    pub phdr_offset: u64,
    pub phdr_entry_size: u16,
    pub phdr_count: u16,
}

pub fn locate_phdr_table(raw: &[u8], header_info: Elf64HeaderInfo) -> Option<&[u8]> {
    if header_info.phdr_count == 0 {
        return Some(&[]);
    }
    if header_info.phdr_offset < u64::from(ELF64_HEADER_SIZE) {
        return None;
    }
    if header_info.phdr_entry_size != ELF64_PHDR_SIZE {
        return None;
    }
    let table_bytes = u64::from(header_info.phdr_count)
        .checked_mul(u64::from(ELF64_PHDR_SIZE))?;
    let table_end = header_info.phdr_offset.checked_add(table_bytes)?;
    let start = usize::try_from(header_info.phdr_offset).ok()?;
    let end = usize::try_from(table_end).ok()?;
    raw.get(start..end)
}
```

عند نجاح `locate_phdr_table` نضمن أن الشريحة المُعادة محصورة بالكامل داخل الملف ومقسّمة بدقة على مضاعفات `56` بايتًا دون أي تداخل مع ترويسة `ELF64`.

#### تلخيص شرائح `PT_LOAD` وفرض سياسة `W^X` (`summarize_pt_load`)

ثالثًا، تمرّ **`summarize_pt_load`** على كل مدخل `PT_LOAD` داخل شريحة الجدول عبر `chunks_exact(56)` وتفرض سياسة `W^X` (`PF_W | PF_X`) وشرط `file_size <= memory_size`.

كما تتحقّق من أن `segment_offset + file_size` لا يفيض ولا يتجاوز `file_len` عبر `checked_add` و`usize::try_from` قبل جمع إجمالي البايتات:

```rust,lib
const ELF64_PHDR_SIZE: u16 = 56;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 0x1;
const PF_W: u32 = 0x2;

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    bytes.get(offset..)?.first_chunk().copied().map(u32::from_le_bytes)
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    bytes.get(offset..)?.first_chunk().copied().map(u64::from_le_bytes)
}

pub fn summarize_pt_load(table: &[u8], file_len: usize) -> Option<(usize, u64)> {
    let mut load_count = 0usize;
    let mut total_file_bytes = 0u64;
    for entry in table.chunks_exact(usize::from(ELF64_PHDR_SIZE)) {
        if read_u32_le(entry, 0)? != PT_LOAD {
            continue;
        }
        let flags = read_u32_le(entry, 4)?;
        let segment_offset = read_u64_le(entry, 8)?;
        let file_size = read_u64_le(entry, 32)?;
        let memory_size = read_u64_le(entry, 40)?;
        if (flags & (PF_W | PF_X)) == (PF_W | PF_X) {
            return None;
        }
        if file_size > memory_size {
            return None;
        }
        let segment_end = usize::try_from(segment_offset.checked_add(file_size)?).ok()?;
        if segment_end > file_len {
            return None;
        }
        load_count += 1;
        total_file_bytes = total_file_bytes.checked_add(file_size)?;
    }
    Some((load_count, total_file_bytes))
}
```

**كيف تحمي هذه المراحل الثلاث المترابطة محلّل `ELF64` دون `unsafe`؟** تفحص كل مرحلة شرطًا محددًا قبل تسليم ناتجها للمرحلة التالية: الترويسة تؤكّد الهوية والإصدار، وعزل الجدول يضمن سلامة الحسابات من الفيضان والتداخل، وتلخيص `PT_LOAD` يفرض `W^X` وحدود الملف بـ `checked_add`.

يضيف المحلّل الإنتاجي في [`examples/level-09-crypto-pqc/src/binary_vm.rs`](../examples/level-09-crypto-pqc/src/binary_vm.rs) ووحداته في [`examples/level-09-crypto-pqc/src/binary_vm/`](../examples/level-09-crypto-pqc/src/binary_vm/) خمس ضمانات عميقة:
1. **الترقيم الموسَّع عبر `shdr[0]` (`SHN_XINDEX` و `PN_XNUM`):** عند `e_shnum == 0` مع `e_shoff != 0` يُقرأ العدد من `shdr[0].sh_size`، وعند `SHN_XINDEX` من `shdr[0].sh_link`، وعند `PN_XNUM` من `shdr[0].sh_info`.
   - توثّق [`elf64.rs`](../examples/level-09-crypto-pqc/src/binary_vm/elf64.rs) ذلك عبر `ResolvedElf64TableCounts` و`Elf64ProgramHeader` وثوابت `ELF64_HEADER_LEN` و`ELF64_PAGE_SIZE` و`ELF64_PHDR_MIN_SIZE` و`ELF64_SHDR_MIN_SIZE` و`SHN_LORESERVE`.
2. **تطابق محاذاة `PT_LOAD` على صفحة `4 KiB`:** التحقق دائمًا من `p_offset % 0x1000 == p_vaddr % 0x1000` ومن أن `p_align > 1` قوة للعدد `2`.
3. **منع فيضان العناوين الافتراضية:** التحقق عبر `p_vaddr.checked_add(p_memsz)`.
4. **عزل صفحات `4 KiB` ومنع تداخل الترويسة:** تقريب كل شريحة `PT_LOAD` غير فارغة إلى حدود `4 KiB` لرفض أي تداخل صفحي يكسر `W^X`.
5. **إعادة استخدام المخزن بأمان (`ClearOnDropVec` و`HeaderParseScratch`) وترتيب البايتات (`Endianness`):** يفرّغ الحارس في [`bounds.rs`](../examples/level-09-crypto-pqc/src/binary_vm/bounds.rs) (مع `PAGE_SIZE_4K`) المخزن عند أي خطأ ما لم يُستدعَ `commit()`، ويمثّل `Elf64Header::endianness` الترتيب بـ `Endianness::{Little, Big}` عبر `read_u16_endian`/`read_u32_endian`/`read_u64_endian`.
   - تصدّر [`vm.rs`](../examples/level-09-crypto-pqc/src/binary_vm/vm.rs) ناتج التنفيذ `VmOutput` وسقف `MAX_EMIT` ورموز التعليمات (`OP_HALT` و`OP_PUSH_U8` و`OP_PUSH_I64` و`OP_ADD` و`OP_SUB` و`OP_MUL` و`OP_DIV` و`OP_LOAD` و`OP_STORE` و`OP_JMP` و`OP_JZ` و`OP_JNZ` و`OP_HOST_EMIT`).

---

- حصّن محلّل **`ELF64`** بـ `#![forbid(unsafe_code)]` و `usize::try_from` و `checked_mul`/`checked_add` و `slice.get()` بلا أي تحويل مؤشرات خام، واعتمد على **`Program Headers` (`PT_LOAD`)** كرؤية التحميل الحقيقية مع فرض `W^X` وعزل صفحات `4 KiB`.
- حصّن كل **آلة شيفرة وسيطة (`VM`)** بـ 6 سدود: **سقف وقود (`fuel`)**، **مكدس وذاكرة محدودة**، **صلاحيات استدعاء المضيف (`Hostcall`) صريحة**، **تصنيف أخطاء مهيكل مع حسابات `checked_*` بلا `panic!`**، **شرط انعدام الانهيارات (`0 panics`)**، و**التحقق السكوني لأهداف القفز (`VerifiedProgram<'a>`)**.
- اربط محلّل `ELF64` وآلة الشيفرة الوسيطة دائمًا باختبارات **`cargo-fuzz`** والاختبار التفاضلي (`oracles_elf64.rs`) لضمان انعدام الانهيارات قبل الإنتاج.

**المصادر:** [مواصفات ELF64 (TIS)](https://refspecs.linuxfoundation.org/elf/elf.pdf)، [High Assurance Rust](https://highassurance.rs/)، حزمتا [`object`](https://docs.rs/object/) و [`goblin`](https://docs.rs/goblin/) | **السابق:** [9.4 الاختبار العشوائي (`cargo-fuzz`) وتحصين سلسلة التوريد](04-fuzzing-and-supply-chain-hardening.md) | **التالي:** [10.1 البرمجة بدون مكتبة قياسية (`#![no_std]` و `alloc`)](../level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md) | **الدليل:** [دليل المستوى](./README.md)
