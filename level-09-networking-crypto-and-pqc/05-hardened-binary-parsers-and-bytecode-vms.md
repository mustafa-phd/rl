# 9.5 محلّلات الصيغ الثنائية المحصَّنة (`ELF64`) وآلات الشيفرة الوسيطة الآمنة (`Bytecode VMs`)

تحليل ملفات تنفيذية غير موثوقة بـ **صيغة الملفات التنفيذية والربط 64-بت في Linux/Unix (`ELF64` — Executable and Linkable Format 64-bit)** أو تنفيذ شيفرة وسيطة (`Bytecode`) خارجية هما من أخطر أسطح الهجوم في أنظمة التشغيل والخدمات السحابية؛ في Rust نحصّن المحلّلات تحت **`#![forbid(unsafe_code)]`** بالتحليل **الصفري النسخ (`&'a [u8]`)** مع `usize::try_from` و `checked_mul`/`checked_add` و `slice.get()`.

ونحصّن **آلة الشيفرة الوسيطة (`Bytecode VM`)** بستة سدود حتمية: **سقف وقود (`fuel`)**، **مكدس وذاكرة خطية ومخزن مخرجات محدود السقف**، **استدعاءات مضيف قائمة على الصلاحيات (`Capability-Based Hostcalls`)**، **تصنيف أخطاء مهيكل بلا `panic!` مع حسابات `checked_*`**، **شرط انعدام الانهيارات (`0 Panics`)**، و**التحقق السكوني لأهداف القفز المحفوظ في نوع صفري النسخ (`VerifiedProgram<'a>`)**.

**خريطة الدرس:** تحليل ترويسة `ELF64` في 15 سطرًا ← تشريح `ELF64` ورؤية المحمّل مقابل الرابط ← اقتطاع جدول ترويسات البرنامج بحساب مفحوص ← معمارية آلة الشيفرة الوسيطة والسدود الستة ← التحقق السكوني لأهداف القفز وفخ `i64::MIN / -1` ← خطوة القسمة المقيَّدة بالوقود ← ملحق التحصين الإنتاجي الاختياري.

## نظرة أولى عملية: تحليل ترويسة `ELF64` في 15 سطرًا

**المشكلة:** كيف تقرأ معمارية ملف تنفيذي خام (`&[u8]`) دون `unsafe` ودون أن ينهار المحلّل بـ `panic!` على الملفات المبتورة أو الفاسدة؟

**التشبيه:** ترويسة `ELF64` (`64` بايتًا) تشبه **بطاقة هوية مطبوعة بخانات ثابتة**: تتحقّق أولًا من اكتمال البطاقة (`raw.get(..64)?`) ثم من الختم السحري (`\x7fELF`) والفئة (`64-bit`) وترتيب البايتات (`Little-Endian`) والإصدار (`EI_VERSION` و `e_version == 1`) قبل قراءة خانة المعمارية (`e_machine`)؛ ويتوقف التشبيه عند جداول المقاطع المتغيّرة التي تحتاج حسابات `checked_mul`/`checked_add`.

```rust
#![forbid(unsafe_code)]
fn parse_elf64_arch(raw: &[u8]) -> Option<u16> {
    let hdr = raw.get(..64)?;
    let valid = &hdr[0..7] == b"\x7fELF\x02\x01\x01" && hdr[20..24] == 1u32.to_le_bytes();
    valid.then_some(u16::from_le_bytes([hdr[18], hdr[19]]))
}
fn main() {
    let mut elf = [0u8; 64];
    elf[0..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
    let Some(arch) = parse_elf64_arch(&elf) else { return };
    println!("arch=0x{arch:X}, short={:?}", parse_elf64_arch(&elf[..16]));
    // arch=0x3E, short=None
}
```

**شرح خطوةً بخطوة:**
1. تضمن `raw.get(..64)?` توفر `64` بايتًا كاملةً قبل أي فهرسة، فتعيد `None` بأمان على `&elf[..16]` دون أن تُسقِط البرنامج.
2. يتحقّق الشرط من الختم `\x7fELF`، والفئة `EI_CLASS=2` (`64-bit`)، والترتيب `EI_DATA=1` (`Little-Endian`)، والإصدار `EI_VERSION=1`، وكذلك حقل نسخة الترويسة `e_version == 1` عند الإزاحة `20..24`.
3. نقرأ حقل المعمارية `e_machine` من الإزاحة `18..20` (`0x3E` لـ `x86_64`) بصفر نسخ وبدون `unsafe`.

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

**شرح خطوةً بخطوة:**
1. نقرأ حقلي `p_type` (`0..4`) و `p_flags` (`4..8`) من مدخل `Elf64_Phdr` (`56` بايتًا) عبر `u32::from_le_bytes` تحت `#![forbid(unsafe_code)]`.
2. لأي شريحة تحميل `PT_LOAD` (`1`) نرفض الجمع بين الكتابة والتنفيذ (`(p_flags & 0x3) == 0x3`) لفرض سياسة `W^X`.
3. لمدخل المكدس `PT_GNU_STACK` (`0x6474_E551`) نتحقّق من غياب بتّ التنفيذ (`PF_X = 0x1`) لضمان مكدس غير قابل للتنفيذ (`NX`).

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
assert!([(64, 64), (u64::MAX, 56)].iter().all(|&(o, s)| slice_phdrs(&img, o, s, 2).is_none()));
```

**شرح خطوةً بخطوة:**
1. نرفض فورًا تداخل **جدول ترويسات البرنامج (`Program Headers`)** مع ترويسة `ELF64` (`off < 64`) أو أي حجم مدخل لا يساوي `56` بايتًا بالضبط (`desc_size != 56`)، وهو حجم بنية `Elf64_Phdr` القياسية.
2. نحسب طول الجدول ونهايته بـ `checked_mul` و `checked_add`، ثم نحول إلى `usize` عبر `usize::try_from` بدل `as usize`.
3. نقتطع الشريحة بأمان عبر `raw.get(s..e)` فتعود `None` عند أي تجاوز دون `panic!` (طابق `program_table` في [`examples/level-09-crypto-pqc/src/binary_vm/elf64.rs`](../examples/level-09-crypto-pqc/src/binary_vm/elf64.rs)).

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
fn host_emit(caps: u32, out: &mut [i64; 2], len: &mut usize, val: i64) -> Result<(), &'static str> {
    if (caps & CAP_EMIT) == 0 {
        return Err("missing CAP_EMIT");
    }
    *out.get_mut(*len).ok_or("output full")? = val;
    *len += 1;
    Ok(())
}
let mut out = [0i64; 2];
let mut len = 0usize;
assert_eq!(host_emit(0, &mut out, &mut len, 7), Err("missing CAP_EMIT"));
assert_eq!(host_emit(CAP_EMIT, &mut out, &mut len, 42), Ok(()));
println!("emitted={} len={len}", out[0]); // emitted=42 len=1
```

**شرح خطوةً بخطوة:**
1. يتحقّق `host_emit` أولًا من وجود بتّ الصلاحية `CAP_EMIT` داخل قناع `caps`، فيرفض أي استدعاء غير مصرّح به فورًا.
2. يكتب القيمة داخل مصفوفة ثابتة على المكدس (`[i64; 2]`) عبر `get_mut(*len)` بلا تخصيص كومة وبلا `panic!` عند امتلاء المخزن.
3. نضمن بذلك سدَّي الصلاحيات والمخرجات محدودة السقف معًا قبل الانتقال لخطوة التنفيذ الحسابية التالية.

---

## مثال عملي: خطوة القسمة المقيَّدة بالوقود وفصل `DivisionByZero` عن `IntOverflow`

**المشكلة:** كيف تكتب خطوة قسمة حسابية في آلة شيفرة وسيطة تضمن عدم حدوث `panic!` سواء نفد الوقود أو كان المقسوم عليه صفرًا أو قُسِم `i64::MIN` على `-1`؟

**التشبيه:** خطوة القسمة الحسابية تعمل كـ **معاملة بنكية محكومة بثلاثة فحوصات متسلسلة**: خصم وحدة الوقود أولًا (`fuel.checked_sub(1)`)، ثم فحص المقسوم عليه `b == 0`، وأخيرًا استخدام `checked_div` لالتقاط فيضان `i64::MIN / -1`؛ ويتوقف التشبيه عند حلقة التنفيذ الكاملة وسحب المعاملات من المكدس والقفز الشرطي (`OP_JNZ`)، التي يعرضها الملحق الاختياري في `run_sandbox`.

```rust,lib
#[derive(Debug, PartialEq, Eq)]
pub enum ArithErr {
    OutOfFuel,
    DivisionByZero,
    IntOverflow,
}
pub fn checked_vm_div(fuel: &mut u32, a: i64, b: i64) -> Result<i64, ArithErr> {
    *fuel = fuel.checked_sub(1).ok_or(ArithErr::OutOfFuel)?;
    if b == 0 {
        return Err(ArithErr::DivisionByZero);
    }
    a.checked_div(b).ok_or(ArithErr::IntOverflow)
}
```

**شرح خطوةً بخطوة:**
1. يخصم `fuel.checked_sub(1)` وحدة وقود قبل أي عملية ويعيد `OutOfFuel` عند النفاد.
2. يفصل فحص `b == 0` حالة القسمة على صفر (`DivisionByZero`) عن حالة فيضان `i64::MIN / -1` التي يعيد فيها `checked_div` القيمة `None` (`IntOverflow`).
3. راجع التنفيذ الإنتاجي الكامل لـ `VerifiedProgram<'a>` و `run_vm` في [`vm.rs`](../examples/level-09-crypto-pqc/src/binary_vm/vm.rs)، والنموذج المبسّط `run_sandbox` في الملحق الاختياري أدناه.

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
fn step_fuel(steps: u32, mut fuel: u32) -> Result<u32, &'static str> {
    let mut done = 0;
    for _ in 0..steps {
        fuel = fuel.checked_sub(1).ok_or("OutOfFuel")?;
        done += 1;
    }
    Ok(done)
}
println!("fuel=2 -> {:?} | fuel=4 -> {:?}", step_fuel(4, 2), step_fuel(4, 4));
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`fuel=2 -> Err("OutOfFuel") | fuel=4 -> Ok(4)`**؛ يوقف سدّ الوقود التنفيذ عند الخطوة الثالثة عندما يكون `fuel = 2` بينما تكتمل الخطوات الأربع عند `fuel = 4`.

</details>

## تحدي

اكتب دالة `check_pt_load(flags: u32, off: u64, fsz: u64, msz: u64, file_len: usize) -> bool` تفرض سياسة `W^X` (`(flags & 0x3) != 0x3`)، و `fsz <= msz`، وعدم فيضان `off + fsz` وبقائه ضمن `file_len`.

<details>
<summary>الحل المقترح</summary>

```rust
#![forbid(unsafe_code)]
fn check_pt_load(flags: u32, off: u64, fsz: u64, msz: u64, file_len: usize) -> bool {
    let Some(end) = off.checked_add(fsz).and_then(|e| usize::try_from(e).ok()) else {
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

**شرح خطوةً بخطوة:**
1. تحسب `check_pt_load` نهاية الشريحة عبر `off.checked_add(fsz)` وتحوّلها بـ `usize::try_from` لرفض أي فيضان عددي فورًا بـ `false`.
2. تتحقّق الدالة من سياسة `W^X` (`(flags & 0x3) != 0x3`) ومن `fsz <= msz` وبقاء النهاية ضمن `file_len`، فتقبل `5` وترفض `7` وفيضان `u64::MAX`.

</details>

---

## ملحق التحصين الإنتاجي: `VerifiedProgram<'a>`، `run_sandbox`، وفحوصات `ELF64` المتقدّمة (اختياري ويمكن تخطيه في القراءة الأولى)

> **ملاحظة:** هذا الملحق **اختياري ويمكن تخطيه في القراءة الأولى**؛ يجمع التنفيذ الكامل لمدقّق أهداف القفز `VerifiedProgram<'a>`، وحلقة `run_sandbox` ذات التعليمات الخمس (`Halt`/`Push`/`Jmp`/`Emit`/`Jnz`)، وملخّص `ELF64 PT_LOAD` مع فحص `e_version == 1`، والضمانات الخمس العميقة في `binary_vm/`.

### 1. برهان التحقق السكوني صفري النسخ (`VerifiedProgram<'a>`) ومحلّل التعليمات الموحَّد

يتحقّق هذا المدقّق من كل تعليمة في الشيفرة الوسيطة قبل بدء التنفيذ باستخدام خريطتي بتّات ثابتتين على المكدس (`[u64; 4]`) بصفر تخصيص كومة، ويعتمد على **دالة فكّ ترميز واحدة مشتركة (`decode`)** يستخدمها كل من المدقّق والمنفّذ حتى يستحيل حدوث تباين بين ما يُتحقّق منه وما يُنفَّذ فعلًا:

لتبسيط العرض ضمن مقاطع مركَّزة، نقسّم فكّ الترميز إلى خطوتين: نبدأ بالدالة `decode_basic` وتعداد `BasicInstr` لقراءة التعليمات الأساسية غير القافزة (`Halt` و`Push` و`Emit`) والتحقّق من بايت المعامل وحساب المؤشّر التالي:

```rust,lib
pub enum BasicInstr {
    Halt,
    Push,
    Emit,
}
pub fn decode_basic(code: &[u8], ip: usize) -> Option<(BasicInstr, usize)> {
    let (ins, w) = match *code.get(ip)? {
        0 => (BasicInstr::Halt, 1),
        1 => (code.get(ip.checked_add(1)?).map(|_| BasicInstr::Push)?, 2),
        9 => (BasicInstr::Emit, 1),
        _ => return None,
    };
    Some((ins, ip.checked_add(w)?))
}
```

**شرح خطوةً بخطوة:**
1. تقرأ `decode_basic` رمز العملية عند `ip` للتعليمات الأساسية (`Halt` (`0`)، `Push` (`1`)، و`Emit` (`9`)) وتتحقّق من وجود بايت المعامل لـ `Push` قبل إعادة `(BasicInstr, next_ip)`.
2. أي رمز عملية غير معروف يُرفَض فورًا بإرجاع `None` بدل تمرير تعليمات غير مصادَق عليها.

أما تعليمات القفز الشرطي وغير الشرطي (`Jmp` و`Jnz`) فتستخرج عنوان الهدف المفحوص بـ `checked_add(1)` عبر `decode_jump`:

```rust,lib
pub enum JumpInstr {
    Jmp(u8),
    Jnz(u8),
}
pub fn decode_jump(code: &[u8], ip: usize) -> Option<(JumpInstr, usize)> {
    let target = *code.get(ip.checked_add(1)?)?;
    let ins = match *code.get(ip)? {
        6 => JumpInstr::Jmp(target),
        11 => JumpInstr::Jnz(target),
        _ => return None,
    };
    Some((ins, ip.checked_add(2)?))
}
```

**شرح خطوةً بخطوة:**
1. تفحص `decode_jump` وجود بايت هدف القفز `target` عند `ip + 1` قبل مطابقة `Jmp` (`6`) أو `Jnz` (`11`) وإرجاع المؤشّر التالي `ip + 2`.
2. مشاركة قواعد فكّ الترميز نفسها بين المدقّق والمنفّذ تمنع أي تباين في حدود التعليمات أو أهداف القفز (`Jmp`/`Jnz`).

قبل بناء المدقّق السكوني، نعرّف الدالة المساعدة `op_width` التي تحدّد عرض كل رمز عملية مسموح بالبايت (`1` أو `2`) وترفض أي رمز مجهول بإرجاع `None`:

```rust,lib
pub fn op_width(op: u8) -> Option<usize> {
    match op {
        0 | 9 => Some(1),
        1 | 6 | 11 => Some(2),
        _ => None,
    }
}
```

**شرح خطوةً بخطوة:**
1. تعيد `op_width` عرض كل تعليمة مسموحة بالبايت (`1` لـ `Halt`/`Emit` و`2` لـ `Push`/`Jmp`/`Jnz`).
2. ترفض أي رمز عملية مجهول بـ `None` قبل حساب أهداف القفز.

بعدها نمرّر `op_width` إلى `verify_program` لبناء برهان التحقق السكوني `VerifiedProgram<'a>` عبر خريطتَي البتّات `valid` و`targets` (`u128`) على المكدس لرفض أي قفز إلى منتصف تعليمة:

```rust,lib
pub struct VerifiedProgram<'a>(#[allow(dead_code)] &'a [u8]);
pub fn verify_program(code: &[u8], width: fn(u8) -> Option<usize>) -> Option<VerifiedProgram<'_>> {
    let mut valid = 0u128;
    let mut targets = 0u128;
    let mut ip = 0usize;
    while let Some(&op) = code.get(ip) {
        valid |= 1u128.checked_shl(u32::try_from(ip).ok()?)?;
        let w = width(op)?;
        if op == 6 || op == 11 {
            targets |= 1u128.checked_shl(u32::from(*code.get(ip.checked_add(1)?)?))?;
        }
        ip = ip.checked_add(w).filter(|&n| n <= code.len())?;
    }
    (code.len() <= 128 && (targets & !valid) == 0).then_some(VerifiedProgram(code))
}
```

**شرح خطوةً بخطوة:**
1. تمسح `verify_program` الشيفرة بأكملها وتعلّم حدود التعليمات في `valid` وأهداف القفز (`Jmp`/`Jnz`) في `targets` على المكدس بصفر تخصيص كومة وبقراءة مفحوصة عبر `code.get` و`checked_add`.
2. يتحقّق الشرط `(targets & !valid) == 0` من أن كل هدف قفز يطابق بداية تعليمة فعلية، فيُرفض `[6, 3, 1, 9, 0]` لأن الفهرس `3` يقع داخل معامل `Push` ويمنع تهريب `Emit` (`9`).

للاطلاع على التنفيذ الكامل لـ `VerifiedProgram<'a>` بخريطتَي `[u64; 4]`، راجع [`examples/level-09-crypto-pqc/src/binary_vm/vm.rs`](../examples/level-09-crypto-pqc/src/binary_vm/vm.rs) (`cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`).

### 2. حلقة `run_sandbox` المقيَّدة بنوع `&VerifiedProgram<'_>` والمحلّل الموحَّد

لاحظ التغيير المعماري الحاسم هنا: لا تقبل `run_sandbox` شريحة بايتات خام `&[u8]` أبدًا، بل تشترط **`prog: &VerifiedProgram<'_>`** حتى يضمن نظام الأنواع استحالة تشغيل شيفرة وسيطة لم تمرّ بالمدقّق السكوني. نعرّف أولًا مكدس الآلة الثابت `VmStack` على المكدس بصفر تخصيص كومة:

```rust,lib
pub struct VmStack {
    slots: [i64; 4],
    sp: usize,
}
impl VmStack {
    pub fn push(&mut self, v: i64) -> Result<(), &'static str> {
        *self.slots.get_mut(self.sp).ok_or("overflow")? = v;
        self.sp += 1;
        Ok(())
    }
    pub fn pop(&mut self) -> Result<i64, &'static str> {
        self.sp = self.sp.checked_sub(1).ok_or("underflow")?;
        self.slots.get(self.sp).copied().ok_or("underflow")
    }
}
```

**شرح خطوةً بخطوة:**
1. يقيّد `VmStack` سعة المكدس بمصفوفة ثابتة `[i64; 4]` على المكدس دون أي نمو كومة غير محدود.
2. يعيد `push` و`pop` الأخطاء المهيكلة `"overflow"` و`"underflow"` بدل أي `panic!`.

بعد تعريف `VmStack`، نكتب أولًا دالة خطوة التنفيذ `step_vm` التي تنفّذ تعليمات الدفع والقفز (`Push`، `Jmp`، و`Jnz`) فوق المكدس الثابت دون تخصيص كومة:

```rust
fn step_vm(op: u8, arg: u8, s: &mut [i64; 4],
    sp: &mut usize, pc: &mut usize) -> Result<(), &'static str> {
    if op == 1 {
        *s.get_mut(*sp).ok_or("overflow")? = i64::from(arg);
        Ok(*sp += 1)
    } else if op == 6 {
        Ok(*pc = usize::from(arg))
    } else if op == 11 {
        *sp = sp.checked_sub(1).ok_or("underflow")?;
        if s.get(*sp).copied().ok_or("underflow")? != 0 {
            *pc = usize::from(arg);
        }
        Ok(())
    } else {
        Err("bad-op")
    }
}
let mut s = [0; 4];
let [mut sp, mut pc] = [0, 0];
assert!(step_vm(1, 7, &mut s, &mut sp, &mut pc).is_ok());
assert_eq!(s[0], 7);
assert_eq!(sp, 1);
```

**شرح خطوةً بخطوة:**
1. تنفّذ `step_vm` تعليمات الدفع `Push` (`1`) والقفز المباشر `Jmp` (`6`) والقفز الشرطي `Jnz` (`11`).
2. تستخدم `get`/`get_mut` و`checked_sub` لإرجاع `"overflow"` أو `"underflow"` أو `"bad-op"` بصفر `panic!`.

ولتعليمتَي التوقّف `Halt` (`0`) والإخراج `Emit` (`9`)، تفحص `step_emit` صلاحية `caps & 1 != 0` وتقبل القيم السالبة دون إسقاطها صمتًا:

```rust
fn step_emit(op: u8, s: &mut [i64; 4], sp: &mut usize,
    emitted: &mut usize, caps: u32) -> Result<Option<i64>, &'static str> {
    *sp = sp.checked_sub(1).ok_or("underflow")?;
    let val = s.get(*sp).copied().ok_or("underflow")?;
    match op {
        0 => Ok(Some(val)),
        9 if caps & 1 != 0 => {
            *emitted += 1;
            Ok(None)
        }
        9 => Err("cap-denied"),
        _ => Err("bad-op"),
    }
}
assert_eq!(step_emit(9, &mut [-5, 0, 0, 0], &mut 1, &mut 0, 1), Ok(None));
```

**شرح خطوةً بخطوة:**
1. تفحص `step_emit` صلاحية `Emit` (`caps & 1 != 0`) وتقبل القيم السالبة (مثل `-5`) دون إسقاطها صمتًا.
2. تستخدم `get` و`checked_sub` لإرجاع `"underflow"` أو `"cap-denied"` أو `"bad-op"` بصفر `panic!`.

وفوق الإثبات المختوم `&VerifiedProgram<'_>` الناتج من `verify_program`، تقود `run_sandbox` حلقة التنفيذ بمكدس ثابت تحت سقف الوقود (`fuel`) (التنفيذ الكامل في [`examples/level-09-crypto-pqc/src/binary_vm/vm.rs`](../examples/level-09-crypto-pqc/src/binary_vm/vm.rs)):

```rust
struct VerifiedProgram<'a>(&'a [u8]);
fn verify_program(code: &[u8]) -> Option<VerifiedProgram<'_>> {
    (code.len() <= 128 && code.get(0) == Some(&0)).then_some(VerifiedProgram(code))
}
type Step = fn(&[u8], &mut [i64; 4], &mut (usize, usize), u32) -> Result<Option<i64>, &'static str>;
fn run_sandbox(p: &VerifiedProgram<'_>, fuel: u32, caps: u32, step: Step)
    -> Result<(i64, usize), &'static str> {
    let mut stk = [0i64; 4];
    let mut st = (0usize, 0usize);
    (0..fuel).find_map(|_| step(p.0, &mut stk, &mut st, caps).transpose())
        .transpose()?.map(|v| (v, st.1)).ok_or("out-of-fuel")
}
let Some(prog) = verify_program(&[0]) else { return };
let halt: Step = |code, _, _, _| Ok(code.first().map(|&b| i64::from(b)));
assert_eq!(run_sandbox(&prog, 4, 1, halt), Ok((0, 0)));
```

**شرح خطوةً بخطوة:**
1. لا تقبل `run_sandbox` سوى برهان `&VerifiedProgram<'_>` الناتج من `verify_program` وتخصّص مكدسًا ثابتًا `[0i64; 4]` لتنفيذ كل دورة عبر `step`؛ وفي الحزمة المرافقة تتحقّق `VerifiedProgram::verify` سكونيًا من طول البرنامج وفكّ الترميز وفتحات الذاكرة وأهداف القفز، بينما تُعيد `VerifiedProgram::execute` الخطأ `Err(VmError::MissingHalt)` وقت التشغيل إذا بلغ التنفيذ نهاية الشيفرة دون `OP_HALT`.
2. تخصم الحلقة وحدة وقود في كل خطوة وتعيد `"out-of-fuel"` عند نفاد `fuel`؛ وفي [`examples/level-09-crypto-pqc/src/binary_vm/vm.rs`](../examples/level-09-crypto-pqc/src/binary_vm/vm.rs) تتحقّق `VerifiedProgram::verify` قبل `execute` مباشرةً:

```rust
// [خارجي: يتطلب level-09-crypto-pqc]
use level_09_crypto_pqc::binary_vm::{CAP_EMIT, VerifiedProgram, VmError};
pub fn run_verified_demo() -> Result<(i64, usize), VmError> {
    let prog = VerifiedProgram::verify(&[1, 42, 1, 7, 9, 0])?;
    let (top, out) = prog.execute(50, CAP_EMIT)?;
    Ok((top, out.len()))
}
```

**شرح خطوةً بخطوة:**
1. تمرّ الشيفرة `[1, 42, 1, 7, 9, 0]` عبر المدقّق السكوني الحقيقي `VerifiedProgram::verify` قبل أي تنفيذ.
2. تشغّل `prog.execute(50, CAP_EMIT)` الآلة بسقف `50` وحدة وقود وصلاحية `CAP_EMIT` وتعيد `(42, 1)` بأمان.

### 3. ملخّص شرائح `ELF64 PT_LOAD` مع فحص `e_version == 1` والضمانات الخمس في `binary_vm/`

يقرأ المحلّل التالي ترويسة `ELF64` وجدول `Program Headers` بأسلوب صفري النسخ تحت `#![forbid(unsafe_code)]`.
يتحقّق أولًا من `e_version == 1` ومن عدم تداخل الجدول مع الترويسة (`phoff >= 64`) وحجم المدخل `56` بايتًا بحسابات مفحوصة `checked_mul` و `checked_add`:

```rust,lib
pub fn validate_elf64_header(raw: &[u8]) -> Option<(u64, u16, u16)> {
    let h = raw.get(..64)?;
    let u16_le = |o| h.get(o..)?.first_chunk().copied().map(u16::from_le_bytes);
    let u32_le = |o| h.get(o..)?.first_chunk().copied().map(u32::from_le_bytes);
    let u64_le = |o| h.get(o..)?.first_chunk().copied().map(u64::from_le_bytes);
    if h.get(..7)? != b"\x7fELF\x02\x01\x01" || u32_le(20)? != 1 || u16_le(52)? != 64 {
        return None;
    }
    Some((u64_le(32)?, u16_le(54)?, u16_le(56)?))
}
```

**شرح خطوةً بخطوة:**
1. تتحقّق `validate_elf64_header` من الختم السحري و`e_version == 1` و`e_ehsize == 64` عبر الإغلاقات المساعدة `u16_le` و`u32_le` و`u64_le` بـ `first_chunk().copied()` دون فهرسة مباشرة.
2. تعيد الثلاثية `(off, esz, num)` لتمريرها إلى `locate_phdr_table` لحساب شريحة الجدول:

```rust,lib
pub fn locate_phdr_table(raw: &[u8], off: u64, esz: u16, num: u16) -> Option<&[u8]> {
    if num == 0 {
        return Some(&[]);
    }
    if off < 64 || esz != 56 {
        return None;
    }
    let end = off.checked_add(u64::from(num).checked_mul(56)?)?;
    raw.get(usize::try_from(off).ok()?..usize::try_from(end).ok()?)
}
```

**شرح خطوةً بخطوة:**
1. تعيد `locate_phdr_table` شريحةً فارغةً `Some(&[])` عند `num == 0` لملفات `ET_REL` دون جدول ترويسات برنامج.
2. عند `num > 0`، ترفض الدالة تداخل `off < 64` أو `esz != 56` وتحسب نهاية الجدول عبر `checked_mul`/`checked_add` لتقتطع الشريحة بصفر نسخ.

بعد استخراج شريحة جدول `Program Headers`، نفحص لكل شريحة `PT_LOAD` سياسة `W^X` و `p_filesz <= p_memsz` وبقاء الشريحة ضمن حدود الملف دون أي `.unwrap()`:

```rust,lib
pub fn summarize_pt_load(table: &[u8], len: usize) -> Option<(usize, u64)> {
    let u32_le = |b: &[u8], o: usize| b.get(o..)?.first_chunk().copied().map(u32::from_le_bytes);
    let u64_le = |b: &[u8], o: usize| b.get(o..)?.first_chunk().copied().map(u64::from_le_bytes);
    let mut loads = 0usize;
    let mut total = 0u64;
    for e in table.chunks_exact(56).filter(|e| u32_le(e, 0) == Some(1)) {
        let fl = u32_le(e, 4)?;
        let off = u64_le(e, 8)?;
        let fsz = u64_le(e, 32)?;
        let msz = u64_le(e, 40)?;
        if (fl & 0x3) == 0x3 || fsz > msz || usize::try_from(off.checked_add(fsz)?).ok()? > len {
            return None;
        }
        loads += 1;
        total = total.checked_add(fsz)?;
    }
    Some((loads, total))
}
```

**شرح خطوةً بخطوة:**
1. تقرأ `u32_le` و`u64_le` الأعداد عبر `first_chunk()` وتعيدان `Option` بلا `.unwrap()`، وتمرّ `summarize_pt_load` على كل مدخل بطول `56` بايتًا عبر `chunks_exact(56)` متخطّيةً الشرائح غير `PT_LOAD`.
2. تفرض لكل شريحة `PT_LOAD` سياسة `W^X` (`(fl & 0x3) != 0x3`) وشرط `fsz <= msz`، وتتحقّق من بقاء نهاية الشريحة ضمن حدود الملف عبر `off.checked_add(fsz)` المحوَّل بـ `usize::try_from` ومقارنته مع `len`، ثم تراكم الحجم الإجمالي `total` بجمع مفحوص عبر `checked_add`.

يضيف المحلّل الإنتاجي في [`examples/level-09-crypto-pqc/src/binary_vm.rs`](../examples/level-09-crypto-pqc/src/binary_vm.rs) ووحداته في [`examples/level-09-crypto-pqc/src/binary_vm/`](../examples/level-09-crypto-pqc/src/binary_vm/) خمس ضمانات عميقة:
1. **الترقيم الموسَّع عبر `shdr[0]` (`SHN_XINDEX` و `PN_XNUM`):** عند `e_shnum == 0` مع `e_shoff != 0` يُقرأ العدد من `shdr[0].sh_size`، وعند `SHN_XINDEX` (`0xFFFF`) من `shdr[0].sh_link`، وعند `PN_XNUM` (`0xFFFF`) من `shdr[0].sh_info` مع اشتراط `e_shoff >= 64` و `e_shentsize >= 64`.
2. **تطابق محاذاة `PT_LOAD` على صفحة `4 KiB`:** التحقق دائمًا من `p_offset % 0x1000 == p_vaddr % 0x1000` ومن أن `p_align > 1` قوة للعدد `2`.
3. **منع فيضان العناوين الافتراضية:** التحقق عبر `p_vaddr.checked_add(p_memsz)`.
4. **عزل صفحات `4 KiB` ومنع تداخل الترويسة:** تقريب كل شريحة `PT_LOAD` غير فارغة إلى حدود `4 KiB` لرفض أي تداخل صفحي يكسر `W^X`.
5. **إعادة استخدام المخزن بأمان (`ClearOnDropVec`) وترتيب البايتات الصريح (`Endianness`):** يفرّغ حارس **إدارة الموارد عبر الاقتران بالعمر (`RAII` — Resource Acquisition Is Initialization)** في `bounds.rs` المخزن عند أي خطأ ما لم يُستدعَ `commit()`، ويمثّل `Elf64Header::endianness` ترتيب البايتات بتعداد **`Endianness::{Little, Big}`** بدل `bool` خام عبر جميع دوال القراءة (`read_u16_endian`/`read_u32_endian`/`read_u64_endian`).

---

- حصّن محلّل **`ELF64`** بـ `#![forbid(unsafe_code)]` و `usize::try_from` و `checked_mul`/`checked_add` و `slice.get()` بلا أي تحويل مؤشرات خام، واعتمد على **`Program Headers` (`PT_LOAD`)** كرؤية التحميل الحقيقية مع فرض `W^X` وعزل صفحات `4 KiB`.
- حصّن كل **آلة شيفرة وسيطة (`VM`)** بـ 6 سدود: **سقف وقود (`fuel`)**، **مكدس وذاكرة محدودة**، **صلاحيات استدعاء المضيف (`Hostcall`) صريحة**، **تصنيف أخطاء مهيكل مع حسابات `checked_*` بلا `panic!`**، **شرط انعدام الانهيارات (`0 panics`)**، و**التحقق السكوني لأهداف القفز (`VerifiedProgram<'a>`)**.
- اربط محلّل `ELF64` وآلة الشيفرة الوسيطة دائمًا باختبارات **`cargo-fuzz`** والاختبار التفاضلي (`oracles_elf64.rs`) لضمان انعدام الانهيارات قبل الإنتاج.

**المصادر:** [مواصفات ELF64 (TIS)](https://refspecs.linuxfoundation.org/elf/elf.pdf)، [High Assurance Rust](https://highassurance.rs/)، حزمتا [`object`](https://docs.rs/object/) و [`goblin`](https://docs.rs/goblin/) | **السابق:** [9.4 الاختبار العشوائي (`cargo-fuzz`) وتحصين سلسلة التوريد](04-fuzzing-and-supply-chain-hardening.md) | **التالي:** [10.1 البرمجة بدون مكتبة قياسية (`#![no_std]` و `alloc`)](../level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md) | **الدليل:** [دليل المستوى](./README.md)
