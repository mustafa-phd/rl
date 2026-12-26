# 9.5 محلّلات الصيغ الثنائية المحصَّنة (`ELF64`) وآلات البايت كود الآمنة (`Bytecode VMs`)

تحليل ملفات تنفيذية غير موثوقة بـ **صيغة الملفات التنفيذية والربط 64-بت في Linux/Unix (`ELF64` — Executable and Linkable Format 64-bit)** أو تنفيذ بايت كود خارجي هما من أخطر أسطح الهجوم في أنظمة التشغيل والخدمات السحابية؛ في Rust نحصّن المحلّلات تحت **`#![forbid(unsafe_code)]`** بالتحليل **الصفري النسخ (`&'a [u8]`)** مع `usize::try_from` و `checked_mul`/`checked_add` و `slice.get()`.

ونحصّن **آلة البايت كود (`Bytecode VM`)** بستة سدود حتمية: **سقف وقود (`fuel`)**، **مكدس وذاكرة خطية ومخزن مخرجات محدود السقف**، **استدعاءات مضيف قائمة على الصلاحيات (`Capability-Based Hostcalls`)**، **تصنيف أخطاء مهيكل بلا `panic!` مع حسابات `checked_*`**، **شرط انعدام الانهيارات (`0 Panics`)**، و**التحقق السكوني لأهداف القفز المحفوظ في نوع صفري النسخ (`VerifiedProgram<'a>`)**.

**خريطة الدرس:** تحليل ترويسة `ELF64` في 14 سطرًا ← تشريح `ELF64` ورؤية المحمّل مقابل الرابط ← اقتطاع جدول ترويسات البرنامج بحساب مفحوص ← معمارية آلة البايت كود والسدود الستة ← التحقق السكوني لأهداف القفز وفخ `i64::MIN / -1` ← خطوة القسمة المقيَّدة بالوقود ← ملحق التحصين الإنتاجي الاختياري.

## نظرة أولى عملية: تحليل ترويسة `ELF64` في 14 سطرًا

**المشكلة:** كيف تقرأ معمارية ملف تنفيذي خام (`&[u8]`) دون `unsafe` ودون أن ينهار المحلّل بـ `panic!` على الملفات المبتورة أو الفاسدة؟

**التشبيه:** ترويسة `ELF64` (`64` بايتًا) تشبه **بطاقة هوية مطبوعة بخانات ثابتة**: تتحقّق أولًا من اكتمال البطاقة (`raw.get(..64)?`) ثم من الختم السحري (`\x7fELF`) والفئة (`64-bit`) وترتيب البايتات (`Little-Endian`) والإصدار (`EI_VERSION` و `e_version == 1`) قبل قراءة خانة المعمارية (`e_machine`)؛ ويتوقف التشبيه عند جداول المقاطع المتغيّرة التي تحتاج حسابات `checked_mul`/`checked_add`.

```rust
#![forbid(unsafe_code)]
fn parse_elf64_arch(raw: &[u8]) -> Option<u16> {
    let hdr = raw.get(..64)?;
    if &hdr[0..7] != b"\x7fELF\x02\x01\x01" || hdr[20..24] != 1u32.to_le_bytes() {
        return None;
    }
    Some(u16::from_le_bytes([hdr[18], hdr[19]]))
}
let mut elf = [0u8; 64];
elf[0..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
elf[20..24].copy_from_slice(&1u32.to_le_bytes());
elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
println!("arch=0x{:X}, short={:?}", parse_elf64_arch(&elf).unwrap(), parse_elf64_arch(&elf[..16]));
// arch=0x3E, short=None
```

**شرح خطوةً بخطوة:**
1. تضمن `raw.get(..64)?` توفر `64` بايتًا كاملةً قبل أي فهرسة، فتعيد `None` بأمان على `&elf[..16]` دون أن تُسقِط البرنامج.
2. يتحقّق الشرط من الختم `\x7fELF`، والفئة `EI_CLASS=2` (`64-bit`)، والترتيب `EI_DATA=1` (`Little-Endian`)، والإصدار `EI_VERSION=1`، وكذلك حقل نسخة الترويسة `e_version == 1` عند الإزاحة `20..24`.
3. نقرأ حقل المعمارية `e_machine` من الإزاحة `18..20` (`0x3E` لـ `x86_64`) بصفر نسخ وبدون `unsafe`.

---

## 1. تشريح ملف `ELF64` ورؤية المحمّل (`Program Headers`) مقابل الرابط (`Section Headers`)

**المشكلة:** يقع كثير من محلّلي `ELF64` في فخّ الوثوق بـ **جدول ترويسات المقاطع (`Section Headers`)** رغم أن نواة Linux (استدعاء النظام **`execve`** والمحمّل `ld.so`) لا تقرأه إطلاقًا، مما يسمح للمهاجم بتزييفه أو حذفه (`e_shoff = 0`) وإخفاء الشيفرة الخبيثة داخل **`Program Headers` (`PT_LOAD`)**.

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
| `20..24` | `e_version` | `u32` | نسخة ELF — تحقق إلزامي **`e_version == 1`** |
| `32..40` | `e_phoff` | `u64` | إزاحة **جدول ترويسات البرنامج (`Program Headers`)** |
| `52..58` | `e_ehsize`/`e_phentsize`/`e_phnum` | `u16`×3 | حجم الترويسة (`64`)، حجم المدخل (`56`)، وعدد شرائح التحميل |

- **ثوابت كل شريحة `Elf64_Phdr` (`56` بايت):** تحدّد **`PT_LOAD`** (`1`) الشرائح المحمَّلة، و **`PT_GNU_STACK`** مكدسًا غير قابل للتنفيذ (**`NX` — No-Execute**)، و **`PT_GNU_RELRO`** قفل **جدول الإزاحات العام (`GOT` — Global Offset Table)** للقراءة فقط؛ ونفرض سياسة **`W^X` (`Write XOR Execute`)** برفض أي شريحة تجمع الكتابة والتنفيذ (`PF_W | PF_X`)، مع اشتراط `p_filesz <= p_memsz`.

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

**المشكلة:** حساب نهاية **جدول ترويسات البرنامج (`Program Headers`)** بـ `off as usize + (desc_size * count) as usize` يسبّب اقتطاع أعداد (`Integer Truncation`) على الأنظمة 32-bit أو التفافًا صامتًا في وضع `--release` يسمح بقراءة خارج الحدود أو تداخل مع الترويسة.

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

## 3. معمارية آلة البايت كود المحصَّنة والسدود الستة

**المشكلة:** تشغيل بايت كود خارجي غير موثوق يعرّض الخادم لحلقات لا نهائية، وفيضان المكدس، والقفز إلى منتصف تعليمة متعددة البايتات، واستغلال صلاحيات النظام، وانهيار `i64::MIN / -1`.

**التشبيه:** **آلة البايت كود (`Bytecode VM`)** المحصَّنة تشبه **بيئة معزولة (`Sandbox`) محكومة برصيد وقود محدود وتصريح خروج صريح**: فكل خطوة تستهلك وحدة وقود (`fuel.checked_sub(1)`)، والمكدس والذاكرة مقيدان بسقف ثابت على المكدس، ولا يمكن للبرنامج طباعة أو إرسال أي قيمة إلا بتصريح صريح (`CAP_EMIT`).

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
let (mut out, mut len) = ([0i64; 2], 0usize);
assert_eq!(host_emit(0, &mut out, &mut len, 7), Err("missing CAP_EMIT"));
assert_eq!(host_emit(CAP_EMIT, &mut out, &mut len, 42), Ok(()));
println!("emitted={} len={len}", out[0]);
// emitted=42 len=1
```

**شرح خطوةً بخطوة:**
1. يتحقّق `host_emit` أولًا من وجود بتّ الصلاحية `CAP_EMIT` داخل قناع `caps`، فيرفض أي استدعاء غير مصرّح به فورًا.
2. يكتب القيمة داخل مصفوفة ثابتة على المكدس (`[i64; 2]`) عبر `get_mut(*len)` بلا تخصيص كومة وبلا `panic!` عند امتلاء المخزن.
3. نضمن بذلك سدَّي الصلاحيات والمخرجات محدودة السقف معًا قبل الانتقال لخطوة التنفيذ الحسابية التالية.

---

## مثال عملي: خطوة القسمة المقيَّدة بالوقود وفصل `DivisionByZero` عن `IntOverflow`

**المشكلة:** كيف تكتب خطوة قسمة حسابية في آلة بايت كود تضمن عدم حدوث `panic!` سواء نفد الوقود أو كان المقسوم عليه صفرًا أو قُسِم `i64::MIN` على `-1`؟

**التشبيه:** خطوة القسمة الحسابية تعمل كـ **معاملة بنكية محكومة بثلاثة فحوصات متسلسلة**: خصم وحدة الوقود أولًا (`fuel.checked_sub(1)`)، ثم فحص المقسوم عليه `b == 0`، وأخيرًا استخدام `checked_div` لالتقاط فيضان `i64::MIN / -1`؛ ويتوقف التشبيه عند حلقة التنفيذ الكاملة وسحب المعاملات من المكدس والقفز الشرطي (`OP_JNZ`)، التي يعرضها الملحق الاختياري في `run_sandbox`.

```rust
#![forbid(unsafe_code)]
#[derive(Debug, PartialEq, Eq)]
enum ArithErr { OutOfFuel, DivisionByZero, IntOverflow }
fn checked_vm_div(fuel: &mut u32, a: i64, b: i64) -> Result<i64, ArithErr> {
    *fuel = fuel.checked_sub(1).ok_or(ArithErr::OutOfFuel)?;
    if b == 0 {
        return Err(ArithErr::DivisionByZero);
    }
    a.checked_div(b).ok_or(ArithErr::IntOverflow)
}
let mut fuel = 2;
assert_eq!(checked_vm_div(&mut fuel, 42, 0), Err(ArithErr::DivisionByZero));
assert_eq!(checked_vm_div(&mut fuel, i64::MIN, -1), Err(ArithErr::IntOverflow));
assert_eq!(checked_vm_div(&mut fuel, 10, 2), Err(ArithErr::OutOfFuel));
```

**شرح خطوةً بخطوة:**
1. يخصم `fuel.checked_sub(1)` وحدة وقود قبل أي عملية ويعيد `OutOfFuel` عند النفاد.
2. يفصل فحص `b == 0` حالة القسمة على صفر (`DivisionByZero`) عن حالة فيضان `i64::MIN / -1` التي يعيد فيها `checked_div` القيمة `None` (`IntOverflow`).
3. راجع التنفيذ الإنتاجي الكامل لـ `VerifiedProgram<'a>` و `run_vm` في [`vm.rs`](../examples/level-09-crypto-pqc/src/binary_vm/vm.rs)، والنموذج المبسّط `run_sandbox` في الملحق الاختياري أدناه.

- **تطبيق عملي قابل للتشغيل:** استعرض محلّل `ELF64` وآلة البايت كود في [`bounds.rs`](../examples/level-09-crypto-pqc/src/binary_vm/bounds.rs) و [`elf64.rs`](../examples/level-09-crypto-pqc/src/binary_vm/elf64.rs) و [`vm.rs`](../examples/level-09-crypto-pqc/src/binary_vm/vm.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`.
- **أهداف الاختبار العشوائي (`level-09-fuzz`):** راجع [`fuzz_elf64.rs`](../examples/level-09-fuzz/src/binary_vm/fuzz_elf64.rs) و [`fuzz_vm.rs`](../examples/level-09-fuzz/src/binary_vm/fuzz_vm.rs) و [`oracles_elf64.rs`](../examples/level-09-fuzz/src/binary_vm/oracles_elf64.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-fuzz`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `parse_elf64_magic_and_class` و `Vm::exec_bounded` بصفر تبعيات في [`ex-09-constant-time/src/binary_vm.rs`](../exercises/ex-09-constant-time/src/binary_vm.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

---

## مقارنة طبقات تحليل `ELF64` ودفاعات آلة البايت كود

| المكوّن | نقطة الهجوم الأخطر | التحصين الإجباري في Rust |
| --- | --- | --- |
| **`ELF64` — `Program Headers`** | تداخل شرائح `PT_LOAD`، انتهاك `W^X`، أو فيضان `p_offset + p_filesz` | اعتمد `Program Headers` أولًا + `W^X` و `p_filesz <= p_memsz` + عزل `4 KiB` + `checked_*` |
| **`ELF64` — `Section Headers`** | جداول مزيَّفة أو مجرَّدة (`e_shoff == 0`) أو ترقيم موسَّع مشوَّه في `shdr[0]` | لا تثق بها كبديل عن `PT_LOAD` + تحقق موحَّد من `shdr[0]` + منع التداخل مع `[0..64)` |
| **آلة البايت كود (`VM`)** | حلقات لا نهائية، فيضان مكدس/أعداد، تجاوز ذاكرة، استغلال استدعاءات المضيف | `fuel` + `MAX_STACK`/`MAX_MEM` + صلاحيات Hostcall + `checked_*` + `VerifiedProgram<'a>` |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نرفض `unsafe` وتحويل المؤشرات (`*(ptr as *const ElfHeader)`)؟** لأن الملف الخارجي قد يكون غير محاذٍ أو يحتوي بتّات غير صالحة — وهذا **سلوك غير معرّف (`UB` — Undefined Behavior)** فوري؛ بينما القراءة بـ `from_le_bytes` آمنة 100% ويختصرها محرّك التحسين `LLVM` لتعليمة حمل واحدة.
- **متى تتوقف آلة البايت كود عن كفايتها كعزل أمني؟** تحمي من أخطاء الذاكرة والـ `DoS` المنطقي لكنها لا تمنع قنوات العتاد الجانبية (مثل `Spectre` مع `JIT`)؛ للملفات عالية الخطورة أضف عزل نظام تشغيل (`seccomp-bpf`/حاويات).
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

</details>

---

## ملحق التحصين الإنتاجي: `VerifiedProgram<'a>`، `run_sandbox`، وفحوصات `ELF64` المتقدّمة (اختياري ويمكن تخطيه في القراءة الأولى)

> **ملاحظة:** هذا الملحق **اختياري ويمكن تخطيه في القراءة الأولى**؛ يجمع التنفيذ الكامل لمدقّق أهداف القفز `VerifiedProgram<'a>`، وحلقة `run_sandbox` ذات التعليمات الأربع (`Halt`/`Push`/`Emit`/`Jnz`)، وملخّص `ELF64 PT_LOAD` مع فحص `e_version == 1`، والضمانات الخمس العميقة في `binary_vm/`.

### 1. برهان التحقق السكوني صفري النسخ (`VerifiedProgram<'a>`) ومحلّل التعليمات الموحَّد

يتحقّق هذا المدقّق من كل تعليمة في البايت كود قبل بدء التنفيذ باستخدام خريطتي بتّات ثابتتين على المكدس (`[u64; 4]`) بصفر تخصيص كومة، ويعتمد على **دالة فكّ ترميز واحدة مشتركة (`decode`)** يستخدمها كل من المدقّق والمنفّذ حتى يستحيل حدوث تباين بين ما يُتحقّق منه وما يُنفَّذ فعلًا:

نبدأ بدالة فكّ الترميز الموحَّدة `decode` التي تفسّر رمز العملية ومعامله وعرضه بالبايتات في مكان واحد:

```rust
#![forbid(unsafe_code)]
const OP_HALT: u8 = 0;
const OP_PUSH_U8: u8 = 1;
const OP_JMP: u8 = 6;
const OP_HOST_EMIT: u8 = 9;
#[derive(Debug, PartialEq, Eq)]
enum VmError { BadOpcode }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Instr { Halt, Push, Jmp(u8), Emit }

fn decode(code: &[u8], ip: usize) -> Result<(Instr, usize), VmError> {
    let op = *code.get(ip).ok_or(VmError::BadOpcode)?;
    let arg = || ip.checked_add(1).and_then(|i| code.get(i).copied()).ok_or(VmError::BadOpcode);
    let (instr, width) = match op {
        OP_HALT => (Instr::Halt, 1),
        OP_PUSH_U8 => (arg().map(|_| Instr::Push)?, 2),
        OP_JMP => (Instr::Jmp(arg()?), 2),
        OP_HOST_EMIT => (Instr::Emit, 1),
        _ => return Err(VmError::BadOpcode),
    };
    Ok((instr, ip.checked_add(width).ok_or(VmError::BadOpcode)?))
}
assert_eq!(decode(&[OP_JMP, 4, OP_HALT], 0), Ok((Instr::Jmp(4), 2)));
```

**شرح خطوةً بخطوة:**
1. تقرأ `decode` رمز العملية عند `ip` وتستخدم دالة `arg` المفحوصة لاستخراج المعامل دون أي فهرسة قد تسبّب `panic!`.
2. تحدّد الدالة عرض كل تعليمة (`1` أو `2` بايت) وتحسب المؤشّر التالي `ip.checked_add(width)` بأمان.
3. مشاركة دالة `decode` نفسها بين المدقّق والمنفّذ تمنع أي تباين في حدود التعليمات بين مرحلتي التحقق والتشغيل.

ثم نبني فوقها برهان التحقق السكوني `VerifiedProgram<'a>` بخريطتَي بتّات `[u64; 4]` على المكدس لرفض أي قفز إلى منتصف تعليمة:

```rust
#![forbid(unsafe_code)]
const MAX_CODE_LEN: usize = 4096;
#[derive(Debug, PartialEq, Eq)]
enum VerifyError { CodeTooLarge, BadOpcode, InvalidJumpTarget }

struct VerifiedProgram<'a>(&'a [u8]);

impl<'a> VerifiedProgram<'a> {
    fn verify(code: &'a [u8]) -> Result<Self, VerifyError> {
        if code.len() > MAX_CODE_LEN {
            return Err(VerifyError::CodeTooLarge);
        }
        let (mut valid, mut targets, mut ip) = ([0u64; 4], [0u64; 4], 0usize);
        while ip < code.len() {
            if ip < 256 {
                valid[ip >> 6] |= 1u64 << (ip & 63);
            }
            let op = code[ip];
            let width = match op {
                0 | 9 => 1,
                1 | 6 => 2,
                _ => return Err(VerifyError::BadOpcode),
            };
            if op == 6 {
                let target = *code.get(ip + 1).ok_or(VerifyError::BadOpcode)?;
                targets[usize::from(target) >> 6] |= 1u64 << (target & 63);
            }
            ip = ip.checked_add(width).filter(|&n| n <= code.len()).ok_or(VerifyError::BadOpcode)?;
        }
        let all_valid = (0..4).all(|w| (targets[w] & !valid[w]) == 0);
        all_valid.then_some(Self(code)).ok_or(VerifyError::InvalidJumpTarget)
    }
}
assert_eq!(VerifiedProgram::verify(&[6, 3, 1, 9, 0]).err(), Some(VerifyError::InvalidJumpTarget));
assert_eq!(VerifiedProgram::verify(&[1, 42, 0]).unwrap().0.len(), 3);
```

**شرح خطوةً بخطوة:**
1. تمسح `VerifiedProgram::verify` الشيفرة بأكملها وتعلّم حدود التعليمات في `valid` وأهداف القفز في `targets` داخل خريطتَي `[u64; 4]` على المكدس بصفر تخصيص كومة.
2. يتحقّق الشرط `(targets[w] & !valid[w]) == 0` من أن كل هدف قفز يطابق بداية تعليمة فعلية.
3. يرفض الاختبار الأول `[6, 3, 1, 9, 0]` بـ `VerifyError::InvalidJumpTarget` لأن الفهرس `3` يقع داخل معامل `OP_PUSH_U8`، فيمنع تهريب `OP_HOST_EMIT` (`9`).

### 2. حلقة `run_sandbox` المقيَّدة بنوع `&VerifiedProgram<'_>` والمحلّل الموحَّد

لاحظ التغيير المعماري الحاسم هنا: لا تقبل `run_sandbox` شريحة بايتات خام `&[u8]` أبدًا، بل تشترط **`prog: &VerifiedProgram<'_>`** حتى يضمن نظام الأنواع استحالة تشغيل بايت كود لم يمرّ بالمدقّق السكوني. نعرّف أولًا أنواع الأخطاء الواضحة ودالة التحقق السكوني للقفز الشرطي `Jnz`:

```rust
#![forbid(unsafe_code)]
#[derive(Debug, PartialEq, Eq)]
enum VerifyErr { CodeTooLarge, BadOpcode, BadJump }
enum Instr { Halt, Push(u8), Emit, Jnz(u8) }

fn decode_instr(code: &[u8], ip: usize) -> Result<(Instr, usize), VerifyErr> {
    let arg = || ip.checked_add(1).and_then(|i| code.get(i).copied()).ok_or(VerifyErr::BadOpcode);
    match *code.get(ip).ok_or(VerifyErr::BadOpcode)? {
        0 => Ok((Instr::Halt, ip + 1)),
        1 => Ok((Instr::Push(arg()?), ip + 2)),
        9 => Ok((Instr::Emit, ip + 1)),
        11 => Ok((Instr::Jnz(arg()?), ip + 2)),
        _ => Err(VerifyErr::BadOpcode),
    }
}
struct VerifiedProgram<'a>(&'a [u8]);
fn verify_program(code: &[u8]) -> Result<VerifiedProgram<'_>, VerifyErr> {
    if code.len() > 128 {
        return Err(VerifyErr::CodeTooLarge);
    }
    let (mut valid, mut targets, mut ip) = (0u128, 0u128, 0usize);
    while ip < code.len() {
        valid |= 1u128 << ip;
        let (instr, next) = decode_instr(code, ip)?;
        match instr {
            Instr::Jnz(target) => {
                targets |= 1u128.checked_shl(u32::from(target)).ok_or(VerifyErr::BadJump)?;
            }
            Instr::Push(v) => { let _ = v; }
            Instr::Halt | Instr::Emit => {}
        }
        ip = next;
    }
    ((targets & !valid) == 0).then_some(VerifiedProgram(code)).ok_or(VerifyErr::BadJump)
}
assert_eq!(verify_program(&[0u8; 129]).err(), Some(VerifyErr::CodeTooLarge));
assert_eq!(verify_program(&[1, 1, 11, 5, 1, 9, 0]).err(), Some(VerifyErr::BadJump));
assert_eq!(verify_program(&[1, 42, 0]).unwrap().0.len(), 3);
```

**شرح خطوةً بخطوة:**
1. ترفض `verify_program` صراحةً أي برنامج يتجاوز `128` بايتًا بخطأ `VerifyErr::CodeTooLarge` بدل إيقاف الحلقة صمتًا وترك بايتات خلفية غير مدقَّقة.
2. تستخدم `verify_program` المفكّك الموحَّد `decode_instr` لتسجيل حدود التعليمات وأهداف `Instr::Jnz` في خريطتَي بتّات `u128`.
3. يُثبت التأكيد الثاني رفض محاولة القفز (`Jnz 5`) إلى بايت `9` (`Emit`) المخفي داخل معامل `Push` عند الفهرس `4` بخطأ `VerifyErr::BadJump`.

وبعد الحصول على الإثبات المختوم عبر `verify_program` (لا عبر بناء `VerifiedProgram` مباشرةً)، تنفّذ حلقة `run_sandbox` الشيفرة عبر المفكّك الموحَّد `decode_instr` ومكدس ثابت السعة على المكدس `VmStack` تحت سقف الوقود وصلاحيات الاستدعاء:

```rust
#[derive(Debug, PartialEq, Eq)] enum VmError { CodeTooLarge, BadOpcode, BadJump, OutOfFuel,
    StackOverflow, StackUnderflow, MissingCap, MissingHalt }
enum Instr { Halt, Push(u8), Emit, Jnz(u8) }
use {Instr::*, VmError::*};
struct VmStack { slots: [i64; 4], len: usize }
impl VmStack {
    fn push(&mut self, v: i64) -> Result<(), VmError> {
        *self.slots.get_mut(self.len).ok_or(StackOverflow)? = v;
        Ok(self.len += 1)
    }
    fn pop(&mut self) -> Result<i64, VmError> {
        self.len = self.len.checked_sub(1).ok_or(StackUnderflow)?;
        Ok(self.slots[self.len])
    }
}
fn decode_instr(c: &[u8], ip: usize) -> Result<(Instr, usize), VmError> {
    match (c.get(ip), c.get(ip + 1)) {
        (Some(0), _) => Ok((Halt, ip + 1)), (Some(1), Some(&v)) => Ok((Push(v), ip + 2)),
        (Some(9), _) => Ok((Emit, ip + 1)), (Some(11), Some(&t)) => Ok((Jnz(t), ip + 2)),
        _ => Err(BadOpcode),
    }
}
struct VerifiedProgram<'a>(&'a [u8]);
fn verify_program(code: &[u8]) -> Result<VerifiedProgram<'_>, VmError> {
    let (mut v, mut t, mut ip) = (code.len() <= 128).then_some((0u128, 0, 0)).ok_or(CodeTooLarge)?;
    while ip < code.len() {
        let (instr, next) = decode_instr(code, ip)?;
        (v, ip) = (v | (1u128 << ip), next);
        if let Jnz(dst) = instr { t |= 1u128.checked_shl(dst.into()).ok_or(BadJump)?; }
    }
    ((t & !v) == 0).then_some(VerifiedProgram(code)).ok_or(BadJump)
}
fn run_sandbox(p: &VerifiedProgram<'_>, mut fuel: u32, caps: u32) -> Result<(i64, usize), VmError> {
    let (mut s, mut out, mut ip) = (VmStack { slots: [0; 4], len: 0 }, 0usize, 0usize);
    while let Ok((instr, next)) = decode_instr(p.0, ip) {
        (fuel, ip) = (fuel.checked_sub(1).ok_or(OutOfFuel)?, next);
        match instr {
            Halt => return Ok((s.pop()?, out)), Push(val) => s.push(i64::from(val))?,
            Emit if caps & 1 == 0 => return Err(MissingCap), Emit => out += s.pop().map(|_| 1)?,
            Jnz(dst) => if s.pop()? != 0 { ip = usize::from(dst) },
        }
    }
    Err(MissingHalt)
}
assert_eq!(run_sandbox(&verify_program(&[1, 42, 1, 7, 9, 0]).unwrap(), 50, 1), Ok((42, 1)));
```

**شرح خطوةً بخطوة:**
1. نمرّر البايت كود أولًا إلى `verify_program` لبناء `VerifiedProgram<'_>` بعد رفض أي طول يتجاوز `128` بايتًا أو قفز غير صالح، فلا يُبنى `VerifiedProgram` مباشرةً أبدًا.
2. تستخدم `run_sandbox` المفكّك الموحَّد `decode_instr` نفسه الذي استخدمه المدقّق ومكدس `VmStack` ثابت السعة على المكدس (`[i64; 4]`) بصفر تخصيصات كومة، مع خصم الوقود وفحص صلاحية `Emit`.
3. تعيد الدالة `VmError::MissingHalt` إذا انتهى البايت كود دون `Halt`، وتنجح على البرنامج `[1, 42, 1, 7, 9, 0]` بإعادة `Ok((42, 1))`.

### 3. ملخّص شرائح `ELF64 PT_LOAD` مع فحص `e_version == 1` والضمانات الخمس في `binary_vm/`

يقرأ المحلّل التالي ترويسة `ELF64` وجدول `Program Headers` بأسلوب صفري النسخ تحت `#![forbid(unsafe_code)]`.
يتحقّق أولًا من `e_version == 1` ومن عدم تداخل الجدول مع الترويسة (`phoff >= 64`) وحجم المدخل `56` بايتًا بحسابات مفحوصة `checked_mul` و `checked_add`:

```rust
#![forbid(unsafe_code)]
fn read_le<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    bytes.get(offset..offset.checked_add(N)?)?.try_into().ok()
}

fn locate_program_header_table(raw: &[u8]) -> Option<&[u8]> {
    let hdr = raw.get(..64)?;
    let valid_hdr = &hdr[0..7] == b"\x7fELF\x02\x01\x01"
        && u32::from_le_bytes(read_le(hdr, 20)?) == 1
        && u16::from_le_bytes(read_le(hdr, 52)?) == 64;
    if !valid_hdr {
        return None;
    }
    let phoff = u64::from_le_bytes(read_le(hdr, 32)?);
    let entsz = u16::from_le_bytes(read_le(hdr, 54)?);
    let phnum = u16::from_le_bytes(read_le(hdr, 56)?);
    if phnum == 0 {
        return Some(&[]);
    }
    (phoff >= 64 && entsz == 56).then_some(())?;
    let end = phoff.checked_add(u64::from(phnum).checked_mul(u64::from(entsz))?)?;
    raw.get(usize::try_from(phoff).ok()?..usize::try_from(end).ok()?)
}
let mut elf = vec![0u8; 128];
elf[0..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
elf[20..24].copy_from_slice(&1u32.to_le_bytes());
elf[32..40].copy_from_slice(&64u64.to_le_bytes());
elf[52..58].copy_from_slice(&[64, 0, 56, 0, 1, 0]);
assert_eq!(locate_program_header_table(&elf).map(<[u8]>::len), Some(56));
```

**شرح خطوةً بخطوة:**
1. تتحقّق `locate_program_header_table` من ترويسة `ELF64` (`64` بايتًا) بما فيها الختم السحري و `e_version == 1` و `e_ehsize == 64` قبل قراءة جدول `Program Headers`.
2. ترفض أي تداخل مع الترويسة (`phoff < 64`) أو حجم مدخل غير قياسي (`entsz != 56`).
3. تقتطع شريحة الجدول بصفر نسخ بعد التحقق من الحدود عبر `checked_mul`/`checked_add` و `usize::try_from`.

بعد استخراج شريحة جدول `Program Headers`، نفحص لكل شريحة `PT_LOAD` سياسة `W^X` و `p_filesz <= p_memsz` وبقاء الشريحة ضمن حدود الملف:

```rust
#![forbid(unsafe_code)]
fn read_le<const N: usize>(bytes: &[u8], offset: usize) -> Option<[u8; N]> {
    bytes.get(offset..offset.checked_add(N)?)?.try_into().ok()
}

fn summarize_pt_load_segments(table: &[u8], file_len: usize) -> Option<(usize, u64)> {
    let (mut loads, mut total_filesz) = (0usize, 0u64);
    for entry in table.chunks_exact(56) {
        if u32::from_le_bytes(read_le(entry, 0)?) != 1 { continue; } // PT_LOAD فقط
        let flags = u32::from_le_bytes(read_le(entry, 4)?);
        let offset = u64::from_le_bytes(read_le(entry, 8)?);
        let filesz = u64::from_le_bytes(read_le(entry, 32)?);
        let memsz = u64::from_le_bytes(read_le(entry, 40)?);
        let seg_end = usize::try_from(offset.checked_add(filesz)?).ok()?;
        ((flags & 0x3) != 0x3 && filesz <= memsz && seg_end <= file_len).then_some(())?;
        loads += 1;
        total_filesz = total_filesz.checked_add(filesz)?;
    }
    Some((loads, total_filesz))
}
let mut entry = [0u8; 56];
entry[0..8].copy_from_slice(&[1, 0, 0, 0, 5, 0, 0, 0]); // PT_LOAD, PF_R | PF_X
entry[8..16].copy_from_slice(&128u64.to_le_bytes());
entry[32..48].copy_from_slice(&[64, 0, 0, 0, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0, 0, 0]);
assert_eq!(summarize_pt_load_segments(&entry, 256), Some((1, 64)));
```

**شرح خطوةً بخطوة:**
1. تمرّ `summarize_pt_load_segments` على كل مدخل بطول `56` بايتًا عبر `chunks_exact(56)` وتتجاوز الشرائح التي لا تحمل النوع `PT_LOAD` (`1`).
2. تفرض لكل شريحة `PT_LOAD` سياسة `W^X` (`(flags & 0x3) != 0x3`) و `filesz <= memsz` وبقاء النهاية `seg_end` ضمن `file_len`.
3. تجمع الحجم الإجمالي بحساب مفحوص `total_filesz.checked_add(filesz)` لمنع أي فيضان عددي على مدخلات عدوانية.

يضيف المحلّل الإنتاجي في [`examples/level-09-crypto-pqc/src/binary_vm.rs`](../examples/level-09-crypto-pqc/src/binary_vm.rs) ووحداته في [`examples/level-09-crypto-pqc/src/binary_vm/`](../examples/level-09-crypto-pqc/src/binary_vm/) خمس ضمانات عميقة:
1. **الترقيم الموسَّع عبر `shdr[0]` (`SHN_XINDEX` و `PN_XNUM`):** عند `e_shnum == 0` مع `e_shoff != 0` يُقرأ العدد من `shdr[0].sh_size`، وعند `SHN_XINDEX` (`0xFFFF`) من `shdr[0].sh_link`، وعند `PN_XNUM` (`0xFFFF`) من `shdr[0].sh_info` مع اشتراط `e_shoff >= 64` و `e_shentsize >= 64`.
2. **تطابق محاذاة `PT_LOAD` على صفحة `4 KiB`:** التحقق دائمًا من `p_offset % 0x1000 == p_vaddr % 0x1000` ومن أن `p_align > 1` قوة للعدد `2`.
3. **منع فيضان العناوين الافتراضية:** التحقق عبر `p_vaddr.checked_add(p_memsz)`.
4. **عزل صفحات `4 KiB` ومنع تداخل الترويسة:** تقريب كل شريحة `PT_LOAD` غير فارغة إلى حدود `4 KiB` لرفض أي تداخل صفحي يكسر `W^X`.
5. **إعادة استخدام المخزن بأمان (`ClearOnDropVec`) وترتيب البايتات الصريح (`Endianness`):** يفرّغ حارس **إدارة الموارد عبر الاقتران بالعمر (`RAII` — Resource Acquisition Is Initialization)** في `bounds.rs` المخزن عند أي خطأ ما لم يُستدعَ `commit()`، ويمثّل `Elf64Header::endianness` ترتيب البايتات بتعداد **`Endianness::{Little, Big}`** بدل `bool` خام عبر جميع دوال القراءة (`read_u16_endian`/`read_u32_endian`/`read_u64_endian`).

---

- حصّن محلّل **`ELF64`** بـ `#![forbid(unsafe_code)]` و `usize::try_from` و `checked_mul`/`checked_add` و `slice.get()` بلا أي تحويل مؤشرات خام، واعتمد على **`Program Headers` (`PT_LOAD`)** كرؤية التحميل الحقيقية مع فرض `W^X` وعزل صفحات `4 KiB`.
- حصّن كل **آلة بايت كود (`VM`)** بـ 6 سدود: **سقف وقود (`fuel`)**، **مكدس وذاكرة محدودة**، **صلاحيات Hostcall صريحة**، **تصنيف أخطاء مهيكل مع حسابات `checked_*` بلا `panic!`**، **شرط انعدام الانهيارات (`0 panics`)**، و**التحقق السكوني لأهداف القفز (`VerifiedProgram<'a>`)**.
- اربط محلّل `ELF64` وآلة البايت كود دائمًا باختبارات **`cargo-fuzz`** والاختبار التفاضلي (`oracles_elf64.rs`) لضمان انعدام الانهيارات قبل الإنتاج.

**المصادر:** [مواصفات ELF64 (TIS)](https://refspecs.linuxfoundation.org/elf/elf.pdf)، [High Assurance Rust](https://highassurance.rs/)، حزمتا [`object`](https://docs.rs/object/) و [`goblin`](https://docs.rs/goblin/) | **السابق:** [9.4 الاختبار العشوائي (`cargo-fuzz`) وتحصين سلسلة التوريد](04-fuzzing-and-supply-chain-hardening.md) | **التالي:** [10.1 البرمجة بدون مكتبة قياسية (`#![no_std]` و `alloc`)](../level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md) | **الدليل:** [دليل المستوى](./README.md)
