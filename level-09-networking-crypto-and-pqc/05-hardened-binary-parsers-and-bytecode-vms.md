# 9.5 محلّلات الصيغ الثنائية المحصَّنة (`ELF64`) وآلات البايت كود الآمنة (`Bytecode VMs`)

تحليل ملفات تنفيذية غير موثوقة بـ **صيغة الملفات التنفيذية والربط 64-بت في Linux/Unix (`ELF64` — Executable and Linkable Format 64-bit)** أو تنفيذ بايت كود خارجي هما من أخطر أسطح الهجوم في أنظمة التشغيل والخدمات السحابية؛ في Rust نحصّن المحلّلات تحت **`#![forbid(unsafe_code)]`** بالتحليل **الصفري النسخ (`&'a [u8]`)** مع `usize::try_from` و `checked_mul`/`checked_add` و `slice.get()`.

ونحصّن **آلة البايت كود (`Bytecode VM`)** بستة سدود حتمية: **سقف وقود (`fuel`)**، **مكدس وذاكرة خطية ومخزن مخرجات مضمَّن محدود السقف**، **استدعاءات مضيف قائمة على الصلاحيات (`Capability-Based Hostcalls`)**، **تصنيف أخطاء مهيكل بلا `panic!` مع حسابات `checked_*`**، **اختبار ثابت الصفر انهيار (`0 Panics`)**، و**التحقق السكوني لحدود أهداف القفز المحفوظ في نوع صفري النسخ (`VerifiedProgram<'a>`)**.

**خريطة الدرس:** تحليل ترويسة `ELF64` في 12 سطرًا ← تشريح `ELF64` ورؤية المحمّل مقابل الرابط ← معمارية آلة البايت كود والسدود الستة ← التحقق السكوني لأهداف القفز وفخ القسمة ← تطبيق متدرّج في 3 خطوات (`FirmwareHeader` و `VerifiedProgram` و `run_sandbox`) ← تحدي `ELF64 PT_LOAD` ← ملحق فحوصات تحصين الإنتاج.

## نظرة أولى عملية: تحليل ترويسة `ELF64` في 12 سطرًا

قبل الغوص في كل حقل، شاهد كيف يقرأ محلّل Rust صفري النسخ ملفًا ثنائيًا خامًا (`&[u8]`) تحت `#![forbid(unsafe_code)]`. تبدأ كل ترويسة **`ELF64`** بطول `64` بايتًا بتوقيع سحري (`\x7fELF`) يليه الفئة `EI_CLASS = 2` (64-bit)، وترتيب البايتات `EI_DATA = 1` (`Little-Endian`)، والإصدار `EI_VERSION = 1`. إذا تطابقت هذه البايتات السبعة، نقرأ حقل المعمارية **`e_machine`** (الإزاحة `18..20`؛ `0x3E` لـ `x86_64`) عبر `raw.get(..64)?` و `u16::from_le_bytes`:

```rust
#![forbid(unsafe_code)]
fn parse_elf64_arch(raw: &[u8]) -> Option<u16> {
    let hdr = raw.get(..64)?;
    if &hdr[0..7] != b"\x7fELF\x02\x01\x01" {
        return None;
    }
    Some(u16::from_le_bytes([hdr[18], hdr[19]]))
}
let mut elf = [0u8; 64];
elf[0..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes());
println!("arch=0x{:X}, short={:?}", parse_elf64_arch(&elf).unwrap(), parse_elf64_arch(&elf[..16]));
// arch=0x3E, short=None
```

لاحظ أن التمرير المبتور `&elf[..16]` لم يُنهِر البرنامج بل أعاد `None` فورًا. الآن ننتقل لتشريح بنية `ELF64` كاملةً وفهم أخطر فخ أمني يقع فيه محلّلو الملفات التنفيذية.

---

## 1. تشريح ملف `ELF64` على مستوى البايت (`Wire-Level Binary Anatomy`)

### أ. خريطة ترويسة `ELF64` (64 بايت) وحدود جدول التحميل

ينظر المحلّل الصفري النسخ إلى ملف `ELF64` بوصفه شريحة بايتات خام غير موثوقة (`&'a [u8]`) تبدأ بترويسة ثابتة (`[0..64)`) تحدّد الهوية والمعمارية وموقع **جدول ترويسات البرنامج (`Program Headers`)** عبر `e_phoff`. قبل اقتطاع الجدول، نمنع تداخله مع الترويسة (`phoff >= 64`) ونحمي حساب نطاقه بـ `checked_mul` و `checked_add` و `slice.get()`:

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
| `0..16` | `e_ident` | `[u8; 16]` | `\x7FELF` + `EI_CLASS=2` (64-bit) + `EI_DATA` (`1`=LE، `2`=BE) + `EI_VERSION=1` |
| `16..18` | `e_type` | `u16` | `2`=`ET_EXEC`، `3`=`ET_DYN` (**ملف تنفيذي مستقل عن الموضع `PIE`** — Position-Independent Executable / مكتبة مشتركة)، `1`=`ET_REL` |
| `18..20` | `e_machine` | `u16` | المعمارية (`0x3E` = `x86_64`، `0xB7` = `AArch64`) |
| `20..24` | `e_version` | `u32` | نسخة ELF — تحقق إلزامي **`e_version == 1`** |
| `24..32` | `e_entry` | `u64` | العنوان الافتراضي لنقطة الدخول (`Entry Point`) |
| `32..40` | `e_phoff` | `u64` | إزاحة **جدول ترويسات البرنامج (`Program Headers`)** |
| `40..48` | `e_shoff` | `u64` | إزاحة **جدول ترويسات المقاطع (`Section Headers`)** (قد يكون `0`!) |
| `52..54` | `e_ehsize` | `u16` | حجم الترويسة — تحقق إلزامي **`e_ehsize == 64`** |
| `54..58` | `e_phentsize`, `e_phnum` | `u16`, `u16` | حجم المدخل (`56`) وعددها؛ عند `0xFFFF` يُقرأ العدد من `shdr[0].sh_info` |
| `58..64` | `e_shentsize`, `e_shnum`, `e_shstrndx` | `u16`×3 | حجم مدخل المقطع (`64`) وعددها وفهرس `.shstrtab` (مع الترقيم الموسَّع في `shdr[0]`) |

### ب. الفخ الأمني الأخطر: رؤية المحمّل (`Program Headers`) مقابل رؤية الرابط (`Section Headers`)

- **نواة نظام التشغيل (`execve` / `ld.so`) لا تقرأ `Section Headers` إطلاقًا!** هي تعتمد حصريًا على **`Program Headers` (`PT_LOAD`)** لنسخ المقاطع إلى الذاكرة وتنفيذها.
- **لماذا تُخترق المحلّلات التي تثق في `Section Headers`؟** يستطيع المهاجم إنتاج ملف `ELF64` صالح للتنفيذ مع `e_shoff = 0` أو جدول مقاطع مزيَّف يُخفي الشيفرة الخبيثة داخل `PT_LOAD`. **القاعدة الذهبية:** ابنِ رؤيتك الأمنية على **`Program Headers`** أولًا.
- **ثوابت كل مدخل `Elf64_Phdr` (`56` بايت):**
  - `p_type` (`0..4`): **`PT_LOAD`** (`1`) للتحميل، **`PT_GNU_STACK`** (`0x6474e551`) لعدم قابلية المكدس للتنفيذ (`NX`)، و **`PT_GNU_RELRO`** (`0x6474e552`) لقفل **جدول الإزاحات العام (`GOT` — Global Offset Table لربط الرموز الديناميكية)** للقراءة فقط بعد الربط.
  - `p_flags` (`4..8`): فرض سياسة **`W^X` (`Write XOR Execute`)** — رفض أي مقطع يجمع الكتابة والتنفيذ معًا (`PF_W (0x2) | PF_X (0x1)`).
  - `p_offset` (`8..16`)، `p_filesz` (`32..40`)، `p_memsz` (`40..48`): اشتراط **`p_filesz <= p_memsz`** والتحقق عبر `p_offset.checked_add(p_filesz)` أن المقطع داخل حدود الملف (راجع `examples/level-09-crypto-pqc/src/binary_vm/elf64.rs` والملحق نهاية الدرس).

---

## 2. معمارية آلة البايت كود المحصَّنة (`Hardened Bytecode VM`)

### أ. آلة المكدس (`Stack-Based`) مقابل آلة السجلات (`Register-Based`)

| المعيار | آلة المكدس (`Stack-Based VM`) | آلة السجلات (`Register-Based VM`) |
| --- | --- | --- |
| **كثافة البايت كود** | أعلى (المعاملات ضمنية على قمة المكدس مثل `Add` ببايت واحد) | أقل (كل تعليمة تحمّل أرقام السجلات `dst, src1, src2`) |
| **بساطة التحصين** | أسهل في كتابة مدقّق (`Verifier`) وفحص الحدود | تتطلب فحص فهارس السجلات في كل تعليمة وحجم إطار أكبر |
| **الأداء** | تعليمات أكثر بسبب `Push`/`Pop` المتكرر | تعليمات أقل واستغلال أفضل لـ Cache المعالج |

### ب. السدود الخمسة الأساسية لعزل البايت كود غير الموثوق

1. **قياس الوقود الحتمي (`Deterministic Fuel`):** خصم وحدة وقود قبل كل تعليمة عبر `fuel.checked_sub(1)` لمنع الحلقات اللانهائية واستنزاف المعالج.
2. **مكدس وذاكرة خطية محدودة السقف (`Bounded Stack & Linear Memory`):** تحديد `MAX_STACK` و `MAX_MEM` صراحةً، وفحص كل عنوان عبر `checked_add` و `slice.get`/`get_mut`.
3. **استدعاءات مضيف قائمة على الصلاحيات (`Capability-Based Hostcalls`):** لا سلطة محيطة (`Zero Ambient Authority`)؛ كل `HostCall` يُقارَن بقناع صلاحيات صريح (`caps: u32`) ويُرفض بـ `CapabilityDenied` إن لم يُمنح.
4. **تصنيف أخطاء مهيكل (`Structured Trap Taxonomy`):** كل فشل يعود كـ `Err(VmError::...)` — **ممنوع حدوث `panic!`** على أي تيار بايتات غير موثوق.
5. **اختبار ثابت الصفر انهيار (`0 Panics` بالـ Fuzzing والتفاضل):** تمرير ملايين التيارات العشوائية عبر `cargo-fuzz` ومقارنة الناتج بأوراكل مرجعي.

### ج. السدّ السادس: التحقق السكوني من أهداف القفز ومنع `Pre-Fuel DoS`

فحص `target < code.len()` وحده لا يمنع القفز إلى **منتصف تعليمة متعددة البايتات** (مثل بايت المعامل بعد `OP_PUSH_U8` لتفسيره كـ Opcode خبيث)؛ لذا نشغّل التحقق السكوني قبل حلقة التنفيذ.

ولأن هذا التحقق يعمل **قبل خصم الوقود (`fuel`)**، فإن تخصيص `Vec` بحجم المدخل يتيح هجوم DoS حتى عند `fuel == 0`. الحل الجذري: فرض سقف **`MAX_CODE_LEN = 4096`** (`CodeTooLarge`) واستخدام خريطتي بتّات **`[u64; 4]`** (`64` بايتًا على المكدس) مع حفظ برهان التحقق داخل **`VerifiedProgram<'a>`** حتى لا يُعاد المسح عند كل تشغيل.

### د. حماية القسمة وفخ `i64::MIN / -1` (`#DE` / `SIGFPE`)

على معماريات `x86_64`، تُطلق تعليمة `idiv` استثناء **`#DE` (`SIGFPE`)** ليس عند القسمة على `0` فحسب، بل أيضًا عند `i64::MIN / -1` لأن الناتج `+2^63` يفيض عن `i64::MAX`! وفي Rust تُحدث `a / b` انهيار `panic!`؛ لذا نفصل الحالتين صراحةً: `if b == 0 { return Err(VmError::DivisionByZero); }` ثم `a.checked_div(b).ok_or(VmError::IntOverflow)?` (مُطبَّق في `examples/level-09-crypto-pqc/src/binary_vm/vm.rs`).

---

## مثال عملي: محلّل `FirmwareHeader` وآلة البايت كود المحصَّنة

نفصل التطبيق العملي إلى ثلاث وحدات مستقلة قابلة للتشغيل تحت `#![forbid(unsafe_code)]`: محلّل بيان برمجي (`FirmwareHeader`) وحدود جدول مقاطعه، ومدقّق أهداف القفز السكوني (`VerifiedProgram<'a>`)، ثم حلقة تنفيذ آلة البايت كود المحصَّنة.

### الخطوة 1: محلّل بيان ثنائي صفري النسخ (`FirmwareHeader` + حدود جدول المقاطع)

الفهرسة المباشرة `raw[..32]` تطلق `panic!` على الملفات المبتورة، والتحويل `off as usize` يقتطع البتّات العليا على الأنظمة 32-bit؛ لذلك نستخدم `raw.get(..32)` مع `try_into()` لقراءة الترويسة (`FWv2`)، ثم `checked_mul` + `checked_add` + `usize::try_from` لرفض أي تداخل مع الترويسة أو فيضان أو تجاوز للحدود:

```rust
#![forbid(unsafe_code)]
const HEADER_LEN: usize = 32;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByteOrder { Little, Big }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderErr { Truncated, BadMagic, BadOrder(u8), BadSchema(u8), BadHeaderLen(u16) }
fn decode_header_meta(raw: &[u8]) -> Result<ByteOrder, HeaderErr> {
    let hdr = raw.get(..HEADER_LEN).ok_or(HeaderErr::Truncated)?;
    if &hdr[0..4] != b"FWv2" {
        return Err(HeaderErr::BadMagic);
    }
    let order = match hdr[4] {
        1 => ByteOrder::Little, 2 => ByteOrder::Big, b => return Err(HeaderErr::BadOrder(b)),
    };
    if hdr[5] != 2 {
        return Err(HeaderErr::BadSchema(hdr[5]));
    }
    let b: [u8; 2] = hdr[8..10].try_into().map_err(|_| HeaderErr::Truncated)?;
    let len = match order {
        ByteOrder::Little => u16::from_le_bytes(b),
        ByteOrder::Big => u16::from_be_bytes(b),
    };
    if usize::from(len) != HEADER_LEN {
        return Err(HeaderErr::BadHeaderLen(len));
    }
    Ok(order)
}
let mut img = [0u8; 80];
assert_eq!(decode_header_meta(&img), Err(HeaderErr::BadMagic));
img[0..6].copy_from_slice(&[b'F', b'W', b'v', b'2', 1, 2]);
img[8..10].copy_from_slice(&32u16.to_le_bytes());
assert_eq!(decode_header_meta(&img), Ok(ByteOrder::Little));
```

بعد التحقق من الترويسة (`FWv2`) وترتيب البايتات، ننتقل لاقتطاع جدول المقاطع بصفر نسخ على الكومة.
نرفض أي تداخل بين الجدول والترويسة (`off < HEADER_LEN`) وأي مدخل أصغر من `MIN_DESC_LEN`.
كما نحسب النهاية عبر `checked_mul` و `checked_add` و `usize::try_from` قبل `raw.get(s..e)`:

```rust
#![forbid(unsafe_code)]
const HEADER_LEN: usize = 32;
const MIN_DESC_LEN: u16 = 24;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TableErr { OverlapHeader, SmallDescriptor, Overflow, OutOfBounds }
fn validate_segment_table(
    raw: &[u8], off: u64, desc_size: u16, count: u16,
) -> Result<&[u8], TableErr> {
    if count == 0 {
        return Ok(&[]);
    }
    if off < HEADER_LEN as u64 {
        return Err(TableErr::OverlapHeader);
    }
    if desc_size < MIN_DESC_LEN {
        return Err(TableErr::SmallDescriptor);
    }
    let bytes = u64::from(desc_size).checked_mul(u64::from(count)).ok_or(TableErr::Overflow)?;
    let end = off.checked_add(bytes).ok_or(TableErr::Overflow)?;
    let s = usize::try_from(off).map_err(|_| TableErr::Overflow)?;
    let e = usize::try_from(end).map_err(|_| TableErr::Overflow)?;
    raw.get(s..e).ok_or(TableErr::OutOfBounds)
}
let img = [0u8; 80];
assert_eq!(validate_segment_table(&img, 32, 24, 2).map(<[u8]>::len), Ok(48));
assert_eq!(validate_segment_table(&img, 16, 24, 2), Err(TableErr::OverlapHeader));
assert_eq!(validate_segment_table(&img, u64::MAX, 24, 2), Err(TableErr::Overflow));
```

### الخطوة 2: برهان التحقق السكوني صفري النسخ (`VerifiedProgram<'a>`) وخريطتا البتّات `[u64; 4]`

نغلّف الشريحة المستعارة `&'a [u8]` داخل **`VerifiedProgram<'a>`** بحقل خاص لا يُبنى إلا عبر `VerifiedProgram::verify`.
ونستبدل مصفوفات الكومة بخريطتي بتّات **`[u64; 4]`** (`64` بايتًا على المكدس، حيث يختار `ip >> 6` رقم الكلمة ويضيء `1u64 << (ip & 63)` البتّ الموافق).
وبنهاية المسح نفحص صحة جميع أهداف القفز في 4 عمليات بتّية فقط `(targets[w] & !valid[w]) != 0`:

```rust
#![forbid(unsafe_code)]
const MAX_CODE_LEN: usize = 4096;
const OP_HALT: u8 = 0;
const OP_PUSH_U8: u8 = 1;
const OP_JMP: u8 = 6;
const OP_HOST_EMIT: u8 = 9;
const OP_JZ: u8 = 10;
#[derive(Debug, PartialEq, Eq)]
enum VmError { CodeTooLarge, BadOpcode, InvalidJumpTarget }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VerifiedProgram<'a> { code: &'a [u8] }
impl<'a> VerifiedProgram<'a> {
    fn verify(code: &'a [u8]) -> Result<Self, VmError> {
        if code.len() > MAX_CODE_LEN {
            return Err(VmError::CodeTooLarge);
        }
        let (mut valid, mut targets, mut ip) = ([0u64; 4], [0u64; 4], 0usize);
        while let Some(&op) = code.get(ip) {
            if ip < 256 { valid[ip >> 6] |= 1u64 << (ip & 63); }
            let arg = || ip.checked_add(1).and_then(|i| code.get(i).copied());
            let width = match op {
                OP_HALT | OP_HOST_EMIT => 1,
                OP_PUSH_U8 => 2,
                OP_JMP | OP_JZ => {
                    let t = usize::from(arg().ok_or(VmError::BadOpcode)?);
                    targets[t >> 6] |= 1u64 << (t & 63);
                    2
                }
                _ => return Err(VmError::BadOpcode),
            };
            ip = ip.checked_add(width).filter(|&n| n <= code.len()).ok_or(VmError::BadOpcode)?;
        }
        if (0..4).any(|w| (targets[w] & !valid[w]) != 0) {
            return Err(VmError::InvalidJumpTarget);
        }
        Ok(Self { code })
    }
    const fn as_bytes(&self) -> &'a [u8] { self.code }
}
let valid = [OP_JMP, 4, OP_PUSH_U8, 99, OP_PUSH_U8, 42, OP_HOST_EMIT, OP_HALT];
assert_eq!(VerifiedProgram::verify(&valid).unwrap().as_bytes(), &valid);
assert_eq!(
    VerifiedProgram::verify(&[OP_PUSH_U8, 0, OP_JZ, 1, OP_HALT]),
    Err(VmError::InvalidJumpTarget),
);
```

### الخطوة 3: التنفيذ بصفر تخصيصات (مخازن المكدس والمخرجات المضمَّنة وحلقة التنفيذ)

#### 3أ. مكدّس التنفيذ `VmStack` ومخزن المخرجات `VmOutput` (`Deref<Target = [i64]>`)

ما دام المكدس محصورًا بـ `MAX_STACK = 64` والمخرجات محصورة بـ `MAX_EMIT = 16`، نضع كلاهما على المكدس كمصفوفتين ثابتتي السعة.
هذا التصميم يحقّق **`0` تخصيصات على الكومة** (`AllocDelta::ZERO`) ويردّ أخطاء مهيكلة عند الامتلاء أو النقص.
ويتيح تنفيذ `Deref<Target = [i64]>` على `VmOutput` مقارنة النتائج كشريحة مباشرةً دون كشف السعة غير المهيأة:

```rust
#![forbid(unsafe_code)]
use core::ops::Deref;
const MAX_STACK: usize = 64;
const MAX_EMIT: usize = 16;
#[derive(Debug, PartialEq, Eq)]
enum BufError { StackOverflow, StackUnderflow, OutputFull }
struct VmStack { slots: [i64; MAX_STACK], len: usize }
impl VmStack {
    const fn new() -> Self { Self { slots: [0; MAX_STACK], len: 0 } }
    fn push(&mut self, v: i64) -> Result<(), BufError> {
        if self.len >= MAX_STACK {
            return Err(BufError::StackOverflow);
        }
        self.slots[self.len] = v;
        self.len += 1;
        Ok(())
    }
    fn pop(&mut self) -> Result<i64, BufError> {
        self.len = self.len.checked_sub(1).ok_or(BufError::StackUnderflow)?;
        Ok(self.slots[self.len])
    }
}
struct VmOutput { slots: [i64; MAX_EMIT], len: usize }
impl VmOutput {
    const fn new() -> Self { Self { slots: [0; MAX_EMIT], len: 0 } }
    fn push(&mut self, v: i64) -> Result<(), BufError> {
        if self.len >= MAX_EMIT {
            return Err(BufError::OutputFull);
        }
        self.slots[self.len] = v;
        self.len += 1;
        Ok(())
    }
}
impl Deref for VmOutput {
    type Target = [i64];
    fn deref(&self) -> &[i64] { &self.slots[..self.len] }
}
let (mut st, mut out) = (VmStack::new(), VmOutput::new());
st.push(42).unwrap();
out.push(st.pop().unwrap()).unwrap();
assert_eq!((&*out, st.pop()), (&[42][..], Err(BufError::StackUnderflow)));
```

#### 3ب. الحساب المقيَّد بالوقود وفصل `DivisionByZero` عن `IntOverflow`

في حلقة التنفيذ نخصم وحدة وقود قبل كل تعليمة عبر `fuel.checked_sub(1)` لمنع الحلقات اللانهائية.
ونمرّر كل وصول إلى المكدّس عبر `get` و `get_mut` بحيث يستحيل تجاوز الحدود أو إطلاق `panic!`.
كما نفصل القسمة على صفر عن فيضان `i64::MIN / -1` صراحةً قبل استدعاء `checked_div`:

```rust
#![forbid(unsafe_code)]
const OP_HALT: u8 = 0;
const OP_PUSH_U8: u8 = 1;
const OP_ADD: u8 = 2;
const OP_DIV: u8 = 12;
#[derive(Debug, PartialEq, Eq)]
enum ArithErr {
    OutOfFuel, StackOverflow, Underflow, DivisionByZero, IntOverflow, BadOpcode, MissingHalt,
}
fn run_arith(code: &[u8], mut fuel: u32) -> Result<i64, ArithErr> {
    use ArithErr::*;
    let (mut st, mut sp, mut ip) = ([0i64; 4], 0usize, 0usize);
    while let Some(&op) = code.get(ip) {
        fuel = fuel.checked_sub(1).ok_or(OutOfFuel)?;
        match op {
            OP_HALT => return sp.checked_sub(1).and_then(|i| st.get(i).copied()).ok_or(Underflow),
            OP_PUSH_U8 => {
                let imm = ip.checked_add(1).and_then(|i| code.get(i).copied()).ok_or(BadOpcode)?;
                *st.get_mut(sp).ok_or(StackOverflow)? = i64::from(imm);
                sp = sp.checked_add(1).ok_or(StackOverflow)?;
                ip = ip.checked_add(2).ok_or(BadOpcode)?;
            }
            OP_ADD | OP_DIV => {
                let base = sp.checked_sub(2).ok_or(Underflow)?;
                let (a, b) = (*st.get(base).ok_or(Underflow)?, *st.get(base + 1).ok_or(Underflow)?);
                if op == OP_DIV && b == 0 {
                    return Err(DivisionByZero);
                }
                let res = if op == OP_ADD { a.checked_add(b) } else { a.checked_div(b) };
                *st.get_mut(base).ok_or(Underflow)? = res.ok_or(IntOverflow)?;
                (sp, ip) = (base + 1, ip.checked_add(1).ok_or(BadOpcode)?);
            }
            _ => return Err(BadOpcode),
        }
    }
    Err(MissingHalt)
}
assert_eq!(run_arith(&[OP_PUSH_U8, 10, OP_PUSH_U8, 32, OP_ADD, OP_HALT], 10), Ok(42));
assert_eq!(
    run_arith(&[OP_PUSH_U8, 10, OP_PUSH_U8, 0, OP_DIV, OP_HALT], 10),
    Err(ArithErr::DivisionByZero),
);
```

#### 3ج. الذاكرة الخطية المقيَّدة، صلاحية المضيف (`CAP_EMIT`)، وترتيب الأخطاء في `run_sandbox`

نركّب الآن جميع البوابات داخل حلقة `run_sandbox` مع **التعليمات الست** (`OP_HALT`، `OP_PUSH_U8`، `OP_STORE`، `OP_LOAD`، `OP_HOST_EMIT`، و `OP_JNZ`) بمطابقة تامة مع [`examples/level-09-crypto-pqc/src/binary_vm/vm.rs`](../examples/level-09-crypto-pqc/src/binary_vm/vm.rs):
- في **`OP_HOST_EMIT`**: نتحقّق من الصلاحية `CAP_EMIT` أولًا، ثم نسحب القيمة من المكدس (`pop`) **قبل** فحص سعة الإخراج (`out.get_mut(olen)`) بحيث يسبق `Underflow` خطأ `OutputFull`.
- في **`OP_JNZ`**: نفكّ معامل هدف القفز `arg()?` **دائمًا قبل التفرّع** حتى تعيد تعليمة `OP_JNZ` المبتورة الخطأ `BadOpcode` حتى لو كانت قيمة الشرط `0` (بدل `MissingHalt`).

```rust
#![forbid(unsafe_code)]
const CAP_EMIT: u32 = 1 << 0;
const OP_HALT: u8 = 0;
const OP_PUSH_U8: u8 = 1;
const OP_STORE: u8 = 7;
const OP_LOAD: u8 = 8;
const OP_HOST_EMIT: u8 = 9;
const OP_JNZ: u8 = 11;
enum E { Fuel, Ov, Uf, Mem, Full, Cap, BadOp, NoHalt }
fn run_sandbox(code: &[u8], mut fuel: u32, caps: u32) -> Result<(i64, [i64; 2], usize), E> {
    let (mut st, mut m, mut out, mut sp, mut ol, mut ip) = ([0; 4], [0; 4], [0; 2], 0, 0, 0);
    while let Some(&op) = code.get(ip) {
        fuel = fuel.checked_sub(1).ok_or(E::Fuel)?;
        let arg = || ip.checked_add(1).and_then(|i| code.get(i).copied()).ok_or(E::BadOp);
        let pop = |s: &mut usize| -> Result<i64, E> {
            *s = s.checked_sub(1).ok_or(E::Uf)?;
            st.get(*s).copied().ok_or(E::Uf)
        };
        match op {
            OP_HALT => return Ok((pop(&mut sp)?, out, ol)),
            OP_PUSH_U8 | OP_LOAD => {
                let a = arg()?;
                let v = if op == OP_PUSH_U8 { a.into() } else { *m.get(a as usize).ok_or(E::Mem)? };
                *st.get_mut(sp).ok_or(E::Ov)? = v;
                (sp, ip) = (sp + 1, ip.checked_add(2).ok_or(E::BadOp)?);
            }
            OP_STORE => {
                *m.get_mut(usize::from(arg()?)).ok_or(E::Mem)? = pop(&mut sp)?;
                ip = ip.checked_add(2).ok_or(E::BadOp)?;
            }
            OP_HOST_EMIT => {
                (caps & CAP_EMIT != 0).then_some(()).ok_or(E::Cap)?;
                let val = pop(&mut sp)?;
                *out.get_mut(ol).ok_or(E::Full)? = val;
                (ol, ip) = (ol + 1, ip.checked_add(1).ok_or(E::BadOp)?);
            }
            OP_JNZ => ip = match (arg()?, pop(&mut sp)?) { (_, 0) => ip + 2, (t, _) => t.into() },
            _ => return Err(E::BadOp),
        }
    }
    Err(E::NoHalt)
}
let p = [OP_PUSH_U8, 42, OP_STORE, 0, OP_LOAD, 0, OP_HOST_EMIT, OP_LOAD, 0, OP_HALT];
assert!(matches!(run_sandbox(&p, 50, CAP_EMIT), Ok((42, [42, 0], 1))));
```

- **تطبيق عملي قابل للتشغيل:** استعرض محلّل `ELF64` الصفري النسخ وآلة البايت كود في [`bounds.rs`](../examples/level-09-crypto-pqc/src/binary_vm/bounds.rs) و[`elf64.rs`](../examples/level-09-crypto-pqc/src/binary_vm/elf64.rs) و[`vm.rs`](../examples/level-09-crypto-pqc/src/binary_vm/vm.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`.
- **أهداف الاختبار العشوائي (`level-09-fuzz`):** راجع [`fuzz_elf64.rs`](../examples/level-09-fuzz/src/binary_vm/fuzz_elf64.rs) و[`fuzz_vm.rs`](../examples/level-09-fuzz/src/binary_vm/fuzz_vm.rs) و[`oracles_elf64.rs`](../examples/level-09-fuzz/src/binary_vm/oracles_elf64.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-fuzz`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `parse_elf64_magic_and_class` و`Vm::exec_bounded` بصفر تبعيات في [`ex-09-constant-time/src/binary_vm.rs`](../exercises/ex-09-constant-time/src/binary_vm.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

### خطأ قريب (Near-Miss)

عند قراءة إزاحة وحجم مقطع من ترويسة `ELF64` بصيغة `u64`، قد يحاول المبرمج فهرسة شريحة الملف `&[u8]` مباشرةً بنطاق `u64..u64`، لكن نظام الأنواع يوقفه قبل الوقوع في اقتطاع الأعداد:

```rust
// ❌ محاولة فهرسة شريحة &[u8] مباشرةً بإزاحة u64 مقروءة من ترويسة ELF64
fn read_section(file: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let end = offset + size;
    file.get(offset..end) // خطأ ترجمة E0277: فهارس الشرائح يجب أن تكون usize وليست u64!
}
```

**لماذا يفشل؟** تحويل `u64` إلى `usize` بـ `as usize` يقتطع البتّات العليا على الأنظمة 32-bit (**Integer Truncation**)؛ الصواب هو `usize::try_from(offset).ok()?` ثم `start.checked_add(len)?` قبل `file.get(start..end)`.

---

## مقارنة طبقات تحليل `ELF64` ودفاعات آلة البايت كود

| المكوّن | نقطة الهجوم الأخطر | التحصين الإجباري في Rust |
| --- | --- | --- |
| **`ELF64` — `Program Headers`** | تداخل شرائح `PT_LOAD`، انتهاك `W^X`، أو فيضان `p_offset + p_filesz` | اعتمد `Program Headers` أولًا + `W^X` و`p_filesz <= p_memsz` + عزل `4 KiB` + `checked_*` |
| **`ELF64` — `Section Headers`** | جداول مزيَّفة أو مجرَّدة (`e_shoff == 0`) أو ترقيم موسَّع مشوَّه في `shdr[0]` | لا تثق بها كبديل عن `PT_LOAD` + تحقق موحَّد من `shdr[0]` + منع التداخل مع `[0..64)` |
| **آلة البايت كود (`VM`)** | حلقات لا نهائية، فيضان مكدس/أعداد، تجاوز ذاكرة، استغلال استدعاءات المضيف | `fuel` + `MAX_STACK`/`MAX_MEM` + صلاحيات Hostcall + `checked_*` + `VerifiedProgram<'a>` |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نرفض `unsafe` وتحويل المؤشرات (`*(ptr as *const ElfHeader)`)؟** لأن الملف الخارجي قد يكون غير محاذٍ أو يحتوي بتّات غير صالحة — وهذا **سلوك غير معرّف (`UB`) فوري**؛ بينما القراءة بـ `from_le_bytes` آمنة 100% ويختصرها `LLVM` لتعليمة حمل واحدة.
- **متى تتوقف آلة البايت كود عن كفايتها كعزل أمني؟** تحمي من أخطاء الذاكرة والـ DoS المنطقي لكنها لا تمنع قنوات العتاد الجانبية (مثل `Spectre` مع `JIT`)؛ للملفات عالية الخطورة أضف عزل نظام تشغيل (`seccomp-bpf` / حاويات).
- **متى تستخدم مكتبة جاهزة؟** لتحليل ملفات `ELF64` الكاملة في الإنتاج استخدم **`object`** أو **`goblin`** مع سقف لحجم الملف.

## خطأ شائع

> **الخطأ:** حساب `let end = offset as usize + size as usize;` عند قراءة مقطع `ELF64`، أو فحص `Section Headers` فقط وتجاهل `Program Headers`.
> **التصحيح:** استخدم `usize::try_from` و `checked_add` دائمًا، واعتمد في `ELF64` على **`Program Headers` (`PT_LOAD`)** لأنها الرؤية الفعلية التي تحمّلها نواة Linux.

## توقّع النتيجة

ما نتيجة تشغيل `run_vm` على البرنامج `[1, 255, 1, 1, 2, 0]` (`Push(255)`, `Push(1)`, `Add`, `Halt`) إذا كان الوقود `fuel = 2` مقارنةً بـ `fuel = 4`؟

```rust
fn run_vm(code: &[u8], mut fuel: u32) -> Result<i64, &'static str> {
    let (mut stack, mut sp, mut ip) = ([0i64; 8], 0usize, 0usize);
    while let Some(&op) = code.get(ip) {
        fuel = fuel.checked_sub(1).ok_or("OutOfFuel")?;
        match op {
            0 => return sp.checked_sub(1).and_then(|i| stack.get(i).copied()).ok_or("Underflow"),
            1 => {
                let imm = *code.get(ip.checked_add(1).ok_or("BadOp")?).ok_or("BadOp")?;
                *stack.get_mut(sp).ok_or("StackOverflow")? = i64::from(imm);
                (sp, ip) = (sp + 1, ip.checked_add(2).ok_or("BadOp")?);
            }
            2 => {
                let prev = sp.checked_sub(2).ok_or("Underflow")?;
                let a = *stack.get(prev).ok_or("Underflow")?;
                let b = *stack.get(prev + 1).ok_or("Underflow")?;
                *stack.get_mut(prev).ok_or("Underflow")? = a.checked_add(b).ok_or("Overflow")?;
                (sp, ip) = (prev + 1, ip.checked_add(1).ok_or("BadOp")?);
            }
            _ => return Err("BadOp"),
        }
    }
    Err("MissingHalt")
}
let prog = [1, 255, 1, 1, 2, 0];
println!("fuel=2 -> {:?} | fuel=4 -> {:?}", run_vm(&prog, 2), run_vm(&prog, 4));
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`fuel=2 -> Err("OutOfFuel") | fuel=4 -> Ok(256)`**. البرنامج يحتاج 4 تعليمات؛ فيوقفه سدّ الوقود عند `fuel = 2` فور الوصول لتعليمة `Add` الثالثة، بينما يكمل الحساب عند `fuel = 4`.

</details>

## تحدي

اكتب دالة `parse_elf64_load_summary(raw: &[u8]) -> Option<(usize, u64)>` محصَّنة بـ `#![forbid(unsafe_code)]` لتلخيص شرائح `PT_LOAD` في ملف `ELF64` (Little-Endian) مع فرض حدود الملف وسياسة `W^X`:
1. تحقّق من الترويسة (`64` بايتًا): `0..7` تساوي `b"\x7fELF\x02\x01\x01"` و `e_ehsize` (`52..54`) يساوي `64`.
2. اقرأ `e_phoff` و `e_phentsize` و `e_phnum`؛ عند `e_phnum == 0` أعد `Some((0, 0))` فورًا (مطابقًا لـ `elf64.rs`)، وإلا ارفض `e_phoff < 64` أو `e_phentsize != 56` ثم اقتطع الجدول بـ `checked_mul`/`checked_add`/`usize::try_from`/`raw.get(...)`.
3. لكل شريحة `PT_LOAD` (`p_type == 1`) ارفض انتهاك `W^X` (`PF_W | PF_X`) و `p_filesz > p_memsz` وتجاوز حدود الملف، وأعد `(عدد_الشرائح, مجموع_p_filesz)`.

<details>
<summary>الحل المقترح</summary>

```rust
#![forbid(unsafe_code)]
fn le<const N: usize>(b: &[u8], i: usize) -> Option<[u8; N]> {
    b.get(i..i.checked_add(N)?)?.try_into().ok()
}
fn parse_elf64_load_summary(raw: &[u8]) -> Option<(usize, u64)> {
    let hdr = raw.get(..64)?;
    if &hdr[0..7] != b"\x7fELF\x02\x01\x01" || u16::from_le_bytes(le(hdr, 52)?) != 64 {
        return None;
    }
    let phoff = u64::from_le_bytes(le(hdr, 32)?);
    let (entsz, phnum) = (u16::from_le_bytes(le(hdr, 54)?), u16::from_le_bytes(le(hdr, 56)?));
    if phnum == 0 {
        return Some((0, 0));
    }
    (phoff >= 64 && entsz == 56).then_some(())?;
    let end = phoff.checked_add(u64::from(phnum).checked_mul(u64::from(entsz))?)?;
    let table = raw.get(usize::try_from(phoff).ok()?..usize::try_from(end).ok()?)?;
    let (mut loads, mut total_filesz) = (0usize, 0u64);
    for e in table.chunks_exact(56) {
        if u32::from_le_bytes(le(e, 0)?) != 1 {
            continue;
        }
        let (flags, off) = (u32::from_le_bytes(le(e, 4)?), u64::from_le_bytes(le(e, 8)?));
        let (fsz, msz) = (u64::from_le_bytes(le(e, 32)?), u64::from_le_bytes(le(e, 40)?));
        let seg_end = usize::try_from(off.checked_add(fsz)?).ok()?;
        ((flags & 0x3) != 0x3 && fsz <= msz && seg_end <= raw.len()).then_some(())?;
        loads += 1;
        total_filesz = total_filesz.checked_add(fsz)?;
    }
    Some((loads, total_filesz))
}
let mut elf = vec![0u8; 256];
elf[0..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
elf[32..40].copy_from_slice(&64u64.to_le_bytes());
elf[52..58].copy_from_slice(&[64, 0, 56, 0, 1, 0]);
elf[64..72].copy_from_slice(&[1, 0, 0, 0, 5, 0, 0, 0]); // PT_LOAD, PF_R | PF_X (5)
elf[72..80].copy_from_slice(&128u64.to_le_bytes());
elf[96..104].copy_from_slice(&64u64.to_le_bytes());
elf[104..112].copy_from_slice(&64u64.to_le_bytes());
assert_eq!(parse_elf64_load_summary(&elf), Some((1, 64)));
let mut rwx = elf.clone();
rwx[68] = 7; // PF_R | PF_W | PF_X -> انتهاك W^X
assert_eq!((parse_elf64_load_summary(&rwx), parse_elf64_load_summary(&elf[..100])), (None, None));
println!("ELF64 PT_LOAD summary: {:?}", parse_elf64_load_summary(&elf));
// ELF64 PT_LOAD summary: Some((1, 64))
```

</details>

---

## ملحق: تحصين الإنتاج — فحوصات `ELF64` المتقدّمة وإعادة استخدام المخازن

يضيف المحلّل الإنتاجي في [`examples/level-09-crypto-pqc/src/binary_vm/`](../examples/level-09-crypto-pqc/src/binary_vm/) خمس ضمانات عميقة لحالات الحافة ومسارات الأداء العالي:

1. **الترقيم الموسَّع عبر `shdr[0]` (`SHN_XINDEX` و`PN_XNUM`):** حقول `e_phnum` و`e_shnum` و`e_shstrndx` بعرض `u16` مع قيم حارسة بدءًا من `SHN_LORESERVE` (`0xFF00`). عند `e_shnum == 0` مع `e_shoff != 0` نقرأ العدد من `shdr[0].sh_size`، وعند `e_shstrndx == 0xFFFF` (`SHN_XINDEX`) من `shdr[0].sh_link`، وعند `e_phnum == 0xFFFF` (`PN_XNUM`) من `shdr[0].sh_info` — مع اشتراط `e_shoff >= 64` و`e_shentsize >= 64`.
2. **تطابق محاذاة `PT_LOAD` على صفحة `4 KiB`:** نتحقق دائمًا من `p_offset % 0x1000 == p_vaddr % 0x1000` أيًا كانت `p_align`، وإذا كانت `p_align > 1` نتحقق أنها قوة للعدد `2` وأن `p_offset % p_align == p_vaddr % p_align`.
3. **منع فيضان العناوين الافتراضية:** نتحقق عبر `p_vaddr.checked_add(p_memsz)` من عدم التفاف نطاق الذاكرة الافتراضية لأي شريحة.
4. **عزل صفحات `4 KiB` ومنع تداخل الترويسة:** نقرّب كل شريحة `PT_LOAD` غير فارغة إلى حدود صفحات `4 KiB` (`0x1000`) ونفرز النطاقات لرفض أي تداخل صفحي يكسر `W^X`، كما نرفض تداخل الترويسة `[0..64)` مع `e_phoff` أو `e_shoff`.
5. **إعادة استخدام المخزن بأمان (`ClearOnDropVec`):** تتيح `parse_elf64_program_headers_into` إعادة استخدام `Vec<T>` مسبق الحجز عبر حارس RAII (`ClearOnDropVec<'a, T>` في `bounds.rs`) يُفرّغ المخزن عند الدخول وعند أي خطأ ما لم يُستدعَ `commit()` صراحةً، فيحفظ السعة بصفر تخصيصات وبلا تسرّب حالة.

---

- حصّن محلّل **`ELF64`** بـ `#![forbid(unsafe_code)]` و `usize::try_from` و `checked_mul`/`checked_add` و `slice.get()` بلا أي تحويل مؤشرات خام، واعتمد على **`Program Headers` (`PT_LOAD`)** كرؤية التحميل الحقيقية مع فرض `W^X` وعزل صفحات `4 KiB`.
- حصّن كل **آلة بايت كود (`VM`)** بـ 6 سدود: **سقف وقود (`fuel`)**، **مكدس وذاكرة محدودة**، **صلاحيات Hostcall صريحة**، **تصنيف أخطاء مهيكل مع حسابات `checked_*` بلا `panic!`**، **اختبار `0 panics`**، و**التحقق السكوني من حدود أهداف القفز (`VerifiedProgram<'a>`)**.
- اربط محلّل `ELF64` وآلة البايت كود دائمًا باختبارات **`cargo-fuzz`** والاختبار التفاضلي (`oracles_elf64.rs`) لضمان ثابت `0 panics` قبل الإنتاج.

**المصادر:** [مواصفات ELF64 (TIS)](https://refspecs.linuxfoundation.org/elf/elf.pdf)، [High Assurance Rust](https://highassurance.rs/)، حزمتا [`object`](https://docs.rs/object/) و [`goblin`](https://docs.rs/goblin/) | **السابق:** [9.4 الاختبار العشوائي (`cargo-fuzz`) وتحصين سلسلة التوريد](04-fuzzing-and-supply-chain-hardening.md) | **التالي:** [10.1 البرمجة بدون مكتبة قياسية (`#![no_std]` و `alloc`)](../level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md) | **الدليل:** [دليل المستوى](./README.md)
