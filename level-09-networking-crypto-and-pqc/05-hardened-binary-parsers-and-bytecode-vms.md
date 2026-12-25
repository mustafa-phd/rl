# 9.5 محلّلات الصيغ الثنائية المحصَّنة (`ELF64`) وآلات البايت كود الآمنة (`Bytecode VMs`)

تحليل ملفات تنفيذية غير موثوقة بصيغة **`ELF64`** على أنظمة Linux/Unix أو تنفيذ بايت كود خارجي هما من أخطر أسطح الهجوم في أنظمة التشغيل والخدمات السحابية؛ في Rust نحصّن المحلّلات تحت **`#![forbid(unsafe_code)]`** بالتحليل **الصفري النسخ (`&'a [u8]`)** مع `usize::try_from` و `checked_mul`/`checked_add` و `slice.get()`.

ونحصّن **آلة البايت كود (`Bytecode VM`)** بستة سدود حتمية: **سقف وقود (`fuel`)**، **مكدس وذاكرة خطية ومخزن مخرجات مضمَّن محدود السقف**، **استدعاءات مضيف قائمة على الصلاحيات (`Capability-Based Hostcalls`)**، **تصنيف أخطاء مهيكل بلا `panic!` مع حسابات `checked_*`**، **اختبار ثابت الصفر انهيار (`0 Panics`)**، و**التحقق السكوني لحدود أهداف القفز المحفوظ في نوع صفري النسخ (`VerifiedProgram<'a>`)**.

**خريطة الدرس:** نبدأ بمثال عملي قصير يحلّل ترويسة `ELF64` حقيقية بلا `panic!`، ثم نستعرض تشريح `ELF64` والفرق بين `Program Headers` و`Section Headers`، فمعمارية آلة البايت كود المحصَّنة وتطبيقها المتدرّج، ثم التحدي العملي لـ `ELF64 PT_LOAD`، ونختم بملحق فحوصات تحصين الإنتاج.

## نظرة أولى عملية: تحليل ترويسة `ELF64` في 12 سطرًا

قبل الغوص في كل حقل، شاهد كيف يقرأ محلّل Rust صفري النسخ ملفًا ثنائيًا خامًا (`&[u8]`) بأمان كامل تحت `#![forbid(unsafe_code)]`. تبدأ كل ترويسة **`ELF64`** بطول `64` بايت بتوقيع سحري مكوّن من 4 بايتات (`\x7fELF`) يليه ثلاثة بايتات تعريفية: الفئة `EI_CLASS = 2` (معمارية 64-bit)، وترتيب البايتات `EI_DATA = 1` (`Little-Endian`)، والإصدار `EI_VERSION = 1`.

إذا تطابقت هذه البايتات السبعة، نقرأ حقل المعمارية المستهدفة **`e_machine`** (بايتان عند الإزاحة `18..20`؛ حيث تمثّل القيمة `0x3E` معمارية `x86_64`) عبر `raw.get(..64)?` و `u16::from_le_bytes` دون أي فهرسة غير مفحوصة أو تحويل مؤشرات:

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

## 1. تشريح ملف `ELF64` على مستوى البايت (`Wire-Level Binary Anatomy`)

### أ. خريطة ترويسة `ELF64` (64 بايت) وحدود جدول التحميل

ينظر المحلّل الصفري النسخ إلى ملف **`ELF64`** بوصفه شريحة بايتات خام غير موثوقة (`&'a [u8]`) تبدأ بترويسة ثابتة الطول (`[0..64)`) تحدّد الهوية والمعمارية وموقع **جدول ترويسات البرنامج (`Program Headers`)** عبر الإزاحة `e_phoff`. قبل اقتطاع هذا الجدول من الملف، نمنع تداخله مع الترويسة (`phoff >= 64`) ونحمي حساب نطاقه من الفيضان وتجاوز الحدود بـ `checked_mul` و `checked_add` و `slice.get()`:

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

| الإزاحة (بايت) | الحقل | النوع | الدلالة الأمنية والتحقق الإجباري |
| --- | --- | --- | --- |
| `0..16` | `e_ident` | `[u8; 16]` | `0..4`: `\x7FELF`؛ `4`: `EI_CLASS` (`2` = 64-bit)؛ `5`: `EI_DATA` (`1` = LE، `2` = BE)؛ `6`: `EI_VERSION` (`1`) |
| `16..18` | `e_type` | `u16` | نوع الملف (`2` = `ET_EXEC`، `3` = `ET_DYN` PIE/SO، `1` = `ET_REL`) |
| `18..20` | `e_machine` | `u16` | المعمارية المستهدفة (`0x3E` = `x86_64`، `0xB7` = `AArch64`) |
| `20..24` | `e_version` | `u32` | نسخة ELF — تحقق إلزامي **`e_version == 1`** (`EV_CURRENT`) |
| `24..32` | `e_entry` | `u64` | العنوان الافتراضي لنقطة الدخول (`Entry Point`) |
| `32..40` | `e_phoff` | `u64` | إزاحة **جدول ترويسات البرنامج (`Program Headers`)** في الملف |
| `40..48` | `e_shoff` | `u64` | إزاحة **جدول ترويسات المقاطع (`Section Headers`)** في الملف (قد يكون `0`!) |
| `48..52` | `e_flags` | `u32` | أعلام خاصة بالمعمارية (`Processor-Specific Flags`؛ غالبًا `0` على `x86_64`) |
| `52..54` | `e_ehsize` | `u16` | حجم ترويسة ELF نفسها بالبايت — تحقق إلزامي **`e_ehsize == 64`** في ELF64 |
| `54..58` | `e_phentsize`, `e_phnum` | `u16`, `u16` | حجم المدخل (`56` في ELF64) وعددها؛ عند فيضان 16-bit (`0xFFFF`) يُقرأ العدد الفعلي من `shdr[0].sh_info` ثم يُفحص النطاق بـ `checked_*` |
| `58..62` | `e_shentsize`, `e_shnum` | `u16`, `u16` | حجم مدخل المقطع (`64` في ELF64) وعددها؛ عند `e_shnum == 0` مع `e_shoff != 0` يُقرأ العدد الموسَّع من `shdr[0].sh_size` |
| `62..64` | `e_shstrndx` | `u16` | فهرس جدول أسماء المقاطع `.shstrtab` (أو قيمة حارسة عند تجاوز سعة 16-bit) |

### ب. الفخ الأمني الأخطر: **رؤية المحمّل (`Program Headers`) مقابل رؤية الرابط (`Section Headers`)**
- **نواة نظام التشغيل (`execve` / `ld.so`) لا تقرأ `Section Headers` إطلاقًا!** هي تعتمد حصريًا على **`Program Headers` (`PT_LOAD`)** لنسخ المقاطع إلى الذاكرة وتنفيذها.
- **لماذا تُخترق المحلّلات ومضادات الفيروسات التي تثق في `Section Headers`؟** يستطيع المهاجم إنتاج ملف `ELF64` صالح 100% للتنفيذ مع `e_shoff = 0, e_shnum = 0` (تجريد كامل)، أو كتابة **جدول `Section Headers` مزيَّف أو متداخل** يُخفي الشيفرة الخبيثة داخل جزء من شريحة `PT_LOAD` لا يغطّيه أي Section معلَن؛ فيفحص المحلّل المقاطع السليمة فقط بينما تنفّذ النواة الشيفرة المخفية! **القاعدة الذهبية:** أي أداة تحليل أمني أو فحص برمجيات يجب أن تبني رؤيتها الأساسية على **`Program Headers`** أولًا.
- **ثوابت تحليل كل مدخل `Elf64_Phdr` (`56` بايت):**
  - `p_type` (`0..4`): يشمل **`PT_LOAD`** (`1`) للتحميل الفعلي، **`PT_GNU_STACK`** (`0x6474e551`) للتحقق من عدم قابلية المكدس للتنفيذ (`NX`)، و **`PT_GNU_RELRO`** (`0x6474e552`) لقفل جدول `GOT` للقراءة فقط بعد الربط.
  - `p_flags` (`4..8`): فرض سياسة **`W^X` (`Write XOR Execute`)** — رفض أي مقطع يجمع علمي الكتابة والتنفيذ معًا (`PF_W (0x2) | PF_X (0x1)`).
  - `p_offset` (`8..16`)، `p_filesz` (`32..40`)، `p_memsz` (`40..48`): شرط إجباري **`p_filesz <= p_memsz`** (حيث يُصفَّر الفرق `p_memsz - p_filesz` في الذاكرة كـ `.bss`)، مع التحقق عبر `p_offset.checked_add(p_filesz)` أن المقطع بأكمله داخل حدود الملف (مُطبَّق في `examples/level-09-crypto-pqc/src/binary_vm/elf64.rs`، وتجد تفاصيل فحوصات الإنتاج الموسَّعة في الملحق نهاية الدرس).

---

## 2. معمارية آلة البايت كود المحصَّنة (`Hardened Bytecode VM`)

### أ. آلة المكدس (`Stack-Based`) مقابل آلة السجلات (`Register-Based`)

| المعيار | آلة المكدس (`Stack-Based VM`) | آلة السجلات (`Register-Based VM`) |
| --- | --- | --- |
| **كثافة البايت كود** | أعلى (المعاملات ضمنية على قمة المكدس مثل `Add` ببايت واحد) | أقل (كل تعليمة تحمّل أرقام السجلات `dst, src1, src2`) |
| **بساطة الفحص والتحصين** | أسهل في كتابة محلّل/مدقّق (`Verifier`) وفحص الحدود | تتطلب فحص فهارس السجلات في كل تعليمة وحجم إطار أكبر |
| **الأداء وحركة البيانات** | تعليمات أكثر بسبب `Push`/`Pop` المتكرر | تعليمات أقل واستغلال أفضل لـ Cache المعالج للتعبيرات المعقّدة |

### ب. السدود الستة الإجبارية لعزل البايت كود غير الموثوق
1. **قياس الوقود الحتمي (`Deterministic Fuel / Gas Metering`):** خصم وحدة وقود (أو أكثر لعمليات الذاكرة والاستدعاءات) قبل تنفيذ كل تعليمة عبر `fuel.checked_sub(cost)`؛ يمنع الحلقات اللانهائية وهجمات استنزاف المعالج.
2. **مكدس وذاكرة خطية محدودة السقف (`Bounded Stack & Linear Memory`):** تحديد `MAX_STACK` و `MAX_MEM` صراحةً، مع فحص كل عنوان قراءة/كتابة عبر `checked_add` و `slice.get`/`get_mut` لمنع استنزاف الذاكرة أو تجاوز الحدود.
3. **استدعاءات مضيف قائمة على الصلاحيات (`Capability-Based Hostcalls`):** **لا سلطة محيطة (`Zero Ambient Authority`)**! لا تملك الـ VM وصولًا لنظام الملفات أو الشبكة أو الساعة تلقائيًا؛ كل `HostCall(id)` يُقارَن بقناع صلاحيات صريح (`caps: u32`) مُعطى للجلسة، ويُرفض فورًا بـ `CapabilityDenied` إن لم يُمنح.
4. **تصنيف أخطاء مهيكل (`Structured Trap Taxonomy`):** كل فشل (نفاد وقود، فيضان مكدس أو عدد صحيح، قسمة على صفر، تجاوز ذاكرة، صلاحية مرفوضة، تعليمة مجهولة) يعود كـ `Err(VmError::...)` — **ممنوع تمامًا حدوث `panic!`** على أي تيار بايتات غير موثوق.
5. **اختبار ثابت الصفر انهيار (`0 Panics` بالـ Fuzzing والتفاضل):** تمرير ملايين تيارات البايتات العشوائية إلى `run_vm` عبر `cargo-fuzz` للتحقق من أنها لا تنهار أبدًا، مع مقارنة ناتجها بمفسّر مرجعي بسيط عند إضافة تحسينات.

#### التحقق السكوني من أهداف القفز وحماية القسمة

6. **التحقق من حدود تعليمات أهداف القفز وفخ القسمة `i64::MIN / -1`:**
   - **حدود التعليمات (`Jump Target Verification`) ومنع `Pre-Fuel DoS`:** فحص `target < code.len()` وحده لا يمنع القفز إلى **منتصف تعليمة متعددة البايتات** (مثل بايت المعامل المباشر بعد `OP_PUSH_U8` لتفسيره كـ Opcode خبيث)؛ لذا نشغّل `verify_jump_targets` قبل حلقة التنفيذ. ولأنه يعمل **قبل خصم الوقود (`fuel`)**، فإن تخصيص `Vec` بحجم المدخل أو مسح شريحة غير مقيَّدة يتيح هجوم DoS بتضخيم الذاكرة حتى عند `fuel == 0`.
   - **الحل الجذري وحفظ البرهان في `VerifiedProgram<'a>`:** نفرض سقفًا صريحًا **`MAX_CODE_LEN = 4096`** (`CodeTooLarge`) ونستبدل `[bool; 256]` بخريطتي بتّات **`[u64; 4]`** (`64` بايت فقط) نفحصهما بـ **`(jump_targets[w] & !valid_offsets[w]) != 0`** بصفر تخصيصات.
   - **تجنّب إعادة التحقق وتوسيع مدى القفز:** يحفظ `VerifiedProgram<'a>` الشريحة `&'a [u8]` في حقل خاص فلا يُعاد التحقق عند التنفيذ المتكرر؛ وللقفز أبعد من `255` يلزم توسيع المعامل إلى `u16` أو `i32` (مع `checked_add_signed`).
   - **فخ `i64::MIN / -1` (`#DE` / `SIGFPE`):** على معماريات `x86_64`، تُطلق تعليمة العتاد `idiv` استثناء **`#DE` (`SIGFPE`)** ليس عند القسمة على `0` فحسب، بل أيضًا عند `i64::MIN / -1` لأن الناتج `+2^63` يفيض عن `i64::MAX`! وفي Rust تُحدث `a / b` انهيار `panic!`؛ لذا نفصل الحالتين صراحةً: `if b == 0 { return Err(VmError::DivisionByZero); }` ثم `a.checked_div(b).ok_or(VmError::IntOverflow)?` (مُطبَّقان بالكامل في `examples/level-09-crypto-pqc/src/binary_vm/vm.rs`).

---

## مثال عملي متدرّج: محلّل بيان ثنائي صفري النسخ (`FirmwareHeader`) وآلة البايت كود المحصَّنة في 3 خطوات

نفصل التطبيق العملي إلى ثلاث وحدات مستقلة قابلة للتشغيل تحت `#![forbid(unsafe_code)]`: محلّل ترويسة بيان برمجي (`FirmwareHeader`) وحدود جدول مقاطعه، ومدقّق أهداف القفز السكوني، ثم حلقة تنفيذ آلة البايت كود المحصَّنة.

### التأسيس المتدرّج قبل الخطوة 1: قراءة الترويسة وفحص إزاحات المقاطع بلا `panic!`

قبل قراءة المحلّل الكامل لبيان `FWv2`، نختبر اللبنتين الأمنيتين الأساسيتين منفردتين في بضعة أسطر:

#### 1. اقتطاع الترويسة بـ `get(..N)` وفكّ العدد بـ `try_into()`

الفهرسة المباشرة `raw[..32]` تطلق `panic!` على الملفات المبتورة؛ أمّا **`raw.get(..32)`** فتعيد `Option<&[u8]>`، وتحوّل **`try_into()`** الشريحة إلى مصفوفة ثابتة `[u8; 2]` لفك ترميزها بـ `from_le_bytes` أو `from_be_bytes`:

```rust
fn read_le_u16(raw: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let bytes: [u8; 2] = raw.get(off..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

assert_eq!(read_le_u16(&[0x34, 0x12], 0), Some(0x1234));
assert_eq!(read_le_u16(&[0x34], 0), None);
assert_eq!(read_le_u16(&[0x34, 0x12], usize::MAX), None);
```

#### 2. فحص حدود جدول المقاطع بـ `checked_mul` + `checked_add` + `usize::try_from`

التحويل `off as usize` يقتطع البتّات العليا صمتًا على الأنظمة 32-bit، كما أن ضرب `desc_size * count` قد يفيض فيسمح بتجاوز حدود الملف. نحسب النطاق في `u64` مفحوصًا ثم نحوله بـ **`usize::try_from`** قبل `raw.get(start..end)`.

> **ملاحظة صياغية (`<[u8]>::len` الاستدعاء المؤهَّل لدالة النوع):** في `.map(<[u8]>::len)` نمرّر دالة الطول الملازمة للشريحة `[u8]` مباشرةً كدالة تحويل بدل كتابة إغلاقٍ مطوّل `|slice| slice.len()`.

```rust
fn check_table_bounds(raw: &[u8], off: u64, desc_size: u16, count: u16) -> Option<&[u8]> {
    let bytes = u64::from(desc_size).checked_mul(u64::from(count))?;
    let end = off.checked_add(bytes)?;
    raw.get(usize::try_from(off).ok()?..usize::try_from(end).ok()?)
}

let img = [0u8; 80];
assert_eq!(check_table_bounds(&img, 32, 24, 2).map(<[u8]>::len), Some(48));
assert_eq!(check_table_bounds(&img, u64::MAX, 24, 2), None);
```

### الخطوة 1: محلّل بيان ثنائي صفري النسخ (`FirmwareHeader` + حدود جدول المقاطع)

نفصل المحلّل إلى مرحلتين واضحتين تحت `#![forbid(unsafe_code)]`: فك ترويسة `FWv2` بطول ثابت `32` بايت، ثم فحص حدود جدول المقاطع ومنع التداخل والفيضان (وهي نفس الآليات التي ستطبّقها باستقلالية على `ELF64` في المختبر).

#### 1أ. فك ترويسة `FWv2` وترتيب البايتات (`ByteOrder`)

تتحقّق الدالة من التوقيع السحري `FWv2`، وترتيب البايتات (`Little`/`Big`)، وإصدار المخطط (`schema == 2`)، وطول الترويسة (`header_len == 32`) باستخدام `get(..32)` و`try_into()`:

```rust
#![forbid(unsafe_code)]
const HEADER_LEN: usize = 32;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByteOrder { Little, Big }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ManifestError { Truncated, BadMagic, BadOrder(u8), BadSchema(u8), BadHeaderLen(u16) }

fn decode_header_meta(raw: &[u8]) -> Result<ByteOrder, ManifestError> {
    let hdr = raw.get(..HEADER_LEN).ok_or(ManifestError::Truncated)?;
    if &hdr[0..4] != b"FWv2" {
        return Err(ManifestError::BadMagic);
    }
    let order = match hdr[4] {
        1 => ByteOrder::Little,
        2 => ByteOrder::Big,
        b => return Err(ManifestError::BadOrder(b)),
    };
    if hdr[5] != 2 {
        return Err(ManifestError::BadSchema(hdr[5]));
    }
    let len_b: [u8; 2] = hdr[8..10].try_into().map_err(|_| ManifestError::Truncated)?;
    let header_len = if order == ByteOrder::Little { u16::from_le_bytes(len_b) } else { u16::from_be_bytes(len_b) };
    if usize::from(header_len) != HEADER_LEN {
        return Err(ManifestError::BadHeaderLen(header_len));
    }
    Ok(order)
}

let mut bad = [0u8; 32];
assert_eq!(decode_header_meta(&bad), Err(ManifestError::BadMagic));
bad[0..4].copy_from_slice(b"FWv2");
bad[4] = 1;
bad[5] = 9;
assert_eq!(decode_header_meta(&bad), Err(ManifestError::BadSchema(9)));
```

بعد اجتياز فحص التوقيع السحري وترتيب البايتات وطول الترويسة، نستخرج بقية الحقول العددية (`flags` و`board_id` و`seg_table_off` و`seg_desc_size` و`seg_count`) بترتيب البايتات المحدَّد (`ByteOrder`).

استخدام `try_into()` مع `from_le_bytes`/`from_be_bytes` يُغني عن أي تحويل مؤشرات خام أو افتراض لمحاذاة الذاكرة.

هكذا نحصل على بنية `FirmwareHeader` كاملة وجاهزة لفحص جدول المقاطع في الخطوة التالية:

```rust
#![forbid(unsafe_code)]
const HEADER_LEN: usize = 32;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByteOrder { Little, Big }
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FirmwareHeader {
    order: ByteOrder, flags: u16, board_id: u16,
    seg_table_off: u64, seg_desc_size: u16, seg_count: u16,
}

fn decode_fields(hdr: &[u8; HEADER_LEN], order: ByteOrder) -> FirmwareHeader {
    let u16_at = |i: usize| {
        let b = [hdr[i], hdr[i + 1]];
        if order == ByteOrder::Little { u16::from_le_bytes(b) } else { u16::from_be_bytes(b) }
    };
    let mut off_b = [0u8; 8];
    off_b.copy_from_slice(&hdr[16..24]);
    let seg_table_off = if order == ByteOrder::Little { u64::from_le_bytes(off_b) } else { u64::from_be_bytes(off_b) };
    FirmwareHeader {
        order, flags: u16_at(6), board_id: u16_at(10),
        seg_table_off, seg_desc_size: u16_at(24), seg_count: u16_at(26),
    }
}

let mut hdr = [0u8; HEADER_LEN];
hdr[0..4].copy_from_slice(b"FWv2");
hdr[4] = 1;
hdr[5] = 2;
hdr[8..10].copy_from_slice(&32u16.to_le_bytes());
hdr[16..24].copy_from_slice(&32u64.to_le_bytes());
hdr[24..26].copy_from_slice(&24u16.to_le_bytes());
hdr[26..28].copy_from_slice(&2u16.to_le_bytes());
let h = decode_fields(&hdr, ByteOrder::Little);
assert_eq!((h.order, h.seg_table_off, h.seg_count), (ByteOrder::Little, 32, 2));
assert_eq!(decode_fields(&hdr, ByteOrder::Big).order, ByteOrder::Big);
```

#### 1ب. فحص حدود جدول المقاطع ومنع التداخل مع الترويسة (`checked_mul` + `checked_add`)

بعد فك الترويسة، نرفض أي جدول مقاطع يتداخل مع أول `32` بايت (`seg_table_off < 32`) أو يقل حجم مدخله عن `24` بايت أو يفيض عند الحساب أو يتجاوز حجم الصورة:

```rust
#![forbid(unsafe_code)]

const HEADER_LEN: usize = 32;
const MIN_DESC_LEN: u16 = 24;

#[derive(Debug, PartialEq, Eq)]
enum TableError { OverlapHeader, SmallDescriptor, Overflow, OutOfBounds }

fn validate_segment_table(raw: &[u8], off: u64, desc_size: u16, count: u16) -> Result<&[u8], TableError> {
    if count == 0 {
        return Ok(&[]);
    }
    if off < HEADER_LEN as u64 {
        return Err(TableError::OverlapHeader);
    }
    if desc_size < MIN_DESC_LEN {
        return Err(TableError::SmallDescriptor);
    }
    let bytes = u64::from(desc_size).checked_mul(u64::from(count)).ok_or(TableError::Overflow)?;
    let end = off.checked_add(bytes).ok_or(TableError::Overflow)?;
    let s = usize::try_from(off).map_err(|_| TableError::Overflow)?;
    let e = usize::try_from(end).map_err(|_| TableError::Overflow)?;
    raw.get(s..e).ok_or(TableError::OutOfBounds)
}

let img = [0u8; 80];
assert_eq!(validate_segment_table(&img, 32, 24, 2).map(<[u8]>::len), Ok(48));
assert_eq!(validate_segment_table(&img[..70], 32, 24, 2), Err(TableError::OutOfBounds));
assert_eq!(validate_segment_table(&img, 16, 24, 2), Err(TableError::OverlapHeader));
assert_eq!(validate_segment_table(&img, u64::MAX, 24, 2), Err(TableError::Overflow));
```

### الخطوة 2: برهان التحقق السكوني صفري النسخ (`VerifiedProgram<'a>`) وخريطتا البتّات `[u64; 4]`

إرجاع `Result<(), VmError>` من المدقّق يُضيع برهان التحقق فورًا ويُجبر دالة التنفيذ على إعادة المسح في كل استدعاء؛ بدلًا من ذلك، نغلّف الشريحة المستعارة `&'a [u8]` داخل **`VerifiedProgram<'a>`** بحقل خاص لا يُبنى إلا عبر `VerifiedProgram::verify`، ونستبدل `[bool; 256]` بخريطتي بتّات **`[u64; 4]`** (`64` بايت إجمالًا) نفحصهما في 4 عمليات بتّية:

| النهج | الذاكرة على المكدّس | كلفة فحص الأهداف | مصير البرهان بعد التحقق |
| --- | --- | --- | --- |
| `[bool; 256]` + `Result<(), VmError>` | `512` بايت | حلقة من `256` تكرارًا | يضيع؛ يُعاد التحقق مع كل تشغيل |
| **`[u64; 4]` + `VerifiedProgram<'a>`** | **`64` بايت** | **4 عمليات `(jump_targets[w] & !valid_offsets[w]) != 0`** | **محفوظ في النوع؛ تحقق واحد لتنفيذ متكرر** |

قبل قراءة الكود، لاحظ أربع تفاصيل صياغية:
- **عنونة البتّات (`ip >> 6` و `ip & 63`):** لعنونة أي إزاحة `ip < 256` داخل `[u64; 4]` دون قسمة، يختار `ip >> 6` رقم الكلمة (`0..4`) ويضيء `1u64 << (ip & 63)` البت الموافق داخلها.
- **`while let Some(&op) = code.get(ip)`:** حلقة مطابقة نمط تخرج نظيفًا عند نهاية الشريحة بلا فهرسة مزدوجة، ويفك `&op` المرجع `&u8` إلى بايت `u8`.
- **`Option::filter` (`checked_add(width).filter(|&n| n <= code.len())`):** تُبقي `Option::filter` على `Some(n)` فقط إذا تحقّق الشرط، وإلا تقلبه إلى `None`؛ وبذلك يلتقط `.ok_or(VmError::BadOpcode)?` فيضان الجمع وتجاوز طول الشريحة في خطوة واحدة.
- **`const fn as_bytes(&self)`:** تجيز كلمة **`const fn`** استدعاء الدالة وقت الترجمة أو التشغيل بصفر كلفة إضافية.

#### 2أ. التحقق من أهداف القفز عبر خريطتي البتّات `[u64; 4]`

قبل دمج جميع التعليمات، جرّب آلية خريطتي البتّات بمفردها: نُسجّل كل إزاحة تعليمة صحيحة في `valid` وكل هدف قفز في `targets`، ثم نكشف أي قفز نحو منتصف تعليمة في 4 عمليات بتّية فقط:

```rust
#![forbid(unsafe_code)]

fn mark_bit(mask: &mut [u64; 4], idx: usize) {
    if idx < 256 {
        mask[idx >> 6] |= 1u64 << (idx & 63);
    }
}

fn all_targets_valid(valid: &[u64; 4], targets: &[u64; 4]) -> bool {
    (0..4).all(|w| (targets[w] & !valid[w]) == 0)
}

let (mut valid, mut targets) = ([0u64; 4], [0u64; 4]);
for off in [0, 2, 4, 6] { mark_bit(&mut valid, off); }
mark_bit(&mut targets, 4);
assert!(all_targets_valid(&valid, &targets));
mark_bit(&mut targets, 1); // إزاحة داخل وسيط تعليمة وليست بداية تعليمة!
assert!(!all_targets_valid(&valid, &targets));
```

#### 2ب. بناء برهان `VerifiedProgram<'a>` والتحقق السكوني الكامل

الآن نجمع فحص السقف `MAX_CODE_LEN` وفحص حدود فتحات الذاكرة `MAX_MEM` مع خريطتي البتّات داخل `VerifiedProgram::verify`، بحيث لا يحصل المستدعي على قيمة `VerifiedProgram<'a>` إلا بعد اجتياز كل القيود:

```rust
#![forbid(unsafe_code)]
const MAX_MEM: usize = 16;
const OP_HALT: u8 = 0;
const OP_PUSH_U8: u8 = 1;
const OP_STORE: u8 = 7;

#[derive(Debug, PartialEq, Eq)]
enum OpError { BadOpcode, MemoryOutOfBounds }

fn check_op_width(code: &[u8], ip: usize) -> Result<usize, OpError> {
    let &op = code.get(ip).ok_or(OpError::BadOpcode)?;
    let arg = || ip.checked_add(1).and_then(|i| code.get(i)).copied().ok_or(OpError::BadOpcode);
    match op {
        OP_HALT => Ok(1),
        OP_PUSH_U8 => {
            let _ = arg()?;
            Ok(2)
        }
        OP_STORE => {
            if usize::from(arg()?) < MAX_MEM {
                Ok(2)
            } else {
                Err(OpError::MemoryOutOfBounds)
            }
        }
        _ => Err(OpError::BadOpcode),
    }
}

assert_eq!(check_op_width(&[OP_STORE, 3, OP_HALT], 0), Ok(2));
assert_eq!(check_op_width(&[OP_STORE, MAX_MEM as u8, OP_HALT], 0), Err(OpError::MemoryOutOfBounds));
assert_eq!(check_op_width(&[OP_PUSH_U8], 0), Err(OpError::BadOpcode));
```

بعد التحقّق من عرض التعليمات وحدود فتحات الذاكرة `MAX_MEM`، ندمج فحص السقف `MAX_CODE_LEN` مع خريطتي البتّات `[u64; 4]` داخل `VerifiedProgram::verify`.

أثناء المسح نضيء بت كل بداية تعليمة صالحة في `valid` وبت كل هدف قفز في `targets`، ثم نتحقق في 4 عمليات بتّية فقط من أن كل هدف يطابق بداية تعليمة فعلية.

وبهذا لا يستطيع المستدعي الحصول على قيمة `VerifiedProgram<'a>` إلا بعد اجتياز جميع القيود السكونية دفعةً واحدة:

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
            let arg = || ip.checked_add(1).and_then(|i| code.get(i)).copied().ok_or(VmError::BadOpcode);
            let width = match op {
                OP_HALT | OP_HOST_EMIT => 1,
                OP_PUSH_U8 => 2,
                OP_JMP | OP_JZ => {
                    let t = usize::from(arg()?);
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
assert_eq!(VerifiedProgram::verify(&[OP_PUSH_U8, 0, OP_JZ, 1, OP_HALT]), Err(VmError::InvalidJumpTarget));
assert_eq!(VerifiedProgram::verify(&vec![OP_HALT; MAX_CODE_LEN + 1]), Err(VmError::CodeTooLarge));
```

### الخطوة 3: التنفيذ بصفر تخصيصات (مخازن المكدس والمخرجات المضمَّنة وحلقة التنفيذ)

**نقطة فحص بين التحقق السكوني وحلقة التنفيذ:**
- **لماذا نتخلّص من `Vec<i64>` داخل الآلة؟** ما دام المكدس محصورًا بـ `MAX_STACK = 64` والمخرجات محصورة بـ `MAX_EMIT = 16`، فإن استخدام مصفوفتين ثابتتي السعة مع عدّاد `len` يحقق **`0` تخصيصات على الكومة** (`AllocDelta::ZERO`).
- **لا إعادة تحقق:** بما أن `execute` لا تعمل إلا على برنامج مُثبَت بـ `VerifiedProgram<'a>`، فهي تتخطى إعادة فحص حدود القفز داخل الحلقة.
- **المرجع التنفيذي الكامل:** تجد محلّل `ELF64` وآلة البايت كود (`VerifiedProgram` و`VmOutput`) واختبارات التراجع في وحدات `binary_vm/`: [`bounds.rs`](../examples/level-09-crypto-pqc/src/binary_vm/bounds.rs)، [`elf64.rs`](../examples/level-09-crypto-pqc/src/binary_vm/elf64.rs)، و[`vm.rs`](../examples/level-09-crypto-pqc/src/binary_vm/vm.rs).

#### 3أ. مكدّس التنفيذ المضمَّن `VmStack` (`const fn` وفحص الحدود)

يمثّل `VmStack` مصفوفةً ثابتة الطول `[i64; MAX_STACK]` على المكدّس مع عدّاد `len`؛ فيُحقق صفر تخصيصات كومة ويرفض الفيضان (`StackOverflow`) أو السحب من مكدس فارغ (`StackUnderflow`) حتميًا:

```rust
#![forbid(unsafe_code)]

const MAX_STACK: usize = 64;

#[derive(Debug, PartialEq, Eq)]
enum StackError { StackOverflow, StackUnderflow }

struct VmStack { slots: [i64; MAX_STACK], len: usize }

impl VmStack {
    const fn new() -> Self { Self { slots: [0; MAX_STACK], len: 0 } }
    fn push(&mut self, value: i64) -> Result<(), StackError> {
        if self.len >= MAX_STACK {
            return Err(StackError::StackOverflow);
        }
        self.slots[self.len] = value;
        self.len += 1;
        Ok(())
    }
    fn pop(&mut self) -> Result<i64, StackError> {
        self.len = self.len.checked_sub(1).ok_or(StackError::StackUnderflow)?;
        Ok(self.slots[self.len])
    }
}

let mut stack = VmStack::new();
stack.push(42).unwrap();
assert_eq!(stack.pop(), Ok(42));
assert_eq!(stack.pop(), Err(StackError::StackUnderflow));
```

#### 3ب. مخزن المخرجات `VmOutput` وتنفيذ `Deref<Target = [i64]>`

بدل جمع المخرجات في `Vec<i64>` يخصّص على الكومة، نُعرّف `VmOutput` بمصفوفة مضمَّنة `[i64; MAX_EMIT]` وسقف حتمي يردّ `OutputError::OutputFull` عند الامتلاء.

وبتنفيذ السمة القياسية `Deref<Target = [i64]>` يتحوّل `&out` تلقائيًا إلى شريحة `&[i64]` عبر `Deref Coercion`.

بهذا يستطيع المستدعي مقارنة النتائج أو تمريرها لأي دالة تقبل شريحةً بصفر نسخ إضافي وبلا أي `unsafe`:

```rust
#![forbid(unsafe_code)]
use core::ops::Deref;

const MAX_EMIT: usize = 16;

#[derive(Debug, PartialEq, Eq)]
enum OutputError { OutputFull }

struct VmOutput { slots: [i64; MAX_EMIT], len: usize }

impl VmOutput {
    const fn new() -> Self { Self { slots: [0; MAX_EMIT], len: 0 } }
    fn push(&mut self, value: i64) -> Result<(), OutputError> {
        if self.len >= MAX_EMIT {
            return Err(OutputError::OutputFull);
        }
        self.slots[self.len] = value;
        self.len += 1;
        Ok(())
    }
}

impl Deref for VmOutput {
    type Target = [i64];
    fn deref(&self) -> &[i64] { &self.slots[..self.len] }
}

let mut out = VmOutput::new();
out.push(42).unwrap();
assert_eq!(&*out, &[42][..]);
```

#### 3ج. الحساب المقيَّد بالوقود وفصل `DivisionByZero` عن `IntOverflow` وحماية حدود المكدّس

في حلقة التنفيذ نخصم وحدة وقود عند كل تعليمة عبر `fuel.checked_sub(1)` حتى لا يستغرق أي برنامج خبيث زمنًا غير محدود. لكن الوقود وحده لا يكفي: أي دفع متكرر فوق سعة المكدّس أو قراءة من مكدّس فارغ ستسبّب `panic!` إذا اعتمدنا الفهرسة المباشرة `slots[sp]`.

لذلك نمرّر كل قراءة وكتابة عبر `slots.get` و`slots.get_mut` مع `checked_add` و`checked_sub` لإرجاع `ArithErr::StackOverflow` أو `ArithErr::Underflow` بصورة حتمية.

كما نفحص القسمة على صفر صراحةً قبل `checked_div` لأن `checked_div` يعيد `None` لكلٍّ من `x / 0` وفيضان `i64::MIN / -1`، ونحدّث مؤشّر التعليمات `ip` بحساب مفحوص (`checked_add`) ونعود بـ `MissingHalt` إذا انتهت الشريحة بلا تعليمة إيقاف صريحة:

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
    let (mut slots, mut sp, mut ip) = ([0i64; 4], 0usize, 0usize);
    while let Some(&op) = code.get(ip) {
        fuel = fuel.checked_sub(1).ok_or(ArithErr::OutOfFuel)?;
        match op {
            OP_HALT => return sp.checked_sub(1).and_then(|i| slots.get(i).copied()).ok_or(ArithErr::Underflow),
            OP_PUSH_U8 => {
                let imm = ip.checked_add(1).and_then(|i| code.get(i).copied()).ok_or(ArithErr::BadOpcode)?;
                *slots.get_mut(sp).ok_or(ArithErr::StackOverflow)? = i64::from(imm);
                sp = sp.checked_add(1).ok_or(ArithErr::StackOverflow)?;
                ip = ip.checked_add(2).ok_or(ArithErr::BadOpcode)?;
            }
            OP_ADD | OP_DIV => {
                let base = sp.checked_sub(2).ok_or(ArithErr::Underflow)?;
                let a = *slots.get(base).ok_or(ArithErr::Underflow)?;
                let b = *slots.get(base + 1).ok_or(ArithErr::Underflow)?;
                if op == OP_DIV && b == 0 {
                    return Err(ArithErr::DivisionByZero);
                }
                let res = if op == OP_ADD { a.checked_add(b) } else { a.checked_div(b) };
                *slots.get_mut(base).ok_or(ArithErr::Underflow)? = res.ok_or(ArithErr::IntOverflow)?;
                sp = base + 1;
                ip = ip.checked_add(1).ok_or(ArithErr::BadOpcode)?;
            }
            _ => return Err(ArithErr::BadOpcode),
        }
    }
    Err(ArithErr::MissingHalt)
}

assert_eq!(run_arith(&[OP_PUSH_U8, 10, OP_PUSH_U8, 32, OP_ADD, OP_HALT], 10), Ok(42));
assert_eq!(run_arith(&[OP_PUSH_U8, 10, OP_PUSH_U8, 0, OP_DIV, OP_HALT], 10), Err(ArithErr::DivisionByZero));
assert_eq!(run_arith(&[OP_PUSH_U8, 1, OP_PUSH_U8, 2, OP_PUSH_U8, 3, OP_PUSH_U8, 4, OP_PUSH_U8, 5], 10), Err(ArithErr::StackOverflow));
```

#### 3د. الذاكرة الخطية المقيَّدة، صلاحية المضيف (`CAP_EMIT`)، والقفز تحت سقف الوقود

في آلة البايت كود المحصَّنة، كل مورد خارجي له سقف صريح لا يُسمح بتجاوزه: الذاكرة الخطية (`mem`) تُفحَص عند كل قراءة وكتابة عبر `mem.get` و`mem.get_mut` لترجع `ExecErr::MemOob`، ومخزن مخرجات المضيف (`out`) يُفحَص عبر `out.get_mut` ليرجع `OutputFull`، واستدعاء المضيف (`OP_HOST_EMIT`) محجوب خلف قناع الصلاحيات `(caps & CAP_EMIT) != 0` فيُرفَض بـ `CapabilityDenied` عند غياب التفويض.

نبدأ أولًا بعزل بوابة صلاحية الإخراج (`host_emit`) في دالة مساعدة محصَّنة تتحقّق من التفويض، ثم من نقص المكدّس (`Underflow`)، ثم من سعة مخزن الإخراج (`OutputFull`) عبر `out.get_mut(*olen)` قبل تعديل المؤشّرَين `*sp` و`*olen` حتى لا تفسد الحالة عند امتلاء الإخراج:

```rust
#![forbid(unsafe_code)]

const CAP_EMIT: u32 = 1 << 0;

#[derive(Debug, PartialEq, Eq)]
enum EmitErr { Underflow, OutputFull, CapabilityDenied }

fn host_emit(
    st: &[i64; 4],
    sp: &mut usize,
    out: &mut [i64; 2],
    olen: &mut usize,
    caps: u32,
) -> Result<(), EmitErr> {
    if (caps & CAP_EMIT) == 0 {
        return Err(EmitErr::CapabilityDenied);
    }

    let top = sp.checked_sub(1).ok_or(EmitErr::Underflow)?;
    let val = *st.get(top).ok_or(EmitErr::Underflow)?;
    *out.get_mut(*olen).ok_or(EmitErr::OutputFull)? = val;
    *sp = top;
    *olen = olen.checked_add(1).ok_or(EmitErr::OutputFull)?;
    Ok(())
}

let (st, mut sp, mut out, mut olen) = ([10, 20, 42, 0], 3usize, [0i64; 2], 0usize);
assert_eq!(host_emit(&st, &mut sp, &mut out, &mut olen, 0), Err(EmitErr::CapabilityDenied));
assert_eq!(host_emit(&st, &mut sp, &mut out, &mut olen, CAP_EMIT), Ok(()));
assert_eq!(host_emit(&st, &mut sp, &mut out, &mut olen, CAP_EMIT), Ok(()));
assert_eq!(host_emit(&st, &mut sp, &mut out, &mut olen, CAP_EMIT), Err(EmitErr::OutputFull));
assert_eq!((out, olen, sp), ([42, 20], 2, 1));
```

الآن نركّب هذه البوابات داخل حلقة تنفيذ `run_sandbox` الكاملة مع التعليمات السداسية (`0` للإيقاف، `1` للدفع، `7` للتخزين في `mem`، `8` للتحميل من `mem`، `9` لإصدار قيمة للمضيف، و`11` للقفز المشروط `JNZ`).

يمرّ كل وصول إلى المكدّس أو الذاكرة الخطية أو مخزن الإخراج أو الشيفرة عبر `get` و`get_mut` وحساب `ip.checked_add` بلا أي فهرسة قد تسبّب `panic!`.

وفي الختام نتحقق من رفض الإخراج بلا تفويض (`CapabilityDenied`)، ونجاحه مع `CAP_EMIT`، ورفض تجاوز الذاكرة الخطية (`MemOob`)، وإيقاف حلقة القفز اللانهائية بخطأ `OutOfFuel`:

```rust
#![forbid(unsafe_code)]
const CAP_EMIT: u32 = 1 << 0;
#[derive(Debug, PartialEq, Eq)]
enum ExecErr {
    OutOfFuel, StackOverflow, Underflow, MemOob, OutputFull, CapabilityDenied, BadOpcode, MissingHalt,
}

fn run_sandbox(code: &[u8], mut fuel: u32, caps: u32) -> Result<(i64, [i64; 2], usize), ExecErr> {
    use ExecErr::*;
    let (mut st, mut sp, mut mem, mut out, mut olen, mut ip) = ([0i64; 4], 0, [0i64; 4], [0i64; 2], 0, 0);
    let pop = |st: &[i64], s: &mut usize| -> Result<i64, ExecErr> {
        *s = s.checked_sub(1).ok_or(Underflow)?;
        st.get(*s).copied().ok_or(Underflow)
    };
    while let Some(&op) = code.get(ip) {
        fuel = fuel.checked_sub(1).ok_or(OutOfFuel)?;
        let arg = || ip.checked_add(1).and_then(|i| code.get(i).copied()).ok_or(BadOpcode);
        let adv = |n| ip.checked_add(n).ok_or(BadOpcode);
        match op {
            0 => return Ok((pop(&st, &mut sp)?, out, olen)),
            1 | 8 => {
                let v = if op == 1 { i64::from(arg()?) } else { *mem.get(usize::from(arg()?)).ok_or(MemOob)? };
                *st.get_mut(sp).ok_or(StackOverflow)? = v;
                (sp, ip) = (sp + 1, adv(2)?);
            }
            7 => {
                *mem.get_mut(usize::from(arg()?)).ok_or(MemOob)? = pop(&st, &mut sp)?;
                ip = adv(2)?;
            }
            9 if (caps & CAP_EMIT) == 0 => return Err(CapabilityDenied),
            9 => {
                *out.get_mut(olen).ok_or(OutputFull)? = pop(&st, &mut sp)?;
                (olen, ip) = (olen + 1, adv(1)?);
            }
            11 => ip = if pop(&st, &mut sp)? != 0 { usize::from(arg()?) } else { adv(2)? },
            _ => return Err(BadOpcode),
        }
    }
    Err(MissingHalt)
}

let p = [1, 42, 7, 0, 8, 0, 9, 8, 0, 0]; // PUSH 42, STORE 0, LOAD 0, EMIT, LOAD 0, HALT
assert_eq!((run_sandbox(&p, 50, 0), run_sandbox(&p, 50, CAP_EMIT)), (Err(ExecErr::CapabilityDenied), Ok((42, [42, 0], 1))));
assert_eq!((run_sandbox(&[1, 7, 7, 4, 0], 50, 0), run_sandbox(&[1, 1, 11, 0], 10, 0)), (Err(ExecErr::MemOob), Err(ExecErr::OutOfFuel)));
```

- **تطبيق عملي قابل للتشغيل:** استعرض محلّل `ELF64` الصفري النسخ وآلة البايت كود تحت `#![forbid(unsafe_code)]` في [`bounds.rs`](../examples/level-09-crypto-pqc/src/binary_vm/bounds.rs) و[`elf64.rs`](../examples/level-09-crypto-pqc/src/binary_vm/elf64.rs) و[`vm.rs`](../examples/level-09-crypto-pqc/src/binary_vm/vm.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`.
- **أهداف الاختبار العشوائي والتراجع (`level-09-fuzz`):**
  - راجع أهداف `ELF64` و`VM` في [`fuzz_elf64.rs`](../examples/level-09-fuzz/src/binary_vm/fuzz_elf64.rs) و[`fuzz_vm.rs`](../examples/level-09-fuzz/src/binary_vm/fuzz_vm.rs).
  - راجع الأوراكل التفاضلية في [`oracles_elf64.rs`](../examples/level-09-fuzz/src/binary_vm/oracles_elf64.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-fuzz`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `parse_elf64_magic_and_class` (فحص حدود `Program Headers` عبر `checked_mul`/`checked_add`/`usize::try_from`) و`Vm::exec_bounded` (سقف وقود ومكدس و`checked_add`/`checked_sub` بلا `panic!`) بصفر تبعيات في [`ex-09-constant-time/src/binary_vm.rs`](../exercises/ex-09-constant-time/src/binary_vm.rs) (راجع [`exercises/README.md`](../exercises/README.md)) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

### خطأ قريب (Near-Miss)

عند قراءة إزاحة وحجم مقطع من ترويسة `ELF64` بصيغة `u64`، قد يحاول المبرمج فهرسة شريحة الملف `&[u8]` مباشرةً باستخدام نطاق `u64..u64`، لكن نظام الأنواع يوقفه قبل الوقوع في اقتطاع الأعداد:

```rust
// ❌ محاولة فهرسة شريحة &[u8] مباشرةً بإزاحة u64 مقروءة من ترويسة ELF64
fn read_section(file: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let end = offset + size;
    file.get(offset..end) // خطأ ترجمة E0277: فهارس الشرائح يجب أن تكون usize وليست u64!
}
```

**لماذا يفشل؟** تحويل `u64` إلى `usize` بـ `as usize` خطير على الأنظمة 32-bit لأنه يقتطع البتات العليا (**Integer Truncation**)؛ الصواب هو التحويل الآمن **`usize::try_from(offset).ok()?`** ثم **`start.checked_add(len)?`** قبل `file.get(start..end)`.

## مقارنة طبقات تحليل `ELF64` ودفاعات آلة البايت كود

| المكوّن | نقطة الهجوم الأخطر | التحصين الإجباري في Rust |
| --- | --- | --- |
| **`ELF64` — `Program Headers`** | شرائح `PT_LOAD` متداخلة على صفحة `4 KiB`، انتهاك `W^X` (`PF_W\|PF_X`)، أو فيضان `p_offset + p_filesz` | اعتمد `Program Headers` أولًا + فرض `W^X` و`p_filesz <= p_memsz` + عزل صفحات `4 KiB` + `checked_*` و`usize::try_from` |
| **`ELF64` — `Section Headers`** | جداول مزيَّفة أو مجرَّدة (`e_shoff == 0`) أو ترقيم موسَّع مشوَّه في `shdr[0]` (`SHN_XINDEX`/`PN_XNUM`) | لا تثق بها كبديل عن `PT_LOAD` + تحقّق موحَّد من `shdr[0]` + منع تداخل `e_shoff` مع الترويسة `[0..64)` |
| **آلة البايت كود (`VM`)** | حلقات لا نهائية، تعمّق المكدس، تجاوز الذاكرة، استغلال استدعاءات المضيف، وفيضان حسابي | **`fuel`** + **`MAX_STACK` / `MAX_MEM`** + **صلاحيات Hostcall صريحة** + `checked_*` + `code.get(ip)` |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نرفض `unsafe` وتحويل المؤشرات (`*(ptr as *const ElfHeader)`) في المحلّلات الأمنية؟** لأن الملف الخارجي قد يكون غير محاذٍ في الذاكرة (Unaligned) أو يحتوي بتّات غير صالحة لأنواع `enum`/`bool` — وهذا **سلوك غير معرّف (UB) فوري**! القراءة الصريحة بـ `from_le_bytes` يختصرها LLVM إلى تعليمة حمل واحدة، وهي آمنة 100% تحت `#![forbid(unsafe_code)]`.
- **متى تتوقف آلة البايت كود عن كفايتها كعزل أمني؟** العزل على مستوى المفسّر يحمي من أخطاء الذاكرة والـ DoS المنطقي، لكنه لا يمنع هجمات القنوات الجانبية على مستوى العتاد (مثل Spectre عند استخدام JIT)؛ للملفات غير الموثوقة عالية الخطورة أضف طبقة عزل نظام تشغيل (`seccomp-bpf` / حاويات / عمليات منفصلة).
- **متى تستخدم مكتبة جاهزة؟** لتحليل ملفات `ELF64` الكاملة في الإنتاج استخدم حزمًا مدقَّقة ومفحوصة بـ Fuzzing مثل **`object`** أو **`goblin`**، مع فرض سقف لحجم الملف قبل التمرير.

## خطأ شائع

> **الخطأ:** حساب `let end = offset as usize + size as usize;` عند قراءة مقطع من ملف `ELF64`، أو فحص `Section Headers` فقط وتجاهل `Program Headers`.
> **التصحيح:** التحويل بـ `as` يقتطع الأرقام الكبيرة صمتًا، والجمع العادي يفيض في `release`؛ اكتب دائمًا `let start = usize::try_from(offset).ok()?; let len = usize::try_from(size).ok()?; let end = start.checked_add(len)?;`، واعتمد في `ELF64` على **`Program Headers` (`PT_LOAD`)** لأنها الرؤية الفعلية التي تحمّلها نواة Linux.

## توقّع النتيجة

ما نتيجة تشغيل `run_vm` على البرنامج `[1, 255, 1, 1, 2, 0]` (`Push(255)`, `Push(1)`, `Add`, `Halt`) إذا كان الوقود `fuel = 2` فقط مقارنةً بـ `fuel = 4`؟

```rust
fn run_vm(code: &[u8], mut fuel: u32) -> Result<i64, &'static str> {
    let mut stack = [0i64; 8];
    let (mut sp, mut ip) = (0usize, 0usize);
    while let Some(&op) = code.get(ip) {
        fuel = fuel.checked_sub(1).ok_or("OutOfFuel")?;
        match op {
            0 => {
                let top = sp.checked_sub(1).ok_or("Underflow")?;
                return stack.get(top).copied().ok_or("Underflow");
            }
            1 => {
                let imm = *code.get(ip.checked_add(1).ok_or("BadOp")?).ok_or("BadOp")?;
                let slot = stack.get_mut(sp).ok_or("StackOverflow")?;
                *slot = i64::from(imm);
                sp += 1;
                ip = ip.checked_add(2).ok_or("BadOp")?;
            }
            2 => {
                let top = sp.checked_sub(1).ok_or("Underflow")?;
                let prev = sp.checked_sub(2).ok_or("Underflow")?;
                let a = *stack.get(prev).ok_or("Underflow")?;
                let b = *stack.get(top).ok_or("Underflow")?;
                let dst = stack.get_mut(prev).ok_or("Underflow")?;
                *dst = a.checked_add(b).ok_or("Overflow")?;
                sp = top;
                ip = ip.checked_add(1).ok_or("BadOp")?;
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

سيطبع **`fuel=2 -> Err("OutOfFuel") | fuel=4 -> Ok(256)`**.
البرنامج يحتاج 4 تعليمات (`Push(255)`، `Push(1)`، `Add`، `Halt`)؛ لذا يوقفه سدّ الوقود عند `fuel = 2` فور الوصول إلى تعليمة `Add` الثالثة قبل استنزاف المعالج، بينما يكمل الحساب عند `fuel = 4` ويعيد `256`.

</details>

## تحدي

اكتب دالة `parse_elf64_load_summary(raw: &[u8]) -> Option<(usize, u64)>` محصَّنة بـ `#![forbid(unsafe_code)]` لتلخيص شرائح `PT_LOAD` في ملف `ELF64` (Little-Endian) مع فرض حدود الملف وسياسة `W^X`:
1. تحقّق من الترويسة الثابتة (`64` بايت): البايتات `0..7` تساوي `b"\x7fELF\x02\x01\x01"` وحجم الترويسة `e_ehsize` (`52..54`) يساوي `64`.
2. اقرأ `e_phoff` (`32..40`) و `e_phentsize` (`54..56`) و `e_phnum` (`56..58`)، وارفض أي تداخل مع الترويسة (`e_phoff < 64`) أو حجم مدخل لا يساوي `56` عند وجود مدخلات (`e_phnum > 0`)، ثم اقتطع الجدول بأمان عبر `checked_mul` و `checked_add` و `usize::try_from` و `raw.get(...)`.
3. مرّ على كل مدخل بطول `56` بايت: لكل شريحة `PT_LOAD` (`p_type == 1`) ارفض أي انتهاك لسياسة `W^X` (`p_flags` يجمع `PF_W (2)` و `PF_X (1)` معًا)، وارفض `p_filesz > p_memsz` أو امتداد `p_offset + p_filesz` خارج طول الملف، ثم أعد `(عدد_شرائح_PT_LOAD, مجموع_p_filesz)`.

اختبرها على ملف `ELF64` مصغّر صالح، وعلى نسخة مشوَّهة تحمل شريحة `R|W|X`، وعلى ملف مبتور عند `..100` للتأكد من عودة `None` بلا `panic!`.

<details>
<summary>الحل المقترح</summary>

```rust
#![forbid(unsafe_code)]
fn le_u16(b: &[u8], i: usize) -> Option<u16> { Some(u16::from_le_bytes(b.get(i..i.checked_add(2)?)?.try_into().ok()?)) }
fn le_u32(b: &[u8], i: usize) -> Option<u32> { Some(u32::from_le_bytes(b.get(i..i.checked_add(4)?)?.try_into().ok()?)) }
fn le_u64(b: &[u8], i: usize) -> Option<u64> { Some(u64::from_le_bytes(b.get(i..i.checked_add(8)?)?.try_into().ok()?)) }
fn parse_elf64_load_summary(raw: &[u8]) -> Option<(usize, u64)> {
    let hdr = raw.get(..64)?;
    if &hdr[0..7] != b"\x7fELF\x02\x01\x01" || le_u16(hdr, 52)? != 64 {
        return None;
    }
    let (phoff, entsz, phnum) = (le_u64(hdr, 32)?, le_u16(hdr, 54)?, le_u16(hdr, 56)?);
    if phnum > 0 && (phoff < 64 || entsz != 56) {
        return None;
    }
    let end = phoff.checked_add(u64::from(phnum).checked_mul(u64::from(entsz))?)?;
    let table = raw.get(usize::try_from(phoff).ok()?..usize::try_from(end).ok()?)?;
    let (mut loads, mut total_filesz) = (0usize, 0u64);
    for e in table.chunks_exact(56) {
        if le_u32(e, 0)? != 1 {
            continue;
        }
        let (flags, off, fsz, msz) = (le_u32(e, 4)?, le_u64(e, 8)?, le_u64(e, 32)?, le_u64(e, 40)?);
        let seg_end = usize::try_from(off.checked_add(fsz)?).ok()?;
        if (flags & 0x3) == 0x3 || fsz > msz || seg_end > raw.len() {
            return None;
        }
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
elf[72..80].copy_from_slice(&128u64.to_le_bytes());      // p_offset = 128
elf[96..104].copy_from_slice(&64u64.to_le_bytes());      // p_filesz = 64
elf[104..112].copy_from_slice(&64u64.to_le_bytes());     // p_memsz = 64
assert_eq!(parse_elf64_load_summary(&elf), Some((1, 64)));
let mut rwx = elf.clone();
rwx[68] = 7; // PF_R | PF_W | PF_X -> انتهاك W^X
assert_eq!((parse_elf64_load_summary(&rwx), parse_elf64_load_summary(&elf[..100])), (None, None));
println!("ELF64 PT_LOAD summary: {:?}", parse_elf64_load_summary(&elf));
// ELF64 PT_LOAD summary: Some((1, 64))
```

</details>

## ملحق تحصين الإنتاج: فحوصات `ELF64` المتقدّمة وإعادة استخدام المخازن

بعد إتقان الفحص الأساسي لترويسة `ELF64` وشرائح `PT_LOAD`، يضيف المحلّل الإنتاجي في [`examples/level-09-crypto-pqc/src/binary_vm/`](../examples/level-09-crypto-pqc/src/binary_vm/) خمس ضمانات عميقة لحالات الحافة ومسارات الأداء العالي:

1. **الترقيم الموسَّع عبر `shdr[0]` (`SHN_XINDEX` و`PN_XNUM`):** حقول `e_phnum` و`e_shnum` و`e_shstrndx` بعرض `u16` مع قيم حارسة بدءًا من `SHN_LORESERVE` (`0xFF00`). عند `e_shnum == 0` مع `e_shoff != 0` نقرأ العدد من `shdr[0].sh_size`، وعند `e_shstrndx == 0xFFFF` (`SHN_XINDEX`) نقرأ الفهرس من `shdr[0].sh_link`، وعند `e_phnum == 0xFFFF` (`PN_XNUM`) نقرأ العدد من `shdr[0].sh_info` — مع اشتراط `e_shoff >= 64` و`e_shentsize >= 64` داخل حدود الملف.
2. **تطابق محاذاة `PT_LOAD` على صفحة `4 KiB`:** نتحقق دائمًا من `p_offset % 0x1000 == p_vaddr % 0x1000` أيًا كانت `p_align` (فقيمتا `0` و`1` لا تُعفيان من محاذاة صفحة النظام)، وإذا كانت `p_align > 1` نتحقق أيضًا أنها قوة للعدد `2` وأن `p_offset % p_align == p_vaddr % p_align`.
3. **منع فيضان العناوين الافتراضية:** نتحقق عبر `p_vaddr.checked_add(p_memsz)` من عدم التفاف نطاق الذاكرة الافتراضية لأي شريحة.
4. **عزل صفحات `4 KiB` ومنع تداخل الترويسة:** نقرّب كل شريحة `PT_LOAD` غير فارغة إلى حدود صفحات `4 KiB` (`0x1000`) ونفرز النطاقات لرفض أي تداخل صفحي يكسر `W^X` بين شريحتين، كما نرفض أي تداخل بين الترويسة `[0..64)` وجدولَي `e_phoff` أو `e_shoff`.
5. **إعادة استخدام المخزن بأمان (`ClearOnDropVec`):** تتيح واجهات `parse_elf64_program_headers_into` إعادة استخدام `Vec<T>` مسبق الحجز عبر حارس RAII (`ClearOnDropVec<'a, T>` في `bounds.rs`) يُفرّغ المخزن عند الدخول ويُفرّغه تلقائيًا في `Drop` عند أي خطأ ما لم يُستدعَ `commit()` صراحةً، فيحفظ السعة (`capacity`) بصفر تخصيصات وبلا تسرّب حالة.

---

- حصّن محلّل **`ELF64`** بـ `#![forbid(unsafe_code)]` و `usize::try_from` و `checked_mul`/`checked_add` و `slice.get()` بلا أي تحويل مؤشرات خام، واعتمد على **`Program Headers` (`PT_LOAD`)** كرؤية التحميل الحقيقية مع فرض `W^X` وعزل صفحات `4 KiB`.
- حصّن كل **آلة بايت كود (`VM`)** بـ 6 سدود: **سقف وقود (`fuel`)**، **مكدس وذاكرة محدودة**، **صلاحيات Hostcall صريحة**، **تصنيف أخطاء مهيكل مع حسابات `checked_*` بلا `panic!`**، **اختبار `0 panics`**، و**التحقق السكوني من حدود أهداف القفز (`VerifiedProgram<'a>`)**.
- اربط محلّل `ELF64` وآلة البايت كود دائمًا باختبارات **`cargo-fuzz`** والاختبار التفاضلي (`oracles_elf64.rs`) لضمان ثابت `0 panics` قبل الإنتاج.

**المصادر:** [مواصفات ELF64 (TIS)](https://refspecs.linuxfoundation.org/elf/elf.pdf)، [High Assurance Rust](https://highassurance.rs/)، حزمتا [`object`](https://docs.rs/object/) و [`goblin`](https://docs.rs/goblin/) | **السابق:** [9.4 الاختبار العشوائي (`cargo-fuzz`) وتحصين سلسلة التوريد](04-fuzzing-and-supply-chain-hardening.md) | **التالي:** [10.1 البرمجة بدون مكتبة قياسية (`#![no_std]` و `alloc`)](../level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md) | **الدليل:** [دليل المستوى](./README.md)
