# 9.5 محلّلات الصيغ الثنائية المحصَّنة (`ELF`/`PE`) وآلات البايت كود الآمنة (`Bytecode VMs`)

تحليل ملفات تنفيذية غير موثوقة (**ELF** على Linux/Unix أو **PE/COFF** على Windows) أو تنفيذ بايت كود خارجي هما من أخطر أسطح الهجوم في أنظمة التشغيل والخدمات السحابية؛ في Rust نحصّن المحلّلات تحت **`#![forbid(unsafe_code)]`** بالتحليل **الصفري النسخ (`&'a [u8]`)** مع `usize::try_from` و `checked_mul`/`checked_add` و `slice.get()`.

ونحصّن **آلة البايت كود (Bytecode VM)** بستة سدود حتمية: **سقف وقود (`fuel`)**، **مكدس وذاكرة خطية محدودة السقف**، **استدعاءات مضيف قائمة على الصلاحيات (`Capability-Based Hostcalls`)**، **تصنيف أخطاء مهيكل بلا `panic!` مع حسابات `checked_*`**، **اختبار ثابت الصفر انهيار (`0 Panics`)**، و **التحقق السكوني من حدود أهداف القفز (`verify_jump_targets`)**.

**خريطة الدرس:** نبدأ بالتشريح الثنائي لملفات `ELF`/`PE` ومعمارية آلة البايت كود المحصَّنة، ثم نبني محلّل بيان برمجي ثنائي صفري النسخ (`FirmwareHeader`) وآلة بايت كود محدودة الوقود والذاكرة على 3 خطوات، ونختم بمقارنة الدفاعات والتحدي.

## 1. التشريح الثنائي على مستوى البايت (`Wire-Level Binary Anatomy`)

### أ. تشريح ترويسة `ELF64` (64 بايت) وجداول التحميل مقابل المقاطع

```text
ELF64 File (&'a [u8]):
+--------------------------------+-----+----------------------------------+
| ELF64 Header [0..64)           | ... | Program Headers Table            |
| Magic "\x7fELF", Class=2,      |     | [phoff..phoff + phentsize*phnum) |
| e_version=1, e_ehsize=64       |     | Guard: phoff >= 64, phentsize>=56|
+--------------------------------+-----+----------------------------------+
  ^                                      ^
  +--- overlap forbidden if phnum > 0 ---+  checked_mul + checked_add + get()
```

| الإزاحة (بايت) | الحقل | النوع | الدلالة الأمنية والتحقق الإجباري |
| --- | --- | --- | --- |
| `0..16` | `e_ident` | `[u8; 16]` | `0..4`: `\x7FELF`؛ `4`: `EI_CLASS` (`2` = 64-bit)؛ `5`: `EI_DATA` (`1` = LE، `2` = BE)؛ `6`: `EI_VERSION` (`1`) |
| `16..18` | `e_type` | `u16` | نوع الملف (`2` = `ET_EXEC`، `3` = `ET_DYN` PIE/SO، `1` = `ET_REL`) |
| `18..20` | `e_machine` | `u16` | المعمارية المستهدفة (`0x3E` = `x86_64`، `0xB7` = `AArch64`) |
| `20..24` | `e_version` | `u32` | نسخة ELF — تحقق إلزامي **`e_version == 1`** (`EV_CURRENT`)، متطابق مع `examples/level-09-crypto-pqc/src/binary_vm.rs` و`exercises/ex-09-constant-time/src/binary_vm.rs` |
| `24..32` | `e_entry` | `u64` | العنوان الافتراضي لنقطة الدخول (`Entry Point`) |
| `32..40` | `e_phoff` | `u64` | إزاحة **جدول ترويسات البرنامج (`Program Headers`)** في الملف |
| `40..48` | `e_shoff` | `u64` | إزاحة **جدول ترويسات المقاطع (`Section Headers`)** في الملف (قد يكون `0`!) |
| `48..52` | `e_flags` | `u32` | أعلام خاصة بالمعمارية (`Processor-Specific Flags`؛ غالبًا `0` على `x86_64`) |
| `52..54` | `e_ehsize` | `u16` | حجم ترويسة ELF نفسها بالبايت — تحقق إلزامي **`e_ehsize == 64`** في ELF64 (متطابق مع `binary_vm.rs` في الأمثلة والتمارين) |
| `54..58` | `e_phentsize`, `e_phnum` | `u16`, `u16` | حجم المدخل (`56` في ELF64) وعددها؛ افحص `e_phoff + e_phentsize * e_phnum` بـ `checked_*` |
| `58..62` | `e_shentsize`, `e_shnum` | `u16`, `u16` | حجم مدخل المقطع (`64` في ELF64) وعددها؛ عرضة لفيضان `u64` والتمويه |
| `62..64` | `e_shstrndx` | `u16` | فهرس مقطع أسماء المقاطع (`.shstrtab`)؛ يجب أن يساوي `0` (`SHN_UNDEF`) عند `e_shnum == 0`، وأن يكون `< e_shnum` عند `e_shnum > 0` |

#### الفخ الأمني الأخطر: **رؤية المحمّل (`Program Headers`) مقابل رؤية الرابط (`Section Headers`)**
- **نواة نظام التشغيل (`execve` / `ld.so`) لا تقرأ `Section Headers` إطلاقًا!** هي تعتمد حصريًا على **`Program Headers` (`PT_LOAD`)** لنسخ المقاطع إلى الذاكرة وتنفيذها.
- **لماذا تُخترق المحلّلات ومضادات الفيروسات التي تثق في `Section Headers`؟** يستطيع المهاجم إنتاج ملف ELF صالح 100% للتنفيذ مع `e_shoff = 0, e_shnum = 0` (تجريد كامل)، أو كتابة **جدول `Section Headers` مزيَّف أو متداخل** يُخفي الشيفرة الخبيثة داخل جزء من شريحة `PT_LOAD` لا يغطّيه أي Section معلَن؛ فيفحص المحلّل المقاطع السليمة فقط بينما تنفّذ النواة الشيفرة المخفية! **القاعدة الذهبية:** أي أداة تحليل أمني أو فحص برمجيات يجب أن تبني رؤيتها الأساسية على **`Program Headers`** أولًا.
- **ثوابت تحليل كل مدخل `Elf64_Phdr` (`56` بايت):**
  - `p_type` (`0..4`): يشمل **`PT_LOAD`** (`1`) للتحميل الفعلي، **`PT_GNU_STACK`** (`0x6474e551`) للتحقق من عدم قابلية المكدس للتنفيذ (`NX`)، و **`PT_GNU_RELRO`** (`0x6474e552`) لقفل جدول `GOT` للقراءة فقط بعد الربط.
  - `p_flags` (`4..8`): فرض سياسة **`W^X` (`Write XOR Execute`)** — رفض أي مقطع يجمع علمي الكتابة والتنفيذ معًا (`PF_W (0x2) | PF_X (0x1)`).
  - `p_offset` (`8..16`)، `p_filesz` (`32..40`)، `p_memsz` (`40..48`): شرط إجباري **`p_filesz <= p_memsz`** (حيث يُصفَّر الفرق `p_memsz - p_filesz` في الذاكرة كـ `.bss`)، مع التحقق عبر `p_offset.checked_add(p_filesz)` أن المقطع بأكمله داخل حدود الملف (مُطبَّق في `examples/level-09-crypto-pqc/src/binary_vm.rs`).

##### فحوصات الإنتاج الإضافية في `ELF64`

- **حدود مختبر `ELF64` الأساسي وفحوصات الإنتاج الإضافية:** يقتصر مختبر البداية في [`ex-09-constant-time/src/binary_vm.rs`](../exercises/ex-09-constant-time/src/binary_vm.rs) على التحقق من الترويسة (`e_version == 1`، `e_ehsize == 64`) وحدود جدول `Program Headers`؛ أما في محلّل ELF64 إنتاجي فيجب فرض أربعة فحوص إضافية:
  1. **فهرس جدول أسماء المقاطع:** فرض **`e_shstrndx == 0`** (`SHN_UNDEF`) عند `e_shnum == 0`، و **`e_shstrndx < e_shnum`** عند `e_shnum > 0` (ورفض أي قيمة غير صفرية بما فيها `0xFFFF` عند غياب دعم `SHN_XINDEX`) قبل فهرسة `.shstrtab`.
  2. **تطابق محاذاة `PT_LOAD` وتطابق صفحة 4 KiB الإلزامي:** التحقق دائمًا من **`p_offset % 0x1000 == p_vaddr % 0x1000`** أيًا كانت قيمة `p_align` (فقيمتا `0` و`1` تعفيان من المحاذاة الإضافية فحسب ولا تلغيان تطابق صفحة النظام الأساسي)، وعند كون `p_align > 1` نتحقق أيضًا من كونها قوة للعدد 2 ومن **`p_offset % p_align == p_vaddr % p_align`** لضمان إمكانية التعيين (`mmap`) بلا تعارض.
  3. **فيضان العناوين الافتراضية:** فحص **`p_vaddr.checked_add(p_memsz)`** لمنع التفاف نطاق الذاكرة الافتراضية للمقطع.
  4. **رفض تداخل صفحات `PT_LOAD` وتداخل الترويسة:**
     - قرّب كل نطاق `PT_LOAD` غير فارغ إلى حدود صفحات **4 KiB (`0x1000`)** `[page_start, page_end)` — **لا** إلى `p_align` (لأن ثنائيات `x86_64` الصالحة تستخدم غالبًا `p_align = 2 MiB` لشرائح منفصلة على مستوى 4 KiB، وتقريبها بـ `p_align` يولّد تداخلًا وهميًا أو فيضانًا عند `p_align = 1 << 63`).
     - افحص فيضان التقريب للأعلى وافرز النطاقات لرفض أي تداخل صفحي (لمنع تجاور `PF_R|PF_X` و`PF_R|PF_W` على الصفحة نفسها وكسر `W^X`)، وارفض `e_phoff < 64` عند `e_phnum > 0` و`e_shoff < 64` عند `e_shnum > 0`.

### ب. تشريح `PE/COFF` (Windows) وحماية الإزاحات المتسلسلة
يتكوّن ملف **PE** من سلسلة مؤشرات إزاحة متتابعة؛ أي كسر أو فيضان في حلقة واحدة يفتح ثغرة قراءة خارج الحدود أو هجوم **ملفات متعددة الوجوه (Polyglot Binaries)**:
1. **ترويسة DOS (`0..64`):** تبدأ بالبايتين السحريين `MZ` (`0..2`)، وتحتوي عند الإزاحة **`60..64` (`0x3C`)** الحقل **`e_lfanew` (`u32` Little-Endian)** الذي يشير إلى بداية ترويسات NT.
2. **توقيع NT (`e_lfanew .. e_lfanew + 4`):** يجب تحويل `e_lfanew` بـ `usize::try_from` ورفض **`e_lfanew < 64`** فورًا عند الدخول (`OverlappingHeaderRegion`) لمنع تداخل توقيع `PE\0\0` وترويسة COFF مع ترويسة DOS، ثم حساب النهاية بـ **`checked_add(4)`** والتحقق عبر `raw.get(off..end)? == b"PE\0\0"`.
3. **ترويسة COFF (`20` بايت بعد `PE\0\0`):** تحتوي `Machine` (`u16`)، و`NumberOfSections` (`u16` — يفرض محمّل Windows عمليًا سقفًا قدره **`<= 96`** مقطعًا؛ تقييده مبكرًا يمنع تضخم معالجة جداول وهمية)، و`SizeOfOptionalHeader` (`u16`).
4. **الترويسة الاختيارية (`Optional Header`):** طولها `SizeOfOptionalHeader` وتبدأ بـ `Magic` الذي يميّز بين **`PE32` (`0x010B`)** (32-bit، بحد أدنى **`>= 96`** بايت للجزء الثابت Standard + Windows-Specific) و **`PE32+` (`0x020B`)** (64-bit، بحد أدنى **`>= 112`** بايت) — وهو تمييز وفحص طول إلزاميان لأن `PE32+` يوسّع حقولًا مثل `ImageBase` و`SizeOfStackReserve` إلى `u64` ويزيل حقل `BaseOfData`، وأي طول أقصر يُرفض بـ `Truncated`.

#### جدول المقاطع وترجمة العنوان النسبي (`RVA`)

5. **جدول المقاطع (`Section Table`):** يبدأ مباشرة بعد الترويسة الاختيارية بطول `NumberOfSections × 40` بايت؛ لكل مقطع `PointerToRawData` و `SizeOfRawData` يجب فحصهما بـ `checked_add` والتأكد من بقاء جدول المقاطع وبياناته ضمن حدود الملف **دون أي تداخل مع ترويسات DOS/NT/COFF/Optional** (كما في ملفات PE المشوَّهة والـ Polyglots).
6. **ترجمة العنوان النسبي الافتراضي (`RVA`) إلى إزاحة الملف (`File Offset`):**
   - **حساب الحدّ القابل للتعيين (`mapped_size`):** للوصول إلى أي جدول داخل PE (مثل `Import/Export Directory`) من عنوانه `rva`، نحسب أولًا `mapped_size = if VirtualSize > 0 { VirtualSize.min(SizeOfRawData) } else { SizeOfRawData }` (لأن مقاطع COFF قد تضع `VirtualSize == 0` رغم احتوائها على بيانات خام، بينما يمنع `min` تعيين عناوين RVA داخل ذيل حشو محاذاة الملف `File-Alignment Padding`).
   - **فحص النطاق والإزاحة:** نحسب `end = VirtualAddress.checked_add(mapped_size)?` ونتحقق من `VirtualAddress <= rva && rva < end` قبل `PointerToRawData.checked_add(rva.checked_sub(VirtualAddress)?)?`.
   - **منطقة `.bss` المصفَّرة (`Zero-Fill`):** إذا كان `VirtualSize > SizeOfRawData` ووقع `rva` بينهما، فهذه منطقة **`.bss` مُصفَّرة عند التحميل** لا وجود لبايتاتها في الملف، ويجب عدم قراءتها من شريحة الملف أبدًا.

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
   - **الحل الجذري وتوسيع مدى القفز:** نفرض سقفًا صريحًا **`MAX_CODE_LEN = 4096`** في بداية التحقق (`CodeTooLarge`)، ونستبدل متجهات الكومة بمصفوفتي مكدس ثابتتين **`[bool; 256]`** بصفر تخصيصات لأن معامل القفز `u8` يقع حتمًا ضمن `0..=255` (مع فحص عرض التعليمات والبتر عبر كامل الشريحة حتى `MAX_CODE_LEN`). وللبرامج التي تحتاج أهداف قفز أبعد من `255` يلزم توسيع معامل القفز إلى **`u16`** (عنوان مطلق) أو **`i32`** (إزاحة نسبية مفحوصة بـ `checked_add_signed`).
   - **فخ `i64::MIN / -1` (`#DE` / `SIGFPE`):** على معماريات `x86_64`، تُطلق تعليمة العتاد `idiv` استثناء **`#DE` (`SIGFPE`)** ليس عند القسمة على `0` فحسب، بل أيضًا عند `i64::MIN / -1` لأن الناتج `+2^63` يفيض عن `i64::MAX`! وفي Rust تُحدث `a / b` انهيار `panic!`؛ لذا نفصل الحالتين صراحةً: `if b == 0 { return Err(VmError::DivisionByZero); }` ثم `a.checked_div(b).ok_or(VmError::IntOverflow)?` (مُطبَّقان بالكامل في `examples/level-09-crypto-pqc/src/binary_vm.rs`).

---

## مثال عملي متدرّج: محلّل بيان ثنائي صفري النسخ (`FirmwareHeader`) وآلة البايت كود المحصَّنة في 3 خطوات

نفصل التطبيق العملي إلى ثلاث وحدات مستقلة قابلة للتشغيل تحت `#![forbid(unsafe_code)]`: محلّل ترويسة بيان برمجي (`FirmwareHeader`) وحدود جدول مقاطعه، ومدقّق أهداف القفز السكوني، ثم حلقة تنفيذ آلة البايت كود المحصَّنة.

### الخطوة 1: محلّل بيان ثنائي صفري النسخ (`FirmwareHeader` + حدود جدول المقاطع)

يتحقّق هذا المحلّل من ترويسة بيان برمجي بطول ثابت `32` بايت (`FWv2`)، وترتيب البايتات، وإصدار المخطط (`schema == 2`)، وطول الترويسة المعلَن (`header_len == 32`)، ثم يفحص حدود جدول المقاطع بـ `checked_mul` و`checked_add` و`usize::try_from` و`raw.get` دون أي نسخ أو `panic!` — وهي نفس الآليات التي ستطبّقها باستقلالية على `ELF64` في المختبر:

```rust
#![forbid(unsafe_code)]

const MANIFEST_HEADER_LEN: usize = 32;
const MIN_SEGMENT_DESC_LEN: u16 = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByteOrder { Little, Big }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FirmwareHeader {
    order: ByteOrder, flags: u16, board_id: u16, crc32: u32,
    seg_table_off: u64, seg_desc_size: u16, seg_count: u16, load_base: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ManifestError {
    Truncated, BadMagic, UnsupportedByteOrder(u8),
    UnsupportedSchema(u8), InvalidHeaderLen(u16), InvalidSegmentTable,
}

fn parse_firmware_manifest(raw: &[u8]) -> Result<FirmwareHeader, ManifestError> {
    let hdr = raw.get(..MANIFEST_HEADER_LEN).ok_or(ManifestError::Truncated)?;
    if &hdr[0..4] != b"FWv2" { return Err(ManifestError::BadMagic); }
    let order = match hdr[4] {
        1 => ByteOrder::Little,
        2 => ByteOrder::Big,
        other => return Err(ManifestError::UnsupportedByteOrder(other)),
    };
    if hdr[5] != 2 { return Err(ManifestError::UnsupportedSchema(hdr[5])); }

    let read_u16 = |b: [u8; 2]| if order == ByteOrder::Little { u16::from_le_bytes(b) } else { u16::from_be_bytes(b) };
    let read_u32 = |b: [u8; 4]| if order == ByteOrder::Little { u32::from_le_bytes(b) } else { u32::from_be_bytes(b) };
    let read_u64 = |b: [u8; 8]| if order == ByteOrder::Little { u64::from_le_bytes(b) } else { u64::from_be_bytes(b) };

    let flags = read_u16(hdr[6..8].try_into().map_err(|_| ManifestError::Truncated)?);
    let header_len = read_u16(hdr[8..10].try_into().map_err(|_| ManifestError::Truncated)?);
    if usize::from(header_len) != MANIFEST_HEADER_LEN { return Err(ManifestError::InvalidHeaderLen(header_len)); }
    let board_id = read_u16(hdr[10..12].try_into().map_err(|_| ManifestError::Truncated)?);
    let crc32 = read_u32(hdr[12..16].try_into().map_err(|_| ManifestError::Truncated)?);
    let seg_table_off = read_u64(hdr[16..24].try_into().map_err(|_| ManifestError::Truncated)?);
    let seg_desc_size = read_u16(hdr[24..26].try_into().map_err(|_| ManifestError::Truncated)?);
    let seg_count = read_u16(hdr[26..28].try_into().map_err(|_| ManifestError::Truncated)?);
    let load_base = read_u32(hdr[28..32].try_into().map_err(|_| ManifestError::Truncated)?);

    // التحقق من عدم تداخل جدول المقاطع مع الترويسة ومن حدوده بحسابات checked_*
    if seg_count > 0 {
        let min_off = u64::try_from(MANIFEST_HEADER_LEN).map_err(|_| ManifestError::InvalidSegmentTable)?;
        if seg_table_off < min_off || seg_desc_size < MIN_SEGMENT_DESC_LEN { return Err(ManifestError::InvalidSegmentTable); }
        let table_bytes = u64::from(seg_desc_size).checked_mul(u64::from(seg_count)).ok_or(ManifestError::InvalidSegmentTable)?;
        let table_end = seg_table_off.checked_add(table_bytes).ok_or(ManifestError::InvalidSegmentTable)?;
        let start = usize::try_from(seg_table_off).map_err(|_| ManifestError::InvalidSegmentTable)?;
        let end = usize::try_from(table_end).map_err(|_| ManifestError::InvalidSegmentTable)?;
        raw.get(start..end).ok_or(ManifestError::InvalidSegmentTable)?;
    }

    Ok(FirmwareHeader { order, flags, board_id, crc32, seg_table_off, seg_desc_size, seg_count, load_base })
}

fn main() {
    let mut img = [0u8; 80];
    img[0..4].copy_from_slice(b"FWv2");
    img[4] = 1; img[5] = 2; // Little-Endian, Schema v2
    img[6..8].copy_from_slice(&0x0003u16.to_le_bytes());       // flags
    img[8..10].copy_from_slice(&32u16.to_le_bytes());          // header_len = 32
    img[10..12].copy_from_slice(&0x04A1u16.to_le_bytes());     // board_id
    img[12..16].copy_from_slice(&0x9E37_79B9u32.to_le_bytes());
    img[16..24].copy_from_slice(&32u64.to_le_bytes());         // seg_table_off = 32
    img[24..26].copy_from_slice(&24u16.to_le_bytes());         // seg_desc_size = 24
    img[26..28].copy_from_slice(&2u16.to_le_bytes());          // seg_count = 2 (48B)
    img[28..32].copy_from_slice(&0x0800_0000u32.to_le_bytes());

    let parsed = parse_firmware_manifest(&img).expect("valid firmware manifest");
    assert_eq!((parsed.order, parsed.flags, parsed.board_id, parsed.crc32, parsed.load_base), (ByteOrder::Little, 0x0003, 0x04A1, 0x9E37_79B9, 0x0800_0000));
    assert_eq!((parsed.seg_table_off, parsed.seg_desc_size, parsed.seg_count), (32, 24, 2));
    assert_eq!(parse_firmware_manifest(&img[..70]), Err(ManifestError::InvalidSegmentTable));
    let mut overlap = img;
    overlap[16..24].copy_from_slice(&16u64.to_le_bytes()); // seg_table_off < 32 يتداخل مع الترويسة
    assert_eq!(parse_firmware_manifest(&overlap), Err(ManifestError::InvalidSegmentTable));
    let mut overflow = img;
    overflow[16..24].copy_from_slice(&u64::MAX.to_le_bytes()); // فيضان عند checked_add
    assert_eq!(parse_firmware_manifest(&overflow), Err(ManifestError::InvalidSegmentTable));
    println!("Firmware manifest verified: {parsed:?}");
}
```

### تفكيك صياغة Rust في محلّل `FirmwareHeader` (`get(..32)`، `checked_mul`/`checked_add`، و `usize::try_from`)

- **`let hdr = raw.get(..MANIFEST_HEADER_LEN).ok_or(ManifestError::Truncated)?;`:** الفهرسة عبر `raw[..32]` تُحدث `panic!` إذا كان الملف أقصر من 32 بايت؛ أما `get(..32)` فتُرجع `Option<&[u8]>` ويحوّلها `ok_or(...)` إلى خطأ مهيكَل بأمان.
- **`hdr[16..24].try_into().map_err(...)?`:** المترجم يستنتج النوع المستهدف `[u8; 8]` من معامل `read_u64`، فتستدعي `try_into()` سمة `TryFrom<&[u8]>` وتُرجع نتيجة مفحوصة الطول دون `panic!`.
- **`u64::from(seg_desc_size).checked_mul(...)` + `usize::try_from(table_end)`:** التحويل `as usize` يقتطع البتّات العليا صمتًا على الأنظمة 32-bit؛ لذا نُجري الضرب والجمع المفحوصين في `u64` ثم نحول بـ `usize::try_from` التي ترفض أي إزاحة تتجاوز فضاء عناوين المعمارية.

### الخطوة 2: المدقّق السكوني لحدود أهداف القفز (`verify_jump_targets`) بصفر تخصيصات

قبل تشغيل أي بايت كود (وقبل احتساب الوقود)، يفرض المدقّق سقف **`MAX_CODE_LEN = 4096`** أولًا ثم يمسح البرنامج مرة واحدة باستخدام مصفوفتي مكدس **`[bool; 256]`** فقط — بلا أي تخصيص على الكومة — لرفض البرامج الضخمة أو التعليمات المبتورة أو أهداف القفز التي تهبط وسط معامل تعليمة أخرى:

```rust
#![forbid(unsafe_code)]

const MAX_CODE_LEN: usize = 4096;
const OP_HALT: u8 = 0; const OP_PUSH_U8: u8 = 1; const OP_ADD: u8 = 2; const OP_PUSH_I64: u8 = 3;
const OP_SUB: u8 = 4; const OP_MUL: u8 = 5; const OP_JMP: u8 = 6; const OP_STORE: u8 = 7;
const OP_LOAD: u8 = 8; const OP_HOST_EMIT: u8 = 9; const OP_JZ: u8 = 10; const OP_JNZ: u8 = 11; const OP_DIV: u8 = 12;

#[derive(Debug, PartialEq, Eq)]
enum VmError { CodeTooLarge, BadOpcode, InvalidJumpTarget }

fn verify_jump_targets(code: &[u8]) -> Result<(), VmError> {
    if code.len() > MAX_CODE_LEN { return Err(VmError::CodeTooLarge); }
    let mut valid_offsets = [false; 256];
    let mut jump_targets = [false; 256];
    let mut ip = 0usize;

    while let Some(&op) = code.get(ip) {
        if let Some(slot) = valid_offsets.get_mut(ip) { *slot = true; }
        let width = match op {
            OP_HALT | OP_ADD | OP_SUB | OP_MUL | OP_DIV | OP_HOST_EMIT => 1,
            OP_PUSH_U8 | OP_STORE | OP_LOAD => 2,
            OP_JMP | OP_JZ | OP_JNZ => {
                let target_idx = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
                let target = usize::from(*code.get(target_idx).ok_or(VmError::BadOpcode)?);
                jump_targets[target] = true;
                2
            }
            OP_PUSH_I64 => 9,
            _ => return Err(VmError::BadOpcode),
        };
        let next = ip.checked_add(width).ok_or(VmError::BadOpcode)?;
        if next > code.len() { return Err(VmError::BadOpcode); }
        ip = next;
    }

    for (target, &referenced) in jump_targets.iter().enumerate() {
        if referenced && !valid_offsets[target] { return Err(VmError::InvalidJumpTarget); }
    }
    Ok(())
}

fn main() {
    assert_eq!(verify_jump_targets(&[OP_JMP, 4, OP_PUSH_U8, 99, OP_PUSH_U8, 42, OP_HALT]), Ok(()));
    assert_eq!(verify_jump_targets(&[OP_JMP, 99]), Err(VmError::InvalidJumpTarget));
    // رفض القفز إلى الإزاحة 1 لأنها بايت المعامل داخل OP_PUSH_U8 وليست بداية تعليمة!
    assert_eq!(verify_jump_targets(&[OP_PUSH_U8, 0, OP_JMP, 1, OP_HALT]), Err(VmError::InvalidJumpTarget));
    assert_eq!(verify_jump_targets(&[OP_PUSH_U8]), Err(VmError::BadOpcode));
    // سدّ ما قبل الوقود: رفض أي برنامج يتجاوز MAX_CODE_LEN فورًا وبصفر تخصيصات
    assert_eq!(verify_jump_targets(&vec![OP_HALT; MAX_CODE_LEN]), Ok(()));
    assert_eq!(verify_jump_targets(&vec![OP_HALT; MAX_CODE_LEN + 1]), Err(VmError::CodeTooLarge));
    println!("static jump-target verifier passed");
}
```

### الخطوة 3: حلقة تنفيذ آلة البايت كود المحصَّنة (`run_vm`: الوقود، السقوف، الصلاحيات، وصفر انهيار)

**نقطة فحص بين المدقّق السكوني وحلقة التنفيذ:**
- **صفر تخصيصات قبل الوقود (`[bool; 256]` على المكدّس):** رفض البرامج الأكبر من `MAX_CODE_LEN` أو القفزات الهابطة وسط معامل تعليمة (مثل الإزاحة `1` داخل `OP_PUSH_U8`) يحدث قبل تخصيص أي مكدّس تنفيذ أو خصم وقود.
- **مصفوفة السدود التشغيلية داخل `run_vm`:** نضيف فوق التحقق السكوني أربع طبقات دفاعية: عدّاد وقود (`checked_sub(1)`) ضد الحلقات اللانهائية، سقوف `MAX_STACK`/`MAX_MEM`/`MAX_EMIT`، حسابات `checked_add`/`checked_sub` بلا فيضان، وقناع الصلاحية `CAP_EMIT` لمنع السلطة المحيطة.
- **المرجع التنفيذي الكامل:** تجد محلّل `ELF64`/`PE` وآلة البايت كود واختبارات التراجع في [`examples/level-09-crypto-pqc/src/binary_vm.rs`](../examples/level-09-crypto-pqc/src/binary_vm.rs).

```rust
#![forbid(unsafe_code)]

const MAX_CODE_LEN: usize = 4096; const CAP_EMIT: u32 = 1 << 0;
const OP_HALT: u8 = 0; const OP_PUSH_U8: u8 = 1; const OP_ADD: u8 = 2; const OP_PUSH_I64: u8 = 3; const OP_SUB: u8 = 4; const OP_MUL: u8 = 5;
const OP_JMP: u8 = 6; const OP_STORE: u8 = 7; const OP_LOAD: u8 = 8; const OP_HOST_EMIT: u8 = 9; const OP_JZ: u8 = 10; const OP_JNZ: u8 = 11; const OP_DIV: u8 = 12;

#[derive(Debug, PartialEq, Eq)]
enum VmError {
    CodeTooLarge, OutOfFuel, StackOverflow, StackUnderflow, MemoryOutOfBounds,
    IntOverflow, DivisionByZero, CapabilityDenied, OutputLimitExceeded, BadOpcode, InvalidJumpTarget, MissingHalt,
}

fn verify_jump_targets(code: &[u8]) -> Result<(), VmError> {
    if code.len() > MAX_CODE_LEN { return Err(VmError::CodeTooLarge); }
    let (mut valid, mut targets, mut ip) = ([false; 256], [false; 256], 0usize);
    while let Some(&op) = code.get(ip) {
        if let Some(slot) = valid.get_mut(ip) { *slot = true; }
        let width = match op {
            OP_HALT | OP_ADD | OP_SUB | OP_MUL | OP_DIV | OP_HOST_EMIT => 1,
            OP_PUSH_U8 | OP_STORE | OP_LOAD => 2,
            OP_JMP | OP_JZ | OP_JNZ => { targets[usize::from(*code.get(ip.checked_add(1).ok_or(VmError::BadOpcode)?).ok_or(VmError::BadOpcode)?)] = true; 2 }
            OP_PUSH_I64 => 9,
            _ => return Err(VmError::BadOpcode),
        };
        ip = ip.checked_add(width).filter(|&n| n <= code.len()).ok_or(VmError::BadOpcode)?;
    }
    if targets.iter().enumerate().any(|(t, &r)| r && !valid[t]) { Err(VmError::InvalidJumpTarget) } else { Ok(()) }
}

fn run_vm(code: &[u8], mut fuel: u32, caps: u32) -> Result<(i64, Vec<i64>), VmError> {
    verify_jump_targets(code)?;
    const MAX_STACK: usize = 64; const MAX_MEM: usize = 16; const MAX_EMIT: usize = 16;
    let (mut stack, mut mem, mut emitted, mut ip) = (Vec::<i64>::new(), [0i64; MAX_MEM], Vec::new(), 0usize);
    while let Some(&op) = code.get(ip) {
        fuel = fuel.checked_sub(1).ok_or(VmError::OutOfFuel)?; // سدّ ضد DoS بالحلقات اللانهائية
        let next_ip = |d: usize| ip.checked_add(d).ok_or(VmError::BadOpcode);
        match op {
            OP_HALT => return Ok((stack.pop().ok_or(VmError::StackUnderflow)?, emitted)),
            OP_PUSH_U8 => {
                if stack.len() >= MAX_STACK { return Err(VmError::StackOverflow); }
                stack.push(i64::from(*code.get(next_ip(1)?).ok_or(VmError::BadOpcode)?)); ip = next_ip(2)?;
            }
            OP_PUSH_I64 => {
                if stack.len() >= MAX_STACK { return Err(VmError::StackOverflow); }
                let (s, e) = (next_ip(1)?, next_ip(9)?);
                let bytes: [u8; 8] = code.get(s..e).ok_or(VmError::BadOpcode)?.try_into().map_err(|_| VmError::BadOpcode)?;
                stack.push(i64::from_le_bytes(bytes)); ip = e;
            }
            OP_ADD | OP_SUB | OP_MUL | OP_DIV => {
                let (b, a) = (stack.pop().ok_or(VmError::StackUnderflow)?, stack.pop().ok_or(VmError::StackUnderflow)?);
                if op == OP_DIV && b == 0 { return Err(VmError::DivisionByZero); }
                let res = match op { OP_ADD => a.checked_add(b), OP_SUB => a.checked_sub(b), OP_MUL => a.checked_mul(b), _ => a.checked_div(b) };
                stack.push(res.ok_or(VmError::IntOverflow)?); ip = next_ip(1)?; // يلتقط فخ i64::MIN / -1
            }
            OP_STORE => {
                let (slot, val) = (usize::from(*code.get(next_ip(1)?).ok_or(VmError::BadOpcode)?), stack.pop().ok_or(VmError::StackUnderflow)?);
                *mem.get_mut(slot).ok_or(VmError::MemoryOutOfBounds)? = val; ip = next_ip(2)?;
            }
            OP_LOAD => {
                if stack.len() >= MAX_STACK { return Err(VmError::StackOverflow); }
                stack.push(*mem.get(usize::from(*code.get(next_ip(1)?).ok_or(VmError::BadOpcode)?)).ok_or(VmError::MemoryOutOfBounds)?); ip = next_ip(2)?;
            }
            OP_HOST_EMIT => {
                if (caps & CAP_EMIT) == 0 { return Err(VmError::CapabilityDenied); } // لا سلطة محيطة
                let val = stack.pop().ok_or(VmError::StackUnderflow)?;
                if emitted.len() >= MAX_EMIT { return Err(VmError::OutputLimitExceeded); }
                emitted.push(val); ip = next_ip(1)?;
            }
            OP_JMP | OP_JZ | OP_JNZ => {
                let target = usize::from(*code.get(next_ip(1)?).ok_or(VmError::BadOpcode)?);
                if target >= code.len() { return Err(VmError::InvalidJumpTarget); }
                ip = if op == OP_JMP || { let c = stack.pop().ok_or(VmError::StackUnderflow)?; (op == OP_JZ && c == 0) || (op == OP_JNZ && c != 0) } { target } else { next_ip(2)? };
            }
            _ => return Err(VmError::BadOpcode),
        }
    }
    Err(VmError::MissingHalt)
}

fn main() {
    let prog = [OP_PUSH_U8, 10, OP_PUSH_U8, 32, OP_ADD, OP_STORE, 0, OP_LOAD, 0, OP_HOST_EMIT, OP_LOAD, 0, OP_HALT];
    assert_eq!((run_vm(&prog, 100, 0), run_vm(&prog, 100, CAP_EMIT)), (Err(VmError::CapabilityDenied), Ok((42, vec![42]))));
    assert_eq!((run_vm(&[OP_PUSH_U8, 6, OP_PUSH_U8, 7, OP_MUL, OP_HALT], 10, 0), run_vm(&[OP_PUSH_U8, 84, OP_PUSH_U8, 2, OP_DIV, OP_HALT], 10, 0)), (Ok((42, vec![])), Ok((42, vec![]))));
    assert_eq!(run_vm(&[OP_PUSH_U8, 10, OP_PUSH_U8, 0, OP_DIV, OP_HALT], 10, 0), Err(VmError::DivisionByZero));
    let min_div: Vec<u8> = [OP_PUSH_I64].into_iter().chain(i64::MIN.to_le_bytes()).chain([OP_PUSH_I64]).chain((-1i64).to_le_bytes()).chain([OP_DIV, OP_HALT]).collect();
    assert_eq!(run_vm(&min_div, 10, 0), Err(VmError::IntOverflow));
    assert_eq!((run_vm(&[OP_JMP, 4, OP_PUSH_U8, 99, OP_PUSH_U8, 42, OP_HALT], 10, 0), run_vm(&[OP_PUSH_U8, 0, OP_JZ, 6, OP_PUSH_U8, 1, OP_PUSH_U8, 7, OP_HALT], 10, 0)), (Ok((42, vec![])), Ok((7, vec![]))));
    let loop_sum = [OP_PUSH_U8, 5, OP_STORE, 0, OP_PUSH_U8, 0, OP_STORE, 1, OP_LOAD, 1, OP_LOAD, 0, OP_ADD, OP_STORE, 1, OP_LOAD, 0, OP_PUSH_U8, 1, OP_SUB, OP_STORE, 0, OP_LOAD, 0, OP_JNZ, 8, OP_LOAD, 1, OP_HALT];
    assert_eq!(run_vm(&loop_sum, 200, 0), Ok((15, vec![])));
    assert_eq!((run_vm(&[OP_PUSH_U8, 0, OP_JMP, 1, OP_HALT], 10, 0), run_vm(&[OP_JMP, 99], 10, 0)), (Err(VmError::InvalidJumpTarget), Err(VmError::InvalidJumpTarget)));
    assert_eq!((run_vm(&[], 10, 0), run_vm(&vec![OP_HALT; MAX_CODE_LEN + 1], 0, 0), run_vm(&[OP_JMP, 0], 50, 0)), (Err(VmError::MissingHalt), Err(VmError::CodeTooLarge), Err(VmError::OutOfFuel)));
    let mut flood: Vec<u8> = (0..17).flat_map(|_| [OP_PUSH_U8, 7, OP_HOST_EMIT]).collect(); flood.push(OP_HALT);
    assert_eq!(run_vm(&flood, 100, CAP_EMIT), Err(VmError::OutputLimitExceeded));
    for malformed in [&[][..], &[OP_PUSH_U8], &[OP_PUSH_I64, 1, 2], &[OP_STORE, 99], &[OP_LOAD, 200], &[255, 255]] { assert!(run_vm(malformed, 10, CAP_EMIT).is_err()); }
    println!("VM verified: Ok(42), loop_sum=15, all traps enforced");
}
```

### تفكيك صياغة Rust في آلة البايت كود (`while let Some(&op)` و `*mem.get_mut(slot)`)

- **`while let Some(&op) = code.get(ip)`:** حلقة مطابقة نمط تخرج نظيفًا عند وصول `ip` لنهاية البايت كود دون فحص `ip < code.len()` ثم فهرسة مزدوجة، ويفك `&op` المرجع `&u8` إلى بايت `u8`.
- **`*mem.get_mut(slot).ok_or(VmError::MemoryOutOfBounds)? = val;`:** يُرجع `get_mut(slot)` القيمة `Option<&mut i64>`؛ بعد تحويل `None` إلى خطأ مهيكل عبر `ok_or(...)?`، يكتب `*` القيمة الجديدة مباشرةً في الخانة المفحوصة بلا أي `unsafe`.

- **تطبيق عملي قابل للتشغيل:** استعرض محلّلات `ELF64`/`PE` الصفرية النسخ وآلة البايت كود المحصَّنة وأهداف التراجع العشوائي تحت `#![forbid(unsafe_code)]` في [`src/binary_vm.rs`](../examples/level-09-crypto-pqc/src/binary_vm.rs) ضمن [`level-09-crypto-pqc`](../examples/level-09-crypto-pqc/) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `parse_elf64_magic_and_class` (فحص حدود `Program Headers` عبر `checked_mul`/`checked_add`/`usize::try_from`) و`Vm::exec_bounded` (سقف وقود ومكدس و`checked_add`/`checked_sub` بلا `panic!`) بصفر تبعيات في [`ex-09-constant-time/src/binary_vm.rs`](../exercises/ex-09-constant-time/src/binary_vm.rs) (راجع [`exercises/README.md`](../exercises/README.md)) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

### خطأ قريب (Near-Miss)

```rust
// ❌ محاولة فهرسة شريحة &[u8] مباشرةً بإزاحة u64 مقروءة من ترويسة ELF/PE
fn read_section(file: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let end = offset + size;
    file.get(offset..end) // خطأ ترجمة E0277: فهارس الشرائح يجب أن تكون usize وليست u64!
}

fn main() {}
```

**لماذا يفشل؟** تحويل `u64` إلى `usize` بـ `as usize` خطير على الأنظمة 32-bit لأنه يقتطع البتات العليا (**Integer Truncation**)؛ الصواب هو التحويل الآمن **`usize::try_from(offset).ok()?`** ثم **`start.checked_add(len)?`** قبل `file.get(start..end)`.

## مقارنة هياكل الصيغ التنفيذية ودفاعات الـ VM

| المكوّن | التوقيع السحري (Magic) والخطر الأكبر | التحصين الإجباري في Rust |
| --- | --- | --- |
| **ELF (Linux/Unix)** | `\x7FELF`؛ جداول المقاطع (`e_shoff + e_shentsize * e_shnum`) عرضة لفيضان `u64` والتمويه عن `Program Headers` | اعتمد `Program Headers` أولًا + `checked_mul` + `checked_add` + `usize::try_from` + `slice.get()` |
| **PE (Windows)** | `MZ` ثم مؤشر `e_lfanew` إلى `PE\0\0`؛ إزاحة `e_lfanew` أو مقاطع Section Table قد تشير خارج الملف أو تتداخل | فحص `e_lfanew` بـ `checked_add(4)` ثم `get(off..end)` دون أي فهرسة مباشرة، وفحص كل `PointerToRawData + SizeOfRawData` |
| **آلة البايت كود (VM)** | حلقات لا نهائية، تعمّق المكدس، تجاوز الذاكرة، استغلال استدعاءات المضيف، وفيضان حسابي | **`fuel`** + **`MAX_STACK` / `MAX_MEM`** + **صلاحيات Hostcall صريحة** + `checked_*` + `code.get(ip)` |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نرفض `unsafe` وتحويل المؤشرات (`*(ptr as *const ElfHeader)`) في المحلّلات الأمنية؟** لأن الملف الخارجي قد يكون غير محاذٍ في الذاكرة (Unaligned) أو يحتوي بتّات غير صالحة لأنواع `enum`/`bool` — وهذا **سلوك غير معرّف (UB) فوري**! القراءة الصريحة بـ `from_le_bytes` يختصرها LLVM إلى تعليمة حمل واحدة، وهي آمنة 100% تحت `#![forbid(unsafe_code)]`.
- **متى تتوقف آلة البايت كود عن كفايتها كعزل أمني؟** العزل على مستوى المفسّر يحمي من أخطاء الذاكرة والـ DoS المنطقي، لكنه لا يمنع هجمات القنوات الجانبية على مستوى العتاد (مثل Spectre عند استخدام JIT)؛ للملفات غير الموثوقة عالية الخطورة أضف طبقة عزل نظام تشغيل (`seccomp-bpf` / حاويات / عمليات منفصلة).
- **متى تستخدم مكتبة جاهزة؟** لتحليل ELF/PE/Mach-O كامل في الإنتاج استخدم حزمًا مدقَّقة ومفحوصة بـ Fuzzing مثل **`object`** أو **`goblin`**، مع فرض سقف لحجم الملف قبل التمرير.

## خطأ شائع

> **الخطأ:** حساب `let end = offset as usize + size as usize;` عند قراءة مقطع من ملف ELF أو PE، أو فحص `Section Headers` فقط في ملف ELF وتجاهل `Program Headers`.
> **التصحيح:** التحويل بـ `as` يقتطع الأرقام الكبيرة صمتًا، والجمع العادي يفيض في `release`؛ اكتب دائمًا `let start = usize::try_from(offset).ok()?; let len = usize::try_from(size).ok()?; let end = start.checked_add(len)?;`، واعتمد في ELF على **`Program Headers` (`PT_LOAD`)** لأنها الرؤية الفعلية التي تحمّلها نواة النظام.

## توقّع النتيجة

ما نتيجة تشغيل `run_vm` على البرنامج `[1, 255, 1, 1, 2, 0]` إذا كان الوقود `fuel = 2` فقط؟

```rust
fn check_fuel(steps_needed: u32, fuel: u32) -> Result<u32, &'static str> {
    fuel.checked_sub(steps_needed).ok_or("OutOfFuel")
}

fn main() {
    println!("fuel=2 -> {:?} | fuel=4 -> {:?}", check_fuel(4, 2), check_fuel(4, 4));
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`fuel=2 -> Err("OutOfFuel") | fuel=4 -> Ok(0)`**.
البرنامج يحتاج 4 تعليمات (`Push`, `Push`, `Add`, `Halt`)؛ لذا يوقفه سدّ الوقود (`fuel=2`) فورًا عند التعليمة الثالثة قبل استنزاف المعالج.

</details>

## تحدي

اكتب دالة `parse_pe_coff_summary(raw: &[u8]) -> Option<(usize, u16, u16)>` محصَّنة بـ `#![forbid(unsafe_code)]`:
1. تتحقق من وجود `b"MZ"` في البايتين `0..2`.
2. تقرأ `e_lfanew` (`u32` Little-Endian) من البايتات `60..64`، وترفض أي تداخل مع ترويسة DOS (`e_lfanew < 64`)، ثم تتحقق بـ `usize::try_from` و `checked_add(4)` أن البايتات عند `e_lfanew` هي `b"PE\0\0"`.
3. تقرأ من ترويسة **COFF** (الـ 20 بايت التالية مباشرة بعد `PE\0\0`) حقلي `Machine` (`u16` عند الإزاحة `+0..+2`) و `NumberOfSections` (`u16` عند الإزاحة `+2..+4`)، وتعيد `(pe_off, machine, num_sections)`.

اختبرها في `main` على ملف PE مصغّر صالح، وعلى ملف مقطوع عند `..64` للتأكد من عودة `None` بلا `panic!`.

<details>
<summary>الحل المقترح</summary>

```rust
#![forbid(unsafe_code)]

fn parse_pe_coff_summary(raw: &[u8]) -> Option<(usize, u16, u16)> {
    if raw.get(0..2)? != b"MZ" { return None; }
    let off_bytes: [u8; 4] = raw.get(60..64)?.try_into().ok()?;
    let pe_off = usize::try_from(u32::from_le_bytes(off_bytes)).ok()?;
    if pe_off < 64 { return None; } // منع تداخل توقيع PE مع ترويسة DOS
    let pe_end = pe_off.checked_add(4)?;
    if raw.get(pe_off..pe_end)? != b"PE\0\0" {
        return None;
    }
    let coff_end = pe_end.checked_add(20)?; // ترويسة COFF = 20 بايت
    let coff = raw.get(pe_end..coff_end)?;
    let machine = u16::from_le_bytes(coff[0..2].try_into().ok()?);
    let num_sections = u16::from_le_bytes(coff[2..4].try_into().ok()?);
    Some((pe_off, machine, num_sections))
}

fn main() {
    let mut pe = vec![0u8; 128];
    pe[0..2].copy_from_slice(b"MZ");
    pe[60..64].copy_from_slice(&80u32.to_le_bytes());
    pe[80..84].copy_from_slice(b"PE\0\0");
    pe[84..86].copy_from_slice(&0x8664u16.to_le_bytes()); // IMAGE_FILE_MACHINE_AMD64
    pe[86..88].copy_from_slice(&5u16.to_le_bytes());      // 5 sections

    assert_eq!(parse_pe_coff_summary(&pe), Some((80, 0x8664, 5)));
    assert_eq!(parse_pe_coff_summary(&pe[..64]), None); // إزاحة خارج الملف -> None بلا panic
    assert_eq!(parse_pe_coff_summary(&pe[..90]), None); // ترويسة COFF مقطوعة -> None بلا panic
    println!("PE/COFF summary verified: {:?}", parse_pe_coff_summary(&pe));
}
```

</details>

---

- حصّن محلّلات **ELF/PE** بـ `#![forbid(unsafe_code)]` و `usize::try_from` و `checked_mul`/`checked_add` و `slice.get()` بلا أي تحويل مؤشرات خام، واعتمد في ELF على **`Program Headers`** كرؤية التحميل الحقيقية.
- حصّن كل **آلة بايت كود (VM)** بـ 6 سدود: **سقف وقود (`fuel`)**، **مكدس وذاكرة محدودة**، **صلاحيات Hostcall صريحة**، **تصنيف أخطاء مهيكل مع حسابات `checked_*` بلا `panic!`**، **اختبار `0 panics`**، و**التحقق السكوني من حدود أهداف القفز (`verify_jump_targets`)**.
- اربط محلّلات الملفات والـ VMs دائمًا باختبارات **`cargo-fuzz`** والاختبار التفاضلي لضمان ثابت `0 panics` قبل الإنتاج.

**المصادر:** [مواصفات ELF64 (TIS)](https://refspecs.linuxfoundation.org/elf/elf.pdf)، [Microsoft PE/COFF Format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)، [High Assurance Rust](https://highassurance.rs/)، حزمتا [`object`](https://docs.rs/object/) و [`goblin`](https://docs.rs/goblin/) | **السابق:** [9.4 الاختبار العشوائي (`cargo-fuzz`) وتحصين سلسلة التوريد](04-fuzzing-and-supply-chain-hardening.md) | **التالي:** [10.1 البرمجة بدون مكتبة قياسية (`#![no_std]` و `alloc`)](../level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md) | **الدليل:** [دليل المستوى](./README.md)
