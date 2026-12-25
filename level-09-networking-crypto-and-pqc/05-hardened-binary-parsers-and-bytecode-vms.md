# 9.5 محلّلات الصيغ الثنائية المحصَّنة (`ELF`/`PE`) وآلات البايت كود الآمنة (`Bytecode VMs`)

تحليل ملفات تنفيذية غير موثوقة (**ELF** على Linux/Unix أو **PE/COFF** على Windows) أو تنفيذ بايت كود خارجي هما من أخطر أسطح الهجوم في أنظمة التشغيل والخدمات السحابية؛ في Rust نحصّن المحلّلات تحت **`#![forbid(unsafe_code)]`** بالتحليل **الصفري النسخ (`&'a [u8]`)** مع `usize::try_from` و `checked_mul`/`checked_add` و `slice.get()`.

ونحصّن **آلة البايت كود (Bytecode VM)** بستة سدود حتمية: **سقف وقود (`fuel`)**، **مكدس وذاكرة خطية ومخزن مخرجات مضمَّن محدود السقف**، **استدعاءات مضيف قائمة على الصلاحيات (`Capability-Based Hostcalls`)**، **تصنيف أخطاء مهيكل بلا `panic!` مع حسابات `checked_*`**، **اختبار ثابت الصفر انهيار (`0 Panics`)**، و **التحقق السكوني لحدود أهداف القفز المحفوظ في نوع صفري النسخ (`VerifiedProgram<'a>`)**.

**خريطة الدرس:** نبدأ بالتشريح الثنائي لملفات `ELF`/`PE` ومعمارية آلة البايت كود المحصَّنة، ثم نبني محلّل بيان برمجي ثنائي صفري النسخ (`FirmwareHeader`) وآلة بايت كود محدودة الوقود والذاكرة على 3 خطوات، ونختم بمقارنة الدفاعات والتحدي.

## 1. التشريح الثنائي على مستوى البايت (`Wire-Level Binary Anatomy`)

### أ. تشريح ترويسة `ELF64` (64 بايت) وجداول التحميل مقابل المقاطع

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

#### الفخ الأمني الأخطر: **رؤية المحمّل (`Program Headers`) مقابل رؤية الرابط (`Section Headers`)**
- **نواة نظام التشغيل (`execve` / `ld.so`) لا تقرأ `Section Headers` إطلاقًا!** هي تعتمد حصريًا على **`Program Headers` (`PT_LOAD`)** لنسخ المقاطع إلى الذاكرة وتنفيذها.
- **لماذا تُخترق المحلّلات ومضادات الفيروسات التي تثق في `Section Headers`؟** يستطيع المهاجم إنتاج ملف ELF صالح 100% للتنفيذ مع `e_shoff = 0, e_shnum = 0` (تجريد كامل)، أو كتابة **جدول `Section Headers` مزيَّف أو متداخل** يُخفي الشيفرة الخبيثة داخل جزء من شريحة `PT_LOAD` لا يغطّيه أي Section معلَن؛ فيفحص المحلّل المقاطع السليمة فقط بينما تنفّذ النواة الشيفرة المخفية! **القاعدة الذهبية:** أي أداة تحليل أمني أو فحص برمجيات يجب أن تبني رؤيتها الأساسية على **`Program Headers`** أولًا.
- **ثوابت تحليل كل مدخل `Elf64_Phdr` (`56` بايت):**
  - `p_type` (`0..4`): يشمل **`PT_LOAD`** (`1`) للتحميل الفعلي، **`PT_GNU_STACK`** (`0x6474e551`) للتحقق من عدم قابلية المكدس للتنفيذ (`NX`)، و **`PT_GNU_RELRO`** (`0x6474e552`) لقفل جدول `GOT` للقراءة فقط بعد الربط.
  - `p_flags` (`4..8`): فرض سياسة **`W^X` (`Write XOR Execute`)** — رفض أي مقطع يجمع علمي الكتابة والتنفيذ معًا (`PF_W (0x2) | PF_X (0x1)`).
  - `p_offset` (`8..16`)، `p_filesz` (`32..40`)، `p_memsz` (`40..48`): شرط إجباري **`p_filesz <= p_memsz`** (حيث يُصفَّر الفرق `p_memsz - p_filesz` في الذاكرة كـ `.bss`)، مع التحقق عبر `p_offset.checked_add(p_filesz)` أن المقطع بأكمله داخل حدود الملف (مُطبَّق في `examples/level-09-crypto-pqc/src/binary_vm/elf64.rs`).

##### فحوصات الإنتاج الإضافية في `ELF64`

لأن حقول العدّ والفهرسة في ترويسة `ELF64` (`e_phnum` و `e_shnum` و `e_shstrndx`) بعرض **16 بت (`u16`)** فقط، فإن أقصى قيمة مباشرة تحملها هي `65,535` (`0xFFFF`). في الثنائيات الضخمة التي تتجاوز هذا الحد، يخصّص المعيار النطاق المحجوز بدءًا من **`SHN_LORESERVE` (`0xFF00`)** كقيمٍ حارسة، ويخزّن الأعداد الحقيقية (32/64 بت) داخل **مدخل المقطع الصفري الوهمي `shdr[0]`**.

لذلك يضيف محلّل `ELF64` الإنتاجي أربع ضمانات أساسية فوق فحص الترويسة الأساسي (في المختبر المرافق):

1. **الترقيم الموسَّع عبر `shdr[0]`:** نرفض أي قيمة مباشرة `>= 0xFF00` في `e_shnum` أو `e_shstrndx` باستثناء القيم الحارسة الصالحة: عند `e_shnum == 0` مع `e_shoff != 0` نقرأ العدد الحقيقي للمقاطع من `shdr[0].sh_size`، وعند `e_shstrndx == 0xFFFF` (`SHN_XINDEX`) نقرأ الفهرس الحقيقي من `shdr[0].sh_link` بشرط بقائه ضمن حدود العدد، وعند `e_phnum == 0xFFFF` (`PN_XNUM`) نقرأ عدد ترويسات البرنامج من `shdr[0].sh_info` — مع اشتراط `e_shoff >= 64` و `e_shentsize >= 64` داخل حدود الملف.
2. **تطابق محاذاة `PT_LOAD` على صفحة `4 KiB`:** نتحقق دائمًا من `p_offset % 0x1000 == p_vaddr % 0x1000` أيًا كانت `p_align` (فقيمتا `0` و `1` لا تُعفيان من محاذاة صفحة النظام الأساسي)، وإذا كانت `p_align > 1` نتحقق أيضًا أنها قوة لـ `2` وأن `p_offset % p_align == p_vaddr % p_align`.
3. **منع فيضان العناوين الافتراضية:** نتحقق عبر `p_vaddr.checked_add(p_memsz)` من عدم التفاف نطاق الذاكرة الافتراضية لأي مقطع.
4. **عزل صفحات `4 KiB` ومنع تداخل الترويسة:** نقرّب كل مقطع `PT_LOAD` غير فارغ إلى حدود صفحات **`4 KiB` (`0x1000`)** (لا إلى `p_align` التي قد تبلغ `2 MiB`) ونفرز النطاقات لرفض أي تداخل صفحي يكسر `W^X`، كما نرفض أي تداخل بين الترويسة `[0..64)` وجدولَي `e_phoff` أو `e_shoff`.

### ب. تشريح `PE/COFF` (Windows) وحماية الإزاحات المتسلسلة

يتكوّن ملف **PE** من سلسلة مؤشرات إزاحة متتابعة؛ أي كسر أو فيضان في حلقة واحدة يفتح ثغرة قراءة خارج الحدود أو هجوم **ملفات متعددة الوجوه (Polyglot Binaries)**. يحمي المحلّل الإنتاجي هذا المسار بستة ثوابت متتالية:

1. **ترويسة DOS ومؤشّر `e_lfanew`:** تبدأ الترويسة بالبايتين `MZ` (`0..2`)، ويحمل الحقل `e_lfanew` (`u32` Little-Endian عند `60..64`) إزاحة ترويسات NT. نحوّله عبر `usize::try_from` ونرفض أي قيمة `< 64` لمنع تداخل توقيع `PE\0\0` وترويسة COFF مع ترويسة DOS، ثم نتحقق عبر `checked_add(4)` و `raw.get(...)` من تطابق `b"PE\0\0"`.
2. **ترويسة COFF (`20` بايت بعد `PE\0\0`):** تقرأ `Machine` و `NumberOfSections` (بسقف `<= 96` مقطعًا مطابقًا لمحمّل Windows لمنع جداول وهمية ضخمة) و `SizeOfOptionalHeader`.
3. **الترويسة الاختيارية بنهج `Fail-Closed`:** لا تغيب إلا عند `SizeOfOptionalHeader == 0`؛ وإذا وُجدت نفرض طبقتين من التحقق الصارم:
   - **السحر والمحاذاة والأدلة:** التحقق من رقم السحر (`PE32` بحد `96` بايت أو `PE32+` بحد `112` بايت)، وكون `SectionAlignment` و `FileAlignment` قوتين لـ `2` متوافقتين، ومضاعفة `SizeOfImage` لـ `SectionAlignment`، وبقاء جدول الأدلة `NumberOfRvaAndSizes * 8` ضمن الترويسة.
   - **حدود الترويسات مقابل الصورة الافتراضية:** نتحقق من **`SizeOfHeaders <= raw.len()`** و **`SizeOfHeaders <= SizeOfImage`** و **`header_pages_end <= SizeOfImage`** (حيث `header_pages_end` هو تقريب `SizeOfHeaders` إلى صفحة `4 KiB`). **ولا** نشترط `SizeOfImage <= raw.len()` لأن المقاطع الافتراضية المصفَّرة مثل **`.bss`** تشغل حيّزًا في الذاكرة الافتراضية دون أن توجد بايتاتها على القرص، فيتجاوز `SizeOfImage` حجم الملف الخام بصورة مشروعة.
4. **جدول المقاطع وحجز صفحات الترويسات:** نفحص حدود جدول المقاطع و `SizeOfHeaders` قبل فحص فراغ الجدول، ونحجز نطاق العناوين الافتراضية للترويسات مقربًا إلى صفحات `4 KiB` (`checked_next_multiple_of(0x1000)`) بحيث لا يطأ أي مقطع — حتى لو كان حجمه الصفري — صفحات الترويسات أو يتجاوز `SizeOfImage` أو يُخالف محاذاة `SectionAlignment`.
5. **حدود الملف وعزل صفحات `W^X`:** لكل مقطع يحوي بيانات خام (`SizeOfRawData > 0`) نتحقق أنه يبدأ بعد الترويسات ويقع بالكامل داخل الملف عبر `checked_add`؛ كما نرفض أي مقطع يجمع علمي الكتابة والتنفيذ معًا، ونفرز نطاقات صفحات `4 KiB` للمقاطع المعيَّنة لمنع تجاور مقطع قابل للكتابة مع مقطع قابل للتنفيذ على الصفحة نفسها.

#### ترجمة العنوان النسبي الافتراضي (`RVA`) إلى إزاحة الملف (`File Offset`)

للوصول إلى جدول داخل PE (مثل `Import/Export Directory`) من عنوانه `rva` دون القراءة من حشو محاذاة الملف (`File-Alignment Padding`) أو من منطقة `.bss`:

- نحسب الحد القابل للقراءة من الملف `file_mapped_size = if VirtualSize > 0 { VirtualSize.min(SizeOfRawData) } else { SizeOfRawData }`.
- نتحقق من وقوع `rva` ضمن `[VirtualAddress, VirtualAddress.checked_add(file_mapped_size)?)` ثم نحسب إزاحة الملف بـ `PointerToRawData.checked_add(rva.checked_sub(VirtualAddress)?)?`.
- إذا كان `VirtualSize > SizeOfRawData` ووقع `rva` بينهما، فهذه منطقة **`.bss` مُصفَّرة عند التحميل** لا وجود لبايتاتها في الملف أصلًا، ويجب عدم قراءتها من الشريحة.

#### إعادة استخدام المخزن بأمان (`ClearOnDropVec`)

في مسارات التحليل عالية التردد، تتيح واجهات `*_into` إعادة استخدام `Vec<T>` مسبق الحجز بدل تخصيص متجه جديد لكل ملف. ولضمان عدم تسرّب بيانات جزئية قديمة عند فشل التحليل في منتصفه، نغلّف المتجه بحارس RAII (`ClearOnDropVec<'a, T>` في `bounds.rs`): يُفرّغ المتجه عند الدخول ويُفرّغه تلقائيًا في `Drop` عند أي خطأ ما لم يُستدعَ `commit()` صراحةً، فيحفظ السعة (`capacity`) بلا أي تسرّب حالة.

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
- **المرجع التنفيذي الكامل:** تجد محلّل `ELF64`/`PE` وآلة البايت كود (`VerifiedProgram` و`VmOutput`) واختبارات التراجع في وحدات `binary_vm/`: [`bounds.rs`](../examples/level-09-crypto-pqc/src/binary_vm/bounds.rs)، [`elf64.rs`](../examples/level-09-crypto-pqc/src/binary_vm/elf64.rs)، [`pe_coff.rs`](../examples/level-09-crypto-pqc/src/binary_vm/pe_coff.rs)، و[`vm.rs`](../examples/level-09-crypto-pqc/src/binary_vm/vm.rs).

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

- **تطبيق عملي قابل للتشغيل:** استعرض محلّلات `ELF64`/`PE` الصفرية النسخ وآلة البايت كود تحت `#![forbid(unsafe_code)]` في [`bounds.rs`](../examples/level-09-crypto-pqc/src/binary_vm/bounds.rs) و[`elf64.rs`](../examples/level-09-crypto-pqc/src/binary_vm/elf64.rs) و[`pe_coff.rs`](../examples/level-09-crypto-pqc/src/binary_vm/pe_coff.rs) و[`vm.rs`](../examples/level-09-crypto-pqc/src/binary_vm/vm.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`.
- **أهداف الاختبار العشوائي والتراجع (`level-09-fuzz`):**
  - راجع أهداف `ELF64` و`PE` و`VM` في [`fuzz_elf64.rs`](../examples/level-09-fuzz/src/binary_vm/fuzz_elf64.rs) و[`fuzz_pe.rs`](../examples/level-09-fuzz/src/binary_vm/fuzz_pe.rs) و[`fuzz_vm.rs`](../examples/level-09-fuzz/src/binary_vm/fuzz_vm.rs).
  - راجع الأوراكل التفاضلية في [`oracles_elf64.rs`](../examples/level-09-fuzz/src/binary_vm/oracles_elf64.rs) و[`oracles_pe.rs`](../examples/level-09-fuzz/src/binary_vm/oracles_pe.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-fuzz`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `parse_elf64_magic_and_class` (فحص حدود `Program Headers` عبر `checked_mul`/`checked_add`/`usize::try_from`) و`Vm::exec_bounded` (سقف وقود ومكدس و`checked_add`/`checked_sub` بلا `panic!`) بصفر تبعيات في [`ex-09-constant-time/src/binary_vm.rs`](../exercises/ex-09-constant-time/src/binary_vm.rs) (راجع [`exercises/README.md`](../exercises/README.md)) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

### خطأ قريب (Near-Miss)

عند قراءة إزاحة وحجم مقطع من ترويسة `ELF64` بصيغة `u64`، قد يحاول المبرمج فهرسة شريحة الملف `&[u8]` مباشرةً باستخدام نطاق `u64..u64`، لكن نظام الأنواع يوقفه قبل الوقوع في اقتطاع الأعداد:

```rust
// ❌ محاولة فهرسة شريحة &[u8] مباشرةً بإزاحة u64 مقروءة من ترويسة ELF/PE
fn read_section(file: &[u8], offset: u64, size: u64) -> Option<&[u8]> {
    let end = offset + size;
    file.get(offset..end) // خطأ ترجمة E0277: فهارس الشرائح يجب أن تكون usize وليست u64!
}
```

**لماذا يفشل؟** تحويل `u64` إلى `usize` بـ `as usize` خطير على الأنظمة 32-bit لأنه يقتطع البتات العليا (**Integer Truncation**)؛ الصواب هو التحويل الآمن **`usize::try_from(offset).ok()?`** ثم **`start.checked_add(len)?`** قبل `file.get(start..end)`.

## مقارنة هياكل الصيغ التنفيذية ودفاعات الـ VM

| المكوّن | التوقيع السحري (Magic) والخطر الأكبر | التحصين الإجباري في Rust |
| --- | --- | --- |
| **ELF (Linux/Unix)** | `\x7FELF`؛ جداول المقاطع (`e_shoff + e_shentsize * e_shnum`) وترقيم `shdr[0]` عرضة لفيضان `u64` والتمويه عن `Program Headers` | اعتمد `Program Headers` أولًا + تحقق موحّد لـ `shdr[0]` (`SHN_XINDEX`/`PN_XNUM`) + عزل صفحات 4 KiB لشرائح `PT_LOAD` و`W^X` + `checked_*` و`usize::try_from` و`slice.get()` |
| **PE (Windows)** | `MZ` ثم مؤشر `e_lfanew` إلى `PE\0\0`؛ ترويسات اختيارية مشوَّهة أو مقاطع تتداخل مع صفحات الترويسات أو تكسر `W^X` | فحص `e_lfanew >= 64` + تحقق Fail-Closed من `OptionalHeader` + حجز صفحات RVA للترويسات + عزل صفحات 4 KiB و`W^X` + فحص `PointerToRawData + SizeOfRawData` بـ `checked_*` |
| **آلة البايت كود (VM)** | حلقات لا نهائية، تعمّق المكدس، تجاوز الذاكرة، استغلال استدعاءات المضيف، وفيضان حسابي | **`fuel`** + **`MAX_STACK` / `MAX_MEM`** + **صلاحيات Hostcall صريحة** + `checked_*` + `code.get(ip)` |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نرفض `unsafe` وتحويل المؤشرات (`*(ptr as *const ElfHeader)`) في المحلّلات الأمنية؟** لأن الملف الخارجي قد يكون غير محاذٍ في الذاكرة (Unaligned) أو يحتوي بتّات غير صالحة لأنواع `enum`/`bool` — وهذا **سلوك غير معرّف (UB) فوري**! القراءة الصريحة بـ `from_le_bytes` يختصرها LLVM إلى تعليمة حمل واحدة، وهي آمنة 100% تحت `#![forbid(unsafe_code)]`.
- **متى تتوقف آلة البايت كود عن كفايتها كعزل أمني؟** العزل على مستوى المفسّر يحمي من أخطاء الذاكرة والـ DoS المنطقي، لكنه لا يمنع هجمات القنوات الجانبية على مستوى العتاد (مثل Spectre عند استخدام JIT)؛ للملفات غير الموثوقة عالية الخطورة أضف طبقة عزل نظام تشغيل (`seccomp-bpf` / حاويات / عمليات منفصلة).
- **متى تستخدم مكتبة جاهزة؟** لتحليل ELF/PE/Mach-O كامل في الإنتاج استخدم حزمًا مدقَّقة ومفحوصة بـ Fuzzing مثل **`object`** أو **`goblin`**، مع فرض سقف لحجم الملف قبل التمرير.

## خطأ شائع

> **الخطأ:** حساب `let end = offset as usize + size as usize;` عند قراءة مقطع من ملف ELF أو PE، أو فحص `Section Headers` فقط في ملف ELF وتجاهل `Program Headers`.
> **التصحيح:** التحويل بـ `as` يقتطع الأرقام الكبيرة صمتًا، والجمع العادي يفيض في `release`؛ اكتب دائمًا `let start = usize::try_from(offset).ok()?; let len = usize::try_from(size).ok()?; let end = start.checked_add(len)?;`، واعتمد في ELF على **`Program Headers` (`PT_LOAD`)** لأنها الرؤية الفعلية التي تحمّلها نواة النظام.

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

اكتب دالة `parse_pe_coff_summary(raw: &[u8]) -> Option<(usize, u16, u16)>` محصَّنة بـ `#![forbid(unsafe_code)]`:
1. تتحقق من وجود `b"MZ"` في البايتين `0..2`.
2. تقرأ `e_lfanew` (`u32` Little-Endian) من البايتات `60..64`، وترفض أي تداخل مع ترويسة DOS (`e_lfanew < 64`)، ثم تتحقق بـ `usize::try_from` و `checked_add(4)` أن البايتات عند `e_lfanew` هي `b"PE\0\0"`.
3. تقرأ من ترويسة **COFF** (الـ 20 بايت التالية مباشرة بعد `PE\0\0`) حقلي `Machine` (`u16` عند الإزاحة `+0..+2`) و `NumberOfSections` (`u16` عند الإزاحة `+2..+4`)، وتعيد `(pe_off, machine, num_sections)`.

اختبرها على ملف PE مصغّر صالح، وعلى ملف مقطوع عند `..64` للتأكد من عودة `None` بلا `panic!`.

<details>
<summary>الحل المقترح</summary>

```rust
#![forbid(unsafe_code)]

fn parse_pe_coff_summary(raw: &[u8]) -> Option<(usize, u16, u16)> {
    if raw.get(0..2)? != b"MZ" {
        return None;
    }
    let off_bytes: [u8; 4] = raw.get(60..64)?.try_into().ok()?;
    let pe_off = usize::try_from(u32::from_le_bytes(off_bytes)).ok()?;
    if pe_off < 64 {
        return None; // منع تداخل توقيع PE مع ترويسة DOS
    }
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
// PE/COFF summary verified: Some((80, 34404, 5))
```

</details>

---

- حصّن محلّلات **ELF/PE** بـ `#![forbid(unsafe_code)]` و `usize::try_from` و `checked_mul`/`checked_add` و `slice.get()` بلا أي تحويل مؤشرات خام، واعتمد في ELF على **`Program Headers`** كرؤية التحميل الحقيقية.
- حصّن كل **آلة بايت كود (VM)** بـ 6 سدود: **سقف وقود (`fuel`)**، **مكدس وذاكرة محدودة**، **صلاحيات Hostcall صريحة**، **تصنيف أخطاء مهيكل مع حسابات `checked_*` بلا `panic!`**، **اختبار `0 panics`**، و**التحقق السكوني من حدود أهداف القفز (`verify_jump_targets`)**.
- اربط محلّلات الملفات والـ VMs دائمًا باختبارات **`cargo-fuzz`** والاختبار التفاضلي لضمان ثابت `0 panics` قبل الإنتاج.

**المصادر:** [مواصفات ELF64 (TIS)](https://refspecs.linuxfoundation.org/elf/elf.pdf)، [Microsoft PE/COFF Format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)، [High Assurance Rust](https://highassurance.rs/)، حزمتا [`object`](https://docs.rs/object/) و [`goblin`](https://docs.rs/goblin/) | **السابق:** [9.4 الاختبار العشوائي (`cargo-fuzz`) وتحصين سلسلة التوريد](04-fuzzing-and-supply-chain-hardening.md) | **التالي:** [10.1 البرمجة بدون مكتبة قياسية (`#![no_std]` و `alloc`)](../level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md) | **الدليل:** [دليل المستوى](./README.md)
