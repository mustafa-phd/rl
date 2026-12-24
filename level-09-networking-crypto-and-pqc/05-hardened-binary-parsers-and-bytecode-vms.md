# 9.5 محلّلات الصيغ الثنائية المحصَّنة (`ELF`/`PE`) وآلات البايت كود الآمنة (`Bytecode VMs`)

تحليل ملفات تنفيذية غير موثوقة (**ELF** على Linux/Unix أو **PE/COFF** على Windows) أو تنفيذ بايت كود خارجي هما من أخطر أسطح الهجوم في أنظمة التشغيل والخدمات السحابية؛ في Rust نحصّن المحلّلات تحت **`#![forbid(unsafe_code)]`** بالتحليل **الصفري النسخ (`&'a [u8]`)** مع `usize::try_from` و `checked_mul`/`checked_add` و `slice.get()`.

ونحصّن **آلة البايت كود (Bytecode VM)** بستة سدود حتمية: **سقف وقود (`fuel`)**، **مكدس وذاكرة خطية ومخزن مخرجات مضمَّن محدود السقف**، **استدعاءات مضيف قائمة على الصلاحيات (`Capability-Based Hostcalls`)**، **تصنيف أخطاء مهيكل بلا `panic!` مع حسابات `checked_*`**، **اختبار ثابت الصفر انهيار (`0 Panics`)**، و **التحقق السكوني لحدود أهداف القفز المحفوظ في نوع صفري النسخ (`VerifiedProgram<'a>`)**.

**خريطة الدرس:** نبدأ بالتشريح الثنائي لملفات `ELF`/`PE` ومعمارية آلة البايت كود المحصَّنة، ثم نبني محلّل بيان برمجي ثنائي صفري النسخ (`FirmwareHeader`) وآلة بايت كود محدودة الوقود والذاكرة على 3 خطوات، ونختم بمقارنة الدفاعات والتحدي.

## 1. التشريح الثنائي على مستوى البايت (`Wire-Level Binary Anatomy`)

### أ. تشريح ترويسة `ELF64` (64 بايت) وجداول التحميل مقابل المقاطع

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
| `20..24` | `e_version` | `u32` | نسخة ELF — تحقق إلزامي **`e_version == 1`** (`EV_CURRENT`)، متطابق مع `examples/level-09-crypto-pqc/src/binary_vm/elf64.rs` و`exercises/ex-09-constant-time/src/binary_vm.rs` |
| `24..32` | `e_entry` | `u64` | العنوان الافتراضي لنقطة الدخول (`Entry Point`) |
| `32..40` | `e_phoff` | `u64` | إزاحة **جدول ترويسات البرنامج (`Program Headers`)** في الملف |
| `40..48` | `e_shoff` | `u64` | إزاحة **جدول ترويسات المقاطع (`Section Headers`)** في الملف (قد يكون `0`!) |
| `48..52` | `e_flags` | `u32` | أعلام خاصة بالمعمارية (`Processor-Specific Flags`؛ غالبًا `0` على `x86_64`) |
| `52..54` | `e_ehsize` | `u16` | حجم ترويسة ELF نفسها بالبايت — تحقق إلزامي **`e_ehsize == 64`** في ELF64 (متطابق مع `binary_vm/elf64.rs` في الأمثلة و`binary_vm.rs` في التمارين) |
| `54..58` | `e_phentsize`, `e_phnum` | `u16`, `u16` | حجم المدخل (`56` في ELF64) وعددها؛ عند `e_phnum == 0xFFFF` (`PN_XNUM`) يُقرأ العدد الفعلي من `shdr[0].sh_info` (`44..48`) بعد فحص حدود `shdr[0]`، ثم يُفحص `e_phoff + e_phentsize * phnum` بـ `checked_*` |
| `58..62` | `e_shentsize`, `e_shnum` | `u16`, `u16` | حجم مدخل المقطع (`64` في ELF64) وعددها؛ عند `e_shnum == 0` مع `e_shoff != 0` يُقرأ العدد الفعلي `ext_shnum` من `shdr[0].sh_size` (`32..40`) |
| `62..64` | `e_shstrndx` | `u16` | فهرس `.shstrtab`: عند `e_shnum > 0` يلزم `< e_shnum`؛ عند `e_shnum == 0` و`e_shoff == 0` يقبل `0` (`SHN_UNDEF`) فقط (ملف مجرَّد)، وعند `e_shoff != 0` يقبل فهرسًا مباشرًا `< shdr[0].sh_size` أو `0xFFFF` (`SHN_XINDEX`) بشرط `0 < shdr[0].sh_link < shdr[0].sh_size` |

#### الفخ الأمني الأخطر: **رؤية المحمّل (`Program Headers`) مقابل رؤية الرابط (`Section Headers`)**
- **نواة نظام التشغيل (`execve` / `ld.so`) لا تقرأ `Section Headers` إطلاقًا!** هي تعتمد حصريًا على **`Program Headers` (`PT_LOAD`)** لنسخ المقاطع إلى الذاكرة وتنفيذها.
- **لماذا تُخترق المحلّلات ومضادات الفيروسات التي تثق في `Section Headers`؟** يستطيع المهاجم إنتاج ملف ELF صالح 100% للتنفيذ مع `e_shoff = 0, e_shnum = 0` (تجريد كامل)، أو كتابة **جدول `Section Headers` مزيَّف أو متداخل** يُخفي الشيفرة الخبيثة داخل جزء من شريحة `PT_LOAD` لا يغطّيه أي Section معلَن؛ فيفحص المحلّل المقاطع السليمة فقط بينما تنفّذ النواة الشيفرة المخفية! **القاعدة الذهبية:** أي أداة تحليل أمني أو فحص برمجيات يجب أن تبني رؤيتها الأساسية على **`Program Headers`** أولًا.
- **ثوابت تحليل كل مدخل `Elf64_Phdr` (`56` بايت):**
  - `p_type` (`0..4`): يشمل **`PT_LOAD`** (`1`) للتحميل الفعلي، **`PT_GNU_STACK`** (`0x6474e551`) للتحقق من عدم قابلية المكدس للتنفيذ (`NX`)، و **`PT_GNU_RELRO`** (`0x6474e552`) لقفل جدول `GOT` للقراءة فقط بعد الربط.
  - `p_flags` (`4..8`): فرض سياسة **`W^X` (`Write XOR Execute`)** — رفض أي مقطع يجمع علمي الكتابة والتنفيذ معًا (`PF_W (0x2) | PF_X (0x1)`).
  - `p_offset` (`8..16`)، `p_filesz` (`32..40`)، `p_memsz` (`40..48`): شرط إجباري **`p_filesz <= p_memsz`** (حيث يُصفَّر الفرق `p_memsz - p_filesz` في الذاكرة كـ `.bss`)، مع التحقق عبر `p_offset.checked_add(p_filesz)` أن المقطع بأكمله داخل حدود الملف (مُطبَّق في `examples/level-09-crypto-pqc/src/binary_vm/elf64.rs`).

##### فحوصات الإنتاج الإضافية في `ELF64`

- **حدود مختبر `ELF64` الأساسي وفحوصات الإنتاج الإضافية:** يقتصر مختبر البداية في [`ex-09-constant-time/src/binary_vm.rs`](../exercises/ex-09-constant-time/src/binary_vm.rs) على التحقق من الترويسة (`e_version == 1`، `e_ehsize == 64`) وحدود جدول `Program Headers`؛ أما في محلّل ELF64 إنتاجي فيجب فرض أربعة فحوص إضافية:
  1. **الترقيم الموسَّع عبر `shdr[0]` وقيد `SHN_LORESERVE` (`0xFF00`):**
     - **التجريد و `SHN_LORESERVE`:** نرفض **`e_shnum >= 0xFF00`** وأي **`e_shstrndx >= 0xFF00`** مباشر (باستثناء `SHN_XINDEX = 0xFFFF` مع `e_shnum == 0`). عند `e_shnum == 0` و `e_shoff == 0` نقبل `e_shstrndx == 0` فقط؛ وإلا نشترط **`e_shoff >= 64`** و **`e_shentsize >= 64`** داخل الملف.
     - **الحقول الموسَّعة:** نقرأ **`ext_shnum = shdr[0].sh_size`** (`32..40`) لقبول فهرس `< min(0xFF00, ext_shnum)` أو حلّ `SHN_XINDEX` عبر **`shdr[0].sh_link`** (`40..44`) بشرط **`0 < ext_shstrndx < ext_shnum`**، ونقرأ `PN_XNUM` من **`shdr[0].sh_info`** (`44..48`).
  2. **تطابق محاذاة `PT_LOAD` وتطابق صفحة 4 KiB الإلزامي:** التحقق دائمًا من **`p_offset % 0x1000 == p_vaddr % 0x1000`** أيًا كانت قيمة `p_align` (فقيمتا `0` و `1` تعفيان من المحاذاة الإضافية فحسب ولا تلغيان تطابق صفحة النظام الأساسي)، وعند كون `p_align > 1` نتحقق أيضًا من كونها قوة للعدد 2 ومن **`p_offset % p_align == p_vaddr % p_align`** لضمان إمكانية التعيين (`mmap`) بلا تعارض.
  3. **فيضان العناوين الافتراضية:** فحص **`p_vaddr.checked_add(p_memsz)`** لمنع التفاف نطاق الذاكرة الافتراضية للمقطع.
  4. **رفض تداخل صفحات `PT_LOAD` وتداخل الترويسة:**
     - قرّب كل نطاق `PT_LOAD` غير فارغ إلى حدود صفحات **4 KiB (`0x1000`)** `[page_start, page_end)` — **لا** إلى `p_align` (لأن ثنائيات `x86_64` الصالحة تستخدم غالبًا `p_align = 2 MiB` لشرائح منفصلة على مستوى 4 KiB، وتقريبها بـ `p_align` يولّد تداخلًا وهميًا أو فيضانًا عند `p_align = 1 << 63`).
     - افحص فيضان التقريب للأعلى وافرز النطاقات لرفض أي تداخل صفحي (لمنع تجاور `PF_R|PF_X` و `PF_R|PF_W` على الصفحة نفسها وكسر `W^X`)، وارفض `e_phoff < 64` عند وجود ترويسات برنامج (`phnum > 0`)، و **`e_shoff < 64`** متى كان `e_shnum > 0` أو `e_shstrndx == 0xFFFF` أو `e_phnum == 0xFFFF` (`PN_XNUM`) أو `e_shoff != 0` مع `e_shnum == 0`.

### ب. تشريح `PE/COFF` (Windows) وحماية الإزاحات المتسلسلة
يتكوّن ملف **PE** من سلسلة مؤشرات إزاحة متتابعة؛ أي كسر أو فيضان في حلقة واحدة يفتح ثغرة قراءة خارج الحدود أو هجوم **ملفات متعددة الوجوه (Polyglot Binaries)**:
1. **ترويسة DOS (`0..64`):** تبدأ بالبايتين السحريين `MZ` (`0..2`)، وتحتوي عند الإزاحة **`60..64` (`0x3C`)** الحقل **`e_lfanew` (`u32` Little-Endian)** الذي يشير إلى بداية ترويسات NT.
2. **توقيع NT (`e_lfanew .. e_lfanew + 4`):** يجب تحويل `e_lfanew` بـ `usize::try_from` ورفض **`e_lfanew < 64`** فورًا عند الدخول (`OverlappingHeaderRegion`) لمنع تداخل توقيع `PE\0\0` وترويسة COFF مع ترويسة DOS، ثم حساب النهاية بـ **`checked_add(4)`** والتحقق عبر `raw.get(off..end)? == b"PE\0\0"`.
3. **ترويسة COFF (`20` بايت بعد `PE\0\0`):** تحتوي `Machine` (`u16`)، و`NumberOfSections` (`u16` — يفرض محمّل Windows عمليًا سقفًا قدره **`<= 96`** مقطعًا؛ تقييده مبكرًا يمنع تضخم معالجة جداول وهمية)، و`SizeOfOptionalHeader` (`u16`).
4. **الترويسة الاختيارية (`Optional Header`) بنهج Fail-Closed:** تغيب فقط عند `SizeOfOptionalHeader == 0` (COFF صرف)؛ وعند `> 0` نفحص `Magic` (`PE32` `0x010B` بحد **`96`**، أو `PE32+` `0x020B` بحد **`112`**)، وكون `SectionAlignment` (`+32`) و `FileAlignment` (`+36`) قوتين لـ `2` مع `FileAlignment <= SectionAlignment`، و `SizeOfImage` (`+56`) غير صفري ومضاعفًا لـ `SectionAlignment`، و `SizeOfHeaders` (`+60`) ضمن الملف بلا فيضان 4 KiB، واتساع `NumberOfRvaAndSizes * 8` (`+92`/`+108`).

#### جدول المقاطع وعزل صفحات 4 KiB وترجمة العنوان النسبي (`RVA`)

5. **جدول المقاطع (`Section Table`)، حجز صفحات الترويسات، وعزل صفحات 4 KiB (`W^X`):**
   - **حدود الترويسات والبيانات الخام:** نفحص **`section_table_end <= SizeOfHeaders <= raw.len()`** وفيضان تقريب `header_bytes` لـ 4 KiB **قبل** عائد `NumberOfSections == 0`؛ ولكل مقطع بـ `SizeOfRawData > 0` نرفض `PointerToRawData < header_bytes` (`SectionOverlapsHeaders`) ونتحقق من `PointerToRawData + SizeOfRawData` داخل `raw` (`SectionOutOfBounds`).
   - **حجم التعيين الافتراضي ومحاذاة الصورة (`mapped_size`):** نعرّف **`mapped_size = if VirtualSize == 0 { SizeOfRawData } else { VirtualSize }`**، ونفحص فيضان `VirtualAddress + mapped_size` وتقريبه لـ `0x1000` بدقة **`u32`**، ومع وجود `OptionalHeader` نلزم محاذاة `VirtualAddress` لـ `SectionAlignment` وبقاء نهايته ضمن `SizeOfImage`.
   - **حجز صفحات ترويسات PE الافتراضية (`VirtualHeaderOverlap`):** نحجز نطاق RVA **`[0, align_up_4k(max(section_table_end, SizeOfHeaders)))`** عبر `checked_next_multiple_of(0x1000)` (مع الاعتماد على `section_table_end` فقط عند `SizeOfOptionalHeader == 0`) ونرفض أي مقطع ذي `mapped_size > 0` يبدأ قبل نهاية صفحات الترويسات.
   - **عزل صفحات 4 KiB ورفض `W^X`:** نرفض أي مقطع يجمع `IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE` (`WritableExecutableSection`)، ونفرز نطاقات صفحات 4 KiB لجميع المقاطع المعيَّنة لرفض أي تداخل صفحي (`OverlappingSections`) يمنع كسر `W^X` على مستوى الصفحة.
6. **ترجمة العنوان النسبي الافتراضي (`RVA`) إلى إزاحة الملف (`File Offset`):**
   - **حدّ القراءة من الملف (`file_mapped_size` — مختلف عن `mapped_size` الصفحي أعلاه):** للوصول إلى جدول داخل PE (مثل `Import/Export Directory`) من عنوانه `rva`، نحسب `file_mapped_size = if VirtualSize > 0 { VirtualSize.min(SizeOfRawData) } else { SizeOfRawData }` لمنع القراءة من ذيل حشو محاذاة الملف (`File-Alignment Padding`).
   - **فحص النطاق والإزاحة:** نحسب `end = VirtualAddress.checked_add(file_mapped_size)?` ونتحقق من `VirtualAddress <= rva && rva < end` قبل `PointerToRawData.checked_add(rva.checked_sub(VirtualAddress)?)?`.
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
    let bytes: [u8; 2] = raw.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

assert_eq!(read_le_u16(&[0x34, 0x12], 0), Some(0x1234));
assert_eq!(read_le_u16(&[0x34], 0), None);
```

#### 2. فحص حدود جدول المقاطع بـ `checked_mul` + `checked_add` + `usize::try_from`

التحويل `off as usize` يقتطع البتّات العليا صمتًا على الأنظمة 32-bit، كما أن ضرب `desc_size * count` قد يفيض فيسمح بتجاوز حدود الملف. نحسب النطاق في `u64` مفحوصًا ثم نحوله بـ **`usize::try_from`** قبل `raw.get(start..end)`:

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

الآن نجمع اللبنتين السابقتين (`get(..N)` مع `try_into()`، و `checked_mul` مع `checked_add` و `usize::try_from`) داخل محلّل ترويسة كامل بصفر نسخ وبلا `unsafe`.

يتحقّق هذا المحلّل من ترويسة بيان برمجي بطول ثابت `32` بايت (`FWv2`)، وترتيب البايتات، وإصدار المخطط (`schema == 2`)، وطول الترويسة المعلَن (`header_len == 32`).

ثم يفحص حدود جدول المقاطع كاملةً قبل قبول البيان، وهي نفس الآليات التي ستطبّقها باستقلالية على `ELF64` في المختبر:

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
    // Firmware manifest verified: FirmwareHeader { order: Little, flags: 3, board_id: 1185, crc32: 2654435769, seg_table_off: 32, seg_desc_size: 24, seg_count: 2, load_base: 134217728 }
}
```

### الخطوة 2: برهان التحقق السكوني صفري النسخ (`VerifiedProgram<'a>`) وخريطتا البتّات `[u64; 4]`

إرجاع `Result<(), VmError>` من المدقّق يُضيع برهان التحقق فورًا ويُجبر دالة التنفيذ على إعادة المسح في كل استدعاء؛ بدلًا من ذلك، نغلّف الشريحة المستعارة `&'a [u8]` داخل **`VerifiedProgram<'a>`** بحقل خاص لا يُبنى إلا عبر `VerifiedProgram::verify`، ونستبدل `[bool; 256]` بخريطتي بتّات **`[u64; 4]`** (`64` بايت إجمالًا) نفحصهما في 4 عمليات بتّية:

| النهج | الذاكرة على المكدّس | كلفة فحص الأهداف | مصير البرهان بعد التحقق |
| --- | --- | --- | --- |
| `[bool; 256]` + `Result<(), VmError>` | `512` بايت | حلقة من `256` تكرارًا | يضيع؛ يُعاد التحقق مع كل تشغيل |
| **`[u64; 4]` + `VerifiedProgram<'a>`** | **`64` بايت** | **4 عمليات `(jump_targets[w] & !valid_offsets[w]) != 0`** | **محفوظ في النوع؛ تحقق واحد لتنفيذ متكرر** |

لعنونة أي إزاحة `ip < 256` داخل خريطة البتّات `[u64; 4]` دون قسمة، يختار `ip >> 6` رقم الكلمة (`0..4` أي `ip / 64`)، ويضيء `1u64 << (ip & 63)` البت الموافق (`ip % 64`) داخل تلك الكلمة:

```rust
#![forbid(unsafe_code)]

const MAX_CODE_LEN: usize = 4096;
const MAX_MEM: usize = 16;
const OP_HALT: u8 = 0; const OP_PUSH_U8: u8 = 1; const OP_ADD: u8 = 2; const OP_PUSH_I64: u8 = 3;
const OP_SUB: u8 = 4; const OP_MUL: u8 = 5; const OP_JMP: u8 = 6; const OP_STORE: u8 = 7;
const OP_LOAD: u8 = 8; const OP_HOST_EMIT: u8 = 9; const OP_JZ: u8 = 10; const OP_JNZ: u8 = 11; const OP_DIV: u8 = 12;

#[derive(Debug, PartialEq, Eq)]
enum VmError { CodeTooLarge, BadOpcode, InvalidJumpTarget, MemoryOutOfBounds }

/// نمط Typestate صفري النسخ: الحقل `code` خاص، فلا يُنشأ إلا عبر `VerifiedProgram::verify`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VerifiedProgram<'a> {
    code: &'a [u8],
}

impl<'a> VerifiedProgram<'a> {
    fn verify(code: &'a [u8]) -> Result<Self, VmError> {
        if code.len() > MAX_CODE_LEN { return Err(VmError::CodeTooLarge); }
        let (mut valid_offsets, mut jump_targets, mut ip) = ([0u64; 4], [0u64; 4], 0usize);

        while let Some(&op) = code.get(ip) {
            if ip < 256 { valid_offsets[ip >> 6] |= 1u64 << (ip & 63); }
            let width = match op {
                OP_HALT | OP_ADD | OP_SUB | OP_MUL | OP_DIV | OP_HOST_EMIT => 1,
                OP_PUSH_U8 => 2,
                OP_STORE | OP_LOAD => {
                    let slot_idx = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
                    let slot = usize::from(*code.get(slot_idx).ok_or(VmError::BadOpcode)?);
                    if slot >= MAX_MEM {
                        return Err(VmError::MemoryOutOfBounds);
                    }
                    2
                }
                OP_JMP | OP_JZ | OP_JNZ => {
                    let target_idx = ip.checked_add(1).ok_or(VmError::BadOpcode)?;
                    let target = usize::from(*code.get(target_idx).ok_or(VmError::BadOpcode)?);
                    jump_targets[target >> 6] |= 1u64 << (target & 63);
                    2
                }
                OP_PUSH_I64 => 9,
                _ => return Err(VmError::BadOpcode),
            };
            let next = ip.checked_add(width).ok_or(VmError::BadOpcode)?;
            if next > code.len() { return Err(VmError::BadOpcode); }
            ip = next;
        }

        for w in 0..4 {
            if (jump_targets[w] & !valid_offsets[w]) != 0 {
                return Err(VmError::InvalidJumpTarget);
            }
        }
        Ok(Self { code })
    }

    const fn as_bytes(&self) -> &'a [u8] { self.code }
}

fn verify_jump_targets(code: &[u8]) -> Result<(), VmError> {
    VerifiedProgram::verify(code).map(|_| ())
}

fn main() {
    let valid = [OP_JMP, 4, OP_PUSH_U8, 99, OP_PUSH_U8, 42, OP_HALT];
    let verified = VerifiedProgram::verify(&valid).expect("valid jump targets");
    assert_eq!(verified.as_bytes(), &valid);
    assert_eq!(verify_jump_targets(&[OP_JMP, 99]), Err(VmError::InvalidJumpTarget));
    // رفض القفز إلى الإزاحة 1 لأنها بايت المعامل داخل OP_PUSH_U8 وليست بداية تعليمة!
    assert_eq!(VerifiedProgram::verify(&[OP_PUSH_U8, 0, OP_JMP, 1, OP_HALT]), Err(VmError::InvalidJumpTarget));
    assert_eq!(VerifiedProgram::verify(&[OP_PUSH_U8]), Err(VmError::BadOpcode));
    assert_eq!(VerifiedProgram::verify(&[OP_STORE, MAX_MEM as u8, OP_HALT]), Err(VmError::MemoryOutOfBounds));
    assert_eq!(VerifiedProgram::verify(&[OP_LOAD, MAX_MEM as u8, OP_HALT]), Err(VmError::MemoryOutOfBounds));
    // سدّ ما قبل الوقود: رفض أي برنامج يتجاوز MAX_CODE_LEN فورًا وبصفر تخصيصات
    assert!(VerifiedProgram::verify(&vec![OP_HALT; MAX_CODE_LEN]).is_ok());
    assert_eq!(VerifiedProgram::verify(&vec![OP_HALT; MAX_CODE_LEN + 1]), Err(VmError::CodeTooLarge));
    println!("VerifiedProgram bitset verifier passed"); // VerifiedProgram bitset verifier passed
}
```

### الخطوة 3: التنفيذ بصفر تخصيصات (`VerifiedProgram::execute` ومخازن المكدس والمخرجات المضمَّنة)

**نقطة فحص بين التحقق السكوني وحلقة التنفيذ:**
- **لماذا نتخلّص من `Vec<i64>` داخل الآلة؟** ما دام المكدس محصورًا بـ `MAX_STACK = 64` والمخرجات محصورة بـ `MAX_EMIT = 16`، فإن استخدام `Vec` يفرض تخصيصين على الكومة في كل تشغيل بلا داعٍ؛ استبدالهما بمكدس داخلي ثابت السعة (`[i64; MAX_STACK]` + `len`) ومخزن مخرجات مضمَّن **`VmOutput`** (`[i64; MAX_EMIT]` + `len` مع `as_slice`/`len`/`is_empty`/`Deref<Target = [i64]>`) يحقق **`0` تخصيصات على الكومة** (`AllocDelta::ZERO`).
- **لا إعادة تحقق ولا فحص حدود قفز مكرر:** بما أن `execute(&self, fuel, caps)` لا تُستدعى إلا على `VerifiedProgram<'a>`، فإنها تتخطى إعادة التحقق السكوني وتزيل فحص `target >= code.len()` المكرر داخل `OP_JMP`/`OP_JZ`/`OP_JNZ`، بينما تبقى `run_vm` غلاف توافق خفيفًا للاستدعاء الأحادي.
- **المرجع التنفيذي الكامل:** تجد محلّل `ELF64`/`PE` وآلة البايت كود (`VerifiedProgram` و`VmOutput`) واختبارات التراجع في وحدات `binary_vm/`: [`bounds.rs`](../examples/level-09-crypto-pqc/src/binary_vm/bounds.rs)، [`elf64.rs`](../examples/level-09-crypto-pqc/src/binary_vm/elf64.rs)، [`pe_coff.rs`](../examples/level-09-crypto-pqc/src/binary_vm/pe_coff.rs)، و[`vm.rs`](../examples/level-09-crypto-pqc/src/binary_vm/vm.rs).

```rust
#![forbid(unsafe_code)]
use core::ops::Deref;

const MAX_STACK: usize = 64; const MAX_MEM: usize = 16; const MAX_EMIT: usize = 16; const MAX_CODE_LEN: usize = 4096; const CAP_EMIT: u32 = 1 << 0;
const OP_HALT: u8 = 0; const OP_PUSH_U8: u8 = 1; const OP_ADD: u8 = 2; const OP_PUSH_I64: u8 = 3; const OP_SUB: u8 = 4; const OP_MUL: u8 = 5;
const OP_JMP: u8 = 6; const OP_STORE: u8 = 7; const OP_LOAD: u8 = 8; const OP_HOST_EMIT: u8 = 9; const OP_JZ: u8 = 10; const OP_JNZ: u8 = 11; const OP_DIV: u8 = 12;

#[derive(Debug, PartialEq, Eq)]
enum VmError { CodeTooLarge, OutOfFuel, StackOverflow, StackUnderflow, MemoryOutOfBounds, IntOverflow, DivisionByZero, CapabilityDenied, OutputLimitExceeded, BadOpcode, InvalidJumpTarget, MissingHalt }

struct VmStack { slots: [i64; MAX_STACK], len: usize }
impl VmStack {
    const fn new() -> Self { Self { slots: [0; MAX_STACK], len: 0 } }
    fn push(&mut self, v: i64) -> Result<(), VmError> { if self.len >= MAX_STACK { return Err(VmError::StackOverflow); } self.slots[self.len] = v; self.len += 1; Ok(()) }
    fn pop(&mut self) -> Result<i64, VmError> { let i = self.len.checked_sub(1).ok_or(VmError::StackUnderflow)?; self.len = i; Ok(self.slots[i]) }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VmOutput { slots: [i64; MAX_EMIT], len: usize }
impl VmOutput {
    const fn new() -> Self { Self { slots: [0; MAX_EMIT], len: 0 } }
    fn as_slice(&self) -> &[i64] { &self.slots[..self.len] }
    const fn len(&self) -> usize { self.len }
    const fn is_empty(&self) -> bool { self.len == 0 }
    fn push(&mut self, v: i64) -> Result<(), VmError> { if self.len >= MAX_EMIT { return Err(VmError::OutputLimitExceeded); } self.slots[self.len] = v; self.len += 1; Ok(()) }
}
impl Deref for VmOutput { type Target = [i64]; fn deref(&self) -> &[i64] { self.as_slice() } }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VerifiedProgram<'a> { code: &'a [u8] }
impl<'a> VerifiedProgram<'a> {
    fn verify(code: &'a [u8]) -> Result<Self, VmError> {
        if code.len() > MAX_CODE_LEN { return Err(VmError::CodeTooLarge); }
        let (mut valid, mut targets, mut ip) = ([0u64; 4], [0u64; 4], 0usize);
        while let Some(&op) = code.get(ip) {
            if ip < 256 { valid[ip >> 6] |= 1u64 << (ip & 63); }
            let width = match op {
                OP_HALT | OP_ADD | OP_SUB | OP_MUL | OP_DIV | OP_HOST_EMIT => 1,
                OP_PUSH_U8 => 2,
                OP_STORE | OP_LOAD => { if usize::from(*code.get(ip.checked_add(1).ok_or(VmError::BadOpcode)?).ok_or(VmError::BadOpcode)?) >= MAX_MEM { return Err(VmError::MemoryOutOfBounds); } 2 }
                OP_JMP | OP_JZ | OP_JNZ => { let t = usize::from(*code.get(ip.checked_add(1).ok_or(VmError::BadOpcode)?).ok_or(VmError::BadOpcode)?); targets[t >> 6] |= 1u64 << (t & 63); 2 }
                OP_PUSH_I64 => 9,
                _ => return Err(VmError::BadOpcode),
            };
            ip = ip.checked_add(width).filter(|&n| n <= code.len()).ok_or(VmError::BadOpcode)?;
        }
        if (0..4).any(|w| (targets[w] & !valid[w]) != 0) { return Err(VmError::InvalidJumpTarget); }
        Ok(Self { code })
    }

    fn execute(&self, mut fuel: u32, caps: u32) -> Result<(i64, VmOutput), VmError> {
        let (code, mut stack, mut mem, mut emitted, mut ip) = (self.code, VmStack::new(), [0i64; MAX_MEM], VmOutput::new(), 0usize);
        while let Some(&op) = code.get(ip) {
            fuel = fuel.checked_sub(1).ok_or(VmError::OutOfFuel)?; // سدّ ضد DoS بالحلقات اللانهائية
            let next_ip = |d: usize| ip.checked_add(d).ok_or(VmError::BadOpcode);
            match op {
                OP_HALT => return Ok((stack.pop()?, emitted)),
                OP_PUSH_U8 => { stack.push(i64::from(*code.get(next_ip(1)?).ok_or(VmError::BadOpcode)?))?; ip = next_ip(2)?; }
                OP_PUSH_I64 => {
                    let (s, e) = (next_ip(1)?, next_ip(9)?);
                    let bytes: [u8; 8] = code.get(s..e).ok_or(VmError::BadOpcode)?.try_into().map_err(|_| VmError::BadOpcode)?;
                    stack.push(i64::from_le_bytes(bytes))?; ip = e;
                }
                OP_ADD | OP_SUB | OP_MUL | OP_DIV => {
                    let (b, a) = (stack.pop()?, stack.pop()?);
                    if op == OP_DIV && b == 0 { return Err(VmError::DivisionByZero); }
                    let res = match op { OP_ADD => a.checked_add(b), OP_SUB => a.checked_sub(b), OP_MUL => a.checked_mul(b), _ => a.checked_div(b) };
                    stack.push(res.ok_or(VmError::IntOverflow)?)?; ip = next_ip(1)?; // يلتقط فخ i64::MIN / -1
                }
                OP_STORE => { *mem.get_mut(usize::from(*code.get(next_ip(1)?).ok_or(VmError::BadOpcode)?)).ok_or(VmError::MemoryOutOfBounds)? = stack.pop()?; ip = next_ip(2)?; }
                OP_LOAD => { if stack.len >= MAX_STACK { return Err(VmError::StackOverflow); } stack.push(*mem.get(usize::from(*code.get(next_ip(1)?).ok_or(VmError::BadOpcode)?)).ok_or(VmError::MemoryOutOfBounds)?)?; ip = next_ip(2)?; }
                OP_HOST_EMIT => { if (caps & CAP_EMIT) == 0 { return Err(VmError::CapabilityDenied); } let v = stack.pop()?; emitted.push(v)?; ip = next_ip(1)?; }
                // أهداف القفز مثبَتة سكونيًا داخل VerifiedProgram فلا حاجة لفحص target >= code.len() هنا
                OP_JMP | OP_JZ | OP_JNZ => { let t = usize::from(*code.get(next_ip(1)?).ok_or(VmError::BadOpcode)?); ip = if op == OP_JMP || { let c = stack.pop()?; (op == OP_JZ && c == 0) || (op == OP_JNZ && c != 0) } { t } else { next_ip(2)? }; }
                _ => return Err(VmError::BadOpcode),
            }
        }
        Err(VmError::MissingHalt)
    }
}

fn run_vm(code: &[u8], fuel: u32, caps: u32) -> Result<(i64, VmOutput), VmError> {
    VerifiedProgram::verify(code)?.execute(fuel, caps)
}

fn main() {
    let prog = [OP_PUSH_U8, 10, OP_PUSH_U8, 32, OP_ADD, OP_STORE, 0, OP_LOAD, 0, OP_HOST_EMIT, OP_LOAD, 0, OP_HALT];
    let verified = VerifiedProgram::verify(&prog).expect("verified once");
    assert_eq!(verified.execute(100, 0), Err(VmError::CapabilityDenied));
    let (top, out) = verified.execute(100, CAP_EMIT).expect("zero-alloc execute");
    assert_eq!((top, out.len(), out.is_empty(), &*out), (42, 1, false, &[42][..]));
    let loop_sum = [OP_PUSH_U8, 5, OP_STORE, 0, OP_PUSH_U8, 0, OP_STORE, 1, OP_LOAD, 1, OP_LOAD, 0, OP_ADD, OP_STORE, 1, OP_LOAD, 0, OP_PUSH_U8, 1, OP_SUB, OP_STORE, 0, OP_LOAD, 0, OP_JNZ, 8, OP_LOAD, 1, OP_HALT];
    assert_eq!((run_vm(&loop_sum, 200, 0), run_vm(&[OP_PUSH_U8, 0, OP_JMP, 1, OP_HALT], 10, 0)), (Ok((15, VmOutput::new())), Err(VmError::InvalidJumpTarget)));
    assert_eq!((run_vm(&[], 10, 0), run_vm(&vec![OP_HALT; MAX_CODE_LEN + 1], 0, 0), run_vm(&[OP_JMP, 0], 50, 0)), (Err(VmError::MissingHalt), Err(VmError::CodeTooLarge), Err(VmError::OutOfFuel)));
    assert_eq!(VerifiedProgram::verify(&[OP_STORE, MAX_MEM as u8, OP_HALT]), Err(VmError::MemoryOutOfBounds));
    println!("VerifiedProgram + inline buffers passed: Ok(42), loop_sum=15"); // VerifiedProgram + inline buffers passed: Ok(42), loop_sum=15
}
```

### تفكيك صياغة Rust في آلة البايت كود (`while let Some(&op)` و `*mem.get_mut(slot)`)

- **`while let Some(&op) = code.get(ip)`:** حلقة مطابقة نمط تخرج نظيفًا عند وصول `ip` لنهاية البايت كود دون فحص `ip < code.len()` ثم فهرسة مزدوجة، ويفك `&op` المرجع `&u8` إلى بايت `u8`.
- **`*mem.get_mut(slot).ok_or(VmError::MemoryOutOfBounds)? = val;`:** يُرجع `get_mut(slot)` القيمة `Option<&mut i64>`؛ بعد تحويل `None` إلى خطأ مهيكل عبر `ok_or(...)?`، يكتب `*` القيمة الجديدة مباشرةً في الخانة المفحوصة بلا أي `unsafe`.

- **تطبيق عملي قابل للتشغيل:** استعرض محلّلات `ELF64`/`PE` الصفرية النسخ وآلة البايت كود تحت `#![forbid(unsafe_code)]` في [`bounds.rs`](../examples/level-09-crypto-pqc/src/binary_vm/bounds.rs) و[`elf64.rs`](../examples/level-09-crypto-pqc/src/binary_vm/elf64.rs) و[`pe_coff.rs`](../examples/level-09-crypto-pqc/src/binary_vm/pe_coff.rs) و[`vm.rs`](../examples/level-09-crypto-pqc/src/binary_vm/vm.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`.
- **أهداف الاختبار العشوائي والتراجع (`level-09-fuzz`):** راجع `fuzz_parse_binary` و`fuzz_differential_binary` و`fuzz_elf64_phdrs_structured` و`fuzz_pe_sections_structured` و`fuzz_run_vm` و`fuzz_vm_structured` في [`examples/level-09-fuzz/src/binary_vm.rs`](../examples/level-09-fuzz/src/binary_vm.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-fuzz`.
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

ما نتيجة تشغيل `run_vm` على البرنامج `[1, 255, 1, 1, 2, 0]` إذا كان الوقود `fuel = 2` فقط؟

```rust
fn check_fuel(steps_needed: u32, fuel: u32) -> Result<u32, &'static str> {
    fuel.checked_sub(steps_needed).ok_or("OutOfFuel")
}

println!("fuel=2 -> {:?} | fuel=4 -> {:?}", check_fuel(4, 2), check_fuel(4, 4));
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
    println!("PE/COFF summary verified: {:?}", parse_pe_coff_summary(&pe)); // PE/COFF summary verified: Some((80, 34404, 5))
}
```

</details>

---

- حصّن محلّلات **ELF/PE** بـ `#![forbid(unsafe_code)]` و `usize::try_from` و `checked_mul`/`checked_add` و `slice.get()` بلا أي تحويل مؤشرات خام، واعتمد في ELF على **`Program Headers`** كرؤية التحميل الحقيقية.
- حصّن كل **آلة بايت كود (VM)** بـ 6 سدود: **سقف وقود (`fuel`)**، **مكدس وذاكرة محدودة**، **صلاحيات Hostcall صريحة**، **تصنيف أخطاء مهيكل مع حسابات `checked_*` بلا `panic!`**، **اختبار `0 panics`**، و**التحقق السكوني من حدود أهداف القفز (`verify_jump_targets`)**.
- اربط محلّلات الملفات والـ VMs دائمًا باختبارات **`cargo-fuzz`** والاختبار التفاضلي لضمان ثابت `0 panics` قبل الإنتاج.

**المصادر:** [مواصفات ELF64 (TIS)](https://refspecs.linuxfoundation.org/elf/elf.pdf)، [Microsoft PE/COFF Format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)، [High Assurance Rust](https://highassurance.rs/)، حزمتا [`object`](https://docs.rs/object/) و [`goblin`](https://docs.rs/goblin/) | **السابق:** [9.4 الاختبار العشوائي (`cargo-fuzz`) وتحصين سلسلة التوريد](04-fuzzing-and-supply-chain-hardening.md) | **التالي:** [10.1 البرمجة بدون مكتبة قياسية (`#![no_std]` و `alloc`)](../level-10-os-nostd-and-ebpf/01-no-std-and-alloc.md) | **الدليل:** [دليل المستوى](./README.md)
