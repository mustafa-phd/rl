# 11.1 الهندسة العكسية ولغة التجميع (`x86_64` / `ARM64`)

عندما تترجم برنامج Rust، يحوّله المترجم إلى تعليمات آلة رقمية داخل ملف تنفيذي (بصيغة **`ELF`** — *Executable and Linkable Format* على Linux). **الهندسة العكسية (`Reverse Engineering`)** وقراءة **لغة التجميع (`Disassembly`)** تعني قراءة هذه التعليمات للتحقق مما ولّده المترجم فعليًا، وحتى لتحليل **الثنائيات المجرَّدة (`Stripped Binaries`)** التي حُذفت منها أسماء الدوال.

**خريطة الدرس:** برنامج عملي لدالة `fast_xor` على شريحة بايتات ← اتفاقيات الاستدعاء وإطارات المكدس ← قراءة تفكيك `objdump` الحقيقي سطرًا بسطر ← تثبيت حدود الواجهة الثنائية في Rust ← المؤشرات العريضة وجدول الدوال الافتراضية ← تحسينات الفجوات ومختبر الثنائي المجرَّد ← مثال عملي وخطأ كائن السمة ← ملحق التحصين المتقدّم للإنتاج.

## برنامجك الأول: دالة `fast_xor` على شريحة بايتات

**المشكلة:** كيف تُترجَم حلقة Rust آمنة تمرّ على شريحة `&mut [u8]` إلى تعليمات معالج فعلية دون فحوصات حدود زائدة، وكيف نتحقق من ذلك في ملف تنفيذي (`ELF`)؟

**التشبيه:** فحص التجميع يشبه **تصوير المحرّك بالأشعة السينية أثناء العمل**: ترى في الكود المصدري حلقة `for` بسيطة، وتكشف الأشعة (`objdump`) كيف فكّها المترجم إلى سجلات سريعة وتدوير بتّات بلا قفزات فحص حدود؛ ويتوقف التشبيه لأن المترجم قد يضمّن الدالة بالكامل ما لم نمنع التضمين بـ `#[inline(never)]`.

```rust
#[inline(never)]
pub fn fast_xor(buf: &mut [u8], mut key: u8) {
    for byte in buf.iter_mut() {
        *byte ^= key;
        key = key.rotate_left(1);
    }
}

fn main() {
    let mut payload = [0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48];
    fast_xor(&mut payload, 0x5A);
    println!("first=0x{:02X} | last=0x{:02X}", payload[0], payload[7]);
    // first=0x1B | last=0x65
}
```

**شرح خطوةً بخطوة:**
1. يمنع `#[inline(never)]` المترجم من دمج الدالة في المستدعي، فتظهر برمز مستقل يمكن تفكيكه بـ `objdump -dC`.
2. تمرّ `buf.iter_mut()` على كل بايت وتنفّذ عملية `XOR` مع `key` ثم تُدوّر بتّات `key` يسارًا بمقدار بتّ واحد (`rotate_left(1)`).
3. لأن المكرّر يثبت حدود الشريحة للمترجم، يولّد `LLVM` حلقة سريعة خالية تمامًا من نداءات `panic_bounds_check` — وسنقرأ تفكيكها الحقيقي سطرًا بسطر بعد اتفاقيات الاستدعاء مباشرةً.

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

## 2. قراءة تفكيك `objdump` الحقيقي سطرًا بسطر (`fast_xor`)

**المشكلة:** كيف تربط بين كود Rust المصدري لدالة `fast_xor(buf: &mut [u8], key: u8)` وبين تعليمات `x86_64` الفعلية التي يولّدها `rustc --release` في ملف `ELF`؟

**التشبيه:** قراءة التجميع بعد تحسين `--release` تشبه **مراجعة خطة طباخ محترف يقطّع 4 خضراوات معًا بضربة واحدة بدل واحدة تلو الأخرى**؛ يعيد LLVM صياغة الحلقة ليضاعف السرعة 4 مرّات (`Loop Unrolling`) مع الحفاظ على المعنى الرياضي نفسه.

عند بناء المثال المرفق `cargo build --manifest-path examples/Cargo.toml -p level-11-security --example fast_xor_demo --release` وتشغيل `objdump -dC -M intel`، يولّد المترجم التعليمات الحرفية التالية:

```text
0000000000014e20 <fast_xor_demo::fast_xor>:
   14e20: 48 85 f6             test   rsi,rsi          ; هل len == 0؟ (الشريحة في rdi=ptr, rsi=len)
   14e23: 74 60                je     14e85            ; إن كانت فارغة اقفز فورًا إلى ret
   14e25: 48 89 f1             mov    rcx,rsi          ; rcx = len (لحساب الباقي len % 4)
   14e28: 48 89 f8             mov    rax,rdi          ; rax = ptr (مؤشر القراءة والكتابة المتحرك)
   14e2b: 48 83 e1 03          and    rcx,0x3          ; rcx = len & 3 (باقي القسمة على 4)
   14e2f: 74 1b                je     14e4c            ; إذا كان الباقي 0 انتقل للحلقة الرئيسية
   14e40: 30 10                xor    BYTE PTR [rax],dl ; *rax ^= key (المفتاح u8 في dl)
   14e42: 48 ff c0             inc    rax              ; التقدّم للبايت التالي (ptr += 1)
   14e45: d0 c2                rol    dl,1             ; key = key.rotate_left(1)
   14e47: 48 ff c9             dec    rcx              ; إنقاص عدّاد الباقي
   14e4a: 75 f4                jne    14e40            ; كرّر حتى ينتهي الباقي
   14e4c: 48 83 fe 04          cmp    rsi,0x4          ; هل len < 4؟
   14e50: 72 33                jb     14e85            ; إن كان أقل من 4 فقد انتهينا -> ret
   14e52: 48 01 f7             add    rdi,rsi          ; rdi = ptr + len (حساب مؤشر النهاية)
   14e60: 30 10                xor    BYTE PTR [rax],dl      ; بايت 0: *rax ^= key
   14e62: 89 d1                mov    ecx,edx                ; نسخة مؤقتة من key في cl
   14e64: d0 c1                rol    cl,1                   ; تدوير 1 بت للبايت الثاني
   14e66: 30 48 01             xor    BYTE PTR [rax+0x1],cl  ; بايت 1: *(rax+1) ^= rol(key, 1)
   14e69: 89 d1                mov    ecx,edx
   14e6b: c0 c1 02             rol    cl,0x2                 ; تدوير 2 بت للبايت الثالث
   14e6e: 30 48 02             xor    BYTE PTR [rax+0x2],cl  ; بايت 2: *(rax+2) ^= rol(key, 2)
   14e71: 89 d1                mov    ecx,edx
   14e73: c0 c1 03             rol    cl,0x3                 ; تدوير 3 بت للبايت الرابع
   14e76: 30 48 03             xor    BYTE PTR [rax+0x3],cl  ; بايت 3: *(rax+3) ^= rol(key, 3)
   14e79: 48 83 c0 04          add    rax,0x4                ; التقدّم 4 بايتات دفعة واحدة
   14e7d: c0 c2 04             rol    dl,0x4                 ; تحديث key بـ 4 تدويرات للدورة التالية
   14e80: 48 39 f8             cmp    rax,rdi                ; هل بلغ المؤشر نهاية الشريحة؟
   14e83: 75 db                jne    14e60                  ; إذا لم يبلغها عد إلى بداية الحلقة
   14e85: c3                   ret                           ; عودة فورية بلا prologue/epilogue!
```

**شرح خطوةً بخطوة:**
1. **تمرير المعاملات:** الشريحة `&mut [u8]` مؤشر عريض يحتل سجلّين (`rdi = ptr` و`rsi = len`)، والمعامل الثالث `key: u8` يصل في البايت الأدنى من `rdx` وهو السجل **`dl`**؛ ولأنها دالة ورقية (`Leaf`) بلا متغيرات مكدس، استغنى المترجم عن `push rbp` و`sub rsp`.
2. **معالجة الباقي وحلقة 4×:** يفحص `test rsi, rsi` فراغ الشريحة، ثم تعالج الحلقة القصيرة (`14e40..14e4a`) الباقي `len & 3` بايتًا تلو بايت، وبعدها تحسب `add rdi, rsi` عنوان النهاية وتعالج الحلقة الرئيسية (`14e60..14e83`) **4 بايتات في كل دورة** مع `add rax, 0x4` و`rol dl, 0x4`.
3. **غياب فحص الحدود:** لاحظ عدم وجود أي نداء إلى `panic_bounds_check` في كامل الدالة؛ لأن المكرّر `iter_mut()` يضمن حسابيًا أن `rax` لا يتجاوز `rdi` أبدًا.

---

## 3. تثبيت الواجهة الثنائية (`ABI`) في Rust: لماذا `extern "Rust"` غير مستقر؟

**المشكلة:** يغيّر مترجم Rust ترتيب حقول الهياكل ويشوّه أسماء الدوال افتراضيًا لتحسين الأداء، فكيف نثبّت اسم الدالة وتخطيط الهيكل للتعامل مع C أو لتتبّعها في التجميع؟

**التشبيه:** واجهة `extern "Rust"` تشبه **مخزنًا داخليًا يعيد ترتيب رفوفه كل أسبوع لتسريع الجلب**، بينما `#[repr(C)]` و`extern "C"` هما **مخطط جمركي موحّد** لا يتغير؛ ويتوقف التشبيه لأن `#[unsafe(no_mangle)]` تثبّت اللافتة فقط ولا تثبّت ترتيب الرفوف.

```rust
#[repr(C)]
pub struct Packet {
    pub tag: u8,
    pub len: u32,
}

/// # Safety
/// يجب أن يكون `p` إما مؤشرًا صفريًا أو مؤشرًا صالحًا ومُحاذًى إلى `Packet` مهيّأ.
// SAFETY: اسم الرمز `add_len` فريد ولا يتصادم مع رموز الرابط.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn add_len(p: *const Packet, extra: u32) -> u32 {
    std::panic::catch_unwind(|| {
        if p.is_null() {
            return 0;
        }
        // SAFETY: تحققنا من عدم فراغ `p` ويضمن المستدعي صلاحية ومحاذاة `Packet`.
        unsafe { (*p).len }.wrapping_add(extra)
    })
    .unwrap_or(0)
}

#[test]
fn abi_layout_and_add_len() {
    let pkt = Packet { tag: 1, len: 64 };
    // SAFETY: `&raw const pkt` مؤشر صالح ومُحاذًى إلى `Packet` مهيّأ على المكدس.
    let sum = unsafe { add_len(&raw const pkt, 16) };
    assert_eq!((sum, std::mem::size_of::<Packet>()), (80, 8));
}
```

**شرح خطوةً بخطوة:**
1. يمنع `#[repr(C)]` إعادة ترتيب الحقول (`Struct Field Reordering`) التي يجريها `#[repr(Rust)]` لتقليص الحشو (`Padding`) وإسقاط الأنواع الصفرية (`ZST`).
2. تمنع `#[unsafe(no_mangle)]` (الإلزامية في **Rust 2024** لأن تصادم الرموز وقت الربط يسبّب **سلوكًا غير معرَّف `UB`**) تشويه الاسم (`Name Mangling`) فقط، بينما تثبّت `extern "C"` اتفاقية الاستدعاء (`System V AMD64` أو `AAPCS64`).
3. عبر حدود `extern "C"` نمرّر المؤشر الخام `*const Packet` بدل المرجع `&Packet` مع وسم `unsafe` وتوثيق `/// # Safety` وفحص `p.is_null()`، ونغلّف الجسم بـ `std::panic::catch_unwind` لمنع تسرّب الذعر عبر `ABI`؛ ولظهور الدالة مستقلّةً في التجميع داخل نفس الحزمة دون تضمين، أضف `#[inline(never)]`.

*(تذكير سريع: في `size_of::<Packet>()` يمرّر `::<T>` النوع صراحةً وقت الترجمة؛ راجع [الدرس 1.1](../level-01-foundations/01-cargo-variables-and-types.md) و[الدرس 2.2](../level-02-domain-and-abstractions/02-generics-and-trait-bounds.md)).*

---

## 4. المؤشرات العريضة (`Fat Pointers`) وجدول الدوال الافتراضية (`Vtable`)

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

## 5. تحسينات الفجوات (`Niche Optimizations`)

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

## 6. مختبر هندسة عكسية عملي: فك قفل ثنائي مجرَّد (`re_vault_target`)

**المشكلة:** كيف تستخرج مفتاح فتح خزنة من ملف تنفيذي مجرَّد من الرموز (`-C strip=symbols`) لا يحتوي كلمة المرور بنصٍّ واضح في `.rodata`؟

**التشبيه:** تحليل ثنائي مجرَّد يشبه **فحص قفل ميكانيكي عبر سماع طقّات أسنانه**: لا توجد لافتة مكتوب عليها الرقم السري، لكنك تتبع مسار الرسالة النصية في `.rodata` لتصل إلى دالة الفحص، وتقرأ عمليات التدوير والـ `XOR` على المعالج، ثم تعكسها رياضيًا.

ابنِ هدف المختبر المجرَّد من الرموز داخل حزمة المستوى 11 وجرّبه بالأوامر التالية:

```bash
# 1) بناء الثنائي المجرَّد من الرموز وتجربة مفتاح خاطئ:
rustc --edition 2024 -O -C strip=symbols \
  examples/level-11-security/examples/re_vault_target.rs -o /tmp/re_vault_target
/tmp/re_vault_target wrongkey      # يطبع: LOCKED

# 2) تأكّد من غياب المفتاح النصي واستخرج نقاط الارتكاز (.rodata) ثم فكّ التجميع:
strings /tmp/re_vault_target | grep -E "LOCKED|UNLOCKED|usage:"
readelf -S /tmp/re_vault_target | grep -E "\.text|\.rodata"
objdump -d -M intel /tmp/re_vault_target | grep -B 20 -A 25 "rol"
```

**منهجية التحليل (دون حرق الحل):**
1. ابحث عن السلسلتين `"UNLOCKED"` و`"LOCKED"` في `.rodata`، ثم تتبّع الإشارة إليهما في `.text` (باستخدام `objdump -d -M intel` أو **Ghidra**) للوصول إلى دالة التحقق.
2. حدّد الثوابت الثلاثة داخل حلقة الفحص: القيمة الابتدائية للحالة، ومقدار التدوير اليساري (`rol`), وثابت الجمع، والمصفوفة المستهدفة المكونة من `8` بايتات في `.rodata`.
3. اعكس الخطوات بالترتيب المعاكس لكل بايت (طرح الثابت ← تدوير يميني ← `XOR` مع الحالة السابقة)، ثم مرّر المفتاح المستخرج إلى `/tmp/re_vault_target <KEY>` لتتأكّد من طباعة **`UNLOCKED`**، وبعدها طبّق `recover_stripped_vault_key()` في مختبر [`exercises/ex-11-hardening`](../exercises/ex-11-hardening/src/symbol_and_vtable.rs).

---

## مثال عملي: تتبّع بصمة ABI و `Vtable` واسم النوع في `.rodata`

**المشكلة:** نريد التحقق عمليًا من أن الثنائي يحتفظ بحجم المؤشر العريض (`2 * usize`) وباسم النوع في `.rodata` مع تثبيت توقيع دالة `extern "C"`.

**التشبيه:** يشبه ذلك **بصمة طرود مشحونة**: حتى لو نزعت اسم الموظف (`strip`)، تبقى أبعاد الصندوق (`16B`) وملصق المحتوى (`.rodata`) واضحَين على جهاز الفحص.

<!-- verify: nondeterministic-stdout -->
```rust
use std::{any::type_name, mem::size_of};
trait Verifier {
    fn check(&self, token: u64) -> bool;
}
struct Gate { key: u64 }
impl Verifier for Gate {
    fn check(&self, token: u64) -> bool {
        (token ^ self.key) == 0
    }
}
let gate = Gate { key: 0xDEAD_BEEF };
let obj: &dyn Verifier = &gate; // زوج (data_ptr, vtable_ptr) بحجم 16B
assert!(obj.check(0xDEAD_BEEF));
println!("type={} | dyn_size={}B", type_name::<Gate>(), size_of::<&dyn Verifier>());
// type=<crate>::Gate | dyn_size=16B
```

**شرح خطوةً بخطوة:**
1. يحوّل التعيين `let obj: &dyn Verifier = &gate;` المرجع العادي إلى مؤشّر عريض يحمل عنوان `gate` وعنوان جدول `Vtable`.
2. يؤكّد `size_of::<&dyn Verifier>() == 2 * size_of::<usize>()` حجم `16` بايت على معمارية 64-بت.
3. تكشف `type_name::<Gate>()` أن سلاسل أسماء الأنواع تبقى مخزَّنة في قسم `.rodata` حتى بعد تجريد جدول الرموز.

> **حزمة عملية ومختبر بداية:** جرّب `fast_xor_demo` و`re_vault_target` ومصنّف تشويه الرموز `classify_rust_symbol` ومحلّل ترويسة `parse_vtable_header` في [`examples/level-11-security`](../examples/level-11-security)، وطبّقها مع `recover_stripped_vault_key` من اختبارات فاشلة في [`exercises/ex-11-hardening`](../exercises/ex-11-hardening/src/lib.rs).

### خطأ قريب (Near-Miss)

عند تصميم سمة لفحص البايتات عبر إرسال ديناميكي (`&dyn RawInspect`)، قد يضيف المبرمج دالة عامة `<T>` داخل السمة دون أن ينتبه إلى أن جدول `Vtable` ثابت الحجم وقت الترجمة:

```rust,compile_fail,E0038
trait RawInspect {
    fn decode<T>(&self, x: T); // دالة عامة لا يمكن وضعها في Vtable ثابت!
}

// ❌ خطأ ترجمة E0038: سمة غير متوافقة مع التوجيه الديناميكي (Not Dyn-Compatible)
fn inspect(v: &dyn RawInspect) {
    let _ = v;
}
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

### 2. فحص التجميع الفعلي والدفاعات الافتراضية لثنائي `ELF` (`objdump`, `readelf`)

استخدم الأوامر التالية لفحص التجميع الناتج وتقليص الرموز، والتحقق بـ `readelf` مما يفعّله `rustc` **افتراضيًا** على Linux دون أي `RUSTFLAGS`:

```bash
# 1) فك تجميع دالة واحدة بتحسينات الإصدار (cargo-show-asm أو objdump -dC):
cargo asm --release --example fast_xor_demo fast_xor_demo::fast_xor
objdump -dC -M intel target/release/examples/fast_xor_demo | grep -A 28 "<fast_xor_demo::fast_xor>:"

# 2) فحص دفاعات ELF الافتراضية على Linux (PIE + NX + RELRO مفعّلة افتراضيًا بلا RUSTFLAGS):
readelf -h target/release/examples/fast_xor_demo | grep Type
# Type: DYN (Position-Independent Executable file)
readelf -lW target/release/examples/fast_xor_demo | grep -E "GNU_STACK|GNU_RELRO"
# GNU_STACK ... RW (NX مفعّل) | GNU_RELRO ... R (RELRO مفعّل)
readelf -d target/release/examples/fast_xor_demo | grep -E "BIND_NOW|FLAGS"

# 3) إزالة المسارات وتجريد الرموز أو فصل DWARF في أرشيف .dwp (مع debuginfo=2):
RUSTFLAGS="-C debuginfo=2 -C split-debuginfo=packed -C strip=symbols -C panic=abort \
  -C link-arg=-Wl,-z,relro,-z,now --remap-path-prefix=$HOME=/build --remap-path-prefix=$PWD=/src" \
  cargo build --release
```

لاحظ أن `rustc` على `x86_64-unknown-linux-gnu` يفعّل التنفيذ المستقل عن الموضع (**`PIE`**) ومنع التنفيذ على المكدّس (**`NX`**) وحماية جداول إعادة التموضع للقراءة فقط (**`Partial RELRO`**) تلقائيًا دون أي أعلام إضافية.

تضيف بعض توزيعات Linux علم الربط الفوري `BIND_NOW` لـ `Full RELRO` افتراضيًا؛ لذا مرّر `-C link-arg=-Wl,-z,relro,-z,now` صراحةً لضمان `Full RELRO` على كل التوزيعات، وتفاصيل التحصين العتادي في [الدرس 11.2](02-memory-mitigations-and-side-channels.md).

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
