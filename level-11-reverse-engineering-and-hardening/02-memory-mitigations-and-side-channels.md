# 11.2 دفاعات استغلال الذاكرة والقنوات الجانبية (`ASLR`, `PIE`, `CFI`, `Spectre`)

أمان الذاكرة في Rust يغلق معظم ثغرات التجاوز، لكن عند الربط مع **C/FFI** أو `unsafe` أو مقاومة **القنوات الجانبية للمعالج (`Spectre` وتوقيت الكاش)** يجب تفعيل دفاعات المترجم والعتاد (**`PIE`/`ASLR`**، **`NX/DEP`**، **`Full RELRO`**، **`Stack Canaries`**، **`CFI`/`KCFI`**، **`Intel CET` / `ARM PAC+BTI`**) وكتابة الشيفرات الحساسة بنمط **ثابت الزمن وخالٍ من الفهارس المعتمدة على السر**.

**خريطة الدرس:** سنبدأ بمثال عملي قابل للتشغيل لـ `ct_lookup` و `spectre_safe_get`، ثم نفكّك صياغة Rust من المبادئ الأولى (`wrapping_sub`، `&[u8; 8]` مقابل `&[u8]`، و `E0594`)، ثم نغوص في دفاعات الاستغلال الثنائية والعتادية وحدودها أمام هجمات البيانات فقط (**Data-Only Attacks**)، وأخيرًا نشرح ميكانيكا القنوات الجانبية الدقيقة (**Spectre v1/v2**، **Flush+Reload**، **Prime+Probe**، وإعادة توليد الفروع في LLVM).

> **حدود الملكية والترابط المنهجي:** يبني هذا الدرس (**11.2**) على بدائيات التشفير ثابتة الزمن (`subtle`) وتصفير الأسرار (`zeroize`) المشروحة بمرجعية كاملة في [9.2 التشفير الكلاسيكي، العمليات ثابتة الزمن، وتصفير الأسرار](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md)، ويركّز هنا حصريًا على **دفاعات المترجم والرابط والعتاد** (`PIE`/`ASLR`, `NX`, `Full RELRO`, `Stack Canaries`, `CFI`/`KCFI`, `Intel CET`/`ARM PAC+BTI`) و**القنوات الجانبية المعمارية الدقيقة** (`Spectre v1/v2`, `Flush+Reload`, `Prime+Probe`, `lfence`/`csdb`).

## مثال عملي: بحث في جدول بزمن وكاش ثابتين + قناع حدود ضد Spectre v1

```rust
// ملاحظة حدّية: `black_box` تلميح للمُحسِّن للتعليم والقياس فقط، وليس حاجزًا أمنيًا لزمن ثابت أو ضد Spectre
use std::hint::black_box;

// 1) Constant-Time Table Lookup: يزور كل الخانات فلا يكشف خط الكاش الفهرس السري `secret_idx`
fn ct_lookup(table: &[u8; 8], secret_idx: usize) -> u8 {
    let mut out = 0u8;
    for (i, &val) in table.iter().enumerate() {
        let mask = 0u8.wrapping_sub(((i ^ secret_idx) == 0) as u8); // 0xFF عند التطابق، 0x00 خلاف ذلك
        out |= black_box(val & mask);
    }
    out
}

// 2) Spectre v1 Bounds Masking: حتى لو خُمّن الفرع خطأً، القناع يُقيّد الفهرس داخل المصفوفة
fn spectre_safe_get(buf: &[u8; 8], idx: usize) -> Option<u8> {
    if idx >= buf.len() { return None; }
    Some(buf[black_box(idx & (buf.len() - 1))])
}

fn main() {
    let sbox = [0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5];
    assert_eq!((ct_lookup(&sbox, 3), spectre_safe_get(&sbox, 7), spectre_safe_get(&sbox, 99)), (0x7B, Some(0xC5), None));
    println!("constant-time & spectre-safe lookup verified");
}
```

### تفكيك صياغة Rust من المبادئ الأولى (الأقنعة البتّية والأنواع الثابتة)

- **بناء القناع بالمتمّم الثنائي (`0u8.wrapping_sub(cond as u8)`):**
  - تحويل `bool` إلى `u8` يعطي `0` (`false`) أو `1` (`true`).
  - عند الطرح الدائري (`wrapping_sub` modulo 256):
    - إذا كان `cond == false`: `0u8.wrapping_sub(0) == 0x00` (`0000_0000`) -> `val & 0x00 == 0`.
    - إذا كان `cond == true`: `0u8.wrapping_sub(1) == 0xFF` (`1111_1111`) -> `val & 0xFF == val`.
  - لماذا `wrapping_sub` وليس `-` العادي؟ لأن `0u8 - 1` يُحدث `panic!` (فيضان سفلي) في بناء Debug، كما أن القناع البتّي يلغي الحاجة لجملة `if` شرطية!
- **`&[u8; 8]` (مرجع مصفوفة ثابتة الحجم) مقابل `&[u8]` (شريحة):**
  - **`&[u8; 8]`** مؤشر نحيف (**Thin Pointer** بحجم 8 بايت على 64-بت) لأن الطول `8` جزء من النوع نفسه ومعروف وقت الترجمة؛ ذلك يتيح استخدام القناع `idx & (buf.len() - 1)` (`idx & 7`) لأن الطول قوة للعدد 2 مضمونة بالنوع بلا قراءة `len` من الذاكرة (والتي قد تتأخر في الكاش وتفتح نافذة Spectre v1).
  - **`&[u8]`** مؤشر سمين (**Fat Pointer** بحجم 16 بايت: `(ptr, len)`) طوله ديناميكي وقت التشغيل، ولا يضمن أنه قوة للعدد 2.
- **لماذا يمنع `&` التعديل وقت الترجمة (`E0594`)؟** المرجع المشترك `&T` في Rust يحمل ضمان عدم التعديل (إلا عبر `UnsafeCell`) فيمنع المترجم أي إسناد إليه قبل توليد كود الآلة، وهو ما يتكامل مع حماية العتاد لصفحات الثوابت `.rodata` للقراءة فقط وصفحات البيانات بـ `NX`.

### تفعيل دفاعات المترجم (`RUSTFLAGS`) والمقارنة ثابتة الزمن (`subtle`)

```bash
# 1) تفعيل Full RELRO و PIE على الإصدار المستقر (يمنع تعديل جدول GOT):
RUSTFLAGS="-C relocation-model=pic -C link-arg=-Wl,-z,relro,-z,now" cargo build --release

# 2) تفعيل حراس المكدس و CFI (على Nightly مع LTO خصوصًا عند الربط بـ C/FFI؛ يتطلب `-Z build-std` مكوّن `rust-src` على nightly):
RUSTFLAGS="-Z stack-protector=strong -Z sanitizer=cfi -C lto -C embed-bitcode=yes -C codegen-units=1" \
  cargo +nightly build --release -Z build-std --target x86_64-unknown-linux-gnu
```

```rust
// [خارجي: يتطلب حزمة subtle = "2"]
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

// مقارنة وسم مصادقة (MAC/HMAC) بزمن ثابت بلا تفرّع مبكر يسرّب عدد البايتات المتطابقة
fn verify_tag_and_select(expected: &[u8; 32], actual: &[u8; 32], secret: u32, fallback: u32) -> (Choice, u32) {
    let is_valid: Choice = expected.ct_eq(actual);              // مقارنة ثابتة الزمن لكل البايتات
    let out = u32::conditional_select(&fallback, &secret, is_valid); // اختيار بلا فرع شرطي
    (is_valid, out)
}
```

> **حزمة عملية:** جرّب دفاعات المستوى 11 (`spectre_safe_get`، و `ct_lookup` بـ `subtle`، والتحقق من البصمة المثبّتة، وحاوية `SecretMaterial` المبنية على `zeroize::Zeroizing`) في `hardening.rs` داخل [`examples/level-11-security`](../examples/level-11-security) (بينما توجد بدائيات التشفير الأساسية `SecretKey` و `constant_time_eq` في [`examples/level-09-crypto-pqc`](../examples/level-09-crypto-pqc)).
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق `spectre_safe_get` وحارس الشريحة المستعار `SecretBuf<'a>` (حجب `Debug` وتصفير عند `Drop` بلا `unsafe`) من اختبارات فاشلة بصفر تبعيات في [`ex-11-hardening`](../exercises/ex-11-hardening/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-11-hardening`.

### خطأ قريب (Near-Miss)

```rust
// ❌ محاولة تعديل شريحة قراءة فقط (.rodata / NX) عبر مرجع مشترك
fn corrupt_rodata(ro: &[u8]) {
    ro[0] = 0x90; // خطأ ترجمة E0594: cannot assign to `ro[_]`, which is behind a `&` reference
}
fn main() { corrupt_rodata(b"CONST"); }
```

**لماذا يفشل؟** `&[u8]` يمنع التعديل وقت الترجمة بالخطأ **`E0594`**، وعلى مستوى العتاد تُوسم صفحات الثوابت للقراءة فقط وصفحات البيانات بـ **`NX/DEP`** (غير قابلة للتنفيذ) لمنع حقن الشيفرة.

---

## دفاعات استغلال الذاكرة الثنائية والعتادية بعمق (`Exploit Mitigations`)

في الأنظمة الإنتاجية (خصوصًا عند ربط Rust بمكتبات C/C++ مثل OpenSSL أو SQLite أو مشغّلات النواة)، نطبّق **الدفاع بالعمق (Defense-in-Depth)** عبر ست طبقات متكاملة:

### 1. العشوائية وحماية الصفحات (`ASLR + PIE`، `NX/DEP`، و `Partial` مقابل `Full RELRO`)

- **`ASLR` + `PIE` (`-C relocation-model=pic`):**
  - `ASLR` (من النواة) يُعشوائي عناوين قاعدة المكدس والكومة والمكتبات عند كل تشغيل، لكنه **لا يُعشوائي قسم `.text` للثنائي نفسه إلا إذا بُني كـ PIE**.
  - **كيف يُكسر ASLR؟** عبر **ثغرة تسريب معلومة واحدة (`Information Leak`)** — مثل قراءة خارج الحدود أو مؤشر غير مهيأ في FFI — تكشف عنوانًا واحدًا في `.text` أو `libc`؛ بطرح الإزاحة الثابتة يحسب المهاجم العنوان الأساسي الكامل ويبني سلسلة **ROP** بدقة! لذلك ASLR حاجز احتمالي يحتاج إلى طبقة CFI فوقه.
- **`NX/DEP` (`W^X` — Write XOR Execute):**
  - يوسم العتاد (بت `NX`/`XD` في جدول الصفحات) صفحات المكدس والكومة والبيانات بأنها **قابلة للكتابة وغير قابلة للتنفيذ**، وصفحات `.text` بأنها **قابلة للتنفيذ وغير قابلة للكتابة**؛ مما يُنهي حقن Shellcode المباشر ويجبر المهاجم على إعادة استخدام الشيفرة الموجودة (**ROP/JOP**).
- **`Partial RELRO` مقابل `Full RELRO` (ميكانيكا اختطاف `GOT/PLT`):**
  - عند استدعاء دالة من مكتبة ديناميكية (`libc`)، يمر الاستدعاء عبر **PLT** الذي يقفز للعنوان المخزّن في جدول **GOT** (`.got.plt`).
  - مع **`Partial RELRO`** (`-Wl,-z,relro`) يبقى `.got.plt` **قابلًا للكتابة** لدعم الربط الكسول (**Lazy Binding**)، فيستطيع مهاجم يملك كتابة عشوائية (`Arbitrary Write`) استبدال عنوان `free@GOT` بـ `system`!
  - مع **`Full RELRO`** (`-Wl,-z,relro,-z,now`) يحلّ المحمّل الديناميكي (`ld.so`) جميع الرموز عند التشغيل ثم يوسم `.got` و `.got.plt` **للقراءة فقط** قبل دخول `main()`، فيُغلق باب GOT Overwrite نهائيًا.

### 2. حراس المكدس وتكامل تدفق التحكم (`Stack Canaries`، `CFI`/`KCFI`، و `CET`/`PAC`)

- **حراس المكدس (`-Z stack-protector=strong`):**
  - يضع المترجم قيمة عشوائية لكل عملية (مقروءة من `TLS` مثل `fs:0x28` على `x86_64`) بين المخازن المحلية وعنوان العودة المحفوظ على المكدس، ويفحصها قبل `ret`؛ عند أي تعديل يقفز فورًا إلى `__stack_chk_fail` ويُنهي العملية.
- **حماية الحافة الأمامية (`Forward-Edge CFI`: `-Z sanitizer=cfi` مقابل `KCFI`):**
  - تحمي الاستدعاءات غير المباشرة (`call rax` / `blr x8` — مثل مؤشرات الدوال وجداول الـ Vtable لـ `&dyn Trait`).
  - **`-Z sanitizer=cfi`** (يتطلب `-C lto -C embed-bitcode=yes -C codegen-units=1`): يبني جداول قفز موحّدة لكل توقيع دالة ويتحقق قبل كل استدعاء غير مباشر أن الهدف يطابق النوع المتوقع.
  - **`-Z sanitizer=kcfi`** (لأنوية أنظمة التشغيل والربط عبر وحدات منفصلة بلا LTO): يضع وسم تجزئة للنوع (Type Hash) مباشرةً قبل مقدمة كل دالة ويفحصه قبل القفز، مما يتيح تطبيقه على نوى Linux ومشغّلات Rust دون LTO كامل.
- **حماية الحافة الخلفية بالعتاد (`Backward-Edge Hardware Mitigations`):**
  - **`Intel CET` (`x86_64`):** يجمع بين **Shadow Stack** (مكدس ثانٍ محمي عتاديًا لا تستطيع تعليمات الكتابة العادية تعديله، يحفظ نسخة من عناوين العودة وتقارن تعليمة `ret` العنوانين فتعترض ROP فورًا) و **IBT (`Indirect Branch Tracking`)** الذي يشترط وجود تعليمة `endbr64` في بداية كل هدف استدعاء غير مباشر.
  - **`ARMv8.3 PAC + BTI` (`ARM64`):** يوقّع المعالج عنوان العودة `x30` ومؤشرات الدوال بتوقيع تشفيري (`Pointer Authentication Code`) في البتّات العليا غير المستخدمة من المؤشر عبر `paciasp` ويتحقق منه بـ `autiasp` قبل `ret`؛ بينما يفرض **BTI** (`bti c`/`bti j`) أن تكون أهداف القفز غير المباشر صالحة فقط.

### 3. ما الذي تعجز عنه CFI و Shadow Stack؟ (`Data-Only Attacks` / `DOP`)

حتى مع تفعيل `ASLR + NX + Full RELRO + CFI + Shadow Stack` بالكامل، **لا تمنع أيٌّ من هذه الدفاعات هجمات البيانات فقط (Data-Only Attacks / Data-Oriented Programming)**:
- إذا وجد المهاجم ثغرة كتابة في ذاكرة C/FFI وعدّل متغيرًا منطقيًا مثل `is_authenticated = true` أو `uid = 0` أو مصفوفة صلاحيات دون لمس أي مؤشر دالة أو عنوان عودة، فإن تدفق التحكم يظل شرعيًا 100% ولا يُطلق CFI أو Shadow Stack أي إنذار!
- **العلاج الحقيقي:** تقليص مساحة `unsafe`/FFI إلى الحد الأدنى، وعزل المكونات الخطرة بـ `seccomp`/Namespaces (الدرس 11.4).

## خريطة دفاعات الاستغلال وأعلام المترجم في Rust (`RUSTFLAGS`)

| الدفاع | ما الهجوم الذي يوقفه؟ | التفعيل في Rust / الرابط (Linker) |
| --- | --- | --- |
| **`PIE` + `ASLR`** | عشوائية عناوين الذاكرة لمنع عناوين ROP الثابتة (يُكسر بـ Info-Leak) | افتراضي في Linux (`-C relocation-model=pic`) |
| **`NX/DEP` + `Full RELRO`** | منع تنفيذ المكدس/الكومة ومنع تعديل جدول GOT | افتراضي لـ NX؛ لـ Full RELRO: `-C link-arg=-Wl,-z,relro,-z,now` |
| **`Stack Canaries`** | كشف فيضان المكدس قبل القفز لعنوان العودة (`ret`) | في Nightly لـ FFI/`unsafe`: `-Z stack-protector=strong` |
| **`CFI` / `KCFI`** | منع اختطاف الاستدعاءات غير المباشرة (JOP/Vtable Hijack) | `-Z sanitizer=cfi` (مع LTO) أو `-Z sanitizer=kcfi` |
| **`Intel CET` / `ARM PAC+BTI`** | حماية عناوين العودة بالعتاد (Shadow Stack / PAC) وأهداف القفز (IBT/BTI) | تفعيل دعم العتاد والرابط (`-Z cf-protection=full` / `-Z branch-protection=bti,pac-ret`) |
| **Constant-Time / Fence** | هجمات توقيت الكاش (**Flush+Reload** / **Prime+Probe**) و **Spectre** | خوارزميات بلا تفرّع (`subtle`)، قناع فهارس، `lfence`/`csdb`، و `AES-NI`/`ARMv8 AES` |

---

## القنوات الجانبية للمعالج (`Microarchitectural Side Channels`)

### 1. تشريح **Spectre v1** (`Bounds Check Bypass`) خطوة بخطوة

حتى لو كانت الشيفرة محمية بفحص حدود `if idx < buf.len()`، ينفّذ المعالج الحديث التعليمات **خارج الترتيب وتخمينيًا (`Out-of-Order Speculative Execution`)**:

1. **تدريب متنبّئ الفروع (`Branch Predictor Mistraining`):** يمرّر المهاجم قيم `idx` صالحة عدة مرات فيتوقّع جدول التاريخ (`PHT`) أن الشرط `idx < buf.len()` سيكون صحيحًا دائمًا.
2. **التنفيذ التخميني خارج الحدود:** يمرّر المهاجم قيمة `idx` خارج الحدود (تشير لسر في الذاكرة) بينما تكون `buf.len()` غير موجودة في الكاش (قراءة بطيئة من RAM). لا ينتظر المعالج، بل **يخمّن صحة الشرط** ويقرأ `secret = buf[idx]` ثم يقرأ `probe[secret * 64]` (أو `* 4096`) فيُحمّل **سطر الكاش (`64-byte Cache Line`)** المقابل لقيمة `secret` إلى كاش L1/L3!
3. **التراجع المعماري وبقاء الأثر الفيزيائي:** عند وصول `buf.len()` يكتشف المعالج خطأ التنبؤ فيُلغي النتيجة المعمارية (لا يرى البرنامج القيمة أبدًا)، **لكنه لا يمسح سطر الكاش الذي جُلب تخمينيًا!**
4. **استخراج السر عبر قناة الكاش (`Cache Covert Channel`):**
   - **`Flush+Reload`** (عند وجود ذاكرة مشتركة مثل مكتبات مشتركة): يُفرّغ المهاجم أسطر المصفوفة بـ `clflush`، ينتظر تنفيذ الضحية، ثم يقيس زمن قراءة كل سطر بـ `rdtsc` — السطر السريع (< ~50 دورة مقابل ~200+ دورة من RAM) يكشف قيمة `secret`!
   - **`Prime+Probe`** (لا يحتاج ذاكرة مشتركة، يعمل عبر عمليات وحاويات منفصلة تشترك في L3): يملأ المهاجم مجموعات الكاش (`Cache Sets`) ببياناته، ثم يقيس أي مجموعة طُردت بياناتها فتباطأت قراءتها، فيستنتج الفهرس السري بدقة سطر كاش 64 بايت!

### 2. **Spectre v2** (`Branch Target Injection` — `BTB`)

بخلاف v1 الذي يستهدف الفروع الشرطية (`if`)، يُسمّم **Spectre v2** ذاكرة أهداف التفرّع غير المباشر (**Branch Target Buffer — BTB**) لتوجيه استدعاءات غير مباشرة (مثل استدعاء دالة عبر `&dyn Trait` أو مؤشر دالة) تخمينيًا نحو أداة تسريب (**Disclosure Gadget**) داخل مساحة عنوان الضحية. تُقاوم هذه الفئة بـ **Retpoline** في المترجم أو بآليات العتاد الحديثة (**Intel `IBRS`/`eIBRS`** و **ARM `CSV2`**).

### 3. لماذا `black_box` ليس حاجزًا أمنيًا، وحدود التحسين المعماري

- **حدود `std::hint::black_box` وإعادة توليد الفروع في LLVM:** كما فصّلنا في [الدرس 9.2](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md)، قد يُعيد LLVM تحويل الأقنعة البتّية اليدوية إلى فروع شرطية (`Branch Synthesis`)، كما أن `black_box` مجرد تلميح بأفضل جهد (**best-effort**) لقياس الأداء لا يُصدر حواجز تخمين عتادية.
- **الحل الإنتاجي على مستوى المعالج:** اجمع بين `subtle::Choice` (للبدائيات التشفيرية)، و**حواجز العتاد ضد التخمين** (`core::arch::x86_64::_mm_lfence()` أو `csdb` على ARM64) عند حدود العزل الحساسة، وتعليمات التشفير العتادية (`AES-NI` / `ARMv8 AES`) أو خوارزميات `ARX` (`ChaCha20-Poly1305`) الخالية من جداول البحث.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `if idx < len` وحده لا يوقف Spectre v1؟** قد يُنفّذ المعالج القراءة `buf[idx]` تخمينيًا قبل التحقق من الشرط، فيُحمّل خط كاش يكشف بايتًا سريًا؛ القناع البتّي (عند طول قوة للعدد 2) أو حاجز `lfence` يكبح القراءة خارج النطاق حتى تخمينيًا.
- **حدود `std::hint::black_box`:** مجرد تلميح بأفضل جهد (best-effort) للمُحسِّن لغرض التعليم وقياس الأداء، ولا يُعد حاجزًا تشفيريًا للزمن الثابت أو ضد Spectre؛ في الإنتاج اعتمد على `subtle` أو حاجز العتاد `lfence` أو تعليمات التشفير العتادية (`AES-NI`/`ARMv8 AES`).
- **حدود CFI و Shadow Stack:** تحمي من اختطاف تدفق التحكم، لكنها لا تمنع الهجمات المعتمدة على البيانات فقط (**Data-Only Attacks**) ولا ثغرات المنطق.
- **لماذا نضيف `-C embed-bitcode=yes` و `--target` مع CFI؟** يمرّر Cargo الخيار `-C embed-bitcode=no` افتراضيًا، فيتعارض مع `-C lto` ما لم تُضمّن الـ bitcode صراحةً بـ `-C embed-bitcode=yes`؛ كما يعزل `--target` أعلام `RUSTFLAGS` عن سكربتات البناء (`build.rs`) والماكرو الإجرائية (`proc-macros`)، وعلى أجهزة Linux غير `x86_64` (مثل `aarch64-unknown-linux-gnu`) استبدل ثلاثية الهدف الخاصة بجهازك.

## خطأ شائع

> **الخطأ:** استخدام `SBOX[secret_byte]` داخل تشفير AES بالاعتماد على أن Rust "آمن للذاكرة"، أو الاكتفاء بـ `black_box` كبديل عن `subtle` و `lfence`.
> **التصحيح:** الفهرسة المعتمدة على سر تُغيّر خطوط الكاش (64B) وتكشف المفتاح عبر **Flush+Reload** أو **Prime+Probe**؛ استخدم تعليمات العتاد (`AES-NI`/`ARMv8 AES`) أو مسح الجدول كاملًا بزمن ثابت مع `subtle::Choice`.

## توقّع النتيجة

ما القيمة التي تُرجعها `ct_select(true, 10, 99)` و `ct_select(false, 10, 99)` بلا أي جملة `if`؟

```rust
fn ct_select(cond: bool, a: u32, b: u32) -> u32 {
    let mask = 0u32.wrapping_sub(cond as u32);
    (a & mask) | (b & !mask)
}
fn main() { println!("{} | {}", ct_select(true, 10, 99), ct_select(false, 10, 99)); }
```

<details>
<summary>تحقق من توقعك</summary>

ستطبع **`10 | 99`**؛ عند `true` يصبح `mask = 0xFFFF_FFFF` فتمر `a`، وعند `false` يصبح `0` فتمر `b` دون أي فرع شرطي يسرّب `cond` عبر متنبّئ الفروع.

</details>

## تحدي

اكتب `ct_swap(cond: bool, a: &mut u64, b: &mut u64)` تُبدّل `a` و `b` عند `true` وتتركهما عند `false` **بلا `if`** عبر القناع البتّي و `XOR`، واختبر الحالتين في `main`.

<details>
<summary>الحل المقترح</summary>

```rust
fn ct_swap(cond: bool, a: &mut u64, b: &mut u64) {
    let diff = (*a ^ *b) & 0u64.wrapping_sub(cond as u64);
    *a ^= diff; *b ^= diff;
}
fn main() {
    let (mut x, mut y) = (11, 22);
    ct_swap(false, &mut x, &mut y); assert_eq!((x, y), (11, 22));
    ct_swap(true, &mut x, &mut y);  assert_eq!((x, y), (22, 11));
    println!("ct_swap verified");
}
```

</details>

---

- فعّل حزمة التحصين الإنتاجية (`PIE/ASLR`, `NX`, `Full RELRO`, `Stack Protector`, `CFI`/`KCFI`, و `Intel CET`/`ARM PAC+BTI`) خصوصًا عند وجود FFI أو `unsafe`، مع إدراك أنها لا توقف **Data-Only Attacks**.
- افهم أن **Spectre v1/v2** يسرّب الأسرار عبر أثر أسطر الكاش (64B) بـ **Flush+Reload** و **Prime+Probe** حتى بعد التراجع المعماري؛ لا تعتمد على `black_box` كحاجز أمني.
- استخدم `subtle::Choice` لمنع LLVM من إعادة توليد الفروع، واعتمد على `lfence`/`csdb` وتعليمات التشفير العتادية (`AES-NI`/`ARMv8 AES`) في المسارات التشفيرية الحساسة.

**المصادر:** [rustc Exploit Mitigations (`cfi`, `kcfi`, `stack-protector`)](https://doc.rust-lang.org/rustc/exploit-mitigations.html)، [LLVM CFI](https://clang.llvm.org/docs/ControlFlowIntegrity.html)، Spectre v1/v2 Papers، Intel CET & ARMv8.3 PAC/BTI Specs، [`subtle` Docs](https://docs.rs/subtle/) | **السابق:** [11.1 الهندسة العكسية ولغة التجميع](01-reverse-engineering-and-assembly.md) | **التالي:** [11.3 النقل الآمن والمفاتيح العتادية](03-secure-transport-and-hardware-keys.md)
