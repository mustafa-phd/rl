# 11.2 دفاعات استغلال الذاكرة والقنوات الجانبية (`ASLR`, `PIE`, `CFI`, `CET`, `PAC/BTI`, `Spectre`)

أمان الذاكرة في Rust يغلق معظم ثغرات التجاوز، لكن عند الربط مع **C/FFI** أو `unsafe` أو مقاومة **القنوات الجانبية للمعالج (`Spectre v1/v2` وتوقيت الكاش)** تظل دفاعات المترجم والرابط والعتاد ضرورية.

يتطلب ذلك تفعيل **`PIE`/`ASLR`** و **`NX`** و **`Full RELRO`** و **Stack-Clash Probing** و **`Stack Canaries`** و **`CFI`/`KCFI`** و **`Intel CET`** و **`ARM PAC+BTI`** و **`Retpoline`/`eIBRS`**، إلى جانب كتابة الفهرسة الحساسة بقناع الفهرس الخالي من التفرّع (**`spectre_read_window`** المستوحى من قناع نواة Linux) والبحث ثابت الزمن.

**خريطة الدرس:** سنبدأ بتفكيك تراكيب Rust من المبادئ الأولى (`wrapping_sub`، `black_box`، `&[u8]`، وتدفّق قناع بتّ الإشارة الخالي من التفرّع)، ثم نطبّق `ct_lookup` و `spectre_read_window` ونُثبت رياضيات بتّ الإشارة بالمتمّم الثنائي وحراس تصفير الذاكرة.

بعدها نفصّل مصفوفة أعلام المترجم والعتاد (بتمييز صريح بين **المستقر `-C`** و **الليلي `-Z`**) وأوامر التحقق (`readelf`, `checksec`, `objdump`)، وأخيرًا نغوص في ميكانيكا `Spectre v1/v2` وقنوات الكاش (`Flush+Reload`, `Prime+Probe`).

> **حدود الملكية والترابط المنهجي:** يبني هذا الدرس (**11.2**) على بدائيات `subtle` و`zeroize` في [9.2 التشفير الكلاسيكي والعمليات ثابتة الزمن](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md)، ويركّز هنا على **دفاعات المترجم والرابط والعتاد** و**القنوات الجانبية المعمارية الدقيقة** (`spectre_read_window`, `Spectre v1/v2`, `Flush+Reload`, `Prime+Probe`, `lfence`/`csdb`).

## التأسيس التدريجي (من سالب المطلق): القناع البتّي بلا تفرّع، `wrapping_sub`، و `black_box`

قبل دمج `ct_lookup` و `spectre_read_window` في مثال واحد، لنفكّك الآليات الثلاث التي تمنع التفرّع الشرطي والتنفيذ التخميني خطوة بخطوة:

### اللبنة 1: الطرح الدائري (`wrapping_sub`) لصنع قناع بتّي بلا `if`

في الحساب العادي يُحدث المشغّل `-` ذعرًا (`panic!`) في بناء Debug عند طرح `1` من `0`. أما **`wrapping_sub`** فيلتفّ عمدًا وفق المتمّم الثنائي (`modulo 2^W`): `0u8.wrapping_sub(1)` يُعطي `0xFF` (كل البتات `1`)، بينما `0u8.wrapping_sub(0)` يُعطي `0x00` (كل البتات `0`).

بذلك نختار قيمة أو نصفرها بالعملية البتّية `&` بدل فرع شرطي `if`:

```rust
fn main() {
    let matched = 0u8.wrapping_sub(1); // 0xFF: يمرّر القيمة كاملة
    let missed = 0u8.wrapping_sub(0);  // 0x00: يصفّر القيمة تمامًا
    assert_eq!(0x7B & matched, 0x7B);
    assert_eq!(0x7B & missed, 0x00);
}
```

### اللبنة 2: حاجز المُحسِّن (`std::hint::black_box`) لمنع اختزال القناع

بعد كتابة فحص حدود عادي مثل `if offset >= len { return None; }`، يستطيع مُحسِّن LLVM إثبات أن `offset < len` في الفرع التالي، فيختزل القناع البتّي إلى الثابت `!0` ويحذف الحماية ضد التنفيذ التخميني!

تعمل **`std::hint::black_box`** كصندوق أسود أمام LLVM (بدور `OPTIMIZER_HIDE_VAR` في نواة Linux) لتُبقي حساب القناع حيًا في كود الآلة:

```rust
use std::hint::black_box;

fn main() {
    let len = black_box(5usize);
    let offset = black_box(2usize);
    let diff = len.wrapping_sub(1).wrapping_sub(offset);
    assert_eq!(diff, 2); // لم يتمكّن المُحسِّن من حذف الطرح مسبقًا
}
```

### اللبنة 3: قناع بتّ الإشارة لأي شريحة `&[u8]` (وليس قوى العدد 2 فقط)

القناع الساذج `idx & (buf.len() - 1)` لا يصلح إلا لطول قوة للعدد 2 (`8`، `16`، ...). أما قناع **`spectre_read_window`** فيعمل على أي شريحة `&[u8]` مهما كان طولها عبر إزاحة بتّ الإشارة الحسابية يمينًا (`as isize >> (W - 1)`):

```text
  idx, size ──▶ black_box() ──▶ diff = size.wrapping_sub(1).wrapping_sub(idx)
                                      │
  idx ────────────────────────▶ (idx | diff) as isize >> (W - 1)
                                      │
                                  ! (bitwise NOT)
                                      │
              ┌───────────────────────┴───────────────────────┐
              ▼ (idx < size)                                  ▼ (idx >= size أو size == 0)
        mask = usize::MAX                               mask = 0x0000_0000
        idx & mask == idx ──▶ buf[idx] (آمن)            idx & mask == 0 ──▶ buf[0] (مقيّد داخليًا)

  ct_select(cond, a, b):  mask = 0u32.wrapping_sub(black_box(cond as u32))
                          result = (a & mask) | (b & !mask)   // بلا فرع شرطي في المصدر
```

لاحظ في هذا المثال المصغّر كيف يُبقي القناع الفهرس الصالح كما هو، ويُصفّر أي فهرس خارج الحدود (حتى `usize::MAX`) على شريحة بطول `5` ليس قوة للعدد 2:

```rust
fn index_mask(off: usize, len: usize) -> usize {
    !((off | len.wrapping_sub(1).wrapping_sub(off)) as isize >> (usize::BITS - 1)) as usize
}

fn main() {
    assert_eq!(2 & index_mask(2, 5), 2);          // داخل الحدود: يبقى 2
    assert_eq!(5 & index_mask(5, 5), 0);          // خارج الحدود: يتقيّد إلى 0
    assert_eq!(usize::MAX & index_mask(usize::MAX, 5), 0); // حتى مع بتّ إشارة = 1
}
```

كما أن المرجع المشترك `&[u8]` يمنع أي تعديل على الثوابت وقت الترجمة (**`E0594`**)، مكملًا حماية العتاد لصفحات `.rodata` وصفحات البيانات بـ `NX`. الآن نجمع اللبنات الثلاث في المثال العملي الكامل:

## مثال عملي: بحث ثابت الزمن + قناع الفهرس المقاوم لـ Spectre v1 (`spectre_read_window`)

```rust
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

// 2) قراءة آمنة ضد Spectre v1 ضمن نافذة فرعية `buf[base..]` باستخدام قناع بتّ الإشارة بلا تفرّع:
//    يفرض اعتمادية بيانات على الفهرس المقنَّع قبل الوصول للذاكرة حتى عند التنفيذ التخميني.
fn spectre_read_window(buf: &[u8], base: usize, offset: usize) -> Option<u8> {
    let window = buf.get(base..)?;
    if window.is_empty() || offset >= window.len() {
        return None;
    }
    // `black_box` يؤدي دور `OPTIMIZER_HIDE_VAR` لمنع LLVM من اختزال القناع إلى `!0` بعد فحص الحدود
    let off = black_box(offset);
    let len = black_box(window.len());
    let mask = !((off | len.wrapping_sub(1).wrapping_sub(off)) as isize >> (usize::BITS - 1)) as usize;
    Some(window[off & mask])
}

fn main() {
    let sbox = [0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5];
    let frame = [0xAA, 0xBB, 0x10, 0x20, 0x30, 0x40, 0x50]; // نافذة من 5 بايتات بدءًا من base=2
    let sign_bit = (isize::MAX as usize) + 1;

    assert_eq!(ct_lookup(&sbox, 3), 0x7B);
    assert_eq!(spectre_read_window(&[], 0, 0), None);
    assert_eq!(spectre_read_window(&frame, 2, 0), Some(0x10));
    assert_eq!(spectre_read_window(&frame, 2, 4), Some(0x50));
    assert_eq!(spectre_read_window(&frame, 2, 5), None);
    assert_eq!(spectre_read_window(&frame, 2, sign_bit), None);
    assert_eq!(spectre_read_window(&frame, 2, usize::MAX), None);
    println!("spectre window guard & constant-time lookup verified");
}
```

> **تنبيه إنتاجي (`ct_lookup`):** دوال القناع اليدوية المبنية على `bool` أو المقارنات (مثل `((i ^ secret_idx) == 0) as u8`) توضّح فكرة المسح البتّي بلا تبعيات، **لكنّ LLVM قد يُعيد تحويلها إلى فروع شرطية** أثناء التحسين؛ في الإنتاج استخدم `subtle::Choice` و `subtle::ConstantTimeEq` و `subtle::ConditionallySelectable` كما في التنفيذ المرجعي [`examples/level-11-security/src/hardening.rs`](../examples/level-11-security/src/hardening.rs).

### إثبات رياضيات بتّ الإشارة في قناع `spectre_read_window` خطوة بخطوة

لماذا تَعمل الصيغة `!((index | size.wrapping_sub(1).wrapping_sub(index)) as isize >> (usize::BITS - 1)) as usize` **بلا أي تفرّع** وعلى **أي طول شريحة**؟

تعتمد الصيغة على مبدأين من المتمّم الثنائي (`Two's Complement`) على معمارية بعرض $W = \text{usize::BITS}$ بت (مثل 64-بت)، مع حقيقة أن أي شريحة `&[u8]` في Rust تحقق دائمًا `size <= isize::MAX as usize` (البتّ الأعلى `MSB` في `size` يساوي `0`):

1. **الإزاحة الحسابية اليمنى (`as isize >> (W - 1)`):** تنسخ بتّ الإشارة (`MSB`) إلى جميع البتات؛ إن كان `MSB == 0` تُنتج `0isize` فينقلب بـ `!` إلى **`!0usize` (`usize::MAX`)**، وإن كان `MSB == 1` تُنتج `-1isize` فينقلب بـ `!` إلى **`0usize`**.
2. **التحقق من الحالات الحدية الخمس للبتّ الأعلى (`MSB`) في `X = index | (size - 1 - index)`:**

| الحالة | `MSB(index)` | `size.wrapping_sub(1).wrapping_sub(index)` | `MSB(X)` | القناع الناتج | الفهرس التخميني `idx & mask` |
| --- | --- | --- | --- | --- | --- |
| **`size == 0`** (لأي `index`) | `0` أو `1` | `usize::MAX - index` (سالبة عند `index <= isize::MAX`) | **`1`** دائمًا | **`0`** | `0` (ومحمي بفحص `buf.is_empty()`) |
| **`0 <= index < size`** | **`0`** | في `[0, size - 1]` — لا التفاف، `MSB == 0` | **`0`** | **`usize::MAX`** | **`index`** (الفهرس الأصلي الصالح) |
| **`index == size`** (`size > 0`) | **`0`** | `size - 1 - size = usize::MAX` (`-1`)، `MSB == 1` | **`1`** | **`0`** | **`0`** (مقيّد داخل الحدود) |
| **`size < index <= isize::MAX`** | **`0`** | يلتف إلى `[2^(W-1)+1, 2^W-2]`، `MSB == 1` | **`1`** | **`0`** | **`0`** (مقيّد داخل الحدود) |
| **`index >= isize::MAX + 1`** (حتى `usize::MAX`) | **`1`** | عند `usize::MAX` يلتف إلى **`size` (`MSB == 0`!)** | **`1`** بفضل `index \|` | **`0`** | **`0`** (مقيّد داخل الحدود) |

- **لماذا عملية `index | ...` حاسمة وليست تجميلية؟** جرّب حذفها عند `size = 8` و `index = usize::MAX`: حينها `8usize.wrapping_sub(1).wrapping_sub(usize::MAX) == 8` (عدد موجب `MSB == 0`!) فينقلب القناع إلى **`usize::MAX`** بدل `0` وتنهار الحماية بالكامل! وجود `index |` يضمن أن أي فهرس في النصف العلوي (`MSB == 1`) يفرض `MSB(X) == 1` مهما التفّ الطرح.
- **لماذا يجب فحص `buf.is_empty()` قبل الفهرسة؟** حتى عندما يعيد القناع `0` لشريحة فارغة `&[]`، فإن `buf[0]` يظل خارج الحدود (يسبّب `panic!` معماريًا وقد يقرأ عنوانًا معلقًا أو مجاورًا تخمينيًا)؛ لذا نعيد `None` مبكرًا عند `buf.is_empty()`.
- **لماذا لا يكفي القناع الحسابي وحده دون حاجز اعتمادية بيانات (`Data-Dependency Barrier`)؟**
  - في Rust الآمن (`#![forbid(unsafe_code)]`)، يؤدي `core::hint::black_box` دور `OPTIMIZER_HIDE_VAR` في نواة Linux: يمنع LLVM من استغلال الشرط السابق `if idx >= buf.len()` لإثبات أن `idx < buf.len()` واختزال القناع إلى `!0` (حذف الحماية تمامًا!).
  - في **الأنوية والإنتاج الحرج (`unsafe` + `core::arch::asm!`)**، يُستبدل الحساب البرمجي بتعليمات تفرض اعتمادية بيانات عتادية لا يستطيع LLVM تحويلها لفرع تخميني:
    - على **`x86_64`** (`arch/x86/include/asm/barrier.h`): `cmp index, size; sbb mask, mask` بصياغة **Intel** المتبعة في الدرس 11.1 (وتُكتب `cmp size, index; sbb mask, mask` بترتيب معاملات **AT&T** المطابق لنواة Linux) — تولّد القناع من علم الاستدانة `CF` مباشرةً بلا فرع، أو `cmovae` لتصفير الفهرس.
    - على **`AArch64`** (`arch/arm64/include/asm/barrier.h`): `cmp index, size; sbc mask, xzr, xzr` (أو `csel`) متبوعةً بتعليمة **`csdb`** (*Consumption of Speculative Data Barrier*) التي تمنع المعالج من استهلاك أي قيمة ناتجة عن اختيار شرطي تخمينيًا.

### نظافة الأسرار في الذاكرة: حارس النطاق المستعار `WipedSliceGuard<'a>`، حذف الكتابة الميتة (`DSE`)، وحجب `Debug`

**المبدأ الجوهري:** تصفير مخزن سرّي بـ `fill(0)` وحده داخل `Drop` غير مضمون؛ لأن مُحسِّن LLVM يرى أن الذاكرة لن تُقرأ بعدها فيحذف التصفير عبر **حذف الكتابة الميتة (`Dead-Store Elimination — DSE`)**، كما أن اشتقاق `#[derive(Debug)]` يسرّب بايتات السر الخام إلى السجلات (`tracing`/`OTLP`) ورسائل الذعر (`panic!`).

لحلّ المشكلتين ذاتيًا تحت `#![forbid(unsafe_code)]` نُغلّف شريحة المستدعي داخل **حارس `RAII` مستعار** `WipedSliceGuard<'a>` يمسك استعارة حصرية `&'a mut [u8]`:

- **العمر المستعار `'a` (`&'a mut [u8]`):** يمنع أي قراءة متوازية أو استعارة متداخلة للسر أثناء نشاط الحارس، ويضمن تشغيل `Drop::drop` حتميًا فور انتهاء النطاق (حتى عند العودة المبكرة بـ `?` أو فك المكدس).
- **حجب `fmt::Debug`:** ننفّذ `fmt::Debug for WipedSliceGuard<'_>` يدويًا ليكتب `"WipedSliceGuard([REDACTED])"` عبر `f.write_str(...)` بحيث يحجب كلا الصيغتين `{:?}` و `{:#?}` دون لمس بايتات السر.
- **مقاومة `DSE` بلا `unsafe`:** بعد `self.bytes.fill(0)` نمرّر الشريحة إلى **`std::hint::black_box(&*self.bytes)`** (لإظهار الأثر الجانبي للمُحسِّن) ثم نستدعي **`std::sync::atomic::compiler_fence(Ordering::SeqCst)`** لمنع المترجم من إعادة ترتيب التصفير أو حذفه قبل تحرير الإطار.

```rust
use std::fmt;
use std::hint::black_box;
use std::sync::atomic::{Ordering, compiler_fence};

struct WipedSliceGuard<'a> {
    bytes: &'a mut [u8],
}

impl<'a> WipedSliceGuard<'a> {
    fn new(bytes: &'a mut [u8]) -> Self {
        Self { bytes }
    }

    fn as_bytes(&self) -> &[u8] {
        self.bytes
    }
}

impl fmt::Debug for WipedSliceGuard<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WipedSliceGuard([REDACTED])")
    }
}

impl Drop for WipedSliceGuard<'_> {
    fn drop(&mut self) {
        self.bytes.fill(0);
        black_box(&*self.bytes);
        compiler_fence(Ordering::SeqCst);
    }
}

fn main() {
    let mut backing = [0xDE, 0xAD, 0xBE, 0xEF];
    {
        let secret = WipedSliceGuard::new(&mut backing);
        assert_eq!(secret.as_bytes(), &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(format!("{secret:?}"), "WipedSliceGuard([REDACTED])");
        assert_eq!(format!("{secret:#?}"), "WipedSliceGuard([REDACTED])");
    } // هنا يُنفَّذ Drop تلقائيًا فيُصفّر `backing` ويمنع DSE
    assert_eq!(backing, [0u8; 4]);
    println!("WipedSliceGuard redaction & drop zeroization verified");
}
```

يوضّح الجدول التالي الفارق العملي بين مستويات تصفير الذاكرة وحدّ الانتقال إلى الإنتاج:

| الأسلوب | الآلية ضد `DSE` | حدود الضمان ومتى تستخدمه؟ |
| --- | --- | --- |
| `buf.fill(0)` وحده في `Drop` | **لا يوجد** | **غير آمن أمنيًا:** قد يحذف LLVM الحلقة كاملة عند عدم وجود قراءة لاحقة |
| `WipedSliceGuard<'a>` (`fill(0)` + `black_box` + `compiler_fence(SeqCst)`) | أفضل جهد تحت `#![forbid(unsafe_code)]` بلا تبعيات | تعليمي ونظيف لحراس الشرائح المستعارة؛ `black_box` ليس التزامًا رسميًا في معيار اللغة ضد كل تحسينات العتاد/المكدس |
| **`zeroize::Zeroizing<T>`** (مثل `SecretMaterial` في `examples/level-11-security`) | `core::ptr::write_volatile` + `compiler_fence(SeqCst)` + مسح سعة `Vec` الاحتياطية | **المعيار الإنتاجي الإلزامي** لمفاتيح الجلسات والبيانات السرية (مع العلم أن نسخ المكدس/السجلات العابرة تظل خارج ضمان `Drop` وحده) |

> **فخ شائع (`#[derive(Debug)]`):** إضافة `#[derive(Debug)]` إلى أي بنية تحمل شريحة أو مفتاحًا سريًا تطبع البايتات الخام فورًا عند `tracing::debug!(?secret)` أو `assert_eq!`؛ احجبها دائمًا بتطبيق `fmt::Debug` يدويًا.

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

> **حزمة عملية:** جرّب `array_index_mask_nospec`، `spectre_safe_get`، `ct_lookup` بـ `subtle`، والتحقق من البصمة المثبّتة، وحاوية `SecretMaterial` المبنية على `zeroize::Zeroizing` في `hardening.rs` داخل [`examples/level-11-security`](../examples/level-11-security).
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق `array_index_mask_nospec` و `spectre_safe_get` وحارس الشريحة المستعار `SecretBuf<'a>` من اختبارات فاشلة بصفر تبعيات في [`ex-11-hardening`](../exercises/ex-11-hardening/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-11-hardening`.

### خطأ قريب (Near-Miss)

```rust
// ❌ محاولة تعديل شريحة قراءة فقط (.rodata / NX) عبر مرجع مشترك
fn corrupt_rodata(ro: &[u8]) {
    ro[0] = 0x90; // خطأ ترجمة E0594: cannot assign to `ro[_]`, which is behind a `&` reference
}
fn main() { corrupt_rodata(b"CONST"); }
```

**لماذا يفشل؟** `&[u8]` يمنع التعديل وقت الترجمة بالخطأ **`E0594`**، وعلى مستوى العتاد تُوسم صفحات الثوابت للقراءة فقط وصفحات البيانات بـ **`NX/DEP`** لمنع حقن الشيفرة.

---

## دليل Principal الهندسي لأعلام تحصين المترجم والرابط والعتاد (`Exploit Mitigations`)

في الأنظمة الإنتاجية (خصوصًا عند ربط Rust بمكتبات C/C++ أو `unsafe` أو بناء مكونات نواة)، **افصل دائمًا بين الأعلام المستقرة (`-C` / Linker)** التي تعمل على `stable` دون مفاجآت، و**الأعلام الليلية (`-Z`)** التي تتطلب `nightly`.

**حقيقة حرجة حول المكتبة القياسية `std` (`rustup`):** نسخ `std` و`core` المبنية مسبقًا التي يشحنها `rustup` تُبنى بتحصينات ثابتة فقط (`PIC`، `NX`، و`-z relro -z now` عند الربط)، لذا تنقسم أعلام `-Z` إلى **ثلاث فئات** تجاه `-Z build-std` (مع `rust-src`):

- **فئة (أ) — أعلام مغيِّرة للـ ABI (إلزامي `-Z build-std` للترجمة):** `-Z retpoline`، `-Z sanitizer=cfi`، `-Z sanitizer=kcfi`، `-Z sanitizer=shadow-call-stack`، و **`-Z branch-protection`** (`ARM64 PAC+BTI`) تفشل في الترجمة ضد `std` المبنية مسبقًا بخطأ عدم تطابق ABI ما لم يُعَد بناؤها بـ `-Z build-std` + `rust-src`.
- **فئة (ب) — أعلام تقاطع خصائص ELF عند الرابط (إلزامي `-Z build-std` للتفعيل الفعلي):** **`-Z cf-protection=full`** (`Intel CET`) يترجم ضد `std` المبنية مسبقًا، لكن الرابط يقاطع سجل `.note.gnu.property` عبر جميع ملفات الكائنات ويُسقط `IBT`/`SHSTK` فلا تفعّل Linux آلية CET ما لم يُعَد بناء `std` بـ `-Z build-std` + `rust-src` (وبناء أي ملفات C/تجميع مرتبطة بـ `-fcf-protection=full`).
- **فئة (ج) — أعلام محلية للحزمة (اختياري `-Z build-std`):** **`-Z stack-protector`** يعمل على شيفرة حزمتك دون `-Z build-std`، ويُحتاج إليه فقط لتغطية شيفرة `std` نفسها.

### 1. المصفوفة الشاملة: الأعلام، العتاد، نموذج التهديد، وكلفة الأداء

| الآلية | القناة (`Stable` / `Nightly`) | العلم الدقيق (`RUSTFLAGS`) | متطلب العتاد / النواة | الهجوم الذي توقفه | كلفة الأداء التقريبية |
| --- | --- | --- | --- | --- | --- |
| **`PIE` + `ASLR`** | **Stable** (افتراضي على Linux) | `-C relocation-model=pic` | نواة Linux بـ `ASLR` (`randomize_va_space=2`) | عناوين `.text`/ROP الثابتة (يُكسر بـ Info-Leak) | ~1–3% (عنونة نسبية لـ `RIP`) |
| **`NX` / `DEP`** | **Stable** (افتراضي على Linux) | `-C link-arg=-Wl,-z,noexecstack` | بت `NX`/`XD` في جدول الصفحات | حقن وتنفيذ Shellcode على المكدس/الكومة | **0%** |
| **`Full RELRO`** | **Stable** | `-C link-arg=-Wl,-z,relro,-z,now` | محمّل ديناميكي `ld.so` | اختطاف `GOT/PLT` (`GOT Overwrite`) | طفيفة عند الإقلاع فقط، **0%** وقت التشغيل |
| **Stack-Clash Probing** | **Stable** (افتراضي في LLVM لـ `x86_64`/`aarch64`) | مدمج تلقائيًا عبر LLVM inline stack probes (لمس كل صفحة `4 KiB`) | صفحة حراسة المكدس (`Guard Page`) في النواة | قفز إطار مكدس ضخم فوق صفحة الحراسة نحو الكومة (`Stack Clash`) | **~0%** للإطارات الصغيرة (تعليمة لمس لكل 4 KiB فقط للإطارات الكبيرة) |
| **Spectre v2 (`Retpoline`)** | **Nightly (`-Z`)** (`x86_64`) | `-Z retpoline` + إلزامي `-Z build-std` مع `rust-src` (متعارض مع `CET SHSTK`؛ تجنّب `-C target-feature=+retpoline*`) | معالجات `x86_64` القديمة دون `SHSTK` (البديل الحديث: `eIBRS`/`AutoIBRS`/`CSV2` + `spectre_v2=on,spectre_bhi=on`) | تسميم `BTB` (`Branch Target Injection`)؛ بينما **BHI** يحتاج مسح `BHB` في النواة | ~5–15% في الاستدعاءات غير المباشرة (أقل مع `eIBRS`/`AutoIBRS`) |
| **`Stack Canaries`** | **Nightly (`-Z`)** | `-Z stack-protector=strong` (أو `all`) | `TLS` (`fs:0x28` على `x86_64`) + `__stack_chk_fail` | فيضان المكدس الخطي قبل `ret` | ~0.5–1% مع `strong`؛ ~2–5% مع `all` |
| **Forward-Edge `CFI`** | **Nightly (`-Z`)** | `-Z sanitizer=cfi -C lto -C embed-bitcode=yes -C codegen-units=1` | أي CPU مدعوم (يتطلب LTO كامل و `-Z build-std`) | اختطاف الاستدعاءات غير المباشرة و Vtables (`JOP`/`COP`) | ~1–3% |
| **Kernel `KCFI`** | **Nightly (`-Z`)** | `-Z sanitizer=kcfi -C panic=abort` + إلزامي `-Z build-std` مع `rust-src` | أي CPU مدعوم (**لا يتطلب LTO**، ويشترط `-C panic=abort` و `-Z build-std` مع `rust-src`) | اختطاف الاستدعاءات غير المباشرة في النوى والوحدات المنفصلة | ~1–2% |
| **`Intel CET`** (`x86_64`) | **Nightly (`-Z`)** | `-Z cf-protection=full` + إلزامي `-Z build-std` مع `rust-src` (يدمج `IBT` + `SHSTK`؛ ومع C/asm يلزم `-fcf-protection=full`) | Intel Tiger Lake+ (`IBT`+`SHSTK`) / AMD Zen 3+ (`SHSTK`) مع `eIBRS`/`AutoIBRS` + Linux 6.6+ `CONFIG_X86_USER_SHADOW_STACK` | **IBT (`endbr64`)**: JOP/COP؛ **SHSTK**: ROP (مقارنة عنوان العودة عتاديًا) | ~1–2% |
| **`ARM64 PAC + BTI`** | **Nightly (`-Z`)** | `-Z branch-protection=bti,pac-ret` + إلزامي `-Z build-std` مع `rust-src` (يغيّر ABI؛ خيارات: `,leaf`، `,b-key`) | **PAC**: ARMv8.3-A (`CONFIG_ARM64_PTR_AUTH`)؛ **BTI**: ARMv8.5-A (`CONFIG_ARM64_BTI`) | **BTI (`bti c/j`)**: JOP/COP؛ **PAC (`paciasp`/`autiasp`)**: ROP بتوقيع `x30` | ~1–3% (ومتوافق خلفيًا كـ `NOP` على معالجات ARMv8 الأقدم) |
| **`Shadow Call Stack`** | **Nightly (`-Z`)** (`AArch64` / أهداف `RISC-V` العارية `bare-metal` لا `riscv64gc-unknown-linux-gnu`) | `-Z sanitizer=shadow-call-stack` + إلزامي `-Z build-std` مع `rust-src` (ويشترط `-Z fixed-x18` على `aarch64-unknown-linux-gnu`) | سجل منصة مخصّص (`x18` على `AArch64` محجوز بـ `-Z fixed-x18` على Linux) يحفظ عناوين العودة في مكدس ظل منفصل | هجمات **ROP** وتلف عنوان العودة عند غياب أو تعطيل PAC العتادي | ~1–2% |
| **`ARM64 MTE`** (`Memory Tagging Extension`) | دعم عتادي/نواة + مخصّص ذاكرة (`glibc`/Scudo) | تفعيل عبر النواة (`CONFIG_ARM64_MTE`، `PR_SET_TAGGED_ADDR_CTRL`) ومخصّص يدعم MTE (مع أوضاع `sync`/`async`/`asymm`) | **ARMv8.5-A** (`MTE`) + نواة Linux داعمة | كشف **Use-After-Free** و **Buffer Overflow** في حدود C/FFI و `unsafe` بوسم عتادي 4-بت لكل 16B | منخفضة (أقل في `async`/`asymm` للإنتاج) |

### 2. فروق معمارية حاسمة: `CFI` مقابل `KCFI`، و `Intel CET` مقابل `ARM PAC+BTI`

#### أ. `CFI` مقابل `KCFI` وخيارات `ARM64 PAC+BTI`

- **`-Z sanitizer=cfi` مقابل `-Z sanitizer=kcfi`:**
  - **`CFI`** يبني **جداول قفز مركزية (Jump Tables)** لكل توقيع دالة وقت الربط عبر **LTO**؛ قبل كل استدعاء غير مباشر يتحقق أن المؤشر يقع داخل جدول التوقيع الصحيح. دقيق جدًا لكنه يفرض `-C lto -C embed-bitcode=yes -C codegen-units=1` ولا يناسب الوحدات المحمَّلة ديناميكيًا (`LKM`) أو الربط المنفصل.
  - **`KCFI`** يضع **وسم تجزئة للنوع (32-bit Type Hash)** مباشرةً قبل مقدمة كل دالة (عند إزاحة سالبة قبل أول تعليمة)، وقبل القفز يقرأ الوسم ويقارنه؛ لا يحتاج LTO (لكنه يشترط `-C panic=abort`) ولا يغيّر عناوين الدوال، لذا هو المعيار في **نواة Linux (`Rust-for-Linux`)** والمشغّلات.
- **`ARM64` خيارات `leaf` و `b-key` في `-Z branch-protection=bti,pac-ret`:**
  - افتراضيًا توقّع `pac-ret` سجل العودة `x30` في الدوال غير الورقية (التي تحفظ `x30` على المكدس) باستخدام **A-Key**.
  - إضافة **`leaf`** تُلزم توقيع الدوال الورقية أيضًا؛ وإضافة **`b-key`** تستخدم **B-Key** بدل A-Key (مفيد لعزل سياق التوقيع، مع الانتباه لمتطلبات فك المكدس `unwinder`).

#### ب. تعارض `Retpoline` مع `Intel CET` و `RELRO` وحدود دفاعات تدفق التحكم

- **التعارض العتادي الحتمي بين `-Z retpoline` و `Intel CET` (`SHSTK`):** لا يجتمع **`-Z retpoline`** أبدًا مع **`-Z cf-protection=full`** أو **`-Z cf-protection=return`** (كلاهما يفعّل `SHSTK`)، بينما يفعّل **`-Z cf-protection=branch`** آلية `IBT` وحدها دون `SHSTK`:
  - **آلية `thunk` في `Retpoline`:** تحوّل الاستدعاء غير المباشر إلى دالة `thunk` (`__llvm_retpoline_*`) تنفّذ `callq .Ltmp0` (تدفع عنوانًا وهميًا على المكدس العادي ومكدس الظل `SSP`)، ثم **`movq %r11, (%rsp)`** (تكتب الهدف الفعلي فوق عنوان العودة على المكدس العادي)، ثم **`retq`**.
  - **لماذا ينهار البرنامج عتاديًا (`#CP` / `SIGSEGV`)؟** تحت `CONFIG_X86_USER_SHADOW_STACK` في Linux، يقارن العتاد عند `retq` قيمة `(%rsp)` مع `SSP`؛ وبما أن Retpoline غيّر `(%rsp)` عمدًا، يرفع المعالج استثناء **`#CP`** فتُنهي النواة العملية بـ **`SIGSEGV`**.
  - **فخّ الترجمة الصامت:** يُنتج `rustc`/LLVM عند تمرير `-Z cf-protection=full -Z retpoline` كلًا من سجل `.note.gnu.property` (`IBT|SHSTK`) ودوال `__llvm_retpoline_*` **بصمت وبنجاح (`exit 0`) دون أي تحذير أو خطأ وقت الترجمة**، فلا يظهر التضارب إلا عند التشغيل الفعلي على مضيف يدعم CET.
  - **القاعدة العملية:** المعالجات الداعمة لـ CET (`Intel Tiger Lake+` و `AMD Zen 3+`) تعتمد عتاد **`eIBRS`/`AutoIBRS`** ضد Spectre v2 بدل Retpoline؛ احصر **`-Z retpoline`** في معالجات `x86_64` الأقدم التي تفتقر إلى CET `SHSTK` و `eIBRS`/`AutoIBRS`.
- **`Partial RELRO` مقابل `Full RELRO`:** في `Partial RELRO` (`-Wl,-z,relro`) يبقى `.got.plt` قابلًا للكتابة للربط الكسول (**Lazy Binding**)، فيمكن لمهاجم يملك كتابة عشوائية استبدال `free@GOT` بـ `system`؛ أما **`Full RELRO`** (`-Wl,-z,relro,-z,now`) فيحلّ جميع الرموز عند التشغيل ويجعل `.got` و `.got.plt` للقراءة فقط قبل `main()`.
- **ما الذي تعجز عنه جميع دفاعات تدفق التحكم (`CFI`/`KCFI`/`CET`/`PAC`)؟** **هجمات البيانات فقط (`Data-Only Attacks` / `DOP`)**: إذا عدّلت ثغرة `unsafe`/FFI متغيرًا مثل `is_admin = true` أو `uid = 0` دون لمس أي مؤشر دالة أو عنوان عودة، يظل تدفق التحكم شرعيًا 100%! لذا العزل بـ `seccomp`/Namespaces (الدرس 11.4) وتقليص `unsafe` يبقيان خط الدفاع الأول.

### 3. أوامر البناء (Stable مقابل Nightly) وأوامر التحقق الثنائي (`readelf`, `checksec`, `objdump`)

```bash
# [Stable] تحصين ثنائي قياسي على x86_64 (PIE + Full RELRO + NX):
RUSTFLAGS="-C relocation-model=pic -C link-arg=-Wl,-z,relro,-z,now -C link-arg=-Wl,-z,noexecstack" \
  cargo build --release

# [Nightly - x86_64] تفعيل Stack Protector + CFI + Intel CET (لا تدمج -Z retpoline مع -Z cf-protection=full/return لتعارضه مع SHSTK؛ -Z retpoline للمعالجات x86_64 القديمة دون CET SHSTK و eIBRS/AutoIBRS فقط؛ يتطلب مكوّن rust-src لـ -Z build-std):
RUSTFLAGS="-Z stack-protector=strong -Z sanitizer=cfi -Z cf-protection=full \
  -C lto -C embed-bitcode=yes -C codegen-units=1 -C link-arg=-Wl,-z,relro,-z,now" \
  cargo +nightly build --release -Z build-std --target x86_64-unknown-linux-gnu

# [Nightly - ARM64] تفعيل KCFI (بلا LTO، مع -C panic=abort الإلزامي) + ARMv8.3-A PAC و ARMv8.5-A BTI (مع leaf):
RUSTFLAGS="-Z stack-protector=strong -Z sanitizer=kcfi -C panic=abort -Z branch-protection=bti,pac-ret,leaf \
  -C link-arg=-Wl,-z,relro,-z,now" \
  cargo +nightly build --release -Z build-std --target aarch64-unknown-linux-gnu

# التحقق الفعلي من الثنائي الناتج (لا تخمّن — افحص ELF مباشرةً):
readelf -h target/release/my_app | grep Type                 # PIE -> Type: DYN (Position-Independent Executable)
readelf -lW target/release/my_app | grep -E "GNU_STACK|RELRO" # -W يُبقي ترويسات 64-بت في سطر واحد: NX -> GNU_STACK ... RW (بلا E) + GNU_RELRO موجود
readelf -d target/release/my_app | grep BIND_NOW             # Full RELRO -> وجود (BIND_NOW) مع GNU_RELRO
readelf -n target/release/my_app                             # Intel CET -> x86 feature: IBT, SHSTK | ARM64 -> BTI, PAC
objdump -d target/release/my_app | grep -m5 -E "endbr64|paciasp|bti" # تعليمات CET / PAC+BTI الفعلية
checksec --file=target/release/my_app                        # تقرير موحّد: RELRO=Full, Canary=Found, NX=Enabled, PIE=Enabled
```

---

## القنوات الجانبية للمعالج (`Microarchitectural Side Channels`)

### 1. تشريح **Spectre v1** (`Bounds Check Bypass`) وقنوات الكاش

حتى مع `if idx < buf.len()`، ينفّذ المعالج التعليمات **خارج الترتيب وتخمينيًا (`Out-of-Order Speculative Execution`)**:

1. **تدريب متنبّئ الفروع (`Branch Predictor Mistraining`):** يمرّر المهاجم قيم `idx` صالحة فتتوقّع `PHT` أن `idx < buf.len()` صحيح دائمًا.
2. **التنفيذ التخميني خارج الحدود:** يمرّر المهاجم `idx` خارج الحدود بينما `buf.len()` غير موجودة في الكاش؛ يقرأ المعالج تخمينيًا `secret = buf[idx]` ثم `probe[secret * 64]` فيجلب **سطر الكاش (`64B`)** المقابل للسر.
3. **التراجع المعماري وبقاء الأثر الفيزيائي:** عند وصول `buf.len()` يُلغى الأثر المعماري، لكن سطر الكاش يبقى محمّلًا!
4. **استخراج السر:**
   - **`Flush+Reload`** (مع ذاكرة مشتركة): يُفرّغ المهاجم الأسطر بـ `clflush` ويقيس زمن القراءة بـ `rdtsc` — السطر السريع (< ~50 دورة مقابل ~200+ دورة من RAM) يكشف `secret`.
   - **`Prime+Probe`** (بلا ذاكرة مشتركة، حتى عبر حاويات تشترك في L3): يملأ المهاجم مجموعات الكاش (`Cache Sets`) ببياناته، ثم يقيس أي مجموعة طُردت وتباطأت قراءتها.

### 2. **Spectre v2** (`Branch Target Injection`) و **BHI**

يُسمّم **Spectre v2** جدول أهداف التفرّع غير المباشر (**BTB**) لتوجيه استدعاءات `&dyn Trait` أو مؤشرات الدوال تخمينيًا نحو أداة تسريب (**Disclosure Gadget**).

تُقاوم برمجيًا على `x86_64` بعلم Nightly **`-Z retpoline`** (إذ يُطلق `-C target-feature=+retpoline*` تحذير ميزة داخلية/غير مستقرة متجهًا للرفض الصارم وفق `rust-lang/rust#162235`)، أو بآليات العتاد الحديثة (**Intel `eIBRS`** / **ARM `CSV2`**) مع دفاعات **BHI** (*Branch History Injection*، عبر مسح سجل تاريخ التفرّع `BHB` في النواة عند حدود الامتياز).

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يتفوّق قناع `spectre_read_window` على `idx & (len - 1)`؟** القناع `len - 1` ينكسر فورًا عند أي شريحة طولها ليس قوة للعدد 2 أو فارغة؛ بينما قناع بتّ الإشارة المستوحى من نواة Linux يضمن إرجاع `usize::MAX` لـ `index < size` و `0` لـ `index >= size` أو `size == 0` لأي `size <= isize::MAX`.
- **حدود `core::hint::black_box`:** يمنع المُحسِّن من اختزال القناع (`OPTIMIZER_HIDE_VAR`) بأفضل جهد، لكنه لا يُصدر تعليمة عتادية مانعة للتخمين؛ في الأنوية والمسارات التشفيرية الحرجة أقرنه بـ `subtle` أو حاجز عتادي (`sbb`/`cmov`/`lfence` على `x86_64`، `csdb` على `AArch64`) وتعليمات التشفير العتادية (`AES-NI`/`ARMv8 AES`).
- **لماذا `-C embed-bitcode=yes` و `--target` مع `-Z sanitizer=cfi`؟** يمرّر Cargo الخيار `-C embed-bitcode=no` افتراضيًا فيتعارض مع `-C lto`، كما يعزل `--target` أعلام `RUSTFLAGS` عن `build.rs` والماكرو الإجرائية (`proc-macros`).

## خطأ شائع

> **الخطأ:** كتابة قناع Spectre بحساب `!((size.wrapping_sub(1).wrapping_sub(index)) as isize >> (usize::BITS - 1))` دون `index |`، أو تمرير أعلام `-Z` على سلسلة أدوات `stable`.
> **التصحيح:** حذف `index |` يُسقط الحماية تمامًا عند `index == usize::MAX` (لأن `size - 1 - usize::MAX == size` بموجب `MSB == 0` فيعطي القناع `!0` بدل `0`!)؛ كما أن أعلام `-Z` (`cfi`, `kcfi`, `cf-protection`, `branch-protection`, `stack-protector`, و `retpoline`) حصرية لـ `nightly` (مع إهمال `-C target-feature=+retpoline*` لصالح `-Z retpoline`) بينما `PIE`, `NX`, و `Full RELRO` تعمل على `stable`.

## توقّع النتيجة

ما القيمة التي تُرجعها `ct_select(true, 10, 99)` و `ct_select(false, 10, 99)` بلا أي جملة `if`؟

```rust
fn ct_select(cond: bool, a: u32, b: u32) -> u32 {
    let mask = 0u32.wrapping_sub(std::hint::black_box(cond as u32));
    (a & mask) | (b & !mask)
}
fn main() { println!("{} | {}", ct_select(true, 10, 99), ct_select(false, 10, 99)); }
```

<details>
<summary>تحقق من توقعك</summary>

ستطبع **`10 | 99`**؛ عند `true` يصبح `mask = 0xFFFF_FFFF` فتمر `a`، وعند `false` يصبح `0` فتمر `b` كتمثيل تعليمي للاختيار بالقناع البتّي دون `if` في الشيفرة المصدرية.

> **تنبيه إنتاجي (`ct_select`):** القناع اليدوي عبر `std::hint::black_box` تعليمي فقط **إذ قد يُعيد LLVM إدخال فروع شرطية** عند التحسين؛ للمرجع راجع [الدرس 9.2](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md)، وفي الإنتاج استخدم `subtle::Choice`/`ConstantTimeEq`/`ConditionallySelectable` ([`hardening.rs`](../examples/level-11-security/src/hardening.rs)).

</details>

## تحدي

اكتب `ct_swap(cond: bool, a: &mut u64, b: &mut u64)` تُبدّل `a` و `b` عند `true` وتتركهما عند `false` **بلا `if`** عبر القناع البتّي و `XOR`، واختبر الحالتين في `main`.

<details>
<summary>الحل المقترح</summary>

```rust
fn ct_swap(cond: bool, a: &mut u64, b: &mut u64) {
    let diff = (*a ^ *b) & 0u64.wrapping_sub(std::hint::black_box(cond as u64));
    *a ^= diff; *b ^= diff;
}
fn main() {
    let (mut x, mut y) = (11, 22);
    ct_swap(false, &mut x, &mut y); assert_eq!((x, y), (11, 22));
    ct_swap(true, &mut x, &mut y);  assert_eq!((x, y), (22, 11));
    println!("ct_swap verified");
}
```

> **تنبيه إنتاجي (`ct_swap`):** القناع اليدوي مع `std::hint::black_box` تعليمي فقط لأن LLVM قد يُعيد توليد فروع شرطية؛ راجع [الدرس 9.2](../level-09-networking-crypto-and-pqc/02-classical-crypto-constant-time-and-zeroize.md)، وفي الإنتاج اعتمد `subtle::Choice` و`ConditionallySelectable::conditional_swap` ([`hardening.rs`](../examples/level-11-security/src/hardening.rs)).

</details>

---

- استعمل قناع بتّ الإشارة الخالي من التفرّع كما في `spectre_read_window` (مع فحص `window.is_empty()` وحاجز اعتمادية بيانات `black_box` / `sbb` / `csdb`) لحماية أي شريحة `&[u8]` ضد **Spectre v1**، وتذكّر أن `off |` (أو `index |`) هو ما يغلق ثغرة التفاف `usize::MAX`.
- ميّز بين أعلام التحصين المستقرة (`PIE`, `NX`, `Full RELRO`, و Stack-Clash probing الافتراضي) وأعلام `nightly` (`-Z retpoline`, `-Z stack-protector`, `-Z sanitizer=cfi/kcfi`, `-Z cf-protection=full`, `-Z branch-protection=bti,pac-ret`)، وتحقّق من الثنائي الناتج فعليًا بـ `readelf` (مع `-lW`) و `objdump` و `checksec`.
- تذكّر أن دفاعات تدفق التحكم لا توقف **Data-Only Attacks**، وأن المسارات التشفيرية الحساسة تتطلب `subtle` وتعليمات العتاد (`AES-NI`/`ARMv8 AES`) لا `black_box` وحده.

**المصادر:** [Linux Kernel `nospec.h` & Spectre Mitigation](https://docs.kernel.org/admin-guide/hw-vuln/spectre.html)، [rustc Exploit Mitigations (`cfi`, `kcfi`, `stack-protector`, `cf-protection`, `branch-protection`)](https://doc.rust-lang.org/rustc/exploit-mitigations.html)، [LLVM CFI Design](https://clang.llvm.org/docs/ControlFlowIntegrity.html)، [ARMv8.3-A PAC & ARMv8.5-A BTI in Linux](https://docs.kernel.org/arch/arm64/pointer-authentication.html)، [Intel CET Shadow Stack in Linux](https://docs.kernel.org/arch/x86/shstk.html)، [`subtle` Docs](https://docs.rs/subtle/)، [`zeroize` Docs](https://docs.rs/zeroize/) | **السابق:** [11.1 الهندسة العكسية ولغة التجميع](01-reverse-engineering-and-assembly.md) | **التالي:** [11.3 النقل الآمن والمفاتيح العتادية](03-secure-transport-and-hardware-keys.md) | **الدليل:** [دليل المستوى](./README.md)
