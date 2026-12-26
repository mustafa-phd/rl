# 8.5 محلّلات `SIMD` والأقنعة البتّية والماسحات بلا تفرّع (`simdjson` / `gigatoken` / `simdxml`)

المحلّلات فائقة السرعة (`simdjson`، `gigatoken`، `simdxml`) تصل إلى **غيغابايت/ثانية** لأنها تستبدل التفرّع بايتًا تلو الآخر بخطّ أنابيب من مرحلتين.

تُصنّف **المرحلة 1** كتل **64 بايت** (بتعليمات المعالجة المتجهية **`SIMD`** — تعليمة واحدة على بيانات متعددة) أو **8 بايت** (داخل سجل واحد) إلى **أقنعة بتّية** مع حساب التهريب وأقنعة النصوص بلا تفرّع، ثم تقفز **المرحلة 2** إلى البتات المضاءة فقط لبناء **شريط مسطّح صفري النسخ** بدل شجرة مبعثرة على الكومة.

**خريطة الدرس:** نبدأ ببرنامج قصير يقفز على مواضع الفواصل، ثم ماسح ترويسات HTTP وبرهان الصيغة الخالية من الاستلاف، ثم تصنيف 64 بايت بجدولَي النصف-بايت وقناع التهريب وقناع النصوص، فتطبيقَي تجزئة النصوص وXML وإعادة استخدام الشريط، ونختم بملحق التحصين الإنتاجي.

## نظرة أولى عملية: مطابقة 8 بايت دفعةً واحدة والقفز على البتات المضاءة

الفكرة الجوهرية في **`SWAR`** (`SIMD Within A Register` — معالجة متجهية داخل سجل عادي `u64`) هي وضع 8 بايتات داخل عدد `u64` واحد وإيجاد كل مواضع حرف مثل `,` دون أي حلقة بايتية: نُجري `XOR` مع البايت المكرّر فيصبح البايت المطابق `0x00`، ثم تحوّله صيغة `MASK_7F` إلى قناع بتّي `u8` (بت لكل بايت). بعد ذلك تقفز المرحلة الثانية مباشرةً إلى البتات المضاءة عبر **`trailing_zeros()`** وتمسح أدنى بت مضاء بـ **`mask &= mask - 1`** (`blsr`):

```rust
#![forbid(unsafe_code)]
const LO: u64 = 0x0101_0101_0101_0101;
const MASK_7F: u64 = 0x7F7F_7F7F_7F7F_7F7F;
let word = u64::from_le_bytes(*b"[1,-2,3]");
let x = word ^ (LO * u64::from(b','));
let z = !(((x & MASK_7F) + MASK_7F) | x | MASK_7F);
let mut mask = (z.wrapping_mul(0x0002_0408_1020_4081) >> 56) as u8;
let mut hits = Vec::new();
while mask != 0 {
    hits.push(mask.trailing_zeros());
    mask &= mask - 1;
}
assert_eq!(hits, vec![2, 5]);
println!("commas_at={hits:?}");
// commas_at=[2, 5]
```

لاحظ أن المدخل يحتوي على `,-` ومع ذلك طابق البرنامج الفاصلتَين `[2, 5]` بدقة دون أي إيجابية كاذبة على `-`. الآن نوسّع هذا النمط إلى ماسح أسطر ترويسات `HTTP/1.1` كامل عبر حدود 8 بايت.

## مثال عملي: خط الأساس بـ SWAR (`u64`) لمسح أسطر ترويسات `HTTP/1.1` بلا تفرّع

### أ. المرحلة 1: ترحيل نهاية السطر `\r\n` (`CRLF`) عبر حدود 8 بايت بلا تفرّع

**المشكلة:** كيف نكتشف الزوج المتجاور `\r\n` داخل كلمة 8 بايت وحتى عندما تقع `\r` في نهاية كتلة وتقع `\n` في بداية الكتلة التالية؟

**التشبيه:** تخيّل **صفًّا من 8 مصابيح (`cr`) وآخر (`lf`)**: إزاحة `cr << 1` تُحرّك ضوء كل `\r` خانةً واحدة للأمام ليتقاطع مباشرةً فوق `\n` (`lf & ((cr << 1) | prev_cr)`). وإذا أضاء المصباح الأخير (البت 7)، نرحّله للكتلة التالية بـ `prev_cr = cr >> 7`؛ ويتوقف التشبيه في الذيل الأقصر من 8 بايت حيث يجب تقنيع الأقنعة بـ `valid`.

```rust
#![forbid(unsafe_code)]
fn byte_lane_mask_u64(w: u64, target: u8) -> u8 {
    const LO: u64 = 0x0101_0101_0101_0101;
    const MASK_7F: u64 = 0x7F7F_7F7F_7F7F_7F7F;
    let x = w ^ (LO * u64::from(target));
    let z = !(((x & MASK_7F) + MASK_7F) | x | MASK_7F);
    (z.wrapping_mul(0x0002_0408_1020_4081) >> 56) as u8
}
let mut prev_cr = 0u8;
let w0 = u64::from_le_bytes(*b"Host:a\r\n");
let (cr, lf) = (byte_lane_mask_u64(w0, b'\r'), byte_lane_mask_u64(w0, b'\n'));
let crlf = lf & ((cr << 1) | prev_cr);
prev_cr = cr >> 7;
println!("crlf_bit={}, carry={prev_cr}", crlf.trailing_zeros());
// crlf_bit=7, carry=0
```

**شرح خطوةً بخطوة:**
1. تحسب `byte_lane_mask_u64` قناع 8-بت خاليًا من الاستلاف لكل من `\r` و`\n` داخل كلمة 8 بايت واحدة.
2. تُزيح `(cr << 1) | prev_cr` مواضع `\r` خطوةً واحدة ليتقاطع مع `lf` فيُضيء البت 7 (موضع `\n`).
3. يحفظ `prev_cr = cr >> 7` حالة البت 7 للكتلة التالية فيطبع `crlf_bit=7, carry=0`.

### ب. المرحلة 2: القفز إلى البتات المضاءة واستخراج شرائح صفرية النسخ

**المشكلة:** بعد إنتاج قناع بتّي لمواضع `\n`، كيف نقطّع أسطر الترويسات إلى `&[u8]` دون نسخ البايتات ودون فحص البايتات غير المضاءة؟

**التشبيه:** حلقة `while crlf_mask != 0` تعمل كـ **فهرس إشارات مرجعية في كتاب**: تقفز `trailing_zeros()` مباشرةً إلى الإشارة التالية، وتمسحها `crlf_mask &= crlf_mask - 1` (`blsr`) دون تصفّح الصفحات الفارغة بينها؛ ويتوقف التشبيه إذا كانت كل البايتات تقريبًا مضاءة فهنا تفقد الحلقة ميزة القفز.

```rust
#![forbid(unsafe_code)]
let hdrs = b"Host: a\r\nOk: 1\r\n";
let mut crlf_mask: u16 = (1 << 8) | (1 << 15); // مواضع `\n` بعد `\r`
let (mut lines, mut start) = (Vec::new(), 0usize);
while crlf_mask != 0 {
    let lf_pos = crlf_mask.trailing_zeros() as usize;
    crlf_mask &= crlf_mask - 1;
    lines.push(&hdrs[start..lf_pos - 1]);
    start = lf_pos + 1;
}
assert_eq!(lines, vec![&b"Host: a"[..], &b"Ok: 1"[..]]);
println!("http_lines={}", lines.len());
// http_lines=2
```

**شرح خطوةً بخطوة:**
1. نستخرج موضع `\n` التالي عبر `trailing_zeros()` ثم نُطفئ أدنى بت مضاء بتعليمة واحدة (`crlf_mask &= crlf_mask - 1`).
2. ندفع شريحة `&hdrs[start..lf_pos - 1]` (مستبعدين `\r\n`) بصفر نسخ ونحدّث `start = lf_pos + 1`.
3. نتحقق من استخراج السطرين كاملين فيطبع `http_lines=2`. *(تجد الدالة المجمّعة `scan_http_lines` في الملحق).*

- **تطبيق عملي وقياس `criterion`:** قارن بين المسح الساذج و `scan_swar` و **`scan_simd`** (64 بايت `AVX2`) في [`scanner.rs`](../examples/level-08-performance/src/scanner.rs) و [`scanner_benchmarks.rs`](../examples/level-08-performance/benches/scanner_benchmarks.rs) عبر `cargo bench --manifest-path examples/Cargo.toml -p level-08-performance --bench scanner_benchmarks`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `delim_pair_mask_u64` و `prefix_or_u8` و `count_structural_commas` و `comment_span_mask_u64` و `validate_http_token_2lut` في [`swar_parsers.rs`](../exercises/ex-08-perf-swar/src/swar_parsers.rs)، وشريط `scan_flat_tape` في [`zero_copy.rs`](../exercises/ex-08-perf-swar/src/zero_copy.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-08-perf-swar`.

### خطأ قريب (Near-Miss)

عند دمج قناعَين بطول 32 بتًا ناتجَين عن `_mm256_movemask_epi8` في قناع واحد `u64`، يبدو التحويل المباشر `lo32 as u64` بريئًا للوهلة الأولى، لكنه يُفسد النصف العلوي بمجرد إضاءة البت 31:

```rust
// ❌ [runtime] تحويل movemask الموقّعة (`i32`) مباشرة إلى `u64`
// يمدّد بتّ الإشارة (البت 31) فيفسد البتات 32..63
fn combine_masks_buggy(lo32: i32, hi32: i32) -> u64 {
    (lo32 as u64) | ((hi32 as u64) << 32)
}

let lo32 = i32::MIN; // البت 31 فقط مضاء (0x8000_0000) -> قيمة سالبة في i32
let hi32 = 0i32;
assert_eq!(combine_masks_buggy(lo32, hi32), 1u64 << 31); // يفشل لأن النتيجة 0xFFFF_FFFF_8000_0000!
```

**لماذا يفشل؟** تُعيد تعليمة `_mm256_movemask_epi8` قيمة من النوع `i32`؛ فإذا طابق البايت `31` يصبح `lo32` سالبًا، ويُمدّد التحويل المباشر `lo32 as u64` بتّ الإشارة إلى البتات العليا `32..63` بالآحاد. مرّر القيمة عبر `as u32 as u64` أولًا لضمان التوسيع الصفري (`Zero-Extension`).

### لماذا صيغة `MASK_7F` بدل صيغة Mycroft؟ (فخّ الاستلاف عبر البايتات)

صيغة Mycroft الشهيرة (`x.wrapping_sub(LO) & !x & HI`) تصلح فقط لفحص «هل يوجد أي بايت صفري في الكلمة؟»، لكنها **تفشل كقناع لكل مسار بايتي مستقل**؛ لأن طرح `0x01` من بايت مطابق (`x[i] == 0x00`) يستلف **`1`** من المسار الأعلى `i + 1`. فإذا كان البايت التالي يساوي `target ^ 0x01`، يضيء بتّ مطابقة كاذب (`False Positive`)!

| حالة الاختبار | البايتان المتجاوران (`target` ثم `target ^ 1`) | أثر الاستلاف في Mycroft | نتيجة الصيغة الخالية من الاستلاف (`MASK_7F`) |
| --- | --- | --- | --- |
| `[1,-2]` | `,` (`0x2C`) متبوعة بـ `-` (`0x2D == ',' ^ 1`) | يُصدر فاصلة `Comma` وهمية عند `-` | يطابق `,` فقط (`0` إيجابيات كاذبة) |
| `{"a":"#{"}` | `"` (`0x22`) متبوعة بـ `#` (`0x23 == '"' ^ 1`) | يرى `#` كعلامة اقتباس ثانية فيغلق النص مبكرًا ويُسرّب `{` من داخله | يطابق `"` فقط ويبقي `{` داخل النص |

**كيف تمنع الصيغة `!(((x & MASK_7F) + MASK_7F) | x | MASK_7F)` أي حمل أو استلاف بين البايتات؟**
1. **تصفير البت الأعلى (`x & 0x7F7F_...`):** يصبح كل مسار في المدى `0x00..=0x7F` (البت 7 = `0`).
2. **جمع `0x7F` لكل مسار:** أقصى مجموع هو `0x7F + 0x7F = 0xFE < 0x100`؛ لذا **يستحيل خروج أي حمل (`Carry`)** للبايت المجاور.
3. **الدمج والعكس (`| x | MASK_7F` ثم `!`):** يبقى البت 7 مساويًا `0` قبل العكس **إذا وفقط إذا** كان `x[i] == 0x00`، فيقلب `!` البت 7 إلى `1` (`0x80`) للبايتات المطابقة وحدها.

```text
خط أنابيب SWAR لـ 8 بايت بلا استلاف (byte_lane_mask_u64) + مسح المرحلة 1 و 2:

  word (8B) : [ b7 | b6 | b5 | b4 | b3 | b2 | b1 | b0 ]
                 |  XOR (LO * target)     --> البايت المطابق يصبح 0x00
                 v
  x         : [ x7 | x6 | x5 | x4 | x3 | x2 | x1 | x0 ]
                 |  ((x & 0x7F) + 0x7F)   --> أقصى مجموع 0xFE (صفر حمل/استلاف بين المسارات!)
                 |  | x | 0x7F  ثم  !     --> 0x80 للمطابق فقط، 0x00 لغيره
                 v
  movemask  : z.wrapping_mul(0x0002_0408_1020_4081) >> 56  ==> قناع 8-بت [m7..m0]

  المرحلة 1 (Bitmasks):  crlf = lf & ((cr << 1) | prev_cr)   مع ترحيل prev_cr = cr >> 7
                                         |
                                         v
  المرحلة 2 (Zero-Copy): while crlf != 0 { lf_pos = crlf.trailing_zeros(); crlf &= crlf - 1; }
                         ==> Vec<&[u8]> يشير صفريًا إلى كل سطر ترويسة HTTP
```

في المقابل، يوضّح المثال السلبي التالي كيف تُنتج صيغة Mycroft التقليدية إيجابيةً كاذبةً فورًا عند تجاور `,` و `-`:

```rust
// ❌ [runtime] صيغة Mycroft تنتج إيجابية كاذبة على `target ^ 1` بعد أي بايت مطابق
fn mycroft_eq_mask(w: u64, target: u8) -> u8 {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let x = w ^ (LO * u64::from(target));
    let z = x.wrapping_sub(LO) & !x & HI; // يستلف 1 من البايت التالي عند x[i] == 0
    (z.wrapping_mul(0x0002_0408_1020_4081) >> 56) as u8
}

let w = u64::from_le_bytes(*b"[1,-2]  ");
// المتوقع البت 2 فقط (`,`) = 0b0000_0100، لكن Mycroft تضيء البت 3 (`-`) أيضًا = 0b0000_1100!
assert_eq!(mycroft_eq_mask(w, b','), 0b0000_0100);
```

**لماذا يفشل؟** طرح `0x01` من البايت المطابق `,` (الذي أصبح `0x00` بعد `XOR`) يستلف `1` من البايت المجاور `-` (الذي يساوي `0x01` لأنه `',' ^ 1`)، فيتحوّل `-` إلى صفر أيضًا ويضيء البت 3 خطأً!

## 1. التصنيف المتجهي لـ 64 بايت بجدولَي Nibble (`_mm256_shuffle_epi8`)

مقارنة 6 رموز هيكلية (`{ } [ ] : ,`) بـ 6 تعليمات `_mm256_cmpeq_epi8` و 5 عمليات `OR` تهدر منافذ التنفيذ. بدلًا من ذلك، تستخدم `simdjson` و `examples/level-08-performance/src/scanner.rs` نمط **جدولَي النصف-بايت (`Two-Nibble LUT`)** عبر تعليمة `vpshufb` (**`_mm256_shuffle_epi8`**) لتصنيف الرموز الستة معًا في خطوتَي بحث و `AND` واحد لكل متجه 32 بايت (متجهان = **64 بايت** → قناع **`u64`** واحد).

كل بايت ASCII يساوي `(hi << 4) | lo` حيث `lo = byte & 0x0F` و `hi = (byte >> 4) & 0x0F`. نُخصّص لكل مجموعة رموز **مستوى بتّي مستقل** داخل جدولَي `lo_tbl` و `hi_tbl`:

| الرموز الهيكلية | الشفرة السداسية العشرية | النصف السفلي (`lo`) | النصف العلوي (`hi`) | قناع البت في `lo_tbl` و `hi_tbl` |
| --- | --- | --- | --- | --- |
| `[`، `]`، `{`، `}` | `0x5B`, `0x5D`, `0x7B`, `0x7D` | `0xB`, `0xD` | `0x5`, `0x7` | **`0x01`** (bit 0) |
| `:` | `0x3A` | `0xA` | `0x3` | **`0x02`** (bit 1) |
| `,` | `0x2C` | `0xC` | `0x2` | **`0x04`** (bit 2) |

**المشكلة:** كيف نصنّف 6 رموز JSON هيكلية (`{ } [ ] : ,`) عبر 32 بايت دفعةً واحدة بدل 6 مقارنات `cmpeq` و5 عمليات `OR`؟

**التشبيه:** قبل الكود، افهم **`_mm256_shuffle_epi8`** (`vpshufb`) من المبادئ الأولى: تستخدم النصف السفلي (`4` بتات = `0..=15`) لكل بايت كفهرس داخل جدول 16 بايت مُحمّل في سجل `ymm` لتُرجع القيمة في دورة ساعة واحدة.

نقسّم كل بايت إلى نصفين (`lo` و`hi`) كـ **إحداثيَّي صف وعمود في شبكة 16×16**؛ إذا تقاطع البت المضاء في `lo_tbl[lo]` و`hi_tbl[hi]` بـ `AND` فالبايت هيكلي! ويتوقف التشبيه عند مسار 128-بت لأن `vpshufb` لا تعبر الحد 16B، لذا نكرر جدول 16 بايت مرتين داخل `__m256i`.

```rust
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[allow(dead_code)]
fn classify_struct_32_avx2(src: &[u8; 32]) -> u32 {
    use std::arch::x86_64::*;
    let lo_t = _mm256_setr_epi8(0,0,0,0,0,0,0,0,0,0,2,1,4,1,0,0, 0,0,0,0,0,0,0,0,0,0,2,1,4,1,0,0);
    let hi_t = _mm256_setr_epi8(0,0,4,2,0,1,0,1,0,0,0,0,0,0,0,0, 0,0,4,2,0,1,0,1,0,0,0,0,0,0,0,0);
    let m0f = _mm256_set1_epi8(0x0F);
    // SAFETY: `src` مصفوفة صالحة بطول 32B و`loadu` لا يشترط محاذاة 32B.
    let v = unsafe { _mm256_loadu_si256(src.as_ptr().cast()) };
    let lo = _mm256_shuffle_epi8(lo_t, _mm256_and_si256(v, m0f));
    let hi = _mm256_shuffle_epi8(hi_t, _mm256_and_si256(_mm256_srli_epi16(v, 4), m0f));
    let zero = _mm256_cmpeq_epi8(_mm256_and_si256(lo, hi), _mm256_setzero_si256());
    !(_mm256_movemask_epi8(zero) as u32)
}
```

**شرح خطوةً بخطوة:**
1. نحمّل 32 بايت عبر `_mm256_loadu_si256` ونستخرج النصف السفلي (`v & 0x0F`) والعلوي (`(v >> 4) & 0x0F`).
2. نبحث في `lo_t` و`hi_t` بتعليمتَي `_mm256_shuffle_epi8` ثم نقاطعهما بـ `AND`؛ أي بايت غير صفري يعني تطابقًا هيكليًا.
3. نضغط النتيجة بـ `_mm256_movemask_epi8` مع تحويل `as u32` ثم نعكسها بـ `!` لنحصل على قناع 32-بت. *(ودمج النصفين إلى `classify_struct_64_avx2` موجود في الملحق).*

للتأكد من تطابق التصنيف عبر جميع المعماريات، نبني المسار المحمول `classify_struct_64_portable` كمرجع دقيق (وتجد نظير `ARM64 NEON` عبر `vqtbl1q_u8` و `vpaddq_u8` في [`examples/level-08-performance/src/scanner.rs`](../examples/level-08-performance/src/scanner.rs)):

```rust
#![forbid(unsafe_code)]
fn classify_struct_64_portable(block: &[u8; 64]) -> u64 {
    block.iter().enumerate().fold(0u64, |mask, (i, &b)| {
        let hit = matches!(b, b'{' | b'}' | b'[' | b']' | b':' | b',');
        mask | (u64::from(hit) << i)
    })
}
let mut block = [b'x'; 64];
for (i, ch) in [(0, b'{'), (15, b':'), (31, b','), (32, b'['), (62, b']'), (63, b'}')] {
    block[i] = ch;
}
println!("struct_mask={:#018x}", classify_struct_64_portable(&block));
// struct_mask=0xc000000180008001
```

**شرح خطوةً بخطوة:**
1. تمرّ `classify_struct_64_portable` على البايتات الـ 64 وتُضيء البت `i` لكل رمز هيكلي عبر `u64::from(hit) << i`.
2. ينتج القناع `0xc000000180008001` المطابق للبتات `0` و`15` و`31` و`32` و`62` و`63`، ونستخدمه كمرجع لاختبار تطابق نوى `AVX2` و`NEON`.

## 2. قناع التهريب بلا تفرّع عبر حدود 64 بايت (`compute_escaped_mask_u64`)

علامة الاقتباس `"` تكون مُهرَّبة **فقط** إذا سبقتها سلسلة متصلة **فردية الطول** من الشرطات المائلة `\` (`\"` مُهرَّبة، `\\"` ليست مُهرَّبة، `\\\"` مُهرَّبة). تحلّ `simdjson` المسألة عبر **انتشار الحمل في الجمع الصحيح (`overflowing_add`)** دون أي حلقة أو فرع:

1. **تحييد البت 0 المرحَّل:** `let bs = bs_mask & !prev;` — إذا انتهت الكتلة السابقة بسلسلة `\` فردية (`prev == 1`) وكان البت 0 هو `\`، فإنه مُهرَّب بالفعل ولا يبدأ سلسلة جديدة.
2. **عزل بدايات السلاسل:** `let starts = bs & !(bs << 1);` — يُبقي البت الأول فقط من كل سلسلة متصلة من `\`.
3. **فصل البدايات حسب الزوجية:** `EVEN_BITS = 0x5555_...` (المواضع الزوجية) و `ODD_BITS = 0xAAAA_...` (المواضع الفردية).
4. **إشعال سلسلة الحمل بالجمع:** عند جمع `1` عند بداية سلسلة من الآحاد المتصلة في `bs`، يقفز الحمل ليضيء البت التالي مباشرةً بعد نهاية السلسلة (`k + 1`). لسلسلة تبدأ عند موضع زوجي يكون طولها فرديًا إذا انتهت عند زوجي (فيقع البايت المُهرَّب عند موضع فردي)، والعكس لسلسلة تبدأ عند فردي.
5. **ترحيل `odd_overflow` فقط:** أعلى بت في `u64` هو البت `63` (موضع فردي)؛ فأي سلسلة تمتد حتى البت `63` يكون طولها فرديًا **إذا وفقط إذا** بدأت عند موضع فردي، وهو ما يكشفه فيضان `bs.overflowing_add(odd_starts)`.

**المشكلة:** كيف نحسب قناع جميع البايتات المُهرَّبة (بعد سلسلة `\` فردية الطول) عبر 64 بايت ومع ترحيل الحالة عبر حدّ الكتلة دون أي حلقة؟

**التشبيه:** تخيّل **صفّ قطع دومينو من الآحاد (`bs`)**: عند جمع `1` عند بداية كل سلسلة (`starts`), ينتشر الحمل عبر الآحاد المتصلة ليُسقط أول صفر بعدها مباشرةً؛ وبفصل البدايات الزوجية (`0x5555...`) عن الفردية (`0xAAAA...`) نعرف زوجية طول السلسلة فورًا، ويحمل فيضان `odd_starts` الترحيل إلى الكتلة التالية؛ ويتوقف التشبيه إذا نُسي تحييد البت 0 المرحَّل (`bs_mask & !prev`).

```rust
#![forbid(unsafe_code)]
fn compute_escaped_mask_u64(bs_mask: u64, prev_escaped: &mut u64) -> u64 {
    let (even, odd) = (0x5555_5555_5555_5555, 0xAAAA_AAAA_AAAA_AAAA);
    let (prev, bs) = (*prev_escaped, bs_mask & !*prev_escaped);
    let starts = bs & !(bs << 1);
    let even_c = bs.wrapping_add(starts & even);
    let (odd_c, odd_ovf) = bs.overflowing_add(starts & odd);
    *prev_escaped = u64::from(odd_ovf);
    (((even_c ^ bs) & odd) | ((odd_c ^ bs) & even)) | prev
}
let mut carry = 0u64;
let _ = compute_escaped_mask_u64(0b111u64 << 61, &mut carry); // 3 شرطات `\\\` عند الحد 64
let carry_in = carry;
println!("carry={carry_in}, next={:#b}", compute_escaped_mask_u64(1, &mut carry));
// carry=1, next=0b1
```

**شرح خطوةً بخطوة:**
1. نحوّل أي `prev_escaped` مرحَّل إلى تحييد للبت 0 (`bs_mask & !prev`) ثم نعزل بدايات سلاسل `\` بـ `bs & !(bs << 1)`.
2. نجمع البدايات الزوجية والفردية مع `bs` لنستخلص البايتات المُهرَّبة عبر `even_c ^ bs` و`odd_c ^ bs` مع حفظ `odd_ovf` للكتلة التالية.
3. نختبر عبور حدّ 64 بايت بثلاث شرطات عند `61..=63` فترحّل `carry=1` (نحفظها في `carry_in` قبل الاستدعاء التالي) وتُهرّب البت 0 في الكتلة التالية (`next=0b1`).

## 3. قناع النصوص: الضرب بلا حمل (`PCLMULQDQ` / `PMULL`) مقابل `prefix_xor_u64`

بعد استبعاد علامات الاقتباس المُهرَّبة (`unescaped_quotes = quote_mask & !escaped & valid_mask`)، نحتاج **قناع «داخل النص» (`string_mask`)** حيث يقلب كل بت `1` حالة جميع البتات التي تليه، أي المجموع التراكمي بعملية `XOR`:

$$
\text{string\_mask}[i] = \bigoplus_{j=0}^{i} \text{unescaped\_quotes}[j]
$$

في حقل غالوا $\text{GF}(2)$ ، يطابق **الضرب بلا حمل (`Carry-Less Multiplication`)** الضرب الثنائي لكنه يستبدل الجمع بـ `XOR`؛ لذلك فإن ضرب `unescaped_quotes` بـ `0xFFFF_FFFF_FFFF_FFFF` يحسب `prefix_xor` لـ 64 بت في **تعليمة عتادية واحدة**: `_mm_clmulepi64_si128` (`PCLMULQDQ` على `x86_64`) أو `vmull_p64` (`PMULL` على `aarch64`). وللترحيل بين الكتل ننسخ البت 63 بإزاحة حسابية موقّعة: `prev_in_string = ((string_mask as i64) >> 63) as u64`.

| المعيار | `x86_64` (`PCLMULQDQ`: `_mm_clmulepi64_si128`) | `aarch64` (`PMULL`: `vmull_p64`) | `prefix_xor_u64` المحمول (`shift-XOR`) |
| --- | --- | --- | --- |
| **عدد التعليمات** | تعليمة واحدة (`pclmulqdq`) + نقل بين السجل العام (`GPR`) وسجل المتجهات (`XMM`) | تعليمة واحدة (`pmull`) على معاملَين `u64` إلى `u128` ثم أخذ أدنى 64 بتًا | 6 إزاحات + 6 عمليات `XOR` (12 تعليمة قياسية) |
| **الكمون التقريبي** | ~3–6 دورات ساعة (زائد `movq` إن كان القناع في `GPR`) | ~2–4 دورات ساعة على أنوية `Neoverse` / `Graviton` | ~6–12 دورة ساعة مباشرةً داخل سجل عام (`GPR`) |
| **فحص الميزة والأمان** | `is_x86_feature_detected!("pclmulqdq")` + `unsafe` | `is_aarch64_feature_detected!("aes")` و `pmull` + `#[target_feature(enable = "neon,aes")]` | `Safe Rust` نقي يعمل على كل معمارية بلا فحص عتاد |
| **أين يُستخدم؟** | المسار الإنتاجي الأقصى في `simdjson` على `x86_64` | المسار الإنتاجي الأقصى على خوادم Linux بمعمارية **ARM64** (`aarch64`) في [`scanner.rs`](../examples/level-08-performance/src/scanner.rs) | المسار الاحتياطي المحمول عند غياب الامتداد العتادي |

وعلى معمارية **`aarch64` (`NEON`)** بدون تعليمة `movemask`، نقرأ 64 بايت في 4 متجهات 128-بت (`vld1q_u8`) ونستخدم `vqtbl1q_u8` و `vshrq_n_u8::<4>` و `vtstq_u8`، ثم نضغط نتائج المقارنة عبر أوزان البتات `[0x01..0x80]` و ثلاث عمليات `vpaddq_u8` لإخراج قناع `u64`.

**المشكلة:** كيف نحوّل قناع علامات الاقتباس غير المُهرَّبة إلى قناع «داخل النص» (`string_mask`) مع ترحيل الحالة عبر كتل 64 بايت؟

**التشبيه:** تخيّل **مفتاح إضاءة يقلب الحالة عند كل علامة اقتباس**: الإزاحات المتضاعفة `[1, 2, 4, 8, 16, 32]` مع `XOR` تملأ كل المسافة بين كل زوج اقتباسات بالآحاد في 6 خطوات فقط، وتنسخ الإزاحة الحسابية `((mask as i64) >> 63) as u64` حالة البت 63 إلى 64 بتًا كاملًا لترحيلها إلى الكتلة التالية؛ ويتوقف التشبيه عند توفر `PCLMULQDQ`/`PMULL` حيث تُختزل الخطوات الست إلى تعليمة عتادية واحدة.

```rust
#![forbid(unsafe_code)]
fn prefix_xor_u64(mut m: u64) -> u64 {
    for shift in [1, 2, 4, 8, 16, 32] { m ^= m << shift; }
    m
}
let quotes = (1u64 << 2) | (1u64 << 6) | (1u64 << 60);
let prev = 0u64;
let mask = prefix_xor_u64(quotes) ^ prev;
let carry = ((mask as i64) >> 63) as u64;
assert_eq!(carry, u64::MAX);
println!("string_mask={mask:#018x}, carry={carry:#x}");
// string_mask=0xf00000000000003c, carry=0xffffffffffffffff
```

**شرح خطوةً بخطوة:**
1. تحسب `prefix_xor_u64` التراكم بـ `XOR` عبر 6 إزاحات متضاعفة بصفر `unsafe` على أي معمارية.
2. نطبّق `^ prev` لقلب الحالة إذا بدأت الكتلة ونحن أصلًا داخل نص، ثم نستخرج الترحيل `carry` من البت 63 بإزاحة حسابية موقّعة.
3. لأن البت 60 فتح نصًا لم يُغلق بعد، يصبح `carry = 0xffffffffffffffff` لقلب الكتلة التالية بالكامل.

وعند توفر العتاد (تعليمة PCLMULQDQ على `x86_64` أو تعليمة PMULL على `aarch64`) تُستبدل `prefix_xor_u64` بنواة `#[target_feature]` آمنة من سطر واحد داخل البوابة المرفوعة (راجع [`scanner.rs`](../examples/level-08-performance/src/scanner.rs)):

```rust
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "pclmulqdq")]
#[allow(dead_code)]
fn prefix_xor_pclmul(mask: u64) -> u64 {
    use std::arch::x86_64::*;
    let res = _mm_clmulepi64_si128(_mm_set_epi64x(0, mask as i64), _mm_set1_epi8(-1), 0x00);
    _mm_cvtsi128_si64(res) as u64
}
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon,aes")]
#[allow(dead_code)]
fn prefix_xor_pmull(mask: u64) -> u64 {
    std::arch::aarch64::vmull_p64(mask, !0u64) as u64
}
```

**شرح خطوةً بخطوة:**
1. على `x86_64` تضرب `_mm_clmulepi64_si128` القناع في القيمة `-1` (جميع البتات `1`) بلا حمل فتنتج `prefix_xor` كاملًا في تعليمة واحدة.
2. على `aarch64` تنفّذ `vmull_p64(mask, !0u64)` العملية نفسها في سجل `NEON` ثم تقتطع أدنى 64 بتًا.

---

## 4. تطبيق خط الأنابيب نفسه في `gigatoken` و `simdxml`

نفس المبدأ الهندسي (تصنيف 64 بايت → أقنعة حالة بتّية → دوران `trailing_zeros`/`blsr` → شريط مسطّح صفري النسخ) يشكّل العمود الفقري لمُرمِّزات النماذج اللغوية (`gigatoken`) ومحلّلات XML (`simdxml`).

### أ. معمارية `gigatoken` (تجزئة UTF-8 وحدود ترميز أزواج البايتات `BPE` بالأقنعة البتّية)

**المشكلة:** كيف نقطّع نصًا متعدد اللغات (`UTF-8`) إلى حدود كلمات بالأقنعة البتّية دون قصّ أي محرف عربي أو إيموجي في منتصف بايتاته؟

**التشبيه:** بايتات الاستمرار في UTF-8 (`0x80..=0xBF`) تقع بالضبط في مدى `i8` الموقّع `-128..=-65` (`(b as i8) < -64`)؛ فيعمل قناع `!cont` كـ **لاصق حماية فوق البايتات التابعة** يمنع مقصّ الحدود (`word ^ (word << 1)`) من القطع إلا عند بداية محرف كامل؛ ويتوقف التشبيه على المدخلات التالفة التي يجب فحصها أولًا بـ `ValidatedUtf8` (انظر الملحق و[`gigatoken.rs`](../examples/level-08-performance/src/gigatoken.rs)).

```rust
#![forbid(unsafe_code)]
let input = "مرحبا 2026!".as_bytes();
let (mut cont, mut word) = (0u64, 0u64);
for (i, &b) in input.iter().enumerate() {
    cont |= u64::from((b as i8) < -64) << i;
    word |= u64::from(b >= 0x80 || b.is_ascii_alphabetic()) << i;
}
let valid = (1u64 << input.len()) - 1;
let mut bnd = ((word ^ (word << 1)) & !cont & valid) | 1;
let mut cuts = Vec::new();
while bnd != 0 {
    cuts.push(bnd.trailing_zeros() as usize);
    bnd &= bnd - 1;
}
assert_eq!(cuts, vec![0, 10]); // "مرحبا" (10B) ثم " 2026!" بلا تمزيق UTF-8
```

**شرح خطوةً بخطوة:**
1. يبني الشرط `(b as i8) < -64` قناع `cont` (الذي يُحسب بـ `_mm256_cmpgt_epi8(neg64, v)` في `AVX2`) لتمييز كل بايتات الاستمرار.
2. يكشف `word ^ (word << 1)` نقاط الانتقال بين الحروف وغير الحروف، ويحجب `& !cont` أي قطع داخل محرف متعدد البايتات.
3. نجمع مواضع القطع عبر `trailing_zeros()` فتظهر `[0, 10]` بالضبط بين `"مرحبا"` (10 بايت) و`" 2026!"`.

### ب. معمارية `simdxml` (أقنعة الوسوم ومقاطع البيانات الحرفية `CDATA` على شريط مسطّح)

**المشكلة:** كيف نكشف محدّد إغلاق ثلاثي البايتات مثل `]]>` عبر حدّ 64 بايت دون النظر للأمام في الكتلة التالية؟

**التشبيه:** بمحاذاة بتّ المطابقة على البايت الأخير (`>`) ننظر دائمًا **للخلف لا للأمام** كـ **مرآة خلفية لآخر خانتين**: نُزيح قناع `]` خانةً (`rb1`) وخانتين (`rb2`) ونقاطعهما مع `>`، ولا نحتاج لترحيل سوى أعلى بتّين (`rbracket >> 62`) للكتلة التالية؛ ويتوقف التشبيه عند المحدّدات الأطول من 3 بايتات حيث نحتاج ترحيل بتّات إضافية. *(راجع التطبيق الكامل في [`simdxml.rs`](../examples/level-08-performance/src/simdxml.rs)).*

```rust
#![forbid(unsafe_code)]
fn cdata_end_mask(gt: u64, rbracket: u64, prev_hi2: &mut u64) -> u64 {
    let rb1 = (rbracket << 1) | ((*prev_hi2 >> 1) & 0b1);
    let rb2 = (rbracket << 2) | (*prev_hi2 & 0b11);
    *prev_hi2 = rbracket >> 62;
    gt & rb1 & rb2
}
let mut carry = 0u64;
// الكتلة 0 تنتهي بـ `]]` عند البتّين 62 و63، والكتلة 1 تبدأ بـ `>` عند البت 0
assert_eq!(cdata_end_mask(0, 0b11u64 << 62, &mut carry), 0);
let end_mask = cdata_end_mask(1u64 << 0, 0, &mut carry);
assert_eq!(end_mask, 1u64 << 0);
println!("cdata_end_bit={}", end_mask.trailing_zeros());
// cdata_end_bit=0
```

**شرح خطوةً بخطوة:**
1. تُزيح `cdata_end_mask` قناع `]` خانةً وخانتين وتُدخل أعلى بتّين مُرحَّلين من الكتلة السابقة (`prev_hi2`).
2. يُضيء التقاطع `gt & rb1 & rb2` موضع `>` المسبوق مباشرةً بـ `]]` ثم يحفظ `rbracket >> 62` للكتلة التالية.
3. ينجح الاختبار عبر حدّ 64 بايت بالضبط (`]]` في نهاية الكتلة 0 و`>` عند البت 0 في الكتلة 1) فيطبع `cdata_end_bit=0`.

| المحلّل | المرحلة 1 (تصنيف 64 بايت) | قناع الحالة بلا تفرّع | المرحلة 2 (مخرج `Flat Tape`) |
| --- | --- | --- | --- |
| **`simdjson`** | جدول Nibble لـ `{ } [ ] : ,` + `cmpeq` لـ `"` و `\` | `compute_escaped_mask_u64` + `PCLMULQDQ` / `prefix_xor_u64` | رموز JSON هيكلية + شرائح نصوص `&[u8]` صفرية النسخ |
| **`gigatoken`** | مقارنة `i8 < -64` لاستمرار UTF-8 + جدول Nibble لفئات المحارف | `!cont_mask` + انتقالات الفئات `m ^ (m << 1)` لحدود التقطيع | شرائح `&[u8]` لما قبل التجزئة تغذّي دمج BPE المضغوط |
| **`simdxml`** | جدول Nibble للمحارف الهيكلية الـ 11 + `cmpeq` للمحدّدات (`]]>` / `-->`) | `prefix_xor_u64` للاقتباسات + أقنعة مزاحة وترحيل للإغلاق | شريط وسوم وسمات ونصوص و `CDATA` متجاور بدل **شجرة المستند (`DOM`)** |

---

## 5. إعادة استخدام الشريط بصفر تخصيصات: كيف يكسر `SpanEntry<K>` فخّ `&mut Vec<Token<'a>>`؟

إعادة استخدام `Vec<Token<'a>>` عبر إطارات مدخلات قصيرة العمر داخل حلقة **يفشل وقت الترجمة**؛ لأن `&mut Vec<T>` **ثابت التباين (`Invariant`)** في `T`، فيُقفل العمر `'a` على أول مخزن محلي. الحل الجذري هو فصل الشريط عن عمر المدخل عبر مدخلات إزاحات خالية من مدد الصلاحية **`SpanEntry<K> { kind, pos, len }`** مع دوال `*_into` تستدعي `out.clear()` وتُعيد بناء `&'a [u8]` عند الطلب بزمن `O(1)`:

| البُعد | الشريط المستعار (`Vec<Token<'a>>`) | شريط الإزاحات الخالي من مدد الصلاحية (`SpanTape<K> = Vec<SpanEntry<K>>`) |
| --- | --- | --- |
| **حجم المدخل (64-بت)** | **32 بايت** (`kind` + `pos` + مؤشر عريض `&'a [u8]`) | **24 بايت** (`kind` + `pos: usize` + `len: usize`، بلا حدّ `4 GiB`) |
| **إعادة الاستخدام عبر إطارات محلية** | **مرفوض وقت الترجمة** (ثبات تباين `&mut Vec<Token<'a>>`) | **مسموح بلا `unsafe`** عبر `out.clear()` مع الاحتفاظ بالسعة (`AllocDelta::ZERO`) |
| **أثر قياس `criterion`** | يخلط زمن مخصّص الـ Heap مع إنتاجية SIMD في كل دورة | يقيس إنتاجية SIMD الخالصة بعد حجز الشريط مرة واحدة خارج `bencher.iter` |
| **استرجاع `&'a [u8]`** | حقل `token.slice` مباشر | `span.slice(input)` و `span.to_token(input)` بزمن **`O(1)`** وصفر نسخ |

### خطأ قريب (`Near-Miss`): فخّ ثبات التباين في `&mut Vec<Token<'a>>`

قد يبدو من الطبيعي الاحتفاظ بشريط `Vec<Token<'_>>` خارج الحلقة وتفريغه بـ `out.clear()` في كل دورة لإعادة استخدام سعته عبر إطارات محلية، لكن ثبات التباين يمنع ذلك وقت الترجمة:

```rust
// ❌ [compile] `&mut Vec<Token<'a>>` ثابت التباين في `'a`:
// أول إطار محلي يُقيد عمر الشريط الخارجي فيرفضه المترجم
struct Token<'a> { slice: &'a [u8] }

fn scan_borrowed<'a>(input: &'a [u8], out: &mut Vec<Token<'a>>) {
    out.clear();
    out.push(Token { slice: input });
}

let mut tape: Vec<Token<'_>> = Vec::with_capacity(8);
for i in 0..3u8 {
    let frame = [b'a' + i; 4]; // إطار قصير العمر يُسقَط في نهاية كل دورة
    scan_borrowed(&frame, &mut tape); // E0597: `frame` does not live long enough
}
```

**لماذا يفشل؟** لأن `tape` يحيا خارج الحلقة بينما `frame` يموت في نهايتها؛ وحتى لو نادت الدالة `out.clear()` قبل عودتها، لا يستطيع نظام الأنواع إثبات خلوّ `Vec<Token<'a>>` من مراجع متدلية لاحقًا بسبب ثبات تباين `&mut Vec<T>`.

### الحل الجذري: `SpanEntry<K>` + دوال `*_into`

**المشكلة:** كيف نعيد استخدام نفس سعة `Vec` عبر إطارات مدخلات قصيرة العمر داخل حلقة بصفر تخصيصات ودون الاصطدام بثبات تباين `&mut Vec<Token<'a>>`؟

**التشبيه:** بدل حفظ **عناوين ذاكرة مرتبطة بعمر الإطار (`&'a [u8]`)**، يحفظ **`SpanEntry<K>`** مجرد **رقم البداية والطول (`pos`, `len`) كإحداثيات فهرس رقمي** بلا أي معامل عمر؛ فيسمح بإعادة استخدام `Vec` عبر `out.clear()` بلا `unsafe`، ويتوقف التشبيه إذا مرّرت لـ `span.slice(input)` شريحةً أخرى غير التي أُنتج منها الشريط. *(مُثبت بصفر تخصيصات في [`scanner_zero_alloc.rs`](../examples/level-08-performance/tests/scanner_zero_alloc.rs)).*

```rust
#![forbid(unsafe_code)]
struct SpanEntry<K> { kind: K, pos: usize, len: usize }
impl<K> SpanEntry<K> {
    fn slice<'a>(&self, s: &'a [u8]) -> &'a [u8] { &s[self.pos..self.pos + self.len] }
}
fn scan_into(s: &[u8], out: &mut Vec<SpanEntry<u8>>) {
    out.clear();
    if !s.is_empty() { out.push(SpanEntry { kind: 1, pos: 0, len: s.len() }); }
}
let mut tape = Vec::with_capacity(8);
for i in 0..3u8 {
    let f = [b'a' + i; 4];
    scan_into(&f, &mut tape);
    assert_eq!((tape[0].kind, tape[0].slice(&f), tape.capacity()), (1, &f[..], 8));
}
```

**شرح خطوةً بخطوة:**
1. يخلو `SpanEntry<K>` من أي عمر `'a`، وتستعيد الدالة `slice<'a>(&self, s)` الشريحة الأصلية عند الطلب بزمن `O(1)`.
2. تستدعي `scan_into` الدالة `out.clear()` لتصفير الطول مع إبقاء سعة المخزن المحجوزة (`capacity() == 8`).
3. نُعيد استخدام `tape` عبر ثلاثة إطارات محلية قصيرة العمر بصفر تخصيص كومة، وتتحقّق `assert_eq!` من تطابق الشريحة وبقاء السعة عند `8` في كل دورة.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا تتفوق كتل 64 بايت (`AVX2`) وقناع التهريب بلا تفرّع على المسح بايتًا تلو الآخر؟** على المدخلات الكبيرة، تُصنّف المرحلة الأولى 64 بايت دفعة واحدة عبر جدولَي Nibble و `movemask`، ثم تحلّ سلاسل الشرطات المائلة (`\`) الزوجية والفردية و `prefix_xor` بحسابات بتّية خالصة بلا أي تفرّع، ليقفز المعالج بـ `trailing_zeros()` مباشرةً إلى الرموز الهيكلية النشطة فقط.
- **متى يتقلّص المكسب أو ينعكس؟** على المدخلات القصيرة جدًا (`< 64` بايت) تبتلع تكلفة تهيئة المتجهات وتقنيع الذيل الفارق، كما أن الحمولات الكثيفة جدًا بالرموز الهيكلية (مثل مصفوفات أرقام صغيرة متلاصقة `[1,2,3,...]`) تُثقل المرحلة الثانية فتقترب سرعتها من الحلقة التقليدية.

## خطأ شائع

- **الخطأ 1 (قناع الذيل):** حشو الذيل بأصفار `[0u8; 64]` ثم نسيان تقنيع النتائج بـ `& valid` (فتُطابق الأصفار الوهمية أو تفسد ترحيل `prev_in_string`).
  - **التصحيح:** قنّع دائمًا نتائج الذيل بـ `valid = (1u64 << rem.len()) - 1` حتى لا تتسرب بتات خارج طول المدخل الفعلي.
- **الخطأ 2 (التهريب خارج النصوص والإنهاء الصامت لـ `EOF`):** إسقاط الرموز الهيكلية مثل `{` بعد `\` خارج نص (`a\{b}`) أو تجاهل بقاء `in_string == true` عند نهاية الملف يخلق تفاوتًا بين الماسح المرجعي وماسحات الأقنعة ويقبل مدخلات مبتورة بصمت.
  - **التصحيح:** قنّع علامات الاقتباس وحدها بـ `!escaped` (`unescaped_quotes`) دون حجب الرموز الهيكلية (`active_struct = struct_mask & !string_mask`)، وأنهِ المسح دائمًا عبر `Result<..., JsonScanError>` في [`scanner.rs`](../examples/level-08-performance/src/scanner.rs) لرفض أي نص غير مغلق.
- **الخطأ 3 (صيغة Mycroft في `byte_lane_mask_u64` دون حماية الاستلاف):** استخدام `x.wrapping_sub(LO) & !x & HI` يُضيء بتًا كاذبًا على `target ^ 1` المجاور.
  - **التصحيح:** استخدم الصيغة الخالية من الاستلاف `!(((x & MASK_7F) + MASK_7F) | x | MASK_7F)`، وأعد التحقق من البايت الفعلي في المرحلة 2 كخط دفاع ثانٍ.

## توقّع النتيجة

ما القيمتان اللتان سيطبعهما البرنامج بعد `trailing_zeros()` و `m &= m - 1`؟

```rust
let mut m: u8 = 0b0010_1000; // البتان 3 و 5 مضاءان
let first = m.trailing_zeros();
m &= m - 1;
println!("first={first}, next={}", m.trailing_zeros());
```
<details><summary>تحقق من توقعك</summary>

سيطبع **`first=3, next=5`**؛ `trailing_zeros()` يعطي أدنى بت مضاء (`3`)، ثم `m &= m - 1` يطفئه وحده فتصبح `0b0010_0000` وموضعه التالي `5`.
</details>

## تحدي

اكتب دالة `first_colon_before_cr(chunk: [u8; 8]) -> Option<usize>` تحدد موضع أول فاصل ترويسة HTTP (`:`) يظهر **قبل** أول `\r` داخل كتلة 8 بايت باستخدام `byte_lane_mask` الخالي من الاستلاف وعزل أدنى بت مضاء `(crs & crs.wrapping_neg()) - 1` و `trailing_zeros()`، واختبرها على `*b"Host:a\r\n"` و `*b"OK\r\nK:v "`.

<details><summary>الحل المقترح</summary>

```rust
#![forbid(unsafe_code)]
fn byte_lane_mask(w: u64, target: u8) -> u8 {
    const M7F: u64 = 0x7F7F_7F7F_7F7F_7F7F;
    let x = w ^ (0x0101_0101_0101_0101 * u64::from(target));
    let z = !(((x & M7F) + M7F) | x | M7F);
    (z.wrapping_mul(0x0002_0408_1020_4081) >> 56) as u8
}
fn first_colon_before_cr(chunk: [u8; 8]) -> Option<usize> {
    let w = u64::from_le_bytes(chunk);
    let (colons, crs) = (byte_lane_mask(w, b':'), byte_lane_mask(w, b'\r'));
    let valid = colons & if crs == 0 { 0xFF } else { (crs & crs.wrapping_neg()) - 1 };
    (valid != 0).then_some(valid.trailing_zeros() as usize)
}
assert_eq!(first_colon_before_cr(*b"Host:a\r\n"), Some(4));
assert_eq!(first_colon_before_cr(*b"OK\r\nK:v "), None);
```
</details>

## ملحق التحصين الإنتاجي: النوى الكاملة، التحقق المتجهي من UTF-8 (`Keiser-Lemire 3-LUT`)، وتحصين `simdxml`

بعد إتقان خط أنابيب المرحلتين والأقنعة البتّية، يجمع هذا الملحق نوى الإنتاج الكاملة والتحصين الأمني لمدخلات UTF-8 و XML غير الموثوقة ومعمارية المرحلة 2 الإنتاجية في `simdjson`.

### 0. ماسح أسطر `HTTP/1.1` الكامل بـ SWAR ونواة تصنيف 64 بايت بـ `AVX2`

تجمع `scan_http_lines` ترحيل `\r\n` عبر حدود 8 بايت مع تقنيع الذيل `valid` والقفز بـ `trailing_zeros()`:

```rust
#![forbid(unsafe_code)]
fn mask_u8(w: u64, b: u8) -> u8 {
    let x = w ^ (0x0101_0101_0101_0101u64 * u64::from(b));
    let z = !(((x & 0x7F7F_7F7F_7F7F_7F7F) + 0x7F7F_7F7F_7F7F_7F7F) | x | 0x7F7F_7F7F_7F7F_7F7F);
    (z.wrapping_mul(0x0002_0408_1020_4081) >> 56) as u8
}
fn scan_http_lines(input: &[u8]) -> Vec<&[u8]> {
    let (mut lines, mut start, mut prev_cr) = (Vec::new(), 0usize, 0u8);
    for (idx, chunk) in input.chunks(8).enumerate() {
        let mut buf = [0u8; 8];
        buf[..chunk.len()].copy_from_slice(chunk);
        let valid = if chunk.len() == 8 { 0xFF } else { (1u8 << chunk.len()) - 1 };
        let w = u64::from_le_bytes(buf);
        let (cr, lf) = (mask_u8(w, b'\r') & valid, mask_u8(w, b'\n') & valid);
        let mut crlf = lf & ((cr << 1) | prev_cr);
        prev_cr = cr >> 7;
        while crlf != 0 {
            let pos = idx * 8 + crlf.trailing_zeros() as usize;
            crlf &= crlf - 1;
            lines.push(&input[start..pos - 1]);
            start = pos + 1;
        }
    }
    lines
}
let res = scan_http_lines(b"Host: a\r\nAccept: */*\r\n");
assert_eq!(res, vec![&b"Host: a"[..], &b"Accept: */*"[..]]);
```

**شرح خطوةً بخطوة:** يُصفّر `valid` حشو الذيل ويلتقط `((cr << 1) | prev_cr)` تسلسل `\r\n` عبر حدود الكتل، ثم تقفز `trailing_zeros()` مع `crlf &= crlf - 1` مباشرةً لمواضع الأسطر.

### عزل `unsafe` في `simd_ops` وحماية الماسحات الأربعة بـ `#[forbid(unsafe_code)]`

**المشكلة:** إذا وسّع ماكرو التوجيه `dispatch_simd!` كتلة `unsafe { $func(token, ...) }` مباشرةً داخل `scanner.rs` أو `gigatoken.rs`، فسيرفض المترجم وضع `#[forbid(unsafe_code)]` على هذه الوحدات، فيتسلّل `unsafe` بصمت إلى منطق التحليل.

**التشبيه:** فكّر في `simd_ops.rs` كـ **غرفة تحكّم كهربائية مُغلقة** تحوي مفاتيح الجهد العالي (`load_u8x64`، `invoke_with_token_*`، `validate_utf8_to_str`)؛ تضغط الماسحات (`gigatoken`، `scanner`، `simdxml`، `utf8`) أزرارًا معزولة فقط بينما يمنع `#[forbid(unsafe_code)]` في [`lib.rs`](../examples/level-08-performance/src/lib.rs) أي سلك `unsafe` داخلها؛ ويتوقف التشبيه عند وجوب تطابق `#[target_feature]` مع نوع الرمز.

```rust
#[cfg(target_arch = "x86_64")]
mod demo {
    pub mod simd_ops {
        use std::arch::x86_64::{__m256i, _mm256_loadu_si256};
        pub struct Avx2Token(());
        pub fn summon() -> Option<Avx2Token> {
            std::arch::is_x86_feature_detected!("avx2").then_some(Avx2Token(()))
        }
        #[target_feature(enable = "avx2")]
        pub fn load32(src: &[u8; 32]) -> __m256i {
            // SAFETY: `src` مصفوفة صالحة بطول 32B و`loadu` لا يشترط محاذاة 32B.
            unsafe { _mm256_loadu_si256(src.as_ptr().cast()) }
        }
        #[inline(always)]
        pub fn invoke_1<A, R>(t: Avx2Token, f: unsafe fn(Avx2Token, A) -> R, a: A) -> R {
            // SAFETY: `t` يثبت دعم `avx2` وقت التشغيل ولا توجد شروط أخرى للنواة.
            unsafe { f(t, a) }
        }
    }
    #[forbid(unsafe_code)]
    pub mod scanner_mod {
        use super::simd_ops::{self, Avx2Token};
        #[target_feature(enable = "avx2")]
        fn eq_brace(_t: Avx2Token, block: &[u8; 64]) -> u64 {
            use std::arch::x86_64::{_mm256_cmpeq_epi8, _mm256_movemask_epi8, _mm256_set1_epi8};
            let (h, _) = block.as_chunks::<32>();
            let t = _mm256_set1_epi8(b'{' as i8);
            let m0 = _mm256_cmpeq_epi8(simd_ops::load32(&h[0]), t);
            let m1 = _mm256_cmpeq_epi8(simd_ops::load32(&h[1]), t);
            let lo = _mm256_movemask_epi8(m0) as u32 as u64;
            let hi = _mm256_movemask_epi8(m1) as u32 as u64;
            lo | (hi << 32)
        }
        pub fn scan_brace(block: &[u8; 64]) -> Option<u64> {
            simd_ops::summon().map(|t| simd_ops::invoke_1(t, eq_brace, block))
        }
    }
}
#[cfg(target_arch = "x86_64")]
if let Some(mask) = demo::scanner_mod::scan_brace(&[b'{'; 64]) {
    assert_eq!(mask, u64::MAX);
}
```

**شرح خطوةً بخطوة:**
1. تحصر `simd_ops` التحميل غير المحاذي `load32` ومغلف الاستدعاء `invoke_1` بـ `#[inline(always)]` دون توسيع أي `unsafe` في المستدعي.
2. تعمل وحدة `scanner_mod` بالكامل تحت `#[forbid(unsafe_code)]` وتستدعي `eq_brace` عبر `invoke_1`، وهو النمط نفسه الذي تفوّض إليه `call_with_token!` و`dispatch_simd!` و`dispatch_simd_clmul!` في [`simd_ops.rs`](../examples/level-08-performance/src/simd_ops.rs).

### 1. رمز الإثبات `ValidatedUtf8` والتحقق المتجهي بكتل 64 بايت (`Keiser & Lemire 3-LUT`)

قناع الاستمرار `(b as i8) < -64` في `gigatoken` يفترض أن المدخل **UTF-8 صالح مسبقًا**. أي بايت استمرار يتيم مثل `0x80` بعد رقم ASCII (`b"42\x80"`) سيلتصق داخل الرقم، كما تفتح **الترميزات مفرطة الطول (`Overlong`)** — تمثيل حرف قصير ببايتات أكثر من اللازم مثل `C0 80` للصفر — أو **بدائل UTF-16 (`Surrogates`)** في النطاق `U+D800..=U+DFFF` ثغرات تجاوز مرشّحات أو خرق ثوابت `&str`.

لتحويل صلاحية UTF-8 إلى عقد يفرضه المترجم، يقدّم [`utf8.rs`](../examples/level-08-performance/src/utf8.rs) رمز إثبات صفري الكلفة **`#[repr(transparent)] pub struct ValidatedUtf8<'a>(&'a str)`** حقله الداخلي خاص؛ لا يُبنى إلا عبر `validate_utf8_simd_checked` (التي تفوّض التحويل الموثَّق إلى `simd_ops::validate_utf8_to_str`) أو `ValidatedUtf8::from`، فترفض دوال `tokenize_*` الشرائح الخام وقت الترجمة وتبقى `utf8.rs` خاليةً من `unsafe`.

تعتمد خوارزمية **Keiser & Lemire** (في `simdjson` و `simdutf`) على أربع مراحل مترابطة تحقق أقل من تعليمة واحدة لكل بايت:

- **المسار السريع لكتل 64 بايت عبر الدمج البتّي `OR` (`AVX2` و `NEON`):** في معظم نصوص الويب و JSON تكون البايتات ASCII نقية (`< 0x80`، أي البت الأعلى `0x80` صفري). يقطّع كل من `validate_utf8_avx2` و `validate_utf8_neon` المدخل بـ `input.as_chunks::<64>()` ويحمّله عبر `simd_ops::load_u8x64` دون إضافة أي كتلة `unsafe` في `utf8.rs`.
- **فرع ASCII واحد لكل 64 بايت:** على **AVX2** يُدمَج المتجهان `(v0, v1)` عبر `_mm256_or_si256(v0, v1)` ثم يُفحَص `_mm256_movemask_epi8(...) == 0` مرةً واحدة؛ وعلى **NEON** تُدمَج المتجهات الأربعة `(v0, v1, v2, v3)` زوجيًا بـ `vorrq_u8` ثم يكفي اختزال أفقي واحد عبر `vmaxvq_u8(or_all) < 0x80`. وعند نجاح الفحص نُدمج `prev_incomplete` في `error` لكشف أي تسلسل مبتور من الكتلة السابقة ثم نحدّث `prev_input` إلى آخر متجه (`v1` أو `v3`).
- **مسار جداول البحث الثلاثة (`3-LUT` — *3-Lookup-Table*) عند وجود بايت غير ASCII:** إذا أضاء البت الأعلى في أي بايت من الكتلة، يمرّر المحقق المتجهات الفرعية بالترتيب (`v0` ثم `v1` في `AVX2`، و `v0..v3` في `NEON`) إلى دالة خطوة واحدة تطبّق ثلاثة جداول بحث 16-بايت (`BYTE_1_HIGH` و `BYTE_1_LOW` و `BYTE_2_HIGH`) وتقاطعها بـ `&` ثم تجري `XOR` مع `must23` للتحقق من بايتات الاستمرار للرموز ذات 3 و 4 بايت، فتبقى `prev_input` و `prev_incomplete` و `error` دقيقة عبر حدود 16 و 32 و 64 بايت.

يوضّح المقتطف التالي نواة الجداول الثلاثة (`3-LUT`) بصفر `unsafe` وكيف ترفض كل الفئات غير الصالحة دفعةً واحدة (والجداول المسماة بالكامل في [`utf8.rs`](../examples/level-08-performance/src/utf8.rs)):

```rust
#![forbid(unsafe_code)]
const B1H: [u8; 16] = [
    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
    0x80, 0x80, 0x80, 0x80, 0x21, 0x01, 0x15, 0x49,
];
const B1L: [u8; 16] = [
    0xE7, 0xA3, 0x83, 0x83, 0x8B, 0xCB, 0xCB, 0xCB,
    0xCB, 0xCB, 0xCB, 0xCB, 0xCB, 0xDB, 0xCB, 0xCB,
];
const B2H: [u8; 16] = [
    0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    0xE6, 0xAE, 0xBA, 0xBA, 0x01, 0x01, 0x01, 0x01,
];
fn validate_utf8_3lut(input: &[u8]) -> bool {
    let (mut p1, mut p2, mut p3, mut err) = (0u8, 0u8, 0u8, 0u8);
    for &curr in input {
        let must23 = u8::from(p2 >= 0xE0 || p3 >= 0xF0) << 7;
        let lut = B1H[(p1 >> 4) as usize] & B1L[(p1 & 0x0F) as usize] & B2H[(curr >> 4) as usize];
        err |= lut ^ must23;
        (p3, p2, p1) = (p2, p1, curr);
    }
    err == 0 && p1 < 0xC0 && p2 < 0xE0 && p3 < 0xF0
}
assert!(validate_utf8_3lut("مرحبا 🚀 Rust".as_bytes()));
assert!(!validate_utf8_3lut(&[0xC0, 0x80]) && !validate_utf8_3lut(&[0xED, 0xA0, 0x80]));
assert!(!validate_utf8_3lut(&[0xF4, 0x90, 0x80, 0x80]) && !validate_utf8_3lut(&[0xF0, 0x9F, 0x9A]));
println!("keiser_lemire_3lut_utf8_ok");
// keiser_lemire_3lut_utf8_ok
```

**شرح خطوةً بخطوة:** تصنّف الجداول الثلاثة فئات الخطأ الثمانية (`O2`/`O3`/`O4B` و`SUR` و`BIG` و`TS`/`TL`/`TC`)، ويقاطع التعبير `B1H & B1L & B2H` ثم يقارنه عبر `XOR` مع `must23` للتحقق من بايتات الاستمرار للرموز ذات 3 و4 بايت، بينما يكشف الشرط الأخير أي رمز مبتور عند نهاية الدفق.

- **تسليم الذيل المشترك (`Utf8State::finish_from_tail`):** بدل تكرار شيفرة نهاية الكتلة بين `AVX2` و `NEON`، يستدعي المساران دالة واحدة `Utf8State::finish_from_tail(chunks.last().map(|c| c.as_slice()), remainder)` تنسخ آخر 3 بايتات من آخر كتلة 64 بايت إلى `prev3`/`prev2`/`prev1` (لإكمال أي رمز مقسوم عبر الحد 64) ثم تفحص الباقي عبر `check_block_portable`.
- **المسار المحمول السريع بـ SWAR (8 بايت لكل كلمة `u64`):** بدل فحص ASCII بايتًا فبايت، تقسّم `Utf8State::check_block_portable` الكتلة عبر `block.as_chunks::<8>()` وتختبر 8 بايتات دفعةً واحدة بالقناع `0x8080_8080_8080_8080` قبل فحص الذيل الأقصر من 8 بايت:

```rust
fn is_ascii_swar(block: &[u8]) -> bool {
    let (words, tail) = block.as_chunks::<8>();
    words.iter().all(|w| (u64::from_ne_bytes(*w) & 0x8080_8080_8080_8080) == 0)
        && tail.iter().all(|&b| b < 0x80)
}

assert!(is_ascii_swar(b"GET /health HTTP/1.1\r\n"));
assert!(!is_ascii_swar("ASCII ثم عربي".as_bytes()));
println!("swar_ascii_ok");
// swar_ascii_ok
```

**شرح خطوةً بخطوة:** تقسّم `as_chunks::<8>()` الشريحة إلى كلمات 8 بايت وذيل قصير، ويختبر القناع `0x8080_8080_8080_8080` البت الأعلى لثمانية بايتات دفعةً واحدة للتأكد أنها ASCII خالص قبل فحص الذيل بـ `b < 0x80`.

تشترك الماسحات الأربعة (`scanner.rs`، `gigatoken.rs`، `utf8.rs`، `simdxml.rs`) في [`simd_ops.rs`](../examples/level-08-performance/src/simd_ops.rs) لمغلفات الإرسال الآمن (`invoke_with_token_*`) ورموز القدرات وبدائية `load_u8x64` المطبّعة، فتُجمَّع جميعها تحت **`#[forbid(unsafe_code)]`** في [`lib.rs`](../examples/level-08-performance/src/lib.rs).

### 2. تحصين `simdxml` ضد `XXE` / `Billion-Laughs` والإنهاء المغلق على الفشل (`Fail-Closed EOF`)

- **رفض `<!DOCTYPE` و `<!ENTITY`:** يرفض [`simdxml.rs`](../examples/level-08-performance/src/simdxml.rs) تصاريح **تعريف نوع المستند (DTD)** والكيانات (بغض النظر عن حالة أحرف ASCII) فورًا بخطأ `XmlScanError::ForbiddenDoctypeOrEntity` قبل أن تفسد `>` الداخلية تأطير الشريط، ما يسدّ ثغرات **الكيانات الخارجية (XXE — XML External Entity)** و **Billion-Laughs** بالبنية نفسها (راجع [6.4](../level-06-web-and-application-security/04-injection-xss-file-upload-and-parsing.md)).
- **الإنهاء المغلق على الفشل (`Fail-Closed EOF`):** تتحقق خطوة الإنهاء من إغلاق كل البنى وتعيد `JsonScanError::UnclosedString` في `scanner.rs` أو `XmlScanError::UnclosedTag`/`UnclosedCData`/`UnclosedComment` في `simdxml.rs` مع تفريغ الشريط وبصفر تخصيص كومة.

### 3. معمارية المرحلة 2 في `simdjson`: الشريط المفهرَس للقفز، `Eisel-Lemire`، و `On-Demand`

- **الشريط المفهرَس للقفز (`8-Byte Tagged u64 Jump-Indexed Tape`):** كل عنصر كلمة `u64` واحدة (البايت الأعلى = الوسم، والـ 56 بتًا السفلى = الحمولة أو الفهرس)؛ عند فتح `{` أو `[` يُخزَّن فهرس القوس المُغلق المقابل للقفز فوق شجرة فرعية كاملة بـ `O(1)`.
- **تحليل الأعداد العشرية (`Eisel-Lemire`):** تحلّ خوارزمية **`Eisel-Lemire`** (في `simdjson` و `str::parse::<f64>()` في Rust) أكثر من **99%** من الحالات بضرب صحيح واحد 128-بت خلال ~20–30 دورة ولا تلجأ لـ `BigInt` إلا في حالات المنتصف النادرة.
- **التحليل عند الطلب (`On-Demand Stage 2`):** يُبقي فقط فهرس البتات الهيكلية من المرحلة 1 (`u32` offsets) ويحلّل الأرقام والنصوص كسولًا عند الحقل المطلوب وحده، فيقلّص استهلاك الذاكرة ويضاعف السرعة.

---

- صنّف كتل **64 بايت** بجدولَي Nibble (`_mm256_shuffle_epi8` + `_mm256_movemask_epi8`) لتحويل الفروع البايتية إلى أقنعة `u64` ثم اقفز إلى البتات المضاءة فقط بـ `trailing_zeros()` و `mask &= mask - 1`.
- احسب سلاسل التهريب الزوجية والفردية عبر حدود الكتل بلا تفرّع بـ **`compute_escaped_mask_u64`** (`0x5555...` / `0xAAAA...` + `overflowing_add`)، واحسب قناع النصوص بـ **`PCLMULQDQ`** أو **`PMULL`** أو **`prefix_xor_u64`**.
- أعد استخدام الأشرطة بصفر تخصيصات عبر **`SpanEntry<K>`** (`SpanTape<K>`) لكسر ثبات تباين `&mut Vec<Token<'a>>`، وحصّن المدخلات غير الموثوقة عبر **`ValidatedUtf8`** (`Keiser-Lemire 3-LUT`) والإنهاء المغلق على الفشل (`Fail-Closed EOF`).

**المصادر:** [Langdale & Lemire (2019) — *Parsing Gigabytes of JSON per Second*](https://arxiv.org/abs/1902.08318)، [simdjson](https://github.com/simdjson/simdjson)، [Intel Intrinsics Guide](https://www.intel.com/content/www/us/en/docs/intrinsics-guide/index.html)، [Bit Twiddling Hacks (SWAR)](https://graphics.stanford.edu/~seander/bithacks.html) | **السابق:** [8.4 المعالجة المتجهية (SIMD)](04-simd-vectorization-and-intrinsics.md) | **التالي:** [9.1 البروتوكولات الثنائية والتحليل الصفري النسخ](../level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md) | **الدليل:** [دليل المستوى](./README.md)
