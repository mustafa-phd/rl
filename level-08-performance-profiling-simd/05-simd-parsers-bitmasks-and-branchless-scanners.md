# 8.5 محلّلات `SIMD` والأقنعة البتّية والماسحات بلا تفرّع (`simdjson` / `gigatoken` / `simdxml`)

المحلّلات فائقة السرعة (`simdjson`، `gigatoken`، `simdxml`) تصل إلى **غيغابايت/ثانية** لأنها تستبدل التفرّع بايتًا تلو الآخر بخطّ أنابيب من مرحلتين.

تُصنّف **المرحلة 1** كتل **64 بايت** (عبر **AVX2** وجداول Nibble) أو **8 بايت** (`SWAR`) إلى **أقنعة بتّية (`u64` Bitmasks)** مع حساب التهريب `\` وأقنعة النصوص بلا أي تفرّع، ثم تقفز **المرحلة 2** إلى البتات المضاءة فقط (`trailing_zeros` / `blsr`) لبناء **شريط مسطّح صفري النسخ (`Flat Tape`)** بدل شجرة AST/DOM مبعثرة على الـ Heap.

**خريطة الدرس:** نبدأ ببناء خطّ أنابيب المرحلتين من سالب المطلق (مطابقة 8 بايت بـ `SWAR` الخالي من الاستلاف `MASK_7F`، ثم القفز بالبتات المضاءة عبر `trailing_zeros`/`blsr` وترحيل الحدود، ثم شرائح `Vec<&[u8]>` الصفرية النسخ)، ثم نطبّقها في ماسح ترويسات `HTTP/1.1`، ثم ننتقل إلى نواة 64 بايت بـ **AVX2** وجدولَي Nibble، وحمل سلاسل `\`، و **`PCLMULQDQ`**، و **`gigatoken`** / **`simdxml`**.

## البناء المتدرّج من سالب المطلق: خطّ أنابيب المرحلتين (`SWAR` والأقنعة البتّية)

قبل قراءة ماسح ترويسات HTTP الكامل، نبني الفكرتين الأساسيتين (مطابقة 8 بايت دفعة واحدة، ثم القفز على البتات المضاءة) في أصغر مثال لكل منهما.

### الخطوة 1: مطابقة 8 بايت دفعة واحدة بـ `SWAR` الخالي من الاستلاف (`MASK_7F`)

لإيجاد كل مواضع حرف معيّن (مثل `,`) داخل كلمة `u64` (8 بايت) دون حلقة: نكرّر البايت المستهدف في 8 مسارات (`LO * u64::from(target)`) ونُجري `XOR` فيصبح كل بايت مطابق `0x00`. ثم تُضيء الصيغة الخالية من الاستلاف **`!(((x & MASK_7F) + MASK_7F) | x | MASK_7F)`** البت الأعلى (`0x80`) للبايت الصفري فقط دون أي حمل بين المسارات، ويجمع الضرب `z.wrapping_mul(0x0002_0408_1020_4081) >> 56` تلك البتات الثمانية في قناع `u8` واحد:

```rust
fn eq_mask_8(word: [u8; 8], target: u8) -> u8 {
    const LO: u64 = 0x0101_0101_0101_0101;
    const MASK_7F: u64 = 0x7F7F_7F7F_7F7F_7F7F;
    let x = u64::from_le_bytes(word) ^ (LO * u64::from(target));
    let z = !(((x & MASK_7F) + MASK_7F) | x | MASK_7F);
    (z.wrapping_mul(0x0002_0408_1020_4081) >> 56) as u8
}

fn main() {
    assert_eq!(eq_mask_8(*b"[1,-2]  ", b','), 0b0000_0100); // البت 2 فقط
}
```

سنبرهن بعد المثال العملي لماذا تتفوّق هذه الصيغة على صيغة Mycroft التقليدية التي تُنتج إيجابية كاذبة على `-` بعد `,`.

### الخطوة 2: القفز إلى البتات المضاءة فقط (`trailing_zeros` و `blsr`) وترحيل الحدود

في المرحلة الثانية لا نفحص كل بايت على حدة؛ بل نقفز مباشرةً إلى أدنى بت مضاء عبر **`mask.trailing_zeros()`** (تعليمة `tzcnt`/`ctz` بدورة واحدة)، ثم نمسحه بلا تفرّع عبر **`mask &= mask - 1`** (تعليمة `blsr`):

```rust
let mut mask: u8 = 0b0010_0100; // البتان 2 و 5
let mut positions = Vec::new();
while mask != 0 {
    positions.push(mask.trailing_zeros());
    mask &= mask - 1;
}
assert_eq!(positions, vec![2, 5]);
```

### الخطوة 3: ترحيل الحدود عبر 8 بايت والشرائح الصفرية النسخ (`Vec<&[u8]>` و `Token<'a>`)

- **ترحيل `\r\n` عبر حدود الكتل بلا تفرّع:** الإزاحة **`(cr << 1) | prev_cr`** تضع موضع كل `\r` فوق البايت التالي لتقاطعه مع `lf`، ويحفظ **`prev_cr = cr >> 7`** حالة البايت الأخير (البت 7) للكتلة التالية إن انقسمت `\r\n` على حدّ 8 بايت.
- **العقد الصفري النسخ (`Vec<&[u8]>` و `Token<'a>` / `Tape<'a>`):** في `fn scan_http_lines(input: &[u8]) -> Vec<&[u8]>` يربط المترجم عمر الشرائح بعمر `input` عبر Lifetime Elision (وفي [`scanner.rs`](../examples/level-08-performance/src/scanner.rs) نُصرّح به عبر `Token<'a>` و`Tape<'a> = Vec<Token<'a>>`)، ونحوّل المصفوفة الحرفية إلى شريحة عبر `&b"Host: example.com"[..]`.

الآن نجمع الخطوات الثلاث في ماسح أسطر `HTTP/1.1` كامل بلا تفرّع.

## مثال عملي: خط الأساس بـ SWAR (`u64`) لمسح أسطر ترويسات `HTTP/1.1` بلا تفرّع

```rust
// ✅ المرحلة 1 (SWAR u64 بلا استلاف): قناع 8-بت يضيء البت i إذا ساوى البايت i القيمة target
fn byte_lane_mask_u64(w: u64, target: u8) -> u8 {
    const LO: u64 = 0x0101_0101_0101_0101;
    const MASK_7F: u64 = 0x7F7F_7F7F_7F7F_7F7F;
    let x = w ^ (LO * u64::from(target));
    let z = !(((x & MASK_7F) + MASK_7F) | x | MASK_7F);
    (z.wrapping_mul(0x0002_0408_1020_4081) >> 56) as u8 // SWAR movemask
}

// مسح أسطر ترويسات HTTP/1.1 عبر كشف فواصل CRLF (`\r\n`) بترحيل بتّي عبر حدود 8 بايت
fn scan_http_lines(input: &[u8]) -> Vec<&[u8]> {
    let (mut lines, mut line_start, mut prev_cr) = (Vec::new(), 0usize, 0u8);
    for (idx, chunk) in input.chunks(8).enumerate() {
        let mut buf = [0u8; 8];
        buf[..chunk.len()].copy_from_slice(chunk); // ذيل آمن < 8 بايت دون نسخ المدخل
        let valid = if chunk.len() == 8 { 0xFF } else { (1u8 << chunk.len()) - 1 };
        let w = u64::from_le_bytes(buf);
        let cr = byte_lane_mask_u64(w, b'\r') & valid;
        let lf = byte_lane_mask_u64(w, b'\n') & valid;
        let mut crlf = lf & ((cr << 1) | prev_cr); // البت i مضاء عند `\n` المسبوقة بـ `\r`
        prev_cr = cr >> 7; // ترحيل بتّ `\r` في البايت 7 للكتلة التالية بلا تفرّع
        while crlf != 0 { // المرحلة 2: القفز إلى نهايات الأسطر فقط بـ trailing_zeros و blsr
            let lf_pos = idx * 8 + crlf.trailing_zeros() as usize;
            crlf &= crlf - 1;
            lines.push(&input[line_start..lf_pos - 1]); // شريحة &[u8] صفرية النسخ دون \r\n
            line_start = lf_pos + 1;
        }
    }
    lines
}

fn main() {
    let hdrs = b"Host: example.com\r\nAccept: */*\r\n";
    let lines = scan_http_lines(hdrs);
    assert_eq!(lines, vec![&b"Host: example.com"[..], &b"Accept: */*"[..]]);
    println!("http_lines={}", lines.len()); // http_lines=2
}
```

#### التطبيق العملي ومختبر البداية

- **تطبيق عملي وقياس `criterion`:** قارن بين المسح الساذج و `scan_swar` و **`scan_simd`** (64 بايت `AVX2`) في [`scanner.rs`](../examples/level-08-performance/src/scanner.rs) و [`scanner_benchmarks.rs`](../examples/level-08-performance/benches/scanner_benchmarks.rs) عبر `cargo bench --manifest-path examples/Cargo.toml -p level-08-performance --bench scanner_benchmarks`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `delim_pair_mask_u64` و `prefix_or_u8` و `count_structural_commas` و `comment_span_mask_u64` و `validate_http_token_2lut` في [`swar_parsers.rs`](../exercises/ex-08-perf-swar/src/swar_parsers.rs)، وشريط `scan_flat_tape` في [`zero_copy.rs`](../exercises/ex-08-perf-swar/src/zero_copy.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-08-perf-swar`.

### خطأ قريب (Near-Miss)

```rust
// ❌ [runtime] تحويل نتيجة movemask الموقّعة (`i32`) مباشرة إلى `u64` يمدّد بتّ الإشارة (البت 31) فيفسد البتات 32..63
fn combine_masks_buggy(lo32: i32, hi32: i32) -> u64 {
    (lo32 as u64) | ((hi32 as u64) << 32)
}

fn main() {
    let lo32 = i32::MIN; // البت 31 فقط مضاء (0x8000_0000) -> قيمة سالبة في i32
    let hi32 = 0i32;
    assert_eq!(combine_masks_buggy(lo32, hi32), 1u64 << 31); // يفشل لأن النتيجة 0xFFFF_FFFF_8000_0000!
}
```

**لماذا يفشل؟** تُعيد تعليمة `_mm256_movemask_epi8` قيمة من النوع `i32`؛ فإذا طابق البايت `31` يصبح `lo32` سالبًا، ويُمدّد التحويل المباشر `lo32 as u64` بتّ الإشارة إلى البتات العليا `32..63` بالآحاد. مرّر القيمة عبر `as u32 as u64` أولًا لضمان التوسيع الصفري (`Zero-Extension`).

### لماذا صيغة `MASK_7F` بدل صيغة Mycroft؟ (فخّ الاستلاف عبر البايتات)

صيغة Mycroft الشهيرة (`x.wrapping_sub(LO) & !x & HI`) تصلح فقط لفحص «هل يوجد أي بايت صفري في الكلمة؟»، لكنها **تفشل كقناع لكل مسار بايتي مستقل**؛ لأن طرح `0x01` من بايت مطابق (`x[i] == 0x00`) يستلف **`1`** من المسار الأعلى `i + 1`.

فإذا كان البايت التالي يساوي `target ^ 0x01` (أي `x[i + 1] == 0x01`)، فإن المسار `i + 1` يحسب `0x01 - 0x01 - borrow(1) = 0xFF` (البت الأعلى `= 1`) بينما `!x[i + 1] = 0xFE` (البت الأعلى `= 1` أيضًا)، فيضيء **بت مطابقة كاذب (`False Positive`)**!

| حالة الاختبار | البايتان المتجاوران (`target` ثم `target ^ 1`) | أثر الاستلاف في Mycroft | نتيجة الصيغة الخالية من الاستلاف (`MASK_7F`) |
| --- | --- | --- | --- |
| `[1,-2]` | `,` (`0x2C`) متبوعة بـ `-` (`0x2D == ',' ^ 1`) | يُصدر فاصلة `Comma` وهمية عند `-` | يطابق `,` فقط (`0` إيجابيات كاذبة) |
| `{"a":"#{"}` | `"` (`0x22`) متبوعة بـ `#` (`0x23 == '"' ^ 1`) | يرى `#` كعلامة اقتباس ثانية فيغلق النص مبكرًا ويُسرّب `{` من داخله | يطابق `"` فقط ويبقي `{` داخل النص |

**كيف تمنع الصيغة `!(((x & MASK_7F) + MASK_7F) | x | MASK_7F)` أي حمل أو استلاف بين البايتات؟**
1. **تصفير البت الأعلى (`x & 0x7F7F_...`):** يصبح كل مسار في المدى `0x00..=0x7F` (البت 7 = `0` دائمًا).
2. **جمع `0x7F` لكل مسار:** أقصى مجموع ممكن في أي مسار هو `0x7F + 0x7F = 0xFE < 0x100`؛ لذا **يستحيل خروج أي حمل (`Carry`)** إلى البايت المجاور. وإذا كانت البتات السبع السفلى كلها أصفارًا، يبقى البت 7 مساويًا `0` (`0x00 + 0x7F = 0x7F`)، وإلا يصبح `1` (`0x80..=0xFE`).
3. **الدمج والعكس (`| x | MASK_7F` ثم `!`):** يبقى البت 7 مساويًا `0` قبل العكس **إذا وفقط إذا** كان `x[i] == 0x00` (البتات السفلى والبت 7 أصفارًا معًا)، فيقلب `!` البت 7 إلى `1` (`0x80`) للبايتات المطابقة وحدها.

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

fn main() {
    let w = u64::from_le_bytes(*b"[1,-2]  ");
    // المتوقع البت 2 فقط (`,`) = 0b0000_0100، لكن Mycroft تضيء البت 3 (`-`) أيضًا = 0b0000_1100!
    assert_eq!(mycroft_eq_mask(w, b','), 0b0000_0100);
}
```

---

## 1. التصنيف المتجهي لـ 64 بايت بجدولَي Nibble (`_mm256_shuffle_epi8`)

مقارنة 6 رموز هيكلية (`{ } [ ] : ,`) بـ 6 تعليمات `_mm256_cmpeq_epi8` و 5 عمليات `OR` تهدر منافذ التنفيذ. بدلًا من ذلك، تستخدم `simdjson` و `examples/level-08-performance/src/scanner.rs` نمط **جدولَي النصف-بايت (`Two-Nibble LUT`)** عبر تعليمة `vpshufb` (**`_mm256_shuffle_epi8`**) لتصنيف الرموز الستة معًا في خطوتَي بحث و `AND` واحد لكل متجه 32 بايت (متجهان = **64 بايت** -> قناع **`u64`** واحد).

وفي Rust 2024 (`target_feature` 1.1)، تُكتب نوى `#[cfg(target_arch = "x86_64")]` + `#[target_feature(enable = "avx2")]` كدوال **`fn` آمنة** تستقبل **`&[u8; 64]`** وتستدعي بدائيات التحميل المعزولة في [`simd_ops.rs`](../examples/level-08-performance/src/simd_ops.rs) مع رمز قدرة صفري الحجم (`Avx2Token` / `Avx2PclmulToken` / `NeonToken`).

### تفكيك البايت إلى `lo` و `hi` وبراهين انعدام الإيجابيات الكاذبة

كل بايت ASCII يساوي `(hi << 4) | lo` حيث `lo = byte & 0x0F` و `hi = (byte >> 4) & 0x0F`. نُخصّص لكل مجموعة رموز **مستوى بتّي مستقل** (`bit plane`) داخل جدولَي `lo_tbl` و `hi_tbl`:

| الرموز الهيكلية | الشفرة السداسية العشرية | النصف السفلي (`lo`) | النصف العلوي (`hi`) | قناع البت في `lo_tbl` و `hi_tbl` |
| --- | --- | --- | --- | --- |
| `[`، `]`، `{`، `}` | `0x5B`, `0x5D`, `0x7B`, `0x7D` | `0xB`, `0xD` | `0x5`, `0x7` | **`0x01`** (bit 0) |
| `:` | `0x3A` | `0xA` | `0x3` | **`0x02`** (bit 1) |
| `,` | `0x2C` | `0xC` | `0x2` | **`0x04`** (bit 2) |

- **لماذا ينعدم أي تصنيف كاذب (`0 False Positives`) عبر جميع القيم `0x00..=0xFF`؟** لأن البتات `0x01` و `0x02` و `0x04` منفصلة كليًا، والجداء الديكارتي `{0x5, 0x7} × {0xB, 0xD}` يولّد القيم الأربع `{0x5B, 0x5D, 0x7B, 0x7D}` فقط (`[`, `]`, `{`, `}`) دون أي حرف ASCII آخر؛ وبالتالي `(lo_tbl[lo] & hi_tbl[hi]) != 0` يتحقق **فقط** للرموز الستة المطلوبة.
- **لماذا يتكرر كل جدول 16 بايت مرتين داخل `__m256i`؟** لأن `_mm256_shuffle_epi8` في AVX2 تعمل بشكل مستقل على كل مسار 128-بت (16 بايت سفلي + 16 بايت علوي).
- **لماذا نكتب `_mm256_and_si256(_mm256_srli_epi16(v, 4), mask_0f)`؟** لأن AVX2 لا يملك إزاحة يمنية على مستوى البايت (`srli_epi8`)، فتُزيح `_mm256_srli_epi16` كل كلمتَي بايت معًا ثم يمسح `mask_0f` (`0x0F`) البتات العليا المتسربة.
- **تحويل النتيجة إلى قناع 64-بت:** مقارنة `(lo & hi) == 0` بـ `_mm256_cmpeq_epi8` ثم `_mm256_movemask_epi8` تعطينا `non_s0` (32 بتًا للـ 32 بايت الأولى) و `non_s1` (32 بتًا للـ 32 بايت التالية)، وعكسهما يعطي: `struct_mask = !(non_s0 | (non_s1 << 32))`.

```rust
// ✅ تصنيف 64 بايت بجدولَي Nibble عبر دوال `#[target_feature]` آمنة + تحميل `&[u8; 32]`/`&[u8; 16]` (صفر `unsafe` في جسم النواة)
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
fn load_u8x32(src: &[u8; 32]) -> std::arch::x86_64::__m256i {
    // SAFETY: `src` مرجع مصفوفة صالحة بطول 32 بايت، و `_mm256_loadu_si256` لا يشترط محاذاة 32B.
    unsafe { std::arch::x86_64::_mm256_loadu_si256(src.as_ptr().cast()) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn classify_struct_64_avx2(block: &[u8; 64]) -> u64 {
    use std::arch::x86_64::*;
    let lo_tbl = _mm256_setr_epi8(
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x01, 0x04, 0x01, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x01, 0x04, 0x01, 0, 0,
    );
    let hi_tbl = _mm256_setr_epi8(
        0, 0, 0x04, 0x02, 0, 0x01, 0, 0x01, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0x04, 0x02, 0, 0x01, 0, 0x01, 0, 0, 0, 0, 0, 0, 0, 0,
    );
    let (mask_0f, zero) = (_mm256_set1_epi8(0x0F), _mm256_setzero_si256());
    let (halves, _) = block.as_chunks::<32>();
    let (v0, v1) = (load_u8x32(&halves[0]), load_u8x32(&halves[1]));
    let lo0 = _mm256_shuffle_epi8(lo_tbl, _mm256_and_si256(v0, mask_0f));
    let hi0 = _mm256_shuffle_epi8(hi_tbl, _mm256_and_si256(_mm256_srli_epi16(v0, 4), mask_0f));
    let non_s0 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_and_si256(lo0, hi0), zero)) as u32 as u64;
    let lo1 = _mm256_shuffle_epi8(lo_tbl, _mm256_and_si256(v1, mask_0f));
    let hi1 = _mm256_shuffle_epi8(hi_tbl, _mm256_and_si256(_mm256_srli_epi16(v1, 4), mask_0f));
    let non_s1 = _mm256_movemask_epi8(_mm256_cmpeq_epi8(_mm256_and_si256(lo1, hi1), zero)) as u32 as u64;
    !(non_s0 | (non_s1 << 32))
}

fn classify_struct_64_portable(block: &[u8; 64]) -> u64 {
    let mut mask = 0u64;
    for (i, &b) in block.iter().enumerate() {
        if matches!(b, b'{' | b'}' | b'[' | b']' | b':' | b',') { mask |= 1u64 << i; }
    }
    mask
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
fn load_u8x16(src: &[u8; 16]) -> std::arch::aarch64::uint8x16_t {
    // SAFETY: `src` مرجع مصفوفة صالحة بطول 16 بايت.
    unsafe { std::arch::aarch64::vld1q_u8(src.as_ptr()) }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
fn classify_struct_64_neon(block: &[u8; 64]) -> u64 {
    use std::arch::aarch64::*;
    const LO_LANE: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x01, 0x04, 0x01, 0, 0];
    const HI_LANE: [u8; 16] = [0, 0, 0x04, 0x02, 0, 0x01, 0, 0x01, 0, 0, 0, 0, 0, 0, 0, 0];
    const BIT_WEIGHTS: [u8; 16] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80];
    let (q, _) = block.as_chunks::<16>();
    let (lo_tbl, hi_tbl, bit_mask) = (load_u8x16(&LO_LANE), load_u8x16(&HI_LANE), load_u8x16(&BIT_WEIGHTS));
    let (v0, v1, v2, v3) = (load_u8x16(&q[0]), load_u8x16(&q[1]), load_u8x16(&q[2]), load_u8x16(&q[3]));
    let mask_0f = vdupq_n_u8(0x0F);
    let classify = |v: uint8x16_t| -> uint8x16_t {
        let m = vtstq_u8(vqtbl1q_u8(lo_tbl, vandq_u8(v, mask_0f)), vqtbl1q_u8(hi_tbl, vshrq_n_u8::<4>(v)));
        vandq_u8(m, bit_mask)
    };
    let (s0, s1) = (vpaddq_u8(classify(v0), classify(v1)), vpaddq_u8(classify(v2), classify(v3)));
    let sum = vpaddq_u8(vpaddq_u8(s0, s1), vpaddq_u8(s0, s1));
    vgetq_lane_u64(vreinterpretq_u64_u8(sum), 0)
}

fn classify_struct_64(block: &[u8; 64]) -> u64 {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: تحقّقنا وقت التشغيل من دعم AVX2 قبل استدعاء النواة الآمنة.
        return unsafe { classify_struct_64_avx2(block) };
    }
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("neon") {
        // SAFETY: تحقّقنا من دعم NEON قبل استدعاء النواة الآمنة.
        return unsafe { classify_struct_64_neon(block) };
    }
    classify_struct_64_portable(block)
}

fn main() {
    let mut block = [b'x'; 64];
    for (idx, ch) in [(0, b'{'), (15, b':'), (31, b','), (32, b'['), (62, b']'), (63, b'}')] { block[idx] = ch; }
    let mask = classify_struct_64(&block);
    assert_eq!(mask, classify_struct_64_portable(&block));
    assert_eq!(mask.count_ones(), 6);
    println!("struct_mask={mask:#018x}"); // struct_mask=0xc000000180008001
}
```

> **لماذا `as u32 as u64` بعد `_mm256_movemask_epi8`؟** تُرجع `_mm256_movemask_epi8` قيمة من النوع `i32`؛ فإذا طابق البايت `31` يكون البت `31` يساوي `1` (عدد سالب)، وعند التحويل المباشر `i32 as u64` يمدّد المعالج بتّ الإشارة ليملأ البتات العليا `32..63` بالآحاد (`0xFFFF_FFFF_...`) فيفسد القناع. المرور بـ `as u32` أولًا يضمن توسيعًا صفريًا (`Zero-Extension`) نظيفًا إلى `u64`.

---

## 2. قناع التهريب بلا تفرّع عبر حدود 64 بايت (`compute_escaped_mask_u64`)

علامة الاقتباس `"` تكون مُهرَّبة **فقط** إذا سبقتها سلسلة متصلة **فردية الطول** من الشرطات المائلة `\` (`\"` مُهرَّبة، `\\"` ليست مُهرَّبة لأن الأولى تهرب الثانية، `\\\"` مُهرَّبة). ولأن السلسلة قد تعبر الحد الفاصل بين كتلة 64 بايت والتي تليها، تحلّ `simdjson` المسألة بالكامل عبر **انتشار الحمل في الجمع الصحيح (`overflowing_add`)** دون أي حلقة أو فرع:

1. **تحييد البت 0 المرحَّل:** `let bs = bs_mask & !prev;` — إذا انتهت الكتلة السابقة بسلسلة `\` فردية (`prev == 1`) وكان البت 0 في الكتلة الحالية هو نفسه `\`، فإنه مُهرَّب بالفعل ولا يبدأ سلسلة جديدة.
2. **عزل بدايات السلاسل:** `let starts = bs & !(bs << 1);` — يُبقي البت الأول فقط من كل سلسلة متصلة من `\` (كل `1` يسبقه `0`).
3. **فصل البدايات حسب الزوجية:**
   - `EVEN_BITS = 0x5555_5555_5555_5555` (المواضع الزوجية: `0, 2, 4, ..., 62`).
   - `ODD_BITS = 0xAAAA_AAAA_AAAA_AAAA` (المواضع الفردية: `1, 3, 5, ..., 63`).
4. **إشعال سلسلة الحمل بالجمع:** عند جمع `1` عند بداية سلسلة من الآحاد المتصلة في `bs`، تنقلب كل آحاد السلسلة إلى أصفار ويقفز الحمل ليضيء البت التالي مباشرةً بعد نهاية السلسلة (`k + 1`)!
   - لسلسلة تبدأ عند موضع **زوجي** (`even_starts`): يكون طولها فرديًا **إذا وفقط إذا** انتهت عند موضع زوجي، فيقع البايت المُهرَّب (`k + 1`) عند موضع **فردي** -> `((even_carries ^ bs) & ODD_BITS)`.
   - لسلسلة تبدأ عند موضع **فردي** (`odd_starts`): يكون طولها فرديًا **إذا وفقط إذا** انتهت عند موضع فردي، فيقع البايت المُهرَّب (`k + 1`) عند موضع **زوجي** -> `((odd_carries ^ bs) & EVEN_BITS)`.
5. **لماذا يُرحَّل `odd_overflow` فقط إلى الكتلة التالية؟** لأن أعلى بت في `u64` هو **البت 63 (موضع فردي)**؛ فأي سلسلة `\` تمتد حتى البت 63 يكون طولها فرديًا (فتُهرِّب البت 0 من الكتلة التالية) **إذا وفقط إذا** بدأت عند موضع فردي (مثل طول 1 عند `63`، أو طول 3 عند `61..=63`)، وهو بالضبط ما يكشفه فيضان `bs.overflowing_add(odd_starts)`.

```rust
// ✅ حساب قناع البايتات المُهرَّبة عبر كتل 64 بايت بلا أي تفرّع (مطابق لـ scanner.rs)
fn compute_escaped_mask_u64(bs_mask: u64, prev_escaped: &mut u64) -> u64 {
    const EVEN_BITS: u64 = 0x5555_5555_5555_5555;
    const ODD_BITS: u64 = 0xAAAA_AAAA_AAAA_AAAA;

    let prev = *prev_escaped;
    let bs = bs_mask & !prev;
    let starts = bs & !(bs << 1);
    let even_starts = starts & EVEN_BITS;
    let odd_starts = starts & ODD_BITS;

    let even_carries = bs.wrapping_add(even_starts);
    let (odd_carries, odd_overflow) = bs.overflowing_add(odd_starts);
    *prev_escaped = u64::from(odd_overflow);

    let escaped = ((even_carries ^ bs) & ODD_BITS) | ((odd_carries ^ bs) & EVEN_BITS);
    escaped | prev
}

fn main() {
    // 1) داخل نفس الكتلة: `\` عند بت 0 يهرّب بت 1، و `\\` عند 4..=5 تهرّب بت 5 فقط ولا تهرّب بت 6
    let mut prev = 0u64;
    let esc = compute_escaped_mask_u64((1 << 0) | (0b11 << 4), &mut prev);
    assert_eq!(esc, (1 << 1) | (1 << 5));
    assert_eq!(prev, 0);

    // 2) عبور حد 64 بايت: 3 شرطات `\\\` عند البتات 61..=63 (طول فردي -> يرحّل prev=1 للكتلة التالية)
    let mut carry = 0u64;
    let _ = compute_escaped_mask_u64(0b111u64 << 61, &mut carry);
    assert_eq!(carry, 1);

    // في الكتلة التالية: البت 0 هو `\` لكنه مُهرَّب بواسطة carry=1، لذا لا يهرّب البت 1 (`"`)!
    let next_esc = compute_escaped_mask_u64(1u64 << 0, &mut carry);
    assert_eq!(next_esc, 1u64 << 0);
    assert_eq!(carry, 0);
    println!("boundary_escape_ok"); // boundary_escape_ok
}
```

---

## 3. قناع النصوص: الضرب بلا حمل (`PCLMULQDQ` / `PMULL`) مقابل `prefix_xor_u64`

بعد استبعاد علامات الاقتباس المُهرَّبة (`unescaped_quotes = quote_mask & !escaped & valid_mask`)، نحتاج **قناع «داخل النص» (`string_mask`)** حيث يقلب كل بت `1` في `unescaped_quotes` حالة جميع البتات التي تليه، أي المجموع التراكمي بعملية XOR:

$$
\text{string\_mask}[i] = \bigoplus_{j=0}^{i} \text{unescaped\_quotes}[j]
$$

في حقل غالوا $\text{GF}(2)$ ، يطابق **الضرب بلا حمل (`Carry-Less Multiplication`)** الضرب الثنائي تمامًا لكنه يستبدل الجمع بـ `XOR` دون ترحيل حمل؛ لذلك فإن ضرب `unescaped_quotes` بالقناع `0xFFFF_FFFF_FFFF_FFFF` (`all_ones`) يحسب `prefix_xor` كاملًا لـ 64 بت في **تعليمة عتادية واحدة**: `_mm_clmulepi64_si128` (`PCLMULQDQ` على `x86_64`) أو `vmull_p64` (`PMULL` على `aarch64`).

أما للترحيل بين الكتل بلا تفرّع فننسخ البت 63 بإزاحة حسابية موقّعة: `prev_in_string = ((string_mask as i64) >> 63) as u64`.

| المعيار | `x86_64` (`PCLMULQDQ`: `_mm_clmulepi64_si128`) | `aarch64` (`PMULL`: `vmull_p64`) | `prefix_xor_u64` المحمول (`shift-XOR`) |
| --- | --- | --- | --- |
| **عدد التعليمات** | تعليمة واحدة (`pclmulqdq`) + نقل بين `GPR`/`XMM` | تعليمة واحدة (`pmull`) على معاملَين `u64` إلى `u128` ثم أخذ أدنى 64 بتًا | 6 إزاحات + 6 عمليات `XOR` (12 تعليمة قياسية) |
| **الكمون التقريبي** | ~3–6 دورات ساعة (زائد `movq` إن كان القناع في `GPR`) | ~2–4 دورات ساعة على أنوية Apple Silicon / Neoverse | ~6–12 دورة ساعة مباشرةً داخل سجل عام (`GPR`) |
| **فحص الميزة والأمان** | `is_x86_feature_detected!("pclmulqdq")` + `unsafe` | `is_aarch64_feature_detected!("aes") && is_aarch64_feature_detected!("pmull")` + `#[target_feature(enable = "neon,aes")]` | `Safe Rust` نقي يعمل على كل معمارية بلا فحص عتاد |
| **أين يُستخدم؟** | المسار الإنتاجي الأقصى في `simdjson` على `x86_64` | المسار الإنتاجي الأقصى على ARM64 (`Graviton`, Apple Silicon) في [`scanner.rs`](../examples/level-08-performance/src/scanner.rs) | المسار الاحتياطي المحمول عند غياب الامتداد العتادي |

### كيف يعمل تصنيف 64 بايت على `aarch64` (`NEON`) بدون تعليمة `movemask`؟

على `x86_64`، يقرأ AVX2 كتلة 64 بايت في **متجهَين** بعرض 256-بت (`__m256i`) ويضغط نتائج المقارنة بتعليمة `_mm256_movemask_epi8` واحدة. أما على **ARM64 (`aarch64`)**:
1. **4 متجهات 128-بت (`uint8x16_t`):** سجل NEON عرضه 128-بت (16 بايت)، لذا نقرأ الكتلة بـ 4 استدعاءات `vld1q_u8`، لكن ARM64 يعوّض ذلك بوجود **32 سجلًا متجهيًا (`v0..v31`)** (ضعف `ymm0..ymm15`).
2. **جدول Nibble أنظف (`vqtbl1q_u8` + `vshrq_n_u8::<4>` + `vtstq_u8`):** يملك NEON إزاحة يمينية بايتية مباشرة `vshrq_n_u8::<4>` (بلا حاجة لقناع `0x0F` بعد إزاحة `epi16`)، وتفحص `vtstq_u8(lo, hi)` الشرط `(lo & hi) != 0` في تعليمة واحدة (تُرجع `0xFF` عند التطابق و `0x00` عند الصفر).
3. **بديل `movemask` عبر اختزال المسارات (`Lane Bit-Mask Reduction`):** لأن NEON لا يملك `movemask` مباشرة، نضرب كل متجه مقارنة (`0xFF`/`0x00`) بوزنه البتّي `[0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80]` المتكرر مرتين عبر `vandq_u8`، ثم نجمع الأزواج ثلاث مرات عبر **`vpaddq_u8`** (Pairwise Add: `4×16 → 2×16 → 1×16 → 8 bytes`)، ونستخرج الـ 64 بتًا بـ **`vgetq_lane_u64(vreinterpretq_u64_u8(sum), 0)`**.

```rust
// ✅ مقارنة `prefix_xor_u64` المحمول ضد `PCLMULQDQ` (`x86_64`) و `PMULL` (`aarch64`)
fn prefix_xor_u64(mut mask: u64) -> u64 {
    mask ^= mask << 1;
    mask ^= mask << 2;
    mask ^= mask << 4;
    mask ^= mask << 8;
    mask ^= mask << 16;
    mask ^= mask << 32;
    mask
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "pclmulqdq")]
fn prefix_xor_pclmul(mask: u64) -> u64 {
    use std::arch::x86_64::*;
    let v = _mm_set_epi64x(0, mask as i64);
    let all_ones = _mm_set1_epi8(-1);
    let res = _mm_clmulepi64_si128(v, all_ones, 0x00);
    _mm_cvtsi128_si64(res) as u64
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon,aes")]
fn prefix_xor_pmull(mask: u64) -> u64 {
    use std::arch::aarch64::*;
    // الضرب بلا حمل في u64::MAX داخل GF(2) ينتج XOR التراكمي لـ 64 بت في تعليمة واحدة
    vmull_p64(mask, !0u64) as u64
}

fn string_mask_u64(unescaped_quotes: u64, prev_in_string: &mut u64) -> u64 {
    #[cfg(target_arch = "x86_64")]
    let raw = if std::arch::is_x86_feature_detected!("pclmulqdq") {
        // SAFETY: تحقّقنا وقت التشغيل أن المعالج يدعم تعليمة `pclmulqdq`.
        unsafe { prefix_xor_pclmul(unescaped_quotes) }
    } else {
        prefix_xor_u64(unescaped_quotes)
    };
    #[cfg(target_arch = "aarch64")]
    let raw = if std::arch::is_aarch64_feature_detected!("aes")
        && std::arch::is_aarch64_feature_detected!("pmull")
    {
        // SAFETY: تحقّقنا وقت التشغيل أن المعالج يدعم `aes` و `pmull` (تعليمة `vmull_p64`).
        unsafe { prefix_xor_pmull(unescaped_quotes) }
    } else {
        prefix_xor_u64(unescaped_quotes)
    };
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let raw = prefix_xor_u64(unescaped_quotes);

    let mask = raw ^ *prev_in_string;
    *prev_in_string = ((mask as i64) >> 63) as u64; // 0 أو u64::MAX بلا تفرّع
    mask
}

fn main() {
    let quotes = (1u64 << 2) | (1u64 << 6) | (1u64 << 60); // فتح عند 2، إغلاق عند 6، فتح مفتوح عند 60
    let mut prev = 0u64;
    let hw_or_portable = string_mask_u64(quotes, &mut prev);
    assert_eq!(hw_or_portable, prefix_xor_u64(quotes));
    assert_eq!(prev, u64::MAX); // الكتلة التالية تبدأ داخل النص!
    println!("string_mask={hw_or_portable:#018x}, carry={prev:#x}");
    // string_mask=0xf00000000000003c, carry=0xffffffffffffffff
}
```

---

## 4. كيف تطبق `gigatoken` و `simdxml` نفس خط أنابيب الأقنعة والشريط المسطّح؟

نفس المبدأ الهندسي (تصنيف 64 بايت -> أقنعة حالة بتّية -> دوران `trailing_zeros`/`blsr` -> شريط مسطّح صفري النسخ) لا يقتصر على JSON، بل يشكّل العمود الفقري لمُرمِّزات النماذج اللغوية (`gigatoken`) ومحلّلات XML (`simdxml`):

### أ. معمارية `gigatoken` (تجزئة UTF-8 وحدود BPE بالأقنعة البتّية)
- **المرحلة 1 (أقنعة UTF-8 وفئات المحارف):**
  1. **بايتات الاستمرار في UTF-8 (`0x80..=0xBF`):** لها البتان العليان `10`، وفي تمثيل `i8` الموقّع (المتمّم الثنائي) تقع جميعها في المدى `-128..=-65` بالضبط (بينما البايتات البادئة `0xC0..=0xFF` في `-64..=-1` وبايتات ASCII في `0..=127`). لذلك يكشف التحويل `(b as i8) < -64` — أو تعليمة `_mm256_cmpgt_epi8(neg64, v)` (التي تفحص `-64 > v`) — جميع بايتات الاستمرار دفعة واحدة لإنتاج `cont_mask`، وعكسه `!cont_mask` يحدد **بدايات نقاط UTF-8**.
  2. **حدود ما قبل التجزئة (`Pre-tokenization Boundaries`):** يُصنّف جدول Nibble (`_mm256_shuffle_epi8`) المسافات والأرقام والحروف إلى أقنعة 64-بت، فتُستخرج انتقالات الفئات عبر `class_mask ^ ((class_mask << 1) | carry)` مع التقنيع بـ `& !cont_mask` لإنتاج `boundary_mask` بلا محرك Regex وبلا تمزيق أي محرف UTF-8 عبر حدود 64 بايت.
- **المرحلة 2 (تقطيع صفري النسخ ودمج BPE):** تدور الحلقة على البتات المضاءة فقط في `boundary_mask` (`trailing_zeros` / `blsr`) لإنتاج شرائح `&[u8]` متجاورة، ثم تجري خوارزمية دمج أزواج البايتات (**BPE Merge**) فوق مصفوفة معرّفات رقمية مضغوطة (`Vec<u32>`) بدل تخصيص `String` لكل رمز.

```rust
// ✅ نواة gigatoken: قناع استمرار UTF-8 (`i8 < -64`) بدالة `#[target_feature]` آمنة + تقطيع `boundary_mask` صفري النسخ
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
fn load_u8x32(src: &[u8; 32]) -> std::arch::x86_64::__m256i {
    // SAFETY: `src` مرجع مصفوفة صالحة بطول 32 بايت، و `loadu` لا يشترط محاذاة 32B.
    unsafe { std::arch::x86_64::_mm256_loadu_si256(src.as_ptr().cast()) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
fn cont_mask_64_avx2(block: &[u8; 64]) -> u64 {
    use std::arch::x86_64::*;
    let (halves, _) = block.as_chunks::<32>();
    let (v0, v1) = (load_u8x32(&halves[0]), load_u8x32(&halves[1]));
    let neg64 = _mm256_set1_epi8(-64); // -64 > v  <=>  v in 0x80..=0xBF (بايتات استمرار UTF-8)
    // تحويل i32 -> u32 -> u64 يمنع تمديد بتّ الإشارة (البت 31) إلى البتات العليا 32..63
    let c0 = _mm256_movemask_epi8(_mm256_cmpgt_epi8(neg64, v0)) as u32 as u64;
    let c1 = _mm256_movemask_epi8(_mm256_cmpgt_epi8(neg64, v1)) as u32 as u64;
    c0 | (c1 << 32)
}

fn cont_mask_64(block: &[u8; 64]) -> u64 {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("avx2") {
        // SAFETY: تحقّقنا وقت التشغيل أن المعالج يدعم AVX2 و `block` بطول 64 بايت.
        return unsafe { cont_mask_64_avx2(block) };
    }
    block.iter().enumerate().fold(0u64, |m, (i, &b)| m | (u64::from((b as i8) < -64) << i))
}

fn pretokenize_64(input: &[u8]) -> Vec<&[u8]> {
    assert!(input.len() <= 64);
    let mut block = [0u8; 64];
    block[..input.len()].copy_from_slice(input);
    let valid = if input.len() == 64 { u64::MAX } else { (1u64 << input.len()) - 1 };
    let cont = cont_mask_64(&block);
    let mut word = 0u64;
    for (i, &b) in input.iter().enumerate() {
        if b >= 0x80 || b.is_ascii_alphabetic() { word |= 1u64 << i; }
    }
    // انتقالات الفئة `(word ^ (word << 1))` مع استبعاد بايتات استمرار UTF-8 (`!cont`)
    let mut boundary = ((word ^ (word << 1)) & !cont & valid) | u64::from(!input.is_empty());
    let (mut out, mut start) = (Vec::new(), None);
    while boundary != 0 {
        let pos = boundary.trailing_zeros() as usize;
        boundary &= boundary - 1;
        if let Some(s) = start { out.push(&input[s..pos]); }
        start = Some(pos);
    }
    if let Some(s) = start { out.push(&input[s..]); }
    out
}

fn main() {
    let text = "مرحبا 2026!".as_bytes();
    let toks = pretokenize_64(text);
    assert_eq!(toks, vec!["مرحبا".as_bytes(), b" 2026!"]); // لم تنقسم أي نقطة UTF-8 عربية
    println!("gigatoken_slices={}", toks.len()); // gigatoken_slices=2
}
```

> **التطبيق الكامل واختبارات حدود 64 بايت:** راجع [`gigatoken.rs`](../examples/level-08-performance/src/gigatoken.rs) (جدولَي Nibble للفئات الأربع مع ترحيل عبر الكتل ومقارنة بايتًا لبايت ضد `tokenize_naive`) وقياسات الإنتاجية في [`scanner_benchmarks.rs`](../examples/level-08-performance/benches/scanner_benchmarks.rs).

### أ.2 الأساس الأمني قبل التقطيع: التحقق المتجهي من UTF-8 بخوارزمية Keiser & Lemire (`3-LUT vpshufb`)

> **القاعدة الذهبية لـ `gigatoken.rs`:** شغّل **`utf8::validate_utf8_simd`** أولًا على **أي مدخل غير موثوق** قبل تمريره إلى `gigatoken`! لأن قناع الاستمرار `(b as i8) < -64` يطابق `0x80..=0xBF`، فإذا ورد بايت UTF-8 غير صالح مثل `0x80` مباشرةً بعد رقم ASCII (`b"42\x80"`) فإن `gigatoken` سيعتبر `0x80` بايت استمرار (`!cont_mask == 0`) ويُلصقه داخل رمز الرقم نفسه بدل فصله أو رفضه.

قناع الاستمرار `(b as i8) < -64` في `gigatoken` يفترض أن المدخل **UTF-8 صالح مسبقًا**؛ أما على مدخلات غير موثوقة، فقبول بايتات UTF-8 مشوّهة يفتح ثغرات تجاوز مرشّحات (مثل ترميزات **Overlong** لـ `/` أو `NUL`) أو خرق ثوابت `&str` في Rust! تحلّ خوارزمية **Keiser & Lemire** (المعتمدة في `simdjson` و `simdutf`) التحقق بأقل من تعليمة واحدة للبايت عبر **مسار سريع لـ ASCII (`movemask == 0`)** وثلاثة جداول بحث 16-بايت (`vpshufb` / 3-LUT):

- **تحسين الدفعات 64-بايت في `simdutf` لإنتاجية ASCII:** في الإنتاج، تدمج **`simdutf`** متجهَين من 32 بايت (كتلة **64 بايت** كاملة) عبر عملية `OR` واحدة (`_mm256_or_si256(v0, v1)`) قبل فحص `movemask == 0`؛ وبذلك تتجاوز كتل ASCII الصرفة بعملية فحص واحدة لكل 64 بايت فتتضاعف إنتاجية التحقق على النصوص الإنجليزية/JSON/الشبكية دون دخول مسار 3-LUT إلا عند ظهور بايت غير ASCII.

- **الجداول الثلاثة:**
  1. `BYTE_1_HIGH[prev1 >> 4]` و `BYTE_1_LOW[prev1 & 0x0F]` و `BYTE_2_HIGH[curr >> 4]`: تقاطعها بـ `AND` يكشف دفعة واحدة **الترميزات المفرطة الطول** (`C0`/`C1`، `E0 80..9F`، `F0 80..8F`)، **بدائل UTF-16 غير القانونية** (`ED A0..BF` أي `U+D800..=U+DFFF`)، **النقاط فوق `U+10FFFF`** (`F4 90..BF` و `F5..FF`)، وبداية غير متبوعة ببايت استمرار (`TOO_SHORT`) أو بايت استمرار يتيم (`TOO_LONG`).
  2. **التحقق من بايتات الاستمرار للرموز 3 و 4 بايت وعبر حدود الكتل:** يُسحب `prev2` و `prev3` (عبر `_mm256_alignr_epi8` في AVX2) ويُحسب القناع `must23 = (prev2 >= 0xE0 || prev3 >= 0xF0) ? 0x80 : 0x00` ثم يُدمج عبر `^ must23`؛ فيلغي بتّ `TWO_CONTS` (`0x80`) عند التطابق الصحيح ويكشف أي استمرار زائد أو تسلسل مبتور عبر حدود 32/64 بايت!

```rust
// ✅ نواة Keiser-Lemire 3-LUT للتحقق من UTF-8 (تطابق utf8.rs وتكشف Overlong و Surrogates و >U+10FFFF)
const TOO_SHORT: u8 = 1 << 0;
const TOO_LONG: u8 = 1 << 1;
const OVERLONG_3: u8 = 1 << 2;
const TOO_LARGE: u8 = 1 << 3;
const SURROGATE: u8 = 1 << 4;
const OVERLONG_2: u8 = 1 << 5;
const OVERLONG_4_OR_TOO_LARGE_1000: u8 = 1 << 6;
const TWO_CONTS: u8 = 1 << 7;
const CARRY: u8 = TOO_SHORT | TOO_LONG | TWO_CONTS;

const B1H: [u8; 16] = [
    TOO_LONG, TOO_LONG, TOO_LONG, TOO_LONG, TOO_LONG, TOO_LONG, TOO_LONG, TOO_LONG,
    TWO_CONTS, TWO_CONTS, TWO_CONTS, TWO_CONTS,
    TOO_SHORT | OVERLONG_2, TOO_SHORT, TOO_SHORT | OVERLONG_3 | SURROGATE,
    TOO_SHORT | TOO_LARGE | OVERLONG_4_OR_TOO_LARGE_1000,
];
const B1L: [u8; 16] = [
    CARRY | OVERLONG_2 | OVERLONG_3 | OVERLONG_4_OR_TOO_LARGE_1000, CARRY | OVERLONG_2,
    CARRY, CARRY, CARRY | TOO_LARGE,
    CARRY | TOO_LARGE | OVERLONG_4_OR_TOO_LARGE_1000, CARRY | TOO_LARGE | OVERLONG_4_OR_TOO_LARGE_1000,
    CARRY | TOO_LARGE | OVERLONG_4_OR_TOO_LARGE_1000, CARRY | TOO_LARGE | OVERLONG_4_OR_TOO_LARGE_1000,
    CARRY | TOO_LARGE | OVERLONG_4_OR_TOO_LARGE_1000, CARRY | TOO_LARGE | OVERLONG_4_OR_TOO_LARGE_1000,
    CARRY | TOO_LARGE | OVERLONG_4_OR_TOO_LARGE_1000, CARRY | TOO_LARGE | OVERLONG_4_OR_TOO_LARGE_1000,
    CARRY | TOO_LARGE | OVERLONG_4_OR_TOO_LARGE_1000 | SURROGATE,
    CARRY | TOO_LARGE | OVERLONG_4_OR_TOO_LARGE_1000, CARRY | TOO_LARGE | OVERLONG_4_OR_TOO_LARGE_1000,
];
const B2H: [u8; 16] = [
    TOO_SHORT, TOO_SHORT, TOO_SHORT, TOO_SHORT, TOO_SHORT, TOO_SHORT, TOO_SHORT, TOO_SHORT,
    TOO_LONG | OVERLONG_2 | TWO_CONTS | OVERLONG_3 | OVERLONG_4_OR_TOO_LARGE_1000,
    TOO_LONG | OVERLONG_2 | TWO_CONTS | OVERLONG_3 | TOO_LARGE,
    TOO_LONG | OVERLONG_2 | TWO_CONTS | SURROGATE | TOO_LARGE,
    TOO_LONG | OVERLONG_2 | TWO_CONTS | SURROGATE | TOO_LARGE,
    TOO_SHORT, TOO_SHORT, TOO_SHORT, TOO_SHORT,
];

fn validate_utf8_3lut(input: &[u8]) -> bool {
    let (mut p1, mut p2, mut p3, mut err) = (0u8, 0u8, 0u8, 0u8);
    for &curr in input {
        let must23 = u8::from(p2 >= 0xE0 || p3 >= 0xF0) << 7;
        err |= (B1H[(p1 >> 4) as usize] & B1L[(p1 & 0x0F) as usize] & B2H[(curr >> 4) as usize]) ^ must23;
        (p3, p2, p1) = (p2, p1, curr);
    }
    err == 0 && p1 < 0xC0 && p2 < 0xE0 && p3 < 0xF0
}

fn main() {
    assert!(validate_utf8_3lut("مرحبا 🚀 Rust".as_bytes()));
    assert!(!validate_utf8_3lut(&[0xC0, 0x80]));             // Overlong 2-byte
    assert!(!validate_utf8_3lut(&[0xE0, 0x9F, 0xBF]));       // Overlong 3-byte
    assert!(!validate_utf8_3lut(&[0xED, 0xA0, 0x80]));       // UTF-16 Surrogate
    assert!(!validate_utf8_3lut(&[0xF4, 0x90, 0x80, 0x80])); // > U+10FFFF
    assert!(!validate_utf8_3lut(&[0xF0, 0x9F, 0x9A]));       // مبتور عند النهاية
    println!("keiser_lemire_3lut_utf8_ok"); // keiser_lemire_3lut_utf8_ok
}
```

> **التطبيق الكامل بمسارَي `AVX2` و `ARM64 NEON`:** راجع [`utf8.rs`](../examples/level-08-performance/src/utf8.rs) (`validate_utf8_simd` و `validate_utf8_portable` واختبارات التطابق مع `std::str::from_utf8`).

- **ملاحظة معمارية (`ARM64 NEON` و `simd_ops.rs`):** توفّر الماسحات الأربعة (`scanner.rs`، `gigatoken.rs`، `utf8.rs`، `simdxml.rs`) مسارَي **`AVX2`** و **`ARM64 NEON`** أصليَّين، وتشترك جميعها في [`simd_ops.rs`](../examples/level-08-performance/src/simd_ops.rs) لرموز القدرات وبدائيات التحميل المطبّعة (`&[u8; 64]`/`&[u8; 32]`/`&[u8; 16]`) فتبقى كل دوال `classify_64` خاليةً من `unsafe`.

### أ.3 معمارية المرحلة 2 في `simdjson`: شريط `u64` المفهرَس للقفز، تحليل الأعداد (`Eisel-Lemire`)، و `On-Demand`

بينما يُنتج الماسح التعليمي `Tape<'a> = Vec<Token<'a>>` شرائح مسطّحة، ترتقي `simdjson` الإنتاجية بالمرحلة 2 عبر ثلاث ركائز هندسية:
- **الشريط المفهرَس للقفز (`8-Byte Tagged u64 Jump-Indexed Tape`):** كل عنصر في الشريط كلمة `u64` واحدة (البايت الأعلى = الوسم/النوع مثل `'{'`/`'}'`/`'['`/`']'`/`'"'`/`'l'`/`'d'`، والـ 56 بتًا السفلى = الحمولة أو الفهرس؛ وتُخزَّن القيم الكاملة `i64`/`f64` في الكلمة التالية مباشرةً). عند فتح `{` أو `[` يُخزَّن في حمولته **فهرس القوس المُغلق المقابل**، ما يتيح **القفز فوق شجرة فرعية كاملة بـ `O(1)`** دون قراءة محتواها!
- **تحليل الأرقام العشرية (`Eisel-Lemire`):** تحلّ خوارزمية **`Eisel-Lemire`** (في `simdjson` و `str::parse::<f64>()` في Rust) أكثر من **99%** من الحالات بـ **ضرب صحيح واحد 128-بت** للمانتيسا في جدول قوى 10 خلال ~20–30 دورة، ولا تلجأ لـ `BigInt` إلا في حالات المنتصف النادرة جدًا (`Exact Midpoint Ties`).
- **التحليل عند الطلب (`On-Demand Stage 2`):** بدل بناء شريط كامل للمستند كله عندما لا يحتاج التطبيق إلا حقلًا واحدًا من مستند 10 MiB، تُبقي `simdjson On-Demand` فقط فهرس البتات الهيكلية من المرحلة 1 (`u32` offsets) وتحلّل الأرقام والنصوص كسولًا عند الحقل المطلوب وحده، فتقلّص استهلاك الذاكرة وتضاعف السرعة.

### ب. معمارية `simdxml` (أقنعة الوسوم و `CDATA` على شريط مسطّح من مرحلتين)
- **المرحلة 1 (تصنيف الوسوم والمقاطع متعددة البايتات):**
  1. يُصنّف جدول Nibble مع `cmpeq` المحارف الهيكلية (`<`, `>`, `/`, `!`, `?`, `[`, `]`, `=`, `"`, `'`, `-`) إلى أقنعة 64-بت.
  2. تُحسب أقنعة السمات النصية داخل الوسوم بـ `prefix_xor_u64` على علامتَي الاقتباس (`"` و `'`)، بينما تُكشف المحدّدات متعددة البايتات **بإزاحة الأقنعة يسارًا وربطها بـ `AND`** ومحاذاة بتّ المطابقة على **البايت الأخير** من المحدّد؛ فمحاذاة `]]>` عند `>` (`gt & rbracket_prev1 & rbracket_prev2`) ومحاذاة `-->` عند `>` (`gt & dash_prev1 & dash_prev2`) تلغي الحاجة لأي استباق للكتلة التالية وتكتفي بترحيل أعلى بتّين (`mask >> 62`) فقط عبر حدّ 64 بايت.
- **المرحلة 2 (`Flat Tape` بدل شجرة DOM):** تقفز الحلقة على البتات النشطة للوسوم والنصوص و `CDATA` والتعليقات فقط لتوليد شريط مسطّح متجاور (`StartTag`, `EndTag`, `Text`, `CData`, `Comment`) يحمل شرائح `&'a [u8]` صفرية النسخ دون أي عقد Heap متفرقة.

```rust
// ✅ نواة simdxml: كشف `]]>` عبر حدّ 64 بايت بالأقنعة المزاحة والترحيل + شريط `Flat Tape` صفري النسخ
fn eq_bitmask_64(block: &[u8; 64], target: u8) -> u64 {
    block.iter().enumerate().fold(0u64, |m, (i, &b)| m | (u64::from(b == target) << i))
}

fn cdata_end_mask(gt: u64, rbracket: u64, prev_rbracket_hi2: &mut u64) -> u64 {
    // `(rbracket << 1)` يضع البايت `i - 1` في الموضع `i`، ونحقن أعلى بتّين من الكتلة السابقة للترحيل
    let rb_prev1 = (rbracket << 1) | ((*prev_rbracket_hi2 >> 1) & 0b1);
    let rb_prev2 = (rbracket << 2) | (*prev_rbracket_hi2 & 0b11);
    *prev_rbracket_hi2 = rbracket >> 62; // حفظ البتّين 62 و 63 للكتلة التالية
    gt & rb_prev1 & rb_prev2 // البت i مضاء فقط عندما تكون البايتات [i-2, i-1, i] هي "]]>"
}

fn main() {
    // `<![CDATA[...` مع `]]` عند نهاية الكتلة 0 (الموضعان 62..=63) و `>` عند بداية الكتلة 1 (الموضع 64)
    let mut input = vec![b'x'; 64];
    input[0..9].copy_from_slice(b"<![CDATA[");
    input[20..26].copy_from_slice(b"<fake>"); // وسم داخل CDATA يجب تجاهله
    input[62] = b']';
    input[63] = b']';
    input.extend_from_slice(b"><ok/>");

    let mut carry = 0u64;
    let b0: [u8; 64] = input[..64].try_into().unwrap();
    let mut b1 = [0u8; 64];
    b1[..6].copy_from_slice(&input[64..]);

    assert_eq!(cdata_end_mask(eq_bitmask_64(&b0, b'>'), eq_bitmask_64(&b0, b']'), &mut carry), 0);
    let end_mask = cdata_end_mask(eq_bitmask_64(&b1, b'>'), eq_bitmask_64(&b1, b']'), &mut carry);
    let end_pos = 64 + end_mask.trailing_zeros() as usize; // الموضع 64 (`>`)
    let cdata_slice = &input[9..end_pos - 2]; // شريحة صفرية النسخ دون تخصيص String
    assert!(cdata_slice.windows(6).any(|w| w == b"<fake>"));
    println!("cdata_len={}", cdata_slice.len()); // cdata_len=53
}
```

- **التطبيق الكامل وقياسات `criterion`:** راجع [`simdxml.rs`](../examples/level-08-performance/src/simdxml.rs) (تصنيف AVX2 + المحمول، أقنعة `prefix_xor_u64` للاقتباسات، وترحيل `<![CDATA[`/`]]>`/`<!--`/`-->` عبر حدود 64 بايت) وشغّل [`scanner_benchmarks.rs`](../examples/level-08-performance/benches/scanner_benchmarks.rs) عبر `cargo bench --manifest-path examples/Cargo.toml -p level-08-performance --bench scanner_benchmarks`.
- **القاعدة الأمنية لـ `simdxml` ضد `XXE` و`Billion-Laughs`:** تجاهل توسعة `DTD` والكيانات (`<!ENTITY ...>`) يمنع تنفيذ **XXE** و**Billion-Laughs** (`XML Bomb`) بالبنية نفسها (راجع [6.4](../level-06-web-and-application-security/04-injection-xss-file-upload-and-parsing.md)).
- **حدّ `<!DOCTYPE ... [...]>` في `simdxml.rs`:** تصريح مثل `<!DOCTYPE foo [ <!ENTITY a "x"> ]>` يحتوي على `>` داخلية فتُغلِقها المرحلة 1 كـ `StartTag` وتُفسد **تأطير الشريط المسطّح (`Flat Tape Framing`)** لما بعده؛ لذا **يجب على المرحلة 2 رفض `<!DOCTYPE` و`<!ENTITY` صراحةً (`Err`)** على أي XML غير موثوق.
- **عقد إنهاء المرحلة 2 للمدخلات المبتورة (`unclosed`/`unterminated`):** رغم إكمال المرحلة 1 بزمن خطي **`O(n)`** دون `panic!`، **يجب على المرحلة 2 إرجاع `Err`** عند بقاء أي نص أو وسم أو تعليق أو `CDATA` غير مغلق عند نهاية الملف (`prev_in_string != 0` في JSON أو `<tag`/`<!--` غير مُنهى في XML).

| المحلّل | المرحلة 1 (تصنيف 64 بايت) | قناع الحالة بلا تفرّع | المرحلة 2 (مخرج `Flat Tape`) |
| --- | --- | --- | --- |
| **`simdjson`** | جدول Nibble لـ `{ } [ ] : ,` + `cmpeq` لـ `"` و `\` | `compute_escaped_mask_u64` + `PCLMULQDQ` / `prefix_xor_u64` | رموز JSON هيكلية + شرائح نصوص `&[u8]` صفرية النسخ |
| **`gigatoken`** | مقارنة `i8 < -64` لاستمرار UTF-8 + جدول Nibble لفئات المحارف | `!cont_mask` + انتقالات الفئات `m ^ (m << 1)` لحدود التقطيع | شرائح `&[u8]` لما قبل التجزئة تغذّي دمج BPE المضغوط |
| **`simdxml`** | جدول Nibble للمحارف الهيكلية الـ 11 معًا (`< > / ! ? [ ] = " ' -`) + `_mm256_cmpeq_epi8` لأقنعة المحدّدات الفردية (`]]>` / `-->` و `prefix_xor_u64`) | `prefix_xor_u64` للاقتباسات + أقنعة مزاحة وترحيل للإغلاق (`]]>` / `-->`) | شريط وسوم وسمات ونصوص و `CDATA` متجاور بدل شجرة DOM |

---

## الركائز الأربع لمحلّلات SIMD/SWAR السريعة

| الركيزة | الآلية الأساسية | لماذا تتفوق على المحلّل التقليدي؟ |
| --- | --- | --- |
| **1. المرحلة 1 (`AVX2`/`SWAR`)** | تصنيف 64 بايت بجدولَي Nibble (`_mm256_shuffle_epi8` + `movemask`) أو 8 بايت بـ `SWAR` | تلغي فروع `if/match` لكل بايت وتكسر إخفاق توقّع الفروع (`Branch Misprediction`) |
| **2. دوران الأقنعة بلا تفرّع** | `mask.trailing_zeros()` (`tzcnt`) ثم `mask &= mask - 1` (`blsr`) | تكلفة الحلقة تتناسب مع عدد الرموز الهيكلية فقط لا إجمالي البايتات |
| **3. التهريب + قناع النصوص + `Flat Tape`** | `compute_escaped_mask_u64` + `PCLMULQDQ`/`prefix_xor_u64` (`& !str_mask`) ثم `Vec<Token>` متجاور | معالجة `\"` و `\\"` عبر حدود 64 بايت وتجاهل الرموز داخل `"..."` بلا فروع، ومحلية كاش فائقة |
| **4. صفر نسخ والمحاذاة (`&[u8]`)** | شرائح `&input[start..end]` + معالجة الذيل بقناع `valid` و `_mm256_loadu_si256` | صفر تخصيصات `String`، وسلامة كاملة للأطوال غير المحاذية لـ 8/32/64 بايت |

---

## 5. إعادة استخدام الشريط بصفر تخصيصات: كيف يكسر `SpanEntry<K>` فخّ `&mut Vec<Token<'a>>`؟

إعادة استخدام `Vec<Token<'a>>` عبر إطارات مدخلات قصيرة العمر داخل حلقة **يفشل وقت الترجمة**؛ لأن `&mut Vec<T>` **ثابت التباين (`Invariant`)** في `T`، فيُقفل العمر `'a` على أول مخزن محلي.

الحل الجذري هو فصل الشريط عن عمر المدخل عبر مدخلات إزاحات خالية من مدد الصلاحية **`SpanEntry<K> { kind, pos, len }`** مع دوال `*_into` تستدعي `out.clear()` وتُعيد بناء `&'a [u8]` عند الطلب بزمن `O(1)`.

| البُعد | الشريط المستعار (`Vec<Token<'a>>`) | شريط الإزاحات الخالي من مدد الصلاحية (`SpanTape<K> = Vec<SpanEntry<K>>`) |
| --- | --- | --- |
| **حجم المدخل (64-بت)** | **32 بايت** (`kind` + `pos` + مؤشر عريض `&'a [u8]`) | **24 بايت** (`kind` + `pos: usize` + `len: usize`، بلا حدّ `4 GiB`) |
| **إعادة الاستخدام عبر إطارات محلية** | **مرفوض وقت الترجمة** (ثبات تباين `&mut Vec<Token<'a>>`) | **مسموح بلا `unsafe`** عبر `out.clear()` مع الاحتفاظ بالسعة (`AllocDelta::ZERO`) |
| **أثر قياس `criterion`** | يخلط زمن مخصّص الـ Heap مع إنتاجية SIMD في كل دورة | يقيس إنتاجية SIMD الخالصة بعد حجز الشريط مرة واحدة خارج `bencher.iter` |
| **استرجاع `&'a [u8]`** | حقل `token.slice` مباشر | `span.slice(input)` و `span.to_token(input)` بزمن **`O(1)`** وصفر نسخ |

### خطأ قريب (`Near-Miss`): فخّ ثبات التباين في `&mut Vec<Token<'a>>`

```rust
// ❌ [compile] `&mut Vec<Token<'a>>` ثابت التباين في `'a`: أول إطار محلي يُقيد عمر الشريط الخارجي فيرفضه المترجم
struct Token<'a> { slice: &'a [u8] }

fn scan_borrowed<'a>(input: &'a [u8], out: &mut Vec<Token<'a>>) {
    out.clear();
    out.push(Token { slice: input });
}

fn main() {
    let mut tape: Vec<Token<'_>> = Vec::with_capacity(8);
    for i in 0..3u8 {
        let frame = [b'a' + i; 4]; // إطار قصير العمر يُسقَط في نهاية كل دورة
        scan_borrowed(&frame, &mut tape); // E0597: `frame` does not live long enough
    }
}
```

**لماذا يفشل؟** لأن `tape` يحيا خارج الحلقة بينما `frame` يموت في نهايتها؛ وحتى لو نادت الدالة `out.clear()` قبل عودتها، لا يستطيع نظام الأنواع إثبات خلوّ `Vec<Token<'a>>` من مراجع متدلية لاحقًا بسبب ثبات تباين `&mut Vec<T>`.

### الحل الجذري: `SpanEntry<K>` + دوال `*_into`

```rust
// ✅ شريط إزاحات خالٍ من مدد الصلاحية (`SpanEntry<K>`) يعيد استخدام نفس السعة عبر إطارات قصيرة العمر بصفر تخصيصات
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SpanEntry<K> { kind: K, pos: usize, len: usize }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind { Word }

impl SpanEntry<Kind> {
    fn slice<'a>(&self, input: &'a [u8]) -> &'a [u8] { &input[self.pos..self.pos + self.len] }
}

fn scan_into(input: &[u8], out: &mut Vec<SpanEntry<Kind>>) {
    out.clear();
    if !input.is_empty() { out.push(SpanEntry { kind: Kind::Word, pos: 0, len: input.len() }); }
}

fn main() {
    let mut tape: Vec<SpanEntry<Kind>> = Vec::with_capacity(8);
    let cap = tape.capacity();
    for i in 0..3u8 {
        let frame = [b'a' + i; 4];
        scan_into(&frame, &mut tape);
        assert_eq!(tape[0].slice(&frame), &frame[..]);
    }
    assert_eq!(tape.capacity(), cap); // نفس السعة بلا أي تخصيص جديد
    println!("reused_cap={cap}"); // reused_cap=8
}
```

- **التطبيق المشترك والواجهات:** يوفّر [`lib.rs`](../examples/level-08-performance/src/lib.rs) النوع `SpanEntry<K>` و `SpanTape<K>`، وتكشف [`scanner.rs`](../examples/level-08-performance/src/scanner.rs) (`scan_simd_into`) و [`simdxml.rs`](../examples/level-08-performance/src/simdxml.rs) (`scan_xml_simd_into`) و [`gigatoken.rs`](../examples/level-08-performance/src/gigatoken.rs) (`tokenize_simd_into`) واجهات إعادة الاستخدام.
- **الإثبات التجريبي:** يُثبت [`scanner_zero_alloc.rs`](../examples/level-08-performance/tests/scanner_zero_alloc.rs) انعدام التخصيصات (`AllocDelta::ZERO`) عبر `CountingAllocator::assert_zero_allocs` مع بقاء الدوال المخصِّصة السابقة متوافقة تمامًا.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا تتفوق كتل 64 بايت (`AVX2`) وقناع التهريب بلا تفرّع على المسح بايتًا تلو الآخر؟** على المدخلات الكبيرة، تُصنّف المرحلة الأولى 64 بايت دفعة واحدة عبر جدولَي Nibble و `movemask`، ثم تحلّ سلاسل الشرطات المائلة (`\`) الزوجية والفردية و `prefix_xor` بحسابات بتّية خالصة بلا أي تفرّع، ليقفز المعالج بـ `trailing_zeros()` مباشرةً إلى الرموز الهيكلية النشطة فقط.
- **متى يتقلّص المكسب أو ينعكس؟** على المدخلات القصيرة جدًا (`< 64` بايت) تبتلع تكلفة تهيئة المتجهات وتقنيع الذيل الفارق، كما أن الحمولات الكثيفة جدًا بالرموز الهيكلية (مثل مصفوفات أرقام صغيرة متلاصقة `[1,2,3,...]`) تُثقل المرحلة الثانية فتقترب سرعتها من الحلقة التقليدية.

## خطأ شائع

- **الخطأ 1 (قناع الذيل):** حشو الذيل بأصفار `[0u8; 64]` ثم نسيان تقنيع النتائج بـ `& valid` (فتُطابق الأصفار الوهمية أو تفسد ترحيل `prev_in_string`).
  - **التصحيح:** قنّع دائمًا نتائج الذيل بـ `valid = (1u64 << rem.len()) - 1` حتى لا تتسرب بتات خارج طول المدخل الفعلي.
- **الخطأ 2 (التهريب خارج النصوص وحالة `\"` المشوّهة):** تطبيق حالة `escaped` في `scan_naive` عندما `in_string == false` يُسقط `{` في مدخل مشوّه مثل `a\{b}`، بينما تُصدره ماسحات الأقنعة لأن `active_struct = struct_mask & !string_mask` لا يُقنّع بـ `!escaped`.
  - **التصحيح والحد المعماري:** احصر `\` داخل `in_string == true` في الماسح المرجعي. عند ورود **`\"` خارج نص** (`[b'\\', b'"', b'{']` في [`scanner.rs`](../examples/level-08-performance/src/scanner.rs))، تحسب المرحلة 1 `escaped_mask` قبل `in_string`؛ لا يؤثر ذلك على أي JSON صالح، ويؤكد القاعدة: **لا تعتمد على المرحلة 1 دون تحقق المرحلة 2 على مدخل غير موثوق**.
- **الخطأ 3 (صيغة Mycroft في `byte_lane_mask_u64` دون حماية الاستلاف):** استخدام `x.wrapping_sub(LO) & !x & HI`؛ فيُضيء استلاف البايت المطابق بتًا كاذبًا على `target ^ 1` المجاور (مثل `-` بعد `,` في `[1,-2]` أو `#` بعد `"` في `{"a":"#{"}`).
  - **التصحيح:** استخدم الصيغة الخالية من الاستلاف `!(((x & MASK_7F) + MASK_7F) | x | MASK_7F)`، وأعد التحقق من البايت الفعلي في المرحلة 2 (`Option<TokenKind>`) كخط دفاع ثانٍ.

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
fn byte_lane_mask(w: u64, target: u8) -> u8 {
    const LO: u64 = 0x0101_0101_0101_0101;
    const MASK_7F: u64 = 0x7F7F_7F7F_7F7F_7F7F;
    let x = w ^ (LO * u64::from(target));
    let z = !(((x & MASK_7F) + MASK_7F) | x | MASK_7F);
    (z.wrapping_mul(0x0002_0408_1020_4081) >> 56) as u8
}

fn first_colon_before_cr(chunk: [u8; 8]) -> Option<usize> {
    let w = u64::from_le_bytes(chunk);
    let colons = byte_lane_mask(w, b':');
    let crs = byte_lane_mask(w, b'\r');
    let before_cr = if crs == 0 { 0xFF } else { (crs & crs.wrapping_neg()) - 1 };
    let valid_colons = colons & before_cr;
    (valid_colons != 0).then_some(valid_colons.trailing_zeros() as usize)
}

fn main() {
    assert_eq!(first_colon_before_cr(*b"Host:a\r\n"), Some(4));
    assert_eq!(first_colon_before_cr(*b"OK\r\nK:v "), None);
    println!("http_colon_ok"); // http_colon_ok
}
```
</details>

---

- صنّف كتل **64 بايت** بجدولَي Nibble (`_mm256_shuffle_epi8` + `_mm256_movemask_epi8`) لتحويل الفروع البايتية إلى أقنعة `u64` ثم اقفز إلى البتات المضاءة فقط بـ `trailing_zeros()` و `mask &= mask - 1`.
- احسب سلاسل التهريب الزوجية والفردية عبر حدود الكتل بلا تفرّع بـ **`compute_escaped_mask_u64`** (`0x5555...` / `0xAAAA...` + `overflowing_add`)، واحسب قناع النصوص بـ **`PCLMULQDQ`** (`_mm_clmulepi64_si128`) أو **`prefix_xor_u64`** المحمول.
- طبّق نفس خط أنابيب **الأقنعة البتّية + الشريط المسطّح الصفري النسخ (`Flat Tape`)** لبناء محلّلات ومُرمِّزات عالية الإنتاجية مثل `simdjson` و `gigatoken` و `simdxml` مع تقنيع الذيل دائمًا بـ `valid`.

**المصادر:** [Langdale & Lemire (2019) — *Parsing Gigabytes of JSON per Second*](https://arxiv.org/abs/1902.08318)، [simdjson](https://github.com/simdjson/simdjson)، [Intel Intrinsics Guide](https://www.intel.com/content/www/us/en/docs/intrinsics-guide/index.html)، [Bit Twiddling Hacks (SWAR)](https://graphics.stanford.edu/~seander/bithacks.html) | **السابق:** [8.4 المعالجة المتجهية (SIMD)](04-simd-vectorization-and-intrinsics.md) | **التالي:** [9.1 البروتوكولات الثنائية والتحليل الصفري النسخ](../level-09-networking-crypto-and-pqc/01-binary-protocols-and-zero-copy.md) | **الدليل:** [دليل المستوى](./README.md)
