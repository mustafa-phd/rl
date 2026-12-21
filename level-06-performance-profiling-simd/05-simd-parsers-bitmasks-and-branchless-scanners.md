# 6.5 محلّلات `SIMD` والأقنعة البتّية والماسحات بلا تفرّع (`simdjson` / `gigatoken` / `simdxml`)

المحلّلات فائقة السرعة (`simdjson`، `gigatoken`، `simdxml`) تصل إلى **غيغابايت/ثانية** لأنها تستبدل التفرّع بايتًا تلو الآخر بمرحلتين: **تصنيف كتل 8/64 بايت إلى أقنعة بتّية (`Bitmasks`)** عبر **SIMD/SWAR**، ثم **الدوران على البتات المضاءة فقط** لبناء **شريط مسطّح صفري النسخ (`Flat Tape`)** بدل شجرة AST مبعثرة على الـ Heap.

## مثال عملي: ماسح SWAR (`u64`) بقناع نصوص بلا تفرّع وشريط مسطّح

```rust
// ✅ المرحلة 1 (SWAR u64): قناع 8-بت يضيء البت i إذا ساوى البايت i القيمة target
fn eq_mask_u64(w: u64, target: u8) -> u8 {
    let x = w ^ (0x0101_0101_0101_0101u64 * u64::from(target));
    let z = x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080;
    (z.wrapping_mul(0x0002_0408_1020_4081) >> 56) as u8 // SWAR movemask
}
fn prefix_xor(mut m: u8) -> u8 { m ^= m << 1; m ^= m << 2; m ^= m << 4; m } // قناع داخل "..."

fn scan_structural(input: &[u8]) -> Vec<(usize, &[u8])> { // شريط Tape صفري النسخ
    let (mut tape, mut in_str) = (Vec::new(), 0u8);
    for (idx, chunk) in input.chunks(8).enumerate() {
        let mut buf = [0u8; 8];
        buf[..chunk.len()].copy_from_slice(chunk); // ذيل آمن < 8 بايت دون نسخ المدخل
        let valid = if chunk.len() == 8 { 0xFF } else { (1u8 << chunk.len()) - 1 };
        let w = u64::from_le_bytes(buf);
        let str_mask = prefix_xor(eq_mask_u64(w, b'"') & valid) ^ in_str;
        in_str = ((str_mask as i8) >> 7) as u8; // ترحيل حالة النص للكتلة التالية بلا تفرّع
        let mut active = (eq_mask_u64(w, b'{') | eq_mask_u64(w, b',')) & valid & !str_mask;
        while active != 0 { // المرحلة 2: القفز للبتات المضاءة فقط بـ trailing_zeros و blsr
            let pos = idx * 8 + active.trailing_zeros() as usize;
            active &= active - 1;
            tape.push((pos, &input[pos..pos + 1])); // شريحة &[u8] صفرية النسخ
        }
    }
    tape
}

fn main() {
    let tape = scan_structural(br#"{"a":"{,}", "b":1}"#);
    assert_eq!(tape, vec![(0, &b"{"[..]), (10, &b","[..])]); // تجاهل "{,}" داخل النص!
    println!("tokens={}", tape.len());
}
```

> **تطبيق عملي وقياس `criterion`:** قارن بين المسح الساذج و `scan_swar` وماسح **AVX2 بكتل 64 بايت (`scan_simd`)** مع قناع التهريب بلا تفرّع في [`scanner.rs`](../examples/level-06-performance/src/scanner.rs) و [`scanner_benchmarks.rs`](../examples/level-06-performance/benches/scanner_benchmarks.rs) — شغّل: `cargo test --manifest-path examples/Cargo.toml -p level-06-performance` و `cargo bench --manifest-path examples/Cargo.toml -p level-06-performance --bench scanner_benchmarks`
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق `eq_mask_u64` و `prefix_xor` و `count_structural_commas` من الصفر في [`ex-06-perf-swar`](../exercises/ex-06-perf-swar/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-perf-swar`.

### خطأ قريب (Near-Miss)

```rust
// ❌ تمرير شريحة ذيل &[u8] مباشرة إلى u64::from_le_bytes دون ضمان طول 8 بايت
fn load_tail(rem: &[u8]) -> u64 { u64::from_le_bytes(rem) } // E0308: expected `[u8; 8]`
fn main() { let _ = load_tail(b"abc"); }
```

**لماذا يفشل؟** `u64::from_le_bytes` يشترط `[u8; 8]` لمنع القراءة خارج الحدود؛ انسخ الذيل (`< 8` بايت) إلى `[0u8; 8]` وقنّعه بـ `valid = (1 << len) - 1` بينما تبقى شرائح `Tape` مستعارةً صفريًا من `&[u8]`.

## الركائز الأربع لمحلّلات SIMD/SWAR السريعة

| الركيزة | الآلية الأساسية | لماذا تتفوق على المحلّل التقليدي؟ |
| --- | --- | --- |
| **1. المرحلة 1 (`SIMD`/`SWAR`)** | تصنيف 64 بايت بـ **AVX2** (جداول Nibble عبر `_mm256_shuffle_epi8` + `movemask`) أو 8 بايت بـ `SWAR` | تلغي فروع `if/match` لكل بايت وتكسر إخفاق توقّع الفروع (`Branch Misprediction`) |
| **2. دوران الأقنعة بلا تفرّع** | `mask.trailing_zeros()` (`tzcnt`) ثم `mask &= mask - 1` (`blsr`) | تكلفة الحلقة تتناسب مع عدد الرموز الهيكلية فقط لا إجمالي البايتات |
| **3. التهريب + قناع النصوص + `Flat Tape`** | حساب سلاسل `\` الزوجية/الفردية بلا تفرّع + `prefix_xor` (`& !str_mask`) ثم `Vec<Token>` متجاور | معالجة `\"` و `\\"` وتجاهل الرموز داخل `"..."` بلا فروع، ومحلية كاش فائقة بدل شجرة AST مبعثرة |
| **4. صفر نسخ والمحاذاة (`&[u8]`)** | شرائح `&input[start..end]` + معالجة الذيل بقناع `valid` أو `loadu` | صفر تخصيصات `String`، وسلامة كاملة للأطوال غير المحاذية لـ 8/32/64 بايت |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا تتفوق كتل 64 بايت (`AVX2`) وقناع التهريب بلا تفرّع على المسح بايتًا تلو الآخر؟** على المدخلات الكبيرة، تُصنّف المرحلة الأولى 64 بايت دفعة واحدة عبر جداول Nibble و `movemask`، ثم تحلّ سلاسل الشرطات المائلة (`\`) الزوجية والفردية و `prefix_xor` بحسابات بتّية خالصة بلا أي تفرّع، ليقفز المعالج بـ `trailing_zeros()` مباشرةً إلى الرموز الهيكلية النشطة فقط.
- **متى يتقلّص المكسب أو ينعكس؟** على المدخلات القصيرة جدًا (`< 64` بايت) تبتلع تكلفة تهيئة المتجهات وتقنيع الذيل الفارق، كما أن الحمولات المزدحمة بالرموز الهيكلية أو التهريبات المتلاحقة تُثقل المرحلة الثانية وتقترب فيها السرعة من الحلقة التقليدية.

## خطأ شائع

> **الخطأ:** حشو الذيل بأصفار `[0u8; 8]` ثم نسيان تقنيع النتائج بـ `& valid` (فتُطابق الأصفار الوهمية أو تفسد حالة `in_str`).
> **التصحيح:** قنّع دائمًا نتائج الذيل بـ `valid = (1u8 << rem.len()) - 1` حتى لا تتسرب أي بتات خارج طول المدخل الفعلي.

## توقّع النتيجة

ما القيمتان اللتان سيتحول إليهما `m` بعد `trailing_zeros()` و `m &= m - 1`؟

```rust
fn main() {
    let mut m: u8 = 0b0010_1000; // البتان 3 و 5 مضاءان
    let first = m.trailing_zeros();
    m &= m - 1;
    println!("first={first}, next={}", m.trailing_zeros());
}
```
<details><summary>تحقق من توقعك</summary>

سيطبع **`first=3, next=5`**؛ `trailing_zeros()` يعطي أدنى بت مضاء (`3`)، ثم `m &= m - 1` يطفئه وحده فتصبح `0b0010_0000` وموضعه التالي `5`.
</details>

## تحدي

اكتب `count_active_commas(chunk: [u8; 8]) -> u32` تعدّ الفواصل `,` **خارج علامات الاقتباس** عبر `prefix_xor` و `count_ones()` بلا تفرّع، واختبرها على `*b"a,\"b,c\","`.

<details><summary>الحل المقترح</summary>

```rust
fn eq_mask(w: u64, b: u8) -> u8 {
    let x = w ^ (0x0101_0101_0101_0101u64 * u64::from(b));
    let z = x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080;
    (z.wrapping_mul(0x0002_0408_1020_4081) >> 56) as u8
}
fn prefix_xor(mut m: u8) -> u8 { m ^= m << 1; m ^= m << 2; m ^= m << 4; m }
fn count_active_commas(chunk: [u8; 8]) -> u32 {
    let w = u64::from_le_bytes(chunk);
    (eq_mask(w, b',') & !prefix_xor(eq_mask(w, b'"'))).count_ones()
}
fn main() { assert_eq!(count_active_commas(*b"a,\"b,c\","), 2); println!("ok"); }
```
</details>

---

- حوّل المسح بايتًا تلو الآخر إلى **أقنعة بتّية (`SIMD`/`SWAR`)** ثم ادُر على البتات المضاءة فقط بـ `trailing_zeros()` و `mask &= mask - 1`.
- صفِّ الرموز داخل النصوص بـ **`prefix_xor`** بلا تفرّع، وخزّن النتيجة في **`Flat Tape`** بشرائح `&[u8]` صفرية النسخ.
- عالج الذيل (`< 8` بايت) بقناع `valid` لضمان السلامة والمحاذاة دون نسخ المدخل الأصلي.

**المصادر:** [simdjson](https://github.com/simdjson/simdjson)، ورقة *Parsing Gigabytes of JSON per Second*، *Bit Twiddling Hacks* (SWAR) | **السابق:** [6.4 المعالجة المتجهية (SIMD)](04-simd-vectorization-and-intrinsics.md) | **التالي:** [7.1 المؤشرات الخام وثوابت السلامة](../level-07-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md)
