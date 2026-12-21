# 11.1 الاختبار الخصائصي (`Property-Based Testing` مع `proptest`)

الاختبار التقليدي يتحقق من مثال واحد اخترته أنت (`encode(5) == ...`)؛ أما **الاختبار الخصائصي (Property-Based Testing)** عبر **`proptest`** فيتحقق من **قاعدة رياضية عامة (Invariant / Property)** عبر مئات أو آلاف المدخلات العشوائية المولَّدة باستراتيجيات ذكية، وعند اكتشاف فشل يُقلّصه تلقائيًا (**Shrinking**) إلى **أصغر مثال مضاد** يكشف العلة فورًا!

## مثال عملي: التحقق من خاصية الرحلة الكاملة (Roundtrip) والاتساق (Idempotence)

```rust
// ترميز وفك ترميز بسيط لرقم u32 إلى 4 بايتات Big-Endian
fn encode_u32(v: u32) -> [u8; 4] { v.to_be_bytes() }
fn decode_u32(b: [u8; 4]) -> u32 { u32::from_be_bytes(b) }

// دالة تطبيع (Idempotent): تطبيقها مرتين يعطي نفس نتيجة تطبيقها مرة واحدة
fn normalize_spaces(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn main() {
    // 1) خاصية Roundtrip: decode(encode(x)) == x لكل القيم المختبرة
    for x in [0u32, 1, 42, 0xDEAD_BEEF, u32::MAX] {
        assert_eq!(decode_u32(encode_u32(x)), x);
    }

    // 2) خاصية Idempotence: f(f(x)) == f(x)
    for sample in ["  rust   lang ", "\thello\t\tworld\n", ""] {
        let once = normalize_spaces(sample);
        let twice = normalize_spaces(&once);
        assert_eq!(once, twice);
    }
    println!("roundtrip & idempotence properties verified");
}
```

### اختبار خصائصي حقيقي بـ `proptest!` مع التوليد والتقليص التلقائي (Shrinking)

```rust
// [خارجي: يتطلب حزمة proptest في dev-dependencies]
// use proptest::prelude::*;
//
// proptest! {
//     // يولّد proptest تلقائيًا 256 حالة من كل قيم u32 (بما فيها 0 و u32::MAX)
//     // وإذا فشل عند x = 948123، يُقلّصه (Shrink) تلقائيًا حتى أصغر قيمة فاشلة (مثل x = 1)!
//     #[test]
//     fn roundtrip_any_u32(x in any::<u32>()) {
//         prop_assert_eq!(decode_u32(encode_u32(x)), x);
//     }
//
//     // استراتيجية مخصصة (Regex Strategy) لتوليد نصوص متنوعة واختبار Idempotence
//     #[test]
//     fn normalize_is_idempotent(s in "[a-z \\t]{0,32}") {
//         let once = normalize_spaces(&s);
//         prop_assert_eq!(normalize_spaces(&once), once);
//     }
// }
```

> **تطبيق عملي قابل للتشغيل:** جرّب اختبارات `proptest!` الحقيقية (بما فيها `encode_u32`/`decode_u32` و `normalize_spaces` و `rle_encode` و `RingBuffer`) في [`src/lib.rs`](../examples/level-11-verification/src/lib.rs) ضمن حزمة [`level-11-verification`](../examples/level-11-verification/) عبر:
> `cargo test --manifest-path examples/Cargo.toml -p level-11-verification`

### خطأ قريب (Near-Miss)

```rust
// ❌ [runtime] خلط ترتيب البايتات يكسر خاصية Roundtrip؛ ينجح الصفر ويفشل أصغر مثال مضاد (1)
fn encode_u32(v: u32) -> [u8; 4] { v.to_be_bytes() }
fn decode_u32_buggy(b: [u8; 4]) -> u32 { u32::from_le_bytes(b) } // خطأ: Little-Endian بدل Big-Endian!

fn main() {
    assert_eq!(decode_u32_buggy(encode_u32(0)), 0); // مثال ساذج ينجح لأن [0, 0, 0, 0] متماثل!
    assert_eq!(decode_u32_buggy(encode_u32(1)), 1); // يفشل وقت التشغيل: يعيد 16_777_216 بدل 1
}
```

**لماذا يفشل؟** المزج بين `to_be_bytes` و `from_le_bytes` يكسر خاصية الرحلة الكاملة (`decode(encode(x)) == x`). الاختبار الساذج عند `0` ينجح لأن بايتاته متماثلة، لكن `proptest` يكتشف الكسر فورًا ويُقلّص أي مدخل فاشل إلى أصغر مثال مضاد **`1`** (الذي يُفك ترميزه إلى `0x0100_0000`).

## أشهر 4 خصائص رياضية تصمم بها اختبارات `proptest`

| اسم الخاصية | الصيغة الرياضية | مثال عملي حقيقي |
| --- | --- | --- |
| **Roundtrip (الرحلة الكاملة)** | `decode(encode(x)) == x` | المحلّلات، التشفير/فك التشفير، الضغط، التسلسل (`serde`) |
| **Idempotence (عدم التغير بالتكرار)** | `f(f(x)) == f(x)` | التطبيع، الترتيب (`sort`), تنسيق النصوص، إزالة التكرار |
| **Oracle / Differential (المرجع القياسي)** | `fast_impl(x) == naive_impl(x)` | مقارنة خوارزمية سريعة (SIMD / Lock-Free) بنسخة بسيطة مؤكدة |
| **Invariant Preservation (حفظ الثوابت)** | `len(sorted(v)) == len(v)` و `is_sorted` | هياكل البيانات (الأشجار، الطوابير الحلقية، المخصصات) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **ما قوة التقليص (Shrinking) في `proptest`؟** تخيّل أن مولّدًا عشوائيًا وجد خللًا في متجه من 80 عنصرًا؛ بدل أن تضيع ساعة في تصحيحه، يُجرّب `proptest` حذف العناصر وتصغير الأرقام حتى يسلمك أصغر مثال فاشل (مثل `vec![0, u32::MAX]`) مع حفظ البذرة في ملف `proptest-regressions/`!
- **أين يتوقف `proptest`؟** هو اختبار عشوائي إحصائي (عادة 256–10,000 حالة)؛ لا **يُبرهن** استحالة وجود علة عند قيمة نادرة جدًا مثل `x == 0x1234_5678`. للبرهان الشامل على **كل** القيم الممكنة ننتقل إلى **Kani** في الدرس التالي!

## خطأ شائع

> **الخطأ:** كتابة خاصية تُعيد تنفيذ نفس كود الدالة داخل الاختبار (`assert_eq!(add(a, b), a + b)`).
> **التصحيح:** إعادة كتابة نفس المنطق لا تكتشف أخطاء التصميم؛ اختبر **خصائص مستقلة** مثل التبديلية (`add(a,b) == add(b,a)`), أو Roundtrip، أو مقارنة تنفيذ سريع بمرجع بسيط (**Oracle**).

## توقّع النتيجة

ما الخاصية التي تتحقق منها هذه الدالة على خوارزمية ترتيب `sort`؟

```rust
fn check_sort_properties(orig: &[i32], sorted: &[i32]) -> bool {
    let same_len = orig.len() == sorted.len();
    let ordered = sorted.windows(2).all(|w| w[0] <= w[1]);
    same_len && ordered
}

fn main() {
    let orig = [3, 1, 2];
    let mut s = orig;
    s.sort();
    println!("valid={}", check_sort_properties(&orig, &s));
}
```

<details>
<summary>تحقق من توقعك</summary>

ستطبع **`valid=true`** — وتختبر خاصيتي حفظ الطول والترتيب التصاعدي؛ لكنها وحدها لا تكفي كليًا (لأن `[1, 1, 1]` يمرّ منها!)، لذا نضيف خاصية ثالثة: أن `sorted` هي **تبديلة (Permutation)** لنفس عناصر `orig`!

</details>

## تحدي

اكتب دالة `rle_encode(s: &[u8]) -> Vec<(u8, u8)>` (ترميز طول التكرار Run-Length Encoding لكتل حتى 255) ودالة `rle_decode(enc: &[(u8, u8)]) -> Vec<u8>`، ثم اختبر خاصية **Roundtrip** (`rle_decode(&rle_encode(x)) == x`) على 4 عينات مختلفة تشمل الشريحة الفارغة وعنصرًا واحدًا وتكرارًا متتاليًا.

<details>
<summary>الحل المقترح</summary>

```rust
fn rle_encode(input: &[u8]) -> Vec<(u8, u8)> {
    let mut out = Vec::new();
    for &b in input {
        match out.last_mut() {
            Some((val, cnt)) if *val == b && *cnt < u8::MAX => *cnt += 1,
            _ => out.push((b, 1)),
        }
    }
    out
}

fn rle_decode(enc: &[(u8, u8)]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(val, cnt) in enc {
        for _ in 0..cnt { out.push(val); }
    }
    out
}

fn main() {
    for sample in [&[][..], &[7], &[1, 1, 1, 2, 2, 3], &[9, 8, 9, 8]] {
        assert_eq!(rle_decode(&rle_encode(sample)), sample);
    }
    println!("RLE roundtrip property ok");
}
```

</details>

---

- الاختبار الخصائصي (`proptest`) يختبر **قواعد رياضية عامة** (Roundtrip، Idempotence، Oracle، Invariants) بدل أمثلة يدوية مفردة.
- **التقليص (Shrinking)** يُحوّل أي فشل عشوائي معقد إلى أصغر مثال مضاد قابل للتشخيص فورًا.
- `proptest` جسر عملي ممتاز نحو التحقق الصوري، لكنه لا يضمن تغطية 100% من فضاء المدخلات كما يفعل **Kani**.

**المصادر:** توثيق `proptest` (Proptest Book)، High Assurance Rust، Effective Rust | **السابق:** [10.5 أمن سلسلة التوريد المتقدم والمراقبة الموزَّعة](../level-10-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md) | **التالي:** [11.2 فحص النماذج المحدود بـ **Kani** (`Bounded Model Checking`)](02-bounded-model-checking-kani.md)
