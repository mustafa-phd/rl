# 6.4 الاختبار العشوائي (`cargo-fuzz`) والاختبار الخصائصي (Property Testing)

اختبارات الوحدة اليدوية تفحص فقط الحالات التي **خطرت ببالك**؛ بينما **الاختبار العشوائي الموجه بالتغطية (Coverage-Guided Fuzzing — `cargo-fuzz`)** و**الاختبار الخصائصي (Property-Based Testing)** يولّدان ملايين المدخلات العدائية آليًا لاكتشاف حالات `panic!` والفيضان والانهيار وتناقضات الترميز التي تفلت من المراجعة البشرية.

## مثال عملي

```rust
// مثال: اختبار خصائصي (Property Test) لثابت جوهري: decode(encode(x)) == Ok(x)
// مع مولّد حتمي بسيط بـ std فقط (في المشاريع الحقيقية نستخدم `proptest` أو `quickcheck`)
fn encode_u32(v: u32) -> [u8; 4] { v.to_be_bytes() }
fn decode_u32(b: &[u8]) -> Option<u32> {
    let arr: [u8; 4] = b.try_into().ok()?;
    Some(u32::from_be_bytes(arr))
}

// مولّد أعداد شبه عشوائية حتمي (Xorshift64) لاختبار آلاف القيم + القيم الحدية
struct Rng(u64);
impl Rng {
    fn next_u32(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 as u32
    }
}

fn main() {
    let edge_cases = [0u32, 1, u8::MAX as u32, u16::MAX as u32, u32::MAX - 1, u32::MAX];
    let mut rng = Rng(0xDEAD_BEEF_CAFE_BABEu64);

    // 1) خاصية الذهاب والإياب (Round-trip Invariant)
    for v in edge_cases.into_iter().chain((0..10_000).map(|_| rng.next_u32())) {
        let encoded = encode_u32(v);
        assert_eq!(decode_u32(&encoded), Some(v), "فشل الثابت عند {v}");
    }

    // 2) خاصية عدم الانهيار (No-Panic Invariant) على مدخلات مقطوعة أو زائدة
    for len in 0..8usize {
        let buf = vec![0xAAu8; len];
        let _ = decode_u32(&buf); // يجب ألا يسبّب panic أبدًا لأي طول!
    }
    println!("تم اجتياز 10,006 حالة خصائصية بنجاح");
}
```

### هدف `cargo-fuzz` الحقيقي (libFuzzer)

```rust
// [أداة: يتطلب cargo-fuzz + nightly] ملف fuzz/fuzz_targets/parse_frame.rs
// #![no_main]
// use libfuzzer_sys::fuzz_target;
// fuzz_target!(|data: &[u8]| {
//     // أي panic! أو UB (مع ASan) يُحفظ مدخله تلقائيًا كـ Crash Artifact!
//     let _ = my_crate::parse_frame(data);
// });
```

### خطأ قريب (Near-Miss)

```rust
// ❌ دالة اختبار خصائصي/عشوائي تفترض طولًا ثابتًا بمصفوفة [u8; 4] بدل قبول شريحة &[u8] عشوائية
fn fuzz_parser(data: &[u8]) -> u32 {
    u32::from_be_bytes(data) // خطأ ترجمة E0308: متوقع `[u8; 4]` ووُجد `&[u8]`
}

fn main() { let _ = fuzz_parser(&[1, 2]); }
```

**لماذا يفشل؟** مدخلات الـ Fuzzer تأتي دائمًا بأطوال عشوائية `&[u8]` (بما في ذلك الطول `0`)؛ التحويل الآمن عبر `data.try_into().ok()?` يضمن عدم افتراض الطول أبدًا.

## مقارنة: Unit Tests مقابل Property Testing مقابل Fuzzing

| المنهجية | مصدر المدخلات | أقوى ما تكشفه | الأداة في Rust |
| --- | --- | --- | --- |
| **Unit Tests** | أمثلة يكتبها المبرمج | الأخطاء المنطقية المعروفة ومنع التراجع (Regression) | `cargo test` |
| **Property Testing** | مولّد عشوائي + **تصغير آلي (Shrinking)** | كسر الثوابت الرياضية (`decode(encode(x)) == x`) بأصغر مثال فاشل | **`proptest`** / `quickcheck` |
| **Coverage Fuzzing** | محرك LLVM libFuzzer يوجّه الطفرات حسب المسارات الجديدة | `panic!`، فيضان، حلقات لا نهائية، UB في `unsafe`/FFI (مع AddressSanitizer) | **`cargo-fuzz`** (`cargo +nightly fuzz run`) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **ما هو الـ Shrinking في `proptest`؟** إذا فشل الاختبار عند مدخل ضخم طوله 400 بايت، يقوم `proptest` بتقليصه تلقائيًا حتى يجد **أصغر مدخل يُعيد الخطأ** (مثل `[0, 255]`) لتصلاحه في ثوانٍ!
- **دمج Fuzzing مع `arbitrary`:** عند اختبار هياكل معقدة بدل `&[u8]` خام، اشتق **`#[derive(arbitrary::Arbitrary)]`** ليحوّل الـ Fuzzer البايتات العشوائية مباشرةً إلى قيم منظّمة من أنواعك.

## خطأ شائع

> **الخطأ:** كتابة اختبار خصائصي يعيد تطبيق نفس خوارزمية الدالة الأصلية في الاختبار.
> **التصحيح:** لا تُكرّر التنفيذ؛ اختبر **الخصائص المستقلة عن التنفيذ**: الذهاب والإياب (Round-trip)، التكافؤ مع نسخة مرجعية بسيطة (Oracle/Differential Testing)، الثبات عند التكرار (Idempotence)، وعدم الانهيار (`No-Panic`).

## توقّع النتيجة

إذا اختبرت دالة `sort` باختبار خصائصي يتحقق فقط من أن المصفوفة الناتجة "مرتبة تصاعديًا" (`w[0] <= w[1]`)، ما الخطأ الخطير الذي قد يفلت من هذا الاختبار؟

```rust
fn buggy_sort(mut v: Vec<i32>) -> Vec<i32> {
    v.fill(0); // مصفوفة أصفار دائمًا "مرتبة تصاعديًا"!
    v
}

fn main() {
    let out = buggy_sort(vec![3, 1, 2]);
    assert!(out.windows(2).all(|w| w[0] <= w[1]));
    println!("مرتبة ظاهريًا لكنها تالفة: {out:?}");
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`مرتبة ظاهريًا لكنها تالفة: [0, 0, 0]`** ويمر الاختبار الناقص!
لذلك يجب اختبار **ثابتَين معًا**: الترتيب التصاعدي **+ حفظ نفس العناصر بالضبط** (نفس الطول والتكرار / Permutation).

</details>

## تحدي

اكتب دالة تشفير/فك تشفير XOR بسيطة `xor_cipher(data: &[u8], key: u8) -> Vec<u8>`، واكتب اختبارًا خصائصيًا في `main` يتحقق على 1,000 مدخل مولَّد أن: (1) الطول لا يتغير، (2) تطبيق الدالة مرتين بنفس المفتاح يُعيد البيانات الأصلية تمامًا (`Involution`).

<details>
<summary>الحل المقترح</summary>

```rust
fn xor_cipher(data: &[u8], key: u8) -> Vec<u8> {
    data.iter().map(|&b| b ^ key).collect()
}

fn main() {
    let mut seed = 0x1234_5678u64;
    for i in 0..1_000usize {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let key = (seed >> 24) as u8;
        let len = i % 32;
        let input: Vec<u8> = (0..len).map(|j| (seed >> (j % 32)) as u8).collect();
        let enc = xor_cipher(&input, key);
        assert_eq!(enc.len(), input.len());
        assert_eq!(xor_cipher(&enc, key), input);
    }
    println!("1000 property checks passed");
}
```

</details>

---

- `cargo-fuzz` يكتشف الانهيارات و `panic!` و UB على مدخلات غير موثوقة عبر التوجيه بالتغطية (Coverage-Guided).
- `proptest` يثبت الثوابت الرياضية (Round-trip / Idempotence / Oracle) ويصغّر المثال الفاشل تلقائيًا (Shrinking).
- لا تكتفِ بخاصية واحدة ضعيفة — اختبر معًا الترتيب/الصحة وحفظ البيانات وعدم الانهيار.

**المصادر:** The Rust Fuzz Book، `proptest` Book، High Assurance Rust | **التالي:** [7.1 البرمجة بدون مكتبة قياسية (#![no_std])](../level-07-os-nostd-and-verification/01-no-std-and-core.md)
