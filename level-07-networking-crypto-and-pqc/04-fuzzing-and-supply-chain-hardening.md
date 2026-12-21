# 7.4 الاختبار العشوائي (`cargo-fuzz`) وتحصين سلسلة التوريد (`cargo-audit`/`cargo-deny`/`cargo-vet`)

حتى الكود الآمن 100% من أخطاء الذاكرة (`Safe Rust`) قد يحتوي على **انهيارات (`panic!`)** أو **حلقات لا نهائية** أمام مدخلات شبكة خبيثة أو **تبعية مصابة بثغرة أمنية أو شيفرة مخترَقة**؛ لذلك يجمع مهندس الأمن بين **الاختبار العشوائي الموجَّه بالتغطية (`cargo-fuzz`)** لكشف حالات الانهيار، و**تحصين سلسلة التوريد والبناء القابل لإعادة الإنتاج** (`Cargo.lock`, `cargo-audit`, `cargo-deny`, **`cargo-vet`**, **Reproducible Builds**, و `#![forbid(unsafe_code)]`).

## مثال عملي: محلّل محصَّن بـ `#![forbid(unsafe_code)]` قابل للـ Fuzzing بلا `panic!`

```rust
#![forbid(unsafe_code)] // يمنع أي كتلة unsafe داخل الحزمة كلها وقت الترجمة

// دالة تحليل مصمَّمة لتحمّل ملايين المدخلات العشوائية من cargo-fuzz دون أي panic!
fn parse_tlv(input: &[u8]) -> Option<(u8, &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&len_byte, body) = rest.split_first()?;
    let len = len_byte as usize;
    let (value, _) = body.split_at_checked(len)?;
    Some((tag, value))
}

fn main() {
    // محاكاة عينات حدودية (Corpus) مشابهة لما يولّده libFuzzer
    for sample in [&[][..], &[1], &[1, 255, 0], &[0x0A, 2, 0xCA, 0xFE]] {
        let _ = parse_tlv(sample); // لا ينهار أبدًا!
    }
    assert_eq!(parse_tlv(&[0x0A, 2, 0xCA, 0xFE]), Some((0x0A, &[0xCA, 0xFE][..])));
    println!("fuzz-ready parser verified");
}
```

### هدف Fuzzing حقيقي (`cargo-fuzz`) + أوامر تدقيق سلسلة التوريد

```rust
// [أداة: يتطلب cargo-fuzz (libFuzzer) على nightly]
// #![no_main]
// use libfuzzer_sys::fuzz_target;
//
// fuzz_target!(|data: &[u8]| {
//     // يضخ libFuzzer ملايين البايتات الموجَّهة بالتغطية (Coverage-Guided)
//     // أي panic! أو Out-of-Memory أو timeout يُحفظ فورًا كملف Crash قابل لإعادة الإنتاج!
//     let _ = my_crate::parse_tlv(data);
// });
```

```bash
# 1) تدقيق الثغرات (RustSec) + السياسات والتراخيص + سلسلة المراجعة البشرية (cargo-vet):
cargo audit                  # يفحص Cargo.lock مقابل RustSec Advisory Database
cargo deny check advisories bans licenses sources
cargo vet                    # يثبت أن كل تبعية (أو فرق التحديث) دُقّقت بشريًا من فريقك أو جهة موثوقة (Mozilla/Google)

# 2) بناء قابل لإعادة الإنتاج (Reproducible Build): نفس الكود => نفس بصمة SHA-256 بالبايت!
SOURCE_DATE_EPOCH=1700000000 \
RUSTFLAGS="--remap-path-prefix=$HOME=/build --remap-path-prefix=$PWD=/src" \
cargo build --release --locked
sha256sum target/release/my_app
```

### خطأ قريب (Near-Miss)

```rust
#![forbid(unsafe_code)]

fn main() {
    let x = 42;
    let p = &x as *const i32;
    // ❌ محاولة استخدام unsafe داخل حزمة محصَّنة بـ #![forbid(unsafe_code)]
    let _v = unsafe { *p }; // خطأ ترجمة: usage of an `unsafe` block (forbidden!)
}
```

**لماذا يفشل؟** السمة **`#![forbid(unsafe_code)]`** أقوى من `#[deny]`؛ فهي تمنع حتى كتابة `#[allow(unsafe_code)]` لتجاوزها، مما يضمن في المراجعة الأمنية أن الحزمة بأكملها خالية من `unsafe`.

## مقارنة أدوات الاختبار العشوائي وتحصين سلسلة التوريد

| الأداة / الضابط | ماذا تحمي منه؟ | متى تُشغَّل؟ |
| --- | --- | --- |
| **`cargo-fuzz` (libFuzzer)** | انهيارات (`panic!`)، DoS، واستنزاف الذاكرة في محلّلات الشبكة والملفات | باستمرار في CI/Nightly مع حفظ **Corpus** الحالات المكتشفة |
| **`cargo-audit` (RustSec)** | ثغرات CVE وتبعيات مسحوبة (Yanked) أو غير مصانة | في كل PR وجدولة يومية عبر `Cargo.lock` |
| **`cargo-deny`** | تبعيات مكررة، تراخيص محظورة، ومصادر غير موثوقة (`git` عشوائي) | بوابة إلزامية في CI قبل الدمج |
| **`cargo-vet`** | هجمات حقن تبعيات خبيثة (Malicious Crate Updates) غير مسجَّلة بعد في CVE | في كل إضافة أو ترقية تبعية (مراجعة الفروق `cargo vet diff`) |
| **Reproducible Builds** | تلاعب الخادم الباني بالثنائي التنفيذي (Compromised CI/Build Server) | عند إصدار النسخ: `--locked` + `--remap-path-prefix` + مطابقة SHA-256 |
| **`overflow-checks = true` في `release`** | فيضان الأعداد الصامت (Silent Wrap-around) في الإنتاج | في الأنظمة الأمنية والمالية بتكلفة أداء ضئيلة جدًا (~1–2%) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا ينجح Coverage-Guided Fuzzing أينما تفشل الاختبارات اليدوية؟** لأنه يراقب مسارات الفروع (`branches`) التي لم تُزَر بعد في الكود التنفيذي، ويُحوّر المدخلات تلقائيًا لاختراق شروط عميقة مثل `if hdr[0] == 0xDE && hdr[1] == 0xAD` خلال ثوانٍ!
- **تذكر حدود `#![forbid(unsafe_code)]`:** هذه السمة تحمي حزمتك أنت فقط؛ تبعياتك الخارجية في `Cargo.toml` قد تحتوي على `unsafe` — لذلك راقبها بأدوات مثل **`cargo-geiger`** وقلّل شجرة التبعيات.

## خطأ شائع

> **الخطأ:** تشغيل `cargo-fuzz` مرة واحدة لـ 5 ثوانٍ ثم حذف مجلد `corpus/`، أو نسيان وضع `Cargo.lock` في Git لتطبيق إنتاجي.
> **التصحيح:** احتفظ بمجلد **Corpus** (وبالمدخلات التي سبّبت أعطالًا سابقة كاختبارات تراجع Regression Tests)؛ واحفظ `Cargo.lock` في مستودع التطبيق لتضمن أن ما فحصه `cargo-audit` هو بالضبط ما يُبنى في الإنتاج.

## توقّع النتيجة

ماذا يحدث لو استبدلنا `body.split_at_checked(len)?` بـ `&body[..len]` في `parse_tlv` وأرسل المهاجم البايتات `[0x01, 200, 0xAA]`؟

```rust
fn safe_slice(body: &[u8], len: usize) -> Option<&[u8]> {
    body.get(..len) // آمن تمامًا بدل &body[..len]
}

fn main() {
    println!("{:?}", safe_slice(&[0xAA], 200));
}
```

<details>
<summary>تحقق من توقعك</summary>

مع `&body[..len]` سينهار البرنامج فورًا بـ **`panic! (index out of bounds)`** (ثغرة DoS فورية يكتشفها `cargo-fuzz` في أول ملي ثانية!)؛ أما مع `body.get(..len)` أو `split_at_checked(len)` فسيطبع **`None`** بأمان تام.

</details>

## تحدي

اكتب دالة `parse_frame_safe(raw: &[u8]) -> Option<(u16, &[u8])>` محصّنة بـ `#![forbid(unsafe_code)]` تقرأ أول بايتين كطول Big-Endian (`u16`) ثم تقتطع حمولة بهذا الطول بأمان دون `panic!` وتعيد `(len, payload)` (وترفض أي حمولة تتجاوز سقف 1024 بايت لمنع DoS)، واختبرها على 3 حالات حدية (فارغة، مقطوعة، وصحيحة).

<details>
<summary>الحل المقترح</summary>

```rust
#![forbid(unsafe_code)]

fn parse_frame_safe(raw: &[u8]) -> Option<(u16, &[u8])> {
    let (hdr, rest) = raw.split_at_checked(2)?;
    let len = u16::from_be_bytes([hdr[0], hdr[1]]);
    if len > 1024 { return None; } // سقف أمان ضد DoS
    let (payload, _) = rest.split_at_checked(len as usize)?;
    Some((len, payload))
}

fn main() {
    assert_eq!(parse_frame_safe(&[]), None);
    assert_eq!(parse_frame_safe(&[0x00, 0x05, 1, 2]), None);
    assert_eq!(parse_frame_safe(&[0x00, 0x02, 0xAA, 0xBB]), Some((2, &[0xAA, 0xBB][..])));
    println!("hardened frame parser ok");
}
```

</details>

---

- شغّل **`cargo-fuzz`** على كل محلّل يستقبل بايتات غير موثوقة واحتفظ بالـ Corpus واختبارات التراجع.
- حصّن سلسلة التوريد بـ `Cargo.lock` + **`cargo-audit`** + **`cargo-deny`** + **`cargo-vet`**، وأنتج **بناءات قابلة لإعادة الإنتاج** (`--locked` و `--remap-path-prefix`)، واضبط **`overflow-checks = true`** في `release`.
- استخدم **`#![forbid(unsafe_code)]`** في حزم النواة الآمنة وتجنب الفهرسة المباشرة `slice[i]` لصالح `.get()` و `split_at_checked()`.

**المصادر:** The Rust Fuzz Book، High Assurance Rust، RustSec Advisory Database، توثيق `cargo-deny` و `cargo-vet` و Reproducible Builds | **التالي:** [7.5 محلّلات الصيغ الثنائية المحصَّنة (`ELF`/`PE`) وآلات البايت كود الآمنة](05-hardened-binary-parsers-and-bytecode-vms.md)
