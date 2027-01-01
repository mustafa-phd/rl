# 9.4 الاختبار العشوائي (`cargo-fuzz`) وتحصين سلسلة التوريد (`cargo-audit`/`cargo-deny`/`cargo-vet`)

أمان الذاكرة في `Safe Rust` **لا يمنع الانهيارات (`panic!`)** ولا **استنزاف المعالج والذاكرة (`DoS` — Denial of Service)** أمام مدخلات شبكة خبيثة، ولا يمنع **تنفيذ شيفرة خبيثة وقت الترجمة** عبر تبعية مخترَقة في `build.rs` أو `proc-macro`.

لذلك يجمع مهندس الأمن بين **الاختبار العشوائي الموجَّه بالتغطية (`Coverage-Guided Fuzzing`)** عبر `cargo-fuzz` و `AFL++`، وبين **نظافة سلسلة التوريد وقت البناء** (`--locked`، `cargo-audit`، `cargo-deny`، `cargo-vet`، والبناء القابل لإعادة الإنتاج).

**خريطة الدرس:** اختبار محلّل ثنائي بلا `panic!` ← الاختبار الموجَّه بالتغطية (`libFuzzer` و `AFL++`) ← الاختبار الواعي بالبنية (`Arbitrary`) ← الاختبار التفاضلي وتقليص مجموعة الاختبار (`Corpus`) ← تهديد `build.rs` وبوابات سلسلة التوريد ← ملحق التحصين الإنتاجي.

## نظرة أولى عملية: اختبار محلّل ثنائي على مدخلات خبيثة بلا انهيار

**المشكلة:** كيف تضمن ألّا ينهار محلّل **سجلات النوع-الطول-القيمة (`TLV` — Type-Length-Value)** بـ `panic!` مهما كانت البايتات الواردة من الشبكة فارغة أو مبتورة؟

**التشبيه:** محلّل محصَّن بـ **`#![forbid(unsafe_code)]`** (سمة تمنع أي `unsafe` في الحزمة بأكملها) مع `split_first` و `split_at_checked` يشبه **جهاز فرز عملات يرفض أي عملة مشوّهة بهدوء إلى درج الرفض (`None`) بدل أن تتوقف الآلة بالكامل (`panic!`)**؛ ويتوقف التشبيه عند الأخطاء المنطقية الصامتة التي لا تُطلق `panic!`، وهناك نحتاج الاختبار التفاضلي.

```rust
#![forbid(unsafe_code)]

fn parse_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&len, body) = rest.split_first()?;
    let (val, tail) = body.split_at_checked(usize::from(len))?;
    Some((tag, val, tail))
}

fn main() {
    let samples: [&[u8]; 4] = [&[], &[1, 200, 0xAA], &[1, 0], &[0x0A, 2, 0xCA, 0xFE]];
    let ok = samples.iter().filter(|sample| parse_tlv(sample).is_some()).count();
    println!("tested={}, parsed_ok={}, panics=0", samples.len(), ok);
    // tested=4, parsed_ok=2, panics=0
}
```

**لماذا لا ينهار المحلّل على المدخلات العشوائية؟** تعيد `split_first()?` و`split_at_checked(usize::from(len))?` القيمة `None` فورًا على المدخلات الفارغة أو المبتورة أو ذات الطول المبالغ فيه (`200`) بلا نسخ وبلا `panic!`.

---

## 1. الاختبار العشوائي الموجَّه بالتغطية (`libFuzzer` و `AFL++`)

**المشكلة:** الاختبار العشوائي الأعمى (`Black-Box`) يعجز عن اختراق شرط بسيط مثل `if hdr == 0xDEAD_BEEF` لأن احتمال تخمينه $1/2^{32}$.

**التشبيه:** **الاختبار العشوائي الموجَّه بالتغطية (`Coverage-Guided Fuzzing`)** يشبه **لعبة «بارد/حار» داخل متاهة**: يحقن المترجم عبر `LLVM SanitizerCoverage` خريطة تغطية حواف (`Edge-Coverage Bitmap`) و**جدول المقارنات الأخيرة (`TORC` — Table of Recent Compares)**، فكلما فتح مدخل فرعًا جديدًا يحفظه الفاحص ويبني عليه.

ويتوقف التشبيه عندما يستهلك الفاحص وقته في ترويسات مرفوضة مبكرًا دون قاموس أو بنية.

- **`cargo-fuzz` / `libFuzzer`:** يفعّل `trace-cmp` (`TORC`) افتراضيًا، ومع `-use_value_profile=1` يكافئ التقدّم بتًّا فبتًّا ليخترق شرط `32-bit` في ثوانٍ.
- **`AFL++` (`cargo-afl`):** يعمل على Rust المستقر (`rustc 1.100.1+`) بـ **خادم الاستنساخ (`Forkserver`)** و**الوضع المستمر (`Persistent Mode` — `afl::fuzz!`)** عبر `cargo afl build` و `cargo afl fuzz` لعشرات آلاف التنفيذات بالثانية، مع التوزيع متعدد النوى (`-M`/`-S`) وتقليص العينات عبر `cargo afl cmin` و `tmin`.
- **القواميس (`-dict=`) و `cmin`/`tmin`:** تحقن القواميس رموز البروتوكول (`"\x7fELF"`، `"GET "`)؛ ويقلّص `cmin` مجموعة المدخلات (**`Corpus`**) بينما يقلّص `tmin` ملف عطل واحد لأصغر مدخل يُحوَّل إلى اختبار تراجع دائم.

```rust
// [أداة: يتطلب cargo-fuzz (libFuzzer) على nightly — هدف بايتات خام &[u8]]
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // يضخ libFuzzer ملايين البايتات الموجَّهة بالتغطية لاختبار محلّل الصيغة نفسه
    // أي panic! أو OOM (نفاد الذاكرة) أو timeout (مهلة) يُحفظ تحت fuzz/artifacts/ كعطل
    let _ = my_crate::parse_tlv(data);
});
```

**كيف يلتقط `libFuzzer` الأعطال ويحفظها؟** تلغي `#![no_main]` نقطة الدخول القياسية ليديرها `libFuzzer` ويمرّر كل عينة عبر `fuzz_target!` إلى `parse_tlv`، فيُحفظ أي انهيار تلقائيًا تحت `fuzz/artifacts/` لتقليصه بـ `tmin` وتحويله لاختبار `#[test]`.

---

## 2. الاختبار الواعي بالبنية (`Structure-Aware Fuzzing` بـ `Arbitrary`)

**المشكلة:** في البروتوكولات المعقدة (مثل **شجرة النحو `AST` — Abstract Syntax Tree** أو آلات حالة طبقة النقل)، يضيع `99%` من الفحص الخام عند التوقيع السحري (`Magic Bytes`) والأعلام.

**التشبيه:** حزمة **`arbitrary`** تشبه **مترجمًا يحوّل تيار البايتات العشوائية إلى استمارات مكتملة الحقول (`struct`/`enum`)**: فيصل الفاحص مباشرةً إلى أعماق آلة الحالة بدل التوقف عند بوابة الاستقبال؛ ويتوقف التشبيه لأنك تظل بحاجة لهدف `&[u8]` خام مستقل لاختبار محلّل البايتات نفسه.

```rust
// [خارجي: يتطلب حزمة arbitrary — تنفيذ يدوي لـ Arbitrary<'a> بلا نسخ]
use arbitrary::{Arbitrary, Result as ArbResult, Unstructured};
#[derive(Debug)]
pub struct BoundedFrameSpec<'a> {
    pub flags: u8,
    pub payload: &'a [u8],
}
impl<'a> Arbitrary<'a> for BoundedFrameSpec<'a> {
    fn arbitrary(unstructured: &mut Unstructured<'a>) -> ArbResult<Self> {
        let flags = unstructured.arbitrary::<u8>()? & 0x0F; // تصفية البتّات المحجوزة
        let max_len = unstructured.len().min(1024);
        let len = unstructured.int_in_range(0..=max_len)?;
        Ok(Self { flags, payload: unstructured.bytes(len)? }) // استعارة &'a [u8] بلا نسخ!
    }
}
```

**لماذا يُصفّي القناع `& 0x0F` الأعلام أثناء التوليد؟** حتى يصل الفاحص إلى المنطق العميق بدل الرفض المبكر؛ ويربط `Arbitrary<'a>` الشريحة بمخزن `Unstructured<'a>` بصفر تخصيص مع تقييد الطول بـ `unstructured.len().min(1024)` (راجع [`examples/level-09-fuzz/src/framing.rs`](../examples/level-09-fuzz/src/framing.rs)).

---

## مثال عملي: الاختبار التفاضلي (`Differential Fuzzing` مع المحلّل المرجعي)

**المشكلة:** أخطر ثغرات المحلّلات لا تُطلق `panic!` بل تنتج **خطأً منطقيًا صامتًا** (مثل قبول إطار فاسد أو حساب طول خاطئ).

**التشبيه:** **الاختبار التفاضلي (`Differential Fuzzing`)** يشبه **ميزانًا بكفتين**: تضع المدخل نفسه في محلّل إنتاجي سريع وفي **محلّل مرجعي بسيط جدًا (`Reference Oracle`)**، وأي اختلاف بين الكفتين يكشف ثغرة صامتة فورًا؛ ويتوقف التشبيه إذا اشترك التنفيذان في الخطأ نفسه في فهم المواصفة (**`Common-Mode Bug`**).

```rust
#![forbid(unsafe_code)]
fn parse_tlv_fast(input: &[u8]) -> Option<(u8, &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&len, body) = rest.split_first()?;
    Some((tag, body.split_at_checked(usize::from(len))?.0))
}
fn parse_tlv_oracle(input: &[u8]) -> Option<(u8, Vec<u8>)> {
    let end = 2usize.checked_add(usize::from(*input.get(1)?))?;
    Some((input[0], input.get(2..end)?.to_vec()))
}
for sample in [&[][..], &[1], &[1, 0], &[1, 255, 0], &[0x0A, 2, 0xCA, 0xFE]] {
    assert_eq!(
        parse_tlv_fast(sample).map(|(tag, val)| (tag, val.to_vec())),
        parse_tlv_oracle(sample),
    );
}
println!("differential oracle matched 5 boundary samples");
// differential oracle matched 5 boundary samples
```

**كيف يكشف الاختبار التفاضلي الأخطاء المنطقية الصامتة؟** يقارن المقطع سجلًا واحدًا بين `parse_tlv_fast` صفري النسخ والمرجع البسيط `parse_tlv_oracle` المحمي بـ `2usize.checked_add(...)` عبر `assert_eq!` للتأكد من تطابق النتيجة على جميع حالات الحدود.

وعند التوسّع لتحليل تيار متعدد السجلات في مختبر البداية [`ex-09-constant-time/src/fuzzing.rs`](../exercises/ex-09-constant-time/src/fuzzing.rs)، يُضاف سقف السجلات `MAX_TLV_RECORDS` قبل قراءة كل سجل جديد لمنع استنزاف الذاكرة.

تجد تطبيقًا تفاضليًا مماثلًا على ملايين العينات في [`oracles_elf64.rs`](../examples/level-09-fuzz/src/binary_vm/oracles_elf64.rs).

| المعيار | بايتات خام (`\|data: &[u8]\|`) | واعٍ بالبنية (`Arbitrary`) | تفاضلي (`Differential`) |
| --- | --- | --- | --- |
| **الميزة الفارقة** | يختبر كل بايت في التحليل وفك التشفير مباشرة | يحوّل البايتات إلى أنواع Rust صالحة لمنطق آلات الحالة | يقارن تنفيذين لكشف الأخطاء المنطقية الصامتة بلا `panic!` |
| **متى يتوقف عن النفع؟** | يتعثر عند `Checksum` دون قاموس أو `Arbitrary` | يتجاوز طبقة التحليل الخام | يعجز أمام أخطاء فهم المواصفة المشتركة (`Common-Mode`) |

- **تطبيق في [`examples/level-09-fuzz`](../examples/level-09-fuzz/):** راجع `framing.rs` و`aead.rs`؛ حيث تحقّق `fuzz_nonce_sequence` و`fuzz_aead_open` ميزانية **`AllocDelta::ZERO`** بينما يلتزم `fuzz_aead_roundtrip_mutation` و`fuzz_directional_and_in_place_aead` بـ **`AllocDelta::new(2, 0)`** في [`tests/allocation_budgets.rs`](../examples/level-09-fuzz/tests/allocation_budgets.rs).
- **تغطية بقية الأهداف:** راجع `pqc.rs` و`tokens.rs` و`binary_vm/` عبر `cargo test --locked --manifest-path examples/Cargo.toml -p level-09-fuzz`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `fuzz_parse_tlv` في [`ex-09-constant-time/src/fuzzing.rs`](../exercises/ex-09-constant-time/src/fuzzing.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

---

## 3. نموذج تهديد سلسلة التوريد وطبقات الدفاع الآلي (`Defense-in-Depth`)

**المشكلة:** تنفيذ `cargo check` أو `cargo build` ليس آمنًا على تبعية غير موثوقة؛ إذ ينفّذ `build.rs` أو `proc-macro` شيفرة اعتباطية بصلاحياتك على خادم **التكامل المستمر (`CI` — Continuous Integration)**.

**التشبيه:** بناء مشروع غير موثوق بـ `cargo check` يشبه **استدعاء مقاول مجهول لتركيب قفل وإعطائه مفتاح الخزنة مسبقًا**: يستطيع سكربت `build.rs` خبيث قراءة `~/.ssh` أو `CARGO_REGISTRY_TOKEN` أو حقن باب خلفي داخل **مجلد مخرجات البناء المؤقت (`OUT_DIR` — متغير بيئة يمرّره Cargo إلى `build.rs`)**.

لذلك نبني أربع بوابات دفاع: `Cargo.lock --locked`، و `cargo-audit` للثغرات المعروفة (**`CVE`** — *Common Vulnerabilities and Exposures*)، و `cargo-deny` للسياسات، و `cargo-vet` للمراجعة البشرية الاستباقية.

ويتوقف التشبيه بعد انتهاء البناء، حيث تتولى **قائمة مكونات البرمجيات (`SBOM` — Software Bill of Materials)** وإثباتات **مستويات أمان سلسلة التوريد (`SLSA` — Supply-chain Levels for Software Artifacts)** و `Sigstore` في [الدرس 11.5](../level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md) مرحلة ما بعد البناء.

- **حدود الملكية:** يغطّي هذا الدرس (`9.4`) الاختبار العشوائي ونظافة سلسلة التوريد **أثناء التطوير والبناء**.
- **ترابط الاختبار وفحص الذاكرة:** يكمّل [3.3](../level-03-tooling-errors-testing-macros/03-testing-and-documentation.md) و [3.6](../level-03-tooling-errors-testing-macros/06-publishing-crates-and-semver.md) و [7.5 فاحصات الذاكرة والخيوط](../level-07-unsafe-ffi-and-miri/05-sanitizers-tracing-and-core-dumps.md).
- **ترابط التحقّق وما بعد البناء:** يمهّد لـ [12.1 `proptest`](../level-12-formal-verification-and-capstone/01-property-based-testing-proptest.md) و [11.5 `SBOM`/`SLSA`](../level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md).

| الأداة / الضابط | ماذا تحمي منه بدقة؟ | آلية العمل ومتى تُشغَّل؟ |
| --- | --- | --- |
| **`Cargo.lock` + `--locked`** | ترقية صامتة لتبعية مخترَقة بين التطوير والإنتاج | احفظ `Cargo.lock` في Git وألزم `CI` بـ `cargo build --locked` (أو `--frozen`). |
| **`cargo-audit` (RustSec)** | ثغرات `CVE` المعروفة والحزم المسحوبة (`Yanked`) | يفحص `Cargo.lock` مقابل قاعدة **RustSec** في كل طلب دمج (`PR`) ويوميًا. |
| **`cargo-deny`** | تبعيات مكررة، تراخيص محظورة، ومصادر غير موثوقة | 4 بوابات إلزامية (`advisories`, `bans`, `licenses`, `sources`) عبر `deny.toml`. |
| **`cargo-vet`** | هجمات **يوم الصفر (`Zero-Day` — ثغرات غير معروفة بعد)** قبل تسجيل أي `CVE` | يفرض سجلّ تدقيق بشريًا (`supply-chain/audits.toml`) أو استيرادًا موثوقًا لكل تبعية وفرق إصدار (`cargo vet diff`/`certify`). |
| **`#![forbid(unsafe_code)]` + `cargo-geiger`** | تسلّل `unsafe` داخل نواتك أو تضخّمها في تبعياتك | يمنع `unsafe` وقت الترجمة، ويقيس `cargo-geiger` بصمة `unsafe` في التبعيات. |

تجمع الأوامر التالية بوابات سلسلة التوريد الأربع التي يجب تشغيلها في كل طلب دمج (`PR`) قبل بناء الثنائي:

```bash
# بوابات سلسلة التوريد الإلزامية في CI قبل البناء النهائي
cargo audit
cargo deny check advisories bans licenses sources
cargo vet
cargo build --release --locked
```

**لماذا نجمع الأدوات الأربع في خطّ `CI` واحد؟** يكشف `cargo audit` ثغرات `RustSec`، ويفرض `cargo deny check` سياسات التراخيص والمصادر، ويشترط `cargo vet` تدقيقًا بشريًا لكل تبعية في `supply-chain/audits.toml`، ثم يجمّد `--locked` شجرة `Cargo.lock` تمامًا.

### خطأ قريب (Near-Miss): استحالة تجاوز `#![forbid(unsafe_code)]`

يوضح المثال التالي رفض المترجم محاولة فتح كتلة `unsafe` بـ `#[allow(unsafe_code)]` داخل حزمة مقيَّدة بـ `#![forbid(unsafe_code)]`:

```rust
#![forbid(unsafe_code)]

// ❌ محاولة تجاوز #![forbid(unsafe_code)] عبر #[allow(unsafe_code)]
#[allow(unsafe_code)] // خطأ E0453: incompatible with previous forbid
fn bypass() {
    let value = 42;
    let raw_ptr = &value as *const i32;
    let _deref = unsafe { *raw_ptr };
}
```

**لماذا يفشل `#[allow(unsafe_code)]` هنا؟** تقفل `#![forbid(unsafe_code)]` جذر الحزمة نهائيًا بلا استثناء فتنتج `E0453`؛ وتذكّر أن هذا القفل يحكم جذر الحزمة الحالية فقط ولا يمنع التبعيات الخارجية من `unsafe`.

لا تمتد السمة تلقائيًا إلى الأهداف المستقلة التي يبنيها Cargo كجذور حزم منفصلة مثل `examples/*.rs` و `benches/*.rs` و `build.rs`؛ لذا نضع `#![forbid(unsafe_code)]` صراحةً في كل هدف آمن (باستثناء أهداف واجهة استدعاء الدوال الأجنبية (`FFI`) المدقّقة مثل `c_ffi_boundary.rs`) وندمجها مع `cargo-deny` و `cargo-vet` و `default-features = false`.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **متى يتوقف `#![forbid(unsafe_code)]` عن حمايتك؟** يحكم جذر الحزمة الذي وُضع فيه فقط: يبني Cargo كلًا من `examples/*.rs` و `benches/*.rs` و `build.rs` كجذور حزم منفصلة تحتاج كلٌ منها إلى `#![forbid(unsafe_code)]` صريح، كما أنه لا يمنع التبعيات الخارجية من `unsafe` أو `proc-macro`؛ لذا ادمجه مع تدقيق الحوكمة الآلي و `cargo-vet` و `cargo-deny`.
- **لماذا لا تكفي `cargo-audit` وحدها دون `cargo-vet`؟** `cargo-audit` تفاعلية (`Reactive`) تنبّه بعد نشر `CVE`، بينما `cargo-vet` استباقية (`Proactive`) تمنع دخول أي تبعية ثالثة غير مغطّاة بسجلّ تدقيق بشري في `audits.toml` أو مستورَدة من جهة موثوقة (ما لم تُستثنَ صراحةً في `exemptions`).

## خطأ شائع

> **الخطأ:** تشغيل `cargo-fuzz` لثوانٍ ثم حذف `corpus/` و `fuzz/artifacts/crash-*` دون تحويلها لاختبارات تراجع، أو افتراض أن `cargo check` على مشروع غير موثوق لا يُنفّذ شيفرة.
> **التصحيح:** قلّص مجموعة العينات (`Corpus`) بـ `cmin` وحوّل كل عطل بعد `tmin` إلى `#[test]` دائم، ولا تبنِ مشاريع غير موثوقة خارج حاوية معزولة لأن `cargo check` ينفّذ `build.rs` و `proc-macro`.

## توقّع النتيجة

ماذا يحدث لو استبدلنا `body.split_at_checked(usize::from(len_byte))?` بـ `&body[..usize::from(len_byte)]` وأرسل المهاجم `[0x01, 200, 0xAA]`؟

```rust
fn parse_tlv_fast(input: &[u8]) -> Option<(u8, &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&len_byte, body) = rest.split_first()?;
    let (value, _) = body.split_at_checked(usize::from(len_byte))?;
    Some((tag, value))
}

println!("{:?}", parse_tlv_fast(&[0x01, 200, 0xAA]));
```

<details>
<summary>تحقق من توقعك</summary>

مع `&body[..usize::from(len_byte)]` سينهار البرنامج فورًا بـ **`panic! (index out of bounds)`** (ثغرة `DoS` يلتقطها `cargo-fuzz` في أول ملي ثانية)؛ أما مع `split_at_checked` فسيطبع **`None`** بأمان تام.

</details>

## تحدي

اكتب دالة `parse_frame_safe(raw: &[u8]) -> Option<(u16, &[u8])>` محصّنة بـ `#![forbid(unsafe_code)]` تقرأ أول بايتين بترتيب البايت الأكبر أولًا (`Big-Endian`، من نوع `u16`) وتقتطع الحمولة بسقف `1024` بايت دون `panic!`، وتحقّق من رفض عيّنتين من `fuzz/artifacts/`: مبتورة `[0x00, 0x05, 1, 2]` وزائدة `[0x04, 0x01, 0xFF]`.

<details>
<summary>الحل المقترح</summary>

```rust
#![forbid(unsafe_code)]
fn parse_frame_safe(raw: &[u8]) -> Option<(u16, &[u8])> {
    let (hdr, rest) = raw.split_at_checked(2)?;
    let len = u16::from_be_bytes([hdr[0], hdr[1]]);
    if len > 1024 {
        return None;
    }
    Some((len, rest.split_at_checked(usize::from(len))?.0))
}
assert_eq!(parse_frame_safe(&[0x00, 0x05, 1, 2]), None);
assert_eq!(parse_frame_safe(&[0x04, 0x01, 0xFF]), None);
assert_eq!(parse_frame_safe(&[0x00, 0x02, 0xAA, 0xBB]), Some((2, &[0xAA, 0xBB][..])));
println!("hardened frame parser + fuzz regressions ok");
// hardened frame parser + fuzz regressions ok
```

**لماذا لا تتسبّب العينات المبتورة أو المتضخمة في `panic!`؟** تقتطع `split_at_checked(2)?` الطول وترفض تجاوز السقف `1024`، ثم تتحقّق `rest.split_at_checked(usize::from(len))?` من اكتمال الحمولة قبل إرجاعها.

</details>

---

## ملحق التحصين الإنتاجي: أوامر `Fuzzing`، سياسات `CI`، فاحصات الذاكرة والخيوط، والبناء القابل لإعادة الإنتاج (اختياري ويمكن تخطيه في القراءة الأولى)

> **ملاحظة:** هذا الملحق **اختياري ويمكن تخطيه في القراءة الأولى**؛ يضمّ ملفات `deny.toml` و `cargo-vet` وأوامر `cargo-fuzz`/`cargo-afl` الكاملة واختراق جدار **رمز المصادقة (`MAC` — Message Authentication Code)** وفاحصات الذاكرة والخيوط والبناء القابل لإعادة الإنتاج.

### 1. سياسات `deny.toml` و `cargo-vet` ومقارنة `cargo-fuzz` بـ `cargo-afl`

يحدّد ملف `deny.toml` التالي بوابات `CI` الإلزامية لرفض التبعيات المسحوبة والتراخيص غير المسموحة والمصادر غير الموثوقة:

```toml
# deny.toml — بوابات CI الإلزامية بصيغة cargo-deny الحديثة (0.22+، دون الحقل المُلغى version = 2)
# أمر الفحص: cargo deny check advisories bans licenses sources
[advisories]
yanked = "deny"
[licenses]
allow = ["MIT", "Apache-2.0", "BSD-3-Clause", "ISC", "Unicode-3.0"]
[bans]
multiple-versions = "warn"
wildcards = "deny"
[sources]
unknown-registry = "deny"
unknown-git = "deny"
```

**كيف تسدّ أقسام `deny.toml` الأربعة ثغرات التبعيات؟** يرفض `[advisories]` الحزم المسحوبة (`yanked = "deny"` دون `version = 2` الملغى في `cargo-deny 0.22+`)، ويقيّد `[licenses]` التراخيص بقائمة بيضاء، ويحظر `[bans]` الإصدارات غير المقيّدة (`wildcards = "deny"`)، ويغلق `[sources]` السجلات والمستودعات المجهولة.

وتجمع الأوامر التالية دورة تشغيل وتقليص `cargo-fuzz` و `cargo-afl` وفحوصات `cargo-vet` وسلسلة التوريد والبناء القابل لإعادة الإنتاج:

```bash
# 1) دورة cargo-fuzz (nightly):
cargo +nightly fuzz run parse_tlv -- -dict=fuzz/tlv.dict
cargo +nightly fuzz cmin parse_tlv
cargo +nightly fuzz tmin parse_tlv fuzz/artifacts/parse_tlv/crash-<hash>

# 2) دورة cargo-afl / AFL++ (تعمل على Rust المستقر rustc 1.100.1+):
cargo afl build --release --bin fuzz_tlv_afl
cargo afl fuzz -i fuzz/in -o fuzz/out target/release/fuzz_tlv_afl

# 3) سلسلة التوريد (مراجعة فرق الإصدار وتوثيقها في audits.toml + البناء المقفل):
cargo vet diff <crate> <old_ver> <new_ver>
cargo audit && cargo deny check advisories bans licenses sources && cargo vet
cargo build --release --locked

# 4) بناء قابل لإعادة الإنتاج (مع تثبيت نسخة rustc والهدف وإعادة تعيين المسارات):
RUSTFLAGS="\
  --remap-path-prefix=$HOME=/build \
  --remap-path-prefix=$PWD=/src \
  --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo" \
cargo +1.100.1 build --release --locked --target x86_64-unknown-linux-gnu
```

**كيف تتكامل هذه الأوامر من التطوير إلى البناء القابل للاستنساخ؟** يقلّص `cmin`/`tmin` عينات `cargo +nightly fuzz` لاختبارات تراجع دائمة بينما يعمل `cargo afl` على Rust المستقر (`rustc 1.100.1+`). ثم تتحقّق بوابة `CI` من `audit`/`deny`/`vet` ويزيل `--remap-path-prefix` مسارات الجهاز للحصول على بصمة `sha256sum` متطابقة.

| المعيار | `cargo-fuzz` (`libFuzzer`) | `cargo-afl` (`AFL++`) |
| --- | --- | --- |
| **سلسلة الأدوات** | يتطلب **`nightly`** (لتغطية LLVM و `-Z sanitizer`) | يعمل على **Rust المستقر (`rustc 1.100.1+`)** (ويحتاج `nightly` فقط عند إضافة `-Z sanitizer`) |
| **نقاط القوة** | تكامل فوري مع `#[derive(Arbitrary)]` و**فاحص العناوين (`ASan` — AddressSanitizer)** في `CI` | `Forkserver` + وضع مستمر (`afl::fuzz!`) وتوزيع متعدد النوى (`-M`/`-S`) وتقليص `cmin`/`tmin` |

### 2. اختراق جدار رمز المصادقة (`MAC` — `256-bit`) وفاحصات الذاكرة والخيوط (`Sanitizers`)

- **اختراق جدار رمز المصادقة (`MAC` — *Message Authentication Code*):** في توقيع الويب `JWS HS256` والرموز الأمنية `PASETO v4.local`، ترفض المدخلات العشوائية باحتمال $1 - 2^{-256}$ قبل وصولها لمحلّل `JSON`؛ الحل هو بناء الحقول من `Unstructured` ثم توقيعها بمفتاح اختبار حتمي (راجع `fuzz_envelope_encryption` و `FuzzKms` و `fuzz_tokens` في `examples/level-09-fuzz`).
- **فاحصات الذاكرة والخيوط (`Sanitizers`) في `rustc`:** يوفّر `rustc` (على `nightly`) كلًا من **`ASan`** (مفعَّل افتراضيًا في `cargo-fuzz`) لأخطاء الذاكرة في `unsafe` وواجهة الدوال الأجنبية `FFI`، و **`MSan`** لقراءة الذاكرة غير المهيَّأة، و **`LSan`** لتسريبات الذاكرة، و **`TSan`** أو **`loom`** لسباقات البيانات المتزامنة (مع ملاحظة أن نموذج الذاكرة في `loom` دقيق لـ `Relaxed`/`Acquire`/`Release`/`AcqRel` لكنه لا يُنمذج دلالات الترتيب الكلّي لـ `SeqCst` بشكل كامل في جميع التداخلات).
- **كشف السلوك غير المعرّف والفيضان (`Miri` مقابل `UBSan`):** لكشف السلوك غير المعرّف في شيفرة Rust استخدم مُفسّر Rust الرسمي **`Miri`** مع تفعيل `overflow-checks = true`؛ إذ لا يوفّر `rustc` الخيار `-Z sanitizer=undefined`، ويقتصر **فاحص السلوك غير المعرّف (`UBSan` — *UndefinedBehaviorSanitizer*)** على تدقيق شيفرة C/C++ المربوطة عبر `FFI` بواسطة Clang/GCC.
- **البناء القابل لإعادة الإنتاج:** يتجاهل `rustc` المتغير `SOURCE_DATE_EPOCH` وحده؛ لتحقيق تطابق `sha256sum` ثبّت `rust-toolchain.toml` والهدف و `Cargo.lock` (`--locked`) وأعد تعيين مسارات `$HOME` و `$PWD` و `${CARGO_HOME:-$HOME/.cargo}` بـ `--remap-path-prefix`.

### 3. العروض المستعارة، إعادة استخدام مخازن المسودة، وميزانيات التخصيص الصادقة

عند تشغيل محرّك الاختبار العشوائي بملايين التكرارات في الدقيقة، لا تقتصر تكلفة الكومة على سرعة التنفيذ فحسب، بل تحجب الاختناقات الحقيقية داخل المحلّل نفسه. ويكمن السبب الشائع لتسرب التخصيصات داخل حواضن الفحص في نمطين مألوفين: استنساخ سلاسل المسودة (`.clone()`) لبناء ترويسات مملوكة (`JwtHeader`) في كل تكرار، واستدعاء دوال ترميز وفك ترميز تخصّص مخازن جديدة (`base64url_decode` و`base64url_encode`) على كل عينة.

لتفادي هذا الهدر دون إضعاف التغطية، نعتمد ثلاثة مبادئ عملية في [`examples/level-09-fuzz`](../examples/level-09-fuzz/):

- **التحقق المستعار بدل الاستنساخ (`JwtHeaderRef` و`SafeJwtHeader::validate_ref`):** بدل استنساخ حقول الترويسة من مخزن المسودة إلى `JwtHeader` مملوك في كل تكرار، نمرّر عرضًا مستعارًا (`JwtHeaderRef<'_>` أو حقولًا مستعارة عبر `SafeJwtHeader::validate_fields`) إلى `SafeJwtHeader::validate_ref` في [`examples/token-primitives/src/jwt/header.rs`](../examples/token-primitives/src/jwt/header.rs) للتحقق من قائمة الخوارزميات وحظر `jku`/`x5u`/`crit` وأمان `kid` و`typ` بصفر تخصيصات كومة.
- **إعادة تدوير مخازن المسودة (`TokenFuzzScratch` و`base64url_*_into`):** يحتفظ الخيط بمخزن واحد قابل لإعادة الاستخدام في [`tokens_scratch.rs`](../examples/level-09-fuzz/src/tokens_scratch.rs) يُصفَّر عند الإسقاط عبر `Zeroize`، وتكتب [`signing_and_encoding.rs`](../examples/level-09-fuzz/src/tokens/signing_and_encoding.rs) نتائج فك وإعادة ترميز `Base64url` مباشرةً فيه عبر `base64url_decode_into` و`base64url_encode_into` مع **صفر إعادة تخصيص (`0 reallocs`)**.
- **تجنّب النقطة العمياء لبوابات الطول (*Length-Gate Blind Spot*):** تحمي `fuzz_tokens` مساراتها المهيكَلة ببوابات طول (`>= 36` و`>= 40` بايت)، فتُعيد `fuzz_tokens_with_coverage` بنية `TokenFuzzBranchCoverage`، وتفرض [`allocation_budgets.rs`](../examples/level-09-fuzz/tests/allocation_budgets.rs) عبر [`rl-alloc-counter`](../examples/rl-alloc-counter/src/lib.rs) (`CountingAllocator` و`assert_zero_allocs` و`assert_max_allocs`) السقوف الصادقة التالية:

| شريحة طول العيّنة | المسارات المقيَّدة المُنفَّذة | السقف المفروض | المُقاس فعليًا | إعادة التخصيص |
| --- | --- | --- | --- | --- |
| **`24` بايت (`< 36`)** | `0/5` (السطح الخام و`PASETO` وترميز ما قبل المصادقة `PAE`) | `<= 8` | `7` | `0` |
| **`36` بايت (`36–39`)** | `4/5` (بوابة `>= 36` مفتوحة) | `<= 48` | `46` | `0` |
| **`48` بايت (`>= 40`)** | `5/5` (`all_gated_branches_ran() == true`) | `<= 91` | `89` | `0` |
| **`128` بايت (حمولة مهيكَلة)** | `5/5` (`all_gated_branches_ran() == true`) | `<= 91` | `89` | `0` |

تنظّم الحزمة أهداف الفحص العشوائي عبر نقطة التصدير [`examples/level-09-fuzz/src/lib.rs`](../examples/level-09-fuzz/src/lib.rs) في خمسة محاور إنتاجية تغطّي كل سطح هجوم في المستوى 9:

| المحور | الوحدات ونطاق الفحص العشوائي |
| --- | --- |
| **التأطير (`framing`)** | تغطّي [`examples/level-09-fuzz/src/framing.rs`](../examples/level-09-fuzz/src/framing.rs) (`fuzz_protocol_msg` و`BoundedFrameSpec` و`ProtocolMsg` و`Opcode`) مع [`framing/decoder.rs`](../examples/level-09-fuzz/src/framing/decoder.rs) (`fuzz_frame_decoder`) و[`framing/reader.rs`](../examples/level-09-fuzz/src/framing/reader.rs) (`FragmentedInterruptedReader`) محلّل الإطارات المغلق على الفشل (`Fail-Closed`). |
| **التشفير المصادَق (`aead`)** | تنسّق [`examples/level-09-fuzz/src/aead.rs`](../examples/level-09-fuzz/src/aead.rs) (`fuzz_aead_open` و`fuzz_nonce_sequence`) طفرات [`aead/envelope.rs`](../examples/level-09-fuzz/src/aead/envelope.rs) (`EnvelopeMutation` و`fuzz_envelope_encryption`) وتدوير [`aead/rekey_session.rs`](../examples/level-09-fuzz/src/aead/rekey_session.rs) (`AeadMutation`). |
| **حدود الإعادة ومسودة `aead`** | تتحقّق [`aead/replay_and_bounds.rs`](../examples/level-09-fuzz/src/aead/replay_and_bounds.rs) من حدود الفتح وقفزات نافذة منع الإعادة (`>= 64` إطارًا بلا فيضان وبصفر تخصيصات)، وتعيد [`aead_scratch.rs`](../examples/level-09-fuzz/src/aead_scratch.rs) (`FuzzKms`) استخدام مخازن المسودة. |
| **ما بعد الكمّي (`pqc`)** | تدير [`examples/level-09-fuzz/src/pqc.rs`](../examples/level-09-fuzz/src/pqc.rs) (`fuzz_pqc_kdf` و`fuzz_ml_kem_768_decapsulate`) فحص توقيعات `ML-DSA-65` و`HKDF-SHA256` ووسم المصادقة HMAC في [`pqc/dsa_and_kdf.rs`](../examples/level-09-fuzz/src/pqc/dsa_and_kdf.rs) ومنحنى `NIST P-256` في [`pqc/secp256r1.rs`](../examples/level-09-fuzz/src/pqc/secp256r1.rs)، ومولّد طفرات نقاط الرتبة المنخفضة السبعة (RFC 7748) والتطابق التفاضلي للمفاتيح في [`pqc/x25519.rs`](../examples/level-09-fuzz/src/pqc/x25519.rs). |
| **الرموز (`tokens`)** | تجمع [`tokens.rs`](../examples/level-09-fuzz/src/tokens.rs) (`fuzz_tokens` و`fuzz_tokens_with_coverage` و`TokenFuzzBranchCoverage`) فحص `JWS`/`PASETO` في [`jws_paseto.rs`](../examples/level-09-fuzz/src/tokens/jws_paseto.rs) و[`signing_and_encoding.rs`](../examples/level-09-fuzz/src/tokens/signing_and_encoding.rs) و[`primitives_fuzz.rs`](../examples/level-09-fuzz/src/tokens/primitives_fuzz.rs) و[`claims_hooks.rs`](../examples/level-09-fuzz/src/tokens/claims_hooks.rs). |
| **مخازن مسودة `tokens`** | تعيد [`tokens_paseto_into.rs`](../examples/level-09-fuzz/src/tokens_paseto_into.rs) (بسقوف المكدس `PASETO_STACK_MAX_PLAINTEXT_LEN` و`PASETO_STACK_MAX_FOOTER_LEN`) و[`paseto_public.rs`](../examples/level-09-fuzz/src/tokens/paseto_public.rs) و[`tokens_scratch.rs`](../examples/level-09-fuzz/src/tokens_scratch.rs) استخدام المخازن الصفرية المصفَّرة عند الإسقاط عبر المسارات المقيَّدة بالطول لإلغاء إعادة التخصيص. |
| **المحلّلات والآلة (`binary_vm`)** | تربط [`binary_vm.rs`](../examples/level-09-fuzz/src/binary_vm.rs) مولّد [`elf64_builder.rs`](../examples/level-09-fuzz/src/binary_vm/elf64_builder.rs) وطفرات [`fuzz_elf64.rs`](../examples/level-09-fuzz/src/binary_vm/fuzz_elf64.rs) (`Elf64PhdrMutation`) و[`fuzz_vm.rs`](../examples/level-09-fuzz/src/binary_vm/fuzz_vm.rs) (`VmInsn`) بأدوات [`rl-test-utils/src/elf64.rs`](../examples/rl-test-utils/src/elf64.rs) (`build_le_elf64` و`Elf64PhdrSpec` و`mutate_bytes`). |

---

- اجمع بين أهداف **`&[u8]`** و **`#[derive(Arbitrary)]`** و **الاختبار التفاضلي** مع `-dict=` و `ASan` و `overflow-checks = true`، ثم قلّص مجموعة العينات (`Corpus`) بـ `cmin` وحوّل كل عطل بعد `tmin` إلى اختبار تراجع دائم.
- عامل **`build.rs`** و **`proc-macro`** كتنفيذ شيفرة اعتباطي وقت الترجمة؛ قلّل التبعيات (`default-features = false`)، وفعّل **`--locked`** + **`cargo-audit`** + **`cargo-deny`** + **`cargo-vet`**.
- أنتج **بناءات قابلة لإعادة الإنتاج** (`--remap-path-prefix` لكل من `$HOME` و `$PWD` و `$CARGO_HOME` مع تثبيت `rustc` والهدف و `--locked`)، وانتقل إلى [الدرس 11.5](../level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md) لتوثيق ما بعد البناء (`SBOM`/`SLSA`/`Sigstore`).

**المصادر:** [The Rust Fuzz Book](https://rust-fuzz.github.io/book/)، [`cargo-afl` / AFL++](https://rust-fuzz.github.io/book/afl.html)، [High Assurance Rust](https://highassurance.rs/)، [RustSec Advisory Database](https://rustsec.org/)، توثيق [`cargo-deny`](https://embarkstudios.github.io/cargo-deny/) و [`cargo-vet`](https://mozilla.github.io/cargo-vet/) و [`cargo-auditable`](https://github.com/rust-secure-code/cargo-auditable) و [Reproducible Builds](https://reproducible-builds.org/) و [SLSA](https://slsa.dev/) | **السابق:** [9.3 التهديدات الكمّية والتشفير ما بعد الكمّي (`PQC`)](03-quantum-threats-and-post-quantum-crypto.md) | **التالي:** [9.5 محلّلات الصيغ الثنائية المحصَّنة (`ELF64`) وآلات الشيفرة الوسيطة الآمنة](05-hardened-binary-parsers-and-bytecode-vms.md) | **الدليل:** [دليل المستوى](./README.md)
