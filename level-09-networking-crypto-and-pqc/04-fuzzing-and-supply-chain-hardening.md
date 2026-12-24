# 9.4 الاختبار العشوائي (`cargo-fuzz`) وتحصين سلسلة التوريد (`cargo-audit`/`cargo-deny`/`cargo-vet`)

أمان الذاكرة في `Safe Rust` **لا يمنع الانهيارات (`panic!`)** ولا **استنزاف المعالج والذاكرة (DoS)** أمام مدخلات شبكة خبيثة، ولا يمنع **تنفيذ شيفرة خبيثة وقت الترجمة** عبر تبعية مخترَقة في `build.rs` أو `proc-macro`.

لذلك يجمع مهندس الأمن بين **الاختبار العشوائي الموجَّه بالتغطية (`cargo-fuzz` / `AFL++`)** مع **الاختبار التفاضلي (`Differential Fuzzing`)** ومُطهّرات الذاكرة (**Sanitizers**)، وبين **تحصين سلسلة التوريد بالكامل** (`--locked`, `cargo-audit`, `cargo-deny`, `cargo-vet`, `cargo-auditable` + SBOM، والبناء القابل لإعادة الإنتاج مع **SLSA Provenance**).

**خريطة الدرس:** نبدأ بهندسة الاختبار العشوائي (`Coverage-Guided Fuzzing`) وتحصين سلسلة التوريد (`cargo-audit`/`deny`/`vet`)، ثم نبني محلّلًا بـ `#![forbid(unsafe_code)]` مع اختبار تفاضلي (`Differential Oracle`)، ونقارن أنماط الـ Fuzzing الثلاثة.

## 1. هندسة الاختبار العشوائي العميقة (`Coverage-Guided Fuzzing`)

### كيف يخترق الـ Fuzzer مسارات المحلّل العميقة؟
الاختبار العشوائي الأعمى (Black-Box Fuzzing) يفشل أمام شرط بسيط مثل `if hdr == 0xDEAD_BEEF` لأن احتمال تخمينه $1/2^{32}$. أما الـ Fuzzer الحديث فيعمل بحلقة تغذية راجعة داخل كود الآلة نفسه:
- **`cargo-fuzz` / `libFuzzer` (تغطية الحواف، `trace-cmp`/TORC، و `Value Profiling`):**
  - **تغطية الحواف وتتبع المقارنات:** يضيف المترجم عبر **LLVM SanitizerCoverage** تعليمات خفيفة تسجّل كل انتقال بين كتلتين أساسيتين (**Edge-Coverage Bitmap**)، ويفعّل افتراضيًا تتبع المقارنات (**`trace-cmp` / Table of Recent Compares — TORC**) لتسجيل الثوابت في المقارنات متعددة البايتات (`==`, `memcmp`) وحقنها مباشرة في التحوير.
  - **خيار `Value Profiling`:** عند تفعيله صراحةً (**`-use_value_profile=1`**، غير مفعَّل افتراضيًا)، يكافئ الـ Fuzzer التقدّم الجزئي بتًّا فبتًّا (مثل مطابقة بايت إضافي من `0xDEAD_BEEF`)؛ فبدل $2^{32}$ محاولة، يُخترق الشرط خلال ثوانٍ!
- **`AFL++` (`Forkserver` و `Persistent Mode`):** بدل تشغيل عملية جديدة بـ `execve` لكل مدخل (بطيء جدًا)، يوقف `AFL++` العملية بعد التهيئة ويستنسخها بـ `fork()` (**Forkserver**)، وفي الوضع المستمر (**Persistent Mode — `__AFL_LOOP`**) يختبر آلاف المدخلات داخل نفس العملية دون `fork` ليصل إلى عشرات آلاف التنفيذات في الثانية.

### الاختبار الواعي بالبنية (`Structure-Aware Fuzzing` بـ `arbitrary::Arbitrary`)
عند اختبار بروتوكول معقّد (شجرة AST، آلة حالة TCP/TLS، أو أوامر قاعدة بيانات)، يضيع 99% من وقت الـ Fuzzer الخام (`&[u8]`) في بايتات ترفضها أول طبقة (Magic Bytes أو Checksum أو طول الإطار). تحوّل **`arbitrary`** تيار `libFuzzer` عبر `Unstructured` إلى أنواع Rust صالحة البنية (`struct`/`enum`) ليصل الفاحص إلى أعماق آلة الحالة، مع إبقاء هدف `&[u8]` منفصلًا لاختبار المحلّل الخام.
- **اختراق جدار الـ MAC التشفيري (`256-bit`) بمفاتيح اختبار:**
  - **مشكلة المدخلات الخام:** في دوال التحقق المصادَق مثل `JWS HS256` (`HMAC-SHA256`) و `PASETO v4.local` (`BLAKE2b-256`)، يرفض فحص الوسم المدخلات العشوائية باحتمال فشل شبه يقيني ($1 - 2^{-256}$) قبل وصولها إلى محلّل JSON أو قواعد الصلاحية الزمنية (`exp`/`nbf`/`leeway`) أو فك تشفير `XChaCha20`.
  - **الحل المهيكَل:** يبني الهدف الواعي بالبنية الترويسة والحمولة والسياسة من `Unstructured` ثم يوقّعها أو يختمها بمفتاح اختبار حتمي قبل استدعاء دالة التحقق؛ بذلك يختبر المسار الخام متانة الصيغة السلكية بينما يخترق المسار المهيكَل جدار الـ MAC إلى عمق المحلّل والسياسة (راجع `fuzz_tokens` و `fuzz_read_bounded_frame` و `fuzz_pqc_kdf` في حزمة `examples/level-09-fuzz`).

### القواميس (`-dict=`)، تقليص الـ Corpus (`cmin`/`tmin`)، والاختبار التفاضلي (`Differential Fuzzing`)
- **القواميس (`-dict=tokens.dict`):** ملف نصي يحتوي رموز البروتوكول الثابتة (مثل `"\x7fELF"`, `"GET "`, `"HTTP/1.1"`)؛ يحقنها الـ Fuzzer مباشرة أثناء التحوير لقفز عشرات الخطوات نحو المسارات العميقة.
- **تقليص الـ Corpus (`cmin`) وتقليص العطل (`tmin`):** مع الزمن يتضخم الـ Corpus إلى آلاف الملفات المكررة تغطويًا؛ أمر `cmin` يختزله إلى أصغر مجموعة تحفظ التغطية نفسها، بينما `tmin` يقلّص ملف عطل واحد (مثل 4 KB) إلى أصغر مدخل يعيد نفس العطل (مثل 7 بايت) ليسهل تحويله لاختبار تراجع دائم.
- **الاختبار التفاضلي (`Differential Fuzzing`):** أخطر الثغرات لا تُسبب `panic!` بل **خطأ منطقي صامت** (مثل محلّل سريع يقبل إطارًا يجب رفضه أو يحسب طولًا مختلفًا). هنا تُمرَّر نفس المدخلات العشوائية إلى **نسختين**: المحلّل الإنتاجي المحسَّن، ومحلّل مرجعي بسيط جدًا (**Reference Oracle**)، وتُؤكَّد مطابقة النتيجتين (`assert_eq!`)؛ أي اختلاف يكشف ثغرة منطقية فورًا.
- **سقف السجلات في تيارات `TLV` المتعددة (`MAX_TLV_RECORDS`):** عند تحليل تيار متكرر من سجلات `[tag: u8][len: u16 BE][value]`، تحقّق من بلوغ سقف السجلات **قبل** محاولة قراءة ترويسة السجل التالي حتى يُرفض التجاوز فورًا (`TooManyRecords`) دون استنزاف الذاكرة أو تخصيص غير محدود.

### دمج الـ Fuzzing مع مُطهّرات الذاكرة (`Sanitizers`)
- **`ASan` (AddressSanitizer):** مفعَّل افتراضيًا في `cargo-fuzz`؛ يلتقط فورًا القراءة/الكتابة خارج الحدود و Use-After-Free داخل أي كتل `unsafe` أو مكتبات C المرتبطة عبر FFI.
- **`UBSan` / `MSan`:** يكشف `UBSan` السلوك غير المعرّف في كود C/C++ المربوط عبر FFI، بينما يكشف `MSan` (MemorySanitizer) قراءة الذاكرة غير المهيَّأة عبر حدود FFI (يتطلب إعادة بناء تبعيات C/std بـ MSan).
- **`overflow-checks = true` (مفعَّل في أهداف الـ Fuzzing):** تبني أهداف `cargo-fuzz` افتراضيًا مع **`overflow-checks = true`** لالتقاط فيضان الأعداد الصحيحة فورًا بدل الالتفاف الصامت (**Silent Wrap-Around**)؛ احرص كذلك على تفعيل `overflow-checks = true` في ملف تعريف `release` للأنظمة الأمنية حتى لا تتخفّى أخطاء الفيضان بعد الإنتاج!
- **تحذير مهم (`cargo-fuzz` لا يكشف سباقات البيانات `Data Races`):** الـ Fuzzing مع `ASan` يختبر مسارًا أحادي الخيط لكل مدخل ولا يكتشف سباقات البيانات أو أخطاء التزامن في الكود المتوازي أو `unsafe`؛ لاكتشاف سباقات البيانات والتشابكات التزامنية استخدم **`TSan` (`-Z sanitizer=thread`)** أو الاختبار التزامني الشامل **`loom`** (كما في المستويين 4 و7).

---

## 2. تحصين سلسلة التوريد بمستوى مهندس أمن رئيسي (`Principal Supply-Chain Hardening`)

**حدود الملكية والترابط المنهجي:**

- **نطاق هذا الدرس (`9.4`):** الاختبار العشوائي (`cargo-fuzz`/`AFL++`/`Arbitrary`) ونظافة سلسلة التوريد **أثناء التطوير والبناء** (`Cargo.lock`/`--locked`، تهديد `build.rs`/`proc-macro`، `cargo-audit`، `cargo-deny`، `cargo-vet`، والبناء القابل لإعادة الإنتاج).
- **الاختبار والمعقّمات:** يكمّل أساسيات `Cargo` في [3.3 الاختبارات، المحاكاة، والتوثيق](../level-03-tooling-errors-testing-macros/03-testing-and-documentation.md)، ومعقّمات LLVM (`ASan`/`TSan`/`MSan`) في [7.5 المعقّمات، التتبع المهيكَل، وتفريغ النواة](../level-07-unsafe-ffi-and-miri/05-sanitizers-tracing-and-core-dumps.md)، والاختبار الخصائصي في [12.1 الاختبار الخصائصي (`proptest`)](../level-12-formal-verification-and-capstone/01-property-based-testing-proptest.md).
- **سلسلة التوريد والمراقبة:** يبني فوق [3.6 النشر على `Crates.io` والإصدارات الدلالية (`SemVer`)](../level-03-tooling-errors-testing-macros/06-publishing-crates-and-semver.md)، بينما يغطّي توثيق الإصدارات **بعد البناء** (`SLSA Levels 1–3`، `Sigstore`، `SBOM`، `cargo-auditable`) و`OpenTelemetry`/`OTLP` [11.5 أمن سلسلة التوريد المتقدم والمراقبة الموزَّعة](../level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md).

### نموذج التهديد الأخطر في منظومة Cargo: `build.rs` و `proc-macro`
كثير من المطورين يظن أن مجرد تشغيل `cargo check` أو `cargo build` آمن طالما لم يشغّل الثنائي الناتج. **هذا خطأ قاتل!**
- كل حزمة تحتوي **`build.rs`** أو **`proc-macro`** تُترجَم وتُنفَّذ **أثناء الترجمة** بصلاحيات المستخدم أو خادم CI الكاملة (**Arbitrary Code Execution at Compile Time**).
- سكربت خبيث في تبعية عابرة (Transitive Dependency) يستطيع قراءة `~/.ssh` أو `CARGO_REGISTRY_TOKEN` أو متغيرات بيئة AWS/GCP، أو تعديل ملفات `OUT_DIR` لحقن باب خلفي داخل الثنائي النهائي دون أن يظهر في كودك.
- **الدفاع العملي:** راجع كل تبعية تملك `build.rs` أو `proc-macro`، عطّل الميزات غير اللازمة بـ `default-features = false`، واعزل بيئة CI بلا أسرار غير ضرورية أثناء البناء.

### طبقات الدفاع في سلسلة التوريد (`Defense-in-Depth`)

| الأداة / الضابط | ماذا تحمي منه بدقة؟ | آلية العمل ومتى تُشغَّل؟ |
| --- | --- | --- |
| **`Cargo.lock` + `--locked`** | ترقية صامتة لتبعية مخترَقة بين التطوير والإنتاج | احفظ `Cargo.lock` في Git افتراضيًا للتطبيقات والمكتبات ومساحات العمل (يتجاهله Cargo لتبعيات المكتبة)، وألزم CI بـ `cargo build --locked` (أو `--frozen` بلا إنترنت). |
| **`cargo-audit` (RustSec)** | ثغرات CVE المعروفة والحزم المسحوبة (`Yanked`) أو المهجورة | يفحص `Cargo.lock` مقابل قاعدة **RustSec** في كل PR وجدولة يومية. |
| **`cargo-deny`** | تبعيات مكررة، تراخيص محظورة، ومصادر غير موثوقة (`git`/registries عشوائية) | 4 بوابات إلزامية في CI (`advisories`, `bans`, `licenses`, `sources`) عبر `deny.toml`. |
| **`cargo-vet`** | هجمات **Zero-Day** وحقن شيفرة خبيثة في تحديث تبعية قبل تسجيل أي CVE | يفرض مراجعة بشرية موقّعة لكل تبعية أو فرق إصدار (`cargo vet diff`) مع استيراد شبكة ثقة (Mozilla / Google). |
| **`cargo-auditable` + SBOM** | العمى التشغيلي عن تبعيات الثنائيات المنشورة في الإنتاج | يدمج شجرة التبعيات مضغوطة داخل ثنائي ELF/PE (قابلة للفحص دون الكود المصدري) بجانب تصدير **CycloneDX/SPDX**. |
| **Reproducible Builds + SLSA** | تلاعب خادم البناء بالثنائي التنفيذي (**Compromised CI**) | تثبيت `rustc` والهدف و `Cargo.lock` + `--remap-path-prefix` لمطابقة `SHA-256` + توقيع **SLSA Provenance**. |
| **`#![forbid(unsafe_code)]` + `cargo-geiger`** | تسلّل كتل `unsafe` داخل نواتك أو تضخّمها في تبعياتك | يمنع `unsafe` في حزمتك وقت الترجمة، ويقيس `cargo-geiger` بصمة `unsafe` في شجرة التبعيات. |

### سياسات `deny.toml` و `cargo-vet` العملية (`Policy-as-Code`)

```toml
# deny.toml — بوابات CI الإلزامية (cargo deny check advisories bans licenses sources)
[advisories]
version = 2
yanked = "deny"

[licenses]
version = 2
allow = ["MIT", "Apache-2.0", "BSD-3-Clause", "ISC", "Unicode-3.0"]

[bans]
multiple-versions = "warn"
wildcards = "deny"

[sources]
unknown-registry = "deny"
unknown-git = "deny"
allow-registry = ["https://github.com/rust-lang/crates.io-index"]
```

إلى جانب بوابات `deny.toml` الآلية، يربط `cargo-vet` شجرة التبعيات بتدقيقات بشرية موثّقة عبر ملفَّي `config.toml` و `audits.toml`:

```toml
# supply-chain/config.toml — استيراد شبكة ثقة Mozilla و Google في cargo-vet
[imports.mozilla]
url = "https://raw.githubusercontent.com/mozilla/supply-chain/main/audits.toml"

[imports.google]
url = "https://raw.githubusercontent.com/google/supply-chain/main/audits.toml"

# supply-chain/audits.toml — تسجيل تدقيق بشري لحزمة محلية
[[audits.my-parser]]
criteria = "safe-to-deploy"
version = "0.2.0"
notes = "Reviewed zero-copy slice bounds and checked arithmetic; #![forbid(unsafe_code)]."
```

### حقيقة هندسية دقيقة حول البناء القابل لإعادة الإنتاج (`Reproducible Builds`)
- **`rustc` يتجاهل `SOURCE_DATE_EPOCH`:** ضبط هذا المتغير وحده لا يكفي لتطابق البايتات في Rust (بعكس بعض أدوات C/Debian).
- للتطابق البتّي الحقيقي (`sha256sum` متطابق عبر آلتين)، يجب تثبيت **نفس نسخة `rustc` بالضبط** (عبر `rust-toolchain.toml`) و**نفس الـ target triple** و **`Cargo.lock` (`--locked`)**، وإعادة تعيين كل المسارات المضمّنة في رموز التصحيح وسلاسل الـ panic عبر **`--remap-path-prefix`** لكل من `$HOME` و `$PWD` و **`${CARGO_HOME:-$HOME/.cargo}`** (مهم جدًا إذا كان `CARGO_HOME` خارج `$HOME` كما في بيئات CI!).

---

### تفكيك صياغة Rust قبل بناء المحلّل (`#![forbid(unsafe_code)]`، `split_first`، و `checked_add`)

قبل كتابة المحلّل الصفري النسخ والمرجع التفاضلي، تحكم أربع أدوات لغوية خلوّه من `unsafe` و `panic!`:

- **`#![forbid(unsafe_code)]` (سمة داخلية على مستوى الحزمة):** العلامة `#!` تُطبّق السمة على الحزمة كاملةً لا على العنصر التالي فقط؛ وخلافًا لـ `deny`، لا يمكن لأي وحدة فرعية تجاوز `forbid` عبر `#[allow(unsafe_code)]`.
- **`let (&tag, rest) = input.split_first()?;`:** تُعيد `split_first()` القيمة `Option<(&u8, &[u8])>` دون فهرسة قد تسبّب `panic!`؛ يفكّ `&tag` المرجع إلى `u8`، ويخرج `?` بـ `None` فورًا إن كانت الشريحة فارغة.
- **`&[][..]` و `&[0xCA, 0xFE][..]`:** مصفوفات الطول الثابت (`&[u8; 0]` و `&[u8; 2]`) تملك أنواعًا مختلفة، فلا تتعايش داخل مصفوفة واحدة في حلقة `for sample in [...]`؛ لاحقة `[..]` تحوّل كل مرجع مصفوفة إلى شريحة موحّدة النوع `&[u8]`.
- **`2usize.checked_add(len)?`:** عملية جمع مفحوصة تُعيد `Option<usize>`؛ تحمي المحلّل من التفاف العدد الصحيح (Integer Wrap-Around) في وضع `release` حيث تُعطَّل فحوص الفيضان افتراضيًا.

## مثال عملي: محلّل محصَّن بـ `#![forbid(unsafe_code)]` + اختبار تفاضلي (`Differential Oracle`) بلا `panic!`

```rust
#![forbid(unsafe_code)] // يمنع أي كتلة unsafe داخل الحزمة كلها وقت الترجمة

// 1) المحلّل الإنتاجي الصفري النسخ: مصمّم لتحمّل ملايين المدخلات من cargo-fuzz دون أي panic!
fn parse_tlv_fast(input: &[u8]) -> Option<(u8, &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&len_byte, body) = rest.split_first()?;
    let len = len_byte as usize;
    let (value, _) = body.split_at_checked(len)?;
    Some((tag, value))
}

// 2) محلّل مرجعي بسيط جدًا (Reference Oracle) للاختبار التفاضلي:
// لا يهتم بالأداء بقدر ما يعبّر بوضوح تام عن المواصفة لاكتشاف أي خطأ منطقي صامت في المحلّل السريع
fn parse_tlv_oracle(input: &[u8]) -> Option<(u8, Vec<u8>)> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let len = usize::from(input[1]);
    let end = 2usize.checked_add(len)?;
    if input.len() < end {
        return None;
    }
    Some((tag, input[2..end].to_vec()))
}

fn check_differential(sample: &[u8]) {
    let fast = parse_tlv_fast(sample).map(|(t, v)| (t, v.to_vec()));
    let oracle = parse_tlv_oracle(sample);
    assert_eq!(fast, oracle, "differential mismatch on input: {sample:X?}");
}

fn main() {
    // محاكاة عينات حدودية (Corpus) مشابهة لما يولّده libFuzzer
    for sample in [
        &[][..],
        &[1],
        &[1, 0],
        &[1, 255, 0],
        &[0x0A, 2, 0xCA, 0xFE],
        &[0x0A, 2, 0xCA, 0xFE, 0x99], // بايتات زائدة بعد الإطار
    ] {
        check_differential(sample); // لا ينهار أبدًا ويتطابق منطقيًا مع الـ Oracle!
    }
    assert_eq!(parse_tlv_fast(&[0x0A, 2, 0xCA, 0xFE]), Some((0x0A, &[0xCA, 0xFE][..])));
    println!("fuzz-ready parser + differential oracle verified");
}
```

### أهداف Fuzzing حقيقية (`&[u8]` خام، `Arbitrary` مُهيكل، وتفاضلي) + أوامر سلسلة التوريد

في أهداف `cargo-fuzz` التالية، يوفّر `libFuzzer` دالة `main` الخاصة به، لذا يُلغى `main` القياسي بسمة **`#![no_main]`** ويولّد الماكرو **`fuzz_target!(|data: &[u8]| { ... })`** نقطة الدخول التي يضخ عبرها الفاحص شرائح `&[u8]` (أو هياكل `#[derive(Arbitrary)]`):

```rust
// [أداة: يتطلب cargo-fuzz (libFuzzer) على nightly — هدف بايتات خام &[u8]]
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // يضخ libFuzzer ملايين البايتات الموجَّهة بالتغطية لاختبار محلّل الصيغة نفسه
    // أي panic! أو OOM أو timeout يُحفظ فورًا تحت fuzz/artifacts/ كملف Crash قابل لإعادة الإنتاج
    let _ = my_crate::parse_tlv_fast(data);
});
```

وعند اختبار منطق بروتوكول متعدد الحقول بدل البايتات الخام، يحوّل اشتقاق `#[derive(Arbitrary)]` مدخلات الفاحص مباشرةً إلى رسائل مهيكلة:

```rust
// [أداة: يتطلب cargo-fuzz و arbitrary مع ميزة derive على nightly — اختبار واعٍ بالبنية]
#![no_main]
use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
enum Opcode { Ping, Data, Close }

#[derive(Arbitrary, Debug)]
struct ProtocolMsg {
    op: Opcode,
    seq: u16,
    payload: Vec<u8>,
}

fuzz_target!(|msg: ProtocolMsg| {
    // يحوّل Arbitrary بايتات libFuzzer تلقائيًا إلى رسالة بروتوكول صالحة البنية
    // فيصل الفاحص فورًا لمنطق الحالات العميقة بدل التوقف عند رفض الترويسات العشوائية!
    let _ = my_crate::handle_protocol_msg(msg);
});
```

#### تنفيذ يدوي لـ `Arbitrary<'a>` مع `Unstructured<'a>` وتشريح عمر `'a` (بلا تخصيص `Heap`)
عندما تحتاج لتقييد الأطوال أو استعارة شرائح صفرية النسخ مباشرة من مخزن `libFuzzer` دون تخصيص `Vec<u8>` في كل تكرار، نفّذ السمة يدويًا:

```rust
// [أداة: يتطلب حزمة arbitrary — تنفيذ يدوي لـ Arbitrary<'a> مع استعارة صفرية النسخ]
use arbitrary::{Arbitrary, Result as ArbResult, Unstructured};

const MAX_PAYLOAD: u16 = 1024;

#[derive(Debug)]
pub struct BoundedFrameSpec<'a> {
    pub flags: u8,
    pub payload: &'a [u8],
}

impl<'a> Arbitrary<'a> for BoundedFrameSpec<'a> {
    fn arbitrary(u: &mut Unstructured<'a>) -> ArbResult<Self> {
        let flags = u.arbitrary::<u8>()? & framing::ALLOWED_FLAGS_MASK;
        let max_len = u.len().min(usize::from(MAX_PAYLOAD));
        let len = u.int_in_range(0..=max_len)?;
        let payload = u.bytes(len)?; // يستعير شريحة &'a [u8] مباشرة من مخزن libFuzzer بلا نسخ!
        Ok(Self { flags, payload })
    }
}
```

- **تشريح عمر `'a`:** معامل العمر في `impl<'a> Arbitrary<'a>` يربط `payload: &'a [u8]` بعمر المخزن الخام داخل `Unstructured<'a>` (الذي تملكه حلقة `libFuzzer`) بـ **صفر نسخ وصفر تخصيص `Heap`**. (تجد تطبيقًا قابلًا للتشغيل والاختبار في `examples/level-09-fuzz/src/framing.rs`).
- **قناع الأعلام المحجوزة (`ALLOWED_FLAGS_MASK`):** يصفّي `& framing::ALLOWED_FLAGS_MASK` البتّات المحجوزة في `flags` ليولّد الفاحص إطارات صالحة البنية تصل إلى جولة الترميز والتحليل العميقة بدل التوقّف عند رفض البتّات المحجوزة.
- **لماذا نقيّد السقف بـ `u.len()`؟** تقييد الحد الأعلى بـ `u.len().min(usize::from(MAX_PAYLOAD))` يضمن ألا يطلب `u.bytes(len)` بايتات أكثر مما تبقّى في العيّنة؛ دون هذا التقييد، يسحب `u.int_in_range(0..=1024)` أطوالًا تفوق حجم مدخلات `libFuzzer` الصغيرة فترفضها `arbitrary::Error::NotEnoughData` قبل الوصول لمنطق المحلّل (وعند نفاد البايتات يعيد النطاق `0..=0` شريحةً فارغةً بنجاح).

```rust
// [أداة: يتطلب cargo-fuzz على nightly — هدف اختبار تفاضلي (Differential Fuzzing)]
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // يلتقط الاختلافات المنطقية الصامتة حتى لو لم يحدث أي panic!
    let fast = my_crate::parse_tlv_fast(data).map(|(t, v)| (t, v.to_vec()));
    let oracle = my_crate::parse_tlv_oracle(data);
    assert_eq!(fast, oracle);
});
```

لتنفيذ دورة الاختبار العشوائي كاملةً مقرونةً ببوابات سلسلة التوريد والبناء القابل لإعادة الإنتاج، شغّل الأوامر التالية:

```bash
# 1) دورة عمل cargo-fuzz الكاملة (تهيئة، قاموس، تشغيل، إعادة إنتاج، وتقليص Corpus وعطل):
cargo install cargo-fuzz
cargo +nightly fuzz init                                       # ينشئ مجلد fuzz/ وحزمة الأهداف تلقائيًا
cargo +nightly fuzz add parse_tlv                              # يضيف هدفًا جديدًا في fuzz/fuzz_targets/parse_tlv.rs
cargo +nightly fuzz run parse_tlv -- -dict=fuzz/tlv.dict       # تشغيل libFuzzer بقاموس رموز البروتوكول + ASan
cargo +nightly fuzz run parse_tlv fuzz/artifacts/parse_tlv/crash-<hash>  # إعادة إنتاج عطل محفوظ بدقة
cargo +nightly fuzz cmin parse_tlv                             # يقلّص الـ Corpus إلى أصغر مجموعة تحافظ على التغطية
cargo +nightly fuzz tmin parse_tlv fuzz/artifacts/parse_tlv/crash-<hash> # يقلّص ملف العطل إلى أصغر مدخل يعيد العطل
cargo +nightly fuzz coverage parse_tlv                         # يولّد ملف تغطية profdata من الـ Corpus لكشف الفروع غير المختبرة
# ملاحظة: استبدل `x86_64-unknown-linux-gnu` أدناه بالـ target triple الخاص بجهازك المضيف (مثل `aarch64-apple-darwin` على macOS Apple Silicon):
llvm-cov show fuzz/target/x86_64-unknown-linux-gnu/coverage/x86_64-unknown-linux-gnu/release/parse_tlv \
    --format=html --instr-profile=fuzz/coverage/parse_tlv/coverage.profdata > fuzz-coverage.html

# 2) تدقيق الثغرات (RustSec) + السياسات والتراخيص + المراجعة البشرية (cargo-vet) + تضمين SBOM (cargo-auditable):
cargo audit                                    # يفحص Cargo.lock مقابل RustSec Advisory Database
cargo deny check advisories bans licenses sources
cargo vet                                      # يثبت أن كل تبعية (أو فرق التحديث) دُقّقت بشريًا (Mozilla/Google)
cargo auditable build --release --locked       # يدمج شجرة التبعيات داخل الثنائي لفحصه لاحقًا بـ cargo audit bin

# 3) دورة عمل cargo-afl (AFL++) الكاملة على Rust المستقر (بناء، تشغيل، تقليص Corpus، وتقليص عطل):
cargo install cargo-afl
mkdir -p fuzz_afl/in && printf '\x0a\x02\xca\xfe' > fuzz_afl/in/seed_ok.bin
cargo afl build --release --bin fuzz_tlv_afl                   # يبني الثنائي مُحقونًا بتغطية AFL++
cargo afl fuzz -i fuzz_afl/in -o fuzz_afl/out -x fuzz/tlv.dict target/release/fuzz_tlv_afl
cargo afl cmin -i fuzz_afl/out/default/queue -o fuzz_afl/min_corpus -- target/release/fuzz_tlv_afl
cargo afl tmin -i fuzz_afl/out/default/crashes/id:000000 -o fuzz_afl/min_crash -- target/release/fuzz_tlv_afl

# 4) بناء قابل لإعادة الإنتاج (Reproducible Build): يتطلب تثبيت نفس نسخة rustc والهدف (target) بالضبط
# ملاحظة: rustc يتجاهل SOURCE_DATE_EPOCH؛ وللتطابق البتّي (SHA-256) أعد تعيين $CARGO_HOME أيضًا إذا كان خارج $HOME:
RUSTFLAGS="--remap-path-prefix=$HOME=/build --remap-path-prefix=$PWD=/src --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo" \
cargo +1.100.1 build --release --locked --target x86_64-unknown-linux-gnu
sha256sum target/x86_64-unknown-linux-gnu/release/my_app
```

#### هدف `cargo-afl` بالوضع المستمر (`Persistent Mode`) ومتى تختار `cargo-fuzz` مقابل `cargo-afl`؟

يلفّ الماكرو **`afl::fuzz!`** حلقة `__AFL_LOOP` تلقائيًا في الوضع المستمر (**Persistent Mode**)، فيختبر آلاف المدخلات داخل العملية نفسها دون كلفة `fork()` متكررة، ويعمل على **Rust المستقر (`rustc 1.100.1+`)**:

```rust
// [أداة: يتطلب cargo-afl وحزمة afl — هدف وضع مستمر (Persistent Mode) على Rust المستقر]
fn main() {
    // يضخ AFL++ المدخلات عبر ذاكرة مشتركة داخل __AFL_LOOP دون تشغيل عملية جديدة لكل عينة
    afl::fuzz!(|data: &[u8]| {
        let _ = my_crate::parse_tlv_fast(data);
    });
}
```

| المعيار | `cargo-fuzz` (`libFuzzer`) | `cargo-afl` (`AFL++`) |
| --- | --- | --- |
| **سلسلة الأدوات (`Toolchain`)** | يتطلب **`nightly`** (لمعاملات `-Z sanitizer` وتغطية LLVM) | يعمل على **Rust المستقر (`rustc 1.100.1+`)** دون الحاجة لـ `nightly` |
| **المعمارية والتوازي** | داخل العملية (`In-Process`) مع `ASan` مدمج؛ الأسهل في CI السريع | `Forkserver` + وضع مستمر (`afl::fuzz!`) مع توزيع متعدد النوى (`-M`/`-S`) |
| **نقاط القوة التحويرية** | تكامل فوري مع `#[derive(Arbitrary)]` و`cargo fuzz coverage` | محرّكات تحوير متقدمة (`MOpt`، `CMPLOG`/`RedQueen`) لحملات طويلة |
| **متى تختاره؟** | الخيار الافتراضي لمكتبات Rust النقية والاختبار الواعي بالبنية وCI | عند تقييد بيئتك بـ `stable` أو تشغيل حملات طويلة على محلّلات معقدة/FFI |

- **تطبيق عملي قابل للتشغيل على Rust المستقر:** استعرض أهداف الاختبار العشوائي الخام (`&[u8]`) والواعية بالبنية (`#[derive(Arbitrary)]`) مع الأوراكل التفاضلية واختبارات تراجع Corpus الحتمية تحت `#![forbid(unsafe_code)]` في الحزمة المستقلة [`examples/level-09-fuzz`](../examples/level-09-fuzz/) (`framing.rs`، `aead.rs`، `pqc.rs`، `tokens.rs`، `binary_vm.rs`) عبر `cargo test --locked --manifest-path examples/Cargo.toml -p level-09-fuzz`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق هدف الاختبار العشوائي `fuzz_parse_tlv` (تحليل `TLV` صفري النسخ بلا `panic!` وبسقف `MAX_TLV_RECORDS` مع عينات تراجع واختبار تفاضلي أمام Oracle مرجعي) بصفر تبعيات في [`ex-09-constant-time/src/fuzzing.rs`](../exercises/ex-09-constant-time/src/fuzzing.rs) (راجع [`exercises/README.md`](../exercises/README.md)) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

### خطأ قريب (Near-Miss)

```rust
#![forbid(unsafe_code)]

// ❌ محاولة تجاوز #![forbid(unsafe_code)] عبر #[allow(unsafe_code)]
#[allow(unsafe_code)] // خطأ ترجمة E0453: allow(unsafe_code) incompatible with previous forbid
fn main() {
    let x = 42;
    let p = &x as *const i32;
    let _v = unsafe { *p };
}
```

**لماذا يفشل؟** السمة **`#![forbid(unsafe_code)]`** أقوى من `#[deny]`؛ فهي تمنع حتى كتابة `#[allow(unsafe_code)]` لتجاوزها، مما يضمن في المراجعة الأمنية أن الحزمة بأكملها خالية من `unsafe`.

## مقارنة: الاختبار الخام (`&[u8]`) مقابل الواعي بالبنية (`Arbitrary`) مقابل التفاضلي

| المعيار | بايتات خام (`\|data: &[u8]\|`) | واعٍ بالبنية (`#[derive(Arbitrary)]`) | تفاضلي (`Differential`) |
| --- | --- | --- | --- |
| **الميزة الفارقة** | يختبر كل بت وبايت في **التحليل وفك التشفير** مباشرة دون افتراض بنية | يحوّل البايتات إلى **أنواع Rust صالحة** (`struct`/`enum`) ليختبر منطق آلات الحالة | يقارن تنفيذين لنفس المواصفة لكشف **الأخطاء المنطقية الصامتة** بلا `panic!` |
| **متى يعمل بكفاءة؟** | مع محلّلات الصيغ الثنائية والشبكية (TLV، ELF/PE، حزم خام) | مع البروتوكولات متعددة الحقول، AST، والأوامر المتسلسلة | عند استبدال محلّل بسيط بآخر محسَّن (`SIMD`/Zero-Copy) أو مقارنة مكتبتين |
| **متى يتوقف عن النفع؟** | يتعثر عند قيد Checksum أو ترويسات متداخلة دون قاموس أو `Arbitrary` | يتجاوز طبقة التحليل الخام؛ فلا يكشف أخطاء فك ترميز البايتات نفسها | يعجز إذا اشترك التنفيذان في نفس خطأ فهم المواصفة (**Common-Mode Bug**) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **متى يتوقف `#![forbid(unsafe_code)]` عن حمايتك؟** السمة تحكم حزمتك أنت فقط، ولا تمنع تبعياتك الخارجية في `Cargo.toml` من استخدام `unsafe` أو تنفيذ كود خبيث داخل `build.rs`/`proc-macro`! لذلك يجب دمجها مع `cargo-vet` و `cargo-deny` وتقليص شجرة التبعيات.
- **لماذا لا تكفي `cargo-audit` وحدها دون `cargo-vet`؟** `cargo-audit` تفاعلية (**Reactive**): لا تنبّهك إلا بعد اكتشاف ثغرة ونشرها في RustSec. أما `cargo-vet` فاستباقية (**Proactive**): تمنع دخول أي سطر جديد غير مراجَع بشريًا في تبعية قبل أن يصبح CVE أصلًا.

## خطأ شائع

> **الخطأ:** تشغيل `cargo-fuzz` لـ 5 ثوانٍ ثم حذف مجلد `corpus/` وملفات `fuzz/artifacts/crash-*` دون تحويلها لاختبارات تراجع، أو افتراض أن `cargo check` على مشروع غير موثوق آمن لا يُنفّذ شيفرة.
> **التصحيح:** قلّص الـ Corpus بـ `cmin` واحتفظ به في CI، وقلّص كل عطل بـ `tmin` وحوّله فورًا إلى اختبار تراجع دائم (`#[test]`). وتذكّر دائمًا أن `cargo check` يُنفّذ `build.rs` و `proc-macro` بالكامل، فلا تبنِ مشاريع غير موثوقة خارج حاوية معزولة، واحفظ `Cargo.lock` مع `--locked` في كل تطبيق إنتاجي.

## توقّع النتيجة

ماذا يحدث لو استبدلنا `body.split_at_checked(len)?` بـ `&body[..len]` في `parse_tlv_fast` وأرسل المهاجم البايتات `[0x01, 200, 0xAA]`؟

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

مع `&body[..len]` سينهار البرنامج فورًا بـ **`panic! (index out of bounds)`** (ثغرة DoS فورية يكتشفها `cargo-fuzz` في أول ملي ثانية ويحفظها في `fuzz/artifacts/`)؛ أما مع `body.get(..len)` أو `split_at_checked(len)` فسيطبع **`None`** بأمان تام.

</details>

## تحدي

اكتب دالة `parse_frame_safe(raw: &[u8]) -> Option<(u16, &[u8])>` محصّنة بـ `#![forbid(unsafe_code)]` تقرأ أول بايتين كطول Big-Endian (`u16`) ثم تقتطع حمولة بهذا الطول بأمان دون `panic!` وتعيد `(len, payload)` (وترفض أي حمولة تتجاوز سقف 1024 بايت لمنع DoS).

ثم حوّل عينتي عطل محفوظتين من `fuzz/artifacts/` — الأولى مقطوعة `[0x00, 0x05, 1, 2]` والثانية تتجاوز السقف `[0x04, 0x01, 0xFF]` (طول 1025) — إلى دالة اختبار تراجع دائمة (`regression_from_fuzz_artifacts`) إلى جانب حالة فارغة وحالة صحيحة.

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

// تحويل عينات العطل المحفوظة من fuzz/artifacts/ إلى اختبار تراجع دائم
fn regression_from_fuzz_artifacts() {
    const CRASH_TRUNCATED: &[u8] = &[0x00, 0x05, 1, 2];   // طول 5 لكن الحمولة بايتان فقط
    const CRASH_OVERSIZED: &[u8] = &[0x04, 0x01, 0xFF];   // طول 1025 يتجاوز سقف 1024
    assert_eq!(parse_frame_safe(CRASH_TRUNCATED), None);
    assert_eq!(parse_frame_safe(CRASH_OVERSIZED), None);
}

fn main() {
    regression_from_fuzz_artifacts();
    assert_eq!(parse_frame_safe(&[]), None);
    assert_eq!(parse_frame_safe(&[0x00, 0x02, 0xAA, 0xBB]), Some((2, &[0xAA, 0xBB][..])));
    println!("hardened frame parser + fuzz regressions ok");
}
```

</details>

---

- اجمع بين أهداف **`&[u8]`** و **`#[derive(Arbitrary)]`** و **الاختبار التفاضلي** مع `-dict=` و `ASan` و `overflow-checks = true`، ثم قلّص الـ Corpus بـ `cmin` وحوّل كل عطل بعد `tmin` إلى اختبار تراجع دائم.
- عامل **`build.rs`** و **`proc-macro`** كتنفيذ شيفرة اعتباطي وقت الترجمة؛ قلّل التبعيات (`default-features = false`)، وفعّل **`--locked`** + **`cargo-audit`** + **`cargo-deny`** + **`cargo-vet`**.
- أدمج شجرة التبعيات في الثنائي بـ **`cargo-auditable`** وأنتج **بناءات قابلة لإعادة الإنتاج** (`--remap-path-prefix` لكل من `$HOME` و `$PWD` و `$CARGO_HOME` مع تثبيت `rustc` والهدف — علمًا أن `rustc` يتجاهل `SOURCE_DATE_EPOCH`) مع توقيع **SLSA Provenance**.

**المصادر:** [The Rust Fuzz Book](https://rust-fuzz.github.io/book/)، [`cargo-afl` / AFL++](https://rust-fuzz.github.io/book/afl.html)، [High Assurance Rust](https://highassurance.rs/)، [RustSec Advisory Database](https://rustsec.org/)، توثيق [`cargo-deny`](https://embarkstudios.github.io/cargo-deny/) و [`cargo-vet`](https://mozilla.github.io/cargo-vet/) و [`cargo-auditable`](https://github.com/rust-secure-code/cargo-auditable) و [Reproducible Builds](https://reproducible-builds.org/) و [SLSA](https://slsa.dev/) | **السابق:** [9.3 التهديدات الكمّية والتشفير ما بعد الكمّي (`PQC`)](03-quantum-threats-and-post-quantum-crypto.md) | **التالي:** [9.5 محلّلات الصيغ الثنائية المحصَّنة (`ELF`/`PE`) وآلات البايت كود الآمنة](05-hardened-binary-parsers-and-bytecode-vms.md) | **الدليل:** [دليل المستوى](./README.md)
