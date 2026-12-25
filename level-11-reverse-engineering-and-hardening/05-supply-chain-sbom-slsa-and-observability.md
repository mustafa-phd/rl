# 11.5 أمن سلسلة التوريد المتقدم (`SBOM`, `SLSA`) والمراقبة الموزَّعة (`OpenTelemetry`)

في الأنظمة الإنتاجية لا يكفي فحص `Cargo.lock` أثناء التطوير؛ يجب تضمين **قائمة مكونات برمجية (`SBOM`: CycloneDX/SPDX)** داخل الثنائي نفسه بـ **`cargo-auditable`**، وإصدار **إثبات مصدر بناء غير قابل للتزوير (`SLSA Level 3` + `Sigstore` بلا مفاتيح طويلة الأمد)** يربط بصمة `SHA-256` للثنائي بالمصدر وخط CI المعزول.

بالتوازي مع توثيق البناء، يلزم تصدير مقاطع **`tracing`** المهيكلة عبر **`OpenTelemetry` (`OTLP`)** وفق معيار **W3C Trace Context** لتتبّع الطلبات عبر الخدمات الموزَّعة دون تسريب أسرار.

**خريطة الدرس:** نبدأ بهندسة توثيق سلسلة التوريد (`SLSA`، `Sigstore`، `SBOM`، `cargo-auditable`) والمراقبة الموزَّعة (`tracing` + `OpenTelemetry`/`OTLP`)، ثم نفكّك تراكيب Rust لبوابة `Typestate` المختومة و Turbofish و `#[instrument]`، ثم نبني بوابة تحقق `SLSA` مع نشر سياق التتبّع، ونختم بخريطة الأدوات.

## 1. هندسة توثيق سلسلة التوريد (`SLSA`, `Sigstore`, `SBOM`, `cargo-auditable`)

**حدود الملكية والترابط المنهجي:**

- **أسس سلسلة التوريد السابقة:** يبني هذا الدرس (**11.5**) فوق [3.6 النشر على `Crates.io` و`SemVer`](../level-03-tooling-errors-testing-macros/06-publishing-crates-and-semver.md)، ونظافة التبعيات وقت البناء (`Cargo.lock`/`--locked`، `build.rs`/`proc-macro`، `cargo-audit`/`cargo-deny`/`cargo-vet`) في [9.4 الاختبار العشوائي وتحصين سلسلة التوريد](../level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md).
- **أسس المراقبة السابقة:** يبني أيضًا على تأسيس `tracing` ومعقّمات LLVM في [7.5 المعقّمات، التتبع المهيكَل، وتفريغ النواة](../level-07-unsafe-ffi-and-miri/05-sanitizers-tracing-and-core-dumps.md).
- **نطاق هذا الدرس (`11.5`):** **توثيق الإصدارات بعد البناء** (`SLSA`، `Sigstore`، `SBOM`، `cargo-auditable`) و**المراقبة الموزَّعة** (`OpenTelemetry`/`OTLP` و`W3C Trace Context`).

### مستويات `SLSA v1.2` (`Build Track` `L1`–`L3` و `Source Track` `L1`–`L4`) وبيانات `in-toto`
إطار **SLSA** (Supply-chain Levels for Software Artifacts) وصل في **`SLSA v1.2`** (نوفمبر 2025) إلى مسارين متكاملين: **`Build Track` (`L1`–`L3`)** لحماية البناء وإثبات المصدر، و **`Source Track` (`L1`–`L4`)** المضاف حديثًا لتوثيق نزاهة المستودع المصدري وحماية الفروع وصولًا إلى المراجعة الثنائية للتغييرات (**Two-Party Change Review**) عند **`L4`**. ويقيس مسار البناء مدى صعوبة تزوير الثنائي بين المستودع المصدري وبيئة الإنتاج:

| مستوى SLSA (`Build Track`) | ما الضمان الفعلي الذي يقدّمه؟ | ماذا يمنع وما حدوده؟ |
| --- | --- | --- |
| **Level 1** | وجود **إثبات مصدر (`Provenance`)** يوثّق كيف وممَّ بُني الثنائي | يمنع أخطاء النشر العشوائية، لكنه **لا يمنع التلاعب** لأن الإثبات غير موقَّع من باني معزول |
| **Level 2** | **خدمة بناء مستضافة (Hosted CI)** تُنتج إثبات مصدر **موقَّعًا** | يمنع تزوير الثنائي بعد البناء، لكن سكربت البناء قد يتمكّن من الوصول لبيئة التوقيع في الأنظمة غير المعزولة |
| **Level 3** | **باني CI معزول ومؤقت (`Ephemeral / Isolated Builder`)** يُصدر إثباتًا **غير قابل للتزوير (`Non-falsifiable`)** | طبقة التحكم (Control Plane) هي التي تولّد وتوقّع بيان **`in-toto` Statement** (يربط `subject` وبصمته `SHA-256` بـ `builder.id` ورابط الـ Commit والمعاملات) بحيث لا يستطيع سكربت البناء نفسه تزوير الإثبات أو قراءة مفتاح التوقيع؛ لكن **SLSA Build Level 3 (`v1.0`–`v1.2`)** لا يشترط بناءً مغلقًا (`Hermetic`) أو حتميًا (`Deterministic`) |

### التوقيع بلا مفاتيح طويلة الأمد عبر `Sigstore` (`cosign` + `Fulcio` + `Rekor`)

يُظهر المخطط التالي خطّ إثبات المصدر من الـ Commit وحتى بوابة النشر المحروسة بـ `Sealed Typestate` في Rust:

```text
  Git Commit ──▶ Isolated CI (OIDC Token) ──▶ Fulcio CA (شهادة X.509 لـ 10 دقائق)
                        │                                      │
                        ▼                                      ▼
               cargo auditable build                 cosign attest-blob (DSSE / in-toto)
             (ELF + قسم .dep-v0 SBOM)                 ──▶ Rekor Transparency Log
                        │                                      │
                        └──────────────┬───────────────────────┘
                                       ▼
              ReleaseBundle<DraftBundle>::attest(&policy, issuer)
              [policy/provenance.rs: ظرف DSSE مبهم (سقف 64 KiB تدفّقي) ──▶ Ed25519 PAE ──▶ فك قانوني + الباني + الاسم + SBOM + SHA-256]
                                       │
                                       ▼
                     ReleaseBundle<SignedBundle> ──▶ promote()
```

إدارة مفاتيح توقيع خاصة طويلة الأمد داخل خوادم CI مخاطرة كبرى (تسرّبها يتيح توقيع برمجيات خبيثة). يحلّ **`Sigstore`** ذلك بتوقيع قصير الأمد مبني على الهوية (**Keyless Signing**):
1. **هوية OIDC مؤقتة:** يحصل خط CI (مثل GitHub Actions) على رمز **OIDC** قصير العمر يثبت بدقة المستودع، مسار الـ Workflow، والـ Git Ref (`refs/tags/v*`).
2. **شهادة `Fulcio` قصيرة العمر (~10 دقائق):** يولّد `cosign` زوج مفاتيح مؤقتًا في الذاكرة ويرسل المفتاح العام مع رمز OIDC إلى سلطة الشهادات **`Fulcio`**، فتُصدر شهادة X.509 تربط المفتاح العام بهوية الـ Workflow.
3. **سجل الشفافية الثابت `Rekor`:** يوقّع `cosign` بيان `in-toto` الخاص بـ SLSA، ويُسجَّل التوقيع والشهادة والطابع الزمني الموثوق في **`Rekor`** (سجل شجرة ميركل قابل للإلحاق فقط **Append-Only Immutable Transparency Log**)، ثم **يُتلَف المفتاح الخاص المؤقت فورًا**!
4. **التحقق قبل النشر (`cosign verify-blob-attestation`):** يتحقق المنشئ من إثبات الشمول في `Rekor` (أن التوقيع أُنشئ فعلًا أثناء صلاحية شهادة `Fulcio`) ويطابق بدقة `--certificate-oidc-issuer` و `--certificate-identity-regexp` (احذر من تعبيرات نمطية فضفاضة تقبل أي مستودع!).

### ظرف `DSSE` المبهم: فرض «التحقق قبل التحليل» وقت الترجمة وسقوف فك الترميز

عند استلام إثبات مصدر موقَّع من الشبكة، يكمن الخطر الأكبر في **تحليل الحمولة قبل التحقق من توقيعها**. لو اشتقّت البنية `SlsaProvenance` أو `SbomComponent` السمة العامة `Deserialize` مباشرةً، لاستطاع أي مستدعٍ تمرير JSON غير موثوق إلى `serde_json::from_str::<SlsaProvenance>` متجاوزًا فحص التوقيع التشفيري بالكامل وفاتحًا الباب لهجمات استنزاف الذاكرة (`OOM DoS`) ومحلّلات الإدخال.

الحل المعماري الجذري يعمل على ثلاث طبقات متتالية (وقت الترجمة، وأثناء القراءة التدفّقية، وبعد التحقق التشفيري):

1. **الإلزام وقت الترجمة (إزالة `Deserialize` من `SlsaProvenance` و`SbomComponent`):** بحذف `Deserialize` عن البنيتين الداخليتين، يرفض مترجم Rust (`E0277`) أي محاولة لفك تسلسل إثبات مصدر غير موقَّع مباشرةً، ويُجبر كل مدخل خارجي على المرور عبر ظرف **`SignedSlsaProvenance`** فقط.
2. **الظرف التدفّقي المغلق (`SignedSlsaProvenanceWire`):** يفرض `#[serde(deny_unknown_fields)]` لرفض أي حقول دخيلة أو قديمة، ويستخدم `BoundedPayloadBytes` لفرض سقف **64 KiB** (`MAX_PROVENANCE_PAYLOAD_BYTES`) تدفّقيًا *أثناء* القراءة قبل حجز ذاكرة غير مقيّدة.
3. **التحقق التشفيري ثم فك الترميز المقيَّد (`Verify-Before-Parse`):** يتحقق مسار التشفير من توقيع `Ed25519` فوق ترويسة **DSSE PAE** أولًا، ثم يفكّ الحقول القانونية بالاستعارة بصفر تخصيص مع فرض سقفَي **`MAX_SBOM_COMPONENTS`** (`256` مكوّنًا) و **`MAX_PROVENANCE_FIELD_LEN`** (`256` بايت لكل حقل) كدفاع متعمّق حتى لو أصدر باني معطوب حمولة موقَّعة متضخّمة:

```rust
const MAX_PAYLOAD: usize = 64 * 1024;
const MAX_FIELD_LEN: usize = 256;

fn verify_and_decode(payload_bytes: &[u8], signature_ok: bool) -> Result<&str, &'static str> {
    if payload_bytes.len() > MAX_PAYLOAD { return Err("payload exceeds 64 KiB cap"); }
    if !signature_ok { return Err("invalid DSSE signature"); }
    let text = std::str::from_utf8(payload_bytes).map_err(|_| "malformed canonical payload")?;
    if text.len() > MAX_FIELD_LEN { return Err("canonical field exceeds cap"); }
    Ok(text)
}

assert_eq!(verify_and_decode(&[0xff, 0xfe], false), Err("invalid DSSE signature"));
println!("verified: {}", verify_and_decode(b"builder=gha-slsa3", true).unwrap());
// verified: builder=gha-slsa3
```

لاحظ أن الحمولة المزوّرة `[0xff, 0xfe]` تحمل بايتات UTF-8 فاسدة، ومع ذلك رُفضت بخطأ التوقيع قبل أن يلمسها المحلّل أصلًا، وبعد نجاح التوقيع يظل فاكّ الترميز القانوني محكومًا بسقوف صريحة تمنع تضخّم الحقول وقائمة `SBOM`. بهذا الترتيب الصارم تظل حدود الثقة مغلقة وقت الترجمة ووقت التشغيل معًا.

### مقارنة صيغ `SBOM` (`CycloneDX v1.7` مقابل `SPDX 3.0`) ودور `cargo-auditable`
- **`CycloneDX v1.7`** (OWASP — معيار **ECMA-424** الطبعة الثانية، ديسمبر 2025): صُمّمت من الأساس لأمن التطبيقات وتحليل الثغرات (تدعم **VEX** — Vulnerability Exploitability eXchange لبيان هل الثغرة قابلة للاستغلال فعلًا في سياقك)؛ تُولَّد في Rust عبر `cargo cyclonedx`.
- **`SPDX 3.0`** (Linux Foundation — امتداد لمعيار ISO/IEC 5962): صُمّمت للامتثال القانوني وتتبع التراخيص وسلاسل الملكية الفكرية بجانب جرد الحزم وملفات الأمن؛ تُولَّد في Rust عبر `cargo-sbom`.
- **`cargo-auditable` (القسم `.dep-v0` داخل الثنائي):** ملفات SBOM الخارجية قد تضيع أو تنفصل عن الثنائي المنشور؛ لذا يضغط **`cargo-auditable`** شجرة تبعيات Rust وإصداراتها بصيغة JSON مضغوطة بـ zlib داخل قسم خاص **`(.dep-v0)`** في ثنائي **`ELF`** نفسه (بكلفة بضعة كيلوبايتات فقط).
  - **بقاء `.dep-v0` مع `strip = true`:** تجريد الرموز (`strip = true` أو `-C strip=symbols`) **لا يحذف القسم `.dep-v0`** لأنه قسم بيانات مخصّص لا جدول رموز؛ ويمكن التحقق من بقائه عبر `readelf -S target/release/edge-gw | grep dep-v0`.
  - **حدود النطاق (حزم Rust فقط):** يتتبّع `cargo-auditable` حزم Rust من `Cargo.lock` فقط ولا يرصد مكتبات C الديناميكية المرتبطة بالنظام (مثل `libssl` أو `glibc`)؛ لذا يظل الفحص على مستوى صورة الحاوية عبر **`Trivy`** أو **`Syft`** ضروريًا لتغطية طبقة النظام الأساسي، بينما يفحص **`cargo audit bin ./edge-gw`** تبعيات Rust في الثنائيات المنشورة مباشرةً دون الحاجة للكود المصدري أو `Cargo.lock`.

---

## 2. المراقبة الموزَّعة العميقة (`tracing` + `OpenTelemetry` / `OTLP`)

### معيار W3C Trace Context: ترويستا `traceparent` و `tracestate`
لتتبع طلب واحد يمر عبر بوابة API ثم خدمة مصادقة ثم قاعدة بيانات، يفرض معيار **W3C Trace Context Level 1** ترويستين عبر HTTP/gRPC:
- **`traceparent`** بالصيغة الصارمة `00-<trace-id>-<parent-id>-<trace-flags>` (4 أجزاء مفصولة بـ `'-'` بالضبط، كل المحارف ASCII ست عشرية صغيرة `0-9` و `a-f`):
  - `version`: `"00"` (محرفان).
  - `trace-id`: 32 محرفًا (128-بت) **غير صفرية بالكامل**؛ تبقى ثابتة عبر جميع الخدمات في الرحلة الواحدة.
  - `parent-id`: 16 محرفًا (64-بت) **غير صفرية بالكامل**؛ تُستبدل بمعرّف المقطع الفرعي الجديد عند كل خدمة مع حفظ الأب.
  - `trace-flags`: محرفان (8-بت؛ البت الأقل أهمية `01` يعني أن الرحلة مشمولة بالـ Sampling).
- **`tracestate`:** أزواج `vendor=value` مفصولة بفواصل (حتى 32 عنصرًا) لنقل بيانات خاصة بمزوّدي المراقبة (مثل Jaeger/Tempo/Datadog) مع الحفاظ على التوافقية القياسية لـ `traceparent`.

### استراتيجيات أخذ العينات (`Head` مقابل `Tail Sampling`) و `Batch Span Processor`

| الآلية | أين يُتخذ قرار الاحتفاظ بالرحلة؟ | الميزة الفارقة والمقايضة الهندسية |
| --- | --- | --- |
| **Head Sampling** | عند نقطة دخول الطلب الأولى (مثل أخذ 1% عشوائيًا) | أقل استهلاك للمعالج والشبكة والذاكرة، لكنه قد **يُسقط أخطاء `500` نادرة** أو ذيول الكمون `p99` |
| **Tail Sampling** | في **OpenTelemetry Collector** بعد اكتمال جميع مقاطع الرحلة | يحتفظ بـ **100% من الرحلات الفاشلة والبطيئة** ويأخذ عينة من السليمة؛ لكنه يتطلب ذاكرة Collector وتوجيهًا واعيًا بـ `trace_id` |
| **`BatchSpanProcessor`** | داخل عملية Rust في خيط/مهمة خلفية خارج المسار الساخن | يجمع المقاطع في طابور محدود (**Bounded Queue**) ويرسلها بدفعات `OTLP` (gRPC/HTTP)؛ وعند الاختناق **يُسقط المقاطع الزائدة** بدل حجب الخيط الحرج أو التسبب بـ OOM |

- **حجب الأسرار وبيانات PII:** لا تعتمد على التنظيف اللاحق؛ احجب الحقول الحساسة من المنبع عبر `#[instrument(skip(secret))]` (أو `skip_all` مع التصريح الصريح بالحقول الآمنة فقط في `fields(...)`)، وطبّق حجب `Debug` مع التصفير المتطاير على الأنواع السرية (`SecretBuf` في درس 11.2 ومختبر `exercises/ex-11-hardening`، و `SecretMaterial` في `examples/level-11-security`).

---

## 3. التأسيس اللغوي: بوابة `Typestate` المختومة، Turbofish، وماكرو `#[instrument]`

قبل قراءة كود بوابة `SLSA` وربط `OpenTelemetry`، تعرّف على التراكيب الثلاثة التي تحكم الأمان وقت الترجمة وحجب الأسرار:

### لماذا `PhantomData<fn() -> S>` و`mod sealed` داخل وحدة خاصة؟
- **`struct ReleaseBundle<S: BundleState> { ..., _s: PhantomData<fn() -> S> }`:** في Rust يرفض المترجم تعريف معامِل نوع عام `S` لا يظهر في أي حقل داخل البنية (لأن المترجم يحتاج تحديد التباين **Variance** وفحص الإسقاط **Drop Check**).
- **`PhantomData<fn() -> S>` بدل `PhantomData<S>`:** علامة قياسية **صفرية الحجم (`size_of::<PhantomData<fn() -> S>>() == 0`)** تفصل `S` عن الملكية و**Drop Check** فلا تسرّب `!Send`/`!Sync` إلى `ReleaseBundle<S>`، وتحافظ على التباين الطردي (Covariant) بصفر بايت وبلا كلفة تشغيل.
- **حدود الوحدة الخاصة و`mod sealed` و `E0423`:** وضع حقول `ReleaseBundle` الخاصة داخل `mod release_gate` وإغلاق علامات الحالة بحقل خاص صفري الحجم (`pub struct SignedBundle(())`) يمنع أي شيفرة خارجية من اصطناع `SignedBundle(())` (**`E0423`**) أو بناء `ReleaseBundle<SignedBundle>` مباشرةً، كما تمنع `BundleState: sealed::Sealed` حقن حالات مزوّرة.

### صياغة الـ Turbofish: `ReleaseBundle::<DraftBundle>::new(...)`
- في موضع التعبير (Expression Position)، قد يُقرأ الرمز `<` كمعامل مقارنة "أصغر من". لذا توفّر Rust صياغة **`::<...>` (Turbofish)** لفك الالتباس النحوي وتثبيت المعامِل العام `S = DraftBundle` صراحةً عند استدعاء الباني `ReleaseBundle::<DraftBundle>::new(...)`:

```rust
use std::marker::PhantomData;
use std::mem::size_of;

struct DraftBundle;
assert_eq!(size_of::<PhantomData<fn() -> DraftBundle>>(), 0); // Turbofish يثبّت النوع بصفر بايت
```

### ماكرو `#[instrument(skip(secret), fields(artifact = %name))]`
- **`#[instrument(...)]`:** ماكرو إجرائي من حزمة `tracing` يولّد تلقائيًا مقطع (`Span`) يدخل عند بداية الدالة ويخرج عند نهايتها، ويسجّل معاملات الدالة افتراضيًا كحقول مهيكلة تُصدَّر إلى `OTLP`.
- **`skip(secret)`:** يستثني المعامِل `secret` من التسجيل تمامًا (ومثله `skip_all` لاستثناء كل المعاملات والسماح فقط بما تصرّح به).
- **`%` مقابل `?` في `fields(...)`:** الرمز **`%`** (`artifact = %name`) ينسّق القيمة عبر **`std::fmt::Display`** (نص نظيف بلا علامات اقتباس إضافية)، بينما الرمز **`?`** (`err = ?e`) ينسّقها عبر **`std::fmt::Debug`** (تمثيل تنقيح مهيكل مناسب للهياكل والأخطاء).

---

## مثال عملي: بوابة تحقق `SLSA` بـ Typestate + نشر سياق تتبّع `OTLP`

نبدأ أوّلًا ببوابة `Typestate` المختومة (`release_gate`): لا يمكن ترقية `ReleaseBundle<DraftBundle>` إلى `ReleaseBundle<SignedBundle>` إلا بعد مطابقة اسم الحزمة والبصمة والجهة المصدِّرة أمام `BuildPolicy` المثبَّتة على الخادم، مما يمنع استبدال إثبات المصدر (`Provenance Substitution`) بين ثنائيين مختلفين:

```rust
mod release_gate {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait BundleState: sealed::Sealed {}
    pub struct DraftBundle(());
    pub struct SignedBundle(());
    impl sealed::Sealed for DraftBundle {}
    impl sealed::Sealed for SignedBundle {}
    impl BundleState for DraftBundle {}
    impl BundleState for SignedBundle {}
    pub struct BuildPolicy {
        pub bundle_name: &'static str,
        pub expected_digest: &'static str,
        pub trusted_issuer: &'static str,
    }
    pub struct ReleaseBundle<S: BundleState> {
        name: &'static str,
        digest: &'static str,
        _s: PhantomData<fn() -> S>,
    }
    impl ReleaseBundle<DraftBundle> {
        pub fn new(name: &'static str, digest: &'static str) -> Self {
            Self { name, digest, _s: PhantomData }
        }
        pub fn attest(self, policy: &BuildPolicy, issuer: &str) -> Result<ReleaseBundle<SignedBundle>, &'static str> {
            if self.name == policy.bundle_name
                && self.digest == policy.expected_digest
                && issuer == policy.trusted_issuer
            {
                Ok(ReleaseBundle { name: self.name, digest: self.digest, _s: PhantomData })
            } else { Err("SLSA provenance mismatch") }
        }
    }
    impl ReleaseBundle<SignedBundle> {
        pub fn name(&self) -> &'static str { self.name }
    }
}

use release_gate::{BuildPolicy, DraftBundle, ReleaseBundle};
let raw = ReleaseBundle::<DraftBundle>::new("edge-gw", "e3b0c442");
let policy = BuildPolicy { bundle_name: "edge-gw", expected_digest: "e3b0c442", trusted_issuer: "github-actions-slsa3" };
let signed = raw.attest(&policy, "github-actions-slsa3").unwrap();
assert_eq!(signed.name(), "edge-gw");
println!("SLSA attested bundle={}", signed.name());
// SLSA attested bundle=edge-gw
```

بعد اجتياز بوابة التحقّق بنجاح، تنتقل خطوة الترقية إلى توليد مقطع تتبّع فرعي (`OtelSpan`) يرث نفس `trace_id` من المقطع الأب ويسجّل `parent_id` لربط رحلة الإصدار كاملة في أنظمة المراقبة الموزّعة (`OpenTelemetry`).

للمسار التشفيري الكامل بتوقيع Ed25519 (DSSE/PAE) عبر `SignedSlsaProvenance` و`TrustedRootPolicy` ومحلّل `parse_traceparent` القياسي، راجع [`examples/level-11-security/src/policy.rs`](../examples/level-11-security/src/policy.rs) و[`telemetry.rs`](../examples/level-11-security/src/telemetry.rs).

```rust
struct OtelSpan {
    trace_id: u128,
    span_id: u64,
    parent_id: Option<u64>,
    op: &'static str,
}

fn promote_span(bundle_name: &'static str, parent: &OtelSpan) -> OtelSpan {
    OtelSpan {
        trace_id: parent.trace_id,
        span_id: parent.span_id + 1,
        parent_id: Some(parent.span_id),
        op: bundle_name,
    }
}

let trace_id = 0x4bf92f3577b34da6a3ce929d0e0e4736_u128;
let root = OtelSpan { trace_id, span_id: 1, parent_id: None, op: "release" };
let child = promote_span("edge-gw", &root);
assert_eq!((child.trace_id, child.parent_id, child.op), (trace_id, Some(1), "edge-gw"));
println!("OTLP child span={} parent={:?}", child.span_id, child.parent_id);
// OTLP child span=2 parent=Some(1)
```

### خطّ سلسلة التوريد (`cargo-auditable`, `cosign`) وتتبّع `OpenTelemetry` (`tracing`)

في خط الإنتاج الفعلي، نضمّن بيانات التبعيات داخل الثنائي بـ `cargo-auditable` ثم نتحقق من إثبات مصدر `SLSA` الموقّع عبر `cosign` قبل النشر:

```bash
cargo auditable build --release --locked && cargo audit bin target/release/edge-gw
cosign verify-blob-attestation --type slsaprovenance1 --bundle target/release/edge-gw.intoto.jsonl.bundle --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-identity-regexp '^https://github\.com/<org>/<repo>/\.github/workflows/release\.yml@refs/tags/v.*$' target/release/edge-gw
```

وبعد التحقق من سلامة الثنائي وإثبات مصدره، يربط المقطع التالي سجلات النشر بـ `OpenTelemetry` مع حجب الأسرار عبر `skip(secret)`:

```rust
// [خارجي: يتطلب tracing و tracing-subscriber و tracing-opentelemetry و opentelemetry_sdk و opentelemetry-otlp]
use tracing::instrument;
use tracing_subscriber::prelude::*;
fn init_telemetry(tracer: opentelemetry_sdk::trace::Tracer) {
    tracing_subscriber::registry().with(tracing_opentelemetry::layer().with_tracer(tracer)).init();
}
#[instrument(skip(secret), fields(artifact = %name))] // skip(secret) يحجب السر من OTLP!
fn deploy_release(name: &str, secret: &str) {
    let _ = secret;
    tracing::info!("SLSA verified; deploying");
}
```

- **حزمة عملية:** جرّب منع `Deserialize` عن `SlsaProvenance`/`SbomComponent`، وسقوف `MAX_PROVENANCE_PAYLOAD_BYTES` و `MAX_SBOM_COMPONENTS` و `MAX_PROVENANCE_FIELD_LEN` مع `SignedSlsaProvenance` و `TrustedRootPolicy` في [`policy/provenance.rs`](../examples/level-11-security/src/policy/provenance.rs)، ومحلّل `traceparent` في [`telemetry.rs`](../examples/level-11-security/src/telemetry.rs) داخل [`examples/level-11-security`](../examples/level-11-security).
- **مختبر بداية عملي (`Starter Lab`):** طبّق بوابة `Typestate` للتحقق من `SLSA` (`Artifact<Unverified>` -> `Artifact<ProvenanceVerified>`) ومحلّل W3C `traceparent` مع `child_traceparent` في [`ex-11-hardening`](../exercises/ex-11-hardening/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-11-hardening`.

### خطأ قريب (Near-Miss)

بعد ربط النشر بـ `OpenTelemetry`، انظر كيف يمنع المترجم نفسه تجاوز بوابة `SLSA` وقت الترجمة عند محاولة نشر حزمة ما زالت في حالة `PendingCheck` قبل التحقق من مصدرها:

```rust
mod release_gate {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }
    pub trait BundleStage: sealed::Sealed {}

    pub struct PendingCheck(());
    pub struct Attested(());
    impl sealed::Sealed for PendingCheck {}
    impl sealed::Sealed for Attested {}
    impl BundleStage for PendingCheck {}
    impl BundleStage for Attested {}

    pub struct ReleaseBundle<S: BundleStage> {
        _s: PhantomData<fn() -> S>,
    }

    impl ReleaseBundle<PendingCheck> {
        pub fn new() -> Self {
            Self { _s: PhantomData }
        }
    }
}

use release_gate::{Attested, ReleaseBundle};

fn publish(_: &ReleaseBundle<Attested>) {}
// ❌ محاولة نشر حزمة إصدار لم تجتَز التحقق من إثبات مصدر SLSA بعد!
publish(&ReleaseBundle::new()); // E0308: mismatched types
```

**لماذا يفشل؟** بوابة `Typestate` المختومة عبر `mod sealed` و`PhantomData<fn() -> S>` تمنع وقت الترجمة (`E0308: mismatched types`) تجاوز التحقق أو اصطناع `ReleaseBundle<Attested>`؛ بينما يتكفّل مسار التشغيل في `policy.rs` بالتحقق التشفيري (`Ed25519` `DSSE`/`PAE`) أمام جذر ثقة مثبَّت على الخادم (`TrustedRootPolicy`) لا يُقرأ من ملف الإثبات.

---

## خريطة أدوات سلسلة التوريد المتقدمة والمراقبة الموزَّعة في Rust

| الأداة / المعيار | الدور الهندسي | الأمر أو الحزمة في منظومة Rust |
| --- | --- | --- |
| **`cargo-auditable`** | يضغط قائمة التبعيات داخل قسم `.dep-v0` في ثنائي `ELF` | `cargo auditable build --release --locked` ثم `cargo audit bin ./app` |
| **CycloneDX / SPDX (`SBOM`)** | جرد معياري آلي لكل تبعية وإصدارها وترخيصها للتدقيق والأمن | `cargo cyclonedx` / `cargo-sbom` (تُرفق مع كل إصدار) |
| **`SLSA` + `Sigstore` (`cosign`)** | إثبات مصدر `in-toto` موقَّع بلا مفاتيح طويلة الأمد (OIDC + Fulcio + Rekor) | `cosign attest-blob` + `cosign verify-blob-attestation --type slsaprovenance1 --bundle ...` |
| **`OpenTelemetry` (`OTLP`)** | ربط `tracing` spans عبر الخدمات مع `traceparent`/`tracestate` (W3C) | `tracing` + `tracing-opentelemetry` + `opentelemetry-otlp` |

## المسؤولية المشتركة في السحابة والركائز الثلاث للمراقبة

في السحابة يحمي المزوّد البنية التحتية (**Security *of* the Cloud**)، بينما يحمي مهندس Rust الحاوية والهوية وسلسلة التوريد (**Security *in* the Cloud**) ويراقب تشغيلها عبر **ركائز المراقبة الثلاث**.

- **المسؤولية المشتركة (AWS Shared Responsibility):**
  - **أمن السحابة (*of* the Cloud — المزوّد):** مراكز البيانات، العتاد الفيزيائي، الشبكة التحتية، وطبقة المحاكاة الافتراضية.
  - **الأمن داخل السحابة (*in* the Cloud — مهندس Rust):** تشغيل ثنائي Rust داخل حاوية مصغّرة غير جذرية (`non-root` / `distroless`)، هويات **IAM بأقل صلاحية (Least Privilege)**، وتوقيع الثنائيات بـ **SBOM** و **SLSA**.
- **الركائز الثلاث للمراقبة (3 Pillars of Observability عبر `tracing` + `OpenTelemetry`/`OTLP`):**
  - **السجلات المهيكلة (Structured Logs):** أحداث JSON مفهرسة ومرتبطة بـ `trace_id`/`span_id` مع حجب الأسرار (`#[instrument(skip(secret))]`).
  - **المقاييس (Metrics):** عدّادات ومؤشرات زمن الاستجابة (`p99`) ونسبة الأخطاء لتفعيل التنبيهات والتوسّع التلقائي بتكلفة منخفضة ثابتة.
  - **التتبع الموزَّع (Distributed Traces):** ربط رحلة الطلب بين الخدمات عبر `traceparent` و `tracestate` وتصديرها ببروتوكول `OTLP`.

## لماذا يعمل هكذا ومتى يتوقف؟

### لماذا يعمل التحقق من المصدر هكذا؟

- **لماذا نحذف `Deserialize` عن `SlsaProvenance`/`SbomComponent` ونفرض سقوف فك الترميز؟** إبقاء `Deserialize` يترك بابًا خلفيًا لتحليل JSON غير موقَّع؛ لذا نلغيه وقت الترجمة (`E0277`) ونحصر الإدخال في `SignedSlsaProvenance` مع `#[serde(deny_unknown_fields)]` وسقف `64 KiB` التدفّقي، ثم نتحقق من `Ed25519` فوق `DSSE PAE` قبل فك الترميز القانوني المقيَّد بـ `MAX_SBOM_COMPONENTS` و `MAX_PROVENANCE_FIELD_LEN`.
- **لماذا نفصل `TrustedRootPolicy` (بلا `Deserialize`) عن `SignedSlsaProvenance`؟** لو حمل الإثبات المُرْسَل حقل الباني الموثوق (`trusted_builder`) لاستطاع المهاجم تزويره ليطابق نفسه؛ تثبيت `expected_builder_id` والمفتاح العام `Ed25519` على الخادم والتحقق من توقيع DSSE/PAE أولًا قبل مطابقة `builder_id` و`artifact_name` و`SBOM` و`SHA-256` يمنع الإثبات الذاتي واستبدال الإثبات (`Provenance Substitution`).
- **إعادة استخدام بدائيات `stack-buf-primitives` دون تكرار:** تعتمد وحدات `telemetry.rs` و `policy/provenance.rs` و `policy/artifact.rs` على `FixedBuf` و `FixedAscii` من حزمة `stack-buf-primitives` لترميز DSSE/PAE على المكدّس وتنسيق بصمات `SHA-256` السداسية عشرية بزمن $O(1)$ وبلا مسارات `panic!` أو تكرار مخازن مكدّس محلية، مع بقاء `#![forbid(unsafe_code)]` صارمًا.

### حدود الضمان وتوازن المراقبة

- **لماذا `cargo-auditable` مهم بعد النشر — وما حدوده؟** عند ظهور ثغرة CVE جديدة لاحقًا، تفحص الثنائيات المنشورة في الإنتاج مباشرةً (`cargo audit bin`) بقراءة القسم `.dep-v0` (الذي **لا يُزال مع `strip = true`**، وتثبت بقاءه بـ `readelf -S`) دون الوصول لمجلد البناء أو `Cargo.lock`؛ لكنه يغطي حزم Rust فقط، فتظل أدوات مستوى الحاوية مثل **`Trivy`** و **`Syft`** لازمة لرصد مكتبات C الديناميكية (`libssl`/`glibc`).
- **متى يتوقف `SLSA` + `Sigstore` عن حمايتك؟** توقيع SLSA يثبت أن الثنائي بُني بأمان من Commit محدَّد في CI معزول، لكنه **لا يضمن خلو الكود المصدري نفسه من ثغرات أو تبعيات خبيثة** — لذا يتكامل مع مراجعة التبعيات (`cargo-vet`/`cargo-deny`) والاختبار العشوائي ([درس 9.4](../level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md)).
- **توازن كلفة المراقبة (Sampling & Batching):** تصدير 100% من مقاطع `OTLP` بشكل متزامن في مسار ساخن يرهق الشبكة ويزيد الكمون؛ استخدم **Head/Tail Sampling** و **`BatchSpanProcessor`** بطابور محدود خارج الخيط الحرج.

## خطأ شائع

> **الخطأ:** توليد SBOM يدويًا دون ربطه ببصمة الثنائي الموقَّع (`SLSA`)، أو استخدام تعبير نمطي فضفاض في `--certificate-identity-regexp` يقبل أي فرع/مستودع، أو تسجيل أسرار (Tokens/PII) في حقول `tracing` المُصدَّرة لـ `OTLP`.
> **التصحيح:** ولّد الـ SBOM وإثبات **SLSA** تلقائيًا في CI معزول واربطهما ببصمة `SHA-256`، وقيّد التحقق بـ `--certificate-oidc-issuer` وتعبير نمطي محكم (`^...$`) للمستودع والوسم، واحجب الأسرار في `tracing` عبر `#[instrument(skip(secret))]` أو `skip_all`.

## توقّع النتيجة

في ترويسة **W3C `traceparent`** (`00-<trace-id>-<parent-id>-01`) بين خدمتين، ما الذي يتطابق وما الذي يتغير؟

```rust
let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
let child = format!(
    "00-{}-{}-01",
    "4bf92f3577b34da6a3ce929d0e0e4736",
    "b7ad6b7169203331",
);
println!("{parent}\n{child}");
```

<details><summary>تحقق من توقعك</summary>

يتطابق **`trace-id`** (`4bf92f3577b34da6a3ce929d0e0e4736`، بطول 32 محرفًا ست عشريًا صغيرًا) لربط الرحلة كاملة في Jaeger/Tempo، بينما يتغير **`parent-id`** (`00f067aa0ba902b7` -> `b7ad6b7169203331`، بطول 16 محرفًا ست عشريًا صغيرًا) لتمييز كل خطوة فرعية مع تسجيل المقطع الأب.
</details>

## تحدي

اكتب `parse_span_link(hdr: &str) -> Option<(&str, &str, bool)>` تتحقق من رابط تتبّع مهيكل بصيغة `v1:<span_id>:<shard_id>:<sampled>` (4 أجزاء مفصولة بـ `':'`): الإصدار `"v1"`، و`span_id` بطول 16 محرفًا ست عشريًا صغيرًا غير صفري بالكامل، و`shard_id` بطول 8 محارف ست عشرية صغيرة غير صفرية بالكامل، و`sampled` (`"0"` أو `"1"`)، مع رفض أي أجزاء إضافية بلا `panic!`، واختبر الحالات الصالحة والفاسدة عبر `assert_eq!`.

<details><summary>الحل المقترح</summary>

```rust
fn is_nonzero_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        && s.bytes().any(|b| b != b'0')
}

fn parse_span_link(hdr: &str) -> Option<(&str, &str, bool)> {
    let mut parts = hdr.split(':');
    let (ver, span_id, shard_id, sampled_str) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some()
        || ver != "v1"
        || !is_nonzero_lower_hex(span_id, 16)
        || !is_nonzero_lower_hex(shard_id, 8)
    {
        return None;
    }
    let sampled = match sampled_str {
        "1" => true,
        "0" => false,
        _ => return None,
    };
    Some((span_id, shard_id, sampled))
}

assert_eq!(
    parse_span_link("v1:00f067aa0ba902b7:1a2b3c4d:1"),
    Some(("00f067aa0ba902b7", "1a2b3c4d", true)),
);
assert_eq!(parse_span_link("v2:00f067aa0ba902b7:1a2b3c4d:1"), None);
assert_eq!(parse_span_link("v1:00f067aa0ba902b7:1a2b3c4d:1:extra"), None);
assert_eq!(parse_span_link("v1:00F067AA0BA902B7:1a2b3c4d:1"), None);
assert_eq!(parse_span_link("v1:0000000000000000:1a2b3c4d:1"), None);
assert_eq!(parse_span_link("v1:00f067aa0ba902b7:00000000:0"), None);
assert_eq!(parse_span_link("v1:00f067aa0ba902b7:1a2b3c4d:2"), None);
println!("structured span link parser verified");
// structured span link parser verified
```
</details>

---

- ضمّن شجرة التبعيات داخل قسم `.dep-v0` بالثنائي بـ **`cargo-auditable`** لفحص ما بعد النشر (`cargo audit bin`)، وأرفق **SBOM** (`CycloneDX` للأمن/VEX أو `SPDX` للتراخيص والامتثال).
- اعتمد **SLSA Level 3** مع توقيع **`Sigstore`/`Ed25519` (`DSSE`/`PAE`)** أمام جذر ثقة خادمي (`TrustedRootPolicy` بلا `Deserialize`) وافرض بوابة التحقق وقت الترجمة بـ **`mod sealed` و`PhantomData<fn() -> S>`**.
- اربط الخدمات الموزَّعة عبر **W3C `traceparent`/`tracestate`** بـ **`tracing` + `OpenTelemetry` (`OTLP`)** مع **Head/Tail Sampling** و **`BatchSpanProcessor`** وحجب الأسرار عبر `#[instrument(skip(secret))]`.

**المصادر:** [`cargo-auditable`](https://github.com/rust-secure-code/cargo-auditable)، [CycloneDX](https://cyclonedx.org/specification/overview/) & [SPDX Specs](https://spdx.dev/use/specifications/)، [SLSA (`slsa.dev`)](https://slsa.dev/) & [Sigstore](https://docs.sigstore.dev/) ([`cosign`](https://docs.sigstore.dev/cosign/overview/)، [Fulcio](https://docs.sigstore.dev/certificate_authority/overview/)، [Rekor](https://docs.sigstore.dev/logging/overview/))، [OpenTelemetry Rust (`tracing-opentelemetry`)](https://opentelemetry.io/docs/languages/rust/) & [W3C Trace Context](https://www.w3.org/TR/trace-context/) | **السابق:** [11.4 داخليات Linux المتقدمة](04-advanced-linux-internals-io-uring-and-isolation.md) | **التالي:** [12.1 الاختبار الخصائصي (`proptest`)](../level-12-formal-verification-and-capstone/01-property-based-testing-proptest.md) | **الدليل:** [دليل المستوى](./README.md)
