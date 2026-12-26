# 11.5 أمن سلسلة التوريد المتقدم (`SBOM`, `SLSA`) والمراقبة الموزَّعة (`OpenTelemetry`)

في الأنظمة الإنتاجية لا يكفي فحص `Cargo.lock` أثناء التطوير؛ يجب تضمين **قائمة مكونات برمجية (`SBOM` — Software Bill of Materials)** داخل الثنائي نفسه، وإصدار **إثبات مصدر بناء غير قابل للتزوير (`SLSA` — Supply-chain Levels for Software Artifacts)** يربط بصمة `SHA-256` للثنائي بالمصدر وخط البناء المعزول، مع ربط تتبّع الخدمات عبر **`OpenTelemetry`** دون تسريب أسرار.

**خريطة الدرس:** برنامج عملي لقاعدة «التحقق قبل التحليل» ← قوائم مكونات البرمجيات وتضمينها في الثنائي ← مستويات إثبات مصدر البناء والتوقيع بلا مفاتيح ← ربط بوابة النشر ومنع استبدال الإثبات ← المراقبة الموزَّعة وحجب الأسرار ← مثال عملي وخطأ الأنواع ← ملحق التحصين المتقدّم للإنتاج.

## برنامجك الأول: التحقق التشفيري قبل تحليل الحمولة (`Verify-Before-Parse`)

**المشكلة:** تحليل إثبات مصدر (`SLSA`) أو ملف `JSON` غير موثوق قبل التحقق من حجمه وتوقيعه التشفيري يعرّض المحلّل لهجمات استنفاد الذاكرة وثغرات التحليل.

**التشبيه:** قاعدة `Verify-Before-Parse` تشبه **فحص وزن الظرف وختم الشمع الرسمي عند البوابة قبل فتحه وقراءة ما بداخله**: أي ظرف مكسور الختم يُرفض مغلقًا فورًا؛ ويتوقف التشبيه لأن التوقيع السليم يثبت هوية المُصدِر فقط ولا يغني عن فحص حدود الحقول بعد فكّ الترميز.

```rust
const MAX_PAYLOAD: usize = 64 * 1024;
const MAX_FIELD_LEN: usize = 256;

fn verify_and_decode(payload: &[u8], sig_ok: bool) -> Result<&str, &'static str> {
    (payload.len() <= MAX_PAYLOAD).then_some(()).ok_or("payload exceeds 64 KiB cap")?;
    sig_ok.then_some(()).ok_or("invalid DSSE signature")?;
    let text = std::str::from_utf8(payload).map_err(|_| "malformed canonical payload")?;
    (text.len() <= MAX_FIELD_LEN).then_some(()).ok_or("canonical field exceeds cap")?;
    Ok(text)
}

println!("bad={:?}", verify_and_decode(&[0xff, 0xfe], false));
// bad=Err("invalid DSSE signature")
println!("ok={:?}", verify_and_decode(b"builder=gha-slsa3", true));
// ok=Ok("builder=gha-slsa3")
```

**شرح خطوةً بخطوة:**
1. تفحص الدالة سقف الحجم (`MAX_PAYLOAD`) ثم صلاحية التوقيع (`sig_ok`) أولًا، فتُرفض البايتات الفاسدة `[0xff, 0xfe]` بخطأ التوقيع قبل وصولها أصلًا إلى `from_utf8`.
2. بعد اجتياز بوابة التوقيع فقط، تفكّ `UTF-8` وتتحقق من سقف طول الحقل (`MAX_FIELD_LEN`) قبل إرجاع النص الصالح `Ok("builder=gha-slsa3")`.

**حدود الملكية والترابط المنهجي:**

- **نطاق هذا الدرس (`11.5`):** يمتلك توثيق سلسلة التوريد **بعد البناء** (`SBOM` بصيغتَي `CycloneDX`/`SPDX` وتضمين `cargo-auditable`، وإثبات مصدر `SLSA`، والتوقيع بلا مفاتيح عبر `Sigstore`) إلى جانب المراقبة الموزَّعة (`OpenTelemetry`/`OTLP`).
- **التكامل مع المستويات السابقة:** يمتلك [الدرس 9.4](../level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md) نظافة سلسلة التوريد **وقت البناء** (`cargo-audit`، `cargo-deny`، `cargo-vet`، والـ Fuzzing)، ويمتلك [الدرس 7.5](../level-07-unsafe-ffi-and-miri/05-sanitizers-tracing-and-core-dumps.md) تأسيس `tracing`، بينما يحتفظ [الدرس 6.7](../level-06-web-and-application-security/07-owasp-2020-2026-matrix-and-rust-defenses.md) بصفوف فهرس `OWASP` موجزة فقط.

---

## 1. قوائم المكونات البرمجية (`SBOM`) وتضمينها داخل الثنائي (`cargo-auditable`)

**المشكلة:** عند اكتشاف ثغرة مسجّلة في **قائمة الثغرات الشائعة (`CVE` — Common Vulnerabilities and Exposures)** بعد أشهر من النشر، كيف تعرف فورًا هل الثنائي العامل في الإنتاج يحتوي الحزمة المصابة أم لا؟

**التشبيه:** قائمة `SBOM` تشبه **ملصق المكونات الغذائي المطبوع على العبوة نفسها** بدل ورقة منفصلة تضيع بعد الشراء؛ و`cargo-auditable` يطبع هذا الملصق مضغوطًا داخل قسم `.dep-v0` في ملف **التنفيذي (`ELF`)**؛ ويتوقف التشبيه لأن `.dep-v0` يغطي حزم Rust فقط ولا يرصد مكتبات C الديناميكية (`libssl`/`glibc`).

يعتمد الإنتاج ثلاثة معايير وأدوات متكاملة:

- **`CycloneDX v1.7`** (معيار OWASP / `ECMA-424` الطبعة الثانية، ديسمبر 2025): صُمّمت لأمن التطبيقات وتدعم **`VEX`** (*Vulnerability Exploitability eXchange*) لبيان هل الثغرة قابلة للاستغلال في سياقك؛ تُولَّد بـ `cargo cyclonedx`.
- **`SPDX 3.0`** (مؤسسة Linux — امتداد `ISO/IEC 5962`): صُمّمت للامتثال القانوني وتتبع التراخيص والملكية الفكرية بجانب الأمن؛ تُولَّد بـ `cargo-sbom`.
- **`cargo-auditable` (القسم `.dep-v0` داخل الثنائي):** لأن ملفات `SBOM` الخارجية قد تنفصل عن الثنائي المنشور، يضغط `cargo-auditable` شجرة تبعيات Rust بصيغة JSON مضغوطة بـ `zlib` داخل قسم خاص **`(.dep-v0)`** في ثنائي `ELF` نفسه (بضعة كيلوبايتات فقط).
  - **بقاء `.dep-v0` بعد `strip = true`:** تجريد الرموز لا يحذف `.dep-v0` لأنه قسم بيانات مخصّص؛ تحقّق منه بـ `readelf -S target/release/edge-gw | grep dep-v0`.
  - **حدود النطاق:** يرصد `cargo-auditable` حزم Rust من `Cargo.lock` فقط، لذا يفحص `cargo audit bin ./edge-gw` الثنائي مباشرةً بينما تظل أدوات الحاويات (**`Trivy`** أو **`Syft`**) لازمة لرصد مكتبات C الديناميكية (`libssl`/`glibc`).

---

## 2. مستويات `SLSA v1.2` والتوقيع بلا مفاتيح طويلة الأمد (`Sigstore`)

**المشكلة:** كيف نثبت أن الثنائي بُني فعلًا من `Commit` محدّد داخل خادم `CI` معزول، دون تخزين مفتاح توقيع طويل الأمد قد يُسرَق؟

**التشبيه:** **`Sigstore`** يشبه **تصريح دخول مطار مؤقتًا يصدر لـ 10 دقائق فقط بعد التحقق من هويتك عبر بروتوكول الهوية (`OIDC` — OpenID Connect) ويُسجَّل في دفتر عام غير قابل للشطب (`Rekor`) ثم يُتلَف القلم فور التوقيع**؛ ويتوقف التشبيه لأن إثبات `SLSA` يضمن نزاهة البناء فقط ولا يضمن خلو الكود المصدري من ثغرات.

يضم إطار **`SLSA v1.2`** (نوفمبر 2025) مسارَي **`Build Track` (`L1`–`L3`)** و **`Source Track` (`L1`–`L4`)** (حتى المراجعة الثنائية عند `L4`):

| مستوى `SLSA` (`Build`) | الضمان الفعلي | ما الذي يمنعه وما حدوده؟ |
| --- | --- | --- |
| **Level 1** | وجود إثبات مصدر (`Provenance`) يوثّق كيف بُني الثنائي | يمنع أخطاء النشر، لكنه غير موقَّع من باني معزول |
| **Level 2** | خدمة بناء مستضافة (`Hosted CI`) تُنتج إثباتًا موقَّعًا | يمنع التزوير بعد البناء، لكن سكربت البناء قد يصل للتوقيع |
| **Level 3** | باني `CI` معزول ومؤقت يصدر بيان **`in-toto`** غير قابل للتزوير | طبقة التحكم توقّع ربط `SHA-256` بـ `builder.id` والـ Commit؛ لا يشترط بناءً حتميًا |

ولأن تخزين مفاتيح توقيع خاصة طويلة الأمد داخل خوادم `CI` مخاطرة كبرى، يوفّر **`Sigstore`** توقيعًا مؤقتًا مبنيًا على الهوية (**`Keyless Signing`**):
1. يحصل خط `CI` (مثل GitHub Actions) على رمز **`OIDC`** مؤقت يثبت المستودع والـ Workflow والـ Git Ref.
2. يولّد **`cosign`** زوج مفاتيح مؤقتًا في الذاكرة ويطلب من سلطة الشهادات **`Fulcio`** شهادة رقمية قياسية (`X.509`) تعيش ~10 دقائق فقط.
3. يوقّع `cosign` بيان `in-toto` ويسجّله في سجل الشفافية الثابت **`Rekor`** (شجرة ميركل إلحاق-فقط)، ثم **يُتلف المفتاح الخاص المؤقت فورًا**.

```text
  Git Commit ──▶ Isolated CI (OIDC Token) ──▶ Fulcio CA (شهادة X.509 لـ 10 دقائق)
                        │                                      │
                        ▼                                      ▼
               cargo auditable build                 cosign attest-blob (DSSE)
             (ELF + قسم .dep-v0 SBOM)                 ──▶ Rekor Transparency Log
                        │                                      │
                        └──────────────┬───────────────────────┘
                                       ▼
              ReleaseBundle<DraftBundle>::attest(&policy, issuer)
                     ──▶ ReleaseBundle<SignedBundle> ──▶ promote()
```

---

## 3. ربط بوابة النشر بثوابت `SLSA` ومنع استبدال الإثبات

**المشكلة:** لو حمل ملف إثبات المصدر القادم من الشبكة حقل `trusted_issuer` أو أمكن تمرير ثنائي غير موثّق إلى دالة النشر، لاخترق مهاجم سلسلة التوريد عبر **استبدال الإثبات (`Provenance Substitution`)**.

**التشبيه:** يشبه ذلك **مقارنة ختم الجمارك على الطرد بسجلّ الميناء المثبّت لديك** لا بورقة أحضرها السائق معه؛ ويتوقف التشبيه لأننا في Rust نُحيل منع تجاوز البوابة إلى المترجم نفسه.

*(تذكير سريع: شرحنا تأسيس `Typestate` و `mod sealed` في [2.6](../level-02-domain-and-abstractions/06-typestate-and-invariants.md) و[2.6ب](../level-02-domain-and-abstractions/06b-typestate-hardening-and-type-level-programming.md)، وتطبيقه على الرموز في [5.3](../level-05-web-and-databases/03-auth-oauth2-oidc-jwt-paseto.md)).*

هنا نركّز على **ثوابت سلسلة التوريد**: تثبيت `BuildPolicy` على الخادم، وحذف `Deserialize` عن أنواع الإثبات الموثّقة:

```rust
struct BuildPolicy { name: &'static str, digest: &'static str, issuer: &'static str }
struct ImageDigest { name: &'static str, digest: &'static str }
fn verify_policy(img: &ImageDigest, p: &BuildPolicy, issuer: &str) -> bool {
    img.name == p.name && img.digest == p.digest && issuer == p.issuer
}
let pol = BuildPolicy { name: "edge-gw", digest: "e3b0c442", issuer: "gha-slsa3" };
let img = ImageDigest { name: "edge-gw", digest: "e3b0c442" };
assert!(!verify_policy(&img, &pol, "untrusted-ci"));
println!("policy_ok={}", verify_policy(&img, &pol, "gha-slsa3"));
// policy_ok=true
```

**شرح خطوةً بخطوة:**
1. تبقى `BuildPolicy` مثبَّتة على الخادم وتقارن **الثلاثي معًا** (`name` و`digest` و`issuer`) لمنع استبدال إثبات ثنائي قديم بآخر جديد.
2. لا يشتق نوع الإثبات الموثَّق `Deserialize` أبدًا، فلا يستطيع JSON قادم من الشبكة تجاوز بوابة التحقق.
3. تشغل علامة الحالة `PhantomData<fn() -> S>` صفر بايت (`0B`) وتفصل الحالة عن `Drop Check`.

---

## 4. المراقبة الموزَّعة (`tracing` + `OpenTelemetry` / `OTLP` و`W3C traceparent`)

**المشكلة:** عند عبور طلب واحد خمس خدمات موزَّعة، كيف نربط سجلاته ومقاطعه الزمنية في رحلة واحدة دون تسريب الأسرار أو بيانات الهوية الشخصية (`PII`)؟

**التشبيه:** ترويسة **`W3C traceparent`** تشبه **رقم تتبّع شحنة ثابتًا (`trace-id`) يرافق الطرد عبر كل محطة، مع رقم وصل محلي جديد (`parent-id`) في كل مستودع**؛ ويتوقف التشبيه لأن المراقبة الإنتاجية تتطلب أيضًا حجب الأسرار من المنبع عبر `#[instrument(skip(secret))]`.

تعتمد ترويستَا `W3C Trace Context` صيغة `traceparent` (`00-<trace-id>-<parent-id>-<trace-flags>`، بـ 4 أجزاء ست عشرية صغيرة غير صفرية) وترويسة `tracestate` (حتى 32 زوج `vendor=value`):

```rust
struct OtelSpan { trace_id: u128, span_id: u64, parent_id: Option<u64>, op: &'static str }
fn child_span(op: &'static str, p: &OtelSpan) -> OtelSpan {
    OtelSpan { trace_id: p.trace_id, span_id: p.span_id + 1, parent_id: Some(p.span_id), op }
}
let trace_id = 0x4bf92f3577b34da6a3ce929d0e0e4736_u128;
let root = OtelSpan { trace_id, span_id: 1, parent_id: None, op: "release" };
let child = child_span("edge-gw", &root);
assert_eq!((child.trace_id, child.parent_id, child.op), (trace_id, Some(1), "edge-gw"));
println!("OTLP child span={} parent={:?}", child.span_id, child.parent_id);
// OTLP child span=2 parent=Some(1)
```

**شرح خطوةً بخطوة:**
1. يرث المقطع الفرعي `child` نفس `trace_id` لربط كل الخدمات في رحلة واحدة.
2. يُنشئ `span_id` جديدًا ويُسند معرف الأب إلى `parent_id` لإعادة بناء المخطط الزمني للطلب.
3. في الإنتاج نربط `tracing` بمصدّر `OTLP` مع `skip(secret)` لحجب الأسرار (ينسّق `%` عبر `Display` و`?` عبر `Debug`):

```rust
// [خارجي: tracing, tracing-subscriber, tracing-opentelemetry]
use tracing::instrument;
use tracing_subscriber::prelude::*;

fn init_telemetry() {
    let layer = tracing_opentelemetry::layer();
    tracing_subscriber::registry().with(layer).init();
}

#[instrument(skip(secret), fields(artifact = %name))] // يحجب السر من OTLP
fn deploy_release(name: &str, secret: &str) {
    let _ = secret;
    tracing::info!("SLSA verified; deploying");
}
```

**شرح خطوةً بخطوة:**
1. تربط `init_telemetry` طبقة `tracing-opentelemetry` بسجل `tracing_subscriber` لتصدير المقاطع عبر بروتوكول `OTLP` (بروتوكول بيانات المراقبة المفتوحة — *OpenTelemetry Protocol*).
2. يستثني الماكرو `#[instrument(skip(secret), fields(artifact = %name))]` المعامل السرّي تمامًا من السجلات المصدَّرة بينما يوثّق اسم الحزمة المنشورة عبر `%name`.

---

## مثال عملي: بوابة تحقق `SLSA` بـ `Typestate` المختومة

**المشكلة:** نريد بوابة نشر داخل وحدة خاصة (`mod gate`) تستهلك `gate::Draft` وتعيد `gate::Signed` فقط عند تطابق الجهة المصدِّرة (`iss`) مع الجهة المتوقَّعة المثبّتة على الخادم (`exp`).

**التشبيه:** تشبه **ختم عبور أحادي الاتجاه**: بمجرد دخول مسودة الحزمة `gate::Draft` إلى `attest` تُستهلك بالقيمة (`self`) وتخرج حزمة موثّقة `gate::Signed` فقط إذا تحقق `iss == exp`؛ وتجد النسخة المختومة الكاملة بـ `mod sealed` في الملحق.

```rust
mod gate {
    pub struct Draft(&'static str);
    pub struct Signed(&'static str);
    impl Draft {
        pub fn new(name: &'static str) -> Self { Self(name) }
        pub fn attest(self, iss: &str, exp: &str) -> Result<Signed, &'static str> {
            (iss == exp).then_some(Signed(self.0)).ok_or("SLSA mismatch")
        }
    }
    impl Signed { pub fn name(&self) -> &'static str { self.0 } }
}
let raw = gate::Draft::new("edge-gw");
let signed = raw.attest("gha-slsa3", "gha-slsa3").unwrap();
println!("SLSA attested bundle={}", signed.name());
// SLSA attested bundle=edge-gw
```

**شرح خطوةً بخطوة:**
1. تُنشئ `gate::Draft::new("edge-gw")` مسودةً بحقل خاص داخل `mod gate`، وتستهلك `attest(self, iss, exp)` المسودة بالقيمة (`self`) فلا يمكن إعادة استخدام `raw` بعد الترقية.
2. يقارن التعبير `(iss == exp)` الجهة المصدِّرة القادمة مع الجهة المتوقَّعة المثبَّتة على الخادم؛ وعند عدم التطابق يعيد `Err("SLSA mismatch")`.
3. عند التطابق فقط يعيد `Ok(Signed(self.0))` فتنفتح دالة `signed.name()` للطباعة (ولعزل الحالات بسمة مختومة `mod sealed` راجع الملحق).

> **حزمة عملية ومختبر بداية:** راجع التحقق التشفيري الكامل بتوقيع Ed25519 (DSSE/PAE) و`TrustedRootPolicy` ومحلّل `traceparent` في [`examples/level-11-security/src/policy/provenance/`](../examples/level-11-security/src/policy/provenance/mod.rs) و[`telemetry.rs`](../examples/level-11-security/src/telemetry.rs)، وطبّق `Artifact::verify` و`parse_traceparent` أولًا في [`exercises/ex-11-hardening`](../exercises/ex-11-hardening/src/lib.rs).

### خطأ قريب (Near-Miss)

انظر كيف يمنع المترجم نفسه تجاوز بوابة `SLSA` وقت الترجمة عند محاولة نشر حزمة ما زالت في حالة `gate::Pending`:

```rust
mod gate {
    pub struct Pending(());
    pub struct Signed(());
    pub fn pending() -> Pending { Pending(()) }
    pub fn publish(_: &Signed) {}
}
let p = gate::pending();
// ❌ محاولة نشر حزمة لم تجتَز التحقق من إثبات مصدر SLSA بعد!
gate::publish(&p); // E0308: mismatched types
```

**لماذا يفشل؟** فصل حالتي `gate::Pending` و `gate::Signed` داخل وحدة خاصة `mod gate` يمنع وقت الترجمة (`E0308`) تمرير حزمة غير موثّقة إلى `gate::publish` أو اصطناع `gate::Signed` من خارج الوحدة.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نحذف `Deserialize` عن `SlsaProvenance`/`SbomComponent` ونفصل `TrustedRootPolicy`؟** إبقاء `Deserialize` يترك بابًا لتحليل JSON غير موقَّع؛ وحمل `trusted_builder` داخل ملف الإثبات يتيح للمهاجم تزويره! لذا نُزيل `Deserialize` وقت الترجمة ونثبّت جذر الثقة على الخادم.
- **متى يتوقف `SLSA` + `Sigstore` عن حمايتك؟** توقيع `SLSA` يثبت أن الثنائي بُني بأمان من Commit محدَّد في `CI` معزول، لكنه لا يضمن خلو الكود المصدري من ثغرات أو تبعيات خبيثة؛ لذا يتكامل مع `cargo-vet`/`cargo-deny` والاختبار العشوائي ([الدرس 9.4](../level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md)).
- **حدود `cargo-auditable`:** يغطي حزم Rust فقط؛ فتظل `Trivy`/`Syft` لازمة لمكتبات C في صورة الحاوية.

## خطأ شائع

> **الخطأ:** توليد `SBOM` يدويًا دون ربطه ببصمة الثنائي الموقَّع (`SLSA`)، أو استخدام تعبير نمطي فضفاض في `--certificate-identity-regexp` يقبل أي مستودع، أو تسجيل أسرار في حقول `tracing` المُصدَّرة لـ `OTLP`.
> **التصحيح:** ولّد `SBOM` وإثبات `SLSA` تلقائيًا في `CI` معزول واربطهما بـ `SHA-256`، وقيّد التحقق بـ `--certificate-oidc-issuer` وتعبير نمطي محكم (`^...$`)، واحجب الأسرار عبر `#[instrument(skip(secret))]`.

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

يتطابق **`trace-id`** (`4bf92f3577b34da6a3ce929d0e0e4736`، `32` محرفًا ست عشريًا صغيرًا) لربط الرحلة كاملة، بينما يتغير **`parent-id`** (`00f067aa0ba902b7` ← `b7ad6b7169203331`، `16` محرفًا) لتمييز كل خطوة فرعية.

</details>

## تحدي

اكتب `parse_span_link(hdr: &str) -> Option<(&str, &str, bool)>` تتحقق من رابط تتبّع بصيغة `v1:<span_id>:<shard_id>:<sampled>` (4 أجزاء مفصولة بـ `':'`): الإصدار `"v1"`، و`span_id` بطول `16` محرفًا ست عشريًا صغيرًا غير صفري بالكامل، و`shard_id` بطول `8` محارف ست عشرية صغيرة غير صفرية، و`sampled` (`"0"` أو `"1"`)، مع رفض أي أجزاء إضافية بلا `panic!`.

<details><summary>الحل المقترح</summary>

```rust
fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().any(|b| b != b'0')
        && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn parse_span_link(hdr: &str) -> Option<(&str, &str, bool)> {
    let mut p = hdr.split(':');
    let (v, sid, sh, sm) = (p.next()?, p.next()?, p.next()?, p.next()?);
    if p.next().is_some() || v != "v1" || !is_hex(sid, 16) || !is_hex(sh, 8) { return None; }
    Some((sid, sh, match sm { "1" => true, "0" => false, _ => return None }))
}
let ok = parse_span_link("v1:00f067aa0ba902b7:1a2b3c4d:1");
assert_eq!(ok, Some(("00f067aa0ba902b7", "1a2b3c4d", true)));
assert!(parse_span_link("v1:0000000000000000:1a2b3c4d:1").is_none());
println!("structured span link parser verified");
// structured span link parser verified
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

يجمع هذا الملحق تصميم **ظرف التوقيع القياسي المبهم (`DSSE` — Dead Simple Signing Envelope)** لفرض Verify-Before-Parse وقت الترجمة، وأوامر خط `cargo-auditable` و`cosign`، واستراتيجيات أخذ العينات والمسؤولية المشتركة في السحابة.

### 1. ظرف `DSSE` المبهم: فرض «التحقق قبل التحليل» وقت الترجمة وسقوف فك الترميز

لو اشتقّت `SlsaProvenance` أو `SbomComponent` السمة `Deserialize` مباشرةً، لاستطاع أي مستدعٍ تمرير JSON غير موقَّع إلى `serde_json::from_str` متجاوزًا فحص التوقيع وفاتحًا باب هجمات **استنزاف الذاكرة وحجب الخدمة (`OOM DoS`)**. يغلق التصميم الجذري هذا الحدّ عبر ثلاث طبقات:

1. **الإلزام وقت الترجمة (`E0277`) والتقسيم الوحداتي (`provenance/`):** إزالة `Deserialize` عن `SlsaProvenance` و`SbomComponent` تُجبر كل مدخل على المرور عبر **`SignedSlsaProvenance`**؛ وتنقسم الحزمة تحت `src/policy/provenance/` إلى `types.rs` للأنواع، `codec.rs` للترميز القانوني، `pae.rs` لـ **ترميز ما قبل المصادقة (`DSSE PAE`)**، و`verify.rs` للتحقق التشفيري.
2. **الظرف التدفّقي المغلق وتوحيد فكّ الترميز الست عشري:** يفرض الظرف `#[serde(deny_unknown_fields)]` وسقف **`MAX_PROVENANCE_PAYLOAD_BYTES` (`64 KiB`)** تدفّقيًا أثناء `Deserialize` قبل حجز ذاكرة غير مقيّدة، ويعيد استخدام `hex_decode_fixed` من `token-primitives` لفك توقيع `Ed25519` (`64` بايت) وبصمة `SHA-256` (`32` بايت) دون تكرار.
3. **مسار `DSSE PAE` المكدّس أولًا في التوقيع والتحقق:** يشترك `SignedSlsaProvenance::sign` والتحقق التشفيري في مسار **`FixedBuf`** على المكدّس أولًا (من `stack-buf-primitives`) بلا تخصيص كومة للحمولات المعتادة، مع مسار كومة احتياطي مقفول السقف للحمولات الأكبر، ثم فكّ الحقول القانونية بالاستعارة مع سقفَي **`MAX_SBOM_COMPONENTS` (`256`)** و **`MAX_PROVENANCE_FIELD_LEN` (`256` بايت)** تحت `#![forbid(unsafe_code)]`.

### 2. خطّ سلسلة التوريد الإنتاجي (`cargo-auditable` و`cosign`)

في خط النشر الإنتاجي، نضمّن بيانات التبعيات داخل الثنائي بـ `cargo-auditable` ثم نتحقق من إثبات مصدر `SLSA` الموقّع عبر `cosign` قبل الإطلاق:

```bash
# 1) تضمين SBOM داخل قسم .dep-v0 وفحص الثنائي الناتج مباشرةً:
cargo auditable build --release --locked \
  && cargo audit bin target/release/edge-gw

# 2) التحقق من إثبات مصدر SLSA الموقّع عبر Sigstore/cosign قبل النشر:
cosign verify-blob-attestation \
  --type slsaprovenance1 \
  --bundle target/release/edge-gw.intoto.jsonl.bundle \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp \
    '^https://github\.com/<org>/<repo>/\.github/workflows/release\.yml@refs/tags/v.*$' \
  target/release/edge-gw
```

### 3. استراتيجيات أخذ العينات (`Head` مقابل `Tail Sampling`) و`BatchSpanProcessor`

| الآلية | أين يُتخذ قرار الاحتفاظ بالرحلة؟ | الميزة الفارقة والمقايضة الهندسية |
| --- | --- | --- |
| **Head Sampling** | عند نقطة دخول الطلب الأولى (مثل 1%) | أقل استهلاك للموارد، لكنه قد يُسقط أخطاء `500` نادرة وذيول `p99` |
| **Tail Sampling** | في `OpenTelemetry Collector` بعد اكتمال الرحلة | يحتفظ بـ 100% من الرحلات الفاشلة والبطيئة، لكنه يتطلب ذاكرة وتوجيه `trace_id` |
| **`BatchSpanProcessor`** | في مهمة خلفية داخل عملية Rust | يجمع المقاطع في طابور محدود ويُسقط الزائد عند الاختناق بدل حجب الخيط الحرج |

### 4. المسؤولية المشتركة في السحابة والركائز الثلاث وخريطة الأدوات

- **المسؤولية المشتركة (AWS Shared Responsibility):** يحمي المزوّد البنية التحتية (*Security **of** the Cloud*)، بينما يحمي مهندس Rust الحاوية (`non-root`/`distroless`) وهويات **إدارة الهوية والوصول (`IAM`)** بأقل صلاحية وتوقيع الثنائيات بـ `SBOM`/`SLSA` (*Security **in** the Cloud*).
- **ركائز المراقبة الثلاث (`3 Pillars`):** السجلات المهيكلة (`Structured Logs` مع `skip(secret)` وحجب `Debug` على الأنواع السرية في مختبر `exercises/ex-11-hardening` وحزمة `examples/level-11-security`)، المقاييس (`Metrics` لـ `p99` والأخطاء)، والتتبع الموزَّع (`Distributed Traces` عبر `OTLP`).

| الأداة / المعيار | الدور الهندسي | الأمر أو الحزمة في Rust |
| --- | --- | --- |
| **`cargo-auditable`** | يضغط التبعيات في قسم `.dep-v0` بثنائي `ELF` | `cargo auditable build --release --locked` ثم `cargo audit bin` |
| **CycloneDX / SPDX** | جرد معياري آلي للتبعيات والأمن والتراخيص | `cargo cyclonedx` / `cargo-sbom` |
| **`SLSA` + `Sigstore`** | إثبات مصدر `in-toto` موقَّع (`OIDC` + `Fulcio` + `Rekor`) | `cosign attest-blob` + `cosign verify-blob-attestation` |
| **`OpenTelemetry` (`OTLP`)** | ربط `tracing` spans عبر الخدمات (`W3C traceparent`) | `tracing` + `tracing-opentelemetry` + `opentelemetry-otlp` |

### 5. تطبيق بوابة `release_gate` المختومة بالكامل

في الإنتاج نُغلق حقول `ReleaseBundle` وحالاته داخل وحدة خاصة مع `mod sealed` بحيث لا يوجد أي مسار قانوني لإنشاء `ReleaseBundle<SignedBundle>` خارج `attest`:

أولًا، نُغلق حالات الإصدار (`DraftBundle` و`SignedBundle`) خلف `mod sealed` ونعرّف سياسة البناء `BuildPolicy`:

```rust
mod release_types {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait BundleState: sealed::Sealed {}
    pub struct DraftBundle(());
    pub struct SignedBundle(());
    impl sealed::Sealed for DraftBundle {}
    impl sealed::Sealed for SignedBundle {}
    impl BundleState for DraftBundle {}
    impl BundleState for SignedBundle {}

    pub struct ReleaseBundle<S: BundleState> {
        name: &'static str,
        _s: PhantomData<fn() -> S>,
    }
    impl ReleaseBundle<DraftBundle> {
        pub fn draft(name: &'static str) -> Self { Self { name, _s: PhantomData } }
        pub fn name(&self) -> &'static str { self.name }
    }
}
assert_eq!(release_types::ReleaseBundle::draft("edge-gw").name(), "edge-gw");
assert_eq!(std::mem::size_of::<release_types::SignedBundle>(), 0);
```

**شرح خطوةً بخطوة:**
1. تحصر الوحدة الخاصة `sealed` تطبيق `BundleState` داخل الوحدة فقط فلا يمكن تزوير حالة إصدار خارجية.
2. يحمل النوعان `DraftBundle(())` و`SignedBundle(())` حقلًا خاصًا صفري الحجم، فتستحيل صناعتهما من خارج الوحدة.
3. نضيف في الخطوة التالية دالة الترقية الوحيدة `attest` التي تتحقّق من تطابق السياسة قبل إتاحة `name()`.

ثانيًا، ننفّذ انتقال `DraftBundle` ← `SignedBundle` عبر `attest` ونتحقّق من استخراج اسم الحزمة بعد المصادقة فقط:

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
        pub fn attest(
            self, pol: &BuildPolicy, issuer: &str,
        ) -> Result<ReleaseBundle<SignedBundle>, &'static str> {
            let ok = self.name == pol.bundle_name
                && self.digest == pol.expected_digest
                && issuer == pol.trusted_issuer;
            if ok {
                Ok(ReleaseBundle { name: self.name, digest: self.digest, _s: PhantomData })
            } else {
                Err("SLSA provenance mismatch")
            }
        }
    }
    impl ReleaseBundle<SignedBundle> { pub fn name(&self) -> &'static str { self.name } }
}
let pol = release_gate::BuildPolicy {
    bundle_name: "edge-gw", expected_digest: "e3b0c442", trusted_issuer: "gha-slsa3",
};
let raw = release_gate::ReleaseBundle::new("edge-gw", "e3b0c442");
let signed = raw.attest(&pol, "gha-slsa3").unwrap();
assert_eq!(signed.name(), "edge-gw");
```

**شرح خطوةً بخطوة:**
1. تستهلك `attest(self, pol, issuer)` المسودة بالقيمة وتتحقّق من تطابق الاسم والبصمة والمُصدِر الموثوق مع `BuildPolicy`.
2. لا تُتاح دالة `name(&self)` إلا على `ReleaseBundle<SignedBundle>`، فيستحيل نشر حزمة لم تجتز بوابة التحقق.
3. يؤكّد السطر الأخير نجاح الترقية لحزمة `"edge-gw"` الموثَّقة من `"gha-slsa3"`.

- **بوابة السياسة وآلة حالة المخرجات:** تجمع [`examples/level-11-security/src/policy.rs`](../examples/level-11-security/src/policy.rs) آلة الحالة المختومة في [`examples/level-11-security/src/policy/artifact.rs`](../examples/level-11-security/src/policy/artifact.rs) (`Artifact<Unverified>` إلى `Artifact<ProvenanceVerified>`).
- **أنواع وترميز وتغليف `SLSA`:** تفصل الحزمة تعريفات `TrustedRootPolicy` و`SbomComponent` في [`provenance/types.rs`](../examples/level-11-security/src/policy/provenance/types.rs)، والترميز الثنائي الحتمي في [`provenance/codec.rs`](../examples/level-11-security/src/policy/provenance/codec.rs)، وتغليف `DSSE PAE` على المكدّس في [`provenance/pae.rs`](../examples/level-11-security/src/policy/provenance/pae.rs).
- **التحقق الكامل وبدائيات التوثيق:** ينفّذ [`provenance/verify.rs`](../examples/level-11-security/src/policy/provenance/verify.rs) (`verify_artifact_provenance` و`compute_sha256_hex`) التحقق بالاعتماد على بدائيات التوثيق المشتركة في [`examples/token-primitives/src/lib.rs`](../examples/token-primitives/src/lib.rs).

---

- ضمّن شجرة التبعيات في `.dep-v0` بـ **`cargo-auditable`** لفحص ما بعد النشر (`cargo audit bin`)، وأرفق **SBOM** (`CycloneDX`/`VEX` للأمن أو `SPDX` للتراخيص).
- اعتمد **SLSA Level 3** مع توقيع `Sigstore`/`Ed25519` (`DSSE`/`PAE`)، وأزِل `Deserialize` عن `SlsaProvenance`/`SbomComponent` لفرض التحقق قبل التحليل مع بوابة `Typestate` المختومة.
- اربط الخدمات بـ **W3C `traceparent`** عبر `tracing` + `OpenTelemetry` (`OTLP`) مع `Head`/`Tail Sampling` و`BatchSpanProcessor` وحجب الأسرار بـ `#[instrument(skip(secret))]`.

**المصادر:** [`cargo-auditable`](https://github.com/rust-secure-code/cargo-auditable)، [CycloneDX](https://cyclonedx.org/specification/overview/) & [SPDX Specs](https://spdx.dev/use/specifications/)، [SLSA (`slsa.dev`)](https://slsa.dev/) & [Sigstore](https://docs.sigstore.dev/) ([`cosign`](https://docs.sigstore.dev/cosign/overview/)، [Fulcio](https://docs.sigstore.dev/certificate_authority/overview/)، [Rekor](https://docs.sigstore.dev/logging/overview/))، [OpenTelemetry Rust (`tracing-opentelemetry`)](https://opentelemetry.io/docs/languages/rust/) & [W3C Trace Context](https://www.w3.org/TR/trace-context/) | **السابق:** [11.4 داخليات Linux المتقدمة](04-advanced-linux-internals-io-uring-and-isolation.md) | **التالي:** [12.1 الاختبار الخصائصي (`proptest`)](../level-12-formal-verification-and-capstone/01-property-based-testing-proptest.md) | **الدليل:** [دليل المستوى](./README.md)
