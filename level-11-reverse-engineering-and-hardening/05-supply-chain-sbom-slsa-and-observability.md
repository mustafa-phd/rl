# 11.5 أمن سلسلة التوريد المتقدم (`SBOM`, `SLSA`) والمراقبة الموزَّعة (`OpenTelemetry`)

في الأنظمة الإنتاجية لا يكفي فحص `Cargo.lock` أثناء التطوير؛ يجب تضمين **قائمة مكونات برمجية (`SBOM` — Software Bill of Materials)** داخل الثنائي نفسه، وإصدار **إثبات مصدر بناء غير قابل للتزوير (`SLSA` — Supply-chain Levels for Software Artifacts)** يربط بصمة `SHA-256` للثنائي بالمصدر وخط البناء المعزول، مع ربط تتبّع الخدمات عبر **`OpenTelemetry`** دون تسريب أسرار.

**خريطة الدرس:** برنامج عملي لقاعدة «التحقق قبل التحليل» ← قوائم `SBOM` وتضمينها بـ `cargo-auditable` ← مستويات `SLSA v1.2` والتوقيع بلا مفاتيح عبر `Sigstore` ← بوابة `Typestate` المختومة (`PhantomData<fn() -> S>`) ← المراقبة الموزَّعة (`tracing` و`OTLP` و`W3C traceparent`) ← مثال عملي وخطأ `E0308` ← ملحق التحصين المتقدّم للإنتاج (ظرف `DSSE` بدون `Deserialize` على `SlsaProvenance`/`SbomComponent`، أوامر `cosign`، و`Tail Sampling`).

## برنامجك الأول: التحقق التشفيري قبل تحليل الحمولة (`Verify-Before-Parse`)

عند استلام إثبات مصدر موقَّع من الشبكة، القاعدة الذهبية هي: **افحص سقف الحجم والتوقيع التشفيري قبل أن يلمس المحلّل أي بايت من الحمولة!** لنشغّل دالة قصيرة ترفض الحمولة الفاسدة `[0xff, 0xfe]` بخطأ التوقيع قبل محاولة فك `UTF-8` أصلًا:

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

تأمّل كيف أُوقفت البايتات الفاسدة عند بوابة التوقيع قبل وصولها لمحلّل النصوص.

**حدود الملكية والترابط المنهجي:**

- **نطاق هذا الدرس (`11.5`):** يمتلك توثيق سلسلة التوريد **بعد البناء** (`SBOM` بصيغتَي `CycloneDX`/`SPDX` وتضمين `cargo-auditable`، وإثبات مصدر `SLSA`، والتوقيع بلا مفاتيح عبر `Sigstore`) إلى جانب المراقبة الموزَّعة (`OpenTelemetry`/`OTLP`).
- **التكامل مع المستويات السابقة:** يمتلك [الدرس 9.4](../level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md) نظافة سلسلة التوريد **وقت البناء** (`cargo-audit`، `cargo-deny`، `cargo-vet`، والـ Fuzzing)، ويمتلك [الدرس 7.5](../level-07-unsafe-ffi-and-miri/05-sanitizers-tracing-and-core-dumps.md) تأسيس `tracing`، بينما يحتفظ [الدرس 6.7](../level-06-web-and-application-security/07-owasp-2020-2026-matrix-and-rust-defenses.md) بصفوف فهرس `OWASP` موجزة فقط.

---

## 1. قوائم المكونات البرمجية (`SBOM`) وتضمينها داخل الثنائي (`cargo-auditable`)

عندما تُكتشف ثغرة أمنية جديدة (`CVE`) بعد أشهر من نشر خدمتك، كيف تعرف فورًا هل الثنائي المنشور في الإنتاج يتضمّن الحزمة المصابة أم لا؟ هنا تأتي **قائمة المكونات البرمجية (`SBOM`)** — وهي جرد آلي معياري لكل حزمة وإصدارها وترخيصها:

- **`CycloneDX v1.7`** (معيار OWASP / `ECMA-424` الطبعة الثانية، ديسمبر 2025): صُمّمت لأمن التطبيقات وتدعم **`VEX`** (*Vulnerability Exploitability eXchange*) لبيان هل الثغرة قابلة للاستغلال في سياقك؛ تُولَّد بـ `cargo cyclonedx`.
- **`SPDX 3.0`** (مؤسسة Linux — امتداد `ISO/IEC 5962`): صُمّمت للامتثال القانوني وتتبع التراخيص والملكية الفكرية بجانب الأمن؛ تُولَّد بـ `cargo-sbom`.
- **`cargo-auditable` (القسم `.dep-v0` داخل الثنائي):** لأن ملفات `SBOM` الخارجية قد تنفصل عن الثنائي المنشور، يضغط `cargo-auditable` شجرة تبعيات Rust بصيغة JSON مضغوطة بـ `zlib` داخل قسم خاص **`(.dep-v0)`** في ثنائي `ELF` نفسه (بضعة كيلوبايتات فقط).
  - **بقاء `.dep-v0` بعد `strip = true`:** تجريد الرموز لا يحذف `.dep-v0` لأنه قسم بيانات مخصّص؛ تحقّق منه بـ `readelf -S target/release/edge-gw | grep dep-v0`.
  - **حدود النطاق:** يرصد `cargo-auditable` حزم Rust من `Cargo.lock` فقط، لذا يفحص `cargo audit bin ./edge-gw` الثنائي مباشرةً بينما تظل أدوات الحاويات (**`Trivy`** أو **`Syft`**) لازمة لرصد مكتبات C الديناميكية (`libssl`/`glibc`).

---

## 2. مستويات `SLSA v1.2` والتوقيع بلا مفاتيح طويلة الأمد (`Sigstore`)

إطار **`SLSA v1.2`** (نوفمبر 2025) يضم مسارين: **`Build Track` (`L1`–`L3`)** لحماية البناء وإثبات المصدر، و **`Source Track` (`L1`–`L4`)** لتوثيق نزاهة المستودع وصولًا للمراجعة الثنائية (`Two-Party Change Review`) عند `L4`. يقيس مسار البناء مدى صعوبة تزوير الثنائي:

| مستوى `SLSA` (`Build`) | الضمان الفعلي | ما الذي يمنعه وما حدوده؟ |
| --- | --- | --- |
| **Level 1** | وجود إثبات مصدر (`Provenance`) يوثّق كيف بُني الثنائي | يمنع أخطاء النشر، لكنه غير موقَّع من باني معزول |
| **Level 2** | خدمة بناء مستضافة (`Hosted CI`) تُنتج إثباتًا موقَّعًا | يمنع التزوير بعد البناء، لكن سكربت البناء قد يصل للتوقيع |
| **Level 3** | باني `CI` معزول ومؤقت يصدر بيان **`in-toto`** غير قابل للتزوير | طبقة التحكم توقّع ربط `SHA-256` بـ `builder.id` والـ Commit؛ لا يشترط بناءً حتميًا |

ولأن تخزين مفاتيح توقيع خاصة طويلة الأمد داخل خوادم `CI` مخاطرة كبرى، يوفّر **`Sigstore`** توقيعًا مؤقتًا مبنيًا على الهوية (**`Keyless Signing`**):
1. يحصل خط `CI` (مثل GitHub Actions) على رمز **`OIDC`** مؤقت يثبت المستودع والـ Workflow والـ Git Ref.
2. يولّد **`cosign`** زوج مفاتيح مؤقتًا في الذاكرة ويطلب من سلطة الشهادات **`Fulcio`** شهادة `X.509` تعيش ~10 دقائق فقط.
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

## 3. بوابة `Typestate` المختومة و`PhantomData<fn() -> S>`

كيف نمنع مبرمجًا آخر من نشر ثنائي قبل اجتياز التحقق من `SLSA` — ليس بـ `if` قد يُنسى، بل **بخطأ ترجمة صارم**؟ نستخدم نمط **`Typestate` المختوم**:

- **`PhantomData<fn() -> S>` بدل `PhantomData<S>`:** يرفض المترجم معامل نوع عام `S` غير مستخدم في أي حقل. نستخدم `PhantomData<fn() -> S>` (صفر بايت!) ليفصل `S` عن الملكية وفحص الإسقاط (`Drop Check`) فلا يسرّب `!Send`/`!Sync` إلى `ReleaseBundle<S>`.
- **إغلاق الحالات عبر `mod sealed` وحقل خاص `pub struct SignedBundle(())`:** يمنع أي شيفرة خارجية من اصطناع حالة موثّقة (`E0423`) أو حقن حالة مزوّرة.

شاهد كيف يثبت `size_of::<PhantomData<fn() -> DraftBundle>>()` أن علامة الحالة تشغل صفر بايت *(تذكير سريع: صياغة `::<T>` تمرّر النوع العام صراحةً عند الاستدعاء؛ راجع [الدرس 1.1](../level-01-foundations/01-cargo-variables-and-types.md) و[الدرس 2.2](../level-02-domain-and-abstractions/02-generics-and-trait-bounds.md))*:

```rust
use std::marker::PhantomData;
use std::mem::size_of;

struct DraftBundle;
let phantom_size = size_of::<PhantomData<fn() -> DraftBundle>>();
println!("phantom_size={phantom_size}B");
// phantom_size=0B
```

---

## 4. المراقبة الموزَّعة (`tracing` + `OpenTelemetry` / `OTLP` و`W3C traceparent`)

بعد توثيق الثنائي ونشره، نحتاج تتبّع رحلة الطلب الواحد عبر عدة خدمات موزَّعة عبر معيار **`OpenTelemetry`** وبروتوكوله **`OTLP`**، مع ربط الرحلة عبر ترويستَي **`W3C Trace Context`**:

- **`traceparent`:** صيغتها الصارمة `00-<trace-id>-<parent-id>-<trace-flags>` (4 أجزاء ست عشرية صغيرة `0-9`/`a-f`): `version` (`"00"`)، و`trace-id` (`32` محرفًا غير صفري بالكامل ثابتة عبر كل الخدمات)، و`parent-id` (`16` محرفًا غير صفري يتغيّر عند كل خدمة)، و`trace-flags` (`01` يعني مشمول بأخذ العينات).
- **`tracestate`:** أزواج `vendor=value` (حتى `32` عنصرًا) لنقل بيانات مزوّد المراقبة دون كسر `traceparent`.

يوضّح المقتطف التالي توليد مقطع تتبّع فرعي (`OtelSpan`) يرث `trace_id` من الأب ويسجّل `parent_id`:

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

تأمّل كيف يحافظ المقطع الفرعي `child` على `trace_id` نفسه ليربط كل الخدمات في رحلة واحدة، بينما يولّد `span_id` جديدًا ويُسند معرف الأب إلى `parent_id` لتستطيع أنظمة المراقبة إعادة بناء المخطط الزمني للطلب بدقة.

وفي الإنتاج نربط ماكرو `#[instrument(skip(secret), fields(artifact = %name))]` من حزمة `tracing` بمصدّر `OTLP`؛ حيث يحجب `skip(secret)` الأسرار وبيانات الهوية الشخصية (**`PII`**) من المنبع، وينسّق `%` عبر `Display` بينما ينسّق `?` عبر `Debug`:

```rust
// [خارجي: tracing, tracing-subscriber, tracing-opentelemetry, opentelemetry_sdk]
use tracing::instrument;
use tracing_subscriber::prelude::*;

fn init_telemetry(tracer: opentelemetry_sdk::trace::Tracer) {
    let layer = tracing_opentelemetry::layer().with_tracer(tracer);
    tracing_subscriber::registry().with(layer).init();
}

#[instrument(skip(secret), fields(artifact = %name))] // يحجب السر من OTLP
fn deploy_release(name: &str, secret: &str) {
    let _ = secret;
    tracing::info!("SLSA verified; deploying");
}
```

---

## مثال عملي: بوابة تحقق `SLSA` بـ `Typestate` المختومة

بعد فهم `PhantomData<fn() -> S>` و`mod sealed`، لنبنِ بوابة نشر حقيقية لا تسمح بترقية `ReleaseBundle<DraftBundle>` إلى `ReleaseBundle<SignedBundle>` إلا بعد مطابقة اسم الحزمة والبصمة والجهة المصدِّرة أمام `BuildPolicy` المثبَّتة على الخادم.

هذا التصميم يمنع هجوم استبدال إثبات المصدر (`Provenance Substitution`) بين ثنائيين مختلفين، لأن أي محاولة لتمرير حزمة غير موثّقة إلى دالة النشر يرفضها المترجم نفسه قبل التشغيل:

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
            if ok { Ok(ReleaseBundle { name: self.name, digest: self.digest, _s: PhantomData }) }
            else { Err("SLSA provenance mismatch") }
        }
    }
    impl ReleaseBundle<SignedBundle> { pub fn name(&self) -> &'static str { self.name } }
}
use release_gate::{BuildPolicy, DraftBundle, ReleaseBundle};
let raw = ReleaseBundle::<DraftBundle>::new("edge-gw", "e3b0c442");
let pol = BuildPolicy {
    bundle_name: "edge-gw", expected_digest: "e3b0c442", trusted_issuer: "gha-slsa3",
};
let signed = raw.attest(&pol, "gha-slsa3").unwrap();
assert_eq!(signed.name(), "edge-gw");
println!("SLSA attested bundle={}", signed.name());
// SLSA attested bundle=edge-gw
```

> **حزمة عملية ومختبر بداية:** راجع التحقق التشفيري الكامل بتوقيع Ed25519 (DSSE/PAE) و`TrustedRootPolicy` ومحلّل `traceparent` في [`examples/level-11-security/src/policy/provenance/`](../examples/level-11-security/src/policy/provenance/mod.rs) و[`telemetry.rs`](../examples/level-11-security/src/telemetry.rs)، وطبّق `Artifact::verify` و`parse_traceparent` أولًا في [`exercises/ex-11-hardening`](../exercises/ex-11-hardening/src/lib.rs).

لاحظ أن `BuildPolicy` مثبَّتة على الخادم وليست مقروءة من ملف الإثبات القادم من الشبكة.
وبما أن الحقول الخاصة داخل `release_gate` مخفية عن المستدعي، لا يوجد أي مسار قانوني لإنشاء `ReleaseBundle<SignedBundle>` إلا عبر `attest`.
### خطأ قريب (Near-Miss)

انظر كيف يمنع المترجم نفسه تجاوز بوابة `SLSA` وقت الترجمة عند محاولة نشر حزمة ما زالت في حالة `PendingCheck`:

```rust
mod release_gate {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait BundleStage: sealed::Sealed {}
    pub struct PendingCheck(());
    pub struct Attested(());
    impl sealed::Sealed for PendingCheck {}
    impl sealed::Sealed for Attested {}
    impl BundleStage for PendingCheck {}
    impl BundleStage for Attested {}
    pub struct ReleaseBundle<S: BundleStage> { _s: PhantomData<fn() -> S> }
    impl ReleaseBundle<PendingCheck> {
        pub fn new() -> Self { Self { _s: PhantomData } }
    }
}

use release_gate::{Attested, ReleaseBundle};

fn publish(_: &ReleaseBundle<Attested>) {}
// ❌ محاولة نشر حزمة لم تجتَز التحقق من إثبات مصدر SLSA بعد!
publish(&ReleaseBundle::new()); // E0308: mismatched types
```

**لماذا يفشل؟** بوابة `Typestate` المختومة عبر `mod sealed` و`PhantomData<fn() -> S>` تمنع وقت الترجمة (`E0308`) تجاوز التحقق أو اصطناع `ReleaseBundle<Attested>`.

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
fn is_nonzero_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        && s.bytes().any(|b| b != b'0')
}

fn parse_span_link(hdr: &str) -> Option<(&str, &str, bool)> {
    let mut parts = hdr.split(':');
    let (ver, span_id, shard_id, sampled_str) = (
        parts.next()?, parts.next()?, parts.next()?, parts.next()?,
    );
    if parts.next().is_some()
        || ver != "v1"
        || !is_nonzero_lower_hex(span_id, 16)
        || !is_nonzero_lower_hex(shard_id, 8)
    {
        return None;
    }
    let sampled = match sampled_str { "1" => true, "0" => false, _ => return None };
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

## ملحق: التحصين المتقدّم للإنتاج

يجمع هذا الملحق تصميم ظرف `DSSE` المبهم (فرض Verify-Before-Parse وقت الترجمة)، وأوامر خط `cargo-auditable` و`cosign`، واستراتيجيات أخذ العينات والمسؤولية المشتركة في السحابة.

### 1. ظرف `DSSE` المبهم: فرض «التحقق قبل التحليل» وقت الترجمة وسقوف فك الترميز

لو اشتقّت `SlsaProvenance` أو `SbomComponent` السمة `Deserialize` مباشرةً، لاستطاع أي مستدعٍ تمرير JSON غير موقَّع إلى `serde_json::from_str` متجاوزًا فحص التوقيع وفاتحًا باب هجمات `OOM DoS`. يغلق التصميم الجذري هذا الحدّ عبر ثلاث طبقات:

1. **الإلزام وقت الترجمة (`E0277`) والتقسيم الوحداتي (`provenance/`):** إزالة `Deserialize` عن `SlsaProvenance` و`SbomComponent` تُجبر كل مدخل خارجي على المرور عبر **`SignedSlsaProvenance`** فقط؛ وتفصل الحزمة المسؤوليات إلى أربع وحدات متخصّصة تحت `src/policy/provenance/`: `types.rs` للأنواع والظرف، `codec.rs` للترميز القانوني الثنائي والعرض المستعار، `pae.rs` لترميز `DSSE PAE`، و`verify.rs` للتحقق التشفيري (مع اختبارات تكامل مستقلة في `tests/provenance.rs`).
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

- **المسؤولية المشتركة (AWS Shared Responsibility):** يحمي المزوّد البنية التحتية (*Security **of** the Cloud*)، بينما يحمي مهندس Rust الحاوية (`non-root`/`distroless`) وهويات `IAM` بأقل صلاحية وتوقيع الثنائيات بـ `SBOM`/`SLSA` (*Security **in** the Cloud*).
- **ركائز المراقبة الثلاث (`3 Pillars`):** السجلات المهيكلة (`Structured Logs` مع `skip(secret)` وحجب `Debug` على الأنواع السرية في مختبر `exercises/ex-11-hardening` وحزمة `examples/level-11-security`)، المقاييس (`Metrics` لـ `p99` والأخطاء)، والتتبع الموزَّع (`Distributed Traces` عبر `OTLP`).

| الأداة / المعيار | الدور الهندسي | الأمر أو الحزمة في Rust |
| --- | --- | --- |
| **`cargo-auditable`** | يضغط التبعيات في قسم `.dep-v0` بثنائي `ELF` | `cargo auditable build --release --locked` ثم `cargo audit bin` |
| **CycloneDX / SPDX** | جرد معياري آلي للتبعيات والأمن والتراخيص | `cargo cyclonedx` / `cargo-sbom` |
| **`SLSA` + `Sigstore`** | إثبات مصدر `in-toto` موقَّع (`OIDC` + `Fulcio` + `Rekor`) | `cosign attest-blob` + `cosign verify-blob-attestation` |
| **`OpenTelemetry` (`OTLP`)** | ربط `tracing` spans عبر الخدمات (`W3C traceparent`) | `tracing` + `tracing-opentelemetry` + `opentelemetry-otlp` |

---

- ضمّن شجرة التبعيات في `.dep-v0` بـ **`cargo-auditable`** لفحص ما بعد النشر (`cargo audit bin`)، وأرفق **SBOM** (`CycloneDX`/`VEX` للأمن أو `SPDX` للتراخيص).
- اعتمد **SLSA Level 3** مع توقيع `Sigstore`/`Ed25519` (`DSSE`/`PAE`)، وأزِل `Deserialize` عن `SlsaProvenance`/`SbomComponent` لفرض التحقق قبل التحليل مع بوابة `Typestate` المختومة.
- اربط الخدمات بـ **W3C `traceparent`** عبر `tracing` + `OpenTelemetry` (`OTLP`) مع `Head`/`Tail Sampling` و`BatchSpanProcessor` وحجب الأسرار بـ `#[instrument(skip(secret))]`.

**المصادر:** [`cargo-auditable`](https://github.com/rust-secure-code/cargo-auditable)، [CycloneDX](https://cyclonedx.org/specification/overview/) & [SPDX Specs](https://spdx.dev/use/specifications/)، [SLSA (`slsa.dev`)](https://slsa.dev/) & [Sigstore](https://docs.sigstore.dev/) ([`cosign`](https://docs.sigstore.dev/cosign/overview/)، [Fulcio](https://docs.sigstore.dev/certificate_authority/overview/)، [Rekor](https://docs.sigstore.dev/logging/overview/))، [OpenTelemetry Rust (`tracing-opentelemetry`)](https://opentelemetry.io/docs/languages/rust/) & [W3C Trace Context](https://www.w3.org/TR/trace-context/) | **السابق:** [11.4 داخليات Linux المتقدمة](04-advanced-linux-internals-io-uring-and-isolation.md) | **التالي:** [12.1 الاختبار الخصائصي (`proptest`)](../level-12-formal-verification-and-capstone/01-property-based-testing-proptest.md) | **الدليل:** [دليل المستوى](./README.md)
