# 10.5 أمن سلسلة التوريد المتقدم (`SBOM`, `SLSA`) والمراقبة الموزَّعة (`OpenTelemetry`)

في الأنظمة الإنتاجية لا يكفي فحص `Cargo.lock` أثناء التطوير؛ يجب تضمين **قائمة مكونات برمجية (`SBOM`: CycloneDX/SPDX)** داخل الثنائي بـ **`cargo-auditable`**، وإصدار **إثبات مصدر بناء موقَّع (`SLSA` / Sigstore)** يربط الثنائي بالمصدر وخط CI، وتصدير مقاطع **`tracing`** المهيكلة عبر **`OpenTelemetry` (`OTLP`)** لتتبّع الطلبات عبر الخدمات الموزَّعة.

## مثال عملي: بوابة تحقق `SLSA` بـ Typestate + نشر سياق تتبّع `OTLP`

```rust
use std::marker::PhantomData;
struct Unverified; struct ProvenanceVerified;
struct Artifact<S> { name: &'static str, sha256: &'static str, _s: PhantomData<S> }
struct SlsaAttestation { expected_sha256: &'static str, trusted_builder: &'static str }
impl Artifact<Unverified> {
    fn verify(self, att: &SlsaAttestation, builder: &str) -> Result<Artifact<ProvenanceVerified>, &'static str> {
        if self.sha256 == att.expected_sha256 && builder == att.trusted_builder {
            Ok(Artifact { name: self.name, sha256: self.sha256, _s: PhantomData })
        } else { Err("SLSA provenance mismatch") }
    }
}
struct OtelSpan { trace_id: u64, span_id: u64, parent_id: Option<u64>, op: &'static str }
fn deploy(art: &Artifact<ProvenanceVerified>, parent: &OtelSpan) -> OtelSpan {
    OtelSpan { trace_id: parent.trace_id, span_id: parent.span_id + 1, parent_id: Some(parent.span_id), op: art.name }
}
fn main() {
    let raw = Artifact::<Unverified> { name: "edge-gw", sha256: "e3b0c442", _s: PhantomData };
    let att = SlsaAttestation { expected_sha256: "e3b0c442", trusted_builder: "github-actions-slsa3" };
    let verified = raw.verify(&att, "github-actions-slsa3").unwrap();
    let root = OtelSpan { trace_id: 0xABCD, span_id: 1, parent_id: None, op: "release" };
    let child = deploy(&verified, &root);
    assert_eq!((child.trace_id, child.parent_id, child.op), (0xABCD, Some(1), "edge-gw"));
    println!("SLSA verified & OTLP child span={} parent={:?}", child.span_id, child.parent_id);
}
```

### خطّ سلسلة التوريد (`cargo-auditable`, `cosign`) وتتبّع `OpenTelemetry` (`tracing`)

```bash
# 1) بناء ثنائي يحمل SBOM مضغوطة للتبعيات ثم فحص الثنائي المنشور ضد RustSec:
cargo auditable build --release --locked
cargo audit bin target/release/edge-gw

# 2) التحقق من إثبات مصدر البناء (SLSA Provenance) الموقَّع بـ Sigstore قبل النشر:
cosign verify-attestation --type slsaprovenance \
  --certificate-identity-regexp 'github\.com/org/repo' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  target/release/edge-gw
```

```rust
// [خارجي: يتطلب tracing و tracing-subscriber و tracing-opentelemetry و opentelemetry-otlp]
use tracing::instrument;
use tracing_subscriber::prelude::*;

// ربط طبقة OpenTelemetry بـ tracing لتصدير المقاطع عبر OTLP
fn init_telemetry(tracer: opentelemetry_sdk::trace::Tracer) {
    let otel_layer = tracing_opentelemetry::layer().with_tracer(tracer);
    tracing_subscriber::registry().with(otel_layer).init();
}

// skip(secret) يحجب السر تمامًا من حقول Span المُصدَّرة إلى Jaeger/Tempo!
#[instrument(skip(secret), fields(artifact = %name))]
fn deploy_release(name: &str, secret: &str) {
    let _ = secret; // يُستخدم داخليًا دون تسجيله في OTLP
    tracing::info!("verified SLSA provenance; deploying artifact");
}
```

### خطأ قريب (Near-Miss)

```rust
use std::marker::PhantomData;
struct Unverified; struct ProvenanceVerified;
struct Artifact<S> { _s: PhantomData<S> }
fn deploy(_: &Artifact<ProvenanceVerified>) {}
// ❌ محاولة نشر ثنائي لم يجتَز التحقق من إثبات مصدر SLSA بعد!
fn main() { deploy(&Artifact::<Unverified> { _s: PhantomData }); } // E0308: mismatched types
```

**لماذا يفشل؟** بوابة `Typestate` تجعل تجاوز التحقق من توقيع `SLSA`/Sigstore مستحيلًا برمجيًا وقت الترجمة.

## خريطة أدوات سلسلة التوريد المتقدمة والمراقبة الموزَّعة في Rust

| الأداة / المعيار | الدور الهندسي | الأمر أو الحزمة في منظومة Rust |
| --- | --- | --- |
| **`cargo-auditable`** | يضغط قائمة التبعيات داخل قسم ELF/PE بالثنائي نفسه | `cargo auditable build --release` ثم `cargo audit bin ./app` |
| **CycloneDX / SPDX (`SBOM`)** | جرد معياري آلي لكل تبعية وإصدارها وترخيصها للتدقيق | `cargo cyclonedx` / `cargo-sbom` (تُرفق مع كل إصدار) |
| **`SLSA` + `Sigstore` (`cosign`)** | إثبات مصدر بناء موقَّع بلا مفاتيح طويلة الأمد (OIDC + Rekor) | `cosign sign-blob` + `cosign verify-attestation --type slsaprovenance` |
| **`OpenTelemetry` (`OTLP`)** | ربط `tracing` spans عبر الخدمات مع `traceparent` (W3C) | `tracing` + `tracing-opentelemetry` + `opentelemetry-otlp` |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `cargo-auditable` مهم بعد النشر؟** عند ظهور ثغرة CVE جديدة لاحقًا، تفحص الثنائيات المنشورة في الإنتاج مباشرةً (`cargo audit bin`) حتى دون الوصول لمجلد البناء الأصلي.
- **توازن كلفة المراقبة (Sampling):** تصدير 100% من مقاطع `OTLP` في مسار ساخن يرهق الشبكة؛ استخدم **Head/Tail Sampling** ومجمّعًا غير متزامن (**Batch Span Processor**) خارج الخيط الحرج.

## خطأ شائع

> **الخطأ:** توليد SBOM يدويًا دون ربطه ببصمة الثنائي الموقَّع (`SLSA`)، أو تسجيل أسرار (Tokens/PII) في حقول `tracing` المُصدَّرة لـ `OTLP`.
> **التصحيح:** ولّد الـ SBOM وإثبات **SLSA** تلقائيًا في CI معزول واربطهما ببصمة SHA-256، واحجب الأسرار في `tracing` عبر `#[instrument(skip(secret))]`.

## توقّع النتيجة

في ترويسة **W3C `traceparent`** (`00-<trace_id>-<span_id>-01`) بين خدمتين، ما الذي يتطابق وما الذي يتغير؟

```rust
fn main() {
    let parent = "00-4bf92f35-00f067aa-01";
    let child = format!("00-{}-{}-01", "4bf92f35", "b7ad6b71");
    println!("{parent}\n{child}");
}
```

<details><summary>تحقق من توقعك</summary>

يتطابق **`trace_id`** (`4bf92f35`) لربط الرحلة كاملة في Jaeger/Tempo، بينما يتغير **`span_id`** (`00f067aa` -> `b7ad6b71`) لتمييز كل خطوة فرعية مع تسجيل الأب `parent_id`.
</details>

## تحدي

اكتب `parse_traceparent(hdr: &str) -> Option<(&str, &str)>` تتحقق من 4 أجزاء مفصولة بـ `'-'` وتبدأ بـ `"00"` وتعيد `(trace_id, span_id)` بلا `panic!`، واختبر حالة صالحة وفاسدة في `main`.

<details>
<summary>الحل المقترح</summary>

```rust
fn parse_traceparent(hdr: &str) -> Option<(&str, &str)> {
    let mut p = hdr.split('-');
    let (ver, tid, sid, _flags) = (p.next()?, p.next()?, p.next()?, p.next()?);
    if ver != "00" || p.next().is_some() || tid.is_empty() || sid.is_empty() { return None; }
    Some((tid, sid))
}
fn main() {
    assert_eq!(parse_traceparent("00-4bf92f35-00f067aa-01"), Some(("4bf92f35", "00f067aa")));
    assert_eq!(parse_traceparent("01-bad-header"), None);
    println!("W3C traceparent parser verified");
}
```

</details>

---

- ضمّن بيانات التبعيات في الثنائي بـ **`cargo-auditable`** وأرفق **SBOM** (`CycloneDX`/`SPDX`) مع كل إصدار.
- وقّع الثنائيات وأثبت مصدر بنائها عبر **`SLSA` + `Sigstore` (`cosign`)** وتحقّق منها قبل النشر.
- اربط الخدمات الموزَّعة بـ **`tracing` + `OpenTelemetry` (`OTLP`)** عبر `traceparent` مع حجب الأسرار وتطبيق Sampling.

**المصادر:** `cargo-auditable`، CycloneDX & SPDX Specs، SLSA (`slsa.dev`) & Sigstore، `tracing-opentelemetry` & W3C Trace Context | **السابق:** [10.4 داخليات Linux المتقدمة](04-advanced-linux-internals-io-uring-and-isolation.md) | **التالي:** [11.1 واجهات الويب و `HTTP`: `Axum`, `hyper`, `reqwest`](../level-11-web-databases-and-gui/01-web-apis-axum-hyper-reqwest.md)
