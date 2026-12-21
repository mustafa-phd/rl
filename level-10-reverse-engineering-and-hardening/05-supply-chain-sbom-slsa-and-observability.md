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
cargo auditable build --release --locked && cargo audit bin target/release/edge-gw
cosign verify-blob-attestation --type slsaprovenance --bundle target/release/edge-gw.intoto.jsonl.bundle --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-identity-regexp '^https://github\.com/<org>/<repo>/\.github/workflows/release\.yml@refs/tags/v.*$' target/release/edge-gw
```
```rust
// [خارجي: يتطلب tracing و tracing-subscriber و tracing-opentelemetry و opentelemetry_sdk و opentelemetry-otlp]
use tracing::instrument;
use tracing_subscriber::prelude::*;
fn init_telemetry(tracer: opentelemetry_sdk::trace::Tracer) {
    tracing_subscriber::registry().with(tracing_opentelemetry::layer().with_tracer(tracer)).init();
}
#[instrument(skip(secret), fields(artifact = %name))] // skip(secret) يحجب السر من OTLP!
fn deploy_release(name: &str, secret: &str) { let _ = secret; tracing::info!("SLSA verified; deploying"); }
```

> **حزمة عملية:** جرّب التحقق من بصمة `SHA-256` و`SLSA`/`SBOM` وسياسات العزل في [`examples/level-10-security`](../examples/level-10-security).
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق بوابة `Typestate` للتحقق من `SLSA` (`Artifact<Unverified>` -> `Artifact<ProvenanceVerified>`) ومحلّل W3C `traceparent` مع `child_traceparent` في [`ex-10-hardening`](../exercises/ex-10-hardening/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-10-hardening`.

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
| **`SLSA` + `Sigstore` (`cosign`)** | إثبات مصدر بناء موقَّع بلا مفاتيح طويلة الأمد (OIDC + Rekor) | `cosign attest-blob` + `cosign verify-blob-attestation --type slsaprovenance --bundle ...` |
| **`OpenTelemetry` (`OTLP`)** | ربط `tracing` spans عبر الخدمات مع `traceparent` (W3C) | `tracing` + `tracing-opentelemetry` + `opentelemetry-otlp` |

## المسؤولية المشتركة في السحابة والركائز الثلاث للمراقبة

في السحابة يحمي المزوّد البنية التحتية (**Security *of* the Cloud**)، بينما يحمي مهندس Rust الحاوية والهوية وسلسلة التوريد (**Security *in* the Cloud**) ويراقب تشغيلها عبر **ركائز المراقبة الثلاث**.

- **المسؤولية المشتركة (AWS Shared Responsibility):**
  - **أمن السحابة (*of* the Cloud — المزوّد):** مراكز البيانات، العتاد الفيزيائي، الشبكة التحتية، وطبقة المحاكاة الافتراضية.
  - **الأمن داخل السحابة (*in* the Cloud — مهندس Rust):** تشغيل ثنائي Rust داخل حاوية مصغّرة غير جذرية (`non-root` / `distroless`)، هويات **IAM بأقل صلاحية (Least Privilege)**، وتوقيع الثنائيات بـ **SBOM** و **SLSA**.
- **الركائز الثلاث للمراقبة (3 Pillars of Observability عبر `tracing` + `OpenTelemetry`/`OTLP`):**
  - **السجلات المهيكلة (Structured Logs):** أحداث JSON مفهرسة مع حجب الأسرار (`#[instrument(skip(secret))]`).
  - **المقاييس (Metrics):** عدّادات ومؤشرات زمن الاستجابة (`p99`) ونسبة الأخطاء لتفعيل التنبيهات والتوسّع التلقائي.
  - **التتبع الموزَّع (Distributed Traces):** ربط رحلة الطلب بين الخدمات عبر `traceparent` وتصديرها ببروتوكول `OTLP`.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `cargo-auditable` مهم بعد النشر؟** عند ظهور ثغرة CVE جديدة لاحقًا، تفحص الثنائيات المنشورة في الإنتاج مباشرةً (`cargo audit bin`) حتى دون الوصول لمجلد البناء الأصلي.
- **توازن كلفة المراقبة (Sampling):** تصدير 100% من مقاطع `OTLP` في مسار ساخن يرهق الشبكة؛ استخدم **Head/Tail Sampling** ومجمّعًا غير متزامن (**Batch Span Processor**) خارج الخيط الحرج.

## خطأ شائع

> **الخطأ:** توليد SBOM يدويًا دون ربطه ببصمة الثنائي الموقَّع (`SLSA`)، أو تسجيل أسرار (Tokens/PII) في حقول `tracing` المُصدَّرة لـ `OTLP`.
> **التصحيح:** ولّد الـ SBOM وإثبات **SLSA** تلقائيًا في CI معزول واربطهما ببصمة SHA-256، واحجب الأسرار في `tracing` عبر `#[instrument(skip(secret))]`.

## توقّع النتيجة
في ترويسة **W3C `traceparent`** (`00-<trace-id>-<parent-id>-01`) بين خدمتين، ما الذي يتطابق وما الذي يتغير؟
```rust
fn main() {
    let parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let child = format!(
        "00-{}-{}-01",
        "4bf92f3577b34da6a3ce929d0e0e4736",
        "b7ad6b7169203331",
    );
    println!("{parent}\n{child}");
}
```
<details><summary>تحقق من توقعك</summary>

يتطابق **`trace-id`** (`4bf92f3577b34da6a3ce929d0e0e4736`، بطول 32 محرفًا ست عشريًا صغيرًا) لربط الرحلة كاملة في Jaeger/Tempo، بينما يتغير **`parent-id`** (`00f067aa0ba902b7` -> `b7ad6b7169203331`، بطول 16 محرفًا ست عشريًا صغيرًا) لتمييز كل خطوة فرعية مع تسجيل المقطع الأب.
</details>

## تحدي
اكتب `parse_traceparent(hdr: &str) -> Option<(&str, &str)>` تتحقق من 4 أجزاء مفصولة بـ `'-'` وفق معيار W3C Trace Context Level 1: الإصدار `"00"` (محرفان)، و`trace-id` بطول 32، و`parent-id` بطول 16، و`trace-flags` بطول 2، بحيث تكون جميع المحارف ASCII ست عشرية صغيرة (`0-9` و`a-f`) مع رفض القيم الصفرية بالكامل لـ `trace-id` أو `parent-id` ورفض أي أجزاء إضافية بلا `panic!`، واختبر الحالات الصالحة والفاسدة في `main`.
<details><summary>الحل المقترح</summary>

```rust
fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn parse_traceparent(hdr: &str) -> Option<(&str, &str)> {
    let mut p = hdr.split('-');
    let (ver, tid, pid, flags) = (p.next()?, p.next()?, p.next()?, p.next()?);
    if p.next().is_some()
        || ver != "00"
        || !is_lower_hex(tid, 32)
        || !is_lower_hex(pid, 16)
        || !is_lower_hex(flags, 2)
        || tid.bytes().all(|b| b == b'0')
        || pid.bytes().all(|b| b == b'0')
    {
        return None;
    }
    Some((tid, pid))
}
fn main() {
    assert_eq!(
        parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
        Some(("4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7")),
    );
    // أطوال خاطئة أو إصدار غير مدعوم أو أجزاء ناقصة/إضافية
    assert_eq!(parse_traceparent("00-4bf92f35-00f067aa-01"), None);
    assert_eq!(parse_traceparent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"), None);
    assert_eq!(parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7"), None);
    assert_eq!(parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra"), None);
    // محارف غير ست عشرية أو أحرف كبيرة أو رايات (flags) غير صالحة
    assert_eq!(parse_traceparent("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"), None);
    assert_eq!(parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e473z-00f067aa0ba902b7-01"), None);
    assert_eq!(parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-1"), None);
    assert_eq!(parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0F"), None);
    // معرّفات صفرية بالكامل (مرفوضة وفق W3C)
    assert_eq!(parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01"), None);
    assert_eq!(parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"), None);
    println!("W3C traceparent parser verified");
}
```
</details>

---

- ضمّن بيانات التبعيات في الثنائي بـ **`cargo-auditable`** وأرفق **SBOM** (`CycloneDX`/`SPDX`) مع كل إصدار.
- وقّع الثنائيات وأثبت مصدر بنائها عبر **`SLSA` + `Sigstore` (`cosign`)** وتحقّق منها قبل النشر.
- اربط الخدمات الموزَّعة بـ **`tracing` + `OpenTelemetry` (`OTLP`)** عبر `traceparent` مع حجب الأسرار وتطبيق Sampling.

**المصادر:** `cargo-auditable`، CycloneDX & SPDX Specs، SLSA (`slsa.dev`) & Sigstore، `tracing-opentelemetry` & W3C Trace Context | **السابق:** [10.4 داخليات Linux المتقدمة](04-advanced-linux-internals-io-uring-and-isolation.md) | **التالي:** [11.1 الاختبار الخصائصي (`proptest`)](../level-11-formal-verification-and-capstone/01-property-based-testing-proptest.md)
