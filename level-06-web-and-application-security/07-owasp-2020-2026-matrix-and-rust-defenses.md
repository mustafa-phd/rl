# 6.7 مصفوفة `OWASP` الشاملة (2020–2026) — 70 ثغرة وربطها بالدفاع المعماري في Rust

تحويل قوائم **`OWASP`** من تقارير نظرية إلى **حواجز هندسية ملموسة في الشيفرة (`Security-by-Construction`)** هو ما يميّز مهندس الأمن الرئيسي (`Principal AppSec Engineer`). تغطي هذه المصفوفة **70 خطرًا أمنيًا** عبر سبعة إصدارات رسمية متتابعة من **2020 حتى 2026**، مع ربط كل خطر بدفاعه المعماري المباشر في Rust.

**خريطة الدرس:** مختبر هجوم ودفاع `Fail-Open` مقابل `Fail-Closed` في `Axum` ← تحويل قوائم `OWASP` إلى براهين نوعية (`NonRootContainer` بلا حقول `pub`) ← بوابة إطلاق `HardenedRelease` وخطأ `match` الشامل ← أمن خوادم `MCP` وتثبيت `SHA-256` و`EchoLeak` ← التحليل والتحدي ← ملحق مرجعي: مصفوفة المخاطر السبعين (`OWASP 2020–2026`) والمعايير الهندسية.

- **الحزمة المرجعية لضوابط `OWASP` (للمقارنة بعد الحل فقط)** عبر `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security`:
  - **المصادقة والوصول:** [`auth/session.rs`](../examples/level-06-web-security/src/auth/session.rs)، [`modern_auth/webauthn.rs`](../examples/level-06-web-security/src/modern_auth/webauthn.rs)، و[`access.rs`](../examples/level-06-web-security/src/access.rs).
  - **الويب والبروتوكول:** [`csrf.rs`](../examples/level-06-web-security/src/csrf.rs)، [`injection.rs`](../examples/level-06-web-security/src/injection.rs)، و[`protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs).
- **مختبر البداية (`Starter Lab` — 32 `#[test]`، 27 تمرينًا)** عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security`:
  - **المصادقة والوصول والحقن:** [`auth_access.rs`](../exercises/ex-06-web-security/src/auth_access.rs)، [`injection_csrf.rs`](../exercises/ex-06-web-security/src/injection_csrf.rs)، [`modern_auth/webauthn_totp.rs`](../exercises/ex-06-web-security/src/modern_auth/webauthn_totp.rs)، [`modern_auth/scoped_token.rs`](../exercises/ex-06-web-security/src/modern_auth/scoped_token.rs)، و[`modern_auth/session_oauth.rs`](../exercises/ex-06-web-security/src/modern_auth/session_oauth.rs).
  - **البروتوكولات والتوافر والمشروع:** [`protocol_dos/parsing_cache.rs`](../exercises/ex-06-web-security/src/protocol_dos/parsing_cache.rs)، [`protocol_dos/ssrf_graphql.rs`](../exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs)، و[`milestone.rs`](../exercises/ex-06-web-security/src/milestone.rs).

## مختبر الهجوم أولًا: ثغرة الفشل المفتوح (`Fail-Open` — `OWASP 2025: A10`) وإغلاقها في `Axum` (4 خطوات)

### الخطوة 1: الخادم المُصاب — يسقط إلى مستأجر افتراضي (`unwrap_or(1)`) عند فشل الترويسة

قبل بناء بوابات الإطلاق، لنشغّل خادم **`Axum`** مُصابًا يقرأ معرّف المستأجر من `X-Tenant-Id` ويستخدم `.unwrap_or(1)` عند غياب الترويسة أو تمرير `0` — ما يحوّل أي خطأ إدخال إلى **فشل مفتوح (`Fail-Open`)** يمنح المهاجم بيانات المستأجر رقم 1:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::HeaderMap, routing::get};
async fn vuln_tenant_gate(h: HeaderMap) -> String {
    let tid = h.get("x-tenant-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&id| id > 0)
        .unwrap_or(1);
    format!("authorized tenant={tid}")
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/tenant-data", get(vuln_tenant_gate));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

### الخطوة 2: تنفيذ الهجوم (`curl`) — تمرير `X-Tenant-Id: 0` ينجح بـ `200 OK`

يُرسل المهاجم قيمة غير صالحة (`0`)، فيبتلعها الخادم بـ `unwrap_or(1)` ويعيد `200 OK` ببيانات المستأجر 1:

```bash
curl -i -H "X-Tenant-Id: 0" http://127.0.0.1:3000/tenant-data
# HTTP/1.1 200 OK
# authorized tenant=1
```

### الخطوة 3: الشرح المعماري والإصلاح الجذري في `Axum` (`Fail-Closed`)

لماذا نجح الهجوم؟ لأن إعطاء قيمة افتراضية (`unwrap_or(1)`) عند خطأ المصادقة أو التحقق يكسر قاعدة **`OWASP 2025: A01/A10`**. في الإصلاح التالي نحوّل الفحص إلى **`Result<String, StatusCode>`** ونغلق البوابة بـ `.ok_or(StatusCode::FORBIDDEN)?` عند أي غياب أو صفر أو نص غير صالح:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{
    Router,
    http::{HeaderMap, StatusCode},
    routing::get,
};

async fn safe_tenant_gate(h: HeaderMap) -> Result<String, StatusCode> {
    let tid = h
        .get("x-tenant-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&id| id > 0)
        .ok_or(StatusCode::FORBIDDEN)?;
    Ok(format!("authorized tenant={tid}"))
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/tenant-data", get(safe_tenant_gate));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

### الخطوة 4: إعادة الهجوم نفسه (`curl`) — الآن يُرفَض بـ `403 Forbidden`

عند إرسال **نفس طلب الهجوم بالضبط** ضد الخادم المحصَّن يُرفَض فورًا، بينما يمرّ المستأجر الصالح:

```bash
# 1) نفس هجوم X-Tenant-Id: 0 يُرفَض الآن (Fail-Closed):
curl -i -H "X-Tenant-Id: 0" http://127.0.0.1:3000/tenant-data
# HTTP/1.1 403 Forbidden

# 2) مستأجر صالح (> 0) يمرّ:
curl -i -H "X-Tenant-Id: 7" http://127.0.0.1:3000/tenant-data
# HTTP/1.1 200 OK
# authorized tenant=7
```

الآن كيف نرفع هذا المبدأ من فحص واحد إلى بوابة إطلاق كاملة لا تقبل تزوير `uid: 0` أو أي شرط من شروط `OWASP`؟

---

## 1. تحويل قوائم `OWASP` إلى براهين نوعية (`Domain Proof Types`)

مراجعة قوائم `OWASP` يدويًا قبل النشر تفشل مع أول تعديل عاجل، كما أن كشف حقول `pub` خام (مثل `pub uid: u32`) يسمح لأي مستدعٍ بتزوير `uid: 0`. الحل المعماري في Rust هو **أنواع الإثبات (`Domain Proof Types`)** ذات الحقول الخاصة: لا يُصكّ البرهان `NonRootContainer` إلا عبر `verify(...)` بعد التأكد من `uid != 0` ونظام ملفات للقراءة فقط.

**التشبيه:** `NonRootContainer` يشبه شهادة فحص سلامة مختومة لا تصدر إلا من مكتب الفحص (`verify`)؛ فلا يمكن لأي مقاول طباعة شهادة برقم `uid: 0` في بيته. **حدّ التشبيه:** البرهان يحمي منطق Rust عند بناء الإعدادات، ولا بد معه من فرض `Pod Security Standards` على مستوى العنقود.

```rust
mod container_proof {
    pub struct NonRootContainer {
        uid: u32,
    }
    impl NonRootContainer {
        pub fn verify(uid: u32, ro_fs: bool) -> Result<Self, &'static str> {
            (uid != 0 && ro_fs)
                .then_some(Self { uid })
                .ok_or("K01: root or writable rootfs forbidden")
        }
        pub const fn uid(&self) -> u32 {
            self.uid
        }
    }
}
assert!(container_proof::NonRootContainer::verify(0, true).is_err());
let proof = container_proof::NonRootContainer::verify(1000, true).unwrap();
assert_eq!(proof.uid(), 1000);
```

**تتبّع السطور:** يرفض `verify(0, true)` التشغيل كجذر ويُعيد `Err`، بينما يمرّر `uid = 1000` مع نظام ملفات للقراءة فقط.

---

## مثال عملي: بوابة إطلاق `HardenedRelease` بحقول خاصة مدعومة بـ `NonRootContainer`

في بوابة الإطلاق، نُصكّ أولًا برهانَي المستأجر وسلسلة التوريد (`TenantProof` و`SupplyChainProof` ببصمة `SHA-256` من 64 خانة ست‌عشرية):

```rust
mod proofs {
    pub struct TenantProof(u64);
    pub struct SupplyChainProof(String);
    impl TenantProof {
        pub fn verify(id: u64) -> Result<Self, &'static str> {
            (id > 0).then_some(Self(id)).ok_or("A01")
        }
        pub const fn id(&self) -> u64 {
            self.0
        }
    }
    impl SupplyChainProof {
        pub fn verify(sha: &str) -> Result<Self, &'static str> {
            (sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()))
                .then(|| Self(sha.into()))
                .ok_or("A03: bad SHA-256")
        }
        pub fn as_str(&self) -> &str {
            &self.0
        }
    }
}
assert!(
    proofs::TenantProof::verify(0).is_err()
        && proofs::SupplyChainProof::verify(&"z".repeat(64)).is_err()
);
assert_eq!(
    (
        proofs::TenantProof::verify(7).unwrap().id(),
        proofs::SupplyChainProof::verify(&"a".repeat(64)).unwrap().as_str().len()
    ),
    (7, 64)
);
```

**تتبّع السطور:** ترفض `SupplyChainProof::verify` أي نص لا يطابق 64 خانة ست‌عشرية صالحة (`"z".repeat(64)` يُرفض فورًا).
وترفض `TenantProof::verify(0)` أي معرّف مستأجر صفري قبل وصوله إلى منطق الإطلاق.
بهذا الفصل الواضح، يتحوّل كل ضابط أمني من مجرد تعليق في التوثيق إلى نوع ملموس يفرضه المترجم.

ثم نجمع البراهين الثلاثة داخل `HardenedRelease` بحقول خاصة ودالة `approve(...)` وحدها:

```rust
mod release_gate {
    pub struct NonRootContainer(u32);
    pub struct HardenedRelease {
        tenant_id: u64,
        lock_sha: String,
        container: NonRootContainer,
    }
    impl NonRootContainer {
        pub fn verify(uid: u32, ro_fs: bool) -> Result<Self, &'static str> {
            (uid != 0 && ro_fs).then_some(Self(uid)).ok_or("K01")
        }
        pub const fn uid(&self) -> u32 {
            self.0
        }
    }
    impl HardenedRelease {
        pub fn approve(
            tenant_id: u64,
            lock_sha: &str,
            c: NonRootContainer,
        ) -> Result<Self, &'static str> {
            let ok = tenant_id > 0
                && lock_sha.len() == 64
                && lock_sha.bytes().all(|b| b.is_ascii_hexdigit());
            ok.then(|| Self { tenant_id, lock_sha: lock_sha.into(), container: c })
                .ok_or("policy violated")
        }
        pub fn summary(&self) -> (u64, usize, u32) {
            (self.tenant_id, self.lock_sha.len(), self.container.uid())
        }
    }
}
let rel = release_gate::HardenedRelease::approve(
    7,
    &"a".repeat(64),
    release_gate::NonRootContainer::verify(1000, true).unwrap(),
)
.unwrap();
assert_eq!(rel.summary(), (7, 64, 1000));
```

**تتبّع السطور:** لا توجد أي حقول `pub` في `HardenedRelease` أو `NonRootContainer`؛ فالمرور عبر `approve` و`verify` إلزامي وقت الترجمة.
لاحظ أن دالة `approve` تقبل `NonRootContainer` كمعامل مُبرهَن مسبقًا فلا تكرر فحص الحاوية، بل تتحقق من `tenant_id` وبصمة `lock_sha`.
والآن لنختبر كيف يوقف مترجم Rust محاولة تزوير `uid: 0` قبل تشغيل البرنامج أصلًا.

### خطأ قريب (Near-Miss): محاولة بناء `NonRootContainer` مباشرةً بـ `uid: 0`

لأن حقل `uid` خاص داخل `mod container_proof` ولا يوجد أي حقل `pub` في `NonRootContainer` أو `HardenedRelease`، يوقف المترجم أي محاولة لتزوير `uid: 0` قبل تشغيل البرنامج:

```rust
mod container_proof {
    pub struct NonRootContainer {
        uid: u32,
    }
}

// ❌ محاولة تجاوز verify(...) وبناء حاوية جذرية uid: 0 مباشرةً!
let _root = container_proof::NonRootContainer { uid: 0 };
// E0451: field `uid` of struct `NonRootContainer` is private
```

**لماذا يفشل؟** إخفاء الحقول خلف باني `verify(...)` القابل للفشل يجعل من المستحيل على أي شيفرة خارجية تمرير `uid: 0` إلى بوابة الإطلاق `HardenedRelease::approve(...)`.

### خطأ قريب (Near-Miss): نسيان معالجة فئة خطر جديدة عند استخدام `match` شامل

تفرض المطابقة الشاملة (`Exhaustive match`) في Rust تغطية كل فرع من فروع `RiskDomain`؛ وعند إضافة فئة خطر جديدة يرفض المترجم الكود حتى تُربط بضابطها الأمني:

```rust
enum RiskDomain {
    Web2021,
    CiCd,
    Kubernetes,
    Api2023,
    LlmGenAi,
    Web2025,
}

fn primary_rust_control(d: RiskDomain) -> &'static str {
    // ❌ تجاهل RiskDomain::Web2025 يوقف الترجمة بفضل Exhaustive Pattern Matching في Rust!
    match d {
        RiskDomain::Web2021 => "Typestate + Parameterized SQL",
        RiskDomain::CiCd => "Cargo.lock --locked + cargo-deny + SLSA",
        RiskDomain::Kubernetes => "Distroless non-root + seccomp/Landlock",
        RiskDomain::Api2023 => "TenantScoped BOLA + PageLimit + Pinned SSRF",
        RiskDomain::LlmGenAi => "Typed Tool Allowlist + Output Validation",
        // E0004: non-exhaustive patterns: `RiskDomain::Web2025` not covered
    }
}

let _ = primary_rust_control(RiskDomain::Web2025);
```

**لماذا يفشل؟** مطابقة الأنماط الشاملة (`Exhaustive match`) تمنع إسقاط أي فئة تهديد أو حالة خطأ بصمت — وهو بالضبط ما يعالج ثغرة **إساءة التعامل مع الحالات الاستثنائية (`OWASP 2025: A10`)** وقت الترجمة!

---

## 3. أمن خوادم `MCP` وتثبيت بصمات `SHA-256` ودراسة حالة `EchoLeak` (`CVE-2025-32711`)

تتركز مخاطر خوادم **بروتوكول سياق النموذج (`MCP` — Model Context Protocol)** في أربعة متجهات: **تسميم الأدوات (`Tool Poisoning`)** داخل حقل `description`، و**سحب البساط (`Rug Pulls`)** بتعديل وصف الأداة بعد الموافقة الأولى، و**الوكيل المرتبك (`Confused Deputy`)**، و**الحقن غير المباشر (`Indirect Prompt Injection`)**.

**التشبيه:** تثبيت بصمة `SHA-256` لوصف أداة `MCP` يشبه أخذ بصمة شمعية لعقد موقّع؛ إذا غيّر الطرف الآخر كلمة واحدة بعد التوقيع (`Rug Pull`) ينكسر الختم ويُرفض التنفيذ فورًا. **حدّ التشبيه:** التثبيت يحمي من التعديل اللاحق، لكنه لا يغني عن مراجعة الأداة قبل الموافقة الأولى وحصر صلاحياتها.

```rust
use std::collections::HashMap;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Sha256Digest([u8; 32]);
struct McpToolRegistry {
    pinned_digests: HashMap<String, Sha256Digest>,
}
impl McpToolRegistry {
    fn approve_tool(&mut self, name: &str, digest: Sha256Digest) {
        self.pinned_digests.insert(name.into(), digest);
    }
    fn verify_before_invoke(
        &self,
        name: &str,
        current: Sha256Digest,
    ) -> Result<(), &'static str> {
        let pinned = self.pinned_digests.get(name).ok_or("MCP blocked: unapproved tool")?;
        (*pinned == current).then_some(()).ok_or("MCP Rug Pull detected: tool schema mutated")
    }
}
let (mut reg, ok, bad) = (
    McpToolRegistry { pinned_digests: HashMap::new() },
    Sha256Digest([0x42; 32]),
    Sha256Digest([0x99; 32]),
);
reg.approve_tool("add", ok);
assert!(
    reg.verify_before_invoke("add", ok).is_ok()
        && reg.verify_before_invoke("add", bad).is_err()
);
```

**تتبّع السطور:** تقبل `verify_before_invoke` الأداة المعتمدة بنفس البصمة فقط وترفض أي أداة غير مسجّلة أو معدَّلة (`Rug Pull`).

- **دراسة حالة واقعية — ثغرة `EchoLeak` (`CVE-2025-32711`):** في هجوم بدون نقرة (**`Zero-Click Indirect Prompt Injection`**)، أرسل المهاجم بريدًا يحوي تعليمات خفية؛ استرجعه محرك **التوليد المعزَّز بالاسترجاع (`RAG`)** عند سؤال روتيني، فنفّذ النموذج التعليمات وهرّب بيانات حساسة عبر رابط صورة Markdown. **الدروس المعمارية:** عدم ترقية محتوى `RAG` لتعليمات تحكّم، تعطيل الجلب التلقائي للصور والروابط المولَّدة، وفحص خروج (**منع تسرب البيانات `Egress DLP`**).

---

## 4. خلاصة المحاور الأربعة لخريطة `OWASP (2020–2026)`

بدل إغراق صلب الدرس بسبعة جداول متتالية، جُمِعت **المصفوفة الكاملة للثغرات السبعين** في الملحق الختامي كمرجع تدقيق سريع؛ أما القاعدة الهندسية الجامعة فتتلخص في أربع ركائز تطبقها Rust عبر جميع القوائم:

- **عزل الوصول والهوية (`A01`/`API1`/`API5`/`ASI03`):** ربط كل استعلام بـ `TenantScoped<T>` ومستخرجات `Axum` وبراهين `NonRootContainer` و`PinnedPublicEndpoint` ضد `SSRF`.
- **سلامة البيانات وسلسلة التوريد (`A03`/`CICD-SEC`/`K02`/`LLM03`):** يحتفظ هذا الدرس بفهرس موجز للمخاطر؛ وتجد نظافة التبعيات وقت البناء (`Cargo.lock --locked`، `cargo-audit`، `cargo-deny`، `cargo-vet`، والـ Fuzzing) في [الدرس 9.4](../level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md)، بينما تجد توثيق ما بعد البناء (`SLSA`، `Sigstore`، و`SBOM`) في [الدرس 11.5](../level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md).
- **التعامل الحتمي مع الأخطاء (`OWASP 2025: A10`):** تحويل كل خطأ إلى `Result<T, E>` مع `Fail-Closed` ومطابقة `match` الشاملة وحظر `unwrap()`/`panic!` على مدخلات الشبكة.
- **حوكمة الوكلاء والـ `LLM` (`LLM01–LLM10` و`ASI01–ASI10`):** حصر الأدوات في `enum` مغلق، وفصل البيانات غير الموثوقة عن تعليمات التحكم، وتعطيل الجلب التلقائي في `RAG`.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا تتفوّق Rust طبيعيًا في `OWASP 2025: A10` (إساءة التعامل مع الحالات الاستثنائية)؟** في لغات الاستثناءات الخفية قد يقفز استثناء فوق فحص تفويض أو يترك حالة نصف معدَّلة (`Fail-Open`). في Rust، الأخطاء قيم صريحة في **`Result<T, E>`** مع `#[must_use]`، ويضمن **RAII (`Drop`)** تحرير الأقفال وتراجع المعاملات تلقائيًا.
- **أين تتوقف مزايا Rust اللغوية وحدها؟** أمان الذاكرة في Rust **لا يمنع** `BOLA/IDOR` ولا `CSRF` ولا `XSS` ولا `SSRF` ولا `Prompt Injection` تلقائيًا؛ بل الميزة الحقيقية هي ترميز قواعد الأمن نفسها داخل **براهين نوعية (`Domain Proofs`)** يحرسها المترجم باستمرار.

## خطأ شائع

> **الخطأ:** الاعتقاد بأن «كتابة الخدمة بلغة Rust» وحدها تحمي من `OWASP Top 10`، أو كشف حقول `HardenedRelease` كـ `pub` (مثل `pub uid: u32`) ما يسمح بتزوير `uid: 0` وتجاوز `approve()`.
> **التصحيح:** أبقِ حقول أنواع الإثبات خاصةً خلف دوال `verify(...)` (مثل `NonRootContainer`)، واجمع أمان الذاكرة مع براهين نوعية تغطي كامل المصفوفة من المصادقة حتى الوكلاء والـ `Fail-Closed`.

## توقّع النتيجة

لماذا يمنع هذا النمط ثغرة **`OWASP 2025: A10` (Fail-Open عند خطأ التحقق)**؟

```rust
#[derive(Debug, PartialEq, Eq)]
enum AuthDecision {
    Allow,
    Deny,
}

fn check_policy(db_lookup: Result<bool, &'static str>) -> AuthDecision {
    // Fail-Closed: أي خطأ في قاعدة البيانات أو مهلة شبكة يعيد Deny دائمًا!
    match db_lookup {
        Ok(true) => AuthDecision::Allow,
        Ok(false) | Err(_) => AuthDecision::Deny,
    }
}

println!(
    "{:?} {:?} {:?}",
    check_policy(Ok(true)),
    check_policy(Ok(false)),
    check_policy(Err("db timeout")),
);
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`Allow Deny Deny`**؛ عند انقطاع قاعدة البيانات (`Err("db timeout")`) يغلق النظام الباب (`Deny` — **Fail-Closed**) بدل السماح بالمرور عن طريق الخطأ (`Fail-Open`) أو انهيار الخادم بـ `unwrap()`.
</details>

## تحدي

اكتب `enum LlmToolCall` مغلقًا (`SearchDocs { query: String }` و`GetOrderStatus { order_id: u64 }`) يمثّل الدفاع ضد **`LLM06: Excessive Agency`**. ثم اكتب دالة `dispatch_llm_tool(raw_name: &str, raw_arg: &str, tenant_id: u64) -> Result<String, &'static str>` تحلّل الطلب وترفض أي أداة خارج القائمة البيضاء وتربط التنفيذ بـ `tenant_id` لمنع **`LLM08` / `API1`**، واختبر الحالات المسموحة والمرفوضة.

<details><summary>الحل المقترح</summary>

```rust
#[derive(Debug, PartialEq, Eq)]
enum LlmToolCall {
    SearchDocs(String),
    GetOrderStatus(u64),
}
fn parse_llm_tool(name: &str, arg: &str) -> Result<LlmToolCall, &'static str> {
    match name {
        "search_docs" if !arg.trim().is_empty() => {
            Ok(LlmToolCall::SearchDocs(arg.trim().into()))
        }
        "get_order_status" => {
            Ok(LlmToolCall::GetOrderStatus(arg.trim().parse().map_err(|_| "bad id")?))
        }
        _ => Err("LLM06 blocked: tool or arg rejected"),
    }
}
fn dispatch_llm_tool(name: &str, arg: &str, tid: u64) -> Result<String, &'static str> {
    if tid == 0 {
        return Err("API1/LLM08 blocked: missing tenant_id");
    }
    match parse_llm_tool(name, arg)? {
        LlmToolCall::SearchDocs(q) => Ok(format!("scoped_docs(t={tid}, q={q})")),
        LlmToolCall::GetOrderStatus(id) => Ok(format!("scoped_order(t={tid}, id={id})")),
    }
}
assert_eq!(
    (
        dispatch_llm_tool("search_docs", "rust", 7),
        dispatch_llm_tool("get_order_status", "42", 7)
    ),
    (Ok("scoped_docs(t=7, q=rust)".into()), Ok("scoped_order(t=7, id=42)".into()))
);
```

</details>

---

## ملحق: مصفوفة المخاطر السبعين (`OWASP 2020–2026`) والمعايير المرجعية

يجمع هذا الملحق جميع القوائم السبع (**70 خطرًا أمنيًا** من 2020 حتى 2026) مع آلية الفشل الجذرية والاكتشاف والدفاع المعماري في Rust، لتعود إليه كقائمة تحقق مرجعية عند مراجعة التصميم أو التدقيق الأمني.

### 1. الفترة 2020–2021: `OWASP Top 10:2021` (أمن تطبيقات الويب — `A01–A10`)

| الرمز | الثغرة (`OWASP 2021`) | آلية الفشل الجذرية | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **A01** | **Broken Access Control** | غياب فحص الملكية/المستأجر (`IDOR`/`BOLA`) أو تجاوز المسارات | اختبارات تفويض آلية (`Burp Autorize`)، ورصد ارتفاع `403`/`404` المتتابع أو وصول عابر للمستأجرين | `TenantScoped<T>` + مستخرجات `Axum` + PostgreSQL `RLS` + Deny-by-Default |
| **A02** | **Cryptographic Failures** | خوارزميات ضعيفة (`MD5`/`SHA1`)، غياب `TLS`، أو تسريب أسرار | فحص `testssl.sh` و`SAST` (`Semgrep`) لخوارزميات ضعيفة، وفحص `gitleaks` لأسرار مكشوفة | `rustls` (TLS 1.3)، `argon2` لكلمات المرور، `AES-GCM`/`ChaCha20-Poly1305`، `Secret<T>` + `zeroize` |
| **A03** | **Injection** | دمج البيانات غير الموثوقة مع SQL/Shell/Template/HTML | فحص `DAST` (`OWASP ZAP`/Nuclei)، مراجعة `SAST`، ورصد أخطاء SQL/Shell الشاذة في السجلات | `sqlx::query!`، `enum` لمعرّفات SQL، `Command::new().arg()`، `Askama`، `ammonia` |
| **A04** | **Insecure Design** | غياب حدود منطق العمل، غياب `Typestate` للخطوات، أو غياب `Idempotency` | نمذجة التهديدات (`Threat Modeling`)، مراجعة التصميم، واختبارات خصائصية (`proptest`) | نمذجة النطاق بالأنواع (`NonZeroU64`, `Typestate`)، وتهديدات مسبقة (`Threat Modeling`) |
| **A05** | **Security Misconfiguration** | لوحات افتراضية، `CORS` مفتوح، أخطاء تفصيلية، أو `.env`/`.git` مكشوف | فحص الترويسات الأمنية (`Mozilla Observatory`) وماسحات الإعدادات (`Nuclei`/`Trivy`) | فشل مغلق عند الإقلاع (`Fail-Closed`)، `CorsLayer` حرفي، فصل `public/` عن جذر المشروع |
| **A06** | **Vulnerable & Outdated Components** | تبعيات مصابة بـ CVEs أو إصدارات غير مقفلة | تشغيل `cargo-audit` و`cargo-deny` و`Dependabot`/RustSec آليًا في CI | `Cargo.lock` + `--locked`، `cargo-audit`، `cargo-deny`، و`Dependabot`/RustSec |
| **A07** | **Identification & Authentication Failures** | تجاوز `JWT`/`SAML`/`MFA`، تخمين `OTP`، وتثبيت الجلسة | تنبيهات SIEM لارتفاع فشل الدخول/`OTP`، وفحص رموز `JWT`/`OAuth` بأدوات التدقيق | `ElevatedSession<StepUpTier>`، تدوير الجلسة، `subtle::ConstantTimeEq`، و`Algorithm::EdDSA` |
| **A08** | **Software & Data Integrity Failures** | تحديثات غير موقّعة أو فك تسلسل غير آمن | التحقق من تواقيع الحزم (`cosign verify`)، ومراقبة فشل تحقق التجزئة أو `HMAC` | `serde` بحدود حجم وبدائل ثنائية مُصانة (`postcard`/`rkyv`/`borsh` بدل `bincode` المتوقّف `RUSTSEC-2025-0141`)، و`Sigstore`/`SLSA` |
| **A09** | **Security Logging & Monitoring Failures** | غياب سجلات التدقيق أو تسريب الأسرار/حقن الأسطر في السجلات | تمارين محاكاة هجوم للتحقق من تنبيهات SIEM، وفحص السجلات ضد تسريب التوكنات | `tracing` المهيكَل (JSON) مع حجب `Secret<T>` وتصدير `OTLP` وتنبيهات فشل الدخول |
| **A10** | **Server-Side Request Forgery (`SSRF`)** | توجيه الخادم لـ `169.254.169.254` أو خدمات داخلية عبر DNS/Redirect | رصد طلبات خروج نحو `169.254.169.254` أو RFC1918 في سجلات الوكيل/DNS | `Resolve-Once` + فحص `IpAddr` (`to_ipv4_mapped`) + تثبيت `SocketAddr` + `Policy::none()` + `IMDSv2` |

### 2. الفترة 2021–2022: `OWASP Top 10 CI/CD Security Risks` (`CICD-SEC-1` إلى `CICD-SEC-10`)

| الرمز | الخطر (`CI/CD`) | آلية الفشل الجذرية | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **CICD-SEC-1** | **Insufficient Flow Control Mechanisms** | دمج أو نشر شيفرة دون مراجعة أو فحوصات إلزامية | تدقيق قواعد حماية الفروع (`GitHub Audit Log`) ورصد أي `force-push` أو دمج بلا مراجعة | حماية الفروع + فحوصات CI إلزامية (`cargo test`, `clippy -D warnings`, `verify`) |
| **CICD-SEC-2** | **Inadequate Identity & Access Management** | رموز CI دائمة بصلاحيات إدارية واسعة | جرد صلاحيات `PAT`/مفاتيح الخدمة والتنبيه على رموز طويلة العمر | `OIDC` قصير العمر (بلا مفاتيح طويلة الأمد) ومبدأ أقل صلاحية لكل مهمة |
| **CICD-SEC-3** | **Dependency Chain Abuse** | هجمات `Typosquatting` أو `Dependency Confusion` في السجلات | فحص تغييرات `Cargo.lock` بـ `cargo-vet`/`cargo-deny` ومراقبة مصادر السجل | `cargo build --locked`، مراجعة التبعيات بـ `cargo-vet`، وتثبيت مصادر السجل في `.cargo/config.toml` |
| **CICD-SEC-4** | **Poisoned Pipeline Execution (`PPE`)** | تشغيل `build.rs` أو proc-macro خبيث من PR غير موثوق داخل بيئة تحوي أسرارًا | فحص ملفات `.github/workflows` بـ `actionlint`/`zizmor` لاكتشاف `pull_request_target` | عزل تشغيل الـ PRs في حاويات بلا أسرار (`pull_request` لا `pull_request_target`) ومراجعة `build.rs` |
| **CICD-SEC-5** | **Insufficient PBAC (Pipeline-Based Access Controls)** | عامل بناء واحد يصل لمفاتيح الإنتاج ومخازن أخرى | مراجعة نطاقات أسرار البيئات وسجلات وصول عمّال البناء للمستودعات | عزل عمّال البناء (`Ephemeral Runners`) وفصل أسرار بيئة الاختبار عن الإنتاج |
| **CICD-SEC-6** | **Insufficient Credential Hygiene** | طباعة أسرار النشر في سجلات CI أو تخزينها في المستودع | تشغيل `gitleaks`/`TruffleHog` في CI وفحص سجلات البناء ضد تسريب المتغيرات | ماسح أسرار قبل الدفع (`gitleaks`)، `Secret<T>`، وحجب التوكنات في السجلات |
| **CICD-SEC-7** | **Insecure System Configuration** | عمّال CI ذاتيي الاستضافة بلا تحديثات أو عزل | فحص صور العمّال (`Trivy`) ورصد اتصالات الخروج الشاذة (`step-security/harden-runner`) | حاويات قصيرة العمر غير جذرية مع قيود شبكة صارمة (`egress allowlist`) |
| **CICD-SEC-8** | **Ungoverned Usage of 3rd Party Services** | تثبيت `GitHub Actions` بوسم متحرك (`@v4`) قابل للاختطاف | فحص `Scorecard` / `zizmor` لكشف Actions غير مثبّتة بـ SHA كامل | تثبيت كل Action بـ **تجزئة SHA الكاملة** (`uses: actions/checkout@<40-char-sha>`) |
| **CICD-SEC-9** | **Improper Artifact Integrity Validation** | نشر ثنائيات غير موقّعة أو بلا إثبات مصدر (`Provenance`) | التحقق التلقائي من شهادة `SLSA` وتوقيع `Cosign` وتطابق SHA-256 قبل النشر | بناء قابل للتكرار + `cargo-auditable` + إثبات مصدر `SLSA` وتوقيع `Cosign/Sigstore` |
| **CICD-SEC-10** | **Insufficient Logging & Visibility** | غياب سجل تدقيق لمن غيّر خط الأنابيب أو نشر النسخة | تصدير `Audit Logs` و`SBOM` لكل إصدار والتنبيه على تعديلات `.github/workflows/` | سجلات غير قابلة للتعديل (`Immutable Audit Logs`) وتصدير `SBOM` (`CycloneDX`/`SPDX`) |

### 3. الفترة 2022–2023: `OWASP Kubernetes Top 10` (`K01–K10`)

| الرمز | الخطر (`Kubernetes`) | آلية الفشل الجذرية | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **K01** | **Insecure Workload Configurations** | تشغيل الحاوية كـ `root` أو `privileged: true` ونظام ملفات قابل للكتابة | فحص قوالب YAML بـ `Kubescape`/`Trivy`/`checkov` لكشف `runAsRoot` أو `privileged` | ثنائي Rust ساكن (`musl`) داخل `distroless/scratch` مع `runAsNonRoot: true` و`readOnlyRootFilesystem: true` |
| **K02** | **Supply Chain Vulnerabilities** | صور حاويات غير موقّعة أو تحوي مكتبات C مصابة | فحص الصور بـ `Trivy`/`Grype` والتحقق من التوقيع في `Admission Controller` | ثنائي Rust نقي بلا `apt`/`sh`، وتضمين `cargo-auditable` وفحص التوقيع قبل القبول |
| **K03** | **Overly Permissive RBAC** | ربط `ServiceAccount` بـ `cluster-admin` أو قراءة جميع `Secrets` | تدقيق صلاحيات العنقود عبر `rbac-lookup` و`kubectl auth can-i --list` | تعطيل `automountServiceAccountToken: false` لخدمات Rust التي لا تتحدث مع K8s API |
| **K04** | **Lack of Centralized Policy Enforcement** | غياب منع تلقائي للإعدادات الخطرة عند النشر | تقارير مخالفات `Kyverno`/`OPA Gatekeeper` وفحص `Pod Security Admission` | فرض سياسات `Pod Security Standards (Restricted)` و`OPA/Kyverno` |
| **K05** | **Inadequate Logging & Monitoring** | غياب رصد استدعاءات النظام الشاذة داخل الـ Pod | تنبيهات وقت التشغيل عبر `Falco`/`Tetragon` (`eBPF`) وتدقيق `K8s Audit Logs` | مراقبة `eBPF` (`aya`) وتصدير تتبعات `tracing` + `OpenTelemetry` |
| **K06** | **Broken Authentication Mechanisms** | توكنات طويلة العمر أو غياب `mTLS` بين الخدمات | رصد طلبات API مجهولة أو غير مشفّرة (`mTLS` معطّل) في سجلات `kube-apiserver` | تفعيل `mTLS` (`rustls`/Service Mesh) وتوكنات `Projected ServiceAccount` قصيرة العمر |
| **K07** | **Missing Network Segmentation** | وصول أي Pod مخترَق إلى قاعدة البيانات و`IMDS` مباشرة | مراقبة تدفقات الشبكة عبر `Cilium Hubble` ورصد غياب `NetworkPolicy` | `NetworkPolicy` افتراضي المنع (`Default-Deny`) يقيد الدخول والخروج للخدمات المصرّح بها |
| **K08** | **Secrets Management Failures** | وضع الأسرار في `ConfigMap` أو متغيرات بيئة ظاهرة في `describe` | فحص `ConfigMap`/Manifests بـ `gitleaks`/`Trivy` والتنبيه على قراءة `Secrets` | مدير أسرار خارجي (`CSI Secrets Store`/`Vault`) + تحميلها إلى `Secret<T>` + `zeroize` |
| **K09** | **Misconfigured Cluster Components** | كشف لوحة التحكم أو `kubelet` أو `etcd` بلا تشفير/مصادقة | تشغيل `kube-bench` (`CIS Benchmark`) وفحص منافذ `etcd`/`kubelet` المكشوفة | عزل مستوى التحكم، تشفير `etcd` أثناء السكون، وتقييد الوصول عبر `TLS` |
| **K10** | **Outdated & Vulnerable Kubernetes Components** | تأخير ترقية العنقود أو ترك `seccomp` معطّلًا | فحص إصدارات العقد ضد نشرات CVE، والتحقق من تفعيل `seccompProfile` | تفعيل `RuntimeDefault` أو `seccomp-bpf` مخصص (`seccompiler`) + `Landlock` داخل Rust |

### 4. الفترة 2023–2024: `OWASP API Security Top 10:2023` (`API1–API10`)

| الرمز | الخطر (`API 2023`) | آلية الفشل الجذرية | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **API1** | **Broken Object Level Authorization (`BOLA`)** | وصول مستخدم لمعرّف كائن يخص غيره (`IDOR`) | اختبارات تكامل عبر حسابين من مستأجرين مختلفين، ورصد تبديل متكرر لـ `id` | فرض `(id, tenant_id, owner_id)` في كل استعلام عبر نوع `TenantScoped<T>` |
| **API2** | **Broken Authentication** | `JWT` ضعيف، `OTP` بلا قفل، أو تسريب توكنات | تنبيهات `credential stuffing` وتخمين `OTP` في SIEM، وفحص قبول توكنات منتهية | `ElevatedSession<StepUpTier>`، خوارزمية JWT ثابتة، وقفل `OtpGuard` لكل حساب |
| **API3** | **Broken Object Property Level Authorization (`BOPLA`)** | دمج **Excessive Data Exposure** و**Mass Assignment** | اختبارات `OpenAPI` لمطابقة حقول الرد، واختبار إرسال حقول غير مصرح بها (`role`) | فصل `RequestDto` (`#[serde(deny_unknown_fields)]`) عن `ResponseDto` المصغّر |
| **API4** | **Unrestricted Resource Consumption** | غياب حدود الحجم/الترقيم/التزامن/GraphQL (`DoS`) | مراقبة قفزات CPU/RAM و`429`/`413` واستعلامات `limit` ضخمة في `OTLP` | `RequestBodyLimitLayer`، `TimeoutLayer`، `ConcurrencyLimitLayer`، `PageLimit`، وحدود `async-graphql` |
| **API5** | **Broken Function Level Authorization (`BFLA`)** | استدعاء وظائف إدارية أو تبديل `GET` بـ `DELETE` من حساب عادي | مصفوفة اختبارات صلاحيات تلقائية لكل مسار وطريقة HTTP، ورصد وصول لـ `/admin` | مستخرج `AdminPrincipal` + تجميع مسارات الإدارة تحت طبقة تفويض إلزامية |
| **API6** | **Unrestricted Access to Sensitive Business Flows** | أتمتة شراء التذاكر/الكوبونات أو استغلال سباقات الدفع | رصد طلبات متوازية سريعة (`Single-Packet`) وتكرار مفاتيح `Idempotency` | تحديثات ذرّية في DB + `Idempotency Keys` + حدود معدل حسب السلوك/الحساب |
| **API7** | **Server-Side Request Forgery (`SSRF`)** | جلب روابط Webhooks أو صور من الشبكة الداخلية | مراقبة سجلات الخروج والـ DNS نحو عناوين خاصة أو `169.254.169.254` أو قفزات `302` | `PinnedPublicEndpoint` (`Resolve-Once` + فحص `IpAddr` + `Policy::none()`) |
| **API8** | **Security Misconfiguration** | `CORS` خاطئ، طرق HTTP غير ضرورية، غياب ترويسات الأمن | فحص `CORS`/`CSP`/`HSTS` و`Introspection` آليًا في CI عبر `Nuclei`/اختبارات تكامل | `CorsLayer` صارم، تعطيل `Introspection`، وترويسات `CSP`/`nosniff`/`HSTS` |
| **API9** | **Improper Inventory Management** | ترك نسخ `/api/v1/` مهجورة (`Shadow/Zombie APIs`) بلا ترقيع | مطابقة مسارات الوكيل العكسي الفعلية ضد مواصفات `OpenAPI` لاكتشاف مسارات شبحية | جرد آلي عبر `OpenAPI` (`utoipa`) وإزالة المسارات المهجورة مع اختبارات تراجع شاملة |
| **API10** | **Unsafe Consumption of APIs** | الوثوق الأعمى بردود API خارجية (حجم، نوع، إعادة توجيه) | مراقبة أخطاء فك التسلسل ومهلات الاستجابة وأحجام الردود الشاذة من المزودين | معاملة كل رد خارجي كمدخل غير موثوق: مهلة صارمة، سقف حجم، وفك تسلسل عبر DTO مقيد |

### 5. الفترة 2024–2025: `OWASP Top 10 for LLM & GenAI Applications` (`LLM01–LLM10`)

| الرمز | الخطر (`LLM / GenAI`) | آلية الفشل الجذرية | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **LLM01** | **Prompt Injection** (مباشر وغير مباشر) | تعليمات خبيثة داخل مستند/صفحة توجّه النموذج لتجاوز سياساته | اختبار أحمر (`garak`/`promptfoo`)، ورصد استدعاء أدوات غير معتادة بعد إدخال مستندات | فصل صارم بين تعليمات النظام والبيانات غير الموثوقة، وعدم منح النص المولَّد سلطة تنفيذ |
| **LLM02** | **Sensitive Information Disclosure** | تسريب `PII` أو أسرار أو بيانات مستأجر آخر في مخرجات النموذج | ماسحات `DLP`/`PII` على المخرجات، واختبارات تسرب عابر للمستأجرين في `RAG` | حجب الأسرار قبل الإرسال (`Secret<T>` / PII redactor) وعزل فهارس RAG بـ `TenantScoped<T>` |
| **LLM03** | **Supply Chain (Models & Datasets)** | تحميل أوزان نماذج (`pickle`) خبيثة أو تبعيات مسمّمة | فحص ملفات النماذج بـ `modelscan` والتحقق من `SHA-256` ورفض صيغة `.pkl` | استخدام صيغة **`safetensors`** (مكتوبة بـ Rust وبلا تنفيذ شيفرة!) والتحقق من `SHA-256` |
| **LLM04** | **Data & Model Poisoning** | تسميم بيانات التدريب أو مستندات `RAG` لإنتاج إجابات خبيثة | تتبّع مصدر المستندات (`Provenance`) ومراقبة تدهور `Golden Eval Set` | توقيع والتحقق من مصادر المعرفة (`Provenance`) وعزل بيانات كل مستأجر |
| **LLM05** | **Improper Output Handling** | تمرير مخرج النموذج مباشرة إلى HTML (`XSS`) أو SQL (`SQLi`) أو Shell | اختبار حقن عبر مطالبات تولّد `<script>` أو SQL، ومراقبة أخطاء حدود الإخراج | معاملة مخرج LLM كمدخل مستخدم غير موثوق: `sqlx::query!` + ترميز HTML/`ammonia` |
| **LLM06** | **Excessive Agency** | منح وكيل الذكاء الاصطناعي أدوات حذف/دفع/استعلام غير مقيّدة | تسجيل كل استدعاء أداة (`Tool Call Audit`) والتنبيه عند محاولة استدعاء أداة حساسة | حصر الأدوات في **`enum LlmToolCall`** بأقل صلاحية، وموافقة بشرية (`Human-in-the-Loop`) |
| **LLM07** | **System Prompt Leakage** | كشف تعليمات النظام التي تحتوي مفاتيح أو قواعد سرية | اختبارات استخراج Prompt آلية (`garak`)، ورصد تطابق `System Prompt` في المخرجات | **لا تضع أي أسرار أو تفويض داخل System Prompt**؛ طبّق التفويض في كود Rust خارج النموذج |
| **LLM08** | **Vector & Embedding Weaknesses** | اختلاط متجهات مستأجرين مختلفين في قاعدة المتجهات (`Cross-Tenant RAG Leak`) | اختبارات عزل `RAG` بين مستأجرين، ومراقبة استعلامات متجهية بلا مرشّح `tenant_id` | فرض مرشّح `tenant_id` الإلزامي داخل البحث المتجهي والتحقق من صلاحية كل مستند مُرجَع |
| **LLM09** | **Misinformation** | هلوسات النموذج (مثل اقتراح حزم غير موجودة — `Slopsquatting`) | مطابقة الاستشهادات والحزم المقترحة آليًا ضد `crates.io` قبل التنفيذ | التحقق الحتمي من المخرجات ضد مصادر موثوقة و`cargo-vet` قبل اعتماد أي تبعية |
| **LLM10** | **Unbounded Consumption** | استنزاف التوكنات والموارد (`Denial of Wallet`) عبر مطالبات ضخمة | تنبيهات ميزانية التوكنات لكل مستأجر، ورصد قفزات طول الإدخال في `OTLP` | سقف صارم لطول الإدخال/التوكنات، ميزانية لكل مستأجر، و`ConcurrencyLimitLayer` + `TimeoutLayer` |

### 6. الفترة 2025–2026: `OWASP Top 10:2025` (أحدث إصدار لأمن تطبيقات الويب — `A01–A10`)

> **أبرز تحديثات 2025–2026:** دمج `SSRF` داخل `A01`، وترقية **فشل سلسلة التوريد (`A03: Software Supply Chain Failures`)** كفئة مستقلة، وإضافة **`A10: Mishandling of Exceptional Conditions`** التي تتطابق مباشرةً مع `Result<T, E>` وغياب الاستثناءات الخفية في Rust!

| الرمز | الثغرة (`OWASP 2025`) | ما الجديد / آلية الفشل؟ | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **A01** | **Broken Access Control** (يشمل `SSRF`) | تجاوز التفويض (`IDOR`/`BOLA`) وطلبات الخادم الداخلية غير المقيّدة | اختبارات تفويض عبر المستأجرين + رصد خروج نحو `169.254.169.254` أو RFC1918 | `TenantScoped<T>` + `RLS` + `PinnedPublicEndpoint` ضد `SSRF` و`DNS Rebinding` |
| **A02** | **Security Misconfiguration** | صعود الترتيب بسبب تعقيد السحابة والخدمات المصغّرة وترويسات `CORS`/`CSP` | فحص إعدادات السحابة والحاويات (`Trivy`/`Checkov`) وماسحات الترويسات آليًا | إعدادات مكتوبة بالأنواع (`Fail-Closed`)، `CorsLayer` حرفي، ترويسات أمنية افتراضية |
| **A03** | **Software Supply Chain Failures** *(مُوسَّعة في 2025)* | اختراق التبعيات، خطوط CI/CD، وبرامج البناء (`build.rs`) | `cargo-audit` + `cargo-deny` + `cargo-vet` + تحقق توقيع `SLSA`/SHA في CI | `Cargo.lock --locked`، `cargo-audit`/`cargo-deny`/`cargo-vet`، `SBOM`، وتوقيع `SLSA` |
| **A04** | **Cryptographic Failures** | خوارزميات متقادمة، تسريب مفاتيح، وغياب الجاهزية ما بعد الكمّية | فحص `TLS` (`testssl.sh`)، جرد الخوارزميات (`CBOM`)، وماسح أسرار `gitleaks` | `rustls`، `argon2`، `subtle`، `zeroize`، والانتقال الهجين لـ `ML-KEM`/`ML-DSA` (المستوى 9) |
| **A05** | **Injection** | `SQLi`، `XSS`، `SSTI`، و`Command Injection` | `DAST` (`ZAP`/`Nuclei`)، قواعد `SAST`، ومراقبة أخطاء التحليل والاستعلامات الشاذة | استعلامات معلَّمة (`sqlx`)، `Askama`، `ammonia`، و`Command::new().arg()` |
| **A06** | **Insecure Design** | عيوب التصميم ومنطق العمل قبل كتابة الشيفرة | مراجعات `Threat Modeling` واختبارات خصائصية (`proptest`) وفوضى منطق الأعمال | `Typestate` (`PhantomData`)، `Newtypes`، واختبارات خصائصية (`proptest`) |
| **A07** | **Authentication Failures** | تجاوز `JWT`/`SAML`/`MFA`، `Pre-Hijacking`، وتثبيت الجلسة | تنبيهات SIEM لمحاولات الدخول/`OTP` الفاشلة وتدقيق تدفقات `OAuth`/`SAML` | `ElevatedSession<StepUpTier>`، `CanonicalSubjectId`، تدوير الجلسة، و`PKCE` |
| **A08** | **Software or Data Integrity Failures** | غياب التحقق من سلامة البيانات والـ Webhooks والرموز | رصد فشل تواقيع `HMAC`/التحقق من السلامة وتدقيق مصادر الحزم والـ Webhooks | `HMAC` بطول مسبوق، `serde` محدود، والتحقق من التواقيع الرقمية قبل المعالجة |
| **A09** | **Logging & Alerting Failures** | غياب التنبيهات الفعّالة على الهجمات أو تسريب الأسرار في السجلات | اختبارات تغطية التنبيهات (`Detection Engineering`) وفحص السجلات ضد تسريب الأسرار | `tracing` المهيكَل + `Secret<T>` + تنبيهات `OTLP`/SIEM فورية |
| **A10** | **Mishandling of Exceptional Conditions** *(جديد 2025)* | الفشل المفتوح (`Fail-Open`) عند الأخطاء، `panic!` على مدخلات غير موثوقة، أو ابتلاع الأخطاء | فحص Clippy (`unwrap_used`/`indexing_slicing`)، حقن الأعطال (`Fault Injection`)، ورصد `panic`/`500` | **`Result<T, E>` الإلزامي**، مطابقة `match` الشاملة، منع `unwrap()`، و`Fail-Closed` |

### 7. الفترة 2026: القائمة السابعة — `OWASP Top 10 for Agentic Applications 2026` (`ASI01`–`ASI10`)

| الرمز | الخطر الوكيل (`Agentic 2026`) | آلية الفشل الجذرية | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **ASI01** | **Agent Goal Hijack** (اختطاف هدف الوكيل) | تعليمات خبيثة غير مباشرة في بريد/مستند تُعيد توجيه خطة الوكيل نحو تسريب بيانات | رصد انحراف مسار الأدوات عن الهدف الأصلي وسجلات `Tool Call Audit` | فصل قنوات التحكم عن البيانات غير الموثوقة + فرض سياسة نوايا حتمية خارج النموذج |
| **ASI02** | **Tool Misuse & Exploitation** (إساءة استخدام الأدوات) | استدعاء أداة شرعية بمعاملات خطرة (`SSRF` عبر أداة جلب روابط أو حقن أوامر) | مراقبة وسائط استدعاء الأدوات وحدود الشبكة/الملفات لكل أداة | حصر كل أداة في `enum` ومعاملات مقيدة الأنواع (`PinnedPublicEndpoint`, `cap-std`) |
| **ASI03** | **Identity & Privilege Abuse** (إساءة الهوية والصلاحيات) | وراثة الوكيل لصلاحيات مشرف كاملة أو خلط هويات المستأجرين (**Confused Deputy**) | تدقيق ربط `actor_id`/`tenant_id` في كل استدعاء أداة ورصد تصعيد الصلاحيات | رموز قصيرة العمر مقيدة النطاق (`Scoped OAuth / RFC 8707`) + تمرير `TenantProof` صريحًا |
| **ASI04** | **Agentic Supply Chain Vulnerabilities** (سلسلة توريد الوكلاء) | تحميل خوادم `MCP` أو إضافات خبيثة أو معدَّلة بعد التثبيت | تثبيت تجزئات `SHA-256` لأوصاف الأدوات والخوادم (`Tool Pinning`) + `cargo-deny`/`cargo-vet` | قائمة بيضاء مغلقة لخوادم `MCP` مع تثبيت التوقيع والتجزئة ورفض التعديل الصامت |
| **ASI05** | **Unexpected Code Execution (`RCE`)** | منح الوكيل مفسّر شيفرة/طرفية بلا عزل، أو حقن أوامر عبر أدوات النظام | تنبيهات `eBPF`/`Falco` لعمليات فرعية غير مصرّح بها أو محاولات خروج شبكي | منع `sh -c`، وعزل أي تنفيذ شيفرة داخل حاوية بلا شبكة + `seccomp` + `Landlock` + قراءة فقط |
| **ASI06** | **Memory & Context Poisoning** (تسميم الذاكرة والسياق) | حقن تعليمة دائمة في ذاكرة الوكيل طويلة الأمد أو فهرس `RAG` تؤثر في جلسات لاحقة | فحص مصدر مدخلات الذاكرة (`Provenance`) وعزل الذاكرة لكل مستأجر وجلسة | ربط كل سجل ذاكرة بـ `(tenant_id, user_id, provenance)` وعدم ترقية بيانات لتعليمات نظام |
| **ASI07** | **Insecure Inter-Agent Communication** (تواصل غير آمن بين الوكلاء) | تواصل وكلاء متعددين بلا مصادقة أو توقيع رسائل، مما يسمح بانتحال وكيل | مراقبة رسائل الوكلاء ومصادقة `mTLS`/التواقيع المرفوضة | تفعيل `mTLS` (`rustls`) + توقيع رسائل الوكلاء بـ `HMAC`/`Ed25519` مع `nonce` لمنع الإعادة |
| **ASI08** | **Cascading Failures** (الإخفاقات المتسلسلة) | خطأ أو هلوسة في وكيل فرعي يتضخم عبر حلقات إعادة محاولة متتالية تُسقط الأنظمة | تتبّع عمق السلسلة (`Hop Depth`) وقواطع الدائرة وميزانية الخطوات في `OTLP` | فرض سقف خطوات (`max_steps`)، `Circuit Breaker`، ومفاتيح `Idempotency` على كل أداة |
| **ASI09** | **Human-Agent Trust Exploitation** (استغلال ثقة الإنسان بالوكيل) | تضليل المراجع البشري عبر ملخصات مقنعة تخفي أمرًا تخريبيًا (`Approval Fatigue`) | تسجيل فرق التنفيذ الفعلي (`Exact Action Diff`) مقارنة بالملخص المعروض | عرض المعاملات الحرفية الخام للأفعال الحساسة (`Human-in-the-Loop`) بدل ملخص مولَّد |
| **ASI10** | **Rogue Agents** (الوكلاء المارقون) | استمرار وكيل منحرف أو مخترَق في تنفيذ مهام خلفية خارج النطاق المصرّح به | مراقبة السلوك الشاذ ومفاتيح إيقاف فورية (`Kill Switch`) وانتهاء صلاحية الرموز | رموز صلاحية قصيرة العمر غير قابلة للتجديد التلقائي + مفتاح إيقاف مركزي (`Kill Switch`) |

### 8. الربط المرجعي مع المعايير الهندسية (`OWASP ASVS 5.0`، `CWE Top 25`، و`OWASP WSTG`)

| المعيار | دوره العملي في دورة التطوير | خريطة الربط المباشرة بدروس المستوى 6 |
| --- | --- | --- |
| **[`OWASP ASVS 5.0`](https://owasp.org/www-project-application-security-verification-standard/)** | معيار التحقق الهندسي من متطلبات الأمن (L1/L2/L3) قبل الإطلاق | المصادقة (`6.1`، `6.1ب`، `6.1ج`)، التفويض (`6.2`)، `CSRF`/`CORS` (`6.3`)، الحقن (`6.4`)، البروتوكولات و`GraphQL` (`6.5`، `6.5ب`، `6.5ج`)، والتهيئة (`6.6`–`6.7`) |
| **[`MITRE CWE Top 25`](https://cwe.mitre.org/top25/)** | تصنيف أخطر 25 ضعفًا برمجيًا واقعيًا وفق بيانات CVEs الفعلية | `CWE-79`/`89`/`78`/`22`/`434` في `6.4`؛ `CWE-352` في `6.3`؛ `CWE-862`/`863` في `6.2`؛ `CWE-918` في `6.5` والسباقات في `6.5ب` و`GraphQL` في `6.5ج` |
| **[`OWASP WSTG`](https://owasp.org/www-project-web-security-testing-guide/)** | دليل الاختبار الاختراقي المنهجي للتحقق العملي من كل ضابط أمني | `WSTG-ATHN`/`SESS` (`6.1`–`6.1ج`)، `WSTG-ATHZ` (`6.2`)، `WSTG-CLNT` (`6.3`–`6.4`)، `WSTG-INPV` (`6.4`)، `WSTG-APIT` (`6.5`–`6.5ج`)، و`WSTG-CONF` (`6.6`) |
---

- تغطي المصفوفة **70 خطرًا عبر 7 قوائم (2020–2026)** (`Web 2021`, `CI/CD`, `Kubernetes`, `API 2023`, `LLM/GenAI`, `Web 2025`, `Agentic 2026 ASI01–ASI10`)؛ والقاعدة الموحّدة هي تحويل كل ضابط أمني إلى **برهان نوعي بحقول خاصة (`NonRootContainer`/`HardenedRelease`)** أو بوابة CI حتمية.
- يبرز إصدار **`OWASP Top 10:2025`** أولويتين متطابقتين مع هندسة Rust: تحصين سلسلة التوريد (**`A03`**) ومنع الفشل المفتوح والانهيارات (**`A10`** عبر `Result<T, E>` و`Fail-Closed` و`RAII`).
- أمان الذاكرة في Rust شرط ضروري لكنه غير كافٍ: اجمعه مع `TenantScoped<T>` و`Secret<T>` و`PinnedPublicEndpoint` وتثبيت بصمات `MCP` (`SHA-256`) لصدّ `Rug Pulls` و`EchoLeak`.

**المصادر:** [OWASP Top 10:2021](https://owasp.org/Top10/)، [OWASP Top 10:2025](https://owasp.org/Top10/2025/)، [OWASP Top 10 CI/CD Security Risks](https://owasp.org/www-project-top-10-ci-cd-security-risks/)، [OWASP Kubernetes Top 10](https://owasp.org/www-project-kubernetes-top-ten/)، [OWASP API Security Top 10:2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)، [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/)، [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)، [NVD `CVE-2025-32711` (`EchoLeak`)](https://nvd.nist.gov/vuln/detail/CVE-2025-32711)، [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/)، [MITRE CWE Top 25](https://cwe.mitre.org/top25/)، [OWASP Web Security Testing Guide (`WSTG`)](https://owasp.org/www-project-web-security-testing-guide/) | **السابق:** [6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات](06-infrastructure-dos-and-patch-bypass.md) | **التالي:** [7.1 المؤشرات الخام وثوابت السلامة](../level-07-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md) | **الدليل:** [دليل المستوى](./README.md)
