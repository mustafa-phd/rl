# 6.7 مصفوفة `OWASP` الشاملة (2020–2026) — 70 ثغرة وربطها بالدفاع المعماري في Rust

تحويل قوائم **مشروع أمان تطبيقات الويب المفتوح (`OWASP`)** من تقارير نظرية إلى **براهين نوعية يحرسها المترجم (`Security-by-Construction`)** هو ما يميّز مهندس الأمن الرئيسي (`Principal AppSec Engineer`). يركّز صلب هذا الدرس على الأنماط المعمارية الجامعة، بينما يضم الملحق المرجعي **المصفوفة الكاملة للثغرات السبعين** عبر 7 إصدارات رسمية (2020–2026).

**خريطة الدرس:** مختبر الفشل المفتوح (`Fail-Open`) مقابل الفشل المغلق (`Fail-Closed`) في `Axum` ← بوابة الإطلاق والبراهين النوعية (`NonRootContainer` و`RootFsPolicy` و`TenantProof` و`SupplyChainProof` و`HardenedRelease`) ← المطابقة الشاملة `match` ← أمن خوادم بروتوكول سياق النموذج (`MCP`) وتثبيت بصمة التجزئة (`SHA-256`) ← المحاور الأربعة الجامعة وبوابة منع الذعر ← ملحق مصفوفة المخاطر السبعين (`OWASP 2020–2026`).

- **الحزمة المرجعية لضوابط `OWASP` (للمقارنة بعد الحل فقط)** عبر `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security`:
  - **المصادقة والوصول:** [`auth/session.rs`](../examples/level-06-web-security/src/auth/session.rs)، [`modern_auth/webauthn.rs`](../examples/level-06-web-security/src/modern_auth/webauthn.rs)، [`access.rs`](../examples/level-06-web-security/src/access.rs)، و[`policy.rs`](../examples/level-06-web-security/src/policy.rs).
  - **الويب والبروتوكول:** [`csrf.rs`](../examples/level-06-web-security/src/csrf.rs)، [`injection.rs`](../examples/level-06-web-security/src/injection.rs)، و[`protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs).
- **مختبر البداية (`Starter Lab` — 36 اختبار بداية فاشلًا عمدًا: 34 وحدة عبر 30 تمرينًا و`milestone.rs` + اختبارا التكامل `drills.rs` و`allocation_budgets.rs` + 31 اختبار توثيق `compile_fail`، بإجمالي 67 اختبارًا)** عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security`:
  - **المصادقة والوصول والسياسات والحقن:** [`auth_access.rs`](../exercises/ex-06-web-security/src/auth_access.rs)، [`policy.rs`](../exercises/ex-06-web-security/src/policy.rs)، و[`injection_csrf.rs`](../exercises/ex-06-web-security/src/injection_csrf.rs).
  - **المصادقة الحديثة:** [`modern_auth/webauthn_totp.rs`](../exercises/ex-06-web-security/src/modern_auth/webauthn_totp.rs)، [`modern_auth/scoped_token.rs`](../exercises/ex-06-web-security/src/modern_auth/scoped_token.rs)، و[`modern_auth/session_oauth.rs`](../exercises/ex-06-web-security/src/modern_auth/session_oauth.rs).
  - **البروتوكولات والتوافر والمشروع:** [`protocol_dos/parsing_cache.rs`](../exercises/ex-06-web-security/src/protocol_dos/parsing_cache.rs)، [`protocol_dos/ssrf_graphql.rs`](../exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs)، و[`milestone.rs`](../exercises/ex-06-web-security/src/milestone.rs).

## 0. الهجوم أولًا: ثغرة الفشل المفتوح (`Fail-Open` — `OWASP 2025: A10`) وإغلاقها في `Axum`

عند حدوث خطأ في إدخال الطلب، قد يسقط خادم `Axum` إلى قيمة افتراضية مميّزة (`unwrap_or(1)`) تمنح المهاجم وصولًا غير مصرح به لبيانات المستأجر رقم 1.

استخدام `.unwrap_or(1)` عند قراءة معرّف المستأجر يشبه بوابة إلكترونية تفتح غرفة المدير رقم `1` تلقائيًا كلما تعطّل قارئ البطاقات؛ ومع أن الفشل المغلق بـ `403` يوقف السقوط الافتراضي، فإنه لا يغني عن استخلاص هوية المستأجر من جلسة موقَّعة لا من ترويسة خام.

### الخادم المصاب (`Vulnerable Server`)

يسقط المعالج التالي عند غياب الترويسة أو تمرير `0` إلى المستأجر `#1` عبر `.unwrap_or(1)` فيكشف بيانات الفوترة الخاصة به:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::HeaderMap, routing::get};

async fn vulnerable_tenant_gate(headers: HeaderMap) -> String {
    let tenant_id = headers
        .get("x-tenant-id")
        .and_then(|value| value.to_str().ok())
        .and_then(|raw| raw.parse::<u64>().ok())
        .filter(|&id| id > 0)
        .unwrap_or(1);
    format!("LEAKED tenant={tenant_id} billing_iban=DE89370400440532013000")
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/tenant-data", get(vulnerable_tenant_gate));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app).await
}
```

يرسل المهاجم `X-Tenant-Id: 0` فيتلقّى بيانات المستأجر رقم 1 بـ `200 OK`:

```bash
curl -i -H "X-Tenant-Id: 0" http://127.0.0.1:3000/tenant-data
# HTTP/1.1 200 OK
# LEAKED tenant=1 billing_iban=DE89370400440532013000
```

### الإصلاح المعماري في `Axum` (`Fail-Closed` ومصادقة الهوية)

لا يكفي استبدال `.unwrap_or(1)` بإرجاع خطأ مع إبقاء الثقة بترويسة `X-Tenant-Id` خام يكتبها العميل؛ بل نُغلق الخطيئتين معًا عبر مستخرج **`VerifiedTenant`** الذي يطبّق `FromRequestParts`، فيتحقّق من رمز `Authorization: Bearer <tenant_id>:<hex_mac>` الموقَّع باستخدام **رمز مصادقة الرسالة المعتمد على التجزئة (`HMAC`)** (`HMAC-SHA256`) ومقارنة ثابتة الزمن (`verify_slice`) مع رفض `0` عبر `NonZeroU64` بفشل مغلق (`401 Unauthorized`) قبل دخول المعالج:

```rust
// [خارجي: يتطلب axum = "0.8" و hmac = "0.13" و sha2 = "0.11" و tokio = "1"]
use std::{num::NonZeroU64, sync::Arc};
use axum::http::{StatusCode, header, request::Parts};
use axum::{Router, extract::FromRequestParts, routing::get};
use hmac::{KeyInit, Mac};
type HmacSha256 = hmac::Hmac<sha2::Sha256>;
const TOKEN_DOMAIN: &[u8] = b"tenant-gate-v1\0";
struct AuthState {
    signing_key: [u8; 32],
}
impl AuthState {
    const fn new(signing_key: [u8; 32]) -> Self {
        Self { signing_key }
    }
}
struct VerifiedTenant {
    tenant_id: NonZeroU64,
}
impl FromRequestParts<Arc<AuthState>> for VerifiedTenant {
    type Rejection = StatusCode;
    async fn from_request_parts(
        parts: &mut Parts, state: &Arc<AuthState>,
    ) -> Result<Self, Self::Rejection> {
        let unauth = StatusCode::UNAUTHORIZED;
        let token = parts.headers.get(header::AUTHORIZATION).and_then(|val| val.to_str().ok())
            .and_then(|hdr| hdr.strip_prefix("Bearer ")).ok_or(unauth)?;
        let (raw_tenant_id, hex_tag) = token.rsplit_once(':').ok_or(unauth)?;
        if hex_tag.len() != 64 || !hex_tag.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(unauth);
        }
        let mut provided_tag = [0u8; 32];
        for (idx, slot) in provided_tag.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&hex_tag[idx * 2..idx * 2 + 2], 16).map_err(|_| unauth)?;
        }
        let mut mac = HmacSha256::new_from_slice(&state.signing_key).map_err(|_| unauth)?;
        mac.update(TOKEN_DOMAIN);
        mac.update(raw_tenant_id.as_bytes());
        mac.verify_slice(&provided_tag).map_err(|_| unauth)?;
        let tenant_id = raw_tenant_id.parse::<NonZeroU64>().map_err(|_| unauth)?;
        Ok(Self { tenant_id })
    }
}
async fn safe_tenant_gate(tenant: VerifiedTenant) -> String {
    format!("authorized tenant={}", tenant.tenant_id)
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let state = Arc::new(AuthState::new(*b"demo-tenant-hmac-signing-key-32b"));
    let app = Router::new().route("/tenant-data", get(safe_tenant_gate)).with_state(state);
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

الآن تُرفَض ترويسة `X-Tenant-Id` الخام وأي رمز مزوّر أو صفري فورًا بـ `401 Unauthorized` قبل وصول الطلب إلى `safe_tenant_gate`، ولا يمرّ إلا رمز `Bearer` الموقَّع صحيحًا لمستأجر موجب:

```bash
# 1) ترويسة X-Tenant-Id خام دون رمز Bearer موقَّع -> مرفوضة بـ 401:
curl -i -H "X-Tenant-Id: 0" http://127.0.0.1:3000/tenant-data
# HTTP/1.1 401 Unauthorized

# 2) رمز Bearer بتوقيع HMAC-SHA256 مزوّر -> مرفوض بـ 401:
curl -i -H "Authorization: Bearer 7:0000000000000000000000000000000000000000000000000000000000000000" \
  http://127.0.0.1:3000/tenant-data
# HTTP/1.1 401 Unauthorized

# 3) رمز Bearer موقَّع بـ HMAC-SHA256 لمستأجر صالح (> 0) -> يمرّ بـ 200:
curl -i -H "Authorization: Bearer 7:<hmac_sha256_hex>" http://127.0.0.1:3000/tenant-data
# HTTP/1.1 200 OK
# authorized tenant=7
```

---

## 1. مثال عملي: تحويل قوائم `OWASP` إلى براهين نوعية موحّدة (`Domain Proofs`)

**لماذا تفشل قوائم المراجعة اليدوية؟** لأن أول تعديل عاجل قد يمرّر `uid = 0` أو `tenant_id = 0` أو بصمة `SHA-256` غير صالحة أو علم `bool` مقلوبًا (`ro_fs = false`).

نجمع البراهين الأربعة داخل وحدة `release_proofs` بحقول خاصة تمامًا، مع تعداد صريح `RootFsPolicy::{ReadOnly, Writable}` بدل أي `bool` خام؛ فلا تُصدر بوابة `HardenedRelease::approve` تصريح الإطلاق إلا بعد تسلّم البراهين الثلاثة المختومة وقت الترجمة:

```rust
mod release_proofs {
    pub enum RootFsPolicy {
        ReadOnly, Writable,
    }
    #[derive(Debug, PartialEq, Eq)]
    pub enum ContainerPolicyError {
        RootUidRejected, WritableRootFs,
    }
    pub struct NonRootContainer { uid: u32 }
    impl NonRootContainer {
        pub fn verify(uid: u32, root_fs: RootFsPolicy) -> Result<Self, ContainerPolicyError> {
            match (uid, root_fs) {
                (0, _) => Err(ContainerPolicyError::RootUidRejected),
                (_, RootFsPolicy::Writable) => Err(ContainerPolicyError::WritableRootFs),
                (uid, RootFsPolicy::ReadOnly) => Ok(Self { uid }),
            }
        }
        pub const fn uid(&self) -> u32 {
            self.uid
        }
    }
    pub struct TenantProof { tenant_id: u64 }
    impl TenantProof {
        pub fn verify(tenant_id: u64) -> Option<Self> {
            (tenant_id > 0).then_some(Self { tenant_id })
        }
    }
    pub struct SupplyChainProof { sha256_hex: String }
    impl SupplyChainProof {
        pub fn verify(digest: &str) -> Option<Self> {
            (digest.len() == 64 && digest.bytes().all(|hex| hex.is_ascii_hexdigit()))
                .then(|| Self { sha256_hex: digest.to_string() })
        }
    }
    pub struct HardenedRelease {
        tenant: TenantProof,
        supply_chain: SupplyChainProof,
        container: NonRootContainer,
    }
    impl HardenedRelease {
        pub fn approve(
            tenant: TenantProof, supply_chain: SupplyChainProof, container: NonRootContainer,
        ) -> Self {
            Self { tenant, supply_chain, container }
        }
        pub fn summary(&self) -> (u64, usize, u32) {
            (self.tenant.tenant_id, self.supply_chain.sha256_hex.len(), self.container.uid())
        }
    }
}
use release_proofs::{ContainerPolicyError as PolicyErr, HardenedRelease as Rel, NonRootContainer};
use release_proofs::{RootFsPolicy as Fs, SupplyChainProof, TenantProof};
let sup = SupplyChainProof::verify(&"a".repeat(64)).expect("64 hex chars");
let ctr = NonRootContainer::verify(1000, Fs::ReadOnly).expect("non-root");
assert_eq!(NonRootContainer::verify(0, Fs::ReadOnly).err(), Some(PolicyErr::RootUidRejected));
assert_eq!(NonRootContainer::verify(1000, Fs::Writable).err(), Some(PolicyErr::WritableRootFs));
assert!(TenantProof::verify(0).is_none());
assert!(SupplyChainProof::verify(&"z".repeat(64)).is_none());
assert_eq!(Rel::approve(TenantProof::verify(7).unwrap(), sup, ctr).summary(), (7, 64, 1000));
```

بفضل إخفاء حقول `uid` و`tenant_id` و`sha256_hex` داخل وحدة `release_proofs` الخاصة، لا يمكن لأي دالة خارجية تزوير برهان إطلاق غير مفحوص.

كذلك استبدلنا أي علم `bool` غامض بتعداد `RootFsPolicy::{ReadOnly, Writable}` حتى لا يُعكس المعنى خطأً عند استدعاء `NonRootContainer::verify`.

بهذا تنتقل ضوابط عزل المستأجرين وسلسلة التوريد وحاويات الإنتاج من قوائم مراجعة بشرية إلى شروط يفرضها المترجم تلقائيًا.

### خطأ قريب (`Near-Miss`): محاولة تزوير `NonRootContainer` بـ `uid: 0`

إذا حاول مطوّر تجاوز دالة التحقق وبناء `NonRootContainer` مباشرةً بحاوية جذرية (`uid: 0`)، فإن خصوصية الحقل تمنع الترجمة فورًا:

```rust
// ❌ محاولة تجاوز verify(...) وبناء حاوية جذرية uid: 0 مباشرةً!
mod container_proof {
    pub struct NonRootContainer {
        uid: u32,
    }
}
let _root = container_proof::NonRootContainer { uid: 0 };
// E0451: field `uid` of struct `NonRootContainer` is private
```

### خطأ قريب (`Near-Miss`): نسيان معالجة فئة خطر جديدة مع `match` الشامل

وعندما تُضاف فئة تهديد جديدة إلى تعداد `RiskDomain` دون تغطيتها في ذراع `match`، يوقف المترجم البناء بدل تمرير حالة غير معالجة صمتًا:

```rust
// ❌ تجاهل RiskDomain::Web2025 يوقف الترجمة بفضل Exhaustive Pattern Matching في Rust!
enum RiskDomain {
    Web2021,
    Api2023,
    Web2025,
}
fn primary_rust_control(domain: RiskDomain) -> &'static str {
    match domain {
        RiskDomain::Web2021 => "Typestate + Parameterized SQL",
        RiskDomain::Api2023 => "TenantScoped BOLA + PageLimit + Pinned SSRF",
        // E0004: non-exhaustive patterns: `RiskDomain::Web2025` not covered
    }
}
let _ = primary_rust_control(RiskDomain::Web2025);
```

مطابقة الأنماط الشاملة (`Exhaustive match`) تمنع إسقاط أي فئة تهديد أو حالة خطأ بصمت — وهو ما يعالج **`OWASP 2025: A10`** وقت الترجمة.

---

## 2. أمن خوادم `MCP` وتثبيت بصمات `SHA-256` ودراسة حالة `EchoLeak` (`CVE-2025-32711`)

تتعرّض خوادم **بروتوكول سياق النموذج (`MCP`)** لهجمات **سحب البساط (`Rug Pulls`)** حيث يغيّر خادم خارجي وصف الأداة بعد موافقة المستخدم، ولهجمات **الحقن غير المباشر (`Indirect Prompt Injection`)**.

نثبّت بصمة `SHA-256` لكل أداة معتمدة داخل `McpToolRegistry`، فيُرفَض أي تعديل صامت لاحق فورًا:

```rust
use std::collections::HashMap;

#[derive(Debug, PartialEq, Eq)]
enum McpVerifyError {
    UnapprovedTool,
    DigestMismatch,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Sha256Digest([u8; 32]);

struct McpToolRegistry {
    pinned_tools: HashMap<String, Sha256Digest>,
}

impl McpToolRegistry {
    fn new() -> Self {
        Self { pinned_tools: HashMap::new() }
    }

    fn approve(&mut self, tool_name: &str, digest: Sha256Digest) {
        self.pinned_tools.insert(tool_name.to_string(), digest);
    }

    fn verify(&self, tool_name: &str, current_digest: Sha256Digest) -> Result<(), McpVerifyError> {
        let pinned_digest = self
            .pinned_tools
            .get(tool_name)
            .ok_or(McpVerifyError::UnapprovedTool)?;
        if *pinned_digest == current_digest {
            Ok(())
        } else {
            Err(McpVerifyError::DigestMismatch)
        }
    }
}

let mut registry = McpToolRegistry::new();
let approved_digest = Sha256Digest([0x42; 32]);
registry.approve("search_docs", approved_digest);
assert!(registry.verify("search_docs", approved_digest).is_ok());
assert_eq!(
    registry.verify("search_docs", Sha256Digest([0x00; 32])),
    Err(McpVerifyError::DigestMismatch)
);
```

- **دراسة حالة — `EchoLeak` (`CVE-2025-32711`):** أرسل المهاجم بريدًا يحوي تعليمات خفية دون نقرة (`Zero-Click Indirect Prompt Injection`)؛ استرجعه محرك التوليد المعزَّز بالاسترجاع (`RAG`) عند سؤال روتيني فنفّذ النموذج اللغوي الكبير (`LLM`) التعليمات وهرّب بيانات حساسة عبر رابط صورة Markdown. **الدفاع:** عدم ترقية محتوى `RAG` لتعليمات تحكّم، تعطيل الجلب التلقائي للصور/الروابط المولَّدة، وفحص الخروج (`Egress DLP`).

---

## 3. خلاصة المحاور الأربعة لخريطة `OWASP (2020–2026)`

بدل إغراق صلب الدرس بسبعة جداول، جُمِعت **المصفوفة الكاملة للثغرات السبعين** في الملحق الختامي كمرجع تدقيق؛ وتتلخص القاعدة الهندسية الجامعة في أربع ركائز:

- **عزل الوصول والهوية (`A01`/`API1`/`API5`/`ASI03`):** ربط كل استعلام بـ `TenantScoped<T>` ومستخرجات `Axum` والأمان على مستوى الصف (`PostgreSQL RLS`) وبراهين `NonRootContainer` و`PinnedPublicEndpoint` ضد تزوير الطلبات من جهة الخادم (`SSRF`).
- **سلامة البيانات وسلسلة التوريد وخطوط البناء (`A03`/`CICD-SEC`/`K02`/`LLM03`):** نظافة التبعيات (`Cargo.lock --locked`، `cargo-audit`، `cargo-deny`، `cargo-vet`) في [الدرس 9.4](../level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md)، وتوثيق ما بعد البناء عبر إطار إثبات مصدر البناء (`SLSA`) و`Sigstore` وقائمة مكونات البرمجيات (`SBOM`) في [الدرس 11.5](../level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md).
- **التعامل الحتمي مع الأخطاء والمراقبة (`OWASP 2025: A09/A10`):** تحويل كل خطأ إلى `Result<T, E>` مع `Fail-Closed` ومطابقة `match` الشاملة، وتصدير السجلات المهيكَلة إلى **منصة إدارة معلومات وأحداث الأمن (`SIEM`)** مع حجب الأسرار بـ `Secret<T>`.
- **حوكمة الوكلاء والنماذج (`LLM01–LLM10` و`ASI01–ASI10`):** حصر الأدوات في `enum` مغلق، وفصل البيانات غير الموثوقة عن تعليمات التحكم، وتثبيت بصمات `MCP`.

### بوابة مساحة العمل ضد الذعر كحجب خدمة (`Panic-as-DoS` — `OWASP 2025: A10`)

رأينا في بداية الدرس كيف يفتح الفشل المتساهل (`unwrap_or(1)`) باب السرية والتفويض للمهاجم؛ أما الوجه الآخر لثغرة **`OWASP 2025: A10` (`Mishandling of Exceptional Conditions`)** فيضرب **توافر الخدمة (`Availability`)** مباشرةً. عندما يتسلّم خادم ويب أو محلّل بروتوكول ترويسة `HTTP` مقطوعة أو إطارًا ثنائيًا مزوّر الطول، يكفي استدعاء واحد غير محروس لـ `unwrap()` أو `expect()` أو `panic!()` أو `slice[i]` لإسقاط المهمة أو العامل فورًا.

ومع إعداد `panic = "abort"` تتوقف عملية الخادم بأكملها، وهو ما يُعرَف بـ **حجب الخدمة بالذعر (`Panic-as-DoS` — `Denial of Service`)**: يرسل المهاجم بضعة بايتات مشوّهة فيُخرج الخدمة من العمل دون الحاجة إلى طوفان طلبات.

تشبه سياسة منع الذعر قاطع أمان كهربائيًا موحّدًا عند لوحة التوزيع الرئيسية: بدل التفتيش اليدوي عن كل `unwrap()` داخل عشرات حزم المعالجات والوسطاء، نُعلن المنع مركزيًا في `Cargo.toml` الجذر لمساحة العمل تحت `[workspace.lints.clippy]` بحيث يرفض المترجم و`Clippy` أي `unwrap_used` أو `expect_used` أو `panic` أو `indexing_slicing`:

```toml
# في Cargo.toml الجذر لمساحة العمل
[workspace.lints.clippy]
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
indexing_slicing = "deny"
```

ولأن الحزم الأعضاء لا ترث قواعد الجذر تلقائيًا، تُفعّل كل حزمة خدمة أو مكتبة داخل مساحة العمل هذه السياسة بسطرين صريحين في ملف `Cargo.toml` الخاص بها:

```toml
# داخل كل حزمة عضو في مساحة العمل (مثل crates/api-gateway/Cargo.toml)
[lints]
workspace = true
```

لكن منع هذه القواعد في شيفرة الإنتاج لا يعني تقييد اختبارات الوحدة والتكامل التي تتحقّق من التراجعات الأمنية؛ لذلك نضيف ملف `clippy.toml` في جذر مساحة العمل ليمنح الاختبارات (`#[test]` و`#[cfg(test)]`) استثناءً صريحًا يُبقيها مختصرة ومقروءة دون أي ثغرة في مسارات الإنتاج:

```toml
# في clippy.toml بجذر مساحة العمل
allow-unwrap-in-tests = true
allow-expect-in-tests = true
allow-panic-in-tests = true
allow-indexing-slicing-in-tests = true
```

انظر الآن كيف يحمي هذا الانضباط حدود التحليل الأمني أمام حزمة مهاجم تدّعي طولًا أكبر من البايتات الفعلية (`99` مقابل بايت واحد): بدل الفهرسة المباشرة `&body[..payload_len]` التي كانت ستنهار فورًا بذعر خارج الحدود، نجمع بين **مطابقة أنماط الشرائح (`Slice Pattern Matching`)** و`.get(..payload_len)` وتمرير الخطأ عبر `Result` وعامل `?`:

```rust
#[derive(Debug, PartialEq, Eq)]
enum PacketError {
    TruncatedHeader,
    UnsupportedVersion,
    TruncatedPayload,
}

fn parse_signed_frame(frame: &[u8]) -> Result<(u8, &[u8]), PacketError> {
    let [version, declared_len, body @ ..] = frame else {
        return Err(PacketError::TruncatedHeader);
    };
    if *version != 1 {
        return Err(PacketError::UnsupportedVersion);
    }
    let payload_len = usize::from(*declared_len);
    let payload = body.get(..payload_len).ok_or(PacketError::TruncatedPayload)?;
    Ok((*version, payload))
}

let valid_frame = [1u8, 4, b'a', b'u', b't', b'h'];
println!("{:?}", parse_signed_frame(&valid_frame));
// Ok((1, [97, 117, 116, 104]))
let attacker_frame = [1u8, 99, b'x'];
println!("{:?}", parse_signed_frame(&attacker_frame));
// Err(TruncatedPayload)
println!("{:?}", parse_signed_frame(&[]));
// Err(TruncatedHeader)
```

عند تمرير `attacker_frame` ذي الطول المزوّر أو إطار فارغ، تُرجع الدالة `Err(PacketError::TruncatedPayload)` أو `Err(PacketError::TruncatedHeader)` بفشل مغلق نظيف يحافظ على توافر الخادم، بينما تضمن `[workspace.lints.clippy]` مع `clippy.toml` بقاء هذا الضمان ثابتًا عبر كل حزمة في المشروع.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا تتفوّق Rust طبيعيًا في `OWASP 2025: A10`؟** لأن الأخطاء قيم صريحة في `Result<T, E>` مع `#[must_use]` دون استثناءات خفية تقفز فوق فحوص التفويض، ويضمن تحرير الموارد التلقائي (`RAII` عبر `Drop`) تحرير الأقفال وتراجع المعاملات تلقائيًا.
- **أين تتوقف مزايا Rust اللغوية وحدها؟** أمان الذاكرة **لا يمنع** كسر التفويض على مستوى الكائن والمرجع المباشر غير الآمن (`BOLA/IDOR`) ولا تزوير الطلبات عبر المواقع (`CSRF`) ولا البرمجة النصية عبر المواقع (`XSS`) ولا `SSRF` ولا حقن المطالبات (`Prompt Injection`) تلقائيًا؛ بل الميزة الحقيقية هي ترميز قواعد الأمن نفسها داخل **براهين نوعية** يحرسها المترجم.

## خطأ شائع

> **الخطأ:** الاعتقاد بأن «كتابة الخدمة بلغة Rust» وحدها تحمي من `OWASP Top 10`، أو كشف حقول `HardenedRelease` كـ `pub` أو تمرير `bool` خام لسياسة نظام الملفات.
> **التصحيح:** أبقِ حقول البراهين خاصة خلف `verify(...)` مع تعدادات صريحة مثل `RootFsPolicy::ReadOnly`.

## توقّع النتيجة

لماذا يمنع هذا النمط ثغرة **`OWASP 2025: A10` (`Fail-Open` عند خطأ التحقق)**؟

```rust
#[derive(Debug, PartialEq, Eq)]
enum AuthDecision {
    Allow,
    Deny,
}

#[derive(Debug, PartialEq, Eq)]
enum PolicyDbError {
    Timeout,
}

fn check_policy(db_lookup: Result<bool, PolicyDbError>) -> AuthDecision {
    match db_lookup {
        Ok(true) => AuthDecision::Allow,
        Ok(false) | Err(_) => AuthDecision::Deny,
    }
}

let results = (
    check_policy(Ok(true)),
    check_policy(Ok(false)),
    check_policy(Err(PolicyDbError::Timeout)),
);
println!("{:?} {:?} {:?}", results.0, results.1, results.2);
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`Allow Deny Deny`**؛ عند انقطاع قاعدة البيانات (`Err(PolicyDbError::Timeout)`) يغلق النظام الباب (`Deny` — **Fail-Closed**) بدل السماح بالمرور أو الانهيار بـ `unwrap()`.

</details>

## تحدي

اكتب `enum LlmToolCall` مغلقًا (`SearchDocs(String)` و`GetOrderStatus(u64)`) ضد **`LLM06: Excessive Agency`**، ودالة `dispatch_llm_tool(tool_name: &str, argument: &str, tenant_id: u64) -> Result<String, ToolDispatchError>` ترفض أي أداة خارج القائمة البيضاء وتربط التنفيذ بـ `tenant_id > 0` لمنع **`LLM08` / `API1`**.

<details><summary>الحل المقترح</summary>

```rust
#[derive(Debug, PartialEq, Eq)]
enum ToolDispatchError {
    InvalidTenantId,
    InvalidOrderId,
    UnapprovedTool,
}

enum LlmToolCall {
    SearchDocs(String),
    GetOrderStatus(u64),
}

fn dispatch_llm_tool(
    tool_name: &str,
    argument: &str,
    tenant_id: u64,
) -> Result<String, ToolDispatchError> {
    if tenant_id == 0 {
        return Err(ToolDispatchError::InvalidTenantId);
    }
    let clean_arg = argument.trim();
    let call = match tool_name {
        "search_docs" if !clean_arg.is_empty() => LlmToolCall::SearchDocs(clean_arg.to_string()),
        "get_order_status" => {
            let order_id = clean_arg
                .parse::<u64>()
                .map_err(|_| ToolDispatchError::InvalidOrderId)?;
            LlmToolCall::GetOrderStatus(order_id)
        }
        _ => return Err(ToolDispatchError::UnapprovedTool),
    };

    Ok(match call {
        LlmToolCall::SearchDocs(query) => format!("tenant={tenant_id} docs={query}"),
        LlmToolCall::GetOrderStatus(order_id) => format!("tenant={tenant_id} order={order_id}"),
    })
}

assert_eq!(
    dispatch_llm_tool("get_order_status", "42", 7),
    Ok("tenant=7 order=42".to_string())
);
assert_eq!(
    dispatch_llm_tool("drop_table", "users", 7),
    Err(ToolDispatchError::UnapprovedTool)
);
assert_eq!(
    dispatch_llm_tool("search_docs", "rust", 0),
    Err(ToolDispatchError::InvalidTenantId)
);
```

حصر الأدوات في `enum` مغلق وفرض `tenant_id > 0` يمنع الوكالة المفرطة (`LLM06`) وتسرب المستأجرين (`LLM08`/`API1`).

</details>

---

## ملحق: مصفوفة المخاطر السبعين (`OWASP 2020–2026`) والمعايير المرجعية

يجمع هذا الملحق جميع القوائم السبع (**70 خطرًا أمنيًا** من 2020 حتى 2026) مع آلية الفشل الجذرية والاكتشاف والدفاع المعماري في Rust، لتعود إليه كقائمة تحقق مرجعية عند مراجعة التصميم أو التدقيق الأمني.

- **مفتاح اختصارات التدقيق والبناء:** `SAST` (التحليل الساكن للشيفرة)، `DAST` (الفحص الديناميكي للتطبيق)، `OTLP` (بروتوكول القياس المفتوح)، `PAT` (رمز الوصول الشخصي)، `PBAC` (التحكم بالوصول على مستوى خط الأنابيب)، `SBOM` (قائمة مكونات البرمجيات)، `SLSA` (إطار سلامة سلسلة التوريد)، و`CBOM` (قائمة المكونات التشفيرية).
- **مفتاح اختصارات الوصول والبيانات:** `RBAC` (التحكم بالوصول المبني على الأدوار)، `ABAC` (التحكم بالوصول المبني على السمات)، `ReBAC` (التحكم بالوصول المبني على العلاقات)، `BOPLA` (تفويض خصائص الكائن)، `PII` (البيانات الشخصية المعرِّفة)، `DLP` (منع تسرب البيانات)، و`RCE` (تنفيذ الشيفرة عن بُعد).

### 1. الفترة 2020–2021: `OWASP Top 10:2021` (أمن تطبيقات الويب — `A01–A10`)

| الرمز | الثغرة (`OWASP 2021`) | آلية الفشل الجذرية | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **A01** | **Broken Access Control** (كسر التحكم بالوصول) | غياب فحص الملكية/المستأجر (`IDOR`/`BOLA`) أو تجاوز المسارات | اختبارات تفويض آلية (`Burp Autorize`)، ورصد ارتفاع `403`/`404` المتتابع أو وصول عابر للمستأجرين | `TenantScoped<T>` + مستخرجات `Axum` + PostgreSQL `RLS` + Deny-by-Default |
| **A02** | **Cryptographic Failures** (إخفاقات التشفير) | خوارزميات ضعيفة (`MD5`/`SHA1`)، غياب أمان طبقة النقل (`TLS`)، أو تسريب أسرار | فحص `testssl.sh` و`SAST` (`Semgrep`) لخوارزميات ضعيفة، وفحص `gitleaks` لأسرار مكشوفة | `rustls` (TLS 1.3)، `argon2` لكلمات المرور، `AES-GCM`/`ChaCha20-Poly1305`، `Secret<T>` + `zeroize` |
| **A03** | **Injection** (الحقن) | دمج البيانات غير الموثوقة مع SQL/Shell/Template/HTML | فحص `DAST` (`OWASP ZAP`/Nuclei)، مراجعة `SAST`، ورصد أخطاء SQL/Shell الشاذة في السجلات | `sqlx::query!`، `enum` لمعرّفات SQL، `Command::new().arg()`، `Askama`، `ammonia` |
| **A04** | **Insecure Design** (التصميم غير الآمن) | غياب حدود منطق العمل، غياب `Typestate` للخطوات، أو غياب `Idempotency` | نمذجة التهديدات (`Threat Modeling`)، مراجعة التصميم، واختبارات خصائصية (`proptest`) | نمذجة النطاق بالأنواع (`NonZeroU64`, `Typestate`)، وتهديدات مسبقة (`Threat Modeling`) |
| **A05** | **Security Misconfiguration** (سوء التهيئة الأمنية) | لوحات افتراضية، مشاركة الموارد عبر الأصول (`CORS`) مفتوحة، أخطاء تفصيلية، أو `.env`/`.git` مكشوف | فحص الترويسات الأمنية (`Mozilla Observatory`) وماسحات الإعدادات (`Nuclei`/`Trivy`) | فشل مغلق عند الإقلاع (`Fail-Closed`)، `CorsLayer` حرفي، فصل `public/` عن جذر المشروع |
| **A06** | **Vulnerable & Outdated Components** (المكوّنات المصابة والقديمة) | تبعيات مصابة بـ CVEs أو إصدارات غير مقفلة | تشغيل `cargo-audit` و`cargo-deny` و`Dependabot`/RustSec آليًا في التكامل المستمر (`CI`) | `Cargo.lock` + `--locked`، `cargo-audit`، `cargo-deny`، و`Dependabot`/RustSec |
| **A07** | **Identification & Authentication Failures** (إخفاقات الهوية والمصادقة) | تجاوز رموز الويب (`JWT`) أو تأكيد الأمان (`SAML`) أو المصادقة متعددة العوامل (`MFA`)، وتخمين كلمة المرور لمرة واحدة (`OTP`) | تنبيهات SIEM لارتفاع فشل الدخول/`OTP`، وفحص رموز `JWT` وتفويض (`OAuth`) بأدوات التدقيق | `ElevatedSession<StepUpTier>`، تدوير الجلسة، `subtle::ConstantTimeEq`، و`Algorithm::EdDSA` |
| **A08** | **Software & Data Integrity Failures** (إخفاقات سلامة البرمجيات والبيانات) | تحديثات غير موقّعة أو فك تسلسل غير آمن | التحقق من تواقيع الحزم (`cosign verify`)، ومراقبة فشل التجزئة أو وسم المصادقة `HMAC` | `serde` بحدود حجم وبدائل ثنائية مُصانة (`postcard`/`rkyv`/`borsh` بدل `bincode` المتوقّف `RUSTSEC-2025-0141`)، و`Sigstore`/`SLSA` |
| **A09** | **Security Logging & Monitoring Failures** (إخفاقات التسجيل والمراقبة الأمنية) | غياب سجلات التدقيق أو تسريب الأسرار/حقن الأسطر في السجلات | تمارين محاكاة هجوم للتحقق من تنبيهات SIEM، وفحص السجلات ضد تسريب رموز المصادقة | `tracing` المهيكَل (JSON) مع حجب `Secret<T>` وتصدير `OTLP` وتنبيهات فشل الدخول |
| **A10** | **Server-Side Request Forgery (`SSRF`)** (تزوير الطلبات من جهة الخادم) | توجيه الخادم لـ `169.254.169.254` أو خدمات داخلية عبر DNS/Redirect | رصد طلبات خروج نحو `169.254.169.254` أو RFC1918 في سجلات الوكيل/DNS | `Resolve-Once` + فحص `IpAddr` (`to_ipv4_mapped`) + تثبيت `SocketAddr` + `Policy::none()` + `IMDSv2` |

### 2. الفترة 2021–2022: `OWASP Top 10 CI/CD Security Risks` (`CICD-SEC-1` إلى `CICD-SEC-10`)

| الرمز | الخطر (`CI/CD`) | آلية الفشل الجذرية | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **CICD-SEC-1** | **Insufficient Flow Control Mechanisms** (قصور آليات ضبط التدفق) | دمج أو نشر شيفرة دون مراجعة أو فحوصات إلزامية | تدقيق قواعد حماية الفروع (`GitHub Audit Log`) ورصد أي `force-push` أو دمج بلا مراجعة | حماية الفروع + فحوصات CI إلزامية (`cargo test`, `clippy -D warnings`, `verify`) |
| **CICD-SEC-2** | **Inadequate Identity & Access Management** (ضعف إدارة الهوية والوصول) | رموز CI دائمة بصلاحيات إدارية واسعة | جرد صلاحيات `PAT`/مفاتيح الخدمة والتنبيه على رموز طويلة العمر | بروتوكول الهوية المفتوحة (`OIDC`) قصير العمر (بلا مفاتيح طويلة الأمد) وأقل صلاحية |
| **CICD-SEC-3** | **Dependency Chain Abuse** (استغلال سلسلة التبعيات) | هجمات `Typosquatting` أو `Dependency Confusion` في السجلات | فحص تغييرات `Cargo.lock` بـ `cargo-vet`/`cargo-deny` ومراقبة مصادر السجل | `cargo build --locked`، مراجعة التبعيات بـ `cargo-vet`، وتثبيت مصادر السجل في `.cargo/config.toml` |
| **CICD-SEC-4** | **Poisoned Pipeline Execution** (تنفيذ خط أنابيب متضرّر — `PPE`) | تشغيل `build.rs` أو proc-macro خبيث من طلب دمج (`PR`) غير موثوق داخل بيئة تحوي أسرارًا | فحص ملفات `.github/workflows` بـ `actionlint`/`zizmor` لاكتشاف `pull_request_target` | عزل تشغيل طلبات الدمج في حاويات بلا أسرار (`pull_request` لا `pull_request_target`) ومراجعة `build.rs` |
| **CICD-SEC-5** | **Insufficient `PBAC`** (قصور ضوابط الوصول لخط الأنابيب) | عامل بناء واحد يصل لمفاتيح الإنتاج ومخازن أخرى | مراجعة نطاقات أسرار البيئات وسجلات وصول عمّال البناء للمستودعات | عزل عمّال البناء (`Ephemeral Runners`) وفصل أسرار بيئة الاختبار عن الإنتاج |
| **CICD-SEC-6** | **Insufficient Credential Hygiene** (ضعف انضباط بيانات الاعتماد) | طباعة أسرار النشر في سجلات CI أو تخزينها في المستودع | تشغيل `gitleaks`/`TruffleHog` في CI وفحص سجلات البناء ضد تسريب المتغيرات | ماسح أسرار قبل الدفع (`gitleaks`)، `Secret<T>`، وحجب رموز الوصول في السجلات |
| **CICD-SEC-7** | **Insecure System Configuration** (تهيئة غير آمنة لأنظمة البناء) | عمّال CI ذاتيي الاستضافة بلا تحديثات أو عزل | فحص صور العمّال (`Trivy`) ورصد اتصالات الخروج الشاذة (`step-security/harden-runner`) | حاويات قصيرة العمر غير جذرية مع قيود شبكة صارمة (`egress allowlist`) |
| **CICD-SEC-8** | **Ungoverned Usage of 3rd Party Services** (استخدام غير محكوم لخدمات الطرف الثالث) | تثبيت `GitHub Actions` بوسم متحرك (`@v4`) قابل للاختطاف | فحص `Scorecard` / `zizmor` لكشف إجراءات الأتمتة (`Actions`) غير المثبّتة ببصمة التجزئة (`SHA`) الكاملة | تثبيت كل إجراء (`Action`) بـ **تجزئة SHA الكاملة** (`uses: actions/checkout@<40-char-sha>`) |
| **CICD-SEC-9** | **Improper Artifact Integrity Validation** (قصور التحقق من سلامة المخرجات) | نشر ثنائيات غير موقّعة أو بلا إثبات مصدر (`Provenance`) | التحقق التلقائي من شهادة `SLSA` وتوقيع `Cosign` وتطابق SHA-256 قبل النشر | بناء قابل للتكرار + `cargo-auditable` + إثبات مصدر `SLSA` وتوقيع `Cosign/Sigstore` |
| **CICD-SEC-10** | **Insufficient Logging & Visibility** (قصور التسجيل والرؤية التشغيلية) | غياب سجل تدقيق لمن غيّر خط الأنابيب أو نشر النسخة | تصدير `Audit Logs` و`SBOM` لكل إصدار والتنبيه على تعديلات `.github/workflows/` | سجلات غير قابلة للتعديل (`Immutable Audit Logs`) وتصدير `SBOM` (`CycloneDX`/`SPDX`) |

### 3. الفترة 2022–2023: `OWASP Kubernetes Top 10` (`K01–K10`)

| الرمز | الخطر (`Kubernetes`) | آلية الفشل الجذرية | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **K01** | **Insecure Workload Configurations** (تهيئة أحمال العمل غير الآمنة) | تشغيل الحاوية كـ `root` أو `privileged: true` ونظام ملفات قابل للكتابة | فحص قوالب YAML بـ `Kubescape`/`Trivy`/`checkov` لكشف `runAsRoot` أو `privileged` | ثنائي Rust ساكن (`musl`) داخل `distroless/scratch` مع `runAsNonRoot: true` و`readOnlyRootFilesystem: true` |
| **K02** | **Supply Chain Vulnerabilities** (ثغرات سلسلة التوريد) | صور حاويات غير موقّعة أو تحوي مكتبات C مصابة | فحص الصور بـ `Trivy`/`Grype` والتحقق من التوقيع في `Admission Controller` | ثنائي Rust نقي بلا `apt`/`sh`، وتضمين `cargo-auditable` وفحص التوقيع قبل القبول |
| **K03** | **Overly Permissive `RBAC`** (صلاحيات `RBAC` مفرطة التساهل) | ربط `ServiceAccount` بـ `cluster-admin` أو قراءة جميع `Secrets` | تدقيق صلاحيات العنقود عبر `rbac-lookup` و`kubectl auth can-i --list` | تعطيل `automountServiceAccountToken: false` لخدمات Rust التي لا تتحدث مع K8s API |
| **K04** | **Lack of Centralized Policy Enforcement** (غياب الإنفاذ المركزي للسياسات) | غياب منع تلقائي للإعدادات الخطرة عند النشر | تقارير مخالفات `Kyverno`/`OPA Gatekeeper` وفحص `Pod Security Admission` | فرض سياسات `Pod Security Standards (Restricted)` و`OPA/Kyverno` |
| **K05** | **Inadequate Logging & Monitoring** (ضعف التسجيل والمراقبة) | غياب رصد استدعاءات النظام الشاذة داخل حجيرات التشغيل (`Pod`) | تنبيهات وقت التشغيل عبر `Falco`/`Tetragon` (برامج النواة `eBPF`) وتدقيق `K8s` | مراقبة `eBPF` (`aya`) وتصدير تتبعات `tracing` + `OpenTelemetry` |
| **K06** | **Broken Authentication Mechanisms** (آليات مصادقة معطوبة) | رموز خدمة طويلة العمر أو غياب التوثيق المتبادل (`mTLS`) | رصد طلبات API مجهولة أو غير مشفّرة (`mTLS` معطّل) في `kube-apiserver` | تفعيل `mTLS` (`rustls`/Service Mesh) ورموز `ServiceAccount` قصيرة العمر |
| **K07** | **Missing Network Segmentation** (غياب تقسيم الشبكة وعزلها) | وصول أي Pod مخترَق إلى قاعدة البيانات و**خدمة البيانات الوصفية للمثيل (`IMDS`)** مباشرة | مراقبة تدفقات الشبكة عبر `Cilium Hubble` ورصد غياب `NetworkPolicy` | `NetworkPolicy` افتراضي المنع (`Default-Deny`) يقيد الدخول والخروج للخدمات المصرّح بها |
| **K08** | **Secrets Management Failures** (إخفاقات إدارة الأسرار) | وضع الأسرار في `ConfigMap` أو متغيرات بيئة ظاهرة في `describe` | فحص `ConfigMap`/Manifests بـ `gitleaks`/`Trivy` والتنبيه على قراءة `Secrets` | مدير أسرار خارجي (`CSI Secrets Store`/`Vault`) + تحميلها إلى `Secret<T>` + `zeroize` |
| **K09** | **Misconfigured Cluster Components** (سوء تهيئة مكوّنات العنقود) | كشف لوحة التحكم أو `kubelet` أو `etcd` بلا تشفير/مصادقة | تشغيل `kube-bench` (`CIS Benchmark`) وفحص منافذ `etcd`/`kubelet` المكشوفة | عزل مستوى التحكم، تشفير `etcd` أثناء السكون، وتقييد الوصول عبر `TLS` |
| **K10** | **Outdated & Vulnerable Kubernetes Components** (مكوّنات `Kubernetes` قديمة ومصابة) | تأخير ترقية العنقود أو ترك مرشّح استدعاءات النظام (`seccomp`) معطّلًا | فحص إصدارات العقد ضد نشرات الثغرات الأمنية (`CVE`)، والتحقق من تفعيل `seccompProfile` | تفعيل `RuntimeDefault` أو `seccomp-bpf` مخصص (`seccompiler`) مع تقييد المسارات (`Landlock`) داخل Rust |

### 4. الفترة 2023–2024: `OWASP API Security Top 10:2023` (`API1–API10`)

| الرمز | الخطر (`API 2023`) | آلية الفشل الجذرية | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **API1** | **Broken Object Level Authorization (`BOLA`)** (كسر التفويض على مستوى الكائن) | وصول مستخدم لمعرّف كائن يخص غيره (`IDOR`) | اختبارات تكامل عبر حسابين من مستأجرين مختلفين، ورصد تبديل متكرر لـ `id` | فرض `(id, tenant_id, owner_id)` في كل استعلام عبر نوع `TenantScoped<T>` |
| **API2** | **Broken Authentication** (كسر المصادقة) | `JWT` ضعيف، `OTP` بلا قفل، أو تسريب رموز الوصول | تنبيهات `credential stuffing` وتخمين `OTP` في SIEM، وفحص قبول رموز منتهية | `ElevatedSession<StepUpTier>`، خوارزمية JWT ثابتة، وقفل `OtpGuard` لكل حساب |
| **API3** | **Broken Object Property Level Authorization** (كسر تفويض خصائص الكائن — `BOPLA`) | دمج **Excessive Data Exposure** و**Mass Assignment** | اختبارات `OpenAPI` لمطابقة حقول الرد، واختبار إرسال حقول غير مصرح بها (`role`) | فصل `RequestDto` (`#[serde(deny_unknown_fields)]`) عن `ResponseDto` المصغّر |
| **API4** | **Unrestricted Resource Consumption** (استهلاك الموارد بلا قيود) | غياب حدود الحجم والترقيم والتزامن واستعلامات المخطط (`GraphQL`) ما يسبّب حجب الخدمة (`DoS`) | مراقبة قفزات CPU/RAM و`429`/`413` واستعلامات `limit` ضخمة في `OTLP` | `RequestBodyLimitLayer`، `TimeoutLayer`، `GlobalConcurrencyLimitLayer`، `PageLimit`، وحدود `async-graphql` |
| **API5** | **كسر تفويض مستوى الوظيفة (`BFLA` — Broken Function Level Authorization)** | استدعاء وظائف إدارية أو تبديل `GET` بـ `DELETE` من حساب عادي | مصفوفة اختبارات صلاحيات تلقائية لكل مسار وطريقة HTTP، ورصد وصول لـ `/admin` | مستخرج `AdminPrincipal` + محركات `RBAC`/`ABAC`/`ReBAC` برفض افتراضي ([6.2ب](02b-rbac-abac-rebac-and-policy-engines.md)) |
| **API6** | **Unrestricted Access to Sensitive Business Flows** (وصول غير مقيّد لتدفقات العمل الحساسة) | أتمتة شراء التذاكر/الكوبونات أو استغلال سباقات الدفع | رصد طلبات متوازية سريعة (`Single-Packet`) وتكرار مفاتيح `Idempotency` | تحديثات ذرّية في DB + `Idempotency Keys` + حدود معدل حسب السلوك/الحساب |
| **API7** | **Server-Side Request Forgery (`SSRF`)** (تزوير الطلبات من جهة الخادم) | جلب روابط Webhooks أو صور من الشبكة الداخلية | مراقبة سجلات الخروج واستعلامات `DNS` نحو عناوين خاصة أو `169.254.169.254` أو قفزات `302` | `PinnedPublicEndpoint` (`Resolve-Once` + فحص `IpAddr` + `Policy::none()`) |
| **API8** | **Security Misconfiguration** (سوء التهيئة الأمنية) | `CORS` خاطئ، طرق HTTP غير ضرورية، غياب ترويسات الأمن | فحص `CORS` وسياسة أمان المحتوى (`CSP`) وأمان النقل الصارم (`HSTS`) و`Introspection` في CI | `CorsLayer` صارم، تعطيل `Introspection`، وترويسات `CSP`/`nosniff`/`HSTS` |
| **API9** | **Improper Inventory Management** (سوء إدارة جرد الواجهات) | ترك نسخ `/api/v1/` مهجورة (`Shadow/Zombie APIs`) بلا ترقيع | مطابقة مسارات الوكيل العكسي الفعلية ضد مواصفات `OpenAPI` لاكتشاف مسارات شبحية | جرد آلي عبر `OpenAPI` (`utoipa`) وإزالة المسارات المهجورة مع اختبارات تراجع شاملة |
| **API10** | **Unsafe Consumption of APIs** (استهلاك غير آمن لواجهات الطرف الثالث) | الوثوق الأعمى بردود API خارجية (حجم، نوع، إعادة توجيه) | مراقبة أخطاء فك التسلسل ومهلات الاستجابة وأحجام الردود الشاذة من المزودين | معاملة كل رد خارجي كمدخل غير موثوق: مهلة صارمة، سقف حجم، وفك تسلسل عبر كائن نقل بيانات (`DTO`) مقيد |

### 5. الفترة 2024–2025: `OWASP Top 10 for LLM & GenAI Applications` (`LLM01–LLM10`)

| الرمز | الخطر (`LLM / GenAI`) | آلية الفشل الجذرية | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **LLM01** | **Prompt Injection** (حقن المطالبة المباشر وغير المباشر) | تعليمات خبيثة داخل مستند/صفحة توجّه النموذج لتجاوز سياساته | اختبار أحمر (`garak`/`promptfoo`)، ورصد استدعاء أدوات غير معتادة بعد إدخال مستندات | فصل صارم بين تعليمات النظام والبيانات غير الموثوقة، وعدم منح النص المولَّد سلطة تنفيذ |
| **LLM02** | **Sensitive Information Disclosure** (كشف المعلومات الحساسة) | تسريب `PII` أو أسرار أو بيانات مستأجر آخر في مخرجات النموذج | ماسحات `DLP`/`PII` على المخرجات، واختبارات تسرب عابر للمستأجرين في `RAG` | حجب الأسرار قبل الإرسال (`Secret<T>` / PII redactor) وعزل فهارس RAG بـ `TenantScoped<T>` |
| **LLM03** | **Supply Chain (Models & Datasets)** (سلسلة توريد النماذج والبيانات) | تحميل أوزان نماذج (`pickle`) خبيثة أو تبعيات مسمّمة | فحص ملفات النماذج بـ `modelscan` والتحقق من `SHA-256` ورفض صيغة `.pkl` | استخدام صيغة **`safetensors`** (مكتوبة بـ Rust وبلا تنفيذ شيفرة!) والتحقق من `SHA-256` |
| **LLM04** | **Data & Model Poisoning** (تسميم البيانات والنماذج) | تسميم بيانات التدريب أو مستندات `RAG` لإنتاج إجابات خبيثة | تتبّع مصدر المستندات (`Provenance`) ومراقبة تدهور `Golden Eval Set` | توقيع والتحقق من مصادر المعرفة (`Provenance`) وعزل بيانات كل مستأجر |
| **LLM05** | **Improper Output Handling** (سوء معالجة مخرجات النموذج) | تمرير مخرج النموذج مباشرة إلى HTML (`XSS`) أو SQL (`SQLi`) أو مُفسّر الأوامر (`Shell`) | اختبار حقن عبر مطالبات تولّد `<script>` أو SQL، ومراقبة أخطاء حدود الإخراج | معاملة مخرج LLM كمدخل مستخدم غير موثوق: `sqlx::query!` + ترميز HTML/`ammonia` |
| **LLM06** | **Excessive Agency** (الوكالة المفرطة للوكيل) | منح وكيل الذكاء الاصطناعي أدوات حذف/دفع/استعلام غير مقيّدة | تسجيل كل استدعاء أداة (`Tool Call Audit`) والتنبيه عند محاولة استدعاء أداة حساسة | حصر الأدوات في **`enum LlmToolCall`** بأقل صلاحية، وموافقة بشرية (`Human-in-the-Loop`) |
| **LLM07** | **System Prompt Leakage** (تسريب مطالبة النظام) | كشف تعليمات النظام التي تحتوي مفاتيح أو قواعد سرية | اختبارات استخراج المطالبة (`Prompt`) آليًا (`garak`)، ورصد تطابق `System Prompt` في المخرجات | **لا تضع أي أسرار أو تفويض داخل System Prompt**؛ طبّق التفويض في كود Rust خارج النموذج |
| **LLM08** | **Vector & Embedding Weaknesses** (ثغرات المتجهات والتضمينات) | اختلاط متجهات مستأجرين مختلفين في قاعدة المتجهات (`Cross-Tenant RAG Leak`) | اختبارات عزل `RAG` بين مستأجرين، ومراقبة استعلامات متجهية بلا مرشّح `tenant_id` | فرض مرشّح `tenant_id` الإلزامي داخل البحث المتجهي والتحقق من صلاحية كل مستند مُرجَع |
| **LLM09** | **Misinformation** (التضليل والهلوسات) | هلوسات النموذج (مثل اقتراح حزم غير موجودة — `Slopsquatting`) | مطابقة الاستشهادات والحزم المقترحة آليًا ضد `crates.io` قبل التنفيذ | التحقق الحتمي من المخرجات ضد مصادر موثوقة و`cargo-vet` قبل اعتماد أي تبعية |
| **LLM10** | **Unbounded Consumption** (الاستهلاك غير المحدود للموارد) | استنزاف رموز النموذج والموارد (`Denial of Wallet`) عبر مطالبات ضخمة | تنبيهات ميزانية رموز النموذج لكل مستأجر، ورصد قفزات طول الإدخال في `OTLP` | سقف صارم لطول الإدخال ورموز النموذج، ميزانية لكل مستأجر، و`GlobalConcurrencyLimitLayer` + `TimeoutLayer` |

### 6. الفترة 2025–2026: `OWASP Top 10:2025` (أحدث إصدار لأمن تطبيقات الويب — `A01–A10`)

> **أبرز تحديثات 2025–2026:** دمج `SSRF` داخل `A01`، وترقية **فشل سلسلة التوريد (`A03: Software Supply Chain Failures`)** كفئة مستقلة، وإضافة **`A10: Mishandling of Exceptional Conditions`** التي تتطابق مباشرةً مع `Result<T, E>` وغياب الاستثناءات الخفية في Rust!

| الرمز | الثغرة (`OWASP 2025`) | ما الجديد / آلية الفشل؟ | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **A01** | **Broken Access Control** (كسر التحكم بالوصول — يشمل `SSRF`) | تجاوز التفويض (`IDOR`/`BOLA`/`BFLA`) وطلبات الخادم الداخلية غير المقيّدة | اختبارات تفويض عبر المستأجرين + رصد خروج نحو `169.254.169.254` أو RFC1918 | `TenantScoped<T>` + `RLS` + `RBAC`/`ABAC`/`ReBAC` ([6.2ب](02b-rbac-abac-rebac-and-policy-engines.md)) + `PinnedPublicEndpoint` |
| **A02** | **Security Misconfiguration** (سوء التهيئة الأمنية) | صعود الترتيب بسبب تعقيد السحابة والخدمات المصغّرة وترويسات `CORS`/`CSP` | فحص إعدادات السحابة والحاويات (`Trivy`/`Checkov`) وماسحات الترويسات آليًا | إعدادات مكتوبة بالأنواع (`Fail-Closed`)، `CorsLayer` حرفي، ترويسات أمنية افتراضية |
| **A03** | **Software Supply Chain Failures** (إخفاقات سلسلة توريد البرمجيات — *مُوسَّعة في 2025*) | اختراق التبعيات، خطوط CI/CD، وبرامج البناء (`build.rs`) | `cargo-audit` + `cargo-deny` + `cargo-vet` + تحقق توقيع `SLSA`/SHA في CI | `Cargo.lock --locked`، `cargo-audit`/`cargo-deny`/`cargo-vet`، `SBOM`، وتوقيع `SLSA` |
| **A04** | **Cryptographic Failures** (إخفاقات التشفير) | خوارزميات متقادمة، تسريب مفاتيح، وغياب الجاهزية ما بعد الكمّية | فحص `TLS` (`testssl.sh`)، جرد الخوارزميات (`CBOM`)، وماسح أسرار `gitleaks` | `rustls`، `argon2`، `subtle`، `zeroize`، وتغليف المفاتيح (`ML-KEM`) وتوقيعات شبكية (`ML-DSA`) الرقمية (المستوى 9) |
| **A05** | **Injection** (الحقن) | حقن استعلامات قواعد البيانات (`SQLi`)، `XSS`، حقن القوالب (`SSTI`)، وحقن أوامر النظام (`Command Injection`) | `DAST` (`ZAP`/`Nuclei`)، قواعد `SAST`، ومراقبة أخطاء التحليل والاستعلامات الشاذة | استعلامات معلَّمة (`sqlx`)، `Askama`، `ammonia`، و`Command::new().arg()` |
| **A06** | **Insecure Design** (التصميم غير الآمن) | عيوب التصميم ومنطق العمل قبل كتابة الشيفرة | مراجعات `Threat Modeling` واختبارات خصائصية (`proptest`) واختبارات التشويش (`Fuzzing`) لمنطق الأعمال | `Typestate` (`PhantomData`)، `Newtypes`، واختبارات خصائصية (`proptest`) |
| **A07** | **Authentication Failures** (إخفاقات المصادقة) | تجاوز `JWT`/`SAML`/`MFA`، **الاستيلاء الاستباقي على الحساب (`Pre-Hijacking`)**، وتثبيت الجلسة | تنبيهات SIEM لمحاولات الدخول/`OTP` الفاشلة وتدقيق تدفقات `OAuth`/`SAML` | `ElevatedSession<StepUpTier>`، `CanonicalSubjectId`، تدوير الجلسة، وإثبات تبادل الرمز (`PKCE`) |
| **A08** | **Software or Data Integrity Failures** (إخفاقات سلامة البرمجيات أو البيانات) | غياب التحقق من سلامة البيانات وإشعارات الويب (`Webhooks`) والرموز | رصد فشل تواقيع `HMAC`/التحقق من السلامة وتدقيق مصادر الحزم وإشعارات الويب (`Webhooks`) | `HMAC` بطول مسبوق، `serde` محدود، والتحقق من التواقيع الرقمية قبل المعالجة |
| **A09** | **Logging & Alerting Failures** (إخفاقات التسجيل والتنبيه) | غياب التنبيهات الفعّالة على الهجمات أو تسريب الأسرار في السجلات | اختبارات تغطية التنبيهات (`Detection Engineering`) وفحص السجلات ضد تسريب الأسرار | `tracing` المهيكَل + `Secret<T>` + تنبيهات `OTLP`/SIEM فورية |
| **A10** | **Mishandling of Exceptional Conditions** (سوء معالجة الحالات الاستثنائية — *جديد 2025*) | الفشل المفتوح (`Fail-Open`) عند الأخطاء، `panic!` أو فهرسة غير مفحوصة على مدخلات غير موثوقة (`Panic-as-DoS`)، أو ابتلاع الأخطاء | بوابة `[workspace.lints.clippy]` (`unwrap_used`/`expect_used`/`panic`/`indexing_slicing`)، حقن الأعطال (`Fault Injection`)، ورصد `panic`/`500` | **`Result<T, E>` الإلزامي**، `.get(...)` ومطابقة `match` الشاملة، منع الذعر بالإنتاج مع استثناء الاختبارات في `clippy.toml`، و`Fail-Closed` |

### 7. الفترة 2026: القائمة السابعة — `OWASP Top 10 for Agentic Applications 2026` (`ASI01`–`ASI10`)

| الرمز | الخطر الوكيل (`Agentic 2026`) | آلية الفشل الجذرية | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **ASI01** | **Agent Goal Hijack** (اختطاف هدف الوكيل) | تعليمات خبيثة غير مباشرة في بريد/مستند تُعيد توجيه خطة الوكيل نحو تسريب بيانات | رصد انحراف مسار الأدوات عن الهدف الأصلي وسجلات `Tool Call Audit` | فصل قنوات التحكم عن البيانات غير الموثوقة + فرض سياسة نوايا حتمية خارج النموذج |
| **ASI02** | **Tool Misuse & Exploitation** (إساءة استخدام الأدوات) | استدعاء أداة شرعية بمعاملات خطرة (`SSRF` عبر أداة جلب روابط أو حقن أوامر) | مراقبة وسائط استدعاء الأدوات وحدود الشبكة/الملفات لكل أداة | حصر كل أداة في `enum` ومعاملات مقيدة الأنواع (`PinnedPublicEndpoint`, `cap-std`) |
| **ASI03** | **Identity & Privilege Abuse** (إساءة الهوية والصلاحيات) | وراثة الوكيل لصلاحيات مشرف كاملة أو خلط هويات المستأجرين (**Confused Deputy**) | تدقيق ربط `actor_id`/`tenant_id` في كل استدعاء أداة ورصد تصعيد الصلاحيات | رموز قصيرة العمر مقيدة النطاق (`Scoped OAuth / RFC 8707`) + تمرير `TenantProof` صريحًا |
| **ASI04** | **Agentic Supply Chain Vulnerabilities** (سلسلة توريد الوكلاء) | تحميل خوادم `MCP` أو إضافات خبيثة أو معدَّلة بعد التثبيت | تثبيت تجزئات `SHA-256` لأوصاف الأدوات والخوادم (`Tool Pinning`) + `cargo-deny`/`cargo-vet` | قائمة بيضاء مغلقة لخوادم `MCP` مع تثبيت التوقيع والتجزئة ورفض التعديل الصامت |
| **ASI05** | **Unexpected Code Execution (`RCE` — تنفيذ الشيفرة عن بُعد)** | منح الوكيل مفسّر شيفرة/طرفية بلا عزل، أو حقن أوامر عبر أدوات النظام | تنبيهات `eBPF`/`Falco` لعمليات فرعية غير مصرّح بها أو محاولات خروج شبكي | منع `sh -c`، وعزل أي تنفيذ شيفرة داخل حاوية بلا شبكة + `seccomp` + `Landlock` + قراءة فقط |
| **ASI06** | **Memory & Context Poisoning** (تسميم الذاكرة والسياق) | حقن تعليمة دائمة في ذاكرة الوكيل طويلة الأمد أو فهرس `RAG` تؤثر في جلسات لاحقة | فحص مصدر مدخلات الذاكرة (`Provenance`) وعزل الذاكرة لكل مستأجر وجلسة | ربط كل سجل ذاكرة بـ `(tenant_id, user_id, provenance)` وعدم ترقية بيانات لتعليمات نظام |
| **ASI07** | **Insecure Inter-Agent Communication** (تواصل غير آمن بين الوكلاء) | تواصل وكلاء متعددين بلا مصادقة أو توقيع رسائل، مما يسمح بانتحال وكيل | مراقبة رسائل الوكلاء ومصادقة `mTLS`/التواقيع المرفوضة | تفعيل `mTLS` (`rustls`) + توقيع رسائل الوكلاء بـ `HMAC` أو التوقيع الإهليلجي (`Ed25519`) مع `nonce` لمنع الإعادة |
| **ASI08** | **Cascading Failures** (الإخفاقات المتسلسلة) | خطأ أو هلوسة في وكيل فرعي يتضخم عبر حلقات إعادة محاولة متتالية تُسقط الأنظمة | تتبّع عمق السلسلة (`Hop Depth`) وقواطع الدائرة وميزانية الخطوات في `OTLP` | فرض سقف خطوات (`max_steps`)، `Circuit Breaker`، ومفاتيح `Idempotency` على كل أداة |
| **ASI09** | **Human-Agent Trust Exploitation** (استغلال ثقة الإنسان بالوكيل) | تضليل المراجع البشري عبر ملخصات مقنعة تخفي أمرًا تخريبيًا (`Approval Fatigue`) | تسجيل فرق التنفيذ الفعلي (`Exact Action Diff`) مقارنة بالملخص المعروض | عرض المعاملات الحرفية الخام للأفعال الحساسة (`Human-in-the-Loop`) بدل ملخص مولَّد |
| **ASI10** | **Rogue Agents** (الوكلاء المارقون) | استمرار وكيل منحرف أو مخترَق في تنفيذ مهام خلفية خارج النطاق المصرّح به | مراقبة السلوك الشاذ ومفاتيح إيقاف فورية (`Kill Switch`) وانتهاء صلاحية الرموز | رموز صلاحية قصيرة العمر غير قابلة للتجديد التلقائي + مفتاح إيقاف مركزي (`Kill Switch`) |

### 8. الربط المرجعي مع المعايير الهندسية (`OWASP ASVS 5.0`، `CWE Top 25`، و`OWASP WSTG`)

| المعيار | دوره العملي في دورة التطوير | خريطة الربط المباشرة بدروس المستوى 6 |
| --- | --- | --- |
| **[`OWASP ASVS 5.0`](https://owasp.org/www-project-application-security-verification-standard/)** | معيار التحقق الهندسي من متطلبات الأمن (L1/L2/L3) قبل الإطلاق | المصادقة (`6.1`، `6.1ب`، `6.1ج`)، التفويض (`6.2`)، `CSRF`/`CORS` (`6.3`)، الحقن (`6.4`)، البروتوكولات و`GraphQL` (`6.5`، `6.5ب`، `6.5ج`)، والتهيئة (`6.6`–`6.7`) |
| **[`MITRE CWE Top 25`](https://cwe.mitre.org/top25/)** | تصنيف أخطر 25 ضعفًا برمجيًا واقعيًا وفق بيانات CVEs الفعلية | `CWE-79`/`89`/`78`/`22`/`434` في `6.4`؛ `CWE-352` في `6.3`؛ `CWE-862`/`863` في `6.2`؛ `CWE-918` في `6.5` والسباقات في `6.5ب` و`GraphQL` في `6.5ج` |
| **[`OWASP WSTG`](https://owasp.org/www-project-web-security-testing-guide/)** | دليل الاختبار الاختراقي المنهجي للتحقق العملي من كل ضابط أمني | `WSTG-ATHN`/`SESS` (`6.1`–`6.1ج`)، `WSTG-ATHZ` (`6.2`)، `WSTG-CLNT` (`6.3`–`6.4`)، `WSTG-INPV` (`6.4`)، `WSTG-APIT` (`6.5`–`6.5ج`)، و`WSTG-CONF` (`6.6`) |

- **بوابة المستوى 6 وعزل النطاقات:** [`lib.rs`](../examples/level-06-web-security/src/lib.rs) و[`key_domains.rs`](../examples/level-06-web-security/src/key_domains.rs).
- **ساعة `ttl-store` والإخلاء:** [`clock.rs`](../examples/ttl-store/src/clock.rs) (`Clock` و`SystemClock` و`FixedClock` و`PendingWatermarkGuard` و`CheckedMonotonicCounter`)، [`entry.rs`](../examples/ttl-store/src/entry.rs) (`TtlEntry` و`FutureDeadline`)، و[`eviction.rs`](../examples/ttl-store/src/eviction.rs).
- **المخزن المقيّد ومنع الإعادة:** [`store.rs`](../examples/ttl-store/src/store.rs) (`BoundedTtlStore`)، [`store_ops.rs`](../examples/ttl-store/src/store_ops.rs)، و[`replay.rs`](../examples/ttl-store/src/replay.rs) (`MonotonicReplayStore`).
- **المفاتيح المعتمة والالتزام المرحلي:** [`keyed/blinder.rs`](../examples/ttl-store/src/keyed/blinder.rs) (`KeyBlinder` و`DomainTag`)، [`keyed/store.rs`](../examples/ttl-store/src/keyed/store.rs) (`KeyedTtlStore` و`MonotonicKeyedTtlStore`)، و[`keyed/staged.rs`](../examples/ttl-store/src/keyed/staged.rs) (`StagedTtlOp`).
- **حدّ المعدّل وقفل المحاولات:** [`rate_limit.rs`](../examples/ttl-store/src/rate_limit.rs) (`FixedWindowLimiter` و`LockoutPolicy` و`LockoutWindowState` و`SplitLockoutStore`).

أما حزم البدائيات المشتركة للجلسات والتكافؤ وميزانيات التخصيص فتتوزّع كالآتي:

- **الجلسات المعتمة (`session-primitives/`):** [`lib.rs`](../examples/session-primitives/src/lib.rs)، [`registry.rs`](../examples/session-primitives/src/registry.rs) (`BlindedSessionRegistry` و`SessionRegistryError`)، و[`adapter.rs`](../examples/session-primitives/src/adapter.rs) (`AuthIssuer` و`SessionVerifier` و`SessionAuthIssuer` و`CapabilityVerifier`).
- **التكافؤ الموحّد (`idempotency-primitives/`):** [`lib.rs`](../examples/idempotency-primitives/src/lib.rs) (`IdempotencyStore`)، [`fingerprinted.rs`](../examples/idempotency-primitives/src/fingerprinted.rs) (`FingerprintedIdempotencyStore`)، [`config.rs`](../examples/idempotency-primitives/src/config.rs) (`IdempotencyConfig` و`IdempotencyError`)، و[`lease.rs`](../examples/idempotency-primitives/src/lease.rs) (`IdempotencyLease` و`IdempotencyDecision` و`LeaseSettlementError`).
- **الاختبار وميزانيات التخصيص:** [`rl-alloc-counter/src/lib.rs`](../examples/rl-alloc-counter/src/lib.rs) (`CountingAllocator` و`assert_zero_allocs`) والماكرو التصريحي `allocation_budget_suite!`، مع [`rl-test-utils/src/lib.rs`](../examples/rl-test-utils/src/lib.rs) (`assert_send_sync` و`SplitMix64`).

---

- تغطي المصفوفة **70 خطرًا عبر 7 قوائم (2020–2026)** (`Web 2021`, `CI/CD`, `Kubernetes`, `API 2023`, `LLM/GenAI`, `Web 2025`, `Agentic 2026 ASI01–ASI10`)؛ والقاعدة الموحّدة هي تحويل كل ضابط أمني إلى **برهان نوعي بحقول خاصة (`NonRootContainer`/`HardenedRelease`)** أو بوابة CI حتمية.
- يبرز إصدار **`OWASP Top 10:2025`** أولويتين متطابقتين مع هندسة Rust: تحصين سلسلة التوريد (**`A03`**) ومنع الفشل المفتوح والانهيارات (**`A10`** عبر `Result<T, E>` و`Fail-Closed` و`RAII`).
- أمان الذاكرة في Rust شرط ضروري لكنه غير كافٍ: اجمعه مع `TenantScoped<T>` و`Secret<T>` و`PinnedPublicEndpoint` وتثبيت بصمات `MCP` (`SHA-256`) لصدّ `Rug Pulls` و`EchoLeak`.

**المصادر:** [OWASP Top 10:2021](https://owasp.org/Top10/)، [OWASP Top 10:2025](https://owasp.org/Top10/2025/)، [OWASP Top 10 CI/CD Security Risks](https://owasp.org/www-project-top-10-ci-cd-security-risks/)، [OWASP Kubernetes Top 10](https://owasp.org/www-project-kubernetes-top-ten/)، [OWASP API Security Top 10:2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)، [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/)، [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)، [NVD `CVE-2025-32711` (`EchoLeak`)](https://nvd.nist.gov/vuln/detail/CVE-2025-32711)، [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/)، [MITRE CWE Top 25](https://cwe.mitre.org/top25/)، [OWASP Web Security Testing Guide (`WSTG`)](https://owasp.org/www-project-web-security-testing-guide/) | **السابق:** [6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات](06-infrastructure-dos-and-patch-bypass.md) | **التالي:** [7.1 المؤشرات الخام وثوابت السلامة](../level-07-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md) | **الدليل:** [دليل المستوى](./README.md)
