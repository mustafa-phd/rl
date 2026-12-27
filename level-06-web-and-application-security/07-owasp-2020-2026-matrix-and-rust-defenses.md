# 6.7 مصفوفة `OWASP` الشاملة (2020–2026) — 70 ثغرة وربطها بالدفاع المعماري في Rust

تحويل قوائم **مشروع أمان تطبيقات الويب المفتوح (`OWASP`)** من تقارير نظرية إلى **حواجز هندسية ملموسة في الشيفرة (`Security-by-Construction`)** هو ما يميّز مهندس الأمن الرئيسي (`Principal AppSec Engineer`). تغطي هذه المصفوفة **70 خطرًا أمنيًا** عبر سبعة إصدارات رسمية متتابعة من **2020 حتى 2026**، مع ربط كل خطر بدفاعه المعماري المباشر في Rust.

**خريطة الدرس:** مختبر الفشل المفتوح (`Fail-Open`) مقابل الفشل المغلق (`Fail-Closed`) في `Axum` ← تحويل قوائم `OWASP` إلى براهين نوعية (`NonRootContainer` مع `RootFsPolicy`) ← براهين المستأجر وسلسلة التوريد (`TenantProof` و`SupplyChainProof`) ← بوابة إطلاق `HardenedRelease` وخطأ `match` الشامل ← أمن خوادم `MCP` وتثبيت `SHA-256` و`EchoLeak` ← خلاصة المحاور الأربعة ← ملحق مرجعي: مصفوفة المخاطر السبعين (`OWASP 2020–2026`) والمعايير الهندسية.

- **الحزمة المرجعية لضوابط `OWASP` (للمقارنة بعد الحل فقط)** عبر `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security`:
  - **المصادقة والوصول:** [`auth/session.rs`](../examples/level-06-web-security/src/auth/session.rs)، [`modern_auth/webauthn.rs`](../examples/level-06-web-security/src/modern_auth/webauthn.rs)، و[`access.rs`](../examples/level-06-web-security/src/access.rs).
  - **الويب والبروتوكول:** [`csrf.rs`](../examples/level-06-web-security/src/csrf.rs)، [`injection.rs`](../examples/level-06-web-security/src/injection.rs)، و[`protocol/cache.rs`](../examples/level-06-web-security/src/protocol/cache.rs).
- **مختبر البداية (`Starter Lab` — 33 `#[test]`، 27 تمرينًا)** عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security`:
  - **المصادقة والوصول والحقن:** [`auth_access.rs`](../exercises/ex-06-web-security/src/auth_access.rs)، [`injection_csrf.rs`](../exercises/ex-06-web-security/src/injection_csrf.rs)، [`modern_auth/webauthn_totp.rs`](../exercises/ex-06-web-security/src/modern_auth/webauthn_totp.rs)، [`modern_auth/scoped_token.rs`](../exercises/ex-06-web-security/src/modern_auth/scoped_token.rs)، و[`modern_auth/session_oauth.rs`](../exercises/ex-06-web-security/src/modern_auth/session_oauth.rs).
  - **البروتوكولات والتوافر والمشروع:** [`protocol_dos/parsing_cache.rs`](../exercises/ex-06-web-security/src/protocol_dos/parsing_cache.rs)، [`protocol_dos/ssrf_graphql.rs`](../exercises/ex-06-web-security/src/protocol_dos/ssrf_graphql.rs)، و[`milestone.rs`](../exercises/ex-06-web-security/src/milestone.rs).

## 0. الهجوم أولًا: ثغرة الفشل المفتوح (`Fail-Open` — `OWASP 2025: A10`) وإغلاقها في `Axum` (4 خطوات)

**المشكلة:** كيف يمنع خادم `Axum` سقوط التطبيق عند خطأ إدخال أو غياب ترويسة إلى قيمة افتراضية مميّزة (`Fail-Open`) تمنح المهاجم وصولًا غير مصرح به؟

**التشبيه:** استخدام `.unwrap_or(1)` عند قراءة معرّف المستأجر يشبه بوابة إلكترونية تفتح غرفة المدير رقم `1` تلقائيًا كلما تعطّل قارئ البطاقات؛ **حدّ التشبيه** أن إغلاق البوابة بـ `403` يوقف الفشل المفتوح على حدود الإدخال، لكنه لا يغني عن التحقق من هوية المستأجر من جلسة موقَّعة لا من ترويسة خام.

### الخطوة 1: الخادم المُصاب — يسقط إلى مستأجر افتراضي (`unwrap_or(1)`) عند فشل الترويسة

قبل بناء بوابات الإطلاق، لنشغّل خادم **`Axum`** مُصابًا يقرأ معرّف المستأجر من `X-Tenant-Id` ويستخدم `.unwrap_or(1)` عند غياب الترويسة أو تمرير `0` — ما يحوّل أي خطأ إدخال إلى **فشل مفتوح (`Fail-Open`)** يمنح المهاجم بيانات المستأجر رقم 1:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, http::HeaderMap, routing::get};
async fn vuln_tenant_gate(h: HeaderMap) -> String {
    let tid = h.get("x-tenant-id").and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok()).filter(|&id| id > 0).unwrap_or(1);
    format!("authorized tenant={tid}")
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/tenant-data", get(vuln_tenant_gate));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

**ما يحدث خطوة خطوة:**
1. يقرأ `vuln_tenant_gate` ترويسة `x-tenant-id` ويحلّلها إلى `u64` ثم يصفّيها بشرط `id > 0`.
2. عند فشل التحليل أو تمرير `0` أو غياب الترويسة، يُعيد `.unwrap_or(1)` قيمة المستأجر `#1` تلقائيًا (**فشل مفتوح `Fail-Open`**).
3. يُرجع الخادم `200 OK` مع `authorized tenant=1`، ما يمنح أي مهاجم وصولًا غير مصرح به عند تمرير قيمة غير صالحة.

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
use axum::{Router, http::{HeaderMap, StatusCode}, routing::get};
async fn safe_tenant_gate(h: HeaderMap) -> Result<String, StatusCode> {
    let tid = h.get("x-tenant-id").and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok()).filter(|&id| id > 0)
        .ok_or(StatusCode::FORBIDDEN)?;
    Ok(format!("authorized tenant={tid}"))
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/tenant-data", get(safe_tenant_gate));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

**ما يحدث خطوة خطوة:**
1. يغيّر `safe_tenant_gate` نوع الإرجاع إلى `Result<String, StatusCode>` لتمثيل الرفض الصريح بدل القيمة الافتراضية.
2. يستبدل `.unwrap_or(1)` بـ `.ok_or(StatusCode::FORBIDDEN)?` فيُغلق البوابة تلقائيًا عند غياب الترويسة أو تمرير `0` أو نص تالف.
3. لا يُعيد `200 OK` إلا لمستأجر موجب وصالح (`tid > 0`)، محققًا قاعدة `Fail-Closed` (`OWASP 2025: A10`).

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

---

## 1. تحويل قوائم `OWASP` إلى براهين نوعية (`NonRootContainer` و`RootFsPolicy`)

**المشكلة في جملة:** مراجعة قوائم `OWASP` يدويًا قبل النشر تفشل مع أول تعديل عاجل، كما أن كشف حقول `pub` خام (مثل `pub uid: u32`) أو تمرير علم `ro_fs: bool` غير واضح الدلالة يسمح بتزوير `uid: 0` أو عكس سياسة نظام الملفات بالخطأ.

**تشبيه حسي واضح:** `NonRootContainer` مع تعداد **`RootFsPolicy::{ReadOnly, Writable}`** يشبه شهادة فحص سلامة مختومة لا تصدر إلا من مكتب الفحص (`verify`) بشرط `uid != 0` و`RootFsPolicy::ReadOnly`؛ فلا يمكن لأي مقاول طباعة شهادة برقم `uid: 0` في بيته. **حدّ التشبيه:** البرهان يحمي منطق Rust عند بناء الإعدادات، ولا بد معه من فرض `Pod Security Standards` على مستوى العنقود.

**كود قصير:** صكّ `NonRootContainer` عبر تعداد `RootFsPolicy` صريح بدل `bool` خام:

```rust,lib
pub mod container_proof {
    pub enum RootFsPolicy {
        ReadOnly,
        Writable,
    }
    pub struct NonRootContainer(u32);
    impl NonRootContainer {
        pub fn verify(uid: u32, fs: RootFsPolicy) -> Result<Self, &'static str> {
            (uid != 0 && matches!(fs, RootFsPolicy::ReadOnly)).then_some(Self(uid)).ok_or("K01")
        }
        pub const fn uid(&self) -> u32 {
            self.0
        }
    }
}
```

**ما يحدث خطوة خطوة:**
1. تُغلق وحدة `mod container_proof` حقل `uid` داخل `NonRootContainer` وتستبدل أي `bool` خام بتعداد `RootFsPolicy::{ReadOnly, Writable}`.
2. تتحقق `NonRootContainer::verify` من شرطي `uid != 0` و`fs == RootFsPolicy::ReadOnly` وتعيد `Err` عند مخالفة أي منهما.
3. تتيح `const fn uid(&self)` قراءة المعرّف بأمان بعد صكّ البرهان دون فتح باب تزويره خارجيًا.

---

## 2. مثال عملي: براهين المستأجر وسلسلة التوريد (`TenantProof` و`SupplyChainProof`)

**المشكلة في جملة:** تمرير معرّف مستأجر صفري `0` أو بصمة `SHA-256` غير صالحة كسلسلة نصية خام (`&str`) يترك ثغرات `A01` و`A03` تكتشف متأخرًا في الإنتاج.

**تشبيه حسي واضح:** تغليف `TenantProof` و`SupplyChainProof` يشبه وضع ختم «تم فحص الهوية» وختم «تم فحص الشحنة» على كل طرد قبل دخوله خط الإنتاج، فلا تعيد كل محطة الفحص من الصفر. **حدّ التشبيه:** في الإنتاج نُردف فحص صيغة `SHA-256` بالتحقق من توقيع `Cosign` ومعيار أمان سلسلة التوريد (`SLSA`).

**كود قصير:** صكّ `TenantProof` (`id > 0`) و`SupplyChainProof` (64 خانة ست‌عشرية):

```rust
mod tenant_proof {
    pub struct TenantProof(u64);
    impl TenantProof {
        pub fn verify(id: u64) -> Option<Self> {
            (id > 0).then_some(Self(id))
        }
        pub const fn id(&self) -> u64 {
            self.0
        }
    }
}
assert_eq!(tenant_proof::TenantProof::verify(7).unwrap().id(), 7);
```

**ما يحدث خطوة خطوة:**
1. يُخفي `mod tenant_proof` حقل `TenantProof(u64)` الخاص فلا يُصكّ إلا عبر `TenantProof::verify(id)` بشرط `id > 0`.
2. تعيد `id(&self)` المعرّف المصدَّق كدالة `const fn` دون إعادة فحصه في الطبقات الداخلية.

وبالمثل نتحقق من بصمة سلسلة الإمداد `SHA-256` (64 محرفًا ست عشريًا):

```rust
mod supply_proof {
    pub struct SupplyChainProof(String);
    impl SupplyChainProof {
        pub fn verify(s: &str) -> Option<Self> {
            (s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())).then(|| Self(s.into()))
        }
        pub fn len(&self) -> usize {
            self.0.len()
        }
    }
}
assert_eq!(supply_proof::SupplyChainProof::verify(&"a".repeat(64)).unwrap().len(), 64);
```

**ما يحدث خطوة خطوة:**
1. تُغلق وحدة `mod supply_proof` حقل `SupplyChainProof(String)` خلف دالة `SupplyChainProof::verify` القابلة للفشل.
2. ترفض `SupplyChainProof::verify` أي نص لا يطابق `64` خانة ست‌عشرية صالحة عبر `is_ascii_hexdigit()`.
3. تؤكد `assert_eq!` صكّ برهان سلسلة التوريد لبصمة `SHA-256` صالحة بطول `64` قبل تمريره لخط الإطلاق.

---

## 3. بوابة إطلاق `HardenedRelease` بحقول خاصة مدعومة بـ `NonRootContainer`

**المشكلة في جملة:** جمع ضوابط الإطلاق في بنية ذات حقول `pub` يتيح لأي مستدعٍ تجاوز بوابة الموافقة وبناء إصدار غير مفحوص.

**تشبيه حسي واضح:** `HardenedRelease::approve` تشبه بوابة إقلاع طائرة لا تطبع تصريح الإقلاع إلا بعد تسليمها شهادات الفحص الثلاث المختومة. **حدّ التشبيه:** إخفاء الحقول يمنع التزوير داخل الشيفرة، ويُكمَّل ببوابات `CI` إلزامية (`--locked` و`cargo-deny`).

**كود قصير:** جمع البراهين المختومة `TenantId` و`Sha256Digest<'a>` و`NonRootContainer` (المُبرهَن بـ `RootFsPolicy::ReadOnly`) داخل `HardenedRelease::approve`:

```rust,lib
pub mod container_proof {
    pub enum RootFsPolicy {
        ReadOnly, Writable }
    pub struct TenantId { _v: u64 }
    pub struct Sha256Digest<'a> { _v: &'a str }
    pub struct NonRootContainer { _v: u32 }
    pub fn verify_proofs<'a>(t: u64, s: &'a str, u: u32, f: RootFsPolicy)
        -> Option<(TenantId, Sha256Digest<'a>, NonRootContainer)> {
        let ok = t > 0 && u != 0 && matches!(f, RootFsPolicy::ReadOnly) && s.len() == 64;
        (ok && s.bytes().all(|b| b.is_ascii_hexdigit())).then_some((
            TenantId { _v: t }, Sha256Digest { _v: s }, NonRootContainer { _v: u },
        ))
    }
}
```

**ما يحدث خطوة خطوة:**
1. تُبقي وحدة `mod container_proof` حقول `TenantId` و`Sha256Digest` و`NonRootContainer` خاصة تمامًا فلا يمكن صكّ أي برهان من خارج الوحدة.
2. تتحقق `verify_proofs` من أن `t > 0` و`u != 0` و`RootFsPolicy::ReadOnly` وبصمة `SHA-256` ذات `64` خانة ست‌عشرية صالحة قبل إصدار البراهين الثلاثة.

ثم تجمع وحدة `mod container_proof` بين التحقق الصارم في `verify_proofs` (بما فيه `RootFsPolicy::ReadOnly` وبصمة `SHA-256`) وبوابة `HardenedRelease::approve` التي تشترط تمرير البراهين المختومة وقت الترجمة:

```rust,lib
pub mod container_proof {
    pub enum RootFsPolicy {
        ReadOnly, Writable }
    pub struct TenantId { _v: u64 }
    pub struct Sha256Digest<'a> { _v: &'a str }
    pub struct NonRootContainer { _v: u32 }
    pub struct HardenedRelease(#[allow(dead_code)] ());
    pub fn verify_proofs(t: u64, s: &str, u: u32, f: RootFsPolicy) -> Option<HardenedRelease> {
        let ok = t > 0 && u != 0 && s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
        (ok && matches!(f, RootFsPolicy::ReadOnly)).then_some(HardenedRelease(())) }
    impl HardenedRelease {
        pub fn approve(_: TenantId, _: Sha256Digest<'_>, _: NonRootContainer) -> Self {
            Self(()) }
    }
}
```

**ما يحدث خطوة خطوة:**
1. تُبقي الوحدة `mod container_proof` حقول `TenantId` و`Sha256Digest` و`NonRootContainer` و`HardenedRelease` خاصة تمامًا، وتفرض `verify_proofs` أن يكون نظام الملفات الجذري `RootFsPolicy::ReadOnly` مع `t > 0` و`u != 0` وبصمة `SHA-256` ست‌عشرية من `64` خانة قبل إصدار `HardenedRelease`.
2. لا تقبل `HardenedRelease::approve` قيمًا بدائية خام (`u64`/`&str`/`u32`)، بل تشترط تمرير الأنواع المختومة `(TenantId, Sha256Digest<'_>, NonRootContainer)` الصادرة عن التحقق وقت الترجمة.

### خطأ قريب (`Near-Miss`): محاولة بناء `NonRootContainer` مباشرةً بـ `uid: 0`

لأن حقل `uid` خاص داخل `mod container_proof`، يوقف المترجم أي محاولة لتزوير `uid: 0` قبل تشغيل البرنامج:

```rust
mod container_proof {
    pub struct NonRootContainer { uid: u32 }
}
// ❌ محاولة تجاوز verify(...) وبناء حاوية جذرية uid: 0 مباشرةً!
let _root = container_proof::NonRootContainer { uid: 0 };
// E0451: field `uid` of struct `NonRootContainer` is private
```

**لماذا يفشل؟** إخفاء الحقول خلف باني `verify(...)` القابل للفشل يجعل تمرير `uid: 0` إلى بوابة الإطلاق مستحيلًا وقت الترجمة.

### خطأ قريب (`Near-Miss`): نسيان معالجة فئة خطر جديدة عند استخدام `match` شامل

تفرض المطابقة الشاملة (`Exhaustive match`) في Rust تغطية كل فرع من فروع `RiskDomain`؛ وعند إضافة فئة خطر جديدة يرفض المترجم الكود حتى تُربط بضابطها الأمني:

```rust
enum RiskDomain {
    Web2021,
    Api2023,
    Web2025,
}
fn primary_rust_control(d: RiskDomain) -> &'static str {
    // ❌ تجاهل RiskDomain::Web2025 يوقف الترجمة بفضل Exhaustive Pattern Matching في Rust!
    match d {
        RiskDomain::Web2021 => "Typestate + Parameterized SQL",
        RiskDomain::Api2023 => "TenantScoped BOLA + PageLimit + Pinned SSRF",
        // E0004: non-exhaustive patterns: `RiskDomain::Web2025` not covered
    }
}
let _ = primary_rust_control(RiskDomain::Web2025);
```

**لماذا يفشل؟** مطابقة الأنماط الشاملة (`Exhaustive match`) تمنع إسقاط أي فئة تهديد أو حالة خطأ بصمت — وهو ما يعالج ثغرة **إساءة التعامل مع الحالات الاستثنائية (`OWASP 2025: A10`)** وقت الترجمة!

---

## 4. أمن خوادم بروتوكول سياق النموذج (`MCP`) وتثبيت بصمات `SHA-256` ودراسة حالة `EchoLeak` (`CVE-2025-32711`)

**المشكلة في جملة:** تتعرّض خوادم **بروتوكول سياق النموذج (`MCP` — Model Context Protocol)** لـ **تسميم الأدوات (`Tool Poisoning`)** و**سحب البساط (`Rug Pulls`)** و**الحقن غير المباشر (`Indirect Prompt Injection`)**.

**تشبيه حسي واضح:** تثبيت بصمة `SHA-256` لوصف أداة `MCP` يشبه أخذ بصمة شمعية لعقد موقّع؛ إذا غيّر الطرف الآخر كلمة واحدة بعد التوقيع (`Rug Pull`) ينكسر الختم ويُرفض التنفيذ فورًا. **حدّ التشبيه:** التثبيت يحمي من التعديل اللاحق، لكنه لا يغني عن مراجعة الأداة قبل الموافقة الأولى وحصر صلاحياتها.

**كود قصير:** سجل `McpToolRegistry` يثبّت بصمة `SHA-256` لكل أداة معتمدة ويرفض أي تعديل لاحق:

```rust
use std::collections::HashMap;
#[derive(Clone, Copy, PartialEq, Eq)] struct Sha256Digest([u8; 32]);
struct McpToolRegistry(HashMap<String, Sha256Digest>);
impl McpToolRegistry {
    fn approve(&mut self, name: &str, d: Sha256Digest) {
        self.0.insert(name.into(), d);
    }
    fn verify(&self, name: &str, cur: Sha256Digest) -> Result<(), &'static str> {
        let pin = self.0.get(name).ok_or("unapproved tool")?;
        (*pin == cur).then_some(()).ok_or("MCP Rug Pull detected")
    }
}
let (mut r, ok) = (McpToolRegistry(HashMap::new()), Sha256Digest([0x42; 32]));
r.approve("add", ok);
assert!(r.verify("add", ok).is_ok() && r.verify("add", Sha256Digest([0; 32])).is_err());
```

**ما يحدث خطوة خطوة:**
1. تسجّل `McpToolRegistry::approve` بصمة `Sha256Digest` لكل أداة معتمدة داخل `HashMap`.
2. تبحث `verify` عن اسم الأداة وترفض أي أداة غير مسجّلة بخطأ `"unapproved tool"`.
3. تقارن البصمة المثبّتة `*pin == cur` وترفض أي تعديل لاحق لوصف الأداة بخطأ `"MCP Rug Pull detected"`.

- **دراسة حالة واقعية — ثغرة `EchoLeak` (`CVE-2025-32711`):** في هجوم بدون نقرة (**`Zero-Click Indirect Prompt Injection`**)، أرسل المهاجم بريدًا يحوي تعليمات خفية؛ استرجعه محرك **التوليد المعزَّز بالاسترجاع (`RAG`)** عند سؤال روتيني، فنفّذ النموذج التعليمات وهرّب بيانات حساسة عبر رابط صورة Markdown. **الدروس المعمارية:** عدم ترقية محتوى `RAG` لتعليمات تحكّم، تعطيل الجلب التلقائي للصور والروابط المولَّدة، وفحص خروج (**منع تسرب البيانات `Egress DLP`**).

---

## 5. خلاصة المحاور الأربعة لخريطة `OWASP (2020–2026)`

**التشبيه:** التعامل مع السبعين خطرًا في `OWASP` عبر أربع ركائز معمارية يشبه بناء سفينة بأربع حجيرات محكمة الإغلاق بدل لصق سبعين رقعة منفصلة؛ **حدّ التشبيه** أن الركائز تمنع الفشل البنيوي لكنها لا تغني عن التدقيق الدوري للملحق المرجعي عند تغيّر المعايير.

بدل إغراق صلب الدرس بسبعة جداول متتالية، جُمِعت **المصفوفة الكاملة للثغرات السبعين** في الملحق الختامي كمرجع تدقيق سريع؛ أما القاعدة الهندسية الجامعة فتتلخص في أربع ركائز تطبقها Rust عبر جميع القوائم:

- **عزل الوصول والهوية (`A01`/`API1`/`API5`/`ASI03`):** ربط كل استعلام بـ `TenantScoped<T>` ومستخرجات `Axum` و**أمن مستوى الصفوف في PostgreSQL (`RLS` — Row-Level Security)** وبراهين `NonRootContainer` و`PinnedPublicEndpoint` ضد تزوير الطلبات من جهة الخادم (`SSRF`).
- **سلامة البيانات وسلسلة التوريد (`A03`/`CICD-SEC`/`K02`/`LLM03`):** تجد نظافة التبعيات (`Cargo.lock --locked`، `cargo-audit`، `cargo-deny`، `cargo-vet`) في [الدرس 9.4](../level-09-networking-crypto-and-pqc/04-fuzzing-and-supply-chain-hardening.md)، وتوثيق ما بعد البناء (`SLSA`، `Sigstore`، وقائمة مكونات البرمجيات `SBOM`) في [الدرس 11.5](../level-11-reverse-engineering-and-hardening/05-supply-chain-sbom-slsa-and-observability.md).
- **التعامل الحتمي مع الأخطاء والمراقبة (`OWASP 2025: A09/A10`):** تحويل كل خطأ إلى `Result<T, E>` مع `Fail-Closed` ومطابقة `match` الشاملة، وتصدير السجلات المهيكَلة إلى **نظام إدارة أحداث ومعلومات الأمن (`SIEM` — Security Information and Event Management)** مع حجب الأسرار عبر `Secret<T>`.
- **حوكمة الوكلاء والنماذج اللغوية الكبيرة (`LLM`: `LLM01–LLM10` و`ASI01–ASI10`):** حصر الأدوات في `enum` مغلق، وفصل البيانات غير الموثوقة عن تعليمات التحكم، وتعطيل الجلب التلقائي في `RAG`.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا تتفوّق Rust طبيعيًا في `OWASP 2025: A10` (إساءة التعامل مع الحالات الاستثنائية)؟** في لغات الاستثناءات الخفية قد يقفز استثناء فوق فحص تفويض أو يترك حالة نصف معدَّلة (`Fail-Open`). في Rust، الأخطاء قيم صريحة في **`Result<T, E>`** مع `#[must_use]`، ويضمن **RAII (`Drop`)** تحرير الأقفال وتراجع المعاملات تلقائيًا.
- **أين تتوقف مزايا Rust اللغوية وحدها؟** أمان الذاكرة في Rust **لا يمنع** `BOLA/IDOR` ولا تزوير الطلبات عبر المواقع (`CSRF`) ولا البرمجة النصية عبر المواقع (`XSS`) ولا `SSRF` ولا `Prompt Injection` تلقائيًا؛ بل الميزة الحقيقية هي ترميز قواعد الأمن نفسها داخل **براهين نوعية (`Domain Proofs`)** يحرسها المترجم باستمرار.

## خطأ شائع

> **الخطأ:** الاعتقاد بأن «كتابة الخدمة بلغة Rust» وحدها تحمي من `OWASP Top 10`، أو كشف حقول `HardenedRelease` كـ `pub` (مثل `pub uid: u32`) أو تمرير `bool` خام لسياسة نظام الملفات.
> **التصحيح:** أبقِ حقول أنواع الإثبات خاصةً خلف دوال `verify(...)` مع تعدادات صريحة مثل `RootFsPolicy::ReadOnly`، واجمع أمان الذاكرة مع براهين نوعية تغطي كامل المصفوفة.

## توقّع النتيجة

لماذا يمنع هذا النمط ثغرة **`OWASP 2025: A10` (Fail-Open عند خطأ التحقق)**؟

```rust
#[derive(Debug, PartialEq, Eq)]
enum AuthDecision {
    Allow,
    Deny,
}
fn check_policy(db_lookup: Result<bool, &'static str>) -> AuthDecision {
    match db_lookup {
        Ok(true) => AuthDecision::Allow,
        Ok(false) | Err(_) => AuthDecision::Deny,
    }
}
let (a, b, c) = (check_policy(Ok(true)), check_policy(Ok(false)), check_policy(Err("db timeout")));
println!("{a:?} {b:?} {c:?}");
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`Allow Deny Deny`**؛ عند انقطاع قاعدة البيانات (`Err("db timeout")`) يغلق النظام الباب (`Deny` — **Fail-Closed**) بدل السماح بالمرور عن طريق الخطأ (`Fail-Open`) أو انهيار الخادم بـ `unwrap()`.
</details>

## تحدي

اكتب `enum LlmToolCall` مغلقًا (`SearchDocs(String)` و`GetOrderStatus(u64)`) يمثّل الدفاع ضد **`LLM06: Excessive Agency`**، ثم اكتب دالة `dispatch_llm_tool(name: &str, arg: &str, tid: u64) -> Result<String, &'static str>` ترفض أي أداة خارج القائمة البيضاء وتربط التنفيذ بـ `tid > 0` لمنع **`LLM08` / `API1`**، واختبرها.

<details><summary>الحل المقترح</summary>

```rust
enum LlmToolCall {
    SearchDocs(String),
    GetOrderStatus(u64),
}
fn dispatch_llm_tool(name: &str, arg: &str, tid: u64) -> Result<String, &'static str> {
    (tid > 0).then_some(()).ok_or("API1/LLM08 blocked")?;
    let call = match name {
        "search_docs" if !arg.trim().is_empty() => LlmToolCall::SearchDocs(arg.trim().into()),
        "get_order_status" => LlmToolCall::GetOrderStatus(arg.trim().parse().map_err(|_| "id")?),
        _ => return Err("LLM06 blocked"),
    };
    Ok(match call { LlmToolCall::SearchDocs(q) => format!("scoped_docs(t={tid}, q={q})"),
        LlmToolCall::GetOrderStatus(id) => format!("scoped_order(t={tid}, id={id})") })
}
assert!(dispatch_llm_tool("search_docs", "rust", 7).is_ok());
```

**ما يحدث خطوة خطوة:**
1. ترفض `dispatch_llm_tool` أي مستأجر غير صالح (`tid == 0`) وأي أداة خارج القائمة المغلقة `LlmToolCall` برسالة `"LLM06 blocked"`.
2. تحلّل معامل كل أداة صراحةً وتربط النتيجة بمعرّف المستأجر `tid` قبل التنفيذ لمنع الوكالة المفرطة (`LLM06`/`LLM08`).

</details>

---

## ملحق: مصفوفة المخاطر السبعين (`OWASP 2020–2026`) والمعايير المرجعية

يجمع هذا الملحق جميع القوائم السبع (**70 خطرًا أمنيًا** من 2020 حتى 2026) مع آلية الفشل الجذرية والاكتشاف والدفاع المعماري في Rust، لتعود إليه كقائمة تحقق مرجعية عند مراجعة التصميم أو التدقيق الأمني.

- **مفتاح اختصارات التدقيق والبناء:** `SAST` (التحليل الساكن للشيفرة)، `DAST` (الفحص الديناميكي للتطبيق)، `OTLP` (بروتوكول القياس المفتوح)، `PAT` (رمز الوصول الشخصي)، `PBAC` (التحكم بالوصول على مستوى خط الأنابيب)، `SBOM` (قائمة مكونات البرمجيات)، `SLSA` (إطار سلامة سلسلة التوريد)، و`CBOM` (قائمة المكونات التشفيرية).
- **مفتاح اختصارات الوصول والبيانات:** `RBAC` (التحكم بالوصول المبني على الأدوار)، `BOPLA` (تفويض خصائص الكائن)، `PII` (البيانات الشخصية المعرِّفة)، `DLP` (منع تسرب البيانات)، و`RCE` (تنفيذ الشيفرة عن بُعد).

### 1. الفترة 2020–2021: `OWASP Top 10:2021` (أمن تطبيقات الويب — `A01–A10`)

| الرمز | الثغرة (`OWASP 2021`) | آلية الفشل الجذرية | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **A01** | **Broken Access Control** | غياب فحص الملكية/المستأجر (`IDOR`/`BOLA`) أو تجاوز المسارات | اختبارات تفويض آلية (`Burp Autorize`)، ورصد ارتفاع `403`/`404` المتتابع أو وصول عابر للمستأجرين | `TenantScoped<T>` + مستخرجات `Axum` + PostgreSQL `RLS` + Deny-by-Default |
| **A02** | **Cryptographic Failures** | خوارزميات ضعيفة (`MD5`/`SHA1`)، غياب أمان طبقة النقل (`TLS`)، أو تسريب أسرار | فحص `testssl.sh` و`SAST` (`Semgrep`) لخوارزميات ضعيفة، وفحص `gitleaks` لأسرار مكشوفة | `rustls` (TLS 1.3)، `argon2` لكلمات المرور، `AES-GCM`/`ChaCha20-Poly1305`، `Secret<T>` + `zeroize` |
| **A03** | **Injection** | دمج البيانات غير الموثوقة مع SQL/Shell/Template/HTML | فحص `DAST` (`OWASP ZAP`/Nuclei)، مراجعة `SAST`، ورصد أخطاء SQL/Shell الشاذة في السجلات | `sqlx::query!`، `enum` لمعرّفات SQL، `Command::new().arg()`، `Askama`، `ammonia` |
| **A04** | **Insecure Design** | غياب حدود منطق العمل، غياب `Typestate` للخطوات، أو غياب `Idempotency` | نمذجة التهديدات (`Threat Modeling`)، مراجعة التصميم، واختبارات خصائصية (`proptest`) | نمذجة النطاق بالأنواع (`NonZeroU64`, `Typestate`)، وتهديدات مسبقة (`Threat Modeling`) |
| **A05** | **Security Misconfiguration** | لوحات افتراضية، مشاركة الموارد عبر الأصول (`CORS`) مفتوحة، أخطاء تفصيلية، أو `.env`/`.git` مكشوف | فحص الترويسات الأمنية (`Mozilla Observatory`) وماسحات الإعدادات (`Nuclei`/`Trivy`) | فشل مغلق عند الإقلاع (`Fail-Closed`)، `CorsLayer` حرفي، فصل `public/` عن جذر المشروع |
| **A06** | **Vulnerable & Outdated Components** | تبعيات مصابة بـ CVEs أو إصدارات غير مقفلة | تشغيل `cargo-audit` و`cargo-deny` و`Dependabot`/RustSec آليًا في CI | `Cargo.lock` + `--locked`، `cargo-audit`، `cargo-deny`، و`Dependabot`/RustSec |
| **A07** | **Identification & Authentication Failures** | تجاوز رموز الويب `JWT` أو تأكيد الأمان (`SAML`) أو المصادقة متعددة العوامل (`MFA`)، وتخمين كلمة المرور لمرة واحدة (`OTP`) | تنبيهات SIEM لارتفاع فشل الدخول/`OTP`، وفحص رموز `JWT` وتفويض `OAuth` بأدوات التدقيق | `ElevatedSession<StepUpTier>`، تدوير الجلسة، `subtle::ConstantTimeEq`، و`Algorithm::EdDSA` |
| **A08** | **Software & Data Integrity Failures** | تحديثات غير موقّعة أو فك تسلسل غير آمن | التحقق من تواقيع الحزم (`cosign verify`)، ومراقبة فشل التجزئة أو وسم المصادقة `HMAC` | `serde` بحدود حجم وبدائل ثنائية مُصانة (`postcard`/`rkyv`/`borsh` بدل `bincode` المتوقّف `RUSTSEC-2025-0141`)، و`Sigstore`/`SLSA` |
| **A09** | **Security Logging & Monitoring Failures** | غياب سجلات التدقيق أو تسريب الأسرار/حقن الأسطر في السجلات | تمارين محاكاة هجوم للتحقق من تنبيهات SIEM، وفحص السجلات ضد تسريب رموز المصادقة | `tracing` المهيكَل (JSON) مع حجب `Secret<T>` وتصدير `OTLP` وتنبيهات فشل الدخول |
| **A10** | **Server-Side Request Forgery (`SSRF`)** | توجيه الخادم لـ `169.254.169.254` أو خدمات داخلية عبر DNS/Redirect | رصد طلبات خروج نحو `169.254.169.254` أو RFC1918 في سجلات الوكيل/DNS | `Resolve-Once` + فحص `IpAddr` (`to_ipv4_mapped`) + تثبيت `SocketAddr` + `Policy::none()` + `IMDSv2` |

### 2. الفترة 2021–2022: `OWASP Top 10 CI/CD Security Risks` (`CICD-SEC-1` إلى `CICD-SEC-10`)

| الرمز | الخطر (`CI/CD`) | آلية الفشل الجذرية | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **CICD-SEC-1** | **Insufficient Flow Control Mechanisms** | دمج أو نشر شيفرة دون مراجعة أو فحوصات إلزامية | تدقيق قواعد حماية الفروع (`GitHub Audit Log`) ورصد أي `force-push` أو دمج بلا مراجعة | حماية الفروع + فحوصات CI إلزامية (`cargo test`, `clippy -D warnings`, `verify`) |
| **CICD-SEC-2** | **Inadequate Identity & Access Management** | رموز CI دائمة بصلاحيات إدارية واسعة | جرد صلاحيات `PAT`/مفاتيح الخدمة والتنبيه على رموز طويلة العمر | بروتوكول الهوية المفتوحة (`OIDC`) قصير العمر (بلا مفاتيح طويلة الأمد) وأقل صلاحية |
| **CICD-SEC-3** | **Dependency Chain Abuse** | هجمات `Typosquatting` أو `Dependency Confusion` في السجلات | فحص تغييرات `Cargo.lock` بـ `cargo-vet`/`cargo-deny` ومراقبة مصادر السجل | `cargo build --locked`، مراجعة التبعيات بـ `cargo-vet`، وتثبيت مصادر السجل في `.cargo/config.toml` |
| **CICD-SEC-4** | **Poisoned Pipeline Execution (`PPE`)** | تشغيل `build.rs` أو proc-macro خبيث من PR غير موثوق داخل بيئة تحوي أسرارًا | فحص ملفات `.github/workflows` بـ `actionlint`/`zizmor` لاكتشاف `pull_request_target` | عزل تشغيل الـ PRs في حاويات بلا أسرار (`pull_request` لا `pull_request_target`) ومراجعة `build.rs` |
| **CICD-SEC-5** | **Insufficient PBAC (Pipeline-Based Access Controls)** | عامل بناء واحد يصل لمفاتيح الإنتاج ومخازن أخرى | مراجعة نطاقات أسرار البيئات وسجلات وصول عمّال البناء للمستودعات | عزل عمّال البناء (`Ephemeral Runners`) وفصل أسرار بيئة الاختبار عن الإنتاج |
| **CICD-SEC-6** | **Insufficient Credential Hygiene** | طباعة أسرار النشر في سجلات CI أو تخزينها في المستودع | تشغيل `gitleaks`/`TruffleHog` في CI وفحص سجلات البناء ضد تسريب المتغيرات | ماسح أسرار قبل الدفع (`gitleaks`)، `Secret<T>`، وحجب رموز الوصول في السجلات |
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
| **K05** | **Inadequate Logging & Monitoring** | غياب رصد استدعاءات النظام الشاذة داخل الـ Pod | تنبيهات وقت التشغيل عبر `Falco`/`Tetragon` (برامج النواة `eBPF`) وتدقيق `K8s` | مراقبة `eBPF` (`aya`) وتصدير تتبعات `tracing` + `OpenTelemetry` |
| **K06** | **Broken Authentication Mechanisms** | رموز خدمة طويلة العمر أو غياب التوثيق المتبادل `mTLS` | رصد طلبات API مجهولة أو غير مشفّرة (`mTLS` معطّل) في `kube-apiserver` | تفعيل `mTLS` (`rustls`/Service Mesh) ورموز `ServiceAccount` قصيرة العمر |
| **K07** | **Missing Network Segmentation** | وصول أي Pod مخترَق إلى قاعدة البيانات و`IMDS` مباشرة | مراقبة تدفقات الشبكة عبر `Cilium Hubble` ورصد غياب `NetworkPolicy` | `NetworkPolicy` افتراضي المنع (`Default-Deny`) يقيد الدخول والخروج للخدمات المصرّح بها |
| **K08** | **Secrets Management Failures** | وضع الأسرار في `ConfigMap` أو متغيرات بيئة ظاهرة في `describe` | فحص `ConfigMap`/Manifests بـ `gitleaks`/`Trivy` والتنبيه على قراءة `Secrets` | مدير أسرار خارجي (`CSI Secrets Store`/`Vault`) + تحميلها إلى `Secret<T>` + `zeroize` |
| **K09** | **Misconfigured Cluster Components** | كشف لوحة التحكم أو `kubelet` أو `etcd` بلا تشفير/مصادقة | تشغيل `kube-bench` (`CIS Benchmark`) وفحص منافذ `etcd`/`kubelet` المكشوفة | عزل مستوى التحكم، تشفير `etcd` أثناء السكون، وتقييد الوصول عبر `TLS` |
| **K10** | **Outdated & Vulnerable Kubernetes Components** | تأخير ترقية العنقود أو ترك `seccomp` معطّلًا | فحص إصدارات العقد ضد نشرات الثغرات الأمنية (`CVE`)، والتحقق من تفعيل `seccompProfile` | تفعيل `RuntimeDefault` أو `seccomp-bpf` مخصص (`seccompiler`) + `Landlock` داخل Rust |

### 4. الفترة 2023–2024: `OWASP API Security Top 10:2023` (`API1–API10`)

| الرمز | الخطر (`API 2023`) | آلية الفشل الجذرية | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **API1** | **Broken Object Level Authorization (`BOLA`)** | وصول مستخدم لمعرّف كائن يخص غيره (`IDOR`) | اختبارات تكامل عبر حسابين من مستأجرين مختلفين، ورصد تبديل متكرر لـ `id` | فرض `(id, tenant_id, owner_id)` في كل استعلام عبر نوع `TenantScoped<T>` |
| **API2** | **Broken Authentication** | `JWT` ضعيف، `OTP` بلا قفل، أو تسريب رموز الوصول | تنبيهات `credential stuffing` وتخمين `OTP` في SIEM، وفحص قبول رموز منتهية | `ElevatedSession<StepUpTier>`، خوارزمية JWT ثابتة، وقفل `OtpGuard` لكل حساب |
| **API3** | **Broken Object Property Level Authorization (`BOPLA`)** | دمج **Excessive Data Exposure** و**Mass Assignment** | اختبارات `OpenAPI` لمطابقة حقول الرد، واختبار إرسال حقول غير مصرح بها (`role`) | فصل `RequestDto` (`#[serde(deny_unknown_fields)]`) عن `ResponseDto` المصغّر |
| **API4** | **Unrestricted Resource Consumption** | غياب حدود الحجم/الترقيم/التزامن/GraphQL (`DoS`) | مراقبة قفزات CPU/RAM و`429`/`413` واستعلامات `limit` ضخمة في `OTLP` | `RequestBodyLimitLayer`، `TimeoutLayer`، `ConcurrencyLimitLayer`، `PageLimit`، وحدود `async-graphql` |
| **API5** | **كسر تفويض الوظيفة (`BFLA`)** | استدعاء وظائف إدارية أو تبديل `GET` بـ `DELETE` من حساب عادي | مصفوفة اختبارات صلاحيات تلقائية لكل مسار وطريقة HTTP، ورصد وصول لـ `/admin` | مستخرج `AdminPrincipal` + تجميع مسارات الإدارة تحت طبقة تفويض إلزامية |
| **API6** | **Unrestricted Access to Sensitive Business Flows** | أتمتة شراء التذاكر/الكوبونات أو استغلال سباقات الدفع | رصد طلبات متوازية سريعة (`Single-Packet`) وتكرار مفاتيح `Idempotency` | تحديثات ذرّية في DB + `Idempotency Keys` + حدود معدل حسب السلوك/الحساب |
| **API7** | **Server-Side Request Forgery (`SSRF`)** | جلب روابط Webhooks أو صور من الشبكة الداخلية | مراقبة سجلات الخروج والـ DNS نحو عناوين خاصة أو `169.254.169.254` أو قفزات `302` | `PinnedPublicEndpoint` (`Resolve-Once` + فحص `IpAddr` + `Policy::none()`) |
| **API8** | **Security Misconfiguration** | `CORS` خاطئ، طرق HTTP غير ضرورية، غياب ترويسات الأمن | فحص `CORS` وسياسة أمان المحتوى (`CSP`) وأمان النقل الصارم (`HSTS`) و`Introspection` في CI | `CorsLayer` صارم، تعطيل `Introspection`، وترويسات `CSP`/`nosniff`/`HSTS` |
| **API9** | **Improper Inventory Management** | ترك نسخ `/api/v1/` مهجورة (`Shadow/Zombie APIs`) بلا ترقيع | مطابقة مسارات الوكيل العكسي الفعلية ضد مواصفات `OpenAPI` لاكتشاف مسارات شبحية | جرد آلي عبر `OpenAPI` (`utoipa`) وإزالة المسارات المهجورة مع اختبارات تراجع شاملة |
| **API10** | **Unsafe Consumption of APIs** | الوثوق الأعمى بردود API خارجية (حجم، نوع، إعادة توجيه) | مراقبة أخطاء فك التسلسل ومهلات الاستجابة وأحجام الردود الشاذة من المزودين | معاملة كل رد خارجي كمدخل غير موثوق: مهلة صارمة، سقف حجم، وفك تسلسل عبر كائن نقل بيانات (`DTO`) مقيد |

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
| **LLM10** | **Unbounded Consumption** | استنزاف رموز النموذج والموارد (`Denial of Wallet`) عبر مطالبات ضخمة | تنبيهات ميزانية رموز النموذج لكل مستأجر، ورصد قفزات طول الإدخال في `OTLP` | سقف صارم لطول الإدخال ورموز النموذج، ميزانية لكل مستأجر، و`ConcurrencyLimitLayer` + `TimeoutLayer` |

### 6. الفترة 2025–2026: `OWASP Top 10:2025` (أحدث إصدار لأمن تطبيقات الويب — `A01–A10`)

> **أبرز تحديثات 2025–2026:** دمج `SSRF` داخل `A01`، وترقية **فشل سلسلة التوريد (`A03: Software Supply Chain Failures`)** كفئة مستقلة، وإضافة **`A10: Mishandling of Exceptional Conditions`** التي تتطابق مباشرةً مع `Result<T, E>` وغياب الاستثناءات الخفية في Rust!

| الرمز | الثغرة (`OWASP 2025`) | ما الجديد / آلية الفشل؟ | الاكتشاف (Detection) | الدفاع المعماري في Rust |
| --- | --- | --- | --- | --- |
| **A01** | **Broken Access Control** (يشمل `SSRF`) | تجاوز التفويض (`IDOR`/`BOLA`) وطلبات الخادم الداخلية غير المقيّدة | اختبارات تفويض عبر المستأجرين + رصد خروج نحو `169.254.169.254` أو RFC1918 | `TenantScoped<T>` + `RLS` + `PinnedPublicEndpoint` ضد `SSRF` و`DNS Rebinding` |
| **A02** | **Security Misconfiguration** | صعود الترتيب بسبب تعقيد السحابة والخدمات المصغّرة وترويسات `CORS`/`CSP` | فحص إعدادات السحابة والحاويات (`Trivy`/`Checkov`) وماسحات الترويسات آليًا | إعدادات مكتوبة بالأنواع (`Fail-Closed`)، `CorsLayer` حرفي، ترويسات أمنية افتراضية |
| **A03** | **Software Supply Chain Failures** *(مُوسَّعة في 2025)* | اختراق التبعيات، خطوط CI/CD، وبرامج البناء (`build.rs`) | `cargo-audit` + `cargo-deny` + `cargo-vet` + تحقق توقيع `SLSA`/SHA في CI | `Cargo.lock --locked`، `cargo-audit`/`cargo-deny`/`cargo-vet`، `SBOM`، وتوقيع `SLSA` |
| **A04** | **Cryptographic Failures** | خوارزميات متقادمة، تسريب مفاتيح، وغياب الجاهزية ما بعد الكمّية | فحص `TLS` (`testssl.sh`)، جرد الخوارزميات (`CBOM`)، وماسح أسرار `gitleaks` | `rustls`، `argon2`، `subtle`، `zeroize`، وتغليف المفاتيح `ML-KEM` وتوقيعات `ML-DSA` الرقمية (المستوى 9) |
| **A05** | **Injection** | `SQLi`، `XSS`، حقن القوالب `SSTI`، و`Command Injection` | `DAST` (`ZAP`/`Nuclei`)، قواعد `SAST`، ومراقبة أخطاء التحليل والاستعلامات الشاذة | استعلامات معلَّمة (`sqlx`)، `Askama`، `ammonia`، و`Command::new().arg()` |
| **A06** | **Insecure Design** | عيوب التصميم ومنطق العمل قبل كتابة الشيفرة | مراجعات `Threat Modeling` واختبارات خصائصية (`proptest`) وفوضى منطق الأعمال | `Typestate` (`PhantomData`)، `Newtypes`، واختبارات خصائصية (`proptest`) |
| **A07** | **Authentication Failures** | تجاوز `JWT`/`SAML`/`MFA`، `Pre-Hijacking`، وتثبيت الجلسة | تنبيهات SIEM لمحاولات الدخول/`OTP` الفاشلة وتدقيق تدفقات `OAuth`/`SAML` | `ElevatedSession<StepUpTier>`، `CanonicalSubjectId`، تدوير الجلسة، وإثبات تبادل الرمز (`PKCE`) |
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

- **بوابة حزمة المستوى 6 وعزل النطاقات:** تجمع [`examples/level-06-web-security/src/lib.rs`](../examples/level-06-web-security/src/lib.rs) وحدات الدفاع السبع مع عزل نطاقات مفاتيح `ttl-store` في [`examples/level-06-web-security/src/key_domains.rs`](../examples/level-06-web-security/src/key_domains.rs).
- **ساعة `ttl-store` ومدخلاته والإخلاء:** لعزل الوقت القابل للاختبار عن الإخلاء، تفصل الحزمة [`clock.rs`](../examples/ttl-store/src/clock.rs) (`Clock` و`SystemClock` و`FixedClock`)، و[`entry.rs`](../examples/ttl-store/src/entry.rs) (`TtlEntry` و`FutureDeadline`)، وكومة الإخلاء في [`eviction.rs`](../examples/ttl-store/src/eviction.rs).
- **المخزن المقيّد وعملياته:** تعزل [`store.rs`](../examples/ttl-store/src/store.rs) (`BoundedTtlStore` و`OverflowPolicy`) حدود السعة، بينما تجمع [`store_ops.rs`](../examples/ttl-store/src/store_ops.rs) عمليات القراءة والكتابة والتنظيف.
- **مخزن الجلسات المعتمة (`keyed/`):** تمنع [`keyed/blinder.rs`](../examples/ttl-store/src/keyed/blinder.rs) (`KeyBlinder` و`DomainTag`) تصادم المفاتيح، وتبني [`keyed/store.rs`](../examples/ttl-store/src/keyed/store.rs) (`KeyedTtlStore`) التخزين المعزول، وتوفّر [`keyed/session.rs`](../examples/ttl-store/src/keyed/session.rs) (`BlindedSessionRegistry` و`AuthIssuer`) سجل الجلسات المختوم.
- **تبعيات الاختبار وميزانيات التخصيص:** تعتمد الحزمة في `[dev-dependencies]` على [`examples/rl-alloc-counter/src/lib.rs`](../examples/rl-alloc-counter/src/lib.rs) (`CountingAllocator` و`assert_zero_allocs`) و[`examples/rl-test-utils/src/lib.rs`](../examples/rl-test-utils/src/lib.rs) (`assert_send_sync` و`SplitMix64`).

---

- تغطي المصفوفة **70 خطرًا عبر 7 قوائم (2020–2026)** (`Web 2021`, `CI/CD`, `Kubernetes`, `API 2023`, `LLM/GenAI`, `Web 2025`, `Agentic 2026 ASI01–ASI10`)؛ والقاعدة الموحّدة هي تحويل كل ضابط أمني إلى **برهان نوعي بحقول خاصة (`NonRootContainer`/`HardenedRelease`)** أو بوابة CI حتمية.
- يبرز إصدار **`OWASP Top 10:2025`** أولويتين متطابقتين مع هندسة Rust: تحصين سلسلة التوريد (**`A03`**) ومنع الفشل المفتوح والانهيارات (**`A10`** عبر `Result<T, E>` و`Fail-Closed` و`RAII`).
- أمان الذاكرة في Rust شرط ضروري لكنه غير كافٍ: اجمعه مع `TenantScoped<T>` و`Secret<T>` و`PinnedPublicEndpoint` وتثبيت بصمات `MCP` (`SHA-256`) لصدّ `Rug Pulls` و`EchoLeak`.

**المصادر:** [OWASP Top 10:2021](https://owasp.org/Top10/)، [OWASP Top 10:2025](https://owasp.org/Top10/2025/)، [OWASP Top 10 CI/CD Security Risks](https://owasp.org/www-project-top-10-ci-cd-security-risks/)، [OWASP Kubernetes Top 10](https://owasp.org/www-project-kubernetes-top-ten/)، [OWASP API Security Top 10:2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)، [OWASP Top 10 for LLM Applications](https://genai.owasp.org/llm-top-10/)، [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)، [NVD `CVE-2025-32711` (`EchoLeak`)](https://nvd.nist.gov/vuln/detail/CVE-2025-32711)، [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/)، [MITRE CWE Top 25](https://cwe.mitre.org/top25/)، [OWASP Web Security Testing Guide (`WSTG`)](https://owasp.org/www-project-web-security-testing-guide/) | **السابق:** [6.6 أمن البنية التحتية وتوافر الخدمة وتجاوز الترقيعات](06-infrastructure-dos-and-patch-bypass.md) | **التالي:** [7.1 المؤشرات الخام وثوابت السلامة](../level-07-unsafe-ffi-and-miri/01-raw-pointers-and-soundness.md) | **الدليل:** [دليل المستوى](./README.md)
