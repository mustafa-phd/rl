# 6.2ب نماذج التفويض المتقدّمة ومحرّكات السياسات (`RBAC`، `ABAC`، `ReBAC` & `Policy Engines`)

عزل المستأجرين (`TenantScoped<T>`) في الدرس السابق يمنع مستخدمًا من سرقة فاتورة منظمة أخرى، لكنه **لا يجيب وحده عن سؤال: «ماذا يُسمَح لهذا المستخدم أن يفعل داخل منظمته؟»**. هنا تظهر ثغرة **كسر تفويض الوظيفة (`BFLA` — Broken Function Level Authorization)** حين يستدعي عضو عادي نقطة نهاية إدارية مثل حذف السجلات أو اعتماد تحويل مالي لأن الخادم فحص تسجيل الدخول ونسي فحص الصلاحية.

لمعالجة هذا السؤال هندسيًا نعتمد قاعدة **الرفض الافتراضي (`Deny-by-Default`)** عبر ثلاثة نماذج متدرّجة: **التحكم بالوصول المبني على الأدوار (`RBAC` — Role-Based Access Control)**، و**التحكم بالوصول المبني على السمات (`ABAC` — Attribute-Based Access Control)**، و**التحكم بالوصول المبني على العلاقات (`ReBAC` — Relationship-Based Access Control)**.

**خريطة الدرس:** مختبر هجوم وإصلاح `BFLA` في `Axum` ← نموذج `RBAC` وفصل الأدوار عن القدرات ومشكلة انفجار الأدوار ← نموذج `ABAC` بسمات الفاعل والمورد والفعل والبيئة ← نموذج `ReBAC` وثلاثيات العلاقات واجتياز الرسم البياني المقيَّد ← مقارنة النماذج الثلاثة ← أخطاء قريبة (`Near-Miss`) ← ملحق محرّكات السياسات (`Cedar` و`OPA`) والنائب المرتبك ومحاذاة الأمان على مستوى الصف (`PostgreSQL RLS`).

- **الحزمة المرجعية:** راجع محرّك السياسات في [`src/policy.rs`](../examples/level-06-web-security/src/policy.rs)، ومخطط `RebacGraph` في [`src/policy/rebac.rs`](../examples/level-06-web-security/src/policy/rebac.rs)، وعزل المستأجرين في [`src/access.rs`](../examples/level-06-web-security/src/access.rs).
- **المختبر العملي:** طبّق تمارين التفويض في [`src/auth_access.rs`](../exercises/ex-06-web-security/src/auth_access.rs)، وسلطة `PolicyAuthority` و`RbacPolicy` و`evaluate_abac` في [`src/policy.rs`](../exercises/ex-06-web-security/src/policy.rs)، ومخطط `RebacGraph` في [`src/policy/rebac.rs`](../exercises/ex-06-web-security/src/policy/rebac.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security`.

## 0. الهجوم أولًا: استغلال `BFLA` على خادم `Axum` وإغلاقه بالرفض الافتراضي

**المشكلة:** كيف يمنع خادم `Axum` عضوًا موثَّقًا من تنفيذ وظيفة إدارية (`DELETE /api/admin/deployments/42`) عندما يكتفي المعالج بالتحقق من وجود جلسة صالحة؟

**التشبيه:** التحقق من الهوية دون فحص الصلاحية يشبه **حارس مبنى يفحص بطاقة الموظف عند البوابة الرئيسية ثم يتركه يدخل غرفة الخزائن وغرفة الخوادم بحرية**؛ **حدّ التشبيه** أن التطبيقات الحقيقية لا تفحص اسم الدور فقط، بل تربط كل وظيفة بقدرة صريحة وتفشل مغلقةً عند غياب القاعدة.

### الخادم المصاب (`Vulnerable Server`)

يتحقق الخادم التالي من وجود ترويسة `X-Role` فقط، لكنه ينسى مطابقة الصلاحية المطلوبة لحذف عملية نشر إنتاجية، فينجح مستخدم عادي (`analyst`) في حذفها:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{
    Router,
    extract::Path,
    http::{HeaderMap, StatusCode},
    routing::delete,
};
async fn delete_deployment(
    Path(deploy_id): Path<u64>,
    headers: HeaderMap,
) -> Result<String, StatusCode> {
    let role = headers
        .get("x-role")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    if role.is_empty() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    // ثغرة BFLA: المعالج تحقق من وجود دور فقط دون فحص صلاحية الحذف!
    Ok(format!("deleted deployment {deploy_id} by role={role}"))
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/api/admin/deployments/{id}", delete(delete_deployment));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    axum::serve(listener, app).await
}
```

عند استدعاء نقطة النهاية بهوية محلّل عادي (`analyst`) ينجح الحذف فورًا:

```bash
curl -i -X DELETE -H "X-Role: analyst" http://127.0.0.1:3000/api/admin/deployments/42
# HTTP/1.1 200 OK
# deleted deployment 42 by role=analyst
```

### الإصلاح المعماري: مستخرج `VerifiedPrincipal` الموقَّع مع بوابة رفض افتراضي (`Deny-by-Default`)

في الخادم المُصاب وقعت خطيئتان معًا: نسيان فحص صلاحية الحذف، والوثوق بترويسة `X-Role` خام يكتبها العميل كيفما شاء!

في الإصلاح السليم **لا نثق أبدًا بترويسة دور يرسلها المهاجم**؛ بل نربط المعالج بهوية موثَّقة تشفيريًا (`VerifiedPrincipal`) لا تُبنى إلا عبر سمة `FromRequestParts` في `Axum`.

يتحقّق المستخرج من رمز `Authorization: Bearer <user_id>:<role>:<hex_mac>` الموقَّع باستخدام **رمز مصادقة الرسالة المعتمد على التجزئة (`HMAC`)** (`HMAC-SHA256`) بمقارنة ثابتة الزمن (`verify_slice`)، ويرفض `user_id == 0` عبر `NonZeroU64` بـ `401 Unauthorized` قبل وصول الطلب إلى المعالج، ثم يرفض أي دور يفتقر لصلاحية الحذف (`OpsRole::ReleaseAdmin`) بـ `403 Forbidden`:

```rust
// [خارجي: يتطلب axum = "0.8" و hmac = "0.13" و sha2 = "0.11" و tokio = "1"]
use std::{num::NonZeroU64, sync::Arc};
use axum::http::{StatusCode, header, request::Parts};
use axum::{Router, extract::{FromRequestParts, Path}, routing::delete};
use hmac::{KeyInit, Mac};
type HmacSha256 = hmac::Hmac<sha2::Sha256>;
const TOKEN_DOMAIN: &[u8] = b"ops-principal-v1\0";
#[derive(Clone, Copy, PartialEq, Eq)]
enum OpsRole {
    Analyst, ReleaseAdmin,
}
struct AuthState {
    signing_key: [u8; 32],
}
struct VerifiedPrincipal {
    user_id: NonZeroU64,
    role: OpsRole,
}
impl FromRequestParts<Arc<AuthState>> for VerifiedPrincipal {
    type Rejection = StatusCode;
    async fn from_request_parts(
        parts: &mut Parts, state: &Arc<AuthState>,
    ) -> Result<Self, Self::Rejection> {
        let unauth = StatusCode::UNAUTHORIZED;
        let token = parts.headers.get(header::AUTHORIZATION).and_then(|val| val.to_str().ok())
            .and_then(|hdr| hdr.strip_prefix("Bearer ")).ok_or(unauth)?;
        let (payload, hex_tag) = token.rsplit_once(':').ok_or(unauth)?;
        if hex_tag.len() != 64 || !hex_tag.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(unauth);
        }
        let mut provided_tag = [0u8; 32];
        for (idx, slot) in provided_tag.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&hex_tag[idx * 2..idx * 2 + 2], 16).map_err(|_| unauth)?;
        }
        let mut mac = HmacSha256::new_from_slice(&state.signing_key).map_err(|_| unauth)?;
        mac.update(TOKEN_DOMAIN);
        mac.update(payload.as_bytes());
        mac.verify_slice(&provided_tag).map_err(|_| unauth)?;
        let (raw_uid, raw_role) = payload.split_once(':').ok_or(unauth)?;
        let role = match raw_role {
            "analyst" => OpsRole::Analyst,
            "release-admin" => OpsRole::ReleaseAdmin,
            _ => return Err(unauth),
        };
        Ok(Self { user_id: raw_uid.parse::<NonZeroU64>().map_err(|_| unauth)?, role })
    }
}
async fn delete_deployment_safe(principal: VerifiedPrincipal, Path(deploy_id): Path<u64>)
    -> Result<String, StatusCode> {
    if principal.role != OpsRole::ReleaseAdmin {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(format!("deleted deployment {deploy_id} by user={}", principal.user_id))
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/api/admin/deployments/{id}", delete(delete_deployment_safe))
        .with_state(Arc::new(AuthState { signing_key: *b"demo-ops-hmac-signing-key-32byte" }));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

الآن يرفض المستخرج أي ترويسة `X-Role` خام أو معرّف صفري (`user_id == 0`) أو رمز مزوّر فورًا بـ `401 Unauthorized` قبل دخول المعالج أصلًا، ويعيد لرمز `analyst` الموقَّع صحيحًا حالة `403 Forbidden`، ولا يسمح بالحذف إلا لهوية `VerifiedPrincipal` موثَّقة تحمل دور `OpsRole::ReleaseAdmin` صراحةً.

### إثبات الصدّ بالطلب نفسه (`curl`)

عند إعادة إرسال الهجوم نفسه بعد التحصين يرفض المستخرج الترويسة الخام فورًا بـ `401 Unauthorized` قبل وصول الطلب إلى المعالج:

```bash
# نفس الهجوم السابق (ترويسة X-Role خام دون رمز موقَّع) -> مرفوض بـ 401!
curl -i -X DELETE -H "X-Role: analyst" http://127.0.0.1:3000/api/admin/deployments/42
# HTTP/1.1 401 Unauthorized
```

## 1. نموذج `RBAC`: فصل الأدوار عن القدرات ومشكلة انفجار الأدوار

**المشكلة:** كتابة شروط مثل `if user.role == "admin" || user.role == "ops"` داخل عشرات المعالجات تربط منطق الأعمال بأسماء الأدوار، فتجعل أي تعديل في الصلاحيات عرضةً للنسيان وتُنتج عشرات الأدوار المصطنعة (**انفجار الأدوار — `Role Explosion`**).

**الحل المعماري:** افصل دائمًا بين **الدور (`Role`)** بوصفه تجميعة إدارية للمستخدمين، وبين **القدرة (`Capability`)** بوصفها الإذن الذرّي الذي تفحصه نقاط النهاية وفق مبدأ **أقل صلاحية (`Least Privilege`)**. عندها لا تسأل نقطة النهاية «ما اسم دور المستخدم؟» بل تسأل «هل يملك هذا الدور القدرة المطلوبة؟»:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Observer, Operator, SecurityOfficer,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Capability {
    ViewMetrics, RestartService, RotateKeys,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RbacError {
    MissingCapability { role: Role, required: Capability },
}
fn capabilities_for(role: Role) -> &'static [Capability] {
    match role {
        Role::Observer => &[Capability::ViewMetrics],
        Role::Operator => &[Capability::ViewMetrics, Capability::RestartService],
        Role::SecurityOfficer => &[Capability::ViewMetrics, Capability::RotateKeys],
    }
}
fn require_capability(role: Role, required: Capability) -> Result<(), RbacError> {
    if capabilities_for(role).contains(&required) {
        Ok(())
    } else {
        Err(RbacError::MissingCapability { role, required })
    }
}
assert_eq!(require_capability(Role::Observer, Capability::ViewMetrics), Ok(()));
assert_eq!(require_capability(Role::Operator, Capability::RestartService), Ok(()));
let e_op = RbacError::MissingCapability { role: Role::Operator, required: Capability::RotateKeys };
assert_eq!(require_capability(Role::Operator, Capability::RotateKeys), Err(e_op));
let sec_err = RbacError::MissingCapability {
    role: Role::SecurityOfficer, required: Capability::RestartService,
};
assert_eq!(require_capability(Role::SecurityOfficer, Capability::RestartService), Err(sec_err));
```

لاحظ كيف طبّق الجدول مبدأ **فصل المهام (`Separation of Duties`)**: المشغّل (`Operator`) يعيد تشغيل الخدمة لكنه لا يدوّر مفاتيح التشفير، ومسؤول الأمن (`SecurityOfficer`) يدوّر المفاتيح لكنه لا يعيد تشغيل الخدمات.

لكن ماذا لو احتجنا قاعدة تقول: «يسمح للمشغّل بإعادة التشغيل **فقط داخل بيئة الاختبار، أو في الإنتاج أثناء نافذة الصيانة ومن داخل الشبكة الخاصة**»؟ لو حاولنا تمثيل كل تركيبة بدور مستقل مثل `ProdMaintenanceVpnOperator` لوقعنا فورًا في **انفجار الأدوار**. هنا ننتقل إلى `ABAC`.

## 2. مثال عملي: نموذج `ABAC` وقرارات السياق (الفاعل والمورد والبيئة)

**المشكلة:** الأدوار الثابتة لا تكفي عندما يعتمد قرار السماح على **السياق الديناميكي** مثل ملكية المورد، أو مستوى الحساسية، أو البيئة (`Staging` مقابل `Production`)، أو وقت الطلب.

يقيس نموذج **التحكم بالوصول المبني على السمات (`ABAC`)** أربعة محاور متكاملة في كل قرار:
1. **سمات الفاعل (`Subject`):** المستأجر (`tenant_id`)، القسم، ومستوى التصريح الأمني (`clearance`).
2. **سمات المورد (`Resource`):** المستأجر المالك، درجة التصنيف (`classification`)، والبيئة المستهدفة.
3. **الفعل (`Action`):** القراءة، التعديل، أو النشر.
4. **سمات البيئة (`Environment`):** هل الطلب داخل نافذة الصيانة، وهل الجلسة موثَّقة بمصادقة متعددة العوامل (`MFA`)؟

نبني مقيّم `ABAC` على مرحلتين حتى لا تختلط ثوابت العزل الأساسية بقيود البيئة الديناميكية:

**المرحلة 1 — عزل المستأجر والتصنيف الأمني:** قبل النظر في أي شرط تشغيلي، يفحص المقيّم تطابق المستأجر ومستوى التصريح (`PartialOrd, Ord`) ويفشل مغلقًا عند أول مخالفة:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Classification {
    Internal = 1, Confidential = 2, Restricted = 3,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BaseDeny {
    CrossTenantAccess, InsufficientClearance,
}
fn check_tenant_and_clearance(
    subject_tenant: u64, resource_tenant: u64, clearance: Classification, required: Classification,
) -> Result<(), BaseDeny> {
    if subject_tenant != resource_tenant {
        return Err(BaseDeny::CrossTenantAccess);
    }
    if clearance < required {
        return Err(BaseDeny::InsufficientClearance);
    }
    Ok(())
}
assert_eq!(
    check_tenant_and_clearance(7, 7, Classification::Confidential, Classification::Internal), Ok(())
);
assert_eq!(
    check_tenant_and_clearance(7, 7, Classification::Confidential, Classification::Restricted),
    Err(BaseDeny::InsufficientClearance)
);
```

فصل هذين الفحصين يضمن استحالة تسرب بيانات بين المستأجرين أو قراءة مورد أعلى من تصريح الفاعل حتى لو اجتاز شروط البيئة لاحقًا.

لكن عزل المستأجر والتصنيف وحدهما لا يكفيان عندما يختلف الخطر حسب الفعل والبيئة؛ فقراءة خدمة إنتاجية تختلف عن نشر نسخة جديدة على الإنتاج دون مصادقة متعددة العوامل.

**المرحلة 2 — شروط الفعل والبيئة و`MFA` للنشر الإنتاجي:** نستخدم التعدادَين الصريحَين `MfaVerification` و`MaintenanceWindow` بدل معاملات `bool` المتجاورة حتى لا تختلط أعلام الأمان عند الاستدعاء (`Deploy` على `Production` يتطلب `Verified` و`Open`):

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnvironmentTier {
    Staging,
    Production,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    Read,
    Deploy,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MfaVerification {
    Unverified,
    Verified,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MaintenanceWindow {
    Closed,
    Open,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContextDeny {
    MfaRequiredForProduction,
    OutsideMaintenanceWindow,
}
fn check_action_context(
    action: Action,
    tier: EnvironmentTier,
    mfa: MfaVerification,
    window: MaintenanceWindow,
) -> Result<(), ContextDeny> {
    if action == Action::Deploy && tier == EnvironmentTier::Production {
        if mfa != MfaVerification::Verified {
            return Err(ContextDeny::MfaRequiredForProduction);
        }
        if window != MaintenanceWindow::Open {
            return Err(ContextDeny::OutsideMaintenanceWindow);
        }
    }
    Ok(())
}
use {Action as A, EnvironmentTier as Env, MaintenanceWindow as Win, MfaVerification as Mfa};
assert_eq!(check_action_context(A::Deploy, Env::Staging, Mfa::Unverified, Win::Open), Ok(()));
assert_eq!(check_action_context(A::Read, Env::Production, Mfa::Unverified, Win::Open), Ok(()));
assert_eq!(
    check_action_context(A::Deploy, Env::Production, Mfa::Unverified, Win::Open),
    Err(ContextDeny::MfaRequiredForProduction)
);
assert_eq!(
    check_action_context(A::Deploy, Env::Production, Mfa::Verified, Win::Closed),
    Err(ContextDeny::OutsideMaintenanceWindow)
);
```

بتركيب المرحلتين معًا (العزل والتصنيف أولًا ثم سياق النشر الإنتاجي بتعدادات صريحة تمنع خلط الأعلام) عبّرنا عن سياسة غنية دون إنشاء دور جديد واحد.

**حدود التغليف وحدها لا تكفي ([`src/policy.rs`](../examples/level-06-web-security/src/policy.rs)):** إخفاء حقول `SubjectAttributes` يمنع التزوير بحرفية هيكل، لكنه ينهار عمليًا إذا استطاع أي مستدعٍ خارجي إنشاء `PolicyAuthority` عشوائية وتمرير سمات مزوّرة إلى `evaluate_abac` دون تحقق من المُصدِر.

لإغلاق هذه الثغرة يجعل التطبيق المرجعي في [`examples/level-06-web-security/src/policy.rs`](../examples/level-06-web-security/src/policy.rs) نوع `PolicyAuthority` غير قابل للنسخ أو الاستنساخ، ويولّد له مفتاحًا سريًا (256 بت) من مولّد أرقام عشوائية آمن تشفيريًا يُصفَّر تلقائيًا عند الإسقاط (`ZeroizeOnDrop`).

كما ينمذج [`src/policy.rs`](../examples/level-06-web-security/src/policy.rs) قرارات السياسة عبر `PolicyDecision` و`PolicyRole` و`RbacPolicy`، وسمات السياق عبر `EnvironmentAttributes` و`NetworkTrust` و`ResourceAttributes` و`ResourceLockState` و`ScheduleWindow`.

عند استدعاء `PolicyAuthority::issue_subject` في [`src/policy.rs`](../examples/level-06-web-security/src/policy.rs) تُربط كل `SubjectAttributes` بوسم `HMAC-SHA256` خاص (32 بايت)، وتتحقق `evaluate_abac` من هذا الوسم بزمن ثابت (`subtle::ConstantTimeEq`) قبل أي فحص آخر؛ فترفض أي فاعل من سلطة أخرى بخطأ `PolicyError::UntrustedAuthority` (`401`) مع بقاء `PolicyError::CrossTenantDenied` مميّزًا برمز `404`.

ومع ذلك، يظل `ABAC` محدودًا عندما تتسلسل الصلاحية عبر **شبكة علاقات متداخلة** مثل: «المستخدم عضو في فريق `Backend`، والفريق محرّر على مجلد `Q4`، والمجلد يحتوي المستند `budget.pdf`». هذا بالضبط ما يحلّه `ReBAC`.

## 3. نموذج `ReBAC`: ثلاثيات العلاقات والفهرسة المقيَّدة (`O(|V| + |E|)`)

**المشكلة:** في الأنظمة التعاونية (المستندات والمجلدات والفرق المتداخلة) لا تكفي صفة مسطّحة على المستخدم، لأن الإذن يُورَث عبر سلسلة علاقات (`user -> team -> folder -> doc`). وإذا فحصت قائمة الثلاثيات كلها بمسح خطّي داخل حلقات البحث بالعرض فسيقفز التعقيد إلى `O(|V| * |E|)`، ما يحوّل استعلامات التفويض على الرسوم الكثيفة إلى ثغرة استنزاف معالج (`CPU DoS`).

يمثّل نموذج التحكم بالوصول القائم على العلاقات (المستوحى من Zanzibar) كل علاقة بثلاثية `(subject, relation, object)`. وبدل إعادة مسح جميع الثلاثيات عند كل عقدة، نفهرس الحواف في ثلاث خرائط جوار (`member_of_adj` لعضوية المجموعات، و`parent_of_rev` للصعود من المورد إلى آبائه، و`grants_by_object` للمنح المرتبطة بكل مورد) بحيث يصبح الاجتياز بتعقيد `O(|V| + |E|)` مع فرض أربعة ثوابت أمان صارمة:
- **أولوية المنحة المباشرة (0 قفزات):** فحص `Viewer` المباشر على `(start_subject, target_object)` قبل توسيع المجموعات حتى لا يُجوَّع المالك المباشر عند امتلاء ميزانية العقد.
- **فهرسة الجوار وميزانية قفزات موحّدة:** حفظ عمق كل مجموعة في `HashMap` مع فحص الزيارة قبل `depth >= max_depth` (لمنع الإنذار الكاذب على الدورات)، وإنفاذ `member_depth + depth <= max_depth` وسقف `max_visited`، وفصل الحواف البنيوية (`Member`/`Parent`) عن المنح.

نجمع فهرسة الثلاثيات في الخرائط الثلاث (`member_of_adj` و`parent_of_rev` و`grants_by_object`) مع أولوية المنحة المباشرة وفحص `visited.contains(id)` قبل `depth >= max_depth` وميزانية القفزات الموحّدة عبر `checked_add` داخل دالة `can_view_object`:

```rust
use std::collections::{HashMap, HashSet};
enum Relation {
    Member, Parent, Viewer,
}
struct RelationTuple<'a> {
    subject: &'a str,
    relation: Relation,
    object: &'a str,
}
#[derive(Debug, PartialEq, Eq)]
enum RebacError {
    DepthLimitExceeded, NodeBudgetExceeded,
}
fn can_view_object<'a>(tuples: &[RelationTuple<'a>], start: &'a str, target: &'a str,
    max_depth: usize, max_visited: usize) -> Result<bool, RebacError> {
    let mut member_of_adj: HashMap<&'a str, Vec<&'a str>> = HashMap::new();
    let mut parent_of_rev: HashMap<&'a str, Vec<&'a str>> = HashMap::new();
    let mut grants_by_object: HashMap<&'a str, Vec<&'a str>> = HashMap::new();
    for rel in tuples {
        match rel.relation {
            Relation::Viewer if rel.subject == start && rel.object == target => return Ok(true),
            Relation::Viewer => grants_by_object.entry(rel.object).or_default().push(rel.subject),
            Relation::Member => member_of_adj.entry(rel.subject).or_default().push(rel.object),
            Relation::Parent => parent_of_rev.entry(rel.object).or_default().push(rel.subject),
        }
    }
    let mut rem = max_visited.checked_sub(2).ok_or(RebacError::NodeBudgetExceeded)?;
    let mut outcome = Ok(false);
    let mut bfs = |adj: &HashMap<&'a str, Vec<&'a str>>, root: &'a str| -> Result<_, RebacError> {
        let mut visited = HashSet::from([root]);
        let mut queue = vec![(root, 0usize)];
        for idx in 0.. {
            let Some(&(cur, depth)) = queue.get(idx) else { break };
            for &next in adj.get(cur).into_iter().flatten() {
                if !visited.contains(next) && depth >= max_depth {
                    outcome = Err(RebacError::DepthLimitExceeded);
                } else if visited.insert(next) {
                    rem = rem.checked_sub(1).ok_or(RebacError::NodeBudgetExceeded)?;
                    queue.push((next, depth + 1));
                }
            }
        }
        Ok(queue)
    };
    let subs: HashMap<_, _> = bfs(&member_of_adj, start)?.into_iter().collect();
    bfs(&parent_of_rev, target)?.into_iter().try_fold(outcome, |acc, (obj, obj_depth)| {
        grants_by_object.get(obj).into_iter().flatten().filter_map(|id| subs.get(id))
            .try_fold(acc, |_, &mem| match mem.checked_add(obj_depth) {
                Some(sum) if sum <= max_depth => Err(Ok(true)),
                _ => Ok(Err(RebacError::DepthLimitExceeded)),
            })
    }).unwrap_or_else(|found| found)
}
let combined = [RelationTuple { subject: "u:a", relation: Relation::Member, object: "t:1" },
    RelationTuple { subject: "t:1", relation: Relation::Viewer, object: "f:1" },
    RelationTuple { subject: "f:1", relation: Relation::Parent, object: "d:1" }];
assert_eq!(can_view_object(&combined, "u:a", "d:1", 2, 8), Ok(true));
assert_eq!(can_view_object(&combined, "u:a", "d:1", 1, 8), Err(RebacError::DepthLimitExceeded));
assert_eq!(can_view_object(&combined, "u:a", "d:1", 2, 1), Err(RebacError::NodeBudgetExceeded));
assert_eq!(can_view_object(&combined, "u:other", "d:1", 2, 8), Ok(false));
```

بهذا الفهرس يتجنب `can_view_object` المسح الخطي داخل حلقات البحث بالعرض، فيمرّ المالك المباشر فورًا، وتتوقف الحلقات عند `Ok(false)`، وتُقاس القفزات بميزانية `member_depth + depth <= max_depth` مع سقف `max_visited`.

**الفرق عن الإنتاج في [`rebac.rs`](../examples/level-06-web-security/src/policy/rebac.rs):** يعيد المثال التعليمي بناء خرائط `member_of_adj` و`parent_of_rev` و`grants_by_object` وحجز الطوابير في كل استدعاء، بينما يحتفظ [`RebacGraph`](../examples/level-06-web-security/src/policy/rebac.rs) بهذه الفهارس دائمةً ويحدّثها عند الإدراج عبر [`RebacGraph::try_add_tuple`](../examples/level-06-web-security/src/policy/rebac.rs).

كما يفصل الإنتاج مخازن الاجتياز المؤقتة في [`RebacScratch`](../examples/level-06-web-security/src/policy/rebac.rs) مع تمثيل العقد عبر `EntityRef` لإعادة استخدامها عبر `RebacGraph::check_access_with_scratch` و`RebacGraph::check_access` بتعقيد `O(|V| + |E|)`.

وتضبط [`src/policy.rs`](../examples/level-06-web-security/src/policy.rs) سقوف الاجتياز عبر `DEFAULT_MAX_TRAVERSAL_DEPTH` و`DEFAULT_MAX_TUPLES` و`DEFAULT_MAX_VISITED_NODES` و`MAX_TRAVERSAL_DEPTH_CEILING`.

## 4. مقارنة النماذج الثلاثة جنبًا إلى جنب

| النموذج | سؤال القرار الجوهري | نقطة القوة الرئيسية | أين يتوقف / يضعف؟ |
| --- | --- | --- | --- |
| **`RBAC`** | هل يملك دور الفاعل هذه القدرة؟ | بسيط، سريع، سهل التدقيق في لوحات الإدارة | يعاني من **انفجار الأدوار** عند تعدد الشروط السياقية |
| **`ABAC`** | هل تحقق سمات الفاعل والمورد والبيئة السياسة؟ | مرن جدًا لقواعد الوقت والمستأجر والتصنيف و`MFA` | يصعب تتبّع أثر السياسات عند كثرة الشروط المتداخلة |
| **`ReBAC`** | هل يوجد مسار علاقة صالح بين الفاعل والمورد؟ | مثالي للمجلدات والفرق المتداخلة والمشاركة الدقيقة | يحتاج تخزين رسم بياني وحدود عمق وتناسق فهرسة |

في أنظمة الإنتاج الناضجة نادرًا ما نختار نموذجًا واحدًا بمعزل عن الآخر: نستخدم **`RBAC`** للوظائف الإدارية الواضحة، ونضيف **`ABAC`** لقيود المستأجر والبيئة و`MFA`، ونلجأ إلى **`ReBAC`** فقط في الموارد ذات التسلسل الهرمي والمشاركة التعاونية.

### خطأ قريب (`Near-Miss`): تزوير سياق التفويض من خارج وحدته (`E0451`)

إذا تُركت حقول بنية `AuthorizedPrincipal` عامة (`pub`)، يستطيع أي معالج أو اختبار بناء هوية بقدرات مشرف مباشرةً دون المرور ببوابة التحقق. إخفاء الحقول داخل وحدة مغلقة يحوّل هذا التجاوز إلى خطأ ترجمة `E0451`:

```rust,compile_fail,E0451
mod policy_gate {
    pub struct AuthorizedPrincipal {
        tenant_id: u64,
        can_delete: bool,
    }
}
// ❌ خطأ ترجمة E0451: لا يمكن تزوير AuthorizedPrincipal من خارج mod policy_gate
let _forged = policy_gate::AuthorizedPrincipal {
    tenant_id: 1,
    can_delete: true,
};
```

**لماذا يفشل وقت الترجمة؟** لأن المترجم يمنع تهيئة الحقول الخاصة خارج وحدتها، فلا تنشأ قيمة `AuthorizedPrincipal` إلا عبر دالة التحقق المعتمدة داخل `mod policy_gate`.

وفي التطبيق المرجعي ([`src/policy.rs`](../examples/level-06-web-security/src/policy.rs)) نقرن إخفاء الحقول بسلطة `PolicyAuthority` غير قابلة للنسخ وموقّعة بمفتاح عشوائي يتحقق منه مقيّم `evaluate_abac` بزمن ثابت حتى لا تتمكن أي سلطة غير موثوقة من تمرير سمات فاعل مزوّرة.

### خطأ قريب (`Near-Miss`): سياسة تسمح افتراضيًا (`Fail-Open`) عند غياب القاعدة

عندما تكتب سياسة تُعيد `true` في الذراع الافتراضي `_ => true` ظنًّا أنك «غطّيت حالات المنع»، فإن أي مسار أو فعل جديد يُضاف لاحقًا يصبح مفتوحًا للجميع تلقائيًا:

```rust
// ❌ [runtime] السماح الافتراضي (Fail-Open) يمنح صلاحية غير مقصودة لأي فعل جديد!
fn insecure_allow_by_default(role: &str, action: &str) -> bool {
    match (role, action) {
        ("guest", "delete_billing") => false,
        _ => true,
    }
}
assert!(!insecure_allow_by_default("guest", "export_audit_logs"), "Fail-Open granted export!");
```

**لماذا يفشل؟** لأن القوائم السوداء لا تصمد أمام تطوّر النظام؛ القاعدة المعمارية الثابتة هي **الرفض الافتراضي (`_ => false`)** ولا يُسمح إلا بما ورد صراحةً في القائمة البيضاء.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يتفوّق فصل «القدرات» (`Capabilities`) وتعدادات Rust المغلقة على فحص النصوص؟** لأن مطابقة `match` الشاملة تُجبر المترجم على تنبيهك فور إضافة قدرة أو دور جديد، وتمنع الأخطاء الإملائية الصامتة مثل `"admn"`.
- **متى يتوقف التقييم داخل شيفرة التطبيق وحدها؟** عندما تتغير السياسات يوميًا عبر فرق الأمن والامتثال دون إعادة نشر الثنائي، أو عندما تحتاج عشرات الخدمات المصغّرة إلى توحيد لغة سياسة واحدة؛ هنا تنتقل إلى محرّك سياسات خارجي (`Cedar` أو `OPA`) كما في الملحق.

## خطأ شائع

> **الخطأ:** الاعتماد على `if role == "admin"` مبعثرة في المعالجات، أو ترك ذراع `_ => true` في مقيّم السياسات، أو اجتياز علاقات `ReBAC` دون مجموعة `visited` وحدّ عمق.
> **التصحيح:** اربط كل نقطة نهاية بقدرة صريحة تحت مبدأ الرفض الافتراضي، افحص عزل المستأجر أولًا في `ABAC`، وقيّد كل اجتياز `ReBAC` بـ `visited` و`max_depth`.

## توقّع النتيجة

ما القرار الذي تُرجعه الدالة التالية عند تقييم قاعدة **الرفض الصريح يغلب السماح (`Explicit Deny Overrides Allow`)**؟

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Effect {
    Allow, Deny,
}
fn resolve_effects(effects: &[Effect]) -> Effect {
    if effects.contains(&Effect::Deny) {
        return Effect::Deny;
    }
    if effects.contains(&Effect::Allow) {
        return Effect::Allow;
    }
    Effect::Deny
}
let case_conflict = resolve_effects(&[Effect::Allow, Effect::Deny]);
let case_empty = resolve_effects(&[]);
println!("{case_conflict:?} | {case_empty:?}");
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`Deny | Deny`**؛ في محرّكات السياسات القياسية (مثل إدارة الهويات والصلاحيات `AWS IAM` و`Cedar`) يغلب أي رفض صريح كل قواعد السماح، كما يؤدي غياب أي قاعدة (`&[]`) إلى الرفض الافتراضي (`Deny`).

</details>

## تحدي

تمرير ثلاثة معاملات منطقية متجاورة `(bool, bool, bool)` خطأ تصميمي خطير لأن قلب ترتيبها يمرّ صامتًا وقت الترجمة. استبدلها بأنواع نطاق صريحة (`TenantId` و`ExportPermission` و`MfaStatus` و`DataSensitivity` داخل `ExportActor` و`ExportResource`) واكتب `PolicyEvalError` ودالة `authorize_export(actor: &ExportActor, resource: &ExportResource) -> Result<(), PolicyEvalError>` تفرض بالترتيب وتختبر النجاح والرفض الثلاثي:
1. عزل المستأجر (`actor.tenant == resource.tenant`).
2. امتلاك قدرة التصدير (`ExportPermission::Allowed`).
3. اشتراط `MfaStatus::Verified` إذا كان المورد حساسًا (`DataSensitivity::Sensitive`).

<details><summary>الحل المقترح</summary>

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TenantId(u64);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExportPermission {
    Denied, Allowed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MfaStatus {
    Unverified, Verified,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DataSensitivity {
    Standard, Sensitive,
}
#[derive(Clone, Copy)]
struct ExportActor {
    tenant: TenantId,
    permission: ExportPermission,
    mfa: MfaStatus,
}
struct ExportResource {
    tenant: TenantId,
    sensitivity: DataSensitivity,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolicyEvalError {
    TenantMismatch, MissingExportCapability, MfaRequired,
}
fn authorize_export(
    actor: &ExportActor, resource: &ExportResource,
) -> Result<(), PolicyEvalError> {
    if actor.tenant != resource.tenant {
        return Err(PolicyEvalError::TenantMismatch);
    }
    if actor.permission != ExportPermission::Allowed {
        return Err(PolicyEvalError::MissingExportCapability);
    }
    if resource.sensitivity == DataSensitivity::Sensitive && actor.mfa != MfaStatus::Verified {
        return Err(PolicyEvalError::MfaRequired);
    }
    Ok(())
}
let authorized_actor = ExportActor {
    tenant: TenantId(10), permission: ExportPermission::Allowed, mfa: MfaStatus::Verified,
};
let sensitive = ExportResource { tenant: TenantId(10), sensitivity: DataSensitivity::Sensitive };
let other = ExportResource { tenant: TenantId(20), sensitivity: DataSensitivity::Standard };
let no_export_actor = ExportActor { permission: ExportPermission::Denied, ..authorized_actor };
let no_mfa_actor = ExportActor { mfa: MfaStatus::Unverified, ..authorized_actor };
use PolicyEvalError as E;
assert_eq!(authorize_export(&authorized_actor, &sensitive), Ok(()));
assert_eq!(authorize_export(&authorized_actor, &other), Err(E::TenantMismatch));
assert_eq!(authorize_export(&no_export_actor, &sensitive), Err(E::MissingExportCapability));
assert_eq!(authorize_export(&no_mfa_actor, &sensitive), Err(E::MfaRequired));
```

استبدال القيم المنطقية العارية بتعدادات صريحة يجعل خلط حالة `MFA` بحساسية المورد أو بقدرة التصدير مستحيلًا وقت الترجمة، بينما يجمع ترتيب الفحوص بين `RBAC` و`ABAC` في بوابة حتمية لا تسقط أبدًا إلى السماح الافتراضي.

</details>

## ملحق: محرّكات السياسات الخارجية، النائب المرتبك، ومحاذاة `PostgreSQL RLS`

### 1. محرّكات السياسات الخارجية (`Cedar` مقابل `OPA`)

عندما تنضج المنصة وتحتاج فِرق الأمن إلى تحديث السياسات وتدقيقها رسميًا عبر عدة خدمات، يبرز محرّكان رائدان:
- **`Cedar` (مكتوب بلغة Rust):** يدعم `RBAC` و`ABAC` معًا، يفرض قاعدة «الرفض الصريح يغلب السماح»، ويتميّز بإمكانية التحقق الصوري (`Formal Verification`) من سياساته وباندماجه المباشر داخل عملية Rust عبر حزمة `cedar-policy` بزمن استجابة بالميكروثانية.
- **وكيل السياسات المفتوح (`OPA` — Open Policy Agent ولغة `Rego`):** معيار واسع الانتشار في منظومة `Kubernetes` وبوابات الوكيل العكسي، يلائم البيئات متعددة اللغات عندما تُفصل السياسة كخدمة جانبية (`Sidecar`) أو حزمة سياسات موزّعة.

### 2. منع هجوم النائب المرتبك (`Confused Deputy`)

تقع ثغرة **النائب المرتبك (`Confused Deputy`)** عندما يملك خادم خلفي أو وكيل صلاحية واسعة (مثل قراءة كل ملفات التخزين)، فيخدعه مستخدم محدود الصلاحية لتنفيذ عملية نيابةً عنه على مورد لا يملكه. **الدفاع المعماري في Rust:**
- لا تنفّذ أي خدمة خلفية عملًا بامتيازاتها الخاصة فقط؛ بل مرّر دائمًا هوية الفاعل الأصلية (`Actor`) وبرهان المستأجر (`TenantProof`) أو رمز تفويض مقيّد النطاق (`RFC 8707 Resource Indicators`).
- اربط كل طلب بين الخدمات بحدود وحدة مغلقة فلا تقبل الدالة الداخلية معرّف مورد عاريًا دون إرفاق الفاعل الموثَّق.

### 3. محاذاة سمات `ABAC` مع أمن مستوى الصفوف في `PostgreSQL RLS`

حتى لا يتحول خطأ في طبقة التطبيق إلى تسريب بيانات، يجب محاذاة سمات `ABAC` مع سياسات **أمن مستوى الصفوف (`PostgreSQL RLS` — Row-Level Security)** داخل المعاملة الواحدة:
- اضبط المتغيرات المحلية داخل المعاملة عبر `SET LOCAL app.tenant_id = ...` و`SET LOCAL app.clearance = ...` بدل `SET` على مستوى الجلسة حتى لا تتسرّب عبر مجمّع الاتصالات.
- فعّل `ALTER TABLE ... FORCE ROW LEVEL SECURITY` وشغّل التطبيق بدور يحمل `NOBYPASSRLS` فتعمل قاعدة البيانات كخط دفاع ثانٍ مطابق تمامًا لقرار `ABAC` في Rust.

---

- افصل دائمًا بين **الأدوار (`Roles`)** و**القدرات (`Capabilities`)**، وطبّق **الرفض الافتراضي (`Deny-by-Default`)** وقاعدة أن **الرفض الصريح يغلب السماح**.
- استخدم **`RBAC`** لصلاحيات الوظائف الواضحة، و **`ABAC`** للسمات السياقية (المستأجر، التصنيف، البيئة، و`MFA`)، و **`ReBAC`** للعلاقات الهرمية مع `visited` وسقف عمق صارم (`max_depth`).
- عند توسّع السياسات عبر عدة خدمات، اعتمد محرّكًا قياسيًا مثل **`Cedar`** أو **`OPA`**، وأغلق ثغرة **النائب المرتبك** بمحاذاة سمات التفويض مع `PostgreSQL RLS`.

**المصادر:** [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)، [OWASP IDOR Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html)، [OWASP API Security Top 10:2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)، [OWASP Top 10:2025](https://owasp.org/Top10/2025/)، [PortSwigger Access Control & Business Logic Labs](https://portswigger.net/web-security/access-control)، [`docs.rs/axum`](https://docs.rs/axum/) | **السابق:** [6.2 التفويض والتحكم بالوصول وتسريب البيانات (`BAC`, `IDOR`, `BOLA` & Data Exposure)](02-authorization-idor-and-data-exposure.md) | **التالي:** [6.3 تزوير الطلبات عبر المواقع والدفاع متعدد الطبقات (`Deep CSRF`, `Clickjacking`, `CORS` & `CSWSH`)](03-csrf-clickjacking-cors-and-cswsh.md) | **الدليل:** [دليل المستوى](./README.md)
