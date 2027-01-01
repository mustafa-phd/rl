# 6.2 التفويض والتحكم بالوصول وتسريب البيانات (`BAC`, `IDOR`, `BOLA` & Data Exposure)

تصدّرت ثغرات **التحكم المعطوب بالوصول (`BAC` — Broken Access Control / معيار `OWASP A01`)** القائمة لأنها لا تنبع من خطأ لغوي بل من نسيان **ربط الملكية وعزل المستأجر (`tenant_id`)** بكل استعلام ومورد. المصادقة تجيب عن «من أنت؟»، بينما التفويض يجيب على كل كائن عن «هل تملك صلاحية فعل هذا على هذا المورد بالتحديد؟».

**خريطة الدرس:** هجوم المرجع المباشر غير الآمن للكائنات وكسر التفويض (`IDOR`/`BOLA`) عمليًا على خادم `Axum` ← رمز القدرة المختوم `Actor` ومُصدِر `AuthIssuer::try_new()` ← غلاف `TenantScoped<T>` ومدة الحياة `'a` ← منع التعيين الجماعي (`Mass Assignment`) ← مستخرج `FromRequestParts` ← كشف حقن الجداول المصدّرة ← بنية `JPEG` وتجريد البيانات الوصفية (`EXIF`) ← ملحق التحصين المتقدّم وكسر التفويض على مستوى الوظيفة (`BFLA`).

- **الحزمة المرجعية والمختبر:** راجع `TenantScoped<T>` و`Actor` و`AuthIssuer` وتعقيم `CSV` في [`src/access.rs`](../examples/level-06-web-security/src/access.rs) ضمن [`level-06-web-security`](../examples/level-06-web-security/)، وطبّق التمارين 4–6 (`authorize_tenant_resource`، و`Secret<T: Zeroize>` مع التصفير التلقائي عبر `Drop`/`ZeroizeOnDrop`، و`sanitize_csv_cell`) في [`src/auth_access.rs`](../exercises/ex-06-web-security/src/auth_access.rs).

## 0. الهجوم أولًا: استغلال المرجع المباشر غير الآمن للكائنات (`IDOR`) عبر المستأجرين ثم إغلاقه في `Axum`

كيف يمنع خادم `Axum` مستخدمًا مصادَقًا عليه من قراءة موارد مستأجر آخر بمجرد تغيير معرّف المورد (`id`) في رابط الطلب؟

التحقق من الجلسة دون ربط `tenant_id` يشبه حارس عمارة يتأكد أنك تسكن في المبنى ثم يعطيك مفتاح أي شقة تطلب رقمها؛ العزل السليم يتطلب مطابقة رقم الطابق والشقة معًا. **حدّ التشبيه:** يجب إرجاع `404` لا `403` كي لا يكشف الحارس أرقام الشقق المشغولة، كما تتطلب قواعد البيانات الإنتاجية ربط `tenant_id` داخل شرط `WHERE` أو سياسة الأمان على مستوى الصف (`RLS`).

### الخادم المصاب (`Vulnerable Server`)

يدير خادم **`Axum`** التالي فواتير مستأجرين مختلفين على `GET /invoices/{id}`. يتحقق الخادم من وجود جلسة صالحة (`401` عند غيابها)، لكنه **ينسى التحقق من أن `tenant_id` الخاص بالجلسة يطابق مالك الفاتورة**:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, extract::Path, http::{HeaderMap, StatusCode}, routing::get};
const INVOICES: &[(u64, u64, &str)] = &[
    (101, 1, "invoice #101 | tenant=1 | amount=$48,500 | IBAN=DE89-3704-0044"),
    (202, 2, "invoice #202 | tenant=2 | amount=$1,200 | IBAN=DE11-9900-1122"),
];
async fn get_invoice(Path(id): Path<u64>, headers: HeaderMap) -> Result<&'static str, StatusCode> {
    let session = headers.get("x-session").and_then(|val| val.to_str().ok());
    if !matches!(session, Some("sess-tenant-1" | "sess-tenant-2")) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    // ثغرة IDOR: البحث برقم الفاتورة فقط دون التحقق من tenant_id الخاص بالجلسة!
    INVOICES.iter().find(|&&(inv_id, _, _)| inv_id == id).map(|&(_, _, body)| body)
        .ok_or(StatusCode::NOT_FOUND)
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/invoices/{id}", get(get_invoice));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

اكتفاء المعالج بفحص «هل الجلسة صالحة؟» دون حفظ هوية المستأجر يمكّن أي مستخدم مسجّل من استخراج فواتير جميع المنظمات الأخرى بتغيير رقم واحد في الرابط.

### الاستغلال الفعلي (`curl`)

يمتلك مهاجم جلسة شرعية للمستأجر `#2` (`sess-tenant-2`)، فيطلب الفاتورة `101` (التابعة للمستأجر `#1`) ويسرق بياناتها البنكية والمالية السرية بـ `200 OK`:

```bash
# مستأجر #2 يسرق فاتورة مستأجر #1 (ثغرة IDOR / BOLA):
curl -i -H "x-session: sess-tenant-2" http://127.0.0.1:3000/invoices/101
# HTTP/1.1 200 OK
# invoice #101 | tenant=1 | amount=$48,500 | IBAN=DE89-3704-0044
```

### الشرح الجذري والإصلاح المعماري في `Axum`

نجح الهجوم لأن الخادم فحص **المصادقة فقط** وأهمل **عزل المستأجر** (`tenant_id`). نشتق الآن `tenant_id` مباشرةً من الجلسة، ونقيّد الاسترجاع بزوج `(invoice_id, tenant_id)`، وعند عدم التطابق نعيد **`404 Not Found`** (لا `403`!) لمنع **كاشف الوجود (`Existence Oracle`)**:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, extract::Path, http::{HeaderMap, StatusCode}, routing::get};

const INVOICES: &[(u64, u64, &str)] = &[
    (101, 1, "invoice #101 | tenant=1 | amount=$48,500 | IBAN=DE89-3704-0044"),
    (202, 2, "invoice #202 | tenant=2 | amount=$1,200 | IBAN=DE11-9900-1122"),
];

async fn get_invoice(Path(id): Path<u64>, headers: HeaderMap) -> Result<&'static str, StatusCode> {
    let tenant_id = match headers.get("x-session").and_then(|val| val.to_str().ok()) {
        Some("sess-tenant-1") => 1u64,
        Some("sess-tenant-2") => 2u64,
        _ => return Err(StatusCode::UNAUTHORIZED),
    };
    INVOICES.iter().find(|&&(inv_id, owner, _)| inv_id == id && owner == tenant_id)
        .map(|&(_, _, body)| body)
        .ok_or(StatusCode::NOT_FOUND)
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/invoices/{id}", get(get_invoice));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

توحيد الاستجابة على `404 Not Found` سواء لم تكن الفاتورة موجودة أو كانت تخص مستأجرًا آخر يغلق كاشف الوجود ويفرض العزل على كل استرجاع.

### إثبات الصدّ بالطلب نفسه (`curl`)

نرسل **نفس** طلب المهاجم ضد الخادم المُصلَح، فيُرفض فورًا بـ `404 Not Found` فلا يعرف حتى إن كانت الفاتورة `101` موجودة، بينما يقرأ المستأجر `#1` فاتورته بنجاح:

```bash
# نفس الهجوم السابق (مستأجر #2 يطلب فاتورة #101) -> مرفوض بـ 404!
curl -i -H "x-session: sess-tenant-2" http://127.0.0.1:3000/invoices/101
# HTTP/1.1 404 Not Found

# مستأجر #1 يقرأ فاتورته الخاصة (#101):
curl -i -H "x-session: sess-tenant-1" http://127.0.0.1:3000/invoices/101
# HTTP/1.1 200 OK
# invoice #101 | tenant=1 | amount=$48,500 | IBAN=DE89-3704-0044
```

---

## 1. رمز القدرة المختوم (`Actor`) ومُصدِر `AuthIssuer::try_new`

تمرير `tenant_id: u64` خامًا إلى دوال التفويض يفتح باب قبول قيمة غير موثوقة من جسم الطلب، كما أن بناء مُصدِر جلسات يعتمد على **مولّد أرقام عشوائية آمن تشفيريًا (`CSPRNG`)** يجب أن يكون قابلًا للفشل (`try_new()`).

`Actor` مثل بطاقة موظف مختومة برقم الشركة والإدارة يصدرها مكتب الأمن وحده؛ لا يستطيع أي موظف كتابة رقم شركة أخرى بقلم رصاص على ورقة بيضاء. **حدّ التشبيه:** إغلاق البناء يحمي داخل التطبيق، أما التحقق من التوقيع أو المخزن فيتم على حدود `HTTP`.

**صياغة Rust قبل استخدامها — `const fn`:** كتابة `const fn` قبل تعريف دالة تعني أن Rust تستطيع تقييمها أثناء الترجمة نفسها (ووقت التشغيل أيضًا) دون تخصيص ديناميكي، وهو مثالي لقراءة الحقول الثابتة داخل `Actor`.

أولًا، نُغلق حقول **`Actor`** داخل `mod auth` بتعداد دور صريح (`Role::{Member, Admin}`) وبوابة تحقق تفشل مغلقة (`Actor::verify` ترفض أي رمز مجهول ولا تسقط أبدًا افتراضيًا إلى `Role::Member`):

```rust,lib
pub mod auth {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Role {
        Member,
        Admin,
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum AuthError {
        InvalidToken,
    }

    pub struct Actor {
        tenant_id: u64,
        user_id: u64,
        role: Role,
    }

    impl Actor {
        pub fn verify(token: &str) -> Result<Self, AuthError> {
            match token {
                "tok-admin-1" => Ok(Self { tenant_id: 1, user_id: 1, role: Role::Admin }),
                "tok-member-2" => Ok(Self { tenant_id: 1, user_id: 2, role: Role::Member }),
                _ => Err(AuthError::InvalidToken),
            }
        }

        pub const fn ids(&self) -> (u64, u64, Role) {
            (self.tenant_id, self.user_id, self.role)
        }
    }
}
```

إغلاق حقول `Actor` داخل `mod auth` يضمن أن كل قيمة `Actor` في البرنامج مرت عبر بوابة `verify` التي تفشل مغلقة عند أي رمز مجهول.

ولحماية صلاحية الجلسات ضد انتهاء العمر وتغيير حالة الأحرف، نحتاج أيضًا مُصدِر جلسات يفحص التوقيت بدقة عند لحظة الانتهاء.

ثانيًا، ننفّذ **`AuthIssuer::try_new`** بمطابقة حرفية حساسة لحالة الأحرف لرموز الجلسات ومُصدِر الهوية، مع رفض الجلسات المنتهية عند اللحظة الحدية (`now_unix >= expires_at`) بفشل مغلق:

```rust
use std::collections::HashMap;

#[derive(Debug, PartialEq, Eq)]
enum SessionLookupError {
    UnknownToken,
    SessionExpired,
}

struct SessionEntry {
    tenant_id: u64,
    user_id: u64,
    expires_at_unix: u64,
}

struct AuthIssuer {
    sessions: HashMap<&'static str, SessionEntry>,
}

impl AuthIssuer {
    fn try_new() -> Result<Self, SessionLookupError> {
        Ok(Self { sessions: HashMap::new() })
    }

    fn register(
        &mut self,
        token: &'static str,
        tenant_id: u64,
        user_id: u64,
        expires_at_unix: u64,
    ) {
        self.sessions.insert(token, SessionEntry { tenant_id, user_id, expires_at_unix });
    }

    fn verify_at(&self, token: &str, now_unix: u64) -> Result<(u64, u64), SessionLookupError> {
        let entry = self.sessions.get(token).ok_or(SessionLookupError::UnknownToken)?;
        if now_unix < entry.expires_at_unix {
            Ok((entry.tenant_id, entry.user_id))
        } else {
            Err(SessionLookupError::SessionExpired)
        }
    }
}

let mut issuer = AuthIssuer::try_new().expect("issuer init");
issuer.register("tok-u10", 1, 10, 1_060);
issuer.register("tok-u11", 1, 11, 2_000);
assert_eq!(issuer.verify_at("tok-u10", 1_060), Err(SessionLookupError::SessionExpired));
assert_eq!(issuer.verify_at("tok-u11", 1_060), Ok((1, 11)));
assert_eq!(issuer.verify_at("TOK-U11", 1_060), Err(SessionLookupError::UnknownToken));
```

القيد الصارم `now_unix < entry.expires_at_unix` يرفض الجلسة عند لحظة الانتهاء نفسها (`1_060`).

كما ترفض المطابقة الحرفية في `HashMap` أي تغيير في حالة الأحرف (`TOK-U11`) دون تطبيع صامت.

وعندما نحصّن `Actor` بإخفاء حقوله، يتكفّل مترجم Rust نفسه بمنع تزوير الهوية في الشيفرة المستدعية.

### خطأ قريب (`Near-Miss`): محاولة تزوير `Actor` بحقوله مباشرة من خارج الوحدة

لو حاول مستدعٍ خارج وحدة `mod auth` إنشاء `Actor` مزوَّر مباشرةً، يمنعه مترجم Rust بخطأ **`E0451`** لأن حقول `Actor` خاصة:

```rust
// ❌ محاولة تزوير Actor من خارج الوحدة مباشرةً دون AuthIssuer!
mod auth {
    pub struct Actor {
        tenant_id: u64,
        user_id: u64,
    }
}

let _forged = auth::Actor { tenant_id: 1, user_id: 99 }; // E0451: field `tenant_id` is private
```

إخفاء حقول `Actor` وختم `SessionVerifier` يجعلان الطريق الوحيد لامتلاك `Actor` هو التحقق الفعلي من جلسة مسجّلة (كما في الاسم المستعار المباشر `pub type AuthIssuer = SessionAuthIssuer<AccessSessionAdapter>;` فوق `session_primitives` داخل [`src/access.rs`](../examples/level-06-web-security/src/access.rs) دون هيكل تغليف مكرّر).

## 2. مثال عملي: عزل المستأجر والمالك معًا (`TenantScoped<T>`) ومدة الحياة `'a`

استرجاع فاتورة من مصفوفة عامة دون تغليفها بـ `TenantScoped<T>`، أو الاكتفاء بفحص `tenant_id` دون ربط المورد بـ `owner_id`، يترك ثغرة **تصعيد أفقي (`IDOR` / `BOLA`)** تمكّن مستخدمًا عاديًا من قراءة فواتير زميله داخل المستأجر نفسه.

`TenantScoped<T>` مثل خزنة أمانات في فندق لا تُفتح إلا ببطاقة تطابق رقم الطابق (`tenant_id`) ورقم الغرفة (`owner_id`) معًا — أو ببطاقة مدير الطابق نفسه (`Role::Admin`) دون أن تفتح خزائن أي طابق آخر. **حدّ التشبيه:** في قاعدة البيانات نُردف هذا العزل بسياسة **أمن مستوى الصفوف في PostgreSQL (`RLS` — Row-Level Security)**.

نوحّد هنا `Actor` و`AuthIssuer` المختوم وغلاف **`TenantScoped<T>`** في وحدة واحدة: يفرض الباني `TenantScoped::new(tenant_id, owner_id, inner)` ربط المورد بالمستأجر والمالك منذ لحظة إنشائه، وتفرّق `access` بدقة بين `AccessError::CrossTenantDenied` (اختلاف المستأجر) و`AccessError::Forbidden` (نفس المستأجر لكن الفاعل ليس المالك ولا `Role::Admin`):

```rust,lib
pub mod tenant_vault {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Role {
        Member,
        Admin,
    }

    pub struct Actor {
        tenant_id: u64,
        user_id: u64,
        role: Role,
    }

    impl Actor {
        pub const fn role(&self) -> Role {
            self.role
        }
    }

    pub struct AuthIssuer(());
    pub const ISSUER: AuthIssuer = AuthIssuer(());
    impl AuthIssuer {
        pub fn verify(&self, token: &str) -> Option<Actor> {
            match token {
                "tok-admin-1" => Some(Actor { tenant_id: 1, user_id: 1, role: Role::Admin }),
                "tok-member-1" => Some(Actor { tenant_id: 1, user_id: 10, role: Role::Member }),
                _ => None,
            }
        }
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum AccessError {
        CrossTenantDenied,
        Forbidden,
    }
    pub struct TenantScoped<T> {
        tenant_id: u64,
        owner_id: u64,
        inner: T,
    }
    impl<T> TenantScoped<T> {
        pub fn new(tenant_id: u64, owner_id: u64, inner: T) -> Self {
            Self { tenant_id, owner_id, inner }
        }
        pub fn access(&self, actor: &Actor) -> Result<&T, AccessError> {
            if actor.tenant_id != self.tenant_id {
                return Err(AccessError::CrossTenantDenied);
            }
            if actor.user_id == self.owner_id || actor.role == Role::Admin {
                Ok(&self.inner)
            } else {
                Err(AccessError::Forbidden)
            }
        }
    }
}
```

الآن نطبّق معامل **مدة الحياة `'a`** في `fetch_invoice<'a>` مع الحزمة المرجعية بحيث يمرّ كل سجل إلزاميًا عبر `scoped.access(actor)` قبل فحص المالك أو دور المدير، وبصفر نسخ للبيانات:

```rust
// [خارجي: يتطلب level_06_web_security]
use level_06_web_security::access::{Actor, Role, TenantScoped};

struct Invoice {
    id: u64,
    owner_id: u64,
    memo: &'static str,
}

fn fetch_invoice<'a>(
    invoices: &'a [TenantScoped<Invoice>],
    actor: &Actor,
    invoice_id: u64,
) -> Option<&'a Invoice> {
    invoices.iter().filter_map(|scoped| scoped.access(actor).ok()).find(|inv| {
        inv.id == invoice_id && (inv.owner_id == actor.user_id() || actor.role() == Role::Admin)
    })
}
```

عزل المستأجر عبر `scoped.access(actor)` يقع **قبل** فحص `Role::Admin`، فلا يستطيع حتى مدير المستأجر `#1` قراءة فاتورة تخص المستأجر `#2`، ويضمن معامل مدة الحياة `'a` ارتباط المرجع المعاد بـ `invoices` دون نسخ.

## 3. منع الإسناد الجماعي (`Mass Assignment`) عبر `#[serde(deny_unknown_fields)]`

فكّ تسلسل `JSON` القادم من العميل مباشرةً إلى نموذج قاعدة البيانات (`UserModel`) يتيح للمهاجم حقن `{"role":"admin","tenant_id":1}` لتصعيد صلاحياته (**`Mass Assignment`**).

كائن النقل (`DTO`) مع `#[serde(deny_unknown_fields)]` مثل استمارة بنكية مطبوعة بخانتين فقط؛ إذا كتب العميل سطرًا إضافيًا بقلمه يقول «اجعلني مديرًا»، يرفض الموظف الاستمارة بالكامل (`422`). **حدّ التشبيه:** قد يكسر رفض الحقول المجهولة التوافق مع عملاء قدامى إن لم تُدر النسخ بعناية:

```rust
// [خارجي: يتطلب axum و serde]
use axum::{Json, http::StatusCode};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateProfileRequest {
    display_name: String,
    bio: Option<String>,
}

async fn update_profile(Json(request): Json<UpdateProfileRequest>) -> StatusCode {
    let _ = (request.display_name, request.bio);
    StatusCode::NO_CONTENT
}
```

رفض الحقول غير المصرَّح بها أثناء التحليل نفسه يمنع تسرّب حقول الصلاحيات إلى أي مسار تحديث.

## 4. استخراج هوية `Actor` تلقائيًا عبر `FromRequestParts` في `Axum`

تكرار كود قراءة ترويسة `Authorization` والتحقق من انتهاء الجلسة داخل كل معالج يدويًا يؤدي حتمًا إلى نسيانها في أحد المسارات الحساسة.

مستخرج `FromRequestParts` مثل بوابة أمن إلكترونية على مدخل المبنى: لا يدخل أي زائر إلى أي مكتب (`handler`) إلا بعد أن تمرّ بطاقته عبر القارئ تلقائيًا. **حدّ التشبيه:** يجب أن يفشل المستخرج مغلقًا (`401`) حتى عند خلل ساعة النظام (`SystemTime`).

تستخرج الدالة التالية رمز `Bearer` وتصادق `Actor` بـ `authenticate_at` (وتجد تطبيق `FromRequestParts<Arc<AuthIssuer>>` الكامل في الملحق):

```rust
// [خارجي: يتطلب axum و level_06_web_security]
use axum::http::{HeaderMap, StatusCode, header};
use level_06_web_security::access::{Actor, AuthIssuer};
use std::time::{SystemTime, UNIX_EPOCH};

fn extract_actor(headers: &HeaderMap, issuer: &AuthIssuer) -> Result<Actor, StatusCode> {
    let token = headers.get(header::AUTHORIZATION)
        .and_then(|val| val.to_str().ok())
        .and_then(|val| val.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)
        .map_err(|_| StatusCode::UNAUTHORIZED)?.as_secs();
    Actor::authenticate_at(token, issuer, now).map_err(|_| StatusCode::UNAUTHORIZED)
}
```

تحويل أي خلل في الترويسة أو ساعة النظام أو التوقيع إلى `401 Unauthorized` يضمن فشلًا مغلقًا موحّدًا قبل دخول منطق العمل.

### خطأ قريب (`Near-Miss`): كشف الأسرار تلقائيًا عبر `#[derive(Debug)]`

عندما لا يطبّق `Redacted<T>` سمة `Debug`، يرفض المترجم تلقائيًا اشتقاق `#[derive(Debug)]` لأي هيكل يحتوي سرًا بخطأ **`E0277`**:

```rust
// ❌ اشتقاق Debug لنوع يحتوي Redacted<String> يُرفض وقت الترجمة (E0277)
struct Redacted<T>(T); // لا يطبّق Debug تلقائيًا — يمنع طباعة السر عرضيًا!

#[derive(Debug)]
struct AuthConfig {
    db_password: Redacted<String>, // خطأ ترجمة E0277: doesn't implement `Debug`
}

let config = AuthConfig { db_password: Redacted("s3cr3t!".to_string()) };
println!("{config:?}");
```

عدم اشتقاق `Debug` (أو تطبيقه يدويًا لإرجاع `"[REDACTED]"` كما في [الدرس 6.1](01-authentication-identity-and-ato.md)) يجبر المترجم على منع طباعة الأسرار عرضيًا في السجلات.

## 5. كشف حقن صيغ الجداول (`CSV`/`TSV Formula Injection`)

تصدير خلية تبدأ بـ `=` أو `+` أو `-` أو `@` — ولو سُبقت بمحرف خفي مثل **علامة ترتيب البايتات (`BOM`)** أو **المسافة صفرية العرض (`ZWSP`)** أو حُقنت بعد `\t`/`\n` — يجعل Excel وLibreOffice ينفّذانها كصيغة خطرة.

المحرف الخفي قبل `=` يشبه كتابة صيغة بحبر شفاف في بداية الخانة، بينما حقن `\t` أو `\n` في وسط الخلية يشبه تمزيق جدار الخانة لفتح خانة جديدة تبدأ بصيغة خبيثة؛ الفاحص الذي ينظر لأول حرف فقط يرى `"ok"` الآمنة ويغفل عن الخلية المحقونة بعدها. **حدّ التشبيه:** في الإنتاج نرفض أو نُعقّم فواصل التحكم أولًا ثم نضيف بادئة `'` ونترك اقتباس `RFC 4180` لمكتبة `csv`:

```rust,lib
#[derive(Debug, PartialEq, Eq)]
pub enum CellRisk {
    Safe,
    ControlBreakout(char),
    FormulaPrefix(char),
}

fn is_invisible_prefix(ch: char) -> bool {
    ch.is_whitespace()
        || ch.is_control()
        || matches!(ch, '\u{00AD}' | '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{FEFF}')
}

pub fn classify_tsv_cell(raw_cell: &str) -> CellRisk {
    if let Some(control_char) = raw_cell.chars().find(|&ch| matches!(ch, '\t' | '\r' | '\n')) {
        return CellRisk::ControlBreakout(control_char);
    }
    let first_visible = raw_cell.trim_start_matches(is_invisible_prefix).chars().next();
    match first_visible {
        Some(prefix @ ('=' | '+' | '-' | '@')) => CellRisk::FormulaPrefix(prefix),
        _ => CellRisk::Safe,
    }
}
```

فحص السلسلة كاملةً عبر `.chars().find(...)` أولًا يلتقط محاولات كسر الخلية من المنتصف (`"ok\t=CMD|x"`) قبل إزالة المحارف الخفية وفحص البادئة الظاهرة.

## 6. بنية `JPEG` الثنائية وتجريد البيانات الوصفية وإحداثيات الموقع (`EXIF`/`GPS`) قبل النشر

صور الهواتف الذكية تحمل إحداثيات `GPS` داخل مقطع `APP1/EXIF` (`0xFF 0xE1`)، وإزالتها بسذاجة تفسد بيانات المسح بعد `SOS` (`0xFF 0xDA`) حيث تُهرَّب كل `0xFF` بـ `0xFF 0x00` وتظهر علامات `RST0..=RST7`.

ملف `JPEG` يشبه قطار شحن بعربات مرقَّمة؛ عربة `APP1` تحمل عنوان منزلك (`GPS`)، فنفصل تلك العربة فقط مع ترك عربة البكسلات (`SOS`) سليمة. **حدّ التشبيه:** في الإنتاج نُعيد ترميز الصورة عبر حزمة `image` لتدمير `EXIF` و**الملفات متعددة الصيغ (`Polyglot` — ملف يجمع صيغة صورة وشيفرة قابلة للتنفيذ)** معًا:

```rust
#[derive(Debug, PartialEq, Eq)]
enum JpegScanError {
    TruncatedScanData,
    MissingMarkerAfterSos,
}

fn scan_jpeg_entropy(jpeg_bytes: &[u8], mut cursor: usize) -> Result<usize, JpegScanError> {
    while let Some(&byte) = jpeg_bytes.get(cursor) {
        if byte == 0xFF {
            let marker_start = cursor;
            cursor += jpeg_bytes[cursor..].iter().take_while(|&&fill| fill == 0xFF).count();
            let next_byte = *jpeg_bytes.get(cursor).ok_or(JpegScanError::TruncatedScanData)?;
            if next_byte != 0x00 && !(0xD0..=0xD7).contains(&next_byte) {
                return Ok(marker_start);
            }
        }
        cursor += 1;
    }
    Err(JpegScanError::MissingMarkerAfterSos)
}

let sample_scan = [0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56, 0xFF, 0xD9];
assert_eq!(scan_jpeg_entropy(&sample_scan, 0), Ok(7));
```

تجاهل بايتات الحشو `0xFF 0x00` وعلامات إعادة الضبط `RST0..=RST7` يمنع إنهاء المسح مبكرًا، بينما يفشل الوصول لنهاية الملف بلا علامة تالية بفشل مغلق.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نعيد `404 Not Found` بدل `403 Forbidden` عند رفض `CrossTenantDenied`؟** إرجاع `403` يخبر المهاجم أن الفاتورة `102` موجودة وتخص عميلًا آخر (**Existence Oracle**)، بينما إرجاع `404` موحّد (مع تسجيل حدث `CrossTenantDenied` داخليًا في **نظام إدارة معلومات وأحداث الأمن `SIEM`**) يُحبط تعداد المعرّفات.
- **لماذا لا يكفي `UUIDv4` وحده لمنع `IDOR`؟** يمنع `UUIDv4` التخمين، لكنه لا يمنع `IDOR` إذا تسرب الرابط عبر `Referer` أو سجل مشترك؛ فالتفويض الخادمي إلزامي دائمًا.
- **متى يتوقف `#[serde(deny_unknown_fields)]`؟** قد يكسر التوافق الأمامي مع عملاء قدامى يرسلون حقولًا مهجورة؛ عندها استخدم DTO مخصّصًا بأضيق مجموعة حقول مسموحة.

## خطأ شائع

> **الخطأ:** وضع طبقة المصادقة في `Axum` قبل إضافة المسارات الحساسة (فتُستثنى المسارات الجديدة منها!)، أو إرجاع `SELECT * FROM users` مباشرة إلى `Json(user)` فتتسرب `password_hash`.
> **التصحيح:** أضف `Router::layer` **بعد** تسجيل المسارات المحمية، وأعد DTO عامًا مصغّرًا بأعمدة صريحة فقط، وألزم كل استعلام بوسيط `tenant_id` من `Actor`.

## توقّع النتيجة

ما مخرج فحص المسار التالي ضد الملفات المخفية (مثل `.git` و`.env`) والأرشيفات الاحتياطية؟

```rust
fn is_public_asset_allowed(relative_path: &str) -> bool {
    let blocked_extensions = [".env", ".zip", ".tar", ".gz", ".iso", ".bak", ".sql"];
    let lower = relative_path.to_ascii_lowercase();
    let has_hidden_segment = lower.split(['/', '\\']).any(|segment| segment.starts_with('.'));
    !has_hidden_segment && !blocked_extensions.iter().any(|ext| lower.ends_with(ext))
}

println!(
    "{} {} {} {} {}",
    is_public_asset_allowed("images/logo.png"),
    is_public_asset_allowed(".git/HEAD"),
    is_public_asset_allowed("static/.env"),
    is_public_asset_allowed(r"static\.git\HEAD"),
    is_public_asset_allowed("downloads/db-backup.tar.gz"),
);
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`true false false false false`**؛ تقسيم المسار على `/` و`\` مع فحص البادئة `.` يمنع تسريب `.git/HEAD` و`.env`، وفحص اللواحق المحظورة يمنع تسريب `db-backup.tar.gz` — مع تذكّر أن الدفاع الأساسي هو عدم وضع هذه الملفات في مجلد النشر العام أصلًا.

</details>

## تحدي

1. اكتب نوعًا مقيدًا `PageLimit` (Newtype فوق `usize`) يرفض القيمة `0` ويحصر القيمة القصوى بـ `50` لمنع كشف جميع المستخدمين (`Unbounded Pagination`).
2. طبّق مجرّد `strip_jpeg_app1_segments(data: &[u8]) -> Result<Vec<u8>, InjectionError>` بالضوابط التالية:
   - تحقّق من بداية الصورة `SOI` (`0xFF 0xD8`)، وتجاوز بايتات الحشو `0xFF`، وادعم العلامات المستقلة (`TEM` `0x01` و`RST0..=RST7` `0xD0..=0xD7`).
   - اعبر بيانات المسح بعد `SOS` (`0xFF 0xDA`) مع حشو `0xFF 0x00`، وأسقط مقاطع `APP1/EXIF` (`0xE1`) حتى نهاية الصورة `EOI` (`0xFF 0xD9`) مع رفض أي بايتات زائدة بعدها.

<details><summary>الحل المقترح</summary>

```rust
#[derive(Debug, PartialEq, Eq)]
enum PageLimitError {
    ZeroNotAllowed,
}

#[derive(Debug, PartialEq, Eq)]
struct PageLimit(usize);

impl PageLimit {
    const MAX: usize = 50;
    fn try_new(requested_limit: usize) -> Result<Self, PageLimitError> {
        if requested_limit == 0 {
            return Err(PageLimitError::ZeroNotAllowed);
        }
        Ok(Self(requested_limit.min(Self::MAX)))
    }
    fn value(&self) -> usize {
        self.0
    }
}

assert_eq!(PageLimit::try_new(0), Err(PageLimitError::ZeroNotAllowed));
assert_eq!(PageLimit::try_new(10_000).unwrap().value(), 50);
println!("PageLimit verified");
// PageLimit verified
```

إخفاء الحقل وتقليص الحدّ الأعلى داخل `try_new` يمنعان تمرير طلب غير مقيّد إلى قاعدة البيانات، وتجد مُجرّد `strip_jpeg_app1_segments` الكامل في القسم 3 من **الملحق** أدناه.

</details>

## ملحق: التحصين المتقدّم لعزل المستأجرين وحماية البيانات (Production Hardening Appendix)

بعد إتقان عزل `Actor`/`TenantScoped<T>` وDTO الصارم أعلاه، يجمع هذا الملحق البنية الموحدة لـ `SessionVerifier` ومستخرج `FromRequestParts` وضوابط حماية الملفات والتصديرات في الإنتاج:

### 1. التنفيذ الموحد لـ `SessionVerifier` المختوم وعزل `fetch_invoice`

نوحّد هنا السمة المختومة **`SessionVerifier: sealed::Sealed`** والمُصدِر المغلق `StaticIssuer(())` مع `Actor` وتعداد `Role::{Member, Admin}` وبوابة `fetch_invoice` التي تعزل المستأجر أولًا ثم تفحص الملكية أو `is_admin()`:

```rust,lib
pub mod access_control {
    mod sealed {
        pub trait Sealed {}
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub enum Role {
        Member,
        Admin,
    }

    pub struct Actor {
        tenant_id: u64,
        user_id: u64,
        role: Role,
    }

    impl Actor {
        pub const fn is_admin(&self) -> bool {
            matches!(self.role, Role::Admin)
        }
    }

    pub struct StaticIssuer(());
    pub const ISSUER: StaticIssuer = StaticIssuer(());
    impl sealed::Sealed for StaticIssuer {}

    pub trait SessionVerifier: sealed::Sealed {
        fn verify(&self, token: &str) -> Option<Actor>;
    }

    impl SessionVerifier for StaticIssuer {
        fn verify(&self, token: &str) -> Option<Actor> {
            match token {
                "tok-admin" => Some(Actor { tenant_id: 1, user_id: 1, role: Role::Admin }),
                "tok-member" => Some(Actor { tenant_id: 1, user_id: 10, role: Role::Member }),
                _ => None,
            }
        }
    }

    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct InvoiceRecord {
        pub tenant_id: u64,
        pub invoice_id: u64,
        pub owner_id: u64,
    }

    pub fn fetch_invoice(
        records: &[InvoiceRecord],
        actor: &Actor,
        target_invoice_id: u64,
    ) -> Option<InvoiceRecord> {
        records.iter().copied().find(|record| {
            record.tenant_id == actor.tenant_id
                && record.invoice_id == target_invoice_id
                && (record.owner_id == actor.user_id || actor.is_admin())
        })
    }
}
```

تجمع الوحدة السابقة بين ختم المُصدِر (`StaticIssuer(())`) وبين عزل المستأجر (`record.tenant_id == actor.tenant_id`) قبل فحص المالك أو `is_admin()`.

للتنفيذ المرجعي الكامل راجع [`examples/level-06-web-security/src/access.rs`](../examples/level-06-web-security/src/access.rs) وشغّل `cargo test --manifest-path examples/Cargo.toml --locked -p level-06-web-security access`.

### 2. مستخرج `FromRequestParts<Arc<AuthIssuer>>` الكامل في `Axum`

يربط هذا المستخرج ترويسة `Authorization: Bearer` مباشرةً بحالة `AuthIssuer` قبل دخول أي معالج، فيتحول نسيان المصادقة إلى أمر مستحيل هيكليًا:

```rust
// [خارجي: يتطلب axum و level_06_web_security]
use axum::{extract::FromRequestParts, http::{StatusCode, header, request::Parts}};
use level_06_web_security::access::{Actor, AuthIssuer};
use std::{sync::Arc, time::{SystemTime, UNIX_EPOCH}};

struct AuthenticatedUser {
    actor: Actor,
}

impl FromRequestParts<Arc<AuthIssuer>> for AuthenticatedUser {
    type Rejection = StatusCode;

    async fn from_request_parts(
        parts: &mut Parts,
        issuer_state: &Arc<AuthIssuer>,
    ) -> Result<Self, StatusCode> {
        let token = parts.headers.get(header::AUTHORIZATION)
            .and_then(|val| val.to_str().ok())
            .and_then(|val| val.strip_prefix("Bearer "))
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)
            .map_err(|_| StatusCode::UNAUTHORIZED)?.as_secs();
        let actor = Actor::authenticate_at(token, issuer_state.as_ref(), now)
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        Ok(Self { actor })
    }
}
```

استخدام `FromRequestParts` يزيل احتمال نسيان المصادقة يدويًا في أي معالج جديد يطلب `AuthenticatedUser`.

### 3. منع تسريب الأسرار والملفات الاحتياطية وبيانات `EXIF` الجغرافية

- **تصديرات آمنة وحدود الفحص المعجمي:** بثّ الملفات بعد التحقق من `owner_id` و`tenant_id` مع سقف ترقيم (`limit.min(50)`)؛ وضد الروابط الرمزية وسباق وقت الفحص إلى وقت الاستخدام (`TOCTOU`) اعتمد على **`openat2(RESOLVE_BENEATH)`** أو حزمة **`cap-std`**.
- **الأسرار والملفات النقطية:** أعد استخدام الغلاف القانوني [`Secret`](../examples/secret-primitives/src/wrappers.rs) من [`secret-primitives`](../examples/secret-primitives/src/lib.rs) بدل إعادة تعريف نسخة محلية في كل وحدة — لأن توحيد `ZeroizeOnDrop` وحجب `Debug`/`Display` ومنع `==` في حزمة واحدة يمنع انحراف ضمانات التصفير عبر التمارين والخدمات — وافصل دليل الملفات العامة (`ServeDir::new("./public")`) عن `.env` و`/.git/`.
- **التنفيذ المرجعي لتجريد `EXIF`:** نفوّض تجريد `APP1/EXIF` الكامل إلى [`strip_jpeg_exif_metadata`](../examples/level-06-web-security/src/injection/jpeg.rs) الذي يتحقق من علامة بداية الصورة وجميع المقاطع والأبعاد ونهاية الصورة في تمريرة أولى دون حجز ذاكرة للمدخلات المرفوضة، ويحافظ على بيانات المسح وحشو `0xFF 0x00` وعلامات `RST0..=RST7` ويرفض البايتات الزائدة بعد النهاية (`0xD9`):

```rust
// [خارجي: يتطلب level_06_web_security]
use level_06_web_security::injection::{
    InjectionError, has_jpeg_exif_metadata, strip_jpeg_exif_metadata,
};

fn strip_jpeg_app1_segments(jpeg_bytes: &[u8]) -> Result<Vec<u8>, InjectionError> {
    strip_jpeg_exif_metadata(jpeg_bytes)
}

#[test]
fn strip_exif_preserves_sos_and_rejects_trailing() {
    let sample_jpeg = [
        0xFF, 0xD8, 0xFF, 0xE1, 0, 10, b'E', b'x', b'i', b'f', 0, 0, 1, 2, 0xFF, 0xC0, 0, 8, 8, 0,
        1, 0, 1, 0, 0xFF, 0xDA, 0, 4, 0, 0, 0x12, 0xFF, 0x00, 0xFF, 0xD0, 0xFF, 0xD9,
    ];
    let stripped = strip_jpeg_app1_segments(&sample_jpeg).unwrap();
    assert_eq!(has_jpeg_exif_metadata(&sample_jpeg), Ok(true));
    assert_eq!(has_jpeg_exif_metadata(&stripped), Ok(false));
    assert!(stripped.ends_with(&[0xFF, 0xD9]));
    assert!(strip_jpeg_app1_segments(&[0xFF, 0xD8, 0xFF, 0xD9, 0x41]).is_err());
}
```

للتنفيذ الإنتاجي الكامل والاختبارات راجع [`examples/level-06-web-security/src/injection/jpeg.rs`](../examples/level-06-web-security/src/injection/jpeg.rs) وشغّل `cargo test --manifest-path examples/Cargo.toml --locked -p level-06-web-security`.

كما تضبط [`examples/level-06-web-security/src/injection.rs`](../examples/level-06-web-security/src/injection.rs) سقف الأبعاد `MAX_IMAGE_DIMENSION`، وتضبط [`examples/level-06-web-security/src/access.rs`](../examples/level-06-web-security/src/access.rs) حدود الترقيم والجلسات المخزَّنة عبر `PageRequest` و`StoredActorSession` و`MAX_PAGE_SIZE`.

### 4. خريطة ثغرات التفويض (`IDOR`، `BOLA`، `BFLA` ومنطق العمل)

| الفئة | آلية الهجوم | الدفاع المعماري في Rust |
| --- | --- | --- |
| **`IDOR` / `BOLA`** | تعديل معرّف المورد (`/invoices/102`) للوصول لبيانات غيرك أو الاستيلاء على حساب (`IDOR → ATO`) | استخراج `Actor` عبر `Actor::authenticate_at` وتقييد الاستعلام بـ `WHERE id = $1 AND tenant_id = $2 AND owner_id = $3` |
| **`BFLA`** (تفويض مستوى الدالة) | استدعاء مستخدم عادي لوظيفة إدارية (`DELETE /api/admin/users/7`) | فرض التحكّم بالوصول المعتمد على الأدوار (`RBAC`) والسمات (`ABAC`) والعلاقات (`ReBAC`) برفض افتراضي — راجع [6.2ب](02b-rbac-abac-rebac-and-policy-engines.md) |
| **ترتيب الوسطاء (`Middleware`)** | الوصول لـ `/admin` بسبب إضافة طبقة المصادقة قبل المسارات الإدارية | تجميع المسارات في `Router::new().nest("/admin", admin_routes.layer(require_admin))` لأن `layer` تغطي المسارات السابقة لها فقط |
| **عزل المستأجرين (`Multi-Tenant`)** | تسريب بيانات منظمة أخرى عند نسيان فلتر `tenant_id` | تفعيل **PostgreSQL `RLS`** مع `SET LOCAL app.tenant_id` + `TenantScoped<T>` + إرجاع `404 Not Found` خارجيًا |
| **منطق العمل (`Business Logic`)** | تمرير كمية سالبة (`qty = -5`) أو تكرار قسيمة خصم | استخدام أنواع نطاق مقيدة (`NonZeroU64`, `PositiveAmount::try_from`) ترفض الصفر والسالب والفيضان |

### 5. أنماط الفشل الإنتاجية في عزل المستأجرين (`PostgreSQL RLS` ومجمّعات الاتصالات)

| نمط الفشل في الإنتاج | سبب تسرّب البيانات بين المستأجرين | الثابت الهندسي المعتمد |
| --- | --- | --- |
| **اتصال مجمّع يحتفظ بـ `app.tenant_id` سابق** | استخدام `SET app.tenant_id = ...` على مستوى الجلسة داخل مجمّع اتصالات (`sqlx::PgPool` / `PgBouncer`) فيرث الطلب التالي هوية مستأجر آخر | استخدام **`SET LOCAL app.tenant_id`** داخل معاملة صريحة (`BEGIN ... COMMIT`) فقط حتى تُصفَّر تلقائيًا عند إغلاق المعاملة |
| **تجاوز `RLS` بصمت لمالك الجدول** | دور التطبيق هو مالك الجدول أو يحمل صلاحية `BYPASSRLS` فتتجاهل PostgreSQL سياسات العزل دون أي خطأ | فصل دور الهجرة (`migrations`) عن دور التشغيل، وتطبيق **`ALTER TABLE ... FORCE ROW LEVEL SECURITY`** مع `NOBYPASSRLS` |
| **تسرّب بيانات المستأجر في عمليات الدفعات والتقارير (`Batch / Export`)** | فحص ملكية المعرّف الأول في مصفوفة `ids: Vec<u64>` أو تنفيذ استعلام تقارير خلفي دون تمرير `Actor` | إلزام شرط `WHERE tenant_id = $1 AND id = ANY($2)` على مستوى الاستعلام وبوابة `TenantScoped<T>` لكل مهمة خلفية |
| **تنفيذ ملفات مرفوعة على نفس النطاق (`Same-Origin Download`)** | تقديم ملفات المستخدمين من `app.example.com/files/...` يتيح تنفيذ `HTML`/`SVG` ضمن أصل التطبيق وسرقة ملفات تعريف الارتباط | تقديم التنزيلات من نطاق معزول (`downloads-usercontent.example`) مع `Content-Disposition: attachment` و`X-Content-Type-Options: nosniff` |

---

- اربط كل استعلام وكل عملية حساسة بـ **`tenant_id` و`user_id` المستخرَجين من الجلسة الموثَّقة (`Actor`)** لا من جسم الطلب، وفعل **PostgreSQL `RLS`** وأعد `404 Not Found` لمنع `Existence Oracle`.
- افصل **DTOs** الطلبات والاستجابات بـ **`#[serde(deny_unknown_fields)]`** وأنواع نطاق مقيدة (`NonZeroU64`, `PageLimit`) لمنع `Mass Assignment` وثغرات منطق العمل وكشف جميع المستخدمين.
- غلّف كل سرّ في **`Redacted<T>`** يحجب `Debug`/`Display`، اعزل ملفات النشر عن `.env` و`/.git/`، عقّم خلايا `CSV`/`TSV` ضد حقن الصيغ، وجرّد بيانات `EXIF/GPS` عند رفع الصور.

**المصادر:** [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)، [OWASP IDOR Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html)، [PortSwigger Access Control & Business Logic Labs](https://portswigger.net/web-security/access-control)، [Serde Container Attributes (`deny_unknown_fields`)](https://serde.rs/container-attrs.html)، [`docs.rs/secrecy`](https://docs.rs/secrecy/)، [`docs.rs/csv` (RFC 4180)](https://docs.rs/csv/)، [`docs.rs/cap-std` (Capability-Based FS)](https://docs.rs/cap-std/) | **السابق:** [6.1ج استرداد الحسابات والهوية المؤسسية (`Account Recovery`, `ActionTicket<K>` & `Enterprise M2M`)](01c-account-recovery-and-enterprise-identity.md) | **التالي:** [6.2ب نماذج التفويض المتقدّمة ومحرّكات السياسات (`RBAC`، `ABAC`، `ReBAC` & `Policy Engines`)](02b-rbac-abac-rebac-and-policy-engines.md) | **الدليل:** [دليل المستوى](./README.md)
