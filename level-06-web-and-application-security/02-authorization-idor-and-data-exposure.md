# 6.2 التفويض والتحكم بالوصول وتسريب البيانات (`BAC`, `IDOR`, `BOLA` & Data Exposure)

تصدّرت ثغرات **التحكم المعطوب بالوصول (`BAC` — Broken Access Control / `OWASP A01`)** القائمة لأنها لا تنبع من خطأ لغوي بل من نسيان **ربط الملكية وعزل المستأجر (`tenant_id`)** بكل استعلام ومورد. المصادقة تجيب عن «من أنت؟»، بينما التفويض يجيب على كل كائن عن «هل تملك صلاحية فعل هذا على هذا المورد بالتحديد؟».

**خريطة الدرس:** هجوم `IDOR`/`BOLA` عمليًا على خادم `Axum` وإغلاقه بـ `404` ← رمز القدرة المختوم `Actor` ومُصدِر `AuthIssuer::try_new()` ← غلاف `TenantScoped<T>` ومدة الحياة `'a` ← منع `Mass Assignment` ومستخرج `FromRequestParts` ← حجب الأسرار (`Redacted<T>`) ← حقن صيغ `CSV`/`TSV` وخريطة `BOLA`/`BFLA` ← ملحق التحصين المتقدّم لعزل المستأجرين وحماية البيانات.

- **الحزمة المرجعية والمختبر:** راجع `TenantScoped<T>` و`Actor` و`AuthIssuer` وتعقيم `CSV` في [`src/access.rs`](../examples/level-06-web-security/src/access.rs) ضمن [`level-06-web-security`](../examples/level-06-web-security/)، وطبّق التمارين 4–6 (`authorize_tenant_resource`، `Secret<T>`، `sanitize_csv_cell`) في [`src/auth_access.rs`](../exercises/ex-06-web-security/src/auth_access.rs).

## 0. الهجوم أولًا: استغلال `IDOR` عبر المستأجرين ثم إغلاقه في `Axum`

### الخطوة 1 — الخادم المصاب (`Vulnerable Server`)

تخيّل خادم **`Axum`** يسترجع فاتورة على `GET /invoices/{id}`. يتحقق الخادم من وجود جلسة صالحة (`401` عند غيابها)، لكنه **ينسى التحقق من أن `tenant_id` الخاص بالجلسة يطابق مالك الفاتورة `#101`**:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{extract::Path, http::{HeaderMap, StatusCode}, routing::get, Router};
async fn get_invoice(Path(id): Path<u64>, h: HeaderMap) -> Result<&'static str, StatusCode> {
    let sess = h.get("x-session").and_then(|v| v.to_str().ok());
    if !matches!(sess, Some("sess-tenant-1" | "sess-tenant-2")) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if id == 101 { Ok("invoice #101: Q4-Report") } else { Err(StatusCode::NOT_FOUND) }
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/invoices/{id}", get(get_invoice));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

### الخطوة 2 — الاستغلال الفعلي (`curl`)

يمتلك مهاجم جلسة شرعية للمستأجر `#2` (`sess-tenant-2`)، فيغيّر رقم الفاتورة إلى `101` (التابعة للمستأجر `#1`) ويقرأ تقريرها السري بـ `200 OK`:

```bash
# مستأجر #2 يسرق فاتورة مستأجر #1 (ثغرة IDOR / BOLA):
curl -i -H "x-session: sess-tenant-2" http://127.0.0.1:3000/invoices/101
# HTTP/1.1 200 OK
# invoice #101: Q4-Report
```

### الخطوة 3 — الشرح الجذري والإصلاح المعماري في `Axum`

نجح الهجوم لأن الخادم فحص **المصادقة فقط** (هل الجلسة صالحة؟) وأهمل **التفويض وعزل المستأجر** (`tenant_id`). نربط الآن كل استرجاع بـ `tid` المستخرَج من الجلسة، وعند اختلاف المستأجر نعيد **`404 Not Found`** (لا `403`!) لمنع **كاشف الوجود (`Existence Oracle`)**:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{extract::Path, http::{HeaderMap, StatusCode}, routing::get, Router};

async fn get_invoice(Path(id): Path<u64>, h: HeaderMap) -> Result<&'static str, StatusCode> {
    let tid = match h.get("x-session").and_then(|v| v.to_str().ok()) {
        Some("sess-tenant-1") => 1u64,
        Some("sess-tenant-2") => 2u64,
        _ => return Err(StatusCode::UNAUTHORIZED),
    };
    if (id, tid) == (101, 1) { Ok("invoice #101: Q4-Report") } else { Err(StatusCode::NOT_FOUND) }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/invoices/{id}", get(get_invoice));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

### الخطوة 4 — إثبات الصدّ بالطلب نفسه (`curl`)

نرسل **نفس** طلب المهاجم ضد الخادم المُصلَح، فيُرفض فورًا بـ `404 Not Found` فلا يعرف حتى إن كانت الفاتورة `101` موجودة، بينما يقرأ المستأجر `#1` فاتورته بنجاح:

```bash
# نفس الهجوم السابق (مستأجر #2 يطلب فاتورة #101) -> مرفوض بـ 404!
curl -i -H "x-session: sess-tenant-2" http://127.0.0.1:3000/invoices/101
# HTTP/1.1 404 Not Found

# مستأجر #1 يقرأ فاتورته الخاصة (#101):
curl -i -H "x-session: sess-tenant-1" http://127.0.0.1:3000/invoices/101
# HTTP/1.1 200 OK
# invoice #101: Q4-Report
```

رأينا العزل على حدود `HTTP`. الآن لنفرض هذه القواعد داخل نظام الأنواع في Rust بحيث يستحيل على أي مطوّر تزوير `Actor` أو نسيان فحص المستأجر.

---

## مثال عملي: رمز القدرة المختوم (`Actor`) ومُصدِر `AuthIssuer::try_new`

إذا مرّرنا `tenant_id: u64` خامًا إلى دوال التفويض، فقد تقرأ شيفرة أخرى رقمًا غير موثوق من جسم الطلب. كما أن مُصدِر الجلسات الإنتاجي (**`AuthIssuer`**) يولّد مفتاح تعمية من مولّد النظام (`CSPRNG`) الذي قد يفشل، لذلك يُبنى عبر باني قابل للفشل **`AuthIssuer::try_new()`**.

نغلق إذن `Actor` داخل وحدة `mod auth` بحقول خاصة وبسمة مختومة (`mod sealed`) حتى لا يستطيع أي مستدعٍ خارجي تزوير `Actor` أو تنفيذ `SessionVerifier` مزيّف، وتعيد **`Actor::authenticate_at`** النوع **`Result<Self, &'static str>`** برفض مغلق للجلسات المنتهية (`now_unix >= exp`):

```rust
mod auth {
    use std::collections::HashMap;
    mod sealed { pub trait Sealed {} }
    pub trait SessionVerifier: sealed::Sealed {
        fn verify_session_at(&self, tok: &str, now_unix: u64) -> Result<Actor, &'static str>;
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Role { Member, Admin }
    #[derive(Clone, Copy)]
    pub struct Actor { tenant_id: u64, user_id: u64, role: Role }
    impl Actor {
        pub fn authenticate_at<V: SessionVerifier>(
            tok: &str, v: &V, now: u64,
        ) -> Result<Self, &'static str> { v.verify_session_at(tok, now) }
        pub const fn tenant_id(&self) -> u64 { self.tenant_id }
        pub const fn user_id(&self) -> u64 { self.user_id }
        pub const fn role(&self) -> Role { self.role }
    }
    pub struct AuthIssuer { sessions: HashMap<&'static str, (u64, u64, Role, u64)> }
    impl AuthIssuer {
        pub fn try_new() -> Result<Self, &'static str> { Ok(Self { sessions: HashMap::new() }) }
        pub fn register(&mut self, tok: &'static str, tid: u64, uid: u64, role: Role, exp: u64) {
            self.sessions.insert(tok, (tid, uid, role, exp));
        }
    }
    impl sealed::Sealed for AuthIssuer {}
    impl SessionVerifier for AuthIssuer {
        fn verify_session_at(&self, tok: &str, now_unix: u64) -> Result<Actor, &'static str> {
            let &(tenant_id, user_id, role, exp) = self.sessions.get(tok).ok_or("unknown")?;
            (now_unix < exp).then_some(Actor { tenant_id, user_id, role }).ok_or("session expired")
        }
    }
}
let mut issuer = auth::AuthIssuer::try_new().unwrap();
issuer.register("tok-u10", 1, 10, auth::Role::Member, 1_060);
let actor = auth::Actor::authenticate_at("tok-u10", &issuer, 1_059).unwrap();
assert!(actor.role() == auth::Role::Member && actor.role() != auth::Role::Admin);
assert!(auth::Actor::authenticate_at("tok-u10", &issuer, 1_060).is_err());
assert!(auth::Actor::authenticate_at("forged", &issuer, 1_059).is_err());
println!("sealed actor: tenant={} user={}", actor.tenant_id(), actor.user_id());
// sealed actor: tenant=1 user=10
```

### خطأ قريب (`Near-Miss`): محاولة تزوير `Actor` بحقوله مباشرة من خارج الوحدة

ماذا يحدث لو حاول مستدعٍ خارج وحدة `mod auth` إنشاء `Actor` مزوَّر بدور `Admin` مباشرةً؟ يمنعه مترجم Rust بخطأ **`E0451`** لأن حقول `Actor` خاصة:

```rust
mod auth {
    pub struct Actor { tenant_id: u64, user_id: u64 }
}

// ❌ محاولة تزوير Actor من خارج الوحدة مباشرةً دون AuthIssuer!
let _forged = auth::Actor { tenant_id: 1, user_id: 99 }; // E0451: field `tenant_id` is private
```

**لماذا يفشل؟** إخفاء حقول `Actor` وختم `SessionVerifier` يجعلان الطريق الوحيد لامتلاك `Actor` هو التحقق الفعلي من جلسة مسجّلة.

في [`level-06-web-security::access`](../examples/level-06-web-security/src/access.rs)، لا نكرّر شيفرة التعمية ومهلة الصلاحية في كل حزمة؛ بل يغلّف `AuthIssuer` و `SessionVerifier` النظيرَين المشترَكَين **`ttl_store::AuthIssuer`** و **`ttl_store::SessionVerifier`** (ميزة `keyed` في [`examples/ttl-store`](../examples/ttl-store/src/keyed/session.rs) فوق `BlindedSessionRegistry`) مع تحويل `SessionRegistryError` إلى `AccessError`.

---

## 2. عزل المستأجر والمالك معًا (`TenantScoped<T>`) ومدة الحياة `'a`

قبل كتابة دالة الجلب، انتبه إلى معامل **مدة الحياة `'a`** في `fn fetch_invoice<'a>(db: &'a [TenantScoped<Invoice>], ...) -> Option<&'a Invoice>`: إنه يخبر المترجم أن المرجع المعاد `&'a Invoice` مستعار من المصفوفة `db` ولا يمكن أن يعيش بعدها — وبذلك نحصل على استرجاع صفري النسخ (`Zero-Copy`) بأمان كامل للذاكرة.

الآن نغلّف كل سجل داخل **`TenantScoped<T>`** مع `Actor` مختوم داخل الوحدة نفسها بحيث لا يُخرج مرجعًا إلا بعد تطابق المستأجر والمالك (أو `Admin` داخل المستأجر نفسه فقط):

```rust
mod vault {
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Role { Member, Admin }
    pub struct Actor { tenant_id: u64, user_id: u64, role: Role }
    impl Actor {
        pub fn verify_demo(tok: &str) -> Option<Self> {
            match tok {
                "tok-t1-u10" => Some(Self { tenant_id: 1, user_id: 10, role: Role::Member }),
                "tok-t1-adm" => Some(Self { tenant_id: 1, user_id: 1, role: Role::Admin }),
                _ => None,
            }
        }
        pub fn user_id(&self) -> u64 { self.user_id }
        pub fn is_admin(&self) -> bool { self.role == Role::Admin }
    }
    pub struct TenantScoped<T> { tenant_id: u64, inner: T }
    impl<T> TenantScoped<T> {
        pub fn new(tenant_id: u64, inner: T) -> Self { Self { tenant_id, inner } }
        pub fn get_for(&self, actor: &Actor) -> Option<&T> {
            (self.tenant_id == actor.tenant_id).then_some(&self.inner)
        }
    }
}
struct Invoice { id: u64, owner_id: u64, memo: &'static str }

fn fetch_invoice<'a>(
    db: &'a [vault::TenantScoped<Invoice>], a: &vault::Actor, id: u64,
) -> Option<&'a Invoice> {
    db.iter().find_map(|s| {
        s.get_for(a).filter(|i| i.id == id && (i.owner_id == a.user_id() || a.is_admin()))
    })
}

let member = vault::Actor::verify_demo("tok-t1-u10").unwrap();
let admin = vault::Actor::verify_demo("tok-t1-adm").unwrap();
let db = [
    vault::TenantScoped::new(1, Invoice { id: 101, owner_id: 10, memo: "Q4" }),
    vault::TenantScoped::new(2, Invoice { id: 102, owner_id: 20, memo: "Private" }),
];
assert!(fetch_invoice(&db, &member, 102).is_none());
assert!(fetch_invoice(&db, &admin, 101).is_some() && fetch_invoice(&db, &admin, 102).is_none());
println!("authorized invoice: {}", fetch_invoice(&db, &member, 101).unwrap().memo);
// authorized invoice: Q4
```

---

## 3. منع `Mass Assignment` ومستخرج `FromRequestParts` في `Axum`

فكّ تسلسل `JSON` القادم من العميل مباشرةً إلى نموذج قاعدة البيانات (`UserModel`) يفتح ثغرة **الإسناد الجماعي (`Mass Assignment`)**: يضيف المهاجم `{"role":"admin","tenant_id":1}` ليصعّد صلاحياته!

لذلك نفصل مدخلات العميل في **كائن نقل بيانات (`DTO` — Data Transfer Object)** ضيّق مزوَّد بسمة **`#[serde(deny_unknown_fields)]`** بحيث يرفض `Axum` أي حقل إضافي تلقائيًا بـ `422`. ونستخرج هوية `AuthenticatedUser` عبر **`FromRequestParts<Arc<AuthIssuer>>`** مع فشل مغلق عند أي خطأ في ساعة النظام (`SystemTime::now()`):

```rust
// [خارجي: يتطلب axum و serde و level_06_web_security]
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use axum::{Json, extract::FromRequestParts, http::{StatusCode, header, request::Parts}};
use level_06_web_security::access::{Actor, AuthIssuer};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateProfileRequest { display_name: String, bio: Option<String> }

struct AuthenticatedUser { actor: Actor }
impl AuthenticatedUser {
    const fn user_id(&self) -> u64 { self.actor.user_id() }
    const fn tenant_id(&self) -> u64 { self.actor.tenant_id() }
}

impl FromRequestParts<Arc<AuthIssuer>> for AuthenticatedUser {
    type Rejection = StatusCode;
    async fn from_request_parts(
        parts: &mut Parts, state: &Arc<AuthIssuer>,
    ) -> Result<Self, StatusCode> {
        let token = parts.headers.get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| StatusCode::UNAUTHORIZED)?
            .as_secs();
        let actor = Actor::authenticate_at(token, state.as_ref(), now_unix)
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        Ok(Self { actor })
    }
}

async fn update_profile(
    actor: AuthenticatedUser, Json(req): Json<UpdateProfileRequest>,
) -> StatusCode {
    let _ = (actor.user_id(), actor.tenant_id(), req.display_name, req.bio);
    StatusCode::NO_CONTENT
}
```

### خطأ قريب (`Near-Miss`): كشف الأسرار تلقائيًا عبر `#[derive(Debug)]`

إلى جانب عزل المستأجرين، كيف يمنع نظام الأنواع تسريب الأسرار (مثل كلمة مرور قاعدة البيانات) إلى السجلات؟ عندما لا يطبّق `Redacted<T>` سمة `Debug`، يرفض المترجم تلقائيًا اشتقاق `#[derive(Debug)]` لأي هيكل يحتوي سرًا بخطأ **`E0277`**:

```rust
struct Redacted<T>(T); // لا يطبّق Debug تلقائيًا — يمنع طباعة السر عرضيًا!

#[derive(Debug)]
struct AuthConfig {
    db_password: Redacted<String>, // ❌ خطأ ترجمة E0277: doesn't implement `Debug`
}

let cfg = AuthConfig { db_password: Redacted("s3cr3t!".into()) };
println!("{cfg:?}");
```

**لماذا يفشل؟** عدم اشتقاق `Debug` (أو تطبيقه يدويًا لإرجاع `"[REDACTED]"` كما في [الدرس 6.1](01-authentication-identity-and-ato.md)) يجبر المترجم على منع طباعة الأسرار عرضيًا في السجلات.

---

## 4. كشف حقن صيغ الجداول (`CSV`/`TSV Formula Injection`)

حتى بعد نجاح التفويض، يمثّل تصدير البيانات إلى `CSV`/`TSV` سطح هجوم عند فتح الملف في Excel أو LibreOffice: إذا حقن مستخدم اسمًا يبدأ بـ `=` أو `+` أو `-` أو `@` (أو سبقه بمحارف خفية مثل `BOM` `\u{FEFF}` أو `ZWSP` `\u{200B}` لتجاوز الفحص الساذج)، نفّذ برنامج الجداول الصيغة!

نفحص أولًا محارف التحكم البادئة (`\t`/`\r`/`\n`) ثم نزيل البادئات غير المرئية عبر `trim_start_matches` لكشف محفّزات الصيغ (وفي الإنتاج نضيف بادئة `'` ونمرّر الصفوف لمكتبة **`csv`** المتوافقة مع `RFC 4180`):

```rust
#[derive(Debug, PartialEq, Eq)]
enum AuditCellRisk {
    Safe,
    ControlPrefix(char),
    FormulaTrigger(char),
}

fn is_invisible_prefix(c: char) -> bool {
    c.is_whitespace()
        || c.is_control()
        || matches!(
            c,
            '\u{00AD}' | '\u{061C}' | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}' | '\u{2060}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
        )
}

fn classify_tsv_audit_cell(raw: &str) -> AuditCellRisk {
    if let Some(c @ ('\t' | '\r' | '\n')) = raw.chars().next() {
        return AuditCellRisk::ControlPrefix(c);
    }
    let first = raw.trim_start_matches(is_invisible_prefix).chars().next();
    match first {
        Some(t @ ('=' | '+' | '-' | '@')) => AuditCellRisk::FormulaTrigger(t),
        _ => AuditCellRisk::Safe,
    }
}

assert_eq!(classify_tsv_audit_cell("\u{FEFF}=1+1"), AuditCellRisk::FormulaTrigger('='));
assert_eq!(classify_tsv_audit_cell("\t1+1"), AuditCellRisk::ControlPrefix('\t'));
assert_eq!(classify_tsv_audit_cell("\u{200F}مرحبا"), AuditCellRisk::Safe);
println!("TSV formula classifier verified");
// TSV formula classifier verified
```

---

## 5. خريطة ثغرات التفويض (`IDOR`, `BOLA`, `BFLA` ومنطق العمل)

| الفئة | آلية الهجوم | الدفاع المعماري في Rust |
| --- | --- | --- |
| **`IDOR` / `BOLA`** | تعديل معرّف المورد (`/invoices/102`) للوصول لبيانات غيرك أو الاستيلاء على حساب (`IDOR → ATO`) | استخراج `Actor` عبر `Actor::authenticate_at` وتقييد الاستعلام بـ `WHERE id = $1 AND tenant_id = $2 AND owner_id = $3` |
| **`BFLA`** (تفويض مستوى الدالة) | استدعاء مستخدم عادي لوظيفة إدارية (`DELETE /api/admin/users/7`) | فرض **`RBAC`/`ABAC`** عبر مستخرج نوعي (`AdminPrincipal`) أو `tower::Layer` برفض افتراضي (**Deny-by-Default**) |
| **ترتيب الوسطاء (`Middleware`)** | الوصول لـ `/admin` بسبب إضافة طبقة المصادقة قبل المسارات الإدارية | تجميع المسارات في `Router::new().nest("/admin", admin_routes.layer(require_admin))` لأن `layer` تغطي المسارات السابقة لها فقط |
| **عزل المستأجرين (`Multi-Tenant`)** | تسريب بيانات منظمة أخرى عند نسيان فلتر `tenant_id` | تفعيل **PostgreSQL `RLS`** مع `SET LOCAL app.tenant_id` + `TenantScoped<T>` + إرجاع `404 Not Found` خارجيًا |
| **منطق العمل (`Business Logic`)** | تمرير كمية سالبة (`qty = -5`) أو تكرار قسيمة خصم | استخدام أنواع نطاق مقيدة (`NonZeroU64`, `PositiveAmount::try_from`) ترفض الصفر والسالب والفيضان |

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نعيد `404 Not Found` بدل `403 Forbidden` عند رفض `CrossTenantDenied`؟** إرجاع `403` يخبر المهاجم أن الفاتورة `102` موجودة وتخص عميلًا آخر (**Existence Oracle**)، بينما إرجاع `404` موحّد (مع تسجيل حدث `CrossTenantDenied` داخليًا للـ `SIEM`) يُحبط تعداد المعرّفات.
- **لماذا لا يكفي `UUIDv4` وحده لمنع `IDOR`؟** يمنع `UUIDv4` التخمين، لكنه لا يمنع `IDOR` إذا تسرب الرابط عبر `Referer` أو سجل مشترك؛ فالتفويض الخادمي إلزامي دائمًا.
- **متى يتوقف `#[serde(deny_unknown_fields)]`؟** قد يكسر التوافق الأمامي مع عملاء قدامى يرسلون حقولًا مهجورة؛ عندها استخدم DTO مخصّصًا بأضيق مجموعة حقول مسموحة.

## خطأ شائع

> **الخطأ:** وضع طبقة المصادقة في `Axum` قبل إضافة المسارات الحساسة (فتُستثنى المسارات الجديدة منها!)، أو إرجاع `SELECT * FROM users` مباشرة إلى `Json(user)` فتتسرب `password_hash`.
> **التصحيح:** أضف `Router::layer` **بعد** تسجيل المسارات المحمية، وأعد DTO عامًا مصغّرًا بأعمدة صريحة فقط، وألزم كل استعلام بوسيط `tenant_id` من `Actor`.

## توقّع النتيجة

ما مخرج فحص المسار التالي ضد الملفات المخفية (مثل `.git` و`.env`) والأرشيفات الاحتياطية؟

```rust
fn is_public_asset_allowed(rel_path: &str) -> bool {
    let blocked_exts = [".env", ".zip", ".tar", ".gz", ".iso", ".bak", ".sql"];
    let lower = rel_path.to_ascii_lowercase();
    let has_hidden_segment = lower.split(['/', '\\']).any(|seg| seg.starts_with('.'));
    let has_blocked_ext = blocked_exts.iter().any(|ext| lower.ends_with(ext));
    !has_hidden_segment && !has_blocked_ext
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
2. طبّق مجرّد `strip_jpeg_app1_segments(data: &[u8]) -> Result<Vec<u8>, &'static str>` يتحقق من `SOI` (`0xFF 0xD8`)، ويتجاوز بايتات الحشو `0xFF`، ويدعم العلامات المستقلة (`TEM` `0x01` و`RST0..=RST7` `0xD0..=0xD7`)، ويمرّ على بيانات المسح بعد `SOS` (`0xFF 0xDA`) مع حشو `0xFF 0x00`، ويسقط مقاطع `APP1/EXIF` (`0xE1`) حتى `EOI` (`0xFF 0xD9`) مع رفض أي بايتات زائدة بعد `EOI`.

<details><summary>الحل المقترح</summary>

1) نوع `PageLimit` المقيّد:

```rust
#[derive(Debug, PartialEq, Eq)]
struct PageLimit(usize);

impl PageLimit {
    const MAX: usize = 50;
    fn try_new(n: usize) -> Result<Self, &'static str> {
        if n == 0 {
            Err("limit must be >= 1")
        } else {
            Ok(Self(n.min(Self::MAX)))
        }
    }
    fn get(&self) -> usize {
        self.0
    }
}

assert!(PageLimit::try_new(0).is_err());
assert_eq!(PageLimit::try_new(10_000).unwrap().get(), 50);
println!("PageLimit verified");
// PageLimit verified
```

2) مُجرّد `strip_jpeg_app1_segments` مع ماسح `scan_jpeg_entropy` واحد (بلا تكرار):

```rust
fn scan_jpeg_entropy(data: &[u8], mut i: usize) -> Result<usize, &'static str> {
    while let Some(&b) = data.get(i) {
        if b == 0xFF {
            let ff = i;
            while data.get(i) == Some(&0xFF) { i += 1; }
            let next = *data.get(i).ok_or("truncated scan data")?;
            if next != 0x00 && !(0xD0..=0xD7).contains(&next) {
                return Ok(ff);
            }
        }
        i += 1;
    }
    Err("missing marker after SOS")
}
fn strip_jpeg_app1_segments(data: &[u8]) -> Result<Vec<u8>, &'static str> {
    if data.len() < 4 || &data[..2] != [0xFF, 0xD8] {
        return Err("not a JPEG");
    }
    let (mut out, mut pos) = (vec![0xFF, 0xD8], 2usize);
    while pos < data.len() {
        let start = pos;
        let _ = (data[pos] == 0xFF).then_some(()).ok_or("corrupt marker")?;
        while data.get(pos) == Some(&0xFF) { pos += 1; }
        let m = *data.get(pos).ok_or("truncated marker")?;
        pos += 1;
        let bad = matches!(m, 0x00 | 0xD8) || (m == 0xD9 && pos != data.len());
        let _ = (!bad).then_some(()).ok_or("invalid marker or trailing bytes")?;
        if !matches!(m, 0x01 | 0xD0..=0xD7 | 0xD9) {
            let hdr = data.get(pos..pos + 2).ok_or("truncated segment")?;
            let len = usize::from(u16::from_be_bytes([hdr[0], hdr[1]]));
            let end = pos.checked_add(len).filter(|&e| len >= 2 && e <= data.len())
                .ok_or("corrupt segment length")?;
            pos = if m == 0xDA { scan_jpeg_entropy(data, end)? } else { end };
        }
        if m != 0xE1 { out.extend_from_slice(&data[start..pos]); }
        if m == 0xD9 {
            return Ok(out);
        }
    }
    Err("missing EOI")
}
let jpg = [0xFF, 0xD8, 0xFF, 0xE1, 0, 10, b'E', b'x', b'i', b'f', 0, 0, b'G', b'P', 0xFF, 0xD9];
assert_eq!(strip_jpeg_app1_segments(&jpg).unwrap(), [0xFF, 0xD8, 0xFF, 0xD9]);
assert!(strip_jpeg_app1_segments(&[0xFF, 0xD8, 0xFF, 0xD9, b'X']).is_err());
```

</details>

---

## ملحق: التحصين المتقدّم لعزل المستأجرين وحماية البيانات (Production Hardening Appendix)

بعد إتقان عزل `Actor`/`TenantScoped<T>` وDTO الصارم أعلاه، يجمع هذا الملحق ضوابط حماية الملفات والأسرار والتصديرات في الإنتاج:

### 1. تصدير المستندات وحدود الفحص المعجمي للمسارات (`TOCTOU` و`cap-std`)

- **تصديرات آمنة:** بثّ الملفات بعد التحقق من `owner_id` و`tenant_id` أو استخدم رابطًا موقَّعًا مؤقتًا (`Pre-Signed URL` لمدة `60s`) بـ `UUIDv4` وترويسة `Content-Disposition: attachment`، وافرض سقف ترقيم (`limit.min(50)`) مع ترقيم بالمؤشر (`Cursor Pagination`).
- **حدود الفحص المعجمي:** فحص `..` و`/` نصيًا وحده لا يوقف **الروابط الرمزية (`Symlinks`)** ولا سباق **`TOCTOU`** بين `canonicalize()` و`File::open()`. الحل الجذري على Linux هو فتح الملف نسبيًا لمقبض الدليل عبر **`openat2(RESOLVE_BENEATH)`** أو حزمة **`cap-std`** القائمة على القدرات.

### 2. منع تسريب الأسرار والملفات الاحتياطية وبيانات `EXIF` الجغرافية

- **الأسرار والملفات النقطية:** غلّف الأسرار عبر [`secret-primitives`](../examples/secret-primitives/src/lib.rs) (`ZeroizeOnDrop` + حجب `Debug` + `ConstantTimeEq`)، وافصل دليل الملفات العامة (`ServeDir::new("./public")`) عن `.env` و`/.git/` والنسخ الاحتياطية داخل بناء `multi-stage Docker`.
- **بنية `JPEG` وتجريد `EXIF`:** تحمل صور الهواتف إحداثيات `GPS` داخل مقطع `APP1` (`0xFF 0xE1`). يبدأ الملف بـ `SOI` (`0xFF 0xD8`) وينتهي بـ `EOI` (`0xFF 0xD9`)، وبعد مقطع `SOS` (`0xFF 0xDA`) تُهرَّب كل بايت `0xFF` داخل البكسلات بـ `0xFF 0x00` مع علامات `RST0..=RST7`. وفي الإنتاج، أعد ترميز البكسلات عبر حزمة `image` لتدمير `EXIF` و`Polyglot` معًا.
- **التنفيذ المرجعي لتجريد `EXIF`:** راجع `strip_jpeg_exif_metadata` في [`src/injection.rs`](../examples/level-06-web-security/src/injection.rs).

### 3. أنماط الفشل الإنتاجية في عزل المستأجرين (`PostgreSQL RLS` ومجمّعات الاتصالات)

| نمط الفشل في الإنتاج | سبب تسرّب البيانات بين المستأجرين | الثابت الهندسي المعتمد |
| --- | --- | --- |
| **اتصال مجمّع يحتفظ بـ `app.tenant_id` سابق** | استخدام `SET app.tenant_id = ...` على مستوى الجلسة داخل مجمّع اتصالات (`sqlx::PgPool` / `PgBouncer`) فيرث الطلب التالي هوية مستأجر آخر | استخدام **`SET LOCAL app.tenant_id`** داخل معاملة صريحة (`BEGIN ... COMMIT`) فقط حتى تُصفَّر تلقائيًا عند إغلاق المعاملة |
| **تجاوز `RLS` بصمت لمالك الجدول** | دور التطبيق هو مالك الجدول أو يحمل صلاحية `BYPASSRLS` فتتجاهل PostgreSQL سياسات العزل دون أي خطأ | فصل دور الهجرة (`migrations`) عن دور التشغيل، وتطبيق **`ALTER TABLE ... FORCE ROW LEVEL SECURITY`** مع `NOBYPASSRLS` |
| **نزيف المستأجر في عمليات الدفعات والتقارير (`Batch / Export`)** | فحص ملكية المعرّف الأول في مصفوفة `ids: Vec<u64>` أو تنفيذ استعلام تقارير خلفي دون تمرير `Actor` | إلزام شرط `WHERE tenant_id = $1 AND id = ANY($2)` على مستوى الاستعلام وبوابة `TenantScoped<T>` لكل مهمة خلفية |
| **تنفيذ ملفات مرفوعة على نفس النطاق (`Same-Origin Download`)** | تقديم ملفات المستخدمين من `app.example.com/files/...` يتيح تنفيذ `HTML`/`SVG` ضمن أصل التطبيق وسرقة الكوكيز | تقديم التنزيلات من نطاق معزول (`downloads-usercontent.example`) مع `Content-Disposition: attachment` و`X-Content-Type-Options: nosniff` |

---

- اربط كل استعلام وكل عملية حساسة بـ **`tenant_id` و`user_id` المستخرَجين من الجلسة الموثَّقة (`Actor`)** لا من جسم الطلب، وفعل **PostgreSQL `RLS`** وأعد `404 Not Found` لمنع `Existence Oracle`.
- افصل **DTOs** الطلبات والاستجابات بـ **`#[serde(deny_unknown_fields)]`** وأنواع نطاق مقيدة (`NonZeroU64`, `PageLimit`) لمنع `Mass Assignment` وثغرات منطق العمل وكشف جميع المستخدمين.
- غلّف كل سرّ في **`Redacted<T>`** يحجب `Debug`/`Display`، اعزل ملفات النشر عن `.env` و`/.git/`، عقّم خلايا `CSV`/`TSV` ضد حقن الصيغ، وجرّد بيانات `EXIF/GPS` عند رفع الصور.

**المصادر:** [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)، [OWASP IDOR Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html)، [PortSwigger Access Control & Business Logic Labs](https://portswigger.net/web-security/access-control)، [Serde Container Attributes (`deny_unknown_fields`)](https://serde.rs/container-attrs.html)، [`docs.rs/secrecy`](https://docs.rs/secrecy/)، [`docs.rs/csv` (RFC 4180)](https://docs.rs/csv/)، [`docs.rs/cap-std` (Capability-Based FS)](https://docs.rs/cap-std/) | **السابق:** [6.1ج استرداد الحسابات والهوية المؤسسية (`Account Recovery`, `ActionTicket<K>` & `Enterprise M2M`)](01c-account-recovery-and-enterprise-identity.md) | **التالي:** [6.3 تزوير الطلبات عبر المواقع والدفاع متعدد الطبقات (`Deep CSRF`, `Clickjacking`, `CORS` & `CSWSH`)](03-csrf-clickjacking-cors-and-cswsh.md) | **الدليل:** [دليل المستوى](./README.md)
