# 6.2 التفويض والتحكم بالوصول وتسريب البيانات (`BAC`, `IDOR`, `BOLA` & Data Exposure)

تصدّرت ثغرات **التحكم المعطوب بالوصول (`BAC` — Broken Access Control / `OWASP A01`)** القائمة لأنها لا تنبع من خطأ لغوي بل من نسيان **ربط الملكية وعزل المستأجر (`tenant_id`)** بكل استعلام ومورد. المصادقة تجيب عن «من أنت؟»، بينما التفويض يجيب على كل كائن عن «هل تملك صلاحية فعل هذا على هذا المورد بالتحديد؟».

**خريطة الدرس:** هجوم `IDOR`/`BOLA` عمليًا على خادم `Axum` وإغلاقه بـ `404` ← رمز القدرة المختوم `Actor` ومُصدِر `AuthIssuer::try_new()` ← غلاف `TenantScoped<T>` ومدة الحياة `'a` ← منع `Mass Assignment` ومستخرج `FromRequestParts` ← حجب الأسرار (`Redacted<T>`) ← حقن صيغ `CSV`/`TSV` وخريطة `BOLA`/`BFLA` ← ملحق التحصين المتقدّم لعزل المستأجرين وحماية البيانات.

- **الحزمة المرجعية والمختبر:** راجع `TenantScoped<T>` و`Actor` و`AuthIssuer` وتعقيم `CSV` في [`src/access.rs`](../examples/level-06-web-security/src/access.rs) ضمن [`level-06-web-security`](../examples/level-06-web-security/)، وطبّق التمارين 4–6 (`authorize_tenant_resource`، `Secret<T>`، `sanitize_csv_cell`) في [`src/auth_access.rs`](../exercises/ex-06-web-security/src/auth_access.rs).

## 0. الهجوم أولًا: استغلال `IDOR` عبر المستأجرين ثم إغلاقه في `Axum`

### الخطوة 1 — الخادم المصاب (`Vulnerable Server`)

تخيّل خادم **`Axum`** يسترجع فاتورة على `GET /invoices/{id}`. يتحقق الخادم من وجود جلسة صالحة (`401` عند غيابها)، لكنه **ينسى التحقق من أن `tenant_id` الخاص بالجلسة يطابق مالك الفاتورة `#101`**:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, extract::Path, http::{HeaderMap, StatusCode}, routing::get};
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
use axum::{
    Router,
    extract::Path,
    http::{HeaderMap, StatusCode},
    routing::get,
};

async fn get_invoice(Path(id): Path<u64>, h: HeaderMap) -> Result<&'static str, StatusCode> {
    let tid = match h.get("x-session").and_then(|v| v.to_str().ok()) {
        Some("sess-tenant-1") => 1u64,
        Some("sess-tenant-2") => 2u64,
        _ => return Err(StatusCode::UNAUTHORIZED),
    };
    if (id, tid) == (101, 1) {
        Ok("invoice #101: Q4-Report")
    } else {
        Err(StatusCode::NOT_FOUND)
    }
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

## 1. رمز القدرة المختوم (`Actor`) ومُصدِر `AuthIssuer::try_new`

إذا مرّرنا `tenant_id: u64` خامًا إلى دوال التفويض، فقد تقرأ شيفرة أخرى رقمًا غير موثوق من جسم الطلب. كما أن مُصدِر الجلسات الإنتاجي (**`AuthIssuer`**) يولّد مفتاح تعمية من مولّد النظام (`CSPRNG`) الذي قد يفشل، لذلك يُبنى عبر باني قابل للفشل **`AuthIssuer::try_new()`**.

**التشبيه:** `Actor` مثل بطاقة موظف مختومة برقم الشركة والإدارة يصدرها مكتب الأمن وحده؛ لا يستطيع أي موظف كتابة رقم شركة أخرى بقلم رصاص على ورقة بيضاء. **حدّ التشبيه:** إغلاق البناء يحمي داخل التطبيق، أما التحقق من التوقيع أو المخزن فيتم على حدود `HTTP`.

أولًا، نختم سمة **`SessionVerifier`** ونُبقي حقول **`Actor`** خاصة داخل `mod auth` مع قراءة فقط:

```rust
mod auth {
    mod sealed {
        pub trait Sealed {}
    }
    pub trait SessionVerifier: sealed::Sealed {
        fn verify(&self, t: &str) -> Result<Actor, &'static str>;
    }
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Role {
        Member,
        Admin,
    }
    #[derive(Clone, Copy)]
    pub struct Actor {
        tenant_id: u64,
        user_id: u64,
        role: Role,
    }
    impl Actor {
        pub fn authenticate<V: SessionVerifier>(
            t: &str,
            v: &V,
        ) -> Result<Self, &'static str> {
            v.verify(t)
        }
    }
    impl Actor {
        pub const fn ids(&self) -> (u64, u64, Role) {
            (self.tenant_id, self.user_id, self.role)
        }
    }
    pub struct Demo;
    impl sealed::Sealed for Demo {}
    impl SessionVerifier for Demo {
        fn verify(&self, t: &str) -> Result<Actor, &'static str> {
            let r = if t == "a" { Role::Admin } else { Role::Member };
            (t == "a" || t == "m")
                .then_some(Actor { tenant_id: 1, user_id: 1, role: r })
                .ok_or("bad")
        }
    }
}
assert!(auth::Actor::authenticate("a", &auth::Demo).unwrap().ids().2 == auth::Role::Admin);
```

**تتبّع السطور:** لا توجد دالة بناء عامة لـ `Actor`، ولا يمكن تنفيذ `SessionVerifier` من خارج `mod auth` بفضل `mod sealed`.

ثانيًا، ننفّذ **`AuthIssuer::try_new`** بحيث يرفض الجلسات المنتهية (`now_unix >= exp`) بفشل مغلق:

```rust
use std::collections::HashMap;
struct AuthIssuer {
    sessions: HashMap<&'static str, (u64, u64, u64)>,
}
impl AuthIssuer {
    fn try_new() -> Result<Self, &'static str> {
        Ok(Self { sessions: HashMap::new() })
    }
    fn register(&mut self, token: &'static str, tenant_id: u64, user_id: u64, exp: u64) {
        self.sessions.insert(token, (tenant_id, user_id, exp));
    }
    fn verify_at(&self, token: &str, now_unix: u64) -> Result<(u64, u64), &'static str> {
        let &(tenant_id, user_id, exp) = self.sessions.get(token).ok_or("unknown")?;
        (now_unix < exp).then_some((tenant_id, user_id)).ok_or("session expired")
    }
}
let mut issuer = AuthIssuer::try_new().unwrap();
issuer.register("tok-u10", 1, 10, 1_060);
assert_eq!(
    (issuer.verify_at("tok-u10", 1_059), issuer.verify_at("tok-u10", 1_060)),
    (Ok((1, 10)), Err("session expired"))
);
```

**تتبّع السطور:** تنجح المصادقة عند `1_059` وتفشل فورًا عند `1_060` (`now_unix < exp`)، كما يُرفض أي رمز غير مسجَّل.

### خطأ قريب (`Near-Miss`): محاولة تزوير `Actor` بحقوله مباشرة من خارج الوحدة

ماذا يحدث لو حاول مستدعٍ خارج وحدة `mod auth` إنشاء `Actor` مزوَّر بدور `Admin` مباشرةً؟ يمنعه مترجم Rust بخطأ **`E0451`** لأن حقول `Actor` خاصة:

```rust
mod auth {
    pub struct Actor {
        tenant_id: u64,
        user_id: u64,
    }
}

// ❌ محاولة تزوير Actor من خارج الوحدة مباشرةً دون AuthIssuer!
let _forged = auth::Actor { tenant_id: 1, user_id: 99 }; // E0451: field `tenant_id` is private
```

**لماذا يفشل؟** إخفاء حقول `Actor` وختم `SessionVerifier` يجعلان الطريق الوحيد لامتلاك `Actor` هو التحقق الفعلي من جلسة مسجّلة.

في [`level-06-web-security::access`](../examples/level-06-web-security/src/access.rs)، لا نكرّر شيفرة التعمية ومهلة الصلاحية في كل حزمة؛ بل يغلّف `AuthIssuer` و `SessionVerifier` النظيرَين المشترَكَين **`ttl_store::AuthIssuer`** و **`ttl_store::SessionVerifier`** (ميزة `keyed` في [`examples/ttl-store`](../examples/ttl-store/src/keyed/session.rs) فوق `BlindedSessionRegistry`) مع تحويل `SessionRegistryError` إلى `AccessError`.

---

## مثال عملي: عزل المستأجر والمالك معًا (`TenantScoped<T>`) ومدة الحياة `'a`

قبل كتابة دالة الجلب، انتبه إلى معامل **مدة الحياة `'a`** في `fn fetch_invoice<'a>(db: &'a [TenantScoped<Invoice>], ...) -> Option<&'a Invoice>`: إنه يخبر المترجم أن المرجع المعاد `&'a Invoice` مستعار من المصفوفة `db` ولا يمكن أن يعيش بعدها — وبذلك نحصل على استرجاع صفري النسخ (`Zero-Copy`) بأمان كامل للذاكرة.

**التشبيه:** `TenantScoped<T>` مثل خزنة أمانات في فندق لا تُفتح إلا ببطاقة الغرفة المطابقة لرقم الطابق (`tenant_id`)؛ حتى مدير الطابق لا يفتح خزائن طابق آخر. **حدّ التشبيه:** في قاعدة البيانات نُردف هذا العزل بسياسة **PostgreSQL `RLS`**.

أولًا، نعرّف غلاف **`TenantScoped<T>`** الذي لا يكشف `&T` إلا إذا طابق `self.tenant_id == actor.tenant_id`:

```rust
mod vault {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Role {
        Member,
        Admin,
    }
    pub struct Actor {
        tenant_id: u64,
        user_id: u64,
        role: Role,
    }
    impl Actor {
        pub fn verify_demo(tok: &str) -> Option<Self> {
            let (uid, role) = match tok {
                "tok-t1-u10" => (10, Role::Member),
                "tok-t1-adm" => (1, Role::Admin),
                _ => return None,
            };
            Some(Self { tenant_id: 1, user_id: uid, role })
        }
        pub fn user_id(&self) -> u64 {
            self.user_id
        }
        pub fn is_admin(&self) -> bool {
            self.role == Role::Admin
        }
    }
    pub struct TenantScoped<T> {
        tenant_id: u64,
        inner: T,
    }
    impl<T> TenantScoped<T> {
        pub fn new(tenant_id: u64, inner: T) -> Self {
            Self { tenant_id, inner }
        }
        pub fn get_for(&self, a: &Actor) -> Option<&T> {
            (self.tenant_id == a.tenant_id).then_some(&self.inner)
        }
    }
}
let u = vault::Actor::verify_demo("tok-t1-u10").unwrap();
let a = vault::Actor::verify_demo("tok-t1-adm").unwrap();
assert!(u.user_id() == 10 && a.is_admin());
assert_eq!(vault::TenantScoped::new(1, "inv").get_for(&u), Some(&"inv"));
```

**تتبّع السطور:** لا يُسمح بقراءة `inner` مباشرة لأن الحقل خاص، بل عبر `get_for(&actor)` فقط.

ثانيًا، نستخدم `fetch_invoice<'a>` للتحقق من ملكية الفاتورة أو صلاحية `Admin` داخل المستأجر نفسه فقط:

```rust
struct Actor {
    tenant_id: u64,
    user_id: u64,
    admin: bool,
}
impl Actor {
    fn is_admin(&self) -> bool {
        self.admin
    }
}
struct Invoice {
    id: u64,
    tenant_id: u64,
    owner_id: u64,
    memo: &'static str,
}
fn fetch_invoice<'a>(db: &'a [Invoice], actor: &Actor, id: u64) -> Option<&'a Invoice> {
    db.iter().find(|inv| {
        inv.tenant_id == actor.tenant_id
            && inv.id == id
            && (inv.owner_id == actor.user_id || actor.is_admin())
    })
}
let member = Actor { tenant_id: 1, user_id: 10, admin: false };
let admin = Actor { tenant_id: 1, user_id: 1, admin: true };
let db = [
    Invoice { id: 101, tenant_id: 1, owner_id: 10, memo: "Q4" },
    Invoice { id: 102, tenant_id: 2, owner_id: 20, memo: "Private" },
];
assert!(
    fetch_invoice(&db, &member, 102).is_none() && fetch_invoice(&db, &admin, 102).is_none()
);
assert_eq!(fetch_invoice(&db, &admin, 101).unwrap().memo, "Q4");
```

**تتبّع السطور:** حتى `admin` من المستأجر `#1` لا يرى الفاتورة `#102` التابعة للمستأجر `#2`، بينما يرى الفاتورة `#101` داخل مستأجره.

---

## 3. منع `Mass Assignment` ومستخرج `FromRequestParts` في `Axum`

فكّ تسلسل `JSON` القادم من العميل مباشرةً إلى نموذج قاعدة البيانات (`UserModel`) يفتح ثغرة **الإسناد الجماعي (`Mass Assignment`)**: يضيف المهاجم `{"role":"admin","tenant_id":1}` ليصعّد صلاحياته!

**التشبيه:** كائن النقل (`DTO`) مع `#[serde(deny_unknown_fields)]` مثل استمارة بنكية مطبوعة بخانتين فقط؛ إذا حاول العميل كتابة سطر إضافي بقلمه يقول «اجعلني مديرًا»، يرفض الموظف الاستمارة بالكامل (`422`). **حدّ التشبيه:** قد يكسر رفض الحقول المجهولة التوافق مع عملاء قدامى إن لم تُدر النسخ بعناية.

الخطوة الأولى: تعريف `UpdateProfileRequest` المقيّد ومعالج `update_profile`:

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

async fn update_profile(Json(req): Json<UpdateProfileRequest>) -> StatusCode {
    let _ = (req.display_name, req.bio);
    StatusCode::NO_CONTENT
}
```

**تتبّع السطور:** أي حقل غير `display_name` و`bio` (مثل `role`) يُرفض تلقائيًا قبل دخول الدالة.

الخطوة الثانية: استخراج هوية `AuthenticatedUser` عبر **`FromRequestParts<Arc<AuthIssuer>>`** مع فشل مغلق عند خطأ ساعة النظام:

```rust
// [خارجي: يتطلب axum و level_06_web_security]
use axum::{
    extract::FromRequestParts,
    http::{StatusCode, header, request::Parts},
};
use level_06_web_security::access::{Actor, AuthIssuer};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

struct AuthenticatedUser {
    actor: Actor,
}
impl FromRequestParts<Arc<AuthIssuer>> for AuthenticatedUser {
    type Rejection = StatusCode;
    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AuthIssuer>,
    ) -> Result<Self, StatusCode> {
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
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
```

**تتبّع السطور:** يُستخرج رمز `Bearer` وتوقيت الخادم ويُصادَق عبر `Actor::authenticate_at`؛ أي خلل يُعيد `401 Unauthorized` قبل وصول الطلب إلى المعالج.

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

**التشبيه:** المحارف الخفية مثل `BOM` (`\u{FEFF}`) تشبه كتابة صيغة خبيثة بحبر شفاف قبل علامة `=`؛ الفاحص الساذج ينظر لأول حرف فقط فيظن الخلية آمنة، بينما يتجاهل Excel الحبر الشفاف وينفّذ الصيغة. **حدّ التشبيه:** في الإنتاج نضيف بادئة `'` ونترك اقتباس `RFC 4180` لمكتبة `csv`.

أولًا، نعرّف دالة كشف البادئات غير المرئية (`is_invisible_prefix`) ثم نصنّف الخلية في دالة **`classify_tsv_audit_cell`**:

```rust
#[derive(Debug, PartialEq, Eq)]
enum AuditCellRisk {
    Safe,
    ControlPrefix(char),
    FormulaTrigger(char),
}
fn is_invisible_prefix(ch: char) -> bool {
    ch.is_whitespace()
        || ch.is_control()
        || matches!(
            ch,
            '\u{00AD}' | '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
                | '\u{2060}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
        )
}
fn classify_tsv_audit_cell(raw: &str) -> AuditCellRisk {
    if let Some(ctrl @ ('\t' | '\r' | '\n')) = raw.chars().next() {
        return AuditCellRisk::ControlPrefix(ctrl);
    }
    match raw.trim_start_matches(is_invisible_prefix).chars().next() {
        Some(trigger @ ('=' | '+' | '-' | '@')) => AuditCellRisk::FormulaTrigger(trigger),
        _ => AuditCellRisk::Safe,
    }
}
assert_eq!(classify_tsv_audit_cell("\u{FEFF}=1+1"), AuditCellRisk::FormulaTrigger('='));
assert_eq!(classify_tsv_audit_cell("\t1+1"), AuditCellRisk::ControlPrefix('\t'));
assert_eq!(classify_tsv_audit_cell("\u{200F}مرحبا"), AuditCellRisk::Safe);
```

**تتبّع السطور:** نزيل كل البادئات غير المرئية عبر `trim_start_matches` قبل فحص الحرف الفعلي الأول، فلا يتسلل `\u{FEFF}=1+1` بينما تبقى النصوص العربية البريئة آمنة.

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

## 6. بنية `JPEG` الثنائية وتجريد بيانات `EXIF`/`GPS` قبل النشر

تحمل صور الهواتف الذكية إحداثيات `GPS` وبيانات الكاميرا داخل مقطع **`APP1/EXIF`** (`0xFF 0xE1`). لفهم كيفية تجريده بأمان دون إتلاف الصورة، يتكوّن ملف `JPEG` من مقاطع تبدأ ببايت `0xFF`:
- `SOI` (`0xFF 0xD8`) في البداية، و`EOI` (`0xFF 0xD9`) في النهاية (ونرفض أي بايتات زائدة بعده).
- **علامات مستقلة بلا طول:** `TEM` (`0x01`) و`RST0..=RST7` (`0xD0..=0xD7`).
- **مقطع المسح `SOS` (`0xFF 0xDA`):** تتبعه بيانات البكسلات المضغوطة، وفيها تُهرَّب كل بايت `0xFF` بـ **`0xFF 0x00`** (Byte Stuffing) حتى لا تلتبس بعلامة مقطع جديدة.

**التشبيه:** ملف `JPEG` يشبه قطار شحن بعربات مرقَّمة؛ عربة `APP1` تحمل عنوان منزلك (`GPS`)، فنفصل تلك العربة فقط مع ترك عربة البكسلات (`SOS`) سليمة. **حدّ التشبيه:** في الإنتاج نُعيد ترميز الصورة عبر حزمة `image` لتدمير `EXIF` وملفات `Polyglot` معًا.

إليك ماسح بيانات المسح بعد `SOS` (`scan_jpeg_entropy`) الذي يتجاوز حشو `0xFF 0x00` وعلامات `RST0..=RST7` (`0xD0..=0xD7`) حتى يصل للعلامة التالية:

```rust
fn scan_jpeg_entropy(data: &[u8], mut index: usize) -> Result<usize, &'static str> {
    while let Some(&byte) = data.get(index) {
        if byte == 0xFF {
            let marker_start = index;
            while data.get(index) == Some(&0xFF) {
                index += 1;
            }
            let next = *data.get(index).ok_or("truncated scan data")?;
            if next != 0x00 && !(0xD0..=0xD7).contains(&next) {
                return Ok(marker_start);
            }
        }
        index += 1;
    }
    Err("missing marker after SOS")
}
let scan = [0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56, 0xFF, 0xD9];
assert_eq!(scan_jpeg_entropy(&scan, 0), Ok(7));
```

**تتبّع السطور:** يتخطى الماسح الزوج `0xFF 0x00` وعلامة `0xFF 0xD0` داخل بيانات المسح ولا يتوقف إلا عند `0xFF 0xD9` (`EOI`) في الفهرس `7`.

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
    fn try_new(limit: usize) -> Result<Self, &'static str> {
        (limit > 0).then(|| Self(limit.min(Self::MAX))).ok_or("limit must be >= 1")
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

2) مُجرّد `strip_jpeg_app1_segments` الكامل (مع `SOS` `0xDA` و`RST0..=RST7` `0xD0..=0xD7` وحشو `0xFF 0x00`) مُدرَج بالكامل في القسم 2 من **الملحق** أدناه للمقارنة والتشغيل.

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
- **التنفيذ المرجعي لتجريد `EXIF`:** راجع `strip_jpeg_exif_metadata` في [`src/injection.rs`](../examples/level-06-web-security/src/injection.rs)، وإليك النسخة المدمجة القابلة للتشغيل للتحدي 2:

```rust
fn scan_jpeg_entropy(data: &[u8], mut i: usize) -> Result<usize, &'static str> {
    while let Some(&b) = data.get(i) {
        if b == 0xFF {
            let ff = i;
            while data.get(i) == Some(&0xFF) { i += 1; }
            let next = *data.get(i).ok_or("truncated scan data")?;
            if next != 0x00 && !(0xD0..=0xD7).contains(&next) { return Ok(ff); }
        }
        i += 1;
    }
    Err("missing marker after SOS")
}
fn strip_jpeg_app1_segments(data: &[u8]) -> Result<Vec<u8>, &'static str> {
    if data.len() < 4 || &data[..2] != [0xFF, 0xD8] { return Err("not a JPEG"); }
    let (mut out, mut pos) = (vec![0xFF, 0xD8], 2usize);
    while pos < data.len() {
        let start = pos;
        let _ = (data[pos] == 0xFF).then_some(()).ok_or("corrupt marker")?;
        while data.get(pos) == Some(&0xFF) { pos += 1; }
        let marker = *data.get(pos).ok_or("truncated marker")?;
        pos += 1;
        let bad = matches!(marker, 0x00 | 0xD8) || (marker == 0xD9 && pos != data.len());
        let _ = (!bad).then_some(()).ok_or("invalid marker or trailing bytes")?;
        if !matches!(marker, 0x01 | 0xD0..=0xD7 | 0xD9) {
            let hdr = data.get(pos..pos + 2).ok_or("truncated segment")?;
            let len = usize::from(u16::from_be_bytes([hdr[0], hdr[1]]));
            let end = pos.checked_add(len).filter(|&e| len >= 2 && e <= data.len())
                .ok_or("corrupt segment length")?;
            pos = if marker == 0xDA { scan_jpeg_entropy(data, end)? } else { end };
        }
        if marker != 0xE1 { out.extend_from_slice(&data[start..pos]); }
        if marker == 0xD9 { return Ok(out); }
    }
    Err("missing EOI")
}
let jpg = [0xFF, 0xD8, 0xFF, 0xE1, 0, 10, b'E', b'x', b'i', b'f', 0, 0, b'G', b'P', 0xFF, 0xD9];
assert_eq!(strip_jpeg_app1_segments(&jpg).unwrap(), [0xFF, 0xD8, 0xFF, 0xD9]);
assert!(strip_jpeg_app1_segments(&[0xFF, 0xD8, 0xFF, 0xD9, b'X']).is_err());
```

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
