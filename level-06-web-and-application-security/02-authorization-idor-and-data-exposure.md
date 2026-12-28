# 6.2 التفويض والتحكم بالوصول وتسريب البيانات (`BAC`, `IDOR`, `BOLA` & Data Exposure)

تصدّرت ثغرات **التحكم المعطوب بالوصول (`BAC` — Broken Access Control / معيار `OWASP A01`)** القائمة لأنها لا تنبع من خطأ لغوي بل من نسيان **ربط الملكية وعزل المستأجر (`tenant_id`)** بكل استعلام ومورد. المصادقة تجيب عن «من أنت؟»، بينما التفويض يجيب على كل كائن عن «هل تملك صلاحية فعل هذا على هذا المورد بالتحديد؟».

**خريطة الدرس:** هجوم المرجع المباشر غير الآمن للكائنات وكسر التفويض (`IDOR`/`BOLA`) عمليًا على خادم `Axum` وإغلاقه بـ `404` ← رمز القدرة المختوم `Actor` ومُصدِر `AuthIssuer::try_new()` ← غلاف `TenantScoped<T>` ومدة الحياة `'a` ← منع `Mass Assignment` ← مستخرج `FromRequestParts` ← كشف حقن صيغ `CSV`/`TSV` ← بنية `JPEG` وتجريد البيانات الوصفية (`EXIF`/`GPS`) ← ملحق التحصين المتقدّم (بما فيه خريطة `BOLA`/`BFLA` — كسر التفويض على مستوى الوظيفة).

- **الحزمة المرجعية والمختبر:** راجع `TenantScoped<T>` و`Actor` و`AuthIssuer` وتعقيم `CSV` في [`src/access.rs`](../examples/level-06-web-security/src/access.rs) ضمن [`level-06-web-security`](../examples/level-06-web-security/)، وطبّق التمارين 4–6 (`authorize_tenant_resource`، `Secret<T>`، `sanitize_csv_cell`) في [`src/auth_access.rs`](../exercises/ex-06-web-security/src/auth_access.rs).

## 0. الهجوم أولًا: استغلال المرجع المباشر غير الآمن للكائنات (`IDOR`) عبر المستأجرين ثم إغلاقه في `Axum`

**المشكلة:** كيف يمنع خادم `Axum` مستخدمًا مصادَقًا عليه من قراءة موارد مستأجر آخر بمجرد تغيير معرّف المورد (`id`) في رابط الطلب؟

**التشبيه:** التحقق من الجلسة دون ربط `tenant_id` يشبه حارس عمارة يتأكد أنك تسكن في المبنى ثم يعطيك مفتاح أي شقة تطلب رقمها؛ العزل السليم يتطلب مطابقة رقم الطابق والشقة معًا، مع تذكّر أن **حدّ التشبيه** هو وجوب إرجاع `404` لا `403` كي لا يكشف الحارس أرقام الشقق المشغولة.

### الخطوة 1 — الخادم المصاب (`Vulnerable Server`)

**التشبيه:** الاكتفاء بفحص وجود الجلسة دون ربط `tenant_id` يشبه موظف استقبال يتحقّق أنك نزيل في الفندق ثم يسلّمك فاتورة أي غرفة تطلب رقمها؛ ويتوقف التشبيه لأن استعلامات قواعد البيانات الحقيقية تتطلب أيضًا ربط `tenant_id` في شرط `WHERE` أو سياسة `RLS`.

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

**ما يحدث خطوة خطوة:**
1. يستخرج `get_invoice` رقم الفاتورة عبر `Path(id)` ويقرأ ترويسة `x-session` من `HeaderMap`.
2. يفحص `matches!(sess, Some("sess-tenant-1" | "sess-tenant-2"))` وجود جلسة صالحة فقط ويعيد `StatusCode::UNAUTHORIZED` عند غيابها، دون حفظ هوية المستأجر.
3. يقارن `if id == 101` بمعزل عن صاحب الجلسة، فيُرجع فاتورة المستأجر `#1` للمستأجر `#2` دون تفويض.

### الخطوة 2 — الاستغلال الفعلي (`curl`)

يمتلك مهاجم جلسة شرعية للمستأجر `#2` (`sess-tenant-2`)، فيغيّر رقم الفاتورة إلى `101` (التابعة للمستأجر `#1`) ويقرأ تقريرها السري بـ `200 OK`:

```bash
# مستأجر #2 يسرق فاتورة مستأجر #1 (ثغرة IDOR / BOLA):
curl -i -H "x-session: sess-tenant-2" http://127.0.0.1:3000/invoices/101
# HTTP/1.1 200 OK
# invoice #101: Q4-Report
```

### الخطوة 3 — الشرح الجذري والإصلاح المعماري في `Axum`

**التشبيه:** اشتقاق `tid` من الجلسة ومطابقة `(id, tid)` يشبه قفلًا يقرأ رقم الطابق من بطاقة النزيل قبل البحث عن الغرفة ويردّ «غير موجود» (`404`) بدل «ممنوع»؛ ويتوقف التشبيه لأن الأنظمة الإنتاجية تعزل المستأجرين داخل النوع `TenantScoped<T>` وطبقة قاعدة البيانات معًا.

نجح الهجوم لأن الخادم فحص **المصادقة فقط** وأهمل **عزل المستأجر** (`tenant_id`). نربط الآن كل استرجاع بـ `tid` المستخرَج من الجلسة، وعند اختلاف المستأجر نعيد **`404 Not Found`** (لا `403`!) لمنع **كاشف الوجود (`Existence Oracle`)**:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, extract::Path, http::{HeaderMap, StatusCode}, routing::get};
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

**ما يحدث خطوة خطوة:**
1. يشتق المعالج هوية المستأجر `tid` مباشرةً من ترويسة `x-session` (`1` أو `2`) ويعيد `StatusCode::UNAUTHORIZED` لأي جلسة غير معروفة.
2. يربط شرط الاسترجاع بزوج `(id, tid) == (101, 1)` فلا تمرّ أي فاتورة إلا لمستأجرها الفعلي.
3. عند اختلاف `tid` أو عدم وجود الرقم يُرجع `StatusCode::NOT_FOUND` موحّدًا لمنع كاشف الوجود (`Existence Oracle`).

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

---

## 1. رمز القدرة المختوم (`Actor`) ومُصدِر `AuthIssuer::try_new`

**المشكلة في جملة:** تمرير `tenant_id: u64` خامًا إلى دوال التفويض يفتح باب قبول قيمة غير موثوقة من جسم الطلب، كما أن بناء مُصدِر جلسات يعتمد على **مولّد أرقام عشوائية آمن تشفيريًا (`CSPRNG`)** يجب أن يكون قابلًا للفشل (`try_new()`).

**تشبيه حسي واضح:** `Actor` مثل بطاقة موظف مختومة برقم الشركة والإدارة يصدرها مكتب الأمن وحده؛ لا يستطيع أي موظف كتابة رقم شركة أخرى بقلم رصاص على ورقة بيضاء. **حدّ التشبيه:** إغلاق البناء يحمي داخل التطبيق، أما التحقق من التوقيع أو المخزن فيتم على حدود `HTTP`.

**صياغة Rust قبل استخدامها — `const fn`:** كتابة `const fn` قبل تعريف دالة تعني أن Rust تستطيع تقييمها أثناء الترجمة نفسها (ووقت التشغيل أيضًا) دون تخصيص ديناميكي، وهو مثالي لقراءة الحقول الثابتة داخل `Actor`.

**كود قصير:** أولًا نُبقي حقول **`Actor`** خاصة داخل `mod auth` بتعداد دور صريح (`Role::{Member, Admin}`) لا `bool` خامًا (وتجد `SessionVerifier` المختوم الكامل في الملحق):

```rust,lib
pub mod auth {
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Role {
        Member,
        Admin,
    }
    pub struct Actor {
        tid: u64,
        uid: u64,
        role: Role,
    }
    pub const fn ids(a: &Actor) -> (u64, u64, Role) {
        (a.tid, a.uid, a.role)
    }
}
```

**ما يحدث خطوة خطوة:**
1. يُخفي `mod auth` الحقول المسمّاة (`tid` و`uid` و`role`) داخل `Actor` ويعرّف `Role::{Member, Admin}` بدل أي قيمة منطقية خام.
2. تقرأ `ids` الحقول عبر `const fn` للقراءة فقط، بينما يستحيل على أي شيفرة خارج `mod auth` بناء `Actor` مباشرةً.

ثم نضيف البوابة `Actor::verify(t)` التي تُصدر `Actor` للرموز المسجّلة (`"a"` و`"m"`) وترفض أي رمز مجهول بفشل مغلق:

```rust,lib
#[derive(Clone, Copy, PartialEq, Eq)] pub enum Role {
    Member,
    Admin,
}
#[allow(dead_code)] pub struct Actor((u64, u64), Role);
impl Actor {
    pub fn verify(t: &str) -> Result<Self, &'static str> {
        match t {
            "a" => Ok(Self((1, 1), Role::Admin)),
            "m" => Ok(Self((1, 2), Role::Member)),
            _ => Err("invalid token"),
        }
    }
}
```

**ما يحدث خطوة خطوة:**
1. تُبقي البنية حقول `Actor` الخاصة محجوبة عن الخارج وتستبدل أي `bool` خام بتعداد `Role::{Member, Admin}`.
2. يقتصر بناء `Actor` على `Actor::verify(t)` التي تُصدر `Role::Admin` لـ `"a"` و`Role::Member` لـ `"m"` وترفض أي رمز غير مسجّل بـ `Err("invalid token")`.

ثانيًا، ننفّذ **`AuthIssuer::try_new`** بحيث يرفض الجلسات المنتهية (`now_unix >= exp`) بفشل مغلق:

```rust,lib
use std::collections::HashMap;
pub struct AuthIssuer { map: HashMap<&'static str, (u64, u64, u64)> }
impl AuthIssuer {
    pub fn try_new() -> Result<Self, &'static str> {
        Ok(Self { map: HashMap::new() })
    }
    pub fn register(&mut self, tok: &'static str, tid: u64, uid: u64, exp: u64) {
        self.map.insert(tok, (tid, uid, exp));
    }
    pub fn verify_at(&self, tok: &str, now: u64) -> Result<(u64, u64), &'static str> {
        let &(tid, uid, exp) = self.map.get(tok).ok_or("unknown")?;
        if now < exp { Ok((tid, uid)) } else { Err("session expired") }
    }
}
```

**ما يحدث خطوة خطوة:**
1. يُنشئ `AuthIssuer::try_new()` مخزن الجلسات القابل للفشل، وتسجّل `register` الرمز مع `(tid, uid, exp)`.
2. تبحث `verify_at` عن الرمز في `HashMap` وترفض المجهول فورًا عبر `ok_or("unknown")?`، كما ترفض المنتهي عند `now >= exp`.

وعند اختبار انتهاء الصلاحية، تُرفض الجلسة عند اللحظة `now == 1_060` بفشل مغلق:

```rust
use std::collections::HashMap;
let mut sessions = HashMap::from([("tok-u10", (1u64, 10u64, 1_060u64))]);
sessions.insert("tok-u11", (1, 11, 2_000));
let check = |tok: &str, now: u64| -> Result<(u64, u64), &'static str> {
    let &(tid, uid, exp) = sessions.get(tok).ok_or("unknown")?;
    if now < exp { Ok((tid, uid)) } else { Err("session expired") }
};
assert_eq!(check("tok-u10", 1_060), Err("session expired"));
assert_eq!(check("tok-u11", 1_060), Ok((1, 11)));
```

**ما يحدث خطوة خطوة:**
1. يفحص القيد `now < exp` الجلسة `tok-u10` عند اللحظة الحدية `1_060` فيعيد `Err("session expired")`.
2. بينما تمرّ `tok-u11` لأن `1_060 < 2_000` فتعيد `(1, 11)`.

### خطأ قريب (`Near-Miss`): محاولة تزوير `Actor` بحقوله مباشرة من خارج الوحدة

ماذا يحدث لو حاول مستدعٍ خارج وحدة `mod auth` إنشاء `Actor` مزوَّر مباشرةً؟ يمنعه مترجم Rust بخطأ **`E0451`** لأن حقول `Actor` خاصة:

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

**لماذا يفشل؟** إخفاء حقول `Actor` وختم `SessionVerifier` يجعلان الطريق الوحيد لامتلاك `Actor` هو التحقق الفعلي من جلسة مسجّلة (كما في `ttl_store::AuthIssuer` داخل [`src/access.rs`](../examples/level-06-web-security/src/access.rs)).

## 2. مثال عملي: عزل المستأجر والمالك معًا (`TenantScoped<T>`) ومدة الحياة `'a`

**المشكلة في جملة:** استرجاع فاتورة من مصفوفة عامة دون تغليفها بـ `TenantScoped<T>` أو باستخدام علم `admin: bool` خام يعرّضك لتمرير سجل لمستأجر آخر أو تزوير صلاحية المدير.

**تشبيه حسي واضح:** `TenantScoped<T>` مثل خزنة أمانات في فندق لا تُفتح إلا ببطاقة الغرفة المطابقة لرقم الطابق (`tenant_id`)؛ حتى مدير الطابق لا يفتح خزائن طابق آخر. **حدّ التشبيه:** في قاعدة البيانات نُردف هذا العزل بسياسة **أمن مستوى الصفوف في PostgreSQL (`RLS` — Row-Level Security)**.

**كود قصير:** أولًا نُغلق حقول `Actor` وتعداد `Role::{Member, Admin}` و`AuthIssuer(())` داخل وحدة `mod vault` مع الثابت المختوم `vault::ISSUER` بحيث لا تُصدر الهوية إلا عبر `verify(&self, t)`:

```rust,lib
pub mod vault {
    pub enum Role {
        Member,
        Admin,
    }
    #[allow(dead_code)] pub struct Actor(u64, Role);
    #[allow(dead_code)] pub struct AuthIssuer(());
    pub const ISSUER: AuthIssuer = AuthIssuer(());
    impl AuthIssuer {
        pub fn verify(&self, t: &str) -> Option<Actor> {
            [("a", Role::Admin), ("m", Role::Member)].into_iter()
                .find(|p| p.0 == t).map(|p| Actor(1, p.1))
        }
    }
}
```

**ما يحدث خطوة خطوة:**
1. يُخفي `mod vault` حقل `AuthIssuer(())` الخاص وحقلي `Actor(u64, Role)` مع تعداد `Role::{Member, Admin}`، بينما يوفّر الثابت `vault::ISSUER` مُصدِرًا موثوقًا غير قابل للتزوير.
2. تتحقق `AuthIssuer::verify(&self, t)` من الرموز المسجّلة (`"a"` لـ `Role::Admin` و`"m"` لـ `Role::Member` ضمن المستأجر `1`) وترفض أي رمز مجهول مثل `"forged"` بـ `None`.

ثانيًا، نُضيف غلاف **`TenantScoped<T>`** داخل `mod tenant_vault` بحيث يبقى حقل `Actor { tid }` خاصًا ولا تُقرأ القيمة إلا عند تطابق المستأجر `self.0 == a.tid`:

```rust,lib
pub mod tenant_vault {
    pub struct Actor { tid: u64 }
    pub fn verify_token(t: &str) -> Option<Actor> {
        (t == "t1").then_some(Actor { tid: 1 })
    }
    pub struct TenantScoped<T>(u64, T);
    impl<T> TenantScoped<T> {
        pub fn new(t: u64, v: T) -> Self {
            Self(t, v)
        }
        pub fn get(&self, a: &Actor) -> Option<&T> {
            (self.0 == a.tid).then_some(&self.1)
        }
    }
}
```

**ما يحدث خطوة خطوة:**
1. يُبقي `mod tenant_vault` حقل `Actor { tid }` خاصًا، فلا يُبنى `Actor` إلا بعد التحقق عبر `tenant_vault::verify_token(t)` (دون أي باني غير موثَّق يقبل `tid` خامًا).
2. يفحص `TenantScoped::get(&self, a)` تطابق المستأجر `self.0 == a.tid` فيصل العضو إلى سجلات مستأجره نفسه بينما يُمنع الوصول عبر المستأجرين.

الآن نطبّق معامل **مدة الحياة `'a`** في `fn fetch_invoice<'a>(db: &'a [TenantScoped<Invoice>], ...) -> Option<&'a Invoice>` لضمان عدم عيش المرجع المعاد أطول من `db` بصفر نسخ، بحيث يمرّ كل سجل إلزاميًا عبر `s.access(actor)` ثم يفحص المالك `inv.owner_id == actor.user_id()` أو `actor.role() == Role::Admin`:

```rust
// [خارجي: يتطلب level_06_web_security]
use level_06_web_security::access::{Actor, Role, TenantScoped};
struct Invoice {
    id: u64,
    owner_id: u64,
    memo: &'static str,
}
fn fetch_invoice<'a>(db: &'a [TenantScoped<Invoice>], a: &Actor, id: u64) -> Option<&'a Invoice> {
    db.iter().filter_map(|s| s.access(a).ok()).find(|inv| {
        inv.id == id && (inv.owner_id == a.user_id() || a.role() == Role::Admin)
    })
}
```

**ما يحدث خطوة خطوة:**
1. يمرّ `db.iter().filter_map(|s| s.access(a).ok())` على كل `TenantScoped<Invoice>` ويُسقط سجلات المستأجرين الآخرين قبل فحص محتواها.
2. تبحث `find` بعد العزل عن الفاتورة المطابقة لـ `id` بشرط ملكية المستخدم (`inv.owner_id == a.user_id()`) أو `a.role() == Role::Admin`.
3. يضمن معامل مدة الحياة `'a` بقاء المرجع المعاد `Option<&'a Invoice>` مرتبطًا بـ `db` دون نسخ، مع منع حتى المدير من رؤية مستأجر آخر.

---

## 3. منع الإسناد الجماعي (`Mass Assignment`) عبر `#[serde(deny_unknown_fields)]`

**المشكلة في جملة:** فكّ تسلسل `JSON` القادم من العميل مباشرةً إلى نموذج قاعدة البيانات (`UserModel`) يتيح للمهاجم حقن `{"role":"admin","tenant_id":1}` لتصعيد صلاحياته (**`Mass Assignment`**).

**تشبيه حسي واضح:** كائن النقل (`DTO`) مع `#[serde(deny_unknown_fields)]` مثل استمارة بنكية مطبوعة بخانتين فقط؛ إذا كتب العميل سطرًا إضافيًا بقلمه يقول «اجعلني مديرًا»، يرفض الموظف الاستمارة بالكامل (`422`). **حدّ التشبيه:** قد يكسر رفض الحقول المجهولة التوافق مع عملاء قدامى إن لم تُدر النسخ بعناية.

**كود قصير:** تعريف `UpdateProfileRequest` المقيّد بحقلَين فقط ومعالج `Axum`:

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

**ما يحدث خطوة خطوة:**
1. يقيّد هيكل `UpdateProfileRequest` الحقول المسموحة بـ `display_name` و`bio` فقط دون أي حقل صلاحيات.
2. يفرض `#[serde(deny_unknown_fields)]` رفض أي حقل دخيل مثل `role` أو `tenant_id` تلقائيًا أثناء فك `JSON`.
3. يستقبل المعالج `update_profile` الحمولة النظيفة عبر `Json<UpdateProfileRequest>` ويعيد `StatusCode::NO_CONTENT`.

---

## 4. استخراج هوية `Actor` تلقائيًا عبر `FromRequestParts` في `Axum`

**المشكلة في جملة:** تكرار كود قراءة ترويسة `Authorization` والتحقق من انتهاء الجلسة داخل كل معالج يدويًا يؤدي حتمًا إلى نسيانها في أحد المسارات الحساسة.

**تشبيه حسي واضح:** مستخرج `FromRequestParts` مثل بوابة أمن إلكترونية على مدخل المبنى: لا يدخل أي زائر إلى أي مكتب (`handler`) إلا بعد أن تمرّ بطاقته عبر القارئ تلقائيًا. **حدّ التشبيه:** يجب أن يفشل المستخرج مغلقًا (`401`) حتى عند خلل ساعة النظام (`SystemTime`).

**كود قصير:** دالة مساعدة تستخرج رمز `Bearer` وتصادق `Actor` بـ `authenticate_at` (وتجد تطبيق `FromRequestParts<Arc<AuthIssuer>>` الكامل في الملحق):

```rust
// [خارجي: يتطلب axum و level_06_web_security]
use axum::http::{HeaderMap, StatusCode, header};
use level_06_web_security::access::{Actor, AuthIssuer};
use std::time::{SystemTime, UNIX_EPOCH};

fn extract_actor(headers: &HeaderMap, issuer: &AuthIssuer) -> Result<Actor, StatusCode> {
    let tok = headers.get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH)
        .map_err(|_| StatusCode::UNAUTHORIZED)?.as_secs();
    Actor::authenticate_at(tok, issuer, now).map_err(|_| StatusCode::UNAUTHORIZED)
}
```

**ما يحدث خطوة خطوة:**
1. تقرأ `extract_actor` ترويسة `header::AUTHORIZATION` وتزيل بادئة `"Bearer "` أو تعيد `StatusCode::UNAUTHORIZED`.
2. تحسب الوقت الحالي عبر `SystemTime::now().duration_since(UNIX_EPOCH)` وتفشل مغلقًا عند أي خلل في ساعة النظام.
3. تصادق الرمز عبر `Actor::authenticate_at(tok, issuer, now)` وتحوّل أي خطأ إلى `401 Unauthorized` قبل دخول منطق العمل.

### خطأ قريب (`Near-Miss`): كشف الأسرار تلقائيًا عبر `#[derive(Debug)]`

عندما لا يطبّق `Redacted<T>` سمة `Debug`، يرفض المترجم تلقائيًا اشتقاق `#[derive(Debug)]` لأي هيكل يحتوي سرًا بخطأ **`E0277`**:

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

## 5. كشف حقن صيغ الجداول (`CSV`/`TSV Formula Injection`)

**المشكلة في جملة:** تصدير خلية تبدأ بـ `=` أو `+` أو `-` أو `@` — ولو سُبقت بمحرف خفي (`BOM` أو `ZWSP`) أو حُقنت بعد `\t`/`\n` — يجعل Excel وLibreOffice ينفّذانها كصيغة خطرة.

**تشبيه حسي واضح:** المحرف الخفي قبل `=` يشبه كتابة صيغة بحبر شفاف في بداية الخانة، بينما حقن `\t` أو `\n` في وسط الخلية يشبه تمزيق جدار الخانة لفتح خانة جديدة تبدأ بصيغة خبيثة؛ الفاحص الذي ينظر لأول حرف فقط يرى `"ok"` الآمنة ويغفل عن الخلية المحقونة بعدها. **حدّ التشبيه:** في الإنتاج نرفض أو نُعقّم فواصل التحكم أولًا ثم نضيف بادئة `'` ونترك اقتباس `RFC 4180` لمكتبة `csv`.

**كود قصير:** نمسح السلسلة كاملةً بحثًا عن `\t` و`\r` و`\n` أولًا لمنع كسر الخلية من المنتصف، ثم نزيل البادئات غير المرئية عبر `trim_start_matches` قبل فحص الحرف الفعلي الأول في `classify_tsv_cell`:

```rust,lib
pub enum CellRisk {
    Safe,
    Control(char),
    Formula(char),
}
fn is_invis(c: char) -> bool {
    c.is_whitespace() || c.is_control()
        || matches!(c, '\u{00AD}' | '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{FEFF}')
}
pub fn classify_tsv_cell(raw: &str) -> CellRisk {
    raw.chars().find(|&c| matches!(c, '\t' | '\r' | '\n')).map(CellRisk::Control)
        .or_else(|| raw.trim_start_matches(is_invis).chars().next()
            .filter(|c| matches!(c, '=' | '+' | '-' | '@')).map(CellRisk::Formula))
        .unwrap_or(CellRisk::Safe)
}
```

**ما يحدث خطوة خطوة:**
1. تمسح `raw.chars().find(...)` الخلية كاملةً أولًا، فتلتقط أي فاصل تحكم مثل `\t` في `"ok\t=CMD|x"` وتعيد `CellRisk::Control('\t')`.
2. تُزيل `trim_start_matches(is_invis)` المحارف الخفية والبادئات مثل `BOM` (`\u{FEFF}`) و`ZWSP` قبل فحص أول حرف ظاهر.
3. تختبر السلسلة `.or_else(...)` مع `.filter(...)` أول حرف فعلي ظاهر: إذا كان `=` أو `+` أو `-` أو `@` أعادت `CellRisk::Formula`، وإلا أعادت `CellRisk::Safe` عبر `.unwrap_or(CellRisk::Safe)`.

---

## 6. بنية `JPEG` الثنائية وتجريد البيانات الوصفية وإحداثيات الموقع (`EXIF`/`GPS`) قبل النشر

**المشكلة في جملة:** صور الهواتف الذكية تحمل إحداثيات `GPS` داخل مقطع `APP1/EXIF` (`0xFF 0xE1`)، وإزالتها بسذاجة تفسد بيانات المسح بعد `SOS` (`0xFF 0xDA`) حيث تُهرَّب كل `0xFF` بـ `0xFF 0x00` وتظهر علامات `RST0..=RST7`.

**تشبيه حسي واضح:** ملف `JPEG` يشبه قطار شحن بعربات مرقَّمة؛ عربة `APP1` تحمل عنوان منزلك (`GPS`)، فنفصل تلك العربة فقط مع ترك عربة البكسلات (`SOS`) سليمة. **حدّ التشبيه:** في الإنتاج نُعيد ترميز الصورة عبر حزمة `image` لتدمير `EXIF` و**الملفات متعددة الصيغ (`Polyglot` — ملف يجمع صيغة صورة وشيفرة قابلة للتنفيذ في آنٍ واحد)** معًا.

**كود قصير:** ماسح بيانات المسح بعد `SOS` (`scan_jpeg_entropy`) الذي يتجاوز حشو `0xFF 0x00` وعلامات `0xD0..=0xD7` حتى يصل للعلامة التالية:

```rust
fn scan_jpeg_entropy(data: &[u8], mut i: usize) -> Result<usize, &'static str> {
    while let Some(&b) = data.get(i) {
        if b == 0xFF {
            let start = i;
            i += data[i..].iter().take_while(|&&x| x == 0xFF).count();
            let next = *data.get(i).ok_or("truncated")?;
            if next != 0x00 && !(0xD0..=0xD7).contains(&next) {
                return Ok(start);
            }
        }
        i += 1;
    }
    Err("missing marker after SOS")
}
assert_eq!(scan_jpeg_entropy(&[0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56, 0xFF, 0xD9], 0), Ok(7));
```

**ما يحدث خطوة خطوة:**
1. تمرّ `scan_jpeg_entropy` على بايتات المسح بعد `SOS` حتى تصادف البايت `0xFF` وتحفظ موضعه في `start`.
2. تتخطى أي بايتات حشو متتالية من `0xFF` وتقرأ البايت التالي `next` مع رفض الاقتطاع بـ `Err("truncated")`.
3. تتجاهل حشو البايت `0x00` وعلامات الاستعادة `0xD0..=0xD7`، ولا تتوقف إلا عند العلامة الحقيقية التالية مثل `0xFF 0xD9` في الفهرس `7`.

---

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
fn is_public_asset_allowed(rel_path: &str) -> bool {
    let blocked = [".env", ".zip", ".tar", ".gz", ".iso", ".bak", ".sql"];
    let lower = rel_path.to_ascii_lowercase();
    let hidden = lower.split(['/', '\\']).any(|seg| seg.starts_with('.'));
    !hidden && !blocked.iter().any(|ext| lower.ends_with(ext))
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

**ما يحدث خطوة خطوة:**
1. يرفض `PageLimit::try_new` القيمة الصفرية (`limit == 0`) ويُقلّص أي قيمة تتجاوز `PageLimit::MAX` (`50`) إلى السقف الأقصى تلقائيًا.
2. تُبقي البنية حقلها خاصًا وتكشف القيمة عبر `get(&self)` فقط لضمان عدم تجاوز حدّ الترقيم.

2) مُجرّد `strip_jpeg_app1_segments` الكامل مُدرَج في القسم 3 من **الملحق** أدناه للمقارنة والتشغيل.

</details>

---

## ملحق: التحصين المتقدّم لعزل المستأجرين وحماية البيانات (Production Hardening Appendix)

بعد إتقان عزل `Actor`/`TenantScoped<T>` وDTO الصارم أعلاه، يجمع هذا الملحق البنية الموحدة لـ `fetch_invoice` ومستخرج `FromRequestParts` وضوابط حماية الملفات والتصديرات في الإنتاج:

### 1. التنفيذ الموحد لـ `TenantScoped<Invoice>` مع `SessionVerifier` المختوم وتعداد `Role`

أولًا، نختم سمة **`SessionVerifier: sealed::Sealed`** بمستقبِل `&self`، ونوفّر المُصدِر المختوم `ISSUER: StaticIssuer` مع تنفيذ `SessionVerifier` لإصدار `Actor` وتعداد `Role::{Member, Admin}` صريح (بلا `admin: bool` خام):

```rust,lib
mod sealed { pub trait Sealed {} }
pub enum Role {
    Member,
    Admin,
}
pub struct Actor(#[allow(dead_code)] Role);
pub struct StaticIssuer(#[allow(dead_code)] ());
pub const ISSUER: StaticIssuer = StaticIssuer(());
impl sealed::Sealed for StaticIssuer {}
pub trait SessionVerifier: sealed::Sealed {
  fn verify(&self, t: &str) -> Option<Actor> {
    [("adm", Role::Admin), ("mem", Role::Member)].into_iter().find(|p| p.0 == t).map(|p| Actor(p.1))
  }
}
impl SessionVerifier for StaticIssuer {}
```

**ما يحدث خطوة خطوة:**
1. تخفي الوحدة حقلي `StaticIssuer(())` و`Actor(Role)` بينما يتيح `ISSUER` للمستدعي الخارجي الحصول على مُصدِر موثوق دون القدرة على تزويره.
2. ينفّذ `StaticIssuer` سمة `SessionVerifier` المختومة لإصدار `Actor` للرمزين `"adm"` و`"mem"` فقط ورفض أي رمز مجهول بـ `None`.

ثانيًا، نربط الباني المختوم `StaticIssuer::from_store()` بدالة `verify(&self, t)` لفحص الرموز المسجّلة وإرجاع `Actor(Role)`:

```rust
enum Role {
    Member,
    Admin,
}
struct Actor(Role);
struct StaticIssuer(());
impl StaticIssuer {
    fn from_store() -> Self {
        Self(())
    }
  fn verify(&self, t: &str) -> Option<Actor> {
    [("adm", Role::Admin), ("mem", Role::Member)].into_iter().find(|p| p.0 == t).map(|p| Actor(p.1))
  }
}
assert!(matches!(StaticIssuer::from_store().verify("adm").unwrap().0, Role::Admin));
```

**ما يحدث خطوة خطوة:**
1. يبني `StaticIssuer::from_store()` المُصدِر المختوم ويصدر `Actor` للرمزين `"adm"` و`"mem"` ويرفض أي رمز مجهول بـ `None`.
2. يؤكد `assert!` عبر `matches!(..., Role::Admin)` أن الرمز `"adm"` يُصدر دور المدير فقط، بينما يُصدر `"mem"` دور العضو ويُرفض أي رمز مجهول بـ `None`.

ثم توفّر الوحدة المصدِّق المختوم `verify_actor` لبناء `Actor` من الرمز المسجّل وحده، وتعزل `fetch_invoice` السجلات حسب المستأجر أولًا ثم تفحص الملكية أو دور المدير داخل المستأجر نفسه فقط:

```rust,lib
#[derive(PartialEq, Eq)] pub enum Role {
    Member,
    Admin,
}
pub struct Actor(u64, (u64, Role));
pub fn verify_actor(t: &str) -> Option<Actor> {
    if t == "adm" { Some(Actor(1, (1, Role::Admin))) }
    else if t == "mem" { Some(Actor(1, (10, Role::Member))) }
    else { None }
}
pub fn fetch_invoice(d: &[(u64, u64, u64)], a: &Actor, k: u64) -> Option<(u64, u64, u64)> {
    d.iter().copied()
        .find(|&(t, id, o)| t == a.0 && id == k && (o == a.1.0 || a.1.1 == Role::Admin))
}
```

**ما يحدث خطوة خطوة:**
1. يُصدر `verify_actor` كائن `Actor` من الرمز المسجّل وحده (`"adm"` أو `"mem"`) بتعداد `Role::{Member, Admin}` بدل أي قيمة منطقية خام، وتعزل `fetch_invoice` السجلات حسب `a.0` أولًا ثم تفحص الملكية (`o == a.1.0`) أو دور المدير (`a.1.1 == Role::Admin`).
2. للتنفيذ المرجعي الكامل (بما فيه `TenantScoped<Invoice>` و`Actor::is_admin()`) راجع [`examples/level-06-web-security/src/access.rs`](../examples/level-06-web-security/src/access.rs) وشغّل `cargo test --manifest-path examples/Cargo.toml --locked -p level-06-web-security access`.

### 2. مستخرج `FromRequestParts<Arc<AuthIssuer>>` الكامل في `Axum`

يربط هذا المستخرج ترويسة `Authorization: Bearer` مباشرةً بحالة `AuthIssuer` قبل دخول أي معالج:

```rust
// [خارجي: يتطلب axum و level_06_web_security]
use axum::{extract::FromRequestParts, http::{StatusCode as Sc, header, request::Parts}};
use {level_06_web_security::access::{Actor, AuthIssuer}, std::sync::Arc};
use std::time::{SystemTime, UNIX_EPOCH};
struct AuthenticatedUser { actor: Actor }
impl FromRequestParts<Arc<AuthIssuer>> for AuthenticatedUser {
    type Rejection = Sc;
    async fn from_request_parts(parts: &mut Parts, state: &Arc<AuthIssuer>) -> Result<Self, Sc> {
        let u = Sc::UNAUTHORIZED;
        let token = parts.headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer ")).ok_or(u)?;
        let now_unix = SystemTime::now().duration_since(UNIX_EPOCH).or(Err(u))?.as_secs();
        Ok(Self { actor: Actor::authenticate_at(token, state.as_ref(), now_unix).or(Err(u))? })
    }
}
```

**ما يحدث خطوة خطوة:**
1. يستخرج `FromRequestParts::from_request_parts` رمز `Bearer` من `parts.headers` ويعيد `StatusCode::UNAUTHORIZED` عند غيابه.
2. يقرأ `now_unix` من `SystemTime::now()` بفشل مغلق لرفض أي ساعة نظام غير صالحة.
3. يمرّر الرمز إلى `Actor::authenticate_at(token, state.as_ref(), now_unix)` ويبني `AuthenticatedUser` (`Self { actor }`) فقط عند نجاح التحقق.

### 3. منع تسريب الأسرار والملفات الاحتياطية وبيانات `EXIF` الجغرافية

- **تصديرات آمنة وحدود الفحص المعجمي:** بثّ الملفات بعد التحقق من `owner_id` و`tenant_id` مع سقف ترقيم (`limit.min(50)`)؛ وضد الروابط الرمزية وسباق وقت الفحص إلى وقت الاستخدام (`TOCTOU`) اعتمد على **`openat2(RESOLVE_BENEATH)`** أو حزمة **`cap-std`**.
- **الأسرار والملفات النقطية:** غلّف الأسرار عبر [`secret-primitives`](../examples/secret-primitives/src/lib.rs) (`ZeroizeOnDrop` + حجب `Debug` + `ConstantTimeEq`)، وافصل دليل الملفات العامة (`ServeDir::new("./public")`) عن `.env` و`/.git/`.
- **التنفيذ المرجعي لتجريد `EXIF`:** راجع `strip_jpeg_exif_metadata` في [`src/injection.rs`](../examples/level-06-web-security/src/injection.rs)، وإليك النسخة المدمجة القابلة للتشغيل للتحدي 2 (متضمنةً `scan_jpeg_entropy` لاجتياز بيانات المسح بعد علامة `0xDA`):

أولًا، تجتاز `scan_jpeg_entropy` بيانات المسح المضغوطة بعد علامة `SOS` (`0xDA`) متخطيةً حشو `0xFF 0x00` وعلامات إعادة الضبط `RST0..RST7`:

```rust
fn scan_jpeg_entropy(data: &[u8], mut i: usize) -> Result<usize, &'static str> {
    while let Some(&b) = data.get(i) {
        if b == 0xFF {
            let ff = i;
            i += data[i..].iter().take_while(|&&x| x == 0xFF).count();
            let next = *data.get(i).ok_or("truncated scan data")?;
            if next != 0x00 && !(0xD0..=0xD7).contains(&next) {
                return Ok(ff);
            }
        }
        i += 1;
    }
    Err("missing marker after SOS")
}
assert_eq!(scan_jpeg_entropy(&[0x12, 0xFF, 0x00, 0xFF, 0xD0, 0xFF, 0xD9], 0), Ok(5));
```

**ما يحدث خطوة خطوة:**
1. تتجاوز `scan_jpeg_entropy` بايتات الحشو `0xFF 0x00` وعلامات `RST0..RST7` (`0xD0..=0xD7`) وتعيد موضع أول علامة حقيقية تالية (`0xFF 0xD9` عند الفهرس `5`).
2. إن انتهى التدفق دون علامة صالحة تعيد خطأً صريحًا (`missing marker after SOS`) بفشل مغلق.

ثانيًا، نفوّض تجريد `APP1/EXIF` الكامل إلى [`strip_jpeg_exif_metadata`](../examples/level-06-web-security/src/injection/jpeg.rs) الذي يحافظ على بيانات المسح المضغوطة بعد علامة SOS (`0xDA`) وحشو `0xFF 0x00` وعلامات `RST0..RST7` ويرفض البايتات الزائدة بعد علامة EOI (`0xD9`):

```rust
// [خارجي: يتطلب level_06_web_security]
use level_06_web_security::injection::{has_jpeg_exif_metadata, strip_jpeg_exif_metadata};
fn strip_jpeg_app1_segments(data: &[u8]) -> Result<Vec<u8>, &'static str> {
    strip_jpeg_exif_metadata(data).map_err(|_| "malformed jpeg")
}
#[test]
fn strip_exif_preserves_sos_and_rejects_trailing() {
    let jpg = [0xFF, 0xD8, 0xFF, 0xE1, 0, 10, b'E', b'x', b'i', b'f', 0, 0, 1, 2, 0xFF, 0xC0,
        0, 8, 8, 0, 1, 0, 1, 0, 0xFF, 0xDA, 0, 4, 0, 0, 0x12, 0xFF, 0x00, 0xFF, 0xD0, 0xFF, 0xD9];
    let clean = strip_jpeg_app1_segments(&jpg).unwrap();
    assert_eq!(has_jpeg_exif_metadata(&jpg), Ok(true));
    assert_eq!(has_jpeg_exif_metadata(&clean), Ok(false));
    assert!(clean.ends_with(&[0xFF, 0xD9]));
    assert!(strip_jpeg_app1_segments(&[0xFF, 0xD8, 0xFF, 0xD9, 0x41]).is_err());
}
```

**ما يحدث خطوة خطوة:**
1. تتحقق `strip_jpeg_exif_metadata` عبر تمريرة أولى كاملة من `SOI` وجميع العلامات والأبعاد و`EOI` وحساب الطول النهائي دون أي حجز ذاكرة للمدخلات المرفوضة، ثم تحجز السعة الدقيقة مرة واحدة فقط للمدخلات الصالحة مع إسقاط `APP1` (`0xE1`) والحفاظ على بيانات المسح بعد `SOS` (`0xDA`) وحشو `0xFF 0x00` وعلامات `RST0..RST7` ورفض البايتات الزائدة بعد `EOI` (`0xD9`).
2. للتنفيذ الإنتاجي الكامل والاختبارات راجع [`examples/level-06-web-security/src/injection/jpeg.rs`](../examples/level-06-web-security/src/injection/jpeg.rs) وشغّل `cargo test --manifest-path examples/Cargo.toml --locked -p level-06-web-security injection`.

### 4. خريطة ثغرات التفويض (`IDOR`، تفويض مستوى الكائن المعطوب `BOLA`، و`BFLA` ومنطق العمل)

| الفئة | آلية الهجوم | الدفاع المعماري في Rust |
| --- | --- | --- |
| **`IDOR` / `BOLA`** | تعديل معرّف المورد (`/invoices/102`) للوصول لبيانات غيرك أو الاستيلاء على حساب (`IDOR → ATO`) | استخراج `Actor` عبر `Actor::authenticate_at` وتقييد الاستعلام بـ `WHERE id = $1 AND tenant_id = $2 AND owner_id = $3` |
| **`BFLA`** (تفويض مستوى الدالة) | استدعاء مستخدم عادي لوظيفة إدارية (`DELETE /api/admin/users/7`) | فرض التحكم المبني على الأدوار والسمات (**`RBAC`/`ABAC`**) عبر مستخرج نوعي (`AdminPrincipal`) أو `tower::Layer` برفض افتراضي (**Deny-by-Default**) |
| **ترتيب الوسطاء (`Middleware`)** | الوصول لـ `/admin` بسبب إضافة طبقة المصادقة قبل المسارات الإدارية | تجميع المسارات في `Router::new().nest("/admin", admin_routes.layer(require_admin))` لأن `layer` تغطي المسارات السابقة لها فقط |
| **عزل المستأجرين (`Multi-Tenant`)** | تسريب بيانات منظمة أخرى عند نسيان فلتر `tenant_id` | تفعيل **PostgreSQL `RLS`** مع `SET LOCAL app.tenant_id` + `TenantScoped<T>` + إرجاع `404 Not Found` خارجيًا |
| **منطق العمل (`Business Logic`)** | تمرير كمية سالبة (`qty = -5`) أو تكرار قسيمة خصم | استخدام أنواع نطاق مقيدة (`NonZeroU64`, `PositiveAmount::try_from`) ترفض الصفر والسالب والفيضان |

### 5. أنماط الفشل الإنتاجية في عزل المستأجرين (`PostgreSQL RLS` ومجمّعات الاتصالات)

| نمط الفشل في الإنتاج | سبب تسرّب البيانات بين المستأجرين | الثابت الهندسي المعتمد |
| --- | --- | --- |
| **اتصال مجمّع يحتفظ بـ `app.tenant_id` سابق** | استخدام `SET app.tenant_id = ...` على مستوى الجلسة داخل مجمّع اتصالات (`sqlx::PgPool` / `PgBouncer`) فيرث الطلب التالي هوية مستأجر آخر | استخدام **`SET LOCAL app.tenant_id`** داخل معاملة صريحة (`BEGIN ... COMMIT`) فقط حتى تُصفَّر تلقائيًا عند إغلاق المعاملة |
| **تجاوز `RLS` بصمت لمالك الجدول** | دور التطبيق هو مالك الجدول أو يحمل صلاحية `BYPASSRLS` فتتجاهل PostgreSQL سياسات العزل دون أي خطأ | فصل دور الهجرة (`migrations`) عن دور التشغيل، وتطبيق **`ALTER TABLE ... FORCE ROW LEVEL SECURITY`** مع `NOBYPASSRLS` |
| **نزيف المستأجر في عمليات الدفعات والتقارير (`Batch / Export`)** | فحص ملكية المعرّف الأول في مصفوفة `ids: Vec<u64>` أو تنفيذ استعلام تقارير خلفي دون تمرير `Actor` | إلزام شرط `WHERE tenant_id = $1 AND id = ANY($2)` على مستوى الاستعلام وبوابة `TenantScoped<T>` لكل مهمة خلفية |
| **تنفيذ ملفات مرفوعة على نفس النطاق (`Same-Origin Download`)** | تقديم ملفات المستخدمين من `app.example.com/files/...` يتيح تنفيذ `HTML`/`SVG` ضمن أصل التطبيق وسرقة ملفات تعريف الارتباط | تقديم التنزيلات من نطاق معزول (`downloads-usercontent.example`) مع `Content-Disposition: attachment` و`X-Content-Type-Options: nosniff` |

---

- اربط كل استعلام وكل عملية حساسة بـ **`tenant_id` و`user_id` المستخرَجين من الجلسة الموثَّقة (`Actor`)** لا من جسم الطلب، وفعل **PostgreSQL `RLS`** وأعد `404 Not Found` لمنع `Existence Oracle`.
- افصل **DTOs** الطلبات والاستجابات بـ **`#[serde(deny_unknown_fields)]`** وأنواع نطاق مقيدة (`NonZeroU64`, `PageLimit`) لمنع `Mass Assignment` وثغرات منطق العمل وكشف جميع المستخدمين.
- غلّف كل سرّ في **`Redacted<T>`** يحجب `Debug`/`Display`، اعزل ملفات النشر عن `.env` و`/.git/`، عقّم خلايا `CSV`/`TSV` ضد حقن الصيغ، وجرّد بيانات `EXIF/GPS` عند رفع الصور.

**المصادر:** [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)، [OWASP IDOR Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html)، [PortSwigger Access Control & Business Logic Labs](https://portswigger.net/web-security/access-control)، [Serde Container Attributes (`deny_unknown_fields`)](https://serde.rs/container-attrs.html)، [`docs.rs/secrecy`](https://docs.rs/secrecy/)، [`docs.rs/csv` (RFC 4180)](https://docs.rs/csv/)، [`docs.rs/cap-std` (Capability-Based FS)](https://docs.rs/cap-std/) | **السابق:** [6.1ج استرداد الحسابات والهوية المؤسسية (`Account Recovery`, `ActionTicket<K>` & `Enterprise M2M`)](01c-account-recovery-and-enterprise-identity.md) | **التالي:** [6.3 تزوير الطلبات عبر المواقع والدفاع متعدد الطبقات (`Deep CSRF`, `Clickjacking`, `CORS` & `CSWSH`)](03-csrf-clickjacking-cors-and-cswsh.md) | **الدليل:** [دليل المستوى](./README.md)
