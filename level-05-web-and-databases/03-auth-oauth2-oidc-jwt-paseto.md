# 5.3 المصادقة والتفويض في الويب: `OAuth 2.0` و `PKCE` و `OIDC` و `JWT` و `PASETO`

كل طلب يصل إلى واجهة `API` عبر الإنترنت هو طلب **غير موثوق** حتى يثبت هويته وصلاحياته؛ لأن أي شخص يستطيع إرسال ترويسات `HTTP` مزوّرة عبر `curl` خلال ثانية واحدة. لحماية خادمك، يفصل أمن الويب دائمًا بين سؤالين مختلفين: **المصادقة (`Authentication`)** التي تجيب عن «من أنت؟»، و**التفويض (`Authorization`)** الذي يجيب عن «ماذا يحق لك فعله؟».

**خريطة الدرس:** خادم `Axum` حقيقي بالساعة الحية ← المصادقة (`401`) مقابل التفويض (`403`) ← التأطير مسبوق الطول (`<len>:<value>`) ← بوابة `TokenEnvelope` بنمط `Typestate` ← رموز الويب `JWT` وتثبيت الخوارزمية ← الرموز الأمنية المستقلة عن المنصة `PASETO v4` ← `OAuth 2.0 + PKCE (S256)` ← `OIDC` (`ID Token` مقابل `Access Token`) ← مصفوفة الاختيار ← ملحق التحصين المتقدّم للإنتاج.

## خادمك الأول المحمي بالمصادقة في `Axum`

**المشكلة:** كيف يتحقّق خادم `Axum` عند حدود `HTTP` من بطاقة الدخول وصلاحيتها الزمنية مقابل الساعة الحية قبل تسليم بيانات المستخدم؟

**التشبيه:** بوابة `/me` في الخادم تشبه **بوابة دخول إلكترونية في قاعة مؤتمر**: تقرأ تذكرة الزائر وتقارن تاريخ انتهائها بساعة الحائط الحقيقية، فتفتح الباب (`200 OK`) للتذكرة السارية وتطرد المنتهية أو المزوّرة (`401 Unauthorized`)؛ ويتوقف التشبيه لأن الخادم الإنتاجي لا يقارن الرموز بقائمة نصوص ثابتة بل يتحقّق من توقيع تشفيري يغطي مطالبات الرمز.

قبل قراءة الشيفرة، تعرّف على القطع الثلاث البسيطة التي ستظهر فيها:
- **`HeaderMap`:** خريطة **ترويسات طلب `HTTP`** المرفقة بالطلب (مثل نوع البيانات أو بطاقة الدخول).
- **ترويسة `Authorization: Bearer <token>`:** الترويسة القياسية التي يرسل فيها العميل **بطاقة الدخول (`Token`)** المرفقة بالطلب؛ وكلمة `Bearer` تعني أن «حامل» هذه البطاقة يُسمح له بالمرور.
- **`now_unix()`:** دالة صغيرة تقرأ **الساعة الحقيقية للنظام** عبر `SystemTime::now()` وتحوّلها إلى عدد الثواني منذ `1970-01-01` (توقيت `Unix`) لنقارن بها وقت انتهاء الرمز.

نخزّن أوقات انتهاء الرموز داخل هيكل واضح من حقلين اسمه **`AuthConfig`** (`ok_exp` لرمز حيّ ينتهي بعد 10 دقائق، و `old_exp` لرمز منتهٍ مضى وقته) ونمرّره كحالة للخادم (`State<AuthConfig>`). عند وصول طلب إلى `/me`، يفحص المعالج الشرط **`now_unix() < exp`** ليعيد `200 OK` للرمز الصالح، أو `401 Unauthorized` للرمز المنتهي والمزوّر:

```rust
// [خارجي: يتطلب axum = "0.8"]
use axum::{extract::State, http::{header, HeaderMap, StatusCode}};
#[derive(Clone)]
struct AuthConfig(u64, u64);
fn now_unix() -> u64 {
    std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs())
}
async fn me(State(c): State<AuthConfig>, h: HeaderMap) -> Result<&'static str, StatusCode> {
    let tok = h.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok());
    let exp = if tok == Some("Bearer tok_live_sara") { c.0 }
        else if tok == Some("Bearer tok_old_sara") { c.1 } else { 0 };
    if now_unix() < exp { Ok("authenticated user: sara") } else { Err(StatusCode::UNAUTHORIZED) }
}
```

**ما يحدث خطوة خطوة:**
1. تقرأ `now_unix()` توقيت النظام الحالي بالثواني، ويحمل `AuthConfig` وقتَي الانتهاء الصالح والمنتهي.
2. يتحقّق المعالج `me` من ترويسة `header::AUTHORIZATION` ويقارن `now_unix() < exp` قبل السماح بالمرور.

ثم نربط المعالج `me` بخادم `Axum` مع حقن وقت الانتهاء في الحالة المشتركة `State`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{extract::State, http::{header, HeaderMap, StatusCode}, routing::get, Router};
fn now_unix() -> u64 {
    std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs())
}
async fn me(State(exp): State<u64>, h: HeaderMap) -> Result<&'static str, StatusCode> {
    let ok = h.get(header::AUTHORIZATION).is_some_and(|v| v == "Bearer tok_live_sara");
    (ok && now_unix() < exp).then_some("authenticated user: sara").ok_or(StatusCode::UNAUTHORIZED)
}
#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/me", get(me)).with_state(now_unix() + 600);
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

إليك الطلبات والاستجابات الفعلية عند اختبار الخادم عبر `curl`:

```bash
# 1) رمز صالح (now_unix() < cfg.ok_exp):
curl -i -H "Authorization: Bearer tok_live_sara" http://127.0.0.1:3000/me
# HTTP/1.1 200 OK
# authenticated user: sara

# 2) رمز منتهي الصلاحية (now_unix() >= cfg.old_exp):
curl -i -H "Authorization: Bearer tok_old_sara" http://127.0.0.1:3000/me
# HTTP/1.1 401 Unauthorized

# 3) رمز مفقود أو غير معروف:
curl -i -H "Authorization: Bearer wrong_token" http://127.0.0.1:3000/me
# HTTP/1.1 401 Unauthorized
```

**ما يحدث خطوة خطوة:**
1. تحسب `main` وقت الانتهاء `now_unix() + 600` وتحقنه في المسار `/me` عبر `.with_state(...)`.
2. يقرأ المعالج `me` ترويسة `header::AUTHORIZATION` من `HeaderMap` ويتحقّق من تطابق الرمز الحيّ `Bearer tok_live_sara` وكون `now_unix() < exp`.
3. يعيد الخادم `200 OK` مع `authenticated user: sara` للرمز الصالح، ويطرد أي رمز منتهٍ أو مزوّر فورًا بـ `StatusCode::UNAUTHORIZED` (`401`).

**حدود الملكية في مسار المصادقة والرموز:**
- **هذا الدرس (`5.3`):** يمتلك **تدفقات مصادقة الويب ودورة حياة الرموز**: تفويض `OAuth 2.0` مع **إثبات المفتاح لتبادل الشيفرة (`PKCE` — Proof Key for Code Exchange)**، وطبقة الهوية `OIDC` (*OpenID Connect*)، وتدوير **مجموعة مفاتيح الويب (`JWKS` — JSON Web Key Set)**، وإلغاء `jti` في `Axum`.
- **الدروس المكملة:** يمتلك [الدرس 6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md) هجمات **الاستيلاء على الحسابات (`ATO` — Account Takeover)** ومصفوفة هجمات `JWT`، ويمتلك [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md) التشفير السلكي (**`JWS`** توقيع الويب و **`JWE`** تشفير الويب) و**تأطير التشفير المسبق (`PAE` — Pre-Authentication Encoding)** ومقارنة `PASETO v4`.

لكن لحظة: هذا الخادم الصغير يقارن الرمز بنص ثابت (`"tok_live_sara"`). ماذا لو كان لديك 100 ألف مستخدم، ولكل واحد منهم دور مختلف ووقت انتهاء مختلف؟ لا يمكننا كتابة `match` لكل مستخدم! قبل أن نبني رموزًا تحمل بيانات المستخدم داخلها، لنوضّح أولًا الفرق الدقيق بين سؤال الهوية وسؤال الصلاحية.

---

## 1. المصادقة (`Authentication`) مقابل التفويض (`Authorization`)

**المشكلة:** الخلط بين التحقق من الهوية والتحقق من الصلاحية يدفع الخوادم لإرجاع رموز حالة مضلّلة أو منح مستخدم مصادَق عليه وصولًا لموارد غيره.

**التشبيه:** فكّر في رحلة المطار: **جواز السفر** يثبت هويتك عند بوابة الجوازات («أنتِ سارة»)، بينما **تذكرة الصعود** تحدّد هل يُسمح لك بدخول درجة الأعمال أم لا.

*(حدود التشبيه: في المطار يفحص موظف واحد جوازك مرة واحدة ثم تدخل الصالة، أما في الويب فبروتوكول `HTTP` عديم الحالة — أي أن الخادم «ينسى» هويتك بين كل طلب وآخر ما لم يرفق العميل بطاقة الدخول مع كل طلب).*

- **المصادقة (`Authentication` — رمز `401`):** التحقق من الهوية («من أنت؟»). إذا لم يُرسل العميل رمزًا أو كان الرمز مزوّرًا أو منتهيًا، يعيد الخادم **`401 Unauthorized`**.
- **التفويض (`Authorization` — رمز `403`):** التحقق من الصلاحية («هل يحق لك تنفيذ هذا الإجراء؟»). إذا عرفنا أنك `sara` لكنك تطلبين حذف حساب مستخدم آخر، يعيد الخادم **`403 Forbidden`** (أو `404 Not Found` إذا أردنا إخفاء مجرد وجود المورد).
- **ملاحظة تاريخية في `HTTP`:** تسمية `401 Unauthorized` مضلّلة لغويًا؛ معناها الفعلي في المعيار هو *«غير مصادَق (`Unauthenticated`)»*، أما رفض الصلاحية بعد معرفة الهوية فحقه دائمًا `403 Forbidden`.

الآن بعد أن ميّزنا بين الهوية والصلاحية، نعود لسؤالنا العملي: **كيف نحزم بيانات المستخدم داخل الرمز نفسه دون أن تتداخل الحقول مع بعضها؟**

---

## 2. التأطير مسبوق الطول (`Length-Prefixed Framing`) لمنع غموض الحقول

**المشكلة:** دمج مطالبات المستخدم بفاصل نصي مثل `|` ثم تقطيعها بـ `split('|')` ينهار فورًا إذا احتوى اسم المستخدم نفسه على المحرف `|` (مثل `"sara|ops"`), فتتداخل الحقول وتُزوَّر الأدوار.

**التشبيه:** **التأطير مسبوق الطول (`Length-Prefixed Framing`)** يشبه **صندوق شحن يُكتَب على غلافه عدد الكيلوغرامات بدقة** بدل وضع شريط لاصق بين الطرود قد يظهر مثله داخل طرد أحدهم؛ ويتوقف التشبيه لأن التأطير يحمي حدود الحقول فقط ولا يمنع تعديل المحتوى دون توقيع تشفيري.

لكي يستطيع الخادم قراءة بيانات المستخدم مباشرةً من الرمز، نضع داخل الرمز حقولًا قصيرة تُسمّى **المطالبات (`Claims`)**. ستصادف هذه الاختصارات القياسية في كل أنظمة المصادقة الحديثة:
- **`sub` (`Subject`):** معرّف المستخدم صاحب الرمز (مثل `"sara|ops"` أو `"usr_42"`).
- **`role`:** دور المستخدم أو صلاحيته داخل النظام (مثل `"member"` أو `"admin"`).
- **`exp` (`Expiration`):** وقت انتهاء صلاحية الرمز بالثواني (`Unix timestamp`).
- **`iss` (`Issuer`):** الجهة التي أصدرت الرمز (مثل خادم الهوية `"idp"`).
- **`aud` (`Audience`):** الخدمة المستهدفة التي يُسمح لها بقبول هذا الرمز (مثل `"api"`).

بالتأطير مسبوق الطول، نسبق كل حقل بطوله بالبايت متبوعًا بنقطتين (`<len>:<value>`) مثل `8:sara|ops6:member`.

أولًا، نُرمِّز قائمة الحقول بسبق كل حقل بطوله الدقيق:

```rust
fn encode_claims(fields: &[&str]) -> String {
    let mut out = String::new();
    for field in fields {
        out.push_str(&format!("{}:{field}", field.len()));
    }
    out
}

let encoded = encode_claims(&["sara@example.com|ops", "member"]);
println!("encoded={encoded}");
// encoded=20:sara@example.com|ops6:member
```

**ما يحدث خطوة خطوة:**
1. تحسب `field.len()` طول كل مطالبة بالبايتات وتُلحقها بصيغة `<len>:<value>` داخل `out`.
2. يبقى المحرف `|` داخل `"sara@example.com|ops"` محميًا بطول الحقل `20` فلا ينكسر فصل الحقول لاحقًا.

ثانيًا، عند القراءة نقطع **العدد الدقيق من البايتات** عبر `split_at_checked(len)` ونرفض أي بايتات دخيلة (`Trailing Garbage`):

```rust
fn parse_claims(mut rest: &str, count: usize) -> Result<Vec<&str>, &'static str> {
    let mut fields = Vec::with_capacity(count);
    for _ in 0..count {
        let (len_str, after) = rest.split_once(':').ok_or("missing length")?;
        let len: usize = len_str.parse().map_err(|_| "bad length")?;
        let (val, tail) = after.split_at_checked(len).ok_or("truncated")?;
        fields.push(val);
        rest = tail;
    }
    if !rest.is_empty() { return Err("trailing garbage"); }
    Ok(fields)
}

println!("ok={:?}", parse_claims("20:sara@example.com|ops6:member", 2));
// ok=Ok(["sara@example.com|ops", "member"])
```

**ما يحدث خطوة خطوة:**
1. تكتب `encode_claims` طول كل حقل بالبايتات (`field.len()`) قبل النص لتنتج `"20:sara@example.com|ops6:member"` فلا يؤثّر وجود `@` أو `|` داخل القيمة.
2. تقرأ `parse_claims` طول الحقل عبر `split_once(':')` و`parse::<usize>()` ثم تقتطع بالضبط `len` بايتًا عبر `split_at_checked(len)` دون ذعر.
3. بعد استخراج `count` حقول، يفحص الشرط `!rest.is_empty()` غياب أي بايتات زائدة (`trailing garbage`) قبل إرجاع `Ok(fields)`.

لكن التأطير يحمي **حدود الحقول** فقط، لا **سلامتها من التزوير**: ما يزال بإمكان المهاجم تعديل `6:member` إلى `5:admin` بيده، كما قد ينسى مطوّر مستعجل استدعاء دالة التحقق أصلًا! فكيف نغلق الثغرتين معًا؟

---

## مثال عملي: بوابة التحقق `TokenEnvelope` بنمط `Typestate`

**الرمز الحامل (`Bearer Token`)** يشبه **بطاقة غرفة الفندق**: أي شخص يحمل البطاقة ويقرّبها من القفل يُسمح له بالدخول حتى تنتهي صلاحيتها عند وقت المغادرة.

*(حدود التشبيه: بطاقة الفندق المادية يصعب استنساخها دون جهاز خاص، أما الرمز النصي في الويب فيمكن نسخه في لحظة؛ لذا يجب إرساله دائمًا فوق `HTTPS` وبروتوكول **أمان طبقة النقل (`TLS`)** وحمايته من التعديل بختم تشفيري).*

لحماية مطالبات الرمز من التزوير ومن نسيان التحقق في الشيفرة، نجمع آليتين متكاملتين:

1. **وسم المصادقة التشفيري (`MAC` — Message Authentication Code / `HMAC` — Hash-based MAC):** يحسب الخادم بصمة بمفتاح سري تغطي نص المطالبات المؤطَّر كاملًا (`sub` و `role` و `exp` و `iss` و `aud`)؛ فأي تعديل في بايت واحد يُسقط التوقيع فورًا.
2. **نمط `Typestate` المختوم (`TokenEnvelope<Raw>` ← `TokenEnvelope<Checked>`):** بدل أن يعتمد أمانك على تذكّر استدعاء `verify()`، نجعل **مترجم Rust** يفرض ذلك قسرًا:
   - **`mod sealed`:** وحدة خاصة تمنع أي شيفرة خارجية من اختراع حالة جديدة لسمة `Stage`.
   - **`enum Raw {}` و `enum Checked {}` داخل `mod auth`:** نوعا حالة فارغان (`Uninhabited`) يستحيل إنشاؤهما من الخارج؛ فلا يوجد أي طريق لإنتاج `TokenEnvelope<Checked>` إلا عبر `fn verify(...)` بعد نجاح التوقيع ومطابقة `iss`/`aud` والساعة الحقيقية (`SystemTime::now()`).
   - **`PhantomData<fn() -> S>`:** علامة صفرية الحجم (`0` بايت) تحمل نوع الحالة `S` وقت الترجمة فقط دون تخزين أي بيانات إضافية وقت التشغيل.

أولًا، نوقّع المطالبات فعليًا بـ **`HMAC-SHA256`** فوق تأطير **`PAE`** عبر `token-primitives` (يدعم أسماء المستخدمين التي تحتوي على `@` مثل البريد الإلكتروني) ونتحقّق منها بمقارنة ثابتة الزمن وساعة النظام الحية **`SystemTime::now()`**:

```rust
// [خارجي: يتطلب token-primitives]
use token_primitives::{CtDigest32, Hs256Key, compute_hs256_mac_pae, constant_time_eq};
fn sign(k: &Hs256Key, sub: &str, exp: u64) -> CtDigest32 {
    compute_hs256_mac_pae(k, &[sub.as_bytes(), b"idp", b"api", &exp.to_be_bytes()])
}
fn check(k: &Hs256Key, s: &CtDigest32, sub: &str, exp: u64, now: u64) -> bool {
    constant_time_eq(s.as_slice(), sign(k, sub, exp).as_slice()) && now < exp
}
fn demo() {
    let (k, u) = (Hs256Key::new(*b"0123456789abcdef0123456789abcdef"), "sara@example.com");
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let s = sign(&k, u, t + 300);
    println!("{} | {}", check(&k, &s, u, t + 300, t), check(&k, &s, u, t - 1, t));
    // true | false
}
```

ثانيًا، نغلق انتقال الحالة داخل وحدة **`mod auth`** عبر سمة عامة مختومة **`pub trait Stage: sealed::Sealed`** وعلامتَي حالة بحقل خاص **`Raw(())`** و **`Checked(())`** (لتفادي تحذير `private_bounds` ومنع تزوير الحالة)، بحيث لا تُنتج `TokenEnvelope<Checked>` إلا عبر `fn verify` بعد نجاح وسم `HMAC-SHA256`:

```rust
// [خارجي: يتطلب token-primitives]
mod auth {
    use token_primitives::{Hs256Key as Key, compute_hs256_mac as mac, constant_time_eq as eq};
    mod sealed { pub trait Sealed {} }
    pub trait Stage: sealed::Sealed {}
    impl<T: sealed::Sealed> Stage for T {}
    pub struct Raw(());
    pub struct Checked(());
    impl sealed::Sealed for Raw {}
    impl sealed::Sealed for Checked {}
    pub struct Token<S: Stage>(std::marker::PhantomData<fn() -> S>);
    pub fn verify(_: Token<Raw>, k: &Key, m: &[u8], s: &[u8]) -> Option<Token<Checked>> {
        eq(s, mac(k, m).as_slice()).then_some(Token(Default::default()))
    }
}
```

**ما يحدث خطوة خطوة:**
1. تحسب `sign` توقيع **`HMAC-SHA256`** حقيقيًا فوق تأطير `PAE` لـ `(sub, iss, aud, exp)`، مما يقبل أسماء مستخدمين تحتوي على `@` مثل `"sara@example.com"` دون أي غموض، وتتحقق `check` بزمن ثابت مع `SystemTime::now()`.
2. تغلق `mod auth` و `pub trait Stage: sealed::Sealed` علامتَي `Raw(())` و `Checked(())` بحقول خاصة، وتُنشئ `auth::TokenEnvelope::from_raw()` غلافًا خامًا لا يتحوّل إلى `TokenEnvelope<Checked>` إلا عبر `verify` بعد نجاح `compute_hs256_mac` و`constant_time_eq`.
3. يرفض المسار أي توقيع مزوّر أو رمز منتهي الصلاحية فورًا قبل وصول الطلب إلى المعالج المحمي.

### خطأ قريب (Near-Miss): تمرير رمز غير مُتحقَّق منه إلى معالج محمي (`E0308`)

ماذا يحدث لو حاول معالج إداري قبول رمز خام (`TokenEnvelope<Raw>`) مباشرةً دون المرور بـ `verify(...)`؟ يوقفك مترجم Rust فورًا قبل تشغيل الشيفرة بخطأ `E0308`:

```rust
mod auth {
    mod sealed { pub trait Sealed {} }
    pub trait Stage: sealed::Sealed {}
    impl<T: sealed::Sealed> Stage for T {}
    pub struct Raw(());
    pub struct Checked(());
    impl sealed::Sealed for Raw {}
    impl sealed::Sealed for Checked {}
    pub struct TokenEnvelope<S: Stage>(std::marker::PhantomData<fn() -> S>);
    pub fn delete_user(tok: &TokenEnvelope<Checked>) {
        let _ = tok;
    }
}
let raw: auth::TokenEnvelope<auth::Raw> = todo!();
auth::delete_user(&raw); // ❌ E0308: expected &TokenEnvelope<Checked>, found &TokenEnvelope<Raw>
```

**لماذا يفشل؟** لأن `TokenEnvelope<Raw>` و `TokenEnvelope<Checked>` نوعان مختلفان تمامًا وقت الترجمة بصفر كلفة تشغيلية؛ وهكذا يتحوّل نسيان التحقق من ثغرة أمنية خطيرة إلى خطأ ترجمة لا يمرّ أبدًا.

الآن وقد فهمنا الآلية الجوهرية من الداخل (تأطير + توقيع + تحقق إلزامي)، ما الصيغ القياسية الجاهزة التي تستخدمها أنظمة الويب الحقيقية بدل اختراع صيغة يدوية؟

---

## 3. رموز `JWT` وتثبيت الخوارزمية (`Algorithm Pinning`)

**المشكلة:** كيف تنقل الخدمات الموزَّعة مطالبات المستخدم موقَّعةً بصيغة قياسية قابلة للتحقق دون استدعاء قاعدة البيانات في كل طلب، ودون الوقوع في ثغرات تزوير الترويسة؟

**التشبيه:** رمز **`JWT`** يشبه **بطاقة هوية شفافة مغلّفة بختم شمعي رسمي**: أي شخص يرى البيانات المكتوبة عليها (`Base64URL` للعرض لا للتشفير)، لكن أي تعديل في حرف واحد يكسر الختم التشفيري؛ ويتوقف التشبيه لأن الملصق الخارجي للبطاقة (`Header`) يكتبه العميل، فيجب أن يفرض الخادم نوع الختم المقبول (`Algorithm Pinning`) بدل الوثوق بما كُتب في الترويسة.

أشهر صيغة قياسية للرموز على الويب هي **`JWT` (`JSON Web Token` — `RFC 7519`)**. يتكوّن كل `JWT` من ثلاثة أجزاء مفصولة بنقطتين ومُرمَّزة بـ **`Base64URL`** (تحويل آمن للنص إلى أحرف تصلح داخل الروابط والترويسات):

```text
<Header>.<Payload>.<Signature>
  ├─ Header   : {"alg":"EdDSA","typ":"at+jwt","kid":"k-2026"}
  ├─ Payload  : {"iss":"https://idp.example","sub":"usr_42","aud":"api.example","exp":...}
  └─ Signature: Ed25519_Sign(private_key, Header + "." + Payload)
```

بجانب المطالبات الخمس السابقة، ستصادف ثلاث مطالبات قياسية إضافية في `JWT`:
- **`iat` (`Issued At`):** وقت إصدار الرمز بالثواني.
- **`nbf` (`Not Before`):** أقرب وقت يُسمح فيه بقبول الرمز (يرفض أي رمز مستقبلي قبل موعده).
- **`jti` (`JWT ID`):** معرّف فريد لكل رمز يُستخدم لإلغائه قبل انتهائه أو منع إعادة استخدامه.

> **تصحيح خطأ شائع جدًا:** ترميز `Base64URL` هو **ترميز للعرض فقط وليس تشفيرًا**! أي شخص يلتقط رمز `JWT` يستطيع فكّ ترميز `Payload` وقراءة كل حقوله بنص صريح. التوقيع يضمن **النزاهة والأصالة** (أنه لم يُعدَّل وصدر من الخادم) لا السرية؛ لذا **لا تضع كلمات مرور أو أسرارًا داخل `JWT` أبدًا**.

**أخطر فخ في `JWT`:** الترويسة (`Header`) قادمة من المهاجم فهي **غير موثوقة قبل التحقق من التوقيع**! إذا قرأ خادمك حقل `alg` (اسم خوارزمية التوقيع) من الترويسة ووثق به، يقع في هجومين شهيرين:
- **هجوم `alg: "none"`:** يرسل المهاجم ترويسة تقول «لا يوجد توقيع»، فتقبلها المكتبة الساذجة بلا تحقق!
- **خلط الخوارزميات (`RS256` ← `HS256`):** يغيّر المهاجم `alg` من توقيع غير متماثل (`RS256`) إلى توقيع متماثل (`HS256`) ويوقّع الرمز بالمفتاح **العام** المعروف للجميع، فيخدع الخادم ليستخدم المفتاح العام كسرّ مشترك!

**الحل الإلزامي:** ثبّت الخوارزمية المسموحة صراحةً في إعدادات الخادم (مثل **خوارزمية التوقيع الرقمي بمنحنى إدواردز `Algorithm::EdDSA`**) وتجاهل ما يطلبه العميل، وتحقق دائمًا من `iss` و `aud` و `exp` و `nbf`. للمصفوفة الكاملة لهجمات `JWT`/`OAuth`/`ATO` راجع [الدرس 6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md).

### إلغاء رموز `JWT` بصفر تخصيصات (`Borrowed-Claim Revocation`)

**المشكلة:** إذا خصّص الخادم سلاسل المطالبات (`sub` و `iss` و `aud` و `jti`) على الكومة (`Heap`) قبل فحص قائمة إلغاء `jti`، يستطيع مهاجم إغراقه برموز ملغاة لإرهاق مخصّص الذاكرة.

**التشبيه:** الفحص المستعار يشبه **حارس بوابة يقرأ رقم البطاقة من غلافها الشفاف مباشرةً** ويقارنه بقائمة الممنوعين قبل نسخ بيانات الزائر في دفتر السجل؛ ويتوقف التشبيه لأن الخادم يتحقق أولًا من التوقيع التشفيري للرمز قبل قراءة أي مطالبة داخل الحمولة.

بعد التحقق من التوقيع، نفكّ المطالبات كشرائح مستعارة (`&str`) على المكدّس ونفحص `jti` أولًا، ولا نخصّص سلاسل `String` المملوكة إلا إذا نجح الرمز في فحص الإلغاء:

```rust
struct ClaimsRef<'a>(&'a str, &'a str);
struct Claims(String, String);

fn check_revoked(c: ClaimsRef<'_>, denied: &str) -> Result<Claims, &'static str> {
    if c.1 == denied {
        return Err("revoked");
    }
    Ok(Claims(c.0.to_owned(), c.1.to_owned()))
}

let c = ClaimsRef("usr_42", "jti-9");
assert!(check_revoked(c, "jti-9").is_err());
let ok = check_revoked(ClaimsRef("usr_42", "jti-10"), "jti-9").unwrap();
println!("{} {}", ok.0, ok.1);
// usr_42 jti-10
```

**ما يحدث خطوة خطوة:**
1. يحمل الهيكل `ClaimsRef<'a>` شرائح `&'a str` مستعارة مباشرةً من مخزن فك الترميز على المكدّس دون أي تخصيص كومة.
2. تفحص `check_revoked` معرّف `c.jti` أمام القائمة المرفوضة وتُعيد `Err("revoked")` فورًا بصفر تخصيصات عند التطابق.
3. لا يُستدعى `.to_owned()` لبناء `Claims` المملوك إلا بعد اجتياز فحص الإلغاء (كما في `verify_jwt_hs256_with_claims_hook` و `verify_eddsa_signature_and_claims_with_hook` داخل `token-primitives`).

هذا يقودنا لسؤال منطقي: **أليس هناك صيغة رموز حديثة تُغلق باب ثغرات `alg` من الأساس بدل أن تطلب من كل مطوّر أن يتذكر تثبيتها؟**

---

## 4. `PASETO v4`: لماذا يلغي فخاخ `JWT`؟

**المشكلة:** الاعتماد على انضباط كل مطوّر لتثبيت حقل `alg` ورفض الترويسات الخطرة في `JWT` يبقي باب أخطاء التهيئة مفتوحًا في الخدمات الداخلية.

**التشبيه:** الفرق بين `JWT` و **`PASETO v4`** يشبه الفرق بين **باب خزنة يترك لك اختيار القفل مع كل زيارة**، وباب خزنة يأتي **بقفل فولاذي واحد قياسي مثبّت في المصنع لا يقبل التبديل**؛ ويتوقف التشبيه عندما تحتاج إلى تكامل خارجي قياسي مع مزوّدي `OIDC`، حيث يظل `JWT` المثبّت الخوارزمية هو المعيار المدعوم.

وقعت ثغرات `JWT` السابقة بسبب ميزة في تصميمه تُسمّى **مرونة الخوارزميات (`Cryptographic Agility`)** — أي السماح للرمز نفسه بأن يخبر الخادم أي خوارزمية يستخدم. صُمِّم معيار **`PASETO` (`Platform-Agnostic Security Tokens`)** لإغلاق هذا الباب جذريًا: **لا يوجد حقل `alg` أصلًا**، بل لكل إصدار حزمة تشفير واحدة حديثة وثابتة لا تقبل التفاوض:

- **`v4.local` (سرية + نزاهة):** تشفير متماثل مصادَق عليه (`XChaCha20` + `BLAKE2b`)؛ لا يستطيع العميل حتى قراءة محتوى الحمولة!
- **`v4.public` (توقيع غير متماثل):** توقيع `Ed25519` بالمفتاح الخاص؛ مناسب عندما تحتاج عدة خدمات خلفية للتحقق من الرمز بالمفتاح العام دون امتلاك مفتاح الإصدار.
- **`Implicit Assertion` (ربط سياق خفي):** يتيح إدخال قيمة سياقية مثل `tenant_id` (معرّف المستأجر) في حساب التوقيع دون كتابتها داخل الرمز، فإذا حاول مهاجم استخدام رمز مستأجر في سياق مستأجر آخر فشل التحقق تلقائيًا.

**قاعدة الاختيار السريعة:** اختر **`JWT`** للتكامل الخارجي مع **مزوّدي الهوية (`IdP` — Identity Provider)** عبر `OIDC` مع تثبيت الخوارزمية، واختر **`PASETO v4`** للرموز الداخلية (`First-Party`) بين خدماتك. للمقارنة السلكية الكاملة بين `JWT` و `PASETO v4` راجع [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).

عرفنا الآن كيف تُبنى الرموز وتُوقَّع؛ لكن **كيف يحصل تطبيق خارجي على رمز وصول لموارد مستخدم دون أن يطلب منه كلمة مرور حسابه أصلًا؟** هنا يأتي دور `OAuth 2.0`.

---

## 5. تفويض `OAuth 2.0` مع `PKCE (S256)`

**المشكلة:** كيف يمنح المستخدم تطبيقًا خارجيًا صلاحية محدودة لقراءة موارده دون أن يسلّمه كلمة مرور حسابه، ودون أن يستغل مهاجم رمز التفويض المؤقت أثناء العودة للمتصفح؟

**التشبيه:** **`OAuth 2.0`** يشبه **مفتاح خدمة صفّ السيارات (`Valet Key`)**: يتيح لك تفويض تطبيق معيّن (`Client`) بصلاحية محدودة ومؤقتة للوصول إلى موردك (`Resource Server`) عبر موافقة صريحة لدى خادم التفويض (`Authorization Server`) دون أن يرى التطبيق كلمة مرورك أبدًا.

*(حدود التشبيه: مفتاح صفّ السيارات يفتح السيارة نفسها لمن يحمله، أما في `OAuth 2.0` فيمكنك إلغاء التفويض عن بُعد في أي لحظة وتقييده بنطاقات دقيقة مثل «قراءة التقويم فقط دون حذفه»).*

ألغى معيار الأمان الحديث **`RFC 9700`** التدفقات القديمة — تحديدًا **`Implicit`** (الذي يسرّب الرمز في رابط المتصفح وسجله) وتدفق **بيانات اعتماد كلمة مرور مالك المورد (`ROPC` — Resource Owner Password Credentials)** الذي يكشف كلمة مرور المستخدم للتطبيق — وفرض تدفق **`Authorization Code + PKCE (S256)`** حتى على العملاء الخادميين:

```text
1. Client ──► يولّد سرًا عشوائيًا (code_verifier) ويحسب بصمته: code_challenge = BASE64URL(SHA256(verifier))
2. Client ──► يوجّه المتصفح إلى /authorize مرسلًا code_challenge + state (لا يرسل السر الأصلي!)
3. AuthSrv ──► يعيد رمز تفويض مؤقت (authorization_code) إلى redirect_uri المطابق حرفيًا
4. Client ──► يرسل authorization_code + code_verifier إلى /token -> يتحقق الخادم ويعطي Access Token
```

**كيف يمنع `PKCE S256` سرقة رمز التفويض؟** فكّر فيه كـ **صندوق مقفل ببصمة سرية**: أرسل تطبيقك البصمة أحادية الاتجاه (`code_challenge`) في الخطوة الأولى واحتفظ بالسرّ الأصلي (`code_verifier`) داخله. حتى لو اعترض برنامج خبيث `authorization_code` المؤقت أثناء العودة للمتصفح، لن يستطيع تبديله بـ `Access Token` لأنه لا يملك السرّ الأصلي الذي يفتح الصندوق.

*(حدود التشبيه: الصندوق المادي يُفتح بمفتاح مادي، أما هنا فالخادم يعيد حساب `SHA256(code_verifier)` ويطابقه بالبصمة `code_challenge` التي استلمها في الخطوة الأولى بزمن ثابت).*

أولًا، نتحقّق من شروط **`RFC 7636`** في `code_verifier` (طول بين `43` و `128` محرفًا من أحرف `unreserved` الآمنة في الروابط):

```rust
fn is_valid_verifier(v: &str) -> bool {
    (43..=128).contains(&v.len())
        && v.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

let ok = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
println!("valid={} | short={}", is_valid_verifier(ok), is_valid_verifier("short"));
// valid=true | short=false
```

**ما يحدث خطوة خطوة:**
1. يتحقق `(43..=128).contains(&v.len())` من وقوع طول `code_verifier` ضمن الحدود القياسية في `RFC 7636`.
2. يفحص `v.bytes().all(...)` اقتصار كل بايت على محارف `unreserved` الآمنة في الروابط فيرفض `"short"` بـ `false`.

ثانيًا، نوضّح فكرة تراكم فروق البايتات بين `got` و`expected` بالمكتبة القياسية عبر `black_box` كوسيلة إيضاح تعليمية فقط (بلا ضمان تشفيري أو ضمان مترجم لثبات الزمن؛ وفي الإنتاج نستخدم التجزئة التشفيرية **`SHA-256`** مع **`subtle::ConstantTimeEq`**):

```rust
use std::hint::black_box;

fn ct_match(got: &str, expected: &str) -> bool {
    let diff = got.bytes().zip(expected.bytes()).fold(0u8, |d, (x, y)| d | black_box(x ^ y));
    got.len() == expected.len() && black_box(diff) == 0
}

let c = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
println!("match={} | wrong={}", ct_match(c, c), ct_match(c, "wrong"));
// match=true | wrong=false
```

**ما يحدث خطوة خطوة:**
1. تمرّ `ct_match` على أزواج البايتات عبر `got.bytes().zip(expected.bytes())` وتراكم فروق `x ^ y` داخل `black_box` كتوضيح تعليمي بالمكتبة القياسية فقط (دون ضمان تشفيري ضد تحسينات المترجم أو المعالج).
2. يفحص الشرط `got.len() == expected.len() && black_box(diff) == 0` تساوي الطولين أولًا (ويختصر التنفيذ فورًا عند اختلاف الطول، كما يتوقف `zip` عند الأقصر) ثم يتحقق من `diff == 0` ليعيد `true` فقط عند التطابق التام.
3. في شيفرة الإنتاج، يجب حساب التجزئة التشفيرية **`SHA-256`** للبصمة ومقارنة البايتات عبر **`subtle::ConstantTimeEq`** لمقاومة هجمات التوقيت.

أعطانا `OAuth 2.0 + PKCE` طريقة آمنة لتفويض الصلاحيات؛ لكن ماذا لو أردنا أيضًا **تسجيل دخول المستخدم** ومعرفة «من هو هذا الشخص بالضبط»؟

---

## 6. `OpenID Connect (OIDC)`: الفرق بين `ID Token` و `Access Token`

**المشكلة:** يكتفي `OAuth 2.0` بتفويض الصلاحيات ولا يحدّد معيارًا موحّدًا لإثبات هوية المستخدم، مما يدفع التطبيقات لاستخدام `Access Token` كبديل عن تسجيل الدخول وفتح ثغرات خلط الأدوار.

**التشبيه:** داخل `OIDC`، يشبه **`ID Token`** **شهادة ميلاد موجَّهة لتطبيقك وحده** لإثبات «من المستخدم؟»، بينما يشبه **`Access Token`** **بطاقة دخول مؤقتة** تُقدَّم لخوادم الموارد لإثبات «ما الصلاحيات الممنوحة؟»؛ ويتوقف التشبيه لأن كليهما يحمل توقيع مزوّد الهوية لكن لهما جمهور (`aud`) وغرض وعمر مختلفان تمامًا.

معلومة جوهرية يخطئ فيها كثيرون: **`OAuth 2.0` وحده بروتوكول تفويض لا تسجيل دخول**؛ هو يخبرك فقط أن أحدهم وافق على منحك صلاحية، لا من هو هذا الشخص! لذلك جاء **`OpenID Connect (OIDC)`** كطبقة مصادقة فوق `OAuth 2.0` تصدر رمزين بدورين مختلفين تمامًا:

- **`ID Token` (للهوية فقط):** رمز `JWT` موقَّع يثبت هوية المستخدم **لتطبيقك وحده**؛ لا ترسله أبدًا إلى `APIs` خارجية. اربط حساب المستخدم في قاعدتك بالزوج **`(iss, sub)` معًا** لا بـ `sub` وحده؛ لأن مزوّدَين مختلفَين قد يُصدرا معرّف `sub = "42"` لشخصين مختلفين!
- **`Access Token` (للتفويض فقط):** يُرسل إلى الخوادم والموارد (`Resource Servers`) بنطاقات (`scopes`) ضيقة وعمر قصير (5–15 دقيقة).
- **حماية رابط العودة (`/callback`):** احفظ قيمة **`state`** عشوائية في ملف تعريف ارتباط بسمتَي `HttpOnly; SameSite=Lax` لمنع **تزوير الطلبات عبر المواقع عند الدخول (`Login CSRF` — Cross-Site Request Forgery)**، وضمّن **`nonce`** (قيمة عشوائية لمرة واحدة) داخل `ID Token` لمنع إعادة تشغيله (**Replay**).

### تغليف سياسة التحقق (`OidcValidationPolicy::strict`)

**المشكلة في جملة:** كشف حقول `OidcValidationPolicy` كحقول عامة (`pub`) يسمح للمستدعي بتجاوز `strict()` وتمرير `state` أو `iss` فارغين أو هامش ساعة مفرط عبر قالب الهيكل المباشر.

**التشبيه:** سياسة `OIDC` المغلَّفة تشبه **تأشيرة رسمية لا تُختَم إلا من شباك الجوازات** بعد التأكد من امتلاء كل خانة إلزامية وضبط مدة الصلاحية؛ ويتوقف التشبيه عند التحقق التشفيري لأن السياسة تضبط الثوابت المتوقّعة فقط بينما يتحقق التوقيع من أصالة الرمز.

```rust
mod oidc {
    pub struct OidcValidationPolicy<'a>(&'a str, u64, u64);
    impl<'a> OidcValidationPolicy<'a> {
        pub fn strict(iss: &'a str, leeway: u64, ttl: u64) -> Result<Self, &'static str> {
            if iss.trim().is_empty() { return Err("empty issuer"); }
            if leeway > 30 || ttl == 0 { return Err("invalid time bounds"); }
            Ok(Self(iss, leeway, ttl))
        }
        pub const fn summary(&self) -> (&'a str, u64, u64) {
            (self.0, self.1, self.2)
        }
    }
}
assert!(oidc::OidcValidationPolicy::strict("", 5, 900).is_err());
assert_eq!(oidc::OidcValidationPolicy::strict("https://idp.test", 5, 900).unwrap().summary().1, 5);
```

**ما يحدث خطوة خطوة:**
1. تُبقي وحدة `mod oidc_policy` جميع حقول `OidcValidationPolicy` خاصة فتمنع تزوير سياسة فارغة أو تعديل حقولها مباشرةً (`E0451`).
2. يتحقق الباني `strict` من عدم فراغ `state` و `iss` (و `nonce` و `aud` في التنفيذ الكامل) ومن سقف `leeway_secs <= 30` ومن كون `max_ttl_secs > 0`.
3. راجع التنفيذ المرجعي الكامل بجميع الحقول الثمانية وأخطاء `OidcError` الصفرية التخصيص في [`examples/level-05-web-db/src/auth/oidc.rs`](../examples/level-05-web-db/src/auth/oidc.rs).

لكن ماذا لو لم يكن هناك متصفح أصلًا — كخادم يتحدث مع خادم آخر أو سكربت سطر أوامر؟ لنجمع الصورة الكاملة في مصفوفة اختيار واضحة.

---

## 7. مفاتيح API ومصفوفة اختيار أسلوب المصادقة

**المشكلة:** استخدام أسلوب مصادقة واحد (كجلسات المتصفح أو `JWT`) لجميع البيئات — من تطبيقات الويب إلى التواصل المباشر بين الخوادم وسكربتات سطر الأوامر — يُعقّد التشغيل أو يضعف العزل الأمني.

**التشبيه:** اختيار أسلوب المصادقة يشبه **اختيار وسيلة الإثبات المناسبة للموقف**: بطاقة زيارة لمراجع شباك (`Cookie` خادمية)، جواز سفر دولي عند عبور حدود شركاء (`OIDC`/`JWT`)، أو شارة موظّف داخلية بين أقسام الشركة (`PASETO`/`API Keys`/التوثيق المتبادل `mTLS`)؛ ويتوقف التشبيه لأن الأنظمة الكبيرة تجمع عادةً أسلوبًا للبشر وآخر لتواصل الخدمات.

عندما يتحدث خادم مع خادم آخر أو يعمل سكربت `CLI` داخل خط `CI`، لا يوجد متصفح ولا مستخدم يضغط «تسجيل الدخول». هنا تبرز **مفاتيح API** أو **بروتوكول أمان طبقة النقل المتبادل (`mTLS` — Mutual TLS)**. يلخّص الجدول التالي أسلوب المصادقة الأنسب لكل حالة:

| الحالة | الأسلوب الأنسب | السبب الرئيسي |
| --- | --- | --- |
| تطبيق ويب تقليدي (تصيير خادمي `SSR` — *Server-Side Rendering*) | جلسة خادمية في `HttpOnly; Secure; SameSite` Cookie | إلغاء فوري وحجم صغير بلا تسريب في `localStorage` |
| تسجيل دخول موحّد (`SSO` — *Single Sign-On*) مع مزوّد خارجي | `OAuth 2.0 + PKCE (S256)` + `OIDC` (`JWT` مثبَّت) | معيار قياسي مدعوم من جميع مزوّدي الهوية |
| رموز داخلية بين خدماتك (`First-Party`) | `PASETO v4` (`v4.local` / `v4.public`) | صفر ثغرات مرونة خوارزميات + ربط `Implicit Assertion` |
| تكامل أعمال وشركاء (`B2B` — *Business-to-Business* / `CLI`) | مفاتيح API ببصمة `MAC-First` وتدوير بلا توقف | بساطة للعميل مع حصر النطاقات وسهولة الإلغاء |

لتفصيل معمارية مفاتيح API والتدوير بلا توقف ومصفوفة الأساليب السبعة، انتقل إلى [الدرس 5.3ب](03b-api-keys-and-modern-access-methods.md). وتجد التطبيق العملي الكامل في [`examples/level-05-web-db/src/auth.rs`](../examples/level-05-web-db/src/auth.rs) وتمارين المختبر في [`pkce_oidc.rs`](../exercises/ex-05-web-db/src/pkce_oidc.rs) و [`auth_tokens.rs`](../exercises/ex-05-web-db/src/auth_tokens.rs).

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نجمع بين رمز وصول قصير العمر (`JWT`/`PASETO`) و `Refresh Token` خادمي؟** لأن الرمز عديم الحالة (`Stateless`) يلغي رحلة قاعدة البيانات في كل طلب، بينما يبقى `Refresh Token` (رمز التحديث طويل العمر) في القاعدة نقطة التحكم الفورية للإلغاء وتدوير الجلسات.
- **أين تتوقف الرموز عديمة الحالة؟** عند طرد موظف أو سرقة جهاز، يظل `Access Token` صالحًا حتى انتهاء `exp` ما لم تحتفظ بقائمة إلغاء `jti` قصيرة في ذاكرة تخزين مؤقت سريعة أو تعتمد جلسات خادمية (`Opaque Session`) للعمليات فائقة الحساسية.

## خطأ شائع

- **الخطأ:** الوثوق بحقل `alg` القادم داخل ترويسة `JWT`، أو تخزين `Refresh Token` طويل العمر في `localStorage` المكشوف لهجمات **البرمجة النصية عبر المواقع (`XSS` — Cross-Site Scripting)**، أو استخدام وقت ثابت قديم بدل `SystemTime::now()`، أو تجاهل `PKCE` في العملاء الخادميين.
- **التصحيح:** ثبّت الخوارزمية على الخادم (`Algorithm::EdDSA`)، احفظ `Refresh Token` في `HttpOnly; Secure; SameSite=Lax` Cookie مع تدوير وكشف إعادة الاستخدام، استخدم ساعة النظام الحقيقية، وافرض `PKCE S256` على جميع العملاء.

## توقّع النتيجة

ماذا يطبع البرنامج التالي عند محاولة إعادة استخدام `Refresh Token` قديم (`rt_1`) بعد تدويره؟

```rust
let (mut cur, mut used, mut revoked) = ("rt_1", std::collections::HashSet::new(), false);
let mut rotate = |presented, next| {
    if revoked { return "family_revoked"; }
    if used.contains(presented) {
        revoked = true;
        return "reuse_detected_revoked_all";
    }
    if presented != cur { return "invalid_token"; }
    used.insert(presented);
    cur = next;
    "rotated"
};
let (a, b, c) = (rotate("rt_1", "rt_2"), rotate("rt_1", "rt_3"), rotate("rt_2", "rt_4"));
println!("{a} | {b} | {c}");
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`rotated | reuse_detected_revoked_all | family_revoked`**؛ إعادة تقديم `rt_1` بعد استهلاكه تكشف سرقة الرمز وتُبطل العائلة كلها فورًا، فلا يعود حتى `rt_2` الشرعي مقبولًا.
</details>

## تحدي

اكتب دالة `check_scope(granted: &[&str], required: &str) -> Result<(), u16>` تعيد `Ok(())` إذا كانت الصلاحية المطلوبة ضمن صلاحيات المستخدم، وتعيد `Err(403)` إذا لم تكن موجودة، و `Err(401)` إذا كانت قائمة الصلاحيات فارغة تمامًا (جلسة غير مصادَقة). اختبر الحالات الثلاث بـ `assert_eq!`.

<details><summary>الحل المقترح</summary>

```rust
fn check_scope(granted: &[&str], required: &str) -> Result<(), u16> {
    if granted.is_empty() {
        return Err(401);
    }
    granted.contains(&required).then_some(()).ok_or(403)
}

assert_eq!(check_scope(&[], "orders:write"), Err(401));
assert_eq!(check_scope(&["orders:read"], "orders:write"), Err(403));
assert_eq!(check_scope(&["orders:read", "orders:write"], "orders:write"), Ok(()));
println!("scope guard ok");
// scope guard ok
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

للإبقاء على هذا الدرس مركّزًا على تدفقات المصادقة والتفويض وبوابة `Typestate` التشفيرية، نُقلت تفاصيل التحصين الإنتاجي إلى [دليل التحصين المتقدّم للمستوى 5](./advanced-hardening.md)، وتشمل:
- المقارنة ثابتة الزمن الإنتاجية عبر **`subtle::ConstantTimeEq`** (مع مثال تعليمي بـ `std::hint::black_box` للمكتبة القياسية فقط بلا ضمان تشفيري لثبات الزمن) والتأطير الثنائي `PAE`.
- إثبات الترويسة المختوم أحادي التحليل (`ValidatedJwtHeader`) و`SafeJwtHeader::eddsa()` وتدوير `JWKS` بـ `Pre-Lookup Gate` و`Single-Flight` و`Cancel-Safety`.
- إلغاء `jti` حتى `exp + leeway` عبر خطّاف المطالبات المستعارة (`JwtClaimsRef`) بصفر تخصيصات كومة وأخطاء الرفض (`InlineLabel`) وعرض الجمهور عبر `Cow<'_, str>` والربط بالمُرسِل عبر إثبات حيازة المفتاح (`DPoP`/`mTLS`).
- **وحدات `auth/` (المفاتيح والرموز):** تفصل [`examples/level-05-web-db/src/auth.rs`](../examples/level-05-web-db/src/auth.rs) تدوير المفاتيح في [`auth/jwks.rs`](../examples/level-05-web-db/src/auth/jwks.rs) (`JwkEntry` و`JwksError`)، وتوقيع JWT في [`auth/jwt.rs`](../examples/level-05-web-db/src/auth/jwt.rs) (`sign_jwt_hs256` و`verify_jwt_hs256`)، وPASETO في [`auth/paseto.rs`](../examples/level-05-web-db/src/auth/paseto.rs) (`seal_paseto_v4_local` و`open_paseto_v4_local`).
- **وحدات `auth/` (PKCE والإلغاء وTypestate):** تغطّي [`auth/pkce.rs`](../examples/level-05-web-db/src/auth/pkce.rs) (`derive_pkce_s256_challenge` و`verify_pkce_s256`)، وقائمة الإلغاء في [`auth/revocation.rs`](../examples/level-05-web-db/src/auth/revocation.rs) (`RevocationList` و`RevocationStore`)، وبوابة `AuthToken` في [`auth/typestate.rs`](../examples/level-05-web-db/src/auth/typestate.rs) (`Unverified` و`Verified`).
- **حزم البدائيات المشتركة:** تفوّض الحزمة التوقيع إلى [`examples/token-primitives/src/lib.rs`](../examples/token-primitives/src/lib.rs)، وتصفير الأسرار إلى [`examples/secret-primitives/src/lib.rs`](../examples/secret-primitives/src/lib.rs)، ومخزن الإلغاء (`BoundedTtlStore` و`Clock` و`FutureDeadline`) إلى [`examples/ttl-store/src/lib.rs`](../examples/ttl-store/src/lib.rs).
- **تمارين البداية:** طبّق التحقّق العملي في [`pkce_oidc.rs`](../exercises/ex-05-web-db/src/pkce_oidc.rs) و[`auth_tokens.rs`](../exercises/ex-05-web-db/src/auth_tokens.rs).

---

- ميّز دائمًا بين المصادقة (`401`) والتفويض (`403`)، واستخدم الساعة الحقيقية (`SystemTime::now()`) مع تأطير مسبوق الطول (`<len>:<value>`) وبوابة `TokenEnvelope` مختومة.
- ثبّت خوارزمية `JWT` على الخادم عند التكامل مع `OAuth 2.0 + PKCE (S256)` و `OIDC` (مع ربط `(iss, sub)` و `state`/`nonce`)، وفضّل `PASETO v4` للرموز الداخلية.
- في الإنتاج، قارن البصمات بزمن ثابت (`subtle::ConstantTimeEq`)، وحصّن تدوير `JWKS` بـ `Pre-Lookup Gate` و `Single-Flight` و `Cancel-Safety`، واحتفظ بإلغاء `jti` حتى `exp + leeway`.

**المصادر:** [RFC 6749 — OAuth 2.0](https://datatracker.ietf.org/doc/html/rfc6749)، [RFC 7636 — PKCE](https://datatracker.ietf.org/doc/html/rfc7636)، [RFC 9700 — OAuth 2.0 Security BCP](https://datatracker.ietf.org/doc/html/rfc9700)، [RFC 9449 — DPoP](https://datatracker.ietf.org/doc/html/rfc9449)، [RFC 8705 — OAuth 2.0 mTLS](https://datatracker.ietf.org/doc/html/rfc8705)، [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)، [RFC 7519 — JWT](https://datatracker.ietf.org/doc/html/rfc7519)، [PASETO Specification](https://paseto.io/)، [`docs.rs/jsonwebtoken`](https://docs.rs/jsonwebtoken/)، [`docs.rs/pasetors`](https://docs.rs/pasetors/)، [`docs.rs/oauth2`](https://docs.rs/oauth2/)، [`docs.rs/openidconnect`](https://docs.rs/openidconnect/)، [`docs.rs/axum-extra`](https://docs.rs/axum-extra/) | **السابق:** [5.2 قواعد البيانات: `sqlx`, `libsql`, `Diesel`, `redb`](02-databases-sqlx-libsql-diesel.md) | **التالي:** [5.3ب معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة](03b-api-keys-and-modern-access-methods.md) | **الدليل:** [دليل المستوى](./README.md)
