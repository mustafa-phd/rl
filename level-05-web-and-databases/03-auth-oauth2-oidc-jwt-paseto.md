# 5.3 المصادقة والتفويض في الويب: `OAuth 2.0` و `PKCE` و `OIDC` و `JWT` و `PASETO`

كل طلب يصل إلى واجهة `API` عبر الإنترنت هو طلب **غير موثوق** حتى يثبت هويته وصلاحياته؛ لأن أي شخص يستطيع إرسال ترويسات `HTTP` مزوّرة عبر `curl` خلال ثانية واحدة. لحماية خادمك، يفصل أمن الويب دائمًا بين سؤالين مختلفين: **المصادقة (`Authentication`)** التي تجيب عن «من أنت؟»، و**التفويض (`Authorization`)** الذي يجيب عن «ماذا يحق لك فعله؟».

**خريطة الدرس:** خادم `Axum` حقيقي بالساعة الحية ← المصادقة (`401`) مقابل التفويض (`403`) ← التأطير مسبوق الطول (`<len>:<value>`) ← بوابة `TokenEnvelope` بنمط `Typestate` ← `JWT` وتثبيت الخوارزمية ← `PASETO v4` ← `OAuth 2.0 + PKCE (S256)` ← `OIDC` (`ID Token` مقابل `Access Token`) ← مصفوفة الاختيار ← ملحق التحصين المتقدّم للإنتاج.

## خادمك الأول المحمي بالمصادقة في `Axum`

**المشكلة:** كيف يتحقّق خادم `Axum` عند حدود `HTTP` من بطاقة الدخول وصلاحيتها الزمنية مقابل الساعة الحية قبل تسليم بيانات المستخدم؟

**التشبيه:** بوابة `/me` في الخادم تشبه **بوابة دخول إلكترونية في قاعة مؤتمر**: تقرأ تذكرة الزائر وتقارن تاريخ انتهائها بساعة الحائط الحقيقية، فتفتح الباب (`200 OK`) للتذكرة السارية وتطرد المنتهية أو المزوّرة (`401 Unauthorized`)؛ ويتوقف التشبيه لأن الخادم الإنتاجي لا يقارن الرموز بقائمة نصوص ثابتة بل يتحقّق من توقيع تشفيري يغطي مطالبات الرمز.

قبل قراءة الشيفرة، تعرّف على القطع الثلاث البسيطة التي ستظهر فيها:
- **`HeaderMap`:** خريطة **ترويسات طلب `HTTP`** المرفقة بالطلب (مثل نوع البيانات أو بطاقة الدخول).
- **ترويسة `Authorization: Bearer <token>`:** الترويسة القياسية التي يرسل فيها العميل **بطاقة الدخول (`Token`)** المرفقة بالطلب؛ وكلمة `Bearer` تعني أن «حامل» هذه البطاقة يُسمح له بالمرور.
- **`now_unix()`:** دالة صغيرة تقرأ **الساعة الحقيقية للنظام** عبر `SystemTime::now()` وتحوّلها إلى عدد الثواني منذ `1970-01-01` (توقيت `Unix`) لنقارن بها وقت انتهاء الرمز.

نخزّن أوقات انتهاء الرموز داخل هيكل واضح من حقلين اسمه **`AuthConfig`** (`ok_exp` لرمز حيّ ينتهي بعد 10 دقائق، و `old_exp` لرمز منتهٍ مضى وقته) ونمرّره كحالة للخادم (`State<AuthConfig>`). عند وصول طلب إلى `/me`، يفحص المعالج الشرط **`now_unix() < exp`** ليعيد `200 OK` للرمز الصالح، أو `401 Unauthorized` للرمز المنتهي والمزوّر:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{extract::State, http::{header, HeaderMap, StatusCode}, routing::get, Router};
#[derive(Clone)] struct AuthConfig { ok_exp: u64, old_exp: u64 }
fn now_unix() -> u64 { std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs()) }
async fn me(State(c): State<AuthConfig>, h: HeaderMap) -> Result<&'static str, StatusCode> {
    let exp = match h.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        Some("Bearer tok_live_sara") => c.ok_exp, Some("Bearer tok_old_sara") => c.old_exp, _ => 0,
    };
    if now_unix() < exp { Ok("authenticated user: sara") } else { Err(StatusCode::UNAUTHORIZED) }
}
#[tokio::main] async fn main() -> std::io::Result<()> {
    let cfg = AuthConfig { ok_exp: now_unix() + 600, old_exp: now_unix().saturating_sub(10) };
    let app = Router::new().route("/me", get(me)).with_state(cfg);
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
1. تحسب `main` وقتَي `ok_exp` (بعد 600 ثانية) و`old_exp` (قبل 10 ثوانٍ) عبر `now_unix()` وتضعهما داخل `AuthConfig` المشترك في `.with_state(cfg)`.
2. يقرأ المعالج `me` ترويسة `header::AUTHORIZATION` من `HeaderMap` ويطابقها لاستخراج وقت الانتهاء `exp` (أو `0` لأي رمز مفقود أو غير معروف).
3. يقارن الشرط `now_unix() < exp` الساعة الحية بالانتهاء، فيُعيد `200 OK` لـ `tok_live_sara` ويطرد `tok_old_sara` و`wrong_token` فورًا بـ `StatusCode::UNAUTHORIZED` (`401`).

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

let encoded = encode_claims(&["sara|ops", "member"]);
println!("encoded={encoded}");
// encoded=8:sara|ops6:member
```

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

println!("ok={:?}", parse_claims("8:sara|ops6:member", 2));
// ok=Ok(["sara|ops", "member"])
```

**ما يحدث خطوة خطوة:**
1. تكتب `encode_claims` طول كل حقل بالبايتات (`field.len()`) قبل النص لتنتج `"8:sara|ops6:member"` فلا يؤثّر وجود `|` داخل القيمة.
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

أولًا، نغلق انتقال الحالة داخل وحدة **`mod auth`** مع **`mod sealed`** بحيث لا تُنتج `TokenEnvelope<Checked>` إلا عبر `fn verify`:

```rust
mod auth {
    mod sealed { pub trait Stage {} }
    pub enum Raw {}
    pub enum Checked {}
    impl sealed::Stage for Raw {}
    impl sealed::Stage for Checked {}
    pub struct TokenEnvelope<S: sealed::Stage>(std::marker::PhantomData<fn() -> S>);
    impl TokenEnvelope<Raw> {
        pub fn parse() -> Self { Self(std::marker::PhantomData) }
        pub fn verify(self, ok: bool) -> Result<TokenEnvelope<Checked>, &'static str> {
            if ok { Ok(TokenEnvelope(std::marker::PhantomData)) } else { Err("bad") }
        }
    }
}
assert!(auth::TokenEnvelope::parse().verify(true).is_ok());
```

ثانيًا، نتحقّق من التوقيع والمطالبات (`iss`/`aud`) وعمر الرمز مقابل **الساعة الحية** (`SystemTime::now()`):

```rust
fn check_token(sig_ok: bool, iss: &str, aud: &str, exp: u64, now: u64) -> Result<(), &'static str> {
    if !sig_ok { return Err("bad signature"); }
    if iss != "idp" || aud != "api" { return Err("bad claims"); }
    if now >= exp { return Err("expired"); }
    Ok(())
}

let now = std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs());
println!("live={:?}", check_token(true, "idp", "api", now + 300, now));
// live=Ok(())
println!("tampered={:?}", check_token(false, "idp", "api", now + 300, now));
// tampered=Err("bad signature")
println!("expired={:?}", check_token(true, "idp", "api", now.saturating_sub(10), now));
// expired=Err("expired")
```

**ما يحدث خطوة خطوة:**
1. تغلق `mod auth` و`mod sealed` نوعَي الحالة الفارغَين `enum Raw {}` و`enum Checked {}`، فلا تستطيع أي شيفرة خارجية بناء `TokenEnvelope<Checked>` إلا عبر `verify`.
2. تستهلك `verify(self, ok)` الغلاف الخام بالملكية وتُعيد `Ok(TokenEnvelope<Checked>)` عند النجاح أو `Err("bad")` عند الفشل.
3. تفحص `check_token` التوقيع (`sig_ok`) أولًا، ثم `iss`/`aud`، ثم تقارن `now < exp` مقابل ساعة النظام الحية فترفض الرمز المزوّر والمنتهي فورًا.

### خطأ قريب (Near-Miss): تمرير رمز غير مُتحقَّق منه إلى معالج محمي (`E0308`)

ماذا يحدث لو حاول معالج إداري قبول رمز خام (`TokenEnvelope<Raw>`) مباشرةً دون المرور بـ `verify(...)`؟ يوقفك مترجم Rust فورًا قبل تشغيل الشيفرة بخطأ `E0308`:

```rust
mod auth {
    mod sealed { pub trait Stage {} }
    pub enum Raw {}
    pub enum Checked {}
    impl sealed::Stage for Raw {}
    impl sealed::Stage for Checked {}
    pub struct TokenEnvelope<S: sealed::Stage>(std::marker::PhantomData<fn() -> S>);
    impl TokenEnvelope<Raw> {
        pub fn parse() -> Self { Self(std::marker::PhantomData) }
    }
    pub fn delete_user(_tok: &TokenEnvelope<Checked>) {}
}
let raw = auth::TokenEnvelope::parse();
// ❌ تمرير رمز خام مباشرة دون المرور بدالة التحقق
auth::delete_user(&raw); // E0308: expected &TokenEnvelope<Checked>, found &TokenEnvelope<Raw>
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

ثانيًا، نقارن البصمة المحسوبة `got` مع `expected` بزمن ثابت عبر `black_box` (في الإنتاج عبر التجزئة التشفيرية **`SHA-256`** و `subtle::ConstantTimeEq`):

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
1. تتحقق `is_valid_verifier` من طول `code_verifier` ضمن النطاق `43..=128` ومن اقتصار بايتاته على محارف `unreserved` وفق `RFC 7636`.
2. تمرّ `ct_match` على جميع البايتات عبر `zip` و`fold` وتراكم فروق `x ^ y` داخل `black_box` دون خروج مبكر.
3. تقارن `got.len() == expected.len() && black_box(diff) == 0` لتعيد `true` فقط عند التطابق التام بزمن ثابت يمنع هجمات التوقيت.

أعطانا `OAuth 2.0 + PKCE` طريقة آمنة لتفويض الصلاحيات؛ لكن ماذا لو أردنا أيضًا **تسجيل دخول المستخدم** ومعرفة «من هو هذا الشخص بالضبط»؟

---

## 6. `OpenID Connect (OIDC)`: الفرق بين `ID Token` و `Access Token`

**المشكلة:** يكتفي `OAuth 2.0` بتفويض الصلاحيات ولا يحدّد معيارًا موحّدًا لإثبات هوية المستخدم، مما يدفع التطبيقات لاستخدام `Access Token` كبديل عن تسجيل الدخول وفتح ثغرات خلط الأدوار.

**التشبيه:** داخل `OIDC`، يشبه **`ID Token`** **شهادة ميلاد موجَّهة لتطبيقك وحده** لإثبات «من المستخدم؟»، بينما يشبه **`Access Token`** **بطاقة دخول مؤقتة** تُقدَّم لخوادم الموارد لإثبات «ما الصلاحيات الممنوحة؟»؛ ويتوقف التشبيه لأن كليهما يحمل توقيع مزوّد الهوية لكن لهما جمهور (`aud`) وغرض وعمر مختلفان تمامًا.

معلومة جوهرية يخطئ فيها كثيرون: **`OAuth 2.0` وحده بروتوكول تفويض لا تسجيل دخول**؛ هو يخبرك فقط أن أحدهم وافق على منحك صلاحية، لا من هو هذا الشخص! لذلك جاء **`OpenID Connect (OIDC)`** كطبقة مصادقة فوق `OAuth 2.0` تصدر رمزين بدورين مختلفين تمامًا:

- **`ID Token` (للهوية فقط):** رمز `JWT` موقَّع يثبت هوية المستخدم **لتطبيقك وحده**؛ لا ترسله أبدًا إلى `APIs` خارجية. اربط حساب المستخدم في قاعدتك بالزوج **`(iss, sub)` معًا** لا بـ `sub` وحده؛ لأن مزوّدَين مختلفَين قد يُصدرا معرّف `sub = "42"` لشخصين مختلفين!
- **`Access Token` (للتفويض فقط):** يُرسل إلى الخوادم والموارد (`Resource Servers`) بنطاقات (`scopes`) ضيقة وعمر قصير (5–15 دقيقة).
- **حماية رابط العودة (`/callback`):** احفظ قيمة **`state`** عشوائية في كعكة `HttpOnly; SameSite=Lax` لمنع **تزوير الطلبات عبر المواقع عند الدخول (`Login CSRF` — Cross-Site Request Forgery)**، وضمّن **`nonce`** (قيمة عشوائية لمرة واحدة) داخل `ID Token` لمنع إعادة تشغيله (**Replay**).

لكن ماذا لو لم يكن هناك متصفح أصلًا — كخادم يتحدث مع خادم آخر أو سكربت سطر أوامر؟ لنجمع الصورة الكاملة في مصفوفة اختيار واضحة.

---

## 7. مفاتيح API ومصفوفة اختيار أسلوب المصادقة

**المشكلة:** استخدام أسلوب مصادقة واحد (كجلسات المتصفح أو `JWT`) لجميع البيئات — من تطبيقات الويب إلى التواصل المباشر بين الخوادم وسكربتات سطر الأوامر — يُعقّد التشغيل أو يضعف العزل الأمني.

**التشبيه:** اختيار أسلوب المصادقة يشبه **اختيار وسيلة الإثبات المناسبة للموقف**: بطاقة زيارة لمراجع شباك (`Cookie` خادمية)، جواز سفر دولي عند عبور حدود شركاء (`OIDC`/`JWT`)، أو شارة موظّف داخلية بين أقسام الشركة (`PASETO`/`API Keys`/`mTLS`)؛ ويتوقف التشبيه لأن الأنظمة الكبيرة تجمع عادةً أسلوبًا للبشر وآخر لتواصل الخدمات.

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
- **أين تتوقف الرموز عديمة الحالة؟** عند طرد موظف أو سرقة جهاز، يظل `Access Token` صالحًا حتى انتهاء `exp` ما لم تحتفظ بقائمة إلغاء `jti` قصيرة في كاش سريع أو تعتمد جلسات خادمية (`Opaque Session`) للعمليات فائقة الحساسية.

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

## ملحق: التحصين المتقدّم للإنتاج (Production Hardening Appendix)

بعد إتقان أساسيات المصادقة والرموز أعلاه، يجمع هذا الملحق الآليات الأربع التي تحمي أنظمة الإنتاج ضد قنوات التوقيت وهجمات **حجب الخدمة (`DoS` — Denial of Service)** وانحراف الساعة وسرقة الرموز:

### 1. المقارنة ثابتة الزمن (`black_box`) والتأطير الثنائي (`PAE`)

مقارنة توقيعَين عبر `==` تتوقف عند أول بايت مختلف، ما يسرّب طول البادئة الصحيحة عبر **هجمات التوقيت (`Timing Side-Channel`)**. في الإنتاج استخدم **`subtle::ConstantTimeEq`**؛ وللتوضيح بـ `std` فقط نراكم الفروق عبر `XOR` داخل `std::hint::black_box` حتى لا يحذفها المحسّن:

```rust
use std::hint::black_box;

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |acc, (&x, &y)| acc | black_box(x ^ y));
    black_box(diff) == 0
}

assert!(ct_eq(b"sig_valid_01", b"sig_valid_01"));
assert!(!ct_eq(b"sig_valid_01", b"sig_valid_02"));
println!("ct_eq verified");
// ct_eq verified
```

**شرح خطوةً بخطوة:**
1. ترفض `ct_eq` فورًا الشرائح مختلفة الطول، ثم تمرّ على جميع البايتات دون خروج مبكر عبر `zip` و`fold`.
2. يراكم التعبير `acc | black_box(x ^ y)` فروق البتات داخل حاجز تحسين يمنع المترجم من تحويل المقارنة إلى فرع شرطي.
3. تثبت اختبارات `assert!` تطابق التوقيع الصالح ورفض التوقيع المعدَّل في آخر بايت.

أما على مستوى البايتات الثنائية، فإن توقيع حقول ملتصقة مثل `"ab" + "c"` مقابل `"a" + "bc"` ينهار بسبب **غموض اللصق**؛ لذلك يسبق معيار **`PAE`** (في `PASETO v4` ومفاتيح API) عدد القطع وطول كل قطعة بـ `u64::to_le_bytes()` لجعل الترميز متباينًا (`Injective`). للتشريح السلكي والتنفيذ الكامل لـ `PAE` راجع [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).

### 2. إثبات الترويسة المختوم أحادي التحليل (`ValidatedJwtHeader`) و`SafeJwtHeader::eddsa()` وتدوير `JWKS`

عند إصدار رموز `JWT` بخوارزمية EdDSA (Ed25519)، يوفّر الباني **`SafeJwtHeader::eddsa()`** (إلى جانب `SafeJwtHeader::hs256()`) ترويسة مُثبَّتة الخوارزمية ترفض `jku` و`x5u` و`crit` وتتحقّق من `typ` و`kid` قبل التوقيع.

وعند التحقق عبر مفاتيح `JWKS` العامة، تفرض [`token-primitives`](../examples/token-primitives/src/jwt/eddsa.rs) إثباتًا مختومًا وقت الترجمة هو **`ValidatedJwtHeader`** (جميع حقوله خاصة لمنع التزوير وقت الترجمة) عبر `ValidatedJwtHeader::validate_eddsa` أو الواجهة الأحادية `verify_jwt_eddsa`.

يعتمد `ValidatedJwtHeader` تصميم **التحليل الأحادي (`Single-Parse`)** على المكدس بصفر تخصيص: تفكّ `ValidatedJwtHeader::validate_eddsa` ترويسة `Base64url` **مرة واحدة فقط** وتتحقق من الخوارزمية و`typ` الصريح و`pinned_kid` وهوامش الساعة (`<= 30s`).

ثم تستهلك `verify_eddsa_signature_and_claims` ذلك الإثبات المختوم مباشرةً دون إعادة تحليل `JSON` الترويسة، وتفشل إغلاقًا بـ `MalformedToken` إذا مُرِّر إثبات ترويسة لرمز آخر.

وفوق هذه البوابة الصارمة، يبني [`jwks.rs`](../examples/level-05-web-db/src/auth/jwks.rs) ثلاث طبقات لمنع إغراق مزوّد الهوية:
1. **بوابة الفحص المسبقة (`Pre-Lookup Gate`):** ترفض `alg: none` وأي خوارزمية غير `EdDSA` وحقل `typ` المخالف وروابط `jku`/`x5u` ومعرّف `kid` غير الآمن قبل لمس الكاش أو الشبكة؛ ويعيد `JwksError` (`Copy`) معرّفات الرفض داخل **`InlineLabel`** على المكدس بصفر تخصيص كومة.
2. **المسار السريع بلا أقفال:** يقرأ أحدث لقطة `Arc<HashMap<String, JwkEntry>>` عبر **`tokio::sync::watch`** دون حجب القراء أثناء التحديث الشبكي.
3. **المسار البطيء (`Single-Flight` + `Cancel-Safety`):** يسلسل التحديث خلف `tokio::sync::Mutex<Option<Instant>>` بساعة رتيبة ضد قفزات **بروتوكول وقت الشبكة (`NTP` — Network Time Protocol)**، ويختم `last_refresh` فور عودة `.await` (لا قبلها) ويرفض القوائم الفارغة أو المكررة قبل `send_replace`.

### 3. إلغاء `jti` وأخطاء الرفض الصفرية التخصيص والمسارات بلا استنساخ

توحّد [`token-primitives`](../examples/token-primitives/src/jwt/mod.rs) سقفي **`DEFAULT_JWT_MAX_LEEWAY_SECS = 30`** و **`DEFAULT_JWT_MAX_TOKEN_AGE_SECS = 3_600`** عبر بناة **`JwtTemporalPolicy`** (`new` و`with_uniform_leeway` و`strict_exp_nbf`) وبناة **`JwtValidationPolicy`** (`try_strict` و`try_with_max_token_age`)، فترفض `leeway > 30s` أو `Some(0)` بـ `InvalidMaxTokenAge` أو أي عمر يتجاوز `3600` ثانية بـ `TokenLifetimeExceeded` وقت البناء.

ولأن الرمز يظل مقبولًا حتى `exp + leeway`، يحتفظ مخزن إلغاء `jti` بالقيد حتى `claims.exp + leeway` (مع فشل مغلق إذا كان `retention_leeway_secs < val.leeway`) لمنع عودة رمز ملغًى للحياة («Zombie Token»). ويمثّل [`revocation.rs`](../examples/level-05-web-db/src/auth/revocation.rs) حالة الإشباع بفشل مغلق عبر تعداد ثلاثي الحالات (طبيعي، إشباع مؤقت حتى مهلة محددة، وإشباع دائم) لمنع أي تداخل بين الإشباع المؤقت والدائم.

لحماية مسارات التحقق من إغراق الطلبات غير الموثوقة (**تضخيم الذاكرة / DoS**) ومن النسخ الزائد على الكومة، تعتمد الحزم المرجعية ثلاث ركائز متكاملة:
- **أخطاء `Copy` بصفر تخصيص (`JwtError` و `JwksError` و `RevocationError`):** تخزّن أخطاء الرفض قبل المصادقة في [`token-primitives`](../examples/token-primitives/src/jwt/mod.rs) و [`jwks.rs`](../examples/level-05-web-db/src/auth/jwks.rs) و [`revocation.rs`](../examples/level-05-web-db/src/auth/revocation.rs) الملصقات غير الموثوقة داخل **`InlineLabel`** (`Copy`، مخزن مكدس بسعة 48 بايتًا من `stack-buf-primitives` ببتر UTF-8 آمن) بدل `String`، فلا يخصّص الرفض أي بايت على الكومة.
- **نقل الترويسة بلا `.clone()` (`SafeJwtHeader::hs256()` و`SafeJwtHeader::eddsa()` و`try_from_header`):** تبني `SafeJwtHeader::eddsa()` ترويسة `EdDSA` آمنة، بينما تستهلك `try_from_header` قيمة `JwtHeader` مملوكة وتنقل `typ` و`kid` مباشرةً بعد تثبيت الخوارزمية ورفض `jku`/`x5u`/`crit` دون أي استنساخ إضافي.
- **عرض الجمهور بلا تخصيص (`JwtAudience::as_display_string`):** تُعيد الدالة `Cow<'_, str>` تستعير الجمهور المفرد مباشرةً بصفر تخصيص، ولا تخصّص نصًا مملوكًا إلا عند دمج مصفوفة جماهير متعددة.

يوضّح النموذج التالي بـ `std` فقط آليتي نقل الترويسة بلا `.clone()` واستعارة الجمهور عبر `Cow<'_, str>` مع خطأ رفض مضمَّن على المكدس (`Copy`):

أولًا، نبني خطأ الرفض المضمَّن على المكدس (`StackLabel`) وننقل الترويسة `RawHdr` إلى `SafeHdr` بالملكية دون `.clone()`:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StackLabel { buf: [u8; 16], len: usize }
impl StackLabel {
    fn from_trunc(s: &str) -> Self {
        let mut buf = [0u8; 16];
        let len = s.floor_char_boundary(s.len().min(16));
        buf[..len].copy_from_slice(&s.as_bytes()[..len]);
        Self { buf, len }
    }
    fn as_str(&self) -> &str { std::str::from_utf8(&self.buf[..self.len]).unwrap() }
}

struct RawHdr { alg: String, kid: Option<String> }
#[derive(Debug)]
struct SafeHdr { kid: Option<String> }
impl TryFrom<RawHdr> for SafeHdr {
    type Error = StackLabel;
    fn try_from(h: RawHdr) -> Result<Self, Self::Error> {
        if h.alg != "HS256" { return Err(StackLabel::from_trunc(&h.alg)); }
        Ok(Self { kid: h.kid }) // نقل بالملكية بلا .clone()
    }
}

let bad = SafeHdr::try_from(RawHdr { alg: "none".into(), kid: None }).unwrap_err();
let ok = SafeHdr::try_from(RawHdr { alg: "HS256".into(), kid: Some("k1".into()) }).unwrap();
println!("rejected={} kid={:?}", bad.as_str(), ok.kid);
// rejected=none kid=Some("k1")
```

**شرح خطوةً بخطوة:**
1. يخزّن `StackLabel` اسم الخوارزمية المرفوضة داخل مصفوفة مكدس (`[u8; 16]`) مع بتر آمن لحدود `UTF-8` عبر `floor_char_boundary` بصفر تخصيص كومة.
2. تستهلك `TryFrom<RawHdr> for SafeHdr` الترويسة بالملكية فتنقل `h.kid` مباشرةً دون `.clone()` بعد تثبيت `"HS256"`.
3. يثبت السطر الأخير رفض `"none"` على المكدس وقبول `"HS256"` مع الاحتفاظ بمعرّف المفتاح `Some("k1")`.

ثانيًا، نعرض الجمهور (`Aud`) عبر `Cow<'_, str>` لاستعارة الجمهور المفرد بصفر تخصيص وتجنّب بناء `String` إلا عند دمج عدة جماهير:

```rust
use std::borrow::Cow;

enum Aud { Single(String), Multi(Vec<String>) }
impl Aud {
    fn as_display(&self) -> Cow<'_, str> {
        match self {
            Self::Single(s) => Cow::Borrowed(s.as_str()),
            Self::Multi(v) => Cow::Owned(v.join(",")),
        }
    }
}

let single = Aud::Single("api".into());
let multi = Aud::Multi(vec!["api".into(), "web".into()]);
assert!(matches!(single.as_display(), Cow::Borrowed("api")));
assert_eq!(multi.as_display(), "api,web");
println!("aud={}", single.as_display());
// aud=api
```

**شرح خطوةً بخطوة:**
1. تُعيد `Aud::as_display` قيمة `Cow::Borrowed` للجمهور المفرد فتستعير النص مباشرةً دون أي تخصيص جديد.
2. لا تبني `Cow::Owned` عبر `v.join(",")` إلا عندما يحمل الرمز مصفوفة جماهير متعددة.
3. يتحقق `assert!` و `assert_eq!` من المسارين مع طباعة `aud=api`.

### 4. الربط بالمُرسِل (`DPoP` / `mTLS`) ومستخرجات `Axum`

- **الربط بالمُرسِل:** للعمليات المالية أو الإدارية الحساسة، قيّد الرمز بالمُرسِل عبر **إثبات حيازة المفتاح التطبيقي (`DPoP` — Demonstrating Proof-of-Possession، `RFC 9449`)** أو **`mTLS` (`RFC 8705`)** حتى لا ينفع الرمز المسروق من جهاز آخر.
- **`FromRequestParts` مقابل `tower::Layer`:** استخدم مستخرج `FromRequestParts<S>` لفرض الهوية في توقيع المعالج نفسه، واستخدم `tower::Layer` لتطبيق سياسة عامة على مجموعة مسارات؛ وتذكّر أن مشاركة حالة المصادقة عبر `Arc<dyn Trait>` في خيوط `Tokio` تتطلب القيدين معًا **`Send + Sync`** وإلا يفشل الترجمة بـ `E0277`.

---

- ميّز دائمًا بين المصادقة (`401`) والتفويض (`403`)، واستخدم الساعة الحقيقية (`SystemTime::now()`) مع تأطير مسبوق الطول (`<len>:<value>`) وبوابة `TokenEnvelope` مختومة.
- ثبّت خوارزمية `JWT` على الخادم عند التكامل مع `OAuth 2.0 + PKCE (S256)` و `OIDC` (مع ربط `(iss, sub)` و `state`/`nonce`)، وفضّل `PASETO v4` للرموز الداخلية.
- في الإنتاج، قارن البصمات بزمن ثابت (`subtle::ConstantTimeEq`)، وحصّن تدوير `JWKS` بـ `Pre-Lookup Gate` و `Single-Flight` و `Cancel-Safety`، واحتفظ بإلغاء `jti` حتى `exp + leeway`.

**المصادر:** [RFC 6749 — OAuth 2.0](https://datatracker.ietf.org/doc/html/rfc6749)، [RFC 7636 — PKCE](https://datatracker.ietf.org/doc/html/rfc7636)، [RFC 9700 — OAuth 2.0 Security BCP](https://datatracker.ietf.org/doc/html/rfc9700)، [RFC 9449 — DPoP](https://datatracker.ietf.org/doc/html/rfc9449)، [RFC 8705 — OAuth 2.0 mTLS](https://datatracker.ietf.org/doc/html/rfc8705)، [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)، [RFC 7519 — JWT](https://datatracker.ietf.org/doc/html/rfc7519)، [PASETO Specification](https://paseto.io/)، [`docs.rs/jsonwebtoken`](https://docs.rs/jsonwebtoken/)، [`docs.rs/pasetors`](https://docs.rs/pasetors/)، [`docs.rs/oauth2`](https://docs.rs/oauth2/)، [`docs.rs/openidconnect`](https://docs.rs/openidconnect/)، [`docs.rs/axum-extra`](https://docs.rs/axum-extra/) | **السابق:** [5.2 قواعد البيانات: `sqlx`, `libsql`, `Diesel`, `redb`](02-databases-sqlx-libsql-diesel.md) | **التالي:** [5.3ب معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة](03b-api-keys-and-modern-access-methods.md) | **الدليل:** [دليل المستوى](./README.md)
