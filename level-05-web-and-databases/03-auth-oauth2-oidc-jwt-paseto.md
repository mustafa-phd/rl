# 5.3 المصادقة والتفويض في الويب: `OAuth 2.0` و `PKCE` و `OIDC` و `JWT` و `PASETO`

كل طلب يصل إلى واجهة `API` عبر الإنترنت هو طلب **غير موثوق** حتى يثبت هويته وصلاحياته؛ لأن أي شخص يستطيع إرسال ترويسات `HTTP` مزوّرة عبر `curl` خلال ثانية واحدة. لحماية خادمك، يفصل أمن الويب دائمًا بين سؤالين مختلفين: **المصادقة (`Authentication`)** التي تجيب عن «من أنت؟»، و**التفويض (`Authorization`)** الذي يجيب عن «ماذا يحق لك فعله؟».

**خريطة الدرس:** خادم `Axum` حقيقي بالساعة الحية ← المصادقة (`401`) مقابل التفويض (`403`) ← التأطير مسبوق الطول (`<len>:<value>`) ← بوابة `TokenEnvelope` بنمط `Typestate` ← رموز الويب `JWT` وتثبيت الخوارزمية ← الرموز الأمنية المستقلة عن المنصة `PASETO v4` ← `OAuth 2.0 + PKCE (S256)` ← طبقة الهوية المفتوحة `OIDC` (`ID Token` مقابل `Access Token`) ← مصفوفة الاختيار ← ملحق التحصين المتقدّم للإنتاج.

## خادمك الأول المحمي بالمصادقة في `Axum`

**المشكلة:** كيف يتحقّق خادم `Axum` عند حدود `HTTP` من بطاقة الدخول وصلاحيتها الزمنية مقابل الساعة الحية دون أن يسمح بمرور رموز منتهية إذا تعثّرت ساعة النظام؟

**التشبيه:** بوابة `/me` في الخادم تشبه **بوابة دخول إلكترونية في قاعة مؤتمر**: تقرأ تذكرة الزائر وتقارن تاريخ انتهائها بساعة الحائط الحقيقية، فتفتح الباب (`200 OK`) للتذكرة السارية، وتطرد المنتهية أو المزوّرة (`401 Unauthorized`)، وتغلق البوابة فورًا وفق سياسة الفشل المغلق (`Fail-Closed`) إذا تعطّلت ساعة القاعة نفسها؛ ويتوقف التشبيه لأن الخادم الإنتاجي لا يقارن الرموز بقائمة نصوص ثابتة بل يتحقّق من توقيع تشفيري يغطي مطالبات الرمز.

- **`HeaderMap` وترويسة `Authorization: Bearer <token>`:** خريطة ترويسات الطلب التي يحمل فيها العميل بطاقة الدخول.
- **`now_unix() -> Result<u64, StatusCode>`:** تقرأ الساعة الحية عبر `SystemTime::now().duration_since(UNIX_EPOCH)` وتعيد `Err(StatusCode::INTERNAL_SERVER_ERROR)` إذا كانت الساعة قبل `1970-01-01`.

**لماذا يُعدّ إرجاع `0` عند خطأ الساعة ثغرة فشل مفتوح (`Fail-Open`)؟** لأن `0 < expires_at` سيصبح `true` دائمًا فيقبل رموزًا منتهية! لذلك نعالج خطأ الساعة صراحةً عند التشغيل وعبر `?` داخل `/me`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{Router, extract::State, http::{HeaderMap, StatusCode, header}, routing::get};
use std::time::{SystemTime, UNIX_EPOCH};

fn now_unix() -> Result<u64, StatusCode> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|dur| dur.as_secs())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn me(State(expires_at): State<u64>, headers: HeaderMap) -> Result<&'static str, StatusCode> {
    let now = now_unix()?;
    let valid_token = headers
        .get(header::AUTHORIZATION)
        .is_some_and(|value| value == "Bearer tok_live_sara");
    if valid_token && now < expires_at {
        Ok("authenticated user: sara")
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let started_at = now_unix()
        .map_err(|_| std::io::Error::other("system clock before UNIX_EPOCH"))?;
    let app = Router::new().route("/me", get(me)).with_state(started_at.saturating_add(600));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

إليك الطلبات والاستجابات الفعلية عند اختبار الخادم عبر `curl`:

```bash
# 1) رمز صالح (now < expires_at):
curl -i -H "Authorization: Bearer tok_live_sara" http://127.0.0.1:3000/me
# HTTP/1.1 200 OK
# authenticated user: sara

# 2) رمز منتهي الصلاحية أو مفقود أو غير معروف:
curl -i -H "Authorization: Bearer wrong_token" http://127.0.0.1:3000/me
# HTTP/1.1 401 Unauthorized
```

بهذا التصميم تفشل بوابة `/me` مغلقةً في كل الحالات: الرمز المنتهي أو المزوّر يعيد `401 Unauthorized`، وتعطّل ساعة النظام عند التشغيل يمنع بدء الخادم، وتعطّلها أثناء الطلب يعيد `500 Internal Server Error` دون السماح بمرور أي رمز.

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

سبق كل مطالبة بطولها بالبايتات (`field.len()`) يعزل المحتوى عن الفواصل تمامًا، فيبقى المحرف `|` داخل `"sara@example.com|ops"` محميًا بطول الحقل `20` دون أي غموض في الحدود.

ثانيًا، عند القراءة نقطع **العدد الدقيق من البايتات** عبر `split_at_checked(len)` ونرفض أي بايتات دخيلة (`Trailing Garbage`):

```rust
#[derive(Debug, PartialEq, Eq)]
enum ClaimsParseError {
    MissingLength,
    InvalidLength,
    Truncated,
    TrailingGarbage,
}

fn parse_claims(mut rest: &str, count: usize) -> Result<Vec<&str>, ClaimsParseError> {
    let mut fields = Vec::with_capacity(count);
    for _ in 0..count {
        let (len_str, after) = rest.split_once(':').ok_or(ClaimsParseError::MissingLength)?;
        let len: usize = len_str.parse().map_err(|_| ClaimsParseError::InvalidLength)?;
        let (value, tail) = after.split_at_checked(len).ok_or(ClaimsParseError::Truncated)?;
        fields.push(value);
        rest = tail;
    }
    if rest.is_empty() {
        Ok(fields)
    } else {
        Err(ClaimsParseError::TrailingGarbage)
    }
}
println!("ok={:?}", parse_claims("20:sara@example.com|ops6:member", 2));
// ok=Ok(["sara@example.com|ops", "member"])
```

الاعتماد على `split_at_checked(len)` يمنع الذعر عند القطع في منتصف محرف `UTF-8` أو تجاوز الطول، وشرط `rest.is_empty()` في النهاية يغلق حقن أي بايتات دخيلة بعد آخر مطالبة.

لكن التأطير يحمي **حدود الحقول** فقط، لا **سلامتها من التزوير**: ما يزال بإمكان المهاجم تعديل `6:member` إلى `5:admin` بيده، كما قد ينسى مطوّر مستعجل استدعاء دالة التحقق أصلًا! فكيف نغلق الثغرتين معًا؟

---

## مثال عملي: بوابة التحقق `TokenEnvelope` بنمط `Typestate`

**المشكلة:** تأطير المطالبات يحمي حدود الحقول فقط دون منع تزويرها أو نسيان استدعاء دالة التحقق قبل منح الصلاحية.

**التشبيه:** **الرمز الحامل (`Bearer Token`)** يشبه **بطاقة غرفة الفندق** التي تفتح الباب لمن يحملها حتى وقت المغادرة؛ وحدّ التشبيه أن الرمز النصي يُنسخ في لحظة فيجب إرساله فوق `HTTPS` وبروتوكول **أمان طبقة النقل (`TLS`)** وحمايته بختم تشفيري.

لحماية مطالبات الرمز من التزوير ومن نسيان التحقق في الشيفرة، نجمع آليتين متكاملتين:

1. **وسم المصادقة التشفيري (`MAC` — *Message Authentication Code*) ورمز المصادقة المعتمد على التجزئة (`HMAC`):** يحسب الخادم بصمة بمفتاح سري تغطي نص المطالبات المؤطَّر كاملًا (`sub` و `role` و `exp` و `iss` و `aud`)؛ فأي تعديل في بايت واحد يُسقط التوقيع فورًا.
2. **نمط `Typestate` المختوم (`TokenEnvelope<Raw>` ← `TokenEnvelope<Checked>`):** بدل أن يعتمد أمانك على تذكّر استدعاء `verify()`، نجعل **مترجم Rust** يفرض ذلك قسرًا:
   - **`mod sealed`:** وحدة خاصة تمنع أي شيفرة خارجية من اختراع حالة جديدة لسمة `Stage`.
   - **`pub struct Raw(())` و `pub struct Checked(())` داخل `mod auth`:** علامتا حالة بحقل خاص يستحيل إنشاؤهما من الخارج؛ فلا يوجد أي طريق لإنتاج `TokenEnvelope<Checked>` إلا عبر `fn verify(...)` بعد نجاح التوقيع.
   - **`PhantomData<fn() -> S>` والملكية الأحادية (`!Clone`):** علامة صفرية الحجم (`0` بايت) تحمل نوع الحالة `S` وقت الترجمة فقط، ومع منع اشتقاق `Clone` على الرمز الموثَّق وبصمة `CtDigest32` (`ZeroizeOnDrop`) يُنقل الرمز أو يُستعار كقدرة خطية دون استنساخ نسخ غير مُصفَّرة.

أولًا، نوقّع المطالبات فعليًا برمز مصادقة الرسالة **`HMAC-SHA256`** فوق تأطير **`PAE`** عبر `token-primitives` (يدعم أسماء المستخدمين التي تحتوي على `@` مثل البريد الإلكتروني) ونتحقّق منها بمقارنة ثابتة الزمن وساعة النظام الحية **`SystemTime::now()`**:

```rust
// [خارجي: يتطلب token-primitives]
use token_primitives::{CtDigest32, Hs256Key, compute_hs256_mac_pae, constant_time_eq};

fn sign_claims(key: &Hs256Key, subject: &str, expires_at: u64) -> CtDigest32 {
    compute_hs256_mac_pae(key, &[subject.as_bytes(), b"idp", b"api", &expires_at.to_be_bytes()])
}

fn verify_claims(
    key: &Hs256Key,
    signature: &CtDigest32,
    subject: &str,
    expires_at: u64,
    now_unix: u64,
) -> bool {
    let expected = sign_claims(key, subject, expires_at);
    constant_time_eq(signature.as_slice(), expected.as_slice()) && now_unix < expires_at
}

fn demo() {
    let key = Hs256Key::new(*b"0123456789abcdef0123456789abcdef");
    let subject = "sara@example.com";
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let signature = sign_claims(&key, subject, now_unix + 300);
    let active_ok = verify_claims(&key, &signature, subject, now_unix + 300, now_unix);
    let expired_ok = verify_claims(&key, &signature, subject, now_unix - 1, now_unix);
    println!("{active_ok} | {expired_ok}");
    // true | false
}
```

استخدام `compute_hs256_mac_pae` يثبّت حدود كل مطالبة تشفيريًا فلا تتصادم الحقول، بينما يجمع `verify_claims` بين المقارنة ثابتة الزمن `constant_time_eq` وساعة النظام الحية `SystemTime::now()` ليقبل الرمز الساري ويرفض المنتهي فورًا.

ثانيًا، نغلق انتقال الحالة داخل وحدة **`mod auth`** عبر سمة عامة مختومة **`pub trait Stage: sealed::Sealed`** وعلامتَي حالة بحقل خاص **`Raw(())`** و **`Checked(())`** (لتفادي تحذير `private_bounds` ومنع تزوير الحالة)، بحيث لا تُنتج `TokenEnvelope<Checked>` إلا عبر `fn verify` بعد نجاح وسم `HMAC-SHA256` المؤطَّر بـ **`PAE`**:

```rust
// [خارجي: يتطلب token-primitives]
mod auth {
    use std::marker::PhantomData;
    use token_primitives::{Hs256Key, compute_hs256_mac_pae, constant_time_eq};
    mod sealed {
        pub trait Sealed {}
    }
    pub trait Stage: sealed::Sealed {}
    impl<T: sealed::Sealed> Stage for T {}
    pub struct Raw(());
    pub struct Checked(());
    impl sealed::Sealed for Raw {}
    impl sealed::Sealed for Checked {}
    pub struct TokenEnvelope<S: Stage>(PhantomData<fn() -> S>);
    pub fn verify(
        _raw: TokenEnvelope<Raw>,
        key: &Hs256Key,
        payload: &[u8],
        mac: &[u8],
    ) -> Option<TokenEnvelope<Checked>> {
        let expected = compute_hs256_mac_pae(key, &[b"token-envelope-v1", payload]);
        constant_time_eq(mac, expected.as_slice()).then_some(TokenEnvelope(PhantomData))
    }
}
```

إخفاء حقول `Raw(())` و`Checked(())` خلف `mod auth` وختم `Stage: sealed::Sealed` يحوّل التحقق التشفيري إلى شرط ترجمة: لا طريق لإنتاج `TokenEnvelope<Checked>` إلا عبر `verify` بعد مطابقة وسم `compute_hs256_mac_pae` عبر `constant_time_eq`.

### خطأ قريب (Near-Miss): تمرير رمز غير مُتحقَّق منه إلى معالج محمي (`E0308`)

ماذا يحدث لو حاول معالج إداري قبول رمز خام (`TokenEnvelope<Raw>`) مباشرةً دون المرور بـ `verify(...)`؟ يوقفك مترجم Rust فورًا قبل تشغيل الشيفرة بخطأ `E0308`:

```rust
// ❌ تمرير غلاف خام TokenEnvelope<Raw> لدالة تتطلب TokenEnvelope<Checked>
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

**الحل الإلزامي:** ثبّت الخوارزمية على الخادم (`Algorithm::EdDSA`) وتحقق من `iss` و `aud` و `exp` و `nbf`؛ وعند تحديث `JWKS` افحص `entries.len() > max_keys` قبل `HashMap::with_capacity` لرفض الحمولات المتضخمة بـ `TooManyKeys` دون مسح اللقطة السابقة. راجع [الدرس 6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md) لمصفوفة الهجمات.

### إلغاء رموز `JWT` بصفر تخصيصات وتهيئة المخزن بفشل مغلق (`try_new`)

**المشكلة:** إذا خصّص الخادم سلاسل المطالبات على الكومة قبل فحص قائمة إلغاء `jti`، أُرهِق المخصّص برموز ملغاة. وإذا وفّر مخزن الإلغاء باني `::new()` يستدعي `Self::try_new().expect(...)`، فإن تعذّر مولّد أرقام عشوائية آمن تشفيريًا (`CSPRNG`) عند الإقلاع يُسقط الخادم بذعرٍ بدل الفشل المغلق.

**التشبيه:** الفحص المستعار يشبه **حارس بوابة يقرأ رقم البطاقة من غلافها الشفاف** قبل التسجيل، وتهيئة مخزن بمفاتيح مُعمّاة تشبه **إقفال الخزنة بمفتاح عشوائي طازج من نظام التشغيل**: عند غياب الإنتروبيا نعيد `Err(RngUnavailable)` عبر `?` لا `panic!`؛ وحدود التشبيه أن التوقيع يُفحَص أولًا.

بعد التحقق من التوقيع، نفكّ المطالبات كشرائح مستعارة (`&str`) وننشئ المخزن حصريًا عبر `try_new` (كما في `RevocationList::try_new` وتمرين [`auth_tokens.rs`](../exercises/ex-05-web-db/src/auth_tokens.rs)):

```rust,lib
#[derive(Debug, PartialEq, Eq)]
pub enum RevocationError {
    RngUnavailable,
    Revoked,
}
pub struct RevocationGuard(String);
impl RevocationGuard {
    pub fn try_new(rng: Result<[u8; 32], ()>, denied_jti: &str) -> Result<Self, RevocationError> {
        let _blinding_key = rng.map_err(|()| RevocationError::RngUnavailable)?;
        Ok(Self(denied_jti.to_owned()))
    }
    pub fn check_revoked(&self, sub: &str, jti: &str) -> Result<String, RevocationError> {
        if jti == self.0 {
            return Err(RevocationError::Revoked);
        }
        Ok(sub.to_owned())
    }
}
```

الجمع بين `RevocationGuard::try_new` (لتمرير `RngUnavailable` بـ `?` دون `new()` مسبِّب للذعر) واستعارة المطالبات (`sub`/`jti` كما في `verify_jwt_hs256_with_claims_hook`) يضمن إقلاعًا بفشل مغلق ورفضًا للرموز الملغاة بصفر تخصيصات.

هذا يقودنا لسؤال منطقي: **أليس هناك صيغة رموز حديثة تُغلق باب ثغرات `alg` من الأساس بدل أن تطلب من كل مطوّر أن يتذكر تثبيتها؟**

## 4. `PASETO v4`: لماذا يلغي فخاخ `JWT`؟

**المشكلة:** الاعتماد على انضباط كل مطوّر لتثبيت حقل `alg` ورفض الترويسات الخطرة في `JWT` يبقي باب أخطاء التهيئة مفتوحًا في الخدمات الداخلية.

**التشبيه:** الفرق بين `JWT` و **`PASETO v4`** يشبه الفرق بين **باب خزنة يترك لك اختيار القفل مع كل زيارة**، وباب خزنة يأتي **بقفل فولاذي واحد قياسي مثبّت في المصنع لا يقبل التبديل**؛ ويتوقف التشبيه عندما تحتاج إلى تكامل خارجي قياسي مع مزوّدي `OIDC`، حيث يظل `JWT` المثبّت الخوارزمية هو المعيار المدعوم.

وقعت ثغرات `JWT` السابقة بسبب ميزة في تصميمه تُسمّى **مرونة الخوارزميات (`Cryptographic Agility`)** — أي السماح للرمز نفسه بأن يخبر الخادم أي خوارزمية يستخدم. صُمِّم معيار **`PASETO` (`Platform-Agnostic Security Tokens`)** لإغلاق هذا الباب جذريًا: **لا يوجد حقل `alg` أصلًا**، بل لكل إصدار حزمة تشفير واحدة حديثة وثابتة لا تقبل التفاوض:

- **`v4.local` (سرية + نزاهة):** تشفير متماثل مصادَق عليه (`XChaCha20` + `BLAKE2b`)؛ لا يستطيع العميل حتى قراءة محتوى الحمولة!
- **`v4.public` (توقيع غير متماثل):** توقيع `Ed25519` بالمفتاح الخاص؛ مناسب عندما تحتاج عدة خدمات خلفية للتحقق من الرمز بالمفتاح العام دون امتلاك مفتاح الإصدار.
- **`Implicit Assertion` (ربط سياق خفي):** يتيح إدخال قيمة سياقية مثل `tenant_id` (معرّف المستأجر) في حساب التوقيع دون كتابتها داخل الرمز، فإذا حاول مهاجم استخدام رمز مستأجر في سياق مستأجر آخر فشل التحقق تلقائيًا.

**قاعدة الاختيار السريعة:** اختر **`JWT`** للتكامل الخارجي مع **مزوّدي الهوية (`IdP` — Identity Provider)** عبر `OIDC` مع تثبيت الخوارزمية، واختر **`PASETO v4`** للرموز الداخلية (`First-Party`) بين خدماتك. للمقارنة السلكية الكاملة بين `JWT` و `PASETO v4` راجع [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).

عرفنا الآن كيف تُبنى الرموز وتُوقَّع؛ لكن **كيف يحصل تطبيق خارجي على رمز وصول لموارد مستخدم دون أن يطلب منه كلمة مرور حسابه أصلًا؟** هنا يأتي دور `OAuth 2.0`.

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
fn is_valid_verifier(verifier: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
}

let valid_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
println!(
    "valid={} | short={}",
    is_valid_verifier(valid_verifier),
    is_valid_verifier("short")
);
// valid=true | short=false
```

فرض نطاق الطول `(43..=128)` وقصر البايتات على محارف `unreserved` يطابق `RFC 7636` ويمنع قبول `code_verifier` ضعيف الإنتروبيا أو يحوي محارف غير آمنة للروابط.

ثانيًا، نوضّح فكرة تراكم فروق البايتات بين `got` و`expected` بالمكتبة القياسية عبر `black_box` كوسيلة إيضاح تعليمية فقط (بلا ضمان تشفيري أو ضمان مترجم لثبات الزمن؛ وفي الإنتاج نستخدم التجزئة التشفيرية **`SHA-256`** مع **`subtle::ConstantTimeEq`**):

```rust
use std::hint::black_box;

fn ct_match(got: &str, expected: &str) -> bool {
    let diff = got
        .bytes()
        .zip(expected.bytes())
        .fold(0u8, |acc, (lhs, rhs)| acc | black_box(lhs ^ rhs));
    got.len() == expected.len() && black_box(diff) == 0
}

let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
println!("match={} | wrong={}", ct_match(challenge, challenge), ct_match(challenge, "wrong"));
// match=true | wrong=false
```

تراكم `lhs ^ rhs` داخل `black_box` يشرح فكرة عدم التوقف عند أول بايت مختلف بالمكتبة القياسية فقط، لكنه لا يمنح ضمان ثبات زمن ضد تحسينات المترجم (كما أن `zip` يتوقف عند الأقصر)؛ لذا يعتمد الإنتاج دائمًا على `SHA-256` و`subtle::ConstantTimeEq`.

أعطانا `OAuth 2.0 + PKCE` طريقة آمنة لتفويض الصلاحيات؛ لكن ماذا لو أردنا أيضًا **تسجيل دخول المستخدم** ومعرفة «من هو هذا الشخص بالضبط»؟

## 6. `OpenID Connect (OIDC)`: الفرق بين `ID Token` و `Access Token`

**المشكلة:** يكتفي `OAuth 2.0` بتفويض الصلاحيات ولا يحدّد معيارًا موحّدًا لإثبات هوية المستخدم، مما يدفع التطبيقات لاستخدام `Access Token` كبديل عن تسجيل الدخول وفتح ثغرات خلط الأدوار.

**التشبيه:** داخل `OIDC`، يشبه **`ID Token`** **شهادة ميلاد موجَّهة لتطبيقك وحده** لإثبات «من المستخدم؟»، بينما يشبه **`Access Token`** **بطاقة دخول مؤقتة** تُقدَّم لخوادم الموارد لإثبات «ما الصلاحيات الممنوحة؟»؛ ويتوقف التشبيه لأن كليهما يحمل توقيع مزوّد الهوية لكن لهما جمهور (`aud`) وغرض وعمر مختلفان تمامًا.

معلومة جوهرية يخطئ فيها كثيرون: **`OAuth 2.0` وحده بروتوكول تفويض لا تسجيل دخول**؛ هو يخبرك فقط أن أحدهم وافق على منحك صلاحية، لا من هو هذا الشخص! لذلك جاء **`OpenID Connect (OIDC)`** كطبقة مصادقة فوق `OAuth 2.0` تصدر رمزين بدورين مختلفين تمامًا:

- **`ID Token` (للهوية فقط):** رمز `JWT` موقَّع يثبت هوية المستخدم **لتطبيقك وحده**؛ لا ترسله أبدًا إلى `APIs` خارجية. اربط حساب المستخدم في قاعدتك بالزوج **`(iss, sub)` معًا** لا بـ `sub` وحده؛ لأن مزوّدَين مختلفَين قد يُصدرا معرّف `sub = "42"` لشخصين مختلفين!
- **`Access Token` (للتفويض فقط):** يُرسل إلى الخوادم والموارد (`Resource Servers`) بنطاقات (`scopes`) ضيقة وعمر قصير (5–15 دقيقة).
- **حماية رابط العودة (`/callback`):** احفظ قيمة **`state`** عشوائية في ملف تعريف ارتباط بسمتَي `HttpOnly; SameSite=Lax` لمنع **تزوير الطلبات عبر المواقع عند الدخول (`Login CSRF` — Cross-Site Request Forgery)**، وضمّن **`nonce`** (قيمة عشوائية لمرة واحدة) داخل `ID Token` لمنع إعادة تشغيله (**Replay**).

### تغليف سياسة التحقق (`OidcValidationPolicy::strict`)

لا يكفي التحقق من وجود `state` و`nonce` و`iss` و`aud` و`now_unix`؛ بل يجب إخفاء الحقول داخل `mod oidc_policy` ومنع بناء سياسة ناقصة أو فضفاضة دون سقف أعلى لعمر الرمز (`86_400`) أو مقارنة `state` و`nonce` بـ `==` التي تسرّب إشارةً زمنية. تعمل السياسة كـ **تأشيرة رسمية لا تُختَم إلا من شباك الجوازات**؛ ويتوقف التشبيه عند التوقيع التشفيري:

```rust
mod oidc_policy {
    use std::hint::black_box;
    pub const MAX_ALLOWED_JWT_TOKEN_AGE_SECS: u64 = 86_400;
    #[derive(Debug, PartialEq, Eq)]
    pub enum OidcError {
        EmptyState, EmptyNonce, EmptyIssuer, EmptyAudience,
        ExcessiveLeeway, ZeroMaxTtl, ExcessiveMaxTtl,
    }
    fn ct_eq_bytes(lhs: &[u8], rhs: &[u8]) -> bool {
        let diff = lhs.iter().zip(rhs.iter())
            .fold(0u8, |acc, (&left, &right)| acc | black_box(left ^ right));
        lhs.len() == rhs.len() && black_box(diff) == 0
    }
    pub struct OidcValidationPolicy<'a> {
        expected_state: &'a str, expected_nonce: &'a str, expected_iss: &'a str,
        expected_aud: &'a str, now_unix: u64, leeway_secs: u64, max_ttl_secs: u64,
    }
    impl<'a> OidcValidationPolicy<'a> {
        pub fn strict(
            expected_state: &'a str, expected_nonce: &'a str, expected_iss: &'a str,
            expected_aud: &'a str, now_unix: u64, leeway_secs: u64, max_ttl_secs: u64,
        ) -> Result<Self, OidcError> {
            if let Some((_, err)) = [
                (expected_state, OidcError::EmptyState), (expected_nonce, OidcError::EmptyNonce),
                (expected_iss, OidcError::EmptyIssuer), (expected_aud, OidcError::EmptyAudience),
            ].into_iter().find(|(val, _)| val.trim().is_empty()) {
                return Err(err);
            }
            match (max_ttl_secs, leeway_secs) {
                (0, _) => return Err(OidcError::ZeroMaxTtl),
                (ttl, _) if ttl > MAX_ALLOWED_JWT_TOKEN_AGE_SECS => {
                    return Err(OidcError::ExcessiveMaxTtl);
                }
                (_, 31..) => return Err(OidcError::ExcessiveLeeway),
                _ => {}
            }
            Ok(Self { expected_state, expected_nonce, expected_iss, expected_aud,
                now_unix, leeway_secs, max_ttl_secs })
        }
        pub fn verify_callback(
            &self, state: &str, nonce: &str, iss: &str, aud: &str, exp: u64,
        ) -> bool {
            ct_eq_bytes(state.as_bytes(), self.expected_state.as_bytes())
                && ct_eq_bytes(nonce.as_bytes(), self.expected_nonce.as_bytes())
                && iss == self.expected_iss && aud == self.expected_aud
                && exp.saturating_add(self.leeway_secs) >= self.now_unix
                && exp <= self.now_unix.saturating_add(self.max_ttl_secs)
        }
    }
}
use oidc_policy::{OidcError, OidcValidationPolicy};
let policy = OidcValidationPolicy::strict("st1", "nc1", "idp", "app", 100, 15, 300).unwrap();
assert!(policy.verify_callback("st1", "nc1", "idp", "app", 160));
assert!(!policy.verify_callback("bad", "nc1", "idp", "app", 160)
    && !policy.verify_callback("st1", "bad", "idp", "app", 160));
let over = OidcValidationPolicy::strict("st1", "nc1", "idp", "app", 100, 15, 86_401);
assert_eq!(over.err(), Some(OidcError::ExcessiveMaxTtl));
```

إخفاء الحقول داخل `mod oidc_policy` يمنع تزوير السياسة، ويفرض `strict` سقف العمر الأقصى (`MAX_ALLOWED_JWT_TOKEN_AGE_SECS`) بفشل مغلق، بينما تُوضّح `ct_eq_bytes` مبدأ عدم التوقف المبكر (وفي الإنتاج استعمل `subtle::ConstantTimeEq` أو `token_primitives::constant_time_eq` كما في [`examples/level-05-web-db/src/auth/oidc.rs`](../examples/level-05-web-db/src/auth/oidc.rs)). لنجمع الصورة في مصفوفة اختيار واضحة.

## 7. مفاتيح API ومصفوفة اختيار أسلوب المصادقة

**المشكلة:** استخدام أسلوب مصادقة واحد (كجلسات المتصفح أو `JWT`) لجميع البيئات — من تطبيقات الويب إلى التواصل المباشر بين الخوادم وسكربتات سطر الأوامر — يُعقّد التشغيل أو يضعف العزل الأمني.

**التشبيه:** اختيار أسلوب المصادقة يشبه **اختيار وسيلة الإثبات المناسبة للموقف**: بطاقة زيارة لمراجع شباك (`Cookie` خادمية)، جواز سفر دولي عند عبور حدود شركاء (`OIDC`/`JWT`)، أو شارة موظّف داخلية بين أقسام الشركة (`PASETO`/`API Keys`/التوثيق المتبادل `mTLS`)؛ ويتوقف التشبيه لأن الأنظمة الكبيرة تجمع عادةً أسلوبًا للبشر وآخر لتواصل الخدمات.

عندما يتحدث خادم مع خادم آخر أو يعمل سكربت `CLI` داخل خط `CI`، لا يوجد متصفح ولا مستخدم يضغط «تسجيل الدخول». هنا تبرز **مفاتيح API** أو **بروتوكول أمان طبقة النقل المتبادل (`mTLS` — Mutual TLS)**. يلخّص الجدول التالي أسلوب المصادقة الأنسب لكل حالة:

| الحالة | الأسلوب الأنسب | السبب الرئيسي |
| --- | --- | --- |
| تطبيق ويب تقليدي (تصيير خادمي `SSR` — *Server-Side Rendering*) | جلسة خادمية في ملف تعريف ارتباط (`Cookie`) بسمات `HttpOnly; Secure; SameSite` | إلغاء فوري وحجم صغير بلا تسريب في `localStorage` |
| تسجيل دخول موحّد (`SSO` — *Single Sign-On*) مع مزوّد خارجي | `OAuth 2.0 + PKCE (S256)` + `OIDC` (`JWT` مثبَّت) | معيار قياسي مدعوم من جميع مزوّدي الهوية |
| رموز داخلية بين خدماتك (`First-Party`) | `PASETO v4` (`v4.local` / `v4.public`) | صفر ثغرات مرونة خوارزميات + ربط `Implicit Assertion` |
| تكامل أعمال وشركاء (`B2B` — *Business-to-Business* / `CLI`) | مفاتيح API ببصمة `MAC-First` وتدوير بلا توقف | بساطة للعميل مع حصر النطاقات وسهولة الإلغاء |

لتفصيل معمارية مفاتيح API والتدوير بلا توقف ومصفوفة الأساليب السبعة، انتقل إلى [الدرس 5.3ب](03b-api-keys-and-modern-access-methods.md). وتجد التطبيق العملي الكامل في [`examples/level-05-web-db/src/auth.rs`](../examples/level-05-web-db/src/auth.rs) وتمارين المختبر في [`pkce_oidc.rs`](../exercises/ex-05-web-db/src/pkce_oidc.rs) و [`auth_tokens.rs`](../exercises/ex-05-web-db/src/auth_tokens.rs).

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نجمع بين رمز وصول قصير العمر (`JWT`/`PASETO`) و `Refresh Token` خادمي؟** لأن الرمز عديم الحالة (`Stateless`) يلغي رحلة قاعدة البيانات في كل طلب، بينما يبقى `Refresh Token` (رمز التحديث طويل العمر) في القاعدة نقطة التحكم الفورية للإلغاء وتدوير الجلسات.
- **أين تتوقف الرموز عديمة الحالة؟** عند طرد موظف أو سرقة جهاز، يظل `Access Token` صالحًا حتى انتهاء `exp` ما لم تحتفظ بقائمة إلغاء `jti` قصيرة في ذاكرة تخزين مؤقت سريعة أو تعتمد جلسات خادمية (`Opaque Session`) للعمليات فائقة الحساسية.

## خطأ شائع

- **الخطأ:** الوثوق بحقل `alg` القادم داخل ترويسة `JWT`، أو تخزين `Refresh Token` طويل العمر في `localStorage` المكشوف لهجمات **البرمجة النصية عبر المواقع (`XSS` — Cross-Site Scripting)**، أو استخدام وقت ثابت قديم بدل `SystemTime::now()`، أو تجاهل `PKCE` في العملاء الخادميين.
- **التصحيح:** ثبّت الخوارزمية على الخادم (`Algorithm::EdDSA`)، احفظ `Refresh Token` في ملف تعريف ارتباط (`Cookie`) بسمات `HttpOnly; Secure; SameSite=Lax` مع تدوير وكشف إعادة الاستخدام، استخدم ساعة النظام الحقيقية، وافرض `PKCE S256` على جميع العملاء.

## توقّع النتيجة

**المشكلة:** إذا قبلت دالة تدوير رمز التحديث (`Refresh Token`) أي رمز غير موجود في قائمة الرموز المستهلكة دون مطابقته مع الرمز النشط الحالي `cur`، فسيتمكّن مهاجم يحمل رمزًا مزوَّرًا من تدوير الجلسة وإبطال الرمز الشرعي للمستخدم.

**التشبيه:** تدوير رمز التحديث يشبه **تسليم تذكرة دخول مرقّمة عند بوابة واحدة**: لا يقبل الحارس إلا الرقم الحالي المسجّل في دفتره (`cur`)، وإذا قدّم شخص تذكرة قديمة استُهلكت سابقًا يُطلق إنذار سرقة ويُغلق العائلة كلها، أما التذكرة المزوَّرة التي لم تصدر أصلًا فتُرفض فورًا دون المساس بالتذكرة الشرعية الحالية؛ وحدود التشبيه أن الخادم الحقيقي يربط التدوير بقاعدة بيانات ذرّية تمنع سباق الطلبات المتزامنة.

ماذا يطبع البرنامج التالي عند تقديم رمز مزوَّر (`forged`)، ثم تدوير الرمز الشرعي (`rt_1`)، ثم محاولة إعادة استخدام `rt_1` المستهلك؟

```rust
let mut cur = "rt_1";
let mut used = std::collections::HashSet::new();
let mut revoked = false;
let mut rotate = |presented, next| if revoked {
    "family_revoked"
} else if used.contains(presented) {
    revoked = true;
    "reuse_detected_revoked_all"
} else if presented != cur {
    "invalid_token"
} else {
    used.insert(std::mem::replace(&mut cur, next));
    "rotated"
};
println!("{} | {} | {}", rotate("forged", "rt_x"), rotate("rt_1", "rt_2"), rotate("rt_1", "rt_3"));
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`invalid_token | rotated | reuse_detected_revoked_all`**؛ وهكذا تسير الاستدعاءات خطوةً بخطوة:
1. في الاستدعاء الأول `rotate("forged", "rt_x")` لا تكون العائلة ملغاة ولا الرمز في `used`، فيلتقطه الشرط `p != cur` ويعيد `"invalid_token"` دون تعديل `cur` أو `used`.
2. في الاستدعاء الثاني `rotate("rt_1", "rt_2")` يطابق الرمز `cur`، فتسجّل الدالة `"rt_1"` في `used` وتستبدل `cur` بـ `"rt_2"` عبر `std::mem::replace` وتعيد `"rotated"`.
3. في الاستدعاء الثالث `rotate("rt_1", "rt_3")` يجد الشرط `used.contains(p)` الرمز القديم المستهلك، فيضبط `revoked = true` ويعيد `"reuse_detected_revoked_all"`؛ وأي استدعاء لاحق مثل `rotate("rt_2", "rt_4")` سيعيد `"family_revoked"`.
</details>

## تحدي

اكتب دالة `check_scope(granted: &[&str], required: &str) -> Result<(), u16>` تعيد `Ok(())` إذا كانت الصلاحية المطلوبة ضمن صلاحيات المستخدم، وتعيد `Err(403)` إذا لم تكن موجودة، و `Err(401)` إذا كانت قائمة الصلاحيات فارغة تمامًا (جلسة غير مصادَقة). اختبر الحالات الثلاث بـ `assert_eq!`.

<details><summary>الحل المقترح</summary>

```rust
fn check_scope(granted: &[&str], required: &str) -> Result<(), u16> {
    if granted.is_empty() {
        return Err(401);
    }
    if !granted.contains(&required) {
        return Err(403);
    }
    Ok(())
}
assert_eq!(check_scope(&[], "orders:write"), Err(401));
assert_eq!(check_scope(&["orders:read"], "orders:write"), Err(403));
assert_eq!(check_scope(&["orders:read", "orders:write"], "orders:write"), Ok(()));
```

فصل فحص فراغ `granted` (`Err(401)`) عن غياب الصلاحية `required` (`Err(403)`) يحفظ التمييز القياسي بين غياب المصادقة وقصور التفويض.

</details>

## ملحق: التحصين المتقدّم للإنتاج

للإبقاء على هذا الدرس مركّزًا على تدفقات المصادقة والتفويض وبوابة `Typestate` التشفيرية، نُقلت تفاصيل التحصين الإنتاجي إلى [دليل التحصين المتقدّم للمستوى 5](./advanced-hardening.md)، وتشمل:
- المقارنة ثابتة الزمن الإنتاجية عبر **`subtle::ConstantTimeEq`** (مع مثال تعليمي بـ `std::hint::black_box` للمكتبة القياسية فقط بلا ضمان تشفيري لثبات الزمن) والتأطير الثنائي `PAE`.
- سياسة ترويسة `JWT` الموحّدة لخوارزميتَي HS256 وEdDSA في [`examples/token-primitives/src/jwt/policy.rs`](../examples/token-primitives/src/jwt/policy.rs) (`MAX_VALIDATED_TYP_LEN` بسقف `64` بايتًا و`validate_pinned_kid` و`validate_jwt_header_for_policy`) مع `ValidatedJwtHeader` و`SafeJwtHeader::eddsa()` وتدوير `JWKS` بـ `Pre-Lookup Gate` و`Single-Flight` و`Cancel-Safety`.
- إلغاء `jti` حتى `exp + leeway` عبر نقطة تمرير المطالبات المستعارة (`JwtClaimsRef`) بصفر تخصيصات كومة وأخطاء الرفض (`InlineLabel`) وعرض الجمهور عبر `Cow<'_, str>` والربط بالمُرسِل عبر إثبات حيازة المفتاح (`DPoP`/`mTLS`).

### خريطة وحدات `auth/` والتمارين

- **تدوير المفاتيح (`auth/jwks.rs`):** تفصل [`examples/level-05-web-db/src/auth.rs`](../examples/level-05-web-db/src/auth.rs) تدوير المفاتيح في [`auth/jwks.rs`](../examples/level-05-web-db/src/auth/jwks.rs) (`JwkEntry` و`JwkAlgorithm` و`JwksProvider` و`JwksVerifier` و`JwksError` و`MAX_JWKS_KEYS` و`MonotonicClock` و`SystemMonotonicClock` وثابت `SUPPORTED_ALGORITHMS`) مع فرض سقف `max_keys` قبل `HashMap::with_capacity`.
- **توقيع `JWT` و`OIDC`:** يتولى [`auth/oidc.rs`](../examples/level-05-web-db/src/auth/oidc.rs) (`OidcIdClaims`) و[`auth/jwt.rs`](../examples/level-05-web-db/src/auth/jwt.rs) (`sign_jwt_hs256`) مع تفويض `verify_jwt_hs256` إلى [`jwt/verify.rs`](../examples/token-primitives/src/jwt/verify.rs) وسياسة HS256/EdDSA إلى [`jwt/policy.rs`](../examples/token-primitives/src/jwt/policy.rs) (`validate_jwt_header_for_policy` و`validate_pinned_kid` و`MAX_VALIDATED_TYP_LEN`).
- **إعادة تصدير `PASETO`:** تعرّف [`auth.rs`](../examples/level-05-web-db/src/auth.rs) ثابت `PASETO_LOCAL_NONCE_LEN` وتعيد تصدير `seal_paseto_v4_local` و`open_paseto_v4_local` من [`paseto/local.rs`](../examples/token-primitives/src/paseto/local.rs).
- **وحدات `PKCE` والإلغاء:** تغطّي [`auth/pkce.rs`](../examples/level-05-web-db/src/auth/pkce.rs) (`derive_pkce_s256_challenge` و`verify_pkce_s256`) وقائمة الإلغاء في [`auth/revocation.rs`](../examples/level-05-web-db/src/auth/revocation.rs) (`RevocationList` و`RevocationStore` و`DEFAULT_MAX_REVOCATION_ENTRIES`).
- **بوابة `Typestate`:** تحكم [`auth/typestate.rs`](../examples/level-05-web-db/src/auth/typestate.rs) انتقالات `AuthToken` عبر `TokenState` و`TokenClaims` و`Unverified` و`Verified` و`UnverifiedToken` و`VerifiedToken` (أحادي الملكية `!Clone`).
- **حزم البدائيات المشتركة:** تفوّض الحزمة التوقيع إلى [`token-primitives`](../examples/token-primitives/src/lib.rs)، وتصفير الأسرار إلى [`secret-primitives`](../examples/secret-primitives/src/lib.rs)، ومخزن الإلغاء (`BoundedTtlStore` و`Clock` و`FutureDeadline`) إلى [`ttl-store`](../examples/ttl-store/src/lib.rs).
- **تمارين البداية:** طبّق [`pkce_oidc.rs`](../exercises/ex-05-web-db/src/pkce_oidc.rs) و[`auth_tokens.rs`](../exercises/ex-05-web-db/src/auth_tokens.rs) (`try_new`).

---

- ميّز دائمًا بين المصادقة (`401`) والتفويض (`403`)، واستخدم الساعة الحقيقية (`SystemTime::now()`) مع تأطير مسبوق الطول (`<len>:<value>`) وبوابة `TokenEnvelope` مختومة.
- ثبّت خوارزمية `JWT` على الخادم عند التكامل مع `OAuth 2.0 + PKCE (S256)` و `OIDC` (مع ربط `(iss, sub)` و `state`/`nonce`)، وفضّل `PASETO v4` للرموز الداخلية.
- في الإنتاج، قارن البصمات بزمن ثابت (`subtle::ConstantTimeEq`)، وحصّن تدوير `JWKS` بـ `Pre-Lookup Gate` وسقف `max_keys` قبل تخصيص الخريطة و`Single-Flight` و`Cancel-Safety`، واحتفظ بإلغاء `jti` حتى `exp + leeway`.

**المصادر:** [RFC 6749 — OAuth 2.0](https://datatracker.ietf.org/doc/html/rfc6749)، [RFC 7636 — PKCE](https://datatracker.ietf.org/doc/html/rfc7636)، [RFC 9700 — OAuth 2.0 Security BCP](https://datatracker.ietf.org/doc/html/rfc9700)، [RFC 9449 — DPoP](https://datatracker.ietf.org/doc/html/rfc9449)، [RFC 8705 — OAuth 2.0 mTLS](https://datatracker.ietf.org/doc/html/rfc8705)، [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)، [RFC 7519 — JWT](https://datatracker.ietf.org/doc/html/rfc7519)، [PASETO Specification](https://paseto.io/)، [`docs.rs/jsonwebtoken`](https://docs.rs/jsonwebtoken/)، [`docs.rs/pasetors`](https://docs.rs/pasetors/)، [`docs.rs/oauth2`](https://docs.rs/oauth2/)، [`docs.rs/openidconnect`](https://docs.rs/openidconnect/)، [`docs.rs/axum-extra`](https://docs.rs/axum-extra/) | **السابق:** [5.2 قواعد البيانات: `sqlx`, `libsql`, `Diesel`, `redb`](02-databases-sqlx-libsql-diesel.md) | **التالي:** [5.3ب معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة](03b-api-keys-and-modern-access-methods.md) | **الدليل:** [دليل المستوى](./README.md)
