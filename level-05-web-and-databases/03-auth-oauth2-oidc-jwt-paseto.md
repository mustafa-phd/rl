# 5.3 المصادقة والتفويض في الويب: `OAuth 2.0` و `PKCE` و `OIDC` و `JWT` و `PASETO`

كل طلب يصل إلى واجهة API عبر الإنترنت هو طلب **غير موثوق** حتى يثبت هويته وصلاحياته؛ لأن أي شخص يستطيع إرسال ترويسات `HTTP` مزوّرة عبر `curl`. **المصادقة (`Authentication`)** تجيب عن سؤال "من أنت؟"، بينما **التفويض (`Authorization`)** يجيب عن سؤال "ماذا يحق لك فعله؟".

**خريطة الدرس:** خادم `Axum` عامل بالوقت الحقيقي ← المصادقة مقابل التفويض (`401` و `403`) ← التأطير مسبوق الطول لمنع غموض الحقول ← بوابة التحقق `TokenEnvelope` بنمط `Typestate` ← `JWT` وتثبيت الخوارزمية ← `PASETO v4` ← `OAuth 2.0 + PKCE (S256)` ← `OIDC` (`ID Token` مقابل `Access Token`) ← مفاتيح API ومصفوفة الاختيار ← ملحق التحصين المتقدّم للإنتاج.

## خادمك الأول المحمي بالمصادقة في `Axum`

قبل شرح البروتوكولات، لنبنِ خادم **`Axum`** كاملًا يمثّل حدود `HTTP` الحقيقية: نعرّف دالة **`now_unix()`** لقراءة ساعة النظام الحالية (`SystemTime::now()`)، ونحفظ تاريخ انتهاء كل رمز **خارج المعالج** داخل حالة الخادم (`AuthConfig`) — رمز حيّ ينتهي بعد 10 دقائق ورمز منتهٍ مضى وقته — فيفحص المعالج **`now_unix() < exp`** فعليًا ليعيد `200 OK` للرمز الصالح أو `401 Unauthorized` للمنتهي والمزوّر:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{extract::State, http::{header, HeaderMap, StatusCode}, routing::get, Router};

fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()
}

async fn me(State((ok_exp, old_exp)): State<(u64, u64)>, h: HeaderMap) -> Result<&'static str, StatusCode> {
    let tok = h.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|s| s.strip_prefix("Bearer "));
    let exp = match tok { Some("tok_live_sara") => ok_exp, Some("tok_old_sara") => old_exp, _ => 0 };
    if now_unix() < exp { Ok("authenticated user: sara") } else { Err(StatusCode::UNAUTHORIZED) }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/me", get(me)).with_state((now_unix() + 600, now_unix().saturating_sub(10)));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

إليك الطلبات والاستجابات الفعلية عند اختبار الخادم عبر `curl`:

```bash
# 1) رمز صالح (now_unix() < ok_exp):
curl -i -H "Authorization: Bearer tok_live_sara" http://127.0.0.1:3000/me
# HTTP/1.1 200 OK
# authenticated user: sara

# 2) رمز منتهي الصلاحية (now_unix() >= old_exp):
curl -i -H "Authorization: Bearer tok_old_sara" http://127.0.0.1:3000/me
# HTTP/1.1 401 Unauthorized

# 3) رمز مفقود أو غير معروف:
curl -i -H "Authorization: Bearer wrong_token" http://127.0.0.1:3000/me
# HTTP/1.1 401 Unauthorized
```

لاحظ أن تاريخ انتهاء الرمز (`ok_exp` و `old_exp`) ثابت خارج المعالج، لذلك فإن الشرط **`now_unix() < exp`** يتحقق فعليًا من عمر الرمز ويطرد `tok_old_sara` فورًا. لكن مقارنة الرمز بنص ثابت لا تصلح لآلاف المستخدمين؛ فالسؤال التالي هو: **كيف نحزم هوية المستخدم ودوره وتاريخ انتهائه داخل الرمز دون غموض أو تزوير؟**

---

## 1. المصادقة (`Authentication`) مقابل التفويض (`Authorization`)

الخلط بين المصادقة والتفويض من أكثر أخطاء الويب شيوعًا. فكّر في رحلة المطار: **جواز السفر** يثبت هويتك ("أنتِ سارة")، بينما **تذكرة الصعود** تحدّد هل يُسمح لك بدخول درجة الأعمال أم لا.

- **المصادقة (`Authentication` — `401`):** التحقق من الهوية ("من أنت؟"). إذا لم يُرسل العميل رمزًا أو كان الرمز مزوّرًا أو منتهيًا، يعيد الخادم **`401 Unauthorized`**.
- **التفويض (`Authorization` — `403`):** التحقق من الصلاحية ("هل يحق لك تنفيذ هذا الإجراء؟"). إذا عرفنا أنك `sara` لكنك تطلبين حذف حساب مستخدم آخر، يعيد الخادم **`403 Forbidden`** (أو `404 Not Found` إذا أردنا إخفاء مجرد وجود المورد).
- **ملاحظة تاريخية في `HTTP`:** تسمية `401 Unauthorized` مضلّلة لغويًا؛ معناها الفعلي في المعيار هو *"غير مصادَق (`Unauthenticated`)"*، أما رفض الصلاحية بعد معرفة الهوية فحقه دائمًا `403 Forbidden`.

---

## 2. التأطير مسبوق الطول (`Length-Prefixed Framing`) لمنع غموض الحقول

عندما يحمل الرمز عدة مطالبات (`sub` و `role` و `exp` و `iss` و `aud`)، يقع كثيرون في فخ ربطها بفاصل نصي مثل `|` ثم تفكيكها عبر `body.split('|')`. ماذا يحدث لو احتوى اسم المستخدم على المحرف `|` مثل `"sara|ops"`؟ سينكسر التقطيع فورًا وتنزاح جميع الحقول التالية!

الحل الصارم هو **التأطير مسبوق الطول (`Length-Prefixed Framing`)**: نسبق كل حقل بطوله بالبايت متبوعًا بنقطتين (`<len>:<value>`)، وعند القراءة نقرأ الطول أولًا ثم نقطع **العدد الدقيق من البايتات** عبر `split_at_checked(len)` دون استخدام `split('|')` إطلاقًا، ونتحقق في النهاية أن النص المتبقي فارغ لرفض أي بايتات دخيلة (`Trailing Garbage`):

```rust
fn encode_claims(fields: &[&str]) -> String {
    let mut out = String::new();
    for field in fields {
        out.push_str(&format!("{}:{field}", field.len()));
    }
    out
}

fn parse_claims(mut rest: &str, count: usize) -> Result<Vec<&str>, &'static str> {
    let mut fields = Vec::with_capacity(count);
    for _ in 0..count {
        let (len_str, after) = rest.split_once(':').ok_or("missing length")?;
        let len: usize = len_str.parse().map_err(|_| "bad length")?;
        let (val, tail) = after.split_at_checked(len).ok_or("truncated")?;
        fields.push(val);
        rest = tail;
    }
    if !rest.is_empty() {
        return Err("trailing garbage");
    }
    Ok(fields)
}

let encoded = encode_claims(&["sara|ops", "member", "1900000000", "idp", "api"]);
let parsed = parse_claims(&encoded, 5).unwrap();
assert_eq!(parsed[0], "sara|ops");
assert_eq!(parsed[1], "member");
assert_eq!(parse_claims(&format!("{encoded}extra"), 5), Err("trailing garbage"));
println!("parsed_sub={} | trailing rejected", parsed[0]);
// parsed_sub=sara|ops | trailing rejected
```

انظر كيف مرّت القيمة `"sara|ops"` بسلام لأن المحلّل قرأ `8` بايتات بالضبط بعد `8:` ولم يبحث عن أي فاصل داخل المحتوى. الآن بعد أن ضمنا سلامة حدود الحقول، كيف نمنع المهاجم من تعديل `"member"` إلى `"admin"` ونمنع الشيفرة من قراءة مطالبات رمز لم يُتحقَّق منه بعد؟

---

## مثال عملي: بوابة التحقق `TokenEnvelope` بنمط `Typestate`

**الرمز الحامل (`Bearer Token`)** يشبه بطاقة غرفة الفندق: أي شخص يحمل البطاقة يُسمح له بالدخول حتى تنتهي صلاحيتها. ولحماية مطالبات الرمز من التزوير ومن نسيان التحقق، نجمع آليتين متكاملتين:

1. **وسم المصادقة التشفيري (`MAC` / `HMAC`):** يحسب الخادم بصمة بمفتاح سري تغطي نص المطالبات المؤطَّر كاملًا (`sub` و `role` و `exp` و `iss` و `aud`)؛ فأي تعديل في بايت واحد يُسقط التوقيع فورًا.
2. **نمط `Typestate` المختوم (`TokenEnvelope<Raw>` ← `TokenEnvelope<Checked>`):**
   - **`mod sealed`:** وحدة خاصة تمنع أي شيفرة خارجية من تنفيذ سمة `Stage` لنوع جديد.
   - **`Raw(())` و `Checked(())`:** نوعا حالة بحقل خاص `()` يستحيل بناؤهما من الخارج؛ فلا يُنتج `TokenEnvelope<Checked>` إلا عبر `fn verify(...)` بعد نجاح التوقيع والساعة الحقيقية (`SystemTime::now()`).
   - **`PhantomData<fn() -> S>`:** علامة صفرية الحجم (`0` بايت) تحمل نوع الحالة `S` وقت الترجمة فقط دون تخزين أي بيانات إضافية وقت التشغيل.

في المثال القابل للتشغيل التالي (بـ `std` فقط) نطبّق `TokenEnvelope` مع التأطير مسبوق الطول الحقيقي (`parse_exact`)، ونثبت قبول الرمز السليم الذي يحتوي على `|` ورفض التلاعب بالدور والرمز المنتهي:

```rust
mod token_gate {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait Stage: sealed::Sealed {}
    pub struct Raw(());
    pub struct Checked(());
    impl sealed::Sealed for Raw {}
    impl sealed::Sealed for Checked {}
    impl Stage for Raw {}
    impl Stage for Checked {}
    pub struct TokenEnvelope<S: Stage>(String, String, PhantomData<fn() -> S>);
    fn parse_exact(mut s: &str) -> Result<Vec<&str>, &'static str> {
        (0..5).map(|_| {
            let (n, a) = s.split_once(':').ok_or("bad framing")?;
            let (v, t) = a.split_at_checked(n.parse().map_err(|_| "len")?).ok_or("eof")?;
            s = t;
            Ok(v)
        }).collect::<Result<Vec<_>, _>>().and_then(|v| if s.is_empty() { Ok(v) } else { Err("trailing") })
    }
    impl TokenEnvelope<Raw> {
        pub fn from_raw(raw: &str) -> Self { Self(raw.into(), String::new(), PhantomData) }
        pub fn verify(self, key: &[u8], now: u64) -> Result<TokenEnvelope<Checked>, &'static str> {
            let (body, sig) = self.0.rsplit_once('.').ok_or("malformed")?;
            if sig != format!("{}:{body}", key.len()) { return Err("bad signature"); }
            let v = parse_exact(body)?;
            if v[3] != "idp" || v[4] != "api" { return Err("bad claims"); }
            if now >= v[2].parse::<u64>().map_err(|_| "bad exp")? { return Err("expired"); }
            Ok(TokenEnvelope(v[0].into(), v[1].into(), PhantomData))
        }
    }
    impl TokenEnvelope<Checked> { pub fn claims(&self) -> (&str, &str) { (&self.0, &self.1) } }
}
let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
let mk = |sub: &str, role: &str, exp: u64| {
    let b: String = [sub, role, &exp.to_string(), "idp", "api"].iter().map(|v| format!("{}:{v}", v.len())).collect();
    format!("{b}.7:{b}") // بديل تعليمي؛ في الإنتاج استخدم HMAC-SHA256
};
let check = |s: &str| token_gate::TokenEnvelope::from_raw(s).verify(b"srv-key", now);
let tok = mk("sara|ops", "member", now + 300);
assert_eq!(check(&tok).unwrap().claims(), ("sara|ops", "member"));
assert_eq!(check(&tok.replacen("6:member", "5:admin", 1)).err(), Some("bad signature"));
assert_eq!(check(&mk("sara", "member", now.saturating_sub(10))).err(), Some("expired"));
println!("verified=(\"sara|ops\", \"member\") | tampered & expired rejected");
// verified=("sara|ops", "member") | tampered & expired rejected
```

انظر إلى النتيجة: قُبل الرمز السليم مع الحقل `"sara|ops"` الذي يحتوي على `|`، ورُفض التلاعب بالدور (`member` ← `admin`) بخطأ `bad signature`، كما رُفض الرمز المنتهي بخطأ `expired` بفضل ساعة النظام الحقيقية.

### خطأ قريب (Near-Miss): تمرير رمز غير مُتحقَّق منه إلى معالج محمي (`E0308`)

ماذا يحدث لو حاول معالج إداري قبول رمز خام (`TokenEnvelope<Raw>`) مباشرةً دون المرور بـ `verify(...)`؟ يوقفك مترجم Rust فورًا قبل تشغيل الشيفرة بخطأ `E0308`:

```rust
mod gate {
    use std::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait Stage: sealed::Sealed {}
    pub struct Raw(());
    pub struct Checked(());
    impl sealed::Sealed for Raw {}
    impl sealed::Sealed for Checked {}
    impl Stage for Raw {}
    impl Stage for Checked {}
    pub struct TokenEnvelope<S: Stage> {
        _raw: String,
        _stage: PhantomData<fn() -> S>,
    }
    impl TokenEnvelope<Raw> {
        pub fn from_raw(s: &str) -> Self {
            Self { _raw: s.into(), _stage: PhantomData }
        }
    }
}

fn delete_user(_tok: &gate::TokenEnvelope<gate::Checked>) {}

let raw = gate::TokenEnvelope::from_raw("forged");
// ❌ تمرير رمز خام مباشرة دون المرور بدالة التحقق
delete_user(&raw); // E0308: expected `&TokenEnvelope<Checked>`, found `&TokenEnvelope<Raw>`
```

**لماذا يفشل؟** لأن `TokenEnvelope<Raw>` و `TokenEnvelope<Checked>` نوعان مختلفان تمامًا وقت الترجمة بصفر كلفة تشغيلية؛ وهكذا يتحوّل نسيان التحقق من ثغرة أمنية خطيرة إلى خطأ ترجمة لا يمرّ أبدًا.

---

## 3. رموز `JWT` وتثبيت الخوارزمية (`Algorithm Pinning`)

في التطبيقات الحقيقية لا نبتكر صيغة رموز يدوية بل نستخدم معايير قياسية، وأشهرها **`JWT` (`JSON Web Token` — `RFC 7519`)**. يتكوّن `JWT` من ثلاثة أجزاء مفصولة بنقطتين ومُرمَّزة بـ `Base64URL`:

```text
<Header>.<Payload>.<Signature>
  ├─ Header   : {"alg":"EdDSA","typ":"at+jwt","kid":"k-2026"}
  ├─ Payload  : {"iss":"https://idp.example","sub":"usr_42","aud":"api.example","exp":...}
  └─ Signature: Ed25519_Sign(private_key, Header + "." + Payload)
```

> **تصحيح خطأ شائع جدًا:** ترميز `Base64URL` هو **ترميز للعرض فقط وليس تشفيرًا**! أي شخص يلتقط رمز `JWT` يستطيع فكّ ترميز `Payload` وقراءة كل حقوله بنص صريح. التوقيع يضمن **النزاهة والأصالة** (أنه لم يُعدَّل وصدر من الخادم) لا السرية؛ لذا **لا تضع كلمات مرور أو أسرارًا داخل `JWT` أبدًا**.

**أخطر فخ في `JWT`:** الترويسة (`Header`) قادمة من المهاجم فهي غير موثوقة قبل التحقق من التوقيع! إذا قرأ خادمك حقل `alg` من الترويسة ووثق به، يقع في هجومين شهيرين:
- **هجوم `alg: "none"`:** يرسل المهاجم ترويسة تقول "لا يوجد توقيع"، فتقبلها المكتبة الساذجة بلا تحقق!
- **خلط الخوارزميات (`RS256` ← `HS256`):** يغيّر المهاجم `alg` من توقيع غير متماثل (`RS256`) إلى توقيع متماثل (`HS256`) ويوقّع الرمز بالمفتاح **العام** المعروف للجميع، فيخدع الخادم ليستخدم المفتاح العام كسرّ مشترك!

**الحل الإلزامي:** ثبّت الخوارزمية المسموحة صراحةً في إعدادات الخادم (`Algorithm::EdDSA` مثلًا) وتجاهل ما يطلبه العميل، وتحقق دائمًا من `iss` و `aud` و `exp` و `nbf`. للمصفوفة الكاملة لهجمات `JWT`/`OAuth`/`ATO` راجع [الدرس 6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md).

---

## 4. `PASETO v4`: لماذا يلغي فخاخ `JWT`؟

لماذا وقعت تلك الثغرات في `JWT`؟ لأن تصميم `JWT` سمح بما يُعرف بـ **مرونة الخوارزميات (`Cryptographic Agility`)** داخل الرمز نفسه. صُمِّم معيار **`PASETO` (`Platform-Agnostic Security Tokens`)** لإغلاق هذا الباب جذريًا: لا يوجد حقل `alg` أصلًا، بل لكل إصدار حزمة تشفير واحدة حديثة وثابتة لا تقبل التفاوض:

- **`v4.local` (سرية + نزاهة):** تشفير متماثل مصادَق عليه (`XChaCha20` + `BLAKE2b`)؛ لا يستطيع العميل حتى قراءة محتوى الحمولة!
- **`v4.public` (توقيع غير متماثل):** توقيع `Ed25519` بالمفتاح الخاص؛ مناسب عندما تحتاج عدة خدمات خلفية للتحقق من الرمز بالمفتاح العام دون امتلاك مفتاح الإصدار.
- **`Implicit Assertion` (ربط سياق خفي):** يتيح إدخال قيمة سياقية مثل `tenant_id` في حساب التوقيع دون كتابتها داخل الرمز، فإذا حاول مهاجم استخدام رمز مستأجر في سياق مستأجر آخر فشل التحقق تلقائيًا.

**قاعدة الاختيار السريعة:** اختر **`JWT`** للتكامل الخارجي مع مزوّدي الهوية (`OIDC`/`IdP`) مع تثبيت الخوارزمية، واختر **`PASETO v4`** للرموز الداخلية (`First-Party`) بين خدماتك. للمقارنة السلكية الكاملة بين `JWT` و `PASETO v4` راجع [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).

---

## 5. تفويض `OAuth 2.0` مع `PKCE (S256)`

تخيّل أن تطبيقًا يريد قراءة تقويمك في Google: الطريقة الكارثية القديمة هي أن تعطيه كلمة مرور حسابك بالكامل! **`OAuth 2.0`** يشبه **مفتاح خدمة صفّ السيارات (`Valet Key`)**: يتيح لك تفويض تطبيق معيّن (`Client`) بصلاحية محدودة ومؤقتة للوصول إلى موردك (`Resource Server`) عبر موافقة صريحة لدى خادم التفويض (`Authorization Server`) دون أن يرى التطبيق كلمة مرورك أبدًا.

ألغى معيار الأمان الحديث **`RFC 9700`** التدفقات القديمة — تحديدًا **`Implicit`** (الذي يسرّب الرمز في رابط المتصفح وسجله) و **`ROPC`** (الذي يكشف كلمة مرور المستخدم للتطبيق) — وفرض تدفق **`Authorization Code + PKCE (S256)`** حتى على العملاء الخادميين:

```text
1. Client ──► يولّد سرًا عشوائيًا (code_verifier) ويحسب بصمته: code_challenge = BASE64URL(SHA256(verifier))
2. Client ──► يوجّه المتصفح إلى /authorize مرسلًا code_challenge + state (لا يرسل السر الأصلي!)
3. AuthSrv ──► يعيد رمز تفويض مؤقت (authorization_code) إلى redirect_uri المطابق حرفيًا
4. Client ──► يرسل authorization_code + code_verifier إلى /token -> يتحقق الخادم ويعطي Access Token
```

**كيف يمنع `PKCE S256` سرقة رمز التفويض؟** فكّر فيه كصندوق مقفل: أرسل تطبيقك البصمة أحادية الاتجاه (`code_challenge`) في البداية، فحتى لو اعترض برنامج خبيث `authorization_code` المؤقت أثناء العودة للمتصفح، لن يستطيع تبديله بـ `Access Token` لأنه لا يملك السرّ الأصلي (`code_verifier`) الذي وُلِّد داخل تطبيقك. في الكود التالي نتحقّق من شروط `RFC 7636` (`43..=128` محرفًا من أحرف `unreserved`) ونقارن البصمة بزمن ثابت:

```rust
use std::hint::black_box;

trait S256Hasher {
    fn derive(&self, verifier: &str) -> String;
}

fn verify_pkce<H: S256Hasher>(h: &H, verifier: &str, expected: &str) -> Result<(), &'static str> {
    let valid = (43..=128).contains(&verifier.len())
        && verifier.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'));
    if !valid {
        return Err("invalid RFC 7636 verifier");
    }
    let got = h.derive(verifier);
    let diff = got.bytes().zip(expected.bytes()).fold(0u8, |d, (x, y)| d | black_box(x ^ y));
    if got.len() == expected.len() && black_box(diff) == 0 {
        Ok(())
    } else {
        Err("pkce mismatch")
    }
}

struct Rfc7636Vector; // متجه الاختبار القياسي؛ في الإنتاج استخدم SHA-256 فعليًا
impl S256Hasher for Rfc7636Vector {
    fn derive(&self, v: &str) -> String {
        match v {
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk" => {
                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into()
            }
            _ => String::new(),
        }
    }
}

let v = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
let c = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
assert_eq!(verify_pkce(&Rfc7636Vector, v, c), Ok(()));
assert!(verify_pkce(&Rfc7636Vector, "short", c).is_err());
println!("PKCE S256 verified");
// PKCE S256 verified
```

---

## 6. `OpenID Connect (OIDC)`: الفرق بين `ID Token` و `Access Token`

معلومة جوهرية يخطئ فيها كثيرون: **`OAuth 2.0` وحده بروتوكول تفويض لا تسجيل دخول**؛ هو يخبرك فقط أن أحدهم وافق على منحك صلاحية، لا من هو هذا الشخص! لذلك جاء **`OpenID Connect (OIDC)`** كطبقة مصادقة فوق `OAuth 2.0` تصدر رمزين بدورين مختلفين تمامًا:

- **`ID Token` (للهوية فقط):** رمز `JWT` موقَّع يثبت هوية المستخدم **لتطبيقك وحده**؛ لا ترسله أبدًا إلى APIs خارجية. اربط حساب المستخدم في قاعدتك بالزوج **`(iss, sub)` معًا** لا بـ `sub` وحده؛ لأن مزوّدَين مختلفَين قد يُصدرا معرّف `sub = "42"` لشخصين مختلفين!
- **`Access Token` (للتفويض فقط):** يُرسل إلى الخوادم والموارد (`Resource Servers`) بنطاقات (`scopes`) ضيقة وعمر قصير (5–15 دقيقة).
- **حماية رابط العودة (`/callback`):** احفظ قيمة **`state`** عشوائية في `HttpOnly; SameSite=Lax` Cookie لمنع **Login CSRF** (إجبار الضحية على الدخول بحساب المهاجم)، وضمّن **`nonce`** داخل `ID Token` لربطه بطلب الدخول الحالي ومنع إعادة تشغيله (**Replay**).

---

## 7. مفاتيح API ومصفوفة اختيار أسلوب المصادقة

عندما يتحدث خادم مع خادم آخر أو يعمل سكربت CLI داخل خط CI، لا يوجد متصفح ولا مستخدم يضغط "تسجيل الدخول". هنا تبرز **مفاتيح API** أو **`mTLS`**. يلخّص الجدول التالي أسلوب المصادقة الأنسب لكل حالة:

| الحالة | الأسلوب الأنسب | السبب الرئيسي |
| --- | --- | --- |
| تطبيق ويب تقليدي (`SSR` / `Same-Site`) | جلسة خادمية في `HttpOnly; Secure; SameSite` Cookie | إلغاء فوري وحجم صغير بلا تسريب في `localStorage` |
| تسجيل دخول موحّد مع مزوّد خارجي (`SSO`) | `OAuth 2.0 + PKCE (S256)` + `OIDC` (`JWT` مثبَّت) | معيار قياسي مدعوم من جميع مزوّدي الهوية |
| رموز داخلية بين خدماتك (`First-Party`) | `PASETO v4` (`v4.local` / `v4.public`) | صفر ثغرات مرونة خوارزميات + ربط `Implicit Assertion` |
| تكامل عملاء/شركاء برمجي (`B2B` / `CLI`) | مفاتيح API ببصمة `MAC-First` وتدوير بلا توقف | بساطة للعميل مع حصر النطاقات وسهولة الإلغاء |

لتفصيل معمارية مفاتيح API والتدوير بلا توقف ومصفوفة الأساليب السبعة، انتقل إلى [الدرس 5.3ب](03b-api-keys-and-modern-access-methods.md). وتجد التطبيق العملي الكامل في [`examples/level-05-web-db/src/auth.rs`](../examples/level-05-web-db/src/auth.rs) وتمارين المختبر في [`pkce_oidc.rs`](../exercises/ex-05-web-db/src/pkce_oidc.rs) و [`auth_tokens.rs`](../exercises/ex-05-web-db/src/auth_tokens.rs).

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نجمع بين رمز وصول قصير العمر (`JWT`/`PASETO`) و `Refresh Token` خادمي؟** لأن الرمز عديم الحالة (`Stateless`) يلغي رحلة قاعدة البيانات في كل طلب، بينما يبقى `Refresh Token` في القاعدة نقطة التحكم الفورية للإلغاء وتدوير الجلسات.
- **أين تتوقف الرموز عديمة الحالة؟** عند طرد موظف أو سرقة جهاز، يظل `Access Token` صالحًا حتى انتهاء `exp` ما لم تحتفظ بقائمة إلغاء `jti` قصيرة في كاش سريع أو تعتمد جلسات خادمية (`Opaque Session`) للعمليات فائقة الحساسية.

## خطأ شائع

- **الخطأ:** الوثوق بحقل `alg` القادم داخل ترويسة `JWT`، أو تخزين `Refresh Token` طويل العمر في `localStorage` المكشوف لهجمات `XSS`، أو استخدام وقت ثابت قديم بدل `SystemTime::now()`، أو تجاهل `PKCE` في العملاء الخادميين.
- **التصحيح:** ثبّت الخوارزمية على الخادم (`Algorithm::EdDSA`)، احفظ `Refresh Token` في `HttpOnly; Secure; SameSite=Lax` Cookie مع تدوير وكشف إعادة الاستخدام، استخدم ساعة النظام الحقيقية، وافرض `PKCE S256` على جميع العملاء.

## توقّع النتيجة

ماذا يطبع البرنامج التالي عند محاولة إعادة استخدام `Refresh Token` قديم (`rt_1`) بعد تدويره؟

```rust
use std::collections::HashSet;

struct RefreshFamily {
    current: &'static str,
    used: HashSet<&'static str>,
    revoked: bool,
}

impl RefreshFamily {
    fn rotate(&mut self, presented: &'static str, next: &'static str) -> &'static str {
        if self.revoked {
            return "family_revoked";
        }
        if self.used.contains(presented) {
            self.revoked = true;
            return "reuse_detected_revoked_all";
        }
        if presented != self.current {
            return "invalid_token";
        }
        self.used.insert(presented);
        self.current = next;
        "rotated"
    }
}

let mut fam = RefreshFamily {
    current: "rt_1",
    used: HashSet::new(),
    revoked: false,
};
let a = fam.rotate("rt_1", "rt_2");
let b = fam.rotate("rt_1", "rt_3");
let c = fam.rotate("rt_2", "rt_4");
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
    if granted.contains(&required) {
        Ok(())
    } else {
        Err(403)
    }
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

بعد إتقان أساسيات المصادقة والرموز أعلاه، يجمع هذا الملحق الآليات الأربع التي تحمي أنظمة الإنتاج ضد قنوات التوقيت وهجمات الإغراق (`DoS`) وانحراف الساعة وسرقة الرموز:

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

أما على مستوى البايتات الثنائية، فإن توقيع حقول ملتصقة مثل `"ab" + "c"` مقابل `"a" + "bc"` ينهار بسبب **غموض اللصق**؛ لذلك يسبق معيار **`PAE`** (في `PASETO v4` ومفاتيح API) عدد القطع وطول كل قطعة بـ `u64::to_le_bytes()` لجعل الترميز متباينًا (`Injective`). للتشريح السلكي والتنفيذ الكامل لـ `PAE` راجع [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).

### 2. تدوير `JWKS` الديناميكي (`Single-Flight` و `Cancel-Safety`)

عند التحقق من `JWT` عبر مفاتيح **`JWKS`** العامة (`Ed25519` فقط — بلا `HS256`)، يُبنى التحقق الإنتاجي على ثلاث طبقات لمنع هجمات الإغراق على مزوّد الهوية:
1. **بوابة الفحص المسبقة (`Pre-Lookup Gate`):** ارفض `alg: none` وأي خوارزمية غير `EdDSA` وروابط `jku`/`x5u` ومعرّف `kid` غير الآمن قبل لمس الكاش أو الشبكة حتى لا يحرق المهاجم نافذة التبريد.
2. **المسار السريع بلا أقفال:** اقرأ أحدث لقطة `Arc<HashMap<String, JwkEntry>>` عبر **`tokio::sync::watch`** دون حجب القراء أثناء التحديث الشبكي.
3. **المسار البطيء (`Single-Flight` + `Cancel-Safety`):** سلسِل التحديث خلف `tokio::sync::Mutex<Option<Instant>>` بساعة رتيبة (`Instant` ضد قفزات NTP). لا تختم `last_refresh` قبل `.await` (لتحقيق **`Cancel-Safety`** إذا أُسقط الطلب تحت `TimeoutLayer`)، بل اختمه **فور عودة `.await`** قبل فحص الخطأ أو الحمولة، وارفض القوائم الفارغة أو المكررة قبل `send_replace`.

### 3. إلغاء `jti` المحدود بـ `TTL` وهامش الساعة

تطبّق [`token-primitives`](../examples/token-primitives/src/jwt/mod.rs) سقفي **`DEFAULT_JWT_MAX_LEEWAY_SECS = 30`** و **`DEFAULT_JWT_MAX_TOKEN_AGE_SECS = 3_600`**. لأن الرمز يظل مقبولًا حتى `exp + leeway`، يجب أن يحتفظ مخزن إلغاء `jti` بالقيد حتى `claims.exp + leeway` (مع فشل مغلق إذا كان `retention_leeway_secs < val.leeway`) حتى لا يعود رمز ملغًى للحياة ("Zombie Token")، وأن يقلّم القيود المنتهية دوريًا لمنع استنزاف الذاكرة.

### 4. الربط بالمُرسِل (`DPoP` / `mTLS`) ومستخرجات `Axum`

- **الربط بالمُرسِل:** للعمليات المالية أو الإدارية الحساسة، قيّد الرمز بالمُرسِل عبر **`DPoP` (`RFC 9449`)** أو **`mTLS` (`RFC 8705`)** حتى لا ينفع الرمز المسروق من جهاز آخر.
- **`FromRequestParts` مقابل `tower::Layer`:** استخدم مستخرج `FromRequestParts<S>` لفرض الهوية في توقيع المعالج نفسه، واستخدم `tower::Layer` لتطبيق سياسة عامة على مجموعة مسارات؛ وتذكّر أن مشاركة حالة المصادقة عبر `Arc<dyn Trait>` في خيوط `Tokio` تتطلب القيدين معًا **`Send + Sync`** وإلا يفشل الترجمة بـ `E0277`.

---

- ميّز دائمًا بين المصادقة (`401`) والتفويض (`403`)، واستخدم الساعة الحقيقية (`SystemTime::now()`) مع تأطير مسبوق الطول (`<len>:<value>`) وبوابة `TokenEnvelope` مختومة.
- ثبّت خوارزمية `JWT` على الخادم عند التكامل مع `OAuth 2.0 + PKCE (S256)` و `OIDC` (مع ربط `(iss, sub)` و `state`/`nonce`)، وفضّل `PASETO v4` للرموز الداخلية.
- في الإنتاج، قارن البصمات بزمن ثابت (`subtle::ConstantTimeEq`)، وحصّن تدوير `JWKS` بـ `Pre-Lookup Gate` و `Single-Flight` و `Cancel-Safety`، واحتفظ بإلغاء `jti` حتى `exp + leeway`.

**المصادر:** [RFC 6749 — OAuth 2.0](https://datatracker.ietf.org/doc/html/rfc6749)، [RFC 7636 — PKCE](https://datatracker.ietf.org/doc/html/rfc7636)، [RFC 9700 — OAuth 2.0 Security BCP](https://datatracker.ietf.org/doc/html/rfc9700)، [RFC 9449 — DPoP](https://datatracker.ietf.org/doc/html/rfc9449)، [RFC 8705 — OAuth 2.0 mTLS](https://datatracker.ietf.org/doc/html/rfc8705)، [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)، [RFC 7519 — JWT](https://datatracker.ietf.org/doc/html/rfc7519)، [PASETO Specification](https://paseto.io/)، [`docs.rs/jsonwebtoken`](https://docs.rs/jsonwebtoken/)، [`docs.rs/pasetors`](https://docs.rs/pasetors/)، [`docs.rs/oauth2`](https://docs.rs/oauth2/)، [`docs.rs/openidconnect`](https://docs.rs/openidconnect/)، [`docs.rs/axum-extra`](https://docs.rs/axum-extra/) | **السابق:** [5.2 قواعد البيانات: `sqlx`, `libsql`, `Diesel`, `redb`](02-databases-sqlx-libsql-diesel.md) | **التالي:** [5.3ب معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة](03b-api-keys-and-modern-access-methods.md) | **الدليل:** [دليل المستوى](./README.md)
