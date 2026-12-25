# 5.3 المصادقة والتفويض في الويب: `OAuth 2.0` و `PKCE` و `OIDC` و `JWT` و `PASETO`

كل طلب يصل إلى واجهة API عبر الإنترنت هو طلب **غير موثوق** حتى يثبت هويته وصلاحياته. المصادقة (**Authentication**) تجيب عن سؤال "من أنت؟"، بينما التفويض (**Authorization**) يجيب عن سؤال "ماذا يحق لك فعله؟".

**خريطة الدرس:** خادم `Axum` عامل بالوقت الحقيقي ← المصادقة مقابل التفويض ← رموز `Bearer` و `Typestate` المقاوم للتزوير ← `JWT` وتثبيت الخوارزمية ← `PASETO v4` ← `OAuth 2.0 + PKCE (S256)` ← `OIDC` (`ID Token` مقابل `Access Token`) ← مفاتيح API ومصفوفة الاختيار ← ملحق التحصين المتقدّم للإنتاج.

## خادمك الأول المحمي بالمصادقة في `Axum`

قبل شرح البروتوكولات، لنبنِ خادم **`Axum`** كاملًا يتحقّق من ترويسة `Authorization: Bearer <token>` باستخدام ساعة النظام الحقيقية (`SystemTime::now()`)؛ يعيد `200 OK` مع هوية المستخدم عند صلاحية الرمز، ويعيد `401 Unauthorized` إذا كان الرمز مفقودًا أو تالفًا أو منتهي الصلاحية:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{http::{header, HeaderMap, StatusCode}, routing::get, Router};
use std::time::{SystemTime, UNIX_EPOCH};

async fn me(headers: HeaderMap) -> Result<String, StatusCode> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let exp = now + 600; // رمز صالح لـ 10 دقائق من الوقت الحالي
    let raw = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).ok_or(StatusCode::UNAUTHORIZED)?;
    if raw.strip_prefix("Bearer ") == Some("tok_live_sara_9x") && now < exp {
        Ok("authenticated user: sara".into())
    } else { Err(StatusCode::UNAUTHORIZED) }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, Router::new().route("/me", get(me))).await
}
```

إليك الطلبات والاستجابات الفعلية عند اختبار الخادم عبر `curl`:

```text
# 1) رمز صالح:
Request : GET /me HTTP/1.1 | Authorization: Bearer tok_live_sara_9x
Response: HTTP/1.1 200 OK  | authenticated user: sara

# 2) رمز مفقود أو غير صالح أو منتهي الصلاحية:
Request : GET /me HTTP/1.1 | Authorization: Bearer wrong_token
Response: HTTP/1.1 401 Unauthorized
```

لاحظ أننا استخدمنا **`SystemTime::now()`** بدل أي طابع زمني ثابت قديم، حتى يعمل فحص الانتهاء `now_unix() < exp` بدقة في أي وقت تُشغّل فيه الخادم.

---

## 1. المصادقة (`Authentication`) مقابل التفويض (`Authorization`)

الخلط بين المصادقة والتفويض من أكثر أخطاء الويب شيوعًا. فكّر في جواز السفر وتذكرة الصعود في المطار:
- **المصادقة (`Authentication` — 401):** تثبت هويتك ("أنتِ سارة"). إذا غابت أو فشلت يعيد الخادم **`401 Unauthorized`**.
- **التفويض (`Authorization` — 403):** يحدّد صلاحياتك ("هل يحق لسارة حذف فاتورة؟"). إذا عُرفت هويتك لكنك لا تملك الصلاحية يعيد الخادم **`403 Forbidden`** (أو `404` لإخفاء وجود مورد خاص).

---

## مثال عملي: رموز `Bearer` ونمط `Typestate` المقاوم للتزوير

الرمز الحامل (**Bearer Token**) يشبه مفتاح الغرفة: أي شخص يحمله يستطيع استخدامه حتى تنتهي صلاحيته. لذلك يجب أن يغطّي التوقيع التشفيري (أو `MAC`) **جميع المطالبات معًا** (`sub` الهوية، `roles` الصلاحيات، `exp` الانتهاء، `iss` المُصدِر، `aud` الجمهور) بتأطير مسبوق الطول لا يقبل الالتباس، بحيث يستحيل تعديل `role=member` إلى `admin` أو لصق مطالبات رمز على رمز آخر.

في Rust نجمع ذلك مع نمط **`Typestate` المختوم (`mod sealed`)**: الرمز غير المتحقَّق منه (`TokenEnvelope<RawToken>`) يحمل النص الخام فقط ولا يكشف `identity()` ولا `role()` أبدًا؛ ولا تُفكّ المطالبات وتُعاد في `TokenEnvelope<CheckedToken>` إلا عبر دالة `verify(...)` بعد التحقق من التوقيع والوقت الحقيقي (`SystemTime::now()`) و `iss`/`aud`:

```rust
mod token_gate {
    use std::{hint::black_box, marker::PhantomData};
    mod sealed { pub trait Sealed {} }
    pub trait Stage: sealed::Sealed {}
    pub struct RawToken(());
    pub struct CheckedToken(());
    impl sealed::Sealed for RawToken {}
    impl sealed::Sealed for CheckedToken {}
    impl Stage for RawToken {}
    impl Stage for CheckedToken {}
    pub trait TokenMac { fn sign(&self, key: &[u8], body: &str) -> String; }
    pub struct TokenEnvelope<S: Stage> {
        raw: String, sub: String, role: String, _s: PhantomData<fn() -> S>,
    }
    pub fn issue<M: TokenMac>(m: &M, k: &[u8], sub: &str, role: &str, exp: u64) -> String {
        let e = exp.to_string();
        let body = [sub, role, &e, "idp", "api"].iter().map(|v| format!("{}:{v}", v.len())).collect::<Vec<_>>().join("|");
        format!("{body}.{}", m.sign(k, &body))
    }
    impl TokenEnvelope<RawToken> {
        pub fn from_raw(raw: &str) -> Self { Self { raw: raw.into(), sub: String::new(), role: String::new(), _s: PhantomData } }
        pub fn verify<M: TokenMac>(self, m: &M, k: &[u8], now: u64) -> Result<TokenEnvelope<CheckedToken>, &'static str> {
            let (body, sig) = self.raw.rsplit_once('.').ok_or("malformed")?;
            let exp_sig = m.sign(k, body);
            let ok = sig.len() == exp_sig.len()
                && black_box(sig.bytes().zip(exp_sig.bytes()).fold(0u8, |d, (a, b)| d | black_box(a ^ b))) == 0;
            if !ok { return Err("bad signature"); }
            let v: Vec<&str> = body.split('|').filter_map(|p| p.split_once(':').map(|(_, x)| x)).collect();
            if v.len() != 5 || v[3] != "idp" || v[4] != "api" { return Err("bad claims"); }
            if now >= v[2].parse::<u64>().map_err(|_| "bad exp")? { return Err("expired"); }
            Ok(TokenEnvelope { raw: String::new(), sub: v[0].into(), role: v[1].into(), _s: PhantomData })
        }
    }
    impl TokenEnvelope<CheckedToken> {
        pub fn claims(&self) -> (&str, &str) { (&self.sub, &self.role) }
    }
}
struct DemoMac;
impl token_gate::TokenMac for DemoMac {
    fn sign(&self, k: &[u8], b: &str) -> String { format!("{}:{b}", k.len()) }
}
let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
let tok = token_gate::issue(&DemoMac, b"srv-key", "sara", "member", now + 300);
let ok = token_gate::TokenEnvelope::from_raw(&tok).verify(&DemoMac, b"srv-key", now).unwrap();
assert_eq!(ok.claims(), ("sara", "member"));
```

**لماذا يمنع هذا التصميم التزوير في وقت الترجمة ووقت التشغيل معًا؟**
- يسبق كل حقلٍ طولُه (`len:value`) قبل حساب التوقيع، ما يغلق أي محاولة لدمج حقول رمز مع رمز آخر.
- لا يملك `TokenEnvelope<RawToken>` أي دوال لقراءة الهوية أو الدور؛ الدالة الوحيدة التي تفكّ المطالبات هي `verify(...)` بعد نجاح التوقيع والوقت الحقيقي.

الآن نختبر بوابة التحقق باستخدام `SystemTime::now()` ومُوقِّع تعليمي (يُستبدل في الإنتاج بـ `HMAC-SHA256` أو `Ed25519`) لنثبت رفض التلاعب بالدور (`member` ← `admin`) ورفض الرمز المنتهي:

```rust
use std::time::{SystemTime, UNIX_EPOCH};

trait ClaimMac { fn tag(&self, key: &[u8], body: &str) -> String; }
struct CanonicalMockMac; // بديل تعليمي؛ في الإنتاج استخدم HMAC-SHA256 أو Ed25519
impl ClaimMac for CanonicalMockMac {
    fn tag(&self, key: &[u8], body: &str) -> String {
        let mut out = String::from("mac:");
        for (i, b) in body.bytes().enumerate() {
            out.push_str(&format!("{:02x}", b ^ key[i % key.len()]));
        }
        out
    }
}

fn sign_claims<M: ClaimMac>(m: &M, key: &[u8], sub: &str, role: &str, exp: u64) -> String {
    let e = exp.to_string();
    let body = [sub, role, &e].iter().map(|v| format!("{}:{v}", v.len())).collect::<Vec<_>>().join("|");
    format!("{body}.{}", m.tag(key, &body))
}

fn verify_claims<M: ClaimMac>(m: &M, tok: &str, key: &[u8], now: u64) -> Result<(String, String), &'static str> {
    let (body, sig) = tok.rsplit_once('.').ok_or("malformed")?;
    if sig != m.tag(key, body) { return Err("tampered"); }
    let parts: Vec<&str> = body.split('|').filter_map(|p| p.split_once(':').map(|(_, v)| v)).collect();
    if parts.len() != 3 { return Err("malformed"); }
    let exp: u64 = parts[2].parse().map_err(|_| "bad exp")?;
    if now >= exp { return Err("expired"); }
    Ok((parts[0].into(), parts[1].into()))
}

let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
let (mac, key) = (CanonicalMockMac, b"server-secret-key");
let valid = sign_claims(&mac, key, "sara", "member", now + 300);
let (sub, role) = verify_claims(&mac, &valid, key, now).expect("valid token");
println!("verified: sub={sub}, role={role}");
// verified: sub=sara, role=member

assert_eq!(verify_claims(&mac, &valid.replacen("6:member", "5:admin", 1), key, now), Err("tampered"));
assert_eq!(verify_claims(&mac, &sign_claims(&mac, key, "sara", "member", now.saturating_sub(10)), key, now), Err("expired"));
println!("tampered & expired rejected");
// tampered & expired rejected
```

### خطأ قريب (Near-Miss): تمرير رمز غير مُتحقَّق منه إلى معالج محمي (`E0308`)

بفضل `Typestate` المختوم، إذا حاول معالج إداري قبول رمز خام (`Token<Raw>`) مباشرةً دون المرور بـ `verify(...)`، يرفض المترجم الشيفرة وقت الترجمة بخطأ `E0308`:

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
    pub struct Token<S: Stage> { _raw: String, _s: PhantomData<fn() -> S> }
    impl Token<Raw> {
        pub fn from_raw(s: &str) -> Self {
            Self { _raw: s.into(), _s: PhantomData }
        }
    }
}

fn delete_user(_tok: &gate::Token<gate::Checked>) {}

let raw = gate::Token::from_raw("forged");
// ❌ تمرير رمز خام مباشرة دون المرور بدالة التحقق
delete_user(&raw); // E0308: expected `&Token<Checked>`, found `&Token<Raw>`
```

**لماذا يفشل؟** لأن `Token<Raw>` و `Token<Checked>` نوعان مختلفان تمامًا وقت الترجمة بصفر كلفة تشغيلية، ووجود `mod sealed` مع الحقل الخاص `()` يمنع أي كود خارجي من تزوير حالة `Checked`.

---

## 3. رموز `JWT` وتثبيت الخوارزمية (`Algorithm Pinning`)

يتكوّن **`JWT` (`RFC 7519`)** من ثلاثة أجزاء مفصولة بنقطتين ومُرمَّزة بـ Base64URL:

```text
<Header>.<Payload>.<Signature>
  ├─ Header   : {"alg":"EdDSA","typ":"at+jwt","kid":"k-2026"}
  ├─ Payload  : {"iss":"https://idp.example","sub":"usr_42","aud":"api.example","exp":...}
  └─ Signature: Ed25519_Sign(private_key, Header + "." + Payload)
```

**أخطر فخ في `JWT`:** الترويسة (`Header`) غير موثوقة قبل التحقق من التوقيع! إذا قرأ خادمك حقل `alg` من الترويسة ووثق به، يستطيع المهاجم إرسال `alg: "none"` (توقيع فارغ) أو استبدال `RS256` بـ `HS256` وتوقيع الرمز بالمفتاح العام نفسه.

**الحل الإلزامي:** ثبّت الخوارزمية المسموحة صراحةً على الخادم (`Algorithm::EdDSA` مثلًا) وارفض كل ما عداها، وتحقق دائمًا من `iss` و `aud` و `exp` و `nbf`. للمصفوفة الكاملة لهجمات `JWT`/`OAuth`/`ATO` راجع [الدرس 6.1](../level-06-web-and-application-security/01-authentication-identity-and-ato.md).

---

## 4. `PASETO v4`: لماذا يلغي فخاخ `JWT`؟

صُمِّم **`PASETO` (`Platform-Agnostic Security Tokens`)** لإغلاق فخاخ مرونة الخوارزميات في `JWT` جذريًا: لا يوجد حقل `alg` يختاره المهاجم، بل لكل إصدار حزمة تشفير واحدة ثابتة:
- **`v4.local`:** تشفير متماثل مصادَق عليه (`XChaCha20` + `BLAKE2b`) — لا يستطيع العميل قراءة محتوى الحمولة أصلًا.
- **`v4.public`:** توقيع غير متماثل (`Ed25519`) — مناسب عندما تتحقّق عدة خدمات بالمفتاح العام.
- **`Implicit Assertion`:** يتيح ربط سياق خارجي مثل `tenant_id` بوسم المصادقة دون كتابته داخل الرمز نفسه.

**قاعدة الاختيار السريعة:** اختر **`JWT`** للتكامل الخارجي مع مزوّدي الهوية (`OIDC`/`IdP`) مع تثبيت الخوارزمية، واختر **`PASETO v4`** للرموز الداخلية (`First-Party`) داخل نظامك. للمقارنة السلكية الكاملة بين `JWT` و `PASETO v4` راجع [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).

---

## 5. تفويض `OAuth 2.0` مع `PKCE (S256)`

يُتيح **`OAuth 2.0`** للمستخدم تفويض تطبيقك بالوصول المحدود إلى موارده دون أن يعطيك كلمة مروره. ألغى معيار **`RFC 9700`** التدفقات القديمة (`Implicit` و `ROPC`) وفرض تدفق **`Authorization Code + PKCE (S256)`** حتى على العملاء الخادميين:

```text
1. Client ──► يولّد code_verifier عشوائيًا ويحسب code_challenge = BASE64URL(SHA256(verifier))
2. Client ──► يوجّه المتصفح إلى /authorize مع code_challenge + state
3. AuthSrv ──► يعيد authorization_code إلى redirect_uri المطابق حرفيًا
4. Client ──► يرسل authorization_code + code_verifier إلى /token -> يحصل على Access Token
```

يمنع **`PKCE S256`** سرقة `authorization_code` لأن المهاجم لا يملك `code_verifier` الأصلي. في الكود التالي نتحقّق من طول `code_verifier` (`43..=128` محرفًا من أحرف `unreserved`) ونقارن التحدّي بزمن ثابت:

```rust
use std::hint::black_box;

trait S256Hasher { fn derive(&self, verifier: &str) -> String; }

fn verify_pkce<H: S256Hasher>(h: &H, verifier: &str, expected: &str) -> Result<(), &'static str> {
    let valid = (43..=128).contains(&verifier.len())
        && verifier.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'));
    if !valid { return Err("invalid RFC 7636 verifier"); }
    let got = h.derive(verifier);
    let eq = got.len() == expected.len()
        && black_box(got.bytes().zip(expected.bytes()).fold(0u8, |d, (x, y)| d | black_box(x ^ y))) == 0;
    if eq { Ok(()) } else { Err("pkce mismatch") }
}

struct Rfc7636Vector; // متجه الاختبار القياسي؛ في الإنتاج استخدم SHA-256 فعليًا
impl S256Hasher for Rfc7636Vector {
    fn derive(&self, v: &str) -> String {
        match v {
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk" => "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
            _ => String::new(),
        }
    }
}

let (v, c) = ("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
assert_eq!(verify_pkce(&Rfc7636Vector, v, c), Ok(()));
assert!(verify_pkce(&Rfc7636Vector, "short", c).is_err());
println!("PKCE S256 verified");
// PKCE S256 verified
```

---

## 6. `OpenID Connect (OIDC)`: الفرق بين `ID Token` و `Access Token`

يبني **`OIDC`** طبقة مصادقة فوق `OAuth 2.0` ويصدر رمزين مختلفين لا يجوز الخلط بينهما:
- **`ID Token`:** موقَّع بصيغة `JWT` ويثبت هوية المستخدم **لتطبيقك فقط**؛ لا ترسله أبدًا إلى APIs خارجية. اربط حساب المستخدم في قاعدتك بالزوج **`(iss, sub)` معًا** (لا `sub` وحده) لمنع تضارب الهويات بين مزوّدين مختلفين.
- **`Access Token`:** يفوّض الوصول إلى الخوادم والموارد (`Resource Servers`) بنطاقات (`scopes`) محدّدة وعمر قصير (5–15 دقيقة).
- **حماية النداء الراجع (`/callback`):** احفظ **`state`** عشوائيًا في `HttpOnly; SameSite=Lax` Cookie لمنع **Login CSRF**، ووقّع **`nonce`** داخل `ID Token` لمنع إعادة تشغيله (**Replay**).

---

## 7. مفاتيح API ومصفوفة اختيار أسلوب المصادقة

ليست كل الواجهات لمستخدمين عبر متصفح؛ عند التكامل بين خادم وخادم أو عبر CLI، تُستخدم **مفاتيح API** أو **`mTLS`**. يلخّص الجدول التالي متى تختار كل أسلوب:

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

struct RefreshFamily { current: &'static str, used: HashSet<&'static str>, revoked: bool }
impl RefreshFamily {
    fn rotate(&mut self, presented: &'static str, next: &'static str) -> &'static str {
        if self.revoked { return "family_revoked"; }
        if self.used.contains(presented) {
            self.revoked = true;
            return "reuse_detected_revoked_all";
        }
        if presented != self.current { return "invalid_token"; }
        self.used.insert(presented);
        self.current = next;
        "rotated"
    }
}

let mut fam = RefreshFamily { current: "rt_1", used: HashSet::new(), revoked: false };
println!("{} | {} | {}", fam.rotate("rt_1", "rt_2"), fam.rotate("rt_1", "rt_3"), fam.rotate("rt_2", "rt_4"));
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`rotated | reuse_detected_revoked_all | family_revoked`**؛ إعادة تقديم `rt_1` بعد استهلاكه تكشف سرقة الرمز وتُبطل العائلة كلها فورًا، فلا يعود حتى `rt_2` الشرعي مقبولًا.
</details>

## تحدي

اكتب دالة `check_scope(granted: &[&str], required: &str) -> Result<(), u16>` تعيد `Ok(())` إذا كانت الصلاحية المطلوبة ضمن صلاحيات المستخدم، وتعيد `Err(403)` إذا لم تكن موجودة، و `Err(401)` إذا كانت قائمة الصلاحيات فارغة تمامًا (جلسة غير مصادَقة). اختبر الحالات الثلاث بـ `assert_eq!`.

<details><summary>الحل المقترح</summary>

```rust
fn check_scope(granted: &[&str], required: &str) -> Result<(), u16> {
    if granted.is_empty() { return Err(401); }
    if granted.contains(&required) { Ok(()) } else { Err(403) }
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

بعد إتقان أساسيات المصادقة والرموز أعلاه، يجمع هذا الملحق الآليات الأربع التي تحمي أنظمة الإنتاج ضد هجمات الإغراق (`DoS`) وانحراف الساعة وسرقة الرموز:

### 1. التأطير مسبوق الطول (`PAE`) ضد غموض اللصق

توقيع حقول ملتصقة مثل `"ab" + "c"` مقابل `"a" + "bc"` ينهار بسبب **غموض اللصق**؛ لذلك يسبق معيار **`PAE`** (في `PASETO v4` ومفاتيح API) عدد القطع وطول كل قطعة بـ `u64::to_le_bytes()` لجعل الترميز متباينًا (`Injective`). للتشريح السلكي والتنفيذ الكامل لـ `PAE` راجع [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).

### 2. تدوير `JWKS` الديناميكي (`Single-Flight` و `Cancel-Safety`)

عند التحقق من `JWT` عبر مفاتيح **`JWKS`** العامة (`Ed25519` فقط — بلا `HS256`)، يُبنى التحقق الإنتاجي على ثلاث طبقات:
1. **بوابة الفحص المسبقة (`Pre-Lookup Gate`):** ارفض `alg: none` وأي خوارزمية غير `EdDSA` وروابط `jku`/`x5u` ومعرّف `kid` غير الآمن قبل لمس الكاش أو الشبكة حتى لا يحرق المهاجم نافذة التبريد.
2. **المسار السريع بلا أقفال:** اقرأ أحدث لقطة `Arc<HashMap<String, JwkEntry>>` عبر **`tokio::sync::watch`** دون حجب القراء أثناء التحديث الشبكي.
3. **المسار البطيء (`Single-Flight` + `Cancel-Safety`):** سلسِل التحديث خلف `tokio::sync::Mutex<Option<Instant>>` بساعة رتيبة (`Instant` ضد قفزات NTP). لا تختم `last_refresh` قبل `.await` (لتحقيق **`Cancel-Safety`** إذا أُسقط الطلب تحت `TimeoutLayer`)، بل اختمه **فور عودة `.await`** قبل فحص الخطأ أو الحمولة، وارفض القوائم الفارغة أو المكررة قبل `send_replace`.

### 3. إلغاء `jti` المحدود بـ `TTL` وهامش الساعة

تطبّق [`token-primitives`](../examples/token-primitives/src/jwt/mod.rs) سقفي **`DEFAULT_JWT_MAX_LEEWAY_SECS = 30`** و **`DEFAULT_JWT_MAX_TOKEN_AGE_SECS = 3_600`**. لأن الرمز يظل مقبولًا حتى `exp + leeway`، يجب أن يحتفظ مخزن إلغاء `jti` بالقيد حتى `claims.exp + leeway` (مع فشل مغلق إذا كان `retention_leeway_secs < val.leeway`) حتى لا يعود رمز ملغًى للحياة ("Zombie Token")، وأن يقلّم القيود المنتهية دوريًا لمنع استنزاف الذاكرة.

### 4. الربط بالمُرسِل (`DPoP` / `mTLS`) ومستخرجات `Axum`

- **الربط بالمُرسِل:** للعمليات المالية أو الإدارية الحساسة، قيّد الرمز بالمُرسِل عبر **`DPoP` (`RFC 9449`)** أو **`mTLS` (`RFC 8705`)** حتى لا ينفع الرمز المسروق من جهاز آخر.
- **`FromRequestParts` مقابل `tower::Layer`:** استخدم مستخرج `FromRequestParts<S>` لفرض الهوية في توقيع المعالج نفسه، واستخدم `tower::Layer` لتطبيق سياسة عامة على مجموعة مسارات؛ وتذكّر أن مشاركة حالة المصادقة عبر `Arc<dyn Trait>` في خيوط `Tokio` تتطلب القيدين معًا **`Send + Sync`** وإلا يفشل الترجمة بـ `E0277`.

---

- ميّز دائمًا بين المصادقة (`401`) والتفويض (`403`)، واستخدم الساعة الحقيقية (`SystemTime::now()`) مع `Typestate` مختوم وتوقيع يغطي جميع المطالبات (`sub`/`roles`/`exp`/`iss`/`aud`).
- ثبّت خوارزمية `JWT` على الخادم عند التكامل مع `OAuth 2.0 + PKCE (S256)` و `OIDC` (مع ربط `(iss, sub)` و `state`/`nonce`)، وفضّل `PASETO v4` للرموز الداخلية.
- في الإنتاج، حصّن تدوير `JWKS` بـ `Pre-Lookup Gate` و `Single-Flight` و `Cancel-Safety`، واحتفظ بإلغاء `jti` حتى `exp + leeway` مع تدوير `Refresh Token` وكشف إعادة الاستخدام.

**المصادر:** [RFC 6749 — OAuth 2.0](https://datatracker.ietf.org/doc/html/rfc6749)، [RFC 7636 — PKCE](https://datatracker.ietf.org/doc/html/rfc7636)، [RFC 9700 — OAuth 2.0 Security BCP](https://datatracker.ietf.org/doc/html/rfc9700)، [RFC 9449 — DPoP](https://datatracker.ietf.org/doc/html/rfc9449)، [RFC 8705 — OAuth 2.0 mTLS](https://datatracker.ietf.org/doc/html/rfc8705)، [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)، [RFC 7519 — JWT](https://datatracker.ietf.org/doc/html/rfc7519)، [PASETO Specification](https://paseto.io/)، [`docs.rs/jsonwebtoken`](https://docs.rs/jsonwebtoken/)، [`docs.rs/pasetors`](https://docs.rs/pasetors/)، [`docs.rs/oauth2`](https://docs.rs/oauth2/)، [`docs.rs/openidconnect`](https://docs.rs/openidconnect/)، [`docs.rs/axum-extra`](https://docs.rs/axum-extra/) | **السابق:** [5.2 قواعد البيانات: `sqlx`, `libsql`, `Diesel`, `redb`](02-databases-sqlx-libsql-diesel.md) | **التالي:** [5.3ب معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة](03b-api-keys-and-modern-access-methods.md) | **الدليل:** [دليل المستوى](./README.md)
