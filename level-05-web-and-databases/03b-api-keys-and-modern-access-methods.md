# 5.3ب معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة

عندما يتصل سكربت سطر أوامر (`CLI`) أو خادم شريك (`B2B`) بواجهتك البرمجية، لا يوجد متصفح ولا شاشة «تسجيل دخول» يضغط عليها مستخدم بشري. هنا نستخدم **مفتاح API (`API Key`)** — وهو رمز سري يُرسَل داخل ترويسة `HTTP` لإثبات هوية التطبيق المتصل وتحديد صلاحياته.

لكن تخزين مفتاح عشوائي كنص خام داخل الشيفرة أو قاعدة البيانات قنبلة أمنية؛ فالتصميم الحديث (كما في Stripe و GitHub) يقسّم المفتاح إلى ثلاث قطع واضحة (`sk_live_<key_id>_<secret>`)، ولا يحفظ في الخادم سوى بصمته التشفيرية، ويتحقق من البصمة أولًا قبل كشف أي معلومة عن حالة المفتاح.

**خريطة الدرس:** سنشغّل أولًا خادم `Axum` صغيرًا يتحقق من ترويسة `X-API-Key`، ثم نبني التصميم الإنتاجي فكرةً واحدةً في كل قسم: لماذا تفشل المفاتيح الخام ← بنية المفتاح ثلاثية الأجزاء (`EnvPrefix`) ← تخزين البصمة المفتاحية (`HMAC-SHA256` + `Pepper`) بدل النص الخام أو `Argon2id` ← ترتيب التحقق `MAC-First` وأخطاؤه القريبة (`State Oracle` و `E0451`) ← مصفوفة مقارنة أساليب الوصول الحديثة السبعة ← وختامًا ملحق التحصين المتقدّم للإنتاج.

## خادمك الأول المحمي بمفتاح API في `Axum`

قبل الغوص في التفاصيل المعمارية، لنشغّل خادم **`Axum`** صغيرًا كاملًا ونرى كيف يستقبل مفتاح API عند حدود `HTTP`.

قبل قراءة الشيفرة، تعرّف على الترويسة التي سنقرؤها:
- **ترويسة `X-API-Key`:** ترويسة `HTTP` مخصّصة يرسل فيها العميل مفتاح API الخاص به مع كل طلب (مثل `X-API-Key: sk_live_k01_...`). يقرؤها الخادم من `HeaderMap`، فإن طابقت المفتاح الصالح أعاد `200 OK` مع قائمة الطلبات، وإلا أعاد `401 Unauthorized`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{http::{HeaderMap, StatusCode}, routing::get, Router};

const EXPECTED_KEY: &str = "sk_live_k01_9f8e7d6c5b4a3210";

async fn orders(headers: HeaderMap) -> Result<&'static str, StatusCode> {
    let key = headers.get("x-api-key").and_then(|v| v.to_str().ok());
    if key == Some(EXPECTED_KEY) { Ok("orders: [101, 102]") } else { Err(StatusCode::UNAUTHORIZED) }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/orders", get(orders));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

إليك الطلبات والاستجابات الفعلية عند اختبار الخادم عبر `curl`:

```bash
# 1) مفتاح صالح:
curl -i -H "X-API-Key: sk_live_k01_9f8e7d6c5b4a3210" http://127.0.0.1:3000/orders
# HTTP/1.1 200 OK
# orders: [101, 102]

# 2) مفتاح خاطئ أو مفقود:
curl -i -H "X-API-Key: sk_live_k01_wrong_secret" http://127.0.0.1:3000/orders
# HTTP/1.1 401 Unauthorized
```

هذا الخادم يعمل فورًا ويوضح نقطة الدخول الحقيقية، لكن فيه مشكلتين خطيرتين: فهو يحفظ المفتاح كنص خام داخل الشيفرة، وإذا تسرّب مفتاح عميل من قاعدة البيانات أو السجلات فلن تستطيع حتى تمييز أي بيئة يخصّها أو البحث عنه بسرعة دون كشف السرّ! لنحلّ ذلك خطوةً بخطوة.

---

## 1. تصميم صيغة مفتاح API ثلاثية الأجزاء (`Prefix` + `Key ID` + `Secret`)

تخيّل **خزنة فندقية برقم باب علني (`key_id`) ومفتاح عشوائي لا يُنسخ (`secret`)**: رقم الباب يتيح لموظف الاستقبال الوصول إلى الخزنة فورًا بزمن `O(1)` وتسجيله بأمان في الفواتير والسجلات، بينما لا يحتفظ الفندق بنسخة خام من المفتاح بل بصمته فقط.

*(حدود التشبيه: في الخزنة المادية قد تعرف إن كان الباب مقفلًا أو ملغًى قبل تجربة المفتاح، أما في الخادم فيجب إثبات ملكية السرّ أولًا حتى لا نكشف للمهاجم حالة المفتاح).*

لذلك نُقسّم كل مفتاح إلى ثلاث قطع مفصولة بشرطة سفلية: **`sk_live_<key_id>_<secret>`**:
- **بادئة البيئة (`sk_live` أو `sk_test`):** تمنع اختلاط مفاتيح الاختبار بالإنتاج، وتساعد أدوات فحص المستودعات (`Secret Scanning`) على اكتشاف أي مفتاح مسرَّب فورًا.
- **المعرّف العلني (`key_id`):** يُستخدم كمفتاح بحث سريع في المخزن ويظهر بأمان في السجلات والفواتير دون كشف السرّ.
- **السرّ العشوائي (`secret`):** سلسلة عشوائية طويلة يراها العميل **مرة واحدة فقط** عند الإصدار.

بدل تمرير بادئة البيئة كنص حرّ (`&str`) قابل للأخطاء الإملائية، نغلّفها في تعداد مغلق `EnvPrefix` ونفكّك النص الوارد بصفر تخصيص على الكومة:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnvPrefix { Live, Test }

fn parse_key(raw: &str) -> Option<(EnvPrefix, &str, &str)> {
    let (env, rest) = raw
        .strip_prefix("sk_live_").map(|r| (EnvPrefix::Live, r))
        .or_else(|| raw.strip_prefix("sk_test_").map(|r| (EnvPrefix::Test, r)))?;
    let (key_id, secret) = rest.split_once('_')?;
    Some((env, key_id, secret))
}

println!("live={:?}", parse_key("sk_live_k01_sec99"));
// live=Some((Live, "k01", "sec99"))
println!("bad={:?}", parse_key("unknown_k01_sec99"));
// bad=None
```

**ما يحدث خطوة خطوة:**
1. تفصل `strip_prefix` بادئة البيئة وتحوّلها فورًا إلى التعداد المغلق `EnvPrefix::{Live, Test}`.
2. تفصل `split_once('_')` المعرّف العلني `key_id` عن السرّ `secret` كشرائح `&str` بصفر تخصيص على الكومة.
3. أي بادئة غير معروفة تعيد `None` فورًا قبل لمس المخزن.

فصلنا المفتاح بنظافة إلى بيئة ومعرّف وسرّ؛ والسؤال التالي هو: **كيف يتحقق الخادم من صحة `<secret>` دون أن يخزّنه كنص خام في قاعدة البيانات؟**

---

## 2. تخزين البصمة التشفيرية (`HMAC-SHA256` + `Pepper`) بدل النص الخام أو `Argon2id`

لنتحقق من السرّ دون حفظه كنص صريح، نولّده من مولّد عشوائي تشفيري يوفره نظام التشغيل (`OsRng` / `getrandom`) بطول لا يقل عن **32 بايت (`256-bit`)**، نعرضه للعميل مرة واحدة عند الإصدار، ثم لا نحفظ في قاعدة البيانات سوى **بصمته التشفيرية المفتاحية (`HMAC-SHA256`)**.

قد تتساءل هنا سؤالين مهمين جدًا:

### أ) ما معنى «إنتروبيا `256-bit`»، ولماذا نختار `HMAC-SHA256` السريع بدل `Argon2id` البطيء؟

**الإنتروبيا (`Entropy`)** هي مقياس «مدى صعوبة تخمين السرّ عشوائيًا»:
- **كلمة المرور البشرية** مثل `"Summer2026"` تمتلك إنتروبيا منخفضة جدًا (`~40 bit` فقط)؛ لأن البشر يختارون كلمات مألوفة يمكن للحاسوب تجربتها بسرعة. لذلك نستخدم معها خوارزمية **`Argon2id`** التي تشبه **قفلًا حديديًا ثقيلًا وبطيئًا عمدًا** (تستهلك وقت معالج وذاكرة في كل محاولة) لإبطاء المهاجم.
- **مفتاح API العشوائي بـ `256-bit`** يمتلك $2^{256}$ احتمالًا — وهو رقم يفوق عدد الذرّات في الكون المنظور كله! محاولة تخمينه بالقوة الغاشمة تشبه محاولة التقاط ذرّة واحدة محددة من الكون بأكمله عشوائيًا؛ أي أنها مستحيلة عمليًا حتى لو كانت دالة البصمة سريعة جدًا.

لو وضعت `Argon2id` البطيء على كل طلب `API` (ومئات الطلبات تصل في الثانية الواحدة)، فسيستطيع أي مهاجم إرسال مفاتيح عشوائية مزوّرة لإغراق معالج خادمك وتعطيل الخدمة بالكامل (**`CPU DoS`**). لذلك نستخدم **`HMAC-SHA256`** السريع لمفاتيح API عالية الإنتروبيا، ونترك `Argon2id` لكلمات مرور البشر فقط.

### ب) لماذا نضيف `Pepper` خادميًا بدل `SHA-256` عادي؟

**الـ `Pepper` (التتبيلة السرية)** هو مفتاح سري واحد يملكه الخادم فقط ويُحفظ **خارج قاعدة البيانات** (مثل خزنة الأسرار أو خدمة إدارة المفاتيح `KMS`). عند حساب بصمة أي مفتاح API نمرّر هذا الـ `Pepper` داخل `HMAC-SHA256(pepper, ...)`؛ فحتى لو تسرّب جدول البصمات من قاعدة البيانات بالكامل، يصبح عديم الفائدة للمهاجم دون امتلاك الـ `Pepper` المنفصل.

الآن وقد خزّنّا البصمة المفتاحية بأمان، بقي سؤال دقيق يقع فيه كثير من المطورين: **بأي ترتيب نفحص البصمة مقابل حالة المفتاح (`revoked` / `expired`)؟**

---

## مثال عملي: التحقق من مفتاح API بترتيب `MAC-First`

تذكّر أن معرّف المفتاح `key_id` قيمة علنية تظهر في السجلات؛ فإذا فحص الخادم هل المفتاح `revoked` (ملغًى) أو `expired` (منتهٍ) قبل أن يثبت المتصل ملكيته للسرّ `<secret>`، يصبح خادمك **كاشف حالة (`State Oracle`)** يتيح لمهاجم لا يملك سوى `key_id` معرفة المفاتيح الحية والملغاة!

لإغلاق هذه الثغرة نطبّق قاعدة **`MAC-First`** الصارمة:
1. حلّل البادئة و `key_id` و `secret` أولًا.
2. قارن بصمة المفتاح المخزَّنة أولًا؛ وأعد خطأً واحدًا معتمًا **`KeyErr::InvalidKey`** عند أي فشل مصادقة حتى لو كان المفتاح ملغًى أو منتهيًا.
3. بعد نجاح البصمة فقط، افحص **`Revoked`** ثم **`Expired`** ثم **`MissingScope`** (كنوع `Copy` بصفر تخصيص كومة في مسار الرفض):

أولًا، نطبّق **بوابة البصمة أولًا (`MAC-First`)**: نحلّل المفتاح ونطابق البصمة قبل قراءة أي حقل حالة، فنعيد خطأً معتمًا واحدًا (`InvalidKey`) عند فشل التوقيع:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MacErr { BadFormat, InvalidKey }
struct KeyStore { id: &'static str, digest: &'static str }
impl KeyStore {
    fn verify_mac(&self, raw: &str) -> Result<(), MacErr> {
        let rest = raw.strip_prefix("sk_live_").ok_or(MacErr::BadFormat)?;
        let (id, secret) = rest.split_once('_').ok_or(MacErr::BadFormat)?;
        if id != self.id || secret != self.digest { return Err(MacErr::InvalidKey); }
        Ok(())
    }
}
let store = KeyStore { id: "k01", digest: "sec_v1" };
assert_eq!(store.verify_mac("sk_live_k01_sec_v1"), Ok(()));
println!("forged={:?}", store.verify_mac("sk_live_k01_forged"));
// forged=Err(InvalidKey)
```

ثانيًا، **بعد نجاح البصمة فقط** نفحص حالة المفتاح بالترتيب الصارم (`Revoked` ← `Expired` ← `MissingScope`) كنوع `Copy` بصفر تخصيص:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StateErr { Revoked, Expired, MissingScope }

fn check_state(revoked: bool, exp: u64, now: u64, scope: &str, req: &str) -> Result<(), StateErr> {
    if revoked { return Err(StateErr::Revoked); }
    if now >= exp { return Err(StateErr::Expired); }
    if scope != req { return Err(StateErr::MissingScope); }
    Ok(())
}

println!("scope={:?}", check_state(false, 1300, 1200, "orders:read", "admin:write"));
// scope=Err(MissingScope)
println!("expired={:?}", check_state(false, 1300, 1300, "orders:read", "orders:read"));
// expired=Err(Expired)
```

**ما يحدث خطوة خطوة:**
1. ترفض `verify_mac` أي سرّ خاطئ بـ `InvalidKey` دون لمس `revoked` أو `exp`، ما يُغلق ثغرة `State Oracle`.
2. لا تصل `check_state` للتنفيذ إلا بعد إثبات ملكية السرّ، فتعيد خطأ `Copy` بصفر تخصيص عند الإلغاء أو الانتهاء أو نقص النطاق.

### خطأ قريب (Near-Miss): فحص `Revoked`/`Expired` قبل التحقق من `MAC` (كاشف حالة `State Oracle`)

انظر ما يحدث عندما تفحص الدالة حالة الإلغاء قبل مقارنة البصمة: يمرّر المهاجم بصمة مزوّرة (`0x0000_0000`) فيحصل على `"revoked"` بدل الخطأ المعتم `"invalid key"`:

```rust
// ❌ [runtime] فحص الحالة قبل التحقق من البصمة يكشف للمهاجم حالة key_id دون معرفة السرّ!
fn bad_verify(stored_digest: u64, revoked: bool, candidate: u64) -> Result<(), &'static str> {
    if revoked {
        return Err("revoked"); // تسريب حالة قبل إثبات ملكية السرّ!
    }
    if candidate != stored_digest {
        return Err("invalid key");
    }
    Ok(())
}

let err = bad_verify(0xDEAD_BEEF, true, 0x0000_0000).unwrap_err();
assert_eq!(err, "invalid key", "State Oracle leaked 'revoked' to unauthenticated attacker!");
```

**لماذا يفشل؟** لأن `bad_verify` فحصت `rec.revoked` قبل مطابقة `candidate_digest`، فأعادت `"revoked"` لسرّ مزوّر؛ التحقق **`MAC-First`** يرفض فورًا بـ `"invalid key"` قبل لمس أي حقل حالة.

### خطأ قريب (Near-Miss): محاولة بناء سجل مفتاح مغلَّف من خارج وحدته (`E0451`)

إذا كانت حقول سجل المفتاح عامّة (`pub`)، يستطيع أي كود خارجي تزوير سجل ببصمة ملفّقة وتجاوز بوابة الإصدار. جعل الحقول خاصة يُحوّل هذه المحاولة إلى خطأ ترجمة `E0451`:

```rust,compile_fail,E0451
mod keys {
    pub struct ApiKeyRecord {
        digest: [u8; 32],
        active: bool,
    }
}

// ❌ خطأ ترجمة E0451: الحقول الخاصة تمنع تزوير ApiKeyRecord خارج وحدته
let _forged = keys::ApiKeyRecord { digest: [0u8; 32], active: true };
```

**لماذا يفشل وقت الترجمة؟** لأن المترجم يُصدر `E0451` فورًا عند محاولة تهيئة حقول خاصة من خارج `mod keys`، فيحمي ثوابت السجل بالأنواع لا بالانضباط اليدوي.

أصبح لدينا الآن نموذج متين لمفاتيح API؛ لكن متى نختار مفتاح API ومتى نحتاج أسلوب وصول أقوى؟ لنضع جميع الأساليب الحديثة جنبًا إلى جنب.

---

## 3. مصفوفة مقارنة أساليب الوصول الحديثة (7 أساليب)

ليست مفاتيح API حلًا لكل شيء؛ فالاختيار الصحيح يعتمد على هوية المتصل (بشر أم خادم) ومستوى حساسية العملية. قبل قراءة الجدول، إليك تعريفًا سريعًا بالأساليب الإضافية التي ستظهر فيه:
- **توقيع الطلبات (`HMAC Request Signing`):** بدل إرسال السرّ نفسه، يوقّع العميل تفاصيل الطلب (المسار والجسم والوقت) بالسرّ المشترك ويرسل التوقيع فقط (كما في `AWS SigV4`).
- **الربط بالمُرسِل (`DPoP` — `RFC 9449`):** يربط رمز `OAuth` بمفتاح خاص موجود لدى العميل، فلا يعمل الرمز إذا سُرق لجهاز آخر.
- **`mTLS` / `SPIFFE`:** مصادقة متبادلة بشهادات رقمية (`X.509`) يثبت فيها الخادم والعميل هويتهما على مستوى طبقة النقل `TLS` نفسها.
- **مفاتيح المرور (`Passkeys` / `WebAuthn`):** تسجيل دخول بشري بلا كلمات مرور باستخدام مفتاح عتادي مربوط بنطاق الموقع، فيمنع التصيّد (`Phishing`).
- **تواقيع `Webhooks`:** بصمة `HMAC` يرفقها مزوّد خارجي (مثل Stripe أو GitHub) مع الإشعارات الواردة ليتأكد خادمك أنها أصلية ولم يُعَد إرسالها (`Replay`).

قارن الآن الأساليب السبعة جنبًا إلى جنب:

| أسلوب الوصول / المصادقة | الآلية الجوهرية | الحالة (`Stateful`/`Stateless`) | مقاومة السرقة و `Replay` | الأنسب لـ | حزمة / نمط Rust | أخطر مطب شائع |
| --- | --- | --- | --- | --- | --- | --- |
| **1. API Keys** | `sk_live_<id>_<secret>` + `HMAC-SHA256(pepper)` | Stateful (`KeyedTtlStore`) | ضعيفة عند تسريب السرّ (رمز حامل) | تكاملات M2M ومطوّرين | `KeyedTtlStore` + `ApiKeyRecord` (`examples/level-05-web-db/src/api_keys.rs`) | تخزين السرّ خامًا أو `HashMap` بلا سقف |
| **2. HMAC Request Signing** | توقيع الطلب `(method, path, body_hash, ts, nonce)` | هجين (كاش `nonce` قصير) | **عالية جدًا** (يربط بالحمولة والوقت) | APIs حساسة (AWS SigV4) | `hmac` + `sha2` + `subtle` | نسيان توقيع Query/Body أو غياب نافذة زمنية |
| **3. `JWT` مقابل `PASETO v4`** | رمز موقَّع/مشفّر يحمل المطالبات (`exp`/`aud`/`jti`) | Stateless (مع `jti` اختياري) | متوسطة (قابل للاستخدام حتى `exp`) | `OIDC` (`JWT`) أو داخلي (`PASETO`) | `jsonwebtoken` / `pasetors` / `token-primitives` | قبول `alg: none` أو خلط `EdDSA → HS256` |
| **4. `OAuth 2.0`/`OIDC` + `DPoP`** | `Auth Code + PKCE S256` + ربط المفتاح (`RFC 9449`) | هجين (`Refresh` خادمي) | **عالية جدًا مع `DPoP`** | الويب (SPA/SSR) والجوال | `oauth2` + `openidconnect` + `FromRequestParts` | تعطيل `PKCE` أو حفظ `Refresh` في `localStorage` |
| **5. Mutual TLS (`mTLS`/`SPIFFE`)** | مصادقة متبادلة بشهادات X.509 (`RFC 8705`) | Stateless في النقل | **قصوى** (المفتاح الخاص لا يغادر العميل) | خدمات مصغّرة (`gRPC`/Mesh) | `rustls` + `tonic` TLS + `SPIFFE/SPIRE` | شهادات طويلة العمر بلا تدوير أو فحص SAN |
| **6. Passkeys / `WebAuthn`** | توقيع تحدّي بمفتاح مربوط بـ `RP ID` (`FIDO2`) | Stateful (`challenge` + عدّاد) | **مقاومة للتصيّد (`Phishing-Resistant`)** | تسجيل دخول البشر | `webauthn-rs` | إغفال فحص `origin`/`rpId` أو إعادة `challenge` |
| **7. Webhook Signatures** | `HMAC-SHA256` مسبوق الطول `(ts, nonce, raw_body)` | Stateless + كاش `nonce` | عالية ضد التزوير و `Replay` | أحداث غير متزامنة (Stripe/GitHub) | مستخرج `Bytes` + `hmac` + `subtle` | نسيان ربط `nonce` أو تحليل JSON قبل التحقق |

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يتفوّق `HMAC-SHA256(pepper, PAE(...))` داخل مخزن محدود السعة على `SHA-256(secret)` في `HashMap`؟** لأن `Pepper` الخادم المخزَّن في `KMS` يمنع هجمات القاموس حتى لو تسرّب جدول البصمات، بينما يمنع التأطير المسبوق بالطول (`PAE`) تصادم الحدود بين `(env_prefix, key_id, secret)`، ويمنع المخزن المحدود استنزاف الذاكرة.
- **متى لا تكفي مفاتيح API وحدها؟** مفتاح API يظل **رمز حامل (`Bearer`)**؛ إذا تسرّب عبر سجل وسيط أو بيئة عميل مخترقة، يستطيع المهاجم استخدامه حتى يُلغى. للتعاملات المالية أو الاتصال الداخلي بين الخدمات المصغّرة، انتقل إلى **توقيع الطلبات (`HMAC Request Signing`)** أو **`mTLS`/`SPIFFE`** أو **`DPoP` (RFC 9449)**.

## خطأ شائع

> **الخطأ:** تخزين سجلات مفاتيح API في `HashMap` غير محدود السعة بحقول `pub` وتخصيص `String` عند كل رفض نطاق، أو تجزئة مفاتيح `256-bit` بـ `Argon2id` على كل طلب، أو تدوير مفتاح ملغًى وإعادة إحيائه بنافذة سماح.
> **التصحيح:** استخدم **`KeyedTtlStore` محدود السعة مع حقول خاصة (`compile_fail,E0451`) و `ZeroizeOnDrop`**، و `HMAC-SHA256` مع `Pepper` و `subtle::ConstantTimeEq`، و `ApiKeyError::MissingScope` بصفر تخصيص، وارفض تدوير أي مفتاح منتهٍ أو ملغًى.

## توقّع النتيجة

ماذا يُرجع `rotate_status` إذا حاولنا تدوير مفتاح حالته `ApiKeyStatus::Revoked`؟

```rust
#[derive(Clone, Copy)]
enum ApiKeyStatus {
    Active { expires_at_unix: Option<u64> },
    Revoked,
}

fn rotate_status(status: ApiKeyStatus, now: u64, grace: u64) -> Result<u64, &'static str> {
    match status {
        ApiKeyStatus::Revoked => Err("cannot rotate revoked key"),
        ApiKeyStatus::Active { expires_at_unix: Some(e) } if now >= e => {
            Err("cannot rotate expired key")
        }
        ApiKeyStatus::Active { .. } => Ok(now.saturating_add(grace)),
    }
}

let active = rotate_status(ApiKeyStatus::Active { expires_at_unix: None }, 1000, 300);
let revoked = rotate_status(ApiKeyStatus::Revoked, 1000, 300);
println!("{active:?} | {revoked:?}");
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`Ok(1300) | Err("cannot rotate revoked key")`**؛ تدوير مفتاح ملغًى أو منتهٍ كان سيعيده إلى الحياة أثناء نافذة السماح (`Dual-Active Window`)، ولذلك يحظره التعداد المغلق `ApiKeyStatus` صراحةً.
</details>

## تحدي

قبل تمرير مفتاح API القادم عبر ترويسة `Authorization` إلى مخزن المفاتيح، تحتاج بوابة `HTTP` في المستوى 5 إلى استخراج المفتاح بدقة ومنع اختلاط بيئة الاختبار بالإنتاج وتنقيح الجزء السري قبل كتابة أي سجل.

اكتب دالة `extract_and_redact_bearer(header: &str, expected_env: &str) -> Result<String, &'static str>` تحقق الشروط التالية:

- **تحليل الترويسة والبنية الثلاثية:** تقبل فقط الصيغة `Bearer <env_prefix>_<key_id>_<secret>` وتطابق `env_prefix` مع `expected_env` (`sk_live` أو `sk_test`)، وترفض أي فراغات في التوكن (المسافات، علامات الجدولة `\t`، والأسطر الجديدة `\n`) أو الحقول الفارغة أو السرّ القصير.
- **التنقيح الآمن للسجلات:** تعيد نصًا منقّحًا بصيغة `<env_prefix>_<key_id>_***` دون كشف `<secret>` أبدًا.
- **حدود الملكية (دفاع إعادة تشغيل Webhooks):** لبناء مدقّق Webhooks هجومي كامل (`HMAC-SHA256` المسبوق بالطول، نافذة الطابع الزمني، ومخزن `nonce` المحدود)، راجع المرجع الموحّد في [الدرس 6.5ج](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md) والتنفيذ الإنتاجي `WebhookVerifier` في [`examples/level-06-web-security/src/protocol/webhook.rs`](../examples/level-06-web-security/src/protocol/webhook.rs).

<details><summary>الحل المقترح</summary>

نفحص وجود أي محرف فراغ (`char::is_whitespace`) فور نزع بادئة `Bearer ` وقبل تقسيم المفتاح أو تسجيله، حتى لا تتسلل المسافات الإضافية أو علامات الجدولة أو الأسطر الجديدة إلى محلّل الترويسة أو ملفات السجل:

```rust
fn extract_and_redact_bearer(header: &str, expected_env: &str) -> Result<String, &'static str> {
    let token = header.strip_prefix("Bearer ").ok_or("missing Bearer scheme")?;
    if token.chars().any(char::is_whitespace) {
        return Err("whitespace in bearer token");
    }
    let expected_prefix = format!("{expected_env}_");
    let rest = token.strip_prefix(&expected_prefix).ok_or("environment prefix mismatch")?;
    let (key_id, secret) = rest.split_once('_').ok_or("malformed API key structure")?;
    if key_id.is_empty() || secret.len() < 16 {
        return Err("invalid key_id or short secret");
    }
    Ok(format!("{expected_env}_{key_id}_***"))
}

let ok = extract_and_redact_bearer("Bearer sk_live_k01_entropy256bit_secret", "sk_live");
assert_eq!(ok, Ok(String::from("sk_live_k01_***")));
assert_eq!(
    extract_and_redact_bearer("Bearer sk_test_k01_entropy256bit_secret", "sk_live"),
    Err("environment prefix mismatch")
);
assert_eq!(
    extract_and_redact_bearer("Bearer sk_live_k01_entropy256bit secret", "sk_live"),
    Err("whitespace in bearer token")
);
assert_eq!(
    extract_and_redact_bearer("Bearer sk_live_k01_entropy256bit\tsecret\n", "sk_live"),
    Err("whitespace in bearer token")
);
assert_eq!(
    extract_and_redact_bearer("Basic abc", "sk_live"),
    Err("missing Bearer scheme")
);
println!("API key header extractor & redactor verified");
// API key header extractor & redactor verified
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج (Production Hardening Appendix)

بعد إتقان أساسيات مفاتيح API ومصفوفة أساليب الوصول أعلاه، يجمع هذا الملحق الآليات الأربع التي تحوّل النموذج التعليمي إلى مخزن مفاتيح إنتاجي صلب كما هو مطبَّق في [`examples/level-05-web-db/src/api_keys.rs`](../examples/level-05-web-db/src/api_keys.rs):

### 1. تأطير `PAE` والمقارنة ثابتة الزمن ورفض النطاق بصفر تخصيص

لمنع تصادم حدود الحقول بين `(env_prefix, key_id, secret)` (مثل `"k01" + "sec"` مقابل `"k0" + "1sec"`)، نُؤطّر القطع الثلاث بترميز **`PAE`** المسبوق بالطول (`u64::to_le_bytes`) ثم نحسب `compute_hs256_mac_pae` فوقه، ونقارن البصمة بزمن ثابت (مع مقارنة وهمية عند غياب `key_id` لإخفاء وجوده). كما نعرّف **`ApiKeyError::MissingScope`** كمتغيّر وحدة (`1` بايت، صفر تخصيص كومة) بدل `MissingScope(String)` لمنع تضخيم الكومة تحت هجمات فحص الصلاحيات:

```rust
use std::hint::black_box;

fn pae_api_key(env: &str, id: &str, secret: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&3u64.to_le_bytes());
    for part in [env.as_bytes(), id.as_bytes(), secret.as_bytes()] {
        out.extend_from_slice(&(part.len() as u64).to_le_bytes());
        out.extend_from_slice(part);
    }
    out
}

trait ApiKeyMacVerifier {
    fn verify_pae_mac(&self, pae: &[u8], stored: &[u8]) -> bool;
}

// في الإنتاج: HMAC-SHA256 فوق PAE (api_keys.rs) + subtle::ConstantTimeEq
struct CanonicalPaeVerifier;

impl ApiKeyMacVerifier for CanonicalPaeVerifier {
    fn verify_pae_mac(&self, pae: &[u8], stored: &[u8]) -> bool {
        let diff = pae.iter().zip(stored).fold(0u8, |d, (&x, &y)| d | black_box(x ^ y));
        pae.len() == stored.len() && black_box(diff) == 0
    }
}

let a = pae_api_key("sk_live", "k01", "sec_v1");
let b = pae_api_key("sk_live", "k0", "1sec_v1");
assert!(CanonicalPaeVerifier.verify_pae_mac(&a, &a));
assert!(!CanonicalPaeVerifier.verify_pae_mac(&a, &b));
println!("PAE constant-time MAC verifier ok");
// PAE constant-time MAC verifier ok
```

### 2. تغليف السجلات والأنواع المحقَّقة وتصفير الذاكرة (`ZeroizeOnDrop`)

في التنفيذ الإنتاجي، نغلق باب القيم الفارغة أو المتناقضة عبر بوابة الأنواع:
- **أنواع محقَّقة عند الحدود:** `EnvPrefix` و `ApiKeyId` و `OwnerId` ترفض المعرّفات الفارغة أو غير المطابقة قبل بلوغ المخزن.
- **حقول خاصة وتعداد حالة مغلق:** جميع حقول السجل والهوية في [`examples/level-05-web-db/src/api_keys.rs`](../examples/level-05-web-db/src/api_keys.rs) (`ParsedApiKey` و `ApiKeyRecord` و `VerifiedApiKey`) خاصة مع دوال قراءة فقط (getters)، ودورة الحياة ممثَّلة بتعداد مغلق `ApiKeyStatus` (`Active { expires_at_unix: Option<u64> }` أو `Revoked`) فلا يمكن لمفتاح أن يكون نشطًا وملغًى معًا.
- **تصفير الذاكرة (`ZeroizeOnDrop`):** يطبّق `IssuedApiKey` و `ApiKeyPepper` و `CtDigest32` و `ApiKeyRecord` تصفيرًا حتميًا للذاكرة عند الإسقاط حتى لا تبقى الأسرار أو البصمات عالقة في الكومة.

### 3. المخزن محدود السعة ومُعمّى المفاتيح (`KeyedTtlStore` + `BlindedKey` + `prune_expired`)

تخزين السجلات في `HashMap` غير محدود السعة يفتح ثغرة استنزاف ذاكرة (`Memory DoS`) تحت تدوير المفاتيح الكثيف، ويُبقي `key_id` الخام مكشوفًا داخل جدول التجزئة.

في [`examples/level-05-web-db/src/api_keys.rs`](../examples/level-05-web-db/src/api_keys.rs) نعتمد **`KeyedTtlStore<ApiKeyDomain, ApiKeyRecord>`** مع سياسة `OverflowPolicy::RejectOnFull` وسقف `DEFAULT_MAX_API_KEYS` ومنشئات قابلة للفشل (`try_new` و `try_with_capacity`) تعيد `CapacityExceeded` أو `RngUnavailable` دون `panic!`.

يُعمّي المخزن كل `key_id` على المكدس عبر **`BlindedKey<ApiKeyDomain>`** بصفر تخصيص، ويقلّم المفاتيح المنتهية عبر **`prune_expired(now_unix)`** بزمن $O(k \log n)$. وفي النموذج المصغّر التالي نحاكي السقف والتقليم بـ `std` فقط:

```rust
mod vault {
    use std::collections::HashMap;
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum KeyErr { CapacityExceeded }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum KeyStatus { Active { exp: Option<u64> }, Revoked }
    struct KeyRecord { status: KeyStatus }
    pub struct MiniVault { max_entries: usize, records: HashMap<&'static str, KeyRecord> }
    impl MiniVault {
        pub fn with_capacity(max_entries: usize) -> Self {
            Self { max_entries, records: HashMap::new() }
        }
        pub fn issue(&mut self, id: &'static str, exp: Option<u64>) -> Result<(), KeyErr> {
            if self.records.len() >= self.max_entries {
                return Err(KeyErr::CapacityExceeded);
            }
            self.records.insert(id, KeyRecord { status: KeyStatus::Active { exp } });
            Ok(())
        }
        pub fn revoke(&mut self, id: &str) {
            if let Some(rec) = self.records.get_mut(id) { rec.status = KeyStatus::Revoked; }
        }
        pub fn prune_expired(&mut self, now: u64) -> usize {
            let before = self.records.len();
            self.records.retain(|_, r| {
                !matches!(r.status, KeyStatus::Active { exp: Some(e) } if now >= e)
            });
            before - self.records.len()
        }
        pub fn len(&self) -> usize { self.records.len() }
    }
}

use vault::{KeyErr, MiniVault};
let mut store = MiniVault::with_capacity(2);
assert_eq!(store.issue("k01", Some(1300)), Ok(()));
assert_eq!(store.issue("k02", None), Ok(()));
assert_eq!(store.issue("k03", None), Err(KeyErr::CapacityExceeded));
assert_eq!(store.prune_expired(1300), 1);
store.revoke("k02");
assert_eq!(store.len(), 1);
println!("bounded MiniVault verified");
// bounded MiniVault verified
```

### 4. التدوير بلا توقف (`Zero-Downtime Key Rotation` — `Dual-Active Window`)

لتدوير مفتاح دون لحظة انقطاع، نُصدر مفتاحًا جديدًا بـ `key_id` جديد عبر **`rotate_with_grace`** ونُبقي القديم نشطًا خلال **نافذة سماح زمنية (`Dual-Active Window`)** بتقليص انتهائه إلى `min(old_exp, now + grace)` ومزامنة كومة الانتهاء عبر **`update_expiry`**. ولا يُسمح بتدوير مفتاح ملغًى أو منتهٍ حتى لا يُبعَث إلى الحياة، كما يُفحَص توفر السعة وفرادة `new_key_id` قبل تعديل المفتاح القديم لضمان الذرّية:

```text
API Key Verification (MAC-First, Bounded KeyedTtlStore, Zero-Alloc Deny):
  raw: "sk_live_<key_id>_<secret>"
    ├─► 1. Parse prefix (sk_live_/sk_test_), key_id charset, secret >= 32B
    ├─► 2. candidate = HMAC-SHA256(pepper, PAE([env_prefix, key_id, secret]))
    ├─► 3. KeyedTtlStore::get(BlindedKey(key_id)): غائب -> dummy ct_eq + Err(InvalidKey)
    ├─► 4. Constant-Time MAC + env_prefix check: خطأ -> Err(InvalidKey)
    └─► 5. Post-MAC State Checks ONLY: Revoked? -> Expired? -> MissingScope (0 alloc) -> Ok(stored_id)

Zero-Downtime Rotation Timeline:
  t0 (issue k01) ──► t1 (rotate -> k02 + update_expiry) ══ Dual-Active Grace ══► t1+grace (prune) ──► k02 only
```

### 5. المختبر العملي والتوسّع عبر مستويات الدورة

- **التنفيذ الإنتاجي المرافق:** افحص [`examples/level-05-web-db/src/api_keys.rs`](../examples/level-05-web-db/src/api_keys.rs) (`ApiKeyStore` و `ParsedApiKey` و `ApiKeyRecord` و `VerifiedApiKey` و `ApiKeyId` و `OwnerId`) عبر `cargo test --manifest-path examples/Cargo.toml -p level-05-web-db`.
- **التمرين العملي (التمرين 10):** طبّق [`exercises/ex-05-web-db/src/api_keys.rs`](../exercises/ex-05-web-db/src/api_keys.rs) وتحقق عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db api_keys`.
- **التكامل مع دروس المصادقة والتشفير:** يُكمِّل هذا الدرس [الدرس 5.3](03-auth-oauth2-oidc-jwt-paseto.md)، وللتفصيل التشفيري الكامل لتأطير `PAE` راجع [الدرس 9.2ب](../level-09-networking-crypto-and-pqc/02b-cryptographic-token-security-jwt-paseto-oauth.md).
- **أمن هويات `M2M` والمؤسسات:** لاستغلال هويات `M2M` ومزالق الاسترداد (`SCIM` و `RFC 9207` و `ScopedToken`) راجع [الدرس 6.1ج](../level-06-web-and-application-security/01c-account-recovery-and-enterprise-identity.md) بجانب [الدرس 6.1ب](../level-06-web-and-application-security/01b-passkeys-argon2id-and-mfa-hardening.md) (`WebAuthn`/`MFA`).

---

- اعتمد هيكلة مفاتيح API ثلاثية (`sk_live_<key_id>_<secret>`) بإنتروبيا `256-bit`، وأنواعًا محقَّقة (`EnvPrefix`/`ApiKeyId`/`OwnerId`)، وتخزينًا محدود السعة عبر **`KeyedTtlStore`** مع حقول خاصة (`compile_fail,E0451`) و `ZeroizeOnDrop`.
- نفّذ التحقق دائمًا بترتيب **`MAC-First`** وبمقارنة ثابتة الزمن مع خطأ معتم (`InvalidKey`) ورفض نطاق صفريّ التخصيص (`ApiKeyError::MissingScope`)، ودوّر المفاتيح بلا توقف عبر **نافذة ازدواج نشطة** متزامنة مع `prune_expired`.
- اختر أسلوب الوصول وفق نموذج التهديد: **`mTLS`/`SPIFFE`** للخدمات الداخلية، **`OAuth 2.0 + PKCE + DPoP`** للتطبيقات الحساسة، **`WebAuthn`/`Passkeys`** لتسجيل دخول البشر، وتوقيع **`HMAC` على البايتات الخام** لـ Webhooks.

**المصادر:** [RFC 9449 — DPoP](https://datatracker.ietf.org/doc/html/rfc9449)، [RFC 8705 — OAuth 2.0 mTLS](https://datatracker.ietf.org/doc/html/rfc8705)، [W3C WebAuthn Level 2](https://www.w3.org/TR/webauthn-2/)، [OWASP REST Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html)، [`docs.rs/hmac`](https://docs.rs/hmac/)، [`docs.rs/subtle`](https://docs.rs/subtle/)، [`docs.rs/zeroize`](https://docs.rs/zeroize/) | **السابق:** [5.3 المصادقة والتفويض في الويب: `OAuth 2.0` و`PKCE` و`OIDC` و`JWT` مقابل `PASETO` في `Axum`](03-auth-oauth2-oidc-jwt-paseto.md) | **التالي:** [6.1 ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass & ATO`)](../level-06-web-and-application-security/01-authentication-identity-and-ato.md) | **الدليل:** [دليل المستوى](./README.md)
