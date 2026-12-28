# 5.3ب معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة

عندما يتصل سكربت سطر أوامر (**`CLI`** — *Command-Line Interface*) أو خادم شريك (**`B2B`** — *Business-to-Business*) بواجهتك البرمجية، لا يوجد متصفح ولا شاشة «تسجيل دخول» يضغط عليها مستخدم بشري. هنا نستخدم **مفتاح API (`API Key`)** — وهو رمز سري يُرسَل داخل ترويسة `HTTP` لإثبات هوية التطبيق المتصل وتحديد صلاحياته.

لكن تخزين مفتاح عشوائي كنص خام داخل الشيفرة أو قاعدة البيانات قنبلة أمنية؛ فالتصميم الحديث (كما في Stripe و GitHub) يقسّم المفتاح إلى ثلاث قطع واضحة (`sk_live_<key_id>_<secret>`)، ولا يحفظ في الخادم سوى بصمته التشفيرية، ويتحقق من البصمة أولًا قبل كشف أي معلومة عن حالة المفتاح.

**خريطة الدرس:** تشغيل خادم `Axum` محمي بترويسة `X-API-Key` ← بنية المفتاح ثلاثية الأجزاء (`EnvPrefix`) ← تخزين البصمة بوسم مصادقة الرسالة `HMAC-SHA256` و `Pepper` بدل خوارزمية تجزئة كلمات المرور `Argon2id` ← التحقق بترتيب `MAC-First` ومنع `State Oracle` ← مقارنة أساليب الوصول السبعة ← ملحق التحصين الإنتاجي.

## خادمك الأول المحمي بمفتاح API في `Axum`

**المشكلة:** كيف يتحقق خادم `Axum` من هوية تطبيق متصل عبر ترويسة `HTTP` ويرفض الطلبات غير المصرح بها بـ `401 Unauthorized`؟

**التشبيه:** فحص ترويسة **`X-API-Key`** عند بوابة الخادم يشبه **حارس مبنى يقرأ بطاقة الدخول من جيب الزائر قبل فتح الباب**: إن طابقت البطاقة سمح بالمرور (`200 OK`)، وإلا أوقف الطلب فورًا (`401 Unauthorized`)؛ ويتوقف التشبيه لأننا في الإنتاج لا نحتفظ بنسخة نصية خام من البطاقة داخل الشيفرة بل ببصمتها التشفيرية فقط.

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

**ما يحدث خطوة خطوة:**
1. يقرأ المعالج `orders` ترويسة `"x-api-key"` من `HeaderMap` ويحوّلها بأمان إلى `Option<&str>` عبر `.and_then(|v| v.to_str().ok())`.
2. يقارن القيمة بـ `Some(EXPECTED_KEY)`؛ فإن تطابقت أعاد `Ok("orders: [101, 102]")` (`200 OK`)، وإلا أعاد `Err(StatusCode::UNAUTHORIZED)` (`401`).
3. يربط `main` المسار `/orders` بالمعالج `orders` ويشغّل الخادم على `127.0.0.1:3000` عبر `axum::serve`.

هذا الخادم يعمل فورًا ويوضح نقطة الدخول الحقيقية، لكن فيه مشكلتين خطيرتين: فهو يحفظ المفتاح كنص خام داخل الشيفرة، وإذا تسرّب مفتاح عميل من قاعدة البيانات أو السجلات فلن تستطيع حتى تمييز أي بيئة يخصّها أو البحث عنه بسرعة دون كشف السرّ! لنحلّ ذلك خطوةً بخطوة.

---

## 1. تصميم صيغة مفتاح API ثلاثية الأجزاء (`Prefix` + `Key ID` + `Secret`)

**المشكلة:** المفتاح العشوائي المصمت لا يميّز بين بيئة الاختبار والإنتاج، ولا يتيح البحث عنه بزمن $O(1)$ في المخزن دون تعريض السرّ للسجلات.

**التشبيه:** بنية المفتاح ثلاثية الأجزاء تشبه **خزنة فندقية برقم باب علني (`key_id`) ومفتاح عشوائي لا يُنسخ (`secret`)**: رقم الباب يتيح الوصول للخزنة فورًا وتسجيله بأمان في الفواتير، بينما لا يحتفظ الفندق بنسخة خام من المفتاح بل بصمته فقط؛ ويتوقف التشبيه لأن الخادم يجب أن يثبت ملكية السرّ أولًا قبل كشف هل المفتاح مقفل أم ملغًى.

لذلك نُقسّم كل مفتاح إلى ثلاث قطع مفصولة بشرطة سفلية: **`sk_live_<key_id>_<secret>`**:
- **بادئة البيئة (`sk_live` أو `sk_test`):** تمنع اختلاط مفاتيح الاختبار بالإنتاج، وتساعد أدوات فحص المستودعات (`Secret Scanning`) على اكتشاف أي مفتاح مسرَّب فورًا.
- **المعرّف العلني (`key_id`):** يُستخدم كمفتاح بحث سريع في المخزن ويظهر بأمان في السجلات والفواتير دون كشف السرّ.
- **السرّ العشوائي (`secret`):** سلسلة عشوائية طويلة يراها العميل **مرة واحدة فقط** عند الإصدار.

بدل تمرير بادئة البيئة كنص حرّ (`&str`) قابل للأخطاء الإملائية، نغلّفها في تعداد مغلق `EnvPrefix` ونفكّك النص الوارد بصفر تخصيص على الكومة:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnvPrefix {
    Live,
    Test,
}
fn parse_key(raw: &str) -> Option<(EnvPrefix, &str, &str)> {
    let (env, rest) = raw
        .strip_prefix("sk_live_").map(|r| (EnvPrefix::Live, r))
        .or_else(|| raw.strip_prefix("sk_test_").map(|r| (EnvPrefix::Test, r)))?;
    let (key_id, secret) = rest.split_once('_')?;
    Some((env, key_id, secret))
}
println!("live={:?}", parse_key("sk_live_k01_sec99"));
// live=Some((Live, "k01", "sec99"))
```

**ما يحدث خطوة خطوة:**
1. تفصل `strip_prefix` بادئة البيئة وتحوّلها فورًا إلى التعداد المغلق `EnvPrefix::{Live, Test}`.
2. تفصل `split_once('_')` المعرّف العلني `key_id` عن السرّ `secret` كشرائح `&str` بصفر تخصيص على الكومة.
3. أي بادئة غير معروفة تعيد `None` فورًا قبل لمس المخزن.

فصلنا المفتاح بنظافة إلى بيئة ومعرّف وسرّ؛ والسؤال التالي هو: **كيف يتحقق الخادم من صحة `<secret>` دون أن يخزّنه كنص خام في قاعدة البيانات؟**

---

## 2. تخزين البصمة التشفيرية (`HMAC-SHA256` + `Pepper`) بدل النص الخام أو `Argon2id`

**المشكلة:** حفظ السرّ خامًا في قاعدة البيانات يكشف كل المفاتيح عند أي تسريب، بينما استخدام `Argon2id` البطيء على كل طلب `API` يفتح ثغرة **حجب الخدمة باستنزاف المعالج (`CPU DoS` — Denial of Service)**.

**التشبيه:** **`Argon2id`** يشبه **قفلًا حديديًا ثقيلًا وبطيئًا عمدًا** لإبطاء تخمين كلمات المرور البشرية الضعيفة، بينما **`HMAC-SHA256`** (*Hash-based Message Authentication Code*) فوق مفتاح عشوائي بإنتروبيا `256-bit` يشبه **فحصًا فوريًا لبطاقة تحمل رمزًا من $2^{256}$ احتمالًا** لا يمكن تخمينه أصلًا؛ ويتوقف التشبيه إذا خفضت طول السرّ إلى أقل من 128 بت أو اشتققت المفتاح من نص بشري.

لنتحقق من السرّ دون حفظه كنص صريح، نولّده من مولّد عشوائي تشفيري يوفره نظام التشغيل (`OsRng` / `getrandom`) بطول لا يقل عن **32 بايت (`256-bit`)**، نعرضه للعميل مرة واحدة عند الإصدار، ثم لا نحفظ في قاعدة البيانات سوى **بصمته التشفيرية المفتاحية (`HMAC-SHA256`)**.

قد تتساءل هنا سؤالين مهمين جدًا:

### أ) ما معنى «إنتروبيا `256-bit`»، ولماذا نختار `HMAC-SHA256` السريع بدل `Argon2id` البطيء؟

**الإنتروبيا (`Entropy`)** هي مقياس «مدى صعوبة تخمين السرّ عشوائيًا»:
- **كلمة المرور البشرية** مثل `"Summer2026"` تمتلك إنتروبيا منخفضة جدًا (`~40 bit` فقط)؛ لأن البشر يختارون كلمات مألوفة يمكن للحاسوب تجربتها بسرعة. لذلك نستخدم معها خوارزمية **`Argon2id`** التي تشبه **قفلًا حديديًا ثقيلًا وبطيئًا عمدًا** (تستهلك وقت معالج وذاكرة في كل محاولة) لإبطاء المهاجم.
- **مفتاح API العشوائي بـ `256-bit`** يمتلك $2^{256} \approx 1.15 \times 10^{77}$ احتمالًا — وهو فضاء هائل يقترب من عدد الذرّات في الكون المنظور (المُقدَّر بنحو $10^{80}$ ذرّة، وإن كان أقلّ منه بنحو ثلاث رتب عشرية)، ويظلّ تخمينه بالقوة الغاشمة مستحيلًا فلكيًا وعمليًا حتى بأسرع الحواسيب ولو كانت دالة البصمة سريعة جدًا.

لو وضعت `Argon2id` البطيء على كل طلب `API` (ومئات الطلبات تصل في الثانية الواحدة)، فسيستطيع أي مهاجم إرسال مفاتيح عشوائية مزوّرة لإغراق معالج خادمك وتعطيل الخدمة بالكامل (**`CPU DoS`**). لذلك نستخدم **`HMAC-SHA256`** السريع لمفاتيح API عالية الإنتروبيا، ونترك `Argon2id` لكلمات مرور البشر فقط.

### ب) لماذا نضيف `Pepper` خادميًا بدل `SHA-256` عادي؟

**الـ `Pepper` (التتبيلة السرية)** هو مفتاح سري واحد يملكه الخادم فقط ويُحفظ **خارج قاعدة البيانات** (مثل خزنة الأسرار أو **خدمة إدارة المفاتيح `KMS` — Key Management Service**).

عند حساب بصمة أي مفتاح `API` نمرّر هذا الـ `Pepper` داخل `HMAC-SHA256(pepper, ...)`؛ فحتى لو تسرّب جدول البصمات من قاعدة البيانات بالكامل، يصبح عديم الفائدة للمهاجم دون امتلاك الـ `Pepper` المنفصل.

الآن وقد خزّنّا البصمة المفتاحية بأمان، بقي سؤال دقيق يقع فيه كثير من المطورين: **بأي ترتيب نفحص البصمة مقابل حالة المفتاح (`revoked` / `expired`)؟**

---

## مثال عملي: التحقق من مفتاح API بترتيب `MAC-First`

**المشكلة:** فحص حالة الإلغاء (`revoked`) أو الانتهاء (`expired`) لـ `key_id` العلني قبل إثبات ملكية السرّ يحوّل الخادم إلى **كاشف حالة (`State Oracle`)** يميّز المعرّفات الحية من الملغاة.

**التشبيه:** ترتيب **البصمة أولًا (`MAC-First` — Message Authentication Code First)** يشبه **موظّف بنك لا يخبرك إن كان الحساب مجمّدًا أو مغلقًا إلا بعد التحقق من هويتك وتوقيعك أولًا**؛ ويتوقف التشبيه عند المقارنة التوقيتية، حيث نستخدم في الإنتاج مقارنة ثابتة الزمن (`subtle::ConstantTimeEq`) مع مقارنة وهمية عند غياب `key_id`.

لإغلاق هذه الثغرة نطبّق قاعدة **`MAC-First`** الصارمة:
1. حلّل البادئة و `key_id` و `secret` أولًا.
2. قارن بصمة المفتاح المخزَّنة أولًا؛ وأعد خطأً واحدًا معتمًا **`MacErr::InvalidKey`** عند أي فشل مصادقة حتى لو كان المفتاح ملغًى أو منتهيًا.
3. بعد نجاح البصمة فقط، افحص **`Revoked`** ثم **`Expired`** ثم **`MissingScope`** (كنوع `Copy` بصفر تخصيص كومة في مسار الرفض):

أولًا، نطبّق **بوابة البصمة أولًا (`MAC-First`)** ببصمة مصادقة **`HMAC-SHA256`** حقيقية فوق ترميز ما قبل المصادقة **`PAE`** ومقارنة ثابتة الزمن عبر `token-primitives`؛ لا يُخزَّن السرّ الخام أبدًا بل بصمته `CtDigest32` فقط، ونعيد خطأً معتمًا واحدًا (`MacErr::InvalidKey`) عند أي فشل:

```rust
// [خارجي: يتطلب token-primitives]
use token_primitives as tp;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MacErr {
    InvalidKey,
}
fn verify_mac(p: &tp::ApiKeyPepper, wid: &str, want: &tp::CtDigest32, raw: &str)
-> Result<(), MacErr> {
    let (id, s) = raw.strip_prefix("sk_live_")
        .and_then(|r| r.split_once('_')).ok_or(MacErr::InvalidKey)?;
    let got = tp::compute_hs256_mac_pae(p, &[b"sk_live", id.as_bytes(), s.as_bytes()]);
    let ok = tp::constant_time_eq(id.as_bytes(), wid.as_bytes())
        && tp::constant_time_eq(got.as_slice(), want.as_slice());
    if ok { Ok(()) } else { Err(MacErr::InvalidKey) }
}
```

**شرح خطوةً بخطوة:**
1. تقتطع `verify_mac` بادئة `sk_live_` وتفصل المعرّف `id` عن السر `s` ثم تحسب وسم `HMAC-SHA256` المؤطّر بـ `PAE`.
2. تقارن المعرّف والوسم بزمن ثابت عبر `constant_time_eq` وتعيد خطأً معتمًا واحدًا `MacErr::InvalidKey` عند أي فشل.

ثانيًا، **بعد نجاح البصمة فقط** نفحص حالة المفتاح بالترتيب الصارم (`Revoked` ← `Expired` ← `MissingScope`) كنوع `Copy` بصفر تخصيص:

```rust,lib
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateErr {
    Revoked,
    Expired,
    MissingScope,
}
pub fn check_state(rev: bool, exp: u64, now: u64, scope: &str, req: &str) -> Result<(), StateErr> {
    if rev {
        return Err(StateErr::Revoked);
    }
    if now >= exp {
        return Err(StateErr::Expired);
    }
    if scope == req { Ok(()) } else { Err(StateErr::MissingScope) }
}
```

**ما يحدث خطوة خطوة:**
1. تفحص `check_state` الشروط بالترتيب الصارم (`revoked` ثم `now >= exp` ثم `scope == req`) وتعيد خطأ `StateErr` من نوع `Copy` بصفر تخصيص فور فشل أول شرط.
2. عند `now == exp` يتحقّق شرط `now >= exp` فتُرفض الصلاحية فورًا بـ `Err(StateErr::Expired)`، بينما يُعيد اختلاف النطاق `Err(StateErr::MissingScope)`.

### خطأ قريب (Near-Miss): فحص `Revoked`/`Expired` قبل التحقق من وسم المصادقة `MAC` (كاشف حالة `State Oracle`)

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

**لماذا يفشل؟** لأن `bad_verify` فحصت `revoked` قبل مطابقة `candidate`، فأعادت `"revoked"` لسرّ مزوّر؛ التحقق **`MAC-First`** يرفض فورًا بـ `"invalid key"` قبل لمس أي حقل حالة.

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

**المشكلة:** الاعتماد على مفاتيح `API` وحدها لكل سيناريو (من تطبيقات المتصفح إلى التواصل الداخلي بين الخدمات المصغّرة) يترك ثغرات مثل سرقة رمز الحامل أو التصيّد البشري.

**التشبيه:** اختيار أسلوب الوصول يشبه **اختيار نوع القفل حسب قيمة الغرفة وطبيعة الزائر**: بطاقة دخول بسيطة للمطوّرين (`API Keys`)، أو ختم موقّع لكل طرد (`HMAC Signing`)، أو هوية عتادية بالتوثيق المتبادل لا تغادر الجهاز (`mTLS`/`Passkeys`)؛ ويتوقف التشبيه لأن الأنظمة الإنتاجية غالبًا ما تجمع عدة أساليب لطبقتَي البشر والخدمات (**`M2M`** — *Machine-to-Machine*).

قبل قراءة الجدول، إليك تعريفًا سريعًا بالأساليب الإضافية التي ستظهر فيه:
- **توقيع الطلبات (`HMAC Request Signing`):** بدل إرسال السرّ نفسه، يوقّع العميل تفاصيل الطلب (المسار والجسم والوقت) بالسرّ المشترك ويرسل التوقيع فقط (كما في `AWS SigV4`).
- **الربط بالمُرسِل عبر إثبات حيازة المفتاح (`DPoP` — Demonstrating Proof-of-Possession، `RFC 9449`):** يربط رمز التفويض `OAuth` بمفتاح خاص موجود لدى العميل، فلا يعمل الرمز إذا سُرق لجهاز آخر.
- **أمان طبقة النقل المتبادل (`mTLS`) وإطار هوية أعباء العمل (`SPIFFE`/`SPIRE`):** مصادقة متبادلة بشهادات رقمية قياسية (`X.509`) يثبت فيها الخادم والعميل هويتهما على مستوى طبقة النقل `TLS` نفسها.
- **مفاتيح المرور (`Passkeys` / `WebAuthn`):** تسجيل دخول بشري بلا كلمات مرور باستخدام مفتاح عتادي مربوط بنطاق الموقع، فيمنع التصيّد (`Phishing`).
- **تواقيع `Webhooks`:** بصمة `HMAC` يرفقها مزوّد خارجي (مثل Stripe أو GitHub) مع الإشعارات الواردة ليتأكد خادمك أنها أصلية ولم يُعَد إرسالها (`Replay`).

قارن الآن الأساليب السبعة جنبًا إلى جنب:

| أسلوب الوصول / المصادقة | الآلية الجوهرية | الحالة (`Stateful`/`Stateless`) | مقاومة السرقة و `Replay` | الأنسب لـ | حزمة / نمط Rust | أخطر مطب شائع |
| --- | --- | --- | --- | --- | --- | --- |
| **1. API Keys** | `sk_live_<id>_<secret>` + `HMAC-SHA256(pepper)` | Stateful (`KeyedTtlStore`) | ضعيفة عند تسريب السرّ (رمز حامل) | تكاملات M2M ومطوّرين | `KeyedTtlStore` + `ApiKeyRecord` (`examples/level-05-web-db/src/api_keys.rs`) | تخزين السرّ خامًا أو `HashMap` بلا سقف |
| **2. HMAC Request Signing** | توقيع الطلب `(method, path, body_hash, ts, nonce)` | هجين (تخزين مؤقت لـ `nonce`) | **عالية جدًا** (يربط بالحمولة والوقت) | APIs حساسة (AWS SigV4) | `hmac` + `sha2` + `subtle` | نسيان توقيع Query/Body أو غياب نافذة زمنية |
| **3. `JWT` مقابل `PASETO v4`** | رمز موقَّع/مشفّر يحمل المطالبات (`exp`/`aud`/`jti`) | Stateless (مع `jti` اختياري) | متوسطة (قابل للاستخدام حتى `exp`) | `OIDC` (`JWT`) أو داخلي (`PASETO`) | `jsonwebtoken` / `pasetors` / `token-primitives` | قبول `alg: none` أو خلط `EdDSA → HS256` |
| **4. `OAuth 2.0`/`OIDC` + `DPoP`** | `Auth Code + PKCE S256` + ربط المفتاح (`RFC 9449`) | هجين (`Refresh` خادمي) | **عالية جدًا مع `DPoP`** | الويب (SPA/SSR) والجوال | `oauth2` + `openidconnect` + `FromRequestParts` | تعطيل `PKCE` أو حفظ `Refresh` في `localStorage` |
| **5. Mutual TLS (`mTLS`/`SPIFFE`)** | مصادقة متبادلة بشهادات X.509 (`RFC 8705`) | Stateless في النقل | **قصوى** (المفتاح الخاص لا يغادر العميل) | خدمات مصغّرة (استدعاء بعيد `gRPC`/Mesh) | `rustls` + `tonic` TLS + `SPIFFE/SPIRE` | شهادات طويلة العمر بلا تدوير أو فحص الاسم البديل (`SAN`) |
| **6. Passkeys / `WebAuthn`** | توقيع تحدّي بمفتاح مربوط بمعرّف الطرف المعتمِد (`RP ID` / `FIDO2`) | Stateful (`challenge` + عدّاد) | **مقاومة للتصيّد (`Phishing-Resistant`)** | تسجيل دخول البشر | `webauthn-rs` | إغفال فحص `origin`/`rpId` أو إعادة `challenge` |
| **7. Webhook Signatures** | `HMAC-SHA256` مسبوق الطول `(ts, nonce, raw_body)` | Stateless + تخزين مؤقت لـ `nonce` | عالية ضد التزوير و `Replay` | أحداث غير متزامنة (Stripe/GitHub) | مستخرج `Bytes` + `hmac` + `subtle` | نسيان ربط `nonce` أو تحليل JSON قبل التحقق |

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يتفوّق `HMAC-SHA256(pepper, PAE(...))` داخل مخزن محدود السعة على `SHA-256(secret)` في `HashMap`؟** لأن `Pepper` الخادم المخزَّن في `KMS` يمنع هجمات القاموس حتى لو تسرّب جدول البصمات، بينما يمنع التأطير المسبوق بالطول (`PAE`) تصادم الحدود بين `(env_prefix, key_id, secret)`، ويمنع المخزن المحدود استنزاف الذاكرة.
- **متى لا تكفي مفاتيح API وحدها؟** مفتاح API يظل **رمز حامل (`Bearer`)**؛ إذا تسرّب عبر سجل وسيط أو بيئة عميل مخترقة، يستطيع المهاجم استخدامه حتى يُلغى. للتعاملات المالية أو الاتصال الداخلي بين الخدمات المصغّرة، انتقل إلى **توقيع الطلبات (`HMAC Request Signing`)** أو **`mTLS`/`SPIFFE`** أو **`DPoP` (RFC 9449)**.

## خطأ شائع

> **الخطأ:** تخزين سجلات مفاتيح API في `HashMap` غير محدود السعة بحقول `pub`، أو اشتقاق `Clone`/`PartialEq`/`Eq` على تعداد مصادقة يحمل سرًا خامًا دون تصفير عند الإسقاط، أو تجزئة مفاتيح `256-bit` بـ `Argon2id` على كل طلب، أو تدوير مفتاح ملغًى.
> **التصحيح:** استخدم `KeyedTtlStore` محدود السعة بحقول خاصة (`compile_fail,E0451`) و`ZeroizeOnDrop`، وغلّف أسرار تعدادات المصادقة بـ `SecretString` و`CtDigest32` دون `Clone`/`PartialEq`/`Eq`، مع `HMAC-SHA256` و`Pepper` و`subtle::ConstantTimeEq` و`ApiKeyError::MissingScope`.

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
        ApiKeyStatus::Active { expires_at_unix: Some(e) } if now >= e => Err("expired"),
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

- **تحليل الترويسة والبنية الثلاثية:** تقبل فقط الصيغة `Bearer <env_prefix>_<key_id>_<secret>` وتطابق `env_prefix` مع `expected_env` (`sk_live` أو `sk_test`)، وترفض أي فراغات في الرمز (المسافات، علامات الجدولة `\t`، والأسطر الجديدة `\n`) أو الحقول الفارغة أو السرّ القصير.
- **التنقيح الآمن للسجلات:** تعيد نصًا منقّحًا بصيغة `<env_prefix>_<key_id>_***` دون كشف `<secret>` أبدًا.
- **حدود الملكية (دفاع إعادة تشغيل Webhooks):** لبناء مدقّق Webhooks هجومي كامل (`HMAC-SHA256` المسبوق بالطول، نافذة الطابع الزمني، ومخزن `nonce` المحدود)، راجع المرجع الموحّد في [الدرس 6.5ج](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md) والتنفيذ الإنتاجي `WebhookVerifier` في [`examples/level-06-web-security/src/protocol/webhook.rs`](../examples/level-06-web-security/src/protocol/webhook.rs).

<details><summary>الحل المقترح</summary>

نفحص وجود أي محرف فراغ (`char::is_whitespace`) فور نزع بادئة `Bearer ` وقبل تقسيم المفتاح أو تسجيله، حتى لا تتسلل المسافات الإضافية أو علامات الجدولة أو الأسطر الجديدة إلى محلّل الترويسة أو ملفات السجل:

```rust
fn extract_and_redact_bearer(header: &str, env: &str) -> Result<String, &'static str> {
    let tok = header.strip_prefix("Bearer ").ok_or("missing Bearer")?;
    if tok.chars().any(char::is_whitespace) {
        return Err("whitespace in token");
    }
    let rest = tok.strip_prefix(&format!("{env}_")).ok_or("env mismatch")?;
    let (id, sec) = rest.split_once('_').ok_or("malformed key")?;
    if id.is_empty() || sec.len() < 16 {
        return Err("short secret");
    }
    Ok(format!("{env}_{id}_***"))
}
let ok = extract_and_redact_bearer("Bearer sk_live_k01_entropy256bit_sec", "sk_live");
assert_eq!(ok, Ok("sk_live_k01_***".into()));
assert_eq!(extract_and_redact_bearer("Bearer sk_a\tb", "sk"), Err("whitespace in token"));
```

**شرح خطوةً بخطوة:**
1. تنزع `extract_and_redact_bearer` بادئة `Bearer ` ثم ترفض أي محرف فراغ عبر `char::is_whitespace` قبل التحقق من البيئة وطول السر.
2. تُخفي الجزء السري بـ `***` وتؤكد الاختبارات قبول المفتاح السليم ورفض المفتاح المحتوي على علامة جدولة `\t`.

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

للإبقاء على هذا الدرس مركّزًا على تصميم مفاتيح API وبوابة `MAC-First` ومصفوفة أساليب الوصول، نُقلت تفاصيل التحصين الإنتاجي إلى [دليل التحصين المتقدّم للمستوى 5](./advanced-hardening.md)، وتشمل:
- تأطير `PAE` الثنائي والمقارنة ثابتة الزمن ورفض النطاق بصفر تخصيص (`ApiKeyError::MissingScope`).
- تغليف السجلات بحقول خاصة (`compile_fail,E0451`) وتصفير الذاكرة (`ZeroizeOnDrop`).
- **نظافة تعدادات الأسرار (`Enum Secret Hygiene`):** أي تعداد (`enum`) يحمل مادة سرية خامًا (مثل مفتاح API أو وسم MAC) — وأي بنية خارجية تضمّنه — يجب ألا يشتق `Debug`/`Clone`/`Copy`/`PartialEq`/`Eq`؛ بل يغلّف حقوله بـ `SecretString` و`CtDigest32` من [`secret-primitives`](../examples/secret-primitives/src/lib.rs) لتصفير الذاكرة تلقائيًا عند الإسقاط تحت `#![forbid(unsafe_code)]`.
- المخزن محدود السعة (`KeyedTtlStore` + `BlindedKey` + `prune_expired`) والتدوير بلا توقف (`Dual-Active Window`).
- التنفيذ المرجعي في [`examples/level-05-web-db/src/api_keys.rs`](../examples/level-05-web-db/src/api_keys.rs) والتمرين 10 في [`exercises/ex-05-web-db/src/api_keys.rs`](../exercises/ex-05-web-db/src/api_keys.rs).

### تغليف المخزن محدود السعة (`MiniVault`) خلف دوال `issue` و`revoke` و`prune_expired`

**المشكلة:** إذا بقيت خريطة المفاتيح `records` مكشوفةً كحقل عام، يستطيع أي مستدعٍ الإدراج فيها مباشرةً وتجاوز سقف الذاكرة، مما يعرّض الخادم لهجوم استنزاف الذاكرة (`OOM`).

**التشبيه:** تغليف المخزن داخل وحدة `mod vault` يشبه **خزنة بنك لا تُفتح إلا عبر أمين الصندوق**: لا يمكنك حشر أوراق إضافية داخل الدرج بيدك مباشرةً، بل تسلّم الطلب لأمين الصندوق الذي يتحقق من السعة المتبقية أولًا؛ وحدود التشبيه أن الخزنة الحقيقية تطبّق أيضًا تقليم المفاتيح المنتهية (`prune_expired`) وتصفير الذاكرة عند الإسقاط.

أولًا، نُغلق حقلي `max` و`records` داخل وحدة `pub mod vault` فلا تنشأ البنية `MiniVault` ولا يُفحص توفّر المساحة فيها إلا عبر دوالها العامة:

```rust,lib
pub mod vault {
    use std::collections::HashMap;
    pub struct MiniVault {
        max: usize,
        records: HashMap<&'static str, Option<u64>>,
    }
    impl MiniVault {
        pub fn with_capacity(max: usize) -> Self {
            Self { max, records: HashMap::new() }
        }
        pub fn has_room(&self) -> bool {
            self.records.len() < self.max
        }
    }
}
```

**شرح خطوةً بخطوة:**
1. يُبقي `pub mod vault` الحقلين `max` و`records` خاصَّين داخل الوحدة، فلا يمكن لأي شيفرة خارجها تعديل الخريطة الداخلية مباشرةً.
2. تنشئ `with_capacity` مخزنًا بسقف `max`، وتفحص `has_room` ما إذا كان عدد السجلات أقل من السقف المسموح.

والآن نضيف خطأ السعة `CapErr` ودالة الإصدار `issue` على `MiniVault<const MAX: usize>` ونختبر قبول المفتاح الأول `k01` ورفض المفتاح الثاني `k02` عند بلوغ السقف:

```rust
mod vault {
    use std::collections::HashMap;

    pub struct CapErr;

    #[derive(Default)]
    pub struct MiniVault<const MAX: usize>(HashMap<&'static str, Option<u64>>);

    impl<const MAX: usize> MiniVault<MAX> {
        pub fn issue(&mut self, id: &'static str, exp: Option<u64>) -> Result<(), CapErr> {
            if self.0.len() >= MAX {
                return Err(CapErr);
            }
            self.0.insert(id, exp);
            Ok(())
        }
    }
}

let mut store = vault::MiniVault::<1>::default();
assert!(store.issue("k01", Some(1300)).is_ok());
assert!(matches!(store.issue("k02", None), Err(vault::CapErr)));
```

**شرح خطوةً بخطوة:**
1. يمنع `mod vault` الوصول المباشر إلى الخريطة الداخلية، وتتحقق `issue` من الشرط `self.0.len() >= MAX` قبل كل إدراج جديد.
2. تقبل `issue` المفتاح الأول `"k01"` بنجاح (`is_ok()`), ثم ترفض المفتاح الثاني `"k02"` فور بلوغ السقف `1` بخطأ `Err(vault::CapErr)` دون تخصيص غير محدود.

ثانيًا، نميّز بين انتهاء الصلاحية الزمني والإلغاء الصريح في دورة حياة المفتاح عبر دالة تقييم صافية، بينما تُترك عملية تقليم السجلات المنتهية وإرجاع عدد المُزال منها (`prune_expired`) لتطبيقها عمليًا في مختبر المستوى:

```rust
#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyStatus {
    Active { exp: Option<u64> },
    Revoked,
}
fn is_usable(status: KeyStatus, now: u64) -> bool {
    match status {
        KeyStatus::Active { exp: Some(e) } => now < e,
        KeyStatus::Active { exp: None } => true,
        KeyStatus::Revoked => false,
    }
}
assert!(!is_usable(KeyStatus::Active { exp: Some(1300) }, 1300));
assert!(is_usable(KeyStatus::Active { exp: None }, 1300));
assert!(!is_usable(KeyStatus::Revoked, 1300));
```

**ما يحدث خطوة خطوة:**
1. تقارن `is_usable` الطابع الزمني `now` بحدّ الانتهاء `exp` بحيث يصبح المفتاح غير صالح فور بلوغ `now >= e`، بينما تبقى المفاتيح الدائمة (`exp: None`) فعّالة حتى إلغائها صراحةً (`KeyStatus::Revoked`).
2. عند بناء مخزن محدود السعة في مختبر `ex-05-web-db`، تحرّر عملية التقليم الدوري السجلات المنتهية فقط دون المساس بالمفاتيح السارية أو الدائمة؛ وللتنفيذ الإنتاجي الكامل (`KeyedTtlStore` و`ZeroizeOnDrop`) راجع [`examples/level-05-web-db/src/api_keys.rs`](../examples/level-05-web-db/src/api_keys.rs) وشغّل `cargo test --manifest-path examples/Cargo.toml --locked -p level-05-web-db api_keys`.

- **أنواع مفاتيح API المرجعية:** يعرّف [`examples/level-05-web-db/src/api_keys/types.rs`](../examples/level-05-web-db/src/api_keys/types.rs) الأنواع المقيَّدة (`ApiKeyError` و`ApiKeyId` و`OwnerId` و`IssuedApiKey`).
- **أدوات الاختبار والقياس (`[dev-dependencies]`):** تعتمد الاختبارات على [`examples/rl-alloc-counter/src/lib.rs`](../examples/rl-alloc-counter/src/lib.rs) (`CountingAllocator` و`assert_zero_allocs`) و[`examples/rl-test-utils/src/lib.rs`](../examples/rl-test-utils/src/lib.rs) (`assert_send_sync` و`SplitMix64`).

---

- اعتمد هيكلة مفاتيح API ثلاثية (`sk_live_<key_id>_<secret>`) بإنتروبيا `256-bit`، وأنواعًا محقَّقة (`EnvPrefix`/`ApiKeyId`/`OwnerId`)، وتخزينًا محدود السعة عبر **`KeyedTtlStore`** مع حقول خاصة (`compile_fail,E0451`) و `ZeroizeOnDrop`.
- نفّذ التحقق دائمًا بترتيب **`MAC-First`** وبمقارنة ثابتة الزمن مع خطأ معتم (`InvalidKey`) ورفض نطاق صفريّ التخصيص (`ApiKeyError::MissingScope`)، ودوّر المفاتيح بلا توقف عبر **نافذة ازدواج نشطة** متزامنة مع `prune_expired`.
- اختر أسلوب الوصول وفق نموذج التهديد: **`mTLS`/`SPIFFE`** للخدمات الداخلية، **`OAuth 2.0 + PKCE + DPoP`** للتطبيقات الحساسة، **`WebAuthn`/`Passkeys`** لتسجيل دخول البشر، وتوقيع **`HMAC` على البايتات الخام** لـ Webhooks.

**المصادر:** [RFC 9449 — DPoP](https://datatracker.ietf.org/doc/html/rfc9449)، [RFC 8705 — OAuth 2.0 mTLS](https://datatracker.ietf.org/doc/html/rfc8705)، [W3C WebAuthn Level 2](https://www.w3.org/TR/webauthn-2/)، [OWASP REST Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html)، [`docs.rs/hmac`](https://docs.rs/hmac/)، [`docs.rs/subtle`](https://docs.rs/subtle/)، [`docs.rs/zeroize`](https://docs.rs/zeroize/) | **السابق:** [5.3 المصادقة والتفويض في الويب: `OAuth 2.0` و`PKCE` و`OIDC` و`JWT` مقابل `PASETO` في `Axum`](03-auth-oauth2-oidc-jwt-paseto.md) | **التالي:** [5.4 القوالب ورفع الملفات والجلسات](04-templates-uploads-and-sessions.md) | **الدليل:** [دليل المستوى](./README.md)
