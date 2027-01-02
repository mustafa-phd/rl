# 5.3ب معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة

عندما يتصل سكربت سطر أوامر (**`CLI`** — *Command-Line Interface*) أو خادم شريك (**`B2B`** — *Business-to-Business*) بواجهتك البرمجية، لا يوجد متصفح ولا شاشة «تسجيل دخول» يضغط عليها مستخدم بشري. هنا نستخدم **مفتاح API (`API Key`)** — وهو رمز سري يُرسَل داخل ترويسة `HTTP` لإثبات هوية التطبيق المتصل وتحديد صلاحياته.

لكن تخزين مفتاح عشوائي كنص خام داخل الشيفرة أو قاعدة البيانات قنبلة أمنية؛ فالتصميم الحديث (كما في Stripe و GitHub) يقسّم المفتاح إلى ثلاث قطع واضحة (`sk_live_<key_id>_<secret>`)، ولا يحفظ في الخادم سوى بصمته التشفيرية، ويتحقق من البصمة أولًا قبل كشف أي معلومة عن حالة المفتاح.

**خريطة الدرس:** تشغيل خادم `Axum` محمي بترويسة `X-API-Key` ← بنية المفتاح ثلاثية الأجزاء (`EnvPrefix`) ← تخزين البصمة بوسم مصادقة الرسالة (`HMAC-SHA256`) و `Pepper` بدل خوارزمية تجزئة كلمات المرور (`Argon2id`) ← التحقق بترتيب `MAC-First` ومنع كاشف الحالة (`State Oracle`) ← مقارنة أساليب الوصول السبعة ← ملحق التحصين الإنتاجي.

## خادمك الأول المحمي بمفتاح API في `Axum`

عندما يتصل تطبيق خارجي بخادم `Axum` عبر ترويسة `HTTP`، نحتاج إلى التحقق من هويته عند البوابة ورفض أي طلب غير مصرح به فورًا بـ `401 Unauthorized`.

يعمل فحص ترويسة **`X-API-Key`** كحارس مبنى يقرأ بطاقة الدخول من جيب الزائر قبل فتح الباب: إن طابقت البطاقة سمح بالمرور (`200 OK`)، وإلا أوقف الطلب فورًا (`401 Unauthorized`). غير أننا في الإنتاج لا نحتفظ بنسخة نصية خام من البطاقة داخل الشيفرة بل ببصمتها التشفيرية فقط.

قبل قراءة الشيفرة، تعرّف على الترويسة التي سنقرؤها:
- **ترويسة `X-API-Key`:** ترويسة `HTTP` مخصّصة يرسل فيها العميل مفتاح API الخاص به مع كل طلب (مثل `X-API-Key: sk_live_k01_...`). يقرؤها الخادم من `HeaderMap`، فإن طابقت المفتاح الصالح أعاد `200 OK` مع قائمة الطلبات، وإلا أعاد `401 Unauthorized`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] }]
use axum::{http::{HeaderMap, StatusCode}, routing::get, Router};

const EXPECTED_KEY: &str = "sk_live_k01_9f8e7d6c5b4a3210";

async fn orders(headers: HeaderMap) -> Result<&'static str, StatusCode> {
    let key = headers.get("x-api-key").and_then(|val| val.to_str().ok());
    if key == Some(EXPECTED_KEY) {
        Ok("orders: [101, 102]")
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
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

قراءة ترويسة `"x-api-key"` ومطابقتها مع `EXPECTED_KEY` قبل إرجاع قائمة الطلبات تحجب المسار `/orders` خلف `401 Unauthorized` لكل طلب بلا مفتاح صالح.

هذا الخادم يعمل فورًا ويوضح نقطة الدخول الحقيقية، لكن فيه مشكلتين خطيرتين: فهو يحفظ المفتاح كنص خام داخل الشيفرة، وإذا تسرّب مفتاح عميل من قاعدة البيانات أو السجلات فلن تستطيع حتى تمييز أي بيئة يخصّها أو البحث عنه بسرعة دون كشف السرّ! لنحلّ ذلك خطوةً بخطوة.

---

## 1. تصميم صيغة مفتاح API ثلاثية الأجزاء (`Prefix` + `Key ID` + `Secret`)

المفتاح العشوائي المصمت لا يميّز بين بيئة الاختبار والإنتاج، ولا يتيح البحث عنه بزمن $O(1)$ في المخزن دون تعريض السرّ للسجلات.

تشبه بنية المفتاح ثلاثية الأجزاء خزنة فندقية برقم باب علني (`key_id`) ومفتاح عشوائي لا يُنسخ (`secret`): رقم الباب يتيح الوصول للخزنة فورًا وتسجيله بأمان في الفواتير، بينما لا يحتفظ الفندق بنسخة خام من المفتاح بل بصمته فقط. على أن الخادم يجب أن يثبت ملكية السرّ أولًا قبل كشف هل المفتاح مقفل أم ملغًى.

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
        .strip_prefix("sk_live_").map(|rest| (EnvPrefix::Live, rest))
        .or_else(|| raw.strip_prefix("sk_test_").map(|rest| (EnvPrefix::Test, rest)))?;
    let (key_id, secret) = rest.split_once('_')?;
    Some((env, key_id, secret))
}
println!("live={:?}", parse_key("sk_live_k01_sec99"));
// live=Some((Live, "k01", "sec99"))
```

تحويل البادئة فورًا إلى التعداد المغلق `EnvPrefix` وتقطيع `key_id` و`secret` كشرائح `&str` يرفض أي بادئة مجهولة بـ `None` بصفر تخصيص على الكومة قبل لمس المخزن.

فصلنا المفتاح بنظافة إلى بيئة ومعرّف وسرّ؛ والسؤال التالي هو: **كيف يتحقق الخادم من صحة `<secret>` دون أن يخزّنه كنص خام في قاعدة البيانات؟**

---

## 2. تخزين البصمة التشفيرية (`HMAC-SHA256` + `Pepper`) بدل النص الخام أو `Argon2id`

حفظ السرّ خامًا في قاعدة البيانات يكشف كل المفاتيح عند أي تسريب، بينما استخدام `Argon2id` البطيء على كل طلب `API` يفتح ثغرة **حجب الخدمة باستنزاف المعالج (`CPU DoS` — Denial of Service)**.

صُمّم **`Argon2id`** كقفل حديدي ثقيل وبطيء عمدًا لإبطاء تخمين كلمات المرور البشرية الضعيفة، بينما يعمل **`HMAC-SHA256`** (*Hash-based Message Authentication Code*) فوق مفتاح عشوائي بإنتروبيا `256-bit` كفحص فوري لبطاقة تحمل رمزًا من $2^{256}$ احتمالًا لا يمكن تخمينه أصلًا. ويسقط هذا الأمان فورًا إذا خفضت طول السرّ إلى أقل من 128 بت أو اشتققت المفتاح من نص بشري.

لنتحقق من السرّ دون حفظه كنص صريح، نولّده من مولّد عشوائي تشفيري يوفره نظام التشغيل (`OsRng` / `getrandom`) بطول لا يقل عن **32 بايت (`256-bit`)**، نعرضه للعميل مرة واحدة عند الإصدار، ثم لا نحفظ في قاعدة البيانات سوى **بصمته التشفيرية المفتاحية (`HMAC-SHA256`)**.

قد تتساءل هنا سؤالين مهمين جدًا:

### أ) ما معنى «إنتروبيا `256-bit`»، ولماذا نختار `HMAC-SHA256` السريع بدل `Argon2id` البطيء؟

**الإنتروبيا (`Entropy`)** هي مقياس «مدى صعوبة تخمين السرّ عشوائيًا»:
- **كلمة المرور البشرية** مثل `"Summer2026"` تمتلك إنتروبيا منخفضة جدًا (`~40 bit` فقط)؛ لأن البشر يختارون كلمات مألوفة يمكن للحاسوب تجربتها بسرعة. لذلك نستخدم معها خوارزمية **`Argon2id`** التي تشبه **قفلًا حديديًا ثقيلًا وبطيئًا عمدًا** (تستهلك وقت معالج وذاكرة في كل محاولة) لإبطاء المهاجم.
- **مفتاح API العشوائي بـ `256-bit`** يمتلك $2^{256} \approx 1.15 \times 10^{77}$ احتمالًا — وهو فضاء هائل يقترب من عدد الذرّات في الكون المنظور (المُقدَّر بنحو $10^{80}$ ذرّة، وإن كان أقلّ منه بنحو ثلاث رتب عشرية)، ويظلّ تخمينه بالقوة الغاشمة مستحيلًا فلكيًا وعمليًا حتى بأسرع الحواسيب ولو كانت دالة البصمة سريعة جدًا.

لو وضعت `Argon2id` البطيء على كل طلب `API` (ومئات الطلبات تصل في الثانية الواحدة)، فسيستطيع أي مهاجم إرسال مفاتيح عشوائية مزوّرة لإغراق معالج خادمك وتعطيل الخدمة بالكامل (**`CPU DoS`**). لذلك نستخدم **`HMAC-SHA256`** السريع لمفاتيح API عالية الإنتروبيا، ونترك `Argon2id` لكلمات مرور البشر فقط.

### ب) لماذا نضيف `Pepper` خادميًا بدل `SHA-256` عادي؟

**المفتاح السري على الخادم (`Pepper`)** هو مفتاح سري واحد يملكه الخادم فقط ويُحفظ **خارج قاعدة البيانات** (مثل خزنة الأسرار أو **خدمة إدارة المفاتيح `KMS` — Key Management Service**).

عند حساب بصمة أي مفتاح `API` نمرّر هذا المفتاح السري (`Pepper`) داخل `HMAC-SHA256(pepper, ...)`؛ فحتى لو تسرّب جدول البصمات من قاعدة البيانات بالكامل، يصبح عديم الفائدة للمهاجم دون امتلاك المفتاح السري (`Pepper`) المنفصل.

الآن وقد خزّنّا البصمة المفتاحية بأمان، بقي سؤال دقيق يقع فيه كثير من المطورين: **بأي ترتيب نفحص البصمة مقابل حالة المفتاح (`revoked` / `expired`)؟**

---

## مثال عملي: التحقق من مفتاح API بترتيب `MAC-First`

فحص حالة الإلغاء (`revoked`) أو الانتهاء (`expired`) لـ `key_id` العلني قبل إثبات ملكية السرّ يحوّل الخادم إلى **كاشف حالة (`State Oracle`)** يميّز المعرّفات الحية من الملغاة.

يعمل ترتيب **البصمة أولًا (`MAC-First` — Message Authentication Code First)** كموظّف بنك لا يخبرك إن كان الحساب مجمّدًا أو مغلقًا إلا بعد التحقق من هويتك وتوقيعك أولًا. ولإغلاق قناة التوقيت أيضًا، نستخدم في الإنتاج مقارنة ثابتة الزمن (`subtle::ConstantTimeEq`) مع مقارنة وهمية عند غياب `key_id`.

لإغلاق هذه الثغرة نطبّق قاعدة **`MAC-First`** الصارمة:
1. حلّل البادئة و `key_id` و `secret` أولًا.
2. قارن بصمة المفتاح المخزَّنة أولًا؛ وأعد خطأً واحدًا معتمًا **`MacErr::InvalidKey`** عند أي فشل مصادقة حتى لو كان المفتاح ملغًى أو منتهيًا.
3. بعد نجاح البصمة فقط، افحص **`Revoked`** ثم **`Expired`** ثم **`MissingScope`** (كنوع `Copy` بصفر تخصيص كومة في مسار الرفض):

أولًا، نطبّق **بوابة البصمة أولًا (`MAC-First`)** ببصمة مصادقة **`HMAC-SHA256`** فوق **ترميز ما قبل المصادقة (`PAE`)** مع مقارنة ثابتة الزمن عبر `token_primitives::constant_time_eq_choice`.

لماذا نتجنّب `&&` أو `||` بين مقارنتَين سريّتَين؟ لأن `&&` يطبّق **الدائرة القصيرة (`Short-Circuit`)**: إذا فشل الفحص الأول يتوقف المعالج ولا ينفّذ الثاني، فيفضح التوقيت أيّ الشرطَين فشل. بدلًا من ذلك، نجمع نتيجتَي `Choice` بعامل البتّ **`&`** قبل التحويل النهائي بـ `bool::from(...)`:

```rust
// [خارجي: يتطلب token-primitives]
use token_primitives::{
    ApiKeyPepper, CtDigest32, compute_hs256_mac_pae, constant_time_eq_choice,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MacErr {
    InvalidKey,
}

struct KeyVerifier<'a> {
    pepper: &'a ApiKeyPepper,
    stored_id: &'a str,
    stored_mac: &'a CtDigest32,
}

impl KeyVerifier<'_> {
    fn verify_key(&self, raw: &str) -> Result<(), MacErr> {
        let (key_id, secret) = raw
            .strip_prefix("sk_live_")
            .and_then(|rest| rest.split_once('_'))
            .ok_or(MacErr::InvalidKey)?;
        let computed = compute_hs256_mac_pae(
            self.pepper,
            &[b"sk_live", key_id.as_bytes(), secret.as_bytes()],
        );
        let id_ok = constant_time_eq_choice(key_id.as_bytes(), self.stored_id.as_bytes());
        let mac_ok = constant_time_eq_choice(computed.as_slice(), self.stored_mac.as_slice());
        if bool::from(id_ok & mac_ok) {
            Ok(())
        } else {
            Err(MacErr::InvalidKey)
        }
    }
}
```

جمع `id_ok & mac_ok` على مستوى `Choice` ثم تحويله مرة واحدة عبر `bool::from` يمنع أي دائرة قصيرة بين المقارنتَين، بينما يُخفي الخطأ المعتم `MacErr::InvalidKey` سبب الرفض بالكامل.

ثانيًا، **بعد نجاح البصمة فقط** يصبح فحص بيانات الحالة غير السرية (مثل `revoked` أو صلاحية الوقت `now_unix < expires_at` / `now >= expires_at` ثم النطاق `MissingScope`) آمنًا تمامًا؛ لأن المتصل أثبت بالفعل ملكية السرّ، وهذه الحقول ليست أسرارًا تشفيرية:

```rust,lib
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateErr {
    Revoked,
    Expired,
    MissingScope,
}

pub fn check_state(
    revoked: bool,
    expires_at: u64,
    now: u64,
    scope: &str,
    required_scope: &str,
) -> Result<(), StateErr> {
    if revoked {
        return Err(StateErr::Revoked);
    }
    if now >= expires_at {
        return Err(StateErr::Expired);
    }
    if scope == required_scope {
        Ok(())
    } else {
        Err(StateErr::MissingScope)
    }
}
```

الترتيب الصارم داخل `check_state` (`revoked` ثم `now >= expires_at` ثم `scope == required_scope`) يضمن أن المفتاح الملغى أو المنتهي عند `now == expires_at` لا يصل أبدًا إلى فحص النطاق، مع إعادة `StateErr` من نوع `Copy` بصفر تخصيص.

### خطأ قريب (Near-Miss): فحص `Revoked`/`Expired` قبل التحقق من وسم المصادقة `MAC` (كاشف حالة `State Oracle`)

انظر ما يحدث عندما تفحص الدالة حالة الإلغاء قبل مقارنة البصمة: يمرّر المهاجم بصمة مزوّرة (`0x0000_0000`) فيحصل على `VerifyKeyError::Revoked` بدل الخطأ المعتم `VerifyKeyError::InvalidKey`:

```rust
// ❌ [runtime] فحص الحالة قبل التحقق من البصمة يكشف للمهاجم حالة key_id دون معرفة السرّ!
#[derive(Debug, PartialEq, Eq)]
enum VerifyKeyError {
    Revoked,
    InvalidKey,
}

fn bad_verify(stored_digest: u64, revoked: bool, candidate: u64) -> Result<(), VerifyKeyError> {
    if revoked {
        return Err(VerifyKeyError::Revoked); // تسريب حالة قبل إثبات ملكية السرّ!
    }
    if candidate != stored_digest {
        return Err(VerifyKeyError::InvalidKey);
    }
    Ok(())
}

let err = bad_verify(0xDEAD_BEEF, true, 0x0000_0000).unwrap_err();
assert_eq!(
    err,
    VerifyKeyError::InvalidKey,
    "State Oracle leaked Revoked to unauthenticated attacker!"
);
```

**لماذا يفشل؟** لأن `bad_verify` فحصت `revoked` قبل مطابقة `candidate`، فأعادت `VerifyKeyError::Revoked` لسرّ مزوّر؛ التحقق **`MAC-First`** يرفض فورًا بـ `VerifyKeyError::InvalidKey` قبل لمس أي حقل حالة.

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

### الملكية الأحادية للتصفير (`!Clone` + `ZeroizeOnDrop`) واستعارة الهوية صفرية النسخ

اشتقاق `#[derive(Clone)]` على نوع يحمل بصمةً تشفيريةً ويطبّق `ZeroizeOnDrop` (مثل `CtDigest32` أو `ApiKeyRecord`) ينقض ضمان التصفير؛ لأن كل `.clone()` ينشئ نسخًا صامتة قد تعيش بعد انتهاء النطاق الأصلي.

> **مرجع الحزمة والتمرين:** يُمنع `Clone` على `CtDigest32` و`ApiKeyRecord` (`compile_fail,E0599`) مع `Drop` و`ZeroizeOnDrop` في [`examples/level-05-web-db/src/api_keys.rs`](../examples/level-05-web-db/src/api_keys.rs) و[`exercises/ex-05-web-db/src/api_keys.rs`](../exercises/ex-05-web-db/src/api_keys.rs)، ويعيد التحقق هويةً مستعارةً صفرية النسخ وغير قابلة للاستنساخ (`VerifiedApiKey<'a>`) دون تخصيص كومة.

أصبح لدينا الآن نموذج متين لمفاتيح API؛ لكن متى نختار مفتاح API ومتى نحتاج أسلوب وصول أقوى؟ لنضع جميع الأساليب الحديثة جنبًا إلى جنب.

---

## 3. مصفوفة مقارنة أساليب الوصول الحديثة (7 أساليب)

الاعتماد على مفاتيح `API` وحدها لكل سيناريو — من تطبيقات المتصفح إلى التواصل الداخلي بين الخدمات المصغّرة — يترك ثغرات مثل سرقة رمز الحامل أو التصيّد البشري.

يشبه اختيار أسلوب الوصول اختيار نوع القفل حسب قيمة الغرفة وطبيعة الزائر: بطاقة دخول بسيطة للمطوّرين (`API Keys`)، أو ختم موقّع لكل طرد (`HMAC Signing`)، أو هوية عتادية بأمان طبقة النقل المتبادل (**`mTLS`**) ومفاتيح المرور (`Passkeys`) التي لا تغادر الجهاز؛ وغالبًا ما تجمع الأنظمة الإنتاجية عدة أساليب لطبقتَي البشر والخدمات (**`M2M`** — *Machine-to-Machine*).

قبل قراءة الجدول، إليك تعريفًا سريعًا بالأساليب الإضافية التي ستظهر فيه:
- **توقيع الطلبات (`HMAC Request Signing`):** بدل إرسال السرّ نفسه، يوقّع العميل تفاصيل الطلب (المسار والجسم والوقت) بالسرّ المشترك ويرسل التوقيع فقط (كما في `AWS SigV4`).
- **الربط بالمُرسِل عبر إثبات حيازة المفتاح (`DPoP` — Demonstrating Proof-of-Possession، `RFC 9449`):** يربط رمز بروتوكول التفويض (`OAuth`) بمفتاح خاص موجود لدى العميل، فلا يعمل الرمز إذا سُرق لجهاز آخر.
- **أمان طبقة النقل المتبادل (`mTLS`) وإطار هوية أعباء العمل (`SPIFFE`/`SPIRE`):** مصادقة متبادلة بشهادات رقمية قياسية (`X.509`) يثبت فيها الخادم والعميل هويتهما على مستوى أمان طبقة النقل (`TLS`) نفسها.
- **مفاتيح المرور (`Passkeys` / `WebAuthn`):** تسجيل دخول بشري بلا كلمات مرور باستخدام مفتاح عتادي مربوط بنطاق الموقع، فيمنع التصيّد (`Phishing`).
- **تواقيع `Webhooks`:** بصمة `HMAC` يرفقها مزوّد خارجي (مثل Stripe أو GitHub) مع الإشعارات الواردة ليتأكد خادمك أنها أصلية ولم يُعَد إرسالها (`Replay`).

قارن الآن الأساليب السبعة جنبًا إلى جنب:

| أسلوب الوصول / المصادقة | الآلية الجوهرية | الحالة (`Stateful`/`Stateless`) | مقاومة السرقة و `Replay` | الأنسب لـ | حزمة / نمط Rust | أخطر مطب شائع |
| --- | --- | --- | --- | --- | --- | --- |
| **1. API Keys** | `sk_live_<id>_<secret>` + `HMAC-SHA256(pepper)` | ذات حالة (`Stateful` عبر `KeyedTtlStore`) | ضعيفة عند تسريب السرّ (رمز حامل) | تكاملات M2M ومطوّرين | `KeyedTtlStore` + `ApiKeyRecord` (`examples/level-05-web-db/src/api_keys.rs`) | تخزين السرّ خامًا أو `HashMap` بلا سقف |
| **2. HMAC Request Signing** | توقيع الطلب `(method, path, body_hash, ts, nonce)` | هجين (تخزين مؤقت لـ `nonce`) | **عالية جدًا** (يربط بالحمولة والوقت) | APIs حساسة (AWS SigV4) | `hmac` + `sha2` + `subtle` | نسيان توقيع Query/Body أو غياب نافذة زمنية |
| **3. رموز الويب (`JWT`) مقابل الرموز المستقلة (`PASETO v4`)** | رمز موقَّع/مشفّر يحمل المطالبات (`exp`/`aud`/`jti`) | Stateless (مع `jti` اختياري) | متوسطة (قابل للاستخدام حتى `exp`) | بروتوكول الهوية المفتوحة (`OIDC` عبر `JWT`) أو داخلي (`PASETO`) | `jsonwebtoken` / `pasetors` / `token-primitives` | قبول `alg: none` أو خلط `EdDSA → HS256` |
| **4. `OAuth 2.0`/`OIDC` + `DPoP`** | رمز التفويض مع إثبات تبادل الرمز (`Auth Code + PKCE S256`) وربط المفتاح (`RFC 9449`) | هجين (`Refresh` خادمي) | **عالية جدًا مع `DPoP`** | الويب (SPA/SSR) والجوال | `oauth2` + `openidconnect` + `FromRequestParts` | تعطيل `PKCE` أو حفظ `Refresh` في `localStorage` |
| **5. Mutual TLS (`mTLS`/`SPIFFE`)** | مصادقة متبادلة بشهادات X.509 (`RFC 8705`) | Stateless في النقل | **قصوى** (المفتاح الخاص لا يغادر العميل) | خدمات مصغّرة (استدعاء بعيد `gRPC`/Mesh) | `rustls` + `tonic` TLS + `SPIFFE/SPIRE` | شهادات طويلة العمر بلا تدوير أو فحص الاسم البديل (`SAN`) |
| **6. مفاتيح المرور (`Passkeys`) / `WebAuthn`** | توقيع تحدّي بمفتاح مربوط بمعرّف الطرف المعتمِد (`RP ID` / `FIDO2`) | ذات حالة (`Stateful`: `challenge` + عدّاد) | **مقاومة للتصيّد (`Phishing-Resistant`)** | تسجيل دخول البشر | `webauthn-rs` | إغفال فحص `origin`/`rpId` أو إعادة `challenge` |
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
#[derive(Debug, PartialEq, Eq)]
enum RotateKeyError {
    Revoked,
    Expired,
}

#[derive(Clone, Copy)]
enum ApiKeyStatus {
    Active { expires_at_unix: Option<u64> },
    Revoked,
}

fn rotate_status(status: ApiKeyStatus, now: u64, grace: u64) -> Result<u64, RotateKeyError> {
    match status {
        ApiKeyStatus::Revoked => Err(RotateKeyError::Revoked),
        ApiKeyStatus::Active {
            expires_at_unix: Some(expires_at),
        } if now >= expires_at => Err(RotateKeyError::Expired),
        ApiKeyStatus::Active { .. } => Ok(now.saturating_add(grace)),
    }
}
let active = rotate_status(ApiKeyStatus::Active { expires_at_unix: None }, 1000, 300);
let revoked = rotate_status(ApiKeyStatus::Revoked, 1000, 300);
println!("{active:?} | {revoked:?}");
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`Ok(1300) | Err(Revoked)`**؛ تدوير مفتاح ملغًى أو منتهٍ كان سيعيده إلى الحياة أثناء نافذة السماح (`Dual-Active Window`)، ولذلك يحظره التعداد المغلق `ApiKeyStatus` صراحةً.

</details>

## تحدي

قبل تمرير مفتاح API القادم عبر ترويسة `Authorization` إلى مخزن المفاتيح، تحتاج بوابة `HTTP` في المستوى 5 إلى استخراج المفتاح بدقة ومنع اختلاط بيئة الاختبار بالإنتاج وتنقيح الجزء السري قبل كتابة أي سجل.

اكتب دالة `extract_and_redact_bearer(header: &str, expected_env: &str) -> Result<String, BearerParseError>` تحقق الشروط التالية:

- **تحليل الترويسة والبنية الثلاثية:** تقبل فقط الصيغة `Bearer <env_prefix>_<key_id>_<secret>` وتطابق `env_prefix` مع `expected_env` (`sk_live` أو `sk_test`)، وترفض أي فراغات في الرمز (المسافات، علامات الجدولة `\t`، والأسطر الجديدة `\n`) أو الحقول الفارغة أو السرّ القصير.
- **التنقيح الآمن للسجلات:** تعيد نصًا منقّحًا بصيغة `<env_prefix>_<key_id>_***` دون كشف `<secret>` أبدًا.
- **حدود الملكية (دفاع إعادة تشغيل Webhooks):** لبناء مدقّق Webhooks هجومي كامل (`HMAC-SHA256` المسبوق بالطول، نافذة الطابع الزمني، ومخزن `nonce` المحدود)، راجع المرجع الموحّد في [الدرس 6.5ج](../level-06-web-and-application-security/05c-routing-webhooks-and-graphql-security.md) والتنفيذ الإنتاجي `WebhookVerifier` في [`examples/level-06-web-security/src/protocol/webhook.rs`](../examples/level-06-web-security/src/protocol/webhook.rs).

<details><summary>الحل المقترح</summary>

نفحص وجود أي محرف فراغ (`char::is_whitespace`) فور نزع بادئة `Bearer ` وقبل تقسيم المفتاح أو تسجيله، حتى لا تتسلل المسافات الإضافية أو علامات الجدولة أو الأسطر الجديدة إلى محلّل الترويسة أو ملفات السجل:

```rust
#[derive(Debug, PartialEq, Eq)]
enum BearerParseError {
    MissingBearerPrefix,
    WhitespaceInToken,
    EnvironmentMismatch,
    MalformedKey,
    ShortSecret,
}

fn extract_and_redact_bearer(
    header: &str,
    expected_env: &str,
) -> Result<String, BearerParseError> {
    let token = header
        .strip_prefix("Bearer ")
        .ok_or(BearerParseError::MissingBearerPrefix)?;
    if token.chars().any(char::is_whitespace) {
        return Err(BearerParseError::WhitespaceInToken);
    }
    let rest = token
        .strip_prefix(&format!("{expected_env}_"))
        .ok_or(BearerParseError::EnvironmentMismatch)?;
    let (key_id, secret) = rest.split_once('_').ok_or(BearerParseError::MalformedKey)?;
    if key_id.is_empty() || secret.len() < 16 {
        return Err(BearerParseError::ShortSecret);
    }
    Ok(format!("{expected_env}_{key_id}_***"))
}

let redacted = extract_and_redact_bearer("Bearer sk_live_k01_entropy256bit_sec", "sk_live");
assert_eq!(redacted, Ok("sk_live_k01_***".into()));
assert_eq!(
    extract_and_redact_bearer("Bearer sk_a\tb", "sk"),
    Err(BearerParseError::WhitespaceInToken)
);
```

رفض أي محرف فراغ قبل التقطيع يمنع حقن السجلات (`Log Injection`) عبر `\t` أو `\n`، كما يضمن استبدال `secret` بـ `***` ألا يتسرب الجزء السري إلى السجلات أبدًا.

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

إذا بقيت خريطة المفاتيح `records` مكشوفةً كحقل عام، يستطيع أي مستدعٍ الإدراج فيها مباشرةً وتجاوز سقف الذاكرة مما يسبب نفاد الذاكرة (`OOM`)؛ وإذا سمحت دالة `issue` بالكتابة فوق معرّف مفتاح سبق إصداره أو إلغاؤه، فإنها تُحيي بصمت مفتاحًا ملغًى (`KeyStatus::Revoked`) وتدمّر شاهد الإلغاء.

يعمل تغليف المخزن داخل وحدة `mod vault` كخزنة بنك لا تُفتح إلا عبر أمين الصندوق: لا يمكنك حشر أوراق إضافية داخل الدرج مباشرةً، وأمين الصندوق يتحقق أولًا أن رقم البطاقة لم يُستخدم من قبل (سواء أكانت نشطة أم ملغاة) ثم يفحص السعة المتبقية قبل قبول أي بطاقة جديدة؛ وفي الإنتاج تُضاف أيضًا إزالة المفاتيح المنتهية (`prune_expired`) وتصفير الذاكرة عند الإسقاط.

نبني هذه الضمانات على مرحلتين متدرّجتين. في المرحلة الأولى، نُغلق حقلَي `max_entries` و`records` داخل وحدة `mod vault` في هيكل `MiniVault` حتى يمنع المترجم (`E0616`) أي تعديل خارجي مباشر، ونفحص `contains_key` قبل السعة لرفض أي معرّف مكرّر أو ملغى بـ `DuplicateKeyId` قبل أن نطبّق سقف السعة `CapacityExceeded`، بينما تحوّل `revoke` المفتاح إلى شاهد إلغاء دائم (`KeyStatus::Revoked`):

```rust
mod vault {
    use std::collections::HashMap;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum VaultError {
        DuplicateKeyId,
        CapacityExceeded,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum KeyStatus {
        Active,
        Revoked,
    }

    pub struct MiniVault {
        max_entries: usize,
        records: HashMap<&'static str, KeyStatus>,
    }

    impl MiniVault {
        pub fn with_capacity(max_entries: usize) -> Self {
            Self {
                max_entries,
                records: HashMap::new(),
            }
        }

        pub fn issue(&mut self, key_id: &'static str) -> Result<(), VaultError> {
            // لا يُعاد استخدام معرّف مفتاح نشط أو ملغى أبدًا لمنع إحياء شواهد الإلغاء (Tombstones)
            if self.records.contains_key(key_id) {
                return Err(VaultError::DuplicateKeyId);
            }
            if self.records.len() >= self.max_entries {
                return Err(VaultError::CapacityExceeded);
            }
            self.records.insert(key_id, KeyStatus::Active);
            Ok(())
        }

        pub fn revoke(&mut self, key_id: &str) -> bool {
            let Some(status) = self.records.get_mut(key_id) else {
                return false;
            };
            *status = KeyStatus::Revoked;
            true
        }
    }
}

let mut store = vault::MiniVault::with_capacity(2);
assert_eq!(store.issue("k01"), Ok(()));
assert_eq!(store.issue("k01"), Err(vault::VaultError::DuplicateKeyId));
assert_eq!(store.issue("k02"), Ok(()));
assert_eq!(store.issue("k03"), Err(vault::VaultError::CapacityExceeded));
assert!(store.revoke("k02"));
assert_eq!(store.issue("k02"), Err(vault::VaultError::DuplicateKeyId));
```

بإغلاق `records` داخل `mod vault` وفحص `contains_key` قبل السعة، ترفض `issue` إعادة إصدار أي معرّف نشط أو ملغى بـ `DuplicateKeyId` حتى يبقى شاهد الإلغاء مصونًا، ثم ترفض تجاوز `max_entries` بـ `CapacityExceeded`.

هذا الفصل بين «منع إعادة استخدام المعرّف» و«سقف السعة» يمنع مهاجمًا من إحياء مفتاح ملغًى عبر إعادة طلبه بعد امتلاء المخزن أو إفراغه.

#### البُعد الزمني: انتهاء الصلاحية وتقليم السجلات (`ExpiryVault`)

في المرحلة الثانية، نضيف البُعد الزمني لدورة حياة المفتاح عبر `ExpiryVault`: يحمل كل مفتاح نشط موعد انتهاء اختياري (`expires_at: Option<u64>`)، فتتحقّق `is_usable` من أن المفتاح نشط ولم يبلغ لحظة الانتهاء (`now < exp`).

أما دالة `prune_expired` فتُحرّر السجلات المنتهية فقط (`now >= exp`) وتُبقي على المفاتيح الدائمة (`expires_at: None`) وشواهد الإلغاء (`Revoked`) بلا مساس حتى لا تفتح ثغرة إحياء مفتاح ملغًى:

```rust
mod expiry_vault {
    use std::collections::HashMap;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum LeaseStatus {
        Active { expires_at: Option<u64> },
        Revoked,
    }

    pub struct ExpiryVault {
        records: HashMap<&'static str, LeaseStatus>,
    }

    impl ExpiryVault {
        pub fn new() -> Self {
            Self { records: HashMap::new() }
        }

        pub fn insert(&mut self, key_id: &'static str, status: LeaseStatus) {
            self.records.insert(key_id, status);
        }

        pub fn is_usable(&self, key_id: &str, now: u64) -> bool {
            match self.records.get(key_id) {
                Some(LeaseStatus::Active { expires_at: Some(exp) }) => now < *exp,
                Some(LeaseStatus::Active { expires_at: None }) => true,
                Some(LeaseStatus::Revoked) | None => false,
            }
        }

        pub fn prune_expired(&mut self, now: u64) -> usize {
            let before = self.records.len();
            self.records.retain(|_, status| {
                !matches!(
                    status,
                    LeaseStatus::Active { expires_at: Some(exp) } if now >= *exp
                )
            });
            before - self.records.len()
        }
    }
}

let mut leases = expiry_vault::ExpiryVault::new();
leases.insert("k01", expiry_vault::LeaseStatus::Active { expires_at: Some(1300) });
leases.insert("k02", expiry_vault::LeaseStatus::Revoked);
leases.insert("k03", expiry_vault::LeaseStatus::Active { expires_at: None });
assert!(leases.is_usable("k01", 1299));
assert!(!leases.is_usable("k01", 1300));
assert!(!leases.is_usable("k02", 1200));
assert_eq!(leases.prune_expired(1300), 1);
assert!(leases.is_usable("k03", 1300));
```

هكذا تتكامل البوابتان دون تضخيم وحدة واحدة: تحرس `MiniVault` سقف السعة وشواهد الإلغاء، وتُعيد `prune_expired` السعة من المفاتيح المنتهية فقط (`now >= exp`) دون المساس بالمفاتيح الدائمة أو الملغاة.

#### حماية الأفق الزمني والعدّاد الرتيب المُتحقَّق منه (`CheckedMonotonicCounter`)

عندما يعتمد مخزن المفاتيح على طوابع زمنية أو أرقام تسلسلية متزايدة، فإن السماح لأي عملية جمع بالالتفاف الصامت قرب `u64::MAX` قد يُفسد أفق الصلاحية أو يُعيد إصدار رقم تسلسلي سبق استخدامه. لذلك تجمع وحدة [`examples/ttl-store/src/clock.rs`](../examples/ttl-store/src/clock.rs) بين حراسة الأفق الزمني والعدّاد الرتيب المُتحقَّق منه بفشل مغلق (`ClockError::ClockOverflow`) دون أي التفاف أو ذعر (`panic!`).

في مسارات الإصدار والتدوير، تفحص دالتا `try_stage_with_horizon` و`try_commit_with_horizon` إمكانية تمثيل الأفق الزمني المستقبلي عبر `checked_add` قبل تثبيت العلامة المائية، فتُبقيان الحالة دون تعديل إذا اقترب الطابع الزمني من `u64::MAX`.

وبالمنطق نفسه، يعمل `CheckedMonotonicCounter` كدفتر ترقيم أحادي الاتجاه لا يرجع إلى الوراء ولا يلتف عند الحد الأعلى، ويوفر واجهة متكاملة تفصل بين المعاينة الخالية من الآثار الجانبية وبين التثبيت الذرّي:
- **المعاينة والتقدّم بخطوة واحدة (`try_peek_next` و`try_increment`):** تعاين `try_peek_next` القيمة التالية (`current + 1`) دون تعديل العدّاد، بينما تتقدّم `try_increment` بمقدار `1` عبر `checked_add(1)` وتعيد القيمة الجديدة، وتفشل كلتاهما مغلقًا بـ `ClockError::ClockOverflow` عند بلوغ `u64::MAX` دون مساس بقيمة العدّاد.
- **المزامنة الرتيبة مع علامة مائية (`advance_past`):** ترفع قيمة العدّاد لتُساوي على الأقل علامة مائية خارجية (`watermark`) دون التراجع أبدًا إذا كانت القيمة الواردة أصغر من الحالية.
- **حجز الدُفعات المتتالية ذرّيًا (`try_peek_batch` و`try_reserve_batch`):** تعاين `try_peek_batch` نطاقًا شموليًا (`RangeInclusive<u64>`) يضم `count` من القيم المتتالية تلي القيمة الحالية دون تعديل العدّاد، ثم تحجز `try_reserve_batch` الدُفعة كاملةً وتقدّم العدّاد إلى نهايتها دفعةً واحدةً — أو تفشل مغلقًا بـ `ClockError::ClockOverflow` دون أي تعديل جزئي إذا تجاوزت آخر قيمة `u64::MAX`.

#### مراجع التنفيذ والاختبار في مساحة العمل

- **التنفيذ الإنتاجي (`api_keys.rs`):** راجع [`examples/level-05-web-db/src/api_keys.rs`](../examples/level-05-web-db/src/api_keys.rs) حيث يُبنى `ApiKeyStore` عبر `ApiKeyStore::try_new` (مع `ParsedApiKey` و`ApiKeyRecord` بـ `!Clone` و`ZeroizeOnDrop` و`VerifiedApiKey<'a>` وثوابت `DEFAULT_MAX_API_KEYS` و`MIN_API_KEY_SECRET_BYTES`) فوق `KeyedTtlStore`.
- **مختبر التمرين والبدائيات التشفيرية:** يتكامل [`exercises/ex-05-web-db/src/api_keys.rs`](../exercises/ex-05-web-db/src/api_keys.rs) مع وحدة [`exercises/ex-05-web-db/src/api_keys/crypto.rs`](../exercises/ex-05-web-db/src/api_keys/crypto.rs) (`EnvPrefix`، وبصمة `PAE` المفتاحية `educational_keyed_digest`، والمقارنة ثابتة الزمن `ct_digest_eq`) داخل المختبر، بينما يعتمد الإنتاج على `HMAC-SHA256` و`subtle::ConstantTimeEq`.

- **أنواع مفاتيح API المرجعية:** يعرّف [`examples/level-05-web-db/src/api_keys/types.rs`](../examples/level-05-web-db/src/api_keys/types.rs) الأنواع المقيَّدة (`ApiKeyError` مع `ApiKeyError::DuplicateKeyId` و`ApiKeyId` و`OwnerId` و`ApiKeyScope` و`IssuedApiKey`).
- **أدوات الاختبار والقياس (`[dev-dependencies]`):** تعتمد الاختبارات على [`examples/rl-alloc-counter/src/lib.rs`](../examples/rl-alloc-counter/src/lib.rs) (`CountingAllocator` و`assert_zero_allocs`) و[`examples/rl-test-utils/src/lib.rs`](../examples/rl-test-utils/src/lib.rs) (`assert_send_sync` و`SplitMix64`).

---

- اعتمد هيكلة مفاتيح API ثلاثية (**sk_live_<key_id>_<secret>**) بإنتروبيا `256-bit`، وتخزينًا محدود السعة عبر **`KeyedTtlStore`** مع حقول خاصة وملكية أحادية `!Clone` مع `ZeroizeOnDrop` وهوية مستعارة صفرية النسخ.
- نفّذ التحقق دائمًا بترتيب **`MAC-First`** وبمقارنة ثابتة الزمن مع خطأ معتم (`InvalidKey`) ورفض نطاق صفريّ التخصيص (`ApiKeyError::MissingScope`)، ودوّر المفاتيح بلا توقف عبر **نافذة ازدواج نشطة** متزامنة مع `prune_expired`.
- اختر أسلوب الوصول وفق نموذج التهديد: **`mTLS`/`SPIFFE`** للخدمات الداخلية، **`OAuth 2.0 + PKCE + DPoP`** للتطبيقات الحساسة، **`WebAuthn`/`Passkeys`** لتسجيل دخول البشر، وتوقيع **`HMAC` على البايتات الخام** لـ Webhooks.

**المصادر:** [RFC 9449 — DPoP](https://datatracker.ietf.org/doc/html/rfc9449)، [RFC 8705 — OAuth 2.0 mTLS](https://datatracker.ietf.org/doc/html/rfc8705)، [W3C WebAuthn Level 2](https://www.w3.org/TR/webauthn-2/)، [OWASP REST Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html)، [`docs.rs/hmac`](https://docs.rs/hmac/)، [`docs.rs/subtle`](https://docs.rs/subtle/)، [`docs.rs/zeroize`](https://docs.rs/zeroize/) | **السابق:** [5.3 المصادقة والتفويض في الويب: `OAuth 2.0` و`PKCE` و`OIDC` و`JWT` مقابل `PASETO` في `Axum`](03-auth-oauth2-oidc-jwt-paseto.md) | **التالي:** [5.4 القوالب ورفع الملفات والجلسات](04-templates-uploads-and-sessions.md) | **الدليل:** [دليل المستوى](./README.md)
