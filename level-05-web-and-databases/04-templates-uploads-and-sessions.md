# 5.4 القوالب ورفع الملفات والجلسات في الويب

تبني تطبيقات الويب الحقيقية صفحات `HTML` ديناميكية، وتستقبل ملفات من المستخدمين، وتحفظ حالة تسجيل الدخول بين الطلبات. لكن كل واحدة من هذه المزايا الثلاث تفتح بابًا مباشرًا لثغرة شهيرة إن كُتبت بسذاجة: حقن الشيفرة عبر **البرمجة النصية عبر المواقع (`XSS` — Cross-Site Scripting)** في القوالب، أو تجاوز المسار وتنفيذ ملفات خبيثة في الرفع، أو **تثبيت الجلسة (`Session Fixation`)** وسرقة ملفات تعريف الارتباط في الجلسات.

**خريطة الدرس:** خادم `Axum` يُصيّر `HTML` مُهرَّبًا بأمان ← القوالب الخادمية والترميز التلقائي و`ammonia` ← رفع الملفات الآمن (التدفق، السقف، البايتات السحرية، التسمية العشوائية) ← الجلسات الخادمية وملفات تعريف الارتباط الآمنة وتدوير المعرّف عند الدخول ← مثال عملي متكامل ← ملحق التحصين المتقدّم للإنتاج.

## خادمك الأول الذي يعرض `HTML` محميًا ضد `XSS` في `Axum`

**المشكلة:** كيف يُصيّر خادم `Axum` نصًا قادمًا من المستخدم داخل صفحة `HTML` دون أن يُنفّذه المتصفح كوسم `<script>` خبيث؟

**التشبيه:** تهريب `HTML` (`HTML Escaping`) يشبه **وضع رسالة زائر خلف زجاج عرض شفاف في متحف**: يستطيع الجميع قراءة كل حرف فيها (`<script>`) كنص عادي، لكن لا يمكن للرسالة أن تلمس أزرار القاعة أو تشغّل أوامر داخل المتصفح؛ ويتوقف التشبيه عندما تسمح للمستخدم بكتابة تنسيق غني مقصود (مثل `<b>` و`<p>`)، فعندها تحتاج إلى مُعقِّم صارم مثل `ammonia` بدل التهريب البسيط وحده.

لتحويل نص المستخدم إلى محتوى `HTML` آمن، نُرمّز المحارف الخمسة الخاصة بـ `HTML` إلى كيانات نصية آمنة، مع البدء دائمًا بعلامة `&` حتى لا تُهرَّب الكيانات مرتين:

- **جدول التحويل:** نبدّل `&` إلى `&amp;`، و`<` إلى `&lt;`، و`>` إلى `&gt;`، و`"` إلى `&quot;`، و`'` إلى `&#x27;`.

في الشيفرة التالية، يستقبل خادم `Axum` اسم المستخدم من الاستعلام ويمرّره عبر `ammonia::clean_text` قبل وضعه داخل استجابة `axum::response::Html`:

```rust
// [خارجي: يتطلب axum = "0.8" و tokio = { version = "1", features = ["full"] } و ammonia = "4"]
use axum::{Router, extract::Query, response::Html, routing::get};
use std::collections::HashMap;

async fn greet(Query(params): Query<HashMap<String, String>>) -> Html<String> {
    let raw_name = params.get("name").map_or("ضيف", String::as_str);
    let safe_name = ammonia::clean_text(raw_name);
    Html(format!("<h1>مرحبًا {safe_name}</h1>"))
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let app = Router::new().route("/greet", get(greet));
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await
}
```

عند إرسال مدخل هجومي عبر `curl`، يظهر النص مُهرَّبًا بالكامل فلا يُنفّذ المتصفح أي شيفرة:

```bash
curl -sG --data-urlencode 'name=<script>alert(1)</script>' http://127.0.0.1:3000/greet
# <h1>مرحبًا &lt;script&gt;alert(1)&lt;&#47;script&gt;</h1>
```

تمرير مدخل الاستعلام عبر `ammonia::clean_text` قبل تنسيق `Html<String>` يثبّت حدًّا حتميًا ضد `XSS`: تتحوّل المحارف الحساسة إلى كيانات نصية آمنة بينما يضبط غلاف `Html` ترويسة `text/html; charset=utf-8` (وللمقارنة مع بدائية الترميز صفري النسخ `Cow<'a, str>` راجع [`examples/redact-primitives/src/html.rs`](../examples/redact-primitives/src/html.rs)).

---

## 1. القوالب الخادمية والترميز التلقائي وتعقيم `HTML` بـ `ammonia`

**المشكلة:** دمج النصوص يدويًا بـ `format!` يسهّل نسيان التهريب في حقل واحد، كما أن السماح بتعليقات منسّقة يفتح باب وسوم `<img onerror=...>` أو روابط `javascript:` الخطرة.

**التشبيه:** الفرق بين التهريب التلقائي والتعقيم يشبه الفرق بين **طباعة نص على ورقة غير قابلة للتعديل** (كل شيء يُعرض كنص خام فقط) وبين **مراقب بريد يفحص الطرود ويُخرج منها أي أدوات خطرة قبل تسليمها** (`ammonia`)؛ ويتوقف التشبيه لأنك تحتاج دائمًا إلى ترويسة **سياسة أمان المحتوى (`CSP` — Content-Security-Policy)** كطبقة دفاع ثانية في المتصفح.

في التطبيقات الخادمية (`SSR` — *Server-Side Rendering*) نطبّق قاعدتين واضحتين:
- **القاعدة الافتراضية (النص العادي):** هرّب كل قيمة ديناميكية تلقائيًا قبل إدراجها في قالب `HTML` (الوسوم والخصائص).
- **الاستثناء المضبوط (النص المنسّق الغني):** إذا احتجت لعرض `HTML` كتبه مستخدم (مثل وصف منتج)، عقّمه عبر حزمة **`ammonia`** التي تعتمد قائمة بيضاء صارمة فتحذف `<script>` ومعالجات `onerror`/`onclick` وروابط `javascript:`:

```rust
// [خارجي: يتطلب ammonia = "4"]
pub fn sanitize_demo() -> String {
    let raw = r#"<p>مرحبا <b>سارة</b></p><script>x()</script><a href="javascript:y()">رابط</a>"#;
    ammonia::clean(raw) // <p>مرحبا <b>سارة</b></p><a rel="noopener noreferrer">رابط</a>
}
```

يعتمد `ammonia::clean` قائمة بيضاء صارمة بدل حظر أنماط فردية؛ فيُبقي الوسوم الآمنة (`<p>` و`<b>`) ويحذف `<script>` ومخطط `javascript:` تلقائيًا مع إضافة `rel="noopener noreferrer"` للروابط.

---

## 2. رفع الملفات الآمن: التدفق، السقف، البايتات السحرية، والتسمية العشوائية

**المشكلة:** قراءة ملف مرفوع بلا سقف حجم تسبّب **استنزاف الذاكرة (`OOM`)**، والوثوق باسم الملف أو امتداده يفتح ثغرات **تجاوز المسار (`Path Traversal`)** ورفع `HTML`/`SVG` خبيث.

**التشبيه:** استقبال ملف مرفوع من الإنترنت يشبه **فحص طرد دولي عند الجمارك**: تزن الطرد أولًا قبل إدخاله المستودع (سقف الحجم عبر التدفق)، وتفتحه بالأشعة للتأكد من محتواه الحقيقي لا الملصق الخارجي (**البايتات السحرية `Magic Bytes`**)، ثم تضع عليه رقم تتبّع داخليًا جديدًا بدل الاسم المكتوب بخط المرسل.

*(حدود التشبيه: فحص البايتات السحرية في بداية الملف وحده **لا يمنع الملفات متعددة الأوجه (`Polyglot Files`)** — مثل ملف يبدأ بترويسة `PNG` أو `GIF` صالحة ويخفي داخل حاويته أو تعليقاته شيفرة `HTML`/`JavaScript` أو بنية حاوية أخرى؛ لذلك يتكامل الفحص مع التحقّق من تأطير الحاوية (`Container Framing`) أو إعادة ترميز الصور (`Re-encoding`)، مع خدمة الملفات من نطاق معزول وترويستَي `Content-Disposition: attachment` و`X-Content-Type-Options: nosniff`).*

عند استقبال ملف عبر مستخرج **`Multipart`** المتدفق في `Axum` (يقرأ القطع بالتدفق دون تحميل ملفات ضخمة في الذاكرة دفعة واحدة)، نفرض أربع بوابات متتالية:
1. **سقف الحجم الصارم (`MAX_UPLOAD_BYTES`):** رفض أي ملف يتجاوز السقف فورًا أثناء التدفق بـ `413 Payload Too Large`.
2. **فحص البايتات السحرية (`Magic Bytes`) ومطابقتها مع `Content-Type`:** ملف `PNG` يبدأ دائمًا بالبايتات الثمانية `89 50 4E 47 0D 0A 1A 0A`، وملف `JPEG` يبدأ بـ `FF D8 FF`.
3. **تجاهل اسم الملف القادم من العميل:** توليد اسم عشوائي جديد (`upload_<random_id>.<ext>`) وتخزين الاسم الأصلي كبيانات وصفية فقط في قاعدة البيانات.
4. **عزل التخزين:** حفظ الملف خارج مجلد الشيفرة التنفيذية ومنع تنفيذ الملفات عليه.

```rust
const MAX_UPLOAD_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
enum UploadError {
    InvalidSize,
    UnknownMagicBytes,
}

fn validate_image_upload(
    content_type: &str,
    bytes: &[u8],
    upload_id: &str,
) -> Result<String, UploadError> {
    if bytes.is_empty() || bytes.len() > MAX_UPLOAD_BYTES {
        return Err(UploadError::InvalidSize);
    }
    match bytes {
        [0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n', ..] if content_type == "image/png" => {
            Ok(format!("uploads/{upload_id}.png"))
        }
        [0xFF, 0xD8, 0xFF, ..] if content_type == "image/jpeg" => {
            Ok(format!("uploads/{upload_id}.jpg"))
        }
        _ => Err(UploadError::UnknownMagicBytes),
    }
}

let png = b"\x89PNG\r\n\x1a\nbody";
assert_eq!(
    validate_image_upload("image/png", png, "9f8e7d6c"),
    Ok("uploads/9f8e7d6c.png".into())
);
assert_eq!(
    validate_image_upload("image/png", b"<svg>", "11aa"),
    Err(UploadError::UnknownMagicBytes)
);
```

فحص الحجم (`MAX_UPLOAD_BYTES`) أولًا يوقف تضخيم الذاكرة قبل فحص البايتات، ومطابقة البايتات السحرية مع `content_type` (`Content-Type`) ترفض ملفات `<svg>` المتنكّرة، بينما يغلق توليد المسار من المعرّف العشوائي `upload_id` وامتداد مثبَّت باب تجاوز المسار (`Path Traversal`).

ولا يكتفي الإنتاج بالبادئة السحرية وحدها؛ بل يتحقّق من تأطير الحاوية الكامل وسقف الأبعاد والبكسلات ضد **طوفان البكسلات (`Pixel Flood`)** ويمسح ملفات `Polyglot` أو يعيد ترميز الصورة قبل التخزين.

ولسدّ فجوة الملفات متعددة الأوجه والبيانات الوصفية في الإنتاج، تفصل حزمة البدائيات فحص الحاويات وتجريدها: يمسح [`polyglot.rs`](../examples/media-primitives/src/polyglot.rs) (`contains_html_polyglot`) البايتات بتمريرة واحدة بلا تخصيص لكشف وسوم صفحات الويب والرسوم المتجهة، ويتحقّق [`webp.rs`](../examples/media-primitives/src/webp.rs) (`strip_webp_metadata`) من تأطير حاوية صور الويب وأبعادها ويجرّد مقاطعها الوصفية.

---

## 3. الجلسات الخادمية وملفات تعريف الارتباط الآمنة وتدوير المعرّف عند الدخول

**المشكلة:** حفظ بيانات الجلسة أو صلاحياتها داخل ملف تعريف ارتباط قابل للقراءة من `JavaScript` يفتحه لسرقة `XSS`، وإبقاء معرّف الجلسة نفسه قبل تسجيل الدخول وبعده يسمح بهجوم **تثبيت الجلسة (`Session Fixation`)**. لكن حتى مع وجود معرّف عشوائي، يظهر خطران إضافيان عند بناء ترويسة `Set-Cookie`:
- **تقسيم استجابة `HTTP` (`HTTP Response Splitting`) وتزوير السمات (`Attribute Tampering`):** إذا مرّرت سلسلة نصية غير مفحوصة إلى `format!("sid={value}; HttpOnly; ...")` واحتوت على `\r\n`، يستطيع المهاجم حقن ترويسة `HTTP` جديدة بالكامل، وإذا احتوت على فاصلة منقوطة `;` يستطيع حقن سمات خبيثة مثل `; Domain=evil.com` أو تجاوز `Path=/`.
- **بقاء الأسرار حيّة في الذاكرة وتسريبها في السجلات:** إعادة ترويسة `Set-Cookie` داخل `String` عادي تترك قيمة الجلسة الحية مبعثرة في ذاكرة الكومة بعد تحريرها وتطبعها كاملةً عند استدعاء `{:?}` في السجلات؛ بينما يفرض تغليفها في `SecretString` حجب مخرجات `Debug` وتصفير البايتات تلقائيًا عند الإسقاط (`ZeroizeOnDrop`).

**التشبيه:** **معرّف الجلسة المعتم (`Opaque Session ID`)** يشبه **تذكرة إيداع معطف برقم عشوائي طويل**: التذكرة نفسها لا تحتوي اسمك ولا أغراضك (التي تبقى داخل الخزانة الخادمية)، وعند ترقيتك إلى عضو مسجَّل يستبدل الموظّف التذكرة القديمة بجديدة ويمزّق القديمة فورًا، كما يفحص صيغة الرقم قبل طباعته كي لا يتسلّل سطر جديد إلى الترويسة.

**حدّ التشبيه:** ملف تعريف الارتباط في المتصفح يُرسَل تلقائيًا مع الطلبات، لذا يحتاج إلى سمات حماية صارمة ضد `XSS` و**تزوير الطلبات عبر المواقع (`CSRF`)**.

لبناء جلسات خادمية آمنة نطبّق خمس قواعد ثابتة:
1. **معرّف عشوائي معتم بـ `256-bit`:** يُولَّد من مولّد نظام التشغيل التشفيري (`OsRng` / `getrandom`) ولا يحمل أي بيانات داخلية؛ تُحفَظ بيانات المستخدم (`user_id` و`role` و`expires_at`) في مخزن الخادم (قاعدة بيانات أو Redis).
2. **التحقّق الصارم من بايتات القيمة وفق `RFC 6265` (`cookie-octet`):** لا تُدرَج أي قيمة في `Set-Cookie` قبل التأكّد من عدم فراغها ومن التزام كل بايت فيها بقواعد `RFC 6265 §4.1.1`:
   - **النطاقات المسموحة فقط:** `0x21`، و`0x23..=0x2B`، و`0x2D..=0x3A`، و`0x3C..=0x5B`، و`0x5D..=0x7E`.
   - **ما يُرفَض تلقائيًا:** محارف التحكم والفواصل الخطرة (`\r`، `\n`، `\0`، `;`، `"`، `\`، `,`) إضافة إلى المسافات والمحارف غير `ASCII`.
3. **سمات ملف تعريف الارتباط الإلزامية (`Set-Cookie`) وتصفير الذاكرة:**
   - **`HttpOnly`:** يمنع `document.cookie` في `JavaScript` من قراءة ملف تعريف الارتباط عند وقوع `XSS`.
   - **`Secure`:** يمنع إرسال ملف تعريف الارتباط إلا عبر `HTTPS` المشفّر (وهي إلزامية مع بادئة `__Host-`).
   - **`SameSite=Lax` (أو `Strict`):** يمنع إرسال ملف تعريف الارتباط مع طلبات التعديل العابرة للمواقع (`POST` من موقع خارجي) فيصدّ معظم هجمات `CSRF`.
   - **إرجاع `Result<SecretString, ...>`:** يضمن الفشل المغلق عند أي بايت محقون وتصفير ترويسة الجلسة في الذاكرة فور إسقاطها.
4. **تدوير المعرّف عند تسجيل الدخول (`Session Rotation`):** فور نجاح المصادقة، احذف معرّف الجلسة القديم من المخزن وأصدر معرّفًا عشوائيًا جديدًا؛ بذلك تفشل محاولة المهاجم الذي زرع معرّفًا مسبقًا في متصفح الضحية.
5. **إلغاء فوري عند الخروج:** حذف القيد من المخزن الخادمي يبطل الجلسة في اللحظة نفسها، بخلاف الرموز عديمة الحالة.

في المثال التالي نجمع التحقّق الصارم من `cookie-octet` مع بناء ترويسة `Set-Cookie` وتدوير الجلسة عند الدخول:

```rust
use std::collections::HashMap;

#[derive(Debug, PartialEq, Eq)]
enum CookieError {
    EmptyValue,
    InvalidOctet,
}

fn is_rfc6265_cookie_octet(byte: u8) -> bool {
    matches!(byte, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E)
}

fn build_set_cookie(session_value: &str) -> Result<String, CookieError> {
    if session_value.is_empty() {
        return Err(CookieError::EmptyValue);
    }
    if !session_value.bytes().all(is_rfc6265_cookie_octet) {
        return Err(CookieError::InvalidOctet);
    }
    Ok(format!(
        "__Host-session={session_value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=3600"
    ))
}

fn rotate_on_login(
    sessions: &mut HashMap<String, String>,
    old_session_id: &str,
    new_session_id: &str,
    username: &str,
) {
    sessions.remove(old_session_id);
    sessions.insert(new_session_id.into(), username.into());
}

fn try_new_session_store(
    os_csprng: Result<[u8; 32], ()>,
) -> Result<([u8; 32], HashMap<String, String>), CookieError> {
    let blinding_key = os_csprng.map_err(|()| CookieError::EmptyValue)?;
    Ok((blinding_key, HashMap::from([("pre_a1".into(), "guest".into())])))
}

let (_key, mut sessions) = try_new_session_store(Ok([9u8; 32])).unwrap();
rotate_on_login(&mut sessions, "pre_a1", "post_b9", "sara");
let valid_header = build_set_cookie("post_b9").unwrap();
let split_attempt = build_set_cookie("post_b9\r\nSet-Cookie: admin=1");
let attr_attempt = build_set_cookie("post_b9; Domain=evil.example");
println!(
    "old={:?} new={:?} | split={split_attempt:?} attr={attr_attempt:?}",
    sessions.get("pre_a1"),
    sessions.get("post_b9"),
);
// old=None new=Some("sara") | split=Err(InvalidOctet) attr=Err(InvalidOctet)
assert!(valid_header.starts_with("__Host-session=post_b9; Path=/; HttpOnly; Secure;"));
```

حذف `old_session_id` قبل إدراج `new_session_id` داخل `rotate_on_login` يقتل أي معرّف زرعه مهاجم قبل الدخول (`old=None`)، بينما تقطع `build_set_cookie` الطريق أمام تقسيم استجابة `HTTP` (`\r\n`) وتزوير السمات (`;`) قبل أن تُبنى الترويسة أصلًا.

وفي الإنتاج نُغلّف ترويسة الإصدار داخل `SecretString` عبر `session_primitives::format_set_cookie_header` حتى لا تبقى في الذاكرة بعد الإسقاط، ونمسح ملف تعريف الارتباط عند تسجيل الخروج عبر `session_primitives::format_clear_cookie_header` بدل تنسيق `Max-Age=0` يدويًا، فتُطبَّق قواعد بادئتَي `__Host-` و`__Secure-` نفسها في المسارَين.

### من `HashMap` التعليمي إلى حدّ الجلسات المختوم وفصل التعمية خارج القفل (`session-primitives`)

يوضّح `HashMap<String, String>` فكرة التدوير بوضوح، لكنه يترك فجوات حرجة في الإنتاج: تخزين رموز الجلسة الخام في الذاكرة يفضحها عند تفريغ الذاكرة، وغياب سقف السعة ومدة الصلاحية (`TTL`) يفتح باب استنزاف الذاكرة، وتراجع ساعة النظام (`NTP`) قد يُحيي جلسة منتهية.

الأخطر تحت الضغط المتزامن هو **تزاحم الأقفال (`Lock Contention`)**: تخيّل موظف خزينة يغلق الباب على الجميع ثم يبدأ داخلها بحساب رمز مصادقة الرسالة المعتمد على التجزئة (`HMAC`) لكل زائر، حتى مع البطاقات المزوّرة! حين يعمل `HMAC-SHA256` **داخل** `RwLock<BlindedSessionRegistry>`، يتعطّل القارئون والكاتبون بانتظار عمل تشفيري لا يحتاج القفل.

وزد على ذلك أن تكرار البحث (`get_live` ثم `get`) أو أخذ قفلَي كتابة منفصلَين عند التدوير وتخصيص `SecretString` جديد في كل طلب يضاعف كلفة المعالج والذاكرة في المسار الساخن.

الحل المعماري النظيف هو **فصل معمّي المفاتيح غير القابل للتعديل (`KeyBlinder`) خارج القفل**: تحسب كل مهمة خيطية البصمة المُعمّاة `BlindedKey` على المكدس **قبل** لمس `RwLock` (بصفر تخصيصات كومة وبالتوازي الكامل بين كل الأنوية)، ثم تدخل القفل لأقصر زمن ممكن لإجراء بحث واحد `O(1)` أو تدوير ذرّي داخل قفل كتابة واحد، بينما تتشارك الاستجابات معرّف الجلسة عبر `Arc<SecretString>` مُخصَّص مرة واحدة عند إنشاء الجلسة.

لهذا السبب توحّد مساحة العمل طبقة الجلسات في [`examples/session-primitives/src/lib.rs`](../examples/session-primitives/src/lib.rs) تحت `#![forbid(unsafe_code)]` لتشترك فيها `level-05-web-db` و`level-06-web-security` و`graphql-guard-primitives` ومشروع `mini-cms` عبر حدّ أمني واحد مختوم:
- **التحقّق القياسي من `Set-Cookie` ([`cookie.rs`](../examples/session-primitives/src/cookie.rs)):** تفحص `CookieValue` و`format_set_cookie_header` و`format_clear_cookie_header` قواعد `RFC 6265` وبادئتَي `__Host-` و`__Secure-` للإصدار والمسح (`Max-Age=0`)؛ وتفوّض إليها [`sessions.rs`](../examples/level-05-web-db/src/sessions.rs) و[`capstones/mini-cms-reference/src/auth.rs`](../capstones/mini-cms-reference/src/auth.rs).
- **فصل `KeyBlinder` خارج القفل ([`registry.rs`](../examples/session-primitives/src/registry.rs) — `BlindedSessionRegistry`):** يوفّر `try_split_with_capacity` لفصل `(KeyBlinder<D>, BlindedSessionRegistry<D, C>)` مع واجهات `*_blinded` (`register_blinded` و`rotate_blinded` و`verify_blinded` و`verify_status_blinded` و`revoke_blinded`) دون تشغيل التشفير داخل القفل.
- **التمريرة الأحادية والذاكرة الآمنة ([`registry.rs`](../examples/session-primitives/src/registry.rs)):** ينفّذ `verify_status` تعمية واحدة وبحثًا واحدًا، وتنفّذ `rotate_with_ttl` عمليتَي تعمية على الأكثر، مع علامة مائية زمنية رتيبة وحجب `Debug` وتصفير عند الإسقاط (`ZeroizeOnDrop`).
- **المُصدِر والمدقّق ومحوّل الجلسات المختوم ([`adapter.rs`](../examples/session-primitives/src/adapter.rs) — `SessionAuthIssuer` و`SessionVerifier` و`SessionAdapter`):** يغلق نمط السمة المختومة (`mod sealed`) باب تزوير مدقّق جلسات خارجي وقت الترجمة دون تكرار التغليف عبر الحزم.

لأن `KeyBlinder` و`MonotonicKeyedTtlStore` يسحبان مفتاح تعمية عشوائيًا بـ `256-bit` من مولّد أرقام عشوائية آمن تشفيريًا (`CSPRNG`) في نظام التشغيل عند البناء، يجب أن تبقى تهيئة مخزن الجلسات قابلة للفشل حصريًا عبر `try_new` و`try_with_capacity` بلا باني `new()` مسبِّب للذعر.

فكّر في الأمر كإقلاع خزينة بنكية تحتاج مفتاحًا عشوائيًا طازجًا من مصدر إنتروبيا النظام: إذا تعذّر التوليد لا نختار مفتاحًا ثابتًا (فشل مفتوح) ولا نفجّر الخادم بـ `.expect(...)`، بل نعيد `Err(RngUnavailable)` عبر `?` ليقف الإقلاع بفشل مغلق كما في [`ServerSessionStore::try_new`](../exercises/ex-05-web-db/src/web_forms.rs) و`BlindedSessionRegistry::try_split_with_capacity`.

---

## مثال عملي: بوابة رفع صورة ملف شخصي مع جلسة مُدوَّرة وعرض `HTML` آمن

**المشكلة:** تفعيل فحص الجلسة أو البايتات السحرية أو تهريب `HTML` بشكل منفصل يترك فجوةً إذا سُمِح برفع الصورة قبل المصادقة أو عُرِضت النتيجة بلا تهريب.

**التشبيه:** تشبه هذه البوابة **خط تفتيش ثلاثي المراحل في مطار**: فحص الجواز أولًا (الجلسة)، ثم فحص الحقيبة بالأشعة (البايتات السحرية)، ثم طباعة بطاقة الصعود من بيانات معقَّمة؛ وحدّ التشبيه أن الإنتاج يضيف تخزينًا معزولًا وسقف حجم متدفقًا.

لنجمع المسارات الثلاثة معًا في دالة متماسكة تفحص الجلسة ثم البايتات السحرية ثم تُصيّر بطاقة `HTML` مُهرَّبة بالكامل:

```rust
#[derive(Debug, PartialEq, Eq)]
enum AvatarUploadError {
    Unauthenticated,
    UnsupportedMediaType,
}

fn escape_markup(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn save_avatar(
    user: Option<&str>,
    bytes: &[u8],
    upload_id: &str,
) -> Result<String, AvatarUploadError> {
    let authenticated_user = user.ok_or(AvatarUploadError::Unauthenticated)?;
    if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err(AvatarUploadError::UnsupportedMediaType);
    }
    Ok(format!(
        "<p>{} -> uploads/{}.png</p>",
        escape_markup(authenticated_user),
        escape_markup(upload_id)
    ))
}

let png = b"\x89PNG\r\n\x1a\npx";
let rendered = save_avatar(Some("سارة <admin>"), png, "c7").unwrap();
let unauthenticated = save_avatar(None, png, "c7");
println!("{rendered} | {unauthenticated:?}");
// <p>سارة &lt;admin&gt; -> uploads/c7.png</p> | Err(Unauthenticated)
```

تفرض `save_avatar` ترتيبًا أمنيًا غير قابل للتجاوز: المصادقة أولًا (`AvatarUploadError::Unauthenticated`)، ثم التحقّق من البايتات السحرية لصورة `PNG` (`AvatarUploadError::UnsupportedMediaType`)، وأخيرًا تمرير كل نص ديناميكي عبر `escape_markup` بحيث يتحوّل `<admin>` إلى `&lt;admin&gt;` قبل العرض.

### خطأ قريب (Near-Miss): بناء مسار التخزين من اسم الملف القادم من العميل

انظر ما يحدث عندما ندمج اسم الملف المرسل من المستخدم مباشرةً داخل مجلد الرفع: يستطيع المهاجم تمرير `"../../etc/passwd"` للخروج من مجلد الرفع بالكامل!

```rust
// ❌ [runtime] الوثوق باسم الملف القادم من العميل يفتح ثغرة تجاوز المسار (Path Traversal)!
fn bad_path(client_filename: &str) -> String {
    format!("/var/app/uploads/{client_filename}")
}

let resolved_path = bad_path("../../etc/passwd");
assert!(
    !resolved_path.contains(".."),
    "Path Traversal escaped uploads directory: {resolved_path}"
);
```

**لماذا يفشل؟** لأن السلسلة `"../../etc/passwd"` تخرج من `/var/app/uploads/` إلى ملفات النظام الحساسة؛ الحل الصحيح هو تجاهل اسم العميل نهائيًا وتوليد معرّف عشوائي جديد على الخادم مع امتداد مُثبَّت من البايتات السحرية.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نفضّل الجلسات الخادمية المعتمة (`Opaque Sessions`) لتطبيقات `SSR` على رموز الويب `JWT` في `localStorage`؟** لأن ملف تعريف الارتباط المعلَّم بـ `HttpOnly; Secure; SameSite=Lax` غير مرئي لـ `JavaScript` (حماية ضد سرقة الرمز عند `XSS`) ويمنحك إلغاءً فوريًا للجلسة عند الخروج أو الاشتباه في اختراق.
- **أين يتوقف `SameSite=Lax` وحده؟** يحمي `SameSite=Lax` طلبات `POST` العابرة للمواقع في المتصفحات الحديثة، لكنه لا يغني عن التحقّق من ترويسة `Origin` أو رمز `CSRF` مضاد للعمليات الحساسة جدًا، ولا يحمي إذا وُجد مسار يغيّر الحالة عبر `GET` (وهو خطأ تصميمي في `HTTP`).

## خطأ شائع

- **الخطأ:** الاعتماد على امتداد الملف (`.png`) أو ترويسة `Content-Type` وحدها عند رفع الملفات، أو نسيان تدوير معرّف الجلسة بعد تسجيل الدخول، أو حقن مدخلات المستخدم في `HTML` بـ `format!` دون تهريب.
- **التصحيح:** افحص البايتات السحرية وسقف الحجم أثناء التدفق واستخدم أسماء عشوائية خادمية، ودوّر معرّف الجلسة فور تسجيل الدخول مع `HttpOnly; Secure; SameSite=Lax`، وهرّب كل نص ديناميكي أو عقّمه بـ `ammonia`.

## توقّع النتيجة

ماذا يطبع البرنامج التالي عند محاولة التحقّق من جلسة مسروقة قبل تسجيل الدخول وبعده؟

```rust
use std::collections::HashMap;
let mut sessions = HashMap::from([("sid_old", "guest")]);
sessions.remove("sid_old");
sessions.insert("sid_new", "ali");
println!(
    "old={:?} | new={:?}",
    sessions.get("sid_old"),
    sessions.get("sid_new")
);
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`old=None | new=Some("ali")`**؛ لأن حذف معرّف ما قبل الدخول (`sid_old`) وإصدار معرّف جديد (`sid_new`) يُسقطان هجوم تثبيت الجلسة (`Session Fixation`) فورًا.
</details>

## تحدي

اكتب تعداد الخطأ `PdfUploadError` ودالة `is_safe_pdf_upload(content_type: &str, bytes: &[u8], max_bytes: usize) -> Result<(), PdfUploadError>` التي تقبل فقط ملفات `PDF` التي لا يتجاوز حجمها `max_bytes`، وتبدأ بالبايتات السحرية `b"%PDF-"`، وتحمل نوع المحتوى `"application/pdf"`. اختبر حالة صالحة وحالة حجم زائد وحالة بايتات مزوّرة.

<details><summary>الحل المقترح</summary>

```rust
#[derive(Debug, PartialEq, Eq)]
enum PdfUploadError {
    InvalidSize,
    InvalidMagicBytes,
    UnsupportedContentType,
}

fn is_safe_pdf_upload(
    content_type: &str,
    bytes: &[u8],
    max_bytes: usize,
) -> Result<(), PdfUploadError> {
    if bytes.is_empty() || bytes.len() > max_bytes {
        return Err(PdfUploadError::InvalidSize);
    }
    if !bytes.starts_with(b"%PDF-") {
        return Err(PdfUploadError::InvalidMagicBytes);
    }
    if content_type != "application/pdf" {
        return Err(PdfUploadError::UnsupportedContentType);
    }
    Ok(())
}

assert_eq!(
    is_safe_pdf_upload("application/pdf", b"%PDF-1.7\nbody", 1024),
    Ok(())
);
assert_eq!(
    is_safe_pdf_upload("application/pdf", b"%PDF-1.7", 4),
    Err(PdfUploadError::InvalidSize)
);
assert_eq!(
    is_safe_pdf_upload("application/pdf", b"<html>x</html>", 1024),
    Err(PdfUploadError::InvalidMagicBytes)
);
```

فحص الحجم قبل البايتات السحرية `%PDF-` ثم مطابقة `application/pdf` يضمن رفض الملفات الضخمة أو المزوّرة بوسوم `HTML` في أرخص مرحلة ممكنة.

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

لتفاصيل التحصين الإنتاجي الشاملة (ترويسات سياسة أمان المحتوى و`X-Content-Type-Options: nosniff`، وحدود `DefaultBodyLimit` في `Axum`، والتدفق المباشر للقرص، وانتهاء صلاحية الجلسات المطلق والخامل)، راجع [دليل التحصين المتقدّم للمستوى 5](./advanced-hardening.md).

- **القوالب (`templates.rs`):** راجع [`templates.rs`](../examples/level-05-web-db/src/templates.rs) (`HtmlEscaped` و`UserCardTemplate`) فوق [`redact-primitives/src/html.rs`](../examples/redact-primitives/src/html.rs) (`escape_html`).
- **الرفع والوسائط (`uploads.rs`):** راجع [`uploads.rs`](../examples/level-05-web-db/src/uploads.rs) (`DEFAULT_MAX_UPLOAD_BYTES` و`MAX_FILENAME_LEN`) فوق [`media-primitives/src/lib.rs`](../examples/media-primitives/src/lib.rs) (`MediaFormat` و`SafeFilename`) و[`media-primitives/src/policy.rs`](../examples/media-primitives/src/policy.rs) (`MediaPolicy`).
- **حدّ الجلسات (`session-primitives`):** راجع [`cookie.rs`](../examples/session-primitives/src/cookie.rs) (`CookieValue` و`format_set_cookie_header` و`format_clear_cookie_header`)، و[`registry.rs`](../examples/session-primitives/src/registry.rs) (`BlindedSessionRegistry` و`try_split_with_capacity`)، و[`adapter.rs`](../examples/session-primitives/src/adapter.rs) (`SessionAuthIssuer` و`SessionAdapter` و`SessionVerifier`).
- **ملفات تعريف الارتباط ونطاقات المفاتيح:** راجع [`sessions.rs`](../examples/level-05-web-db/src/sessions.rs) (`SessionCookieConfig` و`SameSite` و`SessionError` و`SessionStore` و`IssuedSessionCookie` و`VerifiedSession` و`SESSION_ID_ENTROPY_BYTES`) وعزل مفاتيح `ttl-store` في [`key_domains.rs`](../examples/level-05-web-db/src/key_domains.rs).
- **خادم Axum ومختبر البداية:** راجع [`web.rs`](../examples/level-05-web-db/src/web.rs) (`CreateItemRequest` و`HealthResponse` و`MeResponse`) و[`web/prefix.rs`](../examples/level-05-web-db/src/web/prefix.rs) (`RejectedBadRequestFuture`)، وطبّق التمارين في [`exercises/ex-05-web-db/src/web_forms.rs`](../exercises/ex-05-web-db/src/web_forms.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db web_forms`.

### جسر إلى مشروع التخرج المصغّر (`mini-cms`): عقود النواة، إسقاطات البيانات، والقدرات النوعية

عند الانتقال من دروس المستوى 5 إلى [مشروع `mini-cms`](../capstones/mini-cms/README.md)، تلتقي قواعد الويب وقواعد البيانات في عقود نوعية واضحة مقسّمة بين النواة المشتركة [`capstones/mini-cms-core`](../capstones/mini-cms-core/src/lib.rs) (`MAX_CONCURRENT_PASSWORD_VERIFICATIONS` و`MAX_CONCURRENT_MEDIA_PREPARATIONS`) وتطبيق الخادم [`capstones/mini-cms`](../capstones/mini-cms/src/lib.rs):

#### أ) النماذج والإسقاطات والقدرات النوعية (`mini-cms-core`)

- **إسقاطات المجال ([`models.rs`](../capstones/mini-cms-core/src/models.rs)):** يُسقِط `PublicPostView` و`PublicPostLookup` المقال المنشور دون `password_hash`، بينما يُحصَر `UserAuthRecord` في مسار الدخول مع حجب `Debug`.
- **كيانات المحتوى ووسوم `ETag` ([`models.rs`](../capstones/mini-cms-core/src/models.rs)):** تنمذج `UserIdentity` و`Slug` و`SlugLookup` و`ContentKind` و`ContentStatus` و`ContentRecord` و`RevisionRecord` و`MediaRecord` و`AuditLogRecord` و`StackEtag` (بسعة `ETAG_STACK_CAPACITY`) بقية المجال.
- **حدود الاستعلام المقيّدة ([`query_limit.rs`](../capstones/mini-cms-core/src/query_limit.rs)):** يفرض النوع الجديد `QueryLimit` حدّ صفوف غير صفري ومحصورًا بسقف ثابت وقت الترجمة لاستعلامات التصفح.
- **القدرات النوعية ([`extractors.rs`](../capstones/mini-cms-core/src/extractors.rs)):** تُسقِط سمة `Capability` ومستخلصات `CanCreatePost` و`CanEditPost` (`EditScope`) و`CanPublishPost` و`CanUploadMedia` و`CanReadAuditLogs` الصلاحيات فوق `PolicyActor` و`ClientSourceIp` و`RateLimitSink`.
- **مستخلصات الطلبات ([`routes/extractors.rs`](../capstones/mini-cms/src/routes/extractors.rs)):** توفّر `ValidatedJson` و`AuthorizedActor` و`CsrfActor` و`CsrfAuthorizedActor` التحقق الصارم من الحمولة ورمز `CSRF`.

#### ب) الخادم، العقود، واعتراض دورة النشر

- **الحالة المشتركة وسقوف التشغيل ([`state.rs`](../capstones/mini-cms-core/src/state.rs) و[`server.rs`](../capstones/mini-cms-core/src/server.rs)):** تضبط `ServerConfig` و`CmsRuntimeComponents` و`SharedAppState` و`CmsError` وحدود `MAX_CONCURRENT_REQUESTS` و`DEFAULT_REQUEST_TIMEOUT_SECS` و`BODY_LIMIT_OVERHEAD_BYTES` دورة حياة الخادم.
- **عقود واجهة البرمجة (`API`) وسياسة المحتوى ([`routes.rs`](../capstones/mini-cms-core/src/routes.rs) و[`csp.rs`](../capstones/mini-cms-core/src/csp.rs)):** توثّق `LoginRequest` و`CreateContentRequest` و`UpdateContentRequest` و`RenameSlugRequest` و`ContentWithRevisionResponse` العقود، وتولّد `CspNonce` (`CSP_NONCE_LEN`) و`CspHeader` (`CSP_HEADER_LEN`) ترويسة `CSP`.
- **اعتراض النشر المقيَّد السعة ([`hooks.rs`](../capstones/mini-cms-core/src/hooks.rs) و[`mini-cms/src/hooks.rs`](../capstones/mini-cms/src/hooks.rs)):** تتيح سمة `ContentHook` وسياق `PublishHookContext` وسجلّ `HookRegistry` ومانع الكلمات المحظورة `ForbiddenTermHook` فحص المقال قبل النشر؛ ويضبط السجلّ سعته القصوى عبر **`with_max_hooks`** ويفرض التسجيل القابل للفشل عبر **`try_register`** لرفض أي خطّافات إضافية بعد السقف بدل نموّ سلسلة الاعتراض بلا حدّ.
- **المخزن والوسائط والقوالب ([`db/mod.rs`](../capstones/mini-cms/src/db/mod.rs) و[`media.rs`](../capstones/mini-cms/src/media.rs) و[`templates.rs`](../capstones/mini-cms/src/templates.rs)):** تدير `CmsStore` (`DEFAULT_WAL_READER_POOL_SIZE`) قاعدة `SQLite` بوضع سجل الكتابة المسبقة (`WAL`)، وتدير `MediaStorage` و`PreparedMedia` (`MEDIA_CSP_HEADER` و`MEDIA_NOSNIFF_HEADER`) الوسائط، وتعرض `PostListTemplate` و`PostPageTemplate` و`PostSummaryItem` و`SanitizedHtml` و`SanitizedHtmlCache` الصفحات.

#### ج) المصادقة والحماية وعزل المهام الحاجزة

- **إدارة الجلسات ([`auth.rs`](../capstones/mini-cms/src/auth.rs) و[`routes/auth.rs`](../capstones/mini-cms/src/routes/auth.rs)):** تحكم `Role` و`Action` و`AuthContext` و`AuthenticatedActor` و`SessionManager` و`SessionRecord` (`SESSION_COOKIE_NAME` و`MIN_PASSWORD_LEN` و`DEFAULT_MAX_SESSIONS` و`UNKNOWN_LOGIN_ACTOR_ID` و`LoginResponse`) دورة المصادقة.
- **الحماية والتحديد ([`security.rs`](../capstones/mini-cms/src/security.rs) و[`routes/mod.rs`](../capstones/mini-cms/src/routes/mod.rs)):** تحمي `CsrfProtector` (`CSRF_HEADER_NAME`) و`RateLimiter` (`DEFAULT_MAX_RATE_LIMIT_ENTRIES`) و`CachedIdempotentResponse` (`DEFAULT_IDEMPOTENCY_TTL_SECS` و`DEFAULT_IDEMPOTENCY_INFLIGHT_TTL_SECS`) المسارات الحسّاسة.
- **عزل المهام الحاجزة ([`blocking.rs`](../capstones/mini-cms/src/blocking.rs)):** يعزل `BoundedBlockingExecutor` مهام خوارزمية تجزئة كلمات المرور مكثّفة الذاكرة (`Argon2id`) والصور بنقل `OwnedSemaphorePermit` داخل `tokio::task::spawn_blocking`.

إليك نموذجًا مبسّطًا لثوابت فصل القراءة ونطاق التحرير (`PublicPostView` و`UserAuthRecord` و`EditScope`) في Rust 2024:

```rust
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
struct PublicPostView {
    slug: String,
    title: String,
    author_username: String,
}

struct UserAuthRecord {
    username: String,
    password_hash: String,
}

impl fmt::Debug for UserAuthRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UserAuthRecord")
            .field("username", &self.username)
            .field("password_hash", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, PartialEq, Eq)]
enum EditScope {
    Any,
    OwnOnly { author_id: String },
}

fn can_edit_post(scope: &EditScope, post_author: &str) -> bool {
    match scope {
        EditScope::Any => true,
        EditScope::OwnOnly { author_id } => author_id == post_author,
    }
}

let post = PublicPostView {
    slug: "rust-2024".to_string(),
    title: "Rust 2024".to_string(),
    author_username: "sara".to_string(),
};
let auth_rec = UserAuthRecord {
    username: "sara".to_string(),
    password_hash: "$argon2id$secret".to_string(),
};
let debug_line = format!("{auth_rec:?}");
assert!(auth_rec.password_hash.starts_with("$argon2id$"));
assert!(!debug_line.contains("$argon2id$secret"));
let sara_scope = EditScope::OwnOnly { author_id: "sara".to_string() };
let omar_scope = EditScope::OwnOnly { author_id: "omar".to_string() };
assert!(can_edit_post(&EditScope::Any, &post.author_username));
assert!(can_edit_post(&sara_scope, &post.author_username));
assert!(!can_edit_post(&omar_scope, &post.author_username));
```

بهذا الفصل يستحيل تسريب `password_hash` في قوالب العرض أو سجلات `Debug`، كما يفرض المترجم التعامل مع كلتا حالتي `EditScope` دون فروع ميتة.

---

- هرّب كل مدخل مستخدم في قوالب `HTML` تلقائيًا، واستخدم `ammonia` فقط عند الحاجة إلى `HTML` منسّق مقصود.
- حصّن رفع الملفات بأربع بوابات: تدفق محدود الحجم، فحص البايتات السحرية ومطابقة `Content-Type`، تسمية عشوائية خادمية، وعزل التخزين مع `nosniff`.
- احمِ الجلسات الخادمية بمعرّفات عشوائية معتمة بـ `256-bit`، وملفات تعريف ارتباط بسمات `HttpOnly; Secure; SameSite=Lax`، وتدوير إلزامي للمعرّف عند تسجيل الدخول.

**المصادر:** [OWASP XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)، [OWASP File Upload Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html)، [OWASP CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)، [RFC 6265bis — Cookies & SameSite](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis)، [`docs.rs/ammonia`](https://docs.rs/ammonia/)، [`docs.rs/axum`](https://docs.rs/axum/) | **السابق:** [5.3ب معمارية مفاتيح API الإنتاجية ومصفوفة أساليب الوصول الحديثة](03b-api-keys-and-modern-access-methods.md) | **التالي:** [5.5 دليل التحصين المتقدّم للإنتاج في المستوى 5](advanced-hardening.md) | **الدليل:** [دليل المستوى](./README.md)
