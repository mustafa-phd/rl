# 5.5 دليل التحصين المتقدّم للإنتاج في المستوى 5

يجمع هذا الدليل تفاصيل التحصين الإنتاجي التي استُخلصت من دروس المستوى 5 (`5.1` حتى `5.4`) لتبقى الدروس الأساسية صافية وسريعة القراءة، بينما تجد هنا المعايير العميقة للتشغيل الحقيقي: تجنّب **التغليف المزدوج (`Double-Boxing`)**، وضبط طبقات **`tower`**، وتأطير **`gRPC-Web`**، وحراس واجهات الاستعلام (**`GraphQL`**)، وعقود **`redb`/`sqlx`**، وترميز ما قبل المصادقة (**`PAE`**) ومخازن **`KeyedTtlStore`** وتحصين الجلسات والملفات.

**خريطة الدرس:** خطأ رفض على المكدس (`StackLabel`) ← التغليف المزدوج وربط طبقات `tower` ← تحصين gRPC-Web وGraphQL ← عقود `redb` وترحيلات التوسيع والتقليص ← ترميز ما قبل المصادقة وتحصين الجلسات (`session-primitives`) ← مثال اللقطة المحدودة (`build_bounded_snapshot`) ونافذة التدوير (`can_admit` و`in_rotation_window`) ← ملحق المراجع.

## بوابة البدء: خطأ رفض مضمَّن على المكدس بصفر تخصيص (`StackLabel`)

تخصيص `String` على الكومة داخل مسار رفض الطلبات غير الموثوقة (مثل ترويسات رموز الويب `JWT` المزوّرة) يحوّل الرفض نفسه إلى وسيلة لتضخيم الذاكرة (**`Memory DoS`**).

يعمل تخزين ملصق الرفض داخل مصفوفة ثابتة على المكدس كختم مطاطي جاهز بحجم بطاقة جيب على مكتب الحارس: لا يشتري الحارس دفترًا جديدًا لكل متطفّل يطرده عند الباب. أما بعد اجتياز البوابة للعمليات المصادَق عليها، فيمكن تمرير سجل تدقيق أطول بحسب الحاجة.

```rust
#[derive(Copy, Clone)]
struct StackLabel {
    bytes: [u8; 16],
    len: usize,
}

impl StackLabel {
    fn from_trunc(text: &str) -> Self {
        let mut bytes = [0u8; 16];
        let len = text.floor_char_boundary(text.len().min(bytes.len()));
        bytes[..len].copy_from_slice(&text.as_bytes()[..len]);
        Self { bytes, len }
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[..self.len]).expect("truncated at UTF-8 char boundary")
    }
}

fn main() {
    let label = StackLabel::from_trunc("alg:none_attack");
    println!("label={}", label.as_str());
    // label=alg:none_attack
}
```

يحفظ `StackLabel` النص داخل مصفوفة ثابتة `bytes: [u8; 16]` على المكدس بصفر تخصيص على الكومة، ويضمن `floor_char_boundary` البتر عند حدّ `UTF-8` صالح دائمًا فتنجح `as_str()` عبر `std::str::from_utf8` دون ذعر أو استنساخ.

---

## 1. التغليف المزدوج (`Double-Boxing`) وربط طبقات `tower` (`5.1` و`5.1ب`)

تغليف خدمة أو مستقبل غير متزامن داخل `Box<dyn ...>` أكثر من مرة يضاعف التخصيصات على الكومة في كل طلب، كما أن إهمال ترتيب طبقات المهلة والتزامن في `tower` يترك الطلبات معلّقة في طابور بلا مهلة.

يشبه **التغليف المزدوج (`Double-Boxing`)** وضع طرد صغير داخل صندوق كرتوني ثم وضع ذلك الصندوق داخل صندوق ثانٍ قبل شحنه، فتدفع كلفة تغليفين ومؤشّرين غير مباشرين لكل طلب بلا داعٍ. وعند حدود المسارات الديناميكية الضرورية يكفي صندوق واحد (`BoxCloneService` أو `Pin<Box<dyn Future>>`) لمرة واحدة فقط.

**تعريف `Double-Boxing` من المبادئ الأولى:** في Rust، كل `Box<T>` يخصّص ذاكرة على الكومة ويخزّن مؤشّرًا إليها. عند بناء وسيط `tower::Service` مخصّص يعيد `Pin<Box<dyn Future>>` فوق خدمة داخلية مُغلَّفة بدورها داخل `BoxService`، يتكبّد كل طلب **تخصيصَين منفصلَين على الكومة وقفزتَي مؤشّر (`Pointer Indirection`)**.

لتجنّب ذلك في المسارات الساخنة، عرّف نوع `Future` مخصّصًا (`struct` يحقق `Future`) أو استعمل طبقات `tower`/`tower-http` المبنية مسبقًا بلا تغليف زائد.

أما شرح آلية `Timeout::poll_ready` ودور `BufferLayer` من المبادئ الأولى فيمتلكه [الدرس 5.1ب](01b-grpc-tonic-and-tower-middleware.md).

وفي التنفيذ المرجعي [`examples/level-05-web-db/src/web.rs`](../examples/level-05-web-db/src/web.rs) يُطبَّق الترتيب المعتمد عبر `TimeoutLayer -> BufferLayer -> ConcurrencyLimitLayer` للانتظار المحدود بمهلة، أو `LoadShedLayer -> ConcurrencyLimitLayer -> TimeoutLayer` للإسقاط الفوري برمز `503`.

---

## 2. تحصين `gRPC-Web` و`GraphQL` (`5.1ب` و`5.1ج`)

إسقاط فحص التذييلات أو ترويسات مشاركة الموارد عبر الأصول (`CORS`) في `gRPC-Web` يفتح ثغرات حقن ترويسات، وتمرير استعلام `GraphQL` غير مفحوص قبل التنفيذ يسمح بهجمات استنزاف المعالج عبر العمق والتعقيد والمقاطع الدائرية.

يعمل حارس الاستعلام المسبق كقارئ تذاكر يفحص وزن الأمتعة عند باب المطار قبل صعود الطائرة فيوقف الحمولة الزائدة قبل أن تستهلك وقود المحرك؛ وفوق فحص الوزن يحتاج `GraphQL` أيضًا إلى تتبّع رسم التبعيات لكشف التداخل الدائري عبر `fragment`.

- **تأطير `gRPC-Web` (`5.1ب`):** يبدأ كل إطار ببايت علامة (`0x00` للحمولة أو `0x80` لتذييلات `Trailers`) يليه طول من 4 بايتات (`u32` بترتيب `Big-Endian`)، مع التحقق من أسماء التذييلات وفق `tchar` ورفض `\r` و`\n`.
- **ترويسات `CORS` مع `gRPC-Web`:** اكشف `grpc-status` و`grpc-message` داخل `Access-Control-Expose-Headers` وارفض `origin: *` عند تفعيل `credentials: true`.
- **حدود مصادقة خادم العناصر (`5.1ب`):** لا تسمح بالوصول لخدمات الاستدعاء البعيد (`gRPC`) الداخلية دون فحص ترويسة المصادقة في `MetadataMap` أو شهادات التوثيق المتبادل (`mTLS`) ورفض الطلب بـ `Status::unauthenticated` قبل بلوغ منطق الأعمال.
- **سقوف `GraphQL` الإنتاجية (`5.1ج`):** فعّل السقوف الأربعة `.limit_depth(8)` و`.limit_complexity(100)` و`.limit_aliases(15)` و`.disable_introspection()` في الإنتاج، واعتمد **الاستعلامات المحفوظة (`Persisted Queries`)** و`DataLoader::with_cache(..., HashMapCache::default())` لكل طلب.
- **المرجع المرافق في المستودع:** افحص [`grpc.rs`](../examples/level-05-web-db/src/grpc.rs) (`ItemsServer`) و[`grpc_web.rs`](../examples/level-05-web-db/src/grpc_web.rs) و[`graphql_guard.rs`](../examples/level-05-web-db/src/graphql_guard.rs).

---

## 3. تحصين قواعد البيانات: `redb` وقيود السمات العليا لمدد الصلاحية (`HRTB`) في `sqlx` وترحيلات `Expand-and-Contract` (`5.2`)

خلط جداول `redb` بين أنواع غير متوافقة، أو كسر استعارة الصفوف في `sqlx` (`E0597`)، أو تشغيل ترحيل يحذف عمودًا ما تزال النسخة القديمة من التطبيق تقرؤه يُسقط الإنتاج فورًا.

يعمل ترحيل **`Expand-and-Contract`** كبناء جسر جديد بمحاذاة الجسر القديم قبل هدم القديم: تعبر السيارات على الجسرين معًا أثناء النقل (`Dual-Write`) ثم يُغلق القديم بعد تأكيد الانتقال، مع الحفاظ على ضمانات متانة `fsync` قبل تأكيد أي التزام.

- **سلامة الأنواع في `redb` عبر `PhantomData`:** يربط `TableDefinition<'_, K, V>` نوعَي المفتاح والقيمة وقت الترجمة فلا يمكن فتح جدول قيمه `u64` بوصفه `&str` بالخطأ.
- **مقيّد العمر الأعلى رتبة (`HRTB` — *Higher-Ranked Trait Bound* `for<'r>`) في `sqlx`:** عند كتابة دالة عامة تفكّ صفوف `sqlx` (`FromRow<'r, R>`), يعني القيد `for<'r>` أن النوع صالح لأي عمر استعارة `'r` يعيش فيه الصف داخل الحلقة، وإلا يرفض المترجم الشيفرة بـ `E0597`.
- **ترحيلات بلا توقف (`Expand-and-Contract`) ومتانة `fsync`:** أضف العمود الجديد قابلًا لـ `NULL` (`Expand`)، ثم اكتب في القديم والجديد واملأ السابق (`Backfill`)، ثم حوّل القراءة واحذف القديم لاحقًا (`Contract`).

---

## 4. تأطير `PAE` والمقارنة ثابتة الزمن و`KeyedTtlStore` (`5.3` و`5.3ب`)

دمج الحقول نصيًا دون حدود صريحة يجعل `("k1", "s")` و`("k", "1s")` يُنتجان التسلسل نفسه، ومقارنة البصمات بـ `==` تسرّب طول البادئة الصحيحة عبر قناة التوقيت، وتخزين مفاتيح API أو إلغاءات `jti` في `HashMap` غير محدود السعة يفتح ثغرة استنزاف ذاكرة (`Memory DoS`).

يعمل تأطير **`PAE` (`Pre-Authentication Encoding`)** كخزنة بنكية تكتب عدد الوثائق وطول كل وثيقة على ظرفها المختوم قبل جمعها، فلا تختلط حدود `"k1" + "s"` مع `"k" + "1s"` أبدًا. أما مقارنة البصمات فتتطلب أكثر من التأطير، لأن `std::hint::black_box` لا يقدّم ضمان ثبات زمن، لذا نعتمد `token_primitives::pae_encode` للتأطير و`subtle::ConstantTimeEq` للمقارنة حصرًا.

المثال التالي يوضّح مبدأ التأطير الصريح ببطاقة طول مسبقة على زوجَي نطاق ومعرّف (`scope`, `id`)، مع إثبات عدم تصادم الحدود:

```rust
fn frame_audit_pair(scope: &str, id: &str) -> String {
    format!("{}:{scope}|{}:{id}", scope.len(), id.len())
}
let left = frame_audit_pair("k1", "s");
let right = frame_audit_pair("k", "1s");
println!("distinct={} left={left} right={right}", left != right);
// distinct=true left=2:k1|1:s right=1:k|2:1s
```

سبق كل حقل بطوله الصريح (`2:k1|1:s` مقابل `1:k|2:1s`) يلغي أي تصادم حدود بين الحقول المتجاورة؛ وفي البروتوكولات الثنائية (رموز أمنية مستقلة عن المنصة (`PASETO`) ومفاتيح API) يعمّم `PAE` المبدأ نفسه، لذا استعمل في الإنتاج `token_primitives::pae_encode` مع `subtle::ConstantTimeEq`.

- **تدوير المفاتيح المقيّد بالسعة وإلغاء `jti` (`5.3`):** عند تحديث مجموعة مفاتيح الويب العامة بصيغة JSON (`JWKS`)، افحص `entries.len() > max_keys` قبل `HashMap::with_capacity` لمنع نفاد الذاكرة (OOM)، وارفض التضخم بـ `JwksError::TooManyKeys` دون مسح اللقطة السابقة في [`auth/jwks.rs`](../examples/level-05-web-db/src/auth/jwks.rs) و[`auth_tokens_jwks.rs`](../exercises/ex-05-web-db/src/auth_tokens_jwks.rs)، مع `ValidatedJwtHeader` وإلغاء `jti` حتى `exp + leeway` (`leeway <= 30s`).
- **تحصين القوالب والملفات والجلسات (`5.4`):** أضف ترويسات `Content-Security-Policy` و`X-Content-Type-Options: nosniff`، واضبط `DefaultBodyLimit` في `Axum` مع مهلتَين لكل جلسة (خمول ومطلقة).

---

## 5. تحصين الجلسات وفصل التعمية خارج القفل (`session-primitives`) (`5.4`)

يوضّح `HashMap<String, String>` في [الدرس 5.4](04-templates-uploads-and-sessions.md) فكرة تدوير الجلسة بوضوح، لكنه يترك فجوات حرجة في الإنتاج: تخزين رموز الجلسة الخام في الذاكرة يفضحها عند تفريغ الذاكرة، وغياب سقف السعة ومدة الصلاحية (`TTL`) يفتح باب استنزاف الذاكرة، وتراجع ساعة النظام (`NTP`) قد يُحيي جلسة منتهية.

الأخطر تحت الضغط المتزامن هو **تزاحم الأقفال (`Lock Contention`)**: تخيّل موظف خزينة يغلق الباب على الجميع ثم يبدأ داخلها بحساب رمز مصادقة الرسالة المعتمد على التجزئة (`HMAC`) لكل زائر، حتى مع البطاقات المزوّرة! حين يعمل `HMAC-SHA256` **داخل** `RwLock<BlindedSessionRegistry>`، يتعطّل القارئون والكاتبون بانتظار عمل تشفيري لا يحتاج القفل.

الحل المعماري النظيف هو **فصل معمّي المفاتيح غير القابل للتعديل (`KeyBlinder`) خارج القفل**: تحسب كل مهمة خيطية البصمة المُعمّاة `BlindedKey` على المكدس **قبل** لمس `RwLock` (بصفر تخصيصات كومة وبالتوازي الكامل بين كل الأنوية)، ثم تدخل القفل لأقصر زمن ممكن لإجراء بحث واحد `O(1)` أو تدوير ذرّي داخل قفل كتابة واحد، بينما تتشارك الاستجابات معرّف الجلسة عبر `Arc<SecretString>` مُخصَّص مرة واحدة عند إنشاء الجلسة.

توحّد مساحة العمل هذه الطبقة في [`examples/session-primitives/src/lib.rs`](../examples/session-primitives/src/lib.rs) تحت `#![forbid(unsafe_code)]` لتشترك فيها `level-05-web-db` و`level-06-web-security` و`graphql-guard-primitives` ومشروع `mini-cms` عبر حدّ أمني واحد مختوم:
- **التحقّق القياسي من `Set-Cookie` ([`cookie.rs`](../examples/session-primitives/src/cookie.rs)):** تفحص `CookieValue` و`format_set_cookie_header` و`format_clear_cookie_header` قواعد `RFC 6265` وبادئتَي `__Host-` و`__Secure-` للإصدار والمسح (`Max-Age=0`)؛ وتفوّض إليها [`sessions.rs`](../examples/level-05-web-db/src/sessions.rs) و[`capstones/mini-cms-reference/src/auth.rs`](../capstones/mini-cms-reference/src/auth.rs).
- **فصل `KeyBlinder` خارج القفل ([`registry.rs`](../examples/session-primitives/src/registry.rs) — `BlindedSessionRegistry`):** يوفّر `try_split_with_capacity` لفصل `(KeyBlinder<D>, BlindedSessionRegistry<D, C>)` مع واجهات `*_blinded` (`register_blinded` و`rotate_blinded` و`verify_blinded` و`verify_status_blinded` و`revoke_blinded`) دون تشغيل التشفير داخل القفل.
- **التمريرة الأحادية والذاكرة الآمنة ([`registry.rs`](../examples/session-primitives/src/registry.rs)):** ينفّذ `verify_status` تعمية واحدة وبحثًا واحدًا، وتنفّذ `rotate_with_ttl` عمليتَي تعمية على الأكثر، مع علامة مائية زمنية رتيبة وحجب `Debug` وتصفير عند الإسقاط (`ZeroizeOnDrop`).
- **المُصدِر والمدقّق ومحوّل الجلسات المختوم ([`adapter.rs`](../examples/session-primitives/src/adapter.rs) — `SessionAuthIssuer` و`SessionVerifier` و`SessionAdapter`):** يغلق نمط السمة المختومة (`mod sealed`) باب تزوير مدقّق جلسات خارجي وقت الترجمة دون تكرار التغليف عبر الحزم.

ولأن `KeyBlinder` و`MonotonicKeyedTtlStore` يسحبان مفتاح تعمية عشوائيًا بـ `256-bit` من مولّد أرقام عشوائية آمن تشفيريًا (`CSPRNG`) في نظام التشغيل عند البناء، تبقى تهيئة مخزن الجلسات قابلة للفشل حصريًا عبر `try_new` و`try_with_capacity` لإرجاع `Err(RngUnavailable)` بفشل مغلق كما في [`ServerSessionStore::try_new`](../exercises/ex-05-web-db/src/web_forms.rs) و`BlindedSessionRegistry::try_split_with_capacity`.

---

## مثال عملي: فحص السقف المسبق قبل `HashMap::with_capacity` وحفظ اللقطة السابقة

عند تحديث خريطة مفاتيح `JWKS` من مصدر خارجي، يجب أن نمنع أي حمولة متضخمة من إطلاق تخصيص ذاكرة جامح (`OOM DoS`) أو مسح المفاتيح الصالحة العاملة حاليًا.

يشبه ذلك فحص عدد الركاب على البوابة قبل حجز حافلة جديدة: إذا تجاوز العدد السعة القصوى تُغلق البوابة فورًا (`TooManyKeys`) دون استئجار حافلة عملاقة ودون إنزال الركاب الموجودين أصلًا في الحافلة العاملة.

عند تحديث لقطة المفاتيح، نتحقق من `entries.len() > max_keys` **قبل** `HashMap::with_capacity(entries.len())`، ثم نبني الخريطة الجديدة في متغير محلي ولا نستبدل اللقطة النشطة إلا بعد نجاح البناء كاملًا:

```rust
use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefreshError {
    EmptySet,
    TooManyKeys { actual: usize, max: usize },
}

fn build_bounded_snapshot<'a>(
    entries: &[(&'a str, &'a str)],
    max_keys: usize,
) -> Result<HashMap<&'a str, &'a str>, RefreshError> {
    if entries.len() > max_keys {
        return Err(RefreshError::TooManyKeys { actual: entries.len(), max: max_keys });
    }
    if entries.is_empty() {
        return Err(RefreshError::EmptySet);
    }
    let mut next = HashMap::with_capacity(entries.len());
    for &(kid, alg) in entries {
        next.insert(kid, alg);
    }
    Ok(next)
}

let mut active = build_bounded_snapshot(&[("k1", "EdDSA")], 2).unwrap();
let oversized = [("k1", "EdDSA"), ("k2", "EdDSA"), ("k3", "EdDSA")];
assert_eq!(
    build_bounded_snapshot(&oversized, 2),
    Err(RefreshError::TooManyKeys { actual: 3, max: 2 })
);
// تبقى اللقطة السابقة سليمة ولم تُمسّ عند فشل التحديث
assert_eq!(active.get("k1"), Some(&"EdDSA"));
active = build_bounded_snapshot(&[("k1", "EdDSA"), ("k2", "EdDSA")], 2).unwrap();
println!("active_keys={}", active.len());
// active_keys=2
```

تقديم شرط `entries.len() > max_keys` على `HashMap::with_capacity` يمنع أي تخصيص كومة للحمولات المتضخمة ويعيد خطأ `Copy` مضمَّنًا على المكدس، بينما يضمن بناء `next` محليًا قبل الاستبدال بقاء اللقطة الصالحة (`active`) عاملةً دون انقطاع — وهو المبدأ نفسه المطبَّق في [`JwksVerifier`](../examples/level-05-web-db/src/auth/jwks.rs) و[`api_keys.rs`](../examples/level-05-web-db/src/api_keys.rs).

وبالمثل، عند تدوير مفاتيح `API` داخل نافذة التدوير المزدوجة (`KeyedTtlStore` في [`api_keys.rs`](../examples/level-05-web-db/src/api_keys.rs))، نجمع بين بوابة السعة (`can_admit`) ونافذة الصلاحية (`in_rotation_window`) قبل إصدار أي مفتاح جديد:

```rust
fn can_admit(active_count: usize, max_entries: usize) -> bool {
    active_count < max_entries
}
fn in_rotation_window(now: u64, old_exp: u64, new_start: u64) -> bool {
    now >= new_start && now < old_exp
}
let admit = can_admit(1, 2);
let overlap = in_rotation_window(1500, 1800, 1200);
println!("admit={admit} overlap={overlap}");
// admit=true overlap=true
```

الجمع بين `can_admit` (قبل أي إدراج لمنع نفاد الذاكرة) و`in_rotation_window` (`new_start <= now < old_exp`) يضمن استمرارية التدوير دون انقطاع العملاء ودون السماح بتضخم المخزن.

### خطأ قريب (Near-Miss): التخصيص بـ `with_capacity(entries.len())` قبل فحص السقف

انظر ماذا يحدث عند تمرير طول مدخل غير موثوق إلى `HashMap::with_capacity` أو إدراج عناصر دون فحص السقف مسبقًا؛ يتجاوز المخزن حدّه المسموح مباشرةً:

```rust
// ❌ [runtime] التخصيص أو الإدراج دون فحص السقف مسبقًا يفتح باب استنزاف الذاكرة!
let max_keys = 2usize;
let incoming = ["k01", "k02", "k03"];
let mut keys = Vec::with_capacity(incoming.len());
keys.extend_from_slice(&incoming); // خصّص وأدرج قبل التحقق من السقف!
assert!(keys.len() <= max_keys, "unbounded store exceeded cap: {}", keys.len());
```

**لماذا يفشل؟** لأن التحقق بعد التخصيص متأخر جدًا إذا أرسل المهاجم ملايين العناصر؛ الحل هو إرجاع `TooManyKeys` أو `CapacityExceeded` **قبل** أي `with_capacity` أو `insert`.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نجمع السقوف الصفرية التخصيص والأنواع المغلقة في طبقة التحصين؟** لأن معظم هجمات حجب الخدمة وتجاوز المصادقة تستغل المسار «غير الموثوق» قبل بلوغ منطق الأعمال؛ إغلاقها على المكدس وبأنواع Rust يمنع استنزاف الذاكرة والمفاجآت وقت التشغيل.
- **متى يتوقف التحصين داخل التطبيق وحده؟** عند هجمات الحجم الشبكي الضخمة (`L3/L4 DDoS`) أو تسريب مفاتيح الخادم من البيئة؛ هنا تتكامل طبقة التطبيق مع جدار حماية الحافة وخدمة إدارة المفاتيح (`KMS`).

## خطأ شائع

- **الخطأ:** وضع `TimeoutLayer` مباشرةً خارج `ConcurrencyLimitLayer` دون `BufferLayer` مع افتراض أنه يحدّ زمن انتظار التصريح في `poll_ready`، أو تخصيص `String` في أخطاء الرفض غير المصادَق، أو استخدام `HashMap` غير محدود السعة لمفاتيح API ورموز `jti`.
- **التصحيح:** اعتمد `TimeoutLayer -> BufferLayer -> ConcurrencyLimitLayer` لتحديد مهلة الصف، أو `LoadShedLayer -> ConcurrencyLimitLayer -> TimeoutLayer` للإسقاط الفوري برمز `503`، مع أخطاء `Copy` على المكدس (`StackLabel`) ومخازن محدودة السعة (`KeyedTtlStore`) مع `ZeroizeOnDrop`.

## توقّع النتيجة

ماذا يطبع البرنامج التالي عند مقارنة ترميز `PAE` لقطعتين متجاورتين بحدود مختلفة؟

```rust
fn pae(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = (parts.len() as u64).to_le_bytes().to_vec();
    for part in parts {
        out.extend_from_slice(&(part.len() as u64).to_le_bytes());
        out.extend_from_slice(part);
    }
    out
}
println!("same={}", pae(&[b"ab", b"c"]) == pae(&[b"a", b"bc"]));
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`same=false`**؛ لأن `PAE` يسبق كل قطعة بطولها الصريح (`2:"ab", 1:"c"` مقابل `1:"a", 2:"bc"`) فيمنع غموض اللصق بالكامل.

</details>

## تحدي

اكتب تعداد الخطأ `BoundedInsertError` ودالة `try_insert_bounded(keys: &mut Vec<&'static str>, capacity: usize, key_id: &'static str) -> Result<(), BoundedInsertError>` التي ترفض الإدراج بـ `BoundedInsertError::CapacityExceeded` عند بلوغ السقف `capacity`.

<details><summary>الحل المقترح</summary>

```rust
#[derive(Debug, PartialEq, Eq)]
enum BoundedInsertError {
    CapacityExceeded,
}

fn try_insert_bounded(
    keys: &mut Vec<&'static str>,
    capacity: usize,
    key_id: &'static str,
) -> Result<(), BoundedInsertError> {
    if keys.len() >= capacity {
        return Err(BoundedInsertError::CapacityExceeded);
    }
    keys.push(key_id);
    Ok(())
}

let mut keys = vec!["k1"];
assert_eq!(
    try_insert_bounded(&mut keys, 1, "k2"),
    Err(BoundedInsertError::CapacityExceeded)
);
println!("bounded ok");
// bounded ok
```

فحص `keys.len() >= capacity` قبل `keys.push` يفرض سقف الذاكرة حتميًا ويرفض أي إدراج زائد بخطأ صريح `BoundedInsertError::CapacityExceeded` دون تخصيص إضافي.

</details>

---

## ملحق: خريطة المراجع والاختبارات في المستودع

- **الحزمة المرجعية المحلولة (`examples/level-05-web-db`):** افحص [`web.rs`](../examples/level-05-web-db/src/web.rs)، و[`rest_patterns.rs`](../examples/level-05-web-db/src/rest_patterns.rs)، و[`grpc_web.rs`](../examples/level-05-web-db/src/grpc_web.rs)، و[`graphql_guard.rs`](../examples/level-05-web-db/src/graphql_guard.rs)، و[`auth.rs`](../examples/level-05-web-db/src/auth.rs)، و[`api_keys.rs`](../examples/level-05-web-db/src/api_keys.rs).
- **مختبر التمارين (`exercises/ex-05-web-db`):** نفّذ `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db` للتحقق من التمارين الاثني عشر (12 تمرينًا) وتدريبات الأخطاء ومشروع المرحلة `milestone`.

---

- تجنّب `Double-Boxing` في المسارات الساخنة، وطبّق على مستوى الخادم كله إما `TimeoutLayer -> BufferLayer -> ConcurrencyLimitLayer` لصفّ محدود بمهلة أو `LoadShedLayer -> ConcurrencyLimitLayer -> TimeoutLayer` للإسقاط الفوري برمز `503`.
- افحص الحدود قبل التخصيص أو التنفيذ: `tchar`/`CORS` في `gRPC-Web`، وسقوف العمق/التعقيد و`DataLoader::with_cache` في `GraphQL`، وتأطير `PAE` و`subtle::ConstantTimeEq` في المصادقة ومفاتيح API.
- قيّد كل مخزن ذاكرة بسقف صريح (`KeyedTtlStore`) وفحص السقف قبل التخصيص (`build_bounded_snapshot`) وبوابات نافذة التدوير (`can_admit` و`in_rotation_window`) وتصفير حتمي للأسرار (`ZeroizeOnDrop`).

**المصادر:** [`docs.rs/tower`](https://docs.rs/tower/)، [`docs.rs/axum`](https://docs.rs/axum/)، [`docs.rs/subtle`](https://docs.rs/subtle/)، [`docs.rs/zeroize`](https://docs.rs/zeroize/)، [OWASP REST Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html)، [PASETO Specification](https://paseto.io/) | **السابق:** [5.4 القوالب ورفع الملفات والجلسات في الويب](04-templates-uploads-and-sessions.md) | **التالي:** [6.1 ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass & ATO`)](../level-06-web-and-application-security/01-authentication-identity-and-ato.md) | **الدليل:** [دليل المستوى](./README.md)
