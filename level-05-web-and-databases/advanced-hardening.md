# 5.5 دليل التحصين المتقدّم للإنتاج في المستوى 5

يجمع هذا الدليل تفاصيل التحصين الإنتاجي التي استُخلصت من دروس المستوى 5 (`5.1` حتى `5.4`) لتبقى الدروس الأساسية صافية وسريعة القراءة، بينما تجد هنا المعايير العميقة للتشغيل الحقيقي: تجنّب **التغليف المزدوج (`Double-Boxing`)**، وضبط طبقات **`tower`**، وتأطير **`gRPC-Web`**، وحراس واجهات الاستعلام (**`GraphQL`**)، وعقود **`redb`/`sqlx`**، وترميز ما قبل المصادقة (**`PAE`**) ومخازن **`KeyedTtlStore`** وتحصين الجلسات والملفات.

**خريطة الدرس:** خطأ رفض على المكدس (`StackLabel`) ← التغليف المزدوج (`Double-Boxing`) وترتيب طبقات `tower` ← تحصين `gRPC-Web` و`GraphQL` ← عقود `redb` وقيود السمات العليا لمدد الصلاحية (`HRTB`) وترحيلات `Expand-and-Contract` ← تأطير `PAE` والمقارنة ثابتة الزمن ← مثال عملي على التقليم المحدود (`prune_expired`) ← ملحق خريطة المراجع.

## بوابة البدء: خطأ رفض مضمَّن على المكدس بصفر تخصيص (`StackLabel`)

**المشكلة:** تخصيص `String` على الكومة داخل مسار رفض الطلبات غير الموثوقة (مثل ترويسات رموز الويب `JWT` المزوّرة) يحوّل الرفض نفسه إلى وسيلة لتضخيم الذاكرة (**`Memory DoS`**).

**التشبيه:** تخزين ملصق الرفض داخل مصفوفة ثابتة على المكدس يشبه **ختمًا مطاطيًا جاهزًا بحجم بطاقة جيب على مكتب الحارس**: لا يشتري الحارس دفترًا جديدًا لكل متطفّل يطرده عند الباب؛ ويتوقف التشبيه عندما تحتاج إلى تمرير سجل تدقيق طويل للعمليات المصادَق عليها بعد اجتياز البوابة.

```rust
#[derive(Copy, Clone)]
struct StackLabel([u8; 16], usize);
impl StackLabel {
    fn from_trunc(s: &str) -> Self {
        let mut b = [0u8; 16];
        let n = s.floor_char_boundary(s.len().min(16));
        b[..n].copy_from_slice(&s.as_bytes()[..n]);
        Self(b, n)
    }
}
fn main() {
    let lbl = StackLabel::from_trunc("alg:none_attack");
    let s = std::str::from_utf8(&lbl.0[..lbl.1]).unwrap();
    println!("label={s}");
    // label=alg:none_attack
}
```

**ما يحدث خطوة خطوة:**
1. يحجز `StackLabel` مصفوفة ثابتة `[u8; 16]` على المكدس بصفر تخصيص على الكومة ويطبّق `Copy`.
2. يبتر `floor_char_boundary` أي نص طويل عند حدّ `UTF-8` صالح قبل نسخه إلى المصفوفة.
3. تقرأ `std::str::from_utf8(&lbl.0[..lbl.1])` شريحة صالحة للطباعة أو التسجيل دون أي استنساخ إضافي.

---

## 1. التغليف المزدوج (`Double-Boxing`) وترتيب طبقات `tower` (`5.1` و`5.1ب`)

**المشكلة:** تغليف خدمة أو مستقبل غير متزامن داخل `Box<dyn ...>` أكثر من مرة يُضاعف التخصيصات على الكومة في كل طلب، كما أن وضع `TimeoutLayer` داخل `ConcurrencyLimitLayer` يُبقي الطلبات المنتظرة في الطابور بلا مهلة!

**التشبيه:** **التغليف المزدوج (`Double-Boxing`)** يشبه **وضع طرد صغير داخل صندوق كرتوني، ثم وضع ذلك الصندوق داخل صندوق ثانٍ قبل شحنه**: تدفع كلفة تغليفين ومؤشّرين غير مباشرين لكل طلب بلا داعٍ؛ ويتوقف التشبيه عند حدود المسارات الديناميكية الضرورية حيث يكفي صندوق واحد (`BoxCloneService` أو `Pin<Box<dyn Future>>`) لمرة واحدة فقط.

**تعريف `Double-Boxing` من المبادئ الأولى:** في Rust، كل `Box<T>` يخصّص ذاكرة على الكومة ويخزّن مؤشّرًا إليها. عند بناء وسيط `tower::Service` مخصّص يعيد `Pin<Box<dyn Future>>` فوق خدمة داخلية مُغلَّفة بدورها داخل `BoxService`، يتكبّد كل طلب **تخصيصَين منفصلَين على الكومة وقفزتَي مؤشّر (`Pointer Indirection`)**.

لتجنّب ذلك في المسارات الساخنة، عرّف نوع `Future` مخصّصًا (`struct` يحقق `Future`) أو استعمل طبقات `tower`/`tower-http` المبنية مسبقًا بلا تغليف زائد.

**ترتيب طبقات `tower` الإنتاجي (من الخارج إلى الداخل):**
1. **`TraceLayer` / `RequestId`:** خارجيًا لتسجيل كل طلب حتى المرفوض منها.
2. **`TimeoutLayer`:** **خارج** `ConcurrencyLimitLayer` ليُقاس وقت الانتظار في الطابور + وقت التنفيذ معًا.
3. **`LoadShedLayer`:** يرفض فائض الحمل فورًا بـ `503 Service Unavailable` عندما يمتلئ الحدّ بدل تكديس طابور غير محدود.
4. **`ConcurrencyLimitLayer`:** يضبط عدد الطلبات النشطة على مستوى الخادم عبر `ServiceBuilder::new()...service(router)` (وليس داخل `.layer(...)` التي تستنسخ المحدّد لكل مسار في `Axum`).

---

## 2. تحصين `gRPC-Web` و`GraphQL` (`5.1ب` و`5.1ج`)

**المشكلة:** إسقاط فحص التذييلات أو ترويسات مشاركة الموارد عبر الأصول (`CORS`) في `gRPC-Web` يفتح ثغرات حقن ترويسات، وتمرير استعلام `GraphQL` غير مفحوص قبل التنفيذ يسمح بهجمات استنزاف المعالج عبر العمق والتعقيد والمقاطع الدائرية.

**التشبيه:** حارس الاستعلام المسبق يشبه **قارئ تذاكر يفحص وزن الأمتعة عند باب المطار قبل صعود الطائرة**: يوقف الحمولة الزائدة قبل أن تستهلك وقود المحرك؛ ويتوقف التشبيه لأن استعلامات `GraphQL` قد تخبّئ تداخلًا دائريًا عبر `fragment` يتطلب تتبّع رسم التبعيات.

- **تأطير `gRPC-Web` و`CORS` (`5.1ب`):** كل إطار يحمل بايت علامة (`0x00` لبيانات الحمولة أو `0x80` لتذييلات `Trailers`) يليه طول بـ 4 بايتات (`u32` بترتيب `Big-Endian`). تحقّق من صحة أسماء التذييلات وفق أحرف `tchar` وارفض `\r`/`\n`، واكشف `grpc-status` و`grpc-message` في `Access-Control-Expose-Headers` مع رفض `origin: *` عند `credentials: true`.
- **حدود مصادقة `ItemsServer` (`5.1ب`):** لا تسمح بالوصول لخدمات الاستدعاء البعيد `gRPC` الداخلية دون فحص ترويسة المصادقة في `MetadataMap` أو شهادات التوثيق المتبادل (`mTLS`) ورفض الطلب بـ `Status::unauthenticated` قبل بلوغ منطق الأعمال.
- **سقوف `GraphQL` الإنتاجية (`5.1ج`):** فعّل السقوف الأربعة `.limit_depth(8)` و`.limit_complexity(100)` و`.limit_aliases(15)` و`.disable_introspection()` في الإنتاج، واعتمد **الاستعلامات المحفوظة (`Persisted Queries`)** و`DataLoader::with_cache(..., HashMapCache::default())` لكل طلب.
- **المرجع المرافق في المستودع:** افحص [`grpc_web.rs`](../examples/level-05-web-db/src/grpc_web.rs) و[`graphql_guard.rs`](../examples/level-05-web-db/src/graphql_guard.rs).

---

## 3. تحصين قواعد البيانات: `redb` و`HRTB` في `sqlx` وترحيلات `Expand-and-Contract` (`5.2`)

**المشكلة:** خلط جداول `redb` بين أنواع غير متوافقة، أو كسر استعارة الصفوف في `sqlx` (`E0597`)، أو تشغيل ترحيل يحذف عمودًا ما تزال النسخة القديمة من التطبيق تقرؤه يُسقط الإنتاج فورًا.

**التشبيه:** ترحيل **`Expand-and-Contract`** يشبه **بناء جسر جديد بمحاذاة الجسر القديم قبل هدم القديم**: تعبر السيارات على الجسرين معًا أثناء النقل (`Dual-Write`) ثم يُغلق القديم بعد تأكيد الانتقال؛ ويتوقف التشبيه لأن كل تعديل بنية يحتاج أيضًا إلى ضمانات متانة `fsync` قبل تأكيد الالتزام.

- **سلامة الأنواع في `redb` عبر `PhantomData`:** يربط `TableDefinition<'_, K, V>` نوعَي المفتاح والقيمة وقت الترجمة فلا يمكن فتح جدول قيمه `u64` بوصفه `&str` بالخطأ.
- **مقيّد العمر الأعلى رتبة (`HRTB` — *Higher-Ranked Trait Bound* `for<'r>`) في `sqlx`:** عند كتابة دالة عامة تفكّ صفوف `sqlx` (`FromRow<'r, R>`), يعني القيد `for<'r>` أن النوع صالح لأي عمر استعارة `'r` يعيش فيه الصف داخل الحلقة، وإلا يرفض المترجم الشيفرة بـ `E0597`.
- **ترحيلات بلا توقف (`Expand-and-Contract`) ومتانة `fsync`:** أضف العمود الجديد قابلًا لـ `NULL` (`Expand`)، ثم اكتب في القديم والجديد واملأ السابق (`Backfill`)، ثم حوّل القراءة واحذف القديم لاحقًا (`Contract`).

---

## 4. تأطير `PAE` والمقارنة ثابتة الزمن و`KeyedTtlStore` (`5.3` و`5.3ب`)

**المشكلة:** دمج الحقول نصيًا دون حدود صريحة يجعل `("k1", "s")` و`("k", "1s")` يُنتجان التسلسل نفسه، ومقارنة البصمات بـ `==` تسرّب طول البادئة الصحيحة عبر قناة التوقيت، وتخزين مفاتيح API أو إلغاءات `jti` في `HashMap` غير محدود السعة يفتح ثغرة استنزاف ذاكرة (`Memory DoS`).

**التشبيه:** تأطير **`PAE` (`Pre-Authentication Encoding`)** يشبه **خزنة بنكية تكتب عدد الوثائق وطول كل وثيقة على ظرفها المختوم قبل جمعها**: فلا تختلط حدود `"k1" + "s"` مع `"k" + "1s"` أبدًا؛ ويتوقف التشبيه عند المقارنة التشفيرية للبصمات لأن **`std::hint::black_box`** لا يقدّم ضمان ثبات زمن، لذا نعتمد في الإنتاج **`token_primitives::pae_encode`** للتأطير و **`subtle::ConstantTimeEq`** للمقارنة حصرًا.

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

**ما يحدث خطوة خطوة:**
1. تسبق `frame_audit_pair` كل حقل بطوله الصريح (`2:k1|1:s` مقابل `1:k|2:1s`) فيستحيل تصادم الحقول المتجاورة.
2. في البروتوكولات الثنائية (رموز أمنية مستقلة عن المنصة (`PASETO`) ومفاتيح API)، يعمّم `PAE` الفكرة بترميز عدد الحقول وطول كل شريحة بايتات؛ وفي الإنتاج استعمل `token_primitives::pae_encode` مع `subtle::ConstantTimeEq`.

- **تدوير المفاتيح وإلغاء `jti` (`5.3`):** اعتمد إثبات الترويسة أحادي التحليل **`ValidatedJwtHeader`** (`SafeJwtHeader::eddsa()`), وبوابة فحص مسبقة (`Pre-Lookup Gate`), ولقطة بلا أقفال عبر `tokio::sync::watch`, وتحديث `Single-Flight` آمن للإلغاء (`Cancel-Safety`)، واحتفظ بقيد إلغاء `jti` حتى `exp + leeway` (`leeway <= 30s`).
- **تحصين القوالب والملفات والجلسات (`5.4`):** أضف ترويسات `Content-Security-Policy` و`X-Content-Type-Options: nosniff`، واضبط `DefaultBodyLimit` في `Axum` مع مهلتَين لكل جلسة (خمول ومطلقة).

---

## مثال عملي: نافذة التدوير المزدوجة وبوابة السعة (`Dual-Active Window`)

**المشكلة:** كيف تدوّر مفاتيح `API` دون قطع طلبات العملاء النشطين مع منع تضخم مخزن المفاتيح إلى ما لا نهاية (`Memory DoS`)؟

**التشبيه:** الأمر يشبه **تبديل أقفال مبنى مزدحم بوجود بوابتين مفتوحتين مؤقتًا** مع حد أقصى صارم لعدد البطاقات الفعالة داخل السجل؛ ويتوقف التشبيه لأن انتهاء النافذة في البرمجيات يبطل المفتاح القديم لحظيًا بدقة الثانية عبر الساعة النظامية.

عند تدوير مفاتيح API داخل مخزن محدود السعة (`KeyedTtlStore` مع `BlindedKey` و`ZeroizeOnDrop` في [`api_keys.rs`](../examples/level-05-web-db/src/api_keys.rs))، نتحقق أولًا من صلاحية المفتاح داخل نافذة السماح ومن عدم تجاوز سقف السجلات النشطة قبل قبول أي إصدار جديد:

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

**ما يحدث خطوة خطوة:**
1. تفحص `can_admit` بقاء عدد السجلات النشطة دون `max_entries` قبل قبول مفتاح جديد، ما يمنع استنزاف الذاكرة (`Memory DoS`) حتى قبل استدعاء التقليم الدوري للمفاتيح المنتهية.
2. تتحقق `in_rotation_window` من وجودنا داخل فترة التداخل (`new_start <= now < old_exp`) حيث يعمل المفتاح القديم والجديد معًا دون انقطاع للعملاء.
3. يثبت التشغيل قبول الإصدار ضمن السقف واستمرار نافذة التدوير (`admit=true overlap=true`).

### خطأ قريب (Near-Miss): تجاهل سقف المخزن (`Memory DoS`)

انظر ماذا يحدث عند إدراج مفاتيح جديدة دون فحص السقف الأقصى للمخزن؛ يتجاوز المخزن حدّه المسموح مباشرةً:

```rust
// ❌ [runtime] السماح بالإدراج بلا سقف يسمح للمهاجم بتضخيم الذاكرة بلا حدود!
let max_entries = 2usize;
let mut keys = vec!["k01", "k02"];
keys.push("k03"); // تجاوز السقف دون فحص!
assert!(keys.len() <= max_entries, "unbounded store exceeded cap: {}", keys.len());
```

**لماذا يفشل؟** لأن تجاوز `max_entries` دون فحص يُسقط الخادم تحت ضغط الإصدارات؛ الحل هو إرجاع `CapacityExceeded` فور بلوغ السقف.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نجمع السقوف الصفرية التخصيص والأنواع المغلقة في طبقة التحصين؟** لأن معظم هجمات حجب الخدمة وتجاوز المصادقة تستغل المسار «غير الموثوق» قبل بلوغ منطق الأعمال؛ إغلاقها على المكدس وبأنواع Rust يمنع استنزاف الذاكرة والمفاجآت وقت التشغيل.
- **متى يتوقف التحصين داخل التطبيق وحده؟** عند هجمات الحجم الشبكي الضخمة (`L3/L4 DDoS`) أو تسريب مفاتيح الخادم من البيئة؛ هنا تتكامل طبقة التطبيق مع جدار حماية الحافة وخدمة إدارة المفاتيح (`KMS`).

## خطأ شائع

- **الخطأ:** وضع `TimeoutLayer` داخل `ConcurrencyLimitLayer`، أو تخصيص `String` في أخطاء الرفض غير المصادَق، أو استخدام `HashMap` غير محدود السعة لمفاتيح API ورموز `jti`.
- **التصحيح:** ضع `TimeoutLayer` خارج `ConcurrencyLimitLayer` مع `LoadShedLayer`، واستعمل أخطاء `Copy` على المكدس (`StackLabel`)، ومخازن محدودة السعة (`KeyedTtlStore`) مع `ZeroizeOnDrop`.

## توقّع النتيجة

ماذا يطبع البرنامج التالي عند مقارنة ترميز `PAE` لقطعتين متجاورتين بحدود مختلفة؟

```rust
fn pae(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = (parts.len() as u64).to_le_bytes().to_vec();
    for p in parts {
        out.extend_from_slice(&(p.len() as u64).to_le_bytes());
        out.extend_from_slice(p);
    }
    out
}
println!("same={}", pae(&[b"ab", b"c"]) == pae(&[b"a", b"bc"]));
```

<details><summary>تحقق من توقعك</summary>

سيطبع **`same=false`**؛ لأن `PAE` يسبق كل قطعة بطولها الصريح (`2:"ab", 1:"c"` مقابل `1:"a", 2:"bc"`) فيمنع غموض اللصق بالكامل.
</details>

## تحدي

اكتب دالة `try_insert_bounded(keys: &mut Vec<&'static str>, cap: usize, id: &'static str) -> Result<(), &'static str>` ترفض الإدراج بخطأ `"cap"` عند بلوغ السقف `cap`.

<details><summary>الحل المقترح</summary>

```rust
fn try_insert_bounded(
    keys: &mut Vec<&'static str>,
    cap: usize,
    id: &'static str,
) -> Result<(), &'static str> {
    if keys.len() >= cap {
        return Err("cap");
    }
    keys.push(id);
    Ok(())
}
let mut k = vec!["k1"];
assert_eq!(try_insert_bounded(&mut k, 1, "k2"), Err("cap"));
println!("bounded ok");
// bounded ok
```

**شرح خطوةً بخطوة:**
1. تفحص `try_insert_bounded` بلوغ المتجه السقف `cap` فتعيد `Err("cap")` فورًا قبل أي تخصيص إضافي.
2. نختبرها على متجه ممتلئ (`cap = 1`) فنؤكد رفض الإدراج الزائد وطباعة `bounded ok`.

</details>

---

## ملحق: خريطة المراجع والاختبارات في المستودع

- **الحزمة المرجعية المحلولة (`examples/level-05-web-db`):** افحص [`web.rs`](../examples/level-05-web-db/src/web.rs)، و[`rest_patterns.rs`](../examples/level-05-web-db/src/rest_patterns.rs)، و[`grpc_web.rs`](../examples/level-05-web-db/src/grpc_web.rs)، و[`graphql_guard.rs`](../examples/level-05-web-db/src/graphql_guard.rs)، و[`auth.rs`](../examples/level-05-web-db/src/auth.rs)، و[`api_keys.rs`](../examples/level-05-web-db/src/api_keys.rs).
- **مختبر التمارين (`exercises/ex-05-web-db`):** نفّذ `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db` للتحقق من التمارين الـ 12 وتدريبات الأخطاء ومشروع المرحلة `milestone`.

---

- تجنّب `Double-Boxing` في المسارات الساخنة، وضع `TimeoutLayer` خارج `ConcurrencyLimitLayer` مع `LoadShedLayer` على مستوى الخادم كله.
- افحص الحدود قبل التخصيص أو التنفيذ: `tchar`/`CORS` في `gRPC-Web`، وسقوف العمق/التعقيد و`DataLoader::with_cache` في `GraphQL`، وتأطير `PAE` و`subtle::ConstantTimeEq` في المصادقة ومفاتيح API.
- قيّد كل مخزن ذاكرة بسقف صريح (`KeyedTtlStore`) وتقليم دوري (`prune_expired`) وتصفير حتمي للأسرار (`ZeroizeOnDrop`).

**المصادر:** [`docs.rs/tower`](https://docs.rs/tower/)، [`docs.rs/axum`](https://docs.rs/axum/)، [`docs.rs/subtle`](https://docs.rs/subtle/)، [`docs.rs/zeroize`](https://docs.rs/zeroize/)، [OWASP REST Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html)، [PASETO Specification](https://paseto.io/) | **السابق:** [5.4 القوالب ورفع الملفات والجلسات في الويب](04-templates-uploads-and-sessions.md) | **التالي:** [6.1 ثغرات المصادقة والهوية والاستيلاء على الحسابات (`Auth Bypass & ATO`)](../level-06-web-and-application-security/01-authentication-identity-and-ato.md) | **الدليل:** [دليل المستوى](./README.md)
