# التمرين 3: مراجعة الشيفرة بمستوى Principal (`Principal-Level Code Review`)

**مراجعة الشيفرة بمستوى `Principal` لا تُضيّع الوقت في تفضيلات التسمية والتنسيق (التي يتولاها `rustfmt` و`clippy`)، بل تتركز على أربعة أسئلة حاسمة: هل الكود سليم منطقيًا (`Sound`)؟ هل يصمد تحت التزامن؟ هل يغلق حدود الأمن؟ وهل يسهل تشخيصه في الإنتاج؟**

> **خريطة الدرس:** نبدأ بتصنيف ملاحظات المراجعة (`Blocker` / `Major` / `Suggestion` / `Question`)، ثم نراجع ثلاثة طلبات دمج واقعية تغطي السلامة المنطقية لـ `unsafe`، وترتيب الأقفال ضد الجمود، وعزل المستأجرين والأمن، ونختم بمعيار التقييم والتحدي.

---

## قالب تعليق المراجعة

صنّف كل ملاحظة بوضوح حتى يعرف المؤلف ما يمنع الدمج وما هو مجرد تحسين اختياري:

- **`[Blocker]`:** ثغرة أمنية، سلوك غير معرَّف (`UB`)، جمود تزامن (`Deadlock`)، أو فقدان بيانات — يمنع الدمج.
- **`[Major]`:** خلل في معالجة الأخطاء، غياب حدود موارد (`DoS`)، أو انتهاك ثابت نطاق — يجب حله أو فتح تذكرة موثّقة.
- **`[Suggestion]`:** تبسيط بنية أو تحسين قابلية الصيانة — غير مانع للدمج.
- **`[Question]`:** استيضاح افتراض أو قيد غير ظاهر في الشيفرة.

---

## مثال عملي

### طلب الدمج #1: السلامة المنطقية و`unsafe` (`Soundness`)

أضاف زميل دالة مساعدة للحصول على مرجعين قابلين للتعديل لعنصرين داخل شريحة (`slice`). الشيفرة تُصرَّف وتجتاز اختبارًا يمرّر `a = 0, b = 2`:

```rust,lib
pub fn get_two_mut<T>(slice: &mut [T], a: usize, b: usize) -> Option<(&mut T, &mut T)> {
    if a >= slice.len() || b >= slice.len() {
        return None;
    }
    let ptr = slice.as_mut_ptr();
    // SAFETY: indices were checked against slice.len() above.
    unsafe {
        Some((&mut *ptr.add(a), &mut *ptr.add(b)))
    }
}
```

**المراجعة المرجعية (`PR #1`):**
- **`[Blocker]` سلوك غير معرَّف (`UB`) عند `a == b`:** استدعاء `get_two_mut(s, 1, 1)` يُعيد مرجعين حصريين (`&mut T`) لنفس عنوان الذاكرة، وهو انتهاك مباشر لقواعد الترادف (`Aliasing`).
- **`[Major]` عدم الحاجة إلى `unsafe`:** توفّر المكتبة القياسية `slice::get_disjoint_mut([a, b])` (أو `split_at_mut`) التي تفحص التباين والحدود بأمان تام، مع وجوب اختبار أي `unsafe` بـ `cargo miri test`.

### خطأ قريب: طلب الدمج #2 — التزامن وترتيب الأقفال (`Concurrency & Deadlock`)

خدمة تحويل رصيد داخلية تستخدم `Mutex<u64>` لكل حساب وتجتاز الاختبارات الأحادية:

```rust,lib
use std::sync::Mutex;
pub struct Account {
    pub id: u64,
    pub balance: Mutex<u64>,
}
pub fn transfer(from: &Account, to: &Account, amount: u64) -> Result<(), &'static str> {
    let mut src = from.balance.lock().map_err(|_| "poisoned")?;
    let mut dst = to.balance.lock().map_err(|_| "poisoned")?;
    if *src < amount { return Err("insufficient funds"); }
    *src -= amount;
    *dst += amount;
    Ok(())
}
```

**المراجعة المرجعية (`PR #2`):**
- **`[Blocker]` جمود تزامن (`AB-BA Deadlock`) والتحويل للنفس (`Self-Deadlock`):** استدعاء `transfer(A, B, 10)` و`transfer(B, A, 5)` متزامنين يجمّد الخيطين، وكذلك `transfer(A, A, 10)`. الحل: رفض `from.id == to.id` ثم القفل بترتيب حتمي (`min(id)` أولًا).
- **`[Blocker]` فيضان الجمع (`Integer Overflow`):** `*dst += amount` يسبب ذعرًا في Debug والتفافًا صامتًا في Release؛ استخدم `checked_add` قبل الخصم من المصدر.

---

## طلب الدمج #3: الأمن وحدود المستأجرين (`Security & Authorization`)

نقطة نهاية داخلية تقرأ مستندًا حساسًا بعد التحقق من رمز API ثابت ومعرّف المستند:

```rust,lib
pub struct Document {
    pub id: u64,
    pub tenant_id: u64,
    pub body: String,
}
#[derive(Debug, PartialEq, Eq)]
pub enum AccessError { InvalidToken, NotFound }

pub fn fetch_document<'a>(
    _actor_tenant_id: u64, actor_token: &str, expected_token: &str, docs: &'a [Document], doc_id: u64,
) -> Result<&'a str, AccessError> {
    if actor_token != expected_token { return Err(AccessError::InvalidToken); }
    let doc = docs.iter().find(|d| d.id == doc_id).ok_or(AccessError::NotFound)?;
    Ok(doc.body.as_str())
}
```

**المراجعة المرجعية (`PR #3`):**
- **`[Blocker]` ثغرة `IDOR`/`BOLA` (غياب عزل المستأجرين):** الدالة تبحث عن `doc_id` دون التحقق من `d.tenant_id == actor_tenant_id`، ما يسمح بقراءة مستندات مستأجر آخر. الحل: دمج `d.tenant_id == actor_tenant_id` داخل الاستعلام وإرجاع `NotFound` في الحالتين.
- **`[Blocker]` كسر حدود الثقة بتمرير `expected_token: &str` من المستدعي:** قبول الرمز المتوقَّع كوسيط نصي خام من المستدعي ينقل حقيقة المصادقة إلى جهة الاستدعاء ويسمح بتمرير قيمة مزيَّفة أو فارغة أو خلط الأسرار عبر الطبقات. الحل: تغليف السر المرجعي داخل حالة موثوقة على الخادم (أو أداة تحقق مختومة `Verifier`) لا يستطيع المستدعي تزويرها.
- **`[Major]` مقارنة سر غير ثابتة الزمن (`Timing Side-Channel`):** `!=` على النصوص تتوقف عند أول بايت مختلف؛ استخدم مقارنة ثابتة الزمن على بصمات رمز مصادقة الرسالة المعتمد على التجزئة (`HMAC`) أو `SHA-256`.

---

## معيار التقييم (`Evaluation Rubric`)

| المعيار | ضعيف (`Weak`) | جيّد (`Solid`) | بمستوى Principal (`Principal`) |
| --- | --- | --- | --- |
| **اكتشاف العيوب الحرجة** | يركّز على التسمية ويفوته `UB` أو `Deadlock` | يلتقط العيب الرئيسي في كل طلب دمج | يلتقط العيوب الأساسية والحدية (مثل `a == b` و`Self-Deadlock` و`Overflow`) |
| **جودة التعليق** | «هذا خطأ، أصلحه» دون تفسير | يشرح لماذا يفشل الكود ويقترح تعديلًا | يربط العيب بسيناريو فشل ملموس + يقترح تصميمًا يمنع تكرار الفئة كلها |
| **ترتيب الأولويات** | يخلط بين الملاحظات الشكلية والحرجة | يفرّق بين ما يمنع الدمج وما هو تحسين | يصنّف بوضوح (`Blocker`/`Major`/`Suggestion`) ويقترح اختبارًا يمنع الارتداد |

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا تعمل المراجعة المصنَّفة حسب الخطورة؟** لأنها تحوّل المراجعة من جدل شخصي حول الأسلوب إلى خط دفاع منهجي ضد `UB` والجمود وثغرات الأمن.
- **متى تتوقف؟** عندما يحاول المراجع تعويض غياب الأدوات الآلية (`clippy`، `Miri`، اختبارات التزامن) بالعين المجردة؛ اجعل الآلة تلتقط التنسيق والقواعد المتكررة وركّز جهد الإنسان على الثوابت المعمارية.

## خطأ شائع

> **الخطأ:** الاكتفاء بتعليق «هذا خطأ، أصلحه» أو مراجعة السطر المعدَّل بمعزل عن الحالات الحدية (`a == b`، `from.id == to.id`، المستأجر الآخر).
> **التصحيح:** اشرح سيناريو الكسر الملموس، صنّف الخطورة (`[Blocker]`/`[Major]`)، واقترح اختبار ارتداد يُضاف مع الإصلاح.

## توقّع النتيجة

في `PR #1` أعلاه، لماذا لم يلتقط مترجم Rust السلوك غير المعرَّف عند `a == b`؟

<details><summary>تحقق من توقعك</summary>

لأن `unsafe` ينقل مسؤولية التحقق من عدم ترادف المراجع الحصرية (`&mut T`) من المترجم إلى المبرمج، وتعليق `// SAFETY:` فحص فقط الحدود (`a < len && b < len`) وأغفل شرط التباين `a != b`.
</details>

## تحدي

أعد كتابة دالة `fetch_document` (من `PR #3`) مع إصلاح عزل المستأجرين (`IDOR`)، وتحقّق باختبار قصير أن المستأجر `1` لا يستطيع قراءة مستند يخص المستأجر `2`.

<details><summary>الحل المقترح</summary>

```rust
struct Doc {
    id: u64,
    tenant_id: u64,
    body: &'static str,
}
fn fetch<'a>(tenant: u64, docs: &'a [Doc], id: u64) -> Option<&'a str> {
    docs.iter().find(|d| d.id == id && d.tenant_id == tenant).map(|d| d.body)
}
let docs = [Doc { id: 10, tenant_id: 2, body: "secret" }];
assert_eq!(fetch(1, &docs, 10), None);
assert_eq!(fetch(2, &docs, 10), Some("secret"));
```
</details>

---

- ركّز مراجعات `Principal` على أربع ركائز: **السلامة المنطقية (`Soundness`)**، **التزامن**، **حدود الأمن**، و**قابلية التشخيص**.
- صنّف كل ملاحظة بوضوح (`[Blocker]`، `[Major]`، `[Suggestion]`، `[Question]`) مع سيناريو فشل ملموس واختبار يمنع الارتداد.
- استبدل `unsafe` بالبدائيات الآمنة (`get_disjoint_mut`)، وقفل الموارد بترتيب حتمي، وعزل المستأجرين داخل الاستعلام نفسه.

**المصادر:** [Google Engineering Practices — Code Review Guidelines](https://google.github.io/eng-practices/review/)، [The Rustonomicon — Aliasing](https://doc.rust-lang.org/nomicon/aliasing.html)، [OWASP API Security — BOLA](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/) | **السابق:** [التمرين 2: تحليل المفاضلات المعمارية](02-tradeoff-analysis.md) | **الدليل:** [مختبر الحكم الهندسي (`principal-judgment/`)](README.md) | **التالي:** [التمرين 4: تحليل حوادث الإنتاج بلا لوم (`Postmortem`)](04-incident-postmortem.md)
