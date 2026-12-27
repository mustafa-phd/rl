# التمرين 3: مراجعة الشيفرة بمستوى Principal (`Principal-Level Code Review`)

**مراجعة الشيفرة بمستوى `Principal` لا تُضيّع الوقت في تفضيلات التسمية والتنسيق (التي يتولاها `rustfmt` و`clippy`)، بل تتركز على أربعة أسئلة حاسمة: هل الكود سليم منطقيًا (`Sound`)؟ هل يصمد تحت التزامن؟ هل يغلق حدود الأمن؟ وهل يسهل تشخيصه في الإنتاج؟**

> **خريطة الدرس:** نبدأ بإصلاح عملي قابل للتشغيل لثغرة سلامة ذاكرة في `PR #1` ونقارنه بالنسخة المعيبة، ثم نستعرض قالب تصنيف الملاحظات (`Blocker` / `Major` / `Suggestion` / `Question`)، ثم نراجع طلبَي دمج حول الجمود وعزل المستأجرين والأمن، ونختم بمعيار التقييم والتحدي.

---

## مثال عملي

**المشكلة:** تنجح الاختبارات السعيدة (`a = 0, b = 2`) وتُخفي ثغرات خطيرة مثل ترادف المراجع الحصرية (`a == b`) أو الجمود المتقاطع أو غياب عزل المستأجرين، فتتسرّب إلى الإنتاج إذا ركّز المراجع على الشكل دون الثوابت.

**التشبيه:** مراجع `Principal` يشبه مفتّش السلامة الإنشائية للمباني لا رسّام الواجهات؛ هو يفحص الأعمدة الحاملة ومسالك الطوارئ قبل أي شيء، ويترك لون الطلاء للأدوات الآلية. وينكسر التشبيه في أن الشيفرة يمكن اختبار ثوابتها آليًا في CI بعد كل مراجعة لتمنع تكرار الفئة كلها.

### طلب الدمج #1: السلامة المنطقية و`unsafe` (`Soundness`)

توفّر المكتبة القياسية في Rust 2024 دالة `slice::get_disjoint_mut` التي تفحص الحدود وتباين الفهارس بأمان تام دون سطر `unsafe` واحد:

```rust
let mut nums = [10, 20, 30];
if let Ok([a, b]) = nums.get_disjoint_mut([0, 2]) {
    *a += 5;
    *b += 5;
}
let same_idx = nums.get_disjoint_mut([1, 1]).is_err();
println!("nums={nums:?}, rejected_alias={same_idx}");
// nums=[15, 20, 35], rejected_alias=true
```

**شرح خطوةً بخطوة:**
1. تستعير `get_disjoint_mut([0, 2])` مرجعين حصريين غير متداخلين وتعدّلهما بأمان ليصبح `nums = [15, 20, 35]`.
2. عند تمرير فهرسين متساويين `[1, 1]` ترفض الدالة الطلب بإرجاع `Err` (`rejected_alias=true`) بدل إنتاج سلوك غير معرَّف (`UB`).

في المقابل، تأمّل طلب الدمج المعيب الذي قدّمه زميل ويجتاز اختبار `a = 0, b = 2`:

```rust,lib
// ⚠️ نمط معيب للمراجعة: يفحص الحدود ويغفل شرط a != b فيُنتج UB
pub fn get_two_mut<T>(slice: &mut [T], a: usize, b: usize) -> Option<(&mut T, &mut T)> {
    if a >= slice.len() || b >= slice.len() {
        return None;
    }
    let ptr = slice.as_mut_ptr();
    // SAFETY: ادّعاء ناقص للمراجعة — يغفل شرط a != b فيُنتج UB
    unsafe { Some((&mut *ptr.add(a), &mut *ptr.add(b))) }
}
```

**المراجعة المرجعية (`PR #1`):**
- **`[Blocker]` سلوك غير معرَّف (`UB`) عند `a == b`:** استدعاء `get_two_mut(s, 1, 1)` يُعيد مرجعين حصريين (`&mut T`) لنفس عنوان الذاكرة، وهو انتهاك مباشر لقواعد الترادف (`Aliasing`).
- **`[Major]` عدم الحاجة إلى `unsafe`:** استبدلها بـ `slice::get_disjoint_mut([a, b])`، وألزِم أي شيفرة `unsafe` متبقية باختبار عبر مُفسّر Rust الرسمي لكشف السلوك غير المعرّف (`Miri`) بأمر `cargo miri test`.

### خطأ قريب: طلب الدمج #2 — التزامن وترتيب الأقفال (`Concurrency & Deadlock`)

خدمة تحويل رصيد داخلية تستخدم `Mutex<u64>` لكل حساب وتجتاز الاختبارات الأحادية لكنها تنهار تحت التزامن:

```rust,lib
// ⚠️ نمط معيب للمراجعة: AB-BA Deadlock وSelf-Deadlock وفيضان جمع
use std::sync::Mutex;
pub struct Account {
    pub id: u64,
    pub balance: Mutex<u64>,
}
pub fn transfer(from: &Account, to: &Account, amount: u64) -> Result<(), &'static str> {
    let mut src = from.balance.lock().map_err(|_| "poisoned")?;
    let mut dst = to.balance.lock().map_err(|_| "poisoned")?;
    (!(*src < amount)).then_some(()).ok_or("insufficient funds")?;
    *src -= amount;
    *dst += amount;
    Ok(())
}
```

**المراجعة المرجعية (`PR #2`):**
- **`[Blocker]` جمود تزامن (`AB-BA Deadlock`) والتحويل للنفس (`Self-Deadlock`):** استدعاء `transfer(A, B, 10)` و`transfer(B, A, 5)` متزامنين يجمّد الخيطين، وكذلك `transfer(A, A, 10)`. الحل: رفض `from.id == to.id` ثم القفل بترتيب حتمي (`min(id)` أولًا).
- **`[Blocker]` فيضان الجمع (`Integer Overflow`):** `*dst += amount` يسبب ذعرًا في Debug والتفافًا صامتًا في Release؛ استخدم `checked_add` قبل الخصم من المصدر.

---

## قالب تعليق المراجعة

صنّف كل ملاحظة بوضوح حتى يعرف المؤلف ما يمنع الدمج وما هو مجرد تحسين اختياري:

- **`[Blocker]`:** ثغرة أمنية، سلوك غير معرَّف (`UB`)، جمود تزامن (`Deadlock`)، أو فقدان بيانات — يمنع الدمج.
- **`[Major]`:** خلل في معالجة الأخطاء، غياب حدود موارد (`DoS`)، أو انتهاك ثابت نطاق — يجب حله أو فتح تذكرة موثّقة.
- **`[Suggestion]`:** تبسيط بنية أو تحسين قابلية الصيانة — غير مانع للدمج.
- **`[Question]`:** استيضاح افتراض أو قيد غير ظاهر في الشيفرة.

---

## طلب الدمج #3: الأمن وحدود المستأجرين (`Security & Authorization`)

**المشكلة:** كيف تكتشف ثغرات عزل المستأجرين وتمرير الأسرار ومقارنات التوقيت غير الآمنة داخل طلب دمج قبل وصوله للإنتاج؟

**التشبيه:** فحص معرّف المستند دون التحقق من ملكية المستأجر يشبه موظف فندق يسلّمك مفتاح الغرفة `402` لمجرد أنك تحمل بطاقة صالحة للغرفة `105` دون مطابقة اسمك بسجل الغرفة. وينكسر التشبيه في أن الخادم يجب أن يدمج شرط الملكية داخل الاستعلام نفسه لا في طبقة لاحقة قابلة للنسيان.

نقطة نهاية داخلية تقرأ مستندًا حساسًا بعد التحقق من رمز API ثابت ومعرّف المستند، وفيها ثلاث ثغرات متزامنة:

```rust,lib
// ⚠️ نمط معيب للمراجعة: غياب عزل المستأجرين وتمرير السر ومقارنة غير ثابتة الزمن
pub struct Document {
    pub id: u64,
    pub tenant_id: u64,
    pub body: String,
}
pub enum AccessError {
    InvalidToken,
    NotFound,
}
pub fn fetch_document<'a>(_actor_tenant_id: u64, actor_token: &str, expected_token: &str,
    docs: &'a [Document], doc_id: u64) -> Result<&'a str, AccessError> {
    (actor_token == expected_token).then_some(()).ok_or(AccessError::InvalidToken)?;
    docs.iter().find(|d| d.id == doc_id).map(|d| d.body.as_str()).ok_or(AccessError::NotFound)
}
```

**شرح خطوةً بخطوة:**
1. **`[Blocker]` ثغرة المرجع المباشر غير الآمن للكائنات (`IDOR`) وكسر التفويض على مستوى الكائن (`BOLA`):** الدالة `fetch_document` تبحث عن `doc_id` داخل `docs` دون التحقق من `d.tenant_id == _actor_tenant_id`، ما يسمح بقراءة مستندات مستأجر آخر.
2. **`[Blocker]` كسر حدود الثقة بتمرير `expected_token: &str` من المستدعي:** غلّف السر المرجعي داخل حالة موثوقة على الخادم (`Verifier`) لا يستطيع المستدعي تزويرها.
3. **`[Major]` مقارنة سر غير ثابتة الزمن (`Timing Side-Channel`):** `actor_token == expected_token` تتوقف عند أول بايت مختلف؛ استخدم مقارنة ثابتة الزمن على بصمات رمز مصادقة الرسالة المعتمد على التجزئة (`HMAC`) أو `SHA-256`.

تأمّل النسخة الآمنة التي تدمج شرط المستأجر داخل الاستعلام نفسه وتُعيد `None` في حالتي الغياب وعدم الملكية معًا:

```rust
struct Document {
    id: u64,
    tenant_id: u64,
    body: &'static str,
}

fn fetch_scoped<'a>(actor_tenant: u64, docs: &'a [Document], doc_id: u64) -> Option<&'a str> {
    docs.iter()
        .find(|d| d.id == doc_id && d.tenant_id == actor_tenant)
        .map(|d| d.body)
}
let docs = [Document { id: 10, tenant_id: 2, body: "payroll" }];
println!("other={:?}, owner={:?}", fetch_scoped(1, &docs, 10), fetch_scoped(2, &docs, 10));
// other=None, owner=Some("payroll")
```

**شرح خطوةً بخطوة:**
1. تقرن الدالة `fetch_scoped` بين `d.id == doc_id` و`d.tenant_id == actor_tenant` داخل شرط البحث نفسه فتغلق ثغرة `IDOR`/`BOLA` بنيويًا.
2. يُرجع المستأجر غير المالك (`1`) القيمة `None` تمامًا كالمستند غير الموجود (`other=None`) لمنع تسريب وجود المعرّف، بينما يقرأ المالك (`2`) المحتوى (`owner=Some("payroll")`).

---

## معيار التقييم (`Evaluation Rubric`)

استخدم هذا الجدول لتقييم جودة تعليقاتك في مراجعة الشيفرة قبل إرسالها للمؤلف:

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

في `PR #1` المعيب أعلاه، لماذا لم يلتقط مترجم Rust السلوك غير المعرَّف عند `a == b`؟

<details><summary>تحقق من توقعك</summary>

لأن `unsafe` ينقل مسؤولية التحقق من عدم ترادف المراجع الحصرية (`&mut T`) من المترجم إلى المبرمج، وشرط الفحص تحقّق فقط من الحدود (`a < len && b < len`) وأغفل شرط التباين `a != b`.
</details>

## تحدي

اكتب دالة صغيرة `lock_order(a: u64, b: u64) -> Option<(u64, u64)>` تُصلح `PR #2` برفض التحويل للنفس (`a == b`) وترتيب معرّفَي الحسابين تصاعديًا دائمًا لمنع `AB-BA Deadlock`.

<details><summary>الحل المقترح</summary>

```rust
fn lock_order(a: u64, b: u64) -> Option<(u64, u64)> {
    if a == b { None } else if a < b { Some((a, b)) } else { Some((b, a)) }
}
assert_eq!(lock_order(5, 5), None);
assert_eq!(lock_order(9, 2), Some((2, 9)));
```
</details>

---

- ركّز مراجعات `Principal` على أربع ركائز: **السلامة المنطقية (`Soundness`)**، **التزامن**، **حدود الأمن**، و**قابلية التشخيص**.
- صنّف كل ملاحظة بوضوح (`[Blocker]`، `[Major]`، `[Suggestion]`، `[Question]`) مع سيناريو فشل ملموس واختبار يمنع الارتداد.
- استبدل `unsafe` بالبدائيات الآمنة (`get_disjoint_mut`)، وقفل الموارد بترتيب حتمي، وعزل المستأجرين داخل الاستعلام نفسه.

**المصادر:** [Google Engineering Practices — Code Review Guidelines](https://google.github.io/eng-practices/review/)، [The Rustonomicon — Aliasing](https://doc.rust-lang.org/nomicon/aliasing.html)، [OWASP API Security — BOLA](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/) | **السابق:** [التمرين 2: تحليل المفاضلات المعمارية](02-tradeoff-analysis.md) | **الدليل:** [مختبر الحكم الهندسي (`principal-judgment/`)](README.md) | **تمرين الدفاع:** [تمرين الدفاع 4](exercises/04-hostile-design-review-critique.md) | **التالي:** [التمرين 4: تحليل حوادث الإنتاج بلا لوم (`Postmortem`)](04-incident-postmortem.md)
