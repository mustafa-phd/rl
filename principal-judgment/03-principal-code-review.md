# التمرين 3: مراجعة الشيفرة بمستوى Principal (`Principal-Level Code Review`)

**مراجعة الشيفرة بمستوى `Principal` لا تُضيّع الوقت في تفضيلات التسمية والتنسيق (التي يتولاها `rustfmt` و`clippy`)، بل تتركز على أربعة أسئلة حاسمة: هل الكود سليم منطقيًا (`Sound`)؟ هل يصمد تحت التزامن؟ هل يغلق حدود الأمن؟ وهل يسهل تشخيصه في الإنتاج؟**

> **خريطة الدرس:** نبدأ بإصلاح عملي قابل للتشغيل لثغرة سلامة ذاكرة في **طلب الدمج (`PR`)** رقم `#1` ونقارنه بالنسخة المعيبة، ثم نستعرض قالب تصنيف الملاحظات (`Blocker` / `Major` / `Suggestion` / `Question`)، ثم نراجع طلبَي دمج حول الجمود وعزل المستأجرين والأمن، ونختم بمعيار التقييم والتحدي.

---

## مثال عملي

تنجح الاختبارات السعيدة (`first = 0, second = 2`) بسهولة وتُخفي وراءها ثغرات خطيرة مثل ترادف المراجع الحصرية (`first == second`) أو الجمود المتقاطع أو غياب عزل المستأجرين، فتتسرّب إلى الإنتاج إذا ركّز المراجع على الشكل دون الثوابت.

لذلك يتصرف مراجع `Principal` كمفتّش للسلامة الإنشائية للمباني لا رسّام للواجهات: يفحص الأعمدة الحاملة ومسالك الطوارئ قبل أي شيء، ويترك لون الطلاء للأدوات الآلية — بل ويحوّل تلك الثوابت إلى اختبارات آلية في **التكامل المستمر (`CI`)** لمنع تكرار الفئة كلها.

### طلب الدمج #1: السلامة المنطقية و`unsafe` (`Soundness`)

يشبه حجز عنصرين في شريحة واحدة عبر `get_disjoint_mut` تسليم مقعدين مرقّمين مختلفين في قاعة لموظفين ليعدّلاهما في الوقت نفسه: إن طُلب المقعد نفسه مرتين يرفض النظام التذكرة فورًا قبل حدوث التصادم. أما انتهاك تفرد `&mut T` داخل `unsafe` فخطره أشدّ، إذ لا يوقف البرنامج بأمان بل يفتح سلوكًا غير معرَّف (`UB`) يفسد افتراضات المترجم.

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

**لماذا تُغني `get_disjoint_mut` عن `unsafe`؟**
تفحص `get_disjoint_mut([0, 2])` الحدود وتباين الفهارس معًا وتعدّل العنصرين بأمان ليصبح `nums = [15, 20, 35]`، بينما ترفض تمرير فهرسين متساويين `[1, 1]` بإرجاع `Err` (`rejected_alias=true`) بدل إنتاج سلوك غير معرَّف (`UB`).

في المقابل، تأمّل طلب الدمج المعيب الذي قدّمه زميل ويجتاز اختبار `first = 0, second = 2`:

```rust,lib
// ⚠️ نمط معيب للمراجعة: يفحص الحدود ويغفل شرط first != second فيُنتج UB
pub fn get_two_mut<T>(slice: &mut [T], first: usize, second: usize) -> Option<(&mut T, &mut T)> {
    if first >= slice.len() || second >= slice.len() {
        return None;
    }
    let ptr = slice.as_mut_ptr();
    // SAFETY: ادّعاء ناقص للمراجعة — يغفل شرط first != second فيُنتج UB
    unsafe { Some((&mut *ptr.add(first), &mut *ptr.add(second))) }
}
```

**أين يكمن العيب القاتل في `get_two_mut`؟**
اكتفى الفحص بحدود الشريحة (`first >= slice.len() || second >= slice.len()`) وأغفل شرط التباين `first != second`؛ وعند تمرير فهرسين متساويين تُنشئ كتلة `unsafe` مرجعين حصريين `&mut T` للعنوان نفسه، وهو سلوك غير معرَّف (`UB`) فوري.

**المراجعة المرجعية (`PR #1`):**
- **`[Blocker]` سلوك غير معرَّف (`UB`) عند `first == second`:** استدعاء `get_two_mut(s, 1, 1)` يُعيد مرجعين حصريين (`&mut T`) لنفس عنوان الذاكرة، وهو انتهاك مباشر لقواعد الترادف (`Aliasing`).
- **`[Major]` عدم الحاجة إلى `unsafe`:** استبدلها بـ `slice::get_disjoint_mut([first, second])`، وألزِم أي شيفرة `unsafe` متبقية باختبار عبر مُفسّر Rust الرسمي لكشف السلوك غير المعرّف (`Miri`) بأمر `cargo miri test`.

### خطأ قريب: طلب الدمج #2 — التزامن وترتيب الأقفال (`Concurrency & Deadlock`)

يشبه إقفال حساب المصدر ثم حساب الوجهة دون ترتيب ثابت سائقين يدخلان جسرًا ضيقًا من جهتين متقابلتين ويرفض كل منهما التراجع، فيتوقف الاثنان إلى الأبد. وفي البرمجيات يمكنك منع دورة الانتظار رياضيًا قبل حدوثها بفرض ترتيب تصاعدي حتمي حسب معرّف الحساب.

خدمة تحويل رصيد داخلية تستخدم `Mutex<u64>` لكل حساب وتجتاز الاختبارات الأحادية لكنها تنهار تحت التزامن:

```rust,lib
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferError {
    LockPoisoned,
    InsufficientFunds,
}

pub struct Account {
    pub id: u64,
    pub balance: Mutex<u64>,
}

pub fn transfer(from: &Account, to: &Account, amount: u64) -> Result<(), TransferError> {
    let mut src = from.balance.lock().map_err(|_| TransferError::LockPoisoned)?;
    let mut dst = to.balance.lock().map_err(|_| TransferError::LockPoisoned)?;
    if *src < amount {
        return Err(TransferError::InsufficientFunds);
    }
    *src -= amount;
    *dst += amount;
    Ok(())
}
```

**لماذا تنهار `transfer` تحت التزامن رغم استخدام نوع خطأ نطاقي (`TransferError`)؟**
تميّز `TransferError` بين تسمّم القفل (`LockPoisoned`) ونقص الرصيد (`InsufficientFunds`)، لكن إقفال `from` ثم `to` دون رفض `from.id == to.id` أو ترتيب الأقفال تصاعديًا حسب `id` يفتح باب الجمود المتقاطع والجمود الذاتي، كما أن الجمع المباشر `*dst += amount` يغفل فحص الفيضان العددي.

**المراجعة المرجعية (`PR #2`):**
- **`[Blocker]` جمود تزامن (`AB-BA Deadlock`) والتحويل للنفس (`Self-Deadlock`):** استدعاء `transfer(A, B, 10)` و`transfer(B, A, 5)` متزامنين يجمّد الخيطين، وكذلك `transfer(A, A, 10)`. الحل: رفض `from.id == to.id` ثم القفل بترتيب حتمي (`min(id)` أولًا).
- **`[Blocker]` فيضان الجمع (`Integer Overflow`):** `*dst += amount` يسبب ذعرًا في وضع التنقيح (`Debug`) والتفافًا صامتًا في وضع الإطلاق (`Release`)؛ استخدم `checked_add` قبل الخصم من المصدر.

---

## قالب تعليق المراجعة

صنّف كل ملاحظة بوضوح حتى يعرف المؤلف ما يمنع الدمج وما هو مجرد تحسين اختياري:

- **`[Blocker]`:** ثغرة أمنية، سلوك غير معرَّف (`UB`)، جمود تزامن (`Deadlock`)، أو فقدان بيانات — يمنع الدمج.
- **`[Major]`:** خلل في معالجة الأخطاء، غياب حدود موارد (`DoS`)، أو انتهاك ثابت نطاق — يجب حله أو فتح تذكرة موثّقة.
- **`[Suggestion]`:** تبسيط بنية أو تحسين قابلية الصيانة — غير مانع للدمج.
- **`[Question]`:** استيضاح افتراض أو قيد غير ظاهر في الشيفرة.

---

## طلب الدمج #3: الأمن وحدود المستأجرين (`Security & Authorization`)

لاكتشاف ثغرات عزل المستأجرين وتمرير الأسرار ومقارنات التوقيت غير الآمنة داخل طلب دمج قبل وصوله للإنتاج، انظر إلى ما يحدث عندما يفحص الخادم معرّف المستند مع رمز مشترك أو معرّف مستأجر يرسله المتصل: يشبه ذلك موظف فندق يسلّمك مفتاح الغرفة `402` لمجرد أنك تحمل بطاقة دخول عامة للفندق وتدّعي شفهيًا أنك نزيلها.

هنا يجب على الخادم أن يشتق هوية المستأجر المصادَق عليه من اعتماده الموثوق على الخادم وحده، ثم يدمج شرط الملكية داخل الاستعلام نفسه لا في طبقة لاحقة قابلة للنسيان.

نقطة نهاية داخلية تقرأ مستندًا حساسًا بعد التحقق من رمز API ثابت ومعرّف المستند، وفيها ثلاث ثغرات متزامنة:

```rust,lib
// [vulnerable] نمط معيب للمراجعة: رمز مشترك من المستدعي وغياب عزل المستأجر (IDOR)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentFetchError {
    InvalidToken,
    NotFound,
}

pub struct Document {
    pub id: u64,
    pub tenant_id: u64,
    pub body: String,
}

pub fn fetch_document<'a>(
    _actor_tenant_id: u64,
    actor_token: &str,
    expected_token: &str,
    docs: &'a [Document],
    doc_id: u64,
) -> Result<&'a str, DocumentFetchError> {
    if actor_token != expected_token {
        return Err(DocumentFetchError::InvalidToken);
    }
    docs.iter()
        .find(|doc| doc.id == doc_id)
        .map(|doc| doc.body.as_str())
        .ok_or(DocumentFetchError::NotFound)
}
```

**المراجعة المرجعية (`PR #3`):**
- **`[Blocker]` ثغرة المرجع المباشر غير الآمن للكائنات (`IDOR`) وكسر التفويض على مستوى الكائن (`BOLA`):** تتحقق `fetch_document` من رمز مشترك واحد (`expected_token`) وتبحث بـ `d.id == doc_id` دون ربط الرمز بمستأجر محدد؛ وحتى لو أضفت شرط `d.tenant_id == _actor_tenant_id` مع الثقة بمعامل المستدعي، فسيظل أي حامل للرمز قادرًا على قراءة مستندات مستأجر آخر.
- **`[Blocker]` كسر حدود الثقة بتمرير `expected_token` و`_actor_tenant_id` من المستدعي:** يجب ألا يمرّر المستدعي السر المرجعي ولا هوية المستأجر؛ بل يحتفظ الخادم بمخزن اعتمادات يربط كل رمز بمستأجر واحد ويشتق منه هوية موثَّقة لا يمكن تزويرها.
- **`[Major]` مقارنة سر غير ثابتة الزمن (`Timing Side-Channel`):** `actor_token == expected_token` تتوقف عند أول بايت مختلف؛ استخدم مقارنة ثابتة الزمن على بصمات ثابتة الطول من رمز مصادقة الرسالة المعتمد على التجزئة (`HMAC`) أو دالة التجزئة (`SHA-256`).

تأمّل الإصلاح الجذري الذي يربط المصادقة بهوية المستأجر على الخادم عبر بصمات ثابتة الطول (`[u8; 32]`) ومقارنة ثابتة الزمن باستخدام حزمة `subtle` دون قصر دارة عبر `.find()`، ثم يقيّد الاستعلام بهوية المستأجر المشتقّة من الرمز وحده (دون قبول `tenant_id` من المستدعي):

```rust
// [خارجي: يتطلب حزمة subtle]
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

pub struct TenantDocument {
    pub id: u64,
    pub tenant_id: u64,
    pub body: &'static str,
}

pub fn fetch_tenant_document<'a>(
    credentials: &[(u64, [u8; 32])],
    presented_token: &[u8; 32],
    documents: &'a [TenantDocument],
    doc_id: u64,
) -> Option<&'a str> {
    let (matched, authenticated_tenant) = credentials.iter().fold(
        (Choice::from(0u8), 0u64),
        |(found, current_tenant), &(owner_id, ref expected_token)| {
            let is_match = presented_token.ct_eq(expected_token);
            let next_tenant = u64::conditional_select(&current_tenant, &owner_id, is_match);
            (found | is_match, next_tenant)
        },
    );
    if !bool::from(matched) {
        return None;
    }
    documents
        .iter()
        .find(|doc| doc.id == doc_id && doc.tenant_id == authenticated_tenant)
        .map(|doc| doc.body)
}
```

**لماذا نمسح جميع الاعتمادات عبر `subtle` ونربط العزل داخل الاستعلام؟**
تمسح `fetch_tenant_document` جميع `credentials` عبر `ct_eq` وتختار `authenticated_tenant` بـ `u64::conditional_select` بلا خروج مبكر، لأن حلقات **العملية البتّية الحصرية (`XOR`)** اليدوية قد يحوّلها محرّك التحسين (`LLVM`) إلى تفرّع شرطي (**توليد التفرّع — `Branch Synthesis`**) يكشف التوقيت.

وبعد التحقق التشفيري، يقرن البحث داخل `documents` بين `doc.id == doc_id` و`doc.tenant_id == authenticated_tenant` معًا؛ فيُرفض أي طلب عابر للمستأجرين بـ `None` دون تسريب وجود المستند.

ولمنع عودة الثغرة في أي تعديل لاحق، أضف اختبار ارتداد صريحًا لثغرة `IDOR` العابرة للمستأجرين يثبت رفض رمز المستأجر «أ» عند طلب مستند المستأجر «ب» وقبوله على مستنده فقط:

```rust
// [خارجي: يتطلب حزمة subtle]
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TenantDocError {
    InvalidToken,
    NotFound,
}

fn fetch(
    credentials: &[(u64, [u8; 32])],
    documents: &[(u64, u64, &'static str)],
    token: &[u8; 32],
    doc_id: u64,
) -> Result<&'static str, TenantDocError> {
    let (matched, tenant_id) = credentials.iter().fold(
        (Choice::from(0u8), 0u64),
        |(found, current_tenant), &(owner_id, ref expected_token)| {
            let is_match = token.ct_eq(expected_token);
            (found | is_match, u64::conditional_select(&current_tenant, &owner_id, is_match))
        },
    );
    if !bool::from(matched) {
        return Err(TenantDocError::InvalidToken);
    }
    documents
        .iter()
        .find(|&&(id, owner_id, _)| id == doc_id && owner_id == tenant_id)
        .map(|&(_, _, body)| body)
        .ok_or(TenantDocError::NotFound)
}

#[test]
fn rejects_cross_tenant_idor() {
    let credentials = [(1, [1; 32]), (2, [2; 32])];
    let documents = [(10, 1, "a-plan"), (20, 2, "b-payroll")];
    let results = [
        fetch(&credentials, &documents, &[1; 32], 20),
        fetch(&credentials, &documents, &[1; 32], 10),
        fetch(&credentials, &documents, &[9; 32], 10),
    ];
    assert_eq!(
        results,
        [
            Err(TenantDocError::NotFound),
            Ok("a-plan"),
            Err(TenantDocError::InvalidToken),
        ]
    );
}
```

**لماذا يمنع هذا الاختبار عودة ثغرة `IDOR` مع نوع خطأ نطاقي صريح؟**
يثبت الاختبار `rejects_cross_tenant_idor` أن بصمة المستأجر `1` (`[1; 32]`) تُرفض بـ `Err(TenantDocError::NotFound)` عند طلب مستند المستأجر `2` (`20`) عبر الدالة `fetch`، فلا يتسرّب المحتوى ولا حتى وجود المستند.

كما يتحقق الاختبار من وصول المستأجر `1` إلى مستنده (`10` ← `Ok("a-plan")`) ورفض أي بصمة مزوّرة (`[9; 32]`) بعد مسح كامل ثابت الزمن عبر `subtle::ConstantTimeEq` بـ `Err(TenantDocError::InvalidToken)`.

---

## معيار التقييم (`Evaluation Rubric`)

استخدم هذا الجدول لتقييم جودة تعليقاتك في مراجعة الشيفرة قبل إرسالها للمؤلف:

| المعيار | ضعيف (`Weak`) | جيّد (`Solid`) | بمستوى Principal (`Principal`) |
| --- | --- | --- | --- |
| **اكتشاف العيوب الحرجة** | يركّز على التسمية ويفوته `UB` أو `Deadlock` | يلتقط العيب الرئيسي في كل طلب دمج | يلتقط العيوب الأساسية والحدية (مثل `first == second` و`Self-Deadlock` و`Overflow` وتجاوز العزل عبر رمز مشترك) |
| **جودة التعليق** | «هذا خطأ، أصلحه» دون تفسير | يشرح لماذا يفشل الكود ويقترح تعديلًا | يربط العيب بسيناريو فشل ملموس + يقترح تصميمًا يمنع تكرار الفئة كلها |
| **ترتيب الأولويات** | يخلط بين الملاحظات الشكلية والحرجة | يفرّق بين ما يمنع الدمج وما هو تحسين | يصنّف بوضوح (`Blocker`/`Major`/`Suggestion`) ويقترح اختبار ارتداد (مثل `IDOR` عبر المستأجرين) يمنع عودة الثغرة |

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا تعمل المراجعة المصنَّفة حسب الخطورة؟** لأنها تحوّل المراجعة من جدل شخصي حول الأسلوب إلى خط دفاع منهجي ضد `UB` والجمود وثغرات الأمن.
- **متى تتوقف؟** عندما يحاول المراجع تعويض غياب الأدوات الآلية (`clippy`، `Miri`، اختبارات التزامن) بالعين المجردة؛ اجعل الآلة تلتقط التنسيق والقواعد المتكررة وركّز جهد الإنسان على الثوابت المعمارية.

## خطأ شائع

> **الخطأ:** الاكتفاء بتعليق «هذا خطأ، أصلحه» أو مراجعة السطر المعدَّل بمعزل عن الحالات الحدية (`first == second`، `from.id == to.id`، المستأجر الآخر).
> **التصحيح:** اشرح سيناريو الكسر الملموس، صنّف الخطورة (`[Blocker]`/`[Major]`)، واقترح اختبار ارتداد يُضاف مع الإصلاح.

## توقّع النتيجة

في `PR #1` المعيب أعلاه، لماذا لم يلتقط مترجم Rust السلوك غير المعرَّف عند `first == second`؟

<details><summary>تحقق من توقعك</summary>

لأن `unsafe` ينقل مسؤولية التحقق من عدم ترادف المراجع الحصرية (`&mut T`) من المترجم إلى المبرمج، وشرط الفحص تحقّق فقط من الحدود (`first < len && second < len`) وأغفل شرط التباين `first != second`.

</details>

## تحدي

اكتب دالة صغيرة `lock_order(first: u64, second: u64) -> Option<(u64, u64)>` تُصلح `PR #2` برفض التحويل للنفس (`first == second`) وترتيب معرّفَي الحسابين تصاعديًا دائمًا لمنع `AB-BA Deadlock`.

<details><summary>الحل المقترح</summary>

```rust
use std::cmp::Ordering;

fn lock_order(first: u64, second: u64) -> Option<(u64, u64)> {
    match first.cmp(&second) {
        Ordering::Equal => None,
        Ordering::Less => Some((first, second)),
        Ordering::Greater => Some((second, first)),
    }
}
assert_eq!(lock_order(5, 5), None);
assert_eq!(lock_order(9, 2), Some((2, 9)));
```

**لماذا يمنع الترتيب الحتمي في `lock_order` الجمود رياضيًا؟**
ترفض `first.cmp(&second)` التحويل للنفس (`Ordering::Equal => None`) لمنع الجمود الذاتي (`Self-Deadlock`)، وتعيد دائمًا الزوج مرتّبًا تصاعديًا حتى تلتزم كل الخيوط باتجاه قفل واحد فتستحيل دورة انتظار `AB-BA`.

</details>

## ملحق: التحصين المتقدّم للإنتاج

- **أتمتة الفحوص المتكررة قبل المراجعة البشرية:** اجعل `cargo clippy -- -D warnings` وفحوص `Miri` للشيفرة غير الآمنة (`unsafe`) واختبارات حدود المستأجرين تعمل تلقائيًا في `CI`، ليتركّز جهد المراجع البشري على السلامة المنطقية والحدود المعمارية.
- **فرض تعليق أمان (`// SAFETY:`) لكل كتلة `unsafe`:** ارفض أي طلب دمج يحتوي على `unsafe` دون برهان مكتوب يوضّح الثابت غير المكسور (`Aliasing`, `Alignment`, `Lifetime`) وسبب تعذّر استخدام بديل آمن.
- **تحويل كل عيب مانع (`Blocker`) إلى اختبار ارتداد:** لا تُغلق ملاحظة أمنية أو تزامنية بمجرد تعديل السطر؛ اشترط إضافة اختبار وحدة يثبت فشل السلوك القديم ونجاح الإصلاح كي لا تعود الثغرة في تحديث لاحق.

---

- ركّز مراجعات `Principal` على أربع ركائز: **السلامة المنطقية (`Soundness`)**، **التزامن**، **حدود الأمن**، و**قابلية التشخيص**.
- صنّف كل ملاحظة بوضوح (`[Blocker]`، `[Major]`، `[Suggestion]`، `[Question]`) مع سيناريو فشل ملموس واختبار يمنع الارتداد.
- استبدل `unsafe` بالبدائيات الآمنة (`get_disjoint_mut`)، وقفل الموارد بترتيب حتمي، وعزل المستأجرين داخل الاستعلام نفسه.

**المصادر:** [Google Engineering Practices — Code Review Guidelines](https://google.github.io/eng-practices/review/)، [The Rustonomicon — Aliasing](https://doc.rust-lang.org/nomicon/aliasing.html)، [OWASP API Security — BOLA](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/) | **السابق:** [التمرين 2: تحليل المفاضلات المعمارية](02-tradeoff-analysis.md) | **الدليل:** [مختبر الحكم الهندسي (`principal-judgment/`)](README.md) | **تمرين الدفاع:** [تمرين الدفاع 4](exercises/04-hostile-design-review-critique.md) | **التالي:** [التمرين 4: تحليل حوادث الإنتاج بلا لوم (`Postmortem`)](04-incident-postmortem.md)
