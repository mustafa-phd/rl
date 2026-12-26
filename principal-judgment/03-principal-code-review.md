# التمرين 3: مراجعة الشيفرة بمستوى Principal (`Principal-Level Code Review`)

**مراجعة الشيفرة بمستوى `Principal` لا تُضيّع الوقت في تفضيلات التسمية والتنسيق (التي يتولاها `rustfmt` و`clippy`)، بل تتركز على أربعة أسئلة حاسمة: هل الكود سليم منطقيًا (`Sound`)؟ هل يصمد تحت التزامن؟ هل يغلق حدود الأمن؟ وهل يسهل تشخيصه في الإنتاج؟**

---

## قالب تعليق المراجعة

صنّف كل ملاحظة بوضوح حتى يعرف المؤلف ما يمنع الدمج وما هو مجرد تحسين اختياري:

- **`[Blocker]`:** ثغرة أمنية، سلوك غير معرَّف (`UB`)، جمود تزامن (`Deadlock`)، أو فقدان بيانات — يمنع الدمج.
- **`[Major]`:** خلل في معالجة الأخطاء، غياب حدود موارد (`DoS`)، أو انتهاك ثابت نطاق — يجب حله أو فتح تذكرة موثّقة.
- **`[Suggestion]`:** تبسيط بنية أو تحسين قابلية الصيانة — غير مانع للدمج.
- **`[Question]`:** استيضاح افتراض أو قيد غير ظاهر في الشيفرة.

---

## طلب الدمج #1: السلامة المنطقية و`unsafe` (`Soundness`)

**السياق:** أضاف أحد الزملاء دالة مساعدة للحصول على مرجعين قابلين للتعديل لعنصرين داخل شريحة (`slice`) بغرض تبديلهما أو تحديثهما معًا دون نسخ. الشيفرة تُصرَّف بنجاح وتجتاز اختبارًا بسيطًا يمرّر `a = 0, b = 2`.

```rust,lib
pub fn get_two_mut<T>(slice: &mut [T], a: usize, b: usize) -> Option<(&mut T, &mut T)> {
    if a >= slice.len() || b >= slice.len() {
        return None;
    }
    let ptr = slice.as_mut_ptr();
    // SAFETY: indices were checked against slice.len() above.
    unsafe {
        let first = &mut *ptr.add(a);
        let second = &mut *ptr.add(b);
        Some((first, second))
    }
}
```

**مهمتك:** اكتب تعليقات المراجعة قبل فتح الحل المرجعي أدناه: ما الثغرة المانعة للدمج (`Blocker`)؟ ولماذا لم يلتقطها المترجم؟ وما البديل القياسي الآمن في Rust؟

> **المراجعة المرجعية (`PR #1`):**
> - **`[Blocker]` سلوك غير معرَّف (`UB`) عند `a == b`:** إذا استدعى مستخدم آمن `get_two_mut(s, 1, 1)` فستُعيد الدالة مرجعين حصريين (`&mut T`) يشيران إلى نفس عنوان الذاكرة، وهو انتهاك مباشر لقواعد الترادف (`Aliasing`) في Rust حتى لو لم يُكتب عبرهما.
> - **`[Major]` عدم الحاجة إلى `unsafe` أصلًا:** توفّر المكتبة القياسية `slice::get_disjoint_mut([a, b])` (أو `split_at_mut`) التي تفحص التباين والحدود بأمان تام.
> - **القاعدة:** أي دالة آمنة تحتوي على `unsafe` يجب أن تصمد أمام *كل* مدخل ممكن من كود آمن، ويجب اختبارها عبر `cargo miri test`.

---

## طلب الدمج #2: التزامن وترتيب الأقفال (`Concurrency & Deadlock`)

**السياق:** خدمة تحويل رصيد داخلية تستخدم `Mutex<u64>` لكل حساب لضمان عدم تضارب التعديلات المتزامنة. الاختبارات الأحادية التي تشغّل تحويلًا واحدًا تنجح كلها.

```rust,lib
use std::sync::Mutex;

pub struct Account {
    pub id: u64,
    pub balance: Mutex<u64>,
}

pub fn transfer(from: &Account, to: &Account, amount: u64) -> Result<(), &'static str> {
    let mut src = from.balance.lock().map_err(|_| "poisoned")?;
    let mut dst = to.balance.lock().map_err(|_| "poisoned")?;
    if *src < amount {
        return Err("insufficient funds");
    }
    *src -= amount;
    *dst += amount;
    Ok(())
}
```

**مهمتك:** ما العيبان الحرجان اللذان يمنعان دمج هذه الشيفرة في الإنتاج؟ كيف تعيد تصميم ترتيب الأقفال والحساب؟

> **المراجعة المرجعية (`PR #2`):**
> - **`[Blocker]` جمود تزامن (`AB-BA Deadlock`) والتحويل للنفس (`Self-Deadlock`):** إذا استدعى خيط `transfer(A, B, 10)` بينما استدعى خيط آخر `transfer(B, A, 5)` فسيقفل الأول `A` وينتظر `B` بينما يقفل الثاني `B` وينتظر `A` إلى الأبد. كما أن `transfer(A, A, 10)` يُجمّد الخيط نفسه فورًا. **الحل:** ارفض `from.id == to.id` مبكرًا، ثم اقفل دائمًا بترتيب حتمي (مثل الأصغر `id` أولًا ثم الأكبر `id`).
> - **`[Blocker]` فيضان الجمع (`Integer Overflow`):** `*dst += amount` يسبب ذعرًا في Debug والتفافًا صامتًا في Release؛ استخدم `checked_add` قبل خصم الرصيد من المصدر.

---

## طلب الدمج #3: الأمن وحدود المستأجرين (`Security & Authorization`)

**السياق:** نقطة نهاية داخلية تقرأ مستندًا حساسًا بعد التحقق من رمز API ثابت ومعرّف المستند.

```rust,lib
pub struct Actor {
    pub tenant_id: u64,
    pub api_token: String,
}

pub struct Document {
    pub id: u64,
    pub tenant_id: u64,
    pub body: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AccessError {
    InvalidToken,
    NotFound,
}

pub fn fetch_document<'a>(
    actor: &Actor,
    expected_token: &str,
    docs: &'a [Document],
    doc_id: u64,
) -> Result<&'a str, AccessError> {
    if actor.api_token != expected_token {
        return Err(AccessError::InvalidToken);
    }
    let doc = docs.iter().find(|d| d.id == doc_id).ok_or(AccessError::NotFound)?;
    Ok(doc.body.as_str())
}
```

**مهمتك:** اكتشف الثغرتين الأمنيتين في هذه الدالة، واقترح الإصلاح المعماري لكل منهما.

> **المراجعة المرجعية (`PR #3`):**
> - **`[Blocker]` ثغرة `IDOR`/`BOLA` (غياب عزل المستأجرين):** الدالة تبحث عن `doc_id` دون التحقق من `d.tenant_id == actor.tenant_id`، ما يسمح لأي مستأجر بقراءة مستندات مستأجر آخر. **الحل:** ضمّن الشرط داخل الاستعلام نفسه (`d.id == doc_id && d.tenant_id == actor.tenant_id`) وأعد `NotFound` في الحالتين لمنع كشف وجود مستندات الآخرين.
> - **`[Major]` مقارنة سر غير ثابتة الزمن (`Timing Side-Channel`):** استخدام `!=` على النصوص يتوقف عند أول بايت مختلف ويسرّب طول/بادئة الرمز بالتوقيت. **الحل:** خزّن بصمة `HMAC`/`SHA-256` وقارن عبر دالة ثابتة الزمن (`subtle::ConstantTimeEq`).

---

## معيار التقييم (`Evaluation Rubric`)

| المعيار | ضعيف (`Weak`) | جيّد (`Solid`) | بمستوى Principal (`Principal`) |
| --- | --- | --- | --- |
| **اكتشاف العيوب الحرجة** | يركّز على التسمية ويفوته `UB` أو `Deadlock` | يلتقط العيب الرئيسي في كل طلب دمج | يلتقط العيوب الأساسية والحدية (مثل `a == b` و`Self-Deadlock` و`Overflow`) |
| **جودة التعليق** | «هذا خطأ، أصلحه» دون تفسير | يشرح لماذا يفشل الكود ويقترح تعديلًا | يربط العيب بسيناريو فشل ملموس + يقترح تصميمًا يمنع تكرار الفئة كلها |
| **ترتيب الأولويات** | يخلط بين الملاحظات الشكلية والحرجة | يفرّق بين ما يمنع الدمج وما هو تحسين | يصنّف بوضوح (`Blocker`/`Major`/`Suggestion`) ويقترح اختبارًا يمنع الارتداد |

---

## التنقّل

- **التمرين السابق:** [التمرين 2: تحليل المفاضلات المعمارية](02-tradeoff-analysis.md)
- **فهرس المختبر:** [مختبر الحكم الهندسي (`principal-judgment/`)](README.md)
- **التمرين التالي:** [التمرين 4: تحليل حوادث الإنتاج بلا لوم (`Postmortem`)](04-incident-postmortem.md)
