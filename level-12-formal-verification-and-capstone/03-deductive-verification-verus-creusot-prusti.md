# 12.3 التحقق الاستنتاجي والعقود الصورية (`Verus` / `Creusot` / `Prusti`)

فحص النماذج المحدود (**Kani**) يقف عند حدّ معين للفّات الحلقات (`unwind(N)`)؛ أما **التحقق الاستنتاجي (`Deductive Verification`)** عبر **Verus** و **Creusot** و **Prusti** فيُبرهن صحة الدالة **لكل الأحجام والمدخلات إلى ما لا نهاية** عبر كتابة **عقود رياضية** (`requires` / `ensures` / `invariant` / `decreases`) تُحوَّل إلى شروط تحقق (`Verification Conditions`) يُثبتها محرك SMT (**Z3** / **CVC5** / **Alt-Ergo**) بالاستقراء الرياضي (**Induction**)!

**خريطة الدرس:** سنبدأ بمثال البحث الثنائي القابل للتشغيل ثم بعقد **Verus** الكامل لدالة `max_slice` (مع إصلاح شرط الانتماء `exists` واستيراد `vstd::prelude::*`)، ثم نفكّك صياغة التحقق الاستنتاجي من المبادئ الأولى (أوضاع `spec`/`proof`/`exec`، والفرق بين `Ghost` و `Tracked`، ونبوءة Pearlite في Creusot `^x` مقابل `*x`)، ثم نغوص في **ثلاثيات هور (`Hoare Triples`)** وأضعف الشروط المسبقة (`Weakest Preconditions`)، ومُحفّزات Z3 (`#[trigger]`) وتشخيص انتهاء المهلة (`Timeout Triage`)، ونختم بمقتطفات عقود حقيقية في **Creusot** و **Prusti**.

## مثال عملي: محاكاة عقود `requires` / `ensures` / `invariant` في Rust القياسي

```rust
// البحث الثنائي: مثال كلاسيكي تُثبَت صحته استنتاجيًا في Verus/Creusot لكل طول شريحة n (حتى لو مليون!)
fn binary_search(slice: &[u32], target: u32) -> Option<usize> {
    // Precondition (requires): يجب أن تكون الشريحة مرتّبة تصاعديًا
    debug_assert!(slice.windows(2).all(|w| w[0] <= w[1]));

    let (mut lo, mut hi) = (0usize, slice.len());
    while lo < hi {
        // Loop Invariant: إذا كان target موجودًا، فهو حتمًا داخل النطاق slice[lo..hi]
        let mid = lo + (hi - lo) / 2; // بلا فيضان + ينقص (hi - lo) في كل دورة (Termination!)
        if slice[mid] < target {
            lo = mid + 1;
        } else if slice[mid] > target {
            hi = mid;
        } else {
            return Some(mid); // Postcondition (ensures): slice[idx] == target
        }
    }
    None
}

fn main() {
    let xs = [2, 5, 9, 14, 21];
    assert_eq!(binary_search(&xs, 14), Some(3));
    assert_eq!(binary_search(&xs, 7), None);
    println!("binary search contract verified");
}
```

### عقود رياضية كاملة في **Verus** (مع `vstd::prelude::*` وشرط الانتماء `exists`)

```rust
// [أداة: يتطلب مدقّق Verus (verus-lang) فوق محرك Z3]
use vstd::prelude::*;

verus! {
    fn max_slice(s: &[u64]) -> (res: u64)
        requires
            s.len() > 0,                                           // شرط مسبق: ليست فارغة
        ensures
            forall|i: int| 0 <= i < s.len() ==> res >= s[i],       // res >= كل عنصر
            exists|i: int| 0 <= i < s.len() && res == s[i],        // شرط الانتماء: res عنصر حقيقي في s!
    {
        let mut best = s[0];
        let mut idx = 1;
        while idx < s.len()
            invariant
                1 <= idx <= s.len(),
                forall|j: int| 0 <= j < idx ==> best >= s[j],      // ثابت الاستقراء: الحد الأعلى
                exists|j: int| 0 <= j < idx && best == s[j],       // ثابت الاستقراء: الانتماء للشريحة!
            decreases s.len() - idx,                               // برهان التوقف (Termination)
        {
            if s[idx] > best {
                best = s[idx];
            }
            idx += 1;
        }
        best
    }
}
```

> **لماذا يُعد شرط الانتماء `exists|i: int| 0 <= i < s.len() && res == s[i]` ضروريًا رياضيًا؟** لو كتبت `forall|i: int| 0 <= i < s.len() ==> res >= s[i]` وحدها، فإن دالة معطوبة تُرجع **`u64::MAX`** دائمًا (دون قراءة الشريحة أصلًا!) ستجتاز البرهان بنجاح لأن `u64::MAX >= s[i]` صحيحة دائمًا! إضافة `exists` في كلٍّ من `ensures` وثابت الحلقة `invariant` تُغلق هذا العقد الناقص (**Underspecification**) وتُثبت أن `res` هو فعلًا القيمة العظمى داخل `s`. كما أن `use vstd::prelude::*;` ضروري لاستيراد الماكرو `verus!` وأنواع المواصفات القياسية (`int`, `Seq`, `View`).

### تفكيك صياغة Rust للتحقق الاستنتاجي من المبادئ الأولى

تُضيف أدوات التحقق الاستنتاجي مفاهيم لغوية فوق نظام ملكية Rust لتحقيق برهان بصفر كلفة وقت التشغيل:

- **أوضاع **Verus** الثلاثة (`spec` / `proof` / `exec`):**
  1. **`spec fn` (وضع المواصفات):** دوال رياضية نقية تُعمل على أعداد صحيحة رياضية غير محدودة (`int`, `nat`) ومجموعات غير منتهية (`Seq`, `Set`)؛ لا تُنفَّذ أبدًا ولا تتحقق من الفيضان، بل تصف «ماذا» يجب أن يتحقق.
  2. **`proof fn` (وضع البرهان / اللمات `Lemmas`):** دوال تحتوي خطوات إثبات وإرشادات لمحرك Z3 (`assert`, استدعاء لمات مساعدة)؛ تُفحص استاتيكيًا ثم **تُمحى بالكامل قبل توليد كود الآلة**.
  3. **`exec fn` (وضع التنفيذ — Rust القياسي):** الكود الفعلي الذي يُترجم إلى كود آلة ويعمل في الإنتاج على أنواع محدودة (`u64`, `usize`).
- **الفرق الجوهري في Verus بين `Ghost<T>` و `Tracked<T>`:** كلاهما **صفري الحجم (`Zero-Sized`) ويُحذف بالكامل وقت الترجمة**، لكن:
  - **`Ghost<T>`** يحمل قيمة رياضية (`spec`) قابلة للنسخ بحرية (`Copy` دائمًا) مثل تاريخ منطقي أو عدّاد مجرد، ولا يخضع لقيود الملكية الخطية.
  - **`Tracked<T>`** يحمل **إذنًا خطيًا (`Linear / Affine Ghost Resource`)** يخضع لمدقّق الاستعارة في Rust (`Borrow Checker`)! يُستخدم لتمثيل أذونات الذاكرة (`PointsTo<T>`) أو أقفال التزامن في نوى الأنظمة (مثل Asterinas) لضمان أن مؤشرًا خامًا لا يُكتب إليه إلا بوجود إذن شبح حصري واحد.
- **صياغة النبوءة (`Prophecy Logic`) في **Creusot / Pearlite** (`^x` مقابل `*x`):**
  - لأي مرجع حصري `x: &mut T`، يمثّل **`*x`** القيمة **الحالية** عند دخول الدالة (بداية الاستعارة).
  - بينما يمثّل **`^x`** (تُقرأ *final value* أو *prophecy of `x`*) القيمة **النهائية** التي سيحملها المتغير عند **انتهاء الاستعارة الحصرية**.
  - لماذا يعمل هذا بأناقة فريدة في Rust؟ لأن نظام الملكية يضمن عدم وجود أي مرجع آخر يقرأ أو يكتب إلى `x` طوال عمر `&mut T` (لا `Aliasing`)؛ فبمجرد انتهاء الاستعارة تُربط النبوءة `^x` بقيمتها النهائية وتنتقل بسلاسة إلى الدالة المستدعية دون الحاجة إلى منطق فصل معقّد للذاكرة!

> **حزمة مرافقة في المستودع:** توفر حزمة [`level-12-verification`](../examples/level-12-verification/) ([`src/lib.rs`](../examples/level-12-verification/src/lib.rs)) أساسًا عمليًا قابلًا للتشغيل بأداتي `proptest` و **Kani** (`RingBuffer`، `safe_midpoint`، `clamp_u32`، `rle_encode`) وليس كود **Verus** أو **Creusot**، ويمكنك تشغيل اختباراتها عبر `cargo test --manifest-path examples/Cargo.toml -p level-12-verification`.
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق البحث الثنائي المحروس بعقود `debug_assert!` وثابت الحلقة (`binary_search_sorted`) من اختبارات فاشلة دون تبعيات خارجية في [`ex-12-invariants`](../exercises/ex-12-invariants/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-12-invariants`.

### خطأ قريب (Near-Miss)

```rust
// ❌ [runtime] كسر ثابت الحلقة (invariant) بتقليص الحد الأعلى hi إلى slice.len() - 1 في نطاق نصف مفتوح
fn binary_search_buggy(slice: &[u32], target: u32) -> Option<usize> {
    let (mut lo, mut hi) = (0usize, slice.len() - 1); // خطأ: يستثني العنصر الأخير من slice[lo..hi]!
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if slice[mid] < target {
            lo = mid + 1;
        } else if slice[mid] > target {
            hi = mid;
        } else {
            return Some(mid);
        }
    }
    None
}

fn main() {
    let xs = [2, 5, 9, 14, 21];
    assert_eq!(binary_search_buggy(&xs, 14), Some(3)); // ينجح على عنصر داخلي
    assert_eq!(binary_search_buggy(&xs, 21), Some(4)); // يفشل وقت التشغيل: يعيد None للعنصر الحدّي!
}
```

**لماذا يفشل؟** الحلقة تعتمد النطاق نصف المفتوح `slice[lo..hi]` (`while lo < hi`)، لكن تهيئة `hi = slice.len() - 1` تكسر **ثابت الحلقة (`invariant`)** منذ اللحظة الأولى لأن العنصر الأخير (`21`) يقع خارج النطاق. ينجح البحث على عنصر داخلي (`14`) ويفشل على الحافة (`21`) فينكسر **الشرط اللاحق (`ensures`)**؛ وفي **Verus/Creusot/Prusti** يرفض المحرك البرهان فورًا عند فحص تهيئة `invariant` قبل تشغيل البرنامج أصلًا.

---

## الأساس الرياضي: ثلاثيات هور (`Hoare Triples`) وأضعف شرط مسبق (`Weakest Precondition`)

كيف يحوّل Verus أو Creusot دالة Rust إلى سؤال منطقي يجيب عنه محرك Z3 بـ «صحيح لكل القيم»؟ عبر قاعدتين كلاسيكيتين:

1. **ثلاثية هور (`{P} C {Q}`):** تعني «إذا تحقق الشرط المسبق `P` (`requires`) قبل تنفيذ الشيفرة `C`، وتوقفت `C`، فإن الشرط اللاحق `Q` (`ensures`) يتحقق حتمًا بعد التنفيذ».
2. **أضعف شرط مسبق (`wp(C, Q)`):** يعمل المدقّق **عكسيًا** من الشرط اللاحق `Q` صعودًا نحو بداية الدالة ليحسب أضعف شرط يكفي لضمان `Q`:
   - للإسناد `x = e`: يكون `wp(x = e, Q) = Q[x := e]` (استبدل كل `x` في `Q` بـ `e`).
   - للتسلسل `C1; C2`: يكون `wp(C1; C2, Q) = wp(C1, wp(C2, Q))`.
   - للشرط `if b { C1 } else { C2 }`: يكون `(b ==> wp(C1, Q)) && (!b ==> wp(C2, Q))`.
   - **للحلقة `while cond` بثابت `I` ومتغير توقف `V`:** يولّد المدقّق ثلاث التزامات استقراء مستقلة بدل فكّ الحلقة:
     1. **التهيئة (`Initiation`):** `P ==> I` (الثابت صحيح قبل أول دورة).
     2. **الحفظ والتوقف (`Preservation & Termination`):** `I && cond ==> wp(body, I && 0 <= V_new < V_old)`.
     3. **النتيجة (`Postcondition`):** `I && !cond ==> Q` (عند خروج الحلقة يثبت الشرط اللاحق).
3. أخيرًا يرسل المدقّق إلى محرك SMT شرط التحقق النهائي `P ==> wp(C, Q)`؛ وبالتحديد يسأل Z3: **«هل يوجد نموذج واحد يحقق `P && !wp(C, Q)`؟»** إذا أجاب Z3 بـ **`UNSAT`**، فقد ثبت البرهان رياضيًا لكل المدخلات إلى ما لا نهاية!

---

## مُحفّزات المكمّمات (`#[trigger]`) وتشخيص انتهاء مهلة Z3 (`Timeout Triage`)

أكبر عائق عملي عند كتابة براهين **Verus** هو بطء محرك SMT أو انتهاء المهلة (`rlimit exceeded`) عند استخدام المكمّمات `forall` و `exists`:

- **كيف يتعامل Z3 مع `forall`؟** يستخدم Z3 آلية **مطابقة الأنماط (`E-Matching`)**: لا يُطبّق القاعدة `forall|i| ...` على كل الأعداد، بل ينتظر ظهور **تعبير مُحفِّز (`Trigger`)** في السياق (مثل `s[i]` أو `f(i)`) ثم يولّد نسخة من المكمّم لتلك القيمة.
- **لماذا تحدث حلقة المطابقة (`Matching Loop`)؟** إذا كتبت `forall|i: int| #[trigger] f(i) == f(i + 1)`، فكل مرة يرى Z3 التعبير `f(0)` يولّد `f(1)` ثم `f(2)` ثم `f(3)` إلى ما لا نهاية حتى ينفد حد الموارد (`rlimit`)!
- **تحديد المُحفِّز صراحةً (`#[trigger]`) أو قبول الاستنتاج التلقائي (`#![auto]`):** في Verus يمكنك وسم التعبير الآمن (الذي لا يولّد استدعاءات أعمق) بـ `#[trigger]` كسمة خارجية على التعبير، أو وضع السمة الداخلية `#![auto]` على مستوى المكمّم قبل جسم `forall` لقبول المُحفِّز الذي يستنتجه Verus تلقائيًا (مع توفر `#[auto_trigger]` و `#[all_triggers]` للتحكم في استنتاج المُحفِّزات على مستوى المكمّم):

```rust
// [أداة: يتطلب مدقّق Verus (verus-lang)]
use vstd::prelude::*;

verus! {
    spec fn is_sorted(s: Seq<u64>) -> bool {
        forall|i: int, j: int| 0 <= i < j < s.len() ==> #[trigger] s[i] <= #[trigger] s[j]
    }

    // عزل برهان محلي بـ `assert(...) by { ... }` لمنع تسرب حقائق زائدة لبقية الدالة
    proof fn lemma_first_le_last(s: Seq<u64>)
        requires s.len() >= 2, is_sorted(s),
        ensures s[0] <= s[s.len() - 1],
    {
        assert(s[0] <= s[s.len() - 1]) by {
            // يطابق Z3 المُحفّزين s[0] و s[s.len() - 1] فورًا دون تلويث السياق الخارجي
            assert(0 <= 0 < s.len() - 1 < s.len());
        };
    }
}
```

**قائمة تشخيص سريعة لانتهاء مهلة Z3 (`Timeout Triage`) وأخطاء البرهان:**
1. **اقسم البرهان محليًا:** لفّ الخطوات الفرعية بـ `assert(P) by { ... }` أو افصلها في `proof fn` مستقلة؛ الحقائق الداخلية لا تُثقل بقية الدالة.
2. **أخفِ المواصفات الثقيلة (`#[verifier::opaque]` + `reveal(...)`):** لا تكشف جسم دالة `spec fn` معقّدة إلا في السطر الذي تحتاجها فيه.
3. **قِس الاستهلاك بـ `--profile` / `--rlimit`:** شغّل Verus مع `--profile` لتعرف أي مكمّم استهلك آلاف الاستدعاءات، وأصلح `#[trigger]` بدل رفع `--rlimit` عشوائيًا!
4. **اربط `exec` بـ `spec` عبر سمة `View` (`@`):** في كلٍّ من Verus و Creusot، يُحوّل عامل الرؤية `v@` بنية تنفيذية محدودة (مثل `&[u64]` أو `Vec<u64>`) إلى متتالية رياضية نقية `Seq<u64>` خالية من تفاصيل الذاكرة لتبسيط شروط التحقق.

| رسالة فشل Verus / Z3 | السبب الجذري المعتاد | الإصلاح المباشر |
| --- | --- | --- |
| `invariant not satisfied before loop` | التهيئة قبل `while` لا تحقق ثابت الحلقة (مثل `idx = 0` مع `1 <= idx`) | صحّح التهيئة أو عدّل الحد الأدنى في `invariant` |
| `invariant not satisfied at end of loop body` | جسم الحلقة كسر الثابت أو نسي خطوة استقراء (مثل فقدان `exists` للانتماء) | أضف `assert(...)` وسيطة داخل الحلقة لتوجيه Z3 للفرع الجديد |
| `postcondition not satisfied` | ثابت الحلقة أضعف مما يلزم لاستنتاج `ensures` بعد خروج الحلقة | قوِّ `invariant` بحيث يستلزم `invariant && !cond ==> ensures` |
| `possible arithmetic underflow/overflow` | عملية حسابية في وضع `exec` قد تتجاوز حدود `u64`/`usize` | أضف حدًا علويًا في `requires` أو `invariant` (مثل `idx < s.len()`) |
| `rlimit exceeded` (انتهاء المهلة) | حلقة مطابقة (`Matching Loop`) في `forall` أو تكدّس حقائق في دالة ضخمة | اضبط `#[trigger]`، واعزل الخطوات بـ `assert(...) by { ... }` و `opaque` |

---

## عقود عملية في **Creusot** و **Prusti** جنبًا إلى جنب مع Verus

لتتضح الفروق الهندسية بين الأدوات الثلاث، انظر كيف يُكتب عقد تعديل مرجع حصري (`&mut`) في **Creusot** وعقد دالة نقية في **Prusti**:

### 1. عقد **Creusot** باستخدام نبوءة Pearlite (`*x` و `^x`)

```rust
// [أداة: يتطلب مدقّق Creusot (creusot_contracts) فوق Why3]
use creusot_contracts::*;

// *x هي القيمة عند الدخول، و ^x هي القيمة النهائية عند انتهاء الاستعارة الحصرية &mut u32،
// وعامل الرؤية `@` يحوّل الأعداد المحدودة إلى أعداد صحيحة رياضية (Int) بلا فيضان داخل Pearlite
#[requires((*x)@ < u32::MAX@)]
#[ensures((^x)@ == (*x)@ + 1)]
pub fn increment_in_place(x: &mut u32) {
    *x += 1;
}

// عرض المصفوفة كمتتالية رياضية عبر عامل الرؤية `@` في Pearlite
#[requires(s@.len() > 0)]
#[ensures(result == s@[0])]
pub fn first_elem(s: &[u64]) -> u64 {
    s[0]
}
```

### 2. عقد **Prusti** باستخدام `#[requires]`, `#[ensures]`, و `body_invariant!`

```rust
// [أداة: يتطلب مدقّق Prusti (prusti_contracts) فوق محرك Viper]
use prusti_contracts::*;

#[pure] // دالة نقية يُسمح باستدعائها داخل العقود الرياضية
fn is_even(n: u32) -> bool {
    n % 2 == 0
}

#[requires(n <= 10_000)]
#[ensures(result == n * 2 && is_even(result))]
pub fn double_checked(n: u32) -> u32 {
    let mut acc = 0u32;
    let mut i = 0u32;
    while i < n {
        body_invariant!(i <= n && acc == i * 2);
        acc += 2;
        i += 1;
    }
    acc
}
```

## مقارنة أدوات التحقق الاستنتاجي الثلاث في Rust

| الأداة | المحرك والمنطق الأساسي | نقاط القوة الأبرز | الاستخدام الأشهر |
| --- | --- | --- | --- |
| **Verus** | **Z3** + أوضاع `spec`/`proof`/`exec` و `Ghost`/`Tracked` | برهنة **أنظمة متزامنة ونوى أنظمة تشغيل** (مثل Asterinas و IronKV) دون كلفة وقت تشغيل | أنظمة تشغيل، أنظمة موزعة، وبنى منخفضة المستوى |
| **Creusot** | **Why3** (Z3 / CVC5 / Alt-Ergo) + **Prophecy Logic (`^x`)** | معالجة أنيقة للمراجع الحصرية (`&mut T`) والسمات (`Traits`) | خوارزميات، هياكل بيانات، ومكتبات `std` |
| **Prusti** | **Viper** (ETH Zürich) | عقود مباشرة (`#[requires]` / `#[ensures]` / `#[pure]`) على Rust آمن | تعليم وتطبيق العقود الرياضية في المكتبات الآمنة |

## لماذا يعمل هكذا ومتى يتوقف؟

- **ما هو الكود الشبح (`Ghost` / `Tracked` / `spec fn`) في Verus؟** هو دوال وأذونات رياضية تُكتب فقط لإثبات البرهان وقت التحقق، ثم **تُحذف بالكامل قبل توليد كود الآلة** — صفر بايت وصفر دورة معالج في الإنتاج!
- **لماذا يتطلب التحقق الاستنتاجي جهدًا بشريًا أكبر من Kani؟** لأن محرك SMT لا يستنتج وحده **ثابت الحلقة (`invariant`)** و **برهان التوقف (`decreases`)** و **مُحفّزات المكمّمات (`#[trigger]`)**؛ المهندس يكتب العقد وثابت الحلقة، والمحرك يتحقق من البرهان آليًا **لكل الأحجام غير المحدودة**.

## خطأ شائع

> **الخطأ:** كتابة شرط لاحق ناقص (`Underspecification`) مثل `forall|i| res >= s[i]` دون شرط الانتماء `exists|i| res == s[i]`، أو الاعتقاد بأن `debug_assert!` يكافئ العقود الصورية.
> **التصحيح:** العقد الناقص يسمح لدالة معطوبة (تُرجع `u64::MAX`) باجتياز البرهان! دقّق دائمًا في اكتمال `ensures`، وتذكّر أن `debug_assert!` يُفحص فقط على المدخلات التي شغّلتها في وضع `debug` ويُحذف في `release`، بينما عقد Verus/Creusot/Prusti يُبرهَن استاتيكيًا لكل المدخلات إلى ما لا نهاية.

## توقّع النتيجة

ما الشرط الذي يضمن **توقف (`Termination`)** حلقة `while lo < hi` في البحث الثنائي أعلاه؟

```rust
fn main() {
    let (lo, mut hi) = (0usize, 10usize);
    let mut steps = 0;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        hi = mid; // أصعب حالة: النطاق ينكمش دائمًا لأن mid < hi ما دام lo < hi
        steps += 1;
    }
    println!("terminated in {steps} steps");
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`terminated in 4 steps`**؛ لأن التعبير **`hi - lo`** (متغير `decreases`) يتناقص بصرامة في كل دورة (`10 -> 5 -> 2 -> 1 -> 0`): ففي الفرع الأول `lo` يصبح `mid + 1 > lo`، وفي الفرع الثاني `hi` يصبح `mid < hi` (لأن القسمة الصحيحة تُقرّب لأسفل)، لذا يستحيل وقوع حلقة لا نهائية!

</details>

## تحدي

اكتب دالة `linear_max(s: &[u64]) -> Option<u64>` مع تعليقات واضحة تحدد: الشرط المسبق (`requires`)، ثابت الحلقة (`invariant` شاملًا الحد الأعلى والانتماء)، والشرط اللاحق (`ensures` شاملًا `forall` و `exists`)، وتحقق في `main` أن النتيجة `>=` كل عنصر وتنتمي فعلًا للشريحة.

<details>
<summary>الحل المقترح</summary>

```rust
// requires: لا شروط مسبقة (تقبل شريحة فارغة بأمان)
// ensures: None iff s.is_empty(); Some(m) ==> (exists i. s[i] == m) && (forall i. m >= s[i])
fn linear_max(s: &[u64]) -> Option<u64> {
    let (&first, rest) = s.split_first()?;
    let mut best = first;
    // invariant: (forall j < idx. best >= s[j]) && (exists j < idx. best == s[j])
    for &x in rest {
        if x > best { best = x; }
    }
    Some(best)
}

fn main() {
    assert_eq!(linear_max(&[]), None);
    let data = [4, 99, 12, 99, 3];
    let m = linear_max(&data).unwrap();
    assert!(data.contains(&m) && data.iter().all(|&x| m >= x));
    println!("max={m} contract verified");
}
```

</details>

---

- **Verus** و **Creusot** و **Prusti** تُبرهن صحة الكود لكل الأحجام (بلا حدّ `unwind`) عبر تحويل ثلاثيات هور (`{P} C {Q}`) وأضعف الشروط المسبقة (`wp`) إلى شروط تحقق لـ Z3/Why3/Viper.
- اكتمال العقد ضروري بقدر البرهان: أضف شرط الانتماء `exists` بجانب `forall` في `ensures` و `invariant`، واستخدم `use vstd::prelude::*;` في Verus، واضبط `#[trigger]` و `assert(...) by { ... }` لتفادي انتهاء مهلة Z3.
- استوعب الفرق بين أوضاع Verus (`spec`/`proof`/`exec`) و `Ghost` مقابل `Tracked`، وبين `*x` (القيمة الحالية) و `^x` (القيمة النهائية/النبوءة) في Creusot، فجميعها تُمحى وقت الترجمة بصفر كلفة تشغيل.

**المصادر:** [Verus Guide (`verus-lang.github.io`)](https://verus-lang.github.io/verus/guide/)، [Creusot Documentation](https://github.com/creusot-rs/creusot)، [Prusti User Guide (ETH Zürich)](https://viperproject.github.io/prusti-dev/user-guide/) | **السابق:** [12.2 فحص النماذج المحدود بـ **Kani** (`Bounded Model Checking`)](02-bounded-model-checking-kani.md) | **التالي:** [12.4 تصميم الثوابت الموجَّه بالبرهان (`Proof-Oriented Invariant Design`)](04-proof-oriented-invariant-design.md)
