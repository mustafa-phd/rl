# 12.2 فحص النماذج المحدود بـ **Kani** (`Bounded Model Checking`)

الاختبار الخصائصي (`proptest`) يجرّب آلاف العينات العشوائية، لكنه قد يُفوّت قيمة نادرة جدًا. **فحص النماذج المحدود (`Bounded Model Checking`)** عبر أداة **Kani** (من AWS) يحوّل دالتك إلى معادلات منطقية ليثبت على **جميع المدخلات الممكنة** (مثل كل أزواج `u32` البالغة $2^{64}$) استحالة الـ `panic!` والفيضان والقسمة على صفر — أو يخرج **مثالًا مضادًا (`Counterexample`)** خلال ثوانٍ.

**خريطة الدرس:** برنامج عملي قصير يكشف مثالًا مضادًا للفيضان في القسمة السقفية ويصلحه ← النموذج الذهني للتنفيذ الرمزي مقابل الاختبار العشوائي ← بدائيات Kani وكتابة أول حزمة برهان ← كشف البراهين الفارغة والمدخلات المركّبة ← مقارنة الاختبار التقليدي والخصائصي والرمزي ← ملحق التحصين المتقدّم للإنتاج.

## مثال عملي: مثال مضاد للفيضان في القسمة السقفية

**المشكلة:** صيغة القسمة السقفية الشائعة `(n + d - 1) / d` تنجح في كل الأمثلة اليومية لكنها تفيض فورًا عند القيم الحدية القريبة من `u32::MAX` التي تُفلت من الاختبار العشوائي.

**التشبيه:** فكّر في **فحص النماذج المحدود (`Kani`)** كـ **آلة أشعة سينية تفحص جميع الأزواج الرياضية دفعةً واحدة بدل سحب عيّنات عشوائية**: فتستخرج فورًا الزوج المضاد `(u32::MAX, 2)`، ويتوقف التشبيه عند الحلقات غير المحدودة حيث يحتاج Kani إلى سقف فكّ `unwind(N)`.

```rust
fn ceil_div_u32(n: u32, d: u32) -> Option<u32> {
    if d == 0 { None } else if n == 0 { Some(0) } else { Some(1 + (n - 1) / d) }
}
fn main() -> Result<(), &'static str> {
    let n = u32::MAX; // مثال مضاد يكتشفه Kani فورًا ضد (n + d - 1) / d
    let d = 2u32;
    let naive_overflow = n.checked_add(d - 1).is_none();
    let safe_result = ceil_div_u32(n, d).ok_or("unexpected division by zero")?;
    assert!(naive_overflow && ceil_div_u32(10, 0).is_none() && ceil_div_u32(0, 7) == Some(0));
    assert_eq!(safe_result, (u32::MAX / 2) + 1);
    println!("counterexample=({n}, {d}): naive_overflow={naive_overflow}, safe={safe_result}");
    // counterexample=(4294967295, 2): naive_overflow=true, safe=2147483648
    Ok(())
}
```

**شرح خطوةً بخطوة:**
1. يثبت `n.checked_add(d - 1).is_none()` أن الصيغة الساذجة تفيض عند المثال المضاد `(u32::MAX, 2)`.
2. تعالج `ceil_div_u32` حالتَي `d == 0` و`n == 0` ثم تحسب `1 + (n - 1) / d` بلا أي جمع قد يفيض، فتعيد `2147483648` بأمان تام.
3. الآن نفهم كيف يبرهن محرّك **Kani** هذه الخواص على كامل فضاء المدخلات خطوةً بخطوة.

---

## 1. النموذج الذهني: التنفيذ الرمزي (`Symbolic Execution`) مقابل الاختبار

**المشكلة:** اختبار 10,000 عينة عشوائية من أزواج `(u32, u32)` يغطّي جزءًا ضئيلًا لا يُذكر من $2^{64}$ زوجًا، فتفلت القيم الحدية القريبة من `u32::MAX`.

**التشبيه:** بدل البحث باليد عن إبرة في كومة قش حجمها $2^{64}$، يحوّل التنفيذ الرمزي الكومة إلى معادلة جبرية يبرهن فيها محرّك حسم منطقي (**`SAT`/`SMT`** — محركات قابلية الإشباع المنطقي والنظريات الرياضية) استحالة وجود أي إبرة — أو يخرج إحداثياتها فورًا. **حدود التشبيه:** يظل هذا البرهان «محدودًا» (`Bounded`) بعدد لفّات الحلقة `unwind(N)`، فلا يغني عن الاستقراء الرياضي للحلقات غير المحدودة.

يعمل **التنفيذ الرمزي (`Symbolic Execution`)** في Kani بثلاث خطوات:
1. **متغير رمزي بدل رقم ملموس:** بدل تمرير الرقم `10`، يُنشئ Kani متغيرًا رمزيًا يمثّل **كل البتات الممكنة** للنوع `u32` دفعةً واحدة.
2. **تحويل الكود إلى سؤال منطقي:** يترجم Kani مسارات الدالة إلى صيغة منطقية يُسلّمها لمحرّك **SAT/SMT** ويسأله: *«هل توجد أي تركيبة بتات تُحدث فيضانًا أو قسمة على صفر أو كسر `assert!`؟»*
3. **إجابتان حاسمتان فقط:** إما **برهان رياضي شامل** ضمن الحد المحدود، أو **مثال مضاد ملموس (`Counterexample`)** يفضح القيمة المسبِّبة للعطل فورًا.

---

## 2. بدائيات Kani وكتابة أول حزمة برهان `#[kani::proof]`

**المشكلة:** كيف نكتب برهانًا رمزيًا لدالتنا في Rust دون كسر `cargo test` الاعتيادي ودون تعليق محرك SAT في حلقة لا نهائية؟

**التشبيه:** تشبه حزمة البرهان قائمة فحص إقلاع طائرة تتحقق من كل وضعية ممكنة للمفاتيح، مع تحديد سقف زمني لكل خطوة كي لا تدور القائمة إلى الأبد. **حدود التشبيه:** سقف فكّ الحلقات `#[kani::unwind(N)]` يجب أن يزيد بـ 1 على أقصى عدد لفّات ليشمل فحص الخروج الأخير.

تحتاج إلى خمس بدائيات فقط: `#[cfg(kani)]` لعزل حزم البرهان عن `cargo build`/`cargo test`، و`#[kani::proof]` كبداية للبرهان، و`kani::any()` لإنشاء متغير رمزي يمثّل كل قيم النوع، و`kani::assume(cond)` لتقييد المدخلات المسموحة، و`#[kani::unwind(N)]` لتحديد سقف فكّ الحلقات (`N - 1` لفّة زائد فحص خروج). نبدأ ببرهان `ceil_div_u32` على جميع أزواج `u32` ($2^{64}$ حالة!):

```rust
// [أداة: يتطلب cargo-kani — شغّله عبر `cargo kani`]
#[cfg(kani)]
#[kani::proof]
fn prove_ceil_div_all_u32() {
    let n: u32 = kani::any();
    let d: u32 = kani::any();
    match ceil_div_u32(n, d) {
        None => assert_eq!(d, 0),
        Some(q) => {
            assert!(d > 0);
            let exp = (u64::from(n) + u64::from(d) - 1) / u64::from(d);
            assert_eq!(u64::from(q), exp);
        }
    }
}
```

**شرح خطوةً بخطوة:**
1. يُنشئ `kani::any()` زوجًا رمزيًا `(n, d)` يمثّل جميع أزواج `u32` الممكنة في آنٍ واحد.
2. يتحقق فرع `None` من أن القسمة لم تفشل إلا عند `d == 0`، ويتحقق فرع `Some(q)` من تطابق الناتج مع الصيغة الرياضية بحساب `u64` الآمن من الفيضان.
3. الآن ننتقل إلى دالة تحتوي على حلقة `for` على مصفوفة طولها `8`، حيث نضبط `#[kani::unwind(9)]` ليشمل 8 لفّات زائد فحص خروج تاسع:

```rust
// [أداة: يتطلب cargo-kani — شغّله عبر `cargo kani`]
#[cfg(kani)]
#[kani::proof]
#[kani::unwind(9)]
fn prove_bounded_sum() {
    let arr: [u8; 8] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= arr.len());
    let mut sum: u16 = 0;
    for i in 0..n {
        sum += u16::from(arr[i]);
    }
    assert!(sum <= (n as u16) * 255);
}
```

**شرح خطوةً بخطوة:**
1. يقيّد `kani::assume(n <= arr.len())` الفضاء بالمدخلات المشروعة حتى لا تفشل الفهرسة خارج الحدود.
2. يجمع Kani رمزيًا عناصر المصفوفة في `u16` (بحد أقصى `8 * 255 = 2040` بلا فيضان) ويتحقق من `sum <= n * 255` لكل مصفوفة `[u8; 8]` ممكنة.
3. لو نسيت زيادة `unwind` إلى `9` وكتبت `8`، سينبّهك Kani برسالة `unwinding assertion failed` كي لا تقع في برهان ناقص.

- **حزمة مرجعية للمقارنة بعد الحل ([`level-12-verification`](../examples/level-12-verification/)):** دوال `safe_midpoint` و `clamp_u32` في [`src/math_rle.rs`](../examples/level-12-verification/src/math_rle.rs)، وآلة الحالة `VerifiedTx` في [`src/tx.rs`](../examples/level-12-verification/src/tx.rs) (مع إعادة التصدير في [`src/lib.rs`](../examples/level-12-verification/src/lib.rs)).
- **براهين Kani المرجعية:** حزم `#[kani::proof]` وعقود الدوال في [`src/kani_proofs.rs`](../examples/level-12-verification/src/kani_proofs.rs) و[`src/queue.rs`](../examples/level-12-verification/src/queue.rs).
- **أوامر التحقق المرجعية:** `cargo test --manifest-path examples/Cargo.toml -p level-12-verification` أو `cargo kani -Z function-contracts -Z stubbing` (مطابقًا لـ [`verify_formal.sh`](../examples/level-12-verification/verify_formal.sh)).
- **مختبر البداية العملي (`Starter Lab` — ابدأ هنا):** طبّق `safe_midpoint` و `clamp_u32` في [`ex-12-invariants`](../exercises/ex-12-invariants/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-12-invariants`.

---

## 3. كشف البراهين الفارغة (`Vacuous Truth`) بـ `kani::cover!` و `kani::Arbitrary`

**المشكلة:** قد يطبع Kani نتيجة `VERIFICATION:- SUCCESSFUL` ليس لأن كودك سليم، بل لأن شروط `kani::assume` متناقضة فاستبعدت كل المدخلات — وهو فخ **البرهان الفارغ (`Vacuous Truth`)**.

**التشبيه:** يشبه ذلك جرس إنذار حريق لا يرنّ أبدًا لأن بطاريته منزوعة؛ فتظن المبنى آمنًا بينما الجهاز معطّل! ويمثّل `kani::cover!` زر «اختبار الجرس» الذي يثبت وصول مدخل واحد على الأقل. **حدود التشبيه:** نجاح `cover!` يؤكد وجود مسار واحد قابل للوصول، ولا يغني عن فحص `assert!` على كامل الفضاء.

يُجبر **`kani::cover!(cond, "msg")`** محرك Kani على إثبات وجود مثال واحد يحقق الشرط (`SATISFIED`)؛ فإن طبع `UNSATISFIABLE` اكتشفت فورًا أن فرضياتك أفرغت فضاء البحث:

```rust
// [أداة: يتطلب cargo-kani — شغّله عبر `cargo kani`]
#[cfg(kani)]
#[kani::proof]
fn prove_discount_with_reachability() {
    let price: u32 = kani::any();
    let tier: u8 = kani::any();
    kani::assume(price <= 100_000 && tier <= 2);
    let final_price = match tier {
        0 => price,
        1 => price - price / 10,
        _ => price - price / 4,
    };
    assert!(final_price <= price);
    kani::cover!(tier == 2 && final_price < price, "tier 2 reachable");
}
```

**شرح خطوةً بخطوة:**
1. تقبل الحزمة كل سعر حتى `100_000` ومستوى خصم `0..=2` وتبرهن أن السعر النهائي لا يتجاوز الأصلي أبدًا.
2. يتحقق `kani::cover!` أن فرع الخصم الأكبر (`tier == 2`) قابل للوصول فعلًا ويُحدث خصمًا حقيقيًا (`final_price < price`).
3. وبدل تكرار `kani::assume(...)` في كل حزمة برهان لهياكل مجالك، نفّذ سمة **`kani::Arbitrary`** على الهيكل نفسه ليولّد `kani::any()` قيمًا رمزية تحترم ثوابت الهيكل تلقائيًا:

```rust
// [أداة: يتطلب cargo-kani — شغّله عبر `cargo kani`]
#[derive(Clone, Copy)]
struct PacketHeader(u8, u16);
#[cfg(kani)]
impl kani::Arbitrary for PacketHeader {
    fn any() -> Self {
        let version: u8 = kani::any();
        let payload_len: u16 = kani::any();
        kani::assume((version == 1 || version == 2) && payload_len <= 1400);
        Self(version, payload_len)
    }
}
```

**شرح خطوةً بخطوة:**
1. تحصر `impl kani::Arbitrary` ثوابت `PacketHeader` (`version` يساوي 1 أو 2 و `payload_len <= 1400`) في موضع واحد مركزي.
2. يولّد `kani::any()` لكل حقل قيمةً رمزيةً ثم يقيّدها `kani::assume` قبل إرجاع الترويسة الصالحة.

ثم نستدعي `kani::any()` مباشرةً في حزمة البرهان للتحقق من سقف `MTU`:

```rust
// [أداة: يتطلب cargo-kani و PacketHeader أعلاه — شغّله عبر `cargo kani`]
#[cfg(kani)]
#[kani::proof]
fn prove_header_mtu() {
    let hdr: PacketHeader = kani::any();
    assert!(usize::from(hdr.1) + 20 <= 1500);
}
```

**شرح خطوةً بخطوة:**
1. تستدعي الحزمة `let hdr: PacketHeader = kani::any();` فتحصل على ترويسة رمزية صالحة دون تكرار شروط `assume`.
2. يبرهن `assert!` أن مجموع الحمولة والترويسة (20 بايتًا) لا يتجاوز سقف **وحدة الإرسال القصوى (`MTU`)** (`1500`) لأي ترويسة صالحة.

---

## 4. مقارنة: `cargo test` مقابل `proptest` مقابل **Kani**

**المشكلة:** متى تكتفي باختبارات الوحدة أو `proptest`، ومتى تحتاج إلى **Kani** لاكتشاف أعطال حسابية نادرة لا تصيبها العينات العشوائية؟

**التشبيه:** الاختبارات اليدوية تشبه **فحص بضع تذاكر عشوائية**، و`proptest` يشبه **تفتيش آلاف التذاكر**، أما **Kani** فيشبه **فحص قالب الطباعة نفسه** لبرهنة خلوّ كل تذكرة ممكنة من العيب. **حدود التشبيه:** يواجه Kani انفجار الحالات في الحلقات غير المحدودة ما لم يُقيَّد بحد `unwind`.

يوضّح الجدول التالي الفارق بين مستويات التحقق الثلاثة من حيث التغطية والآلية وما تفحصه كل أداة تلقائيًا وحدودها العملية:

| المعيار | `cargo test` | `proptest` / `cargo-fuzz` | **Kani (Bounded Model Checking)** |
| --- | --- | --- | --- |
| التغطية | بضع حالات يدوية فقط | آلاف/ملايين عينات عشوائية | **100% من كل القيم الممكنة** ضمن حد `unwind` |
| آلية العمل | تنفيذ فعلي | تنفيذ عشوائي متكرر | **تنفيذ رمزي + محرّك SAT/SMT** |
| ماذا يفحص تلقائيًا؟ | `assert!` فقط | `assert!` + `panic!` | `assert!` و `panic!` + **الفيضان والقسمة على صفر وسلامة المؤشرات** |
| الحد الرئيسي | يغفل الحالات الحدية | قد يفوّت قيمة نادرة جدًا | **انفجار الحالات** في الحلقات غير المحدودة |

### خطأ قريب (Near-Miss)

تبدو صيغة المنتصف التقليدية `(a + b) / 2` صحيحة على الأعداد الصغيرة في اختبارات الوحدة، لكنها تفيض فورًا عند القيم الكبيرة التي يكتشفها `Kani` رمزيًا:

```rust
// ❌ [runtime] جمع غير محمي في (a + b) / 2 ينجح على القيم الصغيرة ويفيض عند مثال Kani المضاد
fn naive_midpoint(a: u32, b: u32) -> u32 {
    (a + b) / 2 // فيضان u32 عندما يكون a + b > u32::MAX!
}

assert_eq!(naive_midpoint(10, 20), 15); // ينجح في اختبار وحدة بسيط
let _ = naive_midpoint(2_147_483_648, 2_147_483_648); // يفيض ويطلق panic! وقت التشغيل
```

**شرح خطوةً بخطوة:**
1. تنجح `naive_midpoint(10, 20)` على الأعداد الصغيرة، لكن الصيغة `(a + b) / 2` تفيض في `u32` عند مثال Kani المضاد `(2_147_483_648, 2_147_483_648)` فتطلق `panic!` في `debug` (أو تلتف صامتًا إلى `0` في `release`).
2. أما `a + (b - a) / 2` فتتطلب `a <= b` وإلا وقع نقصان فيضان في `b - a`؛ ولأي زوج `u32` استخدم `u32::midpoint` القياسية (أو طبّق `safe_midpoint` في [`exercises/ex-12-invariants/src/lib.rs`](../exercises/ex-12-invariants/src/lib.rs)).

## لماذا يعمل هكذا ومتى يتوقف؟

- **ما معنى «محدود» (`Bounded`)؟** يفكّ Kani الحلقات حتى `#[kani::unwind(N)]`؛ فإن انتهت الحلقة ضمن `N - 1` لفة فالبرهان كامل 100%، وإن لم تنتهِ يُحذّرك (`unwinding assertion failed`) كي لا تُخدع ببرهان ناقص.
- **ما الذي لا يفحصه Kani في كود `unsafe`؟** لا يتحقق Kani افتراضيًا من قواعد **الاستعارة المتداخلة (`Stacked Borrows` / `Tree Borrows`)** ولا من **سباقات البيانات متعددة الخيوط (`Data Races`)**؛ لذلك يقرن المهندسون **Kani** بمُفسّر Rust الرسمي **Miri** عند تدقيق `unsafe`.

## خطأ شائع

> **الخطأ:** كتابة `kani::assume(result_is_ok)` بدل `assert!(result_is_ok)` على المخرجات، أو نسيان `kani::cover!` بعد عدة شروط `assume`.
> **التصحيح:** `kani::assume` لتقييد **المدخلات المسموحة فقط** (`Preconditions`)، بينما `assert!` للخاصية التي تريد برهنتها (`Postconditions`)؛ و `kani::cover!` يكشف الفرضيات المتناقضة.

## توقّع النتيجة

لماذا يكتشف Kani علة في الدالة `is_power_of_two_buggy(x)` ويُنتج مثالًا مضادًا فوريًا؟

```rust
fn is_power_of_two_buggy(x: u32) -> bool {
    (x & (x.wrapping_sub(1))) == 0 // نسيان شرط x != 0!
}

println!("buggy(0)={}, std(0)={}", is_power_of_two_buggy(0), 0u32.is_power_of_two());
```

<details>
<summary>تحقق من توقعك</summary>

ستطبع **`buggy(0)=true, std(0)=false`**؛ لأن `0 & u32::MAX == 0`! لو كتبت `assert_eq!(is_power_of_two_buggy(x), x.is_power_of_two())` مع `let x: u32 = kani::any();` سيجد Kani المثال المضاد **`x = 0`** خلال أجزاء من الثانية.

</details>

## تحدي

اكتب دالة `snap_to_step(val: u32, step: u32) -> u32` تفترض الشرط المسبق `step > 0` وتعيد أكبر مضاعف لـ `step` لا يتجاوز `val`، وتضمن `res <= val` و `res % step == 0` و `val - res < step`، ثم اختبرها على الحالات الحدية (`0` و `u32::MAX`).

<details>
<summary>الحل المقترح</summary>

```rust
fn snap_to_step(val: u32, step: u32) -> u32 {
    assert!(step > 0); // شرط مسبق واضح (في Kani يُقابله #[kani::requires(step > 0)])
    val - (val % step)
}
let cases = [(0, 8, 0), (15, 8, 8), (16, 8, 16), (u32::MAX, 16, u32::MAX - 15)];
for (v, step, exp) in cases {
    let r = snap_to_step(v, step);
    assert!(r <= v && r % step == 0 && (v - r) < step && r == exp);
}
println!("snap_to_step properties verified");
// snap_to_step properties verified
```

**شرح خطوةً بخطوة:**
1. تطرح `val - (val % step)` الباقي بعد تأكيد `step > 0` فتُعيد أقرب مضاعف لـ `step` لا يتجاوز `val`.
2. تتحقّق الحالات الحدية (بما فيها `u32::MAX`) من الشروط اللاحقة `r <= v` و`r % step == 0` و`(v - r) < step` بلا فيضان.

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

بعد إتقان حزم البرهان الأساسية، يغطّي هذا الملحق خط أنابيب Kani الداخلي، وتجريد الدوال الثقيلة، وعقود الدوال التركيبية، وتشخيص انفجار الحالات في خطوط التكامل المستمر (**CI** — *Continuous Integration*).

### 1. خط أنابيب `MIR -> GotoC -> CBMC` وقراءة حالات التقرير

عند تشغيل `cargo kani`، يترجم المترجم شيفرة Rust عبر التمثيل الوسيط `MIR` (*Mid-level Intermediate Representation*) إلى `GotoC`، ثم يفكّ محرّك **`CBMC`** (*C Bounded Model Checker*) الحلقات حتى حدّ `unwind(N)` ويسلّم المعادلة المنطقية لمحرك SAT مثل **`CaDiCaL`** أو **`Kissat`**:

```text
  Rust Source (#[kani::proof])
        │
        ▼  rustc --cfg kani
     [ MIR ] ──► [ GotoC ] ──► [ CBMC Unwinding (N) ] ──► [ SAT: CaDiCaL / Kissat ]
                                                                   │
                                       ┌───────────────────────────┴───────────────────────────┐
                                       ▼                                                       ▼
                            [ SUCCESS + cover! SATISFIED ]                    [ FAILURE + Counterexample ]
                            برهان كامل ضمن حد unwind(N)                       ──► --concrete-playback
                                                                                  (يولّد #[test] لـ CI)
```

| حالة الفحص | المعنى الهندسي الدقيق | الإجراء المطلوب |
| --- | --- | --- |
| **`SUCCESS`** | ثبُت رياضيًا تحقق الشرط لكل المدخلات ضمن حد `unwind` | تحقّق فقط من عدم وجود `UNREACHABLE` مريبة |
| **`FAILURE`** | وجد محرّك SAT مثالًا مضادًا يكسر الخاصية أو يُطلق `panic!` | شغّل `--concrete-playback=print` لاستخراج القيم |
| **`UNREACHABLE`** | لا مسار يصل لهذا السطر (غالبًا `kani::assume` متناقض) | راجع شروط `assume` وأضف `kani::cover!` |
| **`SATISFIED`** | أُثبت وجود مدخل واحد على الأقل يحقق شرط `cover!` | يؤكد أن فرضيات الحزمة غير فارغة |
| **`UNSATISFIABLE`** | يستحيل تحقق شرط `cover!` تحت الفرضيات الحالية | خفّف `kani::assume` أو أصلح المنطق |

### 2. التجريد بـ `#[kani::stub]` مقابل العقود المُبرهَنة `#[kani::stub_verified]`

عندما تستدعي دالتك شفرة ثقيلة على محرك SAT (مثل التجزئة `SHA-256` أو `getrandom` أو **واجهة الدوال الأجنبية `FFI`**)، استخدم **`#[kani::stub(original, replacement)]`** لاستبدالها بدالة بديلة (**Stub**) تمثّل **تقريبًا فوقيًا (`Over-approximation`)** لسلوك الأصل (مثل إرجاع `kani::any()` لا ثابت `0` حتى لا تخفي أخطاءً حقيقية):

```rust
// [أداة: يتطلب cargo-kani — شغّله عبر `cargo kani -Z stubbing`]
fn fetch_entropy_from_os() -> u64 {
    0xDEAD_BEEF
}
#[cfg(kani)]
fn symbolic_entropy_stub() -> u64 {
    kani::any() // تقريب فوقي: يمثّل أي قيمة u64 ممكنة!
}
#[cfg(kani)]
#[kani::proof]
#[kani::stub(fetch_entropy_from_os, symbolic_entropy_stub)]
fn prove_nonce_framing() {
    let nonce = fetch_entropy_from_os();
    assert_eq!((nonce ^ 0x5A5A_5A5A_5A5A_5A5A) ^ 0x5A5A_5A5A_5A5A_5A5A, nonce);
}
```

**شرح خطوةً بخطوة:**
1. تستبدل السمة `#[kani::stub(fetch_entropy_from_os, symbolic_entropy_stub)]` الدالة الأصلية بـ `symbolic_entropy_stub` أثناء التحقق فقط.
2. تُعيد `symbolic_entropy_stub` القيمة الرمزية `kani::any()` كتقريب فوقي يغطي جميع قيم `u64` بدل قيمة ثابتة قد تُخفي أخطاءً حقيقية.
3. تبرهن `prove_nonce_framing` أن تطبيق العملية البتّية الحصرية (`XOR`) مرتين بالقناع `0x5A5A_5A5A_5A5A_5A5A` يعيد `nonce` الأصلي لكل القيم الممكنة.

أما لتقسيم البرهان دون أي افتراضات غير مبرهَنة (**Modular Verification**)، فاستخدم **عقود الدوال (`Function Contracts`)**: تبرهن الدالة الفرعية مرة واحدة بـ `#[kani::proof_for_contract(callee)]` ثم تستبدلها بعقدها في الدالة الكبرى بـ **`#[kani::stub_verified(callee)]`**:

نعرّف أولًا عقد الدالة الفرعية `saturate_add_capped` ونبرهنه مرةً واحدةً عبر `#[kani::proof_for_contract]`:

```rust
// [أداة: يتطلب cargo-kani — شغّله عبر `cargo kani -Z function-contracts -Z stubbing`]
#[cfg_attr(kani, kani::requires(a <= cap))]
#[cfg_attr(kani, kani::ensures(|&r| r >= a && r <= cap
    && u64::from(r) == (u64::from(a) + u64::from(b)).min(u64::from(cap))))]
fn saturate_add_capped(a: u32, b: u32, cap: u32) -> u32 {
    a.saturating_add(b).min(cap)
}
#[cfg(kani)]
#[kani::proof_for_contract(saturate_add_capped)]
fn verify_saturate_add_contract() {
    let _ = saturate_add_capped(kani::any(), kani::any(), kani::any());
}
```

**شرح خطوةً بخطوة:**
1. يُعلن `kani::requires(a <= cap)` الشرط المسبق، ويُثبت `kani::ensures` أن الناتج محصور في `[a..=cap]` ويطابق الجمع المقيّد دون فيضان.
2. تُبرهن حزمة `verify_saturate_add_contract` هذا العقد مرةً واحدةً لكل قيم `u32` الممكنة.

ثم تستبدل الدالة الكبرى جسم `saturate_add_capped` بعقدها المُبرهَن عبر `#[kani::stub_verified]`:

```rust
// [أداة: يتطلب cargo-kani — شغّله عبر `cargo kani -Z function-contracts -Z stubbing`]
#[cfg(kani)]
#[kani::proof]
// يستخدم العقد المثبَت بدل فكّ جسم saturate_add_capped
#[kani::stub_verified(saturate_add_capped)]
fn verify_caller_using_contract() {
    let delta: u32 = kani::any();
    let total = saturate_add_capped(10, delta, 100);
    assert!(total >= 10 && total <= 100);
    if delta <= 90 {
        assert_eq!(total, 10 + delta);
    } else {
        assert_eq!(total, 100);
    }
}
```

**شرح خطوةً بخطوة:**
1. يستبدل `#[kani::stub_verified(saturate_add_capped)]` جسم الدالة الفرعية بعقدها المُبرهَن في المقطع السابق.
2. يسرّع ذلك التحقق من الدوال الكبرى دون إدخال أي افتراضات غير مبرهَنة.

### 3. ضبط محرّك SAT، فكّ الحلقات (`--default-unwind`)، وتشخيص انفجار الحالات

1. **قلّص أحجام المخازن في الحزمة:** برهنة `RingBuffer<4>` تكشف كل علل الالتفاف في ثانية واحدة، بينما `RingBuffer<1024>` قد يستغرق ساعات.
2. **تجنّب التخصيص غير المحدود:** استخدم `kani::vec::any_vec::<T, MAX_LEN>()` بدل `Vec` بحجم رمزي مفتوح.
3. **ضبط الأعلام والمحرّك:** مرّر `--default-unwind N` كسقف عام عند استكشاف حزم متعددة (مع تفضيل `#[kani::unwind(N)]` المحدّد لكل حزمة)، وبدّل محرّك SAT عند البطء عبر `cargo kani --solver kissat` أو `--solver cadical`.

### 4. تحويل المثال المضاد إلى اختبار وحدة حتمي بـ `--concrete-playback`

لتثبيت أي مثال مضاد يكتشفه Kani كاختبار `#[test]` سريع يعمل بـ `cargo test` في كل `git push`:

```bash
# على حزمة الدرس داخل مشروعك:
cargo kani --harness prove_ceil_div_all_u32 -Z concrete-playback --concrete-playback=print

# على الحزمة المرجعية في المستودع (examples/level-12-verification/src/kani_proofs.rs):
cargo kani --manifest-path examples/Cargo.toml -p level-12-verification \
  --harness prove_safe_midpoint_all_u32 -Z concrete-playback --concrete-playback=print

# لإدراج الاختبار المولَّد تلقائيًا داخل الملف المصدري، بدّل print إلى inplace:
cargo kani --manifest-path examples/Cargo.toml -p level-12-verification \
  --harness prove_safe_midpoint_all_u32 -Z concrete-playback --concrete-playback=inplace
```

---

- **Kani** يحوّل الدوال إلى معادلات منطقية (`MIR -> GotoC -> CBMC`) لإثبات خلوّها من `panic!` والفيضان والقسمة على صفر وأخطاء المؤشرات على **كل** القيم الممكنة — مع إقرانه بـ **Miri** عند فحص `unsafe`.
- اعزل حزم البرهان تحت `#[cfg(kani)]`، واضبط `#[kani::unwind(N)]` ليشمل فحص الخروج (`iterations + 1`)، واستخدم `kani::cover!` لكشف البراهين الفارغة (`Vacuous Truth`) و `kani::Arbitrary` لثوابت الهياكل.
- اكسر انفجار الحالات بـ `#[kani::stub]` و**عقود الدوال التركيبية (`#[kani::stub_verified]`)**، وثبّت الأمثلة المضادة كاختبارات وحدة عبر `--concrete-playback`.

**المصادر:** [Kani Rust Verifier Book (AWS)](https://model-checking.github.io/kani/)، [High Assurance Rust](https://highassurance.rs/) | **السابق:** [12.1 الاختبار الخصائصي (`Property-Based Testing` مع `proptest`)](01-property-based-testing-proptest.md) | **التالي:** [12.3 التحقق الاستنتاجي والعقود الصورية (`Verus` / `Creusot` / `Prusti`)](03-deductive-verification-verus-creusot-prusti.md) | **الدليل:** [دليل المستوى](./README.md)
