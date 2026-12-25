# 12.2 فحص النماذج المحدود بـ **Kani** (`Bounded Model Checking`)

الاختبار الخصائصي (`proptest`) يجرّب آلاف العينات العشوائية، لكنه قد يُفوّت قيمة نادرة جدًا. **فحص النماذج المحدود (`Bounded Model Checking`)** عبر أداة **Kani** (من AWS) يحوّل دالتك إلى معادلات منطقية ليثبت على **جميع المدخلات الممكنة** (مثل كل أزواج `u32` البالغة $2^{64}$) استحالة الـ `panic!` والفيضان والقسمة على صفر — أو يخرج **مثالًا مضادًا (`Counterexample`)** خلال ثوانٍ.

**خريطة الدرس:** برنامج عملي قصير يكشف مثالًا مضادًا للفيضان في القسمة السقفية ويصلحه ← النموذج الذهني للتنفيذ الرمزي مقابل الاختبار العشوائي ← بدائيات Kani وكتابة أول حزمة برهان `#[kani::proof]` ← كشف البراهين الفراغية بـ `kani::cover!` و `kani::Arbitrary` ← مقارنة `cargo test` و `proptest` و `Kani` ← ملحق التحصين المتقدّم للإنتاج (`MIR -> GotoC -> CBMC`، ضبط محركات SAT، `#[kani::stub]` وعقود الدوال، و `--concrete-playback`).

## مثال عملي: مثال مضاد للفيضان في القسمة السقفية

قبل أي تفاصيل عن محركات البرهان، انظر إلى دالة شائعة تحسب القسمة السقفية (`ceil(n / d)`) بالصيغة `(n + d - 1) / d`. ستنجح على كل الأمثلة العادية، لكن عند المثال المضاد **`(u32::MAX, 2)`** يفيض الجمع `n + d - 1` فورًا! لنشغّل النسخة المثبَتة رياضيًا `ceil_div_u32` ونتحقق من الفرق:

```rust
fn ceil_div_u32(n: u32, d: u32) -> Option<u32> {
    if d == 0 { None } else if n == 0 { Some(0) } else { Some(1 + (n - 1) / d) }
}
let (n, d) = (u32::MAX, 2u32); // مثال مضاد يكتشفه Kani فورًا ضد (n + d - 1) / d
let naive_overflow = n.checked_add(d - 1).is_none();
let safe_result = ceil_div_u32(n, d);
assert!(naive_overflow);
assert_eq!(ceil_div_u32(10, 0), None);
assert_eq!(ceil_div_u32(0, 7), Some(0));
assert_eq!(safe_result, Some((u32::MAX / 2) + 1));
println!("counterexample=({n}, {d}): naive_overflow={naive_overflow}, safe={safe_result:?}");
// counterexample=(4294967295, 2): naive_overflow=true, safe=Some(2147483648)
```

لاحظ لماذا تكتشف أداة مثل **Kani** هذه العلة فورًا: بدل تجربة رقمين عشوائيين من أصل $2^{64}$ زوجًا، تفحص **كل** القيم الممكنة رياضيًا. الآن نفهم كيف يعمل هذا النموذج الذهني خطوةً بخطوة.

---

## 1. النموذج الذهني: التنفيذ الرمزي (`Symbolic Execution`) مقابل الاختبار

تخيّل أنك تبحث عن إبرة في كومة قش حجمها $2^{64}$ (عدد أزواج `(u32, u32)`). الاختبار التقليدي يفحص 5 إبر اخترتها أنت، و `proptest` يفحص 10,000 إبرة عشوائية — لكن القيم القريبة من `u32::MAX` قد لا تظهر أبدًا.

**التنفيذ الرمزي (`Symbolic Execution`)** في Kani يغيّر طريقة البحث جذريًا:
1. **متغير رمزي بدل رقم ملموس:** بدل تمرير الرقم `10`، يُنشئ Kani متغيرًا رمزيًا يمثّل **كل البتات الممكنة** للنوع `u32` في وقت واحد.
2. **تحويل الكود إلى سؤال منطقي:** يترجم Kani مسارات الدالة إلى صيغة منطقية يُسلّمها لمحرّك منطق يُسمّى **محرك SAT/SMT** (أداة رياضية تبحث عن أي تعيين لقيم المتغيرات يحقق معادلةً منطقيةً). يسأل المحرّك: *«هل توجد أي تركيبة بتات تُحدث فيضانًا أو قسمة على صفر أو كسر `assert!`؟»*
3. **إجابتان حاسمتان فقط:** إما **برهان رياضي شامل** باستحالة الخطأ عبر كامل الفضاء المحدود، أو **مثال مضاد ملموس (`Counterexample`)** يفضح القيمة المسبِّبة للعطل فورًا.

---

## 2. بدائيات Kani وكتابة أول حزمة برهان `#[kani::proof]`

لتحويل دالة مثل `ceil_div_u32` إلى برهان صوري فعلي في Kani، تحتاج إلى خمس بدائيات فقط — كل واحدة منها لها دور واضح:

- **`#[cfg(kani)]` (الترجمة الشرطية):** حزمة `kani` ليست تبعية عادية في `Cargo.toml`، بل يُحقنها `cargo kani` تلقائيًا. لذلك نضع وحدة البرهان تحت `#[cfg(kani)]` كي ينجح `cargo build` و `cargo test` الاعتيادي بلا أخطاء.
- **`#[kani::proof]` (نقطة دخول البرهان):** تشبه `#[test]`، لكنها تبدأ تنفيذًا رمزيًا على جميع المسارات بدل تشغيل عينة واحدة.
- **`kani::any()`:** تُنشئ متغيرًا رمزيًا يمثّل **كل القيم الممكنة** للنوع دفعة واحدة (لا عينة عشوائية).
- **`kani::assume(cond)`:** تُقيّد فضاء البحث بالشرط المسبق المسموح (مثل `n <= arr.len()`).
- **`#[kani::unwind(N)]` (حدّ فكّ الحلقات — `Loop Unwinding`):** محرّك SAT لا يقبل حلقات غير محدودة؛ فيفكّ الحلقة `N - 1` مرة ثم يتحقق من انتهائها. لمصفوفة طولها `8` نكتب `#[kani::unwind(9)]` لأن الحلقة `for i in 0..n` تنفّذ 8 دورات **زائد** فحص خروج تاسع!

إليك أول حزمتي برهان حقيقيتين في Kani — الأولى تبرهن `ceil_div_u32` على جميع أزواج `u32` ($2^{64}$ حالة!)، والثانية تبرهن جمع شريحة محدودة مع `#[kani::unwind(9)]`:

```rust
// [أداة: يتطلب cargo-kani — شغّله عبر `cargo kani`]
#[cfg(kani)]
mod verification {
    use super::*;

    #[kani::proof]
    fn prove_ceil_div_all_u32() {
        let n: u32 = kani::any();
        let d: u32 = kani::any();
        match ceil_div_u32(n, d) {
            None => assert_eq!(d, 0),
            Some(q) => {
                assert!(d > 0);
                let expected = (u64::from(n) + u64::from(d) - 1) / u64::from(d);
                assert_eq!(u64::from(q), expected);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(9)]
    fn prove_bounded_sum() {
        let arr: [u8; 8] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= arr.len());
        let mut sum: u16 = 0;
        for i in 0..n { sum += arr[i] as u16; }
        assert!(sum <= (n as u16) * 255);
    }
}
```

- **حزمة مرجعية للمقارنة بعد الحل ([`level-12-verification`](../examples/level-12-verification/)):** دوال `safe_midpoint` و `clamp_u32` في [`src/math_rle.rs`](../examples/level-12-verification/src/math_rle.rs)، وآلة الحالة `VerifiedTx` في [`src/tx.rs`](../examples/level-12-verification/src/tx.rs) (مع إعادة التصدير في [`src/lib.rs`](../examples/level-12-verification/src/lib.rs)).
- **براهين Kani المرجعية:** حزم `#[kani::proof]` وعقود الدوال في [`src/kani_proofs.rs`](../examples/level-12-verification/src/kani_proofs.rs) و[`src/queue.rs`](../examples/level-12-verification/src/queue.rs).
- **أوامر التحقق المرجعية:** `cargo test --manifest-path examples/Cargo.toml -p level-12-verification` أو `cargo kani -Z function-contracts -Z stubbing` (مطابقًا لـ [`verify_formal.sh`](../examples/level-12-verification/verify_formal.sh)).
- **مختبر البداية العملي (`Starter Lab` — ابدأ هنا):** طبّق `safe_midpoint` و `clamp_u32` في [`ex-12-invariants`](../exercises/ex-12-invariants/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-12-invariants`.

---

## 3. كشف البراهين الفراغية بـ `kani::cover!` وتوليد هياكل المجال بـ `kani::Arbitrary`

أخطر فخ في التحقق الصوري يُسمّى **البرهان الفراغي (`Vacuous Truth`)**: أن ينجح البرهان (`VERIFICATION:- SUCCESSFUL`) ليس لأن الكود سليم، بل لأن شروط `kani::assume` متناقضة فاستبعدت كل المدخلات!

الحل هو **`kani::cover!(cond, "msg")`** الذي يُجبر Kani على إثبات وجود **مثال واحد على الأقل** يصل إلى هذا السطر ويحقق الشرط (`SATISFIED`)؛ فإن طبع `UNSATISFIABLE` اكتشفت فورًا أن فرضياتك أفرغت فضاء البحث:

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
    kani::cover!(tier == 2 && final_price < price, "tier 2 discount must be reachable");
}
```

وبدل تكرار `kani::assume(...)` في كل حزمة برهان لهياكل مجالك، نفّذ سمة **`kani::Arbitrary`** على الهيكل نفسه بحيث يولّد `kani::any()` قيمًا رمزية تحترم ثوابت الهيكل تلقائيًا:

```rust
// [أداة: يتطلب cargo-kani — شغّله عبر `cargo kani`]
#[derive(Clone, Copy)]
struct PacketHeader {
    version: u8,      // الثابت: 1 أو 2 فقط
    payload_len: u16, // الثابت: <= 1400 بايت (MTU)
}

#[cfg(kani)]
impl kani::Arbitrary for PacketHeader {
    fn any() -> Self {
        let version: u8 = kani::any();
        let payload_len: u16 = kani::any();
        kani::assume(version == 1 || version == 2);
        kani::assume(payload_len <= 1400);
        Self { version, payload_len }
    }
}

#[cfg(kani)]
#[kani::proof]
fn prove_header_serialization() {
    let hdr: PacketHeader = kani::any();
    assert!(hdr.payload_len as usize + 20 <= 1500);
}
```

---

## 4. مقارنة: `cargo test` مقابل `proptest` مقابل **Kani**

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

**لماذا يفشل؟** الصيغة `(a + b) / 2` تفيض عند **`(2_147_483_648, 2_147_483_648)`** فتُطلق `panic!` في `debug` (أو تلتف صامتًا إلى `0` في `release`). أما `a + (b - a) / 2` فتتطلب `a <= b` وإلا وقع نقصان فيضان في `b - a`؛ ولأي زوج `u32` استخدم `u32::midpoint` القياسية (أو طبّق `safe_midpoint` في [`exercises/ex-12-invariants/src/lib.rs`](../exercises/ex-12-invariants/src/lib.rs)).

## لماذا يعمل هكذا ومتى يتوقف؟

- **ما معنى «محدود» (`Bounded`)؟** يفكّ Kani الحلقات حتى `#[kani::unwind(N)]`؛ فإن انتهت الحلقة ضمن `N - 1` لفة فالبرهان كامل 100%، وإن لم تنتهِ يُحذّرك (`unwinding assertion failed`) كي لا تُخدع ببرهان ناقص.
- **ما الذي لا يفحصه Kani في كود `unsafe`؟** لا يتحقق Kani افتراضيًا من قواعد **الاستعارة المتداخلة (`Stacked Borrows` / `Tree Borrows`)** ولا من **سباقات البيانات متعددة الخيوط (`Data Races`)**؛ لذلك يقرن المهندسون **Kani** بـ **Miri** عند تدقيق `unsafe`.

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

for (v, step, exp) in [
    (0, 8, 0),
    (15, 8, 8),
    (16, 8, 16),
    (u32::MAX, 16, u32::MAX - 15),
    (u32::MAX, u32::MAX, u32::MAX),
] {
    let r = snap_to_step(v, step);
    assert!(r <= v && r % step == 0 && (v - r) < step && r == exp);
}
println!("snap_to_step properties verified");
// snap_to_step properties verified
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

بعد إتقان حزم البرهان الأساسية، يغطّي هذا الملحق خط أنابيب Kani الداخلي، وتجريد الدوال الثقيلة، وعقود الدوال التركيبية، وتشخيص انفجار الحالات في CI.

### 1. خط أنابيب `MIR -> GotoC -> CBMC` وقراءة حالات التقرير

عند تشغيل `cargo kani`، يترجم المترجم شيفرة Rust عبر التمثيل الوسيط `MIR` إلى `GotoC`، ثم يفكّ محرّك **`CBMC`** الحلقات حتى حدّ `unwind(N)` ويسلّم المعادلة المنطقية لمحرك SAT مثل **`CaDiCaL`** أو **`Kissat`**:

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
| **`SATISFIED`** | أُثبت وجود مدخل واحد على الأقل يحقق شرط `cover!` | يؤكد أن فرضيات الحزمة غير فراغية |
| **`UNSATISFIABLE`** | يستحيل تحقق شرط `cover!` تحت الفرضيات الحالية | خفّف `kani::assume` أو أصلح المنطق |

### 2. التجريد بـ `#[kani::stub]` مقابل العقود المُبرهَنة `#[kani::stub_verified]`

عندما تستدعي دالتك شفرة ثقيلة على محرك SAT (مثل `SHA-256` أو `getrandom` أو FFI)، استخدم **`#[kani::stub(original, replacement)]`** لاستبدالها بدالة بديلة (**Stub**) تمثّل **تقريبًا فوقيًا (`Over-approximation`)** لسلوك الأصل (مثل إرجاع `kani::any()` لا ثابت `0` حتى لا تخفي أخطاءً حقيقية):

```rust
// [أداة: يتطلب cargo-kani — شغّله عبر `cargo kani -Z stubbing`]
fn fetch_entropy_from_os() -> u64 { 0xDEAD_BEEF }

#[cfg(kani)]
fn symbolic_entropy_stub() -> u64 {
    kani::any() // تقريب فوقي: يمثّل أي قيمة u64 ممكنة!
}

#[cfg(kani)]
#[kani::proof]
#[kani::stub(fetch_entropy_from_os, symbolic_entropy_stub)]
fn prove_nonce_framing() {
    let nonce = fetch_entropy_from_os();
    let tag = nonce ^ 0x5A5A_5A5A_5A5A_5A5A;
    assert_eq!(tag ^ 0x5A5A_5A5A_5A5A_5A5A, nonce);
}
```

أما لتقسيم البرهان دون أي افتراضات غير مبرهَنة (**Modular Verification**)، فاستخدم **عقود الدوال (`Function Contracts`)**: تبرهن الدالة الفرعية مرة واحدة بـ `#[kani::proof_for_contract(callee)]` ثم تستبدلها بعقدها في الدالة الكبرى بـ **`#[kani::stub_verified(callee)]`**:

```rust
// [أداة: يتطلب cargo-kani — شغّله عبر `cargo kani -Z function-contracts -Z stubbing`]
#[cfg_attr(kani, kani::requires(a <= cap))]
#[cfg_attr(
    kani,
    kani::ensures(|&res| {
        res >= a
            && res <= cap
            && (u64::from(res) == (u64::from(a) + u64::from(b)).min(u64::from(cap)))
    })
)]
fn saturate_add_capped(a: u32, b: u32, cap: u32) -> u32 {
    a.saturating_add(b).min(cap)
}

#[cfg(kani)]
#[kani::proof_for_contract(saturate_add_capped)]
fn verify_saturate_add_contract() {
    let _ = saturate_add_capped(kani::any(), kani::any(), kani::any());
}

#[cfg(kani)]
#[kani::proof]
// يستخدم العقد المثبَت بدل فكّ جسم saturate_add_capped
#[kani::stub_verified(saturate_add_capped)]
fn verify_caller_using_contract() {
    let delta: u32 = kani::any();
    let total = saturate_add_capped(10, delta, 100);
    assert!(total >= 10 && total <= 100);
    if delta <= 90 { assert_eq!(total, 10 + delta); } else { assert_eq!(total, 100); }
}
```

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
- اعزل حزم البرهان تحت `#[cfg(kani)]`، واضبط `#[kani::unwind(N)]` ليشمل فحص الخروج (`iterations + 1`)، واستخدم `kani::cover!` لكشف البراهين الفراغية و `kani::Arbitrary` لثوابت الهياكل.
- اكسر انفجار الحالات بـ `#[kani::stub]` و**عقود الدوال التركيبية (`#[kani::stub_verified]`)**، وثبّت الأمثلة المضادة كاختبارات وحدة عبر `--concrete-playback`.

**المصادر:** [Kani Rust Verifier Book (AWS)](https://model-checking.github.io/kani/)، [High Assurance Rust](https://highassurance.rs/) | **السابق:** [12.1 الاختبار الخصائصي (`Property-Based Testing` مع `proptest`)](01-property-based-testing-proptest.md) | **التالي:** [12.3 التحقق الاستنتاجي والعقود الصورية (`Verus` / `Creusot` / `Prusti`)](03-deductive-verification-verus-creusot-prusti.md) | **الدليل:** [دليل المستوى](./README.md)
