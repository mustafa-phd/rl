# 12.2 فحص النماذج المحدود بـ **Kani** (`Bounded Model Checking`)

**Kani** (من AWS) هو مدقّق صوري لـ Rust يترجم دالتك عبر `MIR -> GotoC` إلى معادلات منطقية يحلّها **محرك SAT/SMT (`CBMC`)** ليُبرهن رياضيًا على **جميع المدخلات الممكنة** (مثل كل قيم `u64` البالغة $2^{64}$) أن الكود خالٍ من **`panic!` والفيضان الحسابي والقسمة على صفر ومؤشرات الذاكرة غير الصالحة (`null`/المتدلّية/خارج الحدود)** ويحقق شروط `assert!` — أو يُخرج **مثالًا مضادًا ملموسًا (`Counterexample`)** خلال ثوانٍ!

**خريطة الدرس:** سنبدأ ببناء النموذج الذهني للتنفيذ الرمزي وفحص النماذج المحدود من المبادئ الأولى (لماذا تفلت أخطاء الحدود من الاختبار التقليدي وكيف يمسح محرك SAT/SMT فضاء الإدخال كاملًا)، ثم نطبّق ذلك على دالة قسمة سقفية خالية من الفيضان (`ceil_div_u32`)، وبعدها نشرح بدائيات Kani (`#[cfg(kani)]`، `#[kani::proof]`، `kani::any()`، `kani::assume`، و `#[kani::unwind(N)]`) قبل كتابة أول حزمة برهان حقيقية.

بعدها ننتقل إلى أدوات المهندس المتقدم في Kani: فحوصات القابلية للوصول **`kani::cover!`**، وتنفيذ **`kani::Arbitrary`** المخصّص، والعزل بـ **`#[kani::stub]`**، و **عقود الدوال التركيبية (`Function Contracts` مع `#[kani::stub_verified]`)**، وأخيرًا توليد اختبارات وحدة حتمية عبر **`--concrete-playback`**.

## النموذج الذهني من المبادئ الأولى: التنفيذ الرمزي (`Kani`) مقابل الاختبار التقليدي

تخيّل دالةً صغيرةً تحسب القسمة السقفية لعددين غير سالبين `u32` بالصيغة المألوفة `(n + d - 1) / d`. لو اختبرتها بـ `cargo test` على أمثلة مألوفة مثل `(10, 3)` أو حتى بـ `proptest` على مئات العينات العشوائية، فستنجح غالبًا؛ لأن فضاء أزواج `(n, d)` يضم **$2^{64}$ زوجًا**، والفيضان لا يقع إلا عند القيم القريبة من `u32::MAX` (مثل `n = u32::MAX, d = 2`).

هنا ينتقل **فحص النماذج المحدود (`Bounded Model Checking`)** من «تجريب عينات ملموسة» إلى «حلّ معادلات منطقية»:
1. **من قيم ملموسة إلى متغيرات رمزية:** بدل تمرير الرقم `10`، يُنشئ Kani متغيرًا رمزيًا يمثّل **كل البتات الممكنة** للنوع `u32` دفعةً واحدة.
2. **من التنفيذ إلى منطق `SAT/SMT`:** يترجم Kani كود Rust عبر مسار `MIR -> GotoC` إلى صيغة منطقية يُسلّمها لمحرك `CBMC`، الذي يسأل: «هل توجد **أي** تركيبة بتات تؤدي إلى فيضان حسابي، أو قسمة على صفر، أو فشل `assert!`؟».
3. **إجابتان حاسمتان فقط:** إما أن يبرهن المحرك رياضيًا استحالة الخطأ عبر كامل الفضاء المحدود، أو يعرض فورًا **مثالًا مضادًا ملموسًا (`Counterexample`)** يفضح القيمة المسبِّبة للعطل.

شاهد هذا المثال المضاد الذي يلتقطه Kani فورًا عند `u32::MAX` مقارنةً بالصيغة الخالية من الفيضان:

```rust
let (n, d) = (u32::MAX, 2u32);
assert_eq!(n.checked_add(d - 1), None); // الصيغة الساذجة (n + d - 1) / d تفيض هنا!
assert_eq!(1 + (n - 1) / d, (u32::MAX / 2) + 1); // الصيغة المثبَتة خالية من الفيضان
```

## مثال عملي: مقارنة الصيغة الساذجة بالصيغة المثبَتة رياضيًا (وقابليتها لـ Kani)

يُغلّف المثال التالي الصيغة الخالية من الفيضان في الدالة `ceil_div_u32` مع معالجة حالتَي الصفر (`d == 0` و `n == 0`) والتحقق من القيم الحدية:

```rust
// دالة نقية خالية من الفيضان: لو استبدلتها بـ `(n + d - 1) / d` لاكتشف Kani فورًا المثال المضاد
// n = u32::MAX, d = 2 (فيضان u32!)
fn ceil_div_u32(n: u32, d: u32) -> Option<u32> {
    if d == 0 {
        None
    } else if n == 0 {
        Some(0)
    } else {
        Some(1 + (n - 1) / d)
    }
}

assert_eq!(ceil_div_u32(10, 0), None);
assert_eq!(ceil_div_u32(0, 7), Some(0));
assert_eq!(ceil_div_u32(u32::MAX, 2), Some((u32::MAX / 2) + 1));
assert_eq!(ceil_div_u32(u32::MAX, u32::MAX), Some(1));
println!("ceil_div_u32 verified on boundary values");
// ceil_div_u32 verified on boundary values
```

### بدائيات Kani قبل أول برهان (`#[cfg(kani)]`, `#[kani::proof]`, `#[kani::unwind]`)

قبل قراءة أول حزمة برهان صوري بـ Kani، تعرّف على البدائيات الخمس التي تحكم التنفيذ الرمزي والترجمة الشرطية:

- **`#[cfg(kani)]` (الترجمة الشرطية — `Conditional Compilation`):** حزمة `kani` ليست تبعية عادية في `Cargo.toml`، بل يُحقنها مترجم Kani فقط عند تشغيل `cargo kani` عبر تمرير العلم `--cfg kani` إلى `rustc`. لذلك نضع وحدة حزم البرهان (`mod verification`) والسمات الخاصة بـ Kani تحت `#[cfg(kani)]` (أو `#[cfg_attr(kani, kani::proof)]`) حتى ينجح `cargo build` و `cargo test` و `cargo clippy` القياسي بلا أخطاء رموز غير معرّفة!
- **`#[kani::proof]` (نقطة دخول البرهان):** سمة إجرائية تُسجّل الدالة كـ **حزمة تحقق (`Proof Harness`)** شبيهة بـ `#[test]`، لكن بدل تشغيلها بقيمة ملموسة، يبدأ Kani التنفيذ الرمزي من هذه الدالة ويحوّل جميع مساراتها الممكنة إلى صيغة منطقية (`CNF`) لمحرك SAT/SMT.
- **`kani::any()` و `kani::assume(cond)`:** تُنشئ `kani::any()` متغيرًا رمزيًا يمثّل **كل القيم الممكنة** للنوع دفعة واحدة (لا عينة عشوائية)، بينما تُقيّد `kani::assume(cond)` فضاء البحث بالشرط المسبق المطلوب.
- **`#[kani::unwind(N)]` (حدّ فكّ الحلقات — `Loop Unwinding Bound`):** محرك SAT لا يتعامل مع حلقات غير محدودة؛ فيفكّ جسم الحلقة `N - 1` مرة متتالية ثم يضع فحصًا إجباريًا (`Unwinding Assertion`) يتحقق من انتهاء شرط الحلقة. **لماذا نكتب `#[kani::unwind(9)]` لمصفوفة طولها `8`؟** لأن الحلقة `for i in 0..n` عند `n == 8` تنفّذ 8 دورات **زائد** فحص خروج تاسع للتحقق من أن المكرّر انتهى (`None`)! لو وضعت `unwind(8)` لفشل فحص `unwinding assertion` حتى وإن كان الكود سليمًا.

### برهان صوري حقيقي بأداة **Kani** (`#[cfg(kani)]`, `#[kani::proof]`, `kani::any()`, `#[kani::unwind]`)

يُترجم Kani الدالة المعلّمة بـ `#[kani::proof]` إلى صيغة منطقية شاملة تتحقق من جميع المدخلات الرمزية ضمن حدّ فكّ الحلقات `#[kani::unwind]`:

```rust
// [أداة: يتطلب cargo-kani — شغّله عبر `cargo kani`]
#[cfg(kani)]
mod verification {
    use super::*;

    #[kani::proof]
    fn prove_ceil_div_all_u32() {
        let n: u32 = kani::any(); // يمثّل رمزيًا كل قيم u32 (أكثر من 4 مليارات × 4 مليارات زوج!)
        let d: u32 = kani::any();
        match ceil_div_u32(n, d) {
            None => assert_eq!(d, 0),
            Some(q) => {
                assert!(d > 0);
                // مرجع رياضي دقيق بتوسيع u64 يمنع أي فيضان أو اختزال خاطئ
                let expected = (u64::from(n) + u64::from(d) - 1) / u64::from(d);
                assert_eq!(u64::from(q), expected);
            }
        }
    }

    // مثال مع حلقة محدودة: #[kani::unwind(N)] يحدد أقصى عدد لفات للحلقة في الفحص المحدود
    #[kani::proof]
    #[kani::unwind(9)]
    fn prove_bounded_sum() {
        let arr: [u8; 8] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= arr.len()); // تقييد المدخل الرمزي بالشرط المسبق (Precondition)
        let mut sum: u16 = 0;
        for i in 0..n { sum += arr[i] as u16; }
        assert!(sum <= (n as u16) * 255);
    }
}
```

- **حزمة مرجعية للمقارنة بعد الحل:** حزم البرهان الصوري `#[kani::proof]` وعقود `kani::requires`/`kani::ensures` لدوال `safe_midpoint` و `clamp_u32` جاهزة في [`src/lib.rs`](../examples/level-12-verification/src/lib.rs)، وحزم `RingQueue` في [`src/queue.rs`](../examples/level-12-verification/src/queue.rs) ضمن [`level-12-verification`](../examples/level-12-verification/).
- **أوامر التحقق المرجعية:** شغّل `proptest` عبر `cargo test --manifest-path examples/Cargo.toml -p level-12-verification` أو `cargo kani -Z function-contracts -Z stubbing` (مطابقًا لـ [`verify_formal.sh`](../examples/level-12-verification/verify_formal.sh)).
- **مختبر البداية العملي (`Starter Lab` — ابدأ هنا):** طبّق دوال الحساب المحدود الخالي من الفيضان (`safe_midpoint` و`clamp_u32`) في [`ex-12-invariants`](../exercises/ex-12-invariants/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-12-invariants`.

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

**لماذا يفشل؟** الصيغة `(a + b) / 2` تفيض عند **`(2_147_483_648, 2_147_483_648)`** فتُسقط البرنامج بـ `panic!` في وضع التطوير (أو تلتف صامتًا إلى `0` في `release`). يفحص **Kani** كل أزواج `u32` رمزيًا ويُخرج المثال المضاد فورًا.

أما `a + (b - a) / 2` فتتطلب الشرط المسبق **`a <= b`** وإلا حدث نقصان فيضان (**underflow**) في `b - a` عند `a > b`؛ ولأي زوج `u32` اعتباطي استخدم `u32::midpoint` القياسية (أو طبّق `safe_midpoint` في مختبر [`exercises/ex-12-invariants/src/lib.rs`](../exercises/ex-12-invariants/src/lib.rs)).

---

## أدوات Kani المتقدمة للمهندس الرئيسي (`Principal Verification Toolkit`)

البرهنة على دوال حسابية صغيرة بداية فقط؛ في الأنظمة الإنتاجية ستواجه أربعة تحديات: **البراهين الفراغية (`Vacuous Truth`)**، **الهياكل ذات الثوابت**، **الدوال الخارجية/الثقيلة (FFI / Crypto)**، و**انفجار الحالات (`State Explosion`)**. فيما يلي أدوات Kani المصمّمة لكل تحدٍّ منها:

### 1. فحص القابلية للوصول بـ `kani::cover!` (كشف البراهين الفراغية)

أخطر فخ في التحقق الصوري أن ينجح البرهان (`VERIFICATION:- SUCCESSFUL`) ليس لأن الكود سليم، بل لأن `kani::assume` متناقض أو أن فرعًا حرجًا لا يُصل إليه أبدًا! **`kani::cover!(cond, "msg")`** يُجبر محرك SAT على إثبات وجود **مثال واحد على الأقل** يصل إلى هذا السطر ويحقق الشرط:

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
    // إثبات أن فرع الخصم الأكبر قابل للوصول فعليًا وأن الفرضيات ليست فراغية
    kani::cover!(tier == 2 && final_price < price, "tier 2 discount must be reachable");
}
```

- إذا طبع Kani الحالة **`SATISFIED`** فهذا يثبت أن الشرط قابل للوصول.
- إذا طبع **`UNSATISFIABLE`** أو **`UNREACHABLE`** فاكتشفت فورًا فرضيةً مبالغًا فيها أو كودًا ميتًا!

### 2. تنفيذ `kani::Arbitrary` المخصّص لهياكل المجال

بدل تكرار `kani::assume(...)` في كل حزمة برهان، نفّذ سمة **`kani::Arbitrary`** للهيكل نفسه بحيث يُولّد Kani قيمًا رمزية محكومة بثوابت الهيكل مباشرةً:

```rust
// [أداة: يتطلب cargo-kani — شغّله عبر `cargo kani`]
#[derive(Clone, Copy)]
struct PacketHeader {
    version: u8,     // الثابت: 1 أو 2 فقط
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
    let hdr: PacketHeader = kani::any(); // يولّد فقط ترويسات صالحة وفق الثابت!
    assert!(hdr.payload_len as usize + 20 <= 1500);
}
```

### 3. التجريد عبر `#[kani::stub]` (تجاوز FFI والتشفير الثقيل)

إذا استدعت دالتك دالةً ثقيلةً على محرك SAT (مثل هاش `SHA-256`، أو استدعاء نظام `getrandom`، أو FFI غير متاح رمزيًا)، سينفجر زمن التحقق. **`#[kani::stub(original, replacement)]`** يستبدل الدالة المستهدفة بدالة بديلة (**Stub**) أثناء التحقق فقط:

```rust
// [أداة: يتطلب cargo-kani — شغّله عبر `cargo kani -Z stubbing`]
fn fetch_entropy_from_os() -> u64 {
    // في الإنتاج تستدعي getrandom / syscall
    0xDEAD_BEEF
}

#[cfg(kani)]
fn symbolic_entropy_stub() -> u64 {
    kani::any() // تقريب فوقي (Over-approximation): يمثّل أي قيمة u64 ممكنة!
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

> **قاعدة السلامة (`Soundness Obligation`):** يجب أن يكون البديل (`Stub`) **تقريبًا فوقيًا (`Over-approximation`)** لسلوك الدالة الأصلية (مثل إرجاع `kani::any()` لكل القيم المسموحة في العقد)؛ إذا ضيّق البديل المخرجات أكثر من الواقع (مثل إرجاع ثابت `0` فقط)، فقد يخفي أخطاء حقيقية في الدالة المستدعية!

### 4. عقود الدوال والتحقق التركيبي (`Function Contracts` و `#[kani::stub_verified]`)

بدل فحص برنامج ضخم دفعة واحدة (انفجار حالات)، تتيح **عقود الدوال في Kani** تقسيم البرهان إلى وحدات مستقلة (**Modular Verification**):
1. تُعلن عقد الدالة الفرعية بـ **`#[kani::requires(...)]`** (شرط مسبق) و **`#[kani::ensures(|result| ...)]`** (شرط لاحق).
2. تُثبت الدالة الفرعية مرة واحدة بحزمة **`#[kani::proof_for_contract(callee)]`**.
3. في الدالة الكبرى، تستبدل الاستدعاء بـ **`#[kani::stub_verified(callee)]`**؛ فيتحقق Kani تلقائيًا من أن الدالة الكبرى تُلبي `requires` ثم يفترض تحقق `ensures` دون إعادة فكّ جسم `callee`!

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
// يستخدم العقد المثبَت بدل فكّ جسم saturate_add_capped (يتطلب `cargo kani -Z function-contracts -Z stubbing`)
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

### 5. تحويل المثال المضاد إلى اختبار وحدة بـ `--concrete-playback`

عندما يكتشف Kani علة، قد ترغب في حفظ المثال المضاد كاختبار `#[test]` قياسي يعمل بـ `cargo test` داخل CI دون الحاجة لتثبيت Kani في كل مسار بناء:

```bash
# لتشغيل --concrete-playback على حزمة الدرس (prove_ceil_div_all_u32) داخل مشروعك:
cargo kani --harness prove_ceil_div_all_u32 -Z concrete-playback --concrete-playback=print

# أو لتجربته مباشرةً على الحزمة المرجعية الجاهزة في هذا المستودع (prove_safe_midpoint_all_u32):
cargo kani --manifest-path examples/Cargo.toml -p level-12-verification \
  --harness prove_safe_midpoint_all_u32 -Z concrete-playback --concrete-playback=print

# ولإدراج الاختبار المولَّد تلقائيًا داخل الملف المصدري بجانب الحزمة، بدّل print إلى inplace:
cargo kani --manifest-path examples/Cargo.toml -p level-12-verification \
  --harness prove_safe_midpoint_all_u32 -Z concrete-playback --concrete-playback=inplace
```

> **تمييز مرجعي:** الحزمة `prove_ceil_div_all_u32` أعلاه مثال مستقل لهذا الدرس، بينما تعيش الحزمة `prove_safe_midpoint_all_u32` داخل الحزمة المرجعية [`examples/level-12-verification/src/lib.rs`](../examples/level-12-verification/src/lib.rs)؛ لذا نمرّر `--manifest-path examples/Cargo.toml -p level-12-verification` عند استهدافها مباشرةً.

بهذه الطريقة يُغلق المسار الهندسي بالكامل: **Kani يكتشف المثال المضاد النادر** ← **`--concrete-playback` يثبّته كاختبار وحدة سريع** يعمل في كل `git push`.

### 6. قراءة حالات تقرير Kani وتشخيص انفجار الحالات (`State Explosion Triage`)

عند تشغيل `cargo kani` في خط أنابيب CI، يمرّ الكود عبر سلسلة التحويل الرمزي التالية ويُخرج حالة محددة لكل فحص:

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
                                                                                  (يولّد #[test] حتمي لـ CI)
```

| حالة الفحص في تقرير Kani | المعنى الهندسي الدقيق | الإجراء المطلوب |
| --- | --- | --- |
| **`SUCCESS`** | ثبُت رياضيًا تحقق الشرط (`assert!` / سلامة الذاكرة / عدم الفيضان) لكل المدخلات ضمن حد `unwind` | لا شيء؛ تحقّق فقط من عدم وجود `UNREACHABLE` مريبة |
| **`FAILURE`** | وجد محرك SAT مثالًا مضادًا ملموسًا يكسر الخاصية أو يُحدث `panic!` أو فيضانًا | شغّل `--concrete-playback=print` لاستخراج القيم الملموسة وإصلاح العلة |
| **`UNREACHABLE`** | لم يوجد أي مسار تنفيذي يصل لهذا السطر (غالبًا بسبب `kani::assume` متناقض أو كود ميت) | راجع شروط `assume` وأضف `kani::cover!` للتأكد من عدم فراغ البرهان |
| **`SATISFIED`** (لـ `cover!`) | أُثبت وجود مدخل واحد على الأقل يحقق شرط القابلية للوصول | يؤكد أن فرضيات الحزمة غير مفرطة التقييد |
| **`UNSATISFIABLE`** (لـ `cover!`) | يستحيل تحقق شرط `cover!` تحت الفرضيات الحالية | فشل في تصميم الحزمة؛ خفّف `kani::assume` أو أصلح المنطق |

**متى تستخدم `#[kani::stub]` مقابل `#[kani::stub_verified]`؟**
- **`#[kani::stub(f, g)]`** هو **افتراض غير مُبرهَن (`Unverified Assumption`)**: يثق Kani ببديلك `g` دون التحقق من تطابقه مع `f`؛ يُستخدم فقط لحدود FFI أو استدعاءات النظام أو التشفير التي يستحيل تحليلها رمزيًا.
- **`#[kani::stub_verified(f)]`** هو **تجريد مُبرهَن (`Verified Abstraction`)**: يتطلب وجود حزمة `#[kani::proof_for_contract(f)]` ناجحة تثبت أن `f` تحقق عقدها فعلًا، ثم يستبدلها بعقدها في الدالة المستدعية — **صفر ثغرات ثقة** مع تقليص زمن التحقق أسيًا!

**قائمة تشخيص سريعة لانفجار الحالات (`State Explosion`):**
1. **قلّص أحجام المصفوفات والمخازن في الحزمة:** برهنة `RingBuffer<4>` تكشف جميع علل الالتفاف (`Wrap-around`) في ثانية واحدة، بينما `RingBuffer<1024>` قد يستغرق ساعات.
2. **تجنّب التخصيص الديناميكي غير المحدود:** استخدم `kani::vec::any_vec::<T, MAX_LEN>()` بدل بناء `Vec` بحجم رمزي غير مقيّد.
3. **بدّل محرك SAT عند الحاجة:** جرّب `cargo kani --solver kissat` أو `cadical`؛ بعض مسائل العمليات البتية والحسابية تكون أسرع بـ 10× على محرك مختلف.

---

## مقارنة: `cargo test` مقابل `proptest` مقابل **Kani**

| المعيار | `cargo test` | `proptest` / `cargo-fuzz` | **Kani (Bounded Model Checking)** |
| --- | --- | --- | --- |
| التغطية | بضع حالات يدوية فقط | آلاف/ملايين عينات عشوائية | **100% من كل القيم الممكنة** ضمن حدود الـ `unwind` |
| كيف يعمل؟ | تنفيذ فعلي | تنفيذ عشوائي متكرر | **تنفيذ رمزي (`MIR -> CBMC`) + SAT/SMT Solver** |
| ماذا يفحص تلقائيًا؟ | ما تكتبه في `assert!` فقط | `assert!` + `panic!` | `assert!` و `panic!` + **الفيضان الحسابي، القسمة على صفر، وسلامة المؤشرات (`null`/المتدلّية/خارج الحدود)** |
| الحد الرئيسي | يغفل الحالات الحدية | قد يفوّت قيمة نادرة جدًا | **انفجار الحالات** في الحلقات غير المحدودة أو الكود الضخم (يُخفَّف بـ `stub` و `contracts`) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **ما معنى "محدود" (`Bounded`) في Bounded Model Checking؟** Kani يفكّ الحلقات حتى عدد لفات محدد (`#[kani::unwind(N)]`)؛ إذا انتهت الحلقة ضمن `N - 1` لفة فالبرهان كامل 100%، وإذا لم تنتهِ يُحذّرك Kani (`unwinding assertion failed`) كي لا تُخدع ببرهان ناقص!
- **حذارِ من الإفراط في `kani::assume(...)`:** إذا كتبت `kani::assume(false)` أو شروطًا متناقضة مثل `kani::assume(x > 10 && x < 5)`، فسيصبح البرهان **فراغيًا (`Vacuously True`)** وينجح دائمًا دون فحص أي حالة؛ أضف `kani::cover!` دائمًا للتأكد من الوصول الفعلي.
- **ما الذي لا يفحصه Kani في كود `unsafe`؟** لا يتحقق Kani افتراضيًا من **قواعد الاستعارة المتداخلة في Rust (`Stacked Borrows` / `Tree Borrows`)** ولا من **سباقات البيانات متعددة الخيوط (`Data Races`)**؛ لذلك يقرن المهندسون **Kani** (للبرهان الشامل على القيم وسلامة المؤشرات) بـ **Miri** (لفحص قواعد الـ Aliasing والسلوك غير المعرَّف) عند التحقق من كود `unsafe`.

## خطأ شائع

> **الخطأ:** كتابة `kani::assume(result_is_ok)` بدل `assert!(result_is_ok)` عند التحقق من النتيجة، أو نسيان `kani::cover!` بعد عدة شروط `assume`.
> **التصحيح:** **`kani::assume`** يُقيّد **المدخلات المسموحة فقط** (الشروط المسبقة `Preconditions`)، بينما **`assert!`** هو **الخاصية التي تريد برهنتها** (`Postconditions`)؛ وضع `assume` على المخرج يُخفي الأخطاء بدل كشفها، و `kani::cover!` يضمن أن فرضياتك لم تُفرغ فضاء البحث.

## توقّع النتيجة

لماذا تكتشف Kani علة في الدالة `is_power_of_two_buggy(x)` وتُنتج مثالًا مضادًا فوريًا؟

```rust
fn is_power_of_two_buggy(x: u32) -> bool {
    (x & (x.wrapping_sub(1))) == 0 // نسيان شرط x != 0!
}

println!("buggy(0)={}, std(0)={}", is_power_of_two_buggy(0), 0u32.is_power_of_two());
```

<details>
<summary>تحقق من توقعك</summary>

ستطبع **`buggy(0)=true, std(0)=false`**؛ لأن `0 & u32::MAX == 0`! لو كتبت `assert_eq!(is_power_of_two_buggy(x), x.is_power_of_two())` مع `let x: u32 = kani::any();` سيجد Kani المثال المضاد **`x = 0`** خلال أجزاء من الثانية ويستطيع تحويله إلى اختبار وحدة عبر `--concrete-playback`.

</details>

## تحدي

اكتب دالة `snap_to_step(val: u32, step: u32) -> u32` تفترض الشرط المسبق `step > 0` (تتحقق منه بـ `assert!(step > 0)`) وتعيد أكبر مضاعف لـ `step` لا يتجاوز `val`، وتضمن ثلاث خصائص: `res <= val`، و`res % step == 0`، و`val - res < step`، ثم اختبرها على الحالات الحدية (`0`, `u32::MAX`).

<details>
<summary>الحل المقترح</summary>

```rust
fn snap_to_step(val: u32, step: u32) -> u32 {
    assert!(step > 0); // شرط مسبق واضح (في Kani يُقابله #[kani::requires(step > 0)] أو kani::assume)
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

- **Kani** يستخدم فحص النماذج الرمزي (`MIR -> CBMC`) لإثبات تحقق `assert!` وخلوّ الدوال من `panic!` والفيضان الحسابي والقسمة على صفر وأخطاء المؤشرات على **كل** القيم الممكنة — مع إقرانه بـ **Miri** عند فحص `unsafe` لتغطية قواعد الـ Aliasing وسباقات البيانات.
- اعزل حزم البرهان تحت `#[cfg(kani)]`، واضبط `#[kani::unwind(N)]` بحيث يشمل فحص الخروج (`iterations + 1`)، واستخدم `kani::cover!` لكشف البراهين الفراغية و `kani::Arbitrary` لثوابت الهياكل.
- اكسر انفجار الحالات بـ `#[kani::stub]` و**عقود الدوال التركيبية (`#[kani::requires]` / `#[kani::ensures]` / `#[kani::stub_verified]`)**، وحوّل الأمثلة المضادة إلى اختبارات وحدة دائمة بـ `--concrete-playback`.

**المصادر:** [Kani Rust Verifier Book (AWS)](https://model-checking.github.io/kani/)، [High Assurance Rust](https://highassurance.rs/) | **السابق:** [12.1 الاختبار الخصائصي (`Property-Based Testing` مع `proptest`)](01-property-based-testing-proptest.md) | **التالي:** [12.3 التحقق الاستنتاجي والعقود الصورية (`Verus` / `Creusot` / `Prusti`)](03-deductive-verification-verus-creusot-prusti.md) | **الدليل:** [دليل المستوى](./README.md)
