# 12.4 تصميم الثوابت الموجَّه بالبرهان (`Proof-Oriented Invariant Design`)

التحقق الصوري لا يُضاف في آخر يوم قبل الإطلاق؛ بل يُبنى بـ **تصميم معماري موجَّه بالبرهان**: اعزل **نواة التحقق الحرجة (`Verification / Security Kernel`)** في دوال صغيرة نقية خالية من I/O، واجعل الثوابت جزءًا من **نظام الأنواع (`Newtype` / `Typestate` / `Parse, Don't Validate`)** لئلا يُضطر المدقّق لإعادة إثباتها في كل دالة.

وبالتوازي مع ذلك، ميّز بدقة بين **ثوابت السلامة (`Safety Invariants`)** و **ثوابت الصلاحية (`Validity Invariants`)** قبل تطبيق **هرم الثقة المتدرج**.

**خريطة الدرس:** نبدأ بمثال `CheckedSlot<const N: usize>` والفرق بين ضمان النوع وحذف LLVM لفحص الحدود، ثم نطبّق `Sealed Typestate` مع `PhantomData<fn() -> S>` ومبدأ `Parse, Don't Validate`، ثم نميّز بين ثوابت السلامة والصلاحية، ونختم بنمط النواة الوظيفية والغلاف الإمرائي.

## مثال عملي: عزل نواة نقية + ثابت محروس بالنوع (`CheckedSlot<N>`) يضمن عدم الـ `panic!`

```rust
// ثابت رياضي محروس بالنوع: أي قيمة من CheckedSlot<N> مضمونة دائمًا أن تكون < N
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct CheckedSlot<const N: usize>(usize);

impl<const N: usize> CheckedSlot<N> {
    // بوابة الإنشاء الوحيدة (Constructor Invariant): تُفحص مرة واحدة عند البناء!
    fn try_new(idx: usize) -> Option<Self> {
        (idx < N).then_some(Self(idx))
    }
    fn index(self) -> usize { self.0 }
}

// نواة نقية سهلة البرهنة (بلا I/O ولا Heap ولا panic!)
fn lookup_slot<T: Copy, const N: usize>(table: &[T; N], slot: CheckedSlot<N>) -> T {
    // يضمن النوع CheckedSlot<N> استحالة وقوع panic! هنا منطقيًا لأن idx < N محروس بالبوابة؛
    // أما حذف LLVM لتعليمة فحص الحدود (Bounds-Check Elision) فيعتمد على التضمين (Inlining)
    // ورؤية المترجم لشرط البناء، ويجب التحقق منه فعليًا عبر `cargo asm --release`!
    table[slot.index()]
}

fn main() {
    let table = [10u32, 20, 30, 40];
    let slot = CheckedSlot::<4>::try_new(2).unwrap();
    assert_eq!(lookup_slot(&table, slot), 30);
    assert!(CheckedSlot::<4>::try_new(4).is_none());
    println!("proof-oriented CheckedSlot verified");
}
```

**تصحيح هندسي حاسم (النوع مقابل مُحسِّن LLVM):**

- يضمن `CheckedSlot<N>` **انعدام الـ `panic!` على مستوى التصميم والنوع** لأن أي نسخة منه عبرت بوابة `idx < N`، **لكن ذلك لا يضمن تلقائيًا حذف تعليمة فحص الحدود في كود الآلة!**
- إذا فُصلت `lookup_slot` عن `CheckedSlot::try_new` عبر حدود وحدة أو `#[inline(never)]` أو استدعاء ديناميكي، يفقد LLVM المعرفة بأن `self.0 < N` ويُبقي `panic_bounds_check`؛ تحقّق دائمًا بـ **`cargo asm --release`** ([الدرس 11.1](../level-11-reverse-engineering-and-hardening/01-reverse-engineering-and-assembly.md)):

```bash
# إذا ظهر `core::panicking::panic_bounds_check` في الناتج ففحص الحدود ما زال موجودًا!
cargo asm --release my_crate::lookup_slot
```

### تفكيك صياغة Rust من المبادئ الأولى (كيف تُشغّل الأنواع كأدوات إثبات بصفر كلفة؟)

- **`CheckedSlot<const N: usize>` (التعميم بالثوابت — `Const Generics`):** هنا `N` ليس نوعًا بل **قيمة ثابتة معروفة وقت الترجمة** (`usize`) تصبح جزءًا من هوية النوع نفسه؛ لذلك فإن `CheckedSlot<4>` و `CheckedSlot<8>` نوعان مختلفان تمامًا لا يمكن تمرير أحدهما مكان الآخر، فلا يمكنك فهرسة `[u32; 4]` بفهرس `CheckedSlot<8>`!
- **الانتقالات المختومة (`Transaction<S: TxState>` بـ `PhantomData<fn() -> S>` و `mod sealed`):** في التصميم الموجّه للبرهان، يُنقل شرط ترتيب البروتوكول (`Draft → Signed → Committed`) من فرضية يحتاج المدقّق الصوري لإثباتها إلى ثابتٍ يفرضه نظام الأنواع نفسه بصفر بايت إضافي:
  - **لماذا `PhantomData<fn() -> S>` بدل `PhantomData<S>`؟** في Rust يرفض المترجم أي معامل نوع غير مستخدَم في الحقول بخطأ **`E0392`**. كلّ من `PhantomData<S>` و `PhantomData<fn() -> S>` حجمه **`0` بايت** ويُشبع `E0392` ويحفظ **التغاير الطردي (`Covariance`)** على `S`، لكن بينهما فارقان حاسمان:
    - **`PhantomData<S>`** يخبر المترجم أن الهيكل **يملك** قيمة من `S`؛ فيُفعّل **فحص الإسقاط (`Drop Check / dropck`)** كأن `S` سيُدمَّر عند إسقاط الهيكل، و**يُسرّب `!Send`/`!Sync`** من `S` إلى `Transaction<S>` (فيمنع نقل المعاملة بين خيوط `Tokio` إذا حوت علامة الحالة حقلًا غير متزامن).
    - **`PhantomData<fn() -> S>`** يمثّل مؤشّر دالة يُعيد `S` بلا ملكية؛ فيُبقي الهيكل **متغايرًا طرديًا (`Covariant`)** على `S`، ويُلغي التزامات **`dropck`**، ويظل **`Send + Sync`** دائمًا مهما كانت سمات `S`!
  - **لماذا `pub struct Draft(());` بحقل خاص مع `mod sealed { pub trait Sealed {} }`؟** إخفاء الحقل `()` يمنع بناء `Committed(())` خارجيًا (**`E0423`** لهيكل الصف، مقابل **`E0451`** للهياكل المسماة `{ .. }`)، بينما تقصر `mod sealed` تنفيذ `TxState` على الوحدة الحالية فقط (راجع [2.2](../level-02-domain-and-abstractions/02-typestate-and-invariants.md) و [2.2ب](../level-02-domain-and-abstractions/02b-typestate-hardening-and-type-level-programming.md)).

#### بوابات البناء (`Smart Constructors`: `bool::then_some` مقابل `bool::then`)

- **`(v > 0).then_some(Self(v))` (`bool::then_some` مقابل `bool::then`):** دالة قياسية على `bool` تُرجع `Some(val)` إذا كان الشرط `true` و `None` إذا كان `false` — مثالية لبوابات البناء (`Smart Constructors`). **الفارق الدقيق:** `then_some(expr)` تُقيّم `expr` **مباشرةً (`Eager`)** حتى لو كان الشرط `false` (ممتازة لقيم رخيصة مثل `Self(v)`), بينما `then(|| expr)` تُقيّم الإغلاق **بشكل كسول (`Lazy`)** فقط عند تحقق الشرط (ضرورية إذا كان البناء يُخصّص ذاكرة على الكومة أو ينفّذ عملية مكلفة).

### خطأ قريب (Near-Miss)

```rust
mod kernel {
    pub struct NonEmptyVec<T>(Vec<T>); // الحقل خاص لحماية الثابت: !self.0.is_empty()
    impl<T> NonEmptyVec<T> {
        pub fn new(first: T) -> Self { Self(vec![first]) }
    }
}

fn main() {
    // ❌ محاولة تجاوز بوابة الإنشاء وبناء النوع مباشرةً بقائمة فارغة!
    let _bad = kernel::NonEmptyVec(Vec::<u32>::new()); // خطأ ترجمة E0603: tuple struct constructor `NonEmptyVec` is private
}
```

**لماذا يفشل؟** إخفاء الحقل الداخلي داخل وحدة (`mod kernel`) يجعل **دوال البناء (`new`) هي الحارس الوحيد للثابت (`Representation Invariant`)**؛ لو كان الحقل `pub` لاُخترق الثابت من أي مكان وانهار البرهان!

- **حزمة مرجعية للمقارنة بعد الحل:** توفر [`level-12-verification`](../examples/level-12-verification/) ([`src/lib.rs`](../examples/level-12-verification/src/lib.rs)) تطبيقًا كاملًا بـ `proptest` و**Kani** (`RingBuffer`، `safe_midpoint`، `clamp_u32`، `rle_encode`، وآلة الحالة المختومة `VerifiedTx<State>`) بجانب مواصفات **Verus** و**Creusot** في [`formal/`](../examples/level-12-verification/formal/) وسكربت [`verify_formal.sh`](../examples/level-12-verification/verify_formal.sh).
- **مختبر البداية العملي (`Starter Lab` — ابدأ هنا):** طبّق `BoundedIndex<N>`/`read_slot` و`PositiveBalance::sub` و`ValidRange` وآلة الحالة المختومة `SealedTx<S>` مع **4 تدريبات تشخيص أخطاء مترجم** في `drills/` دون تبعيات خارجية في [`ex-12-invariants`](../exercises/ex-12-invariants/src/lib.rs).

---

## تطبيق `Sealed Typestate` لتقليص عبء البرهان الصوري (`Transaction<S>`)

بتطبيق قواعد `Typestate` المختوم أعلاه على آلة المعاملات `Transaction<S>`، يُغلق المترجم تلقائيًا جميع المسارات غير الشرعية (مثل اعتماد معاملة غير موقّعة أو إعادة توقيعها)، فلا يبقى على `Kani`/`Verus`/`Creusot` سوى إثبات منطق التوقيع والمبالغ نفسه:

```text
  تدفق الانتقالات الخطّية (Move Semantics) المحروس وقت الترجمة:

  Transaction<Draft> ── sign(true) ──► Transaction<Signed> ── commit() ──► Transaction<Committed>
         │     ▲                                                                   │
   sign(false) │ (يُعيد Draft)                                                receipt()
         └─────┘                                                             (مسموح هنا فقط)

  ✘ draft.commit()          => خطأ ترجمة E0599 (الانتقال غير معرّف على Draft)
  ✘ Committed(())           => خطأ ترجمة E0423 (هيكل صف بحقل خاص؛ والهياكل المسماة تُصدر E0451)
  ✘ impl TxState for Forged => خطأ ترجمة (mod sealed يمنع التزوير)
```

وفيما يلي التنفيذ الكامل لآلة الحالة المختومة `Transaction<S>` بصفر كلفة تشغيل للعلامة (`size_of == 16` بايت فقط):

```rust
mod tx {
    use std::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait TxState: sealed::Sealed {}

    // حالات صفرية الحجم مختومة (لا يمكن لأي وحدة خارجية تنفيذ TxState)
    pub struct Draft(());
    pub struct Signed(());
    pub struct Committed(());

    impl sealed::Sealed for Draft {}
    impl sealed::Sealed for Signed {}
    impl sealed::Sealed for Committed {}
    impl TxState for Draft {}
    impl TxState for Signed {}
    impl TxState for Committed {}

    pub struct Transaction<S: TxState> {
        id: u64,
        amount: u64,
        _state: PhantomData<fn() -> S>, // 0 بايت: علامة نوع بلا ملكية ولا تسرّب !Send
    }

    impl Transaction<Draft> {
        pub fn new(id: u64, amount: u64) -> Self {
            Self { id, amount, _state: PhantomData }
        }

        // تستهلك self (Move) فتستحيل إعادة توقيع نفس المسودة أو تعديلها لاحقًا!
        pub fn sign(self, key_ok: bool) -> Result<Transaction<Signed>, &'static str> {
            if !key_ok { return Err("invalid signature"); }
            Ok(Transaction { id: self.id, amount: self.amount, _state: PhantomData })
        }
    }

    impl Transaction<Signed> {
        pub fn commit(self) -> Transaction<Committed> {
            Transaction { id: self.id, amount: self.amount, _state: PhantomData }
        }
    }

    impl Transaction<Committed> {
        pub fn receipt(&self) -> (u64, u64) { (self.id, self.amount) }
    }
}

fn main() {
    use std::mem::size_of;
    // إثبات أن PhantomData<fn() -> S> لا يضيف أي بايت على الإطلاق (8 + 8 = 16 بايت فقط)
    assert_eq!(size_of::<tx::Transaction<tx::Draft>>(), 16);
    assert_eq!(size_of::<tx::Transaction<tx::Committed>>(), 16);

    let draft = tx::Transaction::new(7, 500);
    // لا يمكن استدعاء draft.commit() هنا — خطأ ترجمة لأن commit معرّفة فقط على Transaction<Signed>!
    let signed = draft.sign(true).unwrap();
    let committed = signed.commit();
    assert_eq!(committed.receipt(), (7, 500));
    println!("sealed typestate transitions verified at compile time (0B overhead)");
}
```

---

## مبدأ «حلّل ولا تتحقق فقط» (`Parse, Don't Validate`)

كثير من الثغرات الأمنية تنشأ من **التحقق المتفرّق (`Shotgun Validation`)**: دالة تُرجع `bool` ثم تُمرّر النص الخام `&str` أو `Vec<u8>` إلى 10 دوال لاحقة، فتنسى إحداها إعادة الفحص أو يختلف تعريفها للصلاحية!

| النمط | التوقيع | أين يُحفظ الإثبات؟ | النتيجة الهندسية |
| --- | --- | --- | --- |
| **التحقق فقط (`Validate`)** | `fn is_valid_token(raw: &str) -> bool` | يُرمى فورًا بعد `if`! | كل دالة لاحقة تستقبل `&str` خامًا فتضطر لإعادة الفحص أو الوثوق الأعمى |
| **التحليل إلى نوع (`Parse`)** | `fn parse_token(raw: &str) -> Result<ApiToken, ParseErr>` | مُدمج في النوع **`ApiToken`** | يُفحص **مرة واحدة عند حدود النظام**، ثم تقبل النواة `ApiToken` فقط فتستحيل تمرير بيانات غير محلَّلة! |

```rust
mod auth {
    #[derive(Debug, PartialEq, Eq)]
    pub struct ApiToken(String); // حقل خاص: يضمن البادئة "tok_" وطول 12 محرفًا ASCII فقط

    #[derive(Debug, PartialEq, Eq)]
    pub enum ParseErr { BadPrefix, BadLength, NonAsciiAlnum }

    impl ApiToken {
        pub fn parse(raw: &str) -> Result<Self, ParseErr> {
            let body = raw.strip_prefix("tok_").ok_or(ParseErr::BadPrefix)?;
            if body.len() != 8 { return Err(ParseErr::BadLength); }
            if !body.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Err(ParseErr::NonAsciiAlnum);
            }
            Ok(Self(raw.to_owned()))
        }

        pub fn key_id(&self) -> &str { &self.0[4..8] } // فهرسة مضمونة لأن الطول والـ ASCII مثبتان بالنوع
    }
}

// تقبل النواة ApiToken المحلَّل فقط؛ لا يمكن أبدًا تمرير &str خام إليها!
fn authorize(token: &auth::ApiToken) -> bool {
    token.key_id() == "9f2a"
}

fn main() {
    assert_eq!(auth::ApiToken::parse("bad_12345678"), Err(auth::ParseErr::BadPrefix));
    let tok = auth::ApiToken::parse("tok_9f2a77bc").unwrap();
    assert!(authorize(&tok));
    println!("parse-dont-validate token verified: id={}", tok.key_id());
}
```

---

## ثوابت السلامة مقابل ثوابت الصلاحية (`Safety Invariants` vs `Validity Invariants`)

عند كتابة `unsafe` أو التحقق من نواة منخفضة المستوى بـ **Miri** أو **Kani** أو **Verus**، التمييز بين هذين المفهومين ليس نظريًا بل فاصل بين كود سليم و**سلوك غير معرَّف فوري (`Immediate UB`)**:

| المعيار | **ثابت الصلاحية (`Validity Invariant`)** | **ثابت السلامة (`Safety Invariant`)** |
| --- | --- | --- |
| **من يفرضه؟** | **لغة Rust ومترجم LLVM نفسه** | **المكتبة أو الوحدة (`mod`) على حدود واجهتها الآمنة** |
| **متى يجب أن يتحقق؟** | **في كل لحظة من عمر القيمة** دون أي استثناء حتى لسطر واحد داخل `unsafe`! | عند **حدود الدوال الآمنة** (الدخول والخروج وحتى أثناء `unwind`/`panic`) |
| **أمثلة شهيرة** | `bool` يجب أن يكون `0` أو `1` فقط؛ `&T` غير صفري ومحاذٍ؛ `NonZeroU8` لا يساوي `0` | محتوى `str` يجب أن يكون UTF-8 صالحًا؛ في `Vec<T>` يكون `len <= cap` |
| **خرقه مؤقتًا داخل `unsafe`** | **سلوك غير معرَّف فوري (`UB`)** حتى لو أصلحته في السطر التالي! | **مسموح مؤقتًا** داخل كتلة `unsafe` خاصة بشرط استعادته قبل الخروج أو الـ `panic!` |

> **مثال ميداني:** داخل تنفيذ `Vec::push` يمكن مؤقتًا كتابة عنصر قبل تحديث `len` (ثابت سلامة) ما دام الثابت يُستعاد قبل العودة؛ لكن لا يجوز أبدًا بناء `bool` بقيمة `2` أو مرجع `&u32` فارغ (`null`) ولو للحظة واحدة عبر `transmute` لأن ذلك خرق لـ **ثابت الصلاحية** ويُجيز لـ LLVM تحطيم الشيفرة بالكامل!

---

## النواة الوظيفية والغلاف الإمرائي (`Functional Core, Imperative Shell`)

لا تحاول تمرير خادم شبكة أو قاعدة بيانات داخل **Kani** أو **Verus**؛ بل افصل قرارات النظام الحرجة في **نواة نقية (`Functional Core`)** تأخذ حالة + أمرًا وتُرجع حالة جديدة + أوامر أثر جانبي (`Effect`)، واترك الشبكة والملفات في **غلاف رقيق (`Imperative Shell`)**:

```rust
// --- 1) النواة الوظيفية النقية (Functional Core): صفر I/O، سهلة البرهنة في Kani/Verus ---
mod core_quota {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct QuotaState {
        used: u32,
        limit: u32, // الثابت المحروس: used <= limit دائمًا
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum Effect {
        AllowAndLog { remaining: u32 },
        RejectOverQuota,
    }

    impl QuotaState {
        pub fn new(limit: u32) -> Self { Self { used: 0, limit } }
        pub fn used(&self) -> u32 { self.used }

        // دالة نقية حتمية: لا تطبع ولا تلمس الشبكة، بل تُعيد أثرًا صريحًا (Effect)
        pub fn request(&mut self, cost: u32) -> Effect {
            match self.used.checked_add(cost) {
                Some(next) if next <= self.limit => {
                    self.used = next;
                    Effect::AllowAndLog { remaining: self.limit - self.used }
                }
                _ => Effect::RejectOverQuota,
            }
        }
    }
}

// --- 2) الغلاف الإمرائي الرقيق (Imperative Shell): ينفّذ I/O فقط بناءً على قرار النواة ---
fn handle_request(state: &mut core_quota::QuotaState, cost: u32, log: &mut Vec<String>) -> bool {
    match state.request(cost) {
        core_quota::Effect::AllowAndLog { remaining } => {
            log.push(format!("ALLOW cost={cost} remaining={remaining}"));
            true
        }
        core_quota::Effect::RejectOverQuota => {
            log.push(format!("DENY cost={cost}"));
            false
        }
    }
}

fn main() {
    let mut state = core_quota::QuotaState::new(100);
    let mut audit_log = Vec::new();
    assert!(handle_request(&mut state, 60, &mut audit_log));
    assert!(!handle_request(&mut state, 50, &mut audit_log)); // يرفض بلا فيضان ولا كسر للثابت
    assert_eq!(state.used(), 60);
    assert_eq!(audit_log.len(), 2);
    println!("functional core + imperative shell verified");
}
```

---

## هرم الثقة الهندسي (`Assurance Pyramid`): أي أداة تختار لأي طبقة؟

| الطبقة في النظام | الأداة المناسبة في Rust | نوع الضمان | التكلفة الهندسية |
| --- | --- | --- | --- |
| **1. كل الكود** | نظام الأنواع (`Newtype`, `Typestate`, `Parse, Don't Validate`, `#![forbid(unsafe_code)]`) | منع فئات أخطاء كاملة وقت الترجمة | منخفضة جدًا |
| **2. المنطق والواجهات** | `cargo test` + `proptest` + `cargo-audit` / `cargo-deny` | خصائص سلوكية + أمن التبعيات | منخفضة |
| **3. محلّلات الشبكة والملفات** | `cargo-fuzz` (libFuzzer) | صمود أمام ملايين المدخلات الخبيثة | متوسطة |
| **4. كتل `unsafe` و FFI** | **Miri** (`cargo +nightly miri test`) | كشف UB وثوابت الصلاحية وترادف `Stacked`/`Tree Borrows` | متوسطة |
| **5. النواة الحرجة (`Functional Core`)** | **Kani** (محدود آلي) ← **Verus / Creusot / Prusti** (استنتاجي كامل) | **برهان رياضي شامل** على كل المدخلات | عالية (لذا تُحصر في النواة!) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **تجنّب انفجار الحالات (`State Explosion`):**
  - استبدل الثوابت الضمنية المنتشرة في التعليقات بـ **أنواع صريحة** (`NonZeroUsize`, `BoundedIndex<N>`, `Typestate`).
  - قسّم الدالة الضخمة إلى دوال فرعية صغيرة لكل منها عقد مستقل (**Modular Verification**)؛ في التحقق الصوري، إثبات 5 دوال صغيرة أسرع بمئات المرات من إثبات دالة واحدة ضخمة!
- **حدود نظام الأنواع وحده:** نظام الأنواع لا يُثبت كل شيء بسهولة (مثل خواص التشفير أو تعقيد الحسابات العددية على مصفوفات ديناميكية الطول)؛ عند هذه النقطة يسلّم نظام الأنواع الراية إلى **Kani** و **Verus** فوق نواة نقية صغيرة.

## خطأ شائع

> **الخطأ:** جعل حقول الهيكل `pub` مع الاكتفاء بتعليق `// يجب أن يكون head < capacity`، أو افتراض أن `BoundedIndex<N>` يحذف فحص الحدود في LLVM تلقائيًا دون فحص التجميع.
> **التصحيح:** أي ثابت لا تحرسه **الخصوصية (`private` fields + وحدة مستقلة)** ليس ثابتًا حقيقيًا بل أمنية! احرس كل ثابت بوحدة مغلقة، وافصل دائمًا بين **ضمان عدم الـ `panic!` بالنوع** وبين **حذف فحص الحدود في LLVM** الذي يُؤكَّد فقط عبر `cargo asm --release`.

## توقّع النتيجة

لماذا تضمن دالة `NonZeroQuota::consume` أن الحصة لن تنزل أبدًا إلى `0` أو تفيض؟

```rust
mod quota {
    #[derive(Debug, PartialEq)]
    pub struct NonZeroQuota(u64); // الثابت المحروس: القيمة دائمًا > 0

    impl NonZeroQuota {
        pub fn new(v: u64) -> Option<Self> { (v > 0).then_some(Self(v)) }
        pub fn consume(self, units: u64) -> Option<Self> {
            self.0.checked_sub(units).and_then(Self::new)
        }
        pub fn remaining(&self) -> u64 { self.0 }
    }
}

fn main() {
    let q = quota::NonZeroQuota::new(100).unwrap();
    println!("consume 100 -> {:?}, consume 40 -> {:?}",
        quota::NonZeroQuota::new(100).unwrap().consume(100),
        q.consume(40).map(|x| x.remaining()));
}
```

<details>
<summary>تحقق من توقعك</summary>

ستطبع **`consume 100 -> None, consume 40 -> Some(60)`**؛ لأن `checked_sub` يمنع الفيضان السالب، ثم تمرّ النتيجة عبر بوابة `Self::new` (`(v > 0).then_some(...)`) التي ترفض `0`، فلا يمكن أبدًا بناء `NonZeroQuota(0)` في أي مكان بالبرنامج!

</details>

## تحدي

صمّم وحدة `mod interval` فيها هيكل `ClosedInterval { lo: u32, hi: u32 }` بحقول خاصة يحرس الثابت `lo <= hi`، مع دالتي `ClosedInterval::new(lo, hi) -> Option<Self>` و `span(&self) -> u32` (مضمونة بلا فيضان!)، واختبره على نطاق صالح وآخر مقلوب.

<details>
<summary>الحل المقترح</summary>

```rust
mod interval {
    #[derive(Debug, PartialEq)]
    pub struct ClosedInterval {
        lo: u32,
        hi: u32,
    }

    impl ClosedInterval {
        pub fn new(lo: u32, hi: u32) -> Option<Self> {
            (lo <= hi).then_some(Self { lo, hi })
        }
        // يستحيل حدوث underflow لأن الثابت lo <= hi محروس في النوع!
        pub fn span(&self) -> u32 {
            self.hi - self.lo
        }
    }
}

fn main() {
    assert!(interval::ClosedInterval::new(10, 5).is_none());
    let iv = interval::ClosedInterval::new(10, 25).unwrap();
    assert_eq!(iv.span(), 15);
    println!("ClosedInterval span={} invariant preserved", iv.span());
}
```

</details>

---

- احرس كل ثابت رياضي بـ **حقول خاصة داخل وحدة (`mod`)** وبوابات `Parse, Don't Validate` و `Typestate` المختوم (`mod sealed` + `PhantomData<fn() -> S>` بـ 0 بايت)، وميّز بين **ضمان عدم الـ `panic!` بالنوع** و**حذف LLVM لفحص الحدود** الذي يُفحص عبر `cargo asm --release`.
- افصل بدقة بين **ثوابت الصلاحية (`Validity`: ممنوع خرقها لحظة واحدة)** و**ثوابت السلامة (`Safety`: تُستعاد قبل حدود الواجهة الآمنة)**.
- اعزل **النواة الوظيفية النقية (`Functional Core`)** عن الغلاف الإمرائي (`Imperative Shell`)، وطبّق **هرم الثقة** بذكاء: الأنواع والاختبارات لكل الكود، `cargo-fuzz` للمحلّلات، `Miri` لـ `unsafe`، و **Kani/Verus** للنواة الحرجة أمنيًا.

**المصادر:** [High Assurance Rust](https://highassurance.rs/)، [Kani](https://model-checking.github.io/kani/) & [Verus Guide](https://verus-lang.github.io/verus/guide/)، [Rust Reference (Behavior Considered Undefined)](https://doc.rust-lang.org/reference/)، [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/about.html) | **السابق:** [12.3 التحقق الاستنتاجي والعقود الصورية (`Verus` / `Creusot` / `Prusti`)](03-deductive-verification-verus-creusot-prusti.md) | **التالي:** [12.5 مشروع التخرج المعماري (Capstone)](05-capstone-principal-systems-architecture.md) | **الدليل:** [دليل المستوى](./README.md)
