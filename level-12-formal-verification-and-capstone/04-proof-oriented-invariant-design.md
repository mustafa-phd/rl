# 12.4 تصميم الثوابت الموجَّه بالبرهان (`Proof-Oriented Invariant Design`)

التحقق الصوري لا يُضاف كملصق في آخر يوم قبل الإطلاق؛ بل يُبنى منذ السطر الأول عبر **تصميم موجَّه بالبرهان**: حوّل الشروط الرياضية إلى **أنواع صريحة** لا تُنشأ إلا عبر بوابة فحص واحدة، واعزل **النواة المنطقية النقية** عن الشبكة والقرص. حينها يفرض مترجم Rust نصف براهينك مجانًا، ويبرهن **Kani** أو **Verus** النصف الباقي في ثوانٍ!

**خريطة الدرس:** برنامج قصير يحرس الفهرس بالنوع ← المعاملات الثابتة وبوابات البناء ← مبدأ «حلّل ولا تتحقق فقط» ← الانتقالات المحروسة بالمُحقّق ← النواة الوظيفية والغلاف التنفيذي ← ملحق التحصين المتقدّم للإنتاج.

## مثال عملي: ثابت فهرسة محروس بالنوع (`RegisterId<BANKS>`)

**المشكلة:** تمرير رقم سجل خام `u8` بين الدوال يجبر كل دالة على إعادة فحص الحدود أو يفتح باب `panic!` عند نسيان فحص واحد.

**التشبيه:** فكّر في `RegisterId<BANKS>` كـ **بطاقة دخول مختومة عند بوابة الاستقبال (`from_wire`)**: لا تدخل أي قيمة إلى الداخل إلا بعد التحقق من أن `raw < BANKS`، فلا تضطر الغرف الداخلية لإعادة التفتيش، ويتوقف التشبيه إذا كان الحقل الداخلي `pub` فحينها يمكن لأي مستدعٍ تزوير البطاقة وتجاوز البوابة.

```rust
mod hw {
    pub struct RegisterId<const N: usize>(u8);
    pub fn from_wire<const N: usize>(raw: u8) -> Option<RegisterId<N>> {
        (usize::from(raw) < N).then_some(RegisterId(raw))
    }
    pub fn idx<const N: usize>(id: RegisterId<N>) -> usize {
        usize::from(id.0)
    }
}
fn main() {
    let regs = [0x10u32, 0x20, 0x30, 0x40];
    let bad = hw::from_wire::<4>(4);
    let id = hw::from_wire::<4>(2).expect("in bounds");
    println!("wire(2)={:#X}, wire(4)={}", regs[hw::idx(id)], bad.is_some());
    // wire(2)=0x30, wire(4)=false
}
```

**لماذا لا تحتاج القراءة الداخلية إلى إعادة فحص؟** لأن `RegisterId<N>(u8)` يُخفي حقله داخل `mod hw` فلا يُبنى إلا عبر بوابة `from_wire` التي تفحص `raw < N`؛ فترفض القيمة `4` فورًا وتضمن سلامة `regs[hw::idx(id)]` بحجم بايت واحد فقط. والآن نفكّك تقنيات التصميم الموجَّه بالبرهان بتدرّج.

---

## 1. التعميم بالثوابت (`Const Generics`) وبوابات البناء (`Smart Constructors`)

**المشكلة:** تمرير أرقام فهارس خام (`u8`/`usize`) عبر طبقات النظام يجبر كل دالة على إعادة فحص الحدود، أو يعرّضها لـ `panic!` إن نسيت فحصًا واحدًا.

**التشبيه:** يشبه ذلك بوابة تفتيش واحدة في مطار لا يعبرها أحد إلا بتذكرة مختومة — فلا يضطر كل مضيف لإعادة فحص جواز السفر عند كل مقعد. **حدود التشبيه:** لا تمنع البوابة التحايل إلا إذا أُخفي الحقل الداخلي للنوع داخل وحدة `mod` خاصة.

يجمع `RegisterId<BANKS>` بين **التعميم بالثوابت (`Const Generics`)** حيث تصبح السعة `N` جزءًا من هوية النوع (`Bank<4>` يختلف عن `Bank<8>`)، وبين **بوابة البناء (`Smart Constructor`)** عبر `(cond).then_some(val)` (سريع) أو `(cond).then(|| expr)` (كسول):

```rust
struct Bank<const N: usize>([u32; N]);
impl<const N: usize> Bank<N> {
    fn capacity(&self) -> usize {
        N
    }
}

fn parse_slot(raw: u8, max_slots: usize) -> Option<u8> {
    (usize::from(raw) < max_slots).then_some(raw)
}

let small = Bank([1, 2, 3, 4]);
assert_eq!(small.capacity(), 4);
assert_eq!(parse_slot(2, 4), Some(2));
assert_eq!(parse_slot(4, 4), None);
```

يدمج `Bank<const N: usize>` السعة داخل هوية النوع وقت الترجمة، وعند وضع بوابة مثل `parse_slot` داخل وحدة `mod` بحقل خاص يصبح إنشاء فهرس خارج الحدود مستحيلًا في بقية البرنامج.

---

## 2. مبدأ «حلّل ولا تتحقق فقط» (`Parse, Don't Validate`)

**المشكلة:** التحقق المتفرّق (`Shotgun Validation`) الذي يعيد `bool` ثم يمرّر النص الخام `&str` إلى 10 دوال لاحقة يرمي نتيجة الفحص فورًا ويدع أي دالة لاحقة عرضةً لنسيان الفحص.

**التشبيه:** بدل فحص ورقة نقدية ثم رميها في جيب عام فيعيد كل بائع فحصها، تضعها بعد الفحص في محفظة «مفحوصة» (**نوع `ApiToken`**) تحمل إثبات صحتها معها. **حدود التشبيه:** يظل هذا النمط مسؤولًا عن التحقق من الصيغة والبنية عند الحدود، بينما تتولى طبقات التشفير التحقق من الصلاحية الأمنية.

| النمط | التوقيع | أين يُحفظ الإثبات؟ | النتيجة الهندسية |
| --- | --- | --- | --- |
| **التحقق فقط (`Validate`)** | `fn is_valid_token(raw: &str) -> bool` | يُرمى فورًا بعد `if`! | كل دالة لاحقة تستقبل `&str` خامًا |
| **التحليل إلى نوع (`Parse`)** | `fn parse_token(raw: &str) -> Result<ApiToken, TokenError>` | مُدمج داخل النوع `ApiToken` | تستحيل تمرير بيانات غير محلَّلة إلى النواة |

```rust
mod auth {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TokenError {
        InvalidPrefix,
        InvalidBody,
    }

    pub struct ApiToken(String); // يضمن البادئة "tok_" وطول 12 محرفًا ASCII فقط

    impl ApiToken {
        pub fn parse(raw: &str) -> Result<Self, TokenError> {
            let body = raw.strip_prefix("tok_").ok_or(TokenError::InvalidPrefix)?;
            let is_valid = body.len() == 8 && body.bytes().all(|byte| byte.is_ascii_alphanumeric());
            if !is_valid {
                return Err(TokenError::InvalidBody);
            }
            Ok(Self(raw.to_owned()))
        }

        pub fn key_id(&self) -> &str {
            &self.0[4..8]
        }
    }
}

assert_eq!(auth::ApiToken::parse("bad_12345678").err(), Some(auth::TokenError::InvalidPrefix));
assert_eq!(auth::ApiToken::parse("tok_9f2a77bc").expect("valid token").key_id(), "9f2a");
```

**لماذا تأمن `key_id()` من `panic!` عند التقطيع `&self.0[4..8]`؟** لأن إخفاء الحقل داخل `mod auth` يجعل `ApiToken::parse` البوابة الوحيدة للبناء، فتُثبت البادئة والطول وترميز ASCII مرةً واحدةً ويحمل النوع هذا الضمان لكل مستدعٍ لاحق.

---

## 3. الانتقالات المحروسة بالمُحقّق المملوك للخادم (بلا عمى منطقي)

**المشكلة:** قبول `ok: bool` أو قبول `tag` و `expected_tag` معًا من المستدعي يفتح ثغرة **العمى المنطقي (`Boolean / Logical Blindness`)**؛ إذ يكفي تمرير أصفار متطابقة للحصول على `Authenticated` بلا سر!

**التشبيه:** لا تُفتح الخزنة بسؤال «هل أنت المصرح لك؟» ولا بقبول القفل والمفتاح معًا من الزائر، بل يحتفظ القفل بسرّ الخادم في حقل خاص ويقارن مفتاح الزائر به داخليًا في زمن ثابت. **حدود التشبيه:** يوضّح `ServerGate` أدناه ملكية السر، بينما يستخدم الإنتاج رمز مصادقة الرسالة المعتمد على التجزئة (`HMAC-SHA256`) عبر `HandshakeVerifier` (في [`src/handshake.rs`](../examples/level-12-verification/src/handshake.rs)).

بنينا أساس `Typestate` والسمات المختومة (`mod sealed` و `PhantomData<fn() -> P>`) في [2.6](../level-02-domain-and-abstractions/06-typestate-and-invariants.md) و[2.6b](../level-02-domain-and-abstractions/06b-typestate-hardening-and-type-level-programming.md) *(وتجد تطبيق `mod handshake` المختوم الكامل في الملحق أدناه)*.

هنا نجعل `ServerGate` يملك السرّ المتوقَّع داخليًا (حقل خاص لا يُمرَّر من المستدعي أبدًا)، فترفض `verify` أي وسم صفري أو مزوَّر مع إعادة `Err(s)` كي لا تُفقد الجلسة:

```rust
mod gate {
    pub struct Handshaking;
    pub struct Authenticated(());
    pub struct ServerGate([u8; 32]); // الوسم المتوقَّع حالة خاصة مملوكة للخادم

    impl ServerGate {
        pub fn new(expected: [u8; 32]) -> Self {
            Self(expected)
        }

        pub fn verify(
            &self,
            session: Handshaking,
            tag: &[u8],
        ) -> Result<Authenticated, Handshaking> {
            let diff = self
                .0
                .iter()
                .zip(tag)
                .fold(0u8, |acc, (expected_byte, tag_byte)| acc | (expected_byte ^ tag_byte));
            if tag.len() == 32 && diff == 0 {
                Ok(Authenticated(()))
            } else {
                Err(session)
            }
        }
    }
}

let gate = gate::ServerGate::new([0x5A; 32]);
assert!(gate.verify(gate::Handshaking, &[0x5A; 32]).is_ok());
assert!(gate.verify(gate::Handshaking, &[0x00; 32]).is_err()); // رفض الوسم الصفري
assert!(gate.verify(gate::Handshaking, &[0xFF; 32]).is_err()); // رفض الوسم المزوَّر
assert!(gate.verify(gate::Handshaking, &[0x5A; 16]).is_err()); // رفض الوسم المبتور
```

**لماذا تُغلق ملكية السرّ ثغرة العمى المنطقي؟** يحتفظ `ServerGate([u8; 32])` بالوسم المتوقَّع كحالة خاصة مملوكة للخادم ولا يقبله من المستدعي أبدًا. فعند تمرير وسم صفري أو مزوَّر أو مبتور تفشل المقارنة وتعيد `verify` حالة `Handshaking` نفسها داخل `Err(session)` لإتاحة المعالجة الآمنة، ولا تستهلكها للانتقال الخطّي إلى `Authenticated` إلا عند التطابق التام.

- **حزمة مرجعية للمقارنة بعد الحل:** راجع `mod handshake` (`Session<Authenticated>` و `HandshakeVerifier`) في [`src/handshake.rs`](../examples/level-12-verification/src/handshake.rs)، و `VerifiedTx<State>` و `KeyedTxVerifier` في [`src/tx.rs`](../examples/level-12-verification/src/tx.rs)، ومجلد [`formal/`](../examples/level-12-verification/formal/) و [`verify_formal.sh`](../examples/level-12-verification/verify_formal.sh) ضمن [`level-12-verification`](../examples/level-12-verification/).
- **مختبر البداية العملي (`Starter Lab` — ابدأ هنا):** طبّق `BoundedIndex<N>`/`read_slot` و `PositiveBalance::sub` و `ValidRange` و `SealedTx<S>` و `handshake::Session::try_authenticate` في [`src/lib.rs`](../exercises/ex-12-invariants/src/lib.rs) و[`src/handshake.rs`](../exercises/ex-12-invariants/src/handshake.rs)، و**4 تدريبات تشخيص أخطاء مترجم** في `drills/` داخل [`ex-12-invariants`](../exercises/ex-12-invariants/).

---

## 4. النواة الوظيفية والغلاف التنفيذي (`Functional Core, Imperative Shell`)

**المشكلة:** خلط قرارات النظام الحرجة مع مكالمات الشبكة وقاعدة البيانات يجعل برهنة المنطق بـ Kani أو Verus مستحيلة بسبب الآثار الجانبية غير المحدودة.

**التشبيه:** يشبه ذلك الفصل بين القاضي الذي يحكم استنادًا إلى ملف القضية فقط (**النواة الوظيفية — `Functional Core`**) وبين كاتب الضبط الذي يرسل الإشعارات ويوثّق السجلات (**الغلاف التنفيذي — `Imperative Shell`**). **حدود التشبيه:** يضمن هذا الفصل برهنة النواة بسرعة، لكن الغلاف التنفيذي ما يزال يحتاج اختبارات تكامل للشبكة والقرص.

نبدأ ببناء **النواة الوظيفية النقية** `QuotaState` التي تحرس الثابت `used <= limit` وتُرجع قرارًا صرفًا (`Effect`) بلا أي I/O:

```rust
mod core_quota {
    pub struct QuotaState {
        used: u32,
        limit: u32,
    }
    impl QuotaState {
        pub fn new(limit: u32) -> Self {
            Self { used: 0, limit }
        }
        pub fn bounds(&self) -> (u32, u32) {
            (self.used, self.limit)
        }
    }
}
assert_eq!(core_quota::QuotaState::new(100).bounds(), (0, 100));
```

تُغلق خصوصية `used` و`limit` داخل `mod core_quota` أي تعديل عشوائي من الخارج قد يكسر الثابت `used <= limit`.

ثم تنفّذ `request` فحص الجمع المحمي `checked_add` وتعيد قرار `Effect` صرفًا:

```rust
#[derive(Debug, PartialEq, Eq)]
enum Effect {
    Allow(u32),
    Reject,
}

struct QuotaState {
    used: u32,
    limit: u32,
}

impl QuotaState {
    fn new(limit: u32) -> Self {
        Self { used: 0, limit }
    }

    fn request(&mut self, cost: u32) -> Effect {
        let next_used = self
            .used
            .checked_add(cost)
            .filter(|&updated| updated <= self.limit);
        match next_used {
            Some(updated) => {
                self.used = updated;
                Effect::Allow(self.limit - updated)
            }
            None => Effect::Reject,
        }
    }
}

let mut quota = QuotaState::new(100);
assert_eq!(quota.request(60), Effect::Allow(40));
```

تمنع `checked_add` الفيضان قبل فحص `updated <= self.limit` وتُعيد قرارًا صرفًا (`Effect`) بلا أي إدخال أو إخراج، فتصبح النواة جاهزةً فورًا لـ Kani و`proptest`. بعدها ينفّذ **الغلاف التنفيذي الرقيق (`Imperative Shell`)** الأثر الجانبي استنادًا إلى `Effect` فقط:

```rust
enum Effect {
    Allow(u32),
    Reject,
}
fn apply_effect(eff: Effect, cost: u32, log: &mut Vec<String>) -> bool {
    log.push(match eff {
        Effect::Allow(rem) => format!("ALLOW cost={cost} rem={rem}"),
        Effect::Reject => format!("DENY cost={cost}"),
    });
    matches!(eff, Effect::Allow(_))
}
let mut audit_log = Vec::new();
assert!(apply_effect(Effect::Allow(40), 60, &mut audit_log));
assert!(!apply_effect(Effect::Reject, 50, &mut audit_log));
println!("shell logged {} events", audit_log.len()); // shell logged 2 events
```

تقتصر مهمة `apply_effect` على ترجمة `Effect` إلى سجل تدقيق بلا أي منطق حصص، فيبقى البرهان الصوري محصورًا في النواة الصغيرة بينما يُفحص الغلاف باختبارات تكامل سريعة.

### خطأ قريب (Near-Miss)

عند تغليف ثابت التمثيل داخل وحدة مغلقة (`mod kernel`) بحقل داخلي خاص، يرفض المترجم أي محاولة خارجية لتجاوز بوابة `new` وبناء قائمة فارغة:

```rust
mod kernel {
    pub struct NonEmptyVec<T>(Vec<T>); // حقل خاص يحمي الثابت: !self.0.is_empty()
    impl<T> NonEmptyVec<T> {
        pub fn new(first: T) -> Self {
            Self(vec![first])
        }
    }
}

// ❌ محاولة تجاوز بوابة الإنشاء وبناء النوع مباشرةً بقائمة فارغة!
let _bad = kernel::NonEmptyVec(Vec::<u32>::new()); // E0603: constructor is private
```

**لماذا يفشل؟** إخفاء الحقل الداخلي داخل `mod kernel` يجعل `new` هي الحارس الوحيد لـ **ثابت التمثيل (`Representation Invariant`)**؛ لو كان الحقل `pub` لاُخترق الثابت من أي مكان وانهار البرهان.

## لماذا يعمل هكذا ومتى يتوقف؟

- **تقليص انفجار الحالات (`State Explosion`):** تقسيم النظام إلى دوال صغيرة نقية + أنواع تحمل ثوابتها يجعل إثبات 5 دوال صغيرة في Kani/Verus أسرع بمئات المرات من دالة واحدة ضخمة.
- **حدود نظام الأنواع وحده:** نظام الأنواع لا يبرهن كل الخواص الحسابية المعقدة وحده؛ عند تلك الحدود يسلّم الراية إلى **Kani** و **Verus** فوق النواة النقية.

## خطأ شائع

> **الخطأ:** جعل حقول الهيكل `pub` مع الاكتفاء بتعليق `// يجب أن يكون head < capacity`، أو افتراض أن `RegisterId<BANKS>` يحذف فحص الحدود في محرّك التحسين **LLVM** تلقائيًا.
> **التصحيح:** أي ثابت لا تحرسه **الخصوصية (`private` + وحدة `mod`)** ليس ثابتًا بل أمنية؛ وتحقّق من حذف فحص الحدود في التجميع عبر `cargo asm --release`.

## توقّع النتيجة

لماذا تضمن دالة `NonZeroQuota::consume` أن الحصة لن تنزل أبدًا إلى `0` أو تفيض؟

```rust
mod quota {
    #[derive(Debug, PartialEq)]
    pub struct NonZeroQuota(u64);
    impl NonZeroQuota {
        pub fn new(val: u64) -> Option<Self> {
            (val > 0).then_some(Self(val))
        }
        pub fn consume(self, units: u64) -> Option<Self> {
            self.0.checked_sub(units).and_then(Self::new)
        }
    }
}
let try_use = |units| quota::NonZeroQuota::new(100).unwrap().consume(units);
println!("100 -> {:?}, 40 -> {:?}", try_use(100), try_use(40));
```

<details>
<summary>تحقق من توقعك</summary>

ستطبع **`100 -> None, 40 -> Some(NonZeroQuota(60))`**؛ لأن `checked_sub` يمنع الفيضان السالب ثم تمر النتيجة عبر بوابة `Self::new` التي ترفض `0`.

</details>

## تحدي

صمّم وحدة `mod interval` فيها `ClosedInterval { lo: u32, hi: u32 }` بحقول خاصة يحرس `lo <= hi`، مع `new(lo, hi) -> Option<Self>` و `span(&self) -> u32` (مضمونة بلا فيضان!)، واختبره على نطاق صالح وآخر مقلوب.

<details>
<summary>الحل المقترح</summary>

```rust
mod interval {
    pub struct ClosedInterval {
        lo: u32,
        hi: u32,
    }
    impl ClosedInterval {
        pub fn new(lo: u32, hi: u32) -> Option<Self> {
            (lo <= hi).then_some(Self { lo, hi })
        }
        pub fn span(&self) -> u32 {
            self.hi - self.lo
        }
    }
}
assert_eq!(interval::ClosedInterval::new(10, 25).unwrap().span(), 15);
assert!(interval::ClosedInterval::new(10, 5).is_none());
```

تحرس خصوصية الحقلين داخل `mod interval` الثابت `lo <= hi` عبر `ClosedInterval::new`، فتُرفض الفترة المقلوبة وتضمن `span()` طرحًا بلا نقصان فيضان.

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

يجمع هذا الملحق المعايير الصارمة التي يطلبها مدقّقو الأمن والأنظمة الحرجة: التمييز بين ثوابت الصلاحية والسلامة، التحقق من كود التجميع، مصادقة `HMAC-SHA256` مفصولة النطاق، والتزامات البرهان الصوري (مواصفات **`TLA+`** و`Refinement` و**قاعدة الحوسبة الموثوقة `TCB`**) وهرم الثقة.

### 1. ثوابت الصلاحية (`Validity`) مقابل ثوابت السلامة (`Safety`) وفحص `cargo asm`

| المعيار | **ثابت الصلاحية (`Validity Invariant`)** | **ثابت السلامة (`Safety Invariant`)** |
| --- | --- | --- |
| **من يفرضه؟** | لغة Rust ومترجم LLVM نفسه | الوحدة (`mod`) على حدود واجهتها الآمنة |
| **متى يجب تحققه؟** | **في كل لحظة** دون استثناء حتى لسطر واحد داخل `unsafe` | عند حدود الدوال الآمنة (الدخول والخروج والـ `unwind`) |
| **أمثلة** | `bool` يكون `0`/`1` فقط؛ `&T` غير صفري ومحاذٍ | `str` يحوي UTF-8 صالحًا؛ `Vec`: `len <= cap` |
| **خرقه مؤقتًا** | **سلوك غير معرَّف فوري (`UB`)** | مسموح مؤقتًا داخل `unsafe` شرط استعادته قبل الخروج |

وتذكّر أن `RegisterId<BANKS>` يضمن عدم الـ `panic!` **منطقيًا بالنوع**، لكن حذف LLVM لتعليمة `panic_bounds_check` يعتمد على التضمين (`Inlining`) ويُفحص فعليًا عبر:

```bash
# إذا ظهر `core::panicking::panic_bounds_check` ففحص الحدود ما زال موجودًا!
cargo asm --release my_crate::load_register
```

### 2. النموذج التهديدي (`Threat Model`) ومصادقة `HMAC-SHA256` مفصولة النطاق

**النموذج التهديدي (`Threat Model`)** يحدد قدرات المهاجم وأصول النظام وحدود الثقة (**`TCB` — `Trusted Computing Base`**، أي أصغر مجموعة من الشيفرة يجب الوثوق بصحتها). في بوابات `Typestate` الإنتاجية:
- أي وسم خطّي مثل `key.wrapping_add(id.rotate_left(17)) ^ amount.rotate_right(13)` يسقط أمام **تزوير الرسائل المختارة (`Chosen-Message Forgery`)** في $O(1)$.
- الحل الإنتاجي في `examples/level-12-verification/src/tx.rs` و `exercises/ex-12-invariants/src/lib.rs` هو **`DomainHmacVerifier`** (من `examples/secret-primitives`): مفتاح 32 بايت، وسم `HMAC-SHA256` (`CtDigest32`) مع فصل النطاق (`b"tx-v1"` مقابل `b"transfer-v1"`)، مقارنة ثابتة الزمن، وتصفير متطاير عبر `ZeroizeOnDrop` (لا `black_box` التي قد يحذفها المحسّن):

```rust
// [خارجي: يتطلب secret-primitives بميزة hmac-framing (انظر examples/level-12-verification)]
use secret_primitives::{CtDigest32, hmac_framing::DomainHmacVerifier};
use zeroize::ZeroizeOnDrop;
pub const TX_MAC_DOMAIN: &[u8] = b"tx-v1";
#[derive(ZeroizeOnDrop)]
pub struct KeyedTxVerifier { inner: DomainHmacVerifier }
impl KeyedTxVerifier {
    pub const fn new(key: [u8; 32]) -> Self {
        Self { inner: DomainHmacVerifier::new(TX_MAC_DOMAIN, "KeyedTxVerifier", key) }
    }
    pub fn compute_tag(&self, id: u64, amount: u64) -> CtDigest32 {
        self.inner.compute_tag(&[&id.to_be_bytes(), &amount.to_be_bytes()])
    }
}
```

**لماذا نربط الوسم بنطاق صريح ونصفّره عند الإسقاط؟** يمسح `#[derive(ZeroizeOnDrop)]` بايتات المفتاح تلقائيًا عند انتهاء عمره، ويربط `TX_MAC_DOMAIN` (`b"tx-v1"`) وسم `HMAC-SHA256` ببايتات المعرّف والمبلغ بترتيب البايت الأكبر أولًا (`Big-Endian`) داخل `CtDigest32` للمقارنة ثابتة الزمن.

### 3. التزامات `TLA+` وخصائص السلامة والحيوية (`Safety` vs `Liveness`) والتطابق التكريري (`Refinement`)

عند التحقق من الأنظمة الموزّعة والبروتوكولات (بأدوات مثل **TLA+** قبل أو بموازاة **Verus**):
- **خاصية السلامة (`Safety`):** «شيء سيئ لا يحدث أبدًا» (مثل: لا يتجاوز `used` السقف `limit`، ولا يُمنح قفلان حصريان معًا). تُثبَت بالثوابت (`Invariants`).
- **خاصية الحيوية (`Liveness`):** «شيء جيد يحدث في النهاية» (مثل: كل طلب مقبول يُفرَّغ عند `shutdown` بلا جمود). تتطلب فرضيات عدالة (`Fairness`) ولا يكفي فيها ثابت حالة وحده.
- **التطابق التكريري (`Refinement`):** إثبات أن كل انتقال في التنفيذ الملموس (`BoundedRingBuffer` أو `RingQueue` في `examples/level-12-verification`) يطابق انتقالًا مشروعًا في المواصفة المجردة (`Seq<u64>` / `VecDeque`).

### 4. التطبيق الكامل لوحدة المصافحة المختومة (`mod handshake` بـ 0 بايت إضافية)

يجمع المثال التالي بين إغلاق السمات (`mod sealed` و `PhantomData<fn() -> P>` كما في المستوى 2) وبين الانتقال المحروس بالوسم في القسم 3:

نبدأ ببناء وحدة `pub mod handshake` مع `mod sealed` وعلامات المراحل صفرية الحجم (`Disconnected(())` / `Handshaking(())` / `Authenticated(())`)، والتحقّق وقت الترجمة من أن `size_of::<Session<Authenticated>>() == 16` بايت بلا أي كلفة إضافية:

```rust
#![no_std]
pub mod handshake {
    mod sealed {
        pub trait Sealed {}
    }
    pub trait Phase: sealed::Sealed {}
    impl<T: sealed::Sealed> Phase for T {}
    pub struct Disconnected(());
    pub struct Handshaking(());
    pub struct Authenticated(());
    impl sealed::Sealed for Disconnected {}
    impl sealed::Sealed for Handshaking {}
    impl sealed::Sealed for Authenticated {}
}
```

تمنع الوحدة الخاصة `sealed` تنفيذ `Phase` خارجيًا، كما يمنع الحقل الخاص `()` إنشاء المراحل الثلاث من الخارج مع بقائها صفرية الحجم.

وفوق سمة `Phase` المختومة، يحمل الهيكل `Session<P>` حقلَي `sid` و `nonce` مع علامة `PhantomData<fn() -> P>` صفرية الحجم (`16` بايتًا بالضبط):

```rust
#![no_std]
pub mod handshake {
    mod sealed {
        pub trait Sealed {}
    }
    pub trait Phase: sealed::Sealed {}
    pub struct Authenticated(());
    impl sealed::Sealed for Authenticated {}
    impl Phase for Authenticated {}
    pub struct Session<P: Phase> {
        _meta: [u64; 2],
        _phase: core::marker::PhantomData<fn() -> P>,
    }
    const _: () = assert!(core::mem::size_of::<Session<Authenticated>>() == 16);
}
```

يُثبت التأكيد السكوني `const _: () = assert!(...)` أن علامة الحالة `PhantomData<fn() -> P>` لا تضيف بايتًا واحدًا فوق حقلَي `u64` مع بقاء المراحل مختومةً ضد التزوير الخارجي.

ثم نطبّق الانتقال المحروس `try_authenticate` عبر مدقّق المصافحة المملوك للخادم (`HandshakeVerifier` في [`src/handshake.rs`](../examples/level-12-verification/src/handshake.rs)) الذي يحسب وسم `HMAC-SHA256` داخليًا فوق `(sid, nonce)`، فينقل `Session<Handshaking>` إلى `Session<Authenticated>` فقط عند تطابق الوسم ويرفض الوسم الصفري والمزوَّر مع إعادة `Err(self)`:

```rust
// [خارجي: يتطلب حزمة level-12-verification (انظر examples/level-12-verification/src/handshake.rs)]
use level_12_verification::handshake::{Authenticated, HandshakeVerifier, Session};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandshakeDemoError {
    ZeroTagAccepted,
    ValidTagRejected,
}

fn main() -> Result<(), HandshakeDemoError> {
    let verifier = HandshakeVerifier::new([0x42u8; 32]); // مفتاح سرّي خاص مملوك للخادم
    let session = Session::start(42, 9001);
    let session = session
        .try_authenticate(&[0u8; 32], &verifier)
        .err()
        .ok_or(HandshakeDemoError::ZeroTagAccepted)?;
    let valid_tag = verifier.compute_tag(42, 9001);
    let authed: Session<Authenticated> = session
        .try_authenticate(valid_tag.as_slice(), &verifier)
        .map_err(|_| HandshakeDemoError::ValidTagRejected)?;
    assert_eq!(authed.authenticated_ids(), (42, 9001));
    Ok(())
}
```

يمتلك `HandshakeVerifier` المفتاح السري داخليًا (مع `ZeroizeOnDrop`)، لذا يرفض `try_authenticate` الوسم الصفري حتمًا ويعيد الجلسة داخل `Err`، ولا ينتقل خطيًا إلى `Session<Authenticated>` إلا عند تطابق `valid_tag`.

### 5. هرم الثقة (`Assurance Pyramid`) ومصفوفة أدلة التدقيق

| الطبقة | الأداة المناسبة في Rust | دليل التدقيق (`Audit Evidence`) | التكلفة |
| --- | --- | --- | --- |
| **1. كل الكود** | `Newtype`، `Sealed Typestate`، `#![forbid(unsafe_code)]` | نجاح `cargo clippy -- -D warnings` | منخفضة جدًا |
| **2. المنطق والواجهات** | `cargo test` + `proptest` + `cargo-audit`/`cargo-deny` | تقرير اختبارات + `proptest-regressions/` | منخفضة |
| **3. محلّلات الشبكة** | `cargo-fuzz` (libFuzzer) | سجل تغطية + كوربس بلا أعطال | متوسطة |
| **4. كتل `unsafe` وواجهة الدوال الأجنبية `FFI`** | مُفسّر Rust الرسمي **Miri** (`cargo +nightly miri test`) | صفر UB وخلوّ من أخطاء الترادف (`Aliasing`) | متوسطة |
| **5. النواة الحرجة (`TCB`)** | **Kani** (محدود) ← **Verus / Creusot** (استنتاجي) | تقرير `verify_formal.sh --strict` | عالية (محصورة في النواة) |

---

- احرس كل ثابت بـ **حقول خاصة داخل `mod`** وبوابات `Parse, Don't Validate` و `Sealed Typestate` (`mod sealed` + `PhantomData<fn() -> P>` بـ 0 بايت)، وتحقّق من حذف فحص الحدود بـ `cargo asm --release`.
- ميّز بدقة بين **ثوابت الصلاحية (`Validity`)** و **ثوابت السلامة (`Safety`)**، وبين خصائص **السلامة (`Safety`)** و **الحيوية (`Liveness`)** في مواصفات الأنظمة.
- اعزل **النواة الوظيفية النقية (`Functional Core`)** عن الغلاف التنفيذي (`Imperative Shell`)، وركّز **Kani/Verus** على أصغر `TCB` ممكنة وفق هرم الثقة.

**المصادر:** [High Assurance Rust](https://highassurance.rs/)، [Kani](https://model-checking.github.io/kani/) & [Verus Guide](https://verus-lang.github.io/verus/guide/)، [Rust Reference (Behavior Considered Undefined)](https://doc.rust-lang.org/reference/)، [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/about.html) | **السابق:** [12.3 التحقق الاستنتاجي والعقود الصورية (`Verus` / `Creusot` / `Prusti`)](03-deductive-verification-verus-creusot-prusti.md) | **التالي:** [12.5 مشروع التخرج المعماري (Capstone)](05-capstone-principal-systems-architecture.md) | **الدليل:** [دليل المستوى](./README.md)
