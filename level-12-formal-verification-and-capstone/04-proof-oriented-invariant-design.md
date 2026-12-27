# 12.4 تصميم الثوابت الموجَّه بالبرهان (`Proof-Oriented Invariant Design`)

التحقق الصوري لا يُضاف كملصق في آخر يوم قبل الإطلاق؛ بل يُبنى منذ السطر الأول عبر **تصميم موجَّه بالبرهان**: حوّل الشروط الرياضية إلى **أنواع صريحة** لا تُنشأ إلا عبر بوابة فحص واحدة، واعزل **النواة المنطقية النقية** عن الشبكة والقرص. حينها يفرض مترجم Rust نصف براهينك مجانًا، ويبرهن **Kani** أو **Verus** النصف الباقي في ثوانٍ!

**خريطة الدرس:** برنامج قصير يحرس الفهرس بالنوع ← المعاملات الثابتة وبوابات البناء ← مبدأ «حلّل ولا تتحقق فقط» ← الانتقالات المحروسة بالمُحقّق ← النواة الوظيفية والغلاف التنفيذي ← ملحق التحصين المتقدّم للإنتاج.

## مثال عملي: ثابت فهرسة محروس بالنوع (`RegisterId<BANKS>`)

**المشكلة:** تمرير رقم سجل خام `u8` بين الدوال يجبر كل دالة على إعادة فحص الحدود أو يفتح باب `panic!` عند نسيان فحص واحد.

**التشبيه:** فكّر في `RegisterId<BANKS>` كـ **بطاقة دخول مختومة عند بوابة الاستقبال (`from_wire`)**: لا تدخل أي قيمة إلى الداخل إلا بعد التحقق من أن `raw < BANKS`، فلا تضطر الغرف الداخلية لإعادة التفتيش، ويتوقف التشبيه إذا كان الحقل الداخلي `pub` فحينها يمكن لأي مستدعٍ تزوير البطاقة وتجاوز البوابة.

```rust
struct RegisterId<const BANKS: usize>(u8); // الثابت: usize::from(self.0) < BANKS
impl<const BANKS: usize> RegisterId<BANKS> {
    fn from_wire(raw: u8) -> Option<Self> {
        (usize::from(raw) < BANKS).then_some(Self(raw))
    }
}
fn load_register<const BANKS: usize>(regs: &[u32; BANKS], id: RegisterId<BANKS>) -> u32 {
    regs[usize::from(id.0)] // مضمون بلا panic! بالنوع لأن id عبر بوابة from_wire
}
let (regs, bad) = ([0x10u32, 0x20, 0x30, 0x40], RegisterId::<4>::from_wire(4));
let id = RegisterId::<4>::from_wire(2).expect("register out of bounds");
println!("wire(2)={:#X}, wire(4)={}", load_register(&regs, id), bad.is_some());
// wire(2)=0x30, wire(4)=false
```

**شرح خطوةً بخطوة:**
1. يحمل `RegisterId<BANKS>(u8)` حقله الخاص بحجم **1 بايت** فقط، ولا يُبنى إلا عبر البوابة `from_wire` التي تفحص `usize::from(raw) < BANKS`.
2. تقبل `load_register` قيمة `RegisterId<BANKS>` المعتمدة وتقرأ `regs[id.as_usize()]` بلا احتمال `panic!`، بينما تُرفض القيمة `4` فورًا (`bad.is_some() == false`).
3. تُطبع النتيجة `wire(2)=0x30, wire(4)=false`؛ والآن نفكّك كل تقنية من تقنيات التصميم الموجَّه بالبرهان بتدرّج.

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

**شرح خطوةً بخطوة:**
1. يُدمج `Bank<const N: usize>` طول المصفوفة داخل النوع نفسه، فتعود `capacity()` بالثابت `N` وقت الترجمة.
2. تعمل `parse_slot` كبوابة دخول تعيد `Some(raw)` فقط عند تحقق `raw < max_slots` وترفض القيمة `4` بـ `None`.
3. بوضع مثل هذه البوابة داخل وحدة `mod` بحقل خاص، يصبح مستحيلًا إنشاء قيمة خارج الحدود في بقية البرنامج.

---

## 2. مبدأ «حلّل ولا تتحقق فقط» (`Parse, Don't Validate`)

**المشكلة:** التحقق المتفرّق (`Shotgun Validation`) الذي يعيد `bool` ثم يمرّر النص الخام `&str` إلى 10 دوال لاحقة يرمي نتيجة الفحص فورًا ويدع أي دالة لاحقة عرضةً لنسيان الفحص.

**التشبيه:** بدل فحص ورقة نقدية ثم رميها في جيب عام فيعيد كل بائع فحصها، تضعها بعد الفحص في محفظة «مفحوصة» (**نوع `ApiToken`**) تحمل إثبات صحتها معها. **حدود التشبيه:** يظل هذا النمط مسؤولًا عن التحقق من الصيغة والبنية عند الحدود، بينما تتولى طبقات التشفير التحقق من الصلاحية الأمنية.

| النمط | التوقيع | أين يُحفظ الإثبات؟ | النتيجة الهندسية |
| --- | --- | --- | --- |
| **التحقق فقط (`Validate`)** | `fn is_valid_token(raw: &str) -> bool` | يُرمى فورًا بعد `if`! | كل دالة لاحقة تستقبل `&str` خامًا |
| **التحليل إلى نوع (`Parse`)** | `fn parse_token(raw: &str) -> Result<ApiToken, &str>` | مُدمج داخل النوع `ApiToken` | تستحيل تمرير بيانات غير محلَّلة إلى النواة |

```rust
mod auth {
    pub struct ApiToken(String); // يضمن البادئة "tok_" وطول 12 محرفًا ASCII فقط
    impl ApiToken {
        pub fn parse(raw: &str) -> Result<Self, &'static str> {
            let b = raw.strip_prefix("tok_").ok_or("bad_prefix")?;
            let ok = b.len() == 8 && b.bytes().all(|c| c.is_ascii_alphanumeric());
            ok.then(|| Self(raw.to_owned())).ok_or("bad_body")
        }
        pub fn key_id(&self) -> &str {
            &self.0[4..8]
        }
    }
}
assert_eq!(auth::ApiToken::parse("bad_12345678").err(), Some("bad_prefix"));
assert_eq!(auth::ApiToken::parse("tok_9f2a77bc").unwrap().key_id(), "9f2a");
```

**شرح خطوةً بخطوة:**
1. تخفي `mod auth` الحقل الداخلي لـ `ApiToken(String)` فتصبح `ApiToken::parse` البوابة الوحيدة لإنشائه.
2. تتحقق `parse` مرة واحدة من البادئة `"tok_"` ومن 8 محارف ASCII أبجدية رقمية، ثم تعيد `ApiToken` يحمل هذا الإثبات في نوعه.
3. بفضل هذا الثابت، تقرأ `key_id()` الشريحة `&self.0[4..8]` بأمان تام دون أي فحص إضافي أو خطر `panic!`.

---

## 3. الانتقالات المحروسة بالمُحقّق المملوك للخادم (بلا عمى منطقي)

**المشكلة:** قبول معامل `ok: bool` (`authenticate(self, ok: bool)`) أو قبول كلٍّ من `tag` و `expected_tag` من المستدعي معًا يفتح ثغرة **العمى المنطقي (`Boolean / Logical Blindness`)**: يكفي أن يمرّر المهاجم أصفارًا (`[0u8; 32]`) لكلا الوسيطَين فيتطابقا ويحصل على شهادة `Authenticated` بلا سر!

**التشبيه:** لا تُفتح الخزنة بسؤال «هل أنت المصرح لك؟» ولا بقبول القفل والمفتاح معًا من الزائر، بل يحتفظ القفل بسرّ الخادم في حقل خاص ويقارن مفتاح الزائر به داخليًا في زمن ثابت. **حدود التشبيه:** يوضّح `ServerGate` أدناه ملكية السر، بينما يستخدم الإنتاج رمز مصادقة الرسالة المعتمد على التجزئة (`HMAC-SHA256`) عبر `HandshakeVerifier` (في [`src/handshake.rs`](../examples/level-12-verification/src/handshake.rs)).

بنينا أساس `Typestate` والسمات المختومة (`mod sealed` و `PhantomData<fn() -> P>`) في [2.6](../level-02-domain-and-abstractions/06-typestate-and-invariants.md) و[2.6b](../level-02-domain-and-abstractions/06b-typestate-hardening-and-type-level-programming.md) *(وتجد تطبيق `mod handshake` المختوم الكامل في الملحق أدناه)*.

هنا نجعل `ServerGate` يملك السرّ المتوقَّع داخليًا (حقل خاص لا يُمرَّر من المستدعي أبدًا)، فترفض `verify` أي وسم صفري أو مزوَّر مع إعادة `Err(s)` كي لا تُفقد الجلسة:

```rust
mod gate {
    pub struct Handshaking(());
    pub struct Authenticated(());
    pub struct ServerGate([u8; 32]); // الوسم المتوقَّع حالة خاصة مملوكة للخادم
    impl ServerGate {
        pub fn new(expected: [u8; 32]) -> (Self, Handshaking) {
            (Self(expected), Handshaking(()))
        }
        pub fn verify(&self, s: Handshaking, tag: &[u8]) -> Result<Authenticated, Handshaking> {
            let d = self.0.iter().zip(tag).fold(0u8, |a, (e, t)| a | std::hint::black_box(e ^ t));
            if tag.len() == 32 && d == 0 { Ok(Authenticated(())) } else { Err(s) }
        }
    }
}
match gate::ServerGate::new([0x5A; 32]) { (g, h) => assert!(g.verify(h, &[0x5A; 32]).is_ok()) }
```

**شرح خطوةً بخطوة:**
1. يحتفظ `ServerGate([u8; 32])` بالوسم المتوقَّع كحالة داخلية خاصة للخادم، ولا تقبل `verify(&self, s, tag)` أبدًا وسمًا متوقَّعًا من المستدعي — فتُغلق ثغرة العمى المنطقي نهائيًا.
2. عند تمرير وسم صفري (`&[0u8; 32]`) أو مزوَّر يفشل الفحص وتعيد `verify` الجلسة نفسها داخل `Err(s)` لإتاحة المحاولة أو الإغلاق النظيف.
3. عند تطابق الوسم مع سرّ الخادم الداخلي فقط تستهلك `verify` حالة `Handshaking` وتنتقل خطيًا إلى `Authenticated`.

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

**شرح خطوةً بخطوة:**
1. تخفي `mod core_quota` الحقلين `used` و `limit` داخل خصوصية الوحدة لمنع كسر الثابت `used <= limit` من الخارج.
2. يهيّئ الباني `QuotaState::new` العدّاد عند `0` مع السقف المطلوب `limit`.

ثم تنفّذ `request` فحص الجمع المحمي `checked_add` وتعيد قرار `Effect` صرفًا:

```rust
#[derive(Debug, PartialEq, Eq)] enum Effect { Allow(u32), Reject }
struct QuotaState {
    used: u32,
    limit: u32,
}
impl QuotaState {
    fn request(&mut self, cost: u32) -> Effect {
        let n = self.used.checked_add(cost).filter(|&v| v <= self.limit);
        self.used = n.unwrap_or(self.used);
        n.map_or(Effect::Reject, |v| Effect::Allow(self.limit - v))
    }
}
let mut q = QuotaState { used: 0, limit: 100 };
assert_eq!(q.request(60), Effect::Allow(40));
```

**شرح خطوةً بخطوة:**
1. تخفي `mod core_quota` الحقلين `used` و `limit` فتمنع أي كود خارجي من كسر الثابت `used <= limit`.
2. تستخدم `request` الجمع المحمي `checked_add` لتفادي الفيضان وتُرجع `Effect::Allow(remaining)` أو `Effect::Reject` دون أي طباعة أو شبكة — مما يجعلها جاهزة فورًا لـ Kani و `proptest`.
3. بعدها يأتي **الغلاف التنفيذي الرقيق (`Imperative Shell`)** الذي يستقبل `Effect` فقط وينفّذ الأثر الجانبي (التسجيل أو الإرسال عبر الشبكة):

```rust
enum Effect { Allow(u32), Reject }
fn apply_effect(eff: Effect, cost: u32, log: &mut Vec<String>) -> bool {
    let msg = match eff {
        Effect::Allow(rem) => format!("ALLOW cost={cost} rem={rem}"),
        Effect::Reject => format!("DENY cost={cost}"),
    };
    log.push(msg);
    matches!(eff, Effect::Allow(_))
}
let mut audit_log = Vec::new();
assert!(apply_effect(Effect::Allow(40), 60, &mut audit_log));
assert!(!apply_effect(Effect::Reject, 50, &mut audit_log));
println!("shell logged {} events", audit_log.len());
// shell logged 2 events
```

**شرح خطوةً بخطوة:**
1. لا تحتوي `apply_effect` على أي حساب حصص أو فحص حدود؛ مهمتها الوحيدة ترجمة قرار `Effect` إلى سجل تدقيق `audit_log`.
2. بهذا العزل يقتصر البرهان الصوري المكلف على النواة الصغيرة (`QuotaState`) بينما يُختبر الغلاف باختبارات تكامل سريعة.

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
    #[derive(Debug, PartialEq)] pub struct NonZeroQuota(u64); // الثابت: القيمة > 0
    impl NonZeroQuota {
        pub fn new(v: u64) -> Option<Self> {
            (v > 0).then_some(Self(v))
        }
        pub fn consume(self, units: u64) -> Option<Self> {
            self.0.checked_sub(units).and_then(Self::new)
        }
        pub fn remaining(&self) -> u64 {
            self.0
        }
    }
}
assert_eq!(quota::NonZeroQuota::new(100).unwrap().consume(40).map(|x| x.remaining()), Some(60));
```

<details>
<summary>تحقق من توقعك</summary>

ستطبع **`consume 100 -> None, consume 40 -> Some(60)`**؛ لأن `checked_sub` يمنع الفيضان السالب ثم تمر النتيجة عبر بوابة `Self::new` التي ترفض `0`.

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
    pub fn new(lo: u32, hi: u32) -> Option<ClosedInterval> {
        (lo <= hi).then_some(ClosedInterval { lo, hi })
    }
    pub fn span(iv: &ClosedInterval) -> u32 {
        iv.hi - iv.lo
    }
}
assert!(interval::new(10, 5).is_none());
assert_eq!(interval::span(&interval::new(10, 25).unwrap()), 15);
```

**شرح خطوةً بخطوة:**
1. تحرس `ClosedInterval::new` الثابت `lo <= hi` خلف حقول خاصة داخل `mod interval` فترفض الفترة المعكوسة `(10, 5)` بإرجاع `None`.
2. تضمن `span()` طرحًا بلا فيضان سفلي (`hi - lo`) وتثبت `assert_eq!` أن طول `[10, 25]` يساوي `15`.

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

**شرح خطوةً بخطوة:**
1. يغلف `KeyedTxVerifier` البنية `DomainHmacVerifier` مع `#[derive(ZeroizeOnDrop)]` لمسح بايتات المفتاح عند الإسقاط وربط المصادقة بنطاق `TX_MAC_DOMAIN` (`b"tx-v1"`).
2. تحسب `compute_tag` وسم `HMAC-SHA256` على البايتات المرتّبة `Big-Endian` للمعرّف والمبلغ وتُعيد `CtDigest32` للمقارنة ثابتة الزمن.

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
    mod sealed { pub trait Sealed {} }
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

**شرح خطوةً بخطوة:**
1. تقفل الوحدة الخاصة `sealed` السمة `Phase` على المراحل الثلاث فقط (`Disconnected`، `Handshaking`، `Authenticated`) عبر التنفيذ الشامل `impl<T: sealed::Sealed> Phase for T`.
2. يمنع الحقل الخاص `()` داخل كل مرحلة إنشاءها من خارج الوحدة `handshake` مع إبقائها صفرية الحجم في الذاكرة.

وفوق سمة `Phase` المختومة، يحمل الهيكل `Session<P>` حقلَي `sid` و `nonce` مع علامة `PhantomData<fn() -> P>` صفرية الحجم (`16` بايتًا بالضبط):

```rust
#![no_std]
pub mod handshake {
    mod sealed { pub trait Sealed {} }
    pub trait Phase: sealed::Sealed {}
    pub struct Authenticated(());
    impl sealed::Sealed for Authenticated {}
    impl Phase for Authenticated {}
    pub struct Session<P: Phase> {
        _sid: u64,
        _nonce: u64,
        _phase: core::marker::PhantomData<fn() -> P>,
    }
}
const _: () = assert!(core::mem::size_of::<handshake::Session<handshake::Authenticated>>() == 16);
```

**شرح خطوةً بخطوة:**
1. تُغلق `mod sealed` والسمة العامة `pub trait Phase: sealed::Sealed` وعلامات الحقول الخاصة `(())` (`Disconnected`, `Handshaking`, `Authenticated`) داخل `pub mod handshake` أي تزوير خارجي لمراحل الجلسة.
2. يُثبت التحقّق الثابت `const _: () = assert!(core::mem::size_of::<Session<Authenticated>>() == 16)` أن `PhantomData<fn() -> P>` صفري الحجم تمامًا فوق حقلَي `u64` (`sid` و`nonce`).

ثم نطبّق الانتقال المحروس `try_authenticate` عبر مدقّق المصافحة المملوك للخادم (`HandshakeVerifier` في [`src/handshake.rs`](../examples/level-12-verification/src/handshake.rs)) الذي يحسب وسم `HMAC-SHA256` داخليًا فوق `(sid, nonce)`، فينقل `Session<Handshaking>` إلى `Session<Authenticated>` فقط عند تطابق الوسم ويرفض الوسم الصفري والمزوَّر مع إعادة `Err(self)`:

```rust
// [خارجي: يتطلب حزمة level-12-verification (انظر examples/level-12-verification/src/handshake.rs)]
use level_12_verification::handshake::{Authenticated, HandshakeVerifier, Session};

fn main() -> Result<(), &'static str> {
    let verifier = HandshakeVerifier::new([0x42u8; 32]); // مفتاح سرّي خاص مملوك للخادم
    let hs = Session::start(42, 9001);
    let hs = hs.try_authenticate(&[0u8; 32], &verifier).err().ok_or("zero tag accepted")?;
    let valid_tag = verifier.compute_tag(42, 9001);
    let authed: Session<Authenticated> = hs
        .try_authenticate(valid_tag.as_slice(), &verifier)
        .map_err(|_| "valid tag rejected")?;
    assert_eq!(authed.authenticated_ids(), (42, 9001));
    Ok(())
}
```

**شرح خطوةً بخطوة:**
1. ينشئ `HandshakeVerifier::new([0x42u8; 32])` مدقّقًا مملوكًا للخادم (مستندًا إلى `DomainHmacVerifier` مع `ZeroizeOnDrop`)، وتبدأ `Session::start(42, 9001)` جلسة `Session<Handshaking>`.
2. يرفض `try_authenticate` الوسم الصفري (`&[0u8; 32]`) حتمًا ويعيد الجلسة داخل `Err`، وعند تمرير `valid_tag` المحسوب من سرّ الخادم فقط ينتقل خطيًا إلى `Session<Authenticated>` بحجم `16` بايتًا.

### 5. هرم الثقة (`Assurance Pyramid`) ومصفوفة أدلة التدقيق

| الطبقة | الأداة المناسبة في Rust | دليل التدقيق (`Audit Evidence`) | التكلفة |
| --- | --- | --- | --- |
| **1. كل الكود** | `Newtype`، `Sealed Typestate`، `#![forbid(unsafe_code)]` | نجاح `cargo clippy -- -D warnings` | منخفضة جدًا |
| **2. المنطق والواجهات** | `cargo test` + `proptest` + `cargo-audit`/`cargo-deny` | تقرير اختبارات + `proptest-regressions/` | منخفضة |
| **3. محلّلات الشبكة** | `cargo-fuzz` (libFuzzer) | سجل تغطية + كوربس بلا أعطال | متوسطة |
| **4. كتل `unsafe` وواجهة الدوال الأجنبية `FFI`** | مُفسّر Rust الرسمي **Miri** (`cargo +nightly miri test`) | صفر UB وخلوّ من أخطاء الـ Aliasing | متوسطة |
| **5. النواة الحرجة (`TCB`)** | **Kani** (محدود) ← **Verus / Creusot** (استنتاجي) | تقرير `verify_formal.sh --strict` | عالية (محصورة في النواة) |

---

- احرس كل ثابت بـ **حقول خاصة داخل `mod`** وبوابات `Parse, Don't Validate` و `Sealed Typestate` (`mod sealed` + `PhantomData<fn() -> P>` بـ 0 بايت)، وتحقّق من حذف فحص الحدود بـ `cargo asm --release`.
- ميّز بدقة بين **ثوابت الصلاحية (`Validity`)** و **ثوابت السلامة (`Safety`)**، وبين خصائص **السلامة (`Safety`)** و **الحيوية (`Liveness`)** في مواصفات الأنظمة.
- اعزل **النواة الوظيفية النقية (`Functional Core`)** عن الغلاف التنفيذي (`Imperative Shell`)، وركّز **Kani/Verus** على أصغر `TCB` ممكنة وفق هرم الثقة.

**المصادر:** [High Assurance Rust](https://highassurance.rs/)، [Kani](https://model-checking.github.io/kani/) & [Verus Guide](https://verus-lang.github.io/verus/guide/)، [Rust Reference (Behavior Considered Undefined)](https://doc.rust-lang.org/reference/)، [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/about.html) | **السابق:** [12.3 التحقق الاستنتاجي والعقود الصورية (`Verus` / `Creusot` / `Prusti`)](03-deductive-verification-verus-creusot-prusti.md) | **التالي:** [12.5 مشروع التخرج المعماري (Capstone)](05-capstone-principal-systems-architecture.md) | **الدليل:** [دليل المستوى](./README.md)
