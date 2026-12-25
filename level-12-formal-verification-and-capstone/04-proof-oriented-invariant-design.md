# 12.4 تصميم الثوابت الموجَّه بالبرهان (`Proof-Oriented Invariant Design`)

التحقق الصوري لا يُضاف كملصق في آخر يوم قبل الإطلاق؛ بل يُبنى منذ السطر الأول عبر **تصميم موجَّه بالبرهان**: حوّل الشروط الرياضية إلى **أنواع صريحة** لا تُنشأ إلا عبر بوابة فحص واحدة، واعزل **النواة المنطقية النقية** عن الشبكة والقرص. حينها يفرض مترجم Rust نصف براهينك مجانًا، ويبرهن **Kani** أو **Verus** النصف الباقي في ثوانٍ!

**خريطة الدرس:** برنامج قصير يحرس الفهرس بـ `RegisterId<BANKS>` ← `Const Generics` وبوابات البناء ← مبدأ `Parse, Don't Validate` ← آلة الحالة المختومة (`Sealed Typestate`) ← النواة الوظيفية والغلاف الإمرائي ← ملحق التحصين المتقدّم للإنتاج (ثوابت السلامة والصلاحية، `cargo asm`، `DomainHmacVerifier`، التزامات `TLA+`/`Refinement`، وهرم الثقة).

## مثال عملي: ثابت فهرسة محروس بالنوع (`RegisterId<BANKS>`)

قبل أي نظرية، لنشغّل نواة نقية تقرأ من مصفوفة سجلات `[u32; BANKS]`. بدل تمرير رقم خام `u8` وفحص حدوده في كل دالة، نحرس الشرط `id < BANKS` داخل نوع مضغوط بحجم **1 بايت** (`RegisterId<BANKS>`) يُنشأ فقط عبر `from_wire`:

```rust
#![forbid(unsafe_code)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct RegisterId<const BANKS: usize>(u8); // الثابت: usize::from(self.0) < BANKS
impl<const BANKS: usize> RegisterId<BANKS> {
    fn from_wire(raw: u8) -> Option<Self> { (usize::from(raw) < BANKS).then_some(Self(raw)) }
    fn as_usize(self) -> usize { usize::from(self.0) }
}
fn load_register<const BANKS: usize>(regs: &[u32; BANKS], id: RegisterId<BANKS>) -> u32 {
    regs[id.as_usize()] // مضمون بلا panic! بالنوع لأن id عبر بوابة from_wire
}
let regs = [0x10u32, 0x20, 0x30, 0x40];
let id = RegisterId::<4>::from_wire(2).unwrap();
let bad = RegisterId::<4>::from_wire(4);
println!("wire(2)={:#X}, wire(4)={bad:?}", load_register(&regs, id));
// wire(2)=0x30, wire(4)=None
```

تأمّل كيف حُوِّل الشرط من تعليقٍ منسيّ إلى **حقيقة يضمنها النوع**: القيمة `2` عبرت البوابة وقرأت `0x30` بلا احتمال `panic!`، بينما رُفضت `4` فورًا عند حدود النظام. الآن نفكّك كل تقنية وحدها بتدرّج.

---

## 1. التعميم بالثوابت (`Const Generics`) وبوابات البناء (`Smart Constructors`)

يجمع `RegisterId<BANKS>` تقنيتين بسيطتين:

- **التعميم بالثوابت (`Const Generics`):** في `Bank<const N: usize>` تكون `N` قيمة ثابتة معروفة وقت الترجمة وجزءًا من هوية النوع؛ لذلك `Bank<4>` و `Bank<8>` نوعان مختلفان يمنع المترجم الخلط بينهما.
- **بوابة البناء (`Smart Constructor`):** دالة مثل `from_wire` هي الباب الوحيد لإنشاء النوع (لأن الحقل الداخلي خاص داخل وحدة `mod`). نستخدم `(cond).then_some(val)` للإنشاء السريع (`Eager`)، أو `(cond).then(|| expr)` عندما يكون حساب القيمة مكلفًا ونريده كسولًا (`Lazy`) فقط عند تحقق الشرط.

```rust
struct Bank<const N: usize>([u32; N]);
impl<const N: usize> Bank<N> {
    fn capacity(&self) -> usize { N }
}

fn parse_slot(raw: u8, max_slots: usize) -> Option<u8> {
    (usize::from(raw) < max_slots).then_some(raw)
}

let small = Bank([1, 2, 3, 4]);
assert_eq!(small.capacity(), 4);
assert_eq!(parse_slot(2, 4), Some(2));
assert_eq!(parse_slot(4, 4), None);
```

---

## 2. مبدأ «حلّل ولا تتحقق فقط» (`Parse, Don't Validate`)

كثير من الثغرات الأمنية تنشأ من **التحقق المتفرّق (`Shotgun Validation`)**: دالة تعيد `bool` ثم تُمرّر النص الخام `&str` إلى 10 دوال لاحقة، فتنسى إحداها إعادة الفحص! الحل هو **تحليل المدخل مرة واحدة عند الحدود إلى نوع يحمل الإثبات**:

| النمط | التوقيع | أين يُحفظ الإثبات؟ | النتيجة الهندسية |
| --- | --- | --- | --- |
| **التحقق فقط (`Validate`)** | `fn is_valid_token(raw: &str) -> bool` | يُرمى فورًا بعد `if`! | كل دالة لاحقة تستقبل `&str` خامًا |
| **التحليل إلى نوع (`Parse`)** | `fn parse_token(raw: &str) -> Result<ApiToken, ParseErr>` | مُدمج داخل النوع `ApiToken` | تستحيل تمرير بيانات غير محلَّلة إلى النواة |

```rust
mod auth {
    #[derive(Debug, PartialEq, Eq)]
    pub struct ApiToken(String); // يضمن البادئة "tok_" وطول 12 محرفًا ASCII فقط

    #[derive(Debug, PartialEq, Eq)]
    pub enum ParseErr { BadPrefix, BadLength, NonAsciiAlnum }

    impl ApiToken {
        pub fn parse(raw: &str) -> Result<Self, ParseErr> {
            let body = raw.strip_prefix("tok_").ok_or(ParseErr::BadPrefix)?;
            if body.len() != 8 {
                return Err(ParseErr::BadLength);
            }
            if !body.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Err(ParseErr::NonAsciiAlnum);
            }
            Ok(Self(raw.to_owned()))
        }
        pub fn key_id(&self) -> &str { &self.0[4..8] } // فهرسة مضمونة بالنوع
    }
}

fn authorize(token: &auth::ApiToken) -> bool { token.key_id() == "9f2a" }

assert_eq!(auth::ApiToken::parse("bad_12345678"), Err(auth::ParseErr::BadPrefix));
let tok = auth::ApiToken::parse("tok_9f2a77bc").unwrap();
assert!(authorize(&tok));
println!("parse-dont-validate token verified: id={}", tok.key_id());
// parse-dont-validate token verified: id=9f2a
```

---

## 3. آلة الحالة المختومة (`Sealed Typestate`) بلا عمى منطقي

تخيّل بروتوكول مصافحة له ثلاث مراحل: `Disconnected → Handshaking → Authenticated`. عبر نمط **حالة النوع المختومة (`Sealed Typestate`)** نجعل استدعاء عملية في مرحلة خاطئة **خطأ ترجمة** (`E0599`) بصفر بايت إضافي:

- **`mod sealed { pub trait Sealed {} }` + `pub struct Authenticated(());`:** يمنع أي شيفرة خارج الوحدة من تزوير مرحلة جديدة (`E0277`) أو بناء `Authenticated(())` مباشرةً (`E0423`).
- **`PhantomData<fn() -> P>` (`0` بايت):** يُرضي المترجم بشأن معامل النوع `P` (`E0392`) دون ملكية لـ `P`، فيحفظ التغاير الطردي ويبقى `Send + Sync` دائمًا دون تسرّب قيود `dropck`.
- **تجنّب العمى المنطقي (`Boolean Blindness`):** لا تقبل أبدًا `authenticate(self, ok: bool)`؛ بل اربط الانتقال بوسمٍ مصادَق عليه (`mac`) يُفحص بمقارنة ثابتة الزمن، وأعد `Err(self)` عند الرفض كي لا تُفقد الجلسة.

```rust
#![forbid(unsafe_code)]
mod handshake {
    use core::marker::PhantomData;
    mod sealed { pub trait Sealed {} }
    pub trait Phase: sealed::Sealed {}
    pub struct Disconnected(());
    pub struct Handshaking(());
    pub struct Authenticated(());
    impl sealed::Sealed for Disconnected {}
    impl sealed::Sealed for Handshaking {}
    impl sealed::Sealed for Authenticated {}
    impl Phase for Disconnected {}
    impl Phase for Handshaking {}
    impl Phase for Authenticated {}

    pub struct Session<P: Phase> { sid: u64, nonce: u64, _p: PhantomData<fn() -> P> }
    impl Session<Disconnected> {
        pub const fn new(sid: u64) -> Self { Self { sid, nonce: 0, _p: PhantomData } }
        pub const fn begin_handshake(self, nonce: u64) -> Session<Handshaking> {
            Session { sid: self.sid, nonce, _p: PhantomData }
        }
    }
    impl Session<Handshaking> {
        pub fn authenticate(
            self, mac: &[u8], expected: &[u8; 32],
        ) -> Result<Session<Authenticated>, Self> {
            let diff = expected.iter().zip(mac).fold(0u8, |d, (e, m)| d | (e ^ m));
            if mac.len() == 32 && diff == 0 {
                Ok(Session { sid: self.sid, nonce: self.nonce, _p: PhantomData })
            } else { Err(self) }
        }
    }
    impl Session<Authenticated> {
        pub const fn channel_binding(&self) -> (u64, u64) { (self.sid, self.nonce) }
    }
}
assert_eq!(core::mem::size_of::<handshake::Session<handshake::Disconnected>>(), 16);
let mac = [0x5Au8; 32];
let hs = handshake::Session::new(42).begin_handshake(9001);
let hs = hs.authenticate(&[0u8; 32], &mac).err().expect("bad MAC fails");
let auth = hs.authenticate(&mac, &mac).ok().expect("good MAC passes");
assert_eq!(auth.channel_binding(), (42, 9001));
println!("verifier-gated sealed typestate verified (0B overhead)");
// verifier-gated sealed typestate verified (0B overhead)
```

- **حزمة مرجعية للمقارنة بعد الحل:** راجع `VerifiedTx<State>` و `safe_midpoint` و `clamp_u32` في [`src/lib.rs`](../examples/level-12-verification/src/lib.rs)، و `RingQueue` في [`src/queue.rs`](../examples/level-12-verification/src/queue.rs)، ومجلد [`formal/`](../examples/level-12-verification/formal/) و [`verify_formal.sh`](../examples/level-12-verification/verify_formal.sh) ضمن [`level-12-verification`](../examples/level-12-verification/).
- **مختبر البداية العملي (`Starter Lab` — ابدأ هنا):** طبّق `BoundedIndex<N>`/`read_slot` و `PositiveBalance::sub` و `ValidRange` و `SealedTx<S>` و **4 تدريبات تشخيص أخطاء مترجم** في `drills/` داخل [`ex-12-invariants`](../exercises/ex-12-invariants/src/lib.rs).

---

## 4. النواة الوظيفية والغلاف الإمرائي (`Functional Core, Imperative Shell`)

لا تحاول تمرير خادم شبكة أو قاعدة بيانات داخل **Kani** أو **Verus**؛ بل افصل قرارات النظام الحرجة في **نواة وظيفية نقية (`Functional Core`)** تأخذ حالة + أمرًا وتُرجع حالة جديدة + وصف أثر جانبي (`Effect`)، واترك الشبكة والملفات في **غلاف إمرائي رقيق (`Imperative Shell`)**:

```rust
mod core_quota {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct QuotaState { used: u32, limit: u32 } // الثابت المحروس: used <= limit دائمًا

    #[derive(Debug, PartialEq, Eq)]
    pub enum Effect { AllowAndLog { remaining: u32 }, RejectOverQuota }

    impl QuotaState {
        pub fn new(limit: u32) -> Self { Self { used: 0, limit } }
        pub fn used(&self) -> u32 { self.used }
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

let mut state = core_quota::QuotaState::new(100);
let mut audit_log = Vec::new();
assert!(handle_request(&mut state, 60, &mut audit_log));
assert!(!handle_request(&mut state, 50, &mut audit_log));
assert_eq!((state.used(), audit_log.len()), (60, 2));
println!("functional core + imperative shell verified");
// functional core + imperative shell verified
```

### خطأ قريب (Near-Miss)

عند تغليف ثابت التمثيل داخل وحدة مغلقة (`mod kernel`) بحقل داخلي خاص، يرفض المترجم أي محاولة خارجية لتجاوز بوابة `new` وبناء قائمة فارغة:

```rust
mod kernel {
    pub struct NonEmptyVec<T>(Vec<T>); // حقل خاص يحمي الثابت: !self.0.is_empty()
    impl<T> NonEmptyVec<T> {
        pub fn new(first: T) -> Self { Self(vec![first]) }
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

> **الخطأ:** جعل حقول الهيكل `pub` مع الاكتفاء بتعليق `// يجب أن يكون head < capacity`، أو افتراض أن `RegisterId<BANKS>` يحذف فحص الحدود في LLVM تلقائيًا.
> **التصحيح:** أي ثابت لا تحرسه **الخصوصية (`private` + وحدة `mod`)** ليس ثابتًا بل أمنية؛ وتحقّق من حذف فحص الحدود في التجميع عبر `cargo asm --release`.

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

let q = quota::NonZeroQuota::new(100).unwrap();
println!("consume 100 -> {:?}, consume 40 -> {:?}",
    quota::NonZeroQuota::new(100).unwrap().consume(100),
    q.consume(40).map(|x| x.remaining()));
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
    #[derive(Debug, PartialEq)]
    pub struct ClosedInterval { lo: u32, hi: u32 }

    impl ClosedInterval {
        pub fn new(lo: u32, hi: u32) -> Option<Self> {
            (lo <= hi).then_some(Self { lo, hi })
        }
        pub fn span(&self) -> u32 { self.hi - self.lo } // مضمونة بلا underflow
    }
}

assert!(interval::ClosedInterval::new(10, 5).is_none());
let iv = interval::ClosedInterval::new(10, 25).unwrap();
assert_eq!(iv.span(), 15);
println!("ClosedInterval span={} invariant preserved", iv.span());
// ClosedInterval span=15 invariant preserved
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

يجمع هذا الملحق المعايير الصارمة التي يطلبها مدقّقو الأمن والأنظمة الحرجة: التمييز بين ثوابت الصلاحية والسلامة، التحقق من كود التجميع، مصادقة `HMAC-SHA256` مفصولة النطاق، والتزامات البرهان الصوري (`TLA+` / `Refinement` / `TCB`) وهرم الثقة.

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
- الحل الإنتاجي في `examples/level-12-verification/src/lib.rs` و `exercises/ex-12-invariants/src/lib.rs` هو **`DomainHmacVerifier`** (من `examples/secret-primitives`): مفتاح 32 بايت، وسم `HMAC-SHA256` (`CtDigest32`) مع فصل النطاق (`b"tx-v1"` مقابل `b"transfer-v1"`)، مقارنة ثابتة الزمن، وتصفير متطاير عبر `ZeroizeOnDrop` (لا `black_box` التي قد يحذفها المحسّن):

```rust
// [خارجي: يتطلب secret-primitives بميزة hmac-framing (انظر examples/level-12-verification)]
use secret_primitives::{CtDigest32, hmac_framing::DomainHmacVerifier};
use zeroize::ZeroizeOnDrop;

pub const TX_MAC_DOMAIN: &[u8] = b"tx-v1";

#[derive(ZeroizeOnDrop)]
pub struct KeyedTxVerifier {
    inner: DomainHmacVerifier, // SecretKeyBytes<32> + Debug محجوب + مقارنة ثابتة الزمن
}

impl KeyedTxVerifier {
    pub const fn new(key: [u8; 32]) -> Self {
        Self { inner: DomainHmacVerifier::new(TX_MAC_DOMAIN, "KeyedTxVerifier", key) }
    }
    pub fn compute_tag(&self, id: u64, amount: u64) -> CtDigest32 {
        self.inner.compute_tag(&[&id.to_be_bytes(), &amount.to_be_bytes()])
    }
}
```

### 3. التزامات `TLA+` وخصائص السلامة والحيوية (`Safety` vs `Liveness`) والتكرير (`Refinement`)

عند التحقق من الأنظمة الموزّعة والبروتوكولات (بأدوات مثل **TLA+** قبل أو بموازاة **Verus**):
- **خاصية السلامة (`Safety`):** «شيء سيئ لا يحدث أبدًا» (مثل: لا يتجاوز `used` السقف `limit`، ولا يُمنح قفلان حصريان معًا). تُثبَت بالثوابت (`Invariants`).
- **خاصية الحيوية (`Liveness`):** «شيء جيد يحدث في النهاية» (مثل: كل طلب مقبول يُفرَّغ عند `shutdown` بلا جمود). تتطلب فرضيات عدالة (`Fairness`) ولا يكفي فيها ثابت حالة وحده.
- **التكرير (`Refinement`):** إثبات أن كل انتقال في التنفيذ الملموس (`BoundedRingBuffer` أو `RingQueue` في `examples/level-12-verification`) يطابق انتقالًا مشروعًا في المواصفة المجردة (`Seq<u64>` / `VecDeque`).

### 4. هرم الثقة (`Assurance Pyramid`) ومصفوفة أدلة التدقيق

| الطبقة | الأداة المناسبة في Rust | دليل التدقيق (`Audit Evidence`) | التكلفة |
| --- | --- | --- | --- |
| **1. كل الكود** | `Newtype`، `Sealed Typestate`، `#![forbid(unsafe_code)]` | نجاح `cargo clippy -- -D warnings` | منخفضة جدًا |
| **2. المنطق والواجهات** | `cargo test` + `proptest` + `cargo-audit`/`cargo-deny` | تقرير اختبارات + `proptest-regressions/` | منخفضة |
| **3. محلّلات الشبكة** | `cargo-fuzz` (libFuzzer) | سجل تغطية + كوربس بلا أعطال | متوسطة |
| **4. كتل `unsafe`/FFI** | **Miri** (`cargo +nightly miri test`) | صفر UB وخلوّ من أخطاء الـ Aliasing | متوسطة |
| **5. النواة الحرجة (`TCB`)** | **Kani** (محدود) ← **Verus / Creusot** (استنتاجي) | تقرير `verify_formal.sh --strict` | عالية (محصورة في النواة) |

---

- احرس كل ثابت بـ **حقول خاصة داخل `mod`** وبوابات `Parse, Don't Validate` و `Sealed Typestate` (`mod sealed` + `PhantomData<fn() -> P>` بـ 0 بايت)، وتحقّق من حذف فحص الحدود بـ `cargo asm --release`.
- ميّز بدقة بين **ثوابت الصلاحية (`Validity`)** و **ثوابت السلامة (`Safety`)**، وبين خصائص **السلامة (`Safety`)** و **الحيوية (`Liveness`)** في مواصفات الأنظمة.
- اعزل **النواة الوظيفية النقية (`Functional Core`)** عن الغلاف الإمرائي، وركّز **Kani/Verus** على أصغر `TCB` ممكنة وفق هرم الثقة.

**المصادر:** [High Assurance Rust](https://highassurance.rs/)، [Kani](https://model-checking.github.io/kani/) & [Verus Guide](https://verus-lang.github.io/verus/guide/)، [Rust Reference (Behavior Considered Undefined)](https://doc.rust-lang.org/reference/)، [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/about.html) | **السابق:** [12.3 التحقق الاستنتاجي والعقود الصورية (`Verus` / `Creusot` / `Prusti`)](03-deductive-verification-verus-creusot-prusti.md) | **التالي:** [12.5 مشروع التخرج المعماري (Capstone)](05-capstone-principal-systems-architecture.md) | **الدليل:** [دليل المستوى](./README.md)
