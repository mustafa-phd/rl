# 12.4 تصميم الثوابت الموجَّه بالبرهان (`Proof-Oriented Invariant Design`)

التحقق الصوري لا يُضاف في آخر يوم قبل الإطلاق؛ بل يُبنى بـ **تصميم معماري موجَّه بالبرهان**: اعزل **نواة التحقق الحرجة (`Verification / Security Kernel`)** في دوال صغيرة نقية خالية من I/O، واجعل الثوابت جزءًا من **نظام الأنواع (`Newtype` / `Typestate` / `Parse, Don't Validate`)** لئلا يُضطر المدقّق لإعادة إثباتها في كل دالة.

وبالتوازي مع ذلك، ميّز بدقة بين **ثوابت السلامة (`Safety Invariants`)** و **ثوابت الصلاحية (`Validity Invariants`)** قبل تطبيق **هرم الثقة المتدرج**.

**خريطة الدرس:** نبدأ بتأسيس `Const Generics` وبوابات البناء (`bool::then_some`) قبل مثال `RegisterId<BANKS>`، ثم نؤسّس لـ `Sealed Typestate` (`PhantomData<fn() -> P>` و`mod sealed`) ونطبّق مدقّقًا تشفيريًا يقضي على العمى المنطقي، يليه مبدأ `Parse, Don't Validate`، ثم ثوابت السلامة والصلاحية، ونختم بالنواة الوظيفية والغلاف الإمرائي.

## التأسيس التدريجي: `Const Generics` وبوابات البناء (`Smart Constructors`)

قبل قراءة مثال `RegisterId<BANKS>` الكامل، لنبنِ التركيبين اللذين يحوّلان فحوصات الحدود إلى ثوابت مضمونة بنظام الأنواع:

### اللبنة 1: التعميم بالثوابت (`Const Generics`) لفصل الأبعاد في نظام الأنواع

في `Bank<const N: usize>` لا يكون `N` نوعًا بل **قيمة ثابتة معروفة وقت الترجمة** تصبح جزءًا من هوية النوع نفسه؛ لذلك فإن `Bank<4>` و `Bank<8>` نوعان مختلفان تمامًا يمنع المترجم الخلط بينهما:

```rust
struct Bank<const N: usize>([u32; N]);

impl<const N: usize> Bank<N> {
    fn capacity(&self) -> usize { N }
}

let small = Bank([1, 2, 3, 4]);
assert_eq!(small.capacity(), 4);
```

### اللبنة 2: بوابة البناء (`Smart Constructor`) عبر `bool::then_some` مقابل `bool::then`

تُرجع `(cond).then_some(val)` القيمة `Some(val)` عند تحقق الشرط و `None` عند فشله — مثالية لبوابات البناء التي تفرض الثابت مرة واحدة عند الدخول. وتذكّر الفارق الدقيق: `then_some(expr)` تُقيّم `expr` **مباشرةً (`Eager`)**، بينما `then(|| expr)` تُقيّم الإغلاق **بشكل كسول (`Lazy`)** فقط عند تحقق الشرط:

```rust
fn parse_slot(raw: u8, max_slots: usize) -> Option<u8> {
    (usize::from(raw) < max_slots).then_some(raw)
}

assert_eq!(parse_slot(2, 4), Some(2));
assert_eq!(parse_slot(4, 4), None);
```

الآن نجمع `Const Generics` مع بوابة البناء في النوع المضغوط `RegisterId<BANKS>` بحجم بايت واحد فقط:

## مثال عملي: عزل نواة نقية + ثابت محروس بالنوع (`RegisterId<BANKS>`) يضمن عدم الـ `panic!`

```rust
#![forbid(unsafe_code)]

// ثابت رياضي محروس بالنوع بتمثيل مضغوط (1 بايت):
// أي قيمة من RegisterId<BANKS> مضمونة دائمًا أن تحقق usize::from(self.0) < BANKS
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
struct RegisterId<const BANKS: usize>(u8);

impl<const BANKS: usize> RegisterId<BANKS> {
    // بوابة الإنشاء الوحيدة (Constructor Invariant): تُفحص مرة واحدة عند تحليل بايت السلك!
    fn from_wire(raw: u8) -> Option<Self> {
        (usize::from(raw) < BANKS).then_some(Self(raw))
    }

    fn as_usize(self) -> usize {
        usize::from(self.0)
    }
}

// نواة نقية سهلة البرهنة (بلا I/O ولا Heap ولا panic!)
fn load_register<const BANKS: usize>(regs: &[u32; BANKS], id: RegisterId<BANKS>) -> u32 {
    // يضمن النوع RegisterId<BANKS> استحالة وقوع panic! هنا منطقيًا لأن id.as_usize() < BANKS؛
    // أما حذف LLVM لتعليمة فحص الحدود (Bounds-Check Elision) فيعتمد على التضمين (Inlining)
    // ورؤية المترجم لشرط البناء، ويجب التحقق منه فعليًا عبر `cargo asm --release`!
    regs[id.as_usize()]
}

fn main() {
    let regs = [0x10u32, 0x20, 0x30, 0x40];
    let id = RegisterId::<4>::from_wire(2).unwrap();
    assert_eq!(core::mem::size_of::<RegisterId<4>>(), 1);
    assert_eq!(load_register(&regs, id), 0x30);
    assert!(RegisterId::<4>::from_wire(4).is_none());
    println!("proof-oriented RegisterId verified");
    // proof-oriented RegisterId verified
}
```

**تصحيح هندسي حاسم (النوع مقابل مُحسِّن LLVM):**

- يضمن `RegisterId<BANKS>` **انعدام الـ `panic!` على مستوى التصميم والنوع** لأن أي نسخة منه عبرت بوابة `usize::from(raw) < BANKS`، **لكن ذلك لا يضمن تلقائيًا حذف تعليمة فحص الحدود في كود الآلة!**
- إذا فُصلت `load_register` عن `RegisterId::from_wire` عبر حدود وحدة أو `#[inline(never)]` أو استدعاء ديناميكي، يفقد LLVM المعرفة بأن `self.0 < BANKS` ويُبقي `panic_bounds_check`؛ تحقّق دائمًا بـ **`cargo asm --release`** ([الدرس 11.1](../level-11-reverse-engineering-and-hardening/01-reverse-engineering-and-assembly.md)):

```bash
# إذا ظهر `core::panicking::panic_bounds_check` في الناتج ففحص الحدود ما زال موجودًا!
cargo asm --release my_crate::load_register
```

### عقود `Sealed Typestate` قبل البناء (`PhantomData<fn() -> P>` و `mod sealed`)

قبل بناء آلة المصافحة `Session<P>` أدناه، افهم كيف يُنقل شرط ترتيب البروتوكول (`Disconnected → Handshaking → Authenticated`) من فرضية يحتاج المدقّق الصوري لإثباتها إلى ثابتٍ يفرضه نظام الأنواع نفسه بصفر بايت إضافي:

- **لماذا `PhantomData<fn() -> P>` بدل `PhantomData<P>`؟** في Rust يرفض المترجم أي معامل نوع غير مستخدَم في الحقول بخطأ **`E0392`**. كلّ من `PhantomData<P>` و `PhantomData<fn() -> P>` حجمه **`0` بايت** ويُشبع `E0392` ويحفظ **التغاير الطردي (`Covariance`)** على `P`، لكن بينهما فارقان حاسمان:
  - **`PhantomData<P>`** يخبر المترجم أن الهيكل **يملك** قيمة من `P`؛ فيُفعّل **فحص الإسقاط (`Drop Check / dropck`)** كأن `P` سيُدمَّر عند إسقاط الهيكل، و**يُسرّب `!Send`/`!Sync`** من `P` إلى `Session<P>` (فيمنع نقل الجلسة بين خيوط `Tokio` إذا حوت علامة الحالة حقلًا غير متزامن).
  - **`PhantomData<fn() -> P>`** يمثّل مؤشّر دالة يُعيد `P` بلا ملكية؛ فيُبقي الهيكل **متغايرًا طرديًا (`Covariant`)** على `P`، ويُلغي التزامات **`dropck`**، ويظل **`Send + Sync`** دائمًا مهما كانت سمات `P`!
- **لماذا `pub struct Disconnected(());` بحقل خاص مع `mod sealed { pub trait Sealed {} }`؟** إخفاء الحقل `()` يمنع بناء `Authenticated(())` خارجيًا (**`E0423`** لهيكل الصف، مقابل **`E0451`** للهياكل المسماة `{ .. }`)، بينما تقصر `mod sealed` تنفيذ `Phase` على الوحدة الحالية فقط (راجع [2.2](../level-02-domain-and-abstractions/02-typestate-and-invariants.md) و [2.2ب](../level-02-domain-and-abstractions/02b-typestate-hardening-and-type-level-programming.md)).

### خطأ قريب (Near-Miss)

```rust
mod kernel {
    pub struct NonEmptyVec<T>(Vec<T>); // الحقل خاص لحماية الثابت: !self.0.is_empty()
    impl<T> NonEmptyVec<T> {
        pub fn new(first: T) -> Self { Self(vec![first]) }
    }
}

// ❌ محاولة تجاوز بوابة الإنشاء وبناء النوع مباشرةً بقائمة فارغة!
let _bad = kernel::NonEmptyVec(Vec::<u32>::new()); // خطأ ترجمة E0603: tuple struct constructor `NonEmptyVec` is private
```

**لماذا يفشل؟** إخفاء الحقل الداخلي داخل وحدة (`mod kernel`) يجعل **دوال البناء (`new`) هي الحارس الوحيد للثابت (`Representation Invariant`)**؛ لو كان الحقل `pub` لاُخترق الثابت من أي مكان وانهار البرهان!

- **حزمة مرجعية للمقارنة بعد الحل:** توفر [`level-12-verification`](../examples/level-12-verification/) تطبيقًا كاملًا لطبقات التحقق:
  - **`proptest` و Kani:** دوال `safe_midpoint` و `clamp_u32` و `rle_encode` وآلة `VerifiedTx<State>` في [`src/lib.rs`](../examples/level-12-verification/src/lib.rs)، و `RingQueue` في [`src/queue.rs`](../examples/level-12-verification/src/queue.rs).
  - **Verus و Creusot:** المواصفات الاستنتاجية في [`formal/`](../examples/level-12-verification/formal/) وسكربت [`verify_formal.sh`](../examples/level-12-verification/verify_formal.sh).
- **مختبر البداية العملي (`Starter Lab` — ابدأ هنا):** طبّق `BoundedIndex<N>`/`read_slot` و`PositiveBalance::sub` و`ValidRange` وآلة الحالة المختومة `SealedTx<S>` (مع مدقّق `HMAC-SHA256` الموحّد من `secret-primitives`) و **4 تدريبات تشخيص أخطاء مترجم** في `drills/` داخل [`ex-12-invariants`](../exercises/ex-12-invariants/src/lib.rs).

---

## تطبيق `Sealed Typestate` بمدقّق `HMAC-SHA256` مفصول النطاق بدل العمى المنطقي (`Session<P>`)

بتطبيق قواعد `Typestate` المختوم على بروتوكول مصافحة اتصال (`Disconnected → Handshaking → Authenticated`)، يُغلق المترجم تلقائيًا جميع المسارات غير الشرعية؛ لكن **لا يكفي الختم وحده** إذا قبلت بوابة الانتقال معاملًا منطقيًا خامًا مثل `authenticate(self, key_ok: bool)` أو اعتمدت وسمًا خطيًا قابلًا للعكس!

- **العمى المنطقي (`Boolean Blindness`):** القيمة `true` لا تحمل أي دليل على **ماذا** فُحص أو **بأي** مفتاح؛ يمكن لأي مستدعٍ تمرير `session.authenticate(true)` وتزوير حالة `Authenticated` دون لمس أي توقيع أو `MAC`.
- **تزوير الرسائل المختارة (`Chosen-Message Forgery`) ضد الوسوم الخطية:** لو حسب المدقّق وسمًا بصيغة خطية مثل `key.wrapping_add(id.rotate_left(17)) ^ amount.rotate_right(13)`، فستنهار الحماية بالكامل أمام زوج واحد معروف `(id, amount, tag)`: يستطيع المهاجم عكس المعادلة في **`O(1)`** لاستعادة `key`، بل وتزوير وسم لأي مبلغ جديد `amount'` دون معرفة المفتاح عبر `tag ^ amount.rotate_right(13) ^ amount'.rotate_right(13)`!
- **مصادقة `HMAC-SHA256` مفصولة النطاق (`Domain Separation`):** توفّر `DomainHmacVerifier` في `examples/secret-primitives` مفتاحًا بطول **32 بايت** (`SecretKeyBytes<32>`) وتحسب وسم **`HMAC-SHA256`** (`CtDigest32`) فوق بادئة نطاق مسبوقة بالطول (`b"tx-v1"` مقابل `b"transfer-v1"`) وحقول `Big-Endian` بمقارنة ثابتة الزمن (`subtle::ConstantTimeEq`)، فتمنع التزوير وإعادة التشغيل عبر النطاقات.
- **التصفير المتطاير (`Volatile Zeroization`) بدل `black_box`:** كتابة `self.key = 0; core::hint::black_box(&self.key);` داخل `Drop` ليست كتابةً متطايرةً مضمونة، وقد يُزيل المحسّن (Dead-Store Elimination) المسح قبل تحرير المكدس. بدلًا من ذلك تُسند الإزالة الحتمية إلى `ZeroizeOnDrop` (أو `stack_buf_primitives::volatile_zeroize` الموثّقة بـ Miri) مع حجب `Debug` (`[REDACTED]`) وحذف `Clone`/`Copy`/`PartialEq`/`Eq` وقت الترجمة.

```text
  تدفق المصافحة المختوم والمربوط بمدقّق (Verifier-Gated Move Semantics):

  Session<Disconnected> ── begin_handshake(nonce) ──► Session<Handshaking>
                                                          │        ▲
                                   authenticate(mac, &v)  │        │ Err(self) عند رفض MAC
                                    [Ok: MAC صحيح]        ▼        │
                                                    Session<Authenticated> ──► channel_binding()

  ✘ disconnected.channel_binding() => خطأ ترجمة E0599 (غير معرّفة إلا على Authenticated)
  ✘ Authenticated(())              => خطأ ترجمة E0423 (هيكل صف بحقل خاص؛ والهياكل المسماة E0451)
  ✘ impl Phase for Forged          => خطأ ترجمة E0277 (mod sealed يمنع التزوير)
```

هكذا تُبنى بوابة التحقق الإنتاجية الموحّدة في `examples/level-12-verification/src/lib.rs` و `exercises/ex-12-invariants/src/lib.rs` فوق `DomainHmacVerifier` (بمفتاح 32 بايت، وتصفير `ZeroizeOnDrop`، ونطاق صريح `tx-v1`):

```rust,ignore
// [خارجي: يتطلب حزمة secret-primitives بميزة hmac-framing (انظر examples/level-12-verification)]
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

ولاختبار آلة الحالة المختومة `Session<P>` مباشرةً دون تبعيات خارجية، نُبقي بوابة `HandshakeVerifier` المختومة نفسها ونستبدل حساب `HMAC-SHA256` مؤقتًا بمدقّق يطابق وسمًا محضّرًا بطول 32 بايت (`BoundDigestVerifier`) بدل أي صيغة خطية قابلة للعكس.

تأكّد أثناء القراءة من ثلاث ضمانات يفرضها المترجم هنا:
1. حجم `Session<P>` يبقى **`16` بايت** فقط لأن `PhantomData<fn() -> P>` صفري الحجم ولا يسرّب `!Send`.
2. الرفض في `authenticate` يُعيد `Err(self)` لإبقاء الجلسة في `Handshaking` دون فقدانها.
3. نجاح التحقق يستهلك `Handshaking` بالنقل الخطّي (`Move`) ويُصدر `Session<Authenticated>` وحدها.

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

    // مدقّق مصافحة مختوم يربط الانتقال فعليًا بـ (session_id, peer_nonce) وبوسم 32 بايت
    pub trait HandshakeVerifier: sealed::Sealed {
        fn verify_mac(&self, session_id: u64, peer_nonce: u64, mac: &[u8]) -> bool;
    }

    // في المختبر المستقل نثبّت الوسم المتوقّع بطول 32 بايت؛ وفي الإنتاج استخدم DomainHmacVerifier
    pub struct BoundDigestVerifier {
        expected_session: u64,
        expected_nonce: u64,
        expected_mac: [u8; 32],
    }

    impl BoundDigestVerifier {
        pub const fn new(expected_session: u64, expected_nonce: u64, expected_mac: [u8; 32]) -> Self {
            Self { expected_session, expected_nonce, expected_mac }
        }
    }

    impl sealed::Sealed for BoundDigestVerifier {}

    impl HandshakeVerifier for BoundDigestVerifier {
        fn verify_mac(&self, session_id: u64, peer_nonce: u64, mac: &[u8]) -> bool {
            if session_id != self.expected_session || peer_nonce != self.expected_nonce || mac.len() != 32 {
                return false;
            }
            let mut diff = 0u8;
            for (e, m) in self.expected_mac.iter().zip(mac.iter()) {
                diff |= e ^ m;
            }
            diff == 0
        }
    }

    pub struct Session<P: Phase> {
        session_id: u64,
        peer_nonce: u64,
        _phase: PhantomData<fn() -> P>, // 0 بايت: بلا ملكية ولا تسرّب !Send
    }

    impl Session<Disconnected> {
        pub const fn new(session_id: u64) -> Self {
            Self { session_id, peer_nonce: 0, _phase: PhantomData }
        }
        pub const fn begin_handshake(self, peer_nonce: u64) -> Session<Handshaking> {
            Session { session_id: self.session_id, peer_nonce, _phase: PhantomData }
        }
    }

    impl Session<Handshaking> {
        pub fn authenticate(
            self,
            mac: &[u8],
            verifier: &impl HandshakeVerifier,
        ) -> Result<Session<Authenticated>, Self> {
            if verifier.verify_mac(self.session_id, self.peer_nonce, mac) {
                Ok(Session { session_id: self.session_id, peer_nonce: self.peer_nonce, _phase: PhantomData })
            } else {
                Err(self)
            }
        }
    }

    impl Session<Authenticated> {
        pub const fn channel_binding(&self) -> (u64, u64) { (self.session_id, self.peer_nonce) }
    }
}

fn main() {
    use core::mem::size_of;
    assert_eq!(size_of::<handshake::Session<handshake::Disconnected>>(), 16);
    assert_eq!(size_of::<handshake::Session<handshake::Authenticated>>(), 16);

    let expected_mac = [0x5Au8; 32];
    let verifier = handshake::BoundDigestVerifier::new(42, 9001, expected_mac);
    let hs = handshake::Session::new(42).begin_handshake(9001);
    let hs = hs.authenticate(&[0u8; 32], &verifier).err().expect("invalid MAC must fail");
    let auth = hs.authenticate(&expected_mac, &verifier).ok().expect("valid MAC must succeed");
    assert_eq!(auth.channel_binding(), (42, 9001));
    println!("verifier-gated sealed typestate verified (0B overhead)");
    // verifier-gated sealed typestate verified (0B overhead)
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
    // parse-dont-validate token verified: id=9f2a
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
    // functional core + imperative shell verified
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
  - استبدل الثوابت الضمنية المنتشرة في التعليقات بـ **أنواع صريحة** (`NonZeroUsize`, `RegisterId<BANKS>`, `Typestate`).
  - قسّم الدالة الضخمة إلى دوال فرعية صغيرة لكل منها عقد مستقل (**Modular Verification**)؛ في التحقق الصوري، إثبات 5 دوال صغيرة أسرع بمئات المرات من إثبات دالة واحدة ضخمة!
- **حدود نظام الأنواع وحده:** نظام الأنواع لا يُثبت كل شيء بسهولة (مثل خواص التشفير أو تعقيد الحسابات العددية على مصفوفات ديناميكية الطول)؛ عند هذه النقطة يسلّم نظام الأنواع الراية إلى **Kani** و **Verus** فوق نواة نقية صغيرة.

## خطأ شائع

> **الخطأ:** جعل حقول الهيكل `pub` مع الاكتفاء بتعليق `// يجب أن يكون head < capacity`، أو افتراض أن `RegisterId<BANKS>` يحذف فحص الحدود في LLVM تلقائيًا دون فحص التجميع.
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

let q = quota::NonZeroQuota::new(100).unwrap();
println!("consume 100 -> {:?}, consume 40 -> {:?}",
    quota::NonZeroQuota::new(100).unwrap().consume(100),
    q.consume(40).map(|x| x.remaining()));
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
    // ClosedInterval span=15 invariant preserved
}
```

</details>

---

- احرس كل ثابت رياضي بـ **حقول خاصة داخل وحدة (`mod`)** وبوابات `Parse, Don't Validate` و `Typestate` المختوم (`mod sealed` + `PhantomData<fn() -> S>` بـ 0 بايت)، وميّز بين **ضمان عدم الـ `panic!` بالنوع** و**حذف LLVM لفحص الحدود** الذي يُفحص عبر `cargo asm --release`.
- افصل بدقة بين **ثوابت الصلاحية (`Validity`: ممنوع خرقها لحظة واحدة)** و**ثوابت السلامة (`Safety`: تُستعاد قبل حدود الواجهة الآمنة)**.
- اعزل **النواة الوظيفية النقية (`Functional Core`)** عن الغلاف الإمرائي (`Imperative Shell`)، وطبّق **هرم الثقة** بذكاء: الأنواع والاختبارات لكل الكود، `cargo-fuzz` للمحلّلات، `Miri` لـ `unsafe`، و **Kani/Verus** للنواة الحرجة أمنيًا.

**المصادر:** [High Assurance Rust](https://highassurance.rs/)، [Kani](https://model-checking.github.io/kani/) & [Verus Guide](https://verus-lang.github.io/verus/guide/)، [Rust Reference (Behavior Considered Undefined)](https://doc.rust-lang.org/reference/)، [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/about.html) | **السابق:** [12.3 التحقق الاستنتاجي والعقود الصورية (`Verus` / `Creusot` / `Prusti`)](03-deductive-verification-verus-creusot-prusti.md) | **التالي:** [12.5 مشروع التخرج المعماري (Capstone)](05-capstone-principal-systems-architecture.md) | **الدليل:** [دليل المستوى](./README.md)
