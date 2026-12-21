# 11.5 مشروع التخرج المعماري (`Capstone Principal Systems & Security Architecture`)

مهندس النظم والأمن الرئيسي لا يكتب ميزات معزولة؛ بل يدمج طبقات المستويات الأحد عشر في **معمارية واحدة متماسكة**: نواة `core`-only محصّنة بـ `#![forbid(unsafe_code)]` و **Zero-Copy** و **Typestate** و **Constant-Time** وجاهزية **ما بعد كمّية (PQC)** وضغط عكسي (**Backpressure**)، محاطة بغلاف Tokio وعزل نظامي، ومثبَتة بـ **Miri** و **Fuzzing** و **Kani/Verus**.

## مثال عملي: نواة حزمة أمان عالية الموثوقية تجمع المستويات الأحد عشر

```rust
#![forbid(unsafe_code)]

use core::marker::PhantomData;

// نموذج مصغّر يجمع: Typestate (L2) + Zero-Alloc/Zero-Copy (L6/L8) + تحقق وسم تعليمي (L8) + core-only (L9)
struct Unverified;
struct Verified;

#[derive(Debug, PartialEq)]
enum KernelErr { Truncated, UnsupportedSuite, BadTag }

struct SecureFrame<'a, State> {
    suite_id: u16, // مثلاً 0x0101 = X25519 + ML-KEM-768 (Hybrid PQC)
    seq: u32,
    payload: &'a [u8],
    _state: PhantomData<State>,
}

impl<'a> SecureFrame<'a, Unverified> {
    // تحليل صفري النسخ والتخصيص وخالٍ من panic! (قابل للـ Fuzzing والإثبات بـ Kani)
    fn parse(raw: &'a [u8]) -> Result<Self, KernelErr> {
        let (hdr, rest) = raw.split_at_checked(6).ok_or(KernelErr::Truncated)?;
        let suite_id = u16::from_be_bytes([hdr[0], hdr[1]]);
        if suite_id != 0x0101 { return Err(KernelErr::UnsupportedSuite); }
        let seq = u32::from_be_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]);
        if rest.is_empty() { return Err(KernelErr::Truncated); }
        Ok(Self { suite_id, seq, payload: rest, _state: PhantomData })
    }

    // ترقية الحالة إلى Verified (تستهلك Unverified نهائيًا).
    // تنبيه: XOR لبايت واحد + core::hint::black_box بديل تعليمي بـ core فقط (ليس MAC ولا يضمن زمنًا ثابتًا)؛
    // في الإنتاج استخدم AEAD أو HMAC مع subtle::ConstantTimeEq.
    fn verify_tag(self, expected_xor: u8) -> Result<SecureFrame<'a, Verified>, KernelErr> {
        let actual = self.payload.iter().fold(0u8, |acc, &b| acc ^ b);
        if core::hint::black_box(actual ^ expected_xor) == 0 {
            Ok(SecureFrame {
                suite_id: self.suite_id,
                seq: self.seq,
                payload: self.payload,
                _state: PhantomData,
            })
        } else {
            Err(KernelErr::BadTag)
        }
    }
}

impl<'a> SecureFrame<'a, Verified> {
    // يستحيل استدعاء هذه الدوال قبل اجتياز verify_tag!
    fn suite_id(&self) -> u16 { self.suite_id }
    fn seq(&self) -> u32 { self.seq }
    fn payload(&self) -> &'a [u8] { self.payload }
}

fn main() {
    // suite=0x0101 (X25519+ML-KEM-768), seq=7, payload=[0x10, 0x20] (xor=0x30)
    let wire = [0x01, 0x01, 0x00, 0x00, 0x00, 0x07, 0x10, 0x20];
    let frame = SecureFrame::parse(&wire).unwrap().verify_tag(0x30).unwrap();
    assert_eq!((frame.suite_id(), frame.seq(), frame.payload()), (0x0101, 7, &[0x10, 0x20][..]));
    println!("principal kernel frame verified: suite=0x{:04X} seq={}", frame.suite_id(), frame.seq());
}
```

### نسخة نواة مكتبية `#![no_std]` + `#![forbid(unsafe_code)]` (تُترجَم بـ `--crate-type lib`)

```rust
#![no_std]
#![forbid(unsafe_code)]

use core::hint::black_box;
use core::marker::PhantomData;

pub struct Unverified;
pub struct Verified;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelErr {
    Truncated,
    UnsupportedSuite,
    BadTag,
}

pub struct SecureFrame<'a, State> {
    suite_id: u16,
    seq: u32,
    payload: &'a [u8],
    _state: PhantomData<State>,
}

impl<'a> SecureFrame<'a, Unverified> {
    pub fn parse(raw: &'a [u8]) -> Result<Self, KernelErr> {
        let (hdr, rest) = raw.split_at_checked(6).ok_or(KernelErr::Truncated)?;
        let suite_id = u16::from_be_bytes([hdr[0], hdr[1]]);
        if suite_id != 0x0101 {
            return Err(KernelErr::UnsupportedSuite);
        }
        let seq = u32::from_be_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]);
        if rest.is_empty() {
            return Err(KernelErr::Truncated);
        }
        Ok(Self { suite_id, seq, payload: rest, _state: PhantomData })
    }

    // بديل تعليمي بـ core فقط: XOR لبايت واحد + core::hint::black_box ليس MAC ولا يضمن زمنًا ثابتًا؛
    // في الإنتاج استخدم AEAD أو HMAC مع subtle::ConstantTimeEq.
    pub fn verify_tag(self, expected_xor: u8) -> Result<SecureFrame<'a, Verified>, KernelErr> {
        let actual = self.payload.iter().fold(0u8, |acc, &b| acc ^ b);
        if black_box(actual ^ expected_xor) == 0 {
            Ok(SecureFrame {
                suite_id: self.suite_id,
                seq: self.seq,
                payload: self.payload,
                _state: PhantomData,
            })
        } else {
            Err(KernelErr::BadTag)
        }
    }
}

impl<'a> SecureFrame<'a, Verified> {
    pub const fn suite_id(&self) -> u16 { self.suite_id }
    pub const fn seq(&self) -> u32 { self.seq }
    pub const fn payload(&self) -> &'a [u8] { self.payload }
}
```

> **تطبيق عملي قابل للتشغيل:** جرّب نواة `SecureFrame` المترجَمة بـ `#![no_std]` و `#![forbid(unsafe_code)]` مع اختبارات الحالات الحدّية في [`src/frame.rs`](../examples/level-09-nostd/src/frame.rs) ضمن حزمة [`level-09-nostd`](../examples/level-09-nostd/) عبر:
> `cargo check --manifest-path examples/Cargo.toml -p level-09-nostd` و `cargo test --manifest-path examples/Cargo.toml -p level-09-nostd`.
>
> **مختبر بداية عملي (`Starter Lab`):** نفّذ طابور التخرج `RingQueue<T, N>` (`try_push` بضغط عكسي صريح و `try_pop` بترتيب FIFO عبر دورات الالتفاف) من اختبارات فاشلة في [`ex-11-invariants`](../exercises/ex-11-invariants/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-11-invariants`.

### خطأ قريب (Near-Miss)

```rust
use core::marker::PhantomData;
struct Unverified;
struct Verified;
struct SecureFrame<'a, S> { payload: &'a [u8], _s: PhantomData<S> }
impl<'a> SecureFrame<'a, Verified> { fn payload(&self) -> &'a [u8] { self.payload } }

// ❌ محاولة قراءة payload من إطار شبكة غير موثّق (Unverified)
fn main() {
    let raw = SecureFrame::<Unverified> { payload: b"untrusted", _s: PhantomData };
    println!("{:?}", raw.payload()); // خطأ ترجمة E0599: الدالة متاحة لـ Verified فقط!
}
```

**لماذا يفشل؟** نظام الأنواع (`Typestate`) يُلغي فئة كاملة من الثغرات (Use-Before-Verify) وقت الترجمة قبل وصول أي بايت إلى منطق الأعمال.

## الخريطة المعمارية الكاملة لنظام إنتاجي عالي الموثوقية (تكامل المستويات الـ 11)

| الطبقة المعمارية | المستويات المطبَّقة | القرار الهندسي المعتمد |
| --- | --- | --- |
| **1. النواة النقية (`core-kernel`)** | L1, L2, L9, L11 | `#![no_std]` + `#![forbid(unsafe_code)]` + `Typestate` + ثوابت محروسة بـ `Kani`/`Verus` |
| **2. المحلّل والتشفير (`wire-crypto`)** | L6, L8 | Zero-Copy (`&[u8]`) + `subtle`/`zeroize` + هجين **X25519 + ML-KEM-768** + `cargo-fuzz` |
| **3. المسار الساخن والأداء (`hot-path`)** | L6, L7 | محاذاة 64B ضد False Sharing + Zero-Alloc + SIMD + عزل أي `unsafe`/FFI تحت **Miri** |
| **4. وقت التشغيل والخدمات (`edge-service`)** | L3, L4, L5, L8, L9, L10 | Cargo Workspace + `thiserror`/`anyhow` + **Tokio** (Backpressure + Graceful Shutdown) + `seccomp`/`Landlock` + `cargo-audit`/`cargo-deny` |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا تقسيم الـ Workspace إلى 4 حزم متدرجة؟** لأنك تُشغّل **Kani/Verus** على `core-kernel` الصغيرة النقية في ثوانٍ، و **`cargo-fuzz`** على `wire-crypto`، و **Miri** على حزمة `unsafe` المعزولة فقط، بينما يبقى غلاف **Tokio** رقيقًا وبسيط المراجعة.
- **مبدأ التدرج الواقعي:** لا تُفرط في الهندسة لسكربت عابر؛ طبّق هذه المعمارية كاملة على الأنظمة ذات المخاطر العالية (بوابات الشبكة، أنظمة الدفع، التشفير، النوى، البنية التحتية السحابية).

## خطأ شائع

> **الخطأ:** كتابة كل شيء (الشبكة + التشفير + التخزين + `unsafe`) داخل حزمة واحدة متشابكة ثم محاولة تأمينها أو إثباتها لاحقًا.
> **التصحيح:** التشابك يمنع `#![no_std]` ويفجّر حالات **Kani** ويعقّد **Fuzzing** و **Miri**؛ افصل النواة النقية من اليوم الأول داخل Cargo Workspace.

## توقّع النتيجة

إذا امتلأ طابور حلقي (`RingQueue<u32, 4>`) بـ 4 عناصر ثم حاول منتِج إضافة العنصر الخامس عبر `try_push`، ماذا يجب أن تفعل الدالة في نظام إنتاجي محصّن؟

```rust
fn try_admit(len: usize, cap: usize) -> Result<(), &'static str> {
    if len >= cap { Err("backpressure: queue full") } else { Ok(()) }
}

fn main() {
    println!("{:?}", try_admit(4, 4));
}
```

<details>
<summary>تحقق من توقعك</summary>

ستطبع **`Err("backpressure: queue full")`**؛ في الأنظمة الموثوقة لا نُوسّع الذاكرة بلا حد (فتنهار بـ OOM) ولا ننهار بـ `panic!`, بل نُعيد رفضًا صريحًا يفرض **الضغط العكسي (Backpressure)** على المستدعي.

</details>

## تحدي التخرج المعماري (Principal Systems Capstone)

صمّم ونفّذ نواة طابور حلقي ثابت السعة `RingQueue<T, const N: usize>` تجمع مبادئ الدورة:
1. `#![forbid(unsafe_code)]` وبلا تخصيص Heap متكرر (روح `no_std` و Zero-Alloc).
2. `try_push(&mut self, item: T) -> Result<(), T>` تفرض **الضغط العكسي (Backpressure)** عند الامتلاء دون `panic!`.
3. `try_pop(&mut self) -> Option<T>` تحافظ على ترتيب FIFO عبر دورات التفاف متكررة (اختبرها على 100 دورة كخاصية Invariant).

<details>
<summary>الحل المقترح</summary>

```rust
#![forbid(unsafe_code)]

struct RingQueue<T, const N: usize> {
    buf: [Option<T>; N],
    head: usize,
    tail: usize,
    len: usize,
}

impl<T, const N: usize> RingQueue<T, N> {
    fn new() -> Self {
        Self { buf: core::array::from_fn(|_| None), head: 0, tail: 0, len: 0 }
    }
    fn try_push(&mut self, item: T) -> Result<(), T> {
        if self.len == N { return Err(item); } // ضغط عكسي صريح عند الامتلاء
        self.buf[self.tail] = Some(item);
        self.tail = (self.tail + 1) % N;
        self.len += 1;
        Ok(())
    }
    fn try_pop(&mut self) -> Option<T> {
        if self.len == 0 { return None; }
        let item = self.buf[self.head].take();
        self.head = (self.head + 1) % N;
        self.len -= 1;
        item
    }
}

fn main() {
    let mut q: RingQueue<u32, 4> = RingQueue::new();
    for i in 0..4 { assert!(q.try_push(i).is_ok()); }
    assert_eq!(q.try_push(99), Err(99)); // التحقق من الضغط العكسي

    // اختبار خاصية FIFO عبر عدة دورات التفاف (Wrap-around)
    for step in 0..100u32 {
        assert_eq!(q.try_pop(), Some(step));
        assert!(q.try_push(step + 4).is_ok());
    }
    println!("capstone 11-level ring queue verified");
}
```

</details>

---

- الهندسة عالية الموثوقية توحّد الطبقات الإحدى عشرة: `Typestate` + `Zero-Copy` + `Tokio Backpressure` + `SIMD` + `PQC` + `Miri`/`Fuzz`/`Kani`/`Verus` + `no_std`/`Sandboxing`.
- افصل النواة النقية (`core`-only + `#![forbid(unsafe_code)]`) داخل Cargo Workspace لتسهيل التحقق الصوري والاختبار العشوائي.
- هذه الدورة **خارطة طريق ونقطة انطلاق منظّمة** لا بديلًا عن التعمّق الميداني؛ لترسيخ الإتقان الفعلي واصل القراءة في *High Assurance Rust* و *The Rustonomicon* و *Rust Atomics and Locks*، مع ممارسة التحقق العملي وبناء مشاريع أنظمة واقعية.

**المصادر:** High Assurance Rust، Rust for Rustaceans، Kani & Verus Docs، Writing an OS in Rust | **السابق:** [11.4 تصميم الثوابت الموجَّه بالبرهان](04-proof-oriented-invariant-design.md) | **التالي:** [خريطة الدورة الكاملة](../README.md)
