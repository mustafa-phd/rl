# 8.2 بدائيات التشفير، العمليات ثابتة الزمن، وتصفير الأسرار

أمان الذاكرة في Rust **لا يمنع تلقائيًا هجمات القنوات الجانبية (Timing Side-Channels)** ولا بقاء المفاتيح السرية في الذاكرة بعد التحرير؛ لمقارنة التوقيعات ورموز HMAC يجب استخدام **مقارنة ثابتة الزمن (Constant-Time)**، ولحماية المفاتيح يجب **تصفير الذاكرة عبر كتابة متقلبة (`write_volatile`)** داخل `Drop` حتى لا يحذفها المترجم!

## مثال عملي

```rust
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};

// 1) مثال تعليمي لمقارنة ثابتة الزمن (Constant-Time) لمصفوفات متساوية الطول:
// لا تتوقف مبكرًا عند أول بايت مختلف؛ في الإنتاج استخدم `subtle::ConstantTimeEq`
// لأن `black_box` تلميح قياس أداء ولا يقدّم ضمانًا تشفيريًا رسميًا ضد تحسينات المترجم!
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y); // يراكم كل الاختلافات دون تفرّع شرطي مبكر
    }
    std::hint::black_box(diff) == 0
}

// 2) حاوية سرّ تصفّر ذاكرتها تلقائيًا عند الخروج من النطاق (مثل حزمة `zeroize`)
struct SecretKey([u8; 32]);

impl SecretKey {
    fn new(bytes: [u8; 32]) -> Self { Self(bytes) }
    fn as_bytes(&self) -> &[u8; 32] { &self.0 }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            // SAFETY: `byte` مرجع صالح وحصري؛ write_volatile يمنع LLVM من حذف التصفير كـ Dead Store!
            unsafe { ptr::write_volatile(byte, 0); }
        }
        compiler_fence(Ordering::SeqCst); // يمنع إعادة ترتيب التصفير قبل انتهاء الاستخدام
    }
}

fn main() {
    let key = SecretKey::new([0xAA; 32]);
    let candidate = [0xAA; 32];
    let wrong = [0xAB; 32];
    assert!(ct_eq(key.as_bytes(), &candidate));
    assert!(!ct_eq(key.as_bytes(), &wrong));
    println!("constant-time check passed; key will zeroize on drop");
} // هنا يُستدعى Drop وتُمسح الـ 32 بايت حتميًا
```

### خطأ قريب (Near-Miss)

```rust
// ❌ عدم اشتقاق Debug أو منع تسريب السر في السجلات (Logs):
// هنا خطأ ترجمة مقصود عند محاولة طباعة SecretKey بـ {:?} لأنه لا يطبّق Debug عمدًا!
struct SecretKey([u8; 32]);

fn main() {
    let k = SecretKey([0x55; 32]);
    println!("{k:?}"); // خطأ ترجمة E0277: `SecretKey` doesn't implement `Debug`
}
```

**لماذا يفشل (وهي ميزة أمنية!)?** إزالة `#[derive(Debug)]` (أو تطبيق `Debug` يطبع `"[REDACTED]"`) يمنع تسريب المفاتيح والرموز بالخطأ في ملفات السجلات (`tracing`/`log`) أو رسائل `panic!`.

## خريطة بدائيات التشفير الموثوقة في منظومة Rust

لا تكتب خوارزميات تشفير خاصة بك في الإنتاج؛ استخدم الحزم المدقَّقة (**RustCrypto** / **`ring`**):

| الغرض الأمني | المعيار الحديث | حزمة Rust الموصى بها |
| --- | --- | --- |
| التشفير المصادَق (**AEAD**) | **AES-256-GCM** أو **ChaCha20-Poly1305** | `aes-gcm` / `chacha20poly1305` / `ring` |
| التجزئة (Hashing) | **SHA-256** أو **BLAKE3** | `sha2` / `blake3` |
| اشتقاق مفاتيح كلمات المرور | **Argon2id** | `argon2` |
| التوقيع الرقمي | **Ed25519** | `ed25519-dalek` / `ring` |
| المقارنة ثابتة الزمن والتصفير | Constant-Time + Zeroize | **`subtle`** + **`zeroize`** (`ZeroizeOnDrop`) |

> **تطبيق عملي قابل للتشغيل:** اختبر التشفير المصادَق `AES-256-GCM` ورفض التلاعب بالـ `AAD`/النص المشفّر والمقارنة ثابتة الزمن بـ `subtle` وتصفير `ZeroizeOnDrop` وإخفاء `Debug` في [`src/aead.rs`](../examples/level-08-crypto-pqc/src/aead.rs) ضمن حزمة [`level-08-crypto-pqc`](../examples/level-08-crypto-pqc/) عبر:
> `cargo test --manifest-path examples/Cargo.toml -p level-08-crypto-pqc`
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق `ct_eq` و `ct_select` و `zeroize_bytes` وحجب `Debug` في `SecretBuf<N>` من اختبارات فاشلة عمدًا (بصفر تبعيات خارجية، للتدريب التعليمي قبل استخدام `subtle` و `zeroize` في الإنتاج) داخل [`ex-08-constant-time`](../exercises/ex-08-constant-time/src/lib.rs) (راجع [`exercises/README.md`](../exercises/README.md)) عبر:
> `cargo test --manifest-path exercises/Cargo.toml -p ex-08-constant-time`

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `self.0.fill(0)` العادية داخل `Drop` غير كافية؟** محسّن LLVM يرى أن الذاكرة ستُحرّر فورًا بعد `Drop` ولا أحد سيقرؤها، فيحذف عملية التصفير بالكامل (**Dead Store Elimination — DSE**)! `write_volatile` + `compiler_fence` يُجبران المترجم على إبقاء التصفير في كود الآلة.
- **متى لا تكفي `ct_eq` البسيطة؟** `std::hint::black_box` ليست ضمانًا تشفيريًا، والمترجمات الحديثة قد تحوّل عمليات البت إلى تفرّعات؛ في الإنتاج استخدم حزمة **`subtle::ConstantTimeEq`** التي تستخدم عوائق تحسين مجرّبة عبر المعماريات.
- **حدود التصفير عبر `Drop`:** نقل المفتاح بالقيمة (`Move` على الـ Stack) قد يترك نسخًا قديمة على الـ Stack أو في السجلات لا يصلها `Drop`، كما أن `Drop` لا يُنفَّذ عند `mem::forget` أو `panic = "abort"`. ومع `Vec<u8>`، فإن إعادة التخصيص (Reallocation) تترك النسخة القديمة غير مصفَّرة، ويلزم تصفير السعة الاحتياطية (`len..capacity`) أيضًا — وهو ما تتكفل به `zeroize::Zeroizing` (مع تجنّب نمو `Vec` قدر الإمكان).

## خطأ شائع

> **الخطأ:** استخدام `==` العادي لمقارنة رمز HMAC أو توكن جلسة، أو توليد مفاتيح بمولّد عشوائي غير تشفيري مثل `rand::rngs::SmallRng` (أو مولّد ببذرة ثابتة)، أو إهمال فرادة الـ **Nonce** في AES-GCM.
> **التصحيح:** `==` يتوقف عند أول بايت مختلف فيكشف التوقيع بتحليل الزمن (استخدم `subtle::ConstantTimeEq`)؛ أما لتوليد المفاتيح فاستخدم `OsRng` للحصول على عشوائية مباشرة من نظام التشغيل (علماً أن `ThreadRng` مولّد تشفيري CSPRNG بخوارزمية ChaCha12، وليس غير تشفيري)، وإعادة استخدام Nonce واحد **مع نفس المفتاح** في AES-GCM أو ChaCha20-Poly1305 تكسر السرية والمصادقة بالكامل!

## توقّع النتيجة

لماذا يجب تنفيذ `fmt::Debug` يدويًا لطباعة `SecretKey([REDACTED])` بدل `#[derive(Debug)]`؟

```rust
use std::fmt;

struct ApiToken(String);
impl fmt::Debug for ApiToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiToken([REDACTED])")
    }
}

fn main() {
    let t = ApiToken("sk_live_999".into());
    assert!(!t.0.is_empty());
    println!("{t:?}");
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`ApiToken([REDACTED])`** بدل كشف `"sk_live_999"`.
بهذا يمكنك اشتقاق `#[derive(Debug)]` لهياكل الإعدادات الأعلى بأمان دون خوف من طباعة المفاتيح في سجلات الأخطاء أو Telemetry.

</details>

## تحدي

اكتب هيكلًا `SecretBytes(Vec<u8>)` يطبّق `Drop` لتصفير كل بايتاته عبر `ptr::write_volatile` و `compiler_fence(Ordering::SeqCst)`، ويطبّق `Debug` بطباعة `SecretBytes([REDACTED])`، وتحقّق في `main` من أن `format!("{:?}", s)` لا يحتوي نص السر.

<details>
<summary>الحل المقترح</summary>

```rust
use std::fmt;
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};

struct SecretBytes(Vec<u8>);

impl Drop for SecretBytes {
    fn drop(&mut self) {
        // ملاحظة: في الإنتاج استخدم `zeroize::Zeroizing<Vec<u8>>` لتصفير السعة الاحتياطية (len..capacity) أيضًا
        for b in &mut self.0 {
            unsafe { ptr::write_volatile(b, 0); }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}

fn main() {
    let s = SecretBytes(b"super-secret".to_vec());
    let dbg = format!("{s:?}");
    assert!(!dbg.contains("super-secret"));
    println!("{dbg}");
}
```

</details>

---

- لا تستخدم `==` أبدًا لمقارنة الأسرار أو التوقيعات؛ استخدم المقارنة ثابتة الزمن (`subtle::ConstantTimeEq`).
- صفّر المفاتيح في `Drop` عبر `write_volatile` (أو حزمة `zeroize`) لمنع LLVM من حذف التصفير، وأخفِها في `Debug`.
- اعتمد بدائيات AEAD الحديثة (AES-GCM / ChaCha20-Poly1305) مع Nonce فريد دائمًا ومن حزم مدقّقة (`ring` / RustCrypto).

**المصادر:** High Assurance Rust، RustCrypto (`subtle`, `zeroize`)، OWASP Cryptographic Storage | **التالي:** [8.3 التهديدات الكمّية والتشفير ما بعد الكمّي (PQC)](03-quantum-threats-and-post-quantum-crypto.md)
