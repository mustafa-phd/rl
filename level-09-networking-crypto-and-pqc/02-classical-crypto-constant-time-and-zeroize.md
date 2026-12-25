# 9.2 التشفير الكلاسيكي، العمليات ثابتة الزمن، وتصفير الأسرار

التشفير الآمن في Rust لا يقتصر على اختيار خوارزمية قوية، بل يجمع ثلاث ركائز متكاملة: **التشفير المصادَق مع بيانات مرتبطة (`AEAD` — Authenticated Encryption with Associated Data)** الذي يحمي السرية والسلامة معًا، و**العمليات ثابتة الزمن (`Constant-Time`)** التي تمنع كشف الأسرار بقياس زمن التنفيذ، و**تصفير الذاكرة الحتمي (`Zeroize`)** الذي يمسح المفاتيح فور انتهاء استخدامها دون أن يحذفه المحسّن.

> **حدود الملكية والترابط المنهجي:**
> - **نطاق `9.2`:** التشفير ثابت الزمن (`subtle`)، تصفير الأسرار (`zeroize`)، وهندسة `AEAD`/`Nonce`/`HKDF` ونموذج التشفير المغلَّف (`Wrap-Before-Encrypt`).
> - **دفاعات الذاكرة و `Spectre`:** راجع [الدرس 11.2](../level-11-reverse-engineering-and-hardening/02-memory-mitigations-and-side-channels.md).
> - **داخليات وحدة الأمن العتادية (`HSM` — Hardware Security Module) ووحدة النظام الأساسي الموثوق (`TPM 2.0`) ومعيار `PKCS#11`:** مرجعها القياسي في [الدرس 11.3](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md).

**خريطة الدرس:** جولة `AEAD` في 14 سطرًا ← القنوات الجانبية ← `subtle` و `zeroize` ← القناع ثابت الزمن وتصفير `Drop` ← مطابقة الوسم والتبديل الشرطي ← ربط السياق عبر `AAD` ← رياضيات `Nonce` وحدّ عيد الميلاد ← اشتقاق المفاتيح `HKDF` والسرية الأمامية (`PFS`) ← حدّ الثقة العتادي والتشفير المغلَّف ← ملحق التحصين الإنتاجي الاختياري.

## برنامجك الأول: جولة ختم وفتح تشفير مصادَق (`AEAD`) ورفض التلاعب

**المشكلة:** التشفير وحده يخفي المحتوى لكنه لا يمنع المهاجم من قلب بتّات النص المشفّر أو تبديل الترويسة صمتًا دون أن يكتشف المستقبل التلاعب.

**التشبيه:** التشفير المصادَق **`AEAD`** يشبه **مظروفًا مضادًا للعبث مختومًا بالشمع فوق عنوان المرسل**: العنوان هو **البيانات المرتبطة (`AAD`)** المقروءة بوضوح لكن أي تغيير فيها أو في المحتوى يكسر الختم (`16` بايتًا) فورًا؛ ويتوقف التشبيه إذا أعدت استخدام الرقم الفريد (**`Nonce`**) نفسه مرتين تحت المفتاح نفسه، فهنا ينهار أمان المظروفين معًا.

```rust
// [خارجي: يتطلب حزمة aes-gcm = "0.11"]
use aes_gcm::{Aes256Gcm, Nonce, aead::{Aead, KeyInit, Payload}};

fn main() -> Result<(), &'static str> {
    let cipher = Aes256Gcm::new(&[0x42u8; 32].into()); // في الإنتاج: OsRng + Zeroizing
    let (nonce, aad) = (Nonce::from([0x24u8; 12]), b"v1|c2s|seq=1");
    let mut ct = cipher.encrypt(&nonce, Payload { msg: b"pay:500", aad }).map_err(|_| "seal")?;
    let pt = cipher.decrypt(&nonce, Payload { msg: &ct, aad }).map_err(|_| "open")?;
    println!("sealed_len={} opened={}", ct.len(), String::from_utf8_lossy(&pt));
    // sealed_len=23 opened=pay:500
    ct[0] ^= 0x01; // قلب بت واحد في النص المشفّر
    println!("tampered_rejected={}", cipher.decrypt(&nonce, Payload { msg: &ct, aad }).is_err());
    // tampered_rejected=true
    Ok(())
}
```

**شرح خطوةً بخطوة:**
1. أنشأنا مشفّر `AES-256-GCM` بمفتاح طوله `32` بايتًا، ومرّرنا رقمًا فريدًا (`Nonce` بطول `12` بايتًا) مع ترويسة `AAD` غير مشفّرة لكنها مصادَقة.
2. أضافت `encrypt` وسم مصادقة بطول `16` بايتًا فتحوّل النص (`7` بايتات) إلى `23` بايتًا، وأعادت `decrypt` النص الأصلي بعد التحقق من الوسم.
3. فور قلب بتّ واحد (`ct[0] ^= 0x01`)، رفضت `decrypt` النص المشفّر قبل تسليم أي بايت واضح.

---

## 1. هجمات القنوات الجانبية وحزمتا `subtle` و `zeroize`

**المشكلة:** حتى مع خوارزمية قوية، المقارنة العادية بـ `==` تتوقف عند أول بايت مختلف فتكشف رمز المصادقة (**`HMAC` — Hash-based Message Authentication Code**) بقياس زمن الاستجابة، وترك المفاتيح في الذاكرة بعد انتهائها يعرّضها للسرقة من السجلات أو تفريغ الذاكرة.

**التشبيه:** مقارنة `==` العادية تشبه **قفل خزنة يُصدر صوت نقرة عند كل رقم صحيح**: السارق لا يجرب كل التركيبات بل يصغي للزمن رقمًا بعد رقم؛ أما **`subtle`** فتغلق الصوت بجعل كل محاولة تستغرق الزمن نفسه، وتمسح **`zeroize`** السبّورة فورًا بعد الخروج؛ ويتوقف التشبيه عند جداول البحث في الذاكرة المخبّأة (`Cache`) حيث نحتاج عتاد `AES-NI`/`ARMv8` أو خوارزمية `ChaCha20` القائمة على **عمليات الجمع والتدوير والـ XOR (`ARX` — Add-Rotate-XOR)**.

```rust
// [خارجي: يتطلب حزمتي subtle و zeroize (مع ميزة derive)]
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Zeroize, ZeroizeOnDrop)]
struct EphemeralSeed([u8; 32]);

fn verify_mac_and_pick(expected: &[u8; 32], actual: &[u8; 32], a: u8, b: u8) -> (bool, u8) {
    let eq: Choice = expected.ct_eq(actual); // مقارنة ثابتة الزمن محصّنة ضد LLVM
    let selected = u8::conditional_select(&b, &a, eq); // اختيار ثابت الزمن
    let _tmp = Zeroizing::new(vec![0u8; 64]); // يُصفّر حتى السعة الاحتياطية عند Drop
    (bool::from(eq), selected)
}
```

**شرح خطوةً بخطوة:**
1. تقارن `ct_eq` جميع البايتات الـ `32` دون خروج مبكر وتُعيد `subtle::Choice` الذي يمنع محسّن `LLVM` من تحويلها إلى تفرّع شرطي (`if`/`jmp`).
2. تختار `conditional_select` بين `a` و `b` بعمليات بتّية ثابتة الزمن دون أي تفرّع يعتمد على السرّ.
3. تضمن `ZeroizeOnDrop` و `Zeroizing` مسح المفاتيح والسعة الاحتياطية (`len..capacity`) عبر `ptr::write_volatile` وحاجز `compiler_fence` عند `Drop`.

---

## 2. بناء القناع ثابت الزمن من المبادئ الأولى

**المشكلة:** كيف تكتب عملية اختيار أو مقارنة بلا أي جملة `if` يمكن لمحسّن المترجم أو متنبّئ التفرّع (`Branch Predictor`) استغلالها لتسريب بتّ سري؟

**التشبيه:** القناع البتّي يعمل كـ **مفتاح إضاءة شامل (`0x00` أو `0xFF`)**: بدل اختيار مسار تنفيذ مختلف، تُنفَّذ المعادلة نفسها دائمًا وتطفئ النتيجة غير المرغوبة أو تبقيها في دورة واحدة؛ ويتوقف التشبيه تعليميًا لأن `std::hint::black_box` ليست ضمانًا تشفيريًا رسميًا بديلًا عن `subtle::Choice` في الإنتاج.

```rust
fn ct_tag_match_mask(expected: &[u8; 16], actual: &[u8; 16]) -> u8 {
    let mut diff = 0u8;
    for (&x, &y) in expected.iter().zip(actual.iter()) {
        diff |= std::hint::black_box(x ^ y); // يراكم كل الاختلافات دون خروج مبكر
    }
    ((u16::from(std::hint::black_box(diff)).wrapping_sub(1)) >> 8) as u8
}

assert_eq!(ct_tag_match_mask(&[0xAA; 16], &[0xAA; 16]), 0xFF);
assert_eq!(ct_tag_match_mask(&[0xAA; 16], &[0xAB; 16]), 0x00);
println!("mask_eq=0x{:02X}", ct_tag_match_mask(&[0xAA; 16], &[0xAA; 16]));
// mask_eq=0xFF
```

**شرح خطوةً بخطوة:**
1. تراكم الحلقة `diff |= x ^ y` عبر البايتات الـ `16` كاملةً؛ فيبقى `diff == 0` فقط عند التطابق التام.
2. نحسب `u16::from(diff).wrapping_sub(1)`: إذا كان `diff == 0` يلتفّ الناتج إلى `0xFFFF`، وإلا يبقى البايت الأعلى `0x00`.
3. الإزاحة `>> 8` تنتج القناع `0xFF` عند التطابق و `0x00` عند أي اختلاف بلا أي `if`.

---

## مثال عملي: تصفير الأسرار حتميًا عند `Drop` وحجب `Debug`

**المشكلة:** كتابة `self.0.fill(0)` العادية داخل `Drop` قد يحذفها محسّن `LLVM` عبر **حذف الكتابة الميتة (`DSE` — Dead Store Elimination)** لأنه يرى أن الذاكرة ستُحرَّر فورًا ولن يقرأها أحد، كما أن اشتقاق `#[derive(Debug)]` يسرّب المفاتيح إلى السجلات.

**التشبيه:** `ptr::write_volatile` مع `compiler_fence` يشبهان **أمر إتلاف وثائق موثّق بكاميرا**: لا يُسمح للمحسّن بتخطّي خطوة التمزيق بحجة أن الملف سيُلقى في سلة المهملات بعد ثانية؛ ويتوقف التشبيه لأن نقل المفتاح بالقيمة قد يترك نسخًا في سجلات المعالج، و `Drop` لا يعمل مع `panic = "abort"` أو `mem::forget`.

```rust
use std::{ptr, sync::atomic::{compiler_fence, Ordering}};

struct SecretWord(u32);
impl Drop for SecretWord {
    fn drop(&mut self) {
        // SAFETY: `&mut self.0` مرجع حصري صالح؛ `write_volatile` يمنع حذف التصفير.
        unsafe { ptr::write_volatile(&mut self.0, 0); }
        compiler_fence(Ordering::SeqCst);
    }
}

let word = SecretWord(0xCAFE_BABE);
println!("secret word active={} (will zeroize on drop)", word.0 != 0);
// secret word active=true (will zeroize on drop)
```

**شرح خطوةً بخطوة:**
1. امتنعنا عمدًا عن اشتقاق `Debug` و `Clone` و `Copy` على `SecretWord` لمنع تسريب القيمة أو نسخها.
2. عند خروج `word` من النطاق، تكتب `ptr::write_volatile` صفرًا لا يستطيع المحسّن حذفه بـ `DSE`.
3. يمنع `compiler_fence(Ordering::SeqCst)` إعادة ترتيب عملية التصفير عبر حدود التحرير.

### خطأ قريب (Near-Miss): منع طباعة مفتاح سري في `Debug`

نمتنع عمدًا عن اشتقاق `Debug` لهياكل تحوي مفاتيح سرية حتى لا تتسرّب البايتات الحساسة إلى السجلات عند الطباعة:

```rust
// ❌ عدم اشتقاق Debug لهيكل يحوي مادة مفتاح لمنع تسريب السر في السجلات
struct TlsClientConfig { server_name: &'static str, ticket_key: [u8; 16], alpn_port: u16 }

let cfg = TlsClientConfig {
    server_name: "vault.internal", ticket_key: [0x55; 16], alpn_port: 8443,
};
println!("{cfg:?}"); // خطأ ترجمة E0277: `TlsClientConfig` doesn't implement `Debug`
```

**لماذا يفشل (وهي ميزة أمنية!)؟** منع `#[derive(Debug)]` و `Clone`/`Copy` عن هياكل الأسرار يحوّل أي محاولة طباعة أو نسخ عرضي للمفتاح إلى خطأ ترجمة فوري.

---

## 4. هندسة `AEAD` وربط السياق عبر `AAD`

**المشكلة:** التشفير بلا مصادقة (مثل `AES-CBC` وحده) يسمح بتعديل النص المشفّر وهجمات `Padding Oracle`، وحتى مع `AEAD` يظل المهاجم قادرًا على نسخ سجلّ مشفّر صالح ولصقه في مستخدم أو اتجاه آخر (**`Record Swapping`**) ما لم نربط سياقه في `AAD`.

**التشبيه:** حقل **`AAD`** يشبه **رقم الفاتورة واسم المستلم المطبوعَين على الختم الرقمي**: إذا نقل مهاجم المظروف المختوم من فاتورة إلى أخرى، يختلف الرقم المطبوع فينكسر الختم فورًا؛ ويتوقف التشبيه لأن محتوى `AAD` نفسه يظل مكشوفًا غير مشفّر، لذا لا تضع فيه أسرارًا.

| الغرض الأمني | المعيار الحديث | حزمة Rust الموصى بها |
| --- | --- | --- |
| التشفير المصادَق (**AEAD**) | **AES-256-GCM** / **ChaCha20-Poly1305** / **XChaCha20-Poly1305** | `aes-gcm` / `chacha20poly1305` / `ring` |
| التجزئة واشتقاق المفاتيح | **SHA-256** / **BLAKE3** / **HKDF** | `sha2` / `blake3` / `hmac` + `Zeroizing` |
| اشتقاق مفاتيح كلمات المرور | **Argon2id** | `argon2` |
| التوقيع الرقمي وتبادل المفاتيح | **Ed25519** / **X25519** | `ed25519-dalek` / `x25519-dalek` / `ring` |
| المقارنة ثابتة الزمن والتصفير | Constant-Time + Zeroize | **`subtle`** + **`zeroize`** (`ZeroizeOnDrop`) |

```text
  Key (32 B, Secret) -------+
  Nonce (12 B, Unique) -----+--> +------- AES-256-GCM -----+
  AAD (version|dir|seq) ----+--> |   Encrypt + Auth Tag    |
  Plaintext (N B) ----------+--> +-----------+-------------+
                                             |
                                             v
                       [ Ciphertext (N B) || Auth Tag (16 B) ]
          (Any 1-bit flip in Ciphertext, AAD, or Tag => Authentication Error!)
```

- **تطبيق عملي في [`level-09-crypto-pqc`](../examples/level-09-crypto-pqc/):** راجع `seal_aes_256_gcm_in_place` و `open_aes_256_gcm_in_place` ([`oneshot.rs`](../examples/level-09-crypto-pqc/src/aead/oneshot.rs))، و `SecretKey`/`SecretBuffer` ([`primitives.rs`](../examples/level-09-crypto-pqc/src/aead/primitives.rs))، و `AeadSealer`/`AeadOpener` ([`session.rs`](../examples/level-09-crypto-pqc/src/aead/session.rs)) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `ct_eq` و `ct_select` و `zeroize_bytes` وحجب `Debug` في `SecretBuf<N>` بصفر تبعيات في [`ex-09-constant-time`](../exercises/ex-09-constant-time/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

---

## 5. رياضيات الـ `Nonce` وحدّ عيد الميلاد (`Birthday Bounds`)

**المشكلة:** إعادة استخدام قيمة `Nonce` واحدة مرتين تحت المفتاح نفسه في `AES-256-GCM` أو `ChaCha20-Poly1305` تُلغي تيار التشفير (`keystream`) فتكشف $P_1 \oplus P_2$ وتكسر مفتاح المصادقة بالكامل.

**التشبيه:** الـ `Nonce` يشبه **رقم تسلسل شيك بنكي لا يجوز تكراره**: إذا كان طول الرقم `96-bit` (`AES-GCM`) فإن التوليد العشوائي يصطدم عند نحو $2^{32}$ رسالة (مفارقة عيد الميلاد)، لذا نستخدم عدّادًا حتميًا رتيبًا (`IV ^ seq_u64`)، بينما يمنح `XChaCha20` (`192-bit`) مساحة عشوائية هائلة؛ ويتوقف التشبيه عند استعادة لقطة جهاز افتراضي (`VM Snapshot`) قد تعيد العدّاد للخلف، وهنا نلجأ لـ `AES-GCM-SIV`.

| الخوارزمية | حجم الـ `Nonce` | سقف العشوائية (`Birthday Bound`) | أثر تكرار `Nonce` واحد | الاستراتيجية الصحيحة |
| --- | --- | --- | --- | --- |
| **AES-256-GCM** | **96-bit** (12B) | $\approx 2^{32}$ رسالة (`SP 800-38D`) | كشف $P_1 \oplus P_2$ + كسر مفتاح `GHASH` | **عدّاد حتمي رتيب** (`IV ^ seq_u64`) وتدوير قبل $2^{23}$ حزمة |
| **ChaCha20-Poly1305** | **96-bit** (12B) | $\approx 2^{32}$ رسالة | كشف $P_1 \oplus P_2$ + كسر مفتاح `Poly1305` | **عدّاد حتمي رتيب** بلا التفاف؛ مثالي بلا `AES-NI` |
| **XChaCha20-Poly1305** | **192-bit** (24B) | $\approx 2^{80}$ رسالة ($p \le 2^{-32}$) | نفس كسر `ChaCha20-Poly1305` إن فُرض التكرار | **آمن للتوليد العشوائي المستقل (`OsRng`)** |

```rust
// ❌ [runtime] تكرار نفس keystream (بسبب تكرار Nonce مع نفس المفتاح) يكشف P1 ^ P2 فورًا!
fn xor_bytes(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b.iter()).map(|(&x, &y)| x ^ y).collect()
}

let keystream = *b"0123456789abcdef"; // ناتج (Key, Nonce) واحد أُعيد استخدامه
let (p1, p2) = (b"TRANSFER:0010USD", b"TRANSFER:9999USD");
let (c1, c2) = (xor_bytes(p1, &keystream), xor_bytes(p2, &keystream));
assert_ne!(xor_bytes(&c1, &c2), xor_bytes(p1, p2), "فشل السرية: C1 ^ C2 كشف P1 ^ P2!");
```

**شرح خطوةً بخطوة:**
1. تشفّر `c1` و `c2` رسالتين مختلفتين بالـ `keystream` نفسه الناتج عن تكرار `(Key, Nonce)`.
2. عند حساب `c1 ^ c2` يُلغى `keystream ^ keystream = 0` ويبقى `p1 ^ p2` مكشوفًا للمهاجم.
3. لذلك تفرض واجهات Rust الآمنة استهلاك الـ `Nonce` كقيمة أحادية الاستخدام بالنقل (`move`) مع عدّاد لا يلتفّ.

---

## 6. اشتقاق المفاتيح عبر `HKDF` (`RFC 5869`) والسرية الأمامية (`PFS`)

**المشكلة:** استخدام سرّ خام (كناتج تبادل `X25519`) كمفتاح `AES` مباشر أو استخدام المفتاح نفسه للاتجاهين يخلق تداخلًا غير منتظم ويفتح هجمات الانعكاس (`Reflection Attacks`).

**التشبيه:** دالة اشتقاق المفاتيح **`HKDF` (`HMAC-based Key Derivation Function`)** تعمل كـ **مصفاة ثم خط تعبئة بملصقات منفصلة**: مرحلة **`Extract`** تركّز **مادة المفتاح الأولية (`IKM`)** مع ملح (`salt`) في **مفتاح شبه عشوائي منتظم (`PRK`)**، ثم تنتج **`Expand`** مفاتيح مستقلة لكل اتجاه عبر وسم نطاق صريح (`info`)؛ ويتوقف التشبيه مع كلمات المرور البشرية الضعيفة، فهناك نستخدم `Argon2id` لا `HKDF`.

```rust
// [خارجي: يتطلب حزم hmac (0.13) و sha2 (0.11) و zeroize (1.9)]
use hmac::{digest::FixedOutput, Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

fn hkdf_expand_32(prk: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut okm = Zeroizing::new([0u8; 32]);
    let mut mac = Hmac::<Sha256>::new_from_slice(prk).expect("HMAC accepts any key");
    mac.update(info);
    mac.update(&[0x01u8]); // T(1) وفق RFC 5869 لكتلة بطول 32 بايت
    FixedOutput::finalize_into(mac, (&mut *okm).into());
    okm
}
```

**شرح خطوةً بخطوة:**
1. نستخدم `Hmac<Sha256>` مع `Zeroizing<[u8; 32]>` بدل `hkdf 0.12` لأن `hkdf 0.12` لا تصفّر `PRK` عند `Drop` وغير متوافقة مع `digest 0.11`.
2. نمرّر وسم فصل النطاق (`info` مثل `b"myproto-v1/c2s-aead-key"`) متبوعًا بعدّاد الكتلة `0x01` لإنتاج مفتاح مستقل لكل اتجاه.
3. لتحقيق **السرية الأمامية التامة (`PFS` — Perfect Forward Secrecy)**، افصل مفاتيح الهوية (`Ed25519`) عن مفاتيح الجلسة العابرة (`X25519`) ودوّر مفتاح الحركة قبل $2^{23}$ حزمة في `QUIC` أو $2^{24.5}$ سجلًا في `TLS 1.3`.

---

## 7. حدّ الثقة العتادي ونموذج التشفير المغلَّف (`Wrap-Before-Encrypt`)

**المشكلة:** إبقاء **مفتاح التغليف الرئيسي (`KEK` — Key Encryption Key)** داخل ذاكرة العملية يعرّض جميع السجلات للسرقة عند أي تسريب ذاكرة أو ملف عطل (`core dump`).

**التشبيه:** التشفير المغلَّف يشبه **صندوق أمانات بنكي**: لكل سجلّ قفل جديد (**مفتاح بيانات عشوائي `DEK`**)، ثم يُحفَظ مفتاح هذا القفل داخل خزنة البنك العتادية (**`HSM`** أو **`TPM 2.0`** أو **خدمة إدارة المفاتيح `KMS`**) فلا يرى تطبيقك سوى مقبض معتم (`KekHandle`).

ويُختَم المفتاح المغلَّف داخل `AAD` قبل التشفير (**`Wrap-Before-Encrypt`**)؛ ويتوقف التشبيه عند تفاصيل جلسات `PKCS#11` وختم `TPM`، فمرجعها القياسي في [الدرس 11.3: النقل الآمن وإدارة المفاتيح العتادية](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md).

- راجع العقد الإنتاجي الكامل لـ `KekProvider` و `seal_record`/`open_record` مع **الالتزام الرباعي بالمفتاح (`CMT-4`)** في الملحق الاختياري أدناه وفي [`src/aead/envelope.rs`](../examples/level-09-crypto-pqc/src/aead/envelope.rs).

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `self.0.fill(0)` العادية داخل `Drop` غير كافية؟** يحذفها محسّن `LLVM` عبر **حذف الكتابة الميتة (`DSE`)** لأن الذاكرة ستُحرَّر فورًا؛ الحل هو `ptr::write_volatile` + `compiler_fence` عبر `zeroize`.
- **متى لا تكفي `ct_tag_match_mask` البسيطة؟** `std::hint::black_box` ليست ضمانًا تشفيريًا رسميًا؛ في الإنتاج اعتمد **`subtle::ConstantTimeEq`** و **`subtle::ConditionallySelectable`**.
- **حدود التصفير عبر `Drop`:** نقل المفتاح بالقيمة على المكدّس قد يترك نسخًا في السجلات، و `Drop` لا يُنفَّذ عند `mem::forget` أو `panic = "abort"` ولا يحمي من `Swap` أو `core dumps`.

## خطأ شائع

> **الخطأ:** استخدام `==` العادي لمقارنة رمز `HMAC` أو توكن جلسة، أو توليد مفاتيح بـ `rand::rngs::SmallRng`، أو إهمال فرادة الـ `Nonce` في `AES-GCM`.
> **التصحيح:** استخدم `subtle::ConstantTimeEq` للمقارنة، و `OsRng` لتوليد المفاتيح (علمًا أن `ThreadRng` **مولّد عشوائي آمن تشفيريًا `CSPRNG`** بخوارزمية `ChaCha12`)؛ ولا تكرّر `Nonce` أبدًا تحت المفتاح نفسه.

## توقّع النتيجة

لماذا ننفّذ `fmt::Debug` يدويًا على هيكل إعدادات متعدد الحقول عبر `DebugStruct::finish_non_exhaustive()` بدل اشتقاق `#[derive(Debug)]`؟

```rust
use std::fmt;
struct GatewayConfig { endpoint: &'static str, timeout_ms: u16, bearer_secret: String }
impl fmt::Debug for GatewayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayConfig")
            .field("endpoint", &self.endpoint)
            .field("timeout_ms", &self.timeout_ms)
            .finish_non_exhaustive()
    }
}
let cfg = GatewayConfig {
    endpoint: "https://api.internal", timeout_ms: 2_500, bearer_secret: "sk_live_999".into(),
};
assert!(!cfg.bearer_secret.is_empty());
println!("{cfg:?}");
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`GatewayConfig { endpoint: "https://api.internal", timeout_ms: 2500, .. }`** فيُظهر الحقول التشخيصية الآمنة ويحجب `bearer_secret` بالكامل دون كشف `"sk_live_999"`.

</details>

## تحدي

اكتب هيكلًا `SecretKeyWords(Vec<u64>)` يطبّق `Drop` لتصفير كل كلماته عبر `ptr::write_volatile` و `compiler_fence(Ordering::SeqCst)`، ويطبّق `Debug` عبر `DebugStruct::finish_non_exhaustive()` مع عرض عدد الكلمات فقط دون قيمها.

<details>
<summary>الحل المقترح</summary>

```rust
use std::{fmt, ptr, sync::atomic::{compiler_fence, Ordering}};
struct SecretKeyWords(Vec<u64>);
impl Drop for SecretKeyWords {
    fn drop(&mut self) {
        // SAFETY: كل كلمة مرجع حصري صالح؛ في الإنتاج استخدم Zeroizing<Vec<u64>>.
        for w in &mut self.0 { unsafe { ptr::write_volatile(w, 0u64); } }
        compiler_fence(Ordering::SeqCst);
    }
}
impl fmt::Debug for SecretKeyWords {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretKeyWords").field("word_count", &self.0.len()).finish_non_exhaustive()
    }
}
assert_eq!(format!("{:?}", SecretKeyWords(vec![1, 2])), "SecretKeyWords { word_count: 2, .. }");
```

</details>

---

## ملحق التحصين الإنتاجي: القنوات الجانبية، آلة `Nonce` أحادية الاستخدام، و `CMT-4` (اختياري ويمكن تخطيه في القراءة الأولى)

> **ملاحظة:** هذا الملحق **اختياري ويمكن تخطيه في القراءة الأولى**؛ يغطي الداخليات المتقدمة للقنوات الجانبية، وآلة حالة الـ `Nonce` أحادية الاستخدام (`Affine Typestate`) مع نافذة منع الإعادة، والتشفير المغلَّف الكامل مع التزام المفتاح الرباعي **`CMT-4`** (*Key-Committing AEAD*).

### 1. هجمات الذاكرة المخبّأة وتحسينات `LLVM` (`Flush+Reload`، `Branch Synthesis`، و `DSE`)

| المحاولة الساذجة | ما يفعله محسّن `LLVM` أو العتاد | كيف تُصلحه الحزم المدقّقة (`subtle` / `zeroize`) |
| --- | --- | --- |
| `if cond { a } else { b }` أو قناع `bool` | **توليد تفرّع (`Branch Synthesis`):** يستبدل القناع البتّي بتفرّع `jmp` يكسر ثبات الزمن | **`subtle::Choice`:** يخفي القيمة خلف حاجز تحسين يمنع التفرّع |
| `self.0.fill(0)` داخل `Drop` | **حذف الكتابة الميتة (`DSE`):** يحذف التصفير لأن الذاكرة ستُحرَّر فورًا | **`zeroize`:** `ptr::write_volatile` + `compiler_fence` + مسح `len..capacity` |
| جداول بحث `SBOX[secret]` | هجمات **`Flush+Reload`** / **`Prime+Probe`** على ذاكرة `L3` المخبّأة | عتاد `AES-NI`/`ARMv8` أو تنفيذات `Bitsliced` أو `ChaCha20` |

### 2. آلة الحالة أحادية الاستخدام (`Affine Typestate`)، `NonceSequence`، و `AeadOpener`

لمنع تكرار الـ `Nonce` وقت الترجمة، يغلّف `NonceSequence` العدّاد المحصَّن `AesGcmNonceCounter` (المُنشأ من `SecretKeyBytes<12>`) ويُصدر `(AesGcmOutboundNonce, u64)` كقيمة أحادية الاستخدام تُستهلك بالنقل (`move`) عبر `consume_with` (مطابقًا تمامًا لـ [`src/aead/primitives.rs`](../examples/level-09-crypto-pqc/src/aead/primitives.rs)):

```rust
// [خارجي: يتطلب secret-primitives و zeroize (1.9 مع derive)]
use secret_primitives::{AesGcmNonceCounter, AesGcmOutboundNonce, SecretKeyBytes};
use zeroize::ZeroizeOnDrop;

pub const DEFAULT_MAX_MESSAGES: u64 = 1 << 23;

#[derive(Debug, PartialEq, Eq)]
pub enum AeadError { NonceOverflow, RekeyRequired }

#[derive(ZeroizeOnDrop)]
pub struct NonceSequence {
    counter: AesGcmNonceCounter,
    #[zeroize(skip)] emitted: u64,
    #[zeroize(skip)] max_messages: u64,
}

impl NonceSequence {
    pub fn new(static_iv: SecretKeyBytes<12>) -> Self {
        Self::with_limit(static_iv, DEFAULT_MAX_MESSAGES)
    }
    pub fn with_limit(static_iv: SecretKeyBytes<12>, max_messages: u64) -> Self {
        Self { counter: AesGcmNonceCounter::new(*static_iv.as_bytes()), emitted: 0, max_messages }
    }
    pub fn next_nonce(&mut self) -> Result<(AesGcmOutboundNonce, u64), AeadError> {
        if self.emitted >= self.max_messages {
            return Err(AeadError::RekeyRequired);
        }
        let (nonce, seq) = self.counter.next_nonce().ok_or(AeadError::NonceOverflow)?;
        self.emitted += 1;
        Ok((nonce, seq))
    }
}
```

فوق `NonceSequence`، تستخدم قناة الإرسال **`AeadSealer<S>`** سمة مختومة (`mod sealed`) مع `PhantomData<fn() -> S>` للانتقال إلى `RekeyNeeded` عند بلوغ `max_messages`.

وعلى الطرف المقابل، تتحقّق **`AeadOpener`** من نافذة منع الإعادة المنزلقة (`replay_bitmap: u64`) قبل فكّ التشفير لتفادي معالجة الحزم المكرّرة.

ولا تُحدَّث `highest_seq` ولا `replay_bitmap` إلا **بعد** نجاح مصادقة `AES-256-GCM` لمنع تسميم النافذة بحزم مزوّرة:

```rust
// [خارجي: يتطلب aes-gcm (0.11 مع zeroize) و zeroize (1.9) و secret-primitives]
use aes_gcm::{aead::AeadInOut, Aes256Gcm, Nonce};
use secret_primitives::SecretKeyBytes;
use zeroize::{ZeroizeOnDrop, Zeroizing};
pub const AES_GCM_TAG_LEN: usize = 16;
pub struct AeadOpener {
    cipher: Aes256Gcm, static_iv: SecretKeyBytes<12>,
    highest_seq: Option<u64>, replay_bitmap: u64,
}
impl ZeroizeOnDrop for AeadOpener {}
impl AeadOpener {
    fn check_replay(&self, seq: u64) -> Result<(), &'static str> {
        if let Some(hi) = self.highest_seq && seq <= hi {
            let d = hi - seq;
            if d >= 64 || (self.replay_bitmap & (1u64 << d)) != 0 {
                return Err("replay detected");
            }
        }
        Ok(())
    }
    fn accept_seq(&mut self, seq: u64) {
        match self.highest_seq {
            None => (self.highest_seq, self.replay_bitmap) = (Some(seq), 1),
            Some(hi) if seq > hi => {
                let b = &mut self.replay_bitmap;
                *b = b.checked_shl((seq - hi).min(64) as u32).unwrap_or(0) | 1;
                self.highest_seq = Some(seq);
            }
            Some(hi) => self.replay_bitmap |= 1u64 << (hi - seq),
        }
    }
    pub fn open_in_place(
        &mut self, seq: u64, aad: &[u8], buf: &mut Vec<u8>,
    ) -> Result<(), &'static str> {
        self.check_replay(seq)?;
        if buf.len() < AES_GCM_TAG_LEN {
            return Err("ciphertext too short");
        }
        let mut iv = Zeroizing::new(*self.static_iv.as_bytes());
        for (d, s) in iv[4..].iter_mut().zip(seq.to_be_bytes()) { *d ^= s; }
        self.cipher.decrypt_in_place(&Nonce::from(*iv), aad, buf).map_err(|_| "auth failed")?;
        self.accept_seq(seq);
        Ok(())
    }
}
```

### 3. التشفير المغلَّف الإنتاجي (`Wrap-Before-Encrypt`) مع `CMT-4` وفحوصات ما قبل `KMS`

خطّية GHASH و Poly1305 تسمح لمهاجم يملك مفتاحين $K_1, K_2$ ببناء نص مشفّر واحد يُفكّ بنجاح تحت كليهما (هجوم *Invisible Salamanders*).

وفق **Bellare & Hoang (EUROCRYPT 2022)**، نحقّق الالتزام الرباعي **`CMT-4`** باشتقاق `enc_key` ووسم `key_commitment` (`32` بايتًا) عبر `HKDF-SHA256` فوق `(dek, nonce)`.

كما نعزل `SecretKey` كـ `Newtype` محمي بـ `ZeroizeOnDrop` مطابقةً للعقد في [`src/aead/primitives.rs`](../examples/level-09-crypto-pqc/src/aead/primitives.rs) و [`src/aead/envelope.rs`](../examples/level-09-crypto-pqc/src/aead/envelope.rs):

```rust
// [خارجي: يتطلب secret-primitives و stack-buf-primitives و zeroize]
use secret_primitives::SecretKeyBytes;
use stack_buf_primitives::FixedBuf;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretKey(SecretKeyBytes<32>);

pub const DEFAULT_MAX_WRAPPED_DEK_LEN: usize = 1024;
pub struct KekHandle {
    pub slot_id: u32,
    pub key_version: u32,
}

#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KmsError {
    KeyUnavailable { slot_id: u32, key_version: u32 },
    InvalidWrappedDek,
    BufferTooSmall { capacity: usize },
    BackendUnavailable,
}

pub trait KekProvider {
    fn wrap_dek_into(
        &self, kek: &KekHandle, dek: &SecretKey, out: &mut FixedBuf<DEFAULT_MAX_WRAPPED_DEK_LEN>,
    ) -> Result<(), KmsError>;
    fn unwrap_dek(&self, kek: &KekHandle, wrapped: &[u8]) -> Result<SecretKey, KmsError>;
}
```

قبل أي نداء `KMS`، تتحقّق `open_record` من الفتحة والإصدار وسقوف `wrapped_dek` و `ciphertext` وفيضان طول الـ `AAD` بأخطاء مهيكلة.

هذا الترتيب الصارم يمنع استنزاف الذاكرة والنداءات المهدورة إلى `KMS` قبل إثبات سلامة حدود المظروف.

وتطابق الدالة أدناه التوقيع ذا المعاملات الخمسة في [`src/aead/envelope.rs`](../examples/level-09-crypto-pqc/src/aead/envelope.rs) وتُعيد النص الواضح داخل `SecretBuffer`:

```rust
// [خارجي: يتطلب aes-gcm (0.11) و level-09-crypto-pqc]
use aes_gcm::{aead::{Aead, KeyInit, Payload}, Aes256Gcm, Nonce};
use level_09_crypto_pqc::aead::{
    AES_GCM_TAG_LEN as TAG, AesGcmInboundNonce, CtDigest32,
    DEFAULT_MAX_WRAPPED_DEK_LEN as MAX_DEK, EnvelopeError::{self, AuthenticationFailed as Auth, *},
    KekHandle, KekProvider, SealedEnvelope, SecretBuffer, SecretKey,
};
fn envelope_aad_len(rec_len: usize, dek_len: usize) -> Result<usize, EnvelopeError> {
    75usize.checked_add(rec_len).and_then(|n| n.checked_add(dek_len)).ok_or(AadLengthOverflow)
}
pub fn open_record(
    kms: &impl KekProvider, kek: &KekHandle, record_id: &[u8],
    env: &SealedEnvelope, max_plaintext: usize,
) -> Result<SecretBuffer, EnvelopeError> {
    let (wdl, ctl) = (env.wrapped_dek.len(), env.ciphertext.len());
    let max_ct = max_plaintext.saturating_add(TAG);
    if kek.slot_id != env.slot_id {
        return Err(SlotIdMismatch { kek_slot: kek.slot_id, envelope_slot: env.slot_id });
    }
    if kek.key_version != env.key_version {
        return Err(KeyVersionMismatch {
            kek_version: kek.key_version, envelope_version: env.key_version,
        });
    }
    if wdl == 0 { return Err(EmptyWrappedDek); }
    if wdl > MAX_DEK {
        return Err(WrappedDekTooLarge { wrapped_dek_len: wdl, max_wrapped_dek_len: MAX_DEK });
    }
    if ctl < TAG {
        return Err(CiphertextTooShort { ciphertext_len: ctl, min_ciphertext_len: TAG });
    }
    if ctl > max_ct {
        return Err(CiphertextTooLarge { ciphertext_len: ctl, max_ciphertext_len: max_ct });
    }
    envelope_aad_len(record_id.len(), wdl)?;
    let dek: SecretKey = kms.unwrap_dek(kek, &env.wrapped_dek).map_err(KmsFailed)?;
    let inbound = AesGcmInboundNonce::from_bytes(env.nonce);
    let _check = CtDigest32::new(env.key_commitment); // في envelope.rs: CMT-4 + ct_eq
    let cipher = Aes256Gcm::new(dek.as_bytes().into());
    let payload = Payload { msg: &env.ciphertext, aad: record_id };
    let pt = cipher.decrypt(&Nonce::from(*inbound.as_bytes()), payload).map_err(|_| Auth)?;
    Ok(SecretBuffer::new(pt))
}
```

- **`AES-GCM-SIV` (`RFC 8452`):** في البيئات المعرّضة لإعادة استخدام `Nonce` (مثل استعادة لقطات `VM Snapshot`)، يحسب `AES-GCM-SIV` وسمًا اصطناعيًا عبر `POLYVAL` فوق `(AAD, Plaintext)` فلا يكشف تكرار `(Key, Nonce)` سوى تطابق الرسالتين.

### 4. ضوابط المعاملات الحرجة لـ `Argon2id` و `Ed25519` و `X25519`

| الخوارزمية | الخطر العملي الصامت عند الاستدعاء الافتراضي | الضابط الهندسي الإلزامي |
| --- | --- | --- |
| **`Argon2id` (`RFC 9106`)** | معاملات ذاكرة ضعيفة تتيح كسر كلمات المرور على `GPU`/`ASIC` | حدّد `(m, t, p)` صراحةً وفق `OWASP` مع ملح `16 B` من `OsRng` |
| **`Ed25519` (`ed25519-dalek`)** | التحقق غير الصارم يقبل نقاط زمر فرعية صغيرة (`Small-Order`) | استخدم **`VerifyingKey::verify_strict`** دائمًا للتحقق من $S < L$ |
| **`X25519` (`x25519-dalek`)** | نقطة عامة من رتبة صغيرة تُنتج سرًّا مشتركًا صفريًا `[0u8; 32]` | تحقّق صراحةً من **`shared_secret.was_contributory()`** قبل `HKDF` |

---

- لا تستخدم `==` أو فهرسة مصفوفة بمؤشّر سري في مسارات التشفير؛ اعتمد `subtle` للمقارنة والاختيار ثابتي الزمن، وعتاد `AES-NI` أو `ChaCha20` لتفادي هجمات الذاكرة المخبّأة.
- صفّر الأسرار عبر `zeroize` (`write_volatile` + `compiler_fence`) وأخفِها في `Debug`، مع الانتباه لحدود المكدّس و `Swap` و `core dumps`.
- اربط سياق البروتوكول كاملًا في `AAD`، واستخدم عدّادات حتمية لـ 96-bit `Nonce` (`AES-256-GCM`/`ChaCha20-Poly1305`) أو `XChaCha20-Poly1305` (192-bit) للعشوائية، واشتق المفاتيح بـ `HKDF` مع حفظ الجذور في `HSM`/`TPM`/`KMS`.

**المصادر:** [High Assurance Rust](https://highassurance.rs/)، [RFC 5869 (HKDF)](https://datatracker.ietf.org/doc/html/rfc5869)، [NIST SP 800-38D (GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final)، [RFC 8446 §5.5 (TLS 1.3 Limits)](https://datatracker.ietf.org/doc/html/rfc8446#section-5.5)، [RFC 9001 §6.6 (QUIC Limits)](https://datatracker.ietf.org/doc/html/rfc9001#section-6.6)، [RFC 8452 (AES-GCM-SIV)](https://datatracker.ietf.org/doc/html/rfc8452)، [RFC 9106 (Argon2)](https://datatracker.ietf.org/doc/html/rfc9106)، [RustCrypto](https://github.com/RustCrypto) ([`subtle`](https://docs.rs/subtle/)، [`zeroize`](https://docs.rs/zeroize/))، [`cryptoki`](https://docs.rs/cryptoki/)، [`tss-esapi`](https://docs.rs/tss-esapi/)، [OWASP Cryptographic Storage](https://cheatsheetseries.owasp.org/) | **السابق:** [9.1 البروتوكولات الثنائية والتحليل الصفري النسخ](01-binary-protocols-and-zero-copy.md) | **التالي:** [9.2ب أمن الرموز التشفيرية (`JWT`/`JWS`/`JWE`، `PASETO v4`، و `PKCE S256`)](02b-cryptographic-token-security-jwt-paseto-oauth.md) | **الدليل:** [دليل المستوى](./README.md)
