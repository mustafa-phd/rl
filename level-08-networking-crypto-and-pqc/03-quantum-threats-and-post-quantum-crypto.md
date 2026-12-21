# 8.3 التهديدات الكمّية والتشفير ما بعد الكمّي (`Quantum Threats & PQC`)

الحاسوب الكمّي واسع النطاق يكسر خوارزميات المفتاح العام الكلاسيكية (**RSA** و **ECC/X25519/ECDSA**) بالكامل عبر **خوارزمية شور (Shor's Algorithm)**، ويُقلّص أمان التشفير المتماثل والتجزئة إلى النصف عبر **خوارزمية غروفر (Grover's Algorithm)**؛ وبسبب تهديد **"احصد الآن وفُكّ التشفير لاحقًا" (Harvest-Now-Decrypt-Later — HNDL)** يجب الانتقال اليوم إلى **معايير NIST ما بعد الكمّية (ML-KEM / ML-DSA / SLH-DSA)** عبر **تبادل مفاتيح هجين (Hybrid: X25519 + ML-KEM-768)**.

## مثال عملي: دمج مفتاح هجين (Hybrid Key Combiner) بـ Domain Separation وتصفير الأسرار

```rust
use std::collections::hash_map::DefaultHasher;
use std::hash::Hasher;
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};

// حاوية مؤقتة تصفّر سرّ الإدخال المدمج تلقائيًا عند الخروج من النطاق (كما في الدرس 8.2)
struct ZeroizingBuffer([u8; 64]);

impl Drop for ZeroizingBuffer {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            // SAFETY: `byte` مرجع صالح وحصري؛ write_volatile يمنع LLVM من حذف التصفير كـ Dead Store
            unsafe { ptr::write_volatile(byte, 0); }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

// مُجمِّع تعليمي بـ `std` فقط يشرح Domain Separation وتصفير الأسرار دون حزم خارجية
// القاعدة الأمنية: يبقى المفتاح النهائي آمنًا ما دام أحد المكوِّنَين (X25519 أو ML-KEM-768) لم يُكسر!
fn combine_hybrid_secrets(
    x25519_ss: &[u8; 32],
    mlkem_ss: &[u8; 32],
    context: &[u8],
) -> Result<[u8; 32], &'static str> {
    if context.is_empty() {
        return Err("context label must not be empty");
    }

    // تجميع السرَّين في مخزن مؤقت يُصفَّر حتميًا عند انتهاء الدالة (Drop)
    let mut ikm = ZeroizingBuffer([0u8; 64]);
    ikm.0[..32].copy_from_slice(x25519_ss);
    ikm.0[32..].copy_from_slice(mlkem_ss);

    // اشتقاق 32 بايت (4 جولات × 8 بايت) مع طول كل حقل وعداد الجولة لـ Domain Separation
    let mut out = [0u8; 32];
    for (round, chunk) in out.chunks_exact_mut(8).enumerate() {
        let mut h = DefaultHasher::new();
        h.write(b"hybrid-kdf-teaching-v1");
        h.write(&(context.len() as u64).to_le_bytes());
        h.write(context);
        h.write(&(x25519_ss.len() as u64).to_le_bytes());
        h.write(&ikm.0[..32]);
        h.write(&(mlkem_ss.len() as u64).to_le_bytes());
        h.write(&ikm.0[32..]);
        h.write(&[round as u8]);
        chunk.copy_from_slice(&h.finish().to_le_bytes());
    }
    Ok(out)
} // هنا يُستدعى Drop على `ikm` فتُصفَّر الـ 64 بايت السرية تلقائيًا

fn main() {
    let classical = [0x11u8; 32];
    let pqc = [0x22u8; 32];

    let key_v1 = combine_hybrid_secrets(&classical, &pqc, b"X25519-MLKEM768-v1")
        .expect("non-empty context should succeed");
    let key_v2 = combine_hybrid_secrets(&classical, &pqc, b"X25519-MLKEM768-v2")
        .expect("non-empty context should succeed");

    assert_ne!(key_v1, classical);
    assert_ne!(key_v1, pqc);
    assert_ne!(key_v1, key_v2); // سياق مختلف يُنتج مفتاحًا مختلفًا (Domain Separation)
    assert!(combine_hybrid_secrets(&classical, &pqc, b"").is_err());

    println!("hybrid key derived ({} bytes)", key_v1.len());
}
```

> **حدود المثال التعليمي:** يوضّح هذا الكود بـ `std` فقط مبدأ **فصل النطاق (`Domain Separation`)** وتصفير المخزن السري المؤقت دون حزم خارجية؛ أما في الإنتاج فلا تستخدم `DefaultHasher` للتشفير أبدًا، بل استبدله بـ **`HKDF-SHA256`** كما في المثال التالي.

### تبادل مفاتيح هجين حقيقي في Rust (`X25519 + ML-KEM-768` + `HKDF-SHA256`)

```rust
// [خارجي: يتطلب حزم ml-kem (0.3 مع ميزتي getrandom و zeroize — FIPS 203) و x25519-dalek و hkdf و sha2 و zeroize]
use hkdf::Hkdf;
use ml_kem::{kem::{Decapsulate, Encapsulate, Kem}, MlKem768};
use sha2::Sha256;
use zeroize::Zeroizing;

// 1) توليد مفتاحَي ML-KEM-768 وتغليف/فك تغليف السرّ الكمّي المشترك
let (dk, ek) = MlKem768::generate_keypair();
let (ct, sender_ss) = ek.encapsulate();
let receiver_ss = dk.decapsulate(&ct);

// 2) دمج السرّ الكلاسيكي (X25519) + الكمّي (ML-KEM-768) عبر HKDF-SHA256 مع Domain Separation
let mut ikm = Zeroizing::new([0u8; 64]); // يُصفَّر تلقائيًا عند الخروج من النطاق
ikm[..32].copy_from_slice(x25519_shared.as_bytes());
ikm[32..].copy_from_slice(sender_ss.as_slice());
let hk = Hkdf::<Sha256>::new(Some(b"X25519MLKEM768"), &ikm[..]);
let mut session_key = [0u8; 32];
hk.expand(b"session-key", &mut session_key).expect("valid len");
```

### توقيع رقمي ما بعد كمّي في Rust (`ML-DSA-65` — FIPS 204)

```rust
// [خارجي: يتطلب حزمة ml-dsa (FIPS 204) مع features = ["getrandom", "zeroize"]]
use ml_dsa::{ExpandedSigningKey, Generate, MlDsa65, SigningKey};

// 1) توليد مفتاح توقيع (يُصفَّر تلقائيًا عبر ZeroizeOnDrop) وتوسيعه للتوقيع مع سياق
let sk = SigningKey::<MlDsa65>::generate();
let expanded = ExpandedSigningKey::<MlDsa65>::from_seed(sk.as_seed());
let vk = expanded.verifying_key();

// 2) التوقيع مع سياق فصل النطاق (FIPS 204 Context، حتى 255 بايت) لمنع إعادة استخدام التوقيع بين البروتوكولات
let msg = b"release-manifest-v1";
let ctx = b"firmware-sign-v1";
let sig = expanded.sign_deterministic(msg, ctx).expect("ctx <= 255 bytes");

// 3) التحقق من التوقيع بنفس الرسالة والسياق؛ أي تغيير في الرسالة أو السياق يُبطل التحقق
assert!(vk.verify_with_context(msg, ctx, &sig));
assert!(!vk.verify_with_context(msg, b"other-context", &sig));
```

> **تطبيق عملي قابل للتشغيل:** نفّذ الكود الحقيقي والمترجَم لتغليف `ML-KEM-768` (FIPS 203) والدمج الهجين عبر `HKDF-SHA256` وتوقيع `ML-DSA-65` (FIPS 204) مع عزل السياق في [`src/pqc.rs`](../examples/level-08-crypto-pqc/src/pqc.rs) ضمن حزمة [`level-08-crypto-pqc`](../examples/level-08-crypto-pqc/) عبر:
> `cargo test --manifest-path examples/Cargo.toml -p level-08-crypto-pqc`

### خطأ قريب (Near-Miss)

```rust
// ❌ تمرير سر بطول خاطئ إلى دالة تشترط طولًا ثابتًا (32 بايت) للمفتاح المشترك
fn derive_session(secret: &[u8; 32]) -> u8 { secret[0] }

fn main() {
    let truncated_key = [0u8; 16]; // 128-bit فقط (غير كافٍ ضد خوارزمية غروفر!)
    let _ = derive_session(&truncated_key); // خطأ ترجمة E0308: expected `[u8; 32]`, found `[u8; 16]`
}
```

**لماذا يفشل؟** نظام الأنواع الثابت (`[u8; 32]`) يمنع تمرير مفتاح مقصوص (128-bit) مكان مفتاح 256-bit؛ وهذه القاعدة أساسية ضد **غروفر** الذي يُخفض أمان 128-bit إلى 64-bit فقط!

## مقارنة التهديدات الكمّية ومعايير NIST ما بعد الكمّية (PQC)

| الفئة / الخوارزمية | التهديد الكمّي | التأثير العملي | البديل المعياري الآمن كمّيًا |
| --- | --- | --- | --- |
| **RSA / DH / ECDH (X25519)** | **خوارزمية شور (Shor)** | كسر كامل بزمن متعدد الحدود | **ML-KEM (Kyber — FIPS 203)** (تغليف مفاتيح بالشبكات Lattice) |
| **RSA-Sign / ECDSA / Ed25519** | **خوارزمية شور (Shor)** | تزوير التوقيعات بالكامل | **ML-DSA (Dilithium — FIPS 204)** أو **SLH-DSA (SPHINCS+ — FIPS 205)** |
| **AES-128** | **خوارزمية غروفر (Grover)** | تسريع تربيعي يُنصف بتّات الأمان (`128 → 64`) | **AES-256** أو **ChaCha20-Poly1305 (256-bit)** (يبقى 128-bit أمانًا كمّيًا) |
| **SHA-256** | **غروفر** (بحث عكسي) | تحتفظ تجزئات 256-bit بمقاومة Preimage قدرها 128-bit (تُنصف من 256-bit) | **SHA-384 / SHA-512 / SHA3-384 / SHA3-512** لهامش أمان أكبر طويل الأمد |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نبدأ اليوم رغم عدم وجود حاسوب كمّي يكسر RSA-2048 حاليًا؟** بسبب هجوم **Harvest-Now-Decrypt-Later (HNDL)**: يستطيع المهاجم تسجيل حركة TLS المشفّرة اليوم وتخزينها، ثم فك تشفيرها بعد 10 سنوات عند نضوج الحواسيب الكمّية! البيانات السرية طويلة العمر (طبية، مالية، حكومية) في خطر **اليوم** (بينما التوقيعات الرقمية لا تتأثر بـ HNDL بأثر رجعي إلا عند التوثيق طويل الأمد).
- **لماذا الهجين (Hybrid: X25519 + ML-KEM-768) أفضل من ML-KEM وحده حاليًا؟** لأنه يجمع نضج X25519 المثبَت لعقود مع مقاومة ML-KEM للكمّ؛ حتى لو اكتُشفت ثغرة رياضية في أحدهما، يظل الاتصال محميًا بالآخر (هذا هو المعيار المعتمد في **TLS 1.3** و **`rustls`** و Chrome/Cloudflare).
- **الفرق بين ML-DSA و SLH-DSA:** **ML-DSA** أسرع وأصغر توقيعًا (~3.3 KB أي 3,309 بايت لـ `ML-DSA-65`، وبنطاق ~2.4–4.6 KB عبر `ML-DSA-44/65/87`) ويعتمد على الشبكات (Lattices)، أما **SLH-DSA** فـ Stateless Hash-Based (أكبر حجمًا بنطاق ~7.8–49.9 KB — مع الإشارة إلى أن ~8–17 KB تخصّ مجموعات المعاملات 128-bit فقط — وأبطأ)، لكنه لا يعتمد إلا على أمان دوال التجزئة فقط — مثالي كخيار احتياطي لتوقيع البرمجيات الثابتة (Firmware/Root CA).

## خطأ شائع

> **الخطأ:** دمج سرّي X25519 و ML-KEM بعملية `XOR` خام مباشرة كمفتاح AES دون KDF أو Domain Separation.
> **التصحيح:** `XOR` البسيط لا يوفّر خصائص عشوائية متجانسة وقد يسقط أمام هجمات إعادة التوجيه إن لم يُدمج مع سياق الجلسة؛ استخدم دائمًا **HKDF-SHA256** أو **SHA3** فوق كلا السرّين مع نص الجلسة ووسم Domain Separation (كما في مسودة IETF `X25519MLKEM768`).

## توقّع النتيجة

إذا كان لديك مفتاح متماثل بطول 256-bit ومفتاح آخر بطول 128-bit، كم بت أمان فعلي يبقى لكل منهما تحت **خوارزمية غروفر**؟

```rust
fn post_quantum_symmetric_bits(classical_bits: u32) -> u32 {
    classical_bits / 2 // خوارزمية غروفر تخفض البحث من 2^n إلى 2^(n/2)
}

fn main() {
    println!("AES-128 -> {}-bit, AES-256 -> {}-bit",
        post_quantum_symmetric_bits(128),
        post_quantum_symmetric_bits(256));
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`AES-128 -> 64-bit, AES-256 -> 128-bit`**؛ ولذلك يُعَدّ **AES-256** (أو مفاتيح 256-bit) آمنًا كمّيًا لأن $2^{128}$ عملية كمّية تبقى غير ممكنة عمليًا، بينما `AES-128` يهبط إلى $2^{64}$ غير الآمن!

</details>

## تحدي

اكتب هيكل `HybridHandshake` يحمل مفتاحَي تبادل (`x25519_ok: bool`, `mlkem_ok: bool`) ودالة `fn is_quantum_safe(&self) -> bool` لا تُرجع `true` إلا إذا نجح المكوّن ما بعد الكمّي، ودالة `fn is_hybrid_complete(&self) -> bool` تشترط نجاح كليهما معًا، وتحقق من كل الحالات الأربع في `main`.

<details>
<summary>الحل المقترح</summary>

```rust
struct HybridHandshake {
    x25519_ok: bool,
    mlkem_ok: bool,
}

impl HybridHandshake {
    fn is_quantum_safe(&self) -> bool { self.mlkem_ok }
    fn is_hybrid_complete(&self) -> bool { self.x25519_ok && self.mlkem_ok }
}

fn main() {
    let none = HybridHandshake { x25519_ok: false, mlkem_ok: false };
    let classic_only = HybridHandshake { x25519_ok: true, mlkem_ok: false };
    let pqc_only = HybridHandshake { x25519_ok: false, mlkem_ok: true };
    let hybrid = HybridHandshake { x25519_ok: true, mlkem_ok: true };

    assert!(!none.is_quantum_safe());
    assert!(!none.is_hybrid_complete());
    assert!(!classic_only.is_quantum_safe());
    assert!(!classic_only.is_hybrid_complete());
    assert!(pqc_only.is_quantum_safe());
    assert!(!pqc_only.is_hybrid_complete());
    assert!(hybrid.is_quantum_safe() && hybrid.is_hybrid_complete());
    println!("hybrid handshake policy verified");
}
```

</details>

---

- **شور** تكسر RSA و ECC بالكامل؛ **غروفر** تنصف أمان المتماثل والتجزئة (لذا استخدم مفاتيح 256-bit و SHA-384+).
- اعتمد معايير NIST الرسمية: **ML-KEM (FIPS 203)** لتغليف المفاتيح، و **ML-DSA (FIPS 204)** / **SLH-DSA (FIPS 205)** للتوقيعات.
- واجه خطر **HNDL** اليوم عبر **تبادل مفاتيح هجين (`X25519 + ML-KEM-768`)** مدموج بـ **HKDF** مع تصفير فوري للأسرار (`zeroize`).

**المصادر:** معايير NIST (FIPS 203 / 204 / 205)، RustCrypto (`ml-kem`, `ml-dsa`, `slh-dsa`)، `rustls` Hybrid PQC Docs | **التالي:** [8.4 الاختبار العشوائي (`cargo-fuzz`) وتحصين سلسلة التوريد](04-fuzzing-and-supply-chain-hardening.md)
