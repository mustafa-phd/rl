# 10.3 النقل الآمن (`TLS 1.3`, `QUIC`, `Noise`) وإدارة المفاتيح العتادية (`HSM` / `TPM` / `PKCS#11`)

حتى مع تشفير النقل الحديث (**`rustls`** لـ TLS 1.3، و **`quinn`** لـ QUIC، و **`snow`** لبروتوكول Noise)، يظل حفظ المفتاح الخاص في ذاكرة العملية (**RAM**) نقطة ضعف قاتلة عند تسرّب الذاكرة؛ الحل المؤسسي هو إبقاء المفتاح **داخل العتاد (`HSM` / `TPM` / `PKCS#11`)** والتعامل معه في Rust عبر **مقبض توقيع معتم (Opaque Signing Handle)**.

## مثال عملي: مقبض مفتاح عتادي معتم (`HSM`/`PKCS#11`) يمنع خروج المفتاح إلى RAM
```rust
struct HsmKeyHandle { slot_id: u32, key_label: &'static str } // مقبض معتم — بلا بايتات سرية ولا Clone/Copy
trait HardwareSigner { fn sign_digest(&self, handle: &HsmKeyHandle, digest: &[u8; 32]) -> Result<[u8; 8], &'static str>; }
struct MockHsm { internal_secret: u64 } // محاكاة HSM/TPM: لا توجد دالة export_key()
impl HardwareSigner for MockHsm {
    fn sign_digest(&self, handle: &HsmKeyHandle, digest: &[u8; 32]) -> Result<[u8; 8], &'static str> {
        if handle.slot_id != 1 || handle.key_label.is_empty() { return Err("unknown HSM slot"); }
        let acc = digest.iter().fold(self.internal_secret ^ handle.slot_id as u64, |a, &b| a.rotate_left(5) ^ b as u64);
        Ok(acc.to_be_bytes())
    }
}
fn main() {
    let hsm = MockHsm { internal_secret: 0xCAFE_BABE_1337_0001 };
    let handle = HsmKeyHandle { slot_id: 1, key_label: "tls-server-ed25519" };
    let sig = hsm.sign_digest(&handle, &[0x42u8; 32]).unwrap();
    assert_eq!(sig.len(), 8);
    println!("HSM signed via slot {}: {:02X?}", handle.slot_id, sig);
}
```

### ربط `rustls::sign::SigningKey` بوحدة `HSM` عبر `cryptoki` (`PKCS#11`)
```rust
// [خارجي: يتطلب حزمتي rustls و cryptoki (PKCS#11)]
use std::sync::{Arc, Mutex};
use cryptoki::{
    mechanism::{eddsa::{EddsaParams, EddsaSignatureScheme}, Mechanism},
    object::ObjectHandle,
    session::Session,
};
use rustls::{sign::{Signer, SigningKey}, SignatureAlgorithm, SignatureScheme};
#[derive(Debug)]
struct Pkcs11Key { session: Arc<Mutex<Session>>, key: ObjectHandle } // مقبض معتم فقط — بلا مفتاح في RAM
impl Signer for Pkcs11Key {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let session = self.session.lock().map_err(|_| rustls::Error::General("PKCS#11 session lock failed".into()))?;
        session
            .sign(&Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure)), self.key, msg)
            .map_err(|_| rustls::Error::General("PKCS#11 sign failed".into()))
    }
    fn scheme(&self) -> SignatureScheme { SignatureScheme::ED25519 }
}
impl SigningKey for Pkcs11Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&SignatureScheme::ED25519).then(|| Box::new(Self { session: Arc::clone(&self.session), key: self.key }) as Box<dyn Signer>)
    }
    fn algorithm(&self) -> SignatureAlgorithm { SignatureAlgorithm::ED25519 }
}
```

> **حزمة عملية:** جرّب مصافحة `Noise_XX` (`snow`) وتصفير الأسرار في [`examples/level-10-security`](../examples/level-10-security).
>
> **مختبر بداية عملي (`Starter Lab`):** طبّق `verify_pinned_fingerprint` وحارس الأسرار `SecretBuf` من اختبارات فاشلة بصفر تبعيات في [`ex-10-hardening`](../exercises/ex-10-hardening/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-10-hardening`.

### خطأ قريب (Near-Miss)
```rust
struct HsmKeyHandle { slot_id: u32 } // غير قابل للاستنساخ (No Clone/Copy)
// ❌ محاولة استنساخ مقبض المفتاح العتادي أو نقله مرتين
fn duplicate_key(h: HsmKeyHandle) -> (HsmKeyHandle, HsmKeyHandle) { (h, h) } // E0382: use of moved value
fn main() { let _ = duplicate_key(HsmKeyHandle { slot_id: 1 }); }
```
**لماذا يفشل؟** عدم اشتقاق `Copy`/`Clone` يفرض الملكية الحصرية على مسار التوقيع، وغياب أي حقل يحمل بايتات المفتاح يمنع استخراجه إلى RAM أو طباعته في السجلات.

## مقارنة بروتوكولات النقل الآمن وطبقات حماية المفاتيح في Rust

| التقنية / الحزمة | الدور الأمني | متى تختارها؟ |
| --- | --- | --- |
| **`rustls`** (**TLS 1.3**) | نقل TCP موثَّق بلا C/OpenSSL مع واجهة `SigningKey` مخصصة لـ HSM | خوادم HTTPS و gRPC و mTLS الإنتاجية |
| **`quinn`** (**QUIC**) | نقل فوق UDP مشفّر بـ TLS 1.3 بلا Head-of-Line Blocking وتبديل شبكة سلس | شبكات متقلبة، HTTP/3، ووصلات منخفضة الكمون |
| **`snow`** (**Noise Protocol**) | مصافحات خفيفة (`Noise_IK`, `Noise_XX`) بأسلوب WireGuard بلا X.509 | شبكات P2P، أنفاق VPN مخصصة، وخدمات مقترنة |
| **`cryptoki` (`PKCS#11`) / `tss-esapi` (`TPM 2.0`)** | تنفيذ التوقيع وفك التشفير داخل شريحة TPM أو HSM معزول | مفاتيح الجذر (Root CA)، هويات الأجهزة، ومفاتيح TLS الحساسة |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا `rustls::sign::SigningKey` + `PKCS#11` أفضل من ملف `.pem`؟** يُرسَل للـ HSM **مدخل التوقيع المُركَّب لرسالة `CertificateVerify` المتضمِّن بصمة المصافحة (Transcript Hash)** وليس مجرّد بصمة خام بطول 32 بايت؛ وحتى لو اخترق المهاجم ذاكرة العملية لا يستطيع سرقة المفتاح الخاص وتشغيل خادم مزوّر!
- **حدود HSM/TPM:** العتاد يمنع **استخراج المفتاح (Key Exfiltration)**، لكنه لا يمنع عملية مخترَقة من طلب توقيعات (**Signing Oracle**)؛ لذا قيّد الوصول بسياسات TPM وراقب معدل التوقيع.

## خطأ شائع

> **الخطأ:** تفعيل `0-RTT` في TLS 1.3 أو QUIC لطلبات غير متكافئة التكرار (مثل تحويل مالي)، أو تعطيل التحقق من اسم المضيف (Hostname Verification).
> **التصحيح:** بيانات `0-RTT` قابلة لهجوم الإعادة (**Replay Attack**) فلا تستخدمها إلا لعمليات قراءة آمنة (`GET` idempotent)، ودع `rustls` يفرض التحقق الكامل من الشهادات (أو تثبيت المفاتيح في `Noise_IK`).

## توقّع النتيجة
في `Noise_IK` (مفتاح الخادم الثابت معروف مسبقًا)، ماذا تُرجع دالة التحقق من البصمة عند تطابق المفتاح وعند تزويره؟
```rust
fn verify_pinned_key(expected: &[u8; 4], received: &[u8; 4]) -> bool {
    expected.iter().zip(received).fold(0u8, |acc, (&a, &b)| acc | (a ^ b)) == 0
}
fn main() { println!("{} | {}", verify_pinned_key(&[1, 2, 3, 4], &[1, 2, 3, 4]), verify_pinned_key(&[1, 2, 3, 4], &[1, 2, 3, 9])); }
```
<details><summary>تحقق من توقعك</summary>

ستطبع **`true | false`**؛ تثبيت المفتاح العام مع مقارنة ثابتة الزمن يُسقط هجوم الرجل في المنتصف (**MITM**) فورًا بلا اعتماد على سلسلة CA خارجية.
</details>

## تحدي
أضف حدًا أقصى للتوقيعات (`max_ops: u32`) لمنع استغلال الـ HSM كـ **Signing Oracle** بحيث يُرجع `Err("rate limit exceeded")` عند تجاوز السقف، واختبر نجاح توقيعين وفشل الثالث في `main`.
<details><summary>الحل المقترح</summary>

```rust
struct RateLimitedHsm { secret: u64, ops: u32, max_ops: u32 }
impl RateLimitedHsm {
    fn sign(&mut self, msg: u64) -> Result<u64, &'static str> {
        if self.ops >= self.max_ops { return Err("rate limit exceeded"); }
        self.ops += 1;
        let mixed = (msg ^ self.secret.rotate_left(13)).wrapping_add(0x9E37_79B9_7F4A_7C15);
        let folded = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        Ok(folded.wrapping_mul(folded.rotate_left(29) | 1) ^ (folded >> 31))
    }
}
fn main() {
    let mut hsm = RateLimitedHsm { secret: 0xAA55, ops: 0, max_ops: 2 };
    let sig0 = hsm.sign(0).unwrap();
    assert!(sig0 != 0 && sig0 != hsm.secret && hsm.sign(2).is_ok());
    assert_eq!(hsm.sign(3), Err("rate limit exceeded"));
    println!("rate-limited HSM verified");
}
```
</details>

---

- اعتمد حزم Rust النقية للنقل: **`rustls`** (TLS 1.3)، **`quinn`** (QUIC)، و **`snow`** (Noise Protocol).
- أبقِ المفاتيح الخاصة داخل **`HSM`/`TPM`/`PKCS#11`** عبر مقابض معتمة (`SigningKey`) بلا تصدير لـ RAM.
- لا تستخدم `0-RTT` للعمليات الحساسة وطبّق سقوف معدل التوقيع لمنع استغلال الـ HSM كـ Signing Oracle.

**المصادر:** `rustls` Docs، `quinn` (RFC 9000)، Noise Protocol (`snow`)، `cryptoki` (`PKCS#11`) & `tss-esapi` (TPM 2.0) | **السابق:** [10.2 دفاعات الذاكرة والقنوات الجانبية](02-memory-mitigations-and-side-channels.md) | **التالي:** [10.4 داخليات Linux المتقدمة](04-advanced-linux-internals-io-uring-and-isolation.md)
