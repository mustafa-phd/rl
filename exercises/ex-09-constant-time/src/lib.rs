//! # مختبر المستوى 9: الشبكات الثنائية، التشفير ثابت الزمن، PQC، الاختبار العشوائي، والمحلّلات المحصَّنة
//!
//! الهدف: تطبيق ركائز المستوى 9 بالكامل (الدروس `9.1` حتى `9.5`) بصفر تبعيات خارجية:
//! 1. **درس 9.1 (`framing`):** محلّل الإطارات المحدود الصفري النسخ (`FrameHeader`، `BoundedFrame<'a>`،
//!    `parse_bounded_frame`) بترتيب `Big-Endian` وفحص الترويسة والإصدار و `MAX_PAYLOAD` قبل الاقتطاع.
//! 2. **درس 9.2 (`lib.rs`):** بدائيات التشفير التعليمية: `ct_eq`، `ct_select`، `zeroize_bytes`،
//!    و `SecretBuf<N>` (تصفير عبر `write_volatile` و `compiler_fence(Ordering::SeqCst)` وحجب `Debug`).
//! 3. **درس 9.3 (`pqc`):** مُجمِّع دخل `KDF` الهجين المفصول النطاق (`build_hybrid_kdf_input`)،
//!    وأحجام معاملات **NIST FIPS 203/204/205** (`fips_param_sizes`)، وفحص ميزانية السلك (`hybrid_x25519_mlkem768_fits_mtu`).
//! 4. **درس 9.4 (`fuzzing`):** دالة هدف اختبار عشوائي لتيار `TLV` بلا `panic!` وبسقف سجلات
//!    (`fuzz_parse_tlv`، `TlvRecord<'a>`) مع عينات تراجع واختبار تفاضلي.
//! 5. **درس 9.5 (`binary_vm`):** محلّل ترويسة `ELF64` المحصَّن (`parse_elf64_magic_and_class`)
//!    وآلة البايت كود المكدسية المقاسة بالوقود (`Vm::exec_bounded`).
//! 6. **أمن الرموز (`tokens`):** التحقق الصارم من ترويسات ومطالبات `JWT` (`validate_jwt_header`،
//!    `validate_jwt_claims`)، وحساب طول وترميز `PAE` القياسي (`pae_encoded_len`، `pae_encode`)،
//!    ومقارنة بصمة `PKCE S256` بزمن ثابت (`ct_verify_pkce_s256_digest`).
//! 7. **مشروع المرحلة (`milestone`):** بوابة تحقق محصَّنة تجمع التأطير الثنائي الصفري النسخ،
//!    وتحقق `JWT`، وتأطير `PAE`، والمصادقة ثابتة الزمن فوق سياق جلسة هجينة (`verify_gateway_packet`).
//! 8. **تدريبات أخطاء المترجم (`drills/`):** 4 ملفات Rustlings-style مستقلة (`01` حتى `04`)
//!    لإصلاح مصائد الملكية ومدد الصلاحية وآلة الحالة المختومة في واجهات التشفير (`drills_compile_and_pass`).
//!
//! > **تنبيه أمني (للتعلّم فقط — ليس للإنتاج):**
//! > التطبيقات اليدوية لـ `ct_eq` و `ct_select` هنا **تعليمية فقط** لفهم الآلية؛
//! > لأن محسّن **LLVM** قد يعيد إدخال تفرّعات شرطية أو تحويل عمليات البت أثناء
//! > التحسين دون ضمان تشفيري رسمي. في كود الإنتاج استخدم دائمًا الحزم المدقَّقة:
//! > `subtle::ConstantTimeEq` و `subtle::ConditionallySelectable` للمقارنة والاختيار
//! > ثابتَي الزمن، وحزمة `zeroize` (مثل `zeroize::Zeroizing` / `ZeroizeOnDrop`)
//! > لتصفير الأسرار بأمان (راجع درس 9.2).
//!
//! شغّل الاختبارات من جذر المستودع:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time
//! ```
//! أو من داخل مجلد `exercises/`:
//! ```text
//! cargo test -p ex-09-constant-time
//! ```

#[forbid(unsafe_code)]
pub mod binary_vm;
#[forbid(unsafe_code)]
pub mod framing;
#[forbid(unsafe_code)]
pub mod fuzzing;
#[forbid(unsafe_code)]
pub mod milestone;
#[forbid(unsafe_code)]
pub mod pqc;
#[forbid(unsafe_code)]
pub mod tokens;

pub use binary_vm::{
    Elf64Summary, ElfError, Endianness, MAX_VM_STACK, Op, Vm, VmError, parse_elf64_magic_and_class,
};
pub use framing::{
    BoundedFrame, FrameError, FrameHeader, MAX_PAYLOAD, PROTOCOL_VERSION, parse_bounded_frame,
};
pub use fuzzing::{MAX_TLV_RECORDS, TlvError, TlvRecord, fuzz_parse_tlv};
pub use milestone::{
    GatewayError, GatewayPolicy, HybridSessionContext, VerifiedGatewayRequest,
    compute_educational_gateway_tag, verify_gateway_packet,
};
pub use pqc::{
    HybridCombinerError, MAX_PQC_CT_LEN, MLKEM768_CT_LEN, MLKEM768_EK_LEN, PqcParamSizes,
    PqcScheme, SHARED_SECRET_LEN, SUITE_X25519_MLKEM768, X25519_KEY_LEN, build_hybrid_kdf_input,
    fips_param_sizes, hybrid_x25519_mlkem768_fits_mtu,
};
pub use tokens::{
    DEFAULT_MAX_TOKEN_AGE_SECS, JwtAudienceView, JwtClaimsView, JwtHeaderView, JwtPolicy,
    MAX_LEEWAY_SECS, TokenValidationError, ct_verify_pkce_s256_digest, pae_encode, pae_encoded_len,
    validate_jwt_claims, validate_jwt_header,
};

use std::fmt;

/// قارن شريحتي بايتات بزمن ثابت دون خروج مبكر عند أول بايت مختلف.
///
/// - إذا اختلف الطولان، أعد `false`.
/// - إذا تساوى الطولان، افحص جميع البايتات بتراكم بتّي ثابت الزمن مع حاجز تحسين تعليمي
///   (`std::hint::black_box`) لمنع التوقّف المبكر.
///
/// **ملاحظة تعليمية:** `std::hint::black_box` تلميح قياس أداء ولا يقدّم ضمانًا تشفيريًا
/// رسميًا ضد تحسينات المترجم؛ هذا التطبيق اليدوي للتدريب فقط لأن LLVM قد يعيد إدخال
/// تفرّعات أثناء التحسين. في الإنتاج استخدم `subtle::ConstantTimeEq` (راجع الدرس 9.2).
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    todo!("نفّذ المقارنة ثابتة الزمن دون خروج مبكر وفق المواصفة في تعليق التوثيق")
}

/// اختر `a` إذا كان البتّ الأدنى `choice & 1 == 1` وإلا `b` بدون تفرّع شرطي (`if`).
///
/// - يجب أن يعتمد الاختيار على البتّ الأدنى فقط (`choice & 1`) عبر قناع بتّي وحاجز تحسين تعليمي
///   (`std::hint::black_box`) بحيث تختار القيم الفردية `a` والزوجية `b`.
///
/// **ملاحظة تعليمية:** نستخدم `choice: u8` مع `choice & 1` بدل `bool` لتفادي تحفيز LLVM
/// على توليد تفرّع شرطي من نوع منطقي، غير أن `std::hint::black_box` تلميح قياس أداء ولا يقدّم
/// ضمانًا تشفيريًا رسميًا؛ لذا يظل هذا التطبيق للتدريب فقط لأن LLVM قد يحوّل القناع البتّي إلى
/// تفرّع شرطي على بعض الأهداف. في الإنتاج استخدم `subtle::ConditionallySelectable` (راجع الدرس 9.2).
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 {
    todo!("نفّذ الاختيار البتّي بلا تفرّع شرطي وفق المواصفة في تعليق التوثيق")
}

/// صفّر جميع بايتات المخزن بطريقة تمنع المترجم من حذف الكتابة (`Dead Store Elimination`)
/// أو إعادة ترتيبها قبل انتهاء الاستخدام.
///
/// **ملاحظة إنتاجية:** في الأنظمة الإنتاجية استخدم حزمة `zeroize` (مثل `zeroize::Zeroize`
/// و `zeroize::Zeroizing`) للتعامل مع حواجز التحسين والسعة الاحتياطية بأمان.
pub fn zeroize_bytes(buf: &mut [u8]) {
    // ثابت مكسور عمدًا: لا يصفّر البايتات!
    let _ = buf;
}

/// مخزن أسرار ثابت الحجم يحجب محتواه في `Debug` (يطبع `"SecretBuf([REDACTED])"`)
/// ويصفّر ذاكرته تلقائيًا عند `Drop`.
#[repr(transparent)]
pub struct SecretBuf<const N: usize> {
    bytes: [u8; N],
}

impl<const N: usize> SecretBuf<N> {
    pub fn new(bytes: [u8; N]) -> Self {
        Self { bytes }
    }

    pub fn as_bytes(&self) -> &[u8; N] {
        &self.bytes
    }

    /// قارن سرّين بزمن ثابت باستخدام `ct_eq`.
    pub fn constant_time_eq(&self, other: &Self) -> bool {
        ct_eq(&self.bytes, &other.bytes)
    }
}

impl<const N: usize> fmt::Debug for SecretBuf<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // ثابت مكسور عمدًا: يسرّب بايتات السر في سجلات التنقيح!
        f.debug_tuple("SecretBuf").field(&self.bytes).finish()
    }
}

impl<const N: usize> Drop for SecretBuf<N> {
    fn drop(&mut self) {
        // ثابت مكسور عمدًا: لا يصفّر البايتات!
        // TODO: صفّر بايتات المخزن عبر zeroize_bytes(&mut self.bytes) عند انتهاء عمر SecretBuf
        let _ = &mut self.bytes;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_eq_matches_standard_equality() {
        assert!(ct_eq(b"", b""));
        let secret = b"secret-token-123";
        assert!(ct_eq(secret, secret));
        // قلب كل بايت (البداية والداخل والنهاية) بالاتجاهين لمنع تمرير المقارنات الجزئية
        for idx in 0..secret.len() {
            let mut flipped = *secret;
            flipped[idx] ^= 0x01;
            assert!(
                !ct_eq(secret, &flipped),
                "expected mismatch when flipping byte {idx}"
            );
            assert!(
                !ct_eq(&flipped, secret),
                "expected symmetric mismatch when flipping byte {idx}"
            );
        }
        assert!(!ct_eq(b"short", b"longer"));
        // بادئة مطابقة بطول مختلف بالاتجاهين لمنع تمرير حلول zip بلا فحص طول
        assert!(!ct_eq(b"secret", b"secret-longer"));
        assert!(!ct_eq(b"secret-longer", b"secret"));
        assert!(!ct_eq(b"", b"x"));
        assert!(!ct_eq(b"x", b""));
    }

    #[test]
    fn ct_select_picks_without_branching() {
        assert_eq!(ct_select(1, 0xAA, 0x55), 0xAA);
        assert_eq!(ct_select(0, 0xAA, 0x55), 0x55);
        assert_eq!(ct_select(1, 0, 255), 0);
        assert_eq!(ct_select(0, 0, 255), 255);
        // تقنيع البتّات العليا عبر (choice & 1): القيم الزوجية تختار b والفردية تختار a
        assert_eq!(ct_select(2, 0xAA, 0x55), 0x55);
        assert_eq!(ct_select(3, 0xAA, 0x55), 0xAA);
        assert_eq!(ct_select(0xFE, 0x12, 0x34), 0x34);
        assert_eq!(ct_select(0xFF, 0x12, 0x34), 0x12);
    }

    #[test]
    fn zeroize_bytes_wipes_entire_slice() {
        let mut key = [0xDE, 0xAD, 0xBE, 0xEF, 0x42];
        zeroize_bytes(&mut key);
        assert_eq!(key, [0u8; 5]);
    }

    #[test]
    fn secret_buf_redacts_debug_and_compares_in_constant_time() {
        let s1 = SecretBuf::new([0x11, 0x22, 0x33, 0x44]);
        let s2 = SecretBuf::new([0x11, 0x22, 0x33, 0x44]);
        let s3 = SecretBuf::new([0x11, 0x22, 0x33, 0x99]);

        assert_eq!(s1.as_bytes(), &[0x11, 0x22, 0x33, 0x44]);
        assert!(s1.constant_time_eq(&s2));
        assert!(!s1.constant_time_eq(&s3));

        let dbg = format!("{s1:?}");
        assert_eq!(dbg, "SecretBuf([REDACTED])");
        assert!(!dbg.contains("17")); // 0x11 == 17 لا يجب أن يظهر في المخرج

        // التحقق الحتمي من تصفير بايتات المخزن فعليًا عند Drop دون استخدام بعد التحرير (سليم تحت Miri)
        let mut slot = std::mem::MaybeUninit::new(SecretBuf::new([0xA5u8; 16]));
        // SAFETY: `slot` مُهيَّأ بقيمة `SecretBuf<16>` صالحة؛ نستدعي `drop_in_place` مرة واحدة،
        // وبما أن `SecretBuf<16>` مُوسَم بـ `#[repr(transparent)]` فوق `[u8; 16]` فلا توجد حشوة
        // غير مهيَّأة، وتبقى ذاكرة المكدس حيّة في `slot` لقراءة البايتات بـ `read_volatile` بعد الهدم.
        let wiped = unsafe {
            std::ptr::drop_in_place(slot.as_mut_ptr());
            std::ptr::read_volatile(slot.as_ptr().cast::<[u8; 16]>())
        };
        assert_eq!(
            wiped, [0u8; 16],
            "SecretBuf::drop يجب أن يصفّر جميع بايتات المخزن عند الهدم"
        );
    }

    #[test]
    fn secret_buf_zeroizes_memory_during_panic_unwind() {
        let mut slot = std::mem::MaybeUninit::new(SecretBuf::new([0xA5u8; 16]));

        struct DropOnUnwind(*mut SecretBuf<16>);
        impl Drop for DropOnUnwind {
            fn drop(&mut self) {
                // SAFETY: `self.0` يشير إلى قيمة `SecretBuf<16>` مهيَّأة داخل `slot`،
                // ويُستدعى `drop_in_place` مرة واحدة بالضبط أثناء فك المكدس (`unwind`).
                unsafe {
                    std::ptr::drop_in_place(self.0);
                }
            }
        }

        let slot_ptr = slot.as_mut_ptr();
        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = DropOnUnwind(slot_ptr);
            panic!("محاكاة فزع متعمّد لاختبار تصفير SecretBuf أثناء فك المكدس");
        }));
        assert!(
            unwind.is_err(),
            "يجب التقاط حالة الفزع للتحقق من تصفير SecretBuf أثناء فك المكدس"
        );

        // SAFETY: `slot` هُدِم مرة واحدة أثناء فك المكدس عبر `DropOnUnwind::drop`،
        // وبما أن `SecretBuf<16>` مُوسَم بـ `#[repr(transparent)]` فوق `[u8; 16]` فلا توجد حشوة
        // غير مهيَّأة، وتبقى ذاكرة المكدس حيّة في `slot` لقراءة البايتات بـ `read_volatile`.
        let wiped = unsafe { std::ptr::read_volatile(slot.as_ptr().cast::<[u8; 16]>()) };
        assert_eq!(
            wiped, [0u8; 16],
            "SecretBuf::drop يجب أن يصفّر جميع بايتات المخزن حتى أثناء فك المكدس (unwind)"
        );
    }

    fn verify_drill_source_invariants(file_name: &str, raw_src: &str) -> Result<(), String> {
        let parsed = ex_guard_kit::ParsedSource::parse(raw_src)?;

        match file_name {
            "01_oneshot_nonce_move.rs" => {
                if !parsed.contains_ident("OneShotNonce") || !parsed.contains_ident("NonceCounter")
                {
                    return Err(
                        "انتهاك بنية التدريب: يجب الإبقاء على `OneShotNonce` و`NonceCounter` في التدريب 01."
                            .to_string(),
                    );
                }
                if parsed.struct_has_derive("OneShotNonce", "Copy")
                    || parsed.struct_has_derive("OneShotNonce", "Clone")
                    || parsed.has_trait_impl_for("Copy", "OneShotNonce")
                    || parsed.has_trait_impl_for("Clone", "OneShotNonce")
                {
                    return Err(
                        "انتهاك أحادية الاستخدام: يُمنع إضافة `Copy` أو `Clone` إلى `OneShotNonce` في التدريب 01."
                            .to_string(),
                    );
                }
                let seal_body = parsed.unique_fn_body(file_name, "seal_record")?;
                if !seal_body.param_is_owned_type("OneShotNonce") {
                    return Err(
                        "انتهاك دلالات النقل: يجب أن تستهلك `seal_record` المعامل `OneShotNonce` بالقيمة لا بالمرجع."
                            .to_string(),
                    );
                }
                let main_body = parsed.unique_fn_body(file_name, "main")?;
                if main_body.count_calls("next_nonce") < 2
                    || main_body.count_calls("seal_record") < 2
                    || !main_body.contains_macro_call("assert_ne")
                {
                    return Err(
                        "انتهاك استخراج Nonce مستقل: يجب أن يستدعي `main` الدالة `next_nonce()` مرتين على الأقل و`seal_record` مرتين مع `assert_ne!`."
                            .to_string(),
                    );
                }
            }
            "02_sealed_key_typestate.rs" => {
                if !parsed.has_pub_sealed_unit_struct("Unverified")
                    || !parsed.has_pub_sealed_unit_struct("Verified")
                {
                    return Err(
                        "انتهاك ثابت الإغلاق: يجب الإبقاء على `pub struct Unverified(());` و`pub struct Verified(());` في التدريب 02."
                            .to_string(),
                    );
                }
                if !parsed.struct_all_fields_private(
                    "KeyEnvelope",
                    &["key_bytes", "binding_tag", "_state"],
                ) || !parsed.struct_is_encapsulated_in_mod("KeyEnvelope")
                {
                    return Err(
                        "انتهاك التغليف في التدريب 02: يجب أن تبقى جميع حقول `KeyEnvelope` (`key_bytes`, `binding_tag`, `_state`) خاصة تمامًا ومعزولة داخل وحدة متداخلة بعيدًا عن `main`."
                            .to_string(),
                    );
                }
                let Some(verify_body) = parsed.method_body("KeyEnvelope", "verify_binding") else {
                    return Err(
                        "انتهاك بوابة التحقق: يجب الإبقاء على `KeyEnvelope::verify_binding` في التدريب 02."
                            .to_string(),
                    );
                };
                if !verify_body.has_attr_path("must_use")
                    || !verify_body.sig_contains_ident("Verified")
                {
                    return Err(
                        "انتهاك انتقال الحالة: يجب الإبقاء على `#[must_use]` وإرجاع `KeyEnvelope<Verified>` في `verify_binding`."
                            .to_string(),
                    );
                }
                let decrypt_body = parsed.unique_fn_body(file_name, "decrypt_with_verified")?;
                if !decrypt_body.sig_contains_ident("KeyEnvelope")
                    || !decrypt_body.sig_contains_ident("Verified")
                {
                    return Err(
                        "انتهاك توقيع فك التشفير: يجب أن تقبل `decrypt_with_verified` النوع `&KeyEnvelope<Verified>` فقط."
                            .to_string(),
                    );
                }
                let main_body = parsed.unique_fn_body(file_name, "main")?;
                if !main_body.contains_call("verify_binding")
                    || !main_body.contains_call("decrypt_with_verified")
                    || !main_body.contains_macro_call("assert_eq")
                {
                    return Err(
                        "انتهاك تدفق التحقق في `main`: يجب تمرير الغلاف عبر `verify_binding` ثم `decrypt_with_verified` مع `assert_eq!`."
                            .to_string(),
                    );
                }
            }
            "03_zero_copy_tlv_lifetime.rs" => {
                if !parsed.contains_ident("TlvSlice") || !parsed.contains_ident("parse_first_tlv") {
                    return Err(
                        "انتهاك بنية التدريب: يجب الإبقاء على `TlvSlice` و`parse_first_tlv` في التدريب 03."
                            .to_string(),
                    );
                }
                if parsed.contains_call("to_vec")
                    || parsed.contains_ident("Vec")
                    || parsed.contains_path(&["Box", "leak"])
                    || parsed.has_static_or_static_lifetime()
                {
                    return Err(
                        "انتهاك الصفرية في النسخ: يُمنع التخصيص بـ `Vec`/`to_vec` أو التسريب بـ `Box::leak` أو `'static` في التدريب 03."
                            .to_string(),
                    );
                }
                let extract_body = parsed.unique_fn_body(file_name, "extract_first_tlv")?;
                if !extract_body.sig_contains_ident("TlvSlice")
                    || !extract_body.contains_call("parse_first_tlv")
                {
                    return Err(
                        "انتهاك استخراج TLV: يجب أن تعيد `extract_first_tlv` النوع `Option<TlvSlice<'a>>` وتفوّض إلى `parse_first_tlv`."
                            .to_string(),
                    );
                }
                let main_body = parsed.unique_fn_body(file_name, "main")?;
                if !main_body.contains_call("extract_first_tlv")
                    || !main_body.contains_macro_call("assert_eq")
                {
                    return Err(
                        "انتهاك بنية الاختبار: يجب أن يستدعي `main` الدالة `extract_first_tlv` مع `assert_eq!`."
                            .to_string(),
                    );
                }
            }
            "04_secret_redaction_no_clone.rs" => {
                if !parsed.contains_ident("SessionSecret") {
                    return Err(
                        "انتهاك بنية التدريب: يجب الإبقاء على `SessionSecret` في التدريب 04."
                            .to_string(),
                    );
                }
                if parsed.struct_has_derive("SessionSecret", "Debug")
                    || parsed.struct_has_derive("SessionSecret", "Copy")
                    || parsed.struct_has_derive("SessionSecret", "Clone")
                    || parsed.has_trait_impl_for("Copy", "SessionSecret")
                    || parsed.has_trait_impl_for("Clone", "SessionSecret")
                {
                    return Err(
                        "انتهاك حظر الاشتقاق والاستنساخ: يُمنع استخدام `#[derive(Debug/Copy/Clone)]` على `SessionSecret` في التدريب 04؛ طبّق `Debug` يدويًا."
                            .to_string(),
                    );
                }
                if !parsed.has_trait_impl_for("Debug", "SessionSecret") {
                    return Err(
                        "انتهاك حجب الأسرار: يجب تطبيق `fmt::Debug` يدويًا للنوع `SessionSecret` في التدريب 04."
                            .to_string(),
                    );
                }
                let main_body = parsed.unique_fn_body(file_name, "main")?;
                if !main_body.contains_macro_call("format")
                    || !main_body.contains_macro_call("assert_eq")
                    || !main_body.contains_macro_call("assert")
                    || !main_body.contains_method_or_path_call("byte_len")
                    || !main_body.has_string_literal("SessionSecret([REDACTED])")
                {
                    return Err(
                        "انتهاك بنية الاختبار: يجب الإبقاء على فحوص حجب `Debug` (`SessionSecret([REDACTED])`) و`byte_len()` في `main`."
                            .to_string(),
                    );
                }
            }
            _ => {}
        }

        Ok(())
    }

    fn assert_drill_guard_self_tests() {
        let empty_stub = "fn main() {}";
        for drill in [
            "01_oneshot_nonce_move.rs",
            "02_sealed_key_typestate.rs",
            "03_zero_copy_tlv_lifetime.rs",
            "04_secret_redaction_no_clone.rs",
        ] {
            assert!(
                verify_drill_source_invariants(drill, empty_stub).is_err(),
                "يجب أن يرفض الحارس النموذج الفارغ `fn main() {{}}` للتدريب `{drill}`"
            );
        }

        let drill01_clone_bypass = concat!(
            "#[derive(Clone, Copy)]\n",
            "struct OneShotNonce([u8; 12]);\n",
            "struct NonceCounter;\n",
            "fn seal_record(n: OneShotNonce, _p: &[u8]) -> Vec<u8> { n.0.to_vec() }\n",
            "fn main() {\n",
            "    let n = OneShotNonce([0; 12]);\n",
            "    let c1 = seal_record(n, b\"a\");\n",
            "    let c2 = seal_record(n, b\"b\");\n",
            "    assert_ne!(c1, c2);\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants("01_oneshot_nonce_move.rs", drill01_clone_bypass)
                .is_err(),
            "يجب رفض إضافة `#[derive(Clone, Copy)]` إلى `OneShotNonce`"
        );

        let drill03_leak_bypass = concat!(
            "struct TlvSlice<'a> { value: &'a [u8] }\n",
            "fn parse_first_tlv<'a>(buf: &'a [u8]) -> Option<TlvSlice<'a>> { Some(TlvSlice { value: buf }) }\n",
            "fn extract_first_tlv<'a>(raw: &[u8]) -> Option<TlvSlice<'a>> {\n",
            "    let leaked: &'static [u8] = Box::leak(raw.to_vec().into_boxed_slice());\n",
            "    parse_first_tlv(leaked)\n",
            "}\n",
            "fn main() {\n",
            "    let _ = extract_first_tlv(b\"x\");\n",
            "    assert_eq!(1, 1);\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants("03_zero_copy_tlv_lifetime.rs", drill03_leak_bypass)
                .is_err(),
            "يجب رفض التحايل عبر `Box::leak` أو `'static` في التدريب 03"
        );

        let drill04_derive_debug_bypass = concat!(
            "#[derive(Debug)]\n",
            "struct SessionSecret([u8; 32]);\n",
            "fn main() {\n",
            "    let s = SessionSecret([0; 32]);\n",
            "    let _ = format!(\"{s:?}\");\n",
            "    assert_eq!(1, 1);\n",
            "    assert!(true);\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants(
                "04_secret_redaction_no_clone.rs",
                drill04_derive_debug_bypass
            )
            .is_err(),
            "يجب رفض التحايل عبر `#[derive(Debug)]` في التدريب 04"
        );

        for (label, sig) in [
            ("&mut OneShotNonce", "n: &mut OneShotNonce"),
            ("&'a OneShotNonce", "n: &'a OneShotNonce"),
        ] {
            let ref_bypass = format!(
                concat!(
                    "struct OneShotNonce([u8; 12]);\n",
                    "struct NonceCounter;\n",
                    "impl NonceCounter {{ fn next_nonce(&mut self) -> Option<OneShotNonce> {{ Some(OneShotNonce([0; 12])) }} }}\n",
                    "fn seal_record<'a>({sig}, _p: &[u8]) -> Vec<u8> {{ n.0.to_vec() }}\n",
                    "fn main() {{\n",
                    "    let mut c = NonceCounter;\n",
                    "    let mut n1 = c.next_nonce().unwrap();\n",
                    "    let _n2 = c.next_nonce().unwrap();\n",
                    "    let c1 = seal_record(&mut n1, b\"a\");\n",
                    "    let c2 = seal_record(&mut n1, b\"b\");\n",
                    "    assert_ne!(c1, c2);\n",
                    "}}\n",
                ),
                sig = sig,
            );
            assert!(
                verify_drill_source_invariants("01_oneshot_nonce_move.rs", &ref_bypass).is_err(),
                "يجب رفض تمرير `{label}` في التدريب 01"
            );
        }

        let drill01_helper_derive_ok = concat!(
            "#[derive(Debug)]\n",
            "struct HelperMeta(u8);\n",
            "struct OneShotNonce([u8; 12]);\n",
            "struct NonceCounter;\n",
            "impl NonceCounter { fn next_nonce(&mut self) -> Option<OneShotNonce> { Some(OneShotNonce([0; 12])) } }\n",
            "fn seal_record(n: OneShotNonce, _p: &[u8]) -> Vec<u8> { let _ = HelperMeta(1); n.0.to_vec() }\n",
            "fn main() {\n",
            "    let mut c = NonceCounter;\n",
            "    let n1 = c.next_nonce().unwrap();\n",
            "    let n2 = c.next_nonce().unwrap();\n",
            "    let c1 = seal_record(n1, b\"a\");\n",
            "    let c2 = seal_record(n2, b\"b\");\n",
            "    assert_ne!(c1, c2);\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants("01_oneshot_nonce_move.rs", drill01_helper_derive_ok)
                .is_ok(),
            "يجب قبول #[derive(Debug)] على بنية مساعدة في التدريب 01"
        );

        let drill02_must_use_msg_ok = concat!(
            "mod key_gate {\n",
            "    pub struct Unverified(());\n",
            "    pub struct Verified(());\n",
            "    pub struct KeyEnvelope<S> {\n",
            "        key_bytes: [u8; 32],\n",
            "        binding_tag: u8,\n",
            "        _state: core::marker::PhantomData<fn() -> S>,\n",
            "    }\n",
            "    impl KeyEnvelope<Unverified> {\n",
            "        pub fn new() -> Self { Self { key_bytes: [0; 32], binding_tag: 1, _state: core::marker::PhantomData } }\n",
            "        #[must_use = \"يجب فحص نتيجة التحقق\"]\n",
            "        pub fn verify_binding(self, _: u8) -> Result<KeyEnvelope<Verified>, &'static str> {\n",
            "            Ok(KeyEnvelope { key_bytes: self.key_bytes, binding_tag: self.binding_tag, _state: core::marker::PhantomData })\n",
            "        }\n",
            "    }\n",
            "}\n",
            "use key_gate::{KeyEnvelope, Verified};\n",
            "fn decrypt_with_verified(_: &KeyEnvelope<Verified>, _: &[u8]) -> Vec<u8> { Vec::new() }\n",
            "fn main() {\n",
            "    let e = KeyEnvelope::new();\n",
            "    let v = e.verify_binding(1).unwrap();\n",
            "    assert_eq!(decrypt_with_verified(&v, b\"x\"), Vec::<u8>::new());\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants("02_sealed_key_typestate.rs", drill02_must_use_msg_ok)
                .is_ok(),
            "يجب قبول #[must_use = \"...\"] في التدريب 02"
        );

        let drill02_root_level_bypass = concat!(
            "pub struct Unverified(());\n",
            "pub struct Verified(());\n",
            "struct KeyEnvelope<S> {\n",
            "    key_bytes: [u8; 32],\n",
            "    binding_tag: u8,\n",
            "    _state: core::marker::PhantomData<fn() -> S>,\n",
            "}\n",
            "impl KeyEnvelope<Unverified> {\n",
            "    #[must_use]\n",
            "    fn verify_binding(self, _: u8) -> Result<KeyEnvelope<Verified>, &'static str> {\n",
            "        Ok(KeyEnvelope { key_bytes: self.key_bytes, binding_tag: self.binding_tag, _state: core::marker::PhantomData })\n",
            "    }\n",
            "}\n",
            "fn decrypt_with_verified(_: &KeyEnvelope<Verified>, _: &[u8]) -> Vec<u8> { Vec::new() }\n",
            "fn main() {\n",
            "    let e = KeyEnvelope::<Unverified> { key_bytes: [0; 32], binding_tag: 1, _state: core::marker::PhantomData };\n",
            "    let v = e.verify_binding(1).unwrap();\n",
            "    assert_eq!(decrypt_with_verified(&v, b\"x\"), Vec::<u8>::new());\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants("02_sealed_key_typestate.rs", drill02_root_level_bypass)
                .is_err(),
            "يجب رفض تعريف `KeyEnvelope` في جذر الحزمة بجوار `main` في التدريب 02"
        );

        let drill02_pub_field_bypass =
            drill02_must_use_msg_ok.replace("key_bytes: [u8; 32],", "pub key_bytes: [u8; 32],");
        assert!(
            verify_drill_source_invariants("02_sealed_key_typestate.rs", &drill02_pub_field_bypass)
                .is_err(),
            "يجب رفض جعل حقل `KeyEnvelope::key_bytes` عامًا في التدريب 02"
        );

        let drill04_helper_derive_ok = concat!(
            "#[derive(Debug, Clone)]\n",
            "struct HelperTag(u8);\n",
            "struct SessionSecret([u8; 32]);\n",
            "impl SessionSecret { fn byte_len(&self) -> usize { 32 } }\n",
            "impl core::fmt::Debug for SessionSecret {\n",
            "    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {\n",
            "        f.write_str(\"SessionSecret([REDACTED])\")\n",
            "    }\n",
            "}\n",
            "fn main() {\n",
            "    let _h = HelperTag(1);\n",
            "    let s = SessionSecret([0; 32]);\n",
            "    let rendered = format!(\"{s:?}\");\n",
            "    assert_eq!(s.byte_len(), 32);\n",
            "    assert_eq!(rendered, \"SessionSecret([REDACTED])\");\n",
            "    assert!(!rendered.contains(\"171\"));\n",
            "}\n",
        );
        assert!(
            verify_drill_source_invariants(
                "04_secret_redaction_no_clone.rs",
                drill04_helper_derive_ok
            )
            .is_ok(),
            "يجب قبول #[derive(Debug, Clone)] على بنية مساعدة في التدريب 04"
        );

        // فحص سلبي: وضع `.byte_len()` داخل سلاسل نصية ("...", r#"..."#, c"...") يجب أن يفشل الحارس
        for lit_byte_len in ["\".byte_len()\"", "r#\".byte_len()\"#", "c\".byte_len()\""] {
            let spoof = format!(
                "struct SessionSecret([u8; 32]); impl core::fmt::Debug for SessionSecret {{ fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {{ f.write_str(\"SessionSecret([REDACTED])\") }} }} fn main() {{ let s = SessionSecret([0; 32]); let rendered = format!(\"{{s:?}}\"); let _d = {lit_byte_len}; assert_eq!(rendered, \"SessionSecret([REDACTED])\"); assert!(!rendered.contains(\"171\")); }}"
            );
            assert!(
                verify_drill_source_invariants("04_secret_redaction_no_clone.rs", &spoof).is_err(),
                "يجب رفض التحايل بوضع `.byte_len()` داخل نص {lit_byte_len} في التدريب 04"
            );
        }
    }

    #[test]
    fn drills_compile_and_pass() {
        assert_drill_guard_self_tests();

        ex_guard_kit::DrillSuite::new("ex_09", env!("CARGO_MANIFEST_DIR"))
            .binary_drills(&[
                "01_oneshot_nonce_move.rs",
                "02_sealed_key_typestate.rs",
                "03_zero_copy_tlv_lifetime.rs",
                "04_secret_redaction_no_clone.rs",
            ])
            .with_source_guard(verify_drill_source_invariants)
            .forbid_trait_compile_fail("01_oneshot_nonce_move.rs", "OneShotNonce", "Copy")
            .forbid_trait_compile_fail("01_oneshot_nonce_move.rs", "OneShotNonce", "Clone")
            .forbid_trait_compile_fail("04_secret_redaction_no_clone.rs", "SessionSecret", "Copy")
            .forbid_trait_compile_fail("04_secret_redaction_no_clone.rs", "SessionSecret", "Clone")
            .run();
    }
}
