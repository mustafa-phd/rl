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
//!    `validate_jwt_claims`)، وترميز `PAE` القياسي (`pae_encode`)، ومقارنة بصمة `PKCE S256`
//!    بزمن ثابت (`ct_verify_pkce_s256_digest`).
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
    MAX_LEEWAY_SECS, TokenValidationError, ct_verify_pkce_s256_digest, pae_encode,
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

    #[test]
    fn drills_compile_and_pass() {
        use std::fs;
        use std::path::Path;
        use std::process::Command;

        let drills_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("drills");
        let expected_drills = [
            "01_oneshot_nonce_move.rs",
            "02_sealed_key_typestate.rs",
            "03_zero_copy_tlv_lifetime.rs",
            "04_secret_redaction_no_clone.rs",
        ];

        let out_dir = std::env::temp_dir().join(format!(
            "ex_09_drills_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&out_dir).expect("إنشاء مجلد مؤقت لترجمة التدريبات");

        let mut failures = Vec::new();
        for file_name in expected_drills {
            let src_path = drills_dir.join(file_name);
            let bin_name = file_name.trim_end_matches(".rs");
            let bin_path = out_dir.join(bin_name);

            let compile = Command::new("rustc")
                .args(["--edition", "2024", "-D", "warnings"])
                .arg(&src_path)
                .arg("-o")
                .arg(&bin_path)
                .output()
                .expect("فشل تشغيل rustc لترجمة ملف التدريب");

            if !compile.status.success() {
                let stderr = String::from_utf8_lossy(&compile.stderr);
                failures.push(format!("[{file_name}] فشل الترجمة:\n{stderr}"));
                continue;
            }

            let run = Command::new(&bin_path)
                .output()
                .expect("فشل تشغيل الملف الثنائي للتدريب");
            if !run.status.success() {
                let stderr = String::from_utf8_lossy(&run.stderr);
                failures.push(format!("[{file_name}] فشل التشغيل:\n{stderr}"));
            }
        }

        let _ = fs::remove_dir_all(&out_dir);

        assert!(
            failures.is_empty(),
            "توجد تدريبات غير مُصلَحة في drills/:\n\n{}",
            failures.join("\n---\n")
        );
    }
}
