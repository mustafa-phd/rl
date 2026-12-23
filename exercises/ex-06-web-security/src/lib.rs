//! # مختبر المستوى 6: أمن الويب وتطبيقات OWASP بلغة Rust (`Web & AppSec`)
//!
//! يضم هذا المختبر ثلاثة مسارات متكاملة بصفر تبعيات خارجية (`std` فقط) وتحت `#![forbid(unsafe_code)]`:
//! - **27 تمرينًا أساسيًا** عبر أربع وحدات مركّزة (`auth_access`، `modern_auth`، `injection_csrf`، `protocol_dos`).
//! - **4 تدريبات إصلاح أخطاء المترجم والأنماط الأمنية** في مجلد `drills/` بأسلوب Rustlings (يفحصها اختبار
//!   `drills_compile_and_pass`).
//! - **تحدي الإنجاز (`milestone`)** في `src/milestone.rs` لبناء بوابة قبول وسياسة أمنية شاملة
//!   (4 اختبارات في `milestone::tests::*`).
//!
//! الوحدات الأربع الأساسية:
//! 1. **درسا 6.1 و 6.2 (`auth_access`):** المقارنة ثابتة الزمن (`constant_time_eq`)،
//!    تطبيع البريد ضد Pre-Hijacking (`CanonicalEmail`)، آلة حالة `MFA` المغلقة (`AuthSession<State>`)،
//!    عزل المستأجرين ضد BOLA/IDOR (`Role`, `authorize_tenant_resource`)، حجب الأسرار (`Secret<T>`)،
//!    وتعقيم خلايا CSV ضد حقن الصيغ (`sanitize_csv_cell`).
//! 2. **درسا 6.1ب و 6.1ج (`modern_auth`):** رموز الاسترداد المفصولة بالنطاق بـ `Sealed` (`ScopedToken<S>`،
//!    `RecoveryService`)، مدقّق `WebAuthnVerifier` (الأصل، `rpIdHash` بزمن ثابت، التحدّي لمرة واحدة،
//!    أعلام `UP`/`UV`، ربط المالك، وكشف استنساخ `signCount` مع دعم Passkeys المتزامنة `0 -> 0`)،
//!    حارس `TotpReplayGuard`، مخزن `RememberMeStore` وكشف السرقة، وحارس `OAuthMixUpGuard` (`RFC 9207`).
//! 3. **درسا 6.3 و 6.4 (`injection_csrf`):** سياسة `Fetch Metadata` لـ CSRF (`verify_fetch_metadata`)،
//!    التحقق من `CORS` ضد `*`/`null` مع `credentials` (`validate_cors_policy`)، حلّ المسارات الآمن ضد
//!    Path Traversal و Zip Slip (`safe_join_relative_path`)، قائمة سماح `ORDER BY` (`SortColumn`,
//!    `SortDirection`, `OrderByClause`)، ترميز HTML ضد XSS (`escape_html`)، والتحقق من `Magic Bytes`
//!    للصور ضد ملفات Polyglot (`ImageFormat`, `validate_image_magic_bytes`).
//! 4. **دروس 6.5 و 6.5ب و 6.5ج و 6.6 (`protocol_dos`):** حارس `SSRF` (`is_safe_ssrf_ip`)، حارس `Open Redirect`
//!    (`validate_safe_redirect`)، ميزانية `GraphQL` (`check_graphql_budget`)، الحجز الذرّي المتكافئ
//!    (`IdempotentReservationGuard`)، مطبّع مفتاح الكاش (`canonicalize_cache_key`)، مدقّق ترويسات استجابة الكاش
//!    وفق `RFC 9111 §5.2` (`validate_cache_response_headers`)، محلّل الترويسات المحدود بلا `panic!`
//!    (`parse_bounded_header`)، حارس قنابل فك الضغط (`check_decompression_budget`)، تطبيع المسار ضد `Patch Bypass`
//!    (`is_admin_path` بما فيها `/public/..;/admin` و `/public/..%3b/admin`)، وكشف سجلات `CNAME`
//!    المعلّقة (`detect_dangling_cname`).
//!
//! شغّل جميع اختبارات المختبر من جذر المستودع أو داخل `exercises/`:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security
//! ```
//! أو شغّل وحدة واحدة في كل مرة:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security auth_access
//! cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security modern_auth
//! cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security injection_csrf
//! cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security protocol_dos
//! cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security milestone
//! cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security drills_compile_and_pass
//! ```

#![forbid(unsafe_code)]

pub mod auth_access;
pub mod injection_csrf;
pub mod milestone;
pub mod modern_auth;
pub mod protocol_dos;

pub use auth_access::{
    AuthError, AuthSession, CanonicalEmail, MfaVerified, PasswordVerified, Role, Secret,
    SessionState, Unauthenticated, authorize_tenant_resource, constant_time_eq, sanitize_csv_cell,
};
pub use injection_csrf::{
    ImageFormat, InjectionError, OrderByClause, SortColumn, SortDirection, escape_html,
    safe_join_relative_path, validate_cors_policy, validate_image_magic_bytes,
    verify_fetch_metadata,
};
pub use modern_auth::{
    AssertionInput, EmailVerifyScope, FLAG_UP, FLAG_UV, ModernAuthError, OAuthMixUpGuard,
    PasswordResetScope, RecoveryService, RememberMeStore, ScopedToken, StoredPasskey, TokenScope,
    TotpReplayGuard, WebAuthnVerifier,
};
pub use protocol_dos::{
    CacheKeyPolicy, CacheKeyRequest, DosError, GraphQlLimits, GraphQlStats,
    IdempotentReservationGuard, ProtocolError, ReservationOutcome, canonicalize_cache_key,
    check_decompression_budget, check_graphql_budget, detect_dangling_cname, is_admin_path,
    is_safe_ssrf_ip, parse_bounded_header, validate_cache_response_headers, validate_safe_redirect,
};

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::process::Command;

    #[test]
    fn drills_compile_and_pass() {
        let drills_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("drills");
        let expected_drills = [
            "01_sealed_mfa_typestate.rs",
            "02_validated_origin_newtype.rs",
            "03_zero_copy_header_lifetime.rs",
            "04_exhaustive_policy_match.rs",
        ];

        let out_dir = std::env::temp_dir().join(format!(
            "ex_06_drills_{}_{}",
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
