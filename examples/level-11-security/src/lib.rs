#![forbid(unsafe_code)]

//! التطبيق العملي الموحّد للمستوى 11 (الدروس 11.1–11.5): بصمات `ABI` والهندسة العكسية،
//! تحصين الذاكرة والأسرار، النقل الآمن ببروتوكول Noise (`snow`)، ضبط موارد `Cgroups v2`
//! وسياسات عزل Linux، وأمن سلسلة التوريد (`SBOM`/`SLSA`) والمراقبة الموزَّعة (`traceparent`).
//!
//! - [`abi`] (الدرس 11.1): التدوير البتّي `rotl32`، تصنيف تشويه رموز Rust (`ManglingScheme`
//!   و `classify_rust_symbol` لـ `legacy`/`v0`)، وفك ترويسة `VtableHeader` (`parse_vtable_header`).
//! - [`hardening`] (الدرس 11.2): البحث ثابت الزمن في الجداول (`ct_lookup`)، قناع نواة Linux
//!   لحدود Spectre v1 (`array_index_mask_nospec` و `spectre_safe_get`)، التحقق من البصمات المثبّتة
//!   (`verify_pinned_fingerprint`)، وحاوية الأسرار متغيرة الطول (`SecretMaterial` المبنية على
//!   `zeroize::Zeroizing`)؛ بينما تعيش بدائيات التشفير الأساسية (`SecretKey` و `constant_time_eq`)
//!   في `examples/level-09-crypto-pqc`.
//! - [`noise_transport`] (الدرس 11.3): مصافحة `Noise_XX_25519_ChaChaPoly_SHA256` في الذاكرة
//!   ونقل رسائل مشفّرة ومصادَق عليها عبر `snow` دون الحاجة إلى شبكة أو HSM عتادي.
//! - [`vault`] (الدرس 11.3): محاكاة وحدة أمن العتاد (`HSM`) عبر `HMAC-SHA256` ومقبض مفتاح معتم
//!   (`HmacVault` و`RateLimitedVault`) مع تصفير تلقائي عبر `ZeroizeOnDrop`.
//! - [`tls_signer`] (الدرس 11.3): مُوقِّع `rustls` مخصّص حقيقي (`SigningKey` + `Signer`) يوقّع
//!   مصافحة `TLS 1.3` (`CertificateVerify`) بخوارزمية `Ed25519` دون تصدير المفتاح الخام.
//! - [`cgroup`] (الدرس 11.4): نموذج `CgroupV2::try_admit` لضبط `memory.max` و `pids.max`
//!   عبر `checked_add` وتراجع ذرّي عند تجاوز أي سقف.
//! - [`policy`] (درسا 11.4 و 11.5): التحقق من سياسة عزل Linux (`IsolationPolicy`: قائمة
//!   Syscalls المسموحة، إسقاط القدرات، سقوف الموارد)، والتحقق من بصمة `SHA-256` وبيانات
//!   `SBOM`/`SLSA` عبر `verify_artifact_provenance`، وآلة الحالة المختومة `Artifact<State>`
//!   (`Unverified` -> `ProvenanceVerified`) مع بوابة النشر `deploy_verified` واختبارات `compile_fail`.
//! - [`telemetry`] (الدرس 11.5): تحليل ترويسة **W3C Trace Context Level 1 (`traceparent`)**
//!   ونشر المقاطع الفرعية (`TraceContext`، `parse_traceparent`، و `child_traceparent`) بلا `panic!`.
//!
//! ```
//! use level_11_security::{abi, cgroup, hardening, noise_transport, policy, telemetry};
//!
//! // 1) بصمات ABI وتصنيف تشويه الرموز (الدرس 11.1)
//! assert_eq!(abi::rotl32(0x8000_0001, 1), 0x0000_0003);
//! assert_eq!(abi::classify_rust_symbol("_RNvCs1234_7mycrate4main"), abi::ManglingScheme::V0);
//!
//! // 2) مقارنة ثابتة الزمن لبصمة مفتاح مثبّت (الدرس 11.2)
//! let digest = [0x5Au8; 32];
//! assert!(hardening::verify_pinned_fingerprint(&digest, &digest));
//!
//! // 3) مصافحة Noise_XX كاملة وتثبيت مفتاح النظير ثم تشفير/فك تشفير متبادل في الذاكرة (الدرس 11.3)
//! let (initiator, responder) = noise_transport::establish_xx_session_pair().unwrap();
//! let responder_key: [u8; 32] = initiator.remote_static_public_key().unwrap().try_into().unwrap();
//! let initiator_key: [u8; 32] = responder.remote_static_public_key().unwrap().try_into().unwrap();
//! let mut initiator = initiator.pin_remote_static(&responder_key).unwrap();
//! let mut responder = responder.pin_remote_static(&initiator_key).unwrap();
//! let ct = initiator.encrypt(b"level-11-noise").unwrap();
//! let pt = responder.decrypt(&ct).unwrap();
//! assert_eq!(pt.as_slice(), b"level-11-noise");
//!
//! // 4) ضبط موارد Cgroups v2 بتراجع ذرّي وسياسة عزل Linux (الدرس 11.4)
//! let mut cg = cgroup::CgroupV2::new(65_536, 16);
//! assert_eq!(cg.try_admit(8_192, 4), Ok(()));
//! assert_eq!(cg.try_admit(1_024, 13), Err(cgroup::CgroupError::PidsLimitExceeded));
//! assert_eq!(cg.mem_used_kb(), 8_192);
//!
//! let iso = policy::IsolationPolicy::hardened_default()
//!     .validate_baseline()
//!     .unwrap();
//! assert!(iso.check_syscall("read").is_ok());
//! assert!(iso.check_syscall("ptrace").is_err());
//!
//! // 5) تحليل ترويسة W3C traceparent ونشر مقطع فرعي (الدرس 11.5)
//! let ctx = telemetry::parse_traceparent(
//!     "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
//! ).unwrap();
//! assert_eq!(
//!     ctx.child_traceparent("b7ad6b7169203331").as_deref(),
//!     Some("00-4bf92f3577b34da6a3ce929d0e0e4736-b7ad6b7169203331-01")
//! );
//! ```

pub mod abi;
pub mod cgroup;
pub mod hardening;
pub mod noise_transport;
pub mod policy;
pub mod telemetry;
pub mod tls_signer;
pub mod vault;

pub use secret_primitives::SecretBuffer;
