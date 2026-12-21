#![forbid(unsafe_code)]

//! التطبيق العملي الموحّد للمستوى 11: تحصين الذاكرة والأسرار، النقل الآمن ببروتوكول
//! Noise (`snow`)، وسياسات عزل Linux وأمن سلسلة التوريد (`SBOM` / `SLSA`).
//!
//! - [`hardening`] (الدرس 11.2): البحث ثابت الزمن في الجداول (`ct_lookup`)، قناع نواة Linux
//!   لحدود Spectre v1 (`array_index_mask_nospec` و `spectre_safe_get`)، التحقق من البصمات المثبّتة
//!   (`verify_pinned_fingerprint`)، وحاوية الأسرار متغيرة الطول (`SecretMaterial` المبنية على
//!   `zeroize::Zeroizing`)؛ بينما تعيش بدائيات التشفير الأساسية (`SecretKey` و `constant_time_eq`)
//!   في `examples/level-09-crypto-pqc`.
//! - [`noise_transport`] (الدرس 11.3): مصافحة `Noise_XX_25519_ChaChaPoly_SHA256` في الذاكرة
//!   ونقل رسائل مشفّرة ومصادَق عليها عبر `snow` دون الحاجة إلى شبكة أو HSM عتادي.
//! - [`policy`] (درسا 11.4 و 11.5): التحقق من سياسة عزل Linux (قائمة Syscalls المسموحة،
//!   إسقاط القدرات، سقوف الموارد) والتحقق من بصمة SHA-256 وبيانات SBOM/SLSA للثنائيات.
//!
//! ```
//! use level_11_security::{hardening, noise_transport, policy};
//!
//! // 1) مقارنة ثابتة الزمن لبصمة مفتاح مثبّت
//! let digest = [0x5Au8; 32];
//! assert!(hardening::verify_pinned_fingerprint(&digest, &digest));
//!
//! // 2) مصافحة Noise_XX كاملة وتشفير/فك تشفير متبادل في الذاكرة
//! let (mut initiator, mut responder) = noise_transport::establish_xx_session_pair().unwrap();
//! let ct = initiator.encrypt(b"level-11-noise").unwrap();
//! let pt = responder.decrypt(&ct).unwrap();
//! assert_eq!(pt, b"level-11-noise");
//!
//! // 3) التحقق من سياسة عزل Linux الأساسية
//! let iso = policy::IsolationPolicy::hardened_default();
//! assert!(iso.validate_baseline().is_ok());
//! assert!(iso.check_syscall("read").is_ok());
//! assert!(iso.check_syscall("ptrace").is_err());
//! ```

pub mod hardening;
pub mod noise_transport;
pub mod policy;
