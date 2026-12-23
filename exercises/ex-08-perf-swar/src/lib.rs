//! # مختبر المستوى 8: تخطيط الذاكرة، المسار الصفري التخصيص، `SIMD`، وماسحات `SWAR`/`UTF-8`
//!
//! الهدف: إتقان ركائز المستوى 8 الخمس (دروس `8.1` حتى `8.5`) عبر أربع وحدات مركّزة بصفر تبعيات خارجية:
//! 1. **وحدة [`layout`] (درس 8.1):** تقليص حشو `#[repr(C)]` في [`CompactRecord`] (`24 B -> 16 B`)،
//!    عزل سطر الكاش في [`CachePaddedSlot`] (`128 B`)، والتحويل إلى `SoA` عبر [`ParticleAos`]/[`ParticleSoa`]
//!    و[`update_positions_soa`].
//! 2. **وحدة [`zero_copy`] (دروس 8.2، 8.3، 8.5):** القياس الدقيق [`measure_ns_per_iter`]،
//!    إعادة استخدام المخازن [`append_csv_reuse`]، الاستعارة الصفرية [`sanitize_tabs`]،
//!    وفهرسة الشريط المسطّح الصفري النسخ [`scan_flat_tape`] ([`TokenKind`]، [`Token`]).
//! 3. **وحدة [`simd`] (درس 8.4):** الضرب النقطي الصديق للتحويل التلقائي [`dot_product_auto_simd`]،
//!    وجمع الشرائح مع رفع فحص ميزة العتاد وقت التشغيل [`add_slices_i32_simd`] (`AVX2` / `NEON` / `scalar`).
//!    هذه هي الوحدة الوحيدة المسموح لها بـ `unsafe` المعزول خلف واجهة آمنة وتوثيق `// SAFETY:`.
//! 4. **وحدة [`swar_parsers`] (درس 8.5):** بدائيات `SWAR` المحمولة [`eq_mask_u64`] و[`prefix_xor`]،
//!    عدّ الفواصل الهيكلية [`count_structural_commas`]، قناع التهريب [`compute_escaped_mask_u64`]،
//!    ومُحقِّق `UTF-8` المحمول بخوارزمية Keiser-Lemire 3-LUT ([`validate_utf8_3lut`]).
//!
//! شغّل الاختبارات من جذر المستودع:
//! ```text
//! cargo test --manifest-path exercises/Cargo.toml -p ex-08-perf-swar
//! ```
//! أو من داخل مجلد `exercises/`:
//! ```text
//! cargo test -p ex-08-perf-swar
//! ```

#[forbid(unsafe_code)]
pub mod layout;
pub mod simd;
#[forbid(unsafe_code)]
pub mod swar_parsers;
#[forbid(unsafe_code)]
pub mod zero_copy;

pub use layout::{CachePaddedSlot, CompactRecord, ParticleAos, ParticleSoa, update_positions_soa};
pub use simd::{add_slices_i32_scalar, add_slices_i32_simd, dot_product_auto_simd};
pub use swar_parsers::{
    compute_escaped_mask_u64, count_structural_commas, eq_mask_u64, prefix_xor, validate_utf8_3lut,
};
pub use zero_copy::{
    Tape, Token, TokenKind, append_csv_reuse, measure_ns_per_iter, sanitize_tabs, scan_flat_tape,
};
