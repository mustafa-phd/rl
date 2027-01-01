//! أمثلة واختبارات عملية للمستوى 12: التحقق الصوري (`proptest` و `Kani`) ونظام التخرج المتكامل.
//!
//! - **النواة الأساسية (الدروس 12.1–12.4):**
//!   - [`math_rle`]: `safe_midpoint`، `clamp_u32`، `saturating_discount`، `encode_u32`/`decode_u32`،
//!     `normalize_spaces`، `rle_encode`/`rle_decode` و[`RleDecodeError`].
//!   - [`tx`]: آلة الحالة المختومة `VerifiedTx<State>` (`mod sealed` + `PhantomData<fn() -> State>`)
//!     ومدقّق التوقيع [`KeyedTxVerifier`].
//!   - [`handshake`]: آلة حالة المصافحة المختومة `Session<Phase>` (`Disconnected` -> `Handshaking` -> `Authenticated`)
//!     مع مدقّق المصادقة المملوك للخادم [`HandshakeVerifier`] عبر `HMAC-SHA256` بمقارنة ثابتة الزمن.
//!   - `kani_proofs` (تحت `#[cfg(kani)]`): حزم البرهان الصوري لـ Kani وعقود الدوال.
//!   - إعادة تصدير [`RingQueue`] وكل عناصر [`math_rle`] و[`tx`] من جذر الحزمة.
//! - **مواصفات التحقق الاستنتاجي (`formal/`):** `verus_ring_buffer.rs` و `creusot_bounded_counter.rs`
//!   مع سكربت التحقق الموحّد `verify_formal.sh`.
//! - **نظام التخرج المتكامل (الدرس 12.5 — `capstone_system`):**
//!   - [`protocol`]: بروتوكول ثنائي مؤطَّر Big-Endian بـ `Fletcher-16` مؤجّل الطيّ بصفر `panic!`
//!   - [`queue`]: طابور حلقي محدود السعة `RingQueue<T, N>` بثوابت رياضية مثبتة
//!   - [`service`]: خدمة `Tokio` بحوض خانات آمن مخصَّص مسبقًا (`Vec<Box<FrameSlot>>` تحت `#![forbid(unsafe_code)]`) ونسخ حمولة وحيد خارج أقفال الطابور والقائمة ومقبض `FrameLease` ملموس بـ RAII (`16` بايتًا) وانتظار خالٍ من الاستئجار عبر `.await`
//!   - [`fuzz`]: محرك Fuzzing حتمي صفري التخصيص داخل الحزمة مع قالب `cargo-fuzz` + `Arbitrary`

#![forbid(unsafe_code)]

pub mod fuzz;
pub mod handshake;
#[cfg(kani)]
mod kani_proofs;
pub mod math_rle;
pub mod protocol;
pub mod queue;
pub mod service;
mod slot_pool;
pub mod tx;

pub use crate::handshake::{
    Authenticated, Disconnected, HANDSHAKE_MAC_DOMAIN, HandshakeVerifier, Handshaking, Phase,
    Session,
};
pub use crate::math_rle::{
    RleDecodeError, clamp_u32, decode_u32, encode_u32, normalize_spaces, rle_decode, rle_encode,
    safe_midpoint, saturating_discount,
};
pub use crate::queue::RingQueue;
pub use crate::tx::{
    Committed, Draft, KeyedTxVerifier, Signed, TX_MAC_DOMAIN, TxSignatureVerifier, TxState,
    VerifiedTx,
};
