#![cfg_attr(not(test), no_std)]

//! الحزمة العملية للمستوى 9: برمجة `#![no_std]` النقية بدون أي تبعيات خارجية.
//!
//! تبقى هذه المكتبة معتمدة على `core` فقط أثناء البناء (`cargo check`)،
//! بينما تعمل اختبارات الوحدة والتوثيق محليًا عبر `cargo test` دون الحاجة لهدف ترجمة متقاطعة:
//!
//! - [`fixed_buf`] (الدرس 9.1): مخزن ثابت السعة على المكدس (`FixedBuf<N>`) يطبّق `core::fmt::Write` بلا Heap.
//! - [`mmio`] (الدرس 9.2): غلاف سجلات عتاد `VolatileReg<T>` باستخدام `read_volatile`/`write_volatile` وحاجز DMA.
//! - [`frame`] (الدرس 11.5 — `level-11-formal-verification-and-capstone/05-capstone-principal-systems-architecture.md`): نواة `SecureFrame` صفريّة النسخ بنمط `Typestate` ووسم XOR تعليمي (في الإنتاج: AEAD/HMAC مع `subtle::ConstantTimeEq`) بـ `#![forbid(unsafe_code)]`.
//!
//! ```
//! use core::fmt::Write;
//! use level_09_nostd::{FixedBuf, SecureFrame, VolatileReg, HYBRID_PQC_SUITE_ID};
//!
//! // 1) تنسيق نصي في no_std دون تخصيص Heap
//! let mut log = FixedBuf::<32>::new();
//! write!(&mut log, "cpu={} ready", 0).unwrap();
//! assert_eq!(log.as_str(), "cpu=0 ready");
//!
//! // 2) قراءة وكتابة سجل عتاد MMIO عبر وصول volatile
//! let mut ctrl = VolatileReg::new(0b0001u32);
//! ctrl.modify(|v| v | 0b0010);
//! assert_eq!(ctrl.read(), 0b0011);
//!
//! // 3) تحليل وتوثيق إطار أمان صفري النسخ بنمط Typestate
//! let wire = [0x01, 0x01, 0x00, 0x00, 0x00, 0x07, 0x10, 0x20];
//! let frame = SecureFrame::parse(&wire).unwrap().verify_tag(0x30).unwrap();
//! assert_eq!(frame.suite_id(), HYBRID_PQC_SUITE_ID);
//! assert_eq!(frame.seq(), 7);
//! assert_eq!(frame.payload(), &[0x10, 0x20]);
//! ```

#[forbid(unsafe_code)]
pub mod fixed_buf;
#[forbid(unsafe_code)]
pub mod frame;
pub mod mmio;

pub use fixed_buf::{BufFull, FixedBuf};
pub use frame::{
    compute_xor_tag, KernelErr, SecureFrame, Unverified, Verified, HYBRID_PQC_SUITE_ID,
};
pub use mmio::{dma_fence, wait_ready, VolatileReg};
