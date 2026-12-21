#![cfg_attr(not(test), no_std)]

//! الحزمة العملية للمستوى 10: برمجة `#![no_std]` النقية بدون أي تبعيات خارجية.
//!
//! تبقى هذه المكتبة معتمدة على `core` فقط أثناء البناء (`cargo check`)،
//! بينما تعمل اختبارات الوحدة والتوثيق محليًا عبر `cargo test` دون الحاجة لهدف ترجمة متقاطعة:
//!
//! - [`fixed_buf`] (الدرس 10.1): مخزن ثابت السعة على المكدس (`FixedBuf<N>`) يطبّق `core::fmt::Write` بلا Heap.
//! - [`mmio`] (الدرس 10.2): غلاف سجلات عتاد `VolatileReg<T>` باستخدام `read_volatile`/`write_volatile` وحاجز DMA.
//! - [`frame`] (وحدة التأطير في المستوى 10): نواة `SecureFrame` صفريّة النسخ في `#![no_std]` بنمط `Typestate` مختوم (`Sealed Trait`) و`PhantomData<fn() -> State>` بـ `#![forbid(unsafe_code)]`.
//! - [`xdp`] (الدرس 10.4): محلّل ومرشّح حزم `XDP` نقي لـ `#![no_std]` يدعم وسوم 802.1Q/QinQ وIPv4/IPv6 بسياسة Fail-Closed.
//!
//! ```
//! use core::fmt::Write;
//! use level_10_nostd::{
//!     xdp_filter_packet, FixedBuf, SecureFrame, VolatileReg, XdpAction, ETH_P_IPV6,
//!     HYBRID_PQC_SUITE_ID, IPPROTO_TCP,
//! };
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
//! // 3) تحليل وتوثيق إطار أمان صفري النسخ بنمط Typestate مختوم
//! let wire = [0x01, 0x01, 0x00, 0x00, 0x00, 0x07, 0x10, 0x20];
//! let frame = SecureFrame::parse(&wire).unwrap().verify_tag(0x30).unwrap();
//! assert_eq!(frame.suite_id(), HYBRID_PQC_SUITE_ID);
//! assert_eq!(frame.seq(), 7);
//! assert_eq!(frame.payload(), &[0x10, 0x20]);
//!
//! // 4) ترشيح حزمة IPv6 TCP على منفذ Telnet المحظور (23) عبر مرشّح XDP
//! let mut v6_telnet = [0u8; 58];
//! v6_telnet[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
//! v6_telnet[14] = 6 << 4;
//! v6_telnet[20] = IPPROTO_TCP;
//! v6_telnet[56..58].copy_from_slice(&23u16.to_be_bytes());
//! assert_eq!(xdp_filter_packet(&v6_telnet), XdpAction::Drop);
//! ```

#[forbid(unsafe_code)]
pub mod fixed_buf;
#[forbid(unsafe_code)]
pub mod frame;
pub mod mmio;
#[forbid(unsafe_code)]
pub mod xdp;

pub use fixed_buf::{BufFull, FixedBuf};
pub use frame::{
    compute_xor_tag, FrameState, KernelErr, SecureFrame, Unverified, Verified, HYBRID_PQC_SUITE_ID,
};
pub use mmio::{dma_fence, wait_ready, VolatileReg};
pub use xdp::{
    parse_xdp_packet, xdp_filter_packet, L3Info, ParseError, ParsedPacket, XdpAction,
    BLOCKED_PORTS, ETH_HLEN, ETH_P_8021AD, ETH_P_8021Q, ETH_P_IPV4, ETH_P_IPV6, IPPROTO_TCP,
    IPPROTO_UDP, IPV4_MIN_HLEN, IPV6_HLEN, L4_PORTS_LEN, MAX_VLAN_TAGS, VLAN_TAG_LEN,
};
