#![cfg_attr(not(test), no_std)]

//! الحزمة العملية للمستوى 10: برمجة `#![no_std]` النقية بدون أي تبعيات خارجية.
//!
//! تبقى هذه المكتبة معتمدة على `core` فقط أثناء البناء (`cargo check`)،
//! بينما تعمل اختبارات الوحدة والتوثيق محليًا عبر `cargo test` دون الحاجة لهدف ترجمة متقاطعة:
//!
//! - [`fixed_buf`] (الدرس 10.1): مخزن بايتات ثابت السعة (`FixedBuf<N>` مع `try_as_str`) ومخزن نصي مضمون UTF-8 (`FixedStr<N>` مع `as_str`) على المكدس بلا Heap.
//! - [`mmio`] (الدرس 10.2): غلاف سجلات عتاد `VolatileReg<T, M>` بأوضاع وصول مختومة (`ReadOnly`/`WriteOnly`/`ReadWrite`) عبر `read_volatile`/`write_volatile` مع `set_bits`/`clear_bits`/`wait_ready` وحاجز DMA.
//! - [`hal`] (الدرس 10.2ب): تجريد العتاد المحمول بأسلوب `embedded-hal` (`OutputPin` و `SpiDevice` و `TempSensor` و `DriverError<SpiE, PinE>` و `pulse_reset`) بـ `#[forbid(unsafe_code)]`.
//! - [`sandbox`] (الدرس 10.3): مرشّح `seccomp-bpf` (`eval_seccomp_filter` بفحص `AUDIT_ARCH` و `X32_SYSCALL_BIT` قبل رقم الاستدعاء) ومدقّق احتواء المسارات النسبية بأسلوب `Landlock` (`validate_landlock_rel_path` -> `LandlockRelPath<'a>`).
//! - [`frame`] (وحدة التأطير في المستوى 10): نواة `SecureFrame` صفريّة النسخ في `#![no_std]` بنمط `Typestate` مختوم (`Sealed Trait`) و`PhantomData<fn() -> State>` بـ `#[forbid(unsafe_code)]`.
//! - [`xdp`] (الدرس 10.4): محلّل ومرشّح حزم `XDP` نقي لـ `#![no_std]` يدعم وسوم 802.1Q/QinQ وIPv4/IPv6 مع تتبّع محدود لترويسات امتداد IPv6 بسياسة Fail-Closed.
//!
//! ```
//! use core::fmt::Write;
//! use level_10_nostd::{
//!     eval_seccomp_filter, pulse_reset, validate_landlock_rel_path, xdp_filter_packet, AuditArch,
//!     FixedBuf, FixedStr, OutputPin, PathError, SeccompData, SeccompVerdict, SecureFrame,
//!     VolatileReg, XdpAction, ETH_P_IPV6, HYBRID_PQC_SUITE_ID, IPPROTO_TCP,
//! };
//!
//! // 1) تنسيق نصي في no_std دون تخصيص Heap (عقد UTF-8 صريح على FixedBuf، ومضمون على FixedStr)
//! let mut log = FixedBuf::<32>::new();
//! write!(&mut log, "cpu={} ready", 0).unwrap();
//! assert_eq!(log.try_as_str(), Ok("cpu=0 ready"));
//! let mut text = FixedStr::<32>::new();
//! write!(&mut text, "cpu={} ok", 0).unwrap();
//! assert_eq!(text.as_str(), "cpu=0 ok");
//!
//! // 2) قراءة وكتابة سجل عتاد MMIO عبر وصول volatile وأوضاع وصول مختومة
//! let mut ctrl = VolatileReg::new(0b0001u32);
//! ctrl.set_bits(0b0110);
//! assert_eq!(ctrl.read(), 0b0111);
//! ctrl.clear_bits(0b0010);
//! assert_eq!(ctrl.read(), 0b0101);
//! assert!(ctrl.wait_ready(0b0100, 4));
//! assert!(!ctrl.wait_ready(0b0100, 0));
//! let status = VolatileReg::new_read_only(0b0100u32);
//! assert!(status.wait_ready(0b0100, 2));
//!
//! // 3) تجريد العتاد المحمول (embedded-hal): نبضة إعادة ضبط على دبوس محاكى
//! struct DummyPin(bool);
//! impl OutputPin for DummyPin {
//!     type Error = ();
//!     fn set_high(&mut self) -> Result<(), ()> { self.0 = true; Ok(()) }
//!     fn set_low(&mut self) -> Result<(), ()> { self.0 = false; Ok(()) }
//! }
//! let mut reset_pin = DummyPin(true);
//! assert_eq!(pulse_reset(&mut reset_pin), Ok(()));
//! assert!(reset_pin.0);
//!
//! // 4) عزل seccomp-bpf (رفض Compat-ABI فورًا) واحتواء مسارات Landlock بنوع مُثبَت
//! assert_eq!(
//!     eval_seccomp_filter(SeccompData { arch: AuditArch::I386Compat, nr: 11 }),
//!     SeccompVerdict::KillProcess
//! );
//! let safe_path = validate_landlock_rel_path("pub/report.txt").unwrap();
//! assert_eq!(safe_path.as_str(), "pub/report.txt");
//! assert_eq!(validate_landlock_rel_path("../etc/shadow"), Err(PathError::ParentTraversal));
//!
//! // 5) تحليل وتوثيق إطار أمان صفري النسخ بنمط Typestate مختوم
//! let wire = [0x01, 0x01, 0x00, 0x00, 0x00, 0x07, 0x10, 0x20];
//! let frame = SecureFrame::parse(&wire).unwrap().verify_tag(0x30).unwrap();
//! assert_eq!(frame.suite_id(), HYBRID_PQC_SUITE_ID);
//! assert_eq!(frame.seq(), 7);
//! assert_eq!(frame.payload(), &[0x10, 0x20]);
//!
//! // 6) ترشيح حزمة IPv6 TCP على منفذ Telnet المحظور (23) عبر مرشّح XDP
//! let mut v6_telnet = [0u8; 74];
//! v6_telnet[12..14].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
//! v6_telnet[14] = 6 << 4;
//! v6_telnet[18..20].copy_from_slice(&20u16.to_be_bytes());
//! v6_telnet[20] = IPPROTO_TCP;
//! v6_telnet[56..58].copy_from_slice(&23u16.to_be_bytes());
//! v6_telnet[66] = 5 << 4;
//! assert_eq!(xdp_filter_packet(&v6_telnet), XdpAction::Drop);
//! ```

#[forbid(unsafe_code)]
pub mod frame;
#[forbid(unsafe_code)]
pub mod hal;
pub mod mmio;
#[forbid(unsafe_code)]
pub mod sandbox;
#[forbid(unsafe_code)]
pub mod xdp;

pub use fixed_buf::{BufFull, FixedBuf, FixedStr};
pub use frame::{
    FrameState, HYBRID_PQC_SUITE_ID, KernelErr, SecureFrame, Unverified, Verified, compute_xor_tag,
};
pub use hal::{
    DelayNs, DriverError, I2c, I2cTempSensor, OutputPin, SpiDevice, TempSensor, pulse_reset,
    pulse_reset_with_delay,
};
pub use mmio::{
    AccessMode, MmioWord, ReadOnly, ReadWrite, Readable, VolatileReg, Writable, WriteOnly,
    dma_fence, wait_ready,
};
pub use sandbox::{
    AuditArch, ENOSYS, LandlockRelPath, PathError, SYS_STATX, SeccompData, SeccompVerdict,
    WORKER_ALLOWED_SYSCALLS, X32_SYSCALL_BIT, eval_seccomp_filter, validate_landlock_rel_path,
};
pub use stack_buf_primitives as fixed_buf;
pub use xdp::{
    ARP_MIN_HLEN, BLOCKED_PORTS, ETH_HLEN, ETH_P_8021AD, ETH_P_8021Q, ETH_P_ARP, ETH_P_IPV4,
    ETH_P_IPV6, ETH_P_QINQ1, ICMP_MIN_HLEN, IPPROTO_AH, IPPROTO_DSTOPTS, IPPROTO_ESP,
    IPPROTO_FRAGMENT, IPPROTO_HOPOPTS, IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_ROUTING, IPPROTO_TCP,
    IPPROTO_UDP, IPV4_MIN_HLEN, IPV6_FRAG_HLEN, IPV6_HLEN, L3Info, L4_PORTS_LEN,
    MAX_IPV6_EXT_HEADERS, MAX_VLAN_TAGS, ParseError, ParsedPacket, TCP_MIN_HLEN, UDP_MIN_HLEN,
    VLAN_TAG_LEN, XdpAction, parse_xdp_packet, xdp_filter_packet,
};
