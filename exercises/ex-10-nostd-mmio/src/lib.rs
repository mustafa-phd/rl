#![cfg_attr(not(test), no_std)]

//! # مختبر المستوى 10: برمجة `#![no_std]`، سجلات `MMIO`، تجريد `embedded-hal`، عزل `seccomp`/`Landlock`، وترشيح `XDP`
//!
//! الهدف: إتقان الركائز الخمس لبرمجة الأنظمة المنخفضة في Rust دون أي تبعيات خارجية
//! وببناء `#![no_std]` نقي يعتمد على `core` فقط عبر خمس وحدات مرتّبة وفق دروس المستوى:
//! 1. **وحدة [`fixed_buf`] (درس 10.1):** مخزن المكدس الثابت [`FixedBuf`] مع `core::fmt::Write`
//!    وحماية الفيضان بلا Heap (بـ `#[forbid(unsafe_code)]`).
//! 2. **وحدة [`mmio`] (درس 10.2):** سجل العتاد المحاكى [`VolatileReg`] (`set_bits` و `clear_bits`
//!    و `wait_ready`) عبر `read_volatile`/`write_volatile`. هذه هي الوحدة الوحيدة المسموح لها بـ `unsafe`.
//! 3. **وحدة [`hal`] (درس 10.2ب):** مشغّل محمول عام فوق سمتَي [`OutputPin`] و [`SpiDevice`]
//!    ([`TempSensor`] و [`pulse_reset`]) مع اختبار Mock حتمي (بـ `#[forbid(unsafe_code)]`).
//! 4. **وحدة [`sandbox`] (درس 10.3):** مرشّح `seccomp-bpf` ([`eval_seccomp_filter`] مع فحص
//!    `AUDIT_ARCH` أولًا والقتل الافتراضي `KillProcess`) ومدقّق احتواء المسارات النسبية بأسلوب
//!    Landlock ([`validate_landlock_rel_path`]) (بـ `#[forbid(unsafe_code)]`).
//! 5. **وحدة [`xdp`] (درس 10.4):** مرشّح حزم [`xdp_filter_packet`] بفحوصات حدود صريحة
//!    (Ethernet ووسوم 802.1Q/QinQ وIPv4/IPv6 وTCP/UDP) بسياسة Fail-Closed وبلا `panic!`
//!    (بـ `#[forbid(unsafe_code)]`).
//!
//! شغّل الاختبارات من داخل مجلد `exercises/`:
//! ```text
//! cargo test -p ex-10-nostd-mmio
//! ```
//! وتحقّق من الترجمة النقية بـ `#![no_std]` فقط:
//! ```text
//! cargo check -p ex-10-nostd-mmio
//! ```

#[forbid(unsafe_code)]
pub mod fixed_buf;
#[forbid(unsafe_code)]
pub mod hal;
pub mod mmio;
#[forbid(unsafe_code)]
pub mod sandbox;
#[forbid(unsafe_code)]
pub mod xdp;

pub use fixed_buf::{BufFull, FixedBuf};
pub use hal::{DriverError, OutputPin, SpiDevice, TempSensor, pulse_reset};
pub use mmio::VolatileReg;
pub use sandbox::{
    AuditArch, ENOSYS, PathError, SYS_STATX, SeccompData, SeccompVerdict, WORKER_ALLOWED_SYSCALLS,
    X32_SYSCALL_BIT, eval_seccomp_filter, validate_landlock_rel_path,
};
pub use xdp::{
    BLOCKED_PORTS, ETH_HLEN, ETH_P_8021AD, ETH_P_8021Q, ETH_P_IPV4, ETH_P_IPV6, IPPROTO_TCP,
    IPPROTO_UDP, IPV4_MIN_HLEN, IPV6_HLEN, L4_PORTS_LEN, MAX_VLAN_TAGS, VLAN_TAG_LEN, XdpAction,
    xdp_filter_packet,
};
