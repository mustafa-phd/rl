#![cfg_attr(not(test), no_std)]

//! # مختبر المستوى 10: برمجة `#![no_std]`، سجلات `MMIO`، تجريد `embedded-hal`، عزل `seccomp`/`Landlock`، وترشيح `XDP`
//!
//! الهدف: إتقان الركائز الخمس لبرمجة الأنظمة المنخفضة في Rust دون أي تبعيات خارجية
//! وببناء `#![no_std]` نقي يعتمد على `core` فقط:
//! 1. **التمرين 1 (درس 10.1):** مخزن المكدس الثابت `FixedBuf<N>` مع `core::fmt::Write` وحماية الفيضان بلا Heap.
//! 2. **التمرين 2 (درس 10.2):** سجل العتاد المحاكى `VolatileReg<u32>` (`set_bits` و `clear_bits` و `wait_ready`) عبر `read_volatile`/`write_volatile`.
//! 3. **التمرين 3 (درس 10.2ب):** مشغّل محمول عام فوق سمتَي `OutputPin` و `SpiDevice` مع اختبار Mock حتمي.
//! 4. **التمرين 4 (درس 10.4):** مرشّح حزم `xdp_filter_packet` بفحوصات حدود صريحة (Ethernet ووسوم 802.1Q/QinQ وIPv4/IPv6 وTCP/UDP) بسياسة Fail-Closed وبلا `panic!`.
//! 5. **التمرين 5 (درس 10.3):** مرشّح `seccomp-bpf` (`eval_seccomp_filter` مع فحص `AUDIT_ARCH` أولًا والقتل الافتراضي `KillProcess`) ومدقّق احتواء المسارات النسبية بأسلوب Landlock (`validate_landlock_rel_path`).
//!
//! شغّل الاختبارات من داخل مجلد `exercises/`:
//! ```text
//! cargo test -p ex-10-nostd-mmio
//! ```
//! وتحقّق من الترجمة النقية بـ `#![no_std]` فقط:
//! ```text
//! cargo check -p ex-10-nostd-mmio
//! ```

use core::cell::UnsafeCell;
use core::fmt::{self, Write};
use core::ptr;

// ============================================================================
// التمرين 1 (درس 10.1): مخزن ثابت السعة على المكدس (`FixedBuf<N>`) في `#![no_std]`
// ============================================================================

/// خطأ يبيّن امتلاء المخزن الثابت دون حدوث `panic!` أو تخصيص Heap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufFull;

/// مخزن بايتات ثابت السعة على المكدس بديل عن `String`/`Vec` في بيئات `#![no_std]`.
///
/// الثابت الأساسي: `self.len <= N` دائمًا، وأي عملية كتابة تتجاوز المساحة المتبقية
/// يجب أن تُرفض بالكامل دون كتابة جزئية ودون فيضان حسابي (`N - self.len`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixedBuf<const N: usize> {
    data: [u8; N],
    len: usize,
}

impl<const N: usize> FixedBuf<N> {
    /// ينشئ مخزنًا فارغًا بسعة ثابتة `N` بايت.
    pub const fn new() -> Self {
        Self {
            data: [0; N],
            len: 0,
        }
    }

    /// السعة الكلية للمخزن بالبايت.
    pub const fn capacity(&self) -> usize {
        N
    }

    /// عدد البايتات المكتوبة حاليًا.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// يعيد `true` إذا كان المخزن فارغًا.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// المساحة المتبقية القابلة للكتابة بالبايت.
    pub const fn remaining(&self) -> usize {
        N - self.len
    }

    /// يعيد شريحة البايتات المكتوبة حاليًا.
    pub fn as_bytes(&self) -> &[u8] {
        &self.data[..self.len]
    }

    /// يعيد المحتوى كـ `&str` صالح لـ UTF-8 (أو سلسلة فارغة عند وجود بايتات غير نصية).
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    /// أضف بايتًا واحدًا إلى المخزن أو أعد `Err(BufFull)` عند الامتلاء (`self.len >= N`).
    #[allow(unused_variables)]
    pub fn push_byte(&mut self, byte: u8) -> Result<(), BufFull> {
        todo!("تحقق من self.len >= N ثم اكتب البايت وزد self.len بمقدار 1")
    }

    /// انسخ شريحة `bytes` بالكامل أو ارفضها بـ `Err(BufFull)` دون كتابة جزئية.
    ///
    /// تلميح: تحقّق من `bytes.len() > self.remaining()` (وليس `self.len + bytes.len() > N`)
    /// لتفادي فيضان `usize`، ثم استخدم `copy_from_slice` وزد `self.len`.
    #[allow(unused_variables)]
    pub fn push_slice(&mut self, bytes: &[u8]) -> Result<(), BufFull> {
        todo!("تحقق من السعة المتبقية دون فيضان ثم انسخ الشريحة بالكامل")
    }

    /// فرّغ المخزن لإعادة استخدامه (`self.len = 0`) دون إعادة تخصيص.
    pub fn clear(&mut self) {
        // ثابت مكسور عمدًا: لا يعيد self.len إلى الصفر!
        // أصلحه بتصفير self.len.
    }
}

impl<const N: usize> Default for FixedBuf<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Write for FixedBuf<N> {
    /// طبّق التنسيق النصي لـ `write!` عبر تفويض `self.push_slice(s.as_bytes())`
    /// وتحويل خطأ `BufFull` إلى `fmt::Error`.
    #[allow(unused_variables)]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        todo!("استدعِ self.push_slice(s.as_bytes()).map_err(|_| fmt::Error)")
    }
}

// ============================================================================
// التمرين 2 (درس 10.2): غلاف سجل العتاد المحاكى `VolatileReg<T>` (`MMIO`)
// ============================================================================

/// غلاف سجل MMIO محاكى في الذاكرة (RAM) يعتمد على `UnsafeCell<T>` لمنع المحسّن (LLVM)
/// من افتراض ثبات القيمة خلف `&self` أو حذف/دمج عمليات القراءة والكتابة.
///
/// ملاحظة معمارية: `UnsafeCell<T>` يجعل النوع `!Sync` تلقائيًا وهو سليم تحت Miri
/// لاختبارات المحاكاة؛ أما على عتاد Bare-Metal حقيقي فيُستخدم عنوان خام `*mut T`.
#[repr(transparent)]
pub struct VolatileReg<T>(UnsafeCell<T>);

impl<T: Copy> VolatileReg<T> {
    /// يهيّئ سجلًا بقيمة ابتدائية.
    pub const fn new(init: T) -> Self {
        Self(UnsafeCell::new(init))
    }

    /// يقرأ قيمة السجل عبر `ptr::read_volatile` لمنع التخزين المؤقت في سجل المعالج.
    pub fn read(&self) -> T {
        let addr: *const T = self.0.get();
        // SAFETY: `self.0.get()` يعيد مؤشرًا محاذى وصالحًا للقراءة لـ `T: Copy` داخل
        // `UnsafeCell<T>`، ما يجيز القراءة عبر `&self` حتى عند تغيّر القيمة داخليًا دون UB.
        unsafe { ptr::read_volatile(addr) }
    }

    /// يكتب قيمة إلى السجل عبر `ptr::write_volatile` لمنع حذف الكتابات المكررة كـ Dead Store.
    pub fn write(&mut self, val: T) {
        let addr: *mut T = self.0.get();
        // SAFETY: `&mut self` يضمن وصولًا حصريًا، و`self.0.get()` يعيد مؤشر `*mut T` محاذى وصالحًا للكتابة.
        unsafe { ptr::write_volatile(addr, val) };
    }

    /// ينفّذ دورة قراءة-تعديل-كتابة (Read-Modify-Write) باستخدام عمليتَي `volatile`.
    pub fn modify<F>(&mut self, f: F)
    where
        F: FnOnce(T) -> T,
    {
        let next = f(self.read());
        self.write(next);
    }
}

impl VolatileReg<u32> {
    /// فعّل البتّات المحددة في `mask` (`val | mask`) دون المساس بالبتّات الأخرى.
    ///
    /// تلميح: استخدم `self.modify(|val| val | mask)` لضمان قراءة وكتابة `volatile`.
    #[allow(unused_variables)]
    pub fn set_bits(&mut self, mask: u32) {
        todo!("فعّل بتّات mask عبر self.modify باستخدام read_volatile/write_volatile")
    }

    /// صفّر البتّات المحددة في `mask` (`val & !mask`) مع الإبقاء على البتّات الأخرى سليمة.
    ///
    /// تلميح: استخدم `self.modify(|val| val & !mask)`.
    #[allow(unused_variables)]
    pub fn clear_bits(&mut self, mask: u32) {
        todo!("صفّر بتّات mask عبر self.modify دون تغيير بقية البتّات")
    }

    /// انتظر جاهزية أي بت من `mask` ضمن سقف محاولات محدود `max_polls`.
    ///
    /// القواعد المطلوبة:
    /// - كرّر حتى `max_polls` مرة (إذا كان `max_polls == 0` فأعد `false` فورًا).
    /// - في كل دورة اقرأ السجل عبر `self.read()`؛ إذا كان `(val & mask) != 0` فأعد `true`.
    /// - وإلا استدعِ `core::hint::spin_loop()` لتخفيف ضغط خط الأنابيب أثناء الانتظار النشط.
    /// - عند استنفاد المحاولات أعد `false` لمنع التعليق الأبدي.
    #[allow(unused_variables)]
    pub fn wait_ready(&self, mask: u32, max_polls: usize) -> bool {
        todo!("اقرأ السجل بـ self.read() حتى max_polls واستخدم core::hint::spin_loop()")
    }
}

// ============================================================================
// التمرين 3 (درس 10.2ب): تجريد العتاد المحمول (`embedded-hal`-style) مع Mock
// ============================================================================

/// سمة دبوس إخراج رقمي محمولة على غرار `embedded_hal::digital::OutputPin`.
pub trait OutputPin {
    type Error;

    fn set_high(&mut self) -> Result<(), Self::Error>;
    fn set_low(&mut self) -> Result<(), Self::Error>;
}

/// سمة جهاز SPI محمولة على غرار `embedded_hal::spi::SpiDevice` (تدير خط `CS` تلقائيًا).
pub trait SpiDevice {
    type Error;

    fn transfer(&mut self, read: &mut [u8], write: &[u8]) -> Result<(), Self::Error>;
}

/// أخطاء مشغّل المستشعر المحمول.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverError {
    Spi,
    Pin,
}

/// مشغّل مستشعر حرارة محمول 100%: لا يعرف نوع الشريحة ولا عناوين MMIO،
/// ويعمل بلا تعديل على MCU حقيقي أو Linux SBC أو Mock في الاختبارات.
pub struct TempSensor<SPI, LED> {
    pub spi: SPI,
    pub alert_led: LED,
}

impl<SPI: SpiDevice, LED: OutputPin> TempSensor<SPI, LED> {
    /// ينشئ مشغّل المستشعر من واجهتَي `SPI` و `LED` المحمولتين.
    pub const fn new(spi: SPI, alert_led: LED) -> Self {
        Self { spi, alert_led }
    }

    /// اقرأ درجة الحرارة عبر SPI ثم تحكّم بدبوس الإنذار `alert_led`.
    ///
    /// القواعد المطلوبة:
    /// 1. نفّذ `self.spi.transfer(&mut rx, &[0x01, 0x00])` مع `let mut rx = [0u8; 2];`
    ///    وحوّل أي خطأ إلى `DriverError::Spi`.
    /// 2. درجة الحرارة المقروءة هي `rx[1]`:
    ///    - إذا كانت `rx[1] >= limit`: استدعِ `self.alert_led.set_high()` (الخطأ → `DriverError::Pin`).
    ///    - وإلا: استدعِ `self.alert_led.set_low()` (الخطأ → `DriverError::Pin`).
    /// 3. أعد `Ok(rx[1])`.
    #[allow(unused_variables)]
    pub fn poll_and_alert(&mut self, limit: u8) -> Result<u8, DriverError> {
        todo!("اقرأ عبر self.spi.transfer ثم اضبط self.alert_led حسب حدّ limit")
    }
}

/// أرسل نبضة إعادة ضبط (Reset Pulse) على دبوس إخراج: `set_low()` ثم `set_high()`.
///
/// تلميح: أوقف التنفيذ فورًا بـ `?` إذا فشل `set_low()` دون استدعاء `set_high()`.
#[allow(unused_variables)]
pub fn pulse_reset<P: OutputPin>(pin: &mut P) -> Result<(), P::Error> {
    todo!("استدعِ pin.set_low()? ثم pin.set_high()")
}

// ============================================================================
// التمرين 4 (درس 10.4): مرشّح حزم `XDP` بفحوصات حدود eBPF Verifier الصريحة
// ============================================================================

/// قرار مرشّح `XDP` عند بطاقة الشبكة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XdpAction {
    Pass,
    Drop,
}

pub const ETH_HLEN: usize = 14;
pub const VLAN_TAG_LEN: usize = 4;
pub const MAX_VLAN_TAGS: usize = 2;
pub const IPV4_MIN_HLEN: usize = 20;
pub const IPV6_HLEN: usize = 40;
pub const L4_PORTS_LEN: usize = 4;
pub const ETH_P_IPV4: u16 = 0x0800;
pub const ETH_P_8021Q: u16 = 0x8100;
pub const ETH_P_8021AD: u16 = 0x88A8;
pub const ETH_P_IPV6: u16 = 0x86DD;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const BLOCKED_PORTS: [u16; 2] = [23, 2323];

/// رشّح حزمة شبكة خام وفق قيود مدقّق eBPF (فحص حدود صريح عبر `checked_add`، حلقات محدودة،
/// سياسة إغلاق آمن **Fail-Closed** للترويسات المبتورة/المشوّهة، وبلا `panic!`).
///
/// القواعد المطلوبة بالترتيب:
/// 1. **ترويسة Ethernet (14 بايت):** إذا كان `pkt.len() < ETH_HLEN` فأعد `XdpAction::Drop` (Fail-Closed).
///    اقرأ `ethertype = u16::from_be_bytes([pkt[12], pkt[13]])` واجعل `offset = ETH_HLEN`.
/// 2. **تقشير وسوم 802.1Q (`0x8100`) وQinQ (`0x88A8`) بسقف محدود (`MAX_VLAN_TAGS = 2`):**
///    - كرّر حتى `MAX_VLAN_TAGS` مرات: طالما `ethertype == ETH_P_8021Q || ethertype == ETH_P_8021AD`:
///      احسب `next_offset = offset.checked_add(VLAN_TAG_LEN)`؛ إذا فاض أو تجاوز `pkt.len()`
///      فأعد `XdpAction::Drop` (وسم VLAN مبتور). ثم اقرأ الـ `ethertype` الداخلي من
///      `[pkt[offset + 2], pkt[offset + 3]]` وحدّث `offset = next_offset`.
///    - بعد الحلقة، إذا بقي `ethertype` يساوي `ETH_P_8021Q` أو `ETH_P_8021AD` (أكثر من وسمَين)
///      فأعد `XdpAction::Drop` لمنع التحايل بتكديس وسوم VLAN.
/// 3. **توزيع الطبقة الثالثة (`ethertype`):**
///    - **`ETH_P_IPV4` (`0x0800`):**
///      - تحقّق بـ `checked_add(IPV4_MIN_HLEN)` أن `offset + 20 <= pkt.len()` وإلا أعد `Drop`.
///      - استخرج `version = pkt[offset] >> 4` و`ihl = (pkt[offset] & 0x0F) as usize`؛
///        إذا كان `version != 4 || ihl < 5` فأعد `Drop`.
///      - احسب `ipv4_hlen = ihl * 4` و`l4_offset = offset.checked_add(ipv4_hlen)`؛
///        إذا تجاوز `pkt.len()` فأعد `Drop`.
///      - تحقّق من إزاحة التجزئة ذات 13-بت في البايتَين `6..8`: إذا كان
///        `(u16::from_be_bytes([pkt[offset + 6], pkt[offset + 7]]) & 0x1FFF) != 0`
///        (شظية IPv4 غير أولية لا تحمل ترويسة L4) فأعد `Drop`، بينما تستمر الحزم غير المجزّأة
///        (`DF = 0x4000`) والشظايا الأولية (`MF = 0x2000`، `frag_offset == 0`) بشكل طبيعي.
///      - اقرأ `proto = pkt[offset + 9]`؛ إذا لم يكن `IPPROTO_TCP` أو `IPPROTO_UDP` فأعد `Pass`.
///    - **`ETH_P_IPV6` (`0x86DD`):**
///      - تحقّق بـ `checked_add(IPV6_HLEN)` أن `offset + 40 <= pkt.len()` وإلا أعد `Drop`.
///      - تحقّق أن `version = pkt[offset] >> 4` يساوي `6` وإلا أعد `Drop`.
///      - اقرأ `next_header = pkt[offset + 6]` (وتقع عناوين المصدر/الوجهة 128-بت في
///        `offset + 8..offset + 24` و`offset + 24..offset + 40`)؛ إذا لم يكن `next_header`
///        يساوي `IPPROTO_TCP` أو `IPPROTO_UDP` فأعد `Pass`.
///      - اجعل `l4_offset = offset + IPV6_HLEN`.
///    - **أي `ethertype` آخر (مثل ARP `0x0806`):** أعد `XdpAction::Pass`.
/// 4. **منفذ الوجهة (L4) وقائمة الحظر المحدودة:**
///    - تحقّق بـ `l4_offset.checked_add(L4_PORTS_LEN)` أن `l4_offset + 4 <= pkt.len()` وإلا أعد `Drop`.
///    - استخرج `dst_port = u16::from_be_bytes([pkt[l4_offset + 2], pkt[l4_offset + 3]])`.
///    - مرّ بحلقة محدودة على `BLOCKED_PORTS`؛ إذا طابق `dst_port` أي منفذ محظور فأعد `Drop` وإلا `Pass`.
///
/// **تنبيه أمني:** يُسقِط هذا المرشّح شظايا IPv4 غير الأولية (`frag_offset != 0`) بسياسة Fail-Closed،
/// لكنه يمرّر قيم `next_header` في IPv6 غير TCP/UDP كما هي؛ لذا يجب على جدران حماية XDP الإنتاجية
/// معالجة ترويسات امتداد IPv6 بحلقة محدودة السقف (أو إسقاطها Fail-Closed).
#[allow(unused_variables)]
pub fn xdp_filter_packet(pkt: &[u8]) -> XdpAction {
    todo!(
        "نفّذ تقشير 802.1Q/QinQ (حد أقصى 2) وتحليل IPv4/IPv6 وTCP/UDP بسياسة Fail-Closed وبلا panic!"
    )
}

// ============================================================================
// التمرين 5 (درس 10.3): عزل `seccomp-bpf` (فحص `AUDIT_ARCH` أولًا) واحتواء مسارات Landlock
// ============================================================================

/// معمارية استدعاء النظام المسجّلة في `seccomp_data.arch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditArch {
    X86_64,
    I386Compat,
    Aarch64,
}

/// قرار مرشّح `seccomp-bpf` عند فحص استدعاء نظام.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompVerdict {
    Allow,
    Errno(i32),
    KillProcess,
}

/// بيانات استدعاء النظام التي يفحصها مرشّح `seccomp-bpf` (`arch` و `nr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeccompData {
    pub arch: AuditArch,
    pub nr: u32,
}

/// البتّ المميِّز لاستدعاءات واجهة `x32` على معمارية `x86_64` (`__X32_SYSCALL_BIT`).
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;
/// رمز الخطأ `ENOSYS` للسماح بمسار بديل آمن لاستدعاءات اختيارية مثل `statx`.
pub const ENOSYS: i32 = 38;
/// رقم استدعاء النظام `statx` على `x86_64`.
pub const SYS_STATX: u32 = 332;
/// القائمة البيضاء لاستدعاءات العامل المعزول على `x86_64`: `read(0)`, `write(1)`, `munmap(11)`, `exit_group(231)`.
pub const WORKER_ALLOWED_SYSCALLS: [u32; 4] = [0, 1, 11, 231];

/// قيّم استدعاء نظام عبر مرشّح `seccomp-bpf` بقائمة بيضاء صارمة (`Default-Deny`).
///
/// القواعد المطلوبة بالترتيب:
/// 1. تحقّق **أولًا** من `data.arch == AuditArch::X86_64`؛ أي معمارية أخرى (مثل `I386Compat`
///    عبر `int 0x80` حيث الرقم 11 هو `execve`!) تُعاد لها `SeccompVerdict::KillProcess` فورًا.
/// 2. ارفض أي استدعاء يحمل بتّ `X32_SYSCALL_BIT` (`(data.nr & X32_SYSCALL_BIT) != 0`) بـ `KillProcess`.
/// 3. إذا طابق `data.nr` أحد أرقام `WORKER_ALLOWED_SYSCALLS` فأعد `SeccompVerdict::Allow`.
/// 4. إذا كان `data.nr == SYS_STATX` فأعد `SeccompVerdict::Errno(ENOSYS)`.
/// 5. أي استدعاء آخر (مثل `execve=59` أو `socket=41`) يُقابل افتراضيًا بـ `SeccompVerdict::KillProcess`.
#[allow(unused_variables)]
pub fn eval_seccomp_filter(data: SeccompData) -> SeccompVerdict {
    todo!(
        "تحقّق أولًا من AuditArch::X86_64 وغياب X32_SYSCALL_BIT ثم افحص القائمة البيضاء وإلا أعد KillProcess"
    )
}

/// أخطاء التحقق من احتواء المسار النسبي بأسلوب Landlock / `RESOLVE_BENEATH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    /// المسار فارغ تمامًا.
    Empty,
    /// المسار يحتوي على بايت صفري `NUL` (`\0`).
    NulByte,
    /// المسار مطلق (يبدأ بـ `/` أو `\`).
    AbsolutePath,
    /// المسار يحتوي على مكوّن صعود `..` لمحاولة الخروج من المجلد الأساسي.
    ParentTraversal,
}

/// تحقّق من أن المسار نسبي وآمن للاحتواء داخل مجلد جذري بأسلوب Landlock (`#![no_std]` نقي).
///
/// القواعد المطلوبة بالترتيب:
/// 1. إذا كان `path.is_empty()` فأعد `Err(PathError::Empty)`.
/// 2. إذا احتوى `path.as_bytes()` على بايت صفري `0` (`\0`) فأعد `Err(PathError::NulByte)`.
/// 3. إذا بدأ `path` بـ `'/'` أو `'\\'` فأعد `Err(PathError::AbsolutePath)`.
/// 4. قسّم المسار عند `'/'` و `'\\'` (`path.split(['/', '\\'])`)؛ إذا كان أي مكوّن يساوي `".."`
///    فأعد `Err(PathError::ParentTraversal)` (مع السماح بأسماء ملفات عادية تحوي نقطتين مثل `"report..v1.txt"`
///    ومسارات مثل `"pub/./a.txt"` الطبيعية على Linux).
/// 5. وإلا أعد `Ok(path)`.
///
/// **ملاحظة نطاق:** تفترض هذه الدالة بيئة **Linux فقط** (لا تفحص بادئات أقراص Windows مثل `C:`
/// كما في `ex-01`/`ex-06`)، وهي **خط دفاع أول قبل `openat2(RESOLVE_BENEATH)` وليست بديلًا عنه**.
#[allow(unused_variables)]
pub fn validate_landlock_rel_path(path: &str) -> Result<&str, PathError> {
    todo!("ارفض المسار الفارغ وبايتات NUL والمسارات المطلقة ومكوّنات .. ثم أعد Ok(path)")
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, size_of};

    const TX_READY: u32 = 1 << 0;
    const ENABLE_IRQ: u32 = 1 << 1;
    const DMA_EN: u32 = 1 << 2;

    // --- اختبارات التمرين 1: FixedBuf<N> ---

    #[test]
    fn fixed_buf_formats_without_heap_allocation() {
        let mut buf = FixedBuf::<32>::new();
        assert!(buf.is_empty());
        assert_eq!(buf.capacity(), 32);
        assert_eq!(buf.remaining(), 32);

        write!(&mut buf, "boot: cpu={} ok", 0).unwrap();
        assert_eq!(buf.as_str(), "boot: cpu=0 ok");
        assert_eq!(buf.len(), 14);
        assert_eq!(buf.remaining(), 18);
    }

    #[test]
    fn fixed_buf_rejects_overflow_without_partial_write_and_reuses_on_clear() {
        let mut buf = FixedBuf::<4>::default();
        assert_eq!(buf.push_byte(b'a'), Ok(()));
        assert_eq!(buf.push_byte(b'b'), Ok(()));
        assert_eq!(buf.push_slice(b"cde"), Err(BufFull));
        assert_eq!(
            buf.as_str(),
            "ab",
            "يجب عدم حدوث كتابة جزئية عند تجاوز السعة"
        );

        assert!(write!(&mut buf, "cd").is_ok());
        assert_eq!(buf.as_str(), "abcd");
        assert_eq!(buf.push_byte(b'e'), Err(BufFull));

        buf.clear();
        assert!(buf.is_empty());
        assert_eq!(buf.remaining(), 4);
        assert_eq!(buf.push_slice(b"ok"), Ok(()));
        assert_eq!(buf.as_str(), "ok");

        let mut zero = FixedBuf::<0>::new();
        assert_eq!(zero.push_byte(1), Err(BufFull));
        assert!(write!(&mut zero, "x").is_err());
        assert!(write!(&mut zero, "").is_ok());
    }

    // --- اختبارات التمرين 2: VolatileReg<u32> ---

    #[test]
    fn volatile_reg_set_and_clear_bits_preserve_other_flags() {
        assert_eq!(size_of::<VolatileReg<u32>>(), size_of::<u32>());
        assert_eq!(align_of::<VolatileReg<u32>>(), align_of::<u32>());

        let mut ctrl = VolatileReg::new(TX_READY);
        ctrl.set_bits(ENABLE_IRQ | DMA_EN);
        assert_eq!(ctrl.read(), TX_READY | ENABLE_IRQ | DMA_EN);

        ctrl.clear_bits(ENABLE_IRQ);
        assert_eq!(ctrl.read(), TX_READY | DMA_EN);
    }

    #[test]
    fn volatile_reg_wait_ready_respects_mask_and_poll_budget() {
        let status = VolatileReg::new(0u32);
        let shared: &VolatileReg<u32> = &status;

        assert!(!shared.wait_ready(TX_READY, 4));
        assert!(!shared.wait_ready(TX_READY, 0));

        // SAFETY: `status.0` هو `UnsafeCell<u32>`، لذا فالكتابة عبر `get()` أثناء وجود
        // `&VolatileReg<u32>` سليمة تحت Miri ضمن اختبار أحادي الخيط دون وصول متزامن.
        unsafe {
            ptr::write_volatile(shared.0.get(), TX_READY);
        }

        assert!(shared.wait_ready(TX_READY, 4));
        assert!(shared.wait_ready(TX_READY | DMA_EN, 4));
        assert!(!shared.wait_ready(TX_READY, 0));
    }

    // --- اختبارات التمرين 3: OutputPin / SpiDevice ---

    struct MockSpi {
        temp: u8,
        fail: bool,
        last_tx: [u8; 2],
    }

    impl MockSpi {
        fn new(temp: u8) -> Self {
            Self {
                temp,
                fail: false,
                last_tx: [0, 0],
            }
        }
    }

    impl SpiDevice for MockSpi {
        type Error = ();

        fn transfer(&mut self, read: &mut [u8], write: &[u8]) -> Result<(), Self::Error> {
            if self.fail {
                return Err(());
            }
            if write.len() >= 2 {
                self.last_tx = [write[0], write[1]];
            }
            if read.len() >= 2 {
                read[0] = 0x00;
                read[1] = self.temp;
            }
            Ok(())
        }
    }

    struct MockPin {
        history: [bool; 4],
        count: usize,
        fail_on_low: bool,
        fail_on_high: bool,
    }

    impl MockPin {
        fn new() -> Self {
            Self {
                history: [false; 4],
                count: 0,
                fail_on_low: false,
                fail_on_high: false,
            }
        }

        fn states(&self) -> &[bool] {
            &self.history[..self.count]
        }
    }

    impl OutputPin for MockPin {
        type Error = ();

        fn set_high(&mut self) -> Result<(), Self::Error> {
            if self.fail_on_high {
                return Err(());
            }
            if self.count < self.history.len() {
                self.history[self.count] = true;
                self.count += 1;
            }
            Ok(())
        }

        fn set_low(&mut self) -> Result<(), Self::Error> {
            if self.fail_on_low {
                return Err(());
            }
            if self.count < self.history.len() {
                self.history[self.count] = false;
                self.count += 1;
            }
            Ok(())
        }
    }

    #[test]
    fn temp_sensor_toggles_alert_led_and_propagates_errors() {
        let mut hot = TempSensor::new(MockSpi::new(82), MockPin::new());
        assert_eq!(hot.poll_and_alert(75), Ok(82));
        assert_eq!(hot.spi.last_tx, [0x01, 0x00]);
        assert_eq!(hot.alert_led.states(), &[true]);

        // التحقق من الحدّ الدقيق: rx[1] == limit (75 >= 75) يجب أن يفعّل set_high()
        let mut at_limit = TempSensor::new(MockSpi::new(75), MockPin::new());
        assert_eq!(at_limit.poll_and_alert(75), Ok(75));
        assert_eq!(at_limit.alert_led.states(), &[true]);

        let mut cool = TempSensor::new(MockSpi::new(60), MockPin::new());
        assert_eq!(cool.poll_and_alert(75), Ok(60));
        assert_eq!(cool.alert_led.states(), &[false]);

        let mut spi_err = MockSpi::new(82);
        spi_err.fail = true;
        let mut broken_spi = TempSensor::new(spi_err, MockPin::new());
        assert_eq!(broken_spi.poll_and_alert(75), Err(DriverError::Spi));

        let mut pin_err = MockPin::new();
        pin_err.fail_on_low = true;
        let mut broken_pin = TempSensor::new(MockSpi::new(60), pin_err);
        assert_eq!(broken_pin.poll_and_alert(75), Err(DriverError::Pin));

        let mut pin_high_err = MockPin::new();
        pin_high_err.fail_on_high = true;
        let mut broken_high = TempSensor::new(MockSpi::new(80), pin_high_err);
        assert_eq!(broken_high.poll_and_alert(75), Err(DriverError::Pin));
    }

    #[test]
    fn pulse_reset_drives_low_then_high_and_stops_on_error() {
        let mut pin = MockPin::new();
        assert_eq!(pulse_reset(&mut pin), Ok(()));
        assert_eq!(pin.states(), &[false, true]);

        let mut failing = MockPin::new();
        failing.fail_on_low = true;
        assert_eq!(pulse_reset(&mut failing), Err(()));
        assert_eq!(failing.states(), &[]);

        let mut failing_high = MockPin::new();
        failing_high.fail_on_high = true;
        assert_eq!(pulse_reset(&mut failing_high), Err(()));
        assert_eq!(failing_high.states(), &[false]);
    }

    // --- اختبارات التمرين 4: xdp_filter_packet (802.1Q / QinQ + IPv4 / IPv6 + Fail-Closed) ---

    fn build_ipv4_packet(
        vlans: &[(u16, u16)],
        ihl: u8,
        proto: u8,
        src_port: u16,
        dst_port: u16,
    ) -> ([u8; 64], usize) {
        let mut pkt = [0u8; 64];
        let mut off = 12;
        for &(tpid, tci) in vlans {
            pkt[off..off + 2].copy_from_slice(&tpid.to_be_bytes());
            pkt[off + 2..off + 4].copy_from_slice(&tci.to_be_bytes());
            off += 4;
        }
        pkt[off..off + 2].copy_from_slice(&ETH_P_IPV4.to_be_bytes());
        off += 2;
        pkt[off] = (4 << 4) | (ihl & 0x0F);
        pkt[off + 9] = proto;
        let l4 = off + (ihl as usize) * 4;
        if l4 + 4 <= pkt.len() {
            pkt[l4..l4 + 2].copy_from_slice(&src_port.to_be_bytes());
            pkt[l4 + 2..l4 + 4].copy_from_slice(&dst_port.to_be_bytes());
        }
        (pkt, l4 + 4)
    }

    fn build_ipv6_packet(
        vlans: &[(u16, u16)],
        next_header: u8,
        src_port: u16,
        dst_port: u16,
    ) -> ([u8; 80], usize) {
        let mut pkt = [0u8; 80];
        let mut off = 12;
        for &(tpid, tci) in vlans {
            pkt[off..off + 2].copy_from_slice(&tpid.to_be_bytes());
            pkt[off + 2..off + 4].copy_from_slice(&tci.to_be_bytes());
            off += 4;
        }
        pkt[off..off + 2].copy_from_slice(&ETH_P_IPV6.to_be_bytes());
        off += 2;
        pkt[off] = 6 << 4;
        pkt[off + 6] = next_header;
        let l4 = off + IPV6_HLEN;
        pkt[l4..l4 + 2].copy_from_slice(&src_port.to_be_bytes());
        pkt[l4 + 2..l4 + 4].copy_from_slice(&dst_port.to_be_bytes());
        (pkt, l4 + 4)
    }

    #[test]
    fn xdp_filter_drops_blocked_tcp_udp_and_supports_ipv4_options_and_single_vlan() {
        let (telnet_tcp, len_t) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 0, 23);
        let (alt_telnet_udp, len_u) = build_ipv4_packet(&[], 5, IPPROTO_UDP, 0, 2323);
        let (https_tcp, len_h) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 0, 443);
        let (telnet_with_opts, len_o) = build_ipv4_packet(&[], 6, IPPROTO_TCP, 0, 23);

        assert_eq!(xdp_filter_packet(&telnet_tcp[..len_t]), XdpAction::Drop);
        assert_eq!(xdp_filter_packet(&alt_telnet_udp[..len_u]), XdpAction::Drop);
        assert_eq!(xdp_filter_packet(&https_tcp[..len_h]), XdpAction::Pass);
        assert_eq!(
            xdp_filter_packet(&telnet_with_opts[..len_o]),
            XdpAction::Drop
        );

        // وسم 802.1Q مفرد (0x8100) + IPv4
        let (vlan_drop, len_vd) = build_ipv4_packet(&[(ETH_P_8021Q, 100)], 5, IPPROTO_TCP, 0, 23);
        let (vlan_pass, len_vp) = build_ipv4_packet(&[(ETH_P_8021Q, 100)], 5, IPPROTO_TCP, 0, 443);
        assert_eq!(xdp_filter_packet(&vlan_drop[..len_vd]), XdpAction::Drop);
        assert_eq!(xdp_filter_packet(&vlan_pass[..len_vp]), XdpAction::Pass);

        // منفذ مصدر محظور (23 أو 2323) مع منفذ وجهة مسموح (443) -> Pass (الترشيح على dst_port فقط)
        let (blocked_src_tcp, len_bst) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 23, 443);
        let (blocked_src_udp, len_bsu) = build_ipv4_packet(&[], 5, IPPROTO_UDP, 2323, 443);
        assert_eq!(
            xdp_filter_packet(&blocked_src_tcp[..len_bst]),
            XdpAction::Pass
        );
        assert_eq!(
            xdp_filter_packet(&blocked_src_udp[..len_bsu]),
            XdpAction::Pass
        );
    }

    #[test]
    fn xdp_filter_supports_double_tagged_qinq_and_ipv6() {
        let qinq = [(ETH_P_8021AD, 10), (ETH_P_8021Q, 20)];
        let (qinq_v6_drop, len_d) = build_ipv6_packet(&qinq, IPPROTO_TCP, 0, 23);
        let (qinq_v6_udp_drop, len_ud) = build_ipv6_packet(&qinq, IPPROTO_UDP, 0, 2323);
        let (qinq_v6_pass, len_p) = build_ipv6_packet(&qinq, IPPROTO_TCP, 0, 443);
        let (qinq_icmpv6, len_i) = build_ipv6_packet(&qinq, 58, 0, 23);

        assert_eq!(xdp_filter_packet(&qinq_v6_drop[..len_d]), XdpAction::Drop);
        assert_eq!(
            xdp_filter_packet(&qinq_v6_udp_drop[..len_ud]),
            XdpAction::Drop
        );
        assert_eq!(xdp_filter_packet(&qinq_v6_pass[..len_p]), XdpAction::Pass);
        assert_eq!(xdp_filter_packet(&qinq_icmpv6[..len_i]), XdpAction::Pass);

        // منفذ مصدر محظور (23 أو 2323) مع منفذ وجهة مسموح (443) في IPv6 -> Pass
        let (v6_blocked_src_tcp, len_v6_bst) = build_ipv6_packet(&qinq, IPPROTO_TCP, 23, 443);
        let (v6_blocked_src_udp, len_v6_bsu) = build_ipv6_packet(&qinq, IPPROTO_UDP, 2323, 443);
        assert_eq!(
            xdp_filter_packet(&v6_blocked_src_tcp[..len_v6_bst]),
            XdpAction::Pass
        );
        assert_eq!(
            xdp_filter_packet(&v6_blocked_src_udp[..len_v6_bsu]),
            XdpAction::Pass
        );
    }

    #[test]
    fn xdp_filter_fails_closed_on_truncated_or_malformed_headers_and_passes_non_ip() {
        // ترويسة Ethernet مبتورة -> Drop (Fail-Closed)
        assert_eq!(xdp_filter_packet(&[]), XdpAction::Drop);
        assert_eq!(xdp_filter_packet(&[0u8; 13]), XdpAction::Drop);

        // وسم VLAN مبتور -> Drop (Fail-Closed)
        let mut trunc_vlan = [0u8; 16];
        trunc_vlan[12..14].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
        assert_eq!(xdp_filter_packet(&trunc_vlan), XdpAction::Drop);

        // 3 وسوم VLAN متداخلة (تتجاوز MAX_VLAN_TAGS=2) -> Drop (Fail-Closed)
        let mut triple_vlan = [0u8; 32];
        triple_vlan[12..14].copy_from_slice(&ETH_P_8021AD.to_be_bytes());
        triple_vlan[16..18].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
        triple_vlan[20..22].copy_from_slice(&ETH_P_8021Q.to_be_bytes());
        assert_eq!(xdp_filter_packet(&triple_vlan), XdpAction::Drop);

        // ترويسة IPv4 مبتورة أو مشوّهة (أقل من 20B أو إصدار != 4 أو IHL < 5 أو خيارات/L4 مبتورة) -> Drop
        let (trunc_v4, _) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 0, 443);
        assert_eq!(
            xdp_filter_packet(&trunc_v4[..ETH_HLEN + IPV4_MIN_HLEN - 1]),
            XdpAction::Drop
        );

        let (mut bad_ver, len) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 0, 443);
        bad_ver[14] = 0x65;
        assert_eq!(xdp_filter_packet(&bad_ver[..len]), XdpAction::Drop);

        let (bad_ihl, len_ihl) = build_ipv4_packet(&[], 4, IPPROTO_TCP, 0, 443);
        assert_eq!(xdp_filter_packet(&bad_ihl[..len_ihl]), XdpAction::Drop);

        let (trunc_opts, _) = build_ipv4_packet(&[], 6, IPPROTO_TCP, 0, 443);
        assert_eq!(
            xdp_filter_packet(&trunc_opts[..ETH_HLEN + 6 * 4 - 1]),
            XdpAction::Drop
        );
        assert_eq!(
            xdp_filter_packet(&trunc_opts[..ETH_HLEN + 6 * 4 + L4_PORTS_LEN - 1]),
            XdpAction::Drop
        );

        // ترويسة IPv6 مبتورة (أقل من 40B) أو إصدار خاطئ أو L4 مبتورة -> Drop (Fail-Closed)
        let (v6, _) = build_ipv6_packet(&[], IPPROTO_TCP, 0, 443);
        assert_eq!(
            xdp_filter_packet(&v6[..ETH_HLEN + IPV6_HLEN - 1]),
            XdpAction::Drop
        );
        assert_eq!(
            xdp_filter_packet(&v6[..ETH_HLEN + IPV6_HLEN + 2]),
            XdpAction::Drop
        );

        let mut bad_v6_ver = v6;
        bad_v6_ver[ETH_HLEN] = 5 << 4;
        assert_eq!(
            xdp_filter_packet(&bad_v6_ver[..ETH_HLEN + IPV6_HLEN + 4]),
            XdpAction::Drop
        );

        // EtherType غير IP (مثل ARP 0x0806) -> Pass
        let mut arp = [0u8; 42];
        arp[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        assert_eq!(xdp_filter_packet(&arp), XdpAction::Pass);

        // بروتوكول ICMP (1) داخل IPv4 سليم -> Pass
        let (icmp, len_icmp) = build_ipv4_packet(&[], 5, 1, 0, 23);
        assert_eq!(xdp_filter_packet(&icmp[..len_icmp]), XdpAction::Pass);

        // شظية IPv4 غير أولية (frag_offset != 0) تُسقط Fail-Closed حتى لو طابقت البايتات منفذًا مسموحًا (443)
        let (mut frag_non_initial, len_frag) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 443);
        frag_non_initial[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x0001u16.to_be_bytes());
        assert_eq!(
            xdp_filter_packet(&frag_non_initial[..len_frag]),
            XdpAction::Drop
        );

        let (mut frag_mf_non_initial, len_mf_frag) =
            build_ipv4_packet(&[(ETH_P_8021Q, 100)], 5, IPPROTO_UDP, 50000, 443);
        let vlan_ip_off = ETH_HLEN + VLAN_TAG_LEN;
        frag_mf_non_initial[vlan_ip_off + 6..vlan_ip_off + 8]
            .copy_from_slice(&0x2001u16.to_be_bytes());
        assert_eq!(
            xdp_filter_packet(&frag_mf_non_initial[..len_mf_frag]),
            XdpAction::Drop
        );

        // حزمة IPv4 غير مجزّأة مع علم DF (0x4000) وشظية أولية مع علم MF (0x2000، frag_offset == 0) تمرّان طبيعيًا
        let (mut df_https, len_df) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 443);
        df_https[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x4000u16.to_be_bytes());
        assert_eq!(xdp_filter_packet(&df_https[..len_df]), XdpAction::Pass);

        let (mut mf_first_https, len_mf) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 443);
        mf_first_https[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert_eq!(
            xdp_filter_packet(&mf_first_https[..len_mf]),
            XdpAction::Pass
        );

        let (mut mf_first_telnet, len_mf_t) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 23);
        mf_first_telnet[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert_eq!(
            xdp_filter_packet(&mf_first_telnet[..len_mf_t]),
            XdpAction::Drop
        );

        // البتّ المحجوز فقط (0x8000، frag_offset == 0) لا يثير رفضًا خاطئًا
        let (mut reserved_bit, res_len) = build_ipv4_packet(&[], 5, IPPROTO_TCP, 50000, 443);
        reserved_bit[ETH_HLEN + 6..ETH_HLEN + 8].copy_from_slice(&0x8000u16.to_be_bytes());
        assert_eq!(xdp_filter_packet(&reserved_bit[..res_len]), XdpAction::Pass);
    }

    // --- اختبارات التمرين 5: seccomp-bpf و Landlock ---

    #[test]
    fn seccomp_filter_checks_audit_arch_before_nr_and_defaults_to_kill() {
        // الاستدعاءات المسموحة على x86_64: read(0), write(1), munmap(11), exit_group(231)
        for nr in WORKER_ALLOWED_SYSCALLS {
            assert_eq!(
                eval_seccomp_filter(SeccompData {
                    arch: AuditArch::X86_64,
                    nr,
                }),
                SeccompVerdict::Allow
            );
        }

        // statx(332) يعيد ENOSYS للسماح بمسار بديل آمن
        assert_eq!(
            eval_seccomp_filter(SeccompData {
                arch: AuditArch::X86_64,
                nr: SYS_STATX,
            }),
            SeccompVerdict::Errno(ENOSYS)
        );

        // إغلاق ثغرة Compat-ABI (int 0x80): الرقم 11 على i386 هو execve ويجب قتله فورًا
        assert_eq!(
            eval_seccomp_filter(SeccompData {
                arch: AuditArch::I386Compat,
                nr: 11,
            }),
            SeccompVerdict::KillProcess
        );
        assert_eq!(
            eval_seccomp_filter(SeccompData {
                arch: AuditArch::Aarch64,
                nr: 0,
            }),
            SeccompVerdict::KillProcess
        );

        // حظر واجهة x32 التي تحمل بتّ __X32_SYSCALL_BIT حتى مع AuditArch::X86_64
        assert_eq!(
            eval_seccomp_filter(SeccompData {
                arch: AuditArch::X86_64,
                nr: 11 | X32_SYSCALL_BIT,
            }),
            SeccompVerdict::KillProcess
        );

        // الافتراضي KillProcess لأي استدعاء خارج القائمة البيضاء (execve=59, socket=41)
        assert_eq!(
            eval_seccomp_filter(SeccompData {
                arch: AuditArch::X86_64,
                nr: 59,
            }),
            SeccompVerdict::KillProcess
        );
        assert_eq!(
            eval_seccomp_filter(SeccompData {
                arch: AuditArch::X86_64,
                nr: 41,
            }),
            SeccompVerdict::KillProcess
        );
    }

    #[test]
    fn landlock_rel_path_rejects_absolute_traversal_and_nul_bytes() {
        assert_eq!(validate_landlock_rel_path("a.txt"), Ok("a.txt"));
        assert_eq!(
            validate_landlock_rel_path("pub/docs/readme.md"),
            Ok("pub/docs/readme.md")
        );
        assert_eq!(
            validate_landlock_rel_path("report..v1.txt"),
            Ok("report..v1.txt")
        );
        assert_eq!(validate_landlock_rel_path("pub/./a.txt"), Ok("pub/./a.txt"));

        assert_eq!(validate_landlock_rel_path(""), Err(PathError::Empty));
        assert_eq!(
            validate_landlock_rel_path("/etc/passwd"),
            Err(PathError::AbsolutePath)
        );
        assert_eq!(
            validate_landlock_rel_path("\\Windows\\System32"),
            Err(PathError::AbsolutePath)
        );
        assert_eq!(
            validate_landlock_rel_path("../etc/passwd"),
            Err(PathError::ParentTraversal)
        );
        assert_eq!(
            validate_landlock_rel_path("pub/../../etc/shadow"),
            Err(PathError::ParentTraversal)
        );
        assert_eq!(
            validate_landlock_rel_path("pub\\..\\secret"),
            Err(PathError::ParentTraversal)
        );
        assert_eq!(
            validate_landlock_rel_path("..\\etc\\passwd"),
            Err(PathError::ParentTraversal)
        );
        assert_eq!(
            validate_landlock_rel_path(".."),
            Err(PathError::ParentTraversal)
        );
        assert_eq!(
            validate_landlock_rel_path("pub/.."),
            Err(PathError::ParentTraversal)
        );
        assert_eq!(
            validate_landlock_rel_path("pub\\.."),
            Err(PathError::ParentTraversal)
        );
        assert_eq!(
            validate_landlock_rel_path("/../etc/passwd"),
            Err(PathError::AbsolutePath)
        );
        assert_eq!(
            validate_landlock_rel_path("pub/ok.txt\0.jpg"),
            Err(PathError::NulByte)
        );
        assert_eq!(
            validate_landlock_rel_path("/etc/passwd\0"),
            Err(PathError::NulByte)
        );
        assert_eq!(validate_landlock_rel_path("../\0"), Err(PathError::NulByte));
    }
}
