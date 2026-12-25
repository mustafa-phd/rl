# 10.2 العتاد، MMIO، `read_volatile`/`write_volatile`، والمقاطعات

التخاطب مع العتاد (UART، المؤقتات، وحدات DMA) يتم عبر **سجلات الإدخال/الإخراج المربوطة بالذاكرة (MMIO)**؛ القراءة والكتابة العادية هناك خطيرة لأن المترجم قد **يحذفها أو يدمجها أو يخزّنها مؤقتًا في سجل المعالج**.

لذلك يجب استخدام **`ptr::read_volatile`** و **`ptr::write_volatile`**، وحماية عمليات التعديل المشتركة مع المقاطعات (ISRs) بـ **أقسام حرجة (Critical Sections)** أو طوابير **SPSC خالية من الأقفال**، وضبط **حواجز العتاد وصيانة الكاش** قبل وبعد كل نقل **DMA**.

**خريطة الدرس:** نبدأ ببناء مفهوم `MMIO` من المبادئ الأولى تدريجيًا (`UnsafeCell` + `volatile`، ثم أعلام البتّات، ثم `Sealed Typestate`) قبل دمجها في مثال `HwCell<T, M>` ونسخة `#![no_std]`، ثم نقارن `PAC` (`svd2rust`) بالمؤشرات الخام، ونشرح المقاطعات العتادية (`ISR`) والأقسام الحرجة وطابور `SPSC` الخالي من الأقفال، ونختم بتماسك `DMA` ومقارنة `volatile` بـ `Atomic`.

## بناء `MMIO` الآمن من المبادئ الأولى (خطوة بخطوة)

قبل كتابة غلاف سجلات العتاد الكامل، نبني الآليات الثلاث التي تجعل الوصول إلى السجلات دقيقًا ومحصَّنًا وقت الترجمة، واحدةً تلو الأخرى:

### الخطوة 1: لماذا نحتاج `UnsafeCell<T>` مع `read_volatile` و `write_volatile`؟

القراءة والكتابة العادية في Rust تسمح للمترجم بافتراض أن الذاكرة لا تتغيّر خارجيًا، فيُخزّن القيمة في سجل المعالج أو يحذف كتابات متكررة. لحماية سجل محاكى في RAM نجمع أداتين:

- **`UnsafeCell<T>` + `#[repr(transparent)]`:** يعطّل افتراض ثبات القيمة خلف `&self` ويجعل النوع `!Sync` تلقائيًا، مع تخطيط ذاكرة مطابق تمامًا لـ `T` بصفر حشو.
- **`ptr::read_volatile` و `ptr::write_volatile`:** يُجبران المترجم على إصدار تعليمة تحميل أو تخزين فعلية في كل استدعاء:

```rust
use core::cell::UnsafeCell;
use core::ptr;

#[repr(transparent)]
struct SimpleReg(UnsafeCell<u32>);

let reg = SimpleReg(UnsafeCell::new(0));
// SAFETY: `reg.0.get()` مؤشر محاذى وصالح لـ `u32` داخل `UnsafeCell` بملكية حصرية هنا.
unsafe { ptr::write_volatile(reg.0.get(), 0x03); }
// SAFETY: المؤشر نفسه محاذى وصالح للقراءة المتقلبة لـ `u32`.
assert_eq!(unsafe { ptr::read_volatile(reg.0.get()) }, 0x03);
```

### الخطوة 2: التعامل مع أعلام البتّات (`1 << n`، `&`، `|`) دون مسح بقية السجل

سجلات التحكم العتادية تحزم عدة أعلام في كلمة `u32` واحدة؛ لذا نعرّف كل علم بإزاحة `1 << n`، ونفحص جاهزيته بالمعامل `&`، ونفعّل علمًا جديدًا بالمعامل `|` كي لا نمسح بقية البتّات المفعّلة مسبقًا:

```rust
const TX_READY: u32 = 1 << 0;   // البت 0 = 0b01
const ENABLE_IRQ: u32 = 1 << 1; // البت 1 = 0b10

let ctrl = TX_READY | ENABLE_IRQ;
assert_ne!(ctrl & TX_READY, 0);
assert_eq!(ctrl, 0b11);
```

### الخطوة 3: قفل أوضاع الوصول وقت الترجمة بـ `Sealed Typestate` و `PhantomData<fn() -> M>`

في العتاد، الكتابة على سجل حالة للقراءة فقط (`Read-Only`) خطأ عتادي صامت؛ ولمنعه وقت الترجمة بصفر بايت إضافي نستخدم **سمة مختومة (`mod sealed`)** حتى لا يزوّر أي كود خارجي وضعًا جديدًا، ونُقحم النوع الوهمي `M` داخل الهيكل عبر `PhantomData<fn() -> M>`.

بذلك تُتاح دالة `load` فقط لـ `M: CanRead`، وتُتاح `store` فقط لـ `M: CanWrite`؛ فيصبح تمرير `RoCell` إلى `store` خطأ ترجمة حتميًا دون أي فحص وقت التشغيل.

وقبل الجمع في غلاف متكامل، نضيف قيدين أساسيين على التنفيذ: **`T: Copy`** (لأن `read_volatile` ينسخ البتات خامًا دون نقل ملكية، فيُسمح به فقط لأنواع الأعداد الصحيحة لا لأنواع تملك `Drop`)، وقيد **`F: FnOnce(T) -> T`** في دالة التحديث `update` لقبول إغلاق `|v| v | MASK` يُدمج وقت الترجمة بصفر كلفة.

الآن نجمع `UnsafeCell<T>` و `volatile` وأعلام البتّات و `Sealed Typestate` في غلاف متكامل:

## مثال عملي

نبني غلاف `HwCell<T, M>` على مرحلتين واضحتين، وكلتاهما تعتمدان على `core::*` فقط لتعمل الوحدة نفسها بلا تعديل في `#![no_std]`.

### الجزء 1: تعريف أوضاع الوصول المختومة وبنية `HwCell`

نُغلق الأوضاع الثلاثة (`RoCell` و `WoCell` و `RwCell`) خلف وحدة خاصة `mod sealed` كي يستحيل على أي شيفرة خارجية تزوير وضع وصول جديد، ونربط الوضع بالهيكل عبر `PhantomData<fn() -> M>` تحت `#[repr(transparent)]` بصفر بايت إضافي:

```rust
// [no_std: الجزء 1 — أوضاع الوصول المختومة وبنية HwCell بصفر كلفة حجمية]
#![no_std]

pub mod hw_types {
    use core::cell::UnsafeCell;
    use core::marker::PhantomData;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait CellMode: sealed::Sealed {}
    pub trait CanRead: CellMode {}
    pub trait CanWrite: CellMode {}

    pub struct RoCell(());
    pub struct WoCell(());
    pub struct RwCell(());

    impl sealed::Sealed for RoCell {}
    impl sealed::Sealed for WoCell {}
    impl sealed::Sealed for RwCell {}
    impl CellMode for RoCell {}
    impl CellMode for WoCell {}
    impl CellMode for RwCell {}
    impl CanRead for RoCell {}
    impl CanRead for RwCell {}
    impl CanWrite for WoCell {}
    impl CanWrite for RwCell {}

    #[repr(transparent)]
    pub struct HwCell<T, M: CellMode = RwCell> {
        inner: UnsafeCell<T>,
        _mode: PhantomData<fn() -> M>,
    }

    impl<T: Copy, M: CellMode> HwCell<T, M> {
        pub const fn with_mode(init: T) -> Self {
            Self { inner: UnsafeCell::new(init), _mode: PhantomData }
        }
    }
}
```

### الجزء 2: تنفيذ القراءة والكتابة المتطايرة (`load` / `store` / `update`) وتشغيل سجل UART

قبل كتابة دوال الوصول المتطاير على `HwCell`، لاحظ كيف يوزّع نظام الأنواع الصلاحيات ساكنًا على ثلاث كتل `impl` منفصلة:

- **كتلة القراءة (`M: CanRead`):** تُتيح `load(&self)` عبر `ptr::read_volatile` لسجلّي `RoCell` و `RwCell` فقط، فتمنع قراءة `WoCell` وقت الترجمة.
- **كتلة الكتابة (`M: CanWrite`):** تُتيح `store(&mut self, val)` عبر `ptr::write_volatile` لسجلّي `WoCell` و `RwCell` فقط، فتمنع تعديل `RoCell`.
- **كتلة التحديث (`M: CanRead + CanWrite`):** تحصر `update()` في `RwCell` وحده لتنفيذ دورة `Read-Modify-Write` (كتفعيل `ENABLE_IRQ` دون مسح `TX_READY`).

#### 2أ) تقييد القراءة والكتابة المتطايرة (`RoCell` و`WoCell` عبر `CanRead`/`CanWrite`)

في المقطع الأول نبني وحدة `mod hw` التي تحصر `load()` في `CanRead` و`store()` في `CanWrite`، فيرفض المترجم تلقائيًا الكتابة في سجل الحالة `RoCell` أو قراءة سجل الأوامر `WoCell`:

```rust
mod hw {
    use core::{cell::UnsafeCell, marker::PhantomData, ptr};
    mod sealed { pub trait Sealed {} }
    pub trait CellMode: sealed::Sealed {}
    pub trait CanRead: CellMode {}
    pub trait CanWrite: CellMode {}
    pub struct RoCell(());
    pub struct WoCell(());
    impl sealed::Sealed for RoCell {}
    impl sealed::Sealed for WoCell {}
    impl CellMode for RoCell {}
    impl CellMode for WoCell {}
    impl CanRead for RoCell {}
    impl CanWrite for WoCell {}

    #[repr(transparent)]
    pub struct HwCell<T, M: CellMode> {
        inner: UnsafeCell<T>,
        _mode: PhantomData<fn() -> M>,
    }
    impl<T: Copy, M: CellMode> HwCell<T, M> {
        pub const fn with_mode(init: T) -> Self {
            Self { inner: UnsafeCell::new(init), _mode: PhantomData }
        }
    }
    impl<T: Copy, M: CanRead> HwCell<T, M> {
        pub fn load(&self) -> T {
            // SAFETY: `UnsafeCell<T>` يوفّر مؤشرًا محاذى وصالحًا للقراءة المتطايرة لـ `T: Copy`.
            unsafe { ptr::read_volatile(self.inner.get()) }
        }
    }
    impl<T: Copy, M: CanWrite> HwCell<T, M> {
        pub fn store(&mut self, val: T) {
            // SAFETY: `&mut self` يضمن وصولًا حصريًا ومؤشر `UnsafeCell<T>` محاذى وصالح للكتابة.
            unsafe { ptr::write_volatile(self.inner.get(), val) };
        }
    }
}

let status = hw::HwCell::<u32, hw::RoCell>::with_mode(1 << 0);
let mut tx_cmd = hw::HwCell::<u32, hw::WoCell>::with_mode(0);
assert_eq!(status.load(), 1);
tx_cmd.store(0x55);
```

#### 2ب) دورة القراءة-التعديل-الكتابة (`update`) على سجل `RwCell`

أمّا سجل التحكم `RwCell` فيجمع `CanRead + CanWrite` معًا؛ لذا نضيف كتلة `impl` ثالثة تتيح `update()` لتفعيل بتّات المقاطعة (`ENABLE_IRQ`) دون مسح `TX_READY`:

```rust
mod hw {
    use core::{cell::UnsafeCell, marker::PhantomData, ptr};
    mod sealed { pub trait Sealed {} }
    pub trait CellMode: sealed::Sealed {}
    pub trait CanRead: CellMode {}
    pub trait CanWrite: CellMode {}
    pub struct RwCell(());
    impl sealed::Sealed for RwCell {}
    impl CellMode for RwCell {}
    impl CanRead for RwCell {}
    impl CanWrite for RwCell {}
    #[repr(transparent)]
    pub struct HwCell<T, M: CellMode = RwCell> {
        inner: UnsafeCell<T>,
        _mode: PhantomData<fn() -> M>,
    }
    impl<T: Copy, M: CellMode> HwCell<T, M> {
        pub const fn with_mode(init: T) -> Self {
            Self { inner: UnsafeCell::new(init), _mode: PhantomData }
        }
    }
    impl<T: Copy, M: CanRead> HwCell<T, M> {
        pub fn load(&self) -> T {
            // SAFETY: `UnsafeCell<T>` يوفّر مؤشرًا محاذى وصالحًا للقراءة المتطايرة لـ `T: Copy`.
            unsafe { ptr::read_volatile(self.inner.get()) }
        }
    }
    impl<T: Copy, M: CanWrite> HwCell<T, M> {
        pub fn store(&mut self, val: T) {
            // SAFETY: `&mut self` يضمن وصولًا حصريًا ومؤشر `UnsafeCell<T>` محاذى وصالح للكتابة.
            unsafe { ptr::write_volatile(self.inner.get(), val) };
        }
    }
    impl<T: Copy, M: CanRead + CanWrite> HwCell<T, M> {
        pub fn update<F: FnOnce(T) -> T>(&mut self, f: F) {
            self.store(f(self.load()));
        }
    }
}
const TX_READY: u32 = 1 << 0;
const ENABLE_IRQ: u32 = 1 << 1;
let mut ctrl = hw::HwCell::<u32>::with_mode(TX_READY);
ctrl.update(|v| v | ENABLE_IRQ);
println!("UART CTRL = {:#06b}", ctrl.load());
// UART CTRL = 0b0011
```

**لماذا تعمل وحدة `mod hw` نفسها مباشرةً في مكتبة `#![no_std]`؟**

- **عزل الوحدة وصفر تبعية على `std`:** لا تستورد `mod hw` إلا `core::cell::UnsafeCell` و`core::marker::PhantomData` و`core::ptr`، لذا يكفي وضع `#![no_std]` في جذر المكتبة لتعمل بلا تعديل على المتحكمات المجردة، بينما يمنع إغلاق الحقول بناء `HwCell` من الخارج أو تجاوز أوضاع `RoCell`/`WoCell`/`RwCell`.
- **صفر كلفة وحماية `RMW`:** لا يضيف `PhantomData<fn() -> M>` أي بايت بفضل `#[repr(transparent)]`، وتقتصر `update()` على الأوضاع التي تجمع `CanRead + CanWrite` فقط.

> **تطبيق عملي قابل للتشغيل:** اختبر غلاف `VolatileReg<T, M>` بأوضاع الوصول المختومة (`ReadOnly` / `WriteOnly` / `ReadWrite`) ودواله `set_bits` و `clear_bits` و `wait_ready` مع `dma_fence` في [`src/mmio.rs`](../examples/level-10-nostd/src/mmio.rs) ضمن حزمة [`level-10-nostd`](../examples/level-10-nostd/) عبر:
> `cargo check --manifest-path examples/Cargo.toml -p level-10-nostd` و `cargo test --manifest-path examples/Cargo.toml -p level-10-nostd`.

> **مختبر بداية عملي (`Starter Lab`):** طبّق `read` و `write` و `modify` و `set_bits` و `clear_bits` و `wait_ready` فوق `VolatileReg<T, M>` بأوضاع الوصول المختومة (`ReadOnly` / `WriteOnly` / `ReadWrite`) في [`ex-10-nostd-mmio` (`mmio.rs`)](../exercises/ex-10-nostd-mmio/src/mmio.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio`.

### خطأ قريب (Near-Miss) وحدّ المحاكاة: متى نستخدم `UnsafeCell<T>` ومتى يُفرض `*mut T`؟

عند التعامل مع السجلات المتطايرة في Rust، **يُعدّ بناء مرجع عادي (`&T` أو `&mut T`) مباشرةً على عنوان MMIO حقيقي سلوكًا غير معرّف (`UB`)**؛ لأن قواعد الترادف في Rust/LLVM (`noalias` و`dereferenceable`) تفترض أن الذاكرة خلف `&T` ثابتة لا تتغيّر خارجيًا وخلف `&mut T` حصرية للبرنامج وحده، ما يبيح للمحسّن القراءة التخمينية أو إعادة الترتيب فوق سجل عتادي قد تُمسح حالته بمجرد قراءته.

لاحظ أولًا كيف يوقف المترجم محاولة الكتابة المتطايرة عبر مرجع قراءة `&u32`:

```rust
// ❌ محاولة تمرير مرجع عادي (&u32) مباشرةً إلى ptr::write_volatile (تتطلب *mut T!)
fn write_reg(reg: &u32, val: u32) {
    unsafe {
        core::ptr::write_volatile(reg, val); // خطأ ترجمة E0308: متوقع `*mut u32` ووُجد `&u32`
    }
}

let x = 0u32;
write_reg(&x, 1);
```

**لماذا يفشل وما البديل الصحيح في كل بيئة؟**
- تمرير `&u32` إلى `ptr::write_volatile` يخرق قواعد الترادف ويرفضه المترجم فورًا؛ كما أن **ترقيته إلى `&mut u32` على عنوان MMIO عتادي خطأ فادح أيضًا** لأنه يمنح LLVM ضمانَي `noalias` و`dereferenceable` على ذاكرة يتقاسمها المعالج مع العتاد الخارجي.
- لذلك نفرّق بوضوح تام بين **محاكاة السجل في ذاكرة RAM** وبين **سجل MMIO الفيزيائي على العتاد الحقيقي**:

| البُعد | سجل RAM محاكى (`HwCell<T, M>` فوق `UnsafeCell<T>` + `PhantomData<fn() -> M>`) | عتاد MMIO حقيقي (`MmioReg<T>` فوق `*mut T` / `VolatilePtr`) |
| --- | --- | --- |
| **نوع التغليف** | يملك قيمة `T` داخل `UnsafeCell<T>` في ذاكرة RAM عادية | يحتفظ بعنوان خام `*mut T` فقط دون إنشاء `&T` أو `&mut T` على العنوان الفيزيائي |
| **لماذا يعمل بأمان؟** | `UnsafeCell<T>` يعطّل افتراض ثبات القيمة خلف `&self` ويجعل النوع `!Sync` تلقائيًا لمنع المشاركة غير المتزامنة مع الخيوط أو المقاطعات | يتفادى إطلاق `noalias`/`dereferenceable` على عنوان العتاد، فتُنفَّذ كل قراءة وكتابة حصريًا عبر `read_volatile` و`write_volatile` دون قراءة تخمينية |
| **متى تستخدمه؟** | اختبارات الوحدة ومحاكاة السجلات في ذاكرة RAM على جهاز التطوير | برامج تشغيل العتاد الفعلية عند عناوين فيزيائية ثابتة (مثل `0x4000_0000 as *mut u32`) |

بناءً على هذه القاعدة، نحتفظ في برامج تشغيل العتاد الفعلي بمؤشّر خام `*mut T` داخل غلاف **`MmioReg<T>`** دون بناء أي مرجع إلى العنوان الفيزيائي:

```rust
#![no_std]

use core::ptr;

mod sealed {
    pub trait Sealed {}
    impl Sealed for u8 {}
    impl Sealed for u16 {}
    impl Sealed for u32 {}
    impl Sealed for u64 {}
}

/// أنواع كلمات السجلات المسموح بها في `MmioReg` (كل نمط بتّات صالح، بلا فجوات قيم).
pub trait MmioWord: Copy + sealed::Sealed {}
impl MmioWord for u8 {}
impl MmioWord for u16 {}
impl MmioWord for u32 {}
impl MmioWord for u64 {}

#[repr(transparent)]
pub struct MmioReg<T: MmioWord> { ptr: *mut T }

impl<T: MmioWord> MmioReg<T> {
    /// # Safety
    /// - يجب أن يكون `addr` عنوان MMIO فيزيائيًا صالحًا ومحاذى لـ `T` وحصري الملكية لهذا الغلاف.
    /// - يجب أن يدعم السجل العتادي القراءة والكتابة المتطايرة بعرض `size_of::<T>()` دون آثار جانبية غير مرغوبة.
    pub const unsafe fn from_addr(addr: usize) -> Self { Self { ptr: addr as *mut T } }

    pub fn read(&self) -> T {
        // SAFETY: يضمن `from_addr` صلاحية ومحاذاة `self.ptr`، وتضمن `MmioWord` صلاحية كل نمط بتّات بلا `&T`.
        unsafe { ptr::read_volatile(self.ptr) }
    }

    pub fn write(&mut self, val: T) {
        // SAFETY: `&mut self` يمنع التداخل البرمجي، ويضمن `from_addr` دعم السجل للكتابة المتطايرة عبر `*mut T`.
        unsafe { ptr::write_volatile(self.ptr, val) }
    }

    pub fn modify<F: FnOnce(T) -> T>(&mut self, f: F) {
        let next = f(self.read());
        self.write(next);
    }
}
```

- **لماذا نقيّد `MmioReg<T>` بسمة مختومة (`MmioWord`) بدل `T: Copy`؟** السمة المختومة (`sealed::Sealed`) تحصر `T` في كلمات صحيحة غير موقّعة (`u8`/`u16`/`u32`/`u64`) يكون كل نمط بتّات فيها صالحًا؛ فلو قُبلت أنواع ذات **فجوات قيم (`Niches`)** مثل `bool` أو `char` أو `NonZeroU32` أو `enum` وقرأ `read_volatile` بتّات عتادية غير صالحة لوقع **سلوك غير معرّف (`UB`) فوريًا** — وبذلك ينتقل الضمان من «انضباط المستدعي» إلى **رفض وقت الترجمة**.

- **أغلفة الصلاحيات المقيّدة بالأنواع (`ReadOnly` / `WriteOnly` / `ReadWrite`):** بدل تعريض `.read()` و`.write()` في `MmioReg<T>`، توفّر حزم **tock-registers** و **volatile** (ومثال [`mmio.rs`](../examples/level-10-nostd/src/mmio.rs)) أوضاع `ReadOnly`/`WriteOnly`/`ReadWrite` (المقابلة لـ `RoCell`/`WoCell`/`RwCell` في `HwCell<T, M>`) لمنع الكتابة في سجل قراءة-فقط أو قراءة سجل كتابة-فقط أو **Clear-on-Read** / **W1C** وقت الترجمة.

## طبقة وصول المحيطيات المولَّدة (`PAC` عبر `svd2rust`) مقابل المؤشرات الخام

كتابة عناوين سحرية (`0x4001_100C as *mut u32`) وأقنعة بتّات يدويًا مصدر خصب لثغرات إتلاف العتاد. في منظومة Embedded Rust، تولّد أداة **`svd2rust`** حزمة **PAC** (مثل `stm32f4` أو `nrf52840-pac`) تلقائيًا من ملف **CMSIS-SVD XML** الرسمي للشريحة، فتوفر ثلاث ضمانات وقت الترجمة بصفر كلفة:

1. **ملكية فردية (`Peripherals::take()` Singleton):** تمنع مشغّلين مختلفين من امتلاك نفس الطرفية (`USART1`) في آن واحد.
2. **صلاحيات قراءة/كتابة مُحقّقة بالأنواع:** سجل الحالة للقراءة فقط لا يملك `.write()`؛ والبتات المحجوزة (`Reserved`) محمية من الكتابة العشوائية.
3. **حقول بتّات مسمّاة (Typed Bitfields):** بدل `reg.modify(|v| v | (1 << 13) | (1 << 3))` تكتب واجهة مقروءة ومفحوصة:

```rust
// [خارجي: نموذج استخدام PAC مولَّد عبر svd2rust مثل stm32f4]
fn enable_usart1() {
    let dp = stm32f4::stm32f407::Peripherals::take().unwrap(); // Singleton: لن ينجح الاستدعاء الثاني
    dp.USART1.cr1().modify(|_, w| w.ue().set_bit().te().set_bit()); // read_volatile -> modify -> write_volatile
}
```

## المقاطعات العتادية (`ISR`) والأقسام الحرجة (`Critical Sections`)

عند وصول إشارة عتادية (مثل وصول بايت على UART أو انتهاء مؤقّت)، يُعلّق المعالج الكود الرئيسي فورًا بين أي تعليمتين، ويدفع السجلات النشطة على المكدّس، ويقفز عبر جدول المتجهات إلى **معالج المقاطعة (`ISR`)**. هذا التداخل غير المتوقّع يخلق خطَرَين قاتلين على نواة واحدة:

1. **ضياع التحديث في القراءة-التعديل-الكتابة (`Lost Update` في RMW):** إذا نفّذ البرنامج الرئيسي `ctrl.modify(|v| v | BIT_A)` فقرأ القيمة القديمة، ثم قاطعه `ISR` وفعّل `BIT_B` وكتب السجل، فعندما يعود البرنامج الرئيسي سيكتب نسخته القديمة + `BIT_A` و**يمحو `BIT_B` صامتًا!**
2. **جمود القفل الدوار (`Single-Core SpinLock Deadlock`):** إذا أمسك البرنامج الرئيسي قفل `SpinLock` عاديًا، ثم جاءت مقاطعة على **نفس النواة** وحاول `ISR` أخذ نفس القفل، سيجمد المعالج للأبد لأن البرنامج الرئيسي لن يعود لتحرير القفل أبدًا.

### كيف تحل `critical-section` و`PRIMASK`/`BASEPRI` المشكلة؟

- **حجب المقاطعات في ARM Cortex-M:**
  - **`PRIMASK` (`cpsid i` / `cpsie i`):** يحجب **جميع** المقاطعات القابلة للتهيئة (مع إبقاء `NMI` و`HardFault`). سريع وحاسم للأقسام الحرجة القصيرة جدًا (بضع تعليمات).
  - **`BASEPRI` / أولويات `NVIC`:** يحجب فقط المقاطعات التي تساوي أو تقل أولويتها عن عتبة محددة، فيُبقي المقاطعات فائقة الحساسية للزمن الحقيقي (مثل التحكم بالمحركات أو الراديو) تعمل بزمن استجابة صفري. *(تنبيه معماري: يتوفر `BASEPRI` على **ARMv7-M** و**ARMv8-M Mainline** مثل Cortex-M3/M4/M7/M33، ولا يوجد على **ARMv6-M** مثل Cortex-M0/M0+ ولا **ARMv8-M Baseline** مثل Cortex-M23 التي تعتمد على `PRIMASK`.)*
- **حزمة `critical-section` (رمز الصلاحية وقت الترجمة):** بدل تعطيل المقاطعات يدويًا ونسيان إعادة تفعيلها عند الخروج المبكر بـ `?` أو `return`، تمرّر `critical_section::with(|cs| ...)` **رمزًا (`cs: CriticalSection<'_>`)** يثبت لنظام الأنواع أن المقاطعات معطّلة حاليًا، ولا يفتح `Mutex::borrow(cs)` بدونه:

```rust
// [خارجي: يتطلب حزمة critical-section مع تفعيل تنفيذ العتاد مثل cortex-m]
use core::cell::RefCell;
use critical_section::Mutex;

static SHARED_FLAGS: Mutex<RefCell<u32>> = Mutex::new(RefCell::new(0));

pub fn set_flag_from_main_or_isr(bit: u32) {
    // تعطّل المقاطعات تلقائيًا وتعيد تفعيلها بحتمية RAII حتى عند الخروج المبكر
    critical_section::with(|cs| {
        *SHARED_FLAGS.borrow(cs).borrow_mut() |= bit;
    });
}
```

## طابور حلقي `SPSC` خالٍ من الأقفال بين `ISR` والحلقة الرئيسية

تعطيل المقاطعات ممتاز لتحديث سجل سريع، لكنه يرفع **تأخير المقاطعات (Interrupt Latency)** إذا استُخدم لنسخ حزم بيانات كبيرة. النمط المعماري القياسي لتمرير البيانات من **`ISR` (منتِج وحيد — Producer)** إلى **الحلقة الرئيسية (مستهلِك وحيد — Consumer)** دون تعطيل المقاطعات هو **طابور حلقي `SPSC` خالٍ من الأقفال (`Lock-Free SPSC Ring Buffer`)**:

- **`ISR` وحده يكتب `tail`** (بترتيب **`Release`** بعد كتابة البايت) ويقرأ `head` (بترتيب **`Acquire`**).
- **الحلقة الرئيسية وحدها تكتب `head`** (بترتيب **`Release`** بعد قراءة البايت) وتقرأ `tail` (بترتيب **`Acquire`**).
- سعة المخزن قوة للعدد 2 (`N = 4`) فيصبح الالتفاف عملية قناع بتّي رخيصة (`& (N - 1)`) بلا قسمة عتادية (`%`).

### أ) البنية الساكنة في `.bss` عبر `const fn` و`[const { AtomicU8::new(0) }; N]`

بفضل تهيئة المصفوفات الذرّية داخل `const fn` نُخصّص الطابور ساكنًا في `.bss` وقت الترجمة مع فرض شرط أن تكون السعة `N` قوةً للعدد 2 (`assert!(N.is_power_of_two())`):

```rust
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

struct SpscRing<const N: usize> {
    buf: [AtomicU8; N],
    head: AtomicUsize, // يعدّله المستهلك (الحلقة الرئيسية) فقط
    tail: AtomicUsize, // يعدّله المنتج (ISR) فقط
}

impl<const N: usize> SpscRing<N> {
    const fn new() -> Self {
        assert!(N.is_power_of_two(), "السعة يجب أن تكون قوة للعدد 2");
        Self {
            buf: [const { AtomicU8::new(0) }; N],
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
        }
    }
}

static RX_QUEUE: SpscRing<4> = SpscRing::new();
assert_eq!(RX_QUEUE.buf.len(), 4);
assert_eq!((RX_QUEUE.head.load(Ordering::Relaxed), RX_QUEUE.tail.load(Ordering::Relaxed)), (0, 0));
```

### ب) منتِج `ISR` (`push_from_isr`) ومستهلِك الحلقة الرئيسية (`pop_in_main`)

ينشر `ISR` البايت ثم يحدّث `tail` بترتيب `Release`، وتقرأ الحلقة الرئيسية `tail` بترتيب `Acquire` فتضمن رؤية البايت قبل تحرير الخانة عبر `head.store(..., Release)` بصفر `unsafe` وصفر أقفال:

```rust
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

struct SpscRing<const N: usize> {
    buf: [AtomicU8; N],
    head: AtomicUsize,
    tail: AtomicUsize,
}

impl<const N: usize> SpscRing<N> {
    const fn new() -> Self {
        assert!(N.is_power_of_two());
        Self {
            buf: [const { AtomicU8::new(0) }; N],
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
        }
    }
    fn push_from_isr(&self, byte: u8) -> Result<(), u8> {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        if tail.wrapping_sub(head) == N { return Err(byte); }
        self.buf[tail & (N - 1)].store(byte, Ordering::Relaxed);
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        Ok(())
    }
    fn pop_in_main(&self) -> Option<u8> {
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        if head == tail { return None; }
        let byte = self.buf[head & (N - 1)].load(Ordering::Relaxed);
        self.head.store(head.wrapping_add(1), Ordering::Release);
        Some(byte)
    }
}

static RX_QUEUE: SpscRing<4> = SpscRing::new();
for &b in b"UART" { assert_eq!(RX_QUEUE.push_from_isr(b), Ok(())); }
assert_eq!(RX_QUEUE.push_from_isr(b'!'), Err(b'!'));
let mut out = [0u8; 4];
for slot in &mut out { *slot = RX_QUEUE.pop_in_main().unwrap(); }
assert_eq!((&out, RX_QUEUE.pop_in_main()), (b"UART", None));
println!("spsc isr->main ok: {}", core::str::from_utf8(&out).unwrap());
// spsc isr->main ok: UART
```

- **فرض قيد منتِج واحد ومستهلِك واحد وقت الترجمة (`split() -> (Producer, Consumer)`):** في المثال المبسط أعلاه تعتمد سلامة SPSC على انضباط المبرمج بألّا يستدعي `push_from_isr` إلا من منتِج واحد. أما في حزم الإنتاج مثل `heapless::spsc::Queue`، فتوفّر دالة `queue.split() -> (Producer<'_, T, N>, Consumer<'_, T, N>)` تقسّم الملكية الحصرية `&mut self` إلى مقبضين غير قابلين للنسخ (`!Clone`)؛ فيمنع مدقّق الاستعارة (Borrow Checker) إنشاء منتِجين أو مستهلِكين في آن واحد **وقت الترجمة**.
- **قيد معمارية `Cortex-M0`/`M0+` (`thumbv6m-none-eabi`):** تفتقر هذه المعمارية (ARMv6-M) إلى تعليمات الحصر العتادي **`LDREX`/`STREX`**، لذلك لا تدعم عمليات التعديل الذرّية المركّبة (**RMW** مثل `compare_exchange`/`CAS` و`fetch_add`) عتاديًا؛ بينما **تدعم `load` و`store` الذرّيتين** مباشرةً — وهذا بالضبط سبب عمل `SpscRing` أعلاه بأمان وكفاءة على `Cortex-M0`/`M0+` لاعتماده على `load`/`store` فقط دون أي عملية RMW ذرّية.

## تماسك `DMA` وحواجز الذاكرة العتادية (`DMA Coherency`)

تنقل وحدة **DMA (Direct Memory Access)** البيانات مباشرةً بين المحيطيات و`RAM` دون المرور بنواة المعالج — وغالبًا **دون المرور بكاش البيانات (`D-Cache`)** على المتحكمات مثل **ARM Cortex-M7** والأنظمة غير المتماسكة مع الكاش، كما يوضّح المسار التالي:

```text
  CPU Core (Rust)                 D-Cache / Store Buffer              RAM / Peripheral
  ───────────────                 ──────────────────────              ────────────────
  write_volatile(Doorbell) ──X──> (ممنوع الحذف/الدمج بـ LLVM) ──────> [Device-nGnRnE / UC]
  TX Buffer Write ──────────────> [Dirty Cache Line]
                                         │ D-Cache Clean + DSB sy
                                         ▼
                                    RAM (مُحدَّث) ◄────────────────── DMA Engine يقرأ البيانات
```

لذلك فإن `core::sync::atomic::fence(Ordering::SeqCst)` (المُستخدم في [`examples/level-10-nostd/src/mmio.rs`](../examples/level-10-nostd/src/mmio.rs) كبديل تمثيلي للمحاكاة في RAM فقط) **لا يكفي أبدًا** على عتاد DMA حقيقي؛ لأنه يرتّب الذرّيات داخل نطاق النوى فقط (مثل `dmb ish` على AArch64):

| الاتجاه | التسلسل الإلزامي على عتاد غير متماسك مع الكاش (مثل Cortex-M7 / ARM64 غير متماسك) | ماذا يحدث لو أهملت خطوة واحدة؟ |
| --- | --- | --- |
| **إرسال TX (المعالج ← DMA)** | 1) ملء المخزن في RAM ← 2) **`D-Cache Clean`** (`DC CVAC` / `DCCMVAC`) ← 3) **`dsb sy` / `dsb osh`** لإتمام صيانة الكاش ← 4) `write_volatile` إلى سجل **Doorbell** | يقرأ DMA بيانات قديمة من RAM قبل وصول التعديل من الكاش، أو يصل أمر Doorbell قبل اكتمال `D-Cache Clean` لأن `DMB` لا يضمن إتمام صيانة الكاش |
| **استقبال RX (DMA ← المعالج)** | 1) قبل التسليح: **`D-Cache Clean/Invalidate`** لمخزن محاذى لسطر الكاش + **`DSB`** ← 2) كتابة DMA ومقاطعة الاكتمال ← 3) **`dma_rmb()`** ← 4) **`D-Cache Invalidate`** + **`DSB`** ← 5) قراءة المعالج | قد يطرد سطر كاش متسخ (`Dirty Eviction`) بيانات DMA، أو يقرأ المعالج نسخة قديمة/مجلوبة تخمينيًا (`Speculative Prefetch`)، ويُسقط `Invalidate` كتابات مجاورة بلا محاذاة لسطر الكاش |
| **البديل الأنظف (مخازن غير مخبّأة)** | تخصيص مخزن DMA في منطقة ذاكرة **غير قابلة للتخزين المؤقت (`Non-Cacheable`)** عبر وحدة **MPU** (في Bare-Metal) أو `dma_alloc_coherent` (في نواة Linux) مع إبقاء حاجز الترتيب (`dmb oshst`/`dsb sy`) | يُلغي أخطاء Clean/Invalidate تمامًا مقابل وصول أبطأ قليلًا من RAM مباشرةً |

## مقارنة: `volatile` مقابل `Atomic` والمقاطعات (Interrupts)

| الآلية | ماذا تمنع؟ | ماذا **لا** تمنع؟ |
| --- | --- | --- |
| **`read_volatile` / `write_volatile`** | تمنع **المترجم (LLVM)** من حذف أو دمج أو إعادة ترتيب الوصول للعتاد | **لا** تمنع سباقات البيانات بين الخيوط ولا توفر تزامن كاش بين النوى أو DMA! |
| **`Atomic*` (`Acquire`/`Release`)** | تضمن الذرّية وترتيب الذاكرة بين **النوى/الخيوط** وتبني طوابير `SPSC` بلا أقفال | **ليست** `volatile`، فقد يدمج LLVM أو يحذف قراءات/كتابات ذرّية مكررة حتى على عناوين MMIO، ولا تغني عن صيانة D-Cache في DMA غير المتماسك |
| **Critical Section** (تعطيل المقاطعات مؤقتًا) | يمنع ضياع تحديثات RMW وDeadlock إذا قاطع **ISR** خيطًا يمسك بنفس القفل | يجب أن يبقى قصيرًا جدًا حتى لا يضيع زمن الاستجابة الفوري (Real-time latency) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يسبّب القفل العادي (`SpinLock`) Deadlock مع المقاطعات على نواة واحدة؟** إذا حجز البرنامج الرئيسي قفلًا، ثم جاءت مقاطعة عتاد (IRQ) على **نفس النواة** وحاول معالج المقاطعة (ISR) حجز نفس القفل، سيتوقف المعالج إلى الأبد لأن البرنامج الرئيسي لن يعود لتحرير القفل أبدًا! الحل: **عطّل المقاطعات قبل أخذ القفل** (`critical-section` أو `PRIMASK`/`BASEPRI`)، أو انقل البيانات عبر طابور **`SPSC` خالٍ من الأقفال**.
- **سمات الذاكرة في `MMU`/`MPU` شرطٌ مسبق لـ `volatile` و`dsb`:**
  - لا يكفي `read_volatile`/`write_volatile` ولا حتى حاجز `dsb` إذا كانت صفحة MMIO مُسقَطة بالخطأ في جداول الصفحات (أو إعدادات MPU) كذاكرة عادية قابلة للتخزين المؤقت (**`Normal Cacheable`**)؛ إذ سيظل كاش المعالج ومخزن الكتابة يدمجان الكتابات أو يؤجّلانها أو يعيدان قراءات قديمة من الكاش بدل مخاطبة السجل العتادي!
  - يجب تهيئة صفحات MMIO بسمة **`Device-nGnRnE`** (غير مجمّعة، غير معاد ترتيبها، بلا إقرار مبكّر) على ARM64، أو **`UC` (Uncacheable)** عبر PAT/MTRR على x86.
- **متى نحتاج حواجز ذاكرة العتاد وصيانة الكاش في DMA؟**
  - **لماذا لا يكفي `fence(Ordering::SeqCst)`؟** لأنه يرتّب الذرّيات داخل نطاق المعالج فقط (مثل `dmb ish` على AArch64 في نطاق Inner Shareable) ولا يضمن رؤية عتاد DMA الخارجي.
  - **التمييز بين `dsb sy`/`dsb osh` و `dmb oshst`:** مع صيانة الكاش اليدوية (`D-Cache Clean` قبل TX، و`Clean/Invalidate` قبل تسليح RX ثم `Invalidate` بعده)، يجب إصدار **`dsb sy` أو `dsb osh`** لأن `DMB` لا يضمن إتمام صيانة الكاش قبل الكتابة لسجل **Doorbell** أو قراءة البيانات؛ أما **`dmb oshst`** (`dma_wmb()` في Linux) فمخصّص لترتيب الكتابات إلى **مخازن DMA المتماسكة أو `Non-Cacheable`** (أو بعد `dma_sync_single_for_device` التي تُصدر `DSB` مسبقًا) على **Cortex-M7** و**ARM64**.

## خطأ شائع

> **الخطأ:** استخدام `read_volatile` للتزامن بين خيطين (بدل `Atomic*`) كما كان شائعًا بالخطأ في C القديمة.
> **التصحيح:** في Rust، قراءة/كتابة `volatile` متزامنة من خيطين بدون ذرّية هي **Data Race (UB)**؛ استخدم `volatile` **للعتاد (MMIO) وتصفير الأسرار فقط**، واستخدم `Atomic*` للتزامن بين الخيوط.

## توقّع النتيجة

لو أرسلنا البايت `'A'` ثم البايت `'A'` إلى نفس عنوان سجل UART بكتابة عادية (`*reg = b'A'; *reg = b'A';`) بدل `write_volatile`، ماذا سيفعل محسّن LLVM؟

```rust
let mut reg = 0u8;
let p: *mut u8 = &mut reg;
// SAFETY: `p` مشتق من `&mut reg` الحيّ والمحاذى والحصري داخل النطاق دون أي ترادف متزامن.
unsafe {
    core::ptr::write_volatile(p, b'A');
    core::ptr::write_volatile(p, b'A');
    println!("final byte = {}", core::ptr::read_volatile(p) as char);
}
```

<details>
<summary>تحقق من توقعك</summary>

بكتابة عادية سيحذف LLVM الكتابة الأولى تمامًا كـ **Dead Store** ويرسل حرفًا واحدًا فقط!
أما مع `write_volatile` فيُجبر المترجم على إصدار تعليمتَي تخزين فعليتين للعتاد، ويطبع المثال `final byte = A`.

</details>

## تحدي

وسّع طابور المقاطعات الخالي من الأقفال `SpscRing<const N: usize>` بدالتين للمستهلِك في الحلقة الرئيسية دون تعطيل المقاطعات وبصفر `unsafe`: `fn len(&self) -> usize` لحساب عدد البايتات الجاهزة عبر `wrapping_sub` بترتيب `Acquire`، ودالة `fn drain_to(&self, dst: &mut [u8]) -> usize` لتفريغ دفعة تصل إلى `dst.len()` بايت دفعةً واحدة ثم نشر `head` الجديد بترتيب `Release`؛ واختبرها عبر الالتفاف حول حدود المخزن (`N = 4`).

<details>
<summary>الحل المقترح</summary>

```rust
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

struct SpscRing<const N: usize> {
    buf: [AtomicU8; N],
    head: AtomicUsize,
    tail: AtomicUsize,
}

impl<const N: usize> SpscRing<N> {
    const fn new() -> Self {
        assert!(N.is_power_of_two());
        Self { buf: [const { AtomicU8::new(0) }; N], head: AtomicUsize::new(0), tail: AtomicUsize::new(0) }
    }
    fn push_from_isr(&self, byte: u8) -> Result<(), u8> {
        let (tail, head) = (self.tail.load(Ordering::Relaxed), self.head.load(Ordering::Acquire));
        if tail.wrapping_sub(head) == N { return Err(byte); }
        self.buf[tail & (N - 1)].store(byte, Ordering::Relaxed);
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        Ok(())
    }
    fn len(&self) -> usize {
        self.tail.load(Ordering::Acquire).wrapping_sub(self.head.load(Ordering::Acquire))
    }
    fn drain_to(&self, dst: &mut [u8]) -> usize {
        let (head, tail) = (self.head.load(Ordering::Relaxed), self.tail.load(Ordering::Acquire));
        let count = tail.wrapping_sub(head).min(dst.len());
        for (i, slot) in dst[..count].iter_mut().enumerate() {
            *slot = self.buf[head.wrapping_add(i) & (N - 1)].load(Ordering::Relaxed);
        }
        if count > 0 { self.head.store(head.wrapping_add(count), Ordering::Release); }
        count
    }
}

let ring = SpscRing::<4>::new();
for &b in b"AB" { assert_eq!(ring.push_from_isr(b), Ok(())); }
let mut first = [0u8; 2];
assert_eq!(ring.drain_to(&mut first), 2);
for &b in b"CDEF" { assert_eq!(ring.push_from_isr(b), Ok(())); } // يلتفّ عبر حدود N=4
assert_eq!(ring.len(), 4);
let mut wrapped = [0u8; 4];
assert_eq!(ring.drain_to(&mut wrapped), 4);
assert_eq!((&first, &wrapped, ring.len()), (b"AB", b"CDEF", 0));
println!("spsc drain wrapped={}", core::str::from_utf8(&wrapped).unwrap());
// spsc drain wrapped=CDEF
```

</details>

---

- استخدم `read_volatile`/`write_volatile` لكل سجل MMIO (وفضّل PAC مولَّدًا عبر `svd2rust` على المؤشرات الخام) لمنع LLVM من حذف أو دمج عمليات العتاد.
- احمِ تعديلات RMW المشتركة مع المقاطعات بـ `critical-section` (`PRIMASK`/`BASEPRI`) لمنع Lost Updates وDeadlock، واستخدم طابور `SPSC` بذرّيات `Acquire`/`Release` لنقل البيانات من `ISR` إلى الحلقة الرئيسية دون تعطيل المقاطعات.
- `volatile` للعتاد وليس للتزامن بين الخيوط؛ ولـ DMA حقيقي استخدم `dsb sy`/`dsb osh` بعد صيانة كاش البيانات اليدوية (`D-Cache Clean`/`Invalidate` قبل وبعد النقل)، أو `dmb oshst` (`dma_wmb()`) مع المخازن المتماسكة/غير القابلة للتخزين المؤقت بدل الاكتفاء بـ `atomic::fence`.

**المصادر:** [Writing an OS in Rust (Hardware Interrupts)](https://os.phil-opp.com/)، [The Embedded Rust Book](https://docs.rust-embedded.org/book/)، [The Rust Reference (Volatile)](https://doc.rust-lang.org/reference/)، [`docs.rs/critical-section`](https://docs.rs/critical-section/) | **السابق:** [10.1 البرمجة بدون مكتبة قياسية (`#![no_std]` و `alloc`)](01-no-std-and-alloc.md) | **التالي:** [10.2ب طبقة تجريد العتاد المحمولة (`embedded-hal`)](02b-embedded-hal-drivers.md) | **الدليل:** [دليل المستوى](./README.md)
