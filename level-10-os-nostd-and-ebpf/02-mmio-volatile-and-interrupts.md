# 10.2 العتاد، `MMIO`، `read_volatile`/`write_volatile`، والمقاطعات

التخاطب مع العتاد — مثل منفذ الاتصال التسلسلي (**`UART`** — Universal Asynchronous Receiver-Transmitter) والمؤقّتات — يتم عبر **سجلات الإدخال/الإخراج المربوطة بالذاكرة (`MMIO` — Memory-Mapped I/O)**؛ حيث يمثّل عنوان ذاكرة محدد سجلًا ماديًا داخل الشريحة لا خانة `RAM` عادية. القراءة والكتابة العادية هناك خطيرة لأن المترجم قد **يحذفها أو يدمجها أو يخزّنها مؤقتًا في سجل المعالج**.

**خريطة الدرس:** قراءة وكتابة متطايرة لسجل `UART` ← لماذا تفشل القراءة العادية مع `MMIO` ← أعلام البتّات ← غلاف سجل متطاير (`HwReg<T>`) ← طبقة `PAC` (`svd2rust`) ← المقاطعات (`ISR`) والأقسام الحرجة (`PRIMASK`/`BASEPRI` و`critical-section`) ← طابور `SPSC` ومقارنة `volatile` بـ `Atomic` ← ملحق التحصين (`UnsafeCell`، وأوضاع `HwCell<T, M>`، وتماسك `DMA`).

## مثال عملي: قراءة وكتابة متطايرة لسجل `UART`

قبل أي نظرية أو جداول، لنشغّل برنامجًا قصيرًا يحاكي سجل تحكّم لمنفذ `UART` بعرض `u32`. نستخدم فيه **`UnsafeCell`** (خلية التعديل الداخلي في `core` التي تُخبر المترجم بأن القيمة قابلة للتغيير فتمنعه من افتراض ثباتها).

كما نفعّل فيه علم **طلب المقاطعة العتادية (`IRQ` — Interrupt Request)**، وهي الإشارة التي ينبّه بها العتاد المعالجَ عند جاهزية البيانات. يضبط المثال `TX_READY` و`ENABLE_IRQ` عبر **`ptr::write_volatile`** و **`ptr::read_volatile`** ويطبع النتيجة الثنائية:

```rust
use core::cell::UnsafeCell;
use core::ptr;

const TX_READY: u32 = 1 << 0;   // البت 0 = 0b0001
const ENABLE_IRQ: u32 = 1 << 1; // البت 1 = 0b0010

let uart_ctrl = UnsafeCell::new(TX_READY);
// SAFETY: `uart_ctrl.get()` مؤشّر محاذٍ وصالح لـ `u32` بملكية حصرية هنا.
let next = unsafe { ptr::read_volatile(uart_ctrl.get()) } | ENABLE_IRQ;
// SAFETY: المؤشّر نفسه محاذٍ وصالح للكتابة المتطايرة لـ `u32`.
unsafe { ptr::write_volatile(uart_ctrl.get(), next) };
// SAFETY: القراءة المتطايرة تقرأ أحدث قيمة كُتبت دون تخزين مؤقت في سجل.
let val = unsafe { ptr::read_volatile(uart_ctrl.get()) };
println!("UART CTRL = {val:#06b}");
// UART CTRL = 0b0011
```

لاحظ ما حققته الدالتان **`read_volatile`** و **`write_volatile`**: أجبرتا مترجم LLVM على إصدار تعليمة تحميل وتخزين فعلية للذاكرة في كل مرة دون حذفها أو دمجها. الآن نفكّك كل فكرة وحدها بتدرّج واضح.

---

## 1. لماذا لا تكفي القراءة والكتابة العادية مع `MMIO`؟

في ذاكرة `RAM` العادية، إذا كتبت قيمة إلى متغير مرتين متتاليتين دون قراءته بينهما، يحقّ للمحسّن حذف الكتابة الأولى؛ وإذا انتظرت في حلقة `while *status == 0 {}` فقد يقرأ المحسّن القيمة مرةً واحدة في سجل المعالج ويدور للأبد!

أما في سجلات **`MMIO`** فالأمر مختلف جذريًا؛ لأن العتاد الخارجي يغيّر قيمة السجل من تلقاء نفسه، وكل كتابة على عنوان السجل نفسه قد تُرسل بايتًا جديدًا عبر السلك. لذلك نجمع أداتين عند محاكاة سجل في `RAM`:

- **`UnsafeCell<T>` + `#[repr(transparent)]`:** يعطّل افتراض ثبات القيمة خلف مرجع مشترك `&self` ويجعل النوع `!Sync` تلقائيًا، مع تخطيط ذاكرة مطابق تمامًا لـ `T` بصفر حشو.
- **`ptr::read_volatile` و `ptr::write_volatile`:** يُجبران المترجم على إصدار تعليمة تحميل أو تخزين فعلية في كل استدعاء (ونشرح في ملحق التحصين متى يجب استخدام مؤشّر خام `*mut T` بدل `UnsafeCell<T>` على العتاد الفيزيائي).

---

## 2. أعلام البتّات (`1 << n`، `&`، `|`) دون مسح بقية السجل

سجلات التحكم العتادية تحزم عدة أعلام تحكّم وحالة في كلمة `u32` واحدة لتوفير المساحة. لكي نفعّل علمًا واحدًا دون مسح بقية البتّات المفعّلة مسبقًا، نعرّف كل علم بإزاحة **`1 << n`**، ونفحص جاهزيته بالمعامل **`&`**، ونفعّله بالمعامل **`|`**:

```rust
const TX_READY: u32 = 1 << 0;   // البت 0 = 0b01
const ENABLE_IRQ: u32 = 1 << 1; // البت 1 = 0b10

let ctrl = TX_READY | ENABLE_IRQ;
assert_ne!(ctrl & TX_READY, 0);
println!("ctrl={ctrl:#04b}");
// ctrl=0b11
```

---

## 3. مثال عملي: غلاف سجل متطاير بسيط (`HwReg<T>`)

تكرار كتل `unsafe { ptr::read_volatile(...) }` و`unsafe { ptr::write_volatile(...) }` في كل سطر من المشغّل يبعثر مسؤولية الأمان ويُسهّل الأخطاء. الخطوة الأولى لبناء تجريد نظيف هي عزل الوصول المتطاير داخل غلاف بسيط واحد **`HwReg<T>`** يجمع `UnsafeCell<T>` مع سمة `#[repr(transparent)]` (التي تضمن تطابق تخطيط الذاكرة مع `T` بصفر بايت إضافي) ويوفّر ثلاث عمليات واضحة:

- **`load(&self) -> T`:** قراءة متطايرة واحدة (مع قيد `T: Copy` لأن `read_volatile` ينسخ البتات خامًا).
- **`store(&mut self, val: T)`:** كتابة متطايرة حصرية عبر `&mut self`.
- **`update(&mut self, f)`:** دورة **القراءة-التعديل-الكتابة (`RMW` — Read-Modify-Write)** لتعديل بتّات محددة دون مسح بقية السجل.

*(ونشرح في ملحق التحصين كيف نُغلق صلاحيات القراءة والكتابة وقت الترجمة عبر أوضاع الوصول المختومة `HwCell<T, M>`.)*

```rust
use core::cell::UnsafeCell;
use core::ptr;

#[repr(transparent)]
struct HwReg<T> {
    inner: UnsafeCell<T>,
}

impl<T: Copy> HwReg<T> {
    const fn new(init: T) -> Self {
        Self { inner: UnsafeCell::new(init) }
    }
    fn load(&self) -> T {
        // SAFETY: `UnsafeCell<T>` يوفّر مؤشّرًا محاذًى وصالحًا لـ `T: Copy`.
        unsafe { ptr::read_volatile(self.inner.get()) }
    }
    fn store(&mut self, val: T) {
        // SAFETY: `&mut self` يضمن وصولًا حصريًا ومؤشّر `UnsafeCell<T>` صالح.
        unsafe { ptr::write_volatile(self.inner.get(), val) };
    }
    fn update<F: FnOnce(T) -> T>(&mut self, f: F) {
        let next = f(self.load());
        self.store(next);
    }
}

let mut ctrl = HwReg::new(0b0001u32);
ctrl.update(|v| v | 0b0110);
assert_eq!(ctrl.load(), 0b0111);
ctrl.update(|v| v & !0b0010);
assert_eq!(ctrl.load(), 0b0101);
println!("hw_reg = {:#06b}", ctrl.load());
// hw_reg = 0b0101
```

ولأن `HwReg<T>` لا يستورد إلا `core::*`، فهو يعمل بلا تعديل في `#![no_std]` بحجم مطابق تمامًا لـ `T` بفضل `#[repr(transparent)]`.

> **تطبيق عملي قابل للتشغيل:** اختبر غلاف `VolatileReg<T, M>` بأوضاع الوصول المختومة (`ReadOnly` / `WriteOnly` / `ReadWrite`) ودواله `set_bits` و `clear_bits` و `wait_ready` مع `dma_fence` في [`src/mmio.rs`](../examples/level-10-nostd/src/mmio.rs) ضمن حزمة [`level-10-nostd`](../examples/level-10-nostd/) عبر:
> `cargo check --manifest-path examples/Cargo.toml -p level-10-nostd` و `cargo test --manifest-path examples/Cargo.toml -p level-10-nostd`.

> **مختبر بداية عملي (`Starter Lab`):** طبّق `read` و `write` و `modify` و `set_bits` و `clear_bits` و `wait_ready` فوق `VolatileReg<T, M>` بأوضاع الوصول المختومة (`ReadOnly` / `WriteOnly` / `ReadWrite`) في [`ex-10-nostd-mmio` (`mmio.rs`)](../exercises/ex-10-nostd-mmio/src/mmio.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio`.

### خطأ قريب (Near-Miss)

تتطلّب `ptr::write_volatile` مؤشّرًا قابلًا للتعديل `*mut T`؛ لذا يوقف المترجم محاولة الكتابة عبر مرجع قراءة مشترك `&u32` فورًا وقت الترجمة:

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

**لماذا يفشل؟** تمرير `&u32` إلى `ptr::write_volatile` يخرق قواعد الترادف ويرفضه المترجم (`E0308`)؛ وحتى ترقيته إلى `&mut u32` على عنوان MMIO فيزيائي تُعدّ **UB** (راجع ملحق التحصين أدناه).

---

## 4. طبقة وصول المحيطيات المولَّدة (`PAC` عبر `svd2rust`) مقابل المؤشرات الخام

كتابة عناوين سحرية (`0x4001_100C as *mut u32`) وأقنعة بتّات يدويًا مصدر خصب لثغرات إتلاف العتاد. في منظومة Embedded Rust، تولّد أداة **`svd2rust`** **حزمة وصول المحيطيات (`PAC` — Peripheral Access Crate)** (مثل `stm32f4` أو `nrf52840-pac`) تلقائيًا من ملف التوصيف الرسمي للشريحة (**`CMSIS-SVD` XML**)، فتوفر ثلاث ضمانات وقت الترجمة بصفر كلفة:

1. **ملكية فردية (`Peripherals::take()` Singleton):** تمنع مشغّلين مختلفين من امتلاك نفس الطرفية (`USART1`) في آن واحد.
2. **صلاحيات قراءة/كتابة مُحقّقة بالأنواع:** سجل الحالة للقراءة فقط لا يملك `.write()`؛ والبتّات المحجوزة (`Reserved`) محمية من الكتابة العشوائية.
3. **حقول بتّات مسمّاة (Typed Bitfields):** بدل `reg.modify(|v| v | (1 << 13) | (1 << 3))` تكتب واجهة مقروءة ومفحوصة:

```rust
// [خارجي: نموذج استخدام PAC مولَّد عبر svd2rust مثل stm32f4]
pub fn enable_usart1() {
    let dp = stm32f4::stm32f407::Peripherals::take().unwrap(); // Singleton: لن ينجح ثانيةً
    dp.USART1.cr1().modify(|_, w| w.ue().set_bit().te().set_bit());
}
```

---

## 5. المقاطعات العتادية (`ISR`) والأقسام الحرجة (`Critical Sections`)

التعامل مع المقاطعات العتادية يتطلّب فهم خمس لبنات متتابعة؛ نعزل كل فكرة منها في خطوة مستقلة كي تتضح الصورة دون تداخل:

### 1. ما هو معالج المقاطعة العتادية (`ISR`)؟

عند وصول إشارة عتادية (`IRQ`) — مثل وصول بايت على `UART` أو انتهاء مؤقّت — يُعلّق المعالج الكود الرئيسي فورًا بين أي تعليمتين، ويدفع السجلات النشطة على المكدّس، ويقفز عبر جدول المتجهات إلى دالة خاصة تُسمّى **معالج المقاطعة (`ISR` — Interrupt Service Routine)**. وعند انتهاء المعالج يعيد المعالج السجلات ويستكمل الكود الرئيسي من حيث توقف.

### 2. خطر ضياع التحديث في القراءة-التعديل-الكتابة (`RMW Lost Update`)

لأن `ISR` قد يقاطع البرنامج الرئيسي في أي لحظة، فإن تعديل سجل مشترك عبر دورة **قراءة-تعديل-كتابة (`RMW`)** غير محمية يسبّب فقدانًا صامتًا للبيانات: إذا قرأ البرنامج الرئيسي القيمة القديمة ليعدّل البتّ `0`، ثم قاطعه `ISR` وفعّل البتّ `1` وكتب السجل، فعندما يعود البرنامج الرئيسي سيكتب نسخته القديمة و**يمحو تعديل `ISR` دون أي خطأ ظاهر**.

### 3. خطر جمود القفل الدوار على نواة واحدة (`Single-Core SpinLock Deadlock`)

قد يخطر لك حماية السجل بقفل دوّار (`SpinLock`) كما في البرامج متعددة الخيوط، لكن على نواة واحدة ينقلب القفل إلى **جمود أبدي (`Deadlock`)**: إذا أمسك البرنامج الرئيسي القفل ثم جاءت مقاطعة على **النواة نفسها** وحاول `ISR` أخذ القفل ذاته، فسيبقى `ISR` يدور إلى الأبد لأن البرنامج الرئيسي مُعلَّق ولن يعود لتحرير القفل إطلاقًا.

### 4. حجب المقاطعات العتادية (`PRIMASK` و `BASEPRI`)

لإغلاق خطرَي `Lost Update` و`SpinLock Deadlock` أثناء التحديثات القصيرة جدًا، يوفّر العتاد **قسمًا حرجًا (`Critical Section`)** يُعطّل المقاطعات مؤقتًا عبر سجلّين في معالجات ARM Cortex-M:

- **`PRIMASK` (`cpsid i` / `cpsie i`):** يحجب **جميع** المقاطعات القابلة للتهيئة (مع إبقاء **المقاطعة غير القابلة للحجب `NMI`** و`HardFault`). سريع وحاسم للأقسام الحرجة القصيرة جدًا.
- **`BASEPRI` / أولويات متحكم المقاطعات `NVIC`:** يحجب فقط المقاطعات التي تساوي أو تقل أولويتها عن عتبة محددة، فيُبقي المقاطعات فائقة الحساسية للزمن الحقيقي تعمل بزمن استجابة صفري. *(يتوفر `BASEPRI` على ARMv7-M وARMv8-M Mainline مثل Cortex-M3/M4/M7/M33، ولا يوجد على Cortex-M0/M0+/M23 التي تعتمد على `PRIMASK`.)*

### 5. القسم الحرج الآمن بالأنواع (`critical-section`)

تعطيل المقاطعات يدويًا محفوف بنسيان إعادة تفعيلها عند الخروج المبكر بـ `?` أو `return`. تعالج حزمة **`critical-section`** ذلك بحتمية `RAII` ونظام الأنواع: تمرّر `critical_section::with(|cs| ...)` **رمز صلاحية (`cs: CriticalSection<'_>`)** يثبت للمترجم أن المقاطعات معطّلة حاليًا، ولا يفتح `Mutex::borrow(cs)` بدونه:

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

---

## 6. طابور حلقي `SPSC` خالٍ من الأقفال بين `ISR` والحلقة الرئيسية

تعطيل المقاطعات ممتاز لتحديث سجل سريع، لكنه يرفع **تأخير المقاطعات (Interrupt Latency)** إذا استُخدم لنسخ حزم بيانات كبيرة. النمط المعماري القياسي لتمرير البيانات من **`ISR` (منتِج وحيد — Single Producer)** إلى **الحلقة الرئيسية (مستهلِك وحيد — Single Consumer)** دون تعطيل المقاطعات هو **طابور حلقي `SPSC` خالٍ من الأقفال (`Lock-Free SPSC Ring Buffer`)**:

- **`ISR` وحده يكتب `tail`** بترتيب **`Release`** (ينشر البايت المكتوب أولًا) ويقرأ `head` بترتيب **`Acquire`**.
- **الحلقة الرئيسية وحدها تكتب `head`** بترتيب **`Release`** (بعد قراءة البايت) وتقرأ `tail` بترتيب **`Acquire`**.
- نجعل السعة `N` قوةً للعدد 2 (`assert!(N.is_power_of_two())`) فيصبح الالتفاف عملية قناع بتّي رخيصة (`& (N - 1)`) بلا قسمة عتادية، مع تهيئة ساكنة في `.bss` عبر `[const { AtomicU8::new(0) }; N]`:

```rust
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
struct SpscRing<const N: usize> {
    buf: [AtomicU8; N],
    head: AtomicUsize, // يعدّله المستهلك (الحلقة الرئيسية) فقط
    tail: AtomicUsize, // يعدّله المنتج (ISR) فقط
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
        if tail.wrapping_sub(head) == N {
            return Err(byte);
        }
        self.buf[tail & (N - 1)].store(byte, Ordering::Relaxed);
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        Ok(())
    }
    fn pop_in_main(&self) -> Option<u8> {
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        if head == tail {
            return None;
        }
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

- **فرض قيد منتِج واحد ومستهلِك واحد وقت الترجمة:** في حزم الإنتاج مثل `heapless::spsc::Queue`، تقسّم دالة `queue.split` الملكية الحصرية `&mut self` إلى مقبضين غير قابلين للنسخ (`Producer` و`Consumer` كلاهما `!Clone`)؛ فيمنع مدقّق الاستعارة إنشاء منتِجين أو مستهلِكين في آن واحد **وقت الترجمة**.
- **قيد معمارية `Cortex-M0`/`M0+` (`thumbv6m-none-eabi`):** تفتقر ARMv6-M إلى تعليمات الحصر العتادي **`LDREX`/`STREX`** (فلا تدعم `CAS` أو `fetch_add` عتاديًا)، لكنها تدعم `load` و`store` الذرّيتين مباشرةً — ولذلك يعمل `SpscRing` أعلاه بكفاءة وأمان كاملين على `Cortex-M0`/`M0+`.

---

## 7. مقارنة: `volatile` مقابل `Atomic` والمقاطعات

قبل مقارنة الآليات الثلاث، لاحظ مكونَين عتاديين يظهران عند نقل البيانات السريع: **وحدة الوصول المباشر للذاكرة (`DMA` — Direct Memory Access)** التي تنقل البيانات مباشرةً بين الطرفيات و`RAM` دون تدخّل نواة المعالج، و**كاش البيانات (`D-Cache` — Data Cache)** وهي الذاكرة المخبّأة السريعة داخل المعالج التي قد تحتفظ بنسخة محلية لم تصل بعد إلى `RAM`. يوضّح الجدول التالي حدود كل آلية بدقة:

| الآلية | ماذا تمنع؟ | ماذا **لا** تمنع؟ |
| --- | --- | --- |
| **`read_volatile` / `write_volatile`** | تمنع **المترجم (LLVM)** من حذف أو دمج أو إعادة ترتيب الوصول للعتاد | **لا** تمنع سباقات البيانات بين الخيوط ولا توفر تزامن كاش بين النوى أو `DMA`! |
| **`Atomic*` (`Acquire`/`Release`)** | تضمن الذرّية وترتيب الذاكرة بين **النوى/الخيوط** وتبني طوابير `SPSC` بلا أقفال | **ليست** `volatile`، فقد يدمج LLVM أو يحذف قراءات/كتابات ذرّية مكررة على عناوين MMIO، ولا تغني عن صيانة `D-Cache` في `DMA` |
| **Critical Section** (تعطيل المقاطعات مؤقتًا) | يمنع ضياع تحديثات RMW وDeadlock إذا قاطع **ISR** خيطًا يمسك بنفس القفل | يجب أن يبقى قصيرًا جدًا حتى لا يضيع زمن الاستجابة الفوري (Real-time latency) |

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يسبّب القفل العادي (`SpinLock`) جمودًا (`Deadlock`) مع المقاطعات على نواة واحدة؟** إذا حجز البرنامج الرئيسي قفلًا، ثم جاءت مقاطعة عتاد (IRQ) على **نفس النواة** وحاول معالج المقاطعة (`ISR`) حجز نفس القفل، سيتوقف المعالج إلى الأبد لأن البرنامج الرئيسي لن يعود لتحرير القفل أبدًا! الحل: **عطّل المقاطعات قبل أخذ القفل** (`critical-section` أو `PRIMASK`/`BASEPRI`)، أو انقل البيانات عبر طابور **`SPSC` خالٍ من الأقفال**.
- **متى تتوقف عن `read_volatile`/`write_volatile` وحدها؟** عندما تتعامل مع نقل بيانات عبر وحدة **الوصول المباشر للذاكرة (`DMA` — Direct Memory Access)** أو صفحات ذاكرة مخبّأة في الكاش؛ إذ تمنع `volatile` تحسينات المترجم فقط ولا تغني عن تهيئة سمات الذاكرة وحواجز الكاش العتادية (التفاصيل الكاملة في ملحق التحصين أدناه).

## خطأ شائع

> **الخطأ:** استخدام `read_volatile` للتزامن بين خيطين (بدل `Atomic*`) كما كان شائعًا بالخطأ في C القديمة.
> **التصحيح:** في Rust، قراءة/كتابة `volatile` متزامنة من خيطين بدون ذرّية هي **سباق بيانات (`Data Race` = UB)**؛ استخدم `volatile` **للعتاد (MMIO) وتصفير الأسرار فقط**، واستخدم `Atomic*` للتزامن بين الخيوط.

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

ابنِ طابور تفريغ دفعي خالٍ من الأقفال `BatchRing<const N: usize>` بصفر `unsafe` يضمّ `push(&self, byte: u8) -> Result<(), u8>`، وأضف دالتَين للمستهلِك: `fn len(&self) -> usize` لحساب البايتات الجاهزة عبر `wrapping_sub` بترتيب `Acquire`، ودالة `fn drain_to(&self, dst: &mut [u8]) -> usize` لتفريغ دفعة تصل إلى `dst.len()` بايت دفعةً واحدة ثم نشر `head` الجديد بترتيب `Release`؛ واختبرها عبر الالتفاف حول حدود المخزن (`N = 4`).

<details>
<summary>الحل المقترح</summary>

```rust
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering};

struct BatchRing<const N: usize> { buf: [AtomicU8; N], head: AtomicUsize, tail: AtomicUsize }
impl<const N: usize> BatchRing<N> {
    const fn new() -> Self {
        assert!(N.is_power_of_two());
        Self {
            buf: [const { AtomicU8::new(0) }; N],
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
        }
    }
    fn push(&self, byte: u8) -> Result<(), u8> {
        let (tail, head) = (self.tail.load(Ordering::Relaxed), self.head.load(Ordering::Acquire));
        if tail.wrapping_sub(head) == N {
            return Err(byte);
        }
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
let ring = BatchRing::<4>::new();
for &b in b"AB" { assert_eq!(ring.push(b), Ok(())); }
let (mut first, mut wrapped) = ([0u8; 2], [0u8; 4]);
assert_eq!(ring.drain_to(&mut first), 2);
for &b in b"CDEF" { assert_eq!(ring.push(b), Ok(())); }
assert_eq!(ring.drain_to(&mut wrapped), 4);
assert_eq!((&first, &wrapped, ring.len()), (b"AB", b"CDEF", 0));
println!("spsc drain wrapped={}", core::str::from_utf8(&wrapped).unwrap());
// spsc drain wrapped=CDEF
```

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

### 1. ترادف LLVM وحدّ المحاكاة: متى نستخدم `UnsafeCell<T>` ومتى يُفرض `*mut T`؟

بناء مرجع عادي (`&T` أو `&mut T`) مباشرةً على **عنوان `MMIO` فيزيائي حقيقي** يُعدّ **سلوكًا غير معرّف (`UB`)**؛ لأن قواعد الترادف في Rust/LLVM (**`noalias`** و **`dereferenceable`**) تفترض أن الذاكرة خلف `&T` ثابتة لا تتغيّر خارجيًا وخلف `&mut T` حصرية للبرنامج وحده، ما يبيح للمحسّن القراءة التخمينية فوق سجل عتادي قد تُمسح حالته بمجرد قراءته (**Clear-on-Read**).

| البُعد | سجل RAM محاكى (`HwCell<T, M>` فوق `UnsafeCell<T>`) | عتاد MMIO حقيقي (`MmioReg<T>` فوق `*mut T` / `VolatilePtr`) |
| --- | --- | --- |
| **نوع التغليف** | يملك قيمة `T` داخل `UnsafeCell<T>` في ذاكرة RAM عادية | يحتفظ بعنوان خام `*mut T` فقط دون إنشاء `&T` أو `&mut T` على العنوان الفيزيائي |
| **لماذا يعمل بأمان؟** | `UnsafeCell<T>` يعطّل افتراض ثبات القيمة خلف `&self` ويجعل النوع `!Sync` تلقائيًا | يتفادى إطلاق `noalias`/`dereferenceable` على عنوان العتاد، فتُنفَّذ كل قراءة وكتابة حصريًا عبر `read_volatile`/`write_volatile` |
| **متى تستخدمه؟** | اختبارات الوحدة ومحاكاة السجلات في `RAM` على جهاز التطوير | برامج تشغيل العتاد الفعلية عند عناوين فيزيائية ثابتة (مثل `0x4000_0000 as *mut u32`) |

لذلك نحتفظ على العتاد الفعلي بمؤشّر خام `*mut T` داخل غلاف **`MmioReg<T>`** مقيّد بسمة مختومة **`MmioWord`** تحصر `T` في كلمات صحيحة غير موقّعة (`u8`/`u16`/`u32`/`u64`) يكون كل نمط بتّات فيها صالحًا؛ فلو قُبلت أنواع ذات **فجوات قيم (`Niches`)** مثل `bool` أو `char` أو `NonZeroU32` وقرأ `read_volatile` بتّات عتادية غير صالحة لوقع **UB فوريًا**:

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
    /// - يجب أن يكون `addr` عنوان MMIO فيزيائيًا صالحًا ومحاذًى لـ `T` وحصري الملكية.
    /// - يجب أن يدعم السجل القراءة والكتابة المتطايرة بعرض `size_of::<T>()`.
    pub const unsafe fn from_addr(addr: usize) -> Self { Self { ptr: addr as *mut T } }

    pub fn read(&self) -> T {
        // SAFETY: يضمن `from_addr` صلاحية ومحاذاة `self.ptr` وتضمن `MmioWord` صلاحية البتّات.
        unsafe { ptr::read_volatile(self.ptr) }
    }

    pub fn write(&mut self, val: T) {
        // SAFETY: `&mut self` يمنع التداخل البرمجي ويضمن `from_addr` صلاحية `*mut T`.
        unsafe { ptr::write_volatile(self.ptr, val) }
    }

    pub fn modify<F: FnOnce(T) -> T>(&mut self, f: F) {
        let next = f(self.read());
        self.write(next);
    }
}
```

- **أغلفة الصلاحيات المقيّدة بالأنواع (`ReadOnly` / `WriteOnly` / `ReadWrite`):** توفّر حزم **tock-registers** و **volatile** (ومثال [`mmio.rs`](../examples/level-10-nostd/src/mmio.rs)) أوضاع وصول مختومة لمنع الكتابة في سجل قراءة-فقط أو قراءة سجل كتابة-فقط أو **Clear-on-Read** / **W1C (Write-1-to-Clear)** وقت الترجمة.

### 2. أوضاع الوصول المختومة وقت الترجمة (`HwCell<T, M>` و `mod sealed`)

لتطوير غلاف `HwReg<T>` البسيط إلى غلاف يمنع الكتابة في سجل قراءة-فقط (`RoCell`) أو قراءة سجل كتابة-فقط (`WoCell`) **وقت الترجمة بصفر بايت إضافي**، نغلق أوضاع الوصول خلف وحدة خاصة **`mod sealed`** ونربط الوضع بالهيكل عبر `PhantomData<fn() -> M>`:

```rust
#![no_std]
pub mod hw {
    use core::{cell::UnsafeCell, marker::PhantomData, ptr};
    mod sealed { pub trait Sealed {} }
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
    pub struct HwCell<T, M: CellMode = RwCell> { inner: UnsafeCell<T>, _m: PhantomData<fn() -> M> }
    impl<T: Copy, M: CellMode> HwCell<T, M> {
        pub const fn with_mode(init: T) -> Self {
            Self { inner: UnsafeCell::new(init), _m: PhantomData }
        }
    }
    impl<T: Copy, M: CanRead> HwCell<T, M> {
        pub fn load(&self) -> T {
            // SAFETY: `UnsafeCell<T>` يوفّر مؤشّرًا محاذًى وصالحًا لـ `T: Copy`.
            unsafe { ptr::read_volatile(self.inner.get()) }
        }
    }
    impl<T: Copy, M: CanWrite> HwCell<T, M> {
        pub fn store(&mut self, val: T) {
            // SAFETY: `&mut self` يضمن وصولًا حصريًا ومؤشّر `UnsafeCell<T>` صالح.
            unsafe { ptr::write_volatile(self.inner.get(), val) };
        }
    }
    impl<T: Copy, M: CanRead + CanWrite> HwCell<T, M> {
        pub fn update<F: FnOnce(T) -> T>(&mut self, f: F) { self.store(f(self.load())); }
    }
}
```

### 3. تماسك `DMA` وحواجز الذاكرة العتادية (`DMA Coherency`)

تنقل وحدة **الوصول المباشر للذاكرة (`DMA` — Direct Memory Access)** البيانات مباشرةً بين المحيطيات و`RAM` دون المرور بنواة المعالج — وغالبًا **دون المرور بكاش البيانات (`D-Cache`)** على المتحكمات مثل **ARM Cortex-M7** والأنظمة غير المتماسكة مع الكاش:

```text
  CPU Core (Rust)                 D-Cache / Store Buffer              RAM / Peripheral
  ───────────────                 ──────────────────────              ────────────────
  write_volatile(Doorbell) ──X──> (ممنوع الحذف/الدمج بـ LLVM) ──────> [Device-nGnRnE / UC]
  TX Buffer Write ──────────────> [Dirty Cache Line]
                                         │ D-Cache Clean + DSB sy
                                         ▼
                                    RAM (مُحدَّث) ◄────────────────── DMA Engine يقرأ البيانات
```

- **سمات الذاكرة في `MMU`/`MPU` شرطٌ مسبق:** لا يكفي `volatile` ولا حتى حاجز `dsb` إذا كانت صفحة MMIO مُسقَطة بالخطأ كذاكرة عادية قابلة للتخزين المؤقت (**`Normal Cacheable`**)؛ يجب تهيئتها بسمة **`Device-nGnRnE`** على ARM64، أو **`UC` (Uncacheable)** عبر PAT/MTRR على x86.
- **لماذا لا يكفي `core::sync::atomic::fence(Ordering::SeqCst)`؟** لأنه يرتّب الذرّيات داخل نطاق النوى فقط (مثل `dmb ish` على AArch64 في نطاق Inner Shareable) ولا يضمن رؤية عتاد DMA الخارجي (يُستخدم في [`examples/level-10-nostd/src/mmio.rs`](../examples/level-10-nostd/src/mmio.rs) كبديل تمثيلي للمحاكاة في RAM فقط).
- **التمييز بين `dsb sy`/`dsb osh` و `dmb oshst`:** مع صيانة الكاش اليدوية يجب إصدار **`dsb sy`** (حاجز تزامن البيانات الكامل) لأن `dmb` لا يضمن إتمام صيانة الكاش قبل الكتابة لسجل **Doorbell**؛ أما **`dmb oshst`** (`dma_wmb()` في Linux) فمخصّص لترتيب الكتابات إلى **مخازن DMA المتماسكة أو `Non-Cacheable`**.

| الاتجاه | التسلسل الإلزامي على عتاد غير متماسك مع الكاش (مثل Cortex-M7 / ARM64) | ماذا يحدث لو أهملت خطوة واحدة؟ |
| --- | --- | --- |
| **إرسال TX (المعالج ← DMA)** | 1) ملء المخزن في RAM ← 2) **`D-Cache Clean`** (`DC CVAC` / `DCCMVAC`) ← 3) **`dsb sy` / `dsb osh`** ← 4) `write_volatile` إلى **Doorbell** | يقرأ DMA بيانات قديمة من RAM قبل وصول التعديل من الكاش، أو يصل أمر Doorbell قبل اكتمال `D-Cache Clean` |
| **استقبال RX (DMA ← المعالج)** | 1) قبل التسليح: **`D-Cache Clean/Invalidate`** لمخزن محاذى لسطر الكاش + **`DSB`** ← 2) كتابة DMA ومقاطعة الاكتمال ← 3) **`dma_rmb()`** ← 4) **`D-Cache Invalidate`** + **`DSB`** ← 5) قراءة المعالج | قد يطرد سطر كاش متسخ (`Dirty Eviction`) بيانات DMA، أو يقرأ المعالج نسخة قديمة/مجلوبة تخمينيًا، ويُسقط `Invalidate` كتابات مجاورة بلا محاذاة |
| **البديل الأنظف (مخازن غير مخبّأة)** | تخصيص مخزن DMA في منطقة ذاكرة **`Non-Cacheable`** عبر **MPU** (في Bare-Metal) أو `dma_alloc_coherent` (في نواة Linux) مع إبقاء حاجز الترتيب (`dmb oshst`/`dsb sy`) | يُلغي أخطاء Clean/Invalidate تمامًا مقابل وصول أبطأ قليلًا من RAM مباشرةً |

---

- استخدم `read_volatile`/`write_volatile` لكل سجل `MMIO` (وفضّل `PAC` مولَّدًا عبر `svd2rust` على المؤشرات الخام) لمنع LLVM من حذف أو دمج عمليات العتاد.
- احمِ تعديلات `RMW` المشتركة مع المقاطعات بـ `critical-section` (`PRIMASK`/`BASEPRI`) لمنع Lost Updates وDeadlock، واستخدم طابور `SPSC` بذرّيات `Acquire`/`Release` لنقل البيانات من `ISR` إلى الحلقة الرئيسية دون تعطيل المقاطعات.
- `volatile` للعتاد وليس للتزامن بين الخيوط؛ ولـ `DMA` حقيقي استخدم `dsb sy`/`dsb osh` بعد صيانة كاش البيانات اليدوية (`D-Cache Clean`/`Invalidate`)، أو `dmb oshst` (`dma_wmb()`) مع المخازن المتماسكة/غير القابلة للتخزين المؤقت بدل الاكتفاء بـ `atomic::fence`.

**المصادر:** [Writing an OS in Rust (Hardware Interrupts)](https://os.phil-opp.com/)، [The Embedded Rust Book](https://docs.rust-embedded.org/book/)، [The Rust Reference (Volatile)](https://doc.rust-lang.org/reference/)، [`docs.rs/critical-section`](https://docs.rs/critical-section/) | **السابق:** [10.1 البرمجة بدون مكتبة قياسية (`#![no_std]` و `alloc`)](01-no-std-and-alloc.md) | **التالي:** [10.2ب طبقة تجريد العتاد المحمولة (`embedded-hal`)](02b-embedded-hal-drivers.md) | **الدليل:** [دليل المستوى](./README.md)
