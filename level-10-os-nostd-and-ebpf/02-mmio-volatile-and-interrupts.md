# 10.2 العتاد، `MMIO`، `read_volatile`/`write_volatile`، والمقاطعات

التخاطب مع العتاد — مثل منفذ الاتصال التسلسلي (**`UART`**) والمؤقّتات — يتم عبر **سجلات الإدخال/الإخراج المربوطة بالذاكرة (`MMIO`)**؛ حيث يمثّل عنوان ذاكرة محدد سجلًا ماديًا داخل الشريحة لا خانة `RAM` عادية. القراءة والكتابة العادية هناك خطيرة لأن محسّن **`LLVM`** قد **يحذفها أو يدمجها أو يخزّنها مؤقتًا في سجل المعالج**.

**خريطة الدرس:** قراءة وكتابة متطايرة لسجل عتاد ← لماذا تفشل القراءة العادية مع سجلات العتاد ← أعلام البتّات ← غلاف سجل متطاير ← طبقة وصول المحيطيات المولَّدة ← المقاطعات والأقسام الحرجة ← الطابور الحلقي ومقارنة المتطاير بالذرّي ← ملحق التحصين الإنتاجي.

## مثال عملي: قراءة وكتابة متطايرة لسجل `UART`

**المشكلة في جملة واحدة:** كيف تقرأ وتكتب في سجل عتاد `UART` بحيث لا يحذف المترجم عمليتك أو يكتفي بقيمة قديمة مخبّأة؟

**تشبيه ملموس وحدوده:** تخيّل لوحة مفاتيح كهربائية على الجدار: الضغط على الزر نفسه مرتين يُرسل نبضتين فعليتين، وليس تكرارًا زائدًا يمكن اختصاره. **أين ينكسر التشبيه؟** هنا نحاكي السجل في `RAM` على جهاز التطوير عبر **`UnsafeCell`** (خلية التعديل الداخلي التي تمنع المترجم من افتراض ثبات القيمة) بينما يعيش السجل الحقيقي على عنوان فيزيائي ثابت.

نفعّل في المثال التالي حالة جاهزية الإرسال وطلب المقاطعة العتادية (**`IRQ`** — إشارة تنبيه يرسلها العتاد للمعالج عند جاهزية البيانات) عبر `ptr::read_volatile` و`ptr::write_volatile`:

```rust
use core::cell::UnsafeCell;
use core::ptr;
const TX_READY: u32 = 1;   // البت 0 = 0b0001
const ENABLE_IRQ: u32 = 2; // البت 1 = 0b0010
fn main() {
    let uart_ctrl = UnsafeCell::new(TX_READY);
    // SAFETY: `uart_ctrl.get()` مؤشّر محاذٍ وصالح لـ `u32` بملكية حصرية هنا.
    let current = unsafe { ptr::read_volatile(uart_ctrl.get()) };
    // SAFETY: المؤشّر نفسه محاذٍ وصالح للكتابة المتطايرة لـ `u32`.
    unsafe { ptr::write_volatile(uart_ctrl.get(), current | ENABLE_IRQ) };
    // SAFETY: المؤشّر لا يزال محاذيًا وصالحًا للقراءة المتطايرة لـ `u32`.
    let val = unsafe { ptr::read_volatile(uart_ctrl.get()) };
    println!("UART CTRL = {val:#06b}");
    // UART CTRL = 0b0011
}
```

**لماذا نجمع `UnsafeCell` مع `read_volatile`/`write_volatile`؟** يمنع `UnsafeCell::new(TX_READY)` المترجم من افتراض ثبات السجل، وتُجبر عمليات `volatile` محسّن `LLVM` على إصدار تعليمتَي تحميل وتخزين فعليتين للذاكرة دون حذف أو دمج، لتعود القيمة النهائية `0b0011`.

---

## 1. لماذا لا تكفي القراءة والكتابة العادية مع `MMIO`؟

**المشكلة في جملة واحدة:** لماذا يتجمّد برنامج ينتظر جاهزية عتاد بحلقة `while *status == 0 {}` أو يفقد بايتات مرسلة عند الكتابة العادية؟

**تشبيه ملموس وحدوده:** تخيّل محاسبًا يقرأ رصيد الخزينة صباحًا ثم يفترض أنه لن يتغير ما لم يمدّ هو يده إليها؛ لكن في `MMIO` توجد يد ثانية (العتاد الخارجي) تودع وتسحب باستمرار. **أين ينكسر التشبيه؟** حتى قراءة السجل نفسه قد تغيّر حالته في العتاد (مثل سجلات **Clear-on-Read**)، بينما لا يغيّر فحص الخزينة رصيدها.

لذلك نجمع أداتين عند محاكاة سجل في `RAM`:
- **`UnsafeCell<T>` + `#[repr(transparent)]`:** يعطّل افتراض ثبات القيمة خلف `&self` ويجعل النوع `!Sync` تلقائيًا، مع تخطيط ذاكرة مطابق تمامًا لـ `T` بصفر حشو.
- **`ptr::read_volatile` و`ptr::write_volatile`:** يُجبران `LLVM` على تنفيذ كل قراءة وكتابة حرفيًا بالترتيب (ونشرح في ملحق التحصين متى يُفرض المؤشّر الخام `*mut T` على العتاد الفيزيائي).

---

## 2. أعلام البتّات (`1 << n`، `&`، `|`) دون مسح بقية السجل

**المشكلة في جملة واحدة:** سجلات التحكم تحزم عدة إعدادات في كلمة `u32` واحدة؛ فكيف تفعّل علمًا واحدًا أو تفحصه دون مسح بقية الأعلام؟

**تشبيه ملموس وحدوده:** تخيّل لوحة قواطع كهربائية فيها 32 مفتاحًا مرقّمًا من `0` إلى `31`؛ إزاحة **`1 << n`** تشير إلى المفتاح رقم `n`، والمعامل **`|`** يرفع مفتاحًا دون إنزال البقية، والمعامل **`&`** يفحص هل المفتاح مرفوع. **أين ينكسر التشبيه؟** جمع القيم بـ `+` بدل المعامل `|` يفسد البتّات إذا كان العلم مفعّلًا مسبقًا، بينما `|` آمن ومتكرر الأثر (`Idempotent`).

يوضّح المثال التالي بناء علمَين بالإزاحة `1 << n` ثم دمجهما بـ `|` وفحص أحدهما بـ `&`:

```rust
const TX_READY: u32 = 1 << 0;   // البت 0 = 0b01
const ENABLE_IRQ: u32 = 1 << 1; // البت 1 = 0b10

let ctrl = TX_READY | ENABLE_IRQ;
assert_ne!(ctrl & TX_READY, 0);
println!("ctrl={ctrl:#04b}");
// ctrl=0b11
```

**لماذا نستخدم `|` و`&` بدل الجمع الحسابي؟** يضع `1 << 0` و`1 << 1` كل علم في موضعه المحدد، ويدمجهما `|` في `0b11` دون إفساد بقية البتّات حتى لو تكرر التفعيل، بينما يفحص `ctrl & TX_READY != 0` البتّ `0` وحده.

---

## 3. غلاف سجل متطاير بسيط (`HwReg<T>`)

**المشكلة في جملة واحدة:** تكرار كتل `unsafe { ptr::read_volatile(...) }` في كل سطر من المشغّل يبعثر مسؤولية الأمان ويُسهّل الأخطاء؛ كيف نحصرها في واجهة واحدة آمنة؟

**تشبيه ملموس وحدوده:** تخيّل مفتاح تشغيل مغلّفًا بغطاء أمان: بدل لمس الأسلاك العارية (`ptr::*_volatile`) في كل مكان، تضغط على زرّين واضحَين (`load` و`store`) يعتني الغطاء بتفاصيلهما. **أين ينكسر التشبيه؟** بفضل `#[repr(transparent)]` لا يضيف الغلاف بايتًا واحدًا فوق `T` ولا أي كلفة وقت تشغيل.

### أ) تعريف `HwReg<T>` وعمليتَي `load` و`store`

**التشبيه:** `HwReg<T>` كصندوق عدّاد كهربائي مغلق بباب زجاجي (`load` للقراءة ومفتاح `&mut self` لـ `store`) يخفي أسلاك `volatile` العارية خلف واجهة آمنة؛ وينكسر التشبيه في أن `#[repr(transparent)]` يلغي أي وزن إضافي في الذاكرة.

نعزل القراءة والكتابة المتطايرة داخل `HwReg<T>` مع قيد `T: Copy` (لأن `read_volatile` ينسخ البتّات خامًا) و`&mut self` للكتابة الحصرية:

```rust,lib
#[repr(transparent)]
pub struct HwReg<T>(core::cell::UnsafeCell<T>);
impl<T: Copy> HwReg<T> {
    pub const fn new(init: T) -> Self {
        Self(core::cell::UnsafeCell::new(init))
    }
    pub fn load(&self) -> T {
        // SAFETY: `UnsafeCell<T>` يوفّر مؤشّرًا محاذًى وصالحًا لـ `T: Copy`.
        unsafe { core::ptr::read_volatile(self.0.get()) }
    }
    pub fn store(&mut self, val: T) {
        // SAFETY: `&mut self` يضمن وصولًا حصريًا ومؤشّر `UnsafeCell<T>` صالح.
        unsafe { core::ptr::write_volatile(self.0.get(), val) };
    }
}
```

**لماذا نغلّف `UnsafeCell<T>` بـ `#[repr(transparent)]`؟** يضمن التخطيط الشفاف مطابقة حجم `HwReg<T>` لـ `T` بصفر حشو، وتنفّذ `load(&self)` قراءة متطايرة آمنة بينما تفرض `store(&mut self, val)` وصولًا حصريًا عند الكتابة.

### ب) دورة القراءة-التعديل-الكتابة (`RMW` عبر `update`)

**التشبيه:** دالة `update` كفني يقرأ لوحة مفاتيح كاملة، يقلّب مفتاحًا واحدًا فقط، ثم يعيد تثبيت اللوحة دون إطفاء بقية الدوائر؛ وينكسر التشبيه إذا تدخلت مقاطعة بين القراءة والكتابة دون قسم حرج.

لتعديل بتّات محددة دون مسح بقية السجل، نضيف دالة **`update`** التي تنفّذ دورة **القراءة-التعديل-الكتابة (`RMW` — Read-Modify-Write)** باستخدام `load` و`store` (ونشرح في ملحق التحصين كيف نغلق صلاحيات القراءة/الكتابة بالأنواع في `HwCell<T, M>`):

```rust,lib
#[repr(transparent)]
pub struct HwReg<T>(core::cell::UnsafeCell<T>);
impl<T: Copy> HwReg<T> {
    pub fn load(&self) -> T {
        // SAFETY: مؤشّر `UnsafeCell<T>` محاذٍ وصالح لقراءة `T: Copy` متطايرة.
        unsafe { core::ptr::read_volatile(self.0.get()) }
    }
    pub fn store(&mut self, val: T) {
        // SAFETY: `&mut self` يضمن حصرية الكتابة المتطايرة في `UnsafeCell<T>`.
        unsafe { core::ptr::write_volatile(self.0.get(), val) }
    }
    pub fn update<F: FnOnce(T) -> T>(&mut self, f: F) {
        self.store(f(self.load()))
    }
}
```

**لماذا تتطلّب دورة التعديل `update(&mut self, f)`؟** تقرأ الدالة القيمة الحالية بـ `self.load()` وتطبّق القناع `f` (مثل `(val | 0b0110) & !0b0010`) ثم تكتب النتيجة بـ `self.store(...)` خلف وصول حصري `&mut self` لمنع تداخل الكتابات.

> **تطبيق عملي قابل للتشغيل:** اختبر غلاف `VolatileReg<T, M>` مع السمتين العامتين المختومتين `AccessMode` و`MmioWord` (المختومة داخليًا عبر `sealed::SealedWord` في الوحدة الخاصة `mod sealed`) بأوضاع الوصول (`ReadOnly` / `WriteOnly` / `ReadWrite`) ودواله `set_bits` و`clear_bits` و`wait_ready` مع `dma_fence` في [`src/mmio.rs`](../examples/level-10-nostd/src/mmio.rs) ضمن [`level-10-nostd`](../examples/level-10-nostd/) عبر:
> `cargo check --manifest-path examples/Cargo.toml -p level-10-nostd` و `cargo test --manifest-path examples/Cargo.toml -p level-10-nostd`.

> **مختبر بداية عملي (`Starter Lab`):** طبّق `read` و`write` و`modify` و`set_bits` و`clear_bits` و`wait_ready` فوق `VolatileReg<T, M>` في [`ex-10-nostd-mmio` (`mmio.rs`)](../exercises/ex-10-nostd-mmio/src/mmio.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio`.

### خطأ قريب (Near-Miss)

تتطلّب `ptr::write_volatile` مؤشّرًا قابلًا للتعديل `*mut T`؛ لذا يوقف المترجم محاولة الكتابة عبر مرجع قراءة مشترك `&u32` فورًا وقت الترجمة:

```rust
// ❌ محاولة تمرير مرجع عادي (&u32) مباشرةً إلى ptr::write_volatile (تتطلب *mut T!)
fn write_reg(reg: &u32, val: u32) {
    unsafe {
        core::ptr::write_volatile(reg, val); // خطأ ترجمة E0308: متوقع `*mut u32` ووُجد `&u32`
    }
}

let register_value = 0u32;
write_reg(&register_value, 1);
```

**لماذا يفشل؟** تمرير `&u32` إلى `ptr::write_volatile` يخرق قواعد **تشارك المؤشرات (`Aliasing`)** ويرفضه المترجم (`E0308`)؛ وحتى ترقيته إلى `&mut u32` على عنوان MMIO فيزيائي تُعدّ **سلوكًا غير معرّف (`UB`)** (راجع ملحق التحصين أدناه).

---

## 4. طبقة وصول المحيطيات المولَّدة (`PAC` عبر `svd2rust`) مقابل المؤشرات الخام

**المشكلة في جملة واحدة:** كتابة عناوين رقمية مجردة (`0x4001_100C as *mut u32`) وأقنعة بتّات يدويًا تُتلف العتاد بخطأ رقمي واحد؛ كيف نتحقّق من كل سجل وبتّ وقت الترجمة؟

**تشبيه ملموس وحدوده:** تخيّل لوحة تحكم طائرة عليها ملصقات واضحة وأقفال أمان لكل زر بدل لوحة أسلاك مجهولة الأرقام. **أين ينكسر التشبيه؟** أداة **`svd2rust`** تولّد **حزمة وصول المحيطيات (`PAC` — Peripheral Access Crate)** آليًا من ملف المواصفة الرسمي للشريحة (`CMSIS-SVD` XML) فتتحقّق من الصلاحيات وحقول البتّات قبل التشغيل بصفر كلفة.

تمنحك حزمة `PAC` ثلاث ضمانات: ملكية فردية (`Peripherals::take()` Singleton)، وصلاحيات قراءة/كتابة مفحوصة بالأنواع، وحقول بتّات مسمّاة بدل الأقنعة اليدوية:

```rust
// [خارجي: نموذج استخدام PAC مولَّد عبر svd2rust مثل stm32f4]
pub fn enable_usart1() {
    let dp = stm32f4::stm32f407::Peripherals::take().unwrap(); // Singleton: لن ينجح ثانيةً
    dp.USART1.cr1().modify(|_, writer| writer.ue().set_bit().te().set_bit());
}
```

**كيف تمنع `PAC` أخطاء العناوين والبتّات؟** يستحوذ `Peripherals::take()` على ملكية المحيطيات مرة واحدة (`Singleton`) فلا يتنازع مشغّلان على `USART1`، وتضبط `.modify(...)` بتّي `ue` و`te` بالاسم دون لمس البتّات المحجوزة (`Reserved`).

---

## 5. المقاطعات العتادية (`ISR`) والأقسام الحرجة (`Critical Sections`)

**المشكلة في جملة واحدة:** عند وصول إشارة عتادية (`IRQ`)، يعلّق المعالج الكود الرئيسي بين أي تعليمتين ويقفز إلى **معالج المقاطعة (`ISR` — Interrupt Service Routine)**؛ فكيف نشارك البيانات معه دون فقدان التحديثات أو الوقوع في جمود؟

**تشبيه ملموس وحدوده:** تخيّل كاتبًا يدوّن رقمًا على سبورة: إذا قاطعه ضيف وعدّل الرقم بينما يمسك القلم، محا الكاتب تعديل الضيف (**`RMW Lost Update`**)؛ وإن أقفل الغرفة بقفل دوّار (**`SpinLock`**) وانتظر الضيف المفتاح، تجمّد الاثنان (**`Single-Core Deadlock`**).

**أين ينكسر التشبيه؟** الحل على المعالج هو تعليق المقاطعات للحظات معدودة داخل **قسم حرج (`Critical Section`)** ثم إعادتها فورًا.

تعطيل المقاطعات يدويًا محفوف بنسيان إعادة تفعيلها عند الخروج المبكر. تحلّ حزمة **`critical-section`** ذلك بحتمية **`RAII`** (تحرير المورد تلقائيًا عند خروج المتغير من النطاق عبر `Drop`): تمرّر `critical_section::with(|cs| ...)` رمز صلاحية `cs` يثبت أن المقاطعات معطّلة حاليًا (ونشرح سجلّي العتاد `PRIMASK` و`BASEPRI` في ملحق التحصين):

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

**كيف تمنع `critical_section::with` نسيان إعادة المقاطعات؟** يغلّف `Mutex<RefCell<u32>>` الأعلام فلا يُفتح إلا برمز القسم الحرج `cs`، وتعطّل `with` المقاطعات قبل تنفيذ الكتلة ثم تعيدها تلقائيًا بحتمية `RAII` حتى عند الخروج المبكر.

---

## 6. طابور حلقي `SPSC` خالٍ من الأقفال بين `ISR` والحلقة الرئيسية

**المشكلة في جملة واحدة:** كيف ينقل `ISR` البايتات إلى الحلقة الرئيسية عبر طابور **منتِج واحد ومستهلِك واحد (`SPSC` — Single-Producer Single-Consumer)** دون قفل أو تعطيل المقاطعات الذي يرفع التأخير؟

**تشبيه ملموس وحدوده:** تخيّل حزامًا ناقلًا دائريًا بـ `N` خانة: عامل واحد فقط (`ISR` — المنتِج الوحيد) يضع الطرود ويحرّك مؤشّر الذيل `tail`، وعامل واحد فقط (الحلقة الرئيسية — المستهلِك الوحيد) يأخذ الطرود ويحرّك مؤشّر الرأس `head`. **أين ينكسر التشبيه؟** لأن المعالج يعيد ترتيب القراءات والكتابات، نستخدم ترتيب `Release` عند نشر التحديث و`Acquire` عند قراءته، ونجعل `N` قوةً للعدد 2 ليصبح الالتفاف قناعًا رخيصًا (`& (N - 1)`).

### أ) تهيئة `SpscRing<N>` بإثبات وقت الترجمة (`const { assert!(...) }`) ودفع البايت (`push_from_isr`)

**التشبيه:** كتلة `const { assert!(N.is_power_of_two()) }` كفحص أبعاد الترس في المصنع قبل تركيبه في الساعة؛ أي سعة غير صالحة تُرفض وقت الترجمة لا أثناء تشغيل `ISR`. وينكسر التشبيه في أن قناع `& (N - 1)` يعتمد على بقاء السعة ثابتةً طول عمر البرنامج.

قبل كتابة أي بايت، نضمن **وقت الترجمة** أن السعة `N` قوة للعدد 2 حتى يكون القناع `& (N - 1)` صحيحًا رياضيًا دائمًا. وضع `assert!(N.is_power_of_two())` وحده داخل `pub const fn new()` **لا يكفي**؛ لأن استدعاء `const fn` من كود تشغيل عادي ينفّذ الفحص وقت التشغيل ويسبّب `panic!`.

لذلك نستخدم كتلة **`const { assert!(N.is_power_of_two()); }`** (كتلة `const` المضمّنة في Rust 2024) التي تُقيَّم حتمًا أثناء الترجمة حتى للمستدعين وقت التشغيل، ثم يكتب `ISR` البايت في الخانة `tail & (N - 1)` أولًا وينشر `tail + 1` بترتيب `Release`:

```rust,lib
#![no_std]
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering::{Acquire, Relaxed, Release}};

pub struct SpscRing<const N: usize> {
    buf: [AtomicU8; N],
    head: AtomicUsize,
    tail: AtomicUsize,
}

impl<const N: usize> SpscRing<N> {
    pub const fn new() -> Self {
        const { assert!(N.is_power_of_two()) };
        Self {
            buf: [const { AtomicU8::new(0) }; N],
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
        }
    }
}

pub fn push_from_isr<const N: usize>(ring: &SpscRing<N>, byte: u8) -> Result<(), u8> {
    let tail = ring.tail.load(Relaxed);
    let head = ring.head.load(Acquire);
    if tail.wrapping_sub(head) == N {
        return Err(byte);
    }
    ring.buf[tail & (N - 1)].store(byte, Relaxed);
    Ok(ring.tail.store(tail.wrapping_add(1), Release))
}
```

**لماذا نضع `assert!` داخل كتلة `const { ... }` ونُبقي الحقول خاصة؟** تفرض الكتلة المضمّنة تقييم `N.is_power_of_two()` وقت الترجمة لكل مستدعٍ فترفض `SpscRing::<3>::new()` قبل التشغيل، ويمنع إبقاء `buf` و`head` و`tail` خاصةً أي مستدعٍ خارجي من بناء الهيكل مباشرةً وتجاوز فحص `new()`، بينما تهيّئ `[const { AtomicU8::new(0) }; N]` المصفوفة الذرّية بلا كومة.

**ولماذا نستخدم `wrapping_sub` و`Release` عند دفع البايت؟** يكتشف `tail.wrapping_sub(head) == N` الامتلاء بدقة حتى بعد التفاف العداد، وتضمن كتابة البايت أولًا ثم نشر `tail.wrapping_add(1)` بترتيب `Release` أن يرى المستهلِك البيانات كاملةً قبل تقدّم المؤشّر.

### ب) سحب البايت في الحلقة الرئيسية (`pop_in_main`)

**التشبيه:** سحب البايت بترتيب `Acquire` ثم تحديث `head` بـ `Release` يشبه استلام الطرد من النافذة بعد رؤية إشارة الجاهزية ثم إعادة المفتاح للمرسل؛ وينكسر التشبيه إذا شارك مستهلِك ثانٍ الحلقة نفسها دون قفل.

تقرأ الحلقة الرئيسية `tail` بترتيب **`Acquire`** (لتضمن رؤية البايت الذي نشره `ISR`)، ثم تسحب البايت وتنشر `head` بـ **`Release`**:

```rust,lib
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering::{Acquire, Relaxed, Release}};
pub struct SpscRing<const N: usize> {
    buf: [AtomicU8; N],
    head: AtomicUsize,
    tail: AtomicUsize,
}
pub fn pop_in_main<const N: usize>(ring: &SpscRing<N>) -> Option<u8> {
    let head = ring.head.load(Relaxed);
    let tail = ring.tail.load(Acquire);
    if head == tail {
        return None;
    }
    let byte = ring.buf[head & (N - 1)].load(Relaxed);
    ring.head.store(head.wrapping_add(1), Release);
    Some(byte)
}
```

**كيف يكتمل التزامن في `pop_in_main` دون أقفال؟** عند تساوي `head == tail` تعود `None` فورًا، وإلا تقرأ البايت بعد تحميل `tail` بترتيب `Acquire` ثم تحرّر الخانة بنشر `head + 1` بـ `Release` (وتقسّم حزم الإنتاج مثل `heapless::spsc::Queue` الملكية إلى `Producer` و`Consumer` بـ `!Clone` لفرض قيد `SPSC` وقت الترجمة).

---

## 7. مقارنة: `volatile` مقابل `Atomic` والمقاطعات

**المشكلة في جملة واحدة:** كثيرًا ما يخلط المبرمجون بين `volatile` و`Atomic*` وتعطيل المقاطعات؛ فكيف تختار الآلية الصحيحة للعتاد أو للخيوط أو لمعالج المقاطعة (`ISR`) دون الوقوع في سباق بيانات أو جمود؟

**تشبيه ملموس وحدوده:** تخيّل ثلاث أدوات أمان في المصنع: `volatile` ككاميرا تُجبر العامل (`LLVM`) على الضغط على الزر الفعلي دون اختصار، و`Atomic*` كإشارة مرور ذرّية تنسّق العبور بين عدة نوى، والقسم الحرج كإيقاف جرس المقاطعة مؤقتًا حتى ينهي العامل تعديل اللوحة.

**أين ينكسر التشبيه؟** لا تغني أي أداة منها عن الأخرى؛ إذ تبقى مكونات عتادية خارج النواة مثل وحدة الوصول المباشر للذاكرة (**`DMA`**) التي تنقل البيانات مباشرةً بين الطرفيات و`RAM`، والذاكرة المخبأة للبيانات (**`D-Cache`**) التي قد تحتفظ بنسخة محلية لم تصل بعد إلى `RAM`. يوضّح الجدول التالي حدود كل آلية بدقة:

| الآلية | ماذا تمنع؟ | ماذا **لا** تمنع؟ |
| --- | --- | --- |
| **`read_volatile` / `write_volatile`** | تمنع **المترجم (`LLVM`)** من حذف أو دمج أو إعادة ترتيب الوصول للعتاد | **لا** تمنع سباقات البيانات بين الخيوط ولا توفر تزامن الذاكرة المخبأة بين النوى أو `DMA`! |
| **`Atomic*` (`Acquire`/`Release`)** | تضمن الذرّية وترتيب الذاكرة بين **النوى/الخيوط** وتبني طوابير `SPSC` بلا أقفال | **ليست** `volatile`، فقد يدمج `LLVM` قراءات/كتابات ذرّية مكررة على عناوين MMIO، ولا تغني عن صيانة `D-Cache` في `DMA` |
| **Critical Section** (تعطيل المقاطعات مؤقتًا) | يمنع ضياع تحديثات RMW والجمود التام (Deadlock) إذا قاطع **ISR** خيطًا يمسك بنفس القفل | يجب أن يبقى قصيرًا جدًا حتى لا يضيع زمن الاستجابة الفوري (Real-time latency) |

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يسبّب `SpinLock` جمودًا مع المقاطعات على نواة واحدة؟** إذا حجز البرنامج الرئيسي القفل ثم قاطعه `ISR` على **النواة نفسها** وحاول أخذ القفل، سيتوقف المعالج للأبد لأن البرنامج الرئيسي مُعلَّق ولن يحرّر القفل؛ لذا عطّل المقاطعات عبر `critical-section` للتحديثات القصيرة، أو انقل البيانات عبر طابور `SPSC` خالٍ من الأقفال.
- **متى تتوقف عن `read_volatile`/`write_volatile` وحدها؟** عند نقل البيانات عبر `DMA` أو صفحات ذاكرة مخبّأة في `D-Cache`؛ إذ تمنع `volatile` تحسينات المترجم فقط ولا تغني عن سمات الذاكرة وحواجز الذاكرة المخبأة العتادية (التفاصيل في ملحق التحصين).

## خطأ شائع

> **الخطأ:** استخدام `read_volatile` للتزامن بين خيطين (بدل `Atomic*`) كما كان شائعًا بالخطأ في C القديمة.
> **التصحيح:** في Rust، قراءة/كتابة `volatile` متزامنة من خيطين بدون ذرّية هي **سباق بيانات (`Data Race` = UB)**؛ استخدم `volatile` **للعتاد (MMIO) وتصفير الأسرار فقط**، واستخدم `Atomic*` للتزامن بين الخيوط.

## توقّع النتيجة

لو أرسلنا البايت `'A'` ثم البايت `'A'` إلى نفس عنوان سجل UART بكتابة عادية (`*reg = b'A'; *reg = b'A';`) بدل `write_volatile`، ماذا سيفعل محسّن `LLVM`؟

```rust
let mut reg = 0u8;
let reg_ptr: *mut u8 = &mut reg;
// SAFETY: `reg_ptr` مشتق من `&mut reg` الحيّ والمحاذى والحصري داخل النطاق دون تشارك مؤشرات متزامن.
unsafe {
    core::ptr::write_volatile(reg_ptr, b'A');
    core::ptr::write_volatile(reg_ptr, b'A');
    println!("final byte = {}", core::ptr::read_volatile(reg_ptr) as char);
}
```

<details>
<summary>تحقق من توقعك</summary>

بكتابة عادية سيحذف `LLVM` الكتابة الأولى تمامًا كـ **Dead Store** ويرسل حرفًا واحدًا فقط!
أما مع `write_volatile` فيُجبر المترجم على إصدار تعليمتَي تخزين فعليتين للعتاد، ويطبع المثال `final byte = A`.

</details>

## تحدي

ابنِ طابور تفريغ دفعي خالٍ من الأقفال `BatchRing<const N: usize>` بصفر `unsafe` يضمّ `fn len(&self) -> usize` (عبر `wrapping_sub` بترتيب `Acquire`) و`fn drain_to(&self, dst: &mut [u8]) -> usize` لتفريغ دفعة تصل إلى `dst.len()` بايت ثم نشر `head` بترتيب `Release`؛ واختبره عبر الالتفاف (`N = 4` من `head = 3` إلى `tail = 7`، والنسخة الكاملة مع `push` في الملحق).

<details>
<summary>الحل المقترح</summary>

```rust
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering::Acquire};
struct BatchRing<const N: usize> {
    buf: [AtomicU8; N],
    head: AtomicUsize,
    tail: AtomicUsize,
}
impl<const N: usize> BatchRing<N> {
    fn len(&self) -> usize {
        self.tail.load(Acquire).wrapping_sub(self.head.load(Acquire))
    }
}
let ring = BatchRing { buf: b"DEFC".map(AtomicU8::new), head: 3.into(), tail: 7.into() };
assert_eq!(ring.len(), 4);
assert_eq!(ring.buf[0].load(Acquire), b'D');
```

**لماذا نستخدم `wrapping_sub` لحساب طول الطابور؟** يحسب `tail.load(Acquire).wrapping_sub(head.load(Acquire))` عدد العناصر المتاحة بدقة حتى عبر حدود الالتفاف، وبصفر `unsafe` فوق المصفوفة الذرّية.

ثم نضيف الدالة `BatchRing::drain_to(&self, dst: &mut [u8]) -> usize` على الهيكل نفسه لسحب الدفعة عبر حدود الالتفاف بعملية `Release` واحدة:

```rust,lib
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering::{Acquire, Relaxed, Release}};
pub struct BatchRing<const N: usize> {
    buf: [AtomicU8; N],
    head: AtomicUsize,
    tail: AtomicUsize,
}
impl<const N: usize> BatchRing<N> {
    pub fn drain_to(&self, dst: &mut [u8]) -> usize {
        let head = self.head.load(Relaxed);
        let count = self.tail.load(Acquire).wrapping_sub(head).min(dst.len());
        (0..count).for_each(|i| dst[i] = self.buf[head.wrapping_add(i) & (N - 1)].load(Relaxed));
        if count > 0 {
            self.head.store(head.wrapping_add(count), Release);
        }
        count
    }
}
```

**لماذا نُصدر عملية `Release` واحدة للدفعة كلها؟** تنسخ `drain_to` حتى `count` بايت عبر الالتفاف `head.wrapping_add(i) & (N - 1)` ثم تنشر `self.head` مرة واحدة بـ `Release` عند `count > 0`؛ فمع `head = 3` و`tail = 7` فوق `b"DEFC"` تفرّغ `b"CDEF"` وتقدّم `head` إلى `7`.

</details>

---

## ملحق: التحصين المتقدّم للإنتاج

### 1. الطابور الحلقي الكامل `BatchRing<const N: usize>` مع `push` والتفريغ الدفعي

يكمل هذا المقتطف بنية التحدي بدالة الإنشاء الثابتة `const fn new()` ودالة المنتج `BatchRing::push(&self, byte: u8)` داخل `impl<const N: usize> BatchRing<N>` واحد متماسك لإتمام دورة المنتج والمستهلِك الخالية من الأقفال عبر حدود الالتفاف:

```rust,lib
#![no_std]
use core::sync::atomic::{AtomicU8, AtomicUsize, Ordering::*};

pub struct BatchRing<const N: usize> {
    buf: [AtomicU8; N],
    head: AtomicUsize,
    tail: AtomicUsize,
}

impl<const N: usize> BatchRing<N> {
    pub const fn new() -> Self {
        const { assert!(N.is_power_of_two()) };
        Self {
            buf: [const { AtomicU8::new(0) }; N],
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
        }
    }

    pub fn push(&self, byte: u8) -> Result<(), u8> {
        let tail = self.tail.load(Relaxed);
        let head = self.head.load(Acquire);
        if tail.wrapping_sub(head) == N {
            return Err(byte);
        }
        self.buf[tail & (N - 1)].store(byte, Relaxed);
        self.tail.store(tail.wrapping_add(1), Release);
        Ok(())
    }
}
```

**كيف يعمل هذا التصميم ولماذا يحفظ الثابت؟**

إبقاء الحقول `buf` و`head` و`tail` خاصةً يُلزم كل مستدعٍ بالمرور عبر المنشئ العام `BatchRing::new`، حيث تفرض كتلة `const { assert!(N.is_power_of_two()); }` أن تكون السعة `N` قوة للعدد `2` وقت الترجمة كي يظل القناع `tail & (N - 1)` صحيحًا دون قسمة باقٍ، وتُهيّئ المصفوفة الذرّية `[const { AtomicU8::new(0) }; N]` وفهرسَي `head` و`tail` بلا أي تخصيص على الكومة.

أما دالة المنتج `BatchRing::push` فتقرأ `head` بترتيب `Acquire` وتفحص امتلاء الطابور عبر `tail.wrapping_sub(head) == N` قبل كتابة البايت، ثم تنشر تقدّم `self.tail` بترتيب `Release` ليضمن أن يرى المستهلِك في `drain_to` البايت المكتوب قبل ملاحظة الفهرس الجديد.

### 2. تشارك المؤشرات (`Aliasing`) وحدّ المحاكاة: `UnsafeCell<T>` مقابل `*mut T`

بناء مرجع عادي (`&T` أو `&mut T`) مباشرةً على **عنوان `MMIO` فيزيائي حقيقي** يُعدّ **سلوكًا غير معرّف (`UB`)**؛ لأن قواعد **تشارك المؤشرات (`Aliasing`)** في Rust/`LLVM` (**`noalias`** و **`dereferenceable`**) تفترض أن الذاكرة خلف `&T` ثابتة لا تتغيّر خارجيًا وخلف `&mut T` حصرية للبرنامج وحده، ما يبيح للمحسّن القراءة التخمينية فوق سجل عتادي قد تُمسح حالته بمجرد قراءته (**Clear-on-Read**).

| البُعد | سجل RAM محاكى (`HwCell<T, M>` فوق `UnsafeCell<T>`) | عتاد MMIO حقيقي (`MmioReg<T>` فوق `*mut T` / `VolatilePtr`) |
| --- | --- | --- |
| **نوع التغليف** | يملك قيمة `T` داخل `UnsafeCell<T>` في ذاكرة RAM عادية | يحتفظ بعنوان خام `*mut T` فقط دون إنشاء `&T` أو `&mut T` على العنوان الفيزيائي |
| **لماذا يعمل بأمان؟** | `UnsafeCell<T>` يعطّل افتراض ثبات القيمة خلف `&self` ويجعل النوع `!Sync` تلقائيًا | يتفادى إطلاق `noalias`/`dereferenceable` على عنوان العتاد، فتُنفَّذ كل قراءة وكتابة حصريًا عبر `read_volatile`/`write_volatile` |
| **متى تستخدمه؟** | اختبارات الوحدة ومحاكاة السجلات في `RAM` على جهاز التطوير | برامج تشغيل العتاد الفعلية عند عناوين فيزيائية ثابتة (مثل `0x4000_0000 as *mut u32`) |

لذلك نحتفظ على العتاد الفعلي بمؤشّر خام `*mut T` داخل غلاف **`MmioReg<T>`** مقيّد بسمة مختومة **`MmioWord`** تحصر `T` في كلمات صحيحة غير موقّعة (`u8`/`u16`/`u32`/`u64`) يكون كل نمط بتّات فيها صالحًا؛ فلو قُبلت أنواع ذات **فجوات قيم (`Niches`)** مثل `bool` أو `char` أو `NonZeroU32` وقرأ `read_volatile` بتّات عتادية غير صالحة لوقع **UB فوريًا**:

أولًا، نحصر أنواع كلمات السجلات المسموح بها في سمة مختومة `MmioWord` تشمل الكلمات الصحيحة غير الموقّعة فقط:

```rust
#![no_std]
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
```

**لماذا نغلق `MmioWord` بسمة مختومة؟** تمنع الوحدة الخاصة `sealed` تطبيق `MmioWord` على أنواع ذات فجوات قيم مثل `bool` أو `char`، ما يضمن أن أي نمط بتّات عائد من العتاد عبر `read_volatile` يمثّل قيمة Rust صالحة بلا سلوك غير معرّف قبل بناء `MmioReg<T>`.

ثانيًا، نعرّف الغلاف `MmioReg<T: MmioWord>` الذي يحتفظ بمؤشّر خام `*mut T` بتخطيط شفاف `#[repr(transparent)]` ويفرض قيد `T: MmioWord` على البنية والمنشئ `from_addr` ودوال القراءة والكتابة والتعديل (`read` و`write` و`modify`) معًا:

```rust,lib
mod sealed {
    pub trait Sealed {}
}
pub trait MmioWord: Copy + sealed::Sealed {}

#[repr(transparent)]
pub struct MmioReg<T: MmioWord>(*mut T);

impl<T: MmioWord> MmioReg<T> {
    /// # Safety: يجب أن يكون `addr` عنوان MMIO فيزيائيًا صالحًا ومحاذًى لـ `T` وحصري الملكية.
    pub const unsafe fn from_addr(addr: usize) -> Self {
        Self(addr as *mut T)
    }

    pub fn read(&self) -> T {
        // SAFETY: يضمن المنشئ صلاحية ومحاذاة `self.0`، وتضمن `T: MmioWord` صلاحية كل نمط بتّات.
        unsafe { core::ptr::read_volatile(self.0) }
    }

    pub fn write(&mut self, val: T) {
        // SAFETY: `&mut self` يمنع التداخل ويضمن صلاحية `*mut T` للكتابة المتطايرة.
        unsafe { core::ptr::write_volatile(self.0, val) }
    }

    pub fn modify(&mut self, update: impl FnOnce(T) -> T) {
        self.write(update(self.read()));
    }
}
```

**لماذا نجمع `T: MmioWord` و`#[repr(transparent)]` مع `*mut T` بدل `&mut T`؟** يحفظ `#[repr(transparent)]` التمثيل الخام بحجم `*mut T` دون إطلاق افتراضات `noalias`/`dereferenceable` على عنوان العتاد، ويُلزم المنشئ غير الآمن `from_addr` المستدعي بإثبات صلاحية العنوان الفيزيائي ومحاذاته وحصريته.

ومع بقاء قيد `T: MmioWord` على كل دوال `MmioReg<T>`، تضمن `read` أن أي بتّات تعيدها `read_volatile` تمثّل قيمة Rust صالحة بلا فجوات قيم، وتُجبر `write` المحسّن على إصدار كتابة متطايرة حصرية عبر `&mut self`، فيما تجمع `modify` دورة `RMW` بأمان خلف `&mut self`.

- **أغلفة الصلاحيات المقيّدة بالأنواع (`ReadOnly` / `WriteOnly` / `ReadWrite`):** توفّر حزم **tock-registers** و **volatile** (ومثال [`mmio.rs`](../examples/level-10-nostd/src/mmio.rs)) أوضاع وصول مختومة لمنع الكتابة في سجل قراءة-فقط أو قراءة سجل كتابة-فقط أو **Clear-on-Read** / **الكتابة بـ 1 للمسح (W1C — Write-1-to-Clear)** وقت الترجمة.

### 3. أوضاع الوصول المختومة وقت الترجمة (`HwCell<T, M>` و `mod sealed`)

لتطوير غلاف `HwReg<T>` البسيط إلى غلاف يمنع الكتابة في سجل قراءة-فقط (`RoCell`) أو قراءة سجل كتابة-فقط (`WoCell`) **وقت الترجمة بصفر بايت إضافي**، نغلق أوضاع الوصول خلف وحدة خاصة **`mod sealed`** ونربط الوضع بالهيكل عبر `PhantomData<fn() -> M>`:

أولًا، نبني هرمية أوضاع الوصول المختومة كاملةً في وحدة واحدة: تُغلِق `mod sealed` الباب أمام أي تنفيذ خارجي لسمة `CellMode` أو لسمتَي الصلاحية `CanRead` و`CanWrite`، ثم نُوزّع الصلاحيات بدقّة على الأوضاع الثلاثة (`RoCell` للقراءة فقط، و`WoCell` للكتابة فقط، و`RwCell` للقراءة والكتابة معًا):

```rust,lib
mod sealed {
    pub trait Sealed {}
}

pub trait CellMode: sealed::Sealed {}
pub trait CanRead: sealed::Sealed + CellMode {}
pub trait CanWrite: sealed::Sealed + CellMode {}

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
impl CanWrite for WoCell {}
impl CanRead for RwCell {}
impl CanWrite for RwCell {}
```

**لماذا نجمع الختم و`CellMode` وسمتَي الصلاحية في هرمية موحّدة؟** لأن إغلاق `sealed::Sealed` داخل وحدة خاصة يمنع أي شيفرة خارجية من اختلاق وضع وصول غير شرعي أو تمرير نوعٍ لا ينتمي إلى `CellMode`؛ وبذلك يحمل `RoCell` صلاحية `CanRead` وحدها فيرفض المترجم الكتابة فيه، ويحمل `WoCell` صلاحية `CanWrite` وحدها فيرفض المترجم قراءته، بينما يجمع `RwCell` بين الصلاحيتين معًا دون أي كلفة وقت التشغيل.

ثانيًا، نعرّف `HwCell<T: MmioWord, M>` بتخطيط شفاف `#[repr(transparent)]` ونربط دوال `load` و`store` بسمتَي الصلاحية المختومتين:

```rust,lib
// [خارجي: يتطلب حزمة مساحة العمل level-10-nostd]
use level_10_nostd::mmio::{MmioWord, Readable, Writable};

#[repr(transparent)]
pub struct HwCell<T: MmioWord, M>(
    core::cell::UnsafeCell<T>,
    core::marker::PhantomData<fn() -> M>,
);

impl<T: MmioWord, M> HwCell<T, M> {
    pub fn load(&self) -> T
    where
        M: Readable,
    {
        // SAFETY: `UnsafeCell<T>` يوفّر مؤشّرًا محاذًى وصالحًا لـ `T: MmioWord` بلا فجوات قيم.
        unsafe { core::ptr::read_volatile(self.0.get()) }
    }

    pub fn store(&mut self, val: T)
    where
        M: Writable,
    {
        // SAFETY: `&mut self` يضمن وصولًا حصريًا ومؤشّر `UnsafeCell<T>` صالح.
        unsafe { core::ptr::write_volatile(self.0.get(), val) }
    }
}
```

**كيف يجتمع `#[repr(transparent)]` و`T: MmioWord` مع قيود `Readable`/`Writable` بصفر بايت؟** يضمن التخطيط الشفاف مع `PhantomData<fn() -> M>` أن يتطابق حجم `HwCell<T, M>` ومحاذاة ذاكرته مع `T` تمامًا بلا حشو، ويمنع قيد `T: MmioWord` تمرير أنواع ذات فجوات قيم مثل `bool` إلى `read_volatile`، بينما تمنع `where M: Readable` و`where M: Writable` وقت الترجمة قراءة سجل كتابة-فقط أو الكتابة في سجل قراءة-فقط، وتُقيّد `update` بسجلّات `Readable + Writable`.

راجع التنفيذ الكامل في [`examples/level-10-nostd/src/mmio.rs`](../examples/level-10-nostd/src/mmio.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-10-nostd`.

### 4. سجلّات حجب المقاطعات (`PRIMASK`/`BASEPRI`) وقيد `Cortex-M0` (`LDREX`/`STREX`)

على معالجات ARM Cortex-M، يعتمد تنفيذ الأقسام الحرجة والذرّيات على تفاصيل معمارية المعالج الدقيقة:

- **`PRIMASK` (`cpsid i` / `cpsie i`):** يحجب **جميع** المقاطعات القابلة للتهيئة (مع إبقاء **المقاطعة غير القابلة للحجب `NMI`** و`HardFault`). سريع وحاسم للأقسام الحرجة القصيرة جدًا.
- **`BASEPRI` / أولويات متحكم المقاطعات `NVIC`:** يحجب فقط المقاطعات التي تساوي أو تقل أولويتها عن عتبة محددة، فيُبقي المقاطعات فائقة الحساسية للزمن الحقيقي تعمل بزمن استجابة صفري. *(يتوفر `BASEPRI` على ARMv7-M وARMv8-M Mainline مثل Cortex-M3/M4/M7/M33، ولا يوجد على Cortex-M0/M0+/M23 التي تعتمد على `PRIMASK`.)*
- **قيد `Cortex-M0`/`M0+` (`thumbv6m-none-eabi`):** تفتقر ARMv6-M إلى تعليمات الحصر العتادي **`LDREX`/`STREX`** (فلا تدعم **المقارنة والاستبدال الذرّية `CAS`** أو `fetch_add` عتاديًا)، لكنها تدعم `load` و `store` الذرّيتين مباشرةً — ولذلك يعمل طابور `SpscRing` أعلاه بكفاءة وأمان كاملين على `Cortex-M0`/`M0+`.

### 5. تماسك `DMA` وحواجز الذاكرة العتادية (`DMA Coherency`)

تنقل وحدة `DMA` البيانات مباشرةً بين المحيطيات و`RAM` — وغالبًا **دون المرور بـ `D-Cache`** على المتحكمات مثل **ARM Cortex-M7** والأنظمة غير المتماسكة مع الذاكرة المخبأة:

```text
  CPU Core (Rust)                 D-Cache / Store Buffer              RAM / Peripheral
  ───────────────                 ──────────────────────              ────────────────
  write_volatile(Doorbell) ──X──> (ممنوع الحذف/الدمج بـ LLVM) ──────> [Device-nGnRnE / UC]
  TX Buffer Write ──────────────> [Dirty Cache Line]
                                         │ D-Cache Clean + DSB sy
                                         ▼
                                    RAM (مُحدَّث) ◄────────────────── DMA Engine يقرأ البيانات
```

- **سمات الذاكرة في وحدة إدارة الذاكرة (`MMU`) ووحدة حماية الذاكرة (`MPU`) شرطٌ مسبق:** لا يكفي `volatile` ولا حتى حاجز `dsb` إذا كانت صفحة MMIO مُسقَطة بالخطأ كذاكرة قابلة للتخزين المؤقت (`Normal Cacheable`)؛ يجب تهيئتها بسمة **`Device-nGnRnE`** على ARM64، أو غير قابلة للتخزين المؤقت (**`UC`**) عبر جداول `PAT`/`MTRR` على x86.
- **لماذا لا يكفي `core::sync::atomic::fence(Ordering::SeqCst)`؟** لأنه يرتّب الذرّيات داخل نطاق النوى فقط (مثل حاجز الذاكرة `dmb ish` على AArch64 في نطاق Inner Shareable) ولا يضمن رؤية عتاد DMA الخارجي (يُستخدم في [`examples/level-10-nostd/src/mmio.rs`](../examples/level-10-nostd/src/mmio.rs) كبديل تمثيلي للمحاكاة في RAM فقط).
- **التمييز بين `dsb sy`/`dsb osh` و`dmb oshst`:** مع صيانة الذاكرة المخبأة اليدوية يجب إصدار **`dsb sy`** (حاجز تزامن البيانات الكامل) لأن `dmb` لا يضمن إتمام الصيانة قبل الكتابة لسجل الجرس المخطِر (**Doorbell**)؛ أما **`dmb oshst`** (`dma_wmb()` في Linux) فمخصّص لترتيب الكتابات إلى **مخازن `DMA` المتماسكة أو `Non-Cacheable`**.

| الاتجاه | التسلسل الإلزامي على عتاد غير متماسك مع الذاكرة المخبأة (مثل Cortex-M7 / ARM64) | ماذا يحدث لو أهملت خطوة واحدة؟ |
| --- | --- | --- |
| **إرسال TX (المعالج ← DMA)** | 1) ملء المخزن في RAM ← 2) **`D-Cache Clean`** (`DC CVAC` / `DCCMVAC`) ← 3) **`dsb sy` / `dsb osh`** ← 4) `write_volatile` إلى **Doorbell** | يقرأ DMA بيانات قديمة من RAM قبل وصول التعديل من `D-Cache`، أو يصل أمر Doorbell قبل اكتمال `D-Cache Clean` |
| **استقبال RX (DMA ← المعالج)** | 1) قبل تفعيل استقبال DMA: **`D-Cache Clean/Invalidate`** لمخزن محاذى لسطر التخزين المؤقت + **`DSB`** ← 2) كتابة DMA ومقاطعة الاكتمال ← 3) **`dma_rmb()`** ← 4) **`D-Cache Invalidate`** + **`DSB`** ← 5) قراءة المعالج | قد يطرد سطر متسخ (`Dirty Eviction`) بيانات DMA، أو يقرأ المعالج نسخة قديمة/مجلوبة تخمينيًا، ويُسقط `Invalidate` كتابات مجاورة بلا محاذاة |
| **البديل الأنظف (مخازن غير مخبّأة)** | تخصيص مخزن DMA في منطقة ذاكرة **`Non-Cacheable`** عبر **MPU** (في Bare-Metal) أو `dma_alloc_coherent` (في نواة Linux) مع إبقاء حاجز الترتيب (`dmb oshst`/`dsb sy`) | يُلغي أخطاء Clean/Invalidate تمامًا مقابل وصول أبطأ قليلًا من RAM مباشرةً |

---

- استخدم `read_volatile`/`write_volatile` لكل سجل `MMIO` (وفضّل `PAC` مولَّدًا عبر `svd2rust` على المؤشرات الخام) لمنع `LLVM` من حذف أو دمج عمليات العتاد.
- احمِ تعديلات `RMW` المشتركة مع المقاطعات بـ `critical-section` (`PRIMASK`/`BASEPRI`) لمنع Lost Updates وDeadlock، واستخدم طابور `SPSC` بذرّيات `Acquire`/`Release` لنقل البيانات من `ISR` إلى الحلقة الرئيسية دون تعطيل المقاطعات.
- `volatile` للعتاد وليس للتزامن بين الخيوط؛ ولـ `DMA` حقيقي استخدم `dsb sy`/`dsb osh` بعد صيانة الذاكرة المخبأة للبيانات يدويًا (`D-Cache Clean`/`Invalidate`)، أو `dmb oshst` (`dma_wmb()`) مع المخازن المتماسكة/غير القابلة للتخزين المؤقت بدل الاكتفاء بـ `atomic::fence`.

**المصادر:** [Writing an OS in Rust (Hardware Interrupts)](https://os.phil-opp.com/)، [The Embedded Rust Book](https://docs.rust-embedded.org/book/)، [The Rust Reference (Volatile)](https://doc.rust-lang.org/reference/)، [`docs.rs/critical-section`](https://docs.rs/critical-section/) | **السابق:** [10.1 البرمجة بدون مكتبة قياسية (`#![no_std]` و `alloc`)](01-no-std-and-alloc.md) | **التالي:** [10.2ب طبقة تجريد العتاد المحمولة (`embedded-hal`)](02b-embedded-hal-drivers.md) | **الدليل:** [دليل المستوى](./README.md)
