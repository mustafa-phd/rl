# 9.2 العتاد، MMIO، `read_volatile`/`write_volatile`، والمقاطعات

التخاطب مع العتاد (UART، المؤقتات، وحدات DMA) يتم عبر **سجلات الإدخال/الإخراج المربوطة بالذاكرة (MMIO)**؛ القراءة والكتابة العادية هناك خطيرة لأن المترجم قد **يحذفها أو يدمجها أو يخزّنها مؤقتًا في سجل المعالج** — لذلك يجب استخدام **`ptr::read_volatile`** و **`ptr::write_volatile`** وحماية الحالة المشتركة مع المقاطعات (Interrupts) بـ **أقسام حرجة (Critical Sections)**.

## مثال عملي

```rust
use core::cell::UnsafeCell;
use core::ptr;

// محاكاة سجل MMIO في الذاكرة (RAM) عبر UnsafeCell<T> لمنع افتراض ثبات القيمة خلف &self
#[repr(transparent)]
struct VolatileReg<T>(UnsafeCell<T>);

impl<T: Copy> VolatileReg<T> {
    fn new(init: T) -> Self { Self(UnsafeCell::new(init)) }

    // read_volatile يمنع المترجم من افتراض أن قيمة السجل لم تتغير خارجيًا بواسطة العتاد!
    fn read(&self) -> T {
        let addr: *const T = self.0.get();
        // SAFETY: `self.0.get()` يعيد مؤشرًا محاذى وصالحًا داخل `UnsafeCell<T>`، مما يجيز القراءة
        // لـ `T: Copy` حتى مع تغيّر السجل داخليًا أو خارجيًا أثناء وجود `&self`.
        unsafe { ptr::read_volatile(addr) }
    }

    // write_volatile يمنع المترجم من حذف الكتابة المكررة (مثل إرسال بايتين متتاليين لـ UART)
    fn write(&mut self, val: T) {
        let addr: *mut T = self.0.get();
        // SAFETY: `&mut self` يضمن وصولًا حصريًا، و`self.0.get()` يعيد مؤشر `*mut T` محاذى وصالحًا.
        unsafe { ptr::write_volatile(addr, val); }
    }
}

// واجهة سجل تحكم UART بتغليف آمن (Bitflags)
const TX_READY: u32 = 1 << 0;
const ENABLE_IRQ: u32 = 1 << 1;

fn main() {
    let mut ctrl = VolatileReg::new(TX_READY);
    assert_ne!(ctrl.read() & TX_READY, 0);
    ctrl.write(ctrl.read() | ENABLE_IRQ); // تفعيل المقاطعات دون مسح البتات الأخرى
    println!("UART CTRL = {:#06b}", ctrl.read());
}
```

### نسخة مكتبة `#![no_std]` حقيقية (`VolatileReg` بدون `std`)

```rust
#![no_std]

use core::cell::UnsafeCell;
use core::hint::spin_loop;
use core::ptr;

#[repr(transparent)]
pub struct VolatileReg<T>(UnsafeCell<T>);

impl<T: Copy> VolatileReg<T> {
    pub const fn new(init: T) -> Self {
        Self(UnsafeCell::new(init))
    }

    pub fn read(&self) -> T {
        let addr: *const T = self.0.get();
        // SAFETY: `self.0.get()` يعيد مؤشرًا محاذى وصالحًا داخل `UnsafeCell<T>` طوال مدة `&self`.
        unsafe { ptr::read_volatile(addr) }
    }

    pub fn write(&mut self, val: T) {
        let addr: *mut T = self.0.get();
        // SAFETY: `&mut self` يضمن وصولًا حصريًا، و`self.0.get()` يعيد مؤشر `*mut T` محاذى وصالحًا.
        unsafe { ptr::write_volatile(addr, val) };
    }

    pub fn modify<F: FnOnce(T) -> T>(&mut self, f: F) {
        let next = f(self.read());
        self.write(next);
    }
}

pub fn wait_ready(status_reg: &VolatileReg<u32>, mask: u32, max_polls: usize) -> bool {
    for _ in 0..max_polls {
        if (status_reg.read() & mask) != 0 {
            return true;
        }
        spin_loop();
    }
    false
}
```

> **تطبيق عملي قابل للتشغيل:** اختبر غلاف `VolatileReg` ودالتَي `wait_ready` و `dma_fence` في [`src/mmio.rs`](../examples/level-09-nostd/src/mmio.rs) ضمن حزمة [`level-09-nostd`](../examples/level-09-nostd/) عبر:
> `cargo check --manifest-path examples/Cargo.toml -p level-09-nostd` و `cargo test --manifest-path examples/Cargo.toml -p level-09-nostd`.

> **مختبر بداية عملي (`Starter Lab`):** طبّق `set_bits` و `clear_bits` و `wait_ready` فوق `VolatileReg<u32>` في [`ex-09-nostd-mmio`](../exercises/ex-09-nostd-mmio/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-nostd-mmio`.

### خطأ قريب (Near-Miss)

```rust
// ❌ محاولة تمرير مرجع عادي (&u32) مباشرةً إلى ptr::write_volatile (تتطلب *mut T!)
fn write_reg(reg: &u32, val: u32) {
    unsafe {
        core::ptr::write_volatile(reg, val); // خطأ ترجمة E0308: متوقع `*mut u32` ووُجد `&u32`
    }
}

fn main() { let x = 0u32; write_reg(&x, 1); }
```

**لماذا يفشل؟** الكتابة عبر مرجع قراءة `&u32` (دون `UnsafeCell`) تخرق قواعد الترادف؛ لسجل MMIO قابل للتعديل يجب استخدام `&mut` أو `UnsafeCell<T>` أو عنوان خام `*mut T` من مخطط العتاد.

#### حدّ المحاكاة: سجل RAM محاكى (`UnsafeCell<T>`) مقابل MMIO حقيقي على العتاد (`*mut T` / `VolatilePtr`)

تغليف `VolatileReg<T>(UnsafeCell<T>)` مخصّص **لمحاكاة السجلات في الذاكرة (RAM)** والاختبارات؛ أما على العتاد الحقيقي (Bare-Metal) فيُفضَّل الاحتفاظ بعنوان خام `*mut T` أو غلاف `VolatilePtr` دون بناء مراجع Rust (`&T` / `&mut T`) مباشرةً على عنوان عتاد.

| البُعد | سجل RAM محاكى (`VolatileReg<T>(UnsafeCell<T>)`) | عتاد MMIO حقيقي (`*mut T` / `VolatilePtr`) |
| --- | --- | --- |
| **لماذا يعمل؟** | `UnsafeCell<T>` يعطّل افتراض ثبات القيمة خلف `&self` ويجعل النوع `!Sync` تلقائيًا لمنع المشاركة غير المتزامنة مع الخيوط أو المقاطعات | يتجنّب إنشاء `&T`/`&mut T` على عنوان عتاد، فلا يفترض LLVM إمكانية القراءة التخمينية أو غياب الآثار الجانبية للعتاد |
| **متى تستخدمه؟** | اختبارات الوحدة ومحاكاة السجلات في ذاكرة RAM عادية | برامج تشغيل العتاد الفعلية عند عناوين فيزيائية ثابتة (مثل `0x4000_0000 as *mut u32`) |

## مقارنة: `volatile` مقابل `Atomic` والمقاطعات (Interrupts)

| الآلية | ماذا تمنع؟ | ماذا **لا** تمنع؟ |
| --- | --- | --- |
| **`read_volatile` / `write_volatile`** | تمنع **المترجم (LLVM)** من حذف أو دمج أو إعادة ترتيب الوصول للعتاد | **لا** تمنع سباقات البيانات بين الخيوط ولا توفر تزامن كاش بين النوى! |
| **`Atomic*` (`Acquire`/`Release`)** | تضمن الذرّية وترتيب الذاكرة بين **النوى/الخيوط** | قد يدمج المترجم قراءات غير ضرورية إن لم تكن على عتاد MMIO |
| **Critical Section** (تعطيل المقاطعات مؤقتًا) | يمنع حدوث Deadlock إذا قاطع **ISR (Interrupt Service Routine)** خيطًا يمسك بنفس القفل! | يجب أن يبقى قصيرًا جدًا حتى لا يضيع زمن الاستجابة الفوري (Real-time latency) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يسبّب القفل العادي (`SpinLock`) Deadlock مع المقاطعات على نواة واحدة؟** إذا حجز البرنامج الرئيسي قفلًا، ثم جاءت مقاطعة عتاد (IRQ) على **نفس النواة** وحاول معالج المقاطعة (ISR) حجز نفس القفل، سيتوقف المعالج إلى الأبد لأن البرنامج الرئيسي لن يعود لتحرير القفل أبدًا! الحل: **عطّل المقاطعات قبل أخذ القفل** (مثل `spin::Mutex` مع `interrupts::without_interrupts` أو حزمة `critical-section`).
- **متى نحتاج حواجز ذاكرة العتاد وصيانة الكاش في DMA؟** حاجز `core::sync::atomic::fence(Ordering::SeqCst)` **لا يكفي** لضمان رؤية عتاد DMA الحقيقي؛ فهو يرتّب عمليات الذرّية داخل نطاق المعالج فقط (مثل تعليمة `dmb ish` على AArch64 في نطاق Inner Shareable). قبل الكتابة لسجل الإطلاق (Doorbell Register) على عتاد حقيقي، تحتاج إلى **حاجز عتاد خارجي/نظامي** (`dmb oshst` أو `dsb sy` — كما في `dma_wmb()` في نواة Linux) لفرض الترتيب خارج عنقود النوى، بالإضافة إلى **صيانة كاش البيانات (D-cache clean قبل قراءة DMA من الذاكرة، وD-cache invalidate قبل قراءة المعالج لما كتبه DMA)** — أو تخصيص مخازن DMA في ذاكرة غير قابلة للتخزين المؤقت (Non-cacheable) على المعالجات غير المتماسكة مع الكاش مثل **Cortex-M7**.

## خطأ شائع

> **الخطأ:** استخدام `read_volatile` للتزامن بين خيطين (بدل `Atomic*`) كما كان شائعًا بالخطأ في C القديمة.
> **التصحيح:** في Rust، قراءة/كتابة `volatile` متزامنة من خيطين بدون ذرّية هي **Data Race (UB)**؛ استخدم `volatile` **للعتاد (MMIO) وتصفير الأسرار فقط**، واستخدم `Atomic*` للتزامن بين الخيوط.

## توقّع النتيجة

لو أرسلنا البايت `'A'` ثم البايت `'A'` إلى نفس عنوان سجل UART بكتابة عادية (`*reg = b'A'; *reg = b'A';`) بدل `write_volatile`، ماذا سيفعل محسّن LLVM؟

```rust
fn main() {
    let mut reg = 0u8;
    let p: *mut u8 = &mut reg;
    unsafe {
        core::ptr::write_volatile(p, b'A');
        core::ptr::write_volatile(p, b'A');
        println!("final byte = {}", core::ptr::read_volatile(p) as char);
    }
}
```

<details>
<summary>تحقق من توقعك</summary>

بكتابة عادية سيحذف LLVM الكتابة الأولى تمامًا كـ **Dead Store** ويرسل حرفًا واحدًا فقط!
أما مع `write_volatile` فيُجبر المترجم على إصدار تعليمتَي تخزين فعليتين للعتاد، ويطبع المثال `final byte = A`.

</details>

## تحدي

باستخدام دالة `VolatileReg::modify`، أضف دالتين آمنتين لتعديل بتات سجل تحكم `VolatileReg<u32>`: `fn set_bits(reg: &mut VolatileReg<u32>, mask: u32)` لتفعيل البتات المحددة بـ `|`، و `fn clear_bits(reg: &mut VolatileReg<u32>, mask: u32)` لتصفيرها بـ `& !mask` دون المساس بالبتات الأخرى، ثم اختبرهما في `main`.

<details>
<summary>الحل المقترح</summary>

```rust
use core::cell::UnsafeCell;
use core::ptr;

#[repr(transparent)]
struct VolatileReg<T>(UnsafeCell<T>);

impl<T: Copy> VolatileReg<T> {
    const fn new(init: T) -> Self { Self(UnsafeCell::new(init)) }

    fn read(&self) -> T {
        let addr: *const T = self.0.get();
        // SAFETY: `self.0.get()` يعيد مؤشرًا محاذى وصالحًا داخل `UnsafeCell<T>` طوال مدة `&self`.
        unsafe { ptr::read_volatile(addr) }
    }

    fn write(&mut self, val: T) {
        let addr: *mut T = self.0.get();
        // SAFETY: `&mut self` يضمن وصولًا حصريًا، و`self.0.get()` يعيد مؤشر `*mut T` محاذى وصالحًا.
        unsafe { ptr::write_volatile(addr, val); }
    }

    fn modify<F: FnOnce(T) -> T>(&mut self, f: F) {
        let next = f(self.read());
        self.write(next);
    }
}

fn set_bits(reg: &mut VolatileReg<u32>, mask: u32) {
    reg.modify(|val| val | mask);
}

fn clear_bits(reg: &mut VolatileReg<u32>, mask: u32) {
    reg.modify(|val| val & !mask);
}

fn main() {
    const TX_READY: u32 = 1 << 0;
    const ENABLE_IRQ: u32 = 1 << 1;
    const DMA_EN: u32 = 1 << 2;

    let mut ctrl = VolatileReg::new(TX_READY);
    set_bits(&mut ctrl, ENABLE_IRQ | DMA_EN);
    assert_eq!(ctrl.read(), TX_READY | ENABLE_IRQ | DMA_EN);
    clear_bits(&mut ctrl, ENABLE_IRQ);
    assert_eq!(ctrl.read(), TX_READY | DMA_EN); // بقيت البتات الأخرى سليمة
    println!("mmio bits = {:#06b}", ctrl.read());
}
```

</details>

---

- استخدم `read_volatile`/`write_volatile` لكل سجل MMIO لمنع LLVM من حذف أو دمج عمليات العتاد.
- `volatile` للعتاد وليس للتزامن بين الخيوط؛ للتزامن بين النوى استخدم `Atomic*`، ولـ DMA حقيقي استخدم حواجز عتاد (`dmb oshst`/`dsb sy` مثل `dma_wmb()`) مع صيانة كاش البيانات (D-cache clean/invalidate) أو مخازن غير قابلة للتخزين المؤقت بدل الاكتفاء بـ `atomic::fence`.
- عطّل المقاطعات داخل الأقسام الحرجة (`without_interrupts`) لمنع Deadlock بين البرنامج الرئيسي ومعالج المقاطعة (ISR).

**المصادر:** Writing an OS in Rust (Hardware Interrupts)، The Embedded Rust Book، The Rust Reference (Volatile) | **التالي:** [9.2ب طبقة تجريد العتاد المحمولة (`embedded-hal`)](02b-embedded-hal-drivers.md)
