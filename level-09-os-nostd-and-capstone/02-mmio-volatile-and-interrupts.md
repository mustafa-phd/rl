# 9.2 العتاد، MMIO، `read_volatile`/`write_volatile`، والمقاطعات

التخاطب مع العتاد (UART، المؤقتات، وحدات DMA) يتم عبر **سجلات الإدخال/الإخراج المربوطة بالذاكرة (MMIO)**؛ القراءة والكتابة العادية هناك خطيرة لأن المترجم قد **يحذفها أو يدمجها أو يخزّنها مؤقتًا في سجل المعالج** — لذلك يجب استخدام **`ptr::read_volatile`** و **`ptr::write_volatile`** وحماية الحالة المشتركة مع المقاطعات (Interrupts) بـ **أقسام حرجة (Critical Sections)**.

## مثال عملي

```rust
use core::ptr;

// محاكاة سجل عتاد MMIO آمن التغليف (نفس النمط المستخدم في HAL و embedded-rust)
#[repr(transparent)]
struct VolatileReg<T>(T);

impl<T: Copy> VolatileReg<T> {
    fn new(init: T) -> Self { Self(init) }

    // read_volatile يمنع المترجم من افتراض أن قيمة السجل لم تتغير خارجيًا بواسطة العتاد!
    fn read(&self) -> T {
        let addr: *const T = &self.0;
        // SAFETY: `addr` محاذى وصالح للقراءة؛ السجل قد يتغير من طرف العتاد في أي لحظة.
        unsafe { ptr::read_volatile(addr) }
    }

    // write_volatile يمنع المترجم من حذف الكتابة المكررة (مثل إرسال بايتين متتاليين لـ UART)
    fn write(&mut self, val: T) {
        let addr: *mut T = &mut self.0;
        // SAFETY: `&mut self` يضمن وصولًا حصريًا ومحاذى للسجل.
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

use core::hint::spin_loop;
use core::ptr;

#[repr(transparent)]
pub struct VolatileReg<T>(T);

impl<T: Copy> VolatileReg<T> {
    pub const fn new(init: T) -> Self {
        Self(init)
    }

    pub fn read(&self) -> T {
        let addr: *const T = &self.0;
        // SAFETY: `addr` محاذى وصالح للقراءة لـ `T: Copy` طوال مدة `&self`.
        unsafe { ptr::read_volatile(addr) }
    }

    pub fn write(&mut self, val: T) {
        let addr: *mut T = &mut self.0;
        // SAFETY: `&mut self` يضمن وصولًا حصريًا ومحاذى للسجل.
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

## مقارنة: `volatile` مقابل `Atomic` والمقاطعات (Interrupts)

| الآلية | ماذا تمنع؟ | ماذا **لا** تمنع؟ |
| --- | --- | --- |
| **`read_volatile` / `write_volatile`** | تمنع **المترجم (LLVM)** من حذف أو دمج أو إعادة ترتيب الوصول للعتاد | **لا** تمنع سباقات البيانات بين الخيوط ولا توفر تزامن كاش بين النوى! |
| **`Atomic*` (`Acquire`/`Release`)** | تضمن الذرّية وترتيب الذاكرة بين **النوى/الخيوط** | قد يدمج المترجم قراءات غير ضرورية إن لم تكن على عتاد MMIO |
| **Critical Section** (تعطيل المقاطعات مؤقتًا) | يمنع حدوث Deadlock إذا قاطع **ISR (Interrupt Service Routine)** خيطًا يمسك بنفس القفل! | يجب أن يبقى قصيرًا جدًا حتى لا يضيع زمن الاستجابة الفوري (Real-time latency) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يسبّب القفل العادي (`SpinLock`) Deadlock مع المقاطعات على نواة واحدة؟** إذا حجز البرنامج الرئيسي قفلًا، ثم جاءت مقاطعة عتاد (IRQ) على **نفس النواة** وحاول معالج المقاطعة (ISR) حجز نفس القفل، سيتوقف المعالج إلى الأبد لأن البرنامج الرئيسي لن يعود لتحرير القفل أبدًا! الحل: **عطّل المقاطعات قبل أخذ القفل** (مثل `spin::Mutex` مع `interrupts::without_interrupts` أو حزمة `critical-section`).
- **متى نحتاج حواجز ذاكرة العتاد (DMA)?** عند نقل بيانات عبر DMA مع بطاقة شبكة أو قرص، أضف حاجز ذاكرة (`core::sync::atomic::fence(Ordering::SeqCst)`) قبل الكتابة لسجل الإطلاق (Doorbell Register) حتى يرى العتاد البيانات المكتوبة فعلًا.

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

اكتب دالة `wait_ready(status_reg: &VolatileReg<u32>, mask: u32, max_polls: usize) -> bool` تقرأ السجل بـ `read()` حتى يصبح `(val & mask) != 0` أو تنتهي `max_polls` (لمنع تعليق أبدي عند تعطل العتاد)، واختبرها مع سجل جاهز وسجل غير جاهز.

<details>
<summary>الحل المقترح</summary>

```rust
use core::ptr;

#[repr(transparent)]
struct VolatileReg<T>(T);
impl<T: Copy> VolatileReg<T> {
    fn new(v: T) -> Self { Self(v) }
    fn read(&self) -> T { unsafe { ptr::read_volatile(&self.0) } }
}

fn wait_ready(status_reg: &VolatileReg<u32>, mask: u32, max_polls: usize) -> bool {
    for _ in 0..max_polls {
        if (status_reg.read() & mask) != 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

fn main() {
    assert!(wait_ready(&VolatileReg::new(0b0100), 0b0100, 10));
    assert!(!wait_ready(&VolatileReg::new(0b0000), 0b0100, 10));
    println!("mmio poll ok");
}
```

</details>

---

- استخدم `read_volatile`/`write_volatile` لكل سجل MMIO لمنع LLVM من حذف أو دمج عمليات العتاد.
- `volatile` للعتاد وليس للتزامن بين الخيوط؛ للتزامن استخدم `Atomic*`، ولـ DMA أضف `fence`.
- عطّل المقاطعات داخل الأقسام الحرجة (`without_interrupts`) لمنع Deadlock بين البرنامج الرئيسي ومعالج المقاطعة (ISR).

**المصادر:** Writing an OS in Rust (Hardware Interrupts)، The Embedded Rust Book، The Rust Reference (Volatile) | **التالي:** [9.2ب طبقة تجريد العتاد المحمولة (`embedded-hal`)](02b-embedded-hal-drivers.md)
