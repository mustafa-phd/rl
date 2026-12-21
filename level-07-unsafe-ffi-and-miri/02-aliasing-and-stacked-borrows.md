# 7.2 الترادف ونموذج Stacked/Tree Borrows و `UnsafeCell`

مترجم Rust يمرّر لمحسّن LLVM ضمانًا صارمًا (**`noalias`**): كل مرجع `&mut T` **فريد وحصري** لا يشير إليه أي مؤشر نشط آخر، وكل `&T` **ثابت لا يتغيّر** ما لم يكن داخل **`UnsafeCell<T>`** — وخرق هذا العقد عبر المؤشرات الخام هو **UB فوري** حتى في خيط واحد!

## مثال عملي

```rust
use std::cell::UnsafeCell;

// الطريقة الوحيدة السليمة (Sound) للتعديل عبر مرجع مشترك `&Self` هي UnsafeCell<T>
struct SharedCounter {
    val: UnsafeCell<u64>,
}

impl SharedCounter {
    fn new(v: u64) -> Self { Self { val: UnsafeCell::new(v) } }

    fn inc(&self) -> u64 {
        // SAFETY: `SharedCounter` لا يطبّق Sync، فلا يصل إليه إلا خيط واحد،
        // ولا نُخرج أي مرجع طويل العمر لـ `val` خارج هذه الدالة.
        unsafe {
            let ptr: *mut u64 = self.val.get(); // مؤشر خام مشتق من UnsafeCell (مسموح بالكتابة)
            *ptr += 1;
            *ptr
        }
    }
}

fn main() {
    let c = SharedCounter::new(0);
    println!("1) {}", c.inc());
    println!("2) {}", c.inc());

    // اشتقاق مؤشرين خام من أصل واحد عبر &mut ثم استخدامهما دون إعادة إنشاء &mut متداخل
    let mut arr = [10, 20];
    let base: *mut i32 = arr.as_mut_ptr(); // مصدر واحد بـ Provenance لكامل المصفوفة
    unsafe {
        *base.add(0) += 1;
        *base.add(1) += 2;
    }
    println!("arr={arr:?}");
}
```

> **تطبيق عملي قابل للتشغيل:** جرّب `MiniCell` واختباراتها تحت Miri في [`level-07-unsafe-miri`](../examples/level-07-unsafe-miri/src/lib.rs):
> `cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri`

### خطأ قريب (Near-Miss)

```rust
// ❌ محاولة تمرير UnsafeCell إلى خيط آخر دون مزامنة (UnsafeCell يُلغي Sync تلقائيًا!)
use std::cell::UnsafeCell;
use std::thread;

fn main() {
    let cell = UnsafeCell::new(0);
    let r = &cell;
    thread::scope(|s| {
        s.spawn(|| {
            let _p = r.get(); // خطأ ترجمة E0277: `UnsafeCell<i32>` cannot be shared between threads safely
        });
    });
}
```

**لماذا يفشل؟** `UnsafeCell<T>` هو الأساس الذي بُني عليه `Cell` و `RefCell` و `Mutex` و `Atomic*`؛ ولأنه يفتح باب التعديل عبر `&T`، يسلب المترجم منه سمة `Sync` تلقائيًا حتى تضع أنت قفلًا أو ذرّية وتطبّق `unsafe impl Sync` بمسؤوليتك.

## نموذج Stacked Borrows / Tree Borrows في 3 قواعد

يتتبع النموذج **منشأ المؤشر (Provenance)** ومكدّس الصلاحيات فوق كل بايت في الذاكرة:

| القاعدة | ماذا تمنع؟ | البديل السليم |
| --- | --- | --- |
| **1. لا تكتب عبر `&T` (خارج `UnsafeCell`)** | تحويل `&x as *const T as *mut T` والكتابة فيه = **UB فوري** | غلّف القيمة بـ `UnsafeCell<T>` (أو استخدم `&mut T`) |
| **2. لا تُنشئ `&mut T` متداخلين** | وجود مرجعين `&mut` لنفس الذاكرة في نفس اللحظة = **UB حتى لو لم تكتب!** | استخدم مؤشرات خام `*mut T` عند التداخل، أو قسّم النطاقات بـ `split_at_mut` |
| **3. حافظ على Provenance** | تحويل مؤشر لعدد صحيح `usize` ثم إعادته أو الخروج عن حدود `&arr[0]` للوصول لـ `arr[1]` | اشتق من أصل يملك كامل النطاق (`arr.as_mut_ptr()` أو `addr_of_mut!` أو `&raw const`/`&raw mut` في Rust 1.82+/2024 — [7.6](06-rust-2024-edition-features.md)) |

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يهتم LLVM بـ `noalias`؟** لأنه يتيح للمترجم إبقاء قيم `&T` في سجلات المعالج (Registers) وإعادة ترتيب القراءات دون إعادة قراءة الذاكرة بعد كل استدعاء دالة؛ لو كتبتَ سرًا عبر `&T` بدون `UnsafeCell` فسينتج الكود المحسّن نتائج خاطئة بصمت!
- **Stacked Borrows مقابل Tree Borrows:** كلاهما نماذج رسمية لاختبار الترادف في **Miri**؛ Tree Borrows أحدث وأكثر مرونة مع المؤشرات الخام المشتقة، لكن القواعد الثلاث أعلاه صالحة في كليهما.

## خطأ شائع

> **الخطأ:** كتابة `let p = &mut x as *mut i32;` ثم استخدام `x` مباشرةً ثم الكتابة عبر `*p = 5;`.
> **التصحيح:** استخدام `x` مباشرةً يُبطِل المؤشر الخام `p` في مكدّس الاستعارة (Pop from borrow stack)، فتصبح الكتابة اللاحقة عبر `*p` سلوكًا غير معرّف يكتشفه Miri فورًا! أنشئ `*mut` واستخدمه أولًا قبل لمس `x` مجددًا.

## توقّع النتيجة

لماذا يجب استخدام `std::ptr::addr_of_mut!` بدل `&mut` عند الحصول على مؤشر خام لحقل داخل هيكل غير محاذى أو غير مهيأ؟

```rust
use std::ptr::addr_of_mut;

#[repr(packed)]
struct Header { tag: u8, len: u32 }

fn main() {
    let mut h = Header { tag: 1, len: 100 };
    let p_len: *mut u32 = addr_of_mut!(h.len);
    unsafe { p_len.write_unaligned(200); }
    let tag = h.tag;
    let val = h.len;
    println!("tag={tag}, len={val}");
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`tag=1, len=200`** بأمان تام!
لأن `addr_of_mut!` ينشئ `*mut u32` **مباشرةً دون إنشاء مرجع وسيط `&mut u32`** (والذي كان سيُحدث UB فورًا بسبب عدم المحاذاة)، ثم `write_unaligned` يكتب بأمان، كما أن نسخ `h.tag` و `h.len` إلى متغيرين محليين يتجنب استعارة حقول `#[repr(packed)]` غير المحاذاة.

</details>

## تحدي

اكتب هيكلًا `RawPair { a: i32, b: i32 }` ودالة آمنة `swap_fields(&mut self)` تستخدم `addr_of_mut!` ومؤشرات خام مع `std::ptr::swap` لتبديل `a` و `b` دون إنشاء مرجعين `&mut` متداخلين، واختبرها في `main`.

<details>
<summary>الحل المقترح</summary>

```rust
use std::ptr::addr_of_mut;

struct RawPair { a: i32, b: i32 }

impl RawPair {
    fn swap_fields(&mut self) {
        let base: *mut Self = self;
        // SAFETY: `a` و `b` حقلان متباعدان داخل نفس الكائن الصالح والمحاذى `self`.
        unsafe {
            let pa = addr_of_mut!((*base).a);
            let pb = addr_of_mut!((*base).b);
            std::ptr::swap(pa, pb);
        }
    }
}

fn main() {
    let mut p = RawPair { a: 1, b: 9 };
    p.swap_fields();
    assert_eq!((p.a, p.b), (9, 1));
    println!("a={}, b={}", p.a, p.b);
}
```

</details>

---

- `&mut T` يضمن تفردًا مطلقًا (`noalias`)؛ وجود `&mut` متداخلين = UB فوري حتى بدون كتابة.
- **`UnsafeCell<T>`** هو البوابة الوحيدة السليمة للتعديل عبر `&T`، ويسلب `Sync` تلقائيًا لحمايتك.
- حافظ على Provenance للمؤشرات واستخدم `addr_of_mut!` — أو المعاملين الأصيلين `&raw const`/`&raw mut` في Rust 1.82+ وRust 2024 (راجع [7.6 ميزات إصدار Rust 2024](06-rust-2024-edition-features.md)) — لتجنب إنشاء مراجع وسيطة غير صالحة.

**المصادر:** The Rustonomicon (Aliasing)، Rust for Rustaceans (Ch. 9)، Stacked/Tree Borrows (Ralf Jung) | **السابق:** [7.1 المؤشرات الخام وثوابت السلامة](01-raw-pointers-and-soundness.md) | **التالي:** [7.3 التكامل مع C و ABI](03-c-ffi-and-abi.md)
