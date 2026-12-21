# 8.2 الترادف ونموذج Stacked/Tree Borrows و `UnsafeCell`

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

### تفكيك صياغة Rust من المبادئ الأولى (`UnsafeCell::get`، `ptr::from_ref`، `map_addr`، و `&raw mut`)

- **`self.val.get() -> *mut u64` داخل `fn inc(&self)`:** `UnsafeCell<T>` هو النوع الوحيد في اللغة الذي يوقف ضمان ثبات `&T` (`noalias` / `readonly`) لدى LLVM؛ لذا تُعيد `.get(&self)` مؤشّرًا قابلًا للتعديل `*mut T` من مرجع مشترك `&self`.
- **`arr.as_mut_ptr()` مقابل `&mut arr[0] as *mut i32`:** الأوّل يشتق مؤشّرًا يحمل **Provenance لكامل المصفوفة** `[10, 20]` (فيسمح بـ `base.add(1)` بأمان)، بينما الثاني يحصر الـ Provenance في العنصر `0` وحده فيُعدّ الوصول لـ `arr[1]` منه UB تحت Miri.
- **`ptr::from_ref(&node)` و `base.map_addr(|addr| addr | 0b101)`:** تحوّل `from_ref` المرجع إلى `*const T` صراحةً دون `as`، وتطبّق `map_addr` إغلاقًا على العنوان `usize` مع الحفاظ التام على Provenance الأصلي (Strict Provenance).
- **`&raw const h.len` و `&raw mut h.len` (مقابل `&h.len as *const _`):** تُنشئ مؤشّرًا خامًا لحقل داخل `#[repr(packed)]` مباشرةً **دون إنشاء مرجع وسيط `&`/`&mut`**، لأن مجرد إنشاء مرجع غير محاذى هو UB فوري حتى لو لم يُقرأ.

> **تطبيق عملي قابل للتشغيل:** جرّب `MiniCell` و `TaggedPtr` (بواجهات Strict Provenance) واختباراتهما تحت Miri في [`level-08-unsafe-miri`](../examples/level-08-unsafe-miri/src/lib.rs):
> `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-08-unsafe-miri`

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
| **2. لا تُنشئ `&mut T` متداخلين** | وجود مرجعين `&mut` لنفس الذاكرة في نفس اللحظة = **UB فوري تحت Stacked Borrows حتى بدون كتابة** (وتحت Tree Borrows يبقى المرجع الجديد `Reserved` حتى أول كتابة ثم يصبح أي تداخل UB — لذا يظل محظورًا تمامًا) | استخدم مؤشرات خام `*mut T` عند التداخل، أو قسّم النطاقات بـ `split_at_mut` |
| **3. حافظ على Provenance** | تحويل مؤشر لعدد صحيح `usize` ثم إعادته (`as usize as *const T`) أو الخروج عن حدود `&arr[0]` للوصول لـ `arr[1]` | اشتق من أصل يملك كامل النطاق (`arr.as_mut_ptr()` أو `addr_of_mut!` أو `&raw const`/`&raw mut` — [7.6](06-rust-2024-edition-features.md))، واستخدم واجهات **Strict Provenance** (`addr` / `with_addr` / `map_addr`) لتعديل العنوان دون فقدان الـ Provenance |

## واجهات Strict Provenance المستقرة في Rust 1.84+ ووسم المؤشرات

استقرّت في **Rust 1.84** دوال `std::ptr` للتلاعب بعناوين المؤشرات دون كسر **Provenance** (أصل المؤشر وصلاحية وصوله للتخصيص):

| الدالة | الغرض الدقيق | ملاحظة الأمان / Miri |
| --- | --- | --- |
| **`ptr.addr()`** | استخراج العنوان كـ `usize` دون كشف Provenance | بديل آمن لـ `ptr as usize` عند فحص المحاذاة أو استخراج وسم |
| **`ptr.with_addr(addr)`** | بناء مؤشر جديد بالعنوان `addr` مع الاحتفاظ بـ Provenance المؤشر الأصلي | لا يُنشئ صلاحية جديدة؛ يجب أن يقع العنوان داخل نفس التخصيص عند فك الإشارة |
| **`ptr.map_addr(f)`** | تطبيق دالة على العنوان (`with_addr(f(self.addr()))`) مع الحفاظ على Provenance | مثالي للمؤشرات الموسومة (**Tagged Pointers**) |
| **`ptr::without_provenance(addr)`** | إنشاء مؤشر بلا Provenance (وكذلك `without_provenance_mut`) | للقيم الحارسة أو العناوين المعلّقة التي **لا يُفكّ إشارتها أبدًا** |
| **`expose_provenance()` / `with_exposed_provenance(addr)`** | مخرج طوارئ لتحويل مؤشر ↔ `usize` عبر حدود C (`uintptr_t`) | يُضعف تحسينات LLVM ويرفضه `-Zmiri-strict-provenance` — تجنّبه داخل Rust النقي |

مثال عملي قابل للتشغيل لتخزين 3 بتّات وسم في البتّات الدنيا لمؤشر محاذٍ على 8 بايت باستخدام `addr` و `map_addr` دون أي تحويل `as usize as *const T`:

```rust
use std::ptr;

#[repr(align(8))]
struct AlignedNode {
    value: u64,
}

fn main() {
    const TAG_MASK: usize = align_of::<AlignedNode>() - 1; // 0b111 (3 بتّات وسم)
    let node = AlignedNode { value: 0xCAFE };
    let base: *const AlignedNode = ptr::from_ref(&node);
    assert_eq!(base.addr() & TAG_MASK, 0);

    // تخزين الوسم 0b101 داخل البتّات الدنيا مع الحفاظ الكامل على Provenance عبر map_addr
    let tagged: *const AlignedNode = base.map_addr(|addr| addr | 0b101);
    assert_eq!(tagged.addr() & TAG_MASK, 0b101);

    // استرجاع المؤشر الأصلي بمسح بتّات الوسم ثم قراءة القيمة بأمان
    let untagged: *const AlignedNode = tagged.map_addr(|addr| addr & !TAG_MASK);
    // SAFETY: `untagged` يستعيد العنوان المحاذى والـ Provenance الأصلي لـ `node` الحيّ دون تداخل `&mut`.
    let val = unsafe { (*untagged).value };
    println!("tag={:#b}, value={val:#X}", tagged.addr() & TAG_MASK);
}
```

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا يهتم LLVM بـ `noalias`؟** لأنه يتيح للمترجم إبقاء قيم `&T` في سجلات المعالج (Registers) وإعادة ترتيب القراءات دون إعادة قراءة الذاكرة بعد كل استدعاء دالة؛ لو كتبتَ سرًا عبر `&T` بدون `UnsafeCell` فسينتج الكود المحسّن نتائج خاطئة بصمت!
- **التوفيق بين القاعدة 2 والفرق السلوكي بين Stacked Borrows و Tree Borrows:**
  - **Stacked Borrows (المكدّس الخطّي — الافتراضي في Miri):** يفرض إبطالًا فوريًا؛ بمجرد إنشاء `&mut` متداخل أو إعادة وسمه تُزال (Pop) صلاحيات المراجع والمؤشرات الخام المتداخلة من المكدّس، فيقع **UB فورًا حتى لو لم تكتب شيئًا**، مما قد يرفض أحيانًا أنماطًا كـ Two-Phase Borrows.
  - **Tree Borrows (شجرة الصلاحيات بالتفعيل الكسول — تجريبي اختياري):** يبدأ `&mut` الجديد بحالة **`Reserved`** (مسموح بالقراءة الخارجية حتى أول كتابة فعلية)، ولا ينتقل إلى **`Active`** إلا عند أول كتابة — وعندها يُبطِل أي مرجع أو مؤشر متداخل (ويصبح أي ترادف كتابي أو وجود `&mut` متداخلين نشطين **UB**).
  - **القاعدة الهندسية الآمنة:** لأن Tree Borrows ما يزال تجريبيًا وStacked Borrows يرفض التداخل فورًا، **لا تعتمد أبدًا على وجود مرجعين `&mut` متداخلين** حتى بدون كتابة؛ استخدم مؤشرات خام `*mut T` عند الحاجة للتداخل واختبر تحت النموذجين (مثلًا عبر `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance"`).

## خطأ شائع

> **الخطأ:** كتابة `let p = &mut x as *mut i32;` ثم استخدام `x` مباشرةً ثم الكتابة عبر `*p = 5;`.
> **التصحيح:** استخدام `x` مباشرةً يُبطِل المؤشر الخام `p` في مكدّس الاستعارة (Pop from borrow stack)، فتصبح الكتابة اللاحقة عبر `*p` سلوكًا غير معرّف يكتشفه Miri فورًا! أنشئ `*mut` واستخدمه أولًا قبل لمس `x` مجددًا.

## توقّع النتيجة

لماذا يجب استخدام `&raw mut` / `&raw const` (أو `addr_of_mut!`) مع `write_unaligned` و `std::ptr::read_unaligned` بدل `&mut` / `&` عند الوصول إلى حقل داخل هيكل `#[repr(packed)]` غير محاذى؟

```rust
use std::ptr;

#[repr(packed)]
struct Header { tag: u8, len: u32 }

fn main() {
    let mut h = Header { tag: 1, len: 100 };

    // اشتقاق *mut u32 مباشرة دون إنشاء مرجع وسيط `&mut u32` غير محاذى
    let p_mut: *mut u32 = &raw mut h.len;
    // SAFETY: `p_mut` يشير إلى حقل `h.len` الحيّ؛ و`write_unaligned` لا يشترط محاذاة 4 بايت.
    unsafe { p_mut.write_unaligned(200); }

    // اشتقاق *const u32 مباشرة دون إنشاء مرجع وسيط `&u32` غير محاذى
    let p_const: *const u32 = &raw const h.len;
    // SAFETY: `p_const` يشير إلى `h.len` المهيّأ؛ و`read_unaligned` يقرأ بأمان دون شرط محاذاة.
    let val = unsafe { ptr::read_unaligned(p_const) };

    let tag = h.tag;
    println!("tag={tag}, len={val}");
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`tag=1, len=200`** بأمان تام وتحت Miri!
لأن `&raw mut h.len` (أو `addr_of_mut!(h.len)`) و `&raw const h.len` يُنشئان مؤشرين خام `*mut u32` و `*const u32` **مباشرةً دون إنشاء مرجع وسيط `&mut u32` أو `&u32`** (الذي كان سيُحدث UB فورًا بسبب خرق محاذاة `u32` داخل `#[repr(packed)]`)، ثم تؤدي `write_unaligned` و `std::ptr::read_unaligned` الكتابة والقراءة بأمان دون افتراض محاذاة، كما أن نسخ `h.tag` يتفادى استعارة الحقل المضغوط.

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

> **مختبر بداية عملي (`Starter Lab`):** طبّق `SharedCounter` (`UnsafeCell<u64>`) و `write_packed_len`/`read_packed_len` (`#[repr(packed)]` مع `&raw mut`/`&raw const` و `write_unaligned`/`read_unaligned`) من اختبارات فاشلة بصفر تبعيات في [`ex-08-unsafe-ffi/src/pointers.rs`](../exercises/ex-08-unsafe-ffi/src/pointers.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-08-unsafe-ffi` ثم تحقّق بـ Miri عبر `cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-08-unsafe-ffi`.

---

- `&mut T` يضمن تفردًا حصريًا (`noalias`)؛ تجنّب إنشاء `&mut` متداخلين أبدًا (فهو UB فوري تحت Stacked Borrows حتى بدون كتابة، وحتى تحت Tree Borrows ينقلب إلى UB فور أول كتابة تنقل المرجع من `Reserved` إلى `Active`).
- **`UnsafeCell<T>`** هو البوابة الوحيدة السليمة للتعديل عبر `&T`، ويسلب `Sync` تلقائيًا لحمايتك.
- حافظ على Provenance باستخدام واجهات **Strict Provenance** (`addr`/`with_addr`/`map_addr`/`without_provenance`) وتجنّب `as usize as *const T`، واستخدم `addr_of_mut!` أو `&raw const`/`&raw mut` ([7.6](06-rust-2024-edition-features.md)) لتجنب إنشاء مراجع وسيطة غير صالحة.

**المصادر:** [The Rustonomicon (Aliasing)](https://doc.rust-lang.org/nomicon/)، [`std::ptr` Strict Provenance Docs](https://doc.rust-lang.org/std/ptr/index.html#strict-provenance)، Rust for Rustaceans (Ch. 9)، [Stacked Borrows](https://plv.mpi-sws.org/rustbelt/stacked-borrows/) / [Tree Borrows](https://perso.crans.org/vanille/treebor/) | **السابق:** [8.1 المؤشرات الخام وثوابت السلامة](01-raw-pointers-and-soundness.md) | **التالي:** [8.3 التكامل مع C و ABI](03-c-ffi-and-abi.md)
