# 1.4 الاستعارة (`&T`/`&mut T`) والشرائح والسلاسل

الاستعارة تمنحك وصولًا مؤقتًا لقيمة **دون نقل ملكيتها** وفق قانون واحد حاسم — **التشارك ينفي القابلية للتعديل (Aliasing XOR Mutability)**: في أي لحظة يمكنك امتلاك **أي عدد من المراجع للقراءة (`&T`)** أو **مرجع واحد حصري للتعديل (`&mut T`)** — وليس الاثنين معًا؛ وهذا القانون لا يمنع ثغرات الذاكرة فحسب، بل يمنح المترجم ضمان **`noalias`** (وفق حدود `Unpin` لـ `&mut T` و `Freeze`/`UnsafeCell` لـ `&T`) لتوليد شيفرة آلية فائقة السرعة.

**خريطة الدرس:** نبدأ من الصفر بمخطط الاستعارة والشريحة، ثم نتدرّج إلى القراءة المشتركة (`&T`) مقابل التعديل الحصري (`&mut T`)، ثم الشرائح صفرية النسخ (`&str` و `&[u8]`) قبل جمعها في **مثال عملي**، ثم نقارن المؤشر النحيف بالعريض ونشرح تقسيم الاستعارات (`split_at_mut`) وإعادة الاستعارة والاستعارات ثنائية الطور وشروط `noalias`.

## مخطط الاستعارة والشريحة: التشارك مقابل الحصرية والمؤشر العريض

يلخّص المخططان التاليان قاعدة الترادف (`&T` مقابل `&mut T`) وبنية الشريحة النصية `&str` كمؤشر عريض `(ptr, len)` يشير إلى جزء من مخزن `String` دون أي نسخ:

```text
1) قاعدة التشارك والحصرية (Aliasing XOR Mutability):
  قراءة مشتركة (✅ مسموح):                 تعديل حصري (✅ واحد فقط؛ ❌ مع أي & أو &mut آخر):
  r1: &T ──┐                               w1: &mut T ───────▶ [ القيمة T ]
  r2: &T ──┼──▶ [ القيمة T (قراءة فقط) ]    r_bad: &T  ──X──▶ (خطأ ترجمة E0502)

2) المؤشر العريض للشريحة (&str = 16 بايت على 64-بت) فوق String (24 بايت):
  Stack                                     Heap (مخزن "Rust Systems")
  ┌─────────────────────────┐               ┌───┬───┬───┬───┬───┬───┬───┐
  │ title: (ptr, len=12,cap)├──────────────▶│ R │ u │ s │ t │   │ S │...│
  ├─────────────────────────┤               └───┴───┴───┴───┴───┴───┴───┘
  │ word:  (ptr, len=4) ────┼───────────────▲               ▲
  └─────────────────────────┘               └─── 4 بايت ────┘ (Zero-copy)
```

## القراءة المشتركة (`&T`) مقابل التعديل الحصري (`&mut T`) و `NLL`

يمكنك أخذ أي عدد من مراجع القراءة **`&T`** في الوقت نفسه لأن القراءة لا تغيّر البيانات. وبمجرد انتهاء **آخر استخدام فعلي** لتلك المراجع (قاعدة **مدد الصلاحية غير المعجمية `NLL`**)، يسمح المترجم بأخذ مرجع تعديل حصري **`&mut T`** لتعديل القيمة في مكانها:

```rust
fn main() {
    let mut title = String::from("Rust");
    let r1 = &title;             // ✅ عدة مراجع قراءة معًا
    let r2 = &title;
    println!("r1={r1}, len={}", r2.len());
    // آخر استخدام لـ r1 و r2 انتهى هنا (NLL)

    let w = &mut title;          // ✅ استعارة حصرية للتعديل بعد انتهاء القراءة
    w.push_str(" Systems");
    assert_eq!(title, "Rust Systems");
}
```

### خطأ قريب (Near-Miss): التشارك والتعديل معًا (`E0502`)

```rust
// ❌ الجمع بين مرجع قراءة (&) ومرجع تعديل (&mut) في نفس الفترة النشطة
fn main() {
    let mut data = vec![10, 20, 30];
    let first = &data[0];     // استعارة قراءة تشير إلى مخزن الـ Vec
    data.push(40);            // خطأ ترجمة E0502: استعارة &mut قد تعيد تخصيص الـ Vec!
    println!("{first}");      // لو سُمح به لأصبح first مؤشرًا معلقًا (Dangling Pointer)
}
```

**لماذا يفشل؟** `data.push(40)` قد ينقل مخزن `Vec` لمكان جديد في Heap ويحرّر القديم، فيصبح `first` مؤشرًا لذاكرة محرّرة (**Use-After-Free**). قاعدة الاستعارة تمنع ذلك وقت الترجمة بخطأ `E0502`.

## الشرائح صفرية النسخ (`&str` و `&[u8]`) وتطويع `Deref`

الشريحة هي **نافذة قراءة** فوق جزء متصل من نص أو مصفوفة دون أي تخصيص على الـ Heap:
- **تطويع `Deref` (`&str` بدل `&String`):** دالة تقبل `text: &str` تعمل مع `&String` و `&str` معًا.
- **`.enumerate()` والنطاق `&text[..i]`:** يضيف `.enumerate()` الفهرس `i` إلى كل عنصر من `.iter()` كزوج `(i, &byte)`، وينشئ `&text[..i]` شريحة `(ptr, i)` لأول `i` بايتًا.
- **إثبات سلامة `b' '` مع UTF-8:** الحرف الحرفي البايتي **`b' '`** نوعه `u8` (قيمته `0x20`). ولأن بايتات الاستمرار في UTF-8 تقع دائمًا في `0x80..=0xBF`، يستحيل ظهور `0x20` داخل حرف متعدد البايتات، فيبقى `i` دائمًا على حدّ حرف صالح بلا `panic!`.

```rust
fn first_word(text: &str) -> &str {
    for (i, &byte) in text.as_bytes().iter().enumerate() {
        if byte == b' ' {
            return &text[..i]; // شريحة صفرية النسخ على حدّ حرف UTF-8 صالح
        }
    }
    text
}

fn main() {
    let title = String::from("Rust Systems");
    assert_eq!(first_word(&title), "Rust");
    println!("first_word={}", first_word(&title));
}
```

## مثال عملي: دمج الاستعارة وإعادة الاستعارة وشرائح البايتات

بعد فهم الاستعارة والشرائح، يجمع هذا المثال تمرير `&mut Vec<u8>` إلى دالة مساعدة (حيث يدرج المترجم **إعادة استعارة ضمنية `&mut *pkt_ref`** تلقائيًا حتى لا يُنقل `pkt_ref` نفسه) مع استخراج شريحة بايتات `&packet[..2]`:

```rust
fn push_byte(buf: &mut Vec<u8>, b: u8) {
    buf.push(b);
}

fn main() {
    let mut packet = vec![0x01u8, 0x02];
    let pkt_ref: &mut Vec<u8> = &mut packet;
    push_byte(pkt_ref, 0x03);            // ✅ إعادة استعارة ضمنية (&mut *pkt_ref): لا تنقل pkt_ref
    pkt_ref.push(0x04);                  // ✅ pkt_ref ما زال صالحًا بعد انتهاء الاستدعاء

    let header: &[u8] = &packet[..2];    // شريحة بايتات (Fat Pointer: ptr + len)
    assert_eq!(header, &[0x01, 0x02]);
    println!("header={header:?}, packet={packet:?}");
}
```

> **مختبر بداية عملي (`Starter Lab`):** طبّق `split_key_value` (تحليل صفري النسخ لشرائح `&str`) و `append_without_cloning` (استعارة `&mut String` دون نسخ) في [`ex-01-ownership`](../exercises/ex-01-ownership/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership`.

## تخطيط الذاكرة: المؤشر النحيف (8 بايت) مقابل المؤشر العريض (16 بايت)

على المعماريات ذات 64-بت، يختلف حجم المرجع حسب ما إذا كان حجم الهدف معلومًا وقت الترجمة أم ديناميكيًا وقت التشغيل:

| النوع | الحجم على Stack (64-بت) | البنية الداخلية | الملكية ومتى تستخدمه؟ |
| --- | --- | --- | --- |
| **`&u8` / `&[u8; 4]`** | **8 بايت** (Thin Pointer) | `(ptr)` فقط | استعارة لنوع حجمه معلوم وقت الترجمة (`Sized`) |
| **`&str`** | **16 بايت** (Fat Pointer) | `(ptr, len)` | شريحة مستعارة لـ UTF-8 صالح — **الأفضل لمعاملات الدوال النصية** |
| **`&[u8]`** | **16 بايت** (Fat Pointer) | `(ptr, len)` | شريحة مستعارة لبايتات خام — البروتوكولات والملفات والبيانات الثنائية |
| **`&dyn Trait`** | **16 بايت** (Fat Pointer) | **`(data_ptr, vtable_ptr)`** | استدعاء ديناميكي عبر جدول الدوال الافتراضية (`vtable`) للأنواع غير المعلومة وقت الترجمة |
| **`String` / `Vec<u8>`** | **24 بايت** (Owned Header) | حقول `ptr` و `len` و `cap` *(بترتيب غير مضمون!)* | يملك مخزن Heap القابل للنمو — للتخزين القابل للتعديل أو داخل بنية بيانات |

> **تحذير ABI وتخطيط الذاكرة:** تستخدم `String` و `Vec<T>` التخطيط الافتراضي **`#[repr(Rust)]`**، وهو **لا يضمن ترتيب الحقول الثلاثة (`ptr`, `len`, `cap`)** داخل الترويسة ذات الـ 24 بايت (قد يغيّر المترجم ترتيبها بين الإصدارات). لا تفترض أبدًا إزاحة ثابتة ولا تُجرِ `transmute` على `Vec`/`String`؛ استخدم الدوال الرسمية `as_ptr()` / `len()` / `capacity()` / `into_raw_parts()`.

```rust
use std::fmt::Display;
use std::mem::size_of;

fn main() {
    let thin = size_of::<&u8>();             // 8 بايت على 64-بت: عنوان واحد فقط (ptr)
    let str_slice = size_of::<&str>();       // 16 بايت على 64-بت: (ptr + len)
    let byte_slice = size_of::<&[u8]>();     // 16 بايت على 64-بت: (ptr + len)
    let trait_obj = size_of::<&dyn Display>(); // 16 بايت على 64-بت: (data_ptr + vtable_ptr)
    let owned = size_of::<String>();         // 24 بايت على 64-بت: ترويسة (ptr, len, cap)

    // الشرائح وكائنات السمات دائمًا ضعف حجم المؤشر النحيف، والمالك ثلاثة أضعافه
    assert_eq!(str_slice, 2 * thin);
    assert_eq!(byte_slice, 2 * thin);
    assert_eq!(trait_obj, 2 * thin);
    assert_eq!(owned, 3 * thin);
    println!("&u8={thin}B, &str={str_slice}B, &[u8]={byte_slice}B, &dyn Display={trait_obj}B, String={owned}B");
}
```

## تقسيم الاستعارات (`Split Borrows`): `split_at_mut` والحقول المنفصلة

لا يمنعك مدقق الاستعارة من تعديل جزأين **غير متداخلين** من نفس القيمة في آنٍ واحد:

1. **استعارة الحقول المنفصلة (`Disjoint Field Borrows`):** يتعقّب مدقق الاستعارة الاستعارات على مستوى **كل حقل في `struct`** على حدة؛ فيسمح بأخذ `&mut metrics.rx` و `&mut metrics.tx` معًا بأمان كامل طالما لا يتداخلان.
2. **تقسيم الشرائح (`split_at_mut`):** أما في المصفوفات والشرائح (`&mut [T]`) فلا يستطيع المترجم إثبات عدم تداخل فهرسين ديناميكيين `slice[i]` و `slice[j]` وقت الترجمة؛ لذلك توفر المكتبة القياسية **`slice.split_at_mut(mid)`** التي تقسم الشريحة إلى شريحتين متغيرتين منفصلتين `(&mut [T], &mut [T])` دون أي `unsafe` من جانبك.

```rust
struct Metrics {
    rx: u64,
    tx: u64,
}

fn main() {
    // 1) Disjoint Field Borrows: استعارتان &mut متزامنتان لحقلين مختلفين من نفس struct
    let mut m = Metrics { rx: 10, tx: 20 };
    let rx_ref = &mut m.rx;
    let tx_ref = &mut m.tx;
    *rx_ref += 5;
    *tx_ref += 10;
    assert_eq!((m.rx, m.tx), (15, 30));

    // 2) split_at_mut: تقسيم شريحة إلى نصفين غير متداخلين للتعديل المتزامن
    let mut frame = [1u8, 2, 3, 4];
    let (head, body) = frame.split_at_mut(2);
    head[0] += body[1]; // تعديل النصف الأول بالقراءة من الثاني
    body[0] += head[1]; // تعديل النصف الثاني بالقراءة من الأول
    assert_eq!(frame, [5, 2, 5, 4]);
    println!("metrics=({}, {}), frame={frame:?}", m.rx, m.tx);
}
```

## إعادة الاستعارة (Reborrowing) والاستعارات ثنائية الطور (Two-Phase Borrows)

1. **إعادة الاستعارة (`Reborrowing`):** المرجع الحصري `&mut T` **لا يطبّق `Copy`** (لأن نسختين نشطتين من `&mut T` تكسران الحصرية). فلماذا لم ينتقل `pkt_ref` عند تمريره إلى `push_byte(pkt_ref, 0x03)`؟ لأن المترجم يدرج تلقائيًا **إعادة استعارة** (`&mut *pkt_ref` أو `&*pkt_ref` للقراءة): يُجمّد `pkt_ref` مؤقتًا طوال عمر الاستعارة الفرعية، ثم يعيد تنشيطه فور انتهائها دون نقل ملكية المرجع نفسه.
2. **الاستعارات ثنائية الطور (`Two-Phase Borrows`) مقابل ترتيب التقييم في الإسناد:**
   - **متى تعمل Two-Phase Borrows فعلًا؟** في **استدعاء الدوال العضوية بـ `autoref`** مثل `v.push(v.len())`، وفي **عوامل الإسناد المركّبة المُحمَّلة (`AddAssign`)** على الأنواع غير البدائية مثل `acc += acc.val()` (حيث يُقيَّم الطرف الأيسر `acc` قبل الأيمن `acc.val()`). هنا يُقسّم المترجم استعارة `&mut` إلى طورين:
     - **طور الحجز (Reservation):** يُحجز `&mut` كمرجع قراءة مؤقت حتى تنتهي عملية تقييم المعاملات (`v.len()` أو `acc.val()`) بمرجع قراءة `&` بسلام.
     - **طور التفعيل (Activation):** فور انتهاء تقييم المعاملات وزوال `&`، يصبح `&mut` حصريًا ونشطًا لحظة تنفيذ العملية.
   - **تمييز حاسم حول `v[0] = v.len()` و `v[0] += v.len()`:** لا يعملان بفضل Two-Phase Borrows على `IndexMut`، بل لأن مواصفة Rust (**Assignment expressions**) تُقيّم **الطرف الأيمن (`v.len()`) قبل الأيسر (`v[0]`)** في الإسناد البسيط وإسناد الأنواع البدائية (`usize += usize`)؛ فتنتهي `&v` قبل أن يبدأ `IndexMut::index_mut(&mut v, 0)`. الدليل: `v[v.len() - 1] = 42` يفشل بـ `E0502` لأن تقييم الطرف الأيسر `v[...]` يأخذ `&mut v` قبل تقييم الفهرس.
   - **حدّ القاعدة الحاسم:** يسمح طور الحجز باستعارات قراءة `&v` فقط أثناء تقييم المعاملات، لكنه **ما زال يمنع أخذ استعارة متغيرة ثانية `&mut v`** أثناء التقييم (`v.push(v.pop().unwrap_or(0))` → `E0499`)؛ كما لا تنطبق القاعدة على استعارة يدوية على سطرين (`let r = &mut v; let n = v.len(); r.push(n);` → `E0502`).

في المثال التالي نربط دالة قراءة `val(&self)` بالهيكل الصفّي `Acc(usize)` عبر `impl Acc` ونطبّق عليه سمة `AddAssign<usize>` لتخصيص عامل `+=`، ثم نعرض إعادة الاستعارة الصريحة **`&*r`** (فكّ `&mut` مؤقتًا وأخذ مرجع قراءة `&` منه):

```rust
use std::ops::AddAssign;

struct Acc(usize);

impl Acc {
    fn val(&self) -> usize {
        self.0
    }
}

impl AddAssign<usize> for Acc {
    fn add_assign(&mut self, rhs: usize) {
        self.0 += rhs;
    }
}

fn read_len(v: &[usize]) -> usize {
    v.len()
}

fn main() {
    let mut v = vec![10usize, 20];

    // 1) Two-Phase Borrow حقيقي عبر autoref (`v.push`) وعبر AddAssign المُحمَّل (`acc += ...`)
    v.push(v.len());           // يضيف 2 → [10, 20, 2]
    let mut acc = Acc(7);
    acc += acc.val();          // AddAssign على نوع مخصّص: يحجز &mut acc ثم يقرأ acc.val() → 14

    // 2) ترتيب تقييم الإسناد (RHS قبل LHS): يُقيّم v.len() ويُنهي &v قبل بدء IndexMut على v[0]
    v[0] = v.len();            // v.len() = 3 أولًا، ثم الكتابة في v[0] → [3, 20, 2]
    v[0] += v.len();           // للأنواع البدائية يُقيّم RHS (= 3) قبل LHS → [6, 20, 2]

    // 3) Reborrowing صريح: إعادة استعارة &mut كـ & مؤقتًا ثم العودة للتعديل
    let r = &mut v;
    let ro: &Vec<usize> = &*r; // إعادة استعارة للقراءة؛ r مُجمّد حتى آخر استخدام لـ ro
    let current = read_len(ro);
    r.push(current);           // ✅ انتهى عمر ro → عاد r نشطًا للتعديل

    assert_eq!(acc.val(), 14);
    assert_eq!(v, [6, 20, 2, 3]);
    println!("acc={}, v={v:?}", acc.val());
}
```

### خطأ قريب (Near-Miss): استعارة متغيرة ثانية أثناء تقييم المعاملات (`E0499`)

```rust
// ❌ Two-Phase Borrows لا تسمح باستعارة &mut ثانية أثناء تقييم المعاملات
fn main() {
    let mut v = vec![1usize, 2];
    v.push(v.pop().unwrap_or(0)); // خطأ ترجمة E0499: cannot borrow `v` as mutable more than once at a time
}
```

**لماذا يفشل؟** حجز `v.push(...)` استعارة `&mut v` في طور الحجز، وهو يقبل استعارات قراءة `&v` فقط أثناء تقييم الوسائط؛ أما `v.pop()` فيطلب `&mut v` ثانية فتصطدم بالحجز بخطأ `E0499`. افصلها إلى `let last = v.pop().unwrap_or(0); v.push(last);`.

## لماذا التشارك ينفي التعديل؟ شروط تحسين `noalias` في LLVM

قاعدة الاستعارة في Rust (**Aliasing XOR Mutability**) ليست قيدًا أمنيًا فقط؛ هي أيضًا **معلومة تحسين ذهبية لـ LLVM** بشروط دقيقة:

- **`&mut T`:** يصدر `rustc` سمة **`noalias`** لمرجع `&mut T` متى كان **`T: Unpin`**، بما في ذلك **`&mut UnsafeCell<T>`**، لأن الحصرية تضمن عدم تداخل أي مؤشر نشط آخر. لا تُعطَّل `noalias` على `&mut T` إلا للأنواع **`!Unpin`** مثل `PhantomPinned` أو `UnsafePinned`.
- **`&T`:** بخلاف `&mut T`، يصدر `rustc` سمة **`noalias`** لمرجع القراءة `&T` **فقط عندما يكون `T: Freeze`**؛ أي أن **`UnsafeCell`** (أساس `Cell`/`RefCell`/`Mutex`/`Atomic*`) يُعطّل `noalias` على **`&T` فقط**، وليس على `&mut T`.
- **النتيجة العتادية:** عندما تستقبل دالة `(src: &[u32], dst: &mut [u32])` (و `u32: Freeze`)، يثق LLVM أن الكتابة في `dst[i]` لن تغيّر قيمة `src[j]` أبدًا؛ فيحتفظ بالقيم داخل **مسجّلات المعالج (Registers)**، ويرفع القراءات الثابتة خارج الحلقات (**Loop-Invariant Code Motion**)، ويطبّق **التوجيه التلقائي (Auto-Vectorization)** — بخلاف C/C++ حيث تعجز التحسينات افتراضيًا ما لم يغامر المبرمج بـ `restrict` يدويًا.
- **تحذير `unsafe`:** كسر قواعد الترادف هذه داخل كتلة `unsafe` (مثل إنشاء مرجعَين `&mut` متداخلين لنفس العنوان) يُعد **سلوكًا غير معرّف (UB)** فوريًا حتى لو لم تكتب عبرهما؛ وتُضبط هذه القواعد رياضيًا عبر نموذجي **Stacked Borrows** و **Tree Borrows** (سنفصّلهما مع أداة Miri في [7.2 الترادف ونموذج Stacked/Tree Borrows](../level-07-unsafe-ffi-and-miri/02-aliasing-and-stacked-borrows.md)).

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا يُسمح بالفهرسة `s[0]` على `String`؟** لأن نصوص Rust مرمّزة بـ **UTF-8** متغير الطول (الحرف العربي يأخذ بايتين)، فالبايت `0` قد يقطع حرفًا من منتصفه. استخدم `.chars()` للحروف أو `.bytes()` للبايتات (ولا تقطع `&s[..i]` إلا عند إثبات حدّ حرف UTF-8 كما في `byte == b' '` أو `s.is_char_boundary(i)`).
- **عمر الاستعارة (NLL):** تنتهي الاستعارة عند **آخر استخدام فعلي لها** وليس عند نهاية القوس `}`، لذا يمكنك أخذ `&mut` مباشرةً بعد انتهاء قراءة `&`.

## خطأ شائع

> **الخطأ:** كتابة `fn parse(s: &String)` في توقيع الدوال بدلًا من `fn parse(s: &str)`، أو الظن بأن `v.push(v.len())` يفشل مثل `let r = &mut v; let n = v.len(); r.push(n);`، أو افتراض ترتيب ثابت لحقول `String`/`Vec` في الذاكرة.
> **التصحيح:** استخدم دائمًا `&str` (و `&[T]` بدل `&Vec<T>`) في معاملات القراءة؛ فهي تقبل `String` و `Vec<T>` تلقائيًا وتقبل الشرائح والنصوص الثابتة دون تخصيص. وتذكّر أن `v.push(v.len())` يترجم بفضل **Two-Phase Borrows**، وأن `#[repr(Rust)]` لا يضمن ترتيب حقول `String`/`Vec`.

## توقّع النتيجة

هل يترجم هذا الكود بنجاح أم يفشل؟ وما الذي سيطبعه؟

```rust
fn main() {
    let mut nums = vec![10usize, 20];
    let r1 = &nums;
    println!("قبل: len={}", r1.len());
    nums.push(nums.len());
    println!("بعد: {nums:?}");
}
```

<details>
<summary>تحقق من توقعك</summary>

**يترجم بنجاح** ويطبع `قبل: len=2` ثم `بعد: [10, 20, 2]`.
بفضل **NLL** انتهى عمر `r1` عند سطر الطباعة الأول، ثم بفضل **Two-Phase Borrows** استطاع `nums.push(nums.len())` حجز `&mut nums` ثم قراءة `nums.len()` (`2`) ثم تفعيل `&mut nums` لإضافتها.

</details>

### تحقق ذاتي سريع

1. لماذا نكتب `fn parse(s: &str)` بدلًا من `fn parse(s: &String)` في معاملات القراءة؟
2. هل يُعطّل `UnsafeCell<T>` تحسين `noalias` على `&mut UnsafeCell<T>` أم على `&UnsafeCell<T>` فقط؟

<details>
<summary>تحقق من إجاباتك</summary>

1. لأن `&str` تقبل `String` (عبر `Deref Coercion`) والشرائح والنصوص الحرفية دون فرض تخصيص Heap.
2. على **`&T` فقط** (لأن `UnsafeCell` يلغي `Freeze`)؛ أما `&mut T` فيحتفظ بـ `noalias` متى كان `T: Unpin`.

</details>

## تحدي

اكتب دالة `trim_bearer(s: &str) -> &str` تعيد شريحة من `s` دون البادئة `"Bearer "` إن وُجدت (باستخدام `strip_prefix("Bearer ")` مع `unwrap_or(s)`) دون أي تخصيص Heap. ثم في `main` اختبرها مع `String::from("Bearer token123")`، وتحقق عبر `assert_eq!` أن حجم الشريحة المُرجَعة يساوي ضعف حجم `&u8` (`std::mem::size_of::<&str>() == 2 * std::mem::size_of::<&u8>()`).

> **تنبيه أمني ومعياري للإنتاج (`RFC 9110`):** وفق مواصفة HTTP (**RFC 9110**)، مخطط المصادقة **`Bearer` غير حساس لحالة الأحرف (Case-Insensitive)** (مثل `"bearer "` أو `"BEARER "`)، لذا في محلّلات الإنتاج طابق البادئة بـ `eq_ignore_ascii_case("bearer ")`. والأهم أمنيًا: **لا تطبع أبدًا الرمز الخام (`token`) في سجلات الإنتاج (`Logs`)** لمنع تسريب بيانات الاعتماد؛ اكتفِ بتسجيل طوله أو حالة صحته فقط.

<details>
<summary>الحل المقترح</summary>

```rust
fn trim_bearer(s: &str) -> &str {
    s.strip_prefix("Bearer ").unwrap_or(s)
}

fn main() {
    let header = String::from("Bearer token123");
    let token = trim_bearer(&header);
    assert_eq!(token, "token123");
    assert_eq!(std::mem::size_of::<&str>(), 2 * std::mem::size_of::<&u8>());
    // في الإنتاج لا نسجّل قيمة الرمز الخام أبدًا؛ نكتفي بطوله فقط
    println!("token_len={}", token.len());
}
```

</details>

> **تطبيق عملي:** طبّق الشرائح والاستعارة في [`examples/level-01-log-scanner/`](../examples/level-01-log-scanner/)، و[`examples/level-01-borrow-lab/`](../examples/level-01-borrow-lab/) ([`parser.rs`](../examples/level-01-borrow-lab/src/parser.rs) و[`error.rs`](../examples/level-01-borrow-lab/src/error.rs))، ومختبر البدء [`exercises/ex-01-ownership/`](../exercises/ex-01-ownership/).

---

- قاعدة الاستعارة (**Aliasing XOR Mutability**): قراء متعددون (`&T`) أو كاتب واحد حصري (`&mut T`) — تمنع Use-After-Free و Data Races وتمنح LLVM ضمان **`noalias`** لـ `&mut T` متى كان `T: Unpin` (بما في ذلك `UnsafeCell`، ولا تُعطَّل إلا لـ `!Unpin`) ولـ `&T` فقط عندما يكون `T: Freeze`؛ وكسرها في `unsafe` هو UB وفق **Stacked/Tree Borrows**.
- المؤشرات العريضة (**Fat Pointers**) بحجم 16 بايت على 64-بت: `&str`/`&[u8]` (`ptr + len`) و `&dyn Trait` (`data_ptr + vtable_ptr`)، مقابل 8 بايت لـ `&u8` و 24 بايت لـ `String`/`Vec` (مع عدم ضمان ترتيب الحقول داخل `#[repr(Rust)]`).
- استخدم **Split Borrows** (`split_at_mut` وحقول `struct` المنفصلة)، و **Reborrowing** لتمرير `&mut T` دون نقلها؛ وفرّق بين ترتيب تقييم الإسناد (`RHS` قبل `LHS` في `v[0] = v.len()`) وبين **Two-Phase Borrows** الحقيقية (`v.push(v.len())` و `AddAssign` المُحمَّل).
- فضّل `&str` و `&[T]` في معاملات الدوال بدلًا من `&String` و `&Vec<T>`، ولا تسجّل الرموز السرية الخام في السجلات أبدًا.

**المصادر:** [The Rust Programming Language (Ch. 4.2–4.3)](https://doc.rust-lang.org/book/ch04-02-references-and-borrowing.html)، [The Rust Reference (Pointer Types & Behavior)](https://doc.rust-lang.org/reference/types/pointer.html)، [Brown University Rust Book](https://rust-book.cs.brown.edu/) | **السابق:** [1.3 نموذج الذاكرة والملكية](03-memory-model-and-ownership.md) | **التالي:** [1.5 مدد الصلاحية (Lifetimes)](05-lifetimes.md) | **الدليل:** [دليل المستوى](./README.md)
