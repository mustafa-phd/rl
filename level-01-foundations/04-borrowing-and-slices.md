# 1.4 الاستعارة (`&T`/`&mut T`) والشرائح والسلاسل

الاستعارة تمنحك وصولًا مؤقتًا لقيمة **دون نقل ملكيتها** وفق قانون واحد حاسم — **التشارك ينفي القابلية للتعديل (Aliasing XOR Mutability)**: في أي لحظة يمكنك امتلاك **أي عدد من المراجع للقراءة (`&T`)** أو **مرجع واحد حصري للتعديل (`&mut T`)** — وليس الاثنين معًا؛ وهذا القانون لا يمنع ثغرات الذاكرة فحسب، بل يمنح المترجم ضمان **`noalias`** لتوليد شيفرة آلية فائقة السرعة.

في هذا الدرس نغوص في الميكانيكا الداخلية للاستعارة والشرائح: **تخطيط المؤشرات العريضة ذات الـ 16 بايت (Fat Pointers)** لـ `&str` و `&[u8]` مقابل 8 بايت لـ `&u8`، **إعادة الاستعارة (Reborrowing)** لـ `&mut T` دون نقلها، **الاستعارات ثنائية الطور (Two-Phase Borrows)** التي تجعل `v.push(v.len())` يترجم بسلام، و**حدس تحسين `noalias`** في LLVM.

## مثال عملي

```rust
fn first_word(text: &str) -> &str {      // تقبل &str (شريحة نصية) — تعمل مع String و &str
    for (i, &byte) in text.as_bytes().iter().enumerate() {
        if byte == b' ' {
            return &text[..i];           // شريحة بدون نسخ (Zero-copy)
        }
    }
    text
}

fn push_byte(buf: &mut Vec<u8>, b: u8) { // استعارة حصرية للتعديل
    buf.push(b);
}

fn main() {
    let title = String::from("Rust Systems");
    let r1 = &title;                     // ✅ عدة مراجع قراءة معًا
    let r2 = &title;
    println!("الأولى: {} | الطول: {}", first_word(r1), r2.len());
    // آخر استخدام لـ r1 و r2 انتهى هنا (Non-Lexical Lifetimes - NLL)

    let mut packet = vec![0x01, 0x02];
    let pkt_ref: &mut Vec<u8> = &mut packet;
    push_byte(pkt_ref, 0x03);            // ✅ إعادة استعارة ضمنية (&mut *pkt_ref): لا تنقل pkt_ref
    pkt_ref.push(0x04);                  // ✅ pkt_ref ما زال صالحًا بعد انتهاء الاستدعاء

    let header: &[u8] = &packet[..2];    // شريحة بايتات (Fat Pointer: ptr + len)
    println!("header={header:?}, packet={packet:?}");
}
```

### تفكيك صياغة Rust من المبادئ الأولى (`&str`، `&mut Vec<u8>`، `&text[..i]`، و `&*r`)

- **`fn first_word(text: &str) -> &str`:** استلام `&str` بدل `&String` يقبل كليهما عبر **تطويع `Deref` (`Deref Coercion`)**؛ و `&text[..i]` ينشئ شريحة `(ptr, i)` تشير مباشرةً إلى نفس بايتات `text` دون تخصيص Heap.
- **`fn push_byte(buf: &mut Vec<u8>, b: u8)`:** العلامة `&mut` تعني استعارة حصرية قابلة للتعديل؛ وعند تمرير `pkt_ref` إليها، يدرج المترجم **إعادة استعارة (`&mut *pkt_ref`)** تلقائيًا حتى لا يُنقل `pkt_ref` نفسه.
- **`&packet[..2]` و `b' '`:** النطاق `..2` يعني `0..2` (أول بايتين فقط) ويرجع شريحة `&[u8]`؛ والحرف الحرفي البايتي `b' '` نوعه `u8` (قيمة ASCII للفراغ `0x20`) لا `char`.
- **`let ro: &Vec<usize> = &*r;`:** يفكّ `*r` المرجع الحصري `&mut Vec<usize>` ثم يأخذ `&` مرجع قراءة مؤقتًا منه، فيُجمّد `r` حتى آخر استخدام لـ `ro` ثم يعود للتعديل بأمان.

> **مختبر بداية عملي (`Starter Lab`):** طبّق `split_key_value` (تحليل صفري النسخ لشرائح `&str`) و `append_without_cloning` (استعارة `&mut String` دون نسخ) في [`ex-01-ownership`](../exercises/ex-01-ownership/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership`.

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

## تخطيط الذاكرة: المؤشر النحيف (8 بايت) مقابل المؤشر العريض (16 بايت)

على المعماريات ذات 64-بت، يختلف حجم المرجع حسب ما إذا كان حجم الهدف معلومًا وقت الترجمة أم ديناميكيًا وقت التشغيل:

| النوع | الحجم على Stack (64-بت) | البنية الداخلية | الملكية ومتى تستخدمه؟ |
| --- | --- | --- | --- |
| **`&u8` / `&[u8; 4]`** | **8 بايت** (Thin Pointer) | `(ptr)` فقط | استعارة لنوع حجمه معلوم وقت الترجمة |
| **`&str`** | **16 بايت** (Fat Pointer) | `(ptr, len)` | شريحة مستعارة لـ UTF-8 صالح — **الأفضل لمعاملات الدوال النصية** |
| **`&[u8]`** | **16 بايت** (Fat Pointer) | `(ptr, len)` | شريحة مستعارة لبايتات خام — البروتوكولات والملفات والبيانات الثنائية |
| **`String` / `Vec<u8>`** | **24 بايت** (Owned Header) | `(ptr, len, cap)` | يملك مخزن Heap القابل للنمو — للتخزين القابل للتعديل أو داخل بنية بيانات |

```rust
use std::mem::size_of;

fn main() {
    let thin = size_of::<&u8>();       // 8 بايت على 64-بت: عنوان واحد فقط (ptr)
    let str_slice = size_of::<&str>(); // 16 بايت على 64-بت: (ptr + len)
    let byte_slice = size_of::<&[u8]>(); // 16 بايت على 64-بت: (ptr + len)
    let owned = size_of::<String>();   // 24 بايت على 64-بت: (ptr + len + cap)

    // الشرائح دائمًا ضعف حجم المؤشر النحيف، والمالك ثلاثة أضعافه
    assert_eq!(str_slice, 2 * thin);
    assert_eq!(byte_slice, 2 * thin);
    assert_eq!(owned, 3 * thin);
    println!("&u8={thin}B, &str={str_slice}B, &[u8]={byte_slice}B, String={owned}B");
}
```

## إعادة الاستعارة (Reborrowing) والاستعارات ثنائية الطور (Two-Phase Borrows)

1. **إعادة الاستعارة (`Reborrowing`):** المرجع الحصري `&mut T` **لا يطبّق `Copy`** (لأن نسختين نشطتين من `&mut T` تكسران الحصرية). فلماذا لم ينتقل `pkt_ref` عند تمريره إلى `push_byte(pkt_ref, 0x03)`؟ لأن المترجم يدرج تلقائيًا **إعادة استعارة** (`&mut *pkt_ref` أو `&*pkt_ref` للقراءة): يُجمّد `pkt_ref` مؤقتًا طوال عمر الاستعارة الفرعية، ثم يعيد تنشيطه فور انتهائها دون نقل ملكية المرجع نفسه.
2. **الاستعارات ثنائية الطور (`Two-Phase Borrows`):** فكّر في السطر `v.push(v.len());` — ظاهريًا يبدو كأنه يأخذ `&mut v` (لأجل `push`) و `&v` (لأجل `v.len()`) في آنٍ واحد! السبب في ترجمته بنجاح هو أن استدعاء الدوال العضوية يُقسّم الاستعارة الحصرية إلى طورين:
   - **طور الحجز (Reservation):** يُحجز `&mut v` فقط دون منعه للقراءة، فتُقيَّم معاملات الدالة (`v.len()`) بمرجع قراءة مؤقت `&v` بسلام.
   - **طور التفعيل (Activation):** فور انتهاء تقييم المعاملات وزوال `&v`، يصبح `&mut v` حصريًا ونشطًا لحظة تنفيذ `push`.
   - **حدّ القاعدة:** تنطبق فقط على الاستدعاءات الضمنية للمستقبِل (`v.push(v.len())`)؛ أما كتابتها يدويًا على سطرين منفصلين (`let r = &mut v; let n = v.len(); r.push(n);`) فستفشل بخطأ `E0502`.

```rust
fn read_len(v: &[usize]) -> usize {
    v.len()
}

fn main() {
    let mut v = vec![10usize, 20];

    // 1) Two-Phase Borrow: حجز &mut v ثم قراءة v.len() ثم تفعيل &mut v لـ push
    v.push(v.len()); // يضيف 2 → [10, 20, 2]

    // 2) Reborrowing صريح: إعادة استعارة &mut كـ & مؤقتًا ثم العودة للتعديل
    let r = &mut v;
    let ro: &Vec<usize> = &*r; // إعادة استعارة للقراءة؛ r مُجمّد حتى آخر استخدام لـ ro
    let current = read_len(ro);
    r.push(current);           // ✅ انتهى عمر ro → عاد r نشطًا للتعديل

    assert_eq!(v, [10, 20, 2, 3]);
    println!("v={v:?}");
}
```

## لماذا التشارك ينفي التعديل؟ حدس تحسين `noalias` في المترجم

قاعدة الاستعارة في Rust (**Aliasing XOR Mutability**) ليست قيدًا أمنيًا فقط؛ هي أيضًا **معلومة تحسين ذهبية لـ LLVM**:

- عندما تستقبل دالة `(src: &[u32], dst: &mut [u32])`، يُثبت مدقق الاستعارة رياضيًا أن **`dst` يستحيل أن يتداخل في الذاكرة مع `src`** أو مع أي مرجع حي آخر.
- ينقل مترجم `rustc` هذا الإثبات إلى LLVM عبر سمة **`noalias`** على مراجع `&mut T`.
- **النتيجة العتادية:** يثق المعالج والمترجم أن الكتابة في `dst[i]` لن تغيّر قيمة `src[j]` أبدًا؛ فيحتفظ بالقيم المقروءة داخل **مسجّلات المعالج (Registers)**، ويرفع القراءات الثابتة خارج الحلقات (**Loop-Invariant Code Motion**)، ويطبّق **التوجيه التلقائي (Auto-Vectorization)** — وهي تحسينات يعجز عنها مترجم C/C++ افتراضيًا لاحتمال تداخل المؤشرات ما لم يغامر المبرمج بـ `restrict` يدويًا دون فحص أمان.

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا لا يُسمح بالفهرسة `s[0]` على `String`؟** لأن نصوص Rust مرمّزة بـ **UTF-8** متغير الطول (الحرف العربي يأخذ بايتين)، فالبايت `0` قد يقطع حرفًا من منتصفه. استخدم `.chars()` للحروف أو `.bytes()` للبايتات.
- **عمر الاستعارة (NLL):** تنتهي الاستعارة عند **آخر استخدام فعلي لها** وليس عند نهاية القوس `}`، لذا يمكنك أخذ `&mut` مباشرةً بعد انتهاء قراءة `&`.

## خطأ شائع

> **الخطأ:** كتابة `fn parse(s: &String)` في توقيع الدوال بدلًا من `fn parse(s: &str)`، أو الظن بأن `v.push(v.len())` يفشل مثل `let r = &mut v; let n = v.len(); r.push(n);`.
> **التصحيح:** استخدم دائمًا `&str` (و `&[T]` بدل `&Vec<T>`) في معاملات القراءة؛ فهي تقبل `String` و `Vec<T>` تلقائيًا وتقبل الشرائح والنصوص الثابتة دون تخصيص. وتذكّر أن `v.push(v.len())` يترجم بنجاح بفضل **Two-Phase Borrows**.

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

## تحدي

اكتب دالة `trim_bearer(s: &str) -> &str` تعيد شريحة من `s` دون البادئة `"Bearer "` إن وُجدت (باستخدام `strip_prefix("Bearer ")` مع `unwrap_or(s)`) دون أي تخصيص Heap. ثم في `main` اختبرها مع `String::from("Bearer token123")`، وتحقق عبر `assert_eq!` أن حجم الشريحة المُرجَعة يساوي ضعف حجم `&u8` (`std::mem::size_of::<&str>() == 2 * std::mem::size_of::<&u8>()`).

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
    println!("token={token}");
}
```

</details>

---

- قاعدة الاستعارة (**Aliasing XOR Mutability**): قراء متعددون (`&T`) أو كاتب واحد حصري (`&mut T`) — تمنع Use-After-Free و Data Races وتمنح LLVM ضمان **`noalias`**.
- الشرائح (`&str`, `&[u8]`) هي **مؤشرات عريضة (Fat Pointers)** بحجم 16 بايت على 64-بت (`ptr + len`) بلا نسخ بيانات، مقابل 8 بايت للمؤشر النحيف (`&u8`) و 24 بايت لـ `String`/`Vec`.
- **Reborrowing** يتيح تمرير `&mut T` مؤقتًا دون نقلها، و **Two-Phase Borrows** تجعل أنماطًا مثل `v.push(v.len())` تترجم بسلام.
- فضّل `&str` و `&[T]` في معاملات الدوال بدلًا من `&String` و `&Vec<T>`؛ وطبّق الشرائح والاستعارة عمليًا في [`examples/level-01-log-scanner/`](../examples/level-01-log-scanner/) والمشروع المتعدد الوحدات [`examples/level-01-borrow-lab/`](../examples/level-01-borrow-lab/) (تحديدًا وحدة تقسيم الشرائح [`parser.rs`](../examples/level-01-borrow-lab/src/parser.rs) والتعافي المهيكَل [`error.rs`](../examples/level-01-borrow-lab/src/error.rs)) ومختبر البدء [`exercises/ex-01-ownership/`](../exercises/ex-01-ownership/).

**المصادر:** [The Rust Programming Language (Ch. 4.2–4.3)](https://doc.rust-lang.org/book/ch04-02-references-and-borrowing.html)، [The Rust Reference (Pointer Types & Behavior)](https://doc.rust-lang.org/reference/types/pointer.html)، [Brown University Rust Book](https://rust-book.cs.brown.edu/) | **السابق:** [1.3 نموذج الذاكرة والملكية](03-memory-model-and-ownership.md) | **التالي:** [1.5 مدد الصلاحية (Lifetimes)](05-lifetimes.md)
