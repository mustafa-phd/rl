# 7.1 المؤشرات الخام وثوابت السلامة (`*const T`/`*mut T` & Soundness)

كتلة **`unsafe`** لا تُعطّل مدقق الاستعارة؛ هي تفتح **5 قدرات فقط** لا يستطيع المترجم إثبات سلامتها وحده (أهمها تفكيك المؤشرات الخام واستدعاء دوال `unsafe`)، وتنقل مسؤولية إثبات **ثابت السلامة (Safety Invariant)** إلى المبرمج — وأي خرق يعني **سلوكًا غير معرّف (Undefined Behavior — UB)**.

## مثال عملي

```rust
// بناء تجريد آمن (Safe Abstraction) فوق unsafe: تقسيم شريحة إلى جزأين متباعدين قابلين للتعديل
fn split_at_mut_safe(slice: &mut [i32], mid: usize) -> (&mut [i32], &mut [i32]) {
    let len = slice.len();
    assert!(mid <= len, "mid خارج حدود الشريحة"); // فحص حدود إجباري قبل unsafe!

    let ptr: *mut i32 = slice.as_mut_ptr(); // إنشاء مؤشر خام آمن تمامًا (لا يحتاج unsafe)

    // SAFETY:
    // 1. `mid <= len` مُثبت بـ assert أعلاه، لذا المؤشران داخل نفس التخصيص ومحاذَيان.
    // 2. النطاقان `[0..mid)` و `[mid..len)` غير متداخلين تمامًا (لا aliasing).
    // 3. مدة صلاحية الشريحتين مربوطة بمدة `&mut [i32]` المُدخلة.
    unsafe {
        (
            std::slice::from_raw_parts_mut(ptr, mid),
            std::slice::from_raw_parts_mut(ptr.add(mid), len - mid),
        )
    }
}

fn main() {
    let mut data = [1, 2, 3, 4, 5];
    let (left, right) = split_at_mut_safe(&mut data, 2);
    left[0] = 10;
    right[0] = 30;
    println!("{data:?}");
}
```

### تفكيك صياغة Rust من المبادئ الأولى (`*const T`/`*mut T`، `ptr.add(mid)`، و `from_raw_parts_mut`)

- **`let ptr: *mut i32 = slice.as_mut_ptr();`:** `*mut T` (ومثله `*const T`) **مؤشّر خام** لا يحمل ضمانات عمر أو عدم فراغ أو محاذاة؛ إنشاء المؤشّر آمن تمامًا، أمّا تفكيكه (`*ptr`) أو بناء مراجع منه فيتطلب كتلة `unsafe`.
- **`ptr.add(mid)` و `offset` و `byte_add` و `wrapping_add` (الحساب المؤشّري وحدود التخصيص):** تُزيح `ptr.add(mid)` العنوان بمقدار `mid * size_of::<T>()` بايتات للأمام، وتقبل **`ptr.offset(count: isize)`** إزاحة موجبة أو سالبة بعناصر `T`، بينما تُزيح **`ptr.byte_add(bytes)`** بعدد خام من البايتات دون الضرب في `size_of::<T>()` — وكلها `unsafe fn` **لا تشترط تهيئة القيمة المُشار إليها**، بل تشترط فقط بقاء المؤشّر الناتج داخل نفس كائن التخصيص (أو بايتًا واحدًا بعد نهايته `one-past-the-end`) دون فيضان `isize`. أمّا **`ptr.wrapping_add(count)`** فدالة آمنة لا تُحدث UB عند الخروج عن حدود التخصيص وتلتفّ حسابيًا، لكن تفكيك مؤشّر خارج الحدود يظل UB فوريًا.
- **`std::slice::from_raw_parts_mut<'a, T>(data: *mut T, len: usize) -> &'a mut [T]`:** دالة خطرة تعيد بناء مرجع شريحة من مؤشّر خام وطول؛ لاحظ أن `'a` **غير مقيد** في التوقيع الخام، لذا تربطه دالتنا الآمنة `split_at_mut_safe` بعمر المدخل `slice: &mut [i32]` عبر Elision حتى لا يعيش الناتج بعد `data`.
- **تعليق `// SAFETY:` فوق كتلة `unsafe { ... }`:** توثيق هندسي يربط كل شرط مسبق (Precondition) مطلوب من الدوال المستدعاة داخل الكتلة بالبرهان الذي تحقق قبلها (`assert!(mid <= len)` وعدم التداخل).

> **تطبيق عملي قابل للتشغيل:** جرّب `split_at_mut_raw` واختباراتها تحت Miri في [`level-07-unsafe-miri`](../examples/level-07-unsafe-miri/src/lib.rs):
> `cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri`

### خطأ قريب (Near-Miss)

```rust
// ❌ تفكيك مؤشر خام (*const i32) خارج كتلة unsafe
fn main() {
    let x = 42;
    let p: *const i32 = &x; // إنشاء المؤشر آمن
    println!("{}", *p);     // خطأ ترجمة E0133: dereference of raw pointer is unsafe
}
```

**لماذا يفشل؟** المؤشر الخام قد يكون `null` أو معلقًا أو غير محاذى أو مشيرًا لبيانات غير مهيأة؛ لذلك يجبرك المترجم على حصر التفكيك داخل `unsafe { ... }` وتوثيق تعليق `// SAFETY:` يثبت صلاحيته.

## مقارنة: ثوابت الصلاحية (Validity) مقابل ثوابت السلامة (Safety)

| المفهوم | المعنى الدقيق | مثال |
| --- | --- | --- |
| **Validity Invariant** (ثابت الصلاحية — على مستوى اللغة) | شرط يجب أن يتحقق **في كل لحظة** للقيمة وإلا يقع **UB فوريًا** حتى لو لم تُستخدم | `bool` يجب أن يكون `0` أو `1` فقط؛ `&T`/`&mut T` غير صفري ومحاذى ويشير لقيمة صالحة |
| **Safety Invariant** (ثابت السلامة — على مستوى المكتبة) | شرط يفرضه نوع ما على حدود دواله الآمنة ويمكن كسره مؤقتًا داخل الوحدة | `str` يجب أن يكون UTF-8 صالحًا (يُحفظ داخل الوحدة ويُكسر مؤقتًا أثناء البناء ثم يُصلح) |
| **Soundness** (المتانة) | استحالة إحداث **UB** من أي كود آمن يستدعي واجهتك العامة بأي مدخلات | حذف `assert!(mid <= len)` أعلاه يجعل الدالة **Unsound** |

- **إنشاء مرجع لقيمة غير صالحة = UB فوري (`Validity Invariant`):** مجرد إنشاء **`&T`** أو **`&mut T`** يشير إلى قيمة تخرق ثابت الصلاحية — مثل `bool` بنمط بتّي `2`، أو قيمة غير مهيأة (`uninitialized`)، أو مؤشّر `null` **حتى لنوع صفري الحجم (`ZST` مثل `&()`)** — يُعدّ **سلوكًا غير معرّف فوريًا** حتى لو لم يُقرأ المرجع أبدًا؛ بخلاف المؤشّر الخام `*const T`/`*mut T` الذي لا يخرق الصلاحية ما لم يُفكّ إشارته.

- **القدرات الخمس لـ `unsafe`:** (1) تفكيك `*const T`/`*mut T`، (2) استدعاء `unsafe fn` (بما فيها دوال `extern` افتراضيًا، ما لم تُعلَن `safe fn` داخل `unsafe extern` في Rust 2024)، (3) الوصول لـ `static mut`، (4) تطبيق `unsafe trait` (مثل `Send`/`Sync`)، (5) قراءة حقول `union`؛ وفي Rust 2024 يُمنع إنشاء مراجع `&`/`&mut` لـ `static mut` افتراضيًا عبر قاعدة `static_mut_refs` (راجع [7.6 ميزات إصدار Rust 2024](06-rust-2024-edition-features.md)).

## لماذا يعمل هكذا ومتى يتوقف؟

- **قاعدة "حدود الوحدة" (Safety Boundary):** حدود `unsafe` ليست القوسين `{ ... }` فقط، بل **كامل الوحدة (`mod`)** التي ترى الحقول الخاصة. إذا كان حقل خاص داخل `struct` يُستخدم في `unsafe`، فإن أي دالة عادية داخل نفس الوحدة تعدّل ذلك الحقل تتحمل مسؤولية الحفاظ على ثابته.
- **ممنوع `std::mem::transmute` العشوائي:** استخدم البدائل الآمنة أو الأضيق مثل `u32::from_ne_bytes` و `as` و `ptr::cast` لأن `transmute` يُخفي أخطاء التخطيط والصلاحية.

## خطأ شائع

> **الخطأ:** وضع `unsafe` حول دالة آمنة تقبل مدخلات من الخارج دون التحقق منها بحجة "سأستدعيها بشكل صحيح".
> **التصحيح:** إذا كان بإمكان كود آمن إحداث UB عبر دالتك، فدالتك **Unsound** ويجب إما التحقق من الشروط داخلها (مثل `assert!`) أو تعليم الدالة نفسها كـ `unsafe fn` مع توثيق قسم `# Safety`.

## توقّع النتيجة

هل إنشاء مؤشر خام صفري `std::ptr::null::<i32>()` يحتاج إلى كتلة `unsafe`؟

```rust
fn main() {
    let p: *const i32 = std::ptr::null();
    println!("is_null={}", p.is_null());
}
```

<details>
<summary>تحقق من توقعك</summary>

**لا يحتاج `unsafe`!**
إنشاء المؤشرات الخام وفحصها (`.is_null()`, `.cast()`) آمن تمامًا؛ الخطر و `unsafe` يبدآن فقط عند **التفكيك (`*p`)** أو الحساب المؤشّري المقيّد (`.add()`).

</details>

## تحدي

اكتب دالة آمنة `get_checked(slice: &[u8], idx: usize) -> Option<u8>` تتحقق أولًا من `idx < slice.len()` ثم تستخدم `unsafe { *slice.get_unchecked(idx) }` مع تعليق `// SAFETY:` دقيق، واختبرها مع فهرس صالح وفهرس خارج الحدود.

<details>
<summary>الحل المقترح</summary>

```rust
fn get_checked(slice: &[u8], idx: usize) -> Option<u8> {
    if idx < slice.len() {
        // SAFETY: تحققنا للتو أن `idx < slice.len()`، لذا الوصول داخل الحدود المخصصة.
        Some(unsafe { *slice.get_unchecked(idx) })
    } else {
        None
    }
}

fn main() {
    let data = [10u8, 20, 30];
    assert_eq!(get_checked(&data, 1), Some(20));
    assert_eq!(get_checked(&data, 5), None);
    println!("verified");
}
```

</details>

> **مختبر بداية عملي (`Starter Lab`):** طبّق `split_at_mut_raw` (تقسيم شريحة بمؤشرات خام متباعدة وفحص حدود `mid`) من اختبارات فاشلة بصفر تبعيات في [`ex-07-unsafe-ffi/src/pointers.rs`](../exercises/ex-07-unsafe-ffi/src/pointers.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi` ثم تحقّق بـ Miri عبر `cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi`.

---

- `unsafe` يفتح 5 قدرات محددة ولا يُوقف مدقق الاستعارة؛ التوثيق الصارم بتعليق `// SAFETY:` إلزامي هندسيًا.
- فرّق بين **Validity** (خرقها = UB فوري) و **Safety** (ثابت تحميه حدود الوحدة)، وتأكد أن واجهتك العامة **Sound** لأي مدخلات آمنة.
- إنشاء المؤشرات الخام آمن؛ تفكيكها هو ما يتطلب إثبات الصلاحية والمحاذاة وعدم التداخل.

**المصادر:** [The Rustonomicon (Ch. 1–2)](https://doc.rust-lang.org/nomicon/)، Rust for Rustaceans (Ch. 9)، [The Rust Reference](https://doc.rust-lang.org/reference/) | **السابق:** [6.7 مصفوفة `OWASP` الشاملة (2020–2026) — 60 ثغرة وربطها بالدفاع المعماري في Rust](../level-06-web-and-application-security/07-owasp-2020-2026-matrix-and-rust-defenses.md) | **التالي:** [7.2 الترادف ونموذج Stacked/Tree Borrows](02-aliasing-and-stacked-borrows.md)
