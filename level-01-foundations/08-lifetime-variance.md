# 1.8 التباين والتوريث الفرعي لمدد الصلاحية (`Lifetime Subtyping & Variance`)

التوريث الفرعي (Subtyping) في Rust ينطبق على **مدد الصلاحية** فقط (`'static: 'a` أي `'static` أطول من `'a`)، ويحدّد **التباين (Variance)** متى يسمح المترجم بتمرير مرجع أطول عمرًا مكان مرجع أقصر عمرًا بأمان دون كسر سلامة الذاكرة.

## مثال عملي: التباين الطردي (`Covariant`) والعكسي (`Contravariant`)

```rust
// &'a T متباين طرديًا (Covariant) مع 'a: يمكن تقصير &'static str إلى &'a str تلقائيًا
fn print_two<'a>(a: &'a str, b: &'a str) { println!("{a} | {b}"); }

// fn(&'a str) متباين عكسيًا (Contravariant): دالة تقبل أي 'a تصلح حيث يُطلب &'static str
fn run_static(f: fn(&'static str)) { f("ثابت عالمي"); }
fn accept_any(s: &str) { println!("قبول عام: {s}"); }

fn main() {
    let global: &'static str = "Rust";
    let local = String::from("Variance");
    print_two(global, &local); // تقلّص عمر global إلى عمر local بأمان (Covariance)
    let f: fn(&'static str) = accept_any; // Contravariance في معامل الدالة
    run_static(f);
}
```

> **مختبر بداية عملي (`Starter Lab`):** طبّق `push_ref` بفصل مدة صلاحية الاستعارة المتغيرة `'b` عن مدة العناصر `'a` (`&'b mut Vec<&'a str>`) في [`ex-01-ownership`](../exercises/ex-01-ownership/src/lib.rs) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership`.

### خطأ قريب (Near-Miss)

```rust
// ❌ &'a mut T ثابت (Invariant) في T: يمنع تمرير &mut &'static str مكان &mut &'a str!
fn overwrite<'a>(slot: &mut &'a str, val: &'a str) { *slot = val; }

fn main() {
    let mut global: &'static str = "خالد";
    {
        let temp = String::from("مؤقت");
        overwrite(&mut global, &temp); // E0597: `temp` does not live long enough
    }
    println!("{global}");
}
```

**لماذا يفشل؟** لو كان `&mut T` متباينًا طرديًا في `T`، لسمح بكتابة `&temp` المؤقت داخل `global`، وعند خروج `temp` يصبح `global` مرجعًا معلقًا (Dangling Reference)! لذا جعلت Rust النوع `&'a mut T` **ثابتًا (Invariant)** في `T`.

## جدول قواعد التباين في Rust

| النوع | التباين مع `'a` | التباين مع `T` | السبب الهندسي |
| --- | --- | --- | --- |
| **`&'a T`** | **Covariant** | **Covariant** | قراءة فقط؛ تقصير عمر القراءة آمن دائمًا |
| **`&'a mut T`** | **Covariant** | **Invariant** | الكتابة عبر المرجع تمنع تغيير عمر `T` للداخل أو الخارج |
| **`fn(T) -> U`** | — | **Contravariant** في `T`، **Covariant** في `U` | دالة تقبل مدخلًا أعمّ (`&'a str`) أكثر فائدة من `&'static str` |
| **`Cell<T>` / `UnsafeCell<T>`** | — | **Invariant** | التعديل الداخلي يكافئ `&mut T` فيمنع التباين |
| **`Box<T>` / `Vec<T>`** | — | **Covariant** | ملكية حصرية بلا مشاركة متغيرة متزامنة |

## لماذا يعمل هكذا ومتى يتوقف؟

- **ما معنى `'long: 'short`؟** تعني "`'long` تعيش على الأقل بقدر `'short`"؛ لذا `'static` نوع فرعي لكل مدة صلاحية.
- **قاعدة سريعة:** كل نوع **للقراءة فقط** يكون **Covariant**؛ وكل نوع يتيح **الكتابة/التعديل** على `T` (`&mut T`، `Cell<T>`) يصبح **Invariant** في `T`.

## خطأ شائع

> **الخطأ:** كتابة `fn push<'a>(buf: &'a mut Vec<&'a str>, s: &'a str)` بمدة واحدة فتُجمّد `buf` طوال عمر `'a`!
> **التصحيح:** افصل مدة الاستعارة المتغيرة عن مدة البيانات بمدّتين: `fn push<'a, 'b>(buf: &'b mut Vec<&'a str>, s: &'a str)`.

## توقّع النتيجة

هل ينجح هذا الكود عندما يفصل المترجم تلقائيًا مدة الاستعارة المتغيرة (`&mut`) عن مدة العناصر (`'a`) عبر الاستنتاج التلقائي (Elision)؟

```rust
fn push_item<'a>(list: &mut Vec<&'a str>, item: &'a str) { list.push(item); }
fn main() {
    let mut items: Vec<&str> = Vec::new();
    let label = String::from("ok");
    push_item(&mut items, &label);
    println!("len={}", items.len());
}
```

<details><summary>تحقق من توقعك</summary>

**ينجح ويطبع `len=1`**؛ لأن المترجم يستنتج تلقائيًا مدة صلاحية مستقلة للاستعارة المتغيرة (`&mut`) فتنتهي فور انتهاء `push_item`، وتبقى `items` متاحة للقراءة بعدها مع الحفاظ على ثبات `T = &'a str`.
</details>

## تحدي

اكتب `pick_longer_lived<'a, 'b: 'a>(x: &'b str, y: &'a str) -> &'a str` تعيد `x` إذا كان طولها أكبر من `y` وإلا `y`، واختبرها في `main` مع `&'static str` و `String` محلي.

<details><summary>الحل المقترح</summary>

```rust
fn pick_longer_lived<'a, 'b: 'a>(x: &'b str, y: &'a str) -> &'a str {
    if x.len() > y.len() { x } else { y }
}
fn main() {
    let static_s: &'static str = "principal-rust";
    let local_s = String::from("hi");
    let chosen = pick_longer_lived(static_s, &local_s);
    assert_eq!(chosen, "principal-rust");
    println!("{chosen}");
}
```

</details>

---

- **`Covariant`** (`&'a T`): يسمح بتمرير مدة أطول (`'static`) مكان مدة أقصر (`'a`) لأن الوصول للقراءة فقط.
- **`Invariant`** (`&'a mut T` في `T` و `Cell<T>`): يمنع تغيير عمر `T` لحماية المراجع من التلف عند الكتابة.
- **`Contravariant`** (`fn(&'a T)`): دالة تقبل أي عمر تصحّ حيث يُطلب عمر أطول كـ `'static`.

**المصادر:** [The Rustonomicon (Subtyping and Variance)](https://doc.rust-lang.org/nomicon/subtyping.html)، [The Rust Reference (Subtyping)](https://doc.rust-lang.org/reference/subtyping.html) | **السابق:** [1.7 أدوات اليوم الأول والتنقيح](07-day-one-tooling-and-debugging.md) | **التالي:** [2.1 الهياكل، التعدادات، والأنواع الجبرية](../level-02-domain-and-abstractions/01-structs-enums-and-adts.md)
