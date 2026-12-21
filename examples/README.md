# مساحة عمل التطبيقات العملية (`examples/`)

مساحة عمل **Cargo Workspace** معزولة لتشغيل تمارين **المستوى 4 (Tokio)** و**المستوى 6 (`unsafe` و `GlobalAlloc` و **Miri** و `tracing`)** و**المستوى 8 (التحقق الصوري بـ `proptest` و `Kani`)** محليًا دون الحاجة لأي إعداد يدوي للحزم.

## محتوى مساحة العمل

| الحزمة | المستوى المرتبط | ما تغطيه عمليًا |
| --- | --- | --- |
| **`level-04-tokio`** | المستوى 4 (درس 4.5) | `tokio::spawn`، `spawn_blocking`، قنوات `mpsc` / `oneshot` / `watch`، الضغط العكسي (`Backpressure`)، `tokio::select!`، والإيقاف الآمن (`CancellationToken` و `watch`) |
| **`level-06-unsafe-miri`** | المستوى 6 (دروس 6.1–6.5) | تهيئة `MaybeUninit`، التخصيص اليدوي (`ptr::write` / `ptr::drop_in_place`)، الترادف و `UnsafeCell`، فحص حدود شرائح FFI تحت **Miri**، مخصّص `GlobalAlloc` معزول (`counting_allocator`)، وتتبع JSON مهيكَل بـ `tracing` مع حجب الأسرار (`tracing_spans`) |
| **`level-08-verification`** | المستوى 8 (درسا 8.1 و 8.2) | الاختبار الخصائصي بـ `proptest` (خصائص Roundtrip، Idempotence، الحساب الآمن من الفيضان، و Oracle على `RingBuffer`) + حزم برهان صوري محمية بـ `#[cfg(kani)]` |

## التشغيل السريع

### 1. تشغيل كل الاختبارات (الوحدة + `tokio::test` + `proptest` + اختبارات التوثيق)

من جذر المستودع:

```bash
cargo test --manifest-path examples/Cargo.toml
```

أو من داخل مجلد `examples/`:

```bash
cd examples
cargo test
```

### 2. تشغيل أمثلة المستوى 4 (Tokio) القابلة للتنفيذ

```bash
cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example tasks_and_channels
cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example select_and_shutdown
```

### 3. تشغيل أمثلة المستوى 6 (`GlobalAlloc` و `tracing`) والتحقق بـ **Miri**

```bash
# مخصّص GlobalAlloc مع عدّادات ذرّية (معزول في المثال دون التأثير على اختبارات المكتبة)
cargo run --manifest-path examples/Cargo.toml -p level-06-unsafe-miri --example counting_allocator

# التتبع المهيكَل بصيغة JSON مع حجب الأسرار عبر #[tracing::instrument(skip(...))]
cargo run --manifest-path examples/Cargo.toml -p level-06-unsafe-miri --example tracing_spans

# التحقق من خلوّ كود unsafe من السلوك غير المعرّف (UB) وتسريب الذاكرة عبر Miri
cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-06-unsafe-miri --lib
```

### 4. تشغيل التحقق الصوري بـ **Kani** على المستوى 8

حزم البرهان في `examples/level-08-verification/src/lib.rs` محمية بـ `#[cfg(kani)]`، لذلك ينجح `cargo test` العادي دون الحاجة لتثبيت Kani.

لتشغيل البراهين الصورية عبر **Kani** (يتطلب تثبيت [`kani-verifier`](https://model-checking.github.io/kani/)):

```bash
# التثبيت مرة واحدة فقط
cargo install --locked kani-verifier
cargo kani setup

# تشغيل جميع حزم #[kani::proof]
cd examples/level-08-verification
cargo kani
```

---

- شغّل `cargo test --manifest-path examples/Cargo.toml` للتحقق السريع من كل الأمثلة والاختبارات الخصائصية.
- شغّل `cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-06-unsafe-miri --lib` للتحقق من سلامة كود `unsafe` تحت Miri.
- شغّل `cargo kani` داخل `examples/level-08-verification/` للبرهان الرياضي الشامل على كل القيم الممكنة.
