# مساحة عمل المختبرات العملية التمهيدية (`examples/`)

مساحة عمل **Cargo Workspace** معزولة تضم **مختبرات عملية تمهيدية (`Starter Labs`)** مرافقة لخارطة الطريق في [`../README.md`](../README.md)، تتيح تشغيل تمارين **المستوى 1 (`level-01-log-scanner`: فحص نصوص `UTF-8` عربية وإيموجي وبناء مسارات `PathBuf` بصفر تبعيات خارجية)** و**المستوى 2 (`level-02-auth-fsm`: آلة حالة جلسة بـ `Typestate`/`Newtype` وفهرس مهام `HashMap`/`BTreeMap`/`BTreeSet` و `Cow`/`RefCell` بصفر تبعيات خارجية)** و**المستوى 3 (مساحات العمل، `thiserror`/`anyhow`، الاختبارات، الماكروز الإجرائية، و `clap`/`serde`)** و**المستوى 4 (Tokio)** و**المستوى 5 (واجهات `Axum` + `tower`، المصادقة `PKCE S256`/`OIDC`/`JWT HS256`/`PASETO v4.local` ومستخرج `Bearer`، و `libsql`/Turso، و `redb` ACID)** و**المستوى 6 (`level-06-web-security`: أمن الويب وتطبيقات OWASP بـ `#![forbid(unsafe_code)]` — `CanonicalEmail`/JWT/`Typestate` MFA، عزل `TenantScoped<T>` و `Secret<T>`، `HMAC` Double-Submit CSRF و `Fetch Metadata`، `Zip Slip`/Magic Bytes/EXIF، وحارس `SSRF`/`Open Redirect`/`GraphQL`/`Idempotency`)** و**المستوى 7 (الأداء والقياس بـ `criterion` و `SIMD` المحمول بـ `wide`)** و**المستوى 8 (`unsafe` و `GlobalAlloc` و **Miri** و `tracing`)** و**المستوى 9 (التأطير الثنائي، `AES-256-GCM`/`subtle`/`zeroize`، `ML-KEM-768`/`ML-DSA-65`/`HKDF`، `Arbitrary`، محلّلات `ELF64`/`PE` وآلة البايت كود المحصَّنة، وأمن الرموز `tokens`: `JWS HS256` و `PAE`/`PASETO v4.local` و `PKCE S256`)** و**المستوى 10 (برمجة `#![no_std]` بصفر تبعيات خارجية: `FixedBuf` و `VolatileReg` و `SecureFrame`)** و**المستوى 11 (التحصين، مصافحة `Noise_XX` بـ `snow`، وسياسات العزل و `SLSA`/`SBOM`)** و**المستوى 12 (التحقق الصوري بـ `proptest` وحزم `Kani`)**، إضافةً إلى الحزمة المشتركة **`token-primitives`** (بدائيات الرموز التشفيرية المشتركة بين المستويات 5 و 6 و 9: `Base64url` و `HMAC-SHA256` و `PAE` و `PASETO v4.local` و `PKCE S256` تحت `#![forbid(unsafe_code)]`) محليًا كنقطة انطلاق عملية تُبنى فوقها مشاريعك الواقعية وقراءاتك المعمّقة.

> **تبحث عن تمارين غير محلولة بأسلوب Rustlings؟** تصفّح مساحة عمل مختبرات البداية ذات الاختبارات الفاشلة عمدًا (بصفر تبعيات خارجية) في [`../exercises/README.md`](../exercises/README.md).

## محتوى مساحة العمل

| الحزمة | المستوى المرتبط | ما تغطيه عمليًا | أمر التحقق لمشروع المرحلة (Milestone) |
| --- | --- | --- | --- |
| **`level-01-log-scanner`** | المستوى 1 (دروس 1.1–1.8) | حزمة ثنائية بصفر تبعيات خارجية: إحصاءات `UTF-8` (`len()` و `chars().count()` و `char_indices()`)، اقتطاع آمن بـ `is_char_boundary()`، بناء مسارات `PathBuf::join` و `Path::display()`، والتنقيح بـ `dbg!` و `assert_eq!` داخل `main()` | `cargo run --manifest-path examples/Cargo.toml -p level-01-log-scanner && cargo clippy --manifest-path examples/Cargo.toml -p level-01-log-scanner --all-targets -- -D warnings && cargo fmt --manifest-path examples/Cargo.toml -p level-01-log-scanner -- --check` |
| **`level-02-auth-fsm`** | المستوى 2 (دروس 2.1–2.6) | مكتبة بصفر تبعيات خارجية (`#![forbid(unsafe_code)]`): `Newtype` (`UserId`/`TaskId`)، `Typestate` بـ `PhantomData` (`Unauthenticated` -> `Authenticated` -> `Revoked`)، سمة `TaskRepository` بأنواع مرتبطة، مكررات كسولة، `Cow<'a, str>` و `RefCell`، و `HashMap` (`Entry API`) + `BTreeMap`/`BTreeSet` مع اختبارات `compile_fail` في `rustdoc` | `cargo test --manifest-path examples/Cargo.toml -p level-02-auth-fsm` |
| **`level-03-core-lib`** | المستوى 3 (دروس 3.1–3.3) | وراثة `[workspace.dependencies]`، ميزة `serde` الإضافية (`Additive Feature`)، أخطاء المكتبة بـ `thiserror::Error`، واختبارات الوحدة والتكامل (`tests/`) والتوثيق (`rustdoc`) | `cargo test --manifest-path examples/Cargo.toml -p level-03-core-lib --all-features` |
| **`level-03-derive`** | المستوى 3 (درس 3.4) | حزمة `proc-macro = true` باستخدام `syn` و `quote` لتوليد `#[derive(TypeName)]` وقت الترجمة | `cargo test --manifest-path examples/Cargo.toml -p level-03-derive` |
| **`level-03-cli`** | المستوى 3 (درسا 3.2 و 3.5) | واجهة `clap` (`derive`)، سلسلة سياق الأخطاء بـ `anyhow`، تصفية التدفق بـ `BufReader`/`BufWriter`، `#[derive(TypeName)]`، وإخراج تقرير JSON بـ `serde_json` | `cargo test --manifest-path examples/Cargo.toml -p level-03-cli && cargo clippy --manifest-path examples/Cargo.toml -p level-03-cli --all-targets -- -D warnings` |
| **`level-04-loom`** | المستوى 4 (درسا 4.2 و 4.3) | حزمة معزولة عن `tokio` لفحص التزامن: عدّاد خالٍ من الأقفال بحلقة `compare_exchange_weak` (`BoundedCounter`) وقناة نشر غير ذرّي عبر `UnsafeCell<Option<T>>` + `AtomicBool` (`Release`/`Acquire`) مع اختبارات `std` واختبارات فحص النماذج الشامل بـ `loom` (بما فيها اختبار `#[should_panic]` لكشف خطأ `Relaxed`) | `cargo test --locked --manifest-path examples/Cargo.toml -p level-04-loom && RUSTFLAGS="--cfg loom" cargo test --locked --release --manifest-path examples/Cargo.toml -p level-04-loom` |
| **`level-04-tokio`** | المستوى 4 (درسا 4.5 و 4.6؛ وتمارين درس 4.4 في [`exercises/ex-04-atomics/src/futures.rs`](../exercises/ex-04-atomics/src/futures.rs)) | `tokio::spawn`، `spawn_blocking`، قنوات `mpsc` / `oneshot` / `broadcast` (`RecvError::Lagged`) / `watch`، الضغط العكسي (`Backpressure`) بـ `Semaphore` (`acquire_owned`)، `tokio::select!`، الإيقاف الآمن (`CancellationToken` و `watch`)، ووحدة محاكاة **Raft/DST** الحتمية (`raft_dst` بصفر تبعيات إضافية: `Clock`/`Network`/`Rng` و `BinaryHeap` وحقن الأعطال واختبارات الأمان متعددة البذور) | `cargo test --manifest-path examples/Cargo.toml -p level-04-tokio` |
| **`level-05-web-db`** | المستوى 5 (دروس 5.1–5.3) | موجّه `Axum` بحالة مشتركة `Arc` وطبقات `tower` (`TimeoutLayer` + `ConcurrencyLimitLayer` + `LoadShedLayer`) ومستخرج `FromRequestParts` للرمز الحامل (`Bearer`) على `/me` مختبَرة بـ `oneshot` (`web`)، ووحدة مصادقة حتمية (`auth` التي تعيد استخدام الحزمة المشتركة `token-primitives`: `PKCE S256`، تحقق `OIDC` لـ `state`/`nonce`/`iss`/`aud`/`exp`/`nbf`، `JWT HS256` مثبَّت الخوارزمية، `PASETO v4.local`، وقائمة إلغاء `jti`)، واستعلامات `libsql` غير المتزامنة المعلَّمة (`libsql_store`)، وتخزين `redb` ACID B-Tree بـ Rust نقي (`kv_store`) | `cargo test --manifest-path examples/Cargo.toml -p level-05-web-db` |
| **`level-06-web-security`** | المستوى 6 (دروس 6.1–6.7) | حزمة محصَّنة بـ `#![forbid(unsafe_code)]` وبلا `panic!`: تطبيع `CanonicalEmail` ومدقّق `JWT` وآلة حالة `Typestate` لـ `MFA` ومحدِّد محاولات (`auth`)، عزل `TenantScoped<T>` و `Secret<T>` وتعقيم `CSV` وسقف الصفحات (`access`)، رموز `HMAC-SHA256` Double-Submit CSRF و `Fetch Metadata` و `Origin`/`CORS` وترويسات Clickjacking (`csrf`)، قوائم سماح `ORDER BY` و `Zip Slip` و `escape_html` و `Magic Bytes` وتجريد `EXIF` (`injection`)، وحارس `SSRF` (بما فيها `169.254.169.254` و IPv4-mapped IPv6) و `Open Redirect` وميزانية `GraphQL` وحجز ذرّي متكافئ (`protocol`) مع المثال التنفيذي `web_security_demo` | `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security && cargo run --locked --manifest-path examples/Cargo.toml -p level-06-web-security --example web_security_demo` |
| **`level-07-performance`** | المستوى 7 (دروس 7.1–7.5) | مقارنة `AoS` مقابل `SoA`، إعادة استخدام المخازن بـ `String::clear`، قياس الأداء الإحصائي بـ `criterion` و `black_box`، `SIMD` المحمول على Rust المستقر عبر `wide::f32x8` مع `std::arch`، وماسحات الأقنعة البتّية بنمط SWAR و **AVX2 بكتل 64 بايت**: `scanner` (`scan_simd`) مع قناع التهريب بلا تفرّع وشريط `Flat Tape`، ومقطّع النصوص `gigatoken`، ومحلّل `simdxml` مع ملف `[profile.profiling]` | `cargo test --manifest-path examples/Cargo.toml -p level-07-performance && cargo bench --manifest-path examples/Cargo.toml -p level-07-performance -- --test` |
| **`level-08-unsafe-miri`** | المستوى 8 (دروس 8.1–8.6) | تهيئة `MaybeUninit`، التخصيص اليدوي (`ptr::write` / `ptr::drop_in_place`)، الترادف و `UnsafeCell`، مؤشر موسوم `TaggedPtr` بـ **Strict Provenance** (`addr`/`with_addr`/`map_addr`)، واجهة C ABI (`#[repr(C)]`/`unsafe extern "C"`/`CStr`/`catch_unwind`) ومساعدات سلامة FFI الخمس (`FfiStatus`/`TryFrom`، `ffi_bool_from_u8`، `ffi_bytes_from_raw`، `OpaqueHandle`، و `ffi_invoke_callback`) تحت **Miri** (`Tree Borrows` + `Strict Provenance`)، مثال حدود `libc` المعزول (`c_ffi_boundary`)، مخصّص `GlobalAlloc` معزول (`counting_allocator`)، وتتبع JSON مهيكَل بـ `tracing` مع حجب الأسرار (`tracing_spans`) | `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-08-unsafe-miri --lib && cargo run --manifest-path examples/Cargo.toml -p level-08-unsafe-miri --example c_ffi_boundary` |
| **`level-09-crypto-pqc`** | المستوى 9 (دروس 9.1–9.5 + أمن الرموز) | حزمة محصَّنة بـ `#![forbid(unsafe_code)]`: تأطير ثنائي صفري النسخ و TCP محلي (`framing`)، تشفير مصادَق `AES-256-GCM` ومقارنة ثابتة الزمن `subtle` وتصفير `ZeroizeOnDrop` (`aead`)، تغليف `ML-KEM-768` واشتقاق هجين `HKDF-SHA256` وتوقيع `ML-DSA-65` (`pqc`)، أهداف Fuzzing حتمية بـ `#[derive(Arbitrary)]` (`fuzz_targets`)، محلّلات `ELF64`/`PE` الصفرية النسخ وآلة بايت كود محدودة الوقود والمكدس (`binary_vm`)، وأمن الرموز (`tokens`: تحقق صارم لـ `JWS HS256` وترميز `PAE` وتشفير `PASETO v4.local` وتحدي `PKCE S256`) | `cargo test --locked --manifest-path examples/Cargo.toml -p level-09-crypto-pqc` |
| **`level-10-nostd`** | المستوى 10 (درسا 10.1 و 10.2 ووحدة التأطير الصفري النسخ) | مكتبة `#![no_std]` بصفر تبعيات خارجية (`#![cfg_attr(not(test), no_std)]`): مخزن ثابت السعة `FixedBuf` (`core::fmt::Write`)، غلاف MMIO `VolatileReg` (`read_volatile`/`write_volatile`)، ووحدة تأطير `SecureFrame` صفريّة النسخ بنمط `Typestate` | `cargo check --manifest-path examples/Cargo.toml -p level-10-nostd && cargo test --manifest-path examples/Cargo.toml -p level-10-nostd && cargo clippy --manifest-path examples/Cargo.toml -p level-10-nostd --all-targets -- -D warnings && cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-10-nostd --lib` |
| **`level-11-security`** | المستوى 11 (دروس 11.2–11.5) | حزمة محصَّنة بـ `#![forbid(unsafe_code)]`: مقارنة ثابتة الزمن بـ `subtle` وتصفير الأسرار بـ `#[derive(Zeroize)]` و `Zeroizing<Vec<u8>>` (`hardening`)، مصافحة `Noise_XX_25519_ChaChaPoly_SHA256` ونقل مشفّر في الذاكرة بـ `snow` (`noise_transport`)، ومدقّق سياسات عزل Linux وبصمات `SLSA`/`SBOM` (`policy`) | `cargo test --manifest-path examples/Cargo.toml -p level-11-security` |
| **`level-12-verification`** | المستوى 12 (دروس 12.1–12.5) | الاختبار الخصائصي بـ `proptest` (Roundtrip، Idempotence، الحساب الآمن، و Oracle على `RingQueue`) + حزم برهان صوري متوافقة مع **Kani** (`#[cfg(kani)]`) + نظام التخرج رباعي الوحدات (`protocol` و `queue` (`RingQueue`) و `service` و `fuzz`) مع المثال التنفيذي `capstone_system` *(بينما مقاطع `Verus` و`Creusot` في درس 12.3 مقاطع مرجعية لأدوات خارجية ولا تُنفَّذ عبر `cargo test`)* | `cargo test --manifest-path examples/Cargo.toml -p level-12-verification && cargo run --locked --manifest-path examples/Cargo.toml -p level-12-verification --example capstone_system` (أو `cargo kani`) |
| **`token-primitives`** | مشترك (المستويات 5 و 6 و 9) | مكتبة بدائيات رموز تشفيرية مشتركة تحت `#![forbid(unsafe_code)]`: ترميز `Base64url` غير المبطَّن، وسم `HMAC-SHA256`، تأطير `PAE`، تشفير `PASETO v4.local`، والتحقق من `PKCE S256` بزمن ثابت (يُعاد تصديرها من `level-09-crypto-pqc::tokens` وتفوّض إليها حزمتا المستويين 5 و 6) | `cargo test --locked --manifest-path examples/Cargo.toml -p token-primitives` |

## التشغيل السريع

### 0. تشغيل وفحص حزمة المستوى 1 (`level-01-log-scanner`) وحزمة المستوى 2 (`level-02-auth-fsm`)

تعمل حزمتا المستويين 1 و 2 بصفر تبعيات خارجية (`std` فقط) وتتحققان من الكود عبر أدوات Cargo الأساسية واختبارات `rustdoc` (`compile_fail`):

```bash
cargo run --manifest-path examples/Cargo.toml -p level-01-log-scanner
cargo clippy --manifest-path examples/Cargo.toml -p level-01-log-scanner --all-targets -- -D warnings
cargo fmt --manifest-path examples/Cargo.toml -p level-01-log-scanner -- --check

cargo test --manifest-path examples/Cargo.toml -p level-02-auth-fsm
cargo clippy --manifest-path examples/Cargo.toml -p level-02-auth-fsm --all-targets -- -D warnings
cargo fmt --manifest-path examples/Cargo.toml -p level-02-auth-fsm -- --check
```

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

### 2. تشغيل اختبارات وأداة المستوى 3 (`thiserror` و `proc-macro` و `clap`/`serde`)

```bash
# اختبارات الوحدة والتكامل والتوثيق للمكتبة (مع الميزة الإضافية serde)
cargo test --manifest-path examples/Cargo.toml -p level-03-core-lib --all-features

# اختبارات ماكرو الاشتقاق #[derive(TypeName)] وأداة سطر الأوامر
cargo test --manifest-path examples/Cargo.toml -p level-03-derive -p level-03-cli

# عرض مساعدة clap وتشغيل تصفية سجل مع تقرير JSON
cargo run --manifest-path examples/Cargo.toml -p level-03-cli -- --help
printf 'INFO ok\nERROR disk full\nERROR timeout\n' | cargo run --manifest-path examples/Cargo.toml -p level-03-cli -- --pattern ERROR --json
```

### 3. تشغيل أمثلة المستوى 4 (`loom` و `Tokio` و `Raft/DST`) القابلة للتنفيذ

```bash
# اختبارات std وفحص التداخلات الشامل بـ loom لحلقات CAS ونشر UnsafeCell (معزولة عن tokio)
cargo test --locked --manifest-path examples/Cargo.toml -p level-04-loom
RUSTFLAGS="--cfg loom" cargo test --locked --release --manifest-path examples/Cargo.toml -p level-04-loom

cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example tasks_and_channels
cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example select_and_shutdown
cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example raft_dst_sim
```

### 4. تشغيل اختبارات المستوى 5 (`Axum` + `tower` + `auth` + `libsql` + `redb`)

تعمل الاختبارات عبر `tower::ServiceExt::oneshot` (بما فيها المسار المحمي `/me` ومستخرج `FromRequestParts` للرمز الحامل `Bearer`) ووحدة `auth` الحتمية (`PKCE S256` و `OIDC` و `JWT HS256` و `PASETO v4.local` وقائمة إلغاء `jti`) وقاعدة `libsql` محلية في الذاكرة (`:memory:`) وملف `redb` مؤقت دون فتح منافذ شبكة أو خادم خارجي:

```bash
cargo test --manifest-path examples/Cargo.toml -p level-05-web-db
```

### 4ب. تشغيل اختبارات ومثال المستوى 6 (`level-06-web-security`: أمن الويب و OWASP)

```bash
# تشغيل جميع اختبارات الوحدات واختبار compile_fail لـ Typestate MFA
cargo test --manifest-path examples/Cargo.toml -p level-06-web-security

# تشغيل المثال التنفيذي الشامل لدفاعات المستوى 6
cargo run --locked --manifest-path examples/Cargo.toml -p level-06-web-security --example web_security_demo
```

### 5. قياس الأداء و SIMD والتحليل للمستوى 7 (`criterion` و `wide` و `profiling`)

```bash
# تشغيل اختبارات مطابقة النتائج بين Scalar و Auto-SIMD و wide::f32x8 وماسحات SWAR و AVX2 بكتل 64 بايت (scanner / scan_simd و gigatoken و simdxml)
cargo test --manifest-path examples/Cargo.toml -p level-07-performance

# تشغيل قياسات الأداء الإحصائية بـ criterion (AoS/SoA، إعادة استخدام المخازن، SIMD، وماسحات scanner و gigatoken و simdxml)
cargo bench --manifest-path examples/Cargo.toml -p level-07-performance

# بناء وتشغيل مثال التحليل بملف profiling (opt-level = 3 مع رموز DWARF لـ perf و flamegraph)
cargo build --manifest-path examples/Cargo.toml -p level-07-performance --examples --profile profiling
cargo run --manifest-path examples/Cargo.toml -p level-07-performance --profile profiling --example profiling_workload
```

### 6. تشغيل أمثلة المستوى 8 (`C FFI` و `TaggedPtr`/Strict Provenance و `GlobalAlloc` و `tracing`) والتحقق بـ **Miri**

```bash
# حدود C FFI (استدعاء libc::abs مع دوال Rust المصدَّرة بـ extern "C" ومساعدات FfiStatus و ffi_bool_from_u8 و ffi_bytes_from_raw و OpaqueHandle و ffi_invoke_callback)
cargo run --manifest-path examples/Cargo.toml -p level-08-unsafe-miri --example c_ffi_boundary

# مخصّص GlobalAlloc مع عدّادات ذرّية (معزول في المثال دون التأثير على اختبارات المكتبة)
cargo run --manifest-path examples/Cargo.toml -p level-08-unsafe-miri --example counting_allocator

# التتبع المهيكَل بصيغة JSON مع حجب الأسرار عبر #[tracing::instrument(skip(...))]
cargo run --manifest-path examples/Cargo.toml -p level-08-unsafe-miri --example tracing_spans

# التحقق من خلوّ كود unsafe و TaggedPtr (Strict Provenance) ودوال C ABI المصدَّرة من UB وتسريب الذاكرة عبر Miri
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-08-unsafe-miri --lib
```

### 7. تشغيل اختبارات ومثال المستوى 9 (التأطير، `AEAD`، `PQC`، `Arbitrary`، `ELF64`/`PE`/VM، و `tokens`)

تعمل جميع اختبارات الوحدة والتوثيق وأهداف التراجع الحتمية في `level-09-crypto-pqc` على **Rust المستقر** دون الحاجة إلى `libfuzzer-sys` أو Nightly:

```bash
# تشغيل كل اختبارات الوحدات (framing + aead + pqc + fuzz_targets + binary_vm + tokens) واختبار التوثيق
cargo test --locked --manifest-path examples/Cargo.toml -p level-09-crypto-pqc

# تشغيل اختبارات وحدة أمن الرموز فقط (JWS HS256 + PAE/PASETO v4.local + PKCE S256)
cargo test --locked --manifest-path examples/Cargo.toml -p level-09-crypto-pqc tokens

# تشغيل مثال الجلسة الهجينة الكامل (ML-KEM-768 + HKDF-SHA256 + AES-256-GCM + ML-DSA-65 + Framing)
cargo run --manifest-path examples/Cargo.toml -p level-09-crypto-pqc --example secure_session
```

### 8. التحقق من حزمة المستوى 10 بدون المكتبة القياسية (`level-10-nostd`)

تُبنى حزمة `level-10-nostd` بـ `#![no_std]` صارم وبصفر تبعيات خارجية أثناء `cargo check`، بينما تعمل اختبارات الوحدة والتوثيق محليًا على الجهاز المضيف عبر `cargo test` دون الحاجة لأهداف ترجمة متقاطعة:

```bash
# التحقق من خلوّ المكتبة تمامًا من استيرادات std (تفعيل #![no_std])
cargo check --manifest-path examples/Cargo.toml -p level-10-nostd

# تشغيل اختبارات الوحدة والتوثيق لوحدات FixedBuf و VolatileReg و SecureFrame
cargo test --manifest-path examples/Cargo.toml -p level-10-nostd

# فحص جودة الكود والتحذيرات عبر جميع الأهداف
cargo clippy --manifest-path examples/Cargo.toml -p level-10-nostd --all-targets -- -D warnings

# التحقق من خلوّ غلاف سجل MMIO (`VolatileReg`) من السلوك غير المعرّف (UB) عبر Miri
cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-10-nostd --lib
```

### 9. تشغيل اختبارات المستوى 11 (التحصين، `Noise_XX` بـ `snow`، وسياسات العزل و `SLSA`/`SBOM`)

تعمل جميع الاختبارات حتميًا في الذاكرة دون الحاجة لصلاحيات `root` أو وحدات HSM/TPM عتادية:

```bash
cargo test --manifest-path examples/Cargo.toml -p level-11-security
```

### 10. تشغيل نظام التخرج المتكامل (`capstone_system`) والتحقق الصوري بـ **Kani** واختبارات `proptest` على المستوى 12

تضم حزمة `examples/level-12-verification/` النواة الأساسية في `src/lib.rs` بالإضافة إلى **أربع وحدات لنظام التخرج** (`src/protocol.rs`، `src/queue.rs` (`RingQueue`)، `src/service.rs`، و `src/fuzz.rs`) والمثال التنفيذي الشامل `examples/capstone_system.rs`؛ ولأن حزم **Kani** محمية بـ `#[cfg(kani)]` ينجح `cargo test` القياسي وتشغيل `capstone_system` دون الحاجة لتثبيت Kani.

> **ملاحظة حول `Verus` و `Creusot`:** مقاطع الكود الخاصة بـ **Verus** و **Creusot** في درس 12.3 هي **مقاطع مرجعية لأدوات تحقق استنتاجي خارجية** (تحتاج سلاسل أدواتها المستقلة ولا تُنفَّذ عبر `cargo test` القياسي)، على عكس اختبارات `proptest` وحزم `#[cfg(kani)]` ونظام التخرج التي تعمل مباشرةً في `examples/level-12-verification/`.

```bash
# تشغيل اختبارات الوحدات و proptest واختبارات Oracle على RingQueue ومحرك fuzz
cargo test --manifest-path examples/Cargo.toml -p level-12-verification

# تشغيل مثال نظام التخرج المتكامل (protocol -> RingQueue -> Tokio service -> fuzz)
cargo run --locked --manifest-path examples/Cargo.toml -p level-12-verification --example capstone_system
```

لتشغيل البراهين الصورية عبر **Kani** (يتطلب تثبيت [`kani-verifier`](https://model-checking.github.io/kani/)):

```bash
# التثبيت مرة واحدة فقط
cargo install --locked kani-verifier
cargo kani setup

# تشغيل جميع حزم #[kani::proof]
cd examples/level-12-verification
cargo kani
```

---

- شغّل `cargo run --manifest-path examples/Cargo.toml -p level-01-log-scanner` و `cargo clippy --manifest-path examples/Cargo.toml -p level-01-log-scanner --all-targets -- -D warnings` للتحقق من مشروع المرحلة 1 (`UTF-8` و `PathBuf` بصفر تبعيات).
- شغّل `cargo test --manifest-path examples/Cargo.toml -p level-02-auth-fsm` للتحقق من مشروع المرحلة 2 (آلة حالة `Typestate` + `Newtype` وفهرس `HashMap`/`BTreeMap`/`BTreeSet` واختبارات `compile_fail` بصفر تبعيات).
- شغّل `cargo test --manifest-path examples/Cargo.toml --locked` للتحقق السريع من كل الأمثلة والاختبارات (المستويات 1–12).
- شغّل `cargo run --manifest-path examples/Cargo.toml -p level-03-cli -- --help` لتجربة أداة المستوى 3 (`clap` + `anyhow` + `serde_json` + `TypeName`).
- شغّل `RUSTFLAGS="--cfg loom" cargo test --locked --release --manifest-path examples/Cargo.toml -p level-04-loom` لتشغيل فحص التداخلات الشامل بـ `loom` لحلقات `compare_exchange_weak` ونشر `UnsafeCell` بـ `Release`/`Acquire`.
- شغّل `cargo test --manifest-path examples/Cargo.toml -p level-05-web-db` لتجربة موجّه `Axum` + `tower` (بما فيه `/me` بمستخرج `Bearer`) ووحدة المصادقة `auth` (`PKCE S256` و `OIDC` و `JWT HS256` و `PASETO v4.local` وإلغاء `jti`) واستعلامات `libsql` غير المتزامنة المعلَّمة ومعاملات `redb` ACID.
- شغّل `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security` و `cargo run --locked --manifest-path examples/Cargo.toml -p level-06-web-security --example web_security_demo` لتجربة دفاعات أمن الويب و OWASP (المصادقة، عزل المستأجرين، CSRF، الحقن/رفع الملفات، و SSRF/GraphQL/Idempotency).
- شغّل `cargo bench --manifest-path examples/Cargo.toml -p level-07-performance` لقياس فروق الكاش و SIMD إحصائيًا بـ `criterion`.
- شغّل `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-08-unsafe-miri --lib` و `cargo run --manifest-path examples/Cargo.toml -p level-08-unsafe-miri --example c_ffi_boundary` للتحقق من سلامة كود `unsafe` و `TaggedPtr` (**Strict Provenance**) ومساعدات سلامة C FFI (`FfiStatus` و `ffi_bool_from_u8` و `ffi_bytes_from_raw` و `OpaqueHandle` و `ffi_invoke_callback`) تحت Miri والتشغيل الفعلي.
- شغّل `cargo test --locked --manifest-path examples/Cargo.toml -p level-09-crypto-pqc` لتجربة التأطير الثنائي، `AES-256-GCM`/`subtle`/`zeroize`، `ML-KEM-768`/`ML-DSA-65`/`HKDF`، اختبارات تراجع `Arbitrary`، محلّلات `ELF64`/`PE` وآلة البايت كود المحصَّنة، ووحدة أمن الرموز (`tokens`: `JWS HS256` و `PAE`/`PASETO v4.local` و `PKCE S256`).
- شغّل `cargo check --manifest-path examples/Cargo.toml -p level-10-nostd` و `cargo test --manifest-path examples/Cargo.toml -p level-10-nostd` و `cargo clippy --manifest-path examples/Cargo.toml -p level-10-nostd --all-targets -- -D warnings` و `cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-10-nostd --lib` للتحقق من نقاء `#![no_std]` وسلامة `VolatileReg` وتشغيل اختبارات المستوى 10.
- شغّل `cargo test --manifest-path examples/Cargo.toml -p level-11-security` لتجربة المقارنة ثابتة الزمن وتصفير الأسرار ومصافحة `Noise_XX` ومدقّق سياسات العزل و `SLSA`/`SBOM`.
- شغّل `cargo run --locked --manifest-path examples/Cargo.toml -p level-12-verification --example capstone_system` لتشغيل نظام التخرج المتكامل (`protocol` + `RingQueue` + `service` + `fuzz`)، و `cargo kani` داخل `examples/level-12-verification/` للبرهان الرياضي الشامل على كل القيم الممكنة.
- شغّل `cargo test --locked --manifest-path examples/Cargo.toml -p token-primitives` للتحقق من بدائيات الرموز التشفيرية المشتركة بين المستويات 5 و 6 و 9 (`Base64url` و `HMAC-SHA256` و `PAE` و `PASETO v4.local` و `PKCE S256` تحت `#![forbid(unsafe_code)]`).
