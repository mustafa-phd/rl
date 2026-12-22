# مساحة عمل المشاريع المرجعية الكاملة (`examples/`)

مساحة عمل **Cargo Workspace** مستقلة ومفحوصة آليًا تضم **المشاريع والوحدات المرجعية الإنتاجية** للمرجع الهندسي الشامل في [`../README.md`](../README.md)، بحيث تقابل كل مستوى شيفرات قابلة للبناء والتشغيل والاختبار المحلي: **المستوى 1 (`level-01-log-scanner` لـ `UTF-8` و`PathBuf` و`level-01-borrow-lab` للتعايش العملي مع مدقق الاستعارة و`Cow`/`RefCell` بصفر تبعيات خارجية)**، **المستوى 2 (`level-02-auth-fsm`: آلة حالة جلسة بـ `Typestate`/`Newtype` وفهرس مهام `HashMap`/`BTreeMap`/`BTreeSet` و`Cow`/`RefCell` بصفر تبعيات خارجية)**، **المستوى 3 (مساحات العمل، `thiserror`/`anyhow`، الاختبارات، الماكروز الإجرائية `#[derive(TypeName)]`/`#[audit_call]`/`route_table!` مع اختبارات واجهة المترجم `trybuild` في `tests/ui_diagnostics.rs`، و`clap`/`serde`)**، **المستوى 4 (`level-04-loom` لفحص التداخلات و`level-04-tokio` لـ Tokio و`raft_dst`/`bft_dst`)**، **المستوى 5 (واجهات `Axum` + `tower`، أنماط REST في `src/rest_patterns.rs`، خدمات `gRPC` في `src/grpc.rs` وتأطير `gRPC-Web`/`CORS` في `src/grpc_web.rs`، تحصين `GraphQL` و`DataLoader` لدرس 5.1ج في `src/graphql_guard.rs`، المصادقة `PKCE S256`/`OIDC`/`JWT HS256`/`Ed25519` `JWKS`/`PASETO v4.local` في `src/auth.rs` ومفاتيح API بالتدوير بلا توقف في `src/api_keys.rs`، و`libsql`/Turso بوضع `WAL` و`BEGIN IMMEDIATE`، و`redb` ACID)**، **المستوى 6 (`level-06-web-security`: أمن الويب وتطبيقات OWASP بـ `#![forbid(unsafe_code)]`)**، **المستوى 7 (`unsafe` و`PinnedSelfRef` و`TaggedPtr` و`GlobalAlloc` و**Miri** و`tracing`)**، **المستوى 8 (الأداء والقياس بـ `criterion` و`SIMD` المحمول بـ `wide` وماسحات SWAR وAVX2 وARM64 `NEON`/`PMULL` ومُحقِّق `utf8`)**، **المستوى 9 (التأطير الثنائي، `AES-256-GCM`/`subtle`/`zeroize`، `ML-KEM-768`/`ML-DSA-65`/`HKDF`، `Arbitrary`، محلّلات `ELF64`/`PE` وآلة البايت كود المحصَّنة، وأمن الرموز `tokens`)**، **المستوى 10 (برمجة `#![no_std]` بصفر تبعيات خارجية: `FixedBuf` و`VolatileReg` و`hal` و`sandbox` و`SecureFrame` و`xdp`)**، **المستوى 11 (بصمات `abi`، تحصين `hardening` وقناع `array_index_mask_nospec`، مصافحة `Noise_XX` بـ `snow`، ضبط موارد `cgroup`، سياسات العزل و`SLSA`/`SBOM` وآلة الحالة المختومة `Artifact<State>` بـ `deploy_verified` واختبارات `compile_fail`، ومحلّل `telemetry` لترويسة `traceparent`)**، **المستوى 12 (التحقق الصوري بـ `proptest` وحزم `Kani` ومواصفات `formal/` لـ Verus/Creusot وسكربت `verify_formal.sh` ونظام التخرج)**، إضافةً إلى الحزمة المشتركة **`token-primitives`** (بدائيات الرموز التشفيرية المشتركة بين المستويات 5 و6 و9 تحت `#![forbid(unsafe_code)]`).

> **تبحث عن تمارين غير محلولة بأسلوب Rustlings؟** تصفّح مساحة عمل مختبرات البداية ذات الاختبارات الفاشلة عمدًا (بصفر تبعيات خارجية) في [`../exercises/README.md`](../exercises/README.md).

## محتوى مساحة العمل

| الحزمة | المستوى المرتبط | ما تغطيه عمليًا | أمر التحقق لمشروع المرحلة (Milestone) |
| --- | --- | --- | --- |
| **`level-01-log-scanner`** | المستوى 1 (دروس 1.1–1.8) | حزمة ثنائية بصفر تبعيات خارجية: إحصاءات `UTF-8` (`len()` و `chars().count()` و `char_indices()`)، اقتطاع آمن بـ `is_char_boundary()`، بناء مسارات `PathBuf::join` و `Path::display()`، والتنقيح بـ `dbg!` و `assert_eq!` داخل `main()` | `cargo run --manifest-path examples/Cargo.toml -p level-01-log-scanner && cargo clippy --manifest-path examples/Cargo.toml -p level-01-log-scanner --all-targets -- -D warnings && cargo fmt --manifest-path examples/Cargo.toml -p level-01-log-scanner -- --check` |
| **`level-01-borrow-lab`** | المستوى 1 (دروس 1.3–1.8) | مختبر عملي متعدد الوحدات بصفر تبعيات خارجية (`#![forbid(unsafe_code)]`): خط أنابيب تدقيق صفري النسخ بمدد صلاحية صريحة، حجب الأسرار بـ `Cow<'a, str>`، قياسات داخلية بـ `RefCell`، تقسيم شرائح آمن، والتعافي المهيكَل من السجلات التالفة | `cargo run --locked --manifest-path examples/Cargo.toml -p level-01-borrow-lab && cargo test --locked --manifest-path examples/Cargo.toml -p level-01-borrow-lab` |
| **`level-02-auth-fsm`** | المستوى 2 (دروس 2.1–2.6) | مكتبة بصفر تبعيات خارجية (`#![forbid(unsafe_code)]`): `Newtype` (`UserId`/`TaskId`)، `Typestate` بـ `PhantomData` (`Unauthenticated` -> `Authenticated` -> `Revoked`)، سمة `TaskRepository` بأنواع مرتبطة، مكررات كسولة، `Cow<'a, str>` و `RefCell`، و `HashMap` (`Entry API`) + `BTreeMap`/`BTreeSet` مع اختبارات `compile_fail` في `rustdoc` | `cargo test --manifest-path examples/Cargo.toml -p level-02-auth-fsm` |
| **`level-03-core-lib`** | المستوى 3 (دروس 3.1–3.3) | وراثة `[workspace.dependencies]`، ميزة `serde` الإضافية (`Additive Feature`)، أخطاء المكتبة بـ `thiserror::Error`، واختبارات الوحدة والتكامل (`tests/`) والتوثيق (`rustdoc`) | `cargo test --manifest-path examples/Cargo.toml -p level-03-core-lib --all-features` |
| **`level-03-derive`** | المستوى 3 (درس 3.4) | حزمة `proc-macro = true` باستخدام `syn` و `quote` لتوليد `#[derive(TypeName)]`، وماكرو السمة `#[audit_call]`، والماكرو الدالّي `route_table!` بتشخيصات `syn::Error::new_spanned` مع اختبارات واجهة المترجم `trybuild` في `tests/ui_diagnostics.rs` | `cargo test --manifest-path examples/Cargo.toml -p level-03-derive` |
| **`level-03-cli`** | المستوى 3 (درسا 3.2 و 3.5) | واجهة `clap` (`derive`)، سلسلة سياق الأخطاء بـ `anyhow`، تصفية التدفق بـ `BufReader`/`BufWriter`، `#[derive(TypeName)]`، وإخراج تقرير JSON بـ `serde_json` | `cargo test --manifest-path examples/Cargo.toml -p level-03-cli && cargo clippy --manifest-path examples/Cargo.toml -p level-03-cli --all-targets -- -D warnings` |
| **`level-04-loom`** | المستوى 4 (درسا 4.2 و 4.3) | حزمة معزولة عن `tokio` لفحص التزامن: عدّاد خالٍ من الأقفال بحلقة `compare_exchange_weak` (`BoundedCounter`) وقناة نشر غير ذرّي عبر `UnsafeCell<Option<T>>` + `AtomicBool` (`Release`/`Acquire`) مع اختبارات `std` واختبارات فحص النماذج الشامل بـ `loom` (بما فيها اختبار `#[should_panic]` لكشف خطأ `Relaxed`) | `cargo test --locked --manifest-path examples/Cargo.toml -p level-04-loom && RUSTFLAGS="--cfg loom" cargo test --locked --release --manifest-path examples/Cargo.toml -p level-04-loom` |
| **`level-04-tokio`** | المستوى 4 (درسا 4.5 و 4.6؛ وتمارين درس 4.4 في [`exercises/ex-04-atomics/src/futures.rs`](../exercises/ex-04-atomics/src/futures.rs)) | `tokio::spawn`، `spawn_blocking`، قنوات `mpsc` / `oneshot` / `broadcast` (`RecvError::Lagged`) / `watch`، الضغط العكسي (`Backpressure`) بـ `Semaphore` (`acquire_owned`)، `tokio::select!`، الإيقاف الآمن (`CancellationToken` و `watch`)، ووحدتا محاكاة **Raft/BFT DST** الحتميتان بصفر تبعيات إضافية: `raft_dst` (`Clock`/`Network`/`Rng` و `BinaryHeap` وحقن الأعطال واختبارات الأمان متعددة البذور) و `bft_dst` (إجماع بيزنطي بأسلوب HotStuff ذو المرحلتين مع شهادات النصاب `QuorumCertificate` وكاشف الازدواجية `EquivocationDetector`) | `cargo test --manifest-path examples/Cargo.toml -p level-04-tokio` |
| **`level-05-web-db`** | المستوى 5 (دروس 5.1–5.3) | موجّه `Axum` بحالة مشتركة `Arc` وطبقات `tower` (`src/web.rs`)، وأنماط REST الإنتاجية (`Idempotency-Key` و`ETag`/`If-Match` و`KeysetCursor` في `src/rest_patterns.rs`)، وخادم وعميل `gRPC` بـ `tonic` + `ProstCodec` و`GrpcStatusErrorLayer` (`src/grpc.rs`) وتأطير `gRPC-Web`/`CORS` (`src/grpc_web.rs`)، وحارس `GraphQL` ومحمّل الدفعات `DataLoader` (`src/graphql_guard.rs`)، ووحدة مصادقة حتمية (`src/auth.rs` عبر `token-primitives`) ومعمارية مفاتيح API والتدوير بلا توقف (`src/api_keys.rs`)، واستعلامات `libsql` (`src/libsql_store.rs`)، وتخزين `redb` ACID (`src/kv_store.rs`) | `cargo test --manifest-path examples/Cargo.toml -p level-05-web-db` |
| **`level-06-web-security`** | المستوى 6 (دروس 6.1–6.7) | حزمة محصَّنة بـ `#![forbid(unsafe_code)]` وبلا `panic!`: تطبيع `CanonicalEmail` ومدقّق `JWT` وآلة حالة `Typestate` لـ `MFA` ومحدِّد محاولات (`auth`)، عزل `TenantScoped<T>` و `Secret<T>` وتعقيم `CSV` وسقف الصفحات (`access`)، رموز `HMAC-SHA256` Double-Submit CSRF و `Fetch Metadata` و `Origin`/`CORS` وترويسات Clickjacking (`csrf`)، قوائم سماح `ORDER BY` و `Zip Slip` و `escape_html` و `Magic Bytes` وتجريد `EXIF` (`injection`)، وحارس `SSRF` (بما فيها `169.254.169.254` و IPv4-mapped IPv6) و `Open Redirect` وميزانية `GraphQL` وحجز ذرّي متكافئ (`protocol`) مع المثال التنفيذي `web_security_demo` | `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security && cargo run --locked --manifest-path examples/Cargo.toml -p level-06-web-security --example web_security_demo` |
| **`level-07-unsafe-miri`** | المستوى 7 (دروس 7.1–7.6) | تهيئة `MaybeUninit`، التخصيص اليدوي (`ptr::write` / `ptr::drop_in_place`)، الترادف و `UnsafeCell`، هيكل ذاتي الإشارة مثبَّت `PinnedSelfRef`، مؤشر موسوم `TaggedPtr` بـ **Strict Provenance** (`addr`/`with_addr`/`map_addr`)، واجهة C ABI (`#[repr(C)]`/`unsafe extern "C"`/`CStr`/`catch_unwind`) ومساعدات سلامة FFI الخمس (`FfiStatus`/`TryFrom`، `ffi_bool_from_u8`، `ffi_bytes_from_raw`، `OpaqueHandle`، و `ffi_invoke_callback`) تحت **Miri** (`Tree Borrows` + `Strict Provenance`)، مثال حدود `libc` المعزول (`c_ffi_boundary`)، مخصّص `GlobalAlloc` معزول (`counting_allocator`)، وتتبع JSON مهيكَل بـ `tracing` مع حجب الأسرار (`tracing_spans`) | `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --lib && cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example c_ffi_boundary` |
| **`level-08-performance`** | المستوى 8 (دروس 8.1–8.5) | مقارنة `AoS` مقابل `SoA`، إعادة استخدام المخازن بـ `String::clear`، قياس الأداء الإحصائي بـ `criterion` و `black_box`، `SIMD` المحمول على Rust المستقر عبر `wide::f32x8` مع `std::arch`، وماسحات الأقنعة البتّية بنمط SWAR و **AVX2** و **ARM64 `NEON`/`PMULL`** بكتل 64 بايت: `scanner` (`scan_simd`) مع قناع التهريب بلا تفرّع وشريط `Flat Tape`، ومقطّع النصوص `gigatoken`، ومحلّل `simdxml`، ومُحقِّق `UTF-8` المتجهي بلا تفرّع `utf8` (خوارزمية Keiser-Lemire 3-LUT) مع ملف `[profile.profiling]` | `cargo test --manifest-path examples/Cargo.toml -p level-08-performance && cargo bench --manifest-path examples/Cargo.toml -p level-08-performance -- --test` |
| **`level-09-crypto-pqc`** | المستوى 9 (دروس 9.1–9.5 + أمن الرموز) | حزمة محصَّنة بـ `#![forbid(unsafe_code)]`: تأطير ثنائي صفري النسخ و TCP محلي (`framing`)، تشفير مصادَق `AES-256-GCM` ومقارنة ثابتة الزمن `subtle` وتصفير `ZeroizeOnDrop` (`aead`)، تغليف `ML-KEM-768` واشتقاق هجين `HKDF-SHA256` وتوقيع `ML-DSA-65` (`pqc`)، أهداف Fuzzing حتمية بـ `#[derive(Arbitrary)]` (`fuzz_targets`)، محلّلات `ELF64`/`PE` الصفرية النسخ وآلة بايت كود محدودة الوقود والمكدس (`binary_vm`)، وأمن الرموز (`tokens`: تحقق صارم لـ `JWS HS256` وترميز `PAE` وتشفير `PASETO v4.local` وتحدي `PKCE S256`) | `cargo test --locked --manifest-path examples/Cargo.toml -p level-09-crypto-pqc` |
| **`level-10-nostd`** | المستوى 10 (دروس 10.1–10.4 ووحدة التأطير الصفري النسخ) | مكتبة `#![no_std]` بصفر تبعيات خارجية (`#![cfg_attr(not(test), no_std)]`): مخزن ثابت السعة `FixedBuf` (`fixed_buf`)، غلاف MMIO `VolatileReg` (`mmio`)، تجريد `embedded-hal` المحمول `TempSensor`/`pulse_reset` (`hal`)، مرشّح `seccomp-bpf` واحتواء مسارات `Landlock` (`sandbox`)، إطار `SecureFrame` صفري النسخ بـ `Typestate` مختوم (`frame`)، ومرشّح حزم `XDP` لوسوم 802.1Q/QinQ وIPv4/IPv6 (`xdp`) | `cargo check --locked --manifest-path examples/Cargo.toml -p level-10-nostd && cargo test --locked --manifest-path examples/Cargo.toml -p level-10-nostd && cargo clippy --locked --manifest-path examples/Cargo.toml -p level-10-nostd --all-targets -- -D warnings && MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --locked --manifest-path examples/Cargo.toml -p level-10-nostd` |
| **`level-11-security`** | المستوى 11 (دروس 11.1–11.5) | حزمة محصَّنة بـ `#![forbid(unsafe_code)]`: بصمات `ABI` وتصنيف الرموز و`VtableHeader` (`abi`)، البحث ثابت الزمن وقناع Spectre v1 (`array_index_mask_nospec`/`spectre_safe_get`) ومقارنة `subtle` وتصفير `zeroize` (`hardening`)، مصافحة `Noise_XX_25519_ChaChaPoly_SHA256` بـ `snow` (`noise_transport`)، ضبط موارد `CgroupV2::try_admit` بالتراجع الذرّي (`cgroup`)، مدقّق سياسات عزل Linux وبصمات `SLSA`/`SBOM` وآلة الحالة المختومة `Artifact<State>` (`Unverified` -> `ProvenanceVerified` و`deploy_verified` مع اختبارات `compile_fail` في `policy`)، ومحلّل W3C `traceparent` (`telemetry`) | `cargo test --locked --manifest-path examples/Cargo.toml -p level-11-security` |
| **`level-12-verification`** | المستوى 12 (دروس 12.1–12.5) | الاختبار الخصائصي بـ `proptest` (Roundtrip، Idempotence، الحساب الآمن، و Oracle على `RingQueue`) + حزم برهان صوري متوافقة مع **Kani** (`#[cfg(kani)]`) + ملفات مواصفات استنتاجية مرجعية في [`level-12-verification/formal/`](level-12-verification/formal/) (`verus_ring_buffer.rs` و `creusot_bounded_counter.rs`) + سكربت التحقق الموحّد [`verify_formal.sh`](level-12-verification/verify_formal.sh) (مع خيار `--strict`) + نظام التخرج رباعي الوحدات (`protocol` و `queue` (`RingQueue`) و `service` و `fuzz`) مع المثال التنفيذي `capstone_system` | `./examples/level-12-verification/verify_formal.sh` (أو `--strict` عند توفر Kani/Verus/Creusot) |
| **`token-primitives`** | مشترك (المستويات 5 و 6 و 9) | مكتبة بدائيات رموز تشفيرية مشتركة تحت `#![forbid(unsafe_code)]`: ترميز `Base64url` غير المبطَّن، وسم `HMAC-SHA256`، تأطير `PAE`، تشفير `PASETO v4.local`، والتحقق من `PKCE S256` بزمن ثابت (يُعاد تصديرها من `level-09-crypto-pqc::tokens` وتفوّض إليها حزمتا المستويين 5 و 6) | `cargo test --locked --manifest-path examples/Cargo.toml -p token-primitives` |

## التشغيل السريع

### 0. تشغيل وفحص حزمتَي المستوى 1 (`level-01-log-scanner` و `level-01-borrow-lab`) وحزمة المستوى 2 (`level-02-auth-fsm`)

تعمل حزم المستويين 1 و 2 بصفر تبعيات خارجية (`std` فقط) وتتحقق من الكود عبر أدوات Cargo الأساسية واختبارات `rustdoc` (`compile_fail`):

```bash
cargo run --locked --manifest-path examples/Cargo.toml -p level-01-log-scanner
cargo run --locked --manifest-path examples/Cargo.toml -p level-01-borrow-lab
cargo test --locked --manifest-path examples/Cargo.toml -p level-01-borrow-lab
cargo clippy --locked --manifest-path examples/Cargo.toml -p level-01-log-scanner -p level-01-borrow-lab --all-targets -- -D warnings
cargo fmt --manifest-path examples/Cargo.toml -p level-01-log-scanner -p level-01-borrow-lab -- --check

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

# اختبارات الماكروز الإجرائية (بما فيها اختبارات trybuild في tests/ui_diagnostics.rs) وأداة سطر الأوامر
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

### 4. تشغيل اختبارات المستوى 5 (`Axum` + REST + `gRPC`/`gRPC-Web` + `GraphQL` + `auth`/`api_keys` + `libsql` + `redb`)

تعمل الاختبارات عبر `tower::ServiceExt::oneshot` (`src/web.rs`)، وأنماط REST (`src/rest_patterns.rs`)، وخادم وعميل `gRPC` (`src/grpc.rs`) وتأطير `gRPC-Web`/`CORS` (`src/grpc_web.rs`)، وحارس `GraphQL` و`DataLoader` (`src/graphql_guard.rs`)، ووحدة `src/auth.rs` الحتمية ومفاتيح API والتدوير بلا توقف (`src/api_keys.rs`)، وقاعدة `libsql` محلية في الذاكرة (`:memory:`) أو على القرص بوضع `WAL` و `BEGIN IMMEDIATE` في `src/libsql_store.rs`، وملف `redb` مؤقت دون فتح منافذ شبكة خارجية:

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

### 5. تشغيل أمثلة المستوى 7 (`C FFI` و `TaggedPtr`/Strict Provenance و `GlobalAlloc` و `tracing`) والتحقق بـ **Miri**

```bash
# حدود C FFI (استدعاء libc::abs مع دوال Rust المصدَّرة بـ extern "C" ومساعدات FfiStatus و ffi_bool_from_u8 و ffi_bytes_from_raw و OpaqueHandle و ffi_invoke_callback)
cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example c_ffi_boundary

# مخصّص GlobalAlloc مع عدّادات ذرّية (معزول في المثال دون التأثير على اختبارات المكتبة)
cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example counting_allocator

# التتبع المهيكَل بصيغة JSON مع حجب الأسرار عبر #[tracing::instrument(skip(...))]
cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example tracing_spans

# التحقق من خلوّ كود unsafe و TaggedPtr (Strict Provenance) ودوال C ABI المصدَّرة من UB وتسريب الذاكرة عبر Miri
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --lib
```

### 6. قياس الأداء و SIMD والتحليل للمستوى 8 (`criterion` و `wide` و `profiling`)

```bash
# تشغيل اختبارات مطابقة النتائج بين Scalar و Auto-SIMD و wide::f32x8 وماسحات SWAR و AVX2 بكتل 64 بايت (scanner / scan_simd و gigatoken و simdxml و utf8)
cargo test --manifest-path examples/Cargo.toml -p level-08-performance

# تشغيل قياسات الأداء الإحصائية بـ criterion (AoS/SoA، إعادة استخدام المخازن، SIMD، وماسحات scanner و gigatoken و simdxml)
cargo bench --manifest-path examples/Cargo.toml -p level-08-performance

# بناء وتشغيل مثال التحليل بملف profiling (opt-level = 3 مع رموز DWARF لـ perf و flamegraph)
cargo build --manifest-path examples/Cargo.toml -p level-08-performance --examples --profile profiling
cargo run --manifest-path examples/Cargo.toml -p level-08-performance --profile profiling --example profiling_workload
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

# تشغيل اختبارات الوحدة والتوثيق لوحدات FixedBuf و VolatileReg و hal و sandbox و SecureFrame و xdp
cargo test --locked --manifest-path examples/Cargo.toml -p level-10-nostd

# فحص جودة الكود والتحذيرات عبر جميع الأهداف
cargo clippy --locked --manifest-path examples/Cargo.toml -p level-10-nostd --all-targets -- -D warnings

# التحقق من خلوّ غلاف سجل MMIO (`VolatileReg`) وبقية الوحدات من السلوك غير المعرّف (UB) عبر Miri
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --locked --manifest-path examples/Cargo.toml -p level-10-nostd
```

### 9. تشغيل اختبارات المستوى 11 (`abi`، التحصين و`array_index_mask_nospec`، `Noise_XX`، `Cgroups v2`، سياسات `SLSA`/`SBOM`، و`traceparent`)

تعمل جميع الاختبارات حتميًا في الذاكرة تحت `#![forbid(unsafe_code)]` دون الحاجة لصلاحيات `root` أو وحدات HSM/TPM عتادية:

```bash
cargo test --locked --manifest-path examples/Cargo.toml -p level-11-security
```

### 10. تشغيل نظام التخرج المتكامل (`capstone_system`) والتحقق الصوري بـ **Kani** واختبارات `proptest` على المستوى 12

تضم حزمة `examples/level-12-verification/` النواة الأساسية في `src/lib.rs` بالإضافة إلى **أربع وحدات لنظام التخرج** (`src/protocol.rs`، `src/queue.rs` (`RingQueue`)، `src/service.rs`، و `src/fuzz.rs`) والمثال التنفيذي الشامل `examples/capstone_system.rs`؛ ولأن حزم **Kani** محمية بـ `#[cfg(kani)]` ينجح `cargo test` القياسي وتشغيل `capstone_system` دون الحاجة لتثبيت Kani.

> **ملاحظة حول سكربت التحقق الموحّد (`verify_formal.sh`) و `Verus` / `Creusot`:** يشغّل السكربت [`./examples/level-12-verification/verify_formal.sh`](level-12-verification/verify_formal.sh) الطبقات الأربع بالترتيب: اختبارات `cargo test --locked` ومثال `capstone_system` دائمًا، ثم يكتشف تلقائيًا **Kani** و **Verus** (`formal/verus_ring_buffer.rs`) و **Creusot** (`formal/creusot_bounded_counter.rs`) فيتجاوز الأدوات غير المثبّتة بأمان (`SKIP`)، بينما يفرض خيار `--strict` إفشال التنفيذ إذا كانت أيّ من هذه الأدوات الاختيارية غير مثبّتة محليًا.

```bash
# تشغيل سكربت التحقق الصوري الموحّد (ينفّذ Rust/proptest/capstone دائمًا ويتجاوز الأدوات غير المثبّتة بأمان)
./examples/level-12-verification/verify_formal.sh

# الوضع الصارم: يفشل إذا غابت أي أداة برهان اختيارية (Kani / Verus / Creusot)
./examples/level-12-verification/verify_formal.sh --strict

# أو تشغيل خطوات Rust مباشرةً:
cargo test --manifest-path examples/Cargo.toml -p level-12-verification
cargo run --locked --manifest-path examples/Cargo.toml -p level-12-verification --example capstone_system
```

لتشغيل البراهين الصورية عبر **Kani** منفردةً (يتطلب تثبيت [`kani-verifier`](https://model-checking.github.io/kani/)):

```bash
# التثبيت مرة واحدة فقط
cargo install --locked kani-verifier
cargo kani setup

# تشغيل جميع حزم #[kani::proof] وعقود kani::requires/kani::ensures (مطابق لـ verify_formal.sh)
cd examples/level-12-verification
cargo kani -Z function-contracts
```

---

- شغّل `cargo run --locked --manifest-path examples/Cargo.toml -p level-01-log-scanner` و `cargo run --locked --manifest-path examples/Cargo.toml -p level-01-borrow-lab` و `cargo test --locked --manifest-path examples/Cargo.toml -p level-01-borrow-lab` للتحقق من مشروعَي المرحلة 1 (`UTF-8` و `PathBuf` ومختبر التعايش العملي مع مدقق الاستعارة بصفر تبعيات).
- شغّل `cargo test --manifest-path examples/Cargo.toml -p level-02-auth-fsm` للتحقق من مشروع المرحلة 2 (آلة حالة `Typestate` + `Newtype` وفهرس `HashMap`/`BTreeMap`/`BTreeSet` واختبارات `compile_fail` بصفر تبعيات).
- شغّل `cargo test --manifest-path examples/Cargo.toml --locked` للتحقق السريع من كل الأمثلة والاختبارات (المستويات 1–12).
- شغّل `cargo run --manifest-path examples/Cargo.toml -p level-03-cli -- --help` لتجربة أداة المستوى 3 (`clap` + `anyhow` + `serde_json` + `TypeName`).
- شغّل `RUSTFLAGS="--cfg loom" cargo test --locked --release --manifest-path examples/Cargo.toml -p level-04-loom` لتشغيل فحص التداخلات الشامل بـ `loom` لحلقات `compare_exchange_weak` ونشر `UnsafeCell` بـ `Release`/`Acquire`.
- شغّل `cargo test --manifest-path examples/Cargo.toml -p level-05-web-db` لتجربة موجّه `Axum` + `tower` (`/me` بمستخرج `Bearer` في `src/web.rs`)، وأنماط REST (`Idempotency-Key` و`ETag`/`If-Match` و`KeysetCursor` في `src/rest_patterns.rs`)، وخادم وعميل `gRPC` (`src/grpc.rs` مع `GrpcStatusErrorLayer`) وتأطير `gRPC-Web`/`CORS` (`src/grpc_web.rs`)، وحارس `GraphQL` و`DataLoader` لدرس 5.1ج (`src/graphql_guard.rs`)، ووحدة المصادقة `src/auth.rs` ومفاتيح API بالتدوير بلا توقف (`src/api_keys.rs`)، واستعلامات `libsql` المعلَّمة بوضع `WAL` و `BEGIN IMMEDIATE` (`src/libsql_store.rs`) ومعاملات `redb` ACID.
- شغّل `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security` و `cargo run --locked --manifest-path examples/Cargo.toml -p level-06-web-security --example web_security_demo` لتجربة دفاعات أمن الويب و OWASP (المصادقة، عزل المستأجرين، CSRF، الحقن/رفع الملفات، و SSRF/GraphQL/Idempotency).
- شغّل `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --lib` و `cargo run --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --example c_ffi_boundary` للتحقق من سلامة كود `unsafe` و `TaggedPtr` (**Strict Provenance**) ومساعدات سلامة C FFI (`FfiStatus` و `ffi_bool_from_u8` و `ffi_bytes_from_raw` و `OpaqueHandle` و `ffi_invoke_callback`) تحت Miri والتشغيل الفعلي.
- شغّل `cargo bench --manifest-path examples/Cargo.toml -p level-08-performance` لقياس فروق الكاش و SIMD إحصائيًا بـ `criterion`.
- شغّل `cargo test --locked --manifest-path examples/Cargo.toml -p level-09-crypto-pqc` لتجربة التأطير الثنائي، `AES-256-GCM`/`subtle`/`zeroize`، `ML-KEM-768`/`ML-DSA-65`/`HKDF`، اختبارات تراجع `Arbitrary`، محلّلات `ELF64`/`PE` وآلة البايت كود المحصَّنة، ووحدة أمن الرموز (`tokens`: `JWS HS256` و `PAE`/`PASETO v4.local` و `PKCE S256`).
- شغّل `cargo check --locked --manifest-path examples/Cargo.toml -p level-10-nostd` و `cargo test --locked --manifest-path examples/Cargo.toml -p level-10-nostd` و `cargo clippy --locked --manifest-path examples/Cargo.toml -p level-10-nostd --all-targets -- -D warnings` و `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --locked --manifest-path examples/Cargo.toml -p level-10-nostd` للتحقق من نقاء `#![no_std]` وسلامة `VolatileReg` وتشغيل اختبارات المستوى 10 (`fixed_buf` و `mmio` و `hal` و `sandbox` و `frame` و `xdp`).
- شغّل `cargo test --locked --manifest-path examples/Cargo.toml -p level-11-security` لتجربة بصمات `abi`، والمقارنة ثابتة الزمن وقناع `array_index_mask_nospec` وتصفير الأسرار، ومصافحة `Noise_XX`، وضبط موارد `CgroupV2::try_admit`، ومدقّق سياسات العزل و `SLSA`/`SBOM` وآلة الحالة المختومة `Artifact<State>` (`Unverified` -> `ProvenanceVerified` و `deploy_verified` مع اختبارات `compile_fail`)، ومحلّل W3C `traceparent`.
- شغّل `./examples/level-12-verification/verify_formal.sh` (أو مع `--strict` لاشتراط توفر Kani و Verus و Creusot) لتشغيل اختبارات المستوى 12 ونظام التخرج المتكامل (`protocol` + `RingQueue` + `service` + `fuzz`) واكتشاف أدوات التحقق الصوري تلقائيًا.
- شغّل `cargo test --locked --manifest-path examples/Cargo.toml -p token-primitives` للتحقق من بدائيات الرموز التشفيرية المشتركة بين المستويات 5 و 6 و 9 (`Base64url` و `HMAC-SHA256` و `PAE` و `PASETO v4.local` و `PKCE S256` تحت `#![forbid(unsafe_code)]`).
