# مساحة عمل المشاريع المرجعية الكاملة (`examples/`)

مساحة عمل **Cargo Workspace** مستقلة ومفحوصة آليًا تضم المشاريع والوحدات المرجعية الإنتاجية القابلة للبناء والتشغيل والاختبار المحلي للمرجع الهندسي الشامل في [`../README.md`](../README.md). يوضّح الجدول أدناه الحزم الـ 17 (المستويات 1–12 والحزمة المشتركة `token-primitives`) ونطاق كل منها وأمر التحقق المعتمد له.

> **تبحث عن تمارين غير محلولة بأسلوب Rustlings؟** تصفّح مساحة عمل مختبرات البداية ذات الاختبارات الفاشلة عمدًا (بصفر تبعيات خارجية) في [`../exercises/README.md`](../exercises/README.md).

## محتوى مساحة العمل (17 حزمة)

| الحزمة | المستوى المرتبط | ما تغطيه عمليًا | أمر التحقق لمشروع المرحلة (Milestone) |
| --- | --- | --- | --- |
| **`level-01-log-scanner`** | المستوى 1 (دروس 1.1–1.8) | حزمة ثنائية بصفر تبعيات خارجية: إحصاءات `UTF-8` (`len()` و `chars().count()` و `char_indices()`)، اقتطاع آمن بـ `is_char_boundary()`، بناء مسارات `PathBuf::join` و `Path::display()`، والتنقيح بـ `dbg!` و `assert_eq!` داخل `main()` | `cargo run --manifest-path examples/Cargo.toml -p level-01-log-scanner && cargo clippy --manifest-path examples/Cargo.toml -p level-01-log-scanner --all-targets -- -D warnings && cargo fmt --manifest-path examples/Cargo.toml -p level-01-log-scanner -- --check` |
| **`level-01-borrow-lab`** | المستوى 1 (دروس 1.3–1.8) | مختبر عملي متعدد الوحدات بصفر تبعيات خارجية (`#![forbid(unsafe_code)]`): خط أنابيب تدقيق صفري النسخ بمدد صلاحية صريحة، حجب الأسرار بـ `Cow<'a, str>`، قياسات داخلية بـ `RefCell`، تقسيم شرائح آمن، والتعافي المهيكَل من السجلات التالفة | `cargo run --locked --manifest-path examples/Cargo.toml -p level-01-borrow-lab && cargo test --locked --manifest-path examples/Cargo.toml -p level-01-borrow-lab` |
| **`level-02-auth-fsm`** | المستوى 2 (دروس 2.1–2.6) | مكتبة بصفر تبعيات خارجية (`#![forbid(unsafe_code)]`): `Newtype` (`UserId`/`TaskId`)، `Typestate` بـ `PhantomData` (`Unauthenticated` -> `Authenticated` -> `Revoked`)، سمة `TaskRepository` بأنواع مرتبطة، مكررات كسولة، `Cow<'a, str>` و `RefCell`، و `HashMap` (`Entry API`) + `BTreeMap`/`BTreeSet` مع اختبارات `compile_fail` في `rustdoc` | `cargo test --manifest-path examples/Cargo.toml -p level-02-auth-fsm` |
| **`level-03-core-lib`** | المستوى 3 (دروس 3.1–3.3) | وراثة `[workspace.dependencies]`، ميزة `serde` الإضافية (`Additive Feature`)، أخطاء المكتبة بـ `thiserror::Error`، واختبارات الوحدة والتكامل (`tests/`) والتوثيق (`rustdoc`) | `cargo test --manifest-path examples/Cargo.toml -p level-03-core-lib --all-features` |
| **`level-03-derive`** | المستوى 3 (درس 3.4) | حزمة `proc-macro = true` باستخدام `syn` و `quote` لتوليد `#[derive(TypeName)]`، وماكرو السمة `#[audit_call]`، والماكرو الدالّي `route_table!` بتشخيصات `syn::Error::new_spanned` مع اختبارات واجهة المترجم `trybuild` في `tests/ui_diagnostics.rs` | `cargo test --manifest-path examples/Cargo.toml -p level-03-derive` |
| **`level-03-cli`** | المستوى 3 (درسا 3.2 و 3.5) | واجهة `clap` (`derive`)، سلسلة سياق الأخطاء بـ `anyhow`، تصفية التدفق بـ `BufReader`/`BufWriter`، `#[derive(TypeName)]`، وإخراج تقرير JSON بـ `serde_json` | `cargo test --manifest-path examples/Cargo.toml -p level-03-cli && cargo clippy --manifest-path examples/Cargo.toml -p level-03-cli --all-targets -- -D warnings` |
| **`level-04-loom`** | المستوى 4 (درسا 4.2 و 4.3) | حزمة معزولة عن `tokio` لفحص التزامن: عدّاد خالٍ من الأقفال بحلقة `compare_exchange_weak` (`BoundedCounter`) وقناة نشر غير ذرّي عبر `UnsafeCell<Option<T>>` + `AtomicBool` (`Release`/`Acquire`) مع اختبارات `std` واختبارات فحص النماذج الشامل بـ `loom` (بما فيها اختبار `#[should_panic]` لكشف خطأ `Relaxed`) | `cargo test --locked --manifest-path examples/Cargo.toml -p level-04-loom && RUSTFLAGS="--cfg loom" cargo test --locked --release --manifest-path examples/Cargo.toml -p level-04-loom` |
| **`level-04-tokio`** | المستوى 4 (4.5–4.6؛ و4.4 في [`ex-04-atomics`](../exercises/ex-04-atomics/src/futures.rs)) | `tokio::spawn`/`spawn_blocking`، قنوات `mpsc`/`oneshot`/`broadcast`/`watch`، ضغط عكسي بـ `Semaphore`، `select!`، `CancellationToken`، ومحاكيا DST الحتميان `raft_dst` و`bft_dst` (HotStuff + `QuorumCertificate` + `EquivocationDetector`) | `cargo test --manifest-path examples/Cargo.toml -p level-04-tokio` |
| **`level-05-web-db`** | المستوى 5 (5.1–5.3ب) | موجّه `Axum` وطبقات `tower` (`web`)، أنماط REST (`rest_patterns`)، خادم/عميل `gRPC` بـ `tonic` وتأطير `gRPC-Web`/`CORS` (`grpc`/`grpc_web`)، حارس `GraphQL` و`DataLoader` (`graphql_guard`)، المصادقة ومفاتيح API (`auth`/`api_keys`)، و`libsql`/`redb` (`libsql_store`/`kv_store`) | `cargo test --manifest-path examples/Cargo.toml -p level-05-web-db` |
| **`level-06-web-security`** | المستوى 6 (6.1–6.7 بما فيها 6.1ب–6.1ج و6.5ب–6.5ج) | حزمة `#![forbid(unsafe_code)]`: المصادقة و`MFA Typestate` (`auth`)، `WebAuthn`/`ScopedToken<S>`/`RememberMe`/`RFC 9207` (`modern_auth`)، عزل `TenantScoped`/`Secret<T>`/`CSV` (`access`)، `CSRF`/`CORS`/`Fetch Metadata` (`csrf`)، الحقن/`Zip Slip`/`EXIF` (`injection`)، و`SSRF`/`GraphQL`/السباقات (`protocol`) + مثال `web_security_demo` | `cargo test --manifest-path examples/Cargo.toml -p level-06-web-security` |
| **`level-07-unsafe-miri`** | المستوى 7 (7.1–7.6) | `MaybeUninit`، الترادف و`UnsafeCell`، `PinnedSelfRef`، `TaggedPtr` بـ **Strict Provenance**، واجهة C FFI (`#[repr(C)]`/`unsafe extern "C"`/`OpaqueHandle`/`catch_unwind`) تحت **Miri** (`Tree Borrows`)، مخصّص `GlobalAlloc` (`counting_allocator`)، وتتبع `tracing` (`tracing_spans`) | `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --manifest-path examples/Cargo.toml -p level-07-unsafe-miri --lib` |
| **`level-08-performance`** | المستوى 8 (8.1–8.5) | مقارنة `AoS`/`SoA`، إعادة استخدام المخازن، `criterion` و`black_box`، `SIMD` المحمول (`wide::f32x8`) و`std::arch`، وماسحات الأقنعة البتّية 64B (SWAR/AVX2/NEON): `scanner` (`Flat Tape`)، `gigatoken`، `simdxml`، ومُحقِّق `UTF-8` المتجهي (`utf8`) | `cargo test --manifest-path examples/Cargo.toml -p level-08-performance && cargo bench --manifest-path examples/Cargo.toml -p level-08-performance -- --test` |
| **`level-09-crypto-pqc`** | المستوى 9 (9.1–9.5 + أمن الرموز) | حزمة `#![forbid(unsafe_code)]`: تأطير ثنائي صفري النسخ (`framing`)، `AES-256-GCM`/`subtle`/`zeroize` (`aead`)، `ML-KEM-768`/`ML-DSA-65`/`HKDF-SHA256` (`pqc`)، أهداف Fuzzing (`fuzz_targets`)، محلّلات `ELF64`/`PE` و`VM` (`binary_vm`)، وأمن الرموز `JWS`/`PASETO`/`PKCE` (`tokens`) | `cargo test --locked --manifest-path examples/Cargo.toml -p level-09-crypto-pqc` |
| **`level-10-nostd`** | المستوى 10 (10.1–10.4) | مكتبة `#![no_std]` بصفر تبعيات: `FixedBuf` (`fixed_buf`)، غلاف MMIO `VolatileReg` (`mmio`)، تجريد `embedded-hal` (`hal`)، `seccomp-bpf`/`Landlock` (`sandbox`)، إطار `SecureFrame` بـ `Typestate` (`frame`)، ومرشّح `XDP` لـ 802.1Q/QinQ وIPv4/IPv6 (`xdp`) | `cargo test --locked --manifest-path examples/Cargo.toml -p level-10-nostd && cargo clippy --locked --manifest-path examples/Cargo.toml -p level-10-nostd --all-targets -- -D warnings` |
| **`level-11-security`** | المستوى 11 (11.1–11.5) | حزمة `#![forbid(unsafe_code)]`: بصمات `ABI` (`abi`)، البحث ثابت الزمن وقناع Spectre v1 (`hardening`)، مصافحة `Noise_XX` بـ `snow` (`noise_transport`)، `CgroupV2::try_admit` (`cgroup`)، سياسات العزل وآلة `Artifact<State>` بـ `SLSA`/`SBOM` (`policy`)، ومحلّل `traceparent` (`telemetry`) | `cargo test --locked --manifest-path examples/Cargo.toml -p level-11-security` |
| **`level-12-verification`** | المستوى 12 (12.1–12.5) | اختبارات `proptest` + حزم **Kani** (`#[cfg(kani)]`) + مواصفات **Verus**/**Creusot** في [`formal/`](level-12-verification/formal/) + سكربت [`verify_formal.sh`](level-12-verification/verify_formal.sh) + نظام التخرج (`protocol`/`queue`/`service`/`fuzz`) ومثال `capstone_system` | `./examples/level-12-verification/verify_formal.sh` (أو `--strict`) |
| **`token-primitives`** | مشترك (المستويات 5 و 6 و 9) | مكتبة بدائيات رموز تشفيرية مشتركة تحت `#![forbid(unsafe_code)]`: ترميز `Base64url` غير المبطَّن، وسم `HMAC-SHA256`، تأطير `PAE`، تشفير `PASETO v4.local`، والتحقق من `PKCE S256` بزمن ثابت (يُعاد تصديرها من `level-09-crypto-pqc::tokens` وتفوّض إليها حزمتا المستويين 5 و 6) | `cargo test --locked --manifest-path examples/Cargo.toml -p token-primitives` |

## أوامر التحقق الشاملة لمساحة العمل

من جذر المستودع، نفّذ بوابة التحقق الموحّدة لجميع الحزم الـ 17 (أو استخدم الأمر المخصّص لكل حزمة في العمود الأخير من الجدول أعلاه):

```bash
# 1) تشغيل جميع اختبارات الوحدة والتكامل و tokio::test و proptest و rustdoc
cargo test --locked --manifest-path examples/Cargo.toml --workspace --all-features

# 2) فحص جودة الكود والتنسيق عبر جميع الأهداف
cargo clippy --locked --manifest-path examples/Cargo.toml --workspace --all-targets --all-features -- -D warnings
cargo fmt --manifest-path examples/Cargo.toml --all -- --check

# 3) تشغيل مثال تنفيذي محدّد (مثل أداة CLI أو محاكاة Raft DST أو الجلسة الهجينة PQC أو نظام التخرج)
cargo run --locked --manifest-path examples/Cargo.toml -p level-03-cli -- --help
cargo run --locked --manifest-path examples/Cargo.toml -p level-04-tokio --example raft_dst_sim
cargo run --locked --manifest-path examples/Cargo.toml -p level-09-crypto-pqc --example secure_session
cargo run --locked --manifest-path examples/Cargo.toml -p level-12-verification --example capstone_system
```

> **ملاحظة للأدوات الاختيارية:** يتطلب فحص **Miri** تثبيت سلسلة `nightly` مع مكوّن `miri` (`level-07-unsafe-miri` و`level-10-nostd`)، بينما يكشف سكربت [`verify_formal.sh`](level-12-verification/verify_formal.sh) أدوات **Kani** و**Verus** و**Creusot** تلقائيًا ويتجاوز غير المثبّت منها بأمان ما لم تمرّر `--strict`.
