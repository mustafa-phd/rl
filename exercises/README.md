# مختبرات البداية العملية (`exercises/`)

مساحة عمل **Cargo Workspace** بأسلوب **Rustlings** (**Rust 2024**، **`rustc 1.100.1+`**) تضمّ **(17 حزمة)**: 13 مختبرًا (6 بـ `[dependencies]` فارغ، و`ex-01-ownership` مع `strict-guards` (`ex-guard-kit`) مفعّلة افتراضيًا وقابلة للتعطيل بـ `--no-default-features` للحاويات محدودة الذاكرة، و5 بتبعيات مسار محلية، و`ex-04-atomics` مع `tokio`)، مع `ex-03-errors-and-macros/ex-03-proc-macro` و`ex-ast-core` و`ex-guard-kit` و`ex-guard-audit`.

تعتمد المختبرات في `[dev-dependencies]` فقط على `ex-guard-kit` (`proc-macro2`/`quote`/`syn`) و`rl-alloc-counter` و`rl-test-utils` و`trybuild` (في `ex-03-errors-and-macros`)، مع `loom = "0.7"` اختياريًا تحت `cfg(loom)` في `ex-04-atomics`: كل مختبر يُترجم بنظافة، وتفشل اختباراته عمدًا حتى تُصلحه بنفسك.

## كيف تعمل المختبرات؟

1. **اختر مختبرًا واحدًا** من الجدول أدناه واقرأ `src/lib.rs` و`src/milestone.rs` و`src/*.rs`.
2. **شغّل اختباراته أولًا** لترى سبب الفشل الدقيق.
3. **أصلح الدوال أو الثوابت المطلوبة** دون تعديل تأكيدات الاختبارات (`assert*!`).
4. **تحقّق من الحل** عبر `cargo test` ثم `cargo clippy` للتأكد من خلوّ الكود من التحذيرات.

### هيكل ملفات المختبرات واختبارات التكامل

- **`src/milestone.rs`:** في جميع المختبرات الـ 13 (`ex-01-ownership`، `ex-02-typestate`، `ex-03-errors-and-macros`، `ex-04-atomics`، `ex-05-web-db`، `ex-06-web-security`، `ex-07-unsafe-ffi`، `ex-08-perf-swar`، `ex-09-constant-time`، `ex-10-nostd-mmio`، `ex-11-hardening`، `ex-12-invariants`، `ex-20-network-edge`).
- **`tests/drills.rs`:** `ex-01-ownership/tests/drills.rs`، `ex-02-typestate/tests/drills.rs`، `ex-03-errors-and-macros/tests/drills.rs`، `ex-04-atomics/tests/drills.rs`، `ex-06-web-security/tests/drills.rs`، `ex-07-unsafe-ffi/tests/drills.rs`، `ex-08-perf-swar/tests/drills.rs`، `ex-09-constant-time/tests/drills.rs`، `ex-10-nostd-mmio/tests/drills.rs`، `ex-11-hardening/tests/drills.rs`، `ex-12-invariants/tests/drills.rs`، `ex-20-network-edge/tests/drills.rs`.
- **اختبارات التكامل:** `ex-03-errors-and-macros/tests/semver_boundary.rs`، `ex-03-errors-and-macros/tests/ui_diagnostics.rs`، `ex-05-web-db/tests/drill_harness.rs`، `ex-05-web-db/tests/web_forms_structural.rs`، `ex-09-constant-time/tests/tlv_differential.rs`، `ex-09-constant-time/tests/tokens_tests.rs`، `ex-10-nostd-mmio/tests/hal_tests.rs`، `ex-10-nostd-mmio/tests/xdp_tests.rs`، `ex-11-hardening/tests/hardening_structural.rs`.

#### ميزانية التخصيص وأدوات الحراسة

- **ميزانية التخصيص (L1–L6):** `ex-01-ownership/tests/allocation_budgets.rs`، `ex-02-typestate/tests/allocation_budgets.rs`، `ex-03-errors-and-macros/tests/allocation_budgets.rs`، `ex-04-atomics/tests/allocation_budgets.rs`، `ex-05-web-db/tests/allocation_budgets.rs`، `ex-06-web-security/tests/allocation_budgets.rs`.
- **ميزانية التخصيص (L7–L20):** `ex-07-unsafe-ffi/tests/allocation_budgets.rs`، `ex-08-perf-swar/tests/allocation_budgets.rs`، `ex-09-constant-time/tests/allocation_budgets.rs`، `ex-10-nostd-mmio/tests/allocation_budgets.rs`، `ex-11-hardening/tests/allocation_budgets.rs`، `ex-12-invariants/tests/allocation_budgets.rs`، `ex-20-network-edge/tests/allocation_budgets.rs`.
- **أدوات الحراسة (`ex-ast-core`):** `ex-ast-core/tests/allocation_budgets.rs`، `ex-ast-core/tests/ast_core_tests.rs`، `ex-ast-core/tests/hardening_regressions.rs`، `ex-ast-core/tests/wave11_ast_resolver.rs`، `ex-ast-core/tests/wave33a_ast_core_regressions.rs`.
- **`ex-guard-audit`:** `ex-guard-audit/tests/allocation_budgets.rs`، `ex-guard-audit/tests/ffi_audit_soundness.rs`، `ex-guard-audit/tests/guard_audit_tests.rs`، `ex-guard-audit/tests/hardening_audits.rs`، `ex-guard-audit/tests/hardening_cli_and_golf.rs`، `ex-guard-audit/tests/index_parity.rs`، `ex-guard-audit/tests/security_bypasses.rs`، `ex-guard-audit/tests/soundness_regressions.rs`، `ex-guard-audit/tests/wave11_audit_guards.rs`، `ex-guard-audit/tests/wave33a_guard_audit_regressions.rs`.
- **أدوات الحراسة (`ex-guard-kit`):** `ex-guard-kit/tests/allocation_budgets.rs`، `ex-guard-kit/tests/guard_kit_tests.rs`، `ex-guard-kit/tests/hardening_glob_shadow.rs`، `ex-guard-kit/tests/level10_cfg_alias_hardening.rs`، `ex-guard-kit/tests/level10_raw_ident_bypasses.rs`، `ex-guard-kit/tests/mmio_dedup.rs`، `ex-guard-kit/tests/wave15_ct_taint_hardening.rs`، `ex-guard-kit/tests/wave33a_sealed_typestate_default.rs`.

## أوامر التشغيل السريع

من داخل مجلد `exercises/`:

```bash
cd exercises

# تشغيل مختبر واحد (مثال: المستوى 1)
cargo test -p ex-01-ownership

# التحقق من أن جميع المختبرات تترجم بنظافة دون تشغيل الاختبارات الفاشلة عمدًا
cargo test --workspace --no-run

# تشغيل جميع الاختبارات بعد إكمال حلولك
cargo test --workspace

# فحص جودة الكود والتحذيرات
cargo clippy --workspace --all-targets -- -D warnings
```

أو مباشرة من جذر المستودع:

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership
cargo test --manifest-path exercises/Cargo.toml --workspace --no-run
```

## خريطة المختبرات

| الحزمة | المستوى | المفهوم الأساسي | المطلوب إصلاحه | أمر الاختبار |
| --- | --- | --- | --- | --- |
| **`ex-01-ownership`** | المستوى 1 | الملكية، الاستعارة، مدد الصلاحية، القصّ الصفري، المسارات الآمنة، وأنماط مدقق الاستعارة بصياغة المستوى 1 (23 اختبارًا: 4 دروس 1.1–1.4، 4 مراحل حجب، 5 `drills/`، `milestone`، و`allocation_budgets`؛ مع `strict-guards` و`--no-default-features`) | تمارين `src/lesson_drills.rs` ومراحل `src/redaction.rs` والتمارين الـ 16 في `src/lib.rs` و5 ملفات في `drills/` وتحدي `milestone::scan_log_file` | `cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership` (`--no-default-features` لـ 1GB) |
| **`ex-02-typestate`** | المستوى 2 | `ADTs`، `Typestate`/`Newtype`، التعميم و`dyn Trait`، المكررات و`Fn*` وقيود السمات العليا `HRTB`، المؤشرات الذكية، والمجموعات (24 اختبارًا: التمارين + 5 `drills/` + `milestone` + `allocation_budgets`) | `AccessEvent`/`parse_endpoint`، `Port::new`/`Connection<State>`، `Metric`/`Decoder`/`sum_dynamic_metrics`، `sum_err_payload_lens`/`apply_trimmed_local`، `AuditBuffer`/`TreeNode`، `count_frequencies`/`top_k_priorities`، 5 `drills/`، و`milestone::*` | `cargo test --manifest-path exercises/Cargo.toml -p ex-02-typestate` |
| **`ex-03-errors-and-macros`** | المستوى 3 | الرؤية، الأخطاء، احتواء الذعر، `QuotaMeter`، التدفقات، الماكروز (`ex-03-proc-macro`)، اختبار الطفرات، `trybuild`، و`SemVer` (30 اختبارًا تشمل `allocation_budgets`) | `tenant_registry`، `RetryBudgetError`، `panic_containment`، `QuotaMeter`، `extract_tagged_records`، `sum_squared!`/`header_rules!`، `src/mutation_lab.rs`، `tests/ui_diagnostics.rs`، `ReleaseVer`/`HealthProbe`، 5 `drills/`، و`milestone::validate_policy_stream` | `cargo test --manifest-path exercises/Cargo.toml -p ex-03-errors-and-macros` (`--all-features`) |
| **`ex-04-atomics`** | المستوى 4 | التزامن، الذرّيات و`loom`، Vyukov MPMC، `Future`/`Pin`، `Tokio` (`select!`/نقل `OwnedSemaphorePermit`/إغلاق رشيق)، و`RaftNode<S>` بالمحاكاة الحتمية `DST` لـ 30 بذرة (46 اختبارًا: 37 وحدة + 1 `drills/` (6 ملفات) + 1 فحص تخصيص + 7 `loom`) | `LockFreeRingQueue`، `BoundedPermitPool`، `durable_queue.rs`، `RaftNode`/`RaftStorage`، `select_frame_or_interrupt`/`BoundedBlockingExecutor`/`run_bounded_workers`، `BoundedCounter`/`OnceSignal`/`DropBarrier`، 6 `drills/`، و`milestone::*` | `cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics` (+ `cfg loom`) |
| **`ex-05-web-db`** | المستوى 5 | الويب، SQL و`db_tx`، مصادقة إثبات تبادل الرمز `PKCE`/`OIDC` ورموز الويب `JWT`/`Typestate`، ووحدات `rest_patterns`/`grpc_web`/`graphql_guard`/`api_keys`/`web_forms` (62 اختبارًا: 52 تمرينًا + `drills_compile_and_pass` لـ 4 `drills/` + 6 `milestone` + 2 `web_forms_structural` + 1 فحص تخصيص) | `parse_user_id`/`admit_request`، `PreparedQuery`/`Pool`، `db_tx`، `AuthToken<State>`، `rest_patterns`/`grpc_web`/`graphql_guard`/`api_keys`/`web_forms`، 4 `drills/`، وتحدي `milestone::HardenedGateway` | `cargo test --manifest-path exercises/Cargo.toml -p ex-05-web-db` |
| **`ex-06-web-security`** | المستوى 6 | أمن الويب ومشروع أمان التطبيقات `OWASP` (`6.1`–`6.6`، 36 اختبارًا: 30 وحدة + 1 `drills/` (4 ملفات) + 4 `milestone` + 1 تخصيص) | `auth_access` (`constant_time_eq`/`AuthSession`/`Secret`)، `policy`، `modern_auth` (`ScopedToken`/`WebAuthnVerifier`/`TotpReplayGuard`/`OAuthMixUpGuard`)، `injection_csrf` (`verify_fetch_metadata`/`validate_cors_policy`/`OrderByClause`)، `protocol_dos` (`is_safe_ssrf_ip`/`check_graphql_budget`/`canonicalize_cache_key`)، و`milestone::evaluate_gateway` | `cargo test --manifest-path exercises/Cargo.toml -p ex-06-web-security` |
| **`ex-07-unsafe-ffi`** | المستوى 7 | المؤشرات الخام، `UnsafeCell`، `#[repr(C, packed)]`، `Strict Provenance`، `PinnedSelfRef`، حدود C FFI، `MaybeUninit`، و Rust 2024 (36 اختبارًا: التمارين + 5 `drills/` + `milestone` + `allocation_budgets`) | `split_at_mut_raw`/`SharedCounter`/`PackedHeader`/`TaggedPtr`/`PinnedSelfRef`، `with_ffi_bytes`/`ffi_inspect_cstr`/`ffi_guarded_div`/`FfiStatus`/`OpaqueHandle`، `try_init_array_panic_safe`/`OwnedBox`، `AuditSpan`، قواعد `edition2024`، 5 `drills/`، و`milestone::*` | `cargo test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi` |
| **`ex-08-perf-swar`** | المستوى 8 | تخطيط الذاكرة (مصفوفة الهياكل `AoS`/هيكل المصفوفات `SoA`)، `black_box`، `Flat Tape`، `SIMD` المتجهية (`AVX2`/`NEON`)، و`SWAR`/`2-LUT` داخل سجل (31 اختبارًا: 24 وحدة + 5 `milestone` + 1 `drills/` (5 ملفات) + 1 فحص تخصيص) | `CompactRecord`/`CachePaddedSlot`/`ParticleSoa`، `format_kv_pairs_reuse`/`scan_flat_tape`، `squared_l2_distance_auto_simd`/`max_slices_i32_simd`، `delim_pair_mask_u64`/`prefix_or_u8`/`comment_span_mask_u64`/`validate_http_token_2lut`، 5 `drills/`، و`milestone::*` | `cargo test --manifest-path exercises/Cargo.toml -p ex-08-perf-swar` |
| **`ex-09-constant-time`** | المستوى 9 | التأطير الصفري، الزمن الثابت والتصفير، التشفير المقاوم للكم `PQC` (`FIPS 203/204/205`)، ترميز النوع والطول والقيمة `TLV`/`ELF64`/`VM`، وأمن الرموز (47 اختبارًا: 33 وحدة و14 تكامل، تشمل 4 `drills/` و`milestone`) | `parse_bounded_frame`، `ct_eq`/`ct_select`/`zeroize_bytes`/`SecretBuf<N>`، `build_hybrid_kdf_input`/`fips_param_sizes`، `fuzz_parse_tlv`، `parse_elf64_magic_and_class`/`Vm::exec_bounded`، `tokens`، 4 `drills/`، و`milestone::verify_gateway_packet` | `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time` |
| **`ex-10-nostd-mmio`** | المستوى 10 | `#![no_std]`، سجلات العتاد المربوطة بالذاكرة `MMIO`، `embedded-hal`، عزل `seccomp`/`Landlock`، وترشيح مسار البيانات السريع عند بطاقة الشبكة `XDP` (23 اختبارًا: 13 وحدة و10 تكامل، تشمل 5 `drills/` و`milestone` و`allocation_budgets`) | `FixedBuf<N>`/`FixedStr<N>`، `VolatileReg<T, M>`، `TempSensor`/`DriverError`/`pulse_reset`، `eval_seccomp_filter`/`LandlockRelPath`، `xdp_filter_packet`، 5 ملفات في `drills/`، وتحدي `milestone::TelemetryGate` | `cargo test --manifest-path exercises/Cargo.toml -p ex-10-nostd-mmio` |
| **`ex-11-hardening`** | المستوى 11 | الهندسة العكسية والواجهة الثنائية `ABI`، تحصين الذاكرة، النقل الآمن ووحدة الأمان العتادية `HSM`، عزل Linux، وإثبات مصدر البناء `SLSA` و`traceparent` (30 اختبارًا: 19 وحدة و11 تكامل، تشمل 5 `drills/` و`milestone` و`allocation_budgets`) | `rotl32`، `classify_rust_symbol`، `parse_vtable_header`، `verify_pinned_fingerprint`، `spectre_safe_get`، `SecretBuf`، `hsm_transport`، `CgroupV2`، `IsolationPolicy`، `Artifact::verify`، `traceparent`، 5 `drills/`، و`HardenedReleaseGate` | `cargo test --manifest-path exercises/Cargo.toml -p ex-11-hardening` |
| **`ex-12-invariants`** | المستوى 12 | الاختبار الخصائصي، الحساب المحدود، العقود، الثوابت المحروسة و`Sealed Typestate`، ونواة التخرج (17 اختبارًا تشمل 4 `drills/` و`milestone` و`allocation_budgets`) | `rle_encode`/`rle_decode`، `normalize_spaces`، `safe_midpoint`، `clamp_u32`، `binary_search_sorted`، `BoundedIndex<N>`/`PositiveBalance`/`ValidRange`، `SealedTx<S>`، `RingQueue`/`parse_frame_header`، 4 `drills/`، وتحدي `milestone` (`Ledger`/`DrainQueue`) | `cargo test --manifest-path exercises/Cargo.toml -p ex-12-invariants` |
| **`ex-20-network-edge`** | المستوى 20 | العنونة وترجمة العناوين (`CGNAT`)، التوجيه العالمي، `DNS`/`CDN`، النقل الحديث، حافة `HTTP`، التشفير والأنفاق، الثقة الصفرية، الاستدعاء البعيد والنشر، والطوابير وتخزين الكائنات (29 اختبارًا: 27 وحدة تشمل `milestone` + `drills/` + `allocation_budgets`) | `ip_link`، `routing_dns_edge`، `transport`، `http_edge`، `tls_pqc_tunnels`، `zero_trust_security`، `rpc_mqtt`، `cloud_primitives`، `milestone`، و6 تدريبات `drills/` | `cargo test --manifest-path exercises/Cargo.toml -p ex-20-network-edge` |

## كيف تعمل حراسة العقود والتدقيق (`ex-guard-kit` و`ex-guard-audit`)؟

عندما تشغّل اختبارات أي مختبر، لا يكتفي سائق الاختبار بفحص المخرجات؛ بل يتحقّق أيضًا من أن حلّك يلتزم بالبنية الهندسية المطلوبة (مثل الزمن الثابت، القراءة المتطايرة لـ MMIO، أو منع التظليل بـ `#[cfg(test)]`) دون أن يفرض تبعيات وقت تشغيل على مختبرك.

- **تحليل أحادي صفري النسخ (`ex-guard-audit` و `FilteredAstView`):** يُحلَّل كل ملف `.rs` مرة واحدة بشجرة `syn::File`، ثم تمرّ عليه نافذة قرائية `FilteredAstView` تتجاهل `#[cfg(test)]` دون استنساخ الشجرة، وتُصدِّر نطاقات `cfg_test_spans` ونتائج الفحص إلى مدقّق المسار في `scripts/verifier/`.
- **عقود تصريحية (`DrillContract`):** بدل تكرار مئات الأسطر من متجوّلات شجرة البنية النحوية `AST` اليدوية في كل مختبر (مثل `ex-09-constant-time` و `ex-10-nostd-mmio`)، تعلن اختبارات التكامل قواعدها التصريحية (كمنع التفرّع على السر، إلزام `write_volatile`/`read_volatile`، وفحص الفائض) في عقد موحّد يرفض التحايل تلقائيًا.

## أخطاء شائعة تجنّبها

- **تعديل الاختبارات بدل إصلاح الكود:** الاختبارات تمثّل المواصفة المطلوبة؛ أصلح الدوال فقط حتى تمرّ جميعها.
- **الاستسلام للـ `clone()` أو `unwrap()`:** في `ex-01-ownership` و `ex-07-unsafe-ffi` الهدف هو العمل الصفري النسخ والتعامل الآمن مع الحدود دون `panic!`.
- **إهمال ترتيب الذاكرة في `ex-04-atomics`:** استخدام `Ordering::Relaxed` بدل `Release`/`Acquire` قد يمرّ أحيانًا بالصدفة على x86 لكنه يكسر التزامن على ARM64 وتحت التحقق الصارم.

---

- هذه المساحة معزولة عمدًا عن [`examples/`](../examples/README.md) حتى تبقى اختبارات الأمثلة المحلولة ناجحة دائمًا بينما تبدأ المختبرات هنا فاشلة لتتدرّب عليها.
- **توزيع تبعيات المختبرات الـ 13:**
  - **`[dependencies]` فارغ (6 مختبرات):** ست حزم دون تبعيات وقت تشغيل.
  - **تبعية اختيارية مفعّلة افتراضيًا (مختبر واحد):** `ex-01-ownership` مع `ex-guard-kit` تحت `strict-guards` المفعّلة افتراضيًا (وقابلة للتعطيل بـ `--no-default-features` للحاويات محدودة الذاكرة).
  - **تبعيات مسار محلية فقط (5 مختبرات):** `ex-03-errors-and-macros` (`ex-03-proc-macro`)، `ex-05-web-db` و`ex-06-web-security` (`secret-primitives`)، `ex-11-hardening` (`stack-buf-primitives` و`secret-primitives` بميزة `hmac-framing`)، و`ex-12-invariants` (`secret-primitives` بميزة `hmac-framing`).
  - **تبعية خارجية واحدة:** `ex-04-atomics` مع `tokio`.
- في `[dev-dependencies]` تعتمد المختبرات على `ex-guard-kit` (`proc-macro2`/`quote`/`syn` لتوحيد حراس AST وتشغيل تدريبات `drills/`) و`rl-alloc-counter` و`rl-test-utils` و`trybuild` (لاختبارات تشخيص المترجم في `ex-03-errors-and-macros`)، مع `loom = "0.7"` اختياريًا تحت `cfg(loom)` في `ex-04-atomics`.
- بعد نجاح `cargo test --manifest-path exercises/Cargo.toml -p <crate>`، شغّل `cargo clippy --manifest-path exercises/Cargo.toml -p <crate> --all-targets -- -D warnings` (ولمختبر `ex-07-unsafe-ffi` جرّب `cargo +nightly miri test --manifest-path exercises/Cargo.toml -p ex-07-unsafe-ffi` عند توفر مُفسّر Rust الرسمي `Miri`).
