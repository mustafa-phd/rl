# مختبرات البداية العملية (`exercises/`)

مساحة عمل **Cargo Workspace** مستقلة بأسلوب **Rustlings** بصفر تبعيات خارجية: كل مختبر يُترجم بنظافة دون أخطاء، لكن اختبارات `cargo test` تفشل عمدًا عبر `todo!()` أو ثابت مكسور حتى تُصلحه بنفسك.

## كيف تعمل المختبرات؟

1. **اختر مختبرًا واحدًا** من الجدول أدناه واقرأ تعليقات التوثيق داخل `src/lib.rs` (وتنبّه إلى أن `ex-03-errors-and-macros` يضم أيضًا اختبار حدود الحزمة `tests/semver_boundary.rs`، كما توزّع `ex-04-atomics` و `ex-05-web-db` و `ex-06-web-security` و `ex-07-unsafe-ffi` و `ex-08-perf-swar` و `ex-09-constant-time` و `ex-10-nostd-mmio` تمارينها على وحدات `src/*.rs` إضافية بجانب `src/lib.rs`).
2. **شغّل اختباراته أولًا** لترى سبب الفشل الدقيق.
3. **أصلح الدوال أو الثوابت المطلوبة** دون تعديل تأكيدات الاختبارات (`assert*!`).
4. **تحقّق من الحل** عبر `cargo test` ثم `cargo clippy` للتأكد من خلوّ الكود من التحذيرات.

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
| **`ex-01-ownership`** | المستوى 1 | الملكية، الاستعارة، مدد الصلاحية، القصّ الصفري النسخ، التحقق من المسارات، وأنماط مدقق الاستعارة (14 تمرينًا) | `longest_slice`، `safe_utf8_prefix`، `split_key_value`، `append_without_cloning`، `push_ref`، `safe_join` (بتحقق `Path::components()` وإرجاع `Option<PathBuf>`)، `take_field`، `redact_secret_cow`، `QueryCounter`، `parse_kv_records`، `split_borrow_add`، `reborrow_through_generic`، `measure_transformed_local`، و `IndexArena` | `cargo test -p ex-01-ownership` |
| **`ex-02-typestate`** | المستوى 2 | `ADTs`، `Typestate`/`Newtype`، التعميم و`dyn Trait`، المكررات و`Fn*`، المؤشرات الذكية (`Cow`/`RefCell`/`Rc`/`Weak`)، والمجموعات (17 تمرينًا) | `AccessEvent`/`parse_endpoint`، `Port::new` و`Connection<State>`، `ByteLenDecoder`/`sum_dynamic_metrics`، `call_twice_fn`/`run_once_with_prefix`، `AuditBuffer`/`TreeNode`، و`count_frequencies`/`top_k_priorities` | `cargo test -p ex-02-typestate` |
| **`ex-03-errors-and-macros`** | المستوى 3 | حدود الرؤية والميزات الإضافية، هندسة الأخطاء، المحاكاة عبر `Trait`، تدفقات `BufRead`/`Write`، الماكروز التصريحية، وتوافق `SemVer` و `#[non_exhaustive]` (19 تمرينًا) | `workspace_auth`/`resolve_additive_features`/`format_audit_tag`، `ConfigError`/`parse_port`، `is_expired` مع `Clock`، `filter_lines`/`emit_report`، `sum_squared!`/`kv_pairs!`، و `SemVer`/`ApiStatus`/`classify_api_status` | `cargo test -p ex-03-errors-and-macros` (`--all-features`) |
| **`ex-04-atomics`** | المستوى 4 | التزامن النظمي، الذرّيات و CAS، `Future`/`Pin` ومفاعل `Wake`، أقفال وإلغاء Async، وإجماع Raft/BFT و DST (21 تمرينًا) | `scoped_parallel_max`، `bounded_try_send_and_drain`، `BoundedCounter`، `OnceSignal`، `DropBarrier`، `SumFuture`/`TwoStageStateMachine`/`poll_to_ready`/`block_on_reactor`، `push_and_len_send`/`CancelSafeFrameAccumulator`/`CancelSafeFrameFuture`، و `raft_quorum`/`ElectionSafetyTracker`/`seeded_dst_election_trace` | `cargo test -p ex-04-atomics` (`futures::`، `async_locks::`) |
| **`ex-05-web-db`** | المستوى 5 | الويب، SQL و`db_tx`، مصادقة `PKCE`/`OIDC`/`JWT`/`Typestate`، ووحدات `rest_patterns`/`grpc_web`/`graphql_guard`/`api_keys` (44 تمرينًا) | `parse_user_id`/`admit_request`، `retry_idempotent`، `PreparedQuery`/`Pool`، `LibsqlPositionalQuery`/`LockCoordinator`/`AcidKvLog`، `AuthToken<State>`، `IdempotencyStore`/`KeysetCursor`، `decode_grpc_web_frames`، `validate_fragment_graph`/`RequestBatchLoader`، و `ApiKeyStore` | `cargo test -p ex-05-web-db` (`db_tx`) |
| **`ex-06-web-security`** | المستوى 6 | أمن الويب وOWASP (`6.1`–`6.6`، 27 تمرينًا) | `auth_access` (`constant_time_eq/AuthSession/authorize_tenant_resource/Secret`، +2)، `modern_auth` (`ScopedToken/WebAuthnVerifier/TotpReplayGuard/RememberMeStore/OAuthMixUpGuard`)، `injection_csrf` (`verify_fetch_metadata/validate_cors_policy/safe_join_relative_path/OrderByClause`، +2)، و `protocol_dos` (`is_safe_ssrf_ip/validate_safe_redirect/check_graphql_budget/IdempotentReservationGuard/canonicalize_cache_key/validate_cache_response_headers`، +4) | `cargo test -p ex-06-web-security` |
| **`ex-07-unsafe-ffi`** | المستوى 7 | المؤشرات الخام، `UnsafeCell`، `#[repr(packed)]`، `Strict Provenance` (`TaggedPtr`)، `PinnedSelfRef`، حدود C FFI (`OpaqueHandle`/`catch_unwind`)، `MaybeUninit`، وقواعد Rust 2024 (23 تمرينًا) | `split_at_mut_raw`، `SharedCounter`، `PackedHeader`، `TaggedPtr`، `PinnedSelfRef`، `safe_slice_from_ffi`/`ffi_inspect_cstr`/`FfiStatus`/`OpaqueHandle`، `try_init_array_panic_safe`/`OwnedBox<T>`، `AuditSpan::record_redacted`، و`swap_with_raw_ptrs`/`bump_static_mut_counter` | `cargo test -p ex-07-unsafe-ffi` |
| **`ex-08-perf-swar`** | المستوى 8 | تخطيط الذاكرة (`AoS`/`SoA` ومحاذاة 128B)، القياس بـ `black_box`، المسار الصفري و `Flat Tape`، `SIMD` (`AVX2`/`NEON`)، و `SWAR`/`UTF-8` عبر 4 وحدات: `layout`، `zero_copy`، `simd`، و `swar_parsers` (24 تمرينًا) | `CompactRecord`/`CachePaddedSlot`/`ParticleSoa`/`update_positions_soa`، `measure_ns_per_iter`/`append_csv_reuse`/`sanitize_tabs`/`scan_flat_tape`، `dot_product_auto_simd`/`add_slices_i32_simd`، و `eq_mask_u64`/`prefix_xor`/`count_structural_commas`/`compute_escaped_mask_u64`/`validate_utf8_3lut` | `cargo test -p ex-08-perf-swar` |
| **`ex-09-constant-time`** | المستوى 9 | التأطير الصفري النسخ، العمليات ثابتة الزمن وتصفير الأسرار، PQC الهجين (`FIPS 203/204/205`)، أهداف `TLV`، محلّل `ELF64` و`VM`، وأمن الرموز (`tokens`) (29 تمرينًا) | `parse_bounded_frame`، `ct_eq`/`ct_select`/`zeroize_bytes`/`SecretBuf<N>`، `build_hybrid_kdf_input`/`fips_param_sizes`، `fuzz_parse_tlv`، `parse_elf64_magic_and_class`/`Vm::exec_bounded`، و`validate_jwt_header`/`validate_jwt_claims`/`pae_encode`/`ct_verify_pkce_s256_digest` | `cargo test -p ex-09-constant-time` |
| **`ex-10-nostd-mmio`** | المستوى 10 | `#![no_std]`، سجلات `MMIO`، تجريد `embedded-hal`، عزل `seccomp-bpf`/`Landlock`، وترشيح `XDP` عبر 5 وحدات: `fixed_buf`، `mmio`، `hal`، `sandbox`، و `xdp` (11 تمرينًا) | `FixedBuf<N>`، `VolatileReg<u32>` (`set_bits`/`clear_bits`/`wait_ready`)، `TempSensor`/`pulse_reset`، `eval_seccomp_filter`/`validate_landlock_rel_path`، و `xdp_filter_packet` | `cargo test -p ex-10-nostd-mmio` |
| **`ex-11-hardening`** | المستوى 11 | الهندسة العكسية وبصمات ABI، تحصين الذاكرة ونظافة المفاتيح، عزل Linux (`Cgroups v2`/`seccomp`)، وإثبات `SLSA` مع `traceparent` (11 تمرينًا) | `rotl32`، `classify_rust_symbol`، `parse_vtable_header`، `verify_pinned_fingerprint`، `array_index_mask_nospec`، `spectre_safe_get`، `SecretBuf`، `CgroupV2::try_admit`، `IsolationPolicy`، `Artifact::verify`، و `parse_traceparent`/`child_traceparent` | `cargo test -p ex-11-hardening` |
| **`ex-12-invariants`** | المستوى 12 | الاختبار الخصائصي، الحساب المحدود الخالي من الفيضان، عقود الحلقات، الثوابت المحروسة بالنوع وآلة الحالة المختومة (`Sealed Typestate`)، ونواة التخرج (12 تمرينًا) | `rle_encode`/`rle_decode`، `normalize_spaces`، `safe_midpoint`، `clamp_u32`، `binary_search_sorted`، `BoundedIndex<N>`/`read_slot`، `PositiveBalance::sub`، `ValidRange`، `SealedTx<S>`، `RingQueue` (`try_push`/`try_pop`)، و `parse_frame_header` | `cargo test -p ex-12-invariants` |

## أخطاء شائعة تجنّبها

- **تعديل الاختبارات بدل إصلاح الكود:** الاختبارات تمثّل المواصفة المطلوبة؛ أصلح الدوال فقط حتى تمرّ جميعها.
- **الاستسلام للـ `clone()` أو `unwrap()`:** في `ex-01-ownership` و `ex-07-unsafe-ffi` الهدف هو العمل الصفري النسخ والتعامل الآمن مع الحدود دون `panic!`.
- **إهمال ترتيب الذاكرة في `ex-04-atomics`:** استخدام `Ordering::Relaxed` بدل `Release`/`Acquire` قد يمرّ أحيانًا بالصدفة على x86 لكنه يكسر التزامن على ARM64 وتحت التحقق الصارم.

---

- هذه المساحة معزولة عمدًا عن [`examples/`](../examples/README.md) حتى تبقى اختبارات الأمثلة المحلولة ناجحة دائمًا بينما تبدأ المختبرات هنا فاشلة لتتدرّب عليها.
- جميع المختبرات تعمل بصفر تبعيات خارجية وتُبنى في ثوانٍ دون اتصال بالإنترنت.
- بعد نجاح `cargo test -p <crate>`، شغّل `cargo clippy -p <crate> --all-targets -- -D warnings` (ولمختبر `ex-07-unsafe-ffi` جرّب `cargo +nightly miri test -p ex-07-unsafe-ffi` عند توفر Miri).
