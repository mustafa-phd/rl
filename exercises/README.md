# مختبرات البداية العملية (`exercises/`)

مساحة عمل **Cargo Workspace** مستقلة بأسلوب **Rustlings** بصفر تبعيات خارجية: كل مختبر يُترجم بنظافة دون أخطاء، لكن اختبارات `cargo test` تفشل عمدًا عبر `todo!()` أو ثابت مكسور حتى تُصلحه بنفسك.

## كيف تعمل المختبرات؟

1. **اختر مختبرًا واحدًا** من الجدول أدناه واقرأ تعليقات التوثيق داخل `src/lib.rs` (وتنبّه إلى أن `ex-03-errors-and-macros` يضم أيضًا اختبار حدود الحزمة `tests/semver_boundary.rs`، كما توزّع `ex-04-atomics` و `ex-05-web-db` و `ex-06-web-security` و `ex-07-unsafe-ffi` و `ex-09-constant-time` تمارينها على وحدات `src/*.rs` إضافية بجانب `src/lib.rs`).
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
| **`ex-02-typestate`** | المستوى 2 | الأنواع الجبرية (`ADTs`/`match`/`if let`/`let...else`)، `Typestate`/`Newtype`، التعميم والأنواع المرتبطة و `dyn Trait`، المكررات الكسولة و `Fn`/`FnMut`/`FnOnce`، المؤشرات الذكية (`Cow`/`RefCell`/`Rc`/`Weak`)، و `HashMap`/`BTreeMap`/`BinaryHeap` | `AccessEvent`/`format_access_event`/`extract_admin_id`/`parse_endpoint`، `Port::new` وانتقالات `Connection<State>`، `max_metric_value`/`ByteLenDecoder`/`run_decoder`/`sum_dynamic_metrics`، `sum_err_payload_lens`/`parse_all_ports`/`call_twice_fn`/`apply_threshold_counter`/`run_once_with_prefix`، `normalize_slashes`/`AuditBuffer`/`TreeNode`، و `count_frequencies`/`ports_in_range`/`top_k_priorities` | `cargo test -p ex-02-typestate` |
| **`ex-03-errors-and-macros`** | المستوى 3 | حدود الرؤية والميزات الإضافية، هندسة الأخطاء، المحاكاة عبر `Trait`، تدفقات `BufRead`/`Write`، الماكروز التصريحية، وتوافق `SemVer` و `#[non_exhaustive]` | `workspace_auth`/`resolve_additive_features`/`format_audit_tag`، `ConfigError`/`parse_port`، `is_expired` مع `Clock`، `filter_lines`/`emit_report`، `sum_squared!`/`kv_pairs!`، و `SemVer`/`ApiStatus`/`classify_api_status` | `cargo test -p ex-03-errors-and-macros` (`--all-features`) |
| **`ex-04-atomics`** | المستوى 4 | التزامن النظمي، الذرّيات و CAS، `Future`/`Pin`، انضباط أقفال Async، وإجماع Raft/BFT و DST | `scoped_parallel_max`، `bounded_try_send_and_drain`، `BoundedCounter`، `OnceSignal`، `DropBarrier`، `SumFuture`/`poll_to_ready`، `push_and_len_send`، و `raft_quorum`/`bft_quorum`/`ElectionSafetyTracker`/`seeded_dst_election_trace` | `cargo test -p ex-04-atomics` |
| **`ex-05-web-db`** | المستوى 5 | مستخرجات الويب، الضغط العكسي، فحوصات السحابة، إعادة المحاولة المتكافئة، SQL المعلَّم، مصادقة الويب (`PKCE S256`/`OIDC`/`JWT`/`JWKS`/`Typestate`)، وأربع وحدات مركّزة للدروس `5.1`–`5.3`: أنماط REST (`rest_patterns`)، تأطير `gRPC-Web` و`CORS` (`grpc_web`)، تحصين `GraphQL` و`DataLoader` (`graphql_guard`)، ومفاتيح API والتدوير بلا توقف (`api_keys`) | `parse_user_id`، `admit_request`، `probe_status`، `EnvSecret::from_non_empty`، `backoff_ms`، `retry_idempotent`، `PreparedQuery`، `build_where_filter`، `Pool`، `validate_pkce_verifier`/`verify_pkce_challenge_ct`، `validate_oidc_callback`، `guard_jwt_header`، `RefreshTokenStore`، `JtiRevocationStore`، `JwksCache`، `AuthToken<State>` المختوم؛ `rest_patterns`: `IdempotencyStore`، `EntityTag`/`is_not_modified`/`enforce_if_match`، `KeysetCursor`/`paginate_keyset`؛ `grpc_web`: `GrpcWebContentType`، `GrpcWebDecodeLimits`، `encode_grpc_web_frames`/`decode_grpc_web_frames`، `validate_grpc_web_cors`؛ `graphql_guard`: `validate_selection_tree`، `validate_fragment_graph`، `detect_cyclic_fragments`، `require_field_scope`، `RequestBatchLoader`؛ `api_keys`: `ParsedApiKey::parse`، `ct_digest_eq`، `ApiKeyStore` | `cargo test -p ex-05-web-db` (أو بوحدة محددة: `rest_patterns` / `grpc_web` / `graphql_guard` / `api_keys`) |
| **`ex-06-web-security`** | المستوى 6 | أمن الويب وتطبيقات OWASP (الدروس `6.1` و `6.1ب`–`6.5` و `6.5ب` و `6.6`) عبر أربع وحدات: المصادقة والتفويض وعزل البيانات (`auth_access`)، المصادقة الحديثة والاسترداد والهوية المؤسسية (`modern_auth`)، CSRF/CORS والحقن ورفع الملفات (`injection_csrf`)، والبروتوكولات و GraphQL و DoS ومنع Patch Bypass (`protocol_dos`) | `constant_time_eq`، `CanonicalEmail`، `AuthSession<State>` (`MFA Typestate`)، `authorize_tenant_resource`، `Secret<T>`، `sanitize_csv_cell`، `ScopedToken<S>`/`RecoveryService`، `WebAuthnVerifier`، `TotpReplayGuard`، `RememberMeStore`، `OAuthMixUpGuard`، `verify_fetch_metadata`، `validate_cors_policy`، `safe_join_relative_path`، `SortColumn`/`OrderByClause`، `escape_html`، `validate_image_magic_bytes`، `is_safe_ssrf_ip`، `validate_safe_redirect`، `check_graphql_budget`، `IdempotentReservationGuard`، `parse_bounded_header`، `check_decompression_budget`، `is_admin_path`، و `detect_dangling_cname` | `cargo test -p ex-06-web-security` (أو بوحدة محددة: `auth_access` / `modern_auth` / `injection_csrf` / `protocol_dos`) |
| **`ex-07-unsafe-ffi`** | المستوى 7 | المؤشرات الخام، `UnsafeCell`، `#[repr(packed)]`، وسم المؤشرات بـ **Strict Provenance** (`TaggedPtr`) والهيكل المثبَّت (`PinnedSelfRef`)، حدود C FFI (`#[repr(C)]`/`CStr`/`catch_unwind`/`FfiStatus`/`OpaqueHandle`)، `MaybeUninit` الآمن ضد الانهيار، `AuditSpan`، وقواعد `unsafe` و FFI في Rust 2024 | `split_at_mut_raw`، `SharedCounter`، `PackedHeader` (`write_packed_len`/`read_packed_len`)، `TaggedPtr`، `PinnedSelfRef`، `safe_slice_from_ffi`، `ffi_inspect_cstr`، `ffi_guarded_div`، `FfiStatus`، `OpaqueHandle`، `init_array`، `try_init_array_panic_safe`، `OwnedBox<T>`، `checked_ffi_slice`، `AuditSpan::record_redacted`، و `swap_with_raw_ptrs`/`increment_via_raw_mut`/`bump_static_mut_counter`/`double_via_safe_extern_c` (`rl_ed2024_double_wrapping`) | `cargo test -p ex-07-unsafe-ffi` |
| **`ex-08-perf-swar`** | المستوى 8 | تخطيط الذاكرة ومحاذاة 128B، القياس بـ `black_box`، المسار الصفري التخصيص، Auto-Vectorization، وأقنعة `SWAR` البتّية | `CompactRecord`، `CachePaddedSlot`، `measure_ns_per_iter`، `append_csv_reuse`، `sanitize_tabs`، `dot_product_auto_simd`، `eq_mask_u64`، `prefix_xor`، و `count_structural_commas` | `cargo test -p ex-08-perf-swar` |
| **`ex-09-constant-time`** | المستوى 9 | التأطير الثنائي الصفري النسخ، العمليات ثابتة الزمن وتصفير الأسرار، مُجمِّع PQC الهجين و FIPS 203/204/205، أهداف الاختبار العشوائي (`TLV`)، محلّل `ELF64` مع آلة `VM` مقاسة بالوقود، وأمن الرموز (`tokens`: تحقق `JWT` وترميز `PAE` ومقارنة `PKCE S256` بزمن ثابت) | `parse_bounded_frame`، `ct_eq`، `ct_select`، `zeroize_bytes`، `SecretBuf<N>`، `build_hybrid_kdf_input`، `fips_param_sizes`، `hybrid_x25519_mlkem768_fits_mtu`، `fuzz_parse_tlv`، `parse_elf64_magic_and_class`، `Vm::exec_bounded`، `validate_jwt_header`، `validate_jwt_claims`، `pae_encode`، و `ct_verify_pkce_s256_digest` | `cargo test -p ex-09-constant-time` (ولأمن الرموز فقط: `cargo test -p ex-09-constant-time tokens`) |
| **`ex-10-nostd-mmio`** | المستوى 10 | `#![no_std]`، سجلات `MMIO`، تجريد `embedded-hal`، عزل `seccomp-bpf`/`Landlock`، وترشيح `XDP` | `FixedBuf<N>`، `VolatileReg<u32>` (`set_bits`/`clear_bits`/`wait_ready`)، `TempSensor`/`pulse_reset`، `xdp_filter_packet`، و `eval_seccomp_filter`/`validate_landlock_rel_path` | `cargo test -p ex-10-nostd-mmio` |
| **`ex-11-hardening`** | المستوى 11 | الهندسة العكسية وبصمات ABI، تحصين الذاكرة ونظافة المفاتيح، عزل Linux (`Cgroups v2`/`seccomp`)، وإثبات `SLSA` مع `traceparent` | `rotl32`، `classify_rust_symbol`، `parse_vtable_header`، `verify_pinned_fingerprint`، `array_index_mask_nospec`، `spectre_safe_get`، `SecretBuf`، `CgroupV2::try_admit`، `IsolationPolicy`، `Artifact::verify`، و `parse_traceparent`/`child_traceparent` | `cargo test -p ex-11-hardening` |
| **`ex-12-invariants`** | المستوى 12 | الاختبار الخصائصي، الحساب المحدود الخالي من الفيضان، عقود الحلقات، الثوابت المحروسة بالنوع وآلة الحالة المختومة (`Sealed Typestate`)، ونواة التخرج | `rle_encode`/`rle_decode`، `normalize_spaces`، `safe_midpoint`، `clamp_u32`، `binary_search_sorted`، `BoundedIndex<N>`/`read_slot`، `PositiveBalance::sub`، `ValidRange`، `SealedTx<S>`، `RingQueue` (`try_push`/`try_pop`)، و `parse_frame_header` | `cargo test -p ex-12-invariants` |

## أخطاء شائعة تجنّبها

- **تعديل الاختبارات بدل إصلاح الكود:** الاختبارات تمثّل المواصفة المطلوبة؛ أصلح الدوال فقط حتى تمرّ جميعها.
- **الاستسلام للـ `clone()` أو `unwrap()`:** في `ex-01-ownership` و `ex-07-unsafe-ffi` الهدف هو العمل الصفري النسخ والتعامل الآمن مع الحدود دون `panic!`.
- **إهمال ترتيب الذاكرة في `ex-04-atomics`:** استخدام `Ordering::Relaxed` بدل `Release`/`Acquire` قد يمرّ أحيانًا بالصدفة على x86 لكنه يكسر التزامن على ARM64 وتحت التحقق الصارم.

---

- هذه المساحة معزولة عمدًا عن [`examples/`](../examples/README.md) حتى تبقى اختبارات الأمثلة المحلولة ناجحة دائمًا بينما تبدأ المختبرات هنا فاشلة لتتدرّب عليها.
- جميع المختبرات تعمل بصفر تبعيات خارجية وتُبنى في ثوانٍ دون اتصال بالإنترنت.
- بعد نجاح `cargo test -p <crate>`، شغّل `cargo clippy -p <crate> --all-targets -- -D warnings` (ولمختبر `ex-07-unsafe-ffi` جرّب `cargo +nightly miri test -p ex-07-unsafe-ffi` عند توفر Miri).
