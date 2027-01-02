# المستوى 11: الهندسة العكسية، التحصين العتادي، داخليات Linux، وسلسلة التوريد (كورس مستقل بذاته)

**يؤهّلك هذا الكورس المستقل لأعلى مستويات هندسة الأمن النظمي: تحليل ثنائيات Rust المجرَّدة ولغة التجميع (`x86_64`/`ARM64`)، ودفاعات استغلال الذاكرة والقنوات الجانبية (التنفيذ المستقل عن الموضع `PIE` وسلامة تدفّق التحكّم `CFI` وحماية `Intel CET` و`ASLR`/`Spectre`).**

كما يغطّي النقل الآمن (`TLS 1.3`/بروتوكول النقل `QUIC`/`Noise`) والمفاتيح العتادية (وحدة الأمان العتادية `HSM` ووحدة المنصة الموثوقة `TPM`/`PKCS#11`)، داخليات Linux المتقدمة (`io_uring`/`Namespaces`/`Cgroups v2`)، وأمن سلسلة التوريد (قائمة مكونات البرمجيات `SBOM` وإثبات مصدر البناء `SLSA`/Sigstore) والمراقبة الموزَّعة (`OpenTelemetry`).

> **كورس مستقل بذاته:** يمكنك دخول هذا المستوى مباشرةً كدورة متقدمة لمهندسي الأمن الدفاعي وهندسة الأنظمة والتحصين الإنتاجي على Linux. يبدأ كل درس ببرنامج Rust قصير يعمل فورًا بمدخلات ومخرجات حقيقية، ثم يبني المفاهيم تدريجيًا (مفهوم واحد لكل قسم)، ويجمع تفاصيل التحصين الإنتاجي المتقدّم في ملحق مخصّص في ختام الدرس.

## الكفاءات الهندسية المكتسبة بعد الإتمام

- قراءة وتفكيك ثنائيات Rust المجرَّدة (`objdump`/`cargo-show-asm`/Ghidra)، وفهم اتفاقيات الاستدعاء (`System V AMD64`/`AAPCS64`) وإطارات المكدس وتخطيط `vtable`.
- تفعيل والتحقق من دفاعات الاستغلال (`ASLR`، `PIE`، منع التنفيذ `NX`، `Stack Canaries`، وبنية التحسين (`LLVM CFI`)، و`Shadow Stack`/مصادقة المؤشرات `PAC`/`BTI`) ومقاومة قنوات التوقيت و `Spectre` عبر `array_index_mask_nospec`.
- تصميم قنوات نقل مشفّرة (`rustls` لـ `TLS 1.3`، `quinn` لـ `QUIC`، `snow` لـ `Noise_XX`) وعزل المفاتيح الخاصة داخل عتاد `HSM`/`TPM`/`PKCS#11` عبر مقابض توقيع معتمة.
- تسخير داخليات Linux الحديثة: حلقات `io_uring` (`SQ`/`CQ`) فائقة الإنتاجية، وبناء عزل حاويات صارم بـ `Namespaces` و `Cgroups v2` مقترنًا بمرشّح استدعاءات النظام `seccomp` وآلية تقييد نظام الملفات `Landlock`.
- فرض حوكمة سلسلة التوريد (`cargo-auditable`، `CycloneDX`/`SPDX SBOM`، إثبات مصدر `SLSA`/Sigstore بآلة حالة مختومة) وربط تتبّع الإنتاج عبر `W3C traceparent` و `OpenTelemetry (OTLP)`.

---

## كيف تدرس هذا المستوى؟ (الدخول المستقل والمتطلبات المسبقة)

- **لمن هذا الكورس؟** لمهندسي الأمن النظمي، باحثي الثغرات الدفاعيين، ومهندسي البنية التحتية على Linux الذين يريدون تحصين الثنائيات والنقل والعزل وسلسلة التوريد.
- **المتطلبات المسبقة:** إلمام جيد بـ Rust وأساسيات Linux والتشفير التطبيقي (مراجعة اختيارية: [المستوى 9: التشفير](../level-09-networking-crypto-and-pqc/README.md) و [المستوى 10: syscalls والعزل](../level-10-os-nostd-and-ebpf/README.md)).
- **مسار الدراسة العملي:** ادرس الدروس الخمسة (5 دروس) بالترتيب (من البرنامج الافتتاحي وحتى **ملحق: التحصين المتقدّم للإنتاج** في ختام كل درس)، ثم طبّق تمارين [`exercises/ex-11-hardening/`](../exercises/ex-11-hardening/) (التمارين الأساسية + ملفات [`drills/`](../exercises/ex-11-hardening/drills/) الخمسة + مشروع المرحلة [`src/milestone.rs`](../exercises/ex-11-hardening/src/milestone.rs)) قبل مراجعة الحزمة المرجعية `examples/level-11-security/`.

---

## المنهج المرتّب (5 دروس)

| # | الدرس | الخلاصة الهندسية ومسار التعلّم |
| --- | --- | --- |
| 11.1 | [الهندسة العكسية ولغة التجميع (`x86_64` / `ARM64`)](./01-reverse-engineering-and-assembly.md) | يبدأ بدالة `fast_xor` على شريحة بايتات ← تفكيك `objdump -dC` الحقيقي سطرًا بسطر واتفاقيات `System V AMD64`/`AAPCS64` و`Vtable` و`Niche` ومختبر الثنائي المجرَّد (`re_vault_target`) ← ملحق التحصين (`v0` mangling و`readelf` و`strip`). |
| 11.2 | [دفاعات استغلال الذاكرة والقنوات الجانبية (`ASLR`, `PIE`, `CFI`, `Spectre`)](./02-memory-mitigations-and-side-channels.md) | يبدأ بقناع فهرس بلا تفرّع ضد `Spectre v1` ← رياضيات بتّ الإشارة والبحث ثابت الزمن (`subtle`) وتصفير الأسرار ← ملحق التحصين (حماية جداول إعادة التموضع للقراءة فقط `Full RELRO` و`CFI`/`CET`/`PAC+BTI`). |
| 11.3 | [النقل الآمن (`TLS 1.3`, `QUIC`, `Noise`) وإدارة المفاتيح العتادية (`HSM`/`TPM`/`PKCS#11`)](./03-secure-transport-and-hardware-keys.md) | يبدأ بخزنة وسم مصادقة الرسالة `HMAC-SHA256` ومقبض مفتاح عتادي معتم ← حدّ السيليكون و`Box<dyn Signer>` و`rustls`/`quinn`/`snow` ← ملحق التحصين (`TPM 2.0` و`Envelope Encryption` و`Signing Oracle` ومصافحة `TLS 1.3`). |
| 11.4 | [داخليات Linux المتقدمة (`io_uring`, `Namespaces`, `Cgroups v2`)](./04-advanced-linux-internals-io-uring-and-isolation.md) | يبدأ بنقل ملكية مخزن `io_uring` ← حلقات `SQ`/`CQ` و`tokio-uring` ومساحات الأسماء الثمانية و`pivot_root` و`Cgroups v2` ← ملحق التحصين (`Fixed Buffers`/`SQPOLL` و`unshare` وزائر `BoundedSyscallSet` و`deny_unknown_fields`). |
| 11.5 | [أمن سلسلة التوريد المتقدم (`SBOM`, `SLSA`) والمراقبة الموزَّعة (`OpenTelemetry`)](./05-supply-chain-sbom-slsa-and-observability.md) | يبدأ بقاعدة التحقق قبل التحليل (`Verify-Before-Parse`) ← `SBOM`/`cargo-auditable` و`SLSA v1.2`/`Sigstore` وبوابة `Typestate` بتحقق تشفيري وبروتوكول القياس المفتوح `OTLP`/`traceparent` ← ملحق التحصين (ظرف `DSSE` بدون `Deserialize` على `SlsaProvenance`/`SbomComponent` و`cosign` و`Tail Sampling`). |

---

## المختبر العملي وأوامر التحقق

> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع (المجلد الذي يحتوي على `README.md` الرئيسي ومجلدَي `examples/` و `exercises/`).

### الحزمة المرجعية القابلة للتشغيل (`examples` — للمقارنة بعد الحل فقط)

> **تنبيه منهجي:** الحزمة التالية **مرجع مقارنة بعد الحل، لا بديلًا عن التنفيذ**؛ ابدأ دائمًا بحل مختبر البداية `ex-11-hardening` وتدريبات `drills/` ومشروع المرحلة `src/milestone.rs` بنفسك قبل مراجعتها.

- حزمة التحصين الشاملة بثماني وحدات عامة (`abi` بمثالَي `fast_xor_demo`/`re_vault_target`، و`hardening` ضد `Spectre`، و`vault` لـ `HmacVault`/`RateLimitedVault`، و`tls_signer` لـ `VaultEd25519Key` و`TLS 1.3`، و`noise_transport` لـ `Noise_XX` عبر `snow`، و`cgroup` لـ `CgroupV2`، و`policy` لـ `SLSA`/`SBOM` و`SignedSlsaProvenance`، و`telemetry` لـ `W3C traceparent` — مرجع مقارنة): [`../examples/level-11-security/`](../examples/level-11-security/)

```bash
cargo test --manifest-path examples/Cargo.toml -p level-11-security
```

### مختبر البداية العملي ومشروع المرحلة (`exercises` — 31 اختبارًا فاشلًا عمدًا + 20 اختبار توثيق `compile_fail`، الإجمالي 51 اختبارًا)

الحزمة [`../exercises/ex-11-hardening/`](../exercises/ex-11-hardening/) وتضم **31 اختبار بداية فاشلًا عمدًا** (19 وحدة و12 تكامل) + **20 اختبار توثيق `compile_fail`** (الإجمالي **51 اختبارًا**) وتعتمد على `ed25519-dalek` (بميزة `zeroize`) و`sha2` و`zeroize` إلى جانب الحزم المحلية `stack-buf-primitives` و`secret-primitives` بميزة `hmac-framing` (مع `ex-guard-kit` و`rl-test-utils` في `[dev-dependencies]`) وتحت `#![forbid(unsafe_code)]`:

- **12 تمرينًا أساسيًا:**
  - في [`src/symbol_and_vtable.rs`](../exercises/ex-11-hardening/src/symbol_and_vtable.rs) (`rotl32`، `classify_rust_symbol`، `parse_vtable_header`، `recover_stripped_vault_key`) وفي [`src/cgroup.rs`](../exercises/ex-11-hardening/src/cgroup.rs) (`CgroupV2::try_admit`).
  - في [`src/lib.rs`](../exercises/ex-11-hardening/src/lib.rs) (`verify_pinned_fingerprint`، `array_index_mask_nospec`، `spectre_safe_get`، `SecretBuf`، `IsolationPolicy`، `Artifact::verify`، و`parse_traceparent`/`child_traceparent`).
- **3 اختبارات للنقل الآمن وحصة توقيع `HSM` (درس 11.3)** في [`src/hsm_transport.rs`](../exercises/ex-11-hardening/src/hsm_transport.rs) (`HsmKeyHandle`، `HsmQuotaVault`، `TransportHandshakePolicy`، و`verify_noise_peer_pin`).
- **5 تدريبات تشخيص أخطاء المترجم** في [`exercises/ex-11-hardening/drills/`](../exercises/ex-11-hardening/drills/) (يختبرها اختبار التكامل `drills_compile_and_pass` في [`exercises/ex-11-hardening/tests/drills.rs`](../exercises/ex-11-hardening/tests/drills.rs) عبر `rustc --edition 2024 -D warnings`).
- **4 اختبارات لمشروع المرحلة غير المحلول** في [`exercises/ex-11-hardening/src/milestone.rs`](../exercises/ex-11-hardening/src/milestone.rs) (`HardenedReleaseGate`).
- **10 اختبارات تكامل بنيوية وفك مكدس** في [`exercises/ex-11-hardening/tests/hardening_structural.rs`](../exercises/ex-11-hardening/tests/hardening_structural.rs) تفرض الزمن الثابت والقناع الخالي من الفروع وتفويض `SecretBuf::drop` إلى `stack_buf_primitives::volatile_zeroize` والتصفير أثناء `panic unwind`، وتدقّق `Artifact::verify` و`lookup_policy_flag` و`dispatch_with_secret`.
- **اختبار ميزانية التخصيص** في [`exercises/ex-11-hardening/tests/allocation_budgets.rs`](../exercises/ex-11-hardening/tests/allocation_budgets.rs) للتحقّق من التخصيص الصفري على المسارات الحرجة (لتكتمل اختبارات التكامل الاثنا عشر (12 اختبارًا) مع `drills_compile_and_pass`).

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-11-hardening
```

---

## مشروع المرحلة وقائمة التحقق من الإتقان

- **المخرج العملي (Standalone Milestone):** نفّذ بوابة النشر والعزل غير المحلولة في [`exercises/ex-11-hardening/src/milestone.rs`](../exercises/ex-11-hardening/src/milestone.rs) (`HardenedReleaseGate` بآلة حالة مختومة `Pending -> Attested -> Admitted` + `SLSA` + `VtableHeader` + `traceparent` + `IsolationPolicy` + `CgroupV2` + `spectre_safe_get` + `SecretBuf`).
- **التمارين والتشخيص والمقارنة:** أكمل التمارين الاثني عشر (12 تمرينًا)، وأصلح **5 ملفات تشخيص أخطاء المترجم** في `exercises/ex-11-hardening/drills/` — ثم قارن حلّك بالمرجع [`../examples/level-11-security/`](../examples/level-11-security/).
- **أمر معيار الإنجاز (يفشل على المستودع النظيف حتى تُكمل الحل بالكامل):**

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-11-hardening \
  && cargo clippy --manifest-path exercises/Cargo.toml -p ex-11-hardening --all-targets -- -D warnings
```

### قائمة الإتقان الذاتي

- [ ] تجتاز جميع الاختبارات (51 اختبارًا) في `ex-11-hardening` (31 اختبار بداية: 19 وحدة تشمل التمارين الأساسية الاثني عشر (12) واختبارات `hsm_transport.rs` الثلاثة واختبارات `milestone.rs` الأربعة و12 تكامل تشمل `drills_compile_and_pass` و`tests/hardening_structural.rs` و`tests/allocation_budgets.rs`، مع 20 اختبار توثيق `compile_fail`).
- [ ] تصلح جميع ملفات تشخيص أخطاء المترجم الخمسة (5 ملفات) في `exercises/ex-11-hardening/drills/` (`E0423`/`E0308`، `#[repr(C)]` و`unsafe_op_in_unsafe_fn`، `E0515`، `E0382`، و`E0594`).
- [ ] تحلّل بصمات رموز Rust وتخطيط `vtable` وتفسّر أثر `CFI` و `PIE` على استغلال الثغرات.
- [ ] تشرح كيف يمنع `array_index_mask_nospec` تسريب الذاكرة عبر التنفيذ التخميني (`Spectre v1`).
- [ ] تطبّق تحليل وتوليد ترويسة `W3C traceparent` بدقة لربط التتبع الموزَّع عبر الخدمات.

---

## التنقّل

- **المستوى السابق:** [المستوى 10: أنظمة التشغيل، `no_std`، وبرامج النواة `eBPF`](../level-10-os-nostd-and-ebpf/README.md)
- **الدليل الشامل:** [الصفحة الرئيسية للمرجع](../README.md)
- **المستوى التالي:** [المستوى 12: التحقق الصوري، البرهان الرياضي، ومشروع التخرج المعماري](../level-12-formal-verification-and-capstone/README.md)
