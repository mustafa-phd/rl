# المستوى 11: الهندسة العكسية، التحصين العتادي، داخليات Linux، وسلسلة التوريد (كورس مستقل بذاته)

**يؤهّلك هذا الكورس المستقل لأعلى مستويات هندسة الأمن النظمي: تحليل ثنائيات Rust المجرَّدة ولغة التجميع (`x86_64`/`ARM64`)، دفاعات استغلال الذاكرة والقنوات الجانبية (`ASLR`/`PIE`/`CFI`/`CET`/`Spectre`)، النقل الآمن (`TLS 1.3`/`QUIC`/`Noise`) والمفاتيح العتادية (`HSM`/`TPM`/`PKCS#11`)، داخليات Linux المتقدمة (`io_uring`/`Namespaces`/`Cgroups v2`)، وأمن سلسلة التوريد (`SBOM`/`SLSA`/Sigstore) والمراقبة الموزَّعة (`OpenTelemetry`).**

> **كورس مستقل بذاته:** يمكنك دخول هذا المستوى مباشرةً كدورة متقدمة لمهندسي الأمن الدفاعي وهندسة الأنظمة والتحصين الإنتاجي على Linux.

## الكفاءات الهندسية المكتسبة بعد الإتمام

- قراءة وتفكيك ثنائيات Rust المجرَّدة (`objdump`/`cargo-show-asm`/Ghidra)، وفهم اتفاقيات الاستدعاء (`System V AMD64`/`AAPCS64`) وإطارات المكدس وتخطيط `vtable`.
- تفعيل والتحقق من دفاعات الاستغلال (`ASLR`، `PIE`، `NX`، `Stack Canaries`، `LLVM CFI`، `Shadow Stack`/`PAC`/`BTI`) ومقاومة قنوات التوقيت و `Spectre` عبر `array_index_mask_nospec`.
- تصميم قنوات نقل مشفّرة (`rustls` لـ `TLS 1.3`، `quinn` لـ `QUIC`، `snow` لـ `Noise_XX`) وعزل المفاتيح الخاصة داخل عتاد `HSM`/`TPM`/`PKCS#11` عبر مقابض توقيع معتمة.
- تسخير داخليات Linux الحديثة: حلقات `io_uring` (`SQ`/`CQ`) فائقة الإنتاجية، وبناء عزل حاويات صارم بـ `Namespaces` و `Cgroups v2` مقترنًا بـ `seccomp`/`Landlock`.
- فرض حوكمة سلسلة التوريد (`cargo-auditable`، `CycloneDX`/`SPDX SBOM`، إثبات مصدر `SLSA`/Sigstore بآلة حالة مختومة) وربط تتبّع الإنتاج عبر `W3C traceparent` و `OpenTelemetry (OTLP)`.

---

## الدخول المستقل والمتطلبات المسبقة

- **لمن هذا الكورس؟** لمهندسي الأمن النظمي، باحثي الثغرات الدفاعيين، ومهندسي البنية التحتية على Linux الذين يريدون تحصين الثنائيات والنقل والعزل وسلسلة التوريد.
- **المتطلبات المسبقة:** إلمام جيد بـ Rust وأساسيات Linux والتشفير التطبيقي (مراجعة اختيارية: [المستوى 9: التشفير](../level-09-networking-crypto-and-pqc/README.md) و [المستوى 10: syscalls والعزل](../level-10-os-nostd-and-ebpf/README.md)).
- **كيف تدرسه مستقلًا؟** ادرس الدروس الـ 5 بالترتيب، ثم طبّق جميع تمارين `ex-11-hardening` وافحص اختبارات الوحدات و `compile_fail` في `level-11-security`.

---

## المنهج المرتّب (5 دروس)

| # | الدرس | الخلاصة الهندسية |
| --- | --- | --- |
| 11.1 | [الهندسة العكسية ولغة التجميع (`x86_64` / `ARM64`)](./01-reverse-engineering-and-assembly.md) | `objdump`/`cargo-show-asm`/Ghidra، اتفاقيات `System V AMD64`/`AAPCS64`، وتحليل ثنائيات Rust المجرَّدة. |
| 11.2 | [دفاعات استغلال الذاكرة والقنوات الجانبية (`ASLR`, `PIE`, `CFI`, `Spectre`)](./02-memory-mitigations-and-side-channels.md) | `ASLR`/`PIE`/`NX`/`Canaries`/`CFI`/`CET`/`PAC`/`BTI`، وقناع الفهرسة المقاوم للتنفيذ التخميني (`Spectre`). |
| 11.3 | [النقل الآمن (`TLS 1.3`, `QUIC`, `Noise`) وإدارة المفاتيح العتادية (`HSM`/`TPM`/`PKCS#11`)](./03-secure-transport-and-hardware-keys.md) | `rustls` و `quinn` و `snow` (`Noise_XX`)، وإبقاء المفاتيح الخاصة غير قابلة للتصدير داخل العتاد. |
| 11.4 | [داخليات Linux المتقدمة (`io_uring`, `Namespaces`, `Cgroups v2`)](./04-advanced-linux-internals-io-uring-and-isolation.md) | حلقات الإدخال/الإخراج `SQ`/`CQ`، وعزل الموارد والعمليات عبر `Namespaces` و `Cgroups v2` و `seccomp`/`Landlock`. |
| 11.5 | [أمن سلسلة التوريد المتقدم (`SBOM`, `SLSA`) والمراقبة الموزَّعة (`OpenTelemetry`)](./05-supply-chain-sbom-slsa-and-observability.md) | `cargo-auditable`، `CycloneDX`/`SPDX`، التحقق من `SLSA`/Sigstore، وتصدير `tracing` عبر `OTLP` و `traceparent`. |

---

## المختبر العملي وأوامر التحقق

> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع (المجلد الذي يحتوي على `README.md` الرئيسي ومجلدَي `examples/` و `exercises/`).

### الحزمة المرجعية القابلة للتشغيل (`examples`)

- حزمة التحصين الشاملة (`abi`، التحصين ضد `Spectre`، مصافحة `Noise_XX` عبر `snow`، `CgroupV2`، بوابة `SLSA`/`SBOM` المختومة بـ `Typestate` مع `compile_fail`، ومحلّل `W3C traceparent`): [`../examples/level-11-security/`](../examples/level-11-security/)

```bash
cargo test --manifest-path examples/Cargo.toml -p level-11-security
```

### مختبر البداية العملي (`exercises` — 11 تمرينًا فاشلًا عمدًا)

- الحزمة: [`../exercises/ex-11-hardening/`](../exercises/ex-11-hardening/) (`rotl32`، `classify_rust_symbol`، `parse_vtable_header`، `verify_pinned_fingerprint`، `array_index_mask_nospec`، `spectre_safe_get`، `SecretBuf`، `CgroupV2::try_admit`، `IsolationPolicy`، `Artifact::verify`، و `parse_traceparent`/`child_traceparent`).

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-11-hardening
```

---

## مشروع المرحلة وقائمة التحقق من الإتقان

- **المخرج العملي (Standalone Milestone):** وسّع [`../examples/level-11-security/`](../examples/level-11-security/) بمدقّق سياسة نشر سحابي يرفض التشغيل كـ `root`، ويتحقق من حدود `Cgroups v2` وتطابق بصمة `SLSA`/`SBOM` عبر آلة حالة مختومة قبل السماح بقبول جلسة `Noise_XX` مشفّرة.
- **أمر معيار الإنجاز:**

```bash
cargo test --manifest-path examples/Cargo.toml -p level-11-security \
  && cargo clippy --manifest-path examples/Cargo.toml -p level-11-security --all-targets -- -D warnings
```

### قائمة الإتقان الذاتي

- [ ] تجتاز جميع اختبارات `ex-11-hardening` و `level-11-security` بما فيها اختبارات `compile_fail` لبوابة `Artifact<State>`.
- [ ] تحلّل بصمات رموز Rust وتخطيط `vtable` وتفسّر أثر `CFI` و `PIE` على استغلال الثغرات.
- [ ] تشرح كيف يمنع `array_index_mask_nospec` تسريب الذاكرة عبر التنفيذ التخميني (`Spectre v1`).
- [ ] تطبّق تحليل وتوليد ترويسة `W3C traceparent` بدقة لربط التتبع الموزَّع عبر الخدمات.

---

## التنقّل

- **المستوى السابق:** [المستوى 10: أنظمة التشغيل، no_std، و eBPF](../level-10-os-nostd-and-ebpf/README.md)
- **الدليل الشامل:** [الصفحة الرئيسية للمرجع](../README.md)
- **المستوى التالي:** [المستوى 12: التحقق الصوري، البرهان الرياضي، ومشروع التخرج المعماري](../level-12-formal-verification-and-capstone/README.md)
