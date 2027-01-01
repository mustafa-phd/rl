# مختبر المستوى 9 العملي (`ex-09-constant-time`)

حزمة تمارين بداية بصفر تبعيات تشغيلية (`std` فقط وتحت `#![forbid(unsafe_code)]` في الوحدات الآمنة) لتطبيق جميع مهارات **المستوى 9: الشبكات الثنائية، التشفير ثابت الزمن، التشفير ما بعد الكمّي (`PQC`)، الاختبار العشوائي، والمحلّلات المحصَّنة** وفق **Rust 2024**.

> **منهج العمل:** جميع الدوال المطلوب تنفيذها تبدأ بـ `todo!()` وتفشل اختباراتها عمدًا حتى تكتب تنفيذك الخاص وتجتاز الاختبارات الوظيفية وعقود البنية (`DrillContract`) وميزانية التخصيص الصفري (`allocation_budgets`).

---

## خريطة الدروس والوحدات وأوامر الاختبار

تُنفَّذ جميع الأوامر التالية من **جذر المستودع**:

| الدرس | الوحدة / الملف | الموضوعات والواجهات الأساسية | أمر الاختبار الدقيق |
| --- | --- | --- | --- |
| **9.1** | `src/framing.rs` | تأطير ثنائي صفري النسخ (`parse_bounded_frame`)، فكّ ترميز أعداد بروتوكول النقل السريع المشفّر (`QUIC`) متغيّرة الطول (`RFC 9000 §16`: `decode_quic_varint_raw` و`decode_quic_varint_canonical`)، وصدّ فيضان الإطارات الفارغة (`parse_frame_stream` / `EmptyFrameFlood`) | `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time --lib framing::tests` |
| **9.2** | `src/lib.rs` | المقارنة ثابتة الزمن (`ct_eq`)، الاختيار البتّي بلا تفرّع (`ct_select`)، التصفير غير القابل للحذف (`zeroize_bytes`)، ومخزن الأسرار (`SecretBuf<N>`) مع `Drop` وحجب `Debug` | `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time --lib lib_tests` |
| **9.2ب** | `src/tokens.rs` | تحقق رموز الويب (`JWT`) عبر `validate_jwt_header` و`validate_jwt_claims`، تثبيت `EdDSA` وملف `RFC 9068` (`validate_eddsa_access_header`)، تأطير رموز أمنية مستقلة عن المنصة (`PASETO`) بالإصدار الرابع (`parse_paseto_v4_frame`)، ترميز ما قبل المصادقة (`PAE`) عبر `pae_encoded_len` و`pae_encode`، ربط إثبات حيازة المفتاح لإظهار الملكية (`DPoP`) عبر `validate_dpop_binding`، وبصمة مفتاح إثبات تبادل الرمز (`PKCE`) عبر `ct_verify_pkce_s256_digest` | `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time --test tokens_tests` |
| **9.3** | `src/pqc.rs` | مُجمِّع دخل `KDF` الهجين (`build_hybrid_kdf_input`)، أحجام معايير `NIST FIPS 203/204/205` (`fips_param_sizes`)، ميزانية أقصى وحدة نقل (`MTU`) عبر `hybrid_x25519_mlkem768_fits_mtu`، سياسة رفض التخفيض (`HybridPolicy::evaluate`)، وربط سياق خوارزمية التوقيع الرقمي الشبكي ما بعد الكمّي (`ML-DSA`) عبر `encode_ml_dsa_context_prefix` | `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time --lib pqc::tests` |
| **9.4** | `src/fuzzing.rs` | محلّل تيار ترميز النوع والطول والقيمة (`TLV`) بلا `panic!` (`fuzz_parse_tlv`)، مؤشّر القراءة غير المهيكل المحدود (`UnstructuredCursor`)، ومحلّل قائمة حظر الحزم (`parse_crate_denylist`) | `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time --lib fuzzing::tests` |
| **9.5** | `src/binary_vm.rs` | محلّل ترويسة صيغة الملفات التنفيذية والربط 64-بت (`ELF64`) عبر `parse_elf64_magic_and_class`، فحص شرائح `PT_LOAD` وسياسة منع التنفيذ (`NX`) و`W^X` عبر `validate_elf64_program_headers`، التحقق السكوني للبرنامج (`CheckedProgram::verify`)، وآلة المكدس المقاسة بالوقود مع القفزات وفيضان `Div` (`Vm::exec_bounded` و`Vm::exec_verified`) | `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time --lib binary_vm::tests` |
| **مشروع المرحلة** | `src/milestone.rs` | بوابة التحقق المحصَّنة الكاملة (`verify_gateway_packet`) التي تجمع التأطير الثنائي، و`TLV`، و`JWT`، و`PAE`، وسياق الجلسة الهجينة، والمصادقة ثابتة الزمن (جميع الاختبارات الـ 12: 4 في `milestone_tests.rs` + 8 في `milestone_wire_tests.rs`) | `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time --lib milestone::` |

---

## تدريبات أخطاء المترجم (`drills/`)

أربعة ملفات مستقلة لإصلاح مصائد الملكية وآلة الحالة المختومة ومدد الصلاحية وحماية الأسرار:

| التدريب | الملف | خطأ المترجم والهدف الأمني | أمر التحقق |
| --- | --- | --- | --- |
| **تدريب 01** | `drills/01_oneshot_nonce_move.rs` | `E0382` — منع إعادة استخدام `OneShotNonce` عبر دلالات النقل مع إبقاء الحقول خاصة واستدعاء `next_nonce` و`seal_record` في مسار قابل للوصول | `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time --test drills` |
| **تدريب 02** | `drills/02_sealed_key_typestate.rs` | `E0308` — آلة الحالة المختومة `KeyEnvelope<Verified>` مع تصفير `Drop` ومقارنة وسم ثابتة الزمن | `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time --test drills` |
| **تدريب 03** | `drills/03_zero_copy_tlv_lifetime.rs` | `E0515` — تحليل `TLV` صفري النسخ مربوط بمدة صلاحية الإدخال دون `Vec` أو `'static` | `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time --test drills` |
| **تدريب 04** | `drills/04_secret_redaction_no_clone.rs` | `E0277` — تطبيق `Debug` يدوي يحجب `SessionSecret` مع حظر `Clone`/`Copy` وتصفير `Drop` وخصوصية الحقل | `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time --test drills` |

---

## اختبارات العقود والتفاضل وميزانية التخصيص الصفري

- **الاختبار التفاضلي وعقود منع الاختصار (`DrillContract`):**
  ```bash
  cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time --test tlv_differential
  ```
  > **ملاحظة مهمة حول عقد الحساب الآمن (`src/framing.rs` و`src/fuzzing.rs` و`src/binary_vm.rs`):**
  > تفحص عقود الوحدات كل دالة/أسلوب مطلوب **وجميع الدوال المساعدة الخاصة القابلة للوصول منه** ضد
  > `.unwrap()` و`.expect()` و`panic!` و`as usize` والحساب غير المفحوص (`+`/`-`/`*`/`/`/`+=`/`-=`/`*=`/`/=`)
  > — بما في ذلك عدّادات الحلقات ومؤشّرات القراءة والوقود؛ استخدم دائمًا `checked_*` أو `saturating_*`
  > مع `usize::try_from`/`usize::from`.
- **ميزانية التخصيص الصفري (`0 Heap Allocations`):**
  ```bash
  cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time --test allocation_budgets
  ```
- **تشغيل الحزمة كاملةً مع تدقيق Clippy:**
  ```bash
  cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time \
    && cargo clippy --manifest-path exercises/Cargo.toml -p ex-09-constant-time --all-targets -- -D warnings
  ```
