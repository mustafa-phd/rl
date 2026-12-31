# مختبر المستوى 1 (`ex-01-ownership`): الملكية، الاستعارة، مدد الصلاحية، وحجب الأسرار

مختبر بداية عملي بصياغة **المستوى 1 فقط** (بلا `struct`/`enum`/`impl`/`trait`/`Option`/`Result`/`?`/`Cow`/`HashMap`/`Cell`/مُغلَّفات، وبلا `unsafe`) وبصفر تبعيات وقت تشغيل (`[dependencies]` فارغ).
تُفعَّل حراسة العقود وشجرة البنية النحوية (`AST`) عبر `ex-guard-kit` في `[dev-dependencies]` تلقائيًا عند تشغيل الاختبارات.

## أوامر التشغيل والتحقق

```bash
# 1) تشغيل اختبارات المختبر مع حراسة العقود وشجرة البنية النحوية (AST) المفعّلة تلقائيًا
cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership

# تشغيل تمرين درس واحد أو مرحلة واحدة فقط:
cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership lesson_1_1
cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership stage1

# 2) معيار الإنجاز النهائي (بصفر تعديل يدوي على السمات):
cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership \
  && cargo clippy --manifest-path exercises/Cargo.toml -p ex-01-ownership --all-targets -- -D warnings
```

---

## خريطة المسار التدرّجي (23 اختبار بداية + 2 اختبار توثيق `compile_fail` — الإجمالي 25 اختبارًا)

يضمّ المختبر **23 اختبار بداية فاشلًا عمدًا** (**21 اختبار وحدة** في `src/` و**اختبارَي تكامل**: `tests/drills.rs` و`tests/allocation_budgets.rs` للتحقق من انعدام التخصيص على الكومة في الدوال الصفرية النسخ) و**2 اختبار توثيق `compile_fail`** تنجح وقت الترجمة، بإجمالي **25 اختبارًا** عبر `cargo test`.

### 1. تمارين سريعة لكل درس (`src/lesson_drills.rs` — 4 اختبارات)

طبّق كل تمرين فور إتمام درسه قبل الانتقال إلى التمارين المركّبة:

| الدرس | الدالة | المفهوم المُطبَّق | أمر الاختبار السريع |
| --- | --- | --- | --- |
| **1.1** | `lesson_drills::kilobytes_to_bytes` | الأنواع العددية الصحيحة والتوسيع الآمن (`u32` إلى `u64`) | `cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership lesson_1_1` |
| **1.2** | `lesson_drills::classify_http_status` | التعبيرات و`match` بالنطاقات (`..=`) | `cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership lesson_1_2` |
| **1.3** | `lesson_drills::take_and_count_bytes` | الملكية ونقل `String` دون `.clone()` | `cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership lesson_1_3` |
| **1.4** | `lesson_drills::sum_and_double_in_place` | الشرائح المتغيرة `&mut [i32]` وفكّ المرجع `*n` | `cargo test --manifest-path exercises/Cargo.toml -p ex-01-ownership lesson_1_4` |

---

### 2. المراحل التدرّجية الأربع لبناء `redact_secret_into` (`src/redaction.rs` — 4 اختبارات)

بدل كتابة ماسح معجمي طويل دفعةً واحدة، أنجز المراحل الأربع بالترتيب بصياغة المستوى 1 الخالصة (`out: &mut String` وإرجاع `bool`) ثم اجمعها في `redact_secret_into` داخل `src/lib.rs` (وعند الوصول إلى الدرس 2.4 طبّق نسخة `Cow<'a, str>` الصفرية النسخ في [`exercises/ex-02-typestate/src/redaction.rs`](../ex-02-typestate/src/redaction.rs)):

| المرحلة | الدالة | المدخلات النموذجية | المخرج المتوقّع | حالات حدّية وتلميحات |
| --- | --- | --- | --- | --- |
| **المرحلة 1: أزواج KV** | `redaction::redact_kv_stage1` | `AWS_SECRET_ACCESS_KEY=abc123`, `secret=ab,cd`, `secret="a b"`, `token=\nnext=ok` | `AWS_SECRET_ACCESS_KEY=[REDACTED]`, `secret=[REDACTED]`, `secret="[REDACTED]"`, `token=[REDACTED]\nnext=ok` | أفرغ `out` أولًا (`out.clear()`)، وأعد `false` مع نسخ السطر كما هو عند خلوّه من مفاتيح حساسة. قسّم اسم المفتاح عند `_`/`-`/`.` وحدود `camelCase` لرفض `notasecret=1` و`key=id`. لا تعبر `\n` بعد `=`. |
| **المرحلة 2: سلاسل JSON** | `redaction::redact_json_strings_stage2` | `{"secret":"abc"}`, `{"outer":{"api_key":"a\"b\\c","user":"alice"}}`, `{"secret":\n  "top"}` | `{"secret":"[REDACTED]"}`, `{"outer":{"api_key":"[REDACTED]","user":"alice"}}`, `{"secret":\n  "[REDACTED]"}` | حافظ على علامتي الاقتباس `"[REDACTED]"` ليظل JSON صالحًا. عند مسح سلسلة JSON تخطّى `\"` و`\\`، وتخطّى مسافات RFC 8259 (`' '`, `'\t'`, `'\n'`, `'\r'`) بين المفتاح و`:` والقيمة. |
| **المرحلة 3: حاويات JSON** | `redaction::redact_json_containers_stage3` | `{"secrets": ["s1", "s2"], "public": "ok"}`, `{"secret": {"value": "x"}, "ok": true}` | `{"secrets": "[REDACTED]", "public": "ok"}`, `{"secret": "[REDACTED]", "ok": true}` | استخدم عدّاد عمق (`depth`) تكراري لتوازن `[`/`]` و`{`/`}` مع تجاهل الأقواس داخل السلاسل المقتبسة. عند الحاويات غير المغلقة افشل بإغلاق آمن دون `panic!`. |
| **المرحلة 4: مخططات المصادقة** | `redaction::redact_auth_schemes_stage4` | `Authorization: Bearer eyJ.123`, `Authorization: Bearer "tok"`, `Basic "b64"`, `Token 't'` | `Authorization: Bearer [REDACTED]`, `Authorization: Bearer "[REDACTED]"`, `Basic "[REDACTED]"`, `Token '[REDACTED]'` | طابق أسماء المخططات (`Bearer`, `Basic`, `Token`, `Digest`) دون حساسية لحالة الأحرف على حدود الكلمة، واحفظ اسم المخطط والمسافات وعلامات الاقتباس إن وُجدت. |

---

### 3. التمارين الأساسية (`src/lib.rs` — 11 اختبارًا) وتحدي الإنجاز (`src/milestone.rs` — اختباران)

- أكمل التمارين الأساسية في `src/lib.rs` (بما فيها `longest_slice`، `safe_utf8_prefix`، `split_key_value`، `append_without_cloning`، `push_ref`، `safe_join`، `take_field`، `redact_secret_into`، `parse_and_redact_record`، `redact_lines_into`، `parse_kv_records`، `split_borrow_add`، `reborrow_and_append`، `measure_transformed_local`، `push_indexed_node`، `collect_index_chain`).
- أكمل مشروع المرحلة في `src/milestone.rs` (`scan_log_file` على دفعة سجلّات في الذاكرة بصياغة المستوى 1 الخالصة، أما نسخة قراءة الملفات من القرص عبر `Result` و`?` و`HashMap` فانتقلت إلى [`exercises/ex-03-errors-and-macros/src/log_scanner.rs`](../ex-03-errors-and-macros/src/log_scanner.rs) بعد دروس المستوى 3).

---

### 4. تدريبات إصلاح أخطاء المترجم (`drills/*.rs` — اختبار التكامل `drills_compile_and_pass`)

| الملف | خطأ المترجم | المفهوم الأساسي |
| --- | --- | --- |
| `drills/01_move_and_borrow.rs` | `E0382` | الاستعارة بدل نقل الملكية أو الاستنساخ |
| `drills/02_split_borrow.rs` | `E0499` | تقسيم الشرائح المتغيرة بأمان (`split_at_mut`) |
| `drills/03_write_lifetimes.rs` | `E0106` | كتابة مدد الصلاحية الصريحة وفصل عمر `&mut` عن `'a` |
| `drills/04_reborrow_and_nll.rs` | `E0382` / `E0502` | إعادة الاستعارة الصريحة (`&mut *r`) و`NLL` |
| `drills/05_variance_and_hrtb.rs` | `E0597` | مؤشّر الدالة `for<'a> fn(&'a str) -> &'a str` وفصل عمر `&mut` الخارجي عن `'a` الثابت (`Invariant`) |
