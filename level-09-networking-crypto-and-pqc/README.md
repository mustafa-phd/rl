# المستوى 9: الشبكات عالية الموثوقية، التشفير، والأمن ما بعد الكمّي (كورس مستقل بذاته)

**يؤهّلك هذا الكورس المستقل لبناء بروتوكولات ثنائية ومحلّلات محصَّنة وأنظمة تشفير مقاومة للحواسيب الكمّية بلغة Rust: التحليل الصفري النسخ بسقوف ذاكرة، التشفير المصادَق (`AEAD`) والعمليات ثابتة الزمن (`subtle`) وتصفير الأسرار (`zeroize`).**

وتغطّي الدورة أمن الرموز التشفيرية (`JOSE` والرموز الأمنية `PASETO v4` وإثبات تبادل الرمز `PKCE`)، معايير التشفير المقاوم للكم `NIST PQC` الهجينة (تغليف المفاتيح `X25519 + ML-KEM-768` والتوقيع الرقمي الشبكي `ML-DSA`)، الاختبار العشوائي (`cargo-fuzz`)، ومحلّلات `ELF64` وآلات الشيفرة الوسيطة المحصَّنة.

> **كورس مستقل بذاته:** يمكنك البدء مباشرةً من هذا المستوى كدورة متقدمة في هندسة التشفير التطبيقي وتحليل البروتوكولات الثنائية والاختبار العشوائي تحت `#![forbid(unsafe_code)]`.

## الكفاءات الهندسية المكتسبة بعد الإتمام

- كتابة محلّلات بروتوكولات ثنائية صفرية النسخ (`&'a [u8]`، `split_at_checked`، `Big-Endian`) محمية بسقوف طول ضد استنزاف الذاكرة (`DoS`) دون أي `panic!`.
- تطبيق التشفير المصادَق (`AES-256-GCM`/`ChaCha20-Poly1305`) والمقارنة ثابتة الزمن (`subtle`) وتصفير المفاتيح من الذاكرة (`zeroize`/`write_volatile`) لمنع القنوات الجانبية الزمنية وتسريب الأسرار.
- تدقيق وتنفيذ الرموز التشفيرية: تثبيت خوارزميات التوقيع الرقمي `JWS` ورموز الويب `JWT` وتدوير مجموعة المفاتيح العامة `JWKS`، وترميز ما قبل المصادقة (`PAE`) و `PASETO v4.local`/`v4.public`، والتحقق من `PKCE S256` بزمن ثابت.
- تصميم تبادل مفاتيح هجين مقاوم لهجمات **احصد الآن وفُكّ لاحقًا (`HNDL` — Harvest Now, Decrypt Later)** عبر `X25519 + ML-KEM-768` (معيار `FIPS 203`) وتوقيعات `ML-DSA` (`FIPS 204`) وتوقيعات التجزئة عديمة الحالة `SLH-DSA` (`FIPS 205`).
- تحصين سلسلة التوريد (`cargo-audit`/`cargo-deny`/`cargo-vet`) وبناء أهداف `Arbitrary`/`cargo-fuzz` ومحلّلات `ELF64` وآلات شيفرة وسيطة مقيدة بالوقود (`Fuel`) وسقف المكدس.

---

## الدخول المستقل والمتطلبات المسبقة

- **لمن هذا الكورس؟** لمهندسي أمن الشبكات والتشفير التطبيقي ومطوّري البروتوكولات الثنائية الذين يريدون بناء أنظمة عالية الموثوقية بلا `unsafe`.
- **المتطلبات المسبقة:** إتقان أساسيات Rust والشرائح (`&[u8]`) وإدارة الأخطاء (مراجعة اختيارية: [المستوى 1](../level-01-foundations/README.md) و [المستوى 2](../level-02-domain-and-abstractions/README.md)).
- **كيف تدرسه مستقلًا؟** ادرس الدروس الستة (6 دروس) بالترتيب؛ يبدأ كل قسم أساسي فيها بالمشكلة والتشبيه ثم يعرض شيفرةً واضحةً ومكتملةً يتبعها توضيح الثابت الهندسي والأمني وراء التصميم، مع ملحق تحصين إنتاجي اختياري يمكن تخطيه في القراءة الأولى، ثم نفّذ اختبارات `ex-09-constant-time` وشغّل مثال `secure_session` في `level-09-crypto-pqc`.

---

## مسرد مصطلحات التشفير والشبكات الموحّد

نعتمد في جميع دروس المستوى 9 هذه المصطلحات العربية الواضحة والموحّدة بدل الترجمات الحرفية المربكة:

| المصطلح الإنجليزي | المصطلح العربي المعتمد في المستوى 9 | المعنى المختصر |
| --- | --- | --- |
| **Wire Format** | **صيغة النقل الشبكي** | التمثيل البايتي الصارم للرسالة كما تُرسَل عبر الشبكة |
| **Zero-copy parsing** | **التحليل الصفري النسخ** | استعارة شرائح `&'a [u8]` من المخزن الأصلي دون نسخ أو تخصيص كومة |
| **AEAD** | **التشفير المصادَق مع بيانات مرتبطة** | تشفير يحمي السرية وسلامة النص المشفّر والترويسة (`AAD`) معًا |
| **Dead Store Elimination (`DSE`)** | **حذف الكتابة الميتة** | تحسين يُسقط فيه المترجم مسح الذاكرة إن رأى أنها لن تُقرأ لاحقًا |
| **Affine / Single-use type** | **نوع يُستهلك بالنقل** | نوع يُنقل بالملكية (`move`) مرةً واحدة لمنع تكرار الرقم غير المتكرر (`Nonce`) |
| **HNDL (Harvest Now, Decrypt Later)** | **احصد الآن وفُكّ لاحقًا** | تخزين حركة مشفّرة اليوم لفكّها مستقبلًا بحاسوب كمّي (`CRQC`) |
| **Module-LWE** | **التعلّم مع الخطأ الشبكي (الوحدي)** | المسألة الرياضية التي يقوم عليها أمان `ML-KEM` و `ML-DSA` |
| **Stateful Signatures** | **توقيعات تعتمد على حالة محفوظة** | توقيعات مثل `LMS`/`XMSS` يتلف أمانها عند إعادة استخدام فهرس ورقة |
| **Sanitizers (`ASan`/`TSan`/`MSan`)** | **فاحصات الذاكرة والخيوط** | أدوات حقن وقت الترجمة لكشف أخطاء الذاكرة وسباقات البيانات |
| **Reference Oracle** | **المحلّل المرجعي (للمقارنة التفاضلية)** | تنفيذ بسيط موثوق يُقارَن به المحلّل السريع لاكتشاف الأخطاء الصامتة |
| **Zero-panic invariant** | **انعدام الانهيارات (`0 Panics`)** | ضمان ألّا يُطلق المحلّل أو آلة الشيفرة الوسيطة `panic!` على أي مدخل |

---

## المنهج المرتّب (6 دروس)

| # | الدرس | الخلاصة الهندسية |
| --- | --- | --- |
| 9.1 | [البروتوكولات الثنائية والتحليل الصفري النسخ](./01-binary-protocols-and-zero-copy.md) | برنامج أولي صفري النسخ (`&'a [u8]`، `split_at_checked`)، ترتيب البايتات، سقوف الحمولة، وملحق تحصين الإنتاج الاختياري. |
| 9.2 | [التشفير الكلاسيكي، العمليات ثابتة الزمن، وتصفير الأسرار](./02-classical-crypto-constant-time-and-zeroize.md) | دورة `AES-256-GCM`، إدارة `Nonce`، المقارنة ثابتة الزمن (`subtle`)، تصفير الأسرار (`zeroize`)، وملحق القنوات الجانبية وآلة `Nonce` أحادية الاستخدام والالتزام الرباعي (`CMT-4`) الاختياري. |
| 9.2ب | [أمن الرموز التشفيرية (`JWT`/`JWS`/`JWE`، `PASETO v4`، و `PKCE S256`)](./02b-cryptographic-token-security-jwt-paseto-oauth.md) | ختم وفتح `PASETO v4.local` بـ `token_primitives`، صيغ `JOSE`، تأطير `PAE`، `PKCE S256` بزمن ثابت، وملحق تحصين الإنتاج الاختياري. |
| 9.3 | [التهديدات الكمّية والتشفير ما بعد الكمّي (`PQC`)](./03-quantum-threats-and-post-quantum-crypto.md) | تغليف وفك تغليف `ML-KEM-768` (`FIPS 203`)، أثر `Shor`/`Grover` و `HNDL`، الهجين `X25519 + ML-KEM-768`، وتوقيعات `ML-DSA`/`SLH-DSA` وملحق الإنتاج الاختياري. |
| 9.4 | [الاختبار العشوائي (`cargo-fuzz`) وتحصين سلسلة التوريد](./04-fuzzing-and-supply-chain-hardening.md) | اختبار محلّل بلا `panic!`، `libFuzzer`/`AFL++`/`Arbitrary`، `Cargo.lock`/`audit`/`deny`/`vet`، وملحق فاحصات الذاكرة والخيوط والبناء القابل لإعادة الإنتاج الاختياري. |
| 9.5 | [محلّلات الصيغ الثنائية المحصَّنة (`ELF64`) وآلات الشيفرة الوسيطة الآمنة](./05-hardened-binary-parsers-and-bytecode-vms.md) | تحليل صفري النسخ لترويسات `ELF64` (`PT_LOAD` و `W^X`)، آلة شيفرة وسيطة مقيدة بالوقود والمكدس والفيضان، وملحق فحوصات الإنتاج الاختياري. |

---

## المختبر العملي وأوامر التحقق

> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع (المجلد الذي يحتوي على `README.md` الرئيسي ومجلدَي `examples/` و `exercises/`).

### الحزم المرجعية القابلة للتشغيل (`examples` — للمقارنة بعد الحل فقط)

> **تنبيه منهجي:** الحزم التالية **حزم مرجعية للمقارنة بعد الحل، لا بديلًا عن التنفيذ**؛ ابدأ دائمًا بتنفيذ مختبر البداية `ex-09-constant-time` وتدريبات `drills/` ومشروع المرحلة `milestone.rs` بنفسك قبل مراجعتها.

- مختبر التأطير الثنائي (`framing`)، `AES-256-GCM` و`subtle`/`zeroize` (`aead`)، اشتقاق `HKDF-SHA256` (`hkdf`)، `ML-KEM-768`/`ML-DSA-65` (`pqc` بما في ذلك جدول نقاط الرتبة المنخفضة القياسي `X25519_LOW_ORDER_POINTS` وفق `RFC 7748` كمصدر حقيقة واحد)، محلّل `ELF64` وآلة الشيفرة الوسيطة (`binary_vm`)، ووحدة `tokens` (مرجع مقارنة): [`../examples/level-09-crypto-pqc/`](../examples/level-09-crypto-pqc/)
- مختبر أهداف الاختبار العشوائي الخام والواعية بالبنية (`Arbitrary`) والمحلّلات المرجعية التفاضلية واختبارات التراجع الحتمية (`framing`، `aead`، `pqc` الذي يستورد `level_09_crypto_pqc::pqc::X25519_LOW_ORDER_POINTS` مباشرةً دون نسخ جدول البايتات، `tokens`، `tokens_paseto_into`، `binary_vm` — مرجع مقارنة): [`../examples/level-09-fuzz/`](../examples/level-09-fuzz/)
- مختبر بدائيات نظافة الأسرار المشتركة تحت `#![forbid(unsafe_code)]` (`ZeroizeOnDrop` وحجب `Debug` والمقارنة ثابتة الزمن بـ `subtle`، و `AesGcmNonceCounter`/`AesGcmOutboundNonce`/`AesGcmInboundNonce`، وميزة `hmac-framing` الاختيارية لوحدة `hmac_framing` — وتُعيد `level-09-crypto-pqc` تصدير `CtDigest32` و `SecretBuffer` و `SecretKeyBytes` منها؛ مرجع مقارنة): [`../examples/secret-primitives/`](../examples/secret-primitives/)
- مختبر بدائيات الرموز التشفيرية (`JWT`/`JWS HS256` و`EdDSA`، `CanonicalEd25519Key`، تأطير `PAE`، `PASETO v4.local` و`PASETO v4.public`، و `PKCE S256` بزمن ثابت — مرجع مقارنة): [`../examples/token-primitives/`](../examples/token-primitives/)

```bash
cargo test --locked --manifest-path examples/Cargo.toml -p secret-primitives --all-features
cargo test --locked --manifest-path examples/Cargo.toml -p level-09-crypto-pqc
cargo test --locked --manifest-path examples/Cargo.toml -p level-09-fuzz
cargo test --locked --manifest-path examples/Cargo.toml -p token-primitives
cargo run --locked --manifest-path examples/Cargo.toml \
  -p level-09-crypto-pqc --example secure_session
```

### مختبر البداية العملي ومشروع المرحلة (`exercises` — 59 اختبارًا فاشلًا عمدًا + 6 اختبارات توثيقية `compile_fail`)

- الحزمة: [`../exercises/ex-09-constant-time/`](../exercises/ex-09-constant-time/) وتضم **59 اختبارًا** (**42 وحدة** و**17 تكامل** تشمل `tokens_tests` و`drills` و`tlv_differential` و`allocation_budgets`)، مع **6 اختبارات توثيقية `compile_fail`** (`BoundedFrame` و`GatewayPolicy` و`VerifiedGatewayRequest` و`JwtPolicy` و`PasetoV4Frame` و`HybridSessionContext`) تغطّي التأطير و`ct_eq`/`ct_select` و`SecretBuf<N>` و`PQC` و`fuzz_parse_tlv` و`ELF64`/`VM` و`PAE`/`JWT`/`PKCE` و`milestone.rs`.

```bash
cargo test --locked --manifest-path exercises/Cargo.toml -p ex-09-constant-time
```

---

## مشروع المرحلة وقائمة التحقق من الإتقان

- **المخرج العملي (Standalone Milestone):** نفّذ بوابة التحقق المحصَّنة غير المحلولة في `exercises/ex-09-constant-time/src/milestone.rs` (فكّ إطار ثنائي صفري النسخ + استخراج سجلات النوع والطول والقيمة `TLV` + تحقق `JWT` + ربط `PAE` بسياق جلسة `X25519 + ML-KEM-768` + مقارنة وسم ثابتة الزمن تحت `#![forbid(unsafe_code)]`).
- **التمارين والتشخيص والمقارنة:** أكمل التمارين الأساسية، وأصلح **4 ملفات تشخيص أخطاء المترجم** في `exercises/ex-09-constant-time/drills/` — ثم قارن حلّك بالحزم المرجعية [`../examples/level-09-crypto-pqc/`](../examples/level-09-crypto-pqc/) و [`../examples/level-09-fuzz/`](../examples/level-09-fuzz/) و [`../examples/secret-primitives/`](../examples/secret-primitives/) و [`../examples/token-primitives/`](../examples/token-primitives/).
- **أمر معيار الإنجاز (يفشل على المستودع النظيف حتى تُكمل الحل بالكامل):**

```bash
cargo test --locked --manifest-path exercises/Cargo.toml -p ex-09-constant-time \
  && cargo clippy --locked --manifest-path exercises/Cargo.toml \
    -p ex-09-constant-time --all-targets -- -D warnings
```

### قائمة الإتقان الذاتي

- [ ] تجتاز جميع الاختبارات (59 اختبارًا) في `ex-09-constant-time` (**42 اختبار وحدة** و **17 اختبار تكامل** تشمل `tests/tokens_tests.rs` و `tests/drills.rs` و `tests/tlv_differential.rs` و `tests/allocation_budgets.rs`) بالإضافة إلى اختبارات `compile_fail` التوثيقية الستة (6 اختبارات) دون تعديل تأكيدات الاختبار.
- [ ] تصلح جميع ملفات تشخيص أخطاء المترجم الأربعة (4 ملفات) في `exercises/ex-09-constant-time/drills/` (`E0382`/`E0308`/`E0515`/`E0277`).
- [ ] تشرح لماذا يمنع اشتقاق المفاتيح (`HKDF`) فوق `(X25519 || ML-KEM-768)` فشل الجلسة حتى لو كُسرت إحدى الخوارزميتين مستقبلًا.
- [ ] تكتب محلّل `TLV`/`ELF64` يتحقق من الحدود بـ `split_at_checked` والحساب المفحوص دون أي `panic!`.
- [ ] تطبّق تأطير `PAE` وتتحقق من ترويسات ومطالبات `JWT` و `PKCE S256` بزمن ثابت.

---

## التنقّل

- **المستوى السابق:** [المستوى 8: الأداء، التحليل (Profiling)، والمعالجة المتجهية (`SIMD`)](../level-08-performance-profiling-simd/README.md)
- **الدليل الشامل:** [الصفحة الرئيسية للمرجع](../README.md)
- **المستوى التالي:** [المستوى 10: أنظمة التشغيل، `no_std`، وبرامج النواة `eBPF`](../level-10-os-nostd-and-ebpf/README.md)
