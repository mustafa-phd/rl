# 9.3 التهديدات الكمّية والتشفير ما بعد الكمّي (`Quantum Threats & PQC`)

الحاسوب الكمّي واسع النطاق القادر على تصحيح الأخطاء (**CRQC — Cryptographically Relevant Quantum Computer**) يكسر خوارزميات المفتاح العام الكلاسيكية (**RSA** و **DH** و **ECDH/X25519** و **ECDSA/Ed25519**) بالكامل بزمن متعدد الحدود عبر **خوارزمية شور (Shor's Algorithm)**، بينما يقتصر تأثيره على التشفير المتماثل والتجزئة على تسريع تربيعي نظري عبر **خوارزمية غروفر (Grover's Algorithm)**.

وبسبب تهديد **"احصد الآن وفُكّ التشفير لاحقًا" (Harvest-Now-Decrypt-Later — HNDL)**، يصبح الانتقال اليوم إلى **تبادل المفاتيح الهجين (`X25519 + ML-KEM-768`)** أولوية هندسية فورية للبيانات طويلة الأمد، متبوعًا بالانتقال المدروس إلى توقيعات **NIST FIPS 204 (`ML-DSA`)** و **FIPS 205 (`SLH-DSA`)**.

**خريطة الدرس:** نبدأ بنموذج التهديد الكمّي (`Shor`/`Grover`/`HNDL`) والحدس الرياضي للشبكات والتجزئة، ثم نعرض جدول معاملات `FIPS 203/204/205` ومعمارية التشفير الهجين (`X25519 + ML-KEM-768`)، ونختم بمُجمِّع مفاتيح هجين متدرّج مع التصفير.

## 1. نموذج التهديد والواقع الكمّي: شور مقابل غروفر وفرز مخاطر HNDL

### خوارزمية شور (`Shor's Algorithm`): كسر رياضي كامل للمفتاح العام الكلاسيكي
تعتمد كل أنظمة المفتاح العام الكلاسيكية المنشورة اليوم على مسألتين من عائلة **مسألة الزمرة الجزئية المخفية الأبيلية (Abelian Hidden Subgroup Problem)**:
- **تحليل الأعداد الصحيحة الكبيرة (Integer Factorization):** أساس **RSA**.
- **اللوغاريتم المتقطع (Discrete Logarithm — DLP / ECDLP):** أساس **DH** و **ECDH (`X25519`/`P-256`)** و **ECDSA** و **Ed25519**.

تستخدم خوارزمية شور **تحويل فورييه الكمّي (Quantum Fourier Transform — QFT)** لإيجاد دورة دالة دورية (**Period Finding**) بـ $O(\log N)$ كيوبت منطقي و $O((\log N)^3)$ بوابة كمّية بدل الزمن تحت الأسي (GNFS) أو الأسي كلاسيكيًا.

النتيجة الهندسية الحاسمة: **مضاعفة طول مفتاح RSA (مثل 2048 → 4096 بت) لا تمنح أمانًا ضد شور**؛ لأن كسر شور وعمليات RSA الكلاسيكية ينموان بشكل متعدد الحدود (Polynomial) مع عدد البتات فتزداد تكلفة الهجوم بعامل محدود فقط بدل النمو الأسي. الحل الوحيد هو تغيير الأساس الرياضي بالكامل إلى مسائل لا تكسرها QFT (مثل الشبكات **Lattices** أو دوال التجزئة **Hash Functions**).

### خوارزمية غروفر (`Grover's Algorithm`): التسريع التربيعي وحدوده العملية
توفّر خوارزمية غروفر بحثًا في فضاء غير مهيكل حجمه $N = 2^k$ بتكلفة $O(\sqrt{N}) = O(2^{k/2})$ استعلامًا لدالة التشفير (Oracle):
- نظريًا، ينخفض أمان مفتاح متماثل بطول $k$ بت إلى $k/2$ بت؛ لذلك ينخفض **`AES-128`** إلى $2^{64}$ عملية كمّية (غير كافٍ على المدى البعيد)، بينما يحتفظ **`AES-256`** و **`ChaCha20-Poly1305` (256-bit)** بهامش $2^{128}$ عملية كمّية.
- **الحدود الفيزيائية والعملية لغروفر:**
  - خوارزمية غروفر **تسلسلية بطبيعتها (Inherently Serial)**؛ إذا وزّعت البحث على $P$ حاسوبًا كمّيًا متوازيًا فإنك تحصل على تسريع قدره $\sqrt{P}$ فقط وليس $P$ (أي أن عمق الدائرة الكمّية يظل $O(\sqrt{N/P})$).
  - ومع تكلفة بوابات تصحيح الأخطاء الكمّية (Surface Code Overhead)، يبقى تشغيل دائرة بعمق $2^{64}$ (لـ AES-128) أو $2^{128}$ (لـ AES-256) أمرًا فلكيًا عمليًا — لكن معايير الهندسة الأمنية عالية الموثوقية تعتمد مفاتيح **256-bit** و **SHA-384 / SHA-512 / SHA3-384 / SHA3-512** لإغلاق أي جدل حول هامش الأمان طويل الأمد.
- **دوال التجزئة (`Preimage` مقابل `Collision`):** تحت غروفر، تحتفظ تجزئة 256-bit (`SHA-256` / `SHA3-256`) بمقاومة إيجاد الأصل (**Preimage**) قدرها **128-bit** (تُنصف من 256-bit). أما إيجاد التصادم (**Collision**) فتبلغ تكلفته كلاسيكيًا $2^{128}$ (مفارقة عيد الميلاد)، ولا يحقق الكمّ سوى تسريع محدود ($O(2^{n/3})$ نظريًا بخوارزمية BHT مع ذاكرة كمّية ضخمة qRAM، أو $O(2^{2n/5})$ دون qRAM)؛ ومع ذلك يُفضَّل **SHA-384 / SHA-512 / SHA3-384 / SHA3-512** للبروتوكولات ذات عمر السرية الطويل.

### جدول مقارنة التهديدات الكمّية والبدائل المعيارية

| الفئة / الخوارزمية | التهديد الكمّي | التأثير النظري والعملي | البديل المعياري الآمن كمّيًا |
| --- | --- | --- | --- |
| **RSA / DH / ECDH (X25519)** | **خوارزمية شور (Shor)** | كسر كامل بزمن متعدد الحدود (إيجاد الدورة بـ QFT) | **ML-KEM (Kyber — FIPS 203)** — تغليف مفاتيح بالشبكات (`Module-LWE`) |
| **RSA-Sign / ECDSA / Ed25519** | **خوارزمية شور (Shor)** | تزوير التوقيعات واستخراج المفتاح الخاص بالكامل | **ML-DSA (Dilithium — FIPS 204)** أو **SLH-DSA (SPHINCS+ — FIPS 205)** |
| **AES-128** | **خوارزمية غروفر (Grover)** | تسريع تربيعي يُنصف بتّات الأمان (`128 → 64`) مع قيد عمق الدائرة التسلسلية | **AES-256** أو **ChaCha20-Poly1305 (256-bit)** (يبقى 128-bit أمانًا كمّيًا) |
| **SHA-256** | **غروفر** (بحث عكسي) | تحتفظ تجزئات 256-bit بمقاومة Preimage قدرها 128-bit (تُنصف من 256-bit) | **SHA-384 / SHA-512 / SHA3-384 / SHA3-512** لهامش أمان أكبر طويل الأمد |

### فرز مخاطر "احصد الآن وفُكّ التشفير لاحقًا" (`HNDL` — متباينة موسكا)
يحكم توقيت الهجرة ما يُعرف بـ **متباينة موسكا (Mosca's Inequality)**: إذا كانت مدة سرية البيانات المطلوبة هي $x$ سنة، والزمن اللازم لترحيل أنظمتك إلى PQC هو $y$ سنة، والزمن المتبقي لظهور CRQC هو $z$ سنة، فإنك في خطر فعلي **اليوم** متى ما كان $x + y > z$. هذا يفرض **فرزًا هندسيًا واضحًا** بين فئتين:

| نوع العملية التشفيرية | هل تتأثر بـ HNDL بأثر رجعي؟ | الأولوية الهندسية | السبب الدقيق |
| --- | --- | --- | --- |
| **تبادل المفاتيح (`KEM` / TLS / VPN)** | **نعم — فورًا** | **عاجلة اليوم (P0)** | أي حركة شبكة مسجَّلة اليوم يمكن تخزينها وفك تشفيرها بعد 10–15 سنة عند توفر CRQC. |
| **التوقيعات الرقمية قصيرة العمر (TLS Leaf Certs / JWT)** | **لا (بأثر رجعي)** | **متوسطة (P1)** | المهاجم لا يستطيع تزوير مصافحة TLS حدثت في الماضي إلا إذا امتلك CRQC **أثناء** حدوث المصافحة. |
| **توقيعات البنية طويلة العمر (Root CA / Firmware / HSM Boot)** | **تتأثر بطول دورة التحديث** | **عالية التخطيط (P0/P1)** | الأجهزة المدمجة وجذور الشهادات تعيش 10–20 سنة دون استبدال سهل؛ تأخير دعم التحقق من PQC يعرّضها لانتحال التحديثات مستقبلاً. |

---

## 2. الحدس الرياضي من المبادئ الأولى: الشبكات (`Lattices`) مقابل التجزئة (`Hash-Based`)

### أ. التشفير القائم على الشبكات: `ML-KEM` (`Module-LWE`) و `ML-DSA` (`Fiat-Shamir with Aborts`)
- **`ML-KEM` (التعلّم مع الضوضاء الوحدوية — `Module-LWE`):**
  لو أعطيتك نظام معادلات خطية نقيًا $\mathbf{b} = \mathbf{A}\mathbf{s} \pmod q$ ، فالحذف الغاوسي (Gaussian Elimination) يحله بسهولة ويستخرج المتجه السري $\mathbf{s}$ . الفكرة الجوهرية في **LWE** هي إضافة متجه **ضوضاء صغيرة عشوائية** $\mathbf{e}$ :

  $$
  \mathbf{b} = \mathbf{A}\mathbf{s} + \mathbf{e} \pmod q
  $$

  إضافة هذه الضوضاء الصغيرة تجعل إيجاد $\mathbf{s}$ مكافئًا لمسألة إيجاد **أقصر متجه في شبكة متعددة الأبعاد (Shortest Vector Problem — SVP)**، وهي مسألة لا توجد لها خوارزمية كلاسيكية ولا كمّية فعالة. في `ML-KEM` تُجرى العمليات داخل حلقة كثيرات حدود $R_q = \mathbb{Z}_q[X]/(X^{256}+1)$ مع $q = 3329$ ، مما يتيح تسريع الضرب عبر **التحويل النظري العددي (NTT)** بزمن $O(n \log n)$ ويجعل تغليف وفك تغليف `ML-KEM-768` يستغرق عشرات الميكروثواني فقط!

  كما يضيف المعيار تحويل **Fujisaki-Okamoto (FO)** لتحقيق أمان **IND-CCA2** (فك التغليف يُعيد التغليف داخليًا للتحقق، وفي حال التلاعب يُرجع سرًا زائفًا حتميًا بدل خطأ صريح لتجنب هجمات أوراكل).
  - **تحقق معاملات مفتاح التغليف (`FIPS 203 §7.2`) واستيراد `dk` (`FIPS 203 §7.3`):** يُلزم المعيار (`§7.2`) بفحص كل معامل `12-bit` في مفتاح التغليف (`ek`) للتأكد أنه أصغر قطعيًا من $q = 3329$ قبل التغليف ورفض أي قيمة في `[3329..4095]` فورًا. كما يُلزم **`FIPS 203 §7.3`** عند استيراد مفتاح فك التغليف (`dk`) بالتحقق من تطابق بصمة **`H(ek)`** المضمَّنة داخله مع تجزئة الجزء العام `ek` لمنع مفاتيح تالفة أو مشوّهة.
  - **قناة `KyberSlash` الجانبية:** كشفت ثغرة **`KyberSlash`** أن استخدام تعليمة القسمة الصحيحة (`/` أو `%`) أثناء ضغط/فك ضغط المعاملات يُسرّب المفتاح السري عبر التوقيت المتغير لتعليمة `DIV` على المعالجات (يعتمد زمنها على المقسوم السري)؛ الحل الإلزامي هو استبدال القسمة بضرب **Barrett** أو **Montgomery** ثابت الزمن بلا تفرّع أو قسمة.
- **`ML-DSA` (`Fiat-Shamir with Aborts` + `Module-LWE / Module-SIS`):**
  لإنتاج توقيع دون كشف المتجه السري $\mathbf{s}$ ، يختار الموقّع متجهًا عشوائيًا مؤقتًا $\mathbf{y}$ ، ويحسب تحديًا بالتجزئة $c = H(\mathbf{w}_1, \mu)$ ، ثم يكوّن الاستجابة $\mathbf{z} = \mathbf{y} + c\mathbf{s}$ .

  **التفصيل الأمني الحاسم:** إذا وقع $\mathbf{z}$ قريبًا من حواف النطاق المسموح، فقد يسرّب توزيعه الإحصائي اتجاه المفتاح السري $\mathbf{s}$ عبر آلاف التوقيعات؛ لذلك يطبّق `ML-DSA` **أخذ العينات بالرفض (Rejection Sampling / Aborts)** — إذا خرج $\mathbf{z}$ عن الحد الآمن يرفض المحاولة ويعيدها بعشوائية جديدة حتى يصبح توزيع التوقيع مستقلاً إحصائيًا عن المفتاح السري.
  - **أوضاع التوقيع في `FIPS 204` (`Hedged` مقابل `Deterministic`):** يعتمد المعيار افتراضيًا الوضع **المُحصَّن (`Hedged`)** حيث يخلط 32 بايت عشوائية من `CSPRNG` (`rnd`) مع الرسالة والمفتاح لصدّ هجمات حقن الأعطال (`Fault Injection`) والقنوات الجانبية التفاضلية، بينما يضبط الوضع **الحتمي (`Deterministic`)** قيمة `rnd = 0^{32}` للاختبارات المتكررة أو البيئات عديمة `RNG` (لذا يُفضَّل `Hedged` في الإنتاج).
  - **وضع `HashML-DSA`:** للرسائل الضخمة أو التوقيع عبر `HSM` يوفّر المعيار **`HashML-DSA`** (تجزئة مسبقة مع معرّف **OID** صريح لفصل النطاق ومنع خلط توقيع `Pure ML-DSA` مع `HashML-DSA`).

> **حدود التشبيه الهندسي:** تشبيه الشبكة بـ "نقاط متباعدة في فضاء ثلاثي الأبعاد مع ضوضاء صغيرة" يساعد على تصور صعوبة إيجاد أقرب نقطة، لكنه **ينهار** عند التنفيذ الفعلي لأن الحسابات ليست أعدادًا حقيقية في $\mathbb{R}^3$ بل كثيرات حدود بدرجة 256 في حقل منتهٍ modulo $q$ (حيث الأبعاد الفعالة 512–1024)، وأي خطأ بسيط في التوزيع الإحصائي للضوضاء أو مقارنة معاملات الرفض بزمن غير ثابت يفتح قناة جانبية تكسر النظام بالكامل.

### ب. التوقيعات غير الحالاتية القائمة على التجزئة: `SLH-DSA` (`SPHINCS+`)
بخلاف الشبكات التي تعتمد على افتراض رياضي أحدث نسبيًا، يعتمد **`SLH-DSA` (FIPS 205)** على **أمان دالة التجزئة فقط (`SHA2` أو `SHAKE`)**:
- **توقيعات المرة الواحدة (`WOTS+`):** سلاسل تجزئة متتالية تسمح بتوقيع رسالة واحدة فقط لكل ورقة في الشجرة؛ إعادة استخدام نفس الورقة تكشف المفتاح.
- **توقيعات القليل من المرات (`FORS`):** توقّع الرسالة نفسها دون الحاجة لحفظ عدّاد حالة (**Stateless**)، لأن `SLH-DSA` يختار ورقة شبه عشوائية من شجرة عملاقة جدًا (**Hypertree** من أشجار Merkle متعددة الطبقات) بحيث يكون احتمال تصادم ورقتين مهملًا تشفيريًا.
- **المفاضلة بين `s` (Small) و `f` (Fast):** متغيرات **`s`** تستخدم طبقات أقل وأشجارًا أعمق فتُنتج **توقيعًا أصغر بكثير** لكنها أبطأ في التوقيع؛ أما متغيرات **`f`** فتستخدم طبقات أكثر وأشجارًا أقل عمقًا فتُنتج **توقيعًا أسرع بـ 10–20×** مقابل حجم توقيع أكبر بنحو الضعف.

### ج. مستجدات معايير PQC (2025–2026): التنويع الرياضي والتوقيعات الحالاتية

| الخوارزمية / المعيار | الأساس الرياضي والوضع القياسي | أين تتفوّق؟ وأين يكمن الخطر التنفيذي؟ |
| --- | --- | --- |
| **`HQC`** | تشفير قائم على الأكواد (**Code-Based KEM**)؛ اختارته **NIST في مارس 2025** كخيار احتياطي (`Backup KEM`) بجانب `ML-KEM` | يوفّر تنويعًا رياضيًا مستقلًا عن الشبكات (`Lattices`) تحسبًا لأي اختراق غير متوقع لـ `Module-LWE`؛ أحجام مفاتيحه ونصوصه المشفّرة أكبر من `ML-KEM` |
| **`FN-DSA` (`Falcon` — مسودة FIPS 206)** | شبكات **NTRU** (مشتقة من خوارزمية `Falcon`) | توقيعات مدمجة جدًا (~666 B عند Cat 1 — أصغر بكثير من `ML-DSA`)، لكن **تنفيذها ثابت الزمن شديد التعقيد** لاعتمادها على حسابات فاصلة عائمة دقيقة (`Floating-Point`) وعينات غاوسية حساسة للقنوات الجانبية |
| **`LMS` / `XMSS` (`NIST SP 800-208`)** | توقيعات **حالاتية** قائمة على التجزئة (**Stateful Hash-Based Signatures**) | سريعة التحقق وبصمتها صغيرة جدًا مما يجعلها مثالية لـ **توقيع البرمجيات الثابتة (`Firmware Signing`)**؛ لكنها **حالاتية**: إعادة استخدام نفس فهرس الورقة مرة واحدة (مثل استعادة نسخة احتياطية للمفتاح) تكشف المفتاح الخاص بالكامل، لذا تُدار حصريًا داخل `HSM` |

---

## 3. جدول المعاملات والأحجام المعيارية الكامل (FIPS 203 / 204 / 205)

| المعيار والخوارزمية | فئة NIST | المفتاح العام (`pk`) | المفتاح الخاص (`sk`) | النص المشفّر / التوقيع (`ct`/`sig`) | السمة التشغيلية والاستخدام الأمثل |
| --- | --- | ---: | ---: | ---: | --- |
| **`ML-KEM-512`** (FIPS 203) | Cat 1 (~AES-128) | `800 B` | `1,632 B` | `768 B` (`ss = 32 B`) | أصغر حجمًا؛ للبيئات المقيَّدة جدًا فقط |
| **`ML-KEM-768`** (FIPS 203) | Cat 3 (~AES-192) | `1,184 B` | `2,400 B` | `1,088 B` (`ss = 32 B`) | **الخيار القياسي الموصى به** (TLS 1.3 `X25519MLKEM768`) |
| **`ML-KEM-1024`** (FIPS 203) | Cat 5 (~AES-256) | `1,568 B` | `3,168 B` | `1,568 B` (`ss = 32 B`) | أقصى هامش أمان (بيانات سيادية/حساسة جدًا) |
| **`ML-DSA-44`** (FIPS 204) | Cat 2 | `1,312 B` | `2,560 B` | `2,420 B` | سريع وصغير نسبيًا؛ شهادات وتوقيعات عالية التردد |
| **`ML-DSA-65`** (FIPS 204) | Cat 3 | `1,952 B` | `4,032 B` | `3,309 B` | **الخيار القياسي الموصى به** لمعظم التطبيقات و PKI |
| **`ML-DSA-87`** (FIPS 204) | Cat 5 | `2,592 B` | `4,896 B` | `4,627 B` | أعلى مستوى أمان لشهادات الجذر والحزم الحرجة |
| **`SLH-DSA-128s`** (FIPS 205) | Cat 1 | `32 B` | `64 B` | `7,856 B` | مفتاح عام ضئيل؛ توقيع أصغر لكن أبطأ (Firmware/Root) |
| **`SLH-DSA-128f`** (FIPS 205) | Cat 1 | `32 B` | `64 B` | `17,088 B` | توقيع أسرع بكثير من `128s` مقابل حجم مضاعف |
| **`SLH-DSA-192s`** (FIPS 205) | Cat 3 | `48 B` | `96 B` | `16,224 B` | احتياطي محافظ جدًا لتوقيع الإصدارات طويلة العمر |
| **`SLH-DSA-192f`** (FIPS 205) | Cat 3 | `48 B` | `96 B` | `35,664 B` | سريع التوقيع بحجم كبير (~35.7 KB) |
| **`SLH-DSA-256s`** (FIPS 205) | Cat 5 | `64 B` | `128 B` | `29,792 B` | أقصى محافظة رياضية (تجزئة فقط) لتوقيعات نادرة |
| **`SLH-DSA-256f`** (FIPS 205) | Cat 5 | `64 B` | `128 B` | `49,856 B` | أسرع توقيع Cat 5 لكنه الأضخم (~49.9 KB) |

---

## 4. معمارية التشفير الهجين في الإنتاج (`X25519 + ML-KEM-768`)

### أ. تصميم مُجمِّع المفاتيح الهجين (`Hybrid KEM Combiner`)
لضمان أن يظل المفتاح المشترك آمنًا **إذا صمد أحد المكوِّنَين فقط** (`X25519` أو `ML-KEM-768`)، لا يكفي دمج السرَّين الخام؛ يجب أن يلتزم المُجمِّع بقاعدة **ربط السياق والنص المشفّر (Ciphertext & Transcript Binding)**:

```text
  X25519 (Classical)               ML-KEM-768 (FIPS 203 PQC)
  +------------------+             +------------------------+
  | ss_classical 32B |             | ss_pqc 32B  | ct 1088B |
  +--------+---------+             +------+------+----+-----+
           |                              |           |
           +--------------+---------------+           |
                          v                           |
         +--------------------------------+           |
         |   IKM = Zeroizing<[u8; 64]>    |           |
         |     ss_classical || ss_pqc     |           |
         +----------------+---------------+           |
                          |                           |
  salt = domain_label ----+                           |
                          v                           |
         +--------------------------------+           |
         |      HKDF-SHA256 Extract       |           |
         |     HMAC-SHA256(salt, IKM)     |           |
         +----------------+---------------+           |
                          |                           |
                          v                           |
         +--------------------------------+           |
         |   PRK = Zeroizing<[u8; 32]>    |           |
         +----------------+---------------+           |
                          |                           v
                          |           +------------------------------------------+
                          |           | Expand info (u64 BE Length-Prefixed):    |
                          |           | ROLE_PINNED_EXPAND_TAG || suite_id (u16) |
                          |           | || len(ct_X) || ct_X || len(pk_X) || pk_X|
                          |           | || len(ct) || ct                         |
                          |           | || len(transcript_context) || context    |
                          |           +--------------------+---------------------+
                          |                                |
                          +--------------------------------+
                          v
         +--------------------------------+
         |      HKDF-SHA256 Expand        |
         | HMAC-SHA256(PRK, info || 0x01) |
         +----------------+---------------+
                          |
                          v
             Zeroizing<SessionKey (32B)>
```
1. دمج كلا السرَّين المشتركَين بالتسلسل: `IKM = ss_x25519 || ss_mlkem` (64 بايت داخل مخزن مُصفَّر تلقائيًا).
2. تمرير **المفاتيح العامة / النصوص المشفّرة (`ct_mlkem`, `pk_x25519`)** ومعرّف مجموعة التشفير (`Suite ID`) وسياق الجلسة ضمن مدخلات `HKDF-SHA256` أو `KMAC256` / `SHA3-256` (وفق مبدأ **QSF / X-Wing** و **TLS 1.3 Transcript Hash**).
3. لماذا ربط النصوص المشفّرة ومعرّف المجموعة ضروري؟ لمنع هجمات **إعادة الربط (Re-encapsulation / Binding Attacks)** و**تخفيض مستوى التشفير (Downgrade Attacks)** حيث يحاول مهاجم MITM إقناع الطرفين بالرجوع إلى `X25519` وحده أو استبدال نص مشفّر بآخر.
4. **مُجمِّع `TLS 1.3` (`X25519MLKEM768`) مقابل المُجمِّع المستقل (`X-Wing`):**
   - في **TLS 1.3** (`draft-ietf-tls-ecdhe-mlkem`)، يُلصق السرّان خامًا (`ss_MLKEM || ss_X25519`) داخل جدول مفاتيح TLS لأن **تجزئة نص المصافحة (`Transcript Hash`)** تربط أصلًا `ClientKeyShare` و `ServerKeyShare` ومعرّف المجموعة في كل مرحلة اشتقاق؛ فلا يضطر المُجمِّع نفسه لإعادة تضمين `ct`/`pk`.
   - أما في **البروتوكولات المستقلة** (خارج TLS كالتشفير المخزَّن أو HPKE حيث لا يوجد Transcript Hash خارجي)، فيُعرِّف معيار **`X-Wing`** المُجمِّع بصيغة صريحة: `SHA3-256(ss_M || ss_X || ct_X || pk_X || label)` — حيث يربط النص المشفّر والمفتاح العام الكلاسيكيين ووسم النطاق (بينما يربط تحويل FO داخل `ML-KEM` قيمتَي `ct_M`/`pk_M` مسبقًا).

### ب. ميزانية السلك وتجزئة الحزم (`Wire Budget & MTU Fragmentation`)
الانتقال إلى `X25519MLKEM768` (المعيار المعتمد في **TLS 1.3** و **`rustls`** و Chrome/Cloudflare) ليس مجانيًا على مستوى الشبكة:
- **حجم حصة العميل (`ClientKeyShare`):** `1,184 B` (ML-KEM-768 `ek`) + `32 B` (`X25519` `pk`) = **`1,216 B`**.
- **حجم حصة الخادم (`ServerKeyShare`):** `1,088 B` (ML-KEM-768 `ct`) + `32 B` (`X25519` `pk`) = **`1,120 B`**.
- **تأثير TCP MSS (~1,460 B):** رسالة `TLS ClientHello` التقليدية (~300–500 B) تصبح مع `X25519MLKEM768` بحدود **~1,550–1,800 B**، فتتجاوز حد المقطع الواحد (`1 MSS`) وتُجزَّأ على حزمتي TCP؛ بعض الجدران النارية القديمة (Ossified Middleboxes) تفشل في فحص `ClientHello` المجزَّأ إذا لم تُحدَّث.
- **تأثير QUIC Initial Packets:** يشترط RFC 9000 حشو حزمة `Initial` إلى `1,200 B` على الأقل، ومع `MTU` إنترنت فعلي يتراوح حول `1,280–1,472 B` تضطر مصافحة `X25519MLKEM768` إلى إرسال حزمتي `Initial`، مع تشديد حدّ التضخيم (`3× Anti-Amplification Limit`) على الخادم حتى يتحقق من عنوان العميل.

### ج. مرونة التشفير (`Crypto-Agility`) دون ثغرات التخفيض (`Downgrade`)
صمّم طبقة البروتوكول بحيث يكون معرّف الخوارزمية (`SuiteId`) **صريحًا ومُوقَّعًا أو مربوطًا في نص المصافحة (Transcript)** داخل `KDF`؛ لا تعتمد على طول البايتات لتخمين الخوارزمية، وارفض أي تخفيض لـ `SuiteId` لا تسمح به سياسة الأمان الصريحة للعميل والخادم.

---

## مثال عملي متدرّج: تصفير الأسرار وبناء مُجمِّع المفاتيح الهجين

نبني المُجمِّع الهجين على أربع خطوات قصيرة مترابطة: أولًا تصفير المكدّس وكامل سعة `Vec<u8>` بدالة عامة واحدة (`zeroize_slice` + `ZeroizingBuffer` + `zeroize_vec`)، ثم تأطير مدخلات المُجمِّع بـ `KemSuite` و `MlKem768Ciphertext<'a>`، ثم فصل النطاق وتجزئة نص المصافحة عبر `Hmac<Sha256>`، وأخيرًا التطبيق الإنتاجي فوق `ml-kem` و `subtle` و `Hmac<Sha256>`.

### 1. تصفير المكدّس وكامل سعة `Vec<u8>` (`0..capacity`)

#### أ) تصفير شريحة المكدّس دون حذفٍ من المُحسِّن (`zeroize_slice`)

إذا مسحت مصفوفة سرّية بكتابة عادية قبل خروجها من النطاق، يحق للمُحسِّن حذف التصفير كعملية ميّتة (**Dead Store Elimination**). لذلك نبني دالة تصفير عامة واحدة `zeroize_slice<T: Default>` تعتمد `ptr::write_volatile` وحاجز المترجم `compiler_fence(Ordering::SeqCst)` لإجبار المترجم على تنفيذ المسح الفعلي:

```rust
use std::ptr;
use std::sync::atomic::{Ordering, compiler_fence};

fn zeroize_slice<T: Default>(slice: &mut [T]) {
    for item in slice {
        // SAFETY: `item` مرجع حصري لعنصر مهيّأ؛ `write_volatile` يمنع حذف التصفير كـ Dead Store.
        unsafe { ptr::write_volatile(item, T::default()); }
    }
    compiler_fence(Ordering::SeqCst);
}

let mut shared_secret = [0xAAu8; 32];
zeroize_slice(&mut shared_secret);
assert_eq!(shared_secret, [0u8; 32]);
```

#### ب) تغليف المكدّس بـ `Drop` وتصفير كامل سعة `Vec<u8>` (`0..capacity`)

مع `Vec<u8>` يمسح التكرار على `&mut vec` النطاق النشط `0..len` فقط، ويترك **السعة الاحتياطية (`len..capacity`)** محتفظةً ببقايا الأسرار بعد `truncate` أو `clear`.

لذلك نُوسّع طول `Vec<u8>` إلى `capacity()` أولًا قبل التصفير المتطاير داخل `zeroize_vec` ثم نستدعي `clear()`.

أما مصفوفات المكدّس الثابتة فنُغلّفها بـ RAII (`ZeroizingBuffer` مع `Drop`) ليعمل المسح تلقائيًا عند خروج المتغيّر من النطاق، وفي الإنتاج نستعيض عن ذلك مباشرةً بـ `Zeroizing<Vec<u8>>`:

```rust
use std::ptr;
use std::sync::atomic::{Ordering, compiler_fence};

fn zeroize_vec(buf: &mut Vec<u8>) {
    buf.resize(buf.capacity(), 0);
    for b in buf.as_mut_slice() {
        // SAFETY: `b` مرجع حصري لبايت مهيّأ داخل كامل السعة `0..capacity`.
        unsafe { ptr::write_volatile(b, 0); }
    }
    compiler_fence(Ordering::SeqCst);
    buf.clear();
}

struct ZeroizingBuffer([u8; 64]);

impl Drop for ZeroizingBuffer {
    fn drop(&mut self) {
        for b in &mut self.0 {
            // SAFETY: `b` مرجع حصري لبايت مهيّأ داخل المصفوفة.
            unsafe { ptr::write_volatile(b, 0); }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

let mut ikm = ZeroizingBuffer([0xAA; 64]);
ikm.0[0] = 0x55;
let mut transcript = Vec::with_capacity(64);
transcript.extend_from_slice(b"secret-session-transcript");
zeroize_vec(&mut transcript);
assert_eq!((ikm.0[0], transcript.is_empty()), (0x55, true));
```

### 2. فرض أطوال `ML-KEM-768` ومعرّف المجموعة وقت الترجمة (`#[repr(u16)]` و `MlKem768Ciphertext<'a>`)

قبل دمج السرَّين الكلاسيكي والكمّي، نضبط ثلاث قواعد صياغية في نظام الأنواع:
- **`#[repr(u16)] enum KemSuite { X25519MlKem768 = 0x11EC }`:** يُثبّت التمثيل الذاكري للمميّز بحجم `u16` بالضبط ليتطابق مع معرّف المجموعة القياسي على السلك عبر `(suite as u16).to_be_bytes()`.
- **تقييد الأطوال بالنوع (`&[u8; 32]` و `MlKem768Ciphertext<'a>(&'a [u8; 1088])`):** يمنع تمرير أسرار ناقصة أو شرائح `&[u8]` خام لم يُفحص طولها (`1088` بايت وفق FIPS 203)، بينما تبقى `context: &[u8]` مرنة الطول لوسم السياق.
- **تأطير طول `u64` Big-Endian:** يسبق كل حقل بطوله لمنع تصادم اللصق (`Re-binding`).

```rust
const ML_KEM_768_CIPHERTEXT_LEN: usize = 1088;

#[derive(Clone, Copy)]
struct MlKem768Ciphertext<'a>(&'a [u8; ML_KEM_768_CIPHERTEXT_LEN]);
impl<'a> MlKem768Ciphertext<'a> {
    fn try_from_bytes(b: &'a [u8]) -> Result<Self, &'static str> {
        b.try_into().map(Self).map_err(|_| "ML-KEM-768 ciphertext must be 1088 bytes")
    }
    const fn as_bytes(&self) -> &'a [u8; ML_KEM_768_CIPHERTEXT_LEN] { self.0 }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
enum KemSuite { X25519MlKem768 = 0x11EC }

fn build_hybrid_transcript(
    suite: KemSuite, x25519_ss: &[u8; 32], mlkem_ss: &[u8; 32], ct: MlKem768Ciphertext<'_>, context: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if context.is_empty() { return Err("context must not be empty"); }
    let mut out = Vec::with_capacity(128 + context.len() + ML_KEM_768_CIPHERTEXT_LEN);
    out.extend_from_slice(b"hybrid-kdf-sha256-v1");
    out.extend_from_slice(&(suite as u16).to_be_bytes());
    for part in [context, ct.as_bytes().as_slice(), x25519_ss.as_slice(), mlkem_ss.as_slice()] {
        out.extend_from_slice(&(part.len() as u64).to_be_bytes());
        out.extend_from_slice(part);
    }
    Ok(out)
}

let raw_ct = [0xAAu8; ML_KEM_768_CIPHERTEXT_LEN];
let ct = MlKem768Ciphertext::try_from_bytes(&raw_ct).unwrap();
assert!(MlKem768Ciphertext::try_from_bytes(&raw_ct[..1087]).is_err());
let t1 = build_hybrid_transcript(KemSuite::X25519MlKem768, &[0x11; 32], &[0x22; 32], ct, b"tls13-hybrid-v1").unwrap();
let t2 = build_hybrid_transcript(KemSuite::X25519MlKem768, &[0x11; 32], &[0x22; 32], ct, b"tls13-hybrid-v2").unwrap();
assert_ne!(t1, t2);
```

### 3. فصل النطاق وتجزئة نص المصافحة عبر `Hmac<Sha256>` (لا تكتب SHA-256 يدويًا)

لا تكتب دالة `SHA-256` يدويًا في الإنتاج ولا حتى في النماذج الأولية؛ بل اعتمد الحزم المدقَّقة **`hmac` (`0.13`) + `sha2` (`0.11`) + `zeroize` (`1.9`)** لبناء **`HKDF-SHA256`** مع تصفير `PRK` عند `Drop` (بدلًا من `hkdf 0.12` غير المتوافقة مع `digest 0.11` والتي تُبقي `PRK` بلا تصفير).

الجوهر الهندسي هنا هو **فصل النطاق (`Domain Separation`)**: تمرير وسم بروتوكول فريد (`domain_label`) كملحٍ في `Hmac<Sha256>` ثم ضخّ نص المصافحة المؤطَّر بالطول، بحيث يُنتج أي تغيير في الإصدار أو سياق الجلسة بصمةً تشفيرية مستقلة تمامًا (انظر التنفيذ المختبَر في [`src/pqc/kem_hybrid.rs`](../examples/level-09-crypto-pqc/src/pqc/kem_hybrid.rs)):

```rust
// [خارجي: يتطلب hmac (0.13) و sha2 (0.11) و zeroize (1.9)]
use hmac::{digest::FixedOutput, Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

fn hash_domain_separated_transcript(
    domain_label: &[u8],
    transcript_fields: &[&[u8]],
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    if domain_label.is_empty() {
        return Err("domain label must not be empty");
    }
    let mut digest = Zeroizing::new([0u8; 32]);
    let mut mac = Hmac::<Sha256>::new_from_slice(domain_label).expect("HMAC accepts any key length");
    for field in transcript_fields {
        mac.update(&(field.len() as u64).to_be_bytes());
        mac.update(field);
    }
    FixedOutput::finalize_into(mac, (&mut *digest).into());
    Ok(digest)
}
```

### 4. تبادل مفاتيح هجين إنتاجي (`X25519 + ML-KEM-768` + `HKDF-SHA256` بترتيب أدوار ثابت)

قبل قراءة الشيفرة الإنتاجية، لاحظ أربع نقاط جوهرية:
- **صياغة Turbofish (`Hmac::<Sha256>`) وفكّ الغلاف عبر `DerefMut` (`(&mut *prk).into()`):** يحدّد `::<Sha256>` دالة التجزئة صراحةً، بينما يفكّ `*` غلاف `Zeroizing<[u8; 32]>` ليأخذ مرجعًا حصريًا `&mut [u8; 32]` يُكتب فيه الخرج مباشرةً عبر `FixedOutput::finalize_into` دون أي نسخة وسيطة غير مُصفَّرة.
- **تثبيت الأدوار غير التبديلي (`ct_X || pk_X`):** نضع `ROLE_PINNED_EXPAND_TAG` ثم `suite_id` (`u16` Big-Endian) ثم مفتاح المبادر (`ct_X`) قبل مفتاح المستجيب (`pk_X`) ثم `ct` ثم `transcript_context`؛ لو استخدمنا الترتيب النسبي (`peer || our`) لعكس كل طرف الموقعين واشتقّ مفتاحًا مختلفًا.
- **فرض ثوابت الأسرار بالنوع في [`src/pqc/kem_hybrid.rs`](../examples/level-09-crypto-pqc/src/pqc/kem_hybrid.rs):** تشترط `derive_hybrid_session_key_with_roles` غلاف `&SecretKeyBytes<32>` لكلا السرَّين (`classical_shared` و `pqc_shared`) لا مصفوفات `&[u8; 32]` خامًا، وترفض أي سرّ مشترك صفري في زمن ثابت لكلا المجموعتَين (`X25519MlKem768` و `SecP256r1MlKem768`).
- **التحقق بالنوع من المفاتيح العامة ونص التغليف ([`src/pqc/p256_field.rs`](../examples/level-09-crypto-pqc/src/pqc/p256_field.rs)):** يفرض `HybridKeyBinding` نوع **`X25519PublicKey`** (يرفض النقطة الصفرية وجميع نقاط الرتبة المنخفضة الـ 7 في RFC 7748 في زمن ثابت مع قناع البت 255)، و **`SecP256r1PublicKey`** (عضوية نقاط `NIST P-256`)، و **`MlKem768Ciphertext`** (`1088` بايت بالضبط) قبل الوصول إلى `HKDF-Expand`.

**الخطوة 4أ: تغليف `ML-KEM-768` وفحص `X25519PublicKey` والأسرار الصفرية في زمن ثابت واستخلاص `PRK`:**

قبل اشتقاق `PRK` نفرض قيدين تشفيريين لا يقبلان التنازل: (1) مقارنة `sender_ss` و `receiver_ss` عبر **`subtle::ConstantTimeEq`** (لا `assert_eq!` أبدًا على أسرار)، و (2) تمرير المفاتيح العامة عبر **`X25519PublicKey`** لرفض جميع نقاط الرتبة المنخفضة وفق RFC 7748 ورفض أي سرّ مشترك صفري (`classical_shared` أو `pqc_shared`) محميّ بـ `SecretKeyBytes<32>` في زمن ثابت:

```rust
// [خارجي: يتطلب ml-kem (0.3 مع getrandom و zeroize) و hmac (0.13) و sha2 (0.11) و subtle و zeroize (1.9) و secret-primitives]
use hmac::{digest::FixedOutput, Hmac, KeyInit, Mac};
use ml_kem::{kem::{Decapsulate, Encapsulate, Kem}, MlKem768};
use secret_primitives::SecretKeyBytes;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

fn extract_hybrid_prk(
    classical_shared: &SecretKeyBytes<32>,
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), &'static str> {
    let (dk, ek) = MlKem768::generate_keypair();
    let (ct, sender_ss) = ek.encapsulate();
    let sender_ss = Zeroizing::new(sender_ss); // SharedKey يطبّق Zeroize دون ZeroizeOnDrop
    let receiver_ss = Zeroizing::new(dk.decapsulate(&ct));
    if !bool::from(sender_ss.as_slice().ct_eq(receiver_ss.as_slice())) {
        return Err("ML-KEM-768 decapsulation mismatch");
    }

    let pqc_shared = SecretKeyBytes::<32>::from_writer(|out| out.copy_from_slice(sender_ss.as_slice()));
    let zero = [0u8; 32];
    if bool::from(classical_shared.as_bytes().ct_eq(&zero) | pqc_shared.as_bytes().ct_eq(&zero)) {
        return Err("all-zero classical or PQC shared secret rejected");
    }

    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(classical_shared.as_bytes());
    ikm[32..].copy_from_slice(pqc_shared.as_bytes());

    let mut prk = Zeroizing::new([0u8; 32]);
    let mut extract = Hmac::<Sha256>::new_from_slice(b"X25519-MLKEM768-v1").expect("valid salt");
    extract.update(&ikm[..]);
    FixedOutput::finalize_into(extract, (&mut *prk).into());
    Ok((ct.as_slice().to_vec(), prk))
}
```

**الخطوة 4ب: توسيع مفتاح الجلسة (`HKDF-Expand`) بـ `X25519PublicKey<'_>` و `MlKem768Ciphertext<'_>` ورفض السياق الفارغ:**

لإغلاق باب تمرير مفاتيح منخفضة الرتبة أو شرائح `&[u8]` خام غير مفحوصة الطول، تقبل `expand_role_pinned_session_key` غلافَي **`X25519PublicKey<'_>`** و **`MlKem768Ciphertext<'_>`** وترفض أي `transcript_context` فارغ بصورة مغلقة على الفشل (`Fail-Closed`) قبل استدعاء `Hmac<Sha256>` لضمان ربط مفتاح الجلسة بسجل مصافحة حقيقي غير فارغ:

```rust
// [خارجي: يتطلب hmac (0.13) و sha2 (0.11) و zeroize (1.9) و level-09-crypto-pqc]
use hmac::{digest::FixedOutput, Hmac, KeyInit, Mac};
use level_09_crypto_pqc::{MlKem768Ciphertext, X25519PublicKey};
use sha2::Sha256;
use zeroize::Zeroizing;

fn expand_role_pinned_session_key(
    prk: &Zeroizing<[u8; 32]>,
    initiator_pk: X25519PublicKey<'_>,
    responder_pk: X25519PublicKey<'_>,
    mlkem_ct: MlKem768Ciphertext<'_>,
    transcript_context: &[u8],
) -> Result<Zeroizing<[u8; 32]>, &'static str> {
    if transcript_context.is_empty() {
        return Err("transcript_context must not be empty");
    }

    const ROLE_PINNED_EXPAND_TAG: &[u8] = b"hybrid-role-pinned-v1";
    let mut session_key = Zeroizing::new([0u8; 32]);
    let mut expand = Hmac::<Sha256>::new_from_slice(prk.as_slice()).expect("valid prk");
    expand.update(ROLE_PINNED_EXPAND_TAG);
    expand.update(&0x11ECu16.to_be_bytes()); // SuiteId::X25519MlKem768
    for field in [
        initiator_pk.as_bytes().as_slice(),
        responder_pk.as_bytes().as_slice(),
        mlkem_ct.as_bytes().as_slice(),
        transcript_context,
    ] {
        expand.update(&(field.len() as u64).to_be_bytes());
        expand.update(field);
    }
    expand.update(&[0x01u8]);
    FixedOutput::finalize_into(expand, (&mut *session_key).into());
    Ok(session_key)
}
```

### توقيع رقمي ما بعد كمّي في Rust (`ML-DSA-65` — FIPS 204)

في شيفرة `ML-DSA-65` التالية، نحدّد مجموعة المعاملات صراحةً بصيغة Turbofish **`::<MlDsa65>`** (لأن `generate()` لا تأخذ وسائط تكفي للاستنتاج بين `MlDsa44`/`65`/`87`)، ونستخدم **`sign_randomized`** التي تطبّق الوضع **المُحصَّن (`Hedged`)** الموصى به في الإنتاج وفق FIPS 204 (عبر خلط عشوائية `SysRng` لصدّ حقن الأعطال؛ بينما تُحجَز `sign_deterministic` لمتجهات الاختبار `KATs`):

```rust
// [خارجي: يتطلب حزمة ml-dsa (FIPS 204) مع features = ["getrandom", "zeroize"]]
use ml_dsa::common::getrandom::SysRng;
use ml_dsa::{ExpandedSigningKey, Generate, MlDsa65, SigningKey};

fn sign_and_verify_ml_dsa_65() {
    let sk = SigningKey::<MlDsa65>::generate(); // يُصفَّر تلقائيًا عبر ZeroizeOnDrop
    let expanded = ExpandedSigningKey::<MlDsa65>::from_seed(sk.as_seed());
    let vk = expanded.verifying_key();

    let (msg, ctx) = (b"release-manifest-v1", b"firmware-sign-v1");
    let sig = expanded
        .sign_randomized(msg, ctx, &mut SysRng)
        .expect("ctx <= 255 bytes and OS RNG available");

    assert!(vk.verify_with_context(msg, ctx, &sig));
    assert!(!vk.verify_with_context(msg, b"other-context", &sig));
}
```

- **تطبيق عملي قابل للتشغيل في [`level-09-crypto-pqc`](../examples/level-09-crypto-pqc/):**
  - نفّذ تغليف `ML-KEM-768` والدمج الهجين عبر `HKDF-SHA256` في [`src/pqc/kem_hybrid.rs`](../examples/level-09-crypto-pqc/src/pqc/kem_hybrid.rs) وحسابات حقل `NIST P-256` ثابتة الزمن في [`src/pqc/p256_field.rs`](../examples/level-09-crypto-pqc/src/pqc/p256_field.rs).
  - راجع توقيع `ML-DSA-65` (FIPS 204) مع عزل السياق في [`src/pqc/ml_dsa.rs`](../examples/level-09-crypto-pqc/src/pqc/ml_dsa.rs) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `build_hybrid_kdf_input` (ربط وسم المجموعة والسرَّين الكلاسيكي والكمّي والنص المشفّر بالأطوال بلا غموض لصق)، و`fips_param_sizes` (أحجام NIST FIPS 203/204/205)، و`hybrid_x25519_mlkem768_fits_mtu` (`checked_add`) بصفر تبعيات في [`ex-09-constant-time/src/pqc.rs`](../exercises/ex-09-constant-time/src/pqc.rs) (راجع [`exercises/README.md`](../exercises/README.md)) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

### خطأ قريب (Near-Miss): خلط سرّ `X25519` مع سرّ `ML-KEM-768` أو تمرير نص مشفّر خام

بما أن سرّ `X25519` وسرّ `ML-KEM-768` متساويان في الطول (`32` بايت)، قد يبدّل المبرمج ترتيبهما سهوًا عند الدمج الهجين؛ تغليف كل سرّ في `Newtype` مستقل يحبط هذا الخلط وقت الترجمة:

```rust
// ❌ محاولة تبديل موضعَي سرّ X25519 وسرّ ML-KEM-768 (كلاهما 32 بايت!) تفشل وقت الترجمة بفضل Newtypes
struct X25519Shared([u8; 32]);
struct MlKem768Shared([u8; 32]);

fn combine_hybrid(_classical: &X25519Shared, _pqc: &MlKem768Shared) -> u8 {
    0
}

let x25519_ss = X25519Shared([0x11; 32]);
let mlkem_ss = MlKem768Shared([0x22; 32]);
let _ = combine_hybrid(&mlkem_ss, &x25519_ss); // خطأ ترجمة E0308: expected `&X25519Shared`, found `&MlKem768Shared`
```

**لماذا يفشل (وهي ميزة معمارية في PQC)؟** يحمل سرّ `X25519` وسرّ `ML-KEM-768` الطول نفسه تمامًا (`32` بايت)؛ لو استقبلهما المُجمِّع الهجين كـ `&[u8; 32]` خام فسيُترجَم عكسُهما صمتًا ويُنتج مفاتيح جلسة غير متطابقة بين العميل والخادم (أو يكسر فصل الأدوار). تغليف كل بدائية في `Newtype` مستقل يحوّل هذا الخطأ الصامت إلى خطأ ترجمة فوري (`E0308`).

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نبدأ بالهجين (`X25519 + ML-KEM-768`) بدل `ML-KEM` وحده اليوم؟** لأن `X25519` صمد أمام عقود من التحليل التشفيري بينما `ML-KEM` أحدث؛ الدمج الهجين السليم يضمن أنه حتى لو اكتُشفت ثغرة كلاسيكية في أحد الخوارزميتين أو خطأ تنفيذ في إحداهما، يبقى الاتصال محميًا بالأخرى. ويتوقف الدافع للهجين فقط بعد نضوج معايير PQC وتدقيق تطبيقاتها عبر سنوات كافية في الإنتاج.
- **لماذا `ML-DSA` للاستخدام العام و `SLH-DSA` للاحتياط الحرج؟** توقيع **`ML-DSA-65`** يبلغ `3,309 B` (~3.3 KB، وبنطاق ~2.4–4.6 KB عبر `ML-DSA-44/65/87`) وهو سريع جدًا؛ أما **`SLH-DSA`** فيتراوح بين `7,856 B` و `49,856 B` (~7.8–49.9 KB، حيث يخصّ النطاق ~8–17 KB مجموعات المعاملات 128-bit فقط) وهو أبطأ في التوقيع، لكنه لا يعتمد إلا على أمان دوال التجزئة — مثالي كخيار احتياطي محافظ لجذور الشهادات (**Root CA**) وتوقيع البرمجيات الثابتة (**Firmware**).
- **متى يتوقف الـ KEM الهجين عن حمايتك؟** إذا سمحت للخادم بالتفاوض الصامت للرجوع إلى `X25519` وحده دون سياسة ترفض التخفيض، أو إذا لم تصفّر `IKM` والأسرار الوسيطة (`zeroize`) فبقيت في ذاكرة العملية أو ملفات الـ Core Dump.

## خطأ شائع

> **الخطأ:** دمج سرّي `X25519` و `ML-KEM` بعملية `XOR` خام مباشرة كمفتاح AES دون `KDF` أو ربط للنص المشفّر، أو تأجيل هجرة KEM بحجة "عدم وجود حاسوب كمّي اليوم".
> **التصحيح:** `XOR` الخام لا يوفّر خصائص عشوائية متجانسة (PRF) وقد يسمح بهجمات إعادة التوجيه إن اختُرِق أحد المكوِّنَين؛ استخدم دائمًا **`HKDF-SHA256`** أو **`KMAC256` / `SHA3`** فوق كلا السرّين مع ربط النصوص المشفّرة ووسم `Domain Separation`، وابدأ بنشر `X25519MLKEM768` اليوم للبيانات ذات عمر السرية الطويل لمواجهة **HNDL**.

## توقّع النتيجة

إذا كان لديك مفتاح متماثل بطول 256-bit ومفتاح آخر بطول 128-bit، كم بت أمان فعلي يبقى لكل منهما نظريًا تحت **خوارزمية غروفر**؟

```rust
fn post_quantum_symmetric_bits(classical_bits: u32) -> u32 {
    classical_bits / 2 // خوارزمية غروفر تخفض البحث من 2^n إلى 2^(n/2)
}

println!(
    "AES-128 -> {}-bit, AES-256 -> {}-bit",
    post_quantum_symmetric_bits(128),
    post_quantum_symmetric_bits(256),
);
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`AES-128 -> 64-bit, AES-256 -> 128-bit`**؛ ولذلك يُعَدّ **AES-256** (و **ChaCha20-Poly1305** بـ 256-bit) آمنًا كمّيًا لأن $2^{128}$ عملية كمّية تسلسلية غير ممكنة عمليًا، بينما ينخفض `AES-128` نظريًا إلى $2^{64}$.

</details>

## تحدي

اكتب هيكل `HybridPolicy` يمثّل نتيجة مصافحة هجينة (`suite_id: u16`, `x25519_ok: bool`, `mlkem_ok: bool`, `require_pqc: bool`) مع دالتين:
1. `fn is_quantum_safe(&self) -> bool` تعيد `true` فقط عند نجاح `mlkem_ok` وتطابق `suite_id == 0x11EC`.
2. `fn accept(&self) -> Result<(), &'static str>` ترفض أي تخفيض (`Downgrade`) بـ `Err("pqc downgrade rejected")` إذا كان `require_pqc == true` ولم تتحقّق `is_quantum_safe()`، وتشترط دائمًا نجاح `x25519_ok`؛ أما إذا كان `require_pqc == false` فتسمح بالرجوع الكلاسيكي (`Classical Fallback`) متى نجح `x25519_ok`.

تحقّق من الحالات الست: فشل الكل، كلاسيكي فقط مع `require_pqc = true`، كمّي فقط، هجين كامل، ورجوع كلاسيكي ناجح وفاشل مع `require_pqc = false`.

<details>
<summary>الحل المقترح</summary>

```rust
const SUITE_X25519_MLKEM768: u16 = 0x11EC;

struct HybridPolicy {
    suite_id: u16,
    x25519_ok: bool,
    mlkem_ok: bool,
    require_pqc: bool,
}

impl HybridPolicy {
    fn is_quantum_safe(&self) -> bool {
        self.mlkem_ok && self.suite_id == SUITE_X25519_MLKEM768
    }

    fn accept(&self) -> Result<(), &'static str> {
        if self.require_pqc && !self.is_quantum_safe() {
            return Err("pqc downgrade rejected");
        }
        if !self.x25519_ok {
            return Err("incomplete hybrid handshake");
        }
        Ok(())
    }
}

let none = HybridPolicy { suite_id: 0x001D, x25519_ok: false, mlkem_ok: false, require_pqc: true };
let downgrade = HybridPolicy { suite_id: 0x001D, x25519_ok: true, mlkem_ok: false, require_pqc: true };
let pqc_only = HybridPolicy { suite_id: SUITE_X25519_MLKEM768, x25519_ok: false, mlkem_ok: true, require_pqc: true };
let hybrid = HybridPolicy { suite_id: SUITE_X25519_MLKEM768, x25519_ok: true, mlkem_ok: true, require_pqc: true };
let fallback_ok = HybridPolicy { suite_id: 0x001D, x25519_ok: true, mlkem_ok: false, require_pqc: false };
let fallback_fail = HybridPolicy { suite_id: 0x001D, x25519_ok: false, mlkem_ok: false, require_pqc: false };

assert!(!none.is_quantum_safe());
assert_eq!(downgrade.accept(), Err("pqc downgrade rejected"));
assert!(pqc_only.is_quantum_safe());
assert_eq!(pqc_only.accept(), Err("incomplete hybrid handshake"));
assert_eq!(hybrid.accept(), Ok(()));
assert_eq!(fallback_ok.accept(), Ok(()));
assert_eq!(fallback_fail.accept(), Err("incomplete hybrid handshake"));
println!("hybrid downgrade-resistant policy verified");
// hybrid downgrade-resistant policy verified
```

</details>

---

- **شور** تكسر RSA و ECC بالكامل؛ **غروفر** تنصف أمان المتماثل والتجزئة نظريًا مع قيد عمق الدائرة التسلسلية (اعتمد مفاتيح **256-bit** و **SHA-384 / SHA-512 / SHA3-384+**).
- افصل أولويات الهجرة وفق **HNDL**: انشر تبادل المفاتيح الهجين **`X25519 + ML-KEM-768` (FIPS 203)** اليوم، وخطّط لتوقيعات **`ML-DSA` (FIPS 204)** و **`SLH-DSA` (FIPS 205)** حسب عمر الشهادات والبرمجيات الثابتة.
- اربط في مُجمِّع المفاتيح الهجين **كلا السرَّين + النصوص المشفّرة + معرّف المجموعة (`SuiteId`)** داخل **HKDF / KMAC** مع تصفير فوري (`zeroize`) ومراعاة ميزانية حزم TLS/QUIC.

**المصادر:** [معيار NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) / [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) / [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)، [مسودة IETF `X25519MLKEM768`](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/)، [مسودة `X-Wing`](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)، [بحث `KyberSlash`](https://kyberslash.cr.yp.to/)، [RustCrypto](https://github.com/RustCrypto) ([`ml-kem`](https://docs.rs/ml-kem/)، [`ml-dsa`](https://docs.rs/ml-dsa/)، [`slh-dsa`](https://docs.rs/slh-dsa/))، [توثيق `rustls` Hybrid PQC](https://github.com/rustls/rustls) | **السابق:** [9.2ب أمن الرموز التشفيرية (`JWT`/`JWS`/`JWE`، `PASETO v4`، و`PKCE S256`)](02b-cryptographic-token-security-jwt-paseto-oauth.md) | **التالي:** [9.4 الاختبار العشوائي (`cargo-fuzz`) وتحصين سلسلة التوريد](04-fuzzing-and-supply-chain-hardening.md) | **الدليل:** [دليل المستوى](./README.md)
