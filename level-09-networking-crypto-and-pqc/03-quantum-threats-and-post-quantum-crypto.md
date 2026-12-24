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

## مثال عملي: مُجمِّع مفاتيح هجين بربط السياق والنص المشفّر وتصفير الأسرار

نبني المُجمِّع الهجين على خطوتين متدرجتين: أولًا آلية تصفير المخازن السرية (`ZeroizingBuffer` و`zeroize_vec`) دون حذفٍ من محسّن LLVM، ثم اشتقاق المفتاح الهجين بـ `SHA-256` (FIPS 180-4) مع ربط `SuiteId` والنص المشفّر وفصل النطاق.

### 1) طبقة تصفير الأسرار (`ZeroizingBuffer` وتصفير كامل سعة `Vec<u8>`)

تصفّر `ZeroizingBuffer` سرّ الإدخال المدمج (`64` بايت) عند الخروج من النطاق عبر `ptr::write_volatile` وحاجز `compiler_fence(Ordering::SeqCst)` لمنع حذف التصفير كـ `Dead Store`، بينما تصفّر `zeroize_vec` كامل السعة المخصَّصة (`0..capacity`) وليس الطول النشط فقط:

```rust
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};

// حاوية مؤقتة تصفّر سرّ الإدخال المدمج تلقائيًا عند الخروج من النطاق (كما في الدرس 9.2)
struct ZeroizingBuffer([u8; 64]);

impl Drop for ZeroizingBuffer {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            // SAFETY: `byte` مرجع صالح وحصري؛ write_volatile يمنع LLVM من حذف التصفير كـ Dead Store
            unsafe { ptr::write_volatile(byte, 0); }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

// يصفّر كامل السعة المخصَّصة لـ `Vec<u8>` (`0..capacity`) لا الطول النشط (`0..len`) فقط،
// كي لا تبقى بقايا أسرار في السعة الاحتياطية (`len..capacity`) بعد الاقتطاع أو إعادة التخصيص.
fn zeroize_vec(buf: &mut Vec<u8>) {
    let cap = buf.capacity();
    buf.resize(cap, 0);
    for byte in buf.as_mut_slice() {
        // SAFETY: `byte` مرجع صالح وحصري لبايت مهيّأ داخل السعة الكاملة `0..cap`
        unsafe { ptr::write_volatile(byte, 0); }
    }
    compiler_fence(Ordering::SeqCst);
    buf.clear();
}

fn main() {
    let mut ikm = ZeroizingBuffer([0xAA; 64]);
    assert_eq!(ikm.0[0], 0xAA);
    ikm.0[0] = 0x55;
    drop(ikm); // يُصفَّر المكدّس تلقائيًا قبل التحرير

    let mut transcript = Vec::with_capacity(64);
    transcript.extend_from_slice(b"secret-session-transcript");
    zeroize_vec(&mut transcript);
    assert!(transcript.is_empty());
    println!("ZeroizingBuffer & full-capacity zeroize_vec verified");
}
```

### 2) مُجمِّع المفاتيح الهجين (`SHA-256` FIPS 180-4 + ربط السياق والنص المشفّر)

**ثوابت تصفير الذاكرة قبل بناء المُجمِّع الهجين:**
- **منع حذف التصفير (`Dead-Store Elimination`):** الجمع بين `ptr::write_volatile` و`compiler_fence(Ordering::SeqCst)` يجبر LLVM على إبقاء كتابة الأصفار قبل تحرير إطار المكدّس.
- **تصفير كامل السعة (`0..capacity`):** توسيع `Vec<u8>` إلى `cap` قبل الكتابة يمحو بقايا الأسرار الكامنة في `len..capacity` بعد أي اقتطاع أو مسح.
- **فصل النطاق وربط النص المشفّر:** الخطوة التالية تدمج السرَّين الكلاسيكي والكمّي عبر `SHA-256` قياسية (مُتحقَّقة بمتجه NIST لـ `"abc"`) مع ربط `KemSuite` و`ct_binding` و`context` بتأطير طول `64-bit BE`، وتجد النسخة الإنتاجية الكاملة في [`examples/level-09-crypto-pqc/src/pqc.rs`](../examples/level-09-crypto-pqc/src/pqc.rs).

```rust
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};

fn zeroize_slice<T: Default>(slice: &mut [T]) {
    // SAFETY: `item` مرجع حصري لعنصر مهيّأ؛ write_volatile يمنع حذف التصفير كـ Dead Store
    for item in slice { unsafe { ptr::write_volatile(item, T::default()); } }
    compiler_fence(Ordering::SeqCst);
}
fn zeroize_vec(buf: &mut Vec<u8>) { buf.resize(buf.capacity(), 0); zeroize_slice(buf.as_mut_slice()); buf.clear(); }
struct ZeroizingBuffer([u8; 64]);
impl Drop for ZeroizingBuffer { fn drop(&mut self) { zeroize_slice(&mut self.0); } }

// تطبيق حتمي لـ SHA-256 (FIPS 180-4) بـ std فقط (بدل DefaultHasher غير التشفيري)
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data); msg.push(0x80);
    while (msg.len() % 64) != 56 { msg.push(0); }
    msg.extend_from_slice(&((data.len() as u64).wrapping_mul(8)).to_be_bytes());
    for block in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, c) in block.chunks_exact(4).enumerate() { w[i] = u32::from_be_bytes([c[0], c[1], c[2], c[3]]); }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let t1 = hh.wrapping_add(s1).wrapping_add((e & f) ^ ((!e) & g)).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let t2 = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (dst, add) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) { *dst = dst.wrapping_add(add); }
        zeroize_slice(&mut w);
    }
    zeroize_vec(&mut msg);
    let mut out = [0u8; 32];
    for (chunk, word) in out.chunks_exact_mut(4).zip(h) { chunk.copy_from_slice(&word.to_be_bytes()); }
    zeroize_slice(&mut h); out
}
const ML_KEM_768_CIPHERTEXT_LEN: usize = 1088; // FIPS 203: طول النص المغلّف الثابت لـ ML-KEM-768
#[derive(Clone, Copy)] struct MlKem768Ciphertext<'a>(&'a [u8; ML_KEM_768_CIPHERTEXT_LEN]);
impl<'a> MlKem768Ciphertext<'a> {
    fn try_from_bytes(b: &'a [u8]) -> Result<Self, &'static str> { b.try_into().map(Self).map_err(|_| "ML-KEM-768 ciphertext must be 1088 bytes") }
    const fn as_bytes(&self) -> &'a [u8; ML_KEM_768_CIPHERTEXT_LEN] { self.0 }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)] #[repr(u16)]
enum KemSuite { X25519MlKem768 = 0x11EC } // المعرّف القياسي لـ X25519MLKEM768 في TLS 1.3
fn combine_hybrid_secrets(
    suite: KemSuite, x25519_ss: &[u8; 32], mlkem_ss: &[u8; 32], ct: MlKem768Ciphertext<'_>, context: &[u8],
) -> Result<[u8; 32], &'static str> {
    if context.is_empty() { return Err("context must not be empty"); }
    let mut ikm = ZeroizingBuffer([0u8; 64]);
    ikm.0[..32].copy_from_slice(x25519_ss); ikm.0[32..].copy_from_slice(mlkem_ss);
    let mut transcript = Vec::with_capacity(128 + context.len() + ML_KEM_768_CIPHERTEXT_LEN);
    transcript.extend_from_slice(b"hybrid-kdf-sha256-v1");
    transcript.extend_from_slice(&(suite as u16).to_be_bytes());
    for part in [context, ct.as_bytes().as_slice(), &ikm.0[..32], &ikm.0[32..]] {
        transcript.extend_from_slice(&(part.len() as u64).to_be_bytes());
        transcript.extend_from_slice(part);
    }
    let out = sha256(&transcript); zeroize_vec(&mut transcript); Ok(out)
}
fn main() {
    let nist_abc: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    ];
    assert_eq!(sha256(b"abc"), nist_abc);
    let (classical, pqc) = ([0x11u8; 32], [0x22u8; 32]);
    let (raw_a, raw_b) = ([0xAAu8; ML_KEM_768_CIPHERTEXT_LEN], [0xBBu8; ML_KEM_768_CIPHERTEXT_LEN]);
    let (ct_a, ct_b) = (MlKem768Ciphertext::try_from_bytes(&raw_a).unwrap(), MlKem768Ciphertext::try_from_bytes(&raw_b).unwrap());
    let key_v1 = combine_hybrid_secrets(KemSuite::X25519MlKem768, &classical, &pqc, ct_a, b"tls13-hybrid-v1").unwrap();
    let key_v1_repeat = combine_hybrid_secrets(KemSuite::X25519MlKem768, &classical, &pqc, ct_a, b"tls13-hybrid-v1").unwrap();
    let key_v2 = combine_hybrid_secrets(KemSuite::X25519MlKem768, &classical, &pqc, ct_a, b"tls13-hybrid-v2").unwrap();
    let key_other_ct = combine_hybrid_secrets(KemSuite::X25519MlKem768, &classical, &pqc, ct_b, b"tls13-hybrid-v1").unwrap();
    assert_eq!(key_v1, key_v1_repeat);
    assert!(key_v1 != classical && key_v1 != pqc && key_v1 != key_v2 && key_v1 != key_other_ct);
    assert!(MlKem768Ciphertext::try_from_bytes(&raw_a[..1087]).is_err());
    assert!(combine_hybrid_secrets(KemSuite::X25519MlKem768, &classical, &pqc, ct_a, b"").is_err());
    println!("hybrid SHA-256 key derived ({} bytes) for {:?}", key_v1.len(), KemSuite::X25519MlKem768);
}
```

> **ملاحظة إنتاجية حاسمة:** يستخدم هذا المثال دالة تجزئة تشفيرية حقيقية وحتمية (**SHA-256 وفق FIPS 180-4**) بدلًا من `DefaultHasher` (الذي يعتمد على SipHash غير التشفيري ولا يضمن حتى ثبات الخرج عبر إصدارات Rust!). أما في الإنتاج فلا تكتب SHA-256 يدويًا، بل اعتمد الحزم المدقَّقة **`hmac` (`0.13`) + `sha2` (`0.11`) + `zeroize` (`1.9`)** لبناء **`HKDF-SHA256`** مع تصفير `PRK` أو **`KMAC256`** مع مسرّعات العتاد كما في المثال التالي.

**نقطة فحص قبل الانتقال إلى `ml-kem` + `HKDF-SHA256` الإنتاجي:**
- **فصل النطاق (`Domain Separation`) وربط النص المشفّر (`Ciphertext Binding`):** تغيّر السياق (`tls13-hybrid-v1` مقابل `v2`) أو تغيّر النص المشفّر (`ct_a` مقابل `ct_b`) ينتج مفتاحًا مختلفًا كليًا ويُفشل هجمات إعادة الربط (`Re-binding`).
- **تصفير جميع الحالات الوسيطة:** كما صفّرنا `w` و`msg` و`h` و`transcript` هنا، نغلّف `sender_ss` و`ikm` و`prk` و`session_key` داخل `Zeroizing<...>` في الكود الإنتاجي التالي (والمختبَر في [`examples/level-09-crypto-pqc/src/pqc.rs`](../examples/level-09-crypto-pqc/src/pqc.rs)).

### تبادل مفاتيح هجين حقيقي في Rust (`X25519 + ML-KEM-768` + `HKDF-SHA256` فوق `Hmac<Sha256>`)

```rust
// [خارجي: يتطلب حزم ml-kem (0.3 مع ميزتي getrandom و zeroize — FIPS 203) و x25519-dalek و hmac (0.13 مع zeroize) و sha2 (0.11 مع zeroize) و zeroize (1.9)]
use hmac::{digest::FixedOutput, Hmac, KeyInit, Mac};
use ml_kem::{kem::{Decapsulate, Encapsulate, Kem}, MlKem768};
use sha2::Sha256;
use x25519_dalek::{PublicKey, SharedSecret};
use zeroize::Zeroizing;

fn hybrid_kex_demo(
    initiator_x25519_public: &PublicKey,
    responder_x25519_public: &PublicKey,
    x25519_shared: &SharedSecret,
) -> Zeroizing<[u8; 32]> {
    // 1) توليد مفتاحَي ML-KEM-768 وتغليف/فك تغليف السرّ الكمّي المشترك
    let (dk, ek) = MlKem768::generate_keypair();
    let (ct, sender_ss) = ek.encapsulate();
    let sender_ss = Zeroizing::new(sender_ss); // SharedKey يطبّق Zeroize دون ZeroizeOnDrop
    let receiver_ss = Zeroizing::new(dk.decapsulate(&ct));
    assert_eq!(sender_ss.as_slice(), receiver_ss.as_slice());

    // 2) دمج السرّ الكلاسيكي (X25519) + الكمّي (ML-KEM-768) عبر RFC 5869 HKDF-SHA256 فوق Hmac<Sha256> مع تصفير IKM و PRK و OKM
    let mut ikm = Zeroizing::new([0u8; 64]); // يُصفَّر تلقائيًا عند الخروج من النطاق
    ikm[..32].copy_from_slice(x25519_shared.as_bytes());
    ikm[32..].copy_from_slice(sender_ss.as_slice());

    // Extract: استخلاص PRK داخل Zeroizing<[u8; 32]> لتصفيره فور انتهاء الدالة
    let mut prk = Zeroizing::new([0u8; 32]);
    let mut extract = Hmac::<Sha256>::new_from_slice(b"X25519-MLKEM768-v1").expect("valid salt");
    extract.update(&ikm[..]);
    FixedOutput::finalize_into(extract, (&mut *prk).into());

    // Expand (كتلة واحدة 32 بايت): يطابق derive_hybrid_session_key_with_roles بايتًا ببايت
    const ROLE_PINNED_EXPAND_TAG: &[u8] = b"hybrid-role-pinned-v1";
    let suite_be = 0x11ECu16.to_be_bytes(); // SuiteId::X25519MlKem768
    let transcript_context = b"level-09-session-key";
    let mut session_key = Zeroizing::new([0u8; 32]); // يُصفَّر تلقائيًا عند Drop
    let mut expand = Hmac::<Sha256>::new_from_slice(prk.as_slice()).expect("valid prk");
    expand.update(ROLE_PINNED_EXPAND_TAG);
    expand.update(&suite_be);
    for field in [
        initiator_x25519_public.as_bytes().as_slice(), // ct_X: المفتاح العام للمبادر أولًا
        responder_x25519_public.as_bytes().as_slice(), // pk_X: المفتاح العام للمستجيب ثانيًا
        ct.as_slice(),                                 // النص المغلّف لـ ML-KEM-768
        transcript_context.as_slice(),                 // سياق المصافحة / وسم الغرض
    ] {
        expand.update(&(field.len() as u64).to_be_bytes());
        expand.update(field);
    }
    expand.update(&[0x01u8]);
    FixedOutput::finalize_into(expand, (&mut *session_key).into());
    session_key
}
```

**فخ شائع — لماذا تتجنب `hkdf 0.12` وتبني `Extract + Expand` فوق `Hmac<Sha256>`؟**

- **توافق `digest 0.11` وتصفير `PRK`:** حزمة `hkdf 0.12` غير متوافقة مع `digest 0.11` (`sha2 0.11` و`hmac 0.13`)، وتحتفظ بمخزن `PRK` داخلي غير مُصفَّر عند `Drop`. التنفيذ المباشر لـ RFC 5869 فوق `Hmac<Sha256>` مع `zeroize` يكتب `PRK` في `Zeroizing<[u8; 32]>` و`OKM` مباشرةً في `session_key` عبر `FixedOutput::finalize_into` بلا نسخة سرية متبقية.
- **ملاحظة صياغية (`(&mut *prk).into()` و`(&mut *session_key).into()` عبر `DerefMut`):** يفكّ `*` غلاف `Zeroizing<[u8; 32]>` ويأخذ مرجعًا حصريًا `&mut [u8; 32]` ثم يحوّله `.into()` إلى مخزن الخرج المطلوب لـ `FixedOutput::finalize_into` دون نقل أو نسخ السرّ، فتبقى حماية التصفير التلقائي عند `Drop` فعّالة.

**تثبيت الأدوار (`ct_X || pk_X`) ومرونة التشفير وقت الترجمة (`Suite-Tagged Enum`):**

- **القاعدة:** ضع دائمًا `ROLE_PINNED_EXPAND_TAG` ثم `suite_id` (`u16` Big-Endian) ثم الحقول المؤطَّرة بطول `u64` Big-Endian بترتيب ثابت: مفتاح المبادر (`ct_X`) قبل مفتاح المستجيب (`pk_X`) ثم `ct` ثم `transcript_context`.
- **لماذا يفشل الترتيب النسبي (`peer || our`)؟** يعكس كل طرف موقع المفتاحين عن الآخر، فيحسب `HMAC-SHA256` على تسلسلَين متعاكسَين ويشتق كل طرف مفتاح جلسة مختلفًا؛ بينما يصدّ الترتيب غير التبديلي `ct_X || pk_X` هجمات الانعكاس واستبدال المفتاح العام (`X-Wing`).
- **منع خلط المجموعات وقت الترجمة في Rust ([`src/pqc.rs`](../examples/level-09-crypto-pqc/src/pqc.rs)):**
  - **مجموعات موسومة بالنوع (`Suite-Tagged Enum`):** لا تقبل `derive_hybrid_session_key_with_roles` معامل `SuiteId` منفصلًا، بل تقرأ المعرّف مباشرةً من `HybridKeyBinding::X25519MlKem768` (`&[u8; 32]`) أو `HybridKeyBinding::SecP256r1MlKem768` (`SecP256r1PublicKey`)؛ فيصبح إقران `SecP256r1MlKem768` بمفاتيح `X25519` خطأ ترجمة مستحيل الوقوع.
  - **تحقّق تأطير `SEC1` وعضوية منحنى `NIST P-256` قبل الاشتقاق:** تتحقق `SecP256r1PublicKey::try_from_sec1_bytes` من تأطير `SEC1` (`33` بايت ببادئة `0x02`/`0x03` أو `65` بايت ببادئة `0x04`) ومن **عضوية النقطة على منحنى `NIST P-256`** (إحداثيات `< p` وتحقق المعادلة `y^2 ≡ x^3 - 3x + b mod p`)، فترفض أي طول أو بادئة خاطئة أو نقطة خارج المنحنى (مثل `[0x04; 65]`) قبل الوصول إلى `HKDF-Expand`.
  - **فرض طول النص المغلّف لـ `ML-KEM-768` وقت الترجمة (`MlKem768Ciphertext`):** يُغلِّف `MlKem768Ciphertext<'a>` مرجع مصفوفة ثابت الحجم `&'a [u8; 1088]` (`ML_KEM_768_CIPHERTEXT_LEN`) في كلا متغيّري `HybridKeyBinding`، فيرفض المترجم شرائح `&[u8]` الخام في `derive_hybrid_session_key_with_roles`، بينما ترفض `MlKem768Ciphertext::try_from_bytes` أي طول لا يساوي `1088` بايت بالضبط (`PqcError::InvalidCiphertextLength`).

### تفكيك صياغة Rust من المبادئ الأولى (`#[repr(u16)]`، `Hmac::<Sha256>`، و `(&mut *session_key).into()`)

- **`#[repr(u16)] enum KemSuite { X25519MlKem768 = 0x11EC }`:** يُثبّت التمثيل الذاكري للمميّز (Discriminant) بحجم `u16` بالضبط ليتطابق مع معرّف البروتوكول على السلك، ويتيح التحويل الصريح `suite as u16` إلى بايتات الشبكة `.to_be_bytes()`.
- **`&[u8; 32]` و`MlKem768Ciphertext<'_>` مقابل `&[u8]` في توقيع `combine_hybrid_secrets`:** استخدام `&[u8; 32]` لـ `x25519_ss` و`mlkem_ss` والنوع الغلافي `MlKem768Ciphertext<'_>` (فوق `&[u8; 1088]`) لـ `ct` يفرض أطوال الأسرار المشتركة والنص المغلّف لـ `ML-KEM-768` وقت الترجمة بلا فحص طول متكرر داخل المُجمِّع، بينما تبقى `context: &[u8]` شريحةً مرنة الطول لوسم السياق.
- **`Result<[u8; 32], &'static str>`:** يُعيد المصفوفة الناتجة بالقيمة على المكدّس بلا تخصيص Heap، ويستخدم سلسلة نصية ثابتة `&'static str` للخطأ محفوظة في مقطع `.rodata` طوال عمر البرنامج.
- **`out.chunks_exact_mut(4).zip(h)`:** يجزّئ مصفوفة الـ 32 بايت إلى 8 شرائح متساوية الحجم `&mut [u8]` (كل منها 4 بايتات بالضبط) لكتابة كلمات حالة SHA-256 الثماني بترتيب Big-Endian دون فحص حدود متكرر داخل الحلقة.
- **صياغة Turbofish في `Hmac::<Sha256>::new_from_slice(...)` و `SigningKey::<MlDsa65>::generate()`:** الرمز `::<T>` يحدّد معامل النوع العام (خوارزمية التجزئة أو مجموعة معاملات NIST) صراحةً عندما لا يستطيع المترجم استنتاجه من الوسائط وحدها.
- **`(&mut *session_key).into()` عبر `DerefMut`:** يفكّ `*` غلاف `Zeroizing<[u8; 32]>` ثم يأخذ `&mut` مرجعًا حصريًا للمصفوفة الداخلية ويمرّره عبر `.into()` مباشرةً إلى `FixedOutput::finalize_into` مع بقاء التصفير التلقائي عند `Drop`.
- **تصفير كامل السعة الاحتياطية لـ `Vec<u8>` (`0..capacity`) في `zeroize_vec`:**
  - التكرار على `&mut vec` يمسح النطاق النشط `0..len` فقط ويترك **السعة الاحتياطية (`len..capacity`)** بلا تصفير، مما قد يُبقي بقايا أسرار في ذاكرة `Heap` المحرَّرة بعد أي اقتطاع (`truncate`/`clear`) أو إعادة تخصيص.
  - لذلك نمدّد الطول إلى السعة الكاملة (`let cap = buf.capacity(); buf.resize(cap, 0);`) ثم نصفّر كامل النطاق بـ `ptr::write_volatile` و`compiler_fence(Ordering::SeqCst)` — وفي الإنتاج استخدم **`Zeroizing<Vec<u8>>`** (أو `zeroize::Zeroize`) التي تصفّر `0..capacity` تلقائيًا عند `Drop`.

### توقيع رقمي ما بعد كمّي في Rust (`ML-DSA-65` — FIPS 204)

```rust
// [خارجي: يتطلب حزمة ml-dsa (FIPS 204) مع features = ["getrandom", "zeroize"]]
use ml_dsa::common::getrandom::SysRng;
use ml_dsa::{ExpandedSigningKey, Generate, MlDsa65, SigningKey};

fn sign_and_verify_ml_dsa_65() {
    // 1) توليد مفتاح توقيع (يُصفَّر تلقائيًا عبر ZeroizeOnDrop) وتوسيعه للتوقيع مع سياق
    let sk = SigningKey::<MlDsa65>::generate();
    let expanded = ExpandedSigningKey::<MlDsa65>::from_seed(sk.as_seed());
    let vk = expanded.verifying_key();

    // 2) التوقيع بالوضع المُحصَّن (FIPS 204 Hedged Mode) عبر SysRng مع سياق فصل النطاق (حتى 255 بايت)
    let msg = b"release-manifest-v1";
    let ctx = b"firmware-sign-v1";
    let sig = expanded
        .sign_randomized(msg, ctx, &mut SysRng)
        .expect("ctx <= 255 bytes and OS RNG available");

    // 3) التحقق من التوقيع بنفس الرسالة والسياق؛ أي تغيير في الرسالة أو السياق يُبطل التحقق
    assert!(vk.verify_with_context(msg, ctx, &sig));
    assert!(!vk.verify_with_context(msg, b"other-context", &sig));
}
```

> **ملاحظة أمنية (`sign_randomized` مقابل `sign_deterministic`):** يطبّق `sign_randomized` الوضع **المُحصَّن (`Hedged`)** الموصى به في الإنتاج وفق FIPS 204 بخلط عشوائية `SysRng` مع الرسالة والمفتاح لصدّ هجمات حقن الأعطال؛ أما `sign_deterministic` فيُحجَز لمتجهات الاختبار المتكررة (`KATs`) أو البيئات التي لا يتوفر فيها مولّد عشوائية (`RNG`).

> **ملاحظة صياغية (معامل النوع `::<MlDsa65>` — Turbofish):** نحدّد مجموعة المعاملات صراحةً بصيغة `::<MlDsa65>` لأن `generate()` لا تأخذ معاملات تكفي المترجم لاستنتاج ما إذا كان المطلوب `MlDsa44` أم `MlDsa65` أم `MlDsa87`.

- **تطبيق عملي قابل للتشغيل:** نفّذ الكود الحقيقي والمترجَم لتغليف `ML-KEM-768` (FIPS 203) والدمج الهجين عبر `HKDF-SHA256` وتوقيع `ML-DSA-65` (FIPS 204) مع عزل السياق في [`src/pqc.rs`](../examples/level-09-crypto-pqc/src/pqc.rs) ضمن [`level-09-crypto-pqc`](../examples/level-09-crypto-pqc/) عبر `cargo test --manifest-path examples/Cargo.toml -p level-09-crypto-pqc`.
- **مختبر بداية عملي (`Starter Lab`):** طبّق `build_hybrid_kdf_input` (ربط وسم المجموعة والسرَّين الكلاسيكي والكمّي والنص المشفّر بالأطوال بلا غموض لصق)، و`fips_param_sizes` (أحجام NIST FIPS 203/204/205)، و`hybrid_x25519_mlkem768_fits_mtu` (`checked_add`) بصفر تبعيات في [`ex-09-constant-time/src/pqc.rs`](../exercises/ex-09-constant-time/src/pqc.rs) (راجع [`exercises/README.md`](../exercises/README.md)) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-09-constant-time`.

### خطأ قريب (Near-Miss)

```rust
// ❌ تمرير سر بطول خاطئ إلى دالة تشترط طولًا ثابتًا (32 بايت) للمفتاح المشترك
fn derive_session(secret: &[u8; 32]) -> u8 { secret[0] }

fn main() {
    let truncated_key = [0u8; 16]; // 128-bit فقط (غير كافٍ ضد خوارزمية غروفر!)
    let _ = derive_session(&truncated_key); // خطأ ترجمة E0308: expected `[u8; 32]`, found `[u8; 16]`
}
```

**لماذا يفشل؟** نظام الأنواع الثابت (`[u8; 32]`) يمنع تمرير مفتاح مقصوص (128-bit) مكان مفتاح 256-bit؛ وهذه القاعدة أساسية ضد **غروفر** الذي يُخفض أمان 128-bit إلى 64-bit فقط!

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

fn main() {
    println!("AES-128 -> {}-bit, AES-256 -> {}-bit",
        post_quantum_symmetric_bits(128),
        post_quantum_symmetric_bits(256));
}
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`AES-128 -> 64-bit, AES-256 -> 128-bit`**؛ ولذلك يُعَدّ **AES-256** (و **ChaCha20-Poly1305** بـ 256-bit) آمنًا كمّيًا لأن $2^{128}$ عملية كمّية تسلسلية غير ممكنة عمليًا، بينما ينخفض `AES-128` نظريًا إلى $2^{64}$.

</details>

## تحدي

اكتب هيكل `HybridPolicy` يمثّل نتيجة مصافحة هجينة (`suite_id: u16`, `x25519_ok: bool`, `mlkem_ok: bool`, `require_pqc: bool`) مع دالتين:
1. `fn is_quantum_safe(&self) -> bool` تعيد `true` فقط عند نجاح `mlkem_ok` وتطابق `suite_id == 0x11EC`.
2. `fn accept(&self) -> Result<(), &'static str>` ترفض أي تخفيض (`Downgrade`) إذا كان `require_pqc == true` وفشل المكوّن الكمّي، وتشترط نجاح كليهما لقبول المصافحة الهجينة الكاملة.

تحقق من الحالات الأربع (فشل الكل، كلاسيكي فقط مع `require_pqc = true`، كمّي فقط، وهجين كامل) في `main`.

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
        if self.x25519_ok && self.is_quantum_safe() {
            Ok(())
        } else {
            Err("incomplete hybrid handshake")
        }
    }
}

fn main() {
    let none = HybridPolicy { suite_id: 0x001D, x25519_ok: false, mlkem_ok: false, require_pqc: true };
    let downgrade = HybridPolicy { suite_id: 0x001D, x25519_ok: true, mlkem_ok: false, require_pqc: true };
    let pqc_only = HybridPolicy { suite_id: SUITE_X25519_MLKEM768, x25519_ok: false, mlkem_ok: true, require_pqc: true };
    let hybrid = HybridPolicy { suite_id: SUITE_X25519_MLKEM768, x25519_ok: true, mlkem_ok: true, require_pqc: true };

    assert!(!none.is_quantum_safe());
    assert_eq!(downgrade.accept(), Err("pqc downgrade rejected"));
    assert!(pqc_only.is_quantum_safe());
    assert_eq!(pqc_only.accept(), Err("incomplete hybrid handshake"));
    assert_eq!(hybrid.accept(), Ok(()));
    println!("hybrid downgrade-resistant policy verified");
}
```

</details>

---

- **شور** تكسر RSA و ECC بالكامل؛ **غروفر** تنصف أمان المتماثل والتجزئة نظريًا مع قيد عمق الدائرة التسلسلية (اعتمد مفاتيح **256-bit** و **SHA-384 / SHA-512 / SHA3-384+**).
- افصل أولويات الهجرة وفق **HNDL**: انشر تبادل المفاتيح الهجين **`X25519 + ML-KEM-768` (FIPS 203)** اليوم، وخطّط لتوقيعات **`ML-DSA` (FIPS 204)** و **`SLH-DSA` (FIPS 205)** حسب عمر الشهادات والبرمجيات الثابتة.
- اربط في مُجمِّع المفاتيح الهجين **كلا السرَّين + النصوص المشفّرة + معرّف المجموعة (`SuiteId`)** داخل **HKDF / KMAC** مع تصفير فوري (`zeroize`) ومراعاة ميزانية حزم TLS/QUIC.

**المصادر:** [معيار NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) / [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) / [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)، [مسودة IETF `X25519MLKEM768`](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/)، [مسودة `X-Wing`](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)، [بحث `KyberSlash`](https://kyberslash.cr.yp.to/)، [RustCrypto](https://github.com/RustCrypto) ([`ml-kem`](https://docs.rs/ml-kem/)، [`ml-dsa`](https://docs.rs/ml-dsa/)، [`slh-dsa`](https://docs.rs/slh-dsa/))، [توثيق `rustls` Hybrid PQC](https://github.com/rustls/rustls) | **السابق:** [9.2ب أمن الرموز التشفيرية (`JWT`/`JWS`/`JWE`، `PASETO v4`، و`PKCE S256`)](02b-cryptographic-token-security-jwt-paseto-oauth.md) | **التالي:** [9.4 الاختبار العشوائي (`cargo-fuzz`) وتحصين سلسلة التوريد](04-fuzzing-and-supply-chain-hardening.md) | **الدليل:** [دليل المستوى](./README.md)
