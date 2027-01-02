# 4.5ب طوابير المهام الدائمة وعمّال الإغلاق الآمن (`Transactional Outbox` و `WAL`)

**قنوات `tokio::sync::mpsc` تعيش في الذاكرة المتطايرة فقط؛ إذا انقطع التيار أو قتل النظام العملية (`SIGKILL`) ضاعت كل المهام المنتظرة فيها إلى الأبد.** لبناء طابور مهام يصمد أمام الأعطال نحتاج إلى كتابة المهمة على القرص ذرّيًا مع البيانات، وحماية التنفيذ بعقد إيجار مسيَّج، وتصريف المهام الجارية بنظافة عند الإغلاق.

**خريطة الدرس:** نغطي خمس ركائز أساسية لبناء طوابير مهام تصمد أمام الأعطال: مشكلة الكتابة المزدوجة وحل `Transactional Outbox`، وعقد الإيجار ورقم التسييج `Fencing Token`، ومجمّع العمّال المحدود والإغلاق الآمن عبر `JoinSet`، وسجلّ الكتابة المسبقة (`WAL`)، ثم بدائية مجموع التدقيق المشتركة (`checksum-primitives`). ونختم بقسم متقدم اختياري لاستعلامات `PostgreSQL`/`libsql` وتحصين الإنتاج.

> **حدود الملكية والترابط المنهجي:** يركّز هذا الدرس (**4.5ب**) على ديمومة الطابور المحلي داخل العملية وقاعدة البيانات (`Transactional Outbox`، سجل `WAL`، وعقود الإيجار المسيّجة في `Tokio`). أما عند توسيع النمط إلى **طوابير السحابة والحافة وسير العمل الدائم وتخزين الكائنات (`S3`)** عبر الشبكة، فتابع في [20.8 طوابير السحابة والحافة وسير العمل وتخزين الكائنات](../level-20-network-edge-and-protocols/08-cloud-edge-queues-workflows-and-s3.md).

---

## 1. مشكلة الكتابة المزدوجة وحل `Transactional Outbox`

إذا حفظ الخادم طلب شراء في قاعدة البيانات ثم أرسل مهمة إصدار الفاتورة إلى قناة في الذاكرة، فإن تعطل العملية بين الخطوتين يترك طلبًا مدفوعًا بلا فاتورة أبدًا.

تخيّل محاسبًا يكتب الفاتورة في الدفتر الرسمي ثم يرمي نسخة منها في سلة بريد ورقية على مكتبه؛ لو هبّت ريح طارت الورقة بينما بقي الدفتر! الحل (`Transactional Outbox`) أن يكتب الطلب ومهمة الفاتورة **في الصفحة نفسها داخل المعاملة الواحدة**؛ إمّا يُثبَّت الاثنان معًا على القرص أو يتراجعا معًا.

| آلية الطابور | تصمد بعد `SIGKILL`؟ | ذرّية مع قاعدة البيانات | أنسب استخدام |
| --- | --- | --- | --- |
| **`tokio::sync::mpsc`** | لا (تُفقد فورًا) | لا | ضغط عكسي داخلي لمهام قابلة لإعادة التوليد |
| **PostgreSQL `SKIP LOCKED`** | نعم | نعم (نفس المعاملة) | غالبية خوادم الإنتاج حتى آلاف المهام/ثانية |
| **`libsql` / `SQLite WAL`** | نعم | نعم (`BEGIN IMMEDIATE`) | خدمات عقدة واحدة أو الحافة |
| **وسيط موزّع (`NATS`/`Kafka`)** | نعم | عبر `Outbox Relay` | تدفقات ضخمة بين عشرات الخدمات |

---

## مثال عملي: عقد الإيجار المملوك (`LeasedJob`) وعرض التوصيل (`JobDelivery`) ورقم التسييج

إذا سحب عامل مهمةً ثم تجمّد مؤقتًا، فانتهت مهلتها وسحبها عامل ثانٍ، قد يستيقظ العامل الأول المتأخر ويكتب فوق نتيجة العامل الثاني؛ وإذا مرّرت رقم التسييج كقيمة `u64` خام إلى `ack`، فبوسع أي دالة نسخ الرقم أو تزويره أو تأكيد المهمة نفسها مرتين.

**النموذج الذهني قبل الكود (الملكية الأفينية والتسييج):** تخيّل غرفة فندق تُسلَّم لضيف ببطاقة إلكترونية إصدار `#1`. إذا انتهت مدة إقامته وسُلّمت الغرفة لضيف جديد ببطاقة إصدار `#2`، يرفض القفل البطاقة `#1` تلقائيًا (**بوابة التسييج `Fencing Token`**).

لكن في Rust نضيف طبقة حماية أقوى على مستوى الأنواع قبل التشغيل: بدل إعطاء الضيف رقم البطاقة مكتوبًا على ورقة يمكن تصويرها، نُغلق رقم التسييج (`lease_token`) كحقل **خاص** داخل نوع غير قابل للنسخ أو الاستنساخ يُسمّى **`LeasedJob`**.
- **الانتقال النهائي بالملكية (`self` بالقيمة):** تستهلك دوال الإنهاء (`ack_completed` أو `fail_or_dlq`) مقبض `LeasedJob` بالقيمة، فيستحيل وقت الترجمة تأكيد المهمة مرتين بالمقبض نفسه.
- **التمديد بالاستعارة (`&LeasedJob`):** يسمح تمديد الإيجار (`renew_lease`) باستعارة مشتركة دون نقل الملكية.
- **فصل بيانات المعالجة في `JobDelivery`:** عندما يمرّر مجمّع العمّال تفاصيل المهمة (`id` و`payload` و`attempt`) إلى دالة المعالج، ينشئ نسخة قراءة فقط من النوع **`JobDelivery`** **خالية تمامًا من `lease_token`** عبر `LeasedJob::delivery(&self)`، فتبقى ملكية `LeasedJob` حصرية لدى حلقة العامل وحدها.

إليك أولًا عقود الأنواع الأفينية (`LeaseToken` و`JobDelivery` و`LeasedJob`) كما في الحزمة المرجعية [`examples/level-04-tokio/src/durable_queue/types.rs`](../examples/level-04-tokio/src/durable_queue/types.rs):

```rust
mod lease_types {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) struct LeaseToken(pub(super) u64);

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct JobDelivery {
        pub job_id: u64,
        pub payload: String,
        pub attempt: u32,
    }

    #[derive(Debug, PartialEq, Eq)]
    pub struct LeasedJob {
        pub(super) job_id: u64,
        pub(super) payload: String,
        pub(super) lease_token: LeaseToken, // خاص: يستحيل تزويره أو تمريره كـ u64 خام
        pub(super) attempt: u32,
    }

    impl LeasedJob {
        pub fn issue_demo(job_id: u64, payload: String, attempt: u32) -> Self {
            Self { job_id, payload, lease_token: LeaseToken(attempt as u64), attempt }
        }

        pub fn delivery(&self) -> JobDelivery {
            JobDelivery {
                job_id: self.job_id,
                payload: self.payload.clone(),
                attempt: self.attempt,
            }
        }

        pub fn token_value(&self) -> u64 {
            self.lease_token.0
        }
    }
}

let leased = lease_types::LeasedJob::issue_demo(7, "charge-order-1".into(), 1);
let delivery = leased.delivery();
assert_eq!(delivery.job_id, 7);
assert_eq!(delivery.attempt, 1);
assert_eq!(leased.token_value(), 1);
assert_eq!(delivery.payload, "charge-order-1");
```

لماذا عزلنا `LeasedJob` عن `JobDelivery`؟
- إبقاء `lease_token` خاصًا داخل نوع غير قابل لـ `Copy` أو `Clone` يمنع دالة المعالج من الاحتفاظ برقم التسييج أو تزويره.
- تمنح الدالة `delivery()` نسخة قراءة فقط من `job_id` و`payload` و`attempt` دون تعريض العقد.
- الآن نضيف بوابة السحب والتسييج `QueueLeaseSlot` التي تُصدر عقدًا أحدث عند كل محاولة (`active_token += 1`) وتستهلك `LeasedJob` بالقيمة في `ack_completed` لرفض أي عامل متأخر:

```rust
mod lease_fencing {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct LeaseToken(u64);

    #[derive(Debug, PartialEq, Eq)]
    pub struct LeasedJob {
        job_id: u64,
        lease_token: LeaseToken,
        pub attempt: u32,
    }

    pub struct QueueLeaseSlot {
        job_id: u64,
        active_token: u64,
        attempt: u32,
        completed: bool,
    }

    impl QueueLeaseSlot {
        pub fn new(job_id: u64) -> Self {
            Self { job_id, active_token: 0, attempt: 0, completed: false }
        }

        pub fn claim(&mut self) -> Option<LeasedJob> {
            if self.completed {
                return None;
            }
            self.active_token += 1;
            self.attempt += 1;
            Some(LeasedJob {
                job_id: self.job_id,
                lease_token: LeaseToken(self.active_token),
                attempt: self.attempt,
            })
        }

        pub fn ack_completed(&mut self, leased: LeasedJob) -> bool {
            if self.completed
                || leased.job_id != self.job_id
                || leased.lease_token.0 != self.active_token
            {
                return false;
            }
            self.completed = true;
            true
        }
    }
}

let mut slot = lease_fencing::QueueLeaseSlot::new(101);
let stale_lease = slot.claim().unwrap();
let fresh_lease = slot.claim().unwrap();
assert_eq!(fresh_lease.attempt, 2);
assert!(!slot.ack_completed(stale_lease)); // رُفض العامل المتأخر واستُهلك مقبضه
assert!(slot.ack_completed(fresh_lease)); // استُهلك المقبض الأحدث بالقيمة
println!("leased_ack_ok job=101 attempt=2");
// leased_ack_ok job=101 attempt=2
```

تجمع هذه البنية بين ضمانين متكاملين: وقت الترجمة، إبقاء `lease_token` خاصًا داخل `LeasedJob` (دون `Copy` أو `Clone`) مع تمرير `JobDelivery` للمعالج يمنع المعالج من تزوير رمز التسييج أو تنفيذ `ack_completed` مرتين. ووقت التشغيل، ترفض المقارنة `leased.lease_token.0 != self.active_token` أي عامل متأخر يحمل مقبضًا قديمًا (`stale_lease`) بعد صدور عقد أحدث (`fresh_lease`).

وعند الانتقال من خانة واحدة إلى متعقّب يدير آلاف المهام في `HashMap`، يبرز شرط أمان ثالث: **سقف السعة المغلق (`Fail-Closed Capacity Bound`)**.

تجديد عقد لمهمة مسجّلة أصلًا لا يستهلك خانة جديدة، أمّا إدخال معرّف جديد عند امتلاء الجدول فيجب رفضه فورًا بخطأ مكتوب قبل الإدراج منعًا لـ نفاد الذاكرة (`OOM`).

> **مختبر بداية عملي:** يطبّق التمرين [`exercises/ex-04-atomics/src/durable_queue.rs`](../exercises/ex-04-atomics/src/durable_queue.rs) التسييج الأفيني مع سقف السعة (`LeaseClaimError::CapacityExceeded`) عبر `FencedLeaseTracker` و`FencedLease`، ويوسّعه تحدي المرحلة `FencedTaskCoordinator` في [`exercises/ex-04-atomics/src/milestone.rs`](../exercises/ex-04-atomics/src/milestone.rs).

### خطأ قريب (Near-Miss): الحذف عند السحب يضيع المهام عند الانهيار

إذا حذفت المهمة من الطابور لحظة سحبها ثم انهار العامل قبل تثبيت النتيجة، تختفي المهمة للأبد:

```rust
// ❌ [runtime] حذف المهمة قبل حفظ النتيجة يسبّب فقدانًا صامتًا عند الانهيار
use std::collections::VecDeque;

let mut queue = VecDeque::from(["charge-101", "charge-102"]);
let mut committed = Vec::new();
let job1 = queue.pop_front().unwrap();
let worker_crashed = true;
if !worker_crashed {
    committed.push(job1);
}
while let Some(job) = queue.pop_front() {
    committed.push(job);
}
assert_eq!(committed.len(), 2, "فقدان صامت: نُفّذت {} من 2 فقط!", committed.len());
```

بسبب إزالة `"charge-101"` قبل تثبيت الأثر الجانبي ضاعت المهمة فور انهيار العامل؛ والحل هو إبقاء المهمة في المخزن بحالة `Leased` حتى يصل إقرار إتمام (`ACK`) مسيَّج بعد الحفظ.

---

## 2. مجمّع العمّال المحدود والإغلاق الآمن (`Semaphore` + `JoinSet`)

إطلاق عمّال بلا سقف يغرق الخادم، وإلغاء المهام المقبولة فور وصول إشارة الإيقاف يقطعها في منتصف التنفيذ.

في ورشة صيانة فيها 4 منصّات عمل (`Semaphore`)، لا نستلم سيارة جديدة إلا عند وجود منصّة فارغة. وعند نهاية الدوام نوقف استلام السيارات الجديدة (`accept_cancel`)، لكننا **نُكمل تصليح كل سيارة فوق المنصّة بالفعل** داخل `JoinSet` قبل إغلاق الورشة. يوضّح المثال التالي تصريف كل المهام المقبولة قبل الإغلاق:

```rust
// [خارجي: يتطلب حزم tokio و tokio-util] مجمّع عمّال محدود يصرّف كل المهام المقبولة
async fn worker_pool(sem: std::sync::Arc<tokio::sync::Semaphore>,
    accept_cancel: tokio_util::sync::CancellationToken) {
    let mut join_set = tokio::task::JoinSet::new();
    loop {
        while join_set.try_join_next().is_some() {
            // تصريف مقابض المهام المكتملة أولًا بأول
        }
        let permit = tokio::select! {
            biased;
            _ = accept_cancel.cancelled() => break,
            Ok(p) = std::sync::Arc::clone(&sem).acquire_owned() => p,
        };
        join_set.spawn(async move { let _permit = permit; });
    }
    while join_set.join_next().await.is_some() {
        // انتظار اكتمال جميع المهام المقبولة قبل الإغلاق
    }
}
```

تحفظ هذه الحلقة ثلاث ثوابت معًا: حصد المهام المكتملة في مطلع كل دورة عبر `while join_set.try_join_next().is_some()` يمنع تراكم المقابض المنتهية في الذاكرة بلا سقف، وحجز `permit` قبل السحب ونقله عبر `let _permit = permit;` يربط السعة بعمر المهمة الفعلي (بعكس `let _ = sem.acquire().await;` الذي يُسقط المؤقت فورًا).

وعند إشارة الإلغاء `accept_cancel.cancelled()` تخرج الحلقة إلى `while join_set.join_next().await.is_some()` لإيقاف قبول مهام جديدة وتصريف جميع المهام الجارية بنظافة قبل الإغلاق.

> **تطبيق عملي قابل للتشغيل:** جرّب المخزن المرجعي الدائم `DurableJobStore` وعمّال `JoinSet` في [`examples/level-04-tokio/`](../examples/level-04-tokio/) عبر `cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example durable_queue_and_blocking`.

---

## 3. التحكم في القبول (`Admission Control`)، سجلّ الكتابة المسبقة (`WAL`)، والاسترداد المقيَّد

لماذا لا تكفي سقوف الاسترداد وحدها لحماية طابور دائم؟ تخيّل مخزنًا يقبل عددًا غير محدود من المهام أثناء التشغيل، ثم يفرض عند إعادة الإقلاع سقفًا صارمًا لحجم اللقطة (`64 MiB`) وعدد المهام (`1,000,000`) وحجم سجلّ `WAL` (`128 MiB`). النتيجة فخّ إنتاجي خطير: يقبل الخادم الكتابة ويعيد `200 OK`، ثم **يتعطّل نهائيًا عند أول إعادة تشغيل** لأن الحالة التي كتبها تتجاوز السقف الذي يرفض قراءته!

الحل الهندسي الصحيح يبدأ من **بوابة القبول عند الكتابة (`enqueue`)** و**تغليف السياسات بالبناء المحقَّق**: كل قيد يقبله `AdmissionLimits` يجب أن يبقى رياضيًا أدنى من سقوف اللقطة وسجلّ `WAL`، مع ضبط عتبات الضغط في `CompactionPolicy` بحدود موجبة ومقيَّدة.

يشبه ذلك **بوابة صعود الطائرة** مع **صمام أمان مختوم في المصنع** يتحقّق من المقاعد ووزن الحقائب قبل الإقلاع بدل اكتشاف الحمولة الزائدة عند الهبوط؛ ويتوقّف التشبيه عند الإدراجات المكرّرة (`idempotency_key` موجود مسبقًا)، لأن البوابة تُرجع المعرّف القائم أولًا بصفر تخصيص كومة حتى لو كان الطابور ممتلئًا.

إليك برنامجًا مصغّرًا يعمل مباشرةً ويجمع `AdmissionLimits` و`CompactionPolicy` داخل وحدة مغلّفة:

```rust
mod policy {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum CompactionPolicyError {
        ZeroMaxWalEntries,
        MaxWalEntriesTooLarge,
        ZeroMaxWalBytes,
        MaxWalBytesTooLarge,
        MaxRetainedTerminalJobsTooLarge,
    }
    pub struct CompactionPolicy {
        entries: usize,
        bytes: u64,
        retained: usize,
    }
    impl CompactionPolicy {
        pub const fn new(
            entries: usize, bytes: u64, retained: usize,
        ) -> Result<Self, CompactionPolicyError> {
            use CompactionPolicyError::*;
            match (entries, bytes, retained) {
                (0, _, _) => Err(ZeroMaxWalEntries),
                (n, _, _) if n > 1_000_000 => Err(MaxWalEntriesTooLarge),
                (_, 0, _) => Err(ZeroMaxWalBytes),
                (_, n, _) if n > (128 << 20) => Err(MaxWalBytesTooLarge),
                (_, _, n) if n > 1_000_000 => Err(MaxRetainedTerminalJobsTooLarge),
                _ => Ok(Self { entries, bytes, retained }),
            }
        }
        pub const fn limits(&self) -> (usize, u64, usize) {
            (self.entries, self.bytes, self.retained)
        }
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum AdmissionLimitsError {
        ZeroLimit,
        ExceedsSnapshotCap,
    }
    pub struct AdmissionLimits {
        bounds: (usize, usize, usize, usize),
    }
    impl AdmissionLimits {
        pub const fn new(
            jobs: usize, key: usize, payload: usize, live: usize,
        ) -> Result<Self, AdmissionLimitsError> {
            use AdmissionLimitsError::*;
            match (jobs, key, payload, live) {
                (0, _, _, _) | (_, 0, _, _) | (_, _, 0, _) | (_, _, _, 0) => Err(ZeroLimit),
                (_, _, _, cap) if 44usize.saturating_add(cap) >= 65_536 => Err(ExceedsSnapshotCap),
                _ => Ok(Self { bounds: (jobs, key, payload, live) }),
            }
        }
        pub const fn bounds(&self) -> (usize, usize, usize, usize) {
            self.bounds
        }
    }
}
assert_eq!(policy::CompactionPolicy::new(10, 1024, 500).unwrap().limits(), (10, 1024, 500));
assert_eq!(policy::AdmissionLimits::new(2, 16, 64, 512).unwrap().bounds(), (2, 16, 64, 512));
assert!(policy::AdmissionLimits::new(2, 16, 64, 65_536).is_err());
```

إبقاء الحقول خاصّة داخل `mod policy` يمنع بناء حدود قبول تتجاوز سقف الاسترداد أو عتبات ضغط صفرية وقت الترجمة. في التنفيذ الإنتاجي داخل [`examples/level-04-tokio/src/durable_queue/types.rs`](../examples/level-04-tokio/src/durable_queue/types.rs)، يتحقّق `AdmissionLimits::new` من أسوأ حالة للقطة وسجلّ `WAL` عبر خطأ مهيكل `AdmissionLimitsError`، بينما تتحرّر ميزانية البايتات الحية (`live_bytes`) فور انتقال المهمة إلى `Completed` أو `DeadLetter`.

### سجلّ الكتابة المسبقة (`WAL`) والاسترداد التدفّقي المقيَّد

بعد ضبط بوابة القبول، ننتقل إلى تحصين التخزين والاسترداد: إعادة كتابة ملف الطابور بالكامل عند كل مهمة بطيئة، وانقطاع التيار يترك ذيلًا ممزّقًا، وتحميل ملفات الاسترداد كاملةً في الذاكرة بلا سقف (`std::fs::read`) يعرّض الخادم لنفاد الذاكرة (`OOM`).

عندما يوشك سجلّ `WAL` على بلوغ سقف الاسترداد (`128 MiB`) يشغّل المخزن ضغطًا ذرّيًا لنقطة التحقّق قبل الإلحاق، أو يرفض الكتابة بفشل مغلق إذا تعذّر تفريغ المساحة.

تخيّل دفتر يومية يُكتب في آخره فقط ويُختم كل سطر بطوله ورمز فحص التكرار الدوري (`CRC32`). عند الاسترداد لا يفرغ الموظف الأرشيف كله فوق مكتبه دفعةً واحدة؛ بل يقرأ سطرًا فسطرًا ضمن سقف حجم صارم، ويتوقف فور مصادفة سطر ناقص ليقصّه (`truncate`) ويكمل بأمان. هكذا ننفّذ الاسترداد التدفّقي المقيَّد لإطارات `WAL` مع كشف الذيل الممزّق:

```rust,lib
pub fn replay_stream<R: std::io::Read>(
    mut reader: R,
    checkpoint_seq: u64,
    max_bytes: usize,
) -> (Vec<u64>, usize) {
    let mut offset = 0usize;
    let mut replayed = Vec::new();
    let mut frame = [0u8; 12];
    while offset + 12 <= max_bytes
        && reader.read_exact(&mut frame).is_ok()
        && frame[..4] == 8u32.to_le_bytes()
    {
        let seq = u64::from_le_bytes(frame[4..].try_into().unwrap());
        if seq > checkpoint_seq {
            replayed.push(seq);
        }
        offset += 12;
    }
    (replayed, offset)
}
```

القراءة التدفّقية بإطار ثابت (`12` بايتًا) مع شرط السقف `offset + 12 <= max_bytes` تمنع استنزاف الذاكرة أمام ملفات تالفة أو ضخمة، وتضمن التوقف فور مصادفة ذيل ناقص أو طول غير صالح (`!= 8`). وبإرجاع `(replayed, offset)` يحصل المستردّ على السجلات الأحدث من `checkpoint_seq` فقط وعلى آخر إزاحة سليمة `offset` صالحة لبتر الملف عندها بأمان (مع إضافة فحص `CRC32` في الإنتاج).

### قراءة الساعة الجدارية بالفشل المغلق واسترداد المواعيد بحساب مُحقَّق

لا يمكن حفظ `Instant` الرتيبة مباشرةً على القرص لأنها تبدأ من لحظة إقلاع النظام، لذا نُحوّل مواعيد الاستحقاق (`run_at`) وعقود الإيجار (`locked_until`) إلى ملّي-ثوانٍ منذ `UNIX_EPOCH` عبر `SystemTime::now()`.

التعامل المتساهل مع هذا التحويل يفتح بابين للفشل الصامت أو الانهيار:
- **إخفاء تراجع الساعة الجدارية:** إذا قفزت ساعة الخادم (`RTC`) إلى ما قبل عام 1970 فأرجعت `duration_since(UNIX_EPOCH)` خطأً، فإن `.unwrap_or_default()` تكتب `0` في `WAL` ونقطة التحقّق، فتظهر كل عقود الإيجار منتهية فورًا ويُسحب العمل نفسه أكثر من مرة.
- **ذعر (`panic!`) عند استرداد طابع تالف:** عند إعادة التشغيل نُحوّل الطابع المحفوظ `target_ms: u64` إلى `Instant` جديد؛ وإذا احتوى الملف التالف قيمة مثل `u64::MAX`، فإن الجمع غير المحقَّق `now_instant + Duration::from_millis(delta)` يفيض ويُسقط الخدمة لحظة الإقلاع.

**النموذج الذهني:** فكّر في ساعة الاستقبال الفندقي؛ إذا تعطّلت الساعة الجدارية لا يكتب الموظف «سنة 1970» على بطاقات النزلاء ليكمل العمل، بل يوقف الإصدار بفشل مغلق (`StoreError::ClockUnavailable`) حتى تُصحَّح الساعة.

وعند قراءة سجلّ قديم يزعم أن موعد المغادرة بعد 500 مليون سنة (`u64::MAX`)، يتحقّق المخزن أولًا من أفق استرداد معقول ثم يجمع الفارق عبر `Instant::checked_add` ليُرجع `StoreError::Persistence` دون `panic!`. راجع التنفيذ الإنتاجي لـ `try_now_epoch_ms` و`try_epoch_ms_to_instant` في [`examples/level-04-tokio/src/durable_queue/wal.rs`](../examples/level-04-tokio/src/durable_queue/wal.rs).

---

## 4. حزمة مساحة العمل المشتركة: بدائية مجموع التدقيق (`checksum-primitives`)

كيف نكشف فورًا أي بايت تالف في إطارات `WAL` أو نقاط التحقّق عبر حزم متعددة دون تكرار جدول **فحص التكرار الدوري (`CRC-32` — *Cyclic Redundancy Check*)** أو تخصيص ذاكرة على الكومة؟

تشبه حزمة [`checksum-primitives`](../examples/checksum-primitives/src/lib.rs) **ختمًا رقميًا محسوبًا مسبقًا على كل طرد** يطابق محتواه بدقة وفق معيار `IEEE 802.3` (`0xEDB8_8320`) سواء حسبتَه دفعة واحدة أو على دفعات متتابعة؛ ويتوقف التشبيه عند الهجمات المتعمّدة، لأن `CRC-32` يكشف تلف القرص العرضي فقط ولا يغني عن مصادقة الرسائل التشفيرية ضد التلاعب المتعمّد. إليك مثالًا مباشرًا على استخدامها:

```rust
// [خارجي: يتطلب checksum-primitives] حساب CRC-32 دفعة واحدة وتدريجيًا بلا تخصيص
use checksum_primitives::{Crc32Ieee, crc32_ieee};

#[test]
fn checksum_primitives_demo() {
    let one_shot = crc32_ieee(b"123456789");
    let mut streaming = Crc32Ieee::new();
    streaming.update(b"1234");
    streaming.update(b"56789");
    assert_eq!(one_shot, 0xCBF4_3926);
    assert_eq!(streaming.finalize(), one_shot);
}
```

تجمع `checksum-primitives` مصدر الحقيقة الوحيد لتدقيق `IEEE 802.3` (`0xCBF4_3926` لمتجه الاختبار `b"123456789"`) في بيئة `#![no_std]` وتحت `#![forbid(unsafe_code)]`.

تحسب `crc32_ieee` المجموع دفعةً واحدةً بجدول `const fn`، بينما يتيح `Crc32Ieee` التغذية التدفّقية عبر `update` ثم `finalize` بالنتيجة المطابقة تمامًا لإطارات `WAL` في `level-04-tokio` ومقاطع `PNG` في `level-06-web-security`.

---

## قسم متقدم يمكن تخطيه: `PostgreSQL SKIP LOCKED`، عقود التسليم، ومخزن `DurableJobStore` (`examples/level-04-tokio`)

> هذا القسم يجمع تفاصيل التحصين الإنتاجي؛ يمكنك تخطيه في المرور الأول والعودة إليه عند بناء طابور دائم حقيقي.

### أ) استعلام `PostgreSQL SKIP LOCKED` و `libsql`/`SQLite WAL`

في **PostgreSQL** نفصل المسار إلى خطوتين ذريتين واضحتين باستخدام `FOR UPDATE SKIP LOCKED` لتفادي انتظار الأقفال:

أولًا، ننقل المهام التي انتهت مدة إيجارها واستنفدت كل محاولاتها (`attempts >= max_attempts`) إلى حالة `dead_letter`:

```sql
UPDATE outbox_jobs
SET status = 'dead_letter'
WHERE id IN (
    SELECT id FROM outbox_jobs
    WHERE status = 'leased'
      AND locked_until <= now()
      AND attempts >= max_attempts
    FOR UPDATE SKIP LOCKED
)
RETURNING id;
```

ثانيًا، يحجز العامل مهمةً واحدةً جاهزةً (`queued` أو إيجارًا منتهيًا لم يستنفد محاولاته) ويرفع `lease_token` و`attempts` ذريًا:

```sql
WITH claimed AS (
    SELECT id FROM outbox_jobs
    WHERE (status = 'queued' AND run_at <= now())
       OR (status = 'leased' AND locked_until <= now() AND attempts < max_attempts)
    ORDER BY run_at ASC, id ASC FOR UPDATE SKIP LOCKED LIMIT 1
)
UPDATE outbox_jobs j
SET status = 'leased', lease_owner = $1, lease_token = j.lease_token + 1,
    locked_until = now() + ($2 || ' seconds')::interval, attempts = j.attempts + 1
FROM claimed WHERE j.id = claimed.id
RETURNING j.id, j.idempotency_key, j.payload, j.lease_token, j.attempts;
```

أمّا في **`libsql` / `SQLite`** ففعّل `PRAGMA journal_mode = WAL;` و `PRAGMA busy_timeout = 5000;` وابدأ السحب بـ `BEGIN IMMEDIATE` ثم `UPDATE ... RETURNING *`.

### ب) العقود الإنتاجية الأربعة وتفاصيل `DurableJobStore` (`examples/level-04-tokio/src/durable_queue/store.rs`)

#### عقود التسليم وبوابة القبول عند الكتابة

- **العقود الأربعة:** (1) تسليم مرة واحدة على الأقل مع `UNIQUE(idempotency_key)`، (2) عقد إيجار مع نبض قلب (`Heartbeat` بـ `MissedTickBehavior::Delay`) وتسييج `lease_token`، (3) تراجع أُسّي مع تشتيت كامل (`Full Jitter`)، (4) طابور رسائل ميتة (`DLQ`) عند استنفاد المحاولات.
- **التحكم الموحّد في القبول عند الكتابة (`enqueue`):** يتحقّق المخزن أولًا من `idempotency_key` لإرجاع المكرّر بصفر تخصيص، ثم يفرض حدود `AdmissionLimits` الأربع مُرجعًا `StoreError::QueueFull` أو `KeyTooLarge` أو `PayloadTooLarge` أو `LiveByteBudgetExceeded` دون تعديل الذاكرة أو `WAL`.
- **حماية سقف `WAL` والضغط الاستباقي:** قبل إلحاق إطار جديد إلى القرص، يتحقّق `enqueue` من ألا يتجاوز حجم `WAL` سقف الاسترداد (`128 MiB`)، فيشغّل `sync_to_disk` تلقائيًا لضغط اللقطة أو يفشل مغلقًا قبل كتابة سجل يتعذّر استرداده.

#### الاسترداد المقيَّد، الساعة، وصحة نقاط التحقّق

- **الاسترداد المقيَّد وسقوف الموارد (سياسة الفشل المغلق `Fail-Closed Bounds`):** تُقرأ اللقطة عبر `read_to_end_bounded` من [`examples/bounded-io-primitives/`](../examples/bounded-io-primitives/src/lib.rs) بدلًا من `std::fs::read` دون الاكتفاء بـ `metadata().len()`، وتُعاد إطارات `WAL` تدفّقيًا عبر `BufReader` ضمن السقوف نفسها (`64 MiB` للقطة، `1,000,000` مهمة، `128 MiB` لسجل `WAL`، و`16 MiB` للإطار).
- **ساعة فشل مغلق وحساب استرداد مُحقَّق:** تفشل قراءات الساعة الجدارية مغلقًا بـ `StoreError::ClockUnavailable` عند تراجع الساعة قبل `UNIX_EPOCH` بدل كتابة `0`، وتُستردّ الطوابع الزمنية عبر `Instant::checked_add` مع سقف أفق استرداد في [`examples/level-04-tokio/src/durable_queue/wal.rs`](../examples/level-04-tokio/src/durable_queue/wal.rs) لمنع `panic!` أمام القيم التالفة مثل `u64::MAX`.
- **فصل الأخطاء ومنع انقسام الحالة (`Split-Brain`):** افصل `StoreError` (أعطال القرص) عن `JobError` (فشل منطق المهمة) كي لا تُنقل مهام سليمة إلى `DLQ`. وأثناء الضغط الذرّي (`write_tmp` ← `rename` ← `dir.sync_all`)، إذا فشل `dir.sync_all()` بعد `rename` (`StoreError::PostRenameDirSync`)، فالملف الجديد أصبح مرئيًا بالفعل فتُحدَّث الذاكرة لتطابقه.
- **صحة ضغط نقاط التحقّق والتهدئة بعد الإخفاق (`CompactionHealth`):** عند تعثّر الضغط التلقائي بعد تثبيت سجل `WAL`، لا تُسقَط المعاملة الملتزَم بها، بل يسجّل المخزن العطل في `CompactionHealth` (`last_error` و`consecutive_failures` و`is_healthy()`) مع عتبات تهدئة متصاعدة (`next_retry_wal_entries` و`next_retry_wal_bytes`) تمنع إعادة ترميز اللقطة عند كل كتابة لاحقة حتى ينجح ضغط تالٍ أو يُستدعى `sync_to_disk`.
- **استخراج اللقطات بلا نسخ نصّي تحت القفل:** يُخزَّن `last_error` داخل `JobStatus::DeadLetter` كـ `Arc<str>` (مثل `idempotency_key` و `payload`) حتى لا ينسخ استخراج لقطة الضغط تحت قفل `Mutex` أي سلاسل نصية على الكومة.

### ج) خريطة وحدات `durable_queue` وميزانية التخصيص

- **بوابة الحزمة والحالة وسجل `WAL`:** تجمع [`examples/level-04-tokio/src/lib.rs`](../examples/level-04-tokio/src/lib.rs) (`JobRequest` و`BoundedRunStats` و`BroadcastReport`) وحدات المستوى 4، وتفصل [`durable_queue/mod.rs`](../examples/level-04-tokio/src/durable_queue/mod.rs) آلة الحالة في [`state.rs`](../examples/level-04-tokio/src/durable_queue/state.rs) عن سجل الإلحاق في [`wal.rs`](../examples/level-04-tokio/src/durable_queue/wal.rs).
- **أنواع القبول والمجال (`types.rs`):** يعرّف [`types.rs`](../examples/level-04-tokio/src/durable_queue/types.rs) هياكل `AdmissionLimits` و`AdmissionLimitsError` و`JobRecord` و`EnqueueOutcome` و`FailOutcome` و`DeadLetterOutcome` و`NonZeroDuration` و`CompactionHealth`.
- **إعدادات العمّال وسقوف الضغط:** يضبط [`types.rs`](../examples/level-04-tokio/src/durable_queue/types.rs) هياكل `WorkerPoolConfig` و`WorkerRunReport` و`PoolTermination` مع ثوابت `MAX_COMPACTION_WAL_BYTES` و`MAX_COMPACTION_WAL_ENTRIES` و`MAX_RETAINED_TERMINAL_JOBS_LIMIT`.
- **نقاط التحقّق والاسترداد:** ينفّذ [`checkpoint.rs`](../examples/level-04-tokio/src/durable_queue/checkpoint.rs) الضغط الذرّي، بينما يعيد [`checkpoint/replay.rs`](../examples/level-04-tokio/src/durable_queue/checkpoint/replay.rs) تشغيل `WAL` مع بتر الذيل الممزّق.
- **الواجهة ومسارات القرص:** توفّر [`store.rs`](../examples/level-04-tokio/src/durable_queue/store.rs) واجهة `DurableJobStore`، وتدير [`store/persistence.rs`](../examples/level-04-tokio/src/durable_queue/store/persistence.rs) عمليات الحفظ والضغط على القرص.
- **العمّال والاختبارات وميزانية الكومة:** يدير [`worker.rs`](../examples/level-04-tokio/src/durable_queue/worker.rs) `run_bounded_worker_pool` و`full_jitter_backoff`، مع [`tests/durable_queue.rs`](../examples/level-04-tokio/tests/durable_queue.rs) ومخصّص `CountingAllocator` في [`examples/rl-alloc-counter/src/lib.rs`](../examples/rl-alloc-counter/src/lib.rs).

> **مختبر بداية عملي (`Starter Lab`):** طبّق أنماط مجمّع العمّال المحدود والعزل غير المحجوب والتسييج في حزمة [`exercises/ex-04-atomics/`](../exercises/ex-04-atomics/) عبر `cargo test --manifest-path exercises/Cargo.toml -p ex-04-atomics`.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نقيّد استرداد الإيجار بـ `attempts < max_attempts`؟** لأن رسالة سامة تُسقط العامل باستمرار ستُسترد إلى الأبد وتجوّع الطابور ما لم تُنقل إلى `DLQ`.
- **متى تتجاوز قاعدة البيانات كطابور؟** عند آلاف المهام في الثانية مع عشرات المستهلكين، انتقل إلى وسيط موزّع مثل `NATS` أو `Kafka` مع إبقاء `Outbox Relay` للحفاظ على ذرّية الكتابة.

## خطأ شائع

> **الخطأ:** الاعتماد على `tokio::sync::mpsc` وحده لاستقبال أوامر الدفع مع افتراض أن الإغلاق الآمن يكفي لمنع فقدانها.
> **التصحيح:** انقطاع الطاقة و `SIGKILL` و `OOMKill` لا تمنح التطبيق مهلة إغلاق أصلًا؛ أي مهمة غير مكتوبة على قرص (`Outbox` أو `WAL`) قبل الردّ على العميل معرّضة للضياع.

## توقّع النتيجة

في دالة ضغط نقطة التحقّق التالية، إذا نجح `rename` ثم فشل `dir_sync_ok`، ما قيمتا `mem` و `disk` بعد العودة؟

```rust
#[derive(Debug)]
enum CheckpointErr {
    PreRenameIo,
    PostRenameDirSync,
}

fn compact_step(
    mem: &mut u64,
    disk: &mut u64,
    seq: u64,
    rename_ok: bool,
    dir_sync_ok: bool,
) -> Result<(), CheckpointErr> {
    if !rename_ok {
        return Err(CheckpointErr::PreRenameIo);
    }
    *disk = seq;
    *mem = seq;
    if dir_sync_ok {
        Ok(())
    } else {
        Err(CheckpointErr::PostRenameDirSync)
    }
}

let mut mem = 10u64;
let mut disk = 10u64;
let res = compact_step(&mut mem, &mut disk, 15, true, false);
println!("res={res:?}, mem={mem}, disk={disk}");
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`res=Err(PostRenameDirSync), mem=15, disk=15`**.
لأن `rename` نجح بالفعل وأصبح الملف الجديد مرئيًا على القرص، فتبقى الذاكرة مطابقةً للقرص منعًا لانقسام الحالة مع الإبلاغ الصريح عن فشل مزامنة الدليل.

</details>

## تحدي

اكتب دالة `backoff_upper_bound_ms(base_ms: u64, cap_ms: u64, attempt: u32) -> u64` تحسب السقف الأعلى للتراجع الأُسّي (`min(cap, base * 2^(attempt - 1))`) بأمان ضد الفيضان (`saturating_mul` و `checked_shl`) بحيث تعامل `attempt == 0` كالمحاولة الأولى (`1`) وتختبرها عند المحاولات `1` و `4` و `100`.

<details>
<summary>الحل المقترح</summary>

```rust
fn backoff_upper_bound_ms(base_ms: u64, cap_ms: u64, attempt: u32) -> u64 {
    let shift = attempt.saturating_sub(1);
    let factor = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
    base_ms.saturating_mul(factor).min(cap_ms)
}

assert_eq!(backoff_upper_bound_ms(100, 5_000, 1), 100);
assert_eq!(backoff_upper_bound_ms(100, 5_000, 4), 800);
assert_eq!(backoff_upper_bound_ms(100, 5_000, 100), 5_000);
println!("backoff_cap_verified={}", backoff_upper_bound_ms(100, 5_000, 100));
// backoff_cap_verified=5000
```

جمع `attempt.saturating_sub(1)` مع `checked_shl` و`saturating_mul` يضمن خلو حساب التراجع الأُسّي من الفيضان حتى عند المحاولات الكبيرة مثل `100`، ثم تقصّ `.min(cap_ms)` الناتج عند السقف الأعلى `5_000` مللي ثانية.

</details>

---

- لا تستخدم `mpsc` كطابور دائم؛ اجمع كتابة البيانات والمهمة في معاملة واحدة (`Transactional Outbox`) مع مفاتيح عدم تكرار و `DLQ`.
- احمِ التنفيذ بعقد إيجار ورقم تسييج رتيب (`lease_token`) لمنع العامل المتأخر من الكتابة فوق عامل أحدث.
- قيّد العمّال بـ `Semaphore` وأدرهم في `JoinSet`، وعند الإغلاق أوقف السحب الجديد وصرّف كل المهام المقبولة قبل الخروج.
- في المخازن المحلية اعتمد سجلّ `WAL` مؤطّرًا مع قطع الذيل الممزّق وفصل `StoreError` عن `JobError`.

**المصادر:** [PostgreSQL `SELECT FOR UPDATE SKIP LOCKED`](https://www.postgresql.org/docs/current/sql-select.html#SQL-FOR-UPDATE-SHARE)، [AWS Architecture Blog — Exponential Backoff and Jitter](https://aws.amazon.com/blogs/architecture/exponential-backoff-and-jitter/)، [SQLite WAL Docs](https://www.sqlite.org/wal.html)، [Tokio Tutorial (`tokio.rs`)](https://tokio.rs/tokio/tutorial)، [Tokio `task::spawn_blocking`](https://docs.rs/tokio/latest/tokio/task/fn.spawn_blocking.html) | **السابق:** [4.5 وقت تشغيل `Tokio`: الأنماط، القنوات، والمزالق](05-tokio-runtime-patterns-and-pitfalls.md) | **التالي:** [4.6 الإجماع الموزَّع (`Raft`/`BFT`) واختبار المحاكاة الحتمية (`DST`)](06-distributed-consensus-and-dst.md) | **الدليل:** [دليل المستوى](./README.md)
