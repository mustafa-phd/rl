# 4.5ب طوابير المهام الدائمة وعمّال الإغلاق الآمن (`Transactional Outbox` و `WAL`)

**قنوات `tokio::sync::mpsc` تعيش في الذاكرة المتطايرة فقط؛ إذا انقطع التيار أو قتل النظام العملية (`SIGKILL`) ضاعت كل المهام المنتظرة فيها إلى الأبد.** لبناء طابور مهام يصمد أمام الأعطال نحتاج إلى كتابة المهمة على القرص ذرّيًا مع البيانات، وحماية التنفيذ بعقد إيجار مسيَّج، وتصريف المهام الجارية بنظافة عند الإغلاق.

**خريطة الدرس:** نغطي خمس ركائز أساسية لبناء طوابير مهام تصمد أمام الأعطال: مشكلة الكتابة المزدوجة وحل `Transactional Outbox`، وعقد الإيجار ورقم التسييج `Fencing Token`، ومجمّع العمّال المحدود والإغلاق الآمن عبر `JoinSet`، وسجلّ الكتابة المسبقة `WAL`، ثم بدائية مجموع التدقيق المشتركة (`checksum-primitives`). ونختم بقسم متقدم اختياري لاستعلامات `PostgreSQL`/`libsql` وتحصين الإنتاج.

> **حدود الملكية والترابط المنهجي:** يركّز هذا الدرس (**4.5ب**) على ديمومة الطابور المحلي داخل العملية وقاعدة البيانات (`Transactional Outbox`، سجل `WAL`، وعقود الإيجار المسيّجة في `Tokio`). أما عند توسيع النمط إلى **طوابير السحابة والحافة وسير العمل الدائم وتخزين الكائنات (`S3`)** عبر الشبكة، فتابع في [20.8 طوابير السحابة والحافة وسير العمل وتخزين الكائنات](../level-20-network-edge-and-protocols/08-cloud-edge-queues-workflows-and-s3.md).

---

## 1. مشكلة الكتابة المزدوجة وحل `Transactional Outbox`

**المشكلة في جملة:** إذا حفظ الخادم طلب شراء في قاعدة البيانات ثم أرسل مهمة إصدار الفاتورة إلى قناة في الذاكرة، فإن تعطل العملية بين الخطوتين يترك طلبًا مدفوعًا بلا فاتورة أبدًا.

**تشبيه حسي واضح:** تخيّل محاسبًا يكتب الفاتورة في الدفتر الرسمي ثم يرمي نسخة منها في سلة بريد ورقية على مكتبه؛ لو هبّت ريح طارت الورقة بينما بقي الدفتر! الحل (`Transactional Outbox`) أن يكتب الطلب ومهمة الفاتورة **في الصفحة نفسها داخل المعاملة الواحدة**؛ إمّا يُثبَّت الاثنان معًا على القرص أو يتراجعا معًا.

| آلية الطابور | تصمد بعد `SIGKILL`؟ | ذرّية مع قاعدة البيانات | أنسب استخدام |
| --- | --- | --- | --- |
| **`tokio::sync::mpsc`** | لا (تُفقد فورًا) | لا | ضغط عكسي داخلي لمهام قابلة لإعادة التوليد |
| **PostgreSQL `SKIP LOCKED`** | نعم | نعم (نفس المعاملة) | غالبية خوادم الإنتاج حتى آلاف المهام/ثانية |
| **`libsql` / `SQLite WAL`** | نعم | نعم (`BEGIN IMMEDIATE`) | خدمات عقدة واحدة أو الحافة |
| **وسيط موزّع (`NATS`/`Kafka`)** | نعم | عبر `Outbox Relay` | تدفقات ضخمة بين عشرات الخدمات |

---

## مثال عملي: عقد الإيجار ورقم التسييج (`Lease + Fencing Token`)

**المشكلة في جملة:** إذا سحب عامل مهمةً ثم تجمّد مؤقتًا، فانتهت مهلتها وسحبها عامل ثانٍ، قد يستيقظ العامل الأول المتأخر ويكتب فوق نتيجة العامل الثاني!

**تشبيه حسي واضح:** تخيّل غرفة فندق تُسلَّم لضيف ببطاقة إلكترونية إصدار `#1`. إذا تأخر الضيف وانتهت مدة حجزه، يبرمج الاستقبال القفل لبطاقة جديدة إصدار `#2` للضيف التالي؛ لو عاد الضيف الأول لاحقًا ببطاقة `#1` يرفض الباب فتحه تلقائيًا.

**كود قصير:**

```rust
mod lease_guard {
    #[derive(Debug, PartialEq, Eq)]
    pub struct FencedLease {
        token: u64,
    }

    pub struct Tracker {
        active_token: u64,
        completed: bool,
    }

    impl Tracker {
        pub fn new() -> Self {
            Self { active_token: 0, completed: false }
        }

        pub fn claim(&mut self) -> Option<FencedLease> {
            if self.completed {
                return None;
            }
            self.active_token += 1;
            Some(FencedLease { token: self.active_token })
        }

        pub fn ack(&mut self, lease: FencedLease) -> bool {
            if self.completed || lease.token != self.active_token {
                return false;
            }
            self.completed = true;
            true
        }
    }
}

let mut tracker = lease_guard::Tracker::new();
let old_lease = tracker.claim().unwrap();
let fresh_lease = tracker.claim().unwrap();
assert!(!tracker.ack(old_lease)); // رفض العامل المتأخر برقم 1 واستهلاك مقبضه
assert!(tracker.ack(fresh_lease)); // استهلاك المقبض الأحدث برقم 2 بالقيمة
println!("fenced_ack_ok token=2");
// fenced_ack_ok token=2
```

يجمع هذا التصميم بين طبقتي أمان: يمنع تغليف `FencedLease` (بحقول خاصة ودون اشتقاق `Copy` أو `Clone`) تزوير الأرقام أو استدعاء `ack` مرتين بالمقبض نفسه في زمن التصريف.

وفي وقت التشغيل، تعمل المقارنة `lease.token != self.active_token` كبوابة تسييج ترفض أي عامل متأخر يحمل مقبضًا أقدم (`old_lease`) بعد أن استلم عامل أحدث المهمة (`fresh_lease`). ويطبّق التمرين [`exercises/ex-04-atomics/src/durable_queue.rs`](../exercises/ex-04-atomics/src/durable_queue.rs) النمط نفسه عبر `FencedLeaseTracker` و`FencedLease`.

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

## 3. مجمّع العمّال المحدود والإغلاق الآمن (`Semaphore` + `JoinSet`)

**المشكلة في جملة:** إطلاق عمّال بلا سقف يغرق الخادم، وإلغاء المهام المقبولة فور وصول إشارة الإيقاف يقطعها في منتصف التنفيذ.

**تشبيه حسي واضح:** في ورشة صيانة فيها 4 منصّات عمل (`Semaphore`)، لا نستلم سيارة جديدة إلا عند وجود منصّة فارغة. وعند نهاية الدوام نوقف استلام السيارات الجديدة (`accept_cancel`)، لكننا **نُكمل تصليح كل سيارة فوق المنصّة بالفعل** داخل `JoinSet` قبل إغلاق الورشة.

**كود قصير (تصريف كل المهام المقبولة قبل الإغلاق):**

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

## 4. سجلّ الكتابة المسبقة (`WAL`) والاسترداد التدفّقي المقيَّد

**المشكلة في جملة:** إعادة كتابة ملف الطابور بالكامل عند كل مهمة بطيئة، وانقطاع التيار يترك ذيلًا ممزّقًا، وتحميل ملفات الاسترداد كاملةً في الذاكرة بلا سقف (`std::fs::read`) يعرّض الخادم لنفاد الذاكرة (`OOM`) أمام ملفات تالفة أو ضخمة.

**تشبيه حسي واضح:** تخيّل دفتر يومية يُكتب في آخره فقط ويُختم كل سطر بطوله ورمز فحص التكرار الدوري (`CRC32`). عند الاسترداد لا يفرغ الموظف الأرشيف كله فوق مكتبه دفعةً واحدة؛ بل يقرأ سطرًا فسطرًا ضمن سقف حجم صارم، ويتوقف فور مصادفة سطر ناقص ليقصّه (`truncate`) ويكمل بأمان.

**كود قصير (استرداد تدفّقي مقيَّد لإطارات `WAL` مع كشف الذيل الممزّق):**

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

### تغليف سياسة الضغط (`CompactionPolicy`) بالبناء المحقَّق

**المشكلة في جملة:** ترك حقول `CompactionPolicy` عامة (`pub`) يسمح للمستدعي بتمرير عتبات صفرية أو `usize::MAX` عبر قالب الهيكل المباشر، فيعطّل الضغط أو يترك السجلات النهائية تنمو بلا سقف.

**تشبيه حسي واضح:** تغليف السياسة يشبه **صمام أمان مختومًا في المصنع** لا يقبل سوى قراءات ضمن النطاق الآمن ويمنع تعديلها يدويًا من الخارج؛ ويتوقف التشبيه عند وقت التشغيل لأن الباني يضبط السقوف عند التركيب فقط، بينما يراقب المخزن استهلاك القرص الفعلي عند كل كتابة.

```rust
mod policy {
    pub struct CompactionPolicy {
        max_entries: usize,
        max_bytes: u64,
    }

    impl CompactionPolicy {
        pub const fn new(max_entries: usize, max_bytes: u64) -> Result<Self, &'static str> {
            if max_entries == 0 || max_bytes == 0 {
                Err("wal compaction thresholds must be greater than zero")
            } else if max_entries > 1_000_000 || max_bytes > (128 << 20) {
                Err("wal compaction thresholds exceed safety cap")
            } else {
                Ok(Self { max_entries, max_bytes })
            }
        }

        pub const fn limits(&self) -> (usize, u64) {
            (self.max_entries, self.max_bytes)
        }
    }
}

assert_eq!(policy::CompactionPolicy::new(10, 1024).unwrap().limits(), (10, 1024));
assert!(policy::CompactionPolicy::new(0, 1024).is_err());
```

إبقاء حقلي `max_entries` و`max_bytes` خاصّين داخل وحدة `mod policy` يجعل البناء المباشر مستحيلًا وقت الترجمة (خطأ حقل خاص)، فلا تدخل أي سياسة إلى المخزن إلا عبر بوابة `CompactionPolicy::new` التي ترفض القيم الصفرية والسقوف الفلكية بخطأ واضح بلا `panic!`. راجع التنفيذ الإنتاجي الكامل مع نوع الخطأ المهيكل `CompactionPolicyError` في [`examples/level-04-tokio/src/durable_queue/types.rs`](../examples/level-04-tokio/src/durable_queue/types.rs).

---

## 5. حزمة مساحة العمل المشتركة: بدائية مجموع التدقيق (`checksum-primitives`)

**المشكلة في جملة:** كيف نكشف فورًا أي بايت تالف في إطارات `WAL` أو نقاط التحقّق عبر حزم متعددة دون تكرار جدول **فحص التكرار الدوري (`CRC-32` — *Cyclic Redundancy Check*)** أو تخصيص ذاكرة على الكومة؟

**تشبيه حسي واضح:** حزمة [`checksum-primitives`](../examples/checksum-primitives/src/lib.rs) تشبه **ختمًا رقميًا محسوبًا مسبقًا على كل طرد** يطابق محتواه بدقة وفق معيار `IEEE 802.3` (`0xEDB8_8320`) سواء حسبتَه دفعة واحدة أو على دفعات متتابعة؛ ويتوقف التشبيه عند الهجمات المتعمّدة، لأن `CRC-32` يكشف تلف القرص العرضي فقط ولا يغني عن مصادقة الرسائل التشفيرية ضد التلاعب المتعمّد.

**كود قصير:**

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

تجمع `checksum-primitives` مصدر الحقيقة الوحيد لتدقيق `IEEE 802.3` (`0xCBF4_3926` لمتجه الاختبار `b"123456789"`) في بيئة `#![no_std]` وتحت `#![forbid(unsafe_code)]`: تحسب `crc32_ieee` المجموع دفعةً واحدةً بجدول `const fn`، بينما يتيح `Crc32Ieee` التغذية التدفّقية عبر `update` ثم `finalize` بالنتيجة المطابقة تمامًا لإطارات `WAL` في `level-04-tokio` ومقاطع `PNG` في `level-06-web-security`.

---

## قسم متقدم يمكن تخطيه: `PostgreSQL SKIP LOCKED`، عقود التسليم، و `DurableJobStore`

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

### ب) العقود الإنتاجية الأربعة وتفاصيل `DurableJobStore`

- **العقود الأربعة:** (1) تسليم مرة واحدة على الأقل مع `UNIQUE(idempotency_key)`، (2) عقد إيجار مع نبض قلب (`Heartbeat` بـ `MissedTickBehavior::Delay`) وتسييج `lease_token`، (3) تراجع أُسّي مع تشتيت كامل (`Full Jitter`)، (4) طابور رسائل ميتة (`DLQ`) عند استنفاد المحاولات.
- **الاسترداد المقيَّد وسقوف الموارد (سياسة الفشل المغلق `Fail-Closed Bounds`):** تُقرأ اللقطة عبر `read_to_end_bounded` من [`examples/bounded-io-primitives/`](../examples/bounded-io-primitives/src/lib.rs) بدلًا من `std::fs::read` دون الاكتفاء بـ `metadata().len()`، وتُعاد إطارات `WAL` تدفّقيًا عبر `BufReader` مع فرض سقوف صريحة لحجم اللقطة (`64 MiB`) وعدد المهام (`1_000_000`) وحجم `WAL` (`128 MiB`) وحجم الإطار (`16 MiB`) وحساب سعة الترميز بتشبع آمن (`saturating_mul`/`saturating_add`).
- **فصل الأخطاء ومنع انقسام الحالة (`Split-Brain`):** افصل `StoreError` (أعطال القرص) عن `JobError` (فشل منطق المهمة) كي لا تُنقل مهام سليمة إلى `DLQ`. وأثناء الضغط الذرّي (`write_tmp` ← `rename` ← `dir.sync_all`)، إذا فشل `dir.sync_all()` بعد `rename` (`StoreError::PostRenameDirSync`)، فالملف الجديد أصبح مرئيًا بالفعل فتُحدَّث الذاكرة لتطابقه.
- **استخراج اللقطات بلا نسخ نصّي تحت القفل:** يُخزَّن `last_error` داخل `JobStatus::DeadLetter` كـ `Arc<str>` (مثل `idempotency_key` و `payload`) حتى لا ينسخ استخراج لقطة الضغط تحت قفل `Mutex` أي سلاسل نصية على الكومة.

### ج) خريطة وحدات `durable_queue` وميزانية التخصيص

- **بوابة الحزمة والحالة وسجل `WAL`:** تجمع [`examples/level-04-tokio/src/lib.rs`](../examples/level-04-tokio/src/lib.rs) وحدات المستوى 4، وتفصل [`durable_queue/mod.rs`](../examples/level-04-tokio/src/durable_queue/mod.rs) آلة الحالة في [`state.rs`](../examples/level-04-tokio/src/durable_queue/state.rs) وسجل الإلحاق في [`wal.rs`](../examples/level-04-tokio/src/durable_queue/wal.rs).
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
