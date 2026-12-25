# 4.5ب طوابير المهام الدائمة وعمّال الإغلاق الآمن (`Transactional Outbox` و`WAL`)

**قنوات `tokio::sync::mpsc` مخازن متطايرة في الذاكرة وليست طوابير مهام دائمة:** أي `OOMKill` أو `SIGKILL` أو سقوط عقدة يمسح المهام المنتظرة فيها إلى الأبد ويُنتج تضارب **الكتابة المزدوجة (`Dual-Write`)**. الحل الإنتاجي هو **نمط صندوق الصادر (`Transactional Outbox`)** مع عقود إيجار مسيَّجة (`Lease + Fencing Token`)، ومجمّع عمّال محدود بـ `Semaphore` و`JoinSet`، وسجلّ كتابة مسبقة (`WAL`) مقاوم للانهيار.

**خريطة الدرس:** نبدأ بنموذج ذهني ومثال افتتاحي قصير لعقد الإيجار المسيَّج، ثم نشرح `Transactional Outbox` في `PostgreSQL` (`SKIP LOCKED`) و`libsql`/`SQLite WAL`، ثم عقود التسليم الأربعة، ثم مجمّع العمّال المحدود والإغلاق الآمن (`JoinSet` + `CancellationToken`)، ثم سجلّ `WAL` ونقاط التحقّق في `DurableJobStore`، ونختم بملحق التحصين المتقدّم للإنتاج.

## مثال عملي: عقد إيجار مسيَّج يمنع العامل الزومبي (`Fencing Token`)

الفكرة الجوهرية بسيطة: لا تحذف المهمة عند سحبها؛ بل امنح العامل **رقم تسييج رتيبًا (`lease_token`)**. إذا تجمّد عامل قديم واستولى عامل جديد على المهمة برقم أعلى، يرفض الطابور أي تأكيد متأخر من العامل القديم:

```rust
fn try_ack(current_token: u64, worker_token: u64, completed: &mut bool) -> bool {
    if current_token != worker_token || *completed {
        return false;
    }
    *completed = true;
    true
}

let mut completed = false;
let stale_token = 1u64; // عامل 1 سحب المهمة ثم تجمّد
let fresh_token = 2u64; // عامل 2 استرد الإيجار المنتهي برقم تسييج أعلى
assert!(!try_ack(fresh_token, stale_token, &mut completed)); // رفض العامل الزومبي
assert!(try_ack(fresh_token, fresh_token, &mut completed));
println!("fenced_ack_ok token={fresh_token}");
// fenced_ack_ok token=2
```

> **تطبيق عملي قابل للتشغيل:** جرّب المخزن المرجعي الدائم `DurableJobStore` وعمّال `JoinSet` في [`examples/level-04-tokio/`](../examples/level-04-tokio/) عبر:
> `cargo run --manifest-path examples/Cargo.toml -p level-04-tokio --example durable_queue_and_blocking`.

---

## 1. لماذا تفشل الكتابة المزدوجة وكيف يحلّها `Transactional Outbox`؟

إذا نفّذ خادم الويب عمليتين منفصلتين: (1) `INSERT INTO orders ...` في قاعدة البيانات، ثم (2) `tx.send(job)` إلى قناة `mpsc` أو وسيط رسائل، فإن انهيار العملية بين الخطوتين يترك طلبًا مؤكدًا في قاعدة البيانات بلا مهمة إرسال فاتورة أبدًا.

**الحل الإنتاجي (`Transactional Outbox`):** اكتب صف المجال (`orders`) وصف المهمة (`outbox_jobs`) داخل **نفس معاملة ACID الواحدة**؛ إمّا أن يُثبَّت الاثنان معًا على القرص (`COMMIT`) أو يتراجعا معًا (`ROLLBACK`).

### مقارنة `PostgreSQL SKIP LOCKED` مقابل `libsql` / `SQLite WAL`

في **PostgreSQL** يتجاوز الاستعلام `FOR UPDATE SKIP LOCKED` الصفوف المقفولة لدى عمّال آخرين دون انتظار (`Zero Lock Contention`)، ويفصل الصفوف التي استنفدت محاولاتها إلى `dead_letter` لقطع حلقة الرسائل السامة (`Poison Pills`):

```sql
WITH expired_dlq AS (
    UPDATE outbox_jobs
    SET status = 'dead_letter',
        last_error = 'lease expired after exhausting max_attempts'
    WHERE id IN (
        SELECT id FROM outbox_jobs
        WHERE status = 'leased'
          AND locked_until <= now() AND attempts >= max_attempts
        FOR UPDATE SKIP LOCKED
    )
    RETURNING id
),
claimed AS (
    SELECT id FROM outbox_jobs
    WHERE (status = 'queued' AND run_at <= now())
       OR (status = 'leased' AND locked_until <= now() AND attempts < max_attempts)
    ORDER BY run_at ASC, id ASC
    FOR UPDATE SKIP LOCKED
    LIMIT 1
)
UPDATE outbox_jobs j
SET status = 'leased', lease_owner = $1, lease_token = j.lease_token + 1,
    locked_until = now() + ($2 || ' seconds')::interval, attempts = j.attempts + 1
FROM claimed WHERE j.id = claimed.id
RETURNING j.id, j.idempotency_key, j.payload, j.lease_token, j.attempts;
```

أمّا في **`libsql` (Turso) / `SQLite`** ذي الكاتب الواحد المتسلسل (`Single-Writer`)، ففعّل `PRAGMA journal_mode = WAL;` و`PRAGMA busy_timeout = 5000;` وابدأ معاملة السحب بـ **`BEGIN IMMEDIATE`** (لحيازة قفل الكتابة مبكرًا وتفادي `SQLITE_BUSY`) ثم نفّذ `UPDATE ... RETURNING *` ذرّيًا.

| آلية الطابور | الديمومة بعد `SIGKILL` | ذرّية `Outbox` مع DB | سحب متوازٍ بلا تزاحم | أنسب استخدام إنتاجي |
| --- | --- | --- | --- | --- |
| **`tokio::sync::mpsc`** | **لا (تُفقد فورًا)** | لا (خطر `Dual-Write`) | نعم (ذاكرة فقط) | ضغط عكسي داخلي لمهام قابلة لإعادة التوليد |
| **PostgreSQL `SKIP LOCKED`** | **نعم (`ACID WAL`)** | **نعم (نفس المعاملة)** | **نعم (`SKIP LOCKED`)** | غالبية خوادم الويب حتى آلاف المهام/ثانية |
| **`libsql` / `SQLite` (`WAL`)** | **نعم (`WAL`)** | **نعم (نفس المعاملة)** | متسلسل (`BEGIN IMMEDIATE`) | خدمات عقدة واحدة، الحافة، أو `libsql`/Turso |
| **وسيط مخصّص (`NATS`/`Kafka`)** | **نعم (موزَّع)** | يتطلب `Outbox Relay` | **نعم (تجزئة أفقية)** | تدفقات ضخمة وبث أحداث بين عشرات الخدمات |

---

## 2. العقود الإنتاجية الأربعة لضمان التسليم ومعالجة الأعطال

1. **التسليم مرة واحدة على الأقل (`At-Least-Once`) + مفاتيح عدم التكرار (`Idempotency Keys`):** التسليم «مرة واحدة بالضبط» عبر الشبكة مستحيل عند سقوط العقدة قبل `ACK`. احمِ الأثر الجانبي بقيد `UNIQUE(idempotency_key)` لتحقيق أثر **فعليًا مرة واحدة (`Effectively-Once`)**.
2. **عقد الإيجار (`Lease`) + نبض القلب (`Heartbeat`) + التسييج (`lease_token`):** احجز المهمة حتى `locked_until`، ومدّد العقد دوريًا داخل `tokio::select!` بشرط تطابق `lease_token` حتى لا يكتب العامل الزومبي فوق عمل عامل أحدث.
3. **التراجع الأُسّي مع التشتيت الكامل (`Exponential Backoff + Full Jitter`):** عند خطأ مؤقت (`503`) أعد الجدولة بمهلة عشوائية ضمن $[0, \min(\text{cap}, \text{base} \cdot 2^{\text{attempt}-1})]$ لمنع عاصفة المحاولات (**Thundering Herd**).
4. **طابور الرسائل الميتة (`DLQ`) للرسائل السامة (`Poison Pills`):** عند بلوغ `attempts >= max_attempts` أو خطأ دائم، انقل الصف إلى `dead_letter` مع حفظ `last_error` للتشخيص اليدوي دون تجويع بقية الطابور.

---

## 3. مجمّع العمّال المحدود والإغلاق الآمن (`Semaphore` + `JoinSet` + `CancellationToken`)

في مجمّع العمّال الإنتاجي نرتّب الحماية بثلاث خطوات متكاملة:
1. نحجز تصريح `Semaphore` **قبل** سحب أي عقد من القاعدة حتى لا تُحجز مهام بلا عامل.
2. نُطلق العامل داخل **`tokio::task::JoinSet<T>`** بدل تجميع مقابض `tokio::spawn` الخام في `Vec<JoinHandle>` (التي تنفصل وتتحوّل إلى مهام زومبي عند `panic` أو إسقاط المستقبل، كما نطبّقه في `run_with_semaphore_limit` داخل [`examples/level-04-tokio/src/lib.rs`](../examples/level-04-tokio/src/lib.rs)) مع رمز فرعي **`cancel.child_token()`** يُلغى تلقائيًا عند إيقاف المجمّع أو فقدان الإيجار (`Ok(false)` من `renew_lease`).
3. عند وصول إشارة الإيقاف SIGTERM نوقف السحب ونصرّف المهام الجارية ضمن مهلة `shutdown_grace` قبل `abort_all()`:

```rust
// [خارجي: يتطلب حزم tokio و tokio-util] مجمّع عمّال محدود مع إغلاق آمن
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

async fn worker_loop_skeleton(
    max_workers: usize,
    cancel: CancellationToken,
    shutdown_grace: Duration,
) {
    let sem = Arc::new(Semaphore::new(max_workers));
    let mut join_set: JoinSet<()> = JoinSet::new();

    loop {
        while join_set.try_join_next().is_some() {} // حصد المكتملين لمنع نمو الذاكرة
        let permit = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            Ok(p) = Arc::clone(&sem).acquire_owned() => p,
            else => break,
        };
        let job_cancel = cancel.child_token();
        join_set.spawn(async move {
            let _permit = permit;
            // نبض Heartbeat مضمّن بـ select! + MissedTickBehavior::Delay؛
            // عند فقدان الإيجار يُلغى job_cancel وحده، وعند StoreError يُسجَّل دون DLQ
            let _ = job_cancel.is_cancelled();
        });
    }

    let _ = tokio::time::timeout(shutdown_grace, async {
        while join_set.join_next().await.is_some() {}
    })
    .await;
    join_set.abort_all();
}
```

### خطأ قريب (Near-Miss): الحذف عند السحب (`ACK-before-commit`) يُضيع المهام عند الانهيار

إذا حذف العامل المهمة من الطابور لحظة سحبها ثم انهار قبل تثبيت الأثر الجانبي، تختفي المهمة للأبد ولا يراها العامل التالي:

```rust
// ❌ [runtime] حذف المهمة قبل حفظ الأثر الجانبي يسبّب فقدانًا صامتًا عند الانهيار!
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

// ❌ يفشل وقت التشغيل: "charge-101" ضاعت نهائيًا ولم تُنفّذ!
assert_eq!(committed.len(), 2, "فقدان صامت: نُفّذت {} من 2 فقط!", committed.len());
```

**لماذا يفشل وقت التشغيل؟** إزالة الصف قبل إتمام الأثر الجانبي تعني أن أي `SIGKILL` يمحو المهمة بلا إعادة محاولة. أبقِ الصف بحالة `leased` ولا تؤكده (`ACK`) إلا بعد تثبيت الأثر الجانبي.

---

## 4. سجلّ الكتابة المسبقة (`WAL`) ونقاط التحقّق في `DurableJobStore`

عندما يتضخم الطابور إلى آلاف المهام، تصبح كتابة لقطة كاملة (`O(N)`) عند كل انتقال عنق زجاجة قاتلًا. لذلك قُسِّم المخزن المرجعي في [`examples/level-04-tokio/src/durable_queue/`](../examples/level-04-tokio/src/durable_queue/mod.rs) إلى ست وحدات متخصّصة لكل طبقة معمارية:

- **بنية التخزين (`types` و`state` و`wal`):** [`types.rs`](../examples/level-04-tokio/src/durable_queue/types.rs) لأنواع المجال والتقارير، [`state.rs`](../examples/level-04-tokio/src/durable_queue/state.rs) لآلة الحالة، و[`wal.rs`](../examples/level-04-tokio/src/durable_queue/wal.rs) لتأطير السجلّ.
- **بنية التشغيل (`checkpoint` و`store` و`worker`):** [`checkpoint.rs`](../examples/level-04-tokio/src/durable_queue/checkpoint.rs) للضغط والاسترداد، [`store.rs`](../examples/level-04-tokio/src/durable_queue/store.rs) لواجهة `DurableJobStore`، [`worker.rs`](../examples/level-04-tokio/src/durable_queue/worker.rs) لمجمّع العمّال، و[`tests/durable_queue.rs`](../examples/level-04-tokio/tests/durable_queue.rs) لاختبارات التكامل.
- **دُفعات مكدّسية (`WalBatch`) وتأطير بمخزن واحد:** تمرّر العمليات الفردية (`enqueue` وانتقالات العقد الخمسة) دُفعة `WalBatch::Single` على المكدّس دون تخصيص `Vec`، بينما تحجز `encode_wal_frames` خانة الطول (`4` بايت) في مخزن `out` واحد وتكتب الجسم مباشرةً ثم تعدّل الطول موضعيًا وتُلحق مجموع IEEE CRC32 (كثير الحدود `0xEDB8_8320`) قبل الإلحاق عبر `spawn_blocking`.
- **ديمومة POSIX عند إنشاء `.wal` جديد:** بعد `file.sync_data()`، تُنفّذ `append_wal_bytes_blocking` مزامنة المجلد الأب (`dir.sync_all()`) عند إنشاء ملف `.wal` جديد (`current_len == 0`) حتى لا يختفي مدخل الدليل نفسه عند انقطاع الطاقة.
- **مسار سريع بصفر تخصيصات (`AllocDelta::ZERO`):** الاستطلاعات الخاملة والمفاتيح المكررة ورموز التسييج المنتهية تعود فورًا دون تخصيص كومة أو كتابة قرص، ولا ينسخ `run_bounded_worker_pool` خطأ `StoreError` عند التوقّف بل يستعيره عبر `report.last_store_error()`.
- **نقاط تحقّق مضغوطة (`DJOB0003`) وبتر الذيل الممزّق (`Torn Tail`):** عند إعادة الفتح تُحمَّل آخر نقطة تحقّق ثم يُعاد تشغيل إطارات `wal_seq > checkpoint_wal_seq` السليمة فقط، ويُقطع أي إطار أخير ممزّق حتميًا عند آخر إطار صحيح.

> **ملاحظة حول دالة التدقيق (IEEE CRC32):** يستخدم المثال التعليمي المختصر أدناه حلقة **`crc32_ieee`** البِتّية لوضوح البنية دون جدول بحث، أمّا المخزن الإنتاجي في [`durable_queue/wal.rs`](../examples/level-04-tokio/src/durable_queue/wal.rs) فيعتمد الخوارزمية نفسها (IEEE 802.3 بكثير الحدود `0xEDB8_8320`) مع جدول محسوب وقت الترجمة (`const`) لسرعة أعلى — وهي دالة لاكتشاف تلف القرص العرضي وليست بديلًا عن التوقيع التشفيري (`HMAC-SHA256`).

```rust
fn crc32_ieee(data: &[u8]) -> u32 {
    !data.iter().fold(0xFFFF_FFFFu32, |mut c, &b| {
        c ^= u32::from(b);
        for _ in 0..8 { c = if c & 1 != 0 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 }; }
        c
    })
}
fn push_frame(out: &mut Vec<u8>, seq: u64, payload: &[u8]) {
    let (start, body) = (out.len(), out.len() + 4);
    out.extend_from_slice(&[0u8; 4]); // حجز خانة الطول في مخزن واحد
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(payload);
    let len = u32::try_from(out.len() - body).unwrap();
    out[start..body].copy_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&crc32_ieee(&out[body..]).to_le_bytes());
}
fn replay_and_truncate(wal: &mut Vec<u8>, ckpt_seq: u64) -> Vec<u64> {
    let (mut off, mut applied) = (0usize, Vec::new());
    while off + 4 <= wal.len() {
        let len = u32::from_le_bytes(wal[off..off + 4].try_into().unwrap()) as usize;
        let end = off.saturating_add(len).saturating_add(8);
        if len < 8 || end > wal.len() {
            break;
        }
        let body = &wal[off + 4..off + 4 + len];
        let tag = u32::from_le_bytes(wal[end - 4..end].try_into().unwrap());
        if crc32_ieee(body) != tag {
            break;
        }
        let seq = u64::from_le_bytes(body[..8].try_into().unwrap());
        if seq > ckpt_seq {
            applied.push(seq);
        }
        off = end;
    }
    wal.truncate(off); // قطع الذيل الممزّق عند آخر إطار سليم
    applied
}
let mut wal = Vec::new();
for (seq, p) in [(1, &b"ack:1"[..]), (2, &b"claim:2"[..])] { push_frame(&mut wal, seq, p); }
wal.extend_from_slice(&[99, 0, 0, 0, 1, 2]); // ذيل ممزّق بعد انقطاع التيار
assert_eq!(replay_and_truncate(&mut wal, 1), vec![2]);
println!("replayed=[2], clean_wal_len={}", wal.len());
// replayed=[2], clean_wal_len=44
```

### منع انقسام الحالة (`Split-Brain`) أثناء الضغط الذرّي (`write_tmp` ← `rename` ← `dir.sync_all`)

أثناء كتابة نقطة تحقّق جديدة، يُحدّد موضع الخطأ هل تراجعت الحالة أم أصبحت مرئية على القرص بالفعل:
- **فشل قبل `rename` (`StoreError::Persistence`):** لم يُستبدل الملف الأصلي؛ تبقى الذاكرة والقرص متطابقين على الحالة السابقة.
- **فشل `dir.sync_all()` بعد `rename` (`StoreError::PostRenameDirSync`):** أصبح الملف الجديد مرئيًا فعليًا على القرص؛ لذا تُطبّق الذاكرة التقليم نفسه منعًا لـ `Split-Brain`، وتُبقي ملف `.wal` القديم على القرص مع **الحفاظ على `commit_state.wal_bytes` دون تصفيره** حتى يزيله ضغط لاحق ناجح.

---

## لماذا يعمل هكذا ومتى يتوقف؟

- **لماذا نقيّد استرداد الإيجار المنتهي بـ `attempts < max_attempts`؟** لأن رسالة سامة تُسقط العامل قبل `fail_or_dlq` ستُسترد إلى الأبد وتُجوّع بقية الطابور ما لم يوقفها هذا الحارس ويحوّلها إلى `dead_letter`.
- **فصل `StoreError` عن `JobError`:** خطأ القرص أو الشبكة في المخزن (`StoreError`) يجب ألا يُصنّف كفشل في منطق المهمة (`JobError`) ولا ينقل المهام السليمة إلى `DLQ`.
- **متى تتجاوز قاعدة البيانات كطابور؟** عندما يتجاوز التدفق آلاف المهام/ثانية مع عشرات المستهلكين المستقلين، انتقل إلى وسيط موزّع مثل `NATS JetStream` أو `Kafka` مع إبقاء `Outbox Relay` للحفاظ على ذرّية الكتابة.

## خطأ شائع

> **الخطأ:** الاعتماد على `tokio::sync::mpsc` وحده لاستقبال أوامر الدفع والفواتير مع افتراض أن `Graceful Shutdown` يكفي لمنع فقدانها.
> **التصحيح:** `OOMKill` و`SIGKILL` وانقطاع الطاقة لا تمنح التطبيق مهلة `SIGTERM` أصلًا؛ أي مهمة غير مكتوبة على قرص (`Outbox` / `WAL`) قبل إرجاع `200 OK` للعميل معرّضة للضياع الصامت.

## توقّع النتيجة

في دالة ضغط نقطة التحقّق التالية، إذا نجح `rename` ثم فشل `dir_sync_ok`، ما قيمتا `mem` و`disk` بعد العودة؟

```rust
#[derive(Debug, PartialEq, Eq)]
enum CheckpointErr { PreRenameIo, PostRenameDirSync }

fn compact_step(
    mem_seq: &mut u64,
    disk_seq: &mut u64,
    new_seq: u64,
    rename_ok: bool,
    dir_sync_ok: bool,
) -> Result<(), CheckpointErr> {
    if !rename_ok {
        return Err(CheckpointErr::PreRenameIo);
    }
    *disk_seq = new_seq;
    *mem_seq = new_seq;
    if !dir_sync_ok {
        return Err(CheckpointErr::PostRenameDirSync);
    }
    Ok(())
}

let (mut mem, mut disk) = (10u64, 10u64);
let res = compact_step(&mut mem, &mut disk, 15, true, false);
println!("res={res:?}, mem={mem}, disk={disk}");
```

<details>
<summary>تحقق من توقعك</summary>

سيطبع **`res=Err(PostRenameDirSync), mem=15, disk=15`**.
لأن `rename` قد نجح بالفعل وأصبح الملف الجديد مرئيًا على القرص، فتُبقي الذاكرة `mem=15` متطابقةً مع القرص لمنع انقسام الحالة (`Split-Brain`) مع الإبلاغ الصريح عن فشل مزامنة المجلد.

</details>

## تحدي

اكتب دالة `backoff_upper_bound_ms(base_ms: u64, cap_ms: u64, attempt: u32) -> u64` تحسب السقف الأعلى للتراجع الأُسّي (`min(cap, base * 2^(attempt - 1))`) بأمان ضد الفيضان (`saturating_mul` و`checked_shl`) بحيث تعامل `attempt == 0` كالمحاولة الأولى (`1`) وتتحقق من النتائج عند المحاولات `1` و`4` و`100` (دون `panic!` عند الأُسس الكبيرة).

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

</details>

## ملحق: التحصين المتقدّم للإنتاج

- **مراقبة الطابور و`WorkerRunReport`:** سجّل عدّادات منفصلة لـ `fenced_stale_lease` و`store_errors` وعمر أقدم مهمة منتظرة (`Queue Lag`)؛ ارتفاع `fenced_stale_lease` يكشف أن مدة الإيجار أقصر من زمن التنفيذ الفعلي أو أن نبض القلب متأخر.
- **عزل `Heartbeat` بـ `MissedTickBehavior::Delay`:** اضبط مؤقّت نبض القلب على `Delay` لا `Burst` حتى لا يُغرق بطء مؤقت قاعدة البيانات برشقة تمديدات متلاحقة فور تعافي الخيط.
- **ضبط `CompactionPolicy` وحدّ الاحتفاظ:** حدّد سقفًا صريحًا لعدد إطارات `WAL` وحجمه وعدد السجلات المنتهية المحتفظ بها (`Completed`/`DeadLetter`) لتفادي تضخم القرص وزمن الاسترداد بعد إعادة التشغيل.

---

- لا تستخدم `tokio::sync::mpsc` كطابور مهام دائم؛ اجمع كتابة المجال والمهمة داخل **معاملة واحدة (`Transactional Outbox`)** بـ `PostgreSQL SKIP LOCKED` أو `libsql`/`SQLite WAL` مع `BEGIN IMMEDIATE`.
- طبّق عقود التسليم الأربعة: **`At-Least-Once` + `Idempotency Keys`**، **عقود إيجار + `Heartbeat` + تسييج `lease_token`**، **تراجع أُسّي مع `Full Jitter`**، و **`DLQ`** للرسائل السامة.
- احجز تصريح **`Semaphore`** قبل سحب العقد، وأدر العمّال داخل **`JoinSet`** مع `CancellationToken::child_token()` ومهلة تصريف عند `SIGTERM`.
- في المخازن المحلية (`DurableJobStore`)، اعتمد **`WAL` مؤطّر بـ `CRC32`** مع إلحاق `spawn_blocking` وقطع الذيل الممزّق وتمييز `PreRenameIo` عن `PostRenameDirSync` لمنع `Split-Brain`.

**المصادر:** [PostgreSQL `SELECT FOR UPDATE SKIP LOCKED`](https://www.postgresql.org/docs/current/sql-select.html#SQL-FOR-UPDATE-SHARE)، [AWS Architecture Blog — Exponential Backoff and Jitter](https://aws.amazon.com/blogs/architecture/exponential-backoff-and-jitter/)، [SQLite WAL Docs](https://www.sqlite.org/wal.html)، [Tokio Tutorial (`tokio.rs`)](https://tokio.rs/tokio/tutorial)، [Tokio `task::spawn_blocking`](https://docs.rs/tokio/latest/tokio/task/fn.spawn_blocking.html) | **السابق:** [4.5 أوقات التشغيل غير المتزامنة (`Tokio`، `smol`، `async-std`)](05-tokio-runtime-patterns-and-pitfalls.md) | **التالي:** [4.6 الإجماع الموزَّع (`Raft`/`BFT`) واختبار المحاكاة الحتمية (`DST`)](06-distributed-consensus-and-dst.md) | **الدليل:** [دليل المستوى](./README.md)
