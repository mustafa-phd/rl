# 20.8 بدائيات السحابة والحافة: الطوابير وسير العمل الدائم وتخزين الكائنات (`Queues`، `Workflows`، و`S3`)

لا تكتمل هندسة الحافة والخدمات الموزّعة بالشبكة وحدها؛ إذ تحتاج الأنظمة الحديثة إلى ثلاث بدائيات سحابية أساسية لفصل الأحمال وضمان المتانة: **الطوابير غير المتزامنة (`Queues`)** مع **طابور الرسائل الميتة (`DLQ`)**، و**محرّكات سير العمل الدائم (`Durable Workflows`)**، و**تخزين الكائنات (`S3` — خدمة التخزين البسيط)** مع **الروابط مسبقة التوقيع (`SigV4 Presigned URLs`)**.

**خريطة الدرس:** مستهلك غير مكرّر الأثر عبر تبادل طابور محلي ← الطوابير والضغط العكسي ومهلة الظهور ← سير العمل الدائم وإعادة التشغيل الحتمية ← نمط `Saga` والتعويض العكسي ← التراجع الأسيّ مع التشويش ← تخزين الكائنات `S3` وبصمة (`SHA-256`) ← توقيع `AWS SigV4` وحظر الوصول العام ← مقارنة البدائيات السحابية ← مثال عملي وخطأ قريب ← لماذا يعمل هكذا ومتى يتوقف؟ ← خطأ شائع ← توقّع النتيجة ← تحدي ← ملحق التحصين الإنتاجي (وحارس الرفع متعدد الأجزاء).

## البوابة الأولى: المستهلك غير المكرّر الأثر (`Idempotent Consumer`) عبر تبادل محلي

عندما تسلّم الطوابير الموزّعة (**التسليم مرة واحدة على الأقل — `At-Least-Once`**) الرسالة نفسها لعامل آخر بعد انتهاء **مهلة الظهور (`Visibility Timeout`)**، كيف تمنع تنفيذ الخصم المالي مرتين؟

فكّر في دفتر أرقام الفواتير المدفوعة لدى المحاسب: قبل صرف أي شيك يراجع رقم الفاتورة في الدفتر، فإن كانت مدفوعة من قبل طوى الطلب دون إعادة الصرف. وفي الأنظمة الموزّعة يجب حفظ معرّفات الرسائل المعالَجة داخل مخزن دائم أو محدود السعة مع مدة بقاء (`TTL`) ذريًا ضمن المعاملة نفسها، مع عزل الرسائل التالفة (**الرسائل السامة — `Poison Pills`**) في **طابور الرسائل الميتة (`DLQ`)** بعد استنفاد عدد المحاولات المسموح.

في البرنامج التالي نحاكي وسيط طابور يسلّم الرسالة `"msg-101"` مرتين عبر `TcpStream` إلى مستهلك محلي على `127.0.0.1:0`؛ يسجّل المستهلك المعرّف في التسليم الأول ويتجاهل الإعادة بأمان في التسليم الثاني مع إعادة إقرار واضح عبر الشبكة:

```rust
use std::collections::HashSet;
use std::io::{self, BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

fn main() -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let worker_addr = listener.local_addr()?;

    let worker_handle = thread::spawn(move || -> io::Result<()> {
        let mut processed_ids = HashSet::from([String::from("msg-102")]);
        let (mut stream, _) = listener.accept()?;
        let mut reader = BufReader::new(stream.try_clone()?);
        for _ in 0..2 {
            let mut incoming_id = String::new();
            reader.read_line(&mut incoming_id)?;
            let trimmed_id = incoming_id.trim();
            let duplicate = !processed_ids.insert(trimmed_id.to_string());
            writeln!(stream, "id={trimmed_id} skip_duplicate={duplicate}")?;
        }
        Ok(())
    });

    let mut producer = TcpStream::connect(worker_addr)?;
    let mut ack_reader = BufReader::new(producer.try_clone()?);
    let mut first_ack = String::new();
    let mut redelivery_ack = String::new();

    writeln!(producer, "msg-101")?;
    ack_reader.read_line(&mut first_ack)?;
    writeln!(producer, "msg-101")?;
    ack_reader.read_line(&mut redelivery_ack)?;
    assert_eq!(first_ack.trim(), "id=msg-101 skip_duplicate=false");
    println!("{}", redelivery_ack.trim());
    // id=msg-101 skip_duplicate=true

    worker_handle
        .join()
        .map_err(|_| io::Error::other("queue worker thread panicked"))??;
    Ok(())
}
```

**لماذا يُفحص معرّف الرسالة عبر `HashSet::insert` قبل أي أثر جانبي؟**
تعيد `processed_ids.insert(...)` القيمة `true` عند أول تسليم لـ `"msg-101"` وتعيد `false` عند إعادة التسليم؛ وبذلك يتحوّل التسليم المكرّر (`At-Least-Once`) على الشبكة إلى أثر منفّذ مرة واحدة فقط مع إقرار صريح يمنع إعادة المحاولة اللانهائية.

---

## 1. الطوابير غير المتزامنة والضغط العكسي (`Backpressure`)

عندما تتدفق الطلبات بسرعة تفوق قدرة قاعدة البيانات، يؤدي الدفع المباشر المتزامن إلى انهيار الخادم بالكامل.

يعمل الطابور كخزّان موازنة أمام سدّ مائي يمتصّ ذروة الفيضان، لكن إذا امتلأ الخزّان نفسه فلا بد من إشارة **الضغط العكسي (`Backpressure`)** لتبطئة المصدر بدل غرق النظام. ولتحقيق ذلك يجمع الطابور الإنتاجي بين حدّ سعة صريح (يرفض برسالة `QueueFull` عند الامتلاء)، و**إقرار نجاح صريح (`Ack`)** أو **رفض (`Nack`)**، ومهلة ظهور مؤقّتة تُعيد الرسالة للطابور إذا تعطّل العامل قبل الإقرار:

```rust
let capacity = 100usize;
let queued = 100usize;
let backpressure_triggered = queued >= capacity;
println!("backpressure={backpressure_triggered}");
// backpressure=true
```

**لماذا نفضّل رفض الإدخال عند السعة القصوى على التوسّع غير المحدود؟**
بلوغ `queued >= capacity` يُطلق إشارة الضغط العكسي فورًا ليبطئ المنتج أو يعيد `503 Service Unavailable` بدل استنزاف ذاكرة الخادم وانهياره بالكامل.

وعند تسليم رسالة لعامل، لا نعيد رمز إيجار بدائيًا (`u64`) يمكن نسخه أو تزويره؛ بل تتحقق [`EdgeQueue::try_lease_next`](../examples/level-20-network-edge/src/cloud_primitives.rs) أولًا من مهلة الظهور عبر `FutureDeadline::after` لترفض بفشل مغلق (`CloudPrimitivesError::ClockOverflow`) إذا فاضت فوق `u64::MAX` دون إفساد الساعة.

وبعد التحقق، تُصدر `try_lease_next` (ومغلّفها `EdgeQueue::lease_next`) مقبض إيجار تآلفيًا ([`QueueLease`](../examples/level-20-network-edge/src/cloud_primitives.rs)) لا يقبل `Copy` ولا `Clone` وحقوله خاصة.

وتستهلك [`EdgeQueue::ack`](../examples/level-20-network-edge/src/cloud_primitives.rs) و[`EdgeQueue::nack`](../examples/level-20-network-edge/src/cloud_primitives.rs) هذا المقبض بالقيمة فيمنع المترجم الإقرار المكرّر أو التزوير في زمن التصريف، مع تقييد السعة عبر `BoundedTtlStore`.

> **حدود التغطية والربط المتبادل:** يركّز هذا الدرس على دلالات طوابير السحابة والحافة ومهل الظهور و`DLQ` ونمط `Saga` وتخزين `S3`؛ أما بناء مجمّعات العمّال المتزامنة والطوابير المقيَّدة والإغلاق الهادئ فوق `Tokio` فيمتلكه [الدرس 4.5ب: الطوابير الدائمة والعمّال بإغلاق هادئ](../level-04-concurrency-and-tokio/05b-durable-queues-and-graceful-workers.md).

---

## 2. سير العمل الدائم وإعادة التشغيل الحتمية (`Deterministic Replay`)

تستغرق بعض العمليات التجارية دقائق أو ساعات عبر عدة خطوات؛ فكيف تواصل العمل بعد إعادة تشغيل الخادم دون إعادة تنفيذ الخطوات التي نجحت مسبقًا؟

يعمل **سير العمل الدائم (`Durable Workflow`)** كطاهٍ يدوّن كل خطوة مكتملة ونتيجتها في دفتر مقاوم للحريق: إذا انقطعت الكهرباء وعاد، قرأ الدفتر (**إعادة التشغيل الحتمية — `Deterministic Replay`**) فتخطى الخطوات المكتملة وأكمل من حيث توقف. لكن نجاح هذه الإعادة يشترط قاعدةً صارمة: يُمنع وضع نداءات غير حتمية (مثل قراءة الساعة الحالية أو توليد رقم عشوائي غير مسجّل) مباشرةً داخل منطق الإعادة، بل يجب حفظ كل نتيجة خارجية في السجل الدائم أولًا:

```rust
fn replay_or_run<'a>(history: &[(&'a str, &'a str)], step: &str) -> &'a str {
    history
        .iter()
        .find(|(recorded_step, _)| *recorded_step == step)
        .map_or("execute", |(_, cached_result)| *cached_result)
}

let log = [("reserve_stock", "cached:ok"), ("charge_card", "cached:tx9")];
let first_step = replay_or_run(&log, "reserve_stock");
let third_step = replay_or_run(&log, "ship");
println!("first={first_step} third={third_step}");
// first=cached:ok third=execute
```

**لماذا يسترجع المحرّك النتيجة من `log` بدل إعادة استدعاء الخدمة؟**
الخطوة المكتملة `reserve_stock` تسترجع نتيجتها المحفوظة (`cached:ok`) فورًا فلا يتكرّر الحجز بعد إعادة التشغيل، بينما تُنفّذ الخطوة الجديدة `ship` فعليًا (`execute`) ثم تُدوَّن في السجل الدائم قبل الانتقال لما بعدها.

---

## 3. نمط `Saga` والتعويض العكسي عند الفشل

إذا نجح حجز المخزون وخصم البطاقة ثم فشلت خدمة الشحن، فلا يمكنك استخدام معاملة قاعدة بيانات واحدة عبر ثلاث خدمات مستقلة؛ فكيف تُعيد النظام إلى حالة متّسقة؟

يعمل **نمط `Saga`** كمسافر ألغى رحلته في اللحظة الأخيرة: لا يستطيع محو الماضي، لكنه يُلغي الحجوزات بترتيب عكسي (إلغاء السيارة ← إلغاء الفندق ← إلغاء التذكرة). ومع ذلك فإن **إجراءات التعويض (`Compensating Actions`)** ليست **تراجعًا فوريًا للمعاملة (`ROLLBACK`)** خفيًا في قاعدة البيانات؛ فقد يرى المستخدمون الحالة الوسيطة لحظيًا، ويجب أن يكون كل إجراء تعويض نفسه غير مكرّر الأثر (`Idempotent`) وقابلًا لإعادة المحاولة حتى ينجح:

```rust
fn count_steps_to_rollback(outcomes: &[(&str, bool)]) -> usize {
    match outcomes.iter().position(|(_, succeeded)| !succeeded) {
        Some(failed_idx) => failed_idx,
        None => 0,
    }
}

let partial_fail = [("reserve_stock", true), ("charge_card", true), ("ship", false)];
let all_ok = [("reserve_stock", true), ("charge_card", true), ("ship", true)];
println!(
    "partial_rollback={} ok_rollback={}",
    count_steps_to_rollback(&partial_fail),
    count_steps_to_rollback(&all_ok)
);
// partial_rollback=2 ok_rollback=0
```

**لماذا تُعكس خطوات التعويض عند أول فشل؟**
عند فشل الخطوة الثالثة (`"ship"`) يجب تعويض الخطوتين السابقتين المكتملتين (`charge_card` ثم `reserve_stock`) بالترتيب العكسي لتفادي تعارض التبعيات، بينما لا يلزم أي تعويض إذا اكتملت جميع الخطوات بنجاح (`0`).

ينفّذ [`WorkflowEngine`](../examples/level-20-network-edge/src/cloud_primitives.rs) سجل الخطوات والتعويض العكسي بصفر تخصيص عند التكرار عبر `Arc<str>`.

---

## 4. التراجع الأسيّ مع التشويش (`Exponential Backoff + Jitter`)

إذا تعطّلت خدمة خلفية لمدة ثانية وأعاد `10,000` عميل المحاولة في اللحظة نفسها بالضبط، أغرقت موجة الإعادة الخدمة قبل أن تتعافى (**عاصفة القطيع — `Thundering Herd`**).

الأمر أشبه بخروج جمهور من ملعب: إذا حاول الجميع العبور من البوابة في الثانية نفسها تكدّسوا، أما توزيع الخروج بفترات متباعدة وعشوائية قليلًا فيُبقي الحركة سلسة. لذلك لا تكفي مضاعفة الانتظار وحدها (`100ms` ← `200ms` ← `400ms`) لأن العملاء المتزامنين يظلون متزامنين، بل يُضاف **تشويش عشوائي (`Jitter`)** لتفريق موجات الإعادة مع **سقف أقصى (`Cap`)** يمنع الانتظار المفرط:

```rust
let base_ms = 200u64;
let jitter_ms = 37u64;
let delay_with_jitter = base_ms.saturating_add(jitter_ms);
println!("delay_ms={delay_with_jitter}");
// delay_ms=237
```

**لماذا نجمع التشويش العشوائي بـ `saturating_add`؟**
إضافة `jitter_ms` المحدود تكسر تزامن آلاف العملاء فتمنع عاصفة القطيع، بينما يمنع `saturating_add` الفيضان الحسابي عند ارتفاع رقم المحاولة. وينفّذ [`compute_backoff_ms`](../examples/level-20-network-edge/src/cloud_primitives.rs) التراجع الأسيّ مع السقف والتشويش الحتمي للاختبار.

---

## 5. تخزين الكائنات (`S3`): الفضاء المسطّح والإصدارات وسلامة `SHA-256`

يعتمد التخزين السحابي واسع النطاق (**خدمة التخزين البسيط — `S3`**) على **دلاء (`Buckets`)** و**مفاتيح (`Keys`)** بدل نظام ملفات هرمي تقليدي بمجلدات قابلة لإعادة التسمية الفورية؛ فما سرّ هذا الاختيار؟

يعمل مخزن `S3` كخزانة أرشيف ضخمة مفهرسة برمز فريد لكل ملف (`logs/2026/app.log`)، حيث تكون الشرطة المائلة `/` مجرد محرف فاصل لتجميع النتائج بالبادئة (**مساحة أسماء مسطّحة — `Flat Namespace`**) لا مجلدًا حقيقيًا.

فوق ذلك، فالكائنات في `S3` **غير قابلة للتعديل الموضعي (`Immutable`)** بحيث يُنشئ كل تعديل نسخة جديدة (**الإصدارات — `Versioning`**)، وتُرفع الملفات الكبيرة عبر **الرفع متعدد الأجزاء (`Multipart Upload`)** مع التحقق من السلامة ببصمة **`SHA-256`** (وانتبه إلى أن **وسم الكيان (`ETag`)** في الرفع متعدد الأجزاء هو تجزئة مركّبة من بصمات `MD5` للأجزاء بصيغة `MD5(MD5(part1) || ...)-N` وليس بصمة `SHA-256` للملف الكامل):

```rust
let keys = ["logs/a.txt", "logs/b.txt", "releases/v1.bin"];
let count = keys.iter().filter(|key| key.starts_with("logs/")).count();
println!("logs_prefix_count={count}");
// logs_prefix_count=2
```

**لماذا يسهّل الفضاء المسطّح التوسّع الأفقي في `S3`؟**
عدم وجود شجرة مجلدات حقيقية يعني أن `starts_with("logs/")` مجرد تصفية على بادئة المفتاح، مما يسمح بتقسيم المفاتيح وتوزيعها أفقيًا عبر آلاف العقد دون أقفال مجلدات مركزية.

### سقوف بايتات الكائنات وحارس الرفع متعدد الأجزاء (`MultipartUploadGuard`)

لكن الفضاء المسطّح وحده لا يحمي خادم الحافة من استنزاف الذاكرة (`OOM DoS`): إذا سمح المخزن لمهاجم برفع أجزاء غير محدودة الحجم أو فتح عشرات عمليات الرفع متعددة الأجزاء وتركها معلّقة عند حدوث خطأ مبكر عبر `?` أو ذعر، امتلأت الذاكرة بسرعة.

لإغلاق هاتين الثغرتين معًا، يجمع التصميم المرجعي بين طبقتين متكاملتين:
1. **سقوف صريحة لحجم الكائنات والدلو (`S3BucketStore::with_limits`):** تستقبل الدالة البانية في [`multipart.rs`](../examples/level-20-network-edge/src/cloud_primitives/multipart.rs) هيكل الإعدادات `S3BucketLimits` (`Default`) لفرض سقوف لكل جزء وكائن والدلو قبل تخزين **`S3ObjectVersion`**، معتمدةً على **`DEFAULT_S3_MAX_OBJECT_BYTES = 32 * 1024 * 1024`** (`32 MiB`) في [`s3_limits.rs`](../examples/level-20-network-edge/src/cloud_primitives/s3_limits.rs).
2. **حارس تخصيص الموارد المرتبط بعمر الكائن (RAII) عبر `MultipartUploadGuard`:** تعيد `S3BucketStore::begin_multipart` في [`multipart.rs`](../examples/level-20-network-edge/src/cloud_primitives/multipart.rs) حارسًا يطبّق `Drop` لتحرير الفتحة عند الخروج المبكر. وتستلم **`MultipartUploadGuard::upload_part(&mut self, part_number: NonZeroU16, bytes: Vec<u8>)`** رقم جزء غير صفري وملكية البايتات (`Vec<u8>`) لنقلها مباشرةً بلا `clone()` إضافي.

نبدأ بنموذج مركّز لضبط سقوف البايتات النشطة عبر هيكل إعدادات مسمّى يطبّق `Default` مع الثابت الافتراضي `DEFAULT_S3_MAX_OBJECT_BYTES` (وهو النمط نفسه المستخدم في الدالة البانية الإنتاجية لضبط سقوف العدد وإجمالي بايتات الدلو):

```rust
const DEFAULT_S3_MAX_PART_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_S3_MAX_OBJECT_BYTES: usize = 32 * 1024 * 1024;

struct S3ByteLimits {
    max_part_bytes: usize,
    max_object_bytes: usize,
}

impl Default for S3ByteLimits {
    fn default() -> Self {
        Self {
            max_part_bytes: DEFAULT_S3_MAX_PART_BYTES,
            max_object_bytes: DEFAULT_S3_MAX_OBJECT_BYTES,
        }
    }
}

impl S3ByteLimits {
    fn normalized(self) -> Self {
        Self {
            max_part_bytes: self.max_part_bytes.max(1),
            max_object_bytes: self.max_object_bytes.max(1),
        }
    }
}

let limits = S3ByteLimits { max_part_bytes: 1_024, ..S3ByteLimits::default() }.normalized();
println!("max_part={} max_object={}", limits.max_part_bytes, limits.max_object_bytes);
// max_part=1024 max_object=33554432
```

**لماذا نجمع السقوف في هيكل إعدادات مسمّى يطبّق `Default` بدل تمريرها كمعاملات موضعية؟**
لأن فصل سقف الجزء (`max_part_bytes`) عن سقف الكائن (`max_object_bytes`) يمنع المهاجم من إرسال جزء واحد عملاق أو مئات الأجزاء الصغيرة التي تتجاوز حجم الكائن، بينما يمنع الهيكل المسمّى تبديل الحقول العددية بالخطأ ويتيح تعديل السقف المطلوب فقط مع إبقاء بقية السقوف على قيمها الآمنة عبر `..S3ByteLimits::default()`، ويضمن `max(1)` عدم تهيئة مخزن مشلول بسقف صفري.

والآن ننتقل إلى المرحلة الثانية: أولًا نرى كيف يضمن `Drop` في `MultipartUploadGuard` تحرير الفتحة حتميًا عند أي خروج مبكر قبل استدعاء `complete`:

```rust
struct MultipartSlotGuard<'a> {
    active_multiparts: Option<&'a mut usize>,
}

impl Drop for MultipartSlotGuard<'_> {
    fn drop(&mut self) {
        if let Some(active) = self.active_multiparts.take() {
            *active -= 1;
        }
    }
}

let mut active_multiparts = 0usize;
{
    active_multiparts += 1;
    let _leaked_guard = MultipartSlotGuard { active_multiparts: Some(&mut active_multiparts) };
    // خروج مبكر دون complete(): يحرّر Drop الفتحة تلقائيًا
}
println!("active_multiparts={active_multiparts}");
// active_multiparts=0
```

لماذا نستخدم `Option<&'a mut usize>` داخل الحارس؟ لأن استدعاء `.take()` عند `complete(self)` ينزع المرجع قبل تشغيل `Drop` فلا يُنقَص العدّاد مرتين، بينما يُحفظ التنظيف الحتمي عند أي خطأ أو ذعر.

ولرؤية التنفيذ الإنتاجي الكامل لحارس الرفع متعدد الأجزاء `MultipartUploadGuard` الذي يجمع `NonZeroU16` و`try_fold`/`checked_add` وفحص `max_object_bytes` قبل تخصيص المخزن المدمج، راجع القسم الاختياري في **ملحق التحصين الإنتاجي** آخر الدرس، وكذلك التنفيذ المرجعي في [`S3BucketStore`](../examples/level-20-network-edge/src/cloud_primitives/multipart.rs).

---

## 6. توقيع `AWS SigV4` والروابط مسبقة التوقيع وحظر الوصول العام

كيف تمنح عميل متصفح أو تطبيق جوال إذنًا بتنزيل ملف خاص أو رفعه مباشرةً إلى `S3` دون تسريب مفاتيح الوصول الثابتة الخاصة بـ **خدمات أمازون السحابية (`AWS`)**، وكيف تضمن في شيفرة خادم الحافة أن المظروف الموثَّق بعد التحقق من `SigV4` لا يُنسخ بصمت لتنفيذ أكثر من عملية تخزين؟

يعمل **الرابط مسبق التوقيع (`Presigned URL`)** كتذكرة دخول مؤقتة موقّعة بختم رسمي تسمح بدخول باب واحد فقط (`GET` لملف محدد) لمدة خمس دقائق بدل تسليم الزائر مفتاح الخزنة الرئيسي؛ وبعد فحص الختم يختمها الحارس بالاستهلاك الفوري حتى لا تُستنسخ لعملية ثانية.

تقنيًا يُشتقّ مفتاح التوقيع في **الإصدار الرابع لتوقيع AWS (`SigV4`)** بتسلسل **رمز مصادقة الرسالة المعتمد على التجزئة (`HMAC-SHA256`)** مقيّد بالتاريخ والمنطقة والخدمة (`s3/aws4_request`) وبسقف صلاحية لا يتجاوز `7` أيام (`604_800` ثانية)، مع ربط بصمة المحتوى `content_sha256` داخل التوقيع لمنع استبدال الحمولة وتفعيل **حظر الوصول العام (`Public Access Block`)** على الدلو.

ولمنع أخطاء التحقق الشائعة، يجب تنفيذ التحقق بترتيب صارم مغلق على الفشل: التحقق التشفيري ثابت الزمن من وسم `SigV4 HMAC` **أولًا** (حتى لا نكشف أوراكل انتهاء الصلاحية لطلب مزوّر)، ثم مطابقة النطاق الكامل (الطريقة والدلو والمفتاح و`content_sha256`)، ثم فرض سقف الأيام السبعة ونافذة الزمن الحالية (`issued_at <= now < expires_at`).

وعندما تجتاز هذه البوابات الأربع معًا، تُعيد بوابة الحافة شاهدًا مختومًا يمثّل قدرة تنفيذ أُحادية الاستخدام (**`Affine Move-Only Capability`**) بحقول خاصة ولا يشتقّ `Copy` ولا `Clone` — اتساقًا مع قاعدة [`ScopedToken<S>`](../examples/level-06-web-security/src/modern_auth/recovery.rs) في [الدرس 6.1ج: استرداد الحسابات والهوية المؤسسية](../level-06-web-and-application-security/01c-account-recovery-and-enterprise-identity.md).

تستهلك عملية التخزين هذا المظروف بالقيمة (`self`)، فيرفض المترجم تزويره أو استخدامه مرتين فورًا بخطأ `E0451`/`E0382`:

```rust
#[derive(PartialEq, Eq)]
enum BucketPolicy {
    PrivateOnly,
    PublicExposed,
}

struct VerifiedObjectOp<'a> {
    bucket: &'a str,
    key: &'a str,
}

impl<'a> VerifiedObjectOp<'a> {
    fn execute_once<T>(self, op: impl FnOnce(&'a str, &'a str) -> T) -> T {
        op(self.bucket, self.key)
    }
}

fn authorize_presigned<'a>(
    scope_service: &str,
    expires_secs: u64,
    policy: BucketPolicy,
    bucket: &'a str,
    key: &'a str,
) -> Option<VerifiedObjectOp<'a>> {
    const MAX_SIGV4_EXPIRY_SECS: u64 = 7 * 24 * 3_600;
    if scope_service == "s3"
        && (1..=MAX_SIGV4_EXPIRY_SECS).contains(&expires_secs)
        && policy == BucketPolicy::PrivateOnly
    {
        Some(VerifiedObjectOp { bucket, key })
    } else {
        None
    }
}

let too_long =
    authorize_presigned("s3", 800_000, BucketPolicy::PrivateOnly, "edge-artifacts", "v1.bin");
let public_bucket =
    authorize_presigned("s3", 300, BucketPolicy::PublicExposed, "edge-artifacts", "v1.bin");
let envelope =
    authorize_presigned("s3", 300, BucketPolicy::PrivateOnly, "edge-artifacts", "v1.bin").unwrap();
let target = envelope.execute_once(|bucket, key| format!("s3://{bucket}/{key}"));
// إعادة استدعاء envelope.execute_once(...) هنا تفشل وقت الترجمة بـ E0382 لغياب Copy/Clone
println!("too_long={} public={} target={target}", too_long.is_some(), public_bucket.is_some());
// too_long=false public=false target=s3://edge-artifacts/v1.bin
```

**لماذا نقرِن نطاق `SigV4` وسقف الصلاحية بمظروف أُحادي الاستهلاك؟**
تقييد الخدمة بـ `"s3"` يمنع إعادة استخدام مفتاح التوقيع لخدمة أخرى، وحدّ `MAX_SIGV4_EXPIRY_SECS` (`604_800` ثانية) يمنع إصدار روابط طويلة الأجل تصعب إبطالها، وإلزام الدلو بسياسة `BucketPolicy::PrivateOnly` يمنع الكشف العرضي للبيانات.

ثم يأتي حذف `Copy` و`Clone` من [`S3PresignedEnvelope<'a, VerifiedS3Request>`](../examples/level-20-network-edge/src/cloud_primitives/sigv4.rs) مع `execute_once(self, ...)` ليضمن أن كل مظروف موثَّق يُستهلك في عملية كائن واحدة فقط.

وينفّذ [`SigV4Signer`](../examples/level-20-network-edge/src/cloud_primitives/sigv4.rs) اشتقاق المفاتيح مع تصفير المفاتيح الوسطية عبر [`secret-primitives`](../examples/secret-primitives/) والتحقق من التوقيع قبل فحص الانتهاء.

ولحماية مسار التوقيع من طلبات تحمل قوائم ترويسات متضخّمة تستنزف الذاكرة، يطبّع `canonicalize_signed_headers_into` أسماء الترويسات الموقّعة ويحسب `sign_presigned_s3_signature_into` التوقيع على المكدّس بصفر تخصيص لما يصل إلى `16` ترويسة مع ترتيب وإزالة تكرار غير حسّاس لحالة الأحرف اللاتينية.

وفي [`sigv4.rs`](../examples/level-20-network-edge/src/cloud_primitives/sigv4.rs)، تستقبل هذه الدالة مدخلاتها عبر الهيكل المقترض `PresignedS3SignInput` (الذي يجمع `SigV4Scope` و`PresignedS3Target` و`SigV4ValidityWindow` بشرائح `&str` و`&[&str]`) لحفظ أسماء الحقول صريحةً دون أي تخصيص على الكومة.

أما في مسار التطبيع العام داخل `canonicalize_signed_headers`، فتُفحَص صلاحية كل ترويسة وتُفرَض السقوف المغلقة على الفشل لعدد الترويسات (`MAX_SIGNED_HEADERS` = `64` ترويسة) وإجمالي حجمها شاملًا فواصل `;` (`MAX_SIGNED_HEADERS_BYTES` = `4_096` بايت)، ثم تُرتَّب الترويسات وتُزال المكرّرة منها موضعيًا على مصفوفة مكدّس ثابتة بصفر تخصيص على الكومة **قبل** تخصيص سلسلة `String` النهائية بسعتها الدقيقة.

### مقارنة سريعة بين البدائيات السحابية الثلاث

يوضّح الجدول التالي متى تختار الطوابير أو سير العمل الدائم أو تخزين الكائنات:

| البدائية | الغرض المحوري | ضمان المتانة | أبرز نمط أمان وموثوقية |
| --- | --- | --- | --- |
| **الطوابير (`Queues`)** | فصل الأحمال وامتصاص الذروات | تسليم مرة واحدة على الأقل + `DLQ` | مستهلك غير مكرّر الأثر + ضغط عكسي |
| **سير العمل الدائم (`Workflows`)** | تنسيق خطوات طويلة عبر خدمات | إعادة تشغيل حتمية + تعويض `Saga` | تراجع أسيّ مع تشويش + حتمية السجل |
| **تخزين الكائنات (`S3`)** | حفظ ملفات ونسخ غير قابلة للتعديل | إصدارات + رفع متعدد الأجزاء + `SHA-256` | `Public Access Block` + روابط `SigV4` قصيرة العمر |

---

## مثال عملي

عند تطبيق التراجع الأسيّ عمليًا، كيف تحسب مدة الانتظار مع سقف أقصى (`Cap`) لمنع تضخّم الانتظار أو طفح الإزاحة عند ارتفاع عدد المحاولات؟

الفكرة هي مضاعفة وقت الراحة بعد كل محاولة فاشلة مع وضع سقف أقصى حتى لا ينتظر النظام ساعات طويلة. وتعرض الدالة التالية حساب السقف الحتمي الصافي فقط، بينما تُضاف في الإنتاج نسبة تشويش عشوائية (`Jitter`) فوق الناتج لتفريق محاولات العملاء المتزامنين:

```rust
fn retry_delay_ms(attempt: u32, base_ms: u64, cap_ms: u64) -> u64 {
    let shift = attempt.min(16);
    base_ms.saturating_mul(1u64 << shift).min(cap_ms)
}
let attempt_0_ms = retry_delay_ms(0, 100, 2_000);
let attempt_3_ms = retry_delay_ms(3, 100, 2_000);
let attempt_9_ms = retry_delay_ms(9, 100, 2_000);
println!("a0={attempt_0_ms} a3={attempt_3_ms} a9={attempt_9_ms}");
// a0=100 a3=800 a9=2000
```

**لماذا نقيّد الإزاحة قبل الضرب المشبع؟**
تقييد `shift` بـ `attempt.min(16)` يمنع تجاوز حد الإزاحة البتية (`Shift Overflow`) عند ارتفاع عدد المحاولات، كما يضمن `saturating_mul` ثم `.min(cap_ms)` بقاء التأخير ضمن السقف (`2000` ملّي ثانية) قبل إضافة التشويش العشوائي (`Jitter`) في الإنتاج.

### خطأ قريب

فحص انتهاء صلاحية رابط `S3` مسبق التوقيع قبل التحقق من توقيع `SigV4` يكشف معلومات التوقيت لطلب مزوّر بدل رفضه فورًا كتوقيع غير صالح:

```rust
// ❌ [runtime] فحص انتهاء الصلاحية قبل التحقق من توقيع SigV4 يكشف صلاحية التوقيت لطلب مزوّر
fn verify_order_buggy(sig_ok: bool, expired: bool) -> &'static str {
    if expired {
        "expired"
    } else if !sig_ok {
        "invalid_sig"
    } else {
        "ok"
    }
}
let err = verify_order_buggy(false, true);
assert_eq!(err, "invalid_sig", "يجب التحقق من التوقيع التشفيري أولًا قبل فحص الانتهاء!");
```

**لماذا فشل هذا الكود؟**
فحصت الدالة `expired` قبل التحقق من `sig_ok`، فأعادت `"expired"` لطلب يحمل توقيعًا مزوّرًا (`sig_ok == false`) بدل رفضه فورًا بـ `"invalid_sig"`. تسريب حالة انتهاء الصلاحية لطلب غير موثّق يكشف للمهاجم بيانات وصفية عن صلاحية الروابط والتوقيت؛ لذا يجب أن يسبق التحقق التشفيري ثابت الزمن لـ `SigV4` أي فحص زمني أو صلاحيات.

---

## لماذا يعمل هكذا ومتى يتوقف؟

تمنحك الطوابير وسير العمل الدائم وتخزين الكائنات `S3` بنيةً مرنة تتحمّل الأعطال والذروات؛ لكنها تتوقف عن الموثوقية إذا أُهملت مفاتيح عدم التكرار في المستهلكين، أو تُرك `DLQ` بلا تنبيه ومراقبة، أو مُنحت صلاحيات `S3` واسعة بلا تقييد بالبادئة والمدة القصيرة.

## خطأ شائع

تخزين مفاتيح وصول `S3` الثابتة داخل تطبيق الجوال أو الواجهة الأمامية بدل توليد روابط `SigV4` مسبقة التوقيع من الخادم الخلفي؛ لأن أي مستخدم يستخرج المفاتيح الثابتة يستولي على الدلو بأكمله.

## توقّع النتيجة

تُعدّ خدمة التخزين معلمات طلب `AWS SigV4` مسبق التوقيع بترتيبها قياسيًا والتحقق من حدود مدة الصلاحية (`X-Amz-Expires`). ماذا تطبع الشيفرة التالية عند تمرير معاملات غير مرتّبة وثلاث مدد صلاحية مختلفة؟

```rust
fn canonical_query_and_ttl(params: &[(&str, &str)], expires_secs: u64) -> Option<String> {
    const MAX_EXPIRES_SECS: u64 = 7 * 24 * 3_600;
    if !(1..=MAX_EXPIRES_SECS).contains(&expires_secs) {
        return None;
    }
    let mut sorted = params.to_vec();
    sorted.sort_unstable();
    let query = sorted
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("&");
    Some(query)
}

let ok = canonical_query_and_ttl(
    &[("X-Amz-Expires", "300"), ("X-Amz-Algorithm", "AWS4-HMAC-SHA256")],
    300,
);
let boundary = canonical_query_and_ttl(&[("b", "2"), ("a", "1")], 604_800);
let over = canonical_query_and_ttl(&[("b", "2"), ("a", "1")], 604_801);
let zero = canonical_query_and_ttl(&[("a", "1")], 0);
println!(
    "ok={ok:?} boundary={} over={} zero={}",
    boundary.is_some(),
    over.is_some(),
    zero.is_some()
);
```

<details>
<summary>اضغط لعرض التفسير</summary>

تطبع `ok=Some("X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=300") boundary=true over=false zero=false`:
- يرتّب التمثيل القياسي (`Canonical Query String`) المعاملات تصاعديًا وفق اسم المفتاح ثم القيمة، فتتقدّم `X-Amz-Algorithm` على `X-Amz-Expires` لضمان تطابق التوقيع بين الموقِّع والخادم.
- يفرض `SigV4` نطاقًا مغلقًا للصلاحية (`1..=604_800` ثانية، أي حتى 7 أيام بالضبط): فتنجح القيمة الحدية `604_800` (`boundary=true`)، وتُرفض `604_801` (`over=false`) والمدة الصفرية `0` (`zero=false`).

</details>

## تحدي

أكمل الدوال الثلاث في [`exercises/ex-20-network-edge/src/cloud_primitives.rs`](../exercises/ex-20-network-edge/src/cloud_primitives.rs): قرار الطابور و`DLQ`، وخطة تعويض `Saga`، وحارس روابط `S3` مسبقة التوقيع (`check_s3_presigned_scope` عبر `S3PresignedScopeTarget` و`S3PresignSigner`) مع ربط `content_sha256` وسقف `MAX_SIGV4_EXPIRES_SECS` وإعادة `S3PresignedWitness<VerifiedS3Scope>`.

ثم أصلح تدريب المترجم [`exercises/ex-20-network-edge/drills/06_s3_presigned_typestate.rs`](../exercises/ex-20-network-edge/drills/06_s3_presigned_typestate.rs) لفرض تصريح `SigV4` قبل بث الكائن.

ثم أكمل **تحدي الإنجاز الشامل للمستوى 20** في [`exercises/ex-20-network-edge/src/milestone.rs`](../exercises/ex-20-network-edge/src/milestone.rs) الذي يجمع طبقات الحافة من العنوان حتى بوابة الثقة الصفرية و`S3`.

بعد اجتياز الاختبارات، قارن حلك بالتنفيذ المرجعي الكامل في:

- [`examples/level-20-network-edge/src/cloud_primitives.rs`](../examples/level-20-network-edge/src/cloud_primitives.rs) — أسماء الدلاء والطوابير وسير العمل (`InlineBucketName` و`QueueMessage` و`WorkflowLimits` و`WorkflowStepRecord`).
- [`examples/level-20-network-edge/src/cloud_primitives/multipart.rs`](../examples/level-20-network-edge/src/cloud_primitives/multipart.rs) و[`s3_limits.rs`](../examples/level-20-network-edge/src/cloud_primitives/s3_limits.rs) — سقوف الدلو والرفع متعدد الأجزاء (`S3BucketLimits` مع `S3BucketStore::with_limits` و`MultipartUploadGuard`).
- [`examples/level-20-network-edge/src/cloud_primitives/sigv4.rs`](../examples/level-20-network-edge/src/cloud_primitives/sigv4.rs) — تصاريح التوقيع (`SigV4State` و`UnsignedS3Request` و`PresignedS3Request` وهياكل المدخلات المقترضة `SigV4Scope` و`PresignedS3Target` و`SigV4ValidityWindow` و`PresignedS3SignInput` و`PresignedS3VerifyInput` و`PresignedS3WireParts`).

---

## ملحق التحصين الإنتاجي: متانة الطوابير وسير العمل وتخزين `S3`

- **مراقبة `DLQ` وعدم التكرار:** اربط كل طابور بـ `DLQ` وتنبيه فوري، واجعل كل مستهلك غير مكرّر الأثر بمفتاح فريد مخزّن في قاعدة البيانات.
- **حتمية سير العمل:** لا تضع قراءات وقت حالي أو عشوائية غير مسجّلة داخل منطق إعادة التشغيل؛ بل خزّن نواتج كل خطوة في السجل الدائم.
- **تحصين `S3`:** فعّل `Public Access Block` على مستوى الحساب والدلو، وفعّل الإصدارات والتشفير، وتحقق من بصمة `SHA-256` عند الرفع.
- **أقل امتياز في `SigV4`:** قيّد الروابط مسبقة التوقيع بدقائق معدودة وبعملية واحدة ومفتاح واحد وحجم أقصى للمحتوى.

### تحصين إنتاجي (اختياري): حارس الرفع متعدد الأجزاء الكامل (`MultipartUploadGuard`)

امتدادًا لقواعد سقوف البايتات وحارس الفتحة في القسم 5، يجمع التنفيذ الإنتاجي الكامل لـ `MultipartUploadGuard` بين استقبال الأجزاء برقم غير صفري `NonZeroU16` وفحص سقف كل جزء (`max_part_bytes`)، ثم التحقّق في `complete` من إجمالي طول الأجزاء بـ `try_fold` و`checked_add` مقابل `max_object_bytes` **قبل** تخصيص أي مخزن مدمج على الكومة، ثم إنتاج `S3ObjectVersion`:

```rust
use std::{collections::BTreeMap, num::NonZeroU16};
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CloudPrimitivesError {
    PartTooLarge,
    ObjectTooLarge,
    AlreadyFinished,
}
#[derive(Debug, PartialEq, Eq)]
struct S3ObjectVersion {
    version_id: u64,
    bytes: Vec<u8>,
}
struct MultipartUploadGuard<'a> {
    active_multiparts: Option<&'a mut usize>,
    committed: Option<&'a mut Option<S3ObjectVersion>>,
    max_part_bytes: usize,
    max_object_bytes: usize,
    parts: BTreeMap<NonZeroU16, Vec<u8>>,
}
impl<'a> MultipartUploadGuard<'a> {
    fn upload_part(&mut self, id: NonZeroU16, data: Vec<u8>) -> Result<(), CloudPrimitivesError> {
        if data.len() > self.max_part_bytes {
            return Err(CloudPrimitivesError::PartTooLarge);
        }
        self.parts.insert(id, data);
        Ok(())
    }
    fn complete(mut self) -> Result<&'a S3ObjectVersion, CloudPrimitivesError> {
        let active = self.active_multiparts.take().ok_or(CloudPrimitivesError::AlreadyFinished)?;
        let committed = self.committed.take().ok_or(CloudPrimitivesError::AlreadyFinished)?;
        *active -= 1;
        let total_len = self.parts.values().try_fold(0usize, |sum, buf| sum.checked_add(buf.len()))
            .ok_or(CloudPrimitivesError::ObjectTooLarge)?;
        if total_len > self.max_object_bytes {
            return Err(CloudPrimitivesError::ObjectTooLarge);
        }
        let mut combined = Vec::with_capacity(total_len);
        self.parts.values().for_each(|part| combined.extend_from_slice(part));
        Ok(committed.insert(S3ObjectVersion { version_id: 1, bytes: combined }))
    }
}
impl Drop for MultipartUploadGuard<'_> {
    fn drop(&mut self) {
        if let Some(active) = self.active_multiparts.take() {
            *active -= 1;
        }
    }
}
let mut active_multiparts = 1usize;
let mut committed = None;
let mut guard = MultipartUploadGuard {
    active_multiparts: Some(&mut active_multiparts), committed: Some(&mut committed),
    max_part_bytes: 1_024, max_object_bytes: 4_096, parts: BTreeMap::new(),
};
guard.upload_part(NonZeroU16::new(1).unwrap(), b"hello-".to_vec()).unwrap();
guard.upload_part(NonZeroU16::new(2).unwrap(), b"s3".to_vec()).unwrap();
let version = guard.complete().unwrap();
println!("version={} len={}", version.version_id, version.bytes.len());
// version=1 len=8
assert_eq!(active_multiparts, 0);
```

يضمن `Drop` تحرير الفتحة حتميًا عند أي عودة مبكرة، ويجعل `NonZeroU16` تمرير الجزء الصفري خطأً مستحيل التمثيل وقت التصريف، كما يحسب `complete` مجموع أطوال الأجزاء عبر `try_fold` و`checked_add` ويرفض تجاوز `max_object_bytes` قبل استدعاء `Vec::with_capacity(total_len)` حتى لا يستغلّ مهاجم تجميع أجزاء كثيرة لإحداث نفاد ذاكرة (`OOM`) قبل الرفض.

وبالمثل تنقل `upload_part(&mut self, part_number: NonZeroU16, bytes: Vec<u8>)` ملكية الشريحة مباشرةً مع فحص السقوف نفسها في [`S3BucketStore`](../examples/level-20-network-edge/src/cloud_primitives/multipart.rs).

**المصادر:** [AWS Signature Version 4 (SigV4)](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv4.html)، [Amazon S3 Objects & Keys](https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingObjects.html)، [Amazon S3 Block Public Access](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html) | **السابق:** [20.7 استدعاء الإجراء البعيد وبروتوكول النشر الخفيف (`RPC`، `XML-RPC`، `gRPC`، و`MQTT`)](07-rpc-grpc-xmlrpc-and-mqtt.md) | **التالي:** [خريطة الدورة الكاملة](../README.md) | **الدليل:** [دليل المستوى](./README.md)
