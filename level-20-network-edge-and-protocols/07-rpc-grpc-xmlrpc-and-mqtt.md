# 20.7 استدعاء الإجراء البعيد وبروتوكول النشر الخفيف (`RPC`، `XML-RPC`، `gRPC`، و`MQTT`)

عندما تتواصل الخدمات عبر الشبكة بدل استدعاء دالة داخل الذاكرة نفسها، تظهر تحديات الفشل الجزئي والمواعيد النهائية وكفاءة التسلسل؛ وهنا تبرز عائلة **استدعاء الإجراء البعيد (`RPC`)** من الاستدعاء البعيد عبر XML (`XML-RPC`) إلى الاستدعاء البعيد الثنائي (`gRPC`) فوق `HTTP/2`، إلى جانب **بروتوكول النشر والاشتراك الخفيف (`MQTT`)** لشبكات الحافة و**إنترنت الأشياء (`IoT`)**.

**خريطة الدرس:** تأطير `Protobuf VarInt` عبر طلب واستجابة محليين ← أساسيات `RPC` والفشل الجزئي ← `XML-RPC` وصدّ ثغرة الكيانات الخارجية (`XXE`) ← `gRPC` و`Protobuf` والتدفقات ← `MQTT` ومطابقة الموضوعات ← مستويات `QoS 0/1/2` ← أمان جلسات `MQTT` ← مقارنات البروتوكولات ← مثال عملي وخطأ قريب ← لماذا يعمل هكذا ومتى يتوقف؟ ← خطأ شائع ← توقّع النتيجة ← تحدي ← ملحق التحصين الإنتاجي.

## البوابة الأولى: تأطير `Protobuf Base-128 VarInt` عبر تبادل `RPC` محلي

في الخدمات عالية الإنتاجية، يمثّل كل بايت زائد على الشبكة كلفةً مضاعفة؛ فكيف تُرسل الأرقام الصغيرة مثل `300` في `gRPC` عبر بايتين فقط بدل ثمانية بايتات ثابتة، وتُفكّ بدقة على الطرف المقابل؟

تخيّل كتابة رقم الهاتف على قصاصة ورق: إذا كان الرقم قصيرًا تكتفي بسطر واحد، ولا تضع سهمًا في نهاية السطر إلا عندما تستمر الأرقام في السطر التالي. في **بروتوكول التسلسل الثنائي (`Protobuf`)** يؤدي البت الأعلى (`0x80`) دور هذا السهم كعلم استمرار، بينما تحمل البتات السبع الدنيا البيانات مرتّبة من الأقل دلالة إلى الأعلى؛ مما يضغط الأرقام الصغيرة ويوفّر عرض النطاق.

في البرنامج التالي نرمّز العدد `300` إلى بايتَي `VarInt` ونرسلهما عبر `TcpStream` إلى خادم `RPC` محلي على `127.0.0.1:0`؛ يفكّ الخادم الترميز عبر الشبكة للتأكد من استعادة `300` ثم يعيد البايتين المؤكَّدين للعميل:

```rust
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

fn encode_varint_u64(mut value: u64) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(10);
    loop {
        let low_seven = (value & 0x7F) as u8;
        value >>= 7;
        if value == 0 {
            encoded.push(low_seven);
            break;
        }
        encoded.push(low_seven | 0x80);
    }
    encoded
}

fn decode_varint_u64(wire: &[u8]) -> Option<u64> {
    let mut result = 0u64;
    for (shift_idx, &byte) in wire.iter().take(10).enumerate() {
        result |= u64::from(byte & 0x7F) << (shift_idx * 7);
        if (byte & 0x80) == 0 {
            return Some(result);
        }
    }
    None
}

fn main() -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let rpc_addr = listener.local_addr()?;

    let rpc_handle = thread::spawn(move || -> io::Result<()> {
        let (mut stream, _) = listener.accept()?;
        let mut req_buf = [0u8; 2];
        stream.read_exact(&mut req_buf)?;
        let decoded = decode_varint_u64(&req_buf).unwrap_or(0);
        let confirmed_wire = encode_varint_u64(decoded);
        stream.write_all(&confirmed_wire)?;
        Ok(())
    });

    let mut client = TcpStream::connect(rpc_addr)?;
    let wire_req = encode_varint_u64(300u64);
    client.write_all(&wire_req)?;
    let mut wire_reply = [0u8; 2];
    client.read_exact(&mut wire_reply)?;
    println!("encoded=[0x{:02X}, 0x{:02X}]", wire_reply[0], wire_reply[1]);
    // encoded=[0xAC, 0x02]

    rpc_handle
        .join()
        .map_err(|_| io::Error::other("rpc server thread panicked"))??;
    Ok(())
}
```

**لماذا يُضاء البت `0x80` في البايت الأول ويُطفأ في الثاني؟**
تأخذ `encode_varint_u64` البتات السبع الدنيا من `300` (`0x2C`) وتضيء بت الاستمرار `0x80` لتنتج `0xAC` وتُخبر المفكّك أن العدد لم ينتهِ بعد، ثم تزيح `value` بمقدار 7 بتات فتضع `0x02` دون بت استمرار كعلامة نهاية؛ وعند وصول البايتين عبر **بروتوكول التحكم في النقل (`TCP`)** يستعيد الخادم القيمة `300` كاملةً بحدّ أعلى صارم (`take(10)` بايتات) يمنع هجمات البايتات اللانهائية.

---

## 1. أساسيات `RPC`: لماذا لا يشبه الاستدعاء الشبكي الدالة المحلية؟

يخدع **البديل البرمجي (`Stub`)** المبرمجَ أحيانًا ليظن أن استدعاء خدمة بعيدة مثل استدعاء دالة محلية، فينسى أن الشبكة قد تُسقط الردّ بعد أن يكون الخادم قد نفّذ العملية بالفعل.

فاستدعاء دالة محلية يشبه تسليم أمر لزميلك في الغرفة نفسها، أما `RPC` فيشبه إرسال برقية: إذا انقطع الخط قبل وصول الإيصال لم تعرف هل نُفّذ الأمر أم لا (**الفشل الجزئي — `Partial Failure`**). وللتعامل مع هذا الفشل الجزئي تحتاج كل مكالمة `RPC` إلى ثلاثة عناصر إلزامية: **مهلة زمنية (`Timeout`)**، و**سياسة إعادة محاولة (`Retry`)** محدودة، و**مفتاح عدم تكرار (`Idempotency Key`)** حتى لا يُخصم المبلغ مرتين عند إعادة الإرسال:

```rust
fn should_retry_rpc(is_transient: bool, idempotency_key: Option<&str>, remaining_ms: u64) -> bool {
    is_transient && idempotency_key.is_some_and(|key| !key.is_empty()) && remaining_ms > 0
}

let safe = should_retry_rpc(true, Some("pay-req-901"), 450);
let unsafe_no_key = should_retry_rpc(true, None, 450);
let expired = should_retry_rpc(true, Some("pay-req-901"), 0);
println!("safe={safe} no_key={unsafe_no_key} expired={expired}");
// safe=true no_key=false expired=false
```

**لماذا نشترط العناصر الثلاثة معًا قبل إعادة المحاولة؟**
إعادة الإرسال تكون آمنة فقط عند اجتماع ثلاثة شروط: خطأ عابر مثل `Unavailable` (لا خطأ منطقي مثل `PermissionDenied`)، ومفتاح عدم تكرار غير فارغ يمنع مضاعفة الأثر الجانبي، وبقاء ميزانية زمنية (`remaining_ms > 0`).

في التطبيق المرجعي [`GrpcEnvelope`](../examples/level-20-network-edge/src/rpc_mqtt/grpc.rs)، تُحفظ الحقول الأربعة خاصّة وتُبنى حصريًا عبر `GrpcEnvelope::try_new` الذي يفرض سقف الحمولة الافتراضي `MAX_GRPC_PAYLOAD_BYTES`، أو عبر `GrpcEnvelope::try_new_with_max_payload` عندما تحتاج نقطة نهاية معيّنة سقفًا أشدّ تقييدًا.

يرفض البانيان اسم الطريقة الفارغ ومفتاح عدم التكرار الخالي أو المكوّن من مسافات وتجاوز حدّ الحمولة قبل التخزين المؤقت أو فكّ الترميز، ثم تُكشف الحقول بدوال قراءة فقط (`service_method()`، `deadline_ms()`، `idempotency_key()`، `payload()`).

---

## 2. `XML-RPC` وصدّ هجمات `XXE` وتوسّع الكيانات (`Billion Laughs`)

يغلّف `XML-RPC` الاستدعاءات داخل رسائل **لغة الترميز الموسّعة (`XML`)** النصية المطوّلة فوق `HTTP`؛ فماذا يحدث إذا أرسل مهاجم **تعريف نوع المستند (`DTD`)** يستدعي ملفات محلية أو كيانات متداخلة؟

السماح بالكيانات الخارجية في محلّل `XML` يشبه موظف أرشيف ينفّذ أي تعليمات «اطبع محتوى الخزنة الفلانية» يجدها مكتوبة في هامش استمارة واردة من غريب. فعليًا يتيح `<!ENTITY ... SYSTEM "file:///...">` هجوم **الكيانات الخارجية (`XXE`)** لسرقة الملفات أو تنفيذ **تزوير الطلبات من الخادم (`SSRF`)**، كما يستنزف **توسّع الكيانات الأسيّ (`Billion Laughs`)** الذاكرة بالكامل؛ والحل الصارم هو **تعطيل `DTD` والكيانات كليًا** وفرض سقف حجم وعمق تداخل قبل التحليل:

```rust
fn xml_depth_within(tags: &[i32], max_depth: i32) -> bool {
    let mut depth = 0i32;
    for &delta in tags {
        depth += delta;
        if depth < 0 || depth > max_depth {
            return false;
        }
    }
    depth == 0
}
println!("ok={} deep={}", xml_depth_within(&[1, 1, -1, -1], 2), xml_depth_within(&[1, 1, 1], 2));
// ok=true deep=false
```

**لماذا نقيّد عمق التداخل قبل فكّ محتوى `XML-RPC`؟**
مراقبة `depth` عبر `max_depth` تمنع استنزاف المكدس برسائل متداخلة عمدًا، وبدمجها مع تعطيل `<!DOCTYPE` و`<!ENTITY` وفرض حدّ حجم الحمولة يُغلق سطح هجمات `XXE` و`Billion Laughs` بالكامل.

وينفّذ [`parse_xmlrpc_bounded`](../examples/level-20-network-edge/src/rpc_mqtt/xmlrpc.rs) هذه الضوابط عبر تقسيم الرموز والتحقق من البنية بصفر نسخ على شريحة الإدخال، ثم يخصّص الحقول المملوكة داخل `XmlRpcCall` وقيمها `XmlRpcValue` فقط عند قبول حمولة صالحة.

---

## 3. `gRPC` فوق `HTTP/2` و`Protobuf`: التدفقات والمواعيد النهائية

عند بناء شبكة خدمات مصغّرة، كيف تنقل ملايين الرسائل المنظَّمة بسرعة عالية وبعقد صارم مع دعم البث المستمر؟

يعمل `gRPC` كخط سكة حديد متعدد المسارات (`HTTP/2`) يحمل حاويات قياسية مضغوطة (`Protobuf`) ولكل حاوية بطاقة زمنية تُلغي الرحلة تلقائيًا إذا تأخرت عن الموعد المحدد (**نشر الموعد النهائي — `Deadline Propagation`**).

ويدعم البروتوكول أربعة أنماط تواصل هي **الأحادي (`Unary`)**، و**بث الخادم (`Server Streaming`)**، و**بث العميل (`Client Streaming`)**، و**البث ثنائي الاتجاه (`Bidirectional Streaming`)**، مع **التحكم في التدفق (`Flow Control`)** على مستوى `HTTP/2` وتمرير **ترويسة مهلة الاستدعاء (`grpc-timeout`)** ورموز الحالة القياسية (`Ok`، `DeadlineExceeded`، `Unavailable`):

```rust
let field_number = 2u64;
let wire_type_bytes = 2u64;
let tag = (field_number << 3) | wire_type_bytes;
println!("tag_hex=0x{tag:02x} field={} wire={}", tag >> 3, tag & 0x07);
// tag_hex=0x12 field=2 wire=2
```

**لماذا يجمع `Protobuf` رقم الحقل ونوع السلك في بايت واحد؟**
إزاحة `field_number` بمقدار 3 بتات وحشر **نوع الترميز السلكي (`Wire Type`)** في البتات الثلاث الدنيا يتيح للمفكّك تخطّي أي حقل غير معروف بأمان (`wire == 2` يعني بيانات محددة الطول) دون كسر التوافق الخلفي بين الإصدارات.

وينفّذ [`encode_proto_field`](../examples/level-20-network-edge/src/rpc_mqtt.rs) و[`decode_proto_field`](../examples/level-20-network-edge/src/rpc_mqtt.rs) التأطير الثنائي بصفر نسخ للشرائح.

> **حدود التغطية والربط المتبادل:** يركّز هذا الدرس على التأطير السلكي لـ `Protobuf`/`HTTP/2` ونشر المواعيد النهائية وبروتوكول `MQTT`؛ أما بناء خدمات `gRPC` الإنتاجية في Rust عبر `tonic` وتركيب طبقات الوسيط `tower` فيمتلكه [الدرس 5.1ب: `gRPC` عبر `tonic` وطبقات `tower`](../level-05-web-and-databases/01b-grpc-tonic-and-tower-middleware.md).

---

## 4. `MQTT`: النشر والاشتراك ومطابقة الموضوعات (`+` و`#`)

في بيئات الحافة و**إنترنت الأشياء (`IoT`)**، كيف تتبادل آلاف المستشعرات المحدودة الطاقة والاتصال البيانات عبر شبكات متقطعة دون عبء `HTTP` ودون أن يعرف كل مستشعر عناوين المستهلكين؟

يعتمد بروتوكول `MQTT` على **وسيط (`Broker`)** يعمل كلوحة إعلانات منظّمة بأقسام هرمية (**موضوعات — `Topics`** مثل `factory/line1/temp`): ينشر المستشعر دون معرفة القارئ، ويشترك المستهلك ببدائل **`+`** (مستوى واحد) أو **`#`** (عدة مستويات في نهاية المرشّح فقط).

غير أن هذه المرونة تخضع لقيد أمني صارم في مواصفة `MQTT 5.0` (§4.7.2): لا يجوز لمرشّح عام يبدأ بـ `#` أو `+` أن يطابق موضوعات النظام التي تبدأ بـ `$` (مثل `$SYS/broker/load`) حتى لا تتسرّب إحصاءات الوسيط الحساسة إلى مشترك عام بالخطأ:

```rust
fn match_single_level(filter: &[&str], topic: &[&str]) -> bool {
    filter.len() == topic.len()
        && filter
            .iter()
            .zip(topic)
            .all(|(&filter_level, &topic_level)| filter_level == "+" || filter_level == topic_level)
}

let topic_filter = ["factory", "+", "temp"];
println!(
    "ok={} mismatch={}",
    match_single_level(&topic_filter, &["factory", "line1", "temp"]),
    match_single_level(&topic_filter, &["factory", "line1", "pressure"])
);
// ok=true mismatch=false
```

**لماذا يُطابق البديل `+` مستوىً واحدًا بالضبط؟**
شرط `filter.len() == topic.len()` مع مقارنة كل زوج (`filter_level == "+" || filter_level == topic_level`) يضمن أن `+` يغطي شريحة واحدة فقط بين فاصلَي `/`، فيطابق `factory/line1/temp` ويرفض `factory/line1/pressure`. وينفّذ [`mqtt_topic_matches`](../examples/level-20-network-edge/src/rpc_mqtt.rs) المطابقة الكاملة لبديلي `+` و`#` مع عزل `$SYS/`.

---

## 5. مستويات ضمان التسليم في `MQTT` (`QoS 0` و`QoS 1` و`QoS 2`)

بعض قراءات المستشعرات لا يضرّ فقدانها (مثل درجة الحرارة كل ثانية)، بينما أوامر إيقاف آلة صناعية لا يجوز فقدانها أو تكرارها عشوائيًا؛ فكيف يوازن `MQTT` بين الكلفة والموثوقية؟

تعمل مستويات **جودة الخدمة (`QoS`)** كخدمات البريد: بريد عادي بلا إيصال (`QoS 0`)، وبريد مسجّل بإيصال استلام (`QoS 1`)، وتسليم موثّق بأربع خطوات يمنع التكرار (`QoS 2`). لكن لكل ارتفاع في مستوى `QoS` ثمنه المباشر في عدد الحزم والحالة المخزّنة في الوسيط:
- **`QoS 0` (مرة واحدة على الأكثر):** إرسال بلا إقرار؛ أسرع خيار لكن قد تُفقد الرسالة.
- **`QoS 1` (مرة واحدة على الأقل):** ينتظر المرسِل حزمة **إقرار النشر (`PUBACK`)** ويُعيد الإرسال عند انتهاء المهلة، لذا قد تتكرر الرسالة.
- **`QoS 2` (مرة واحدة بالضبط):** مصافحة رباعية عبر **استلام النشر (`PUBREC`)** ← **تحرير النشر (`PUBREL`)** ← **اكتمال النشر (`PUBCOMP`)** لضمان عدم التكرار على حساب الكمون والذاكرة.

```rust
fn mqtt_packets_per_publish(qos: u8) -> u8 {
    match qos {
        0 => 1,
        1 => 2,
        2 => 4,
        _ => 0,
    }
}
let qos0_packets = mqtt_packets_per_publish(0);
let qos1_packets = mqtt_packets_per_publish(1);
let qos2_packets = mqtt_packets_per_publish(2);
println!("qos0={qos0_packets} qos1={qos1_packets} qos2={qos2_packets}");
// qos0=1 qos1=2 qos2=4
```

**لماذا نُقصر `QoS 2` على الأوامر الحرجة فقط؟**
يرتفع عدد الحزم من حزمة واحدة (`PUBLISH`) في `QoS 0` إلى حزمتين (`PUBLISH` + `PUBACK`) في `QoS 1` ثم إلى `4` حزم في `QoS 2` مع الاحتفاظ بحالة الجلسة حتى اكتمال `PUBCOMP`.

ولذلك يقيّد [`MqttQosTracker`](../examples/level-20-network-edge/src/rpc_mqtt.rs) عدد الرسائل قيد العبور عبر [`ttl-store`](../examples/ttl-store/) ويحمي `MonotonicWatermark` من إفساد الحالة بفيضان `u64::MAX`.

فعند النشر يفحص `self.clock.stage(now_secs).try_deadline(ttl_secs)` قبل التثبيت، وفي انتقالات الإقرار (`on_puback` و`on_pubrec` و`on_pubcomp`) يتحقّق من `staged.try_deadline(1)` ليرفض الفيضان بفشل مغلق عبر `RpcMqttError::ClockOverflow`.

أما دالة التقليم `prune_expired` فتستدعي `clock.try_observe_with_horizon(now_secs, 1)` حتى لا يتقدم `MonotonicWatermark` بطابعٍ خصومي قريب من `u64::MAX` يعطّل حساب المهل اللاحقة أو يسقط الرسائل النشطة.

---

## 6. أمان جلسات `MQTT` (`Retained` و`LWT` و`Topic ACL` وأمان طبقة النقل (`TLS`))

إذا انقطع اتصال مستشعر فجأة، كيف يعلم المشغلون بتوقفه، وكيف نمنع جهازًا مخترقًا من النشر على موضوعات أجهزة أخرى؟

يوفّر `MQTT` ثلاث آليات متكاملة: **الرسالة المحتفَظ بها (`Retained`)** كـلافتة تُعلّق على باب الغرفة ليراها كل داخل جديد فورًا، و**الوصية الأخيرة (`Last Will and Testament — LWT`)** كإشعار طوارئ ينشره الوسيط تلقائيًا إذا غاب الجهاز بلا وداع، و**قائمة التحكم بالوصول للموضوعات (`Topic ACL`)** كمفتاح لا يفتح إلا درج جهازك.

غير أن هذه الآليات تبقى مكشوفة بلا **أمان طبقة النقل (`TLS`)** على المنفذ `8883` وربط هوية الجهاز بـ `Topic ACL` وإشارة فحص الاتصال (**`Keep-Alive`**)، وإلا استطاع أي عميل على الشبكة التنصّت أو حقن أوامر مزيّفة لأجهزة أخرى:

```rust
fn device_can_publish(device_id: &str, topic: &str) -> bool {
    topic.strip_prefix("devices/")
        .and_then(|rest| rest.strip_prefix(device_id))
        .is_some_and(|tail| tail.starts_with('/'))
}

println!(
    "own={} other={}",
    device_can_publish("dev-07", "devices/dev-07/temp"),
    device_can_publish("dev-07", "devices/dev-08/temp")
);
// own=true other=false
```

**لماذا نشترط فاصل `/` صريحًا بعد `device_id`؟**
بدون شرط `tail.starts_with('/')`، قد يستطيع جهاز معرّفه `dev-1` النشر على موضوع `devices/dev-10/temp` بمطابقة البادئة فقط! التحقق المتسلسل بـ `strip_prefix` يفرض عزلًا صارمًا بين أجهزة إنترنت الأشياء بصفر تخصيص على الكومة.

### مقارنات سريعة: بروتوكولات `RPC`/`MQTT` ومستويات `QoS`

يوضّح الجدول الأول الفروق العملية بين `XML-RPC` و`gRPC` و`MQTT`:

| البروتوكول | النقل والتسلسل | النمط التواصلي | أبرز مخاطره الأمنية | الاستخدام الأمثل |
| --- | --- | --- | --- | --- |
| **`XML-RPC`** | `HTTP/1.1` + `XML` نصي | طلب/ردّ أحادي | `XXE` و`Billion Laughs` (`DTD`) | أنظمة قديمة (يُفضَّل الترحيل عنه) |
| **`gRPC`** | `HTTP/2` + `Protobuf` ثنائي | أحادي + بث ثنائي الاتجاه | غياب `grpc-timeout` وإعادة محاولة غير متكافئة | الخدمات المصغّرة عالية الأداء |
| **`MQTT`** | بروتوكول التحكم في النقل (`TCP`)/`TLS` (`8883`) + ترويسة خفيفة | نشر/اشتراك عبر وسيط | اشتراك `$SYS/#` وغياب `Topic ACL` | أجهزة الحافة وإنترنت الأشياء (`IoT`) |

ويُلخّص الجدول الثاني مقايضة مستويات `MQTT QoS`:

| المستوى | ضمان التسليم | حزم الإقرار | الكلفة والتوصية |
| --- | --- | --- | --- |
| **`QoS 0`** | مرة واحدة على الأكثر | لا يوجد | أدنى كمون؛ مثالي لقياسات دورية متكررة |
| **`QoS 1`** | مرة واحدة على الأقل | `PUBACK` | متوازن؛ يُدمج مع مفتاح عدم تكرار في المستهلك |
| **`QoS 2`** | مرة واحدة بالضبط | `PUBREC` ← `PUBREL` ← `PUBCOMP` | أعلى كلفة؛ للأوامر الحرجة فقط |

---

## مثال عملي

قبل تمرير استدعاء `gRPC` من بوابة الحافة إلى خدمة خلفية، كيف تحسب الميزانية الزمنية المتبقية في المظروف حتى لا تباشر الخدمة الخلفية عملًا انتهى وقته بالفعل؟

الأمر أشبه بسباق التتابع: إذا استغرق العدّاء الأول `800` ملّي ثانية من أصل `1000`، فلا يملك العدّاء الثاني سوى `200` ملّي ثانية فقط. لكن في الشبكات الموزّعة تُمرّر هذه الميزانية المتبقية كمدة نسبية (`grpc-timeout`) لا كساعة جدارية مشتركة، لأن ساعات الخوادم قد تنحرف عن بعضها ببضعة أجزاء من الثانية:

```rust
fn remaining_deadline(deadline_ms: u64, now_ms: u64) -> Option<u64> {
    deadline_ms.checked_sub(now_ms).filter(|&rem| rem > 0)
}
let ok = remaining_deadline(5_000, 4_200);
let late = remaining_deadline(5_000, 5_000);
println!("ok={ok:?} late={late:?}");
// ok=Some(800) late=None
```

**لماذا نستخدم `checked_sub` ونشترط `rem > 0` قبل تمرير الموعد النهائي؟**
يمنع `checked_sub` الطفح السفلي (`Underflow`) عند تجاوز الموعد النهائي، ويوقف شرط `rem > 0` الطلب فور نفاد الميزانية (`None`) بدل إهدار موارد الخادم الخلفي؛ أمّا عند بقاء ميزانية موجبة (`Some(800)`) فتُمرَّر كمدة نسبية في `grpc-timeout`.

### خطأ قريب

إعادة محاولة طلب `RPC` مُغيِّر للحالة (مثل إنشاء دفعة مالية) دون مفتاح عدم تكرار عند انقطاع الاتصال يسبب تنفيذ العملية مرتين:

```rust
// ❌ [runtime] إعادة المحاولة بلا مفتاح عدم تكرار تضاعف الأثر الجانبي عند الفشل الجزئي
fn can_retry_buggy(transient_err: bool, _idempotency_key: Option<&str>) -> bool {
    transient_err
}
let retried_payment = can_retry_buggy(true, None);
assert!(!retried_payment, "لا يجوز إعادة محاولة عملية دفع دون مفتاح عدم تكرار!");
```

**لماذا فشل هذا الكود؟**
اكتفت الدالة بفحص كون الخطأ عابرًا (`transient_err`) وتجاهلت غياب `_idempotency_key` (`None`). في حالة الفشل الجزئي قد يكون الخادم قد خصم المبلغ بالفعل قبل انقطاع الرد، فتؤدي إعادة المحاولة بلا مفتاح عدم تكرار إلى خصم مزدوج؛ لذا يجب رفض إعادة المحاولة لأي عملية مغيّرة للحالة ما لم يتوفّر مفتاح عدم تكرار صالح.

---

## لماذا يعمل هكذا ومتى يتوقف؟

يمنحك `gRPC` أداءً عاليًا وعقودًا صارمة للخدمات الداخلية، ويمنحك `MQTT` كفاءة فائقة لأجهزة الحافة والشبكات المتقطعة؛ لكن كليهما يتوقف عن الأمان إذا أُهمل التشفير عبر `TLS` أو تُركت **قوائم التحكم بالوصول (`ACL`)** مفتوحة أو غابت المواعيد النهائية فتراكمت الطلبات المعلّقة.

## خطأ شائع

استخدام `QoS 2` في `MQTT` لكل رسالة قياس دورية (`Telemetry`)؛ لأن المصافحة الرباعية تضاعف زمن الاستجابة وحمل الذاكرة على الوسيط، بينما تكفي `QoS 0` أو `QoS 1` مع مفتاح عدم تكرار لمعظم قراءات المستشعرات.

## توقّع النتيجة

يفرض وسيط `MQTT` سياسة **قائمة التحكم بالوصول للموضوعات (`Topic ACL`)** تميّز بين جهاز حافة (`Device`) ومشرف مراقبة (`OpsMonitor`): لا يُسمح للجهاز بالنشر أو تسجيل رسالة **الوصية الأخيرة (`LWT`)** إلا داخل مساحته المعزولة بفواصل `/` صريحة (`tenants/{tenant}/devices/{id}/...`)، كما تُحصر قراءة موضوعات النظام (`$SYS/...`) بدور `OpsMonitor` فقط حتى لو طلبها الجهاز بالاسم الصريح. ماذا تطبع الشيفرة التالية، ولماذا؟

```rust
#[derive(Clone, Copy)]
enum MqttRole<'a> {
    Device { tenant: &'a str, device_id: &'a str },
    OpsMonitor,
}

#[derive(Clone, Copy)]
enum MqttAction {
    PublishOrLwt,
    Subscribe,
}

fn acl_permits(role: MqttRole<'_>, action: MqttAction, topic: &str) -> bool {
    if topic.starts_with("$SYS/") {
        return matches!((role, action), (MqttRole::OpsMonitor, MqttAction::Subscribe));
    }
    match role {
        MqttRole::OpsMonitor => matches!(action, MqttAction::Subscribe),
        MqttRole::Device { tenant, device_id } => topic
            .strip_prefix("tenants/")
            .and_then(|after_tenants| after_tenants.strip_prefix(tenant))
            .and_then(|after_tenant| after_tenant.strip_prefix("/devices/"))
            .and_then(|after_devices| after_devices.strip_prefix(device_id))
            .is_some_and(|tail| tail.starts_with('/')),
    }
}

let sensor = MqttRole::Device { tenant: "acme", device_id: "dev-1" };
let own_lwt = acl_permits(sensor, MqttAction::PublishOrLwt, "tenants/acme/devices/dev-1/status");
let prefix_spoof = acl_permits(
    sensor,
    MqttAction::PublishOrLwt,
    "tenants/acme/devices/dev-10/status",
);
let device_sys = acl_permits(sensor, MqttAction::Subscribe, "$SYS/broker/clients/connected");
let ops_sys = acl_permits(
    MqttRole::OpsMonitor,
    MqttAction::Subscribe,
    "$SYS/broker/clients/connected",
);

println!(
    "own_lwt={own_lwt} prefix_spoof={prefix_spoof} device_sys={device_sys} ops_sys={ops_sys}"
);
```

<details>
<summary>اضغط لعرض التفسير</summary>

تطبع `own_lwt=true prefix_spoof=false device_sys=false ops_sys=true`:
- `own_lwt=true` لأن الجهاز `dev-1` التابع للمستأجر `acme` ينشر رسالة `LWT` داخل مساحته المعزولة `tenants/acme/devices/dev-1/status`؛ وتُخضع رسائل `LWT` و`Retained` لسياسة النشر نفسها دون استثناء.
- `prefix_spoof=false` لأن اشتراط الفاصل الصريح `tail.starts_with('/')` بعد `device_id` يصدّ محاولة اختراق حدود البادئة من `dev-1` نحو `dev-10`.
- `device_sys=false` و`ops_sys=true` لأن عزل البدائل في مواصفة `MQTT 5.0` لا يكفي وحده لحماية إحصاءات الوسيط؛ إذ يمنع `Topic ACL` أي جهاز عادي من الاشتراك في `$SYS/...` حتى بالاسم الصريح ويقصره على `OpsMonitor` فقط (مع منعه من النشر عليها).

</details>

## تحدي

أكمل الدوال الثلاث في [`exercises/ex-20-network-edge/src/rpc_mqtt.rs`](../exercises/ex-20-network-edge/src/rpc_mqtt.rs) لصدّ `XXE` في `XML-RPC` وفكّ `Protobuf VarInt` ومطابقة موضوعات `MQTT` مع حماية `$SYS/`.

بعد اجتياز الاختبارات، قارن حلك بالتنفيذ المرجعي الكامل في [`examples/level-20-network-edge/src/rpc_mqtt.rs`](../examples/level-20-network-edge/src/rpc_mqtt.rs) الذي يعرّف أنواع السلك والحقول `ProtoWireType` و`ProtoField`، ورموز الحالة `GrpcStatus`، وقواعد الوصول ومستويات ومراحل التسليم `MqttAclRule` و`MqttQos` و`MqttQosStage`.

---

## ملحق التحصين الإنتاجي: أمان `RPC` و`gRPC` و`MQTT`

- **تعطيل `DTD` في `XML-RPC`:** ارفض أي `<!DOCTYPE` أو `<!ENTITY` وقيّد حجم الرسالة وعمق التداخل قبل التحليل؛ وفضّل ترحيل الخدمات القديمة إلى `gRPC` أو `JSON` المقيّد.
- **المواعيد النهائية في `gRPC`:** افرض `grpc-timeout` افتراضيًا عند الحافة، وانشره للخدمات الخلفية، ولا تُعِد المحاولة إلا للطلبات المعلّمة بمفتاح عدم تكرار.
- **عزل `MQTT`:** شغّل الوسيط فوق `TLS 1.3` (المنفذ `8883`) مع مصادقة لكل جهاز وقواعد `Topic ACL` مقيّدة ببادئة الجهاز، وامنع الاشتراك العام في `$SYS/#`.
- **تقييد `QoS` والاحتفاظ:** حدّد سقفًا للرسائل قيد العبور (`Inflight`) وحجم الحمولة لحماية الوسيط من استنزاف الذاكرة.

**المصادر:** [Protobuf Binary Encoding](https://protobuf.dev/programming-guides/encoding/)، [gRPC Core Concepts](https://grpc.io/docs/what-is-grpc/core-concepts/)، [MQTT v5.0 OASIS Standard](https://docs.oasis-open.org/mqtt/mqtt/v5.0/mqtt-v5.0.html)، [RFC 9113 (HTTP/2)](https://datatracker.ietf.org/doc/html/rfc9113) | **السابق:** [20.6 الجدار الناري، جدار تطبيقات الويب، والثقة الصفرية](06-zero-trust-firewall-waf-and-gateway.md) | **التالي:** [20.8 بدائيات السحابة والحافة: الطوابير وسير العمل الدائم وتخزين الكائنات (`Queues`، `Workflows`، و`S3`)](08-cloud-edge-queues-workflows-and-s3.md) | **الدليل:** [دليل المستوى](./README.md)
