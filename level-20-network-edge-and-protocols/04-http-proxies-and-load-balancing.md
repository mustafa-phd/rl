# 20.4 بروتوكولات الويب والوسيط العكسي وموازن الأحمال (`HTTP/1.1`، `HTTP/2`، `HTTP/3`، `Reverse Proxy`، و`Load Balancer`)

فوق طبقة النقل تعيش طبقة التطبيق التي يتعامل معها المستخدم يوميًا: تطوّر **بروتوكول نقل النص الفائق (`HTTP`)** من تأطير نصي بسيط (`HTTP/1.1`) إلى إطارات ثنائية متعددة التدفقات (`HTTP/2`) ثم فوق بروتوكول النقل السريع المشفّر (`QUIC` / `HTTP/3`)، وأمام خوادمك يقف **الوسيط العكسي (`Reverse Proxy`)** و**موازن الأحمال (`Load Balancer`)** لتطهير الترويسات وتوزيع الحمل وعزل العقد المتعثرة.

**خريطة الدرس:** خادم HTTP/1.1 محلي يرفض `Content-Length` المشوّه وفق RFC 9110 ← بروتوكول `HTTP/1.1` وتهريب `CL.TE / TE.CL` ← `HTTP/2` (`HPACK` وصدّ Rapid Reset) و`HTTP/3` فوق `QUIC` (`QPACK`) ← الوسيط العكسي وتحصين ترويسات القفزة الواحدة (Hop-by-Hop) وحدود `Forwarded` ← موازنة الطبقة الرابعة (`L4/DSR`) مقابل الطبقة السابعة وخوارزمية `P2C` والتجزئة المتسقة ← الفحوص الصحية والتصريف الهادئ ← ملحق التحصين الإنتاجي (وحارس `Rapid Reset`).

## البوابة الأولى: خادم `HTTP/1.1` يفرض قاعدة `1*DIGIT` على `Content-Length` (`RFC 9110`)

تبدأ ثغرات **تهريب الطلبات (`HTTP Request Smuggling`)** أحيانًا من تفصيل صغير في تحليل الأرقام: تقبل دالة `str::parse::<u64>()` إشارة الجمع `+` مثل `"+42"` رغم أن معيار `RFC 9110` §8.6 يحصر `Content-Length` في أرقام **ترميز المحارف الأساسي (`ASCII`)** العشرية فقط (`1*DIGIT`).

تخيّل آلة فرز طرود تقرأ الوزن المطبوع على الملصق: إذا كتب أحدهم `"+42"` فقد تفهمه البوابة الأولى كـ `42` بينما تتجاهله البوابة الثانية فتختلط حدود الطرود. لذلك يرفض خادم `HTTP/1.1` الصارم الطلب فورًا برمز `400 Bad Request` عندما يحتوي `Content-Length` على أي محرف غير الأرقام العشرية (`0..=9`).

في البرنامج التالي نشغّل خادم `HTTP/1.1` محليًا فوق `TcpListener` على `127.0.0.1:0`: يرسل العميل طلب `POST` خامًا يحمل الترويسة `Content-Length: +42`، فيفحص الخادم القيمة وفق قاعدة `1*DIGIT` ويعيد استجابة `HTTP/1.1 400 Bad Request` مع جسم يوضّح نتيجة التحليل:

```rust
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

fn parse_strict_content_length(raw_length: &str) -> Option<u64> {
    let valid_digits =
        !raw_length.is_empty() && raw_length.bytes().all(|byte| byte.is_ascii_digit());
    valid_digits.then(|| raw_length.parse::<u64>().ok()).flatten()
}

fn main() -> io::Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let proxy_addr = listener.local_addr()?;

    let proxy_handle = thread::spawn(move || -> io::Result<()> {
        let (mut stream, _) = listener.accept()?;
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut raw_length = String::new();
        loop {
            let mut header_line = String::new();
            if reader.read_line(&mut header_line)? == 0 || header_line == "\r\n" {
                break;
            }
            if let Some(value) = header_line.strip_prefix("Content-Length:") {
                raw_length = value.trim().to_string();
            }
        }
        let parsed_length = parse_strict_content_length(&raw_length);
        let status = if parsed_length.is_some() { "200 OK" } else { "400 Bad Request" };
        let body = format!("raw={raw_length:?} parsed={parsed_length:?}");
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )?;
        Ok(())
    });

    let mut client = TcpStream::connect(proxy_addr)?;
    client.write_all(b"POST /ingest HTTP/1.1\r\nHost: edge.local\r\nContent-Length: +42\r\n\r\n")?;
    let mut raw_response = String::new();
    client.read_to_string(&mut raw_response)?;
    let (_, response_body) = raw_response.split_once("\r\n\r\n").unwrap_or(("", ""));
    println!("{response_body}");
    // raw="+42" parsed=None

    proxy_handle
        .join()
        .map_err(|_| io::Error::other("http proxy thread panicked"))??;
    Ok(())
}
```

**لماذا نغلق تباين المحلّلات عند أول طبقة استقبال؟**
يقرأ الخادم ترويسات `HTTP/1.1` مباشرةً من السلك ويطبّق `is_ascii_digit()` قبل استدعاء `parse::<u64>()`; فيرفض `"+42"` برمز `400 Bad Request` ويمنع تمرير ترويسة ملتبسة إلى الخادم الخلفي قد تفتح باب تهريب الطلبات.

---

## 1. `HTTP/1.1`: التأطير النصي، `Keep-Alive`، وتهريب `CL.TE`/`TE.CL`

في `HTTP/1.1` فوق بروتوكول التحكم في النقل (`TCP`) مع **إبقاء الاتصال مفتوحًا (`Keep-Alive`)**، كيف يمنع المحلّل هجمات **تهريب الطلبات (`CL.TE` — حيث يعتمد الوسيط على `Content-Length` وتعتمد الخلفية على `Transfer-Encoding` — و`TE.CL` — حيث يحدث العكس)** عندما يحمل طلب واحد الترويستين معًا أو يكرّر `Content-Length` بقيمتين مختلفتين؟

يشبه ذلك طابور محاسبة واحدًا يحمل فيه زبون طردًا عليه ملصقان متناقضان للوزن؛ فيحسب الكاشير الأول الطرد وفق الملصق العلوي ويحسب الثاني وفق السفلي، فتختلط بضاعة زبونين.

لحسم هذا الالتباس، يأمر معيار `RFC 9112` §6.3 برفض أي طلب يجمع بين الترويستين أو يحمل قيم `Content-Length` غير رقمية أو متناقضة فورًا برمز `400 Bad Request` وإغلاق الاتصال بدل التخمين، كما يحصر `RFC 9110` §5.6.3 **المسافات الاختيارية (`OWS`)** حول قيم الترويسات في المسافة العادية (`SP`) وعلامة الجدولة (`HTAB`) فقط دون مسافات التحكم مثل `\x0B`:

```rust
fn trim_http_ows(raw_header_value: &str) -> &str {
    // RFC 9110 §5.6.3: المسافات الاختيارية (OWS) هي SP وHTAB فقط
    raw_header_value.trim_matches([' ', '\t'])
}

let clean_ows = trim_http_ows(" 42\t");
let vtab_left_intact = trim_http_ows("\x0B42");
let vtab_is_digits = vtab_left_intact.bytes().all(|byte| byte.is_ascii_digit());
println!("clean={clean_ows:?} vtab_digits={vtab_is_digits}");
// clean="42" vtab_digits=false
```

**لماذا نستخدم `trim_matches([' ', '\t'])` بدل `trim()`؟**
دالة `str::trim()` تزيل كل مسافات Unicode بما فيها الجدولة العمودية (`\x0B`) و`\r` و`\n`، ما قد يجعل الوسيط يقبل ترويسة مشوّهة يرفضها الخادم الخلفي؛ أما `trim_http_ows` فتُبقي `\x0B` ظاهرًا فيُرفض فورًا بفحص `is_ascii_digit()`.

ويعيد التنفيذ المرجعي في [`examples/level-20-network-edge/src/http_edge.rs`](../examples/level-20-network-edge/src/http_edge.rs) أخطاء `HttpEdgeError` من نوع `Copy` بصفر تخصيص على مسار الرفض.

> **حدود التغطية والربط المتبادل:** يركّز هذا الدرس على تأطير بروتوكولات `HTTP/1.1`–`HTTP/3` وتطهير الترويسات عند الحافة؛ أما التشريح الهجومي الكامل لسلاسل تهريب الطلبات (`CL.TE`/`TE.CL`/`H2.CL`) وتزوير الطلبات من جهة الخادم (`SSRF`) فيمتلكه [الدرس 6.5: هجمات البروتوكولات وتهريب الطلبات و`SSRF`](../level-06-web-and-application-security/05-protocol-ssrf-and-request-smuggling.md).

---

## 2. `HTTP/2`: الإطارات الثنائية، ضغط `HPACK`، وصدّ هجوم `Rapid Reset`

حلّ `HTTP/2` حجب التطبيق في `HTTP/1.1` بتقسيم الاتصال إلى إطارات ثنائية متداخلة على تدفقات متزامنة مع **ضغط الترويسات (`HPACK`)**، لكنه بقي عرضة لهجوم **إعادة التعيين السريع (`Rapid Reset`)** حيث يفتح المهاجم تدفقًا ثم يلغيه فورًا بإطار إعادة تعيين التدفق (`RST_STREAM`) ليتحايل على سقف التدفقات المتزامنة ويُنهك الخادم بالمعالجة المتكررة.

تخيّل شخصًا يطلب وجبة ثم يلغيها في الثانية نفسها مئة ألف مرة: عدد الطاولات المشغولة يبقى صفرًا، لكن المطبخ ينهار من ضغط التحضير والإلغاء. ولهذا لا يكفي تقييد عدد التدفقات المفتوحة في اللحظة الواحدة (`MAX_CONCURRENT_STREAMS`)، بل يجب أيضًا فرض سقف زمني لإطارات `RST_STREAM` داخل نافذة متجددة؛ وفور تجاوز السقف يُغلق الخادم الاتصال بإطار **`GOAWAY`** مع رمز `ENHANCE_YOUR_CALM`:

```rust
fn exceeds_rapid_reset_budget(resets_in_window: u32, max_resets: u32) -> bool {
    resets_in_window > max_resets
}

let normal_cancel = exceeds_rapid_reset_budget(3, 10);
let flood_cancel = exceeds_rapid_reset_budget(11, 10);
println!("normal_goaway={normal_cancel} flood_goaway={flood_cancel}");
// normal_goaway=false flood_goaway=true
```

**لماذا نراقب معدل إطارات `RST_STREAM` إلى جانب سقف التدفقات المتزامنة؟**
الإلغاء العرضي من متصفح عادي (`normal_cancel`) يظل داخل الميزانية المسموحة دون قطع الجلسة، أما تجاوز سقف الإلغاءات داخل النافذة الزمنية (`flood_cancel`) فيُطلق `GOAWAY` فورًا قبل استنزاف وحدة المعالجة.

ولرؤية التنفيذ الإنتاجي الكامل الذي يمنع استنساخ الميزانية (`!Clone`) وتسرّب فتحات التدفق عبر تخصيص الموارد المرتبط بعمر الكائن (`RAII` و`Drop`) وتراجع الساعة (`MonotonicWatermark`)، راجع القسم الاختياري `ConnResetGuard` في **ملحق التحصين الإنتاجي** آخر الدرس.

كما يمكنك مراجعة التنفيذ المرجعي الكامل في [`examples/level-20-network-edge/src/http_edge/h2_reset.rs`](../examples/level-20-network-edge/src/http_edge/h2_reset.rs).

---

## 3. `HTTP/3` فوق `QUIC` وضغط الترويسات `QPACK`

رغم تعدد التدفقات في `HTTP/2`، فإن تشغيله فوق `TCP` يجعله يرث حجب رأس الطابور عند فقدان أي حزمة واحدة في طبقة النقل، كما يعتمد جدول `HPACK` الديناميكي على ترتيب وصول صارم.

يعمل `HTTP/2` كقطار سريع بعربات متعددة لكنه يسير على سكة واحدة، بينما يشبه `HTTP/3` حافلات مستقلة على طريق متعدد الحارات تحمل كل منها نسخة متزامنة من قاموس الاختصارات. فعليًا يعمل `HTTP/3` (`RFC 9114`) فوق `QUIC` ويستبدل `HPACK` بـ **ضغط ترويسات `HTTP/3` (`QPACK`)** الذي يتعامل مع وصول التدفقات بغير ترتيب دون تعطيل تدفق بسبب فقدان حزمة في تدفق آخر:

```rust
fn ready_h3_streams(stream_states: &[(u64, bool, bool)]) -> usize {
    // كل عنصر: (معرّف التدفق، هل ينتظر إعادة إرسال؟، هل ترويسات QPACK جاهزة؟)
    stream_states
        .iter()
        .filter(|(_, waiting_retransmit, qpack_ready)| !*waiting_retransmit && *qpack_ready)
        .count()
}

let streams = [(0, true, true), (4, false, true), (8, false, false)];
println!("h3_ready_streams={}", ready_h3_streams(&streams));
// h3_ready_streams=1
```

**لماذا يعمل `HTTP/3` دون تعليق متبادل؟**
انتظار التدفق `0` لإعادة الإرسال لا يمنع التدفق `4` من التسليم الفوري لأن كل تدفق معزول فوق `QUIC`، بينما يتوقف التدفق `8` مؤقتًا فقط إذا اعتمد على مدخل ديناميكي في `QPACK` لم يصل بعد. ويظل الخادم يدعم `HTTP/2` كمسار تراجع تلقائي للشبكات التي تحجب منفذ **بروتوكول حزم البيانات الخفيف (`UDP`)** `443`.

---

## 4. الوسيط العكسي: تحصين `Hop-by-Hop` وحدود `Forwarded`

في هجوم **إساءة استخدام ترويسات القفزة الواحدة (`Hop-by-Hop Header Abuse`)**، يضع المهاجم اسم ترويسة أمنية داخلية (مثل `X-Forwarded-For` أو `X-Internal-Auth`) داخل ترويسة `Connection:`؛ فإذا جرّد الوسيط العكسي عميًا كل ما يذكره العميل في `Connection:`، حذف ترويسة الحماية بنفسه وفتح باب تجاوز المصادقة.

الوسيط العكسي هنا كحارس بوابة يسجّل هوية الزائر على بطاقة مختومة بنفسه بدل تصديق ورقة كتبها الزائر، ولا يسمح للزائر أبدًا بكتابة ملاحظة تطلب شطب الختم الداخلي. ولتحقيق ذلك عمليًا يتبع الدفاع قاعدتين صارمتين:
1. **جرّد ترويسات القفزة الواحدة القياسية** (`Connection`، `Keep-Alive`، `Proxy-Authenticate`، `Proxy-Authorization`، `TE`، `Trailer`، `Transfer-Encoding`، `Upgrade`) **قبل** حقن أي ترويسات أمنية داخلية.
2. **امنع رموز `Connection` القادمة من عميل غير موثوق من حذف الترويسات المحمية** (`X-Forwarded-For`، `X-Real-IP`، `X-Internal-Auth`)؛ وألغِ أي ترويسات داخلية جاءت من الإنترنت قبل إعادة حقنها بقيم موثوقة.

```rust
fn can_strip_header(header_name: &str) -> bool {
    const PROTECTED: [&str; 3] = ["x-forwarded-for", "x-real-ip", "x-internal-auth"];
    !PROTECTED
        .iter()
        .any(|protected_header| header_name.eq_ignore_ascii_case(protected_header))
}

let attacker_attempt = can_strip_header("X-Internal-Auth");
let standard_hop_header = can_strip_header("Keep-Alive");
println!("strip_auth={attacker_attempt} strip_keep_alive={standard_hop_header}");
// strip_auth=false strip_keep_alive=true
```

**لماذا نحمي الترويسات الأمنية من ترويسة `Connection:`؟**
لأن عميلًا خبيثًا قد يدرج `X-Internal-Auth` داخل `Connection:` لدفع الوسيط إلى حذفها قبل الوصول للخلفية؛ فتمنع `can_strip_header` تجريد الترويسات المحمية وتسمح فقط بتجريد ترويسات القفزة الواحدة الحقيقية مثل `Keep-Alive`، مع حصر الثقة بترويسة `X-Forwarded-For` على شبكات **التوجيه بين النطاقات بلا فئات (`CIDR`)** الموثوقة.

وينفّذ [`ReverseProxySanitizer`](../examples/level-20-network-edge/src/http_edge.rs) هذا التجريد وفحص الشبكات الموثوقة قبل إعادة حقن الترويسات.

---

## 5. موازن الأحمال: الطبقة الرابعة (`L4`/`DSR`) مقابل الطبقة السابعة (`L7`)

عند تصميم بوابة استقبال عالية السعة، يظهر قرار معماري متكرر: هل يجب أن يفتح موازن الأحمال **أمان طبقة النقل (`TLS`)** ويقرأ كل طلب `HTTP`، أم يكتفي بتوجيه الحزم على مستوى `TCP`/`UDP` بسرعة خط الشبكة؟

يوزّع **موازن الطبقة الرابعة (`L4`)** الشاحنات عند البوابة وفق رقم الشاحنة دون فتحها (ويمكن للخادم الردّ مباشرةً على العميل في وضع **العودة المباشرة للخادم — `DSR`**)، بينما يفتح **موازن الطبقة السابعة (`L7`)** الشاحنة ليقرأ المسار والترويسات قبل التوجيه.

هذا الفصل يكشف المقايضة الحقيقية: يمنحك `L4` سعة هائلة وكمونًا أدنى، لكنه لا يستطيع التوجيه حسب المسار (`/api` مقابل `/static`) ولا صدّ تهريب `HTTP`؛ لذا تجمع البنى الكبيرة بين طبقة `L4` خارجية تليها طبقة `L7` ذكية:

```rust
fn route_l4_bucket(src_port: u16, backends: usize) -> usize {
    usize::from(src_port) % backends
}

fn route_l7_pool(path: &str) -> &'static str {
    if path.starts_with("/api/") { "api-pool" } else { "static-pool" }
}

println!("l4_node={} l7_pool={}", route_l4_bucket(51_420, 4), route_l7_pool("/api/v1/orders"));
// l4_node=0 l7_pool=api-pool
```

**لماذا تجمع الحواف العالمية بين الطبقتين؟**
يوجّه `L4` الحزمة بسرعة خط الشبكة بالاعتماد على رباعية الاتصال فقط (ويزيل وضع `DSR` عنق زجاجة حركة العودة الضخمة مثل بث الفيديو)، بينما يقرأ `L7` المسار والترويسات للتوجيه الذكي نحو التجمّع المناسب (`/api/` إلى `api-pool`) وصدّ تهريب `HTTP`.

---

## 6. خوارزميات التوزيع: قوة خيارين (`P2C`) والتجزئة المتسقة

التوزيع الدوري (`Round-Robin`) يرسل طلبات بالتساوي حتى لخادم متباطئ، بينما يستهلك مسح جميع الخوادم لمعرفة الأخفّ حملًا زمنًا وتنسيقًا مكلفًا.

هنا يتقدم أسلوبان متكاملان: يعمل **قوة خيارين (`Power of Two Choices — P2C`)** كاختيارك أقصر طابور بين طابورين عشوائيين فقط بدل مسح المتجر كله، بينما تعمل **التجزئة المتسقة (`Consistent Hashing`)** كحلقة مرقّمة تُبقي كل مفتاح على الخادم نفسه تقريبًا حتى عند خروج عقدة.

غير أن لكل منهما مجاله؛ فيتفوق `P2C` للخدمات عديمة الحالة بتخفيض ذروة الأحمال أسيًا بزمن `O(1)`، بينما تُعدّ التجزئة المتسقة (`Maglev` / `Rendezvous`) ضرورية عندما تريد رفع نسبة إصابة الذاكرة المؤقتة المحلية على الخوادم الخلفية:

```rust
struct BackendCandidate<'a> {
    name: &'a str,
    inflight: u32,
}

let candidates = [
    BackendCandidate { name: "app-1", inflight: 45 },
    BackendCandidate { name: "app-2", inflight: 4 },
    BackendCandidate { name: "app-3", inflight: 19 },
];
let first = &candidates[0];
let second = &candidates[1];
let chosen = if first.inflight <= second.inflight { first.name } else { second.name };
println!("p2c_chosen={chosen}");
// p2c_chosen=app-2
```

**لماذا يكفي فحص مرشّحَين فقط في `P2C`؟**
مقارنة الحمل الجاري (`inflight`) لمرشحين سليمين فقط تُجنّب العقدة المثقلة (`app-1` بحمل `45`) وتختار الأخف (`app-2` بحمل `4`) بزمن ثابت `O(1)` دون مسح الأسطول كله؛ وفي [`L7LoadBalancer`](../examples/level-20-network-edge/src/http_edge.rs) تبقى حقول `BackendNode` خاصةً فلا تُعدَّل صحة العقدة إلا عبر دوال الموازن المتحقق منها.

**لماذا نفرض سقوف سعة بفشل مغلق على حلقة التجزئة المتسقة قبل التخصيص؟**
في حلقة التجزئة المتسقة يبلغ إجمالي نقاط الحلقة `backends.len() * virtual_nodes`؛ وإذا وصلت قائمة خوادم ضخمة أو قيمة كبيرة لـ `virtual_nodes` من تهيئة غير موثوقة، فإن إدراجها في `BTreeMap` دون سقف يسبّب استنزافًا فوريًا للذاكرة والمعالج.

لذلك يفرض [`L7LoadBalancer`](../examples/level-20-network-edge/src/http_edge.rs) ثلاثة سقوف صريحة هي `MAX_BACKENDS` و`MAX_VIRTUAL_NODES` و`MAX_RING_ENTRIES`. يتحقق الباني القابل للفشل `L7LoadBalancer::try_new` منها قبل أي تخصيص ويعيد خطأً نوعيًا (`TooManyBackends` أو `VirtualNodesLimitExceeded` أو `RingEntriesLimitExceeded`)، بينما يقيّد `L7LoadBalancer::new` المدخلات ضمن السقوف نفسها.

> **حدود التغطية والربط المتبادل:** للتوسّع في مقايضات الأسطول (**المتوسط المتحرك الأسيّ للذروة (`Peak-EWMA`)** الذي يقدّر كلفة الخادم بضرب ذروة زمن استجابته في الطلبات الجارية، والتجزئة المتسقة ذات الأحمال المقيَّدة `Bounded Loads`، والتزامن التكيّفي) راجع [الدرس 6 في مختبر الحكم الهندسي: موازنة الأحمال وإدارة حركة المرور](../principal-judgment/06-load-balancing-and-traffic-management.md).

---

## 7. الفحوص الصحية، طرد الشواذ، والتصريف الهادئ

قد يستجيب خادم خلفي لفحص `/health` بـ `200 OK` بينما بدأ يعيد `500` لطلبات المستخدمين الحقيقية، أو قد تحتاج إلى إخراجه للصيانة دون قطع الطلبات الجارية.

تتكامل هنا ثلاث آليات: **الفحص الصحي النشط** كطبيب يسألك «هل أنت بخير؟»، و**طرد الشواذ (`Outlier Ejection`)** كمراقب يلاحظ تعثّرك المتكرر فيريحك مؤقتًا، و**التصريف الهادئ (`Graceful Draining`)** كإغلاق باب المتجر أمام زبائن جدد مع إتمام خدمة الموجودين بالداخل.

ومع ذلك يجب فرض سقف لعدد العقد المطرودة (مثل عدم طرد أكثر من `50%` من الأسطول) حتى لا ينهار النظام كله عند موجة أخطاء عابرة، كما يرتبط التصريف بإشارة الإنهاء **`SIGTERM`** مع إرسال `Connection: close` أو `GOAWAY`:

```rust
let consecutive_5xx = 5u32;
let eject_threshold = 5u32;
let ejected = consecutive_5xx >= eject_threshold;
println!("outlier_ejected={ejected}");
// outlier_ejected=true
```

**لماذا يكمّل الفحص السلبي الفحص الصحي النشط؟**
قد ينجح مسار `/health` بينما تفشل الطلبات الحقيقية برموز `5xx`؛ فيرصد عدّاد `consecutive_5xx` الأخطاء المتتالية أثناء الحركة الفعلية ويطرد الخادم مؤقتًا (`outlier_ejected=true`) فور بلوغ `eject_threshold` لحماية المستخدمين حتى تنتهي فترة التهدئة.

---

## مثال عملي

عندما تجتمع إشارات فحص الصحة وحالة التصريف الهادئ (`Draining`) وسقف الأخطاء المتتالية، كيف تقرّر بوابة موازن `L7` أهلية خادم خلفي لاستقبال طلب جديد؟

تعمل البوابة كمراقب برج مطار لا يأذن لطائرة بالهبوط على مدرج إلا إذا كان المدرج مفتوحًا، وخاليًا من الصيانة، ولم تُسجَّل عليه أعطال متتالية. في الموازنات الإنتاجية تُحفظ هذه الحالات مع طوابع زمنية لانتهاء فترة الطرد وتُحدَّث ذريًا عبر خيوط متعددة، بينما نركّز هنا على قاعدة القبول الصافية التي تحكم القرار:

```rust
fn accepts_new_traffic(healthy: bool, draining: bool, err_streak: u32) -> bool {
    healthy && !draining && err_streak < 5
}

let ready = accepts_new_traffic(true, false, 1);
let maint = accepts_new_traffic(true, true, 0);
let bad = accepts_new_traffic(true, false, 5);
println!("ready={ready} maint={maint} bad={bad}");
// ready=true maint=false bad=false
```

**لماذا تُجمع شروط الأهلية الثلاثة بعامل `&&` الصارم؟**
إغلاق المسار على الفشل (`Fail-Closed`) يضمن إيقاف الطلبات الجديدة فور تفعيل التصريف الهادئ (`maint`) مع السماح للطلبات الجارية بالاكتمال، وعزل أي عقدة بلغت 5 أخطاء متتالية (`bad`) تلقائيًا قبل أن تفسد تجربة بقية المستخدمين.

### خطأ قريب

الثقة بترويسة `X-Forwarded-For` من عميل إنترنت مباشر تسمح له بانتحال عنوان محلي (`127.0.0.1`) لتجاوز قيود الوصول:

```rust
// ❌ [runtime] قبول X-Forwarded-For من نظير غير موثوق يسمح بانتحال عنوان IP
fn client_ip_buggy<'a>(_peer: &'a str, xff: &'a str, _trusted: bool) -> &'a str {
    xff.split(',').next().unwrap_or("").trim()
}
let resolved = client_ip_buggy("203.0.113.9", "127.0.0.1", false);
assert_eq!(resolved, "203.0.113.9", "انتحال X-Forwarded-For من عميل غير موثوق!");
```

**لماذا فشل هذا الكود؟**
تجاهلت الدالة علم `_trusted` وقرأت القيمة المزوّرة `127.0.0.1` التي حقنها العميل مباشرةً في `X-Forwarded-For` بدل الاعتماد على عنوان النظير المتصل فعليًا (`203.0.113.9`). لا يجوز قبول `X-Forwarded-For` إلا عندما يأتي الاتصال من وسيط عكسي يقع ضمن قائمة عناوين **التوجيه بين النطاقات بلا فئات (`CIDR`)** الموثوقة، مع قراءة السلسلة من اليمين إلى اليسار وتجاوز قفزات الوسطاء الموثوقين فقط.

---

## لماذا يعمل هكذا ومتى يتوقف؟

يغلق الفحص الصارم لتأطير `HTTP/1.1` وتحصين `Hop-by-Hop` وموازن `P2C` معظم هجمات الحافة وتفاوت الأحمال، لكنه وحده لا يحمي حركة البيانات من التنصت أو التعديل على الشبكة أو يربط الشبكات الخاصة بأمان؛ وهنا يأتي دور `TLS 1.3` والتشفير ما بعد الكمّي والأنفاق في الدرس التالي.

## خطأ شائع

قراءة ترويسة `X-Forwarded-For` على طبقة التطبيق بأخذ **أول** عنوان من اليسار (`split(',').next()`)؛ فالمهاجم يستطيع حقن أي عنوان مزوّر في أقصى اليسار، بينما يُستخرج عنوان العميل الحقيقي بقراءة السلسلة من اليمين إلى اليسار وتجاوز عناوين الوسطاء الموثوقين فقط.

## توقّع النتيجة

يستخدم موازن `L7` تقدير كلفة **المتوسط المتحرك الأسيّ للذروة (`Peak-EWMA`)** للمفاضلة بين مرشّحَين سليمَين عبر ضرب ذروة زمن الاستجابة (`peak_ewma_ms`) في `(inflight + 1)`، مع فرض سقف طرد شواذ (`max_eject_percent = 50%`) يمنع إخراج أكثر من نصف الأسطول عند موجة أخطاء جماعية. ماذا تطبع الشيفرة التالية، ولماذا؟

```rust
struct EwmaSample<'a> {
    name: &'a str,
    peak_ewma_ms: u64,
    inflight: u64,
}

fn ewma_load_cost(sample: &EwmaSample<'_>) -> u64 {
    sample.peak_ewma_ms.saturating_mul(sample.inflight.saturating_add(1))
}

fn can_eject_another(fleet_size: usize, already_ejected: usize) -> bool {
    already_ejected.saturating_add(1).saturating_mul(2) <= fleet_size
}

let slow_backend = EwmaSample { name: "app-slow", peak_ewma_ms: 120, inflight: 2 };
let fast_backend = EwmaSample { name: "app-fast", peak_ewma_ms: 20, inflight: 5 };
let winner = if ewma_load_cost(&slow_backend) <= ewma_load_cost(&fast_backend) {
    slow_backend.name
} else {
    fast_backend.name
};
let eject_third_of_five = can_eject_another(5, 2);
let eject_second_of_five = can_eject_another(5, 1);

println!(
    "winner={winner} eject_second={eject_second_of_five} eject_third={eject_third_of_five}"
);
```

<details>
<summary>اضغط لعرض التفسير</summary>

تطبع `winner=app-fast eject_second=true eject_third=false`:
- رغم أن `app-slow` يحمل طلبَين فقط مقارنة بـ `5` طلبات على `app-fast`، فإن كلفة `Peak-EWMA` على `app-slow` تساوي `120 × (2 + 1) = 360` مقابل `20 × (5 + 1) = 120` على `app-fast`؛ فتتفوّق `app-fast` لأن موازنة عدد الطلبات وحدها تخدع الموازن عندما يكون أحد الخوادم بطيئًا أو متدهورًا (`Gray Failure`).
- في أسطول من `5` عقد يسمح سقف `50%` بطرد عقدتَين كحد أقصى (`2 × 2 = 4 <= 5` ← `eject_second=true`)، لكن محاولة طرد العقدة الثالثة ترفع النسبة إلى `60%` (`3 × 2 = 6 > 5` ← `eject_third=false`) فيوقف الموازن الطرد لحماية الأسطول من انهيار متسلسل.

</details>

## تحدي

أكمل الدوال الثلاث في [`exercises/ex-20-network-edge/src/http_edge.rs`](../exercises/ex-20-network-edge/src/http_edge.rs) للتحقق من تأطير `HTTP/1.1` وتطهير `X-Forwarded-For` واختيار `P2C`.

بعد اجتياز الاختبارات، قارن حلك بالتنفيذ المرجعي الكامل في [`examples/level-20-network-edge/src/http_edge.rs`](../examples/level-20-network-edge/src/http_edge.rs) الذي يعرّف تصنيف تأطير جسم الطلب `Http1BodyFraming` وحالة صحة الخادم الخلفي `BackendState` إلى جانب حراس التدفقات.

---

## ملحق التحصين الإنتاجي: تحصين بوابات `HTTP` والوسيط العكسي

- **رفض التهريب على الحافة:** لا تسمح بأي تحويل متساهل من `HTTP/2` إلى `HTTP/1.1` (`H2.CL`/`H2.TE`)، وافرض `1*DIGIT` على `Content-Length` عند كل قفزة.
- **صدّ `HTTP/2 Rapid Reset`:** حدّد `MAX_CONCURRENT_STREAMS` (مثل `100`–`256`) وطبّق سقفًا لإطارات `RST_STREAM` وإطارات التحكم غير المنتجة، مع إنهاء الاتصال بـ `ENHANCE_YOUR_CALM`.
- **تقييد `Forwarded` و`Hop-by-Hop`:** جرّد ترويسات القفزة الواحدة القياسية قبل حقن الترويسات الأمنية، وامنع رموز `Connection` غير الموثوقة من حذف أي ترويسة محمية، واحتفظ بقائمة نطاقات التوجيه بين النطاقات بلا فئات (`CIDR`) صريحة للوسطاء الموثوقين فقط.
- **توازن وتصريف آمن:** اربط `Graceful Draining` بإشارة `SIGTERM` وأرسل `Connection: close` أو `GOAWAY` لإنهاء الجلسات بهدوء دون أخطاء `502`.

### تحصين إنتاجي (اختياري): حارس `Rapid Reset` بملكية `RAII` ونافذة زمنية رتيبة (`ConnResetGuard`)

عند بناء حارس `HTTP/2 Rapid Reset` للإنتاج (امتدادًا لميكانيكا القسم 2)، تنشأ ثلاثة أخطاء خفية نغلقها في Rust بصفر تخصيص على الكومة. أوّلها حارس اتصال فريد (`!Clone`): يحتفظ `ConnResetGuard` بعدّاد التدفقات النشطة داخل `Cell<u32>`، فيتيح فتح تدفقات متزامنة عبر `&self` دون السماح باستنساخ ميزانية الاتصال ومضاعفتها.

وثانيها تصريح ملكية مرتبط بعمر الكائن (`StreamPermit<'a>`): غير قابل للاستنساخ ويطبّق `Drop` لتحرير الفتحة تلقائيًا عند الخروج الطبيعي أو العودة المبكرة بـ `?` أو الذعر، بينما تستهلكه `reset(self, raw_now_sec)` بالقيمة وتضبط `self.released = true` لمنع الإنقاص المزدوج.

وثالثها نافذة زمنية رتيبة (`MonotonicWatermark`): تُثبّت أي تراجع في ساعة النظام عند أعلى ثانية مرصودة (`last_sec.get().max(raw_now_sec)`) كي لا يستطيع المهاجم تصفير عدّاد `RST_STREAM` قبل انقضاء `window_secs`.

```rust
use std::cell::Cell;
struct ConnResetGuard {
    max_streams: u32,
    active: Cell<u32>,
    max_resets: u32,
    window_secs: u64,
    last_sec: Cell<u64>,
    window_start: Cell<Option<u64>>,
    resets: Cell<u32>,
}
struct StreamPermit<'a> {
    guard: &'a ConnResetGuard,
    released: bool,
}
impl ConnResetGuard {
    fn open(&self) -> Option<StreamPermit<'_>> {
        let cur = self.active.get();
        if cur >= self.max_streams {
            return None;
        }
        self.active.set(cur + 1);
        Some(StreamPermit { guard: self, released: false })
    }
}
impl StreamPermit<'_> {
    fn reset(mut self, raw_now_sec: u64) -> bool {
        self.released = true;
        self.guard.active.set(self.guard.active.get().saturating_sub(1));
        let now = self.guard.last_sec.get().max(raw_now_sec);
        self.guard.last_sec.set(now);
        let start = self.guard.window_start.get();
        if start.is_none_or(|win| now.saturating_sub(win) >= self.guard.window_secs) {
            self.guard.window_start.set(Some(now));
            self.guard.resets.set(0);
        }
        let count = self.guard.resets.get().saturating_add(1);
        self.guard.resets.set(count);
        count > self.guard.max_resets
    }
}
impl Drop for StreamPermit<'_> {
    fn drop(&mut self) {
        if !self.released {
            self.guard.active.set(self.guard.active.get().saturating_sub(1));
        }
    }
}
let guard = ConnResetGuard {
    max_streams: 2, active: Cell::new(0), max_resets: 1, window_secs: 10,
    last_sec: Cell::new(0), window_start: Cell::new(None), resets: Cell::new(0),
};
let first = guard.open().unwrap();
let second = guard.open().unwrap();
drop(first); // يفرّغ Drop الفتحة تلقائيًا
let goaway_1 = second.reset(100);
let goaway_2 = guard.open().unwrap().reset(50); // تراجع الساعة يُثبّت عند 100 ولا يصفّر النافذة
let goaway_next_win = guard.open().unwrap().reset(110); // انقضاء window_secs يفتح نافذة جديدة
println!("active={} g1={goaway_1} g2={goaway_2} next={goaway_next_win}", guard.active.get());
// active=0 g1=false g2=true next=false
```

يعالج التعبير `start.is_none_or(|win| now.saturating_sub(win) >= self.guard.window_secs)` فتح النافذة الأولى (`None`) أو انقضاء النافذة الحالية ليبدأ عدّادًا جديدًا بأمان مع `saturating_add(1)` لمنع فيض العدّاد.

ويطبّق [`Http2ResetGuard`](../examples/level-20-network-edge/src/http_edge/h2_reset.rs) و[`Http2StreamGuard`](../examples/level-20-network-edge/src/http_edge/h2_reset.rs) هذا التصميم الكامل مع [`MonotonicWatermark`](../examples/ttl-store/src/clock.rs) بصفر تخصيص على الكومة في جميع مسارات الفتح والإسقاط وإعادة التعيين.

**المصادر:** [RFC 9110 (HTTP Semantics)](https://datatracker.ietf.org/doc/html/rfc9110)، [RFC 9112 (HTTP/1.1)](https://datatracker.ietf.org/doc/html/rfc9112)، [RFC 9113 (HTTP/2)](https://datatracker.ietf.org/doc/html/rfc9113)، [RFC 9114 (HTTP/3)](https://datatracker.ietf.org/doc/html/rfc9114)، [RFC 7239 (Forwarded)](https://datatracker.ietf.org/doc/html/rfc7239) | **السابق:** [20.3 بروتوكولات النقل الحديثة](03-transport-tcp-udp-and-quic.md) | **التالي:** [20.5 أمان طبقة النقل والتشفير ما بعد الكمّي والأنفاق المشفّرة](05-tls-pqc-and-tunnels.md) | **الدليل:** [دليل المستوى](./README.md)
