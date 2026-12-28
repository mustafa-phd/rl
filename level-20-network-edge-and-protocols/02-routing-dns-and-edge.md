# 20.2 التوجيه العالمي، أسماء النطاقات، وحافة الشبكة (`BGP`/`RPKI`, `Anycast`, `DNS`/`DNSSEC`, `CDN`)

عندما يكتب المستخدم اسم نطاقك في متصفحه، يتفاعل نظامان عالميان مع حافة شبكتك في أجزاء من الثانية: يترجم **نظام أسماء النطاقات (`DNS`)** الاسم إلى عنوان موثّق، ويوجّه **بروتوكول البوابة الحدودية (`BGP`)** حزم المستخدم إلى أقرب **نقطة حضور (`PoP`)** عبر **الإرسال الأقرب (`Anycast`)**، ثم تقرّر عقدة **شبكة توصيل المحتوى (`CDN`)** هل تُجيب فورًا أم تستدعي الأصل.

**خريطة الدرس:** كشف حلقات `BGP` في 7 أسطر ← قرار `BGP` (`Origin` و`MED`) والتحقق بـ `RPKI`/`ROA` ← الإرسال الأقرب `Anycast` وتحديات تعدد المسارات متساوي الكلفة (`ECMP`) ← محلّل `DNS` (`RFC 1035`) وحماية مؤشرات الضغط ← سلسلة ثقة `DNSSEC` ← التخزين المؤقت في `CDN` ← مثال عملي وخطأ قريب ← لماذا يعمل هكذا ومتى يتوقف؟ ← خطأ شائع ← توقّع النتيجة ← تحدي ← ملحق التحصين الإنتاجي.

## البوابة الأولى: كشف حلقات مسار `BGP` (`AS-PATH`)

**المشكلة:** كيف يمنع موجّه `BGP-4` حلقات التوجيه اللانهائية بين الشبكات المستقلة عند استلام إعلان مسار جديد؟

**التشبيه:** الأمر يشبه **شريط أختام جواز السفر**: إذا وصلتك رسالة تحمل ختم بلدك مسبقًا فهذا يعني أنها دارت في حلقة ويجب إسقاطها فورًا.

**أين ينكسر التشبيه:** في `BGP` يُختم كل إعلان برقم **النظام المستقل (`ASN`)** ضمن قائمة **`AS-PATH`**؛ وإسقاط الحلقة ليس سوى الخطوة الأولى قبل تطبيق سياسة اختيار متعددة المراحل.

```rust
fn main() {
    let our_asn = 65_100u32;
    let incoming_path = [64_512u32, 65_100, 64_520];
    let has_loop = incoming_path.contains(&our_asn);
    println!("as_path_loop={has_loop}");
    // as_path_loop=true
}
```

**لماذا يُعدّ فحص `AS-PATH` خط الدفاع الأول في `BGP`؟**
ظهور رقم النظام المستقل المحلي (`our_asn`) داخل `incoming_path` يعني أن الإعلان دار عبر الشبكات المجاورة وعاد إلى مصدره؛ لذا يسقطه الموجّه فورًا قبل إدخاله في جدول التوجيه لوقف حلقات التوجيه اللانهائية بزمن خطي وصفر تخصيص.

---

## 1. قرار `BGP` (`RFC 4271`) ومنع الاختطاف عبر `RPKI`/`ROA`

**المشكلة:** يعتمد `BGP` تاريخيًا على الثقة المتبادلة؛ فإذا أعلن نظام مستقل بادئة لا يملكها فقد يختطف حركة الإنترنت المتجهة إليك، كما أن ترتيب كواسر التعادل يحدّد المسار الفائز بدقة.

**التشبيه:** مثل لوحات إرشادية على طريق سريع؛ إن وضع أحدهم لوحة تزعم أن المطار عبر مخرجه فسيندفع السائقون نحوه ما لم يتحققوا من تصريح رسمي موقّع.

**أين ينكسر التشبيه:** يتّبع قرار `BGP` (`RFC 4271`) ترتيبًا حتميًا: أعلى **تفضيل محلي (`LocalPref`)** ← أقصر **`AS-PATH`** ← أقل **نوع مصدر (`Origin Type`)** حيث يُفضَّل **بروتوكول البوابة الداخلية (`IGP`)** ثم **بروتوكول البوابة الخارجية (`EGP`)** ثم **غير المكتمل (`INCOMPLETE`)** (`IGP < EGP < INCOMPLETE`).

بعد ذلك يُقارن أقل **مُميّز خروج متعدّد (`MED`)** فقط بين المسارات القادمة من النظام المستقل المجاور نفسه (`Same-AS Scope`)؛ ومع **البنية التحتية للمفتاح العام للموارد (`RPKI`)** يتحقّق الموجّه من **تفويض أصل المسار (`ROA`)** ويُسقط فورًا المسارات غير الصالحة (**التحقق من أصل المسار — `ROV`**).

```rust
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Origin {
    Igp,
    Egp,
    Incomplete,
}

struct BgpCandidate {
    origin: Origin,
    neighbor_asn: u32,
    med: u32,
}

fn prefers_first_route(first: &BgpCandidate, second: &BgpCandidate) -> bool {
    if first.origin != second.origin {
        first.origin < second.origin
    } else {
        first.neighbor_asn == second.neighbor_asn && first.med < second.med
    }
}

let route_alpha = BgpCandidate { origin: Origin::Igp, neighbor_asn: 64_512, med: 50 };
let route_beta = BgpCandidate { origin: Origin::Egp, neighbor_asn: 64_513, med: 10 };
let alpha_wins = prefers_first_route(&route_alpha, &route_beta);
println!("alpha_wins={alpha_wins} incomplete_worst={}", Origin::Incomplete > Origin::Egp);
// alpha_wins=true incomplete_worst=true
```

**لماذا يفوز `route_alpha` رغم ارتفاع `MED` لديه؟**
يلزم معيار `RFC 4271` بترتيب كواسر التعادل بصرامة: نوع المصدر (`Igp < Egp < Incomplete`) يُحسم أولًا، ولا يُقارن `med` أصلًا إلا بين مسارين قادمين من النظام المستقل المجاور نفسه (`neighbor_asn`) لأن كل شبكة تضبط مقياسها الداخلي وفق معاييرها الخاصة.

ويطبّق التنفيذ المرجعي `BgpOrigin` في [`examples/level-20-network-edge/src/routing_dns_edge.rs`](../examples/level-20-network-edge/src/routing_dns_edge.rs) هذا الترتيب الكامل دون تسامح.

---

## 2. الإرسال الأقرب `Anycast` وتحديات `ECMP` مع `TCP`

**المشكلة:** كيف يُخدَم ملايين المستخدمين من عنوان `IP` واحد بأقل كمون، ولماذا تنقطع جلسات **بروتوكول التحكم في النقل (`TCP`)** عند تغيّر مسارات `BGP`؟

**التشبيه:** رقم الطوارئ الموحّد في الدولة: الجميع يتصل بالرقم نفسه، لكن الشبكة توصّل كل متصل بأقرب مركز عمليات.

**أين ينكسر التشبيه:** في `Anycast` تُعلن عدة نقاط حضور (`PoP`) البادئة نفسها، وتوزّع الموجّهات الحركة عبر **تعدد المسارات متساوي الكلفة (`ECMP`)**. إذا قفز اتصال `TCP` قائم إلى عقدة لا تملك حالته فستُغلقه فورًا بحزمة إعادة تعيين (**`RST`**).

```rust
fn pick_pop<'a>(flow_id: u32, pops: &'a [&'a str]) -> &'a str {
    let pop_index = (flow_id as usize) % pops.len();
    pops[pop_index]
}

let pops = ["fra-01", "ruh-01", "iad-01"];
println!("pop={}", pick_pop(42, &pops));
// pop=fra-01
```

**لماذا لا تكفي القسمة الباقية وحدها عند تغيّر عدد العقد؟**
التعيين الحتمي بـ `flow_id` عبر مرجع مستعار `'a` يعمل بصفر تخصيص ما دامت قائمة `pops` ثابتة، لكن خروج عقدة واحدة يغيّر `pops.len()` فيعيد توزيع معظم التدفقات ويكسر جلسات `TCP` القائمة؛ ولذلك تستبدل الحواف الإنتاجية القسمة الباقية بالتجزئة المتسقة (`Rendezvous / Maglev`) لتقليص الجلسات المتأثرة إلى الحد الأدنى.

---

## 3. محلّل `DNS` (`RFC 1035`) وحماية مؤشرات الضغط

**المشكلة:** تسمح صيغة `DNS` بضغط الأسماء عبر مؤشرات تقفز للخلف؛ فإذا وضع مهاجم تسمية عادية ثم مؤشرًا يشير إلى نفسه، أو استخدم بتّي نوع تسمية محجوزَين (`0x40` أو `0x80`)، علِق المحلّل الساذج في حلقة لا نهائية وهجوم **حجب الخدمة (`DoS`)**.

**التشبيه:** مثل إحالة في كتاب تقول «انظر الصفحة 12»، وإذا فتحتها وجدت فقرة تنتهي بـ «انظر الصفحة 12» فلن تنتهي أبدًا ما لم تضع حدًا لعدد الإحالات.

**أين ينكسر التشبيه:** في `RFC 1035` يبدأ مؤشر الضغط بالبتّين الأعلى `0xC0` ويستغرق بايتين، وتبدأ التسمية العادية بـ `0x00` بطول أقصى `63` بايتًا وطول إجمالي للاسم `<= 255` بايتًا، بينما البتّان `0x40` و`0x80` محجوزان ويجب رفضهما فورًا؛ كما يجب مواصلة الفحص بعد كل تسمية عادية حتى البايت الصفري `0`.

```rust
#[derive(Debug, PartialEq, Eq)]
enum DnsLabelPrefix {
    RootTerminator,
    NormalLabel(usize),
    CompressionPointer,
    ReservedInvalid,
}

fn classify_dns_label_byte(length_byte: u8) -> DnsLabelPrefix {
    match length_byte & 0xC0 {
        0x00 if length_byte == 0 => DnsLabelPrefix::RootTerminator,
        0x00 => DnsLabelPrefix::NormalLabel(usize::from(length_byte)),
        0xC0 => DnsLabelPrefix::CompressionPointer,
        _ => DnsLabelPrefix::ReservedInvalid,
    }
}

println!(
    "normal={:?} ptr={:?} reserved={:?}",
    classify_dns_label_byte(7),
    classify_dns_label_byte(0xC0),
    classify_dns_label_byte(0x40),
);
// normal=NormalLabel(7) ptr=CompressionPointer reserved=ReservedInvalid
```

**لماذا يحمي تصنيف البتّين العلويين وسقف القفزات المحلّل من هجمات `DoS`؟**
يفصل القناع `length_byte & 0xC0` بوضوح بين التسمية العادية (`0x00` بطول `1..=63` بايتًا)، ونهاية الاسم (`0`)، ومؤشر الضغط (`0xC0`)، بينما يرفض فورًا البتّين المحجوزين (`0x40` و`0x80`) كإدخال غير صالح وفق `RFC 1035` §4.1.4.

وعند اتّباع مؤشرات الضغط في المحلّل الكامل، يمنع عدّاد سقف القفزات مع التحقق من حدود الحزمة وسقف الطول الإجمالي (`<= 255` بايتًا سلكيًا) الحلقات اللانهائية وقراءة الذاكرة خارج الحدود.

---

## 4. سلسلة الثقة في `DNSSEC`

**المشكلة:** استعلامات `DNS` التقليدية فوق **بروتوكول حزم البيانات الخفيف (`UDP`)** غير موقّعة، فيسهل على مهاجم على المسار حقن إجابة مزوّرة توجّه المستخدم لخادم خبيث.

**التشبيه:** تشبه **امتدادات أمان نظام أسماء النطاقات (`DNSSEC`)** سلسلة توكيلات مصدّقة من كاتب العدل تبدأ من الجذر وتنتهي بالنطاق المطلوب.

**أين ينكسر التشبيه:** توقيع `DNSSEC` — عبر سجلات **المفوّض الموقّع (`DS`)** و**مفتاح النطاق (`DNSKEY`)** و**توقيع مجموعة السجلات (`RRSIG`)** وإثبات عدم الوجود (`NSEC`/`NSEC3`) — يثبت السلامة والمصدر **دون تشفير** محتوى الاستعلام؛ كما يعتمد على نافذة زمنية محددة لكل توقيع.

```rust
fn rrsig_window_ok(inception: u64, expiration: u64, now: u64) -> bool {
    inception <= now && now <= expiration
}

let inception = 1_000u64;
let expiration = inception + 86_400;
let ok = rrsig_window_ok(inception, expiration, inception + 10_000);
let expired = rrsig_window_ok(inception, expiration, expiration + 1);
println!("ok={ok} expired={expired}");
// ok=true expired=false
```

**لماذا يُفحص إطار صلاحية `RRSIG` قبل التحقق التشفيري؟**
رفض التوقيعات المنتهية أو السابقة لأوانها مبكرًا يمنع هجمات إعادة تشغيل سجلات قديمة موقّعة، ويعيد فشل أي حلقة في السلسلة حالة فشل الخادم (`SERVFAIL`) بدل تسليم عنوان مزوّر.

ويربط التنفيذ المرجعي في [`examples/level-20-network-edge/src/routing_dns_edge.rs`](../examples/level-20-network-edge/src/routing_dns_edge.rs) فحص النافذة بالتحقق ثابت الزمن عبر [`secret-primitives`](../examples/secret-primitives/) والتحقق القياسي من مفاتيح التوقيع عبر `CanonicalEd25519Key` في [`token-primitives`](../examples/token-primitives/).

---

## 5. هندسة التخزين المؤقت في `CDN`

**المشكلة:** توجيه كل طلب مستخدم مباشرةً إلى الخادم الأصل يرفع الكمون ويفتح باب **تدافع الذاكرة المؤقتة (`Cache Stampede`)** عند انتهاء صلاحية صفحة مزدحمة.

**التشبيه:** تشبه عقدة `CDN` مكتبة فرعية في حيّك تعرض النسخة السابقة مؤقتًا بينما يُحضر مندوب واحد فقط الطبعة الجديدة من المطبعة المركزية.

**أين ينكسر التشبيه:** لا يجوز للمكتبة الفرعية تخزين ملفات شخصية أبدًا؛ لذا يجب استثناء الاستجابات التي تحمل `Cache-Control: private` أو `no-store` فورًا، والاستفادة من توجيه **تقديم النسخة القديمة أثناء التحديث الخلفي (`stale-while-revalidate`)** للمحتوى العام فقط، مع مراعاة ترويسة `Vary` وتفاوض `Accept-Encoding` وفق معيار `RFC 9110` (الذي يميّز بين الرموز الصريحة وقيم الجودة `q=0` التي تعني الرفض الصريح).

```rust
fn accepts_brotli(accept_encoding: &str) -> bool {
    accept_encoding.split(',').any(|raw_item| {
        let mut parts = raw_item.split(';');
        let coding = parts.next().unwrap_or("").trim_matches([' ', '\t']);
        if !coding.eq_ignore_ascii_case("br") {
            return false;
        }
        let mut weight = 1.0_f32;
        for param in parts {
            let trimmed_param = param.trim_matches([' ', '\t']);
            let Some((name, value)) = trimmed_param.split_once('=') else {
                if trimmed_param.eq_ignore_ascii_case("q") {
                    return false;
                }
                continue;
            };
            if name.trim_end_matches([' ', '\t']).eq_ignore_ascii_case("q") {
                // RFC 9110 §12.4.2: weight = OWS ";" OWS "q=" qvalue (ممنوع وجود مسافة حول `=`)
                if name.len() != 1 || value.starts_with([' ', '\t', '+', '-']) {
                    return false;
                }
                let Ok(parsed) = value.parse::<f32>() else {
                    return false;
                };
                if !(parsed.is_finite() && parsed > 0.0 && parsed <= 1.0) {
                    return false;
                }
                weight = parsed;
            }
        }
        weight > 0.0
    })
}

fn cache_key_for_encoding(path: &str, accept_encoding: &str) -> String {
    let encoding = if accepts_brotli(accept_encoding) { "br" } else { "identity" };
    format!("{path}|enc={encoding}")
}

let brotli_key = cache_key_for_encoding("/assets/app.js", "gzip, br ; q=0.8");
let spaced_eq_key = cache_key_for_encoding("/assets/app.js", "gzip, br ; q = 0.8");
let rejected_key = cache_key_for_encoding("/assets/app.js", "gzip, br;q=0.00");
let malformed_key = cache_key_for_encoding("/assets/app.js", "gzip, br;q=invalid");
println!("ok={brotli_key} spaced_eq={spaced_eq_key}");
// ok=/assets/app.js|enc=br spaced_eq=/assets/app.js|enc=identity
println!("zero={rejected_key} bad={malformed_key}");
// zero=/assets/app.js|enc=identity bad=/assets/app.js|enc=identity
```

**لماذا تفشل المطابقة النصية البسيطة `contains("br")` أو تسطيح أخطاء التحليل إلى `None`؟**
البحث عن المقطع الفرعي `"br"` يطابق خطأً عميلًا يرفض **ضغط بروتلي (`Brotli`)** صراحةً عبر `br;q=0` أو `br;q=0.00` (أو ترميزًا آخر يحتوي الحرفين نفسيهما مثل `x-br-custom`). والأخطر من ذلك أن تحويل خطأ `parse::<f32>()` إلى `None` ثم معاملته كغياب `q` يجعل قيمةً مشوّهة مثل `br;q=invalid` تفتح على القبول (`Fail-Open`) بدل الرفض!

لذلك يُطبّق المحلّل أعلاه **سياسة الفشل المغلق (`Fail-Closed`)** وفق قواعد `RFC 9110` §12.4.2 (`weight = OWS ";" OWS "q=" qvalue`): تُقبَل المسافات الاختيارية حول الفاصلة المنقوطة `;` فقط (`br ; q=0.8`)، بينما تُرفَض أي مسافة حول علامة `=` (`br ; q = 0.8`) أو أي معامل `q` غير صالح أو خارج النطاق `(0.0, 1.0]` فورًا بإرجاع `false`؛ وبذلك تُطبَّع ترويسة `Vary: Accept-Encoding` إلى مجموعة مفاتيح محدودة ودقيقة.

وفي التنفيذ المرجعي [`EdgeCache`](../examples/level-20-network-edge/src/routing_dns_edge/edge_cache.rs) تُخزّن الأجسام المحدودة بالسعة عبر [`ttl-store`](../examples/ttl-store/) مع مشاركة الجسم بـ `Arc<[u8]>` دون نسخ وبناء مفتاح التخزين المؤقت المحمي من التسميم.

---

## مثال عملي

**المشكلة:** كيف تمنع عقدة `CDN` هجوم تسميم الذاكرة المؤقتة عبر الترويسات غير المدرجة في المفتاح (`Unkeyed Headers`) مثل `X-Forwarded-Host`؟

**التشبيه:** مثل موظف أرشيف يرفض لصق عنوان بريدي كتبه زائر غريب على غلاف مجلة عامة ستُوزّع لاحقًا على كل القراء.

**أين ينكسر التشبيه:** في **بروتوكول نقل النص الفائق (`HTTP`)** لا تقتصر المخاطر على ترويسة واحدة؛ فأي ترويسة تؤثر في جسم الاستجابة دون أن تكون جزءًا من مفتاح التخزين المؤقت (`Cache Key`) يجب إما رفضها عند الحافة أو إدراجها صراحةً في المفتاح بعد تطبيعها.

```rust
fn has_poisoning_header(headers: &[(&str, &str)]) -> bool {
    const BLOCKED: [&str; 2] = ["x-forwarded-host", "x-original-url"];
    headers.iter().any(|(header_name, _)| {
        BLOCKED.iter().any(|blocked_name| header_name.eq_ignore_ascii_case(blocked_name))
    })
}

let incoming_headers = [("Host", "example.com"), ("X-Forwarded-Host", "evil.test")];
println!("poison_blocked={}", has_poisoning_header(&incoming_headers));
// poison_blocked=true
```

**لماذا نرفض الترويسات غير المدرجة في المفتاح عند الحافة؟**
لأن مطابقة أسماء الترويسات بـ `eq_ignore_ascii_case` (بصفر تخصيص) توقف ترويسات مثل `X-Forwarded-Host` قبل أن تصل إلى الأصل وتحقن روابط مزوّرة داخل استجابة ستُخزّن وتُقدَّم لجميع الزوار لاحقًا.

### خطأ قريب

إهمال توجيه `Cache-Control: no-store` أو علامة الخصوصية يؤدي إلى تخزين بيانات حساب مستخدم في الحافة المشتركة وتسريبها لمستخدمين آخرين:

```rust
// ❌ [runtime] تجاهل علامة no-store يسمح بتخزين استجابة حساسة في الحافة المشتركة
fn should_store_in_cdn_buggy(status_code: u16, _no_store: bool) -> bool {
    status_code == 200
}
let stored = should_store_in_cdn_buggy(200, true);
assert!(!stored, "لا يجوز تخزين استجابة تحمل Cache-Control: no-store في الحافة!");
```

**لماذا فشل هذا الكود؟**
اكتفت الدالة بفحص رمز الاستجابة `200` وتجاهلت علم `_no_store`، فأذنت بتخزين استجابة حساسة داخل ذاكرة الحافة المشتركة. في عقدة `CDN` تخدم آلاف المستخدمين يعني ذلك تسريب بيانات شخصية (مثل تفاصيل الفواتير أو رموز الجلسة)؛ لذا يجب فحص `private` و`no-store` قبل أي قرار تخزين وإغلاق المسار على تجاوز التخزين فورًا.

---

## لماذا يعمل هكذا ومتى يتوقف؟

يضمن الجمع بين تصفية `RPKI` وسقف قفزات `DNS` وعزل `private` في `CDN` قرارات حتمية بزمن محصور، لكنه يتوقف عن حماية الجلسات المشفّرة أو النقل متعدد التدفقات وحدها؛ لذلك تتوسّع الدروس التالية إلى **بروتوكول النقل السريع (`QUIC`)** وأمان طبقة النقل (`TLS 1.3`) والوسيط العكسي.

## خطأ شائع

توليد روابط داخل صفحات مخزّنة في `CDN` اعتمادًا على ترويسة غير مدرجة في مفتاح التخزين المؤقت مثل `X-Forwarded-Host`؛ فيستطيع المهاجم تسميم الاستجابة المخزّنة لجميع الزوار لاحقًا.

## توقّع النتيجة

تقيّم عقدة `CDN` أربع ترويسات `Accept-Encoding` مختلفة لاختيار هل يُسمح بتقديم ترميز `gzip` أم لا وفق صياغة `RFC 9110` §12.4.2 الصارمة (`weight = OWS ";" OWS "q=" qvalue`). ماذا تطبع الشيفرة التالية لكل حالة، ولماذا؟

```rust
fn allows_encoding(header: &str, target: &str) -> bool {
    header.split(',').any(|item| {
        let mut parts = item.split(';');
        let coding = parts.next().unwrap_or("").trim_matches([' ', '\t']);
        if !coding.eq_ignore_ascii_case(target) {
            return false;
        }
        for param in parts {
            let trimmed_param = param.trim_matches([' ', '\t']);
            let Some((name, value)) = trimmed_param.split_once('=') else {
                if trimmed_param.eq_ignore_ascii_case("q") {
                    return false;
                }
                continue;
            };
            if name.trim_end_matches([' ', '\t']).eq_ignore_ascii_case("q") {
                if name.len() != 1 || value.starts_with([' ', '\t', '+', '-']) {
                    return false;
                }
                let Ok(weight) = value.parse::<f32>() else {
                    return false;
                };
                if !(weight.is_finite() && weight > 0.0 && weight <= 1.0) {
                    return false;
                }
            }
        }
        true
    })
}

let valid_semi_ows = allows_encoding("br, gzip ; q=0.25", "gzip");
let invalid_eq_ows = allows_encoding("br, gzip ; q = 0.25", "gzip");
let zero_long = allows_encoding("gzip; q=0.000", "gzip");
let bad_weight = allows_encoding("gzip;q=nope", "gzip");
println!(
    "semi_ows={valid_semi_ows} eq_ows={invalid_eq_ows} zero_long={zero_long} bad={bad_weight}"
);
```

<details>
<summary>اضغط لعرض التفسير</summary>

تطبع `semi_ows=true eq_ows=false zero_long=false bad=false`:
- `semi_ows=true` لأن `RFC 9110` §12.4.2 (`weight = OWS ";" OWS "q=" qvalue`) يسمح بالمسافات الاختيارية حول الفاصلة المنقوطة `;`، وجاءت `q=0.25` ملتصقة بلا مسافات حول `=` وبقيمة موجبة ضمن `(0.0, 1.0]`.
- `eq_ows=false` لأن المعيار نفسه يمنع أي مسافة حول علامة المساواة `=` في `q=`، فتُرفض صيغة `q = 0.25` فورًا بسياسة الفشل المغلق (`Fail-Closed`) بدل تجاهل المعامل المشوّه.
- `zero_long=false` لأن جميع صيغ الصفر (`q=0` و`q=0.0` و`q=0.000`) تُحلَّل عدديًا إلى `0.0` فتعني رفضًا صريحًا للترميز.
- `bad=false` لأن الوزن المشوّه `q=nope` يفشل في التحليل الرقمي فيُغلق المسار على الرفض بدل معاملته كقيمة افتراضية موجبة.

</details>

## تحدي

أكمل الدوال الثلاث في [`exercises/ex-20-network-edge/src/routing_dns_edge.rs`](../exercises/ex-20-network-edge/src/routing_dns_edge.rs) وتحدي الإنجاز في [`exercises/ex-20-network-edge/src/milestone.rs`](../exercises/ex-20-network-edge/src/milestone.rs)، وأصلح التدريب [`exercises/ex-20-network-edge/drills/02_bgp_rpki_typestate.rs`](../exercises/ex-20-network-edge/drills/02_bgp_rpki_typestate.rs) لفرض التحقق من أصل المسار وقت الترجمة.

بعد اجتياز جميع الاختبارات، قارن حلك بالمرجع الكامل في [`examples/level-20-network-edge/src/routing_dns_edge.rs`](../examples/level-20-network-edge/src/routing_dns_edge.rs) والوحدة الفرعية [`examples/level-20-network-edge/src/routing_dns_edge/edge_cache.rs`](../examples/level-20-network-edge/src/routing_dns_edge/edge_cache.rs).

---

## ملحق التحصين الإنتاجي: حماية التوجيه وأسماء النطاقات والحافة

- **تصفية `BGP` الصارمة:** طبّق `RPKI ROV` مع رفض حالة `Invalid`، واضبط حدًا أقصى للبادئات (`Max-Prefix`) لكل نظير لمنع تسريب المسارات (`Route Leaks`).
- **مقاومة تسميم `CDN`:** طبّع الترويسات الموثوقة عند الحافة، ولا تُدرج أي ترويسة غير مضمونة في الاستجابة المخزّنة، وتجنّب `Vary: *` الذي يُحطّم نسبة الإصابة.
- **حماية محلّل `DNS`:** فعّل **تقييد معدل الاستجابة (`RRL`)**، وارفض بتّات التسميات المحجوزة (`0x40`/`0x80`) مع حدّ صارم لقفزات الضغط وطول الاسم (`<= 255` بايتًا).
- **مراقبة `DNSSEC`:** أتمت تدوير المفاتيح وراقب انتهاء صلاحية `RRSIG` قبل أيام؛ لأن انتهاء التوقيع يعزل النطاق عن المحلّلات المتحقّقة عالميًا فورًا.

**المصادر:** [RFC 4271 (BGP-4)](https://datatracker.ietf.org/doc/html/rfc4271)، [RFC 6811 (RPKI ROV)](https://datatracker.ietf.org/doc/html/rfc6811)، [RFC 1035 (DNS)](https://datatracker.ietf.org/doc/html/rfc1035)، [RFC 4033 (DNSSEC)](https://datatracker.ietf.org/doc/html/rfc4033)، [RFC 9111 (HTTP Caching)](https://datatracker.ietf.org/doc/html/rfc9111)، [RFC 5861 (Stale Content)](https://datatracker.ietf.org/doc/html/rfc5861) | **السابق:** [20.1 العنونة وطبقة الربط وترجمة العناوين](01-ip-link-and-addressing.md) | **التالي:** [20.3 بروتوكولات النقل الحديثة](03-transport-tcp-udp-and-quic.md) | **الدليل:** [دليل المستوى](./README.md)
