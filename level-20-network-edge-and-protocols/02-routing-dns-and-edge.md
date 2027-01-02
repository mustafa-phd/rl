# 20.2 التوجيه العالمي، أسماء النطاقات، وحافة الشبكة (`BGP`/`RPKI`, `Anycast`, `DNS`/`DNSSEC`, `CDN`)

عندما يكتب المستخدم اسم نطاقك في متصفحه، يتفاعل نظامان عالميان مع حافة شبكتك في أجزاء من الثانية: يترجم **نظام أسماء النطاقات (`DNS`)** الاسم إلى عنوان موثّق، ويوجّه **بروتوكول البوابة الحدودية (`BGP`)** حزم المستخدم إلى أقرب **نقطة حضور (`PoP`)** عبر **الإرسال الأقرب (`Anycast`)**، ثم تقرّر عقدة **شبكة توصيل المحتوى (`CDN`)** هل تُجيب فورًا أم تستدعي الأصل.

**خريطة الدرس:** جلسة فحص حلقات `BGP` عبر `TCP` محلي ← قرار `BGP` (`Origin` و`MED`) والتحقق ببنية المفاتيح (RPKI) وتفويض الأصل (ROA) ← الإرسال الأقرب `Anycast` وتحديات تعدد المسارات متساوي الكلفة (`ECMP`) مع بروتوكول التحكم في النقل (`TCP`) ← محلّل `DNS` (معيار RFC 1035) وحماية مؤشرات الضغط ← سلسلة ثقة وأمان النطاقات (DNSSEC) ← التخزين المؤقت في `CDN` ← مثال عملي وخطأ شائع ← توقّع النتيجة وتحدي ← ملحق التحصين الإنتاجي.

## البوابة الأولى: كشف حلقات مسار `BGP` (`AS-PATH`) عبر جلسة `TCP` محلية

عندما يستقبل موجّه البوابة الحدودية (`BGP-4`) إعلان مسار جديدًا من شبكة مجاورة عبر جلسة `TCP`، عليه أن يجيب فورًا عن سؤال مصيري: كيف يمنع حلقات التوجيه اللانهائية بين الشبكات المستقلة قبل إدخال الإعلان في جدول التوجيه؟

تخيّل الآلية كشريط أختام على جواز السفر: إذا وصلتك رسالة تحمل ختم بلدك مسبقًا فهذا يعني أنها دارت في حلقة ويجب إسقاطها فورًا. في `BGP` يُختم كل إعلان برقم **النظام المستقل (`ASN`)** ضمن قائمة **`AS-PATH`**.

لنشغّل الآن محاكاة جلسة تبادل حقيقية بين موجّه محلي وجاره فوق `TcpListener` على عنوان الاسترجاع `127.0.0.1:0`: يرسل الجار إعلان مسار يحتوي على قائمة `AS-PATH`، فيحلّل الموجّه الأرقام ويفحص وجود `our_asn = 65_100` ثم يعيد قرار الكشف عبر الشبكة:

```rust
use std::io::{self, BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

fn path_contains_loop(wire_path: &str, our_asn: u32) -> bool {
    wire_path
        .trim()
        .split(',')
        .filter_map(|token| token.trim().parse::<u32>().ok())
        .any(|asn| asn == our_asn)
}

fn main() -> io::Result<()> {
    let our_asn = 65_100u32;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let router_addr = listener.local_addr()?;

    let router_handle = thread::spawn(move || -> io::Result<()> {
        let (mut peer_stream, _) = listener.accept()?;
        let mut announcement = String::new();
        BufReader::new(&peer_stream).read_line(&mut announcement)?;
        let has_loop = path_contains_loop(&announcement, our_asn);
        writeln!(peer_stream, "as_path_loop={has_loop}")?;
        Ok(())
    });

    let mut client_stream = TcpStream::connect(router_addr)?;
    writeln!(client_stream, "64512,65100,64520")?;
    let mut reply_line = String::new();
    BufReader::new(&client_stream).read_line(&mut reply_line)?;
    println!("{}", reply_line.trim());
    // as_path_loop=true

    router_handle
        .join()
        .map_err(|_| io::Error::other("bgp router thread panicked"))??;
    Ok(())
}
```

**لماذا يُعدّ فحص `AS-PATH` خط الدفاع الأول في كل جلسة `BGP`؟**
ظهور رقم النظام المستقل المحلي (`our_asn`) داخل الإعلان القادم من الجار يثبت أن المسار دار عبر الشبكات المجاورة وعاد إلى مصدره؛ لذا يسقطه الموجّه فورًا قبل إدخاله في جدول التوجيه لوقف حلقات التوجيه اللانهائية، ثم ينتقل للإعلانات السليمة لتطبيق سياسة الاختيار متعددة المراحل في القسم التالي.

---

## 1. قرار `BGP` (`RFC 4271`) ومنع الاختطاف عبر `RPKI`/`ROA`

اعتمد `BGP` تاريخيًا على الثقة المتبادلة بين الشبكات؛ فإذا أعلن نظام مستقل بادئة لا يملكها اختطف حركة الإنترنت المتجهة إليك، كما أن ترتيب كواسر التعادل بين المسارات الصالحة يحدّد المسار الفائز بدقة.

يشبه هذا الوضع لوحات إرشادية على طريق سريع: إن وضع أحدهم لوحة تزعم أن المطار عبر مخرجه اندفع السائقون نحوه ما لم يتحققوا من تصريح رسمي موقّع.

لكن قرار التوجيه في `BGP` (`RFC 4271`) أكثر صرامة من مجرد تصريح واحد، إذ يتّبع ترتيبًا حتميًا: أعلى **تفضيل محلي (`LocalPref`)** ← أقصر **`AS-PATH`** ← أقل **نوع مصدر (`Origin Type`)** حيث يُفضَّل **بروتوكول البوابة الداخلية (`IGP`)** ثم **بروتوكول البوابة الخارجية (`EGP`)** ثم **غير المكتمل (`INCOMPLETE`)** (`IGP < EGP < INCOMPLETE`).

بعد ذلك يُقارن أقل **مُميّز خروج متعدّد (`MED`)** فقط بين المسارات القادمة من النظام المستقل المجاور نفسه (`Same-AS Scope`)؛ ومع **البنية التحتية للمفتاح العام للموارد (`RPKI`)** يتحقّق الموجّه من **تفويض أصل المسار (`ROA`)** ويُسقط فورًا المسارات غير الصالحة (**التحقق من أصل المسار — `ROV`**):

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

وفي المسار الساخن لاختيار المسارات، يفهرس [`RoaTable`](../examples/level-20-network-edge/src/routing_dns_edge.rs) سجلات `RoaRecord` مسبقًا حسب طول البادئة (`0..=32`)، فتتحقق `RoaTable::validate` من كل مسار بزمن `O(32 * log R)` وبصفر تخصيص على الكومة.

أما `select_best_bgp_path_with_table` فتمرّ على المسارات المرشّحة `C` بزمن `O(C * log R)` بدل المسح التربيعي `O(C * R)`، وتُبقي تتبّع الأنظمة المستقلة المجاورة على المكدس بصفر تخصيص حتى 64 نظامًا مستقلًا مجاورًا مميّزًا (`STACK_CAP = 64`)، ثم تنتقل إلى `BTreeMap` على الكومة إذا تجاوز العدد 64.

كما يطبّق التنفيذ المرجعي `BgpOrigin` في [`examples/level-20-network-edge/src/routing_dns_edge.rs`](../examples/level-20-network-edge/src/routing_dns_edge.rs) هذا الترتيب الكامل دون تسامح.

---

## 2. الإرسال الأقرب `Anycast` وتحديات `ECMP` مع `TCP`

تحتاج المنصات العالمية إلى خدمة ملايين المستخدمين من عنوان `IP` واحد بأقل كمون ممكن، لكن ذلك يثير سؤالًا حساسًا: لماذا تنقطع جلسات **بروتوكول التحكم في النقل (`TCP`)** فجأة عند تغيّر مسارات `BGP`؟

تعمل الفكرة كرقم الطوارئ الموحّد في الدولة: الجميع يتصل بالرقم نفسه، بينما توصّل الشبكة كل متصل بأقرب مركز عمليات. غير أن المكالمة الهاتفية تُمسك خطًا ثابتًا بعد الرد، أما في `Anycast` فتُعلن عدة نقاط حضور (`PoP`) البادئة نفسها وتوزّع الموجّهات الحركة عبر **تعدد المسارات متساوي الكلفة (`ECMP`)**؛ فإذا قفز اتصال `TCP` قائم إلى عقدة لا تملك حالته أغلقته فورًا بحزمة إعادة تعيين (**`RST`**):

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

تسمح صيغة `DNS` بضغط أسماء النطاقات عبر مؤشرات تقفز للخلف داخل الحزمة؛ فإذا وضع مهاجم تسمية عادية ثم مؤشرًا يشير إلى نفسه، أو استخدم بتّي نوع تسمية محجوزَين (`0x40` أو `0x80`)، علِق المحلّل الساذج في حلقة لا نهائية وهجوم **حجب الخدمة (`DoS`)**.

الأمر أشبه بإحالة في كتاب تقول «انظر الصفحة 12»، فإذا فتحتها وجدت فقرة تنتهي بـ «انظر الصفحة 12» فلن تنتهي أبدًا ما لم تضع حدًا لعدد الإحالات. وعلى مستوى البايتات يفرض `RFC 1035` قواعد دقيقة: يبدأ مؤشر الضغط بالبتّين الأعلى `0xC0` ويستغرق بايتين، وتبدأ التسمية العادية بـ `0x00` بطول أقصى `63` بايتًا وطول إجمالي للاسم `<= 255` بايتًا، بينما البتّان `0x40` و`0x80` محجوزان ويجب رفضهما فورًا مع مواصلة الفحص بعد كل تسمية عادية حتى البايت الصفري `0`:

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

استعلامات `DNS` التقليدية فوق **بروتوكول حزم البيانات الخفيف (`UDP`)** غير موقّعة بطبيعتها، مما يسهّل على مهاجم على المسار حقن إجابة مزوّرة توجّه المستخدم إلى خادم خبيث.

تُغلق **امتدادات أمان نظام أسماء النطاقات (`DNSSEC`)** هذه الفجوة ببناء سلسلة توكيلات مصدّقة من كاتب العدل تبدأ من الجذر وتنتهي بالنطاق المطلوب. غير أن هذا التوكيل التشفيري — عبر سجلات **المفوّض الموقّع (`DS`)** و**مفتاح النطاق (`DNSKEY`)** و**توقيع مجموعة السجلات (`RRSIG`)** وإثبات عدم الوجود (`NSEC`/`NSEC3`) — يثبت السلامة والمصدر **دون تشفير** محتوى الاستعلام، كما يقيّد كل توقيع بنافذة زمنية محددة لا يُقبل خارجها:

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

ويقع التنفيذ المرجعي لسلسلة ثقة DNSSEC في [`examples/level-20-network-edge/src/tls_pqc_tunnels/dnssec.rs`](../examples/level-20-network-edge/src/tls_pqc_tunnels/dnssec.rs) ويُعاد تصديره في [`examples/level-20-network-edge/src/routing_dns_edge.rs`](../examples/level-20-network-edge/src/routing_dns_edge.rs).

ويربط هذا التنفيذ فحص النافذة بالتحقق ثابت الزمن عبر [`secret-primitives`](../examples/secret-primitives/) والتحقق القياسي من مفاتيح التوقيع عبر `CanonicalEd25519Key` في [`token-primitives`](../examples/token-primitives/).

---

## 5. هندسة التخزين المؤقت في `CDN`

توجيه كل طلب مستخدم مباشرةً إلى الخادم الأصل يرفع الكمون ويفتح باب **تدافع الذاكرة المؤقتة (`Cache Stampede`)** فور انتهاء صلاحية صفحة مزدحمة.

لتخفيف هذا الضغط، تعمل عقدة `CDN` كمكتبة فرعية في حيّك تعرض النسخة السابقة مؤقتًا بينما يُحضر مندوب واحد فقط الطبعة الجديدة من المطبعة المركزية.

لكن المكتبة الفرعية لا يجوز لها أبدًا حفظ ملفات شخصية؛ لذلك تُستثنى الاستجابات التي تحمل `Cache-Control: private` أو `no-store` فورًا، ويُحصر توجيه **تقديم النسخة القديمة أثناء التحديث الخلفي (`stale-while-revalidate`)** في المحتوى العام فقط، مع مراعاة ترويسة `Vary` وتفاوض `Accept-Encoding` وفق `RFC 9110` الذي يميّز بين الرموز الصريحة وقيم الجودة `q=0` الدالة على الرفض:

```rust
fn is_positive_qvalue(value: &str) -> bool {
    if value == "1" {
        return true;
    }
    if let Some(frac) = value.strip_prefix("1.") {
        return frac.len() <= 3 && frac.bytes().all(|byte| byte == b'0');
    }
    if let Some(frac) = value.strip_prefix("0.") {
        return frac.len() <= 3
            && frac.bytes().all(|byte| byte.is_ascii_digit())
            && frac.bytes().any(|byte| byte != b'0');
    }
    false
}

fn accepts_brotli(accept_encoding: &str) -> bool {
    accept_encoding.split(',').any(|raw_item| {
        let mut parts = raw_item.split(';');
        let coding = parts.next().unwrap_or("").trim_matches([' ', '\t']);
        if !coding.eq_ignore_ascii_case("br") {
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
            if name.trim_end_matches([' ', '\t']).eq_ignore_ascii_case("q")
                && (name.len() != 1 || !is_positive_qvalue(value))
            {
                return false;
            }
        }
        true
    })
}

fn cache_key_for_encoding(path: &str, accept_encoding: &str) -> String {
    let encoding = if accepts_brotli(accept_encoding) { "br" } else { "identity" };
    format!("{path}|enc={encoding}")
}

let brotli_key = cache_key_for_encoding("/assets/app.js", "gzip, br ; q=0.8");
let spaced_eq_key = cache_key_for_encoding("/assets/app.js", "gzip, br ; q = 0.8");
let rejected_key = cache_key_for_encoding("/assets/app.js", "gzip, br;q=0.000");
let malformed_key = cache_key_for_encoding("/assets/app.js", "gzip, br;q=1e-1");
println!("ok={brotli_key} spaced_eq={spaced_eq_key}");
// ok=/assets/app.js|enc=br spaced_eq=/assets/app.js|enc=identity
println!("zero={rejected_key} bad={malformed_key}");
// zero=/assets/app.js|enc=identity bad=/assets/app.js|enc=identity
```

**لماذا تفشل المطابقة النصية البسيطة `contains("br")` أو تحليل `str::parse::<f32>()` العام؟**
البحث عن المقطع الفرعي `"br"` يطابق خطأً عميلًا يرفض **ضغط بروتلي (`Brotli`)** صراحةً عبر `br;q=0` أو `br;q=0.000` (أو ترميزًا آخر مثل `x-br-custom`). كما أن الاعتماد على `str::parse::<f32>()` يقبل صيغًا غير قياسية مثل `1e-1` أو `.5` أو `0.12345` رغم مخالفتها الصريحة لنحو `RFC 9110` §12.4.2!

لذلك يفحص `is_positive_qvalue` نحو `qvalue` حرفيًا (`1` مع حتى 3 أصفار عشرية، أو `0.` مع 1 إلى 3 أرقام عشرية منها رقم غير صفري واحد على الأقل) ويُطبّق **سياسة الفشل المغلق (`Fail-Closed`)**: تُقبَل المسافات الاختيارية حول الفاصلة المنقوطة `;` فقط (`br ; q=0.8`)، بينما تُرفَض أي مسافة حول علامة `=` (`br ; q = 0.8`) أو أي `qvalue` غير صالح أو صفري فورًا بإرجاع `false`.

وفي المسار الساخن لعقدة `CDN`، لا يكفي منع التسميم فحسب؛ بل إن تخصيص `String` جديد على الكومة لكل طلب صالح أو مقارنة ترويسات `Vary` بمسح تربيعي `O(V^2)` ومع ترويسات الطلب بمسح متداخل `O(V * H)` يلتهم ميزانية المعالج والذاكرة تحت ملايين الطلبات في الثانية.

لذلك نعتمد نمط **مخزن المسوّدة القابل لإعادة الاستخدام (`Scratch Buffer`)**: يُمرّر المستدعي مخزنًا نصيًا مسبق السعة `&mut String` فتُفرّغه الدالة عبر `clear()` مع الإبقاء على السعة المحجوزة دون تخصيص جديد.

بعدها تطبّع الدالة ترويسات التباين على المكدّس وتُرتّبها وتطابقها بالبحث الثنائي في تمريرة واحدة بزمن `O(V log V + H log V)` وتعيد شريحة `&str` مباشرةً للبحث في [`EdgeCache::lookup`](../examples/level-20-network-edge/src/routing_dns_edge/edge_cache.rs):

```rust
use std::fmt::Write as _;

fn build_key_into<'a>(host: &str, path: &str, encoding: &str, out: &'a mut String) -> &'a str {
    out.clear();
    let _ = write!(out, "{}:", host.len());
    out.extend(host.chars().map(|ch| ch.to_ascii_lowercase()));
    let _ = write!(out, "|{}:{path}|enc={encoding}", path.len());
    out.as_str()
}

let mut scratch = String::with_capacity(128);
let cap_before = scratch.capacity();
let first_key = build_key_into("CDN.Example", "/app.js", "br", &mut scratch);
println!("first={first_key}");
// first=11:cdn.example|7:/app.js|enc=br
let second_key = build_key_into("CDN.Example", "/style.css", "gzip", &mut scratch);
println!("second={second_key}");
// second=11:cdn.example|10:/style.css|enc=gzip
println!("same_cap={}", scratch.capacity() == cap_before);
// same_cap=true
```

**لماذا يحقّق `build_key_into` صفر تخصيص في المسار الساخن؟**
استدعاء `out.clear()` يصفّر الطول المنطقي فقط دون تحرير مخزن الكومة، وبذلك تُكتب كل المفاتيح المتعاقبة في المساحة نفسها (`same_cap=true`) دون استدعاء المخصّص.

وفي التنفيذ المرجعي [`EdgeCache`](../examples/level-20-network-edge/src/routing_dns_edge/edge_cache.rs)، تنفّذ `EdgeCache::build_cache_key_into` هذا النمط مع تطبيع ترويسات التغاير على المكدّس ورفض البدل النجمي وترويسات التسميم بصفر تخصيص، وتُخزّن الأجسام المحدودة بالسعة عبر [`ttl-store`](../examples/ttl-store/) مع مشاركة الجسم بـ `Arc<[u8]>` دون نسخ.

وعندما تصل استجابة غير قابلة للتخزين (`no-store` أو `private` أو `no-cache` أو بلا مدة بقاء) لمفتاح مخزّن مسبقًا، تحذف [`EdgeCache::store`](../examples/level-20-network-edge/src/routing_dns_edge/edge_cache.rs) المدخل القديم فورًا بدل تركه يُخدَم كنسخة طازجة أو قديمة (`stale-while-revalidate`).

---

## مثال عملي

تبرز في تشغيل عقد `CDN` ثغرة شائعة وخطيرة: كيف تمنع هجوم تسميم الذاكرة المؤقتة عبر الترويسات غير المدرجة في المفتاح (`Unkeyed Headers`) مثل `X-Forwarded-Host`؟

فكّر في الحارس هنا كموظف أرشيف يرفض لصق عنوان بريدي كتبه زائر غريب على غلاف مجلة عامة ستُوزّع لاحقًا على كل القراء. غير أن الخطر في **بروتوكول نقل النص الفائق (`HTTP`)** لا يقتصر على ترويسة واحدة؛ فأي ترويسة تؤثر في جسم الاستجابة دون أن تكون جزءًا من مفتاح التخزين المؤقت (`Cache Key`) يجب إما رفضها عند الحافة أو إدراجها صراحةً في المفتاح بعد تطبيعها:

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

يتتبّع محلّل `DNS` متكرّر سلسلة سجلات اسم مستعار (`CNAME`) قبل الوصول إلى سجل العنوان النهائي (`A`)، مع فرض حدّ أقصى لعدد القفزات (`max_hops = 3`) لمنع حلقات التوجيه اللانهائية، وحساب **مدة الصلاحية الفعلية (`Effective TTL`)** للنتيجة المخزّنة مؤقتًا. ماذا تطبع الشيفرة التالية، ولماذا؟

```rust
fn resolve_cname_ttl(cname_ttls: &[u32], final_a_ttl: u32, max_hops: usize) -> Option<u32> {
    if cname_ttls.len() > max_hops {
        return None;
    }
    let min_cname = cname_ttls.iter().copied().min().unwrap_or(final_a_ttl);
    Some(min_cname.min(final_a_ttl))
}

let short_chain = resolve_cname_ttl(&[300, 60], 120, 3);
let direct_a = resolve_cname_ttl(&[], 180, 3);
let too_deep = resolve_cname_ttl(&[300, 120, 60, 30], 90, 3);
println!("chain={short_chain:?} direct={direct_a:?} deep={too_deep:?}");
```

<details>
<summary>اضغط لعرض التفسير</summary>

تطبع `chain=Some(60) direct=Some(180) deep=None`:
- **سلسلة من قفزتين (`short_chain`):** عدد قفزات `CNAME` (`2`) ضمن السقف المسموح (`3`)، لكن مدة صلاحية الإجابة المخزّنة تحكمها أقصر مدة صلاحية في السلسلة كلها (`min(300, 60, 120) = 60` ثانية)؛ لأن انتهاء أي رابط وسيط يُبطل المسار كله.
- **سجل `A` مباشر (`direct_a`):** لا توجد قفزات `CNAME` (`[]`)، فتُعتمد مدة صلاحية السجل النهائي كما هي (`Some(180)`).
- **سلسلة تتجاوز السقف (`too_deep`):** وجود 4 قفزات يتعدّى `max_hops = 3`، فيُغلق المحلّل المسار فورًا (`None`) لصدّ حلقات `CNAME` وهجمات استنزاف الاستعلامات (`DoS`).

</details>

## تحدي

أكمل الدوال الثلاث في [`exercises/ex-20-network-edge/src/routing_dns_edge.rs`](../exercises/ex-20-network-edge/src/routing_dns_edge.rs)، وأصلح التدريب [`exercises/ex-20-network-edge/drills/02_bgp_rpki_typestate.rs`](../exercises/ex-20-network-edge/drills/02_bgp_rpki_typestate.rs) لفرض التحقق من أصل المسار وقت الترجمة.

بعد اجتياز جميع الاختبارات، قارن حلك بالمرجع الكامل في [`examples/level-20-network-edge/src/routing_dns_edge.rs`](../examples/level-20-network-edge/src/routing_dns_edge.rs) (`BgpRoute` و`AnycastPop` و`CacheDirectives` و`RpkiState`) والوحدة الفرعية [`examples/level-20-network-edge/src/routing_dns_edge/edge_cache.rs`](../examples/level-20-network-edge/src/routing_dns_edge/edge_cache.rs) (`EdgeCache` و`CacheDecision`).

كما تُعيد [`routing_dns_edge.rs`](../examples/level-20-network-edge/src/routing_dns_edge.rs) تصدير أنواع التحقق الأمني لنطاقات DNS علنًا: `DnssecState` و`UnverifiedDnssec` و`VerifiedDnssec` و`DnssecSigningKey` و`DnssecRrset`.

وتستخدم الدوال المرجعية في [`dnssec.rs`](../examples/level-20-network-edge/src/tls_pqc_tunnels/dnssec.rs) أنواعًا مميَّزة (`ParentDsDigest` و`ChildVerifyingKey`) وهياكل مدخلات مقترضة (`DnssecValidityWindow` و`DnssecChainVerifyInput` و`DnssecRrsetInput`) لمنع خلط بصمة الأب بمفتاح الابن وقت الترجمة.

---

## ملحق التحصين الإنتاجي: حماية التوجيه وأسماء النطاقات والحافة

- **تصفية `BGP` الصارمة:** طبّق `RPKI ROV` مع رفض حالة `Invalid`، واضبط حدًا أقصى للبادئات (`Max-Prefix`) لكل نظير لمنع تسريب المسارات (`Route Leaks`).
- **مقاومة تسميم `CDN`:** طبّع الترويسات الموثوقة عند الحافة، ولا تُدرج أي ترويسة غير مضمونة في الاستجابة المخزّنة، وتجنّب `Vary: *` الذي يُحطّم نسبة الإصابة.
- **حماية محلّل `DNS`:** فعّل **تقييد معدل الاستجابة (`RRL`)**، وارفض بتّات التسميات المحجوزة (`0x40`/`0x80`) مع حدّ صارم لقفزات الضغط وطول الاسم (`<= 255` بايتًا).
- **مراقبة `DNSSEC`:** أتمت تدوير المفاتيح وراقب انتهاء صلاحية `RRSIG` قبل أيام؛ لأن انتهاء التوقيع يعزل النطاق عن المحلّلات المتحقّقة عالميًا فورًا.

**المصادر:** [RFC 4271 (BGP-4)](https://datatracker.ietf.org/doc/html/rfc4271)، [RFC 6811 (RPKI ROV)](https://datatracker.ietf.org/doc/html/rfc6811)، [RFC 1035 (DNS)](https://datatracker.ietf.org/doc/html/rfc1035)، [RFC 4033 (DNSSEC)](https://datatracker.ietf.org/doc/html/rfc4033)، [RFC 9111 (HTTP Caching)](https://datatracker.ietf.org/doc/html/rfc9111)، [RFC 5861 (Stale Content)](https://datatracker.ietf.org/doc/html/rfc5861) | **السابق:** [20.1 العنونة وطبقة الربط وترجمة العناوين](01-ip-link-and-addressing.md) | **التالي:** [20.3 بروتوكولات النقل الحديثة](03-transport-tcp-udp-and-quic.md) | **الدليل:** [دليل المستوى](./README.md)
