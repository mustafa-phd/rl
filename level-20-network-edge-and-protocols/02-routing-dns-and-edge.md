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

**شرح خطوةً بخطوة:**
1. يقرأ الموجّه قائمة `incoming_path` الواردة في إعلان `BGP`.
2. يفحص عبر `.contains(&our_asn)` هل يظهر رقمه المحلي (`65100`) داخل المسار بالفعل.
3. ظهور الرقم يعيد `as_path_loop=true` فيُسقط الإعلان فورًا دون إدخاله في جدول التوجيه.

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
let ranks = [Origin::Igp, Origin::Egp, Origin::Incomplete];
let r1 = (ranks[0], 64_512u32, 50u32);
let r2 = (ranks[1], 64_513u32, 10u32);
let win = if r1.0 != r2.0 { r1.0 < r2.0 } else { r1.1 == r2.1 && r1.2 < r2.2 };
println!("r1_beats_r2={win} worst_is_incomplete={}", ranks[2] > ranks[1]);
// r1_beats_r2=true worst_is_incomplete=true
```

**شرح خطوةً بخطوة:**
1. يطابق تعداد `Origin` الترتيب المعياري في `RFC 4271` و[`BgpOrigin`](../examples/level-20-network-edge/src/routing_dns_edge.rs): `Igp < Egp < Incomplete`.
2. يفوز المسار `r1` لأن مصدره `Igp` أفضل من `Egp` حتى لو كان `MED` الخاص بالمسار `r2` أقل.
3. لا يُقارن `MED` (`r1.2` و`r2.2`) إلا عندما يتساوى النظام المستقل المجاور (`r1.1 == r2.1`) التزامًا بقاعدة النطاق نفسه في `RFC 4271`.

---

## 2. الإرسال الأقرب `Anycast` وتحديات `ECMP` مع `TCP`

**المشكلة:** كيف يُخدَم ملايين المستخدمين من عنوان `IP` واحد بأقل كمون، ولماذا تنقطع جلسات **بروتوكول التحكم في النقل (`TCP`)** عند تغيّر مسارات `BGP`؟

**التشبيه:** رقم الطوارئ الموحّد في الدولة: الجميع يتصل بالرقم نفسه، لكن الشبكة توصّل كل متصل بأقرب مركز عمليات.

**أين ينكسر التشبيه:** في `Anycast` تُعلن عدة نقاط حضور (`PoP`) البادئة نفسها، وتوزّع الموجّهات الحركة عبر **تعدد المسارات متساوي الكلفة (`ECMP`)**. إذا قفز اتصال `TCP` قائم إلى عقدة لا تملك حالته فستُغلقه فورًا بحزمة إعادة تعيين (**`RST`**).

```rust
fn pick_pop<'a>(flow_id: u32, pops: &'a [&'a str]) -> &'a str {
    let idx = (flow_id as usize) % pops.len();
    pops[idx]
}

let pops = ["fra-01", "ruh-01", "iad-01"];
println!("pop={}", pick_pop(42, &pops));
// pop=fra-01
```

**شرح خطوةً بخطوة:**
1. نربط معرّف التدفق `flow_id` بحتمية بعقدة واحدة من قائمة نقاط الحضور `pops` ما دامت القائمة ثابتة.
2. تضمن الإشارة المرجعية `'a` أن الاسم المُعاد مستعار مباشرةً من شريحة `pops` دون أي تخصيص على الكومة.
3. في الإنتاج تُستبدل القسمة الباقية بالتجزئة المتسقة (`Rendezvous / Maglev`) لتقليل الجلسات المتأثرة عند خروج عقدة.

---

## 3. محلّل `DNS` (`RFC 1035`) وحماية مؤشرات الضغط

**المشكلة:** تسمح صيغة `DNS` بضغط الأسماء عبر مؤشرات تقفز للخلف؛ فإذا وضع مهاجم تسمية عادية ثم مؤشرًا يشير إلى نفسه، أو استخدم بتّي نوع تسمية محجوزَين (`0x40` أو `0x80`)، علِق المحلّل الساذج في حلقة لا نهائية وهجوم **حجب الخدمة (`DoS`)**.

**التشبيه:** مثل إحالة في كتاب تقول «انظر الصفحة 12»، وإذا فتحتها وجدت فقرة تنتهي بـ «انظر الصفحة 12» فلن تنتهي أبدًا ما لم تضع حدًا لعدد الإحالات.

**أين ينكسر التشبيه:** في `RFC 1035` يبدأ مؤشر الضغط بالبتّين الأعلى `0xC0` ويستغرق بايتين، وتبدأ التسمية العادية بـ `0x00` بطول أقصى `63` بايتًا وطول إجمالي للاسم `<= 255` بايتًا، بينما البتّان `0x40` و`0x80` محجوزان ويجب رفضهما فورًا؛ كما يجب مواصلة الفحص بعد كل تسمية عادية حتى البايت الصفري `0`.

```rust
fn check_dns_loop(
    packet: &[u8],
    offset: usize,
    total_bytes: usize,
    max_jumps: usize,
) -> Result<(), &'static str> {
    let label_len = usize::from(*packet.get(offset).ok_or("truncated")?);
    match (label_len & 0xC0, packet.get(offset + 1).copied()) {
        (0, _) if label_len == 0 => Ok(()),
        // نتحقق من `total_bytes + label_len < 254` لإبقاء بايت الجذر (0x00) ضمن 255 بايتًا
        (0, _) if total_bytes + label_len < 254 && offset + label_len < packet.len() => {
            check_dns_loop(packet, offset + label_len + 1, total_bytes + label_len + 1, max_jumps)
        }
        (0, _) => Err("name_too_long_or_truncated"),
        (0xC0, Some(low_byte)) if max_jumps > 0 => {
            let target = ((label_len & 0x3F) << 8) | usize::from(low_byte);
            check_dns_loop(packet, target, total_bytes, max_jumps - 1)
        }
        (0xC0, Some(_)) => Err("compression_loop"),
        (0xC0, None) => Err("truncated"),
        _ => Err("reserved_label_type"),
    }
}
let looped_pkt = [1u8, b'a', 0xC0, 0x00];
let reserved_pkt = [0x40u8];
println!(
    "loop={:?} res={:?}",
    check_dns_loop(&looped_pkt, 0, 0, 4),
    check_dns_loop(&reserved_pkt, 0, 0, 4)
);
// loop=Err("compression_loop") res=Err("reserved_label_type")
```

**لماذا يحمي هذا الفحص المحلّل من هجمات `DoS`؟**
يميز `match` بين التسمية العادية (`0`) ومؤشر الضغط (`0xC0`) والبتّين المحجوزَين (`0x40` و`0x80`) اللذين يُرفضان فورًا بـ `Err("reserved_label_type")`.

وعند كل تسمية عادية نتحقّق من `total_bytes + label_len < 254` قبل احتساب بايت الطول وبايت الجذر الختامي `0x00`، فيُقبل الاسم ذو `255` بايتًا سلكيًا ويُرفض `256` بايتًا وفق `RFC 1035` §2.3.4، بينما يوقف `max_jumps` حلقات المؤشرات حتميًا.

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

**شرح خطوةً بخطوة:**
1. نفحص نافذة صلاحية `RRSIG` بأزمنة نسبية قبل التحقق التشفيري لرفض التوقيعات المنتهية أو المعاد تشغيلها.
2. يربط التنفيذ المرجعي في [`examples/level-20-network-edge/src/routing_dns_edge.rs`](../examples/level-20-network-edge/src/routing_dns_edge.rs) فحص النافذة بالتحقق ثابت الزمن عبر [`secret-primitives`](../examples/secret-primitives/) وبفحص قياسية المفاتيح العامة عبر `CanonicalEd25519Key` من [`examples/token-primitives`](../examples/token-primitives/) لرفض المفاتيح الضعيفة أو غير القياسية.
3. فشل أي حلقة في السلسلة يُعيد حالة فشل الخادم (`SERVFAIL`) بدل تسليم عنوان مزوّر.

---

## 5. هندسة التخزين المؤقت في `CDN`

**المشكلة:** توجيه كل طلب مستخدم مباشرةً إلى الخادم الأصل يرفع الكمون ويفتح باب **تدافع الذاكرة المؤقتة (`Cache Stampede`)** عند انتهاء صلاحية صفحة مزدحمة.

**التشبيه:** تشبه عقدة `CDN` مكتبة فرعية في حيّك تعرض النسخة السابقة مؤقتًا بينما يُحضر مندوب واحد فقط الطبعة الجديدة من المطبعة المركزية.

**أين ينكسر التشبيه:** لا يجوز للمكتبة الفرعية تخزين ملفات شخصية أبدًا؛ لذا يجب استثناء الاستجابات التي تحمل `Cache-Control: private` أو `no-store` فورًا، ومراعاة ترويسة `Vary` في مفتاح التخزين المؤقت لمنع تسميم النسخ المشتركة أو خلط استجابات مضغوطة بغير مضغوطة.

```rust
fn cache_key_for_encoding(path: &str, accept_encoding: &str) -> String {
    let enc = if accept_encoding.contains("br") { "br" } else { "identity" };
    format!("{path}|enc={enc}")
}

let k1 = cache_key_for_encoding("/assets/app.js", "gzip, br");
let k2 = cache_key_for_encoding("/assets/app.js", "identity");
println!("k1={k1} k2={k2}");
// k1=/assets/app.js|enc=br k2=/assets/app.js|enc=identity
```

**شرح خطوةً بخطوة:**
1. نطبّع قيمة `Accept-Encoding` إلى مجموعة صغيرة ومحدودة (`br` أو `identity`) قبل إدراجها في المفتاح.
2. يحمي ذلك ترويسة `Vary: Accept-Encoding` من تضخّم الذاكرة المؤقتة أو تسليم جسم مضغوط لعميل لا يدعمه.
3. في التنفيذ المرجعي تُخزّن الأجسام المحدودة بالسعة عبر [`ttl-store`](../examples/ttl-store/) مع مشاركة الجسم بـ `Arc<[u8]>` دون نسخ.

---

## مثال عملي

**المشكلة:** كيف تمنع عقدة `CDN` هجوم تسميم الذاكرة المؤقتة عبر الترويسات غير المدرجة في المفتاح (`Unkeyed Headers`) مثل `X-Forwarded-Host`؟

**التشبيه:** مثل موظف أرشيف يرفض لصق عنوان بريدي كتبه زائر غريب على غلاف مجلة عامة ستُوزّع لاحقًا على كل القراء.

**أين ينكسر التشبيه:** في `HTTP` لا تقتصر المخاطر على ترويسة واحدة؛ فأي ترويسة تؤثر في جسم الاستجابة دون أن تكون جزءًا من مفتاح التخزين المؤقت (`Cache Key`) يجب إما رفضها عند الحافة أو إدراجها صراحةً في المفتاح بعد تطبيعها.

```rust
fn has_poisoning_header(headers: &[(&str, &str)]) -> bool {
    const BLOCKED: [&str; 2] = ["x-forwarded-host", "x-original-url"];
    headers.iter().any(|(k, _)| {
        BLOCKED.iter().any(|b| k.eq_ignore_ascii_case(b))
    })
}

let req = [("Host", "example.com"), ("X-Forwarded-Host", "evil.test")];
println!("poison_blocked={}", has_poisoning_header(&req));
// poison_blocked=true
```

**شرح خطوةً بخطوة:**
1. نُعرّف قائمة الترويسات الخطرة التي كثيرًا ما تُستخدم لتسميم الروابط داخل الصفحات المخزّنة.
2. نطابق أسماء الترويسات دون حساسية لحالة الأحرف (`eq_ignore_ascii_case`) وبصفر تخصيص.
3. النتيجة `poison_blocked=true` توقف الطلب المشبوه عند الحافة قبل أن يلوّث النسخة المخزّنة.

### خطأ قريب

إهمال `is_private == true` يؤدي إلى تخزين بيانات مستخدم في الحافة وتسريبها لمستخدمين آخرين:

```rust
// ❌ [runtime] تجاهل علم الخصوصية يسمح بتخزين استجابة خاصة في الحافة المشتركة
fn decide_cdn_buggy(age: u32, max_age: u32, _is_private: bool) -> &'static str {
    if age < max_age { "fresh" } else { "origin" }
}
let decision = decide_cdn_buggy(10, 60, true);
assert_eq!(decision, "bypass", "تسريب استجابة خاصة عبر الحافة!");
```

**لماذا فشل هذا الكود؟**
تجاهلت الدالة علم الخصوصية `_is_private` وفحصت فقط `age < max_age`، فأعادت `"fresh"` لاستجابة شخصية (`Cache-Control: private`) بدل تجاوز التخزين المؤقت (`"bypass"`). في عقدة `CDN` مشتركة يعني ذلك تسليم بيانات مستخدم (مثل ترويسة جلسة أو رصيد حساب) لمستخدمين آخرين؛ لذا يجب فحص `is_private` قبل أي قرار صلاحية وإغلاق المسار على `"bypass"` فورًا.

---

## لماذا يعمل هكذا ومتى يتوقف؟

يضمن الجمع بين تصفية `RPKI` وسقف قفزات `DNS` وعزل `private` في `CDN` قرارات حتمية بزمن محصور، لكنه يتوقف عن حماية الجلسات المشفّرة أو النقل متعدد التدفقات وحدها؛ لذلك تتوسّع الدروس التالية إلى **بروتوكول النقل السريع (`QUIC`)** وأمان طبقة النقل (`TLS 1.3`) والوسيط العكسي.

## خطأ شائع

توليد روابط داخل صفحات مخزّنة في `CDN` اعتمادًا على ترويسة غير مدرجة في مفتاح التخزين المؤقت مثل `X-Forwarded-Host`؛ فيستطيع المهاجم تسميم الاستجابة المخزّنة لجميع الزوار لاحقًا.

## توقّع النتيجة

عندما يكون `age == max_age` بالضبط (`60` ثانية) ونافذة `stale-while-revalidate` هي `120` ثانية، هل تقع الاستجابة داخل نافذة التحديث الخلفي؟

```rust
let age = 60u32;
let max_age = 60u32;
let swr = 120u32;
let is_swr = age >= max_age && age < max_age.saturating_add(swr);
println!("swr={is_swr}");
```

<details>
<summary>اضغط لعرض التفسير</summary>

تطبع `swr=true`؛ فعند `age == max_age` تصبح النسخة غير طازجة (`age < max_age` خاطئة)، لكنها تقع داخل نافذة `stale-while-revalidate` (`60 < 180`)، فتُقدَّم النسخة القديمة لحظيًا مع إطلاق تحديث خلفي واحد للأصل.

</details>

## تحدي

أكمل الدوال الثلاث في [`exercises/ex-20-network-edge/src/routing_dns_edge.rs`](../exercises/ex-20-network-edge/src/routing_dns_edge.rs) وتحدي الإنجاز في [`exercises/ex-20-network-edge/src/milestone.rs`](../exercises/ex-20-network-edge/src/milestone.rs)، وأصلح التدريب [`exercises/ex-20-network-edge/drills/02_bgp_rpki_typestate.rs`](../exercises/ex-20-network-edge/drills/02_bgp_rpki_typestate.rs) لفرض التحقق من أصل المسار وقت الترجمة.

بعد اجتياز جميع الاختبارات، قارن حلك بالمرجع الكامل في [`examples/level-20-network-edge/src/routing_dns_edge.rs`](../examples/level-20-network-edge/src/routing_dns_edge.rs).

---

## ملحق التحصين الإنتاجي: حماية التوجيه وأسماء النطاقات والحافة

- **تصفية `BGP` الصارمة:** طبّق `RPKI ROV` مع رفض حالة `Invalid`، واضبط حدًا أقصى للبادئات (`Max-Prefix`) لكل نظير لمنع تسريب المسارات (`Route Leaks`).
- **مقاومة تسميم `CDN`:** طبّع الترويسات الموثوقة عند الحافة، ولا تُدرج أي ترويسة غير مضمونة في الاستجابة المخزّنة، وتجنّب `Vary: *` الذي يُحطّم نسبة الإصابة.
- **حماية محلّل `DNS`:** فعّل **تقييد معدل الاستجابة (`RRL`)**، وارفض بتّات التسميات المحجوزة (`0x40`/`0x80`) مع حدّ صارم لقفزات الضغط وطول الاسم (`<= 255` بايتًا).
- **مراقبة `DNSSEC`:** أتمت تدوير المفاتيح وراقب انتهاء صلاحية `RRSIG` قبل أيام؛ لأن انتهاء التوقيع يعزل النطاق عن المحلّلات المتحقّقة عالميًا فورًا.

**المصادر:** [RFC 4271 (BGP-4)](https://datatracker.ietf.org/doc/html/rfc4271)، [RFC 6811 (RPKI ROV)](https://datatracker.ietf.org/doc/html/rfc6811)، [RFC 1035 (DNS)](https://datatracker.ietf.org/doc/html/rfc1035)، [RFC 4033 (DNSSEC)](https://datatracker.ietf.org/doc/html/rfc4033)، [RFC 9111 (HTTP Caching)](https://datatracker.ietf.org/doc/html/rfc9111)، [RFC 5861 (Stale Content)](https://datatracker.ietf.org/doc/html/rfc5861) | **السابق:** [20.1 العنونة وطبقة الربط وترجمة العناوين](01-ip-link-and-addressing.md) | **التالي:** [20.3 بروتوكولات النقل الحديثة](03-transport-tcp-udp-and-quic.md) | **الدليل:** [دليل المستوى](./README.md)
