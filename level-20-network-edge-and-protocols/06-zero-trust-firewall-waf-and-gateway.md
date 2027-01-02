# 20.6 الجدار الناري، جدار تطبيقات الويب، والثقة الصفرية (`Firewall`، `WAF`، `Zero-Trust`، `Access`، و`Gateway`)

تأمين الحافة الحديثة لم يعد يعتمد على سور واحد يفصل «الداخل الموثوق» عن «الخارج الخطر»؛ بل يجمع بين **الجدار الناري ذي الحالة (`Stateful Firewall`)** على الطبقتين الثالثة والرابعة، و**جدار تطبيقات الويب (`WAF`)** على الطبقة السابعة، ومعمارية **الثقة الصفرية (`Zero-Trust`)** مع **وسيط الوصول المعتمد على الهوية (`Access` / `IAP`)** و**بوابة الخروج الآمنة (`Secure Web / DNS Gateway`)**.

**خريطة الدرس:** تتبّع الجلسات والرفض الافتراضي في الجدار الناري ← الجدار الناري عديم الحالة مقابل ذي الحالة (`Conntrack`) ← جدار تطبيقات الويب (`WAF`) والتطبيع ← الثقة الصفرية (`Zero-Trust`) والوصول المعتمد على الهوية (`Access`) ← بوابة الخروج الآمنة (`Gateway`) والمطابقة صفرية التخصيص ← مقارنة طبقات الحماية ← مثال عملي وخطأ قريب ← لماذا يعمل هكذا ومتى يتوقف؟ ← خطأ شائع ← توقّع النتيجة ← تحدي ← ملحق التحصين الإنتاجي.

## البوابة الأولى: تتبّع الجلسات (`Conntrack`) والرفض الافتراضي عبر بوابة محلية

عندما تصل حزمة واردة من الإنترنت إلى خادمك، كيف يميّز الجدار الناري بين حزمة ردّ مشروعة عائدة إلى اتصال فتحته خوادمك، وحزمة عشوائية يحاول بها مهاجم التسلّل؟

يعمل الجدار الناري كحارس بوابة يحمل دفتر زوّار: لا يسمح لأحد بالعودة إلى المبنى إلا إذا كان خروجه مسجّلًا بالفعل في الدفتر، أما أي زائر غير مسجّل فيُرفض افتراضيًا (**الرفض الافتراضي — `Default-Deny`**).

وعلى مستوى الشبكة، يخزّن **الجدار الناري ذو الحالة (`Stateful Firewall`)** كل اتصال مسموح في **جدول تتبّع الاتصالات (`Conntrack`)** بخماسية العناوين والمنافذ والبروتوكول مع آلة حالة لمصافحة **بروتوكول التحكم في النقل (`TCP`)** الثلاثية (`SynSent` ← `SynReceived` ← `Established`) ومهلة خمول؛ وعند وصول حزمة ردّ واردة تُعكس ثنائية المصدر والوجهة (`(reply_dst, reply_src)`) للتحقق من مطابقتها للجلسة الصادرة القائمة.

في البرنامج التالي نشغّل بوابة فحص حالة محلية فوق `UdpSocket` على `127.0.0.1:0`: يرسل العميل ترويسة حزمة ردّ مكوّنة من 4 بايتات (`reply_src_port = 443`, `reply_dst_port = 50_100`)، فتفكّ البوابة المنفذين وتعكس الثنائية لمطابقتها في جدول الجلسات الصادرة وتعيد القرار عبر الشبكة:

```rust
use std::io;
use std::net::UdpSocket;
use std::thread;

fn matches_outbound_flow(outbound_flows: &[(u16, u16)], reply_src: u16, reply_dst: u16) -> bool {
    let reversed_tuple = (reply_dst, reply_src);
    outbound_flows.contains(&reversed_tuple)
}

fn main() -> io::Result<()> {
    let firewall_socket = UdpSocket::bind("127.0.0.1:0")?;
    let firewall_addr = firewall_socket.local_addr()?;

    let firewall_handle = thread::spawn(move || -> io::Result<()> {
        let outbound_flows = [(50_100u16, 443u16), (50_200, 53)];
        let mut packet_hdr = [0u8; 4];
        let (_, peer_addr) = firewall_socket.recv_from(&mut packet_hdr)?;
        let reply_src_port = u16::from_be_bytes([packet_hdr[0], packet_hdr[1]]);
        let reply_dst_port = u16::from_be_bytes([packet_hdr[2], packet_hdr[3]]);
        let matched = matches_outbound_flow(&outbound_flows, reply_src_port, reply_dst_port);
        let verdict = format!("conntrack_reply_match={matched}");
        firewall_socket.send_to(verdict.as_bytes(), peer_addr)?;
        Ok(())
    });

    let probe_socket = UdpSocket::bind("127.0.0.1:0")?;
    let mut wire_hdr = [0u8; 4];
    wire_hdr[0..2].copy_from_slice(&443u16.to_be_bytes());
    wire_hdr[2..4].copy_from_slice(&50_100u16.to_be_bytes());
    probe_socket.send_to(&wire_hdr, firewall_addr)?;

    let mut reply_buf = [0u8; 64];
    let (reply_len, _) = probe_socket.recv_from(&mut reply_buf)?;
    let reply_text = std::str::from_utf8(&reply_buf[..reply_len]).unwrap_or("");
    println!("{reply_text}");
    // conntrack_reply_match=true

    firewall_handle
        .join()
        .map_err(|_| io::Error::other("firewall thread panicked"))??;
    Ok(())
}
```

**لماذا نعكس المصدر والوجهة عند مطابقة حزمة الردّ؟**
الجلسة الصادرة سُجِّلت من المنفذ المحلي إلى الخادم (`50100 -> 443`)، لذا تأتي حزمة الردّ معكوسة الاتجاه (`443 -> 50100`). عكس الزوج إلى `reversed_tuple` يربط الردّ بالجلسة الأصلية القائمة ويُسقط أي حزمة واردة غير مرتبطة باتصال مفتوح وفق مبدأ الرفض الافتراضي.

---

## 1. الجدار الناري عديم الحالة مقابل ذي الحالة (`Stateless` vs `Stateful`)

إذا فتحت قواعد جدار ناري عديم الحالة (`Stateless`) للسماح بحزم الردّ على **المنافذ غير المميّزة (`Unprivileged Ports` — `1024–65535`)** (التي تقع ضمنها المنافذ المؤقتة للعملاء)، فتحت بالخطأ بابًا واسعًا للهجمات الواردة.

فالمرشّح عديم الحالة يعمل كحارس يقرأ بطاقة كل عابر دون تذكّر من دخل قبل ثانية، بينما يربط ذو الحالة الخروج بالعودة عبر دفتر `Conntrack` مؤقَّت بمهلة خمول. غير أن جدول `Conntrack` محدود السعة في ذاكرة النواة، لذا يحتاج إلى مهل خمول قصيرة وحدود اتصال لمنع استنزافه، إلى جانب تطبيق **ترشيح الخروج (`Egress Filtering`)** لمنع البرمجيات المخترقة من الاتصال بخوادم التحكم الخارجية.

لكن ثمة فخًا تصميميًا شائعًا عند كتابة قرارات الجدار الناري: تمرير عدة قيم منطقية متجاورة (`bool`) لتمثيل حالة `Conntrack` وعلمَي `SYN` و`ACK` وقرار القاعدة (`allow: bool`). هذا ما يُعرف بـ **عمى القيم المنطقية (`Boolean Blindness`)**: إذا بدّل المبرمج موضع `false, true, false` بالخطأ إلى `true, false, false`، يترجم الكود بصمت ويسمح بحزمة حقن جلسة غير مشروعة!

الحل في Rust هو استبدال كل علم منطقي بتعداد نطاق صريح (`FirewallAction` و`ConntrackPresence` و`TcpHandshakeFlags`)؛ فيرفض المترجم أي تبديل في ترتيب المعاملات فورًا بخطأ `E0308`:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FirewallAction {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConntrackPresence {
    Tracked,
    Untracked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpHandshakeFlags {
    BareSyn,
    SynAck,
    Ack,
}

fn evaluate_egress_demo(
    dst_port: u16,
    conntrack: ConntrackPresence,
    flags: TcpHandshakeFlags,
) -> FirewallAction {
    if conntrack == ConntrackPresence::Tracked {
        return FirewallAction::Allow;
    }
    if flags != TcpHandshakeFlags::BareSyn {
        return FirewallAction::Deny;
    }
    if matches!(dst_port, 443 | 53) {
        FirewallAction::Allow
    } else {
        FirewallAction::Deny
    }
}

let new_https = evaluate_egress_demo(443, ConntrackPresence::Untracked, TcpHandshakeFlags::BareSyn);
let established = evaluate_egress_demo(443, ConntrackPresence::Tracked, TcpHandshakeFlags::Ack);
let spoofed = evaluate_egress_demo(443, ConntrackPresence::Untracked, TcpHandshakeFlags::SynAck);
let ssh_out = evaluate_egress_demo(22, ConntrackPresence::Untracked, TcpHandshakeFlags::BareSyn);
println!("https={new_https:?} est={established:?} spoofed={spoofed:?} ssh={ssh_out:?}");
// https=Allow est=Allow spoofed=Deny ssh=Deny
```

**لماذا تمنع تعدادات النطاق الثغرات الصامتة في ترشيح الخروج (`Egress`)؟**
قراءة `ConntrackPresence::Untracked` مع `TcpHandshakeFlags::SynAck` توضّح النية الأمنية فورًا بلا غموض وتمنع تبديل المعاملات وقت التصريف، كما تحصر المنافذ الصادرة على القائمة البيضاء (`443` و`53`) فتمنع أي خدمة مخترقة من فتح نفق **بروتوكول القشرة الآمنة (`SSH`)** عكسي على المنفذ `22` أو حقن جلسة `TCP` خارج `Conntrack`.

وينفّذ [`StatefulFirewall`](../examples/level-20-network-edge/src/zero_trust_security.rs) جدول تتبّع الاتصالات المقيّد بالسعة عبر [`ttl-store`](../examples/ttl-store/) مع تنظيف الجلسات المنتهية.

---

## 2. جدار تطبيقات الويب (`WAF`) والتطبيع ودرجات الشذوذ

قد تمرّ هجمات **حقن `SQL` (`SQLi`)** أو **البرمجة النصية عبر المواقع (`XSS`)** أو اجتياز المسار عبر المنفذ `443` دون أن يراها جدار الطبقة الرابعة؛ فكيف يكشفها `WAF` رغم محاولات التمويه بالترميز المضاعف؟

يعمل `WAF` كمفتش يقرأ نص الرسالة داخل الظرف بعد فتح جميع الأغلفة، لكن إذا تباينت طريقة قراءة المفتش عن طريقة قراءة الخادم الخلفي (**تباين المحلّلات — `Parser Differential`**)، تسلّل الهجوم. ولهذا يظل `WAF` طبقة **دفاع بالعمق (`Defense-in-Depth`)** ترفع كلفة الهجوم وتقيّد المعدل وتجمع **درجات الشذوذ (`Anomaly Scoring`)**، لكنها **لا تغني أبدًا** عن الاستعلامات المعلَّمة (`Parameterized Queries`) وترميز المخرجات في التطبيق نفسه:

```rust
fn double_encoding_detected(raw: &str) -> bool {
    raw.as_bytes().windows(3).any(|window| window == b"%25")
}

let probe = "/uploads/%252e%252e/config.toml";
let normal = "/uploads/summary%202026.pdf";
println!("probe={} normal={}", double_encoding_detected(probe), double_encoding_detected(normal));
// probe=true normal=false
```

**لماذا نكشف `%25` خطيًا بصفر تخصيص قبل التطبيع؟**
يرمّز المهاجم النقطتين `..` إلى `%252e%252e` بحيث يمرّ النص من مرشّح يفكّ الترميز مرة واحدة ثم يفكّه الخادم الخلفي مرة ثانية. فحص `windows(3)` يلتقط الترميز المضاعف في `probe` بزمن خطي دون تعابير نمطية عرضة لاستنزاف المعالج.

وفي المسار الساخن داخل [`inspect_waf_request`](../examples/level-20-network-edge/src/zero_trust_security/waf.rs)، تُطبَّع الطلبات حتى `4 KiB` داخل مخزن مؤقت على المكدّس (`[u8; 4_096]`) دون تخصيص `String` على الكومة، وتُسجَّل القواعد المطابقة في قناع بتّات مكدّسي (`WafMatchedRules`) بدل تخصيص `Vec`.

وتفحص الدالة الداخلية `scan_waf_signatures_single_pass` جميع أنماط الهجوم الاثني عشر (`12` نمطًا: فحصان قبل الحلقة لـ `..` و`/..` وعشرة أنماط داخل تمريرة خطية واحدة):

```rust
const RULE_TRAVERSAL: u8 = 1 << 0;
const RULE_SQLI: u8 = 1 << 1;

fn scan_signatures_mask(canonical: &[u8]) -> u8 {
    let mut mask = 0u8;
    for idx in 0..canonical.len() {
        let rest = &canonical[idx..];
        if (mask & RULE_TRAVERSAL) == 0 && rest.starts_with(b"../") {
            mask |= RULE_TRAVERSAL;
        } else if (mask & RULE_SQLI) == 0 && rest.starts_with(b"union select") {
            mask |= RULE_SQLI;
        }
    }
    mask
}

let hit_mask = scan_signatures_mask(b"/files/../q?x=union select 1");
println!("mask={hit_mask:#b} both={}", hit_mask == (RULE_TRAVERSAL | RULE_SQLI));
// mask=0b11 both=true
```

يجمع قناع البتّات `hit_mask` كل القواعد المطابقة داخل بايت واحد على المكدّس في مسح واحد للبايتات، مما يلغي تخصيصات الكومة بالكامل في المسار الساخن لـ `WAF` حتى مع الحمولة الكاملة البالغة `4 KiB`.

---

## 3. الثقة الصفرية (`Zero-Trust`) ووسيط الوصول المعتمد على الهوية (`Access` / `IAP`)

في الشبكات التقليدية، بمجرد أن يتصل الموظف عبر **الشبكة الخاصة الافتراضية (`VPN`)** يصبح «داخل **الشبكة المحلية (`LAN`)**» ويصل إلى عشرات الخوادم دون تحقق إضافي؛ فإذا اختُرق جهازه تحرّك المهاجم أفقيًا بحرية.

لحلّ ذلك يطلب نموذج الثقة الصفرية عند كل طلب تأكيدًا تشفيريًا قصير العمر — مثل **رمز الويب بصيغة JSON (`JWT`)** أو توقيع **رمز مصادقة الرسالة المعتمد على التجزئة (`HMAC`)** أو شهادة **أمان طبقة النقل المتبادل (`mTLS`)** — يحمل معرّفًا فريدًا للرمز (**`jti`**) لمنع إعادة تشغيله في وقت التشغيل. ومع ذلك يظل هناك خطر برمجي خفي: إذا كان نوع الرمز الموثَّق يشتقّ `Copy` أو `Clone`، فيستطيع كود المعالِج نسخه بصمت وتنفيذ عمليتَين حسّاستَين بالتصريح نفسه.

فبينما يشبه نموذج الشبكة القديمة قلعة لها بوابة واحدة فقط، تعمل **الثقة الصفرية (`Zero-Trust`)** كمبنى بحراسة على باب كل غرفة: يُفحص تصريحك وهويتك وحالة جهازك عند كل طلب جديد (**لا ثقة ضمنية بالموقع الشبكي**)، ثم تُسلَّم قسيمة دخول أُحادية الاستخدام يثقبها الحارس فور العبور فلا تُصوَّر ولا تُقدَّم لباب آخر.

عمليًا يقف **وسيط الوصول المعتمد على الهوية (`Identity-Aware Proxy — IAP`)** أمام التطبيقات الخاصة ليتحقق في كل طلب من توقيع `HMAC` أو `JWT` أو شهادة `mTLS` مع فحص **سلامة الجهاز (`Device Posture`)** ومنع إعادة تشغيل معرّف `jti`.

ولإغلاق فجوة النسخ الصامت داخل شيفرة Rust نفسها، نطبّق قاعدة **القدرة التآلفية أُحادية الملكية (`Affine Move-Only Capability`)** التي تعلّمناها في [`ScopedToken<S>`](../examples/level-06-web-security/src/modern_auth/recovery.rs) ضمن [الدرس 6.1ج: استرداد الحسابات والهوية المؤسسية](../level-06-web-and-application-security/01c-account-recovery-and-enterprise-identity.md).

نحذف `Copy` و`Clone` عمدًا من الرمز الموثّق، ونجعل دالة التنفيذ تستهلكه بالقيمة (`self`)، فيمنع المترجم إعادة استخدامه فورًا بخطأ `E0382`:

```rust
#[derive(PartialEq, Eq)]
enum DeviceStatus {
    Compliant,
    Unencrypted,
}

struct VerifiedPermit<'a> {
    principal: &'a str,
    role: &'a str,
}

impl<'a> VerifiedPermit<'a> {
    fn execute_once<T>(self, action: impl FnOnce(&'a str, &'a str) -> T) -> T {
        action(self.principal, self.role)
    }
}

fn issue_verified_permit<'a>(
    now_secs: u64,
    expires_at_secs: u64,
    posture: DeviceStatus,
    principal: &'a str,
    role: &'a str,
) -> Option<VerifiedPermit<'a>> {
    if now_secs < expires_at_secs && posture == DeviceStatus::Compliant && role == "ops" {
        Some(VerifiedPermit { principal, role })
    } else {
        None
    }
}

let unencrypted = issue_verified_permit(1_000, 1_300, DeviceStatus::Unencrypted, "eng-42", "ops");
let permit = issue_verified_permit(1_000, 1_300, DeviceStatus::Compliant, "eng-42", "ops").unwrap();
let executed = permit.execute_once(|who, role| format!("{who}:{role}"));
// محاولة استخدام permit مرة ثانية هنا تفشل وقت الترجمة بـ E0382 لأن execute_once استهلكته بالقيمة
println!("unencrypted={} executed={executed}", unencrypted.is_some());
// unencrypted=false executed=eng-42:ops
```

**لماذا نجمع بين فحص `jti` وقت التشغيل وحذف `Copy`/`Clone` وقت الترجمة؟**
فحص `jti` عبر `MonotonicReplayStore` يمنع المهاجم الشبكي من إعادة إرسال الطلب الموقّع نفسه مرتين، بينما حذف `Copy` و`Clone` من [`ZeroTrustAccessToken<'a, VerifiedAccess>`](../examples/level-20-network-edge/src/zero_trust_security/gateway.rs) مع دالة الاستهلاك بالقيمة `execute_once(self, ...)` يمنع الشيفرة الداخلية نفسها من مضاعفة تصريح موثّق عبر إجراءات متعددة.

وبهذا تتوحّد قاعدة القدرات أُحادية الاستهلاك بين المستوى 6 والمستوى 20، وتعمل دالة [`evaluate_zero_trust_access`](../examples/level-20-network-edge/src/zero_trust_security/gateway.rs) بصفر تخصيص عبر [`secret-primitives`](../examples/secret-primitives/).

---

## 4. بوابة الخروج الآمنة (`Gateway`) والمطابقة صفرية التخصيص

لا يقلّ تأمين الخروج أهميةً عن تأمين الدخول: كيف تمنع خادمًا أو جهاز موظف من تسريب البيانات إلى نطاق ضار مثل **خادم قيادة وتحكم (`Malware C2`)** دون أن يلتفّ المهاجم بتكبير الأحرف (`EVIL.EXAMPLE`) ودون تخصيص ذاكرة على الكومة (`format!`) لكل استعلام `DNS`؟

تعمل **بوابة الخروج الآمنة (`Gateway`)** كمكتب جمارك للصادرات: تفحص وجهة كل شحنة وتمنع الشحن للجهات المحظورة وتوثّق كل قرار في سجل تدقيق رسمي. وتفرض البوابة سياسات موحّدة على `DNS` و`HTTP` والطبقة الرابعة (`L4`) مع **منع فقدان البيانات (`DLP`)**، وعند فحص النطاقات توحّد حالة الأحرف وتزيل النقطة اللاحقة في **اسم النطاق المؤهّل بالكامل (`FQDN`)** مع التحقق من حدّ النقطة (`.`) **بصفر تخصيص على الكومة**:

```rust
fn is_valid_egress_target(fqdn: &str, port: u16) -> bool {
    let trimmed = fqdn.strip_suffix('.').unwrap_or(fqdn);
    let valid_host = !trimmed.is_empty()
        && trimmed.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        });
    valid_host && matches!(port, 443 | 853)
}

let https_ok = is_valid_egress_target("API.Corp.Internal.", 443);
let multi_dot_denied = is_valid_egress_target("example.com...", 443);
let raw_tcp_denied = is_valid_egress_target("API.Corp.Internal.", 4444);
println!("https_ok={https_ok} multi_dot={multi_dot_denied} raw_tcp={raw_tcp_denied}");
// https_ok=true multi_dot=false raw_tcp=false
```

**لماذا نستخدم `strip_suffix('.')` بدل `trim_end_matches('.')`؟**
لا يُسمح في `FQDN` السليم إلا بنقطة جذرية واحدة فقط في النهاية؛ أمّا `trim_end_matches('.')` فكانت ستبتلع عدة نقاط متتالية مثل `"example.com..."` وتقبل نطاقًا مشوّهًا! إزالة نقطة واحدة بـ `strip_suffix('.')` ثم فحص كل تسمية (`!label.is_empty()`) يرفض النقاط المتتالية بصفر تخصيص، ويقصر الخروج على `443` (`HTTPS`) و`853` (**نظام أسماء النطاقات فوق أمان طبقة النقل (`DoT`)**).

يبث [`OutboundGateway`](../examples/level-20-network-edge/src/zero_trust_security/gateway.rs) كل قرار إلى وجهة تدقيق محدودة السعة (`BoundedRingAuditSink`) بدل `Vec` غير محدود، ويفرض سقوف سعة صريحة على جداول السياسة (`MAX_BLOCKED_SUFFIXES` للواحق النطاقات و`MAX_ALLOWED_PORTS` للمنافذ).

يرفض الباني القابل للفشل [`OutboundGateway::try_new`](../examples/level-20-network-edge/src/zero_trust_security/gateway.rs) أي سياسة تتجاوز هذين السقفين قبل تخصيص `HashSet` بخطأ نوعي واضح (`TooManyBlockedSuffixes` أو `TooManyAllowedPorts`) بفشل مغلق، بينما يقتطع الباني `new` المدخلات ضمن الحدود نفسها.

### مقارنة سريعة بين طبقات حماية الحافة

يبيّن الجدول التالي موقع كل طبقة حماية ودورها وحدودها التشغيلية:

| الطبقة | مستوى الفحص | ما تحمي منه | ما لا تكفي لحمايته وحدها |
| --- | --- | --- | --- |
| **`Stateful Firewall`** | `L3` / `L4` (`IP`، بروتوكول التحكم في النقل (`TCP`)، وبروتوكول حزم البيانات الخفيف (`UDP`)) | حقن الجلسات والمنافذ غير المصرح بها | حمولات `HTTP` المشفّرة عبر المنفذ `443` |
| **`WAF`** | `L7` (`HTTP`) | أنماط `SQLi` و`XSS` والترميز المضاعف | ثغرات منطق الأعمال أو غياب الاستعلامات المعلَّمة |
| **`Zero-Trust Access / IAP`** | هوية + جهاز + طلب (`L7`) | الحركة الأفقية وانتحال الشبكة المحلية | تسريب البيانات الصادر نحو نطاقات خبيثة |
| **`Outbound Gateway`** | خروج `DNS`/`HTTP`/`L4` | الاتصال بـ `C2` وتسريب البيانات (`DLP`) | الهجمات الواردة على التطبيقات العامة |

---

## مثال عملي

في التطبيق العملي لبوابة `Zero-Trust Access`، كيف تجمع فحص الجمهور (`Audience`)، والدور المطلوب، وصلاحية الوقت، وسلامة الجهاز في قرار واحد حتمي بصفر تخصيص؟

تخيّل بوابة غرفة بيانات تشترط أربعة أقفال معًا: بطاقة باسم المبنى الصحيح، وصلاحية دخول الغرفة، وتاريخ سارٍ، وفحص خلوّ الجهاز من المخاطر؛ وسقوط شرط واحد يغلق الباب فورًا. وفي النظام الإنتاجي يسبق فحص هذه الحقول دائمًا تحقق تشفيري ثابت الزمن لتوقيع `HMAC` أو شهادة `mTLS` بحيث لا يُوثق بأي حقل قبل إثبات أصالته:

```rust
struct AccessClaim<'a> {
    audience: &'a str,
    role: &'a str,
    expires_at_secs: u64,
    disk_encrypted: bool,
    mtls_verified: bool,
}

fn access_policy_ok(claim: &AccessClaim<'_>, expected_audience: &str, now_secs: u64) -> bool {
    claim.mtls_verified
        && claim.audience == expected_audience
        && claim.role == "sre"
        && now_secs < claim.expires_at_secs
        && claim.disk_encrypted
}

let valid_claim = AccessClaim {
    audience: "admin.corp.internal",
    role: "sre",
    expires_at_secs: 1_300,
    disk_encrypted: true,
    mtls_verified: true,
};
let wrong_aud_claim = AccessClaim { audience: "billing.corp.internal", ..valid_claim };
let ok = access_policy_ok(&valid_claim, "admin.corp.internal", 1_000);
let cross_app = access_policy_ok(&wrong_aud_claim, "admin.corp.internal", 1_000);
let expired = access_policy_ok(&valid_claim, "admin.corp.internal", 1_300);
println!("ok={ok} cross_app={cross_app} expired={expired}");
// ok=true cross_app=false expired=false
```

**لماذا نفحص `audience` و`mtls_verified` و`now_secs < expires_at_secs` معًا؟**
بدون ربط التأكيد بجمهور محدد (`expected_audience`)، يمكن إعادة استخدام رمز صالح لتطبيق `billing.corp.internal` ضد لوحة `admin.corp.internal` (**هجوم الخلط بين التطبيقات**). كما أن `now_secs < claim.expires_at_secs` يرفض الرمز لحظة انتهاء عمره تمامًا (`1300 < 1300` خاطئة)، ويعمل القرار كاملًا على مراجع مقترضة بصفر تخصيص على الكومة.

### خطأ قريب

قبول طلب في بوابة الثقة الصفرية لمجرّد أن عنوان المصدر داخل الشبكة المحلية (`10.0.0.0/8`) دون تحقق من التوقيع التشفيري وحالة الجهاز يهدم نموذج الثقة الصفرية بالكامل:

```rust
// ❌ [runtime] الثقة الضمنية بعنوان الشبكة المحلية تتجاوز التحقق التشفيري في Zero-Trust
fn authorize_buggy(is_lan_ip: bool, hmac_verified: bool) -> bool {
    is_lan_ip || hmac_verified
}
let granted = authorize_buggy(true, false);
assert!(!granted, "لا يجوز منح الوصول بناءً على عنوان LAN وحده دون تحقق تشفيري!");
```

**لماذا فشل هذا الكود؟**
استخدمت الدالة عامل `||` فسمحت بمرور الطلب فور كون مصدره داخل الشبكة المحلية (`is_lan_ip == true`) رغم فشل التحقق التشفيري (`hmac_verified == false`). هذا يكسر المبدأ الجوهري للثقة الصفرية (لا ثقة ضمنية بالموقع الشبكي) ويسمح لأي جهاز مخترق داخل الشبكة بالتحرك أفقيًا دون مصادقة.

---

## لماذا يعمل هكذا ومتى يتوقف؟

تكامل الجدار الناري ذي الحالة مع `WAF` ووسيط `Zero-Trust Access` وبوابة الخروج يُنشئ دفاعًا متعدد الطبقات يقلّل سطح الهجوم ويمنع الحركة الأفقية، لكنه يتوقف عن الحماية إذا مُنحت قواعد سماح فضفاضة (`0.0.0.0/0`) أو استُخدمت تأكيدات وصول طويلة العمر بلا تدوير مفاتيح أو أُهمل إصلاح الثغرات البرمجية داخل التطبيق نفسه.

## خطأ شائع

الاعتماد على `WAF` وحده لحماية التطبيق من حقن `SQL` أو `XSS` مع ترك استعلامات نصية مجمّعة في الخادم الخلفي؛ لأن أي تباين بسيط في الترميز أو المحلّل قد يمرّ من `WAF` ويخترق قاعدة البيانات مباشرةً.

## توقّع النتيجة

تتحقق بوابة `Zero-Trust Access` من نافذة صلاحية تأكيد وصول قصير العمر (`not_before` و`expires_at`) مع هامش انحراف ساعة (`skew_secs = 5`). ماذا تطبع الشيفرة التالية للحالات الثلاث؟

```rust
fn assertion_window_valid(
    now_secs: u64,
    not_before: u64,
    expires_at: u64,
    skew_secs: u64,
) -> bool {
    if not_before >= expires_at {
        return false;
    }
    let earliest_ok = not_before.saturating_sub(skew_secs);
    let latest_ok = expires_at.saturating_add(skew_secs);
    now_secs >= earliest_ok && now_secs < latest_ok
}

let slight_skew = assertion_window_valid(997, 1_000, 1_300, 5);
let past_grace = assertion_window_valid(1_305, 1_000, 1_300, 5);
let inverted = assertion_window_valid(1_100, 1_300, 1_000, 5);
println!("slight_skew={slight_skew} past_grace={past_grace} inverted={inverted}");
```

<details>
<summary>اضغط لعرض التفسير</summary>

تطبع `slight_skew=true past_grace=false inverted=false`:
- `slight_skew=true` لأن `now_secs = 997` يقع ضمن هامش الانحراف المسموح قبل `not_before` (`1000 - 5 = 995`).
- `past_grace=false` لأن الحد الأعلى حصري (`now_secs < 1305`)، فلا يُقبل التأكيد فور بلوغ نهاية مهلة الانحراف.
- `inverted=false` لأن التأكيد المشوّه الذي فيه `not_before >= expires_at` يُرفض فورًا (`Fail-Closed`) قبل تطبيق أي هامش انحراف.

</details>

## تحدي

أكمل الدوال الثلاث في [`exercises/ex-20-network-edge/src/zero_trust_security.rs`](../exercises/ex-20-network-edge/src/zero_trust_security.rs): نفّذ قرار الجدار الناري ذي الحالة بالأنواع الصريحة (`FirewallAction` و`ConntrackPresence` و`TcpHandshakeFlags` دون أي `bool` خام)، ودرجة شذوذ `WAF`، وبوابة الخروج الآمنة.

ثم أصلح تدريب المترجم [`exercises/ex-20-network-edge/drills/05_zero_trust_access_typestate.rs`](../exercises/ex-20-network-edge/drills/05_zero_trust_access_typestate.rs) لفرض تحقق الهوية قبل تمرير الطلب للتطبيق الخاص.

بعد اجتياز الاختبارات، قارن حلك بالتنفيذ المرجعي الكامل في:

- [`examples/level-20-network-edge/src/zero_trust_security.rs`](../examples/level-20-network-edge/src/zero_trust_security.rs) — الجدار الناري ذو الحالة عبر `FirewallRule` و`FirewallAction` و`TrafficDirection` و`ConntrackEntry` و`ConntrackState` و`PacketMeta` و`AccessDenyReason`، مع قرار التصفية `WafVerdict` في [`examples/level-20-network-edge/src/zero_trust_security/waf.rs`](../examples/level-20-network-edge/src/zero_trust_security/waf.rs).
- [`examples/level-20-network-edge/src/zero_trust_security/tcp_fsm.rs`](../examples/level-20-network-edge/src/zero_trust_security/tcp_fsm.rs) — آلة حالة المصافحة الثلاثية الصارمة وعلامة حالتها `TcpStateMarker`.
- [`examples/level-20-network-edge/src/zero_trust_security/gateway.rs`](../examples/level-20-network-edge/src/zero_trust_security/gateway.rs) — بوابة الخروج الآمنة والتحقق عبر `GatewayAuditRecord` و`AuditSink` و`DomainCategory` و`DevicePosture` و`SignedAccessRequest` و`ZeroTrustVerifier` وسمة الحالة `AccessAuthState` مع `UnauthenticatedAccess`.
  - تُمرَّر مدخلات الإصدار والشبكة عبر الهيكلين المقترضين `AccessAssertionInput` و`SignedAccessWireParts` بحقول مسمّاة وبصفر تخصيص إضافي.
- [`examples/ttl-store/src/replay.rs`](../examples/ttl-store/src/replay.rs) — مخزن منع إعادة التشغيل الرتيب (`MonotonicReplayStore`) الذي يحمي تذاكر الجلسات ومعرّفات الرموز من هجمات تراجع ساعة النظام عبر علامة مائية رتيبة (`MonotonicWatermark`).

---

## ملحق التحصين الإنتاجي: بوابة الحافة والثقة الصفرية

- **جدار ناري بالرفض الافتراضي:** فعّل الرفض الافتراضي للدخول والخروج (`Ingress`/`Egress`)، وحدّد سقف جدول `Conntrack` ومهل الخمول لمنع استنزاف الذاكرة.
- **تطبيع `WAF` قبل القواعد:** طبّع الترميز المئوي والمسارات وارفض بايت الصفر `%00` قبل تقييم القواعد، واجعل `WAF` طبقة مساندة لا بديلًا عن الاستعلامات المعلَّمة.
- **تأكيدات وصول قصيرة العمر ومنع الإعادة الرتيب:** أصدِر تأكيدات `Access` بعمر دقائق ومقيدة بالجمهور (`Audience`) والدور ومربوطة بشهادة `mTLS` وحالة الجهاز، واحمِ سجل منع إعادة الرموز بعلامة مائية رتيبة تمنع إحياء التذاكر المقَلَّمة عند تراجع ساعة النظام.
- **تدقيق الخروج:** سجّل كل محاولة خروج مرفوضة مع عنوان المصدر والنطاق والمنفذ لاكتشاف تسريب البيانات مبكرًا.

**المصادر:** [NIST SP 800-207 (Zero Trust Architecture)](https://csrc.nist.gov/pubs/sp/800/207/final)، [OWASP Top Ten](https://owasp.org/www-project-top-ten/)، [RFC 8705 (OAuth 2.0 mTLS)](https://datatracker.ietf.org/doc/html/rfc8705) | **السابق:** [20.5 أمان طبقة النقل، التشفير ما بعد الكمّي، والأنفاق المشفّرة](05-tls-pqc-and-tunnels.md) | **التالي:** [20.7 استدعاء الإجراء البعيد وبروتوكول النشر الخفيف (`RPC`، `XML-RPC`، `gRPC`، و`MQTT`)](07-rpc-grpc-xmlrpc-and-mqtt.md) | **الدليل:** [دليل المستوى](./README.md)
