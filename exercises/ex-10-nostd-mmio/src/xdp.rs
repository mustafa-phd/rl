//! التمرين 5 (درس 10.4): مرشّح حزم `XDP` بفحوصات حدود eBPF Verifier الصريحة
//! وتتبع محدود لترويسات امتداد IPv6 بسياسة الإغلاق الآمن (`Fail-Closed`).

/// قرار مرشّح `XDP` عند بطاقة الشبكة.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XdpAction {
    Pass,
    Drop,
}

pub const ETH_HLEN: usize = 14;
pub const VLAN_TAG_LEN: usize = 4;
pub const MAX_VLAN_TAGS: usize = 2;
pub const IPV4_MIN_HLEN: usize = 20;
pub const IPV6_HLEN: usize = 40;
/// طول ترويسة شظية IPv6 (`Fragment Header`, RFC 8200) بالبايت.
pub const IPV6_FRAG_HLEN: usize = 8;
/// الحد الأقصى لترويسات امتداد IPv6 المسموح بتتبّعها قبل الإسقاط بسياسة Fail-Closed.
pub const MAX_IPV6_EXT_HEADERS: usize = 4;
pub const L4_PORTS_LEN: usize = 4;
/// الحد الأدنى لطول ترويسة TCP الأساسية بالبايت (RFC 9293).
pub const TCP_MIN_HLEN: usize = 20;
/// الحد الأدنى لطول ترويسة UDP بالبايت (RFC 768).
pub const UDP_MIN_HLEN: usize = 8;
/// الحد الأدنى لطول ترويسة ICMPv4 أو ICMPv6 بالبايت (RFC 792 / RFC 4443: 8 بايت).
pub const ICMP_MIN_HLEN: usize = 8;
/// الحد الأدنى لطول حمولة ARP لـ Ethernet/IPv4 (RFC 826: 28 بايت بعد ترويسة Ethernet/VLAN).
pub const ARP_MIN_HLEN: usize = 28;
pub const ETH_P_IPV4: u16 = 0x0800;
/// معرّف EtherType لبروتوكول ARP (مسموح به صراحةً ضمن قائمة غير-IP البيضاء).
pub const ETH_P_ARP: u16 = 0x0806;
pub const ETH_P_8021Q: u16 = 0x8100;
pub const ETH_P_8021AD: u16 = 0x88A8;
/// معرّف EtherType لوسم QinQ القديم (`0x9100`).
pub const ETH_P_QINQ1: u16 = 0x9100;
/// معرّف EtherType لـ MPLS Unicast (`0x8847`) — بروتوكول غير مسموح به يُسقَط وفق سياسة Fail-Closed.
pub const ETH_P_MPLS_UC: u16 = 0x8847;
/// معرّف EtherType لـ PPPoE Session (`0x8864`) — بروتوكول غير مسموح به يُسقَط وفق سياسة Fail-Closed.
pub const ETH_P_PPP_SES: u16 = 0x8864;
pub const ETH_P_IPV6: u16 = 0x86DD;
/// رقم ترويسة امتداد IPv6 `Hop-by-Hop Options`.
pub const IPPROTO_HOPOPTS: u8 = 0;
/// رقم بروتوكول ICMPv4 (مسموح به صراحةً فوق IPv4 ضمن القائمة البيضاء).
pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
/// رقم ترويسة امتداد IPv6 `Routing`.
pub const IPPROTO_ROUTING: u8 = 43;
/// رقم ترويسة امتداد IPv6 `Fragment`.
pub const IPPROTO_FRAGMENT: u8 = 44;
/// رقم ترويسة IPsec `ESP` المعتمة (تُسقَط Fail-Closed لعدم إمكانية فحص L4).
pub const IPPROTO_ESP: u8 = 50;
/// رقم ترويسة IPsec `AH` المعتمة (تُسقَط Fail-Closed).
pub const IPPROTO_AH: u8 = 51;
/// رقم بروتوكول ICMPv6 (مسموح به صراحةً فوق IPv6 ضمن القائمة البيضاء).
pub const IPPROTO_ICMPV6: u8 = 58;
/// رقم ترويسة امتداد IPv6 `Destination Options`.
pub const IPPROTO_DSTOPTS: u8 = 60;
pub const BLOCKED_PORTS: [u16; 2] = [23, 2323];

/// رشّح حزمة شبكة خام وفق قيود مدقّق eBPF (حساب إزاحات محروس من الفيضان، حلقات محدودة،
/// سياسة إغلاق آمن **Fail-Closed** للترويسات المبتورة/المشوّهة والأنفاق وتجاوز الامتدادات، وبلا `panic!`).
///
/// يمرّ الفحص بأربع مراحل متتابعة؛ أي فشل في مرحلة واحدة يُسقِط الحزمة فورًا (`XdpAction::Drop`):
///
/// 1. **Ethernet (`ETH_HLEN = 14`) ووسوم VLAN/QinQ (`MAX_VLAN_TAGS = 2`):**
///    - الإطار الأقصر من `14` بايت يُسقَط (`Drop`)؛ يُقرأ `EtherType` بترتيب الشبكة (Big-Endian) عند `12..14`.
///    - تُقشَّر حتى وسمين (`VLAN_TAG_LEN = 4` لكل وسم) من `0x8100` (`802.1Q`) أو `0x88A8` (`802.1ad`)
///      أو `0x9100` (`QinQ` القديم)؛ أي وسم مبتور أو تكديس يتجاوز وسمين يُسقَط (`Drop`).
/// 2. **قائمة `EtherType` المغلقة (`Fail-Closed`):**
///    - يُمرَّر `ETH_P_ARP` (`0x0806`) فقط بشرط اكتمال `ARP_MIN_HLEN = 28` بايت بعد Ethernet/VLAN (`RFC 826`)، وإلا `Drop`.
///    - تُوجَّه `ETH_P_IPV4` (`0x0800`) و`ETH_P_IPV6` (`0x86DD`) إلى فحص الطبقة الثالثة أدناه.
///    - أي `EtherType` غير مدرج (مثل `MPLS = 0x8847` أو `PPPoE = 0x8864`) يُسقَط (`Drop`).
/// 3. **الطبقة الثالثة (`L3`) وتقييد الشريحة والشظايا وامتدادات IPv6:**
///    - **`ETH_P_IPV4`:** يشترط `IPV4_MIN_HLEN = 20` و`version == 4` و`IHL >= 5`، و`total_length >= IHL * 4`
///      و`offset + total_length <= pkt.len()`، مع قصّ تحليل L4 داخل `offset..offset + total_length` فقط
///      لمنع قراءة حشو Ethernet الصفري.
///      - **قواعد الشظايا (RFC 791):** تُرفَض كل شظية غير أولية (`(flags_frag & 0x1FFF) != 0`).
///        وعند الشظية الأولية مع تفعيل `MF = 1` (`0x2000`, `frag_offset == 0`)، يجب أن يكون طول حمولة
///        الشظية (`total_length - IHL * 4`) مضاعفًا موجبًا لـ `8` بايت (`> 0 && % 8 == 0`) وإلا `Drop`؛
///        أما `DF` (`0x4000`) والبتّ المحجوز مع `frag_offset == 0` فتُقبل طبيعيًا.
///      - **قائمة البروتوكولات البيضاء:** لغير `TCP`/`UDP` يُمرَّر `IPPROTO_ICMP` (`1`) فقط بشرط اكتمال
///        `ICMP_MIN_HLEN = 8` بايت، وتُسقَط IPsec (`50`/`51`) والأنفاق (`4`/`41`/`47`) وأي بروتوكول آخر.
///    - **`ETH_P_IPV6`:** يشترط `IPV6_HLEN = 40` و`version == 6` و`offset + 40 + payload_length <= pkt.len()`،
///      مع قصّ تتبّع الامتدادات وتحليل L4 بهذه الشريحة فقط.
///      - **تتبّع الامتدادات (`MAX_IPV6_EXT_HEADERS = 4`):**
///        - `IPPROTO_HOPOPTS` (`0`): يُقبل في التكرار `0` فقط (`RFC 8200 §4.1`) ويُسقَط في أي موضع لاحق.
///        - `IPPROTO_ROUTING` (`43`): وفق `RFC 5095` و`RFC 8200 §4.4` تُرفَض **كل** ترويسة توجيه تحمل
///          `segments_left > 0` مهما كان `routing_type` (بما يشمل `RH0` و`RH2` وأي نوع غير معروف)؛
///          تُمرَّر ترويسة التوجيه فقط عندما يكون `segments_left == 0`.
///        - `IPPROTO_DSTOPTS` (`60`): طول `(hdr_ext_len + 1) * 8`.
///        - `IPPROTO_FRAGMENT` (`44`, طول `IPV6_FRAG_HLEN = 8`, `RFC 8200 §4.5`): يُسمح بترويسة `Fragment`
///          واحدة على الأكثر في الحزمة ويُسقَط أي تكرار لها (`nh=44 -> 44`) فورًا. وتُرفَض كل شظية غير أولية
///          (`(frag[2..4] & 0xFFF8) != 0`). وعند الشظية الأولية مع `M = 1` (`0x0001`) يجب أن يكون طول
///          الحمولة المتبقية بعد ترويسة الشظية مضاعفًا موجبًا لـ `8` بايت (`> 0 && % 8 == 0`) وإلا `Drop`.
///        - يُسقَط أي امتداد مبتور أو تجاوز 4 ترويسات أو `ESP`/`AH` (`50`/`51`) أو امتدادات `RFC 7045`
///          (`135`/`139`/`140`) أو الأنفاق (`4`/`41`/`47`).
///      - **قائمة البروتوكولات البيضاء:** لغير `TCP`/`UDP` يُمرَّر `IPPROTO_ICMPV6` (`58`) فقط بشرط اكتمال
///        `ICMP_MIN_HLEN = 8` بايت داخل `payload_length`.
/// 4. **الطبقة الرابعة (`L4` لـ `TCP`/`UDP`):**
///    - لا يكفي وجود `L4_PORTS_LEN = 4` بايت فقط؛ يجب اكتمال الحد الأدنى المعياري لترويسة البروتوكول داخل
///      حدود L3 المعلنة: `TCP_MIN_HLEN = 20` بايت لـ `TCP` (`RFC 9293`) و`UDP_MIN_HLEN = 8` بايت لـ `UDP`
///      (`RFC 768`)، وإلا `Drop`.
///    - **تحقق حقول الطول الداخلية (`RFC 9293 §3.1` و`RFC 768`):**
///      - في `TCP`: يجب أن يكون حقل `data_offset` (أعلى 4 بتّات من البايت 12 في ترويسة TCP) مساويًا لـ `5` على الأقل
///        (`data_offset >= 5`) وألا يتجاوز `data_offset * 4` الطول المتبقي من حزمة L3 (`data_offset * 4 <= remaining`)،
///        مع حساب محروس من الفيضان، وإلا `Drop`.
///      - في `UDP`: حقل `length` (البايتان `4..6` في ترويسة UDP بترتيب Big-Endian) يعبّر عن طول رزمة UDP الكاملة:
///        في الحزمة الكاملة أو الشظية الذرية (`MF = 0` / `M = 0`) يجب أن يحقّق `UDP_MIN_HLEN <= length <= remaining`؛
///        أما في الشظية الأولية المتبوعة بشظايا (`MF = 1` أو `M = 1`) فيجب أن يتجاوز الطول المتبقي
///        (`length > remaining`) وإلا `Drop`.
///    - يُطبَّق الحظر على منفذ الوجهة فقط (`dst_port` في البايتَين `2..4` من ترويسة L4) مقابل `BLOCKED_PORTS`.
#[must_use = "يجب تنفيذ قرار مرشّح XDP (Pass/Drop) وعدم تجاهله"]
#[expect(unused_variables, reason = "تمرين بداية غير محلول حتى يكمله المتعلّم")]
pub fn xdp_filter_packet(pkt: &[u8]) -> XdpAction {
    todo!(
        "نفّذ مرشّح XDP وفق ثوابت البروتوكول والأمان وتتبع امتدادات IPv6 بسياسة Fail-Closed وبلا panic!"
    )
}
