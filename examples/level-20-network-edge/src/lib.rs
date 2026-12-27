//! المرجع العملي للمستوى 20: الشبكات، البنية الطرفية، والبروتوكولات (المستوى الكامل: الدروس 20.1–20.8).
//!
//! يضمّ هذا المشروع ثماني وحدات عملية تحت `#![forbid(unsafe_code)]`:
//! - `ip_link`: عنونة `IPv4`/`IPv6` وتطابق `CIDR`، جدول جيران `ARP`/`NDP` مقاوم للانتحال،
//!   محلّل رسائل `ICMP`/`ICMPv6` و`PMTUD`، جدول عقود `DHCP`/`DHCPv6`، ومحرّك ترجمة `NAT`/`PAT`/`CGNAT`.
//! - `routing_dns_edge`: اختيار أفضل مسار `BGP` مع كشف الحلقات وتحقق `RPKI`/`ROA`،
//!   اختيار نقطة حضور `Anycast` متّسق التجزئة، فكّ ترميز `DNS QNAME` محمي من حلقات مؤشّر الضغط،
//!   سلسلة ثقة `DNSSEC` تشفيرية، وذاكرة تخزين مؤقت طرفية `CDN` مع `Cache-Control` و`Vary` ودرع الأصل.
//! - `transport`: آلة حالة مصافحة `TCP` و`SYN Cookie`، وحارس تضخيم `UDP`، و`QUIC` (`VarInt`، تعدد التدفقات، الهجرة، `0-RTT`).
//! - `http_edge`: مدقّق تأطير `HTTP/1.1`، حارس `HTTP/2 Rapid Reset`، مطهّر الوسيط العكسي، وموازن أحمال `L7` (`P2C` + التجزئة المتسقة).
//! - `tls_pqc_tunnels`: حارس خفض `TLS 1.3`، دامج `X25519+ML-KEM-768`، موجّه `WireGuard`، وحاسبة `MTU` وسياسة `WARP/MASQUE`.
//! - `zero_trust_security`: جدار ناري ذو حالة (`Conntrack`)، محرّك تطبيع وشذوذ `WAF`، مقيّم وصول `Zero-Trust` موقّع بـ `HMAC-SHA256`، وبوابة خروج آمنة.
//! - `rpc_mqtt`: محلّل `XML-RPC` محصّن ضد `XXE`/`Billion Laughs`، تأطير `Protobuf`/`gRPC` مع المواعيد النهائية، ومطابق موضوعات `MQTT` و`QoS 0/1/2` و`ACL`.
//! - `cloud_primitives`: طابور دائم مع مهلة ظهور و`DLQ`، محرّك سير عمل دائم (`Replay` + `Saga`)، ومخزن كائنات `S3` مع توقيع `SigV4` المسبق.

#![forbid(unsafe_code)]

pub mod cloud_primitives;
pub mod http_edge;
pub mod ip_link;
pub mod routing_dns_edge;
pub mod rpc_mqtt;
pub mod tls_pqc_tunnels;
pub mod transport;
pub mod zero_trust_security;
