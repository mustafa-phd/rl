//! المرجع العملي للمستوى 20: الشبكات، البنية الطرفية، والبروتوكولات (الموجتان 1 و 2: الدروس 20.1–20.5).
//!
//! يضمّ هذا المشروع خمس وحدات عملية تحت `#![forbid(unsafe_code)]`:
//! - `ip_link`: عنونة `IPv4`/`IPv6` وتطابق `CIDR`، جدول جيران `ARP`/`NDP` مقاوم للانتحال،
//!   محلّل رسائل `ICMP`/`ICMPv6` و`PMTUD`، جدول عقود `DHCP`/`DHCPv6`، ومحرّك ترجمة `NAT`/`PAT`/`CGNAT`.
//! - `routing_dns_edge`: اختيار أفضل مسار `BGP` مع كشف الحلقات وتحقق `RPKI`/`ROA`،
//!   اختيار نقطة حضور `Anycast` متّسق التجزئة، فكّ ترميز `DNS QNAME` محمي من حلقات مؤشّر الضغط،
//!   سلسلة ثقة `DNSSEC` تشفيرية، وذاكرة تخزين مؤقت طرفية `CDN` مع `Cache-Control` و`Vary` ودرع الأصل.
//! - `transport`: آلة حالة مصافحة `TCP` و`SYN Cookie`، وحارس تضخيم `UDP`، و`QUIC` (`VarInt`، تعدد التدفقات، الهجرة، `0-RTT`).
//! - `http_edge`: مدقّق تأطير `HTTP/1.1`، حارس `HTTP/2 Rapid Reset`، مطهّر الوسيط العكسي، وموازن أحمال `L7` (`P2C` + التجزئة المتسقة).
//! - `tls_pqc_tunnels`: حارس خفض `TLS 1.3`، دامج `X25519+ML-KEM-768`، موجّه `WireGuard`، وحاسبة `MTU` وسياسة `WARP/MASQUE`.

#![forbid(unsafe_code)]

pub mod http_edge;
pub mod ip_link;
pub mod routing_dns_edge;
pub mod tls_pqc_tunnels;
pub mod transport;
