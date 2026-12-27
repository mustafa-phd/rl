//! # مختبر المستوى 20: شبكات الحافة وبروتوكولات الإنترنت (`Network Edge & Protocols`)
//!
//! الهدف: بناء نواة نقية خالية من `unsafe` وبصفر تبعيات تشغيل خارجية تُجسّد مفاهيم الدروس 20.1–20.8:
//! 1. **وحدة `ip_link` (درس 20.1):** مطابقة `CIDR`، كشف نطاق `CGNAT` (`100.64.0.0/10` وفق `RFC 6598`)،
//!    استخراج `MTU` من حزم `ICMP`/`ICMPv6` لاكتشاف `PMTUD`، وحجز منافذ `CGNAT` بأمان.
//! 2. **وحدة `routing_dns_edge` (درس 20.2):** اختيار أفضل مسار `BGP` مع رفض حلقات `AS-PATH` و `RPKI Invalid`،
//!    وفك أسماء `DNS` (`RFC 1035`) بحماية ضد حلقات مؤشرات الضغط، وتقييم سياسات التخزين المؤقت في `CDN`.
//! 3. **وحدة `transport` (درس 20.3):** فك `QUIC VarInt`، حارس تضخيم `UDP`، وحارس إعادة تشغيل `QUIC 0-RTT`.
//! 4. **وحدة `http_edge` (درس 20.4):** التحقق من تأطير `HTTP/1.1`، تطهير `X-Forwarded-For`، وموازن أحمال `P2C`.
//! 5. **وحدة `tls_pqc_tunnels` (درس 20.5):** حارس خفض `TLS 1.3`، توجيه `WireGuard AllowedIPs`، وحاسبة `MTU` للأنفاق.
//! 6. **وحدة `zero_trust_security` (درس 20.6):** الجدار الناري ذو الحالة، كاشف شذوذ `WAF`، وبوابة الخروج الآمنة.
//! 7. **وحدة `rpc_mqtt` (درس 20.7):** صدّ `XXE` في `XML-RPC`، فكّ `Protobuf VarInt`، ومطابقة موضوعات `MQTT` وحماية `$SYS`.
//! 8. **وحدة `cloud_primitives` (درس 20.8):** قرار الطابور و`DLQ`، تعويض `Saga`، وحارس نطاق روابط `S3` المسبقة التوقيع.
//! 9. **تحدي الإنجاز المعماري (`milestone`):** بوابة حافة متكاملة تجمع اختيار المسار والتحقق من `MTU`
//!    وفك اسم `DNS` وقرار التخزين المؤقت في مسار واحد خالٍ من `panic!`.
//! 10. **تدريبات تشخيص المترجم (`drills/`):** ستة ملفات مستقلة تفشل عمدًا وقت الترجمة لتثبيت حراسة
//!     الثوابت بخصوصية الحقل وآلات الحالة الخطّية.
//!
//! شغّل الاختبارات من داخل مجلد `exercises/`:
//! ```text
//! cargo test -p ex-20-network-edge
//! ```

#![forbid(unsafe_code)]

pub mod cloud_primitives;
pub mod http_edge;
pub mod ip_link;
pub mod milestone;
pub mod routing_dns_edge;
pub mod rpc_mqtt;
pub mod tls_pqc_tunnels;
pub mod transport;
pub mod zero_trust_security;
