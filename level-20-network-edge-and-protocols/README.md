# المستوى 20: شبكات الحافة وبروتوكولات الإنترنت (`Network Edge & Protocols`)

مسار تخصّصي مستقل مبني على **Rust 2024** (**`rustc 1.100.1+`**) يأخذك من عناوين الحزم وطبقة الربط والتوجيه العالمي إلى بروتوكولات النقل الحديثة: بروتوكول التحكم في النقل (`TCP`) وبروتوكول حزم البيانات الخفيف (`UDP`) وبروتوكول النقل السريع المشفّر فوق UDP (`QUIC`).

يمتد المسار كذلك إلى `HTTP` والوسيط العكسي وموازن الأحمال وأمان طبقة النقل (`TLS 1.3`) والتشفير الهجين ما بعد الكمّي (`PQC`) والأنفاق المشفّرة (`WireGuard` و`OpenVPN` و`IPsec` و`WARP`) بنماذج Rust نقية خالية من `unsafe`.

> **الموجتان الأولى والثانية (`Wave 1 + Wave 2`):** يضمّ المسار الآن الدروس الخمسة `20.1`–`20.5` مع الحزمة المرجعية [`examples/level-20-network-edge`](../examples/level-20-network-edge/) ومختبر البداية [`exercises/ex-20-network-edge`](../exercises/ex-20-network-edge/)، بينما تبيّن خارطة الطريق أدناه المنهج الكامل للدروس الثمانية (`20.1`–`20.8`).

## المنهج المرتّب (5 دروس)

| # | الدرس | الموضوعات المحورية |
| --- | --- | --- |
| **20.1** | [العنونة وطبقة الربط وترجمة العناوين (`IP`, `CIDR`, `ARP`/`NDP`, `ICMP`/`PMTUD`, `DHCP`, `NAT`/`CGNAT`)](01-ip-link-and-addressing.md) | `IPv4`/`IPv6`، مطابقة `CIDR`، اكتشاف الجيران `ARP`/`NDP` وحمايته، اكتشاف وحدة النقل القصوى `PMTUD` عبر `ICMP`/`ICMPv6`، `DHCP`/`DHCPv6`/`SLAAC`، وترجمة `NAT`/`PAT`/`CGNAT` (`RFC 6598` و`RFC 4787`). |
| **20.2** | [التوجيه العالمي، أسماء النطاقات، وحافة الشبكة (`BGP`/`RPKI`, `Anycast`, `DNS`/`DNSSEC`, `CDN`)](02-routing-dns-and-edge.md) | خوارزمية قرار `BGP` (`LocalPref`, `AS-PATH`, `MED`) ومنع الاختطاف بـ `RPKI`/`ROA`، الإرسال الأقرب `Anycast` وتحديات تعدد المسارات متساوي الكلفة (`ECMP`)، محلّل `DNS` (`RFC 1035`) المحمي من حلقات الضغط، سلسلة ثقة `DNSSEC`، وهندسة التخزين المؤقت في `CDN`. |
| **20.3** | [بروتوكولات النقل الحديثة (`TCP`، `UDP`، و`QUIC`)](03-transport-tcp-udp-and-quic.md) | المصافحة الثلاثية وأرقام التتابع، النافذة المنزلقة والتحكم في الازدحام (`AIMD`/`CUBIC`/`BBR`)، `TIME_WAIT` و`SYN Cookies`، حدود أقصى وحدة نقل (`MTU`) وصدّ تضخيم `UDP`، و`QUIC` (`RFC 9000`: تعدد التدفقات، `1-RTT`/`0-RTT` ومنع إعادة التشغيل، هجرة `Connection ID`، ورمز `Retry`). |
| **20.4** | [بروتوكولات الويب والوسيط العكسي وموازن الأحمال (`HTTP/1.1`، `HTTP/2`، `HTTP/3`، `Reverse Proxy`، و`Load Balancer`)](04-http-proxies-and-load-balancing.md) | تأطير `HTTP/1.1` ومنع تهريب `CL.TE`/`TE.CL`، `HTTP/2` وصدّ `Rapid Reset` و`HTTP/3` (`QPACK`)، الوسيط العكسي وتجريد `Hop-by-Hop` وحدود `Forwarded`/`X-Forwarded-For`، وموازن الأحمال (`L4`/`DSR` مقابل `L7`، `P2C`، التجزئة المتسقة، طرد الشواذ، والتصريف الهادئ). |
| **20.5** | [أمان طبقة النقل، التشفير ما بعد الكمّي، والأنفاق المشفّرة (`TLS 1.3`، `PQC`، `WireGuard`، `OpenVPN`، `IPsec`، و`WARP`)](05-tls-pqc-and-tunnels.md) | `TLS 1.3` (`RFC 8446`، حارس خفض الإصدار، `SNI`/`ALPN`)، التشفير الهجين `X25519MLKEM768` (وفق معيار المعالجة الفيدرالي للمعايير `NIST FIPS 203`) وتجزئة `ClientHello`، أساسيات الأنفاق و`WireGuard` (`Noise_IKpsk2` و`Cryptokey Routing`)، `OpenVPN` وانهيار `TCP-over-TCP`، `IPsec` (`IKEv2`/`ESP`/`NAT-T 4500`)، ومعمارية `Cloudflare WARP`/`MASQUE`. |

## خارطة الطريق الكاملة للمستوى 20 (الدروس 20.1–20.8)

1. **20.1 — العنونة وطبقة الربط وترجمة العناوين** *(متاح في الموجة 1)*: `IPv4`/`IPv6`، `CIDR`، `ARP`/`NDP`، `ICMP`/`ICMPv6`/`PMTUD`، `DHCP`/`DHCPv6`/`SLAAC`، و`NAT`/`PAT`/`CGNAT`.
2. **20.2 — التوجيه العالمي، أسماء النطاقات، وحافة الشبكة** *(متاح في الموجة 1)*: `BGP`/`RPKI`، `Anycast`، `DNS`/`DNSSEC`، و`CDN` وسياسات التخزين المؤقت.
3. **20.3 — بروتوكولات النقل الحديثة** *(متاح في الموجة 2)*: `TCP` و`SYN Cookies`، و`UDP` وصدّ التضخيم، و`QUIC` (`RFC 9000`) والهجرة وحراسة `0-RTT`.
4. **20.4 — بروتوكولات الويب والوسيط العكسي وموازن الأحمال** *(متاح في الموجة 2)*: `HTTP/1.1` و`HTTP/2` (`Rapid Reset`) و`HTTP/3`، والوسيط العكسي (`Forwarded`/`Hop-by-Hop`)، وموازن الأحمال (`L4`/`L7`، `P2C`، التجزئة المتسقة).
5. **20.5 — أمان طبقة النقل والتشفير ما بعد الكمّي والأنفاق المشفّرة** *(متاح في الموجة 2)*: `TLS 1.3`، التشفير الهجين `X25519MLKEM768`، `WireGuard`، `OpenVPN`، `IPsec`، و`WARP`/`MASQUE`.
6. **20.6 — البث ثنائي الاتجاه وتدفق البيانات** *(مخطّط في الموجة 3)*: `WebSockets`، الأحداث المرسلة من الخادم `SSE`، وبروتوكول استدعاء الإجراء البعيد الثنائي (`gRPC`) وتدفقات الضغط العكسي.
7. **20.7 — شبكة الخدمات والسياسات الصفرية** *(مخطّط في الموجة 3)*: شبكة الخدمات (`Service Mesh`)، وبروتوكول أمان طبقة النقل المتبادل (`mTLS`)، التوجيه الموزون، وكسر الدائرة.
8. **20.8 — حماية الحافة والقياس التشغيلي** *(مخطّط في الموجة 4)*: صدّ هجمات حجب الخدمة الموزّعة، تقييد المعدل، جدار تطبيقات الويب، ومقاييس الحافة.

## المشروع المرجعي والمختبر التطبيقي

### المشروع المرجعي الكامل (`examples/level-20-network-edge`)

- **نقطة الدخول:** مكتبة Rust 2024 تحت `#![forbid(unsafe_code)]` في [`examples/level-20-network-edge/src/lib.rs`](../examples/level-20-network-edge/src/lib.rs) مع اختبارات تكامل وميزانية تخصيص صفري.
- **وحدات الموجة 1:** [`ip_link`](../examples/level-20-network-edge/src/ip_link.rs) و[`routing_dns_edge`](../examples/level-20-network-edge/src/routing_dns_edge.rs).
- **وحدات الموجة 2:** [`transport`](../examples/level-20-network-edge/src/transport.rs) و[`http_edge`](../examples/level-20-network-edge/src/http_edge.rs) و[`tls_pqc_tunnels`](../examples/level-20-network-edge/src/tls_pqc_tunnels.rs).
  ```bash
  cargo test --locked --manifest-path examples/Cargo.toml -p level-20-network-edge
  cargo clippy --locked --manifest-path examples/Cargo.toml -p level-20-network-edge --all-targets -- -D warnings
  ```

### مختبر البداية العملي (`exercises` — 20 اختبارًا فاشلًا عمدًا)

- **الحزمة والنواة (`ex-20-network-edge` — 20 اختبارًا فاشلًا عمدًا):** [`../exercises/ex-20-network-edge/src/lib.rs`](../exercises/ex-20-network-edge/src/lib.rs) مع تمارين `ip_link` و`routing_dns_edge` و`transport` و`http_edge` و`tls_pqc_tunnels` وتدريبات `drills/` الأربعة وميزانية التخصيص الصفري (`allocation_budgets.rs`) وتحدي الإنجاز (`src/milestone.rs`):
  ```bash
  cargo test --manifest-path exercises/Cargo.toml -p ex-20-network-edge
  ```

---

🏠 [العودة إلى فهرس الدورة الرئيسي](../README.md) | التالي: [20.1 العنونة وطبقة الربط وترجمة العناوين](01-ip-link-and-addressing.md) ▶
