# المستوى 20: شبكات الحافة وبروتوكولات الإنترنت (`Network Edge & Protocols`)

مسار تخصّصي مستقل مبني على **Rust 2024** (**`rustc 1.100.1+`**) يأخذك من عناوين الحزم وطبقة الربط والتوجيه العالمي إلى بروتوكولات النقل الحديثة: بروتوكول التحكم في النقل (`TCP`) وبروتوكول حزم البيانات الخفيف (`UDP`) وبروتوكول النقل السريع المشفّر فوق UDP (`QUIC`)، و`HTTP` والوسيط العكسي وموازن الأحمال وأمان طبقة النقل (`TLS 1.3`) والتشفير الهجين ما بعد الكمّي (`PQC`) والأنفاق المشفّرة (`WireGuard` و`OpenVPN` و`IPsec` و`WARP`).

ويكتمل المسار بحماية الحافة والثقة الصفرية (`Firewall` وجدار تطبيقات الويب `WAF` و`Zero-Trust` و`Access` و`Gateway`) وبروتوكولات الاستدعاء البعيد والنشر الخفيف (`RPC` و`XML-RPC` و`gRPC` و`MQTT`) وبدائيات السحابة والحافة (الطوابير وطابور الرسائل الميتة `DLQ` وسير العمل/`Saga` و`S3`/`SigV4`) بنماذج Rust نقية خالية من `unsafe`.

> **المستوى الكامل (الدروس 20.1–20.8):** يضمّ المسار جميع الدروس الثمانية مع الحزمة المرجعية [`examples/level-20-network-edge`](../examples/level-20-network-edge/) ومختبر البداية [`exercises/ex-20-network-edge`](../exercises/ex-20-network-edge/).

## المنهج المرتّب (8 دروس)

| # | الدرس | الموضوعات المحورية |
| --- | --- | --- |
| **20.1** | [العنونة وطبقة الربط وترجمة العناوين (`IP`, `CIDR`, `ARP`/`NDP`, `ICMP`/`PMTUD`, `DHCP`, `NAT`/`CGNAT`)](01-ip-link-and-addressing.md) | `IPv4`/`IPv6`، مطابقة `CIDR`، اكتشاف الجيران `ARP`/`NDP` وحمايته، اكتشاف وحدة النقل القصوى `PMTUD` عبر `ICMP`/`ICMPv6`، `DHCP`/`DHCPv6`/`SLAAC`، وترجمة `NAT`/`PAT`/`CGNAT` (`RFC 6598` و`RFC 4787`). |
| **20.2** | [التوجيه العالمي، أسماء النطاقات، وحافة الشبكة (`BGP`/`RPKI`, `Anycast`, `DNS`/`DNSSEC`, `CDN`)](02-routing-dns-and-edge.md) | خوارزمية قرار `BGP` (`LocalPref`, `AS-PATH`, `Origin`, `MED`) ومنع الاختطاف بـ `RPKI`/`ROA`، الإرسال الأقرب `Anycast` وتحديات تعدد المسارات متساوي الكلفة (`ECMP`)، محلّل `DNS` (`RFC 1035`) المحمي من حلقات الضغط، سلسلة ثقة `DNSSEC`، وهندسة التخزين المؤقت في `CDN`. |
| **20.3** | [بروتوكولات النقل الحديثة (`TCP`، `UDP`، و`QUIC`)](03-transport-tcp-udp-and-quic.md) | المصافحة الثلاثية وأرقام التتابع، النافذة المنزلقة والتحكم في الازدحام (`AIMD`/`CUBIC`/`BBR`)، `TIME_WAIT` و`SYN Cookies`، حدود أقصى وحدة نقل (`MTU`) وصدّ تضخيم `UDP`، و`QUIC` (`RFC 9000`: تعدد التدفقات، `1-RTT`/`0-RTT` ومنع إعادة التشغيل، هجرة `Connection ID`، ورمز `Retry`). |
| **20.4** | [بروتوكولات الويب والوسيط العكسي وموازن الأحمال (`HTTP/1.1`، `HTTP/2`، `HTTP/3`، `Reverse Proxy`، و`Load Balancer`)](04-http-proxies-and-load-balancing.md) | تأطير `HTTP/1.1` ومنع تهريب `CL.TE`/`TE.CL`، `HTTP/2` وصدّ `Rapid Reset` و`HTTP/3` (`QPACK`)، الوسيط العكسي وتجريد `Hop-by-Hop` وحدود `Forwarded`/`X-Forwarded-For`، وموازن الأحمال (`L4`/`DSR` مقابل `L7`، `P2C`، التجزئة المتسقة، طرد الشواذ، والتصريف الهادئ). |
| **20.5** | [أمان طبقة النقل، التشفير ما بعد الكمّي، والأنفاق المشفّرة (`TLS 1.3`، `PQC`، `WireGuard`، `OpenVPN`، `IPsec`، و`WARP`)](05-tls-pqc-and-tunnels.md) | `TLS 1.3` (`RFC 8446`، حارس خفض الإصدار، `SNI`/`ALPN`)، الهجين `X25519MLKEM768` (معيار `NIST FIPS 203` الفيدرالي) وتجزئة `ClientHello`، `WireGuard` (`Noise_IKpsk2` و`Cryptokey Routing`)، `OpenVPN` وانهيار `TCP-over-TCP`، `IPsec` (`IKEv2`، حمولة الأمان المغلّفة `ESP`، تجاوز الترجمة `NAT-T 4500`)، و`Cloudflare WARP`/تغليف الأنفاق `MASQUE`. |
| **20.6** | [الجدار الناري، جدار تطبيقات الويب، والثقة الصفرية (`Firewall`، `WAF`، `Zero-Trust`، `Access`، و`Gateway`)](06-zero-trust-firewall-waf-and-gateway.md) | الجدار الناري عديم الحالة مقابل ذي الحالة (`Conntrack` والرفض الافتراضي والترشيح الصادر)، `WAF` والتطبيع ودرجات الشذوذ وتباين المحلّلات، الثقة الصفرية (`Zero-Trust`) ووسيط الوصول المعتمد على الهوية (`Access`/`IAP` بتأكيدات رمز مصادقة الرسالة المعتمد على التجزئة `HMAC` قصيرة العمر وحالة الجهاز)، وبوابة الخروج الآمنة (`Gateway`) وسجل التدقيق. |
| **20.7** | [استدعاء الإجراء البعيد وبروتوكول النشر الخفيف (`RPC`، `XML-RPC`، `gRPC`، و`MQTT`)](07-rpc-grpc-xmlrpc-and-mqtt.md) | أساسيات `RPC` (الفشل الجزئي، المهل، إعادة المحاولة، عدم التكرار)، `XML-RPC` وصدّ `XXE`/`Billion Laughs`، `gRPC` فوق `HTTP/2` وتأطير `Protobuf` الثنائي والتدفقات ونشر الموعد النهائي (`grpc-timeout`)، و`MQTT` (موضوعات `+`/`#` وحماية `$SYS`، `QoS 0/1/2`، `Retained`/`LWT`، و`Topic ACL`). |
| **20.8** | [بدائيات السحابة والحافة: الطوابير وسير العمل الدائم وتخزين الكائنات (`Queues`، `Workflows`، و`S3`)](08-cloud-edge-queues-workflows-and-s3.md) | الطوابير غير المتزامنة (الضغط العكسي، مهلة الظهور، التسليم مرة واحدة على الأقل، المستهلك غير المكرّر، `DLQ` وعزل الرسائل السامة)، سير العمل الدائم (إعادة التشغيل الحتمية، نمط `Saga` والتعويض العكسي، التراجع الأسيّ مع التشويش)، وتخزين الكائنات `S3` (الفضاء المسطّح، الإصدارات، الرفع متعدد الأجزاء، سلامة `SHA-256`، توقيع `AWS SigV4` والروابط مسبقة التوقيع، وحظر الوصول العام). |

## المشروع المرجعي والمختبر التطبيقي

### المشروع المرجعي الكامل (`examples/level-20-network-edge`)

- **نقطة الدخول:** مكتبة Rust 2024 تحت `#![forbid(unsafe_code)]` في [`examples/level-20-network-edge/src/lib.rs`](../examples/level-20-network-edge/src/lib.rs) مبنية فوق [`secret-primitives`](../examples/secret-primitives/) و[`token-primitives`](../examples/token-primitives/) و[`ttl-store`](../examples/ttl-store/) و[`authority-primitives`](../examples/authority-primitives/).
- **اختبارات التكامل والميزانية:** تتحقق [`allocation_budgets.rs`](../examples/level-20-network-edge/tests/allocation_budgets.rs) و[`perf_o1_hot_paths.rs`](../examples/level-20-network-edge/tests/perf_o1_hot_paths.rs) عبر [`rl-test-utils`](../examples/rl-test-utils/) من صفرية التخصيص للمسارات الساخنة وأخطاء الرفض قبل المصادقة.
- **وحدات الموجة 1:** [`ip_link`](../examples/level-20-network-edge/src/ip_link.rs) و[`routing_dns_edge`](../examples/level-20-network-edge/src/routing_dns_edge.rs).
- **وحدات الموجة 2:** [`transport`](../examples/level-20-network-edge/src/transport.rs) و[`http_edge`](../examples/level-20-network-edge/src/http_edge.rs) و[`tls_pqc_tunnels`](../examples/level-20-network-edge/src/tls_pqc_tunnels.rs).
- **وحدات الموجة 3:** [`zero_trust_security`](../examples/level-20-network-edge/src/zero_trust_security.rs) و[`rpc_mqtt`](../examples/level-20-network-edge/src/rpc_mqtt.rs) و[`cloud_primitives`](../examples/level-20-network-edge/src/cloud_primitives.rs).
  ```bash
  cargo test --locked --manifest-path examples/Cargo.toml -p level-20-network-edge
  cargo clippy --locked --manifest-path examples/Cargo.toml -p level-20-network-edge --all-targets -- -D warnings
  ```

### مختبر البداية العملي (`exercises` — 29 اختبارًا فاشلًا عمدًا)

- **الحزمة والنواة (`ex-20-network-edge` — 29 اختبارًا فاشلًا عمدًا):** [`../exercises/ex-20-network-edge/src/lib.rs`](../exercises/ex-20-network-edge/src/lib.rs) مع تمارين `ip_link` و`routing_dns_edge` و`transport` و`http_edge` و`tls_pqc_tunnels` و`zero_trust_security` و`rpc_mqtt` و`cloud_primitives` وتدريبات `drills/` الستة وميزانية التخصيص الصفري (`allocation_budgets.rs`) وتحدي الإنجاز (`src/milestone.rs`):
  ```bash
  cargo test --manifest-path exercises/Cargo.toml -p ex-20-network-edge
  ```

---

🏠 [العودة إلى فهرس الدورة الرئيسي](../README.md) | التالي: [20.1 العنونة وطبقة الربط وترجمة العناوين](01-ip-link-and-addressing.md) ▶
