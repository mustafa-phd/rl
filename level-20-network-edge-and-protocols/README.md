# المستوى 20: شبكات الحافة وبروتوكولات الإنترنت (`Network Edge & Protocols`) (كورس مستقل بذاته)

**يأخذك هذا الكورس المستقل بـ Rust 2024 (`rustc 1.100.1+`) من طبقة الربط والتوجيه العالمي إلى بروتوكولات النقل: بروتوكول التحكم في النقل (`TCP`) وحزم البيانات (`UDP`) والنقل السريع فوق UDP (`QUIC`)، وبروتوكول نقل النص الفائق (`HTTP`) والوسيط العكسي وموازن الأحمال، وأمان طبقة النقل (`TLS 1.3`) والتشفير ما بعد الكمّي (`PQC`) والأنفاق (`WireGuard` و`OpenVPN` و`IPsec` و`WARP`).**

**ويكتمل المسار بحماية الحافة والثقة الصفرية (`Firewall` وجدار تطبيقات الويب `WAF` و`Zero-Trust` و`Access` و`Gateway`) وبروتوكولات الاستدعاء البعيد والنشر الخفيف (`RPC` و`XML-RPC` و`gRPC` و`MQTT`) وبدائيات السحابة والحافة (الطوابير وطابور الرسائل الميتة `DLQ` وسير العمل/`Saga` و`S3`/`SigV4`) بنماذج Rust نقية خالية تمامًا من `unsafe`.**

> **كورس مستقل بذاته:** يمكنك دخول هذا المستوى مباشرةً كدورة متخصصة في هندسة شبكات الحافة وأمن البروتوكولات بلغة Rust، أو متابعته بوصفه التوسّع العملي بعد [المستوى 12](../level-12-formal-verification-and-capstone/README.md) في بناء أنظمة شبكة وحافة عالية الموثوقية.

## الكفاءات الهندسية المكتسبة بعد الإتمام

- تنفيذ مطابقة بادئات `IPv4`/`IPv6` (`CIDR`) واكتشاف أقصى وحدة نقل للمسار (`PMTUD`) بزمن ثابت وصفر تخصيص على الكومة، وبناء جداول الجيران عبر بروتوكول تحليل العناوين (`ARP`) و`NDP` و`DHCP` وترجمة العناوين (`NAT`/`CGNAT`) فوق `BoundedTtlStore` المقسّمة حسب البروتوكول وعائلة العنوان ببحث `O(1)` وتقليم منتهٍ `O(log N)` مطفّأ وتخصيص كومة محصور عند الإدراج الجديد.
- بناء قرارات توجيه `BGP` (`LocalPref` و`AS-PATH` و`Origin` و`MED`) والتحقق من أصل المسار عبر `RPKI`/`ROA`، ومحلّلات `DNS` (`RFC 1035`) المحصّنة من حلقات الضغط، وتفاوض التخزين المؤقت في `CDN`.
- هندسة آلات حالة بروتوكولات النقل (`TCP` و`UDP` و`QUIC` — `RFC 9000`) وصدّ تضخيم `UDP` وهجمات إعادة تشغيل `0-RTT` وهجرة معرّفات الاتصال (`Connection ID`).
- تأمين بوابات `HTTP/1.1` و`HTTP/2` و`HTTP/3` ضد تهريب الطلبات وهجوم `Rapid Reset` وإساءة استخدام ترويسات `Hop-by-Hop`، وتصميم موازنات الأحمال (`L4`/`DSR` و`L7` و`P2C` والتصريف الهادئ).
- تطبيق مصافحة `TLS 1.3` (`RFC 8446`) والتبادل الهجين ما بعد الكمّي (`X25519MLKEM768` وفق المعيار الفيدرالي لمعالجة المعلومات `NIST FIPS 203`) وحساب أقصى وحدة نقل (`MTU`) لأنفاق `WireGuard` و`OpenVPN` و`IPsec` و`WARP` ومعيار تغليف `UDP` و`IP` فوق `HTTP/3` (`MASQUE`).
- تصميم دفاعات الحافة متعددة الطبقات (`Stateful Firewall` و`WAF` و`Zero-Trust Access` وبوابة الخروج الآمنة)، وبروتوكولات `gRPC`/`XML-RPC`/`MQTT`، وبدائيات السحابة (`Queues`/`DLQ`/`Saga`/`S3` + `SigV4`).

---

## الدخول المستقل ومنهجية الدراسة

- **لمن هذا الكورس؟** لمهندسي البنية التحتية والشبكات، مهندسي أمن الحافة والبروتوكولات، ومطوّري Rust الراغبين في إتقان بناء الوكلاء والجدران النارية وبروتوكولات الإنترنت الحديثة وفق معايير `RFC` الفعلية.
- **المتطلبات المسبقة:** إتقان نظام أنواع Rust (`Typestate`/`Newtype`) والعمل على الشرائح (`&[u8]`) وأساسيات التزامن وأمن الشبكات (مراجعة اختيارية: [المستوى 2](../level-02-domain-and-abstractions/README.md)، و[المستوى 9](../level-09-networking-crypto-and-pqc/README.md)، و[المستوى 12](../level-12-formal-verification-and-capstone/README.md)).
- **منهجية الدروس:** يبدأ كل درس بمشكلة بروتوكولية حقيقية ونموذج ذهني واضح قبل عرض شيفرة Rust 2024 المركّزة، ويقرن كل قاعدة بمثال قريب معيب يبيّن سبب الفشل الأمني أو التشغيلي، ثم يختبر الفهم بسؤال توقّع عملي وتحدٍّ تطبيقي وملحق تحصين إنتاجي.
- **مسار التنفيذ:** ادرس الدروس 20.1–20.8 بالترتيب صعودًا من طبقة الربط والتوجيه إلى الحافة والسحابة، ونفّذ مختبر البداية `ex-20-network-edge` (التمارين الأساسية + تدريبات `drills/` الستة + تحدي الإنجاز `src/milestone.rs`)، ثم قارن حلّك بالحزمة المرجعية `level-20-network-edge`.

---

## المنهج المرتّب (8 دروس)

| # | الدرس | الموضوعات المحورية |
| --- | --- | --- |
| **20.1** | [العنونة وطبقة الربط وترجمة العناوين (`IP`, `CIDR`, `ARP`/`NDP`, `ICMP`/`PMTUD`, `DHCP`, `NAT`/`CGNAT`)](01-ip-link-and-addressing.md) | `IPv4`/`IPv6`، مطابقة `CIDR`، اكتشاف الجيران `ARP`/`NDP` وحمايته، اكتشاف وحدة النقل القصوى `PMTUD` عبر `ICMP`/`ICMPv6`، `DHCP`/`DHCPv6`/`SLAAC`، وترجمة `NAT`/`PAT`/`CGNAT` (`RFC 6598` و`RFC 4787`). |
| **20.2** | [التوجيه العالمي، أسماء النطاقات، وحافة الشبكة (`BGP`/`RPKI`, `Anycast`, `DNS`/`DNSSEC`, `CDN`)](02-routing-dns-and-edge.md) | خوارزمية قرار `BGP` (`LocalPref`, `AS-PATH`, `Origin`, `MED`) ومنع الاختطاف بـ `RPKI`/`ROA`، الإرسال الأقرب `Anycast` وتحديات تعدد المسارات متساوي الكلفة (`ECMP`)، محلّل `DNS` (`RFC 1035`) المحمي من حلقات الضغط، سلسلة ثقة `DNSSEC`، وهندسة التخزين المؤقت في `CDN`. |
| **20.3** | [بروتوكولات النقل الحديثة (`TCP`، `UDP`، و`QUIC`)](03-transport-tcp-udp-and-quic.md) | المصافحة الثلاثية وأرقام التتابع، النافذة المنزلقة والتحكم في الازدحام (`AIMD`/`CUBIC`/`BBR`)، `TIME_WAIT` و`SYN Cookies`، حدود أقصى وحدة نقل (`MTU`) وصدّ تضخيم `UDP`، و`QUIC` (`RFC 9000`: تعدد التدفقات، `1-RTT`/`0-RTT` ومنع إعادة التشغيل، هجرة `Connection ID`، ورمز `Retry`). |
| **20.4** | [بروتوكولات الويب والوسيط العكسي وموازن الأحمال (`HTTP/1.1`، `HTTP/2`، `HTTP/3`، `Reverse Proxy`، و`Load Balancer`)](04-http-proxies-and-load-balancing.md) | تأطير `HTTP/1.1` ومنع تهريب `CL.TE`/`TE.CL`، `HTTP/2` وصدّ `Rapid Reset` و`HTTP/3` (`QPACK`)، الوسيط العكسي وتجريد `Hop-by-Hop` وحدود `Forwarded`/`X-Forwarded-For`، وموازن الأحمال (`L4`/`DSR` مقابل `L7`، `P2C`، التجزئة المتسقة، طرد الشواذ، والتصريف الهادئ). |
| **20.5** | [أمان طبقة النقل، التشفير ما بعد الكمّي، والأنفاق المشفّرة (`TLS 1.3`، `PQC`، `WireGuard`، `OpenVPN`، `IPsec`، و`WARP`)](05-tls-pqc-and-tunnels.md) | `TLS 1.3` (`RFC 8446`، حارس خفض الإصدار، `SNI`/`ALPN`)، الهجين `X25519MLKEM768` (`NIST FIPS 203`) وتجزئة `ClientHello`، `WireGuard` (`Noise_IKpsk2` و`Cryptokey Routing`)، `OpenVPN` وانهيار `TCP-over-TCP`، `IPsec` (`IKEv2`، حمولة الأمان المغلّفة `ESP`، تجاوز الترجمة `NAT-T 4500`)، و`Cloudflare WARP`/`MASQUE` (`RFC 9484`). |
| **20.6** | [الجدار الناري، جدار تطبيقات الويب، والثقة الصفرية (`Firewall`، `WAF`، `Zero-Trust`، `Access`، و`Gateway`)](06-zero-trust-firewall-waf-and-gateway.md) | الجدار الناري عديم الحالة مقابل ذي الحالة (`Conntrack` والرفض الافتراضي والترشيح الصادر)، `WAF` والتطبيع ودرجات الشذوذ وتباين المحلّلات، الثقة الصفرية (`Zero-Trust`) ووسيط الوصول المعتمد على الهوية (`Access`/`IAP` بتأكيدات رمز مصادقة الرسالة المعتمد على التجزئة `HMAC` قصيرة العمر وحالة الجهاز)، وبوابة الخروج الآمنة (`Gateway`) وسجل التدقيق. |
| **20.7** | [استدعاء الإجراء البعيد وبروتوكول النشر الخفيف (`RPC`، `XML-RPC`، `gRPC`، و`MQTT`)](07-rpc-grpc-xmlrpc-and-mqtt.md) | أساسيات `RPC` (الفشل الجزئي، المهل، إعادة المحاولة، عدم التكرار)، `XML-RPC` وصدّ `XXE`/`Billion Laughs`، `gRPC` فوق `HTTP/2` وتأطير `Protobuf` الثنائي والتدفقات ونشر الموعد النهائي (`grpc-timeout`)، و`MQTT` (موضوعات `+`/`#` وحماية `$SYS`، `QoS 0/1/2`، `Retained`/`LWT`، و`Topic ACL`). |
| **20.8** | [بدائيات السحابة والحافة: الطوابير وسير العمل الدائم وتخزين الكائنات (`Queues`، `Workflows`، و`S3`)](08-cloud-edge-queues-workflows-and-s3.md) | الطوابير غير المتزامنة (الضغط العكسي، مهلة الظهور، التسليم مرة واحدة على الأقل، المستهلك غير المكرّر، `DLQ` وعزل الرسائل السامة)، سير العمل الدائم (إعادة التشغيل الحتمية، نمط `Saga` والتعويض العكسي، التراجع الأسيّ مع التشويش)، وتخزين الكائنات `S3` (الفضاء المسطّح، الإصدارات، الرفع متعدد الأجزاء، سلامة `SHA-256`، توقيع `AWS SigV4` والروابط مسبقة التوقيع، وحظر الوصول العام). |

---

## المختبر العملي وأوامر التحقق

> تُنفَّذ الأوامر التالية مباشرةً من جذر المستودع (المجلد الذي يحتوي على `README.md` الرئيسي ومجلدَي `examples/` و `exercises/`).

### الحزمة المرجعية القابلة للتشغيل (`examples` — للمقارنة بعد الحل فقط)

> **تنبيه منهجي:** الحزمة التالية **مرجع للمقارنة بعد الحل، لا بديلًا عن التنفيذ**؛ ابدأ دائمًا بتنفيذ مختبر البداية `ex-20-network-edge` (التمارين وتدريبات `drills/` الستة وتحدي الإنجاز `src/milestone.rs`) بنفسك قبل مراجعتها.

| الطبقة | الملفات المرجعية |
| --- | --- |
| نقطة الدخول والبدائيات | [`src/lib.rs`](../examples/level-20-network-edge/src/lib.rs) فوق [`secret-primitives`](../examples/secret-primitives/) و[`token-primitives`](../examples/token-primitives/) و[`ttl-store`](../examples/ttl-store/) و[`authority-primitives`](../examples/authority-primitives/) و[`quic-varint-primitives`](../examples/quic-varint-primitives/) |
| العنونة والتوجيه والحافة | [`ip_link.rs`](../examples/level-20-network-edge/src/ip_link.rs) ([`icmp.rs`](../examples/level-20-network-edge/src/ip_link/icmp.rs)، [`nat.rs`](../examples/level-20-network-edge/src/ip_link/nat.rs))، [`routing_dns_edge.rs`](../examples/level-20-network-edge/src/routing_dns_edge.rs) ([`edge_cache.rs`](../examples/level-20-network-edge/src/routing_dns_edge/edge_cache.rs)) |
| النقل والويب والأنفاق | [`transport.rs`](../examples/level-20-network-edge/src/transport.rs) ([`tcp.rs`](../examples/level-20-network-edge/src/transport/tcp.rs)، [`quic.rs`](../examples/level-20-network-edge/src/transport/quic.rs))، [`http_edge.rs`](../examples/level-20-network-edge/src/http_edge.rs) ([`h2_reset.rs`](../examples/level-20-network-edge/src/http_edge/h2_reset.rs))، [`tls_pqc_tunnels.rs`](../examples/level-20-network-edge/src/tls_pqc_tunnels.rs) ([`dnssec.rs`](../examples/level-20-network-edge/src/tls_pqc_tunnels/dnssec.rs)) |
| أمن الحافة والثقة الصفرية | [`zero_trust_security.rs`](../examples/level-20-network-edge/src/zero_trust_security.rs) ([`gateway.rs`](../examples/level-20-network-edge/src/zero_trust_security/gateway.rs)، [`tcp_fsm.rs`](../examples/level-20-network-edge/src/zero_trust_security/tcp_fsm.rs)، [`waf.rs`](../examples/level-20-network-edge/src/zero_trust_security/waf.rs)) |
| الاستدعاء البعيد والسحابة | [`rpc_mqtt.rs`](../examples/level-20-network-edge/src/rpc_mqtt.rs) ([`grpc.rs`](../examples/level-20-network-edge/src/rpc_mqtt/grpc.rs)، [`xmlrpc.rs`](../examples/level-20-network-edge/src/rpc_mqtt/xmlrpc.rs))، [`cloud_primitives.rs`](../examples/level-20-network-edge/src/cloud_primitives.rs) ([`multipart.rs`](../examples/level-20-network-edge/src/cloud_primitives/multipart.rs)، [`sigv4.rs`](../examples/level-20-network-edge/src/cloud_primitives/sigv4.rs)) |
| اختبارات الميزانية والأداء | [`allocation_budgets.rs`](../examples/level-20-network-edge/tests/allocation_budgets.rs) و[`perf_o1_hot_paths.rs`](../examples/level-20-network-edge/tests/perf_o1_hot_paths.rs) (تحت `#![forbid(unsafe_code)]`) |

```bash
cargo test --locked --manifest-path examples/Cargo.toml -p level-20-network-edge
cargo clippy --locked --manifest-path examples/Cargo.toml -p level-20-network-edge \
  --all-targets -- -D warnings
```

### مختبر البداية العملي (`exercises` — 31 اختبار بداية فاشلًا عمدًا + 11 اختبار توثيق `compile_fail` = 42 اختبارًا)

- **الحزمة والنواة (`ex-20-network-edge` — 31 اختبار بداية فاشلًا عمدًا + 11 اختبار توثيق `compile_fail` = 42 اختبارًا):** [`../exercises/ex-20-network-edge/src/lib.rs`](../exercises/ex-20-network-edge/src/lib.rs) وتضم تمارين الوحدات الثماني (`ip_link` و`routing_dns_edge` و`transport` و`http_edge` و`tls_pqc_tunnels` و`zero_trust_security` و`rpc_mqtt` و`cloud_primitives`).
- **التشخيص وتحدي الإنجاز وميزانية التخصيص:** تضم أيضًا **6 تدريبات تشخيص أخطاء المترجم** في `exercises/ex-20-network-edge/drills/`، وتحدي الإنجاز المعماري في `exercises/ex-20-network-edge/src/milestone.rs`، واختبار ميزانية التخصيص في [`exercises/ex-20-network-edge/tests/allocation_budgets.rs`](../exercises/ex-20-network-edge/tests/allocation_budgets.rs).

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-20-network-edge
```

---

## مشروع التخرج وقائمة التحقق من الإتقان

- **المخرج العملي (Standalone Edge Milestone):** أكمل تحدي الإنجاز في `exercises/ex-20-network-edge/src/milestone.rs` إلى جانب التمارين الأساسية في الوحدات الثماني و**6 ملفات تشخيص لأخطاء المترجم** في `exercises/ex-20-network-edge/drills/` — ثم قارن حلّك بالحزمة المرجعية [`../examples/level-20-network-edge/`](../examples/level-20-network-edge/).
- **أمر معيار الإنجاز (يفشل على المستودع النظيف حتى تُكمل الحل بالكامل):**

```bash
cargo test --manifest-path exercises/Cargo.toml -p ex-20-network-edge \
  && cargo clippy --manifest-path exercises/Cargo.toml -p ex-20-network-edge \
    --all-targets -- -D warnings
```

### قائمة الإتقان الذاتي

- [ ] تجتاز جميع الاختبارات الاثنين والأربعين في `ex-20-network-edge` (31 اختبار بداية + 11 اختبار توثيق `compile_fail`: تمارين الوحدات الثماني + تدريبات `drills/` الستة + `milestone` + `tests/allocation_budgets.rs`) بلا تعديل على تأكيدات الاختبار.
- [ ] تصلح جميع تدريبات `Typestate` وتشخيص المترجم الستة في `exercises/ex-20-network-edge/drills/` بصفر تحذيرات عند تشغيل `cargo clippy --all-targets -- -D warnings`.
- [ ] تطبّق محلّلات الشبكة وبوابات الرفض قبل المصادقة (`CIDR`، `DNS`، `HTTP/1.1`، `TLS`، `WAF`، `MQTT`، `SigV4`) بصفر تخصيص على الكومة وتغلق المسارات على الفشل (`Fail-Closed`).
- [ ] تربط معمارية شبكات الحافة في هذا المستوى ببقية مستويات المرجع:
  - [6.5 هجمات البروتوكولات وتهريب الطلبات](../level-06-web-and-application-security/05-protocol-ssrf-and-request-smuggling.md) و[9.3 التهديدات الكمّية والتشفير ما بعد الكمّي](../level-09-networking-crypto-and-pqc/03-quantum-threats-and-post-quantum-crypto.md).
  - [11.3 النقل الآمن وإدارة المفاتيح العتادية](../level-11-reverse-engineering-and-hardening/03-secure-transport-and-hardware-keys.md) و[الدرس 6: موازنة الأحمال وإدارة حركة المرور](../principal-judgment/06-load-balancing-and-traffic-management.md).

---

## التنقّل

- **المستوى السابق:** [المستوى 12: التحقق الصوري، البرهان الرياضي، ومشروع التخرج المعماري](../level-12-formal-verification-and-capstone/README.md)
- **ابدأ الدرس الأول:** [20.1 العنونة وطبقة الربط وترجمة العناوين](01-ip-link-and-addressing.md)
- **الدليل الشامل:** [الصفحة الرئيسية للمرجع](../README.md)
