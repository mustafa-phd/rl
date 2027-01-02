# 20.3 بروتوكولات النقل الحديثة (`TCP`، `UDP`، و`QUIC`)

عندما تعبر حزمك الإنترنت فوق طبقة العنوان (`IP`)، لا تضمن الشبكة وصولها بالترتيب أو حتى وصولها أصلًا. هنا تتدخل طبقة النقل لتختار بين ثلاث مقايضات هندسية: الموثوقية الصارمة عبر **بروتوكول التحكم في النقل (`TCP`)**، أو الخفّة بلا حالة عبر **بروتوكول حزم البيانات الخفيف (`UDP`)**، أو النقل المشفّر متعدد التدفقات فوق `UDP` عبر **بروتوكول النقل السريع (`QUIC` — `RFC 9000`)**.

**خريطة الدرس:** المصافحة الثلاثية لـ `TCP` ← التحكم في التدفق والازدحام (`AIMD` و`CUBIC` و`BBR`) ← `TIME_WAIT` و`SYN Cookies` ← انتقالات مصافحة TCP ومقاومة الإجهاض ← `UDP` وصدّ التضخيم ← `QUIC` وتعدد التدفقات وهجرة المسار ← `QUIC VarInt` و`0-RTT` ← مثال عملي وخطأ قريب ← توقّع النتيجة ← تحدي ← ملحق التحصين (`tcp_fsm` و`quic_migration`).

## البوابة الأولى: المصافحة الثلاثية لـ `TCP` بتبادل حزم فعلي

قبل أن يتبادل طرفان أي بايت تطبيق فوق شبكة غير موثوقة، كيف يتفقان على فتح قناة موثوقة والتأكد من أن كليهما قادر على الإرسال والاستقبال في آنٍ واحد؟

تبدأ المصافحة الثلاثية كمكالمة هاتفية: تقول «ألو، هل تسمعني؟» (`SYN`)، فيرد الطرف الآخر «نعم أسمعك، هل تسمعني أنت؟» (`SYN-ACK`)، فتجيبه «نعم، لنبدأ» (`ACK`). الفرق الدقيق في `TCP` أن كل طرف يختار **رقم تتابع ابتدائي (`ISN`)**، ويستهلك علم `SYN` رقمًا واحدًا في فضاء الأرقام؛ لذا يساوي رقم الإقرار (`ACK`) دائمًا `ISN + 1` بحساب جمع ملتفّ (`wrapping_add`).

في البرنامج التالي ننفّذ المصافحة الثلاثية كاملةً عبر الشبكة المحلية باستخدام مقبسَي `UdpSocket` على `127.0.0.1:0`: يرسل العميل حزمة `SYN` حاملةً `client_isn = 1_000`، فيقرأها الخادم ويردّ بحزمة `SYN-ACK` تحمل `(server_isn = 5_000, ack = 1_001)`، ثم يرسل العميل `ACK` النهائي ويتحقق الطرفان من اكتمال الاتصال:

```rust
use std::io;
use std::net::UdpSocket;
use std::thread;

const FLAG_SYN: u8 = 0x01;
const FLAG_SYN_ACK: u8 = 0x02;
const FLAG_ACK: u8 = 0x03;

fn encode_segment(flag: u8, seq: u32, ack: u32) -> [u8; 9] {
    let mut frame = [0u8; 9];
    frame[0] = flag;
    frame[1..5].copy_from_slice(&seq.to_be_bytes());
    frame[5..9].copy_from_slice(&ack.to_be_bytes());
    frame
}

fn decode_segment(frame: &[u8; 9]) -> (u8, u32, u32) {
    let seq = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]);
    let ack = u32::from_be_bytes([frame[5], frame[6], frame[7], frame[8]]);
    (frame[0], seq, ack)
}

fn main() -> io::Result<()> {
    let server_socket = UdpSocket::bind("127.0.0.1:0")?;
    let server_addr = server_socket.local_addr()?;
    let server_handle = thread::spawn(move || -> io::Result<bool> {
        let server_isn = 5_000u32;
        let mut wire_buf = [0u8; 9];
        let (_, client_addr) = server_socket.recv_from(&mut wire_buf)?;
        let (syn_flag, client_isn, _) = decode_segment(&wire_buf);
        let syn_ack_wire = encode_segment(FLAG_SYN_ACK, server_isn, client_isn.wrapping_add(1));
        server_socket.send_to(&syn_ack_wire, client_addr)?;
        server_socket.recv_from(&mut wire_buf)?;
        let (ack_flag, _, final_ack) = decode_segment(&wire_buf);
        Ok(syn_flag == FLAG_SYN && ack_flag == FLAG_ACK && final_ack == server_isn.wrapping_add(1))
    });

    let client_socket = UdpSocket::bind("127.0.0.1:0")?;
    client_socket.send_to(&encode_segment(FLAG_SYN, 1_000u32, 0), server_addr)?;
    let mut reply_buf = [0u8; 9];
    client_socket.recv_from(&mut reply_buf)?;
    let (reply_flag, server_isn, server_ack) = decode_segment(&reply_buf);
    let ack_wire = encode_segment(FLAG_ACK, server_ack, server_isn.wrapping_add(1));
    client_socket.send_to(&ack_wire, server_addr)?;

    let server_ok = server_handle
        .join()
        .map_err(|_| io::Error::other("handshake server panicked"))??;
    let syn_ack = (server_isn, server_ack);
    let established = reply_flag == FLAG_SYN_ACK && server_ack == 1_001 && server_ok;
    println!("syn_ack={syn_ack:?} established={established}");
    // syn_ack=(5000, 1001) established=true
    Ok(())
}
```

**لماذا نستخدم الترتيب الشبكي (`to_be_bytes`) والجمع الملتفّ (`wrapping_add`)؟**
تحويل الأرقام إلى **ترتيب البايت الكبير (`Big-Endian`)** يضمن قراءة أرقام التتابع والإقرار بالطريقة نفسها على كل المعالجات عبر الشبكة، بينما يحفظ `wrapping_add(1)` سلامة الحساب عند التفاف عدّاد 32 بتًا حول `u32::MAX` دون ذعر فيضان.

---

## 1. التحكم في التدفق (`Flow Control`) والنافذة المنزلقة (`Sliding Window`)

إذا أرسل الخادم بيانات أسرع مما يستطيع المستقبل قراءته من مخزنه المؤقت، ضاعت الحزم وأُعيد إرسالها باستمرار رغم خلوّ الشبكة نفسها من أي ازدحام.

يعمل **التحكم في التدفق (`Flow Control`)** كصبّ الماء في خزان يخبرك صاحبه باستمرار بالسعة المتبقية فيه (**نافذة الاستقبال — `rwnd`**) حتى لا يفيض. لكن المرسِل في `TCP` لا يكتفي بنافذة المستقبل وحدها؛ بل يقيّد البايتات قيد العبور بالحدّ الأدنى بين `rwnd` و**نافذة الازدحام (`cwnd`)** التي تراقب سعة الشبكة نفسها:

```rust
let rwnd_bytes = 32_768u32;
let cwnd_bytes = 14_600u32;
let in_flight = 8_760u32;
let send_budget = rwnd_bytes.min(cwnd_bytes).saturating_sub(in_flight);
println!("send_budget={send_budget}");
// send_budget=5840
```

**لماذا يأخذ المرسِل الحدّ الأدنى بين النافذتين؟**
الحدّ الأدنى `rwnd_bytes.min(cwnd_bytes)` يمنع في آن واحد إغراق مخزن المستقبل (`rwnd`) وإغراق موجّهات الشبكة (`cwnd`)؛ وعند طرح `in_flight` عبر `saturating_sub` نحصل على الميزانية الفعلية (`5840` بايتًا) دون خطر طفح سفلي إذا تقلصت إحدى النافذتين فجأة.

---

## 2. التحكم في الازدحام (`AIMD`، `CUBIC` وفق `RFC 9438`، و`BBR`)

يواجه كل مرسِل معادلة دقيقة: كيف يستفيد من كامل عرض النطاق المتاح على الشبكة دون إغراق الموجّهات الوسيطة ومضاعفة الكمون؟

يشبه التحكم في الازدحام سائقًا يزيد سرعته تدريجيًا على طريق سريع ويخفّفها فورًا عند أول إشارة تباطؤ أمامه. غير أن هذا الوصف العام يخفي فروقًا جذرية بين الخوارزميات الفعلية في طريقة النمو والتقليص:
- **الزيادة الجمعية والتخفيض الضربي (`AIMD` / `Reno`):** تنمو `cwnd` خطيًا بمقدار **حد أقصى للمقطع (`MSS`)** واحد كل **زمن ذهاب وإياب (`RTT`)** وتنخفض إلى النصف (`0.5`) عند الفقدان.
- **التحكم التكعيبي بالازدحام (`CUBIC` — `RFC 9438`):** تنمو `cwnd` **كدالة تكعيبية للزمن** المنقضي منذ آخر فقدان (وليس خطيًا) لتستعيد السعة بسرعة في الشبكات عالية السرعة، وعند الفقدان تضرب `cwnd` في معامل التخفيض **`beta = 0.7`** (تخفيض بنسبة `30%` لا النصف).
- **تقدير عرض النطاق وزمن الانتشار (`BBR`):** لا تنتظر الفقدان أصلًا، بل تقيس عرض النطاق الاختناقي وأدنى `RTT` وتتنقل بين حالات كسب ضبط الوتيرة (**`Pacing Gain States`**: `Startup` و`Drain` و`ProbeBW` و`ProbeRTT`).

```rust
let cwnd_mss = 100u32;
let reno_after_loss = cwnd_mss / 2;
let cubic_after_loss = (cwnd_mss * 7) / 10;
println!("reno={reno_after_loss} cubic={cubic_after_loss}");
// reno=50 cubic=70
```

**لماذا يتفوّق `CUBIC` على `Reno` في الشبكات عالية السرعة؟**
بدل التنصيف القاسي (`50%`) في `Reno`، يخفض `CUBIC` (`RFC 9438`) النافذة بمعامل `beta = 0.7` فقط (`70` مقطعًا بدل `50`) ثم يعود للنمو التكعيبي السريع نحو الذروة السابقة؛ ما يحافظ على امتلاء الأنابيب الطويلة ذات حاصل عرض النطاق × الكمون المرتفع.

---

## 3. دورة حياة `TCP`: حالة `TIME_WAIT` ورموز `SYN Cookies`

عند طرفَي دورة حياة الاتصال تبرز مشكلتان حرجتان: كيف يصمد الخادم أمام **فيضان `SYN`** (آلاف طلبات البدء المزوّرة التي تستنزف الذاكرة)، ولماذا لا يُعاد استخدام المنفذ فور إغلاق الاتصال؟

تعمل **`SYN Cookies`** كختم مشفّر على تذكرة الزائر يغنيك عن حفظ اسمه في دفتر الانتظار حتى يعود فعليًا، بينما تشبه **`TIME_WAIT`** فترة انتظار قصيرة بعد خروج النزيل للتأكد من عدم وصول طرد متأخر باسمه للنزيل التالي. على مستوى البروتوكول، تبقى حالة `TIME_WAIT` لدى الطرف المبادر بالإغلاق لمدة **ضعف أقصى عمر للمقطع (`2*MSL`)**، بينما تشفّر `SYN Cookies` معلمات المصافحة داخل `server_isn` نفسه دون حجز أي ذاكرة للاتصال قبل وصول `ACK` الصحيح:

```rust
fn is_in_time_wait(closed_at_secs: u64, now_secs: u64, msl_secs: u64) -> bool {
    now_secs.saturating_sub(closed_at_secs) < msl_secs.saturating_mul(2)
}

fn verify_syn_cookie(expected_cookie: u32, ack_number: u32) -> bool {
    ack_number == expected_cookie.wrapping_add(1)
}

let still_waiting = is_in_time_wait(100, 145, 30);
let ack_valid = verify_syn_cookie(0x4A2B_1000, 0x4A2B_1001);
let ack_forged = verify_syn_cookie(0x4A2B_1000, 0x4A2B_9999);
println!("in_time_wait={still_waiting} ack_valid={ack_valid} ack_forged={ack_forged}");
// in_time_wait=true ack_valid=true ack_forged=false
```

**لماذا يحمي هذا النمط من فيضان `SYN` وتداخل المقاطع؟**
تبقى الرباعية محجوزة في `TIME_WAIT` طوال `2*MSL` (`60` ثانية هنا) حتى تتلاشى أي مقاطع متأخرة من الاتصال القديم، بينما يقارن التحقق من `SYN Cookie` قيمة `ack_number` بـ `expected_cookie.wrapping_add(1)` دون حجز أي ذاكرة قبل وصول `ACK`.

في التنفيذ المرجعي [`examples/level-20-network-edge/src/transport.rs`](../examples/level-20-network-edge/src/transport.rs) يولّد `SynCookieEngine` التوقيع عبر `DomainHmacVerifier` ([`secret-primitives`](../examples/secret-primitives/)) بحجب المفتاح في `Debug` وتصفيره تلقائيًا.

---

## 4. انتقالات مصافحة `TCP` بالملكية: منع القفز غير الصالح وإجهاض المصافحة

بعد أن تعرّفنا على دورة حياة `TCP` الكاملة من المصافحة الثلاثية وحتى `TIME_WAIT`، كيف نمنع الشيفرة من استدعاء انتقالات الحالة بترتيب خاطئ، أو حمل حقول وهمية قبل وجودها، أو إسقاط اتصال نصف مفتوح بسبب حزمة `ACK` منتحَلة؟

تخيّل انتقالات المصافحة كبطاقة عبور مختومة تتبدّل عند كل بوابة أمنية: لا يمكنك دخول قاعة المغادرة قبل ختم الجوازات، ولا يمزّق حارس البوابة بطاقتك لمجرد أن غريبًا صاح برقم رحلة خاطئ من خارج الصف. في التصميم التقليدي يُمثَّل اتصال `TCP` ببنية واحدة تحمل تعداد حالة وقت التشغيل وحقل `expected_client_seq: u32` يُهيَّأ بقيمة وهمية `0` في حالة `Listen`، وهو ما يفتح باب هذه الأخطاء.

أما في Rust فنعزل المراحل داخل وحدة `mod tcp_handshake` بحقول خاصة بحيث يستهلك كل انتقال `self` بالملكية: لا يحمل `TcpListen` أي رقم عميل وهمي، ويحمل `TcpSynReceived` وحده رقم التتابع المتوقَّع، بينما تعيد `on_handshake_ack` الزوج `Err((self, TcpHandshakeError::SequenceMismatch))` وفق `RFC 9293` §3.10.7.3 حتى لا يُجهِض مهاجم خارج المسار المصافحة الجارية:

```rust
mod tcp_handshake {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TcpHandshakeError {
        SequenceMismatch,
    }
    pub struct TcpListen {
        server_isn: u32,
    }
    pub struct TcpSynReceived {
        server_isn: u32,
        expected_client_seq: u32,
    }
    pub struct TcpEstablished {
        server_isn: u32,
    }

    impl TcpListen {
        pub const fn new(server_isn: u32) -> Self {
            Self { server_isn }
        }
        pub const fn on_syn(self, client_isn: u32) -> (TcpSynReceived, (u32, u32)) {
            let ack = client_isn.wrapping_add(1);
            let next = TcpSynReceived { server_isn: self.server_isn, expected_client_seq: ack };
            (next, (self.server_isn, ack))
        }
    }

    impl TcpSynReceived {
        pub fn on_handshake_ack(
            self, client_seq: u32, client_ack: u32,
        ) -> Result<TcpEstablished, (Self, TcpHandshakeError)> {
            let bad_ack = client_ack != self.server_isn.wrapping_add(1);
            if client_seq != self.expected_client_seq || bad_ack {
                return Err((self, TcpHandshakeError::SequenceMismatch));
            }
            Ok(TcpEstablished { server_isn: self.server_isn })
        }
    }

    impl TcpEstablished {
        pub const fn server_isn(&self) -> u32 {
            self.server_isn
        }
    }
}

let (syn_rcvd, syn_ack) = tcp_handshake::TcpListen::new(5_000).on_syn(1_000);
let (syn_rcvd, spoof_err) = syn_rcvd.on_handshake_ack(9_999, 5_001).err().unwrap();
let est = syn_rcvd.on_handshake_ack(1_001, 5_001).ok().unwrap();
println!("syn_ack={syn_ack:?} err={spoof_err:?} est_isn={}", est.server_isn());
// syn_ack=(5000, 1001) err=SequenceMismatch est_isn=5000
```

**لماذا يحمي هذا التصميم من الانتقالات غير الصالحة ومن هجمات إجهاض المصافحة؟**
بمجرد استدعاء `on_syn(1_000)` تُستهلك قيمة `TcpListen` وتتحول إلى `TcpSynReceived`؛ فلا يمكن الوصول إلى `TcpEstablished` قبل إتمام المصافحة، وعند وصول حزمة `ACK` منتحَلة يعود المقبض سليمًا داخل `Err((syn_rcvd, SequenceMismatch))` ليكمل المصافحة فور وصول الإقرار الحقيقي.

ولرؤية التحصين الإنتاجي الكامل بوحدة الحالة النوعية المختومة `mod tcp_fsm` (مع `mod sealed` ونافذة الاستقبال `rwnd` ومسار `TimeWait` ← `Closed`)، راجع القسم الاختياري في **ملحق التحصين الإنتاجي** آخر الدرس.

وستجد التنفيذ المرجعي الكامل لـ `TcpConnection` و`TcpState` في [`examples/level-20-network-edge/src/transport/tcp.rs`](../examples/level-20-network-edge/src/transport/tcp.rs).

---

## 5. بروتوكول `UDP`: الخفّة، حدود `MTU`، وصدّ التضخيم

يرسل `UDP` حزمًا مستقلة بلا مصافحة ولا حالة؛ فإذا أرسل مهاجم طلبًا صغيرًا بعنوان مصدر منتحَل، قد يردّ الخادم بحزمة ضخمة تُستخدم في **هجوم تضخيم (`Amplification Attack`)** ضد الضحية.

تشبه حزمة `UDP` بطاقة بريدية لا تتحقق من عنوان المرسل: إن كانت إجابتك طردًا ضخمًا استغلّك المهاجم لإغراق صندوق الضحية.

وتتفاقم المشكلة إذا تجاوزت الحزمة **أقصى وحدة نقل للمسار (`MTU`)** فتُجزّأ في طبقة `IP` ويُسقط فقدان شظية واحدة الحزمة كلها؛ لذلك تفرض البروتوكولات الحديثة سقفًا صارمًا لحمولة آمنة (مثل `1200` بايت قبل اكتمال **اكتشاف أقصى وحدة نقل للمسار — `PMTUD`**) وميزانية تضخيم لا تتجاوز **3 أضعاف** البايتات المستلمة قبل التحقق من عنوان النظير:

```rust
fn remaining_amp_credit(received: usize, already_sent: usize) -> usize {
    received.saturating_mul(3).saturating_sub(already_sent)
}

let credit_before = remaining_amp_credit(1_200, 0);
let credit_after = remaining_amp_credit(1_200, 3_000);
println!("before={credit_before} after={credit_after}");
// before=3600 after=600
```

**لماذا يفرض `RFC 9000` سقف التضخيم `3x` قبل التحقق من العنوان؟**
قبل أن يثبت العميل ملكيته لعنوان المصدر، لا يملك الخادم أن يرسل أكثر من `3 × received` بايتًا (`3600` بايت مقابل `1200` مستلَمة)؛ وبعد إرسال `3000` بايت يتبقّى `600` بايت فقط، مع استخدام `saturating_mul` و`saturating_sub` لمنع أي فيضان عددي يُستغل لتجاوز السقف.

---

## 6. `QUIC` (`RFC 9000`): استقلالية التدفقات وهجرة المسار

فوق `TCP`، يُعطّل فقدان حزمة واحدة جميع الطلبات (**حجب رأس الطابور — `Head-of-Line Blocking`**)، وينقطع الاتصال فور تبدّل الشبكة من `Wi-Fi` إلى الجوال لأن `TCP` مربوط برباعية العناوين والمنافذ. وفي المقابل، إذا سمح خادم `QUIC` بتحديث عنوان النظير `peer_addr` بمجرد وصول حزمة تحمل `Connection ID` مطابقًا، استغلّ المهاجم هجرة الاتصال لتوجيه سيل من حزم الخادم نحو عنوان ضحية منتحَل.

لذلك يعمل `QUIC` كطريق متعدد الحارات يحمل فيه كل اتصال بطاقة تعريف ثابتة (**معرّف الاتصال — `Connection ID`**) لا تتغير عند تبديل الطريق، بدل حارة `TCP` الواحدة التي تتوقف كلها خلف سيارة معطّلة. وعندما تدّعي انتقالك إلى عنوان جديد، يرسل الخادم أولًا بطاقة تحدٍ مختومة (`PATH_CHALLENGE`) تحمل رمزًا عشوائيًا من 8 بايتات ولا يغيّر عنوانك الفعلي إلا بعد عودة الرمز نفسه (`PATH_RESPONSE`).

فعليًا، يدمج `QUIC` **أمان طبقة النقل (`TLS 1.3`)** فوق `UDP` ليحمي ترويسات النقل نفسها ويفصل طابور إعادة التجميع لكل تدفق على حدة، كما يفرض `RFC 9000` §8.2 مطابقة `Connection ID` والاحتفاظ بالتحدي النشط دون إجهاضه إذا وصلت استجابة مزوّرة من مهاجم خارج المسار.

نرى أولًا استقلالية التدفقات داخل `QUIC`: وجود فجوة على التدفق `0` لا يمنع تسليم التدفق `1` فورًا:

```rust
let streams = [(0u64, true, 512usize), (1u64, false, 1_024usize)];
let deliverable = streams.iter().filter(|(_, gap, bytes)| !gap && *bytes > 0).count();
println!("deliverable={deliverable}");
// deliverable=1
```

**لماذا يجمع هذا التصميم بين استقلالية التدفقات وأمان الهجرة؟**
فجوة البيانات على التدفق `0` تُبقيه وحده في الانتظار بينما يُسلَّم التدفق `1` فورًا لأن كل تدفق يملك طابور إعادة تجميع مستقلًا؛ وعند تبدّل عنوان العميل يظل الاتصال حيًا عبر `Connection ID` ولا ينتقل الإرسال الكامل إلى العنوان الجديد إلا بعد التحقق من `PATH_RESPONSE`.

ولرؤية التنفيذ الإنتاجي الكامل لآلة هجرة المسار بالحالة النوعية المختومة والمقارنة غير قصيرة الدائرة (`quic_migration`)، راجع القسم الاختياري في **ملحق التحصين الإنتاجي** آخر الدرس.

وفي التنفيذ المرجعي [`examples/level-20-network-edge/src/transport/quic.rs`](../examples/level-20-network-edge/src/transport/quic.rs)، تُضبط سقوف الاتصال عبر هيكل الإعدادات المسمّى `QuicConnectionLimits` (الذي يطبّق `Default`) وتُمرَّر إلى `QuicConnection::with_limits`.

---

## 7. تأطير `QUIC` بالأعداد متغيرة الطول (`VarInt`)

يحتاج `QUIC` إلى ضغط أطوال الحقول الصغيرة داخل ترويسات الإطارات دون هدر 8 بايتات ثابتة لكل عدّاد صغير، مع تمكين المحلّل من معرفة طول العدد فور قراءة أول بايت.

تخيّل ترميز **الأعداد الصحيحة متغيرة الطول (`VarInt`)** ككتابة رقم صغير في خانة واحدة وحجز ثماني خانات فقط للأرقام الضخمة، مع وضع علامة في أول خانة تخبر القارئ فورًا كم خانة سيقرأ. وعلى مستوى البتّات يخصّص `RFC 9000` §16 البتّين العلويين من أول بايت لتحديد الطول الإجمالي (`00` ← `1` بايت، `01` ← `2` بايت، `10` ← `4` بايتات، `11` ← `8` بايتات)، فتبقى 62 بتًا كحد أقصى للقيمة الفعلية بعد مسح البتّين العلويين:

```rust
fn decode_varint_len(first_byte: u8) -> usize {
    1usize << (first_byte >> 6)
}

println!("len1={} len2={}", decode_varint_len(0x25), decode_varint_len(0x7B));
// len1=1 len2=2
```

**لماذا يُفكّ طول `QUIC VarInt` بتعليمة إزاحة واحدة؟**
إزاحة `first_byte >> 6` تستخرج البتّين العلويين (`0..=3`) مباشرةً، وتحسب `1usize << prefix` الطول بالبايتات (`1` لـ `0x25` و`2` لـ `0x7B`) بزمن ثابت `O(1)` دون تفرّع؛ وبعد معرفة الطول يتحقّق المحلّل الكامل من كفاية بايتات الشريحة قبل قراءة القيمة.

يوفّر التنفيذ الإنتاجي الصفري التخصيص في [`quic-varint-primitives`](../examples/quic-varint-primitives/src/lib.rs) دوال `encode_quic_varint` و`decode_quic_varint` و`decode_quic_frame_type`.

---

## 8. استئناف `QUIC` الفوري (`0-RTT`) ومخاطر إعادة التشغيل

توفّر بيانات الاستئناف الفوري (**`0-RTT`**) جولة ذهاب وإياب كاملة بإرسال البيانات مع أول حزمة قبل اكتمال المصافحة، لكنها تشكّل خطرًا حقيقيًا على العمليات المغيّرة للحالة مثل الدفع أو حذف الحساب.

الأمر أشبه بإرسال طلب قهوة عبر الرسائل قبل جلوسك على الطاولة: أسرع بجولة كاملة، لكن إذا تكرّر إرسال الرسالة بسبب انقطاع الشبكة أو تدخّل مهاجم وصلك كوبان ودفعت مرتين.

وتكمن العلة التشفيرية في أن بيانات `0-RTT` تُشفَّر بمفتاح مشتق من جلسة سابقة، لذا تفتقر للسرّية الأمامية الكاملة وتقبل **إعادة التشغيل (`Replay Attack`)** عبر خوادم الحافة الموزّعة؛ وعليه يجب قصرها على العمليات المتكافئة (`Idempotent`) المقترنة بسجل منع إعادة تشغيل محدود السعة (`Anti-Replay Cache`):

```rust
fn allow_zero_rtt_endpoint(is_idempotent: bool, anti_replay_seen: bool) -> bool {
    is_idempotent && !anti_replay_seen
}

let first_get = allow_zero_rtt_endpoint(true, false);
let replayed_get = allow_zero_rtt_endpoint(true, true);
let early_post = allow_zero_rtt_endpoint(false, false);
println!("first_get={first_get} replayed_get={replayed_get} early_post={early_post}");
// first_get=true replayed_get=false early_post=false
```

**لماذا لا يكفي تكافؤ العملية وحده لحماية `0-RTT`؟**
حتى الطلبات المتكافئة (`is_idempotent`) يمكن استغلال إعادة بثّها لتضخيم الحمل أو كشف معلومات التوقيت؛ لذا يجمع الحارس بين اشتراط التكافؤ (`false` لعمليات الكتابة `early_post`) ورفض أي تذكرة سبق رصدها في سجل منع إعادة التشغيل (`anti_replay_seen`).

---

## مثال عملي

عندما تصل الطلبات عبر `QUIC 0-RTT` إلى بوابة التطبيق، كيف تتعامل البوابة مع ترويسة `Early-Data: 1` (`RFC 8470`) لرفض الطلبات المغيّرة للحالة قبل تنفيذها؟

فكّر في البوابة كموظف استقبال يقبل الاستعلام السريع عبر الهاتف دون موعد (`GET`)، لكنه يطلب حضورك شخصيًا لأي تعديل مالي (`POST`) ويردّ «مبكرًا جدًا — أكمل المصافحة أولًا». وترويسة `Early-Data: 1` لا تمنع إعادة التشغيل وحدها، بل تمنح الخادم إشارة قياسية للردّ برمز `425 Too Early` كي يُعيد العميل إرسال الطلب تلقائيًا بعد اكتمال مصافحة **جولة ذهاب وإياب واحدة (`1-RTT`)** الكاملة:

```rust
fn early_data_status(method: &str, early_data: bool) -> u16 {
    if early_data && !matches!(method, "GET" | "HEAD") {
        425
    } else {
        200
    }
}

println!(
    "get={} post={}",
    early_data_status("GET", true),
    early_data_status("POST", true)
);
// get=200 post=425
```

**لماذا يُغلق رمز `425 Too Early` ثغرة تكرار التحويلات عبر `0-RTT`؟**
إرجاع `425` لأي طلب مغيّر للحالة يحمل `early_data == true` (مثل `POST`) يُجبر العميل على إعادة الإرسال بعد اكتمال مصافحة `1-RTT` المحمية ضد إعادة التشغيل، بينما يمرّ `GET` المتكافئ بـ `200` دون تأخير إضافي.

### خطأ قريب

تجاهل ترويسة `Early-Data` عند تنفيذ تحويل مالي عبر `0-RTT` يتيح لمهاجم على الشبكة إعادة بث الحزمة وتكرار الخصم مرتين:

```rust
// ❌ [runtime] تجاهل علم Early-Data على عملية سحب يضاعف الخصم عند إعادة البث
fn apply_early_withdrawal_buggy(_early_data: bool, balance: &mut u64, amount: u64) -> u16 {
    *balance = balance.saturating_sub(amount);
    200
}
let mut balance = 1_000u64;
let first_status = apply_early_withdrawal_buggy(true, &mut balance, 250);
let replayed_status = apply_early_withdrawal_buggy(true, &mut balance, 250);
assert_eq!(first_status, 425, "يجب رفض السحب عبر 0-RTT قبل اكتمال 1-RTT!");
assert_eq!(replayed_status, 425, "يجب رفض إعادة البث عبر 0-RTT كذلك!");
assert_eq!(balance, 1_000, "لا يجوز تعديل الرصيد قبل اكتمال 1-RTT!");
```

**لماذا فشل هذا الكود؟**
تجاهلت الدالة علم `_early_data` ونفّذت الخصم فورًا (`200 OK`) في المرتين، فتناقص الرصيد من `1000` إلى `500` عند إعادة بث الحزمة نفسها على الشبكة! لأن بيانات `0-RTT` لا تحمل ضمانات منع إعادة التشغيل عبر خوادم الحافة الموزّعة، يجب رفض أي طلب مغيّر للحالة برمز `425 Too Early` حتى تكتمل مصافحة `1-RTT` الكاملة.

---

## لماذا يعمل هكذا ومتى يتوقف؟

يمنحك `QUIC` استقلالية التدفقات وهجرة الاتصال وتشفير ترويسات النقل افتراضيًا، لكنه يتوقف عن العمل بسلاسة في بعض الشبكات المؤسسية التي تحجب منفذ `UDP 443`؛ لذلك توفّر الحواف الإنتاجية تراجعًا تلقائيًا (`Fallback`) إلى `TCP + TLS 1.3`.

## خطأ شائع

تفعيل `0-RTT` عالميًا لجميع مسارات الواجهة البرمجية دون قصره على الطلبات المتكافئة (`GET`/`HEAD`) ودون سجل منع إعادة تشغيل (`Anti-Replay`)، ما يضاعف الطلبات عند إعادة الإرسال الشبكي أو الاستغلال المتعمّد.

## توقّع النتيجة

ينتقل عميل `QUIC` أثناء جلسة نشطة من شبكة `Wi-Fi` (حيث بلغت نافذة الازدحام `cwnd = 64_000` بايت) إلى شبكة جوال جديدة (`Path Migration`) قبل اكتمال التحقق من المسار (`Path Challenge / Response`).

يفرض الخادم إعادة ضبط نافذة الازدحام على المسار الجديد إلى النافذة الابتدائية (`14_400` بايت) مع سقف إرسال مقيّد بـ `3x` من البايتات المستلَمة قبل التحقق، بينما يواصل تسليم التدفقات المستقلة غير المتأثرة بفجوات الحزم. ماذا تطبع الشيفرة التالية، ولماذا؟

```rust
struct MigratedPath {
    initial_cwnd: usize,
    received_on_new_path: usize,
    path_validated: bool,
}

fn effective_send_window(path: &MigratedPath) -> usize {
    if path.path_validated {
        path.initial_cwnd
    } else {
        let anti_amp_cap = path.received_on_new_path.saturating_mul(3);
        path.initial_cwnd.min(anti_amp_cap)
    }
}

let unvalidated_cellular = MigratedPath {
    initial_cwnd: 14_400,
    received_on_new_path: 1_200,
    path_validated: false,
};
let validated_cellular = MigratedPath {
    path_validated: true,
    ..unvalidated_cellular
};
let stream_gaps = [(0u64, true), (4u64, false), (8u64, false)];
let ready_streams = stream_gaps.iter().filter(|(_, has_gap)| !has_gap).count();

println!(
    "before_probe={} after_probe={} ready_streams={ready_streams}",
    effective_send_window(&unvalidated_cellular),
    effective_send_window(&validated_cellular),
);
```

<details>
<summary>اضغط لعرض التفسير</summary>

تطبع `before_probe=3600 after_probe=14400 ready_streams=2`:
- قبل نجاح `Path Challenge / Response` (`path_validated: false`) لا يرث المسار الجديد نافذة `Wi-Fi` القديمة (`64_000`) ولا حتى كامل `initial_cwnd` (`14_400`)، بل يُقيَّد بالحدّ الأدنى بين `initial_cwnd` وسقف منع التضخيم `3 × 1_200 = 3_600` بايت وفق `RFC 9000` §8.2 لمنع استغلال هجرة الاتصال في هجوم تضخيم ضد عنوان ضحية منتحَل.
- بعد إثبات ملكية المسار الجديد (`path_validated: true`) يُرفع قيد التضخيم وتُضبط نافذة الازدحام على `initial_cwnd` (`14_400` بايت) وفق `RFC 9000` §9.4؛ لأن سعة شبكة الجوال الجديدة غير معروفة ولا يجوز وراثة نافذة `Wi-Fi` السابقة (`64_000`) قبل إعادة استكشاف الازدحام على المسار الجديد.
- فجوة الحزم على التدفق `0` تُعطّله وحده دون حجب رأس الطابور (`HoL Blocking`)، فيبقى التدفقان `4` و`8` جاهزَين للتسليم الفوري (`ready_streams=2`).

</details>

## تحدي

أكمل الدوال الثلاث في [`exercises/ex-20-network-edge/src/transport.rs`](../exercises/ex-20-network-edge/src/transport.rs) لفك `QUIC VarInt` وحارس تضخيم `UDP` وحارس `0-RTT`، ثم أصلح تدريب المترجم [`exercises/ex-20-network-edge/drills/03_quic_zero_rtt_typestate.rs`](../exercises/ex-20-network-edge/drills/03_quic_zero_rtt_typestate.rs) لفرض التحقق المضاد لإعادة التشغيل وقت الترجمة.

بعد اجتياز الاختبارات، قارن حلك بالتنفيذ المرجعي الكامل في [`examples/level-20-network-edge/src/transport.rs`](../examples/level-20-network-edge/src/transport.rs) (`CongestionController` و`UdpAmplificationGuard` و`QuicStreamBuffer`) والوحدة الفرعية [`examples/level-20-network-edge/src/transport/quic.rs`](../examples/level-20-network-edge/src/transport/quic.rs).

ولحماية سجل منع الإعادة من تراجع ساعة النظام، راجع [`MonotonicReplayStore`](../examples/ttl-store/src/replay.rs) الذي يقيّد التقليم والفحص بعلامة مائية زمنية رتيبة (`MonotonicWatermark`).

---

## ملحق التحصين الإنتاجي: صلابة طبقة النقل على الحافة

- **صلابة مصافحة `TCP` ومقاومة فيضان `SYN`:** مثّل مصافحة `TCP` بحالات نوعية مختومة (`mod sealed`) مع إعادة مقبض `SynReceived` عند أخطاء التتابع، وفعّل `SYN Cookies` على مستوى النواة (`tcp_syncookies`) دون حجز ذاكرة قبل إتمام المصافحة.
- **حماية `UDP` وهجرة `QUIC`:** افرض سقف التضخيم `3x` ورمز `Retry` مصادَقًا بـ **رمز مصادقة الرسالة المعتمد على التجزئة (`HMAC`)**، وأبقِ التبديل الداخلي للمسار خاصًا مع مقارنة رمز التحدي والاستجابة ومعرّف الاتصال بزمن ثابت.
- **عزل `0-RTT` ومنع الإعادة الرتيب:** امنع `0-RTT` عن كل نقطة نهاية تغيّر الحالة، ووسم الطلبات المبكرة بترويسة `Early-Data: 1` (`RFC 8470`) لرفضها بـ `425 Too Early`، واحمِ سجل منع الإعادة من تراجع ساعة النظام بعلامة مائية رتيبة غير متناقصة.
- **ضبط `TIME_WAIT` والازدحام:** تجنّب تعطيل `TIME_WAIT` عشوائيًا، واستخدم `BBR` أو `CUBIC` (`RFC 9438`) مع مراقبة نسب إعادة الإرسال والكمون المئيني (`p99`).

### تحصين إنتاجي (اختياري): آلة حالة `TCP` بالحالة النوعية المختومة (`tcp_fsm`)

امتدادًا لانتقالات المصافحة بالملكية في القسم 4، نطبّق في الإنتاج **نمط الحالة النوعية المختومة (`Sealed Typestate`)** داخل وحدة متكاملة `mod tcp_fsm` تحجب السمة `TcpState` عبر `mod sealed` كي يستحيل على أي شيفرة خارجية تزوير حالة جديدة.

تكون كل مرحلة نوعًا مستقلًا بحقول خاصة (`Listen(())` و`Established(())` و`TimeWait(())` و`Closed(())` بينما تحمل `SynReceived(u32)` وحدها رقم التتابع المتوقَّع من العميل)، مع تثبيت `server_isn` ونافذة الاستقبال `rwnd: u16` منذ لحظة `TcpConnection::listen`.

> **ملاحظة معيارية (`RFC 9293` §3.3.2):** يبسّط هذا النموذج مرحلة الإغلاق بالانتقال المباشر من `Established` إلى `TimeWait` دون تفصيل الحالات الوسيطة (`FIN_WAIT_1` و`FIN_WAIT_2` و`CLOSING`) للتركيز على انضباط المصافحة وتصريف `TIME_WAIT`.

```rust
mod tcp_fsm {
    mod sealed { pub trait Sealed {} }
    pub trait TcpState: sealed::Sealed {}
    pub struct Listen(());
    pub struct SynReceived(u32);
    pub struct Established(());
    pub struct TimeWait(());
    pub struct Closed(());
    impl sealed::Sealed for Listen {}
    impl sealed::Sealed for SynReceived {}
    impl sealed::Sealed for Established {}
    impl sealed::Sealed for TimeWait {}
    impl sealed::Sealed for Closed {}
    impl<T: sealed::Sealed> TcpState for T {}
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TransportError { SequenceMismatch }
    pub struct TcpConnection<S: TcpState>((u32, u16), S);
    impl TcpConnection<Listen> {
        pub const fn listen(server_isn: u32, recv_window: u16) -> Self {
            Self((server_isn, recv_window), Listen(()))
        }
        pub const fn on_syn(self, client_isn: u32) -> (TcpConnection<SynReceived>, (u32, u32)) {
            let ack = client_isn.wrapping_add(1);
            (TcpConnection(self.0, SynReceived(ack)), (self.0.0, ack))
        }
    }
    impl TcpConnection<SynReceived> {
        pub const fn next_expected_client_seq(&self) -> u32 {
            self.1.0
        }
        pub fn on_handshake_ack(
            self, client_seq: u32, client_ack: u32,
        ) -> Result<TcpConnection<Established>, (TcpConnection<SynReceived>, TransportError)> {
            if client_seq != self.1.0 || client_ack != self.0.0.wrapping_add(1) {
                return Err((self, TransportError::SequenceMismatch));
            }
            Ok(TcpConnection(self.0, Established(())))
        }
    }
    impl TcpConnection<Established> {
        pub const fn enter_time_wait(self) -> TcpConnection<TimeWait> {
            TcpConnection(self.0, TimeWait(()))
        }
    }
    impl TcpConnection<TimeWait> {
        pub const fn expire_time_wait(self) -> TcpConnection<Closed> {
            TcpConnection(self.0, Closed(()))
        }
    }
}
let listener = tcp_fsm::TcpConnection::listen(5_000, 65_535);
let (syn_rcvd, syn_ack) = listener.on_syn(1_000);
let (syn_rcvd, spoof_err) = syn_rcvd.on_handshake_ack(9_999, 5_001).err().unwrap();
let seq = syn_rcvd.next_expected_client_seq();
let est = syn_rcvd.on_handshake_ack(seq, 5_001).ok().unwrap();
let _closed = est.enter_time_wait().expire_time_wait();
println!("syn_ack={syn_ack:?} seq={seq} err={spoof_err:?}");
// syn_ack=(5000, 1001) seq=1001 err=SequenceMismatch
```

هنا يستحيل على أي شيفرة خارجية تزوير حالة `TcpState` جديدة أو القفز إلى `enter_time_wait()` قبل وصول `SYN`، كما يعود `TcpConnection<SynReceived>` سليمًا عند وصول حزمة `ACK` منتحَلة.

ويطابق هذا النموذج التنفيذ المرجعي في [`examples/level-20-network-edge/src/transport/tcp.rs`](../examples/level-20-network-edge/src/transport/tcp.rs).

### تحصين إنتاجي (اختياري): هجرة مسار `QUIC` بالحالة النوعية المختومة (`quic_migration`)

في التنفيذ الإنتاجي لهجرة المسار في `QUIC` (المشروحة مفاهيميًا في القسم 6)، لا يكفي وجود تحدّي `PATH_CHALLENGE` نظريًا؛ بل نفرض ثلاثة ضمانات صارمة داخل وحدة مختومة واحدة `mod quic_migration`. أوّلها بوابة ترقية وحيدة وحالة نوعية صفرية الحجم (`PhantomData<fn() -> S>`): تبقى الحقول خاصة، وتكون `QuicEdgeConn::complete_path_migration` هي المُنشئ الوحيد لـ `QuicPathMigration<PathValidated>` بعد التحقق الفعلي.

وثانيها مقارنة غير قصيرة الدائرة (`ct_eq_8` و`black_box`): تجمع `ct_eq_8` فروق البايتات عبر العملية البتّية الحصرية (`XOR`) داخل `std::hint::black_box` (أداة تعليمية بالمكتبة القياسية؛ الإنتاج يتطلب `subtle::ConstantTimeEq`) مع دمج فحص `Connection ID` ورمز الاستجابة بمعامل `&` البتّي بدل `||`.

وثالثها استرداد المقبض عند الاستجابة المنتحَلة (`RFC 9000` §8.2.3): إذا وصلت استجابة `PATH_RESPONSE` مزوّرة والتحدي ما زال نشطًا، يعود المقبض داخل `PathMigrationError { error, pending: Some(migration) }` كي لا تُجهَض الهجرة، بينما يعود `pending: None` عند تقادم المقبض أو غياب التحدي.

```rust,lib
pub mod quic_migration {
    use std::{hint::black_box, marker::PhantomData, net::SocketAddr};
    mod sealed { pub trait Sealed {} }
    pub trait QuicPathState: sealed::Sealed {}
    pub struct PathChallenged(());
    pub struct PathValidated(());
    impl sealed::Sealed for PathChallenged {}
    impl sealed::Sealed for PathValidated {}
    impl<T: sealed::Sealed> QuicPathState for T {}
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum MigrationError {
        NoPendingChallenge,
        StaleHandle,
        InvalidPathResponse,
    }
    pub struct QuicPathMigration<S: QuicPathState>((SocketAddr, [u8; 8]), PhantomData<fn() -> S>);
    impl QuicPathMigration<PathValidated> {
        pub const fn validated_peer_addr(&self) -> SocketAddr {
            (self.0).0
        }
    }
    pub struct PathMigrationError {
        pub error: MigrationError,
        pub pending: Option<QuicPathMigration<PathChallenged>>,
    }
    fn ct_eq_8(left: &[u8; 8], right: &[u8; 8]) -> bool {
        let diff = left.iter().zip(right).fold(0u8, |acc, (lhs, rhs)| acc | black_box(lhs ^ rhs));
        black_box(diff) == 0
    }
    pub struct QuicEdgeConn(([u8; 8], SocketAddr), Option<(SocketAddr, [u8; 8])>);
    impl QuicEdgeConn {
        pub const fn new(cid: [u8; 8], peer_addr: SocketAddr) -> Self {
            Self((cid, peer_addr), None)
        }
        pub fn initiate_path_challenge(
            &mut self, new_addr: SocketAddr, token: [u8; 8],
        ) -> QuicPathMigration<PathChallenged> {
            self.1 = Some((new_addr, token));
            QuicPathMigration((new_addr, token), PhantomData)
        }
        pub fn complete_path_migration(
            &mut self, migration: QuicPathMigration<PathChallenged>,
            offered_cid: [u8; 8], resp_token: [u8; 8],
        ) -> Result<QuicPathMigration<PathValidated>, PathMigrationError> {
            let fail = |error, pending| Err(PathMigrationError { error, pending });
            let Some((addr, tok)) = self.1 else {
                return fail(MigrationError::NoPendingChallenge, None);
            };
            if !(((migration.0).0 == addr) & ct_eq_8(&(migration.0).1, &tok)) {
                return fail(MigrationError::StaleHandle, None);
            }
            if !(ct_eq_8(&offered_cid, &(self.0).0) & ct_eq_8(&resp_token, &tok)) {
                return fail(MigrationError::InvalidPathResponse, Some(migration));
            }
            self.1 = None;
            (self.0).1 = addr;
            Ok(QuicPathMigration((addr, [0u8; 8]), PhantomData))
        }
    }
}
```

يستحيل هنا إنتاج `QuicPathMigration<PathValidated>` إلا عبر `complete_path_migration` بعد مطابقة `Connection ID` ورمز التحدي عبر `ct_eq_8` والمعامل `&`؛ فيُرفض المقبض المتقادم مع `pending: None` بينما يُعاد المقبض النشط داخل `pending: Some(...)` عند وصول استجابة مزوّرة.

ويطبّق التنفيذ المرجعي في [`examples/level-20-network-edge/src/transport/quic.rs`](../examples/level-20-network-edge/src/transport/quic.rs) هذه الآلية عبر `QuicConnection::complete_path_migration` و`QuicPathMigration` و`PathMigrationError` مع حصر رمز التحدي داخل `PathChallenged` ومهلة صلاحية رتيبة عبر [`ttl-store`](../examples/ttl-store/).

**المصادر:** [RFC 9293 (TCP)](https://datatracker.ietf.org/doc/html/rfc9293)، [RFC 9438 (CUBIC)](https://datatracker.ietf.org/doc/html/rfc9438)، [RFC 768 (UDP)](https://datatracker.ietf.org/doc/html/rfc768)، [RFC 9000 (QUIC)](https://datatracker.ietf.org/doc/html/rfc9000)، [RFC 8470 (Early Data)](https://datatracker.ietf.org/doc/html/rfc8470) | **السابق:** [20.2 التوجيه العالمي، أسماء النطاقات، وحافة الشبكة](02-routing-dns-and-edge.md) | **التالي:** [20.4 بروتوكولات الويب والوسيط العكسي وموازن الأحمال](04-http-proxies-and-load-balancing.md) | **الدليل:** [دليل المستوى](./README.md)
