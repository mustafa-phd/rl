# 20.3 بروتوكولات النقل الحديثة (`TCP`، `UDP`، و`QUIC`)

عندما تعبر حزمك الإنترنت فوق طبقة العنوان (`IP`)، لا تضمن الشبكة وصولها بالترتيب أو حتى وصولها أصلًا. هنا تتدخل طبقة النقل لتختار بين ثلاث مقايضات هندسية: الموثوقية الصارمة عبر **بروتوكول التحكم في النقل (`TCP`)**، أو الخفّة بلا حالة عبر **بروتوكول حزم البيانات الخفيف (`UDP`)**، أو النقل المشفّر متعدد التدفقات فوق `UDP` عبر **بروتوكول النقل السريع (`QUIC` — `RFC 9000`)**.

**خريطة الدرس:** المصافحة الثلاثية لـ `TCP` ← التحكم في التدفق والازدحام (`AIMD` و`CUBIC` و`BBR`) ← `TIME_WAIT` و`SYN Cookies` ← تحصين آلة حالة `TCP` بالحالة النوعية المختومة ← `UDP` وصدّ التضخيم ← `QUIC` وتعدد التدفقات وهجرة المسار المختومة ← `QUIC VarInt` و`0-RTT` ← مثال عملي وخطأ قريب ← توقّع النتيجة ← تحدي ← ملحق التحصين.

## البوابة الأولى: المصافحة الثلاثية لـ `TCP`

**المشكلة:** كيف يتفق طرفان على بدء قناة موثوقة وتأكيد أن كليهما قادر على الإرسال والاستقبال قبل تبادل أي بايت تطبيق؟

**التشبيه:** الأمر يشبه مكالمة هاتفية: تقول «ألو، هل تسمعني؟» (`SYN`)، فيرد الطرف الآخر «نعم أسمعك، هل تسمعني أنت؟» (`SYN-ACK`)، فتجيبه «نعم، لنبدأ» (`ACK`).

**أين ينكسر التشبيه:** في `TCP` يختار كل طرف **رقم تتابع ابتدائي (`ISN`)** عشوائيًا ويستهلك علم `SYN` رقمًا واحدًا في فضاء الأرقام؛ لذا يكون رقم الإقرار (`ACK`) مساويًا دائمًا لـ `ISN + 1` بحساب جمع ملتفّ (`wrapping_add`).

```rust
fn main() {
    let client_isn = 1_000u32;
    let server_isn = 5_000u32;
    let syn_ack = (server_isn, client_isn.wrapping_add(1));
    let client_ack = syn_ack.0.wrapping_add(1);
    let established = syn_ack.1 == 1_001 && client_ack == 5_001;
    println!("syn_ack={syn_ack:?} established={established}");
    // syn_ack=(5000, 1001) established=true
}
```

**لماذا نستخدم الجمع الملتفّ (`wrapping_add`) في أرقام التتابع؟**
يستهلك علم `SYN` رقمًا واحدًا في فضاء الـ 32 بت (لذا يقرّ الخادم بـ `client_isn + 1` والعميل بـ `server_isn + 1`)؛ واعتماد `wrapping_add(1)` يحفظ سلامة الحساب عند التفاف العدّاد حول `u32::MAX` في الاتصالات الطويلة دون ذعر فيضان.

---

## 1. التحكم في التدفق (`Flow Control`) والنافذة المنزلقة (`Sliding Window`)

**المشكلة:** إذا أرسل الخادم بيانات أسرع مما يستطيع المستقبل قراءته من مخزنه المؤقت، ستضيع الحزم وتُعاد باستمرار رغم خلوّ الشبكة من الازدحام.

**التشبيه:** **التحكم في التدفق (`Flow Control`)** يشبه صبّ الماء في خزان يخبرك صاحبه باستمرار بالسعة المتبقية فيه (**نافذة الاستقبال — `rwnd`**) حتى لا يفيض.

**أين ينكسر التشبيه:** لا يكتفي المرسِل بنافذة المستقبل (`rwnd`)، بل يقيّد البايتات قيد العبور بالحدّ الأدنى بين `rwnd` و**نافذة الازدحام (`cwnd`)** التي تراقب سعة الشبكة نفسها.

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

**المشكلة:** كيف يستفيد المرسِل من كامل عرض النطاق المتاح على الشبكة دون إغراق الموجّهات الوسيطة ومضاعفة الكمون؟

**التشبيه:** يشبه التحكم في الازدحام سائقًا يزيد سرعته تدريجيًا على طريق سريع ويخفّفها فورًا عند أول إشارة تباطؤ أمامه.

**أين ينكسر التشبيه:** تختلف الخوارزميات جذريًا في طريقة النمو والتقليص:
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

## 3. دورة حياة `TCP`: حالة `TIME_WAIT` وملفات `SYN Cookies`

**المشكلة:** كيف يصمد الخادم أمام **فيضان `SYN`** (آلاف طلبات البدء المزوّرة التي تستنزف الذاكرة)، ولماذا لا يُعاد استخدام المنفذ فور إغلاق الاتصال؟

**التشبيه:** تشبه **`SYN Cookies`** ختمًا مشفّرًا على تذكرة الزائر يغنيك عن حفظ اسمه في دفتر الانتظار حتى يعود فعليًا، بينما تشبه **`TIME_WAIT`** فترة انتظار قصيرة بعد خروج النزيل للتأكد من عدم وصول طرد متأخر باسمه للنزيل التالي.

**أين ينكسر التشبيه:** تبقى حالة `TIME_WAIT` لدى الطرف المبادر بالإغلاق لمدة **ضعف أقصى عمر للمقطع (`2*MSL`)**؛ أما `SYN Cookies` فتشفّر معلمات المصافحة داخل `server_isn` نفسه دون حجز أي ذاكرة للاتصال قبل وصول `ACK` الصحيح.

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

## 4. تحصين آلة حالة `TCP` بالحالة النوعية: منع الانتقالات غير الصالحة وإجهاض المصافحة

**المشكلة:** بعد أن تعرّفنا على دورة حياة `TCP` الكاملة من المصافحة الثلاثية وحتى `TIME_WAIT`، كيف نمنع الشيفرة من استدعاء انتقالات الحالة بترتيب خاطئ، أو حمل حقول وهمية قبل وجودها، أو إسقاط اتصال نصف مفتوح بسبب حزمة `ACK` منتحَلة؟

**التشبيه:** الأمر يشبه بطاقة عبور مختومة تتبدّل عند كل بوابة أمنية: لا يمكنك دخول قاعة المغادرة قبل ختم الجوازات، ولا يمكن لحارس البوابة تمزيق بطاقتك لمجرد أن شخصًا غريبًا صاح برقم رحلة خاطئ من خارج الصف.

**أين ينكسر التشبيه:** في التصميم التقليدي، يُمثَّل اتصال `TCP` ببنية واحدة تحتوي على تعداد حالة وقت التشغيل وحقل `next_expected_client_seq: u32` يُهيَّأ بقيمة وهمية `0` في حالة `Listen`. لحلّ ذلك عند **وقت الترجمة**، نطبّق **نمط الحالة النوعية المختومة (`Sealed Typestate`)**:
1. نُعرّف وحدة خاصة `mod sealed` تحتوي على `pub trait Sealed {}` ونجعل `pub trait TcpState: sealed::Sealed {}` ترث منها كي لا تستطيع أي وحدة خارجية تزوير حالة جديدة.
2. نجعل كل مرحلة نوعًا مستقلًا بحقول خاصة: `Listen(())` و`Established(())` و`TimeWait(())` و`Closed(())` بلا أي حقول وهمية، بينما تحمل `SynReceived` وحدها حقل `next_expected_client_seq: u32` لأن هذا الرقم لا يوجد إلا بعد استلام `SYN`.
3. تمتلك البنية `TcpConnection<S: TcpState>` حقلًا فعليًا `state: S`؛ لذا لا تحتاج أي علامة إضافية، وتستهلك دوالها الانتقالية `self` بالملكية. أما `on_handshake_ack` فتعيد `(TcpConnection<SynReceived>, TcpHandshakeError)` عند عدم تطابق رقم التتابع أو الإقرار وفق `RFC 9293` §3.10.7.3 حتى لا يتمكن مهاجم خارج المسار من إسقاط المصافحة الجارية بحزمة `ACK` مزوّرة.

> **ملاحظة معيارية (`RFC 9293` §3.3.2):** يبسّط هذا النموذج مرحلة الإغلاق بالانتقال المباشر من `Established` إلى `TimeWait` دون تفصيل الحالات الوسيطة (`FIN_WAIT_1` و`FIN_WAIT_2` و`CLOSING`) للتركيز على انضباط المصافحة وتصريف `TIME_WAIT`.

نبدأ أولًا بتعريف السمة المختومة (`sealed::Sealed`) وأنواع المراحل، حيث تحمل `SynReceived` وحدها حقل `next_expected_client_seq` كي يستحيل وجوده قبل استلام `SYN`:

```rust
mod sealed {
    pub trait Sealed {}
}

pub trait TcpState: sealed::Sealed {}

pub struct Listen(());
pub struct SynReceived {
    pub next_expected_client_seq: u32,
}

impl sealed::Sealed for Listen {}
impl sealed::Sealed for SynReceived {}

impl TcpState for Listen {}
impl TcpState for SynReceived {}

pub struct TcpConnection<S: TcpState> {
    pub server_isn: u32,
    pub state: S,
}

impl TcpConnection<Listen> {
    pub const fn listen(server_isn: u32) -> Self {
        Self { server_isn, state: Listen(()) }
    }

    pub const fn on_syn(self, client_isn: u32) -> (TcpConnection<SynReceived>, (u32, u32)) {
        let ack = client_isn.wrapping_add(1);
        let next = TcpConnection {
            server_isn: self.server_isn,
            state: SynReceived { next_expected_client_seq: ack },
        };
        (next, (self.server_isn, ack))
    }
}

let listener = TcpConnection::listen(5_000);
let (syn_rcvd, syn_ack) = listener.on_syn(1_000);
println!("syn_ack={syn_ack:?} next_seq={}", syn_rcvd.state.next_expected_client_seq);
// syn_ack=(5000, 1001) next_seq=1001
```

بعد دخول مرحلة `SynReceived`، تستهلك الدالة `on_handshake_ack` الاتصال بالملكية لضمان انتقال آمن:
- عند وصول `ACK` منتحَلة تعيد المقبض نفسه داخل `Err((self, SequenceMismatch))` بدل إتلافه.
- يمنع هذا النمط إجهاض المصافحة الجارية عبر مهاجم خارج المسار قبل الانتقال إلى `Established`.

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TcpHandshakeError {
    SequenceMismatch,
}

struct SynReceived {
    server_isn: u32,
    next_expected_client_seq: u32,
}
struct Established(u32);
struct TimeWait(u32);
struct Closed(u32);

impl SynReceived {
    fn on_handshake_ack(
        self,
        client_seq: u32,
        client_ack: u32,
    ) -> Result<Established, (Self, TcpHandshakeError)> {
        if client_seq != self.next_expected_client_seq
            || client_ack != self.server_isn.wrapping_add(1)
        {
            return Err((self, TcpHandshakeError::SequenceMismatch));
        }
        Ok(Established(self.server_isn))
    }
}

impl Established {
    const fn enter_time_wait(self) -> TimeWait {
        TimeWait(self.0)
    }
}

impl TimeWait {
    const fn expire_time_wait(self) -> Closed {
        Closed(self.0)
    }
}

let syn_rcvd = SynReceived { server_isn: 5_000, next_expected_client_seq: 1_001 };
let (syn_rcvd, spoof_err) = syn_rcvd.on_handshake_ack(9_999, 5_001).err().unwrap();
let established = syn_rcvd.on_handshake_ack(1_001, 5_001).ok().unwrap();
let closed = established.enter_time_wait().expire_time_wait();
assert_eq!(closed.0, 5_000);
println!("spoof_err={spoof_err:?}");
// spoof_err=SequenceMismatch
```

ولربط جميع الحالات (`Listen`, `SynReceived`, `Established`, `TimeWait`, `Closed`) داخل سمة مختومة واحدة:
- تضمّ الكتلة المطوية أدناه وحدة `tcp_fsm` الكاملة التي تخفي التمثيل الداخلي خلف `mod sealed`.
- يمنع الختم إضافة حالات خارجية أو تجاوز ترتيب المصافحة وقت الترجمة.

<details>
<summary>الكود المجمّع الكامل لآلة حالة TCP المختومة (`mod tcp_fsm`)</summary>

```rust
mod tcp_fsm {
    mod sealed {
        pub trait Sealed {}
    }

    pub trait TcpState: sealed::Sealed {}

    pub struct Listen(());
    pub struct SynReceived {
        next_expected_client_seq: u32,
    }
    pub struct Established(());
    pub struct TimeWait(());
    pub struct Closed(());

    impl sealed::Sealed for Listen {}
    impl sealed::Sealed for SynReceived {}
    impl sealed::Sealed for Established {}
    impl sealed::Sealed for TimeWait {}
    impl sealed::Sealed for Closed {}

    impl TcpState for Listen {}
    impl TcpState for SynReceived {}
    impl TcpState for Established {}
    impl TcpState for TimeWait {}
    impl TcpState for Closed {}

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TransportError {
        SequenceMismatch,
    }

    pub struct TcpConnection<S: TcpState> {
        server_isn: u32,
        state: S,
    }

    impl TcpConnection<Listen> {
        pub const fn listen(server_isn: u32) -> Self {
            Self { server_isn, state: Listen(()) }
        }

        pub const fn on_syn(self, client_isn: u32) -> (TcpConnection<SynReceived>, (u32, u32)) {
            let ack = client_isn.wrapping_add(1);
            let next = TcpConnection {
                server_isn: self.server_isn,
                state: SynReceived { next_expected_client_seq: ack },
            };
            (next, (self.server_isn, ack))
        }
    }

    impl TcpConnection<SynReceived> {
        pub const fn next_expected_client_seq(&self) -> u32 {
            self.state.next_expected_client_seq
        }

        pub fn on_handshake_ack(
            self,
            client_seq: u32,
            client_ack: u32,
        ) -> Result<TcpConnection<Established>, (TcpConnection<SynReceived>, TransportError)> {
            if client_seq != self.state.next_expected_client_seq
                || client_ack != self.server_isn.wrapping_add(1)
            {
                return Err((self, TransportError::SequenceMismatch));
            }
            Ok(TcpConnection {
                server_isn: self.server_isn,
                state: Established(()),
            })
        }
    }

    impl TcpConnection<Established> {
        pub const fn enter_time_wait(self) -> TcpConnection<TimeWait> {
            TcpConnection {
                server_isn: self.server_isn,
                state: TimeWait(()),
            }
        }
    }

    impl TcpConnection<TimeWait> {
        pub const fn expire_time_wait(self) -> TcpConnection<Closed> {
            TcpConnection {
                server_isn: self.server_isn,
                state: Closed(()),
            }
        }
    }
}

let listener = tcp_fsm::TcpConnection::listen(5_000);
let (syn_rcvd, syn_ack) = listener.on_syn(1_000);
let expected_seq = syn_rcvd.next_expected_client_seq();
let (syn_rcvd, spoof_err) = syn_rcvd.on_handshake_ack(9_999, 5_001).err().unwrap();
let established = syn_rcvd.on_handshake_ack(1_001, 5_001).ok().unwrap();
let _closed = established.enter_time_wait().expire_time_wait();
println!("syn_ack={syn_ack:?} expected_seq={expected_seq} spoof_err={spoof_err:?}");
// syn_ack=(5000, 1001) expected_seq=1001 spoof_err=SequenceMismatch
```

</details>

**لماذا يحمي هذا التصميم من الانتقالات غير الصالحة ومن هجمات إجهاض المصافحة؟**
بمجرد استدعاء `listener.on_syn(1_000)` تُستهلك قيمة `TcpConnection<Listen>` وتتحول إلى `TcpConnection<SynReceived>`؛ فلا يمكن القفز مباشرةً إلى `enter_time_wait()` أو قراءة `next_expected_client_seq()` قبل وصول `SYN`.

وعند وصول حزمة `ACK` منتحَلة، يعود مقبض `TcpConnection<SynReceived>` سليمًا داخل `Err((syn_rcvd, SequenceMismatch))` ليكمل المصافحة فور وصول الإقرار الحقيقي.

ستجد التنفيذ المرجعي الكامل لـ `TcpConnection` و`TcpState` في [`examples/level-20-network-edge/src/transport/tcp.rs`](../examples/level-20-network-edge/src/transport/tcp.rs).

---

## 5. بروتوكول `UDP`: الخفّة، حدود `MTU`، وصدّ التضخيم

**المشكلة:** يرسل `UDP` حزمًا مستقلة بلا مصافحة ولا حالة؛ فإذا أرسل مهاجم طلبًا صغيرًا بعنوان مصدر منتحَل، قد يرد الخادم بحزمة ضخمة تُستخدم في **هجوم تضخيم (`Amplification Attack`)** ضد الضحية.

**التشبيه:** مثل بطاقة بريدية لا تتحقق من عنوان المرسل؛ إن كانت إجابتك طردًا ضخمًا فسيستغلك المهاجم لإغراق صندوق الضحية.

**أين ينكسر التشبيه:** تتفاقم المشكلة إذا تجاوزت حزمة `UDP` **أقصى وحدة نقل للمسار (`MTU`)** فتُجزّأ في طبقة `IP`، وفقدان شظية واحدة يُسقط الحزمة كلها. لذلك تفرض البروتوكولات الحديثة سقفًا صارمًا لحمولة آمنة (مثل `1200` بايت قبل اكتمال **اكتشاف أقصى وحدة نقل للمسار — `PMTUD`**) وميزانية تضخيم لا تتجاوز **3 أضعاف** البايتات المستلمة قبل التحقق من عنوان النظير.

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

## 6. `QUIC` (`RFC 9000`): استقلالية التدفقات وهجرة المسار المحمية بالحالة النوعية

**المشكلة:** فوق `TCP`، يُعطّل فقدان حزمة واحدة جميع الطلبات (**حجب رأس الطابور — `Head-of-Line Blocking`**)، وينقطع الاتصال فور تبدّل الشبكة من `Wi-Fi` إلى الجوال لأن `TCP` مربوط برباعية العناوين والمنافذ. وفي المقابل، إذا سمح خادم `QUIC` بتحديث عنوان النظير `peer_addr` بمجرد وصول حزمة تحمل `Connection ID` مطابقًا، فسيستغل المهاجم هجرة الاتصال لتوجيه سيل من حزم الخادم نحو عنوان ضحية منتحَل.

**التشبيه:** يشبه `TCP` حارة مرور واحدة توقف كل السيارات خلف سيارة معطّلة، بينما يشبه `QUIC` طريقًا متعدد الحارات مع بطاقة تعريف ثابتة للرحلة (**معرّف الاتصال — `Connection ID`**) لا تتغير حتى لو بدّلت الطريق. وعندما تدّعي أنك انتقلت إلى عنوان جديد، لا يرسل إليك الخادم طرودك فورًا، بل يرسل إليك أولًا بطاقة تحدٍ مختومة (`PATH_CHALLENGE`) تحمل رمزًا عشوائيًا من 8 بايتات، ولا يغيّر عنوانك الفعلي إلا بعد أن تعيد له الرمز نفسه (`PATH_RESPONSE`).

**أين ينكسر التشبيه:** في `QUIC` يدمج النقل **أمان طبقة النقل (`TLS 1.3`)** فوق `UDP` ليحمي ترويسات النقل نفسها؛ لكن في التنفيذ البرمجي لا يكفي وجود تحدٍّ نظريًا، بل يجب فرض ثلاثة ضمانات صارمة:
1. **حالة نوعية صفرية الحجم عبر `PhantomData<fn() -> S>`:** على خلاف `TcpConnection` التي امتلكت حقلًا فعليًا `state: S`، لا تخزّن `QuicPathMigration<S: QuicPathState>` قيمة من النوع `S` داخلها. يرفض مترجم Rust أي معامل نوعي غير مستخدم، ولذا نضيف الحقل الصفري الحجم `_state: PhantomData<fn() -> S>` لربط نوع الحالة بالبنية عند وقت الترجمة دون حجز أي بايت إضافي، ودون ادّعاء امتلاك قيمة من `S` (فلا يؤثر في قواعد الهدم `drop-check` ولا يفرض تباينًا غير مرغوب).
2. **مقارنة غير قصيرة الدائرة (`ct_eq_8` و`black_box`):** تجمع `ct_eq_8` فروق البايتات عبر `XOR` داخل `std::hint::black_box` (أداة قياس أداء تعليمية بالمكتبة القياسية بلا ضمان تشفيري لثبات الزمن؛ الإنتاج يتطلب `subtle::ConstantTimeEq`). كما ندمج فحص `Connection ID` وفحص رمز الاستجابة بمعامل `&` البتّي بدل `||` كي يُفحص كلا الشرطين دائمًا.
3. **استرداد المقبض عند الاستجابة المنتحَلة (`RFC 9000` §8.2.3):** إذا وصلت استجابة `PATH_RESPONSE` مزوّرة من مهاجم خارج المسار والتحدي ما زال نشطًا، تعيد `complete_path_migration` المقبض المعلّق داخل `PathMigrationError { error, pending: Some(migration) }` كي لا تُجهَض الهجرة، بينما تعيد `pending: None` عند تقادم المقبض أو غياب التحدي ليسقط فورًا.

أولًا، نُعرّف أنواع الحالة النوعية صفرية الحجم داخل وحدة خاصة `quic_state` عبر `PhantomData<fn() -> S>` بحيث تبقى حقول `QuicPathMigration` مخفية ولا يمكن تزوير `PathValidated` خارج الوحدة:

```rust
mod quic_state {
    use std::marker::PhantomData;
    use std::net::SocketAddr;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait QuicPathState: sealed::Sealed {}
    pub struct PathChallenged(());
    pub struct PathValidated(());
    impl sealed::Sealed for PathChallenged {}
    impl sealed::Sealed for PathValidated {}
    impl QuicPathState for PathChallenged {}
    impl QuicPathState for PathValidated {}

    pub struct QuicPathMigration<S: QuicPathState> {
        candidate_addr: SocketAddr,
        challenge_token: [u8; 8],
        _state: PhantomData<fn() -> S>,
    }

    impl QuicPathMigration<PathChallenged> {
        pub const fn start(candidate_addr: SocketAddr, challenge_token: [u8; 8]) -> Self {
            Self { candidate_addr, challenge_token, _state: PhantomData }
        }

        pub const fn promote(self) -> QuicPathMigration<PathValidated> {
            QuicPathMigration {
                candidate_addr: self.candidate_addr,
                challenge_token: self.challenge_token,
                _state: PhantomData,
            }
        }
    }

    impl QuicPathMigration<PathValidated> {
        pub const fn validated_peer_addr(&self) -> SocketAddr {
            self.candidate_addr
        }
    }
}

let candidate = std::net::SocketAddr::from(([203, 0, 113, 44], 61000));
let challenged = quic_state::QuicPathMigration::start(candidate, [0x22; 8]);
let validated = challenged.promote();
println!("validated_peer={}", validated.validated_peer_addr());
// validated_peer=203.0.113.44:61000
```

ثانيًا، تدير البنية `QuicEdgeConn` دورة التحدي والتحقق وفق `RFC 9000` §8.2.3:
- ترفض المقبض المتقادم `stale` مع إسقاطه (`pending: None`)، وتحافظ على المقبض النشط `fresh` عند وصول استجابة منتحَلة.
- في التنفيذ الكامل أدناه (`mod quic_migration`) تُستبدل المقارنة المباشرة بدالة `ct_eq_8` غير قصيرة الدائرة (وبـ `subtle::ConstantTimeEq` في الإنتاج).

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MigrationError {
    NoPendingChallenge,
    StaleHandle,
    InvalidPathResponse,
}

struct PendingMigration {
    candidate_addr: &'static str,
    challenge_token: [u8; 8],
}

struct QuicEdgeConn {
    cid: [u8; 8],
    peer_addr: &'static str,
    pending: Option<(&'static str, [u8; 8])>,
}

impl QuicEdgeConn {
    fn initiate_path_challenge(
        &mut self,
        new_addr: &'static str,
        token: [u8; 8],
    ) -> PendingMigration {
        self.pending = Some((new_addr, token));
        PendingMigration { candidate_addr: new_addr, challenge_token: token }
    }

    fn complete_path_migration(
        &mut self,
        migration: PendingMigration,
        offered_cid: [u8; 8],
        resp_token: [u8; 8],
    ) -> Result<&'static str, (MigrationError, Option<PendingMigration>)> {
        let Some((addr, tok)) = self.pending else {
            return Err((MigrationError::NoPendingChallenge, None));
        };
        if !((migration.candidate_addr == addr) & (migration.challenge_token == tok)) {
            return Err((MigrationError::StaleHandle, None));
        }
        if !((offered_cid == self.cid) & (resp_token == tok)) {
            return Err((MigrationError::InvalidPathResponse, Some(migration)));
        }
        self.pending = None;
        self.peer_addr = addr;
        Ok(self.peer_addr)
    }
}

let mut conn = QuicEdgeConn { cid: [1; 8], peer_addr: "198.51.100.10:50000", pending: None };
let stale = conn.initiate_path_challenge("203.0.113.44:61000", [0x11; 8]);
let fresh = conn.initiate_path_challenge("203.0.113.44:61000", [0x22; 8]);
let (stale_err, _) = conn.complete_path_migration(stale, [1; 8], [0x22; 8]).err().unwrap();
let (_, retry) = conn.complete_path_migration(fresh, [1; 8], [0x99; 8]).err().unwrap();
let migrated_peer = conn.complete_path_migration(retry.unwrap(), [1; 8], [0x22; 8]).ok().unwrap();
println!("stale={stale_err:?} migrated_peer={migrated_peer}");
// stale=StaleHandle migrated_peer=203.0.113.44:61000
```

ولجمع الحالة النوعية صفرية الحجم مع `ct_eq_8` غير قصيرة الدائرة في وحدة واحدة:
- تعرض الكتلة المطوية أدناه وحدة `quic_migration` الكاملة بضماناتها الثلاثة مجتمعة.
- تدمج فحص `Connection ID` ورمز التحدي بالمعامل البتّي `&` لمنع تسريب موضع الفشل.

<details>
<summary>الكود المجمّع الكامل لهجرة مسار QUIC المحمية بالحالة النوعية (`mod quic_migration`)</summary>

```rust
mod quic_migration {
    use std::hint::black_box;
    use std::marker::PhantomData;
    use std::net::SocketAddr;

    mod sealed {
        pub trait Sealed {}
    }

    pub trait QuicPathState: sealed::Sealed {}
    pub struct PathChallenged(());
    pub struct PathValidated(());
    impl sealed::Sealed for PathChallenged {}
    impl sealed::Sealed for PathValidated {}
    impl QuicPathState for PathChallenged {}
    impl QuicPathState for PathValidated {}

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum MigrationError {
        NoPendingChallenge,
        StaleHandle,
        InvalidPathResponse,
    }

    pub struct QuicPathMigration<S: QuicPathState> {
        candidate_addr: SocketAddr,
        challenge_token: [u8; 8],
        _state: PhantomData<fn() -> S>,
    }

    impl QuicPathMigration<PathValidated> {
        pub const fn validated_peer_addr(&self) -> SocketAddr {
            self.candidate_addr
        }
    }

    pub struct PathMigrationError {
        pub error: MigrationError,
        pub pending: Option<QuicPathMigration<PathChallenged>>,
    }

    fn ct_eq_8(left: &[u8; 8], right: &[u8; 8]) -> bool {
        let mut diff = 0u8;
        for idx in 0..8 {
            diff |= black_box(left[idx] ^ right[idx]);
        }
        black_box(diff) == 0
    }

    pub struct QuicEdgeConn {
        cid: [u8; 8],
        peer_addr: SocketAddr,
        pending: Option<(SocketAddr, [u8; 8])>,
    }

    impl QuicEdgeConn {
        pub const fn new(cid: [u8; 8], peer_addr: SocketAddr) -> Self {
            Self { cid, peer_addr, pending: None }
        }

        pub fn initiate_path_challenge(
            &mut self,
            new_addr: SocketAddr,
            token: [u8; 8],
        ) -> QuicPathMigration<PathChallenged> {
            self.pending = Some((new_addr, token));
            QuicPathMigration {
                candidate_addr: new_addr, challenge_token: token, _state: PhantomData,
            }
        }

        pub fn complete_path_migration(
            &mut self,
            migration: QuicPathMigration<PathChallenged>,
            offered_cid: [u8; 8],
            resp_token: [u8; 8],
        ) -> Result<QuicPathMigration<PathValidated>, PathMigrationError> {
            let err = |error, pending| PathMigrationError { error, pending };
            let Some((addr, tok)) = self.pending else {
                return Err(err(MigrationError::NoPendingChallenge, None));
            };
            let addr_ok = migration.candidate_addr == addr;
            let handle_ok = ct_eq_8(&migration.challenge_token, &tok);
            if !(addr_ok & handle_ok) {
                return Err(err(MigrationError::StaleHandle, None));
            }
            let cid_ok = ct_eq_8(&offered_cid, &self.cid);
            let tok_ok = ct_eq_8(&resp_token, &tok);
            if !(cid_ok & tok_ok) {
                return Err(err(MigrationError::InvalidPathResponse, Some(migration)));
            }
            self.pending = None;
            self.peer_addr = addr;
            Ok(QuicPathMigration {
                candidate_addr: addr, challenge_token: [0u8; 8], _state: PhantomData,
            })
        }
    }
}

let streams = [(0u64, true, 512usize), (1u64, false, 1_024usize)];
let deliverable = streams.iter().filter(|(_, gap, bytes)| !gap && *bytes > 0).count();
let initial_peer = std::net::SocketAddr::from(([198, 51, 100, 10], 50000));
let next_peer = std::net::SocketAddr::from(([203, 0, 113, 44], 61000));
let mut conn = quic_migration::QuicEdgeConn::new([1; 8], initial_peer);
let stale = conn.initiate_path_challenge(next_peer, [0x11; 8]);
let fresh = conn.initiate_path_challenge(next_peer, [0x22; 8]);
let stale_err = conn.complete_path_migration(stale, [1; 8], [0x22; 8]).err().unwrap();
let spoof_err = conn.complete_path_migration(fresh, [1; 8], [0x99; 8]).err().unwrap();
let recovered = spoof_err.pending.unwrap();
let validated = conn.complete_path_migration(recovered, [1; 8], [0x22; 8]).ok().unwrap();
let peer = validated.validated_peer_addr();
println!("deliverable={deliverable} stale={:?} migrated_peer={peer}", stale_err.error);
// deliverable=1 stale=StaleHandle migrated_peer=203.0.113.44:61000
```

</details>

**لماذا يجمع هذا النمط بين استقلالية التدفقات وأمان الهجرة؟**
فجوة البيانات على التدفق `0` تُبقيه وحده في الانتظار بينما يُسلَّم التدفق `1` فورًا لأن كل تدفق يملك طابور إعادة تجميع مستقلًا.

وعند الهجرة، يرفض الخادم المقبض القديم `stale` مع `pending: None` لأن رمز التحدي المربوط به لم يطابق التحدي الأحدث عبر `ct_eq_8`، بينما يعيد المقبض النشط `fresh` داخل `pending: Some(...)` عند وصول `PATH_RESPONSE` مزوّر ليكمل الهجرة فور وصول الاستجابة الصحيحة.

يطبّق التنفيذ المرجعي في [`examples/level-20-network-edge/src/transport/quic.rs`](../examples/level-20-network-edge/src/transport/quic.rs) هذه الآلية عبر `QuicConnection::complete_path_migration` و`QuicPathMigration` و`PathMigrationError` مع حصر رمز التحدي داخل `PathChallenged` ومهلة صلاحية رتيبة عبر [`ttl-store`](../examples/ttl-store/).

---

## 7. تأطير `QUIC` بالأعداد متغيرة الطول (`VarInt`)

**المشكلة:** كيف يضغط `QUIC` أطوال الحقول الصغيرة داخل ترويسات الإطارات دون هدر 8 بايتات ثابتة لكل عدّاد صغير، وكيف يعرف المحلّل طول العدد فور قراءة أول بايت؟

**التشبيه:** ترميز **الأعداد الصحيحة متغيرة الطول (`VarInt`)** يشبه كتابة رقم صغير في خانة واحدة وحجز ثماني خانات فقط للأرقام الضخمة، مع وضع علامة في أول خانة تخبر القارئ فورًا كم خانة سيقرأ.

**أين ينكسر التشبيه:** يخصّص `RFC 9000` §16 البتّين العلويين من أول بايت لتحديد الطول الإجمالي (`00` ← `1` بايت، `01` ← `2` بايت، `10` ← `4` بايتات، `11` ← `8` بايتات)، فتبقى 62 بتًا كحد أقصى للقيمة الفعلية بعد مسح البتّين العلويين.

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

**المشكلة:** لماذا تُعدّ بيانات الاستئناف الفوري (**`0-RTT`**) التي تُرسل مع أول حزمة قبل اكتمال المصافحة خطيرة على العمليات المغيّرة للحالة مثل الدفع أو حذف الحساب؟

**التشبيه:** يشبه `0-RTT` إرسال طلب قهوة عبر الرسائل قبل جلوسك على الطاولة: أسرع بجولة كاملة، لكن إذا تكرّر إرسال الرسالة بسبب انقطاع الشبكة أو تدخّل مهاجم فسيصلك كوبان وتدفع مرتين.

**أين ينكسر التشبيه:** بيانات `0-RTT` تُشفَّر بمفتاح مشتق من جلسة سابقة، لذا تفتقر للسرّية الأمامية الكاملة وتقبل **إعادة التشغيل (`Replay Attack`)** عبر خوادم الحافة الموزّعة؛ وعليه يجب قصرها على العمليات المتكافئة (`Idempotent`) المقترنة بسجل منع إعادة تشغيل محدود السعة (`Anti-Replay Cache`).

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

**المشكلة:** كيف تتعامل بوابة التطبيق مع ترويسة `Early-Data: 1` (`RFC 8470`) القادمة عبر `QUIC 0-RTT` لرفض الطلبات المغيّرة للحالة قبل تنفيذها؟

**التشبيه:** مثل موظف استقبال يقبل الاستعلام السريع عبر الهاتف دون موعد (`GET`)، لكنه يطلب حضورك شخصيًا لأي تعديل مالي (`POST`) ويردّ عليك «مبكرًا جدًا — أكمل المصافحة أولًا».

**أين ينكسر التشبيه:** ترويسة `Early-Data: 1` لا تمنع إعادة التشغيل وحدها، بل تمنح الخادم إشارة قياسية للردّ برمز `425 Too Early` كي يُعيد العميل إرسال الطلب تلقائيًا بعد اكتمال مصافحة **جولة ذهاب وإياب واحدة (`1-RTT`)** الكاملة.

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

**المصادر:** [RFC 9293 (TCP)](https://datatracker.ietf.org/doc/html/rfc9293)، [RFC 9438 (CUBIC)](https://datatracker.ietf.org/doc/html/rfc9438)، [RFC 768 (UDP)](https://datatracker.ietf.org/doc/html/rfc768)، [RFC 9000 (QUIC)](https://datatracker.ietf.org/doc/html/rfc9000)، [RFC 8470 (Early Data)](https://datatracker.ietf.org/doc/html/rfc8470) | **السابق:** [20.2 التوجيه العالمي، أسماء النطاقات، وحافة الشبكة](02-routing-dns-and-edge.md) | **التالي:** [20.4 بروتوكولات الويب والوسيط العكسي وموازن الأحمال](04-http-proxies-and-load-balancing.md) | **الدليل:** [دليل المستوى](./README.md)
