//! آلة حالة مصافحة `TCP` الثلاثية (`RFC 9293`) بنمط الحالة النوعية المختومة (`Sealed Typestate`).

use super::TransportError;
use std::marker::PhantomData;

mod sealed {
    pub trait Sealed {}
}

/// سمة حالة مختومة (`Sealed Trait`) لدورة حياة اتصال `TCP` (RFC 9293).
///
/// ```compile_fail,E0277
/// use level_20_network_edge::transport::TcpState;
///
/// struct FakeTcpState;
/// // ❌ لا يُترجم: السمة TcpState مختومة ولا يمكن تطبيقها خارج الحزمة
/// impl TcpState for FakeTcpState {}
/// ```
pub trait TcpState: sealed::Sealed {}

/// حالة الاستماع الأولية قبل وصول حزمة `SYN`؛ لا تحمل رقم تتابع وهميًا للعميل.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Listen(());

/// حالة استلام `SYN`؛ تحمل رقم التتابع التالي المتوقع من العميل (`client_isn + 1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SynReceived {
    next_expected_client_seq: u32,
}

/// حالة اتصال `TCP` القائم بعد إتمام المصافحة الثلاثية بنجاح.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Established(());

/// حالة الانتظار `TIME_WAIT` لمدة `2*MSL` لتصريف الحزم المتأخرة في الشبكة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeWait(());

/// حالة إغلاق اتصال `TCP` نهائيًا بعد انقضاء مهلة `2*MSL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

/// اتصال `TCP` محكوم بالحالة النوعية المختومة (`Listen` -> `SynReceived` -> `Established` -> `TimeWait` -> `Closed`)
/// دون أي فحص حالة وقت التشغيل أو حقول وهمية.
///
/// ```compile_fail,E0599
/// use level_20_network_edge::transport::{Listen, TcpConnection};
///
/// let tcp = TcpConnection::<Listen>::listen(5000, 65_535);
/// // ❌ لا يُترجم: لا يمكن استدعاء on_handshake_ack في حالة Listen قبل استلام SYN
/// let _ = tcp.on_handshake_ack(1001, 5001);
/// ```
///
/// ```compile_fail,E0599
/// use level_20_network_edge::transport::{Listen, TcpConnection};
///
/// let tcp = TcpConnection::<Listen>::listen(5000, 65_535);
/// // ❌ لا يُترجم: لا يمكن الانتقال إلى TIME_WAIT قبل إتمام المصافحة الثلاثية
/// let _ = tcp.enter_time_wait();
/// ```
///
/// ```compile_fail,E0599
/// use level_20_network_edge::transport::{Listen, TcpConnection};
///
/// let tcp = TcpConnection::<Listen>::listen(5000, 65_535);
/// let (syn_rcvd, _) = tcp.on_syn(1000);
/// let established = syn_rcvd.on_handshake_ack(1001, 5001).unwrap();
/// // ❌ لا يُترجم: لا يمكن استدعاء expire_time_wait قبل الدخول في حالة TimeWait
/// let _ = established.expire_time_wait();
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct TcpConnection<S: TcpState> {
    server_isn: u32,
    recv_window: u16,
    state: S,
    _marker: PhantomData<fn() -> S>,
}

impl<S: TcpState> TcpConnection<S> {
    pub const fn server_isn(&self) -> u32 {
        self.server_isn
    }

    pub const fn recv_window(&self) -> u16 {
        self.recv_window
    }
}

impl TcpConnection<Listen> {
    /// ينشئ مستمع `TCP` جديدًا برقم تتابع ابتدائي للخادم ونافذة استقبال.
    pub const fn listen(server_isn: u32, recv_window: u16) -> Self {
        Self {
            server_isn,
            recv_window,
            state: Listen(()),
            _marker: PhantomData,
        }
    }

    /// يستقبل حزمة `SYN` من العميل وينتقل استهلاكيًا إلى [`SynReceived`] مع إعادة `(server_isn, ack_num)` لـ `SYN-ACK`.
    pub const fn on_syn(self, client_isn: u32) -> (TcpConnection<SynReceived>, (u32, u32)) {
        let ack_num = client_isn.wrapping_add(1);
        let next = TcpConnection {
            server_isn: self.server_isn,
            recv_window: self.recv_window,
            state: SynReceived {
                next_expected_client_seq: ack_num,
            },
            _marker: PhantomData,
        };
        (next, (self.server_isn, ack_num))
    }
}

impl TcpConnection<SynReceived> {
    /// يعيد رقم التتابع التالي المتوقع من العميل (`client_isn + 1`) المتاح فقط بعد استلام `SYN`.
    pub const fn next_expected_client_seq(&self) -> u32 {
        self.state.next_expected_client_seq
    }

    /// يستقبل حزمة `ACK` النهائية وينتقل استهلاكيًا إلى [`Established`] بعد التحقق من أرقام التتابع والإقرار،
    /// أو يعيد مقبض [`TcpConnection<SynReceived>`] غير مستهلَك مع خطأ عدم التطابق وفق `RFC 9293` §3.10.7.3.
    pub fn on_handshake_ack(
        self,
        client_seq: u32,
        client_ack: u32,
    ) -> Result<TcpConnection<Established>, (TcpConnection<SynReceived>, TransportError)> {
        if client_seq != self.state.next_expected_client_seq {
            let expected = self.state.next_expected_client_seq;
            return Err((
                self,
                TransportError::TcpSequenceMismatch {
                    expected,
                    got: client_seq,
                },
            ));
        }
        let expected_ack = self.server_isn.wrapping_add(1);
        if client_ack != expected_ack {
            return Err((
                self,
                TransportError::TcpSequenceMismatch {
                    expected: expected_ack,
                    got: client_ack,
                },
            ));
        }
        Ok(TcpConnection {
            server_isn: self.server_isn,
            recv_window: self.recv_window,
            state: Established(()),
            _marker: PhantomData,
        })
    }
}

impl TcpConnection<Established> {
    /// ينتقل استهلاكيًا إلى حالة [`TimeWait`] عند إغلاق الاتصال لضمان تصريف الحزم المتأخرة.
    pub const fn enter_time_wait(self) -> TcpConnection<TimeWait> {
        TcpConnection {
            server_isn: self.server_isn,
            recv_window: self.recv_window,
            state: TimeWait(()),
            _marker: PhantomData,
        }
    }
}

impl TcpConnection<TimeWait> {
    /// يغلق الاتصال نهائيًا بالانتقال إلى [`Closed`] بعد انقضاء مهلة `2*MSL`.
    pub const fn expire_time_wait(self) -> TcpConnection<Closed> {
        TcpConnection {
            server_isn: self.server_isn,
            recv_window: self.recv_window,
            state: Closed(()),
            _marker: PhantomData,
        }
    }
}
