//! آلة حالة مصافحة `TCP` الثلاثية الصارمة والمغلقة على الفشل لجدول `Conntrack`.

use super::{ConntrackState, PacketMeta};

/// اتجاه الحزمة نسبةً إلى مبادر اتصال `TCP`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum FlowDirection {
    InitiatorToResponder,
    ResponderToInitiator,
}

/// أعلام `TCP` المصنّفة مرة واحدة لكل تقييم حزمة (مع رفض `SYN+FIN` و`SYN+RST`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TcpFlags {
    BareSyn,
    SynAck,
    Ack,
    FinOrRst,
    None,
}

impl TcpFlags {
    pub(super) const fn classify(pkt: PacketMeta) -> Option<Self> {
        if pkt.tcp_syn && pkt.tcp_fin_or_rst {
            return None;
        }
        if pkt.tcp_fin_or_rst {
            Some(Self::FinOrRst)
        } else if pkt.tcp_syn && pkt.tcp_ack {
            Some(Self::SynAck)
        } else if pkt.tcp_syn {
            Some(Self::BareSyn)
        } else if pkt.tcp_ack {
            Some(Self::Ack)
        } else {
            Some(Self::None)
        }
    }
}

/// سياسة تحديث مهلة الانتهاء بعد انتقال حالة `TCP` صالح.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TtlUpdate {
    Idle,
    Linger,
    Keep,
}

/// نتيجة انتقال حالة `TCP` الصالحة من آلة الحالة المغلقة على الفشل.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TcpTransition {
    pub(super) next_state: ConntrackState,
    pub(super) ttl: TtlUpdate,
}

mod sealed {
    pub trait TcpStateMarker {}
    impl TcpStateMarker for super::ConntrackState {}

    pub const fn assert_sealed<T: TcpStateMarker>() {}
}

pub(super) const fn transition_tcp_state(
    state: ConntrackState,
    dir: FlowDirection,
    flags: TcpFlags,
) -> Option<TcpTransition> {
    sealed::assert_sealed::<ConntrackState>();
    match (state, dir, flags) {
        // SynSent: initiator SYN retransmit, responder SYN+ACK -> SynReceived, or FIN/RST.
        (ConntrackState::SynSent, FlowDirection::InitiatorToResponder, TcpFlags::BareSyn) => {
            Some(TcpTransition {
                next_state: ConntrackState::SynSent,
                ttl: TtlUpdate::Idle,
            })
        }
        (ConntrackState::SynSent, FlowDirection::ResponderToInitiator, TcpFlags::SynAck) => {
            Some(TcpTransition {
                next_state: ConntrackState::SynReceived,
                ttl: TtlUpdate::Idle,
            })
        }
        (ConntrackState::SynSent, _, TcpFlags::FinOrRst) => Some(TcpTransition {
            next_state: ConntrackState::Closing,
            ttl: TtlUpdate::Linger,
        }),

        // SynReceived: initiator ACK -> Established, responder SYN+ACK retransmit, or FIN/RST.
        (ConntrackState::SynReceived, FlowDirection::InitiatorToResponder, TcpFlags::Ack) => {
            Some(TcpTransition {
                next_state: ConntrackState::Established,
                ttl: TtlUpdate::Idle,
            })
        }
        (ConntrackState::SynReceived, FlowDirection::ResponderToInitiator, TcpFlags::SynAck) => {
            Some(TcpTransition {
                next_state: ConntrackState::SynReceived,
                ttl: TtlUpdate::Idle,
            })
        }
        (ConntrackState::SynReceived, _, TcpFlags::FinOrRst) => Some(TcpTransition {
            next_state: ConntrackState::Closing,
            ttl: TtlUpdate::Linger,
        }),

        // Established: bidirectional ACK traffic, or FIN/RST -> Closing (denies SYN/SYN+ACK).
        (ConntrackState::Established, _, TcpFlags::Ack) => Some(TcpTransition {
            next_state: ConntrackState::Established,
            ttl: TtlUpdate::Idle,
        }),
        (ConntrackState::Established, _, TcpFlags::FinOrRst) => Some(TcpTransition {
            next_state: ConntrackState::Closing,
            ttl: TtlUpdate::Linger,
        }),

        // Closing: non-extending linger; ACK stays Closing, second FIN/RST -> Closed.
        (ConntrackState::Closing, _, TcpFlags::Ack) => Some(TcpTransition {
            next_state: ConntrackState::Closing,
            ttl: TtlUpdate::Keep,
        }),
        (ConntrackState::Closing, _, TcpFlags::FinOrRst) => Some(TcpTransition {
            next_state: ConntrackState::Closed,
            ttl: TtlUpdate::Keep,
        }),

        // Closed and all other combinations fail closed.
        _ => None,
    }
}
