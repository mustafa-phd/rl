//! محلّل ترويسات `ICMPv4` و`ICMPv6` بصفر نسخ ودون `panic!` مع دعم `PMTUD` و`NDP`.

use super::IpLinkError;

/// رسائل `ICMPv4` المصنَّفة (بما فيها `Fragmentation Needed` لاكتشاف `PMTUD`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcmpMessage {
    EchoReply { id: u16, seq: u16 },
    DestUnreachFragNeeded { next_hop_mtu: u16 },
    EchoRequest { id: u16, seq: u16 },
    TimeExceeded { code: u8 },
    Other { msg_type: u8, code: u8 },
}

/// يحلّل ترويسة `ICMPv4` بصفر نسخ دون `panic!`.
pub fn parse_icmpv4(raw: &[u8]) -> Result<IcmpMessage, IpLinkError> {
    let (&[msg_type, code, _, _, r4, r5, r6, r7], _) =
        raw.split_first_chunk::<8>()
            .ok_or(IpLinkError::TruncatedIcmp {
                needed: 8,
                actual: raw.len(),
            })?;
    let rest_hi = u16::from_be_bytes([r4, r5]);
    let rest_lo = u16::from_be_bytes([r6, r7]);
    Ok(match (msg_type, code) {
        (0, 0) => IcmpMessage::EchoReply {
            id: rest_hi,
            seq: rest_lo,
        },
        (3, 4) => IcmpMessage::DestUnreachFragNeeded {
            next_hop_mtu: rest_lo,
        },
        (8, 0) => IcmpMessage::EchoRequest {
            id: rest_hi,
            seq: rest_lo,
        },
        (11, c) => IcmpMessage::TimeExceeded { code: c },
        _ => IcmpMessage::Other { msg_type, code },
    })
}

/// رسائل `ICMPv6` المصنَّفة (تشمل `Packet Too Big` لـ `PMTUD` ورسائل `NDP` 133–136).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icmpv6Message {
    PacketTooBig { mtu: u32 },
    EchoRequest { id: u16, seq: u16 },
    EchoReply { id: u16, seq: u16 },
    RouterSolicitation,
    RouterAdvertisement,
    NeighborSolicitation,
    NeighborAdvertisement,
    Other { msg_type: u8, code: u8 },
}

/// يحلّل ترويسة `ICMPv6` بصفر نسخ؛ لاحظ أهمية عدم حظر النوع 2 (`PacketTooBig`) والأنواع 133–136.
pub fn parse_icmpv6(raw: &[u8]) -> Result<Icmpv6Message, IpLinkError> {
    let (&[msg_type, code, _, _, r4, r5, r6, r7], _) =
        raw.split_first_chunk::<8>()
            .ok_or(IpLinkError::TruncatedIcmp {
                needed: 8,
                actual: raw.len(),
            })?;
    Ok(match (msg_type, code) {
        (2, 0) => Icmpv6Message::PacketTooBig {
            mtu: u32::from_be_bytes([r4, r5, r6, r7]),
        },
        (128, 0) => Icmpv6Message::EchoRequest {
            id: u16::from_be_bytes([r4, r5]),
            seq: u16::from_be_bytes([r6, r7]),
        },
        (129, 0) => Icmpv6Message::EchoReply {
            id: u16::from_be_bytes([r4, r5]),
            seq: u16::from_be_bytes([r6, r7]),
        },
        (133, 0) => Icmpv6Message::RouterSolicitation,
        (134, 0) => Icmpv6Message::RouterAdvertisement,
        (135, 0) => Icmpv6Message::NeighborSolicitation,
        (136, 0) => Icmpv6Message::NeighborAdvertisement,
        _ => Icmpv6Message::Other { msg_type, code },
    })
}
