//! الدرس 7.1: تحليل البروتوكولات الثنائية الصفري النسخ وتأطير تدفّق TCP بحدود صارمة.

use std::fmt;
use std::io::{self, ErrorKind, Read};

/// إصدار البروتوكول المدعوم في الترويسة.
pub const PROTOCOL_VERSION: u8 = 1;

/// طول الترويسة الثابت بالبايت: `[version: u8][flags: u8][len: u16 big-endian]`.
pub const HEADER_LEN: usize = 4;

/// السقف الأمني الأقصى لطول الحمولة لمنع استنزاف الذاكرة (OOM DoS).
pub const MAX_PAYLOAD: u16 = 1024;

/// إطار ثنائي مُستعار صفري النسخ يشير مباشرةً إلى بايتات مخزن الاستقبال.
#[derive(Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    pub version: u8,
    pub flags: u8,
    pub payload: &'a [u8],
}

/// أخطاء التحليل والترميز للإطارات الثنائية دون أي `panic!`.
#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    Truncated,
    UnsupportedVersion(u8),
    PayloadTooLarge(usize),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated binary frame"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported protocol version: {v}"),
            Self::PayloadTooLarge(len) => {
                write!(f, "payload length {len} exceeds MAX_PAYLOAD ({MAX_PAYLOAD})")
            }
        }
    }
}

impl std::error::Error for ParseError {}

/// يحلّل إطارًا ثنائيًا صفري النسخ من شريحة بايتات ويرجع `(Frame, remaining_bytes)`.
///
/// يعتمد على `split_at_checked` و `u16::from_be_bytes` بحيث لا يسبّب `panic!` أبدًا
/// مهما كانت المدخلات مشوّهة أو مقطوعة.
pub fn parse_frame<'a>(input: &'a [u8]) -> Result<(Frame<'a>, &'a [u8]), ParseError> {
    let (hdr, rest) = input.split_at_checked(HEADER_LEN).ok_or(ParseError::Truncated)?;
    let version = hdr[0];
    if version != PROTOCOL_VERSION {
        return Err(ParseError::UnsupportedVersion(version));
    }
    let flags = hdr[1];
    let len = u16::from_be_bytes([hdr[2], hdr[3]]);
    if len > MAX_PAYLOAD {
        return Err(ParseError::PayloadTooLarge(usize::from(len)));
    }
    let (payload, tail) = rest
        .split_at_checked(usize::from(len))
        .ok_or(ParseError::Truncated)?;

    Ok((
        Frame {
            version,
            flags,
            payload,
        },
        tail,
    ))
}

/// يرمّز إطارًا ثنائيًا صالحًا بترتيب Big-Endian بعد التحقق من الإصدار وسقف الحمولة.
pub fn encode_frame(version: u8, flags: u8, payload: &[u8]) -> Result<Vec<u8>, ParseError> {
    if version != PROTOCOL_VERSION {
        return Err(ParseError::UnsupportedVersion(version));
    }
    if payload.len() > usize::from(MAX_PAYLOAD) {
        return Err(ParseError::PayloadTooLarge(payload.len()));
    }
    let len_be = (payload.len() as u16).to_be_bytes();
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.push(version);
    out.push(flags);
    out.extend_from_slice(&len_be);
    out.extend_from_slice(payload);
    Ok(out)
}

/// يحلّل سجل TLV (`[tag: u8][len: u8][value: len bytes]`) بأمان صفري النسخ.
pub fn parse_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (hdr, rest) = input.split_at_checked(2)?;
    let tag = hdr[0];
    let len = usize::from(hdr[1]);
    let (value, tail) = rest.split_at_checked(len)?;
    Some((tag, value, tail))
}

/// يقرأ إطارًا مؤطَّرًا من تدفّق (مثل `TcpStream`) داخل مخزن قابل لإعادة الاستخدام.
///
/// يفحص `version` و `len <= MAX_PAYLOAD` **قبل أي تخصيص ذاكرة** على `buf`
/// لحماية الخادم من هجمات استنزاف الذاكرة (OOM DoS).
pub fn read_bounded_frame<R: Read>(reader: &mut R, buf: &mut Vec<u8>) -> io::Result<()> {
    let mut hdr = [0u8; HEADER_LEN];
    reader.read_exact(&mut hdr)?;

    if hdr[0] != PROTOCOL_VERSION {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("unsupported protocol version: {}", hdr[0]),
        ));
    }

    let len = u16::from_be_bytes([hdr[2], hdr[3]]);
    if len > MAX_PAYLOAD {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "payload exceeds MAX_PAYLOAD",
        ));
    }

    buf.clear();
    buf.reserve(HEADER_LEN + usize::from(len));
    buf.extend_from_slice(&hdr);
    buf.resize(HEADER_LEN + usize::from(len), 0);
    reader.read_exact(&mut buf[HEADER_LEN..])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};
    use std::thread;
    use std::time::Duration;

    const IO_TIMEOUT: Duration = Duration::from_millis(500);

    #[test]
    fn parse_and_encode_frame_roundtrip() {
        let encoded = encode_frame(PROTOCOL_VERSION, 0x04, b"ok!").unwrap();
        assert_eq!(encoded, [0x01, 0x04, 0x00, 0x03, b'o', b'k', b'!']);

        let mut with_tail = encoded.clone();
        with_tail.push(0xFF);
        let (frame, tail) = parse_frame(&with_tail).unwrap();
        assert_eq!(
            frame,
            Frame {
                version: 1,
                flags: 0x04,
                payload: b"ok!",
            }
        );
        assert_eq!(tail, &[0xFF]);
    }

    #[test]
    fn parse_frame_rejects_truncated_version_and_oversized() {
        assert_eq!(parse_frame(&[]), Err(ParseError::Truncated));
        assert_eq!(parse_frame(&[0x01, 0x00]), Err(ParseError::Truncated));
        assert_eq!(
            parse_frame(&[0x02, 0x00, 0x00, 0x00]),
            Err(ParseError::UnsupportedVersion(2))
        );
        assert_eq!(
            parse_frame(&[0x01, 0x00, 0x04, 0x01]),
            Err(ParseError::PayloadTooLarge(1025))
        );
        assert_eq!(
            parse_frame(&[0x01, 0x00, 0x00, 0x04, b'a', b'b']),
            Err(ParseError::Truncated)
        );
    }

    #[test]
    fn parse_tlv_handles_valid_and_truncated() {
        assert_eq!(
            parse_tlv(&[0x0A, 0x02, 0x11, 0x22, 0xFF]),
            Some((0x0A, &[0x11, 0x22][..], &[0xFF][..]))
        );
        assert_eq!(parse_tlv(&[0x0A, 0x05, 0x11]), None);
        assert_eq!(parse_tlv(&[]), None);
    }

    #[test]
    fn tcp_loopback_framed_io_handles_fragmentation_and_rejects_oversized_without_alloc() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || -> io::Result<()> {
            // اتصال 1: إطار صالح يصل مجزّأً على دفعتين عبر TCP
            let (mut s1, _) = listener.accept()?;
            s1.set_read_timeout(Some(IO_TIMEOUT))?;
            s1.set_write_timeout(Some(IO_TIMEOUT))?;
            let mut buf = Vec::new();
            read_bounded_frame(&mut s1, &mut buf)?;
            let (frame, tail) = parse_frame(&buf).expect("valid framed payload");
            assert!(tail.is_empty());
            assert_eq!(frame.flags, 0x04);
            assert_eq!(frame.payload, b"ok!");
            s1.write_all(b"ACK")?;

            // اتصال 2: ترويسة بطول يتجاوز MAX_PAYLOAD تُرفض قبل أي تخصيص
            let (mut s2, _) = listener.accept()?;
            s2.set_read_timeout(Some(IO_TIMEOUT))?;
            let mut fresh_buf = Vec::new();
            let err = read_bounded_frame(&mut s2, &mut fresh_buf).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidData);
            assert_eq!(fresh_buf.capacity(), 0);
            Ok(())
        });

        let mut c1 = TcpStream::connect(addr).unwrap();
        c1.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
        c1.set_write_timeout(Some(IO_TIMEOUT)).unwrap();
        c1.write_all(&[0x01, 0x04]).unwrap();
        c1.write_all(&[0x00, 0x03, b'o', b'k', b'!']).unwrap();
        let mut ack = [0u8; 3];
        c1.read_exact(&mut ack).unwrap();
        assert_eq!(&ack, b"ACK");

        let mut c2 = TcpStream::connect(addr).unwrap();
        c2.set_write_timeout(Some(IO_TIMEOUT)).unwrap();
        c2.write_all(&[0x01, 0x00, 0x08, 0x00]).unwrap();
        drop(c2);

        server.join().expect("server thread panicked").unwrap();
    }
}
