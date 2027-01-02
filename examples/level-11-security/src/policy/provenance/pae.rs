//! ترميز `DSSE Pre-Authentication Encoding (PAE)` بالمسار المكدّس أولًا
//! (`FixedBuf<STACK_PAE_CAPACITY>`) مع مسار كومة احتياطي مقفول بسقف `MAX_PAE_BYTES`.

use stack_buf_primitives::{BufFull, FixedBuf};

use super::super::isolation::MAX_PROVENANCE_PAYLOAD_BYTES;
use super::codec::{BoundedVecSink, ByteSink};

pub(super) const STACK_PAE_CAPACITY: usize = 4096 + 128;
pub(super) const MAX_PAE_BYTES: usize = MAX_PROVENANCE_PAYLOAD_BYTES + 128;

/// منسّق عشري معصوم من الفشل على المكدّس لقيم `usize` (حتى 20 خانة عشرية لـ `u64::MAX`).
struct UsizeDecimal {
    buf: [u8; 20],
    start: usize,
}

impl UsizeDecimal {
    fn new(mut value: usize) -> Self {
        let mut buf = [0u8; 20];
        let mut pos = buf.len();
        if value == 0 {
            pos -= 1;
            if let Some(slot) = buf.get_mut(pos) {
                *slot = b'0';
            }
        } else {
            while value > 0 && pos > 0 {
                pos -= 1;
                if let Some(slot) = buf.get_mut(pos) {
                    *slot = b'0' + (value % 10) as u8;
                }
                value /= 10;
            }
        }
        Self { buf, start: pos }
    }

    fn as_bytes(&self) -> &[u8] {
        self.buf.get(self.start..).unwrap_or_default()
    }
}

/// يكتب ترميز DSSE Pre-Authentication Encoding (`PAE`) في أي [`ByteSink`]:
/// `DSSEv1 <len(type)> <type> <len(body)> <body>`.
pub(super) fn encode_dsse_pae<S: ByteSink>(
    payload_type: &str,
    payload: &[u8],
    sink: &mut S,
) -> Result<(), S::Error> {
    let type_len = UsizeDecimal::new(payload_type.len());
    let payload_len = UsizeDecimal::new(payload.len());
    sink.write_bytes(b"DSSEv1 ")?;
    sink.write_bytes(type_len.as_bytes())?;
    sink.write_bytes(b" ")?;
    sink.write_bytes(payload_type.as_bytes())?;
    sink.write_bytes(b" ")?;
    sink.write_bytes(payload_len.as_bytes())?;
    sink.write_bytes(b" ")?;
    sink.write_bytes(payload)
}

/// يرمّز `DSSE PAE` على المكدّس أولًا داخل [`FixedBuf<STACK_PAE_CAPACITY>`] دون أي تخصيص كومة،
/// وعند تجاوز السعة المكدّسة يتراجع إلى [`BoundedVecSink`] مقفول بسقف [`MAX_PAE_BYTES`]،
/// ويمرّر شريحة `PAE` الناتجة إلى الإغلاق `f` (مُشترك بين التوقيع والتحقق).
pub(super) fn with_dsse_pae_bounded<R>(
    payload_type: &str,
    payload: &[u8],
    f: impl FnOnce(&[u8]) -> R,
) -> Result<R, BufFull> {
    let mut pae_buf = FixedBuf::<STACK_PAE_CAPACITY>::new();
    match encode_dsse_pae(payload_type, payload, &mut pae_buf) {
        Ok(()) => Ok(f(pae_buf.as_bytes())),
        Err(BufFull) => {
            let initial_cap = payload_type
                .len()
                .saturating_add(payload.len())
                .saturating_add(48);
            let mut pae_vec = BoundedVecSink::with_cap(initial_cap, MAX_PAE_BYTES);
            encode_dsse_pae(payload_type, payload, &mut pae_vec)?;
            Ok(f(pae_vec.as_slice()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usize_decimal_formats_boundary_values_without_panicking() {
        for value in [0usize, 1, 9, 10, 42, 4096, 1_000_000, usize::MAX] {
            let formatted = UsizeDecimal::new(value);
            assert_eq!(formatted.as_bytes(), value.to_string().as_bytes());
        }
    }
}
