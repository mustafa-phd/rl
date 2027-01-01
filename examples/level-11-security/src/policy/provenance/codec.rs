//! الترميز القانوني الثنائي الحتمي لإثبات مصدر `SLSA` والعرض المستعار صفري التخصيص.

use std::convert::Infallible;

use stack_buf_primitives::{BufFull, FixedBuf};

use super::super::isolation::PolicyViolation;
use super::types::{MAX_PROVENANCE_FIELD_LEN, MAX_SBOM_COMPONENTS, SbomComponent, SlsaProvenance};

const CANONICAL_PROVENANCE_PREFIX: &[u8] = b"slsa-provenance-v1\n";

/// مصبّ بايتات داخلي يوحّد الترميز القانوني وترميز `DSSE PAE` بين المسار المكدّس صفري التخصيص
/// والمسار الاحتياطي على الكومة (`Vec<u8>`) لمنع أي تباين بينهما.
pub(super) trait ByteSink {
    type Error;

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), Self::Error>;
}

impl<const N: usize> ByteSink for FixedBuf<N> {
    type Error = BufFull;

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
        self.push_slice(bytes)
    }
}

/// مصبّ كومة مقفول بسقف صارم (`max_len`) للمسار الاحتياطي لترميز `DSSE PAE`.
pub(super) struct BoundedVecSink {
    buf: Vec<u8>,
    max_len: usize,
}

impl BoundedVecSink {
    pub(super) fn with_cap(initial_cap: usize, max_len: usize) -> Self {
        Self {
            buf: Vec::with_capacity(initial_cap.min(max_len)),
            max_len,
        }
    }

    pub(super) fn as_slice(&self) -> &[u8] {
        &self.buf
    }
}

impl ByteSink for BoundedVecSink {
    type Error = BufFull;

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
        let Some(end) = self.buf.len().checked_add(bytes.len()) else {
            return Err(BufFull);
        };
        if end > self.max_len {
            return Err(BufFull);
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }
}

impl ByteSink for Vec<u8> {
    type Error = Infallible;

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), Self::Error> {
        self.extend_from_slice(bytes);
        Ok(())
    }
}

fn write_len_prefixed<S: ByteSink>(sink: &mut S, bytes: &[u8]) -> Result<(), S::Error> {
    sink.write_bytes(&(bytes.len() as u64).to_le_bytes())?;
    sink.write_bytes(bytes)
}

pub(super) fn encode_canonical_provenance<S: ByteSink>(
    provenance: &SlsaProvenance,
    sink: &mut S,
) -> Result<(), S::Error> {
    sink.write_bytes(CANONICAL_PROVENANCE_PREFIX)?;
    write_len_prefixed(sink, provenance.artifact_name.as_bytes())?;
    write_len_prefixed(sink, provenance.expected_sha256_hex.as_bytes())?;
    write_len_prefixed(sink, provenance.builder_id.as_bytes())?;
    sink.write_bytes(&(provenance.sbom.len() as u64).to_le_bytes())?;
    for component in &provenance.sbom {
        write_len_prefixed(sink, component.name.as_bytes())?;
        write_len_prefixed(sink, component.version.as_bytes())?;
        write_len_prefixed(sink, component.sha256_hex.as_bytes())?;
    }
    Ok(())
}

fn read_u64_le(input: &mut &[u8]) -> Option<u64> {
    let (head, tail) = input.split_at_checked(8)?;
    let bytes: [u8; 8] = head.try_into().ok()?;
    *input = tail;
    Some(u64::from_le_bytes(bytes))
}

fn read_len_prefixed_str_bounded<'a>(
    input: &mut &'a [u8],
    field: &'static str,
    max_len: usize,
) -> Result<&'a str, PolicyViolation<'static>> {
    let len = read_u64_le(input)
        .and_then(|raw_len| usize::try_from(raw_len).ok())
        .ok_or(PolicyViolation::InvalidSignature)?;
    if len > max_len {
        return Err(PolicyViolation::ProvenanceFieldTooLarge {
            field,
            actual: len,
            max: max_len,
        });
    }
    let (head, tail) = input
        .split_at_checked(len)
        .ok_or(PolicyViolation::InvalidSignature)?;
    let text = std::str::from_utf8(head).map_err(|_| PolicyViolation::InvalidSignature)?;
    *input = tail;
    Ok(text)
}

fn read_len_prefixed_str<'a>(input: &mut &'a [u8]) -> Option<&'a str> {
    let len = usize::try_from(read_u64_le(input)?).ok()?;
    let (head, tail) = input.split_at_checked(len)?;
    let text = std::str::from_utf8(head).ok()?;
    *input = tail;
    Some(text)
}

/// عرض مستعار صفري التخصيص لحمولة [`SlsaProvenance`] القانونية بعد التحقق التشفيري من التوقيع.
pub(super) struct BorrowedSlsaProvenance<'a> {
    pub(super) artifact_name: &'a str,
    pub(super) expected_sha256_hex: &'a str,
    pub(super) builder_id: &'a str,
    pub(super) sbom_count: usize,
    sbom_bytes: &'a [u8],
}

pub(super) struct BorrowedSbomComponent<'a> {
    pub(super) name: &'a str,
    pub(super) version: &'a str,
    pub(super) sha256_hex: &'a str,
}

pub(super) struct BorrowedSbomIter<'a> {
    remaining_count: usize,
    bytes: &'a [u8],
}

impl<'a> Iterator for BorrowedSbomIter<'a> {
    type Item = BorrowedSbomComponent<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining_count == 0 {
            return None;
        }
        let name = read_len_prefixed_str(&mut self.bytes)?;
        let version = read_len_prefixed_str(&mut self.bytes)?;
        let sha256_hex = read_len_prefixed_str(&mut self.bytes)?;
        self.remaining_count -= 1;
        Some(BorrowedSbomComponent {
            name,
            version,
            sha256_hex,
        })
    }
}

impl<'a> BorrowedSlsaProvenance<'a> {
    /// يفك ترميز البايتات القانونية الموثَّقة مباشرةً بالاستعارة بصفر تخصيص، ويفرض سقوف
    /// [`MAX_SBOM_COMPONENTS`] و [`MAX_PROVENANCE_FIELD_LEN`] ويرفض أي بتر أو بايتات زائدة.
    pub(super) fn decode(payload: &'a [u8]) -> Result<Self, PolicyViolation<'static>> {
        let mut cursor = payload
            .strip_prefix(CANONICAL_PROVENANCE_PREFIX)
            .ok_or(PolicyViolation::InvalidSignature)?;
        let artifact_name =
            read_len_prefixed_str_bounded(&mut cursor, "artifact_name", MAX_PROVENANCE_FIELD_LEN)?;
        let expected_sha256_hex = read_len_prefixed_str_bounded(
            &mut cursor,
            "expected_sha256_hex",
            MAX_PROVENANCE_FIELD_LEN,
        )?;
        let builder_id =
            read_len_prefixed_str_bounded(&mut cursor, "builder_id", MAX_PROVENANCE_FIELD_LEN)?;
        let sbom_count = read_u64_le(&mut cursor)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(PolicyViolation::InvalidSignature)?;
        if sbom_count > MAX_SBOM_COMPONENTS {
            return Err(PolicyViolation::SbomTooLarge {
                actual: sbom_count,
                max: MAX_SBOM_COMPONENTS,
            });
        }
        let sbom_bytes = cursor;

        // التحقق المسبق من سلامة بنية كل مكوّنات SBOM وسقوف حقولها وعدم وجود بايتات زائدة بصفر تخصيص
        let mut verify_cursor = sbom_bytes;
        for _ in 0..sbom_count {
            let _ = read_len_prefixed_str_bounded(
                &mut verify_cursor,
                "sbom.name",
                MAX_PROVENANCE_FIELD_LEN,
            )?;
            let _ = read_len_prefixed_str_bounded(
                &mut verify_cursor,
                "sbom.version",
                MAX_PROVENANCE_FIELD_LEN,
            )?;
            let _ = read_len_prefixed_str_bounded(
                &mut verify_cursor,
                "sbom.sha256_hex",
                MAX_PROVENANCE_FIELD_LEN,
            )?;
        }
        if !verify_cursor.is_empty() {
            return Err(PolicyViolation::InvalidSignature);
        }

        Ok(Self {
            artifact_name,
            expected_sha256_hex,
            builder_id,
            sbom_count,
            sbom_bytes,
        })
    }

    pub(super) fn sbom_iter(&self) -> BorrowedSbomIter<'a> {
        BorrowedSbomIter {
            remaining_count: self.sbom_count,
            bytes: self.sbom_bytes,
        }
    }

    pub(super) fn to_owned(&self) -> SlsaProvenance {
        let mut sbom = Vec::with_capacity(self.sbom_count);
        for component in self.sbom_iter() {
            sbom.push(SbomComponent {
                name: component.name.to_owned(),
                version: component.version.to_owned(),
                sha256_hex: component.sha256_hex.to_owned(),
            });
        }
        SlsaProvenance {
            artifact_name: self.artifact_name.to_owned(),
            expected_sha256_hex: self.expected_sha256_hex.to_owned(),
            builder_id: self.builder_id.to_owned(),
            sbom,
        }
    }
}
