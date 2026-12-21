//! دفاعات الحقن، Path Traversal / Zip Slip، XSS، ورفع الملفات الآمن (الدرس 6.4).
//!
//! يضمّ هذا النموذج:
//! - [`SortColumn`] / [`SortDirection`] / [`OrderByClause`]: قوائم سماح `enum` لمعرّفات SQL `ORDER BY`.
//! - [`safe_join_relative_path`]: دمج مسارات آمن يرفض `..` و Null Bytes والمسارات المطلقة و Zip Slip.
//! - [`escape_html`]: ترميز HTML السياقي ضد XSS.
//! - [`validate_image_upload`]: التحقق من Magic Bytes للصور (PNG/JPEG) ورفض ملفات SVG/HTML المتنكّرة.
//! - [`has_jpeg_exif_metadata`] و [`strip_jpeg_exif_metadata`]: كشف وتجريد مقاطع EXIF/GPS من صور JPEG.

use std::path::{Component, Path, PathBuf};
use thiserror::Error;

/// أخطاء الحقن والمسارات ورفع الملفات.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum InjectionError {
    #[error("unknown or disallowed SQL sort column")]
    DisallowedSortColumn,
    #[error("unknown or disallowed SQL sort direction")]
    DisallowedSortDirection,
    #[error("unsafe path: traversal, absolute path, or control bytes detected")]
    UnsafePath,
    #[error("uploaded file is empty or exceeds maximum allowed size")]
    InvalidUploadSize,
    #[error("uploaded file contains disallowed markup or polyglot signature")]
    PolyglotRejected,
    #[error("uploaded file magic bytes do not match an allowed image format")]
    UnsupportedImageFormat,
    #[error("malformed JPEG stream")]
    MalformedJpeg,
}

/// قائمة سماح مغلقة لأعمدة الفرز المسموح بها في `ORDER BY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortColumn {
    CreatedAt,
    UpdatedAt,
    Email,
    InvoiceTotal,
}

impl SortColumn {
    /// يحوّل مدخل المستخدم النصي إلى عمود مسموح أو يرفضه.
    pub fn parse(input: &str) -> Result<Self, InjectionError> {
        match input {
            "created_at" => Ok(Self::CreatedAt),
            "updated_at" => Ok(Self::UpdatedAt),
            "email" => Ok(Self::Email),
            "invoice_total" => Ok(Self::InvoiceTotal),
            _ => Err(InjectionError::DisallowedSortColumn),
        }
    }

    /// المعرّف الثابت الآمن للدمج في عبارة `ORDER BY`.
    pub fn as_sql_identifier(self) -> &'static str {
        match self {
            Self::CreatedAt => "created_at",
            Self::UpdatedAt => "updated_at",
            Self::Email => "email",
            Self::InvoiceTotal => "invoice_total",
        }
    }
}

/// اتجاه الفرز المسموح به في SQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortDirection {
    Asc,
    Desc,
}

impl SortDirection {
    pub fn parse(input: &str) -> Result<Self, InjectionError> {
        if input.eq_ignore_ascii_case("asc") {
            Ok(Self::Asc)
        } else if input.eq_ignore_ascii_case("desc") {
            Ok(Self::Desc)
        } else {
            Err(InjectionError::DisallowedSortDirection)
        }
    }

    pub fn as_sql(self) -> &'static str {
        match self {
            Self::Asc => "ASC",
            Self::Desc => "DESC",
        }
    }
}

/// عبارة `ORDER BY` مبنية حصريًا من قوائم سماح `enum`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrderByClause {
    pub column: SortColumn,
    pub direction: SortDirection,
}

impl OrderByClause {
    pub fn parse(column: &str, direction: &str) -> Result<Self, InjectionError> {
        Ok(Self {
            column: SortColumn::parse(column)?,
            direction: SortDirection::parse(direction)?,
        })
    }

    /// يعيد جملة `ORDER BY <col> <dir>` آمنة تمامًا من حقن SQL.
    pub fn to_sql(self) -> String {
        format!(
            "ORDER BY {} {}",
            self.column.as_sql_identifier(),
            self.direction.as_sql()
        )
    }
}

/// يدمج مسارًا نسبيًا غير موثوق داخل `base_root` مع منع Path Traversal و Zip Slip.
///
/// يرفض:
/// - المسارات الفارغة أو التي تحتوي على بايت صفري `\0` أو شرطة مائلة عكسية `\`
/// - المسارات المطلقة (`/etc/passwd`) أو بادئات الأقراص (`C:\...`)
/// - أي مكوّن `..` يحاول الهروب من `base_root`.
pub fn safe_join_relative_path(
    base_root: &Path,
    untrusted_rel: &str,
) -> Result<PathBuf, InjectionError> {
    if untrusted_rel.is_empty()
        || untrusted_rel.contains('\0')
        || untrusted_rel.contains('\\')
        || untrusted_rel.starts_with('/')
    {
        return Err(InjectionError::UnsafePath);
    }

    let mut clean_rel = PathBuf::new();
    for comp in Path::new(untrusted_rel).components() {
        match comp {
            Component::Normal(part) => {
                // رفض صيغ بادئات Windows مثل "C:" حتى على Linux
                let part_str = part.to_string_lossy();
                if part_str.contains(':') {
                    return Err(InjectionError::UnsafePath);
                }
                clean_rel.push(part);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(InjectionError::UnsafePath);
            }
        }
    }

    if clean_rel.as_os_str().is_empty() {
        return Err(InjectionError::UnsafePath);
    }

    let joined = base_root.join(&clean_rel);
    if !joined.starts_with(base_root) {
        return Err(InjectionError::UnsafePath);
    }
    Ok(joined)
}

/// ترميز HTML سياقي يمنع حقن الوسوم والخصائص (`XSS`).
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// صيغ الصور المسموح برفعها بعد التحقق من Magic Bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    Png,
    Jpeg,
}

const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const JPEG_MAGIC: &[u8; 3] = &[0xFF, 0xD8, 0xFF];

/// يتحقق من رفع صورة عبر Magic Bytes وسقف الحجم ورفض حمولات SVG/HTML المتنكّرة (Polyglots).
pub fn validate_image_upload(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<ImageFormat, InjectionError> {
    if bytes.is_empty() || bytes.len() > max_bytes {
        return Err(InjectionError::InvalidUploadSize);
    }

    // فحص كامل المخزن المؤقت (حتى max_bytes) لملفات SVG/HTML/XML أو حمولات <script> المتنكّرة
    for needle in [
        b"<svg".as_slice(),
        b"<html".as_slice(),
        b"<script".as_slice(),
        b"<?xml".as_slice(),
    ] {
        if contains_ascii_case_insensitive(bytes, needle) {
            return Err(InjectionError::PolyglotRejected);
        }
    }

    if bytes.starts_with(PNG_MAGIC) {
        Ok(ImageFormat::Png)
    } else if bytes.starts_with(JPEG_MAGIC) {
        Ok(ImageFormat::Jpeg)
    } else {
        Err(InjectionError::UnsupportedImageFormat)
    }
}

fn contains_ascii_case_insensitive(haystack: &[u8], needle_lower: &[u8]) -> bool {
    !needle_lower.is_empty()
        && haystack.windows(needle_lower.len()).any(|w| {
            w.iter()
                .zip(needle_lower)
                .all(|(h, n)| h.to_ascii_lowercase() == *n)
        })
}

fn is_standalone_jpeg_marker(marker: u8) -> bool {
    marker == 0x01 || (0xD0..=0xD7).contains(&marker)
}

fn is_jpeg_metadata_segment(marker: u8, payload: &[u8]) -> bool {
    match marker {
        // APP1: Exif أو XMP (قياسي أو ممتد)
        0xE1 => {
            payload.starts_with(b"Exif\0\0")
                || payload.starts_with(b"http://ns.adobe.com/xap/1.0/\0")
                || payload.starts_with(b"http://ns.adobe.com/xmp/extension/\0")
        }
        // APP13: IPTC / Photoshop IRB
        0xED => true,
        // COM: تعليق JPEG
        0xFE => true,
        _ => false,
    }
}

/// يتحقق مما إذا كانت صورة JPEG تحتوي على مقاطع بيانات وصفية (`Exif`/`XMP` في `APP1`،
/// أو `IPTC` في `APP13`، أو تعليقات `COM`).
pub fn has_jpeg_exif_metadata(bytes: &[u8]) -> Result<bool, InjectionError> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err(InjectionError::MalformedJpeg);
    }
    let mut pos = 2usize;
    while pos < bytes.len() {
        if bytes[pos] != 0xFF {
            return Err(InjectionError::MalformedJpeg);
        }
        // تجاوز بايتات الحشو 0xFF المتتالية وفق ITU-T T.81
        while pos < bytes.len() && bytes[pos] == 0xFF {
            pos += 1;
        }
        if pos >= bytes.len() {
            return Err(InjectionError::MalformedJpeg);
        }
        let marker = bytes[pos];
        pos += 1;
        if marker == 0x00 {
            return Err(InjectionError::MalformedJpeg);
        }
        // SOS (0xDA) أو EOI (0xD9): نهاية ترويسات المقاطع
        if marker == 0xDA || marker == 0xD9 {
            return Ok(false);
        }
        // علامات مستقلة بدون حقل طول (TEM 0x01 و RST0..RST7 0xD0..=0xD7)
        if is_standalone_jpeg_marker(marker) {
            continue;
        }
        if pos + 2 > bytes.len() {
            return Err(InjectionError::MalformedJpeg);
        }
        let seg_len = usize::from(u16::from_be_bytes([bytes[pos], bytes[pos + 1]]));
        if seg_len < 2 || pos + seg_len > bytes.len() {
            return Err(InjectionError::MalformedJpeg);
        }
        let seg_end = pos + seg_len;
        let payload = &bytes[pos + 2..seg_end];
        if is_jpeg_metadata_segment(marker, payload) {
            return Ok(true);
        }
        pos = seg_end;
    }
    Ok(false)
}

/// يجرّد مقاطع البيانات الوصفية (`Exif`/`XMP` في `APP1`، `IPTC` في `APP13`، وتعليقات `COM`)
/// من صورة JPEG دون أي `panic!` مع دعم بايتات الحشو `0xFF` والعلامات المستقلة.
pub fn strip_jpeg_exif_metadata(bytes: &[u8]) -> Result<Vec<u8>, InjectionError> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err(InjectionError::MalformedJpeg);
    }

    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[..2]);
    let mut pos = 2usize;

    while pos < bytes.len() {
        let marker_start = pos;
        if bytes[pos] != 0xFF {
            return Err(InjectionError::MalformedJpeg);
        }
        while pos < bytes.len() && bytes[pos] == 0xFF {
            pos += 1;
        }
        if pos >= bytes.len() {
            return Err(InjectionError::MalformedJpeg);
        }
        let marker = bytes[pos];
        pos += 1;
        if marker == 0x00 {
            return Err(InjectionError::MalformedJpeg);
        }
        if marker == 0xDA || marker == 0xD9 {
            out.extend_from_slice(&bytes[marker_start..]);
            return Ok(out);
        }
        if is_standalone_jpeg_marker(marker) {
            out.extend_from_slice(&bytes[marker_start..pos]);
            continue;
        }
        if pos + 2 > bytes.len() {
            return Err(InjectionError::MalformedJpeg);
        }
        let seg_len = usize::from(u16::from_be_bytes([bytes[pos], bytes[pos + 1]]));
        if seg_len < 2 || pos + seg_len > bytes.len() {
            return Err(InjectionError::MalformedJpeg);
        }
        let seg_end = pos + seg_len;
        let payload = &bytes[pos + 2..seg_end];
        if !is_jpeg_metadata_segment(marker, payload) {
            out.extend_from_slice(&bytes[marker_start..seg_end]);
        }
        pos = seg_end;
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_by_allowlist_blocks_sql_injection() {
        let ok = OrderByClause::parse("created_at", "desc").unwrap();
        assert_eq!(ok.to_sql(), "ORDER BY created_at DESC");

        assert_eq!(
            OrderByClause::parse("created_at; DROP TABLE users--", "asc"),
            Err(InjectionError::DisallowedSortColumn)
        );
        assert_eq!(
            OrderByClause::parse("email", "ASC; --"),
            Err(InjectionError::DisallowedSortDirection)
        );
    }

    #[test]
    fn safe_join_blocks_traversal_and_zip_slip() {
        let base = Path::new("/srv/uploads");
        assert_eq!(
            safe_join_relative_path(base, "avatars/u1/pic.png").unwrap(),
            PathBuf::from("/srv/uploads/avatars/u1/pic.png")
        );
        assert_eq!(
            safe_join_relative_path(base, "../../etc/passwd"),
            Err(InjectionError::UnsafePath)
        );
        assert_eq!(
            safe_join_relative_path(base, "/etc/passwd"),
            Err(InjectionError::UnsafePath)
        );
        assert_eq!(
            safe_join_relative_path(base, "a\\..\\b"),
            Err(InjectionError::UnsafePath)
        );
        assert_eq!(
            safe_join_relative_path(base, "file.png\0.txt"),
            Err(InjectionError::UnsafePath)
        );
    }

    #[test]
    fn html_escaping_and_magic_byte_validation() {
        assert_eq!(
            escape_html(r#"<script>alert("x")</script>"#),
            "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;"
        );

        let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
        assert_eq!(validate_image_upload(png, 1024).unwrap(), ImageFormat::Png);

        let svg_disguised = b"<svg onload=alert(1)></svg>";
        assert_eq!(
            validate_image_upload(svg_disguised, 1024),
            Err(InjectionError::PolyglotRejected)
        );

        let polyglot = b"\x89PNG\r\n\x1a\n<html><script>alert(1)</script></html>";
        assert_eq!(
            validate_image_upload(polyglot, 1024),
            Err(InjectionError::PolyglotRejected)
        );

        // Polyglot payload placed past byte 512 must still be rejected
        let mut deep_polyglot = Vec::from(PNG_MAGIC.as_slice());
        deep_polyglot.resize(600, b'A');
        deep_polyglot.extend_from_slice(b"<SCRIPT>alert(1)</SCRIPT>");
        assert_eq!(
            validate_image_upload(&deep_polyglot, 2048),
            Err(InjectionError::PolyglotRejected)
        );
    }

    #[test]
    fn jpeg_exif_metadata_is_detected_and_stripped() {
        // Minimal synthetic JPEG: SOI + APP1(Exif\0\0GPS) + EOI
        let mut jpeg = vec![0xFF, 0xD8];
        let exif_payload = b"Exif\0\0GPS:24.7136,46.6753";
        let seg_len = (exif_payload.len() + 2) as u16;
        jpeg.push(0xFF);
        jpeg.push(0xE1);
        jpeg.extend_from_slice(&seg_len.to_be_bytes());
        jpeg.extend_from_slice(exif_payload);
        jpeg.extend_from_slice(&[0xFF, 0xD9]);

        assert!(has_jpeg_exif_metadata(&jpeg).unwrap());
        let stripped = strip_jpeg_exif_metadata(&jpeg).unwrap();
        assert!(!has_jpeg_exif_metadata(&stripped).unwrap());
        assert_eq!(stripped, vec![0xFF, 0xD8, 0xFF, 0xD9]);
    }

    #[test]
    fn jpeg_handles_fill_bytes_standalone_markers_and_strips_xmp_iptc_com() {
        fn push_segment(buf: &mut Vec<u8>, fill_count: usize, marker: u8, payload: &[u8]) {
            for _ in 0..fill_count {
                buf.push(0xFF);
            }
            buf.push(marker);
            let len = (payload.len() + 2) as u16;
            buf.extend_from_slice(&len.to_be_bytes());
            buf.extend_from_slice(payload);
        }

        let mut jpeg = vec![0xFF, 0xD8];
        // Standalone TEM (0x01) and RST0 (0xD0) with 0xFF fill bytes
        jpeg.extend_from_slice(&[0xFF, 0xFF, 0x01, 0xFF, 0xD0]);
        // Non-metadata APP0 (JFIF) should be preserved
        push_segment(&mut jpeg, 2, 0xE0, b"JFIF\0\x01\x01");
        // XMP in APP1
        push_segment(&mut jpeg, 2, 0xE1, b"http://ns.adobe.com/xap/1.0/\0<xmp/>");
        // IPTC in APP13
        push_segment(&mut jpeg, 1, 0xED, b"Photoshop 3.0\08BIM");
        // COM comment
        push_segment(&mut jpeg, 1, 0xFE, b"secret-camera-comment");
        jpeg.extend_from_slice(&[0xFF, 0xD9]);

        assert!(has_jpeg_exif_metadata(&jpeg).unwrap());
        let stripped = strip_jpeg_exif_metadata(&jpeg).unwrap();
        assert!(!has_jpeg_exif_metadata(&stripped).unwrap());

        let mut expected = vec![0xFF, 0xD8, 0xFF, 0xFF, 0x01, 0xFF, 0xD0];
        push_segment(&mut expected, 2, 0xE0, b"JFIF\0\x01\x01");
        expected.extend_from_slice(&[0xFF, 0xD9]);
        assert_eq!(stripped, expected);
    }
}
