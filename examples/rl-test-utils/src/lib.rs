#![no_std]
#![forbid(unsafe_code)]

//! أدوات تحقق وقت الترجمة والاختبار الحتمي المشتركة عبر مساحة عمل الدورة.
//!
//! تعمل هذه الحزمة تحت `#![no_std]` و`#![forbid(unsafe_code)]` بصفر اعتماديات وقت تشغيل
//! إلزامية، لتوحيد تأكيدات السمات السكونية ومولّد [`SplitMix64`] الحتمي واختبارات التوافق
//! المعيارية للمستوى 10، مع بوابات ميزات اختيارية:
//! - `axum`: أدوات اختبار موجّهات `Axum` داخل الذاكرة (`response_text` و`oneshot_get` و`oneshot_json`).
//! - `elf64`: بناة عينات اختبار `ELF64` المشتركة (باستخدام `alloc` فقط).
//! - `media-fixtures`: بناة عينات اختبار `PNG` و`JPEG` و`WebP` الثنائية (باستخدام `alloc` و`checksum-primitives`).
//! - `zeroize`: للتحقق من [`zeroize::ZeroizeOnDrop`] في الحزم التشفيرية فقط.

#[cfg(feature = "axum")]
extern crate std;

#[cfg(any(feature = "elf64", feature = "media-fixtures"))]
extern crate alloc;

#[cfg(feature = "axum")]
pub mod axum_helpers;

#[cfg(feature = "elf64")]
pub mod elf64;

pub mod level10_conformance;

#[cfg(feature = "media-fixtures")]
pub mod media_fixtures {
    //! بناة عينات اختبار الصور الثنائية (`PNG` و`JPEG` و`WebP`) المشتركة عبر حزم الوسائط والأمن
    //! ومشروع التخرّج (`Capstone`).
    //!
    //! تعمل هذه الوحدة تحت `#![no_std]` بالاعتماد على `alloc` و`checksum-primitives` فقط،
    //! لتوفير مصدر حقيقة واحد لبناء حاويات صور صالحة أو مخصّصة لاختبارات التحقق وتجريد البيانات
    //! الوصفية وحدود الأبعاد.

    use alloc::vec;
    use alloc::vec::Vec;
    use checksum_primitives::crc32_ieee;

    /// توقيع ملف `PNG` القياسي المكوّن من 8 بايتات.
    pub const PNG_SIGNATURE: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

    /// حمولة مقطع `IHDR` القياسية لصورة `PNG` بأبعاد `1x1` (`8-bit RGB`).
    pub const MINIMAL_IHDR_1X1: [u8; 13] = [0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0];

    /// مقطع `SOF0` القياسي لصورة `JPEG` بأبعاد `1x1` (`8-bit`، مكوّن واحد).
    pub const MINIMAL_SOF0_1X1: [u8; 13] = [
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
    ];

    /// مقطع `SOS` الأدنى متبوعًا ببايت إنتروبيا واحد لصورة `JPEG` صالحة.
    pub const MINIMAL_SOS: [u8; 11] = [
        0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0x12,
    ];

    /// يضيف مقطع `PNG` (الطول + النوع + البيانات + مجموع `CRC-32 IEEE`) إلى المخزن `buf`.
    pub fn append_png_chunk(buf: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
        buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let crc_start = buf.len();
        buf.extend_from_slice(chunk_type);
        buf.extend_from_slice(data);
        let crc = buf.get(crc_start..).map_or(0, crc32_ieee);
        buf.extend_from_slice(&crc.to_be_bytes());
    }

    /// يبني صورة `PNG` صالحة بأبعاد `width x height` مع أي مقاطع إضافية قبل `IEND`.
    pub fn build_png(width: u32, height: u32, extra_chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);

        let mut png = PNG_SIGNATURE.to_vec();
        append_png_chunk(&mut png, b"IHDR", &ihdr);
        for (chunk_type, data) in extra_chunks {
            append_png_chunk(&mut png, chunk_type, data);
        }
        append_png_chunk(&mut png, b"IEND", &[]);
        png
    }

    /// يبني صورة `PNG` دنيا بأبعاد `1x1` دون مقاطع إضافية.
    pub fn minimal_png() -> Vec<u8> {
        build_png(1, 1, &[])
    }

    /// يضيف مقطع `JPEG` مسبوقًا بعدد `fill_count` من بايتات الحشو `0xFF` إلى المخزن `buf`.
    pub fn push_jpeg_segment_with_fill(
        buf: &mut Vec<u8>,
        fill_count: usize,
        marker: u8,
        payload: &[u8],
    ) {
        buf.extend(core::iter::repeat_n(0xFF, fill_count));
        buf.push(marker);
        let len = (payload.len() + 2) as u16;
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(payload);
    }

    /// يضيف مقطع `JPEG` قياسيًا (ببايت `0xFF` واحد) إلى المخزن `buf`.
    pub fn push_jpeg_segment(buf: &mut Vec<u8>, marker: u8, payload: &[u8]) {
        push_jpeg_segment_with_fill(buf, 1, marker, payload);
    }

    /// يبني صورة `JPEG` صالحة بوسم `SOF` محدَّد (`0xC0` أو `0xC2` مثلًا) وأبعاد `width x height`
    /// مع أي مقاطع إضافية تسبق `SOF` متبوعة بـ `MINIMAL_SOS` و`EOI`.
    pub fn build_jpeg_with_sof(
        sof_marker: u8,
        width: u16,
        height: u16,
        extra_segments: &[(u8, &[u8])],
    ) -> Vec<u8> {
        let mut jpg = vec![0xFF, 0xD8];
        for (marker, payload) in extra_segments {
            push_jpeg_segment(&mut jpg, *marker, payload);
        }
        let mut sof = Vec::with_capacity(9);
        sof.push(8);
        sof.extend_from_slice(&height.to_be_bytes());
        sof.extend_from_slice(&width.to_be_bytes());
        sof.extend_from_slice(&[1, 1, 0x11, 0x00]);
        push_jpeg_segment(&mut jpg, sof_marker, &sof);
        jpg.extend_from_slice(&MINIMAL_SOS);
        jpg.extend_from_slice(&[0xFF, 0xD9]);
        jpg
    }

    /// يبني صورة `JPEG` أساسية (`SOF0`) بأبعاد `width x height` مع أي مقاطع إضافية قبل `SOF0`.
    pub fn build_jpeg(width: u16, height: u16, extra_segments: &[(u8, &[u8])]) -> Vec<u8> {
        build_jpeg_with_sof(0xC0, width, height, extra_segments)
    }

    /// يضيف مقطع `RIFF` (`FourCC` + الطول بترتيب Little-Endian + الحمولة + بايت محاذاة زوجية).
    pub fn append_riff_chunk(buf: &mut Vec<u8>, fourcc: &[u8; 4], payload: &[u8]) {
        buf.extend_from_slice(fourcc);
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(payload);
        if !payload.len().is_multiple_of(2) {
            buf.push(0);
        }
    }

    fn wrap_riff(body: &[u8]) -> Vec<u8> {
        let mut riff = Vec::with_capacity(8 + body.len());
        riff.extend_from_slice(b"RIFF");
        riff.extend_from_slice(&(body.len() as u32).to_le_bytes());
        riff.extend_from_slice(body);
        riff
    }

    /// يبني صورة `WebP` بمقطع `VP8 ` بأبعاد `width x height` مع أي مقاطع `RIFF` إضافية.
    pub fn build_webp_vp8(width: u16, height: u16, extra_chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
        let mut body = b"WEBP".to_vec();
        let mut vp8 = vec![0x30, 0x01, 0x00, 0x9D, 0x01, 0x2A];
        vp8.extend_from_slice(&(width & 0x3FFF).to_le_bytes());
        vp8.extend_from_slice(&(height & 0x3FFF).to_le_bytes());
        append_riff_chunk(&mut body, b"VP8 ", &vp8);
        for (fourcc, payload) in extra_chunks {
            append_riff_chunk(&mut body, fourcc, payload);
        }
        wrap_riff(&body)
    }

    /// يبني صورة `WebP` غير فاقِدة (`VP8L`) بأبعاد `width x height`.
    pub fn build_webp_vp8l(width: u32, height: u32) -> Vec<u8> {
        let bits: u32 =
            (width.saturating_sub(1) & 0x3FFF) | ((height.saturating_sub(1) & 0x3FFF) << 14);
        let mut payload = vec![0x2F];
        payload.extend_from_slice(&bits.to_le_bytes());
        let mut body = b"WEBP".to_vec();
        append_riff_chunk(&mut body, b"VP8L", &payload);
        wrap_riff(&body)
    }

    /// يبني صورة `WebP` موسَّعة (`VP8X`) بأبعاد لوحة `canvas_w x canvas_h` ورايات `flags`
    /// متبوعة بالمقاطع الإضافية الممرَّرة (مثل `ICCP` و`VP8 ` و`EXIF` و`XMP `).
    pub fn build_webp_vp8x(
        canvas_w: u32,
        canvas_h: u32,
        flags: u8,
        extra_chunks: &[(&[u8; 4], &[u8])],
    ) -> Vec<u8> {
        let w_m1 = canvas_w.saturating_sub(1);
        let h_m1 = canvas_h.saturating_sub(1);
        let vp8x = [
            flags,
            0,
            0,
            0,
            (w_m1 & 0xFF) as u8,
            ((w_m1 >> 8) & 0xFF) as u8,
            ((w_m1 >> 16) & 0xFF) as u8,
            (h_m1 & 0xFF) as u8,
            ((h_m1 >> 8) & 0xFF) as u8,
            ((h_m1 >> 16) & 0xFF) as u8,
        ];
        let mut body = b"WEBP".to_vec();
        append_riff_chunk(&mut body, b"VP8X", &vp8x);
        for (fourcc, payload) in extra_chunks {
            append_riff_chunk(&mut body, fourcc, payload);
        }
        wrap_riff(&body)
    }
}

use core::error::Error;
use core::future::Future;

/// يتحقق وقت الترجمة من أن النوع `T` يطبّق `Copy`.
pub const fn assert_copy<T: Copy>() {}

/// يتحقق وقت الترجمة من أن النوع `T` يطبّق `Send`.
pub const fn assert_send<T: Send>() {}

/// يتحقق وقت الترجمة من أن النوع `T` يطبّق `Sync`.
pub const fn assert_sync<T: Sync>() {}

/// يتحقق وقت الترجمة من أن النوع `T` يطبّق `Unpin`.
pub const fn assert_unpin<T: Unpin>() {}

/// يتحقق وقت الترجمة من أن المستقبل `F` يطبّق `Future + Send` ويعيده كما هو.
pub fn assert_send_future<F: Future + Send>(future: F) -> F {
    future
}

/// يتحقق وقت الترجمة من أن النوع `T` يطبّق `Send + Sync`.
pub const fn assert_send_sync<T: Send + Sync>() {}

/// يتحقق وقت الترجمة من أن النوع `T` يطبّق `Send + Sync + 'static`.
pub const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// يتحقق وقت الترجمة من أن نوع الخطأ `E` يطبّق `Copy + Send + Sync + core::error::Error + 'static`.
pub const fn assert_copy_error<E: Copy + Send + Sync + Error + 'static>() {}

/// يتحقق وقت الترجمة من أن النوع `T` يطبّق `zeroize::ZeroizeOnDrop`.
#[cfg(feature = "zeroize")]
pub const fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}

/// مولّد أرقام شبه عشوائية حتمي `SplitMix64`: نفس البذرة تُنتج السلسلة نفسها بتًّا لبت دائمًا.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    const GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;
    const MUL_1: u64 = 0xBF58_476D_1CE4_E5B9;
    const MUL_2: u64 = 0x94D0_49BB_1331_11EB;

    /// يُنشئ مولّدًا حتميًا من بذرة `seed` مع تمليح أوّلي بـ `GAMMA`.
    pub const fn new(seed: u64) -> Self {
        Self {
            state: seed ^ Self::GAMMA,
        }
    }

    /// يُنشئ مولّدًا حتميًا من الحالة الداخلية الخام `state` مباشرةً دون تمليح إضافي.
    pub const fn from_state(state: u64) -> Self {
        Self { state }
    }

    /// يُنتج القيمة التالية (`u64`) بخطوة خلط SplitMix64 القياسية.
    pub const fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(Self::GAMMA);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(Self::MUL_1);
        z = (z ^ (z >> 27)).wrapping_mul(Self::MUL_2);
        z ^ (z >> 31)
    }

    /// يُنتج البايت الأقل أهمية من القيمة التالية (`u8`).
    pub const fn next_byte(&mut self) -> u8 {
        (self.next_u64() & 0xFF) as u8
    }
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
