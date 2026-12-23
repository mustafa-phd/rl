//! دفاعات التفويض وعزل المستأجرين ومنع تسريب البيانات (الدرس 6.2).
//!
//! يضمّ هذا النموذج:
//! - [`TenantScoped<T>`]: فرض عزل `tenant_id` وملكية المورد لمنع BOLA و IDOR.
//! - [`Secret<T>`]: غلاف أسرار يحجب القيم في `Debug`/`Display` (`[REDACTED]`) ويصفّرها عند الإسقاط.
//! - [`sanitize_csv_cell`]: تعقيم خلايا CSV ضد حقن الصيغ (`=`, `+`, `-`, `@`, `\t`, `\r`).
//! - [`PageRequest`] و [`MAX_PAGE_SIZE`]: سقف آمن لترقيم الصفحات ضد استنزاف الموارد.

use std::fmt;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// الحد الأقصى المسموح به لعدد العناصر في الصفحة الواحدة.
pub const MAX_PAGE_SIZE: usize = 100;

/// أخطاء التحكم بالوصول والتفويض.
///
/// **قاعدة أمنية حرجة للاستجابات الخارجية:** يجب تعيين [`AccessError::CrossTenantDenied`] دائمًا
/// إلى رمز الحالة **HTTP `404 Not Found`** (وليس `403 Forbidden` أبدًا) لمنع تسريب وجود معرّفات
/// الموارد التابعة لمستأجرين آخرين (Cross-Tenant Existence Oracle). استخدم [`AccessError::http_status_code`]
/// لفرض هذا التعيين بشكل حتمي.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AccessError {
    /// محاولة وصول عابرة للمستأجرين — **يجب** أن تُعاد خارجيًا كـ `404 Not Found` لا `403`.
    #[error("cross-tenant access denied")]
    CrossTenantDenied,
    #[error("actor does not own resource and lacks admin role")]
    Forbidden,
    #[error("page number must be >= 1")]
    InvalidPage,
    #[error("page size must be in 1..={MAX_PAGE_SIZE}")]
    InvalidPageSize,
}

impl AccessError {
    /// يعيد رمز حالة HTTP الآمن المقابل لخطأ التفويض:
    ///
    /// - [`AccessError::CrossTenantDenied`] -> **`404` (`Not Found`)** حصرًا (لا `403` أبدًا!)
    ///   لإخفاء وجود الموارد التابعة لمستأجرين آخرين.
    /// - [`AccessError::Forbidden`] -> `403` (`Forbidden`).
    /// - [`AccessError::InvalidPage`] / [`AccessError::InvalidPageSize`] -> `400` (`Bad Request`).
    pub fn http_status_code(&self) -> u16 {
        match self {
            Self::CrossTenantDenied => 404,
            Self::Forbidden => 403,
            Self::InvalidPage | Self::InvalidPageSize => 400,
        }
    }
}

/// دور المستخدم داخل المستأجر.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Member,
    Admin,
}

/// الفاعل الذي يطلب الوصول إلى مورد.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Actor {
    pub tenant_id: u64,
    pub user_id: u64,
    pub role: Role,
}

/// غلاف مورد محصور بمستأجر ومالك محددين لمنع ثغرات BOLA / IDOR.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantScoped<T> {
    tenant_id: u64,
    owner_id: u64,
    inner: T,
}

impl<T> TenantScoped<T> {
    /// ينشئ موردًا مربوطًا صراحةً بـ `tenant_id` و `owner_id`.
    pub fn new(tenant_id: u64, owner_id: u64, inner: T) -> Self {
        Self {
            tenant_id,
            owner_id,
            inner,
        }
    }

    /// يعيد مرجعًا للمورد فقط إذا تطابق `tenant_id` وكان الفاعل هو المالك أو `Role::Admin` في نفس المستأجر.
    pub fn access(&self, actor: &Actor) -> Result<&T, AccessError> {
        if actor.tenant_id != self.tenant_id {
            return Err(AccessError::CrossTenantDenied);
        }
        if actor.user_id == self.owner_id || actor.role == Role::Admin {
            Ok(&self.inner)
        } else {
            Err(AccessError::Forbidden)
        }
    }

    /// يعيد مرجعًا قابلًا للتعديل وفق نفس شروط العزل والملكية الصارمة.
    pub fn access_mut(&mut self, actor: &Actor) -> Result<&mut T, AccessError> {
        if actor.tenant_id != self.tenant_id {
            return Err(AccessError::CrossTenantDenied);
        }
        if actor.user_id == self.owner_id || actor.role == Role::Admin {
            Ok(&mut self.inner)
        } else {
            Err(AccessError::Forbidden)
        }
    }
}

/// غلاف آمن للأسرار (كلمات المرور، مفاتيح API، الرموز) يمنع تسريبها في السجلات ويصفّرها عند الإسقاط.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Secret<T: Zeroize>(T);

impl<T: Zeroize> Secret<T> {
    /// يغلّف قيمة سرية لحمايتها من التسريب العرضي في `Debug`/`Display`.
    pub fn new(value: T) -> Self {
        Self(value)
    }

    /// وصول صريح ومقصود إلى القيمة السرية عند الحاجة فقط.
    pub fn expose_secret(&self) -> &T {
        &self.0
    }
}

impl<T: Zeroize> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<T: Zeroize> fmt::Display for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

fn is_csv_ignorable_leading_char(c: char) -> bool {
    c.is_whitespace()
        || c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// يعقّم خلية CSV لمنع حقن الصيغ (CSV / Formula Injection) في Excel و LibreOffice.
///
/// أي خلية تبدأ بأحد المحارف الخطرة (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`) أو بمسافات أو
/// محارف تحكم/تنسيق خفية (`\u{00AD}` soft hyphen، `\u{061C}` ALM، `\u{FEFF}` BOM،
/// `\u{200B}..=\u{200F}`، `\u{202A}..=\u{202E}`، `\u{2060}`، `\u{2066}..=\u{2069}`،
/// أو `char::is_control()`) تسبق بادئة صيغة (`=`, `+`, `-`, `@`) تُسبَق بعلامة `'`.
///
/// # افتراض التصدير (RFC 4180)
/// تفترض هذه الدالة أن مخرجاتها ستُمرَّر لاحقًا إلى مُسلسِل CSV متوافق مع **RFC 4180**
/// (مثل حزمة `csv`) يتولّى إحاطة الحقول بعلامات الاقتباس `"` وهروب الفواصل وعلامات الاقتباس
/// والأسطر الجديدة؛ فهي لا تقوم بالتنصيص أو الهروب البنيوي لـ CSV بنفسها.
pub fn sanitize_csv_cell(cell: &str) -> String {
    let first_significant = cell
        .trim_start_matches(is_csv_ignorable_leading_char)
        .chars()
        .next();
    let needs_prefix = matches!(
        cell.chars().next(),
        Some('=' | '+' | '-' | '@' | '\t' | '\r' | '\n')
    ) || matches!(first_significant, Some('=' | '+' | '-' | '@'));
    if needs_prefix {
        format!("'{cell}")
    } else {
        cell.to_string()
    }
}

/// طلب ترقيم صفحات محمي بسقف صارم (`MAX_PAGE_SIZE`) لمنع سحب الجدول كاملًا دفعة واحدة.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageRequest {
    page: usize,
    per_page: usize,
}

impl PageRequest {
    /// يتحقق من رقم الصفحة وحجمها ويرفض أي قيمة تتجاوز [`MAX_PAGE_SIZE`].
    pub fn new(page: usize, per_page: usize) -> Result<Self, AccessError> {
        if page == 0 {
            return Err(AccessError::InvalidPage);
        }
        if per_page == 0 || per_page > MAX_PAGE_SIZE {
            return Err(AccessError::InvalidPageSize);
        }
        Ok(Self { page, per_page })
    }

    /// يبني طلب ترقيم صفحات بقصّ الحجم تلقائيًا إلى `1..=MAX_PAGE_SIZE` والصفحة إلى `>= 1`.
    pub fn clamped(page: usize, per_page: usize) -> Self {
        Self {
            page: page.max(1),
            per_page: per_page.clamp(1, MAX_PAGE_SIZE),
        }
    }

    pub fn page(&self) -> usize {
        self.page
    }

    pub fn per_page(&self) -> usize {
        self.per_page
    }

    /// يحسب الإزاحة الآمنة (`(page - 1) * per_page`) دون فيضان.
    pub fn offset(&self) -> usize {
        self.page.saturating_sub(1).saturating_mul(self.per_page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tenant_scoped_enforces_bola_and_cross_tenant_isolation() {
        let invoice = TenantScoped::new(10, 1001, "INV-2026-001".to_string());

        let owner = Actor {
            tenant_id: 10,
            user_id: 1001,
            role: Role::Member,
        };
        let same_tenant_other = Actor {
            tenant_id: 10,
            user_id: 1002,
            role: Role::Member,
        };
        let same_tenant_admin = Actor {
            tenant_id: 10,
            user_id: 9999,
            role: Role::Admin,
        };
        let other_tenant_admin = Actor {
            tenant_id: 20,
            user_id: 9999,
            role: Role::Admin,
        };

        assert_eq!(invoice.access(&owner).unwrap(), "INV-2026-001");
        assert_eq!(invoice.access(&same_tenant_admin).unwrap(), "INV-2026-001");
        assert_eq!(
            invoice.access(&same_tenant_other),
            Err(AccessError::Forbidden)
        );
        assert_eq!(
            invoice.access(&other_tenant_admin),
            Err(AccessError::CrossTenantDenied)
        );
    }

    #[test]
    fn secret_redacts_debug_and_display() {
        let api_key = Secret::new("sk_live_very_secret_token".to_string());
        assert_eq!(format!("{api_key:?}"), "[REDACTED]");
        assert_eq!(format!("{api_key}"), "[REDACTED]");
        assert_eq!(api_key.expose_secret(), "sk_live_very_secret_token");
    }

    #[test]
    fn csv_sanitizer_neutralizes_formula_prefixes() {
        assert_eq!(
            sanitize_csv_cell("=CMD|' /C calc'!A0"),
            "'=CMD|' /C calc'!A0"
        );
        assert_eq!(sanitize_csv_cell("+1+1"), "'+1+1");
        assert_eq!(sanitize_csv_cell("-2+3"), "'-2+3");
        assert_eq!(sanitize_csv_cell("@SUM(A1:A2)"), "'@SUM(A1:A2)");
        assert_eq!(sanitize_csv_cell("\t=1+1"), "'\t=1+1");
        assert_eq!(sanitize_csv_cell("\r=1+1"), "'\r=1+1");
        assert_eq!(sanitize_csv_cell("\n=1+1"), "'\n=1+1");
        assert_eq!(sanitize_csv_cell("\t+cmd"), "'\t+cmd");
        assert_eq!(sanitize_csv_cell(" =1+1"), "' =1+1");
        assert_eq!(sanitize_csv_cell("   -2+3"), "'   -2+3");
        assert_eq!(sanitize_csv_cell(" normal"), " normal");
        assert_eq!(sanitize_csv_cell("normal value"), "normal value");
        assert_eq!(sanitize_csv_cell(""), "");

        // Invisible format/control prefixes (soft hyphen, ALM, BOM, ZWSP, ZWNJ, ZWJ, LRM, RLM,
        // bidi embeddings/overrides/isolates, WJ, NUL, C0 controls) before formulas
        for bypassed in [
            "\u{00AD}=1+1",
            "\u{061C}=1+1",
            "\u{FEFF}=1+1",
            "\u{200B}+1+1",
            "\u{200C}-2+3",
            "\u{200D}@SUM(A1:A2)",
            "\u{200E}=1+1",
            "\u{200F}+1+1",
            "\u{202A}-2+3",
            "\u{202E}=CMD|' /C calc'!A0",
            "\u{2060}=HYPERLINK(\"http://evil\")",
            "\u{2066}=1+1",
            "\u{2069}@SUM(A1:A2)",
            "\0=CMD|' /C calc'!A0",
            "\x01\x02 =1+1",
            "\u{FEFF}\u{200B}\u{202E}  =1+1",
        ] {
            assert_eq!(
                sanitize_csv_cell(bypassed),
                format!("'{bypassed}"),
                "expected invisible/control prefix before formula to be neutralized: {bypassed:?}"
            );
        }
        // Benign text with BOM/bidi format chars and no formula prefix remains unchanged
        assert_eq!(sanitize_csv_cell("\u{FEFF}hello"), "\u{FEFF}hello");
        assert_eq!(sanitize_csv_cell("\u{200F}مرحبا"), "\u{200F}مرحبا");
    }

    #[test]
    fn pagination_enforces_max_page_size() {
        assert_eq!(PageRequest::new(0, 20), Err(AccessError::InvalidPage));
        assert_eq!(PageRequest::new(1, 0), Err(AccessError::InvalidPageSize));
        assert_eq!(
            PageRequest::new(1, MAX_PAGE_SIZE + 1),
            Err(AccessError::InvalidPageSize)
        );

        let p = PageRequest::new(3, 25).unwrap();
        assert_eq!(p.offset(), 50);

        let clamped = PageRequest::clamped(0, 999_999);
        assert_eq!(clamped.page(), 1);
        assert_eq!(clamped.per_page(), MAX_PAGE_SIZE);
    }

    #[test]
    fn cross_tenant_denied_always_maps_to_http_404_not_403() {
        assert_eq!(AccessError::CrossTenantDenied.http_status_code(), 404);
        assert_eq!(AccessError::Forbidden.http_status_code(), 403);
        assert_eq!(AccessError::InvalidPage.http_status_code(), 400);
        assert_eq!(AccessError::InvalidPageSize.http_status_code(), 400);
    }
}
