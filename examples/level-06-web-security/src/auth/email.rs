//! تطبيع البريد الإلكتروني لمنع هجمات `Pre-Hijacking` وإعادة التسجيل الملتبسة.

use thiserror::Error;

/// أخطاء تحليل وتطبيع البريد الإلكتروني.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EmailError {
    #[error("invalid email address")]
    InvalidEmail,
}

/// بريد إلكتروني مطبَّع بشكل حتمي لمنع ازدواجية الحسابات وهجمات Pre-Hijacking.
///
/// يزيل المسافات الطرفية، يحوّل الأحرف اللاتينية إلى صغيرة، يرفض أحرف التحكم
/// والمسافات الداخلية، ويتحقق من وجود `@` واحدة ونطاق يحتوي على نقطة صالحة.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CanonicalEmail(String);

impl CanonicalEmail {
    /// يحلّل البريد ويطبّعه؛ يرفض أي صيغة مشبوهة أو أحرف تحكم.
    pub fn parse(raw: &str) -> Result<Self, EmailError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 254 {
            return Err(EmailError::InvalidEmail);
        }
        if !trimmed.is_ascii()
            || trimmed
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(EmailError::InvalidEmail);
        }

        let mut parts = trimmed.split('@');
        let local = parts.next().ok_or(EmailError::InvalidEmail)?;
        let domain = parts.next().ok_or(EmailError::InvalidEmail)?;
        if parts.next().is_some() {
            return Err(EmailError::InvalidEmail);
        }
        if local.is_empty() || local.len() > 64 || domain.is_empty() || domain.len() > 253 {
            return Err(EmailError::InvalidEmail);
        }
        if local.starts_with('.')
            || local.ends_with('.')
            || local.contains("..")
            || !local
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-' | b'%'))
        {
            return Err(EmailError::InvalidEmail);
        }
        if !domain.contains('.')
            || domain.starts_with('.')
            || domain.ends_with('.')
            || domain.contains("..")
            || !domain.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(EmailError::InvalidEmail);
        }

        let canonical = format!(
            "{}@{}",
            local.to_ascii_lowercase(),
            domain.to_ascii_lowercase()
        );
        Ok(Self(canonical))
    }

    /// يعيد التمثيل النصي المطبَّع للبريد.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
