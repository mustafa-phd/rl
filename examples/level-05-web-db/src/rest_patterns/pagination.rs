use serde::{Deserialize, Serialize};
use token_primitives::{base64url_decode_into, base64url_encode};

use super::RestPatternError;

/// السقف الأقصى بالبايتات لمؤشر `KeysetCursor` المرمَّز بـ `Base64url` قبل فك الترميز على المكدس.
pub const MAX_KEYSET_CURSOR_TOKEN_BYTES: usize = 256;
const MAX_DECODED_KEYSET_CURSOR_BYTES: usize = (MAX_KEYSET_CURSOR_TOKEN_BYTES / 4) * 3;

/// مؤشر ترقيم صفحات بالمفتاح (`Keyset Cursor`) يُرمَّز كسلسلة `Base64url` معتمة للعميل.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeysetCursor {
    pub created_at_unix: u64,
    pub id: u64,
}

impl KeysetCursor {
    /// يرمّز المؤشر إلى سلسلة `Base64url` غير مبطّنة ومعتمة (`opaque cursor`).
    pub fn encode(&self) -> Result<String, RestPatternError> {
        let json = serde_json::to_vec(self).map_err(|_| RestPatternError::InvalidCursor)?;
        Ok(base64url_encode(&json))
    }

    /// يفك ترميز المؤشر المعتم القادم من العميل على المكدس دون تخصيص كومة مع رفض أي صيغة فاسدة أو متضخمة.
    pub fn decode(token: &str) -> Result<Self, RestPatternError> {
        if token.is_empty() || token.len() > MAX_KEYSET_CURSOR_TOKEN_BYTES {
            return Err(RestPatternError::InvalidCursor);
        }
        let mut buf = [0u8; MAX_DECODED_KEYSET_CURSOR_BYTES];
        let bytes =
            base64url_decode_into(token, &mut buf).map_err(|_| RestPatternError::InvalidCursor)?;
        serde_json::from_slice(bytes).map_err(|_| RestPatternError::InvalidCursor)
    }
}

/// سجل مرتّب تنازليًا بـ `(created_at_unix, id)` لعرض استقرار ترقيم المؤشر أمام الإدراجات الجديدة.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineEvent {
    pub id: u64,
    pub created_at_unix: u64,
    pub title: String,
}

/// صفحة نتائج مع مؤشر الصفحة التالية المعتم (`next_cursor`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorPage<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

/// ينفّذ ترقيم صفحات بالمؤشر (`Keyset Pagination`) فوق قائمة مرتّبة تنازليًا بـ `(created_at_unix, id)`
/// مع إرجاع مراجع مستعارة (`&'a TimelineEvent`) بصفر استنساخ لعناصر السجل.
pub fn paginate_keyset<'a>(
    sorted_desc: &'a [TimelineEvent],
    after_cursor: Option<&str>,
    limit: usize,
) -> Result<CursorPage<&'a TimelineEvent>, RestPatternError> {
    let page_size = limit.clamp(1, 100);
    let after = match after_cursor {
        Some(tok) => Some(KeysetCursor::decode(tok)?),
        None => None,
    };

    let start = match &after {
        None => 0,
        Some(c) => sorted_desc
            .partition_point(|ev| (ev.created_at_unix, ev.id) >= (c.created_at_unix, c.id)),
    };

    let remaining = sorted_desc.get(start..).unwrap_or_default();
    let has_more = remaining.len() > page_size;
    let take = remaining.len().min(page_size);

    let mut filtered = Vec::with_capacity(take);
    filtered.extend(remaining.iter().take(take));

    let next_cursor = if has_more {
        filtered
            .last()
            .map(|last| {
                KeysetCursor {
                    created_at_unix: last.created_at_unix,
                    id: last.id,
                }
                .encode()
            })
            .transpose()?
    } else {
        None
    };

    Ok(CursorPage {
        items: filtered,
        next_cursor,
    })
}
