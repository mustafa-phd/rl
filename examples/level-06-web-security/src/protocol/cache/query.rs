//! المرحلة 4: مخزن معاملات الاستعلام الهجين (`InlineQueryParams`)، منع Parameter Cloaking،
//! فك الترميز النسبي بصفر تخصيص على المسار الساخن، وإعادة ترميز المكونات القياسية.

use super::{
    CacheError, CacheKeyPolicy, DEFAULT_MAX_CACHE_QUERY_BYTES, DEFAULT_MAX_CACHE_QUERY_PAIRS,
};
use crate::protocol::encoding::{
    PercentDecode, decode_percent_append_vec, decode_percent_into_slice,
    validate_percent_decoded_streaming,
};
use std::collections::HashSet;

const INLINE_QUERY_PARAM_CAP: usize = 8;
const INLINE_KEY_SCRATCH_CAP: usize = 256;
const INLINE_VALUE_ARENA_CAP: usize = 512;

#[derive(Clone, Copy)]
enum QueryText<'a> {
    Borrowed(&'a str),
    Inline { start: usize, len: usize },
    Heap { start: usize, len: usize },
}

type QueryParam<'a> = (&'a str, QueryText<'a>);

/// مخزن مؤقت هجين لمعاملات الاستعلام المسموح بها: يخزّن حتى 8 معاملات على المكدس بصفر تخصيص
/// كومة مع ساحة مكدس (512 بايت) للقيم المفكّكة ثم ينسكب تلقائيًا إلى `Vec`/ساحة متصلة واحدة عند تجاوز السعة.
pub(super) struct InlineQueryParams<'a> {
    inline: [QueryParam<'a>; INLINE_QUERY_PARAM_CAP],
    inline_len: usize,
    heap: Vec<QueryParam<'a>>,
    inline_arena: [u8; INLINE_VALUE_ARENA_CAP],
    inline_arena_len: usize,
    heap_arena: Vec<u8>,
}

impl<'a> InlineQueryParams<'a> {
    #[inline]
    fn new() -> Self {
        Self {
            inline: [("", QueryText::Borrowed("")); INLINE_QUERY_PARAM_CAP],
            inline_len: 0,
            heap: Vec::new(),
            inline_arena: [0u8; INLINE_VALUE_ARENA_CAP],
            inline_arena_len: 0,
            heap_arena: Vec::new(),
        }
    }

    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.heap.is_empty() && self.inline_len == 0
    }

    #[inline]
    fn resolve<'b>(&'b self, text: QueryText<'b>) -> &'b str {
        match text {
            QueryText::Borrowed(s) => s,
            QueryText::Inline { start, len } => self
                .inline_arena
                .get(start..start + len)
                .and_then(|bytes| std::str::from_utf8(bytes).ok())
                .unwrap_or_default(),
            QueryText::Heap { start, len } => self
                .heap_arena
                .get(start..start + len)
                .and_then(|bytes| std::str::from_utf8(bytes).ok())
                .unwrap_or_default(),
        }
    }

    #[inline]
    fn ensure_can_push(&self, key: &str, max_allowed: usize) -> Result<(), CacheError> {
        if self.heap.is_empty() {
            if self.inline_len >= max_allowed
                || self
                    .inline
                    .get(..self.inline_len)
                    .unwrap_or_default()
                    .iter()
                    .any(|&(k, _)| k == key)
            {
                return Err(CacheError::CachePolicyViolation);
            }
        } else if self.heap.len() >= max_allowed {
            return Err(CacheError::CachePolicyViolation);
        }
        Ok(())
    }

    fn decode_allowed_value(&mut self, raw_v: &'a str) -> Result<QueryText<'a>, CacheError> {
        if !raw_v.as_bytes().contains(&b'%') {
            return Ok(QueryText::Borrowed(raw_v));
        }

        let remaining = INLINE_VALUE_ARENA_CAP - self.inline_arena_len;
        if raw_v.len() <= remaining {
            let start = self.inline_arena_len;
            let dst = self
                .inline_arena
                .get_mut(start..)
                .ok_or(CacheError::CachePolicyViolation)?;
            let outcome = decode_percent_into_slice(raw_v, dst, is_forbidden_cache_query_byte)
                .ok_or(CacheError::CachePolicyViolation)?;
            return match outcome {
                PercentDecode::Unchanged(s) => Ok(QueryText::Borrowed(s)),
                PercentDecode::Decoded(s) => {
                    let len = s.len();
                    self.inline_arena_len = start + len;
                    Ok(QueryText::Inline { start, len })
                }
            };
        }

        let start = self.heap_arena.len();
        let outcome =
            decode_percent_append_vec(raw_v, &mut self.heap_arena, is_forbidden_cache_query_byte)
                .ok_or(CacheError::CachePolicyViolation)?;
        match outcome {
            PercentDecode::Unchanged(s) => Ok(QueryText::Borrowed(s)),
            PercentDecode::Decoded(s) => Ok(QueryText::Heap {
                start,
                len: s.len(),
            }),
        }
    }

    fn push(
        &mut self,
        key: &'a str,
        value: QueryText<'a>,
        max_allowed: usize,
    ) -> Result<(), CacheError> {
        if self.heap.is_empty() {
            if self.inline_len >= max_allowed {
                return Err(CacheError::CachePolicyViolation);
            }
            if let Some(slot) = self.inline.get_mut(self.inline_len) {
                *slot = (key, value);
                self.inline_len += 1;
                return Ok(());
            }
            self.heap
                .reserve(max_allowed.min(INLINE_QUERY_PARAM_CAP + 4));
            self.heap
                .extend_from_slice(self.inline.get(..self.inline_len).unwrap_or_default());
            self.inline_len = 0;
            self.heap.push((key, value));
            Ok(())
        } else {
            if self.heap.len() >= max_allowed {
                return Err(CacheError::CachePolicyViolation);
            }
            self.heap.push((key, value));
            Ok(())
        }
    }

    fn sort_and_reject_duplicates(&mut self) -> Result<(), CacheError> {
        if !self.heap.is_empty() {
            self.heap.sort_unstable_by_key(|(a, _)| *a);
            if self.heap.array_windows::<2>().any(|[a, b]| a.0 == b.0) {
                return Err(CacheError::CachePolicyViolation);
            }
        } else if self.inline_len > 1
            && let Some(active) = self.inline.get_mut(..self.inline_len)
        {
            active.sort_unstable_by_key(|(a, _)| *a);
            if active.array_windows::<2>().any(|[a, b]| a.0 == b.0) {
                return Err(CacheError::CachePolicyViolation);
            }
        }
        Ok(())
    }

    #[inline]
    pub(super) fn iter(&self) -> InlineQueryParamsIter<'_, 'a> {
        let slice = if !self.heap.is_empty() {
            self.heap.as_slice()
        } else {
            self.inline.get(..self.inline_len).unwrap_or_default()
        };
        InlineQueryParamsIter {
            params: self,
            iter: slice.iter(),
        }
    }
}

pub(super) struct InlineQueryParamsIter<'b, 'a> {
    params: &'b InlineQueryParams<'a>,
    iter: std::slice::Iter<'b, QueryParam<'a>>,
}

impl<'b, 'a> Iterator for InlineQueryParamsIter<'b, 'a> {
    type Item = (&'b str, &'b str);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let &(k, v) = self.iter.next()?;
        Some((k, self.params.resolve(v)))
    }
}

#[inline]
fn is_forbidden_cache_query_byte(b: u8) -> bool {
    b == b'%' || b == b';' || b == b'#' || b < 0x20 || b == 0x7f
}

#[inline]
pub(super) fn percent_encoded_query_component_len(input: &str) -> usize {
    input
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                1
            } else {
                3
            }
        })
        .sum()
}

#[inline]
pub(super) fn push_percent_encoded_query_component(out: &mut String, input: &str) {
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            let hi = token_primitives::HEX_UPPER
                .get((b >> 4) as usize)
                .copied()
                .unwrap_or(b'0');
            let lo = token_primitives::HEX_UPPER
                .get((b & 0x0f) as usize)
                .copied()
                .unwrap_or(b'0');
            out.push(hi as char);
            out.push(lo as char);
        }
    }
}

/// المرحلة 4: رفض Parameter Cloaking، فك ترميز معاملات الاستعلام بمخزن مكدس مُعاد الاستخدام،
/// فلترة قائمة السماح قبل تخزين القيم، والتحقق التدفقي من القيم المستبعَدة بصفر تخصيص لكل زوج.
pub(super) fn collect_canonical_query_params<'a>(
    query: Option<&'a str>,
    policy: &CacheKeyPolicy<'a>,
) -> Result<InlineQueryParams<'a>, CacheError> {
    let mut canonical_params = InlineQueryParams::new();
    if let Some(q) = query {
        // سقف ما قبل التحليل لطول سلسلة الاستعلام ومنع Parameter Cloaking عبر `;` أو `#` وأحرف التحكم في مسحة واحدة
        if q.len() > DEFAULT_MAX_CACHE_QUERY_BYTES
            || q.bytes()
                .any(|b| b == b';' || b == b'#' || b < 0x20 || b == 0x7f)
        {
            return Err(CacheError::CachePolicyViolation);
        }
        const ALLOWED_SET_THRESHOLD: usize = 16;
        let mut allowed_set: Option<HashSet<&'a str>> = None;
        let mut key_stack = [0u8; INLINE_KEY_SCRATCH_CAP];
        let mut key_heap: Vec<u8> = Vec::new();
        let mut seen_pairs = 0usize;

        for pair in q.split('&').filter(|s| !s.is_empty()) {
            seen_pairs += 1;
            if seen_pairs > DEFAULT_MAX_CACHE_QUERY_PAIRS {
                return Err(CacheError::CachePolicyViolation);
            }
            let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
            let decoded_k: &str = if !raw_k.as_bytes().contains(&b'%') {
                raw_k
            } else if raw_k.len() <= INLINE_KEY_SCRATCH_CAP {
                match decode_percent_into_slice(
                    raw_k,
                    &mut key_stack,
                    is_forbidden_cache_query_byte,
                )
                .ok_or(CacheError::CachePolicyViolation)?
                {
                    PercentDecode::Unchanged(s) | PercentDecode::Decoded(s) => s,
                }
            } else {
                key_heap.clear();
                match decode_percent_append_vec(raw_k, &mut key_heap, is_forbidden_cache_query_byte)
                    .ok_or(CacheError::CachePolicyViolation)?
                {
                    PercentDecode::Unchanged(s) | PercentDecode::Decoded(s) => s,
                }
            };

            let matched_allowed = if policy.allowed_query_params.len() > ALLOWED_SET_THRESHOLD
                && seen_pairs > ALLOWED_SET_THRESHOLD
            {
                allowed_set
                    .get_or_insert_with(|| policy.allowed_query_params.iter().copied().collect())
                    .get(decoded_k)
                    .copied()
            } else {
                policy
                    .allowed_query_params
                    .iter()
                    .copied()
                    .find(|&allowed| allowed == decoded_k)
            };

            if let Some(allowed_k) = matched_allowed {
                let max_allowed = policy.allowed_query_params.len();
                canonical_params.ensure_can_push(allowed_k, max_allowed)?;
                let decoded_v = canonical_params.decode_allowed_value(raw_v)?;
                canonical_params.push(allowed_k, decoded_v, max_allowed)?;
            } else if raw_v.as_bytes().contains(&b'%')
                && !validate_percent_decoded_streaming(raw_v, is_forbidden_cache_query_byte)
            {
                return Err(CacheError::CachePolicyViolation);
            }
        }
    }
    // ترتيب المعاملات ورفض تكرار نفس المفتاح بعد فك الترميز (HTTP Parameter Pollution)
    canonical_params.sort_and_reject_duplicates()?;
    Ok(canonical_params)
}
