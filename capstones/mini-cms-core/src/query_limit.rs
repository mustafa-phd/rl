//! Typed SQL query page-size newtype enforcing compile-time upper bounds and non-zero minimums.

use std::borrow::Cow;

use crate::error::CmsError;

/// Validated non-zero SQL `LIMIT` bound in the range `1..=MAX`.
///
/// The inner `u16` is private so callers cannot construct an unbounded or zero page size
/// without passing through [`QueryLimit::try_new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QueryLimit<const MAX: u16>(u16);

impl<const MAX: u16> QueryLimit<MAX> {
    /// Validates that `value` is within `1..=MAX` and returns a bounded [`QueryLimit`].
    pub fn try_new(value: u16) -> Result<Self, CmsError> {
        if MAX == 0 || value == 0 || value > MAX {
            return Err(CmsError::BadRequest(Cow::Borrowed(
                "query limit must be between 1 and maximum allowed page size",
            )));
        }
        Ok(Self(value))
    }

    /// Returns the validated limit as `u16`.
    pub const fn as_u16(self) -> u16 {
        self.0
    }

    /// Returns the validated limit as `usize`.
    pub const fn as_usize(self) -> usize {
        self.0 as usize
    }

    /// Returns the validated limit as `i64` for parameterized SQL `LIMIT` bindings.
    pub const fn as_i64(self) -> i64 {
        self.0 as i64
    }
}

impl<const MAX: u16> From<QueryLimit<MAX>> for i64 {
    fn from(limit: QueryLimit<MAX>) -> Self {
        limit.as_i64()
    }
}

#[cfg(test)]
mod tests {
    use super::QueryLimit;
    use crate::error::CmsError;

    #[test]
    fn query_limit_enforces_nonzero_and_max_bounds() {
        assert!(matches!(
            QueryLimit::<200>::try_new(0),
            Err(CmsError::BadRequest(_))
        ));
        assert!(matches!(
            QueryLimit::<200>::try_new(201),
            Err(CmsError::BadRequest(_))
        ));
        assert!(matches!(
            QueryLimit::<0>::try_new(1),
            Err(CmsError::BadRequest(_))
        ));

        let min = QueryLimit::<200>::try_new(1).unwrap();
        assert_eq!(min.as_u16(), 1);
        assert_eq!(min.as_usize(), 1);
        assert_eq!(min.as_i64(), 1);
        assert_eq!(i64::from(min), 1);

        let max = QueryLimit::<200>::try_new(200).unwrap();
        assert_eq!(max.as_i64(), 200);
    }
}
