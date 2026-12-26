"""Non-increasing upper-bound SLOC, inline-test, and test-function ceilings anchored to HEAD.

All workspace crates, `src/**/*.rs` and `tests/**/*.rs` files, and Rust functions (including
`#[test]` and `exercises/*/tests/**`) are enforced at the strict default budgets:
`< 15%` inline `#[cfg(test)]`, `<= 600` SLOC per `src/**/*.rs` and `tests/**/*.rs` file,
and `<= 150` lines per function. All four grandfathering dictionaries are permanently empty
and guarded by `check_sloc_ceilings_zero_slack`.
"""

from __future__ import annotations

from typing import Dict, Tuple

# Empty: all workspace crates are strictly < 15% inline #[cfg(test)].
INLINE_CFG_TEST_RATIO_CEILINGS_PCT: Dict[str, float] = {}

# Empty: all src/**/*.rs files across examples/ and exercises/ are <= 600 SLOC.
SRC_FILE_SLOC_CEILINGS: Dict[str, int] = {}

# Empty: all non-#[test] helpers in examples/*/tests/*.rs are <= 150 lines.
EXAMPLE_TEST_HELPER_FN_CEILINGS: Dict[Tuple[str, str], int] = {}

# Empty: all #[test] and test-suite functions across examples/ and exercises/ are <= 150 lines.
TEST_FN_SLOC_CEILINGS: Dict[Tuple[str, str], int] = {}
