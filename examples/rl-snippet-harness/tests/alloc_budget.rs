#![cfg(test)]
#![forbid(unsafe_code)]

//! Allocation-budget integration tests for `rl-snippet-harness` using `rl-alloc-counter`.
//!
//! Verifies:
//! - Zero heap allocations when scanning multi-block Markdown with `extract_rust_block_str`,
//!   `extract_rust_block_by_needle_str`, and `extract_first_rust_block_by_needle_str`.
//! - Exactly one heap allocation when materializing the matched block as an owned `String`
//!   via `extract_rust_block` or `extract_first_rust_block_by_needle`.

use std::hint::black_box;

use rl_alloc_counter::AllocDelta;
use rl_snippet_harness::{
    extract_first_rust_block_by_needle, extract_first_rust_block_by_needle_str, extract_rust_block,
    extract_rust_block_by_needle_str, extract_rust_block_str,
};

const SAMPLE_LESSON_MD: &str = "\
# Lesson Sample

```rust
fn unrelated_block_one() -> usize {
    let items = [1, 2, 3, 4];
    items.iter().sum()
}
```

Some Arabic or English prose between code blocks.

```text
not a rust block at all
```

```rust,lib
pub struct TargetGuard {
    limit: usize,
}

impl TargetGuard {
    pub const fn new(limit: usize) -> Self {
        Self { limit }
    }
}
```

```rust
fn duplicate_needle_marker() -> u32 {
    111
}
```

```rust
fn duplicate_needle_marker() -> u32 {
    999
}
```
";

rl_alloc_counter::allocation_budget_suite! {
    runner rl_snippet_harness_alloc_budgets {
        assert_borrowed_extraction_zero_allocs,
        assert_owned_extraction_single_alloc,
    }
}

fn assert_borrowed_extraction_zero_allocs() {
    ALLOC.assert_zero_allocs("extract_rust_block_str multi-block scan", || {
        let block = extract_rust_block_str(
            black_box(SAMPLE_LESSON_MD),
            &["struct TargetGuard", "pub const fn new"],
            "target_guard",
        );
        assert!(block.contains("limit: usize"));
        assert!(block.ends_with('\n'));

        let by_needle =
            extract_rust_block_by_needle_str(black_box(SAMPLE_LESSON_MD), "unrelated_block_one");
        assert!(by_needle.contains("items.iter().sum()"));

        let first = extract_first_rust_block_by_needle_str(
            black_box(SAMPLE_LESSON_MD),
            "duplicate_needle_marker",
        );
        assert!(first.contains("111"));
        assert!(!first.contains("999"));
    });
}

fn assert_owned_extraction_single_alloc() {
    let owned = ALLOC.assert_exact_allocs(
        "extract_rust_block owned String conversion",
        AllocDelta::new(1, 0),
        || {
            extract_rust_block(
                black_box(SAMPLE_LESSON_MD),
                &["struct TargetGuard", "pub const fn new"],
                "target_guard",
            )
        },
    );
    assert!(owned.contains("struct TargetGuard"));
    drop(owned);

    let first_owned = ALLOC.assert_exact_allocs(
        "extract_first_rust_block_by_needle owned String conversion",
        AllocDelta::new(1, 0),
        || {
            extract_first_rust_block_by_needle(
                black_box(SAMPLE_LESSON_MD),
                "duplicate_needle_marker",
            )
        },
    );
    assert!(first_owned.contains("111"));
}
