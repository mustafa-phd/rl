//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 7 المستخرجة حيًّا عبر `rl-snippet-harness`.

#![cfg(test)]
use std::mem::MaybeUninit;

use level_07_unsafe_miri::{MiniCell, TaggedRef, init_array_with, split_at_mut_raw};

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

#[path = "lesson_snippets/core_blocks.rs"]
mod core_blocks;
#[path = "lesson_snippets/coverage_blocks.rs"]
mod coverage_blocks;
#[path = "lesson_snippets/extra.rs"]
mod extra;
