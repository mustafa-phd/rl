#![cfg(test)]
#![allow(unexpected_cfgs)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 8 المستخرجة حيًّا عبر `rl-snippet-harness`.

use std::borrow::Cow;

use level_08_performance::{BumpArena, sum_squares};

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

#[path = "lesson_snippets/core_blocks.rs"]
mod core_blocks;
#[path = "lesson_snippets/coverage_blocks.rs"]
mod coverage_blocks;
#[path = "lesson_snippets/extra.rs"]
mod extra;
