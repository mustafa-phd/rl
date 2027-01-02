#![cfg(test)]
#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 12 المستخرجة حيًّا عبر `rl-snippet-harness`.

#[allow(unused_imports)]
use level_12_verification::{math_rle, queue::RingQueue};

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

#[path = "lesson_snippets/core_verification.rs"]
mod core_verification;
#[path = "lesson_snippets/coverage_wave.rs"]
mod coverage_wave;
#[path = "lesson_snippets/external_and_extra.rs"]
mod external_and_extra;
