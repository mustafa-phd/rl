#![cfg(test)]
#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 5 المستخرجة حيًّا عبر `rl-snippet-harness`.

use level_05_web_db::{CtDigest32, SecretKeyBytes};
use token_primitives::Hs256Key;

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

#[path = "lesson_snippets/core_blocks.rs"]
mod core_blocks;
#[path = "lesson_snippets/coverage_blocks.rs"]
mod coverage_blocks;
#[path = "lesson_snippets/external_blocks.rs"]
mod external_blocks;
