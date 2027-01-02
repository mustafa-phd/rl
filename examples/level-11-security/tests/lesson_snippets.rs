#![cfg(test)]
#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 11 المستخرجة حيًّا عبر `rl-snippet-harness`.

#[allow(unused_imports)]
use level_11_security::{
    cgroup::{CgroupError, CgroupV2 as CrateCgroupV2},
    hardening, policy, telemetry,
};

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

#[path = "lesson_snippets/core_hardening.rs"]
mod core_hardening;
#[path = "lesson_snippets/coverage_wave.rs"]
mod coverage_wave;
#[path = "lesson_snippets/external_blocks.rs"]
mod external_blocks;
