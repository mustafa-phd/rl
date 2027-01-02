#![cfg(test)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 10 المستخرجة حيًّا عبر `rl-snippet-harness`.
//! تبقى مكتبة `level-10-nostd` نفسها `#![no_std]` بالكامل.

#[allow(unused_imports)]
use std::os::fd::AsFd;

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

#[path = "lesson_snippets/core_nostd.rs"]
mod core_nostd;
#[path = "lesson_snippets/ebpf_and_coverage.rs"]
mod ebpf_and_coverage;
#[path = "lesson_snippets/external_and_extra.rs"]
mod external_and_extra;
