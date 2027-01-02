#![cfg(test)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 9 المستخرجة حيًّا عبر `rl-snippet-harness`.

include!(concat!(env!("OUT_DIR"), "/lesson_snippets_gen.rs"));

#[path = "lesson_snippets/aead_and_replay.rs"]
mod aead_and_replay;
#[path = "lesson_snippets/coverage_wave.rs"]
mod coverage_wave;
#[path = "lesson_snippets/external_and_parity.rs"]
mod external_and_parity;
#[path = "lesson_snippets/framing_and_tlv.rs"]
mod framing_and_tlv;
#[path = "lesson_snippets/pqc_and_vm.rs"]
mod pqc_and_vm;
#[path = "lesson_snippets/std_extra.rs"]
mod std_extra;
#[path = "lesson_snippets/tokens_and_leases.rs"]
mod tokens_and_leases;
