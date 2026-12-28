#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 11 المستخرجة حيًّا عبر `rl-snippet-harness`.

const CT_LOOKUP_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l112_ct_lookup.rs"));

#[test]
fn l112_extracted_ct_lookup_selects_every_sbox_entry_without_secret_indexing() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l112_ct_lookup",
        CT_LOOKUP_SNIPPET,
        r#"
        for (idx, &expected) in sbox.iter().enumerate() {
            assert_eq!(ct_lookup(&sbox, idx), expected);
        }
        assert_eq!(ct_lookup(&sbox, 99), 0);
        "#,
    );
}
