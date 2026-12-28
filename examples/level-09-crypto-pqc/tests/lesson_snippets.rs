#![forbid(unsafe_code)]

//! اختبارات انحدار مترجمة لمقتطفات دروس المستوى 9 المستخرجة حيًّا عبر `rl-snippet-harness`.

const PARSE_FRAME_SNIPPET: &str = include_str!(concat!(env!("OUT_DIR"), "/l91_parse_frame.rs"));
const PHDR_WX_NX_SNIPPET: &str =
    include_str!(concat!(env!("OUT_DIR"), "/l95_phdr_wx_and_nx_ok.rs"));

#[test]
fn l91_extracted_parse_frame_enforces_version_flags_and_bounds() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l91_parse_frame",
        PARSE_FRAME_SNIPPET,
        r#"
        assert!(parse_frame(&[0x02, 0x00, 0x00, 0x00]).is_err());
        assert!(parse_frame(&[0x01, 0x10, 0x00, 0x00]).is_err());
        assert!(parse_frame(&[0x01, 0x00, 0x00, 0x05, 1, 2]).is_err());
        "#,
    );
}

#[test]
fn l95_extracted_phdr_wx_and_nx_ok_rejects_wx_and_exec_stack() {
    rl_snippet_harness::compile_and_run_std_snippet(
        "l95_phdr_wx_and_nx_ok",
        PHDR_WX_NX_SNIPPET,
        r#"
        let mut load_wx = [0u8; 56];
        load_wx[0..8].copy_from_slice(&[1, 0, 0, 0, 7, 0, 0, 0]);
        assert!(!phdr_wx_and_nx_ok(&load_wx));

        let mut exec_stack = [0u8; 56];
        exec_stack[0..4].copy_from_slice(&0x6474_E551u32.to_le_bytes());
        exec_stack[4..8].copy_from_slice(&7u32.to_le_bytes());
        assert!(!phdr_wx_and_nx_ok(&exec_stack));
        "#,
    );
}
