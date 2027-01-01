#[cfg(test)]
mod cases {
    use super::super::*;

    fn run_redact(line: &str) -> (bool, String) {
        let mut out = String::new();
        let changed = redact_secret_into(line, &mut out);
        (changed, out)
    }

    #[test]
    fn longest_slice_and_safe_utf8_prefix_handle_multibyte_boundaries() {
        assert_eq!(longest_slice("rust", "systems"), "systems");
        assert_eq!(longest_slice("alpha", "gamma"), "alpha");
        assert_eq!(longest_slice("مرحبا", "hi"), "مرحبا");
        assert_eq!(longest_slice("أب", "abc"), "أب");

        assert_eq!(longest_slice("", ""), "");
        assert_eq!(longest_slice("", "a"), "a");
        assert_eq!(longest_slice("a", ""), "a");

        let eq_a = String::from("same");
        let eq_b = String::from("same");
        let tie = longest_slice(&eq_a, &eq_b);
        assert_eq!(tie, "same");
        assert!(std::ptr::eq(tie.as_ptr(), eq_a.as_ptr()));

        let outer = String::from("systems-rust");
        {
            let inner = String::from("inner-longer-slice");
            let chosen = longest_slice(&outer[..7], &inner);
            assert_eq!(chosen, "inner-longer-slice");
            assert!(std::ptr::eq(chosen.as_ptr(), inner.as_ptr()));

            let sub_win = longest_slice(&outer, &inner[..5]);
            assert_eq!(sub_win, "systems-rust");
            assert!(std::ptr::eq(sub_win.as_ptr(), outer.as_ptr()));
        }

        assert_eq!(safe_utf8_prefix("", 0), "");
        assert_eq!(safe_utf8_prefix("", 10), "");

        let mixed = "Aع€🦀";
        assert_eq!(safe_utf8_prefix(mixed, 1), "A");
        assert_eq!(safe_utf8_prefix(mixed, 2), "A");
        assert_eq!(safe_utf8_prefix(mixed, 3), "Aع");
        assert_eq!(safe_utf8_prefix(mixed, 5), "Aع");
        assert_eq!(safe_utf8_prefix(mixed, 6), "Aع€");
        assert_eq!(safe_utf8_prefix(mixed, 9), "Aع€");
        let full_mixed = safe_utf8_prefix(mixed, 10);
        assert_eq!(full_mixed, "Aع€🦀");
        assert!(std::ptr::eq(full_mixed.as_ptr(), mixed.as_ptr()));

        let text = "مرحبا🦀";
        assert_eq!(safe_utf8_prefix(text, 0), "");
        assert_eq!(safe_utf8_prefix(text, 1), "");
        assert_eq!(safe_utf8_prefix(text, 2), "م");
        assert_eq!(safe_utf8_prefix(text, 5), "مر");
        assert_eq!(safe_utf8_prefix(text, 10), "مرحبا");
        assert_eq!(safe_utf8_prefix(text, 12), "مرحبا");
        assert_eq!(safe_utf8_prefix(text, 14), "مرحبا🦀");
        assert_eq!(safe_utf8_prefix(text, 100), "مرحبا🦀");
    }

    #[test]
    fn split_key_value_and_parse_kv_records_are_zero_copy_with_recovery() {
        let line = String::from("  role = engineer=principal  ");
        let (ok, k, v) = split_key_value(&line);
        assert!(ok);
        assert_eq!(k, "role");
        assert_eq!(v, "engineer=principal");

        let base = line.as_ptr() as usize;
        let end = base + line.len();
        assert!((base..=end).contains(&(k.as_ptr() as usize)));
        assert!((base..=end).contains(&(v.as_ptr() as usize)));

        assert_eq!(split_key_value("key="), (true, "key", ""));
        assert_eq!(split_key_value("key=   "), (true, "key", ""));
        assert_eq!(split_key_value("\tkey\t=\tval\t"), (true, "key", "val"));
        assert_eq!(
            split_key_value("  المفتاح = القيمة=الأولى  "),
            (true, "المفتاح", "القيمة=الأولى")
        );
        assert_eq!(split_key_value(""), (false, "", ""));
        assert_eq!(split_key_value("   "), (false, "", ""));
        assert_eq!(split_key_value("no_equals_here"), (false, "", ""));
        assert_eq!(split_key_value("   =value"), (false, "", ""));

        let batch = "host=127.0.0.1\nbad_line\nport=8443\n=missing_key\nenv=prod";
        let (valid, rejected) = parse_kv_records(batch);
        assert_eq!(
            valid,
            vec![("host", "127.0.0.1"), ("port", "8443"), ("env", "prod")]
        );
        assert_eq!(rejected, vec![2, 4]);
        let batch_base = batch.as_ptr() as usize;
        let batch_end = batch_base + batch.len();
        for (vk, vv) in &valid {
            assert!((batch_base..=batch_end).contains(&(vk.as_ptr() as usize)));
            assert!((batch_base..=batch_end).contains(&(vv.as_ptr() as usize)));
        }

        assert_eq!(parse_kv_records(""), (vec![], vec![]));
        assert_eq!(parse_kv_records("bad\n=only_val"), (vec![], vec![1, 2]));
    }

    #[test]
    fn append_without_cloning_and_push_ref_preserve_ownership_invariants() {
        let mut buf = String::with_capacity(16);
        buf.push_str("Rust");
        let ptr_before = buf.as_ptr();
        let cap_before = buf.capacity();
        let new_len = append_without_cloning(&mut buf, " 2024");
        assert_eq!(buf, "Rust 2024");
        assert_eq!(new_len, 9);
        assert_eq!(buf.as_ptr(), ptr_before);
        assert_eq!(buf.capacity(), cap_before);

        assert_eq!(append_without_cloning(&mut buf, ""), 9);
        assert_eq!(buf.as_ptr(), ptr_before);
        assert_eq!(buf.capacity(), cap_before);

        let mut empty = String::new();
        assert_eq!(append_without_cloning(&mut empty, ""), 0);
        assert_eq!(empty.capacity(), 0);

        let exact_pad = "x".repeat(cap_before - buf.len());
        let exact_len = append_without_cloning(&mut buf, &exact_pad);
        assert_eq!(exact_len, cap_before);
        assert_eq!(buf.as_ptr(), ptr_before);
        assert_eq!(buf.capacity(), cap_before);

        let grown_len = append_without_cloning(&mut buf, "🦀");
        assert_eq!(grown_len, cap_before + 4);
        assert!(buf.ends_with("🦀"));

        let first = String::from("rust");
        let second = String::from("systems");
        let mut refs: Vec<&str> = Vec::new();

        push_ref(&mut refs, &first);
        assert_eq!(refs.len(), 1);
        push_ref(&mut refs, &second);

        assert_eq!(refs, vec!["rust", "systems"]);
        assert!(std::ptr::eq(refs[0].as_ptr(), first.as_ptr()));
        assert!(std::ptr::eq(refs[1].as_ptr(), second.as_ptr()));
    }

    #[test]
    fn safe_join_validates_components_backslashes_empty_and_os_str() {
        let joined = safe_join(Path::new("var"), OsStr::new("تقرير.log"));
        assert_eq!(joined, (true, Path::new("var").join("تقرير.log")));

        let nested = safe_join(Path::new("/var/app"), OsStr::new("./logs/تقرير.log"));
        assert_eq!(nested, (true, PathBuf::from("/var/app/logs/تقرير.log")));

        let multi_cur = safe_join(Path::new("/var/app"), OsStr::new("./a/./b.log"));
        assert_eq!(multi_cur, (true, PathBuf::from("/var/app/a/b.log")));

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let raw = OsStr::from_bytes(b"raw-\xff-segment");
            let joined_raw = safe_join(Path::new("/tmp"), raw);
            assert_eq!(joined_raw, (true, Path::new("/tmp").join(raw)));
        }

        for bad in [
            "",
            "/",
            "..",
            r"..\secrets.env",
            r"logs\app.log",
            "/etc/passwd",
            "../secrets.env",
            "a/../../b",
            "a/../b",
        ] {
            let (ok, path) = safe_join(Path::new("/var/app"), OsStr::new(bad));
            assert!(!ok, "expected rejection for {bad}");
            assert_eq!(path, PathBuf::new());
        }
    }

    #[test]
    fn take_field_decouples_cursor_borrow_from_output_lifetime() {
        let owned = String::from("ts|AUDIT|auth|ok");
        let f1;
        {
            let mut cursor = owned.as_str();
            f1 = take_field(&mut cursor, '|');
            let f2 = take_field(&mut cursor, '|');
            let f3 = take_field(&mut cursor, '|');
            let f4 = take_field(&mut cursor, '|');
            assert_eq!((f1, f2, f3, f4), ("ts", "AUDIT", "auth", "ok"));
            assert_eq!(cursor, "");
            assert_eq!(take_field(&mut cursor, '|'), "");
            assert_eq!(cursor, "");
        }
        assert_eq!(f1, "ts");

        let mut sparse = "a||b|";
        assert_eq!(take_field(&mut sparse, '|'), "a");
        assert_eq!(take_field(&mut sparse, '|'), "");
        assert_eq!(take_field(&mut sparse, '|'), "b");
        assert_eq!(take_field(&mut sparse, '|'), "");
        assert_eq!(sparse, "");

        let mut arabic = "أول،ثان،ثالث";
        assert_eq!(take_field(&mut arabic, '،'), "أول");
        assert_eq!(take_field(&mut arabic, '،'), "ثان");
        assert_eq!(take_field(&mut arabic, '،'), "ثالث");
        assert_eq!(arabic, "");
    }

    fn assert_redact_clean_kv_and_bearer_lines() {
        assert_eq!(run_redact(""), (false, String::new()));
        assert_eq!(
            run_redact("user=alice action=login key=plain_id"),
            (false, String::from("user=alice action=login key=plain_id"))
        );
        assert_eq!(
            run_redact("secret rotation completed"),
            (false, String::from("secret rotation completed"))
        );
        assert_eq!(
            run_redact("notasecret=public notatoken=ok"),
            (false, String::from("notasecret=public notatoken=ok"))
        );

        let (aws_redacted, aws) = run_redact("AWS_SECRET_ACCESS_KEY=abc123 region=eu");
        assert!(aws_redacted);
        assert!(!aws.contains("abc123"));
        assert_eq!(aws, "AWS_SECRET_ACCESS_KEY=[REDACTED] region=eu");

        let (sk_redacted, secret_key) = run_redact("SECRET_KEY=hunter2 env=prod");
        assert!(sk_redacted);
        assert_eq!(secret_key, "SECRET_KEY=[REDACTED] env=prod");

        let (_, plural) = run_redact("secrets=abc123 ok=1");
        assert_eq!(plural, "secrets=[REDACTED] ok=1");

        let (_, comma_val) = run_redact("secret=ab,cd next=ok");
        assert!(!comma_val.contains("cd"));
        assert_eq!(comma_val, "secret=[REDACTED] next=ok");

        assert_eq!(
            run_redact("secret= top123 next=ok").1,
            "secret=[REDACTED] next=ok"
        );
        assert_eq!(
            run_redact("secret=\t  xyz_99; ok=1").1,
            "secret=[REDACTED]; ok=1"
        );
        assert_eq!(
            run_redact("secret=\"my top secret\" next=ok").1,
            "secret=\"[REDACTED]\" next=ok"
        );
        assert_eq!(
            run_redact("secret='a,b' next=ok").1,
            "secret='[REDACTED]' next=ok"
        );
        assert_eq!(run_redact("secret=").1, "secret=[REDACTED]");
        assert_eq!(run_redact("secret= ").1, "secret=[REDACTED]");

        assert_eq!(
            run_redact("Authorization: Bearer eyJ.sig.123 status=200").1,
            "Authorization: Bearer [REDACTED] status=200"
        );
        assert_eq!(
            run_redact("retry Bearer tok_9988 ok=1").1,
            "retry Bearer [REDACTED] ok=1"
        );
    }

    fn assert_redact_json_and_quoted_secrets() {
        let (jc_redacted, json_compact) = run_redact(r#"{"secret":"abc"}"#);
        assert!(jc_redacted);
        assert_eq!(json_compact, r#"{"secret":"[REDACTED]"}"#);

        assert_eq!(
            run_redact(r#"{"outer":{"api_key":"a\"b\\c","password":"p1","user":"alice"}}"#).1,
            r#"{"outer":{"api_key":"[REDACTED]","password":"[REDACTED]","user":"alice"}}"#
        );
        assert!(!run_redact(r#"{"user": "alice", "notasecret": "public"}"#).0);
        assert_eq!(
            run_redact(r#"{"secrets": ["s1", "s2"], "public": "ok"}"#).1,
            r#"{"secrets": "[REDACTED]", "public": "ok"}"#
        );
        assert_eq!(
            run_redact(r#"{"secret": {"value": "top_secret"}, "ok": true}"#).1,
            r#"{"secret": "[REDACTED]", "ok": true}"#
        );
        assert_eq!(
            run_redact(r#"{"secrets": ["a]b", "{\"k\": \"v\\\"1\"}"], "public": "ok"}"#).1,
            r#"{"secrets": "[REDACTED]", "public": "ok"}"#
        );
        assert_eq!(
            run_redact("{\"secret\":\n  \"top_secret\"}").1,
            "{\"secret\":\n  \"[REDACTED]\"}"
        );
        assert_eq!(run_redact("token=\nnext=ok").1, "token=[REDACTED]\nnext=ok");
        assert_eq!(
            run_redact(r#"Authorization: Bearer "my_secret_token" status=200"#).1,
            r#"Authorization: Bearer "[REDACTED]" status=200"#
        );
        assert_eq!(
            run_redact(r#"Basic "dXNlcjpwYXNz" retry=1"#).1,
            r#"Basic "[REDACTED]" retry=1"#
        );
    }

    #[test]
    fn redact_secret_into_hardened_and_reports_clean_lines() {
        assert_redact_clean_kv_and_bearer_lines();
        assert_redact_json_and_quoted_secrets();
    }

    #[test]
    fn parse_and_redact_record_and_redact_lines_into_preserve_borrows() {
        let clean_line = String::from("INFO|auth-svc|سلام 🦀 login ok");
        let mut msg_buf = String::new();
        let (ok, level, service, was_redacted) = parse_and_redact_record(&clean_line, &mut msg_buf);
        assert!(ok);
        assert_eq!(level, "INFO");
        assert_eq!(service, "auth-svc");
        assert!(!was_redacted);
        assert_eq!(msg_buf, "سلام 🦀 login ok");
        let base = clean_line.as_ptr() as usize;
        let end = base + clean_line.len();
        assert!((base..=end).contains(&(level.as_ptr() as usize)));
        assert!((base..=end).contains(&(service.as_ptr() as usize)));

        let dirty_line = r#"AUDIT|gw|{"secret":"top_99"} Authorization: Bearer tok_12"#;
        let mut dirty_buf = String::new();
        let (dirty_ok, dirty_level, dirty_service, dirty_redacted) =
            parse_and_redact_record(dirty_line, &mut dirty_buf);
        assert!(dirty_ok);
        assert_eq!(dirty_level, "AUDIT");
        assert_eq!(dirty_service, "gw");
        assert!(dirty_redacted);
        assert_eq!(
            dirty_buf,
            r#"{"secret":"[REDACTED]"} Authorization: Bearer [REDACTED]"#
        );

        let mut untouched = String::from("keep");
        assert_eq!(
            parse_and_redact_record("broken_line", &mut untouched),
            (false, "", "", false)
        );
        assert_eq!(
            parse_and_redact_record("INFO| |empty service", &mut untouched),
            (false, "", "", false)
        );
        assert_eq!(
            parse_and_redact_record("INFO|auth|   ", &mut untouched),
            (false, "", "", false)
        );
        assert_eq!(untouched, "keep");

        let batch = "INFO|auth|clean\nAUDIT|auth|SECRET_KEY=hunter2\nWARN|gw|secret=ab,cd\n";
        let mut out = String::new();
        let (lines_processed, lines_redacted) = redact_lines_into(batch, &mut out);
        assert_eq!((lines_processed, lines_redacted), (3, 2));
        assert_eq!(
            out,
            "INFO|auth|clean\nAUDIT|auth|SECRET_KEY=[REDACTED]\nWARN|gw|secret=[REDACTED]\n"
        );

        let mut no_nl = String::new();
        assert_eq!(redact_lines_into("secret=abc", &mut no_nl), (1, 1));
        assert_eq!(no_nl, "secret=[REDACTED]");

        let mut empty_out = String::new();
        assert_eq!(redact_lines_into("", &mut empty_out), (0, 0));
        assert!(empty_out.is_empty());
    }

    #[test]
    fn split_borrow_add_mutates_disjoint_halves_without_unsafe() {
        let mut data = [1, 2, 3, 4, 5];
        let (ok, left, right) = split_borrow_add(&mut data, 2, 10, -1);
        assert!(ok);
        left[0] += 100;
        right[0] += 200;
        assert_eq!(left, &mut [111, 12]);
        assert_eq!(right, &mut [202, 3, 4]);
        assert_eq!(data, [111, 12, 202, 3, 4]);

        let (bad_ok, bad_l, bad_r) = split_borrow_add(&mut data, 6, 1, 1);
        assert!(!bad_ok);
        assert!(bad_l.is_empty() && bad_r.is_empty());
        assert_eq!(data, [111, 12, 202, 3, 4]);

        let mut at_zero = [10, 20, 30];
        let (ok0, left0, right0) = split_borrow_add(&mut at_zero, 0, 5, 1);
        assert!(ok0);
        assert!(left0.is_empty());
        assert_eq!(right0, &mut [11, 21, 31]);
        assert_eq!(at_zero, [11, 21, 31]);

        let mut at_len = [10, 20, 30];
        let len = at_len.len();
        let (ok_end, left_end, right_end) = split_borrow_add(&mut at_len, len, 2, 99);
        assert!(ok_end);
        assert_eq!(left_end, &mut [12, 22, 32]);
        assert!(right_end.is_empty());
        assert_eq!(at_len, [12, 22, 32]);

        let mut empty: [i32; 0] = [];
        let (ok_e, el, er) = split_borrow_add(&mut empty, 0, 1, 1);
        assert!(ok_e && el.is_empty() && er.is_empty());
        let (bad_e, _, _) = split_borrow_add(&mut empty, 1, 1, 1);
        assert!(!bad_e);
    }

    #[test]
    fn reborrow_and_append_keeps_mut_ref_usable() {
        fn push_bracketed(dst: &mut String, tag: &str) {
            dst.push('[');
            dst.push_str(tag);
            dst.push(']');
        }

        let mut log = String::with_capacity(32);
        log.push_str("auth");
        let ptr_before = log.as_ptr();
        let r: &mut String = &mut log;
        let (before, after_first, final_len) =
            reborrow_and_append(r, "ok", ":done", push_bracketed);
        assert_eq!((before, after_first, final_len), (4, 8, 13));
        r.push('!');
        assert_eq!(log, "auth[ok]:done!");
        assert_eq!(log.as_ptr(), ptr_before);
    }

    #[test]
    fn measure_transformed_local_uses_hrtb_fn_pointer_on_local_buffer() {
        fn trim_slice(s: &str) -> &str {
            s.trim()
        }

        fn after_colon(s: &str) -> &str {
            for (idx, b) in s.as_bytes().iter().enumerate() {
                if *b == b':' {
                    return &s[idx + 1..];
                }
            }
            s
        }

        fn empty_slice(_s: &str) -> &str {
            ""
        }

        fn identity(s: &str) -> &str {
            s
        }

        let trimmed = measure_transformed_local("  hdr", "val  ", trim_slice);
        assert_eq!(trimmed, "hdr:val".len());

        let rhs = measure_transformed_local("tag", "rust-hrtb", after_colon);
        assert_eq!(rhs, "rust-hrtb".len());

        assert_eq!(measure_transformed_local("a", "b", empty_slice), 0);
        assert_eq!(
            measure_transformed_local("خدمة", "أمان", identity),
            "خدمة:أمان".len()
        );
    }

    #[test]
    fn indexed_chain_links_nodes_with_usize_indices_without_self_borrows() {
        let mut labels: Vec<String> = Vec::new();
        let mut next_links: Vec<usize> = Vec::new();
        let tail = push_indexed_node(&mut labels, &mut next_links, "commit", NO_NEXT);
        let mid = push_indexed_node(&mut labels, &mut next_links, "validate", tail);
        let head = push_indexed_node(&mut labels, &mut next_links, "parse", mid);

        assert_eq!(
            collect_index_chain(&labels, &next_links, head),
            vec!["parse", "validate", "commit"]
        );
        assert_eq!(
            collect_index_chain(&labels, &next_links, mid),
            vec!["validate", "commit"]
        );
        assert_eq!(
            collect_index_chain(&labels, &next_links, 99),
            Vec::<&str>::new()
        );

        let mut self_labels = Vec::new();
        let mut self_next = Vec::new();
        let only = push_indexed_node(&mut self_labels, &mut self_next, "self", 0);
        assert_eq!(only, 0);
        assert_eq!(
            collect_index_chain(&self_labels, &self_next, only),
            vec!["self"]
        );

        let mut cycle_labels = Vec::new();
        let mut cycle_next = Vec::new();
        let first = push_indexed_node(&mut cycle_labels, &mut cycle_next, "a", 1);
        let second = push_indexed_node(&mut cycle_labels, &mut cycle_next, "b", 0);
        assert_eq!((first, second), (0, 1));
        assert_eq!(
            collect_index_chain(&cycle_labels, &cycle_next, first),
            vec!["a", "b"]
        );
        assert_eq!(
            collect_index_chain(&cycle_labels, &cycle_next, second),
            vec!["b", "a"]
        );

        let mut rho_labels = Vec::new();
        let mut rho_next = Vec::new();
        let n0 = push_indexed_node(&mut rho_labels, &mut rho_next, "n0", 1);
        let _n1 = push_indexed_node(&mut rho_labels, &mut rho_next, "n1", 2);
        let _n2 = push_indexed_node(&mut rho_labels, &mut rho_next, "n2", 1);
        assert_eq!(
            collect_index_chain(&rho_labels, &rho_next, n0),
            vec!["n0", "n1", "n2"]
        );

        let mut dangling_labels = Vec::new();
        let mut dangling_next = Vec::new();
        let start = push_indexed_node(&mut dangling_labels, &mut dangling_next, "ok", 999);
        assert_eq!(
            collect_index_chain(&dangling_labels, &dangling_next, start),
            vec!["ok"]
        );
    }
}
