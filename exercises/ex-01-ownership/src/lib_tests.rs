#[cfg(test)]
mod cases {
    use super::super::*;

    #[test]
    fn longest_slice_and_safe_utf8_prefix_handle_multibyte_boundaries() {
        assert_eq!(longest_slice("rust", "systems"), "systems");
        assert_eq!(longest_slice("alpha", "gamma"), "alpha");
        assert_eq!(longest_slice("مرحبا", "hi"), "مرحبا");
        // "أب" = 4 بايتات UTF-8 (حرفان) مقابل "abc" = 3 بايتات ASCII (3 أحرف).
        assert_eq!(longest_slice("أب", "abc"), "أب");

        // حالات الشرائح الفارغة.
        assert_eq!(longest_slice("", ""), "");
        assert_eq!(longest_slice("", "a"), "a");
        assert_eq!(longest_slice("a", ""), "a");

        // التحقق من كسر التعادل بهوية المؤشر (يجب إرجاع الشريحة الأولى `a` نفسها دون نسخ).
        let eq_a = String::from("same");
        let eq_b = String::from("same");
        let tie = longest_slice(&eq_a, &eq_b);
        assert_eq!(tie, "same");
        assert!(std::ptr::eq(tie.as_ptr(), eq_a.as_ptr()));

        // التحقق من قيد مدة الصلاحية عبر نطاق متداخل وشرائح فرعية (subslice).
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

        // حالات safe_utf8_prefix الفارغة والمتعددة البايتات (1 + 2 + 3 + 4 بايت).
        assert_eq!(safe_utf8_prefix("", 0), "");
        assert_eq!(safe_utf8_prefix("", 10), "");

        let mixed = "Aع€🦀"; // 1 + 2 + 3 + 4 = 10 بايتات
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
        // كل حرف عربي = 2 بايت ("مرحبا" = 10 بايت)، والإيموجي "🦀" = 4 بايت.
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
        let (k, v) = split_key_value(&line).expect("يجب أن ينجح التحليل");
        assert_eq!(k, "role");
        assert_eq!(v, "engineer=principal");

        // التحقق من أن الشرائح تشير مباشرة إلى ذاكرة السطر الأصلي (صفر نسخ).
        let base = line.as_ptr() as usize;
        let end = base + line.len();
        assert!((base..=end).contains(&(k.as_ptr() as usize)));
        assert!((base..=end).contains(&(v.as_ptr() as usize)));

        assert_eq!(split_key_value("key="), Some(("key", "")));
        assert_eq!(split_key_value("key=   "), Some(("key", "")));
        assert_eq!(split_key_value("\tkey\t=\tval\t"), Some(("key", "val")));
        assert_eq!(
            split_key_value("  المفتاح = القيمة=الأولى  "),
            Some(("المفتاح", "القيمة=الأولى"))
        );
        assert_eq!(split_key_value(""), None);
        assert_eq!(split_key_value("   "), None);
        assert_eq!(split_key_value("no_equals_here"), None);
        assert_eq!(split_key_value("   =value"), None);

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

        // حالات الدفعة الفارغة والدفعة المرفوضة بالكامل.
        assert_eq!(parse_kv_records(""), (vec![], vec![]));
        assert_eq!(parse_kv_records("bad\n=only_val"), (vec![], vec![1, 2]));
    }

    #[test]
    fn append_without_cloning_and_push_ref_preserve_ownership_invariants() {
        // 1) إعادة استخدام السعة المحجوزة دون إعادة تخصيص أو تغيير العنوان أو السعة.
        let mut buf = String::with_capacity(16);
        buf.push_str("Rust");
        let ptr_before = buf.as_ptr();
        let cap_before = buf.capacity();
        let new_len = append_without_cloning(&mut buf, " 2024");
        assert_eq!(buf, "Rust 2024");
        assert_eq!(new_len, 9);
        assert_eq!(buf.as_ptr(), ptr_before);
        assert_eq!(buf.capacity(), cap_before);

        // إلحاق نص فارغ يحافظ على الطول والمؤشر والسعة، وعلى String::new() لا يخصّص Heap أصلًا.
        assert_eq!(append_without_cloning(&mut buf, ""), 9);
        assert_eq!(buf.as_ptr(), ptr_before);
        assert_eq!(buf.capacity(), cap_before);

        let mut empty = String::new();
        assert_eq!(append_without_cloning(&mut empty, ""), 0);
        assert_eq!(empty.capacity(), 0);

        // حد السعة الدقيق (exact-fit) وإلحاق UTF-8 متعدد البايتات (4 بايتات).
        let exact_pad = "x".repeat(cap_before - buf.len());
        let exact_len = append_without_cloning(&mut buf, &exact_pad);
        assert_eq!(exact_len, cap_before);
        assert_eq!(buf.as_ptr(), ptr_before);
        assert_eq!(buf.capacity(), cap_before);

        let grown_len = append_without_cloning(&mut buf, "🦀");
        assert_eq!(grown_len, cap_before + 4);
        assert!(buf.ends_with("🦀"));

        // 2) فصل عمر الاستعارة المتغيرة ('b) عن عمر العناصر ('a) في push_ref.
        let first = String::from("rust");
        let second = String::from("systems");
        let mut refs: Vec<&str> = Vec::new();

        push_ref(&mut refs, &first);
        // لو ارتبطت 'b بـ 'a لتجمّدت `refs` هنا ومُنع القراءة أو الاستدعاء الثاني!
        assert_eq!(refs.len(), 1);
        push_ref(&mut refs, &second);

        assert_eq!(refs, vec!["rust", "systems"]);
        assert!(std::ptr::eq(refs[0].as_ptr(), first.as_ptr()));
        assert!(std::ptr::eq(refs[1].as_ptr(), second.as_ptr()));
    }

    #[test]
    fn safe_join_validates_components_backslashes_empty_and_os_str() {
        let joined = safe_join(Path::new("var"), OsStr::new("تقرير.log"));
        assert_eq!(joined, Some(Path::new("var").join("تقرير.log")));

        let nested = safe_join(Path::new("/var/app"), OsStr::new("./logs/تقرير.log"));
        assert_eq!(nested, Some(PathBuf::from("/var/app/logs/تقرير.log")));

        let multi_cur = safe_join(Path::new("/var/app"), OsStr::new("./a/./b.log"));
        assert_eq!(multi_cur, Some(PathBuf::from("/var/app/a/b.log")));

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let raw = OsStr::from_bytes(b"raw-\xff-segment");
            let joined_raw = safe_join(Path::new("/tmp"), raw);
            assert_eq!(joined_raw, Some(Path::new("/tmp").join(raw)));
        }

        // رفض المقاطع الفارغة وفواصل المسار العكسية (`\`) والمسار المطلق ومحاولات الصعود (`..`).
        assert_eq!(safe_join(Path::new("/var/app"), OsStr::new("")), None);
        assert_eq!(safe_join(Path::new("/var/app"), OsStr::new("/")), None);
        assert_eq!(safe_join(Path::new("/var/app"), OsStr::new("..")), None);
        assert_eq!(
            safe_join(Path::new("/var/app"), OsStr::new(r"..\secrets.env")),
            None
        );
        assert_eq!(
            safe_join(Path::new("/var/app"), OsStr::new(r"logs\app.log")),
            None
        );
        assert_eq!(
            safe_join(Path::new("/var/app"), OsStr::new("/etc/passwd")),
            None
        );
        assert_eq!(
            safe_join(Path::new("/var/app"), OsStr::new("../secrets.env")),
            None
        );
        assert_eq!(
            safe_join(Path::new("/var/app"), OsStr::new("a/../../b")),
            None
        );
        assert_eq!(safe_join(Path::new("/var/app"), OsStr::new("a/../b")), None);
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
            // استدعاء متكرر على مؤشر فارغ يبقى آمنًا ويُعيد "".
            assert_eq!(take_field(&mut cursor, '|'), "");
            assert_eq!(cursor, "");
        }
        // `f1` ما زالت حيّة بعد سقوط `cursor` لأنها مرتبطة بـ `owned` ('a) لا بـ `&mut cursor`.
        assert_eq!(f1, "ts");

        // فواصل متتالية وفاصل ختامي.
        let mut sparse = "a||b|";
        assert_eq!(take_field(&mut sparse, '|'), "a");
        assert_eq!(take_field(&mut sparse, '|'), "");
        assert_eq!(take_field(&mut sparse, '|'), "b");
        assert_eq!(take_field(&mut sparse, '|'), "");
        assert_eq!(sparse, "");

        // فاصل UTF-8 متعدد البايتات ('،' = 2 بايت) يكشف خطأ `+ 1` بدل `+ sep.len_utf8()`.
        let mut arabic = "أول،ثان،ثالث";
        assert_eq!(take_field(&mut arabic, '،'), "أول");
        assert_eq!(take_field(&mut arabic, '،'), "ثان");
        assert_eq!(take_field(&mut arabic, '،'), "ثالث");
        assert_eq!(arabic, "");
    }

    #[test]
    fn redact_secret_cow_hardened_and_zero_copy_when_clean() {
        let empty = redact_secret_cow("");
        assert!(matches!(empty, Cow::Borrowed("")));

        let clean_input = "user=alice action=login key=plain_id";
        let clean = redact_secret_cow(clean_input);
        assert!(matches!(clean, Cow::Borrowed(_)));
        assert!(std::ptr::eq(clean.as_ptr(), clean_input.as_ptr()));

        let mention_only = redact_secret_cow("secret rotation completed");
        assert!(matches!(mention_only, Cow::Borrowed(_)));

        let unrelated = redact_secret_cow("notasecret=public notatoken=ok");
        assert!(matches!(unrelated, Cow::Borrowed(_)));

        // حالات التسريب الحرجة: AWS_SECRET_ACCESS_KEY, SECRET_KEY, secrets, secret=ab,cd
        let aws = redact_secret_cow("AWS_SECRET_ACCESS_KEY=abc123 region=eu");
        assert!(matches!(aws, Cow::Owned(_)));
        assert!(!aws.contains("abc123"));
        assert_eq!(aws, "AWS_SECRET_ACCESS_KEY=[REDACTED] region=eu");

        let secret_key = redact_secret_cow("SECRET_KEY=hunter2 env=prod");
        assert!(!secret_key.contains("hunter2"));
        assert_eq!(secret_key, "SECRET_KEY=[REDACTED] env=prod");

        let plural = redact_secret_cow("secrets=abc123 ok=1");
        assert!(!plural.contains("abc123"));
        assert_eq!(plural, "secrets=[REDACTED] ok=1");

        // الفاصلة داخل القيمة غير المقتبسة لا يجوز أن تسرّب `cd`
        let comma_val = redact_secret_cow("secret=ab,cd next=ok");
        assert!(!comma_val.contains("ab"));
        assert!(!comma_val.contains("cd"));
        assert_eq!(comma_val, "secret=[REDACTED] next=ok");

        // مسافة أو Tab بعد `=` لا يجوز أن تسرّب السر
        let with_space = redact_secret_cow("secret= top123 next=ok");
        assert!(!with_space.contains("top123"));
        assert_eq!(with_space, "secret=[REDACTED] next=ok");

        let with_tab = redact_secret_cow("secret=\t  xyz_99; ok=1");
        assert!(!with_tab.contains("xyz_99"));
        assert_eq!(with_tab, "secret=[REDACTED]; ok=1");

        // القيم المقتبسة (مع الحفاظ على الاقتباس) والقيم الفارغة
        let quoted = redact_secret_cow("secret=\"my top secret\" next=ok");
        assert!(!quoted.contains("my top secret"));
        assert_eq!(quoted, "secret=\"[REDACTED]\" next=ok");

        let single_quoted = redact_secret_cow("secret='a,b' next=ok");
        assert!(!single_quoted.contains("a,b"));
        assert_eq!(single_quoted, "secret='[REDACTED]' next=ok");

        assert_eq!(redact_secret_cow("secret="), "secret=[REDACTED]");
        assert_eq!(redact_secret_cow("secret= "), "secret=[REDACTED]");

        // ترويسات Authorization و Bearer
        let auth_hdr = redact_secret_cow("Authorization: Bearer eyJ.sig.123 status=200");
        assert!(!auth_hdr.contains("eyJ"));
        assert_eq!(auth_hdr, "Authorization: Bearer [REDACTED] status=200");

        let standalone_bearer = redact_secret_cow("retry Bearer tok_9988 ok=1");
        assert!(!standalone_bearer.contains("tok_9988"));
        assert_eq!(standalone_bearer, "retry Bearer [REDACTED] ok=1");

        // الحفاظ على صلاحية JSON (بما فيها المتداخلة والهروب `\"` و `\\`)
        let json_compact = redact_secret_cow(r#"{"secret":"abc"}"#);
        assert!(matches!(json_compact, Cow::Owned(_)));
        assert_eq!(json_compact, r#"{"secret":"[REDACTED]"}"#);

        let json_nested =
            redact_secret_cow(r#"{"outer":{"api_key":"a\"b\\c","password":"p1","user":"alice"}}"#);
        assert!(!json_nested.contains(r#"a\"b\\c"#));
        assert!(!json_nested.contains("p1"));
        assert_eq!(
            json_nested,
            r#"{"outer":{"api_key":"[REDACTED]","password":"[REDACTED]","user":"alice"}}"#
        );

        let clean_json = redact_secret_cow(r#"{"user": "alice", "notasecret": "public"}"#);
        assert!(matches!(clean_json, Cow::Borrowed(_)));

        // مصفوفات JSON وكائنات متداخلة تحت مفاتيح حساسة و JSON متعدد الأسطر
        let json_array = redact_secret_cow(r#"{"secrets": ["s1", "s2"], "public": "ok"}"#);
        assert!(!json_array.contains("s1"));
        assert!(!json_array.contains("s2"));
        assert_eq!(json_array, r#"{"secrets": "[REDACTED]", "public": "ok"}"#);

        let json_sensitive_obj =
            redact_secret_cow(r#"{"secret": {"value": "top_secret"}, "ok": true}"#);
        assert!(!json_sensitive_obj.contains("top_secret"));
        assert_eq!(
            json_sensitive_obj,
            r#"{"secret": "[REDACTED]", "ok": true}"#
        );

        let json_escaped_container =
            redact_secret_cow(r#"{"secrets": ["a]b", "{\"k\": \"v\\\"1\"}"], "public": "ok"}"#);
        assert!(!json_escaped_container.contains("a]b"));
        assert_eq!(
            json_escaped_container,
            r#"{"secrets": "[REDACTED]", "public": "ok"}"#
        );

        let json_multiline = redact_secret_cow("{\"secret\":\n  \"top_secret\"}");
        assert!(!json_multiline.contains("top_secret"));
        assert_eq!(json_multiline, "{\"secret\":\n  \"[REDACTED]\"}");

        let kv_newline = redact_secret_cow("token=\nnext=ok");
        assert_eq!(kv_newline, "token=[REDACTED]\nnext=ok");

        // مخططات المصادقة المقتبسة في الترويسات والمواضع المستقلة
        let quoted_bearer =
            redact_secret_cow(r#"Authorization: Bearer "my_secret_token" status=200"#);
        assert!(!quoted_bearer.contains("my_secret_token"));
        assert_eq!(
            quoted_bearer,
            r#"Authorization: Bearer "[REDACTED]" status=200"#
        );

        let standalone_quoted_basic = redact_secret_cow(r#"Basic "dXNlcjpwYXNz" retry=1"#);
        assert!(!standalone_quoted_basic.contains("dXNlcjpwYXNz"));
        assert_eq!(standalone_quoted_basic, r#"Basic "[REDACTED]" retry=1"#);
    }

    #[test]
    fn parse_and_redact_record_and_redact_lines_into_preserve_borrows() {
        let clean_line = String::from("INFO|auth-svc|سلام 🦀 login ok");
        let (level, service, message) = parse_and_redact_record(&clean_line).expect("سطر سجل صالح");
        assert_eq!(level, "INFO");
        assert_eq!(service, "auth-svc");
        assert!(matches!(message, Cow::Borrowed("سلام 🦀 login ok")));
        // التحقق من الاستعارة المباشرة دون نسخ من السطر الأصلي
        let base = clean_line.as_ptr() as usize;
        let end = base + clean_line.len();
        assert!((base..=end).contains(&(level.as_ptr() as usize)));
        assert!((base..=end).contains(&(service.as_ptr() as usize)));
        assert!((base..=end).contains(&(message.as_ptr() as usize)));

        let dirty_line = r#"AUDIT|gw|{"secret":"top_99"} Authorization: Bearer tok_12"#;
        let (dirty_level, dirty_service, dirty_message) =
            parse_and_redact_record(dirty_line).expect("سطر سجل صالح");
        assert_eq!(dirty_level, "AUDIT");
        assert_eq!(dirty_service, "gw");
        assert!(matches!(dirty_message, Cow::Owned(_)));
        assert_eq!(
            dirty_message,
            r#"{"secret":"[REDACTED]"} Authorization: Bearer [REDACTED]"#
        );

        assert_eq!(parse_and_redact_record("broken_line"), None);
        assert_eq!(parse_and_redact_record("INFO| |empty service"), None);
        assert_eq!(parse_and_redact_record("INFO|auth|   "), None);

        // اختبار الكتابة الموضعية إلى &mut String مع إحصاءات دقيقة والحفاظ على فواصل الأسطر
        let batch = "INFO|auth|clean\nAUDIT|auth|SECRET_KEY=hunter2\nWARN|gw|secret=ab,cd\n";
        let mut out = String::new();
        let (lines_processed, lines_redacted) = redact_lines_into(batch, &mut out);
        assert_eq!((lines_processed, lines_redacted), (3, 2));
        assert_eq!(
            out,
            "INFO|auth|clean\nAUDIT|auth|SECRET_KEY=[REDACTED]\nWARN|gw|secret=[REDACTED]\n"
        );

        // سطر واحد دون '\n' ختامي ونص فارغ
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
        let (left, right) = split_borrow_add(&mut data, 2, 10, -1).expect("موضع تقسيم صالح");
        // كلا المرجعين المتغيرين منفصلان وحيّان معًا في نفس النطاق دون unsafe.
        left[0] += 100;
        right[0] += 200;
        assert_eq!(left, &mut [111, 12]);
        assert_eq!(right, &mut [202, 3, 4]);
        assert_eq!(data, [111, 12, 202, 3, 4]);

        assert_eq!(split_borrow_add(&mut data, 6, 1, 1), None);

        let mut at_zero = [10, 20, 30];
        let (left0, right0) = split_borrow_add(&mut at_zero, 0, 5, 1).expect("mid == 0 صالح");
        assert!(left0.is_empty());
        assert_eq!(right0, &mut [11, 21, 31]);
        assert_eq!(at_zero, [11, 21, 31]);

        let mut at_len = [10, 20, 30];
        let len = at_len.len();
        let (left_end, right_end) =
            split_borrow_add(&mut at_len, len, 2, 99).expect("mid == len صالح");
        assert_eq!(left_end, &mut [12, 22, 32]);
        assert!(right_end.is_empty());
        assert_eq!(at_len, [12, 22, 32]);

        let mut empty: [i32; 0] = [];
        let (el, er) = split_borrow_add(&mut empty, 0, 1, 1).expect("شريحة فارغة عند mid == 0");
        assert!(el.is_empty() && er.is_empty());
        assert_eq!(split_borrow_add(&mut empty, 1, 1, 1), None);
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
        // يظل r قابلًا للاستخدام بعد العودة أيضًا دون إعادة تخصيص غير ضرورية.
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
            if let Some((_, rhs)) = s.split_once(':') {
                rhs
            } else {
                s
            }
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

        // إرجاع شريحة فارغة أو قياس طول بايتات UTF-8 العربية.
        assert_eq!(measure_transformed_local("a", "b", empty_slice), 0);
        assert_eq!(
            measure_transformed_local("خدمة", "أمان", identity),
            "خدمة:أمان".len()
        );
    }

    #[test]
    fn indexed_chain_links_nodes_with_usize_indices_without_self_borrows() {
        let mut labels: Vec<String> = Vec::new();
        let mut next_links: Vec<Option<usize>> = Vec::new();
        let tail = push_indexed_node(&mut labels, &mut next_links, "commit", None);
        let mid = push_indexed_node(&mut labels, &mut next_links, "validate", Some(tail));
        let head = push_indexed_node(&mut labels, &mut next_links, "parse", Some(mid));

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
        let only = push_indexed_node(&mut self_labels, &mut self_next, "self", Some(0));
        assert_eq!(only, 0);
        assert_eq!(
            collect_index_chain(&self_labels, &self_next, only),
            vec!["self"]
        );

        let mut cycle_labels = Vec::new();
        let mut cycle_next = Vec::new();
        let first = push_indexed_node(&mut cycle_labels, &mut cycle_next, "a", Some(1));
        let second = push_indexed_node(&mut cycle_labels, &mut cycle_next, "b", Some(0));
        assert_eq!((first, second), (0, 1));
        assert_eq!(
            collect_index_chain(&cycle_labels, &cycle_next, first),
            vec!["a", "b"]
        );
        assert_eq!(
            collect_index_chain(&cycle_labels, &cycle_next, second),
            vec!["b", "a"]
        );

        // دورة لا تبدأ من عقدة البداية (0 -> 1 -> 2 -> 1) تكشف فحص `curr == start` الساذج.
        let mut rho_labels = Vec::new();
        let mut rho_next = Vec::new();
        let n0 = push_indexed_node(&mut rho_labels, &mut rho_next, "n0", Some(1));
        let _n1 = push_indexed_node(&mut rho_labels, &mut rho_next, "n1", Some(2));
        let _n2 = push_indexed_node(&mut rho_labels, &mut rho_next, "n2", Some(1));
        assert_eq!(
            collect_index_chain(&rho_labels, &rho_next, n0),
            vec!["n0", "n1", "n2"]
        );

        // سلسلة تنتهي بفهرس خارج الحدود تتوقف بأمان بعد العقد الصالحة.
        let mut dangling_labels = Vec::new();
        let mut dangling_next = Vec::new();
        let start = push_indexed_node(&mut dangling_labels, &mut dangling_next, "ok", Some(999));
        assert_eq!(
            collect_index_chain(&dangling_labels, &dangling_next, start),
            vec!["ok"]
        );
    }
}
