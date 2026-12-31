#[cfg(test)]
mod cases {
    use super::super::*;

    fn find_count(counts: &[(String, usize)], key: &str) -> usize {
        for (k, v) in counts {
            if k == key {
                return *v;
            }
        }
        0
    }

    #[test]
    fn milestone_rejects_path_traversal_segments() {
        let base = Path::new("/var/log");
        for (svc, file) in [
            ("", "app.log"),
            ("auth", ""),
            ("..", "app.log"),
            ("auth", ".."),
            ("../etc", "passwd"),
            ("auth", "sub/app.log"),
            ("auth", r"sub\app.log"),
            ("/etc", "passwd"),
            (".", "app.log"),
        ] {
            let (ok, path, valid, rejected, redacted, levels, services, previews) =
                scan_log_file(base, svc, file, "INFO|auth|ok", 32);
            assert!(
                !ok,
                "يجب رفض مقاطع المسار غير الآمنة قبل معالجة الدفعة: ({svc}, {file})"
            );
            assert_eq!(path, PathBuf::new());
            assert_eq!(valid, 0);
            assert!(rejected.is_empty());
            assert_eq!(redacted, 0);
            assert!(levels.is_empty());
            assert!(services.is_empty());
            assert!(previews.is_empty());
        }
    }

    #[test]
    fn milestone_scans_in_memory_batch_with_utf8_redaction_and_recovery() {
        let base = Path::new("/var/log");
        let empty_report = scan_log_file(base, "auth-svc", "empty.log", "", 12);
        let (
            empty_ok,
            empty_out_path,
            empty_valid,
            empty_rejected,
            empty_redacted,
            empty_levels,
            empty_services,
            empty_previews,
        ) = empty_report;
        assert!(empty_ok);
        assert_eq!(empty_out_path, base.join("auth-svc").join("empty.log"));
        assert_eq!(empty_valid, 0);
        assert!(empty_rejected.is_empty());
        assert_eq!(empty_redacted, 0);
        assert!(empty_levels.is_empty());
        assert!(empty_services.is_empty());
        assert!(empty_previews.is_empty());

        let content = "\
INFO|auth-svc|مرحبا🦀 تسجيل سليم
corrupted_line_without_pipes
AUDIT|auth-svc|AWS_SECRET_ACCESS_KEY=abc123 secret=ab,cd
WARN|gw-svc|Authorization: Bearer eyJ_tok_99 user=alice
   
ERROR| |خدمة فارغة
INFO|auth-svc|ok|pipe|msg
WARN|gw-svc|{\"secret\":\"json_tok_77\"}
ERROR|auth-svc|   ";

        let (
            ok,
            path,
            valid_lines,
            rejected_lines,
            redacted_lines,
            counts_by_level,
            counts_by_service,
            previews,
        ) = scan_log_file(base, "auth-svc", "audit.log", content, 33);
        assert!(ok);
        assert_eq!(path, base.join("auth-svc").join("audit.log"));
        assert_eq!(valid_lines, 5);
        assert_eq!(rejected_lines, vec![2, 5, 6, 9]);
        assert_eq!(redacted_lines, 3);
        assert_eq!(find_count(&counts_by_level, "INFO"), 2);
        assert_eq!(find_count(&counts_by_level, "AUDIT"), 1);
        assert_eq!(find_count(&counts_by_level, "WARN"), 2);
        assert_eq!(find_count(&counts_by_service, "auth-svc"), 3);
        assert_eq!(find_count(&counts_by_service, "gw-svc"), 2);

        assert_eq!(previews.len(), 5);
        assert_eq!(previews[0], "مرحبا🦀 تسجيل سلي");

        assert!(!previews[1].contains("abc123"));
        assert!(!previews[1].contains("cd"));
        assert!(previews[1].starts_with("AWS_SECRET_ACCESS_KEY=[REDACTED]"));

        assert!(!previews[2].contains("eyJ_tok_99"));
        assert!(previews[2].starts_with("Authorization: Bearer [REDACTED]"));

        assert_eq!(previews[3], "ok|pipe|msg");

        assert!(!previews[4].contains("json_tok_77"));
        assert_eq!(previews[4], r#"{"secret":"[REDACTED]"}"#);
    }
}
