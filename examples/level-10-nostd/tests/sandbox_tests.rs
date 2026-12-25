use core::error::Error;
use core::fmt::Write;
use level_10_nostd::fixed_buf::FixedStr;
use level_10_nostd::sandbox::*;

#[test]
fn seccomp_filter_checks_audit_arch_before_nr_and_defaults_to_kill() {
    for nr in WORKER_ALLOWED_SYSCALLS {
        assert_eq!(
            eval_seccomp_filter(SeccompData {
                arch: AuditArch::X86_64,
                nr,
            }),
            SeccompVerdict::Allow
        );
    }

    // statx(332) يعيد ENOSYS للسماح بمسار بديل آمن
    assert_eq!(
        eval_seccomp_filter(SeccompData {
            arch: AuditArch::X86_64,
            nr: SYS_STATX,
        }),
        SeccompVerdict::Errno(ENOSYS)
    );

    // إغلاق ثغرة Compat-ABI (int 0x80): الرقم 11 على i386 هو execve ويجب قتله فورًا
    assert_eq!(
        eval_seccomp_filter(SeccompData {
            arch: AuditArch::I386Compat,
            nr: 11,
        }),
        SeccompVerdict::KillProcess
    );
    assert_eq!(
        eval_seccomp_filter(SeccompData {
            arch: AuditArch::Aarch64,
            nr: 0,
        }),
        SeccompVerdict::KillProcess
    );
    assert_eq!(
        eval_seccomp_filter(SeccompData {
            arch: AuditArch::I386Compat,
            nr: SYS_STATX,
        }),
        SeccompVerdict::KillProcess
    );

    // حظر واجهة x32 التي تحمل بتّ __X32_SYSCALL_BIT حتى مع AuditArch::X86_64
    assert_eq!(
        eval_seccomp_filter(SeccompData {
            arch: AuditArch::X86_64,
            nr: 11 | X32_SYSCALL_BIT,
        }),
        SeccompVerdict::KillProcess
    );

    // الافتراضي KillProcess لأي استدعاء خارج القائمة البيضاء (execve=59, socket=41)
    assert_eq!(
        eval_seccomp_filter(SeccompData {
            arch: AuditArch::X86_64,
            nr: 59,
        }),
        SeccompVerdict::KillProcess
    );
    assert_eq!(
        eval_seccomp_filter(SeccompData {
            arch: AuditArch::X86_64,
            nr: 41,
        }),
        SeccompVerdict::KillProcess
    );
}

#[test]
fn landlock_rel_path_rejects_absolute_traversal_and_nul_bytes() {
    for valid in [
        "a.txt",
        "pub/docs/readme.md",
        "report..v1.txt",
        "..hidden",
        "notes..",
        "pub/..hidden",
        "pub/./a.txt",
    ] {
        let checked = validate_landlock_rel_path(valid).unwrap();
        assert_eq!(checked.as_str(), valid);
        assert_eq!(checked.as_ref(), valid);
    }

    assert_eq!(validate_landlock_rel_path(""), Err(PathError::Empty));
    assert_eq!(
        validate_landlock_rel_path("/etc/passwd"),
        Err(PathError::AbsolutePath)
    );
    assert_eq!(
        validate_landlock_rel_path("\\Windows\\System32"),
        Err(PathError::AbsolutePath)
    );
    assert_eq!(
        validate_landlock_rel_path("../etc/passwd"),
        Err(PathError::ParentTraversal)
    );
    assert_eq!(
        validate_landlock_rel_path("pub/../../etc/shadow"),
        Err(PathError::ParentTraversal)
    );
    assert_eq!(
        validate_landlock_rel_path("pub\\..\\secret"),
        Err(PathError::ParentTraversal)
    );
    assert_eq!(
        validate_landlock_rel_path("pub/..\\secret"),
        Err(PathError::ParentTraversal)
    );
    assert_eq!(
        validate_landlock_rel_path("pub\\../secret"),
        Err(PathError::ParentTraversal)
    );
    assert_eq!(
        validate_landlock_rel_path("..\\etc\\passwd"),
        Err(PathError::ParentTraversal)
    );
    assert_eq!(
        validate_landlock_rel_path(".."),
        Err(PathError::ParentTraversal)
    );
    assert_eq!(
        validate_landlock_rel_path("pub/.."),
        Err(PathError::ParentTraversal)
    );
    assert_eq!(
        validate_landlock_rel_path("pub\\.."),
        Err(PathError::ParentTraversal)
    );
    assert_eq!(
        validate_landlock_rel_path("/../etc/passwd"),
        Err(PathError::AbsolutePath)
    );
    assert_eq!(
        validate_landlock_rel_path("pub/ok.txt\0.jpg"),
        Err(PathError::NulByte)
    );
    assert_eq!(
        validate_landlock_rel_path("/etc/passwd\0"),
        Err(PathError::NulByte)
    );
    assert_eq!(validate_landlock_rel_path("../\0"), Err(PathError::NulByte));

    // رفض محارف التحكم Unicode وفواصل الأسطر ومحارف Bidi لمنع حقن السجلات والتمويه البصري (CWE-117)
    for ctrl in [
        "a\nxdp=pass\npath=ok:forged",
        "pub/file\rname.txt",
        "pub/tab\tfile.txt",
        "pub/unit\x1fsep.txt",
        "pub/del\x7fname.txt",
        "pub/nel\u{0085}forged.txt",
        "pub/ls\u{2028}forged.txt",
        "pub/ps\u{2029}forged.txt",
        "pub/alm\u{061C}spoof.txt",
        "pub/lrm\u{200E}spoof.txt",
        "pub/rlm\u{200F}spoof.txt",
        "pub/lre\u{202A}spoof.txt",
        "pub/rlo\u{202E}txt.exe",
        "pub/lri\u{2066}hidden.txt",
        "pub/pdi\u{2069}hidden.txt",
        "/etc/\npasswd",
        "../\nsecret",
    ] {
        assert_eq!(
            validate_landlock_rel_path(ctrl),
            Err(PathError::ControlChar),
            "يجب رفض محرف التحكم أو التمويه البصري في المسار: {ctrl:?}"
        );
    }

    // رفض الشرطة المائلة العكسية الداخلية لمنع التباس الفواصل بين المنصات
    assert_eq!(
        validate_landlock_rel_path("pub\\secret.txt"),
        Err(PathError::Backslash)
    );

    // أولوية NulByte على ControlChar عند اجتماع '\n' مع '\0'
    assert_eq!(
        validate_landlock_rel_path("a\n\0b"),
        Err(PathError::NulByte)
    );
}

fn assert_core_error<E: Error>(err: &E) {
    assert!(err.source().is_none());
}

#[test]
fn path_error_implements_display_and_core_error_in_nostd() {
    let mut msg = FixedStr::<96>::new();
    for err in [
        PathError::Empty,
        PathError::NulByte,
        PathError::ControlChar,
        PathError::AbsolutePath,
        PathError::ParentTraversal,
        PathError::Backslash,
    ] {
        assert_core_error(&err);
        msg.clear();
        write!(&mut msg, "{err}").unwrap();
        assert!(!msg.as_str().is_empty());
    }
}
