#![cfg(test)]

use std::borrow::Cow;
use std::collections::BTreeSet;

use level_11_security::policy::{
    CapabilityPolicy, IsolationPolicy, MAX_ALLOWED_SYSCALLS, MAX_SYSCALL_NAME_LEN, PolicyViolation,
    RootfsMode, Unvalidated, Validated,
};
use rl_test_utils::assert_send_sync;

#[test]
fn hardened_isolation_policy_enforces_allowlist_and_limits() {
    assert_send_sync::<IsolationPolicy<Unvalidated>>();
    assert_send_sync::<IsolationPolicy<Validated>>();
    assert_eq!(std::mem::size_of::<Unvalidated>(), 0);
    assert_eq!(std::mem::size_of::<Validated>(), 0);

    let unvalidated = IsolationPolicy::hardened_default();
    assert!(
        unvalidated
            .allowed_syscalls()
            .iter()
            .all(|s| matches!(s, Cow::Borrowed(_)))
    );

    let policy = unvalidated
        .validate_baseline()
        .expect("hardened default must pass baseline validation");
    assert_eq!(policy.check_syscall("read"), Ok(()));
    assert_eq!(policy.check_syscall("exit_group"), Ok(()));
    assert_eq!(
        policy.check_syscall("ptrace"),
        Err(PolicyViolation::DeniedSyscall("ptrace".into()))
    );
    assert_eq!(
        policy.check_syscall("kexec_load"),
        Err(PolicyViolation::DeniedSyscall("kexec_load".into()))
    );
}

#[test]
fn isolation_policy_serde_deserializes_as_unvalidated_and_validates() {
    let default_policy = IsolationPolicy::hardened_default();
    let json = serde_json::to_string(&default_policy).expect("serialize policy");
    let parsed: IsolationPolicy = serde_json::from_str(&json).expect("deserialize unvalidated");
    assert_eq!(parsed, default_policy);

    let validated = parsed
        .validate_baseline()
        .expect("deserialized hardened policy validates");
    assert_eq!(validated.check_syscall("read"), Ok(()));
    assert_eq!(
        serde_json::to_string(&validated).expect("serialize validated policy"),
        json
    );
}

#[test]
fn isolation_policy_rejects_missing_hardening_controls() {
    let no_cap_drop =
        IsolationPolicy::hardened_default().with_capability_policy(CapabilityPolicy::RetainDefault);
    assert_eq!(
        no_cap_drop.capability_policy(),
        CapabilityPolicy::RetainDefault
    );
    assert!(!no_cap_drop.drop_all_caps());
    assert_eq!(
        no_cap_drop.validate_baseline(),
        Err(PolicyViolation::CapabilitiesNotDropped)
    );

    let writable = IsolationPolicy::hardened_default().with_rootfs_mode(RootfsMode::Writable);
    assert_eq!(writable.rootfs_mode(), RootfsMode::Writable);
    assert!(!writable.read_only_rootfs());
    assert_eq!(
        writable.validate_baseline(),
        Err(PolicyViolation::WritableRootfs)
    );

    let unbounded_mem = IsolationPolicy::hardened_default().with_memory_limit_bytes(0);
    assert_eq!(
        unbounded_mem.validate_baseline(),
        Err(PolicyViolation::UnboundedMemory)
    );

    let unbounded_pids = IsolationPolicy::hardened_default().with_pids_limit(0);
    assert_eq!(
        unbounded_pids.validate_baseline(),
        Err(PolicyViolation::UnboundedPids)
    );

    let empty_seccomp = IsolationPolicy::hardened_default().with_allowed_syscalls(BTreeSet::new());
    assert_eq!(
        empty_seccomp.validate_baseline(),
        Err(PolicyViolation::EmptySyscallAllowlist)
    );
}

#[test]
fn isolation_policy_serde_rejects_unknown_fields_and_streaming_bounds() {
    let unknown_field_json = r#"{
        "allowed_syscalls": ["read"],
        "drop_all_caps": true,
        "drop_all_cap": false,
        "read_only_rootfs": true,
        "memory_limit_bytes": 65536,
        "pids_limit": 16
    }"#;
    let err = serde_json::from_str::<IsolationPolicy>(unknown_field_json)
        .expect_err("unknown fields must be rejected by deny_unknown_fields");
    assert!(
        err.to_string().contains("unknown field"),
        "unexpected error: {err}"
    );

    // مصفوفة تتجاوز MAX_ALLOWED_SYSCALLS (عناصر فريدة) تُرفض تدفّقيًا
    let too_many_unique: Vec<String> = (0..=MAX_ALLOWED_SYSCALLS)
        .map(|i| format!(r#""sys_{i}""#))
        .collect();
    let oversized_array_json = format!(
        r#"{{"allowed_syscalls":[{}],"drop_all_caps":true,"read_only_rootfs":true,"memory_limit_bytes":65536,"pids_limit":16}}"#,
        too_many_unique.join(",")
    );
    let err = serde_json::from_str::<IsolationPolicy>(&oversized_array_json)
        .expect_err("oversized syscall array must fail during streaming Deserialize");
    assert!(
        err.to_string().contains("exceeds max"),
        "unexpected error: {err}"
    );

    // مصفوفة تتجاوز MAX_ALLOWED_SYSCALLS بعناصر مكررة تُرفض تدفّقيًا أيضًا لمنع CPU DoS
    let too_many_dups = std::iter::repeat_n(r#""read""#, MAX_ALLOWED_SYSCALLS + 1)
        .collect::<Vec<_>>()
        .join(",");
    let duplicate_array_json = format!(
        r#"{{"allowed_syscalls":[{too_many_dups}],"drop_all_caps":true,"read_only_rootfs":true,"memory_limit_bytes":65536,"pids_limit":16}}"#,
    );
    assert!(
        serde_json::from_str::<IsolationPolicy>(&duplicate_array_json).is_err(),
        "duplicate syscall flood must fail during streaming Deserialize"
    );

    // اسم استدعاء يتجاوز MAX_SYSCALL_NAME_LEN يُرفض تدفّقيًا قبل نسخ النص
    let overlong_name = "a".repeat(MAX_SYSCALL_NAME_LEN + 1);
    let overlong_json = format!(
        r#"{{"allowed_syscalls":["{overlong_name}"],"drop_all_caps":true,"read_only_rootfs":true,"memory_limit_bytes":65536,"pids_limit":16}}"#,
    );
    let err = serde_json::from_str::<IsolationPolicy>(&overlong_json)
        .expect_err("overlong syscall name must fail during streaming Deserialize");
    assert!(
        err.to_string().contains("exceeds max"),
        "unexpected error: {err}"
    );

    // الحدّ الدقيق (MAX_ALLOWED_SYSCALLS عنصرًا، واسم بطول MAX_SYSCALL_NAME_LEN) يُقبل ويُحقَّق
    let max_len_name = "a".repeat(MAX_SYSCALL_NAME_LEN);
    let mut exact_entries: Vec<String> = (0..(MAX_ALLOWED_SYSCALLS - 1))
        .map(|i| format!(r#""sys_{i}""#))
        .collect();
    exact_entries.push(format!(r#""{max_len_name}""#));
    let exact_json = format!(
        r#"{{"allowed_syscalls":[{}],"drop_all_caps":true,"read_only_rootfs":true,"memory_limit_bytes":65536,"pids_limit":16}}"#,
        exact_entries.join(",")
    );
    let parsed: IsolationPolicy =
        serde_json::from_str(&exact_json).expect("exact boundary allowlist must deserialize");
    let validated = parsed
        .validate_baseline()
        .expect("exact boundary allowlist must validate");
    assert_eq!(validated.check_syscall(&max_len_name), Ok(()));
}

#[test]
fn validate_baseline_rejects_malformed_syscall_names_and_oversized_builder_sets() {
    let invalid_names = [
        "",
        "read\0",
        "read\n",
        "READ",
        "../read",
        "0read",
        "read-file",
        "read write",
        "rèad",
    ];
    for bad in invalid_names {
        let mut set = BTreeSet::new();
        set.insert(Cow::Borrowed(bad));
        let policy = IsolationPolicy::hardened_default().with_allowed_syscalls(set);
        assert_eq!(
            policy.validate_baseline(),
            Err(PolicyViolation::InvalidSyscallName(Cow::Borrowed(bad))),
            "invalid syscall '{bad:?}' must be rejected"
        );
    }

    let overlong = "a".repeat(MAX_SYSCALL_NAME_LEN + 1);
    let mut overlong_set = BTreeSet::new();
    overlong_set.insert(Cow::Owned("a".repeat(MAX_SYSCALL_NAME_LEN + 1)));
    let policy = IsolationPolicy::hardened_default().with_allowed_syscalls(overlong_set);
    assert_eq!(
        policy.validate_baseline(),
        Err(PolicyViolation::InvalidSyscallName(Cow::Owned(overlong)))
    );

    let oversized_set: BTreeSet<Cow<'static, str>> = (0..=MAX_ALLOWED_SYSCALLS)
        .map(|i| Cow::Owned(format!("sys_{i}")))
        .collect();
    let oversized_policy = IsolationPolicy::hardened_default().with_allowed_syscalls(oversized_set);
    assert_eq!(
        oversized_policy.validate_baseline(),
        Err(PolicyViolation::SyscallAllowlistTooLarge {
            actual: MAX_ALLOWED_SYSCALLS + 1,
            max: MAX_ALLOWED_SYSCALLS,
        })
    );
}
