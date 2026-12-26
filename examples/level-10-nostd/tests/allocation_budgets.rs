#![forbid(unsafe_code)]

use level_10_nostd::fixed_buf::FixedStr;
use level_10_nostd::sandbox::{
    AuditArch, ENOSYS, PathError, SYS_STATX, SeccompData, SeccompVerdict, WORKER_ALLOWED_SYSCALLS,
    X32_SYSCALL_BIT, eval_seccomp_filter, validate_landlock_rel_path,
};
use rl_alloc_counter::CountingAllocator;

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

#[test]
fn level_10_nostd_host_side_zero_allocation_budgets() {
    let allow = ALLOC.assert_zero_allocs("eval_seccomp_filter(allow)", || {
        eval_seccomp_filter(SeccompData {
            arch: AuditArch::X86_64,
            nr: WORKER_ALLOWED_SYSCALLS[0],
        })
    });
    assert_eq!(allow, SeccompVerdict::Allow);

    let statx = ALLOC.assert_zero_allocs("eval_seccomp_filter(statx)", || {
        eval_seccomp_filter(SeccompData {
            arch: AuditArch::X86_64,
            nr: SYS_STATX,
        })
    });
    assert_eq!(statx, SeccompVerdict::Errno(ENOSYS));

    let compat_kill = ALLOC.assert_zero_allocs("eval_seccomp_filter(x32 kill)", || {
        eval_seccomp_filter(SeccompData {
            arch: AuditArch::X86_64,
            nr: 11 | X32_SYSCALL_BIT,
        })
    });
    assert_eq!(compat_kill, SeccompVerdict::KillProcess);

    let valid_path = ALLOC
        .assert_zero_allocs("validate_landlock_rel_path(valid)", || {
            validate_landlock_rel_path("config/app.toml")
        })
        .expect("clean relative path must pass");
    assert_eq!(valid_path.as_str(), "config/app.toml");

    let traversal_err = ALLOC.assert_zero_allocs("validate_landlock_rel_path(traversal)", || {
        validate_landlock_rel_path("../etc/passwd")
    });
    assert!(matches!(traversal_err, Err(PathError::ParentTraversal)));

    let buf_len = ALLOC.assert_zero_allocs("FixedStr<32> push_str", || {
        let mut s = FixedStr::<32>::new();
        s.push_str("nostd-zero-alloc").unwrap();
        s.len()
    });
    assert_eq!(buf_len, 16);
}
