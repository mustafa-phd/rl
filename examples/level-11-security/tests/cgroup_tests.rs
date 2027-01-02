#![cfg(test)]

use level_11_security::cgroup::{CgroupError, CgroupV2};

#[test]
fn cgroup_v2_enforces_limits_prevents_overflow_and_rolls_back_atomically() {
    let mut cg = CgroupV2::new(65_536, 16);
    assert_eq!((cg.mem_max_kb(), cg.pids_max()), (65_536, 16));

    assert_eq!(cg.try_admit(8_192, 4), Ok(()));
    assert_eq!((cg.mem_used_kb(), cg.pids_used()), (8_192, 4));

    // تجاوز سقف الذاكرة: يُرفض دون تغيير أي عدّاد
    assert_eq!(
        cg.try_admit(60_000, 1),
        Err(CgroupError::MemoryLimitExceeded)
    );
    assert_eq!((cg.mem_used_kb(), cg.pids_used()), (8_192, 4));

    // فيضان u64 في الذاكرة: يُرفض بأمان
    assert_eq!(
        cg.try_admit(u64::MAX, 0),
        Err(CgroupError::MemoryLimitExceeded)
    );
    assert_eq!(
        cg.try_admit(u64::MAX - 8_191, 0),
        Err(CgroupError::MemoryLimitExceeded)
    );

    // تراجع ذرّي: الذاكرة صالحة (1024) لكن pids تتجاوز السقف أو تفيض -> لا تتغير الذاكرة!
    assert_eq!(cg.try_admit(1_024, 13), Err(CgroupError::PidsLimitExceeded));
    assert_eq!((cg.mem_used_kb(), cg.pids_used()), (8_192, 4));
    assert_eq!(
        cg.try_admit(1_024, u32::MAX),
        Err(CgroupError::PidsLimitExceeded)
    );
    assert_eq!((cg.mem_used_kb(), cg.pids_used()), (8_192, 4));

    // الوصول الدقيق إلى الحدّين الأقصيين ينجح
    assert_eq!(cg.try_admit(65_536 - 8_192, 12), Ok(()));
    assert_eq!((cg.mem_used_kb(), cg.pids_used()), (65_536, 16));
}
