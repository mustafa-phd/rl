//! تدريب 02 — ترتيب قواعد ملتهم الرموز (`TT-Muncher`) ومنع العودية اللانهائية.
//!
//! المهمة: أصلح ترتيب القواعد داخل الماكرو المصدَّر `cron_tasks!` بحيث يلتهم بنود `once <ident>;`
//! و `every <expr> => <ident>;` بنظافة دون ضرب حدّ العودية في المترجم.
#![crate_type = "lib"]

#[macro_export]
macro_rules! cron_tasks {
    ( $($tokens:tt)* ) => {{
        let mut schedule: Vec<(&'static str, u64)> = Vec::new();
        $crate::cron_tasks!(@munch schedule; $($tokens)*);
        schedule
    }};
    ( @munch $out:ident; ) => {};
    ( @munch $out:ident; once $job:ident; $($rest:tt)* ) => {
        $out.push((stringify!($job), 0));
        $crate::cron_tasks!(@munch $out; $($rest)*);
    };
    ( @munch $out:ident; every $secs:expr => $job:ident; $($rest:tt)* ) => {
        $out.push((stringify!($job), $secs));
        $crate::cron_tasks!(@munch $out; $($rest)*);
    };
}

pub fn sample_schedule() -> Vec<(&'static str, u64)> {
    cron_tasks! {
        once bootstrap;
        every 60 => heartbeat;
    }
}
