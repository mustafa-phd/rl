//! تدريب 02 — ترتيب قواعد ملتهم الرموز (`TT-Muncher`) ومنع العودية اللانهائية.
//!
//! المهمة: أصلح ترتيب القواعد داخل `cron_tasks!` بحيث يلتهم بنود `once <ident>;`
//! و `every <expr> => <ident>;` بنظافة دون ضرب حدّ العودية في المترجم.

macro_rules! cron_tasks {
    // خطأ مقصود: القاعدة العامة هنا تبتلع استدعاءات `@munch` العودية قبل وصولها لقواعدها!
    ( $($tokens:tt)* ) => {{
        let mut schedule: Vec<(&'static str, u64)> = Vec::new();
        cron_tasks!(@munch schedule; $($tokens)*);
        schedule
    }};
    ( @munch $out:ident; ) => {};
    ( @munch $out:ident; once $job:ident; $($rest:tt)* ) => {
        $out.push((stringify!($job), 0));
        cron_tasks!(@munch $out; $($rest)*);
    };
    ( @munch $out:ident; every $secs:expr => $job:ident; $($rest:tt)* ) => {
        $out.push((stringify!($job), $secs));
        cron_tasks!(@munch $out; $($rest)*);
    };
}

fn main() {
    let jobs = cron_tasks! {
        once bootstrap;
        every 60 => heartbeat;
    };
    assert_eq!(jobs, vec![("bootstrap", 0), ("heartbeat", 60)]);
}
