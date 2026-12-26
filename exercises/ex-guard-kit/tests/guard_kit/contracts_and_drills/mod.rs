//! اختبارات عقود التدريب (`DrillContract`) ومنفّذ `DrillSuite` وتدقيق الختم والذاكرة المخبّأة.

mod declarative_builders_and_views;
mod fail_closed_and_streaming;
mod manual_secret_traits;
mod runner_and_lint_guards;
mod sealing_and_part1;
mod workspace_and_single_pass;

pub fn run() {
    runner_and_lint_guards::run();
    sealing_and_part1::run();
    workspace_and_single_pass::run();
    fail_closed_and_streaming::run();
    manual_secret_traits::run();
    declarative_builders_and_views::run();
}
