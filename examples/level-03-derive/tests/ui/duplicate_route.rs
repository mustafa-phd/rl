use level_03_derive::route_table;

fn ok() -> &'static str {
    "ok"
}

fn other() -> &'static str {
    "other"
}

fn main() {
    let _router = route_table! {
        GET "/health" => ok;
        GET "/health" => other;
    };
}
