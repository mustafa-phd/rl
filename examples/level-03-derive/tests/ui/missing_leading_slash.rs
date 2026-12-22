use level_03_derive::route_table;

fn ok() -> &'static str {
    "ok"
}

fn main() {
    let _router = route_table! {
        GET "health" => ok;
    };
}
