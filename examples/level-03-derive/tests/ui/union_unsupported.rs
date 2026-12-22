use level_03_derive::TypeName;

#[derive(TypeName)]
union RawBits {
    as_u32: u32,
    as_f32: f32,
}

fn main() {}
