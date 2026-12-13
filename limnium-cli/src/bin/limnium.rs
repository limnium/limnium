//! `limnium` — the CLI client of `limniumd`.

fn main() {
    println!("{} {}", env!("CARGO_BIN_NAME"), limnium_core::version());
}
