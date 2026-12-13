//! `limniumd` — the resident daemon (skeleton lands with #25).

fn main() {
    println!("{} {}", env!("CARGO_BIN_NAME"), limnium_core::version());
}
