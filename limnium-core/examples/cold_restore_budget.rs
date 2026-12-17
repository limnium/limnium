//! Deterministic cold-vault random-file restore slab-fetch budget
//! (#88): prints one JSON row for `bench/` reports and exits non-zero
//! when the budget or the restore drill fails.

use limnium_core::coldbudget::run;

fn main() {
    match run() {
        Ok(row) => {
            match serde_json::to_string(&row) {
                Ok(json) => println!("{json}"),
                Err(error) => {
                    eprintln!("cold restore budget: serialize row: {error}");
                    std::process::exit(1);
                }
            }
            if !row.passed {
                std::process::exit(1);
            }
        }
        Err(error) => {
            eprintln!("cold restore budget: {error}");
            std::process::exit(1);
        }
    }
}
