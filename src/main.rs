//! Command line entry point for selector derivation.

use std::process::ExitCode;

use selectors::{hex, selector, SelectorIndex};

fn usage() -> String {
    let program = env!("CARGO_PKG_NAME");
    format!(
        "usage: {program} [--json] [--table] <signature>...\nexample: {program} transfer(address,uint256)"
    )
}

fn main() -> ExitCode {
    let mut json = false;
    let mut table = false;
    let mut signatures: Vec<String> = Vec::new();

    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--json" => json = true,
            "--table" => table = true,
            "-h" | "--help" => {
                println!("{}", usage());
                return ExitCode::SUCCESS;
            }
            other if other.starts_with("--") => {
                eprintln!("unknown flag: {other}");
                eprintln!("{}", usage());
                return ExitCode::from(2);
            }
            other => signatures.push(other.to_string()),
        }
    }

    if signatures.is_empty() {
        eprintln!("{}", usage());
        return ExitCode::from(2);
    }

    if table {
        let mut index = SelectorIndex::new();
        for signature in &signatures {
            if let Err(error) = index.insert(signature) {
                eprintln!("invalid signature '{signature}': {error}");
                return ExitCode::from(1);
            }
        }
        for (signature, bytes) in index.sorted() {
            println!("0x{}  {}", hex(&bytes), signature);
        }
        return ExitCode::SUCCESS;
    }

    if json {
        let mut rows = Vec::with_capacity(signatures.len());
        for signature in &signatures {
            match selector(signature) {
                Ok(bytes) => rows.push(format!(
                    "{{\"signature\":\"{}\",\"selector\":\"0x{}\"}}",
                    signature,
                    hex(&bytes)
                )),
                Err(error) => {
                    eprintln!("invalid signature '{signature}': {error}");
                    return ExitCode::from(1);
                }
            }
        }
        println!("[{}]", rows.join(","));
        return ExitCode::SUCCESS;
    }

    for signature in &signatures {
        match selector(signature) {
            Ok(bytes) => println!("0x{}  {}", hex(&bytes), signature),
            Err(error) => {
                eprintln!("invalid signature '{signature}': {error}");
                return ExitCode::from(1);
            }
        }
    }
    ExitCode::SUCCESS
}
