use std::io::{self, Write};
use std::path::Path;
use std::process;

#[cfg(target_os = "wasi")]
use nanocell_office::wit_office::OfficeWitComponent;

#[cfg(target_os = "wasi")]
nanocell_office::wit_office::bindings::export!(OfficeWitComponent with_types_in nanocell_office::wit_office::bindings);

fn main() {
    nanocell_wasi_init_cwd::init_cwd();
    let argv: Vec<String> = std::env::args().collect();
    let invoked = argv
        .first()
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("office");
    let args = if argv.len() > 1 { &argv[1..] } else { &[] };

    let res = match invoked {
        "office2md" => nanocell_office::office::run_office2md(args),
        _ => nanocell_office::office::run_office(args),
    };

    match res {
        Ok(0) => {}
        Ok(code) => process::exit(code),
        Err(err) => {
            let _ = writeln!(io::stderr(), "{err}");
            process::exit(1);
        }
    }
}
