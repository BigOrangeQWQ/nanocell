use std::io::{self, Write};
use std::path::Path;
use std::process;

#[cfg(target_os = "wasi")]
use nanocell_office::wit_ical::IcalWitComponent;

#[cfg(target_os = "wasi")]
nanocell_office::wit_ical::bindings::export!(IcalWitComponent with_types_in nanocell_office::wit_ical::bindings);

fn main() {
    nanocell_wasi_init_cwd::init_cwd();
    let argv: Vec<String> = std::env::args().collect();
    let invoked = argv
        .first()
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("ical");
    let args = if argv.len() > 1 { &argv[1..] } else { &[] };

    let res = match invoked {
        "vcf" | "vcard" => nanocell_office::ical::run_vcf(args),
        _ => nanocell_office::ical::run_ical(args),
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
