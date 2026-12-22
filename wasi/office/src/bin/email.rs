use std::io::{self, Write};
use std::path::Path;
use std::process;

#[cfg(target_os = "wasi")]
use nanocell_office::wit_email::EmailWitComponent;

#[cfg(target_os = "wasi")]
nanocell_office::wit_email::bindings::export!(EmailWitComponent with_types_in nanocell_office::wit_email::bindings);

fn main() {
    nanocell_wasi_init_cwd::init_cwd();
    let argv: Vec<String> = std::env::args().collect();
    let invoked = argv
        .first()
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("email");
    let args = if argv.len() > 1 { &argv[1..] } else { &[] };

    let res = match invoked {
        "msg2md" | "eml2md" => {
            let mut forwarded = vec!["read".to_string()];
            forwarded.extend_from_slice(args);
            nanocell_office::email::run_email(&forwarded)
        }
        _ => nanocell_office::email::run_email(args),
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
