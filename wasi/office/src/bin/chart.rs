use std::io::{self, Write};
use std::process;

#[cfg(target_os = "wasi")]
use nanocell_office::wit_chart::ChartWitComponent;

#[cfg(target_os = "wasi")]
nanocell_office::wit_chart::bindings::export!(ChartWitComponent with_types_in nanocell_office::wit_chart::bindings);

fn main() {
    nanocell_wasi_init_cwd::init_cwd();
    let argv: Vec<String> = std::env::args().collect();
    let args = if argv.len() > 1 { &argv[1..] } else { &[] };

    match nanocell_office::chart::run_chart(args) {
        Ok(0) => {}
        Ok(code) => process::exit(code),
        Err(err) => {
            let _ = writeln!(io::stderr(), "{err}");
            process::exit(1);
        }
    }
}
