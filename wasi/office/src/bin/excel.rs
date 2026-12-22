use std::io::{self, Write};
use std::path::Path;
use std::process;

#[cfg(target_os = "wasi")]
use nanocell_office::wit_excel::ExcelWitComponent;

#[cfg(target_os = "wasi")]
nanocell_office::wit_excel::bindings::export!(ExcelWitComponent with_types_in nanocell_office::wit_excel::bindings);

fn main() {
    nanocell_wasi_init_cwd::init_cwd();
    let argv: Vec<String> = std::env::args().collect();
    let invoked = argv
        .first()
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("xlsx");
    let args = if argv.len() > 1 { &argv[1..] } else { &[] };

    let res = match invoked {
        "xlsx2csv" | "xls2csv" => nanocell_office::excel::run_xlsx2csv(args),
        _ => nanocell_office::excel::run_xlsx(args),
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
