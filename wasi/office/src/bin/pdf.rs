use std::io::{self, Write};
use std::path::Path;
use std::process;

#[cfg(target_os = "wasi")]
use nanocell_office::wit_pdf::PdfWitComponent;

#[cfg(target_os = "wasi")]
nanocell_office::wit_pdf::bindings::export!(PdfWitComponent with_types_in nanocell_office::wit_pdf::bindings);

fn main() {
    nanocell_wasi_init_cwd::init_cwd();
    let argv: Vec<String> = std::env::args().collect();
    let invoked = argv
        .first()
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("pdf");
    let args = if argv.len() > 1 { &argv[1..] } else { &[] };

    let res = match invoked {
        "pdftotext" => nanocell_office::pdf::run_pdftotext(args),
        "pdfinfo" => nanocell_office::pdf::run_pdfinfo(args),
        "pdfmerge" => nanocell_office::pdf::run_pdfmerge(args),
        "pdfsplit" => nanocell_office::pdf::run_pdfsplit(args),
        _ => nanocell_office::pdf::run_pdf(args),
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
