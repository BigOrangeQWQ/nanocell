use std::io::{self, Write};
use std::path::Path;
use std::process;

#[cfg(target_os = "wasi")]
use nanocell_office::wit_docx::DocxWitComponent;

#[cfg(target_os = "wasi")]
nanocell_office::wit_docx::bindings::export!(DocxWitComponent with_types_in nanocell_office::wit_docx::bindings);

fn main() {
    nanocell_wasi_init_cwd::init_cwd();
    let argv: Vec<String> = std::env::args().collect();
    let invoked = argv
        .first()
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("docx");
    let args = if argv.len() > 1 { &argv[1..] } else { &[] };

    let res = match invoked {
        "docx2txt" => nanocell_office::docx::run_docx2txt(args),
        "doc2txt" => nanocell_office::legacy::run_doc2txt(args),
        _ => nanocell_office::docx::run_docx(args),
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
