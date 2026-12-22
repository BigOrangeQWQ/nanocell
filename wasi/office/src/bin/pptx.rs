use std::io::{self, Write};
use std::path::Path;
use std::process;

#[cfg(target_os = "wasi")]
use nanocell_office::wit_pptx::PptxWitComponent;

#[cfg(target_os = "wasi")]
nanocell_office::wit_pptx::bindings::export!(PptxWitComponent with_types_in nanocell_office::wit_pptx::bindings);

fn main() {
    nanocell_wasi_init_cwd::init_cwd();
    let argv: Vec<String> = std::env::args().collect();
    let invoked = argv
        .first()
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("pptx");
    let args = if argv.len() > 1 { &argv[1..] } else { &[] };

    let res = match invoked {
        "pptx2txt" => nanocell_office::pptx::run_pptx2txt(args),
        "ppt2txt" => nanocell_office::legacy::run_ppt2txt(args),
        _ => nanocell_office::pptx::run_pptx(args),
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
