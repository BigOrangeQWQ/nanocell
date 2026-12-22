use std::io::{self, Write};
use std::path::Path;
use std::process;

#[cfg(target_os = "wasi")]
use nanocell_office::wit_image::ImageWitComponent;

#[cfg(target_os = "wasi")]
nanocell_office::wit_image::bindings::export!(ImageWitComponent with_types_in nanocell_office::wit_image::bindings);

fn main() {
    nanocell_wasi_init_cwd::init_cwd();
    let argv: Vec<String> = std::env::args().collect();
    let invoked = argv
        .first()
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("img");
    let args = if argv.len() > 1 { &argv[1..] } else { &[] };

    let res = match invoked {
        "img2pdf" => nanocell_office::img::run_img2pdf(args),
        "qr" | "qrcode" => nanocell_office::img::run_qr(args),
        _ => nanocell_office::img::run_img(args),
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
