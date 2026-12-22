#[cfg(target_os = "wasi")]
use nanocell_office::wit_image::{ImageWitComponent, bindings};
#[cfg(target_os = "wasi")]
bindings::export!(ImageWitComponent with_types_in bindings);

fn main() {
    nanocell_office::util::run_multicall_main("img", |invoked, args| match invoked {
        "img2pdf" => nanocell_office::img::run_img2pdf(args),
        "qr" | "qrcode" => nanocell_office::img::run_qr(args),
        _ => nanocell_office::img::run_img(args),
    });
}
