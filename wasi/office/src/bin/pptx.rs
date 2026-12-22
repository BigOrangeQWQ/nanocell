#[cfg(target_os = "wasi")]
use nanocell_office::wit_pptx::{PptxWitComponent, bindings};
#[cfg(target_os = "wasi")]
bindings::export!(PptxWitComponent with_types_in bindings);

fn main() {
    nanocell_office::util::run_multicall_main("pptx", |invoked, args| match invoked {
        "pptx2txt" => nanocell_office::pptx::run_pptx2txt(args),
        "ppt2txt" => nanocell_office::legacy::run_ppt2txt(args),
        _ => nanocell_office::pptx::run_pptx(args),
    });
}
