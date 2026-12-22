#[cfg(target_os = "wasi")]
use nanocell_office::wit_pdf::{PdfWitComponent, bindings};
#[cfg(target_os = "wasi")]
bindings::export!(PdfWitComponent with_types_in bindings);

fn main() {
    nanocell_office::util::run_multicall_main("pdf", |invoked, args| match invoked {
        "pdftotext" => nanocell_office::pdf::run_pdftotext(args),
        "pdfinfo" => nanocell_office::pdf::run_pdfinfo(args),
        "pdfmerge" => nanocell_office::pdf::run_pdfmerge(args),
        "pdfsplit" => nanocell_office::pdf::run_pdfsplit(args),
        _ => nanocell_office::pdf::run_pdf(args),
    });
}
