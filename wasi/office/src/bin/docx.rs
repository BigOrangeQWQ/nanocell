#[cfg(target_os = "wasi")]
use nanocell_office::wit_docx::{DocxWitComponent, bindings};
#[cfg(target_os = "wasi")]
bindings::export!(DocxWitComponent with_types_in bindings);

fn main() {
    nanocell_office::util::run_multicall_main("docx", |invoked, args| match invoked {
        "docx2txt" => nanocell_office::docx::run_docx2txt(args),
        "doc2txt" => nanocell_office::legacy::run_doc2txt(args),
        _ => nanocell_office::docx::run_docx(args),
    });
}
