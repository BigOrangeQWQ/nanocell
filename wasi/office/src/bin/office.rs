#[cfg(target_os = "wasi")]
use nanocell_office::wit_office::{OfficeWitComponent, bindings};
#[cfg(target_os = "wasi")]
bindings::export!(OfficeWitComponent with_types_in bindings);

fn main() {
    nanocell_office::util::run_multicall_main("office", |invoked, args| match invoked {
        "office2md" => nanocell_office::office::run_office2md(args),
        _ => nanocell_office::office::run_office(args),
    });
}
