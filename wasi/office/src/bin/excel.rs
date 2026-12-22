#[cfg(target_os = "wasi")]
use nanocell_office::wit_excel::{ExcelWitComponent, bindings};
#[cfg(target_os = "wasi")]
bindings::export!(ExcelWitComponent with_types_in bindings);

fn main() {
    nanocell_office::util::run_multicall_main("xlsx", |invoked, args| match invoked {
        "xlsx2csv" | "xls2csv" => nanocell_office::excel::run_xlsx2csv(args),
        _ => nanocell_office::excel::run_xlsx(args),
    });
}
