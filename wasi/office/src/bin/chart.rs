#[cfg(target_os = "wasi")]
use nanocell_office::wit_chart::{ChartWitComponent, bindings};
#[cfg(target_os = "wasi")]
bindings::export!(ChartWitComponent with_types_in bindings);

fn main() {
    nanocell_office::util::run_multicall_main("chart", |_, args| {
        nanocell_office::chart::run_chart(args)
    });
}
