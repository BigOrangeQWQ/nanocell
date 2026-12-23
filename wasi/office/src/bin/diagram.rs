#[cfg(target_os = "wasi")]
use nanocell_office::wit_diagram::{DiagramWitComponent, bindings};
#[cfg(target_os = "wasi")]
bindings::export!(DiagramWitComponent with_types_in bindings);

fn main() {
    nanocell_office::util::run_multicall_main("mmdc", |invoked, args| match invoked {
        "dot" | "neato" | "fdp" | "sfdp" | "twopi" | "circo" => {
            nanocell_office::diagram::run_dot(invoked, args)
        }
        _ => nanocell_office::diagram::run_mmdc(args),
    });
}
