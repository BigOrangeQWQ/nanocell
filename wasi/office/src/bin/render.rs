#[cfg(target_os = "wasi")]
use nanocell_office::wit_render::{RenderWitComponent, bindings};
#[cfg(target_os = "wasi")]
bindings::export!(RenderWitComponent with_types_in bindings);

fn main() {
    nanocell_office::util::run_multicall_main("pdftoppm", |invoked, args| match invoked {
        "rsvg-convert" => nanocell_office::render::run_rsvg_convert(args),
        "resvg" => nanocell_office::render::run_resvg(args),
        _ => nanocell_office::render::run_pdftoppm(args),
    });
}
