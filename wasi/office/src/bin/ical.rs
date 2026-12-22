#[cfg(target_os = "wasi")]
use nanocell_office::wit_ical::{IcalWitComponent, bindings};
#[cfg(target_os = "wasi")]
bindings::export!(IcalWitComponent with_types_in bindings);

fn main() {
    nanocell_office::util::run_multicall_main("ical", |invoked, args| match invoked {
        "vcf" | "vcard" => nanocell_office::ical::run_vcf(args),
        _ => nanocell_office::ical::run_ical(args),
    });
}
