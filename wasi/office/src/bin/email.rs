#[cfg(target_os = "wasi")]
use nanocell_office::wit_email::{EmailWitComponent, bindings};
#[cfg(target_os = "wasi")]
bindings::export!(EmailWitComponent with_types_in bindings);

fn main() {
    nanocell_office::util::run_multicall_main("email", |invoked, args| match invoked {
        "msg2md" | "eml2md" => {
            let mut forwarded = vec!["read".to_string()];
            forwarded.extend_from_slice(args);
            nanocell_office::email::run_email(&forwarded)
        }
        _ => nanocell_office::email::run_email(args),
    });
}
