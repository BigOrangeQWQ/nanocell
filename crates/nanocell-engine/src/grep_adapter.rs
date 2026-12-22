use std::collections::BTreeMap;

use crate::pipes::BytePipe;
use crate::registry::{ChildRunContext, ResolvedCommand, run_child_component};

/// Run `rg.wasm` with WASI-aware stdin detection (`NANOCELL_STDIN_READABLE`) and ripgrep
/// error-exit normalization.
///
/// Upstream `ripgrep`'s `grep-cli::is_readable_stdin()` is patched in `build-upstream-toolbox-wasm.mjs`
/// to inspect `NANOCELL_STDIN_READABLE=1` on `wasm32-wasip3`, so ripgrep's own CLI parser decides
/// whether to search stdin or `./` without duplicating any ripgrep flag tables on the host.
#[allow(clippy::too_many_arguments)]
pub async fn run_rg_wrapper(
    rg_pre: &ResolvedCommand,
    ctx: &ChildRunContext,
    args: &[String],
    has_stdin: bool,
    stdin_was_spliced: bool,
    stdin_pipe: BytePipe,
    stdout_pipe: BytePipe,
    stderr_pipe: BytePipe,
    extra_fds: BTreeMap<u32, (BytePipe, bool)>,
) -> i32 {
    let mut full_args = Vec::with_capacity(2 + args.len());
    full_args.push("rg".to_string());
    full_args.push("--no-config".to_string());
    full_args.extend(args.iter().cloned());

    let stdin_readable = stdin_was_spliced || (has_stdin && stdin_pipe.peek_has_data().await);
    let mut rg_ctx = ctx.clone();
    rg_ctx.env.retain(|(k, _)| k != "NANOCELL_STDIN_READABLE");
    if stdin_readable {
        rg_ctx
            .env
            .push(("NANOCELL_STDIN_READABLE".to_string(), "1".to_string()));
    }

    let cap_stderr = BytePipe::new(None);
    let cap_stderr_drain = cap_stderr.clone();
    let drain_handle = tokio::spawn(async move { cap_stderr_drain.drain_all_async().await });
    let raw_code = run_child_component(
        rg_pre,
        &rg_ctx,
        &full_args,
        stdin_pipe,
        stdout_pipe,
        cap_stderr.clone(),
        extra_fds,
    )
    .await;
    cap_stderr.close_write();
    let err_bytes = drain_handle.await.unwrap_or_default();
    if !err_bytes.is_empty() {
        let _ = stderr_pipe.write_all_async(&err_bytes).await;
    }
    if raw_code == 1 && !err_bytes.is_empty() {
        2
    } else {
        raw_code
    }
}
