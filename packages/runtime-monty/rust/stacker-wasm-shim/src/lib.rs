/// Minimal WASI 0.3 (`wasm32-wasip3`) shim for `stacker`.
///
/// Upstream `psm` links a pre-assembled `wasm32.o` that assumes a single
/// non-cooperative `__stack_pointer` global, which is incompatible with
/// `wasm32-wasip3`'s `--cooperative-threading`. Monty enforces explicit Python
/// recursion limits (`max_recursion_depth`) and runs with a generous Wasm stack,
/// so executing closures directly on the current stack is safe and zero-overhead.

#[inline(always)]
pub fn maybe_grow<R, F: FnOnce() -> R>(_red_zone: usize, _stack_size: usize, callback: F) -> R {
    callback()
}

#[inline(always)]
pub fn grow<R, F: FnOnce() -> R>(_stack_size: usize, callback: F) -> R {
    callback()
}

#[inline(always)]
pub fn remaining_stack() -> Option<usize> {
    None
}
