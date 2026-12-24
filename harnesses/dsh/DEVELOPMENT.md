# Developing `@nanocell/dsh-nanocell` with hot reload

DSH already ships both hot-reload paths this plugin needs; nothing in this repository reimplements HMR. The scripts here only keep `dist/` fresh so DSH can pick the new code up without publishing or reinstalling.

## How DSH picks up changes

- **Client** — `@deepseek-ai/dsh-client-hmr` stat-polls every active plugin's `exports["./client"]` artifact (here `dist/client.js`, default every 500 ms). A rebuild publishes a `rebuilt` frame to open pages, which swap that plugin bundle without a page refresh. Session and connection state survive; React state owned by the plugin is reset.
- **Host** — `@deepseek-ai/dsh-hmr` is enabled for every profile. Its default config (`root: []`) only watches profile configuration: any profile recomposition (editing the profile's `cordis.patch.yml`, Plugin Manager operations) replaces plugins whose loaded files changed on disk, including the real target of a `link:` package. Adding the built `dist` directories to `hmr.root` makes DSH watch them directly, so a rebuild reloads the plugin on its own.
- **WASI components** — `dsh-nanocell` listens for DSH's `hmr/change` event (emitted for watched non-module files) and calls `resetSharedNativeEngine()` when a `*.wasm` file changes. The next command re-reads the rebuilt component from `packages/toolbox/wasm`; existing cells and in-flight executions are not disposed.

Both mechanisms only replace modules loaded from real paths outside `node_modules`. Install the plugin in the profile as a link to this checkout so Node resolves it (and its workspace dependencies) to the real workspace paths.

## Where config and sessions live

- **Profile-level**: `$DSH_HOME/profiles/<profile>/cordis.patch.yml` and `package.json`. Provider entries (`llm-pi-ai`), the default model (`agent-default-model`), UI settings and the bundle list live here. `dsh --from-default-profile web` resets a profile to the shipped template, so **your own overrides in this file are lost** and a new template profile will not have your provider or model config.
- **Home-level**: `$DSH_HOME/sessions`, `$DSH_HOME/storages` (workspaces), settings and credentials. Every profile under the same `DSH_HOME` shares these. Setting a different `DSH_HOME` hides all of them.
- **Process-level**: a live session (its running agent, open tool call, sandbox state) belongs to one DSH process. Another process can open the persisted history, but cannot continue that live agent; never resume the same session in two live processes at once.

So there are two supported ways to keep config and sessions while iterating.

## Recommended: iterate in your existing profile (in-place)

Use this when you want the exact same profile, config and live session. No new profile is created.

1. Build the workspace once from the repository root; the profile boots built artifacts.

   ```sh
   pnpm install
   pnpm build
   ```

2. Point that profile at the local package: in the DSH Web UI of the profile open **Plugins → Add plugin** and choose this checkout's `harnesses/dsh` directory (absolute path). This records `"@nanocell/dsh-nanocell": "link:…/harnesses/dsh"` in the profile's `package.json` and replaces `node_modules/@nanocell/dsh-nanocell` with a link to this checkout. The running DSH recomposes the profile and swaps the plugin once: profile config, sessions and conversation history stay as they are, but the Nanocell sandboxes in that DSH process are disposed at that moment. After this step the workspace build (and its workspace-linked dependencies) is what the profile loads, so no reinstall is needed for later code edits.

3. Pick how much should reload automatically:

   - **Client-only hot reload (safe in-place).** Do **not** add an `hmr` row. Start the watchers in step 4 and edit `src/client/*.ts`: rebuilding `dist/client.js` swaps the bundle in the open page without touching the host plugin or its sandboxes. Host changes are compiled to `dist/` too, but DSH only picks them up at the next profile recomposition — e.g. add or remove a comment in the profile's `cordis.patch.yml` — or at the next restart.
   - **Host + client auto reload.** Append the row printed by `node harnesses/dsh/scripts/dev.mjs --print-hmr` to the same profile's `cordis.patch.yml`:

     ```sh
     node harnesses/dsh/scripts/dev.mjs --print-hmr
     ```

     ```yaml
     - id: hmr
       config:
         base: "/Users/…/nanocell"
         root:
           - "harnesses/dsh/dist"
           - "packages/toolbox/wasm"
     ```

     A patch replaces the targeted row's `config` wholesale, so only these fields are restated; the schema defaults (`debounce`, `ignored`) still apply. `root` is resolved against `base`; setting `base` keeps every watched path relative without leading `..` segments, which the default `ignored: ["**/node_modules", "**/.*", …]` would otherwise match. `node harnesses/dsh/scripts/dev.mjs --print-hmr` emits exactly this row, including the `packages/toolbox/wasm` watch root. Once the edit recomposes the profile, every rebuild that changes loaded `dist/*.js` reloads `dsh-nanocell` in this DSH process by itself. That is a full Cordis fiber restart: live sandboxes, mounts, `/tmp` VFS and in-flight commands are disposed while the conversation history and config stay (sandboxes are re-created on demand). Do not rebuild while a long tool call is in flight. A `*.wasm` change under the extra root does not reload the plugin; it emits `hmr/change` and only resets the shared native engine, so sandboxes and `/tmp` survive.

4. Start the watchers from the repository root:

   ```sh
   pnpm --filter @nanocell/dsh-nanocell dev
   ```

   Host TypeScript runs under `tsc --watch`; the browser bundle runs under an esbuild watch that re-runs the bundle purity gate after every rebuild. No publish, reinstall, or DSH restart is needed.

## A second profile that inherits the existing config

Use this when you want a separate DSH process for experiments (a different port, a separate sandbox pool) **without** editing your daily profile and **without** starting from the stock template.

```sh
node harnesses/dsh/scripts/dev-profile.mjs --from web --name web-dev
pnpm --filter @nanocell/dsh-nanocell dev
dsh --profile web-dev --port 3081
```

What `scripts/dev-profile.mjs` does:

- Copies `$DSH_HOME/profiles/web` to `$DSH_HOME/profiles/web-dev`: `cordis.patch.yml` (provider entries, default model, UI settings), `package.json` bundles/dependencies and `node_modules`.
- Sets `@nanocell/dsh-nanocell` in the copy to `link:<checkout>/harnesses/dsh` and replaces the copied `node_modules/@nanocell/dsh-nanocell` with a symlink to this checkout. The workspace dependencies then resolve through pnpm's workspace links.
- Appends the `hmr` row (same row as `dev.mjs --print-hmr`). Pass `--no-hmr` to leave it out for client-only hot reload.
- Only reads the source profile; everything it changes is inside the new profile directory.

Both profiles stay under the same `DSH_HOME`, so sessions, workspaces/storages, settings and credentials are shared: the dev instance's UI shows your existing session history and workspaces. The provider/model config is the snapshot copied from `--from`; if you change it later in the source, remove and recreate the dev profile or copy `cordis.patch.yml` again. Do **not** set a different `DSH_HOME` for the dev instance, and do not launch it with `--from-default-profile web` — that drops the profile config again.

The dev instance is a separate process, so the live session running in the original process is not moved. You can open past sessions from the shared history, but avoid resuming the same session in both processes at the same time.

## Start without an existing DSH profile

The repository includes a minimal DSH profile template. Create it under the current `DSH_HOME`, link this checkout, and add the HMR roots in one command:

```sh
node harnesses/dsh/scripts/dev-profile.mjs --template --name nanocell-dev
pnpm --filter @nanocell/dsh-nanocell dev
dsh --profile nanocell-dev --port 3081
```

The template supplies the DSH base/web bundles and the Nanocell Cordis patch, so no manual plugin or patch configuration is required.

### Iterating on workspace dependencies

`harnesses/runtime` (`@nanocell/harness-runtime`) and `packages/core` are loaded through workspace links too, so rebuilt `dist` files in them are hot-replaceable. Watch them and include their `dist` directories in the `hmr` row with `--extra`:

```sh
node harnesses/dsh/scripts/dev.mjs --extra harnesses/runtime --extra packages/core
node harnesses/dsh/scripts/dev.mjs --print-hmr --extra harnesses/runtime --extra packages/core
node harnesses/dsh/scripts/dev-profile.mjs --from web --name web-dev --extra harnesses/runtime --extra packages/core
```

`--print-hmr` uses the common ancestor as `base` and lists relative `dist` paths in `root`. Each `--extra` package gets its own `tsc --watch`.

### WASI/WASM component hot reload

The hmr row emitted by the dev scripts also watches `packages/toolbox/wasm`. DSH's watcher emits `hmr/change` for a rebuilt `*.wasm` file because it is not a loaded JS module; `dsh-nanocell` listens for that event and calls `resetSharedNativeEngine()`. The next command creates a fresh shared Wasmtime engine and re-reads the component from disk. Existing cells, mounts and `/tmp` stay alive, and commands already in flight finish on the previous engine.

This depends on the `resetSharedNativeEngine` export shipped with the current `@nanocell/core` / `@nanocell/native` build and on the listener in the running plugin. After updating the code to add them, restart DSH once (or let a profile recomposition replace the modules); later wasm rebuilds hot-swap without a restart. An invalid wasm file fails on the next command instead of keeping the previous engine, so fix the build and save it again.

## What does not hot-reload

- **Rust native addon (`@nanocell/native`)** — JS module replacement cannot re-dlopen a loaded `.node` addon. Rebuild with `pnpm --filter @nanocell/native build:native` and restart the DSH host.
- **Dependency or manifest-only changes** — `package.json`, installing, or upgrading packages require a restart or Plugin Manager action; a `package.json`-only edit is not detected as a module change.
- **No failure rollback** — a failed `tsc` run leaves `dist/` untouched and the old host code running. A broken client bundle that was already written to disk removes the old plugin on reload; fix it and let the watcher rebuild, or retry the failed entry from the Plugins page.
- **State** — a host reload is a full Cordis fiber restart: `NanocellService` disposes its sandboxes, mounts, `/tmp` memory VFS, and in-flight executions. The browser side keeps polling the re-registered RPC channel; refresh the page if the panel looks stale. In-place iteration is fine for config and conversation continuity, but expect sandbox state to reset whenever the host plugin reloads.

## Files

- `scripts/dev.mjs` — host `tsc --watch` plus client esbuild watch; `--extra`, `--print-hmr`.
- `scripts/dev-profile.mjs` — clone an existing profile (config + node_modules), link this checkout and add the `hmr` row; `--from`, `--name`, `--extra`, `--no-hmr`.
- `scripts/dev-hmr.mjs` — shared package/dist resolution and `hmr` row rendering.
- `scripts/bundle-client.mjs` — one-shot build used by `pnpm build`, plus `--watch` and the exported `buildClient()` / `watchClient()` used by `dev.mjs`.

Verified against DSH 0.4.0-alpha.1. The host and client HMR behaviour is documented in the installed `@deepseek-ai/dsh-hmr` and `@deepseek-ai/dsh-client-hmr` package READMEs.
