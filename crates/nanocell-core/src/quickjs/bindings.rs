use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nanocell_vfs::{FileType, VfsError};
use rquickjs::function::{Opt, Rest, This};
use rquickjs::{Array, BigInt, Ctx, Error as QjsError, Function, Object, Value};

use crate::in_process::{InProcessVfsOps, ScriptOutputCapture, resolve_vfs_path};

use super::{MAX_ACTIVE_TIMERS, PROCESS_EXIT_SENTINEL};
use super::helpers::{
    extract_bytes_arg, make_uint8_array, push_capture, throw_type_error, throw_vfs_error,
    vfs_stat_to_js_object,
};

pub(super) struct ActiveTimer<'js> {
    pub(super) fire_at: Instant,
    pub(super) interval: Option<Duration>,
    pub(super) callback: Function<'js>,
    pub(super) args: Vec<Value<'js>>,
    pub(super) refed: bool,
}

/// O(log T) timer table ordered by `(fire_at, id)` with O(1) `refed_count` and next-wakeup lookup,
/// eliminating O(T^2) per-tick linear scans across active JS timers.
#[derive(Default)]
pub(super) struct TimerTable<'js> {
    entries: HashMap<u32, ActiveTimer<'js>>,
    schedule: BTreeSet<(Instant, u32)>,
    refed_count: usize,
}

impl<'js> TimerTable<'js> {
    #[inline]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub(super) fn has_refed(&self) -> bool {
        self.refed_count > 0
    }

    #[inline]
    pub(super) fn next_fire_at(&self) -> Option<Instant> {
        self.schedule.first().map(|&(t, _)| t)
    }

    pub(super) fn insert(&mut self, id: u32, timer: ActiveTimer<'js>) {
        if let Some(old) = self.entries.remove(&id) {
            self.schedule.remove(&(old.fire_at, id));
            if old.refed {
                self.refed_count = self.refed_count.saturating_sub(1);
            }
        }
        if timer.refed {
            self.refed_count += 1;
        }
        self.schedule.insert((timer.fire_at, id));
        self.entries.insert(id, timer);
    }

    pub(super) fn remove(&mut self, id: u32) -> Option<ActiveTimer<'js>> {
        let old = self.entries.remove(&id)?;
        self.schedule.remove(&(old.fire_at, id));
        if old.refed {
            self.refed_count = self.refed_count.saturating_sub(1);
        }
        Some(old)
    }

    pub(super) fn set_refed(&mut self, id: u32, refed: bool) {
        if let Some(t) = self.entries.get_mut(&id)
            && t.refed != refed
        {
            t.refed = refed;
            if refed {
                self.refed_count += 1;
            } else {
                self.refed_count = self.refed_count.saturating_sub(1);
            }
        }
    }

    #[inline]
    pub(super) fn is_refed(&self, id: u32) -> bool {
        self.entries.get(&id).is_some_and(|t| t.refed)
    }

    /// Pop all timer IDs scheduled at or before `now` (in fire-time order) in O(k log T).
    pub(super) fn collect_due_ids(&self, now: Instant) -> Vec<u32> {
        let mut due = Vec::new();
        for &(fire_at, id) in &self.schedule {
            if fire_at > now {
                break;
            }
            due.push(id);
        }
        due
    }

    /// Trigger a due timer by ID: reschedules intervals or removes one-shot timers in O(log T).
    pub(super) fn trigger_timer(&mut self, id: u32) -> Option<(Function<'js>, Vec<Value<'js>>)> {
        if let Some(entry) = self.entries.get_mut(&id) {
            if let Some(interval) = entry.interval {
                let old_at = entry.fire_at;
                let new_at = Instant::now() + interval;
                entry.fire_at = new_at;
                self.schedule.remove(&(old_at, id));
                self.schedule.insert((new_at, id));
                return Some((entry.callback.clone(), entry.args.clone()));
            }
        }
        self.remove(id).map(|e| (e.callback, e.args))
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.schedule.clear();
        self.refed_count = 0;
    }
}

fn extract_timer_id<'js>(val: &Value<'js>) -> Option<u32> {
    if let Some(i) = val.as_int() {
        return u32::try_from(i).ok();
    }
    if let Some(f) = val.as_float()
        && f.is_finite()
        && f >= 0.0
    {
        return Some(f as u32);
    }
    if let Some(obj) = val.as_object()
        && let Ok(id) = obj.get::<_, u32>("_id")
    {
        return Some(id);
    }
    None
}

fn make_timer_handle<'js>(
    ctx: &Ctx<'js>,
    id: u32,
    timers: &Rc<RefCell<TimerTable<'js>>>,
) -> rquickjs::Result<Object<'js>> {
    let handle = Object::new(ctx.clone())?;
    let _ = handle.set("_id", id);

    {
        let timers_c = Rc::clone(timers);
        if let Ok(f) = Function::new(ctx.clone(), move |this: This<Object<'js>>| -> Object<'js> {
            timers_c.borrow_mut().set_refed(id, true);
            this.0
        }) {
            let _ = handle.set("ref", f);
        }
    }
    {
        let timers_c = Rc::clone(timers);
        if let Ok(f) = Function::new(ctx.clone(), move |this: This<Object<'js>>| -> Object<'js> {
            timers_c.borrow_mut().set_refed(id, false);
            this.0
        }) {
            let _ = handle.set("unref", f);
        }
    }
    {
        let timers_c = Rc::clone(timers);
        if let Ok(f) = Function::new(ctx.clone(), move || -> bool {
            timers_c.borrow().is_refed(id)
        }) {
            let _ = handle.set("hasRef", f);
        }
    }
    if let Ok(f) = Function::new(ctx.clone(), move || -> u32 { id }) {
        let _ = handle.set("valueOf", f.clone());
        if let Ok(sym) = ctx
            .globals()
            .get::<_, Object<'js>>("Symbol")
            .and_then(|s| s.get::<_, Value<'js>>("toPrimitive"))
        {
            let _ = handle.set(sym, f);
        }
    }
    Ok(handle)
}

#[allow(clippy::too_many_arguments)]
fn schedule_timer<'js>(
    ctx: &Ctx<'js>,
    timers: &Rc<RefCell<TimerTable<'js>>>,
    id_gen: &Rc<RefCell<u32>>,
    cb: Value<'js>,
    delay_ms: u64,
    is_interval: bool,
    args: Vec<Value<'js>>,
    fn_name: &str,
) -> rquickjs::Result<Object<'js>> {
    let func = cb
        .into_function()
        .ok_or_else(|| throw_type_error(ctx, &format!("{fn_name} callback must be a function")))?;
    if timers.borrow().len() >= MAX_ACTIVE_TIMERS {
        return Err(throw_type_error(ctx, "Too many active timers"));
    }
    let id = {
        let mut g = id_gen.borrow_mut();
        let cur = *g;
        *g = g.wrapping_add(1).max(1);
        cur
    };
    let delay = Duration::from_millis(delay_ms);
    timers.borrow_mut().insert(
        id,
        ActiveTimer {
            fire_at: Instant::now() + delay,
            interval: is_interval.then_some(delay),
            callback: func,
            args,
            refed: true,
        },
    );
    make_timer_handle(ctx, id, timers)
}

fn parse_timer_delay_ms(delay_opt: Option<Value<'_>>, min_ms: u64) -> u64 {
    delay_opt
        .and_then(|v| v.as_number())
        .filter(|n| n.is_finite() && *n >= min_ms as f64)
        .map(|n| n.min(2_147_483_647.0) as u64)
        .unwrap_or(min_ms)
}

pub(super) fn bind_timers<'js>(
    ctx: &Ctx<'js>,
    globals: &Object<'js>,
    timers: &Rc<RefCell<TimerTable<'js>>>,
    next_timer_id: &Rc<RefCell<u32>>,
) {
    // `setTimeout(cb, delay?, ...args)` & `setInterval(cb, delay?, ...args)`
    for (name, min_ms, is_interval) in [("setTimeout", 0u64, false), ("setInterval", 1u64, true)] {
        let timers_c = Rc::clone(timers);
        let id_gen = Rc::clone(next_timer_id);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>,
                  cb: Value<'js>,
                  delay_opt: Opt<Value<'js>>,
                  rest: Rest<Value<'js>>|
                  -> rquickjs::Result<Object<'js>> {
                let delay_ms = parse_timer_delay_ms(delay_opt.0, min_ms);
                schedule_timer(&ctx, &timers_c, &id_gen, cb, delay_ms, is_interval, rest.0, name)
            },
        ) {
            let _ = globals.set(name, f);
        }
    }

    // `setImmediate(cb, ...args)`
    {
        let timers_c = Rc::clone(timers);
        let id_gen = Rc::clone(next_timer_id);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>,
                  cb: Value<'js>,
                  rest: Rest<Value<'js>>|
                  -> rquickjs::Result<Object<'js>> {
                schedule_timer(&ctx, &timers_c, &id_gen, cb, 0, false, rest.0, "setImmediate")
            },
        ) {
            let _ = globals.set("setImmediate", f);
        }
    }

    // `clearTimeout` / `clearInterval` / `clearImmediate`
    for clear_name in ["clearTimeout", "clearInterval", "clearImmediate"] {
        let timers_c = Rc::clone(timers);
        if let Ok(f) = Function::new(ctx.clone(), move |id_val: Opt<Value<'js>>| {
            if let Some(v) = id_val.0
                && let Some(id) = extract_timer_id(&v)
            {
                timers_c.borrow_mut().remove(id);
            }
        }) {
            let _ = globals.set(clear_name, f);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn bind_process<'js>(
    ctx: &Ctx<'js>,
    globals: &Object<'js>,
    vfs: &Arc<dyn InProcessVfsOps>,
    cwd: &Arc<Mutex<String>>,
    env_val: Value<'js>,
    argv: &[String],
    stdin_text: &str,
    stdout_cap: &Arc<Mutex<ScriptOutputCapture>>,
    stderr_cap: &Arc<Mutex<ScriptOutputCapture>>,
    max_bytes_arg: usize,
    process_exit_code: &Rc<RefCell<Option<i32>>>,
    start_instant: Instant,
) -> rquickjs::Result<Object<'js>> {
    let proc_obj = Object::new(ctx.clone())?;
    let _ = proc_obj.set("env", env_val);

    let mut node_argv = Vec::with_capacity(argv.len() + 1);
    node_argv.push("/usr/bin/node".to_string());
    node_argv.extend(argv.iter().cloned());
    if let Ok(argv_val) =
        ctx.json_parse(serde_json::to_string(&node_argv).unwrap_or_else(|_| "[]".into()))
    {
        let _ = proc_obj.set("argv", argv_val);
    }
    let _ = proc_obj.set("argv0", "node");
    if let Ok(empty_arr) = ctx.json_parse("[]") {
        let _ = proc_obj.set("execArgv", empty_arr);
    }
    let _ = proc_obj.set("execPath", "/usr/bin/node");
    let _ = proc_obj.set("platform", "linux");
    let _ = proc_obj.set("arch", "x64");
    let _ = proc_obj.set("version", "v22.0.0");
    if let Ok(versions) =
        ctx.json_parse(r#"{"node":"22.0.0","quickjs":"ng","nanocell":"1.0.0"}"#)
    {
        let _ = proc_obj.set("versions", versions);
    }
    let _ = proc_obj.set("pid", 1);
    let _ = proc_obj.set("ppid", 0);
    let _ = proc_obj.set("exitCode", 0);

    // `process.cwd()`
    {
        let cwd_c = Arc::clone(cwd);
        if let Ok(f) = Function::new(ctx.clone(), move || -> String {
            cwd_c
                .lock()
                .map(|g| g.clone())
                .unwrap_or_else(|_| "/".to_string())
        }) {
            let _ = proc_obj.set("cwd", f);
        }
    }

    // `process.chdir(dir)`
    {
        let vfs_c = Arc::clone(vfs);
        let cwd_c = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, target: String| -> rquickjs::Result<()> {
                let cur = cwd_c
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_else(|_| "/".to_string());
                let full = resolve_vfs_path(&cur, &target).map_err(|e| throw_vfs_error(&ctx, e))?;
                let st = vfs_c.stat(&full).map_err(|e| throw_vfs_error(&ctx, e))?;
                if st.file_type != FileType::Dir {
                    return Err(throw_vfs_error(
                        &ctx,
                        VfsError::new(nanocell_vfs::VfsErrorCode::Enotdir, "not a directory")
                            .with_path(&full),
                    ));
                }
                if let Ok(mut g) = cwd_c.lock() {
                    *g = full.clone();
                }
                let _ = ctx.globals().set("cwd", full.as_str());
                Ok(())
            },
        ) {
            let _ = proc_obj.set("chdir", f);
        }
    }

    // `process.exit(code?)`
    {
        let exit_ref = Rc::clone(process_exit_code);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, code_opt: Opt<i32>| -> rquickjs::Result<()> {
                let code = code_opt.0.unwrap_or(0);
                *exit_ref.borrow_mut() = Some(code);
                if let Ok(ctor) = ctx.globals().get::<_, Function<'js>>("Error")
                    && let Ok(err_obj) = ctor.call::<_, Value<'js>>((PROCESS_EXIT_SENTINEL,))
                {
                    return Err(ctx.throw(err_obj));
                }
                Err(QjsError::Unknown)
            },
        ) {
            let _ = proc_obj.set("exit", f);
        }
    }

    // `process.stdout` / `process.stderr`
    for (stream_name, cap_arc) in [
        ("stdout", Arc::clone(stdout_cap)),
        ("stderr", Arc::clone(stderr_cap)),
    ] {
        let stream_obj = Object::new(ctx.clone())?;
        let _ = stream_obj.set("isTTY", false);
        if let Ok(w) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, chunk: Value<'js>| -> rquickjs::Result<bool> {
                let bytes = extract_bytes_arg(&chunk, max_bytes_arg)
                    .map_err(|m| throw_type_error(&ctx, &m))?;
                push_capture(&cap_arc, &bytes);
                Ok(true)
            },
        ) {
            let _ = stream_obj.set("write", w);
        }
        let _ = proc_obj.set(stream_name, stream_obj);
    }

    // `process.stdin`
    {
        let stdin_obj = Object::new(ctx.clone())?;
        let _ = stdin_obj.set("isTTY", false);
        let remaining = Rc::new(RefCell::new(Some(stdin_text.to_string())));
        if let Ok(read_fn) = Function::new(ctx.clone(), move || -> Option<String> {
            remaining.borrow_mut().take()
        }) {
            let _ = stdin_obj.set("read", read_fn);
        }
        let _ = proc_obj.set("stdin", stdin_obj);
    }

    // `process.uptime()`
    {
        if let Ok(f) = Function::new(ctx.clone(), move || -> f64 {
            start_instant.elapsed().as_secs_f64()
        }) {
            let _ = proc_obj.set("uptime", f);
        }
    }

    // `process.hrtime` + `process.hrtime.bigint`
    {
        if let Ok(hr) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, prev: Opt<Value<'js>>| -> rquickjs::Result<Value<'js>> {
                let elapsed = start_instant.elapsed();
                let mut secs = elapsed.as_secs() as i64;
                let mut nanos = elapsed.subsec_nanos() as i64;
                if let Some(p) = prev.0
                    && let Some(arr) = p.as_array()
                    && arr.len() >= 2
                {
                    let ps: i64 = arr.get(0).unwrap_or(0);
                    let pn: i64 = arr.get(1).unwrap_or(0);
                    secs -= ps;
                    nanos -= pn;
                    if nanos < 0 {
                        secs -= 1;
                        nanos += 1_000_000_000;
                    }
                }
                let out = Array::new(ctx.clone())?;
                out.set(0, secs)?;
                out.set(1, nanos)?;
                Ok(out.into_value())
            },
        ) {
            if let Ok(bi) = Function::new(ctx.clone(), move |ctx: Ctx<'js>| -> rquickjs::Result<Value<'js>> {
                let ns = start_instant.elapsed().as_nanos();
                if let Ok(ns_u64) = u64::try_from(ns) {
                    Ok(BigInt::from_u64(ctx, ns_u64)?.into_value())
                } else {
                    ctx.eval::<Value<'js>, _>(format!("{ns}n"))
                }
            }) {
                let _ = hr.set("bigint", bi);
            }
            let _ = proc_obj.set("hrtime", hr);
        }
    }

    // `process.nextTick(fn, ...args)`
    if let Ok(next_tick) = ctx.eval::<Value<'js>, _>(
        "(function nextTick(fn, ...args) { if (typeof fn !== 'function') throw new TypeError('Callback must be a function'); Promise.resolve().then(() => fn(...args)); })",
    ) {
        let _ = proc_obj.set("nextTick", next_tick);
    }

    let _ = globals.set("process", proc_obj.clone());
    Ok(proc_obj)
}

pub(super) fn bind_fs_methods<'js>(
    ctx: &Ctx<'js>,
    fs_obj: &Object<'js>,
    vfs: &Arc<dyn InProcessVfsOps>,
    cwd: &Arc<Mutex<String>>,
    max_bytes_arg: usize,
) {
    let cur_cwd = |cwd: &Arc<Mutex<String>>| -> String {
        cwd.lock().map(|g| g.clone()).unwrap_or_else(|_| "/".to_string())
    };
    {
        let vfs = Arc::clone(vfs);
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String| -> rquickjs::Result<String> {
                let full = resolve_vfs_path(&cur_cwd(&cwd), &p)
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
                vfs.read_text_file(&full).map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("readFile", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String| -> rquickjs::Result<Value<'js>> {
                let full = resolve_vfs_path(&cur_cwd(&cwd), &p)
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
                let bytes = vfs.read_file(&full).map_err(|e| throw_vfs_error(&ctx, e))?;
                make_uint8_array(&ctx, bytes)
            },
        ) {
            let _ = fs_obj.set("readBytes", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String, data: Value<'js>| -> rquickjs::Result<()> {
                let full = resolve_vfs_path(&cur_cwd(&cwd), &p)
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
                let bytes = extract_bytes_arg(&data, max_bytes_arg)
                    .map_err(|m| throw_type_error(&ctx, &m))?;
                vfs.write_file(&full, &bytes)
                    .map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("writeFile", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String, data: Value<'js>| -> rquickjs::Result<()> {
                let full = resolve_vfs_path(&cur_cwd(&cwd), &p)
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
                let bytes = extract_bytes_arg(&data, max_bytes_arg)
                    .map_err(|m| throw_type_error(&ctx, &m))?;
                vfs.append_file(&full, &bytes)
                    .map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("appendFile", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String| -> rquickjs::Result<bool> {
                let full = resolve_vfs_path(&cur_cwd(&cwd), &p)
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
                vfs.exists(&full).map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("exists", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String| -> rquickjs::Result<Value<'js>> {
                let full = resolve_vfs_path(&cur_cwd(&cwd), &p)
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
                let st = vfs.stat(&full).map_err(|e| throw_vfs_error(&ctx, e))?;
                vfs_stat_to_js_object(&ctx, &st)
            },
        ) {
            let _ = fs_obj.set("stat", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String| -> rquickjs::Result<Value<'js>> {
                let full = resolve_vfs_path(&cur_cwd(&cwd), &p)
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
                let st = vfs.lstat(&full).map_err(|e| throw_vfs_error(&ctx, e))?;
                vfs_stat_to_js_object(&ctx, &st)
            },
        ) {
            let _ = fs_obj.set("lstat", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: Opt<String>| -> rquickjs::Result<Value<'js>> {
                let full = resolve_vfs_path(&cur_cwd(&cwd), p.0.as_deref().unwrap_or("."))
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
                let entries = vfs.readdir(&full).map_err(|e| throw_vfs_error(&ctx, e))?;
                let arr = Array::new(ctx.clone())?;
                for (i, entry) in entries.into_iter().enumerate() {
                    arr.set(i, entry.name)?;
                }
                Ok(arr.into_value())
            },
        ) {
            let _ = fs_obj.set("readdir", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: Opt<String>| -> rquickjs::Result<Value<'js>> {
                let full = resolve_vfs_path(&cur_cwd(&cwd), p.0.as_deref().unwrap_or("."))
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
                let entries = vfs.readdir(&full).map_err(|e| throw_vfs_error(&ctx, e))?;
                let arr = Array::new(ctx.clone())?;
                for (i, e) in entries.into_iter().enumerate() {
                    let t = match e.file_type {
                        FileType::File => "file",
                        FileType::Dir => "dir",
                        FileType::Symlink => "symlink",
                    };
                    let item = Object::new(ctx.clone())?;
                    item.set("name", e.name)?;
                    item.set("type", t)?;
                    item.set("ino", e.ino)?;
                    arr.set(i, item)?;
                }
                Ok(arr.into_value())
            },
        ) {
            let _ = fs_obj.set("readdirEntries", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String, opts: Opt<Object<'js>>| -> rquickjs::Result<()> {
                let full = resolve_vfs_path(&cur_cwd(&cwd), &p)
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
                let recursive = opts
                    .0
                    .and_then(|o| o.get::<_, Option<bool>>("recursive").ok().flatten())
                    .unwrap_or(false);
                vfs.mkdir(&full, recursive)
                    .map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("mkdir", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String, opts: Opt<Object<'js>>| -> rquickjs::Result<()> {
                let full = resolve_vfs_path(&cur_cwd(&cwd), &p)
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
                let (recursive, force) = match opts.0 {
                    Some(o) => (
                        o.get::<_, Option<bool>>("recursive").ok().flatten().unwrap_or(false),
                        o.get::<_, Option<bool>>("force").ok().flatten().unwrap_or(false),
                    ),
                    None => (false, false),
                };
                vfs.rm(&full, recursive, force)
                    .map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("rm", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, from: String, to: String| -> rquickjs::Result<()> {
                let cur = cur_cwd(&cwd);
                let f1 = resolve_vfs_path(&cur, &from).map_err(|e| throw_vfs_error(&ctx, e))?;
                let f2 = resolve_vfs_path(&cur, &to).map_err(|e| throw_vfs_error(&ctx, e))?;
                vfs.rename(&f1, &f2).map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("rename", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, target: String, link_path: String| -> rquickjs::Result<()> {
                let lp = resolve_vfs_path(&cur_cwd(&cwd), &link_path)
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
                vfs.symlink(&target, &lp)
                    .map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("symlink", f);
        }
    }
    {
        let vfs = Arc::clone(vfs);
        let cwd = Arc::clone(cwd);
        if let Ok(f) = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, p: String| -> rquickjs::Result<String> {
                let full = resolve_vfs_path(&cur_cwd(&cwd), &p)
                    .map_err(|e| throw_vfs_error(&ctx, e))?;
                vfs.readlink(&full).map_err(|e| throw_vfs_error(&ctx, e))
            },
        ) {
            let _ = fs_obj.set("readlink", f);
        }
    }
}
