mod py_http;

use std::borrow::Cow;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use monty::{MontyRun, RunProgress};
use monty_types::{
    CompileOptions, ExcType, ExtFunctionResult, FileMode, ModuleRead, MontyException,
    MontyFileHandle, MontyObject, NameLookupResult, OsFunctionCall, PrintWriter,
    PrintWriterCallback, ResourceLimits, ResourceTracker, dir_stat, file_stat, find_module_file,
    normalize_virtual_path,
    scan::{EntryInfo, Listing, ScanReply, ScanSource, collect_scan},
    symlink_stat,
};

struct StdioPrintWriter {
    stdout: io::Stdout,
    stderr: io::Stderr,
}

impl StdioPrintWriter {
    fn new() -> Self {
        Self {
            stdout: io::stdout(),
            stderr: io::stderr(),
        }
    }

    fn flush_all(&mut self) {
        let _ = self.stdout.flush();
        let _ = self.stderr.flush();
    }
}

impl PrintWriterCallback for StdioPrintWriter {
    fn stdout_write(&mut self, output: Cow<'_, str>) -> Result<(), MontyException> {
        let _ = self.stdout.write_all(output.as_bytes());
        Ok(())
    }

    fn stdout_push(&mut self, end: char) -> Result<(), MontyException> {
        let mut buf = [0u8; 4];
        let s = end.encode_utf8(&mut buf);
        let _ = self.stdout.write_all(s.as_bytes());
        if end == '\n' {
            let _ = self.stdout.flush();
        }
        Ok(())
    }

    fn stderr_write(&mut self, output: Cow<'_, str>) -> Result<(), MontyException> {
        let _ = self.stderr.write_all(output.as_bytes());
        Ok(())
    }

    fn stderr_push(&mut self, end: char) -> Result<(), MontyException> {
        let mut buf = [0u8; 4];
        let s = end.encode_utf8(&mut buf);
        let _ = self.stderr.write_all(s.as_bytes());
        if end == '\n' {
            let _ = self.stderr.flush();
        }
        Ok(())
    }

    fn poll_flush(&mut self) -> Result<(), MontyException> {
        self.flush_all();
        Ok(())
    }
}

fn io_err_to_exc(err: &io::Error, path: &str) -> MontyException {
    let exc_type = match err.kind() {
        io::ErrorKind::NotFound => ExcType::FileNotFoundError,
        io::ErrorKind::PermissionDenied => ExcType::PermissionError,
        io::ErrorKind::AlreadyExists => ExcType::FileExistsError,
        io::ErrorKind::IsADirectory => ExcType::IsADirectoryError,
        io::ErrorKind::NotADirectory => ExcType::NotADirectoryError,
        _ => ExcType::OSError,
    };
    MontyException::new(exc_type, Some(format!("{err}: '{path}'")))
}

fn resolve_vpath(cwd: &str, raw: &str) -> String {
    if raw.starts_with('/') {
        normalize_virtual_path(raw).into_owned()
    } else if cwd == "/" {
        normalize_virtual_path(&format!("/{raw}")).into_owned()
    } else {
        normalize_virtual_path(&format!("{cwd}/{raw}")).into_owned()
    }
}

fn metadata_mtime_secs(meta: &fs::Metadata) -> f64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0.0, |d| d.as_secs_f64())
}

struct WasiScanSource {
    root: String,
    visits: usize,
    budget_bytes: usize,
}

impl WasiScanSource {
    fn full_path(&self, rel: &str) -> String {
        if rel.is_empty() {
            self.root.clone()
        } else if self.root == "/" {
            format!("/{rel}")
        } else {
            format!("{}/{rel}", self.root)
        }
    }

    fn entry_info_for(full: &str) -> Result<Option<EntryInfo>, MontyException> {
        let lmeta = match fs::symlink_metadata(full) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                return Err(io_err_to_exc(&e, full));
            }
            Err(_) => return Ok(None),
        };
        let is_symlink = lmeta.file_type().is_symlink();
        let target_meta = if is_symlink {
            fs::metadata(full).ok()
        } else {
            Some(lmeta)
        };
        let (is_dir, is_file) = match target_meta {
            Some(m) => (m.is_dir(), m.is_file()),
            None => (false, false),
        };
        Ok(Some(EntryInfo {
            is_dir,
            is_file,
            is_symlink,
        }))
    }
}

impl ScanSource for WasiScanSource {
    type Error = MontyException;

    fn list(&mut self, dir: &str) -> Result<Option<Listing>, Self::Error> {
        let full = self.full_path(dir);
        let rd = match fs::read_dir(&full) {
            Ok(r) => r,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                return Err(io_err_to_exc(&e, &full));
            }
            Err(_) => return Ok(None),
        };
        let mut items = Vec::new();
        for entry in rd {
            let Ok(entry) = entry else { continue };
            let name = entry.file_name().to_string_lossy().into_owned();
            let child_full = if full == "/" {
                format!("/{name}")
            } else {
                format!("{full}/{name}")
            };
            if let Some(info) = Self::entry_info_for(&child_full)? {
                items.push((name, info));
            }
        }
        items.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(Some(Arc::from(items)))
    }

    fn lookup(&mut self, path: &str) -> Result<Option<EntryInfo>, Self::Error> {
        let full = self.full_path(path);
        Self::entry_info_for(&full)
    }

    fn visit(&mut self) -> Result<(), Self::Error> {
        self.visits += 1;
        if self.visits > 200_000 {
            return Err(MontyException::new(
                ExcType::RuntimeError,
                Some("directory scan exceeded visit limit".to_string()),
            ));
        }
        Ok(())
    }

    fn charge(&mut self, bytes: usize) -> Result<(), Self::Error> {
        self.budget_bytes = self.budget_bytes.saturating_add(bytes);
        if self.budget_bytes > 32 * 1024 * 1024 {
            return Err(MontyException::new(
                ExcType::MemoryError,
                Some("directory scan exceeded memory budget".to_string()),
            ));
        }
        Ok(())
    }
}

fn handle_os_call(call: OsFunctionCall, cwd: &str) -> ExtFunctionResult {
    match call {
        OsFunctionCall::Exists(p) => {
            let full = resolve_vpath(cwd, p.as_str());
            match fs::metadata(&full) {
                Ok(_) => MontyObject::bool(true).into(),
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    io_err_to_exc(&e, &full).into()
                }
                Err(_) => MontyObject::bool(false).into(),
            }
        }
        OsFunctionCall::IsFile(p) => {
            let full = resolve_vpath(cwd, p.as_str());
            match fs::metadata(&full) {
                Ok(m) => MontyObject::bool(m.is_file()).into(),
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    io_err_to_exc(&e, &full).into()
                }
                Err(_) => MontyObject::bool(false).into(),
            }
        }
        OsFunctionCall::IsDir(p) => {
            let full = resolve_vpath(cwd, p.as_str());
            match fs::metadata(&full) {
                Ok(m) => MontyObject::bool(m.is_dir()).into(),
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    io_err_to_exc(&e, &full).into()
                }
                Err(_) => MontyObject::bool(false).into(),
            }
        }
        OsFunctionCall::IsSymlink(p) => {
            let full = resolve_vpath(cwd, p.as_str());
            match fs::symlink_metadata(&full) {
                Ok(m) => MontyObject::bool(m.file_type().is_symlink()).into(),
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    io_err_to_exc(&e, &full).into()
                }
                Err(_) => MontyObject::bool(false).into(),
            }
        }
        OsFunctionCall::ReadText(p) => {
            let full = resolve_vpath(cwd, p.as_str());
            match fs::read_to_string(&full) {
                Ok(s) => MontyObject::string(s).into(),
                Err(e) => io_err_to_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::ReadBytes(p) => {
            let full = resolve_vpath(cwd, p.as_str());
            match fs::read(&full) {
                Ok(b) => MontyObject::bytes(b).into(),
                Err(e) => io_err_to_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Stat(p) => {
            let full = resolve_vpath(cwd, p.as_str());
            match fs::metadata(&full) {
                Ok(m) => {
                    let mtime = metadata_mtime_secs(&m);
                    if m.is_dir() {
                        dir_stat(0o755, mtime).into()
                    } else if m.file_type().is_symlink() {
                        symlink_stat(0o777, mtime).into()
                    } else {
                        file_stat(0o644, m.len() as i64, mtime).into()
                    }
                }
                Err(e) => io_err_to_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Iterdir(p) => {
            let full = resolve_vpath(cwd, p.as_str());
            match fs::read_dir(&full) {
                Ok(rd) => {
                    let mut out = Vec::new();
                    for entry in rd {
                        match entry {
                            Ok(e) => {
                                let name = e.file_name().to_string_lossy().into_owned();
                                let child = if full == "/" {
                                    format!("/{name}")
                                } else {
                                    format!("{full}/{name}")
                                };
                                out.push(MontyObject::path(child));
                            }
                            Err(e) => return io_err_to_exc(&e, &full).into(),
                        }
                    }
                    MontyObject::list(out).into()
                }
                Err(e) => io_err_to_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Scan(args) => {
            let root = resolve_vpath(cwd, args.path.as_str());
            let mut src = WasiScanSource {
                root: root.clone(),
                visits: 0,
                budget_bytes: 0,
            };
            match collect_scan(&args, &mut src) {
                Ok(Some(reply)) => reply.into_object().into(),
                Ok(None) => ScanReply::Tree(Vec::new()).into_object().into(),
                Err(exc) => exc.into(),
            }
        }
        OsFunctionCall::Resolve(p) | OsFunctionCall::Absolute(p) => {
            let full = resolve_vpath(cwd, p.as_str());
            MontyObject::path(full).into()
        }
        OsFunctionCall::WriteText(args) => {
            let full = resolve_vpath(cwd, args.path.as_str());
            let char_len = args.data.chars().count() as i64;
            match fs::write(&full, args.data.as_bytes()) {
                Ok(()) => MontyObject::int(char_len).into(),
                Err(e) => io_err_to_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::AppendText(args) => {
            let full = resolve_vpath(cwd, args.path.as_str());
            let char_len = args.data.chars().count() as i64;
            match OpenOptions::new().create(true).append(true).open(&full) {
                Ok(mut f) => match f.write_all(args.data.as_bytes()) {
                    Ok(()) => MontyObject::int(char_len).into(),
                    Err(e) => io_err_to_exc(&e, &full).into(),
                },
                Err(e) => io_err_to_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::WriteBytes(args) => {
            let full = resolve_vpath(cwd, args.path.as_str());
            let n = args.data.len() as i64;
            match fs::write(&full, &args.data) {
                Ok(()) => MontyObject::int(n).into(),
                Err(e) => io_err_to_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::AppendBytes(args) => {
            let full = resolve_vpath(cwd, args.path.as_str());
            let n = args.data.len() as i64;
            match OpenOptions::new().create(true).append(true).open(&full) {
                Ok(mut f) => match f.write_all(&args.data) {
                    Ok(()) => MontyObject::int(n).into(),
                    Err(e) => io_err_to_exc(&e, &full).into(),
                },
                Err(e) => io_err_to_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::WriteBytesAt(args) => {
            if let Err(msg) = args.validate() {
                return MontyException::new(ExcType::ValueError, Some(msg.to_string())).into();
            }
            let full = resolve_vpath(cwd, args.path.as_str());
            let n = args.data.len() as i64;
            match OpenOptions::new().write(true).open(&full) {
                Ok(mut f) => match f
                    .seek(SeekFrom::Start(args.offset))
                    .and_then(|_| f.write_all(&args.data))
                {
                    Ok(()) => MontyObject::int(n).into(),
                    Err(e) => io_err_to_exc(&e, &full).into(),
                },
                Err(e) => io_err_to_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Open(args) => {
            let full = resolve_vpath(cwd, args.path.as_str());
            let res: io::Result<()> = match args.mode {
                FileMode::Read(_) => match fs::metadata(&full) {
                    Ok(m) if m.is_dir() => Err(io::Error::new(
                        io::ErrorKind::IsADirectory,
                        "Is a directory",
                    )),
                    Ok(_) => Ok(()),
                    Err(e) => Err(e),
                },
                FileMode::ReadUpdate(_) => OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&full)
                    .map(|_| ()),
                FileMode::Write(_) | FileMode::WriteUpdate(_) => OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&full)
                    .map(|_| ()),
                FileMode::Append(_) | FileMode::AppendUpdate(_) => OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&full)
                    .map(|_| ()),
            };
            match res {
                Ok(()) => MontyObject::file_handle(MontyFileHandle {
                    path: full,
                    mode: args.mode,
                    position: 0,
                })
                .into(),
                Err(e) => io_err_to_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::CreateExclusive(args) => {
            if let Err(msg) = args.validate() {
                return MontyException::new(ExcType::ValueError, Some(msg.to_string())).into();
            }
            let full = resolve_vpath(cwd, args.path.as_str());
            match OpenOptions::new().write(true).create_new(true).open(&full) {
                Ok(_) => MontyObject::file_handle(MontyFileHandle {
                    path: full,
                    mode: args.mode,
                    position: 0,
                })
                .into(),
                Err(e) => io_err_to_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Mkdir(args) => {
            let full = resolve_vpath(cwd, args.path.as_str());
            if args.exist_ok {
                if let Ok(m) = fs::metadata(&full) {
                    if m.is_dir() {
                        return MontyObject::none().into();
                    }
                }
            }
            let r = if args.parents {
                fs::create_dir_all(&full)
            } else {
                fs::create_dir(&full)
            };
            match r {
                Ok(()) => MontyObject::none().into(),
                Err(e) => io_err_to_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Unlink(p) => {
            let full = resolve_vpath(cwd, p.as_str());
            match fs::remove_file(&full) {
                Ok(()) => MontyObject::none().into(),
                Err(e) => io_err_to_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Rmdir(p) => {
            let full = resolve_vpath(cwd, p.as_str());
            match fs::remove_dir(&full) {
                Ok(()) => MontyObject::none().into(),
                Err(e) => io_err_to_exc(&e, &full).into(),
            }
        }
        OsFunctionCall::Rename(args) => {
            let src = resolve_vpath(cwd, args.src.as_str());
            let dst = resolve_vpath(cwd, args.dst.as_str());
            match fs::rename(&src, &dst) {
                Ok(()) => MontyObject::path(dst).into(),
                Err(e) => io_err_to_exc(&e, &src).into(),
            }
        }
        OsFunctionCall::Getenv(args) => match std::env::var(&args.key) {
            Ok(v) => MontyObject::string(v).into(),
            Err(_) => args.default.into(),
        },
        OsFunctionCall::GetEnviron => {
            let pairs = std::env::vars()
                .map(|(k, v)| (MontyObject::string(k), MontyObject::string(v)));
            MontyObject::dict(pairs).into()
        }
        OsFunctionCall::Urandom(args) => {
            let size = args.size.min(4 * 1024 * 1024) as usize;
            let mut buf = vec![0u8; size];
            if size > 0 {
                if let Ok(mut f) = fs::File::open("/dev/urandom") {
                    let _ = f.read_exact(&mut buf);
                }
            }
            MontyObject::bytes(buf).into()
        }
        OsFunctionCall::Time(_) => {
            let secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0.0, |d| d.as_secs_f64());
            MontyObject::float(secs).into()
        }
        OsFunctionCall::Sleep(dur)
        | OsFunctionCall::SystemSleep(dur)
        | OsFunctionCall::AsyncSleep(dur)
        | OsFunctionCall::AsyncSystemSleep(dur) => {
            let capped = dur.min(Duration::from_secs(60));
            if !capped.is_zero() {
                thread::sleep(capped);
            }
            MontyObject::none().into()
        }
        OsFunctionCall::Import(args) => {
            if let Some(py_http_mod) = py_http::resolve_builtin_py_http_module(&args.module) {
                return py_http_mod;
            }
            if let Some(found) = find_module_file(&args, |candidate| {
                let full = resolve_vpath(cwd, candidate);
                match fs::read_to_string(&full) {
                    Ok(src) => ModuleRead::Text(src),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => ModuleRead::Missing,
                    Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                        ModuleRead::Error(io_err_to_exc(&e, &full))
                    }
                    Err(_) => ModuleRead::Missing,
                }
            }) {
                return found;
            }
            ExtFunctionResult::NotFound(args.module)
        }
        OsFunctionCall::ImportStubs(_) => {
            MontyObject::dict(std::iter::empty::<(MontyObject, MontyObject)>()).into()
        }
        OsFunctionCall::GetTypeHints(_) => {
            MontyObject::dict(std::iter::empty::<(MontyObject, MontyObject)>()).into()
        }
        OsFunctionCall::DateToday | OsFunctionCall::DateTimeNow(_) => MontyException::new(
            ExcType::NotImplementedError,
            Some("host datetime callback not configured".to_string()),
        )
        .into(),
    }
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().collect();
    let prog = raw_args
        .first()
        .cloned()
        .unwrap_or_else(|| "python3".to_string());
    let args = if raw_args.len() > 1 {
        &raw_args[1..]
    } else {
        &[]
    };

    let cwd = std::env::var("PWD")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::current_dir()
                .ok()
                .and_then(|p| p.to_str().map(str::to_string))
        })
        .map(|s| normalize_virtual_path(&s).into_owned())
        .unwrap_or_else(|| "/".to_string());

    let mut inline_code: Option<String> = None;
    let mut script_path: Option<String> = None;
    let mut script_args: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "-V" || a == "--version" {
            println!("Python 3.12.0 (nanocell-monty)");
            return ExitCode::SUCCESS;
        }
        if a == "-c" {
            inline_code = Some(args.get(i + 1).cloned().unwrap_or_default());
            if i + 2 <= args.len() {
                script_args = args[i + 2..].to_vec();
            }
            break;
        }
        if matches!(a.as_str(), "-u" | "-B" | "-s" | "-E" | "-I") {
            i += 1;
            continue;
        }
        if a == "-" {
            script_args = args[i + 1..].to_vec();
            break;
        }
        if a == "--" {
            script_path = args.get(i + 1).cloned();
            if i + 2 <= args.len() {
                script_args = args[i + 2..].to_vec();
            }
            break;
        }
        if a.starts_with('-') {
            eprintln!("{prog}: unsupported option '{a}'");
            return ExitCode::from(2);
        }
        script_path = Some(a.clone());
        script_args = args[i + 1..].to_vec();
        break;
    }

    let (source, script_name, argv, stdin_consumed_as_script) = if let Some(code) = inline_code {
        let mut av = Vec::with_capacity(1 + script_args.len());
        av.push("-c".to_string());
        av.extend(script_args);
        (code, "<string>".to_string(), av, false)
    } else if let Some(sp) = script_path {
        let full = resolve_vpath(&cwd, &sp);
        match fs::read_to_string(&full) {
            Ok(code) => {
                let mut av = Vec::with_capacity(1 + script_args.len());
                av.push(sp.clone());
                av.extend(script_args);
                (code, sp, av, false)
            }
            Err(e) => {
                eprintln!("{prog}: can't open file '{sp}': {e}");
                return ExitCode::from(1);
            }
        }
    } else {
        let mut buf = String::new();
        if let Err(e) = io::stdin().read_to_string(&mut buf) {
            eprintln!("{prog}: failed to read stdin: {e}");
            return ExitCode::from(1);
        }
        if buf.is_empty() {
            return ExitCode::SUCCESS;
        }
        let mut av = Vec::with_capacity(1 + script_args.len());
        av.push("-".to_string());
        av.extend(script_args);
        (buf, "<stdin>".to_string(), av, true)
    };

    let mut runner = match MontyRun::new(source, &script_name, Vec::new(), CompileOptions::default())
    {
        Ok(r) => r,
        Err(exc) => {
            eprintln!("{exc}");
            return ExitCode::from(1);
        }
    };
    runner.set_cwd(&cwd);

    // Ensure script directory is discoverable for local imports (just like CPython sys.path[0]).
    let import_dir = if script_name != "<string>" && script_name != "<stdin>" {
        let full = resolve_vpath(&cwd, &script_name);
        Path::new(&full)
            .parent()
            .and_then(|p| p.to_str())
            .map(str::to_string)
            .unwrap_or_else(|| cwd.clone())
    } else {
        cwd.clone()
    };

    let limits = ResourceLimits::default().max_recursion_depth(500);
    let tracker = ResourceTracker::new(limits);
    let mut writer = StdioPrintWriter::new();

    let mut cached_stdin: Option<String> = if stdin_consumed_as_script {
        Some(String::new())
    } else {
        None
    };

    let mut progress = match runner.start(Vec::new(), tracker, PrintWriter::Callback(&mut writer)) {
        Ok(p) => p,
        Err(exc) => {
            writer.flush_all();
            eprintln!("{exc}");
            return ExitCode::from(1);
        }
    };

    loop {
        match progress {
            RunProgress::Complete(_) => {
                writer.flush_all();
                return ExitCode::SUCCESS;
            }
            RunProgress::OsCall(os_call) => {
                let effective_cwd = if matches!(os_call.function_call, OsFunctionCall::Import(_)) {
                    import_dir.as_str()
                } else {
                    cwd.as_str()
                };
                let result = handle_os_call(os_call.function_call.clone(), effective_cwd);
                progress = match os_call.resume(result, PrintWriter::Callback(&mut writer)) {
                    Ok(p) => p,
                    Err(exc) => {
                        writer.flush_all();
                        eprintln!("{exc}");
                        return ExitCode::from(1);
                    }
                };
            }
            RunProgress::NameLookup(lookup) => {
                let res = if lookup.object_id().is_none() {
                    match lookup.name.as_str() {
                        "stdin_text" => {
                            let s = cached_stdin.get_or_insert_with(|| {
                                let mut buf = String::new();
                                let _ = io::stdin().read_to_string(&mut buf);
                                buf
                            });
                            NameLookupResult::Value(MontyObject::string(s.clone()))
                        }
                        "argv" => NameLookupResult::Value(MontyObject::list(
                            argv.iter().cloned().map(MontyObject::string),
                        )),
                        _ => NameLookupResult::Undefined,
                    }
                } else {
                    NameLookupResult::Undefined
                };
                progress = match lookup.resume(res, PrintWriter::Callback(&mut writer)) {
                    Ok(p) => p,
                    Err(exc) => {
                        writer.flush_all();
                        eprintln!("{exc}");
                        return ExitCode::from(1);
                    }
                };
            }
            RunProgress::FunctionCall(fn_call) => {
                let res: ExtFunctionResult = if fn_call.function_name == "_nanocell_http_request" {
                    let meta_str = fn_call
                        .args
                        .arg(0)
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string();
                    let body = fn_call
                        .args
                        .arg(1)
                        .and_then(|v| match monty_types::unstable::node(v) {
                            monty_types::unstable::MontyNode::Bytes(b) => Some(b.to_vec()),
                            _ => v.as_str().map(|s| s.as_bytes().to_vec()),
                        })
                        .unwrap_or_default();
                    ExtFunctionResult::Return(py_http::execute_py_http_request(&meta_str, body))
                } else {
                    ExtFunctionResult::Error(ExtFunctionResult::not_found_exception(
                        &fn_call.function_name,
                    ))
                };
                progress = match fn_call.resume(res, PrintWriter::Callback(&mut writer)) {
                    Ok(p) => p,
                    Err(exc) => {
                        writer.flush_all();
                        eprintln!("{exc}");
                        return ExitCode::from(1);
                    }
                };
            }
            RunProgress::ResolveFutures(fut) => {
                let exc = MontyException::new(
                    ExcType::RuntimeError,
                    Some("unresolved async future in monty WASI CLI".to_string()),
                );
                let _ = fut.abort(exc, PrintWriter::Callback(&mut writer));
                writer.flush_all();
                return ExitCode::from(1);
            }
        }
    }
}
