use std::fmt::Write as _;

use diffy::patch_set::{FileOperation, ParseOptions, PatchSet};
use lexopt::prelude::*;
use nanocell_vfs::{MkdirOptions, WriteFileOptions, dirname, join_path, normalize_path};

use crate::builtins::{lexopt_next_str, lexopt_val_str};
use crate::pipes::BytePipe;
use crate::registry::ChildRunContext;

fn resolve_path(cwd: &str, p: &str) -> String {
    if p.starts_with('/') {
        normalize_path(p).unwrap_or_else(|_| p.to_string())
    } else {
        join_path(&[cwd, p]).unwrap_or_else(|_| p.to_string())
    }
}

fn strip_path_prefix(path: &str, strip: Option<usize>) -> String {
    let clean = path.trim_start_matches("./");
    match strip {
        Some(0) => clean.to_string(),
        Some(n) => {
            let parts: Vec<&str> = clean.split('/').collect();
            if parts.len() > n {
                parts[n..].join("/")
            } else {
                parts.last().copied().unwrap_or(clean).to_string()
            }
        }
        None => clean
            .strip_prefix("a/")
            .or_else(|| clean.strip_prefix("b/"))
            .unwrap_or(clean)
            .to_string(),
    }
}

pub async fn run_patch(
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> i32 {
    let mut strip: Option<usize> = None;
    let mut input_file: Option<String> = None;
    let mut output_file: Option<String> = None;
    let mut work_dir: Option<String> = None;
    let mut reverse = false;
    let mut dry_run = false;
    let mut silent = false;
    let mut positional: Vec<String> = Vec::new();

    let mut parser = lexopt::Parser::from_args(args.iter());
    loop {
        match parser.next() {
            Ok(Some(Short('h') | Long("help"))) => {
                let help = "Usage: patch [OPTION]... [ORIGFILE [PATCHFILE]]\n\n\
                    Apply unified diff patches to VFS files.\n\
                    \x20 -p NUM, --strip=NUM    strip NUM leading path components\n\
                    \x20 -i FILE, --input=FILE  read patch from FILE instead of stdin\n\
                    \x20 -d DIR, --directory=D  change directory to DIR first\n\
                    \x20 -R, --reverse          apply patch in reverse\n\
                    \x20 -o FILE, --output=FILE write patched output to FILE\n\
                    \x20 --dry-run              do not modify any files\n\
                    \x20 -s, --silent           work silently unless an error occurs\n";
                let _ = stdout_pipe.write_all_async(help.as_bytes()).await;
                return 0;
            }
            Ok(Some(Short('R') | Long("reverse"))) => reverse = true,
            Ok(Some(
                Short('N')
                | Long("forward")
                | Short('u')
                | Long("unified")
                | Short('f')
                | Long("force")
                | Short('t')
                | Long("batch"),
            )) => {}
            Ok(Some(Long("dry-run"))) => dry_run = true,
            Ok(Some(Short('s') | Long("silent") | Long("quiet"))) => silent = true,
            Ok(Some(Short('p') | Long("strip"))) => {
                let Ok(val_str) = lexopt_next_str(&mut parser) else {
                    let _ = stderr_pipe
                        .write_all_async(b"patch: -p requires a non-negative integer\n")
                        .await;
                    return 2;
                };
                let Ok(v) = val_str.parse::<usize>() else {
                    let _ = stderr_pipe
                        .write_all_async(b"patch: -p requires a non-negative integer\n")
                        .await;
                    return 2;
                };
                strip = Some(v);
            }
            Ok(Some(Short('i') | Long("input"))) => match lexopt_next_str(&mut parser) {
                Ok(v) => input_file = Some(v),
                Err(_) => {
                    let _ = stderr_pipe
                        .write_all_async(b"patch: -i requires a filename\n")
                        .await;
                    return 2;
                }
            },
            Ok(Some(Short('o') | Long("output"))) => match lexopt_next_str(&mut parser) {
                Ok(v) => output_file = Some(v),
                Err(_) => {
                    let _ = stderr_pipe
                        .write_all_async(b"patch: -o requires a filename\n")
                        .await;
                    return 2;
                }
            },
            Ok(Some(Short('d') | Long("directory"))) => match lexopt_next_str(&mut parser) {
                Ok(v) => work_dir = Some(v),
                Err(_) => {
                    let _ = stderr_pipe
                        .write_all_async(b"patch: -d requires a directory\n")
                        .await;
                    return 2;
                }
            },
            Ok(Some(Short('F') | Long("fuzz"))) => {
                if let Err(e) = lexopt_next_str(&mut parser) {
                    let _ = stderr_pipe
                        .write_all_async(format!("patch: {e}\n").as_bytes())
                        .await;
                    return 2;
                }
            }
            Ok(Some(Value(val))) => match lexopt_val_str(val) {
                Ok(s) => positional.push(s),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("patch: {e}\n").as_bytes())
                        .await;
                    return 2;
                }
            },
            Ok(Some(other)) => {
                let _ = stderr_pipe
                    .write_all_async(format!("patch: {}\n", other.unexpected()).as_bytes())
                    .await;
                return 2;
            }
            Ok(None) => break,
            Err(e) => {
                let _ = stderr_pipe
                    .write_all_async(format!("patch: {e}\n").as_bytes())
                    .await;
                return 2;
            }
        }
    }

    let base_cwd = match work_dir {
        Some(ref d) => resolve_path(&ctx.cwd, d),
        None => ctx.cwd.clone(),
    };

    let explicit_target = positional.first().cloned();
    if input_file.is_none() && positional.len() >= 2 {
        input_file = Some(positional[1].clone());
    }

    let patch_text = match input_file.as_deref() {
        None | Some("-") => {
            String::from_utf8_lossy(&stdin_pipe.drain_all_async().await).into_owned()
        }
        Some(pf) => {
            let full = resolve_path(&ctx.cwd, pf);
            let read_res = ctx.vfs.lock().unwrap().read_file(&full);
            match read_res {
                Ok(b) => String::from_utf8_lossy(&b).into_owned(),
                Err(e) => {
                    let _ = stderr_pipe
                        .write_all_async(format!("patch: {pf}: {}\n", e.message).as_bytes())
                        .await;
                    return 2;
                }
            }
        }
    };

    let parse_opts = if patch_text.lines().any(|l| l.starts_with("diff --git ")) {
        ParseOptions::gitdiff()
    } else {
        ParseOptions::unidiff()
    };
    let file_patches = match PatchSet::parse(&patch_text, parse_opts)
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(p) => p,
        Err(e) => {
            let _ = stderr_pipe
                .write_all_async(format!("patch: {e}\n").as_bytes())
                .await;
            return 2;
        }
    };

    let mut out_log = String::new();
    let mut err_log = String::new();
    let mut failed = false;

    for fp in &file_patches {
        let Some(text_patch) = fp.patch().as_text() else {
            failed = true;
            let _ = writeln!(err_log, "patch: binary patches are not supported");
            continue;
        };

        let (src_hdr, dst_hdr) = match fp.operation() {
            FileOperation::Create(p) => ("/dev/null", p.as_ref()),
            FileOperation::Delete(p) => (p.as_ref(), "/dev/null"),
            FileOperation::Modify { original, modified } => (original.as_ref(), modified.as_ref()),
            FileOperation::Rename { from, to } | FileOperation::Copy { from, to } => {
                (from.as_ref(), to.as_ref())
            }
        };
        let (eff_src, eff_dst) = if reverse {
            (dst_hdr, src_hdr)
        } else {
            (src_hdr, dst_hdr)
        };
        let is_create = eff_src == "/dev/null";
        let is_delete = eff_dst == "/dev/null";

        let target_rel = if let Some(ref exp) = explicit_target {
            exp.clone()
        } else if is_create {
            strip_path_prefix(eff_dst, strip)
        } else if is_delete {
            strip_path_prefix(eff_src, strip)
        } else {
            let candidate_old = strip_path_prefix(eff_src, strip);
            let candidate_new = strip_path_prefix(eff_dst, strip);
            if ctx
                .vfs
                .lock()
                .unwrap()
                .exists(&resolve_path(&base_cwd, &candidate_old))
            {
                candidate_old
            } else {
                candidate_new
            }
        };

        let target_vfs = resolve_path(&base_cwd, &target_rel);
        let original = if is_create {
            String::new()
        } else {
            let read_res = ctx.vfs.lock().unwrap().read_file(&target_vfs);
            match read_res {
                Ok(b) => String::from_utf8_lossy(&b).into_owned(),
                Err(e) => {
                    failed = true;
                    let _ = writeln!(err_log, "patch: {target_rel}: {}", e.message);
                    continue;
                }
            }
        };

        let applied = if reverse {
            let rev = text_patch.reverse();
            diffy::apply(&original, &rev)
        } else {
            diffy::apply(&original, text_patch)
        };

        let patched = match applied {
            Ok(text) => text,
            Err(e) => {
                failed = true;
                let _ = writeln!(err_log, "patching file {target_rel}\n{e}");
                continue;
            }
        };

        if !silent {
            let _ = writeln!(out_log, "patching file {target_rel}");
        }

        if dry_run {
            continue;
        }

        let write_target = match output_file {
            Some(ref out_p) => resolve_path(&base_cwd, out_p),
            None => target_vfs.clone(),
        };

        if is_delete && patched.is_empty() && output_file.is_none() {
            if let Err(e) = ctx.vfs.lock().unwrap().unlink(&write_target) {
                failed = true;
                let _ = writeln!(err_log, "patch: failed to remove {target_rel}: {}", e.message);
            }
        } else {
            let parent = dirname(&write_target).unwrap_or_else(|_| "/".to_string());
            if parent != "/" {
                let _ = ctx.vfs.lock().unwrap().mkdir(
                    &parent,
                    MkdirOptions {
                        recursive: true,
                        mode: None,
                    },
                );
            }
            if let Err(e) = ctx.vfs.lock().unwrap().write_file(
                &write_target,
                patched.as_bytes(),
                WriteFileOptions {
                    recursive: true,
                    mode: None,
                },
            ) {
                failed = true;
                let _ = writeln!(err_log, "patch: {target_rel}: {}", e.message);
            }
        }
    }

    if !out_log.is_empty() {
        let _ = stdout_pipe.write_all_async(out_log.as_bytes()).await;
    }
    if !err_log.is_empty() {
        let _ = stderr_pipe.write_all_async(err_log.as_bytes()).await;
    }
    if failed { 1 } else { 0 }
}
