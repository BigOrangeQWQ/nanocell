use std::fmt::Write as _;

use diffy::patch_set::{FileOperation, ParseOptions, PatchSet};
use lexopt::prelude::*;
use nanocell_vfs::{MkdirOptions, WriteFileOptions, dirname};

use crate::builtins::{
    BuiltinErr, BuiltinResult, lexopt_os, lexopt_str, resolve_path, vfs_read_bytes,
};
use crate::pipes::BytePipe;
use crate::registry::ChildRunContext;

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

pub(crate) async fn run_patch(
    ctx: &ChildRunContext,
    args: &[String],
    stdin_pipe: &BytePipe,
    stdout_pipe: &BytePipe,
    stderr_pipe: &BytePipe,
) -> BuiltinResult {
    let mut strip: Option<usize> = None;
    let mut input_file: Option<String> = None;
    let mut output_file: Option<String> = None;
    let mut work_dir: Option<String> = None;
    let mut reverse = false;
    let mut dry_run = false;
    let mut silent = false;
    let mut positional: Vec<String> = Vec::new();
    let mut show_help = false;

    let parse_res: Result<(), BuiltinErr> = (|| {
        let mut parser = lexopt::Parser::from_args(args.iter());
        while let Some(arg) = parser.next()? {
            match arg {
                Short('h') | Long("help") => {
                    show_help = true;
                    return Ok(());
                }
                Short('R') | Long("reverse") => reverse = true,
                Short('N' | 'u' | 'f' | 't')
                | Long("forward" | "unified" | "force" | "batch") => {}
                Long("dry-run") => dry_run = true,
                Short('s') | Long("silent" | "quiet") => silent = true,
                Short('p') | Long("strip") => {
                    let v = lexopt_str(&mut parser)
                        .ok()
                        .and_then(|s| s.parse::<usize>().ok())
                        .ok_or("-p requires a non-negative integer")?;
                    strip = Some(v);
                }
                Short('i') | Long("input") => {
                    input_file = Some(lexopt_str(&mut parser).map_err(|_| "-i requires a filename")?);
                }
                Short('o') | Long("output") => {
                    output_file =
                        Some(lexopt_str(&mut parser).map_err(|_| "-o requires a filename")?);
                }
                Short('d') | Long("directory") => {
                    work_dir =
                        Some(lexopt_str(&mut parser).map_err(|_| "-d requires a directory")?);
                }
                Short('F') | Long("fuzz") => {
                    let _ = lexopt_str(&mut parser)?;
                }
                Value(val) => positional.push(lexopt_os(val)?),
                other => return Err(other.unexpected().into()),
            }
        }
        Ok(())
    })();
    parse_res.map_err(|e| e.with_code(2))?;

    if show_help {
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
        return Ok(0);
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
            let b = vfs_read_bytes(ctx, pf).map_err(|e| e.with_code(2))?;
            String::from_utf8_lossy(&b).into_owned()
        }
    };

    let parse_opts = if patch_text.lines().any(|l| l.starts_with("diff --git ")) {
        ParseOptions::gitdiff()
    } else {
        ParseOptions::unidiff()
    };
    let file_patches = PatchSet::parse(&patch_text, parse_opts)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| BuiltinErr::code(2, e.to_string()))?;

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
            if crate::lock_vfs(&ctx.vfs)
                .is_ok_and(|mut g| g.exists(&resolve_path(&base_cwd, &candidate_old)))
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
            let read_res = crate::lock_vfs(&ctx.vfs).and_then(|mut g| g.read_file(&target_vfs));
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
            if let Err(e) = crate::lock_vfs(&ctx.vfs).and_then(|mut g| g.unlink(&write_target)) {
                failed = true;
                let _ = writeln!(
                    err_log,
                    "patch: failed to remove {target_rel}: {}",
                    e.message
                );
            }
        } else {
            let parent = dirname(&write_target).unwrap_or_else(|_| "/".to_string());
            if parent != "/" {
                let _ = crate::lock_vfs(&ctx.vfs).and_then(|mut g| {
                    g.mkdir(
                        &parent,
                        MkdirOptions {
                            recursive: true,
                            mode: None,
                        },
                    )
                });
            }
            if let Err(e) = crate::lock_vfs(&ctx.vfs).and_then(|mut g| {
                g.write_file(
                    &write_target,
                    patched.as_bytes(),
                    WriteFileOptions {
                        recursive: true,
                        mode: None,
                    },
                )
            }) {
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
    Ok(if failed { 1 } else { 0 })
}
