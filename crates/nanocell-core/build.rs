use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn collect_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|ent| ent.path()))
        .collect();
    children.sort();
    for path in children {
        if path.is_dir() {
            println!("cargo:rerun-if-changed={}", path.display());
            collect_files(root, &path, out);
        } else if path.is_file() {
            println!("cargo:rerun-if-changed={}", path.display());
            if let Ok(rel) = path.strip_prefix(root) {
                let rel_posix = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                out.push((rel_posix, path));
            }
        }
    }
}

fn main() {
    let manifest_dir = PathBuf::from(
        env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR env var is set by Cargo"),
    );
    let stdlib_root = manifest_dir.join("stdlib");
    println!("cargo:rerun-if-changed={}", stdlib_root.display());

    let mut files = Vec::new();
    collect_files(&stdlib_root, &stdlib_root, &mut files);
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut generated = String::from("pub const BUILTIN_STDLIB_FILES: &[(&str, &str)] = &[\n");
    for (rel, abs) in files {
        let abs_str = abs.to_string_lossy();
        generated.push_str(&format!(
            "    ({rel:?}, include_str!({abs_str:?})),\n"
        ));
    }
    generated.push_str("];\n");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR env var is set by Cargo"));
    fs::write(out_dir.join("stdlib_files.rs"), generated)
        .expect("failed to write generated stdlib_files.rs");
}
