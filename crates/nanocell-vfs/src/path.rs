use crate::error::{VfsError, VfsErrorCode, VfsResult};

pub const MAX_NAME_BYTES: usize = 255;
pub const MAX_PATH_DEPTH: usize = 128;

/// Normalize an arbitrary POSIX path into a canonical absolute path rooted at `/`.
/// Rejects empty strings, NUL bytes, overly long path segments (>255 UTF-8 bytes),
/// excessive depth (>128), and prevents escaping above `/`.
pub fn normalize_path(input: &str) -> VfsResult<String> {
    if input.is_empty() {
        return Err(VfsError::new(
            VfsErrorCode::Einval,
            "path must be a non-empty string",
        ));
    }
    if input.as_bytes().contains(&0) {
        return Err(
            VfsError::new(VfsErrorCode::Einval, "path must not contain NUL bytes")
                .with_path(input),
        );
    }

    let mut stack: Vec<&str> = Vec::new();
    for part in input.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            stack.pop();
            continue;
        }
        if part.len() > MAX_NAME_BYTES {
            return Err(VfsError::new(
                VfsErrorCode::Enametoolong,
                format!("path component exceeds {MAX_NAME_BYTES} bytes"),
            )
            .with_path(input));
        }
        stack.push(part);
        if stack.len() > MAX_PATH_DEPTH {
            return Err(VfsError::new(
                VfsErrorCode::Enametoolong,
                format!("path depth exceeds {MAX_PATH_DEPTH}"),
            )
            .with_path(input));
        }
    }

    if stack.is_empty() {
        Ok("/".to_string())
    } else {
        let mut out = String::with_capacity(input.len() + 1);
        for seg in stack {
            out.push('/');
            out.push_str(seg);
        }
        Ok(out)
    }
}

pub fn split_path(input: &str) -> VfsResult<Vec<String>> {
    let norm = normalize_path(input)?;
    if norm == "/" {
        return Ok(Vec::new());
    }
    Ok(norm[1..].split('/').map(|s| s.to_string()).collect())
}

pub fn dirname(input: &str) -> VfsResult<String> {
    let norm = normalize_path(input)?;
    if norm == "/" {
        return Ok("/".to_string());
    }
    match norm.rfind('/') {
        Some(0) | None => Ok("/".to_string()),
        Some(idx) => Ok(norm[..idx].to_string()),
    }
}

pub fn basename(input: &str) -> VfsResult<String> {
    let norm = normalize_path(input)?;
    if norm == "/" {
        return Ok("/".to_string());
    }
    match norm.rfind('/') {
        Some(idx) => Ok(norm[idx + 1..].to_string()),
        None => Ok(norm),
    }
}

pub fn join_path(parts: &[&str]) -> VfsResult<String> {
    let non_empty: Vec<&str> = parts.iter().copied().filter(|p| !p.is_empty()).collect();
    normalize_path(&non_empty.join("/"))
}

/// Resolve a symlink target relative to the directory containing the symlink.
pub fn resolve_symlink_target(link_path: &str, target: &str) -> VfsResult<String> {
    if target.starts_with('/') {
        normalize_path(target)
    } else {
        let parent = dirname(link_path)?;
        join_path(&[&parent, target])
    }
}

/// Check if `candidate` is equal to or strictly inside `prefix`.
pub fn is_subpath_or_equal(candidate: &str, prefix: &str) -> VfsResult<bool> {
    let norm_candidate = normalize_path(candidate)?;
    let norm_prefix = normalize_path(prefix)?;
    if norm_prefix == "/" {
        return Ok(true);
    }
    if norm_candidate == norm_prefix {
        return Ok(true);
    }
    Ok(norm_candidate.starts_with(&norm_prefix)
        && norm_candidate.as_bytes().get(norm_prefix.len()) == Some(&b'/'))
}

/// Returns true if a normalized guest path lies inside the reserved `/host` mount namespace
/// (e.g. `/host`, `/host/mnt/c`, `/host/Users/...`).
pub fn is_host_namespace_path(norm_path: &str) -> bool {
    norm_path == "/host" || norm_path.starts_with("/host/")
}

const WINDOWS_FORBIDDEN_CHARS: &[char] = &['<', '>', ':', '"', '\\', '|', '?', '*'];

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Validate every segment of a normalized POSIX path against Windows/NTFS filename rules.
///
/// - Internal and leading spaces (e.g. `"xx yy"`, `"Program Files"`) are valid and allowed.
/// - Rejects `< > : " \ | ? *`, ASCII control chars `0x00..=0x1F`, trailing space/dot,
///   and Win32 reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`-`COM9`, `LPT1`-`LPT9`,
///   with or without an extension).
pub fn validate_windows_path(norm_path: &str) -> VfsResult<()> {
    for seg in split_path(norm_path)? {
        if let Some(ch) = seg
            .chars()
            .find(|&c| (c as u32) <= 0x1F || WINDOWS_FORBIDDEN_CHARS.contains(&c))
        {
            return Err(VfsError::new(
                VfsErrorCode::Einval,
                format!("invalid Windows filename segment '{seg}': forbidden character '{ch:?}'"),
            )
            .with_path(norm_path));
        }
        if seg.ends_with(' ') || seg.ends_with('.') {
            return Err(VfsError::new(
                VfsErrorCode::Einval,
                format!(
                    "invalid Windows filename segment '{seg}': cannot end with a space or period"
                ),
            )
            .with_path(norm_path));
        }
        let stem = seg.split('.').next().unwrap_or(&seg);
        let upper_stem = stem.to_ascii_uppercase();
        if WINDOWS_RESERVED_NAMES.contains(&upper_stem.as_str()) {
            return Err(VfsError::new(
                VfsErrorCode::Einval,
                format!(
                    "invalid Windows filename segment '{seg}': reserved Windows device name"
                ),
            )
            .with_path(norm_path));
        }
    }
    Ok(())
}
