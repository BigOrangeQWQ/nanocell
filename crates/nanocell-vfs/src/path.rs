use std::borrow::Cow;

use crate::error::{VfsError, VfsErrorCode, VfsResult};

pub const MAX_NAME_BYTES: usize = 255;
pub const MAX_PATH_DEPTH: usize = 128;

/// Fast check for whether `input` is already a canonical normalized absolute path
/// (`/` or `/seg1/seg2/...` with no NULs, empty segments, `.` / `..`, or overlong segments).
#[inline]
fn is_already_normalized(input: &str) -> bool {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes[0] != b'/' {
        return false;
    }
    if bytes.len() == 1 {
        return true;
    }
    if bytes[bytes.len() - 1] == b'/' {
        return false;
    }
    let mut depth = 0usize;
    let mut seg_start = 1usize;
    let mut i = 1usize;
    while i <= bytes.len() {
        let b = if i < bytes.len() { bytes[i] } else { b'/' };
        if b == 0 {
            return false;
        }
        if b == b'/' {
            let seg_len = i - seg_start;
            if seg_len == 0 || seg_len > MAX_NAME_BYTES {
                return false;
            }
            if seg_len == 1 && bytes[seg_start] == b'.' {
                return false;
            }
            if seg_len == 2 && bytes[seg_start] == b'.' && bytes[seg_start + 1] == b'.' {
                return false;
            }
            depth += 1;
            if depth > MAX_PATH_DEPTH {
                return false;
            }
            seg_start = i + 1;
        }
        i += 1;
    }
    true
}

/// Zero-allocation path normalization when `input` is already canonical.
pub(crate) fn normalize_path_cow(input: &str) -> VfsResult<Cow<'_, str>> {
    if is_already_normalized(input) {
        return Ok(Cow::Borrowed(input));
    }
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
        Ok(Cow::Borrowed("/"))
    } else {
        let mut out = String::with_capacity(input.len() + 1);
        for seg in stack {
            out.push('/');
            out.push_str(seg);
        }
        Ok(Cow::Owned(out))
    }
}

/// Normalize an arbitrary POSIX path into a canonical absolute path rooted at `/`.
/// Rejects empty strings, NUL bytes, overly long path segments (>255 UTF-8 bytes),
/// excessive depth (>128), and prevents escaping above `/`.
pub fn normalize_path(input: &str) -> VfsResult<String> {
    normalize_path_cow(input).map(Cow::into_owned)
}

/// Zero-allocation iterator over segments of an already-normalized path (`"/"` yields nothing).
#[inline]
pub(crate) fn iter_segments(norm: &str) -> impl Iterator<Item = &str> {
    let rest = if norm == "/" { "" } else { &norm[1..] };
    rest.split('/').filter(|s| !s.is_empty())
}

/// Split the next segment from a non-empty normalized path tail (`"a/b/c"` -> `("a", "b/c")`).
#[inline]
pub(crate) fn next_segment(rest: &str) -> (&str, &str) {
    match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx + 1..]),
        None => (rest, ""),
    }
}

/// Split an already-normalized non-root path into `(parent, name)` with zero allocations.
#[inline]
pub(crate) fn split_normalized_parent(norm: &str) -> (&str, &str) {
    match norm.rfind('/') {
        Some(0) | None => ("/", &norm[1..]),
        Some(idx) => (&norm[..idx], &norm[idx + 1..]),
    }
}

/// Join an already-normalized directory path and a single validated child name.
#[inline]
pub(crate) fn join_normalized_child(norm_parent: &str, name: &str) -> String {
    if norm_parent == "/" {
        let mut s = String::with_capacity(1 + name.len());
        s.push('/');
        s.push_str(name);
        s
    } else {
        let mut s = String::with_capacity(norm_parent.len() + 1 + name.len());
        s.push_str(norm_parent);
        s.push('/');
        s.push_str(name);
        s
    }
}

/// Resolve a symlink target relative to `link_path` and append any `remaining` path suffix.
pub(crate) fn resolve_symlink_with_remaining(
    link_path: &str,
    target: &str,
    remaining: &str,
) -> VfsResult<String> {
    let resolved_target = resolve_symlink_target(link_path, target)?;
    if remaining.is_empty() {
        Ok(resolved_target)
    } else {
        join_path(&[&resolved_target, remaining])
    }
}

pub fn split_path(input: &str) -> VfsResult<Vec<String>> {
    let norm = normalize_path_cow(input)?;
    Ok(iter_segments(&norm).map(|s| s.to_string()).collect())
}

pub fn dirname(input: &str) -> VfsResult<String> {
    let norm = normalize_path_cow(input)?;
    if norm == "/" {
        return Ok("/".to_string());
    }
    Ok(split_normalized_parent(&norm).0.to_string())
}

pub fn basename(input: &str) -> VfsResult<String> {
    let norm = normalize_path_cow(input)?;
    if norm == "/" {
        return Ok("/".to_string());
    }
    Ok(split_normalized_parent(&norm).1.to_string())
}

pub fn join_path(parts: &[&str]) -> VfsResult<String> {
    let mut buf = String::new();
    for p in parts.iter().copied().filter(|p| !p.is_empty()) {
        if !buf.is_empty() {
            buf.push('/');
        }
        buf.push_str(p);
    }
    normalize_path(&buf)
}

/// Resolve a symlink target relative to the directory containing the symlink.
pub fn resolve_symlink_target(link_path: &str, target: &str) -> VfsResult<String> {
    if target.starts_with('/') {
        normalize_path(target)
    } else {
        let norm_link = normalize_path_cow(link_path)?;
        let parent = if norm_link == "/" {
            "/"
        } else {
            split_normalized_parent(&norm_link).0
        };
        join_path(&[parent, target])
    }
}

/// Zero-allocation subpath check when both `norm_candidate` and `norm_prefix` are already
/// normalized absolute paths (e.g. inside `PolicyVfs` rule loops and `MountVfs` routing).
#[inline]
pub fn is_normalized_subpath_or_equal(norm_candidate: &str, norm_prefix: &str) -> bool {
    norm_prefix == "/"
        || norm_candidate == norm_prefix
        || (norm_candidate.starts_with(norm_prefix)
            && norm_candidate.as_bytes().get(norm_prefix.len()) == Some(&b'/'))
}

/// Check if `candidate` is equal to or strictly inside `prefix`.
pub fn is_subpath_or_equal(candidate: &str, prefix: &str) -> VfsResult<bool> {
    let norm_candidate = normalize_path_cow(candidate)?;
    let norm_prefix = normalize_path_cow(prefix)?;
    Ok(is_normalized_subpath_or_equal(&norm_candidate, &norm_prefix))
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
    let norm = normalize_path_cow(norm_path)?;
    for seg in iter_segments(&norm) {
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
        let stem = seg.split('.').next().unwrap_or(seg);
        if WINDOWS_RESERVED_NAMES
            .iter()
            .any(|reserved| stem.eq_ignore_ascii_case(reserved))
        {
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
