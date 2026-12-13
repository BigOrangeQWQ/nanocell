use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum VfsErrorCode {
    #[serde(rename = "ENOENT")]
    Enoent,
    #[serde(rename = "EEXIST")]
    Eexist,
    #[serde(rename = "EISDIR")]
    Eisdir,
    #[serde(rename = "ENOTDIR")]
    Enotdir,
    #[serde(rename = "ENOTEMPTY")]
    Enotempty,
    #[serde(rename = "EINVAL")]
    Einval,
    #[serde(rename = "EACCES")]
    Eacces,
    #[serde(rename = "ENOSPC")]
    Enospc,
    #[serde(rename = "ELOOP")]
    Eloop,
    #[serde(rename = "EROFS")]
    Erofs,
    #[serde(rename = "ENAMETOOLONG")]
    Enametoolong,
    #[serde(rename = "EFBIG")]
    Efbig,
    #[serde(rename = "ENXIO")]
    Enxio,
    #[serde(rename = "EBADF")]
    Ebadf,
    #[serde(rename = "EPIPE")]
    Epipe,
    #[serde(rename = "EINTR")]
    Eintr,
    #[serde(rename = "EIO")]
    Eio,
}

impl VfsErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enoent => "ENOENT",
            Self::Eexist => "EEXIST",
            Self::Eisdir => "EISDIR",
            Self::Enotdir => "ENOTDIR",
            Self::Enotempty => "ENOTEMPTY",
            Self::Einval => "EINVAL",
            Self::Eacces => "EACCES",
            Self::Enospc => "ENOSPC",
            Self::Eloop => "ELOOP",
            Self::Erofs => "EROFS",
            Self::Enametoolong => "ENAMETOOLONG",
            Self::Efbig => "EFBIG",
            Self::Enxio => "ENXIO",
            Self::Ebadf => "EBADF",
            Self::Epipe => "EPIPE",
            Self::Eintr => "EINTR",
            Self::Eio => "EIO",
        }
    }
}

impl fmt::Display for VfsErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VfsError {
    pub code: VfsErrorCode,
    pub message: String,
    pub path: Option<String>,
    pub syscall: Option<String>,
}

impl VfsError {
    pub fn new(code: VfsErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            path: None,
            syscall: None,
        }
    }

    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }

    pub fn with_syscall(mut self, syscall: impl Into<String>) -> Self {
        self.syscall = Some(syscall.into());
        self
    }

    pub fn is_code(&self, code: VfsErrorCode) -> bool {
        self.code == code
    }
}

impl fmt::Display for VfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: ", self.code)?;
        if let Some(sc) = &self.syscall {
            write!(f, "{sc} ")?;
        }
        write!(f, "{}", self.message)?;
        if let Some(p) = &self.path {
            write!(f, ": '{p}'")?;
        }
        Ok(())
    }
}

impl std::error::Error for VfsError {}

impl From<rusqlite::Error> for VfsError {
    fn from(err: rusqlite::Error) -> Self {
        VfsError::new(VfsErrorCode::Eio, format!("sqlite error: {err}"))
    }
}

impl From<std::io::Error> for VfsError {
    fn from(err: std::io::Error) -> Self {
        let code = match err.kind() {
            std::io::ErrorKind::NotFound => VfsErrorCode::Enoent,
            std::io::ErrorKind::AlreadyExists => VfsErrorCode::Eexist,
            std::io::ErrorKind::PermissionDenied => VfsErrorCode::Eacces,
            std::io::ErrorKind::InvalidInput => VfsErrorCode::Einval,
            std::io::ErrorKind::BrokenPipe => VfsErrorCode::Epipe,
            std::io::ErrorKind::Interrupted => VfsErrorCode::Eintr,
            _ => VfsErrorCode::Eio,
        };
        VfsError::new(code, err.to_string())
    }
}

impl From<serde_json::Error> for VfsError {
    fn from(err: serde_json::Error) -> Self {
        VfsError::new(VfsErrorCode::Einval, format!("json error: {err}"))
    }
}

pub type VfsResult<T> = Result<T, VfsError>;
