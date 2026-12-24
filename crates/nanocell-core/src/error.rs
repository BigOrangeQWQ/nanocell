//! Structured domain error model shared by `nanocell-core` and `nanocell-ffi`.

use std::fmt;

use nanocell_vfs::{VfsError, VfsErrorCode};
use serde::{Deserialize, Serialize};

/// Coarse error category exposed to callers and FFI status mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoreErrorKind {
    InvalidArg,
    Vfs,
    Policy,
    NotSupported,
    Runtime,
    Panic,
}

/// Serializable structured error payload emitted across FFI `out_error` buffers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StructuredError {
    pub code: String,
    pub kind: CoreErrorKind,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub syscall: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// Unified typed error for pure-Rust `nanocell-core` session and runtime operations.
#[derive(Debug, Clone)]
pub enum CoreError {
    InvalidArg(String),
    Vfs(VfsError),
    Policy {
        code: VfsErrorCode,
        message: String,
        syscall: Option<String>,
        path: Option<String>,
    },
    NotSupported(String),
    NotSupportedWithCode {
        code: String,
        message: String,
    },
    Runtime(String),
}

pub type CoreResult<T> = Result<T, CoreError>;

impl CoreError {
    pub fn invalid_arg(msg: impl Into<String>) -> Self {
        Self::InvalidArg(msg.into())
    }

    pub fn not_supported(msg: impl Into<String>) -> Self {
        Self::NotSupported(msg.into())
    }

    pub fn not_supported_code(code: impl Into<String>, msg: impl Into<String>) -> Self {
        Self::NotSupportedWithCode {
            code: code.into(),
            message: msg.into(),
        }
    }

    pub fn os_unavailable(msg: impl Into<String>) -> Self {
        Self::not_supported_code("OS_SANDBOX_UNAVAILABLE", msg)
    }

    pub fn runtime(msg: impl Into<String>) -> Self {
        Self::Runtime(msg.into())
    }

    pub fn kind(&self) -> CoreErrorKind {
        match self {
            Self::InvalidArg(_) => CoreErrorKind::InvalidArg,
            Self::Vfs(err) if is_policy_vfs_error(err) => CoreErrorKind::Policy,
            Self::Vfs(_) => CoreErrorKind::Vfs,
            Self::Policy { .. } => CoreErrorKind::Policy,
            Self::NotSupported(_) | Self::NotSupportedWithCode { .. } => CoreErrorKind::NotSupported,
            Self::Runtime(_) => CoreErrorKind::Runtime,
        }
    }

    pub fn to_structured(&self) -> StructuredError {
        match self {
            Self::InvalidArg(message) => StructuredError {
                code: "INVALID_ARG".to_string(),
                kind: CoreErrorKind::InvalidArg,
                message: message.clone(),
                syscall: None,
                path: None,
            },
            Self::Vfs(err) => StructuredError {
                code: err.code.as_str().to_string(),
                kind: if is_policy_vfs_error(err) {
                    CoreErrorKind::Policy
                } else {
                    CoreErrorKind::Vfs
                },
                message: err.message.clone(),
                syscall: err.syscall.clone(),
                path: err.path.clone(),
            },
            Self::Policy {
                code,
                message,
                syscall,
                path,
            } => StructuredError {
                code: code.as_str().to_string(),
                kind: CoreErrorKind::Policy,
                message: message.clone(),
                syscall: syscall.clone(),
                path: path.clone(),
            },
            Self::NotSupported(message) => StructuredError {
                code: "NOT_SUPPORTED".to_string(),
                kind: CoreErrorKind::NotSupported,
                message: message.clone(),
                syscall: None,
                path: None,
            },
            Self::NotSupportedWithCode { code, message } => StructuredError {
                code: code.clone(),
                kind: CoreErrorKind::NotSupported,
                message: message.clone(),
                syscall: None,
                path: None,
            },
            Self::Runtime(message) => StructuredError {
                code: "RUNTIME_ERR".to_string(),
                kind: CoreErrorKind::Runtime,
                message: message.clone(),
                syscall: None,
                path: None,
            },
        }
    }
}

fn is_policy_vfs_error(err: &VfsError) -> bool {
    matches!(err.code, VfsErrorCode::Eacces | VfsErrorCode::Erofs)
        && err.message.contains("capability policy")
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArg(m)
            | Self::NotSupported(m)
            | Self::NotSupportedWithCode { message: m, .. }
            | Self::Runtime(m) => f.write_str(m),
            Self::Vfs(err) => write!(f, "{err}"),
            Self::Policy {
                code,
                message,
                syscall,
                path,
            } => {
                write!(f, "{}", code.as_str())?;
                if let Some(sc) = syscall {
                    write!(f, " ({sc})")?;
                }
                if let Some(p) = path {
                    write!(f, " [{p}]")?;
                }
                write!(f, ": {message}")
            }
        }
    }
}

impl std::error::Error for CoreError {}

impl From<VfsError> for CoreError {
    fn from(err: VfsError) -> Self {
        if is_policy_vfs_error(&err) {
            Self::Policy {
                code: err.code,
                message: err.message,
                syscall: err.syscall,
                path: err.path,
            }
        } else {
            Self::Vfs(err)
        }
    }
}

impl From<nanocell_os::OsError> for CoreError {
    fn from(err: nanocell_os::OsError) -> Self {
        match err.kind {
            nanocell_os::OsErrorKind::Unavailable => {
                Self::not_supported_code(err.code, err.message)
            }
            nanocell_os::OsErrorKind::InvalidArg => Self::InvalidArg(err.message),
            nanocell_os::OsErrorKind::Runtime => Self::Runtime(err.message),
        }
    }
}
