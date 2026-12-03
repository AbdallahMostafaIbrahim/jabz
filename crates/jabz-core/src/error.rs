//! Library error type.
//!
//! Reading `/proc` is inherently racy: a process can exit between any two
//! reads, and some files (`io`, `fd/`) are only readable by the owner or root.
//! The error type encodes these two cases explicitly so callers can decide
//! whether a failure is fatal ([`Error::Io`], [`Error::Parse`]), means "skip this
//! process" ([`Error::Gone`]) or means "leave this field empty"
//! ([`Error::PermissionDenied`]).

use std::io;

/// Errors produced by `jabz-core`.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The target process no longer exists, or the PID now belongs to a
    /// different process (its start time changed). Maps from `ENOENT`/`ESRCH`.
    #[error("process is gone")]
    Gone,
    /// The kernel refused access (`EACCES`/`EPERM`). For `/proc` reads this
    /// usually means the file is restricted to the process owner.
    #[error("permission denied")]
    PermissionDenied,
    /// A `/proc` file had unexpected content.
    #[error("malformed {what}: {detail}")]
    Parse {
        /// Which file or record was being parsed.
        what: &'static str,
        /// What was wrong with it.
        detail: String,
    },
    /// The caller passed a value the operation cannot accept.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    /// Any other I/O or syscall error.
    #[error(transparent)]
    Io(io::Error),
}

impl Error {
    /// Builds a [`Error::Parse`].
    pub(crate) fn parse(what: &'static str, detail: impl Into<String>) -> Self {
        Self::Parse {
            what,
            detail: detail.into(),
        }
    }

    /// Converts the current `errno` into an [`Error`] (see the `From` impl).
    pub(crate) fn last_os() -> Self {
        io::Error::last_os_error().into()
    }

    /// True for [`Error::Gone`].
    pub fn is_gone(&self) -> bool {
        matches!(self, Self::Gone)
    }
}

/// Maps `ENOENT`/`ESRCH` to [`Error::Gone`] and `EACCES`/`EPERM` to
/// [`Error::PermissionDenied`]; everything else stays an [`Error::Io`].
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        match e.raw_os_error() {
            Some(libc::ENOENT) | Some(libc::ESRCH) => Self::Gone,
            Some(libc::EACCES) | Some(libc::EPERM) => Self::PermissionDenied,
            _ => match e.kind() {
                io::ErrorKind::NotFound => Self::Gone,
                io::ErrorKind::PermissionDenied => Self::PermissionDenied,
                _ => Self::Io(e),
            },
        }
    }
}

/// Convenience result alias.
pub type Result<T> = std::result::Result<T, Error>;

/// Turns a per-process read into an optional field: the value when readable,
/// `None` when access is denied or the content is malformed, and an error only
/// when the process itself is gone (so the caller skips it).
pub(crate) fn optional<T>(r: Result<T>) -> Result<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(Error::Gone) => Err(Error::Gone),
        Err(_) => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_errors_map_to_typed_variants() {
        let gone: Error = io::Error::from_raw_os_error(libc::ESRCH).into();
        assert!(gone.is_gone());
        let gone: Error = io::Error::from_raw_os_error(libc::ENOENT).into();
        assert!(gone.is_gone());
        let denied: Error = io::Error::from_raw_os_error(libc::EACCES).into();
        assert!(matches!(denied, Error::PermissionDenied));
        let other: Error = io::Error::from_raw_os_error(libc::EIO).into();
        assert!(matches!(other, Error::Io(_)));
    }

    #[test]
    fn optional_keeps_gone_and_drops_the_rest() {
        assert_eq!(optional(Ok(3)).unwrap(), Some(3));
        assert!(optional::<u8>(Err(Error::Gone)).is_err());
        assert_eq!(optional::<u8>(Err(Error::PermissionDenied)).unwrap(), None);
        assert_eq!(optional::<u8>(Err(Error::parse("x", "y"))).unwrap(), None);
    }
}
