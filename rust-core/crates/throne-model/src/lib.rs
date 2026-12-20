//! Shared types, limits and input validation.
#![forbid(unsafe_code)]

mod input;
mod policy;
mod profile;
mod telemetry;

pub use input::*;
pub use policy::*;
pub use profile::*;
pub use telemetry::*;

use serde::{Deserialize, Serialize};
use std::fmt;

/// Only stable, non-sensitive codes cross the boundary. The UI localizes them.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Error {
    InvalidInput,
    InvalidFrame,
    InvalidUrl,
    InvalidProfile,
    InvalidRoute,
    InvalidConfig,
    InvalidSubscription,
    Unsupported,
    VersionMismatch,
    HandshakeRequired,
    LimitExceeded,
    Conflict,
    NotFound,
    Busy,
    PermissionDenied,
    Unavailable,
    Storage,
    Io,
    Network,
    Timeout,
    Cancelled,
    EngineMissing,
    EngineRejected,
    EngineExited,
    RecoveryRequired,
    SecretProtection,
    Internal,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
pub type Id = i64;

/// Sensitive fields are serialized only on explicit edit/export or input paths.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(pub String);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |v| v.as_secs() as i64)
}
